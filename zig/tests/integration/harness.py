#!/usr/bin/env python3
"""Process plumbing for the Zig daemon's integration tests.

Everything here is a real process: `mosquitto` as the broker, `mosquitto_sub` as
an independent observer of what the daemon published, `mosquitto_pub` as the
thing an automation like Home Assistant would be, and the daemon binary itself.
The tests in `run.py` are assertions over what those processes produced, so a
green run means the pieces fit together the way the documentation says they do.
"""

import ctypes
import errno
import os
import shutil
import signal
import socket
import ssl
import subprocess
import tempfile
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
PKI = os.path.join(REPO, "zig", "net")

# Where the scenarios write their configs and logs. Overridable so a developer can
# point a run at a scratch volume; per-pid by default because two runs on one host
# must not read each other's broker log.
SCRATCH = os.environ.get("GHM_IT_TMP") or os.path.join(
    tempfile.gettempdir(), "goheishamon-it-%d" % os.getpid())

# The progress signal is runtime state: the daemon writes it only where `statfs` says
# tmpfs or ramfs (see `openDir` in zig/src/progress.zig), and a CI runner's /tmp is
# ext4. So record directories do not live under SCRATCH; they live here.
TMPFS_MAGIC = 0x01021994
RAMFS_MAGIC = 0x858458F6
_VOLATILE_ROOT = None
_VOLATILE_DECIDED = False


def statfs_type(path):
    """What the kernel calls the filesystem under `path`: 'tmpfs', 'ramfs', or the
    hexadecimal magic as a string for anything else, None when statfs failed.

    This is the same question the daemon asks before it agrees to write a progress
    record, and it is not the same question as the longest matching entry in
    /proc/mounts: an overlay, a bind mount or a 9p share answers differently."""
    try:
        libc = ctypes.CDLL(None, use_errno=True)
        buf = ctypes.create_string_buffer(256)
        rc = libc.statfs(os.fsencode(path), buf)
    except (OSError, AttributeError, ValueError):
        return None
    if rc != 0:
        return None
    magic = ctypes.cast(buf, ctypes.POINTER(ctypes.c_long)).contents.value & 0xFFFFFFFF
    return {TMPFS_MAGIC: "tmpfs", RAMFS_MAGIC: "ramfs"}.get(magic, "0x%08x" % magic)


def volatile_root():
    """A per-run directory on a volatile filesystem, 0700, or None if the host has
    none. Chosen once: SCRATCH itself when it is tmpfs (a developer's box, so the
    record is in the artefacts of a failing run), otherwise the first of $GHM_IT_SHM
    and the usual runtime mounts that `statfs` really reports as tmpfs or ramfs."""
    global _VOLATILE_ROOT, _VOLATILE_DECIDED
    if _VOLATILE_DECIDED:
        return _VOLATILE_ROOT
    _VOLATILE_DECIDED = True
    candidates = []
    if os.environ.get("GHM_IT_SHM"):
        candidates.append(os.environ["GHM_IT_SHM"])
    candidates.append(SCRATCH)
    candidates += ["/dev/shm", "/run", "/var/run", "/tmp"]
    for base in candidates:
        if statfs_type(base) not in ("tmpfs", "ramfs"):
            continue
        path = os.path.join(base, "goheishamon-it-signal-%d" % os.getpid())
        try:
            os.makedirs(path, mode=0o700, exist_ok=True)
            os.chmod(path, 0o700)
            probe = os.path.join(path, ".probe")
            with open(probe, "w") as fh:
                fh.write("x")
            os.unlink(probe)
        except OSError:
            continue
        _VOLATILE_ROOT = path
        return path
    return None


def volatile_workdir(name):
    """One scenario's directory under `volatile_root()` — empty, 0700, and on a
    filesystem the progress signal is allowed to live on. Returns None when the host
    offers no volatile filesystem at all."""
    root = volatile_root()
    if root is None:
        return None
    path = os.path.join(root, name)
    shutil.rmtree(path, ignore_errors=True)
    try:
        os.makedirs(path, mode=0o700, exist_ok=True)
    except OSError:
        return None
    return path

# `goheishamon-zig` is built by `zig build`; the caller may point at another copy
# (the mips binary under qemu) with --binary.
DEFAULT_BINARY = os.path.join(REPO, "zig", "zig-out", "bin", "goheishamon-zig")

CA = os.path.join(PKI, "test_ca.pem")
SERVER_CERT = os.path.join(PKI, "test_server_cert.pem")
SERVER_KEY = os.path.join(PKI, "test_server_key.pem")
CLIENT_CERT = os.path.join(PKI, "test_client_cert.pem")
CLIENT_KEY = os.path.join(PKI, "test_client_key.pem")
WRONG_CERT = os.path.join(PKI, "test_wrong_cert.pem")
WRONG_KEY = os.path.join(PKI, "test_wrong_key.pem")

# Certificates that differ from the ones above only in their validity window, from their
# own throwaway CA (see zig/net/gen_test_date_certs.sh). Mbed TLS compiles the expiry check
# out unless MBEDTLS_HAVE_TIME_DATE is defined, so refusing these is the only way to see
# whether the build actually looks at dates.
DATES_CA = os.path.join(PKI, "test_dates_ca.pem")
EXPIRED_CERT = os.path.join(PKI, "test_expired_cert.pem")
EXPIRED_KEY = os.path.join(PKI, "test_expired_cert.key")
FUTURE_CERT = os.path.join(PKI, "test_future_cert.pem")
FUTURE_KEY = os.path.join(PKI, "test_future_cert.key")
DATES_VALID_CERT = os.path.join(PKI, "test_valid_cert.pem")
DATES_VALID_KEY = os.path.join(PKI, "test_valid_cert.key")


def free_port() -> int:
    """A port nothing holds. Binding to 0 and closing again is racy anywhere else,
    but these tests start their own broker within milliseconds."""
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


class Check:
    """Records assertions so one failing message does not abandon a running daemon."""

    def __init__(self, name, report):
        self.name = name
        self.report = report
        self.done = False

    def ok(self, detail=""):
        self._finish(True, detail)

    def fail(self, detail):
        self._finish(False, detail)

    def _finish(self, passed, detail):
        if self.done:
            return
        self.done = True
        self.report.record(self.name, passed, detail)


class Report:
    def __init__(self):
        self.rows = []
        self.started = time.monotonic()

    def record(self, name, passed, detail):
        self.rows.append((name, passed, detail))
        print("  %s %s%s" % ("PASS" if passed else "FAIL", name, (" — " + detail) if detail else ""), flush=True)

    @property
    def failures(self):
        return [r for r in self.rows if not r[1]]

    def summary(self):
        print("\nintegration: %d checks, %d failed, %.1fs" % (len(self.rows), len(self.failures), time.monotonic() - self.started))
        for name, _, detail in self.failures:
            print("  FAILED %s%s" % (name, (": " + detail) if detail else ""))


class Mosquitto:
    """A broker on an ephemeral loopback port, with its log kept for assertions."""

    def __init__(self, workdir, port, mode="plain", cert=SERVER_CERT, key=SERVER_KEY, ca=CA):
        assert mode in ("plain", "tls", "mtls")
        self.port = port
        self.mode = mode
        self.log_path = os.path.join(workdir, "mosquitto.log")
        self.conf_path = os.path.join(workdir, "mosquitto.conf")
        lines = [
            "listener %d 127.0.0.1" % port,
            "allow_anonymous true",
            "persistence false",
            # The tests want to see every connect, subscribe and publish.
            "log_type all",
            "connection_messages true",
        ]
        if mode != "plain":
            lines += [
                "certfile %s" % cert,
                "keyfile %s" % key,
                "cafile %s" % ca,
                "require_certificate %s" % ("true" if mode == "mtls" else "false"),
                "tls_version tlsv1.2",
            ]
        with open(self.conf_path, "w") as fh:
            fh.write("\n".join(lines) + "\n")
        os.chmod(self.conf_path, 0o644)
        # Log to the broker's stderr, into a file this process opened, rather than
        # `log_dest file`: the broker would then have to create that file itself, which
        # a confined install (AppArmor, as shipped by some distributions) refuses to let
        # it do — and the reason for a refusal is written where it cannot be read.
        self.log_fh = open(self.log_path, "w")
        self.proc = subprocess.Popen(
            ["mosquitto", "-c", self.conf_path],
            stdout=self.log_fh,
            stderr=subprocess.STDOUT,
        )
        self._wait_ready()

    def _wait_ready(self):
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            try:
                s = socket.create_connection(("127.0.0.1", self.port), 0.5)
                s.close()
                return
            except OSError:
                if self.proc.poll() is not None:
                    self.log_fh.close()
                    raise RuntimeError(
                        "mosquitto exited: %s\n%s" % (self.log()[-500:], self._why_silent())
                    )
                time.sleep(0.1)
        raise RuntimeError("mosquitto never listened\n%s" % self._why_silent())

    def _why_silent(self):
        """What the broker could see when it refused to start: its own message plus the
        permissions of the files it was handed. `Unable to open config file` from a file
        that exists means the broker and the test do not agree about who may read it —
        which depends on where the scratch directory is and on whether mosquitto dropped
        privileges after being started, neither of which is the same on two machines."""
        try:
            st = os.stat(self.conf_path)
        except OSError as e:
            return "config %s: %s" % (self.conf_path, e)
        chain = []
        path = self.conf_path
        for _ in range(4):
            path = os.path.dirname(path)
            try:
                chain.append("%s %s" % (path, oct(os.stat(path).st_mode & 0o7777)))
            except OSError as e:
                chain.append("%s %s" % (path, e))
            if path == os.sep:
                break
        return (
            "config %s mode %s size %d; uid %d; %s"
            % (self.conf_path, oct(st.st_mode & 0o7777), st.st_size, os.getuid(), "; ".join(chain))
        )

    def log(self):
        try:
            with open(self.log_path, "r", errors="replace") as fh:
                return fh.read()
        except OSError as e:
            if e.errno == errno.ENOENT:
                return ""
            raise

    def stop(self):
        if self.proc.poll() is None:
            self.proc.send_signal(signal.SIGTERM)
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=5)
        self.log_fh.close()


def _mqtt(kind, body):
    out, n = bytearray([kind]), len(body)
    while True:
        out.append((n % 128) | (0x80 if n > 127 else 0))
        n //= 128
        if n == 0:
            return bytes(out) + body


def mqtt_publish(topic, payload):
    """A QoS 0 PUBLISH, as bytes."""
    t = topic.encode()
    return _mqtt(0x30, len(t).to_bytes(2, "big") + t + payload.encode())


class StubBroker:
    """A broker that misbehaves on request, which mosquitto cannot be asked to do.

    `hangup` accepts and closes, `junk` answers with bytes that are no protocol and
    closes, `no_ack` runs a normal session but never sends a PUBACK, and `burst` sends
    `chunks` (one TLS record each, when `tls`) as soon as the session has subscribed.
    `connect_timeout` closes the first connection, and every later one that stays silent."""

    def __init__(self, port, mode, tls=False, chunks=()):
        assert mode in ("hangup", "junk", "no_ack", "burst", "connect_timeout")
        self.mode, self.chunks = mode, chunks
        self.connections = 0
        self.unacked = 0
        self.burst_at = None
        self._ctx = None
        if tls:
            self._ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            self._ctx.maximum_version = ssl.TLSVersion.TLSv1_2
            self._ctx.load_cert_chain(SERVER_CERT, SERVER_KEY)
        self._srv = socket.create_server(("127.0.0.1", port))
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self):
        while True:
            try:
                conn, _ = self._srv.accept()
            except OSError:
                return
            self.connections += 1
            threading.Thread(target=self._serve, args=(conn,), daemon=True).start()

    def _serve(self, conn):
        try:
            if self.mode == "junk":
                conn.sendall(b"not a protocol")
            if self.mode in ("junk", "hangup"):
                return
            if self.mode == "connect_timeout":
                # Drop the first dial to push the client into backoff, then require
                # CONNECT within 150 ms of TCP accept. Real brokers do the same after
                # some seconds: EMQX after 15 s by default, Mosquitto 2.1.2 after about 30 s.
                if self.connections == 1:
                    return
                conn.settimeout(0.15)
            if self._ctx:
                conn = self._ctx.wrap_socket(conn, server_side=True)
            conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            with conn.makefile("rb") as rd:
                while self._packet(conn, rd):
                    pass
        except (OSError, ValueError, IndexError):
            pass
        finally:
            conn.close()

    def _packet(self, conn, rd):
        kind = rd.read(1)[0]
        length, shift = 0, 0
        while True:
            b = rd.read(1)[0]
            length |= (b & 0x7F) << shift
            shift += 7
            if not b & 0x80:
                break
        body = rd.read(length)
        if kind & 0xF0 == 0x10:
            conn.sendall(_mqtt(0x20, b"\0\0"))
        elif kind & 0xF0 == 0x80:
            at, filters = 2, 0
            while at < len(body):
                at += 2 + int.from_bytes(body[at:at + 2], "big") + 1
                filters += 1
            conn.sendall(_mqtt(0x90, body[:2] + b"\2" * filters))
            if self.mode == "burst":
                time.sleep(1.0)  # let the daemon finish its own first publishes
                # Corked, so every record reaches the daemon in one wake-up.
                conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_CORK, 1)
                for chunk in self.chunks:
                    conn.sendall(chunk)
                conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_CORK, 0)
                self.burst_at = time.monotonic()
        elif kind & 0xF6 == 0x32:
            self.unacked += 1
        elif kind & 0xF0 == 0xC0:
            conn.sendall(_mqtt(0xD0, b""))
        return kind & 0xF0 != 0xE0

    def stop(self):
        self._srv.close()


class Subscriber:
    """`mosquitto_sub -v -t '#'` in a thread; the tests look for exact topic/payload pairs."""

    def __init__(self, port, mode="plain", ca=CA, cert=None, key=None):
        self.messages = []
        self._lock = threading.Lock()
        cmd = ["mosquitto_sub", "-h", "127.0.0.1", "-p", str(port), "-v", "-t", "#", "-q", "1"]
        if mode != "plain":
            cmd += ["--cafile", ca]
            if cert:
                cmd += ["--cert", cert, "--key", key]
        self.proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
        self._thread = threading.Thread(target=self._pump, daemon=True)
        self._thread.start()

    def wait_until_listening(self, broker, timeout=20):
        """Blocks until the broker has recorded this subscriber's SUBSCRIBE.

        Discovery configs are published QoS 0 and not retained, in Go
        (`src/taw2mqtt.go:228`) exactly as here, so a subscriber that starts late
        never sees them: the messages are simply gone. `mosquitto_sub` is a separate
        process, and on a loaded runner it takes seconds to resolve, connect and
        subscribe, which is long enough for the daemon to have finished publishing.
        The broker's own log is the only place that says the subscription is live, so
        the harness reads that instead of sleeping an arbitrary amount.
        """
        def subscribed():
            return len([1 for line in broker.log().splitlines() if "Received SUBSCRIBE" in line])

        want = subscribed()
        deadline = time.time() + timeout
        while time.time() < deadline:
            if subscribed() > want:
                return True
            time.sleep(0.05)
        return False

    def _pump(self):
        for line in self.proc.stdout:
            topic, _, payload = line.rstrip("\n").partition(" ")
            with self._lock:
                self.messages.append((topic, payload))

    def all(self):
        with self._lock:
            return list(self.messages)

    def find(self, topic, predicate=None):
        with self._lock:
            hits = [p for (t, p) in self.messages if t == topic]
        if predicate is not None:
            hits = [p for p in hits if predicate(p)]
        return hits

    def wait_for(self, topic, predicate=lambda p: True, timeout=20.0):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            hits = self.find(topic, predicate)
            if hits:
                return hits[-1]
            time.sleep(0.05)
        return None

    def wait_for_any(self, predicate, timeout=20.0):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            with self._lock:
                for t, p in self.messages:
                    if predicate(t, p):
                        return (t, p)
            time.sleep(0.05)
        return None

    def stop(self):
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()


def publish(port, topic, payload, retain=False, mode="plain", ca=CA, cert=None, key=None, timeout=10):
    cmd = ["mosquitto_pub", "-h", "127.0.0.1", "-p", str(port), "-t", topic, "-m", payload, "-q", "1"]
    if retain:
        cmd.append("-r")
    if mode != "plain":
        cmd += ["--cafile", ca]
        if cert:
            cmd += ["--cert", cert, "--key", key]
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)


class Daemon:
    """The daemon under test: config written, process run, stdout captured."""

    def __init__(self, binary, workdir, options, name="daemon", runner=(), args=()):
        self.binary = binary
        self.name = name
        self.log_path = os.path.join(workdir, "%s.log" % name)
        self.config_path = os.path.join(workdir, "%s.toml" % name)
        with open(self.config_path, "w") as fh:
            fh.write(render_config(options))
        self._fh = open(self.log_path, "w")
        # `runner` lets the same scenario drive a cross-compiled binary under qemu.
        self.proc = subprocess.Popen(
            list(runner) + [binary] + list(args) + [self.config_path], stdout=self._fh, stderr=subprocess.STDOUT
        )

    def log(self):
        with open(self.log_path, "r", errors="replace") as fh:
            return fh.read()

    def wait_for_log(self, needle, timeout=25.0):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if needle in self.log():
                return True
            if self.proc.poll() is not None:
                return False
            time.sleep(0.1)
        return False

    def stop(self, sig=signal.SIGTERM, timeout=10):
        if self.proc.poll() is None:
            self.proc.send_signal(sig)
            try:
                self.proc.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=5)
        code = self.proc.returncode
        self._fh.close()
        return code

    def alive(self):
        return self.proc.poll() is None


def render_config(options) -> str:
    """TOML the hand-written parser accepts: scalars only, strings quoted."""
    out = []
    for key, value in options.items():
        if isinstance(value, bool):
            out.append("%s=%s" % (key, "true" if value else "false"))
        elif isinstance(value, int):
            out.append("%s=%d" % (key, value))
        else:
            out.append('%s="%s"' % (key, value))
    return "\n".join(out) + "\n"


def base_options(device, port, **overrides):
    """The sample configuration, pointed at this broker and this pty."""
    opts = {
        "Readonly": False,
        "Device": device,
        "LogLevel": "debug",
        "ReadInterval": 1,
        "Aquarea2mqttCompatible": False,
        "Aquarea2mqttPumpID": "",
        "Mqtt_topic_base": "panasonic_heat_pump/main",
        "Mqtt_set_base": "panasonic_heat_pump/commands",
        "ForceRefreshTime": 5,
        "MqttServer": "127.0.0.1",
        "MqttPort": str(port),
        "MqttLogin": "",
        "MqttPass": "",
        "SleepAfterCommand": 1,
        "MqttClientID": "ghm-it-%d" % os.getpid(),
        "MqttKeepalive": 30,
        "MqttUseTLS": False,
        "MqttTLSInsecure": False,
        "MqttCaCertFile": "",
        "MqttClientCertFile": "",
        "MqttClientKeyFile": "",
        "EnableCommand": True,
        "HAAutoDiscover": True,
    }
    opts.update(overrides)
    return opts


def workdir_for(name):
    """A directory for one scenario's files: broker config and log, daemon log,
    observer output. Under the run's own scratch root, so a parallel checkout or a
    CI runner does not collide with another one, and so `purge_scratch` can remove
    the whole thing at once.

    Explicitly 0755, not whatever the umask happens to be: `mosquitto` reads its config
    by path, and on a host where the test runs as root the broker drops to its own user
    before doing so. A scratch directory created 0700 is then a file it cannot open,
    and the only clue is `Unable to open config file`."""
    path = os.path.join(SCRATCH, name)
    os.makedirs(path, mode=0o755, exist_ok=True)
    os.chmod(path, 0o755)
    for entry in os.listdir(path):
        target = os.path.join(path, entry)
        if os.path.isfile(target):
            os.unlink(target)
    return path


def purge_scratch():
    """Delete the scratch root and the volatile tree beside it. Called only after a
    clean run: the logs of a failing scenario are the evidence, and the run prints
    where they are instead."""
    if SCRATCH.startswith(tempfile.gettempdir()) and os.path.isdir(SCRATCH):
        shutil.rmtree(SCRATCH, ignore_errors=True)
    root = volatile_root()
    if root and os.path.isdir(root):
        shutil.rmtree(root, ignore_errors=True)
