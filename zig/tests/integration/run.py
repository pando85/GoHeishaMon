#!/usr/bin/env python3
"""End-to-end tests for the Zig GoHeishaMon daemon.

Each scenario starts a real `mosquitto`, a real PTY heat pump (see
`heatpump_sim.py`) and the real daemon binary, then asserts on what the broker
received, what the pump saw on the wire, and what the daemon logged. Nothing is
mocked, which is the point: the unit suites cannot tell you that a TLS handshake
and a serial frame and an MQTT publish happen in the right order in one process.

    python3 run.py                     # native binary, all scenarios
    python3 run.py --only tls,mtls     # a subset
    python3 run.py --binary <mips binary> --runner <qemu-mips-static>

`GHM_IT_TMP` moves the scenario logs somewhere other than the system temp
directory. Exit status is non-zero if any check failed.
"""

import argparse
import os
import signal
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import harness as H  # noqa: E402
from heatpump_sim import OFFSETS, HeatPumpSim  # noqa: E402

BASE = "panasonic_heat_pump/main"
SET = "panasonic_heat_pump/commands"

# Raw frame bytes chosen so the decoded numbers are unmistakable: the temperature
# decoders subtract 128, the frequency decoder subtracts 1.
VALUES = {
    "Main_Inlet_Temp": 158,
    "Main_Outlet_Temp": 153,
    "Main_Target_Temp": 155,
    "Compressor_Freq": 44,
    "Outside_Temp": 141,
}
EXPECTED = {
    "Main_Inlet_Temp": "30",
    "Main_Outlet_Temp": "25",
    "Main_Target_Temp": "27",
    "Compressor_Freq": "43",
    "Outside_Temp": "13",
}


class Scenario:
    """Owns the processes of one scenario and always cleans them up."""

    def __init__(self, name, report, binary, runner=None):
        self.name = name
        self.report = report
        self.binary = binary
        self.runner = runner or []
        self.dir = H.workdir_for(name)
        self.broker = None
        self.sub = None
        self.sim = None
        self.daemon = None
        # Serial assertions are skipped when the daemon runs under an emulator, for
        # the same reason `zig build test` skips its PTY tests on cross targets:
        # qemu-user passes the host driver's ioctl structures without translating the
        # target's termios layout, so reads on the pty come back empty and the daemon
        # reports a lost link. That is a property of the emulator, not of the daemon,
        # and a red run here would say nothing about the device.
        self.has_serial = not self.runner
        self.port = H.free_port()

    def broker_up(self, mode="plain", **kwargs):
        self.broker = H.Mosquitto(self.dir, self.port, mode, **kwargs)

    def pump_up(self, **kwargs):
        self.sim = HeatPumpSim(values=dict(VALUES), **kwargs)
        return self.sim.start()

    def subscribe(self, mode="plain", wait=True, **kwargs):
        self.sub = H.Subscriber(self.port, mode, **kwargs)
        # `wait=False` is for a subscriber that is not meant to connect: the negative TLS
        # scenarios watch a TLS-only broker with a plaintext client to show that nothing
        # reaches the topic tree. Any scenario that asserts a message *arrived* needs the
        # subscription to be live before the daemon starts publishing.
        if wait and self.broker is not None and not self.sub.wait_until_listening(self.broker):
            raise RuntimeError("the subscriber never subscribed on port %d" % self.port)

    def daemon_up(self, options):
        self.daemon = H.Daemon(self.binary, self.dir, options, runner=self.runner)
        return self.daemon

    def check(self, label, passed, detail=""):
        c = H.Check("%s: %s" % (self.name, label), self.report)
        if passed:
            c.ok(detail)
        else:
            c.fail(detail or "condition not met")
        return passed

    def wait(self, predicate, timeout=25.0, interval=0.1):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if predicate():
                return True
            time.sleep(interval)
        return False

    def saw_command(self, offset, value, since=0):
        """True if the pump received a write frame carrying ``value`` at ``offset``."""
        with self.sim._lock:
            frames = list(self.sim.commands[since:])
        return any(len(f) > offset and f[0] == 0xF1 and f[offset] == value for f in frames)

    def wait_for_polls(self, count, timeout=15.0):
        """Waits until the pump has been asked `count` times."""
        deadline = time.time() + timeout
        while time.time() < deadline:
            if self.sim.queries >= count:
                return True
            time.sleep(0.1)
        return self.sim.queries >= count

    def health(self):
        """A dead simulator thread shows up as "the daemon published nothing", so
        say plainly that the harness, not the daemon, was at fault."""
        detail = self.sim.error if self.sim else "no simulator"
        return self.check("the pump simulator stayed healthy", not detail, str(detail))

    def diag(self):
        """What the harness can see about a port the daemon is not reading.

        The serial assertions fail on a machine nobody is sitting at, so the line has to
        carry the diagnosis rather than just the verdict: the device path, whether it is
        still openable at all from the process that created it, whether the simulator's
        thread is alive, and what the daemon last said about that port.
        """
        bits = []
        if self.sim is not None:
            path = self.sim.path
            bits.append("pty=%s" % path)
            if path:
                bits.append("node=%s" % ("present" if os.path.exists(path) else "gone"))
                try:
                    fd = os.open(path, os.O_RDWR | os.O_NOCTTY | os.O_NONBLOCK)
                    os.close(fd)
                    bits.append("reopens=here")
                except OSError as exc:
                    bits.append("reopens=no:%s" % exc)
            bits.append("queries=%d frames=%d" % (self.sim.queries, self.sim.frames_sent))
            if self.sim.error:
                bits.append("sim_error=%s" % self.sim.error)
        if self.daemon is not None:
            bits.append("daemon: " + tail(self.daemon.log()))
        return " | ".join(bits)

    def close(self):
        for thing in (self.daemon, self.sub, self.broker, self.sim):
            if thing is None:
                continue
            try:
                thing.stop()
            except Exception as exc:  # cleanup must not mask the test result
                print("  cleanup %s: %s" % (type(thing).__name__, exc))


# ---------------------------------------------------------------------------
# Scenarios
# ---------------------------------------------------------------------------

def scenario_plain(report, binary, runner):
    """Plain MQTT: telemetry, availability, discovery, commands, graceful stop."""
    s = Scenario("plain", report, binary, runner)
    s.broker_up("plain")
    device = s.pump_up()
    # CE-018 needs the retained message to already be on the broker: MQTT only sets
    # the RETAIN flag when a stored message is replayed to a subscriber, not when a
    # live retained publish is forwarded to clients that subscribed earlier.
    H.publish(s.port, "%s/SetQuietMode" % SET, "1", retain=True)
    quiet_byte = (1 + 1) * 8
    s.subscribe("plain")
    d = s.daemon_up(H.base_options(device, s.port, MqttClientID="ghm-it-plain-%d" % os.getpid()))
    try:
        if not s.check("daemon reaches the broker", d.wait_for_log("broker online"), d.log()[-300:]):
            return

        status = BASE + "/Status"
        s.check(
            "availability is published online, retained",
            s.sub.wait_for(status, lambda p: p == "online", 20) is not None,
        )
        for name, want in EXPECTED.items():
            got = s.sub.wait_for("%s/%s" % (BASE, name), timeout=25)
            s.check("decodes %s" % name, got == want, "got %r want %r" % (got, want))

        if s.has_serial:
            # A second query, not just any second frame: the point is that the daemon
            # comes back after ReadInterval instead of asking once and stopping.
            got = s.wait_for_polls(2, 15)
            s.check("polls the pump", got, "queries=%d" % s.sim.queries)
        disc = s.sub.wait_for_any(lambda t, p: t.startswith(BASE + "/sensor/TEST-") and t.endswith("/config"), 25)
        s.check("publishes a sensor discovery document", disc is not None)
        if disc:
            topic, payload = disc
            s.check(
                "discovery document carries the Home Assistant keys",
                '"unique_id"' in payload and '"state_topic"' in payload,
                payload[:120],
            )
            s.check(
                "discovery topic names the sensor",
                topic.split("/")[3].startswith("TEST-"),
                topic,
            )

        # A fresh command has to reach the serial wire. 45 + 128 = 173 at offset 42.
        before = s.sim.command_count()
        H.publish(s.port, "%s/SetDHWTemp" % SET, "45")
        s.check("a live command reaches the pump", s.wait(lambda: s.saw_command(42, 173, before), 20))
        s.check("and the daemon says so", 'command SetDHWTemp = "45" queued' in d.log())

        # The retained quiet-mode command was replayed by the broker on subscribe.
        s.check(
            "a replayed retained command is not executed",
            not s.saw_command(7, quiet_byte),
            "quiet-mode frame reached the pump",
        )
        s.check("and the daemon says nothing about it", 'command SetQuietMode = "1" queued' not in d.log())

        # SendRawValue validates its argument; garbage must never touch the wire.
        before = s.sim.command_count()
        H.publish(s.port, "%s/SendRawValue" % SET, "zz")
        refused = s.wait(lambda: "payload is not valid" in d.log(), 15)
        s.check("a malformed payload is refused", refused)
        s.check("and never written to the pump", not s.wait(lambda: s.sim.command_count() > before, 3))

        code = d.stop(signal.SIGTERM)
        s.check("SIGTERM exits cleanly", code == 0, "exit=%s" % code)
        s.check(
            "goodbye marks the pump offline",
            s.sub.wait_for(status, lambda p: p == "offline", 10) is not None,
        )
        s.check("and the session closes without a timeout", "stopping:" in d.log())
        s.health()
    finally:
        s.close()


def scenario_readonly(report, report_binary, runner):
    """Readonly: the daemon polls and publishes, and refuses every command."""
    s = Scenario("readonly", report, report_binary, runner)
    s.broker_up("plain")
    device = s.pump_up()
    s.subscribe("plain")
    d = s.daemon_up(
        H.base_options(device, s.port, Readonly=True, MqttClientID="ghm-it-ro-%d" % os.getpid())
    )
    try:
        if not s.check("starts with Readonly", d.wait_for_log("broker online")):
            return
        before = s.sim.command_count()
        H.publish(s.port, "%s/SetDHWTemp" % SET, "45")
        s.check("refuses a command", s.wait(lambda: "Readonly is set" in d.log(), 15))
        s.check("writes nothing to the pump", not s.wait(lambda: s.saw_command(42, 173, before), 5))
        s.check(
            "still publishes telemetry",
            s.sub.wait_for("%s/Main_Inlet_Temp" % BASE, timeout=25) == EXPECTED["Main_Inlet_Temp"],
        )
        s.health()
    finally:
        s.close()


def scenario_tls(report, binary, runner):
    """TLS with a CA: telemetry flows over an encrypted session."""
    s = Scenario("tls", report, binary, runner)
    s.broker_up("tls")
    device = s.pump_up()
    s.subscribe("tls", cert=None, key=None)
    d = s.daemon_up(
        H.base_options(
            device,
            s.port,
            MqttUseTLS=True,
            MqttCaCertFile=H.CA,
            MqttClientID="ghm-it-tls-%d" % os.getpid(),
        )
    )
    try:
        if not s.check("handshake completes", d.wait_for_log("broker online"), d.log()[-400:]):
            return
        s.check("the session is encrypted", "tls" in d.log().lower())
        s.check(
            "telemetry arrives over TLS",
            s.sub.wait_for("%s/Main_Outlet_Temp" % BASE, timeout=30) == EXPECTED["Main_Outlet_Temp"],
        )
        s.check("broker logged a secure connection", "Secure" in s.broker.log() or "tls" in s.broker.log().lower())
        s.health()
    finally:
        s.close()


def scenario_mtls(report, binary, runner):
    """Mutual TLS: the broker demands a client certificate and gets one."""
    s = Scenario("mtls", report, binary, runner)
    s.broker_up("mtls")
    device = s.pump_up()
    s.subscribe("mtls", cert=H.CLIENT_CERT, key=H.CLIENT_KEY)
    d = s.daemon_up(
        H.base_options(
            device,
            s.port,
            MqttUseTLS=True,
            MqttCaCertFile=H.CA,
            MqttClientCertFile=H.CLIENT_CERT,
            MqttClientKeyFile=H.CLIENT_KEY,
            MqttClientID="ghm-it-mtls-%d" % os.getpid(),
        )
    )
    try:
        if not s.check("connects with a client certificate", d.wait_for_log("broker online"), d.log()[-400:]):
            return
        s.check(
            "and publishes through it",
            s.sub.wait_for("%s/Compressor_Freq" % BASE, timeout=30) == EXPECTED["Compressor_Freq"],
        )
        s.health()
    finally:
        s.close()


def scenario_tls_verify(report, binary, runner):
    """Fail closed: a peer whose name does not match the certificate is rejected."""
    s = Scenario("tls_verify", report, binary, runner)
    # The certificate is signed by the trusted CA but is issued to wrong.local,
    # while the daemon is dialling 127.0.0.1. Chain validity is not identity.
    s.broker_up("tls", cert=H.WRONG_CERT, key=H.WRONG_KEY)
    device = s.pump_up()
    # Plaintext on purpose: a client that trusts this CA would refuse the name just as the
    # daemon does, and the point is to watch the topic tree, not the handshake.
    s.subscribe("plain", wait=False)
    d = s.daemon_up(
        H.base_options(
            device,
            s.port,
            MqttUseTLS=True,
            MqttCaCertFile=H.CA,
            MqttClientID="ghm-it-verify-%d" % os.getpid(),
        )
    )
    try:
        rejected = s.wait(lambda: "broker not connected" in d.log(), 30)
        s.check("rejects a certificate with the wrong name", rejected, d.log()[-400:])
        s.check("never claims to be online", "broker online" not in d.log())
        # The subscriber above cannot connect (it speaks plaintext to a TLS listener), so it
        # would pass this check whether the daemon published or not. The broker's own log is
        # the witness that can: a refused handshake leaves no CONNACK and no PUBLISH.
        blog = s.broker.log()
        s.check(
            "publishes nothing, because the broker never accepted the session",
            "sent CONNACK" not in blog and "Received PUBLISH" not in blog,
            "broker: " + tail(blog),
        )
        s.check("and stays alive to retry", d.alive())
    finally:
        s.close()



def scenario_tls_dates(report, binary, runner):
    """A broker whose certificate is not valid *today*: refused, in both directions.

    `tls_verify` covers the name in the certificate; this covers the dates. Mbed TLS only
    compares them when the build defines MBEDTLS_HAVE_TIME_DATE, and without it an expired
    chain completes the handshake, so the scenario exists to fail when the config loses the
    define. Three phases, because a negative assertion needs an instrument that can read a
    positive: the last one serves the same CA and the same key material with a certificate
    inside its window, and the daemon connects.

    The future case is not academic. This device has no RTC, so at cold boot its clock reads
    1970 and every real certificate starts in the future; refusing then is the behaviour the
    roadmap asks for ("if trustworthy time is unavailable, do not establish TLS"), and the
    daemon's job is to keep polling the pump and retry rather than to relax.
    """
    # `says` is what the daemon has to name. "certificate validation failed" is the same
    # six ways (expiry, future start, unknown issuer, name mismatch, revocation, weak key),
    # so the scenario asserts the reason Mbed TLS actually raised, plus the clock it compared
    # against: on a board with no RTC, `not valid yet as of 1970-...` is the only thing that
    # distinguishes a missing NTP answer from a bogus certificate.
    phases = [
        ("expired", H.EXPIRED_CERT, H.EXPIRED_KEY, False, "expired as of "),
        ("future", H.FUTURE_CERT, H.FUTURE_KEY, False, "not valid yet as of "),
        # Control: same CA, same shape of certificate, window currently open.
        ("valid", H.DATES_VALID_CERT, H.DATES_VALID_KEY, True, ""),
    ]
    for label, cert, key, expect_online, says in phases:
        name = "tls_dates_%s" % label
        s = Scenario(name, report, binary, runner)
        s.broker_up("tls", cert=cert, key=key, ca=H.DATES_CA)
        device = s.pump_up()
        client_id = "ghm-it-dates-%s-%d" % (label, os.getpid())
        if expect_online:
            # Watching over TLS with this CA: a plain subscriber could not see the telemetry
            # even if the daemon published it, which would make the check vacuous.
            s.subscribe("tls", ca=H.DATES_CA)
        else:
            # No TLS client can watch this broker either: `mosquitto_sub` refuses an expired
            # certificate for the same reason the daemon does, so the subscriber is a
            # bystander here and the broker's own log is the witness.
            s.subscribe("tls", ca=H.DATES_CA, wait=False)
        queries_before = 0
        d = None
        try:
            d = s.daemon_up(
                H.base_options(
                    device,
                    s.port,
                    MqttUseTLS=True,
                    MqttCaCertFile=H.DATES_CA,
                    ReadInterval=1,
                    MqttClientID=client_id,
                )
            )
            online = d.wait_for_log("broker online", timeout=12 if expect_online else 2)
            if expect_online:
                s.check(
                    "%s: the control certificate is accepted" % label,
                    online,
                    "daemon: " + tail(d.log()),
                )
                s.check(
                    "%s: telemetry flows, so the checks above could have failed" % label,
                    s.sub.wait_for("%s/Main_Outlet_Temp" % BASE, timeout=20) is not None,
                )
                continue

            s.check("%s: never connects" % label, not online, "daemon: " + tail(d.log()))
            refused = s.wait(lambda: "certificate validation failed" in d.log(), 20)
            s.check("%s: names the certificate as the reason" % label, refused, "daemon: " + tail(d.log()))
            s.check(
                "%s: and says which fault, with the clock it used" % label,
                s.wait(lambda: says in d.log(), 5),
                "want %r | daemon: %s" % (says, tail(d.log())),
            )
            # The broker's record of the session, by client id rather than by absence of any
            # CONNACK: this is what proves nothing reached Home Assistant, and it holds even
            # if another client is connected. A plaintext fallback would appear here too, on
            # the same port the daemon was told is TLS.
            blog = s.broker.log()
            s.check(
                "%s: the broker accepted no session for it" % label,
                " as %s (" % client_id not in blog,
                "broker: " + tail(blog),
            )
            # Refusing the broker must not stop the pump being polled: the serial loop and
            # the network session are separate, and a device with a wrong clock still has to
            # report temperatures.
            if s.has_serial:
                queries_before = s.sim.queries
                polled = s.wait(lambda: s.sim.queries > queries_before + 1, 15)
                s.check(
                    "%s: the heat pump is still polled" % label,
                    polled,
                    "queries %d -> %d | %s" % (queries_before, s.sim.queries, s.diag()),
                )
            s.check("%s: stays alive to retry" % label, d.alive())
            # The invariant the whole TLS story rests on: a refusal is retried as TLS and
            # never quietly downgraded. The retry lines name the transport they attempted,
            # so a fallback to plaintext would show up as an online event on `tcp`.
            s.check(
                "%s: retries stay on TLS, never plaintext" % label,
                "broker not connected: tls" in d.log() and "online (tcp)" not in d.log(),
                "daemon: " + tail(d.log()),
            )
        finally:
            if d is not None:
                s.check("%s: exited cleanly" % label, d.stop() == 0, "exit code")
            s.close()

def scenario_tls_no_ca(report, binary, runner):
    """Fail closed the other way: TLS without a trust anchor must not dial out."""
    s = Scenario("tls_no_ca", report, binary, runner)
    s.broker_up("tls")
    device = s.pump_up()
    s.subscribe("plain", wait=False)
    d = s.daemon_up(
        H.base_options(device, s.port, MqttUseTLS=True, MqttClientID="ghm-it-noca-%d" % os.getpid())
    )
    try:
        refused = s.wait(lambda: d.proc.poll() is not None or "ca" in d.log().lower(), 15)
        s.check("refuses to start TLS with no CA", refused, d.log()[-300:])
        s.check("so the broker never sees a connection", "Secure" not in s.broker.log())
    finally:
        s.close()


def scenario_serial_faults(report, binary, runner):
    """A quiet or noisy pump: availability drops, framing resynchronises, recovery works."""
    s = Scenario("serial", report, binary, runner)
    s.broker_up("plain")
    device = s.pump_up()
    s.subscribe("plain")
    d = s.daemon_up(
        H.base_options(device, s.port, ReadInterval=1, MqttClientID="ghm-it-serial-%d" % os.getpid())
    )
    try:
        if not s.check("the pump is polled", d.wait_for_log("broker online") and s.sim.queries >= 1, "queries=%d" % s.sim.queries):
            return

        # Silence for longer than the stall timer: the link is lost and availability
        # has to say so, otherwise Home Assistant keeps a stale "online".
        s.sim.pause()
        s.check(
            "a silent pump takes availability offline",
            s.sub.wait_for(BASE + "/Status", lambda p: p == "offline", 30) is not None,
        )
        s.check("and the daemon reports the loss", s.wait(lambda: "serial link lost" in d.log(), 30))

        # Noise then a good frame: the framing must find the sync byte and decode.
        s.sim.junk(9)
        s.sim.resume({"Main_Inlet_Temp": 160, "Main_Outlet_Temp": 153})
        resync = s.sub.wait_for("%s/Main_Inlet_Temp" % BASE, lambda p: p == "32", 30) is not None
        s.check(
            "resynchronises past junk bytes",
            resync,
            "" if resync else s.diag(),
        )
        s.check("availability comes back", s.sub.wait_for(BASE + "/Status", lambda p: p == "online", 20) is not None)

        # A bad checksum is a discarded frame, not a decoded one.
        s.sim.garble(3)
        good_before = s.sim.frames_sent
        keeps = s.wait(lambda: s.sim.frames_sent > good_before + 3, 20)
        s.check("keeps running through bad checksums", keeps, "" if keeps else s.diag())
        s.check("and keeps polling", d.alive())

        # Half a frame must not be mistaken for telemetry.
        s.sim.truncate(2)
        s.check("survives a truncated frame", s.wait(lambda: s.sim.frames_sent > 0, 20) and d.alive())
        s.health()
    finally:
        s.close()


def scenario_config_errors(report, binary, runner):
    """Configuration mistakes are loud, and never silently insecure."""
    wd = H.workdir_for("config")
    port = H.free_port()
    binary = binary
    results = []

    missing = os.path.join(wd, "absent.toml")
    proc = _run(binary, [missing], wd, "missing", runner)
    out = _read(proc, wd, "missing")
    results.append(_record(report, "config", "a missing file is an error, not an empty config",
                           proc.returncode != 0 and "NotFound" in out, out[-200:]))

    bad = os.path.join(wd, "broken.toml")
    with open(bad, "w") as fh:
        fh.write('MqttServer="127.0.0.1"\nThisIsNotToml\n')
    proc = _run(binary, [bad], wd, "broken", runner)
    out = _read(proc, wd, "broken")
    results.append(_record(report, "config", "a malformed line stops the daemon",
                           proc.returncode != 0 and "2" in out, out[-200:]))

    unknown = os.path.join(wd, "unknown.toml")
    with open(unknown, "w") as fh:
        fh.write('MqttServer="127.0.0.1"\nNoSuchOption=1\n')
    proc = _run(binary, [unknown], wd, "unknown", runner)
    out = _read(proc, wd, "unknown")
    results.append(_record(report, "config", "an unknown key is reported",
                           "unknown config option: NoSuchOption" in out, out[-200:]))
    if proc.returncode is None:
        proc.kill()


def _run(binary, args, wd, name, runner):
    log = open(os.path.join(wd, "%s.out" % name), "w")
    proc = subprocess_run([binary] + args, log, runner)
    try:
        proc.wait(timeout=15)
    except Exception:
        pass
    log.close()
    return proc


def subprocess_run(argv, log, runner):
    import subprocess

    return subprocess.Popen(list(runner) + argv, stdout=log, stderr=subprocess.STDOUT)


def _read(proc, wd, name):
    with open(os.path.join(wd, "%s.out" % name), "r", errors="replace") as fh:
        return fh.read()


def tail(text, limit=320):
    """The last lines of a log, folded onto one line. When a serial assertion fails the
    reason is in what the daemon said about the port, and the job output is where a
    failure on someone else's machine gets read."""
    return " ".join(text.strip().splitlines()[-6:])[-limit:]


def _record(report, group, label, passed, detail=""):
    c = H.Check("%s: %s" % (group, label), report)
    if passed:
        c.ok(detail)
    else:
        c.fail(detail or "condition not met")
    return passed


SCENARIOS = {
    "plain": scenario_plain,
    "readonly": scenario_readonly,
    "tls": scenario_tls,
    "mtls": scenario_mtls,
    "tls_verify": scenario_tls_verify,
    "tls_dates": scenario_tls_dates,
    "tls_no_ca": scenario_tls_no_ca,
    "serial": scenario_serial_faults,
    "config": scenario_config_errors,
}


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--binary", default=H.DEFAULT_BINARY)
    ap.add_argument("--runner", default="", help="prefix for the binary, e.g. a qemu path")
    ap.add_argument("--only", default=",".join(SCENARIOS), help="comma-separated scenario names")
    ap.add_argument(
        "--keep",
        action="store_true",
        help="keep the scenario logs even when everything passed",
    )
    args = ap.parse_args()

    if not os.path.exists(args.binary):
        print("no daemon binary at %s (run: zig build)" % args.binary)
        return 2
    runner = args.runner.split() if args.runner else []

    report = H.Report()
    for name in [n.strip() for n in args.only.split(",") if n.strip()]:
        fn = SCENARIOS.get(name)
        if fn is None:
            print("unknown scenario: %s" % name)
            return 2
        print("\n== %s" % name, flush=True)
        fn(report, args.binary, runner)

    report.summary()
    if report.failures:
        print("  logs: %s" % H.SCRATCH)
    elif not args.keep:
        H.purge_scratch()
    return 1 if report.failures else 0


if __name__ == "__main__":
    sys.exit(main())
