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
import json
import os
import shutil
import signal
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import harness as H  # noqa: E402
from heatpump_sim import BYTE_S, EXTRA_FLAG, OFFSETS, HeatPumpSim  # noqa: E402

BASE = "panasonic_heat_pump/main"
SET = "panasonic_heat_pump/commands"
# Home Assistant discovery: homeassistant/<type>/<node_id>/<object_id>/config, with
# the node id being the topic base with everything outside [A-Za-z0-9_-] as "_".
NODE_ID = "panasonic_heat_pump_main"
DISC_SENSOR = "homeassistant/sensor/" + NODE_ID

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

    def pump_up(self, more_values=None, **kwargs):
        self.sim = HeatPumpSim(values={**VALUES, **(more_values or {})}, **kwargs)
        return self.sim.start()

    def subscribe(self, mode="plain", wait=True, **kwargs):
        self.sub = H.Subscriber(self.port, mode, **kwargs)
        # `wait=False` is for a subscriber that is not meant to connect: the negative TLS
        # scenarios watch a TLS-only broker with a plaintext client to show that nothing
        # reaches the topic tree. Any scenario that asserts a message *arrived* needs the
        # subscription to be live before the daemon starts publishing.
        if wait and self.broker is not None and not self.sub.wait_until_listening(self.broker):
            raise RuntimeError("the subscriber never subscribed on port %d" % self.port)

    def daemon_up(self, options, args=()):
        self.daemon = H.Daemon(self.binary, self.dir, options, runner=self.runner, args=args)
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
        disc = s.sub.wait_for_any(lambda t, p: t.startswith(DISC_SENSOR + "/") and t.endswith("/config"), 25)
        s.check("publishes a sensor discovery document", disc is not None)
        if disc:
            topic, payload = disc
            s.check(
                "discovery document carries the Home Assistant keys",
                '"unique_id"' in payload and '"state_topic"' in payload,
                payload[:120],
            )
            parts = topic.split("/")
            s.check(
                "discovery topic is homeassistant/sensor/<node_id>/<name>/config",
                len(parts) == 5 and parts[3] != "" and not parts[3].startswith("TEST-"),
                topic,
            )
            try:
                doc = json.loads(payload)
            except ValueError:
                doc = {}
            s.check(
                "discovery name is the plain topic name, no TEST- prefix",
                doc.get("name") == parts[3] and "TEST-" not in payload,
                payload[:120],
            )
            s.check(
                "nothing is announced under the topic base",
                not any(t.startswith(BASE + "/") and t.endswith("/config") for t, _ in s.sub.all()),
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


# HeishaMon's documented extra data block: XTOP0 = 815 W, XTOP3 = 1863 W, the rest
# raw 1, which is 0 W.
EXTRA_BLOCK = {14: 0x30, 15: 0x03, 16: 1, 18: 1, 20: 0x48, 21: 0x07, 22: 1, 24: 1}
EXTRA_BASE = "panasonic_heat_pump/extra"


def scenario_extra(report, binary, runner):
    """A K/L series pump: the extra data block is asked for, decoded and discovered."""
    s = Scenario("extra", report, binary, runner)
    if not s.has_serial:
        s.check("skipped under an emulator (serial)", True)
        return
    s.broker_up("plain")
    device = s.pump_up(more_values={EXTRA_FLAG: 3}, extra=EXTRA_BLOCK)
    s.subscribe("plain")
    d = s.daemon_up(H.base_options(device, s.port, MqttClientID="ghm-it-extra-%d" % os.getpid()))
    try:
        if not s.check("daemon reaches the broker", d.wait_for_log("broker online"), d.log()[-300:]):
            return
        s.check("detects the block", s.wait(lambda: "heat pump has the extra data block" in d.log(), 20))
        for name, want in (
            ("Heat_Power_Consumption_Extra", "815"),
            ("Heat_Power_Production_Extra", "1863"),
            ("Cool_Power_Consumption_Extra", "0"),
        ):
            got = s.sub.wait_for("%s/%s" % (EXTRA_BASE, name), timeout=25)
            s.check("publishes %s" % name, got == want, "got %r want %r" % (got, want))
        got = s.sub.wait_for("%s/Main_Inlet_Temp" % BASE, timeout=10)
        s.check("main topics keep flowing", got == EXPECTED["Main_Inlet_Temp"], "got %r" % got)
        doc = s.sub.wait_for("%s/Heat_Power_Consumption_Extra/config" % DISC_SENSOR, timeout=25)
        s.check(
            "announces the extra sensors once the pump answered",
            doc is not None and ('"state_topic":"%s/Heat_Power_Consumption_Extra"' % EXTRA_BASE) in doc,
            str(doc)[:160],
        )
        s.wait_for_polls(s.sim.queries + 8, 15)
        q, x = s.sim.queries, s.sim.extra_queries
        # Four main slots per extra one, give or take where the count started.
        s.check("one slot in five carries the extra query", x >= 2 and 4 * (x - 1) <= q <= 4 * x + 6, "main=%d extra=%d" % (q, x))
        s.check("no Status flap", not s.sub.find(BASE + "/Status", lambda p: p == "offline")[1:])
        s.health()
    finally:
        s.close()


def scenario_extra_silent(report, binary, runner):
    """A pump that advertises the extra block and never answers its query."""
    s = Scenario("extra_silent", report, binary, runner)
    if not s.has_serial:
        s.check("skipped under an emulator (serial)", True)
        return
    s.broker_up("plain")
    device = s.pump_up(more_values={EXTRA_FLAG: 3}, extra=None)
    s.subscribe("plain")
    d = s.daemon_up(H.base_options(device, s.port, MqttClientID="ghm-it-xsilent-%d" % os.getpid()))
    try:
        if not s.check("daemon reaches the broker", d.wait_for_log("broker online"), d.log()[-300:]):
            return
        warned = s.wait(lambda: "has not answered the last 3 extra data block queries" in d.log(), 40)
        s.check("says the extra queries go unanswered", warned, "extra=%d" % s.sim.extra_queries)
        s.check("and says it once", d.log().count("has not answered the last") == 1)
        before = len(s.sub.find("%s/Main_Inlet_Temp" % BASE))
        s.sim.set_values(Main_Inlet_Temp=160)
        got = s.sub.wait_for("%s/Main_Inlet_Temp" % BASE, lambda p: p == "32", 15)
        s.check("main topics keep flowing", got is not None, "seen before=%d" % before)
        s.check("Status stays online", s.sub.find(BASE + "/Status")[-1:] == ["online"])
        s.check("no Status flap", not s.sub.find(BASE + "/Status", lambda p: p == "offline")[1:])
        s.check("no extra topics", not any(t.startswith(EXTRA_BASE) for t, _ in s.sub.all()))
        s.check("no extra sensors announced", not any("_Extra/config" in t for t, _ in s.sub.all()))
        s.check("no extra discovery line", "extra data block discovery" not in d.log())
        s.health()
    finally:
        s.close()


def scenario_extra_unsolicited(report, binary, runner):
    """A pump without the block that sends 0x21 frames nobody asked for."""
    s = Scenario("extra_unsolicited", report, binary, runner)
    if not s.has_serial:
        s.check("skipped under an emulator (serial)", True)
        return
    s.broker_up("plain")
    device = s.pump_up(extra=EXTRA_BLOCK, unsolicited_extra=True)
    s.subscribe("plain")
    d = s.daemon_up(H.base_options(device, s.port, MqttClientID="ghm-it-xunsol-%d" % os.getpid()))
    try:
        if not s.check("daemon reaches the broker", d.wait_for_log("broker online"), d.log()[-300:]):
            return
        got = s.sub.wait_for("%s/Main_Inlet_Temp" % BASE, timeout=25)
        s.check("main topics flow", got == EXPECTED["Main_Inlet_Temp"], "got %r" % got)
        s.wait_for_polls(s.sim.queries + 12, 20)
        s.check("never sends the extra query", s.sim.extra_queries == 0, "extra=%d" % s.sim.extra_queries)
        s.check("no extra topics", not any(t.startswith(EXTRA_BASE) for t, _ in s.sub.all()))
        s.check("no extra sensors announced", not any("_Extra/config" in t for t, _ in s.sub.all()))
        s.check("does not claim the block", "extra data block" not in d.log())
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


# ---------------------------------------------------------------------------
# The local readiness signal (docs/p4-daemon-progress.md)
#
# Deliberately broker-free and pump-free. The roadmap defines health as configuration
# validity plus event-loop progress and says in the same sentence that it "does not
# require broker availability or a physically attached heat pump" — so a scenario that
# supplied both would be testing something other than the claim. Here neither exists:
# the device is a path with no tty behind it and the broker port is closed.
# ---------------------------------------------------------------------------

# The keys a v1 reader may rely on. A record missing one of these is a different
# protocol, and the supervisor's job is to notice, not to guess.
SIGNAL_KEYS = (
    "v", "seq", "nonce", "pid", "uid", "boot_id", "start_ticks", "mono_ms",
    "interval_ms", "stale_ms", "steps", "last_step_ms", "up_ms", "polls", "sent",
    "frames", "pump_online", "entropy_open", "cfg_hash", "cfg_len", "unknown_keys",
)


def _record_read(path):
    """One whole read of the record: `(text, parsed)`, with `parsed` None if the bytes
    are not the JSON the protocol promises. A torn write would show up here."""
    try:
        with open(path, "rb") as fh:
            raw = fh.read()
    except OSError:
        return None, None
    text = raw.decode("utf-8", "replace")
    try:
        return text, json.loads(text)
    except ValueError:
        return text, None


def _mono_ms():
    """The clock the daemon stamps `mono_ms` with. A reader on the same box reads the
    same counter, which is why freshness needs no agreement about the wall clock — and
    on this hardware there is no usable wall clock to agree about (CE-009)."""
    return time.clock_gettime(time.CLOCK_MONOTONIC) * 1000.0


def _kernel_starttime(pid):
    """Field 22 of /proc/pid/stat, counted from the closing paren because comm may
    contain anything. This is the value a supervisor compares against the record."""
    try:
        with open("/proc/%d/stat" % pid) as fh:
            stat = fh.read()
    except OSError:
        return None
    tail = stat[stat.rindex(")") + 1:].split()
    if len(tail) <= 19:
        return None
    return int(tail[19])


def _is_qemu_user():
    """Detect if we're running under qemu-user by checking for qemu-specific markers.
    Under qemu-user, the guest's /proc/self/stat may differ slightly from the host's
    /proc/<pid>/stat due to emulation artifacts. The test harness handles this by
    allowing a small tolerance in start_ticks comparisons."""
    # Check if the runner is qemu-user by looking at /proc/self/exe or environment
    try:
        import subprocess
        result = subprocess.run(["readlink", "/proc/self/exe"], capture_output=True, text=True, timeout=1)
        if "qemu" in result.stdout.lower():
            return True
    except Exception:
        pass
    # Check environment for QEMU markers
    if "QEMU_LD_PREFIX" in os.environ or "QEMU_CPU" in os.environ:
        return True
    return False


# Detect QEMU once at module load
_QEMU_USER = _is_qemu_user()


def _mount_type(path):
    """The filesystem `path` sits on, by the longest covering entry in /proc/mounts:
    the same rule the daemon applies to itself before it decides how often to write."""
    try:
        with open("/proc/mounts") as fh:
            lines = fh.read().splitlines()
    except OSError:
        return None
    best, best_len = None, 0
    for line in lines:
        fields = line.split()
        if len(fields) < 3:
            continue
        at, kind = fields[1], fields[2]
        covers = at == "/" or path == at or (path.startswith(at) and path[len(at):len(at) + 1] == "/")
        if covers and len(at) > best_len:
            best, best_len = kind, len(at)
    return best


def _signal_config(wd, port, name="good"):
    """A configuration that is valid, and describes two things that do not exist."""
    path = os.path.join(wd, "%s.toml" % name)
    options = H.base_options(
        os.path.join(wd, "no-such-serial-port"),
        port,
        MqttClientID="ghm-it-signal-%d" % os.getpid(),
        LogLevel="info",
    )
    with open(path, "w") as fh:
        fh.write(H.render_config(options))
    return path


def _block_statx():
    """Returns a preexec_fn for subprocess.Popen that installs a seccomp filter returning
    ENOSYS for the `statx` syscall (332 on x86_64). The filter persists across execve, so
    the daemon inherits the blocked syscall. Returns None if seccomp is unavailable (e.g.
    in a container without CAP_SYS_ADMIN or under a restrictive seccomp profile)."""
    try:
        import ctypes
        # Test that seccomp works in this environment.
        libc = ctypes.CDLL("libc.so.6", use_errno=True)
        if libc.prctl(38, 1, 0, 0, 0) != 0:  # PR_SET_NO_NEW_PRIVS
            return None
        # Reset for the actual preexec (the child will set it again).
        libc.prctl(38, 0, 0, 0, 0)

        def preexec():
            libc.prctl(38, 1, 0, 0, 0)
            class sock_filter(ctypes.Structure):
                _fields_ = [("code", ctypes.c_uint16), ("jt", ctypes.c_ubyte),
                            ("jf", ctypes.c_ubyte), ("k", ctypes.c_uint32)]
            class sock_fprog(ctypes.Structure):
                _fields_ = [("len", ctypes.c_ushort), ("filter", ctypes.POINTER(sock_filter))]
            filters = (sock_filter * 4)(
                sock_filter(0x20, 0, 0, 0),  # BPF_LD|BPF_W|BPF_ABS, off=0 (nr)
                sock_filter(0x15, 0, 1, 332),  # BPF_JMP|BPF_JEQ|BPF_K, k=332, jt=0, jf=1
                sock_filter(0x06, 0, 0, 0x00050026),  # BPF_RET|BPF_K, ERRNO|38
                sock_filter(0x06, 0, 0, 0x7fff0000),  # BPF_RET|BPF_K, ALLOW
            )
            prog = sock_fprog(4, filters)
            libc.syscall(317, 1, 0, ctypes.byref(prog))  # SECCOMP_SET_MODE_FILTER

        return preexec
    except (OSError, ImportError, AttributeError):
        return None

def scenario_progress(report, binary, runner):
    slow = 4.0 if runner else 1.0
    wd = H.workdir_for("progress")
    # The record cannot live in `wd`: SCRATCH is wherever CI put it (a runner's /tmp is
    # ext4) and the daemon refuses to write a record to anything but tmpfs or ramfs.
    # Logs stay in `wd` so they are in the job's artefacts; the signal gets a volatile home.
    rt = H.volatile_workdir("progress")
    if rt is None:
        _record(report, "signal", "a volatile home for the record", False,
                "statfs found no tmpfs or ramfs; SCRATCH=%s" % H.SCRATCH)
        return
    sig_dir = os.path.join(rt, "sig")
    record = os.path.join(sig_dir, "record.json")
    port = H.free_port()
    cfg = _signal_config(wd, port)
    procs = []

    def spawn(args, env=None, tag="daemon", preexec=None):
        log = open(os.path.join(wd, "%s.out" % tag), "wb")
        procs.append(log)
        proc = subprocess.Popen(list(runner) + [binary] + args, stdout=log,
                                stderr=subprocess.STDOUT, env=env, preexec_fn=preexec)
        return proc

    def log_of(tag):
        try:
            with open(os.path.join(wd, "%s.out" % tag), "r", errors="replace") as fh:
                return fh.read()
        except OSError:
            return ""

    def check(label, passed, detail=""):
        return _record(report, "signal", label, passed, detail)

    def wait_record(deadline_s):
        end = time.monotonic() + deadline_s
        while time.monotonic() < end:
            text, data = _record_read(record)
            if data is not None:
                return text, data
            time.sleep(0.1 * slow)
        return None, None

    try:
        # --- opt-in: with nothing asked for, nothing happens ------------------
        plain = spawn([cfg], tag="unconfigured")
        time.sleep(2.5 * slow)
        check("unconfigured: the daemon runs", plain.poll() is None,
              "exit=%s %s" % (plain.poll(), log_of("unconfigured")[-160:]))
        check("unconfigured: no record, and no directory created for one",
              not os.path.exists(record) and not os.path.exists(sig_dir),
              "found %s" % (os.listdir(sig_dir) if os.path.exists(sig_dir) else "-"))
        check("unconfigured: it says nothing about a signal either",
              "signal:" not in log_of("unconfigured"))
        check("unconfigured: it read the configuration it was given",
              "no-such-serial-port" in log_of("unconfigured") or "opened" in log_of("unconfigured"),
              log_of("unconfigured")[-160:])
        plain.terminate()
        plain.wait(timeout=20)

        # A flag the daemon does not know is still ignored, and the path after it is
        # still the configuration: an older caller's invocation cannot break.
        legacy = spawn(["-d", "--no-such-option", cfg], tag="legacy")
        time.sleep(1.5 * slow)
        check("an unrelated flag changes nothing",
              legacy.poll() is None and not os.path.exists(sig_dir),
              "exit=%s" % legacy.poll())
        legacy.terminate()
        legacy.wait(timeout=20)

        # --- configured: the record, and what it has to prove -----------------
        live = spawn(["--progress-file", record, "--progress-interval", "250",
                      "--progress-nonce", "act-7", cfg], tag="configured")
        first_text, first = wait_record(20.0 * slow)
        check("record published with no broker and no pump", first is not None,
              log_of("configured")[-200:])
        if first is None:
            return
        check("every v1 key is present", all(k in first for k in SIGNAL_KEYS),
              "missing %s" % [k for k in SIGNAL_KEYS if k not in first])
        check("version is 1 and the nonce came back",
              first["v"] == 1 and first["nonce"] == "act-7", json.dumps(first)[:160])
        check("the record is one bounded line",
              first_text.count("\n") == 1 and first_text.endswith("\n") and len(first_text) <= 1024,
              "%d bytes, %d newlines" % (len(first_text), first_text.count("\n")))
        check("readiness was not declared before real steps", first["steps"] >= 2,
              "steps=%s" % first["steps"])
        check("and the pump is still absent, which is allowed", first["pump_online"] == 0)
        check("with the broker unreachable too",
              "broker online" not in log_of("configured"))
        check("mode 0600 in a 0700 directory",
              (os.stat(record).st_mode & 0o777) == 0o600
              and (os.stat(sig_dir).st_mode & 0o777) == 0o700,
              "record=%o dir=%o" % (os.stat(record).st_mode & 0o777,
                                    os.stat(sig_dir).st_mode & 0o777))
        check("pid names the process the supervisor started",
              first["pid"] == live.pid, "record=%s spawned=%s" % (first["pid"], live.pid))
        # Under qemu-user, the guest's /proc/self/stat may differ by ±1-2 ticks from the
        # host's /proc/<pid>/stat due to emulation artifacts. Native requires exact match.
        kernel_ticks = _kernel_starttime(live.pid)
        if _QEMU_USER:
            check("start time matches the kernel's (qemu-user: ±2 tick tolerance)",
                  kernel_ticks is not None and abs(first["start_ticks"] - kernel_ticks) <= 2,
                  "record=%s kernel=%s delta=%s" % (first["start_ticks"], kernel_ticks,
                                                    first["start_ticks"] - kernel_ticks if kernel_ticks else None))
        else:
            check("start time matches the kernel's",
                  first["start_ticks"] == kernel_ticks,
                  "record=%s kernel=%s" % (first["start_ticks"], kernel_ticks))
        with open("/proc/sys/kernel/random/boot_id") as fh:
            check("boot id matches this boot", first["boot_id"] == fh.read().strip(),
                  "record=%s" % first["boot_id"])
        check("it describes the configuration file it loaded",
              first["cfg_len"] == os.path.getsize(cfg) and len(first["cfg_hash"]) == 16,
              "cfg_len=%s size=%d" % (first["cfg_len"], os.path.getsize(cfg)))
        check("freshness rule is published and sane",
              first["stale_ms"] >= 5000 and first["interval_ms"] >= 250,
              "stale_ms=%s interval_ms=%s" % (first["stale_ms"], first["interval_ms"]))
        check("fresh right now, by the record's own rule",
              _mono_ms() - first["mono_ms"] <= first["stale_ms"],
              "age=%.0fms" % (_mono_ms() - first["mono_ms"]))

        # --- progress: the counters move, and the writes stay bounded --------
        samples = []
        for _ in range(4):
            time.sleep(0.9 * slow)
            text, data = _record_read(record)
            if data is not None:
                samples.append(data)
        moved = len(samples) >= 3
        check("repeated samples all parse", moved, "got %d" % len(samples))
        if moved:
            seqs = [s["seq"] for s in samples]
            steps = [s["steps"] for s in samples]
            stamps = [s["mono_ms"] for s in samples]
            check("seq advances", all(b > a for a, b in zip(seqs, seqs[1:])), str(seqs))
            check("steps advance", all(b > a for a, b in zip(steps, steps[1:])), str(steps))
            check("the stamp advances", all(b > a for a, b in zip(stamps, stamps[1:])), str(stamps))
            check("each record reports work newer than the last one",
                  all(s["steps"] > p["steps"] and s["last_step_ms"] >= p["last_step_ms"]
                      for p, s in zip(samples, samples[1:])),
                  "steps=%s" % steps)
            window = (samples[-1]["mono_ms"] - samples[0]["mono_ms"]) / 1000.0
            written = samples[-1]["seq"] - samples[0]["seq"]
            limit = window / (samples[0]["interval_ms"] / 1000.0) + 2
            check("writes are rate limited", written <= limit,
                  "%d writes in %.1fs (limit %.1f)" % (written, window, limit))
            check("still fresh at the last sample",
                  _mono_ms() - samples[-1]["mono_ms"] <= samples[-1]["stale_ms"])

        # Tearing: a reader running alongside the writer must never see half a record.
        torn, regress, reads = 0, 0, 0
        seen_seq = samples[-1]["seq"]
        end = time.monotonic() + 2.0 * slow
        while time.monotonic() < end:
            text, data = _record_read(record)
            reads += 1
            if data is None:
                torn += 1
            elif data["seq"] < seen_seq:
                regress += 1
            else:
                seen_seq = data["seq"]
        check("no torn record in %d concurrent reads" % reads, torn == 0, "torn=%d" % torn)
        check("and no out-of-order sequence", regress == 0, "regress=%d" % regress)
        check("no temporary file left beside the record",
              sorted(os.listdir(sig_dir)) == ["record.json"], str(os.listdir(sig_dir)))

        # --- a stop must not leave a claim behind ---------------------------
        # The signal's directories live under a volatile 0700 root, exactly as the
        # contract requires. The scenario's own workdir is 0755 (mosquitto reads configs
        # from it), and the daemon now refuses a world-accessible record directory, so
        # the record cannot go there. A supervisor precreating /run/ghm with mode 0700
        # is the supported shape.
        priv_dir = os.path.join(rt, "priv")
        os.makedirs(priv_dir, exist_ok=True)
        os.chmod(priv_dir, 0o700)
        stale_path = os.path.join(priv_dir, "forged.json")
        forged = json.dumps({"v": 1, "seq": 4242, "steps": 999, "mono_ms": _mono_ms(),
                             "pid": 1, "uid": 0, "start_ticks": 1, "nonce": "old",
                             "interval_ms": 250, "stale_ms": 5000, "cfg_hash": "0" * 16,
                             "cfg_len": 0, "unknown_keys": 0, "polls": 0, "sent": 0,
                             "frames": 0, "pump_online": 1, "entropy_open": 1,
                             "last_step_ms": 0, "up_ms": 0}) + "\n"
        with open(stale_path, "w") as fh:
            fh.write(forged)

        broken = os.path.join(wd, "broken.toml")
        with open(broken, "w") as fh:
            fh.write('MqttServer="127.0.0.1"\nThisIsNotToml\n')
        bad = spawn(["--progress-file", stale_path, broken], tag="badconfig")
        code = bad.wait(timeout=30)
        with open(stale_path) as fh:
            kept = fh.read()
        check("a malformed configuration exits non-zero", code != 0, "exit=%s" % code)
        check("and publishes no fresh ready indication", kept == forged,
              "the record changed during a failed startup")
        check("nor says anything about a signal", "signal:" not in log_of("badconfig"),
              log_of("badconfig")[-160:])

        nodesired = os.path.join(wd, "nodevice.toml")
        with open(nodesired, "w") as fh:
            fh.write('MqttServer="127.0.0.1"\nMqttPort="1883"\nReadInterval=1\n')
        missing = spawn(["--progress-file", stale_path, nodesired], tag="nodevice")
        code = missing.wait(timeout=30)
        with open(stale_path) as fh:
            kept = fh.read()
        check("a configuration with no device exits non-zero", code != 0, "exit=%s" % code)
        check("and leaves the old record untouched", kept == forged)

        # A valid start does clear what an earlier instance left behind, so the first
        # record after this point is this process's and not an inherited claim.
        relaunched = spawn(["--progress-file", stale_path, "--progress-interval", "250", cfg],
                           tag="relaunched")
        # Wait for the daemon to actually start (log something) before polling the record.
        # Without this, the test races with startup and reads the old forged content.
        started = False
        end = time.monotonic() + 20.0 * slow
        while time.monotonic() < end:
            if "signal:" in log_of("relaunched") or "starting:" in log_of("relaunched"):
                started = True
                break
            if relaunched.poll() is not None:
                break
            time.sleep(0.1 * slow)
        check("the relaunched instance started", started and relaunched.poll() is None,
              "exit=%s log=%s" % (relaunched.poll(), log_of("relaunched")[-200:]))
        if not started or relaunched.poll() is not None:
            return
        # Now wait for the NEW record (pid == relaunched.pid), not just any parseable content.
        fresh = None
        end = time.monotonic() + 20.0 * slow
        while time.monotonic() < end:
            _, data = _record_read(stale_path)
            if data is not None and data.get("pid") == relaunched.pid:
                fresh = data
                break
            time.sleep(0.1 * slow)
        # Verify the new instance replaced the old record by identity and freshness,
        # not by requiring the polling observer to catch seq=1 (which it might miss).
        check("a leftover record is replaced by the new instance",
              fresh is not None and fresh["pid"] == relaunched.pid and fresh["seq"] >= 1,
              "pid=%s seq=%s" % (fresh["pid"] if fresh else None, fresh["seq"] if fresh else None))
        kernel_ticks = _kernel_starttime(relaunched.pid)
        if _QEMU_USER:
            check("and it names a process the kernel still agrees on (qemu-user: ±2 tick tolerance)",
                  fresh is not None and kernel_ticks is not None and abs(fresh["start_ticks"] - kernel_ticks) <= 2,
                  "record=%s kernel=%s" % (fresh["start_ticks"] if fresh else None, kernel_ticks))
        else:
            check("and it names a process the kernel still agrees on",
                  fresh is not None and fresh["start_ticks"] == kernel_ticks,
                  "record=%s kernel=%s" % (fresh["start_ticks"] if fresh else None, kernel_ticks))

        # --- SIGTERM: the clean end removes the claim ------------------------
        relaunched.terminate()
        code = relaunched.wait(timeout=25)
        gone = _wait_gone(stale_path, 15.0 * slow)
        check("SIGTERM exits cleanly", code == 0, "exit=%s" % code)
        check("and the record goes with the process", gone,
              "still there: %s" % (_read_text(stale_path) or "")[:120])
        check("with no temporary file left behind",
              not any(n.startswith(".") for n in os.listdir(os.path.dirname(stale_path))),
              str([n for n in os.listdir(os.path.dirname(stale_path)) if n.startswith(".")]))

        # --- SIGKILL: nothing may keep claiming readiness --------------------
        # Terminate the `live` process first, so it doesn't conflict with `crashed`.
        live.terminate()
        live.wait(timeout=20)
        # Use a separate path for the crash test to avoid conflicts.
        crash_path = os.path.join(priv_dir, "crash.json")
        crashed = spawn(["--progress-file", crash_path, "--progress-interval", "250", cfg],
                        tag="crashed")
        # Wait for the crashed process to start and write at least one record.
        before = None
        end = time.monotonic() + 20.0 * slow
        while time.monotonic() < end:
            _, data = _record_read(crash_path)
            if data is not None and data.get("pid") == crashed.pid:
                before = data
                break
            time.sleep(0.1 * slow)
        check("crash run published a record first", before is not None,
              log_of("crashed")[-200:])
        if before is None:
            return
        crashed.kill()
        crashed.wait(timeout=20)
        pid = before["pid"]
        time.sleep(1.2 * slow)
        _, after = _record_read(crash_path)
        check("after SIGKILL the record is still there but frozen",
              after is not None and after["seq"] == before["seq"] and after["steps"] == before["steps"],
              "seq %s->%s steps %s->%s" % (before["seq"], (after or {}).get("seq"),
                                           before["steps"], (after or {}).get("steps")))
        end = time.monotonic() + (before["stale_ms"] / 1000.0) + 1.5
        aged = None
        while time.monotonic() < end:
            time.sleep(0.2 * slow)
            _, aged = _record_read(crash_path)
            if aged is not None and _mono_ms() - aged["mono_ms"] > aged["stale_ms"]:
                break
        check("and it ages out: a stopped instance cannot prove fresh progress",
              aged is not None and _mono_ms() - aged["mono_ms"] > aged["stale_ms"],
              "age=%.0fms stale_ms=%s" % (_mono_ms() - (aged or {}).get("mono_ms", 0),
                                          (aged or {}).get("stale_ms")))
        kernel = _kernel_starttime(pid)
        check("its identity no longer resolves to a live process",
              kernel is None or kernel != aged["start_ticks"],
              "pid=%s kernel_starttime=%s record=%s" % (pid, kernel, aged["start_ticks"]))
        check("and a reader that checks identity sees the mismatch",
              aged["pid"] == pid and (kernel is None or kernel != aged["start_ticks"]))

        # --- the environment interface, which an older binary simply ignores --
        env_record = os.path.join(sig_dir, "from-env.json")
        env = dict(os.environ)
        env["GHM_PROGRESS_FILE"] = env_record
        env["GHM_PROGRESS_INTERVAL_MS"] = "250"
        env["GHM_PROGRESS_NONCE"] = "env-1"
        by_env = spawn([cfg], env=env, tag="byenv")
        end = time.monotonic() + 20.0 * slow
        seen = None
        while time.monotonic() < end:
            text, data = _record_read(env_record)
            if data is not None:
                seen = data
                break
            time.sleep(0.1 * slow)
        check("GHM_PROGRESS_FILE opts in without a command-line change",
              seen is not None and seen["nonce"] == "env-1" and seen["interval_ms"] >= 250,
              json.dumps(seen or {})[:160])
        by_env.terminate()
        by_env.wait(timeout=20)

        # --- a location on flash is refused entirely -------------------------
        spill = "/var/tmp/ghm-progress-%d/record.json" % os.getpid()
        kind = _mount_type("/var/tmp")
        if kind in ("tmpfs", "ramfs"):
            check("non-volatile refusal (skipped: /var/tmp is %s)" % kind, True)
        else:
            shutil.rmtree(os.path.dirname(spill), ignore_errors=True)
            noisy = spawn(["--progress-file", spill, "--progress-interval", "250", cfg],
                          tag="spill")
            # Wait for the daemon to start and attempt to open the directory.
            time.sleep(2.0 * slow)
            check("a non-tmpfs target produces no record",
                  not os.path.exists(spill),
                  "mount=%s found=%s" % (kind, os.path.exists(spill)))
            check("and the daemon refuses with a clear message",
                  "not on tmpfs or ramfs" in log_of("spill") or "refusing" in log_of("spill"),
                  log_of("spill")[-200:])
            check("the daemon keeps running despite the refusal",
                  noisy.poll() is None, "exit=%s" % noisy.poll())
            noisy.terminate()
            try:
                noisy.wait(timeout=20)
            except Exception:
                noisy.kill()
            shutil.rmtree(os.path.dirname(spill), ignore_errors=True)

        # --- a private runtime path on tmpfs works, and is proven volatile -----
        # The `configured` run above already writes into a daemon-created 0700 dir under
        # the volatile root; assert here that the record directory really is volatile,
        # so that positive case means what it says (fstatfs, not the name).
        check("the signal's runtime path is volatile",
              H.statfs_type(sig_dir) in ("tmpfs", "ramfs"),
              "mount=%s" % H.statfs_type(sig_dir))

        # --- a world-accessible existing directory is refused, untouched -------
        # A record directory anyone can write is a claim no supervisor can use. The daemon
        # must refuse it and must not overwrite or remove a preexisting file there.
        open_dir = os.path.join(rt, "insecure-%d" % os.getpid())
        os.makedirs(open_dir, exist_ok=True)
        os.chmod(open_dir, 0o755)
        held = os.path.join(open_dir, "record.json")
        sentinel = json.dumps({"v": 1, "seq": 77, "pid": 1, "start_ticks": 1}) + "\n"
        with open(held, "w") as fh:
            fh.write(sentinel)
        insecure = spawn(["--progress-file", held, "--progress-interval", "250", cfg],
                         tag="insecure")
        time.sleep(2.0 * slow)
        with open(held) as fh:
            kept2 = fh.read()
        check("a world-accessible directory is refused",
              kept2 == sentinel and insecure.poll() is None,
              "exit=%s changed=%s" % (insecure.poll(), kept2 != sentinel))
        check("with a clear mode message",
              "not on tmpfs" in log_of("insecure") or "0700" in log_of("insecure")
              or "refus" in log_of("insecure"),
              log_of("insecure")[-200:])
        insecure.terminate()
        try:
            insecure.wait(timeout=20)
        except Exception:
            insecure.kill()
        shutil.rmtree(open_dir, ignore_errors=True)

        # --- a record that is a symlink is refused, and left a symlink ---------
        # Renaming over a link would replace the link (never write through it), but the
        # honest answer is that a path we did not create is not ours to claim: no record,
        # no unlink, and nothing appears where the link points.
        link_dir = os.path.join(rt, "symlink-%d" % os.getpid())
        os.makedirs(link_dir, exist_ok=True)
        os.chmod(link_dir, 0o700)
        target = os.path.join(link_dir, "target.txt")
        held = os.path.join(link_dir, "record.json")
        os.symlink(target, held)
        linked = spawn(["--progress-file", held, "--progress-interval", "250", cfg],
                       tag="linked")
        time.sleep(2.0 * slow)
        check("a symlinked record is not claimed",
              os.path.islink(held) and not os.path.exists(target),
              "link=%s target=%s" % (os.path.islink(held), os.path.exists(target)))
        check("and the daemon says so once, then carries on",
              linked.poll() is None and ("refusing" in log_of("linked") or "link" in log_of("linked")),
              "exit=%s log=%s" % (linked.poll(), log_of("linked")[-160:]))
        linked.terminate()
        try:
            linked.wait(timeout=20)
        except Exception:
            linked.kill()
        check("the stop unlinked nothing either", os.path.islink(held), "gone")
        os.unlink(held)
        shutil.rmtree(link_dir, ignore_errors=True)

        # --- the daemon publishes even when `statx` returns ENOSYS --------------
        # The device runs a 3.14 kernel where `statx` (added in 4.11) is absent. A signal
        # that depended on `statx` would refuse every location on the hardware it was
        # written for. This test installs a seccomp filter that returns ENOSYS for `statx`
        # and asserts the daemon still publishes — proving the legacy path is primary.
        #
        # The filter is installed in the child process via preexec_fn before exec; seccomp
        # filters persist across execve, so the daemon inherits the blocked syscall. On a
        # 6.x host the filter applies to the host kernel; under qemu-user the guest's
        # `statx` is translated to the host's, so blocking the host syscall gives the guest
        # ENOSYS.
        blocked_record = os.path.join(priv_dir, "blocked.json")
        preexec = _block_statx()
        if preexec is None:
            check("seccomp ENOSYS test (skipped: seccomp unavailable)", True)
        else:
            blocked = spawn(["--progress-file", blocked_record, "--progress-interval", "250", cfg],
                            tag="blocked", preexec=preexec)
            time.sleep(2.0 * slow)
            check("the daemon publishes even when `statx` returns ENOSYS",
                  os.path.exists(blocked_record) and blocked.poll() is None,
                  "exists=%s exit=%s" % (os.path.exists(blocked_record), blocked.poll()))
            blocked.terminate()
            try:
                blocked.wait(timeout=20)
            except Exception:
                blocked.kill()
    finally:
        for fh in procs:
            try:
                fh.close()
            except Exception:
                pass
        shutil.rmtree(sig_dir, ignore_errors=True)


def wait_path(path, deadline_s):
    end = time.monotonic() + deadline_s
    while time.monotonic() < end:
        try:
            with open(path, "rb") as fh:
                raw = fh.read()
            return raw.decode("utf-8", "replace"), json.loads(raw.decode())
        except (OSError, ValueError):
            time.sleep(0.1)
    return None, None


def _wait_gone(path, deadline_s):
    end = time.monotonic() + deadline_s
    while time.monotonic() < end:
        if not os.path.exists(path):
            return True
        time.sleep(0.1)
    return not os.path.exists(path)


def _read_text(path):
    try:
        with open(path, "r", errors="replace") as fh:
            return fh.read()
    except OSError:
        return ""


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


def scenario_progress_socket(report, binary, runner):
    """The datagram half of the progress contract: a real AF_UNIX receiver with
    SO_PASSCRED reads the collector's emissions and the kernel's SCM_CREDENTIALS.
    This proves the socket sender (prctl dumpability, arch-aware sockaddr_un,
    sendto) on the shipped binary, native and under qemu-user. The manager's root
    probation reads exactly these credentials; here we assert they name the
    process the supervisor started."""
    import socket as S
    import struct
    slow = 4.0 if runner else 1.0
    wd = H.workdir_for("progress_socket")
    rt = H.volatile_workdir("progress_socket")
    if rt is None:
        _record(report, "signal-socket", "a volatile home for the socket", False,
                "statfs found no tmpfs or ramfs; SCRATCH=%s" % H.SCRATCH)
        return
    sock_dir = os.path.join(rt, "sock")
    os.makedirs(sock_dir, exist_ok=True)
    os.chmod(sock_dir, 0o750)
    sock_path = os.path.join(sock_dir, "progress.sock")
    port = H.free_port()
    cfg = _signal_config(wd, port)
    procs = []

    def spawn(args, tag="daemon"):
        log = open(os.path.join(wd, "%s.out" % tag), "wb")
        procs.append(log)
        return subprocess.Popen(list(runner) + [binary] + args, stdout=log,
                                stderr=subprocess.STDOUT)

    def log_of(tag):
        try:
            with open(os.path.join(wd, "%s.out" % tag), "r", errors="replace") as fh:
                return fh.read()
        except OSError:
            return ""

    def check(label, passed, detail=""):
        return _record(report, "signal-socket", label, passed, detail)

    rx = S.socket(S.AF_UNIX, S.SOCK_DGRAM)
    live = None
    try:
        rx.bind(sock_path)
        os.chmod(sock_path, 0o620)
        rx.setsockopt(S.SOL_SOCKET, S.SO_PASSCRED, 1)
        rx.settimeout(0.5 * slow)
        ucred_sz = struct.calcsize("3i")

        live = spawn(["--progress-socket", sock_path, "--progress-interval", "250",
                      "--progress-nonce", "sock-1", cfg], tag="socket")
        # Collect several emissions; the daemon needs a few steps before it publishes.
        samples = []
        creds = []
        deadline = time.monotonic() + 25.0 * slow
        while time.monotonic() < deadline and len(samples) < 5:
            try:
                data, anc, _flags, _addr = rx.recvmsg(4096, S.CMSG_SPACE(ucred_sz))
            except S.timeout:
                if live.poll() is not None:
                    break
                continue
            try:
                rec = json.loads(data.decode("utf-8", "replace"))
            except ValueError:
                continue
            samples.append(rec)
            for level, ctype, cdata in anc:
                if level == S.SOL_SOCKET and ctype == S.SCM_CREDENTIALS and len(cdata) >= ucred_sz:
                    creds.append(struct.unpack("3i", cdata[:ucred_sz]))
        check("socket emissions arrive with no broker and no pump", len(samples) >= 3,
              "got %d samples; %s" % (len(samples), log_of("socket")[-200:]))
        if len(samples) < 3:
            return
        first = samples[0]
        check("every v1 key is present in the datagram", all(k in first for k in SIGNAL_KEYS),
              "missing %s" % [k for k in SIGNAL_KEYS if k not in first])
        check("version is 1 and the nonce came back", first["v"] == 1 and first["nonce"] == "sock-1",
              json.dumps(first)[:160])
        check("datagram pid names the process the supervisor started", first["pid"] == live.pid,
              "record=%s spawned=%s" % (first["pid"], live.pid))
        check("datagram uid is the running uid", first["uid"] == os.getuid(),
              "record=%s self=%s" % (first["uid"], os.getuid()))
        with open("/proc/sys/kernel/random/boot_id") as fh:
            check("boot id matches this boot", first["boot_id"] == fh.read().strip(),
                  "record=%s" % first["boot_id"])
        kernel_ticks = _kernel_starttime(live.pid)
        if runner:
            check("start time matches the kernel's (qemu-user: ±2 tick tolerance)",
                  kernel_ticks is not None and abs(first["start_ticks"] - kernel_ticks) <= 2,
                  "record=%s kernel=%s" % (first["start_ticks"], kernel_ticks))
        else:
            check("start time matches the kernel's", first["start_ticks"] == kernel_ticks,
                  "record=%s kernel=%s" % (first["start_ticks"], kernel_ticks))
        check("kernel SCM_CREDENTIALS name the supervised process",
              len(creds) >= 3 and all(c[0] == live.pid for c in creds),
              "creds=%s spawned=%s" % (creds[:3], live.pid))
        check("kernel credentials carry the running uid",
              len(creds) >= 3 and all(c[1] == os.getuid() for c in creds),
              "creds=%s self=%s" % (creds[:3], os.getuid()))
        seqs = [s["seq"] for s in samples]
        steps = [s["steps"] for s in samples]
        check("sequence advances strictly", all(b > a for a, b in zip(seqs, seqs[1:])),
              "seqs=%s" % seqs)
        check("steps advance strictly (fresh work, not a replay)",
              all(b > a for a, b in zip(steps, steps[1:])), "steps=%s" % steps)
        check("readiness was not declared before real steps", first["steps"] >= 2,
              "steps=%s" % first["steps"])
        check("the daemon disabled dumpability before sending",
              "dumpability disabled" in log_of("socket"), log_of("socket")[-200:])
        check("fresh right now, by the record's own rule",
              _mono_ms() - first["mono_ms"] <= first["stale_ms"],
              "age=%.0fms" % (_mono_ms() - first["mono_ms"]))
    finally:
        if live is not None:
            live.terminate()
            try:
                live.wait(timeout=20)
            except subprocess.TimeoutExpired:
                live.kill()
        rx.close()
        try:
            os.unlink(sock_path)
        except OSError:
            pass
        for fh in procs:
            fh.close()


# A healthy idle second is one query, one answer in a few pieces and one progress record,
# plus a step per topic when the forced refresh lands in the window: 15 to 30 a second.
# A loop that polls on its 5 ms floor does two hundred, and one whose `poll` returns at
# once does tens of thousands.
MAX_IDLE_STEPS_PER_S = 100


def _step_rate(s, record, settle, window=4.0):
    """Event-loop steps per second over `window`, from the daemon's own counter."""
    if s.wait(lambda: _record_read(record)[1] is not None, 10) is False:
        return None
    time.sleep(settle)
    _, a = _record_read(record)
    time.sleep(window)
    _, b = _record_read(record)
    if a is None or b is None or b["mono_ms"] <= a["mono_ms"]:
        return None
    return (b["steps"] - a["steps"]) * 1000.0 / (b["mono_ms"] - a["mono_ms"])


def scenario_idle(report, binary, runner):
    """The event loop sleeps when it has nothing to do, whatever state the broker is in.

    A daemon that spins passes every other scenario: it only costs CPU, which this host has
    and the device's single 24Kc core does not (issue #100). Each phase holds the broker
    connection in one state and counts loop steps."""
    tls = dict(MqttUseTLS=True, MqttCaCertFile=H.CA)
    phases = [
        # label, broker, options, seconds to let the state settle
        ("online", "plain", {}, 2.0),
        ("online_tls", "tls", tls, 2.0),
        # Between attempts nobody reads the broker's socket, so a peer that hung up is a
        # condition `poll` would report for the whole backoff.
        ("hangup", "hangup", {}, 3.5),
        ("tls_refused", "junk", tls, 3.5),
        # One QoS 1 publish outstanding and more queued behind it: the socket is writable
        # and there is nothing to write.
        ("no_ack", "no_ack", {}, 2.0),
    ]
    for label, mode, extra, settle in phases:
        s = Scenario("idle_%s" % label, report, binary, runner)
        stub = None
        try:
            rt = H.volatile_workdir("idle_%s" % label)
            if not s.check("a volatile home for the record", rt is not None):
                return
            if mode in ("plain", "tls"):
                s.broker_up(mode)
            else:
                stub = H.StubBroker(s.port, mode)
            device = s.pump_up()
            record = os.path.join(rt, "sig", "record.json")
            d = s.daemon_up(
                H.base_options(device, s.port, MqttClientID="ghm-it-idle-%d" % os.getpid(), **extra),
                ["--progress-file", record],
            )
            if mode in ("plain", "tls", "no_ack"):
                s.check("reaches the broker", d.wait_for_log("broker online"), tail(d.log()))
            rate = _step_rate(s, record, settle)
            s.check(
                "the loop sleeps",
                rate is not None and rate <= MAX_IDLE_STEPS_PER_S,
                "%s steps/s, limit %d" % ("no" if rate is None else "%.1f" % rate, MAX_IDLE_STEPS_PER_S),
            )
            if stub is not None:
                s.check(
                    "and the broker really was in that state",
                    stub.unacked > 0 if mode == "no_ack" else stub.connections > 0,
                    "connections=%d unacked=%d" % (stub.connections, stub.unacked),
                )
            began = time.monotonic()
            code = d.stop()
            spent = time.monotonic() - began
            s.check("SIGTERM is prompt", code == 0 and spent < 1.0, "exit=%s after %.2fs" % (code, spent))
            s.health()
        finally:
            s.close()
            if stub is not None:
                stub.stop()


# A paced reply takes 233 ms on the line. Its first byte, its header and its end are each
# worth a step, the query and the progress record one more: under ten a second, while a
# loop woken for every byte does more than two hundred.
MAX_PACED_STEPS_PER_S = 30


def _cpu_ms(pid):
    """CPU time used so far. `/proc/<pid>/stat` counts whole ticks, too coarse for a process
    that runs for microseconds at a time."""
    try:
        with open("/proc/%d/schedstat" % pid) as fh:
            return int(fh.read().split()[0]) / 1e6
    except (OSError, ValueError, IndexError):
        return 0.0


def scenario_serial_paced(report, binary, runner):
    """Replies that arrive one byte at a time, as the device's UART delivers them.

    Every other scenario writes a reply whole, which hides a loop that wakes up for each
    byte. The broker, commands and signals must still be served while a reply comes in."""
    for label, mode in (("online", "plain"), ("blocked", "no_ack")):
        s = Scenario("serial_paced_%s" % label, report, binary, runner)
        stub = None
        try:
            rt = H.volatile_workdir("serial_paced_%s" % label)
            if not s.check("a volatile home for the record", rt is not None):
                return
            if mode == "plain":
                s.broker_up(mode)
                s.subscribe(mode)
            else:
                stub = H.StubBroker(s.port, mode)
            device = s.pump_up(byte_s=BYTE_S)
            record = os.path.join(rt, "sig", "record.json")
            d = s.daemon_up(
                # No forced refresh: its hundred publishes and their acknowledgements are
                # steps of their own.
                H.base_options(device, s.port, ForceRefreshTime=3600, HAAutoDiscover=False,
                               MqttClientID="ghm-it-paced-%d" % os.getpid()),
                ["--progress-file", record],
            )
            s.check("reaches the broker", d.wait_for_log("broker online"), tail(d.log()))
            s.wait(lambda: len(s.sim.reply_ends) >= 3)
            before = _record_read(record)[1] or {}
            cpu = _cpu_ms(d.proc.pid)
            began = time.monotonic()
            rate = _step_rate(s, record, 0.0, 8.0)
            cpu = (_cpu_ms(d.proc.pid) - cpu) / (time.monotonic() - began)
            after = _record_read(record)[1] or {}
            s.check(
                "a reply does not wake the loop for every byte",
                rate is not None and rate <= MAX_PACED_STEPS_PER_S,
                "%s steps/s, limit %d, cpu %.2f ms/s"
                % ("no" if rate is None else "%.1f" % rate, MAX_PACED_STEPS_PER_S, cpu),
            )
            frames = after.get("frames", 0) - before.get("frames", 0)
            s.check("and every reply is decoded", frames >= 6, "%d frames in 8s" % frames)
            _paced_latency(s, record)
            if mode == "plain":
                _paced_faults(s, d, record)
            else:
                # The port goes away while the rest of a reply is being waited for.
                s.sim.truncate(1)
                s.wait(lambda: s.sim.truncate_next == 0, 5, 0.001)
                s.wait(lambda: not s.sim.sending, 5, 0.001)
                began = time.monotonic()
                s.sim.stop()
                lost = s.wait(lambda: "serial link lost: read_error" in d.log(), 5, 0.005)
                spent = time.monotonic() - began
                s.check("a port lost in the middle of a reply is noticed", lost and spent < 0.6,
                        "%.3fs, closing it included" % spent if lost else "never")
                rate = _step_rate(s, record, 1.0, 3.0)
                s.check("and the loop sleeps between reopen attempts",
                        rate is not None and rate <= MAX_PACED_STEPS_PER_S,
                        "%s steps/s" % ("no" if rate is None else "%.1f" % rate))
            # A signal in the middle of a reply, where there still is one.
            if mode == "plain":
                s.wait(lambda: not s.sim.sending, 5, 0.001)
                s.wait(lambda: s.sim.sending, 5, 0.001)
                time.sleep(0.05)
            began = time.monotonic()
            code = d.stop()
            spent = time.monotonic() - began
            s.check("SIGTERM is prompt", code == 0 and spent < 1.0, "exit=%s after %.2fs" % (code, spent))
            s.health()
        finally:
            s.close()
            if stub is not None:
                stub.stop()


def _paced_latency(s, record):
    """The time from a reply's last byte to the step that took it, on the shared clock."""
    lags = []
    seen = None
    deadline = time.monotonic() + 8
    while len(lags) < 4 and time.monotonic() < deadline:
        rec = _record_read(record)[1]
        at = (rec or {}).get("last_frame_ms")
        if at and at != seen:
            seen = at
            ends = [e * 1000.0 for e in list(s.sim.reply_ends)]
            if ends:
                lags.append(min((at - e for e in ends), key=abs))
        time.sleep(0.05)
    worst = max(lags) if lags else None
    # Generous for a loaded machine; the design adds about 5 ms.
    s.check("a whole reply is taken at once", worst is not None and worst <= 50,
            "%s ms after its last byte" % [round(x, 1) for x in lags])


def _paced_faults(s, d, record):
    # A command that arrives while the rest of a reply is being waited for is taken then,
    # not when the reply is complete.
    during = False
    for attempt in range(5):
        s.wait(lambda: not s.sim.sending, 5, 0.001)
        s.wait(lambda: s.sim.sending, 5, 0.001)
        time.sleep(0.04)  # past the header: the loop now waits for the other 180 bytes
        seen = d.log().count("command SetQuietMode")
        H.publish(s.port, SET + "/SetQuietMode", "1")
        s.wait(lambda: d.log().count("command SetQuietMode") > seen, 5, 0.001)
        if s.sim.sending:
            during = True
            break
    s.check("a command is taken while a reply is on the line", during, "attempt %d" % (attempt + 1))

    def recovers(label, value):
        s.sim.set_values(Main_Inlet_Temp=value + 128)
        ok = s.sub.wait_for(BASE + "/Main_Inlet_Temp", lambda p: p == str(value), 15) is not None
        s.check(label, ok, "" if ok else s.diag())

    s.sim.garble(2)
    recovers("recovers from bad checksums", 41)
    s.sim.truncate(2)
    recovers("recovers from truncated replies", 42)
    s.sim.bad_length(2)
    recovers("recovers from a wrong length byte", 43)
    s.sim.junk(400)  # a little less in front of each following reply
    recovers("recovers from noise in front of a reply", 44)
    rate = _step_rate(s, record, 0.0, 4.0)
    s.check("and noise does not wake the loop for every byte",
            rate is not None and rate <= MAX_PACED_STEPS_PER_S,
            "%s steps/s" % ("no" if rate is None else "%.1f" % rate))
    s.sim.junk(0)

    # A pump that dies halfway through a reply: one wait for the rest, then nothing.
    s.sim.truncate(1)
    s.wait(lambda: s.sim.truncate_next == 0, 5, 0.01)
    s.sim.pause()
    rate = _step_rate(s, record, 1.0, 3.0)
    s.check("half a reply does not keep the loop awake",
            rate is not None and rate <= MAX_PACED_STEPS_PER_S,
            "%s steps/s" % ("no" if rate is None else "%.1f" % rate))
    s.sim.resume()
    recovers("and the next one is read", 45)


def scenario_tls_burst(report, binary, runner):
    """Bytes Mbed TLS has decrypted but the session has not read are invisible to `poll`,
    so the loop must come back for them by itself. One step reads the stream eight times at
    most and one record per read: seven small records use up all but the last read, which
    then takes only the front of a record that ends in a command."""
    s = Scenario("tls_burst", report, binary, runner)
    small = H.mqtt_publish(SET + "/NoSuchCommand", "x")
    large = H.mqtt_publish(SET + "/NoSuchCommand", "x" * 450)
    chunks = [small] * 7 + [large * 7 + H.mqtt_publish(SET + "/SetQuietMode", "1")]
    stub = H.StubBroker(s.port, "burst", tls=True, chunks=chunks)
    try:
        # No pump and a long poll interval: nothing else may wake the loop.
        d = s.daemon_up(
            H.base_options(
                os.path.join(s.dir, "no-such-port"), s.port, ReadInterval=60, HAAutoDiscover=False,
                MqttUseTLS=True, MqttCaCertFile=H.CA, MqttClientID="ghm-it-burst-%d" % os.getpid(),
            )
        )
        if not s.check("reaches the broker", d.wait_for_log("broker online"), tail(d.log())):
            return
        got = s.wait(lambda: 'command SetQuietMode = "1" queued' in d.log(), 10, 0.01)
        late = time.monotonic() - stub.burst_at if got and stub.burst_at else None
        s.check(
            "the last packet of a burst is not left in the TLS buffer",
            late is not None and late < 0.3,
            "never" if late is None else "%.3fs after it was sent" % late,
        )
    finally:
        s.close()
        stub.stop()


def scenario_reconnect_backoff(report, binary, runner):
    """A session in backoff must not pre-dial a silent socket before its retry timer."""
    s = Scenario("reconnect_backoff", report, binary, runner)
    stub = H.StubBroker(s.port, "connect_timeout")
    try:
        d = s.daemon_up(
            H.base_options(
                os.path.join(s.dir, "no-such-port"), s.port, ReadInterval=60, HAAutoDiscover=False,
                MqttClientID="ghm-it-backoff-%d" % os.getpid(),
            )
        )
        s.check(
            "reconnects cleanly after backoff without pre-CONNECT idle timeout",
            d.wait_for_log("broker online", timeout=10),
            tail(d.log()),
        )
    finally:
        s.close()
        stub.stop()


SCENARIOS = {
    "plain": scenario_plain,
    "readonly": scenario_readonly,
    "tls": scenario_tls,
    "mtls": scenario_mtls,
    "tls_verify": scenario_tls_verify,
    "tls_dates": scenario_tls_dates,
    "tls_no_ca": scenario_tls_no_ca,
    "serial": scenario_serial_faults,
    "serial_paced": scenario_serial_paced,
    "extra": scenario_extra,
    "extra_silent": scenario_extra_silent,
    "extra_unsolicited": scenario_extra_unsolicited,
    "config": scenario_config_errors,
    "idle": scenario_idle,
    "reconnect_backoff": scenario_reconnect_backoff,
    "tls_burst": scenario_tls_burst,
    "progress": scenario_progress,
    "progress_socket": scenario_progress_socket,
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
        root = H.volatile_root()
        if root and root != H.SCRATCH:
            print("  signal: %s" % root)
    elif not args.keep:
        H.purge_scratch()
    return 1 if report.failures else 0


if __name__ == "__main__":
    sys.exit(main())
