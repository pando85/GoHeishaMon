# P3 — The service layer

P3 is the part of the migration that touches the outside world: the serial port,
the broker, the configuration file, Home Assistant's discovery topics, and the
process supervision. The protocol core from P2 (`zig/src`, `zig/net/root.zig`) is
unchanged in role — everything added here sits above it and reaches the kernel
through it.

Scope: serial transport, poll loop, TOML configuration, MQTT over TLS, the entropy
gate, HA discovery, the executable and its init script, and the tests that run all
of it against a real broker and a simulated heat pump.

## Layout

| File | Responsibility |
| --- | --- |
| `zig/src/clock.zig` | One monotonic sample per loop iteration, shared by every deadline (CE-008's clamps included). |
| `zig/src/serial_posix.zig` | `open`/`tcsetattr`/`read`/`write` on the UART: raw, 9600 8E1, non-blocking, `CLOCAL`. |
| `zig/src/serial.zig` | Framing, the bounded receive buffer (CE-005), stall detection, bounded reopen (CE-006). |
| `zig/src/loop.zig` | The single-owner poll loop: one clock sample, refresh, serial, availability, commands, then the broker hook. |
| `zig/src/config.zig` | The TOML subset Go uses, decoded to the same values and in the same order (CE-007, CE-008, CE-026). |
| `zig/src/entropy.zig` | The gate that keeps TLS off until the pool is actually seeded (CE-011). |
| `zig/src/discovery.zig` | The 103 Home Assistant discovery documents. |
| `zig/net/transport.zig` | The byte-level `Transport` interface: state, reason, read, write, poll descriptor. |
| `zig/net/socket.zig` | Non-blocking TCP, hand-encoded `sockaddr` (no libc), `pair()`, `fromFd()`, loopback. |
| `zig/net/dns.zig`, `zig/net/udp.zig` | The stub resolver (CE-012 … CE-017). |
| `zig/net/tls.zig` | Mbed TLS as a non-blocking client over `Transport`, with the credential loader. |
| `zig/net/mqtt.zig` | The 3.1.1 session over coreMQTT: coalescing outbox, priorities, QoS 1/2 (CE-018, CE-019). |
| `zig/net/broker.zig` | One transport that is resolve → connect → TLS, with the entropy gate in front of it. |
| `zig/src/daemon.zig` | Configuration translation, subscriptions, command routing, discovery pacing, the log lines. |
| `zig/src/main.zig` | argv, config path, signals, the poll set, stdout. |

Two module roots keep the C-free parts testable on the target: `zig/net/root.zig`
imports nothing from C, `zig/net/secure.zig` is the barrel that exports `broker`,
`mqtt` and `tls` and is the only place Mbed TLS and coreMQTT enter the link.

## Build

```sh
cd zig
zig build test -Dmbedtls-src=/path/to/mbedtls-3.6.2 -Dcoremqtt-src=/path/to/coremqtt-2.1.1
zig build -Doptimize=ReleaseSmall -Dmbedtls-src=… -Dcoremqtt-src=…
zig build -Dtarget=mips-linux-musleabi -Dcpu=mips32r2 -Doptimize=ReleaseSmall -Dmbedtls-src=… -Dcoremqtt-src=…
```

Both source options are required together; without them the network service layer
is not part of the build at all, which is what keeps the protocol core testable
without a C toolchain. The libraries compile `-Os -DNDEBUG -w` and static: an
`assert()` that fires on a device meant to run for months unsupervised is a worse
outcome than whatever it guards.

Measured with Zig 0.16.0, Mbed TLS 3.6.2, coreMQTT 2.1.1, UPX 4.2.4, Go 1.27.1 for
the reference build (`make build-mips`: `CGO_ENABLED=0 GOOS=linux GOARCH=mips
GOMIPS=softfloat go build -ldflags "-s -w" -a ./src`).

| Build | Raw | UPX |
| --- | --- | --- |
| Zig, native `ReleaseSmall` (x86-64) | 565,192 | 158,720 |
| Zig, `mips-linux-musleabi -Dcpu=mips32r2` `ReleaseSmall` | 813,940 | 203,728 |
| Go, current main, `make build-mips` | 8,061,119 | 1,981,184 |
| Go, release 1.2.0 published artifact | 6,947,031 | 1,687,460 |

The last row is quoted from `docs/zig-migration.md`, which notes that published
artifact sizes are historical and not a build of current main; the third row is
measured here for the comparison. Packed for MIPS, the Zig daemon is a tenth of the
Go one and fits in the 244 KiB of free overlay with room for the configuration and
its own log.

The MIPS raw size is larger than the native one because musl's static libc and the
Mbed TLS objects are in it. UPX is what makes the comparison. The binary contains no
floating-point instructions (verified by disassembly: no `bc1`/`mfc1`), because the
command payload reader is integer-only and the device's 24Kc has no FPU.

## Startup

1. `argv[1]`, else `/etc/config/goheishamon.toml`. A file that cannot be read or
   parsed is fatal (`ERROR <path>: …`, then `ERROR fatal: BadConfig`) — CE-007.
2. Decisions that cannot be made later are made before anything is opened: no
   `Device`, an empty `MqttServer`, or `MqttUseTLS` without `MqttCaCertFile`
   (CE-021) each exit with their own line.
3. Credentials are read once, up front. A CA that does not parse fails the
   connection attempt rather than the process, so a broker outage and a bad file
   look different in the log (CE-022).
4. Signals: `SIGTERM`, `SIGINT` and `SIGHUP` request the graceful stop (CE-029),
   `SIGPIPE` is ignored so a closed logger pipe cannot kill the poller.
5. The first loop step logs the configuration and starts the broker:

```
INFO  starting: device=/dev/ttyUSB0 broker=tcp://127.0.0.1:1883
INFO  client id GoHeishaMon-pub keepalive 60s base panasonic_heat_pump/main
WARN  config: the broker connection is not encrypted
WARN  config: EnableCommand is set; this build does not implement OSCommand
INFO  entropy: entropy gate open
INFO  serial port open
WARN  broker not connected: tcp
INFO  47 telemetry values changed
INFO  broker online (tcp) after 7ms
INFO  publishing 103 discovery documents
```

## Reaching the broker

`net/broker.zig` is one `Transport` over three state machines — the resolver, the
socket, the TLS client — with the entropy gate in front of the last. `service()` is
called once per loop iteration and never blocks; a failed attempt tears the whole
thing down, so the next retry re-resolves (a broker behind a dynamic address is the
normal case on this network) and backs off from 1 s to 30 s.

Stages reported to the daemon: `resolving`, `connecting`, `waiting for entropy`,
`handshaking`, plus the failure reason. A TLS failure carries Mbed TLS's raw code as
well (`tls TLS handshake failed | -0x7100`), because "handshake failed" on its own
sends whoever reads it looking at the network instead of at the certificate.

## The poll loop

One iteration: sample the clock, run the refresh window, read the serial port,
service availability, service queued commands, service the broker. The loop's wake
deadline is the minimum of the next poll, the broker's deadline and the serial stall
timer (30 s, or five poll intervals when that is longer — as in Go).

Commands are consumed at the moment their frame is written (CE-010); a queue entry
whose deadline passed is dropped rather than sent late. Backpressure from a full
outbox defers telemetry instead of blocking the reader (CE-009).

Reading the port drains it, and a byte discarded while resynchronising is not a frame:
`MAX_FRAMES_PER_STEP` (4) bounds what the broker is handed, `MAX_WORK_PER_STEP` (1024)
bounds what one iteration spends finding it (CE-030). Conflating the two makes one
corrupt frame cost 202 poll intervals, because the parser rejects it a byte at a time and
a real tty hands it over a byte at a time.

A port that will not come back is one of the few failures this device can have that the
operator can do something about, so the reason survives the trip from the syscall to the
log: `serial reopen failed: NoDevice`, `Permission`, `Busy`, `Termios` or `OpenFailed`.
One line per attempt, and the attempts are what the reopen backoff rate limits — 1 s,
then 2, 4, 8, 16, and every 30 s after that. A pulled USB adapter therefore says so
six times in the first minute and twice a minute forever, which is legible; a line per
loop step would be 7,200 lines a minute about one fact.

## Testing

Four suites, 305 tests, run by `zig build test`:

| Suite | Tests | What it covers |
| --- | --- | --- |
| `zig/tests/root.zig` | 150 | The C-free layer, against a real kernel: PTY, sockets, resolver, loop, config, discovery. |
| `zig/src/self_test.zig` | 75 | The `test` blocks inside the core modules, which `zig test` only runs if a root references them. |
| `zig/net/tests.zig` | 61 (4 skipped) | MQTT, TLS and the broker composite, against loopbacks and a TLS server. |
| `zig/src/daemon_test.zig` | 19 | The daemon with injected files, clock, serial and broker: no sockets, no threads. |

The four skips are the server-role TLS tests: `ghm_mbedtls_config.h` does not build
`MBEDTLS_SSL_SRV_C`, and the client-side handshake is what ships.

The same suites compile for `mips-linux-musleabi`, and the binaries run under
`qemu-mips-static` (150, 75, 57 + 4 skipped, 19 pass). Two assertions are gated on
the host: the `SO_ERROR` mapping to `conn_refused`, and the PTY tests. qemu-user
passes the host kernel's errno numbers and the host's termios ioctls through
untranslated, so those two prove nothing about the device and would be lies if they
passed.

### Integration

`zig/tests/integration/run.py` runs the built binary against Mosquitto 2.1.2 and a
PTY heat-pump simulator (`heatpump_sim.py`) that answers the real query frames.
Python 3 and `mosquitto_sub`/`mosquitto_pub` only, no extra packages.

```sh
cd zig
python3 tests/integration/run.py                                  # native
python3 tests/integration/run.py --binary <mips> --runner /tmp/opencode/qemu-mips-static
python3 tests/integration/run.py --only tls,mtls
```

| Scenario | What it has to show |
| --- | --- |
| `plain` | Telemetry decoded and published, availability retained, a live command reaching the pump, a replayed retained command not reaching it (CE-018), a malformed payload refused (CE-024), SIGTERM exiting 0 with the pump marked offline. |
| `readonly` | Every mutating command refused, telemetry still flowing. |
| `tls` | The handshake completes, the session is encrypted (asserted from the broker's log, not the daemon's), telemetry flows. |
| `mtls` | A client certificate is offered and accepted. |
| `tls_verify` | A certificate with the wrong hostname is refused, the daemon stays alive and retries, and publishes nothing. |
| `tls_no_ca` | `MqttUseTLS` without a CA file: the daemon refuses to start (CE-021). |
| `serial` | Junk, truncated and garbled frames; the link recovers; a silent port loses the link at the stall timer. |
| `config` | A missing file, a malformed line, an unknown key. |

52 checks pass natively and 51 for MIPS under qemu — the missing one is the poll
count, skipped with the other PTY assertions for the reason above.

## Deviations from Go

Recorded in `docs/compat-exceptions.md` with the test that pins each one: CE-020
(TLS 1.2 only), CE-021 (CA file required, no system trust store), CE-022
(`InsecureSkipVerify` still loads the CA), CE-023 (`OSCommand` removed), CE-024
(unparsable numeric payload refused), CE-025 (whitespace and zero fraction accepted),
CE-026 (unknown keys logged), CE-027 (no timestamps in log lines), CE-028 (discovery
paced, deferral reported once), CE-029 (graceful stop publishes the goodbye; SIGHUP
means stop), CE-030 (resynchronisation clears a backlog within one iteration instead of
one byte per Go's 10 ms).

## Not here

- `manager/` and the Go daemon are untouched. The Zig binary installs as
  `/usr/bin/goheishamon-zig` with its own init script and reads the same
  `/etc/config/goheishamon.toml`; the two daemons cannot run at once, both own the
  serial port.
- Privilege separation, the update path, and the crash-recovery story are P4.
- IPv6 broker addresses are parsed and dialled, but no test reaches a v6-only
  broker; the resolver's AAAA path is covered by unit tests only.
