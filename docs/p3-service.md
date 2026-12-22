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
zig build test -Dmbedtls-src=/path/to/mbedtls-3.6.8 -Dcoremqtt-src=/path/to/coreMQTT-2.3.1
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
| Zig, native `ReleaseSmall` (x86-64) | 573,480 | 161,592 |
| Zig, `mips-linux-musleabi -Dcpu=mips32r2` `ReleaseSmall` | 823,476 | 207,232 |
| Go, current main, `make build-mips` | 8,061,119 | 1,981,184 |
| Go, release 1.2.0 published artifact | 6,947,031 | 1,687,460 |

Certificate date validation and the reason text cost 9,520 bytes raw and 3,472 packed on
MIPS over the build before them: the calendar conversion, and the words that make `-0x2700`
mean something to whoever is reading `logread` at 20:00 because the heat pump stopped
reporting. That is 1.7% of the binary for the difference between a TLS client that accepts an
expired chain and one that does not.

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
INFO  entropy gate open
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
sends whoever reads it looking at the network instead of at the certificate. A refused
certificate carries the reason beside it, because `-0x2700` is the same code for six
different faults:

```
WARN  broker not connected: tls certificate validation failed | -0x2700 name mismatch
WARN  broker not connected: tls certificate validation failed | -0x2700 expired as of 2026-12-01T21:40:25Z
WARN  broker not connected: tls certificate validation failed | -0x2700 not valid yet as of 1970-01-01T00:00:07Z
```

## Time and certificate dates

Everything the daemon schedules for itself runs on `CLOCK_MONOTONIC` (`clock.zig`): the poll
interval, the reopen backoff, the stall timer, command expiry, keepalive, the flush budget
at shutdown. No decision in the daemon reads the wall clock. The one place wall time enters
is inside Mbed TLS, which calls `time()` to compare certificate validity periods — and that
comparison only exists when the build defines `MBEDTLS_HAVE_TIME_DATE`. In 3.6.2
(`library/x509_crt.c:2565`) the expired and not-yet-valid flags are compiled out entirely
without it: `now` is never set, and a chain that expired six years ago verifies cleanly,
chain and signature and hostname all correct. The flag is therefore set in
`lib-config/ghm_mbedtls_config.h`, asserted at compile time in `net/tls.zig`, and pinned at
runtime by `net/tls_dates_test.zig` against three certificates whose only difference is when
they are valid, and by the `tls_dates` integration scenario against a real broker.

Enabling it has a consequence worth stating plainly: **a set clock becomes a prerequisite
for TLS.** The board has no RTC and runs kernel 3.14, so at cold boot its clock reads 1970
and *every* certificate a broker could present starts in the future. The daemon then refuses
the session and keeps polling the pump. That is the same verdict Go's `crypto/x509` reaches
on the same board — the roadmap's "fail closed on expired certificates" and "if trustworthy
time is unavailable, do not establish TLS" both point this way — but it is fail-closed *by
accident of arithmetic*, not by any knowledge of whether the clock is right.

So the daemon does not claim to know. It reports what it saw, and the stamp is the part an
operator can act on. It is the **system clock the comparison used**, never the certificate's
own date — `expired as of 2026-12-01T21:40:25Z` means "as of now, and now is
2026-12-01T21:40:25Z", and the window itself comes from `openssl x509 -enddate -in <file>`.
Read that way the two date faults separate: `not valid yet as of 1970-01-01T00:00:07Z` is a
device nobody has given the time, `not valid yet as of 2026-12-01T21:50:34Z` is a certificate
minted in the future. Different fixes, and only the second is in the CA file. `verifyObserve` is an
`mbedtls_ssl_set_verify` callback that *only* records the flags the library computed — it
returns 0 and touches nothing, so the verdict stays Mbed TLS's — and the clock is printed
only when the complaint is about dates.

There is deliberately no epoch floor, no "the clock is obviously wrong, skip the date check"
branch, and no grace window. An implausible timestamp is not evidence that time is
untrustworthy, and treating it as such would turn a working refusal into a silent
acceptance. What remains unproven is written up below instead of coded around.

This matches the reference implementation rather than exceeding it. Go reaches the same
verdict from `crypto/x509/verify.go:465`, where `now.Before(c.NotBefore)` and
`now.After(c.NotAfter)` both produce `CertificateInvalidError{Reason: Expired}` against
`time.Now()` — so the Go daemon on the same 1970 board also refuses every TLS broker, and
the only difference is that its error text names the case and ours previously did not. Go
likewise does not date-check the client's own keypair when it loads it
(`crypto/tls/keys.go`), which is why `Credentials.load` parses without comparing: an expired
client certificate is the broker's decision to refuse, and it arrives as a TLS alert.

### Who sets the clock

Not this daemon, and not anything in this PR. The shipped image is OpenWrt:
`/etc/config/system` lists four `openwrt.pool.ntp.org` servers, `/etc/init.d/sysntpd`
(busybox `ntpd -n`, `START=98`) steps the clock once DNS and the WAN work, and
`/etc/init.d/sysfixtime` runs earlier and lifts the clock to the newest mtime under `/etc`
when it reads lower than that — years behind, but no longer 1970. In practice:

- With a reachable time source the board becomes TLS-capable shortly after boot, and the log
  says the moment the refusal stops.
- On an isolated network with no reachable time source and a TLS broker, the daemon refuses
  that broker indefinitely. The fix is configuration — a LAN NTP server, or the plaintext
  path the roadmap preserves for exactly this — not a change to the verification code.
- `manager/` already meets the same problem from the other side: `docs/m2-manager.md` anchors
  its device certificate in the past (`notBefore` 2020-09-13) because a window minted at a
  wrong "now" misbehaves in both directions on a board with no RTC.
- On mips32r2/musl `time_t` is 32-bit, so the clock cannot represent a date past
  2038-01-19 and any certificate window that ends after it is unverifiable. That limit is
  the kernel and ABI's, and it applies to the Go daemon on the same board. `formatUtc`
  refuses to print a value the platform cannot hold rather than wrapping it into a
  plausible-looking year.

Two notes for whoever reads `mbedtls_time()` next: translate-c types its return as 64-bit on
every target, while mips32r2 musl returns 32 bits, so the upper half comes back as register
garbage — measured on this branch at `7714456335353380864` where `clock_gettime` says
`1796161834`. `verifyDetail` reads `CLOCK_REALTIME` directly and converts it with the
library's own `mbedtls_x509_time_gmtime`, which is both correct and the same calendar the
comparison used.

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

The device's UART hands bytes over one at a time, so a serial descriptor that is always
polled wakes the process once per byte: about 205 steps for a second that brings one
203-byte reply. Once a reply has started, `Link.quietUntil` gives
the time its missing bytes need at 9600 8E1 (1.146 ms each, plus 4 ms), and until then
only the serial descriptor is left out of the poll set; the broker, the resolver, signals
and every other deadline wake the loop as before. The first byte of a frame still wakes it
at once. The wait counts from the last byte received, so a truncated frame gets one of at
most 296 ms and then the port is polled normally, with the stall timer behind it. A lost
port is noticed when that wait ends. The kernel buffers 4096 bytes meanwhile, and the
longest wait is worth about 260. `run.py`'s `serial_paced` scenario replies at the real
line speed and holds the loop to it.

A port that will not come back is one of the few failures this device can have that the
operator can do something about, so the reason survives the trip from the syscall to the
log: `serial reopen failed: NoDevice`, `Permission`, `Busy`, `Termios` or `OpenFailed`.
One line per attempt, and the attempts are what the reopen backoff rate limits — 1 s,
then 2, 4, 8, 16, and every 30 s after that. A pulled USB adapter therefore says so
six times in the first minute and twice a minute forever, which is legible; a line per
loop step would be 7,200 lines a minute about one fact.

## Testing

Four suites, 317 tests, run by `zig build test`:

| Suite | Tests | What it covers |
| --- | --- | --- |
| `zig/tests/root.zig` | 151 | The C-free layer, against a real kernel: PTY, sockets, resolver, loop, config, discovery. |
| `zig/src/self_test.zig` | 75 | The `test` blocks inside the core modules, which `zig test` only runs if a root references them. |
| `zig/net/tests.zig` | 70 (4 skipped) | MQTT, TLS, certificate dates and the broker composite, against loopbacks and a TLS server. |
| `zig/src/daemon_test.zig` | 21 | The daemon with injected files, clock, serial and broker: no sockets, no threads. |

The four skips are the server-role TLS tests: `ghm_mbedtls_config.h` does not build
`MBEDTLS_SSL_SRV_C`, and the client-side handshake is what ships.

The same suites compile for `mips-linux-musleabi`, and the binaries run under
`qemu-mips-static` (151, 75, 66 + 4 skipped, 21 pass). Two assertions are gated on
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
| `tls_verify` | A certificate with the wrong hostname is refused and the log says `name mismatch`; the broker's own log shows it never accepted a session for that client id, so nothing was published; the daemon stays alive and retries on TLS. |
| `tls_dates` | A broker whose certificate is expired, and one that is not valid yet: refused, with the fault and the clock it was compared against in the log, no broker session, no downgrade, the pump still polled. Then the control — same CA, window open — connects and publishes, so the negatives have an instrument that can read a positive. |
| `tls_no_ca` | `MqttUseTLS` without a CA file: the daemon refuses to start (CE-021). |
| `serial` | Junk, truncated and garbled frames; the link recovers; a silent port loses the link at the stall timer. |
| `config` | A missing file, a malformed line, an unknown key. |

71 checks pass natively and 68 for MIPS under qemu; the three that do not run there
are the serial assertions inside the TLS and serial scenarios, skipped with the other PTY
assertions for the reason above.

## What P3 does not prove

Three requirements are partly met. They are listed here so a green CI is not read as a pass
on them; each one is a gate for a later stage, not a note in a margin.

1. **Trustworthy time is not established — only reported.** The daemon refuses chains that
   are out of date according to the system clock, and prints that clock. It cannot tell a
   correct 1970 from a wrong one, and nothing in the code tries. Passing the roadmap's
   "TLS cold boot" gate needs measurements from the board, none of which exist in this
   repository: what `date` reads the moment the init script starts the daemon after a cold
   power cut, how long `sysntpd` takes to step it with and without WAN, and what an operator
   on a network with no time source is supposed to do (a LAN server, or plaintext). P4 owns
   the answer, because the answer is provisioning.
2. **The entropy thresholds are not validated on 3.14.** The gate is real and fail-closed:
   it starts closed, needs a full 32 bytes from `/dev/urandom` plus
   `/proc/sys/kernel/random/entropy_avail` at or above `POOL_BITS_MIN` (128), refuses to open
   if the estimate cannot be read, reseeds on a timer, and nothing in the project draws
   security randomness from `std.Random`. What is *not* validated is the number 128: it was
   chosen from what a 3.14 input pool can plausibly hold after interrupt jitter, not from
   measurement on this hardware, and `docs/m1-recovery-foundation.md` still lists "128 bits
   by first rc.local" as an open boot-time measurement. If a real cold boot never reaches
   128, TLS never starts on that device — a safe failure, but a failure an operator will
   experience as "the daemon does not publish".
3. **The seed file is described and not wired.** `entropy.Sources.seed_file` defaults to ""
   (disabled), no configuration key sets it, and `Gate.persist` has no caller outside its own
   unit tests. So the cross-reboot state that `entropy.zig`'s header motivates — "the first
   TLS handshake after a power cut as strong as the last one before it" — does not exist in
   the shipped daemon. It cannot be wired here honestly: a seed file is durable state that
   holds key material, and its write path, permissions, rotation and wear belong to the
   overlay story that is P4. Either it lands there or the mechanism is deleted; leaving it
   documented-but-absent is the worst of the three options, which is why it is written down
   twice.

No unvalidated seeding heuristic, no custom crypto, and no platform entropy source was added
to soften any of the above.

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
