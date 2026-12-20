# Compatibility Exceptions

This document records intentional deviations from Go oracle behavior in the Zig
implementation. Each entry includes rationale, the affected behavior, and references
to tests proving the new behavior.

## Format

Each entry has:
- **ID**: unique identifier
- **Category**: security, reliability, or correctness
- **Go behavior**: what the Go implementation does
- **Zig behavior**: what the Zig implementation does instead
- **Rationale**: why this is safer/better
- **Test**: which test proves the new behavior

## Exceptions

### CE-001: Readonly enforcement on all mutating commands

| Field | Value |
| --- | --- |
| Category | Security |
| Go behavior | `Readonly` is declared in Config but never enforced. All commands pass through to the serial queue regardless of configuration. |
| Zig behavior | When `readonly = true`, `validateAndEncode` rejects ALL mutating commands (including SendRawValue) with `PolicyError.ReadonlyEnforced`. Only telemetry reads and queries are allowed. |
| Rationale | The roadmap mandates Readonly enforcement as a security requirement (docs/zig-migration.md § Security requirements). Go declares but never checks this field — an acknowledged vulnerability. |
| Test | `policy_test.test.readonly rejects all commands` — verifies all 14 CommandId variants are rejected when readonly=true |

### CE-002: Reject invalid hex in SendRawValue before enqueue

| Field | Value |
| --- | --- |
| Category | Security |
| Go behavior | `HandleSendRawValue` calls `hex.DecodeString(payload)`. On error, it logs the error but proceeds to call `queueCommand(command)` with the partially decoded (or empty) byte slice. This means invalid hex input still queues potentially truncated or empty data. |
| Zig behavior | `validateAndEncode` rejects invalid hex (odd length, non-hex characters) BEFORE enqueue. Returns `PolicyError.InvalidHexChar` or `PolicyError.InvalidHexLength`. No data reaches the queue. |
| Rationale | The roadmap states "Reject invalid hexadecimal input" and "Validate command syntax, range, authorization policy and frame lengths before enqueueing" (docs/zig-migration.md § Security requirements). Queueing empty bytes wastes queue space and creates ambiguous serial writes. |
| Test | `policy_test.test.empty input rejected` verifies empty commands are rejected; `commands.encodeSendRawValue` returns error for odd-length hex and non-hex characters, tested implicitly through the raw_values differential test |

### CE-003: Validate frame length before enqueue

| Field | Value |
| --- | --- |
| Category | Reliability |
| Go behavior | No explicit frame length validation before enqueue. Commands of any length are queued. |
| Zig behavior | `validateFrameLength` checks frame_len >= 2 and <= 111. The queue rejects empty inputs. |
| Rationale | The roadmap states "Validate... frame lengths before enqueueing" (docs/zig-migration.md § Security requirements). A single-byte "command" cannot produce a valid serial transmission. |
| Test | `policy_test.test.frame length validation` |

### CE-004: Bounded queue drops newest, not oldest

| Field | Value |
| --- | --- |
| Category | Reliability |
| Go behavior | When the queue is full (256), Go drops the NEWEST command: "Command queue full (256), dropping the newest command". |
| Zig behavior | Same behavior: returns `QueueError.QueueFull` and does not enqueue. |
| Rationale | No deviation from Go behavior. This entry documents the policy choice: preserving already-queued commands (which were closer to execution) rather than replacing them with newer ones that arrived later. This matches Go and prevents command reordering. |
| Test | `queue_test.test.queue full rejection` |

### CE-005: Bounded receive buffer, frameless bytes discarded

| Field | Value |
| --- | --- |
| Category | Reliability |
| Go behavior | `Comms.buffer` is a `bytes.Buffer` that grows without limit. Every byte read from the port is appended, and bytes before a `0x71` sync marker stay buffered until a marker appears. A port that emits continuous non-protocol noise (a wrong device on the adapter, a line fault) grows the buffer until the process is OOM-killed, and a partial frame from a dead connection can be completed by bytes from the next one. |
| Zig behavior | `serial.Link` owns a fixed `RX_CAPACITY` (1024 bytes, > one 203-byte frame). On each extract, bytes before the first `0x71` are dropped, and if the buffer holds no `0x71` at all it is discarded whole (`Stats.discarded_bytes`). A link loss drops the buffered partial frame immediately (`Stats.stale_frames`), so the next connection starts from an empty buffer. |
| Rationale | The device has 64 MiB of RAM and no swap; an unbounded buffer turns a noisy line into a reboot loop. Dropping frameless bytes cannot lose telemetry: a byte sequence with no `0x71` can never be a valid frame, because every frame starts with that sync byte. Dropping the partial frame on reconnect matches what Go's own `readSerial` does when a command is answered after a reconnect — a frame assembled across two connections is not a real device response. |
| Test | `serial_test.test.garbage without a sync byte is dropped, keeping the buffer bounded`, `serial_test.test.reconnect discards the partial previous packet`, `serial_test.test.frame split across reads is assembled` (a frame that does span reads is still reassembled) |

### CE-006: End-of-file on the serial descriptor loses the link at once

| Field | Value |
| --- | --- |
| Category | Reliability |
| Go behavior | `readToBuffer` ignores `io.EOF` (`if err != nil && err != io.EOF`) and only reopens the port once the stall timeout expires, up to 30 s later. |
| Zig behavior | `serial_posix.Device.read` reports a 0-byte read as `ReadError.Io`, so the link closes, the partial frame is dropped and a reopen is attempted immediately (rate limited by the reopen backoff). |
| Rationale | On a non-blocking descriptor a 0-byte read means end of file, i.e. the tty peer is gone and every later read will report the same thing. Waiting for the stall timer only delays recovery. Real adapter removal reports `EIO` instead, which Go already treats as fatal, so both paths converge on the same action sooner. |
| Test | `serial_test.test.pty: closing the master mid-frame loses the link and clears the buffer` |

### CE-007: Configuration parse errors are fatal, not logged and ignored

| Field | Value |
| --- | --- |
| Category | Security |
| Go behavior | `ReadConfig` calls `toml.DecodeFile`, logs the error with `logger.Error` and returns the struct anyway. A file that fails to decode part-way leaves the remaining options at their zero values and the daemon keeps running: a typo in `MqttUseTLS`, `MqttCaCertFile` or `Mqtt_topic_base` silently changes the security posture or the topic layout. A missing file is treated the same way (logged, then run with an empty config). |
| Zig behavior | `config.parse` reports the first syntax, type, duplicate-key or range problem with its line number, and the caller must not use the partially filled struct. The daemon exits instead of starting. A missing file is still survivable (it is the first-boot state before USB provisioning) and only warns. |
| Rationale | The roadmap requires "fail closed ... never silently downgrade to plaintext" and "explicitly warn/error on deprecated insecure options rather than silently ignoring them" (docs/zig-migration.md § Security requirements, § Compatibility). Falling back to zero values is a downgrade path. Unknown keys stay ignored, exactly like Go's `MetaData.Undecoded()`, so forward-compatible files keep working. |
| Test | `config_test.test.unknown keys are ignored and reported in document order` (unknown keys still accepted); `config.test.wrong type is rejected, not coerced`, `config.test.duplicate keys are rejected`, `config.test.unsupported value shapes are rejected` (previously silent downgrade paths) |

### CE-008: Poll and refresh intervals are clamped instead of spinning

| Field | Value |
| --- | --- |
| Category | Reliability |
| Go behavior | `PoolInterval := time.Second * time.Duration(config.ReadInterval)` and `ClearActData` sleeps for `time.Duration(config.ForceRefreshTime) * time.Second`. With the option absent (zero) both become 0, so the poll loop sends queries as fast as the serial write returns and the refresh loop clears the published-value cache in a hot loop on a single-core MIPS device. |
| Zig behavior | `config.pollIntervalMs` clamps to a 1 s minimum, `forceRefreshMs` returns 0 meaning "refresh disabled", and `config.parse` records `Warning.read_interval_invalid` so the operator sees the misconfiguration at startup. `stallTimeoutMs` keeps Go's `max(5 * ReadInterval, 30 s)` formula on the clamped value. |
| Rationale | The stored value is unchanged, so a corrected file behaves identically to Go; only the degenerate zero case differs, and there an endless busy loop on a heat-pump controller is a failure mode, not a feature. |
| Test | `config.test.negative interval parses, then clamps at the accessor`, `config.test.stall timeout follows Go's max(5*interval, 30s)`, `config.test.empty configuration leaves every option at its zero value` |

### CE-009: A saturated MQTT outbox defers telemetry instead of blocking the reader

| Field | Value |
| --- | --- |
| Category | Reliability |
| Go behavior | `readSerial` decodes a frame and calls `publish` for every changed topic; `publish` waits up to `publishTimeout` (1 s) for the Paho token. With a slow or unreachable broker that wait happens on the serial reader goroutine, so up to 95 s of reads can be stuck behind one frame while the kernel's tty buffer fills and frames are lost. The availability transition is lost the same way: `publishSerialStatus` gives up after 1 s and only logs. |
| Zig behavior | The loop hands messages to the MQTT outbox and never waits for delivery. When the outbox is full, `telemetry.Cache` leaves the affected slots un-cached and `loop.Loop` retries them with the next frame; the refused count is exported as `Stats.telemetry_deferred`. A refused `Status` publish keeps `offline_pending` set and is retried every `STATUS_RETRY_MS`, and a valid frame outranks a pending `offline` because it is direct proof of the link. |
| Rationale | The roadmap requires the loop to never block serial reads on the broker, and telemetry values are latest-wins: republishing from the cache is lossless, unlike dropping. The value a subscriber sees can be one poll interval older than in the Go case, which is the same delay an unreachable broker already imposes. |
| Test | `loop_test.test.a full outbox defers telemetry without stopping the poll`, `loop_test.test.a refused offline status is retried until the broker takes it`, `telemetry.test.a refusing sink stops the diff and the cache keeps the old value` |

### CE-010: Commands are consumed at the moment they are written, not after delivery

| Field | Value |
| --- | --- |
| Category | Reliability |
| Go behavior | `sendNextQueuedCommand` peeks, writes, and calls `consumeCommand` unless the error is `ErrNotOpen`. The three goroutines reach the queue through `commandsMu`, so a handler can enqueue between the peek and the consume. |
| Zig behavior | One owner: the loop is the only writer and reader of `queue.CommandQueue`, so the peek/send/consume sequence cannot interleave. `queue.CommandQueue.consume` is kept as a separate step, and an ambiguous write (`PartialWrite`, `LinkLost`) consumes the command exactly like Go, while `NotOpen` leaves it queued. |
| Rationale | Removing the mutex removes the race, and the ambiguity rule is a safety property, not an optimisation: replaying a partially written command can put the heat pump into a state nobody requested. Recorded because the code shape differs even though the observable behaviour matches. |
| Test | `loop_test.test.an ambiguous write consumes the command and it is never replayed`, `loop_test.test.a command stays queued while the port is down and costs no pause`, `loop_test.test.queued commands expire on the loop clock` |

### CE-011: TLS waits for a verified entropy source instead of starting regardless

| Field | Value |
| --- | --- |
| Category | Security |
| Go behavior | `MakeMQTTConn` dials TLS as soon as the broker is configured. Go's `crypto/rand` reads `/dev/urandom` on Linux and never fails on an old kernel, so the handshake proceeds even when the pool has been up for seconds with no RTC and no hardware RNG. Nothing in the log says whether the session key came from a healthy pool. |
| Zig behavior | `entropy.Gate` is closed until a full 32-byte `/dev/urandom` read succeeds *and* `/proc/sys/kernel/random/entropy_avail` is at least `POOL_BITS_MIN` (128). The TLS layer draws randomness from that gate only, so while it is shut, TLS connections are refused and the daemon keeps running the serial poll; `Gate.service` retries on a 1 s → 30 s backoff. A missing `/proc` estimate also keeps the gate shut (`allow_unknown_pool = false`). |
| Rationale | The CZ-TAW1B has no RTC, no hwrng, and runs kernel 3.14, which predates `getrandom(2)` (`spike/REPORT.md` §1.2). Zig's own secure default falls back to seeding from PID plus `CLOCK_REALTIME` on that kernel and reports success, which is why this module never asks `std.Random` for randomness. Waiting to publish telemetry over a weak session key is better than establishing one: plaintext is a configuration choice, a predictable key is a silent failure. Cold boot after a power cut is therefore the case where MQTT starts late, and the seed file exists precisely to shorten it. |
| Test | `entropy.test.a cold pool keeps the gate closed`, `entropy.test.an unreadable pool estimate closes the gate unless allowed`, `entropy.test.a closed gate retries on a bounded backoff, not every call`, `entropy.test.a stale gate is refreshed, and a failed refresh closes it`, `entropy.test.the generator is closed until a full seed arrives` |

### CE-012: Broker host names resolve through a non-blocking stub resolver

| Field | Value |
| --- | --- |
| Category | Reliability |
| Go behavior | The broker dial goes through libc `getaddrinfo`, which blocks until the resolver answers or gives up: with the shipped `resolv.conf` that is up to five seconds per attempt, per server, per address family. Go runs it on a goroutine so only the MQTT connect is delayed. |
| Zig behavior | `net/dns.zig` sends one A/AAAA query per `service` call on a non-blocking UDP socket, validates the transaction ID and the question section, rotates to the next `nameserver` after a timeout and doubles the timeout up to a cap. Failures are named (`no_servers`, `timeout`, `nxdomain`, `truncated`, `name_too_long`) and the deadline the resolver still needs is exported so the loop can sleep until it matters. A numeric address never reaches the resolver: `parseIpLiteral` turns it into a socket address directly. |
| Rationale | The daemon owns exactly one thread, and that thread also has to read the serial port every second. A blocking resolver means a DNS outage is a polling outage, which the watchdog cannot tell apart from a dead pump. The device has no RTC and a 3.14 kernel, so even the retries are cheap in wall-clock terms only if nothing blocks. |
| Test | `dns_test.test.timeout exhausts retries then fails as timeout`, `dns_test.test.server rotation after timeouts cycles to next server`, `dns_test.test.exponential backoff doubles timeout`, `dns_test.test.resolver fails with no_servers when none configured`, `dns_test.test.buildQuery produces valid header` |

### CE-013: /etc/hosts and search domains are not consulted

| Field | Value |
| --- | --- |
| Category | Correctness |
| Go behavior | `getaddrinfo` answers from `/etc/hosts` before any query, and appends each `search` suffix (subject to `options ndots`) until one resolves. |
| Zig behavior | `parseResolvConf` reads `nameserver` lines and ignores `search`, `domain`, `options` and everything malformed. The name in `[mqtt] broker_url` is queried exactly as written. |
| Rationale | The only name the daemon resolves is the broker, which is a configuration value the installer typed; a host alias that only exists in `/etc/hosts` is not something this device can be shipped with, and appending search suffixes would send an internal host name to whatever resolver the ISP handed out. Failing fast on the literal name turns a typo into one log line instead of four timeouts. |
| Test | `dns_test.test.parseResolvConf ignores search, domain, options, empty`, `dns_test.test.parseResolvConf garbage file yields zero servers`, `dns_test.test.resolver fails with name_too_long` |

### CE-014: The answer wins in the order the server sent it, A before AAAA

| Field | Value |
| --- | --- |
| Category | Correctness |
| Go behavior | The dual-stack dialer queries both families and interleaves the results (Happy Eyeballs), preferring IPv6 when a route exists. |
| Zig behavior | The resolver returns one address: the first A record in the answer, or the first AAAA only when the answer carries no A record. |
| Rationale | The resolver has one socket and one outstanding query; keeping two candidate families alive would mean a connect state machine that retries between addresses, which is the part of the design the loop cannot afford. The heat pump network this device joins is IPv4, and the difference only shows up on a broker host with both records — where the IPv4 answer is the one the operator can reach. |
| Test | `dns_test.test.A preferred over AAAA when both are in the response`, `dns_test.test.well-formed A answer resolves to expected 4 bytes`, `dns_test.test.well-formed AAAA answer resolves to expected 16 bytes` |

### CE-015: A truncated answer is an error, and is not retried over TCP

| Field | Value |
| --- | --- |
| Category | Correctness |
| Go behavior | The Go resolver advertises EDNS0 and, on `TC=1`, re-asks over a TCP connection with a 1240-byte UDP payload advertised. |
| Zig behavior | `truncated` is a query failure: the resolver abandons that answer and tries again, with the next server and a longer timeout. There is no TCP path in the resolver. |
| Rationale | A broker host record answered from a normal authoritative server is a handful of bytes; truncation here means the server is doing something else (anycast, a captive portal, a reflected flood). Retrying is the right reaction, and a TCP fallback would put a second connection state machine inside a resolver whose whole purpose is to never own a blocking socket. |
| Test | `dns_test.test.truncated flag (TC=1) fails as truncated`, `dns_test.test.packet shorter than header is rejected as malformed`, `dns_test.test.malformed RDLENGTH beyond packet is rejected`, `dns_test.test.CNAME chain exceeding hop limit fails as cname_loop` |

### CE-016: Response forgery is answered by TLS, not by the resolver

| Field | Value |
| --- | --- |
| Category | Security |
| Go behavior | The libc resolver randomizes the source port and may use `options edns0`/0x20 query-case encoding, and a system could have `trust-anchor` configured; whatever it does, Go never checks that the answer matches anything other than the name it asked for. |
| Zig behavior | Validation is the 16-bit transaction ID drawn from `entropy.Gate`, plus a byte-exact match of the question name and type, plus the restriction that the datagram must come from a configured `nameserver`. There is no 0x20 QNAME casing and no DNSSEC. |
| Rationale | A forged answer can only change which host the daemon opens a socket to. With `mqtt+tls://` that host must then present a certificate that chains to the configured CA and matches the configured name, and the TLS layer refuses to start without either (CE-018), so a DNS-level attack does not become a man-in-the-middle of the session. A resolver hardening path would be theatre next to that check, and DNSSEC anchors on a device with no RTC cannot be validated anyway. |
| Test | `dns_test.test.wrong transaction ID causes retry, not resolution`, `dns_test.test.wrong question type in response does not resolve`, `dns_test.test.random byte stream never panics and never returns resolved for wrong name` |

### CE-017: IPv4 addresses written inside an IPv6 literal are not accepted

| Field | Value |
| --- | --- |
| Category | Correctness |
| Go behavior | `net.ParseIP("::ffff:1.2.3.4")` succeeds and yields the IPv4 address 1.2.3.4. |
| Zig behavior | `parseIpLiteral` rejects the mixed form; an IPv6 literal must be written in hex groups. |
| Rationale | The mixed form exists to let one address type be spelled in another's notation, and the daemon would then have to decide which family to dial from a string that claims both. An operator who writes it gets "this is not an address" from the configuration error, not a silently different socket family. |
| Test | `dns_test.test.parseIpLiteral rejects an IPv4 address written inside IPv6`, `dns_test.test.parseIpLiteral accepts IPv6 forms`, `dns_test.test.parseIpLiteral rejects malformed IPv6` |

### CE-018: A retained message on a command topic is dropped

| Field | Value |
| --- | --- |
| Category | Security |
| Go behavior | `startsub` registers one handler for the set topics and acts on every message the broker delivers, including the retained ones it replays the moment the subscription is (re)made. A switch somebody left on in Home Assistant — or a value the broker kept from a session months old — drives the heat pump again on every daemon start and every reconnect. |
| Zig behavior | `Session.handlePublish` drops an inbound PUBLISH that has RETAIN set on a command topic and counts it in `Stats.dropped_inbound`. It is still acknowledged at its QoS, so the broker stops redelivering it, and the same topic is delivered normally the next time a live message arrives. |
| Rationale | A retained message carries no age the client can read, so the daemon cannot tell a command issued now from one issued before the device lost power. Executing it changes the state of a real appliance, which is the one thing an unrequested message must never do. Telemetry and discovery topics are unaffected: a retained value there is the current state, which is what they are for. |
| Test | `mqtt_test.test.retained messages on a command topic are dropped` (the same topic still accepts a live message), `mqtt_test.test.a message on a topic that was not subscribed to is ignored` |

### CE-019: The outbox keeps one value per topic, and Status overtakes

| Field | Value |
| --- | --- |
| Category | Reliability |
| Go behavior | Each changed topic is published through its own Paho call, so every value is queued and sent in order, and a broker outage means the whole backlog is replayed after reconnect — with the 1 s token wait of CE-009 in front of it. |
| Zig behavior | `Session.offer` writes into a fixed 48-slot outbox keyed by topic: a new value for a topic that is already waiting replaces the old one, and the packet identifier for a QoS 1 publish is only taken when the message actually goes out. `Status` has priority over telemetry, so the availability message is not stuck behind 95 sensor values, and an unacknowledged QoS 1 publish is re-sent from the same slot. |
| Rationale | Every message the daemon publishes is a statement about the current state of the pump, so an old value is not history, it is a lie about now. Coalescing is what keeps the outbox bounded on a device with 64 MiB of RAM and no swap: a broker that stays down for an hour costs 48 slots, not an unbounded queue. |
| Test | `mqtt_test.test.publishes queued during an outage coalesce to one value per topic`, `mqtt_test.test.status overtakes telemetry and qos 1 waits for its ack`, `mqtt_test.test.an unacknowledged qos 1 publish is re-sent, then the session is dropped`, `mqtt_test.test.outbox pressure is reported as backpressure` |
### CE-020: TLS 1.2, and nothing else

| Field | Value |
| --- | --- |
| Category | Security |
| Go behavior | `crypto/tls` with no `MinVersion`/`MaxVersion` set: the client offers TLS 1.2 and TLS 1.3 and settles on the newest the broker allows. |
| Zig behavior | The Mbed TLS build omits TLS 1.3 and the client pins `min = max = TLS 1.2` (`ghm_mbedtls_config.h`, `net/tls.zig`). A broker that speaks only 1.3, or only 1.0/1.1, fails the handshake; the daemon retries and never downgrades below 1.2. |
| Rationale | TLS 1.3 in Mbed TLS 3.6 costs flash the 512 KiB overlay does not have, and every broker this device talks to is Mosquitto configured with `tls_version tlsv1.2`. 1.2 with the AEAD suites in the config header has no known downgrade problem. Failing loudly is the point: a client that quietly accepted 1.0 would be worse than one that refuses to connect. |
| Test | `tls_test.test.integration: the ClientHello on the wire is TLS 1.2 and carries the SNI name`, `tls_handshake_test.test.integration: a full TLS 1.2 handshake, application data, clean shutdown`, and `run.py`'s `tls`/`mtls` scenarios against Mosquitto |

### CE-021: `UseTLS` needs a CA file; the system trust store is not consulted

| Field | Value |
| --- | --- |
| Category | Security |
| Go behavior | `CaFile` empty leaves `tls.Config.RootCAs` nil, which means "use the operating system's trust store" - and on a device whose CA bundle is missing or stale, whether the connection verifies depends on files the daemon never looks at. |
| Zig behavior | With `UseTLS` set and no `CaFile`, the daemon exits before it opens a socket: `ERROR fatal: NoCaFile`. With a `CaFile` it cannot read or parse, the connection attempt fails with `ca_unreadable` / `ca_invalid` and nothing is put on the wire. |
| Rationale | There is no trust anchor on this device that the daemon can assume: the overlay has 244 KiB free, the image ships no bundle, and an update cannot be relied on to maintain one. Refusing to start says in one line what the alternative says after a week of failed reconnects. |
| Test | `tls_test.test.load: missing CA file returns CaUnreadable, nothing half-loaded`, `broker_test.test.an unreadable CA stops the attempt before it reaches the network`, `run.py`'s `tls_no_ca` scenario |

### CE-022: `InsecureSkipVerify` skips verification, not the CA

| Field | Value |
| --- | --- |
| Category | Security |
| Go behavior | `InsecureSkipVerify: true` disables chain and name verification and `CaFile` is never read. A typo in the file is invisible. |
| Zig behavior | Credentials are loaded before the handshake in both modes. `insecure_skip_verify` changes `MBEDTLS_SSL_VERIFY_NONE` for the peer's certificate; the CA still has to exist, parse and fit in `MAX_PEM_SIZE`, or the attempt fails. |
| Rationale | The option exists for a broker with a self-signed certificate, where the operator has the CA and wants the name check off, not for connecting to nothing in particular. Loading the file anyway keeps the two failure modes apart: "I pointed at the wrong file" is reported as such instead of showing up later as an unexplained handshake error. |
| Test | `tls_test.test.insecure_skip_verify: still requires the CA to be loadable`, `tls_handshake_test.test.integration: insecure_skip_verify connects to that same untrusted peer`, `run.py`'s `tls_verify` scenario |

### CE-023: `OSCommand` is not implemented

| Field | Value |
| --- | --- |
| Category | Security |
| Go behavior | With `EnableCommand = true`, the daemon subscribes to `<set_base>/OSCommand` and runs the payload with `exec.Command(argv[0], argv[1:]...)`, publishing the combined output to `<set_base>/OSCommand/out`. The process runs as the daemon, which is root on this device. MQTT credentials are in the same config file the broker is. |
| Zig behavior | The topic is never subscribed. A message that reaches the daemon anyway - the compatibility wildcard filter still matches it - is counted in `Stats.commands_refused`, reported as `OSCommand refused: not implemented in this build`, and nothing is executed. Startup logs `config: EnableCommand is set; this build does not implement OSCommand` once, so a configuration that expects it learns at start rather than after a silent no-op. |
| Rationale | Arbitrary command execution as root, reachable by whoever can publish to the broker, is the largest privilege the old daemon had, and docs/recovery-access.md removes it from the design. Anything that needs a shell on this device already has SSH. |
| Test | `daemon_test.test.OSCommand is not subscribed and is refused when it arrives anyway`, `daemon_test.test.every set topic is subscribed at QoS 2, with the compatibility filter` |

### CE-024: A command payload that is not a number is refused, not sent as zero

| Field | Value |
| --- | --- |
| Category | Correctness |
| Go behavior | Every handler reads the payload with `strconv.Atoi`; every one checks the error but `HandleSetOperationMode`, which does `a, _ := strconv.Atoi(...)`. An empty or garbled payload there becomes mode 0 and the daemon writes the "Heat" frame to the heat pump. |
| Zig behavior | `parseI32` returns `error.InvalidPayload`, `policy.validateAndEncode` maps it to `PolicyError.InvalidValue`, and the command never enters the serial queue. It is counted in `Stats.commands_refused` and logged once per step as `command refused: payload is not valid for that command`. |
| Rationale | A message that arrived by accident, was published before a variable was set, or was replayed from a retained value should not change the state of an appliance. The refusal is visible in both the log and the statistics, so the operator can tell "nothing happened" from "the daemon disagreed". |
| Test | `command_test.test.a payload that is not a number is refused, not encoded as zero`, `daemon_test.test.a payload the encoder rejects never reaches the queue` |

### CE-025: Whitespace and a zero fraction are accepted in a numeric payload

| Field | Value |
| --- | --- |
| Category | Correctness |
| Go behavior | `strconv.Atoi` is given the payload bytes exactly as they arrived: `"45 "` from `mosquitto_pub -m "45 "` and `"45.0"` from a Home Assistant number entity both fail, and the command is dropped. |
| Zig behavior | The payload is trimmed of surrounding whitespace, and an integer written with a fraction that is all zeros is accepted and means the same integer. `1_0`, `0x10`, `1e2` and `45.5` are still refused: Zig's `parseInt` would have accepted the first two, and a fraction that is not zero says nothing about what was meant. |
| Rationale | The producer of these payloads is rarely a hand-typed `mosquitto_pub`: it is an automation that renders a number, and a daemon that silently drops the command because of a trailing newline looks like a broken link instead. The accepted forms are the ones whose value is not in question. |
| Test | `command_test.test.an integer with a zero fraction is accepted, and is the same value`, `daemon_test.test.a payload the encoder rejects never reaches the queue` |

### CE-026: Unknown configuration keys are reported

| Field | Value |
| --- | --- |
| Category | Correctness |
| Go behavior | The TOML decoder collects undecoded keys and the program never looks at them. `MqttSrever = "…"` starts a daemon that connects to the default host and says nothing about the typo. |
| Zig behavior | The keys are collected in document order exactly as Go's decoder reports them (the fixture test still has to match), and each one is then logged: `WARN  unknown config option: <key>`. |
| Rationale | Parity where parity matters - the decoded values and their order - and a warning where silence costs an hour of debugging on a device you have to SSH into. Nothing is refused: an unknown key from a newer version must not stop an older daemon from polling the pump. |
| Test | `config_test.test.unknown keys are ignored and reported in document order`, `config_test.test.shipped sample config matches the Go decode of the same file`, `run.py`'s `config: an unknown key is reported` |

### CE-027: A log line is the level tag, the message and a newline

| Field | Value |
| --- | --- |
| Category | Reliability |
| Go behavior | The logger prefixes each line with a date and time from the device clock, which on a board with no RTC and no NTP answer yet is 1970-ish and wrong. |
| Zig behavior | `daemon.formatLine` writes `INFO `, `WARN ` or `ERROR` followed by the message and a newline, and nothing else. In service, stdout goes to `logger` through the init script (OS/RootFS/etc/init.d/goheishamon-zig), which stamps the line with the system log's time. |
| Rationale | A timestamp that is wrong is worse than none, because it is believed. Where the timestamp belongs is the place that knows what time it is: syslog. Running the binary by hand still produces output that can be read in order, and a caller that wants times can pipe through `awk` or `ts`. |
| Test | `daemon_test.test.a log line is the level tag, the message and a newline` |

### CE-028: Discovery documents are paced, and a deferred run says so once

| Field | Value |
| --- | --- |
| Category | Reliability |
| Go behavior | `PublishTopicsToAutoDiscover` calls `publish` 103 times in a row at startup. Paho queues them in an unbounded slice on a machine with 64 MiB of RAM and no swap, and a broker that is not accepting them yet means the queue grows and the 1 s token wait blocks the caller. |
| Zig behavior | The run offers `DISCOVERY_PER_STEP` documents per loop step into the coalescing outbox (CE-019), and stops when a slot cannot be taken. The first deferral in a run logs `discovery deferred: broker outbox full`; later ones do not, and the completion line says `discovery complete: 103 documents`. Nothing is dropped: the next step resumes from `disc_next`. |
| Rationale | One packet is written per service round, so an unbounded burst at the moment the broker comes back would fill the outbox with the least useful thing - old values - while the pump's current state waits behind it. A warning repeated once per document is 96 lines that say one thing, on a device whose log lives in 244 KiB of free overlay. |
| Test | `daemon_test.test.coming online publishes the discovery documents, a few per step`, `daemon_test.test.a saturated outbox defers discovery instead of dropping it` |

### CE-029: A stop says goodbye, and SIGHUP means stop

| Field | Value |
| --- | --- |
| Category | Reliability |
| Go behavior | No signal handler at all: SIGTERM kills the process, the TCP connection drops, and the broker publishes the Last Will (`<base>/Status` = `offline`, retained, QoS 1). SIGHUP does the same. |
| Zig behavior | SIGTERM, SIGINT and SIGHUP request the graceful end: stop polling, publish `<base>/Status` = `offline` retained at QoS 1 ahead of what else is queued, flush within `FLUSH_BUDGET_MS`, send DISCONNECT, exit 0. `stopping: <n> message(s) queued` reports what was still waiting, `stopped after <n>ms of flush` how long it took. If the socket will not accept the goodbye the deferral is logged and the Will is left to the broker; if the broker never answers, the flush budget expires and the process still exits. |
| Rationale | A DISCONNECT tells the broker not to publish the Will, so a graceful stop that published nothing would leave Home Assistant showing a pump that was stopped on purpose as online. Taking the same action on SIGHUP is what procd's restart does, and an upgrade that had to be killed to take effect is an upgrade with a stale dashboard. |
| Test | `daemon_test.test.a stop flushes, sends DISCONNECT and finishes`, `daemon_test.test.a stop against a broker that stopped reading still finishes`, `run.py`'s `SIGTERM exits cleanly` and `goodbye marks the pump offline` checks |

### CE-030: Resynchronisation clears a backlog in one iteration, not one byte per 10 ms

| Field | Value |
| --- | --- |
| Category | Reliability |
| Go behavior | `readSerial` calls `Comms.Read()` once per loop iteration and sleeps 10 ms between calls (`taw2mqtt.go:936`-962). Each `Read()` attempts one packet, so discarding bytes costs one iteration each: a buffer whose contents hold no `0x71` at all clears at about 100 bytes/s, and a corrupt frame that makes the parser rule out 202 candidate sync bytes takes about 2 s. |
| Zig behavior | `Loop.serviceSerial` drains until the buffer stops moving, up to `MAX_WORK_PER_STEP` (1024) iterations per step. Bytes rejected while resynchronising do not count against `MAX_FRAMES_PER_STEP` (4), which bounds delivered packets only. |
| Rationale | Go's interval is a CPU throttle, not a semantic: nothing in the protocol requires the next discarded byte to wait for a timer. Counting rejects against the delivered-frame budget made the worst case one byte per poll interval — 202 s for one corrupt frame — and that is what the slower CI runner turned into two failing integration checks. Same framing rules, same bytes dropped, recovery bounded by the amount of work rather than by wall-clock pacing. |
| Test | `loop_test.test.bytes discarded while resynchronising do not cost the reply behind them`, `loop_test.test.a bad checksum does not starve the good frame queued behind it`, `loop_test.test.the drain is bounded even when nothing it finds is a packet` |

### CE-031: A missing keepalive is 60 s, and a half-open link is noticed while publishing

| Field | Value |
| --- | --- |
| Category | Reliability |
| Go behavior | `MqttKeepalive` absent or `0` is handed to Paho as a zero duration, and Paho then sends no PINGREQ at all. With a keepalive set, Paho pings once either direction has been quiet for the keepalive and waits `PingTimeout` (10 s) for the answer. |
| Zig behavior | `config.keepaliveSec` returns 60 s for an absent, zero or negative value; the stored value is unchanged. The session pings once nothing has been *received*, or nothing sent, for `keepalive - 5 s`, never while a packet is half written, and declares the link dead when the PINGREQ goes unanswered for `mqtt.pingTimeoutMs` (half the keepalive, 10 s minimum, so 30 s at 60 s) measured from the ping itself, or when a write stays stuck that long past the ping's due time. Acks owed to the broker and QoS 1 resends wait for a partly written packet instead of being written over it. The TCP socket also sets `TCP_USER_TIMEOUT` (90 s) and `SO_KEEPALIVE` (probes after 60 s idle, every 10 s) as a kernel backstop: unacknowledged data or unanswered probes end the connection 90 s after the peer was last heard from (with the user timeout set, Linux ignores `TCP_KEEPCNT`). |
| Rationale | Telemetry is QoS 0, so nothing ever comes back for it. Timing pings and their answers from the last *write* let a device that publishes every few seconds sit on a half-open connection (Wi-Fi roaming, a NAT that dropped the flow) indefinitely while the broker had long since published the Will (issue #84). Detection now takes at most 85 s at the default keepalive, inside the broker's own 1.5 × keepalive. Zero has never been documented as "off", and the manager only offers 10-3600 s. |
| Test | `mqtt_test.test.a silent broker is detected even while qos 0 telemetry keeps flowing`, `mqtt_test.test.a ping goes out while telemetry is flowing and its deadline ignores later writes`, `mqtt_test.test.an answered ping keeps a publishing session up, one ping per interval`, `mqtt_test.test.a ping due during a partial write waits for it instead of corrupting the stream`, `mqtt_test.test.a write stuck past the ping timeout ends the session`, `mqtt_test.test.an ack owed during a partial write follows it instead of splicing into it`, `mqtt_test.test.a qos 1 resend due during a half-written ping waits for it`, `config.test.a missing or non-positive keepalive means 60 s, not no keepalive` |

### CE-032: `LedMode` is a known key that the collector ignores

| Field | Value |
| --- | --- |
| Category | Correctness |
| Go behavior | The Go struct has no `LedMode`, so the decoder reports it as undecoded and the program never looks at it (CE-026's baseline). There is no bottom LED mode in Go. |
| Zig behavior | `LedMode` is in the collector's key whitelist, so it is neither ignored-and-warned nor applied: the collector parses it like any key (a repeated key is still a duplicate error, a value that is not a TOML scalar is still refused) and does nothing with the value. It is read only by `goheishamon-buttons`, which selects the bottom LED mode (`link`, `network`, `off`). The web console sets it through root (`goheishamon-manager led-mode-*`), which writes one canonical `LedMode = "<mode>"` line and collapses a repeated key. That root side is a line scanner, not a TOML parser: it refuses any file in which a string may span lines, which the collector joins into one logical line and the scanner would not follow: `"""` or `'''` anywhere, or any line (a comment included) whose value after its first `=` opens a `"` or `'` string that does not close on that line. So it does not turn a file the collector accepts into one it refuses. The only way it can make a refused file acceptable is by replacing or removing bad `LedMode` lines. |
| Rationale | A v2-only key that the v2 watcher owns must not make the collector log `WARN  unknown config option: LedMode` on every start. The collector is not given the value, so there is no second reader to disagree with the watcher. |
| Test | `config.test.LedMode is a known key: it parses, changes nothing and is not reported`, `led.test.LedMode parsing accepts only what the collector accepts, else link` (buttons) |

### CE-033: Extra data block (`0x21`) on pumps that advertise it

| Field | Value |
| --- | --- |
| Category | Correctness |
| Go behavior | Sends only the periodic `0x10` query. A frame whose fourth byte is `0x21` fails `checkHeader` and is discarded. There is no `ExtraDataBlock` key (CE-026 would report it). |
| Zig behavior | Follows HeishaMon, with two guards: two valid main frames in a row with byte `0xC7 >= 3` mark the pump as having the extra data block (HeishaMon takes one; latched), and a `0x21` frame counts only as the answer to an extra query still outstanding (HeishaMon treats any `0x21` reply as detection; here it neither detects the block nor is published, and is counted in the loop's `extra_dropped` statistic). After that, one poll slot in five (`EXTRA_POLL_EVERY`) sends `0x71 0x6c 0x01 0x21` + zeros instead of the periodic query; queued commands keep priority and there is never more than one request per slot. Extra queries count in the readiness record's `polls`. A 203-byte `0x21` reply to an outstanding extra query is accepted as a valid frame (any other length with that type byte is not), counts as a good reply for availability, and is decoded into HeishaMon's XTOP0..XTOP5 (`<root>/extra/<Name>`, little-endian u16 minus one, raw 0 → `-1`), changed-only, QoS 0, not retained, refreshed by `ForceRefreshTime`. A pump that advertises the block but leaves three extra queries in a row unanswered gets one `WARN` line per streak; its main topics and availability are unaffected. With `HAAutoDiscover`, six power sensors are announced at `homeassistant/sensor/<node_id>/<Name>/config` (CE-034) with `unique_id` `Aquarea-<login>-extra-<i>`, only after the first `0x21` reply, so a pump that merely claims the block never gets them in Home Assistant's registry. `ExtraDataBlock = false` (default `true`) restores Go's wire traffic and topics: the query is never sent, so every `0x21` frame is unsolicited and dropped (no availability republish, nothing published), although, unlike Go, the link's read statistics still count it as a good read. |
| Rationale | K/L series pumps report their power readings only in this block; the main frame's power topics are not valid on them (HeishaMon MQTT-Topics.md). Gating on the pump's own flag keeps every other pump byte-for-byte on Go's traffic, and asking for two advertising frames keeps a single frame whose damage the 8-bit checksum happened to cancel from starting the queries for good. The same damage can turn a main frame's type byte `0x10` into `0x21`; accepting only solicited `0x21` frames keeps such a frame from latching detection, announcing six sensors and publishing main-frame bytes 14..25 as power. Sharing slots instead of HeishaMon's back-to-back second query keeps the 1 s `ReadInterval` honest: a measured main round trip is 0.44–0.51 s at 9600 baud, so two requests do not fit in one second. The cost is at long intervals: with `ReadInterval = 30` the main topics skip one slot in five (a 60 s gap) and the extra values refresh every 150 s, where HeishaMon sends both every `waitTime`. |
| Test | `frame.test.checkHeader accepts the extra data block only at full length`, `frame.test.advertisesExtraBlock follows HeishaMon's byte 0xC7 >= 3 rule`, `commands.test.extra query is HeishaMon's panasonicQuery with byte 3 = 0x21`, `telemetry.test.the extra block decodes like HeishaMon's sample`, `loop_test.test.the real J-series frame decodes and the pump is never asked for the extra block`, `loop_test.test.a pump that advertises the block gets the extra query in one slot of five`, `loop_test.test.a lone advertising frame does not start the extra queries`, `loop_test.test.a pump that advertises the block but never answers it keeps its main topics`, `loop_test.test.an unsolicited 0x21 frame on a pump without the block is dropped`, `loop_test.test.ExtraDataBlock = false never asks and publishes nothing under /extra`, `daemon_test.test.the extra block sensors are discovered only once the pump has the block`, `daemon_test.test.a pump that advertises the block but never answers it gets no extra sensors`, integration scenarios `extra`, `extra_silent` and `extra_unsolicited` |

### CE-034: Home Assistant discovery is published under `homeassistant/`, without the `TEST-` prefix

| Field | Value |
| --- | --- |
| Category | Correctness |
| Go behavior | `PublishTopicsToAutoDiscover` publishes each document to `<Mqtt_topic_base>/<type>/TEST-<name>/config` (for example `panasonic_heat_pump/main/sensor/TEST-Main_Inlet_Temp/config`) with `"name":"TEST-<name>"`, and the switches' `unique_id` is `Aquarea-<login>-TEST-<name>`. The topic is not under Home Assistant's default discovery prefix, so Home Assistant never sees the documents unless it was reconfigured to listen on the pump's topic base. The layout dates from a 2020 test and was never changed. |
| Zig behavior | Every document is published to `homeassistant/<type>/<node_id>/<object_id>/config`. `node_id` is `Mqtt_topic_base` with every character outside `[A-Za-z0-9_-]` replaced by `_` (`panasonic_heat_pump/main` → `panasonic_heat_pump_main`), so pumps with different bases do not collide; `object_id` is the topic name, sanitized the same way (all current names, `SetPowerfulMode-30min` included, are already valid). The `name` field is the plain topic name and no `unique_id` contains `TEST-` (`Aquarea-<login>-SetForceDHW`); sensor `unique_id`s (`Aquarea-<login>-<index>`, `Aquarea-<login>-extra-<i>`), `state_topic`, `command_topic`, payloads, pacing (CE-028), QoS and retain are unchanged. Applies to the 95 sensors, the 8 switches and the 6 extra block sensors (CE-033). There is no option to restore Go's layout. A document whose topic is longer than the MQTT session's 160-byte limit (a `Mqtt_topic_base` of roughly 100 characters or more) is logged and skipped; the run does not stall on it. |
| Rationale | A discovery document nobody listens to makes `HAAutoDiscover` do nothing for a default Home Assistant installation. Home Assistant's discovery prefix is `homeassistant/`, and its `<node_id>/<object_id>` levels accept only `[A-Za-z0-9_-]`. The topic base keeps entities of several pumps apart; the `TEST-` prefix is a leftover that would show up in every entity name. Compatibility with the Go collector's layout was judged not worth keeping, because it never worked with a default installation. The cost: entities registered under the old unique ids appear as new ones. |
| Test | `discovery.test.every entity name is already a valid object id`, `discovery.test.node id and object id are sanitized, the rest of the topic is not`, `discovery.test.a maximum-length topic base fits the buffers, one byte short does not`, `discovery.test.extra sensors are discovered beside the others, publishing under /extra`, `discovery_test` topic and payload tests and the differential tests against `testdata/ha_discovery.json` (Go's fixture, adapted for exactly this divergence), `daemon_test.test.the extra block sensors are announced with the right topics`, `daemon_test.test.a topic base too long for the session skips discovery documents instead of stalling`, integration scenarios `plain` and `extra` |

## Valid input parity

No deviations are permitted on valid inputs. The differential tests load all fixture
vectors and verify byte-exact, string-exact parity:
- 3,584 decoder assertions (14 functions × 256 inputs)
- 36 command encoding vectors
- 95 topic table entries (metadata + full packet decode)
- 12 checksum vectors + 6 roundtrip cases
- 6 serial frame + 8 header check cases
