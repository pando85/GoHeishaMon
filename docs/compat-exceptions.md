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

## Valid input parity

No deviations are permitted on valid inputs. The differential tests load all fixture
vectors and verify byte-exact, string-exact parity:
- 3,584 decoder assertions (14 functions × 256 inputs)
- 36 command encoding vectors
- 95 topic table entries (metadata + full packet decode)
- 12 checksum vectors + 6 roundtrip cases
- 6 serial frame + 8 header check cases
