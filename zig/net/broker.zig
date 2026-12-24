/// The byte stream the MQTT session is handed: name, socket, and TLS or not.
///
/// The session takes one `transport.Transport` and keeps it for the life of the
/// process, so everything between "the operator wrote a host name in a config
/// file" and "MQTT bytes on a wire" has to live behind that one vtable: the stub
/// resolver (CE-012), the non-blocking connect, and the Mbed TLS client. The
/// session must not have to know which of those it is waiting on, and the daemon
/// must not have to know when to retry: an attempt that fails is closed here and
/// the next `service` starts a new one, which is also how a reconnect works.
///
/// Three rules hold this together:
///
/// - Nothing blocks. Each `service` does at most one step of each stage, so a DNS
///   outage costs one datagram and a timestamp, not the serial poll.
/// - TLS is fail-closed. `use_tls` without loadable credentials, or without an
///   open entropy gate (CE-011), never becomes a plaintext connection: the
///   attempt either waits for the gate or ends as `failed`. Plaintext is a
///   configuration choice the operator made, and the config layer says so.
/// - Credentials load once, at startup. A CA file that cannot be read is a
///   configuration error the operator hears about immediately, not something
///   rediscovered on the fortieth reconnect (Go logs and continues; CE-018).
const std = @import("std");
const net = @import("net");
const protocol = @import("protocol");
const tls = @import("tls.zig");

const dns = net.dns;
const socket = net.socket;
const tr = net.transport;
const udp = net.udp;

pub const Error = error{
    /// TLS was asked for and the CA, certificate or key could not be loaded.
    Credentials,
    /// The configured host name cannot be queried (empty, or over 253 bytes).
    BadName,
    /// TLS was asked for and no entropy gate was supplied.
    NoEntropy,
};

pub const Options = struct {
    /// Broker host as configured: a numeric address or a name to resolve.
    host: []const u8,
    port: u16,
    /// `MqttUseTLS`. When false the session talks TCP directly.
    use_tls: bool = false,
    /// SNI and the name the certificate is checked against. Empty means the
    /// configured host, which is what Go's `tls.Config` does by default.
    server_name: []const u8 = "",
    /// `MqttTLSInsecure`: relaxes verification only, never credential loading.
    insecure_skip_verify: bool = false,
    connect_timeout_ms: i64 = 10_000,
    handshake_timeout_ms: i64 = 10_000,
    /// Per-server query timeout before the resolver rotates and doubles.
    dns_timeout_ms: i64 = dns.INITIAL_TIMEOUT_MS,
    dns_max_retries: usize = dns.DEFAULT_MAX_RETRIES,
};

/// Where an attempt got to. Exported so the daemon can tell "the name does not
/// resolve" apart from "the entropy pool is cold" instead of repeating one
/// timeout, and so the tests can say which stage they are checking.
pub const Stage = enum {
    idle,
    resolving,
    entropy,
    connect,
    handshake,
    ready,
    failed,
};

/// Files to read for a TLS client identity. An empty name means "not configured".
pub const Paths = struct {
    ca_file: []const u8 = "",
    cert_file: []const u8 = "",
    key_file: []const u8 = "",
};

/// Where the TLS material comes from, and where it is parsed into. The caller owns
/// `store` for as long as the broker lives, because Mbed TLS keeps the parsed chain
/// in it.
pub const CredentialSource = struct {
    paths: Paths,
    files: tls.FileReader,
    store: *tls.Credentials,
};

/// How far credential loading got. `pending` is the state a device with a cold
/// entropy pool starts in: parsing a key needs random bytes, and the pool is what
/// has to warm up first. It is not an error, and it is not retried per attempt.
pub const CredState = enum { none, pending, loaded, failed };

pub const Broker = struct {
    opts: Options,
    servers: []const dns.Server = &[_]dns.Server{},
    gate: ?*protocol.entropy.Gate = null,
    time: protocol.clock.Source = .{ .ptr = undefined, .now_ms = noClock },
    creds: ?*tls.Credentials = null,

    cred_src: ?CredentialSource = null,
    cred_state: CredState = .none,

    tcp: socket.Tcp = .{},
    client: ?tls.Client = null,
    /// The Mbed TLS text for the last failed handshake, kept past `teardown` so the
    /// daemon can log what actually went wrong: "TLS handshake failed" tells an
    /// operator nothing, "-0x2700: SSL - An unexpected message was received from our
    /// peer" is searchable. Cleared by a handshake that succeeds.
    tls_err: [96]u8 = [_]u8{0} ** 96,
    tls_err_len: usize = 0,
    resolver: ?dns.Resolver = null,
    /// The nameserver the next lookup asks first: the one the last lookup got to. A dead
    /// server costs 14 s of the session's 20 s attempt, so a lookup that always began at
    /// the top of the list would never reach the third. An attempt that failed goes back
    /// to the top: a second server that does not know the name must not replace the first.
    dns_first: usize = 0,
    sock: udp.Socket = .{},

    /// The address this attempt is aimed at, and where it got to.
    addr: ?dns.Addr = null,
    stage: Stage = .idle,
    why: tr.Reason = .none,
    st: tr.State = .idle,

    /// Counters for the daemon's periodic line: how much of the wait between
    /// "configured" and "online" was name resolution, and how much was TLS.
    dns_queries: u64 = 0,
    dns_failures: u64 = 0,
    tls_attempts: u64 = 0,
    tls_ok: u64 = 0,

    pub fn init(o: Options, servers: []const dns.Server, gate: *protocol.entropy.Gate, time: protocol.clock.Source) Broker {
        return .{ .opts = o, .servers = servers, .gate = gate, .time = time };
    }

    /// Remembers the TLS files and tries to parse them now. Returns once the state
    /// is known: `loaded`, or `pending` while the entropy pool is still too empty to
    /// parse a key, or `failed` for a file that is not there or not a certificate.
    ///
    /// Loading happens at most once per process. That is the point: a broker that is
    /// down must not turn into a disk read on every reconnect, and a CA file the
    /// operator got wrong has to be reported rather than worked around (Go logs and
    /// continues; CE-021).
    pub fn prepareCredentials(
        self: *Broker,
        paths: Paths,
        files: tls.FileReader,
        store: *tls.Credentials,
    ) void {
        if (!self.opts.use_tls) return;
        self.cred_src = .{ .paths = paths, .files = files, .store = store };
        self.cred_state = .pending;
        _ = self.loadCredentials();
    }

    /// Parses what `prepareCredentials` was given, if the gate allows it. True means
    /// the material is ready to use; false means either the pool is still cold or the
    /// load failed, and `stage` and `cred_state` say which.
    fn loadCredentials(self: *Broker) bool {
        if (self.cred_state != .pending) return self.cred_state == .loaded;
        const src = self.cred_src orelse {
            self.cred_state = .failed;
            return false;
        };
        const gate = self.gate orelse {
            self.cred_state = .failed;
            _ = failWith(self, .tls_entropy_closed);
            return false;
        };
        if (!gate.isReady()) return false; // stay pending: the pool may open in a second

        src.store.* = tls.Credentials.load(src.files, .{
            .ca_path = src.paths.ca_file,
            .cert_path = if (src.paths.cert_file.len > 0) src.paths.cert_file else null,
            .key_path = if (src.paths.key_file.len > 0) src.paths.key_file else null,
            .rng = gateRng,
            .rng_ptr = gate,
        }) catch {
            self.cred_state = .failed;
            _ = failWith(self, .tls_ca_unreadable);
            return false;
        };
        self.creds = src.store;
        self.cred_state = .loaded;
        return true;
    }

    /// Frees the Mbed TLS contexts and the descriptors. Idempotent.
    pub fn deinit(self: *Broker) void {
        self.teardown();
        self.sock.close();
    }

    /// Discards the current attempt: the TLS client first (it points at the
    /// socket), then the socket, then the address. Keeping the address would mean
    /// a broker that moved is never found again, and a fresh query is cheap
    /// because attempts are already rate limited by the session's backoff.
    fn teardown(self: *Broker) void {
        if (self.client) |*c| c.close();
        self.client = null;
        self.tcp.close();
        if (self.resolver) |*r| {
            if (r.server_count > 0) self.dns_first = if (self.why == .none)
                (self.dns_first + r.server_idx) % r.server_count
            else
                0;
        }
        self.resolver = null;
        self.addr = null;
        self.st = .idle;
        self.stage = .idle;
    }

    /// One non-blocking step through whatever stage the attempt is in.
    pub fn service(self: *Broker, now_ms: i64) tr.State {
        // TLS without a gate to draw from cannot become a connection, and neither
        // can TLS whose credentials failed to load. Both are terminal for the
        // attempt and say why; a cold pool is different and waits instead, because
        // the pool opens and the operator's configuration did not change.
        if (self.opts.use_tls and self.creds == null) {
            if (self.gate == null) return failWith(self, .tls_entropy_closed);
            if (self.cred_state == .failed) return failWith(self, .tls_ca_unreadable);
            if (!self.loadCredentials()) {
                self.st = .handshaking;
                self.stage = .entropy;
                return self.st;
            }
        }
        if (self.st == .ready) return self.st;

        if (self.addr == null) {
            self.resolve(now_ms);
            if (self.addr == null) return self.st; // still resolving, or failed
        }

        const link = self.serviceTcp(now_ms);
        if (link != .ready) return link;

        if (!self.opts.use_tls) {
            self.stage = .ready;
            self.st = .ready;
            self.why = .none;
            return self.st;
        }
        return self.serviceTls(now_ms);
    }

    /// Starts or continues the lookup. Sets `addr` when it lands; until then the
    /// state is `.resolving`.
    fn resolve(self: *Broker, now_ms: i64) void {
        if (dns.parseIpLiteral(self.opts.host)) |a| {
            self.beginConnect(a, now_ms);
            return;
        }
        if (self.opts.host.len == 0 or self.opts.host.len > dns.MAX_NAME_LEN) {
            _ = failWith(self, .dns_no_servers);
            return;
        }

        if (self.resolver == null) {
            const g = self.gate orelse {
                _ = failWith(self, .dns_no_servers);
                return;
            };
            var servers: [dns.MAX_CONFIG_SERVERS]dns.Server = undefined;
            const count = @min(self.servers.len, servers.len);
            for (servers[0..count], 0..) |*s, i| s.* = self.servers[(self.dns_first + i) % count];
            self.why = .none; // the last attempt's reason says nothing about this one
            self.resolver = dns.Resolver.init(.{
                .host = self.opts.host,
                .timeout_ms = self.opts.dns_timeout_ms,
                .max_retries = self.opts.dns_max_retries,
                .servers = servers[0..count],
                .entropy = .{ .ptr = g, .fill = gateFill },
                .clock = .{ .ptr = self.time.ptr, .now_ms = self.time.now_ms },
            });
            self.dns_queries += 1;
            self.applyDnsState(self.resolver.?.start(now_ms), now_ms);
            // `start` only arms the query. Fall through and send it: until it is on the
            // wire there is no answer to wake up for, only its timeout.
            if (self.st != .resolving) return;
        }
        self.applyDnsState(self.resolver.?.service(self.sock.transport(), now_ms), now_ms);
    }

    fn applyDnsState(self: *Broker, state: dns.State, now_ms: i64) void {
        switch (state) {
            .waiting => {
                self.st = .resolving;
                self.stage = .resolving;
            },
            .resolved => |a| {
                self.addr = a;
                self.beginConnect(a, now_ms);
            },
            .failed => |why| {
                self.dns_failures += 1;
                _ = failWith(self, mapDnsReason(why));
            },
        }
    }

    /// Arms the socket at `a:port` and starts the non-blocking `connect`, so the
    /// attempt owns a descriptor the daemon can poll from this instant. A dial that
    /// cannot even be created — no socket, or an address the family rejects — is the
    /// attempt's end, not something to retry inside the same handshake.
    fn beginConnect(self: *Broker, a: dns.Addr, now_ms: i64) void {
        const ep: socket.Endpoint = switch (a) {
            .v4 => |b| .{ .v4 = .{ .ip = b, .port = self.opts.port } },
            .v6 => |b| .{ .v6 = .{ .ip = b, .port = self.opts.port } },
        };
        self.tcp = socket.Tcp.init(ep, .{ .connect_timeout_ms = self.opts.connect_timeout_ms });
        // Remember the address so `service()` does not re-resolve on every call.
        self.addr = a;
        // The socket has to be created and handed to `connect()` here: `service` only
        // follows up on a dial in flight, and without this the transport sat in
        // `.connecting` forever with no descriptor to poll.
        if (!self.tcp.start(now_ms)) {
            _ = failWith(self, .io);
            return;
        }
        // `tcp.start()` set the socket's state; mirror it in the broker's view.
        self.st = self.tcp.getState();
        self.stage = .connect;
        self.why = .none;
    }

    fn serviceTcp(self: *Broker, now_ms: i64) tr.State {
        const s = self.tcp.service(now_ms);
        switch (s) {
            .ready => {
                self.st = .ready;
                self.stage = if (self.opts.use_tls) .handshake else .ready;
                self.why = .none;
                return .ready;
            },
            .failed => {
                self.why = self.tcp.getReason();
                if (self.why == .none) self.why = .io;
                return failWith(self, self.why);
            },
            else => {
                self.st = s;
                self.stage = .connect;
                return s;
            },
        }
    }

    /// The captured Mbed TLS text, for the daemon's log line.
    pub fn tlsError(self: *const Broker) []const u8 {
        return self.tls_err[0..self.tls_err_len];
    }

    fn serviceTls(self: *Broker, now_ms: i64) tr.State {
        if (self.client == null) {
            const gate = self.gate orelse return failWith(self, .tls_entropy_closed);
            if (!gate.isReady()) {
                // Not a failure: the pool may open in a second, and the session's
                // own attempt budget decides whether this dial survives. The stage
                // is what the daemon logs, so the reason is not "timeout".
                self.st = .handshaking;
                self.stage = .entropy;
                return self.st;
            }
            self.tls_attempts += 1;
            self.client = tls.Client.blank();
            self.client.?.start(&self.tcp, self.creds.?, .{
                .server_name = if (self.opts.server_name.len > 0) self.opts.server_name else self.opts.host,
                .insecure_skip_verify = self.opts.insecure_skip_verify,
                .handshake_timeout_ms = self.opts.handshake_timeout_ms,
                .gate = gate,
            });
        }
        const s = self.client.?.service(now_ms);
        self.st = s;
        switch (s) {
            .ready => {
                self.tls_ok += 1;
                self.stage = .ready;
                self.why = .none;
                self.tls_err_len = 0;
            },
            .failed => {
                self.why = self.client.?.getReason();
                if (self.why == .none) self.why = .tls_handshake;
                self.stage = .failed;
                if (self.client.?.lastError(&self.tls_err)) |text| {
                    self.tls_err_len = text.len;
                } else self.tls_err_len = 0;
            },
            else => self.stage = .handshake,
        }
        return s;
    }

    fn failWith(self: *Broker, why: tr.Reason) tr.State {
        self.st = .failed;
        self.stage = .failed;
        self.why = why;
        return self.st;
    }

    /// Reads application bytes: through the TLS client once one exists, from the
    /// socket before that, where there is nothing to read anyway.
    pub fn read(self: *Broker, buf: []u8) tr.Error!usize {
        if (self.client) |*c| return c.read(buf);
        return self.tcp.read(buf);
    }

    /// Writes application bytes. Before the link is ready everything is refused as
    /// `Closed`, so the session keeps the message queued and sends it after the
    /// handshake — which is the reason the outbox coalesces (CE-019).
    pub fn write(self: *Broker, data: []const u8) tr.Error!usize {
        if (self.client) |*c| return c.write(data);
        if (self.st != .ready) return tr.Error.Closed;
        return self.tcp.write(data);
    }

    /// The descriptor to `poll`: the TCP socket, since TLS rides on it.
    pub fn descriptor(self: *Broker) ?std.posix.fd_t {
        return self.tcp.getFd();
    }

    /// What to `poll` the descriptor for, or null when nobody would act on the answer.
    /// `reading` says the session is consuming the stream, `writing` that it has bytes
    /// for it.
    ///
    /// `poll` is level-triggered and reports HUP and ERR unasked, so a descriptor whose
    /// condition is never consumed makes every wait return at once: a failed handshake
    /// keeps its socket until the session's next attempt, and a link that came up during
    /// the session's backoff has no reader if the peer hangs up.
    pub fn pollEvents(self: *const Broker, reading: bool, writing: bool) ?i16 {
        const POLL = std.os.linux.POLL;
        return switch (self.stage) {
            .idle, .resolving, .entropy, .failed => null,
            // A non-blocking connect reports its outcome as writability.
            .connect => POLL.OUT,
            .handshake => if (self.client != null and self.client.?.want_write) POLL.OUT else POLL.IN,
            .ready => if (!reading) null else if (writing) POLL.IN | POLL.OUT else POLL.IN,
        };
    }

    /// The resolver's descriptor, or null while no lookup is running. The socket outlives
    /// the lookup, and a late or duplicate answer left in it has no reader.
    pub fn dnsDescriptor(self: *Broker) ?std.posix.fd_t {
        if (self.stage != .resolving) return null;
        const fd = self.sock.descriptor();
        return if (fd < 0) null else fd;
    }

    /// Absolute time the next thing is due, so the daemon's poll can sleep until
    /// the resolution or connect deadline instead of spinning. `maxInt` when only a
    /// descriptor can move this forward, which is the steady state of a healthy link.
    /// `now_ms` is for the two cases no descriptor will announce: a dial that has not
    /// begun, and plaintext Mbed TLS has already taken off the socket.
    pub fn deadline(self: *Broker, now_ms: i64) i64 {
        if (self.stage == .idle) return now_ms;
        var wake: i64 = std.math.maxInt(i64);
        if (self.stage == .resolving) {
            if (self.resolver) |*r| wake = @min(wake, r.deadline_ms);
        }
        if (self.stage == .connect and self.tcp.fd != null) wake = @min(wake, self.tcp.deadline_ms);
        if (self.client) |*c| {
            if (c.getState() == .handshaking) {
                const timeout: i64 = if (c.opts.handshake_timeout_ms > 0)
                    c.opts.handshake_timeout_ms
                else
                    10_000;
                wake = @min(wake, c.handshake_start_ms +| timeout);
            }
            if (c.buffered() > 0) wake = @min(wake, now_ms);
        }
        return wake;
    }

    /// The transport the MQTT session is built on.
    pub fn transport(self: *Broker) tr.Transport {
        return .{
            .ptr = @ptrCast(self),
            .service = vtService,
            .read = vtRead,
            .write = vtWrite,
            .close = vtClose,
            .fd = vtFd,
            .state = vtState,
            .reason = vtReason,
        };
    }

    fn vtService(ptr: *anyopaque, now_ms: i64) tr.State {
        return asBroker(ptr).service(now_ms);
    }
    fn vtRead(ptr: *anyopaque, buf: []u8) tr.Error!usize {
        return asBroker(ptr).read(buf);
    }
    fn vtWrite(ptr: *anyopaque, data: []const u8) tr.Error!usize {
        return asBroker(ptr).write(data);
    }
    fn vtClose(ptr: *anyopaque) void {
        asBroker(ptr).teardown();
    }
    fn vtFd(ptr: *anyopaque) ?std.posix.fd_t {
        return asBroker(ptr).descriptor();
    }
    fn vtState(ptr: *anyopaque) tr.State {
        return asBroker(ptr).st;
    }
    fn vtReason(ptr: *anyopaque) tr.Reason {
        return asBroker(ptr).why;
    }
};

fn asBroker(ptr: *anyopaque) *Broker {
    return @ptrCast(@alignCast(ptr));
}

/// A clock that has not been wired up. Refusing to invent a time is better than
/// reading the wall clock here: every deadline would then move backwards when the
/// device's clock is set, and this device has no RTC.
fn noClock(_: *anyopaque) i64 {
    return 0;
}

fn mapDnsReason(why: dns.Reason) tr.Reason {
    return switch (why) {
        .timeout, .unseeded => .dns_timeout,
        .nxdomain => .dns_nxdomain,
        .no_servers, .name_too_long => .dns_no_servers,
        .malformed, .truncated, .cname_loop, .id_mismatch, .name_mismatch, .no_answer => .dns_malformed,
    };
}

/// Query IDs come from the same gate as the TLS session keys: a resolver that
/// picked its own randomness would be guessable on a device with no RTC and no
/// `getrandom` (CE-011).
fn gateFill(ptr: *anyopaque, out: []u8) bool {
    const gate: *protocol.entropy.Gate = @ptrCast(@alignCast(ptr));
    gate.fill(out) catch return false;
    return true;
}

/// Mbed TLS's `f_rng` for key parsing and the pair check, drawn from the gate.
/// A closed gate is an error, not a substitute.
fn gateRng(ctx: ?*anyopaque, buf: [*c]u8, len: usize) callconv(.c) c_int {
    const gate: *protocol.entropy.Gate = @ptrCast(@alignCast(ctx orelse return 1));
    const b = buf orelse return 1;
    if (!gate.isReady()) return 1;
    gate.fill(b[0..len]) catch return 1;
    return 0;
}
