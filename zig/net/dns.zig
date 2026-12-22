/// Non-blocking stub DNS resolver for the MQTT broker host name.
///
/// libc's `getaddrinfo()` blocks for seconds on a MIPS32 device with no
/// hardware RNG and a 3.14 kernel, which would stall the serial poll. This
/// module resolves over a non-blocking UDP socket driven by the event loop:
/// one query per `service` call, exponential backoff on timeout, server
/// rotation, and transaction-ID validation from the entropy gate.
///
/// Deliberate scope limits (see docs/compat-exceptions.md):
/// - no search domains appended (the daemon uses one host name),
/// - no /etc/hosts lookup,
/// - A preferred over AAAA when both are present,
/// - no ndots heuristic.

const std = @import("std");

// ---------------------------------------------------------------------------
// Address type
// ---------------------------------------------------------------------------

/// AF_INET and AF_INET6 as the kernel spells them. The values are the same on every
/// Linux architecture; it is the width of `sa_family_t` that varies with the CPU,
/// which is why the family goes in through the struct below and not as a byte.
const AF_INET: u16 = 2;
const AF_INET6: u16 = 10;

/// `struct sockaddr_in`, with the fields typed so the encoding cannot depend on the
/// host's byte order: the family is a `u16` (as `sa_family_t` is on Linux), the port
/// is its two octets in network order, and the address is the four octets in order.
const SockAddrV4 = extern struct {
    family: u16,
    port: [2]u8,
    addr: [4]u8,
    zero: [8]u8,
};

/// `struct sockaddr_in6`: family, port, flow info, then the sixteen address octets
/// and the scope id.
const SockAddrV6 = extern struct {
    family: u16,
    port: [2]u8,
    flowinfo: u32,
    addr: [16]u8,
    scope_id: u32,
};

comptime {
    // The sizes and offsets the kernel expects. If `extern` ever stopped meaning
    // what is needed here, the build would fail instead of writing a short sockaddr.
    if (@sizeOf(SockAddrV4) != 16) @compileError("sockaddr_in must be 16 bytes");
    if (@sizeOf(SockAddrV6) != 28) @compileError("sockaddr_in6 must be 28 bytes");
    if (@offsetOf(SockAddrV6, "addr") != 8) @compileError("in6_addr must follow flowinfo");
    if (@offsetOf(SockAddrV4, "addr") != 4) @compileError("in_addr must follow the port");
}

/// A resolved IP address.
pub const Addr = union(enum) {
    v4: [4]u8,
    v6: [16]u8,

    /// Format as a human-readable string into `out`. Returns the slice written.
    pub fn format(self: Addr, out: []u8) []u8 {
        switch (self) {
            .v4 => |b| {
                var w = std.Io.Writer.fixed(out);
                w.print("{d}.{d}.{d}.{d}", .{
                    b[0], b[1], b[2], b[3],
                }) catch return out[0..0];
                return w.buffered();
            },
            .v6 => |b| {
                var w = std.Io.Writer.fixed(out);
                w.print("{x}:", .{
                    @as(u16, b[0]) << 8 | b[1],
                }) catch return out[0..0];
                for (1..8) |i| {
                    const v = @as(u16, b[i * 2]) << 8 | b[i * 2 + 1];
                    w.print("{x}", .{v}) catch return w.buffered();
                    if (i < 7) w.writeAll(":") catch return w.buffered();
                }
                return w.buffered();
            },
        }
    }

    /// Encodes this address and port as `sockaddr` bytes, in the layout the kernel
    /// uses. Returns the number of bytes written, or null when `out` is too small.
    ///
    /// The fields are byte-typed on purpose. Spelling the family as `out[0] = 2`
    /// breaks on a big-endian CPU, where the kernel reads a `u16` there, sees 512 and
    /// answers EAFNOSUPPORT; spelling the address as a host-order `u32`, which is what
    /// `std`'s `sockaddr.in.addr` is, breaks on a little-endian CPU, where the value
    /// has to be byte-reversed for the octets to land in order. Each mistake looks
    /// correct in a test written for the other architecture, and this one only showed
    /// up when the suite ran under MIPS emulation.
    pub fn fillSockaddr(self: Addr, out: []u8, port: u16) ?usize {
        switch (self) {
            .v4 => |b| {
                if (out.len < @sizeOf(SockAddrV4)) return null;
                var sa: SockAddrV4 = .{
                    .family = AF_INET,
                    .port = .{ @intCast(port >> 8), @intCast(port & 0xFF) },
                    .addr = b,
                    .zero = [_]u8{0} ** 8,
                };
                @memcpy(out[0..@sizeOf(SockAddrV4)], std.mem.asBytes(&sa));
                return @sizeOf(SockAddrV4);
            },
            .v6 => |b| {
                if (out.len < @sizeOf(SockAddrV6)) return null;
                var sa: SockAddrV6 = .{
                    .family = AF_INET6,
                    .port = .{ @intCast(port >> 8), @intCast(port & 0xFF) },
                    .flowinfo = 0,
                    .addr = b,
                    .scope_id = 0,
                };
                @memcpy(out[0..@sizeOf(SockAddrV6)], std.mem.asBytes(&sa));
                return @sizeOf(SockAddrV6);
            },
        }
    }
};

/// Parse an IPv4 or IPv6 literal. Returns null for anything that is not a
/// plain numeric address. Covers compressed IPv6 (`::1`, `fe80::1`,
/// `2001:db8::10`) but not IPv4-in-IPv6 dotted tails.
pub fn parseIpLiteral(text: []const u8) ?Addr {
    if (text.len == 0) return null;
    if (std.mem.indexOfScalar(u8, text, ':') != null) {
        return parseIpv6(text);
    }
    return parseIpv4(text);
}

fn parseIpv4(text: []const u8) ?Addr {
    var parts: [4]u8 = undefined;
    var pos: usize = 0;
    for (0..4) |i| {
        if (pos >= text.len) return null;
        const start = pos;
        while (pos < text.len and text[pos] != '.') pos += 1;
        if (pos == start) return null;
        const n = std.fmt.parseInt(u8, text[start..pos], 10) catch return null;
        parts[i] = n;
        if (i < 3) {
            if (pos >= text.len) return null;
            pos += 1; // skip '.'
        }
    }
    if (pos != text.len) return null;
    return .{ .v4 = parts };
}

fn parseIpv6(text: []const u8) ?Addr {
    var groups: [8]u16 = [_]u16{0} ** 8;
    var pos: usize = 0;
    var gi: usize = 0;
    var double_colon: ?usize = null;

    if (text.len >= 2 and text[0] == ':' and text[1] == ':') {
        double_colon = 0;
        pos = 2;
    }

    while (pos < text.len and gi < 8) {
        const start = pos;
        while (pos < text.len and text[pos] != ':') pos += 1;
        if (pos == start) {
            if (pos < text.len and text[pos] == ':') return null;
            break;
        }
        const v = std.fmt.parseInt(u16, text[start..pos], 16) catch return null;
        groups[gi] = v;
        gi += 1;
        if (pos >= text.len) break;
        pos += 1; // skip ':'
        if (pos < text.len and text[pos] == ':') {
            if (double_colon != null) return null;
            double_colon = gi;
            pos += 1;
        }
    }

    if (pos != text.len) return null;

    if (double_colon) |dc| {
        // :: must elide at least one group.
        if (gi >= 8) return null;
        // Move tail groups to the end.
        var j: usize = 8;
        var k: usize = gi;
        while (k > dc) {
            k -= 1;
            j -= 1;
            groups[j] = groups[k];
        }
        // Zero the gap.
        for (dc..j) |z| groups[z] = 0;
    } else if (gi != 8) return null;

    var addr: [16]u8 = undefined;
    for (0..8) |i| {
        addr[i * 2] = @intCast(groups[i] >> 8);
        addr[i * 2 + 1] = @intCast(groups[i] & 0xFF);
    }
    return .{ .v6 = addr };
}

// ---------------------------------------------------------------------------
// resolv.conf parser
// ---------------------------------------------------------------------------

/// A DNS server address (IPv4 or IPv6) and port.
pub const Server = struct {
    addr: Addr,
    port: u16 = 53,
};

/// Maximum number of nameservers extracted from resolv.conf. Matches the
/// resolver's internal rotation bound.
pub const MAX_SERVERS: usize = 3;

/// Parse `nameserver` lines from resolv.conf text. Returns the number of
/// servers written to `out`. Ignores comments, options, blank lines and
/// anything unparseable. Caps at `out.len` (caller passes MAX_SERVERS).
pub fn parseResolvConf(text: []const u8, out: []Server) usize {
    var count: usize = 0;
    var pos: usize = 0;
    while (pos < text.len) {
        const end = std.mem.indexOfScalarPos(u8, text, pos, '\n') orelse text.len;
        var line = text[pos..end];
        pos = if (end < text.len) end + 1 else text.len;

        // Strip trailing CR.
        if (line.len > 0 and line[line.len - 1] == '\r') line = line[0 .. line.len - 1];
        line = std.mem.trim(u8, line, " \t");
        if (line.len == 0) continue;
        if (line[0] == '#' or line[0] == ';') continue;

        if (!std.mem.startsWith(u8, line, "nameserver")) continue;
        var rest = line[10..];
        if (rest.len > 0 and rest[0] != ' ' and rest[0] != '\t') continue;
        rest = std.mem.trim(u8, rest, " \t");
        if (rest.len == 0) continue;

        if (parseIpLiteral(rest)) |addr| {
            if (count < out.len) {
                out[count] = .{ .addr = addr };
                count += 1;
            }
        }
    }
    return count;
}

// ---------------------------------------------------------------------------
// UDP transport vtable
// ---------------------------------------------------------------------------

/// Non-blocking UDP transport, injected so tests need no network.
pub const Udp = struct {
    ptr: *anyopaque,
    /// Send `data` to `dst` (sockaddr bytes, `dst_len` long). Returns false on
    /// any failure; the resolver treats it as a retryable send error.
    send_to: *const fn (ptr: *anyopaque, data: []const u8, dst: []const u8, dst_len: usize) bool,
    /// Receive one datagram into `buf`. Returns the number of bytes received,
    /// or 0 if nothing is available (EAGAIN/EWOULDBLOCK).
    recv_from: *const fn (ptr: *anyopaque, buf: []u8) usize,
    /// File descriptor for poll/epoll, or -1 when not open.
    fd: *const fn (ptr: *anyopaque) i32,
    /// Reset the socket (e.g. after a server rotation).
    reset: *const fn (ptr: *anyopaque) void,
};

// ---------------------------------------------------------------------------
// Failure reasons
// ---------------------------------------------------------------------------

pub const Reason = enum {
    /// No servers configured.
    no_servers,
    /// All servers timed out after all retries.
    timeout,
    /// NXDOMAIN (rcode 3).
    nxdomain,
    /// Response could not be parsed.
    malformed,
    /// Host name exceeds 253 chars.
    name_too_long,
    /// CNAME chain exceeded the hop limit.
    cname_loop,
    /// Response was truncated (TC flag set).
    truncated,
    /// Answer section empty (no A or AAAA records).
    no_answer,
    /// Transaction ID mismatch.
    id_mismatch,
    /// Response name did not match the question.
    name_mismatch,
    /// Entropy gate was unseeded; could not generate a query ID.
    unseeded,
};

// ---------------------------------------------------------------------------
// Resolver state machine
// ---------------------------------------------------------------------------

/// Maximum DNS response buffer. 512 bytes is the classic UDP limit (RFC 1035
/// §2.3.4); responses that exceed it set the TC flag and are rejected.
pub const MAX_RESPONSE: usize = 512;

/// Maximum host name length (RFC 1035 §2.3.4).
pub const MAX_NAME_LEN: usize = 253;

/// Maximum label length.
pub const MAX_LABEL_LEN: usize = 63;

/// Maximum CNAME hops before the chain is rejected.
pub const MAX_CNAME_HOPS: usize = 8;

/// Maximum number of configured servers.
pub const MAX_CONFIG_SERVERS: usize = 3;

/// Initial retry timeout in milliseconds.
pub const INITIAL_TIMEOUT_MS: i64 = 2_000;

/// Maximum retry timeout (backoff cap).
pub const MAX_TIMEOUT_MS: i64 = 16_000;

/// Default maximum retries per server before rotation.
pub const DEFAULT_MAX_RETRIES: usize = 3;

pub const ResolverOptions = struct {
    host: []const u8,
    timeout_ms: i64 = INITIAL_TIMEOUT_MS,
    max_retries: usize = DEFAULT_MAX_RETRIES,
    servers: []const Server = &[_]Server{},
    /// Injected entropy source for query-ID generation. Must be seeded before
    /// `start` is called; otherwise `start` returns `.failed(.unseeded)`.
    entropy: EntropySource,
    /// Injected monotonic clock (unused in tests; real use reads now).
    clock: ClockSource,
};

/// Entropy source for query IDs. Mirrors `entropy.Gate` but is a minimal
/// vtable so the resolver does not depend on the full gate.
pub const EntropySource = struct {
    ptr: *anyopaque,
    /// Fill `out` with random bytes. Returns false if unseeded.
    fill: *const fn (ptr: *anyopaque, out: []u8) bool,
};

/// Clock source, mirroring `clock.Source`.
pub const ClockSource = struct {
    ptr: *anyopaque,
    now_ms: *const fn (ptr: *anyopaque) i64,
};

pub const State = union(enum) {
    waiting,
    resolved: Addr,
    failed: Reason,
};

/// The resolver state machine. Non-blocking: each call to `service` does at
/// most one send and one receive, then returns.
pub const Resolver = struct {
    host: [MAX_NAME_LEN]u8 = undefined,
    host_len: usize = 0,
    timeout_ms: i64 = INITIAL_TIMEOUT_MS,
    max_retries: usize = DEFAULT_MAX_RETRIES,
    servers: [MAX_CONFIG_SERVERS]Server = undefined,
    server_count: usize = 0,
    entropy: EntropySource = undefined,
    clock: ClockSource = undefined,

    /// Current server index.
    server_idx: usize = 0,
    /// Retries exhausted on the current server.
    retries: usize = 0,
    /// Current transaction ID.
    tx_id: u16 = 0,
    /// Deadline for the current query.
    deadline_ms: i64 = 0,
    /// Whether a query is in flight.
    query_pending: bool = false,
    /// Whether any query has ever been transmitted.
    query_ever_sent: bool = false,
    /// Whether the current round's query was sent.
    query_sent_this_round: bool = false,
    /// Time the current query was sent.
    query_sent_ms: i64 = 0,
    /// Whether start() has been called.
    started: bool = false,
    /// Result, set once resolution completes or fails.
    result: ?State = null,
    /// Encoded question name (DNS wire format), cached to avoid re-encoding.
    qname: [MAX_NAME_LEN + 2]u8 = undefined,
    qname_len: usize = 0,

    pub fn init(opts: ResolverOptions) Resolver {
        var r = Resolver{};
        if (opts.host.len > MAX_NAME_LEN) {
            r.result = .{ .failed = .name_too_long };
            r.started = true;
            return r;
        }
        r.host_len = opts.host.len;
        @memcpy(r.host[0..opts.host.len], opts.host);
        r.timeout_ms = opts.timeout_ms;
        r.max_retries = opts.max_retries;
        r.entropy = opts.entropy;
        r.clock = opts.clock;

        const sc = @min(opts.servers.len, MAX_CONFIG_SERVERS);
        r.server_count = sc;
        for (0..sc) |i| r.servers[i] = opts.servers[i];

        // Encode the host name into DNS wire format.
        r.qname_len = encodeName(r.host[0..r.host_len], &r.qname);
        return r;
    }

    /// Start resolution. Returns immediately. Call `service` repeatedly.
    pub fn start(self: *Resolver, now_ms: i64) State {
        if (self.result) |r| return r;
        if (self.server_count == 0) {
            self.result = .{ .failed = .no_servers };
            return self.result.?;
        }
        self.started = true;
        if (!self.drawId()) return self.result.?;
        self.query_sent_ms = now_ms;
        self.deadline_ms = now_ms +| self.currentTimeout();
        self.query_pending = true;
        self.query_sent_this_round = false;
        return .waiting;
    }

    /// Advance the resolver. Performs at most one send and one receive.
    pub fn service(self: *Resolver, transport: Udp, now_ms: i64) State {
        if (self.result) |r| return r;
        if (!self.started) return .waiting;

        // Build and send the query if not yet sent this round.
        if (!self.query_sent_this_round) {
            if (!self.transmit(transport)) {
                self.result = .{ .failed = .malformed };
                return self.result.?;
            }
            self.query_sent_this_round = true;
            self.query_ever_sent = true;
        }

        // Try to receive a response.
        var buf: [MAX_RESPONSE]u8 = undefined;
        const n = transport.recv_from(transport.ptr, &buf);
        if (n > 0) {
            const parsed = self.parseResponse(buf[0..n]);
            switch (parsed) {
                .addr => |a| {
                    self.result = .{ .resolved = a };
                    return self.result.?;
                },
                .retry => {},
                .fail => |reason| {
                    self.result = .{ .failed = reason };
                    return self.result.?;
                },
            }
        }

        // Check timeout.
        if (now_ms >= self.deadline_ms) {
            self.retries += 1;
            if (self.retries >= self.max_retries) {
                self.retries = 0;
                self.server_idx += 1;
                if (self.server_idx >= self.server_count) {
                    self.result = .{ .failed = .timeout };
                    return self.result.?;
                }
                transport.reset(transport.ptr);
            }
            if (!self.drawId()) return self.result.?;
            self.query_sent_ms = now_ms;
            self.deadline_ms = now_ms +| self.currentTimeout();
            self.query_sent_this_round = false;
            // Transmit the retry immediately.
            if (!self.transmit(transport)) {
                self.result = .{ .failed = .malformed };
                return self.result.?;
            }
            self.query_sent_this_round = true;
        }
        return .waiting;
    }

    fn drawId(self: *Resolver) bool {
        var id_buf: [2]u8 = undefined;
        if (!self.entropy.fill(self.entropy.ptr, &id_buf)) {
            self.result = .{ .failed = .unseeded };
            return false;
        }
        self.tx_id = @as(u16, id_buf[0]) << 8 | id_buf[1];
        return true;
    }

    fn transmit(self: *Resolver, transport: Udp) bool {
        var buf: [MAX_RESPONSE]u8 = undefined;
        const n = self.buildQuery(&buf);
        if (n == 0) return false;
        // The transport hands these bytes to the kernel as a `sockaddr`.
        var sa: [28]u8 align(8) = undefined;
        const sa_len = self.servers[self.server_idx].addr.fillSockaddr(
            &sa, self.servers[self.server_idx].port,
        ) orelse return false;
        return transport.send_to(
            transport.ptr, buf[0..n], sa[0..sa_len], sa_len,
        );
    }

    fn currentTimeout(self: *Resolver) i64 {
        // Exponential backoff: timeout_ms * 2^retries, capped.
        var t = self.timeout_ms;
        var i: usize = 0;
        while (i < self.retries) : (i += 1) {
            t = @min(t * 2, MAX_TIMEOUT_MS);
        }
        return t;
    }

    /// Build a DNS query packet into `out`. Returns the length.
    pub fn buildQuery(self: *Resolver, out: []u8) usize {
        if (out.len < 12 + self.qname_len + 4) return 0;
        // Header.
        out[0] = @intCast(self.tx_id >> 8);
        out[1] = @intCast(self.tx_id & 0xFF);
        out[2] = 0x01; // RD=1
        out[3] = 0x00;
        out[4] = 0x00;
        out[5] = 1; // QDCOUNT=1
        out[6] = 0;
        out[7] = 0; // ANCOUNT=0
        out[8] = 0;
        out[9] = 0; // NSCOUNT=0
        out[10] = 0;
        out[11] = 0; // ARCOUNT=0
        // Question.
        @memcpy(out[12..][0..self.qname_len], self.qname[0..self.qname_len]);
        const pos = 12 + self.qname_len;
        out[pos] = 0x00;
        out[pos + 1] = 0x01; // QTYPE=A
        out[pos + 2] = 0x00;
        out[pos + 3] = 0x01; // QCLASS=IN
        return pos + 4;
    }

    fn encodeName(host: []const u8, out: []u8) usize {
        var pos: usize = 0;
        var label_start: usize = 0;
        for (host, 0..) |ch, i| {
            if (ch == '.') {
                const label_len = i - label_start;
                if (label_len == 0 or label_len > MAX_LABEL_LEN) return 0;
                if (pos >= out.len) return 0;
                out[pos] = @intCast(label_len);
                pos += 1;
                @memcpy(out[pos..][0..label_len], host[label_start..i]);
                pos += label_len;
                label_start = i + 1;
            }
        }
        // Last label.
        const label_len = host.len - label_start;
        if (label_len > 0) {
            if (label_len > MAX_LABEL_LEN) return 0;
            if (pos >= out.len) return 0;
            out[pos] = @intCast(label_len);
            pos += 1;
            @memcpy(out[pos..][0..label_len], host[label_start..]);
            pos += label_len;
        }
        if (pos >= out.len) return 0;
        out[pos] = 0; // root
        pos += 1;
        return pos;
    }

    const ParseResult = union(enum) {
        addr: Addr,
        retry,
        fail: Reason,
    };

    fn parseResponse(self: *Resolver, data: []const u8) ParseResult {
        if (data.len < 12) return .{ .fail = .malformed };
        const id = @as(u16, data[0]) << 8 | data[1];
        if (id != self.tx_id) return .retry;

        const flags = @as(u16, data[2]) << 8 | data[3];
        const qr = (flags >> 15) & 1;
        if (qr == 0) return .{ .fail = .malformed };
        const rcode = flags & 0xF;
        if (rcode == 3) return .{ .fail = .nxdomain };
        if (rcode != 0) return .{ .fail = .malformed };
        const tc = (flags >> 9) & 1;
        if (tc == 1) return .{ .fail = .truncated };

        const ancount = @as(u16, data[6]) << 8 | data[7];
        if (ancount == 0) return .{ .fail = .no_answer };

        // Skip the question section.
        var pos: usize = 12;
        pos = skipName(data, pos) orelse return .{ .fail = .malformed };
        if (pos + 4 > data.len) return .{ .fail = .malformed };
        pos += 4; // QTYPE + QCLASS

        // Walk the answer section.
        var a4: ?Addr = null;
        var a6: ?Addr = null;
        var hops: usize = 0;
        var i: usize = 0;
        while (i < ancount) : (i += 1) {
            if (pos >= data.len) return .{ .fail = .malformed };
            pos = skipName(data, pos) orelse return .{ .fail = .malformed };
            if (pos + 10 > data.len) return .{ .fail = .malformed };
            const rtype = @as(u16, data[pos]) << 8 | data[pos + 1];
            const rdlength = @as(u16, data[pos + 8]) << 8 | data[pos + 9];
            pos += 10;
            if (pos + rdlength > data.len) return .{ .fail = .malformed };

            if (rtype == 5) {
                // CNAME: follow the chain, bounded.
                hops += 1;
                if (hops > MAX_CNAME_HOPS) return .{ .fail = .cname_loop };
            } else if (rtype == 1 and rdlength == 4) {
                a4 = .{ .v4 = .{
                    data[pos],
                    data[pos + 1],
                    data[pos + 2],
                    data[pos + 3],
                } };
            } else if (rtype == 28 and rdlength == 16) {
                a6 = .{ .v6 = undefined };
                @memcpy(&a6.?.v6, data[pos..][0..16]);
            }
            pos += rdlength;
        }

        // Prefer A over AAAA.
        if (a4) |a| return .{ .addr = a };
        if (a6) |a| return .{ .addr = a };
        return .{ .fail = .no_answer };
    }

    fn skipName(data: []const u8, pos: usize) ?usize {
        var p = pos;
        var jumped = false;
        var end: usize = 0;
        while (p < data.len) {
            const len = data[p];
            if (len == 0) {
                p += 1;
                if (jumped) return end else return p;
            }
            if ((len & 0xC0) == 0xC0) {
                if (p + 1 >= data.len) return null;
                if (!jumped) end = p + 2;
                jumped = true;
                const off = @as(usize, len & 0x3F) << 8 | data[p + 1];
                if (off >= data.len) return null;
                p = off;
                continue;
            }
            if ((len & 0xC0) != 0) return null;
            p += 1 + len;
        }
        return null;
    }
};

// ---------------------------------------------------------------------------
// Tests (inline)
// ---------------------------------------------------------------------------

const testing = std.testing;

test "parseIpLiteral accepts valid IPv4" {
    const a = parseIpLiteral("192.168.1.50").?;
    try testing.expectEqual([4]u8{ 192, 168, 1, 50 }, a.v4);
}

test "parseIpLiteral accepts ::1" {
    const a = parseIpLiteral("::1").?;
    var expected: [16]u8 = [_]u8{0} ** 16;
    expected[15] = 1;
    try testing.expectEqual(expected, a.v6);
}

test "parseIpLiteral rejects invalid input" {
    try testing.expect(parseIpLiteral("999.1.1.1") == null);
    try testing.expect(parseIpLiteral("1.2.3") == null);
    try testing.expect(parseIpLiteral("") == null);
    try testing.expect(parseIpLiteral("1.2.3.4.5") == null);
}

test "parseResolvConf extracts nameservers" {
    const text =
        \\# comment
        \\nameserver 8.8.8.8
        \\nameserver 8.8.4.4
        \\options timeout:1
        \\nameserver 1.1.1.1
        \\nameserver 1.0.0.1
        \\
    ;
    var servers: [MAX_SERVERS]Server = undefined;
    const n = parseResolvConf(text, &servers);
    try testing.expectEqual(@as(usize, 3), n);
    try testing.expectEqual([4]u8{ 8, 8, 8, 8 }, servers[0].addr.v4);
    try testing.expectEqual([4]u8{ 8, 8, 4, 4 }, servers[1].addr.v4);
    try testing.expectEqual([4]u8{ 1, 1, 1, 1 }, servers[2].addr.v4);
}
