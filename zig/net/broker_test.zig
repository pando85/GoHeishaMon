/// Tests for the broker transport: the one `Transport` the MQTT session is handed,
/// which hides name resolution, the connect, and the TLS upgrade.
///
/// The session's own tests use a loopback byte pair, so nothing there ever asks the
/// kernel for a socket. These do: the point is that a configured host and port become
/// a working byte stream, and that when they cannot, the failure is named rather than
/// turned into a plaintext connection. Every test drives `service` in a bounded loop
/// with a hand-set clock, so none of them depend on how fast a machine resolves or
/// connects.
///
/// Credential loading gets the most attention because it is where a mistake is a
/// security failure rather than a bug: a CA that cannot be read must stop the attempt
/// (CE-021), and a cold entropy pool must pause it without being counted as one of
/// the broker's failures.

const std = @import("std");
const linux = std.os.linux;
const posix = std.posix;
const testing = std.testing;
const cfg = @import("test_cfg");
const net = @import("net");
const secure = @import("secure");
const protocol = @import("protocol");

const broker = secure.broker;
const tls = secure.tls;
const entropy = protocol.entropy;
const clock = protocol.clock;

const Broker = broker.Broker;
const Options = broker.Options;
const Stage = broker.Stage;
const tr = net.transport;
const dns = net.dns;

const CA_PEM = @embedFile("test_ca.pem");
const SERVER_CERT_PEM = @embedFile("test_server_cert.pem");
const SERVER_KEY_PEM = @embedFile("test_server_key.pem");

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// A listener on the loopback with a kernel-chosen port. `accept` is expected: a
/// broker transport that reached `.ready` has a socket the kernel completed, and the
/// test has to drain the queue to keep the picture honest.
const Listener = struct {
    fd: posix.fd_t,
    port: u16,
    /// Bytes the peer wrote, however much arrived. A plain listener is used as a
    /// stand-in for a broker, so tests look at what the handshake put on the wire.
    got: [4 * 1024]u8 = [_]u8{0} ** (4 * 1024),
    got_len: usize = 0,

    fn open() !Listener {
        // NONBLOCK on the listener as well: `accept` on a queue that has not been
        // filled yet would park the test forever, which looks exactly like a hang in
        // the broker and is nothing of the sort.
        const rc = linux.socket(linux.AF.INET, linux.SOCK.STREAM | linux.SOCK.NONBLOCK | linux.SOCK.CLOEXEC, 0);
        try testing.expectEqual(linux.E.SUCCESS, linux.errno(rc));
        const fd: posix.fd_t = @intCast(rc);

        var buf: [28]u8 align(@alignOf(posix.sockaddr)) = undefined;
        const len = (dns.Addr{ .v4 = .{ 127, 0, 0, 1 } }).fillSockaddr(&buf, 0).?;
        if (linux.errno(linux.bind(fd, @ptrCast(&buf), @intCast(len))) != .SUCCESS) {
            _ = linux.close(fd);
            return error.BindFailed;
        }
        var stored: [16]u8 align(@alignOf(posix.sockaddr)) = undefined;
        var stored_len: linux.socklen_t = stored.len;
        if (linux.errno(linux.getsockname(fd, @ptrCast(&stored), &stored_len)) != .SUCCESS) {
            _ = linux.close(fd);
            return error.NameFailed;
        }
        if (linux.errno(linux.listen(fd, 4)) != .SUCCESS) {
            _ = linux.close(fd);
            return error.ListenFailed;
        }
        return .{ .fd = fd, .port = (@as(u16, stored[2]) << 8) | stored[3] };
    }

    /// Takes the next connection if one is queued. Null means nothing has arrived
    /// yet, so the caller keeps working. `accept4` carries NONBLOCK onto the peer:
    /// a listener's own flags do not carry over, and a test that reads from a socket
    /// nobody has written to yet would park the whole suite.
    fn accept(self: *Listener) !?posix.fd_t {
        const rc = linux.accept4(self.fd, null, null, linux.SOCK.NONBLOCK);
        if (linux.errno(rc) == .AGAIN) return null;
        if (linux.errno(rc) != .SUCCESS) return error.AcceptFailed;
        return @intCast(rc);
    }

    /// Reads once from a peer that is known to be non-blocking. Null means nothing
    /// was waiting, which is the normal state between the transport's turns.
    fn readPeer(peer: posix.fd_t, buf: []u8) ?usize {
        const n = linux.read(peer, buf.ptr, buf.len);
        if (linux.errno(n) != .SUCCESS) return null;
        const count: usize = @intCast(n);
        if (count == 0) return null;
        return count;
    }

    /// Reads whatever the peer has already sent into `got`. Each iteration asks
    /// `poll` first with no timeout, so a peer that has fallen silent costs nothing:
    /// a test that read straight from the accepted socket could park the process.
    fn drain(self: *Listener, peer: posix.fd_t) void {
        var chunk: [1024]u8 = undefined;
        while (self.got_len + chunk.len <= self.got.len) {
            var p = [1]linux.pollfd{.{ .fd = peer, .events = linux.POLL.IN, .revents = 0 }};
            if (linux.poll(&p, 1, 0) <= 0) return;
            const n = linux.read(peer, &chunk, chunk.len);
            if (linux.errno(n) != .SUCCESS) return;
            const count: usize = @intCast(n);
            if (count == 0) return;
            @memcpy(self.got[self.got_len..][0..count], chunk[0..count]);
            self.got_len += count;
        }
    }

    /// Drives the broker until its connection lands here. Bounded, and the only way
    /// a test can be sure the peer it is about to talk to is the daemon.
    fn waitForPeer(self: *Listener, b: *Broker, limit: u32) !posix.fd_t {
        var i: u32 = 0;
        while (i < limit) : (i += 1) {

            if (try self.accept()) |fd| return fd;

            _ = b.service(1_000 + @as(i64, i) * 10);

        }
        return error.NoPeer;
    }

    fn close(self: *Listener) void {
        _ = linux.close(self.fd);
    }
};

/// A gate that has been opened by hand: the tests are about what the broker does with
/// the gate, and `entropy.zig`'s own suite covers how it comes to be open.
fn openGate(seed_byte: u8) entropy.Gate {
    var g = entropy.Gate{};
    g.gen.reseed(&[_]u8{seed_byte} ** entropy.SEED_LEN);
    return g;
}

/// A clock the test moves, so deadlines are exact.
const Fixed = struct {
    ms: i64 = 1_000,

    fn source(self: *Fixed) clock.Source {
        return .{ .ptr = @ptrCast(self), .now_ms = nowMs };
    }
    fn nowMs(ptr: *anyopaque) i64 {
        return @as(*Fixed, @ptrCast(@alignCast(ptr))).ms;
    }
};

/// The file system the credential loader reads: three named PEMs and nothing else, so
/// a missing file is the same failure an operator sees when they mistype a path.
const MemFs = struct {
    files: []const struct { path: []const u8, data: []const u8 },

    fn reader(self: *MemFs) tls.FileReader {
        return .{ .ptr = @ptrCast(self), .read = read };
    }
    fn read(ptr: *anyopaque, path: []const u8, buf: []u8) tls.FileReadError!usize {
        const self: *MemFs = @ptrCast(@alignCast(ptr));
        for (self.files) |f| {
            if (!std.mem.eql(u8, f.path, path)) continue;
            if (buf.len < f.data.len) return tls.FileReadError.TooLarge;
            @memcpy(buf[0..f.data.len], f.data);
            return f.data.len;
        }
        return tls.FileReadError.NotFound;
    }
};

/// `deadline` when only a descriptor can move the broker forward.
const NEVER: i64 = std.math.maxInt(i64);

/// Drives `service` until the transport settles or the iterations run out. The bound
/// is generous because a loopback connect may need a poll or two.
fn settle(b: *Broker, from_ms: i64, limit: u32) tr.State {
    var i: u32 = 0;
    while (i < limit) : (i += 1) {
        const st = b.service(from_ms + @as(i64, i) * 10);
        if (st == .ready or st == .failed) return st;
    }
    return b.st;
}

// ---------------------------------------------------------------------------
// Plain TCP
// ---------------------------------------------------------------------------

test "a literal address reaches a real listener and carries bytes" {
    var srv = try Listener.open();
    defer srv.close();
    var g = openGate(1);
    var t = Fixed{};

    var b = Broker.init(.{ .host = "127.0.0.1", .port = srv.port }, &.{}, &g, t.source());

    try testing.expectEqual(tr.State.ready, settle(&b, 1_000, 200));
    try testing.expectEqual(Stage.ready, b.stage);
    // A literal address must not cost a query, which is the whole reason Go's
    // `net.Dial` fast path is worth reproducing here.
    try testing.expectEqual(@as(u64, 0), b.dns_queries);


    const peer = try srv.waitForPeer(&b, 60);

    defer _ = linux.close(peer);

    const tp = b.transport();

    const hello = "CONNECT";
    try testing.expectEqual(@as(usize, hello.len), try tp.write(tp.ptr, hello));

    var buf: [16]u8 = undefined;
    // The listener had not accepted when the bytes were written, so the read on the
    // other end may need the transport to be serviced first.
    var n: usize = 0;
    var guard: u32 = 0;
    while (n == 0 and guard < 50) : (guard += 1) {
        _ = b.service(2_000 + @as(i64, guard));
        if (Listener.readPeer(peer, &buf)) |count| n += count;
    }
    try testing.expectEqual(@as(usize, 7), n);
    try testing.expectEqualStrings("CONNECT", buf[0..n]);

    const word = "ACK!";
    const wr = linux.write(peer, word.ptr, word.len);
    try testing.expectEqual(linux.E.SUCCESS, linux.errno(wr));
    var got: usize = 0;
    guard = 0;
    while (got < word.len and guard < 50) : (guard += 1) {
        _ = b.service(3_000 + @as(i64, guard));
        got += b.read(buf[got..]) catch 0;
    }
    try testing.expectEqualStrings("ACK!", buf[0..got]);
    b.deinit();
}

test "a port with nothing listening fails the attempt, saying so" {
    var srv = try Listener.open();
    const dead = srv.port + 1; // bound once, so the number is free now
    srv.close();

    var g = openGate(2);
    var t = Fixed{};
    var b = Broker.init(.{
        .host = "127.0.0.1",
        .port = dead,
        .connect_timeout_ms = 500,
    }, &.{}, &g, t.source());

    try testing.expectEqual(tr.State.failed, settle(&b, 1_000, 200));
    try testing.expectEqual(Stage.failed, b.stage);
    // `SO_ERROR` reaches the caller through a buffer rather than as the syscall's
    // errno, so qemu-user reports the host's ECONNREFUSED where a MIPS kernel would
    // report its own: under the emulator only the outcome is verifiable, and the
    // reason mapping is asserted by the host run of this same test.
    if (!cfg.native_run) {
        b.deinit();
        return;
    }
    // "Refused" and "timed out" call for different log lines and different patience.
    try testing.expectEqual(tr.Reason.conn_refused, b.why);
    const tp = b.transport();
    try testing.expectEqual(tr.State.failed, tp.state(tp.ptr));
    try testing.expectEqual(tr.Reason.conn_refused, tp.reason(tp.ptr));
}

test "nothing is written before the link is up" {
    var g = openGate(3);
    var t = Fixed{};
    // Port 1 is the one port no listener can bind without privileges.
    var b = Broker.init(.{ .host = "127.0.0.1", .port = 1 }, &.{}, &g, t.source());

    const tp = b.transport();
    try testing.expectError(tr.Error.Closed, tp.write(tp.ptr, "x"));
    try testing.expectEqual(tr.State.idle, tp.state(tp.ptr));
}

// ---------------------------------------------------------------------------
// Credentials and the entropy gate
// ---------------------------------------------------------------------------

test "TLS with a cold entropy pool pauses without failing the attempt" {
    var srv = try Listener.open();
    defer srv.close();
    var g = entropy.Gate{}; // never booted: closed
    var t = Fixed{};

    var fs = MemFs{ .files = &.{.{ .path = "/ca.pem", .data = CA_PEM }} };
    var creds: tls.Credentials = undefined;
    var b = Broker.init(.{
        .host = "127.0.0.1",
        .port = srv.port,
        .use_tls = true,
    }, &.{}, &g, t.source());
    b.prepareCredentials(.{ .ca_file = "/ca.pem" }, fs.reader(), &creds);

    // Loading a key needs random bytes, so the material is still pending and the
    // transport waits: not `.failed`, and no socket yet.
    try testing.expectEqual(broker.CredState.pending, b.cred_state);
    const st = b.service(1_000);
    try testing.expectEqual(tr.State.handshaking, st);
    try testing.expectEqual(Stage.entropy, b.stage);
    try testing.expectEqual(tr.Reason.none, b.why);
    try testing.expect(b.descriptor() == null);

    // Once the pool opens, the same attempt continues and the material is parsed —
    // exactly once, because a reconnect must not turn into a disk read. The listener
    // here is a plain TCP socket, so the handshake cannot complete: what this test
    // establishes is that the wait was on the gate and not on the network, and that
    // loading moved the transport forward. A successful handshake against a real TLS
    // broker is covered by the integration tests.
    g.gen.reseed(&[_]u8{0x77} ** entropy.SEED_LEN);
    _ = settle(&b, 1_100, 60);
    try testing.expectEqual(broker.CredState.loaded, b.cred_state);
    try testing.expectEqual(@as(u64, 1), b.tls_attempts);
    try testing.expect(b.descriptor() != null);
    try testing.expectEqual(Stage.handshake, b.stage);
    b.deinit();
}

test "an unreadable CA stops the attempt before it reaches the network" {
    var g = openGate(4);
    var t = Fixed{};
    var fs = MemFs{ .files = &.{} }; // every path is missing
    var creds: tls.Credentials = undefined;

    var b = Broker.init(.{
        .host = "127.0.0.1",
        .port = 1883,
        .use_tls = true,
    }, &.{}, &g, t.source());
    b.prepareCredentials(.{ .ca_file = "/nope.pem" }, fs.reader(), &creds);

    try testing.expectEqual(broker.CredState.failed, b.cred_state);
    try testing.expectEqual(tr.State.failed, b.service(1_000));
    try testing.expectEqual(Stage.failed, b.stage);
    try testing.expectEqual(tr.Reason.tls_ca_unreadable, b.why);
    // Fail-closed means no dial at all: without a trust anchor there is nothing to
    // verify, and connecting anyway is the failure mode this prevents.
    try testing.expect(b.descriptor() == null);
    try testing.expectEqual(@as(u64, 0), b.tls_attempts);
}

test "a broker that is not speaking TLS is a failure, not a downgrade" {
    var srv = try Listener.open();
    defer srv.close();
    var g = openGate(5);
    var t = Fixed{};

    var fs = MemFs{ .files = &.{.{ .path = "/ca.pem", .data = CA_PEM }} };
    var creds: tls.Credentials = undefined;
    var b = Broker.init(.{
        .host = "127.0.0.1",
        .port = srv.port,
        .use_tls = true,
        .server_name = "test.local",
        .handshake_timeout_ms = 2_000,
    }, &.{}, &g, t.source());
    b.prepareCredentials(.{ .ca_file = "/ca.pem" }, fs.reader(), &creds);

    // The TCP connection has to be established before anything can be answered, so
    // the test and the transport take turns.
    const peer = try srv.waitForPeer(&b, 60);
    defer _ = linux.close(peer);
    // The listener answers the ClientHello with what an MQTT broker would send back
    // to a plaintext CONNECT attempt: bytes that are not a TLS record at all.
    const junk = "not tls";
    const wr = linux.write(peer, junk.ptr, junk.len);
    try testing.expectEqual(linux.E.SUCCESS, linux.errno(wr));

    var i: u32 = 0;
    while (i < 300 and b.st != .failed) : (i += 1) _ = b.service(1_000 + @as(i64, i) * 10);
    try testing.expectEqual(tr.State.failed, b.st);
    try testing.expectEqual(Stage.failed, b.stage);
    // The failed attempt keeps its socket until the session closes it. The peer going
    // away now is a condition nobody will consume, so it must not be polled for.
    try testing.expect(b.descriptor() != null);
    try testing.expectEqual(@as(?i16, null), b.pollEvents(true, true));
    try testing.expectEqual(NEVER, b.deadline(5_000));
    // Some record-level error, and never `.ready`: the session is not handed a stream
    // it believes is encrypted but is not.
    try testing.expect(b.why == .tls_handshake or b.why == .tls_verify);
    b.deinit();
}

test "TLS without a gate at all is refused" {
    var t = Fixed{};
    var b = Broker{
        .opts = .{ .host = "127.0.0.1", .port = 1883, .use_tls = true },
        .gate = null,
        .time = t.source(),
    };
    try testing.expectEqual(tr.State.failed, b.service(1_000));
    try testing.expectEqual(tr.Reason.tls_entropy_closed, b.why);
    try testing.expect(b.descriptor() == null);
}

// ---------------------------------------------------------------------------
// Names, teardown and the wake-up deadline
// ---------------------------------------------------------------------------

test "a name with no configured nameserver fails as such" {
    var g = openGate(6);
    var t = Fixed{};
    var b = Broker.init(.{ .host = "broker.example", .port = 1883 }, &.{}, &g, t.source());

    try testing.expectEqual(tr.State.failed, b.service(1_000));
    try testing.expectEqual(tr.Reason.dns_no_servers, b.why);
    try testing.expectEqual(Stage.failed, b.stage);
}

test "closing tears the attempt down so the next one starts at the beginning" {
    var srv = try Listener.open();
    defer srv.close();
    var g = openGate(7);
    var t = Fixed{};
    var b = Broker.init(.{ .host = "127.0.0.1", .port = srv.port }, &.{}, &g, t.source());
    try testing.expectEqual(tr.State.ready, settle(&b, 1_000, 200));

    _ = b.descriptor();
    const tp = b.transport();
    tp.close(tp.ptr);

    try testing.expectEqual(Stage.idle, b.stage);
    try testing.expectEqual(@as(?posix.fd_t, null), b.descriptor());
    try testing.expectEqual(@as(?dns.Addr, null), b.addr);
    try testing.expect(b.client == null);

    // The next dial is a new socket: this is what a reconnect after a broker restart
    // looks like, and it is why the daemon does not need retry logic of its own.
    // Whatever the re-dial left in the queue belongs to the test: take and close it.
    if (srv.accept()) |pending| {
        if (pending) |fd| _ = linux.close(fd);
    } else |_| {}
    try testing.expectEqual(tr.State.ready, settle(&b, 5_000, 200));
    try testing.expect(b.descriptor() != null);
    b.deinit();
}

test "the deadline tracks the stage so the poll can sleep" {
    var g = openGate(8);
    var t = Fixed{};

    // Idle: work is due now, because dialling is the next thing to do.
    var b = Broker.init(.{ .host = "127.0.0.1", .port = 1 }, &.{}, &g, t.source());
    try testing.expectEqual(@as(i64, 1_000), b.deadline(1_000));

    // Resolving a name: the query's own timeout, which is later than now.
    var b2 = Broker.init(.{
        .host = "broker.example",
        .port = 1883,
        .dns_timeout_ms = 2_000,
    }, &[_]dns.Server{.{ .addr = .{ .v4 = .{ 127, 0, 0, 1 } }, .port = 53 }}, &g, t.source());
    _ = b2.service(1_000);
    try testing.expectEqual(Stage.resolving, b2.stage);
    const wake = b2.deadline(1_000);
    try testing.expect(wake > 1_000);
    try testing.expectEqual(wake, b2.resolver.?.deadline_ms);
    try testing.expect(b2.dnsDescriptor() != null);
    // The resolver's socket outlives the lookup. A duplicate answer arriving later has no
    // reader, so the descriptor must not be offered to `poll` any more.
    b2.stage = .connect;
    try testing.expect(b2.sock.descriptor() >= 0);
    try testing.expect(b2.dnsDescriptor() == null);
    b2.deinit();
    b.deinit();
}

/// A nameserver on the loopback: silent until told to answer with 127.0.0.1 or NXDOMAIN.
const Nameserver = struct {
    fd: posix.fd_t,
    port: u16,

    fn open() !Nameserver {
        const rc = linux.socket(linux.AF.INET, linux.SOCK.DGRAM | linux.SOCK.NONBLOCK | linux.SOCK.CLOEXEC, 0);
        if (linux.errno(rc) != .SUCCESS) return error.SocketFailed;
        const fd: posix.fd_t = @intCast(rc);
        errdefer _ = linux.close(fd);
        var buf: [28]u8 align(8) = undefined;
        const len = (dns.Addr{ .v4 = .{ 127, 0, 0, 1 } }).fillSockaddr(&buf, 0).?;
        if (linux.errno(linux.bind(fd, @ptrCast(&buf), @intCast(len))) != .SUCCESS) return error.BindFailed;
        var got: posix.socklen_t = buf.len;
        if (linux.errno(linux.getsockname(fd, @ptrCast(&buf), &got)) != .SUCCESS) return error.NameFailed;
        return .{ .fd = fd, .port = std.mem.readInt(u16, buf[2..4], .big) };
    }

    fn server(self: Nameserver) dns.Server {
        return .{ .addr = .{ .v4 = .{ 127, 0, 0, 1 } }, .port = self.port };
    }

    fn answer(self: Nameserver, known: bool) void {
        var buf: [512]u8 = undefined;
        var from: [28]u8 align(8) = undefined;
        var from_len: posix.socklen_t = from.len;
        const rc = linux.recvfrom(self.fd, &buf, buf.len, 0, @ptrCast(&from), &from_len);
        if (linux.errno(rc) != .SUCCESS) return;
        const n: usize = @intCast(rc);
        // The question again, as a response with one A record pointing back at the name.
        buf[2] = 0x81;
        buf[3] = if (known) 0x80 else 0x83;
        buf[7] = if (known) 1 else 0;
        const record = [_]u8{ 0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 127, 0, 0, 1 };
        @memcpy(buf[n..][0..record.len], &record);
        _ = linux.sendto(self.fd, &buf, if (known) n + record.len else n, 0, @ptrCast(&from), from_len);
    }

    fn close(self: Nameserver) void {
        _ = linux.close(self.fd);
    }
};

test "a lookup cut short goes on from the nameserver it had reached" {
    var srv = try Listener.open();
    defer srv.close();
    const dead1 = try Nameserver.open();
    defer dead1.close();
    const dead2 = try Nameserver.open();
    defer dead2.close();
    const alive = try Nameserver.open();
    defer alive.close();
    const servers = [_]dns.Server{ dead1.server(), dead2.server(), alive.server() };

    var g = openGate(11);
    var t = Fixed{};
    var b = Broker.init(.{ .host = "broker.example", .port = srv.port }, &servers, &g, t.source());
    defer b.deinit();

    // The session gives an attempt 20 s, and two dead servers take 28 s.
    var now: i64 = 1_000;
    var attempt: usize = 0;
    while (attempt < 3) : (attempt += 1) {
        const end = now + secure.mqtt.CONNECT_BUDGET_MS;
        while (now < end) : (now += 250) {
            if (b.service(now) == .ready) return;
            alive.answer(true);
        }
        const tp = b.transport();
        tp.close(tp.ptr);
    }
    return error.NeverResolved;
}

test "a nameserver that does not know the name does not replace the first one" {
    var srv = try Listener.open();
    defer srv.close();
    const first = try Nameserver.open();
    defer first.close();
    const second = try Nameserver.open();
    defer second.close();
    const servers = [_]dns.Server{ first.server(), second.server() };

    var g = openGate(12);
    var t = Fixed{};
    var b = Broker.init(.{ .host = "broker.example", .port = srv.port }, &servers, &g, t.source());
    defer b.deinit();

    // The first server is down for a while, and the second has never heard of the name.
    var now: i64 = 1_000;
    var end = now + secure.mqtt.CONNECT_BUDGET_MS;
    while (now < end and b.service(now) != .failed) : (now += 250) second.answer(false);
    try testing.expectEqual(tr.Reason.dns_nxdomain, b.why);
    const tp = b.transport();
    tp.close(tp.ptr);

    // Back up, the first one is asked first again.
    end = now + secure.mqtt.CONNECT_BUDGET_MS;
    while (now < end) : (now += 250) {
        const st = b.service(now);
        if (st == .ready) return;
        try testing.expect(st != .failed);
        // Whatever the first server was sent while it was down is still queued in front.
        for (0..4) |_| first.answer(true);
        second.answer(false);
    }
    return error.NeverResolved;
}

test "a ready broker does not ask to be woken" {
    var srv = try Listener.open();
    defer srv.close();
    var g = openGate(9);
    var t = Fixed{};
    var b = Broker.init(.{ .host = "127.0.0.1", .port = srv.port }, &.{}, &g, t.source());
    defer b.deinit();
    try testing.expectEqual(tr.State.ready, settle(&b, 1_000, 200));

    // Answering "now" here is what ran the daemon's loop two hundred times a second
    // for as long as the broker was online.
    try testing.expectEqual(NEVER, b.deadline(1_000));
    try testing.expectEqual(NEVER, b.deadline(1_000_000));

    const POLL = linux.POLL;
    try testing.expectEqual(@as(?i16, POLL.IN), b.pollEvents(true, false));
    try testing.expectEqual(@as(?i16, POLL.IN | POLL.OUT), b.pollEvents(true, true));
    // No reader: a session in its backoff leaves the peer's hang-up unread.
    try testing.expectEqual(@as(?i16, null), b.pollEvents(false, false));
}

test "a connect in progress is polled for writability until its deadline" {
    var g = openGate(10);
    var t = Fixed{};
    var b = Broker.init(.{ .host = "127.0.0.1", .port = 1, .connect_timeout_ms = 3_000 }, &.{}, &g, t.source());
    defer b.deinit();
    // The state a dial over a real network spends its round trip in; loopback settles
    // before the first `service` returns.
    b.tcp = net.socket.Tcp.init(.{ .v4 = .{ .ip = .{ 127, 0, 0, 1 }, .port = 1 } }, .{ .connect_timeout_ms = 3_000 });
    try testing.expect(b.tcp.start(1_000));
    b.stage = .connect;
    try testing.expectEqual(@as(?i16, linux.POLL.OUT), b.pollEvents(true, false));
    try testing.expectEqual(@as(i64, 4_000), b.deadline(1_000));
}
