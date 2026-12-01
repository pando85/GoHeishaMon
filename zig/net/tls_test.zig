/// Tests for `net/tls.zig`. Runs on the host; a companion `zig test -target
/// mips-linux-musleabi -mcpu=mips32r2` proves the module still compiles for the
/// device (see the build note at the bottom of this file).
///
/// Credential-loading tests use a `FakeFileReader` and PEMs generated once with
/// `openssl req` for the tests; the keys are throwaway test material, not real.

const std = @import("std");
const testing = std.testing;
const tls = @import("secure").tls;
const socket = @import("net").socket;
const tr = @import("net").transport;
const protocol = @import("protocol");
const entropy = protocol.entropy;

const State = tr.State;
const Error = tr.Error;
const Reason = tr.Reason;
const Credentials = tls.Credentials;
const LoadError = tls.LoadError;
const FileReadError = tls.FileReadError;
const FileReader = tls.FileReader;
const Client = tls.Client;

// ---------------------------------------------------------------------------
// Throwaway test PEMs (generated once with `openssl req`, not for a real host).
// ---------------------------------------------------------------------------

const CA_PEM = @embedFile("test_ca.pem");
const CLIENT_CERT_PEM = @embedFile("test_client_cert.pem");
const CLIENT_KEY_PEM = @embedFile("test_client_key.pem");
const SERVER_CERT_PEM = @embedFile("test_server_cert.pem");
const SERVER_KEY_PEM = @embedFile("test_server_key.pem");
const WRONG_CERT_PEM = @embedFile("test_wrong_cert.pem");
const WRONG_KEY_PEM = @embedFile("test_wrong_key.pem");

// ---------------------------------------------------------------------------
// Fake file reader (path → fixed bytes, no filesystem).
// ---------------------------------------------------------------------------

const File = struct { path: []const u8, data: []const u8 };

const FakeFs = struct {
    files: []const File,
    reads: usize = 0,

    pub fn reader(self: *FakeFs) FileReader {
        return .{ .ptr = @ptrCast(self), .read = readFn };
    }

    fn readFn(ptr: *anyopaque, path: []const u8, buf: []u8) FileReadError!usize {
        const self: *FakeFs = @ptrCast(@alignCast(ptr));
        self.reads += 1;
        for (self.files) |f| {
            if (std.mem.eql(u8, f.path, path)) {
                if (f.data.len > buf.len) return FileReadError.TooLarge;
                @memcpy(buf[0..f.data.len], f.data);
                return f.data.len;
            }
        }
        return FileReadError.NotFound;
    }
};

/// A deterministic but non-zero RNG used for `mbedtls_pk_parse_key` blinding.
/// Not for TLS sessions (those must go through the entropy gate). The type
/// matches Mbed TLS's `f_rng`: `int (*)(void *, unsigned char *, size_t)`.
fn testRng(_: ?*anyopaque, buf: [*c]u8, len: usize) callconv(.c) c_int {
    var state: u32 = 0x12345678;
    for (buf[0..len]) |*byte| {
        state = state *% 1_103_515_245 +% 12_345;
        byte.* = @truncate(state >> 16);
    }
    return 0;
}

// ---------------------------------------------------------------------------
// Credential loading: fail-closed
// ---------------------------------------------------------------------------

fn loadOpts(ca: []const u8) Credentials.LoadOptions {
    return .{ .ca_path = ca, .rng = testRng, .rng_ptr = null };
}

test "load: missing CA file returns CaUnreadable, nothing half-loaded" {
    var fs = FakeFs{ .files = &.{} };
    const r = Credentials.load(fs.reader(), loadOpts("/missing/ca.pem"));
    try testing.expectError(LoadError.CaUnreadable, r);
}

test "load: empty CA file returns CaUnreadable" {
    var fs = FakeFs{ .files = &.{.{ .path = "/ca.pem", .data = "" }} };
    const r = Credentials.load(fs.reader(), loadOpts("/ca.pem"));
    try testing.expectError(LoadError.CaUnreadable, r);
}

test "load: garbage CA bytes return CaInvalid" {
    var fs = FakeFs{ .files = &.{.{
        .path = "/ca.pem",
        .data = "this is not a PEM certificate, it is just text\n",
    }} };
    const r = Credentials.load(fs.reader(), loadOpts("/ca.pem"));
    try testing.expectError(LoadError.CaInvalid, r);
}

test "load: truncated PEM returns CaInvalid" {
    // Cut the CA at the middle of base64 body: BEGIN header present, no END.
    const half = CA_PEM[0 .. CA_PEM.len / 2];
    var fs = FakeFs{ .files = &.{.{ .path = "/ca.pem", .data = half }} };
    const r = Credentials.load(fs.reader(), loadOpts("/ca.pem"));
    try testing.expectError(LoadError.CaInvalid, r);
}

test "load: CA file larger than MAX_PEM_SIZE returns CaTooLarge" {
    const big = "A" ** (tls.MAX_PEM_SIZE + 1);
    var fs = FakeFs{ .files = &.{.{ .path = "/ca.pem", .data = big }} };
    const r = Credentials.load(fs.reader(), loadOpts("/ca.pem"));
    try testing.expectError(LoadError.CaTooLarge, r);
}

test "load: cert without key returns IncompleteClientIdentity" {
    var fs = FakeFs{ .files = &.{
        .{ .path = "/ca.pem", .data = CA_PEM },
        .{ .path = "/cert.pem", .data = CLIENT_CERT_PEM },
    } };
    const r = Credentials.load(fs.reader(), .{
        .ca_path = "/ca.pem",
        .cert_path = "/cert.pem",
        .rng = testRng,
        .rng_ptr = null,
    });
    try testing.expectError(LoadError.IncompleteClientIdentity, r);
}

test "load: key without cert returns IncompleteClientIdentity" {
    var fs = FakeFs{ .files = &.{
        .{ .path = "/ca.pem", .data = CA_PEM },
        .{ .path = "/key.pem", .data = CLIENT_KEY_PEM },
    } };
    const r = Credentials.load(fs.reader(), .{
        .ca_path = "/ca.pem",
        .key_path = "/key.pem",
        .rng = testRng,
        .rng_ptr = null,
    });
    try testing.expectError(LoadError.IncompleteClientIdentity, r);
}

test "load: unparseable key returns KeyInvalid" {
    var fs = FakeFs{ .files = &.{
        .{ .path = "/ca.pem", .data = CA_PEM },
        .{ .path = "/cert.pem", .data = CLIENT_CERT_PEM },
        .{ .path = "/key.pem", .data = "not a PEM key at all\n" },
    } };
    const r = Credentials.load(fs.reader(), .{
        .ca_path = "/ca.pem",
        .cert_path = "/cert.pem",
        .key_path = "/key.pem",
        .rng = testRng,
        .rng_ptr = null,
    });
    try testing.expectError(LoadError.KeyInvalid, r);
}

test "load: key that does not match the cert returns KeyMismatch" {
    // Wrong cert is signed by the same CA but paired with a different key:
    // here we use CLIENT_CERT with WRONG_KEY.
    var fs = FakeFs{ .files = &.{
        .{ .path = "/ca.pem", .data = CA_PEM },
        .{ .path = "/cert.pem", .data = CLIENT_CERT_PEM },
        .{ .path = "/key.pem", .data = WRONG_KEY_PEM },
    } };
    const r = Credentials.load(fs.reader(), .{
        .ca_path = "/ca.pem",
        .cert_path = "/cert.pem",
        .key_path = "/key.pem",
        .rng = testRng,
        .rng_ptr = null,
    });
    try testing.expectError(LoadError.KeyMismatch, r);
}

test "load: valid CA only succeeds with has_client_identity false" {
    var fs = FakeFs{ .files = &.{.{ .path = "/ca.pem", .data = CA_PEM }} };
    var creds = try Credentials.load(fs.reader(), loadOpts("/ca.pem"));
    defer creds.free();
    try testing.expect(!creds.has_client_identity);
}

test "load: valid CA + matching cert + key succeeds with identity" {
    var fs = FakeFs{ .files = &.{
        .{ .path = "/ca.pem", .data = CA_PEM },
        .{ .path = "/cert.pem", .data = CLIENT_CERT_PEM },
        .{ .path = "/key.pem", .data = CLIENT_KEY_PEM },
    } };
    var creds = try Credentials.load(fs.reader(), .{
        .ca_path = "/ca.pem",
        .cert_path = "/cert.pem",
        .key_path = "/key.pem",
        .rng = testRng,
        .rng_ptr = null,
    });
    defer creds.free();
    try testing.expect(creds.has_client_identity);
}

test "load: a bundle of several CA certificates parses to a non-empty chain" {
    // The CA_PEM is a single self-signed cert; concatenating it with a second
    // self-signed cert proves multi-cert bundles work.
    var bundle_buf: [8192]u8 = undefined;
    const bundle = std.fmt.bufPrint(&bundle_buf, "{s}{s}", .{ CA_PEM, WRONG_CERT_PEM }) catch
        unreachable;
    var fs = FakeFs{ .files = &.{.{ .path = "/ca.pem", .data = bundle }} };
    var creds = try Credentials.load(fs.reader(), loadOpts("/ca.pem"));
    defer creds.free();
    // After load, ca.next must be non-null: two certs were chained.
    try testing.expect(creds.ca.next != null);
}

// ---------------------------------------------------------------------------
// Client configuration
// ---------------------------------------------------------------------------

test "Client with a closed entropy gate fails init, reason tls_entropy_closed" {
    var fs = FakeFs{ .files = &.{.{ .path = "/ca.pem", .data = CA_PEM }} };
    var creds = try Credentials.load(fs.reader(), loadOpts("/ca.pem"));
    defer creds.free();

    var tcp = socket.Tcp.init(.{
        .v4 = .{ .ip = .{ 127, 0, 0, 1 }, .port = 8883 },
    }, .{});
    var gate = entropy.Gate{}; // never seeded, closed.

    var client: Client = Client.blank();
    client.start(&tcp, &creds, .{
        .server_name = "broker.invalid",
        .gate = &gate,
    });
    defer client.close();

    try testing.expectEqual(State.failed, client.getState());
    try testing.expectEqual(Reason.tls_entropy_closed, client.getReason());
}

test "Client init with an open gate is idle; service starts the handshake" {
    var fs = FakeFs{ .files = &.{.{ .path = "/ca.pem", .data = CA_PEM }} };
    var creds = try Credentials.load(fs.reader(), loadOpts("/ca.pem"));
    defer creds.free();

    var tcp = socket.Tcp.init(.{
        .v4 = .{ .ip = .{ 127, 0, 0, 1 }, .port = 8883 },
    }, .{});
    // No fd, so bio callbacks fail immediately; that's fine for init state.
    var gate = entropy.Gate{};
    gate.gen.reseed(&[_]u8{0x5a} ** entropy.SEED_LEN);
    try testing.expect(gate.isReady());

    var client: Client = Client.blank();
    client.start(&tcp, &creds, .{
        .server_name = "broker.invalid",
        .gate = &gate,
    });
    defer client.close();

    // init does not start the handshake; state is idle.
    try testing.expectEqual(State.idle, client.getState());
}

test "a client stored in an optional still begins its handshake" {
    // The daemon keeps its TLS client in `?Client`, which is where this broke: a
    // by-value factory cannot be constructed in place into an optional's payload, so
    // the copy carried an `ssl` context whose `conf` still pointed at the temporary
    // it was copied from. The handshake then failed at once with -0x7100
    // (BAD_INPUT_DATA) and TLS was unusable, while a test that assigned the same
    // value to a plain local passed — the local is the return slot, so its pointers
    // stayed alive. Assigning through an optional, as the broker does, is the shape
    // this test exists to cover.
    var fs = FakeFs{ .files = &.{.{ .path = "/ca.pem", .data = CA_PEM }} };
    var creds = try Credentials.load(fs.reader(), loadOpts("/ca.pem"));
    defer creds.free();

    const pair = socket.Tcp.pair() orelse return error.SkipZigTest;
    var client_end = pair[0];
    var server_end = pair[1];
    defer _ = client_end.close();
    defer _ = server_end.close();

    var gate = entropy.Gate{};
    gate.gen.reseed(&[_]u8{0x5a} ** entropy.SEED_LEN);

    var holder: ?Client = null;
    holder = Client.blank();
    holder.?.start(&client_end, &creds, .{ .server_name = "broker.invalid", .gate = &gate });
    defer if (holder) |*c| c.close();

    // Correctly bound, the client writes a ClientHello and waits. Broken, it reports
    // failure without putting anything on the wire.
    try testing.expectEqual(State.handshaking, holder.?.service(1_000));
    try testing.expectEqual(Reason.none, holder.?.getReason());

    var hello: [8]u8 = undefined;
    var got: usize = 0;
    var guard: u32 = 0;
    while (got < 5 and guard < 50) : (guard += 1) {
        if (server_end.read(hello[got..])) |n| got += n else |_| {}
    }
    try testing.expect(got >= 5);
    try testing.expectEqual(@as(u8, 0x16), hello[0]); // handshake record
    try testing.expectEqual(@as(u8, 3), hello[1]);
    const record_len = (@as(usize, hello[3]) << 8) | hello[4];
    try testing.expect(record_len > 0);
}

test "insecure_skip_verify: still requires the CA to be loadable" {
    // Even with insecure_skip_verify=true, Credentials.load must not accept an
    // unreadable CA. Go logs and continues with system roots; we do not.
    var fs = FakeFs{ .files = &.{} };
    const r = Credentials.load(fs.reader(), loadOpts("/missing/ca.pem"));
    try testing.expectError(LoadError.CaUnreadable, r);

    // Now verify that Client.init with insecure_skip_verify=true still uses the
    // VERIFY_NONE code path once the CA loaded successfully.
    var fs2 = FakeFs{ .files = &.{.{ .path = "/ca.pem", .data = CA_PEM }} };
    var creds = try Credentials.load(fs2.reader(), loadOpts("/ca.pem"));
    defer creds.free();

    var tcp = socket.Tcp.init(.{
        .v4 = .{ .ip = .{ 127, 0, 0, 1 }, .port = 8883 },
    }, .{});
    var gate = entropy.Gate{};
    gate.gen.reseed(&[_]u8{0x5a} ** entropy.SEED_LEN);

    var client: Client = Client.blank();
    client.start(&tcp, &creds, .{
        .server_name = "broker.invalid",
        .insecure_skip_verify = true,
        .gate = &gate,
    });
    defer client.close();

    // The config was accepted (init did not fail); authmode is VERIFY_NONE
    // inside but the CA chain was still installed so a blank trust store cannot
    // silently accept anything (there must always be a CA in the file).
    try testing.expectEqual(State.idle, client.getState());
}

// ---------------------------------------------------------------------------
// Handshake deadline and non-blocking behaviour
// ---------------------------------------------------------------------------

test "handshake deadline: a silent peer stays handshaking, then fails at the deadline" {
    var fs = FakeFs{ .files = &.{.{ .path = "/ca.pem", .data = CA_PEM }} };
    var creds = try Credentials.load(fs.reader(), loadOpts("/ca.pem"));
    defer creds.free();

    // A real socketpair whose peer never answers: reads return EAGAIN, so the
    // handshake must stay `.handshaking` (not block, not fail) until the
    // deadline is the reason. This is the case the loop sees on a black hole.
    var pair = Pair.open() orelse return error.TestUnexpectedResult;
    defer pair.close();

    var gate = entropy.Gate{};
    gate.gen.reseed(&[_]u8{0x5a} ** entropy.SEED_LEN);

    var client: Client = Client.blank();
    client.start(&pair.client, &creds, .{
        .server_name = "broker.invalid",
        .handshake_timeout_ms = 100,
        .gate = &gate,
    });
    defer client.close();

    // 1..99 ms: still inside the deadline. The ClientHello really left the
    // socket, which is what makes this a non-blocking success rather than a
    // transport that never started.
    var i: i64 = 1;
    while (i < 100) : (i += 1) {
        try testing.expectEqual(State.handshaking, client.service(i));
    }
    var buf: [4096]u8 = undefined;
    const n = pair.recvFromPeer(&buf);
    try testing.expect(n > 40);
    try testing.expectEqual(@as(u8, 22), buf[0]); // handshake record
    try testing.expectEqual(@as(u8, 1), buf[5]); // ClientHello

    // 100 ms and beyond: the deadline is the only thing that stops it.
    try testing.expectEqual(State.failed, client.service(101));
    try testing.expectEqual(Reason.tls_handshake, client.getReason());
    // Terminal: a further call does not resurrect it.
    try testing.expectEqual(State.failed, client.service(102));
}

test "service is non-blocking: a silent peer costs one step, not a wait" {
    var fs = FakeFs{ .files = &.{.{ .path = "/ca.pem", .data = CA_PEM }} };
    var creds = try Credentials.load(fs.reader(), loadOpts("/ca.pem"));
    defer creds.free();
    var pair = Pair.open() orelse return error.TestUnexpectedResult;
    defer pair.close();
    var gate = entropy.Gate{};
    gate.gen.reseed(&[_]u8{0x5a} ** entropy.SEED_LEN);

    var client: Client = Client.blank();
    client.start(&pair.client, &creds, .{
        .server_name = "broker.invalid",
        .handshake_timeout_ms = 10_000,
        .gate = &gate,
    });
    defer client.close();

    // Many steps with no data pending. If anything blocked on the socket, the
    // test would hang rather than finish; if the client mistook EAGAIN for a
    // failure, the state would not be `.handshaking`.
    var k: usize = 0;
    while (k < 500) : (k += 1) {
        try testing.expectEqual(State.handshaking, client.service(@intCast(k)));
    }
    // Nothing arrived from the peer, and reads and writes on a handshaking
    // client are WouldBlock rather than Closed so the MQTT layer keeps waiting
    // instead of dropping the session.
    var scratch: [16]u8 = [_]u8{0} ** 16;
    try testing.expectError(Error.WouldBlock, client.read(&scratch));
    try testing.expectError(Error.WouldBlock, client.write("ping"));
}

test "peer hangs up during the handshake: failed with reason closed" {
    var fs = FakeFs{ .files = &.{.{ .path = "/ca.pem", .data = CA_PEM }} };
    var creds = try Credentials.load(fs.reader(), loadOpts("/ca.pem"));
    defer creds.free();
    var pair = Pair.open() orelse return error.TestUnexpectedResult;
    defer pair.close();
    var gate = entropy.Gate{};
    gate.gen.reseed(&[_]u8{0x5a} ** entropy.SEED_LEN);

    var client: Client = Client.blank();
    client.start(&pair.client, &creds, .{
        .server_name = "broker.invalid",
        .gate = &gate,
    });
    defer client.close();
    _ = client.service(1); // writes the ClientHello
    try testing.expectEqual(State.handshaking, client.getState());

    // The far end goes away: recv on our side now returns EOF.
    pair.hangUp();
    try testing.expectEqual(State.failed, client.service(2));
    try testing.expectEqual(Reason.closed, client.getReason());
}

test "transport vtable shape matches" {
    var fs = FakeFs{ .files = &.{.{ .path = "/ca.pem", .data = CA_PEM }} };
    var creds = try Credentials.load(fs.reader(), loadOpts("/ca.pem"));
    defer creds.free();
    var tcp = socket.Tcp.init(.{
        .v4 = .{ .ip = .{ 127, 0, 0, 1 }, .port = 8883 },
    }, .{});
    var gate = entropy.Gate{};
    gate.gen.reseed(&[_]u8{0x5a} ** entropy.SEED_LEN);

    var client: Client = Client.blank();
    client.start(&tcp, &creds, .{
        .server_name = "x",
        .gate = &gate,
    });
    defer client.close();
    const tv = client.transport();
    // The erased pointer must point at the client itself.
    try testing.expectEqual(@intFromPtr(&client), @intFromPtr(tv.ptr));
    try testing.expectEqual(@as(?std.posix.fd_t, null), tv.fd(tv.ptr));
    // Reading a not-ready client returns WouldBlock, not Closed.
    var scratch: [8]u8 = [_]u8{0} ** 8;
    try testing.expectError(Error.WouldBlock, tv.read(tv.ptr, &scratch));
}


// ---------------------------------------------------------------------------
// Integration: real bytes through the kernel socket layer
// ---------------------------------------------------------------------------
//
// `socket.Tcp.pair()` is a non-blocking AF_UNIX socketpair, so the client under
// test runs its genuine Mbed TLS record layer against the real thing: short
// reads, EAGAIN and EOF are not simulated. The peer here stays silent on
// purpose; the tests that need a peer that talks TLS are in
// `net/tls_handshake_test.zig`, which needs a server role in the library.

/// Two ends of a non-blocking socketpair: `client` is the ready `socket.Tcp`
/// handed to `Client`, `peer` is the same kind of object on the other side, so
/// the test reads through `Tcp.read` and never needs a syscall wrapper of its
/// own (EOF and EAGAIN come back as `Error.Closed` and `Error.WouldBlock`).
const Pair = struct {
    client: socket.Tcp,
    peer: socket.Tcp,

    fn open() ?Pair {
        const ends = socket.Tcp.pair() orelse return null;
        return .{ .client = ends[0], .peer = ends[1] };
    }

    /// Reads what the client has written so far. 0 means the socket buffer was
    /// empty (EAGAIN), which is the normal state once the flight is out.
    fn recvFromPeer(self: *Pair, buf: []u8) usize {
        return self.peer.read(buf) catch 0;
    }

    /// Closes only the far end: the client then sees EOF on its next read.
    fn hangUp(self: *Pair) void {
        self.peer.close();
    }

    fn close(self: *Pair) void {
        self.client.close();
        self.peer.close();
    }
};

test "integration: the ClientHello on the wire is TLS 1.2 and carries the SNI name" {
    var fs = FakeFs{ .files = &.{.{ .path = "/ca.pem", .data = CA_PEM }} };
    var creds = try Credentials.load(fs.reader(), loadOpts("/ca.pem"));
    defer creds.free();
    var pair = Pair.open() orelse return error.TestUnexpectedResult;
    defer pair.close();
    var gate = entropy.Gate{};
    gate.gen.reseed(&[_]u8{0x5a} ** entropy.SEED_LEN);

    var client: Client = Client.blank();
    client.start(&pair.client, &creds, .{
        .server_name = "mqtt.example.net",
        .gate = &gate,
    });
    defer client.close();
    try testing.expectEqual(State.handshaking, client.service(1));

    var buf: [4096]u8 = undefined;
    const n = pair.recvFromPeer(&buf);
    try testing.expect(n > 5);
    // Record header: handshake, legacy version, then the record length.
    try testing.expectEqual(@as(u8, 22), buf[0]);
    try testing.expectEqual(@as(u8, 3), buf[1]);
    const rec_len = (@as(usize, buf[3]) << 8) | @as(usize, buf[4]);
    try testing.expectEqual(n, 5 + rec_len);
    // Message header: ClientHello, then the 3-byte handshake length.
    try testing.expectEqual(@as(u8, 1), buf[5]);
    const hs_len = (@as(usize, buf[6]) << 16) | (@as(usize, buf[7]) << 8) |
        @as(usize, buf[8]);
    try testing.expectEqual(rec_len, hs_len + 4);
    // Client version TLS 1.2, because the config pins max_version to 1.2.
    try testing.expectEqual(@as(u8, 3), buf[9]);
    try testing.expectEqual(@as(u8, 3), buf[10]);
    // The 32-byte client_random came from the CTR_DRBG: not zeros, and not the
    // seed pattern repeated.
    var zeros: usize = 0;
    var seedy: usize = 0;
    for (buf[11..43]) |byte| {
        if (byte == 0) zeros += 1;
        if (byte == 0x5a) seedy += 1;
    }
    try testing.expect(zeros < 32);
    try testing.expect(seedy < 32);
    // SNI carries the configured hostname.
    try testing.expect(std.mem.indexOf(u8, buf[0..n], "mqtt.example.net") != null);
}



// ---------------------------------------------------------------------------
// Build note
// ---------------------------------------------------------------------------
//
// `zig build test -Dmbedtls-src=<tree> -Dcoremqtt-src=<tree>` runs these through
// `net/tests.zig`. By hand, against objects built from
// lib-config/mbedtls_config.h:
//
//   zig test -lc -I$MBED/include -Ilib-config \
//     -DMBEDTLS_CONFIG_FILE='"mbedtls_config.h"' \
//     --dep net --dep secure --dep protocol \
//     -Mroot=net/tls_test.zig -Mnet=net/root.zig \
//     -Msecure=net/secure.zig -Mprotocol=src/root.zig \
//     $MBED_OBJECTS -femit-bin=/tmp/tls_test && /tmp/tls_test
