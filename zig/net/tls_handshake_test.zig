/// TLS 1.2 handshake tests: the client in `tls.zig` against a real Mbed TLS
/// server over `socket.Tcp.pair()`.
///
/// These need a server role, `MBEDTLS_SSL_SRV_C`, which the daemon's
/// configuration omits on purpose. The tests are gated on `@hasDecl(tls.ffi,
/// "MBEDTLS_SSL_SRV_C")`: when the build uses the client-only config, every
/// test here returns `error.SkipZigTest` and no server symbols are referenced,
/// so the file is safe to register in `net/tests.zig` unconditionally. When the
/// build uses a test config that enables SRV_C (see `lib-config/
/// mbedtls_config_test.h`), the tests run and prove that a handshake actually
/// completes, that a wrong hostname is rejected, and that `insecure_skip_verify`
/// is the only way either of those changes.
///
/// The payoff for the second build: nothing else in the suite can prove that a
/// handshake actually completes, that a wrong hostname is rejected rather than
/// logged, or that `insecure_skip_verify` is the only way either of those
/// changes. `net/tls_test.zig` checks the loading rules and the non-blocking
/// contract; this file checks the protocol.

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
const Client = tls.Client;

/// Same PEM fixtures as `tls_test.zig` (throwaway test material: `openssl req`,
/// CN=localhost, signed by a CA that exists only to sign them).
const CA_PEM = @embedFile("test_ca.pem");
const CLIENT_CERT_PEM = @embedFile("test_client_cert.pem");
const CLIENT_KEY_PEM = @embedFile("test_client_key.pem");
const SERVER_CERT_PEM = @embedFile("test_server_cert.pem");
const SERVER_KEY_PEM = @embedFile("test_server_key.pem");
const WRONG_CERT_PEM = @embedFile("test_wrong_cert.pem");

const File = struct { path: []const u8, data: []const u8 };
const FakeFs = struct {
    files: []const File,

    fn reader(self: *FakeFs) tls.FileReader {
        return .{ .ptr = @ptrCast(self), .read = readFn };
    }

    fn readFn(ptr: *anyopaque, path: []const u8, buf: []u8) tls.FileReadError!usize {
        const self: *FakeFs = @ptrCast(@alignCast(ptr));
        for (self.files) |f| {
            if (std.mem.eql(u8, f.path, path)) {
                if (f.data.len > buf.len) return tls.FileReadError.TooLarge;
                @memcpy(buf[0..f.data.len], f.data);
                return f.data.len;
            }
        }
        return tls.FileReadError.NotFound;
    }
};

fn testRng(_: ?*anyopaque, buf: [*c]u8, len: usize) callconv(.c) c_int {
    var state: u32 = 0x12345678;
    for (buf[0..len]) |*byte| {
        state = state *% 1_103_515_245 +% 12_345;
        byte.* = @truncate(state >> 16);
    }
    return 0;
}

fn loadOpts(ca: []const u8) Credentials.LoadOptions {
    return .{ .ca_path = ca, .rng = testRng, .rng_ptr = null };
}

/// The Mbed TLS bindings re-exported by `tls`.
const mb = tls.ffi;

/// True when the library was built with `MBEDTLS_SSL_SRV_C`. The gate is a
/// comptime-known `@hasDecl` on a macro that translate-c emits as a `pub const`
/// integer; when false, every test below returns `error.SkipZigTest` and the
/// server-side types/functions are never referenced, so the linker does not
/// look for them.
const have_srv = @hasDecl(mb, "MBEDTLS_SSL_SRV_C");

/// Two ends of a non-blocking socketpair: `client` is the ready `socket.Tcp`
/// handed to `Client`, `peer` is the same kind of object on the other side, so
/// the server's bio calls `Tcp.write`/`Tcp.read` and never needs a syscall
/// wrapper of its own (EOF and EAGAIN come back as `Error.Closed` and
/// `Error.WouldBlock`).
const Pair = struct {
    client: socket.Tcp,
    peer: socket.Tcp,

    fn open() ?Pair {
        const ends = socket.Tcp.pair() orelse return null;
        return .{ .client = ends[0], .peer = ends[1] };
    }

    fn close(self: *Pair) void {
        self.client.close();
        self.peer.close();
    }
};

/// Entropy and rng callbacks for the test server's CTR_DRBG. Same shape as
/// `tls.zig`'s private ones: the gate is the only source and a closed gate is
/// an error, never a fallback.
fn gateEntropy(ctx: ?*anyopaque, buf: ?[*]u8, len: usize) callconv(.c) c_int {
    const gate: *entropy.Gate = @ptrCast(@alignCast(ctx orelse return -1));
    const b = buf orelse return -1;
    if (!gate.isReady()) return -1;
    gate.fill(b[0..len]) catch return -1;
    return 0;
}

fn drbgRandom(ctx: ?*anyopaque, buf: ?[*]u8, len: usize) callconv(.c) c_int {
    const drbg: *mb.mbedtls_ctr_drbg_context = @ptrCast(@alignCast(ctx orelse return -1));
    const b = buf orelse return -1;
    return mb.mbedtls_ctr_drbg_random(drbg, b, len);
}

/// Non-blocking bio for `MiniServer`: wraps the far end of the socketpair as a
/// `socket.Tcp`, with the same EAGAIN → WANT_* convention `tls.zig` uses.
fn srvSend(ctx: ?*anyopaque, buf: ?[*]const u8, len: usize) callconv(.c) c_int {
    const srv: *MiniServer = @ptrCast(@alignCast(ctx orelse return -1));
    const b = buf orelse return 0;
    const n = srv.peer.write(b[0..len]) catch |err| return switch (err) {
        Error.WouldBlock => mb.MBEDTLS_ERR_SSL_WANT_WRITE,
        Error.Closed, Error.Failed => mb.MBEDTLS_ERR_NET_SEND_FAILED,
    };
    return @intCast(n);
}

fn srvRecv(ctx: ?*anyopaque, buf: ?[*]u8, len: usize) callconv(.c) c_int {
    const srv: *MiniServer = @ptrCast(@alignCast(ctx orelse return -1));
    const b = buf orelse return 0;
    const n = srv.peer.read(b[0..len]) catch |err| return switch (err) {
        Error.WouldBlock => mb.MBEDTLS_ERR_SSL_WANT_READ,
        Error.Closed => 0,
        Error.Failed => mb.MBEDTLS_ERR_NET_RECV_FAILED,
    };
    return @intCast(n);
}

/// The least that can answer a TLS 1.2 ClientHello: an Mbed TLS server context
/// with a certificate, no session cache, no client auth unless a test asks for
/// it, and the socketpair bio above. Test-only; the daemon has no server role.
const MiniServer = struct {
    peer: *socket.Tcp,
    ssl: mb.mbedtls_ssl_context = undefined,
    conf: mb.mbedtls_ssl_config = undefined,
    drbg: mb.mbedtls_ctr_drbg_context = undefined,
    crt: mb.mbedtls_x509_crt = undefined,
    key: mb.mbedtls_pk_context = undefined,
    ca: mb.mbedtls_x509_crt = undefined,

    /// Initializes in place: `mbedtls_ssl_set_bio` stores the context pointer,
    /// so the struct must never be copied out of here.
    fn start(self: *MiniServer, peer: *socket.Tcp, gate: *entropy.Gate) !void {
        self.peer = peer;
        mb.mbedtls_ssl_init(&self.ssl);
        mb.mbedtls_ssl_config_init(&self.conf);
        mb.mbedtls_ctr_drbg_init(&self.drbg);
        mb.mbedtls_x509_crt_init(&self.crt);
        mb.mbedtls_x509_crt_init(&self.ca);
        mb.mbedtls_pk_init(&self.key);
        if (mb.mbedtls_ctr_drbg_seed(
            &self.drbg,
            gateEntropy,
            gate,
            "ghm-test-server",
            15,
        ) != 0) return error.DrbgSeedFailed;
        if (mb.mbedtls_ssl_config_defaults(
            &self.conf,
            mb.MBEDTLS_SSL_IS_SERVER,
            mb.MBEDTLS_SSL_TRANSPORT_STREAM,
            mb.MBEDTLS_SSL_PRESET_DEFAULT,
        ) != 0) return error.ConfigFailed;
        mb.mbedtls_ssl_conf_min_tls_version(&self.conf, mb.MBEDTLS_SSL_VERSION_TLS1_2);
        mb.mbedtls_ssl_conf_max_tls_version(&self.conf, mb.MBEDTLS_SSL_VERSION_TLS1_2);
        mb.mbedtls_ssl_conf_rng(&self.conf, drbgRandom, &self.drbg);
        mb.mbedtls_ssl_conf_authmode(&self.conf, mb.MBEDTLS_SSL_VERIFY_NONE);
        if (mb.mbedtls_ssl_setup(&self.ssl, &self.conf) != 0) return error.SetupFailed;
        mb.mbedtls_ssl_set_bio(&self.ssl, self, srvSend, srvRecv, null);
    }

    fn stop(self: *MiniServer) void {
        mb.mbedtls_ssl_free(&self.ssl);
        mb.mbedtls_ssl_config_free(&self.conf);
        mb.mbedtls_ctr_drbg_free(&self.drbg);
        mb.mbedtls_x509_crt_free(&self.crt);
        mb.mbedtls_x509_crt_free(&self.ca);
        mb.mbedtls_pk_free(&self.key);
    }

    /// Installs the certificate and key the server presents; call after start.
    fn useCert(self: *MiniServer, cert: []const u8, key: []const u8) !void {
        if (mb.mbedtls_x509_crt_parse(&self.crt, cert.ptr, cert.len + 1) != 0) {
            return error.CertInvalid;
        }
        if (mb.mbedtls_pk_parse_key(
            &self.key,
            key.ptr,
            key.len + 1,
            null,
            0,
            drbgRandom,
            &self.drbg,
        ) != 0) return error.KeyInvalid;
        if (mb.mbedtls_ssl_conf_own_cert(&self.conf, &self.crt, &self.key) != 0) {
            return error.OwnCertFailed;
        }
    }

    /// Trusts `ca` for client certificates and asks for one. Required, so the
    /// handshake fails if the client doesn't send a cert.
    fn askClientCert(self: *MiniServer, ca: []const u8) !void {
        if (mb.mbedtls_x509_crt_parse(&self.ca, ca.ptr, ca.len + 1) != 0) {
            return error.CaInvalid;
        }
        mb.mbedtls_ssl_conf_ca_chain(&self.conf, &self.ca, null);
        mb.mbedtls_ssl_conf_authmode(&self.conf, mb.MBEDTLS_SSL_VERIFY_REQUIRED);
    }

    /// One non-blocking handshake step. WANT_* means the next flight from the
    /// client has not arrived yet; the pump loop calls again.
    fn step(self: *MiniServer) void {
        _ = mb.mbedtls_ssl_handshake(&self.ssl);
    }

    fn write(self: *MiniServer, data: []const u8) c_int {
        return mb.mbedtls_ssl_write(&self.ssl, data.ptr, data.len);
    }

    fn read(self: *MiniServer, buf: []u8) c_int {
        return mb.mbedtls_ssl_read(&self.ssl, buf.ptr, buf.len);
    }

    fn closeNotify(self: *MiniServer) void {
        _ = mb.mbedtls_ssl_close_notify(&self.ssl);
    }
};

/// Runs one step per side until the client leaves `.handshaking`. False means
/// the budget ran out, which for a socketpair handshake means the wrapper
/// stalled where it should not have.
fn pump(client: *Client, srv: *MiniServer, budget: i64) bool {
    var now: i64 = 0;
    while (now < budget) : (now += 1) {
        _ = client.service(now);
        srv.step();
        switch (client.getState()) {
            .ready, .failed => return true,
            else => {},
        }
    }
    return false;
}

test "integration: a full TLS 1.2 handshake, application data, clean shutdown" {
    if (!have_srv) return error.SkipZigTest;
    var fs = FakeFs{ .files = &.{.{ .path = "/ca.pem", .data = CA_PEM }} };
    var creds = try Credentials.load(fs.reader(), loadOpts("/ca.pem"));
    defer creds.free();
    var pair = Pair.open() orelse return error.TestUnexpectedResult;
    defer pair.close();

    var cgate = entropy.Gate{};
    cgate.gen.reseed(&[_]u8{0x11} ** entropy.SEED_LEN);
    var sgate = entropy.Gate{};
    sgate.gen.reseed(&[_]u8{0x22} ** entropy.SEED_LEN);

    var srv: MiniServer = undefined;
    try srv.start(&pair.peer, &sgate);
    defer srv.stop();
    try srv.useCert(SERVER_CERT_PEM, SERVER_KEY_PEM);

    var client: Client = Client.blank();
    client.start(&pair.client, &creds, .{
        .server_name = "localhost",
        .gate = &cgate,
    });
    defer client.close();

    const ok = pump(&client, &srv, 500);
    if (!ok) std.debug.print("client ended in {s}\n", .{@tagName(client.getState())});
    try testing.expect(ok);
    // The client is ready, but the server may still need more steps to
    // process the client's Finished message and send its own.
    var extra: usize = 0;
    while (extra < 50) : (extra += 1) {
        srv.step();
        _ = client.service(@intCast(500 + extra));
    }
    try testing.expectEqual(State.ready, client.getState());
    try testing.expectEqual(Reason.none, client.getReason());
    // Negotiated rather than configured: the handshake really chose TLS 1.2.
    try testing.expectEqualStrings(
        "TLSv1.2",
        std.mem.span(mb.mbedtls_ssl_get_version(&client.ssl)),
    );
    // Zero means the chain and the hostname both verified against the CA.
    try testing.expectEqual(@as(u32, 0), mb.mbedtls_ssl_get_verify_result(&client.ssl));

    // Server → client application data.
    const write_rc = srv.write("hello\n");
    if (write_rc < 0) std.debug.print("srv.write failed: {d}\n", .{write_rc});
    try testing.expect(write_rc > 0);
    var got: [64]u8 = undefined;
    var spins: usize = 0;
    var rx_ok = false;
    while (spins < 200 and !rx_ok) : (spins += 1) {
        srv.step();
        if (client.read(&got)) |n| {
            try testing.expectEqualStrings("hello\n", got[0..n]);
            rx_ok = true;
        } else |err| switch (err) {
            Error.WouldBlock => {},
            Error.Closed, Error.Failed => return error.TestUnexpectedResult,
        }
        _ = client.service(@intCast(spins));
    }
    try testing.expect(rx_ok);

    // close_notify is a clean shutdown: the transport says Closed so the loop
    // reconnects, rather than reporting a handshake failure.
    srv.closeNotify();
    var closed = false;
    var spins3: usize = 0;
    while (spins3 < 200 and !closed) : (spins3 += 1) {
        srv.step();
        _ = client.service(@intCast(spins3));
        if (client.read(&got)) |_| {} else |err| {
            try testing.expectEqual(Error.Closed, err);
            closed = true;
        }
    }
    try testing.expect(closed);
}

test "integration: a hostname mismatch is a verification failure, not a warning" {
    if (!have_srv) return error.SkipZigTest;
    var fs = FakeFs{ .files = &.{.{ .path = "/ca.pem", .data = CA_PEM }} };
    var creds = try Credentials.load(fs.reader(), loadOpts("/ca.pem"));
    defer creds.free();
    var pair = Pair.open() orelse return error.TestUnexpectedResult;
    defer pair.close();
    var cgate = entropy.Gate{};
    cgate.gen.reseed(&[_]u8{0x33} ** entropy.SEED_LEN);
    var sgate = entropy.Gate{};
    sgate.gen.reseed(&[_]u8{0x44} ** entropy.SEED_LEN);

    var srv: MiniServer = undefined;
    try srv.start(&pair.peer, &sgate);
    defer srv.stop();
    try srv.useCert(SERVER_CERT_PEM, SERVER_KEY_PEM);

    var client: Client = Client.blank();
    client.start(&pair.client, &creds, .{
        .server_name = "other.example.net",
        .gate = &cgate,
    });
    defer client.close();

    try testing.expect(pump(&client, &srv, 500));
    try testing.expectEqual(State.failed, client.getState());
    try testing.expectEqual(Reason.tls_verify, client.getReason());
}

test "integration: insecure_skip_verify connects to that same untrusted peer" {
    if (!have_srv) return error.SkipZigTest;
    var fs = FakeFs{ .files = &.{.{ .path = "/ca.pem", .data = WRONG_CERT_PEM }} };
    var creds = try Credentials.load(fs.reader(), loadOpts("/ca.pem"));
    defer creds.free();
    var pair = Pair.open() orelse return error.TestUnexpectedResult;
    defer pair.close();
    var cgate = entropy.Gate{};
    cgate.gen.reseed(&[_]u8{0x77} ** entropy.SEED_LEN);
    var sgate = entropy.Gate{};
    sgate.gen.reseed(&[_]u8{0x88} ** entropy.SEED_LEN);

    var srv: MiniServer = undefined;
    try srv.start(&pair.peer, &sgate);
    defer srv.stop();
    try srv.useCert(SERVER_CERT_PEM, SERVER_KEY_PEM);

    var client: Client = Client.blank();
    client.start(&pair.client, &creds, .{
        .server_name = "other.example.net",
        .insecure_skip_verify = true,
        .gate = &cgate,
    });
    defer client.close();

    try testing.expect(pump(&client, &srv, 500));
    try testing.expectEqual(State.ready, client.getState());
}

test "integration: a loaded client certificate is offered during the handshake" {
    if (!have_srv) return error.SkipZigTest;
    var fs = FakeFs{ .files = &.{
        .{ .path = "/ca.pem", .data = CA_PEM },
        .{ .path = "/client.pem", .data = CLIENT_CERT_PEM },
        .{ .path = "/client.key", .data = CLIENT_KEY_PEM },
    } };
    var lo = loadOpts("/ca.pem");
    lo.cert_path = "/client.pem";
    lo.key_path = "/client.key";
    var creds = try Credentials.load(fs.reader(), lo);
    defer creds.free();
    try testing.expect(creds.has_client_identity);

    var pair = Pair.open() orelse return error.TestUnexpectedResult;
    defer pair.close();
    var cgate = entropy.Gate{};
    cgate.gen.reseed(&[_]u8{0x99} ** entropy.SEED_LEN);
    var sgate = entropy.Gate{};
    sgate.gen.reseed(&[_]u8{0xaa} ** entropy.SEED_LEN);

    var srv: MiniServer = undefined;
    try srv.start(&pair.peer, &sgate);
    defer srv.stop();
    try srv.useCert(SERVER_CERT_PEM, SERVER_KEY_PEM);
    try srv.askClientCert(CA_PEM);

    var client: Client = Client.blank();
    client.start(&pair.client, &creds, .{
        .server_name = "localhost",
        .gate = &cgate,
    });
    defer client.close();

    const ok = pump(&client, &srv, 500);
    if (!ok) std.debug.print("client ended in {s}\n", .{@tagName(client.getState())});
    try testing.expect(ok);
    // The client is ready, but the server may still need more steps to
    // process the client's Finished message and send its own.
    var extra: usize = 0;
    while (extra < 50) : (extra += 1) {
        srv.step();
        _ = client.service(@intCast(500 + extra));
    }
    try testing.expectEqual(State.ready, client.getState());
    // The server received the certificate the client loaded and verified it
    // against the CA it was given.
    const peer_crt = mb.mbedtls_ssl_get_peer_cert(&srv.ssl);
    try testing.expect(peer_crt != null);
}
