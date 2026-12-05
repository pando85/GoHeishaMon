//! Independent manager runtime health. No remote hosts, no network configuration,
//! no operator credentials and no use of candidate-supplied paths.
const std = @import("std");
const app = @import("app.zig");
const sys = @import("sys.zig");
const progress = @import("update_progress.zig");
const supervisor = @import("update_supervisor.zig");
const entropy = @import("entropy.zig");
const http = @import("http.zig");
const c = @import("mbedtls.zig").c;

extern "c" fn ghm_open_private_input(dir: [*:0]const u8, name: [*:0]const u8, owner: u32) c_int;
extern "c" fn ghm_same_regular_file(a: c_int, b: c_int) c_int;
extern "c" fn ghm_process_credentials(procdir: c_int, uid: u32, gid: u32) c_int;

pub const Pin = struct {
    pem: [app.max_identity_file_bytes]u8 = undefined,
    len: usize = 0,
    digest: [32]u8 = undefined,

    /// Capture before installation/restart. The descriptor is bounded and
    /// checked for owner, type, link count and private permissions.
    pub fn capture(self: *Pin) bool {
        const fd = ghm_open_private_input(app.default_identity_dir, app.https_cert_file_name, 423);
        if (fd < 0) return false;
        defer sys.closeFd(fd);
        const n = sys.readBounded(fd, self.pem[0 .. self.pem.len - 1]) catch return false;
        if (n == 0) return false;
        self.pem[n] = 0;
        var cert: c.mbedtls_x509_crt = undefined;
        c.mbedtls_x509_crt_init(&cert);
        defer c.mbedtls_x509_crt_free(&cert);
        if (c.mbedtls_x509_crt_parse(&cert, &self.pem, n + 1) != 0 or cert.next != null) return false;
        if (cert.raw.p == null or cert.raw.len == 0) return false;
        std.crypto.hash.sha2.Sha256.hash(cert.raw.p[0..cert.raw.len], &self.digest, .{});
        self.len = n + 1;
        return true;
    }
};

// This is a local exact-leaf pin, not a public CA or GitHub trust bypass.
// RTC-less devices can be outside the certificate date interval. Only those
// two flags are ignored, and only for the already captured exact certificate.
fn verifyLeaf(ctx: ?*anyopaque, crt: [*c]c.mbedtls_x509_crt, depth: c_int, flags: [*c]u32) callconv(.c) c_int {
    const pin: *const Pin = @ptrCast(@alignCast(ctx orelse return -1));
    if (depth != 0 or crt == null or flags == null or crt.*.raw.p == null or crt.*.raw.len == 0) return -1;
    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(crt.*.raw.p[0..crt.*.raw.len], &digest, .{});
    if (!std.mem.eql(u8, &digest, &pin.digest)) return -1;
    flags.* &= ~@as(u32, c.MBEDTLS_X509_BADCERT_EXPIRED | c.MBEDTLS_X509_BADCERT_FUTURE);
    return 0;
}

const Bio = struct { fd: sys.Fd, deadline: u64 };
fn bioRecv(ctx: ?*anyopaque, buf: [*c]u8, len: usize) callconv(.c) c_int {
    const b: *Bio = @ptrCast(@alignCast(ctx orelse return c.MBEDTLS_ERR_SSL_INTERNAL_ERROR));
    const n = sys.recvSome(b.fd, buf[0..len], b.deadline) catch |e| return if (e == error.Closed) 0 else c.MBEDTLS_ERR_SSL_TIMEOUT;
    return @intCast(n);
}
fn bioSend(ctx: ?*anyopaque, buf: [*c]const u8, len: usize) callconv(.c) c_int {
    const b: *Bio = @ptrCast(@alignCast(ctx orelse return c.MBEDTLS_ERR_SSL_INTERNAL_ERROR));
    sys.sendAll(b.fd, buf[0..len], b.deadline) catch return c.MBEDTLS_ERR_SSL_TIMEOUT;
    return @intCast(len);
}

const body = "{\"health\":\"ok\"}";
fn validResponse(rsp: []const u8) bool {
    const head_end = std.mem.indexOf(u8, rsp, "\r\n\r\n") orelse return false;
    const head = rsp[0..head_end];
    if (!std.mem.startsWith(u8, head, "HTTP/1.1 200 OK\r\n")) return false;
    const n = http.contentLength(head, 64, 4096) orelse return false;
    return n == body.len and std.mem.eql(u8, rsp[head_end + 4 ..], body);
}

fn tlsHealth(pin: *Pin) bool {
    if (pin.len == 0) return false;
    var ca: c.mbedtls_x509_crt = undefined;
    c.mbedtls_x509_crt_init(&ca);
    defer c.mbedtls_x509_crt_free(&ca);
    if (c.mbedtls_x509_crt_parse(&ca, &pin.pem, pin.len) != 0) return false;
    var conf: c.mbedtls_ssl_config = undefined;
    c.mbedtls_ssl_config_init(&conf);
    defer c.mbedtls_ssl_config_free(&conf);
    if (c.mbedtls_ssl_config_defaults(&conf, c.MBEDTLS_SSL_IS_CLIENT, c.MBEDTLS_SSL_TRANSPORT_STREAM, c.MBEDTLS_SSL_PRESET_DEFAULT) != 0) return false;
    c.mbedtls_ssl_conf_authmode(&conf, c.MBEDTLS_SSL_VERIFY_REQUIRED);
    c.mbedtls_ssl_conf_ca_chain(&conf, &ca, null);
    c.mbedtls_ssl_conf_verify(&conf, verifyLeaf, pin);
    c.mbedtls_ssl_conf_rng(&conf, entropy.drbgRandom, entropy.drbgCtx());
    const fd = sys.connectTcp("127.0.0.1", app.default_port, 1000) orelse return false;
    defer sys.closeFd(fd);
    var ssl: c.mbedtls_ssl_context = undefined;
    c.mbedtls_ssl_init(&ssl);
    defer c.mbedtls_ssl_free(&ssl);
    if (c.mbedtls_ssl_setup(&ssl, &conf) != 0) return false;
    var bio = Bio{ .fd = fd, .deadline = sys.monotonicMs() + 5000 };
    c.mbedtls_ssl_set_bio(&ssl, &bio, bioSend, bioRecv, null);
    while (sys.monotonicMs() < bio.deadline) {
        const rc = c.mbedtls_ssl_handshake(&ssl);
        if (rc == 0) break;
        if (rc != c.MBEDTLS_ERR_SSL_WANT_READ and rc != c.MBEDTLS_ERR_SSL_WANT_WRITE) return false;
    } else return false;
    if (c.mbedtls_ssl_get_verify_result(&ssl) != 0) return false;
    const req = "GET /api/ota-health HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n";
    var off: usize = 0;
    while (off < req.len and sys.monotonicMs() < bio.deadline) {
        const n = c.mbedtls_ssl_write(&ssl, req[off..].ptr, req.len - off);
        if (n == c.MBEDTLS_ERR_SSL_WANT_WRITE or n == c.MBEDTLS_ERR_SSL_WANT_READ) continue;
        if (n <= 0) return false;
        off += @intCast(n);
    }
    if (off != req.len) return false;
    var rsp: [4096]u8 = undefined;
    var used: usize = 0;
    while (used < rsp.len and sys.monotonicMs() < bio.deadline) {
        const n = c.mbedtls_ssl_read(&ssl, rsp[used..].ptr, rsp.len - used);
        if (n == c.MBEDTLS_ERR_SSL_WANT_READ or n == c.MBEDTLS_ERR_SSL_WANT_WRITE) continue;
        if (n == 0 or n == c.MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY) return validResponse(rsp[0..used]);
        if (n < 0) return false;
        used += @intCast(n);
        if (validResponse(rsp[0..used])) return true;
    }
    return false;
}

const Instance = struct { pid: u32, ticks: u64 };
fn ticks(dir: sys.Fd, pid: u32) ?u64 {
    const fd = std.posix.openatZ(dir, "stat", .{ .CLOEXEC = true, .NOFOLLOW = true }, 0) catch return null;
    defer sys.closeFd(fd);
    var buf: [1024]u8 = undefined;
    const n = sys.readBounded(fd, &buf) catch return null;
    return progress.startTicks(buf[0..n], pid);
}

fn instance(pid: u32, live: sys.Fd, uid: u32, gid: u32) ?Instance {
    var path: [32]u8 = undefined;
    const name = std.fmt.bufPrintZ(&path, "/proc/{d}", .{pid}) catch return null;
    const dir = std.posix.openatZ(std.posix.AT.FDCWD, name, .{ .CLOEXEC = true, .DIRECTORY = true, .NOFOLLOW = true }, 0) catch return null;
    defer sys.closeFd(dir);
    const start = ticks(dir, pid) orelse return null;
    const exe = std.posix.openatZ(dir, "exe", .{ .CLOEXEC = true, .NONBLOCK = true }, 0) catch return null;
    defer sys.closeFd(exe);
    if (ghm_same_regular_file(live, exe) != 1 or ghm_process_credentials(dir, uid, gid) != 1 or ticks(dir, pid) != start) return null;
    return .{ .pid = pid, .ticks = start };
}

const Pair = struct { helper: Instance, serve: Instance };
fn observe(live: sys.Fd) ?Pair {
    const p = supervisor.managerPids() orelse return null;
    return .{
        .helper = instance(p.helper, live, 0, 421) orelse return null,
        .serve = instance(p.serve, live, 423, 423) orelse return null,
    };
}

/// Requires three successful authenticated TLS + helper round trips over
/// distinct samples of the same supervised executable identities. A crash or
/// replacement after the first successful observation fails the trial.
pub fn probation(live: sys.Fd, pin: *Pin) bool {
    if (sys.uidSelf() != 0 or pin.len == 0) return false;
    entropy.initWithBudget(64, 10_000) catch return false;
    defer entropy.deinit();
    const deadline = sys.monotonicMs() + 60_000;
    var stable: ?Pair = null;
    var passed: u8 = 0;
    while (sys.monotonicMs() < deadline) {
        if (observe(live)) |before| {
            if (stable) |old| {
                if (!std.meta.eql(old, before)) return false;
            } else stable = before;
            const ok = tlsHealth(pin);
            const after = observe(live) orelse return false;
            if (!std.meta.eql(before, after)) return false;
            if (ok) {
                passed += 1;
                if (passed >= 3) return sys.monotonicMs() < deadline;
            } else if (passed != 0) return false;
        } else if (stable != null) return false;
        sys.sleepMs(1000);
    }
    return false;
}

test "health response must be exact, successful and complete" {
    const good = "HTTP/1.1 200 OK\r\nContent-Length: 15\r\n\r\n" ++ body;
    try std.testing.expect(validResponse(good));
    try std.testing.expect(!validResponse("HTTP/1.1 503 Service Unavailable\r\nContent-Length: 15\r\n\r\n" ++ body));
    try std.testing.expect(!validResponse("HTTP/1.1 200 OK\r\nContent-Length: 14\r\n\r\n" ++ body));
    try std.testing.expect(!validResponse(good[0 .. good.len - 1]));
    try std.testing.expect(!validResponse(good ++ "x"));
}
