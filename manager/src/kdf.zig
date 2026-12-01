//! Salted password KDF and constant-time verification.
//!
//! PBKDF2-HMAC-SHA256 from Mbed TLS (`mbedtls_pkcs5_pbkdf2_hmac`), which the
//! minimal config only exposes when MBEDTLS_PKCS5_C is enabled — see
//! manager/config/mbedtls_manager_config.h. Nothing here is a custom cipher and
//! no password is ever stored or logged: only salt + iteration count + digest.

const std = @import("std");
const c = @import("mbedtls.zig").c;
const app = @import("app.zig");
const ct = @import("ct.zig");
const entropy = @import("entropy.zig");
const sys = @import("sys.zig");

pub const Error = error{
    BadPassword,
    WeakPassword,
    BadParams,
    KdfFailed,
    NoEntropy,
};

pub const Verifier = struct {
    iters: u32,
    salt: [app.salt_bytes]u8,
    hash: [app.kdf_out_bytes]u8,
};

/// Serialized form: pbkdf2-sha256$v=1$i=<iters>$<salt-hex>$<hash-hex>
pub const max_verifier_len = 256;

pub fn format(out: []u8, v: Verifier) Error![]const u8 {
    var hex: [app.kdf_out_bytes * 2]u8 = undefined;
    const salt_hex = ct.hexEncode(&hex, &v.salt) catch return error.BadParams;
    var salt_copy: [app.salt_bytes * 2]u8 = undefined;
    @memcpy(salt_copy[0..salt_hex.len], salt_hex);

    var hash_hex_buf: [app.kdf_out_bytes * 2]u8 = undefined;
    const hash_hex = ct.hexEncode(&hash_hex_buf, &v.hash) catch return error.BadParams;
    var hash_copy: [app.kdf_out_bytes * 2]u8 = undefined;
    @memcpy(hash_copy[0..hash_hex.len], hash_hex);

    const s = std.fmt.bufPrint(out, "pbkdf2-sha256$v=1$i={d}${s}${s}", .{
        v.iters,
        &salt_copy,
        &hash_copy,
    }) catch return error.BadParams;
    return s;
}

pub fn parse(text: []const u8) Error!Verifier {
    const prefix = "pbkdf2-sha256$v=1$";
    if (!std.mem.startsWith(u8, text, prefix)) return error.BadParams;
    const rest = text[prefix.len..];
    const it_end = std.mem.indexOfScalar(u8, rest, '$') orelse return error.BadParams;
    const iters_txt = rest[0..it_end];
    if (!std.mem.startsWith(u8, iters_txt, "i=")) return error.BadParams;
    const iters = ct.parseU64Strict(iters_txt[2..], app.kdf_max_iters) orelse return error.BadParams;
    if (iters < app.kdf_min_iters) return error.BadParams;

    const after_iters = rest[it_end + 1 ..];
    const salt_end = std.mem.indexOfScalar(u8, after_iters, '$') orelse return error.BadParams;
    var v = Verifier{ .iters = @intCast(iters), .salt = undefined, .hash = undefined };
    const salt_txt = after_iters[0..salt_end];
    if (salt_txt.len != app.salt_bytes * 2) return error.BadParams;
    _ = ct.hexDecode(&v.salt, salt_txt) catch return error.BadParams;

    const hash_txt = after_iters[salt_end + 1 ..];
    if (hash_txt.len != app.kdf_out_bytes * 2) return error.BadParams;
    if (std.mem.indexOfScalar(u8, hash_txt, '$') != null) return error.BadParams;
    _ = ct.hexDecode(&v.hash, hash_txt) catch return error.BadParams;
    return v;
}

pub fn derive(dst: []u8, password: []const u8, salt: []const u8, iters: u32) Error!void {
    if (iters < app.kdf_min_iters or iters > app.kdf_max_iters) return error.BadParams;
    if (salt.len < 8) return error.BadParams;
    const r = c.mbedtls_pkcs5_pbkdf2_hmac_ext(
        c.MBEDTLS_MD_SHA256,
        password.ptr,
        password.len,
        salt.ptr,
        salt.len,
        iters,
        @intCast(dst.len),
        dst.ptr,
    );
    if (r != 0) {
        sys.logCode("kdf", "pbkdf2 failed", r);
        return error.KdfFailed;
    }
}

/// Values that must never be accepted as the admin credential. Compared
/// case-insensitively; this is a policy check, not a security boundary.
const denylist = [_][]const u8{
    "changeme",
    "password",
    "goheishamon",
    "admin",
    "administrator",
};

pub fn checkPolicy(password: []const u8, extra_forbidden: []const []const u8) Error!void {
    if (password.len < app.min_password_bytes or password.len > app.max_password_bytes) {
        return error.BadPassword;
    }
    for (password) |ch| {
        if (ch < 0x20 or ch == 0x7f) return error.BadPassword; // control bytes
    }
    if (!std.unicode.utf8ValidateSlice(password)) return error.WeakPassword;

    // Lowercase copy into a fixed buffer for the containment checks (ASCII
    // folding only; the KDF always sees the original bytes).
    var lower_buf: [app.max_password_bytes]u8 = undefined;
    for (password, 0..) |ch, i| lower_buf[i] = std.ascii.toLower(ch);
    const lower = lower_buf[0..password.len];

    for (denylist) |d| {
        if (std.mem.indexOf(u8, lower, d) != null) return error.WeakPassword;
    }
    for (extra_forbidden) |f| {
        if (f.len == 0) continue;
        if (std.mem.indexOf(u8, lower, f) != null) return error.WeakPassword;
    }
}

/// Create a fresh verifier for a new password.
pub fn create(password: []const u8, extra_forbidden: []const []const u8, iters: u32) Error!Verifier {
    try checkPolicy(password, extra_forbidden);
    var v = Verifier{ .iters = iters, .salt = undefined, .hash = undefined };
    try entropy.randomBytes(&v.salt);
    try derive(&v.hash, password, &v.salt, iters);
    return v;
}

/// Verify a candidate password against a stored verifier in constant time.
pub fn verify(password: []const u8, v: Verifier) bool {
    if (password.len < app.min_password_bytes or password.len > app.max_password_bytes) {
        // Still spend one KDF evaluation so the response time does not reveal
        // that the length was wrong.
        var burn: [app.kdf_out_bytes]u8 = undefined;
        derive(&burn, "x", "0123456789ab", app.kdf_min_iters) catch {};
        ct.zeroBytes(&burn);
        return false;
    }
    var got: [app.kdf_out_bytes]u8 = undefined;
    derive(&got, password, &v.salt, v.iters) catch {
        ct.zeroBytes(&got);
        return false;
    };
    defer ct.zeroBytes(&got);
    return ct.eql(&got, &v.hash);
}

/// Pick an iteration count for the current hardware: the number of iterations
/// that takes about `target_ms`, clamped to the configured bounds.
/// Measured and documented for MIPS under qemu in docs/m2-manager.md.
pub fn calibrate(target_ms: u64, min_iters: u32, max_iters: u32) Error!u32 {
    const probe_iters: u32 = 2000;
    var sink: [app.kdf_out_bytes]u8 = undefined;
    const salt = "calibrate!0123456";
    const t0 = sys.monotonicMs();
    try derive(&sink, "calibration-password", salt, probe_iters);
    var elapsed = sys.monotonicMs() - t0;
    if (elapsed == 0) elapsed = 1;
    const per_ms: u64 = @intCast(probe_iters);
    var est: u64 = per_ms * target_ms / elapsed;
    if (est < min_iters) est = min_iters;
    if (est > max_iters) est = max_iters;
    return @intCast(est / 1000 * 1000); // round to a clean 1k
}

test "verifier format and parse roundtrip" {
    var v = Verifier{ .iters = 12000, .salt = undefined, .hash = undefined };
    for (&v.salt, 0..) |*b, i| b.* = @intCast(i + 1);
    for (&v.hash, 0..) |*b, i| b.* = @intCast(255 - i);
    var buf: [max_verifier_len]u8 = undefined;
    const s = try format(&buf, v);
    const got = try parse(s);
    try std.testing.expectEqual(v.iters, got.iters);
    try std.testing.expectEqualSlices(u8, &v.salt, &got.salt);
    try std.testing.expectEqualSlices(u8, &v.hash, &got.hash);
}

test "verifier parser rejects malformed input" {
    try std.testing.expectError(error.BadParams, parse(""));
    try std.testing.expectError(error.BadParams, parse("sha256$v=1$i=5$00$11"));
    try std.testing.expectError(error.BadParams, parse("pbkdf2-sha256$v=1$i=999$" ++ "ab" ** 16 ++ "$" ++ "cd" ** 32)); // below minimum iters
    try std.testing.expectError(error.BadParams, parse("pbkdf2-sha256$v=1$i=5000$" ++ "ab" ** 8 ++ "$" ++ "cd" ** 32)); // short salt
    try std.testing.expectError(error.BadParams, parse("pbkdf2-sha256$v=1$i=5000$" ++ "ab" ** 16 ++ "$" ++ "cd" ** 31)); // short hash
    try std.testing.expectError(error.BadParams, parse("pbkdf2-sha256$v=1$i=5000$" ++ "ab" ** 16 ++ "$" ++ "cd" ** 32 ++ "$x"));
    // 32 hex chars for the salt but an odd trailing char
    try std.testing.expectError(error.BadParams, parse("pbkdf2-sha256$v=1$i=5000$" ++ "ab" ** 16 ++ "z$" ++ "cd" ** 32));
}

test "password policy bounds" {
    const forbidden = [_][]const u8{"aabbccddeeff0011"};
    try std.testing.expectError(error.BadPassword, checkPolicy("short", &forbidden));
    try std.testing.expectError(error.BadPassword, checkPolicy("tab\there-is-a-control-byte", &forbidden));
    try std.testing.expectError(error.WeakPassword, checkPolicy("Password123456", &forbidden)); // denylisted word
    try std.testing.expectError(error.WeakPassword, checkPolicy("xxaabbccddeeff0011xx", &forbidden)); // contains device id
    try checkPolicy("Correct-Horse-Battery-9", &forbidden);
}

test "kdf is deterministic for a given salt and iters" {
    if (!entropy.initForTests()) return; // needs the DRBG; skipped only when the host has none
    var a: [32]u8 = undefined;
    var b: [32]u8 = undefined;
    try derive(&a, "hunter2-hunter2-hunter2", "fixed-salt-01234567", 1000);
    try derive(&b, "hunter2-hunter2-hunter2", "fixed-salt-01234567", 1000);
    try std.testing.expectEqualSlices(u8, &a, &b);
    try derive(&b, "hunter2-hunter2-hunter3", "fixed-salt-01234567", 1000);
    try std.testing.expect(!std.mem.eql(u8, &a, &b));
}
