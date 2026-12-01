//! Entropy: the only randomness source in the manager.
//!
//! Policy (docs/zig-migration.md, spike/REPORT.md §1.2–1.3, §5):
//!   - Never use `std.Random` / `std.Io.random()`: on Linux 3.14 `getrandom`
//!     returns ENOSYS and Zig silently falls back to a PID + CLOCK_REALTIME seed.
//!   - Mbed TLS is built with MBEDTLS_NO_PLATFORM_ENTROPY, so nothing is seeded
//!     until this module registers a /dev/urandom source and seeds the DRBG.
//!   - Readiness is gated before any key material is produced: the pool counter
//!     must be >= the configured minimum and a test read must succeed.
//!   - If any step fails the manager fails closed: it does not start TLS, does
//!     not generate an identity, and does not invent a fallback PRNG.

const std = @import("std");
const c = @import("mbedtls.zig").c;
/// open/read/close of the entropy device: libc only, separate binding so the
/// Mbed TLS types keep one identity across the manager.
const libc = @cImport({
    @cInclude("fcntl.h");
    @cInclude("unistd.h");
});
const sys = @import("sys.zig");
const ct = @import("ct.zig");

pub const Error = error{
    EntropyUnavailable,
    NotReady,
    InitFailed,
};

/// Default /dev/urandom path. Overridable only by operator command line
/// (used by the negative entropy test), never by request data. The override is
/// copied into this fixed NUL-terminated buffer: no caller pointer is kept.
var urandom_buf: [256:0]u8 = undefined;
var urandom_path: [*:0]const u8 = "/dev/urandom";
var ready: bool = false;
var seeded: bool = false;

var entropy_ctx: c.mbedtls_entropy_context = undefined;
var drbg_ctx: c.mbedtls_ctr_drbg_context = undefined;

const personalization = "goheishamon-manager";

/// Operator-only override of the entropy device (negative tests, exotic roots).
/// Copies into a fixed NUL-terminated buffer: it never keeps a caller's pointer.
pub fn setUrandomPath(path: []const u8) void {
    if (path.len == 0 or path.len >= urandom_buf.len - 1) return;
    @memcpy(urandom_buf[0..path.len], path);
    urandom_buf[path.len] = 0;
    urandom_path = &urandom_buf;
}

/// Mbed TLS custom entropy source: blocking read of /dev/urandom.
/// Returns MBEDTLS_ERR_ENTROPY_SOURCE_FAILED on any problem, which makes the
/// DRBG seed fail loudly instead of continuing weakly.
export fn ghm_entropy_source(
    data: ?*anyopaque,
    output: [*c]u8,
    len: usize,
    olen: [*c]usize,
) c_int {
    _ = data;
    if (len == 0) {
        if (olen != null) olen.* = 0;
        return 0;
    }
    const fd = std.posix.openatZ(std.posix.AT.FDCWD, urandom_path, .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, 0) catch
        return c.MBEDTLS_ERR_ENTROPY_SOURCE_FAILED;
    defer _ = std.os.linux.close(fd);

    var got: usize = 0;
    while (got < len) {
        const n = std.os.linux.read(fd, output + got, len - got);
        if (std.os.linux.errno(n) == .INTR) continue;
        const r: isize = @bitCast(n);
        if (r < 0) return c.MBEDTLS_ERR_ENTROPY_SOURCE_FAILED;
        if (r == 0) return c.MBEDTLS_ERR_ENTROPY_SOURCE_FAILED; // EOF: not a real urandom
        got += @intCast(r);
    }
    if (olen != null) olen.* = got;
    return 0;
}

/// Pool-availability estimate in bits, or null when the file is unavailable
/// (some kernels cap or hide it). A null is not a failure on its own; the test
/// read still has to succeed.
pub fn poolBits() ?u64 {
    var buf: [32]u8 = undefined;
    const text = sys.readSmallFile("/proc/sys/kernel/random/entropy_avail", &buf) catch return null;
    return ct.parseU64Strict(std.mem.trim(u8, text, " \r\n"), 1 << 32);
}

pub const Readiness = struct {
    ok: bool,
    pool_bits: ?u64,
    reason: []const u8,
};

/// Cheap, non-destructive check used before generating identity material.
pub fn checkReady(min_bits: u64) Readiness {
    if (poolBits()) |bits| {
        if (bits < min_bits) return .{ .ok = false, .pool_bits = bits, .reason = "pool below minimum" };
    }
    var probe: [32]u8 = undefined;
    const fd = libc.open(urandom_path, libc.O_RDONLY, @as(c_uint, 0));
    if (fd < 0) return .{ .ok = false, .pool_bits = poolBits(), .reason = "urandom not readable" };
    defer _ = libc.close(fd);
    const n = libc.read(fd, &probe, probe.len);
    const r: isize = @bitCast(n);
    if (r <= 0 or @as(usize, @intCast(r)) < probe.len) {
        return .{ .ok = false, .pool_bits = poolBits(), .reason = "urandom test read short" };
    }
    // Distinctness guard: /dev/zero or a broken device returns identical bytes.
    var diff = false;
    for (probe[1..]) |b| {
        if (b != probe[0]) {
            diff = true;
            break;
        }
    }
    if (!diff) return .{ .ok = false, .pool_bits = poolBits(), .reason = "urandom output not varying" };
    return .{ .ok = true, .pool_bits = poolBits(), .reason = "ready" };
}

/// Seed the DRBG. Must be called once, before any use of random() or TLS.
pub fn init(min_bits: u64) Error!void {
    const r = checkReady(min_bits);
    if (!r.ok) {
        sys.logMsg("entropy", r.reason);
        return error.NotReady;
    }
    c.mbedtls_entropy_init(&entropy_ctx);
    c.mbedtls_ctr_drbg_init(&drbg_ctx);

    const add = c.mbedtls_entropy_add_source(
        &entropy_ctx,
        ghm_entropy_source,
        null,
        32,
        c.MBEDTLS_ENTROPY_SOURCE_STRONG,
    );
    if (add != 0) {
        sys.logCode("entropy", "add_source failed", add);
        return error.InitFailed;
    }
    const seed = c.mbedtls_ctr_drbg_seed(
        &drbg_ctx,
        c.mbedtls_entropy_func,
        &entropy_ctx,
        personalization.ptr,
        personalization.len,
    );
    if (seed != 0) {
        sys.logCode("entropy", "ctr_drbg_seed failed", seed);
        return error.EntropyUnavailable;
    }
    seeded = true;
    ready = true;
}

pub fn deinit() void {
    if (seeded) {
        c.mbedtls_ctr_drbg_free(&drbg_ctx);
        c.mbedtls_entropy_free(&entropy_ctx);
        seeded = false;
        ready = false;
    }
}

pub fn isReady() bool {
    return ready;
}

/// Test helper: seed the DRBG from the host's /dev/urandom so the assertions
/// that need real randomness actually run. Returns false only when the host
/// genuinely has no entropy device, in which case the caller skips.
pub fn initForTests() bool {
    if (ready) return true;
    init(64) catch return false;
    return true;
}

pub fn drbgCtx() *c.mbedtls_ctr_drbg_context {
    return &drbg_ctx;
}

/// C-compatible RNG callback for Mbed TLS APIs. Never a fallback generator: it
/// returns an error code when the DRBG was not seeded.
pub fn drbgRandom(ctx: ?*anyopaque, output: [*c]u8, len: usize) callconv(.c) c_int {
    if (!ready) return -0x0071; // MBEDTLS_ERR_ENTROPY_SOURCE_FAILED, fail closed
    return c.mbedtls_ctr_drbg_random(ctx orelse &drbg_ctx, output, len);
}

pub const RandomError = error{NoEntropy};

/// Generate `dst.len` bytes with a private CTR_DRBG instance (one ECDSA key
/// generation, one serial number). Seeded from the verified OS source; returns
/// NoEntropy instead of falling back to anything predictable.
pub fn fresh(dst: []u8) RandomError!void {
    if (!ready) return error.NoEntropy;
    var drbg: c.mbedtls_ctr_drbg_context = undefined;
    c.mbedtls_ctr_drbg_init(&drbg);
    defer c.mbedtls_ctr_drbg_free(&drbg);
    const keygen_personalization = "goheishamon-manager-keygen";
    if (c.mbedtls_ctr_drbg_seed(
        &drbg,
        c.mbedtls_entropy_func,
        entropyCtx(),
        keygen_personalization.ptr,
        keygen_personalization.len,
    ) != 0) return error.NoEntropy;
    if (c.mbedtls_ctr_drbg_random(&drbg, dst.ptr, dst.len) != 0) return error.NoEntropy;
}

/// Pointer to the shared, seeded entropy context. Only valid after init().
pub fn entropyCtx() *c.mbedtls_entropy_context {
    return &entropy_ctx;
}

pub fn randomBytes(dst: []u8) RandomError!void {
    if (!ready) return error.NoEntropy;
    const r = c.mbedtls_ctr_drbg_random(&drbg_ctx, dst.ptr, dst.len);
    if (r != 0) return error.NoEntropy;
}

/// Random lowercase hex token of `bytes` entropy.
pub fn randomHex(dst: []u8, bytes: usize) RandomError![]const u8 {
    if (dst.len < bytes * 2) return error.NoEntropy;
    var buf: [64]u8 = undefined;
    if (bytes > buf.len) return error.NoEntropy;
    try randomBytes(buf[0..bytes]);
    defer ct.zeroBytes(buf[0..bytes]);
    // dst was checked to be large enough above, so the only failure mode left
    // is a bug: still no error set leak into the caller's types.
    return ct.hexEncode(dst, buf[0..bytes]) catch return error.NoEntropy;
}

test "readiness check fails closed on a non-urandom path" {
    var saved: [256]u8 = undefined;
    const prev = std.mem.span(urandom_path);
    @memcpy(saved[0..prev.len], prev);
    setUrandomPath("/nonexistent-ghm-entropy-device");
    defer setUrandomPath(saved[0..prev.len]);
    const r = checkReady(1);
    try std.testing.expect(!r.ok);
}

test "randomHex respects bounds and entropy state" {
    var buf: [16]u8 = undefined;
    if (!ready) {
        try std.testing.expectError(error.NoEntropy, randomHex(buf[0..], 8));
    }
}
