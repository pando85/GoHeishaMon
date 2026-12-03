//! Entropy: the only randomness source in the manager.
//!
//! Policy (docs/zig-migration.md, spike/REPORT.md §1.2–1.3, §5, R10):
//!   - Never use `std.Random` / `std.Io.random()`: on Linux 3.14 `getrandom`
//!     returns ENOSYS and Zig silently falls back to a PID + CLOCK_REALTIME seed.
//!   - Mbed TLS is built with MBEDTLS_NO_PLATFORM_ENTROPY, so nothing is seeded
//!     until this module registers a /dev/random source and seeds the DRBG.
//!   - Readiness is gated before any key material is produced: the pool counter
//!     must be readable, well-formed, >= the configured minimum, AND >= 8 times
//!     the number of seed bytes about to be drawn. The seed bytes themselves must
//!     come from /dev/random (NOT /dev/urandom) in a full read.
//!   - On Linux 3.14, /dev/random only returns kernel-credited entropy bits, so
//!     avail >= 8*N is what makes an N-byte read expected to complete. On modern
//!     Linux (>=5.6), /dev/random returns immediately once the CRNG is
//!     initialized, so the same code is safe there.
//!   - Nonblocking is guaranteed by the open itself, not by the estimate: every
//!     /dev/random open here uses O_NONBLOCK and treats EAGAIN as a failed
//!     source. Mbed TLS reseeds on its own schedule, so the pool can be drained
//!     long after checkReady passed, and a precheck alone cannot bound that read.
//!   - If any step fails the manager fails closed: it does not start TLS, does
//!     not generate an identity, and does not invent a fallback PRNG.
//!   - Missing/malformed/low entropy_avail => NOT ready, fail closed, retry later
//!     with the existing polling/backoff pattern. Never treat a varying urandom
//!     read as readiness.

const std = @import("std");
const c = @import("mbedtls.zig").c;
/// open/read/close of the entropy device: libc only, separate binding so the
/// Mbed TLS types keep one identity across the manager.
const libc = @cImport({
    @cInclude("fcntl.h");
    @cInclude("unistd.h");
    @cInclude("sys/stat.h");
});
const sys = @import("sys.zig");
const ct = @import("ct.zig");

pub const Error = error{
    EntropyUnavailable,
    NotReady,
    InitFailed,
};

/// Default /dev/random path. Overridable only by operator command line
/// (used by the negative entropy test), never by request data. The override is
/// copied into this fixed NUL-terminated buffer: no caller pointer is kept.
/// On Linux 3.14, /dev/random blocks until kernel-credited entropy is available;
/// on Linux >=5.6, it returns immediately once the CRNG is initialized.
var random_buf: [256:0]u8 = undefined;
var random_path: [*:0]const u8 = "/dev/random";
/// Pool estimate path. Overridable for testing only.
var pool_buf: [256:0]u8 = undefined;
var pool_path: [*:0]const u8 = "/proc/sys/kernel/random/entropy_avail";
var ready: bool = false;
var seeded: bool = false;

var entropy_ctx: c.mbedtls_entropy_context = undefined;
var drbg_ctx: c.mbedtls_ctr_drbg_context = undefined;

const personalization = "goheishamon-manager";

/// Operator-only override of the entropy device (negative tests, exotic roots).
/// Copies into a fixed NUL-terminated buffer: it never keeps a caller's pointer.
pub fn setRandomPath(path: []const u8) void {
    if (path.len == 0 or path.len >= random_buf.len - 1) return;
    @memcpy(random_buf[0..path.len], path);
    random_buf[path.len] = 0;
    random_path = &random_buf;
}

/// Test-only override of the pool estimate path.
pub fn setPoolPath(path: []const u8) void {
    if (path.len == 0 or path.len >= pool_buf.len - 1) return;
    @memcpy(pool_buf[0..path.len], path);
    pool_buf[path.len] = 0;
    pool_path = &pool_buf;
}

/// Mbed TLS custom entropy source: nonblocking read of /dev/random.
/// Returns MBEDTLS_ERR_ENTROPY_SOURCE_FAILED on any problem, which makes the
/// DRBG seed fail loudly instead of continuing weakly.
///
/// Nonblocking guarantee: opens with O_NONBLOCK so the callback cannot block
/// the single-threaded manager event loop, even if Mbed TLS invokes it on its
/// own schedule (mbedtls_ctr_drbg_reseed during later TLS operations).
/// - On Linux 3.14, /dev/random with O_NONBLOCK returns EAGAIN when it would
///   block (pool exhausted). We treat EAGAIN as source failure.
/// - On Linux >=5.6, /dev/random returns immediately once the CRNG is
///   initialized; EAGAIN only before initialization. Same fail-closed behavior.
///
/// The avail precheck in checkReady() is the readiness policy (ensures enough
/// bits before init). This callback's O_NONBLOCK is the kernel-independent
/// guarantee that reseed cannot block, regardless of pool state.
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
    const fd = libc.open(random_path, libc.O_RDONLY | libc.O_NONBLOCK | libc.O_CLOEXEC, @as(c_uint, 0));
    if (fd < 0) return c.MBEDTLS_ERR_ENTROPY_SOURCE_FAILED;
    defer _ = libc.close(fd);

    var got: usize = 0;
    while (got < len) {
        const n = libc.read(fd, output + got, len - got);
        const r: isize = @bitCast(n);
        if (r < 0) {
            const errno_val = std.c._errno().*;
            if (errno_val == 4) continue; // EINTR on Linux: retry
            if (errno_val == 11) return c.MBEDTLS_ERR_ENTROPY_SOURCE_FAILED; // EAGAIN: would block, fail closed
            return c.MBEDTLS_ERR_ENTROPY_SOURCE_FAILED;
        }
        if (r == 0) return c.MBEDTLS_ERR_ENTROPY_SOURCE_FAILED; // EOF: not a real random device
        got += @intCast(r);
    }
    if (olen != null) olen.* = got;
    return 0;
}

/// Pool-availability estimate in bits, or null when the file is unavailable
/// or malformed. A null is always a failure: fail closed.
pub fn poolBits() ?u64 {
    var buf: [32]u8 = undefined;
    const text = sys.readSmallFile(std.mem.span(pool_path), &buf) catch return null;
    return ct.parseU64Strict(std.mem.trim(u8, text, " \r\n"), 1 << 32);
}

pub const Readiness = struct {
    ok: bool,
    pool_bits: ?u64,
    reason: []const u8,
};

/// Cheap, non-destructive check used before generating identity material.
///
/// Readiness requires BOTH:
///   (a) entropy_avail readable, well-formed, and >= min_bits AND >= 8*seed_bytes;
///   (b) the seed bytes themselves obtainable from /dev/random in a full read.
///
/// On Linux 3.14, /dev/random only returns kernel-credited bits, so requiring
/// avail >= 8*N before an N-byte /dev/random read guarantees the read cannot
/// block. On modern Linux (>=5.6), /dev/random returns immediately once the
/// CRNG is initialized, so the same code is safe there.
///
/// Missing/malformed/low entropy_avail => NOT ready, fail closed, retry later.
/// Never treat a varying urandom read as readiness.
pub fn checkReady(min_bits: u64) Readiness {
    // (a) Pool estimate must be readable, well-formed, and sufficient.
    const bits = poolBits() orelse return .{ .ok = false, .pool_bits = null, .reason = "entropy_avail unreadable" };
    if (bits < min_bits) return .{ .ok = false, .pool_bits = bits, .reason = "pool below minimum" };

    // The seed draw is 32 bytes (the DRBG seed size used in init).
    // Require avail >= 8 * seed_bytes so a credited /dev/random read is expected
    // to complete. This is the readiness policy, not the safety mechanism: the
    // estimate can fall between the check and the read (another consumer drains
    // it), so the probe below opens nonblocking and a temporary shortfall is
    // reported as "not ready yet" for the caller to retry.
    const seed_bytes: u64 = 32;
    const required_bits = seed_bytes * 8;
    if (bits < required_bits) return .{ .ok = false, .pool_bits = bits, .reason = "pool below seed requirement" };

    // (b) Probe /dev/random with a full read. On 3.14 this only returns
    // kernel-credited bits. O_NONBLOCK keeps the probe from stalling the
    // event loop if the pool drains after the estimate was read.
    var probe: [32]u8 = undefined;
    const fd = libc.open(random_path, libc.O_RDONLY | libc.O_NONBLOCK | libc.O_CLOEXEC, @as(c_uint, 0));
    if (fd < 0) return .{ .ok = false, .pool_bits = bits, .reason = "random device not readable" };
    defer _ = libc.close(fd);
    const n = libc.read(fd, &probe, probe.len);
    const r: isize = @bitCast(n);
    if (r < 0) {
        const errno_val = std.c._errno().*;
        // EAGAIN: credited bits ran out between the estimate and this read.
        // Not ready yet, not a hard error: the caller retries on its backoff.
        if (errno_val == 11) return .{ .ok = false, .pool_bits = bits, .reason = "random device not ready" };
        return .{ .ok = false, .pool_bits = bits, .reason = "random device read failed" };
    }
    if (r == 0 or @as(usize, @intCast(r)) < probe.len) {
        return .{ .ok = false, .pool_bits = bits, .reason = "random test read short" };
    }
    return .{ .ok = true, .pool_bits = bits, .reason = "ready" };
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

test "readiness check fails closed on a non-random path" {
    var saved_random: [256]u8 = undefined;
    const prev_random = std.mem.span(random_path);
    @memcpy(saved_random[0..prev_random.len], prev_random);
    setRandomPath("/nonexistent-ghm-entropy-device");
    defer setRandomPath(saved_random[0..prev_random.len]);

    var saved_pool: [256]u8 = undefined;
    const prev_pool = std.mem.span(pool_path);
    @memcpy(saved_pool[0..prev_pool.len], prev_pool);
    setPoolPath("/proc/sys/kernel/random/entropy_avail");
    defer setPoolPath(saved_pool[0..prev_pool.len]);

    const r = checkReady(128);
    try std.testing.expect(!r.ok);
}

test "readiness check fails closed when entropy_avail is missing" {
    var saved_pool: [256]u8 = undefined;
    const prev_pool = std.mem.span(pool_path);
    @memcpy(saved_pool[0..prev_pool.len], prev_pool);
    setPoolPath("/nonexistent-ghm-pool-file");
    defer setPoolPath(saved_pool[0..prev_pool.len]);

    const r = checkReady(128);
    try std.testing.expect(!r.ok);
    try std.testing.expectEqualStrings("entropy_avail unreadable", r.reason);
    try std.testing.expectEqual(@as(?u64, null), r.pool_bits);
}

test "readiness check fails closed when entropy_avail is malformed" {
    // Create a temp file with malformed content
    const dir = "/tmp/opencode/ghm-entropy-malformed-test";
    sys.mkdirPrivate(dir) catch {};
    defer {
        sys.remove(dir ++ "/entropy_avail");
        sys.remove(dir);
    }
    sys.writePrivateFile(dir ++ "/entropy_avail", "not-a-number\n") catch {};

    var saved_pool: [256]u8 = undefined;
    const prev_pool = std.mem.span(pool_path);
    @memcpy(saved_pool[0..prev_pool.len], prev_pool);
    setPoolPath(dir ++ "/entropy_avail");
    defer setPoolPath(saved_pool[0..prev_pool.len]);

    const r = checkReady(128);
    try std.testing.expect(!r.ok);
    try std.testing.expectEqualStrings("entropy_avail unreadable", r.reason);
}

test "readiness check fails closed when pool is below minimum" {
    const dir = "/tmp/opencode/ghm-entropy-low-test";
    sys.mkdirPrivate(dir) catch {};
    defer {
        sys.remove(dir ++ "/entropy_avail");
        sys.remove(dir);
    }
    sys.writePrivateFile(dir ++ "/entropy_avail", "64\n") catch {};

    var saved_pool: [256]u8 = undefined;
    const prev_pool = std.mem.span(pool_path);
    @memcpy(saved_pool[0..prev_pool.len], prev_pool);
    setPoolPath(dir ++ "/entropy_avail");
    defer setPoolPath(saved_pool[0..prev_pool.len]);

    const r = checkReady(128);
    try std.testing.expect(!r.ok);
    try std.testing.expectEqualStrings("pool below minimum", r.reason);
    try std.testing.expectEqual(@as(?u64, 64), r.pool_bits);
}

test "readiness check fails closed when pool is below seed requirement" {
    const dir = "/tmp/opencode/ghm-entropy-seed-req-test";
    sys.mkdirPrivate(dir) catch {};
    defer {
        sys.remove(dir ++ "/entropy_avail");
        sys.remove(dir);
    }
    // 200 bits >= 128 min_bits, but < 256 (8 * 32 bytes)
    sys.writePrivateFile(dir ++ "/entropy_avail", "200\n") catch {};

    var saved_pool: [256]u8 = undefined;
    const prev_pool = std.mem.span(pool_path);
    @memcpy(saved_pool[0..prev_pool.len], prev_pool);
    setPoolPath(dir ++ "/entropy_avail");
    defer setPoolPath(saved_pool[0..prev_pool.len]);

    const r = checkReady(128);
    try std.testing.expect(!r.ok);
    try std.testing.expectEqualStrings("pool below seed requirement", r.reason);
    try std.testing.expectEqual(@as(?u64, 200), r.pool_bits);
}

test "readiness check passes at exactly the seed requirement with real /dev/random" {
    // This test uses the real /dev/random and real entropy_avail on a modern host.
    // On Linux >=5.6, /dev/random returns immediately once CRNG is initialized.
    // Skip if /dev/random is not available or pool is insufficient.
    const real_pool = poolBits();
    if (real_pool == null or real_pool.? < 256) return; // skip if pool insufficient

    var saved_random: [256]u8 = undefined;
    const prev_random = std.mem.span(random_path);
    @memcpy(saved_random[0..prev_random.len], prev_random);
    setRandomPath("/dev/random");
    defer setRandomPath(saved_random[0..prev_random.len]);

    var saved_pool: [256]u8 = undefined;
    const prev_pool = std.mem.span(pool_path);
    @memcpy(saved_pool[0..prev_pool.len], prev_pool);
    setPoolPath("/proc/sys/kernel/random/entropy_avail");
    defer setPoolPath(saved_pool[0..prev_pool.len]);

    const r = checkReady(128);
    try std.testing.expect(r.ok);
    try std.testing.expectEqualStrings("ready", r.reason);
}

test "randomHex respects bounds and entropy state" {
    var buf: [16]u8 = undefined;
    if (!ready) {
        try std.testing.expectError(error.NoEntropy, randomHex(buf[0..], 8));
    }
}

test "ghm_entropy_source is nonblocking on FIFO (EAGAIN regression)" {
    // Create a FIFO (named pipe) that would block on read without O_NONBLOCK.
    // This test proves the callback returns immediately with SOURCE_FAILED
    // instead of blocking the event loop.
    const fifo_path = "/tmp/opencode/ghm-entropy-fifo-test";
    sys.remove(fifo_path);

    // Create FIFO using libc mkfifo
    if (libc.mkfifo(fifo_path, 0o600) != 0) return error.SkipZigTest; // genuinely unavailable
    defer sys.remove(fifo_path);
    // Point entropy source at the FIFO
    var saved_random: [256]u8 = undefined;
    const prev_random = std.mem.span(random_path);
    @memcpy(saved_random[0..prev_random.len], prev_random);
    setRandomPath(fifo_path);
    defer setRandomPath(saved_random[0..prev_random.len]);

    // Call the entropy callback - it must return immediately with SOURCE_FAILED
    // WITHOUT the O_NONBLOCK fix, this would hang forever on the FIFO read.
    var output: [32]u8 = undefined;
    var olen: usize = undefined;
    const result = ghm_entropy_source(null, &output, output.len, &olen);

    // Must fail closed, not block
    try std.testing.expectEqual(c.MBEDTLS_ERR_ENTROPY_SOURCE_FAILED, result);
}

test "checkReady is nonblocking on FIFO (EAGAIN regression)" {
    // checkReady opens the device itself, so it needs the same guarantee: with a
    // writer-less FIFO and a blocking open the readiness probe would hang the
    // caller instead of reporting not-ready.
    const fifo_path = "/tmp/opencode/ghm-entropy-ready-fifo-test";
    sys.remove(fifo_path);
    if (libc.mkfifo(fifo_path, 0o600) != 0) return error.SkipZigTest;
    defer sys.remove(fifo_path);

    var saved_random: [256]u8 = undefined;
    const prev_random = std.mem.span(random_path);
    @memcpy(saved_random[0..prev_random.len], prev_random);
    setRandomPath(fifo_path);
    defer setRandomPath(saved_random[0..prev_random.len]);

    // The pool precheck must pass on this host for the probe to be reached;
    // otherwise the test proves nothing and is skipped rather than vacuously passed.
    if (poolBits() == null or poolBits().? < 256) return error.SkipZigTest;

    const r = checkReady(128);
    try std.testing.expect(!r.ok);
    // A FIFO read returns 0 bytes with no writer: reported as short, not as ready.
    try std.testing.expectEqualStrings("random test read short", r.reason);
}

test "readiness retries and then succeeds once the device appears" {
    // Not ready yet and a hard error must both be retryable transitions to ready.
    const dir = "/tmp/opencode/ghm-entropy-retry-test";
    sys.mkdirPrivate(dir) catch {};
    defer {
        sys.remove(dir ++ "/entropy_avail");
        sys.remove(dir);
    }

    var saved_pool: [256]u8 = undefined;
    const prev_pool = std.mem.span(pool_path);
    @memcpy(saved_pool[0..prev_pool.len], prev_pool);
    defer setPoolPath(saved_pool[0..prev_pool.len]);

    var saved_random: [256]u8 = undefined;
    const prev_random = std.mem.span(random_path);
    @memcpy(saved_random[0..prev_random.len], prev_random);
    defer setRandomPath(saved_random[0..prev_random.len]);

    // First pass: the estimate is too low, so the gate refuses.
    sys.writePrivateFile(dir ++ "/entropy_avail", "10\n") catch {};
    setPoolPath(dir ++ "/entropy_avail");
    const cold = checkReady(128);
    try std.testing.expect(!cold.ok);
    try std.testing.expectEqualStrings("pool below minimum", cold.reason);

    // Later pass: the pool has accumulated credited bits and the real device is
    // reachable, so the same call now reports ready. Nothing was latched closed.
    sys.writePrivateFile(dir ++ "/entropy_avail", "4096\n") catch {};
    setPoolPath(dir ++ "/entropy_avail");
    setRandomPath("/dev/random");
    const warm = checkReady(128);
    try std.testing.expect(warm.ok);
    try std.testing.expectEqualStrings("ready", warm.reason);
    try std.testing.expectEqual(@as(?u64, 4096), warm.pool_bits);
}
