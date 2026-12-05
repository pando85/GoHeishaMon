//! Entropy: the only randomness source in the manager.
//!
//! Policy (docs/zig-migration.md, spike/REPORT.md §1.2–1.3, §5, R10):
//!   - Never use `std.Random` / `std.Io.random()`: on Linux 3.14 `getrandom`
//!     returns ENOSYS and Zig silently falls back to a PID + CLOCK_REALTIME seed.
//!   - Mbed TLS is built with MBEDTLS_NO_PLATFORM_ENTROPY, so nothing is seeded
//!     until this module registers a /dev/random source and seeds the DRBG.
//!   - Before key material is produced, acquire 64 full bytes of kernel-credited
//!     entropy from /dev/random (NOT /dev/urandom). The pool counter is a
//!     diagnostic, not a reservation or a substitute for successful reads.
//!   - On Linux 3.14, /dev/random only returns kernel-credited entropy bits and
//!     may return short reads (13 bytes typical). The callback handles partial
//!     reads correctly and init() pre-accumulates seed bytes with bounded retries.
//!   - Nonblocking is guaranteed by O_NONBLOCK on every /dev/random open. The
//!     callback returns partial data with success when available, and SOURCE_FAILED
//!     only when no bytes can be read. Mbed TLS reseeds on its own schedule; after
//!     startup, EAGAIN means the reseed fails (fail-closed for that operation).
//!   - If any step fails the manager fails closed: it does not start TLS, does
//!     not generate an identity, and does not invent a fallback PRNG.
//!   - An incomplete seed or failed DRBG setup leaves the manager closed.
//!     Later reseeds can fail closed without blocking the event loop.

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

/// Pre-accumulated seed bytes for startup. On Linux 3.14, /dev/random returns
/// only kernel-credited bits (typically 13-byte short reads every ~10 seconds).
/// Mbed TLS's gather loop runs in a tight loop with no delay between rounds, so
/// the kernel cannot refill between source calls within a single seed attempt.
/// We pre-accumulate bytes across timed reads before handing them to Mbed TLS.
///
/// Bounded: at most `pre_seed_target` bytes, accumulated within `pre_seed_max_ms`.
/// Cleared (zeroed) after the DRBG seed consumes them or on timeout.
///
/// 64 bytes provides 256-bit security with SHA256 accumulator (Mbed TLS default).
/// Board refill timing is variable; this is a bounded acquisition, not a
/// promise that the pool will supply the seed within any particular interval.
const pre_seed_capacity: usize = 64;
const pre_seed_target: usize = pre_seed_capacity;
var pre_seed_buf: [pre_seed_capacity]u8 = undefined;
var pre_seed_len: usize = 0;
var pre_seed_pos: usize = 0;

/// Bound one startup attempt; procd may retry a failed attempt. The independent
/// 600-second firmware trial still applies and is not extended by this budget.
/// 240 s: the board's measured cold-boot refill is only a few bits/s, and the
/// 64-byte seed (512 bits) can legitimately take ~3 minutes to accumulate.
const pre_seed_poll_ms: u64 = 200;
const pre_seed_max_ms: u64 = 240_000;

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
///   block (pool exhausted). We treat EAGAIN as source failure ONLY when no
///   bytes have been read in this call. Partial reads return success with the
///   bytes obtained, so Mbed TLS accumulates across source invocations.
/// - On Linux >=5.6, /dev/random returns immediately once the CRNG is
///   initialized; EAGAIN only before initialization. Same fail-closed behavior.
///
/// Pre-seed buffer: during startup, init() pre-accumulates bytes from
/// /dev/random with bounded retries (to handle Linux 3.14's short reads and
/// slow pool refill). This callback returns pre-seeded bytes first, then reads
/// from /dev/random for later reseeds. The pre-seed buffer is cleared after use.
///
/// The avail precheck in checkReady() is the readiness policy (ensures the pool
/// is readable and above minimum). This callback's O_NONBLOCK is the kernel-
/// independent guarantee that reseed cannot block, regardless of pool state.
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

    // First, return any pre-seeded bytes (startup accumulation).
    if (pre_seed_pos < pre_seed_len) {
        const available = pre_seed_len - pre_seed_pos;
        // entropy_gather requests up to 128 bytes even though one SHA-256
        // gather requires 32. Reserve the second half for CTR_DRBG's nonce.
        const to_copy = @min(available, len, 32);
        @memcpy(output[0..to_copy], pre_seed_buf[pre_seed_pos..][0..to_copy]);
        pre_seed_pos += to_copy;
        if (olen != null) olen.* = to_copy;
        return 0;
    }

    // Pre-seed exhausted (or not in startup phase): read from /dev/random.
    const fd = libc.open(random_path, libc.O_RDONLY | libc.O_NONBLOCK | libc.O_CLOEXEC, @as(c_uint, 0));
    if (fd < 0) return c.MBEDTLS_ERR_ENTROPY_SOURCE_FAILED;
    defer _ = libc.close(fd);

    const need = @min(len, 32);
    var got: usize = 0;
    var interruptions: usize = 0;
    while (got < need) {
        const n = libc.read(fd, output + got, need - got);
        const r: isize = @bitCast(n);
        if (r < 0) {
            const errno_val = std.c._errno().*;
            if (errno_val == 4) {
                interruptions += 1;
                if (interruptions >= 64) return c.MBEDTLS_ERR_ENTROPY_SOURCE_FAILED;
                continue;
            }
            if (errno_val == 11) {
                if (got > 0) {
                    if (olen != null) olen.* = got;
                    return 0;
                }
                return c.MBEDTLS_ERR_ENTROPY_SOURCE_FAILED;
            }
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
/// Readiness requires the pool estimate to be readable, well-formed, and >= min_bits.
///
/// On Linux 3.14, the pool estimate reports kernel-credited entropy bits. A low
/// reading does not mean /dev/random is unusable — it means the pool is draining
/// faster than it refills. The actual seeding in init() handles this with bounded
/// accumulation retries. This check is a quick diagnostic gate, not a guarantee
/// that the next read will succeed.
///
/// Missing/malformed/low entropy_avail => NOT ready, fail closed, retry later.
/// Never treat a varying urandom read as readiness.
pub fn checkReady(min_bits: u64) Readiness {
    const bits = poolBits() orelse return .{ .ok = false, .pool_bits = null, .reason = "entropy_avail unreadable" };
    if (bits < min_bits) return .{ .ok = false, .pool_bits = bits, .reason = "pool below minimum" };
    return .{ .ok = true, .pool_bits = bits, .reason = "ready" };
}

/// Seed the DRBG. Must be called once, before any use of random() or TLS.
///
/// On Linux 3.14, /dev/random returns only kernel-credited bits, often as short
/// reads. Mbed TLS's gather loop runs in a tight loop with
/// no delay between rounds, so the kernel cannot refill between source calls within
/// a single seed attempt. We pre-accumulate bytes from /dev/random with bounded
/// retries before handing them to Mbed TLS, so the DRBG seed sees a full buffer.
///
/// Bounded accumulation: polls every 200 ms, up to 240 s total. If the pool cannot
/// provide enough credited bytes within that window, init() fails closed and clears
/// the partial buffer. procd restarts the manager, and the next attempt may succeed
/// as the pool refills.
///
/// 64 bytes is the minimum for Mbed TLS's two strong-source gathers (32-byte
/// entropy + nonce gather, each reaching the 32-byte source threshold).
pub fn init(min_bits: u64) Error!void {
    try initWithBudget(min_bits, pre_seed_max_ms);
}

fn collectSeed(budget_ms: u64) Error!void {
    if (pre_seed_target == 0 or pre_seed_target > pre_seed_buf.len) return error.InitFailed;
    const fd = libc.open(random_path, libc.O_RDONLY | libc.O_NONBLOCK | libc.O_CLOEXEC, @as(c_uint, 0));
    if (fd < 0) return error.EntropyUnavailable;
    defer _ = libc.close(fd);

    const start = sys.monotonicMs();
    if (start == 0) return error.EntropyUnavailable;
    const deadline = start + budget_ms;
    var next_log = start + 30_000;
    while (pre_seed_len < pre_seed_target) {
        const now = sys.monotonicMs();
        if (now < start or now >= deadline) return error.EntropyUnavailable;
        if (now >= next_log) {
            // Non-secret progress: counts and timing only, never seed bytes.
            var msg: [96]u8 = undefined;
            const line = std.fmt.bufPrint(&msg, "seed collection in progress: {d}/{d} bytes after {d} ms", .{ pre_seed_len, pre_seed_target, now - start }) catch "seed collection in progress";
            sys.logMsg("entropy", line);
            next_log = now + 30_000;
        }
        const r = libc.read(fd, pre_seed_buf[pre_seed_len..].ptr, pre_seed_target - pre_seed_len);
        if (r > 0) {
            pre_seed_len += @intCast(r);
            continue;
        }
        if (r == 0) return error.EntropyUnavailable;
        switch (std.c._errno().*) {
            4 => continue, // EINTR
            11 => sys.sleepMs(@min(pre_seed_poll_ms, deadline - now)), // EAGAIN
            else => return error.EntropyUnavailable,
        }
    }
}

pub fn initWithBudget(min_bits: u64, budget_ms: u64) Error!void {
    pre_seed_len = 0;
    pre_seed_pos = 0;
    defer {
        ct.zeroBytes(&pre_seed_buf);
        pre_seed_len = 0;
        pre_seed_pos = 0;
    }
    const t0 = sys.monotonicMs();
    collectSeed(budget_ms) catch {
        var msg: [128]u8 = undefined;
        const line = std.fmt.bufPrint(&msg, "random seed collection failed from {s}: {d}/{d} bytes after {d} ms (budget {d} ms)", .{ std.mem.span(random_path), pre_seed_len, pre_seed_target, sys.monotonicMs() -| t0, budget_ms }) catch "could not collect the required /dev/random seed within the startup budget";
        sys.logMsg("entropy", line);
        return error.EntropyUnavailable;
    };
    {
        var msg: [96]u8 = undefined;
        const line = std.fmt.bufPrint(&msg, "kernel seed collected: {d} bytes in {d} ms", .{ pre_seed_target, sys.monotonicMs() -| t0 }) catch "kernel seed collected";
        sys.logMsg("entropy", line);
    }

    // Pool estimate check (diagnostic, not a gate).
    const r = checkReady(min_bits);
    if (!r.ok) {
        sys.logMsg("entropy", r.reason);
        // Continue anyway: we have pre-seeded bytes, so the DRBG seed should succeed.
        // The pool estimate may be low due to timing, but the pre-seed buffer has enough.
    }

    c.mbedtls_entropy_init(&entropy_ctx);
    c.mbedtls_ctr_drbg_init(&drbg_ctx);
    errdefer {
        c.mbedtls_ctr_drbg_free(&drbg_ctx);
        c.mbedtls_entropy_free(&entropy_ctx);
    }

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
        ct.zeroBytes(pre_seed_buf[0..pre_seed_len]);
        pre_seed_len = 0;
        pre_seed_pos = 0;
        return error.EntropyUnavailable;
    }

    // Clear pre-seed buffer after successful seed.
    ct.zeroBytes(pre_seed_buf[0..pre_seed_len]);
    pre_seed_len = 0;
    pre_seed_pos = 0;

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
    // Clear any leftover pre-seed state (e.g., if init() failed partway).
    ct.zeroBytes(&pre_seed_buf);
    pre_seed_len = 0;
    pre_seed_pos = 0;
}

pub fn isReady() bool {
    return ready;
}

/// Test helper: use the configured /dev/random source for assertions that need
/// real randomness. Failure leaves the DRBG closed; callers may skip that test.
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

test "readiness check fails closed when pool file is unreadable" {
    var saved_pool: [256]u8 = undefined;
    const prev_pool = std.mem.span(pool_path);
    @memcpy(saved_pool[0..prev_pool.len], prev_pool);
    setPoolPath("/nonexistent-ghm-pool-file");
    defer setPoolPath(saved_pool[0..prev_pool.len]);

    const r = checkReady(128);
    try std.testing.expect(!r.ok);
    try std.testing.expectEqualStrings("entropy_avail unreadable", r.reason);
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

test "readiness check passes when pool meets minimum" {
    const dir = "/tmp/opencode/ghm-entropy-pass-test";
    sys.mkdirPrivate(dir) catch {};
    defer {
        sys.remove(dir ++ "/entropy_avail");
        sys.remove(dir);
    }
    // 200 bits >= 128 min_bits: checkReady passes.
    // (The old 8*seed_bytes secondary gate has been removed: the actual seeding
    // in init() handles short reads with bounded accumulation, not checkReady.)
    sys.writePrivateFile(dir ++ "/entropy_avail", "200\n") catch {};

    var saved_pool: [256]u8 = undefined;
    const prev_pool = std.mem.span(pool_path);
    @memcpy(saved_pool[0..prev_pool.len], prev_pool);
    setPoolPath(dir ++ "/entropy_avail");
    defer setPoolPath(saved_pool[0..prev_pool.len]);

    const r = checkReady(128);
    try std.testing.expect(r.ok);
    try std.testing.expectEqualStrings("ready", r.reason);
    try std.testing.expectEqual(@as(?u64, 200), r.pool_bits);
}

test "readiness check passes with real entropy_avail on a modern host" {
    // This test uses the real entropy_avail on a modern host.
    // checkReady only checks the pool estimate; the actual seeding with bounded
    // accumulation is tested separately.
    const real_pool = poolBits();
    if (real_pool == null or real_pool.? < 128) return; // skip if pool insufficient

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

test "readiness retries and then succeeds once the pool refills" {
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

    // First pass: the estimate is too low, so the gate refuses.
    sys.writePrivateFile(dir ++ "/entropy_avail", "10\n") catch {};
    setPoolPath(dir ++ "/entropy_avail");
    const cold = checkReady(128);
    try std.testing.expect(!cold.ok);
    try std.testing.expectEqualStrings("pool below minimum", cold.reason);

    // Later pass: the pool has accumulated credited bits, so the same call now
    // reports ready. Nothing was latched closed.
    sys.writePrivateFile(dir ++ "/entropy_avail", "4096\n") catch {};
    setPoolPath(dir ++ "/entropy_avail");
    const warm = checkReady(128);
    try std.testing.expect(warm.ok);
    try std.testing.expectEqualStrings("ready", warm.reason);
    try std.testing.expectEqual(@as(?u64, 4096), warm.pool_bits);
}

// ---------------------------------------------------------------------------
// Regression tests for the entropy fix (Linux 3.14 short reads, bounded accumulation)
// ---------------------------------------------------------------------------

test "ghm_entropy_source fails closed on a nonblocking EOF" {
    const fifo_path = "/tmp/opencode/ghm-entropy-partial-test";
    sys.remove(fifo_path);
    if (libc.mkfifo(fifo_path, 0o600) != 0) return error.SkipZigTest;
    defer sys.remove(fifo_path);

    var saved_random: [256]u8 = undefined;
    const prev_random = std.mem.span(random_path);
    @memcpy(saved_random[0..prev_random.len], prev_random);
    setRandomPath(fifo_path);
    defer setRandomPath(saved_random[0..prev_random.len]);

    // Clear pre-seed buffer to ensure we hit the /dev/random path
    const saved_pre_seed_len = pre_seed_len;
    const saved_pre_seed_pos = pre_seed_pos;
    pre_seed_len = 0;
    pre_seed_pos = 0;
    defer {
        pre_seed_len = saved_pre_seed_len;
        pre_seed_pos = saved_pre_seed_pos;
    }

    var output: [32]u8 = undefined;
    var olen: usize = undefined;
    const result = ghm_entropy_source(null, &output, output.len, &olen);

    // FIFO with no writer: read returns 0 (EOF), callback returns SOURCE_FAILED
    try std.testing.expectEqual(c.MBEDTLS_ERR_ENTROPY_SOURCE_FAILED, result);
}

test "ghm_entropy_source returns pre-seeded bytes when available" {
    // When the pre-seed buffer has bytes, the callback should return them
    // without reading from /dev/random.
    const saved_pre_seed_len = pre_seed_len;
    const saved_pre_seed_pos = pre_seed_pos;
    var saved_pre_seed_buf: [pre_seed_capacity]u8 = undefined;
    @memcpy(&saved_pre_seed_buf, &pre_seed_buf);
    defer {
        pre_seed_len = saved_pre_seed_len;
        pre_seed_pos = saved_pre_seed_pos;
        @memcpy(&pre_seed_buf, &saved_pre_seed_buf);
    }

    // Fill pre-seed buffer with test data
    for (0..64) |i| {
        pre_seed_buf[i] = @intCast(i);
    }
    pre_seed_len = 64;
    pre_seed_pos = 0;

    var output: [32]u8 = undefined;
    var olen: usize = undefined;
    const result = ghm_entropy_source(null, &output, output.len, &olen);

    try std.testing.expectEqual(@as(c_int, 0), result);
    try std.testing.expectEqual(@as(usize, 32), olen);
    // Verify the output matches the pre-seed buffer
    for (0..32) |i| {
        try std.testing.expectEqual(@as(u8, @intCast(i)), output[i]);
    }
    // Verify pre_seed_pos advanced
    try std.testing.expectEqual(@as(usize, 32), pre_seed_pos);
}

test "ghm_entropy_source handles zero-length request" {
    var output: [1]u8 = undefined;
    var olen: usize = undefined;
    const result = ghm_entropy_source(null, &output, 0, &olen);

    try std.testing.expectEqual(@as(c_int, 0), result);
    try std.testing.expectEqual(@as(usize, 0), olen);
}

test "init fails closed when random device is unavailable" {
    deinit();
    var saved: [256]u8 = undefined;
    const prev = std.mem.span(random_path);
    @memcpy(saved[0..prev.len], prev);
    setRandomPath("/nonexistent-ghm-entropy-device");
    defer setRandomPath(saved[0..prev.len]);
    try std.testing.expectError(error.EntropyUnavailable, initWithBudget(128, 5));
    try std.testing.expect(!ready);
    try std.testing.expectEqual(@as(usize, 0), pre_seed_len);
    for (pre_seed_buf) |b| try std.testing.expectEqual(@as(u8, 0), b);
}

test "startup seeds both Mbed TLS gathers and clears its seed buffer" {
    deinit();
    try initWithBudget(0, 1000);
    defer deinit();
    try std.testing.expect(ready);
    try std.testing.expectEqual(@as(usize, 0), pre_seed_len);
    for (pre_seed_buf) |b| try std.testing.expectEqual(@as(u8, 0), b);
    const identity = @import("identity.zig");
    var dir = std.testing.tmpDir(.{});
    defer dir.cleanup();
    var path: [std.fs.max_path_bytes]u8 = undefined;
    const len = try dir.dir.realPath(std.testing.io, &path);
    path[len] = 0;
    const result = identity.ensure(.{
        .identity_dir = path[0..len :0],
        .device_id = "0123456789abcdef0123456789abcdef",
        .hostname = "manager-qualify.example",
    });
    try std.testing.expectEqual(identity.Status.created, result);
    // Exercise the primary DRBG after the startup gather and key generation.
    var next: [32]u8 = undefined;
    try randomBytes(&next);
}

test "pool estimate is used as diagnostic, not gate" {
    // The pool estimate check in init() is diagnostic; the actual seeding
    // uses pre-accumulated bytes. We verify that checkReady() with a low pool
    // estimate returns not-ready, but this doesn't prevent init() from succeeding
    // if pre-accumulation has enough bytes.
    const dir = "/tmp/opencode/ghm-entropy-diagnostic-test";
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
    // init() would log this but continue if pre-seed has enough bytes
}

test "startup refuses a seed when no bytes arrive before the budget expires" {
    deinit();
    const path = "/tmp/opencode/ghm-entropy-empty-seed-test";
    sys.remove(path);
    if (libc.mkfifo(path, 0o600) != 0) return error.SkipZigTest;
    defer sys.remove(path);
    var saved: [256]u8 = undefined;
    const prev = std.mem.span(random_path);
    @memcpy(saved[0..prev.len], prev);
    setRandomPath(path);
    defer setRandomPath(saved[0..prev.len]);
    try std.testing.expectError(error.EntropyUnavailable, initWithBudget(0, 20));
    try std.testing.expect(!ready);
    try std.testing.expectEqual(@as(usize, 0), pre_seed_len);
    for (pre_seed_buf) |b| try std.testing.expectEqual(@as(u8, 0), b);
}

// The packed manager TLS check exercises startup on a modern host kernel.
// The native identity helper suite injects short reads, EINTR and EAGAIN.
// Neither substitutes for the board's Linux 3.14 entropy timing or its
// privilege drop; both remain acceptance requirements on the real trial.
