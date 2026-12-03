/// Boot entropy gate: a seeded userspace generator, and a policy that refuses to
/// run TLS when it cannot be seeded.
///
/// Why this exists (`spike/REPORT.md` §1.2): the CZ-TAW1B has no RTC, no
/// hardware RNG, and runs kernel 3.14, which predates `getrandom(2)` (3.17).
/// Zig's `std.Random` tries the `getrandom` syscall and, on ENOSYS, seeds itself
/// from PID plus `CLOCK_REALTIME` (`fallbackSeedPosix` in std) and reports
/// success. A few bytes of predictable data behind an API that never fails is the
/// wrong foundation for a TLS session key, so:
///
/// - nothing in this project draws security randomness from `std.Random`;
/// - this generator starts **closed**: drawing before a successful seed returns
///   `error.Unseeded` rather than weak data;
/// - seeding requires a full 32 bytes from `/dev/random` (which on Linux 3.14
///   only returns kernel-credited entropy bits, and on Linux >=5.6 returns
///   immediately once the CRNG is initialized);
/// - the pool estimate from `/proc/sys/kernel/random/entropy_avail` must be at or
///   above `POOL_BITS_MIN`, AND must be >= 8 * SEED_LEN (256 bits for 32 bytes),
///   to ensure the /dev/random read is nonblocking on 3.14. If the estimate
///   cannot be read the gate stays closed: a masked `/proc` must not be able to
///   talk it open;
/// - an optional seed file is mixed in to carry accumulated state across reboots,
///   which is what makes the first TLS handshake after a power cut as strong as
///   the last one before it. A missing or unreadable file is reported, not fatal.
///
/// The construction is the fast-key-erasure ChaCha generator the standard
/// library uses for `std.crypto.random` (`std.Random.ChaCha`), which re-keys from
/// its own output and zeroes the old key as each block is consumed. It is used
/// here *only* through an explicitly provided seed: the standard library's own
/// secure default is never asked for randomness, because asking is the path that
/// silently falls back to PID + clock on this kernel.
///
/// `attempt`/`Gate` are the parts worth testing, so file access goes through an
/// injected `Reader` vtable and the whole policy runs on any host.
const std = @import("std");
const libc = @cImport({
    @cInclude("sys/stat.h");
    @cInclude("unistd.h");
});

/// Bytes of seed material the gate requires from the OS.
pub const SEED_LEN: usize = 32;
/// Minimum accepted `/dev/random` read.
pub const MIN_OS_BYTES: usize = SEED_LEN;
/// Estimated pool entropy required to open the gate for TLS use.
///
/// Linux 3.14 reports the *legacy* estimate: bits in the input pool, at most
/// 4096, drained as the pool is read. Modern kernels report a constant 256 for
/// the ChaCha20 output pool. 128 therefore asks a 3.14 pool to have been watered
/// by interrupt jitter before TLS starts, and is always satisfied on a kernel
/// new enough to have `getrandom`.
pub const POOL_BITS_MIN: u16 = 128;
/// Required pool bits for the seed draw: 8 * SEED_LEN = 256 bits for 32 bytes.
/// On Linux 3.14, /dev/random only returns kernel-credited bits, so requiring
/// avail >= 8*N before an N-byte read guarantees the read cannot block.
pub const POOL_BITS_FOR_SEED: u16 = @as(u16, @intCast(SEED_LEN * 8));
/// Re-seed from the OS after this much output.
pub const RESEED_BYTES: u64 = 1 << 20;
/// ... or after this much time, whichever comes first.
pub const RESEED_AFTER_MS: i64 = 60_000;
/// While the gate is closed, retry at least this often ...
pub const RETRY_MS_MIN: i64 = 1_000;
/// ... and never more often than this, so a hopeless source costs one syscall
/// burst every half minute instead of one per loop iteration.
pub const RETRY_MS_MAX: i64 = 30_000;

pub const DrawError = error{Unseeded};

/// Accumulated seed material, one ChaCha20 key wide.
const Mix = [SEED_LEN]u8;

/// Deterministic generator that is closed until a full seed arrives.
pub const Generator = struct {
    inner: std.Random.ChaCha = undefined,
    /// XOR of every seed mixed in, used to key the first seeding.
    mix: Mix = [_]u8{0} ** SEED_LEN,
    /// Bytes of output taken since the gate opened.
    bytes_since_seed: u64 = 0,
    /// Number of seedings, so a caller can tell a re-key from the first one.
    generations: u64 = 0,
    seeded: bool = false,

    /// Mixes `seed` into the state.
    ///
    /// A call with fewer than `SEED_LEN` bytes folds the material in but does not
    /// open the gate: a short or failed read must not quietly weaken the stream.
    /// Once open, every further seeding re-keys through `addEntropy`, so the
    /// output cannot be walked forward from an earlier leak.
    pub fn reseed(self: *Generator, seed: []const u8) void {
        for (seed, 0..) |b, i| self.mix[i % SEED_LEN] ^= b;
        if (self.seeded) {
            self.inner.addEntropy(seed);
        } else if (seed.len >= SEED_LEN) {
            var key: Mix = undefined;
            @memcpy(&key, &self.mix);
            self.inner = std.Random.ChaCha.init(key);
            @memset(&key, 0);
            self.seeded = true;
        } else return;
        self.generations +%= 1;
        self.bytes_since_seed = 0;
    }

    /// Output bytes. Fails closed while the gate is shut.
    pub fn fill(self: *Generator, out: []u8) DrawError!void {
        if (!self.seeded) return DrawError.Unseeded;
        self.inner.fill(out);
        self.bytes_since_seed +|= out.len;
    }

    pub fn int(self: *Generator) DrawError!u64 {
        if (!self.seeded) return DrawError.Unseeded;
        return self.inner.random().int(u64);
    }

    /// Uniform value in `[0, bound)`. Rejects the tail of the range instead of
    /// taking a modulo bias, which matters for reconnect jitter an attacker can
    /// observe through retry timing.
    pub fn below(self: *Generator, bound: u64) DrawError!u64 {
        if (bound == 0) return 0;
        const ceiling = std.math.maxInt(u64) - (@as(u64, 0) -% bound) % bound;
        while (true) {
            const v = try self.int();
            if (v < ceiling) return v % bound;
        }
    }

    pub fn needsReseed(self: *const Generator) bool {
        return self.bytes_since_seed >= RESEED_BYTES;
    }

    /// Erases the state. Called on shutdown and whenever the gate has to close.
    pub fn wipe(self: *Generator) void {
        @memset(&self.mix, 0);
        const raw: [*]align(@alignOf(std.Random.ChaCha)) u8 = @ptrCast(&self.inner);
        @memset(raw[0..@sizeOf(std.Random.ChaCha)], 0);
        self.bytes_since_seed = 0;
        self.seeded = false;
        std.mem.doNotOptimizeAway(&self.inner);
        std.mem.doNotOptimizeAway(&self.mix);
    }
};

// ---------------------------------------------------------------------------
// Reading the entropy sources
// ---------------------------------------------------------------------------

pub const ReadError = error{Unavailable};

/// File access, injected so the policy is testable without a filesystem and so
/// the daemon can point the sources somewhere else in tests.
pub const Reader = struct {
    ptr: *anyopaque,
    /// Reads up to `buf.len` bytes from `path`. `Unavailable` covers a missing
    /// file and a failed open; a partial read is returned as its length.
    read: *const fn (ptr: *anyopaque, path: []const u8, buf: []u8) ReadError!usize,
    /// Writes `data` to `path`, owner-only permissions. Optional: a reader
    /// without write support returns `Unavailable`.
    write: ?*const fn (ptr: *anyopaque, path: []const u8, data: []const u8) ReadError!void = null,
};

pub const Sources = struct {
    random: []const u8 = "/dev/random",
    pool: []const u8 = "/proc/sys/kernel/random/entropy_avail",
    /// Where seed state is carried across reboots. Empty disables it.
    seed_file: []const u8 = "",
    /// Whether an unreadable pool estimate may open the gate. The daemon leaves
    /// this false: fail closed.
    allow_unknown_pool: bool = false,
};

pub const Reason = enum {
    /// Gate is open and safe to use.
    ok,
    /// `/dev/random` could not be read at all.
    os_unavailable,
    /// `/dev/random` returned fewer than `MIN_OS_BYTES`.
    os_short,
    /// The pool estimate is below `POOL_BITS_MIN`.
    pool_low,
    /// The pool estimate is below `POOL_BITS_FOR_SEED` (nonblocking assurance).
    pool_below_seed,
    /// The pool estimate could not be read and that is not allowed.
    pool_unknown,
};

pub const Report = struct {
    reason: Reason = .ok,
    os_bytes: usize = 0,
    /// Bytes mixed in from the persisted seed file.
    file_bytes: usize = 0,
    pool_bits: ?u16 = null,
    gate_open: bool = false,

    /// One-line explanation for the daemon log. Self-describing at both levels: the
    /// daemon prints it as the line, so the wording must not need a prefix to say what
    /// subsystem it belongs to, and a closed gate has to say what is missing.
    pub fn detail(self: Report) []const u8 {
        return switch (self.reason) {
            .ok => "entropy gate open",
            .os_unavailable => "entropy gate closed: /dev/random unreadable",
            .os_short => "entropy gate closed: too few bytes from /dev/random",
            .pool_low => "entropy gate closed: pool below threshold",
            .pool_below_seed => "entropy gate closed: pool below seed requirement",
            .pool_unknown => "entropy gate closed: pool estimate unavailable",
        };
    }
};

/// Parses the content of `entropy_avail`, tolerating the shapes /proc has used.
pub fn poolBits(text: []const u8) ?u16 {
    const trimmed = std.mem.trim(u8, text, " \t\r\n");
    const n = std.fmt.parseInt(u32, trimmed, 10) catch return null;
    if (n > 65_535) return 65_535;
    return @intCast(n);
}

/// Runs the boot policy once. `gen` advances only when the gate opens, so a
/// refused attempt leaves no half-seeded state that a caller could mistake for a
/// usable one.
pub fn attempt(reader: Reader, sources: Sources, gen: *Generator) Report {
    var res = Report{};

    // Read pool estimate first, before the OS read, so the nonblocking
    // assurance check can refuse before attempting /dev/random.
    var pool_buf: [32]u8 = undefined;
    if (reader.read(reader.ptr, sources.pool, &pool_buf)) |n| {
        res.pool_bits = poolBits(pool_buf[0..n]);
    } else |_| {
        res.pool_bits = null;
    }
    if (res.pool_bits) |bits| {
        if (bits < POOL_BITS_MIN) {
            res.reason = .pool_low;
            return res;
        }
        if (bits < POOL_BITS_FOR_SEED) {
            res.reason = .pool_below_seed;
            return res;
        }
    } else if (!sources.allow_unknown_pool) {
        res.reason = .pool_unknown;
        return res;
    }

    var os_buf: [SEED_LEN]u8 = undefined;
    const os_n = reader.read(reader.ptr, sources.random, &os_buf) catch {
        @memset(&os_buf, 0);
        res.reason = .os_unavailable;
        return res;
    };
    res.os_bytes = os_n;
    if (os_n < MIN_OS_BYTES) {
        @memset(&os_buf, 0);
        res.reason = .os_short;
        return res;
    }

    // The seed file is mixed in before the OS read is folded, and it is worth
    // using even when short: it cannot make the result weaker than `/dev/random`
    // alone, and on a device whose pool starts nearly empty it is often the only
    // accumulated entropy.
    if (sources.seed_file.len > 0) {
        var file_buf: [SEED_LEN]u8 = undefined;
        if (reader.read(reader.ptr, sources.seed_file, &file_buf)) |n| {
            if (n >= 8) {
                gen.reseed(file_buf[0..n]);
                res.file_bytes = n;
            }
        } else |_| {}
        @memset(&file_buf, 0);
    }

    gen.reseed(os_buf[0..os_n]);
    @memset(&os_buf, 0);
    res.gate_open = gen.seeded;
    if (!res.gate_open) res.reason = .os_short;
    return res;
}

/// The generator plus the retry policy the daemon follows.
pub const Gate = struct {
    gen: Generator = .{},
    sources: Sources = .{},
    last_seed_ms: i64 = 0,
    /// Earliest time the next attempt is worth making while the gate is closed.
    next_attempt_ms: i64 = 0,
    /// Current retry delay, doubled per refusal up to `RETRY_MS_MAX`.
    retry_ms: i64 = RETRY_MS_MIN,
    report: Report = .{},
    /// Seeding attempts that were refused, for the daemon log and tests.
    refusals: u64 = 0,

    pub fn isReady(self: *const Gate) bool {
        return self.gen.seeded;
    }

    /// Boot: seed once and report what was found. A closed gate is not fatal by
    /// itself: the daemon logs the reason, keeps polling the serial port, and any
    /// TLS use fails closed until `service` manages to open the gate.
    pub fn boot(self: *Gate, reader: Reader, now_ms: i64) Report {
        _ = self.seed(reader, now_ms);
        return self.report;
    }

    /// Call once per loop iteration. Keeps an open gate seeded and retries a
    /// closed one on a bounded backoff, so an unreadable `/dev/random` or a cold
    /// pool cannot turn the main loop into a syscall storm.
    pub fn service(self: *Gate, reader: Reader, now_ms: i64) bool {
        if (self.gen.seeded) {
            const stale = self.gen.needsReseed() or (now_ms -| self.last_seed_ms) > RESEED_AFTER_MS;
            if (!stale) return true;
        } else if (now_ms < self.next_attempt_ms) {
            return false;
        }
        return self.seed(reader, now_ms);
    }

    /// One seeding attempt. Failure closes the gate: continuing to serve TLS
    /// nonces from a stream that can no longer be refreshed is exactly the
    /// behaviour this module exists to prevent.
    fn seed(self: *Gate, reader: Reader, now_ms: i64) bool {
        self.gen.wipe();
        const rep = attempt(reader, self.sources, &self.gen);
        self.last_seed_ms = now_ms;
        self.report = rep;
        if (rep.gate_open) {
            self.retry_ms = RETRY_MS_MIN;
            self.next_attempt_ms = 0;
            return true;
        }
        self.gen.wipe();
        self.refusals += 1;
        self.next_attempt_ms = now_ms +| self.retry_ms;
        self.retry_ms = @min(self.retry_ms * 2, RETRY_MS_MAX);
        return false;
    }

    /// Draws security randoms. Fails closed while the gate is shut, so the TLS
    /// layer cannot silently proceed on an unseeded stream.
    pub fn fill(self: *Gate, out: []u8) DrawError!void {
        return self.gen.fill(out);
    }

    pub fn int(self: *Gate) DrawError!u64 {
        return self.gen.int();
    }

    pub fn below(self: *Gate, bound: u64) DrawError!u64 {
        return self.gen.below(bound);
    }

    /// Carries state across reboots: writes generator output to the seed file so
    /// the next boot can mix it back in. On a device with no writable clock this
    /// is the only thing that accumulates.
    pub fn persist(self: *Gate, reader: Reader, path: []const u8) (DrawError || ReadError)!void {
        const write = reader.write orelse return ReadError.Unavailable;
        var buf: [SEED_LEN]u8 = undefined;
        try self.gen.fill(&buf);
        try write(reader.ptr, path, &buf);
        @memset(&buf, 0);
    }

    pub fn wipe(self: *Gate) void {
        self.gen.wipe();
    }
};

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

const testing = std.testing;

test "the generator is closed until a full seed arrives" {
    var g = Generator{};
    var buf: [16]u8 = undefined;
    try testing.expectError(DrawError.Unseeded, g.fill(&buf));
    try testing.expectError(DrawError.Unseeded, g.int());

    const short = filled(0xA5);
    g.reseed(short[0..26]); // 26 bytes: not enough
    try testing.expect(!g.seeded);
    try testing.expectError(DrawError.Unseeded, g.fill(&buf));

    g.reseed(&filled(0xA5));
    try testing.expect(g.seeded);
    try g.fill(&buf);
}

test "the same seed material gives the same stream, once" {
    var a = Generator{};
    a.reseed(&filled(1));
    var b = Generator{};
    b.reseed(&filled(1));

    var ba: [128]u8 = undefined;
    var bb: [128]u8 = undefined;
    try a.fill(&ba);
    try b.fill(&bb);
    try testing.expectEqualSlices(u8, &ba, &bb);

    // Continuing produces different bytes: no looping over a short block.
    var bc: [128]u8 = undefined;
    try a.fill(&bc);
    try testing.expect(!std.mem.eql(u8, &ba, &bc));
}

test "re-seeding the same bytes moves the stream, and never repeats it" {
    var g = Generator{};
    const seed = filled(7);
    g.reseed(&seed);
    var first: [64]u8 = undefined;
    try g.fill(&first);

    g.reseed(&seed);
    var second: [64]u8 = undefined;
    try g.fill(&second);
    try testing.expect(!std.mem.eql(u8, &first, &second));
    try testing.expectEqual(@as(u64, 2), g.generations);
}

test "one byte of extra seed material changes everything" {
    var a = Generator{};
    var b = Generator{};
    const sa = filled(0x30);
    var sb = filled(0x30);
    sb[31] ^= 1;
    a.reseed(&sa);
    b.reseed(&sb);
    var ba: [64]u8 = undefined;
    var bb: [64]u8 = undefined;
    try a.fill(&ba);
    try b.fill(&bb);
    try testing.expect(!std.mem.eql(u8, &ba, &bb));
}

test "wipe closes the gate and clears the mix" {
    var g = Generator{};
    g.reseed(&filled(3));
    try testing.expect(g.seeded);
    g.wipe();
    try testing.expect(!g.seeded);
    for (g.mix) |b| try testing.expectEqual(@as(u8, 0), b);
    var buf: [8]u8 = undefined;
    try testing.expectError(DrawError.Unseeded, g.fill(&buf));
}

test "below stays inside the bound and covers every bucket" {
    var g = Generator{};
    g.reseed(&filled(9));
    var counts: [7]usize = [_]usize{0} ** 7;
    for (0..7000) |_| {
        const v = try g.below(7);
        try testing.expect(v < 7);
        counts[@intCast(v)] += 1;
    }
    for (counts) |c| try testing.expect(c > 500);
    try testing.expectEqual(@as(u64, 0), try g.below(0));
}

test "the output budget is reported, not silently ignored" {
    var g = Generator{};
    g.reseed(&filled(4));
    var buf: [4096]u8 = undefined;
    while (!g.needsReseed()) try g.fill(&buf);
    try testing.expect(g.bytes_since_seed >= RESEED_BYTES);
}

// ---------------------------------------------------------------------------
// Gate policy
// ---------------------------------------------------------------------------

const Fake = struct {
    random: [SEED_LEN]u8 = [_]u8{0x5a} ** SEED_LEN,
    random_len: usize = SEED_LEN,
    random_ok: bool = true,
    pool: []const u8 = "2048\n",
    pool_ok: bool = true,
    file: []const u8 = "",
    file_ok: bool = false,
    written: [128]u8 = [_]u8{0} ** 128,
    written_len: usize = 0,
    reads: usize = 0,
    writes: usize = 0,

    fn reader(self: *Fake) Reader {
        return .{
            .ptr = @ptrCast(self),
            .read = readFn,
            .write = writeFn,
        };
    }

    fn readFn(ptr: *anyopaque, path: []const u8, buf: []u8) ReadError!usize {
        const self: *Fake = @ptrCast(@alignCast(ptr));
        self.reads += 1;
        if (std.mem.eql(u8, path, "/dev/random")) {
            if (!self.random_ok) return ReadError.Unavailable;
            const n = @min(buf.len, self.random_len);
            @memcpy(buf[0..n], self.random[0..n]);
            return n;
        }
        if (std.mem.indexOf(u8, path, "entropy_avail") != null) {
            if (!self.pool_ok) return ReadError.Unavailable;
            const n = @min(buf.len, self.pool.len);
            @memcpy(buf[0..n], self.pool[0..n]);
            return n;
        }
        if (!self.file_ok or self.file.len == 0) return ReadError.Unavailable;
        const n = @min(buf.len, self.file.len);
        @memcpy(buf[0..n], self.file[0..n]);
        return n;
    }

    fn writeFn(ptr: *anyopaque, _: []const u8, data: []const u8) ReadError!void {
        const self: *Fake = @ptrCast(@alignCast(ptr));
        @memcpy(self.written[0..data.len], data);
        self.written_len = data.len;
        self.writes += 1;
    }
};

fn filled(b: u8) [SEED_LEN]u8 {
    var x: [SEED_LEN]u8 = undefined;
    @memset(&x, b);
    return x;
}

test "a healthy system opens the gate at boot" {
    var f = Fake{};
    f.random = filled(0x11);
    var g = Gate{ .sources = .{ .seed_file = "/overlay/goheishamon.seed" } };
    const rep = g.boot(f.reader(), 10_000);
    try testing.expect(rep.gate_open);
    try testing.expectEqual(Reason.ok, rep.reason);
    try testing.expectEqual(@as(usize, SEED_LEN), rep.os_bytes);
    try testing.expectEqual(@as(?u16, 2048), rep.pool_bits);
    try testing.expect(g.isReady());
    try testing.expectEqual(@as(u64, 0), g.refusals);
    try testing.expectEqualStrings("entropy gate open", rep.detail());

    var buf: [8]u8 = undefined;
    try g.fill(&buf);
}

test "an unreadable random device keeps the gate closed" {
    var f = Fake{ .random_ok = false };
    var g = Gate{};
    const rep = g.boot(f.reader(), 0);
    try testing.expect(!rep.gate_open);
    try testing.expectEqual(Reason.os_unavailable, rep.reason);
    try testing.expectEqual(@as(u64, 1), g.refusals);
    try testing.expect(!g.isReady());
    // Pool is checked first, but with a valid pool the random device is attempted
    try testing.expectEqual(@as(usize, 2), f.reads); // pool + random

    var buf: [8]u8 = undefined;
    try testing.expectError(DrawError.Unseeded, g.fill(&buf));
}

test "a short read keeps the gate closed instead of seeding from leftovers" {
    var f = Fake{};
    f.random = filled(0x22);
    f.random_len = 20;
    var g = Gate{};
    const rep = g.boot(f.reader(), 0);
    try testing.expectEqual(Reason.os_short, rep.reason);
    try testing.expect(!g.isReady());
    // A closed boot leaves no state behind at all, so a later boot cannot be
    // partly seeded by the refused attempt.
    try testing.expectEqual(@as(u64, 0), g.gen.generations);
}

test "a cold pool keeps the gate closed" {
    var f = Fake{};
    f.random = filled(0x33);
    f.pool = "42\n";
    var g = Gate{};
    try testing.expectEqual(Reason.pool_low, g.boot(f.reader(), 0).reason);
    try testing.expect(!g.isReady());

    // It is the threshold that decides, and the boundary is inclusive.
    f.pool = "127";
    var g10 = Gate{};
    try testing.expect(!g10.boot(f.reader(), 0).gate_open);
    // 128 >= POOL_BITS_MIN but < POOL_BITS_FOR_SEED (256)
    f.pool = "128\n";
    var g11 = Gate{};
    try testing.expect(!g11.boot(f.reader(), 0).gate_open);
    // 256 >= POOL_BITS_FOR_SEED, gate opens
    f.pool = "256\n";
    var g12 = Gate{};
    try testing.expect(g12.boot(f.reader(), 0).gate_open);
}

test "a pool below seed requirement keeps the gate closed" {
    var f = Fake{};
    f.random = filled(0x34);
    // 200 >= POOL_BITS_MIN (128) but < POOL_BITS_FOR_SEED (256)
    f.pool = "200\n";
    var g = Gate{};
    try testing.expectEqual(Reason.pool_below_seed, g.boot(f.reader(), 0).reason);
    try testing.expect(!g.isReady());
    // Pool check happens before random device read, so only 1 read (pool)
    try testing.expectEqual(@as(usize, 1), f.reads);
}

test "an unreadable pool estimate closes the gate unless allowed" {
    var f = Fake{};
    f.random = filled(0x44);
    f.pool_ok = false;
    var g = Gate{};
    try testing.expectEqual(Reason.pool_unknown, g.boot(f.reader(), 0).reason);
    try testing.expect(!g.isReady());

    var g2 = Gate{ .sources = .{ .allow_unknown_pool = true } };
    try testing.expect(g2.boot(f.reader(), 0).gate_open);
    try testing.expectEqual(@as(?u16, null), g2.report.pool_bits);
}

test "a garbage pool estimate is not read as zero, it is read as unknown" {
    var f = Fake{};
    f.random = filled(0x4d);
    f.pool = "n/a\n";
    var g = Gate{};
    try testing.expectEqual(Reason.pool_unknown, g.boot(f.reader(), 0).reason);
}

test "a missing seed file is reported and does not block the gate" {
    var f = Fake{};
    f.random = filled(0x55);
    f.file_ok = false;
    var g = Gate{ .sources = .{ .seed_file = "/overlay/goheishamon.seed" } };
    const rep = g.boot(f.reader(), 0);
    try testing.expect(rep.gate_open);
    try testing.expectEqual(@as(usize, 0), rep.file_bytes);
}

test "seed file bytes are mixed in and change the stream" {
    var f1 = Fake{};
    f1.random = filled(0x66);
    f1.file_ok = false;
    var f2 = Fake{};
    f2.random = filled(0x66);
    f2.file = "0123456789abcdef";
    f2.file_ok = true;

    var a = Gate{ .sources = .{ .seed_file = "/overlay/seed" } };
    var b = Gate{ .sources = .{ .seed_file = "/overlay/seed" } };
    _ = a.boot(f1.reader(), 0);
    const rep = b.boot(f2.reader(), 0);
    try testing.expectEqual(@as(usize, 16), rep.file_bytes);
    try testing.expect(rep.gate_open);

    var ba: [32]u8 = undefined;
    var bb: [32]u8 = undefined;
    try a.fill(&ba);
    try b.fill(&bb);
    try testing.expect(!std.mem.eql(u8, &ba, &bb));
}

test "a truncated seed file is ignored rather than half mixed" {
    var f = Fake{};
    f.random = filled(0x77);
    f.file = "short";
    f.file_ok = true;
    var g = Gate{ .sources = .{ .seed_file = "/overlay/seed" } };
    const rep = g.boot(f.reader(), 0);
    try testing.expect(rep.gate_open);
    try testing.expectEqual(@as(usize, 0), rep.file_bytes);
    try testing.expectEqual(@as(u64, 1), g.gen.generations);
}

test "a stale gate is refreshed, and a failed refresh closes it" {
    var f = Fake{};
    f.random = filled(0x88);
    var g = Gate{};
    _ = g.boot(f.reader(), 0);
    try testing.expect(g.isReady());

    // Too young to matter: no extra reads, gate stays open.
    const reads = f.reads;
    try testing.expect(g.service(f.reader(), RESEED_AFTER_MS - 1));
    try testing.expectEqual(reads, f.reads);

    // Age out, and the OS goes away: the gate must close, not serve stale bytes.
    f.random_ok = false;
    try testing.expect(!g.service(f.reader(), RESEED_AFTER_MS + 1));
    try testing.expect(!g.isReady());
    try testing.expectEqual(@as(u64, 1), g.refusals);
    var buf: [8]u8 = undefined;
    try testing.expectError(DrawError.Unseeded, g.fill(&buf));
    const after_loss = f.reads;

    // The source comes back, but the retry schedule still holds the gate shut
    // until its deadline, and then lets it through.
    f.random_ok = true;
    const next = g.next_attempt_ms;
    try testing.expect(!g.service(f.reader(), next - 1));
    try testing.expectEqual(after_loss, f.reads);
    try testing.expect(g.service(f.reader(), next));
    try testing.expect(g.isReady());
    try testing.expect(after_loss < f.reads);
    try g.fill(&buf);
}

test "a closed gate retries on a bounded backoff, not every call" {
    var f = Fake{ .random_ok = false };
    var g = Gate{};
    _ = g.boot(f.reader(), 0);
    try testing.expectEqual(@as(i64, 2_000), g.retry_ms);

    // 500 iterations of the main loop cost one read, not five hundred.
    const reads = f.reads;
    var now: i64 = 0;
    while (now < RETRY_MS_MIN - 1) : (now += 5) _ = g.service(f.reader(), now);
    try testing.expectEqual(reads, f.reads);

    // Each refusal doubles the wait, up to the cap.
    var delays: [8]i64 = undefined;
    for (0..delays.len) |i| {
        now += g.retry_ms;
        _ = g.service(f.reader(), now);
        delays[i] = g.retry_ms;
    }
    try testing.expectEqual(@as(i64, 4_000), delays[0]);
    try testing.expectEqual(@as(i64, 8_000), delays[1]);
    try testing.expectEqual(RETRY_MS_MAX, delays[delays.len - 1]);
    try testing.expectEqual(@as(u64, 9), g.refusals);
    try testing.expect(!g.isReady());

    // Success resets the schedule.
    f.random_ok = true;
    now += RETRY_MS_MAX;
    try testing.expect(g.service(f.reader(), now));
    try testing.expectEqual(@as(i64, RETRY_MS_MIN), g.retry_ms);
    try testing.expectEqual(@as(i64, 0), g.next_attempt_ms);
}

test "output volume alone triggers a reseed" {
    var f = Fake{};
    f.random = filled(0x99);
    var g = Gate{};
    _ = g.boot(f.reader(), 0);
    var buf: [1024]u8 = undefined;
    while (g.gen.bytes_since_seed < RESEED_BYTES) try g.fill(&buf);
    const before = f.reads;
    try testing.expect(g.service(f.reader(), g.last_seed_ms));
    try testing.expect(before < f.reads);
    try testing.expectEqual(@as(u64, 0), g.gen.bytes_since_seed);
}

test "persisting writes generator output that a later boot mixes back" {
    var f = Fake{};
    f.random = filled(0xaa);
    var g = Gate{ .sources = .{ .seed_file = "/overlay/seed" } };
    _ = g.boot(f.reader(), 0);
    try g.persist(f.reader(), "/overlay/seed");
    try testing.expectEqual(@as(usize, SEED_LEN), f.written_len);
    try testing.expectEqual(@as(usize, 1), f.writes);

    // The written bytes are generator output, not a copy of the seed.
    try testing.expect(!std.mem.eql(u8, f.written[0..SEED_LEN], &filled(0xaa)));

    var f2 = Fake{};
    f2.random = filled(0xaa);
    f2.file = f.written[0..f.written_len];
    f2.file_ok = true;
    var g2 = Gate{ .sources = .{ .seed_file = "/overlay/seed" } };
    try testing.expectEqual(@as(usize, SEED_LEN), g2.boot(f2.reader(), 0).file_bytes);
    try testing.expect(g2.isReady());
}

test "persisting fails closed on an unseeded gate or a read-only reader" {
    var f = Fake{};
    var g = Gate{};
    try testing.expectError(DrawError.Unseeded, g.persist(f.reader(), "/overlay/seed"));
    try testing.expectEqual(@as(usize, 0), f.writes);

    f.random = filled(0xab);
    _ = g.boot(f.reader(), 0);
    const no_write = Reader{ .ptr = @ptrCast(&f), .read = Fake.readFn };
    try testing.expectError(ReadError.Unavailable, g.persist(no_write, "/overlay/seed"));
}

test "pool parsing tolerates the shapes /proc has used" {
    try testing.expectEqual(@as(?u16, 843), poolBits("843\n"));
    try testing.expectEqual(@as(?u16, 256), poolBits(" 256 \r\n"));
    try testing.expectEqual(@as(?u16, 0), poolBits("0"));
    try testing.expectEqual(@as(?u16, null), poolBits("n/a\n"));
    try testing.expectEqual(@as(?u16, null), poolBits(""));
    try testing.expectEqual(@as(?u16, 65_535), poolBits("70000"));
}

// ---------------------------------------------------------------------------
// POSIX sources
// ---------------------------------------------------------------------------

/// Reads the real entropy sources. The seed file is opened for writing with
/// owner-only permissions, because its content is key material.
///
/// Nonblocking guarantee: every read opens with `O_NONBLOCK`. For `/dev/random`
/// this is the kernel-independent assurance that the collector's serial loop can
/// never stall, even if the pool drains between the pool precheck in `attempt`
/// and this read (a 3.14 pool returns `EAGAIN` instead of blocking; a modern
/// kernel returns `EAGAIN` only before the CRNG is initialized, data after).
/// For the pool pseudo-file and a regular seed file, `O_NONBLOCK` has no effect
/// on Linux, so applying it uniformly is both safe and the simplest guarantee.
/// `EAGAIN`, a zero-length read and any open failure all map to
/// `ReadError.Unavailable`, which `attempt` reports as a closed gate.
pub const PosixReader = struct {
    fn readFn(ptr: *anyopaque, path: []const u8, buf: []u8) ReadError!usize {
        _ = ptr;
        const fd = std.posix.openat(std.posix.AT.FDCWD, path, .{ .CLOEXEC = true, .NONBLOCK = true }, 0) catch
            return ReadError.Unavailable;
        defer _ = std.os.linux.close(fd);
        const n = std.posix.read(fd, buf) catch return ReadError.Unavailable;
        if (n == 0) return ReadError.Unavailable;
        return n;
    }

    fn writeFn(ptr: *anyopaque, path: []const u8, data: []const u8) ReadError!void {
        _ = ptr;
        const fd = std.posix.openat(std.posix.AT.FDCWD, path, .{
            .ACCMODE = .WRONLY,
            .CREAT = true,
            .TRUNC = true,
            .CLOEXEC = true,
        }, 0o600) catch return ReadError.Unavailable;
        defer _ = std.os.linux.close(fd);
        var off: usize = 0;
        while (off < data.len) {
            const rc = std.os.linux.write(fd, data.ptr + off, data.len - off);
            switch (std.os.linux.errno(rc)) {
                .SUCCESS => {
                    const n: usize = @intCast(rc);
                    if (n == 0) return ReadError.Unavailable;
                    off += n;
                },
                .INTR => continue,
                else => return ReadError.Unavailable,
            }
        }
    }

    pub fn reader() Reader {
        return .{ .ptr = undefined, .read = readFn, .write = writeFn };
    }
};

test "the posix reader reads the same values the policy expects" {
    const real = PosixReader.reader();
    var random_buf: [SEED_LEN]u8 = undefined;
    if (real.read(real.ptr, "/dev/random", &random_buf)) |n| {
        try testing.expectEqual(SEED_LEN, n);

        // Two boots from a real source must not produce the same stream.
        var g1 = Gate{};
        try testing.expect(g1.boot(real, 0).gate_open);
        var g2 = Gate{};
        try testing.expect(g2.boot(real, 0).gate_open);
        var a: [32]u8 = undefined;
        var b: [32]u8 = undefined;
        try g1.fill(&a);
        try g2.fill(&b);
        try testing.expect(!std.mem.eql(u8, &a, &b));
    } else |err| {
        // On a host without /dev/random the gate has to refuse, not improvise.
        try testing.expectEqual(ReadError.Unavailable, err);
        var g = Gate{};
        try testing.expect(!g.boot(real, 0).gate_open);
    }

    var pool_buf: [32]u8 = undefined;
    if (real.read(real.ptr, "/proc/sys/kernel/random/entropy_avail", &pool_buf)) |n| {
        try testing.expect(poolBits(pool_buf[0..n]) != null);
    } else |_| {}
}

test "posix reader is nonblocking on FIFO (EAGAIN regression)" {
    // Create a FIFO with no writer. Opening it read-only WITHOUT O_NONBLOCK
    // blocks forever, which is exactly the hang this test guards against:
    // a blocked read here would stall the collector's serial loop.
    const fifo_path = "/tmp/opencode/ghm-collector-entropy-fifo-test";
    _ = libc.unlink(fifo_path);
    // A writer-less FIFO blocks forever on a blocking read-only open, so an
    // inability to create one is reported as a skip, never as a silent pass.
    if (libc.mkfifo(fifo_path, 0o600) != 0) return error.SkipZigTest;
    defer _ = libc.unlink(fifo_path);

    const real = PosixReader.reader();
    var buf: [SEED_LEN]u8 = undefined;

    // Must fail closed (Unavailable), not block.
    try testing.expectError(ReadError.Unavailable, real.read(real.ptr, fifo_path, &buf));

    // The whole gate must also refuse to open on an EAGAIN-style source rather
    // than hanging or falling back: the pool precheck passes on this host, so
    // this proves the random read itself is what keeps the gate shut.
    var g = Gate{ .sources = .{ .random = fifo_path } };
    const rep = g.boot(real, 0);
    try testing.expect(!rep.gate_open);
    try testing.expectEqual(Reason.os_unavailable, rep.reason);
    try testing.expectEqualStrings("entropy gate closed: /dev/random unreadable", rep.detail());
    try testing.expect(!g.isReady());

    var out: [8]u8 = undefined;
    try testing.expectError(DrawError.Unseeded, g.fill(&out));
}
