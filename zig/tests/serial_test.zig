/// Tests for the serial link state machine.
///
/// The mock-transport cases port the behaviours proven by the Go implementation
/// (`src/serial/reconnect_test.go`): mid-frame reconnects, short writes, stall
/// detection and the reopen backoff schedule. The PTY cases drive the real
/// POSIX transport over a pseudo-terminal.
const std = @import("std");
const cfg = @import("test_cfg");
const protocol = @import("protocol");
const serial = protocol.serial;
const frame = protocol.frame;
const checksum = protocol.checksum;
const clock = protocol.clock;
const serial_posix = protocol.serial_posix;

// ---------------------------------------------------------------------------
// Mock transport (mirrors src/serial/mock.go)
// ---------------------------------------------------------------------------

const Mock = struct {
    read_data: [2048]u8 = undefined,
    read_len: usize = 0,
    read_pos: usize = 0,
    written: [1024]u8 = undefined,
    written_len: usize = 0,
    read_err: ?serial.ReadError = null,
    write_err: ?serial.WriteError = null,
    write_limits: [8]usize = [_]usize{0} ** 8,
    limit_len: usize = 0,
    limit_pos: usize = 0,
    closed: bool = false,
    flushes: usize = 0,

    fn reset(self: *Mock) void {
        self.* = .{};
    }

    fn feed(self: *Mock, data: []const u8) void {
        std.debug.assert(self.read_len + data.len <= self.read_data.len);
        @memcpy(self.read_data[self.read_len..][0..data.len], data);
        self.read_len += data.len;
    }

    fn setWriteLimits(self: *Mock, limits: []const usize) void {
        @memcpy(self.write_limits[0..limits.len], limits);
        self.limit_len = limits.len;
        self.limit_pos = 0;
    }

    fn writtenSlice(self: *const Mock) []const u8 {
        return self.written[0..self.written_len];
    }

    fn transport(self: *Mock) serial.Transport {
        return .{
            .ptr = @ptrCast(self),
            .read = mockRead,
            .write = mockWrite,
            .flush = mockFlush,
            .close = mockClose,
        };
    }

    fn mockRead(ptr: *anyopaque, buf: []u8) serial.ReadError!usize {
        const self: *Mock = @ptrCast(@alignCast(ptr));
        if (self.read_err) |e| return e;
        if (self.read_pos >= self.read_len) return serial.ReadError.WouldBlock;
        const n = @min(buf.len, self.read_len - self.read_pos);
        @memcpy(buf[0..n], self.read_data[self.read_pos..][0..n]);
        self.read_pos += n;
        return n;
    }

    fn mockWrite(ptr: *anyopaque, data: []const u8) serial.WriteError!usize {
        const self: *Mock = @ptrCast(@alignCast(ptr));
        if (self.write_err) |e| return e;
        var n = data.len;
        if (self.limit_pos < self.limit_len) {
            n = @min(n, self.write_limits[self.limit_pos]);
            self.limit_pos += 1;
        }
        @memcpy(self.written[self.written_len..][0..n], data[0..n]);
        self.written_len += n;
        return n;
    }

    fn mockFlush(ptr: *anyopaque) void {
        const self: *Mock = @ptrCast(@alignCast(ptr));
        self.flushes += 1;
    }

    fn mockClose(ptr: *anyopaque) void {
        const self: *Mock = @ptrCast(@alignCast(ptr));
        self.closed = true;
    }
};

var port_pool: [16]Mock = undefined;

/// Hands out a fresh mock port on every successful open and controls the
/// clock, like Go's `fakeLink`.
const Fixture = struct {
    time: clock.Fake = undefined,
    link: serial.Link = undefined,
    ports: [16]*Mock = undefined,
    port_count: usize = 0,
    opens: usize = 0,
    fail: bool = false,
    /// What a failed open reports, so the reason the link carries can be tested with a
    /// name that says something.
    open_error: serial.OpenError = error.OpenFailed,

    fn init(self: *Fixture) void {
        for (&port_pool) |*p| p.reset();
        self.* = .{
            .time = .{ .ms = 1_000_000 },
            .link = undefined,
            .ports = undefined,
            .port_count = 0,
            .opens = 0,
            .fail = false,
        };
        self.link = serial.Link.init(self.opener(), self.time.source(), .{});
    }

    /// The port handed out by the most recent successful open.
    fn port(self: *Fixture) *Mock {
        std.debug.assert(self.port_count > 0);
        return self.ports[self.port_count - 1];
    }

    /// Mirrors `Comms.Open`: first attempt, backoff starts on failure.
    fn open(self: *Fixture) bool {
        return self.link.ensureOpen();
    }

    fn opener(self: *Fixture) serial.Opener {
        return .{ .ptr = @ptrCast(self), .open = openFn };
    }

    fn openFn(ptr: *anyopaque) serial.OpenError!serial.Transport {
        const self: *Fixture = @ptrCast(@alignCast(ptr));
        self.opens += 1;
        if (self.fail) return self.open_error;
        const p = &port_pool[self.port_count];
        self.ports[self.port_count] = p;
        self.port_count += 1;
        return p.transport();
    }
};

// ---------------------------------------------------------------------------
// Framing helpers
// ---------------------------------------------------------------------------

fn makeDataFrame(payload: []const u8) [frame.DATA_MESSAGE_LENGTH]u8 {
    var f = [_]u8{0} ** frame.DATA_MESSAGE_LENGTH;
    f[0] = 0x71;
    f[1] = frame.DATA_MESSAGE_LENGTH - 3;
    f[2] = 0x01;
    f[3] = 0x10;
    @memcpy(f[4..][0..payload.len], payload);
    f[frame.DATA_MESSAGE_LENGTH - 1] = checksum.calcChecksum(f[0 .. frame.DATA_MESSAGE_LENGTH - 1]);
    return f;
}

fn makeOptionalFrame() [frame.OPTIONAL_MESSAGE_LENGTH]u8 {
    var f = [_]u8{0} ** frame.OPTIONAL_MESSAGE_LENGTH;
    f[0] = 0x71;
    f[1] = frame.OPTIONAL_MESSAGE_LENGTH - 3;
    f[2] = 0x01;
    f[3] = 0x50;
    f[frame.OPTIONAL_MESSAGE_LENGTH - 1] = checksum.calcChecksum(f[0 .. frame.OPTIONAL_MESSAGE_LENGTH - 1]);
    return f;
}

// ---------------------------------------------------------------------------
// Behaviour ported from the Go tests
// ---------------------------------------------------------------------------

test "link without a port reports NotOpen and reads nothing" {
    var f: Fixture = undefined;
    f.init();
    f.fail = true;
    // The first attempt fails, which is what leaves the link down.
    try std.testing.expect(!f.open());
    try std.testing.expectEqual(@as(usize, 1), f.opens);
    try std.testing.expectError(serial.SendError.NotOpen, f.link.sendCommand(&.{0x71}));
    try std.testing.expect(f.link.poll() == null);
    // Still down: the backoff must rate-limit further attempts.
    try std.testing.expectEqual(@as(usize, 1), f.opens);
}

test "failed open retries with backoff" {
    var f: Fixture = undefined;
    f.init();
    f.fail = true;
    // First attempt is the one the daemon makes at startup.
    try std.testing.expect(!f.open());
    const want_gaps = [_]i64{ 1_000, 2_000, 4_000, 8_000, 16_000, 30_000, 30_000 };
    for (want_gaps, 0..) |gap, i| {
        f.time.advance(gap - 1);
        _ = f.link.poll();
        try std.testing.expectEqual(@as(usize, i + 1), f.opens);
        f.time.advance(1);
        _ = f.link.poll();
        try std.testing.expectEqual(@as(usize, i + 2), f.opens);
    }

    f.fail = false;
    f.time.advance(30_000);
    try f.link.sendCommand(&.{0x71});
    try std.testing.expectEqual(@as(usize, 2), f.port().writtenSlice().len);
}

test "a failed open keeps the reason it failed for" {
    // The link is the only thing that saw the syscall, and the loop is the only thing
    // that writes the log, so the reason has to survive the trip between them: this is
    // the difference between `serial reopen failed: Permission` and `...: OpenFailed`.
    var f: Fixture = undefined;
    f.init();
    f.fail = true;
    f.open_error = error.Permission;
    try std.testing.expect(!f.open());
    try std.testing.expect(f.link.open_fail_pending);
    try std.testing.expectEqual(@as(?serial.OpenError, error.Permission), f.link.last_open_error);
    try std.testing.expectEqual(@as(u64, 1), f.link.stats.open_failures);

    // A second failure replaces it: the line an operator reads describes the attempt
    // that just happened, not the first one an hour ago.
    f.time.advance(1_000);
    try std.testing.expect(!f.open());
    try std.testing.expectEqual(@as(?serial.OpenError, error.Permission), f.link.last_open_error);
    try std.testing.expectEqual(@as(u64, 2), f.link.stats.open_failures);

    f.fail = false;
    f.time.advance(2_000);
    try std.testing.expect(f.open());
    try std.testing.expectEqual(@as(?serial.OpenError, null), f.link.last_open_error);
    try std.testing.expect(!f.link.open_fail_pending);
}

test "write error closes and reopens" {
    var f: Fixture = undefined;
    f.init();
    try std.testing.expect(f.open());
    const first = f.port();
    first.write_err = serial.WriteError.Io;

    try std.testing.expectError(serial.SendError.LinkLost, f.link.sendCommand(&.{0x71}));
    // Closing at once frees the device name, so a re-plugged adapter gets it again.
    try std.testing.expect(first.closed);

    _ = f.link.poll(); // first reopen attempt is immediate
    try std.testing.expectEqual(@as(usize, 2), f.opens);
    try f.link.sendCommand(&.{0x71});
}

test "read error closes and reopens" {
    var f: Fixture = undefined;
    f.init();
    try std.testing.expect(f.open());
    const first = f.port();
    first.read_err = serial.ReadError.Io;

    _ = f.link.poll();
    try std.testing.expect(first.closed);
    _ = f.link.poll();
    try std.testing.expectEqual(@as(usize, 2), f.opens);
}

test "silent port reconnects after the stall timeout" {
    var f: Fixture = undefined;
    f.init();
    try std.testing.expect(f.open());
    const first = f.port();

    f.time.advance(serial.DEFAULT_STALL_MS - 1_000);
    _ = f.link.poll();
    try std.testing.expect(!first.closed);

    f.time.advance(2_000);
    _ = f.link.poll();
    try std.testing.expect(first.closed);
    try std.testing.expectEqual(serial.LossReason.silent_port, f.link.loss_pending.?);

    _ = f.link.poll();
    try std.testing.expectEqual(@as(usize, 2), f.opens);
}

test "received data resets the stall timer" {
    var f: Fixture = undefined;
    f.init();
    try std.testing.expect(f.open());
    f.link.opts.stall_ms = 10_000;
    for (0..5) |_| {
        f.time.advance(5_000);
        f.port().feed(&.{0x00});
        _ = f.link.poll();
    }
    try std.testing.expect(!f.port().closed);
    try std.testing.expectEqual(@as(usize, 1), f.opens);
}

test "silent port backs off instead of reconnecting at full rate" {
    var f: Fixture = undefined;
    f.init();
    try std.testing.expect(f.open());
    f.link.opts.stall_ms = 10_000;
    f.fail = true;

    f.time.advance(11_000);
    _ = f.link.poll(); // stall: closes the port
    _ = f.link.poll(); // immediate reopen attempt fails, next one in 1 s
    try std.testing.expectEqual(@as(usize, 2), f.opens);

    f.fail = false;
    f.time.advance(1_000);
    _ = f.link.poll(); // reopens, but the delay stays doubled until data arrives
    f.time.advance(11_000);
    _ = f.link.poll(); // stall again
    f.fail = true;
    _ = f.link.poll(); // immediate attempt fails, next one in 2 s
    f.time.advance(1_500);
    _ = f.link.poll();
    try std.testing.expectEqual(@as(usize, 4), f.opens);
}

test "short writes close the port" {
    // Command accepted only partially.
    {
        var f: Fixture = undefined;
        f.init();
        try std.testing.expect(f.open());
        const port = f.port();
        port.setWriteLimits(&.{2});
        try std.testing.expectError(
            serial.SendError.PartialWrite,
            f.link.sendCommand(&.{ 0x71, 0x6c, 0x01 }),
        );
        try std.testing.expect(port.closed);
        try std.testing.expectEqual(@as(u64, 1), f.link.stats.link_losses);
    }
    // Command accepted, checksum byte rejected.
    {
        var f: Fixture = undefined;
        f.init();
        try std.testing.expect(f.open());
        const port = f.port();
        port.setWriteLimits(&.{ 3, 0 });
        try std.testing.expectError(
            serial.SendError.PartialWrite,
            f.link.sendCommand(&.{ 0x71, 0x6c, 0x01 }),
        );
        try std.testing.expect(port.closed);
        try std.testing.expectEqual(@as(u64, 1), f.link.stats.link_losses);
    }
}

test "reconnect discards the partial previous packet" {
    var f: Fixture = undefined;
    f.init();
    try std.testing.expect(f.open());
    const old = f.port();
    old.feed(&.{ 0x71, 0xc8, 0x01, 0x10, 0x00, 0x00 });
    try std.testing.expect(f.link.poll() == null);
    try std.testing.expect(f.link.rx_len > 0); // partial frame kept

    old.read_err = serial.ReadError.Io;
    _ = f.link.poll();
    try std.testing.expectEqual(@as(usize, 0), f.link.rx_len);
    try std.testing.expect(old.closed);

    _ = f.link.poll(); // opens a fresh port
    const fresh = f.port();
    const frame_bytes = makeDataFrame(&[_]u8{0x01});
    fresh.feed(&frame_bytes);
    const pkt = f.link.poll().?;
    try std.testing.expectEqual(serial.Kind.data, pkt.kind);
    try std.testing.expectEqualSlices(u8, &frame_bytes, pkt.slice());
}

// ---------------------------------------------------------------------------
// Framing edge cases
// ---------------------------------------------------------------------------

test "frame split across reads is assembled" {
    var f: Fixture = undefined;
    f.init();
    try std.testing.expect(f.open());
    const frame_bytes = makeDataFrame(&[_]u8{0xAB});

    f.port().feed(frame_bytes[0..4]);
    try std.testing.expect(f.link.poll() == null);
    f.port().feed(frame_bytes[4..100]);
    try std.testing.expect(f.link.poll() == null);
    f.port().feed(frame_bytes[100..]);
    const pkt = f.link.poll().?;
    try std.testing.expectEqual(frame.DATA_MESSAGE_LENGTH, pkt.len);
    try std.testing.expectEqual(serial.Kind.data, pkt.kind);
    try std.testing.expectEqual(@as(u64, 1), f.link.stats.total_reads);
    try std.testing.expectEqual(@as(u64, 1), f.link.stats.good_reads);
}

test "bytes before the header are discarded" {
    var f: Fixture = undefined;
    f.init();
    try std.testing.expect(f.open());
    f.port().feed("noise");
    f.port().feed(&makeDataFrame(&[_]u8{0x02}));
    const pkt = f.link.poll().?;
    try std.testing.expectEqual(frame.DATA_MESSAGE_LENGTH, pkt.len);
}

test "garbage without a sync byte is dropped, keeping the buffer bounded" {
    var f: Fixture = undefined;
    f.init();
    try std.testing.expect(f.open());
    f.port().feed(&[_]u8{ 0x55, 0x55, 0x55, 0x55 });
    try std.testing.expect(f.link.poll() == null);
    try std.testing.expectEqual(@as(usize, 0), f.link.rx_len);
    try std.testing.expectEqual(@as(u64, 4), f.link.stats.discarded_bytes);
}

test "bad checksum consumes the sync byte and resynchronises" {
    var f: Fixture = undefined;
    f.init();
    try std.testing.expect(f.open());
    var bad = makeDataFrame(&[_]u8{0x03});
    bad[bad.len - 1] ^= 0x01; // corrupt the checksum
    const good = makeDataFrame(&[_]u8{0x04});

    f.port().feed(&bad);
    try std.testing.expect(f.link.poll() == null);
    try std.testing.expectEqual(@as(u64, 1), f.link.stats.checksum_errors);

    // The parser drops one byte per attempt and keeps scanning, so a following
    // good frame is still found.
    f.port().feed(&good);
    var pkt: ?serial.Packet = null;
    for (0..serial.RX_CAPACITY) |_| {
        if (f.link.poll()) |p| {
            pkt = p;
            break;
        }
    }
    try std.testing.expect(pkt != null);
    try std.testing.expectEqual(serial.Kind.data, pkt.?.kind);
    try std.testing.expectEqual(@as(u8, 0x04), pkt.?.bytes[4]);
}

test "invalid header byte is consumed" {
    var f: Fixture = undefined;
    f.init();
    try std.testing.expect(f.open());
    f.port().feed(&.{ 0x71, 0xc8, 0x02, 0x10 });
    f.port().feed(&makeDataFrame(&[_]u8{0x05}));
    var pkt: ?serial.Packet = null;
    for (0..8) |_| {
        if (f.link.poll()) |p| {
            pkt = p;
            break;
        }
    }
    try std.testing.expect(pkt != null);
    try std.testing.expectEqual(frame.DATA_MESSAGE_LENGTH, pkt.?.len);
}

test "optional 20-byte frame is recognised" {
    var f: Fixture = undefined;
    f.init();
    try std.testing.expect(f.open());
    f.port().feed(&makeOptionalFrame());
    const pkt = f.link.poll().?;
    try std.testing.expectEqual(serial.Kind.optional, pkt.kind);
    try std.testing.expectEqual(frame.OPTIONAL_MESSAGE_LENGTH, pkt.len);
}

test "a 203-byte 0x21 frame is the extra data block, not telemetry" {
    var f: Fixture = undefined;
    f.init();
    try std.testing.expect(f.open());
    var raw = makeDataFrame(&[_]u8{0x07});
    raw[3] = frame.EXTRA_TYPE;
    raw[raw.len - 1] = checksum.calcChecksum(raw[0 .. raw.len - 1]);
    f.port().feed(&raw);
    const pkt = f.link.poll().?;
    try std.testing.expectEqual(serial.Kind.extra, pkt.kind);
    try std.testing.expectEqual(frame.DATA_MESSAGE_LENGTH, pkt.len);
    try std.testing.expectEqual(@as(u64, 1), f.link.stats.good_reads);
}

test "a short 0x21 frame is rejected like any bad header" {
    var f: Fixture = undefined;
    f.init();
    try std.testing.expect(f.open());
    var raw: [30]u8 = [_]u8{0} ** 30;
    raw[0] = 0x71;
    raw[1] = 27;
    raw[2] = 0x01;
    raw[3] = frame.EXTRA_TYPE;
    raw[29] = checksum.calcChecksum(raw[0..29]);
    f.port().feed(&raw);
    f.port().feed(&makeDataFrame(&[_]u8{0x05}));
    var pkt: ?serial.Packet = null;
    for (0..64) |_| {
        if (f.link.poll()) |p| {
            pkt = p;
            break;
        }
    }
    try std.testing.expect(pkt != null);
    try std.testing.expectEqual(serial.Kind.data, pkt.?.kind);
    try std.testing.expectEqual(@as(u64, 0), f.link.stats.unknown_datagrams);
}

test "unknown datagram length is consumed but not delivered as data" {
    var f: Fixture = undefined;
    f.init();
    try std.testing.expect(f.open());
    var raw: [30]u8 = [_]u8{0} ** 30;
    raw[0] = 0x71;
    raw[1] = 27; // length 30: neither 203 nor 20
    raw[2] = 0x01;
    raw[3] = 0x10;
    raw[29] = checksum.calcChecksum(raw[0..29]);
    f.port().feed(&raw);

    const pkt = f.link.poll().?;
    try std.testing.expectEqual(serial.Kind.unknown, pkt.kind);
    try std.testing.expectEqual(@as(usize, 30), pkt.len);
    try std.testing.expectEqual(@as(usize, 0), f.link.rx_len);
    try std.testing.expectEqual(@as(u64, 1), f.link.stats.unknown_datagrams);
    try std.testing.expectEqual(@as(u64, 0), f.link.stats.good_reads);
}

/// How long the port may be left alone after `data` arrived now.
fn quietAfter(fx: *Fixture, data: []const u8) ?i64 {
    fx.port().feed(data);
    while (true) {
        const work = fx.link.work;
        const len = fx.link.rx_len;
        if (fx.link.poll() == null and fx.link.work == work and fx.link.rx_len == len) break;
    }
    const until = fx.link.quietUntil(fx.time.ms) orelse return null;
    return until - fx.time.ms;
}

fn wireMs(bytes: i64) i64 {
    return @divFloor(bytes * serial.BYTE_US + 999, 1_000) + serial.COALESCE_SLACK_MS;
}

test "the port is left alone for the time the missing bytes need" {
    var fx: Fixture = undefined;
    fx.init();
    try std.testing.expectEqual(@as(?i64, null), fx.link.quietUntil(fx.time.ms)); // no port
    try std.testing.expect(fx.open());

    // An idle line: the first byte has to wake the loop.
    try std.testing.expectEqual(@as(?i64, null), quietAfter(&fx, &.{}));

    // Until the header is in, the shortest frame is what may be complete first.
    const f = makeDataFrame(&.{});
    try std.testing.expectEqual(@as(?i64, wireMs(19)), quietAfter(&fx, f[0..1]));
    try std.testing.expectEqual(@as(?i64, wireMs(17)), quietAfter(&fx, f[1..3]));
    // Then the header says how long the frame is.
    try std.testing.expectEqual(@as(?i64, wireMs(199)), quietAfter(&fx, f[3..4]));
    try std.testing.expectEqual(@as(?i64, 210 + 4), quietAfter(&fx, f[4..20]));
    try std.testing.expectEqual(@as(?i64, wireMs(1)), quietAfter(&fx, f[20..202]));
    // A whole frame: whatever comes next is new.
    try std.testing.expectEqual(@as(?i64, null), quietAfter(&fx, f[202..]));

    const o = makeOptionalFrame();
    try std.testing.expectEqual(@as(?i64, wireMs(16)), quietAfter(&fx, o[0..4]));
    try std.testing.expectEqual(@as(?i64, null), quietAfter(&fx, o[4..]));
}

test "a frame that stops halfway gets one wait and then the port is polled again" {
    var fx: Fixture = undefined;
    fx.init();
    try std.testing.expect(fx.open());
    const f = makeDataFrame(&.{});
    const wait = quietAfter(&fx, f[0..100]).?;
    try std.testing.expectEqual(wireMs(103), wait);

    // Being woken for something else neither extends the wait nor ends it.
    fx.time.advance(50);
    try std.testing.expectEqual(@as(?i64, wait - 50), quietAfter(&fx, &.{}));
    fx.time.advance(wait - 50);
    try std.testing.expectEqual(@as(?i64, null), quietAfter(&fx, &.{}));
    fx.time.advance(5_000);
    try std.testing.expectEqual(@as(?i64, null), quietAfter(&fx, &.{}));

    // The rest arrives late: counted again, from the byte that came.
    try std.testing.expectEqual(@as(?i64, wireMs(102)), quietAfter(&fx, f[100..101]));
}

test "a wrong length byte and noise wait a bounded time" {
    var fx: Fixture = undefined;
    fx.init();
    try std.testing.expect(fx.open());

    // The longest length a header can claim.
    try std.testing.expectEqual(@as(?i64, wireMs(254)), quietAfter(&fx, &.{ 0x71, 0xFF, 0x01, 0x10 }));
    try std.testing.expect(wireMs(serial.MAX_FRAME_LEN) <= 300);
    fx.link.onLinkLost(.read_error);
    try std.testing.expectEqual(@as(?i64, null), fx.link.quietUntil(fx.time.ms));
    try std.testing.expect(fx.open());
    // Nothing of the lost connection is waited for on the new one.
    try std.testing.expectEqual(@as(?i64, null), fx.link.quietUntil(fx.time.ms));

    // A length shorter than the header itself is a complete frame, not a wait.
    try std.testing.expectEqual(@as(?i64, wireMs(20)), quietAfter(&fx, &.{ 0x71, 0x00, 0x01, 0x10 }));

    // Noise is dropped, and a line that carries it does not wake the loop per byte.
    try std.testing.expectEqual(@as(?i64, wireMs(20)), quietAfter(&fx, &.{0x55}));
    fx.time.advance(wireMs(20));
    try std.testing.expectEqual(@as(?i64, null), quietAfter(&fx, &.{}));
}

test "sendCommand appends the checksum byte" {
    var f: Fixture = undefined;
    f.init();
    try std.testing.expect(f.open());
    const payload = [_]u8{ 0xf1, 0x6c, 0x01, 0x10, 0x01 };
    try f.link.sendCommand(&payload);
    const written = f.port().writtenSlice();
    try std.testing.expectEqual(payload.len + 1, written.len);
    try std.testing.expectEqualSlices(u8, &payload, written[0..payload.len]);
    try std.testing.expectEqual(checksum.calcChecksum(&payload), written[written.len - 1]);
}

test "flush is called once per open" {
    var f: Fixture = undefined;
    f.init();
    try std.testing.expect(f.open());
    try std.testing.expectEqual(@as(usize, 1), f.port().flushes);
    f.port().read_err = serial.ReadError.Io;
    _ = f.link.poll(); // link lost
    _ = f.link.poll(); // reopened
    try std.testing.expectEqual(@as(usize, 2), f.opens);
    try std.testing.expectEqual(@as(usize, 1), f.port().flushes);
}

test "down port exposes its reopen deadline to the loop" {
    var f: Fixture = undefined;
    f.init();
    f.fail = true;
    try std.testing.expect(!f.open());
    // The failure scheduled a retry in 1 s; until then the loop must not spin.
    try std.testing.expectEqual(@as(i64, 1_000), f.link.reopenDelayMs());
    f.time.advance(999);
    try std.testing.expectEqual(@as(i64, 1), f.link.reopenDelayMs());
    f.time.advance(1);
    try std.testing.expectEqual(@as(i64, 0), f.link.reopenDelayMs());
    // An open port has no deadline at all.
    f.fail = false;
    try std.testing.expect(f.open());
    try std.testing.expectEqual(@as(i64, 0), f.link.reopenDelayMs());
}

// ---------------------------------------------------------------------------
// PTY integration for the POSIX transport
// ---------------------------------------------------------------------------

/// Writes everything, retrying only on EINTR. The PTY master is blocking.
fn writeAll(fd: std.posix.fd_t, data: []const u8) !void {
    var sent: usize = 0;
    while (sent < data.len) {
        // Raw syscall, so the errno comes from the return value, not from libc.
        const rc = std.os.linux.write(fd, data[sent..].ptr, data.len - sent);
        switch (std.os.linux.errno(rc)) {
            .SUCCESS => {
                const n: usize = @intCast(rc);
                if (n == 0) return error.ShortWrite;
                sent += n;
            },
            .INTR => continue,
            else => return error.WriteFailed,
        }
    }
}

const Pty = struct {
    master: std.posix.fd_t = -1,
    slave_path: [128]u8 = undefined,
    slave_len: usize = 0,

    extern "c" fn posix_openpt(flags: c_int) c_int;
    extern "c" fn grantpt(fd: c_int) c_int;
    extern "c" fn unlockpt(fd: c_int) c_int;
    extern "c" fn ptsname_r(fd: c_int, buf: [*]u8, buflen: usize) c_int;

    fn open(self: *Pty) !void {
        const fd = posix_openpt(0o2 | 0o2000000); // O_RDWR | O_CLOEXEC
        if (fd < 0) return error.OpenFailed;
        self.master = @intCast(fd);
        if (grantpt(fd) != 0) return error.GrantFailed;
        if (unlockpt(fd) != 0) return error.UnlockFailed;
        if (ptsname_r(fd, &self.slave_path, self.slave_path.len) != 0) return error.NameFailed;
        self.slave_len = std.mem.indexOfScalar(u8, self.slave_path[0..], 0).?;
    }

    fn slavePath(self: *Pty) []const u8 {
        return self.slave_path[0..self.slave_len];
    }

    fn writeMaster(self: *Pty, data: []const u8) !void {
        return writeAll(self.master, data);
    }

    fn readMaster(self: *Pty, buf: []u8) usize {
        return std.posix.read(self.master, buf) catch 0;
    }

    fn closeMaster(self: *Pty) void {
        if (self.master >= 0) {
            _ = std.os.linux.close(self.master);
            self.master = -1;
        }
    }
};

/// Opens a fresh PTY slave on every attempt, which is what a re-plugged USB
/// adapter looks like from the daemon's side.
const PtyOpener = struct {
    pty: *Pty,
    device: ?serial_posix.Device = null,
    opens: usize = 0,
    fail: bool = false,

    fn opener(self: *PtyOpener) serial.Opener {
        return .{ .ptr = @ptrCast(self), .open = openFn };
    }

    fn openFn(ptr: *anyopaque) serial.OpenError!serial.Transport {
        const self: *PtyOpener = @ptrCast(@alignCast(ptr));
        self.opens += 1;
        if (self.device) |*d| d.close();
        self.device = null;
        if (self.fail or self.pty.master < 0) return serial.OpenError.OpenFailed;
        const dev = serial_posix.Device.openSimple(self.pty.slavePath(), .{}) catch
            return serial.OpenError.OpenFailed;
        self.device = dev;
        return self.device.?.transport();
    }
};

test "a failed open says which call failed and what the kernel answered" {
    // The whole point of `Detail`: `OpenFailed` on its own asks the operator to guess,
    // and the two failures below look identical from the error set alone on a target
    // whose std does not name the errno.
    var d: serial_posix.Detail = .{};
    const gone = serial_posix.Device.openDetail("/dev/no-such-uart-ghm-test", .{}, &d);
    if (gone) |_| return error.UnexpectedOpen else |err| {
        try std.testing.expectEqual(serial.OpenError.NoDevice, err);
        try std.testing.expectEqualStrings("open:NOENT", d.slice());
    }

    // A real file that is not a tty: the open succeeds, the termios call is what fails, and
    // the log has to say so. The errno is named rather than the stage alone because the termios
    // calls are raw ioctls now: std folded anything it did not expect into `error.Unexpected`,
    // which reads the same for ENOTTY, ENODEV and ERESTARTSYS — three failures with three
    // different fixes. `/dev/null` has no ioctl, so this is ENOTTY on every target we build.
    var d2: serial_posix.Detail = .{};
    const wrong = serial_posix.Device.openDetail("/dev/null", .{}, &d2);
    if (wrong) |_| return error.UnexpectedOpen else |err| {
        try std.testing.expectEqual(serial.OpenError.Termios, err);
        try std.testing.expectEqualStrings("tcgetattr:NOTTY", d2.slice());
    }
}

test "pty: frames received over a real tty device" {
    if (!cfg.pty_tests) return; // cross targets cannot emulate tty ioctls
    var pty = Pty{};
    try pty.open();
    defer pty.closeMaster();

    var opener = PtyOpener{ .pty = &pty };
    var time = clock.Fake{ .ms = 0 };
    var link = serial.Link.init(opener.opener(), time.source(), .{});
    defer link.close();
    try std.testing.expect(link.ensureOpen());

    const frame_bytes = makeDataFrame(&[_]u8{0x42});
    try pty.writeMaster(&frame_bytes);

    var got: ?serial.Packet = null;
    for (0..8) |_| {
        if (link.poll()) |p| {
            got = p;
            break;
        }
    }
    try std.testing.expect(got != null);
    try std.testing.expectEqual(serial.Kind.data, got.?.kind);
    try std.testing.expectEqual(@as(u8, 0x42), got.?.bytes[4]);
    try std.testing.expectEqual(@as(u64, 1), link.stats.good_reads);
}

test "pty: command written to the tty is readable on the master" {
    if (!cfg.pty_tests) return; // cross targets cannot emulate tty ioctls
    var pty = Pty{};
    try pty.open();
    defer pty.closeMaster();

    var opener = PtyOpener{ .pty = &pty };
    var time = clock.Fake{ .ms = 0 };
    var link = serial.Link.init(opener.opener(), time.source(), .{});
    defer link.close();
    try std.testing.expect(link.ensureOpen());

    const payload = [_]u8{ 0xf1, 0x6c, 0x01, 0x10, 0x02 };
    try link.sendCommand(&payload);

    var buf: [64]u8 = undefined;
    var read_len: usize = 0;
    for (0..16) |_| {
        read_len += pty.readMaster(buf[read_len..]);
        if (read_len >= payload.len + 1) break;
    }
    try std.testing.expectEqual(payload.len + 1, read_len);
    try std.testing.expectEqualSlices(u8, &payload, buf[0..payload.len]);
    try std.testing.expectEqual(checksum.calcChecksum(&payload), buf[read_len - 1]);
}

test "pty: closing the master mid-frame loses the link and clears the buffer" {
    if (!cfg.pty_tests) return; // cross targets cannot emulate tty ioctls
    var pty = Pty{};
    try pty.open();
    defer pty.closeMaster();

    var opener = PtyOpener{ .pty = &pty };
    var time = clock.Fake{ .ms = 0 };
    var link = serial.Link.init(opener.opener(), time.source(), .{ .stall_ms = 1_000 });
    defer link.close();
    try std.testing.expect(link.ensureOpen());

    const frame_bytes = makeDataFrame(&[_]u8{0x11});
    try pty.writeMaster(frame_bytes[0..100]); // incomplete frame
    try std.testing.expect(link.poll() == null);
    try std.testing.expect(link.rx_len > 0);

    // Master gone: reads on the slave report end of file, so the link drops at
    // once and the half frame that was buffered is discarded.
    pty.closeMaster();
    try std.testing.expect(link.poll() == null);
    try std.testing.expect(!link.isOpen());
    try std.testing.expectEqual(@as(usize, 0), link.rx_len);
    try std.testing.expectEqual(@as(u64, 1), link.stats.link_losses);
    try std.testing.expectEqual(@as(u64, 1), link.stats.stale_frames);
    try std.testing.expectEqual(serial.LossReason.read_error, link.last_reason.?);

    // Nothing is connected any more, so every retry fails and the backoff grows
    // instead of the daemon spinning on open().
    for (0..4) |_| {
        time.advance(500);
        _ = link.poll();
    }
    try std.testing.expect(opener.opens >= 2);
    try std.testing.expect(link.reopenDelayMs() > 0);
}

test "pty: a silent device is closed by the stall timer" {
    if (!cfg.pty_tests) return; // cross targets cannot emulate tty ioctls
    var pty = Pty{};
    try pty.open();
    defer pty.closeMaster();

    var opener = PtyOpener{ .pty = &pty };
    var time = clock.Fake{ .ms = 0 };
    var link = serial.Link.init(opener.opener(), time.source(), .{ .stall_ms = 5_000 });
    defer link.close();
    try std.testing.expect(link.ensureOpen());

    // The adapter stays present but stops answering, exactly like a heat pump
    // that has lost its link to the indoor unit.
    for (0..2) |_| {
        time.advance(2_000);
        try std.testing.expect(link.poll() == null);
    }
    try std.testing.expect(link.isOpen());

    time.advance(1_001);
    _ = link.poll();
    try std.testing.expect(!link.isOpen());
    try std.testing.expectEqual(serial.LossReason.silent_port, link.last_reason.?);
}

test "pty: an I/O error on the slave loses the link immediately" {
    if (!cfg.pty_tests) return; // cross targets cannot emulate tty ioctls
    var pty = Pty{};
    try pty.open();
    defer pty.closeMaster();

    var opener = PtyOpener{ .pty = &pty };
    var time = clock.Fake{ .ms = 0 };
    var link = serial.Link.init(opener.opener(), time.source(), .{ .stall_ms = 30_000 });
    defer link.close();
    try std.testing.expect(link.ensureOpen());

    // Closing the slave descriptor under the link emulates the device node
    // disappearing: the next read gets EBADF/EIO rather than silence.
    if (link.transport) |t| t.close(t.ptr);
    try std.testing.expect(link.poll() == null);
    try std.testing.expect(!link.isOpen());
    try std.testing.expectEqual(@as(u64, 1), link.stats.link_losses);
    try std.testing.expectEqual(serial.LossReason.read_error, link.last_reason.?);
}

test "pty: termios keeps the raw byte stream intact" {
    if (!cfg.pty_tests) return; // cross targets cannot emulate tty ioctls
    var pty = Pty{};
    try pty.open();
    defer pty.closeMaster();

    var opener = PtyOpener{ .pty = &pty };
    var time = clock.Fake{ .ms = 0 };
    var link = serial.Link.init(opener.opener(), time.source(), .{});
    defer link.close();
    try std.testing.expect(link.ensureOpen());

    // Bytes that classic tty processing would mangle: CR, LF, break-looking
    // patterns, EOF/erase characters and the high range.
    const raw = [_]u8{ 0x00, 0x0A, 0x0D, 0x03, 0x1A, 0xFF, 0x7F, 0x80 };
    try pty.writeMaster(&raw);

    var collected: [16]u8 = undefined;
    var got: usize = 0;
    const t = link.transport.?;
    for (0..16) |_| {
        got += t.read(t.ptr, collected[got..]) catch 0;
        if (got >= raw.len) break;
    }
    try std.testing.expectEqual(raw.len, got);
    try std.testing.expectEqualSlices(u8, &raw, collected[0..got]);
}
