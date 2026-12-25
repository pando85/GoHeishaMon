/// Tests for the single-owner poll event loop.
///
/// The loop is driven by a fake monotonic clock and a scripted serial port, so
/// every deadline, backoff and ordering decision is checked without waiting for
/// real time. What the tests hold the loop to:
///
/// - availability semantics copied from Go's `serialAvailability`
///   (retained `offline` first, retained `online` after every valid reply);
/// - one query per poll interval, and `SleepAfterCommand` only after a command;
/// - a command survives an unopened port and is never replayed after an
///   ambiguous write;
/// - queue expiry driven by the loop's own clock sample;
/// - a full broker outbox defers telemetry instead of blocking the serial path;
/// - wait deadlines that respect the reopen backoff, the stall timer and the
///   broker's own schedule.

const std = @import("std");
const protocol = @import("protocol");
const loop = protocol.loop;
const serial = protocol.serial;
const clock = protocol.clock;
const telemetry = protocol.telemetry;
const topic_table = protocol.topics;
const frame = protocol.frame;
const checksum = protocol.checksum;
const commands = protocol.commands;
const queue = protocol.queue;

const testing = std.testing;
const STATUS_TOPIC = "panasonic_heat_pump/main/Status";

// ---------------------------------------------------------------------------
// Scripted serial port
// ---------------------------------------------------------------------------

const Port = struct {
    rx: [8192]u8 = undefined,
    rx_len: usize = 0,
    rx_pos: usize = 0,
    tx: [40000]u8 = undefined,
    tx_len: usize = 0,
    /// Byte counts the next writes are cut off at (0 = take the whole write).
    write_limits: [8]usize = [_]usize{0} ** 8,
    limit_len: usize = 0,
    limit_pos: usize = 0,
    opens: usize = 0,
    closes: usize = 0,
    flushes: usize = 0,
    refuse_open: bool = false,
    /// The reason a refused open reports, so the loop's log line can be tested with a
    /// name that is not the fallback.
    open_error: serial.OpenError = error.OpenFailed,
    /// What the transport says behind that reason.
    open_detail: []const u8 = "",
    fail_read: bool = false,
    /// Caps each read at this many bytes (0 = no cap). A real tty whose peer wrote a frame
    /// in pieces hands them over one byte at a time, which is the case that turns one
    /// corrupt frame into hundreds of separate reads.
    read_limit: usize = 0,

    fn reset(self: *Port) void {
        self.rx_len = 0;
        self.rx_pos = 0;
        self.tx_len = 0;
        self.limit_len = 0;
        self.limit_pos = 0;
        self.opens = 0;
        self.closes = 0;
        self.flushes = 0;
        self.refuse_open = false;
        self.open_error = error.OpenFailed;
        self.open_detail = "";
        self.fail_read = false;
        self.read_limit = 0;
    }

    fn feed(self: *Port, data: []const u8) void {
        // Recycle the buffer: bytes already handed to the link are gone.
        if (self.rx_pos + data.len > self.rx.len) {
            const rest = self.rx_len - self.rx_pos;
            std.mem.copyForwards(u8, self.rx[0..rest], self.rx[self.rx_pos..self.rx_len]);
            self.rx_len = rest;
            self.rx_pos = 0;
        }
        std.debug.assert(self.rx_len + data.len <= self.rx.len);
        @memcpy(self.rx[self.rx_len..][0..data.len], data);
        self.rx_len += data.len;
    }

    /// Complete command frames the heat pump was asked to run.
    fn frames_sent(self: *const Port) usize {
        return self.tx_len / commands.COMMAND_FRAME_LEN;
    }

    fn nthFrame(self: *const Port, i: usize) []const u8 {
        const start = i * commands.COMMAND_FRAME_LEN;
        return self.tx[start .. start + commands.COMMAND_FRAME_LEN];
    }

    /// Whether the wire ever carried these bytes (writes are concatenated).
    fn sawBytes(self: *const Port, want: []const u8) bool {
        return std.mem.indexOf(u8, self.tx[0..self.tx_len], want) != null;
    }

    /// How many times a byte value reached the wire.
    fn countByte(self: *const Port, b: u8) usize {
        return std.mem.count(u8, self.tx[0..self.tx_len], &.{b});
    }

    fn transport(self: *Port) serial.Transport {
        return .{
            .ptr = @ptrCast(self),
            .read = readFn,
            .write = writeFn,
            .flush = flushFn,
            .close = closeFn,
        };
    }

    fn opener(self: *Port) serial.Opener {
        return .{ .ptr = @ptrCast(self), .open = openFn, .detail = detailFn };
    }

    /// Stands in for `serial_posix.Detail`: the syscall's own words beside the cause.
    fn detailFn(ptr: *anyopaque) []const u8 {
        const self: *Port = @ptrCast(@alignCast(ptr));
        return self.open_detail;
    }

    fn openFn(ptr: *anyopaque) serial.OpenError!serial.Transport {
        const self: *Port = @ptrCast(@alignCast(ptr));
        self.opens += 1;
        if (self.refuse_open) return self.open_error;
        return self.transport();
    }

    fn readFn(ptr: *anyopaque, buf: []u8) serial.ReadError!usize {
        const self: *Port = @ptrCast(@alignCast(ptr));
        if (self.fail_read) return serial.ReadError.Io;
        if (self.rx_pos >= self.rx_len) return serial.ReadError.WouldBlock;
        var n = @min(buf.len, self.rx_len - self.rx_pos);
        if (self.read_limit != 0) n = @min(n, self.read_limit);
        @memcpy(buf[0..n], self.rx[self.rx_pos..][0..n]);
        self.rx_pos += n;
        return n;
    }

    fn writeFn(ptr: *anyopaque, data: []const u8) serial.WriteError!usize {
        const self: *Port = @ptrCast(@alignCast(ptr));
        var n = data.len;
        if (self.limit_pos < self.limit_len) {
            const limit = self.limit_pos;
            self.limit_pos += 1;
            if (self.write_limits[limit] != 0) n = @min(n, self.write_limits[limit]);
        }
        std.debug.assert(self.tx_len + n <= self.tx.len);
        @memcpy(self.tx[self.tx_len..][0..n], data[0..n]);
        self.tx_len += n;
        return n;
    }

    fn flushFn(ptr: *anyopaque) void {
        const self: *Port = @ptrCast(@alignCast(ptr));
        self.flushes += 1;
    }

    fn closeFn(ptr: *anyopaque) void {
        const self: *Port = @ptrCast(@alignCast(ptr));
        self.closes += 1;
    }
};

/// A write command (Go's 110-byte `0xf1` payload) carrying a marker byte.
fn commandPayload(marker: u8) [commands.COMMAND_PAYLOAD_LEN]u8 {
    var c = [_]u8{0} ** commands.COMMAND_PAYLOAD_LEN;
    c[0] = 0xf1;
    c[1] = 0x6c;
    c[2] = 0x01;
    c[3] = 0x10;
    c[4] = marker;
    return c;
}

/// A 203-byte data frame whose payload is filled with `fill`. Byte 0xC7 is
/// cleared, as on a pump without the extra data block, so the fill does not
/// change what the loop sends.
fn dataFrame(fill: u8) [frame.DATA_MESSAGE_LENGTH]u8 {
    var f: [frame.DATA_MESSAGE_LENGTH]u8 = undefined;
    @memset(&f, fill);
    f[0] = frame.SYNC_BYTE;
    f[1] = frame.DATA_MESSAGE_LENGTH - 3;
    f[2] = 0x01;
    f[3] = 0x10;
    f[frame.EXTRA_FLAG_INDEX] = 0;
    f[f.len - 1] = checksum.calcChecksum(f[0 .. f.len - 1]);
    return f;
}

/// A real data frame, captured from a WH-ADC0309J3E5C (J series, All-In-One) on
/// 2026-12-19 while idle. Byte 0xC7 is 2: this pump has no extra data block.
const REAL_J_SERIES_FRAME_HEX =
    "71c801105655614900650002000000000000000059151155961555556a1a000000000000" ++
    "0000a18f9c8ab271719f9900000000000000000000008085158a8585d07b781f7e1f1f79" ++
    "798d8da1a37b8f9ca37b8fa385808f8a949e8a8a949e85998f023d7cc10b7e7c157c7e00" ++
    "000055555521a915550519126a010000000000000042d40b837142d20b72669700b0889d" ++
    "973232a19c323232a1a19d958f9687808b808c31010101000022000101010179790101c1" ++
    "2a00a21d002000000100000a010101010101010200004f";

fn realFrame() [frame.DATA_MESSAGE_LENGTH]u8 {
    var f: [frame.DATA_MESSAGE_LENGTH]u8 = undefined;
    _ = std.fmt.hexToBytes(&f, REAL_J_SERIES_FRAME_HEX) catch unreachable;
    return f;
}

/// The same frame as a K/L series pump would send it: byte 0xC7 = 3.
fn advertisingFrame() [frame.DATA_MESSAGE_LENGTH]u8 {
    var f = realFrame();
    f[frame.EXTRA_FLAG_INDEX] = frame.EXTRA_FLAG_MIN;
    f[f.len - 1] = checksum.calcChecksum(f[0 .. f.len - 1]);
    return f;
}

/// HeishaMon's documented extra data block (ProtocolByteDecrypt-extra.md).
fn extraFrame() [frame.DATA_MESSAGE_LENGTH]u8 {
    var f = [_]u8{0} ** frame.DATA_MESSAGE_LENGTH;
    const head = [_]u8{
        0x71, 0xC8, 0x01, 0x21, 0x8A, 0xEA, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x30, 0x03, 0x01, 0x00, 0x01, 0x00, 0x48, 0x07, 0x01, 0x00,
        0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x01, 0x00,
    };
    @memcpy(f[0..head.len], &head);
    f[f.len - 1] = 0xA3;
    return f;
}

/// A 20-byte optional frame.
fn optionalFrame() [frame.OPTIONAL_MESSAGE_LENGTH]u8 {
    var f: [frame.OPTIONAL_MESSAGE_LENGTH]u8 = undefined;
    @memset(&f, 0);
    f[0] = frame.SYNC_BYTE;
    f[1] = frame.OPTIONAL_MESSAGE_LENGTH - 3;
    f[2] = 0x01;
    f[3] = 0x50;
    f[f.len - 1] = checksum.calcChecksum(f[0 .. f.len - 1]);
    return f;
}

// ---------------------------------------------------------------------------
// Harness
// ---------------------------------------------------------------------------

const Sent = struct {
    topic: [telemetry.MAX_TOPIC_LEN]u8 = undefined,
    topic_len: u16 = 0,
    value: [64]u8 = undefined,
    value_len: u8 = 0,
    qos: u8 = 0,
    retained: bool = false,

    fn topicStr(self: *const Sent) []const u8 {
        return self.topic[0..self.topic_len];
    }
    fn valueStr(self: *const Sent) []const u8 {
        return self.value[0..self.value_len];
    }
};

const H = struct {
    time: clock.Fake = .{ .ms = 1_000_000 },
    port: Port = .{},
    link: serial.Link = undefined,
    lp: loop.Loop = undefined,

    msgs: [1024]Sent = undefined,
    msg_len: usize = 0,
    /// Messages the outbox takes before it starts refusing.
    capacity: usize = std.math.maxInt(usize),
    /// Absolute time the broker asks to be woken at.
    broker_wake: i64 = std.math.maxInt(i64),
    /// Stop the loop's `run` when a wait would reach this time.
    stop_at: i64 = std.math.maxInt(i64),

    logs: [64][256]u8 = undefined,
    log_lens: [64]u16 = [_]u16{0} ** 64,
    log_count: usize = 0,
    waits: [64]i64 = [_]i64{0} ** 64,
    wait_count: usize = 0,
    ticks: usize = 0,

    fn initWith(self: *H, timings: loop.Timings, topics: telemetry.Options) void {
        self.initExtra(timings, topics, true);
    }

    fn initExtra(self: *H, timings: loop.Timings, topics: telemetry.Options, extra_block: bool) void {
        self.* = .{ .time = .{ .ms = 1_000_000 } };
        self.link = serial.Link.init(self.port.opener(), self.time.source(), .{ .stall_ms = 30_000 });
        self.lp = loop.Loop.init(.{
            .link = &self.link,
            .io = self.io(),
            .time = self.time.source(),
            .timings = timings,
            .topics = topics,
            .extra_block = extra_block,
        });
    }

    fn io(self: *H) loop.Io {
        return .{
            .ptr = @ptrCast(self),
            .publish = ioPublish,
            .tick = ioTick,
            .next_deadline = ioNextDeadline,
            .wait = ioWait,
            .log = ioLog,
        };
    }

    fn ioPublish(ptr: *anyopaque, msg: loop.Message) bool {
        const self: *H = @ptrCast(@alignCast(ptr));
        if (self.msg_len >= self.capacity or self.msg_len >= self.msgs.len) return false;
        var st: Sent = .{};
        std.debug.assert(msg.topic.len <= st.topic.len);
        std.debug.assert(msg.value.len <= st.value.len);
        @memcpy(st.topic[0..msg.topic.len], msg.topic);
        st.topic_len = @intCast(msg.topic.len);
        @memcpy(st.value[0..msg.value.len], msg.value);
        st.value_len = @intCast(msg.value.len);
        st.qos = msg.qos;
        st.retained = msg.retained;
        self.msgs[self.msg_len] = st;
        self.msg_len += 1;
        return true;
    }

    fn ioTick(ptr: *anyopaque, _: i64) void {
        const self: *H = @ptrCast(@alignCast(ptr));
        self.ticks += 1;
    }

    fn ioNextDeadline(ptr: *anyopaque, _: i64) i64 {
        const self: *H = @ptrCast(@alignCast(ptr));
        return self.broker_wake;
    }

    fn ioWait(ptr: *anyopaque, wake_ms: i64) void {
        const self: *H = @ptrCast(@alignCast(ptr));
        std.debug.assert(self.wait_count < self.waits.len);
        self.waits[self.wait_count] = wake_ms;
        self.wait_count += 1;
        if (wake_ms >= self.stop_at) {
            self.lp.should_stop = true;
            return;
        }
        if (wake_ms > self.time.ms) self.time.advance(wake_ms - self.time.ms);
    }

    fn ioLog(ptr: *anyopaque, _: loop.Level, msg: []const u8) void {
        const self: *H = @ptrCast(@alignCast(ptr));
        if (self.log_count >= self.logs.len) return;
        const i = self.log_count;
        const n = @min(msg.len, self.logs[i].len);
        @memcpy(self.logs[i][0..n], msg[0..n]);
        self.log_lens[i] = @intCast(n);
        self.log_count += 1;
    }

    /// Advances the clock and runs one iteration.
    fn advance(self: *H, delta_ms: i64) i64 {
        self.time.advance(delta_ms);
        return self.lp.step();
    }

    fn logged(self: *const H, want: []const u8) bool {
        for (0..self.log_count) |i| {
            if (std.mem.eql(u8, self.logs[i][0..self.log_lens[i]], want)) return true;
        }
        return false;
    }

    fn containing(self: *const H, needle: []const u8) bool {
        for (0..self.log_count) |i| {
            if (std.mem.indexOf(u8, self.logs[i][0..self.log_lens[i]], needle) != null) return true;
        }
        return false;
    }

    fn on(self: *const H, topic: []const u8) usize {
        var n: usize = 0;
        for (0..self.msg_len) |i| {
            if (std.mem.eql(u8, self.msgs[i].topicStr(), topic)) n += 1;
        }
        return n;
    }

    fn telemetryCount(self: *const H) usize {
        return self.msg_len - self.on(STATUS_TOPIC);
    }

    fn lastOn(self: *const H, topic: []const u8) ?Sent {
        var found: ?Sent = null;
        for (0..self.msg_len) |i| {
            if (std.mem.eql(u8, self.msgs[i].topicStr(), topic)) found = self.msgs[i];
        }
        return found;
    }
};

/// One static harness: the arrays in it are far too large for the stack, and the
/// tests never run concurrently.
var harness: H = .{ .time = .{ .ms = 1_000_000 } };

fn harnessFor(timings: loop.Timings) !*H {
    harness.initWith(timings, .{ .topic_base = "panasonic_heat_pump/main" });
    return &harness;
}

// ---------------------------------------------------------------------------
// Availability
// ---------------------------------------------------------------------------

test "the first iteration says offline, a valid frame says online" {
    var h = try harnessFor(.{ .poll_ms = 1_000 });
    _ = h.lp.step();

    try testing.expectEqual(@as(usize, 1), h.on(STATUS_TOPIC));
    var last = h.lastOn(STATUS_TOPIC).?;
    try testing.expectEqualStrings("offline", last.valueStr());
    try testing.expectEqual(@as(u8, 1), last.qos);
    try testing.expect(last.retained);
    try testing.expectEqual(@as(u64, 1), h.lp.stats.status_offline);
    try testing.expect(!h.lp.online);

    // A 203-byte reply proves the link.
    h.port.feed(&dataFrame(0x00));
    _ = h.advance(1_000);
    last = h.lastOn(STATUS_TOPIC).?;
    try testing.expectEqualStrings("online", last.valueStr());
    try testing.expectEqual(@as(u8, 1), last.qos);
    try testing.expect(last.retained);
    try testing.expect(h.lp.online);
    try testing.expectEqual(@as(u64, 1), h.lp.stats.status_online);
}

test "every valid frame re-publishes online, so a broker restart repairs it" {
    var h = try harnessFor(.{ .poll_ms = 1_000 });
    _ = h.lp.step();
    const f = dataFrame(0x20);
    for (0..3) |_| {
        h.port.feed(&f);
        _ = h.advance(1_000);
    }
    try testing.expectEqual(@as(usize, 4), h.on(STATUS_TOPIC));
    try testing.expectEqual(@as(u64, 3), h.lp.stats.status_online);
}

test "losing the link publishes offline once, not per reopen attempt" {
    var h = try harnessFor(.{ .poll_ms = 1_000 });
    _ = h.lp.step();
    h.port.feed(&dataFrame(0x21));
    _ = h.advance(1_000);
    try testing.expectEqual(@as(usize, 2), h.on(STATUS_TOPIC)); // offline, online
    try testing.expect(h.lp.online);

    // The device disappears: reads fail, which ends the link.
    h.port.fail_read = true;
    _ = h.advance(1_000);
    h.port.fail_read = false;
    try testing.expectEqual(@as(usize, 3), h.on(STATUS_TOPIC));
    try testing.expectEqual(@as(u64, 2), h.lp.stats.status_offline);
    try testing.expectEqual(@as(u64, 1), h.link.stats.link_losses);
    // A failed read is a definite loss, so the next open is attempted right
    // away rather than after the backoff, exactly like Go's `Open` on demand.
    try testing.expect(h.link.isOpen());

    // While the port stays unreachable, the backoff and the polls change nothing.
    h.port.refuse_open = true;
    for (0..4) |_| _ = h.advance(4_000);
    _ = h.advance(1_000);
    try testing.expectEqual(@as(usize, 3), h.on(STATUS_TOPIC));
    try testing.expectEqual(@as(u64, 1), h.link.stats.link_losses);
}

test "a refused offline status is retried until the broker takes it" {
    var h = try harnessFor(.{ .poll_ms = 1_000 });
    _ = h.lp.step();
    h.port.feed(&dataFrame(0x22));
    _ = h.advance(1_000);

    // Outbox full: the loss transition cannot get through.
    h.capacity = h.msg_len;
    h.port.fail_read = true;
    _ = h.advance(1_000);
    h.port.fail_read = false;
    try testing.expect(h.lp.offline_pending);
    try testing.expectEqual(@as(u64, 1), h.lp.stats.status_offline);

    // The retry lands once the broker has room again.
    h.capacity = std.math.maxInt(usize);
    _ = h.advance(loop.STATUS_RETRY_MS);
    try testing.expect(!h.lp.offline_pending);
    const last = h.lastOn(STATUS_TOPIC).?;
    try testing.expectEqualStrings("offline", last.valueStr());
    try testing.expectEqual(@as(u64, 2), h.lp.stats.status_offline);
}

test "an offline announcement refused at boot is retried" {
    var h = try harnessFor(.{ .poll_ms = 1_000 });
    h.capacity = 0; // the broker cannot be reached yet
    _ = h.lp.step();
    try testing.expect(h.lp.offline_pending);
    try testing.expectEqual(@as(usize, 0), h.msg_len);

    h.capacity = std.math.maxInt(usize);
    _ = h.advance(loop.STATUS_RETRY_MS);
    try testing.expect(!h.lp.offline_pending);
    const last = h.lastOn(STATUS_TOPIC).?;
    try testing.expectEqualStrings("offline", last.valueStr());
    try testing.expectEqual(@as(u64, 1), h.lp.stats.status_offline);
}

// ---------------------------------------------------------------------------
// Polling and commands
// ---------------------------------------------------------------------------

test "the query goes out once per poll interval" {
    var h = try harnessFor(.{ .poll_ms = 5_000 });
    _ = h.lp.step();
    try testing.expectEqual(@as(usize, 1), h.port.frames_sent());
    try testing.expectEqual(@as(u64, 1), h.lp.stats.polls);
    try testing.expectEqualStrings(&commands.PERIODIC_QUERY, h.port.nthFrame(0)[0..110]);

    // Nothing before the deadline.
    _ = h.advance(4_000);
    try testing.expectEqual(@as(usize, 1), h.port.frames_sent());

    _ = h.advance(1_000);
    try testing.expectEqual(@as(usize, 2), h.port.frames_sent());
}

test "a queued command replaces the query and adds the post-command pause" {
    const cmd = commandPayload(0x2a);
    var h = try harnessFor(.{ .poll_ms = 1_000, .sleep_after_command_ms = 2_000 });
    _ = h.lp.step(); // the query
    h.lp.queueCommand(&cmd);

    // Go waits ReadInterval *and* SleepAfterCommand after a command attempt.
    _ = h.advance(1_000);
    try testing.expectEqual(@as(usize, 2), h.port.frames_sent());
    try testing.expect(h.port.sawBytes(&cmd));
    try testing.expectEqual(@as(u64, 1), h.lp.stats.commands_sent);
    try testing.expectEqual(@as(u64, 1), h.lp.stats.polls);
    try testing.expectEqual(@as(usize, 0), h.lp.commands.len());
    try testing.expect(h.containing("sent queued command"));

    _ = h.advance(2_000);
    try testing.expectEqual(@as(usize, 2), h.port.frames_sent());
    _ = h.advance(1_000);
    try testing.expectEqual(@as(usize, 3), h.port.frames_sent());
}

test "a command stays queued while the port is down and costs no pause" {
    const cmd = commandPayload(0x2b);
    var h = try harnessFor(.{ .poll_ms = 1_000, .sleep_after_command_ms = 5_000 });
    h.port.refuse_open = true;
    _ = h.lp.step();
    h.lp.queueCommand(&cmd);
    try testing.expect(!h.link.isOpen());

    _ = h.advance(1_000);
    try testing.expectEqual(@as(usize, 1), h.lp.commands.len());
    try testing.expectEqual(@as(u64, 0), h.lp.stats.commands_sent);

    // The port comes back; the command goes out a poll interval later, not
    // after the five-second pause, because the pause only applies to attempts.
    h.port.refuse_open = false;
    // The failed opens armed the reopen backoff (1 s, then 2 s), so the port
    // comes back no earlier than three seconds after it went away.
    _ = h.advance(2_000);
    try testing.expectEqual(@as(usize, 0), h.lp.commands.len());
    try testing.expectEqual(@as(u64, 1), h.lp.stats.commands_sent);
    try testing.expectEqual(@as(u64, 0), h.lp.stats.commands_lost);
    try testing.expect(h.port.sawBytes(&cmd));
}

test "a port that will not reopen names the reason, once per attempt" {
    var h = try harnessFor(.{ .poll_ms = 1_000 });
    h.port.refuse_open = true;
    h.port.open_error = error.NoDevice;
    h.port.open_detail = "open:NXIO";

    _ = h.lp.step();
    try testing.expect(h.logged("serial reopen failed: NoDevice open:NXIO"));
    // The pending flag is consumed with the line, so the rate of lines is the rate of
    // attempts, which the reopen backoff decides: a USB adapter that was pulled out
    // produces one line at 1 s, one at 3 s, one at 7 s, then one every 30 s. A loop that
    // logged every step would print a thousand lines a minute about the same event.
    try testing.expect(!h.link.open_fail_pending);

    // Inside the backoff window there is no attempt, and therefore no line.
    const logged_before = h.log_count;
    _ = h.advance(500);
    try testing.expectEqual(logged_before, h.log_count);

    // An open that works clears the reason, so a later failure reports its own.
    h.port.refuse_open = false;
    _ = h.advance(1_000);
    try testing.expectEqual(@as(?serial.OpenError, null), h.link.last_open_error);
    try testing.expectEqual(@as(u64, 1), h.link.stats.open_failures);
    try testing.expect(h.logged("serial port open"));
}

test "an ambiguous write consumes the command and it is never replayed" {
    const cmd = commandPayload(0x7f); // the marker may reach the wire at most once

    var h = try harnessFor(.{ .poll_ms = 1_000 });
    _ = h.lp.step();
    // The first write takes 5 of the 110 payload bytes: delivery is ambiguous.
    h.port.write_limits[0] = 5;
    h.port.limit_len = 1;
    h.lp.queueCommand(&cmd);

    _ = h.advance(1_000);
    try testing.expectEqual(@as(u64, 1), h.lp.stats.commands_lost);
    try testing.expectEqual(@as(usize, 0), h.lp.commands.len());
    try testing.expect(!h.link.isOpen());
    try testing.expect(h.containing("failed to send command"));
    try testing.expectEqual(@as(usize, 1), h.port.countByte(0x7f)); // the partial write

    // The link comes back and keeps polling. The half-written command must not
    // appear on the wire a second time.
    for (0..6) |_| _ = h.advance(1_000);
    try testing.expect(h.link.isOpen());
    try testing.expect(h.port.frames_sent() > 1); // polling continued
    try testing.expectEqual(@as(usize, 1), h.port.countByte(0x7f)); // never replayed
}

test "queued commands expire on the loop clock" {
    const cmd = commandPayload(0x2c);
    var h = try harnessFor(.{ .poll_ms = 1_000 });
    _ = h.lp.step();
    h.lp.queueCommand(&cmd);
    try testing.expectEqual(@as(usize, 1), h.lp.commands.len());

    // Go's TTL is 120 s: an hour-old heating request must never be replayed.
    _ = h.advance(queue.COMMAND_TTL_MS + 1);
    try testing.expectEqual(@as(usize, 0), h.lp.commands.len());
    try testing.expect(!h.port.sawBytes(&cmd));
    try testing.expectEqual(@as(u64, 0), h.lp.stats.commands_sent);
}

test "a full command queue rejects the newest command and says so" {
    var h = try harnessFor(.{ .poll_ms = 1_000 });
    var cmd = commandPayload(0x01);
    for (0..queue.MAX_QUEUED_COMMANDS) |_| {
        h.lp.queueCommand(&cmd);
        cmd[4] +%= 1;
    }
    try testing.expect(h.lp.commands.isFull());
    h.lp.queueCommand(&cmd);
    try testing.expectEqual(@as(u64, 1), h.lp.stats.commands_rejected);
    try testing.expect(h.containing("command queue full"));

    // An empty command is ignored silently, as Go's queueCommand does.
    h.lp.queueCommand(&.{});
    try testing.expectEqual(@as(u64, 1), h.lp.stats.commands_rejected);
}

// ---------------------------------------------------------------------------
// Telemetry and backpressure
// ---------------------------------------------------------------------------

test "telemetry changes publish once, identical frames are silent" {
    var h = try harnessFor(.{ .poll_ms = 1_000 });
    const f = dataFrame(0x30);
    h.port.feed(&f);
    _ = h.lp.step();
    try testing.expectEqual(@as(u64, 1), h.lp.stats.data_frames);
    try testing.expect(h.msg_len > topic_table.NUMBER_OF_TOPICS); // 95 topics plus the availability messages
    const after_first = h.msg_len;
    try testing.expectEqual(@as(u64, topic_table.NUMBER_OF_TOPICS), h.lp.cache.published);

    h.port.feed(&f);
    _ = h.advance(1_000);
    // Only the retained status message repeats; no telemetry topic does.
    try testing.expectEqual(@as(usize, 1), h.msg_len - after_first);
    try testing.expectEqual(@as(u64, topic_table.NUMBER_OF_TOPICS), h.lp.cache.published);
}

test "a full outbox defers telemetry without stopping the poll" {
    var h = try harnessFor(.{ .poll_ms = 1_000 });
    const f = dataFrame(0x40);

    // Broker unreachable: nothing can be queued, yet the poll must continue.
    h.capacity = 0;
    h.port.feed(&f);
    _ = h.lp.step();
    try testing.expectEqual(@as(usize, 0), h.msg_len);
    try testing.expectEqual(@as(usize, 1), h.port.frames_sent());
    try testing.expectEqual(@as(u64, 0), h.lp.cache.published);

    for (0..4) |_| {
        h.port.feed(&f);
        _ = h.advance(1_000);
    }
    try testing.expectEqual(@as(usize, 5), h.port.frames_sent());
    try testing.expectEqual(@as(u64, 5), h.lp.stats.polls);
    try testing.expectEqual(@as(u64, 5), h.lp.stats.telemetry_deferred);
    try testing.expect(h.containing("serial port open"));

    // The broker recovers: the value it never saw is published now.
    h.capacity = std.math.maxInt(usize);
    h.port.feed(&f);
    _ = h.advance(1_000);
    try testing.expect(h.msg_len > topic_table.NUMBER_OF_TOPICS);
    try testing.expectEqual(@as(u64, topic_table.NUMBER_OF_TOPICS), h.lp.cache.published);
}

test "at most MAX_FRAMES_PER_STEP frames are decoded in one iteration" {
    var h = try harnessFor(.{ .poll_ms = 10_000 });
    const f = dataFrame(0x50);
    for (0..8) |_| h.port.feed(&f);
    _ = h.lp.step();
    try testing.expectEqual(loop.MAX_FRAMES_PER_STEP, h.lp.stats.data_frames);
}

test "bytes discarded while resynchronising do not cost the reply behind them" {
    // This is the state after a link loss: the buffer holds a burst of bytes that are
    // not a frame, and the pump's next reply follows them. Go's reader is called every
    // 10 ms, so it clears that backlog in about two seconds regardless of how many frames
    // it contains. A loop that counts rejects against the frame budget does it one frame
    // per poll interval instead — and a frame whose payload repeats a byte equal to the
    // sync marker produces one reject per payload byte, which is 202 of them.
    var h = try harnessFor(.{ .poll_ms = 1_000 });
    _ = h.lp.step();

    // 0x33 has no sync byte in it, so all of it is discarded byte by byte. One byte per
    // read, which is what a tty whose peer wrote in pieces looks like.
    const junk = [_]u8{0x33} ** 300;
    h.port.feed(&junk);
    h.port.feed(&dataFrame(0x07));
    h.port.read_limit = 1;

    _ = h.advance(1_000);
    try testing.expectEqual(@as(u64, 1), h.lp.stats.data_frames);
    // Every junk byte left the buffer and the frame after it was taken whole: 300 + 203.
    try testing.expectEqual(@as(u64, 503), h.link.work);
    // Nothing left: the drain ran to the end of the buffer in this one iteration.
    try testing.expectEqual(@as(usize, 0), h.link.rx_len);
}

test "a bad checksum does not starve the good frame queued behind it" {
    var h = try harnessFor(.{ .poll_ms = 1_000 });
    _ = h.lp.step();

    // One corrupt frame, then a good one, arriving a byte at a time. The corrupt frame
    // costs 202 discards — the sync byte, then every 0x71-looking byte the parser has to
    // rule out one at a time — before it can reach the good header. This is the state the
    // integration harness creates with `garble`, and at one byte per poll interval the
    // pump's next reply would be 202 seconds away.
    var bad = dataFrame(0x05);
    bad[bad.len - 1] ^= 0xFF;
    h.port.feed(&bad);
    h.port.feed(&dataFrame(0x06));
    h.port.read_limit = 1;

    _ = h.advance(1_000);
    try testing.expect(h.link.stats.checksum_errors >= 1);
    try testing.expectEqual(@as(u64, 1), h.lp.stats.data_frames);
}

test "the drain is bounded even when nothing it finds is a packet" {
    // `MAX_WORK_PER_STEP` exists for this: a corrupt serial line must not keep the loop
    // from sleeping, so one iteration clears a bounded amount of the buffer and the rest
    // waits for the next one.
    var h = try harnessFor(.{ .poll_ms = 1_000 });
    _ = h.lp.step();
    const junk = [_]u8{0x44} ** 1_400;
    h.port.feed(&junk);
    h.port.read_limit = 1;

    _ = h.advance(1_000);
    try testing.expectEqual(@as(u64, loop.MAX_WORK_PER_STEP), h.link.work);
    try testing.expectEqual(@as(u64, 0), h.lp.stats.data_frames);
    // The remainder is not lost: the next iteration takes it, and the poll after that is
    // back to normal work.
    _ = h.advance(1_000);
    try testing.expectEqual(@as(u64, 1_400), h.link.work);
    try testing.expectEqual(@as(usize, 0), h.link.rx_len);
}

test "optional frames are counted and not decoded" {
    var h = try harnessFor(.{ .poll_ms = 1_000 });
    h.port.feed(&optionalFrame());
    _ = h.lp.step();
    try testing.expectEqual(@as(u64, 1), h.lp.stats.optional_frames);
    try testing.expectEqual(@as(u64, 0), h.lp.stats.data_frames);
    try testing.expectEqual(@as(usize, 1), h.msg_len); // the status message only
}

test "ForceRefreshTime republishes every topic" {
    var h = try harnessFor(.{ .poll_ms = 1_000, .refresh_ms = 5_000 });
    const f = dataFrame(0x60);
    h.port.feed(&f);
    _ = h.lp.step();
    const first = h.telemetryCount();
    try testing.expectEqual(@as(usize, topic_table.NUMBER_OF_TOPICS), first);

    for (0..4) |_| {
        h.port.feed(&f);
        _ = h.advance(1_000);
    }
    // Only the retained status message repeats; no value changes.
    try testing.expectEqual(first, h.telemetryCount());
    try testing.expectEqual(@as(u64, 0), h.lp.stats.cache_refreshes);

    h.port.feed(&f);
    _ = h.advance(1_000); // the refresh deadline
    try testing.expectEqual(@as(u64, 1), h.lp.stats.cache_refreshes);
    try testing.expectEqual(@as(usize, 2 * topic_table.NUMBER_OF_TOPICS), h.telemetryCount());
    try testing.expect(h.containing("force refresh"));
}

// ---------------------------------------------------------------------------
// Deadlines
// ---------------------------------------------------------------------------

test "the wait never outlives the stall timer" {
    var h = try harnessFor(.{ .poll_ms = 20_000 });
    h.link.opts.stall_ms = 5_000;
    const now = h.lp.step();
    try testing.expectEqual(@as(usize, 1), h.port.frames_sent());
    // The port opened at `now`, so silence for 5 s ends the link: the loop must
    // be awake by then to notice.
    try testing.expectEqual(now + 5_000, h.lp.deadline(now));
}

/// Plays `bytes` onto the line one at a time, `byte_us` apart, and runs the loop the way
/// the process does: it sleeps to its deadline, and an arriving byte ends that sleep only
/// while the port is among the polled descriptors.
const Wire = struct {
    steps: usize = 0,
    /// Time the last byte was on the line, and time the loop had handled everything.
    sent_ms: i64 = 0,

    fn play(self: *Wire, h: *H, bytes: []const u8, byte_us: i64) !void {
        const start = h.time.ms;
        var fed: usize = 0;
        self.sent_ms = start + @divFloor(@as(i64, @intCast(bytes.len)) * byte_us + 999, 1_000);
        while (true) {
            const now = h.lp.step();
            self.steps += 1;
            if (fed == bytes.len and h.link.quietUntil(now) == null) return;
            var wake = h.lp.deadline(now);
            if (fed < bytes.len and h.link.quietUntil(now) == null) {
                const next = start + @divFloor(@as(i64, @intCast(fed + 1)) * byte_us + 999, 1_000);
                wake = @min(wake, next);
            }
            // Every wait ends, and none of them is empty.
            try testing.expect(wake > now);
            h.time.advance(wake - now);
            const due: usize = @intCast(@divFloor((h.time.ms - start) * 1_000, byte_us));
            const upto = @min(due, bytes.len);
            h.port.feed(bytes[fed..upto]);
            fed = upto;
        }
    }
};

test "a reply that comes in byte by byte costs a few steps, not one per byte" {
    var h = try harnessFor(.{ .poll_ms = 20_000 });
    _ = h.lp.step();
    for ([_][]const u8{ &dataFrame(1), &optionalFrame() }) |f| {
        var w: Wire = .{};
        const frames = h.link.stats.good_reads;
        try w.play(h, f, serial.BYTE_US);
        try testing.expectEqual(frames + 1, h.link.stats.good_reads);
        try testing.expect(w.steps <= 6);
        try testing.expect(h.time.ms - w.sent_ms <= serial.COALESCE_SLACK_MS + 1);
    }
}

test "a line slower than the predicted speed converges on the end of the frame" {
    var h = try harnessFor(.{ .poll_ms = 20_000 });
    _ = h.lp.step();
    var w: Wire = .{};
    try w.play(h, &dataFrame(1), 3 * serial.BYTE_US);
    try testing.expectEqual(@as(u64, 1), h.link.stats.good_reads);
    try testing.expect(w.steps <= 24);
    try testing.expect(h.time.ms - w.sent_ms <= 6);
}

test "noise and a damaged length do not wake the loop per byte or lose the next reply" {
    var h = try harnessFor(.{ .poll_ms = 20_000 });
    _ = h.lp.step();
    var noise = [_]u8{0x55} ** 1_000;
    var w: Wire = .{};
    try w.play(h, &noise, serial.BYTE_US);
    try testing.expect(w.steps <= 60); // 1.15 s of it

    // The length byte says 258: the reader holds on for bytes of the next reply, then
    // finds that reply behind the bad candidate.
    var bad = dataFrame(1);
    bad[1] = 0xFF;
    w = .{};
    try w.play(h, &bad, serial.BYTE_US);
    try testing.expectEqual(@as(u64, 0), h.link.stats.good_reads);
    try testing.expect(w.steps <= 6);
    w = .{};
    try w.play(h, &dataFrame(2), serial.BYTE_US);
    try testing.expectEqual(@as(u64, 1), h.link.stats.good_reads);
    try testing.expect(w.steps <= 8);
}

test "a frame on the wire does not put off a deadline that is due first" {
    var h = try harnessFor(.{ .poll_ms = 20_000 });
    _ = h.lp.step();
    h.port.feed(dataFrame(1)[0..4]);
    const now = h.advance(1);
    try testing.expectEqual(h.link.quietUntil(now).?, h.lp.deadline(now));
    h.broker_wake = now + 10;
    try testing.expectEqual(now + 10, h.lp.deadline(now));
    h.link.opts.stall_ms = 5;
    try testing.expectEqual(now + 5, h.lp.deadline(now));
}

test "the wait honours the reopen backoff while the port is down" {
    var h = try harnessFor(.{ .poll_ms = 20_000 });
    h.port.refuse_open = true;
    const now = h.lp.step();
    // First failure waits a second, the next two, then four.
    try testing.expectEqual(now + 1_000, h.lp.deadline(now));

    _ = h.advance(1_000);
    try testing.expectEqual(h.time.ms + 2_000, h.lp.deadline(h.time.ms));

    _ = h.advance(2_000);
    try testing.expectEqual(h.time.ms + 4_000, h.lp.deadline(h.time.ms));
}

test "the wait is cut short by a broker deadline" {
    var h = try harnessFor(.{ .poll_ms = 20_000 });
    h.broker_wake = h.time.ms + 250;
    const now = h.lp.step();
    try testing.expectEqual(h.broker_wake, h.lp.deadline(now));
}

test "run waits between iterations and stops on request" {
    var h = try harnessFor(.{ .poll_ms = 1_000 });
    h.stop_at = h.time.ms + 3_000;
    h.lp.run();
    try testing.expectEqual(@as(usize, 3), h.port.frames_sent());
    try testing.expectEqual(@as(usize, 3), h.wait_count);
    // The recorded waits are deadlines, not fixed sleeps, and the third one is
    // where the loop was asked to stop.
    try testing.expectEqual(h.time.ms + 1_000, h.waits[2]);
}

test "the broker is ticked once per iteration, after the serial work" {
    var h = try harnessFor(.{ .poll_ms = 1_000 });
    _ = h.lp.step();
    try testing.expectEqual(@as(usize, 1), h.ticks);
    _ = h.advance(1_000);
    try testing.expectEqual(@as(usize, 2), h.ticks);
    try testing.expectEqual(@as(usize, 2), h.port.frames_sent());
}

// ---------------------------------------------------------------------------
// Extra data block (CE-033)
// ---------------------------------------------------------------------------

/// The type byte of every query written so far, in order.
fn queryTypes(h: *const H, out: []u8) []const u8 {
    const n = h.port.frames_sent();
    for (0..n) |i| out[i] = h.port.nthFrame(i)[3];
    return out[0..n];
}

test "the real J-series frame decodes and the pump is never asked for the extra block" {
    var h = try harnessFor(.{ .poll_ms = 1_000 });
    const f = realFrame();
    try testing.expectEqual(f[f.len - 1], checksum.calcChecksum(f[0 .. f.len - 1]));
    _ = h.lp.step();
    for (0..20) |_| {
        h.port.feed(&f);
        _ = h.advance(1_000);
    }
    try testing.expectEqual(@as(u64, 20), h.lp.stats.data_frames);
    try testing.expect(!h.lp.extra_detected);
    try testing.expectEqual(@as(u64, 0), h.lp.stats.extra_polls);
    try testing.expectEqual(@as(usize, 21), h.port.frames_sent());
    for (0..21) |i| try testing.expectEqualStrings(&commands.PERIODIC_QUERY, h.port.nthFrame(i)[0..110]);
    // Go's main topics, decoded from the real bytes; nothing under /extra.
    try testing.expectEqualStrings("0", h.lastOn("panasonic_heat_pump/main/Heat_Power_Production").?.valueStr());
    try testing.expectEqualStrings("23", h.lastOn("panasonic_heat_pump/main/Main_Outlet_Temp").?.valueStr());
    try testing.expectEqualStrings("0", h.lastOn("panasonic_heat_pump/main/DHW_Power_Consumption").?.valueStr());
    for (0..h.msg_len) |i| {
        try testing.expect(std.mem.indexOf(u8, h.msgs[i].topicStr(), "/extra/") == null);
    }
}

test "a pump that advertises the block gets the extra query in one slot of five" {
    var h = try harnessFor(.{ .poll_ms = 1_000 });
    const f = advertisingFrame();
    _ = h.lp.step(); // query 0, before anything is known
    for (0..11) |_| {
        h.port.feed(&f);
        _ = h.advance(1_000);
    }
    try testing.expect(h.lp.extra_detected);
    try testing.expect(h.containing("extra data block"));
    var buf: [64]u8 = undefined;
    // The slot after the second frame that advertised it, then every fifth.
    try testing.expectEqualSlices(u8, &.{
        0x10, 0x10, 0x21, 0x10, 0x10, 0x10, 0x10, 0x21, 0x10, 0x10, 0x10, 0x10,
    }, queryTypes(h, &buf));
    try testing.expectEqualStrings(&commands.EXTRA_QUERY, h.port.nthFrame(2)[0..110]);
    try testing.expectEqual(@as(u64, 2), h.lp.stats.extra_polls);
    try testing.expectEqual(@as(u64, 10), h.lp.stats.polls);
    try testing.expectEqual(@as(u64, 12), h.lp.stats.totalSent());
}

test "an extra block reply publishes the six power topics under /extra" {
    var h = try harnessFor(.{ .poll_ms = 1_000 });
    const main = advertisingFrame();
    const extra = extraFrame();
    h.port.feed(&main);
    _ = h.lp.step();
    h.port.feed(&main);
    _ = h.advance(1_000); // the second advertising frame: the extra query goes out
    try testing.expectEqual(@as(u8, 0x21), h.port.nthFrame(h.port.frames_sent() - 1)[3]);
    try testing.expect(!h.lp.extra_answered);
    h.port.feed(&extra);
    _ = h.lp.step();
    try testing.expectEqual(@as(u64, 1), h.lp.stats.extra_frames);
    try testing.expect(h.lp.extra_detected and h.lp.extra_answered);
    try testing.expect(h.lp.online);
    try testing.expectEqualStrings("815", h.lastOn("panasonic_heat_pump/extra/Heat_Power_Consumption_Extra").?.valueStr());
    try testing.expectEqualStrings("1863", h.lastOn("panasonic_heat_pump/extra/Heat_Power_Production_Extra").?.valueStr());
    try testing.expectEqualStrings("0", h.lastOn("panasonic_heat_pump/extra/DHW_Power_Production_Extra").?.valueStr());
    // The block is not a main frame: the readings the health record shows stay the
    // main frame's.
    try testing.expectEqual(@as(u8, 0x10), h.lp.last_frame[3]);

    // Unchanged values are silent; ForceRefreshTime-style reset republishes them.
    // Each reply answers a query of its own: run to the next extra slot first.
    const before = h.on("panasonic_heat_pump/extra/Heat_Power_Consumption_Extra");
    for (0..5) |_| _ = h.advance(1_000);
    h.port.feed(&extra);
    _ = h.lp.step();
    try testing.expectEqual(@as(u64, 2), h.lp.stats.extra_frames);
    try testing.expectEqual(before, h.on("panasonic_heat_pump/extra/Heat_Power_Consumption_Extra"));
    h.lp.cache.reset();
    for (0..5) |_| _ = h.advance(1_000);
    h.port.feed(&extra);
    _ = h.lp.step();
    try testing.expectEqual(@as(u64, 3), h.lp.stats.extra_frames);
    try testing.expectEqual(before + 1, h.on("panasonic_heat_pump/extra/Heat_Power_Consumption_Extra"));
}

test "ExtraDataBlock = false never asks and publishes nothing under /extra" {
    harness.initExtra(.{ .poll_ms = 1_000 }, .{ .topic_base = "panasonic_heat_pump/main" }, false);
    const h = &harness;
    const f = advertisingFrame();
    const extra = extraFrame();
    _ = h.lp.step();
    for (0..10) |_| {
        h.port.feed(&f);
        _ = h.advance(1_000);
    }
    // A block nobody asked for is dropped, as Go's header check drops it: not a
    // reply, so no Status republish, and nothing published.
    const status_before = h.on(STATUS_TOPIC);
    h.port.feed(&extra);
    _ = h.lp.step();
    try testing.expectEqual(status_before, h.on(STATUS_TOPIC));
    try testing.expect(!h.lp.extra_detected and !h.lp.extra_answered);
    try testing.expectEqual(@as(u64, 0), h.lp.stats.extra_polls);
    try testing.expectEqual(@as(u64, 0), h.lp.stats.extra_frames);
    try testing.expectEqual(@as(u64, 1), h.lp.stats.extra_dropped);
    try testing.expect(!h.port.sawBytes(&.{ 0x71, 0x6c, 0x01, 0x21 }));
    for (0..h.msg_len) |i| {
        try testing.expect(std.mem.indexOf(u8, h.msgs[i].topicStr(), "/extra/") == null);
    }
}

test "an unsolicited 0x21 frame on a pump without the block is dropped" {
    var h = try harnessFor(.{ .poll_ms = 1_000 });
    const plain = realFrame();
    // A J-series main frame whose type byte was damaged into 0x21, with a
    // checksum that still adds up: header and checksum both pass.
    var damaged = realFrame();
    damaged[3] = frame.EXTRA_TYPE;
    damaged[damaged.len - 1] = checksum.calcChecksum(damaged[0 .. damaged.len - 1]);
    _ = h.lp.step();
    for (0..10) |i| {
        h.port.feed(if (i == 3 or i == 7) &damaged else &plain);
        _ = h.advance(1_000);
    }
    try testing.expectEqual(@as(u64, 2), h.lp.stats.extra_dropped);
    try testing.expectEqual(@as(u64, 0), h.lp.stats.extra_frames);
    try testing.expect(!h.lp.extra_detected and !h.lp.extra_answered);
    try testing.expectEqual(@as(u64, 0), h.lp.stats.extra_polls);
    try testing.expect(!h.port.sawBytes(&.{ 0x71, 0x6c, 0x01, 0x21 }));
    try testing.expect(!h.containing("extra"));
    for (0..h.msg_len) |i| {
        try testing.expect(std.mem.indexOf(u8, h.msgs[i].topicStr(), "/extra/") == null);
    }
}

test "a lone advertising frame does not start the extra queries" {
    var h = try harnessFor(.{ .poll_ms = 1_000 });
    const plain = realFrame();
    const odd = advertisingFrame();
    _ = h.lp.step();
    // Every other frame says 0xC7 >= 3, as a cancelling two-byte error could:
    // never twice in a row, so the pump is never asked.
    for (0..10) |i| {
        h.port.feed(if (i % 2 == 0) &odd else &plain);
        _ = h.advance(1_000);
    }
    try testing.expect(!h.lp.extra_detected);
    try testing.expectEqual(@as(u64, 0), h.lp.stats.extra_polls);
    try testing.expect(!h.port.sawBytes(&.{ 0x71, 0x6c, 0x01, 0x21 }));
}

test "a pump that advertises the block but never answers it keeps its main topics" {
    var h = try harnessFor(.{ .poll_ms = 1_000 });
    const f = advertisingFrame();
    _ = h.lp.step();
    // The pump answers every main query and ignores every extra one.
    for (0..30) |_| {
        if (h.port.nthFrame(h.port.frames_sent() - 1)[3] == 0x10) h.port.feed(&f);
        _ = h.advance(1_000);
    }
    try testing.expect(h.lp.extra_detected and !h.lp.extra_answered);
    try testing.expectEqual(@as(u64, 0), h.lp.stats.extra_frames);
    try testing.expectEqual(@as(u64, 6), h.lp.stats.extra_polls);
    try testing.expectEqual(@as(u64, 24), h.lp.stats.data_frames);
    // No flap: the only "offline" is the one announced before the first frame.
    try testing.expect(h.lp.online);
    var offline: usize = 0;
    for (0..h.msg_len) |i| {
        const m = &h.msgs[i];
        if (std.mem.eql(u8, m.topicStr(), STATUS_TOPIC) and std.mem.eql(u8, m.valueStr(), "offline")) offline += 1;
    }
    try testing.expectEqual(@as(usize, 1), offline);
    try testing.expectEqualStrings("23", h.lastOn("panasonic_heat_pump/main/Main_Outlet_Temp").?.valueStr());
    for (0..h.msg_len) |i| {
        try testing.expect(std.mem.indexOf(u8, h.msgs[i].topicStr(), "/extra/") == null);
    }
    // Said once, after three unanswered queries, not once per query.
    var warned: usize = 0;
    for (0..h.log_count) |i| {
        if (std.mem.indexOf(u8, h.logs[i][0..h.log_lens[i]], "has not answered the last 3 extra") != null) warned += 1;
    }
    try testing.expectEqual(@as(usize, 1), warned);
}

test "a queued command keeps priority over the extra query" {
    const cmd = commandPayload(0x2a);
    var h = try harnessFor(.{ .poll_ms = 1_000 });
    const f = advertisingFrame();
    h.port.feed(&f);
    _ = h.lp.step();
    h.port.feed(&f);
    _ = h.advance(1_000); // detects, sends the extra query at once
    h.lp.queueCommand(&cmd);
    for (0..6) |_| _ = h.advance(1_000);
    var buf: [64]u8 = undefined;
    // Command first; the main queries keep their four slots, then the extra one.
    try testing.expectEqualSlices(u8, &.{ 0x10, 0x21, 0x10, 0x10, 0x10, 0x10, 0x10, 0x21 }, queryTypes(h, &buf));
    try testing.expectEqual(@as(u8, 0xf1), h.port.nthFrame(2)[0]);
    try testing.expectEqual(@as(u64, 1), h.lp.stats.commands_sent);
}

test "link statistics are logged every 150 reads, like Go" {
    var h = try harnessFor(.{ .poll_ms = 1_000 });
    const f = dataFrame(0x70);
    for (0..loop.STATS_LOG_RATIO) |_| {
        h.port.feed(&f);
        _ = h.advance(1_000);
    }
    try testing.expectEqual(@as(u64, 150), h.link.stats.total_reads);
    try testing.expect(h.logged("Total reads: 150, good reads: 150 (100.00%)"));
}
