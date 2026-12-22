/// Serial link state machine: framing, stall detection, bounded reopen.
///
/// Ports the semantics proven by the Go implementation
/// (`src/serial/serialComms.go` and its tests), which is the behavioural
/// oracle for this file:
///
/// - 203-byte data frames and 20-byte optional frames are assembled across
///   reads; a frame split over several reads is kept, never guessed at.
/// - A byte that is not 0x71 before a header is discarded; an invalid header
///   or an invalid checksum consumes the candidate 0x71 and resynchronises.
/// - Any write error, any short write and any read error closes the link at
///   once, which also frees the device name so a re-plugged USB adapter comes
///   back under the same path. The partial receive buffer is dropped: the next
///   connection must not reuse bytes from an incomplete old frame.
/// - Silence for `stall_ms` closes the link too: a vanished USB-serial adapter
///   makes reads return no data and no error.
/// - Reopen attempts are rate limited: 1s, doubling to 30s, and any received
///   byte resets the delay so the next failure retries quickly again.
///
/// Deliberate reliability improvements over Go (see docs/compat-exceptions.md):
/// the receive buffer is bounded, and bytes that contain no 0x71 at all are
/// discarded instead of accumulating forever.
///
/// This module performs no OS I/O itself: the transport is injected so the
/// state machine is testable with a mock, and the POSIX termios transport lives
/// in `serial_posix.zig`.

const std = @import("std");
const frame = @import("frame.zig");
const checksum = @import("checksum.zig");
const clock = @import("clock.zig");

/// Longest frame the header can advertise: 0xFF length byte + 3.
pub const MAX_FRAME_LEN: usize = 258;
/// Bounded receive buffer. One full frame plus slack for a read chunk.
pub const RX_CAPACITY: usize = 1024;
/// Largest single read handed to the transport.
pub const READ_CHUNK: usize = 256;

pub const REOPEN_MIN_MS: i64 = 1_000;
pub const REOPEN_MAX_MS: i64 = 30_000;
pub const DEFAULT_STALL_MS: i64 = 30_000;

/// Time one byte takes on the wire at 9600 8E1: a start bit, 8 data bits, parity and a
/// stop bit, 11 bits in all, rounded up.
pub const BYTE_US: i64 = 1_146;
/// Added to the predicted arrival of the last missing byte. It covers the millisecond the
/// clock truncates and the driver's hand-over, so that one sleep normally ends with the
/// frame complete, and it is the shortest pause between two looks at a slow frame's tail.
pub const COALESCE_SLACK_MS: i64 = 4;

/// Why `open` did not work. The names reach the log, so they are the kernel's reasons
/// rather than one category: a UART node that disappeared, a port another process holds
/// and a node that is not a tty at all need different fixes, and the operator sees only
/// this line.
pub const OpenError = error{ NoDevice, Permission, Busy, Termios, OpenFailed };
/// `WouldBlock` means "nothing available right now", which is not an error and
/// does not count against the link. Any other read failure ends it.
pub const ReadError = error{ WouldBlock, Io };
pub const WriteError = error{ Io, WouldBlock };

/// Errors from `sendCommand`. The distinction is what makes "no replay after an
/// ambiguous partial write" implementable by the caller:
///
/// - `NotOpen` guarantees no byte of the command reached the wire, so the
///   command may stay queued and be retried once the link is back.
/// - every other error means delivery is ambiguous: the command must be
///   dropped, never replayed.
pub const SendError = error{ NotOpen, PartialWrite, LinkLost };

/// Function-pointer table implemented by each transport. Every entry takes the
/// transport's own context pointer first, which keeps this state machine free
/// of OS calls and lets the tests inject a mock.
pub const Transport = struct {
    ptr: *anyopaque,
    read: *const fn (ptr: *anyopaque, buf: []u8) ReadError!usize,
    write: *const fn (ptr: *anyopaque, data: []const u8) WriteError!usize,
    /// Discard pending input (done right after opening).
    flush: *const fn (ptr: *anyopaque) void,
    close: *const fn (ptr: *anyopaque) void,
};

/// Produces transports; the link calls it again after a loss, honouring the
/// reopen backoff.
pub const Opener = struct {
    ptr: *anyopaque,
    open: *const fn (ptr: *anyopaque) OpenError!Transport,
    /// What the syscall said, in its own words: "open:NXIO", "tcsetattr:InvalidArgument".
    /// `OpenError` is a small set of causes an operator can act on, which is the right
    /// granularity for a log line most of the time and the wrong one when a port fails for
    /// a reason nobody predicted. Empty or null means the opener has nothing to add.
    detail: ?*const fn (ptr: *anyopaque) []const u8 = null,
};

/// `extra` is the 203-byte answer to the `0x21` query (frame.EXTRA_TYPE).
pub const Kind = enum { data, extra, optional, unknown };

pub const Packet = struct {
    kind: Kind,
    len: usize,
    bytes: [MAX_FRAME_LEN]u8,

    pub fn slice(self: *const Packet) []const u8 {
        return self.bytes[0..self.len];
    }
};

pub const Options = struct {
    /// Silence that counts as a lost link.
    stall_ms: i64 = DEFAULT_STALL_MS,
    reopen_min_ms: i64 = REOPEN_MIN_MS,
    reopen_max_ms: i64 = REOPEN_MAX_MS,
};

pub const Stats = struct {
    total_reads: u64 = 0,
    good_reads: u64 = 0,
    checksum_errors: u64 = 0,
    unknown_datagrams: u64 = 0,
    link_losses: u64 = 0,
    reopen_attempts: u64 = 0,
    open_failures: u64 = 0,
    /// Bytes dropped because the buffer held no frame start (CE-005).
    discarded_bytes: u64 = 0,
    /// Partial frames dropped by the stale-frame timer.
    stale_frames: u64 = 0,

    pub fn readPercentage(self: Stats) f64 {
        if (self.total_reads == 0) return 0.0;
        return @as(f64, @floatFromInt(self.good_reads)) / @as(f64, @floatFromInt(self.total_reads)) * 100.0;
    }
};

/// Why the link went down, for logging.
pub const LossReason = enum {
    read_error,
    write_error,
    short_write,
    silent_port,
};

pub const Link = struct {
    opts: Options,
    opener: Opener,
    time: clock.Source,
    transport: ?Transport = null,

    rx: [RX_CAPACITY]u8 = undefined,
    rx_len: usize = 0,

    /// Bytes removed from the receive buffer, whether as garbage or as a delivered frame.
    ///
    /// `extract` answers "is there a packet?", and its `null` covers two different states:
    /// still working through the buffer, and nothing left to work on. A caller that drains
    /// the port in one iteration needs that difference — a burst of discarded bytes looks
    /// exactly like an idle line — and this counter is what says a byte more came out.
    work: u64 = 0,

    last_rx_ms: i64 = 0,
    /// Nothing read since the port opened, or since the last whole frame came out: the
    /// next byte starts something new.
    between_frames: bool = true,
    next_reopen_ms: i64 = 0,
    reopen_delay_ms: i64 = 0,
    stats: Stats = .{},

    /// Set by `onLinkLost` so the event loop can log once per transition and
    /// publish the offline availability state.
    loss_pending: ?LossReason = null,
    /// Set when the link came back up, cleared by the event loop.
    opened_pending: bool = false,
    /// Set when an open attempt failed, with the reason. Failed attempts are
    /// rate limited by the backoff below, so one line per attempt is also one line
    /// per widening interval: 1 s, 2 s, 4 s … 30 s.
    open_fail_pending: bool = false,
    last_open_error: ?OpenError = null,
    /// The opener's own words about the failed attempt, valid until the next one.
    open_detail: []const u8 = "",
    /// Last log-worthy write failure, for the daemon's bounded logging.
    last_reason: ?LossReason = null,

    pub fn init(opener: Opener, time: clock.Source, opts: Options) Link {
        return .{ .opts = opts, .opener = opener, .time = time };
    }

    pub fn isOpen(self: *const Link) bool {
        return self.transport != null;
    }

    /// Opens the port if it is down and the reopen backoff has elapsed.
    /// Returns whether the link is usable.
    pub fn ensureOpen(self: *Link) bool {
        if (self.transport != null) return true;
        const now = self.time.now_ms(self.time.ptr);
        if (now < self.next_reopen_ms) return false;
        return self.tryOpen(now);
    }

    fn tryOpen(self: *Link, now: i64) bool {
        self.stats.reopen_attempts += 1;
        const t = self.opener.open(self.opener.ptr) catch |err| {
            // First failure waits the minimum delay; each consecutive failure
            // doubles it, capped. Receiving any byte resets it.
            if (self.reopen_delay_ms < self.opts.reopen_min_ms) {
                self.reopen_delay_ms = self.opts.reopen_min_ms;
            }
            self.next_reopen_ms = now +| self.reopen_delay_ms;
            self.reopen_delay_ms = @min(self.reopen_delay_ms * 2, self.opts.reopen_max_ms);
            self.stats.open_failures += 1;
            self.last_open_error = err;
            self.open_detail = if (self.opener.detail) |f| f(self.opener.ptr) else "";
            self.open_fail_pending = true;
            return false;
        };
        self.transport = t;
        self.last_rx_ms = now;
        self.between_frames = true;
        t.flush(t.ptr);
        self.opened_pending = true;
        self.open_fail_pending = false;
        self.last_open_error = null;
        self.open_detail = "";
        return true;
    }

    /// Closes the port right away and clears the partial frame. The next reopen
    /// attempt is immediate; only failed attempts are rate limited.
    pub fn onLinkLost(self: *Link, reason: LossReason) void {
        if (self.transport) |t| {
            t.close(t.ptr);
            self.transport = null;
        }
        // Whatever half a frame we held belonged to the connection that is gone.
        if (self.rx_len > 0) self.stats.stale_frames += 1;
        self.rx_len = 0;
        self.stats.link_losses += 1;
        const now = self.time.now_ms(self.time.ptr);
        self.next_reopen_ms = now;
        self.loss_pending = reason;
        self.last_reason = reason;
    }

    /// Drops the port without counting a link loss (clean shutdown).
    pub fn close(self: *Link) void {
        if (self.transport) |t| {
            t.close(t.ptr);
            self.transport = null;
        }
        self.rx_len = 0;
    }

    /// Reads from the transport into the bounded buffer and applies the stall
    /// timer. Returns the number of bytes read.
    fn readToBuffer(self: *Link) usize {
        const t = self.transport orelse return 0;
        var buf: [READ_CHUNK]u8 = undefined;
        const room = @min(buf.len, RX_CAPACITY - self.rx_len);
        if (room == 0) return 0;

        const now = self.time.now_ms(self.time.ptr);
        const n = t.read(t.ptr, buf[0..room]) catch |err| switch (err) {
            ReadError.WouldBlock => 0,
            // A vanished USB adapter reports EIO (or end of file, which the
            // POSIX transport maps to the same thing): the link is gone.
            ReadError.Io => {
                self.onLinkLost(.read_error);
                return 0;
            },
        };
        if (n > 0) {
            @memcpy(self.rx[self.rx_len..][0..n], buf[0..n]);
            self.rx_len += n;
            self.last_rx_ms = now;
            self.between_frames = false;
            self.reopen_delay_ms = 0; // the link works: retry quickly next time
            return n;
        }
        // Nothing arrived. Silence is not an error on its own, but a port that
        // stays quiet has lost the heat pump: a vanished USB adapter keeps
        // answering reads with no data and no error, so only time can tell.
        if (now -| self.last_rx_ms > self.opts.stall_ms) {
            self.onLinkLost(.silent_port);
        }
        return 0;
    }

    /// One servicing step: make sure the port is open, read once, then try to
    /// extract one frame. Call repeatedly until it returns null to drain what
    /// arrived.
    ///
    /// When the link is down this returns immediately without opening
    /// anything: the caller waits for `reopenDelayMs` before trying again, so
    /// the loop never spins and never blocks.
    pub fn poll(self: *Link) ?Packet {
        if (!self.ensureOpen()) return null;
        _ = self.readToBuffer();
        return self.extract();
    }

    /// Milliseconds to wait before the next reopen attempt; 0 when the link is
    /// up or an attempt is due right now. The event loop uses this as a
    /// deadline instead of sleeping.
    pub fn reopenDelayMs(self: *Link) i64 {
        if (self.transport != null) return 0;
        const now = self.time.now_ms(self.time.ptr);
        if (now >= self.next_reopen_ms) return 0;
        return self.next_reopen_ms - now;
    }

    /// Until when there is no point in looking at the port, or null when its next byte
    /// matters now.
    ///
    /// The device's UART hands bytes over one at a time, so polling the descriptor while
    /// a frame comes in wakes the process once per byte: 203 wakeups for 203 bytes that
    /// mean nothing until the last one. The line speed is known, so the time the missing
    /// bytes need is too, and the tty buffers them meanwhile: the longest wait is 254
    /// bytes, against the 4096 the kernel holds.
    ///
    /// It counts from the last byte received, never from now. A frame that stops halfway
    /// therefore gets one wait, after which this is null and the port is polled as usual,
    /// with the stall timer behind it. A byte that comes later than predicted restarts the
    /// count with fewer bytes missing.
    pub fn quietUntil(self: *const Link, now_ms: i64) ?i64 {
        if (self.transport == null) return null;
        const wanted = blk: {
            if (self.rx_len >= frame.HEADER_LENGTH) {
                const hc = frame.checkHeader(self.rx[0..frame.HEADER_LENGTH]);
                break :blk if (hc.valid) hc.length else 0;
            }
            // The first byte of a frame wakes the loop at once.
            if (self.rx_len == 0 and self.between_frames) return null;
            // Too little for a length, or noise that was thrown away: the shortest
            // frame the pump sends is what may be complete first.
            break :blk frame.OPTIONAL_MESSAGE_LENGTH;
        };
        if (wanted <= self.rx_len) return null;
        const missing: i64 = @intCast(wanted - self.rx_len);
        const wire_ms = @divFloor(missing * BYTE_US + 999, 1_000);
        const until = self.last_rx_ms +| wire_ms +| COALESCE_SLACK_MS;
        return if (until > now_ms) until else null;
    }

    /// Extracts one frame from the buffer without touching the transport.
    /// Mirrors the Go parse order: resynchronise, check header, wait for the
    /// whole frame, verify the checksum.
    pub fn extract(self: *Link) ?Packet {
        if (self.rx_len == 0) return null;

        const start = std.mem.indexOfScalar(u8, self.rx[0..self.rx_len], frame.SYNC_BYTE) orelse {
            // No frame start in the buffer: those bytes can never become a
            // frame. Bounded, unlike the Go buffer, which keeps growing.
            self.stats.discarded_bytes += self.rx_len;
            self.consume(self.rx_len);
            return null;
        };
        if (start > 0) {
            self.consume(start);
            if (self.rx_len == 0) return null;
        }

        if (self.rx_len < frame.HEADER_LENGTH) return null;
        const hc = frame.checkHeader(self.rx[0..frame.HEADER_LENGTH]);
        if (!hc.valid) {
            // Not a header after all: drop this 0x71 and look for the next.
            self.consume(1);
            return null;
        }
        if (self.rx_len < hc.length) return null; // wait for more data

        self.stats.total_reads += 1;
        if (!checksum.isValidReceiveChecksum(self.rx[0..hc.length])) {
            self.stats.checksum_errors += 1;
            self.consume(1);
            return null;
        }

        var pkt: Packet = .{
            .kind = switch (hc.length) {
                frame.DATA_MESSAGE_LENGTH => if (self.rx[3] == frame.EXTRA_TYPE) .extra else .data,
                frame.OPTIONAL_MESSAGE_LENGTH => .optional,
                else => .unknown,
            },
            .len = hc.length,
            .bytes = undefined,
        };
        @memcpy(pkt.bytes[0..hc.length], self.rx[0..hc.length]);
        self.consume(hc.length);
        self.between_frames = true;
        switch (pkt.kind) {
            .unknown => self.stats.unknown_datagrams += 1,
            else => self.stats.good_reads += 1,
        }
        return pkt;
    }

    /// Drops the n oldest buffered bytes. The copy overlaps, so it must not use
    /// `@memcpy`.
    fn consume(self: *Link, n: usize) void {
        std.debug.assert(n <= self.rx_len);
        const rest = self.rx_len - n;
        if (rest > 0) std.mem.copyForwards(u8, self.rx[0..rest], self.rx[n..][0..rest]);
        self.rx_len = rest;
        self.work += n;
    }

    /// Sends a command payload followed by its checksum byte, as two writes,
    /// exactly like the Go oracle.
    ///
    /// A write that does not take everything closes the link and reports
    /// `PartialWrite` instead of being retried: some bytes of the command are
    /// on the wire and we cannot know how many, so the caller must not replay
    /// it and the port must be reopened.
    pub fn sendCommand(self: *Link, payload: []const u8) SendError!void {
        if (payload.len == 0) return;
        if (!self.ensureOpen()) return SendError.NotOpen;
        const t = self.transport.?;

        const n = t.write(t.ptr, payload) catch {
            self.onLinkLost(.write_error);
            return SendError.LinkLost;
        };
        if (n != payload.len) {
            self.onLinkLost(.short_write);
            return SendError.PartialWrite;
        }

        const chk = checksum.calcChecksum(payload);
        const one = [1]u8{chk};
        const m = t.write(t.ptr, one[0..]) catch {
            self.onLinkLost(.write_error);
            return SendError.LinkLost;
        };
        if (m != 1) {
            self.onLinkLost(.short_write);
            return SendError.PartialWrite;
        }
    }
};
