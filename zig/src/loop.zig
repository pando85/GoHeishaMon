/// Single-owner poll event loop: the Zig replacement for Go's `main` loop plus
/// the `readSerial` and `ClearActData` goroutines.
///
/// The Go daemon runs three goroutines that share globals: `main` polls the
/// heat pump, `readSerial` reads frames and publishes telemetry, and
/// `ClearActData` wipes the value cache. They coordinate through `actDataMu`
/// and `commandsMu`, and a publish from `readSerial` blocks that goroutine for
/// up to a second per message (`token.WaitTimeout`).
///
/// Here one owner does all of it, in one pass per iteration:
///
/// 1. refresh the value cache when `ForceRefreshTime` says so, so the frame
///    decoded in the same pass republishes everything without waiting,
/// 2. drain the serial link (bounded number of frames),
/// 3. decode and publish what changed, with backpressure instead of blocking,
/// 4. publish the serial availability state on transition,
/// 5. send the next queued command, or the periodic query, on a deadline, which
///    also expires stale queued commands,
/// 6. let the MQTT layer advance its own non-blocking work,
/// 7. compute the earliest deadline and wait for readiness until then.
///
/// Nothing in steps 1..6 may block on DNS, a TLS handshake, a broker connect or
/// a filesystem write: the loop reaches the network only through `Io`, whose
/// contract is "advance, do not wait", and the only waiting happens in step 8,
/// where the serial descriptor is among the polled ones, except while the rest of a
/// frame is on the wire (`serial.Link.quietUntil`). That is what keeps a
/// dead broker from stopping the heat-pump poll, and what keeps the serial stall
/// timer honest.
///
/// Time comes from one monotonic sample per iteration (`clock.sample`), which
/// every subsystem reads through the same variable, so deadlines cannot disagree
/// within an iteration.

const std = @import("std");
const clock = @import("clock.zig");
const commands = @import("commands.zig");
const frame = @import("frame.zig");
const queue = @import("queue.zig");
const serial = @import("serial.zig");
const telemetry = @import("telemetry.zig");

/// Most packets the loop delivers in one iteration. The pump answers once per poll
/// interval, so this only caps the damage from a burst; the link's bounded receive
/// buffer caps it further.
pub const MAX_FRAMES_PER_STEP: usize = 4;
/// Most iterations of the same drain, whether or not they produced a packet. Rejected
/// bytes are progress but not packets, and a link that only ever produces rejects still
/// has to finish in bounded time. One pass over the receive buffer is the natural bound:
/// it is finite, and after that the buffer is empty either way.
pub const MAX_WORK_PER_STEP: usize = serial.RX_CAPACITY;
/// Go logs link statistics every 150 reads (`loggingRatio`).
pub const STATS_LOG_RATIO: u64 = 150;
/// Retry interval for an availability message the outbox could not take.
pub const STATUS_RETRY_MS: i64 = 1_000;

pub const Message = struct {
    topic: []const u8,
    value: []const u8,
    qos: u8,
    retained: bool,
};

pub const Level = enum { info, warn, err };

/// Everything the loop may do outside itself. Each function must be
/// non-blocking: the loop's serial deadlines depend on it.
pub const Io = struct {
    ptr: *anyopaque,
    /// Queue one message for the broker. Returns false when its outbox is full,
    /// which is backpressure, not an error: the loop leaves the value un-cached
    /// and offers it again with the next frame.
    publish: *const fn (ptr: *anyopaque, msg: Message) bool,
    /// Advance connect/TLS/subscribe/publish work. Bounded and non-blocking; may
    /// call back into the loop to enqueue a received command.
    tick: *const fn (ptr: *anyopaque, now_ms: i64) void,
    /// Earliest absolute time the broker wants to run (`maxInt` when idle).
    next_deadline: *const fn (ptr: *anyopaque, now_ms: i64) i64,
    /// Returns without waiting; the real implementation calls `poll()` on the
    /// serial descriptor and the broker socket and blocks until `wake_ms` or
    /// readiness. Waiting is the loop's only blocking call, and its deadline
    /// includes the serial stall timer, so a silent port is still noticed.
    wait: *const fn (ptr: *anyopaque, wake_ms: i64) void,
    /// Log one line. The loop keeps its own logging rare: per-value detail would
    /// drown a one-second poll on a device with a serial console.
    log: *const fn (ptr: *anyopaque, level: Level, msg: []const u8) void,
};

pub const Timings = struct {
    /// Milliseconds between heat-pump queries (`ReadInterval`).
    poll_ms: i64 = 1_000,
    /// Milliseconds to hold back after a command attempt (`SleepAfterCommand`).
    sleep_after_command_ms: i64 = 0,
    /// Milliseconds after which every topic is published again
    /// (`ForceRefreshTime`); 0 disables the refresh.
    refresh_ms: i64 = 0,
};

pub const Stats = struct {
    iterations: u64 = 0,
    /// Periodic status queries sent.
    polls: u64 = 0,
    /// Queued commands handed to the link.
    commands_sent: u64 = 0,
    /// Queued commands dropped because their write was ambiguous.
    commands_lost: u64 = 0,
    /// Commands refused by a full queue.
    commands_rejected: u64 = 0,
    /// Commands removed by their time-to-live.
    commands_expired: u64 = 0,
    data_frames: u64 = 0,
    optional_frames: u64 = 0,
    /// Extra data block queries sent (`0x21`, CE-033) and their replies.
    extra_polls: u64 = 0,
    extra_frames: u64 = 0,
    /// `0x21` frames that answered no extra query, dropped.
    extra_dropped: u64 = 0,
    status_online: u64 = 0,
    status_offline: u64 = 0,
    cache_refreshes: u64 = 0,
    /// Telemetry values the broker outbox could not take; they are retried.
    telemetry_deferred: u64 = 0,

    pub fn totalSent(self: Stats) u64 {
        return self.polls + self.extra_polls + self.commands_sent;
    }
};

pub const Options = struct {
    link: *serial.Link,
    io: Io,
    time: clock.Source,
    timings: Timings = .{},
    topics: telemetry.Options = .{},
    /// `ExtraDataBlock`: ask a pump that advertises the extra data block for it.
    /// False keeps the Go collector's wire traffic exactly.
    extra_block: bool = true,
};

/// One poll slot in this many carries the extra data block query instead of the
/// periodic one, once the pump advertises the block. The main query keeps four
/// slots in five, there is never more than one request in flight, and with the
/// default one-second `ReadInterval` the power readings refresh every five
/// seconds, HeishaMon's own default cadence.
pub const EXTRA_POLL_EVERY: u8 = 5;

/// Consecutive data frames that must advertise the block before the loop asks for
/// it. HeishaMon trusts one; two keep a single frame whose damage the 8-bit
/// checksum happened to cancel from latching the extra queries for good.
pub const EXTRA_ADVERTISED_FRAMES: u8 = 2;

/// Extra queries in a row without a reply before the loop says so, once a streak.
pub const EXTRA_UNANSWERED_WARN: u8 = 3;

pub const Loop = struct {
    link: *serial.Link,
    io: Io,
    time: clock.Source,
    timings: Timings,
    topics: telemetry.Options,
    commands: queue.CommandQueue,
    cache: telemetry.Cache,
    stats: Stats = .{},

    /// The frame sent when nothing is queued: Go's `panasonicQuery`.
    query: [commands.COMMAND_PAYLOAD_LEN]u8 = commands.PERIODIC_QUERY,

    /// Extra data block state: allowed by the configuration; advertising data
    /// frames in a row (byte 0xC7 >= 3); detected, so polled (enough advertising
    /// frames), which latches like HeishaMon's; answered (an extra frame has
    /// arrived in reply to a query, which is what discovery waits for); the poll
    /// slots left before the next extra query; and the extra queries in a row that
    /// have had no reply yet, which is also what makes an extra frame a reply.
    extra_allowed: bool = true,
    extra_advertised: u8 = 0,
    extra_detected: bool = false,
    extra_answered: bool = false,
    extra_countdown: u8 = 0,
    extra_unanswered: u8 = 0,

    /// Set by the daemon to leave `run` after the current iteration.
    should_stop: bool = false,

    /// Absolute monotonic deadlines. `next_poll_ms` is the poll deadline, and
    /// since Go sleeps after a command attempt, the step it advances by includes
    /// that pause.
    next_poll_ms: i64 = 0,
    next_refresh_ms: i64 = 0,
    offline_retry_ms: i64 = 0,
    last_now: i64 = 0,

    /// The last whole data frame and the iteration sample it arrived in.
    last_frame: [frame.DATA_MESSAGE_LENGTH]u8 = [_]u8{0} ** frame.DATA_MESSAGE_LENGTH,
    last_frame_ms: i64 = 0,
    has_frame: bool = false,

    /// Mirrors Go's `serialAvailability`: the loss generation last reported, and
    /// whether the broker currently holds "online".
    last_losses: u64 = 0,
    online: bool = false,
    availability_started: bool = false,
    offline_pending: bool = false,

    pub fn init(opts: Options) Loop {
        return .{
            .link = opts.link,
            .io = opts.io,
            .time = opts.time,
            .timings = opts.timings,
            .topics = opts.topics,
            .extra_allowed = opts.extra_block,
            .commands = queue.CommandQueue.init(.{ .now_ms = clock.queueNowMs }),
            .cache = .{},
        };
    }

    /// Runs until `should_stop`. One clock sample per iteration, shared by
    /// everything the iteration touches.
    pub fn run(self: *Loop) void {
        while (!self.should_stop) {
            const now = self.step();
            if (self.should_stop) break;
            self.io.wait(self.io.ptr, self.deadline(now));
        }
    }

    /// One iteration. The loop samples the monotonic clock here and nowhere else
    /// while it runs, so every deadline computed below, and the command queue's
    /// expiry (which reads the same sample through `clock.sample_ms`), agree on
    /// what "now" is. Returns the sample.
    pub fn step(self: *Loop) i64 {
        const now = clock.sample(self.time);
        std.debug.assert(self.stats.iterations == 0 or now >= self.last_now);
        self.last_now = now;
        self.stats.iterations += 1;

        // The refresh runs first so a frame decoded in the same iteration
        // republishes immediately instead of waiting for the next one.
        self.serviceRefresh(now);
        const good_reply = self.serviceSerial();
        self.serviceAvailability(now, good_reply);
        self.serviceCommands(now);
        self.io.tick(self.io.ptr, now);
        return now;
    }

    /// Absolute time the loop must wake at, across every participant.
    pub fn deadline(self: *Loop, now: i64) i64 {
        var wake = self.next_poll_ms;
        if (self.timings.refresh_ms > 0) wake = @min(wake, self.next_refresh_ms);
        if (self.offline_pending) wake = @min(wake, self.offline_retry_ms);
        wake = @min(wake, self.io.next_deadline(self.io.ptr, now));
        wake = @min(wake, self.linkDeadline(now));
        return wake;
    }

    /// When the link itself needs attention: the reopen backoff while it is
    /// down, the rest of a frame that is on the wire, the stall deadline while it is up
    /// and silent.
    fn linkDeadline(self: *Loop, now: i64) i64 {
        if (!self.link.isOpen()) return now +| self.link.reopenDelayMs();
        const stall = self.link.last_rx_ms +| self.link.opts.stall_ms;
        return @min(stall, self.link.quietUntil(now) orelse stall);
    }

    /// Commands arriving from MQTT go through here, which is the only way into
    /// the queue, so the loop stays the single owner of its state.
    pub fn queueCommand(self: *Loop, payload: []const u8) void {
        self.commands.enqueue(payload) catch {
            if (payload.len == 0) return;
            self.stats.commands_rejected += 1;
            self.logf(.warn, "command queue full ({d}), dropping the newest command", .{
                queue.MAX_QUEUED_COMMANDS,
            });
        };
    }

    // -------------------------------------------------------------------------
    // Serial: drain frames, publish telemetry
    // -------------------------------------------------------------------------

    /// Decodes what the port has to offer, up to one packet's worth of work.
    ///
    /// The two bounds are different things. `MAX_FRAMES_PER_STEP` counts delivered
    /// packets, because that is what the broker has to take. Bytes discarded while
    /// resynchronising are not packets and must not compete for that budget: Go's reader
    /// runs every 10 ms and clears a buffer of garbage within a second, while a loop that
    /// stopped at the first rejected byte would clear one byte per poll interval — 200
    /// seconds for one bad frame, long enough that a slow machine looks like a daemon that
    /// never resynchronises.
    fn serviceSerial(self: *Loop) bool {
        var good_reply = false;
        var served: usize = 0;
        var work: usize = 0;
        while (work < MAX_WORK_PER_STEP) : (work += 1) {
            const before_work = self.link.work;
            const before_len = self.link.rx_len;
            const pkt = self.link.poll() orelse {
                // Nothing decoded. Keep going if a byte came out of the buffer or went in:
                // the first is a reject still to clear, the second a frame that is not
                // complete yet. Neither happening means the line is idle.
                if (self.link.work == before_work and self.link.rx_len == before_len) break;
                continue;
            };
            switch (pkt.kind) {
                .data => {
                    self.stats.data_frames += 1;
                    good_reply = true;
                    if (frame.advertisesExtraBlock(pkt.slice())) {
                        self.extra_advertised +|= 1;
                        if (self.extra_advertised >= EXTRA_ADVERTISED_FRAMES) self.detectExtra();
                    } else self.extra_advertised = 0;
                    self.publishFrame(pkt.slice());
                    self.logStatistics();
                },
                // Only an answer to an extra query that is still outstanding counts.
                // Anything else is dropped, as Go's header check would drop it: with
                // ExtraDataBlock off, or a main frame whose type byte was damaged
                // into 0x21 behind a checksum that still adds up, which must not
                // pass bytes 14..25 of a main frame off as power readings.
                .extra => if (self.extra_unanswered > 0) {
                    self.stats.extra_frames += 1;
                    good_reply = true;
                    self.extra_answered = true;
                    self.extra_unanswered = 0;
                    self.publishExtra(pkt.slice());
                    self.logStatistics();
                } else {
                    self.stats.extra_dropped += 1;
                },
                .optional => self.stats.optional_frames += 1,
                .unknown => {},
            }
            served += 1;
            if (served >= MAX_FRAMES_PER_STEP) break;
        }
        self.logLinkTransitions();
        return good_reply;
    }

    fn publishFrame(self: *Loop, data: []const u8) void {
        if (data.len != frame.DATA_MESSAGE_LENGTH) return;
        // Kept whole, whatever the broker makes of it: the readiness record reads its
        // health readings from here, and the telemetry cache only holds what the
        // broker accepted.
        @memcpy(&self.last_frame, data);
        self.last_frame_ms = self.last_now;
        self.has_frame = true;
        const sink = telemetry.Sink{ .ptr = @ptrCast(self), .emit = publishMessage };
        const before = self.cache.refused;
        const changed = self.cache.decode(data, self.topics, sink);
        if (self.cache.refused > before) {
            self.stats.telemetry_deferred += self.cache.refused - before;
        }
        if (changed > 0) self.logf(.info, "{d} telemetry values changed", .{changed});
    }

    fn detectExtra(self: *Loop) void {
        if (!self.extra_allowed or self.extra_detected) return;
        self.extra_detected = true;
        self.extra_countdown = 0;
        self.logf(.info, "heat pump has the extra data block: reading it every {d} polls", .{EXTRA_POLL_EVERY});
    }

    /// A pump that advertises the block but never answers its query still gets its
    /// main topics in the other slots; this line is what makes the silence visible.
    fn noteExtraQuery(self: *Loop) void {
        if (self.extra_unanswered == EXTRA_UNANSWERED_WARN) {
            self.logf(.warn, "heat pump has not answered the last {d} extra data block queries", .{EXTRA_UNANSWERED_WARN});
        }
        self.extra_unanswered +|= 1;
    }

    fn publishExtra(self: *Loop, data: []const u8) void {
        if (!self.extra_detected or data.len != frame.DATA_MESSAGE_LENGTH) return;
        const sink = telemetry.Sink{ .ptr = @ptrCast(self), .emit = publishMessage };
        const before = self.cache.refused;
        const changed = self.cache.decodeExtra(data, self.topics, sink);
        if (self.cache.refused > before) {
            self.stats.telemetry_deferred += self.cache.refused - before;
        }
        if (changed > 0) self.logf(.info, "{d} extra values changed", .{changed});
    }

    fn publishMessage(ptr: *anyopaque, e: telemetry.Emit) bool {
        const self: *Loop = @ptrCast(@alignCast(ptr));
        return self.io.publish(self.io.ptr, .{
            .topic = e.topic,
            .value = e.value,
            .qos = e.qos,
            .retained = e.retained,
        });
    }

    /// Go logs a statistics line every 150 reads; kept because it is the only
    /// periodic statement about link quality on a device nobody watches.
    fn logStatistics(self: *Loop) void {
        const s = self.link.stats;
        if (s.total_reads == 0 or s.total_reads % STATS_LOG_RATIO != 0) return;
        // Two decimals without pulling float formatting into the loop.
        const pct: u64 = s.good_reads * 10_000 / @max(s.total_reads, 1);
        self.logf(.info, "Total reads: {d}, good reads: {d} ({d}.{d:0>2}%)", .{
            s.total_reads,
            s.good_reads,
            pct / 100,
            pct % 100,
        });
    }

    /// A loss or a reopen is worth one line each, not one per attempt.
    fn logLinkTransitions(self: *Loop) void {
        if (self.link.opened_pending) {
            self.link.opened_pending = false;
            self.logf(.info, "serial port open", .{});
        }
        if (self.link.loss_pending) |reason| {
            self.link.loss_pending = null;
            self.logf(.err, "serial link lost: {s}", .{@tagName(reason)});
        }
        if (self.link.open_fail_pending) {
            self.link.open_fail_pending = false;
            // The backoff is what limits the rate here, so the line arrives once per
            // widening interval rather than once per second: a port that is gone is a
            // state to watch, not a stream to drown in.
            const why = self.link.last_open_error orelse serial.OpenError.OpenFailed;
            if (self.link.open_detail.len == 0) {
                self.logf(.warn, "serial reopen failed: {s}", .{@errorName(why)});
            } else {
                self.logf(.warn, "serial reopen failed: {s} {s}", .{
                    @errorName(why),
                    self.link.open_detail,
                });
            }
        }
    }

    // -------------------------------------------------------------------------
    // Availability: <base>/Status, retained, QoS 1
    // -------------------------------------------------------------------------

    /// Ports Go's `serialAvailability.update`, including its choice to
    /// re-publish retained "online" after every valid reply, so a broker
    /// reconnect repairs availability without waiting for a serial transition.
    fn serviceAvailability(self: *Loop, now: i64, good_reply: bool) void {
        const losses = self.link.stats.link_losses;
        if (!self.availability_started) {
            self.availability_started = true;
            self.last_losses = losses;
            // Go announces the unavailable state before it can know better, and
            // a broker that still holds "online" from a previous run needs the
            // same correction.
            self.offline_pending = true;
            self.offline_retry_ms = now;
        } else if (losses != self.last_losses) {
            self.last_losses = losses;
            if (self.online) self.offline_pending = true;
        }

        if (good_reply) {
            // A valid frame is proof of the link, so it outranks a pending
            // "offline" the outbox refused during the transition above.
            if (self.publishStatus("online")) {
                self.online = true;
                self.offline_pending = false;
            } else {
                self.offline_retry_ms = now +| STATUS_RETRY_MS;
            }
            return;
        }

        if (self.offline_pending and now >= self.offline_retry_ms) {
            if (self.publishStatus("offline")) {
                self.offline_pending = false;
                self.online = false;
            } else {
                self.offline_retry_ms = now +| STATUS_RETRY_MS;
            }
        }
    }

    fn publishStatus(self: *Loop, text: []const u8) bool {
        var buf: [telemetry.MAX_TOPIC_LEN]u8 = undefined;
        const topic = telemetry.statusTopic(&buf, self.topics.topic_base) orelse {
            self.logf(.err, "topic base too long to build a status topic", .{});
            return false;
        };
        const ok = self.io.publish(self.io.ptr, .{
            .topic = topic,
            .value = text,
            .qos = 1,
            .retained = true,
        });
        if (ok) {
            if (std.mem.startsWith(u8, text, "off")) self.stats.status_offline += 1
            else self.stats.status_online += 1;
        }
        return ok;
    }

    // -------------------------------------------------------------------------
    // Commands and polling
    // -------------------------------------------------------------------------

    fn serviceCommands(self: *Loop, now: i64) void {
        if (now < self.next_poll_ms) return;

        if (self.commands.peek()) |cmd| {
            // Only an unopened port guarantees that nothing was written, so only
            // that leaves the command queued. Every other outcome consumes it:
            // replaying a partially written command could set the heat pump to a
            // state nobody asked for.
            self.link.sendCommand(cmd) catch |err| {
                if (err == serial.SendError.NotOpen) {
                    // Nothing reached the wire, so the command stays queued and no
                    // heat pump was disturbed: no post-command pause either.
                    self.next_poll_ms = now +| self.timings.poll_ms;
                    return;
                }
                _ = self.commands.consume();
                self.stats.commands_lost += 1;
                self.logf(.err, "failed to send command: {s}", .{@errorName(err)});
                self.next_poll_ms = now +| self.timings.poll_ms +| self.timings.sleep_after_command_ms;
                return;
            };
            _ = self.commands.consume();
            self.stats.commands_sent += 1;
            self.logf(.info, "sent queued command, {d} more pending for next cycles", .{
                self.commands.len(),
            });
            self.next_poll_ms = now +| self.timings.poll_ms +| self.timings.sleep_after_command_ms;
            return;
        }

        // One slot in EXTRA_POLL_EVERY asks for the extra block instead, and only
        // of a pump that said it has one: never two requests in one slot.
        const extra = self.extra_detected and self.extra_countdown == 0;
        if (self.extra_detected) {
            self.extra_countdown = if (extra) EXTRA_POLL_EVERY - 1 else self.extra_countdown - 1;
        }
        const sent = if (self.link.sendCommand(if (extra) &commands.EXTRA_QUERY else &self.query)) true else |err| blk: {
            // While the port is down this would log every cycle, so the link's
            // own transitions carry the news instead.
            if (err != serial.SendError.NotOpen) {
                self.logf(.err, "failed to send query: {s}", .{@errorName(err)});
            }
            break :blk false;
        };
        if (extra) {
            self.stats.extra_polls += 1;
            if (sent) self.noteExtraQuery();
        } else self.stats.polls += 1;
        self.next_poll_ms = now +| self.timings.poll_ms;
    }

    fn serviceRefresh(self: *Loop, now: i64) void {
        if (self.timings.refresh_ms <= 0) return;
        if (self.next_refresh_ms == 0) {
            self.next_refresh_ms = now +| self.timings.refresh_ms;
            return;
        }
        if (now < self.next_refresh_ms) return;
        self.cache.reset();
        self.stats.cache_refreshes += 1;
        self.next_refresh_ms = now +| self.timings.refresh_ms;
        self.logf(.info, "force refresh: republishing every topic", .{});
    }

    // -------------------------------------------------------------------------
    // Logging
    // -------------------------------------------------------------------------

    fn logf(self: *Loop, comptime level: Level, comptime fmt: []const u8, args: anytype) void {
        var buf: [256]u8 = undefined;
        var w = std.Io.Writer.fixed(&buf);
        w.print(fmt, args) catch {};
        const text = w.buffered();
        if (text.len > 0) self.io.log(self.io.ptr, level, text);
    }
};
