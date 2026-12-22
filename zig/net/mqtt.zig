/// MQTT 3.1.1 client for the daemon's event loop: coreMQTT for the packets, a
/// non-blocking transport for the bytes.
///
/// Three differences from the Go daemon's Paho client, all deliberate:
///
/// *It never waits.* Paho's `publish` blocks its caller for up to
/// `publishTimeout` (1 s) per message and its connect blocks until the broker
/// answers or the OS gives up. Here every step is one small non-blocking move
/// driven by `service`, over a `transport.Transport` that the loop polls along
/// with the serial descriptor, so a dead broker costs the heat-pump poll
/// nothing.
///
/// *It has an outbox.* While the session is down, publishes are kept in a
/// bounded ring and coalesced per topic: a temperature that changed five times
/// during an outage is published once. Telemetry is latest-wins, so this loses
/// nothing, and it is what lets `publish` answer "no room" instead of blocking.
/// The loop then leaves those values un-cached and offers them again (CE-009).
///
/// *It filters what it receives.* Retained messages on command topics and
/// redelivered duplicates are dropped, because a replayed `SetForceDHW` changes
/// the heat pump months after somebody left a switch on. Go hands Paho's every
/// message to its handler.
///
/// Packet encoding and decoding is coreMQTT's (`core_mqtt_serializer.c`,
/// v2.1.1, which speaks MQTT 3.1.1 like Paho does). This module owns the
/// socket's deadlines, the packet identifiers, the retries and the state
/// machine.
///
/// Everything here is fixed at compile time: no allocator, and a message that
/// does not fit is refused rather than truncated, because half a Home Assistant
/// discovery payload is worse than none.

const std = @import("std");
const c = @cImport({
    @cInclude("core_mqtt_serializer.h");
});
const transport = @import("net").transport;

const State = transport.State;
const TError = transport.Error;
const Reason = transport.Reason;

/// Longest topic accepted. A discovery topic, `homeassistant/<type>/<node_id>/<Name>/config`,
/// is at most 66 bytes plus the topic base (`Z1_Heat_Curve_Outside_High_Temp` is the
/// longest name); the bound leaves room for a long `Mqtt_topic_base`.
pub const MAX_TOPIC: usize = 160;
/// Longest payload. The biggest published thing is a discovery JSON, whose
/// longest entry in `testdata/ha_discovery.json` is a few hundred bytes.
pub const MAX_PAYLOAD: usize = 512;
/// One whole packet, fixed header included.
pub const MAX_PACKET: usize = 5 + 2 + MAX_TOPIC + MAX_PAYLOAD;
/// Received bytes held at once: one maximum packet plus slack, so a partial
/// read always completes rather than stalling the parser.
pub const MAX_RX: usize = MAX_PACKET + 64;

/// Outgoing buffer bound. A publish is the biggest thing the session writes
/// one-at-a-time, but a SUBSCRIBE carries every filter in one packet: this daemon
/// asks for fifteen of them, each with a two-byte length and up to `MAX_TOPIC`
/// bytes, plus one return-code byte apiece. Sizing `tx` from the publish alone
/// would make the subscribe fail and the session never come online.
pub const MAX_TX: usize = MAX_PACKET +
    MAX_SUBSCRIPTIONS * (2 + MAX_TOPIC + 1) + MAX_SUBSCRIPTIONS + 8;
/// Queued publishes. When it fills, `publish` returns `error.NoRoom` and the
/// loop retries with the next frame.
pub const OUTBOX_LEN: usize = 48;
/// Mirrors `MQTT_SUB_UNSUB_MAX_VECTORS` in `lib-config/core_mqtt_config.h`.
pub const MAX_SUBSCRIPTIONS: usize = 16;
/// Size coreMQTT requires for PUBACK/PUBREC/PUBREL/PUBCOMP.
const ACK_SIZE: usize = c.MQTT_PUBLISH_ACK_PACKET_SIZE;
/// How many inbound QoS 2 handshakes are remembered at once.
const QOS2_SLOTS: usize = 4;
/// Acks owed to the broker while another packet is still being written. Commands
/// are rare and human-paced, so this only fills when the socket has stopped
/// draining while the broker keeps sending; the session is dropped then,
/// because an ack can neither be skipped nor written over a half-sent packet.
pub const ACK_QUEUE_LEN: usize = 16;
/// Re-sends an unacknowledged QoS 1 publish this many times before declaring the
/// session broken.
pub const PUBLISH_RETRY_MAX: u8 = 3;
/// Availability messages overtake telemetry after a reconnect.
pub const PRIORITY_STATUS: u8 = 0;
pub const PRIORITY_NORMAL: u8 = 1;
/// How long `stop` may take. A shutdown that hangs is worse than one that drops
/// the last few messages, and procd kills the process after a timeout anyway.
pub const FLUSH_BUDGET_MS: i64 = 1_500;
/// Budget for connect plus TLS handshake before giving up on an attempt.
pub const CONNECT_BUDGET_MS: i64 = 20_000;

pub const Error = error{
    /// Topic or payload longer than this client's bounds.
    TooLong,
    /// No outbox room: backpressure, try again later.
    NoRoom,
};

pub const QoS = enum(u8) { at_most_once = 0, at_least_once = 1, exactly_once = 2 };

pub const Incoming = struct {
    topic: []const u8,
    payload: []const u8,
    qos: QoS,
    retained: bool,
};

pub const Handler = struct {
    ptr: *anyopaque,
    /// Called for every message that passes the filters. Runs on the loop's
    /// stack: it must not block, and it must copy what it needs.
    on_message: *const fn (ptr: *anyopaque, msg: Incoming) void,
};

pub const SessionState = enum {
    /// Not started, or deliberately stopped.
    closed,
    /// TCP connect, TLS handshake, CONNECT/CONNACK or SUBSCRIBE/SUBACK in flight.
    connecting,
    /// Ready to publish and receiving.
    online,
    /// Waiting out the reconnect backoff.
    backoff,
    /// Flushing, then DISCONNECT, then `closed`.
    stopping,
};

/// Where the `connecting` state is within its sequence. Kept separate from the
/// reported `SessionState`, which is what logs and availability care about, so
/// that each step is a distinct, non-repeating move.
pub const Step = enum {
    /// No attempt in progress.
    idle,
    /// Waiting for the transport to come up (TCP, and TLS inside it).
    dial,
    /// Transport is up, CONNECT has not been staged yet.
    send_connect,
    /// CONNECT is on the wire, CONNACK is owed.
    wait_connack,
    /// CONNACK was good, SUBSCRIBE has not been staged yet.
    send_subscribe,
    /// SUBSCRIBE is on the wire, SUBACK is owed.
    wait_suback,
    /// Shutdown: the outbox is being flushed.
    draining,
};

pub const Options = struct {
    client_id: []const u8 = "goheishamon",
    username: []const u8 = "",
    password: []const u8 = "",
    /// Go uses Paho's default keepalive (`MqttKeepalive` = 60 s).
    keepalive_s: u16 = 60,
    /// Clean session, as Paho defaults to. The broker keeps no state, so this
    /// client restores every subscription after each reconnect.
    clean_session: bool = true,
    /// Last Will and Testament: what the broker publishes if this client dies.
    /// Go sets `<base>/Status` = "offline", QoS 1, retained.
    will_topic: []const u8 = "",
    will_payload: []const u8 = "offline",
    will_qos: QoS = .at_least_once,
    will_retained: bool = true,
    /// Reconnect backoff bounds; doubled per failure, with jitter when the
    /// entropy gate is open.
    retry_min_ms: i64 = 1_000,
    retry_max_ms: i64 = 30_000,
    /// Wait for a PUBACK before re-sending. Go's blocking `publishTimeout` is
    /// 1 s per message; this is 10 s of not blocking.
    ack_timeout_ms: i64 = 10_000,
    /// Send a PINGREQ once nothing has been received, or nothing sent, for
    /// `keepalive` minus this. See `Session.pingDueMs` and `pingTimeoutMs`.
    ping_margin_ms: i64 = 5_000,
};

pub const Stats = struct {
    connects: u64 = 0,
    /// CONNACKs that were refused, with the reason code of the last one.
    connacks_refused: u64 = 0,
    last_connack_code: u8 = 0,
    connect_failures: u64 = 0,
    reconnects: u64 = 0,
    /// Publishes accepted into the outbox.
    queued: u64 = 0,
    /// Publishes refused for lack of room; the loop retries these.
    refused: u64 = 0,
    /// Queued values replaced by a newer one for the same topic.
    coalesced: u64 = 0,
    /// Packets handed to the transport in full.
    sent: u64 = 0,
    /// Monotonic time the last PUBLISH was handed to the transport in full; 0 if none.
    last_publish_ms: i64 = 0,
    received: u64 = 0,
    pings: u64 = 0,
    resends: u64 = 0,
    /// Inbound messages dropped as retained, duplicate or unrequested.
    dropped_inbound: u64 = 0,
    /// SUBSCRIBE packets sent, including the restores after reconnects.
    subscribes: u64 = 0,
};

/// Where a queued publish is. Public so the tests and the shutdown log can say
/// how many messages are waiting for the broker rather than just "pending".
pub const Phase = enum { free, queued, writing, awaiting_ack };

const Slot = struct {
    topic: [MAX_TOPIC]u8 = [_]u8{0} ** MAX_TOPIC,
    topic_len: u16 = 0,
    payload: [MAX_PAYLOAD]u8 = [_]u8{0} ** MAX_PAYLOAD,
    payload_len: u16 = 0,
    qos: QoS = .at_most_once,
    retained: bool = false,
    priority: u8 = PRIORITY_NORMAL,
    phase: Phase = .free,
    packet_id: u16 = 0,
    attempts: u8 = 0,
    sent_at_ms: i64 = 0,
    /// Arrival order, so the outbox stays FIFO within a priority.
    seq: u64 = 0,

    fn topicStr(self: *const Slot) []const u8 {
        return self.topic[0..self.topic_len];
    }
    fn payloadStr(self: *const Slot) []const u8 {
        return self.payload[0..self.payload_len];
    }
};

/// A PUBLISH received at QoS 2, kept until its PUBREL arrives.
const Received = struct {
    used: bool = false,
    id: u16 = 0,
    topic: [MAX_TOPIC]u8 = [_]u8{0} ** MAX_TOPIC,
    topic_len: u16 = 0,
    payload: [MAX_PAYLOAD]u8 = [_]u8{0} ** MAX_PAYLOAD,
    payload_len: u16 = 0,

    fn topicStr(self: *const Received) []const u8 {
        return self.topic[0..self.topic_len];
    }
    fn payloadStr(self: *const Received) []const u8 {
        return self.payload[0..self.payload_len];
    }
};

pub const Subscription = struct {
    topic: [MAX_TOPIC]u8 = [_]u8{0} ** MAX_TOPIC,
    len: u16 = 0,
    qos: QoS = .exactly_once,

    pub fn filter(self: *const Subscription) []const u8 {
        return self.topic[0..self.len];
    }
};

/// What the staged `tx` buffer holds, so finishing a write knows what to do with
/// the slot or state it belongs to.
const Staged = enum { none, publish, connect, subscribe, pingreq, disconnect, ack };

/// A PUBACK / PUBREC / PUBREL / PUBCOMP waiting for the write buffer.
const PendingAck = struct { packet_type: u8 = 0, id: u16 = 0 };

pub const Session = struct {
    opts: Options = .{},
    tp: transport.Transport,
    handler: ?Handler = null,
    stats: Stats = .{},
    state: SessionState = .closed,
    /// Position within `connecting`; see `Step`.
    step: Step = .idle,
    /// Why the last attempt failed; valid in `backoff`.
    why: Reason = .none,
    /// Subscriptions restored after every CONNACK.
    subs: [MAX_SUBSCRIPTIONS]Subscription = undefined,
    sub_count: usize = 0,

    outbox: [OUTBOX_LEN]Slot = [_]Slot{.{}} ** OUTBOX_LEN,
    next_seq: u64 = 1,
    next_packet_id: u16 = 1,
    /// Slot whose QoS 1 publish is waiting for a PUBACK.
    awaiting: ?usize = null,
    /// Whether DISCONNECT has gone out during the goodbye hand. Sent once: a broker
    /// that does not close the socket after it is not going to, and rewriting it
    /// every iteration would fill the socket buffer with a packet that is already
    /// on the wire.
    disconnect_sent: bool = false,

    /// Packet being written. `tx[tx_off..tx_len]` is still owed to the socket.
    tx: [MAX_TX]u8 = [_]u8{0} ** MAX_TX,
    tx_len: usize = 0,
    tx_off: usize = 0,
    staged: Staged = .none,
    staged_slot: ?usize = null,
    /// Acks that arrived due while `tx` was busy, oldest at `ack_head`.
    acks: [ACK_QUEUE_LEN]PendingAck = [_]PendingAck{.{}} ** ACK_QUEUE_LEN,
    ack_head: usize = 0,
    ack_len: usize = 0,

    rx: [MAX_RX]u8 = [_]u8{0} ** MAX_RX,
    rx_len: usize = 0,
    inbound: [QOS2_SLOTS]Received = undefined,

    last_rx_ms: i64 = 0,
    last_tx_ms: i64 = 0,
    next_retry_ms: i64 = 0,
    retry_ms: i64 = 1_000,
    deadline_ms: i64 = std.math.maxInt(i64),
    ping_awaiting: bool = false,
    /// When the outstanding PINGREQ was staged. The answer is timed from here,
    /// not from `last_tx_ms`: publishes written after the ping say nothing about
    /// whether the broker is still there, and must not postpone the verdict.
    ping_sent_ms: i64 = 0,
    /// Reconnect jitter comes from here when it is usable; a closed gate means no
    /// jitter, not no reconnect.
    jitter: ?*const Jitter = null,

    pub const Jitter = struct {
        ptr: *anyopaque,
        /// Uniform value in `[0, bound)`, or null when entropy is unavailable.
        below: *const fn (ptr: *anyopaque, bound: i64) ?i64,
    };

    pub fn init(tp: transport.Transport, opts: Options) Session {
        return .{
            .opts = opts,
            .tp = tp,
            .retry_ms = if (opts.retry_min_ms > 0) opts.retry_min_ms else 1_000,
            .inbound = [_]Received{.{}} ** QOS2_SLOTS,
        };
    }

    pub fn setHandler(self: *Session, h: ?Handler) void {
        self.handler = h;
    }

    /// Adds a topic filter to subscribe to after every CONNACK. Must be called
    /// before `start`; returns false when the list or the bound is full.
    pub fn subscribe(self: *Session, filter: []const u8, qos: QoS) bool {
        if (filter.len == 0 or filter.len > MAX_TOPIC) return false;
        if (self.sub_count >= MAX_SUBSCRIPTIONS) return false;
        var sub = Subscription{ .qos = qos };
        @memcpy(sub.topic[0..filter.len], filter);
        sub.len = @intCast(filter.len);
        self.subs[self.sub_count] = sub;
        self.sub_count += 1;
        return true;
    }

    /// Begins (or resumes) connecting. Cheap to call repeatedly: ignored unless
    /// the session is idle, in backoff or closed.
    pub fn start(self: *Session, now_ms: i64) void {
        switch (self.state) {
            .connecting, .online => return,
            .stopping => return,
            .closed, .backoff => {},
        }
        self.tx_len = 0;
        self.tx_off = 0;
        self.staged = .none;
        self.staged_slot = null;
        self.awaiting = null;
        self.disconnect_sent = false;
        self.rx_len = 0;
        self.why = .none;
        self.ping_awaiting = false;
        self.inbound_reset();
        self.ack_len = 0;
        self.deadline_ms = now_ms +| CONNECT_BUDGET_MS;
        self.state = .connecting;
        self.step = .dial;
        // Ask the transport to start: for TCP this creates the socket and issues
        // a non-blocking connect, for TLS it is the same through the wrapped
        // socket, and for an in-memory transport it does nothing.
        _ = self.tp.service(self.tp.ptr, now_ms);
    }

    fn inbound_reset(self: *Session) void {
        for (&self.inbound) |*r| r.* = .{};
    }

    /// Asks for a graceful shutdown: flush what is queued, send DISCONNECT, close.
    /// `service` does the work; `state` reaches `closed` when it is done or the
    /// budget ran out.
    pub fn stop(self: *Session, now_ms: i64) void {
        if (self.state == .closed) return;
        if (self.state != .online) {
            // Nothing to flush credibly: a session that never got to publish
            // should not hold the process open.
            self.finishStop();
            return;
        }
        self.state = .stopping;
        self.step = .draining;
        self.deadline_ms = now_ms +| FLUSH_BUDGET_MS;
    }

    /// The priority an unwritten queued message for `topic` carries, or null when
    /// nothing for that topic is waiting. A written message is no longer the
    /// daemon's to reorder.
    pub fn queuedPriority(self: *const Session, topic: []const u8) ?u8 {
        for (&self.outbox) |*slot| {
            if (slot.phase != .queued) continue;
            if (slot.topic_len != topic.len) continue;
            if (!std.mem.eql(u8, slot.topic[0..topic.len], topic)) continue;
            return slot.priority;
        }
        return null;
    }

    pub fn isOnline(self: *const Session) bool {
        return self.state == .online;
    }

    /// Queues a message for the broker.
    ///
    /// `error.NoRoom` is backpressure, not a fault: the caller keeps its value
    /// un-cached and offers it again later. A queued message for the same topic
    /// that has not reached the socket yet is *replaced*, so an outage leaves one
    /// message per topic instead of a burst of stale values.
    pub fn publish(
        self: *Session,
        topic: []const u8,
        payload: []const u8,
        qos: QoS,
        retained: bool,
        priority: u8,
    ) Error!void {
        if (topic.len == 0 or topic.len > MAX_TOPIC) return Error.TooLong;
        if (payload.len > MAX_PAYLOAD) return Error.TooLong;

        var free: ?usize = null;
        for (&self.outbox, 0..) |*slot, i| {
            if (slot.phase == .free) {
                if (free == null) free = i;
                continue;
            }
            // Only an unwritten slot may be replaced: once bytes are on the wire
            // their order relative to the next value is meaningful.
            if (slot.phase != .queued) continue;
            if (slot.qos != qos or slot.retained != retained) continue;
            if (!std.mem.eql(u8, slot.topicStr(), topic)) continue;
            @memcpy(slot.payload[0..payload.len], payload);
            slot.payload_len = @intCast(payload.len);
            slot.priority = @min(slot.priority, priority);
            self.stats.coalesced += 1;
            return;
        }

        const idx = free orelse {
            self.stats.refused += 1;
            return Error.NoRoom;
        };
        const slot = &self.outbox[idx];
        slot.* = .{};
        @memcpy(slot.topic[0..topic.len], topic);
        slot.topic_len = @intCast(topic.len);
        @memcpy(slot.payload[0..payload.len], payload);
        slot.payload_len = @intCast(payload.len);
        slot.qos = qos;
        slot.retained = retained;
        slot.priority = priority;
        slot.phase = .queued;
        slot.seq = self.next_seq;
        self.next_seq +|= 1;
        self.stats.queued += 1;
    }

    /// Publishes, treating a full outbox as the normal "not now" answer that the
    /// loop's callers already handle. Returns false when it was not taken.
    pub fn offer(
        self: *Session,
        topic: []const u8,
        payload: []const u8,
        qos: QoS,
        retained: bool,
        priority: u8,
    ) bool {
        self.publish(topic, payload, qos, retained, priority) catch return false;
        return true;
    }

    /// The state of one outbox slot, by index.
    pub fn phaseOf(self: *const Session, idx: usize) Phase {
        return self.outbox[idx].phase;
    }

    /// Publishes not yet handed to the socket.
    pub fn pending(self: *const Session) usize {
        var n: usize = 0;
        for (self.outbox) |slot| {
            if (slot.phase == .queued) n += 1;
        }
        return n;
    }

    /// Whether a queued publish could go out now. One QoS 1 publish may be
    /// unacknowledged at a time, and until its ack arrives the rest of the queue
    /// waits for the broker, not for the socket.
    fn sendable(self: *const Session) bool {
        return self.awaiting == null and self.pending() > 0;
    }

    /// Whether the loop should poll the socket for writability: only when room in
    /// the send buffer is what the next byte waits for. A socket with room is
    /// always writable, so asking without need turns `poll` into a busy loop.
    pub fn wantsWrite(self: *const Session) bool {
        return self.writing() or (self.state == .online and self.sendable());
    }

    /// Absolute time this session wants to run next, `maxInt` when it has
    /// nothing due. The loop folds it into the poll deadline, so a keepalive, a
    /// retry or an expired ack is never late. A packet the socket would not take
    /// is not due: `wantsWrite` is what brings the loop back for it, and the only
    /// times left are the ones that give up on it.
    pub fn nextDeadline(self: *const Session, now_ms: i64) i64 {
        return switch (self.state) {
            .closed => std.math.maxInt(i64),
            .backoff => self.next_retry_ms,
            .connecting => self.connectWake(now_ms),
            .stopping => blk: {
                // The goodbye hand is a sequence too: every step of it that is not
                // blocked on the socket, the final close included, can run now and
                // must not wait for the flush budget to expire.
                break :blk if (self.writing()) self.deadline_ms else now_ms;
            },
            .online => blk: {
                var best: i64 = std.math.maxInt(i64);
                const keepalive_ms: i64 = @as(i64, self.opts.keepalive_s) * 1000;
                if (self.writing()) {
                    // A ping or a resend that falls due now waits for this write, so
                    // neither may set the time: `keepalive` ends the session a ping
                    // timeout after the ping was sent, or was due.
                    if (keepalive_ms > 0) {
                        const from = if (self.ping_awaiting) self.ping_sent_ms else self.pingDueMs(keepalive_ms);
                        best = from +| pingTimeoutMs(keepalive_ms);
                    }
                    break :blk best;
                }
                if (self.ack_len > 0 or self.sendable()) best = now_ms;
                if (keepalive_ms > 0) {
                    if (self.ping_awaiting) {
                        best = @min(best, self.ping_sent_ms +| pingTimeoutMs(keepalive_ms));
                    } else {
                        best = @min(best, self.pingDueMs(keepalive_ms));
                    }
                }
                if (self.awaiting) |idx| {
                    best = @min(best, self.outbox[idx].sent_at_ms +| self.opts.ack_timeout_ms);
                }
                break :blk best;
            },
        };
    }

    /// Descriptor for the loop's `poll`, or null while there is none.
    pub fn fd(self: *Session) ?std.posix.fd_t {
        return self.tp.fd(self.tp.ptr);
    }

    /// Advances whatever is due. Never blocks: at most one connect step, one
    /// handshake step, one write attempt per packet, and a bounded read of what
    /// the socket already holds.
    pub fn service(self: *Session, now_ms: i64) void {
        switch (self.state) {
            .closed => return,
            .backoff => {
                if (now_ms >= self.next_retry_ms) self.start(now_ms);
            },
            .connecting => {
                self.flushWrite(now_ms);
                if (self.state != .connecting) return;
                self.readPackets(now_ms);
                if (self.state != .connecting) return;
                self.flushAcks(now_ms);
                if (self.state != .connecting) return;
                self.serviceStep(now_ms);
            },
            .online => {
                self.flushWrite(now_ms);
                if (self.state != .online) return;
                self.readPackets(now_ms);
                if (self.state != .online) return;
                // The broker is waiting for these; they go before anything new.
                self.flushAcks(now_ms);
                if (self.state != .online) return;
                self.expireAck(now_ms);
                if (self.state != .online) return;
                self.keepalive(now_ms);
                if (self.state != .online) return;
                self.sendQueued(now_ms);
            },
            .stopping => self.serviceStopping(now_ms),
        }
    }

    /// One move of the connection sequence. Every branch either advances `step`
    /// or ends the attempt; none of them can repeat work already done.
    /// When the connection machine can act without waiting for anything.
    ///
    /// One step of the handshake runs per `service` call, so a step that is ready
    /// to write must not sit until the handshake budget: on the device that would
    /// add a whole poll interval (3 s by default) to CONNECT and again to
    /// SUBSCRIBE, and the availability topic would go online seconds after the
    /// broker did.
    fn connectWake(self: *const Session, now_ms: i64) i64 {
        if (self.writing()) return self.deadline_ms;
        if (self.ack_len > 0) return now_ms;
        return switch (self.step) {
            .send_connect, .send_subscribe => now_ms,
            // A transport that settled before this step looked at it has nothing
            // left to announce through its descriptor.
            .dial => switch (self.tp.state(self.tp.ptr)) {
                .ready, .failed => now_ms,
                else => self.deadline_ms,
            },
            else => self.deadline_ms,
        };
    }

    fn serviceStep(self: *Session, now_ms: i64) void {
        switch (self.step) {
            .dial => {
                const st = self.tp.service(self.tp.ptr, now_ms);
                if (st == .ready) {
                    self.step = .send_connect;
                    return;
                }
                if (st == .failed) {
                    self.fail(now_ms, self.tp.reason(self.tp.ptr));
                    return;
                }
                if (now_ms >= self.deadline_ms) self.fail(now_ms, .conn_timeout);
            },
            .send_connect => {
                if (self.staged != .none) return; // a short write is still going
                self.sendConnect(now_ms);
                self.step = .wait_connack;
            },
            .wait_connack, .wait_suback => {
                if (self.staged != .none) return; // SUBSCRIBE or CONNECT unwritten
                if (now_ms >= self.deadline_ms) self.fail(now_ms, .conn_timeout);
            },
            .send_subscribe => {
                if (self.staged != .none) return;
                self.sendSubscribe(now_ms);
            },
            .idle, .draining => {
                // `online` and `stopping` own those; reaching here means a state
                // transition was missed, so end the attempt rather than spin.
                self.fail(now_ms, .io);
            },
        }
    }

    fn serviceStopping(self: *Session, now_ms: i64) void {
        self.flushWrite(now_ms);
        if (self.state != .stopping) return;
        if (self.tx_len > self.tx_off) {
            // Still draining a packet the socket would not take. If the deadline
            // passed, give up on it.
            if (now_ms >= self.deadline_ms) {
                self.finishStop();
                return;
            }
            self.readPackets(now_ms);
            return;
        }
        if (self.staged == .disconnect) {
            self.finishStop();
            return;
        }
        if (self.disconnect_sent) {
            // The goodbye is on the wire. Wait for the last byte the socket may
            // still owe, then be done: there is nothing left to flush that the
            // broker has not already been given.
            if (self.tx_len == self.tx_off and self.staged == .none) {
                self.finishStop();
                return;
            }
            if (now_ms >= self.deadline_ms) self.finishStop();
            return;
        }
        if (self.ack_len > 0) {
            self.flushAcks(now_ms);
            if (self.state != .stopping or self.writing()) return;
        }
        if (self.pending() > 0) {
            self.sendQueued(now_ms);
            if (self.tx_len > self.tx_off) return;
        }
        if (now_ms >= self.deadline_ms) {
            self.finishStop();
            return;
        }
        self.sendDisconnect(now_ms);
        self.disconnect_sent = true;
    }

    fn finishStop(self: *Session) void {
        self.tp.close(self.tp.ptr);
        self.step = .idle;
        self.tx_len = 0;
        self.tx_off = 0;
        self.staged = .none;
        self.staged_slot = null;
        self.awaiting = null;
        self.ack_len = 0;
        self.state = .closed;
    }

    /// CONNECT, with the Last Will that makes the broker announce the daemon as
    /// gone when it dies without saying goodbye.
    fn sendConnect(self: *Session, now_ms: i64) void {
        var info: c.MQTTConnectInfo_t = .{
            .cleanSession = self.opts.clean_session,
            .keepAliveSeconds = self.opts.keepalive_s,
            .pClientIdentifier = @ptrCast(self.opts.client_id.ptr),
            .clientIdentifierLength = @intCast(self.opts.client_id.len),
            .pUserName = if (self.opts.username.len == 0) null else @ptrCast(self.opts.username.ptr),
            .userNameLength = @intCast(self.opts.username.len),
            .pPassword = if (self.opts.password.len == 0) null else @ptrCast(self.opts.password.ptr),
            .passwordLength = @intCast(self.opts.password.len),
        };

        const will_ok = self.opts.will_topic.len > 0 and
            self.opts.will_topic.len <= MAX_TOPIC and
            self.opts.will_payload.len <= MAX_PAYLOAD;
        var will: c.MQTTPublishInfo_t = .{
            .qos = qosToC(self.opts.will_qos),
            .retain = self.opts.will_retained,
            .dup = false,
            .pTopicName = @ptrCast(self.opts.will_topic.ptr),
            .topicNameLength = @intCast(self.opts.will_topic.len),
            .pPayload = @ptrCast(self.opts.will_payload.ptr),
            .payloadLength = self.opts.will_payload.len,
        };
        const will_ptr: ?*const c.MQTTPublishInfo_t = if (will_ok) &will else null;

        var remaining: usize = 0;
        var size: usize = 0;
        if (c.MQTT_GetConnectPacketSize(&info, will_ptr, &remaining, &size) != c.MQTTSuccess or
            size > self.tx.len)
        {
            self.fail(now_ms, .io);
            return;
        }
        var buf = c.MQTTFixedBuffer_t{ .pBuffer = &self.tx[0], .size = size };
        if (c.MQTT_SerializeConnect(&info, will_ptr, remaining, &buf) != c.MQTTSuccess) {
            self.fail(now_ms, .io);
            return;
        }
        self.stats.connects += 1;
        self.stage(size, .connect, null, now_ms);
    }

    /// Restores the subscriptions after every CONNACK, which is what a clean
    /// session requires.
    fn sendSubscribe(self: *Session, now_ms: i64) void {
        if (self.sub_count == 0) {
            self.goOnline(now_ms);
            return;
        }
        var list: [MAX_SUBSCRIPTIONS]c.MQTTSubscribeInfo_t = undefined;
        for (0..self.sub_count) |i| {
            const f = self.subs[i].filter();
            list[i] = .{
                .qos = qosToC(self.subs[i].qos),
                .pTopicFilter = @ptrCast(f.ptr),
                .topicFilterLength = @intCast(f.len),
            };
        }
        var remaining: usize = 0;
        var size: usize = 0;
        if (c.MQTT_GetSubscribePacketSize(&list, self.sub_count, &remaining, &size) != c.MQTTSuccess or
            size > self.tx.len)
        {
            self.fail(now_ms, .io);
            return;
        }
        var buf = c.MQTTFixedBuffer_t{ .pBuffer = &self.tx[0], .size = size };
        if (c.MQTT_SerializeSubscribe(&list, self.sub_count, self.allocPacketId(), remaining, &buf) !=
            c.MQTTSuccess)
        {
            self.fail(now_ms, .io);
            return;
        }
        self.stats.subscribes += 1;
        self.stage(size, .subscribe, null, now_ms);
        self.step = .wait_suback;
    }

    fn goOnline(self: *Session, now_ms: i64) void {
        self.state = .online;
        self.step = .idle;
        self.onOnline(now_ms);
    }

    fn sendPing(self: *Session, now_ms: i64) void {
        var buf = c.MQTTFixedBuffer_t{ .pBuffer = &self.tx[0], .size = 2 };
        if (c.MQTT_SerializePingreq(&buf) != c.MQTTSuccess) return;
        self.stats.pings += 1;
        self.ping_awaiting = true;
        self.ping_sent_ms = now_ms;
        self.stage(2, .pingreq, null, now_ms);
    }

    fn sendDisconnect(self: *Session, now_ms: i64) void {
        var buf = c.MQTTFixedBuffer_t{ .pBuffer = &self.tx[0], .size = 2 };
        if (c.MQTT_SerializeDisconnect(&buf) != c.MQTTSuccess) {
            self.finishStop();
            return;
        }
        self.stage(2, .disconnect, null, now_ms);
    }

    /// PUBACK / PUBREC / PUBREL / PUBCOMP: four bytes, and they must not wait
    /// behind queued publishes, because the broker is waiting for them.
    ///
    /// They are decided while parsing, which can happen while another packet is
    /// half written. Staging over it would splice the ack into the middle of
    /// that packet, so the ack is queued and `flushAcks` writes it as soon as
    /// `tx` is free, in the order the acks were owed.
    fn sendAck(self: *Session, packet_type: u8, id: u16, now_ms: i64) void {
        if (id == 0) return;
        if (self.ack_len == 0 and !self.writing()) {
            self.stageAck(packet_type, id, now_ms);
            return;
        }
        if (self.ack_len == ACK_QUEUE_LEN) {
            // Dropping it would leave the broker's handshake hanging, and there
            // is nowhere else to put it: start over rather than lie.
            self.fail(now_ms, .io);
            return;
        }
        self.acks[(self.ack_head + self.ack_len) % ACK_QUEUE_LEN] = .{ .packet_type = packet_type, .id = id };
        self.ack_len += 1;
    }

    fn stageAck(self: *Session, packet_type: u8, id: u16, now_ms: i64) void {
        var buf = c.MQTTFixedBuffer_t{ .pBuffer = &self.tx[0], .size = ACK_SIZE };
        if (c.MQTT_SerializeAck(&buf, packet_type, id) != c.MQTTSuccess) return;
        self.stage(ACK_SIZE, .ack, null, now_ms);
    }

    /// Writes queued acks while the write buffer is free. Each one is tried at
    /// once, so a socket with room drains the queue in one call.
    fn flushAcks(self: *Session, now_ms: i64) void {
        while (self.ack_len > 0 and !self.writing() and self.active()) {
            const a = self.acks[self.ack_head];
            self.ack_head = (self.ack_head + 1) % ACK_QUEUE_LEN;
            self.ack_len -= 1;
            self.stageAck(a.packet_type, a.id, now_ms);
        }
    }

    /// Whether a packet is staged and not yet fully handed to the transport.
    /// Nothing else may be staged until it is: `tx` holds one packet.
    fn writing(self: *const Session) bool {
        return self.tx_len > self.tx_off or self.staged != .none;
    }

    fn onOnline(self: *Session, now_ms: i64) void {
        self.retry_ms = self.opts.retry_min_ms;
        self.why = .none;
        self.last_rx_ms = now_ms;
        self.last_tx_ms = now_ms;
        self.ping_awaiting = false;
        self.deadline_ms = std.math.maxInt(i64);
    }

    fn allocPacketId(self: *Session) u16 {
        const id = self.next_packet_id;
        self.next_packet_id = if (self.next_packet_id == std.math.maxInt(u16)) 1 else self.next_packet_id + 1;
        return id;
    }

    /// Stages `tx[0..len]` for writing and tries the first write immediately.
    fn stage(self: *Session, len: usize, kind: Staged, slot: ?usize, now_ms: i64) void {
        self.tx_len = len;
        self.tx_off = 0;
        self.staged = kind;
        self.staged_slot = slot;
        self.last_tx_ms = now_ms;
        if (kind == .publish) {
            if (slot) |i| self.outbox[i].phase = .writing;
        }
        self.flushWrite(now_ms);
    }

    fn flushWrite(self: *Session, now_ms: i64) void {
        while (self.tx_off < self.tx_len) {
            const n = self.tp.write(self.tp.ptr, self.tx[self.tx_off..self.tx_len]) catch |err| {
                switch (err) {
                    TError.WouldBlock => return,
                    TError.Closed => {
                        self.fail(now_ms, .closed);
                        return;
                    },
                    else => {
                        self.fail(now_ms, .io);
                        return;
                    },
                }
            };
            if (n == 0) {
                self.fail(now_ms, .closed);
                return;
            }
            self.tx_off += n;
            if (self.tx_off < self.tx_len) continue;
            self.tx_len = 0;
            self.tx_off = 0;
            self.completeStage(now_ms);
            return;
        }
        if (self.tx_len == 0 and self.staged != .none) self.completeStage(now_ms);
    }

    /// The staged packet reached the socket.
    fn completeStage(self: *Session, now_ms: i64) void {
        const kind = self.staged;
        const slot = self.staged_slot;
        self.staged = .none;
        self.staged_slot = null;
        switch (kind) {
            .publish => {
                const i = slot orelse return;
                self.stats.sent += 1;
                self.stats.last_publish_ms = now_ms;
                if (self.outbox[i].qos == .at_most_once) {
                    self.outbox[i] = .{};
                } else {
                    self.outbox[i].phase = .awaiting_ack;
                    self.outbox[i].sent_at_ms = now_ms;
                    self.awaiting = i;
                }
            },
            .connect, .subscribe, .pingreq, .ack, .none => {},
            .disconnect => {},
        }
    }

    /// Reads what the socket holds and parses whole packets out of it.
    fn readPackets(self: *Session, now_ms: i64) void {
        var guard: usize = 0;
        while (guard < 8) : (guard += 1) {
            if (self.rx_len >= self.rx.len) {
                // More than one maximum packet buffered: the peer exceeded our
                // bound, which is a protocol problem, not a reason to drop data.
                self.fail(now_ms, .io);
                return;
            }
            const n = self.tp.read(self.tp.ptr, self.rx[self.rx_len..]) catch |err| {
                switch (err) {
                    TError.WouldBlock => return,
                    TError.Closed => {
                        self.fail(now_ms, .closed);
                        return;
                    },
                    else => {
                        self.fail(now_ms, .io);
                        return;
                    },
                }
            };
            if (n == 0) return;
            self.rx_len += n;
            self.last_rx_ms = now_ms;
            self.ping_awaiting = false;
            self.parsePackets(now_ms);
            if (!self.active()) return;
        }
    }

    /// Whether this session still owns the socket for reading.
    pub fn active(self: *const Session) bool {
        return self.state == .online or self.state == .connecting or self.state == .stopping;
    }

    fn parsePackets(self: *Session, now_ms: i64) void {
        while (true) {
            if (self.rx_len > 0 and !Header.isFromServer(self.rx[0])) {
                self.fail(now_ms, .io);
                return;
            }
            const scanned = Header.scan(self.rx[0..self.rx_len]);
            const hdr = switch (scanned) {
                .incomplete => return,
                .malformed, .too_large => {
                    self.fail(now_ms, .io);
                    return;
                },
                .header => |h| h,
            };
            if (hdr.total > self.rx_len) return; // incomplete: wait for more
            const body = self.rx[hdr.header_len..hdr.total];
            self.handlePacket(hdr.type, body, now_ms);
            if (self.rx_len < hdr.total) {
                // Handling the packet ended the session, which cleared the
                // buffer: there is nothing left to shift.
                self.rx_len = 0;
                return;
            }
            const rest = self.rx_len - hdr.total;
            std.mem.copyForwards(u8, self.rx[0..rest], self.rx[hdr.total..self.rx_len]);
            self.rx_len = rest;
            if (!self.active()) return;
        }
    }

    /// `body` is everything after the fixed header: exactly the remaining length,
    /// still inside the receive buffer, which coreMQTT decodes in place.
    fn handlePacket(self: *Session, pkt_type: u8, body: []const u8, now_ms: i64) void {
        self.stats.received += 1;
        // The type nibble says what the packet is; the low nibble carries flags,
        // so a QoS 1 PUBLISH arrives as 0x32 and a PUBREL as 0x62. coreMQTT
        // compares whole bytes, and PUBREL is defined with its flags set.
        const kind = pkt_type & 0xF0;
        var info = c.MQTTPacketInfo_t{
            .type = if (kind == 0x60) c.MQTT_PACKET_TYPE_PUBREL else pkt_type,
            // coreMQTT only reads `remainingLength` bytes from here; the packet
            // stays in this session's own receive buffer, which outlives the call.
            .pRemainingData = @constCast(@ptrCast(body.ptr)),
            .remainingLength = body.len,
            .headerLength = 0,
        };
        var id: u16 = 0;
        switch (kind) {
            0x20 => {
                var session_present: bool = false;
                const st = c.MQTT_DeserializeAck(&info, null, &session_present);
                if (st == c.MQTTServerRefused) {
                    // The broker answered and said no: retrying immediately would
                    // be a self-inflicted outage, so back off like any failure.
                    self.stats.connacks_refused += 1;
                    self.stats.last_connack_code = if (body.len >= 2) body[1] else 255;
                    self.fail(now_ms, .io);
                    return;
                }
                if (st != c.MQTTSuccess) {
                    self.fail(now_ms, .io);
                    return;
                }
                if (self.step != .wait_connack) {
                    // A CONNACK we were not waiting for means the stream is out of
                    // step with the broker; anything else would be guesswork.
                    self.fail(now_ms, .io);
                    return;
                }
                self.step = .send_subscribe;
                self.serviceStep(now_ms);
            },
            0x90 => {
                if (c.MQTT_DeserializeAck(&info, &id, null) != c.MQTTSuccess) {
                    // A malformed or failed SUBACK means the command topics may be
                    // dead. Reconnect and subscribe again rather than publish
                    // telemetry into a session that cannot be controlled.
                    self.fail(now_ms, .io);
                    return;
                }
                // MQTT 3.1.1 puts the granted QoS, or 0x80 for a failure, in the
                // byte after the packet identifier. A refused subscription would
                // leave the daemon uncontrolled, which is worse than an obvious
                // reconnect attempt.
                if (body.len >= 4 and body[3] == 0x80) {
                    self.fail(now_ms, .io);
                    return;
                }
                if (self.step == .wait_suback) self.goOnline(now_ms);
            },
            0xD0 => {
                if (c.MQTT_DeserializeAck(&info, null, null) != c.MQTTSuccess) {
                    self.fail(now_ms, .io);
                    return;
                }
                self.ping_awaiting = false;
            },
            0x40, 0x70 => {
                if (c.MQTT_DeserializeAck(&info, &id, null) == c.MQTTSuccess) {
                    self.ackPublished(id);
                }
            },
            0x50 => {
                // Outbound QoS 2 is never used, so this is only courtesy: answer
                // so the broker can forget it instead of retrying.
                if (c.MQTT_DeserializeAck(&info, &id, null) == c.MQTTSuccess) {
                    self.sendAck(c.MQTT_PACKET_TYPE_PUBREL, id, now_ms);
                }
            },
            0x60 => {
                if (c.MQTT_DeserializeAck(&info, &id, null) != c.MQTTSuccess) return;
                if (self.takeInbound(id)) |idx| {
                    const msg = self.inbound[idx];
                    self.inbound[idx] = .{};
                    self.dispatch(msg.topicStr(), msg.payloadStr(), .exactly_once, false, now_ms);
                }
                self.sendAck(c.MQTT_PACKET_TYPE_PUBCOMP, id, now_ms);
            },
            0x30 => self.handlePublish(&info, now_ms),
            else => self.stats.dropped_inbound += 1,
        }
    }

    fn handlePublish(self: *Session, info: *c.MQTTPacketInfo_t, now_ms: i64) void {
        var id: u16 = 0;
        var pinfo: c.MQTTPublishInfo_t = undefined;
        if (c.MQTT_DeserializePublish(info, &id, &pinfo) != c.MQTTSuccess) {
            self.fail(now_ms, .io);
            return;
        }
        const topic = slice(pinfo.pTopicName, pinfo.topicNameLength);
        const payload = slice(@ptrCast(pinfo.pPayload), pinfo.payloadLength);
        const qos = qosFrom(pinfo.qos);
        if (topic.len == 0 or topic.len > MAX_TOPIC or payload.len > MAX_PAYLOAD) {
            self.stats.dropped_inbound += 1;
            return;
        }

        // A broker replays retained messages when a subscription is (re)made. On
        // a command topic that drives the heat pump from a switch somebody left
        // on, possibly months ago, so it is dropped. Go has no such check.
        if (pinfo.retain and self.isCommandTopic(topic)) {
            self.stats.dropped_inbound += 1;
            // Acknowledge it anyway: a broker that never gets an answer for a
            // retained message would send it again forever.
            if (pinfo.qos == c.MQTTQoS1) self.sendAck(c.MQTT_PACKET_TYPE_PUBACK, id, now_ms);
            if (pinfo.qos == c.MQTTQoS2) self.sendAck(c.MQTT_PACKET_TYPE_PUBREC, id, now_ms);
            return;
        }

        switch (qos) {
            .at_most_once => self.dispatch(topic, payload, qos, pinfo.retain, now_ms),
            .at_least_once => {
                self.dispatch(topic, payload, qos, pinfo.retain, now_ms);
                self.sendAck(c.MQTT_PACKET_TYPE_PUBACK, id, now_ms);
            },
            .exactly_once => {
                if (self.hasInbound(id)) {
                    // A re-sent PUBLISH for a handshake already started: send
                    // PUBREC again and do not store it a second time.
                    self.sendAck(c.MQTT_PACKET_TYPE_PUBREC, id, now_ms);
                    self.stats.dropped_inbound += 1;
                    return;
                }
                if (!self.storeInbound(id, topic, payload)) {
                    // No room to remember the handshake. Saying nothing lets the
                    // broker retry, which is better than delivering twice.
                    return;
                }
                self.sendAck(c.MQTT_PACKET_TYPE_PUBREC, id, now_ms);
            },
        }
    }

    /// Whether a QoS 2 handshake for this identifier is already open.
    fn hasInbound(self: *const Session, id: u16) bool {
        for (&self.inbound) |*r| {
            if (r.used and r.id == id) return true;
        }
        return false;
    }

    fn storeInbound(self: *Session, id: u16, topic: []const u8, payload: []const u8) bool {
        for (&self.inbound) |*r| {
            if (r.used) continue;
            r.* = .{};
            r.used = true;
            r.id = id;
            @memcpy(r.topic[0..topic.len], topic);
            r.topic_len = @intCast(topic.len);
            @memcpy(r.payload[0..payload.len], payload);
            r.payload_len = @intCast(payload.len);
            return true;
        }
        return false;
    }

    fn takeInbound(self: *Session, id: u16) ?usize {
        for (&self.inbound, 0..) |*r, i| {
            if (r.used and r.id == id) return i;
        }
        return null;
    }

    fn dispatch(
        self: *Session,
        topic: []const u8,
        payload: []const u8,
        qos: QoS,
        retained: bool,
        now_ms: i64,
    ) void {
        _ = now_ms;
        if (!self.isCommandTopic(topic)) {
            // A wildcard subscription can deliver anything; acting on a topic we
            // did not ask for is not acceptable.
            self.stats.dropped_inbound += 1;
            return;
        }
        const h = self.handler orelse {
            self.stats.dropped_inbound += 1;
            return;
        };
        h.on_message(h.ptr, .{
            .topic = topic,
            .payload = payload,
            .qos = qos,
            .retained = retained,
        });
    }

    fn isCommandTopic(self: *const Session, topic: []const u8) bool {
        for (0..self.sub_count) |i| {
            if (topicMatches(self.subs[i].filter(), topic)) return true;
        }
        return false;
    }

    /// When the next PINGREQ is due: once *either* direction has been quiet for
    /// the ping interval. Received silence is what matters for liveness — a
    /// session that only publishes QoS 0 telemetry gets nothing back, so the
    /// writes alone would never prove the broker is there — and sent silence is
    /// what MQTT 3.1.1 §3.1.2.10 requires us to fill within the keepalive.
    ///
    /// The interval is `keepalive - ping_margin_ms`, but never under half the
    /// keepalive, so a short keepalive cannot turn into a ping per iteration.
    /// Either way an answered ping moves both clocks forward, so there is at
    /// most one ping per interval.
    fn pingDueMs(self: *const Session, keepalive_ms: i64) i64 {
        const interval = @max(keepalive_ms -| self.opts.ping_margin_ms, @divTrunc(keepalive_ms, 2));
        return @min(self.last_rx_ms, self.last_tx_ms) +| interval;
    }

    fn keepalive(self: *Session, now_ms: i64) void {
        const keepalive_ms: i64 = @as(i64, self.opts.keepalive_s) * 1000;
        if (keepalive_ms == 0) return; // disabled: the broker's own timeout decides
        const timeout_ms = pingTimeoutMs(keepalive_ms);
        if (self.ping_awaiting) {
            // Nothing at all came back in time after the PINGREQ: the link is
            // dead even though the socket looks open. Timed from the ping, so
            // telemetry written since cannot keep a half-open session alive.
            if (now_ms -| self.ping_sent_ms >= timeout_ms) self.fail(now_ms, .closed);
            return;
        }
        const due = self.pingDueMs(keepalive_ms);
        if (now_ms < due) return;
        if (self.writing()) {
            // A packet is partly on the wire; staging the ping now would
            // overwrite the rest of it and corrupt the stream. It goes out when
            // the write finishes. A write that has not finished by the time the
            // ping itself would have timed out means the peer stopped reading.
            if (now_ms -| due >= timeout_ms) self.fail(now_ms, .closed);
            return;
        }
        self.sendPing(now_ms);
    }

    /// An unacknowledged QoS 1 publish: re-send it, then give up on the session.
    fn expireAck(self: *Session, now_ms: i64) void {
        const idx = self.awaiting orelse return;
        const slot = &self.outbox[idx];
        if (now_ms -| slot.sent_at_ms < self.opts.ack_timeout_ms) return;
        // The resend is staged into `tx`, which still holds a partly written
        // packet: wait for it. A write that never finishes is the keepalive's
        // to end, and it does.
        if (self.writing()) return;
        if (slot.attempts >= PUBLISH_RETRY_MAX) {
            self.awaiting = null;
            slot.phase = .queued;
            self.fail(now_ms, .closed);
            return;
        }
        slot.attempts += 1;
        self.stats.resends += 1;
        self.awaiting = null;
        slot.phase = .queued;
        self.serializeSlot(idx, true, now_ms);
    }

    /// Writes the next queued publish. Status messages overtake telemetry, so
    /// availability is not stuck behind a burst of values after a reconnect.
    fn sendQueued(self: *Session, now_ms: i64) void {
        if (self.tx_len > self.tx_off) return; // a short write is still going
        if (self.staged != .none) return;
        if (self.awaiting != null) return; // one unacknowledged QoS > 0 at a time
        var best: ?usize = null;
        for (&self.outbox, 0..) |*slot, i| {
            if (slot.phase != .queued) continue;
            const b = best orelse {
                best = i;
                continue;
            };
            const cur = &self.outbox[b];
            const better = (slot.priority < cur.priority) or
                (slot.priority == cur.priority and slot.seq < cur.seq);
            if (better) best = i;
        }
        const idx = best orelse return;
        self.serializeSlot(idx, false, now_ms);
    }

    fn serializeSlot(self: *Session, idx: usize, dup: bool, now_ms: i64) void {
        const slot = &self.outbox[idx];
        var pinfo = c.MQTTPublishInfo_t{
            .qos = qosToC(slot.qos),
            .retain = slot.retained,
            .dup = dup,
            .pTopicName = @ptrCast(slot.topic[0..slot.topic_len].ptr),
            .topicNameLength = slot.topic_len,
            .pPayload = @ptrCast(slot.payload[0..slot.payload_len].ptr),
            .payloadLength = slot.payload_len,
        };
        var remaining: usize = 0;
        var size: usize = 0;
        if (c.MQTT_GetPublishPacketSize(&pinfo, &remaining, &size) != c.MQTTSuccess or size > self.tx.len) {
            // coreMQTT refuses a QoS 0 packet with an id, and a topic or payload
            // above the protocol limit. Neither is the daemon's own bound, so the
            // message is dropped rather than corrupting the stream.
            slot.* = .{};
            self.stats.dropped_inbound += 1;
            return;
        }
        if (slot.qos != .at_most_once and slot.packet_id == 0) {
            slot.packet_id = self.allocPacketId();
        }
        var buf = c.MQTTFixedBuffer_t{ .pBuffer = &self.tx[0], .size = size };
        if (c.MQTT_SerializePublish(&pinfo, slot.packet_id, remaining, &buf) != c.MQTTSuccess) {
            slot.* = .{};
            self.stats.dropped_inbound += 1;
            return;
        }
        self.stage(size, .publish, idx, now_ms);
    }

    fn ackPublished(self: *Session, id: u16) void {
        const idx = self.awaiting orelse return;
        if (self.outbox[idx].packet_id != id) return; // an ack for something else
        self.outbox[idx] = .{};
        self.awaiting = null;
    }

    /// The session is broken: close it, keep what is queued (latest-wins will
    /// send it after the reconnect), and back off before trying again.
    fn fail(self: *Session, now_ms: i64, why: Reason) void {
        if (self.state == .closed) return;

        if (self.state == .stopping) {
            // Goodbye is not a connection to re-establish. Once the daemon has been
            // asked to stop, a transport failure ends the session: the broker's last
            // will is what announces the device, and re-dialling would hold the
            // process open for another handshake it was told not to start.
            self.stats.connect_failures += 1;
            self.tp.close(self.tp.ptr);
            self.finishStop();
            return;
        }

        if (why != .none) self.why = why;
        switch (self.state) {
            .online => self.stats.reconnects += 1,
            .backoff => {},
            else => self.stats.connect_failures += 1,
        }
        self.tp.close(self.tp.ptr);
        // A packet that got only partly out may or may not have reached the
        // broker. QoS 1 allows the duplicate and QoS 0 does not matter, so the
        // slot goes back in the queue instead of being lost.
        for (&self.outbox) |*slot| {
            if (slot.phase == .writing or slot.phase == .awaiting_ack) slot.phase = .queued;
        }
        self.awaiting = null;
        self.tx_len = 0;
        self.tx_off = 0;
        self.staged = .none;
        self.staged_slot = null;
        self.rx_len = 0;
        for (&self.inbound) |*r| r.* = .{};
        self.ack_len = 0;
        self.ping_awaiting = false;
        self.step = .idle;
        self.nextRetry(now_ms);
        self.state = .backoff;
    }

    /// Doubles the wait between attempts, capped, with optional jitter so a
    /// building of devices that lost power together does not reconnect in step.
    fn nextRetry(self: *Session, now_ms: i64) void {
        var delay = self.retry_ms;
        if (self.jitter) |j| {
            if (j.below(j.ptr, @divTrunc(delay, 4))) |extra| delay += extra;
        }
        self.next_retry_ms = now_ms +| delay;
        self.retry_ms = @min(self.retry_ms * 2, self.opts.retry_max_ms);
        self.deadline_ms = self.next_retry_ms;
    }

    /// Topics of the publishes the broker never took, for the shutdown log.
    pub fn dumpPending(self: *const Session, buf: []u8) []const u8 {
        var w: usize = 0;
        for (self.outbox) |slot| {
            if (slot.phase != .queued) continue;
            const rest = if (w < buf.len) buf[w..] else break;
            const printed = std.fmt.bufPrint(rest, "{s} ", .{slot.topicStr()}) catch break;
            w += printed.len;
        }
        return buf[0..w];
    }
};

/// How long a PINGREQ may go unanswered before the session is declared dead:
/// half the keepalive, at least 10 s, never more than the keepalive itself.
///
/// MQTT 3.1.1 §3.1.2.10 only asks for "a reasonable amount of time". A healthy
/// link answers in one round trip, so 10 s is generous even over a congested
/// mesh; half the keepalive is what keeps the whole detection, ping interval
/// plus this wait (55 s + 30 s at the default 60 s), inside the broker's own
/// 1.5 × keepalive limit, so the device notices a dead link no later than the
/// broker publishes its Last Will.
pub fn pingTimeoutMs(keepalive_ms: i64) i64 {
    return @min(@max(@divTrunc(keepalive_ms, 2), 10_000), keepalive_ms);
}

fn slice(ptr: ?[*]const u8, len: usize) []const u8 {
    const p = ptr orelse return &[_]u8{};
    if (len == 0) return &[_]u8{};
    return p[0..len];
}

fn qosToC(q: QoS) c.MQTTQoS_t {
    return switch (q) {
        .at_most_once => c.MQTTQoS0,
        .at_least_once => c.MQTTQoS1,
        .exactly_once => c.MQTTQoS2,
    };
}

fn qosFrom(q: c.MQTTQoS_t) QoS {
    return switch (q) {
        c.MQTTQoS0 => .at_most_once,
        c.MQTTQoS1 => .at_least_once,
        else => .exactly_once,
    };
}

/// Fixed header: the packet type byte, then the remaining length as MQTT's
/// variable-length integer (up to four bytes).
///
/// coreMQTT's own `MQTT_GetIncomingPacketTypeAndLength` pulls bytes from the
/// transport one at a time, which assumes it may block until they arrive. This
/// client buffers first, so the header is parsed from the buffer and only the
/// complete body is handed to coreMQTT to decode.
pub const Header = struct {
    type: u8,
    /// Bytes of fixed header consumed.
    header_len: usize,
    /// The remaining-length field's value.
    remaining: usize,
    /// `header_len + remaining`.
    total: usize,

    /// What the start of the receive buffer amounts to.
    pub const Scan = union(enum) {
        /// Not enough bytes for a header yet.
        incomplete,
        /// A header that no MQTT packet can produce.
        malformed,
        /// A packet larger than this client buffers.
        too_large,
        header: Header,
    };

    pub fn scan(buf: []const u8) Scan {
        if (buf.len < 2) return .incomplete;
        var mult: usize = 1;
        var remaining: usize = 0;
        var i: usize = 1;
        while (i <= 4) : (i += 1) {
            if (i >= buf.len) return .incomplete;
            const byte = buf[i];
            remaining += @as(usize, byte & 0x7f) * mult;
            if (byte & 0x80 != 0) {
                mult *= 128;
                continue;
            }
            const header_len = i + 1;
            if (remaining > MAX_RX - header_len) return .too_large;
            return .{ .header = .{
                .type = buf[0],
                .header_len = header_len,
                .remaining = remaining,
                .total = header_len + remaining,
            } };
        }
        return .malformed; // more than four length bytes
    }

    /// Types a server may send. Anything else means the stream is not aligned on
    /// a packet boundary, and resynchronising by guessing would be worse than
    /// reconnecting.
    /// The type nibble is what identifies a packet; the low nibble carries flags
    /// (a QoS 1 PUBLISH is 0x32, a PUBREL is 0x62), so that is masked off.
    pub fn isFromServer(first: u8) bool {
        return switch (first & 0xF0) {
            0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x90, 0xB0, 0xD0 => true,
            else => false,
        };
    }
};

/// MQTT topic filter matching, per MQTT 3.1.1 §4.7: `+` is exactly one level,
/// a final `#` is this level and any number below it, so `a/#` also matches `a`.
pub fn topicMatches(filter: []const u8, topic: []const u8) bool {
    // An empty topic is not publishable, so no filter matches it — not even `#`.
    if (topic.len == 0) return false;
    var f = filter;
    var t = topic;
    while (true) {
        const fslash = std.mem.indexOfScalar(u8, f, '/');
        const flevel = if (fslash) |i| f[0..i] else f;
        if (isWildcard(flevel, '#')) return fslash == null;

        const tslash = std.mem.indexOfScalar(u8, t, '/');
        const tlevel = if (tslash) |i| t[0..i] else t;
        if (!levelMatches(flevel, tlevel)) return false;
        if (fslash == null) return tslash == null;
        const fi = fslash.?;
        if (tslash == null) return std.mem.eql(u8, f[fi + 1 ..], "#");
        f = f[fi + 1 ..];
        t = t[tslash.? + 1 ..];
    }
}

fn isWildcard(level: []const u8, sym: u8) bool {
    return level.len == 1 and level[0] == sym;
}

fn levelMatches(filter: []const u8, topic: []const u8) bool {
    if (isWildcard(filter, '+')) return topic.len > 0;
    return std.mem.eql(u8, filter, topic);
}
