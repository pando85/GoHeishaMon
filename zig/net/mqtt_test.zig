/// MQTT session tests.
///
/// The other end is a scripted peer: not a broker, just enough packet reading
/// and writing to answer CONNECT, SUBSCRIBE, PUBLISH and PINGREQ and to let a
/// test say "now send this". It runs over `socket.pair()`, so the bytes really
/// go through the kernel and short reads, `EAGAIN` and EOF are the genuine thing
/// — no broker process and no network are needed, and the tests are deterministic
/// because the clock is a variable the test advances.
///
/// A real `mosquitto` is used for the end-to-end checks in `zig/tests`.

const std = @import("std");
const testing = std.testing;
const mqtt = @import("secure").mqtt;
const socket = @import("net").socket;
const transport = @import("net").transport;

const expect = testing.expect;
const expectEqual = testing.expectEqual;
const expectString = testing.expectEqualStrings;
const QoS = mqtt.QoS;

// ---------------------------------------------------------------- wire helpers

fn publishPkt(dst: []u8, topic: []const u8, payload: []const u8, qos: u8, retain: bool, dup: bool, id: u16) []u8 {
    var remaining: usize = 2 + topic.len + payload.len;
    if (qos != 0) remaining += 2;
    var w: usize = 0;
    var first: u8 = 0x30 | (qos << 1);
    if (retain) first |= 1;
    if (dup) first |= 8;
    dst[w] = first;
    w += 1;
    w = putLen(dst, w, remaining);
    dst[w] = @intCast(topic.len >> 8);
    dst[w + 1] = @intCast(topic.len & 0xff);
    w += 2;
    @memcpy(dst[w .. w + topic.len], topic);
    w += topic.len;
    if (qos != 0) {
        dst[w] = @intCast(id >> 8);
        dst[w + 1] = @intCast(id & 0xff);
        w += 2;
    }
    @memcpy(dst[w .. w + payload.len], payload);
    return dst[0 .. w + payload.len];
}

/// Two-byte packets: PUBACK, PUBREC, PUBCOMP, with the identifier inside.
fn pkt2(dst: []u8, typ: u8, id: u16) []u8 {
    dst[0] = typ;
    dst[1] = 2;
    dst[2] = @intCast(id >> 8);
    dst[3] = @intCast(id & 0xff);
    return dst[0..4];
}

/// Three-byte packets: SUBACK, with identifier and return code.
fn pkt3(dst: []u8, typ: u8, id: u16, last: u8) []u8 {
    dst[0] = typ;
    dst[1] = 3;
    dst[2] = @intCast(id >> 8);
    dst[3] = @intCast(id & 0xff);
    dst[4] = last;
    return dst[0..5];
}

/// How many topic filters a SUBSCRIBE carries.
fn nFilters(pkt: Packet) usize {
    var at: usize = 2; // past the packet identifier
    var n: usize = 0;
    while (at + 2 < pkt.body.len) : (n += 1) {
        const l = (@as(usize, pkt.body[at]) << 8) | pkt.body[at + 1];
        at += 2 + l + 1; // string, then its requested QoS
    }
    return n;
}

/// SUBACK with one return code per subscription: 0-2 is granted, 0x80 is refused.
fn suback(dst: []u8, id: u16, n: usize, code: u8) []u8 {
    dst[0] = 0x90;
    dst[1] = @intCast(2 + n);
    dst[2] = @intCast(id >> 8);
    dst[3] = @intCast(id & 0xff);
    @memset(dst[4 .. 4 + n], code);
    return dst[0 .. 4 + n];
}

fn connack(dst: []u8, code: u8) []u8 {
    dst[0] = 0x20;
    dst[1] = 2;
    dst[2] = 0;
    dst[3] = code;
    return dst[0..4];
}

fn putLen(dst: []u8, at: usize, value: usize) usize {
    var w = at;
    var n = value;
    while (true) {
        var b: u8 = @intCast(n % 128);
        n /= 128;
        if (n > 0) b |= 0x80;
        dst[w] = b;
        w += 1;
        if (n == 0) return w;
    }
}

const Packet = struct {
    typ: u8,
    flags: u8,
    body: []const u8,

    fn str(self: Packet, at: usize) []const u8 {
        if (at + 2 > self.body.len) return "";
        const n = (@as(usize, self.body[at]) << 8) | self.body[at + 1];
        if (at + 2 + n > self.body.len) return "";
        return self.body[at + 2 .. at + 2 + n];
    }

    fn afterStr(self: Packet, at: usize) usize {
        if (at + 2 > self.body.len) return at;
        const n = (@as(usize, self.body[at]) << 8) | self.body[at + 1];
        return at + 2 + n;
    }

    /// Packet identifier of a PUBLISH: after the topic, not at the front.
    fn pubId(self: Packet) u16 {
        const at = self.afterStr(0);
        if (at + 2 > self.body.len) return 0;
        return (@as(u16, self.body[at]) << 8) | self.body[at + 1];
    }

    /// Packet identifier at the front of the body: CONNECT-ack style packets.
    fn id(self: Packet) u16 {
        if (self.body.len < 2) return 0;
        return (@as(u16, self.body[0]) << 8) | self.body[1];
    }

    /// Payload of a PUBLISH: after the topic, and after the identifier too when
    /// the packet carries a QoS.
    fn payload(self: Packet) []const u8 {
        var at = self.afterStr(0);
        if (self.flags & 0x06 != 0) at += 2;
        if (at > self.body.len) return "";
        return self.body[at..];
    }
};

// ---------------------------------------------------------------- the harness

/// One side of a socketpair plus the scripted peer on the other side.
const Harness = struct {
    client: socket.Tcp = undefined,
    peer: socket.Tcp = undefined,
    session: mqtt.Session = undefined,
    sink: Sink = .{},
    buf: [8192]u8 = [_]u8{0} ** 8192,
    buf_len: usize = 0,
    /// Bytes of `buf` the last returned packet occupies. They are dropped at the
    /// next `recv`, not before, so the packet's `body` stays valid until then
    /// even when more bytes follow it.
    taken: usize = 0,
    now: i64 = 1_000_000,

    /// The session's transport points into `client`, so this must not be moved
    /// after `attach`.
    fn attach(self: *Harness, opts: mqtt.Options) !void {
        const p = socket.Tcp.pair() orelse return error.SkipZigTest;
        self.client = p[0];
        self.peer = p[1];
        self.session = mqtt.Session.init(self.client.transport(), opts);
        self.session.setHandler(self.sink.handler());
        // Nothing moves until the daemon says so: `service` alone will not start
        // an attempt, which is what lets main own when a session begins.
        self.session.start(self.now);
    }

    /// Replaces the peer with a fresh socketpair, standing in for the broker
    /// coming back on a new connection.
    fn swapPeer(self: *Harness) !void {
        const p = socket.Tcp.pair() orelse return error.SkipZigTest;
        self.client.close();
        self.peer = p[1];
        self.client = p[0];
        self.session.tp = self.client.transport();
        self.buf_len = 0;
        self.taken = 0;
    }

    /// One iteration: the session moves, the clock advances by a poll interval.
    fn step(self: *Harness) void {
        self.now += 20;
        self.session.service(self.now);
    }

    fn stepAt(self: *Harness, now_ms: i64) void {
        self.now = now_ms;
        self.session.service(now_ms);
    }

    /// Reads one packet the session sent, or null.
    fn recv(self: *Harness) ?Packet {
        if (self.taken > 0) {
            const left = self.buf_len - self.taken;
            std.mem.copyForwards(u8, self.buf[0..left], self.buf[self.taken..self.buf_len]);
            self.buf_len = left;
            self.taken = 0;
        }
        while (self.buf_len < self.buf.len) {
            const n = self.peer.read(self.buf[self.buf_len..]) catch |err| switch (err) {
                // Nothing more waiting: parse what the buffer already holds.
                transport.Error.WouldBlock => break,
                // The peer went away: the session notices on its own next step.
                else => return null,
            };
            if (n == 0) break;
            self.buf_len += n;
        }
        if (self.buf_len < 2) return null;
        var mult: usize = 1;
        var remaining: usize = 0;
        var hdr: usize = 0;
        var i: usize = 1;
        while (i <= 4 and i < self.buf_len) : (i += 1) {
            const b = self.buf[i];
            remaining += @as(usize, b & 0x7f) * mult;
            if (b & 0x80 == 0) {
                hdr = i + 1;
                break;
            }
            mult *= 128;
        }
        if (hdr == 0) return null; // needs more bytes, or is not a packet
        if (hdr + remaining > self.buf_len) return null;
        const pkt = Packet{
            .typ = self.buf[0] & 0xf0,
            .flags = self.buf[0] & 0x0f,
            .body = self.buf[hdr .. hdr + remaining],
        };
        self.taken = hdr + remaining;
        return pkt;
    }

    fn send(self: *Harness, bytes: []const u8) void {
        var off: usize = 0;
        var spin: usize = 0;
        while (off < bytes.len and spin < 64) : (spin += 1) {
            const n = self.peer.write(bytes[off..]) catch |err| switch (err) {
                transport.Error.WouldBlock => continue,
                else => return,
            };
            if (n == 0) return;
            off += n;
        }
    }

    /// Answers CONNECT and SUBSCRIBE until the session reports online.
    fn driveOnline(self: *Harness) !void {
        var i: usize = 0;
        while (i < 60 and self.session.state != .online) : (i += 1) {
            self.step();
            while (self.recv()) |pkt| {
                var buf: [16]u8 = undefined;
                switch (pkt.typ) {
                    0x10 => self.send(connack(&buf, 0)),
                    0x80 => self.send(pkt3(&buf, 0x90, pkt.id(), 2)),
                    else => return error.UnexpectedPacket,
                }
            }
        }
        try expectEqual(mqtt.SessionState.online, self.session.state);
    }

    /// Answers CONNECT and SUBSCRIBE until the session is online. A broker that
    /// never answers is a failure the test must see, not a hang.
    fn shakeHands(self: *Harness, limit: usize) !void {
        var i: usize = 0;
        while (i < limit and self.session.state != .online) : (i += 1) {
            self.step();
            while (self.recv()) |pkt| {
                var buf: [256]u8 = undefined;
                switch (pkt.typ) {
                    0x10 => {
                        try expectConnect(pkt);
                        self.send(connack(&buf, 0));
                    },
                    0x80 => {
                        // The daemon asks for QoS 2 on its command topics.
                        try expectEqual(@as(u8, 2), pkt.body[pkt.afterStr(2)]);
                        self.send(suback(&buf, pkt.id(), nFilters(pkt), 2));
                    },
                    else => return error.UnexpectedPacket,
                }
            }
        }
        if (self.session.state != .online) {
            std.debug.print("ONLINE-FAIL state={s} step={s} why={s}\n", .{
                @tagName(self.session.state), @tagName(self.session.step), @tagName(self.session.why),
            });
            return error.NotOnline;
        }
    }

    /// The default harness: clean session, 60 s keepalive, LWT on `<base>/Status`.
    fn online(self: *Harness, subs: []const []const u8) !void {
        try self.attach(.{
            .client_id = "heisha-test",
            .keepalive_s = 60,
            .will_topic = "Aquarea/Status",
            .will_payload = "offline",
        });
        for (subs) |f| try expect(self.session.subscribe(f, .exactly_once));
        try self.shakeHands(60);
    }
};

/// Records what reached the application.
const Sink = struct {
    count: usize = 0,
    topic: [512]u8 = [_]u8{0} ** 512,
    topic_len: usize = 0,
    payload: [1024]u8 = [_]u8{0} ** 1024,
    payload_len: usize = 0,
    retained: bool = false,

    fn handler(self: *Sink) mqtt.Handler {
        return .{
            .ptr = @ptrCast(self),
            .on_message = struct {
                fn call(ptr: *anyopaque, msg: mqtt.Incoming) void {
                    const s: *Sink = @ptrCast(@alignCast(ptr));
                    s.count += 1;
                    const tl = @min(msg.topic.len, s.topic.len);
                    @memcpy(s.topic[0..tl], msg.topic[0..tl]);
                    s.topic_len = tl;
                    const pl = @min(msg.payload.len, s.payload.len);
                    @memcpy(s.payload[0..pl], msg.payload[0..pl]);
                    s.payload_len = pl;
                    s.retained = msg.retained;
                }
            }.call,
        };
    }

    fn topicStr(self: *const Sink) []const u8 {
        return self.topic[0..self.topic_len];
    }
    fn payloadStr(self: *const Sink) []const u8 {
        return self.payload[0..self.payload_len];
    }
};

// ---------------------------------------------------------------- session tests

test "connect, subscribe and come online" {
    var h = Harness{};
    try h.online(&[_][]const u8{ "Aquarea/set/#", "aquarea/+/+/set" });
    try expectEqual(@as(u64, 1), h.session.stats.connects);
    try expectEqual(@as(u64, 1), h.session.stats.subscribes);
    try expectEqual(@as(u64, 0), h.session.stats.reconnects);
    try expectEqual(mqtt.Step.idle, h.session.step);
}

test "a subscribe carrying every filter the daemon asks for still fits" {
    // The daemon subscribes to fourteen commands plus the compatibility wildcard, each
    // of them up to `MAX_TOPIC` bytes, in one packet. Sized from the largest publish,
    // `tx` is too small for that, and the failure is not a truncated filter: it is
    // `fail(.io)` in the middle of coming online, so the session retries forever and
    // the log says I/O about a buffer bound.
    var h = Harness{};
    try h.attach(.{
        .client_id = "heisha-test",
        .keepalive_s = 60,
        .will_topic = "Aquarea/Status",
        .will_payload = "offline",
    });
    var names: [mqtt.MAX_SUBSCRIPTIONS][mqtt.MAX_TOPIC]u8 = undefined;
    var filters: [mqtt.MAX_SUBSCRIPTIONS][]const u8 = undefined;
    for (0..mqtt.MAX_SUBSCRIPTIONS) |i| {
        @memset(&names[i], 'a');
        names[i][0] = 'x';
        filters[i] = names[i][0..];
        try expect(h.session.subscribe(filters[i], .exactly_once));
    }
    try h.shakeHands(60);
    try expectEqual(@as(u64, 1), h.session.stats.subscribes);
    try expectEqual(@as(u64, 0), h.session.stats.reconnects);
    try expectEqual(mqtt.Step.idle, h.session.step);
}

test "the connect packet carries the will the go client sets" {
    var h = Harness{};
    var opts = mqtt.Options{ .client_id = "heisha-test", .keepalive_s = 60 };
    opts.will_topic = "Aquarea/Status";
    opts.will_payload = "offline";
    try h.attach(opts);
    try expect(h.session.subscribe("Aquarea/set/#", .exactly_once));

    var i: usize = 0;
    while (i < 20) : (i += 1) {
        h.step();
        while (h.recv()) |pkt| {
            switch (pkt.typ) {
                0x10 => {
                    try expectConnect(pkt);
                    var buf: [4]u8 = undefined;
                    h.send(connack(buf[0..4], 0));
                },
                0x80 => {
                    var buf: [8]u8 = undefined;
                    h.send(pkt3(&buf, 0x90, pkt.id(), 2));
                    return;
                },
                else => return error.UnexpectedPacket,
            }
        }
    }
    return error.NoConnack;
}

test "qos 0 telemetry is published exactly as given" {
    var h = Harness{};
    try h.online(&[_][]const u8{"Aquarea/set/#"});
    try h.session.publish("Aquarea/sensor/TEST-Outlet_1_Temp", "37.4", .at_most_once, false, mqtt.PRIORITY_NORMAL);

    var got: ?Packet = null;
    var i: usize = 0;
    while (i < 20 and got == null) : (i += 1) {
        h.step();
        got = h.recv();
    }
    const pkt = got.?;
    try expectEqual(@as(u8, 0x30), pkt.typ);
    try expectEqual(@as(u8, 0), pkt.flags); // QoS 0, not retained, not duplicate
    try expectString("Aquarea/sensor/TEST-Outlet_1_Temp", pkt.str(0));
    try expectString("37.4", pkt.payload());
    try expectEqual(@as(u64, 1), h.session.stats.sent);
    try expectEqual(@as(usize, 0), h.session.pending());
}

test "status overtakes telemetry and qos 1 waits for its ack" {
    var h = Harness{};
    try h.online(&[_][]const u8{"Aquarea/set/#"});
    try h.session.publish("Aquarea/sensor/a", "1", .at_most_once, false, mqtt.PRIORITY_NORMAL);
    try h.session.publish("Aquarea/Status", "online", .at_least_once, true, mqtt.PRIORITY_STATUS);

    h.step();
    const first = h.recv() orelse return error.NoPacket;
    try expectString("Aquarea/Status", first.str(0));
    try expectEqual(@as(u8, 0x03), first.flags); // QoS 1 and retained
    const id = first.pubId();
    try expect(id != 0);

    // Nothing else goes out while one QoS 1 publish is unacknowledged: the order
    // of messages on a topic would otherwise be lost.
    var i: usize = 0;
    while (i < 5) : (i += 1) h.step();
    try expect(h.recv() == null);

    var ack: [4]u8 = undefined;
    h.send(pkt2(&ack, 0x40, id));
    var next: ?Packet = null;
    i = 0;
    while (i < 20 and next == null) : (i += 1) {
        h.step();
        next = h.recv();
    }
    try expectString("Aquarea/sensor/a", next.?.str(0));
    try expectEqual(@as(usize, 0), h.session.pending());
}

test "publishes queued during an outage coalesce to one value per topic" {
    var h = Harness{};
    try h.online(&[_][]const u8{"Aquarea/set/#"});
    h.peer.close();
    var i: usize = 0;
    while (i < 60 and h.session.state != .backoff) : (i += 1) h.step();
    try expectEqual(mqtt.SessionState.backoff, h.session.state);

    try h.session.publish("Aquarea/sensor/TEST-Temp", "1", .at_most_once, false, mqtt.PRIORITY_NORMAL);
    try h.session.publish("Aquarea/sensor/TEST-Temp", "2", .at_most_once, false, mqtt.PRIORITY_NORMAL);
    try h.session.publish("Aquarea/sensor/TEST-Temp", "3", .at_most_once, false, mqtt.PRIORITY_NORMAL);
    try h.session.publish("Aquarea/Status", "online", .at_least_once, true, mqtt.PRIORITY_STATUS);
    try expectEqual(@as(u64, 2), h.session.stats.coalesced);
    try expectEqual(@as(usize, 2), h.session.pending());

    try h.swapPeer();
    h.session.next_retry_ms = h.now;
    try h.driveOnline();

    var temps: usize = 0;
    i = 0;
    while (i < 80) : (i += 1) {
        h.step();
        while (h.recv()) |pkt| {
            if (pkt.typ != 0x30) continue;
            if (std.mem.eql(u8, pkt.str(0), "Aquarea/sensor/TEST-Temp")) {
                temps += 1;
                try expectString("3", pkt.payload()); // only the newest survives
            } else {
                var buf: [4]u8 = undefined;
                h.send(pkt2(&buf, 0x40, pkt.pubId()));
            }
        }
    }
    try expectEqual(@as(usize, 1), temps);
}

test "reconnect restores the subscriptions" {
    var h = Harness{};
    try h.online(&[_][]const u8{ "Aquarea/set/#", "aquarea/+/+/set" });
    h.peer.close();

    var i: usize = 0;
    while (i < 60 and h.session.state != .backoff) : (i += 1) h.step();
    try expectEqual(mqtt.SessionState.backoff, h.session.state);
    // Reconnection is not immediate, and not slower than the cap either.
    try expect(h.session.next_retry_ms > h.now);
    try expect(h.session.next_retry_ms <= h.now + h.session.opts.retry_max_ms);
    h.stepAt(h.session.next_retry_ms);

    try h.swapPeer();
    var connects: usize = 0;
    var subscribes: usize = 0;
    i = 0;
    while (i < 120 and !(connects > 0 and subscribes > 0)) : (i += 1) {
        h.step();
        while (h.recv()) |pkt| {
            var buf: [64]u8 = undefined;
            switch (pkt.typ) {
                0x10 => {
                    connects += 1;
                    h.send(connack(buf[0..4], 0));
                },
                0x80 => {
                    subscribes += 1;
                    try expectString("Aquarea/set/#", pkt.str(2));
                    // One byte of requested QoS sits between the two filters.
                    const qos1 = pkt.body[pkt.afterStr(2)];
                    try expectEqual(@as(u8, 2), qos1);
                    try expectString("aquarea/+/+/set", pkt.str(pkt.afterStr(2) + 1));
                    h.send(pkt3(&buf, 0x90, pkt.id(), 2));
                },
                else => {},
            }
        }
    }
    try expectEqual(@as(usize, 1), connects);
    try expectEqual(@as(usize, 1), subscribes);
    i = 0;
    while (i < 20 and h.session.state != .online) : (i += 1) h.step();
    try expectEqual(@as(u64, 1), h.session.stats.reconnects);
    try expectEqual(mqtt.SessionState.online, h.session.state);
}

test "backoff doubles between failed attempts and resets when online" {
    var h = Harness{};
    try h.attach(.{ .client_id = "heisha-test", .retry_min_ms = 1_000, .retry_max_ms = 30_000 });
    // Nothing is listening on the peer end and it is closed at once.
    h.peer.close();
    h.session.start(h.now);
    var i: usize = 0;
    while (i < 200 and h.session.state != .backoff) : (i += 1) h.step();
    try expectEqual(mqtt.SessionState.backoff, h.session.state);
    const first = h.session.retry_ms;
    h.stepAt(h.session.next_retry_ms);
    i = 0;
    while (i < 200 and (h.session.state != .backoff or h.session.retry_ms == first)) : (i += 1) h.step();
    try expectEqual(@as(i64, 2 * first), h.session.retry_ms);
    try expect(h.session.next_retry_ms > h.now);
}

test "retained messages on a command topic are dropped" {
    var h = Harness{};
    try h.online(&[_][]const u8{"Aquarea/set/#"});
    var buf: [256]u8 = undefined;
    h.send(publishPkt(&buf, "Aquarea/set/Power", "on", 1, true, false, 77));

    var i: usize = 0;
    while (i < 20) : (i += 1) {
        h.step();
        while (h.recv()) |_| {}
    }
    try expectEqual(@as(usize, 0), h.sink.count);
    try expect(h.session.stats.dropped_inbound >= 1);

    // The same topic, live, must be delivered.
    buf = [_]u8{0} ** 256;
    h.send(publishPkt(&buf, "Aquarea/set/Power", "on", 1, false, false, 78));
    i = 0;
    while (i < 20 and h.sink.count == 0) : (i += 1) h.step();
    try expectEqual(@as(usize, 1), h.sink.count);
    try expectString("Aquarea/set/Power", h.sink.topicStr());
    try expectString("on", h.sink.payloadStr());
}

test "stale control messages are rejected by the qos 2 handshake" {
    var h = Harness{};
    try h.online(&[_][]const u8{"Aquarea/set/#"});
    var buf: [256]u8 = undefined;
    h.send(publishPkt(&buf, "Aquarea/set/Mode", "2", 2, false, false, 4242));

    // Wait for the PUBREC, then re-send the same packet: a broker replaying an
    // unacknowledged publish must not deliver it twice.
    var saw_pubrec = false;
    var i: usize = 0;
    while (i < 20 and !saw_pubrec) : (i += 1) {
        h.step();
        while (h.recv()) |pkt| {
            if (pkt.typ == 0x50) saw_pubrec = true;
        }
    }
    try expect(saw_pubrec);
    buf = [_]u8{0} ** 256;
    h.send(publishPkt(&buf, "Aquarea/set/Mode", "2", 2, false, false, 4242));
    i = 0;
    while (i < 20) : (i += 1) {
        h.step();
        while (h.recv()) |_| {}
    }
    try expectEqual(@as(usize, 0), h.sink.count); // held until PUBREL, once

    buf = [_]u8{0} ** 256;
    buf = [_]u8{0} ** 256;
    h.send(pkt2(&buf, 0x62, 4242)); // a PUBREL is two bytes and flags 0x02
    var saw_pubcomp = false;
    i = 0;
    while (i < 20 and !saw_pubcomp) : (i += 1) {
        h.step();
        while (h.recv()) |pkt| {
            if (pkt.typ == 0x70) saw_pubcomp = true;
        }
    }
    try expect(saw_pubcomp);
    try expectEqual(@as(usize, 1), h.sink.count);
}

test "a message on a topic that was not subscribed to is ignored" {
    var h = Harness{};
    try h.online(&[_][]const u8{"Aquarea/set/#"});
    var buf: [256]u8 = undefined;
    h.send(publishPkt(&buf, "Aquarea/other/Power", "reboot", 0, false, false, 0));
    var i: usize = 0;
    while (i < 20) : (i += 1) h.step();
    try expectEqual(@as(usize, 0), h.sink.count);
    try expect(h.session.stats.dropped_inbound >= 1);
}

test "keepalive pings and then gives up on a silent broker" {
    var h = Harness{};
    try h.online(&[_][]const u8{"Aquarea/set/#"});
    const keepalive_ms: i64 = @as(i64, h.session.opts.keepalive_s) * 1000;

    h.stepAt(h.now + keepalive_ms);
    var saw_ping = false;
    var i: usize = 0;
    while (i < 20 and !saw_ping) : (i += 1) {
        h.step();
        while (h.recv()) |pkt| {
            if (pkt.typ == 0xC0) saw_ping = true;
        }
    }
    try expect(saw_ping);
    try expectEqual(@as(u64, 1), h.session.stats.pings);

    // Still nothing back a whole keepalive later: the link is dead even though
    // the socket looks open, so the session must not believe it is online.
    h.stepAt(h.now + keepalive_ms + 1_000);
    try expectEqual(mqtt.SessionState.backoff, h.session.state);
}

test "a ping that is answered keeps the session and the deadline honest" {
    var h = Harness{};
    try h.online(&[_][]const u8{"Aquarea/set/#"});
    const keepalive_ms: i64 = @as(i64, h.session.opts.keepalive_s) * 1000;

    // The session must ask to be run before the broker's own timeout, not after.
    const due = h.session.nextDeadline(h.now);
    try expect(due <= h.now + keepalive_ms);

    h.stepAt(h.now + keepalive_ms);
    var i: usize = 0;
    while (i < 20) : (i += 1) {
        h.step();
        while (h.recv()) |pkt| {
            if (pkt.typ == 0xC0) {
                var pong: [2]u8 = .{ 0xD0, 0 };
                h.send(&pong);
            }
        }
    }
    try expectEqual(mqtt.SessionState.online, h.session.state);
    try expectEqual(@as(u64, 0), h.session.stats.reconnects);
}

/// What the peer saw while `telemetry` ran.
const Seen = struct {
    pings: usize = 0,
    publishes: usize = 0,
    first_ping_ms: i64 = 0,
};

/// Advances the clock in one-second polls up to `until` or until the session
/// leaves `online`, publishing a QoS 0 value every ten seconds the way the
/// daemon's telemetry does. The peer reads everything; it answers PINGREQ only
/// when `answer` is set, so a silent peer is a broker behind a half-open link.
fn telemetry(h: *Harness, until: i64, answer: bool) Seen {
    var seen = Seen{};
    var last_pub: i64 = h.now - 10_000;
    while (h.now < until and h.session.state == .online) {
        if (h.now - last_pub >= 10_000) {
            _ = h.session.offer("Aquarea/main/Temp", "21.5", .at_most_once, false, mqtt.PRIORITY_NORMAL);
            last_pub = h.now;
        }
        h.stepAt(h.now + 1_000);
        while (h.recv()) |pkt| {
            switch (pkt.typ) {
                0x30 => seen.publishes += 1,
                0xC0 => {
                    if (seen.pings == 0) seen.first_ping_ms = h.now;
                    seen.pings += 1;
                    if (answer) {
                        const pong: [2]u8 = .{ 0xD0, 0 };
                        h.send(&pong);
                    }
                },
                else => {},
            }
        }
    }
    return seen;
}

test "a silent broker is detected even while qos 0 telemetry keeps flowing" {
    var h = Harness{};
    try h.online(&[_][]const u8{"Aquarea/set/#"});
    const keepalive_ms: i64 = @as(i64, h.session.opts.keepalive_s) * 1000;
    const started = h.now;

    // Publishes every ten seconds used to refresh the one timestamp that both
    // decided when to ping and when to give up on the ping, so a half-open link
    // stayed "online" forever. Run well past the point it must have failed.
    const seen = telemetry(&h, started + 4 * keepalive_ms, false);
    try expectEqual(mqtt.SessionState.backoff, h.session.state);
    try expectEqual(transport.Reason.closed, h.session.why);
    try expectEqual(@as(u64, 1), h.session.stats.reconnects);
    try expect(seen.pings == 1);
    try expect(seen.publishes >= 5);
    // Ping interval plus the ping timeout: inside the broker's own 1.5 x keepalive.
    try expect(h.now - started <= keepalive_ms + @divTrunc(keepalive_ms, 2));
}

test "a ping goes out while telemetry is flowing and its deadline ignores later writes" {
    var h = Harness{};
    try h.online(&[_][]const u8{"Aquarea/set/#"});
    const keepalive_ms: i64 = @as(i64, h.session.opts.keepalive_s) * 1000;
    const started = h.now;

    // Nothing has come back since CONNACK/SUBACK, so the ping is due a keepalive
    // (less the margin) after that, whatever is being written meanwhile.
    var seen = telemetry(&h, started + keepalive_ms, false);
    try expectEqual(mqtt.SessionState.online, h.session.state);
    try expectEqual(@as(usize, 1), seen.pings);
    try expect(seen.first_ping_ms <= started + keepalive_ms - h.session.opts.ping_margin_ms + 1_000);
    try expect(h.session.ping_awaiting);

    // More telemetry after the ping must not move the session's own wake-up.
    const ping_at = h.session.ping_sent_ms;
    seen = telemetry(&h, h.now + 15_000, false);
    try expect(seen.publishes >= 1);
    try expect(h.session.last_tx_ms > ping_at);
    try expect(h.session.nextDeadline(h.now) <= ping_at + mqtt.pingTimeoutMs(keepalive_ms));
}

test "an answered ping keeps a publishing session up, one ping per interval" {
    var h = Harness{};
    try h.online(&[_][]const u8{"Aquarea/set/#"});
    const keepalive_ms: i64 = @as(i64, h.session.opts.keepalive_s) * 1000;
    const started = h.now;

    const seen = telemetry(&h, started + 5 * keepalive_ms, true);
    try expectEqual(mqtt.SessionState.online, h.session.state);
    try expectEqual(@as(u64, 0), h.session.stats.reconnects);
    try expect(!h.session.ping_awaiting);
    // Five keepalives at a 55 s interval: about five pings, never a burst.
    const interval = keepalive_ms - h.session.opts.ping_margin_ms;
    try expect(seen.pings >= 4);
    try expect(seen.pings <= @as(usize, @intCast(@divTrunc(5 * keepalive_ms, interval))) + 1);
    try expectEqual(@as(u64, seen.pings), h.session.stats.pings);
}

/// Forwards reads and writes to another transport, but lets only `budget`
/// more bytes be written: a socket send buffer that filled up mid-packet.
const Throttle = struct {
    inner: transport.Transport,
    budget: usize = std.math.maxInt(usize),

    fn tp(self: *Throttle) transport.Transport {
        var t = self.inner;
        t.ptr = @ptrCast(self);
        t.service = serviceFn;
        t.read = readFn;
        t.write = writeFn;
        t.close = closeFn;
        t.fd = fdFn;
        t.state = stateFn;
        t.reason = reasonFn;
        return t;
    }

    fn from(ptr: *anyopaque) *Throttle {
        return @ptrCast(@alignCast(ptr));
    }
    fn serviceFn(ptr: *anyopaque, now_ms: i64) transport.State {
        const s = from(ptr);
        return s.inner.service(s.inner.ptr, now_ms);
    }
    fn readFn(ptr: *anyopaque, buf: []u8) transport.Error!usize {
        const s = from(ptr);
        return s.inner.read(s.inner.ptr, buf);
    }
    fn writeFn(ptr: *anyopaque, data: []const u8) transport.Error!usize {
        const s = from(ptr);
        if (s.budget == 0) return transport.Error.WouldBlock;
        const n = try s.inner.write(s.inner.ptr, data[0..@min(data.len, s.budget)]);
        s.budget -= n;
        return n;
    }
    fn closeFn(ptr: *anyopaque) void {
        const s = from(ptr);
        s.inner.close(s.inner.ptr);
    }
    fn fdFn(ptr: *anyopaque) ?std.posix.fd_t {
        const s = from(ptr);
        return s.inner.fd(s.inner.ptr);
    }
    fn stateFn(ptr: *anyopaque) transport.State {
        const s = from(ptr);
        return s.inner.state(s.inner.ptr);
    }
    fn reasonFn(ptr: *anyopaque) transport.Reason {
        const s = from(ptr);
        return s.inner.reason(s.inner.ptr);
    }
};

test "a ping due during a partial write waits for it instead of corrupting the stream" {
    var h = Harness{};
    try h.online(&[_][]const u8{"Aquarea/set/#"});
    const keepalive_ms: i64 = @as(i64, h.session.opts.keepalive_s) * 1000;

    var throttle = Throttle{ .inner = h.session.tp, .budget = 10 };
    h.session.tp = throttle.tp();
    const payload = "x" ** 300;
    try h.session.publish("Aquarea/main/Big", payload, .at_most_once, false, mqtt.PRIORITY_NORMAL);
    h.step();
    try expectEqual(mqtt.Phase.writing, h.session.phaseOf(0));

    // The ping is due, but ten bytes of the publish are already on the wire.
    h.stepAt(h.now + keepalive_ms);
    try expectEqual(mqtt.SessionState.online, h.session.state);
    try expectEqual(@as(u64, 0), h.session.stats.pings);
    try expectEqual(mqtt.Phase.writing, h.session.phaseOf(0));

    // The socket drains: the publish finishes intact, then the ping follows.
    throttle.budget = std.math.maxInt(usize);
    var i: usize = 0;
    var got_publish = false;
    var got_ping = false;
    while (i < 10 and !got_ping) : (i += 1) {
        h.step();
        while (h.recv()) |pkt| {
            switch (pkt.typ) {
                0x30 => {
                    try expect(!got_ping);
                    try expectString("Aquarea/main/Big", pkt.str(0));
                    try expectString(payload, pkt.payload());
                    got_publish = true;
                },
                0xC0 => got_ping = true,
                else => return error.UnexpectedPacket,
            }
        }
    }
    try expect(got_publish);
    try expect(got_ping);
    try expectEqual(@as(u64, 1), h.session.stats.pings);
    try expectEqual(mqtt.SessionState.online, h.session.state);
}

test "an idle session sleeps until its ping" {
    var h = Harness{};
    try h.online(&[_][]const u8{"Aquarea/set/#"});
    h.step();
    const keepalive_ms: i64 = @as(i64, h.session.opts.keepalive_s) * 1000;
    try expect(!h.session.wantsWrite());
    try expect(h.session.nextDeadline(h.now) >= h.now + @divTrunc(keepalive_ms, 2));

    // Following its own deadlines and nothing else, ten answered keepalive intervals
    // take a handful of iterations each.
    const until = h.now + 10 * keepalive_ms;
    var steps: usize = 0;
    while (h.now < until and steps < 1_000) : (steps += 1) {
        h.stepAt(@max(h.session.nextDeadline(h.now), h.now + 5));
        while (h.recv()) |pkt| {
            if (pkt.typ == 0xC0) h.send(&[_]u8{ 0xD0, 0 });
        }
        h.session.service(h.now); // the answer is readable at once
    }
    try expectEqual(mqtt.SessionState.online, h.session.state);
    try expect(steps <= 20);
}

test "publishes behind an unacknowledged one wait for the ack, not for the socket" {
    var h = Harness{};
    try h.online(&[_][]const u8{"Aquarea/set/#"});
    try h.session.publish("Aquarea/Status", "online", .at_least_once, true, mqtt.PRIORITY_STATUS);
    try h.session.publish("Aquarea/main/Temp", "21", .at_most_once, false, mqtt.PRIORITY_NORMAL);
    try expect(h.session.wantsWrite());
    try expectEqual(h.now, h.session.nextDeadline(h.now));
    h.step();

    // The socket has room and stays writable; only the PUBACK can move the queue.
    try expectEqual(@as(usize, 1), h.session.pending());
    try expect(!h.session.wantsWrite());
    try expectEqual(h.now + h.session.opts.ack_timeout_ms, h.session.nextDeadline(h.now));

    var buf: [8]u8 = undefined;
    const pkt = h.recv() orelse return error.NoPublish;
    h.send(pkt2(&buf, 0x40, pkt.pubId()));
    h.step();
    try expectEqual(@as(usize, 0), h.session.pending());
}

test "a dial that settled before the session looked is due at once" {
    var h = Harness{};
    // `attach` starts the session on a transport that is ready already, so no readiness
    // is left for the descriptor to announce.
    try h.attach(.{ .client_id = "heisha-test" });
    try expectEqual(mqtt.SessionState.connecting, h.session.state);
    try expectEqual(h.now, h.session.nextDeadline(h.now));
}

test "a write the socket refuses is left to poll, and to the ping timeout" {
    var h = Harness{};
    try h.online(&[_][]const u8{"Aquarea/set/#"});
    const keepalive_ms: i64 = @as(i64, h.session.opts.keepalive_s) * 1000;
    var throttle = Throttle{ .inner = h.session.tp, .budget = 10 };
    h.session.tp = throttle.tp();
    try h.session.publish("Aquarea/main/Big", "x" ** 300, .at_most_once, false, mqtt.PRIORITY_NORMAL);
    h.step();
    try expect(h.session.wantsWrite());

    // Past the point where the ping falls due, which the stuck write holds back too.
    h.stepAt(h.now + keepalive_ms);
    const give_up = h.session.nextDeadline(h.now);
    try expect(give_up > h.now);
    h.stepAt(give_up - 1);
    try expectEqual(mqtt.SessionState.online, h.session.state);
    h.stepAt(give_up);
    try expectEqual(mqtt.SessionState.backoff, h.session.state);
}

test "a write stuck past the ping timeout ends the session" {
    var h = Harness{};
    try h.online(&[_][]const u8{"Aquarea/set/#"});
    const keepalive_ms: i64 = @as(i64, h.session.opts.keepalive_s) * 1000;

    var throttle = Throttle{ .inner = h.session.tp, .budget = 10 };
    h.session.tp = throttle.tp();
    try h.session.publish("Aquarea/main/Big", "x" ** 300, .at_most_once, false, mqtt.PRIORITY_NORMAL);
    const started = h.now;
    var i: usize = 0;
    while (i < 200 and h.session.state == .online) : (i += 1) h.stepAt(h.now + 1_000);
    try expectEqual(mqtt.SessionState.backoff, h.session.state);
    try expectEqual(@as(u64, 0), h.session.stats.pings);
    try expect(h.now - started <= keepalive_ms + mqtt.pingTimeoutMs(keepalive_ms));
    // The half-written publish is kept for after the reconnect.
    try expectEqual(mqtt.Phase.queued, h.session.phaseOf(0));
}

test "an ack owed during a partial write follows it instead of splicing into it" {
    var h = Harness{};
    try h.online(&[_][]const u8{"Aquarea/set/#"});

    var throttle = Throttle{ .inner = h.session.tp, .budget = 10 };
    h.session.tp = throttle.tp();
    const payload = "x" ** 300;
    try h.session.publish("Aquarea/main/Big", payload, .at_most_once, false, mqtt.PRIORITY_NORMAL);
    h.step();
    try expectEqual(mqtt.Phase.writing, h.session.phaseOf(0));

    // A QoS 1 command arrives while the publish is half written: it is
    // delivered at once, and its PUBACK waits for the buffer.
    var buf: [64]u8 = undefined;
    h.send(publishPkt(&buf, "Aquarea/set/Mode", "2", 1, false, false, 77));
    h.step();
    try expectEqual(@as(usize, 1), h.sink.count);
    try expectEqual(mqtt.SessionState.online, h.session.state);
    try expectEqual(@as(usize, 1), h.session.ack_len);

    throttle.budget = std.math.maxInt(usize);
    var got_publish = false;
    var got_puback = false;
    var i: usize = 0;
    while (i < 10 and !got_puback) : (i += 1) {
        h.step();
        while (h.recv()) |pkt| {
            switch (pkt.typ) {
                0x30 => {
                    try expect(!got_puback);
                    try expectString("Aquarea/main/Big", pkt.str(0));
                    try expectString(payload, pkt.payload());
                    got_publish = true;
                },
                0x40 => {
                    try expect(got_publish);
                    try expectEqual(@as(u16, 77), pkt.id());
                    got_puback = true;
                },
                else => return error.UnexpectedPacket,
            }
        }
    }
    try expect(got_publish);
    try expect(got_puback);
    try expectEqual(@as(usize, 0), h.session.ack_len);
    try expectEqual(mqtt.SessionState.online, h.session.state);
}

test "more acks than the queue holds behind a stuck write end the session" {
    var h = Harness{};
    try h.online(&[_][]const u8{"Aquarea/set/#"});

    var throttle = Throttle{ .inner = h.session.tp, .budget = 10 };
    h.session.tp = throttle.tp();
    try h.session.publish("Aquarea/main/Big", "x" ** 300, .at_most_once, false, mqtt.PRIORITY_NORMAL);
    h.step();
    var buf: [64]u8 = undefined;
    var id: u16 = 1;
    while (id <= mqtt.ACK_QUEUE_LEN + 1) : (id += 1) {
        h.send(publishPkt(&buf, "Aquarea/set/Mode", "2", 1, false, false, id));
    }
    var i: usize = 0;
    while (i < 10 and h.session.state == .online) : (i += 1) h.step();
    try expectEqual(mqtt.SessionState.backoff, h.session.state);
    try expectEqual(transport.Reason.io, h.session.why);
    try expectEqual(@as(usize, 0), h.session.ack_len);
}

test "a qos 1 resend due during a half-written ping waits for it" {
    var h = Harness{};
    // The ack timeout outlasts the ping interval, so the ping goes out first
    // and the resend comes due while it is still half written.
    try h.attach(.{
        .client_id = "heisha-test",
        .keepalive_s = 60,
        .ack_timeout_ms = 60_000,
        .will_topic = "Aquarea/Status",
        .will_payload = "offline",
    });
    try expect(h.session.subscribe("Aquarea/set/#", .exactly_once));
    try h.shakeHands(60);
    const t0 = h.now;
    try h.session.publish("Aquarea/Status", "online", .at_least_once, true, mqtt.PRIORITY_STATUS);
    h.step();
    var first_id: u16 = 0;
    while (h.recv()) |pkt| {
        if (pkt.typ == 0x30) first_id = pkt.pubId();
    }
    try expect(first_id != 0);

    var throttle = Throttle{ .inner = h.session.tp, .budget = 1 };
    h.session.tp = throttle.tp();
    h.stepAt(t0 + 56_000);
    try expectEqual(@as(u64, 1), h.session.stats.pings);
    try expect(h.session.ping_awaiting);

    // The PUBACK is overdue now, but one byte of the PINGREQ is on the wire.
    h.stepAt(t0 + 61_000);
    try expectEqual(mqtt.SessionState.online, h.session.state);
    try expectEqual(@as(u64, 0), h.session.stats.resends);

    throttle.budget = std.math.maxInt(usize);
    var got_ping = false;
    var got_dup = false;
    var i: usize = 0;
    while (i < 10 and !got_dup) : (i += 1) {
        h.step();
        while (h.recv()) |pkt| {
            switch (pkt.typ) {
                0xC0 => {
                    try expectEqual(@as(usize, 0), pkt.body.len);
                    got_ping = true;
                },
                0x30 => {
                    try expect(got_ping);
                    try expect(pkt.flags & 8 != 0);
                    try expectEqual(first_id, pkt.pubId());
                    try expectString("online", pkt.payload());
                    got_dup = true;
                },
                else => return error.UnexpectedPacket,
            }
        }
    }
    try expect(got_ping);
    try expect(got_dup);
    try expectEqual(@as(u64, 1), h.session.stats.resends);
    try expectEqual(mqtt.SessionState.online, h.session.state);
}

test "the ping timeout is half the keepalive, within 10 s and the keepalive" {
    try expectEqual(@as(i64, 30_000), mqtt.pingTimeoutMs(60_000));
    try expectEqual(@as(i64, 10_000), mqtt.pingTimeoutMs(15_000));
    try expectEqual(@as(i64, 5_000), mqtt.pingTimeoutMs(5_000));
    try expectEqual(@as(i64, 300_000), mqtt.pingTimeoutMs(600_000));
}

test "an unacknowledged qos 1 publish is re-sent, then the session is dropped" {
    var h = Harness{};
    try h.online(&[_][]const u8{"Aquarea/set/#"});
    try h.session.publish("Aquarea/Status", "online", .at_least_once, true, mqtt.PRIORITY_STATUS);

    var sent: usize = 0;
    var dups: usize = 0;
    var first_id: u16 = 0;
    var last_id: u16 = 0;
    var i: usize = 0;
    // Four attempts at ten seconds each: the bound has to clear the last one.
    while (i < 700 and h.session.state == .online) : (i += 1) {
        h.stepAt(h.now + 100);
        while (h.recv()) |pkt| {
            if (pkt.typ != 0x30) continue;
            if (sent == 0) first_id = pkt.pubId();
            last_id = pkt.pubId();
            sent += 1;
            if (pkt.flags & 8 != 0) dups += 1;
            // deliberately no PUBACK
        }
    }
    try expect(sent >= 2);
    try expect(dups >= 1);
    try expectEqual(first_id, last_id); // the same identifier, as MQTT requires
    try expectEqual(mqtt.SessionState.backoff, h.session.state);
    try expect(h.session.stats.resends >= 1);
}

test "a refused connack backs off instead of spinning" {
    var h = Harness{};
    try h.attach(.{ .client_id = "heisha-test" });
    var i: usize = 0;
    while (i < 40 and h.session.state != .backoff) : (i += 1) {
        h.step();
        while (h.recv()) |pkt| {
            if (pkt.typ == 0x10) {
                var buf: [4]u8 = undefined;
                h.send(connack(buf[0..4], 5)); // not authorised
            }
        }
    }
    try expectEqual(mqtt.SessionState.backoff, h.session.state);
    try expectEqual(@as(u64, 1), h.session.stats.connacks_refused);
    try expectEqual(@as(u8, 5), h.session.stats.last_connack_code);
    try expect(h.session.next_retry_ms > h.now);
}

test "a refused subscribe is treated as a broken session" {
    var h = Harness{};
    try h.attach(.{ .client_id = "heisha-test" });
    try expect(h.session.subscribe("Aquarea/set/#", .exactly_once));
    var i: usize = 0;
    while (i < 40 and h.session.state != .backoff) : (i += 1) {
        h.step();
        while (h.recv()) |pkt| {
            var buf: [16]u8 = undefined;
            switch (pkt.typ) {
                0x10 => h.send(connack(&buf, 0)),
                0x80 => h.send(pkt3(&buf, 0x90, pkt.id(), 0x80)), // failure
                else => {},
            }
        }
    }
    try expectEqual(mqtt.SessionState.backoff, h.session.state);
}

test "a malformed stream ends the session rather than resynchronising" {
    var h = Harness{};
    try h.online(&[_][]const u8{"Aquarea/set/#"});
    h.send(&[_]u8{ 0x00, 0x05, 'n', 'o', 'p', 'e', 'x' });
    var i: usize = 0;
    while (i < 20 and h.session.state == .online) : (i += 1) h.step();
    try expectEqual(mqtt.SessionState.backoff, h.session.state);
}

test "a graceful stop flushes, disconnects and closes" {
    var h = Harness{};
    try h.online(&[_][]const u8{"Aquarea/set/#"});
    try h.session.publish("Aquarea/sensor/a", "1", .at_most_once, false, mqtt.PRIORITY_NORMAL);
    try h.session.publish("Aquarea/Status", "offline", .at_least_once, true, mqtt.PRIORITY_STATUS);
    h.session.stop(h.now);

    var saw_offline = false;
    var saw_disconnect = false;
    var i: usize = 0;
    while (i < 120 and h.session.state != .closed) : (i += 1) {
        h.step();
        while (h.recv()) |pkt| {
            var buf: [8]u8 = undefined;
            switch (pkt.typ) {
                0x30 => {
                    if (std.mem.eql(u8, pkt.str(0), "Aquarea/Status")) {
                        try expectString("offline", pkt.payload());
                        saw_offline = true;
                    }
                    if (pkt.flags & 0x06 != 0) h.send(pkt2(&buf, 0x40, pkt.pubId()));
                },
                0xE0 => saw_disconnect = true,
                else => {},
            }
        }
    }
    try expect(saw_offline);
    try expect(saw_disconnect);
    try expectEqual(mqtt.SessionState.closed, h.session.state);
}

test "the goodbye runs to its end without waiting for the peer" {
    var h = Harness{};
    try h.online(&[_][]const u8{"Aquarea/set/#"});
    try h.session.publish("Aquarea/Status", "offline", .at_least_once, true, mqtt.PRIORITY_STATUS);
    h.session.stop(h.now);
    // The peer never says another word: nothing but the deadline brings the loop back.
    var i: usize = 0;
    while (i < 20 and h.session.state != .closed) : (i += 1) {
        try expectEqual(h.now, h.session.nextDeadline(h.now));
        h.session.service(h.now);
    }
    try expectEqual(mqtt.SessionState.closed, h.session.state);
}

test "stop is bounded when the broker stops reading" {
    var h = Harness{};
    try h.online(&[_][]const u8{"Aquarea/set/#"});
    // Distinct topics cannot coalesce, so the outbox really fills up.
    var i: usize = 0;
    while (i < mqtt.OUTBOX_LEN) : (i += 1) {
        var topic: [48]u8 = undefined;
        const name = std.fmt.bufPrint(&topic, "Aquarea/sensor/{d}", .{i}) catch break;
        if (!h.session.offer(name, "x", .at_most_once, false, mqtt.PRIORITY_NORMAL)) break;
    }
    h.session.tp = transport.stall(); // the socket accepts nothing further
    const started = h.now;
    h.session.stop(h.now);
    i = 0;
    while (i < 400 and h.session.state != .closed) : (i += 1) h.stepAt(h.now + 20);
    try expectEqual(mqtt.SessionState.closed, h.session.state);
    try expect(h.now - started <= 2 * mqtt.FLUSH_BUDGET_MS);
}

test "an attempt that never completes gives up within its budget" {
    var h = Harness{};
    try h.attach(.{ .client_id = "heisha-test" });
    h.session.tp = transport.stall();
    h.session.start(h.now);
    var i: usize = 0;
    while (i < 200 and h.session.state == .connecting) : (i += 1) h.stepAt(h.now + 200);
    try expectEqual(mqtt.SessionState.backoff, h.session.state);
    try expect(h.session.stats.connect_failures >= 1);
    try expect(h.now >= 1_000_000 + mqtt.CONNECT_BUDGET_MS);
}

test "outbox pressure is reported as backpressure" {
    var h = Harness{};
    try h.attach(.{ .client_id = "heisha-test" });
    var refused: usize = 0;
    var i: usize = 0;
    while (i < mqtt.OUTBOX_LEN + 20) : (i += 1) {
        var topic: [48]u8 = undefined;
        const name = std.fmt.bufPrint(&topic, "Aquarea/sensor/{d}", .{i}) catch break;
        if (!h.session.offer(name, "1", .at_most_once, false, mqtt.PRIORITY_NORMAL)) refused += 1;
    }
    try expectEqual(@as(usize, 20), refused);
    try expectEqual(@as(u64, mqtt.OUTBOX_LEN), h.session.stats.queued);
    try expectEqual(@as(u64, 20), h.session.stats.refused);
    // Same topic again: room is made by replacing, not by queueing twice.
    try expectEqual(@as(u64, 0), h.session.stats.coalesced);
    try h.session.publish("Aquarea/sensor/0", "2", .at_most_once, false, mqtt.PRIORITY_NORMAL);
    try expectEqual(@as(u64, 1), h.session.stats.coalesced);
    try expectEqual(@as(u64, mqtt.OUTBOX_LEN), h.session.stats.queued);
}

test "an oversized topic or payload is refused before anything is queued" {
    var h = Harness{};
    try h.attach(.{ .client_id = "heisha-test" });
    const big = [_]u8{'x'} ** (mqtt.MAX_PAYLOAD + 1);
    try expectFails(h.session.publish("a", &big, .at_most_once, false, mqtt.PRIORITY_NORMAL));
    const big_topic = [_]u8{'t'} ** (mqtt.MAX_TOPIC + 1);
    try expectFails(h.session.publish(&big_topic, "1", .at_most_once, false, mqtt.PRIORITY_NORMAL));
    try expectEqual(@as(u64, 0), h.session.stats.queued);
}

test "a publish larger than a packet bound is dropped, not truncated" {
    var h = Harness{};
    try h.online(&[_][]const u8{"Aquarea/set/#"});
    // Queue something coreMQTT will refuse: a payload at the module bound that
    // exceeds what the serialiser is given. The session must stay usable.
    var buf: [mqtt.MAX_PAYLOAD]u8 = undefined;
    @memset(&buf, 'y');
    try h.session.publish("Aquarea/sensor/big", buf[0 .. buf.len - 1], .at_most_once, false, mqtt.PRIORITY_NORMAL);
    h.step();
    try expectEqual(mqtt.SessionState.online, h.session.state);
    try expect(h.session.pending() <= 1);
}

// ---------------------------------------------------------------- pure helpers

test "topic filters follow mqtt 3.1.1" {
    try expect(mqtt.topicMatches("a/b", "a/b"));
    try expect(!mqtt.topicMatches("a/b", "a/B"));
    try expect(!mqtt.topicMatches("a/b", "a/b/c"));
    try expect(mqtt.topicMatches("a/+", "a/b"));
    try expect(!mqtt.topicMatches("a/+", "a/b/c"));
    try expect(!mqtt.topicMatches("a/+", "a/"));
    try expect(mqtt.topicMatches("+/+/+/set", "aquarea/1234/ABC/set"));
    try expect(mqtt.topicMatches("Aquarea/set/#", "Aquarea/set/Power"));
    try expect(mqtt.topicMatches("Aquarea/set/#", "Aquarea/set/a/b"));
    // A trailing /# also matches the parent level, per the specification.
    try expect(mqtt.topicMatches("a/#", "a"));
    try expect(mqtt.topicMatches("a/#", "a/b"));
    try expect(!mqtt.topicMatches("a/#", "ab"));
    try expect(mqtt.topicMatches("#", "anything/at/all"));
    try expect(!mqtt.topicMatches("#", ""));
}

test "the fixed header is parsed from a buffer without blocking" {
    const ok = mqtt.Header.scan(&[_]u8{ 0x30, 0x00 });
    try expect(ok == .header);
    try expectEqual(@as(u8, 0x30), ok.header.type);
    try expectEqual(@as(usize, 2), ok.header.total);

    try expect(mqtt.Header.scan(&[_]u8{0x30}) == .incomplete);
    // A remaining length of four bytes that exceeds anything this client buffers.
    try expect(mqtt.Header.scan(&[_]u8{ 0x30, 0xFF, 0xFF, 0xFF, 0x7F }) == .too_large);
    // Five length bytes is not a packet at all.
    try expect(mqtt.Header.scan(&[_]u8{ 0x30, 0x80, 0x80, 0x80, 0x80, 0x01 }) == .malformed);
    // Two-byte length, small packet: parsed, and still incomplete on the body.
    const two = mqtt.Header.scan(&[_]u8{ 0x30, 0x81, 0x00 });
    try expect(two == .header);
    try expectEqual(@as(usize, 3), two.header.header_len);

    try expect(!mqtt.Header.isFromServer(0x10)); // CONNECT is a client packet
    try expect(mqtt.Header.isFromServer(0x20)); // CONNACK
    try expect(mqtt.Header.isFromServer(0x30)); // PUBLISH
    try expect(mqtt.Header.isFromServer(0xD0)); // PINGRESP
    try expect(!mqtt.Header.isFromServer(0xF0)); // reserved
}

test "the outbox dump lists what the broker never took" {
    var h = Harness{};
    try h.attach(.{ .client_id = "heisha-test" });
    try h.session.publish("Aquarea/sensor/one", "1", .at_most_once, false, mqtt.PRIORITY_NORMAL);
    try h.session.publish("Aquarea/sensor/two", "2", .at_most_once, false, mqtt.PRIORITY_NORMAL);
    var buf: [128]u8 = undefined;
    const dump = h.session.dumpPending(&buf);
    try expect(dump.len > 0);
    try expect(std.mem.indexOf(u8, dump, "Aquarea/sensor/one") != null);
    try expect(std.mem.indexOf(u8, dump, "Aquarea/sensor/two") != null);
}

// ---------------------------------------------------------------- shared checks

/// What the daemon's CONNECT must look like: 3.1.1, clean session, 60 s, and the
/// Last Will on `<base>/Status` = "offline" at QoS 1, retained — what Go's Paho
/// options produce.
fn expectConnect(pkt: Packet) !void {
    try expectString("MQTT", pkt.str(0));
    var at = pkt.afterStr(0);
    try expectEqual(@as(u8, 4), pkt.body[at]); // protocol level: 3.1.1, like Paho
    at += 1;
    const flags = pkt.body[at];
    try expect((flags & 0x01) == 0); // the reserved bit stays clear
    try expect((flags & 0x02) != 0); // clean session
    try expect((flags & 0x04) != 0); // will present
    try expectEqual(@as(u8, 1), (flags >> 3) & 0x03); // will QoS 1
    try expect((flags & 0x20) != 0); // will retained
    try expect((flags & 0x40) == 0); // no password
    try expect((flags & 0x80) == 0); // no user name
    at += 1;
    const keepalive = (@as(u16, pkt.body[at]) << 8) | pkt.body[at + 1];
    try expectEqual(@as(u16, 60), keepalive);
    at += 2;
    const client_id = pkt.str(at);
    try expectString("heisha-test", client_id);
    at = pkt.afterStr(at);
    try expectString("Aquarea/Status", pkt.str(at));
    at = pkt.afterStr(at);
    const wlen = (@as(usize, pkt.body[at]) << 8) | pkt.body[at + 1];
    try expectString("offline", pkt.body[at + 2 .. at + 2 + wlen]);
}

fn expectFails(result: anyerror!void) !void {
    if (result) |_| return error.ExpectedFailure else |_| {}
}
