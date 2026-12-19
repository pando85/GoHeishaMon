/// Telemetry: decodes a frame and reports what changed since the last one.
///
/// This is the Zig twin of the Go daemon's `actData` cache plus the publish
/// loop inside `decode_heatpump_data`. The rules it has to keep:
///
/// - A value is reported only when it differs from the previous one, so a
///   steady heat pump costs one query per interval and no MQTT traffic.
/// - `reset` (driven by `ForceRefreshTime`) forgets every value so the whole
///   set is published again. Home Assistant keeps no retained copy of these
///   topics (QoS 0, not retained), so without a refresh an entity that
///   missed a message stays stale forever.
/// - With `Aquarea2mqttCompatible` each change is also published under the
///   Aquarea2mqtt topic layout, upper-cased and trimmed, in addition to the
///   native topic.
///
/// The extra data block (`0x21`, HeishaMon's XTOP0..XTOP5) has six slots of its
/// own next to those, published under `<root>/extra/<Name>` (CE-033).
///
/// The cache is bounded and never allocates: 95 slots, each holding the last
/// published string. Unknown or overlong decoder output is not possible (the
/// decoders in `decoders.zig` produce at most 8 bytes), and the tests assert it.

const std = @import("std");
const frame = @import("frame.zig");
const topics = @import("topics.zig");

/// Room for any decoder output plus a terminator-sized margin.
pub const MAX_VALUE_LEN: usize = 16;
/// `Mqtt_topic_base` is up to 255 bytes and the longest topic name is under 40.
pub const MAX_TOPIC_LEN: usize = 512;

pub const Emit = struct {
    topic: []const u8,
    value: []const u8,
    qos: u8,
    retained: bool,
};

pub const Sink = struct {
    ptr: *anyopaque,
    /// Receives one changed value. The buffers `e` points into are reused for
    /// the next call, so an implementation must copy what it keeps. Returning
    /// false means "I cannot take this right now": the cache is left unchanged,
    /// so the same value is offered again with the next frame. That is how
    /// backpressure from a saturated MQTT outbox avoids blocking the serial
    /// reader, which is the whole point of the loop being single-threaded.
    emit: *const fn (ptr: *anyopaque, e: Emit) bool,
};

pub const Options = struct {
    /// `Mqtt_topic_base`: native topics are `<base>/<TopicName>`.
    topic_base: []const u8 = "panasonic_heat_pump",
    /// `Aquarea2mqttCompatible`: also publish the compatibility topics.
    a2m: bool = false,
    /// `Aquarea2mqttPumpID`, part of `aquarea/state/<pump_id>/<Name>`.
    a2m_pump_id: []const u8 = "",
};

/// Telemetry values must never be retained: a fresh subscriber should not get
/// a months-old temperature it cannot tell from a live one.
const QOS: u8 = 0;
const RETAINED: bool = false;

/// HeishaMon's XTOP0..XTOP5: little-endian u16 pairs in the `0x21` block, in watts.
/// Names, byte offsets and order are HeishaMon's (`decode.h`, `xtopics` and
/// `xtopicBytes`), so dashboards built for it keep working.
pub const ExtraTopic = struct { name: []const u8, byte: u8 };
pub const EXTRA_TOPICS = [_]ExtraTopic{
    .{ .name = "Heat_Power_Consumption_Extra", .byte = 14 },
    .{ .name = "Cool_Power_Consumption_Extra", .byte = 16 },
    .{ .name = "DHW_Power_Consumption_Extra", .byte = 18 },
    .{ .name = "Heat_Power_Production_Extra", .byte = 20 },
    .{ .name = "Cool_Power_Production_Extra", .byte = 22 },
    .{ .name = "DHW_Power_Production_Extra", .byte = 24 },
};
pub const NUMBER_OF_EXTRA_TOPICS: usize = EXTRA_TOPICS.len;

/// HeishaMon's `getUintt16`: the little-endian pair minus one, as a signed number,
/// so a raw 0 (no value) reads `-1` exactly as HeishaMon publishes it.
pub fn decodeExtraTopic(data: []const u8, index: usize, buf: *[MAX_VALUE_LEN]u8) []const u8 {
    const at = EXTRA_TOPICS[index].byte;
    const raw: i32 = @as(i32, data[at]) | (@as(i32, data[at + 1]) << 8);
    return std.fmt.bufPrint(buf, "{d}", .{raw - 1}) catch unreachable;
}

/// Where the extra topics live: HeishaMon publishes `<base>/main/<Name>` and
/// `<base>/extra/<Name>`, and `Mqtt_topic_base` here already holds the `/main`
/// part, so a base ending in `/main` is replaced by `/extra`; any other base gets
/// `/extra` appended.
pub fn extraBase(buf: *[MAX_TOPIC_LEN]u8, topic_base: []const u8) ?[]const u8 {
    const root = if (std.mem.endsWith(u8, topic_base, "/main"))
        topic_base[0 .. topic_base.len - "/main".len]
    else
        topic_base;
    return join(buf, root, "extra");
}

pub const Cache = struct {
    values: [topics.NUMBER_OF_TOPICS][MAX_VALUE_LEN]u8 = undefined,
    /// 0 means "never published", which is how the cache differs from Go's
    /// empty string without changing the outcome: no decoder can produce an
    /// empty value.
    lens: [topics.NUMBER_OF_TOPICS]u8 = [_]u8{0} ** topics.NUMBER_OF_TOPICS,
    /// The same, for the extra data block.
    extra_values: [NUMBER_OF_EXTRA_TOPICS][MAX_VALUE_LEN]u8 = undefined,
    extra_lens: [NUMBER_OF_EXTRA_TOPICS]u8 = [_]u8{0} ** NUMBER_OF_EXTRA_TOPICS,
    /// Values handed to the sink.
    published: u64 = 0,
    /// Values the sink refused; they are retried with the next frame.
    refused: u64 = 0,

    /// Forget everything, so the next frames republish every topic.
    pub fn reset(self: *Cache) void {
        @memset(&self.lens, 0);
        @memset(&self.extra_lens, 0);
    }

    /// Last published value of a slot, empty when nothing has been sent yet.
    pub fn value(self: *const Cache, index: usize) []const u8 {
        return self.values[index][0..self.lens[index]];
    }

    pub fn known(self: *const Cache, index: usize) bool {
        return self.lens[index] != 0;
    }

    /// Decodes `data` (a 203-byte data frame) and emits every changed topic.
    /// Returns how many values changed. Stops early when the sink refuses:
    /// a refused message means the consumer is full, and pushing the rest of
    /// the frame into it would only lose more.
    pub fn decode(self: *Cache, data: []const u8, opts: Options, sink: Sink) usize {
        std.debug.assert(data.len >= frame.DATA_MESSAGE_LENGTH);
        var scratch: [MAX_VALUE_LEN]u8 = undefined;
        var a2m_buf: [MAX_VALUE_LEN]u8 = undefined;
        var topic: [MAX_TOPIC_LEN]u8 = undefined;
        var changed: usize = 0;

        for (topics.AllTopics, 0..) |t, i| {
            const val = topics.decodeTopic(&t, data, &scratch);
            if (val.len > MAX_VALUE_LEN) continue; // cannot happen; keeps the copy safe
            if (self.lens[i] == val.len and std.mem.eql(u8, self.values[i][0..val.len], val)) continue;

            const native = topicName(&topic, opts.topic_base, t.topic_name) orelse {
                self.refused += 1;
                continue;
            };
            const ok = if (opts.a2m)
                emitA2m(sink, native, val, &topic, opts, t.topic_a2m, &a2m_buf)
            else
                sink.emit(sink.ptr, .{
                    .topic = native,
                    .value = val,
                    .qos = QOS,
                    .retained = RETAINED,
                });
            if (!ok) {
                self.refused += 1;
                return changed;
            }
            @memcpy(self.values[i][0..val.len], val);
            self.lens[i] = @intCast(val.len);
            self.published += 1;
            changed += 1;
        }
        return changed;
    }

    /// Decodes an extra data block (`0x21`, 203 bytes) and emits every changed
    /// XTOP value under `extraBase`. Same rules as `decode`: unchanged values are
    /// silent, a refusal stops the frame and leaves the rest for the next one.
    /// Aquarea2mqtt has no such topics, so there is no compatibility copy.
    pub fn decodeExtra(self: *Cache, data: []const u8, opts: Options, sink: Sink) usize {
        std.debug.assert(data.len >= frame.DATA_MESSAGE_LENGTH);
        var scratch: [MAX_VALUE_LEN]u8 = undefined;
        var base_buf: [MAX_TOPIC_LEN]u8 = undefined;
        var topic: [MAX_TOPIC_LEN]u8 = undefined;
        var changed: usize = 0;
        const base = extraBase(&base_buf, opts.topic_base) orelse {
            self.refused += 1;
            return 0;
        };

        for (EXTRA_TOPICS, 0..) |t, i| {
            const val = decodeExtraTopic(data, i, &scratch);
            if (self.extra_lens[i] == val.len and std.mem.eql(u8, self.extra_values[i][0..val.len], val)) continue;
            const native = join(&topic, base, t.name) orelse {
                self.refused += 1;
                continue;
            };
            if (!sink.emit(sink.ptr, .{ .topic = native, .value = val, .qos = QOS, .retained = RETAINED })) {
                self.refused += 1;
                return changed;
            }
            @memcpy(self.extra_values[i][0..val.len], val);
            self.extra_lens[i] = @intCast(val.len);
            self.published += 1;
            changed += 1;
        }
        return changed;
    }

    /// Compatibility publish: the native topic first, then the upper-cased
    /// Aquarea2mqtt one, both of which must be accepted before the cache is
    /// updated. Go publishes them unconditionally in this same order.
    fn emitA2m(
        sink: Sink,
        native: []const u8,
        val: []const u8,
        topic: *[MAX_TOPIC_LEN]u8,
        opts: Options,
        a2m_name: []const u8,
        upper: *[MAX_VALUE_LEN]u8,
    ) bool {
        if (!sink.emit(sink.ptr, .{
            .topic = native,
            .value = val,
            .qos = QOS,
            .retained = RETAINED,
        })) return false;

        // Second topic: reuse the buffer, the first message is already copied.
        const compat = a2mTopicName(topic, opts.a2m_pump_id, a2m_name) orelse return true;
        const trimmed = std.mem.trim(u8, val, " \t\r\n");
        std.debug.assert(trimmed.len <= upper.len);
        const out = std.ascii.upperString(upper[0..trimmed.len], trimmed);
        std.debug.assert(out.len == trimmed.len);
        return sink.emit(sink.ptr, .{
            .topic = compat,
            .value = upper[0..out.len],
            .qos = QOS,
            .retained = RETAINED,
        });
    }
};

fn topicName(buf: *[MAX_TOPIC_LEN]u8, base: []const u8, name: []const u8) ?[]const u8 {
    return join(buf, base, name);
}

/// Availability topic: Go publishes `<Mqtt_topic_base>/Status` retained at QoS 1
/// and uses the same topic for the broker's Last Will with "offline".
pub fn statusTopic(buf: *[MAX_TOPIC_LEN]u8, base: []const u8) ?[]const u8 {
    return join(buf, base, "Status");
}

/// Go builds `"aquarea/state/" + pumpID + "/" + name` without checking the
/// pieces, so an empty compatibility name yields a trailing slash. Kept as is:
/// anything else would silently move the topics some users subscribe to.
fn a2mTopicName(buf: *[MAX_TOPIC_LEN]u8, pump_id: []const u8, name: []const u8) ?[]const u8 {
    const prefix = "aquarea/state/";
    if (prefix.len + pump_id.len + 1 + name.len > buf.len) return null;
    var out = buf[0..prefix.len + pump_id.len + 1 + name.len];
    var w: usize = 0;
    @memcpy(out[w..][0..prefix.len], prefix);
    w += prefix.len;
    @memcpy(out[w..][0..pump_id.len], pump_id);
    w += pump_id.len;
    out[w] = '/';
    w += 1;
    @memcpy(out[w..][0..name.len], name);
    return out;
}

fn join(buf: *[MAX_TOPIC_LEN]u8, base: []const u8, name: []const u8) ?[]const u8 {
    if (base.len + 1 + name.len > buf.len) return null;
    var out = buf[0 .. base.len + 1 + name.len];
    @memcpy(out[0..base.len], base);
    out[base.len] = '/';
    @memcpy(out[base.len + 1 ..], name);
    return out;
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

const testing = std.testing;

/// Builds a frame whose every byte is `fill`, so a decoder's output is fixed.
fn frameOf(fill: u8) [frame.DATA_MESSAGE_LENGTH]u8 {
    var data: [frame.DATA_MESSAGE_LENGTH]u8 = undefined;
    @memset(&data, fill);
    return data;
}

/// Records what the cache emits. The strings are copied into fixed slots
/// because the cache reuses its scratch buffer for every message.
const SLOTS = 2 * topics.NUMBER_OF_TOPICS + 8;
const Recorder = struct {
    topic_bytes: [SLOTS][MAX_TOPIC_LEN]u8 = undefined,
    topic_lens: [SLOTS]u16 = [_]u16{0} ** SLOTS,
    value_bytes: [SLOTS][MAX_VALUE_LEN]u8 = undefined,
    value_lens: [SLOTS]u8 = [_]u8{0} ** SLOTS,
    qos: [SLOTS]u8 = [_]u8{0} ** SLOTS,
    retained: [SLOTS]bool = [_]bool{false} ** SLOTS,
    len: usize = 0,
    /// How many messages the sink accepts before it starts refusing.
    accept: usize = std.math.maxInt(usize),

    fn sink(self: *Recorder) Sink {
        return .{ .ptr = @ptrCast(self), .emit = push };
    }

    fn push(ptr: *anyopaque, e: Emit) bool {
        const self: *Recorder = @ptrCast(@alignCast(ptr));
        if (self.len >= SLOTS) return false;
        if (self.len >= self.accept) return false;
        const i = self.len;
        std.debug.assert(e.topic.len <= MAX_TOPIC_LEN);
        std.debug.assert(e.value.len <= MAX_VALUE_LEN);
        @memcpy(self.topic_bytes[i][0..e.topic.len], e.topic);
        @memcpy(self.value_bytes[i][0..e.value.len], e.value);
        self.topic_lens[i] = @intCast(e.topic.len);
        self.value_lens[i] = @intCast(e.value.len);
        self.qos[i] = e.qos;
        self.retained[i] = e.retained;
        self.len += 1;
        return true;
    }

    fn topic(self: *const Recorder, i: usize) []const u8 {
        return self.topic_bytes[i][0..self.topic_lens[i]];
    }

    fn value(self: *const Recorder, i: usize) []const u8 {
        return self.value_bytes[i][0..self.value_lens[i]];
    }

    /// Index of the recorded message on the given topic, or null.
    fn find(self: *const Recorder, want: []const u8) ?usize {
        for (0..self.len) |i| {
            if (std.mem.eql(u8, self.topic(i), want)) return i;
        }
        return null;
    }
};

test "the first frame publishes every topic once" {
    var cache = Cache{};
    var rec = Recorder{};
    const n = cache.decode(&frameOf(0), .{ .topic_base = "panasonic_heat_pump/main" }, rec.sink());
    try testing.expectEqual(topics.NUMBER_OF_TOPICS, n);
    try testing.expectEqual(topics.NUMBER_OF_TOPICS, rec.len);
    try testing.expectEqualStrings("panasonic_heat_pump/main/Heatpump_State", rec.topic(0));
    for (0..rec.len) |i| {
        try testing.expectEqual(@as(u8, 0), rec.qos[i]);
        try testing.expect(!rec.retained[i]);
    }
    try testing.expectEqual(@as(u64, topics.NUMBER_OF_TOPICS), cache.published);
    try testing.expectEqual(@as(u64, 0), cache.refused);
}

test "an identical frame publishes nothing" {
    var cache = Cache{};
    var rec = Recorder{};
    const data = frameOf(0x2A);
    _ = cache.decode(&data, .{}, rec.sink());
    rec.len = 0;
    const n = cache.decode(&data, .{}, rec.sink());
    try testing.expectEqual(@as(usize, 0), n);
    try testing.expectEqual(@as(usize, 0), rec.len);
}

test "a changed byte republishes only the topics that read it" {
    var cache = Cache{};
    var rec = Recorder{};
    var a = frameOf(0x00);
    var b = frameOf(0x00);
    // TOP0 (getBit7and8) and TOP2 (getBit1and2) both look at data[4], and only
    // TOP0's function reacts to the low two bits.
    b[4] = 0b0000_0011;
    _ = cache.decode(&a, .{}, rec.sink());
    rec.len = 0;
    const n = cache.decode(&b, .{}, rec.sink());
    try testing.expectEqual(@as(usize, 1), n);
    try testing.expectEqualStrings("panasonic_heat_pump/Heatpump_State", rec.topic(0));
    // getBit7and8 is (input & 3) - 1 in Go's byte arithmetic: it wraps, so an
    // all-zero frame reads 255 and 0b11 reads 2.
    try testing.expectEqualStrings("2", rec.value(0));
    try testing.expectEqualStrings("2", cache.value(0));
}

test "reset makes the next frame republish everything" {
    var cache = Cache{};
    var rec = Recorder{};
    const data = frameOf(0x11);
    _ = cache.decode(&data, .{}, rec.sink());
    rec.len = 0;
    _ = cache.decode(&data, .{}, rec.sink());
    try testing.expectEqual(@as(usize, 0), rec.len);

    cache.reset();
    _ = cache.decode(&data, .{}, rec.sink());
    try testing.expectEqual(topics.NUMBER_OF_TOPICS, rec.len);
}

test "aquarea2mqtt compatibility adds upper-cased state topics" {
    var cache = Cache{};
    var rec = Recorder{};
    const data = frameOf(0x00);
    const n = cache.decode(&data, .{
        .topic_base = "panasonic_heat_pump/main",
        .a2m = true,
        .a2m_pump_id = "HP1",
    }, rec.sink());
    // Every change costs two messages: native plus compatibility.
    try testing.expectEqual(topics.NUMBER_OF_TOPICS, n);
    try testing.expectEqual(2 * topics.NUMBER_OF_TOPICS, rec.len);
    try testing.expectEqualStrings("panasonic_heat_pump/main/Heatpump_State", rec.topic(0));
    try testing.expectEqualStrings("aquarea/state/HP1/RunningStatus", rec.topic(1));
    try testing.expectEqualStrings("255", rec.value(0));
    try testing.expectEqualStrings("255", rec.value(1));
    // TOP1 (Pump_Flow) follows, and keeps its own compatibility name.
    try testing.expectEqualStrings("panasonic_heat_pump/main/Pump_Flow", rec.topic(2));
    try testing.expectEqualStrings("aquarea/state/HP1/WaterFlow", rec.topic(3));
}

test "compatibility values are upper-cased and trimmed" {
    var cache = Cache{};
    var rec = Recorder{};
    var data = frameOf(0x00);
    // TOP44 (Error) uses getErrorInfo, which answers "No error" for an
    // unhandled error type. Its compatibility name is empty in the table, and
    // Go publishes `aquarea/state/<id>/` anyway, so that quirk is asserted too.
    data[113] = 1;
    data[114] = 1;
    _ = cache.decode(&data, .{ .a2m = true, .a2m_pump_id = "x" }, rec.sink());
    // Slot 44 is TOP44: the first frame changes all 95 topics, so its two
    // messages are at 2*44 (native) and 2*44+1 (compatibility).
    try testing.expectEqualStrings("panasonic_heat_pump/Error", rec.topic(88));
    try testing.expectEqualStrings("No error", rec.value(88));
    try testing.expectEqualStrings("aquarea/state/x/", rec.topic(89));
    try testing.expectEqualStrings("NO ERROR", rec.value(89));

    // A named compatibility topic is upper-cased the same way.
    const flow = rec.find("aquarea/state/x/RunningStatus");
    try testing.expect(flow != null);
    try testing.expectEqualStrings("255", rec.value(flow.?));
}

test "a refusing sink stops the diff and the cache keeps the old value" {
    var cache = Cache{};
    var rec = Recorder{ .accept = 3 };
    const data = frameOf(0x2B);
    const n = cache.decode(&data, .{}, rec.sink());
    try testing.expectEqual(@as(usize, 3), n);
    try testing.expectEqual(@as(u64, 1), cache.refused);
    // The refused slot must still look unpublished so the value is retried.
    try testing.expect(!cache.known(3));
    // The accepted ones must not be sent again.
    rec.len = 0;
    rec.accept = std.math.maxInt(usize);
    const again = cache.decode(&data, .{}, rec.sink());
    try testing.expectEqual(topics.NUMBER_OF_TOPICS - 3, again);
}

test "a topic too long for the buffer is skipped, not truncated" {
    var cache = Cache{};
    var rec = Recorder{};
    // A base name that leaves no room for the longest topic name.
    var base: [MAX_TOPIC_LEN]u8 = undefined;
    @memset(&base, 'x');
    const n = cache.decode(&frameOf(0x12), .{ .topic_base = &base }, rec.sink());
    try testing.expectEqual(@as(usize, 0), n);
    try testing.expectEqual(@as(usize, 0), rec.len);
    try testing.expectEqual(topics.NUMBER_OF_TOPICS, cache.refused);
}

test "no decoder overflows the value buffer" {
    var cache = Cache{};
    var rec = Recorder{};
    var data: [frame.DATA_MESSAGE_LENGTH]u8 = undefined;
    // Sweep every fill byte so every branch of every decoder runs, including
    // the two-byte error and flow decoders.
    for (0..256) |fill| {
        @memset(&data, @intCast(fill));
        rec.len = 0;
        _ = cache.decode(&data, .{ .a2m = true }, rec.sink());
        for (0..rec.len) |i| {
            try testing.expect(rec.value(i).len <= MAX_VALUE_LEN);
            try testing.expect(rec.topic(i).len <= MAX_TOPIC_LEN);
        }
    }
    var longest: usize = 0;
    for (0..256) |fill| {
        @memset(&data, @intCast(fill));
        rec.len = 0;
        _ = cache.decode(&data, .{ .a2m = true }, rec.sink());
        for (0..rec.len) |i| longest = @max(longest, rec.value(i).len);
    }
    // The widest value in the table is "No error"; the buffer has headroom for
    // a future decoder without becoming a truncation risk.
    try testing.expect(longest <= 8);
    try testing.expect(longest >= 6);
}

/// HeishaMon's documented extra block (ProtocolByteDecrypt-extra.md): 815 W heat
/// consumption, 1863 W heat production, the rest raw 1 (= 0 W).
fn heishamonExtraSample() [frame.DATA_MESSAGE_LENGTH]u8 {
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

test "the extra block decodes like HeishaMon's sample" {
    const f = heishamonExtraSample();
    var sum: u8 = 0;
    for (f) |b| sum +%= b;
    try testing.expectEqual(@as(u8, 0), sum); // a valid frame sums to 0
    var cache = Cache{};
    var rec = Recorder{};
    try testing.expectEqual(@as(usize, 6), cache.decodeExtra(&f, .{ .topic_base = "panasonic_heat_pump/main" }, rec.sink()));
    const want = [_][2][]const u8{
        .{ "panasonic_heat_pump/extra/Heat_Power_Consumption_Extra", "815" },
        .{ "panasonic_heat_pump/extra/Cool_Power_Consumption_Extra", "0" },
        .{ "panasonic_heat_pump/extra/DHW_Power_Consumption_Extra", "0" },
        .{ "panasonic_heat_pump/extra/Heat_Power_Production_Extra", "1863" },
        .{ "panasonic_heat_pump/extra/Cool_Power_Production_Extra", "0" },
        .{ "panasonic_heat_pump/extra/DHW_Power_Production_Extra", "0" },
    };
    for (want, 0..) |w, i| {
        try testing.expectEqualStrings(w[0], rec.topic(i));
        try testing.expectEqualStrings(w[1], rec.value(i));
        try testing.expectEqual(QOS, rec.qos[i]);
        try testing.expectEqual(RETAINED, rec.retained[i]);
    }

    // Unchanged values are silent; reset republishes them.
    try testing.expectEqual(@as(usize, 0), cache.decodeExtra(&f, .{ .topic_base = "panasonic_heat_pump/main" }, rec.sink()));
    cache.reset();
    try testing.expectEqual(@as(usize, 6), cache.decodeExtra(&f, .{ .topic_base = "panasonic_heat_pump/main" }, rec.sink()));
}

test "a raw zero extra value reads -1, as HeishaMon publishes it" {
    var f = heishamonExtraSample();
    f[14] = 0;
    f[15] = 0;
    var buf: [MAX_VALUE_LEN]u8 = undefined;
    try testing.expectEqualStrings("-1", decodeExtraTopic(&f, 0, &buf));
    f[14] = 0xFF;
    f[15] = 0xFF;
    try testing.expectEqualStrings("65534", decodeExtraTopic(&f, 0, &buf));
}

test "the extra topics sit next to main under the same root" {
    var buf: [MAX_TOPIC_LEN]u8 = undefined;
    try testing.expectEqualStrings("panasonic_heat_pump/extra", extraBase(&buf, "panasonic_heat_pump/main").?);
    try testing.expectEqualStrings("home/hp/extra", extraBase(&buf, "home/hp/main").?);
    // A base that does not end in /main keeps everything and gains /extra.
    try testing.expectEqualStrings("aquarea/extra", extraBase(&buf, "aquarea").?);
    try testing.expectEqualStrings("domain/extra", extraBase(&buf, "domain").?);
}

test "a refusing sink stops the extra diff and keeps the old values" {
    const f = heishamonExtraSample();
    var cache = Cache{};
    var rec = Recorder{ .accept = 2 };
    try testing.expectEqual(@as(usize, 2), cache.decodeExtra(&f, .{}, rec.sink()));
    try testing.expectEqual(@as(u64, 1), cache.refused);
    rec.accept = std.math.maxInt(usize);
    try testing.expectEqual(@as(usize, 4), cache.decodeExtra(&f, .{}, rec.sink()));
}
