/// Tests for Home Assistant MQTT discovery payload generation.
///
/// Includes a differential test against the Go golden fixture
/// (`testdata/ha_discovery.json`), proving the Zig output matches the
/// Go implementation field by field.

const std = @import("std");
const protocol = @import("protocol");
const discovery = protocol.discovery;
const topics = protocol.topics;
const fixture_reader = @import("fixture_reader.zig");

const testing = std.testing;
const Options = discovery.Options;

const test_opts = Options{
    .mqtt_login = "testuser",
    .topic_base = "panasonic_heat_pump/main",
    .set_base = "panasonic_heat_pump/commands",
};

// ---------------------------------------------------------------------------
// Unit tests: sensor topics
// ---------------------------------------------------------------------------

test "sensor discovery topic format" {
    var buf: [discovery.MAX_DISC_TOPIC_LEN]u8 = undefined;
    const topic = try discovery.sensorDiscTopic(&buf, test_opts, 0);
    try testing.expectEqualStrings(
        "homeassistant/binary_sensor/panasonic_heat_pump_main/Heatpump_State/config",
        topic,
    );
}

test "sensor discovery topic for regular sensor" {
    var buf: [discovery.MAX_DISC_TOPIC_LEN]u8 = undefined;
    // index 5 = Main_Inlet_Temp, no binary_sensor type
    const topic = try discovery.sensorDiscTopic(&buf, test_opts, 5);
    try testing.expectEqualStrings(
        "homeassistant/sensor/panasonic_heat_pump_main/Main_Inlet_Temp/config",
        topic,
    );
}

test "sensor discovery topic for last entry" {
    var buf: [discovery.MAX_DISC_TOPIC_LEN]u8 = undefined;
    // index 94 = Zones_State
    const topic = try discovery.sensorDiscTopic(&buf, test_opts, 94);
    try testing.expectEqualStrings(
        "homeassistant/sensor/panasonic_heat_pump_main/Zones_State/config",
        topic,
    );
}

// ---------------------------------------------------------------------------
// Unit tests: binary_sensor payload
// ---------------------------------------------------------------------------

test "binary_sensor payload: Heatpump_State (index 0)" {
    var buf: [discovery.MAX_PAYLOAD_LEN]u8 = undefined;
    const payload = try discovery.sensorPayload(&buf, test_opts, 0);

    var parsed = try std.json.parseFromSlice(
        std.json.Value,
        testing.allocator,
        payload,
        .{},
    );
    defer parsed.deinit();
    const obj = parsed.value.object;

    try testing.expectEqualStrings("Heatpump_State", obj.get("name").?.string);
    try testing.expectEqualStrings(
        "panasonic_heat_pump/main/Heatpump_State",
        obj.get("state_topic").?.string,
    );
    try testing.expectEqualStrings("{{ value }}", obj.get("value_template").?.string);
    try testing.expectEqualStrings("Aquarea-testuser-0", obj.get("unique_id").?.string);
    try testing.expectEqualStrings("1", obj.get("payload_on").?.string);
    try testing.expectEqualStrings("0", obj.get("payload_off").?.string);
    // binary_sensor: no device_class, no unit_of_measurement
    try testing.expect(obj.get("device_class") == null);
    try testing.expect(obj.get("unit_of_measurement") == null);
}

// ---------------------------------------------------------------------------
// Unit tests: temperature sensor payload
// ---------------------------------------------------------------------------

test "temperature sensor payload: Main_Inlet_Temp (index 5)" {
    var buf: [discovery.MAX_PAYLOAD_LEN]u8 = undefined;
    const payload = try discovery.sensorPayload(&buf, test_opts, 5);

    var parsed = try std.json.parseFromSlice(
        std.json.Value,
        testing.allocator,
        payload,
        .{},
    );
    defer parsed.deinit();
    const obj = parsed.value.object;

    try testing.expectEqualStrings("temperature", obj.get("device_class").?.string);
    try testing.expectEqualStrings("Main_Inlet_Temp", obj.get("name").?.string);
    try testing.expectEqualStrings(
        "panasonic_heat_pump/main/Main_Inlet_Temp",
        obj.get("state_topic").?.string,
    );
    try testing.expectEqualStrings("°C", obj.get("unit_of_measurement").?.string);
    try testing.expectEqualStrings("Aquarea-testuser-5", obj.get("unique_id").?.string);
}

// ---------------------------------------------------------------------------
// Unit tests: power sensor payload
// ---------------------------------------------------------------------------

test "power sensor payload: Heat_Power_Production (index 15)" {
    var buf: [discovery.MAX_PAYLOAD_LEN]u8 = undefined;
    const payload = try discovery.sensorPayload(&buf, test_opts, 15);

    var parsed = try std.json.parseFromSlice(
        std.json.Value,
        testing.allocator,
        payload,
        .{},
    );
    defer parsed.deinit();
    const obj = parsed.value.object;

    try testing.expectEqualStrings("power", obj.get("device_class").?.string);
    try testing.expectEqualStrings(
        "panasonic_heat_pump/main/Heat_Power_Production",
        obj.get("state_topic").?.string,
    );
    try testing.expectEqualStrings("W", obj.get("unit_of_measurement").?.string);
}

// ---------------------------------------------------------------------------
// Unit tests: sensor with value_template (Operating_Mode_State, index 4)
// ---------------------------------------------------------------------------

test "sensor with complex value_template: Operating_Mode_State (index 4)" {
    var buf: [discovery.MAX_PAYLOAD_LEN]u8 = undefined;
    const payload = try discovery.sensorPayload(&buf, test_opts, 4);

    var parsed = try std.json.parseFromSlice(
        std.json.Value,
        testing.allocator,
        payload,
        .{},
    );
    defer parsed.deinit();
    const obj = parsed.value.object;

    try testing.expectEqualStrings("Operating_Mode_State", obj.get("name").?.string);
    const vt = obj.get("value_template").?.string;
    try testing.expect(std.mem.indexOf(u8, vt, "Heat") != null);
    try testing.expect(std.mem.indexOf(u8, vt, "Cool") != null);
    try testing.expect(std.mem.indexOf(u8, vt, "DHW") != null);
    // No unit_of_measurement (display_unit is empty for this topic).
    try testing.expect(obj.get("unit_of_measurement") == null);
}

// ---------------------------------------------------------------------------
// Unit tests: °K sensor — does NOT get device_class (only °C does)
// ---------------------------------------------------------------------------

test "kelvin sensor has no device_class: DHW_Heat_Delta (index 22)" {
    var buf: [discovery.MAX_PAYLOAD_LEN]u8 = undefined;
    const payload = try discovery.sensorPayload(&buf, test_opts, 22);

    var parsed = try std.json.parseFromSlice(
        std.json.Value,
        testing.allocator,
        payload,
        .{},
    );
    defer parsed.deinit();
    const obj = parsed.value.object;

    // °K display_unit does NOT trigger device_class: "temperature".
    try testing.expect(obj.get("device_class") == null);
    try testing.expectEqualStrings(
        "\xC2\xB0K",
        obj.get("unit_of_measurement").?.string,
    );
}

// ---------------------------------------------------------------------------
// Unit tests: sensor with no unit and no template (index 12, Operations_Counter)
// ---------------------------------------------------------------------------

test "plain sensor: Operations_Counter (index 12)" {
    var buf: [discovery.MAX_PAYLOAD_LEN]u8 = undefined;
    const payload = try discovery.sensorPayload(&buf, test_opts, 12);

    var parsed = try std.json.parseFromSlice(
        std.json.Value,
        testing.allocator,
        payload,
        .{},
    );
    defer parsed.deinit();
    const obj = parsed.value.object;

    try testing.expectEqualStrings("Operations_Counter", obj.get("name").?.string);
    try testing.expect(obj.get("unit_of_measurement") == null);
    try testing.expect(obj.get("value_template") == null);
    try testing.expect(obj.get("device_class") == null);
}

// ---------------------------------------------------------------------------
// Unit tests: TOP44 Error with empty A2M
// ---------------------------------------------------------------------------

test "TOP44 Error sensor: empty a2m does not affect discovery payload" {
    var buf: [discovery.MAX_PAYLOAD_LEN]u8 = undefined;
    const payload = try discovery.sensorPayload(&buf, test_opts, 44);

    var parsed = try std.json.parseFromSlice(
        std.json.Value,
        testing.allocator,
        payload,
        .{},
    );
    defer parsed.deinit();
    const obj = parsed.value.object;

    try testing.expectEqualStrings("Error", obj.get("name").?.string);
    try testing.expectEqualStrings(
        "panasonic_heat_pump/main/Error",
        obj.get("state_topic").?.string,
    );
    try testing.expectEqualStrings("Aquarea-testuser-44", obj.get("unique_id").?.string);
}

// ---------------------------------------------------------------------------
// Unit tests: switch payloads
// ---------------------------------------------------------------------------

test "simple switch: SetForceDHW (index 0)" {
    var buf: [discovery.MAX_PAYLOAD_LEN]u8 = undefined;
    const payload = try discovery.switchPayload(&buf, test_opts, 0);

    var parsed = try std.json.parseFromSlice(
        std.json.Value,
        testing.allocator,
        payload,
        .{},
    );
    defer parsed.deinit();
    const obj = parsed.value.object;

    try testing.expectEqualStrings("SetForceDHW", obj.get("name").?.string);
    try testing.expectEqualStrings(
        "panasonic_heat_pump/main/Force_DHW_State",
        obj.get("state_topic").?.string,
    );
    try testing.expectEqualStrings(
        "panasonic_heat_pump/commands/SetForceDHW",
        obj.get("command_topic").?.string,
    );
    try testing.expectEqualStrings(
        "Aquarea-testuser-SetForceDHW",
        obj.get("unique_id").?.string,
    );
    try testing.expectEqualStrings("1", obj.get("payload_on").?.string);
    try testing.expectEqualStrings("0", obj.get("payload_off").?.string);
    try testing.expectEqualStrings("true", obj.get("optimistic").?.string);
    // No value_template, no state_on, no state_off for simple switches.
    try testing.expect(obj.get("value_template") == null);
    try testing.expect(obj.get("state_on") == null);
}

test "powerful mode switch: SetPowerfulMode1 (index 5)" {
    var buf: [discovery.MAX_PAYLOAD_LEN]u8 = undefined;
    const payload = try discovery.switchPayload(&buf, test_opts, 5);

    var parsed = try std.json.parseFromSlice(
        std.json.Value,
        testing.allocator,
        payload,
        .{},
    );
    defer parsed.deinit();
    const obj = parsed.value.object;

    try testing.expectEqualStrings(
        "SetPowerfulMode-30min",
        obj.get("name").?.string,
    );
    try testing.expectEqualStrings(
        "panasonic_heat_pump/main/Powerful_Mode_Time",
        obj.get("state_topic").?.string,
    );
    try testing.expectEqualStrings(
        "panasonic_heat_pump/commands/SetPowerfulMode",
        obj.get("command_topic").?.string,
    );
    try testing.expectEqualStrings(
        "Aquarea-testuser-SetPowerfulMode-30min",
        obj.get("unique_id").?.string,
    );
    try testing.expectEqualStrings("1", obj.get("payload_on").?.string);
    try testing.expectEqualStrings("true", obj.get("optimistic").?.string);
    try testing.expectEqualStrings("on", obj.get("state_on").?.string);
    try testing.expectEqualStrings("off", obj.get("state_off").?.string);
    // value_template with Jinja2: verify the quotes are properly escaped.
    const vt = obj.get("value_template").?.string;
    try testing.expect(std.mem.indexOf(u8, vt, "value == \"1\"") != null);
}

test "switch discovery topic format" {
    var buf: [discovery.MAX_DISC_TOPIC_LEN]u8 = undefined;
    const topic = try discovery.switchDiscTopic(&buf, test_opts, 0);
    try testing.expectEqualStrings(
        "homeassistant/switch/panasonic_heat_pump_main/SetForceDHW/config",
        topic,
    );
}

test "powerful mode switch discovery topic" {
    var buf: [discovery.MAX_DISC_TOPIC_LEN]u8 = undefined;
    const topic = try discovery.switchDiscTopic(&buf, test_opts, 5);
    try testing.expectEqualStrings(
        "homeassistant/switch/panasonic_heat_pump_main/SetPowerfulMode-30min/config",
        topic,
    );
}

// ---------------------------------------------------------------------------
// Unit test: TooLong error
// ---------------------------------------------------------------------------

test "TooLong on tiny payload buffer" {
    var tiny: [4]u8 = undefined;
    const result = discovery.sensorPayload(&tiny, test_opts, 0);
    try testing.expectError(error.TooLong, result);
}

test "TooLong on tiny switch buffer" {
    var tiny: [4]u8 = undefined;
    const result = discovery.switchPayload(&tiny, test_opts, 0);
    try testing.expectError(error.TooLong, result);
}

test "TooLong on tiny topic buffer" {
    var tiny: [4]u8 = undefined;
    const result = discovery.sensorDiscTopic(&tiny, test_opts, 0);
    try testing.expectError(error.TooLong, result);
}

// ---------------------------------------------------------------------------
// Unit test: all sensors produce valid JSON
// ---------------------------------------------------------------------------

test "all 95 sensor payloads are valid JSON" {
    var buf: [discovery.MAX_PAYLOAD_LEN]u8 = undefined;
    for (0..topics.NUMBER_OF_TOPICS) |i| {
        const payload = try discovery.sensorPayload(&buf, test_opts, i);
        var parsed = try std.json.parseFromSlice(
            std.json.Value,
            testing.allocator,
            payload,
            .{},
        );
        defer parsed.deinit();
        try testing.expect(parsed.value == .object);
    }
}

test "all 8 switch payloads are valid JSON" {
    var buf: [discovery.MAX_PAYLOAD_LEN]u8 = undefined;
    for (0..discovery.NUMBER_OF_SWITCHES) |i| {
        const payload = try discovery.switchPayload(&buf, test_opts, i);
        var parsed = try std.json.parseFromSlice(
            std.json.Value,
            testing.allocator,
            payload,
            .{},
        );
        defer parsed.deinit();
        try testing.expect(parsed.value == .object);
    }
}

// ---------------------------------------------------------------------------
// Differential test against Go golden fixture
// ---------------------------------------------------------------------------

// Compares the Zig-generated discovery payloads field-by-field against
// `testdata/ha_discovery.json`, which was produced by the Go implementation
// (`src/compat_discovery_test.go`). The fixture has two top-level arrays:
// `sensors` (95 entries with index, topic, payload) and `switches` (8
// entries with key, topic, payload).
test "differential: sensor payloads match Go golden fixture" {
    const content = try fixture_reader.readFixture(
        testing.allocator,
        "testdata/ha_discovery.json",
    );
    defer testing.allocator.free(content);

    var parsed = try std.json.parseFromSlice(
        std.json.Value,
        testing.allocator,
        content,
        .{},
    );
    defer parsed.deinit();

    const sensors = parsed.value.object.get("sensors").?.array;
    try testing.expectEqual(topics.GO_COMPAT_TOPICS, sensors.items.len);

    var topic_buf: [discovery.MAX_DISC_TOPIC_LEN]u8 = undefined;
    var payload_buf: [discovery.MAX_PAYLOAD_LEN]u8 = undefined;

    for (sensors.items) |entry| {
        const obj = entry.object;
        const idx: usize = @intCast(obj.get("index").?.integer);
        const want_topic = obj.get("topic").?.string;
        const want_payload = obj.get("payload").?.object;

        // Check discovery topic.
        const got_topic = try discovery.sensorDiscTopic(
            &topic_buf,
            test_opts,
            idx,
        );
        var want_buf: [discovery.MAX_DISC_TOPIC_LEN]u8 = undefined;
        try testing.expectEqualStrings(try haTopic(&want_buf, want_topic), got_topic);

        // Check payload fields.
        const got_raw = try discovery.sensorPayload(
            &payload_buf,
            test_opts,
            idx,
        );
        var got_parsed = try std.json.parseFromSlice(
            std.json.Value,
            testing.allocator,
            got_raw,
            .{},
        );
        defer got_parsed.deinit();
        const got_obj = got_parsed.value.object;

        try compareJsonFields(idx, want_payload, got_obj);
    }
}

test "differential: switch payloads match Go golden fixture" {
    const content = try fixture_reader.readFixture(
        testing.allocator,
        "testdata/ha_discovery.json",
    );
    defer testing.allocator.free(content);

    var parsed = try std.json.parseFromSlice(
        std.json.Value,
        testing.allocator,
        content,
        .{},
    );
    defer parsed.deinit();

    const switches = parsed.value.object.get("switches").?.array;
    try testing.expectEqual(discovery.NUMBER_OF_SWITCHES, switches.items.len);

    var topic_buf: [discovery.MAX_DISC_TOPIC_LEN]u8 = undefined;
    var payload_buf: [discovery.MAX_PAYLOAD_LEN]u8 = undefined;

    for (switches.items, 0..) |entry, i| {
        const obj = entry.object;
        const want_key = obj.get("key").?.string;
        const want_topic = obj.get("topic").?.string;
        const want_payload = obj.get("payload").?.object;

        // Switches are in sorted-key order in the fixture.
        try testing.expectEqualStrings(discovery.switchKey(i), want_key);

        const got_topic = try discovery.switchDiscTopic(
            &topic_buf,
            test_opts,
            i,
        );
        var want_buf: [discovery.MAX_DISC_TOPIC_LEN]u8 = undefined;
        try testing.expectEqualStrings(try haTopic(&want_buf, want_topic), got_topic);

        const got_raw = try discovery.switchPayload(
            &payload_buf,
            test_opts,
            i,
        );
        var got_parsed = try std.json.parseFromSlice(
            std.json.Value,
            testing.allocator,
            got_raw,
            .{},
        );
        defer got_parsed.deinit();
        const got_obj = got_parsed.value.object;

        try compareSwitchFields(want_key, want_payload, got_obj);
    }
}

// The Go fixture is Go's output: topics `<base>/<type>/TEST-<name>/config`, names
// `TEST-<name>`, switch unique ids `Aquarea-<login>-TEST-<name>`. The documented
// divergence (CE-034) is exactly: publish under `homeassistant/<type>/<node_id>/
// <name>/config` and drop `TEST-` from `name` and `unique_id`. Every other field
// must still equal Go's.

/// The Zig discovery topic for a Go fixture topic `<base>/<type>/TEST-<name>/config`.
fn haTopic(buf: []u8, go_topic: []const u8) ![]const u8 {
    const base = test_opts.topic_base;
    try testing.expect(std.mem.startsWith(u8, go_topic, base ++ "/"));
    const rest = go_topic[base.len + 1 ..]; // <type>/TEST-<name>/config
    const slash = std.mem.indexOfScalar(u8, rest, '/').?;
    const typ = rest[0..slash];
    const tail = rest[slash + 1 ..];
    try testing.expect(std.mem.startsWith(u8, tail, "TEST-"));
    try testing.expect(std.mem.endsWith(u8, tail, "/config"));
    const name = tail["TEST-".len .. tail.len - "/config".len];
    return std.fmt.bufPrint(buf, "homeassistant/{s}/panasonic_heat_pump_main/{s}/config", .{ typ, name });
}

/// Go's value for `name` and `unique_id` with `TEST-` removed; any other field is
/// returned as is.
fn withoutTestPrefix(buf: []u8, key: []const u8, want: []const u8) []const u8 {
    if (!std.mem.eql(u8, key, "name") and !std.mem.eql(u8, key, "unique_id")) return want;
    const at = std.mem.indexOf(u8, want, "TEST-") orelse return want;
    @memcpy(buf[0..at], want[0..at]);
    const tail = want[at + "TEST-".len ..];
    @memcpy(buf[at..][0..tail.len], tail);
    return buf[0 .. at + tail.len];
}

/// Compares all fields of a sensor discovery JSON object.
fn compareJsonFields(
    idx: usize,
    want: std.json.ObjectMap,
    got: std.json.ObjectMap,
) !void {
    // Every field present in want must be in got with the same value.
    var it = want.iterator();
    while (it.next()) |kv| {
        const wv = kv.value_ptr.*;
        const gv = got.get(kv.key_ptr.*) orelse {
            std.debug.print("sensor[{d}] missing field: {s}\n", .{ idx, kv.key_ptr.* });
            return error.TestUnexpectedResult;
        };
        switch (wv) {
            .string => |ws| {
                var adapted: [256]u8 = undefined;
                try testing.expectEqualStrings(withoutTestPrefix(&adapted, kv.key_ptr.*, ws), gv.string);
            },
            else => return error.TestUnexpectedResult,
        }
    }
    // Every field present in got must be in want (no extra fields).
    var it2 = got.iterator();
    while (it2.next()) |kv| {
        if (want.get(kv.key_ptr.*) == null) {
            std.debug.print(
                "sensor[{d}] extra field: {s}\n",
                .{ idx, kv.key_ptr.* },
            );
            return error.TestUnexpectedResult;
        }
    }
}

/// Compares all fields of a switch discovery JSON object.
fn compareSwitchFields(
    key: []const u8,
    want: std.json.ObjectMap,
    got: std.json.ObjectMap,
) !void {
    var it = want.iterator();
    while (it.next()) |kv| {
        const wv = kv.value_ptr.*;
        const gv = got.get(kv.key_ptr.*) orelse {
            std.debug.print("switch[{s}] missing field: {s}\n", .{ key, kv.key_ptr.* });
            return error.TestUnexpectedResult;
        };
        switch (wv) {
            .string => |ws| {
                var adapted: [256]u8 = undefined;
                try testing.expectEqualStrings(withoutTestPrefix(&adapted, kv.key_ptr.*, ws), gv.string);
            },
            else => return error.TestUnexpectedResult,
        }
    }
    var it2 = got.iterator();
    while (it2.next()) |kv| {
        if (want.get(kv.key_ptr.*) == null) {
            std.debug.print(
                "switch[{s}] extra field: {s}\n",
                .{ key, kv.key_ptr.* },
            );
            return error.TestUnexpectedResult;
        }
    }
}

test "Water_Pressure discovers as pressure sensor in bar" {
    var tb: [discovery.MAX_DISC_TOPIC_LEN]u8 = undefined;
    var pb: [discovery.MAX_PAYLOAD_LEN]u8 = undefined;
    try testing.expectEqualStrings("homeassistant/sensor/panasonic_heat_pump_main/Water_Pressure/config", try discovery.sensorDiscTopic(&tb, test_opts, 95));
    const pay = try discovery.sensorPayload(&pb, test_opts, 95);
    try testing.expect(std.mem.indexOf(u8, pay, "\"device_class\":\"pressure\"") != null);
    try testing.expect(std.mem.indexOf(u8, pay, "\"unit_of_measurement\":\"bar\"") != null);
}
