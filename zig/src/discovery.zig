/// Home Assistant MQTT discovery payload generator.
///
/// Ports the Go daemon's `PublishTopicsToAutoDiscover` (taw2mqtt.go:194-248)
/// and `MakeSwitchTopic` (taw2mqtt.go:491-498) plus the three PowerfulMode
/// variants built in `buildSwitchTopics` (compat_discovery_test.go:168-207).
///
/// The Go code iterates `AllTopics` (95 entries) and `SwitchTopics` (8 entries)
/// and publishes one JSON config payload per entity to a discovery topic of the
/// form `<base>/<type>/TEST-<name>/config`. The JSON fields follow Go's struct
/// definition order with `omitempty`, which is why the fixture shows fields in
/// a specific sequence that must be reproduced exactly.
///
/// Allocation-free: every payload is written into a caller-provided buffer.
/// If the buffer is too small, `error.TooLong` is returned rather than
/// silently truncating. The caller decides the buffer size; 2048 bytes is
/// generous for the longest payload (TOP4's value_template is the worst case).

const std = @import("std");
const topics = @import("topics.zig");
const telemetry = @import("telemetry.zig");

/// Maximum length of a discovery topic string.
/// Format: `<base>/<type>/TEST-<name>/config` where base is up to 255 bytes,
/// type is at most "binary_sensor" (13 bytes), name is at most ~40 bytes.
pub const MAX_DISC_TOPIC_LEN: usize = 512;

/// Maximum length of a discovery JSON payload.
/// The longest is TOP4 (Operating_Mode_State) with its multi-branch
/// value_template, or the PowerfulMode switches. 2048 is generous.
pub const MAX_PAYLOAD_LEN: usize = 2048;

/// Number of switch entries: 5 from MakeSwitchTopic + 3 PowerfulMode variants.
pub const NUMBER_OF_SWITCHES: usize = 8;

pub const Error = error{TooLong};

/// Configuration needed to generate discovery payloads.
pub const Options = struct {
    /// `MqttLogin`: used in `unique_id` as `Aquarea-<login>-<index>`.
    mqtt_login: []const u8 = "",
    /// `Mqtt_topic_base`: prefix for state_topic and discovery topic.
    topic_base: []const u8 = "panasonic_heat_pump/main",
    /// `Mqtt_set_base`: prefix for command_topic in switches.
    set_base: []const u8 = "panasonic_heat_pump/commands",
};

// ---------------------------------------------------------------------------
// Sensor discovery (95 entries, one per topic in AllTopics)
// ---------------------------------------------------------------------------

/// Generate the discovery topic for sensor at `index`.
/// Format: `<topic_base>/<type>/TEST-<topic_name>/config`
/// where `<type>` is "binary_sensor" or "sensor" (when topic_type is empty).
pub fn sensorDiscTopic(
    buf: []u8,
    opts: Options,
    index: usize,
) Error![]const u8 {
    const t = &topics.AllTopics[index];
    const topic_type = if (t.topic_type.len == 0) "sensor" else t.topic_type;
    // Name is "TEST-<topic_name>"; no spaces in topic_name so no replacement.
    const prefix_len = opts.topic_base.len + 1 + topic_type.len + 1 + 5; // base/type/TEST-
    const total = prefix_len + t.topic_name.len + 7; // + /config
    if (total > buf.len) return error.TooLong;
    var pos: usize = 0;
    @memcpy(buf[pos..][0..opts.topic_base.len], opts.topic_base);
    pos += opts.topic_base.len;
    buf[pos] = '/';
    pos += 1;
    @memcpy(buf[pos..][0..topic_type.len], topic_type);
    pos += topic_type.len;
    buf[pos] = '/';
    pos += 1;
    @memcpy(buf[pos..][0..5], "TEST-");
    pos += 5;
    @memcpy(buf[pos..][0..t.topic_name.len], t.topic_name);
    pos += t.topic_name.len;
    @memcpy(buf[pos..][0..7], "/config");
    pos += 7;
    return buf[0..pos];
}

/// Generate the JSON discovery payload for sensor at `index`.
/// Fields follow Go's `AutoDiscoverStruct` definition order with `omitempty`.
pub fn sensorPayload(
    buf: []u8,
    opts: Options,
    index: usize,
) Error![]const u8 {
    const t = &topics.AllTopics[index];
    const is_binary = std.mem.eql(u8, t.topic_type, "binary_sensor");
    const topic_type = if (t.topic_type.len == 0) "sensor" else t.topic_type;
    _ = topic_type;

    var pos: usize = 0;
    try writeChar(buf, &pos, '{');

    // device_class (omitempty): "temperature" for °C, "power" for W.
    if (std.mem.eql(u8, t.topic_display_unit, "°C")) {
        try writeJsonField(buf, &pos, "device_class", "temperature");
    } else if (std.mem.eql(u8, t.topic_display_unit, "W")) {
        try writeJsonField(buf, &pos, "device_class", "power");
    }

    // name (always present): "TEST-<topic_name>"
    {
        var name_buf: [64]u8 = undefined;
        const name = try buildSensorName(&name_buf, t.topic_name);
        try writeJsonField(buf, &pos, "name", name);
    }

    // state_topic (always present): "<topic_base>/<topic_name>"
    {
        var st_buf: [MAX_DISC_TOPIC_LEN]u8 = undefined;
        const st = try buildStateTopic(&st_buf, opts.topic_base, t.topic_name);
        try writeJsonField(buf, &pos, "state_topic", st);
    }

    // unit_of_measurement (omitempty): topic_display_unit, but empty for binary_sensor.
    if (!is_binary and t.topic_display_unit.len > 0) {
        try writeJsonField(buf, &pos, "unit_of_measurement", t.topic_display_unit);
    }

    // value_template (omitempty): from topic table, but "{{ value }}" for binary_sensor.
    if (is_binary) {
        try writeJsonField(buf, &pos, "value_template", "{{ value }}");
    } else if (t.topic_value_template.len > 0) {
        try writeJsonFieldEscaped(buf, &pos, "value_template", t.topic_value_template);
    }

    // unique_id (always present): "Aquarea-<login>-<index>"
    {
        var uid_buf: [128]u8 = undefined;
        const uid = try buildSensorUid(&uid_buf, opts.mqtt_login, index);
        try writeJsonField(buf, &pos, "unique_id", uid);
    }

    // payload_on, payload_off: only for binary_sensor.
    if (is_binary) {
        try writeJsonField(buf, &pos, "payload_on", "1");
        try writeJsonField(buf, &pos, "payload_off", "0");
    }

    try writeChar(buf, &pos, '}');
    return buf[0..pos];
}

// ---------------------------------------------------------------------------
// Extra data block sensors (6 entries, CE-033)
// ---------------------------------------------------------------------------

/// Discovery topic for extra block sensor `index`: the same place as every other
/// sensor, `<topic_base>/sensor/TEST-<name>/config`, so one discovery prefix in
/// Home Assistant finds them all. The Go daemon has no such sensors.
pub fn extraSensorDiscTopic(buf: []u8, opts: Options, index: usize) Error![]const u8 {
    const name = telemetry.EXTRA_TOPICS[index].name;
    return std.fmt.bufPrint(buf, "{s}/sensor/TEST-{s}/config", .{ opts.topic_base, name }) catch error.TooLong;
}

/// Payload for extra block sensor `index`: a power sensor in watts whose state
/// topic is `<root>/extra/<name>` (telemetry.extraBase). The unique id carries an
/// `extra-` prefix so it can never collide with `Aquarea-<login>-<index>`.
pub fn extraSensorPayload(buf: []u8, opts: Options, index: usize) Error![]const u8 {
    const name = telemetry.EXTRA_TOPICS[index].name;
    var base_buf: [telemetry.MAX_TOPIC_LEN]u8 = undefined;
    const base = telemetry.extraBase(&base_buf, opts.topic_base) orelse return error.TooLong;
    return std.fmt.bufPrint(
        buf,
        "{{\"device_class\":\"power\",\"name\":\"TEST-{s}\",\"state_topic\":\"{s}/{s}\"," ++
            "\"unit_of_measurement\":\"W\",\"unique_id\":\"Aquarea-{s}-extra-{d}\"}}",
        .{ name, base, name, opts.mqtt_login, index },
    ) catch error.TooLong;
}

test "extra sensors are discovered beside the others, publishing under /extra" {
    var tb: [MAX_DISC_TOPIC_LEN]u8 = undefined;
    var pb: [MAX_PAYLOAD_LEN]u8 = undefined;
    const o = Options{ .mqtt_login = "pump", .topic_base = "panasonic_heat_pump/main" };
    try std.testing.expectEqualStrings(
        "panasonic_heat_pump/main/sensor/TEST-Heat_Power_Consumption_Extra/config",
        try extraSensorDiscTopic(&tb, o, 0),
    );
    try std.testing.expectEqualStrings(
        "{\"device_class\":\"power\",\"name\":\"TEST-DHW_Power_Production_Extra\"," ++
            "\"state_topic\":\"panasonic_heat_pump/extra/DHW_Power_Production_Extra\"," ++
            "\"unit_of_measurement\":\"W\",\"unique_id\":\"Aquarea-pump-extra-5\"}",
        try extraSensorPayload(&pb, o, 5),
    );
    var small: [16]u8 = undefined;
    try std.testing.expectError(error.TooLong, extraSensorDiscTopic(&small, o, 0));
    try std.testing.expectError(error.TooLong, extraSensorPayload(&small, o, 0));
}

fn buildSensorName(buf: []u8, topic_name: []const u8) Error![]const u8 {
    const total = 5 + topic_name.len;
    if (total > buf.len) return error.TooLong;
    @memcpy(buf[0..5], "TEST-");
    @memcpy(buf[5..][0..topic_name.len], topic_name);
    return buf[0..total];
}

fn buildStateTopic(buf: []u8, topic_base: []const u8, topic_name: []const u8) Error![]const u8 {
    const total = topic_base.len + 1 + topic_name.len;
    if (total > buf.len) return error.TooLong;
    @memcpy(buf[0..topic_base.len], topic_base);
    buf[topic_base.len] = '/';
    @memcpy(buf[topic_base.len + 1 ..][0..topic_name.len], topic_name);
    return buf[0..total];
}

fn buildSensorUid(buf: []u8, login: []const u8, index: usize) Error![]const u8 {
    // "Aquarea-<login>-<index>"
    const prefix = "Aquarea-";
    var pos: usize = 0;
    if (prefix.len > buf.len) return error.TooLong;
    @memcpy(buf[pos..][0..prefix.len], prefix);
    pos += prefix.len;
    if (pos + login.len > buf.len) return error.TooLong;
    @memcpy(buf[pos..][0..login.len], login);
    pos += login.len;
    if (pos + 1 > buf.len) return error.TooLong;
    buf[pos] = '-';
    pos += 1;
    const idx_str = std.fmt.bufPrint(buf[pos..], "{d}", .{index}) catch return error.TooLong;
    pos += idx_str.len;
    return buf[0..pos];
}

// ---------------------------------------------------------------------------
// Switch discovery (8 entries)
// ---------------------------------------------------------------------------

/// Switch metadata: mirrors the Go `MakeSwitchTopic` and PowerfulMode builders.
const SwitchDef = struct {
    /// Map key in Go's SwitchTopics (used for sorting in tests).
    key: []const u8,
    /// `name` field: "TEST-<something>".
    name: []const u8,
    /// `state_topic`: "<topic_base>/<state_name>".
    state_name: []const u8,
    /// `command_topic`: "<set_base>/<command_name>".
    command_name: []const u8,
    /// `payload_on`: "1" for simple switches, "1"/"2"/"3" for PowerfulMode.
    payload_on: []const u8,
    /// `value_template`: empty for simple switches, Jinja2 for PowerfulMode.
    value_template: []const u8,
    /// `state_on` and `state_off`: empty for simple, "on"/"off" for PowerfulMode.
    state_on: []const u8,
    state_off: []const u8,
};

/// The 8 switch definitions, in the order they appear when sorted by key.
/// Go's test sorts SwitchTopics keys alphabetically:
/// SetForceDHW, SetForceDefrost, SetForceSterilization, SetHeatpump,
/// SetHolidayMode, SetPowerfulMode1, SetPowerfulMode2, SetPowerfulMode3.
const SwitchDefs: [NUMBER_OF_SWITCHES]SwitchDef = .{
    .{
        .key = "SetForceDHW",
        .name = "TEST-SetForceDHW",
        .state_name = "Force_DHW_State",
        .command_name = "SetForceDHW",
        .payload_on = "1",
        .value_template = "",
        .state_on = "",
        .state_off = "",
    },
    .{
        .key = "SetForceDefrost",
        .name = "TEST-SetForceDefrost",
        .state_name = "Defrosting_State",
        .command_name = "SetForceDefrost",
        .payload_on = "1",
        .value_template = "",
        .state_on = "",
        .state_off = "",
    },
    .{
        .key = "SetForceSterilization",
        .name = "TEST-SetForceSterilization",
        .state_name = "Sterilization_State",
        .command_name = "SetForceSterilization",
        .payload_on = "1",
        .value_template = "",
        .state_on = "",
        .state_off = "",
    },
    .{
        .key = "SetHeatpump",
        .name = "TEST-SetHeatpump",
        .state_name = "Heatpump_State",
        .command_name = "SetHeatpump",
        .payload_on = "1",
        .value_template = "",
        .state_on = "",
        .state_off = "",
    },
    .{
        .key = "SetHolidayMode",
        .name = "TEST-SetHolidayMode",
        .state_name = "Holiday_Mode_State",
        .command_name = "SetHolidayMode",
        .payload_on = "1",
        .value_template = "",
        .state_on = "",
        .state_off = "",
    },
    .{
        .key = "SetPowerfulMode1",
        .name = "TEST-SetPowerfulMode-30min",
        .state_name = "Powerful_Mode_Time",
        .command_name = "SetPowerfulMode",
        .payload_on = "1",
        .value_template = "{%- if value == \"1\" -%} on {%- else -%} off {%- endif -%}",
        .state_on = "on",
        .state_off = "off",
    },
    .{
        .key = "SetPowerfulMode2",
        .name = "TEST-SetPowerfulMode-60min",
        .state_name = "Powerful_Mode_Time",
        .command_name = "SetPowerfulMode",
        .payload_on = "2",
        .value_template = "{%- if value == \"2\" -%} on {%- else -%} off {%- endif -%}",
        .state_on = "on",
        .state_off = "off",
    },
    .{
        .key = "SetPowerfulMode3",
        .name = "TEST-SetPowerfulMode-90min",
        .state_name = "Powerful_Mode_Time",
        .command_name = "SetPowerfulMode",
        .payload_on = "3",
        .value_template = "{%- if value == \"3\" -%} on {%- else -%} off {%- endif -%}",
        .state_on = "on",
        .state_off = "off",
    },
};

/// Generate the discovery topic for switch at `index` (0..7).
/// Format: `<topic_base>/switch/<name>/config` where name has spaces→_.
pub fn switchDiscTopic(
    buf: []u8,
    opts: Options,
    index: usize,
) Error![]const u8 {
    const sw = &SwitchDefs[index];
    // "<topic_base>/switch/<name>/config"
    const total = opts.topic_base.len + 1 + 6 + 1 + sw.name.len + 7;
    if (total > buf.len) return error.TooLong;
    var pos: usize = 0;
    @memcpy(buf[pos..][0..opts.topic_base.len], opts.topic_base);
    pos += opts.topic_base.len;
    buf[pos] = '/';
    pos += 1;
    @memcpy(buf[pos..][0..6], "switch");
    pos += 6;
    buf[pos] = '/';
    pos += 1;
    // Name has no spaces, but Go does ReplaceAll(" ", "_") anyway.
    @memcpy(buf[pos..][0..sw.name.len], sw.name);
    pos += sw.name.len;
    @memcpy(buf[pos..][0..7], "/config");
    pos += 7;
    return buf[0..pos];
}

/// Generate the JSON discovery payload for switch at `index` (0..7).
/// Fields follow Go's `AutoDiscoverStruct` definition order with `omitempty`.
/// All switches get `optimistic: "true"` (Go quirk, set in PublishTopicsToAutoDiscover).
pub fn switchPayload(
    buf: []u8,
    opts: Options,
    index: usize,
) Error![]const u8 {
    const sw = &SwitchDefs[index];
    var pos: usize = 0;
    try writeChar(buf, &pos, '{');

    // name
    try writeJsonField(buf, &pos, "name", sw.name);

    // state_topic: "<topic_base>/<state_name>"
    {
        var st_buf: [MAX_DISC_TOPIC_LEN]u8 = undefined;
        const st = try buildStateTopic(&st_buf, opts.topic_base, sw.state_name);
        try writeJsonField(buf, &pos, "state_topic", st);
    }

    // value_template (omitempty): only for PowerfulMode switches.
    if (sw.value_template.len > 0) {
        try writeJsonFieldEscaped(buf, &pos, "value_template", sw.value_template);
    }

    // command_topic: "<set_base>/<command_name>"
    {
        var ct_buf: [MAX_DISC_TOPIC_LEN]u8 = undefined;
        const ct = try buildStateTopic(&ct_buf, opts.set_base, sw.command_name);
        try writeJsonField(buf, &pos, "command_topic", ct);
    }

    // unique_id: "Aquarea-<login>-<name>"
    {
        var uid_buf: [128]u8 = undefined;
        const uid = try buildSwitchUid(&uid_buf, opts.mqtt_login, sw.name);
        try writeJsonField(buf, &pos, "unique_id", uid);
    }

    // payload_on (always present for switches)
    try writeJsonField(buf, &pos, "payload_on", sw.payload_on);

    // payload_off (omitempty): only for simple switches, not PowerfulMode.
    if (sw.value_template.len == 0) {
        try writeJsonField(buf, &pos, "payload_off", "0");
    }

    // optimistic (always "true" for switches, Go quirk)
    try writeJsonField(buf, &pos, "optimistic", "true");

    // state_on, state_off (omitempty): only for PowerfulMode.
    if (sw.state_on.len > 0) {
        try writeJsonField(buf, &pos, "state_on", sw.state_on);
    }
    if (sw.state_off.len > 0) {
        try writeJsonField(buf, &pos, "state_off", sw.state_off);
    }

    try writeChar(buf, &pos, '}');
    return buf[0..pos];
}

fn buildSwitchUid(buf: []u8, login: []const u8, name: []const u8) Error![]const u8 {
    // "Aquarea-<login>-<name>"
    const prefix = "Aquarea-";
    var pos: usize = 0;
    if (prefix.len > buf.len) return error.TooLong;
    @memcpy(buf[pos..][0..prefix.len], prefix);
    pos += prefix.len;
    if (pos + login.len > buf.len) return error.TooLong;
    @memcpy(buf[pos..][0..login.len], login);
    pos += login.len;
    if (pos + 1 > buf.len) return error.TooLong;
    buf[pos] = '-';
    pos += 1;
    if (pos + name.len > buf.len) return error.TooLong;
    @memcpy(buf[pos..][0..name.len], name);
    pos += name.len;
    return buf[0..pos];
}

/// Return the switch key at `index` (for test comparison with Go fixture).
pub fn switchKey(index: usize) []const u8 {
    return SwitchDefs[index].key;
}

// ---------------------------------------------------------------------------
// JSON helpers
// ---------------------------------------------------------------------------

fn writeChar(buf: []u8, pos: *usize, ch: u8) Error!void {
    if (pos.* >= buf.len) return error.TooLong;
    buf[pos.*] = ch;
    pos.* += 1;
}

fn writeBytes(buf: []u8, pos: *usize, data: []const u8) Error!void {
    if (pos.* + data.len > buf.len) return error.TooLong;
    @memcpy(buf[pos.*..][0..data.len], data);
    pos.* += data.len;
}

/// Write a JSON string field: `"key":"value"` with comma handling.
/// The value must not contain characters that need escaping.
fn writeJsonField(
    buf: []u8,
    pos: *usize,
    key: []const u8,
    value: []const u8,
) Error!void {
    if (pos.* > 1) {
        // Not the first field: add comma.
        try writeChar(buf, pos, ',');
    }
    try writeChar(buf, pos, '"');
    try writeBytes(buf, pos, key);
    try writeBytes(buf, pos, "\":\"");
    try writeBytes(buf, pos, value);
    try writeChar(buf, pos, '"');
}

/// Write a JSON string field with escaping (for value_template which may
/// contain quotes and backslashes).
fn writeJsonFieldEscaped(
    buf: []u8,
    pos: *usize,
    key: []const u8,
    value: []const u8,
) Error!void {
    if (pos.* > 1) {
        try writeChar(buf, pos, ',');
    }
    try writeChar(buf, pos, '"');
    try writeBytes(buf, pos, key);
    try writeBytes(buf, pos, "\":\"");
    // Escape the value: only need to handle '"' and '\\' for Jinja2 templates.
    for (value) |ch| {
        if (ch == '"' or ch == '\\') {
            try writeChar(buf, pos, '\\');
        }
        try writeChar(buf, pos, ch);
    }
    try writeChar(buf, pos, '"');
}
