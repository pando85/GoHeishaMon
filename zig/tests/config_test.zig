/// Differential tests for the configuration parser.
///
/// The fixtures under `testdata/` were produced by the Go daemon's own decoder
/// (`src/compat_config_test.go`), so matching them field by field proves the Zig
/// parser reads the same file the same way.

const std = @import("std");
const protocol = @import("protocol");
const config = protocol.config;
const fixture = @import("fixture_reader.zig");

/// Mirrors the Go `Config` struct, which is also how the fixtures are keyed.
const GoConfig = struct {
    Readonly: bool,
    LogLevel: []const u8,
    Device: []const u8,
    ReadInterval: i64,
    MqttServer: []const u8,
    MqttPort: []const u8,
    MqttLogin: []const u8,
    Aquarea2mqttCompatible: bool,
    Mqtt_topic_base: []const u8,
    Mqtt_set_base: []const u8,
    Aquarea2mqttPumpID: []const u8,
    MqttPass: []const u8,
    MqttClientID: []const u8,
    MqttKeepalive: i64,
    MqttUseTLS: bool,
    MqttTLSInsecure: bool,
    MqttCaCertFile: []const u8,
    MqttClientCertFile: []const u8,
    MqttClientKeyFile: []const u8,
    ForceRefreshTime: i64,
    EnableCommand: bool,
    SleepAfterCommand: i64,
    HAAutoDiscover: bool,
};

const Fixture = struct {
    name: []const u8 = "",
    config: GoConfig,
    /// Only present in config_unknown_keys.json; Go's `MetaData.Undecoded()`.
    undecoded_keys: []const []const u8 = &.{},
};

/// Every option is compared: a field missing from this list would let a
/// mis-mapped option pass the test unnoticed.
fn expectSame(want: GoConfig, got: config.Config) !void {
    const testing = std.testing;
    try testing.expectEqual(want.Readonly, got.readonly);
    try testing.expectEqualStrings(want.LogLevel, got.log_level.slice());
    try testing.expectEqualStrings(want.Device, got.device.slice());
    try testing.expectEqual(want.ReadInterval, got.read_interval);
    try testing.expectEqualStrings(want.MqttServer, got.mqtt_server.slice());
    try testing.expectEqualStrings(want.MqttPort, got.mqtt_port.slice());
    try testing.expectEqualStrings(want.MqttLogin, got.mqtt_login.slice());
    try testing.expectEqual(want.Aquarea2mqttCompatible, got.aquarea2mqtt_compatible);
    try testing.expectEqualStrings(want.Mqtt_topic_base, got.mqtt_topic_base.slice());
    try testing.expectEqualStrings(want.Mqtt_set_base, got.mqtt_set_base.slice());
    try testing.expectEqualStrings(want.Aquarea2mqttPumpID, got.aquarea2mqtt_pump_id.slice());
    try testing.expectEqualStrings(want.MqttPass, got.mqtt_pass.slice());
    try testing.expectEqualStrings(want.MqttClientID, got.mqtt_client_id.slice());
    try testing.expectEqual(want.MqttKeepalive, got.mqtt_keepalive);
    try testing.expectEqual(want.MqttUseTLS, got.mqtt_use_tls);
    try testing.expectEqual(want.MqttTLSInsecure, got.mqtt_tls_insecure);
    try testing.expectEqualStrings(want.MqttCaCertFile, got.mqtt_ca_cert_file.slice());
    try testing.expectEqualStrings(want.MqttClientCertFile, got.mqtt_client_cert_file.slice());
    try testing.expectEqualStrings(want.MqttClientKeyFile, got.mqtt_client_key_file.slice());
    try testing.expectEqual(want.ForceRefreshTime, got.force_refresh_time);
    try testing.expectEqual(want.EnableCommand, got.enable_command);
    try testing.expectEqual(want.SleepAfterCommand, got.sleep_after_command);
    try testing.expectEqual(want.HAAutoDiscover, got.ha_auto_discover);
}

fn parseFixture(path: []const u8, source: []const u8) !void {
    const testing = std.testing;
    const json_text = try fixture.readFixture(testing.allocator, path);
    defer testing.allocator.free(json_text);
    const loaded = try std.json.parseFromSlice(Fixture, testing.allocator, json_text, .{});
    defer loaded.deinit();

    const r = config.parse(source);
    if (r.err) |e| {
        std.debug.print("parse failed: line {d} {s} {s}\n", .{ e.line, @tagName(e.tag), e.detail });
    }
    try testing.expect(!r.failed());
    try expectSame(loaded.value.config, r.config);
    if (loaded.value.undecoded_keys.len > 0) {
        try testing.expectEqual(loaded.value.undecoded_keys.len, r.undecoded_len);
        for (loaded.value.undecoded_keys, 0..) |k, i| {
            try testing.expectEqualStrings(k, r.undecoded[i].slice());
        }
    }
}

test "empty file matches the Go zero-value config" {
    try parseFixture("testdata/config_empty.json", "");
}

test "shipped sample config matches the Go decode of the same file" {
    const testing = std.testing;
    const text = try fixture.readFixture(testing.allocator, "goheishamon.toml.sample");
    defer testing.allocator.free(text);
    try parseFixture("testdata/config_full.json", text);
}

test "unknown keys are ignored and reported in document order" {
    // Same input as Go's TestCompatConfigUnknownKeys.
    const text =
        \\
        \\Readonly = true
        \\Device = "/dev/ttyUSB0"
        \\LogLevel = "debug"
        \\ReadInterval = 5
        \\MqttServer = "192.168.1.100"
        \\MqttPort = "8883"
        \\MqttLogin = "mqttuser"
        \\MqttPass = "mqttpass"
        \\Mqtt_topic_base = "heatpump/main"
        \\Mqtt_set_base = "heatpump/set"
        \\UnknownKey = "should be ignored"
        \\AnotherUnknown = 42
        \\
    ;
    try parseFixture("testdata/config_unknown_keys.json", text);
}
