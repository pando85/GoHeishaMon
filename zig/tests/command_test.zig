/// Differential tests for command encoding.
/// Loads testdata/commands.json and testdata/raw_values.json.

const std = @import("std");
const protocol = @import("protocol");
const commands = protocol.commands;
const fixture_reader = @import("fixture_reader.zig");

fn hexToBytes(hex: []const u8, out: []u8) !usize {
    if (hex.len % 2 != 0) return error.InvalidHex;
    const byte_len = hex.len / 2;
    for (0..byte_len) |i| {
        const hi = switch (hex[i * 2]) {
            '0'...'9' => hex[i * 2] - '0',
            'a'...'f' => hex[i * 2] - 'a' + 10,
            'A'...'F' => hex[i * 2] - 'A' + 10,
            else => return error.InvalidHex,
        };
        const lo = switch (hex[i * 2 + 1]) {
            '0'...'9' => hex[i * 2 + 1] - '0',
            'a'...'f' => hex[i * 2 + 1] - 'a' + 10,
            'A'...'F' => hex[i * 2 + 1] - 'A' + 10,
            else => return error.InvalidHex,
        };
        out[i] = (hi << 4) | lo;
    }
    return byte_len;
}

fn bytesToHex(bytes: []const u8, out: []u8) void {
    const hex_chars = "0123456789abcdef";
    for (bytes, 0..) |b, i| {
        out[i * 2] = hex_chars[b >> 4];
        out[i * 2 + 1] = hex_chars[b & 0x0f];
    }
}

fn handlerToCommandId(handler: []const u8) ?commands.CommandId {
    const mapping = .{
        .{ "HandleSetHeatpump", commands.CommandId.set_heatpump },
        .{ "HandleSetOperationMode", commands.CommandId.set_operation_mode },
        .{ "HandleSetDHWTemp", commands.CommandId.set_dhw_temp },
        .{ "HandleSetPowerfulMode", commands.CommandId.set_powerful_mode },
        .{ "HandleSetQuietMode", commands.CommandId.set_quiet_mode },
        .{ "HandleSetHolidayMode", commands.CommandId.set_holiday_mode },
        .{ "HandleSetForceDHW", commands.CommandId.set_force_dhw },
        .{ "HandleSetForceDefrost", commands.CommandId.set_force_defrost },
        .{ "HandleSetForceSterilization", commands.CommandId.set_force_sterilization },
        .{ "HandleSetZ1HeatRequestTemperature", commands.CommandId.set_z1_heat_request_temp },
        .{ "HandleSetZ1CoolRequestTemperature", commands.CommandId.set_z1_cool_request_temp },
        .{ "HandleSetZ2HeatRequestTemperature", commands.CommandId.set_z2_heat_request_temp },
        .{ "HandleSetZ2CoolRequestTemperature", commands.CommandId.set_z2_cool_request_temp },
    };
    inline for (mapping) |entry| {
        if (std.mem.eql(u8, handler, entry[0])) return entry[1];
    }
    return null;
}

test "command encoding from fixture" {
    const content = try fixture_reader.readFixture(std.testing.allocator, "testdata/commands.json");
    defer std.testing.allocator.free(content);

    var parsed = try std.json.parseFromSlice(std.json.Value, std.testing.allocator, content, .{});
    defer parsed.deinit();

    const arr = parsed.value.array;
    var pass_count: usize = 0;

    for (arr.items) |item| {
        const handler = item.object.get("handler").?.string;
        const input = item.object.get("input").?.string;
        const expected_hex = item.object.get("hex_frame").?.string;

        const cmd_id = handlerToCommandId(handler) orelse {
            std.debug.print("Unknown handler: {s}\n", .{handler});
            return error.UnknownHandler;
        };

        var out: [256]u8 = undefined;
        const frame = try commands.encodeCommand(cmd_id, input, &out);

        // Convert to hex for comparison
        var hex_buf: [512]u8 = undefined;
        bytesToHex(frame, &hex_buf);
        const got_hex = hex_buf[0 .. frame.len * 2];

        std.testing.expectEqualStrings(expected_hex, got_hex) catch |err| {
            std.debug.print("FAIL: {s}({s}): expected {s}, got {s}\n", .{ handler, input, expected_hex, got_hex });
            return err;
        };
        pass_count += 1;
    }

    // Prove every fixture vector was encoded and compared (36 vectors). Printed
    // progress output corrupts Zig's --listen=- test-runner protocol.
    try std.testing.expectEqual(@as(usize, 36), pass_count);
}

test "raw value encoding from fixture" {
    const content = try fixture_reader.readFixture(std.testing.allocator, "testdata/raw_values.json");
    defer std.testing.allocator.free(content);

    var parsed = try std.json.parseFromSlice(std.json.Value, std.testing.allocator, content, .{});
    defer parsed.deinit();

    const arr = parsed.value.array;

    for (arr.items) |item| {
        const hex_input = item.object.get("hex_input").?.string;
        const expected_hex_output = item.object.get("hex_output").?.string;

        var out: [256]u8 = undefined;
        const frame = try commands.encodeSendRawValue(hex_input, &out);

        // Convert to hex for comparison
        var hex_buf: [512]u8 = undefined;
        bytesToHex(frame, &hex_buf);
        const got_hex = hex_buf[0 .. frame.len * 2];

        // Raw encoder returns decoded bytes (no checksum)
        try std.testing.expectEqualStrings(expected_hex_output, got_hex);
    }
}
