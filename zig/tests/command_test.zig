/// Differential tests for command encoding.
/// Loads testdata/commands.json and testdata/raw_values.json.

const std = @import("std");
const protocol = @import("protocol");
const commands = protocol.commands;
const fixture_reader = @import("fixture_reader.zig");
const testing = std.testing;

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

/// Every numeric command, so a change to the payload reader is seen by all of them
/// rather than by whichever one a test happened to name.
const NUMERIC = [_]commands.CommandId{
    .set_heatpump,
    .set_operation_mode,
    .set_dhw_temp,
    .set_powerful_mode,
    .set_quiet_mode,
    .set_holiday_mode,
    .set_force_dhw,
    .set_force_defrost,
    .set_force_sterilization,
    .set_z1_heat_request_temp,
    .set_z1_cool_request_temp,
    .set_z2_heat_request_temp,
    .set_z2_cool_request_temp,
};

test "a payload that is not a number is refused, not encoded as zero" {
    // Go reads these payloads with strconv.Atoi and, in every handler but
    // HandleSetOperationMode, returns when it fails. Encoding the failure as 0 would
    // set the pump to Heat or turn quiet mode off because a script published an empty
    // message, which is the kind of thing that must not happen to an appliance.
    var out: [commands.COMMAND_PAYLOAD_LEN]u8 = undefined;
    for ([_][]const u8{
        "",        // an empty retained message
        "abc",     // not a number at all
        " 45",     // Go's Atoi rejects leading space, and so do we
        "45 ",
        "+ 5",
        "1_0",     // Zig's parseInt allows digit separators; a command payload is not
        "0x10",    // a place for them
        "1e2",
        "45.5",    // a fraction that is not zero says nothing about what was meant
        ".",
        "-",
        "2147483648", // past i32: an error, not a wrapped value, not a panic
        "-2147483649",
    }) |payload| {
        for (NUMERIC) |id| {
            testing.expectError(error.InvalidPayload, commands.encodeCommand(id, payload, &out)) catch |err| {
                std.debug.print("\npayload {s} for {s}: {any}\n", .{ payload, @tagName(id), err });
                return err;
            };
        }
    }
}

test "an integer with a zero fraction is accepted, and is the same value" {
    // A Home Assistant number entity publishes 45 as "45.0". Go's Atoi rejects that,
    // so the command is dropped; here it is the same frame the integer would have made.
    var a: [commands.COMMAND_PAYLOAD_LEN]u8 = undefined;
    var b: [commands.COMMAND_PAYLOAD_LEN]u8 = undefined;
    for (NUMERIC) |id| {
        for ([_]struct { whole: []const u8, exact: []const u8 }{
            .{ .whole = "45", .exact = "45.0" },
            .{ .whole = "0", .exact = "0.000" },
            .{ .whole = "-3", .exact = "-3.0" },
        }) |pair| {
            const from_whole = try commands.encodeCommand(id, pair.whole, &a);
            const from_decimal = try commands.encodeCommand(id, pair.exact, &b);
            try testing.expectEqualStrings(from_whole, from_decimal);
        }
    }
}

test "a numeric payload cannot panic the encoder" {
    // Go converts its int to a byte by truncation, so an out-of-range value is not an
    // error, it is whatever bits fit. The same has to be true here: this runs on a
    // device that is not watched, and a panic takes the pump's telemetry with it.
    var out: [commands.COMMAND_PAYLOAD_LEN]u8 = undefined;
    const cases = [_]struct { id: commands.CommandId, payload: []const u8, byte: usize, want: u8 }{
        .{ .id = .set_dhw_temp, .payload = "2147483647", .byte = 42, .want = @truncate(@as(u32, @bitCast(@as(i32, 2147483647) +% 128))) },
        .{ .id = .set_dhw_temp, .payload = "-1", .byte = 42, .want = 127 },
        .{ .id = .set_quiet_mode, .payload = "-1", .byte = 7, .want = 0 },
        .{ .id = .set_quiet_mode, .payload = "-2", .byte = 7, .want = 248 },
        .{ .id = .set_powerful_mode, .payload = "-2", .byte = 7, .want = 7 },
        .{ .id = .set_powerful_mode, .payload = "2147483647", .byte = 7, .want = 0 },
        .{ .id = .set_z1_heat_request_temp, .payload = "300", .byte = 38, .want = @truncate(300 + 128) },
    };
    for (cases) |case| {
        const frame = try commands.encodeCommand(case.id, case.payload, &out);
        try testing.expectEqual(case.want, frame[case.byte]);
    }
}
