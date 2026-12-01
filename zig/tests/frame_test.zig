/// Differential tests for frame module.
/// Loads testdata/serial_frames.json and testdata/header_checks.json.

const std = @import("std");
const protocol = @import("protocol");
const frame = protocol.frame;
const checksum = protocol.checksum;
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

test "serial frames from fixture" {
    const content = try fixture_reader.readFixture(std.testing.allocator, "testdata/serial_frames.json");
    defer std.testing.allocator.free(content);

    var parsed = try std.json.parseFromSlice(std.json.Value, std.testing.allocator, content, .{});
    defer parsed.deinit();

    const arr = parsed.value.array;
    for (arr.items) |item| {
        const name = item.object.get("name").?.string;
        const hex_frame = item.object.get("hex_frame").?.string;
        const expected_length = item.object.get("length").?.integer;
        const expected_checksum_ok = item.object.get("checksum_ok").?.bool;

        var buf: [512]u8 = undefined;
        const byte_len = try hexToBytes(hex_frame, &buf);

        // Check length
        try std.testing.expectEqual(@as(i64, @intCast(byte_len)), expected_length);

        // Check header
        const hc = frame.checkHeader(buf[0..]);
        if (byte_len >= 4) {
            if (expected_checksum_ok) {
                try std.testing.expect(hc.valid);
                try std.testing.expectEqual(@as(usize, @intCast(expected_length)), hc.length);
            }
        }

        // Check checksum
        const valid = checksum.isValidReceiveChecksum(buf[0..byte_len]);
        try std.testing.expectEqual(expected_checksum_ok, valid);

        _ = name;
    }
}

test "header checks from fixture" {
    const content = try fixture_reader.readFixture(std.testing.allocator, "testdata/header_checks.json");
    defer std.testing.allocator.free(content);

    var parsed = try std.json.parseFromSlice(std.json.Value, std.testing.allocator, content, .{});
    defer parsed.deinit();

    const arr = parsed.value.array;
    for (arr.items) |item| {
        const name = item.object.get("name").?.string;
        const hex_buffer = item.object.get("hex_buffer").?.string;
        const expected_length = item.object.get("expected_length").?.integer;
        const expected_valid = item.object.get("expected_valid").?.bool;

        var buf: [64]u8 = undefined;
        const byte_len = try hexToBytes(hex_buffer, &buf);

        const hc = frame.checkHeader(buf[0..byte_len]);
        try std.testing.expectEqual(expected_valid, hc.valid);
        if (expected_valid) {
            try std.testing.expectEqual(@as(usize, @intCast(expected_length)), hc.length);
        }

        _ = name;
    }
}
