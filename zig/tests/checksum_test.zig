/// Differential tests for checksum module.
/// Loads testdata/checksum_vectors.json and testdata/checksum_roundtrip.json.

const std = @import("std");
const protocol = @import("protocol");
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

fn bytesToHex(bytes: []const u8, out: []u8) void {
    const hex_chars = "0123456789abcdef";
    for (bytes, 0..) |b, i| {
        out[i * 2] = hex_chars[b >> 4];
        out[i * 2 + 1] = hex_chars[b & 0x0f];
    }
}

// Parse checksum_vectors.json and verify calcChecksum matches.
test "checksum vectors from fixture" {
    const content = try fixture_reader.readFixture(std.testing.allocator, "testdata/checksum_vectors.json");
    defer std.testing.allocator.free(content);

    var parsed = try std.json.parseFromSlice(std.json.Value, std.testing.allocator, content, .{});
    defer parsed.deinit();

    const arr = parsed.value.array;
    for (arr.items) |item| {
        const name = item.object.get("name").?.string;
        const hex_input = item.object.get("hex_input").?.string;
        const expected_checksum = item.object.get("checksum").?.string;

        var buf: [1024]u8 = undefined;
        const byte_len = try hexToBytes(hex_input, &buf);

        const got = checksum.calcChecksum(buf[0..byte_len]);

        var got_hex: [2]u8 = undefined;
        bytesToHex(&.{got}, &got_hex);

        std.testing.expectEqualStrings(
            expected_checksum,
            std.mem.sliceTo(&got_hex, 0),
        ) catch |err| {
            std.debug.print("FAIL: checksum vector '{s}': expected {s}, got {s}\n", .{ name, expected_checksum, &got_hex });
            return err;
        };
    }
}

// Parse checksum_roundtrip.json and verify isValidReceiveChecksum.
test "checksum roundtrip from fixture" {
    const content = try fixture_reader.readFixture(std.testing.allocator, "testdata/checksum_roundtrip.json");
    defer std.testing.allocator.free(content);

    var parsed = try std.json.parseFromSlice(std.json.Value, std.testing.allocator, content, .{});
    defer parsed.deinit();

    const arr = parsed.value.array;
    for (arr.items) |item| {
        const hex_command = item.object.get("hex_command").?.string;
        const expected_checksum = item.object.get("checksum").?.string;
        const expected_valid = item.object.get("valid").?.bool;

        var buf: [1024]u8 = undefined;
        const byte_len = try hexToBytes(hex_command, &buf);

        // Verify calcChecksum
        const got = checksum.calcChecksum(buf[0..byte_len]);
        var got_hex: [2]u8 = undefined;
        bytesToHex(&.{got}, &got_hex);
        try std.testing.expectEqualStrings(expected_checksum, std.mem.sliceTo(&got_hex, 0));

        // Verify isValidReceiveChecksum: command + checksum byte should sum to 0
        var full_buf: [1025]u8 = undefined;
        @memcpy(full_buf[0..byte_len], buf[0..byte_len]);
        full_buf[byte_len] = got;
        const valid = checksum.isValidReceiveChecksum(full_buf[0 .. byte_len + 1]);
        try std.testing.expectEqual(expected_valid, valid);
    }
}
