/// Differential tests for topic table and full packet decode.
/// Loads testdata/topic_table.json and testdata/decode_full_packet.json.

const std = @import("std");
const protocol = @import("protocol");
const topics = protocol.topics;
const fixture_reader = @import("fixture_reader.zig");

test "topic table metadata from fixture" {
    const content = try fixture_reader.readFixture(std.testing.allocator, "testdata/topic_table.json");
    defer std.testing.allocator.free(content);

    var parsed = try std.json.parseFromSlice(std.json.Value, std.testing.allocator, content, .{});
    defer parsed.deinit();

    const fixture_topics = parsed.value.object.get("topics").?.array;
    try std.testing.expectEqual(@as(usize, topics.GO_COMPAT_TOPICS), fixture_topics.items.len);

    for (fixture_topics.items) |ft| {
        const idx: usize = @intCast(ft.object.get("index").?.integer);
        const expected_name = ft.object.get("topic_name").?.string;
        const expected_bit: u8 = @intCast(ft.object.get("topic_bit").?.integer);
        const expected_func = ft.object.get("topic_function").?.string;
        const expected_unit = ft.object.get("topic_unit").?.string;
        const expected_a2m = ft.object.get("topic_a2m").?.string;
        const expected_type = ft.object.get("topic_type").?.string;
        const expected_display_unit = ft.object.get("topic_display_unit").?.string;

        const topic = topics.AllTopics[idx];
        try std.testing.expectEqualStrings(expected_name, topic.topic_name);
        try std.testing.expectEqual(expected_bit, topic.topic_bit);
        try std.testing.expectEqualStrings(expected_func, topic.topic_function);
        try std.testing.expectEqualStrings(expected_unit, topic.topic_unit);
        try std.testing.expectEqualStrings(expected_a2m, topic.topic_a2m);
        try std.testing.expectEqualStrings(expected_type, topic.topic_type);
        try std.testing.expectEqualStrings(expected_display_unit, topic.topic_display_unit);
    }
}

test "full packet decode from fixture" {
    // Construct the same test data frame as the Go compat test
    var data: [203]u8 = undefined;
    @memset(&data, 0);
    // Set some interesting byte values at positions used by topics.
    data[4] = 0x03;   // TOP0: getBit7and8(0x03) = (3&3)-1 = 2
    data[6] = 0x12;   // TOP4: getOpMode(0x12) = 0x12&0x3F=18 -> "0" (Heat)
    data[7] = 0x08;   // TOP17: getRight3bits(0x08) = (8&7)-1 = 0
    data[141] = 0xA0; // TOP10: getIntMinus128(0xA0) = 160-128 = 32
    data[142] = 0x80; // TOP14: getIntMinus128(0x80) = 128-128 = 0
    data[143] = 0x96; // TOP5: getIntMinus128(0x96) = 150-128 = 22
    data[194] = 0x0A; // TOP15: getPower(0x0A) = (10-1)*200 = 1800
    data[169] = 0x01; // TOP1: pump flow high byte
    data[170] = 0x05; // TOP1: pump flow low byte

    // Load expected values from fixture
    const content = try fixture_reader.readFixture(std.testing.allocator, "testdata/decode_full_packet.json");
    defer std.testing.allocator.free(content);

    var parsed = try std.json.parseFromSlice(std.json.Value, std.testing.allocator, content, .{});
    defer parsed.deinit();

    const results = parsed.value.array;
    try std.testing.expectEqual(@as(usize, topics.GO_COMPAT_TOPICS), results.items.len);

    var pass_count: usize = 0;
    for (results.items) |result| {
        const idx: usize = @intCast(result.object.get("index").?.integer);
        const expected_name = result.object.get("name").?.string;
        const expected_value = result.object.get("value").?.string;

        // Verify topic name matches
        try std.testing.expectEqualStrings(expected_name, topics.AllTopics[idx].topic_name);

        // Decode and verify value
        var buf: [32]u8 = undefined;
        const got = topics.decodeTopic(&topics.AllTopics[idx], &data, &buf);

        std.testing.expectEqualStrings(expected_value, got) catch |err| {
            std.debug.print("FAIL: TOP{d} {s}: expected '{s}', got '{s}'\n", .{ idx, expected_name, expected_value, got });
            return err;
        };
        pass_count += 1;
    }

    // Prove all 95 topic slots were decoded and compared. Printed progress
    // output corrupts Zig's --listen=- test-runner protocol.
    try std.testing.expectEqual(@as(usize, topics.GO_COMPAT_TOPICS), pass_count);
}

test "Water_Pressure decodes byte 125 with getIntMinus1Div50" {
    var data: [203]u8 = [_]u8{0} ** 203;
    var buf: [32]u8 = undefined;
    data[125] = 86; // (86 - 1) / 50.0 = 1.70 bar
    try std.testing.expectEqualStrings("1.70", topics.decodeTopic(&topics.AllTopics[95], &data, &buf));
    data[125] = 1; // (1 - 1) / 50.0 = 0.00 bar
    try std.testing.expectEqualStrings("0.00", topics.decodeTopic(&topics.AllTopics[95], &data, &buf));
}
