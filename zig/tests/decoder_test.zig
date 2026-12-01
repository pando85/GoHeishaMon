/// Differential tests for decoder functions.
/// Loads testdata/decoders.json and testdata/multi_byte_decoders.json.

const std = @import("std");
const protocol = @import("protocol");
const dec = protocol.decoders;
const fixture_reader = @import("fixture_reader.zig");

test "all single-byte decoders from fixture" {
    const content = try fixture_reader.readFixture(std.testing.allocator, "testdata/decoders.json");
    defer std.testing.allocator.free(content);

    var parsed = try std.json.parseFromSlice(std.json.Value, std.testing.allocator, content, .{});
    defer parsed.deinit();

    const arr = parsed.value.array;
    var total_tests: usize = 0;

    for (arr.items) |item| {
        const func_name = item.object.get("function").?.string;
        const outputs = item.object.get("outputs").?.object;

        const decoder_fn = dec.getDecoderByName(func_name);
        if (decoder_fn == null) {
            std.debug.print("Unknown decoder function: {s}\n", .{func_name});
            return error.UnknownDecoder;
        }

        var it = outputs.iterator();
        while (it.next()) |entry| {
            const input_byte: u8 = std.fmt.parseInt(u8, entry.key_ptr.*, 10) catch {
                std.debug.print("Failed to parse input byte: {s}\n", .{entry.key_ptr.*});
                return error.ParseError;
            };
            const expected_output = entry.value_ptr.string;

            var buf: [32]u8 = undefined;
            const got = decoder_fn.?(input_byte, &buf);

            std.testing.expectEqualStrings(expected_output, got) catch |err| {
                std.debug.print("FAIL: {s}({d}): expected '{s}', got '{s}'\n", .{ func_name, input_byte, expected_output, got });
                return err;
            };
            total_tests += 1;
        }
    }

    // Assert the fixture was fully exercised (14 functions x 256 inputs) so a
    // silently shrinking fixture cannot pass. This replaces a progress print:
    // stray output on the test binary's streams makes Zig's build runner
    // mis-parse the --listen=- protocol and report a failed step.
    try std.testing.expectEqual(@as(usize, 3584), total_tests);
}

/// Base64 decode for multi-byte decoder inputs.
fn base64Decode(input: []const u8, out: []u8) !usize {
    const base64 = std.base64.standard;
    const decoded = try base64.Decoder.calcSizeForSlice(input);
    if (decoded > out.len) return error.BufferTooSmall;
    try base64.Decoder.decode(out[0..decoded], input);
    return decoded;
}

test "multi-byte decoders from fixture" {
    const content = try fixture_reader.readFixture(std.testing.allocator, "testdata/multi_byte_decoders.json");
    defer std.testing.allocator.free(content);

    var parsed = try std.json.parseFromSlice(std.json.Value, std.testing.allocator, content, .{});
    defer parsed.deinit();

    const cases = parsed.value.object.get("cases").?.array;

    for (cases.items) |c| {
        const name = c.object.get("name").?.string;
        const b64_input = c.object.get("input").?.string;
        const expected_output = c.object.get("output").?.string;

        var data: [512]u8 = undefined;
        const data_len = try base64Decode(b64_input, &data);

        var buf: [32]u8 = undefined;
        const got: []const u8 = if (std.mem.startsWith(u8, name, "pump_flow"))
            dec.getPumpFlow(data[0..data_len], &buf)
        else if (std.mem.startsWith(u8, name, "error"))
            dec.getErrorInfo(data[0..data_len], &buf)
        else
            unreachable;

        std.testing.expectEqualStrings(expected_output, got) catch |err| {
            std.debug.print("FAIL: multi-byte '{s}': expected '{s}', got '{s}'\n", .{ name, expected_output, got });
            return err;
        };
    }
}
