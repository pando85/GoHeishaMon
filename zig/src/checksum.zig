/// Checksum computation and validation for Panasonic heat pump protocol.
///
/// The protocol uses a simple additive checksum:
/// - calcChecksum: two's complement of the sum of all bytes
/// - isValidReceiveChecksum: sum of all bytes (including checksum) must be 0

/// Calculate the checksum byte for a command payload.
/// Formula: (sum ^ 0xFF) + 1, which is equivalent to two's complement negation.
pub fn calcChecksum(data: []const u8) u8 {
    var sum: u8 = 0;
    for (data) |b| {
        sum +%= b;
    }
    return (sum ^ 0xFF) +% 1;
}

/// Validate a received datagram's checksum.
/// The sum of all bytes (payload + checksum byte) must equal 0 (wrapping).
pub fn isValidReceiveChecksum(data: []const u8) bool {
    var sum: u8 = 0;
    for (data) |b| {
        sum +%= b;
    }
    return sum == 0;
}

test "calcChecksum empty" {
    const result = calcChecksum(&.{});
    try @import("std").testing.expectEqual(@as(u8, 0), result);
}

test "calcChecksum single zero" {
    const result = calcChecksum(&.{0x00});
    try @import("std").testing.expectEqual(@as(u8, 0), result);
}

test "calcChecksum single one" {
    const result = calcChecksum(&.{0x01});
    try @import("std").testing.expectEqual(@as(u8, 0xFF), result);
}

test "calcChecksum single ff" {
    const result = calcChecksum(&.{0xFF});
    try @import("std").testing.expectEqual(@as(u8, 0x01), result);
}

test "calcChecksum header only" {
    const result = calcChecksum(&.{ 0xF1, 0x6C, 0x01, 0x10 });
    try @import("std").testing.expectEqual(@as(u8, 0x92), result);
}

test "isValidReceiveChecksum valid" {
    // A valid frame: all bytes sum to 0
    const data = [_]u8{ 0x00, 0x00 };
    try @import("std").testing.expect(isValidReceiveChecksum(&data));
}

test "isValidReceiveChecksum invalid" {
    const data = [_]u8{ 0x01, 0x00 };
    try @import("std").testing.expect(!isValidReceiveChecksum(&data));
}
