/// Frame validation and parsing for Panasonic heat pump protocol.
///
/// Two frame types:
/// - Data message: 203 bytes (header + 199-byte payload including checksum)
/// - Optional message: 20 bytes (optional PCB datagram)
///
/// Header format: [0x71, length-3, 0x01, 0x10|0x50|0x21]
/// - Byte 0: 0x71 (sync byte)
/// - Byte 1: payload length minus 3 (so 0xC8=200 for 203-byte frame, 0x11=17 for 20-byte frame)
/// - Byte 2: 0x01
/// - Byte 3: 0x10 (data), 0x50 (optional) or 0x21 (extra data block, 203 bytes only)
///
/// The extra data block is HeishaMon's answer to the `0x21` query on newer (K/L
/// series) pumps; the Go reference never asks for it (CE-033).

pub const DATA_MESSAGE_LENGTH: usize = 203;
pub const OPTIONAL_MESSAGE_LENGTH: usize = 20;
pub const HEADER_LENGTH: usize = 4;

pub const SYNC_BYTE: u8 = 0x71;
pub const DATA_TYPE: u8 = 0x10;
pub const OPTIONAL_TYPE: u8 = 0x50;
pub const SOURCE_BYTE: u8 = 0x01;
/// Type byte of the extra data block (HeishaMon's XTOP topics).
pub const EXTRA_TYPE: u8 = 0x21;

/// Byte of a data frame that says whether the pump has the extra data block:
/// HeishaMon asks for it once `data[0xC7] >= 3` ("K&L and more series").
pub const EXTRA_FLAG_INDEX: usize = 0xC7;
pub const EXTRA_FLAG_MIN: u8 = 3;

/// Whether a whole, valid data frame advertises the extra data block.
pub fn advertisesExtraBlock(data: []const u8) bool {
    return data.len == DATA_MESSAGE_LENGTH and
        data[3] == DATA_TYPE and
        data[EXTRA_FLAG_INDEX] >= EXTRA_FLAG_MIN;
}

pub const HeaderCheck = struct {
    length: usize,
    valid: bool,
};

/// Check a 4-byte header and return the expected frame length and validity.
/// Returns length=0, valid=false if buffer is too short or header is invalid.
pub fn checkHeader(header: []const u8) HeaderCheck {
    if (header.len < HEADER_LENGTH) {
        return .{ .length = 0, .valid = false };
    }
    const frame_length = @as(usize, header[1]) + 3;
    const valid = header[0] == SYNC_BYTE and
        header[2] == SOURCE_BYTE and
        (header[3] == DATA_TYPE or header[3] == OPTIONAL_TYPE or
            (header[3] == EXTRA_TYPE and frame_length == DATA_MESSAGE_LENGTH));
    return .{ .length = frame_length, .valid = valid };
}

/// Validate a complete frame (header + payload + checksum).
/// Uses the receive checksum validation: sum of all bytes must be 0.
pub fn validateFrame(data: []const u8) bool {
    if (data.len < HEADER_LENGTH) return false;
    const hc = checkHeader(data);
    if (!hc.valid) return false;
    if (data.len != hc.length) return false;
    return checksum.isValidReceiveChecksum(data);
}

const checksum = @import("checksum.zig");

test "checkHeader valid data header" {
    const header = [_]u8{ 0x71, 0xC8, 0x01, 0x10 };
    const result = checkHeader(&header);
    try @import("std").testing.expectEqual(@as(usize, 203), result.length);
    try @import("std").testing.expect(result.valid);
}

test "checkHeader valid optional header" {
    const header = [_]u8{ 0x71, 0x11, 0x01, 0x50 };
    const result = checkHeader(&header);
    try @import("std").testing.expectEqual(@as(usize, 20), result.length);
    try @import("std").testing.expect(result.valid);
}

test "checkHeader wrong first byte" {
    const header = [_]u8{ 0x72, 0xC8, 0x01, 0x10 };
    const result = checkHeader(&header);
    try @import("std").testing.expect(!result.valid);
}

test "checkHeader wrong third byte" {
    const header = [_]u8{ 0x71, 0xC8, 0x02, 0x10 };
    const result = checkHeader(&header);
    try @import("std").testing.expect(!result.valid);
}

test "checkHeader wrong fourth byte" {
    const header = [_]u8{ 0x71, 0xC8, 0x01, 0x20 };
    const result = checkHeader(&header);
    try @import("std").testing.expect(!result.valid);
}

test "checkHeader accepts the extra data block only at full length" {
    const ok = checkHeader(&[_]u8{ 0x71, 0xC8, 0x01, 0x21 });
    try @import("std").testing.expectEqual(@as(usize, 203), ok.length);
    try @import("std").testing.expect(ok.valid);
    // The query itself (0x71 0x6c 0x01 0x21) and any other length stay invalid.
    try @import("std").testing.expect(!checkHeader(&[_]u8{ 0x71, 0x6C, 0x01, 0x21 }).valid);
    try @import("std").testing.expect(!checkHeader(&[_]u8{ 0x71, 0x11, 0x01, 0x21 }).valid);
}

test "advertisesExtraBlock follows HeishaMon's byte 0xC7 >= 3 rule" {
    var f = [_]u8{0} ** DATA_MESSAGE_LENGTH;
    f[0] = 0x71;
    f[1] = 0xC8;
    f[2] = 0x01;
    f[3] = 0x10;
    f[EXTRA_FLAG_INDEX] = 2;
    try @import("std").testing.expect(!advertisesExtraBlock(&f));
    f[EXTRA_FLAG_INDEX] = 3;
    try @import("std").testing.expect(advertisesExtraBlock(&f));
    // Only a main data frame says so, not the extra block itself.
    f[3] = 0x21;
    try @import("std").testing.expect(!advertisesExtraBlock(&f));
}

test "checkHeader too short" {
    const header = [_]u8{ 0x71, 0xC8, 0x01 };
    const result = checkHeader(&header);
    try @import("std").testing.expectEqual(@as(usize, 0), result.length);
    try @import("std").testing.expect(!result.valid);
}

test "checkHeader empty" {
    const header = [_]u8{};
    const result = checkHeader(&header);
    try @import("std").testing.expectEqual(@as(usize, 0), result.length);
    try @import("std").testing.expect(!result.valid);
}
