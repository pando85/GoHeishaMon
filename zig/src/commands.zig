/// Command encoding for Panasonic heat pump protocol.
///
/// All commands produce a 109-byte payload (before checksum).
/// Header: [0xF1, 0x6C, 0x01, 0x10, ...]
/// The checksum module appends the checksum byte to make 110 bytes total.
///
/// Each handler produces the exact same bytes as the Go oracle.

const std = @import("std");
const checksum = @import("checksum.zig");

pub const COMMAND_PAYLOAD_LEN: usize = 110;
pub const COMMAND_FRAME_LEN: usize = 111; // payload + checksum

/// The status request the daemon sends when nothing is queued: Go's
/// `panasonicQuery`, which reads `0x71 0x6c 0x01 0x10` followed by zeros. It
/// starts with the read opcode 0x71, unlike the write commands below, which
/// start with 0xF1.
pub const PERIODIC_QUERY: [COMMAND_PAYLOAD_LEN]u8 = blk: {
    var q = [_]u8{0} ** COMMAND_PAYLOAD_LEN;
    q[0] = 0x71;
    q[1] = 0x6c;
    q[2] = 0x01;
    q[3] = 0x10;
    break :blk q;
};

/// HeishaMon's request for the extra data block of K/L series pumps: the periodic
/// query with the type byte set to 0x21. Read-only, like `PERIODIC_QUERY`; the loop
/// sends it only to a pump whose data frame advertises the block (CE-033).
pub const EXTRA_QUERY: [COMMAND_PAYLOAD_LEN]u8 = blk: {
    var q = PERIODIC_QUERY;
    q[3] = 0x21;
    break :blk q;
};

test "extra query is HeishaMon's panasonicQuery with byte 3 = 0x21" {
    // 0x71 + 0x6c + 0x01 + 0x21 = 0xFF, so the checksum byte is 0x01.
    try std.testing.expectEqual(@as(u8, 0x01), checksum.calcChecksum(&EXTRA_QUERY));
    try std.testing.expectEqualSlices(u8, &.{ 0x71, 0x6c, 0x01, 0x21 }, EXTRA_QUERY[0..4]);
    for (EXTRA_QUERY[4..]) |b| try std.testing.expectEqual(@as(u8, 0), b);
}

test "periodic query matches Go's panasonicQuery and its checksum" {
    // Go appends calcChecksum(command) = (sum ^ 0xFF) + 1; the sum of the four
    // header bytes is 0xEE, so the wire byte is 0x12.
    try std.testing.expectEqual(@as(u8, 0x12), checksum.calcChecksum(&PERIODIC_QUERY));
    try std.testing.expectEqual(@as(u8, 0x71), PERIODIC_QUERY[0]);
    for (PERIODIC_QUERY[4..]) |b| try std.testing.expectEqual(@as(u8, 0), b);
}

/// Command handler identifiers matching Go handler names.
pub const CommandId = enum {
    set_heatpump,
    set_operation_mode,
    set_dhw_temp,
    set_powerful_mode,
    set_quiet_mode,
    set_holiday_mode,
    set_force_dhw,
    set_force_defrost,
    set_force_sterilization,
    set_z1_heat_request_temp,
    set_z1_cool_request_temp,
    set_z2_heat_request_temp,
    set_z2_cool_request_temp,
    send_raw_value,
};

/// Encode a command frame into `out`. Returns the slice of `out` containing the
/// command payload (without checksum). The checksum is appended by the transport
/// layer (SendCommand). `out` must be at least COMMAND_PAYLOAD_LEN bytes.
/// For structured commands, returns 109 bytes. For raw commands, returns variable length.
pub fn encodeCommand(id: CommandId, input: []const u8, out: []u8) ![]const u8 {
    if (out.len < COMMAND_PAYLOAD_LEN) return error.BufferTooSmall;

    // Start with a zeroed payload
    @memset(out[0..COMMAND_PAYLOAD_LEN], 0);
    // Set header
    out[0] = 0xF1;
    out[1] = 0x6C;
    out[2] = 0x01;
    out[3] = 0x10;

    switch (id) {
        .set_heatpump => try encodeSetHeatpump(input, out),
        .set_operation_mode => try encodeSetOperationMode(input, out),
        .set_dhw_temp => try encodeSetDHWTemp(input, out),
        .set_powerful_mode => try encodeSetPowerfulMode(input, out),
        .set_quiet_mode => try encodeSetQuietMode(input, out),
        .set_holiday_mode => try encodeSetHolidayMode(input, out),
        .set_force_dhw => try encodeSetForceDHW(input, out),
        .set_force_defrost => try encodeSetForceDefrost(input, out),
        .set_force_sterilization => try encodeSetForceSterilization(input, out),
        .set_z1_heat_request_temp => try encodeSetZ1HeatRequestTemperature(input, out),
        .set_z1_cool_request_temp => try encodeSetZ1CoolRequestTemperature(input, out),
        .set_z2_heat_request_temp => try encodeSetZ2HeatRequestTemperature(input, out),
        .set_z2_cool_request_temp => try encodeSetZ2CoolRequestTemperature(input, out),
        .send_raw_value => return encodeSendRawValue(input, out),
    }

    // Return payload without checksum (checksum added by transport layer)
    return out[0..COMMAND_PAYLOAD_LEN];
}

/// The integer a command payload carries, read the way Go's `strconv.Atoi` reads it.
///
/// A payload Go would refuse returns `error.InvalidPayload` rather than a number:
/// the alternative is encoding whatever the parse happened to leave behind, which
/// changes the pump's settings on a typo. The one form Go rejects and this accepts is
/// a zero fraction ("45.0"), because that is how a Home Assistant number entity sends
/// an integer, and the value it names is unambiguous.
fn parseI32(input: []const u8) !i32 {
    if (std.mem.indexOfScalar(u8, input, '_') != null) return error.InvalidPayload;
    const dot = std.mem.indexOfScalar(u8, input, '.');
    const whole = if (dot) |i| input[0..i] else input;
    const value = std.fmt.parseInt(i32, whole, 10) catch return error.InvalidPayload;
    if (dot) |i| {
        for (input[i + 1 ..]) |c| {
            if (c != '0') return error.InvalidPayload;
        }
    }
    return value;
}

fn encodeSetHeatpump(input: []const u8, out: []u8) !void {
    const a = try parseI32(input);
    const heatpump_state: u8 = if (a == 1) 2 else 1;
    out[4] = heatpump_state;
}

fn encodeSetOperationMode(input: []const u8, out: []u8) !void {
    const a = try parseI32(input);
    const set_mode: u8 = switch (a) {
        0 => 18, // Heat
        1 => 19, // Cool
        2 => 24, // Auto(heat) -> Auto
        3 => 33, // DHW
        4 => 34, // Heat+DHW
        5 => 35, // Cool+DHW
        6 => 40, // Auto(heat)+DHW -> Auto+DHW
        7 => 24, // Auto(cool) -> Auto
        8 => 40, // Auto(cool)+DHW -> Auto+DHW
        9 => 24, // Auto
        10 => 40, // Auto+DHW
        else => 0,
    };
    out[6] = set_mode;
}

fn encodeSetDHWTemp(input: []const u8, out: []u8) !void {
    const a = try parseI32(input);
    const e: u8 = @intCast(@as(u32, @bitCast(a +% 128)) & 0xFF);
    out[42] = e;
}

fn encodeSetPowerfulMode(input: []const u8, out: []u8) !void {
    const a = try parseI32(input);
    const e: u8 = @intCast((@as(u32, @bitCast(a)) +% 1) & 0b111);
    out[7] = e;
}

fn encodeSetQuietMode(input: []const u8, out: []u8) !void {
    const a = try parseI32(input);
    const e: u8 = @truncate((@as(u32, @bitCast(a)) +% 1) *% 8);
    out[7] = e;
}

fn encodeSetHolidayMode(input: []const u8, out: []u8) !void {
    const a = try parseI32(input);
    const e: u8 = if (a == 1) 32 else 16;
    out[5] = e;
}

fn encodeSetForceDHW(input: []const u8, out: []u8) !void {
    const a = try parseI32(input);
    const e: u8 = if (a == 1) 128 else 64;
    out[4] = e;
}

fn encodeSetForceDefrost(input: []const u8, out: []u8) !void {
    const a = try parseI32(input);
    const e: u8 = if (a == 1) 2 else 0;
    out[8] = e;
}

fn encodeSetForceSterilization(input: []const u8, out: []u8) !void {
    const a = try parseI32(input);
    const e: u8 = if (a == 1) 4 else 0;
    out[8] = e;
}

fn encodeSetZ1HeatRequestTemperature(input: []const u8, out: []u8) !void {
    const a = try parseI32(input);
    const e: u8 = @intCast(@as(u32, @bitCast(a +% 128)) & 0xFF);
    out[38] = e;
}

fn encodeSetZ1CoolRequestTemperature(input: []const u8, out: []u8) !void {
    const a = try parseI32(input);
    const e: u8 = @intCast(@as(u32, @bitCast(a +% 128)) & 0xFF);
    out[39] = e;
}

fn encodeSetZ2HeatRequestTemperature(input: []const u8, out: []u8) !void {
    const a = try parseI32(input);
    const e: u8 = @intCast(@as(u32, @bitCast(a +% 128)) & 0xFF);
    out[40] = e;
}

fn encodeSetZ2CoolRequestTemperature(input: []const u8, out: []u8) !void {
    const a = try parseI32(input);
    const e: u8 = @intCast(@as(u32, @bitCast(a +% 128)) & 0xFF);
    out[41] = e;
}

/// Raw value: decode hex string and copy into output buffer.
/// Returns the decoded bytes (no checksum — added by transport layer).
/// This matches Go behavior: HandleSendRawValue decodes hex and queues raw bytes.
pub fn encodeSendRawValue(hex_input: []const u8, out: []u8) ![]const u8 {
    // Decode hex string to bytes
    const trimmed = std.mem.trim(u8, hex_input, " \t\n\r");
    if (trimmed.len % 2 != 0) return error.InvalidHexLength;
    const byte_len = trimmed.len / 2;
    if (byte_len > COMMAND_PAYLOAD_LEN) return error.RawTooLarge;

    for (0..byte_len) |i| {
        const hi: u8 = hexDigitToU4(trimmed[i * 2]) orelse return error.InvalidHexChar;
        const lo: u8 = hexDigitToU4(trimmed[i * 2 + 1]) orelse return error.InvalidHexChar;
        out[i] = (hi << 4) | lo;
    }

    return out[0..byte_len];
}

fn hexDigitToU4(c: u8) ?u4 {
    return switch (c) {
        '0'...'9' => @intCast(c - '0'),
        'a'...'f' => @intCast(c - 'a' + 10),
        'A'...'F' => @intCast(c - 'A' + 10),
        else => null,
    };
}
