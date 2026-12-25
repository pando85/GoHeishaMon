/// Decoder functions for Panasonic heat pump telemetry.
///
/// Single-byte decoders: pure byte -> string mapping (14 functions).
/// Multi-byte decoders: operate on the full 203-byte data frame.
///
/// All output strings match the Go oracle exactly.

const std = @import("std");

/// Format an integer into a fixed buffer, returning the slice.
fn fmtInt(buf: []u8, value: i32) []const u8 {
    const written = std.fmt.bufPrint(buf, "{d}", .{value}) catch unreachable;
    return written;
}

/// Format a float with 2 decimal places into a fixed buffer.
fn fmtFloat2(buf: []u8, value: f64) []const u8 {
    const written = std.fmt.bufPrint(buf, "{d:.2}", .{value}) catch unreachable;
    return written;
}

// ---- Single-byte decoder functions ----

/// Bits 7 and 8 (top 2 bits): (input & 0b11) - 1, using byte arithmetic
pub fn getBit7and8(input: u8, buf: []u8) []const u8 {
    const val: u8 = (input & 0b11) -% 1;
    return fmtInt(buf, @as(i32, val));
}

/// Bits 3, 4, 5: ((input >> 3) & 0b111) - 1, using byte arithmetic
pub fn getBit3and4and5(input: u8, buf: []u8) []const u8 {
    const val: u8 = ((input >> 3) & 0b111) -% 1;
    return fmtInt(buf, @as(i32, val));
}

/// (int(input) - 1) * 10
pub fn getIntMinus1Times10(input: u8, buf: []u8) []const u8 {
    const val: i32 = (@as(i32, input) - 1) * 10;
    return fmtInt(buf, val);
}

/// (int(input) - 1) * 50
pub fn getIntMinus1Times50(input: u8, buf: []u8) []const u8 {
    const val: i32 = (@as(i32, input) - 1) * 50;
    return fmtInt(buf, val);
}

/// int(input) - 128
pub fn getIntMinus128(input: u8, buf: []u8) []const u8 {
    const val: i32 = @as(i32, input) - 128;
    return fmtInt(buf, val);
}

/// (int(input) - 1) / 5, formatted as %.2f
pub fn getIntMinus1Div5(input: u8, buf: []u8) []const u8 {
    const val: f64 = @as(f64, @as(i32, input) - 1) / 5.0;
    return fmtFloat2(buf, val);
}

/// (int(input) - 1) / 50, formatted as %.2f
pub fn getIntMinus1Div50(input: u8, buf: []u8) []const u8 {
    const val: f64 = @as(f64, @as(i32, input) - 1) / 50.0;
    return fmtFloat2(buf, val);
}

/// (input & 0b111) - 1, using byte arithmetic
pub fn getRight3bits(input: u8, buf: []u8) []const u8 {
    const val: u8 = (input & 0b111) -% 1;
    return fmtInt(buf, @as(i32, val));
}

/// (input >> 6) - 1, using byte arithmetic
pub fn getBit1and2(input: u8, buf: []u8) []const u8 {
    const val: u8 = (input >> 6) -% 1;
    return fmtInt(buf, @as(i32, val));
}

/// Operating mode decode from lower 6 bits
pub fn getOpMode(input: u8, buf: []u8) []const u8 {
    const masked: u8 = input & 0b111111;
    const val: []const u8 = switch (masked) {
        18 => "0", // Heat
        19 => "1", // Cool
        25 => "2", // Auto(heat)
        33 => "3", // DHW
        34 => "4", // Heat+DHW
        35 => "5", // Cool+DHW
        41 => "6", // Auto(heat)+DHW
        26 => "7", // Auto(cool)
        42 => "8", // Auto(cool)+DHW
        24 => "9", // Auto
        40 => "10", // Auto+DHW
        else => "-1",
    };
    @memcpy(buf[0..val.len], val);
    return buf[0..val.len];
}

/// int(input) - 1
pub fn getIntMinus1(input: u8, buf: []u8) []const u8 {
    const val: i32 = @as(i32, input) - 1;
    return fmtInt(buf, val);
}

/// (int(input) - 1) * 200
pub fn getPower(input: u8, buf: []u8) []const u8 {
    const val: i32 = (@as(i32, input) - 1) * 200;
    return fmtInt(buf, val);
}

/// Bits 3 and 4: ((input >> 4) & 0b11) - 1, using byte arithmetic
pub fn getBit3and4(input: u8, buf: []u8) []const u8 {
    const val: u8 = ((input >> 4) & 0b11) -% 1;
    return fmtInt(buf, @as(i32, val));
}

/// Bits 5 and 6: ((input >> 2) & 0b11) - 1, using byte arithmetic
pub fn getBit5and6(input: u8, buf: []u8) []const u8 {
    const val: u8 = ((input >> 2) & 0b11) -% 1;
    return fmtInt(buf, @as(i32, val));
}

/// Unknown function always returns "-1"
pub fn unknown(_: u8, buf: []u8) []const u8 {
    @memcpy(buf[0..2], "-1");
    return buf[0..2];
}

// ---- Multi-byte decoder functions ----

/// Pump flow: TOP1. Uses data[169] and data[170].
/// PumpFlow = data[170] + (data[169] - 1) / 256
pub fn getPumpFlow(data: []const u8, buf: []u8) []const u8 {
    const flow1: f64 = @floatFromInt(data[170]);
    const flow2: f64 = (@as(f64, @floatFromInt(data[169])) - 1.0) / 256.0;
    const pump_flow = flow1 + flow2;
    return fmtFloat2(buf, pump_flow);
}

/// Error info: TOP44. Uses data[113] and data[114].
pub fn getErrorInfo(data: []const u8, buf: []u8) []const u8 {
    const error_type: u8 = data[113];
    // Go: Error_number := int(data[114]) - 17, then fmt.Sprintf("F%02X", Error_number)
    // Since data[114] is u8 and we subtract 17, result can be negative.
    // But Go only uses this for specific error types (177, 161) where data[114] >= 17.
    const error_number: u8 = data[114] -% 17;
    switch (error_type) {
        177 => { // B1 = F type error
            return std.fmt.bufPrint(buf, "F{X:0>2}", .{error_number}) catch unreachable;
        },
        161 => { // A1 = H type error
            return std.fmt.bufPrint(buf, "H{X:0>2}", .{error_number}) catch unreachable;
        },
        else => {
            @memcpy(buf[0..8], "No error");
            return buf[0..8];
        },
    }
}

/// Decoder function type for single-byte decoders.
pub const DecoderFn = *const fn (u8, []u8) []const u8;

/// Look up a decoder function by name.
pub fn getDecoderByName(name: []const u8) ?DecoderFn {
    const decoders = .{
        .{ "getBit7and8", getBit7and8 },
        .{ "getBit3and4and5", getBit3and4and5 },
        .{ "getIntMinus1Times10", getIntMinus1Times10 },
        .{ "getIntMinus1Times50", getIntMinus1Times50 },
        .{ "getIntMinus128", getIntMinus128 },
        .{ "getIntMinus1Div5", getIntMinus1Div5 },
        .{ "getIntMinus1Div50", getIntMinus1Div50 },
        .{ "getRight3bits", getRight3bits },
        .{ "getBit1and2", getBit1and2 },
        .{ "getOpMode", getOpMode },
        .{ "getIntMinus1", getIntMinus1 },
        .{ "getPower", getPower },
        .{ "getBit3and4", getBit3and4 },
        .{ "getBit5and6", getBit5and6 },
        .{ "unknown", unknown },
    };
    inline for (decoders) |entry| {
        if (std.mem.eql(u8, name, entry[0])) return entry[1];
    }
    return null;
}
