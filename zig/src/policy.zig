/// Command policy enforcement.
///
/// Validates command syntax, range, and frame length BEFORE enqueueing.
/// Enforces Readonly mode at the single enqueue choke point for ALL
/// mutating commands including raw.
///
/// This module is the safety gate: no command reaches the queue without
/// passing through here first.

const std = @import("std");
const commands = @import("commands.zig");

pub const PolicyError = error{
    ReadonlyEnforced,
    InvalidHexChar,
    InvalidHexLength,
    RawTooLarge,
    InvalidCommand,
    /// A numeric command payload that is not a number, in the sense Go's
    /// `strconv.Atoi` is: no spaces, no hex, no exponent, no fraction that is not
    /// zero. Encoding one anyway would put a value nobody asked for on the bus.
    InvalidValue,
    EmptyInput,
};

/// Policy configuration.
pub const Policy = struct {
    readonly: bool,
};

/// Validate and authorize a command before enqueueing.
/// Returns the encoded frame on success, or a PolicyError.
///
/// For raw commands, the frame length is variable.
/// For structured commands, the frame is always 110 bytes.
pub fn validateAndEncode(
    policy: Policy,
    id: commands.CommandId,
    input: []const u8,
    out: []u8,
) PolicyError![]const u8 {
    // Readonly enforcement: reject ALL mutating commands
    if (policy.readonly) {
        return PolicyError.ReadonlyEnforced;
    }

    // Input validation
    if (input.len == 0) return PolicyError.EmptyInput;

    // Encode the command (validates syntax internally)
    return commands.encodeCommand(id, input, out) catch |err| switch (err) {
        error.InvalidHexChar => PolicyError.InvalidHexChar,
        error.InvalidHexLength => PolicyError.InvalidHexLength,
        error.RawTooLarge => PolicyError.RawTooLarge,
        error.InvalidPayload => PolicyError.InvalidValue,
        error.BufferTooSmall => PolicyError.InvalidCommand,
    };
}

/// Validate hex string syntax without encoding.
pub fn validateHexString(hex: []const u8) bool {
    if (hex.len == 0) return false;
    if (hex.len % 2 != 0) return false;
    for (hex) |c| {
        switch (c) {
            '0'...'9', 'a'...'f', 'A'...'F' => {},
            else => return false,
        }
    }
    return true;
}

/// Validate that a frame has an acceptable length for sending.
/// Standard commands are 110 bytes; raw commands can be any length >= 2.
pub fn validateFrameLength(frame_len: usize) bool {
    return frame_len >= 2 and frame_len <= commands.COMMAND_FRAME_LEN + 1;
}
