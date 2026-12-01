/// Tests for command policy enforcement.

const std = @import("std");
const protocol = @import("protocol");
const pol = protocol.policy;
const commands = protocol.commands;

test "readonly rejects all commands" {
    const policy = pol.Policy{ .readonly = true };
    var out: [256]u8 = undefined;

    // All mutating commands should be rejected
    const ids = [_]commands.CommandId{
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
        .send_raw_value,
    };

    for (ids) |id| {
        const result = pol.validateAndEncode(policy, id, "1", &out);
        try std.testing.expectError(pol.PolicyError.ReadonlyEnforced, result);
    }
}

test "non-readonly allows commands" {
    const policy = pol.Policy{ .readonly = false };
    var out: [256]u8 = undefined;

    const frame = try pol.validateAndEncode(policy, .set_heatpump, "1", &out);
    try std.testing.expectEqual(@as(usize, commands.COMMAND_PAYLOAD_LEN), frame.len);
}

test "empty input rejected" {
    const policy = pol.Policy{ .readonly = false };
    var out: [256]u8 = undefined;

    const result = pol.validateAndEncode(policy, .set_heatpump, "", &out);
    try std.testing.expectError(pol.PolicyError.EmptyInput, result);
}

test "hex string validation" {
    try std.testing.expect(pol.validateHexString("deadbeef"));
    try std.testing.expect(pol.validateHexString("DEADBEEF"));
    try std.testing.expect(pol.validateHexString("00"));
    try std.testing.expect(!pol.validateHexString(""));
    try std.testing.expect(!pol.validateHexString("xyz"));
    try std.testing.expect(!pol.validateHexString("abc")); // odd length
}

test "frame length validation" {
    try std.testing.expect(pol.validateFrameLength(2));
    try std.testing.expect(pol.validateFrameLength(110));
    try std.testing.expect(!pol.validateFrameLength(0));
    try std.testing.expect(!pol.validateFrameLength(1));
}
