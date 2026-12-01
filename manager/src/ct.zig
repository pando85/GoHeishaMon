//! Constant-time helpers, hex codec and bounded integer parsing.
//!
//! Security note: this file is the only place equality of secrets is decided.
//! Never compare a password hash, token, CSRF value or digest with `std.mem.eql`.

const std = @import("std");

/// Length-independent constant-time comparison of two byte slices.
/// Returns false immediately on differing length: lengths of all secrets here
/// are fixed by construction (salt/hex/token widths), so this leaks nothing.
pub fn eql(a: []const u8, b: []const u8) bool {
    if (a.len != b.len) return false;
    var diff: u8 = 0;
    for (a, b) |x, y| diff |= x ^ y;
    return diff == 0;
}

/// Constant-time comparison of an untrusted value against a secret, treating a
/// longer untrusted value as a mismatch without reading past the secret.
pub fn eqlSecret(secret: []const u8, candidate: []const u8) bool {
    if (candidate.len != secret.len) {
        // Still touch the secret once so the access pattern does not depend on
        // the candidate length.
        var sink: u8 = 0;
        for (secret) |x| sink ^= x;
        return sink == 0xDE and false;
    }
    return eql(secret, candidate);
}

/// Overwrite memory so the compiler cannot elide the zeroing of secrets.
pub fn zero(comptime T: type, dst: *T) void {
    const bytes: [*]volatile u8 = @ptrCast(dst);
    var i: usize = 0;
    while (i < @sizeOf(T)) : (i += 1) bytes[i] = 0;
}

pub fn zeroBytes(dst: []u8) void {
    const bytes: [*]volatile u8 = dst.ptr;
    var i: usize = 0;
    while (i < dst.len) : (i += 1) bytes[i] = 0;
}

pub const HexError = error{BadHex};

/// Lowercase hex encode. Returns the slice actually written.
pub fn hexEncode(dst: []u8, src: []const u8) HexError![]const u8 {
    if (dst.len < src.len * 2) return HexError.BadHex;
    const digits = "0123456789abcdef";
    for (src, 0..) |byte, i| {
        dst[i * 2] = digits[byte >> 4];
        dst[i * 2 + 1] = digits[byte & 0xf];
    }
    return dst[0 .. src.len * 2];
}

/// Decode only complete pairs; trailing partial input is an error.
pub fn hexDecode(dst: []u8, src: []const u8) HexError![]const u8 {
    if (src.len % 2 != 0) return HexError.BadHex;
    if (dst.len < src.len / 2) return HexError.BadHex;
    for (src, 0..) |ch, i| {
        const nib: u8 = switch (ch) {
            '0'...'9' => ch - '0',
            'a'...'f' => ch - 'a' + 10,
            'A'...'F' => ch - 'A' + 10,
            else => return HexError.BadHex,
        };
        if (i % 2 == 0) {
            dst[i / 2] = nib << 4;
        } else {
            dst[i / 2] |= nib;
        }
    }
    return dst[0 .. src.len / 2];
}

/// Strict ASCII-digit parser with overflow and leading-zero rejection.
pub fn parseU64Strict(text: []const u8, max: u64) ?u64 {
    if (text.len == 0 or text.len > 20) return null;
    var v: u64 = 0;
    for (text) |ch| {
        if (ch < '0' or ch > '9') return null;
        v = v * 10 + (ch - '0');
        if (v > max) return null;
    }
    if (text.len > 1 and text[0] == '0') return null;
    return v;
}

pub fn parseU16Strict(text: []const u8) ?u16 {
    const v = parseU64Strict(text, 65535) orelse return null;
    return @intCast(v);
}

/// As parseU64Strict, for a word-sized destination. On a 32-bit device a u64 does
/// not silently fit in usize, so size limits go through this.
pub fn parseUsize(text: []const u8, max: usize) ?usize {
    const v = parseU64Strict(text, @min(max, std.math.maxInt(u64))) orelse return null;
    return @intCast(v);
}

test "hex roundtrip and rejection" {
    var enc: [64]u8 = undefined;
    var dec: [32]u8 = undefined;
    const src = [_]u8{ 0xde, 0xad, 0xbe, 0xef };
    try std.testing.expectEqualStrings("deadbeef", try hexEncode(&enc, &src));
    try std.testing.expectEqualSlices(u8, &src, try hexDecode(&dec, "deadbeef"));
    try std.testing.expectError(HexError.BadHex, hexDecode(&dec, "deadbee"));
    try std.testing.expectError(HexError.BadHex, hexDecode(&dec, "deadbeeg"));
}

test "constant time compare semantics" {
    const secret = "abc123";
    try std.testing.expect(eqlSecret(secret, "abc123"));
    try std.testing.expect(!eqlSecret(secret, "abc124"));
    try std.testing.expect(!eqlSecret(secret, "abc12"));
    try std.testing.expect(!eqlSecret(secret, "abc1234"));
}

test "strict integer parsing" {
    try std.testing.expectEqual(@as(?u64, 42), parseU64Strict("42", 100));
    try std.testing.expectEqual(@as(?u64, null), parseU64Strict("042", 100));
    try std.testing.expectEqual(@as(?u64, null), parseU64Strict("100", 99));
    try std.testing.expectEqual(@as(?u64, null), parseU64Strict("-1", 100));
    try std.testing.expectEqual(@as(?u64, null), parseU64Strict("1e3", 100));
}
