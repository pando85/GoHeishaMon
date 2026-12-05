//! Monotonic floors that survive a base switch.
//!
//! Two numbers, each kept twice:
//!
//!   base counter   /etc/gh/base-counter        (overlay, written by root after a verified write)
//!                  /rom/etc/gh/base-counter    (the image's own, written by factory/build.sh)
//!   app floor      /etc/gh/app-counter-floor   (overlay, carried into a new slot by base-preseed)
//!                  /rom/etc/gh/app-counter-floor
//!
//! The floor is the larger of the two copies. A copy that is absent counts as 0; a copy that is
//! present but is not a strict decimal number is an error, and every caller refuses the update it
//! was about to measure. Guessing 0 for a garbled file is exactly how a replay gets back in.
const std = @import("std");
const app = @import("app.zig");
const sys = @import("sys.zig");

pub const Error = error{Malformed};

/// Strict decimal: 1..19 digits, no leading zero (except "0" itself), one optional trailing
/// newline, nothing else.
pub fn parse(text: []const u8) Error!u64 {
    const body = if (text.len > 0 and text[text.len - 1] == '\n') text[0 .. text.len - 1] else text;
    if (body.len == 0 or body.len > 19) return error.Malformed;
    if (body.len > 1 and body[0] == '0') return error.Malformed;
    var n: u64 = 0;
    for (body) |ch| {
        if (ch < '0' or ch > '9') return error.Malformed;
        n = std.math.mul(u64, n, 10) catch return error.Malformed;
        n = std.math.add(u64, n, ch - '0') catch return error.Malformed;
    }
    return n;
}

/// One copy. Never followed through a symlink, and only a regular file is read.
pub fn readFile(path: []const u8) Error!u64 {
    var buf: [32]u8 = undefined;
    const text = sys.readPrivateRecord(path, &buf) catch |err| return switch (err) {
        error.NotFound => 0,
        else => error.Malformed,
    };
    return parse(text);
}

pub fn pair(overlay: []const u8, rom: []const u8) Error!u64 {
    return @max(try readFile(overlay), try readFile(rom));
}

pub fn baseCounter() Error!u64 {
    return pair(app.base_counter_file, app.base_counter_rom_file);
}

pub fn appFloor() Error!u64 {
    return pair(app.app_floor_file, app.app_floor_rom_file);
}

pub fn format(n: u64, dst: []u8) []const u8 {
    return std.fmt.bufPrint(dst, "{d}\n", .{n}) catch unreachable;
}

/// Root only: raise the overlay copy to `n`. A value at or below what is already there is a
/// no-op, so a floor cannot be lowered through this call.
pub fn raise(path: []const u8, n: u64) !void {
    const have = readFile(path) catch 0;
    if (n <= have) return;
    var buf: [24]u8 = undefined;
    const dir = sys.dirName(path) catch return error.NameTooLong;
    try sys.writePublicFileAtomic(dir, path, format(n, &buf));
}

test "a floor is strict decimal and a malformed one is an error" {
    try std.testing.expectEqual(@as(u64, 0), try parse("0"));
    try std.testing.expectEqual(@as(u64, 7), try parse("7\n"));
    try std.testing.expectEqual(@as(u64, 2000006), try parse("2000006"));
    for ([_][]const u8{ "", "\n", "07", "-1", "1 ", " 1", "1\n\n", "0x10", "99999999999999999999", "1.0" }) |bad| {
        try std.testing.expectError(error.Malformed, parse(bad));
    }
}

test "the larger copy wins, absence is zero, a symlink is refused" {
    const dir = "/tmp/ghm-floor-test";
    sys.remove(dir ++ "/a");
    sys.remove(dir ++ "/b");
    sys.remove(dir ++ "/l");
    _ = std.c.mkdir(dir, 0o700);
    try std.testing.expectEqual(@as(u64, 0), try pair(dir ++ "/a", dir ++ "/b"));
    try raise(dir ++ "/a", 5);
    try std.testing.expectEqual(@as(u64, 5), try pair(dir ++ "/a", dir ++ "/b"));
    try sys.writePublicFileAtomic(dir, dir ++ "/b", "9\n");
    try std.testing.expectEqual(@as(u64, 9), try pair(dir ++ "/a", dir ++ "/b"));
    // Raising never lowers.
    try raise(dir ++ "/a", 3);
    try std.testing.expectEqual(@as(u64, 5), try readFile(dir ++ "/a"));
    try sys.writePublicFileAtomic(dir, dir ++ "/b", "nine\n");
    try std.testing.expectError(error.Malformed, pair(dir ++ "/a", dir ++ "/b"));
    _ = std.c.symlink(dir ++ "/a", dir ++ "/l");
    try std.testing.expectError(error.Malformed, readFile(dir ++ "/l"));
    sys.remove(dir ++ "/a");
    sys.remove(dir ++ "/b");
    sys.remove(dir ++ "/l");
}
