//! The one thing the button watcher needs to know about a request from the web console: is one
//! pending right now, so that the WPS confirm gesture is live, and which kind? Either a root SSH
//! key change (v2.1.1) or a new web password. Nothing here changes anything. The watcher only
//! reports *when* the press started; `goheishamon-manager sshkey-confirm` or `password-confirm`
//! (manager/src/sshkeys.zig, pwreset.zig) re-reads the request under its lock and judges that
//! time itself. Root never holds both kinds pending at once.
//!
//! Each request file is root's own (0600, single link, in the root:ghmmanager 0750 directory),
//! so the manager can neither create nor alter it. file_identity.c checks that before a byte is
//! read; this module only parses what it is given.
const std = @import("std");

pub const dir = "/var/run/goheishamon-manager";
pub const name = "sshkey-request";
pub const password_name = "password-request";
pub const max_bytes = 2048;
const magic = "ghm-sshkey-request v=1";
const password_magic = "ghm-password-request v=1";

pub const Pending = struct { created_ms: u64, expires_ms: u64 };

/// A pending request's window, or null for anything else: another state, a record that is not
/// exactly the request format's header, a missing or malformed time, or a window that ends
/// before it starts.
pub fn parse(text: []const u8) ?Pending {
    return parseAs(magic, text);
}

/// The same for a password request. A record of one kind never reads as the other.
pub fn parsePassword(text: []const u8) ?Pending {
    return parseAs(password_magic, text);
}

fn parseAs(want: []const u8, text: []const u8) ?Pending {
    var lines = std.mem.splitScalar(u8, text, '\n');
    if (!std.mem.eql(u8, lines.next() orelse return null, want)) return null;
    var pending = false;
    var created: ?u64 = null;
    var expires: ?u64 = null;
    while (lines.next()) |line| {
        if (std.mem.eql(u8, line, "state=pending")) pending = true;
        if (value(line, "created_ms=")) |v| created = number(v) orelse return null;
        if (value(line, "expires_ms=")) |v| expires = number(v) orelse return null;
    }
    if (!pending) return null;
    const c = created orelse return null;
    const e = expires orelse return null;
    if (e <= c) return null;
    return .{ .created_ms = c, .expires_ms = e };
}

/// Whether the confirm gesture is live at `now` (CLOCK_MONOTONIC ms, the clock root wrote).
pub fn armed(p: ?Pending, now: u64) bool {
    const r = p orelse return false;
    return now > r.created_ms and now < r.expires_ms;
}

fn value(line: []const u8, prefix: []const u8) ?[]const u8 {
    return if (std.mem.startsWith(u8, line, prefix)) line[prefix.len..] else null;
}

fn number(s: []const u8) ?u64 {
    if (s.len == 0 or s.len > 19) return null;
    for (s) |ch| if (!std.ascii.isDigit(ch)) return null;
    return std.fmt.parseInt(u64, s, 10) catch null;
}

/// The argument the confirm verb takes: decimal milliseconds, NUL-terminated for execve.
pub fn pressArg(buf: []u8, press_ms: u64) ?[:0]const u8 {
    return std.fmt.bufPrintZ(buf, "{d}", .{press_ms}) catch null;
}

test "only a well-formed pending record arms the gesture, and only inside its window" {
    const t = std.testing;
    const fp = "fp=SHA256:YqYdZ3AtczyrFvm68hVROcicsC1+zAwbkdgiIEVl5Z0\n";
    const pending = magic ++ "\nop=add\nstate=pending\nreason=none\ncreated_ms=5000\nexpires_ms=125000\n" ++ fp ++ "key=ssh-rsa AAAA x\n";
    const p = parse(pending).?;
    try t.expectEqual(@as(u64, 5000), p.created_ms);
    try t.expectEqual(@as(u64, 125000), p.expires_ms);
    try t.expect(!armed(p, 5000));
    try t.expect(armed(p, 5001));
    try t.expect(armed(p, 124_999));
    try t.expect(!armed(p, 125_000));
    try t.expect(!armed(null, 6000));
    for ([_][]const u8{
        "",
        "ghm-sshkey-request v=2\nstate=pending\ncreated_ms=1\nexpires_ms=2\n",
        magic ++ "\nop=add\nstate=confirmed\nreason=none\ncreated_ms=1\nexpires_ms=2\n",
        magic ++ "\nop=add\nstate=expired\nreason=expired\ncreated_ms=1\nexpires_ms=2\n",
        magic ++ "\nstate=pending\ncreated_ms=1\n",
        magic ++ "\nstate=pending\ncreated_ms=9\nexpires_ms=9\n",
        magic ++ "\nstate=pending\ncreated_ms=1\nexpires_ms=+2\n",
        magic ++ "\nstate=pending\ncreated_ms=1\nexpires_ms=99999999999999999999\n",
        magic ++ "\nstate=pending \ncreated_ms=1\nexpires_ms=2\n",
    }) |text| try t.expectEqual(@as(?Pending, null), parse(text));
    var b: [24]u8 = undefined;
    try t.expectEqualStrings("123456", pressArg(&b, 123456).?);
}

test "a password request arms on the same terms and is never read as a key request" {
    const t = std.testing;
    const id = "id=" ++ "a" ** 32 ++ "\n";
    const tail = "reason=none\ncreated_ms=5000\nexpires_ms=125000\nclosed_ms=0\n";
    const pending = password_magic ++ "\n" ++ id ++ "state=pending\n" ++ tail;
    const p = parsePassword(pending).?;
    try t.expectEqual(@as(u64, 5000), p.created_ms);
    try t.expect(armed(p, 5001) and !armed(p, 5000) and !armed(p, 125_000));
    try t.expectEqual(@as(?Pending, null), parse(pending));
    try t.expectEqual(@as(?Pending, null), parsePassword(magic ++ "\nop=add\nstate=pending\n" ++ tail));
    try t.expectEqual(@as(?Pending, null), parsePassword(password_magic ++ "\n" ++ id ++ "state=confirmed\n" ++ tail));
    try t.expectEqual(@as(?Pending, null), parsePassword(""));
}
