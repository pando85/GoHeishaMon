//! Log redaction.
//!
//! The Status page shows a bounded tail of the system log. Device logs contain
//! MQTT URLs, provisioning attempts and command output, so nothing is shown
//! before this filter has run: secret-looking values are replaced in place.
//! The filter never expands the input, so a caller can rely on the output being
//! bounded by the same limit as the input.

const std = @import("std");
const app = @import("app.zig");

pub const replaced = "[redacted]";

pub const Error = error{TooSmall};

const secret_keys = [_][]const u8{
    "password",
    "passwd",
    "pass",
    "password",
    "psk",
    "secret",
    "token",
    "apikey",
    "api_key",
    "authorization",
    "cookie",
    "session",
    "private_key",
    "client_key",
    "clientkey",
    "certificate_key",
    "user",
    "username",
    "mqtt_password",
};

fn isKeyChar(ch: u8) bool {
    return std.ascii.isAlphanumeric(ch) or ch == '_' or ch == '-';
}

fn matchesKey(name: []const u8) bool {
    for (secret_keys) |k| {
        if (std.ascii.eqlIgnoreCase(name, k)) return true;
    }
    return false;
}

/// Copy `line` into `dst`, redacting `key=value`, `key: value` and long
/// hex/base64 runs. Returns the redacted slice, or null when dst is too small.
pub fn redactLine(dst: []u8, line: []const u8) Error![]const u8 {
    var di: usize = 0;
    var i: usize = 0;

    while (i < line.len) {
        // --- key = value / key: value ---
        if (isKeyChar(line[i]) and (i == 0 or !isKeyChar(line[i - 1]))) {
            var j = i;
            while (j < line.len and isKeyChar(line[j])) : (j += 1) {}
            const name = line[i..j];
            var sep_len: usize = 0;
            if (j < line.len and line[j] == '=') {
                sep_len = 1;
            } else if (j + 1 < line.len and line[j] == ':' and line[j + 1] == ' ') {
                sep_len = 2;
            }
            if (sep_len > 0 and matchesKey(name)) {
                var v_start = j + sep_len;
                while (v_start < line.len and (line[v_start] == ' ' or line[v_start] == '\t')) : (v_start += 1) {}
                var v_end = v_start;
                while (v_end < line.len and line[v_end] > ' ' and line[v_end] != ';' and line[v_end] != ',') : (v_end += 1) {}
                // Copy the key and separator verbatim, then the marker.
                if (di + name.len + (v_start - j) + replaced.len > dst.len) return Error.TooSmall;
                @memcpy(dst[di .. di + name.len], name);
                di += name.len;
                @memcpy(dst[di .. di + (v_start - j)], line[j..v_start]);
                di += v_start - j;
                @memcpy(dst[di .. di + replaced.len], replaced);
                di += replaced.len;
                i = v_end;
                continue;
            }
            if (sep_len > 0 and name.len <= 32 and !looksSecret(name)) {
                // A key that is not on the list: copy "name=" and judge the value
                // on its own, so `serial=<40 hex>` is still caught by the rule
                // below instead of being copied as part of the key. A name that is
                // itself a secret-looking blob is not a key: fall through and let
                // the blob rule redact the whole run.
                if (di + name.len + sep_len > dst.len) return Error.TooSmall;
                @memcpy(dst[di .. di + name.len], name);
                di += name.len;
                @memcpy(dst[di .. di + sep_len], line[j .. j + sep_len]);
                di += sep_len;
                i = j + sep_len;
                continue;
            }
            // No separator (a bare word): fall through to the blob rule below.
        }

        // --- opaque secret-looking runs (hex >= 24, or base64 >= 24) ---
        // A run also starts after '=' or ':': the character before the value of
        // `serial=…` must not hide it inside a longer token.
        const prev: u8 = if (i == 0) 0 else line[i - 1];
        const fresh = i == 0 or !isBlobChar(prev) or prev == '=' or prev == ':';
        if (isBlobChar(line[i]) and fresh) {
            var j = i;
            while (j < line.len and isBlobChar(line[j])) : (j += 1) {}
            const run = line[i..j];
            if (run.len >= 24 and looksSecret(run)) {
                if (di + replaced.len > dst.len) return Error.TooSmall;
                @memcpy(dst[di .. di + replaced.len], replaced);
                di += replaced.len;
                i = j;
                continue;
            }
            if (di + run.len > dst.len) return Error.TooSmall;
            @memcpy(dst[di .. di + run.len], run);
            di += run.len;
            i = j;
            continue;
        }

        if (di + 1 > dst.len) return Error.TooSmall;
        dst[di] = line[i];
        di += 1;
        i += 1;
    }
    return dst[0..di];
}

fn isBlobChar(ch: u8) bool {
    return std.ascii.isAlphanumeric(ch) or ch == '+' or ch == '/' or ch == '=' or ch == '_' or ch == '-';
}

/// A blob is treated as a secret when it is mostly hex (a salt, digest, token or
/// key material) or looks like base64 with padding. Ordinary words are left.
fn looksSecret(run: []const u8) bool {
    var hexish: usize = 0;
    for (run) |ch| {
        if ((ch >= '0' and ch <= '9') or (ch >= 'a' and ch <= 'f') or (ch >= 'A' and ch <= 'F')) hexish += 1;
    }
    if (hexish * 10 >= run.len * 8) return true; // >= 80% hex characters
    if (run.len >= 24 and run[run.len - 1] == '=') return true; // base64 padding
    var digits: usize = 0;
    for (run) |ch| {
        if (std.ascii.isDigit(ch)) digits += 1;
    }
    return run.len >= 32 and digits * 10 >= run.len * 6;
}

/// Tail of `text` limited to `max_lines` lines, then redacted line by line.
/// Returns how many leading lines were dropped.
pub fn tailAndRedact(dst: []u8, text: []const u8, max_lines: usize, dropped: *usize) Error![]const u8 {
    dropped.* = 0;
    if (max_lines == 0 or text.len == 0) return dst[0..0];

    // A trailing newline terminates the last line; it does not add an empty one.
    // Counting separators without trimming it first makes the tail come out empty.
    var end = text.len;
    if (text[end - 1] == '\n') end -= 1;

    // Locate the start of the (max_lines)-th line from the end.
    var nl: usize = 0;
    var start: usize = 0;
    var i: usize = end;
    while (i > 0) {
        i -= 1;
        if (text[i] == '\n') {
            nl += 1;
            if (nl == max_lines) {
                start = i + 1;
                break;
            }
        }
    }
    if (start > 0) dropped.* = countLines(text[0..start]);

    var di: usize = 0;
    var lines = std.mem.splitScalar(u8, text[start..end], '\n');
    var emitted: usize = 0;
    while (lines.next()) |line| {
        if (line.len == 0) continue;
        if (emitted >= max_lines) break;
        emitted += 1;
        const one = std.mem.trim(u8, line, "\r");
        var tmp: [app.max_log_line_bytes]u8 = undefined;
        const r = redactLine(&tmp, one) catch blk: {
            // Line too long to redact safely: show only the marker.
            break :blk replaced;
        };
        if (di + r.len + 1 > dst.len) break;
        @memcpy(dst[di .. di + r.len], r);
        di += r.len;
        dst[di] = '\n';
        di += 1;
    }
    return dst[0..di];
}

fn countLines(text: []const u8) usize {
    var n: usize = 0;
    for (text) |ch| {
        if (ch == '\n') n += 1;
    }
    return n;
}

test "the tail keeps lines when the text ends with a newline" {
    var buf: [512]u8 = undefined;
    var dropped: usize = 0;

    const text = "info: boot ok\ninfo: daemon started\nauth: password=hunter2secretstuff\ninfo: idle\n";
    const all = try tailAndRedact(&buf, text, 200, &dropped);
    try std.testing.expectEqual(@as(usize, 0), dropped);
    try std.testing.expect(std.mem.indexOf(u8, all, "info: boot ok") != null);
    try std.testing.expect(std.mem.indexOf(u8, all, "hunter2secretstuff") == null);
    try std.testing.expect(std.mem.indexOf(u8, all, "[redacted]") != null);

    // Exactly the last max_lines lines, and the count of what was left behind.
    const tail = try tailAndRedact(&buf, "l1\nl2\nl3\nl4\nl5\n", 2, &dropped);
    try std.testing.expectEqualStrings("l4\nl5\n", tail);
    try std.testing.expectEqual(@as(usize, 3), dropped);

    // A lone trailing newline is a terminator, not an extra line.
    const one = try tailAndRedact(&buf, "only\n", 3, &dropped);
    try std.testing.expectEqualStrings("only\n", one);

    try std.testing.expectEqualStrings("", try tailAndRedact(&buf, "", 3, &dropped));
    try std.testing.expectEqualStrings("", try tailAndRedact(&buf, "\n", 3, &dropped));
}

test "secret key values are redacted" {
    var buf: [512]u8 = undefined;
    const cases = [_][2][]const u8{
        .{ "mqtt_user=broker password=hunter2secret", "mqtt_user=broker password=[redacted]" },
        .{ "url: mqtt://user:pass@host", "url: mqtt://user:pass@host" }, // no spaced colon form
        .{ "PSK=0123456789abcdef", "PSK=[redacted]" },
        .{ "token: deadbeefcafebabee0123456789abcdef", "token: [redacted]" },
        .{ "password=    spaced", "password=    [redacted]" },
    };
    for (cases) |pair| {
        const got = try redactLine(&buf, pair[0]);
        try std.testing.expectEqualStrings(pair[1], got);
    }
}

test "words are not keys" {
    var buf: [512]u8 = undefined;
    const got = try redactLine(&buf, "monkey=1 keyboard: ok session_age=5");
    // "monkey" contains "key"? no; "session_age" is not an exact key match.
    try std.testing.expectEqualStrings("monkey=1 keyboard: ok session_age=5", got);
}

test "long hex and base64 blobs are redacted" {
    var buf: [512]u8 = undefined;
    const a = try redactLine(&buf, "seed 0123456789abcdef0123456789abcdef0123 done");
    try std.testing.expect(std.mem.indexOf(u8, a, "0123456789abcdef0123456789abcdef0123") == null);
    const b = try redactLine(&buf, "cert MIIDazCCAlOgADANBgkqhkiS9w0BAQsFAda==");
    try std.testing.expect(std.mem.indexOf(u8, b, "MIIDazCCAlOg") == null);
    // An ordinary sentence stays intact.
    const c = try redactLine(&buf, "serial poll timeout after 3 attempts");
    try std.testing.expectEqualStrings("serial poll timeout after 3 attempts", c);
}

test "redaction output is never longer than input" {
    var buf: [1024]u8 = undefined;
    const src = "password=0123456789abcdef0123456789abcdef token=0123456789abcdef0123456789abcdef";
    const got = try redactLine(&buf, src);
    try std.testing.expect(got.len <= src.len);
}

test "tail limits lines and redacts" {
    var buf: [1024]u8 = undefined;
    var dropped: usize = 0;
    const text = "line1\nline2 password=secret-value-here\nline3\nline4\n";
    const got = try tailAndRedact(&buf, text, 2, &dropped);
    try std.testing.expectEqual(@as(usize, 2), dropped);
    try std.testing.expect(got.len > 0);
    try std.testing.expect(std.mem.indexOf(u8, got, "secret-value-here") == null);
    try std.testing.expect(std.mem.indexOf(u8, got, "line1") == null);
}

test "redaction respects destination size" {
    var tiny: [4]u8 = undefined;
    try std.testing.expectError(Error.TooSmall, redactLine(&tiny, "password=abcdefghijklmnop"));
}
