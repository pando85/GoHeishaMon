//! Bottom (green, GPIO3) LED policy. No GPIO, file or clock access: main.zig does the I/O.
//!
//! `LedMode` in /etc/config/goheishamon.toml picks what the LED shows:
//!   link    (default, alias cn-cnt) steady on while the CN-CNT link level (GPIO10) is high
//!   network on for a tick when the interface packet counters moved since the last tick, and
//!           always off for the tick after, so sustained traffic blinks (~0.5 Hz) instead of
//!           holding the LED steady
//!   off     never on
const std = @import("std");

pub const Mode = enum { link, network, off };

/// Interface whose counters drive `network` mode. The collector config has no interface key.
pub const iface = "wlan0";
/// Config is re-read, and GPIO3 re-asserted, every this many ticks.
pub const refresh_ticks = 10;
/// A config larger than this is not parsed (the shipped file is about 1 KiB).
pub const max_config_bytes = 16 * 1024;

/// The mode named by the top-level `LedMode` key of a flat TOML text, as the collector reads
/// the same file (zig/src/config.zig): the key is case-insensitive and the value must be a quoted
/// string (`"..."` without escapes, or `'...'`) followed by optional whitespace or a `#` comment.
/// Anything the collector would refuse (a bare word, trailing junk, an escape, a repeated key)
/// or that names no mode is invalid and gives `link`, today's behaviour, never a guess.
///
/// Limitation: this is a line scanner, not a TOML parser. It stops at the first line that starts
/// with `[` (keys in a table are not top-level, as in the collector) and it does not track
/// string state across lines, so a `[` or a `LedMode = ...` line inside a string spanning lines is
/// taken at face value. The shipped config has neither. `inspect` says `unsupported` for any
/// text that may hold one, and `rewrite` refuses such a text.
pub fn parseMode(text: []const u8) Mode {
    return inspect(text).mode;
}

/// Why `parseMode` answered what it did: `set` is a valid key, `default` no key at all, and
/// `invalid` a key the collector refuses or that names no mode (both mean `link`).
/// `unsupported`: the text may hold a string spanning lines, which this scanner does not follow, so
/// the mode is the scanner's reading (what the watcher does) but not necessarily the collector's.
pub const Source = enum { set, default, invalid, unsupported };
pub const Reading = struct { mode: Mode, source: Source };

pub fn inspect(text: []const u8) Reading {
    const r = scanned(text);
    return if (hasMultilineString(text)) .{ .mode = r.mode, .source = .unsupported } else r;
}

/// Whether `text` may hold a string that spans lines, which the collector joins into one logical
/// line (zig/src/config.zig `parse` and `opensUnterminatedString`) and this scanner does not
/// follow: three quotes of one kind in a row anywhere, or any line, a comment included, whose
/// value after its first `=` opens a quoted string that does not close on that line. Deliberately
/// coarse, so it can only err towards refusing. A short string such as `"a"`, `""` or `''` closes
/// on its line and is not mistaken for one; the collector agrees since #91 (an opener is three
/// quotes, not a quote at the third byte).
pub fn hasMultilineString(text: []const u8) bool {
    if (std.mem.indexOf(u8, text, "\"\"\"") != null or std.mem.indexOf(u8, text, "'''") != null) return true;
    var lines = std.mem.splitScalar(u8, text, '\n');
    while (lines.next()) |line| if (opensString(line)) return true;
    return false;
}

/// The collector's test for a line that continues onto the next, for a one-quote string: the
/// value after the first `=` starts with a quote that is not closed on the line. As in the
/// collector, a backslash skips the byte after it in a `"` string only; in a `'` string it is an
/// ordinary character.
fn opensString(line: []const u8) bool {
    const eq = std.mem.indexOfScalar(u8, line, '=') orelse return false;
    const value = std.mem.trim(u8, line[eq + 1 ..], " \t");
    if (value.len == 0 or (value[0] != '"' and value[0] != '\'')) return false;
    var i: usize = 1;
    while (i < value.len) : (i += 1) {
        if (value[0] == '"' and value[i] == '\\') {
            i += 1;
        } else if (value[i] == value[0]) return false;
    }
    return true;
}

fn scanned(text: []const u8) Reading {
    var mode: ?Mode = null;
    var seen = false;
    var scan: Scan = .{ .text = text };
    while (scan.next()) |key| {
        // The collector refuses the whole file on a repeated key.
        if (seen) return .{ .mode = .link, .source = .invalid };
        seen = true;
        mode = quotedValue(key.value);
    }
    if (!seen) return .{ .mode = .link, .source = .default };
    return if (mode) |m| .{ .mode = m, .source = .set } else .{ .mode = .link, .source = .invalid };
}

/// One top-level `LedMode` line: `text[start..end]` without its `\n`, and what follows `=`.
const KeyLine = struct { start: usize, end: usize, value: []const u8 };

/// The `LedMode` lines of the flat part of a file, in order. The one place that decides which
/// lines are the key, shared by the reader (`inspect`) and the writer (`rewrite`) so the two
/// cannot disagree about which line a rewrite replaces.
const Scan = struct {
    text: []const u8,
    pos: usize = 0,
    /// Where the first table header line starts, once the scan has reached it.
    table_at: ?usize = null,

    fn next(self: *Scan) ?KeyLine {
        while (self.table_at == null and self.pos <= self.text.len) {
            const start = self.pos;
            const nl = std.mem.indexOfScalarPos(u8, self.text, start, '\n');
            const end = nl orelse self.text.len;
            self.pos = end + 1;
            const line = std.mem.trim(u8, self.text[start..end], " \t\r");
            if (line.len == 0 or line[0] == '#') continue;
            if (line[0] == '[') { // first table header: the flat part of the file is over
                self.table_at = start;
                return null;
            }
            const eq = std.mem.indexOfScalar(u8, line, '=') orelse continue;
            const key = unquote(std.mem.trim(u8, line[0..eq], " \t"));
            if (!std.ascii.eqlIgnoreCase(key, "LedMode")) continue;
            return .{ .start = start, .end = end, .value = line[eq + 1 ..] };
        }
        return null;
    }
};

/// The longest line `rewrite` writes, line ending included.
pub const max_line_bytes = "LedMode = \"network\"\r\n".len;

/// Why `rewrite` gave no text: the result would not fit `out`, or the text has a shape this
/// scanner cannot rewrite safely (a possible string spanning lines, or a result that would not read
/// back as the mode).
pub const Refusal = enum { too_large, unsupported };
pub const Rewritten = union(enum) { ok: []const u8, refused: Refusal };

/// `text` with its top-level `LedMode` set to `mode`, every byte outside the key lines kept: the
/// first key line is replaced whole by `LedMode = "<mode>"` and keeps its own line ending; any
/// repeated key line after it is removed (the collector refuses a repeated key); with no key, the
/// line goes in just before the first table header, or at the end of the file. A file whose
/// first line ends in CRLF gets CRLF on an inserted line. Only `@tagName(mode)` is ever written,
/// so no outside text reaches the file. Refused when `out` is too small, when the text may hold
/// a string spanning lines (a `LedMode` or `[` line inside one is neither a key nor a table, so the
/// collector would read the result differently), or when the result would not read back as
/// `mode`.
pub fn rewrite(text: []const u8, mode: Mode, out: []u8) Rewritten {
    if (hasMultilineString(text)) return .{ .refused = .unsupported };
    var line_buf: [max_line_bytes]u8 = undefined;
    const value = std.fmt.bufPrint(&line_buf, "LedMode = \"{s}\"", .{@tagName(mode)}) catch unreachable;
    var w = Writer{ .out = out };
    var scan: Scan = .{ .text = text };
    var copied: usize = 0; // text[0..copied] is already in out
    var replaced = false;
    while (scan.next()) |key| {
        w.put(text[copied..key.start]);
        if (!replaced) {
            w.put(value);
            // Keep this line's own ending: its CR (if any) and its LF (if any).
            const cr = key.end > key.start and text[key.end - 1] == '\r';
            if (cr) w.put("\r");
            copied = key.end;
            replaced = true;
        } else {
            // A repeated key line goes, with its newline.
            copied = @min(key.end + 1, text.len);
        }
    }
    if (!replaced) {
        const eol: []const u8 = if (std.mem.indexOfScalar(u8, text, '\n')) |i|
            (if (i > 0 and text[i - 1] == '\r') "\r\n" else "\n")
        else
            "\n";
        const at = scan.table_at orelse text.len;
        w.put(text[0..at]);
        if (at > 0 and text[at - 1] != '\n') w.put(eol);
        w.put(value);
        w.put(eol);
        copied = at;
    }
    w.put(text[copied..]);
    if (w.overflow) return .{ .refused = .too_large };
    const result = out[0..w.n];
    const back = inspect(result);
    if (back.source != .set or back.mode != mode) return .{ .refused = .unsupported };
    return .{ .ok = result };
}

const Writer = struct {
    out: []u8,
    n: usize = 0,
    overflow: bool = false,

    fn put(self: *Writer, bytes: []const u8) void {
        if (self.overflow or bytes.len > self.out.len - self.n) {
            self.overflow = true;
            return;
        }
        @memcpy(self.out[self.n..][0..bytes.len], bytes);
        self.n += bytes.len;
    }
};

/// The mode named by a value that is exactly one quoted string, then optional space or comment.
fn quotedValue(rest: []const u8) ?Mode {
    const v = std.mem.trim(u8, rest, " \t");
    if (v.len < 2 or (v[0] != '"' and v[0] != '\'')) return null;
    const end = std.mem.indexOfScalarPos(u8, v, 1, v[0]) orelse return null;
    const inner = v[1..end];
    if (v[0] == '"' and std.mem.indexOfScalar(u8, inner, '\\') != null) return null;
    const tail = std.mem.trim(u8, v[end + 1 ..], " \t");
    if (tail.len != 0 and tail[0] != '#') return null;
    return modeFromValue(inner);
}

fn unquote(key: []const u8) []const u8 {
    if (key.len >= 2 and (key[0] == '"' or key[0] == '\'') and key[key.len - 1] == key[0])
        return key[1 .. key.len - 1];
    return key;
}

fn modeFromValue(v: []const u8) ?Mode {
    const names = [_]struct { []const u8, Mode }{
        .{ "link", .link },
        .{ "cn-cnt", .link },
        .{ "network", .network },
        .{ "off", .off },
    };
    for (names) |n| if (std.ascii.eqlIgnoreCase(v, n.@"0")) return n.@"1";
    return null;
}

/// One reading of the interface packet counters.
pub const Counters = struct { rx: u64, tx: u64 };

/// A counter file's text: decimal digits and a newline, nothing else.
pub fn parseCounter(text: []const u8) ?u64 {
    const digits = std.mem.trimEnd(u8, text, "\n");
    if (digits.len == 0) return null;
    for (digits) |ch| if (!std.ascii.isDigit(ch)) return null;
    return std.fmt.parseInt(u64, digits, 10) catch null;
}

pub const Warning = enum { link_unreadable, network_unreadable };

pub const Step = struct {
    /// Desired state of the LED for this tick.
    on: bool,
    /// Another writer may have changed GPIO3: write it again even if the cached state matches.
    reassert: bool,
    /// Logged by the caller; given once per outage, not every tick.
    warn: ?Warning = null,
};

pub const Controller = struct {
    mode: Mode = .link,
    prev: ?Counters = null,
    lit: bool = false, // network mode: the LED was on last tick
    warned: bool = false,
    tick_no: u32 = 0,

    /// True on the tick the config should be (re-)read, including the first.
    pub fn reloadDue(self: *const Controller) bool {
        return self.tick_no % refresh_ticks == 0;
    }

    pub fn setMode(self: *Controller, mode: Mode) void {
        if (mode == self.mode) return;
        self.mode = mode;
        self.prev = null; // a counter delta across a mode switch means nothing
        self.lit = false;
        self.warned = false;
    }

    /// `link` is the GPIO10 level (null: unreadable); `counters` is only used in `network` mode
    /// (null: unreadable). Call exactly once per tick.
    pub fn step(self: *Controller, link: ?bool, counters: ?Counters) Step {
        defer self.tick_no +%= 1;
        var out: Step = .{ .on = false, .reassert = self.tick_no % refresh_ticks == 0 };
        switch (self.mode) {
            .off => {},
            .link => {
                // Unreadable is not "link low": say so, once, and keep the LED off.
                out.on = link orelse false;
                out.warn = self.note(link == null, .link_unreadable);
            },
            .network => {
                if (counters) |c| {
                    // The first sample after a mode change or an outage has no baseline.
                    // The tick after an "on" is forced off, but still re-baselines the counters.
                    if (self.prev) |p| out.on = !self.lit and (p.rx != c.rx or p.tx != c.tx);
                    self.prev = c;
                } else self.prev = null;
                self.lit = out.on;
                out.warn = self.note(counters == null, .network_unreadable);
            },
        }
        return out;
    }

    fn note(self: *Controller, failing: bool, w: Warning) ?Warning {
        if (!failing) {
            self.warned = false;
            return null;
        }
        if (self.warned) return null;
        self.warned = true;
        return w;
    }
};

pub fn warningText(w: Warning) []const u8 {
    return switch (w) {
        .link_unreadable => "goheishamon-buttons: GPIO10 (CN-CNT link) unreadable; bottom LED off\n",
        .network_unreadable => "goheishamon-buttons: " ++ iface ++ " packet counters unreadable; bottom LED off\n",
    };
}

const t = std.testing;

test "LedMode parsing accepts only what the collector accepts, else link" {
    const Case = struct { text: []const u8, mode: Mode };
    for ([_]Case{
        .{ .text = "", .mode = .link },
        .{ .text = "LedMode = \"network\"\n", .mode = .network },
        .{ .text = "LedMode=\"network\"", .mode = .network },
        .{ .text = "  \tledmode\t=\t'OFF'  # quiet\r\n", .mode = .off },
        .{ .text = "LEDMODE = \"Network\"\n", .mode = .network },
        .{ .text = "\"LedMode\" = \"off\"\n", .mode = .off },
        .{ .text = "LedMode = \"off\"# no space before the comment\n", .mode = .off },
        .{ .text = "LedMode = \"cn-cnt\"\n", .mode = .link },
        .{ .text = "LedMode = \"link\"\n", .mode = .link },
        .{ .text = "Readonly = true\nLedMode = \"off\"\nMqttPort = \"1883\"\n", .mode = .off },
        // Missing, commented out, unknown name, empty or inside a table: link.
        .{ .text = "Readonly = true\n", .mode = .link },
        .{ .text = "# LedMode = \"off\"\n", .mode = .link },
        .{ .text = "LedMode = \"blink\"\n", .mode = .link },
        .{ .text = "LedMode = \"\"\n", .mode = .link },
        .{ .text = "LedModeX = \"off\"\n", .mode = .link },
        .{ .text = "NotLedMode = \"off\"\n", .mode = .link },
        .{ .text = "Comment = \"LedMode = off\"\n", .mode = .link },
        .{ .text = "[other]\nLedMode = \"off\"\n", .mode = .link },
        // Forms the collector refuses (it would reject the whole file), so they are invalid here.
        .{ .text = "LedMode = network\n", .mode = .link }, // bare word
        .{ .text = "LedMode = off # comment\n", .mode = .link },
        .{ .text = "LedMode = \"off\" junk\n", .mode = .link }, // trailing junk
        .{ .text = "LedMode = \"off\" \"network\"\n", .mode = .link },
        .{ .text = "LedMode = \"off\n", .mode = .link }, // unterminated
        .{ .text = "LedMode = \"off'\n", .mode = .link }, // mismatched quotes
        .{ .text = "LedMode = \"of\\u0066\"\n", .mode = .link }, // escape
        .{ .text = "LedMode = \"\"\"off\"\"\"\n", .mode = .link }, // multi-line string form
        .{ .text = "LedMode = 1\n", .mode = .link },
        .{ .text = "LedMode =\n", .mode = .link },
        .{ .text = "LedMode = [\"off\"]\n", .mode = .link },
        // A repeated key is a collector error, whatever the values and their order.
        .{ .text = "LedMode = \"off\"\nLedMode = \"off\"\n", .mode = .link },
        .{ .text = "LedMode = \"off\"\nledmode = \"network\"\n", .mode = .link },
        .{ .text = "LedMode = \"x\"\nLedMode = \"network\"\n", .mode = .link },
        .{ .text = "\xff\xfe\x00LedMode", .mode = .link },
    }) |c| try t.expectEqual(c.mode, parseMode(c.text));
}

test "inspect says why the mode is link" {
    try t.expectEqual(Reading{ .mode = .link, .source = .default }, inspect(""));
    try t.expectEqual(Reading{ .mode = .link, .source = .default }, inspect("# LedMode = \"off\"\n[t]\nLedMode = \"off\"\n"));
    try t.expectEqual(Reading{ .mode = .link, .source = .set }, inspect("LedMode = 'cn-cnt'\n"));
    try t.expectEqual(Reading{ .mode = .off, .source = .set }, inspect("ledmode = \"OFF\" # x\n"));
    try t.expectEqual(Reading{ .mode = .link, .source = .invalid }, inspect("LedMode = \"blink\"\n"));
    try t.expectEqual(Reading{ .mode = .link, .source = .invalid }, inspect("LedMode = off\n"));
    try t.expectEqual(Reading{ .mode = .link, .source = .invalid }, inspect("LedMode = \"off\"\nLedMode = \"off\"\n"));
}

fn expectRewrite(before: []const u8, mode: Mode, want: []const u8) !void {
    var buf: [512]u8 = undefined;
    const got = switch (rewrite(before, mode, &buf)) {
        .ok => |r| r,
        .refused => return error.TestUnexpectedResult,
    };
    try t.expectEqualStrings(want, got);
    try t.expectEqual(Reading{ .mode = mode, .source = .set }, inspect(got));
    // Idempotent: a second rewrite to the same mode changes nothing.
    var again: [512]u8 = undefined;
    try t.expectEqualStrings(got, rewrite(got, mode, &again).ok);
}

test "rewrite replaces only the key line and keeps every other byte" {
    // Present: the line is replaced whole, the rest is untouched, comments and order included.
    try expectRewrite("# head\nDevice = \"/dev/ttyUSB0\"\nLedMode = \"link\"\nReadonly = true\n", .network, "# head\nDevice = \"/dev/ttyUSB0\"\nLedMode = \"network\"\nReadonly = true\n");
    // Quoted and odd forms of the key, single quotes, a comment after the value, an invalid value.
    try expectRewrite("  \"ledmode\" = 'OFF'   # quiet\nX = 1\n", .link, "LedMode = \"link\"\nX = 1\n");
    try expectRewrite("LEDMODE=\"cn-cnt\"\n", .off, "LedMode = \"off\"\n");
    try expectRewrite("LedMode = blink\n", .network, "LedMode = \"network\"\n");
    try expectRewrite("LedMode = \"x\" junk\n", .off, "LedMode = \"off\"\n");
    // Look-alikes are not the key and stay as they are.
    try expectRewrite("LedModeX = \"off\"\n# LedMode = \"off\"\nComment = \"LedMode = off\"\n", .off, "LedModeX = \"off\"\n# LedMode = \"off\"\nComment = \"LedMode = off\"\nLedMode = \"off\"\n");
    // The last line without a newline: replaced without adding one.
    try expectRewrite("A = 1\nLedMode = \"off\"", .network, "A = 1\nLedMode = \"network\"");
}

test "rewrite adds an absent key at the end or before the first table" {
    // The shipped file: the commented example stays, the key goes after it.
    try expectRewrite("A = 1\n\n# LedMode = \"link\"\n", .network, "A = 1\n\n# LedMode = \"link\"\nLedMode = \"network\"\n");
    try expectRewrite("", .off, "LedMode = \"off\"\n");
    try expectRewrite("A = 1", .off, "A = 1\nLedMode = \"off\"\n");
    // Before the first table header, so the key stays top-level; the table's key is not ours.
    try expectRewrite("A = 1\n[tbl]\nLedMode = \"x\"\n", .network, "A = 1\nLedMode = \"network\"\n[tbl]\nLedMode = \"x\"\n");
    try expectRewrite("[tbl]\nB = 2\n", .off, "LedMode = \"off\"\n[tbl]\nB = 2\n");
    // A key inside a table is replaced only if it is top-level.
    try expectRewrite("LedMode = \"off\"\n[tbl]\nLedMode = \"off\"\n", .link, "LedMode = \"link\"\n[tbl]\nLedMode = \"off\"\n");
}

test "rewrite keeps CRLF and collapses a repeated key" {
    try expectRewrite("A = 1\r\nLedMode = \"off\"\r\nB = 2\r\n", .network, "A = 1\r\nLedMode = \"network\"\r\nB = 2\r\n");
    try expectRewrite("A = 1\r\nB = 2\r\n", .off, "A = 1\r\nB = 2\r\nLedMode = \"off\"\r\n");
    try expectRewrite("A = 1\r\n[t]\r\n", .off, "A = 1\r\nLedMode = \"off\"\r\n[t]\r\n");
    // Repeated (a collector error): the first is replaced and the rest removed, whatever case.
    try expectRewrite("LedMode = \"off\"\nA = 1\nledmode = \"network\"\nB = 2\nLEDMODE = \"x\"", .network, "LedMode = \"network\"\nA = 1\nB = 2\n");
    try expectRewrite("LedMode = \"off\"\r\nLedMode = \"off\"\r\nB = 2\r\n", .off, "LedMode = \"off\"\r\nB = 2\r\n");
}

test "rewrite refuses rather than truncates, and writes only the mode's own name" {
    var small: [8]u8 = undefined;
    try t.expectEqual(Rewritten{ .refused = .too_large }, rewrite("A = 1\n", .off, &small));
    var buf: [64]u8 = undefined;
    try t.expectEqual(Rewritten{ .refused = .too_large }, rewrite("A = 1\n", .network, buf[0..20]));
    for (std.enums.values(Mode)) |m| {
        const out = rewrite("", m, &buf).ok;
        try t.expect(out.len <= max_line_bytes);
        try t.expect(std.mem.indexOf(u8, out, @tagName(m)) != null);
    }
}

test "counter files parse strictly" {
    try t.expectEqual(@as(?u64, 0), parseCounter("0\n"));
    try t.expectEqual(@as(?u64, 4294967295), parseCounter("4294967295\n"));
    try t.expectEqual(@as(?u64, 12), parseCounter("12"));
    for ([_][]const u8{ "", "\n", "-1\n", " 1\n", "1 2\n", "x\n", "99999999999999999999999\n" }) |bad|
        try t.expectEqual(@as(?u64, null), parseCounter(bad));
}

test "link mode follows GPIO10 and reports an unreadable pin once, apart from link low" {
    var c: Controller = .{};
    try t.expect(c.step(true, null).on);
    try t.expect(!c.step(false, null).on);
    try t.expectEqual(@as(?Warning, null), c.step(false, null).warn);
    // Unreadable: off, one warning for the whole outage.
    const first = c.step(null, null);
    try t.expect(!first.on);
    try t.expectEqual(@as(?Warning, .link_unreadable), first.warn);
    try t.expectEqual(@as(?Warning, null), c.step(null, null).warn);
    try t.expectEqual(@as(?Warning, null), c.step(null, null).warn);
    // Recovery re-arms the warning for the next outage.
    try t.expect(c.step(true, null).on);
    try t.expectEqual(@as(?Warning, .link_unreadable), c.step(null, null).warn);
    // Counters are ignored in link mode.
    try t.expect(c.step(true, .{ .rx = 1, .tx = 1 }).on);
}

test "network mode lights one tick per counter change and never on the first sample" {
    var c: Controller = .{};
    c.setMode(.network);
    const a: Counters = .{ .rx = 10, .tx = 5 };
    try t.expect(!c.step(true, a).on); // no baseline yet; GPIO10 is ignored
    try t.expect(!c.step(true, a).on); // unchanged
    try t.expect(c.step(false, .{ .rx = 11, .tx = 5 }).on); // rx moved
    try t.expect(!c.step(false, .{ .rx = 11, .tx = 5 }).on);
    try t.expect(c.step(false, .{ .rx = 11, .tx = 6 }).on); // tx moved
    try t.expect(!c.step(false, .{ .rx = 11, .tx = 6 }).on);
    // Counter wrap or reset is still a change.
    try t.expect(c.step(false, .{ .rx = 0, .tx = 0 }).on);
}

test "network mode blinks on sustained traffic: on, off, on, off" {
    var c: Controller = .{};
    c.setMode(.network);
    _ = c.step(null, .{ .rx = 0, .tx = 0 }); // baseline
    const want = [_]bool{ true, false, true, false, true, false };
    for (want, 1..) |on, i| {
        try t.expectEqual(on, c.step(null, .{ .rx = i * 3, .tx = i }).on);
    }
    // Traffic stops: off stays off. It resumes: lit again on the next change.
    try t.expect(!c.step(null, .{ .rx = 18, .tx = 6 }).on);
    try t.expect(!c.step(null, .{ .rx = 18, .tx = 6 }).on);
    try t.expect(c.step(null, .{ .rx = 19, .tx = 6 }).on);
    // A mode switch does not carry the forced-off tick over.
    c.setMode(.link);
    c.setMode(.network);
    _ = c.step(null, .{ .rx = 1, .tx = 1 });
    try t.expect(c.step(null, .{ .rx = 2, .tx = 1 }).on);
}

test "network mode with unreadable counters is off, warns once, and re-baselines" {
    var c: Controller = .{};
    c.setMode(.network);
    _ = c.step(null, .{ .rx = 1, .tx = 1 });
    const s = c.step(null, null);
    try t.expect(!s.on);
    try t.expectEqual(@as(?Warning, .network_unreadable), s.warn);
    try t.expectEqual(@as(?Warning, null), c.step(null, null).warn);
    // First readable sample after the outage is a baseline, not activity.
    try t.expect(!c.step(null, .{ .rx = 500, .tx = 500 }).on);
    try t.expect(c.step(null, .{ .rx = 501, .tx = 500 }).on);
}

test "off mode is never on, and a mode switch drops the old baseline and warning" {
    var c: Controller = .{};
    c.setMode(.off);
    try t.expect(!c.step(true, .{ .rx = 1, .tx = 1 }).on);
    try t.expect(!c.step(true, .{ .rx = 2, .tx = 2 }).on);
    try t.expectEqual(@as(?Warning, null), c.step(null, null).warn);
    c.setMode(.network);
    try t.expect(!c.step(null, .{ .rx = 3, .tx = 3 }).on);
    c.setMode(.link);
    try t.expect(c.step(true, null).on);
    c.setMode(.network);
    try t.expect(!c.step(null, .{ .rx = 9, .tx = 9 }).on); // baseline again after switching back
    // Switching during an outage lets the new mode warn for its own failure.
    c.setMode(.link);
    try t.expectEqual(@as(?Warning, .link_unreadable), c.step(null, null).warn);
    c.setMode(.network);
    try t.expectEqual(@as(?Warning, .network_unreadable), c.step(null, null).warn);
}

test "config reload and GPIO3 re-assert come every refresh_ticks, starting at the first tick" {
    var c: Controller = .{};
    var reloads: u32 = 0;
    var asserts: u32 = 0;
    for (0..35) |i| {
        const due = c.reloadDue();
        try t.expectEqual(i % refresh_ticks == 0, due);
        if (due) reloads += 1;
        if (c.step(true, null).reassert) asserts += 1;
    }
    try t.expectEqual(@as(u32, 4), reloads);
    try t.expectEqual(@as(u32, 4), asserts);
    // The tick counter wraps instead of trapping.
    c.tick_no = std.math.maxInt(u32);
    _ = c.step(true, null);
    try t.expectEqual(@as(u32, 0), c.tick_no);
    try t.expect(c.reloadDue());
}

test "a text that may hold a multi-line string is reported as such and never rewritten" {
    // The collector joins multi-line strings (zig/src/config.zig); this scanner does not, so in
    // each of these it would edit a line that is really part of a value. Reproduced cases: a
    // key line inside a literal string (the result has an unterminated string, so the collector
    // refuses the file), one inside a basic string (the password would change silently), and a
    // table header inside one (the key would be inserted into the string).
    var buf: [256]u8 = undefined;
    for ([_][]const u8{
        "MqttPass = Q3L\nLedMode = \"a\" Q3L\n",
        "MqttPass = Q3B\nLedMode = \"x\"\nQ3B\n",
        "MqttPass = Q3B\n[abc]\nQ3B\n",
        "MqttPass = Q3B\nsecret\nQ3B\nLedMode = \"off\"\n",
        "# a comment that mentions Q3B is enough\nLedMode = \"off\"\n",
    }) |raw| {
        var tb: [128]u8 = undefined;
        const text = subst(raw, &tb);
        for (std.enums.values(Mode)) |m| try t.expectEqual(Rewritten{ .refused = .unsupported }, rewrite(text, m, &buf));
        try t.expectEqual(Source.unsupported, inspect(text).source);
        // The watcher's mode is still the scanner's reading: unchanged behaviour.
        try t.expectEqual(parseMode(text), inspect(text).mode);
    }
}

/// Q3B and Q3L stand for three double or three single quotes, so the cases above read plainly.
fn subst(raw: []const u8, out: []u8) []const u8 {
    var n: usize = 0;
    var i: usize = 0;
    while (i < raw.len) {
        if (std.mem.startsWith(u8, raw[i..], "Q3B") or std.mem.startsWith(u8, raw[i..], "Q3L")) {
            const q: u8 = if (raw[i + 2] == 'B') '"' else '\'';
            @memset(out[n..][0..3], q);
            n += 3;
            i += 3;
        } else {
            out[n] = raw[i];
            n += 1;
            i += 1;
        }
    }
    return out[0..n];
}

test "short strings are not taken for multi-line ones" {
    // One-character, empty and adjacent short strings have no run of three quotes.
    try t.expect(!hasMultilineString("A = \"a\"\nB = 'b'\nC = \"\"\nD = ''\nE = \"\" # ''\n"));
    try expectRewrite("A = \"a\"\nB = ''\nC = \"\"\n", .off, "A = \"a\"\nB = ''\nC = \"\"\nLedMode = \"off\"\n");
    try t.expectEqual(Reading{ .mode = .network, .source = .set }, inspect("P = \"a\"\nLedMode = \"network\"\n"));
    try t.expect(hasMultilineString("x\"\"\"y") and hasMultilineString("x''" ++ "'y"));
    // Closed one-quote strings, escapes included, and lines with no quoted value.
    try t.expect(!hasMultilineString("A = \"a\\\"b\"\nB = 'c\\d'\nC = 1\n# just = a comment\nD = x \"y\n"));
    // The collector's cases from #91, one per file as it tests them: the short ones are closed
    // strings here as there; a triple-quoted one is refused here even when it closes on its
    // line, which only errs towards leaving the file alone.
    for ([_][]const u8{ "P = \"a\"\n", "P = 'a'\n", "P = \"\"\n", "P = ''\n" }) |text|
        try t.expect(!hasMultilineString(text));
    for ([_][]const u8{ "P = \"\"\"a\"\"\"\n", "P = '''a'''\n", "P = \"\"\"\na\n\"\"\"\n", "P = '''\na'''\n" }) |text|
        try t.expect(hasMultilineString(text));
}

test "a one-quote string left open on its line is reported as such and never rewritten" {
    // The collector joins the next line onto a line whose string is not closed, and accepts the
    // result; so did the reviewer's cases, and a rewrite then changed the value or broke the file.
    var buf: [256]u8 = undefined;
    for ([_][]const u8{
        "MqttPass = 'abc\nLedMode = \"off\"\ndef'\n",
        "MqttPass = \"abc\nLedMode = 'off'\ndef\"\n",
        "MqttPass = \"abc\n[t]\ndef\"\n",
        // A backslash before the closing quote of a basic string leaves it open.
        "P = \"C:\\\"\nLedMode = 'off'\n",
        // A comment line is joined by the collector just the same.
        "# Example = \"x\nLedMode = \"off\"\n",
        "A = 1\r\nP = \"open\r\nB = 2\r\n",
    }) |text| {
        for (std.enums.values(Mode)) |m| try t.expectEqual(Rewritten{ .refused = .unsupported }, rewrite(text, m, &buf));
        try t.expectEqual(Source.unsupported, inspect(text).source);
        try t.expectEqual(parseMode(text), inspect(text).mode);
    }
}

test "a backslash is an ordinary character in a literal string (#93)" {
    for ([_][]const u8{
        "P = 'C:\\'\n",
        "P = 'C:\\' # it's quoted\r\n",
        "P = '\\'\n",
        // The collector refuses this one (junk after `a\`); it does not span lines.
        "P = 'a\\'b'\n",
        "P = \"a\\\"b\"\n",
    }) |text| try t.expect(!hasMultilineString(text));
    // Triple-quoted text is refused here whatever it holds.
    try t.expect(hasMultilineString("P = '''C:\\'''\n"));
    try expectRewrite("P = 'C:\\'\n", .off, "P = 'C:\\'\nLedMode = \"off\"\n");
    try expectRewrite("P = 'C:\\' # x\nLedMode = 'off'\n", .network, "P = 'C:\\' # x\nLedMode = \"network\"\n");
    try t.expectEqual(Reading{ .mode = .off, .source = .set }, inspect("P = 'C:\\'\nLedMode = 'off' # c\\\n"));
}
