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
/// multi-line string state, so a `[` or a `LedMode = ...` line inside a multi-line string is
/// taken at face value. The shipped config has neither.
pub fn parseMode(text: []const u8) Mode {
    var mode: Mode = .link;
    var seen = false;
    var lines = std.mem.splitScalar(u8, text, '\n');
    while (lines.next()) |raw| {
        const line = std.mem.trim(u8, raw, " \t\r");
        if (line.len == 0 or line[0] == '#') continue;
        if (line[0] == '[') break; // first table header: the flat part of the file is over
        const eq = std.mem.indexOfScalar(u8, line, '=') orelse continue;
        const key = unquote(std.mem.trim(u8, line[0..eq], " \t"));
        if (!std.ascii.eqlIgnoreCase(key, "LedMode")) continue;
        if (seen) return .link; // the collector refuses the whole file on a repeated key
        seen = true;
        mode = (quotedValue(line[eq + 1 ..]) orelse continue);
    }
    return mode;
}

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
