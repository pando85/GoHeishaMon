//! CZ-TAW1B panel policy. No GPIO access or wall-clock dependencies.
const std = @import("std");

pub const Buttons = packed struct(u3) {
    reset: bool = false,
    wps: bool = false,
    check: bool = false,

    pub fn idle(self: Buttons) bool {
        return @as(u3, @bitCast(self)) == 0;
    }
};

pub const Snapshot = struct {
    buttons: ?Buttons = null,
    cn_cnt: ?bool = null, // true when GPIO10 reads high
};

pub fn parseGpio(text: []const u8) Snapshot {
    const pins = [_][]const u8{ "gpio-0", "gpio-1", "gpio-16", "gpio-10" };
    var levels: [pins.len]?bool = @splat(null);
    var seen: u4 = 0;
    var lines = std.mem.splitScalar(u8, text, '\n');
    while (lines.next()) |line| {
        var fields = std.mem.tokenizeAny(u8, line, " \t");
        const name = fields.next() orelse continue;
        for (pins, 0..) |pin, i| {
            if (!std.mem.eql(u8, name, pin)) continue;
            const bit = @as(u4, 1) << @as(u2, @intCast(i));
            if (seen & bit != 0) {
                levels[i] = null;
                break;
            }
            seen |= bit;
            const label_end = std.mem.lastIndexOfScalar(u8, line, ')') orelse break;
            var state = std.mem.tokenizeAny(u8, line[label_end + 1 ..], " \t");
            if (!std.mem.eql(u8, state.next() orelse break, "in")) break;
            const level = state.next() orelse break;
            if (std.mem.eql(u8, level, "hi")) levels[i] = true;
            if (std.mem.eql(u8, level, "lo")) levels[i] = false;
            break;
        }
    }
    return .{
        .buttons = if (levels[0] != null and levels[1] != null and levels[2] != null) .{
            .reset = levels[0].?,
            .wps = levels[1].?,
            .check = !levels[2].?,
        } else null,
        .cn_cnt = levels[3],
    };
}

pub const Action = enum { restart, usb, ap_unavailable, side_switch, ssh_confirm, password_confirm };
pub const Event = union(enum) {
    none,
    release_hint,
    released: Action,
};

const debounce_ticks = 2;
const wps_ticks = 5;
const combo_ticks = 10;

pub const Gesture = struct {
    armed: bool = false,
    reset: u8 = 0,
    wps: u8 = 0,
    check: u8 = 0,
    seen_other: bool = false,
    seen_combo: bool = false,
    seen_check: bool = false,
    latched: ?Action = null,

    pub fn tick(self: *Gesture, sample: ?Buttons) Event {
        return self.tickWith(sample, null);
    }

    // Exactly one sample per tick. Unreadable inputs are not a release.
    //
    // `confirm` is set only while a request from the web console is pending (confirm.zig): the
    // confirmation of that kind, `ssh_confirm` or `password_confirm`. Then, and only then, it is
    // what WPS alone held 2-4 ticks and released means. That hold does nothing
    // otherwise, so the gesture cannot be reached by accident when nothing is waiting, and it
    // cannot be mistaken for Reset (restart), WPS >= 5 (AP), or the combinations.
    pub fn tickWith(self: *Gesture, sample: ?Buttons, confirm: ?Action) Event {
        const b = sample orelse {
            self.* = .{};
            return .none;
        };
        if (b.idle()) {
            const action = if (!self.armed) null else self.latched orelse
                if (!self.seen_other and self.reset >= debounce_ticks and self.reset < wps_ticks)
                    @as(?Action, .restart)
                else if (!self.seen_combo and self.wps >= debounce_ticks and self.wps < wps_ticks)
                    confirm
                else
                    null;
            self.* = .{ .armed = true };
            return if (action) |a| .{ .released = a } else .none;
        }
        if (!self.armed) return .none;
        const before = self.latched;
        self.seen_other = self.seen_other or b.wps or b.check;
        if (b.reset or b.check) {
            self.seen_combo = true;
            if (self.latched == .ap_unavailable) self.latched = null;
        }
        self.reset = if (b.reset) self.reset +| 1 else 0;
        self.wps = if (b.wps) self.wps +| 1 else 0;
        self.check = if (b.check) self.check +| 1 else 0;
        if (self.check >= debounce_ticks) {
            self.seen_check = true;
            if (self.latched == .usb) self.latched = null;
        }
        // Priority survives staggered release. A debounced Check can still
        // cancel USB before all-three qualifies, but a one-tick glitch cannot.
        if (self.reset >= combo_ticks and self.wps >= combo_ticks and self.check >= combo_ticks) {
            self.latched = .side_switch;
        } else if (self.latched == null) {
            if (self.reset >= combo_ticks and self.wps >= combo_ticks and !self.seen_check) {
                self.latched = .usb;
            } else if (self.wps >= wps_ticks and !self.seen_combo) {
                self.latched = .ap_unavailable;
            }
        }
        // A pending request: tell the holder that releasing now confirms it.
        if (confirm != null and !self.seen_combo and self.wps == debounce_ticks and self.latched == null) return .release_hint;
        return if (self.latched != null and self.latched != before) .release_hint else .none;
    }
};

pub const Color = enum(u3) {
    // Bit order matches RGB pin iteration (blue GPIO2, green GPIO13, red GPIO15).
    off = 0b000,
    blue = 0b001,
    green = 0b010,
    red = 0b100,
    purple = 0b101,
    amber = 0b110,
    white = 0b111,
};

pub const Frame = struct { color: Color, ms: u16 };
pub const tick_ms = 1000;
pub const release_hint: Frame = .{ .color = .blue, .ms = 300 };
pub const working: Color = .amber;
const dark_gap: Frame = .{ .color = .off, .ms = 300 };
const green: Frame = .{ .color = .green, .ms = 300 };
const amber: Frame = .{ .color = .amber, .ms = 300 };
const failed: Frame = .{ .color = .red, .ms = 2000 };
/// While a root SSH key request waits for the WPS confirm: blue on alternate idle ticks.
pub const pending_blink: Color = .blue;
/// While a new web password waits for the same hold: purple on alternate idle ticks, dark on the
/// others, so the two requests cannot be taken for each other.
pub const password_blink: Color = .purple;

pub fn result(action: Action, exit_code: ?u8) []const Frame {
    return switch (action) {
        .ap_unavailable => &.{ dark_gap, failed, dark_gap },
        .usb, .restart, .ssh_confirm, .password_confirm, .side_switch => if (exit_code == 0)
            &.{ dark_gap, green, dark_gap, green, dark_gap }
        else if (action == .usb and exit_code == 7)
            &.{ dark_gap, amber, dark_gap, amber, dark_gap, amber, dark_gap }
        else
            &.{ dark_gap, failed, dark_gap },
    };
}

test {
    _ = @import("panel_test.zig");
}
