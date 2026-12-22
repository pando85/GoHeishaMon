const std = @import("std");
const p = @import("panel.zig");
const t = std.testing;

const idle: p.Buttons = .{};
const reset: p.Buttons = .{ .reset = true };
const wps: p.Buttons = .{ .wps = true };
const check: p.Buttons = .{ .check = true };
const usb: p.Buttons = .{ .reset = true, .wps = true };
const all: p.Buttons = .{ .reset = true, .wps = true, .check = true };

fn held(g: *p.Gesture, b: p.Buttons, ticks: usize, hints: usize) !void {
    var count: usize = 0;
    for (0..ticks) |_| switch (g.tick(b)) {
        .none => {},
        .release_hint => count += 1,
        .released => return error.ActionBeforeRelease,
    };
    try t.expectEqual(hints, count);
}

fn release(g: *p.Gesture, action: ?p.Action) !void {
    try t.expectEqualDeep(if (action) |a| p.Event{ .released = a } else p.Event.none, g.tick(idle));
    try t.expectEqualDeep(p.Event.none, g.tick(idle));
}

test "one coherent legacy debugfs snapshot, pin boundaries and mixed polarities" {
    const sample = p.parseGpio(
        "GPIOs 0-17, ath79:\n" ++
            " gpio-0   (sysfs               ) in  hi\n" ++
            " gpio-1   (sysfs               ) in  lo\n" ++
            " gpio-10  (sysfs               ) in  hi\n" ++
            " gpio-11  (USB                 ) out lo\n" ++
            " gpio-16  (sysfs               ) in  lo\n",
    );
    try t.expectEqual(@as(?p.Buttons, .{ .reset = true, .check = true }), sample.buttons);
    try t.expectEqual(@as(?bool, true), sample.cn_cnt);
}

test "missing, malformed, duplicate or output GPIO cannot count as released" {
    const base = "gpio-0 (reset) in lo\ngpio-1 (wps) in lo\ngpio-10 (c) in lo\n";
    for ([_][]const u8{
        base,
        base ++ "gpio-16 (check) out hi\n",
        base ++ "gpio-16 (check) in ??\n",
        base ++ "gpio-16 (check in hi\n",
        base ++ "gpio-16 (check) in hi\ngpio-16 (check) in lo\n",
    }) |text| {
        const sample = p.parseGpio(text);
        try t.expectEqual(@as(?p.Buttons, null), sample.buttons);
        try t.expectEqual(@as(?bool, false), sample.cn_cnt);
    }
}

test "Reset only is accepted at 2-4 ticks but never hints; Check alone is inert" {
    var g: p.Gesture = .{};
    try release(&g, null);
    for (1..7) |ticks| {
        try held(&g, reset, ticks, 0);
        try release(&g, if (ticks >= 2 and ticks <= 4) .restart else null);
    }
    try held(&g, check, 15, 0);
    try release(&g, null);
}

test "long holds hint once on reaching the threshold and only execute on full release" {
    var g: p.Gesture = .{};
    try release(&g, null);
    try held(&g, wps, 4, 0);
    try release(&g, null);
    try held(&g, wps, 4, 0);
    try held(&g, wps, 1, 1);
    try held(&g, wps, 300, 0);
    try release(&g, .ap_unavailable);
    try held(&g, usb, 9, 0);
    try release(&g, null);
    try held(&g, usb, 9, 0);
    try held(&g, usb, 1, 1);
    try held(&g, wps, 2, 0);
    try release(&g, .usb);
    try held(&g, all, 9, 0);
    try held(&g, all, 1, 1);
    try held(&g, usb, 3, 0);
    try release(&g, .side_switch);
    try held(&g, usb, 10, 1);
    try release(&g, .usb);
}

test "a later valid higher-priority hold replaces the earlier candidate" {
    var g: p.Gesture = .{};
    try release(&g, null);
    try held(&g, wps, 5, 1);
    try held(&g, usb, 10, 1);
    try held(&g, all, 10, 1);
    try release(&g, .side_switch);
}

test "Check glitch is ignored but a debounced Check cancels USB" {
    var g: p.Gesture = .{};
    try release(&g, null);
    try held(&g, usb, 9, 0);
    try held(&g, all, 1, 1);
    try held(&g, usb, 2, 0);
    try release(&g, .usb);
    try held(&g, usb, 10, 1);
    try held(&g, all, 2, 0);
    try held(&g, usb, 10, 0);
    try release(&g, null);
}

test "partial or interrupted combinations cannot turn into a different action" {
    var g: p.Gesture = .{};
    try release(&g, null);
    try held(&g, usb, 2, 0);
    try held(&g, reset, 2, 0);
    try release(&g, null);
    try held(&g, usb, 6, 0);
    try held(&g, wps, 6, 0);
    try release(&g, null);
    try held(&g, wps, 6, 1);
    try held(&g, usb, 2, 0);
    try release(&g, null);
}

fn heldC(g: *p.Gesture, b: p.Buttons, ticks: usize, hints: usize, confirm: bool) !void {
    var count: usize = 0;
    for (0..ticks) |_| switch (g.tickWith(b, if (confirm) .ssh_confirm else null)) {
        .none => {},
        .release_hint => count += 1,
        .released => return error.ActionBeforeRelease,
    };
    try t.expectEqual(hints, count);
}

fn releaseC(g: *p.Gesture, action: ?p.Action, confirm: bool) !void {
    try t.expectEqualDeep(if (action) |a| p.Event{ .released = a } else p.Event.none, g.tickWith(idle, if (confirm) .ssh_confirm else null));
    try t.expectEqualDeep(p.Event.none, g.tickWith(idle, if (confirm) .ssh_confirm else null));
}

test "WPS 2-4 ticks confirms a pending SSH key request and nothing else" {
    var g: p.Gesture = .{};
    try releaseC(&g, null, true);
    // Timing boundaries: one tick is a glitch, five is the AP gesture (still refused).
    for (1..7) |ticks| {
        const want: ?p.Action = if (ticks >= 2 and ticks <= 4) .ssh_confirm else if (ticks >= 5) .ap_unavailable else null;
        try heldC(&g, wps, ticks, @as(usize, if (ticks >= 2) 1 else 0) + @as(usize, if (ticks >= 5) 1 else 0), true);
        try releaseC(&g, want, true);
    }
    // Not pending: the same hold is inert, with no hint.
    for (2..5) |ticks| {
        try heldC(&g, wps, ticks, 0, false);
        try releaseC(&g, null, false);
    }
    // A request that is no longer pending at release does not confirm.
    try heldC(&g, wps, 3, 1, true);
    try releaseC(&g, null, false);
    // Any other button during the hold spoils it, and Reset keeps its own meaning.
    try heldC(&g, wps, 2, 1, true);
    try heldC(&g, usb, 1, 0, true);
    try heldC(&g, wps, 1, 0, true);
    try releaseC(&g, null, true);
    try heldC(&g, check, 1, 0, true);
    try heldC(&g, wps, 3, 0, true);
    try releaseC(&g, null, true);
    try heldC(&g, reset, 3, 0, true);
    try releaseC(&g, .restart, true);
    try heldC(&g, usb, 10, 1, true);
    try releaseC(&g, .usb, true);
    // Not armed since start-up: a hold already in progress does not count.
    var fresh: p.Gesture = .{};
    try heldC(&fresh, wps, 3, 0, true);
    try releaseC(&fresh, null, true);
}

test "the same hold confirms a pending password request, as the kind that is pending" {
    for ([_]p.Action{ .ssh_confirm, .password_confirm }) |kind| {
        for (1..7) |ticks| {
            var g: p.Gesture = .{};
            _ = g.tickWith(idle, kind);
            for (0..ticks) |i| {
                const hint = i + 1 == 2 or i + 1 == 5;
                try t.expectEqualDeep(if (hint) p.Event{ .release_hint = {} } else p.Event.none, g.tickWith(wps, kind));
            }
            const want: p.Event = if (ticks >= 5) .{ .released = .ap_unavailable } else if (ticks >= 2) .{ .released = kind } else .none;
            try t.expectEqualDeep(want, g.tickWith(idle, kind));
        }
    }
    try t.expect(p.password_blink != p.pending_blink);
}

test "startup and invalid snapshots need a new all-released sample to arm" {
    var g: p.Gesture = .{};
    try held(&g, usb, 11, 0);
    try release(&g, null);
    try held(&g, usb, 11, 1);
    try t.expectEqualDeep(p.Event.none, g.tick(null));
    try held(&g, usb, 11, 0);
    try release(&g, null);
    try held(&g, reset, 2, 0);
    try release(&g, .restart);
}

test "the three-button gesture never confirms a pending request, and a confirm never switches" {
    const reset_check: p.Buttons = .{ .reset = true, .check = true };
    const wps_check: p.Buttons = .{ .wps = true, .check = true };
    // However the three buttons go down and come up: WPS first, WPS last, or all at once.
    const orders = [_][2]p.Buttons{
        .{ wps, wps }, .{ wps, wps_check }, .{ usb, usb },     .{ reset_check, wps },
        .{ all, all }, .{ wps_check, wps }, .{ check, check },
    };
    for ([_]p.Action{ .ssh_confirm, .password_confirm }) |kind| {
        for (orders) |o| for (0..5) |before| for (1..13) |ticks| for (0..5) |after| {
            var g: p.Gesture = .{};
            _ = g.tickWith(idle, kind);
            for (0..before) |_| try t.expect(g.tickWith(o[0], kind) != .released);
            for (0..ticks) |_| try t.expect(g.tickWith(all, kind) != .released);
            for (0..after) |_| try t.expect(g.tickWith(o[1], kind) != .released);
            const end = g.tickWith(idle, kind);
            if (ticks >= 10) {
                try t.expectEqualDeep(p.Event{ .released = .side_switch }, end);
            } else if (end == .released) {
                try t.expect(end.released != kind);
            }
            // Nothing is left over for the next sample.
            try t.expectEqualDeep(p.Event.none, g.tickWith(idle, kind));
        };
        for (2..5) |ticks| {
            var g: p.Gesture = .{};
            _ = g.tickWith(idle, kind);
            for (0..ticks) |_| try t.expect(g.tickWith(wps, kind) != .released);
            try t.expectEqualDeep(p.Event{ .released = kind }, g.tickWith(idle, kind));
        }
    }
}
