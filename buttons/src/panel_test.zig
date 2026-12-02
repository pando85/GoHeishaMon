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
    try release(&g, .side_switch_unavailable);
    try held(&g, usb, 10, 1);
    try release(&g, .usb);
}

test "a later valid higher-priority hold replaces the earlier candidate" {
    var g: p.Gesture = .{};
    try release(&g, null);
    try held(&g, wps, 5, 1);
    try held(&g, usb, 10, 1);
    try held(&g, all, 10, 1);
    try release(&g, .side_switch_unavailable);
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
