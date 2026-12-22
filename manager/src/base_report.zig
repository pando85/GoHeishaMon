//! The two reports root writes for the console's base update, and their parsers.
//!
//! `gh-base-install` says what the detached installer is doing or why it stopped;
//! `gh-base-status` says which slot booted, what the other slot holds, whether the running
//! slot's trial is committed and, while the trial gate is armed, when it reverts. Both are
//! root:ghmmanager 0640 files in root's run directory (base_install.zig writes them), both are
//! `key=value` lines from a fixed vocabulary, and the manager believes one only after the
//! provenance check every root report gets (sys.rootReportOk). A value outside the vocabulary
//! makes the whole report unreadable: the console says "unknown" rather than guess.
const std = @import("std");
const ct = @import("ct.zig");

pub const max_bytes = 1024;
pub const max_detail = 200;

pub const State = enum { running, rebooting, failed };
pub const Step = enum { queued, verify, copy, write, select, reboot };

/// Why an install stopped. Fixed tokens: the console shows them, the docs list them.
pub const Reason = enum {
    none,
    stage_unreadable,
    signature_unreadable,
    counter_unreadable,
    not_a_base,
    image_unreadable,
    work_dir,
    size_mismatch,
    digest_mismatch,
    write_refused,
    write_timeout,
    counter_not_saved,
    select_refused,
    reboot_failed,
    /// A manifest refusal: `manifest_reason` carries manifest.Reason.name().
    manifest_refused,

    pub fn name(self: Reason) []const u8 {
        return switch (self) {
            .none => "none",
            .stage_unreadable => "stage-unreadable",
            .signature_unreadable => "signature-unreadable",
            .counter_unreadable => "counter-unreadable",
            .not_a_base => "not-a-base-manifest",
            .image_unreadable => "image-unreadable",
            .work_dir => "work-dir-unusable",
            .size_mismatch => "size-mismatch",
            .digest_mismatch => "digest-mismatch",
            .write_refused => "write-refused",
            .write_timeout => "write-timeout",
            .counter_not_saved => "counter-not-saved",
            .select_refused => "select-refused",
            .reboot_failed => "reboot-failed",
            .manifest_refused => "manifest-refused",
        };
    }
};

pub const Install = struct {
    state: State = .running,
    step: Step = .queued,
    counter: u64 = 0,
    reason: Reason = .none,
    /// A manifest.Reason name when `reason` is manifest_refused, else empty.
    manifest_reason: []const u8 = "",
    /// The script's last refusal line, printable ASCII only, at most max_detail bytes.
    detail: []const u8 = "",
};

pub const Other = enum { v2, legacy, unknown };
pub const Trial = enum { committed, uncommitted, unknown };

pub const Status = struct {
    booted: u8 = 0,
    other: Other = .unknown,
    trial: Trial = .unknown,
    /// The gate's countdown, from /tmp/gh-trial-gate.status, when it is armed: the uptime
    /// second it reverts at, the window it was given, and whether its revert target is valid.
    armed: bool = false,
    deadline_s: u64 = 0,
    window_s: u64 = 0,
    revert_ok: bool = false,
    /// The running slot's base counter floor; null when root could not read it.
    base_counter: ?u64 = null,
};

/// Printable ASCII, no `=` games needed since the key is fixed and the value runs to the end of
/// the line. Anything else becomes '?', and the text is cut at max_detail.
pub fn cleanDetail(dst: []u8, text: []const u8) []const u8 {
    const n = @min(@min(text.len, max_detail), dst.len);
    for (text[0..n], 0..) |ch, i| dst[i] = if (ch >= 0x20 and ch < 0x7f) ch else '?';
    return dst[0..n];
}

pub fn formatInstall(dst: []u8, r: *const Install) ?[]const u8 {
    var db: [max_detail]u8 = undefined;
    const detail = cleanDetail(&db, r.detail);
    return std.fmt.bufPrint(dst, "state={s}\nstep={s}\ncounter={d}\nreason={s}\nmanifest_reason={s}\ndetail={s}\n", .{
        @tagName(r.state), @tagName(r.step), r.counter, r.reason.name(), r.manifest_reason, detail,
    }) catch null;
}

pub fn formatStatus(dst: []u8, s: *const Status) ?[]const u8 {
    var cb: [24]u8 = undefined;
    const counter = if (s.base_counter) |c| std.fmt.bufPrint(&cb, "{d}", .{c}) catch return null else "unknown";
    return std.fmt.bufPrint(dst, "booted={d}\nother={s}\ntrial={s}\narmed={d}\ndeadline={d}\nwindow={d}\nrevert={d}\nbase_counter={s}\n", .{
        s.booted,                  @tagName(s.other), @tagName(s.trial),
        @intFromBool(s.armed),     s.deadline_s,      s.window_s,
        @intFromBool(s.revert_ok), counter,
    }) catch null;
}

fn tag(comptime E: type, text: []const u8) ?E {
    inline for (std.meta.fields(E)) |f| {
        if (std.mem.eql(u8, text, f.name)) return @field(E, f.name);
    }
    return null;
}

fn num(text: []const u8) ?u64 {
    return ct.parseU64Strict(text, std.math.maxInt(u63));
}

fn flag(text: []const u8) ?bool {
    if (std.mem.eql(u8, text, "1")) return true;
    if (std.mem.eql(u8, text, "0")) return false;
    return null;
}

/// Every key once, every value valid; the returned slices point into `text`.
pub fn parseInstall(text: []const u8) ?Install {
    var r = Install{};
    var seen: u8 = 0;
    var it = std.mem.splitScalar(u8, text, '\n');
    while (it.next()) |line| {
        if (line.len == 0) continue;
        const eq = std.mem.indexOfScalar(u8, line, '=') orelse return null;
        const k = line[0..eq];
        const v = line[eq + 1 ..];
        const bit: u8 = if (std.mem.eql(u8, k, "state")) blk: {
            r.state = tag(State, v) orelse return null;
            break :blk 1;
        } else if (std.mem.eql(u8, k, "step")) blk: {
            r.step = tag(Step, v) orelse return null;
            break :blk 2;
        } else if (std.mem.eql(u8, k, "counter")) blk: {
            r.counter = num(v) orelse return null;
            break :blk 4;
        } else if (std.mem.eql(u8, k, "reason")) blk: {
            r.reason = for (std.enums.values(Reason)) |x| {
                if (std.mem.eql(u8, v, x.name())) break x;
            } else return null;
            break :blk 8;
        } else if (std.mem.eql(u8, k, "manifest_reason")) blk: {
            if (v.len > 48) return null;
            for (v) |ch| if (!(std.ascii.isLower(ch) or std.ascii.isDigit(ch) or ch == '-')) return null;
            r.manifest_reason = v;
            break :blk 16;
        } else if (std.mem.eql(u8, k, "detail")) blk: {
            if (v.len > max_detail) return null;
            for (v) |ch| if (ch < 0x20 or ch >= 0x7f) return null;
            r.detail = v;
            break :blk 32;
        } else return null;
        if (seen & bit != 0) return null;
        seen |= bit;
    }
    return if (seen == 63) r else null;
}

pub fn parseStatus(text: []const u8) ?Status {
    var s = Status{};
    var seen: u8 = 0;
    var it = std.mem.splitScalar(u8, text, '\n');
    while (it.next()) |line| {
        if (line.len == 0) continue;
        const eq = std.mem.indexOfScalar(u8, line, '=') orelse return null;
        const k = line[0..eq];
        const v = line[eq + 1 ..];
        const bit: u8 = if (std.mem.eql(u8, k, "booted")) blk: {
            const b = num(v) orelse return null;
            if (b > 2) return null;
            s.booted = @intCast(b);
            break :blk 1;
        } else if (std.mem.eql(u8, k, "other")) blk: {
            s.other = tag(Other, v) orelse return null;
            break :blk 2;
        } else if (std.mem.eql(u8, k, "trial")) blk: {
            s.trial = tag(Trial, v) orelse return null;
            break :blk 4;
        } else if (std.mem.eql(u8, k, "armed")) blk: {
            s.armed = flag(v) orelse return null;
            break :blk 8;
        } else if (std.mem.eql(u8, k, "deadline")) blk: {
            s.deadline_s = num(v) orelse return null;
            break :blk 16;
        } else if (std.mem.eql(u8, k, "window")) blk: {
            s.window_s = num(v) orelse return null;
            break :blk 32;
        } else if (std.mem.eql(u8, k, "revert")) blk: {
            s.revert_ok = flag(v) orelse return null;
            break :blk 64;
        } else if (std.mem.eql(u8, k, "base_counter")) blk: {
            s.base_counter = if (std.mem.eql(u8, v, "unknown")) null else num(v) orelse return null;
            break :blk 128;
        } else return null;
        if (seen & bit != 0) return null;
        seen |= bit;
    }
    return if (seen == 255) s else null;
}

/// The gate's own status line: "armed DEADLINE WINDOW REVERT_VALID", nothing else. The first word
/// is "factory" for the trial of a factory install, which a sign-in keeps.
pub fn parseGate(text: []const u8) ?struct { deadline_s: u64, window_s: u64, revert_ok: bool, factory: bool } {
    const line = std.mem.trimEnd(u8, text, "\n");
    if (std.mem.indexOfScalar(u8, line, '\n') != null) return null;
    var it = std.mem.splitScalar(u8, line, ' ');
    const word = it.next() orelse return null;
    const factory = std.mem.eql(u8, word, "factory");
    if (!factory and !std.mem.eql(u8, word, "armed")) return null;
    const d = num(it.next() orelse return null) orelse return null;
    const w = num(it.next() orelse return null) orelse return null;
    const r = flag(it.next() orelse return null) orelse return null;
    if (it.next() != null) return null;
    return .{ .deadline_s = d, .window_s = w, .revert_ok = r, .factory = factory };
}

/// What `gh_base_slot.sh status` printed, reduced to the three facts the console needs. A line
/// the script never prints is ignored; a missing fact stays unknown.
pub fn parseSlotStatus(text: []const u8, s: *Status) void {
    var it = std.mem.splitScalar(u8, text, '\n');
    while (it.next()) |line| {
        if (std.mem.startsWith(u8, line, "booted slot: 1 ")) s.booted = 1;
        if (std.mem.startsWith(u8, line, "booted slot: 2 ")) s.booted = 2;
        if (std.mem.eql(u8, line, "trial: committed")) s.trial = .committed;
        if (std.mem.startsWith(u8, line, "trial: NOT committed")) s.trial = .uncommitted;
        if (std.mem.eql(u8, line, "other slot content: recorded v2 base")) s.other = .v2;
        if (std.mem.startsWith(u8, line, "other slot content: not a recorded v2 base")) s.other = .legacy;
    }
}

/// The last `REFUSE:` line a root script printed, without its prefix, or the last non-empty line.
pub fn lastRefusal(text: []const u8) []const u8 {
    const marker = "REFUSE: ";
    if (std.mem.lastIndexOf(u8, text, marker)) |at| {
        const rest = text[at + marker.len ..];
        const end = std.mem.indexOfScalar(u8, rest, '\n') orelse rest.len;
        return rest[0..end];
    }
    const t = std.mem.trimEnd(u8, text, "\n ");
    const start = if (std.mem.lastIndexOfScalar(u8, t, '\n')) |nl| nl + 1 else 0;
    return t[start..];
}

test "install report round trip, and anything outside the vocabulary is no report" {
    var b: [max_bytes]u8 = undefined;
    const r = Install{ .state = .failed, .step = .write, .counter = 7, .reason = .write_refused, .detail = "slot 2 is\tmounted\n" };
    const text = formatInstall(&b, &r).?;
    const p = parseInstall(text).?;
    try std.testing.expectEqual(State.failed, p.state);
    try std.testing.expectEqual(Step.write, p.step);
    try std.testing.expectEqual(@as(u64, 7), p.counter);
    try std.testing.expectEqual(Reason.write_refused, p.reason);
    try std.testing.expectEqualStrings("slot 2 is?mounted?", p.detail);
    var w: [max_bytes]u8 = undefined;
    for ([_][]const u8{ "state=done\n", "reason=whatever\n", "counter=-1\n", "extra=1\n", "state=running\n" }) |bad| {
        const x = std.mem.replaceOwned(u8, std.testing.allocator, text, "state=failed\n", bad) catch unreachable;
        defer std.testing.allocator.free(x);
        if (std.mem.eql(u8, bad, "state=running\n")) {
            try std.testing.expect(parseInstall(x) != null);
        } else try std.testing.expect(parseInstall(x) == null);
    }
    // Duplicate keys and a missing key are both refused.
    const dup = try std.fmt.bufPrint(&w, "{s}state=failed\n", .{text});
    try std.testing.expect(parseInstall(dup) == null);
    try std.testing.expect(parseInstall("state=running\n") == null);
}

test "status report round trip, gate line and slot script output" {
    var s = Status{};
    parseSlotStatus(
        \\booted slot: 1 (rootfs = mtd4)
        \\other slot: 2 (rootfs2 = mtd5)
        \\trial: NOT committed (writes refused)
        \\other slot content: not a recorded v2 base (1.2.0, another image, or an interrupted write); a write needs --replace-legacy-slot
    , &s);
    try std.testing.expectEqual(@as(u8, 1), s.booted);
    try std.testing.expectEqual(Trial.uncommitted, s.trial);
    try std.testing.expectEqual(Other.legacy, s.other);
    const g = parseGate("armed 1960 1800 1\n").?;
    try std.testing.expectEqual(@as(u64, 1960), g.deadline_s);
    try std.testing.expect(g.revert_ok and !g.factory);
    try std.testing.expect(parseGate("factory 3660 3600 1\n").?.factory);
    for ([_][]const u8{ "armed 1 2", "armed 1 2 3", "disarmed 1 2 1", "factory 1 2", "armed 1 2 1 x", "armed 1 2 1\nx", "" }) |bad| {
        try std.testing.expect(parseGate(bad) == null);
    }
    s.armed = true;
    s.deadline_s = g.deadline_s;
    s.window_s = g.window_s;
    s.revert_ok = true;
    s.base_counter = 4;
    var b: [max_bytes]u8 = undefined;
    const p = parseStatus(formatStatus(&b, &s).?).?;
    try std.testing.expectEqual(@as(?u64, 4), p.base_counter);
    try std.testing.expectEqual(@as(u64, 1960), p.deadline_s);
    try std.testing.expect(p.armed and p.revert_ok);
    s.base_counter = null;
    try std.testing.expectEqual(@as(?u64, null), parseStatus(formatStatus(&b, &s).?).?.base_counter);
    try std.testing.expect(parseStatus("booted=3\n") == null);
}

test "the last refusal is what a failed write reports" {
    try std.testing.expectEqualStrings("slot 2 is mounted", lastRefusal("gh-base-slot: x\ngh-base-slot: REFUSE: slot 2 is mounted\n"));
    try std.testing.expectEqualStrings("last", lastRefusal("first\nlast\n"));
    try std.testing.expectEqualStrings("", lastRefusal(""));
}
