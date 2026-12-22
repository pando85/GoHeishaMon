//! Physically confirmed web password change: root's half.
//!
//! Whoever stands at the device must be able to sign in. The login page takes a new password
//! from someone with no session and no old password, and nothing changes until a person holds
//! WPS on the device. This module is what makes that press mean something the network-facing
//! manager cannot fake:
//!
//!   manager (uid 423)  keeps the new verifier in RAM (pwreset_api.zig) and asks the helper for
//!                      `password-request`. It passes nothing: root makes up the request id.
//!   helper (root)      `password-request`: writes the ONE pending record (root, 0600) under
//!                      /var/run/goheishamon-manager and a copy the manager can read
//!                      (root:ghmmanager 0640). Refuses while any request is waiting.
//!                      `password-report`: closes a request whose window has passed.
//!   buttons (root)     sees the pending record, blinks the LED purple, and after the WPS hold
//!                      runs `password-confirm --press-ms N`. No helper operation reaches it.
//!
//! The manager then finds its own request id confirmed in root's report and installs the
//! verifier it kept. Neither file holds anything secret: an id, a state and three times.
//!
//! A pending request is never replaced, and after one ends no new one is accepted for
//! `quiet_ms`: a person who presses a moment too late must not confirm a request somebody else
//! made in the meantime. The SSH key request (sshkeys.zig) shares the lock and the rule, so at
//! most one request of either kind is ever waiting for a press. Everything lives on tmpfs and is
//! gone after a reboot. docs/device-management.md has the threat analysis.

const std = @import("std");
const app = @import("app.zig");
const ct = @import("ct.zig");
const sshkeys = @import("sshkeys.zig");
const sys = @import("sys.zig");

pub const window_ms: u64 = 120_000;
/// How long after expiry a confirmation for a press made inside the window still counts.
pub const confirm_grace_ms: u64 = sshkeys.confirm_grace_ms;
/// No new request for this long after one ends, however it ended.
pub const quiet_ms: u64 = 30_000;

pub const request_name = "password-request";
pub const report_name = "password-report";
pub const default_dir = sshkeys.default_dir;
pub const default_report_path = default_dir ++ "/" ++ report_name;
pub const id_len: usize = 32;
pub const max_record_bytes: usize = 512;

pub const State = enum { none, pending, confirmed, refused, expired };

/// Why a request ended, or why a new one was not accepted. Fixed tokens.
pub const Reason = enum {
    none,
    expired,
    press_before_request,
    press_after_expiry,
    no_request,
    /// Not accepted: a password request is already waiting.
    request_pending,
    /// Not accepted: a root SSH key request is waiting.
    ssh_key_request_pending,
    /// Not accepted yet: a request ended less than `quiet_ms` ago.
    quiet_period,

    pub fn text(self: Reason) []const u8 {
        return switch (self) {
            inline else => |r| comptime blk: {
                var out: [@tagName(r).len]u8 = undefined;
                for (@tagName(r), 0..) |ch, i| out[i] = if (ch == '_') '-' else ch;
                const final = out;
                break :blk &final;
            },
        };
    }

    pub fn parse(s: []const u8) ?Reason {
        for (std.enums.values(Reason)) |r| if (std.mem.eql(u8, r.text(), s)) return r;
        return null;
    }
};

pub const Id = [id_len]u8;
pub const no_id: Id = [_]u8{'0'} ** id_len;

/// The one request. All times are CLOCK_MONOTONIC milliseconds, which root, the button daemon
/// and the manager read alike.
pub const Record = struct {
    id: Id = no_id,
    state: State = .none,
    reason: Reason = .none,
    created_ms: u64 = 0,
    expires_ms: u64 = 0,
    closed_ms: u64 = 0,

    pub fn pendingAt(self: *const Record, now: u64) bool {
        return self.state == .pending and now < self.expires_ms;
    }

    /// The moment from which another request may be accepted.
    pub fn freeAt(self: *const Record) u64 {
        return switch (self.state) {
            .none => 0,
            .pending => self.expires_ms +| quiet_ms,
            else => self.closed_ms +| quiet_ms,
        };
    }

    fn close(self: *Record, state: State, reason: Reason, at: u64) void {
        self.state = state;
        self.reason = reason;
        self.closed_ms = at;
    }
};

/// What the manager may read: the record, and why root last turned a new request away.
pub const Report = struct {
    rec: Record = .{},
    blocked: Reason = .none,
    free_at_ms: u64 = 0,
};

const request_magic = "ghm-password-request v=1";
const report_magic = "ghm-password-report v=1";

pub fn formatRecord(r: *const Record, out: []u8) ?[]const u8 {
    return formatWith(request_magic, r, out);
}

fn formatWith(magic: []const u8, r: *const Record, out: []u8) ?[]const u8 {
    return std.fmt.bufPrint(out, "{s}\nid={s}\nstate={s}\nreason={s}\ncreated_ms={d}\nexpires_ms={d}\nclosed_ms={d}\n", .{
        magic, &r.id, @tagName(r.state), r.reason.text(), r.created_ms, r.expires_ms, r.closed_ms,
    }) catch null;
}

pub fn formatReport(r: *const Report, out: []u8) ?[]const u8 {
    const head = formatWith(report_magic, &r.rec, out) orelse return null;
    const tail = std.fmt.bufPrint(out[head.len..], "blocked={s}\nfree_at_ms={d}\n", .{ r.blocked.text(), r.free_at_ms }) catch return null;
    return out[0 .. head.len + tail.len];
}

/// Exactly what `formatRecord` writes, field for field, in order. Anything else is no record.
pub fn parseRecord(text: []const u8) ?Record {
    var it = std.mem.splitScalar(u8, text, '\n');
    const r = parseWith(request_magic, &it) orelse return null;
    return if (atEnd(&it)) r else null;
}

pub fn parseReport(text: []const u8) ?Report {
    var it = std.mem.splitScalar(u8, text, '\n');
    var r = Report{ .rec = parseWith(report_magic, &it) orelse return null };
    r.blocked = Reason.parse(field(it.next(), "blocked=") orelse return null) orelse return null;
    r.free_at_ms = time(it.next(), "free_at_ms=") orelse return null;
    return if (atEnd(&it)) r else null;
}

const Lines = std.mem.SplitIterator(u8, .scalar);

fn atEnd(it: *Lines) bool {
    return std.mem.eql(u8, it.next() orelse return false, "") and it.next() == null;
}

fn parseWith(magic: []const u8, it: *Lines) ?Record {
    if (!std.mem.eql(u8, it.next() orelse return null, magic)) return null;
    var r = Record{};
    const id = field(it.next(), "id=") orelse return null;
    if (id.len != id_len) return null;
    for (id) |ch| switch (ch) {
        '0'...'9', 'a'...'f' => {},
        else => return null,
    };
    @memcpy(&r.id, id);
    r.state = std.meta.stringToEnum(State, field(it.next(), "state=") orelse return null) orelse return null;
    r.reason = Reason.parse(field(it.next(), "reason=") orelse return null) orelse return null;
    r.created_ms = time(it.next(), "created_ms=") orelse return null;
    r.expires_ms = time(it.next(), "expires_ms=") orelse return null;
    r.closed_ms = time(it.next(), "closed_ms=") orelse return null;
    if (r.state != .none and (std.mem.eql(u8, &r.id, &no_id) or
        r.expires_ms <= r.created_ms or r.expires_ms - r.created_ms != window_ms)) return null;
    return r;
}

fn field(line: ?[]const u8, name: []const u8) ?[]const u8 {
    const l = line orelse return null;
    return if (std.mem.startsWith(u8, l, name)) l[name.len..] else null;
}

fn time(line: ?[]const u8, name: []const u8) ?u64 {
    return ct.parseU64Strict(field(line, name) orelse return null, std.math.maxInt(u63));
}

/// The rule a confirmation is judged by: the press began after the request existed and before it
/// expired, and the confirmation arrives soon after.
pub fn judge(r: *const Record, press_ms: u64, now_ms: u64) Reason {
    if (r.state != .pending) return .no_request;
    if (press_ms <= r.created_ms or press_ms > now_ms) return .press_before_request;
    if (press_ms >= r.expires_ms) return .press_after_expiry;
    if (now_ms >= r.expires_ms +| confirm_grace_ms) return .expired;
    return .none;
}

// ---------------------------------------------------------------------------
// root side
// ---------------------------------------------------------------------------

pub const Root = struct {
    dir: []const u8 = default_dir,
    report_gid: u32 = app.manager_gid,
    owner: u32 = 0,
    now_ms: ?u64 = null,

    fn now(self: *const Root) u64 {
        return self.now_ms orelse sys.monotonicMs();
    }
};

pub const Outcome = enum(u8) { ok = 0, refused = 1, usage = 2, unsafe = 3 };

/// Set only when running as root: the host suites must not write into the build machine's log.
var audit_syslog = false;

fn audit(comptime fmt: []const u8, args: anytype) void {
    var buf: [160]u8 = undefined;
    const msg = std.fmt.bufPrintZ(&buf, fmt, args) catch return;
    sys.logMsg("password", msg);
    if (!audit_syslog) return;
    // LOG_AUTH | LOG_NOTICE. States and reasons only.
    std.c.openlog("goheishamon-manager", 0x01, 4 << 3);
    std.c.syslog((4 << 3) | 5, "password: %s", msg.ptr);
}

const Loaded = union(enum) { ok: Record, unsafe };

/// The record under the lock. A missing one is "no request"; one that exists and cannot be
/// believed is `unsafe`, and every verb stops there instead of writing over it.
fn load(dir: sys.Fd, owner: u32) Loaded {
    var buf: [max_record_bytes]u8 = undefined;
    return switch (sshkeys.loadPrivate(dir, request_name, owner, &.{0o600}, &buf)) {
        .ok => |text| if (parseRecord(text)) |r| .{ .ok = r } else .unsafe,
        .absent => .{ .ok = .{} },
        else => .unsafe,
    };
}

/// Whether an SSH key request must wait for the password request to be over. A confirmed one
/// does not make it wait: the password just changed, so nobody with the old one can ask.
pub fn blocksSshKey(dir: sys.Fd, owner: u32, now: u64) bool {
    return switch (load(dir, owner)) {
        .unsafe => true,
        .ok => |r| switch (r.state) {
            .none, .confirmed => false,
            else => now < r.freeAt(),
        },
    };
}

const Ctx = struct {
    root: *const Root,
    l: sshkeys.Locked,
    rec: Record,

    fn open(root: *const Root) ?Ctx {
        const l = sshkeys.Locked.open(root.dir, root.owner) orelse return null;
        return switch (load(l.dir, root.owner)) {
            .ok => |r| .{ .root = root, .l = l, .rec = r },
            .unsafe => {
                l.close();
                audit("record not believable; nothing done", .{});
                return null;
            },
        };
    }

    fn save(self: *Ctx) bool {
        var out: [max_record_bytes]u8 = undefined;
        const text = formatRecord(&self.rec, &out) orelse return false;
        return sshkeys.replaceAt(self.l.dir, request_name, text, 0o600, self.root.owner, null);
    }

    fn publish(self: *Ctx, blocked: Reason, free_at: u64) bool {
        var out: [max_record_bytes]u8 = undefined;
        const rep = Report{ .rec = self.rec, .blocked = blocked, .free_at_ms = free_at };
        const text = formatReport(&rep, &out) orelse return false;
        return sshkeys.replaceAt(self.l.dir, report_name, text, 0o640, self.root.owner, self.root.report_gid);
    }

    /// A request whose window has closed ended when it closed, not when somebody looked.
    fn expire(self: *Ctx, now: u64) bool {
        if (self.rec.state != .pending or now < self.rec.expires_ms) return true;
        self.rec.close(.expired, .expired, self.rec.expires_ms);
        audit("request expired", .{});
        return self.save();
    }
};

const Blocked = struct { why: Reason, free_at: u64 };

fn blockedBy(c: *const Ctx, now: u64) ?Blocked {
    if (c.rec.state == .pending) return .{ .why = .request_pending, .free_at = c.rec.freeAt() };
    if (now < c.rec.freeAt()) return .{ .why = .quiet_period, .free_at = c.rec.freeAt() };
    switch (sshkeys.peek(c.l.dir, c.root.owner)) {
        .absent => {},
        .unsafe => return .{ .why = .ssh_key_request_pending, .free_at = now +| quiet_ms },
        .record => |r| {
            // The SSH record does not say when it was closed, so its whole window counts.
            const free = r.expires_ms +| quiet_ms;
            if (r.state != .none and now < free) return .{
                .why = if (r.state == .pending) .ssh_key_request_pending else .quiet_period,
                .free_at = free,
            };
        },
    }
    return null;
}

/// `password-request`: open the one request, or refuse and say until when.
pub fn request(root: *const Root) Outcome {
    var c = Ctx.open(root) orelse return .unsafe;
    defer c.l.close();
    const now = root.now();
    if (!c.expire(now)) return .unsafe;
    if (blockedBy(&c, now)) |b| {
        _ = c.publish(b.why, b.free_at);
        audit("request refused reason={s}", .{b.why.text()});
        return .refused;
    }
    var next = Record{ .state = .pending, .created_ms = now, .expires_ms = now + window_ms };
    next.id = newId() orelse return .unsafe;
    c.rec = next;
    // The report first: if it cannot be written nothing is left pending behind it.
    if (!c.publish(.none, 0) or !c.save()) {
        c.rec.close(.refused, .none, now);
        _ = c.save();
        _ = c.publish(.none, 0);
        return .unsafe;
    }
    audit("request pending window_s={d}", .{window_ms / 1000});
    return .ok;
}

/// `password-report`: close a request whose window has passed and republish.
pub fn report(root: *const Root) Outcome {
    var c = Ctx.open(root) orelse return .unsafe;
    defer c.l.close();
    if (!c.expire(root.now())) return .unsafe;
    return if (c.publish(.none, 0)) .ok else .unsafe;
}

/// `password-confirm --press-ms N`: run by the button daemon when a person made the gesture, and
/// by nothing else. It only records the press; the manager installs what it kept for this id.
pub fn confirm(root: *const Root, press_ms: u64) Outcome {
    var c = Ctx.open(root) orelse return .unsafe;
    defer c.l.close();
    const now = root.now();
    if (c.rec.state != .pending) {
        audit("press ignored: no pending request", .{});
        return .refused;
    }
    const verdict = judge(&c.rec, press_ms, now);
    switch (verdict) {
        .none => c.rec.close(.confirmed, .none, now),
        .expired, .press_after_expiry => c.rec.close(.expired, verdict, now),
        else => c.rec.close(.refused, verdict, now),
    }
    // Durable as closed before anybody is told: a press is used up exactly once.
    if (!c.save() or !c.publish(.none, 0)) return .unsafe;
    if (verdict != .none) {
        audit("press refused reason={s}", .{verdict.text()});
        return .refused;
    }
    audit("press accepted", .{});
    return .ok;
}

/// Names one request. Not a secret (it is in a file the manager reads), only never repeated.
fn newId() ?Id {
    const fd = sys.openReadNoFollow("/dev/urandom") catch return null;
    defer sys.closeFd(fd);
    var raw: [id_len / 2]u8 = undefined;
    var n: usize = 0;
    while (n < raw.len) {
        const got = std.posix.read(fd, raw[n..]) catch return null;
        if (got == 0) return null;
        n += got;
    }
    var out: Id = undefined;
    _ = ct.hexEncode(&out, &raw) catch return null;
    return if (std.mem.eql(u8, &out, &no_id)) null else out;
}

pub fn isVerb(verb: []const u8) bool {
    for ([_][]const u8{ "password-request", "password-report", "password-confirm" }) |v| {
        if (std.mem.eql(u8, v, verb)) return true;
    }
    return false;
}

/// The command line. Every override is for the host suites and needs `--dir`; without it the
/// verb uses the packaged paths and refuses to run as anyone but root.
pub fn cli(verb: []const u8, it: anytype) u8 {
    const usage = @intFromEnum(Outcome.usage);
    var root = Root{};
    var press: ?u64 = null;
    var test_paths = false;
    while (it.next()) |arg| {
        const v = it.next() orelse return usage;
        if (v.len == 0 or v.len >= 256) return usage;
        if (std.mem.eql(u8, arg, "--dir")) {
            root.dir = v;
            test_paths = true;
        } else if (std.mem.eql(u8, arg, "--group")) {
            root.report_gid = @intCast(ct.parseU64Strict(v, std.math.maxInt(u32)) orelse return usage);
        } else if (std.mem.eql(u8, arg, "--now-ms")) {
            root.now_ms = ct.parseU64Strict(v, std.math.maxInt(u62)) orelse return usage;
        } else if (std.mem.eql(u8, arg, "--press-ms")) {
            press = ct.parseU64Strict(v, std.math.maxInt(u62)) orelse return usage;
        } else return usage;
    }
    const euid: u32 = @intCast(std.c.geteuid());
    if (!test_paths and (euid != 0 or root.now_ms != null or root.report_gid != app.manager_gid)) {
        sys.logMsg("password", "refused: must run as root with the packaged paths");
        return usage;
    }
    root.owner = euid;
    audit_syslog = euid == 0;
    const confirming = std.mem.eql(u8, verb, "password-confirm");
    if (confirming != (press != null)) return usage;
    return @intFromEnum(if (confirming)
        confirm(&root, press.?)
    else if (std.mem.eql(u8, verb, "password-request"))
        request(&root)
    else if (std.mem.eql(u8, verb, "password-report"))
        report(&root)
    else
        Outcome.usage);
}

// ---------------------------------------------------------------------------
// tests
// ---------------------------------------------------------------------------

const tt = std.testing;

test "records and reports round-trip and refuse anything else" {
    var r = Record{ .state = .pending, .created_ms = 7, .expires_ms = 7 + window_ms };
    r.id = "0123456789abcdef0123456789abcdef".*;
    var buf: [max_record_bytes]u8 = undefined;
    const text = formatRecord(&r, &buf).?;
    try tt.expectEqualDeep(r, parseRecord(text).?);
    try tt.expect(parseRecord(text[0 .. text.len - 1]) == null);
    try tt.expect(parseReport(text) == null);
    var other: [max_record_bytes]u8 = undefined;
    try tt.expect(parseRecord(try std.fmt.bufPrint(&other, "{s}x=1\n", .{text})) == null);
    // A pending record needs a real id and exactly the window root writes.
    r.expires_ms += 1;
    try tt.expect(parseRecord(formatRecord(&r, &buf).?) == null);
    r.expires_ms -= 1;
    r.id = no_id;
    try tt.expect(parseRecord(formatRecord(&r, &buf).?) == null);
    r.id[0] = 'A';
    try tt.expect(parseRecord(formatRecord(&r, &buf).?) == null);

    const rep = Report{ .rec = .{}, .blocked = .quiet_period, .free_at_ms = 99 };
    const rt = formatReport(&rep, &buf).?;
    try tt.expectEqualDeep(rep, parseReport(rt).?);
    try tt.expect(parseReport(rt[0 .. rt.len - 1]) == null);
    try tt.expect(parseReport("") == null);
    for (std.enums.values(Reason)) |why| try tt.expectEqual(why, Reason.parse(why.text()).?);
}

test "a press counts only when it began inside the window" {
    var r = Record{ .state = .pending, .created_ms = 10_000, .expires_ms = 10_000 + window_ms };
    try tt.expectEqual(Reason.none, judge(&r, 10_001, 10_001));
    try tt.expectEqual(Reason.none, judge(&r, r.expires_ms - 1, r.expires_ms + 4_000));
    try tt.expectEqual(Reason.press_before_request, judge(&r, 10_000, 15_000));
    try tt.expectEqual(Reason.press_before_request, judge(&r, 20_000, 15_000));
    try tt.expectEqual(Reason.press_after_expiry, judge(&r, r.expires_ms, r.expires_ms + 1));
    try tt.expectEqual(Reason.expired, judge(&r, 12_000, r.expires_ms + confirm_grace_ms));
    r.state = .confirmed;
    try tt.expectEqual(Reason.no_request, judge(&r, 12_000, 15_000));
}

const scratch = struct {
    const dir = "/tmp/opencode/ghm-pwreset-test";
    const files = [_][*:0]const u8{
        dir ++ "/" ++ request_name,                dir ++ "/" ++ report_name,
        dir ++ "/." ++ request_name ++ ".ghm-new", dir ++ "/." ++ report_name ++ ".ghm-new",
        dir ++ "/" ++ sshkeys.request_name,        dir ++ "/" ++ sshkeys.lock_name,
        dir ++ "/" ++ sshkeys.report_name,         dir ++ "/" ++ sshkeys.candidate_name,
    };
    fn clean() void {
        for (files) |f| _ = std.c.unlink(f);
        _ = std.c.rmdir(dir);
    }
    fn setup() !Root {
        clean();
        _ = std.c.mkdir("/tmp/opencode", 0o755);
        if (std.c.mkdir(dir, 0o700) != 0) return error.Mkdir;
        _ = std.c.chmod(dir, 0o750);
        return .{
            .dir = dir,
            .report_gid = @intCast(std.c.getegid()),
            .owner = @intCast(std.c.geteuid()),
            .now_ms = 1_000_000,
        };
    }
    var buf: [max_record_bytes]u8 = undefined;
    fn read() !Report {
        return parseReport(try sys.readSmallFile(dir ++ "/" ++ report_name, &buf)) orelse error.BadReport;
    }
    fn at(root: Root, now: u64) Root {
        var r = root;
        r.now_ms = now;
        return r;
    }
};

test "one request, never replaced, used up by one press, then quiet" {
    const root = try scratch.setup();
    defer scratch.clean();
    // Nothing pending: a press confirms nothing and leaves no record.
    try tt.expectEqual(Outcome.refused, confirm(&root, 999_000));
    try tt.expect(sys.fileSize(scratch.dir ++ "/" ++ request_name) == null);

    try tt.expectEqual(Outcome.ok, request(&root));
    const first = try scratch.read();
    try tt.expectEqual(State.pending, first.rec.state);
    try tt.expectEqual(@as(u64, 1_000_000 + window_ms), first.rec.expires_ms);
    // A second request is refused and the first keeps its id and its window.
    try tt.expectEqual(Outcome.refused, request(&scratch.at(root, 1_050_000)));
    const second = try scratch.read();
    try tt.expectEqualDeep(first.rec, second.rec);
    try tt.expectEqual(Reason.request_pending, second.blocked);
    try tt.expectEqual(@as(u64, 1_000_000 + window_ms + quiet_ms), second.free_at_ms);

    // The press: accepted once, never twice.
    try tt.expectEqual(Outcome.ok, confirm(&scratch.at(root, 1_054_000), 1_051_000));
    const done = try scratch.read();
    try tt.expectEqual(State.confirmed, done.rec.state);
    try tt.expectEqualStrings(&first.rec.id, &done.rec.id);
    try tt.expectEqual(Outcome.refused, confirm(&scratch.at(root, 1_054_500), 1_051_000));
    try tt.expectEqual(State.confirmed, (try scratch.read()).rec.state);

    // Quiet for 30 s after it closed, then a new request with a new id.
    try tt.expectEqual(Outcome.refused, request(&scratch.at(root, 1_054_000 + quiet_ms - 1)));
    try tt.expectEqual(Reason.quiet_period, (try scratch.read()).blocked);
    try tt.expectEqual(Outcome.ok, request(&scratch.at(root, 1_054_000 + quiet_ms)));
    try tt.expect(!std.mem.eql(u8, &first.rec.id, &(try scratch.read()).rec.id));
}

test "early, late and unanswered requests change nothing and still count as ended" {
    const root = try scratch.setup();
    defer scratch.clean();
    try tt.expectEqual(Outcome.ok, request(&root));
    // Held since before the request existed.
    try tt.expectEqual(Outcome.refused, confirm(&scratch.at(root, 1_002_000), 1_000_000));
    try tt.expectEqual(Reason.press_before_request, (try scratch.read()).rec.reason);
    // And that request cannot be confirmed any more.
    try tt.expectEqual(Outcome.refused, confirm(&scratch.at(root, 1_005_000), 1_004_000));

    const later = scratch.at(root, 2_000_000);
    try tt.expectEqual(Outcome.ok, request(&later));
    const end = 2_000_000 + window_ms;
    try tt.expectEqual(Outcome.refused, confirm(&scratch.at(root, end + 2_000), end + 1));
    try tt.expectEqual(State.expired, (try scratch.read()).rec.state);

    // Nobody pressed: the report closes it as of its expiry, and a late press finds nothing, not
    // even when somebody tries to open a new request first.
    const third = scratch.at(root, 3_000_000);
    try tt.expectEqual(Outcome.ok, request(&third));
    const late = 3_000_000 + window_ms + 20_000;
    try tt.expectEqual(Outcome.ok, report(&scratch.at(root, late)));
    const exp = try scratch.read();
    try tt.expectEqual(State.expired, exp.rec.state);
    try tt.expectEqual(3_000_000 + window_ms, exp.rec.closed_ms);
    try tt.expectEqual(Outcome.refused, request(&scratch.at(root, late)));
    try tt.expectEqual(Outcome.refused, confirm(&scratch.at(root, late + 2_000), late + 1));
    try tt.expectEqual(Outcome.ok, request(&scratch.at(root, 3_000_000 + window_ms + quiet_ms)));
}

test "password and SSH key requests exclude each other" {
    const root = try scratch.setup();
    defer scratch.clean();
    const fp = "SHA256:YqYdZ3AtczyrFvm68hVROcicsC1+zAwbkdgiIEVl5Z0";
    var b: [512]u8 = undefined;
    const ssh = scratch.dir ++ "/" ++ sshkeys.request_name;
    // An SSH request is pending: refused, and it is left exactly as it was.
    const pending = try std.fmt.bufPrint(&b, "ghm-sshkey-request v=1\nop=remove\nstate=pending\nreason=none\ncreated_ms=990000\nexpires_ms=1110000\nfp={s}\nkey=\n", .{fp});
    try sys.writePrivateFile(ssh, pending);
    try tt.expectEqual(Outcome.refused, request(&root));
    try tt.expectEqual(Reason.ssh_key_request_pending, (try scratch.read()).blocked);
    try tt.expectEqual(State.none, (try scratch.read()).rec.state);
    var back: [512]u8 = undefined;
    try tt.expectEqualStrings(pending, try sys.readSmallFile(ssh, &back));
    // A record root cannot make sense of blocks too.
    try sys.writePrivateFile(ssh, "nonsense\n");
    try tt.expectEqual(Outcome.refused, request(&root));
    _ = std.c.unlink(ssh);

    // A password request is pending: the SSH verb refuses with its own reason.
    try tt.expectEqual(Outcome.ok, request(&root));
    const mine = try scratch.read();
    const sroot = sshkeys.Root{
        .dir = scratch.dir,
        .keys = scratch.dir ++ "/no-keys",
        .candidate_dir = scratch.dir,
        .candidate_uid = root.owner,
        .report_gid = root.report_gid,
        .dropbear_init = "",
        .owner = root.owner,
        .now_ms = 1_010_000,
    };
    try tt.expectEqual(sshkeys.Outcome.refused, sshkeys.request(&sroot));
    var rb: [sshkeys.max_report_bytes]u8 = undefined;
    const srep = sshkeys.parseReport(try sys.readSmallFile(scratch.dir ++ "/" ++ sshkeys.report_name, &rb)).?;
    try tt.expectEqual(sshkeys.Reason.other_request_pending, srep.reason);
    try tt.expectEqual(sshkeys.State.refused, srep.state);
    try tt.expectEqualDeep(mine.rec, (try scratch.read()).rec);
    // The SSH verb cannot confirm the password request, whatever time it is given.
    try tt.expectEqual(sshkeys.Outcome.refused, sshkeys.confirm(&sroot, 1_005_000));
    try tt.expectEqual(State.pending, (try scratch.read()).rec.state);
    // Once the password was confirmed the SSH side is free again; after an expiry it waits.
    const l = sshkeys.Locked.open(scratch.dir, root.owner).?;
    try tt.expect(blocksSshKey(l.dir, root.owner, 1_000_000 + window_ms + quiet_ms - 1));
    try tt.expect(!blocksSshKey(l.dir, root.owner, 1_000_000 + window_ms + quiet_ms));
    l.close();
    try tt.expectEqual(Outcome.ok, confirm(&scratch.at(root, 1_012_000), 1_010_500));
    const l2 = sshkeys.Locked.open(scratch.dir, root.owner).?;
    defer l2.close();
    try tt.expect(!blocksSshKey(l2.dir, root.owner, 1_012_001));
}

test "a record or directory somebody else could change is never acted on" {
    const root = try scratch.setup();
    defer scratch.clean();
    const rec = scratch.dir ++ "/" ++ request_name;
    try tt.expectEqual(Outcome.ok, request(&root));
    _ = std.c.chmod(rec, 0o660);
    try tt.expectEqual(Outcome.unsafe, confirm(&scratch.at(root, 1_002_000), 1_001_000));
    try tt.expectEqual(Outcome.unsafe, report(&root));
    try tt.expectEqual(Outcome.unsafe, request(&scratch.at(root, 9_000_000)));
    _ = std.c.chmod(rec, 0o600);
    _ = std.c.chmod(scratch.dir, 0o770);
    try tt.expectEqual(Outcome.unsafe, confirm(&scratch.at(root, 1_002_000), 1_001_000));
    _ = std.c.chmod(scratch.dir, 0o750);
    try tt.expectEqual(Outcome.ok, confirm(&scratch.at(root, 1_002_000), 1_001_000));
}
