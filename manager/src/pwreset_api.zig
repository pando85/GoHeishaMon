//! /api/password-request: set the web password from the login page with the button on the device.
//!
//! The browser has no session and proves nothing. It sends the new password twice; the manager
//! asks root to open the one pending request (pwreset.zig), derives the verifier and keeps it in
//! RAM under root's request id. If root then reports that id as confirmed by a WPS press, `tick`
//! installs the verifier. If it does not, or the manager restarts, the verifier is gone and
//! nothing has changed. The password itself is never stored, logged or sent anywhere.
//!
//! The browser that asked holds a random cookie, and only its hash is kept here. That browser is
//! the only one told to press the button and the only one told how it ended. Everybody else hears
//! that somebody else's request is waiting: a person must not confirm a password they did not
//! type.

const std = @import("std");
const api = @import("api.zig");
const app = @import("app.zig");
const ct = @import("ct.zig");
const entropy = @import("entropy.zig");
const http = @import("http.zig");
const kdf = @import("kdf.zig");
const pwreset = @import("pwreset.zig");
const runtime = @import("runtime.zig");
const sys = @import("sys.zig");

/// Spacing between two requests that reach root. While one is waiting, and for a while after,
/// root's own report turns the next one away before this matters.
pub const min_request_interval_ms: u64 = 3_000;
/// How long a confirmed password may wait for another enrollment on the device to finish.
pub const apply_window_ms: u64 = 60_000;
/// Longer than any request and its outcome are of interest.
const cookie_max_age_s: u64 = 300;

const Phase = enum { idle, waiting, confirmed, expired, refused, failed };

/// The one request this process knows. Root's record decides whether it was confirmed.
const Live = struct {
    phase: Phase = .idle,
    /// Fixed token saying why it ended.
    reason: []const u8 = "none",
    id: pwreset.Id = pwreset.no_id,
    token_hash: [32]u8 = [_]u8{0} ** 32,
    verifier: ?kdf.Verifier = null,
    expires_ms: u64 = 0,

    fn wipe(self: *Live) void {
        if (self.verifier) |*v| {
            ct.zeroBytes(&v.hash);
            ct.zeroBytes(&v.salt);
        }
        self.verifier = null;
    }

    fn end(self: *Live, phase: Phase, reason: []const u8) void {
        self.wipe();
        self.phase = phase;
        self.reason = reason;
    }
};

var live = Live{};
var last_request_ms: ?u64 = null;

/// Root's report, if it is root's: a regular single-link file of the configured owner and group
/// at exactly 0640, reached without following a link. Anything else is no report.
fn readReport(rt: *runtime.Runtime) ?pwreset.Report {
    const fd = sys.openReadNoFollow(rt.cfg.password_report) catch return null;
    defer sys.closeFd(fd);
    if (!sys.rootReportOk(fd, rt.cfg.password_report_uid, rt.cfg.password_report_gid, 0o640)) {
        sys.logMsg("password", "report not owned by root");
        return null;
    }
    var buf: [pwreset.max_record_bytes]u8 = undefined;
    const n = sys.readBounded(fd, &buf) catch return null;
    return pwreset.parseReport(buf[0..n]);
}

const Blocked = struct { why: pwreset.Reason, wait_ms: u64 };

/// Why root would turn a new request away right now, as far as its last report says.
fn blockedNow(r: *const pwreset.Report, now: u64) ?Blocked {
    if (r.rec.pendingAt(now)) return .{ .why = .request_pending, .wait_ms = r.rec.freeAt() - now };
    if (now < r.rec.freeAt()) return .{ .why = .quiet_period, .wait_ms = r.rec.freeAt() - now };
    if (r.blocked != .none and now < r.free_at_ms) return .{ .why = r.blocked, .wait_ms = r.free_at_ms - now };
    return null;
}

fn refuse(scratch: *api.Scratch, b: Blocked) []const u8 {
    return api.retryAfter(scratch, if (b.why == .quiet_period) 429 else 409, b.why.text(), b.wait_ms);
}

fn hashToken(token: []const u8) [32]u8 {
    var out: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(token, &out, .{});
    return out;
}

/// Whether this browser made the request this process knows.
fn mine(req: *const http.Request) bool {
    if (live.phase == .idle) return false;
    const presented = req.cookie(app.password_request_cookie_name) orelse return false;
    return ct.eql(&hashToken(presented), &live.token_hash);
}

/// GET /api/password-request
///
///   pending     yours: press now, `remaining_ms` left
///   confirmed, expired, refused, failed      yours: how it ended, with `reason`
///   other       somebody else's request is waiting: do not press
///   lost        you asked, but the manager restarted since: nothing changed, ask again
///   none        nothing is waiting
pub fn get(scratch: *api.Scratch, rt: *runtime.Runtime, req: *const http.Request, now: u64) []const u8 {
    var j = api.Json{ .buf = &scratch.body };
    j.raw("{");
    if (mine(req)) {
        j.keyStr("state", if (live.phase == .waiting) "pending" else @tagName(live.phase));
        j.keyStr("reason", live.reason);
        j.keyNum("remaining_ms", if (live.phase == .waiting) live.expires_ms -| now else 0);
    } else {
        const blocked = if (readReport(rt)) |r| blockedNow(&r, now) else null;
        const waiting_elsewhere = if (blocked) |b| b.why == .request_pending else false;
        const asked = req.cookie(app.password_request_cookie_name) != null;
        j.keyStr("state", if (asked and live.phase == .idle) "lost" else if (waiting_elsewhere) "other" else "none");
        j.keyNum("wait_ms", if (blocked) |b| b.wait_ms else 0);
    }
    j.raw("}");
    return api.json(scratch, 200, &j, .none, "");
}

/// POST /api/password-request (new_password, confirm_password)
///
/// The header is what a form on another site cannot send: a cross-site script that tries needs a
/// preflight, and this server answers none.
pub fn request(scratch: *api.Scratch, rt: *runtime.Runtime, req: *const http.Request, now: u64) []const u8 {
    defer {
        ct.zeroBytes(&scratch.field_buf);
        scratch.form = &.{};
        scratch.form_key = 0;
    }
    if (req.header(app.password_request_header_name) == null) return api.err(scratch, 403, "csrf-check-failed");
    if (live.phase == .waiting) return refuse(scratch, .{
        .why = .request_pending,
        .wait_ms = live.expires_ms +| pwreset.quiet_ms -| now,
    });

    const next = api.formValue(scratch, req, "new_password") orelse
        return api.err(scratch, 400, if (scratch.form_dropped > 0) "password-too-long" else "missing-new-password");
    const confirm = api.formValue(scratch, req, "confirm_password") orelse return api.err(scratch, 400, "missing-confirmation");
    if (!ct.eql(next, confirm)) return api.err(scratch, 400, "confirmation-mismatch");
    if (next.len < app.min_password_bytes) return api.err(scratch, 400, "password-too-short");
    if (next.len > app.max_password_bytes) return api.err(scratch, 400, "password-too-long");
    const forbidden = [_][]const u8{rt.device_id};
    kdf.checkPolicy(next, &forbidden) catch return api.err(scratch, 400, "password-too-weak");

    // What root would refuse is refused here, without starting a root process for it.
    if (readReport(rt)) |r| if (blockedNow(&r, now)) |b| return refuse(scratch, b);
    if (last_request_ms) |t| {
        if (now >= t and now - t < min_request_interval_ms) return api.retryAfter(scratch, 429, "slow-down", t + min_request_interval_ms - now);
    }
    last_request_ms = now;
    const res = rt.callHelper(.password_request);
    // The clock moved while root worked, and its times are what the answer is measured with.
    const after = @max(now, sys.monotonicMs());
    const r = readReport(rt) orelse return unavailable(scratch, res);
    if (res != .ok) return if (blockedNow(&r, after)) |b| refuse(scratch, b) else unavailable(scratch, res);
    if (r.rec.state != .pending or std.mem.eql(u8, &r.rec.id, &live.id)) return unavailable(scratch, res);

    // Only now is the password worth a KDF run. Root opens one request per window, so a browser
    // that keeps asking cannot keep the CPU busy with this.
    live.wipe();
    live = .{};
    const v = kdf.create(next, &forbidden, rt.cfg.kdf_iters) catch return unavailable(scratch, res);
    var raw: [app.random_token_bytes]u8 = undefined;
    var token: [app.random_token_bytes * 2]u8 = undefined;
    entropy.randomBytes(&raw) catch return unavailable(scratch, res);
    _ = ct.hexEncode(&token, &raw) catch return unavailable(scratch, res);
    live = .{
        .phase = .waiting,
        .id = r.rec.id,
        .token_hash = hashToken(&token),
        .verifier = v,
        .expires_ms = r.rec.expires_ms,
    };
    sys.logMsg("password", "request waiting for a press on the device");

    var cookie: [256]u8 = undefined;
    const set = std.fmt.bufPrint(&cookie, "{s}={s}; Path=/api/password-request; HttpOnly; SameSite=Strict; Secure; Max-Age={d}", .{
        app.password_request_cookie_name, token, cookie_max_age_s,
    }) catch return unavailable(scratch, res);
    var j = api.Json{ .buf = &scratch.body };
    j.raw("{");
    j.keyBool("ok", true);
    j.keyStr("state", "pending");
    j.keyNum("remaining_ms", live.expires_ms -| @max(now, sys.monotonicMs()));
    j.raw("}");
    return api.json(scratch, 202, &j, .raw, set);
}

fn unavailable(scratch: *api.Scratch, res: anytype) []const u8 {
    return api.err(scratch, 503, switch (res) {
        .ok => "password-request-unavailable",
        .denied, .failed => |why| why,
    });
}

/// Whether the server loop has to look at root's report although no request arrives.
pub fn waiting() bool {
    return live.phase == .waiting;
}

/// Follow root's report. Runs from the server loop, never inside a request: installing the
/// password takes the enrollment lock that every request runs under.
pub fn tick(rt: *runtime.Runtime, now: u64) void {
    if (live.phase != .waiting) return;
    const overdue = now >= live.expires_ms +| pwreset.confirm_grace_ms;
    // Past the last moment a press could count, root closes the request and says how it ended.
    if (overdue) if (readReport(rt)) |r| if (r.rec.state == .pending) {
        _ = rt.callHelper(.password_report);
    };
    const r = readReport(rt) orelse {
        if (overdue) live.end(.failed, "report-unavailable");
        return;
    };
    if (!std.mem.eql(u8, &r.rec.id, &live.id)) return live.end(.failed, "report-unavailable");
    switch (r.rec.state) {
        .pending => if (overdue) live.end(.expired, "expired"),
        .confirmed => apply(rt, now, r.rec.closed_ms),
        .refused => live.end(.refused, r.rec.reason.text()),
        .expired => live.end(.expired, r.rec.reason.text()),
        .none => live.end(.failed, "report-unavailable"),
    }
}

fn apply(rt: *runtime.Runtime, now: u64, confirmed_ms: u64) void {
    const v = live.verifier orelse return live.end(.failed, "storage-error");
    switch (rt.setConfirmedPassword(v)) {
        .ok => live.end(.confirmed, "none"),
        // Somebody is enrolling at the device's own console right now. Try again next second.
        .busy => if (now >= confirmed_ms +| apply_window_ms) live.end(.failed, "enrollment-busy"),
        .state_invalid => live.end(.failed, "state-invalid"),
        .enrollment_outstanding => live.end(.failed, "enrollment-outstanding"),
        .no_space => live.end(.failed, "insufficient-space"),
        .storage_error => live.end(.failed, "storage-error"),
        .rollback_failed => live.end(.failed, "rollback-failed"),
    }
}

// ---------------------------------------------------------------------------
// tests: the routes, the tick against records root's own code writes, and the transaction.
// There is no helper socket here; tests/run.sh drives the whole flow through a real one.
// ---------------------------------------------------------------------------

const enroll = @import("enroll.zig");
const tt = std.testing;

const T = struct {
    const dir = "/tmp/opencode/ghm-pwreset-api-test";
    const device = "a1b2c3d4e5f60718293a4b5c6d7e8f90";
    const old_password = "correct horse battery staple";
    const new_password = "Another-Kettle-42-Deck";
    const token = "ab" ** 32;
    const path = dir ++ "/";
    const files = [_][]const u8{
        app.state_file_name,               app.authkeys_file_name, app.enroll_journal_file_name,
        app.previous_state_file_name,      app.previous_keys_file_name, sys.enroll_lock_name,
        pwreset.request_name,              pwreset.report_name,    @import("sshkeys.zig").lock_name,
    };
    var scratch: api.Scratch = undefined;
    var rt: runtime.Runtime = undefined;
    var head: [1024]u8 = undefined;
    var body: [1024]u8 = undefined;

    fn clean() void {
        live = .{};
        last_request_ms = null;
        var b: [128]u8 = undefined;
        for (files) |f| _ = std.c.unlink(std.fmt.bufPrintZ(&b, "{s}{s}", .{ path, f }) catch unreachable);
        _ = std.c.rmdir(dir);
    }

    fn boot() void {
        scratch = .{};
        rt = runtime.Runtime.init(.{
            .state_dir = dir,
            .identity_dir = dir,
            .hostname = "goheishamon",
            .collector_dir = "/tmp/ghm-api-test-nonexistent",
            .helper_socket = dir ++ "/no-helper.sock",
            .password_report = path ++ pwreset.report_name,
            .password_report_uid = sys.uidSelf(),
            .password_report_gid = sys.gidSelf(),
            .kdf_iters = app.kdf_min_iters,
        });
        rt.device_id = device;
        rt.loadState();
    }

    /// A device with an owner (or without one), and no request.
    fn setup(owned: bool) !bool {
        if (!entropy.initForTests()) return false;
        clean();
        _ = std.c.mkdir("/tmp/opencode", 0o755);
        if (std.c.mkdir(dir, 0o700) != 0) return error.Mkdir;
        boot();
        if (owned) {
            try tt.expectEqual(runtime.Runtime.ConfirmedPassword.ok, rt.setConfirmedPassword(try kdf.create(old_password, &.{}, app.kdf_min_iters)));
            try sys.writePrivateFile(path ++ app.authkeys_file_name, "ssh-rsa AAAA owner\n");
        }
        return true;
    }

    fn root(now: u64) pwreset.Root {
        return .{ .dir = dir, .report_gid = sys.gidSelf(), .owner = sys.uidSelf(), .now_ms = now };
    }

    /// Root's pending record for a request this process made at `now`, without the helper.
    fn begin(now: u64) !void {
        // The run directory is the state directory here; root wants it closed to others.
        try tt.expectEqual(pwreset.Outcome.ok, pwreset.request(&root(now)));
        const r = readReport(&rt) orelse return error.NoReport;
        live = .{
            .phase = .waiting,
            .id = r.rec.id,
            .token_hash = hashToken(token),
            .verifier = try kdf.create(new_password, &.{}, app.kdf_min_iters),
            .expires_ms = r.rec.expires_ms,
        };
    }

    fn call(method: []const u8, extra: []const u8, text: []const u8, now: u64) []const u8 {
        @memcpy(body[0..text.len], text);
        const h = std.fmt.bufPrint(&head, "{s} /api/password-request HTTP/1.1\r\nHost: goheishamon.local\r\n{s}" ++
            "Content-Type: application/x-www-form-urlencoded\r\nContent-Length: {d}\r\n\r\n", .{ method, extra, text.len }) catch unreachable;
        return api.handle(&scratch, &rt, h, body[0..text.len], now, null);
    }

    const cookie = "Cookie: " ++ app.password_request_cookie_name ++ "=" ++ token ++ "\r\n";
    const other_cookie = "Cookie: " ++ app.password_request_cookie_name ++ "=" ++ "cd" ** 32 ++ "\r\n";
    const csrf = app.password_request_header_name ++ ": 1\r\n";
    const good_body = "new_password=" ++ new_password ++ "&confirm_password=" ++ new_password;

    fn has(rsp: []const u8, needle: []const u8) !void {
        if (std.mem.indexOf(u8, rsp, needle) != null) return;
        std.debug.print("want {s}, got {s}\n", .{ needle, rsp });
        return error.TestUnexpectedResult;
    }

    fn loginWith(password: []const u8) bool {
        rt.throttle = .{};
        const s = rt.sessionFor(null, 1) orelse return false;
        return rt.login(s.index, password, 1) == .ok;
    }

    fn slurp(name: []const u8, buf: []u8) ?[]const u8 {
        var b: [128]u8 = undefined;
        return sys.readSmallFile(std.fmt.bufPrint(&b, "{s}{s}", .{ path, name }) catch unreachable, buf) catch null;
    }
};

test "a password request is checked before anything reaches root" {
    if (!try T.setup(true)) return;
    defer T.clean();
    const Case = struct { extra: []const u8, body: []const u8, want: []const u8 };
    for ([_]Case{
        // Another site can neither add the header nor hide its origin.
        .{ .extra = "", .body = T.good_body, .want = "csrf-check-failed" },
        .{ .extra = T.csrf ++ "Origin: https://evil.example\r\n", .body = T.good_body, .want = "origin-not-allowed" },
        .{ .extra = T.csrf, .body = "", .want = "missing-new-password" },
        .{ .extra = T.csrf, .body = "new_password=" ++ T.new_password, .want = "missing-confirmation" },
        .{ .extra = T.csrf, .body = T.good_body ++ "x", .want = "confirmation-mismatch" },
        .{ .extra = T.csrf, .body = "new_password=Short-1-Pw&confirm_password=Short-1-Pw", .want = "password-too-short" },
        .{ .extra = T.csrf, .body = "new_password=" ++ "Kx9-" ** 33 ++ "&confirm_password=" ++ "Kx9-" ** 33, .want = "password-too-long" },
        .{ .extra = T.csrf, .body = "new_password=Password-Password-1&confirm_password=Password-Password-1", .want = "password-too-weak" },
        .{ .extra = T.csrf, .body = "new_password=" ++ T.device ++ "&confirm_password=" ++ T.device, .want = "password-too-weak" },
    }) |case| {
        const rsp = T.call("POST", case.extra, case.body, 5_000);
        try T.has(rsp, case.want);
        try tt.expect(last_request_ms == null);
        // Nobody's login is slowed or locked by this route, and no session is made for it.
        try tt.expectEqual(@as(u16, 0), T.rt.throttle.failures);
        try tt.expect(std.mem.indexOf(u8, rsp, "Set-Cookie") == null);
    }
    // A valid one reaches for the helper, which is not there: refused, and nothing is waiting.
    const rsp = T.call("POST", T.csrf, T.good_body, 5_000);
    try T.has(rsp, " 503 ");
    try tt.expect(std.mem.indexOf(u8, rsp, T.new_password) == null);
    try tt.expect(!waiting() and live.verifier == null);
    for (T.scratch.field_buf) |b| try tt.expectEqual(@as(u8, 0), b);
    try T.has(T.call("POST", T.csrf, T.good_body, 6_000), "slow-down");
    try tt.expect(T.loginWith(T.old_password));
}

test "only the browser that asked is told to press, and a second request is refused" {
    if (!try T.setup(true)) return;
    defer T.clean();
    try T.has(T.call("GET", "", "", 10_000), "\"state\":\"none\"");
    try T.begin(10_000);
    const rsp = T.call("GET", T.cookie, "", 11_000);
    try T.has(rsp, "\"state\":\"pending\"");
    try T.has(rsp, "\"remaining_ms\":119000");
    for ([_][]const u8{ "", T.other_cookie }) |who| {
        const other = T.call("GET", who, "", 11_000);
        try T.has(other, "\"state\":\"other\"");
        try tt.expect(std.mem.indexOf(u8, other, "pending") == null);
    }
    // Refused for everybody, the first browser included, and the first request stays.
    const id = live.id;
    for ([_][]const u8{ T.csrf, T.csrf ++ T.cookie }) |who| {
        const again = T.call("POST", who, T.good_body, 20_000);
        try T.has(again, " 409 ");
        try T.has(again, "request-pending");
    }
    try tt.expectEqualSlices(u8, &id, &live.id);
    // A restarted manager has forgotten it. Root has not, so the slot is still taken.
    live = .{};
    try T.has(T.call("GET", T.cookie, "", 21_000), "\"state\":\"lost\"");
    try T.has(T.call("GET", "", "", 21_000), "\"state\":\"other\"");
    try T.has(T.call("POST", T.csrf, T.good_body, 21_000), "request-pending");
    try tt.expect(last_request_ms == null);
    // A press in that situation is recorded by root and changes nothing.
    try tt.expectEqual(pwreset.Outcome.ok, pwreset.confirm(&T.root(23_000), 22_000));
    tick(&T.rt, 24_000);
    try tt.expect(T.loginWith(T.old_password));
    try T.has(T.call("POST", T.csrf, T.good_body, 25_000), "quiet-period");
}

test "a confirmed request replaces only the password and ends every session" {
    if (!try T.setup(true)) return;
    defer T.clean();
    T.rt.cfg.hostname = "heatpump";
    try tt.expect(T.loginWith(T.old_password)); // also writes the hostname
    const old = T.rt.sessionFor(null, 1).?;
    const tok = T.rt.store.authenticate(old.index, 1, T.rt.st.generation).?;
    try tt.expect(T.rt.authIndex(&tok, 2) != null);
    const generation = T.rt.st.generation;
    T.rt.st.failed_attempts = 5;
    T.rt.st.locked = true;

    try T.begin(10_000);
    tick(&T.rt, 11_000);
    try tt.expect(waiting() and T.rt.st.generation == generation);
    try tt.expectEqual(pwreset.Outcome.ok, pwreset.confirm(&T.root(14_000), 12_000));
    tick(&T.rt, 14_500);
    try T.has(T.call("GET", T.cookie, "", 15_000), "\"state\":\"confirmed\"");
    try tt.expect(!waiting() and live.verifier == null);
    try tt.expect(T.rt.authIndex(&tok, 3) == null);
    try tt.expectEqual(generation + 1, T.rt.st.generation);
    try tt.expect(!T.rt.st.locked and T.rt.throttle.locked_until_ms == 0);
    var buf: [app.max_state_file_bytes]u8 = undefined;
    try tt.expectEqualStrings("ssh-rsa AAAA owner\n", T.slurp(app.authkeys_file_name, &buf).?);
    // As a restarted manager sees it.
    T.boot();
    try tt.expectEqualStrings("heatpump", T.rt.cfg.hostname);
    try tt.expect(T.loginWith(T.new_password) and !T.loginWith(T.old_password));
    for ([_][]const u8{ app.enroll_journal_file_name, app.previous_state_file_name, app.previous_keys_file_name }) |f|
        try tt.expect(T.slurp(f, &buf) == null);
}

test "a press that does not count, no press, or a record that is not ours changes nothing" {
    if (!try T.setup(true)) return;
    defer T.clean();
    var before: [app.max_state_file_bytes]u8 = undefined;
    const state0 = T.slurp(app.state_file_name, &before).?;
    const Case = enum { early, late, none, foreign, missing };
    var base: u64 = 1_000_000;
    for (std.enums.values(Case)) |case| {
        base += 1_000_000;
        try T.begin(base);
        var at = base + 5_000;
        const want: []const u8 = switch (case) {
            .early => blk: {
                try tt.expectEqual(pwreset.Outcome.refused, pwreset.confirm(&T.root(at), base));
                break :blk "\"state\":\"refused\",\"reason\":\"press-before-request\"";
            },
            .late => blk: {
                at = base + 122_000;
                try tt.expectEqual(pwreset.Outcome.refused, pwreset.confirm(&T.root(at), base + 121_000));
                break :blk "\"state\":\"expired\",\"reason\":\"press-after-expiry\"";
            },
            .none => blk: {
                // Still followed through the grace a late confirmation has, then closed.
                tick(&T.rt, base + 125_000);
                try tt.expect(waiting());
                at = base + 131_000;
                break :blk "\"state\":\"expired\",\"reason\":\"expired\"";
            },
            .foreign => blk: {
                live.id[0] = if (live.id[0] == 'a') 'b' else 'a';
                try tt.expectEqual(pwreset.Outcome.ok, pwreset.confirm(&T.root(at), base + 1_000));
                break :blk "\"state\":\"failed\",\"reason\":\"report-unavailable\"";
            },
            .missing => blk: {
                sys.remove(T.path ++ pwreset.report_name);
                tick(&T.rt, base + 5_000);
                try tt.expect(waiting());
                at = base + 131_000;
                break :blk "\"state\":\"failed\",\"reason\":\"report-unavailable\"";
            },
        };
        tick(&T.rt, at);
        try T.has(T.call("GET", T.cookie, "", at), want);
        try tt.expect(!waiting() and live.verifier == null);
        var now: [app.max_state_file_bytes]u8 = undefined;
        try tt.expectEqualStrings(state0, T.slurp(app.state_file_name, &now).?);
    }
}

test "a report that is not root's own file is not believed" {
    if (!try T.setup(true)) return;
    defer T.clean();
    try T.begin(10_000);
    try tt.expectEqual(pwreset.Outcome.ok, pwreset.confirm(&T.root(14_000), 12_000));
    // What the manager could write itself has the wrong owner on the device; here, a wrong mode.
    try tt.expectEqual(@as(c_int, 0), std.c.chmod(T.path ++ pwreset.report_name, 0o644));
    tick(&T.rt, 14_500);
    try tt.expect(waiting());
    T.rt.cfg.password_report_uid = sys.uidSelf() + 1;
    try tt.expectEqual(@as(c_int, 0), std.c.chmod(T.path ++ pwreset.report_name, 0o640));
    tick(&T.rt, 15_000);
    try tt.expect(waiting() and T.loginWith(T.old_password));
}

test "the confirmed password waits for another enrollment, but not forever" {
    if (!try T.setup(true)) return;
    defer T.clean();
    try T.begin(10_000);
    try tt.expectEqual(pwreset.Outcome.ok, pwreset.confirm(&T.root(14_000), 12_000));
    const lock = sys.enrollTryLock(T.dir).?;
    tick(&T.rt, 14_500);
    try tt.expect(waiting());
    sys.enrollUnlock(lock);
    tick(&T.rt, 15_500);
    try tt.expectEqual(Phase.confirmed, live.phase);

    try T.begin(1_000_000);
    try tt.expectEqual(pwreset.Outcome.ok, pwreset.confirm(&T.root(1_004_000), 1_002_000));
    const again = sys.enrollTryLock(T.dir).?;
    defer sys.enrollUnlock(again);
    tick(&T.rt, 1_004_000 + apply_window_ms);
    try tt.expectEqual(Phase.failed, live.phase);
    try tt.expectEqualStrings("enrollment-busy", live.reason);
}

test "first enrollment by button, also after a factory reset left an ownerless state file" {
    for ([_]bool{ false, true }) |after_reset| {
        if (!try T.setup(after_reset)) return;
        defer T.clean();
        if (after_reset) {
            try sys.writePrivateFile(T.path ++ app.state_file_name, "ghm-state v=1\nenrolled=0\ngeneration=7\n");
            sys.remove(T.path ++ app.authkeys_file_name);
            T.boot();
        }
        try tt.expect(!T.rt.enrolled());
        try T.begin(10_000);
        try tt.expectEqual(pwreset.Outcome.ok, pwreset.confirm(&T.root(14_000), 12_000));
        tick(&T.rt, 14_500);
        try tt.expectEqual(Phase.confirmed, live.phase);
        T.boot();
        try tt.expect(T.rt.enrolled() and T.loginWith(T.new_password));
        try tt.expectEqual(@as(u64, if (after_reset) 8 else 1), T.rt.st.generation);
        var buf: [app.max_authkeys_bytes]u8 = undefined;
        try tt.expectEqualStrings("", std.mem.trim(u8, T.slurp(app.authkeys_file_name, &buf).?, "\n"));
    }
}

test "power lost at any step leaves the old password or the new one" {
    for ([_]bool{ true, false }) |owned| {
        if (!try T.setup(owned)) return;
        defer T.clean();
        var b0: [app.max_state_file_bytes]u8 = undefined;
        var b1: [app.max_state_file_bytes]u8 = undefined;
        var k0: [app.max_authkeys_bytes]u8 = undefined;
        const old_state = T.slurp(app.state_file_name, &b0);
        const old_keys = T.slurp(app.authkeys_file_name, &k0);
        const v = try kdf.create(T.new_password, &.{}, app.kdf_min_iters);
        try tt.expectEqual(runtime.Runtime.ConfirmedPassword.ok, T.rt.setConfirmedPassword(v));
        const new_state = T.slurp(app.state_file_name, &b1).?;

        // Every pair of "journal says" and "the state file already holds" a cut can leave.
        const Cut = struct { step: enroll.Step, written: bool, keeps_new: bool };
        for ([_]Cut{
            .{ .step = .begun, .written = false, .keeps_new = false },
            .{ .step = .previous_saved, .written = false, .keeps_new = false },
            .{ .step = .previous_saved, .written = true, .keeps_new = false },
            .{ .step = .activated, .written = true, .keeps_new = true },
            .{ .step = .finalized, .written = true, .keeps_new = true },
        }) |cut| {
            for ([_][]const u8{ app.state_file_name, app.authkeys_file_name }) |f| {
                var b: [128]u8 = undefined;
                sys.remove(try std.fmt.bufPrint(&b, "{s}{s}", .{ T.path, f }));
            }
            if (if (cut.written) new_state else old_state) |t| try sys.writePrivateFile(T.path ++ app.state_file_name, t);
            if (old_keys) |t| try sys.writePrivateFile(T.path ++ app.authkeys_file_name, t);
            if (cut.step != .begun) {
                if (old_state) |t| try sys.writePrivateFile(T.path ++ app.previous_state_file_name, t);
                if (old_keys) |t| try sys.writePrivateFile(T.path ++ app.previous_keys_file_name, t);
            }
            var j = enroll.Journal{
                .step = cut.step,
                .intent = .enrol,
                .from_generation = if (owned) 1 else 0,
                .to_generation = if (owned) 2 else 1,
                .had_state = owned,
                .had_keys = owned,
            };
            @memcpy(j.device[0..T.device.len], T.device);
            j.device_len = T.device.len;
            try enroll.save(T.dir, &j);

            T.boot();
            const got = T.rt.recoverEnrollment("");
            try tt.expectEqualStrings(if (cut.keeps_new) "completed-forward" else "restored-previous", got);
            T.boot();
            try tt.expectEqual(cut.keeps_new, T.loginWith(T.new_password));
            try tt.expectEqual(owned and !cut.keeps_new, T.loginWith(T.old_password));
            try tt.expectEqual(owned or cut.keeps_new, T.rt.enrolled());
            var buf: [app.max_state_file_bytes]u8 = undefined;
            for ([_][]const u8{ app.enroll_journal_file_name, app.previous_state_file_name, app.previous_keys_file_name }) |f|
                try tt.expect(T.slurp(f, &buf) == null);
        }
    }
}
