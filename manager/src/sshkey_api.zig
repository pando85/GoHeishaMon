//! /api/ssh-keys*: the console's side of a physically confirmed root SSH key change (v2.1.1).
//!
//! Nothing here touches the key file. The manager validates what was pasted, re-checks the
//! owner's password (throttled like login), writes one candidate line into its own private
//! state directory, and asks the helper for `ssh-key-request`. Root re-validates the candidate
//! and holds it as the one pending request; the change happens only if a person presses WPS
//! on the device within 120 s (sshkeys.zig has the root side, README.md the gesture). What the
//! console shows comes from root's report: fingerprints, sizes and comments, never a key body.

const std = @import("std");
const sys = @import("sys.zig");
const http = @import("http.zig");
const runtime = @import("runtime.zig");
const sshkeys = @import("sshkeys.zig");
const api = @import("api.zig");

/// Spacing between two requests that reach root, on top of the password throttle: each one
/// spawns a root process and writes an audit line, and the owner never needs more than one
/// every few seconds.
pub const min_request_interval_ms: u64 = 3_000;
/// A report younger than this is read again instead of asking root to republish it, so a
/// console polling once a second does not spawn a root process per poll.
pub const report_reuse_ms: u64 = 1_000;

var last_request_ms: ?u64 = null;
var last_report_ms: ?u64 = null;
var report_buf: [sshkeys.max_report_bytes]u8 = undefined;

/// Root's report, if it is root's: a regular single-link file of the configured owner and
/// group at exactly 0640, reached without following a link. Anything else is no report.
fn readReport(rt: *runtime.Runtime) ?sshkeys.Report {
    const fd = sys.openReadNoFollow(rt.cfg.sshkey_report) catch return null;
    defer sys.closeFd(fd);
    if (!sys.rootReportOk(fd, rt.cfg.sshkey_report_uid, rt.cfg.sshkey_report_gid, 0o640)) {
        sys.logMsg("sshkey", "report not owned by root");
        return null;
    }
    const n = sys.readBounded(fd, &report_buf) catch return null;
    return sshkeys.parseReport(report_buf[0..n]);
}

fn fresh(rt: *runtime.Runtime, now: u64) ?sshkeys.Report {
    const stale = if (last_report_ms) |t| now < t or now - t >= report_reuse_ms else true;
    if (stale) {
        // `ssh-key-report` also expires a request whose window has closed, so the state the
        // console shows is the state root will act on.
        _ = rt.callHelper(.ssh_key_report);
        last_report_ms = now;
    }
    return readReport(rt);
}

fn reportJson(j: *api.Json, r: *const sshkeys.Report) void {
    j.keyStr("state", @tagName(r.state));
    j.keyStr("op", @tagName(r.op));
    j.keyOptStr("fingerprint", if (sshkeys.validFingerprint(r.fp)) r.fp else null);
    j.keyNum("remaining_ms", r.remaining_ms);
    j.keyStr("reason", r.reason.text());
    j.keyBool("keys_readable", r.keys_ok);
    j.key("keys");
    j.raw("[");
    for (r.rows[0..r.count], 0..) |row, i| {
        if (i > 0) j.raw(",");
        j.raw("{");
        j.keyStr("alg", row.alg);
        j.keyNum("bits", row.bits);
        j.keyStr("fingerprint", row.fp);
        j.keyStr("comment", row.comment);
        j.raw("}");
    }
    j.raw("]");
    j.keyNum("max_keys", sshkeys.max_keys);
    j.keyNum("window_s", sshkeys.window_ms / 1000);
    j.keyNum("min_bits", sshkeys.min_rsa_bits);
}

/// GET /api/ssh-keys
pub fn get(scratch: *api.Scratch, rt: *runtime.Runtime, auth_idx: ?usize, now: u64) []const u8 {
    if (auth_idx == null) return api.err(scratch, 401, "unauthenticated");
    const r = fresh(rt, now) orelse return api.err(scratch, 503, "ssh-keys-unavailable");
    var j = api.Json{ .buf = &scratch.body };
    j.raw("{");
    reportJson(&j, &r);
    j.raw("}");
    return api.json(scratch, 200, &j, .none, "");
}

var line_buf: [sshkeys.max_line]u8 = undefined;
var cand_buf: [sshkeys.max_line + 16]u8 = undefined;

/// POST /api/ssh-keys/add (key, password) and /api/ssh-keys/remove (fingerprint, password).
/// Session and CSRF are checked by the router before this runs.
pub fn request(scratch: *api.Scratch, rt: *runtime.Runtime, req: *const http.Request, op: sshkeys.Op, now: u64) []const u8 {
    var want_fp: [sshkeys.fp_len]u8 = undefined;
    const candidate: []const u8 = switch (op) {
        .add => blk: {
            const raw = api.formValue(scratch, req, "key") orelse
                return api.err(scratch, 400, if (scratch.form_dropped > 0) "too-long" else "missing-key");
            var key: sshkeys.Key = .{};
            const line = switch (sshkeys.checkNew(raw, &line_buf, &key)) {
                .ok => |l| l,
                .refused => |why| return api.err(scratch, 400, why.text()),
            };
            want_fp = key.fp;
            break :blk std.fmt.bufPrint(&cand_buf, "add {s}\n", .{line}) catch return api.err(scratch, 400, "too-long");
        },
        .remove => blk: {
            const fp = api.formValue(scratch, req, "fingerprint") orelse return api.err(scratch, 400, "missing-fingerprint");
            if (!sshkeys.validFingerprint(fp)) return api.err(scratch, 400, "bad-fingerprint");
            @memcpy(&want_fp, fp);
            break :blk std.fmt.bufPrint(&cand_buf, "remove {s}\n", .{fp}) catch return api.err(scratch, 400, "bad-fingerprint");
        },
    };
    const pw = api.formValue(scratch, req, "password") orelse return api.err(scratch, 400, "missing-password");
    if (last_request_ms) |t| {
        if (now >= t and now - t < min_request_interval_ms) return api.retryAfter(scratch, 429, "slow-down", t + min_request_interval_ms - now);
    }
    switch (rt.reauth(pw, now)) {
        .ok => {},
        .wrong => return api.err(scratch, 403, "password-incorrect"),
        .locked_ms => |ms| return api.retryAfter(scratch, 423, "locked", ms),
        .wait_ms => |ms| return api.retryAfter(scratch, 429, "slow-down", ms),
    }

    var path_buf: [512]u8 = undefined;
    const path = sys.joinInto(&path_buf, rt.cfg.state_dir, sshkeys.candidate_name) catch return api.err(scratch, 500, "storage-error");
    sys.writePrivateFileAtomic(rt.cfg.state_dir, path, candidate) catch return api.err(scratch, 500, "storage-error");
    last_request_ms = now;
    const res = rt.callHelper(.ssh_key_request);
    // Root has read it (or never will): a candidate left behind is only something to misread.
    sys.remove(path);
    last_report_ms = now; // the request verb republished the report
    const r = readReport(rt) orelse return api.err(scratch, 503, switch (res) {
        .ok => "ssh-keys-unavailable",
        .denied => |why| why,
        .failed => |why| why,
    });
    // The report must be about this request: root answers ok only with it pending, and a
    // refusal only with it refused. Anything else is an older report and says nothing.
    const matches = std.mem.eql(u8, r.fp, &want_fp) and r.op == op;
    var j = api.Json{ .buf = &scratch.body };
    j.raw("{");
    switch (res) {
        .ok => {
            if (r.state != .pending or !matches) return api.err(scratch, 503, "ssh-keys-unavailable");
            j.keyBool("ok", true);
            j.keyStr("next_step", "press-wps-once-on-the-device");
            reportJson(&j, &r);
            j.raw("}");
            return api.json(scratch, 202, &j, .none, "");
        },
        else => {
            if (r.state != .refused) return api.err(scratch, 503, res.code());
            j.keyStr("error", r.reason.text());
            reportJson(&j, &r);
            j.raw("}");
            return api.json(scratch, switch (r.reason) {
                .file_unsafe, .file_too_large, .io, .bad_candidate => 503,
                else => 409,
            }, &j, .none, "");
        },
    }
}

/// For the API tests: forget the request spacing so each case starts clean.
pub fn resetForTests() void {
    last_request_ms = null;
    last_report_ms = null;
}

test "the report is rendered as fingerprints and never as key material" {
    var keys_text: [256]u8 = undefined;
    const keys = try std.fmt.bufPrint(&keys_text, "{s}\n", .{"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl a\"b"});
    var r = sshkeys.Request{};
    var rb: [sshkeys.max_report_bytes]u8 = undefined;
    const rep = sshkeys.parseReport(sshkeys.formatReport(&r, 0, keys, &rb).?).?;
    var out: [2048]u8 = undefined;
    var j = api.Json{ .buf = &out };
    j.raw("{");
    reportJson(&j, &rep);
    j.raw("}");
    const text = out[0..j.n];
    try std.testing.expect(!j.failed);
    try std.testing.expect(std.mem.indexOf(u8, text, "AAAAC3") == null);
    try std.testing.expect(std.mem.indexOf(u8, text, "\"fingerprint\":null") != null);
    try std.testing.expect(std.mem.indexOf(u8, text, "SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU") != null);
    try std.testing.expect(std.mem.indexOf(u8, text, "\"comment\":\"a\\\"b\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, text, "\"state\":\"none\"") != null);
}

// ---------------------------------------------------------------------------
// Route tests: session, CSRF, validation, password re-check and its throttle. No helper
// socket exists here, so a request that passes every gate ends at "root did not answer";
// what root does with it is tested in sshkeys.zig and in run.sh.
// ---------------------------------------------------------------------------

const app = @import("app.zig");
const entropy = @import("entropy.zig");
const kdf = @import("kdf.zig");
const sessions = @import("sessions.zig");

var t_scratch: api.Scratch = undefined;
var t_rt: runtime.Runtime = undefined;
var t_head: [1024]u8 = undefined;
var t_body: [4096]u8 = undefined;
const t_dir = "/tmp/opencode/ghm-sshkey-api-test";
const t_password = "correct horse battery staple";

fn tSetup() !?struct { rt: *runtime.Runtime, tok: [sessions.token_hex_len]u8, csrf: []const u8 } {
    if (!entropy.initForTests()) return null;
    resetForTests();
    _ = std.c.mkdir("/tmp/opencode", 0o755);
    _ = std.c.mkdir(t_dir, 0o700);
    t_scratch = .{};
    t_rt = runtime.Runtime.init(.{
        .state_dir = t_dir,
        .identity_dir = t_dir,
        .hostname = "goheishamon",
        .collector_dir = "/tmp/ghm-api-test-nonexistent",
        .helper_socket = t_dir ++ "/no-helper.sock",
        .sshkey_report = t_dir ++ "/no-report",
    });
    t_rt.st.verifier = try kdf.create(t_password, &.{}, app.kdf_min_iters);
    const tok = t_rt.store.authenticate(0, 1_000, t_rt.st.generation) orelse return null;
    const csrf = t_rt.csrfFor(0) orelse return null;
    return .{ .rt = &t_rt, .tok = tok, .csrf = csrf };
}

fn tCleanup() void {
    var b: [128]u8 = undefined;
    for ([_][]const u8{ sshkeys.candidate_name, "state", ".state.new", "state-previous" }) |name| {
        const path = std.fmt.bufPrintZ(&b, "{s}/{s}", .{ t_dir, name }) catch continue;
        _ = std.c.unlink(path);
    }
}

/// Percent-encodes everything but [A-Za-z0-9], so `+`, `/` and `=` in base64 survive.
fn formEnc(out: []u8, at: *usize, s: []const u8) void {
    for (s) |ch| {
        if (std.ascii.isAlphanumeric(ch)) {
            out[at.*] = ch;
            at.* += 1;
        } else {
            _ = std.fmt.bufPrint(out[at.*..], "%{X:0>2}", .{ch}) catch unreachable;
            at.* += 3;
        }
    }
}

fn tPost(s: anytype, path: []const u8, csrf: ?[]const u8, field: []const u8, value: []const u8, pw: ?[]const u8, now: u64) []const u8 {
    var n: usize = 0;
    @memcpy(t_body[0..field.len], field);
    n = field.len;
    t_body[n] = '=';
    n += 1;
    formEnc(&t_body, &n, value);
    if (pw) |w| {
        @memcpy(t_body[n..][0..10], "&password=");
        n += 10;
        formEnc(&t_body, &n, w);
    }
    var csrf_line: [128]u8 = undefined;
    const cl = if (csrf) |c| std.fmt.bufPrint(&csrf_line, "{s}: {s}\r\n", .{ app.csrf_header_name, c }) catch unreachable else "";
    const head = std.fmt.bufPrint(
        &t_head,
        "POST {s} HTTP/1.1\r\nHost: goheishamon.local\r\nCookie: {s}={s}\r\n{s}" ++
            "Content-Type: application/x-www-form-urlencoded\r\nContent-Length: {d}\r\n\r\n",
        .{ path, app.session_cookie_name, s.tok[0..], cl, n },
    ) catch unreachable;
    return api.handle(&t_scratch, s.rt, head, t_body[0..n], now, null);
}

fn has(rsp: []const u8, needle: []const u8) bool {
    return std.mem.indexOf(u8, rsp, needle) != null;
}

test "ssh-key routes need a session and the CSRF token" {
    const s = (try tSetup()) orelse return;
    defer tCleanup();
    // Anonymous: the list is protected (401), not hidden.
    const anon = api.handle(&t_scratch, s.rt, "GET /api/ssh-keys HTTP/1.1\r\nHost: goheishamon.local\r\n\r\n", "", 1_001, null);
    try std.testing.expect(has(anon, " 401 "));
    const anon_post = api.handle(&t_scratch, s.rt, "POST /api/ssh-keys/add HTTP/1.1\r\nHost: goheishamon.local\r\nContent-Length: 0\r\n\r\n", "", 1_001, null);
    try std.testing.expect(has(anon_post, " 401 "));
    // Signed in without the token, or with a wrong one: refused before anything is parsed.
    var kb: [1100]u8 = undefined;
    const key = sshkeys.testKey(&kb, 3072, "owner@laptop");
    try std.testing.expect(has(tPost(s, "/api/ssh-keys/add", null, "key", key, t_password, 2_000), "csrf-check-failed"));
    try std.testing.expect(has(tPost(s, "/api/ssh-keys/add", "0" ** 64, "key", key, t_password, 2_000), "csrf-check-failed"));
    try std.testing.expect(has(tPost(s, "/api/ssh-keys/remove", null, "fingerprint", "SHA256:x", t_password, 2_000), " 403 "));
    // Signed in, the list answers; with no root report it says so instead of an empty list.
    var gb: [256]u8 = undefined;
    const get_req = try std.fmt.bufPrint(&gb, "GET /api/ssh-keys HTTP/1.1\r\nHost: goheishamon.local\r\nCookie: {s}={s}\r\n\r\n", .{ app.session_cookie_name, s.tok[0..] });
    try std.testing.expect(has(api.handle(&t_scratch, s.rt, get_req, "", 2_001, null), "ssh-keys-unavailable"));
    // The removed R04 routes stay removed next to the new ones.
    try std.testing.expect(has(tPost(s, "/api/keys/add", s.csrf, "key", key, t_password, 2_002), "no-such-endpoint"));
}

test "ssh-key requests validate the key before the password is even checked" {
    const s = (try tSetup()) orelse return;
    defer tCleanup();
    var kb: [1100]u8 = undefined;
    const Case = struct { key: []const u8, why: []const u8 };
    for ([_]Case{
        .{ .key = sshkeys.testKey(&kb, 1024, "small"), .why = "rsa-too-small" },
        .{ .key = "ssh-dss AAAAB3NzaC1kc3MAAACBAP a@b", .why = "dsa-refused" },
        .{ .key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl a", .why = "unsupported-algorithm" },
        .{ .key = "command=\"/bin/sh\" ssh-rsa AAAA a@b", .why = "options-not-allowed" },
        .{ .key = "ssh-rsa AAAA x\nssh-rsa AAAA y", .why = "multiple-lines" },
        .{ .key = "ssh-rsa AAAA a\x01b", .why = "control-character" },
        .{ .key = "", .why = "empty" },
    }) |case| {
        // A wrong password alongside: a refusal here must not cost a password attempt.
        const rsp = tPost(s, "/api/ssh-keys/add", s.csrf, "key", case.key, "wrong password here", 3_000);
        if (!has(rsp, " 400 ") or !has(rsp, case.why)) {
            std.debug.print("want {s}, got {s}\n", .{ case.why, rsp[0..@min(rsp.len, 300)] });
            return error.TestUnexpectedResult;
        }
    }
    try std.testing.expectEqual(@as(u16, 0), s.rt.throttle.failures);
    // A line over 1024 bytes.
    var long: [1100]u8 = undefined;
    @memset(&long, 'A');
    @memcpy(long[0..8], "ssh-rsa ");
    try std.testing.expect(has(tPost(s, "/api/ssh-keys/add", s.csrf, "key", &long, t_password, 3_001), "too-long"));
    // Missing fields.
    try std.testing.expect(has(tPost(s, "/api/ssh-keys/add", s.csrf, "nokey", "x", t_password, 3_002), "missing-key"));
    const good = sshkeys.testKey(&kb, 2048, "a@b");
    try std.testing.expect(has(tPost(s, "/api/ssh-keys/add", s.csrf, "key", good, null, 3_003), "missing-password"));
    try std.testing.expect(has(tPost(s, "/api/ssh-keys/remove", s.csrf, "fingerprint", "MD5:aa:bb", t_password, 3_004), "bad-fingerprint"));
    try std.testing.expect(has(tPost(s, "/api/ssh-keys/remove", s.csrf, "fp", "x", t_password, 3_005), "missing-fingerprint"));
    // Nothing reached root, so nothing was staged.
    var cb: [128]u8 = undefined;
    const cand = try std.fmt.bufPrintZ(&cb, "{s}/{s}", .{ t_dir, sshkeys.candidate_name });
    try std.testing.expect(std.c.access(cand, 0) != 0);
}

test "ssh-key requests re-check the password under the login throttle" {
    const s = (try tSetup()) orelse return;
    defer tCleanup();
    var kb: [1100]u8 = undefined;
    const key = sshkeys.testKey(&kb, 3072, "owner@laptop");
    var now: u64 = 10_000;
    // Wrong password: 403, counted against the same throttle as login, and never echoed.
    const wrong = tPost(s, "/api/ssh-keys/add", s.csrf, "key", key, "not the password 1", now);
    try std.testing.expect(has(wrong, " 403 ") and has(wrong, "password-incorrect"));
    try std.testing.expect(!has(wrong, "not the password"));
    try std.testing.expectEqual(@as(u16, 1), s.rt.throttle.failures);
    // Faster than the KDF spacing: slowed down without a KDF run.
    try std.testing.expect(has(tPost(s, "/api/ssh-keys/add", s.csrf, "key", key, t_password, now + 10), " 429 "));
    // Four more wrong answers lock it, and the lock holds against the right password too.
    var i: usize = 0;
    while (i < app.login_max_failures - 1) : (i += 1) {
        now += 1_000;
        try std.testing.expect(has(tPost(s, "/api/ssh-keys/add", s.csrf, "key", key, "not the password 2", now), "password-incorrect"));
    }
    now += 1_000;
    const locked = tPost(s, "/api/ssh-keys/add", s.csrf, "key", key, t_password, now);
    try std.testing.expect(has(locked, " 423 ") and has(locked, "retry_after_sec"));
    try std.testing.expect(s.rt.st.locked);
}

test "a request that passes every gate is staged for root and the candidate is cleared" {
    const s = (try tSetup()) orelse return;
    defer tCleanup();
    var kb: [1100]u8 = undefined;
    const key = sshkeys.testKey(&kb, 3072, "owner@laptop");
    // No helper socket: root never answers, so the console is told the feature is unavailable
    // rather than shown a pending request that does not exist.
    const rsp = tPost(s, "/api/ssh-keys/add", s.csrf, "key", key, t_password, 20_000);
    try std.testing.expect(has(rsp, " 503 "));
    try std.testing.expect(!has(rsp, "AAAA"));
    var cb: [128]u8 = undefined;
    const cand = try std.fmt.bufPrintZ(&cb, "{s}/{s}", .{ t_dir, sshkeys.candidate_name });
    try std.testing.expect(std.c.access(cand, 0) != 0);
    // A second request inside the spacing is refused before the password is checked.
    const again = tPost(s, "/api/ssh-keys/remove", s.csrf, "fingerprint", "SHA256:YqYdZ3AtczyrFvm68hVROcicsC1+zAwbkdgiIEVl5Z0", t_password, 21_000);
    try std.testing.expect(has(again, " 429 ") and has(again, "slow-down"));
    try std.testing.expectEqual(@as(u16, 0), s.rt.throttle.failures);
}
