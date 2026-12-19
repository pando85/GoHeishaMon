//! /api/led*: the console's bottom-LED setting (`LedMode`, read by goheishamon-buttons).
//!
//! The manager cannot read or write the collector config, and does not need to. GET asks root
//! to republish its reading of the key (`led-mode-status`) and shows the report. POST takes one
//! form field, `mode`, which must be exactly `link`, `network` or `off`; it picks which of three
//! fixed helper operations to ask for, and no request text goes any further than that choice.
//! Root rewrites the one line (ledmode.zig) and the watcher picks it up within about 10 s: no
//! collector restart, and no rollback window, because the setting cannot cut the owner off.

const std = @import("std");
const sys = @import("sys.zig");
const http = @import("http.zig");
const runtime = @import("runtime.zig");
const helper = @import("helper.zig");
const ledmode = @import("ledmode.zig");
const api = @import("api.zig");

const led = ledmode.led;

/// Spacing between two changes that reach root: each one spawns a root process, renames the
/// config and writes a log line, and a person choosing a mode needs one every few seconds.
pub const min_request_interval_ms: u64 = 2_000;
/// A report younger than this is read again instead of asking root to republish it.
pub const report_reuse_ms: u64 = 1_000;
/// How soon the watcher applies a change (buttons/src/led.zig refresh_ticks at 1 s a tick).
pub const applies_within_s: u64 = led.refresh_ticks;

var last_request_ms: ?u64 = null;
var last_report_ms: ?u64 = null;
var report_buf: [ledmode.max_report_bytes + 1]u8 = undefined;

/// Root's report, if it is root's: a regular single-link file of the configured owner and
/// group at exactly 0640, reached without following a link. Anything else is no report.
fn readReport(rt: *runtime.Runtime) ?ledmode.Report {
    const fd = sys.openReadNoFollow(rt.cfg.led_mode_report) catch return null;
    defer sys.closeFd(fd);
    if (!sys.rootReportOk(fd, rt.cfg.led_mode_report_uid, rt.cfg.led_mode_report_gid, 0o640)) {
        sys.logMsg("led", "report not owned by root");
        return null;
    }
    const n = sys.readBounded(fd, &report_buf) catch return null;
    return ledmode.parseReport(report_buf[0..n]);
}

fn modeOp(m: led.Mode) helper.Op {
    return switch (m) {
        .link => .led_mode_link,
        .network => .led_mode_network,
        .off => .led_mode_off,
    };
}

fn reportJson(j: *api.Json, r: ledmode.Report) void {
    j.keyOptStr("mode", if (r.mode) |m| @tagName(m) else null);
    j.keyStr("source", @tagName(r.source));
    j.key("modes");
    j.raw("[");
    for (std.enums.values(led.Mode), 0..) |m, i| {
        if (i > 0) j.raw(",");
        j.raw("\"");
        j.raw(@tagName(m));
        j.raw("\"");
    }
    j.raw("]");
    j.keyNum("applies_within_s", applies_within_s);
}

/// GET /api/led
pub fn get(scratch: *api.Scratch, rt: *runtime.Runtime, auth_idx: ?usize, now: u64) []const u8 {
    if (auth_idx == null) return api.err(scratch, 401, "unauthenticated");
    const stale = if (last_report_ms) |t| now < t or now - t >= report_reuse_ms else true;
    if (stale) {
        _ = rt.callHelper(.led_mode_status);
        last_report_ms = now;
    }
    const r = readReport(rt) orelse return api.err(scratch, 503, "led-mode-unavailable");
    var j = api.Json{ .buf = &scratch.body };
    j.raw("{");
    reportJson(&j, r);
    j.raw("}");
    return api.json(scratch, 200, &j, .none, "");
}

/// POST /api/led/apply (mode). Session and CSRF are checked by the router before this runs.
pub fn apply(scratch: *api.Scratch, rt: *runtime.Runtime, req: *const http.Request, now: u64) []const u8 {
    const text = api.formValue(scratch, req, "mode") orelse return api.err(scratch, 400, "missing-mode");
    // Exactly one of the three names, nothing looser: not the `cn-cnt` alias, not another case.
    const want = std.meta.stringToEnum(led.Mode, text) orelse return api.err(scratch, 400, "bad-mode");
    if (last_request_ms) |t| {
        if (now >= t and now - t < min_request_interval_ms) return api.retryAfter(scratch, 429, "slow-down", t + min_request_interval_ms - now);
    }
    last_request_ms = now;
    const res = rt.callHelper(modeOp(want));
    last_report_ms = now; // every led-mode verb republishes the report
    const r = readReport(rt);
    switch (res) {
        .ok => {
            // Root said done; the report must agree before the console does.
            const got = r orelse return api.err(scratch, 503, "led-mode-unavailable");
            if (got.source != .set or got.mode != want) return api.err(scratch, 503, "led-mode-unavailable");
            var j = api.Json{ .buf = &scratch.body };
            j.raw("{");
            j.keyBool("ok", true);
            reportJson(&j, got);
            j.raw("}");
            return api.json(scratch, 200, &j, .none, "");
        },
        else => {
            // Root's report says why when it can: no config file, or one it would not touch.
            if (r) |got| switch (got.source) {
                .missing => return api.err(scratch, 409, "config-missing"),
                .unreadable => return api.err(scratch, 409, "config-unsafe"),
                else => {},
            };
            return api.err(scratch, 503, res.code());
        },
    }
}

/// For the API tests: forget the request spacing so each case starts clean.
pub fn resetForTests() void {
    last_request_ms = null;
    last_report_ms = null;
}

// ---------------------------------------------------------------------------
// Route tests: session, CSRF, validation and spacing. No helper socket exists here, so a
// request that passes every gate ends at "root did not answer"; what root does is tested in
// ledmode.zig and in run.sh. A report the test writes itself stands in for root's.
// ---------------------------------------------------------------------------

const app = @import("app.zig");
const entropy = @import("entropy.zig");
const kdf = @import("kdf.zig");
const sessions = @import("sessions.zig");

var t_scratch: api.Scratch = undefined;
var t_rt: runtime.Runtime = undefined;
var t_head: [1024]u8 = undefined;
const t_dir = "/tmp/opencode/ghm-led-api-test";
const t_report = t_dir ++ "/gh-led-mode";
const t_password = "correct horse battery staple";

fn tSetup() !?struct { rt: *runtime.Runtime, tok: [sessions.token_hex_len]u8, csrf: []const u8 } {
    if (!entropy.initForTests()) return null;
    resetForTests();
    _ = std.c.mkdir("/tmp/opencode", 0o755);
    _ = std.c.mkdir(t_dir, 0o700);
    _ = std.c.unlink(t_report);
    t_scratch = .{};
    t_rt = runtime.Runtime.init(.{
        .state_dir = t_dir,
        .identity_dir = t_dir,
        .hostname = "goheishamon",
        .collector_dir = "/tmp/ghm-api-test-nonexistent",
        .helper_socket = t_dir ++ "/no-helper.sock",
        .led_mode_report = t_report,
        .led_mode_report_uid = sys.uidSelf(),
        .led_mode_report_gid = @intCast(std.os.linux.getegid()),
    });
    t_rt.st.verifier = try kdf.create(t_password, &.{}, app.kdf_min_iters);
    const tok = t_rt.store.authenticate(0, 1_000, t_rt.st.generation) orelse return null;
    const csrf = t_rt.csrfFor(0) orelse return null;
    return .{ .rt = &t_rt, .tok = tok, .csrf = csrf };
}

fn tCleanup() void {
    var b: [128]u8 = undefined;
    for ([_][]const u8{ "gh-led-mode", "state", ".state.new", "state-previous" }) |name| {
        const path = std.fmt.bufPrintZ(&b, "{s}/{s}", .{ t_dir, name }) catch continue;
        _ = std.c.unlink(path);
    }
}

fn tReport(text: []const u8, mode: u32) !void {
    _ = std.c.unlink(t_report);
    try sys.writePrivateFile(t_report, text);
    _ = std.c.chmod(t_report, @intCast(mode));
}

fn tGet(s: anytype, now: u64) []const u8 {
    const head = std.fmt.bufPrint(&t_head, "GET /api/led HTTP/1.1\r\nHost: goheishamon.local\r\nCookie: {s}={s}\r\n\r\n", .{ app.session_cookie_name, s.tok[0..] }) catch unreachable;
    return api.handle(&t_scratch, s.rt, head, "", now, null);
}

fn tPost(s: anytype, csrf: ?[]const u8, body: []const u8, now: u64) []const u8 {
    var csrf_line: [128]u8 = undefined;
    const cl = if (csrf) |c| std.fmt.bufPrint(&csrf_line, "{s}: {s}\r\n", .{ app.csrf_header_name, c }) catch unreachable else "";
    const head = std.fmt.bufPrint(
        &t_head,
        "POST /api/led/apply HTTP/1.1\r\nHost: goheishamon.local\r\nCookie: {s}={s}\r\n{s}" ++
            "Content-Type: application/x-www-form-urlencoded\r\nContent-Length: {d}\r\n\r\n",
        .{ app.session_cookie_name, s.tok[0..], cl, body.len },
    ) catch unreachable;
    return api.handle(&t_scratch, s.rt, head, body, now, null);
}

fn has(rsp: []const u8, needle: []const u8) bool {
    return std.mem.indexOf(u8, rsp, needle) != null;
}

test "led routes need a session, and a change needs the CSRF token" {
    const s = (try tSetup()) orelse return;
    defer tCleanup();
    const anon = api.handle(&t_scratch, s.rt, "GET /api/led HTTP/1.1\r\nHost: goheishamon.local\r\n\r\n", "", 1_001, null);
    try std.testing.expect(has(anon, " 401 "));
    const anon_post = api.handle(&t_scratch, s.rt, "POST /api/led/apply HTTP/1.1\r\nHost: goheishamon.local\r\nContent-Length: 12\r\n\r\n", "mode=network", 1_001, null);
    try std.testing.expect(has(anon_post, " 401 "));
    try std.testing.expect(has(tPost(s, null, "mode=network", 2_000), "csrf-check-failed"));
    try std.testing.expect(has(tPost(s, "0" ** 64, "mode=network", 2_000), " 403 "));
    // Neither refusal counted as a request: a correct one right after is not slowed down.
    const rsp = tPost(s, s.csrf, "mode=network", 2_001);
    try std.testing.expect(!has(rsp, "slow-down"));
    // An empty form is a missing field, not a mode.
    try std.testing.expect(has(tPost(s, s.csrf, "", 9_000), "missing-mode"));
}

test "the mode must be exactly one of the three names" {
    const s = (try tSetup()) orelse return;
    defer tCleanup();
    var now: u64 = 10_000;
    for ([_][]const u8{
        "mode=blink",    "mode=cn-cnt", "mode=Network",  "mode=OFF",
        "mode=off%20",   "mode=",       "mode=link%0A",  "mode=network%22",
        "mode=..%2Foff", "mode=off%00", "mode=link,off", "mode=%2Fetc%2Fpasswd",
    }) |body| {
        now += 10;
        const rsp = tPost(s, s.csrf, body, now);
        if (!has(rsp, " 400 ") or !has(rsp, "bad-mode")) {
            std.debug.print("want bad-mode for {s}, got {s}\n", .{ body, rsp[0..@min(rsp.len, 300)] });
            return error.TestUnexpectedResult;
        }
    }
    try std.testing.expect(has(tPost(s, s.csrf, "other=off", now + 1), "missing-mode"));
    // A refusal never reached root, so it did not start the spacing either.
    try std.testing.expect(!has(tPost(s, s.csrf, "mode=off", now + 2), "slow-down"));
}

test "a valid change with no root to answer is unavailable, and spaced" {
    const s = (try tSetup()) orelse return;
    defer tCleanup();
    const rsp = tPost(s, s.csrf, "mode=off", 20_000);
    try std.testing.expect(has(rsp, " 503 "));
    try std.testing.expect(has(tPost(s, s.csrf, "mode=link", 20_500), " 429 "));
    try std.testing.expect(!has(tPost(s, s.csrf, "mode=link", 22_001), " 429 "));
    // An old report that names another mode does not turn a failure into a success.
    try tReport("ghm-led-mode v=1\nmode=link\nsource=set\n", 0o640);
    const stale = tPost(s, s.csrf, "mode=network", 30_000);
    try std.testing.expect(has(stale, " 503 ") and !has(stale, "\"ok\":true"));
    // Root's report explains a refusal it can name.
    try tReport("ghm-led-mode v=1\nmode=link\nsource=missing\n", 0o640);
    try std.testing.expect(has(tPost(s, s.csrf, "mode=network", 40_000), "config-missing"));
    try tReport("ghm-led-mode v=1\nmode=unknown\nsource=unreadable\n", 0o640);
    try std.testing.expect(has(tPost(s, s.csrf, "mode=network", 50_000), "config-unsafe"));
}

test "GET shows root's report, and only a report root could have written" {
    const s = (try tSetup()) orelse return;
    defer tCleanup();
    try std.testing.expect(has(tGet(s, 1_100), "led-mode-unavailable"));
    try tReport("ghm-led-mode v=1\nmode=network\nsource=set\n", 0o640);
    const ok = tGet(s, 3_000);
    try std.testing.expect(has(ok, " 200 "));
    try std.testing.expect(has(ok, "\"mode\":\"network\""));
    try std.testing.expect(has(ok, "\"source\":\"set\""));
    try std.testing.expect(has(ok, "\"modes\":[\"link\",\"network\",\"off\"]"));
    try std.testing.expect(has(ok, "\"applies_within_s\":10"));
    try tReport("ghm-led-mode v=1\nmode=unknown\nsource=unreadable\n", 0o640);
    try std.testing.expect(has(tGet(s, 5_000), "\"mode\":null"));
    // The wrong mode bits: not root's report, so no report at all.
    try tReport("ghm-led-mode v=1\nmode=off\nsource=set\n", 0o644);
    try std.testing.expect(has(tGet(s, 7_000), "led-mode-unavailable"));
    // Malformed: no report either.
    try tReport("ghm-led-mode v=1\nmode=off\nsource=set\nmore\n", 0o640);
    try std.testing.expect(has(tGet(s, 9_000), "led-mode-unavailable"));
}
