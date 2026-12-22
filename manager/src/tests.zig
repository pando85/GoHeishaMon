//! Native unit test entry point.
//!
//! Every module carries its own `test` blocks; importing the modules here makes
//! `zig build test` collect all of them in one binary.

const std = @import("std");
const app = @import("app.zig");
const ct = @import("ct.zig");
const sys = @import("sys.zig");
const entropy = @import("entropy.zig");
const kdf = @import("kdf.zig");
const bundle = @import("bundle.zig");
const state = @import("state.zig");
const txn = @import("txn.zig");
const enroll = @import("enroll.zig");
const trust = @import("trust.zig");
const manifest = @import("manifest.zig");
const update = @import("update.zig");
const update_verify = @import("update_verify.zig");
const update_trial = @import("update_trial.zig");
const https = @import("https.zig");
const settings = @import("settings.zig");
const config = @import("config.zig");
const recovery = @import("recovery.zig");
const sessions = @import("sessions.zig");
const hostcheck = @import("hostcheck.zig");
const http = @import("http.zig");
const redact = @import("redact.zig");
const identity = @import("identity.zig");
const status = @import("status.zig");
const livenet = @import("livenet.zig");
const runtime = @import("runtime.zig");
const api = @import("api.zig");
const helper = @import("helper.zig");
const server = @import("server.zig");
const main = @import("main.zig");
const web = @import("web_assets");

test {
    _ = app;
    _ = ct;
    _ = sys;
    _ = entropy;
    _ = kdf;
    _ = bundle;
    _ = state;
    _ = txn;
    _ = enroll;
    _ = trust;
    _ = manifest;
    _ = update;
    _ = update_verify;
    _ = update_trial;
    _ = @import("update_progress.zig");
    _ = @import("mqtt_material.zig");
    _ = @import("update_supervisor.zig");
    _ = @import("collector.zig");
    _ = @import("sshkeys.zig");
    _ = @import("sshkey_api.zig");
    _ = @import("pwreset.zig");
    _ = @import("pwreset_api.zig");
    _ = @import("ledmode.zig");
    _ = @import("led_api.zig");
    _ = @import("jffs2.zig");
    _ = @import("base_preseed.zig");
    _ = @import("counter_floor.zig");
    _ = @import("base_report.zig");
    _ = @import("base_install.zig");
    _ = @import("base_api.zig");
    _ = https;
    _ = settings;
    _ = config;
    _ = recovery;
    _ = sessions;
    _ = hostcheck;
    _ = http;
    _ = redact;
    _ = identity;
    _ = status;
    _ = livenet;
    _ = runtime;
    _ = api;
    _ = helper;
    _ = server;
    // The command-line entry point carries its own tests: it is where a flag stops being text
    // and becomes a startup fact, and a flag parsed into `Args` and then dropped from the
    // runtime config is invisible to every other module's tests.
    _ = main;
    _ = web;
}

test "the embedded console references no external origin and keeps markup out of scripts" {
    // The CSP allows only 'self'; an absolute URL or a protocol-relative one in any served
    // asset would either be blocked (a broken page) or be a reason to loosen the policy.
    for (web.all) |asset| {
        try std.testing.expect(std.mem.indexOf(u8, asset, "http://") == null);
        try std.testing.expect(std.mem.indexOf(u8, asset, "https://") == null);
        try std.testing.expect(std.mem.indexOf(u8, asset, "src=\"//") == null);
        try std.testing.expect(std.mem.indexOf(u8, asset, "href=\"//") == null);
        try std.testing.expect(std.mem.indexOf(u8, asset, "url(") == null);
    }
    // CSP has no 'unsafe-inline': no inline script/style blocks or attributes in the shell, and
    // the script never parses API data as markup.
    try std.testing.expect(std.mem.indexOf(u8, web.index_html, "<style") == null);
    try std.testing.expect(std.mem.indexOf(u8, web.index_html, " style=") == null);
    try std.testing.expect(std.mem.indexOf(u8, web.index_html, "<script>") == null);
    try std.testing.expect(std.mem.indexOf(u8, web.index_html, " onclick=") == null);
    try std.testing.expect(std.mem.indexOf(u8, web.app_js, "innerHTML") == null);
    try std.testing.expect(std.mem.indexOf(u8, web.app_js, "insertAdjacentHTML") == null);
    // Every route the server maps to the shell has a view in it.
    for ([_][]const u8{ "status", "config", "access", "network", "mqtt", "update" }) |name| {
        var buf: [64]u8 = undefined;
        const needle = try std.fmt.bufPrint(&buf, "data-page=\"{s}\"", .{name});
        try std.testing.expect(std.mem.indexOf(u8, web.index_html, needle) != null);
    }
}

test "the recovery steps describe the physical path this build actually has" {
    // v2.1.2 told an owner who had lost both the password and SSH to run a command that needs
    // SSH. The text after it asked for a USB bundle with `intent=re-enrol`, which the manager
    // refuses on every device that has an owner (`factory-reset-required`, runtime.zig). What
    // works is a new password from the sign-in page, confirmed with WPS (pwreset.zig).
    const h = web.index_html;
    for ([_][]const u8{ "/tmp/gh-recovery-witness", "re-enroll --bundle", "five seconds", "USB recovery runbook", "intent=re-enrol", "goheishamon-bundle.txt" }) |gone|
        try std.testing.expect(std.mem.indexOf(u8, h, gone) == null);
    for ([_][]const u8{ "<b>Forgot password?</b> on the sign-in page and WPS on the device", "Lost both: the same button works", "ghm-enroll --confirm-replace", "id=\"pw-open\">Forgot password?<", "Hold <b>WPS</b> about 2 s", "blinks purple" }) |want|
        try std.testing.expect(std.mem.indexOf(u8, h, want) != null);
    // The access point's off switch is hidden until the AP is starting or up.
    try std.testing.expect(std.mem.indexOf(u8, h, "<div class=row id=\"ap-stop\" hidden><form id=\"ap-stop-form\">") != null);
    try std.testing.expect(std.mem.indexOf(u8, web.app_js, "show('ap-stop', on);") != null);
    try std.testing.expect(std.mem.indexOf(u8, web.app_js, "re-enroll --export") == null);
}

test "the console fits its size budget" {
    // Everything the browser loads lives in the manager binary on a 16 MiB flash and is sent
    // over a slow board's TLS: the served assets together stay within 79,200 bytes. They are
    // measured as served: app.js and style.css after web/assets.zig drops their indentation,
    // comment lines and the newlines a browser ignores. Raised from 76,500 (76,496
    // served) for setting a password from the login page (#99), which adds about 2,600: a
    // browser is the only thing an owner without SSH still has. Do not raise it again: further
    // growth should come from serving the assets precompressed (#92).
    var total: usize = 0;
    for (web.all) |asset| total += asset.len;
    try std.testing.expect(total <= 79_200);
}

test "a response head is read to its last line" {
    // The trap this exists for: a head sliced at "\r\n\r\n" ends without a newline, and the
    // loop that stops at the first missing newline throws away the final header. When that
    // header is Content-Length, a client either waits for bytes that will never come or hands
    // its caller half a message and calls it complete.
    const no_newline = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 8794";
    try std.testing.expectEqualStrings("8794", http.headerValue(no_newline, "content-length").?);
    const terminated = no_newline ++ "\r\n\r\n";
    try std.testing.expectEqualStrings("8794", http.headerValue(terminated, "content-length").?);
    // Position, case and padding are all things senders are allowed to vary.
    try std.testing.expectEqualStrings("8794", http.headerValue(terminated, "CONTENT-LENGTH").?);
    const loose = "HTTP/1.1 200 OK\r\ncontent-length:   42 \r\nX-Trace: abc\r\n\r\n";
    try std.testing.expectEqualStrings("42", http.headerValue(loose, "content-length").?);
    // The body is not a head: nothing past the blank line may be read as a header.
    const with_body = "HTTP/1.1 200 OK\r\nX: y\r\n\r\nContent-Length: 5";
    try std.testing.expect(http.headerValue(with_body, "content-length") == null);
    // A head that is only a status line has no headers, and must not report the status as one.
    try std.testing.expect(http.headerValue("HTTP/1.1 200 OK", "content-length") == null);
    try std.testing.expect(http.headerValue("HTTP/1.1 200 OK\r\n", "content-length") == null);
    // Obsolete folding (RFC 9112 §5.2): a line that opens with whitespace continues the
    // previous field and is never a field of its own. This client drops the continuation rather
    // than rejoining it, which is the only safe answer for the three fields it consults --
    // Content-Length, Content-Range and Location have no business being folded, and a host that
    // sends one that way is either broken or announcing a length the peer did not mean to allow.
    // The property that matters is that a continuation cannot *create* a field, so the case
    // asserted here is a folded line carrying the only copy of the name being looked for: an
    // implementation that trimmed leading whitespace would answer "9" and this would fail.
    const folded = "HTTP/1.1 200 OK\r\nX: y\r\n Content-Length: 9\r\n\r\n";
    try std.testing.expect(http.headerValue(folded, "content-length") == null);
    const folded_only = "HTTP/1.1 200 OK\r\n\tContent-Length: 9\r\n Date: never\r\n\r\n";
    try std.testing.expect(http.headerValue(folded_only, "content-length") == null);
    try std.testing.expect(http.contentLength(folded_only, 64, 1024) == null);
    // Both lines here are continuations of the status line, so neither is a field, and the
    // head has none: `count` is the number of fields, not the number of lines that were seen.
    var all_folded = http.HeadLines.init(folded_only);
    try std.testing.expect(all_folded.next() == null);
    try std.testing.expectEqual(@as(usize, 0), all_folded.count);

    // Twice is not an answer, and an over-long head is not a head.
    const dup = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 9\r\n\r\n";
    try std.testing.expect(http.headerOnce(dup, "content-length", 64) == null);
    try std.testing.expect(http.headerOnce(dup, "content-length", 1) == null); // only the status line fits
    try std.testing.expectEqualStrings("42", http.headerOnce(loose, "content-length", 64).?);
    try std.testing.expect(http.headerOnce(loose, "location", 64) == null);

    // The same through the iterator: the field before the continuation survives, the
    // continuation itself is not counted.
    var folded_it = http.HeadLines.init(folded);
    try std.testing.expectEqualStrings("X: y", folded_it.next().?);
    try std.testing.expect(folded_it.next() == null);
    try std.testing.expectEqual(@as(usize, 1), folded_it.count);

    var it = http.HeadLines.init(terminated);
    try std.testing.expectEqualStrings("Content-Type: text/html", it.next().?);
    try std.testing.expectEqualStrings("Content-Length: 8794", it.next().?);
    try std.testing.expect(it.next() == null);
    try std.testing.expectEqual(@as(usize, 2), it.count);

    // The two halves of a head: what to parse, and where the body begins.
    try std.testing.expectEqualStrings(no_newline, http.headText(terminated));
    try std.testing.expectEqual(terminated.len, http.bodyStart(terminated));
    // A buffer with no blank line is all head and no body: the client must not read past it.
    try std.testing.expectEqual(no_newline.len, http.bodyStart(no_newline));
    try std.testing.expectEqualStrings(no_newline, http.headText(no_newline));
}

test "build version option is present" {
    try @import("std").testing.expect(app.manager_version.len > 0);
}
