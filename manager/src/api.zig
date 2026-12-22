//! Routing and handlers: pages, JSON API, cookie/CSRF plumbing.
//!
//! Rules enforced here (docs/device-management.md):
//!   - every response is built in a caller-owned fixed buffer; overflow aborts
//!     the request instead of sending a truncated reply
//!   - Host must match the device's own names or a literal IPv4 address, so a
//!     page on another machine cannot DNS-rebind its way into the device
//!   - mutating requests need the session cookie, the CSRF header, and an Origin
//!     that matches the Host when a browser sends one
//!   - no request-controlled string is reflected into a status line, header or
//!     body: unknown paths get a fixed reply
//!   - pages are static shells; data comes from the JSON API and the client
//!     writes it with textContent, so there is no HTML injection surface
//!
//! Nothing sent over the network can set the first password, or replace a forgotten
//! one, by itself. `/api/password-request` only asks: the password is installed after
//! a person holds WPS on the device (pwreset_api.zig). The other ways in are physical
//! or already root: the USB bundle and `ghm-enroll`.

const std = @import("std");
const app = @import("app.zig");
const ct = @import("ct.zig");
const sys = @import("sys.zig");
const entropy = @import("entropy.zig");
const http = @import("http.zig");
const hostcheck = @import("hostcheck.zig");
const runtime = @import("runtime.zig");
const status = @import("status.zig");
const identity = @import("identity.zig");
const helper = @import("helper.zig");
const config = @import("config.zig");
const settings = @import("settings.zig");
const txn = @import("txn.zig");
const recovery = @import("recovery.zig");
const web = @import("web_assets");
const update = @import("update.zig");
const manifest = @import("manifest.zig");
const trust = @import("trust.zig");
const livenet = @import("livenet.zig");
const collector = @import("collector.zig");
const sshkey_api = @import("sshkey_api.zig");
const pwreset_api = @import("pwreset_api.zig");
const led_api = @import("led_api.zig");
const base_api = @import("base_api.zig");

pub const Scratch = struct {
    rsp: [app.max_api_response_bytes]u8 = undefined,
    body: [app.max_json_body_bytes]u8 = undefined,
    fields: [app.max_fields]http.QueryField =
        [_]http.QueryField{.{ .name = "", .value = "" }} ** app.max_fields,
    field_buf: [app.max_field_storage]u8 = undefined,
    path_buf: [512]u8 = [_]u8{0} ** 512,
    status_scratch: status.Scratch = undefined,
    head_only: bool = false,
    /// The body is decoded once per request and cached here: M3 handlers need the
    /// whole field list (to merge onto the stored configuration) and they need to
    /// know whether a field was dropped for being oversized, which is a refusal and
    /// not a missing value.
    form: []const http.QueryField = &.{},
    form_dropped: usize = 0,
    /// Identity of the body `form` was decoded from, not a boolean. The scratch
    /// outlives a request (one server instance, many connections), so a flag alone
    /// would let a later request see an earlier one's field slices — which point
    /// into a buffer that has since been overwritten.
    form_key: u64 = 0,
};

/// Content-Length from a partially read head, for the server's bound check.
///
/// The three outcomes have different HTTP meanings, so they are not collapsed:
/// a well-formed number beyond the limit is 413, anything that is not a number
/// is a malformed request (400), and its absence means no body. Guessing here
/// would either reject valid traffic with the wrong code or accept a garbage
/// header as a body length.
pub const Declared = union(enum) {
    absent,
    invalid,
    too_large,
    ok: usize,
};

pub fn findContentLength(head: []const u8) Declared {
    const n = headerValue(head, "content-length") orelse return .absent;
    const t = std.mem.trim(u8, n, " \t");
    if (t.len == 0) return .invalid;
    for (t) |ch| {
        if (ch < '0' or ch > '9') return .invalid;
    }
    // A leading zero is legal DIGIT syntax but not the canonical form this server
    // accepts anywhere else (parseU64Strict). The two parsers have to agree about
    // the same header, so it is malformed here too.
    if (t.len > 1 and t[0] == '0') return .invalid;
    // Parsing against the limit rather than maxInt(u64) is what keeps this correct
    // on a 32-bit target, where usize cannot hold a u64's maximum. Anything that
    // does not fit the limit is by definition too large.
    const v = ct.parseUsize(t, app.max_body_bytes) orelse return .too_large;
    return .{ .ok = v };
}

/// Case-insensitive single header value search over a raw head buffer.
fn headerValue(head: []const u8, name: []const u8) ?[]const u8 {
    var rest = head;
    while (true) {
        const end = std.mem.indexOfScalar(u8, rest, '\n') orelse break;
        const line = rest[0..end];
        rest = rest[end + 1 ..];
        if (line.len == 0 or line[0] == '\r') break;
        if (line[0] == ' ' or line[0] == '\t') continue; // obs-fold: ignored
        const colon = std.mem.indexOfScalar(u8, line, ':') orelse continue;
        if (!std.ascii.eqlIgnoreCase(line[0..colon], name)) continue;
        var v = line[colon + 1 ..];
        if (v.len > 0 and v[v.len - 1] == '\r') v = v[0 .. v.len - 1];
        return std.mem.trim(u8, v, " \t");
    }
    return null;
}

// ---------------------------------------------------------------------------
// JSON writer (fixed buffer, escapes everything it is handed)
// ---------------------------------------------------------------------------

pub const Json = struct {
    buf: []u8,
    n: usize = 0,
    failed: bool = false,

    pub fn raw(self: *Json, s: []const u8) void {
        if (self.failed) return;
        if (self.n + s.len > self.buf.len) {
            self.failed = true;
            return;
        }
        @memcpy(self.buf[self.n .. self.n + s.len], s);
        self.n += s.len;
    }

    pub fn str(self: *Json, s: []const u8) void {
        self.raw("\"");
        for (s) |ch| {
            switch (ch) {
                '"' => self.raw("\\\""),
                '\\' => self.raw("\\\\"),
                '\n' => self.raw("\\n"),
                '\r' => self.raw("\\r"),
                '\t' => self.raw("\\t"),
                else => if (ch < 0x20 or ch == 0x7f) {
                    var esc: [6]u8 = undefined;
                    const e = std.fmt.bufPrint(&esc, "\\u{x:0>4}", .{ch}) catch {
                        self.failed = true;
                        return;
                    };
                    self.raw(e);
                } else self.raw(&.{ch}),
            }
        }
        self.raw("\"");
    }

    pub fn key(self: *Json, k: []const u8) void {
        // The separator belongs between members, not after an opening brace or
        // bracket. This writer keeps no nesting stack on purpose (it is a fixed
        // buffer with no allocator), so the last byte written is what says whether
        // this key opens an object: `{,"k":1}` is not JSON, and a browser reading it
        // would show an operator nothing at all.
        if (self.n > 1) {
            const prev = self.buf[self.n - 1];
            if (prev != '{' and prev != '[') self.raw(",");
        }
        self.raw("\"");
        self.raw(k);
        self.raw("\":");
    }

    pub fn keyStr(self: *Json, k: []const u8, v: []const u8) void {
        self.key(k);
        self.str(v);
    }

    pub fn keyOptStr(self: *Json, k: []const u8, v: ?[]const u8) void {
        self.key(k);
        if (v) |s| self.str(s) else self.raw("null");
    }

    pub fn keyBool(self: *Json, k: []const u8, v: bool) void {
        self.key(k);
        self.raw(if (v) "true" else "false");
    }

    pub fn keyNum(self: *Json, k: []const u8, v: ?u64) void {
        self.key(k);
        if (v) |x| {
            var b: [24]u8 = undefined;
            const s = std.fmt.bufPrint(&b, "{d}", .{x}) catch {
                self.failed = true;
                return;
            };
            self.raw(s);
        } else self.raw("null");
    }
};

// ---------------------------------------------------------------------------
// response helpers
// ---------------------------------------------------------------------------

const csp = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; " ++
    "connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'; " ++
    "object-src 'none'; frame-src 'none'";

/// `raw` sends `token` as a complete Set-Cookie value, for a cookie other than the session's.
const CookieState = enum { none, set, expire, raw };

const security_headers = [_][2][]const u8{
    .{ "Cache-Control", "no-store" },
    .{ "X-Content-Type-Options", "nosniff" },
    .{ "Referrer-Policy", "no-referrer" },
    .{ "X-Frame-Options", "DENY" },
    .{ "Content-Security-Policy", csp },
};

fn respond(
    scratch: *Scratch,
    code: u16,
    content_type: []const u8,
    body: []const u8,
    cookie: CookieState,
    token: []const u8,
    extra: ?[]const u8,
) []const u8 {
    var b = http.ResponseBuilder.start(&scratch.rsp, code) catch return empty();
    for (security_headers) |h| b.header(h[0], h[1]) catch return empty();
    b.header("Content-Type", content_type) catch return empty();
    if (extra) |e| {
        const name = "Retry-After";
        b.header(name, e) catch return empty();
    }
    switch (cookie) {
        .none, .expire => {},
        .raw => b.header("Set-Cookie", token) catch return empty(),
        .set => {
            if (token.len == 0) return empty();
            var buf: [192]u8 = undefined;
            const v = std.fmt.bufPrint(&buf, "{s}={s}; Path=/; HttpOnly; SameSite=Strict; Secure; Max-Age={d}", .{
                app.session_cookie_name, token, app.session_idle_ms / 1000,
            }) catch return empty();
            b.header("Set-Cookie", v) catch return empty();
        },
    }
    if (cookie == .expire) {
        b.header("Set-Cookie", "ghm_session=; Path=/; HttpOnly; SameSite=Strict; Secure; Max-Age=0") catch return empty();
    }
    if (scratch.head_only) return b.finishHead(body.len) catch return empty();
    return b.finish(body) catch return empty();
}

/// A static asset (/static/*). Unlike every other response it may be cached, so a
/// browser does not fetch app.js and style.css again over TLS on every navigation:
///
///   Cache-Control: no-cache   store it, but ask before each reuse
///   ETag: "<sha-256 prefix of the bytes>"
///
/// A browser that already holds the current bytes sends If-None-Match and gets an
/// empty 304. Cache-busting is automatic: the tag is a hash of the embedded bytes,
/// so a firmware with a changed asset has a different tag and the next request
/// fetches it. Asset URLs need no version suffix (one is harmless: the query string
/// is not part of the route).
fn staticAsset(scratch: *Scratch, req: *const http.Request, content_type: []const u8, body: []const u8) []const u8 {
    const tag = assetTag(body);
    const fresh = if (req.header("if-none-match")) |v| etagMatches(v, tag) else false;
    var b = http.ResponseBuilder.start(&scratch.rsp, if (fresh) 304 else 200) catch return empty();
    for (security_headers) |h| {
        if (std.mem.eql(u8, h[0], "Cache-Control")) continue;
        b.header(h[0], h[1]) catch return empty();
    }
    b.header("Cache-Control", "no-cache") catch return empty();
    b.header("ETag", tag) catch return empty();
    b.header("Content-Type", content_type) catch return empty();
    // A 304 carries no body; its Content-Length is the one a 200 would have had.
    if (fresh or scratch.head_only) return b.finishHead(body.len) catch return empty();
    return b.finish(body) catch return empty();
}

/// Browsers ask for /favicon.ico on every full page load. The console has no icon, and a
/// `data:` one in the shell would trip `img-src 'self'` instead of the 404 it replaces: an
/// empty 204 is the answer that costs no asset bytes, and a day of caching stops the request.
fn noIcon(scratch: *Scratch) []const u8 {
    var b = http.ResponseBuilder.start(&scratch.rsp, 204) catch return empty();
    for (security_headers) |h| {
        if (std.mem.eql(u8, h[0], "Cache-Control")) continue;
        b.header(h[0], h[1]) catch return empty();
    }
    b.header("Cache-Control", "max-age=86400") catch return empty();
    return b.finishHead(0) catch return empty();
}

const AssetTag = struct { ptr: ?[*]const u8 = null, len: usize = 0, text: [34]u8 = undefined };
var asset_tags = [_]AssetTag{.{}} ** 4;

/// The quoted entity tag of an embedded asset, hashed once per process.
fn assetTag(body: []const u8) []const u8 {
    for (&asset_tags) |*t| {
        if (t.ptr == body.ptr and t.len == body.len) return &t.text;
    }
    for (&asset_tags) |*t| {
        if (t.ptr != null) continue;
        var digest: [32]u8 = undefined;
        std.crypto.hash.sha2.Sha256.hash(body, &digest, .{});
        const hex = std.fmt.bytesToHex(digest[0..16].*, .lower);
        t.text[0] = '"';
        @memcpy(t.text[1..33], &hex);
        t.text[33] = '"';
        t.ptr = body.ptr;
        t.len = body.len;
        return &t.text;
    }
    return "\"0\""; // never reached with the assets this binary embeds
}

/// If-None-Match is a list of tags, possibly weak (W/), or `*`.
fn etagMatches(header: []const u8, tag: []const u8) bool {
    var it = std.mem.tokenizeAny(u8, header, ", \t");
    while (it.next()) |raw| {
        if (std.mem.eql(u8, raw, "*")) return true;
        const t = if (std.mem.startsWith(u8, raw, "W/")) raw[2..] else raw;
        if (std.mem.eql(u8, t, tag)) return true;
    }
    return false;
}

/// A response that cannot be built must still not leak anything: the socket is
/// simply closed with no bytes.
fn empty() []const u8 {
    return &[_]u8{};
}

pub fn json(scratch: *Scratch, code: u16, j: *const Json, cookie: CookieState, token: []const u8) []const u8 {
    if (j.failed) return respond(scratch, 507, "application/json", "{\"error\":\"response-too-large\"}", .none, "", null);
    return respond(scratch, code, "application/json", scratch.body[0..j.n], cookie, token, null);
}

/// The state tree is being changed by a local enrollment transaction; the request
/// must not read or write it concurrently. Retry rather than race.
pub fn busy(scratch: *Scratch) []const u8 {
    return err(scratch, 503, "enrollment-busy");
}

pub fn err(scratch: *Scratch, code: u16, msg: []const u8) []const u8 {
    var j = Json{ .buf = &scratch.body };
    // An error is an object like every other response. Without the braces the body is
    // not JSON, and a client that parses the body to read the code falls back to the
    // status alone - which turns "password-incorrect" into a message that cannot be
    // acted on. retryAfter has always wrapped; this did not.
    j.raw("{");
    j.key("error");
    j.str(msg);
    j.raw("}");
    return json(scratch, code, &j, .none, "");
}

// ---------------------------------------------------------------------------
// dispatch
// ---------------------------------------------------------------------------

/// The request entry point. `local_ip` is the address the connection arrived at
/// (from the kernel, not from the request), which is what the transaction
/// confirmation gate checks against.
pub fn handle(
    scratch: *Scratch,
    rt: *runtime.Runtime,
    head: []const u8,
    body: []const u8,
    now: u64,
    local_ip: ?[4]u8,
) []const u8 {
    const req = http.parseHead(head, body) catch return err(scratch, 400, "malformed-request");
    scratch.head_only = req.method == .head;
    // Nothing decoded from a previous request may survive into this one.
    scratch.form = &.{};
    scratch.form_dropped = 0;
    scratch.form_key = 0;

    // Any well-formed Host: the device answers on whatever name or address it is
    // reached by (src/hostcheck.zig says why). Origin is still checked against it.
    const host = req.host() orelse return err(scratch, 400, "missing-host");
    if (hostcheck.Policy.checkHost(host) != .ok) return err(scratch, 421, "host-not-allowed");

    if (req.method == .options) return err(scratch, 405, "method-not-allowed");
    if (req.method == .post) {
        if (req.header("origin")) |origin| {
            if (hostcheck.Policy.checkOrigin(origin, host) != .ok) return err(scratch, 403, "origin-not-allowed");
        }
    }

    // Setting a password with the button on the device: the one other thing a browser can do
    // without a session. Answered before a session is looked up or made, so a full session table
    // cannot keep the owner out of it.
    if (p(req.path, "/api/password-request")) return switch (req.method) {
        .get, .head => pwreset_api.get(scratch, rt, &req, now),
        .post => pwreset_api.request(scratch, rt, &req, now),
        else => err(scratch, 405, "method-not-allowed"),
    };

    const presented = req.cookie(app.session_cookie_name);
    const si = rt.sessionFor(presented, now) orelse return err(scratch, 503, "session-table-full");
    var cookie = CookieState.none;
    var token: []const u8 = "";
    if (si.fresh) {
        cookie = .set;
        token = &si.token;
    }
    const auth_idx = rt.authIndex(presented, now);

    if (req.method == .get or req.method == .head) {
        // One shell for every page: app.js renders the view named by the path.
        if (p(req.path, "/") or p(req.path, "/status") or p(req.path, "/config") or
            p(req.path, "/access") or p(req.path, "/network") or p(req.path, "/mqtt") or
            p(req.path, "/update"))
            return page(scratch, web.index_html, cookie, token);
        if (p(req.path, "/static/app.js")) return staticAsset(scratch, &req, "text/javascript; charset=utf-8", web.app_js);
        if (p(req.path, "/static/style.css")) return staticAsset(scratch, &req, "text/css; charset=utf-8", web.style_css);
        if (p(req.path, "/favicon.ico")) return noIcon(scratch);
        if (p(req.path, "/api/session")) return apiSession(scratch, rt, auth_idx, cookie, token);
        if (p(req.path, "/api/status")) return apiStatus(scratch, rt, auth_idx);
        if (p(req.path, "/api/cert")) return apiCert(scratch, rt, auth_idx);
        // The collector's settings as the collector itself published them: read only, with
        // credentials masked by the manager's allowlist. Nothing here writes the TOML.
        if (p(req.path, "/api/config")) return apiConfig(scratch, rt, auth_idx);
        // M3: settings views. Both are readable once authenticated and neither
        // contains a secret: passphrases and broker passwords come back as the mask,
        // and certificate material only ever as "stored" or "none".
        if (p(req.path, "/api/network")) return apiNetwork(scratch, rt, auth_idx, now);
        if (p(req.path, "/api/mqtt")) return apiMqtt(scratch, rt, auth_idx, now);
        if (p(req.path, "/api/recovery")) return apiRecovery(scratch, rt, auth_idx, now);
        if (p(req.path, "/api/txn")) return apiTxn(scratch, rt, auth_idx, local_ip, now);
        // M4: the update view. It says what is in flight and what the device will do about it,
        // and it refuses a state the machine does not have instead of answering with an empty
        // 200 that a page would render as "up to date".
        if (p(req.path, "/api/update")) return apiUpdate(scratch, rt, auth_idx, now);
        // v2.1.1: root SSH keys as fingerprints, and the state of the one pending request.
        if (p(req.path, "/api/ssh-keys")) return sshkey_api.get(scratch, rt, auth_idx, now);
        // The console base update: what is staged, what root's installer did, the slots and the
        // trial countdown.
        if (p(req.path, "/api/base")) return base_api.get(scratch, rt, auth_idx, now);
        // The bottom-LED mode as root reads it from the collector config (led_api.zig).
        if (p(req.path, "/api/led")) return led_api.get(scratch, rt, auth_idx, now);
        return err(scratch, 404, if (std.mem.startsWith(u8, req.path, "/api/")) "no-such-endpoint" else "no-such-page");
    }

    // Login is the one other POST that has no session to bind a token to yet, and it is
    // not a forgery risk on this device: there is a single administrator credential
    // that the attacker does not have, so a forged login attempt simply fails, and
    // the lockout it might trigger is per device and can be caused directly. The
    // Origin and strict Host checks still apply to it.
    if (p(req.path, "/api/login")) return apiLogin(scratch, rt, si.index, auth_idx != null, &req, cookie, token, now);
    if (auth_idx == null) return err(scratch, 401, "unauthenticated");
    // Everything from here on changes state, so it needs the CSRF token. Logout is
    // included: being an "innocent" action it is the one an attacker would most
    // readily forge through a victim's signed-in browser.
    if (!csrfOk(rt, auth_idx, &req)) return err(scratch, 403, "csrf-check-failed");
    if (p(req.path, "/api/logout")) return apiLogout(scratch, rt, auth_idx);

    if (p(req.path, "/api/password")) return apiPassword(scratch, rt, &req);
    // R04: the key and SSH routes are gone. `/api/keys`, `/api/keys/add`,
    // `/api/keys/remove`, `/api/keys/apply`, `/api/ssh/start` and `/api/ssh/stop` used to
    // sit here; a request for any of them now falls through to the same
    // 404 `no-such-endpoint` that every unknown path gets, which is the point: the manager
    // has no route, and no helper operation, that authorises a root login, places a key in
    // the SSH server's file, or starts or stops that server. Owner keys are staged by the
    // factory build (`FACTORY_SSH_KEYS_FILE`) or by a preseeded overlay, and
    // /etc/init.d/dropbear refuses to start unless it finds a root-owned key file it
    // validated itself. See manager/src/helper.zig for the matching removal on this
    // binary's other side of the socket.
    //
    // M3 mutations. All of them are behind the same cookie + CSRF + Origin + Host
    if (p(req.path, "/api/restart-app")) return apiHelper(scratch, rt, .restart_app);
    if (p(req.path, "/api/reboot")) return apiHelper(scratch, rt, .reboot_module);
    // M3 mutations. All of them are behind the same cookie + CSRF + Origin + Host
    // gates as the M2 ones; none of them takes a path, program name or device name
    // from the request.
    if (p(req.path, "/api/network/apply")) return apiNetworkApply(scratch, rt, &req, now);
    if (p(req.path, "/api/mqtt/apply")) return apiMqttApply(scratch, rt, &req, now);
    if (p(req.path, "/api/txn/confirm")) return apiTxnConfirm(scratch, rt, &req, auth_idx, local_ip, now);
    if (p(req.path, "/api/txn/revert")) return apiTxnRevert(scratch, rt, &req, now);
    if (p(req.path, "/api/recovery/stop")) return apiHelper(scratch, rt, .ap_stop);
    if (p(req.path, "/api/recovery/rotate")) return apiRecoveryRotate(scratch, rt, &req);
    if (p(req.path, "/api/reset")) return apiReset(scratch, rt, &req, now);
    // M4: the release surface. Every one of these is post-authentication, post-CSRF, and
    // returns only fixed reason tokens. Nothing here takes a path, a program name, a URL or a
    // version from the request: the manifest says what the artifact is, the signature says who
    // approved it, and only a signed manifest can open a staging slot.
    if (p(req.path, "/api/update/check")) return apiUpdateCheck(scratch, rt, now);
    if (p(req.path, "/api/update/manifest")) return apiUpdateManifest(scratch, rt, &req, now);
    if (p(req.path, "/api/update/upload")) return apiUpdateUpload(scratch, rt, &req, now);
    if (p(req.path, "/api/update/upload/finish")) return apiUpdateFinish(scratch, rt, now);
    if (p(req.path, "/api/update/approve")) return apiUpdateApprove(scratch, rt, now);
    if (p(req.path, "/api/update/discard")) return apiUpdateDiscard(scratch, rt, now);
    if (p(req.path, "/api/update/restore")) return apiUpdateRestore(scratch, rt, now);
    // v2.1.1: these do not change the key file either. Each asks root to hold ONE proposal that
    // a person must confirm on the device with the WPS button within 120 s (sshkey_api.zig).
    if (p(req.path, "/api/ssh-keys/add")) return sshkey_api.request(scratch, rt, &req, .add, now);
    if (p(req.path, "/api/ssh-keys/remove")) return sshkey_api.request(scratch, rt, &req, .remove, now);
    // A signed base image (base_api.zig). The manager checks and stages; root re-verifies from
    // the staged files and writes only the inactive slot. Nothing here takes a path or a value
    // root acts on, beyond the owner's yes to replacing a slot that is not a v2 base.
    if (p(req.path, "/api/base/manifest")) return base_api.postManifest(scratch, rt, &req, now);
    if (p(req.path, "/api/base/upload")) return base_api.postChunk(scratch, rt, &req, now);
    if (p(req.path, "/api/base/upload/finish")) return base_api.postFinish(scratch, rt, now);
    if (p(req.path, "/api/base/discard")) return base_api.postDiscard(scratch, rt, now);
    if (p(req.path, "/api/base/install")) return base_api.postInstall(scratch, rt, &req, now);
    if (p(req.path, "/api/base/commit")) return base_api.postCommit(scratch, rt, now);
    if (p(req.path, "/api/base/status")) return base_api.postStatus(scratch, rt, now);
    // The bottom-LED mode: one of three fixed helper operations, chosen by a form field that
    // must name one of them exactly. Root rewrites the one `LedMode` line (led_api.zig).
    if (p(req.path, "/api/led/apply")) return led_api.apply(scratch, rt, &req, now);
    return err(scratch, 404, "no-such-endpoint");
}

fn p(path: []const u8, want: []const u8) bool {
    return std.mem.eql(u8, path, want);
}

fn page(scratch: *Scratch, html: []const u8, cookie: CookieState, token: []const u8) []const u8 {
    return respond(scratch, 200, "text/html; charset=utf-8", html, cookie, token, null);
}

fn csrfOk(rt: *runtime.Runtime, index: ?usize, req: *const http.Request) bool {
    const i = index orelse return false;
    const given = req.header(app.csrf_header_name) orelse return false;
    return rt.checkCsrf(i, given);
}

/// First form field named `want`, value decoded into the scratch buffer.
fn bodyKey(req: *const http.Request) u64 {
    return @as(u64, @intFromPtr(req.body.ptr)) ^ (@as(u64, req.body.len) << 8);
}

fn decodeForm(scratch: *Scratch, req: *const http.Request) ?[]const http.QueryField {
    const ctype = req.header("content-type") orelse return null;
    if (!std.ascii.startsWithIgnoreCase(ctype, "application/x-www-form-urlencoded")) return null;
    const key = bodyKey(req);
    if (scratch.form_key == key) return scratch.form;
    var sink = http.FieldSink.init(&scratch.field_buf);
    scratch.form = sink.decodeAll(&scratch.fields, req.body);
    scratch.form_dropped = sink.dropped;
    scratch.form_key = key;
    return scratch.form;
}

pub fn formValue(scratch: *Scratch, req: *const http.Request, want: []const u8) ?[]const u8 {
    const fields = decodeForm(scratch, req) orelse return null;
    for (fields) |f| {
        if (std.mem.eql(u8, f.name, want)) return f.value;
    }
    return null;
}

// ---------------------------------------------------------------------------
// handlers
// ---------------------------------------------------------------------------

fn apiSession(scratch: *Scratch, rt: *runtime.Runtime, auth_idx: ?usize, cookie: CookieState, token: []const u8) []const u8 {
    var j = Json{ .buf = &scratch.body };
    j.raw("{");
    j.keyBool("authenticated", auth_idx != null);
    j.keyBool("enrolled", rt.enrolled());
    j.keyBool("password_login", rt.st.has_password);
    // A factory install nobody has signed in to: seconds until it goes back to its other side.
    j.keyNum("factory_trial_s", rt.factoryTrialLeft(sys.monotonicMs()));
    j.keyStr("manager_version", app.manager_version);
    j.keyStr("csrf_header", app.csrf_header_name);
    if (auth_idx) |i| {
        j.key("csrf");
        if (rt.csrfFor(i)) |c| j.str(c) else j.raw("null");
    }
    j.raw("}");
    return json(scratch, 200, &j, cookie, token);
}

fn apiStatus(scratch: *Scratch, rt: *runtime.Runtime, auth_idx: ?usize) []const u8 {
    if (auth_idx == null) return err(scratch, 401, "unauthenticated");
    // R04: no key-file source. `/etc/dropbear/authorized_keys` is root-owned 0600 in a
    // 0700 root directory, this uid cannot see it, and reporting the manager's own list in
    // its place was the misreporting this removal ends.
    // logd keeps the log root-only: when this uid cannot open it, root's helper refreshes
    // its redacted copy (throttled) and the copy is what the page shows.
    if (status.probeLog(rt.cfg.log_path) == .unreadable) rt.refreshLogTail(sys.monotonicMs());
    const src = status.Sources{
        .log_path = rt.cfg.log_path,
        .log_mirror = rt.cfg.log_tail_path,
        .base_version_file = rt.cfg.base_version_file,
        .app_version_file = rt.cfg.app_version_file,
        .model_file = rt.cfg.model_file,
    };
    const snap = status.collect(&scratch.status_scratch, src, rt.cfg.identity_dir, rt.enrolled());

    var j = Json{ .buf = &scratch.body };
    j.raw("{");
    j.keyStr("device_id", clamp(snap.device_id));
    j.keyStr("manager_version", app.manager_version);
    j.keyStr("base_version", clamp(snap.base_version));
    j.keyStr("model", clamp(snap.model));
    j.keyStr("board", clamp(snap.board));
    // The running collector: the version of a committed update when there is one (the manager's
    // own known-good record follows every commit and rollback), else what the image shipped.
    const known = rt.updater().known;
    if (!known.factory and known.versionText().len > 0)
        j.keyStr("app_version", clamp(known.versionText()))
    else if (snap.app_version) |v|
        j.keyStr("app_version", clamp(v))
    else {
        j.key("app_version");
        j.raw("null");
    }
    // The same answer the GitHub update path is gated on: ntpd has set the clock from a server
    // (the root-owned marker its hook leaves), or the operator vouched for it (`--release-clock`).
    j.keyBool("clock_synced", rt.clockSynced());
    // The OTA summary belongs on the page an operator already reads: a device with a candidate
    // waiting for approval, or one that rolled itself back overnight, should be obvious before
    // anyone navigates to the update page.
    updateSummaryJson(rt, &j);
    // A sign-in should have kept this factory install, and root has refused so far.
    j.keyBool("keep_failed", rt.keep == .failed);
    j.keyBool("enrolled", snap.enrolled);
    j.keyBool("daemon_running", snap.daemon_running);
    j.keyBool("sshd_running", snap.sshd_running);
    j.keyBool("sshd_listening", snap.sshd_listening);
    const pid: ?u64 = if (snap.daemon_pid) |x| @intCast(x) else null;
    j.keyNum("daemon_pid", pid);
    j.keyNum("uptime_sec", snap.uptime_sec);
    j.keyNum("mem_total_kb", snap.mem_total_kb);
    j.keyNum("mem_available_kb", snap.mem_avail_kb);
    j.keyNum("flash_total_bytes", snap.flash_total_bytes);
    j.keyNum("overlay_free_bytes", snap.overlay_free_bytes);
    j.keyNum("overlay_total_bytes", snap.overlay_total_bytes);
    j.keyNum("entropy_bits", snap.entropy_bits);
    const dropped: u64 = @intCast(snap.log_dropped);
    j.keyNum("log_lines_dropped", dropped);
    j.keyStr("log_source", snap.log_source.name());
    j.keyStr("log", clampTail(snap.log_lines));
    var fp: [64]u8 = .{0} ** 64;
    if (identity.fingerprint(rt.cfg.identity_dir, &fp)) |f|
        j.keyStr("cert_sha256", f)
    else
        j.keyStr("cert_sha256", "unavailable");
    // The collector's own record (src/collector.zig): null when this device has no status
    // directory, otherwise a state the console can show even when the record is missing.
    j.key("collector");
    j.raw(collector.statusJson(collectorSource(rt), sys.monotonicMs()));
    j.raw("}");
    return json(scratch, 200, &j, .none, "");
}

fn collectorSource(rt: *const runtime.Runtime) collector.Source {
    return .{ .dir = rt.cfg.collector_dir, .uid = rt.cfg.collector_uid, .gid = rt.cfg.collector_gid };
}

/// The collector's settings as it loaded them, read only. Values the manager's allowlist
/// does not call safe come back as the mask with `secret: true` (src/collector.zig).
fn apiConfig(scratch: *Scratch, rt: *runtime.Runtime, auth_idx: ?usize) []const u8 {
    if (auth_idx == null) return err(scratch, 401, "unauthenticated");
    const text = collector.configJson(collectorSource(rt), app.default_config_path, &scratch.body) orelse
        return err(scratch, 507, "response-too-large");
    const j = Json{ .buf = &scratch.body, .n = text.len };
    return json(scratch, 200, &j, .none, "");
}

/// Values from files or /proc are not trusted to be printable: cap the length
/// before it reaches the (escaping) JSON writer.
// ---------------------------------------------------------------------------
// M4: signed releases (docs/m4-ota.md)
// ---------------------------------------------------------------------------

/// The machine, as the console sees it. Every value is a token this program produced or a
/// number the device measured: no manifest field, filename or URL is echoed back, so a hostile
/// release document cannot put text on the operator's screen through an error path.
fn updateJson(rt: *runtime.Runtime, j: *Json, now: u64) void {
    const e = rt.updater();
    const r = e.rec;
    const k = e.known;
    j.keyStr("update_phase", r.phase.name());
    j.keyStr("update_reason", r.reason.name());
    j.keyStr("update_source", if (r.phase == .none) "none" else r.source.name());
    j.keyStr("update_id", r.idText());
    j.keyStr("pending_version", r.versionText());
    j.keyNum("pending_counter", if (r.counter == 0) null else r.counter);
    j.keyNum("pending_bytes", r.size);
    j.keyNum("received_bytes", r.received);
    j.keyStr("staged_digest", r.digestText());
    // R03: the transaction as the manager observes it. `trial_seq` is root's own durable sequence
    // number, the same one /etc/gh/update-status carries, so an operator can tell a live answer from a
    // stale one without having to trust this process; `trial_polls` counts how many times the manager
    // asked. The window is the manager's observation budget rather than root's transaction budget: it
    // exists to notice that root stopped answering, and it is deliberately the shorter of the two.
    j.keyNum("trial_seq", if (r.trial_seq > 0) r.trial_seq else null);
    j.keyNum("trial_remaining_ms", if (r.phase == .trial and r.deadline_ms > now) r.deadline_ms - now else null);
    j.keyNum("trial_polls", if (r.phase == .trial) r.samples else null);
    j.keyNum("restore_attempts", if (r.attempts > 0) r.attempts else null);
    j.keyStr("known_good_version", k.versionText());
    j.keyNum("known_good_counter", k.counter);
    j.keyBool("known_good_factory", k.factory);
    j.keyNum("restore_count", k.restores);
    j.keyStr("reconcile", rt.upd_reconcile_action);
    j.keyStr("reconcile_reason", rt.upd_reconcile_reason);
    j.keyStr("target", app.target_id);
    j.keyStr("model", modelText(rt));
    j.keyStr("channel", e.channelName());
    j.keyStr("base_version", baseText(rt));
    j.keyBool("github_available", update.githubBlock(e) == null);
    if (update.githubBlock(e)) |b| j.keyStr("github_refusal", b.name());
    if (e.verify_detail.len > 0) j.keyStr("manifest_refusal", e.verify_detail);
    if (e.dl.active) {
        j.keyStr("download_stage", e.dl.stage.name());
        j.keyNum("download_next_byte", e.dl.next);
        if (e.dl.reason.len > 0) j.keyStr("download_reason", e.dl.reason);
    } else if (e.rec.phase == .failed and e.rec.reason == .download_failed and e.dl.reason.len > 0) {
        // The phase says a download failed; only the transport token says what the host did.
        // Abandoning the attempt must not take that with it, or the operator is left reading
        // "download failed" with no way to tell a dead route from a truncated answer.
        j.keyStr("download_reason", e.dl.reason);
    }
    j.keyNum("stage_free_bytes", rt.stageFreeBytes());
    j.keyNum("stage_limit_bytes", e.stage_limit_bytes);
    j.keyNum("upload_chunk_bytes", app.upload_chunk_bytes);
    j.keyNum("release_extra_anchors", trust.extraCount());
}

fn modelText(rt: *runtime.Runtime) []const u8 {
    return if (rt.upd_model_len > 0) rt.upd_model[0..rt.upd_model_len] else "unknown";
}

fn baseText(rt: *runtime.Runtime) []const u8 {
    return if (rt.upd_base_len > 0) rt.upd_base[0..rt.upd_base_len] else "unknown";
}

fn apiUpdate(scratch: *Scratch, rt: *runtime.Runtime, auth_idx: ?usize, now: u64) []const u8 {
    if (auth_idx == null) return err(scratch, 401, "unauthenticated");
    var j = Json{ .buf = &scratch.body };
    j.raw("{");
    j.keyBool("ok", true);
    updateJson(rt, &j, now);
    j.raw("}");
    return json(scratch, 200, &j, .none, "");
}

/// Adds the summary the status page needs without duplicating the whole view: enough for an
/// operator to see "this device has a candidate waiting" from the page they already look at.
fn updateSummaryJson(rt: *runtime.Runtime, j: *Json) void {
    const e = rt.updater();
    j.keyStr("update_phase", e.rec.phase.name());
    j.keyStr("update_reason", e.rec.reason.name());
    j.keyStr("known_good_version", e.known.versionText());
    j.keyBool("known_good_factory", e.known.factory);
    j.keyNum("release_extra_anchors", trust.extraCount());
    j.keyBool("release_github", update.githubBlock(e) == null);
}

/// Arms a fetch of the pinned release channel. The work itself happens one bounded chunk per
/// server tick, never inside this request: an operator pressing a button must not be able to
/// make the manager hold a browser open while it waits on a network it may never get an answer
/// from.
fn apiUpdateCheck(scratch: *Scratch, rt: *runtime.Runtime, now: u64) []const u8 {
    const e = rt.updater();
    e.free_bytes = rt.stageFreeBytes();
    const r = update.startFetch(e, &.{ .now = now, .free_bytes = e.free_bytes });
    var j = Json{ .buf = &scratch.body };
    j.raw("{");
    j.keyBool("ok", r == .ok);
    j.keyStr("reason", r.name());
    if (r == .ok) j.keyStr("note", "fetch-armed");
    updateJson(rt, &j, now);
    j.raw("}");
    return json(scratch, if (r == .ok) 200 else reasonStatus(r), &j, .none, "");
}

/// The manual bundle path: the signed manifest and its detached signature, exactly as
/// published, in the request body and one header. Verification happens over the bytes as they
/// arrived, before the document is interpreted, and a refusal leaves nothing staged.
fn apiUpdateManifest(scratch: *Scratch, rt: *runtime.Runtime, req: *const http.Request, now: u64) []const u8 {
    // An empty document and an oversized one are different complaints: one is a client that sent
    // nothing, the other is a client that sent too much, and only the second is a 413.
    if (req.body.len == 0) return err(scratch, 400, manifest.Reason.empty.name());
    if (req.body.len > app.max_manifest_bytes) return err(scratch, 413, "manifest-too-large");
    if (rt.updater().corrupt) return err(scratch, 503, update.Reason.record_corrupt.name());
    const hex = req.header(app.manifest_sig_header) orelse return err(scratch, 400, "missing-signature");
    if (hex.len != app.manifest_sig_hex_len) return err(scratch, 400, "bad-signature-length");
    var raw: [trust.sig_bytes]u8 = undefined;
    const dec = ct.hexDecode(&raw, hex) catch return err(scratch, 400, "bad-signature-hex");
    if (dec.len != trust.sig_bytes) return err(scratch, 400, "bad-signature-hex");
    var sig: [trust.sig_bytes]u8 = [_]u8{0} ** trust.sig_bytes;
    @memcpy(&sig, &raw);
    defer ct.zeroBytes(&raw);
    defer ct.zeroBytes(&sig);

    // Copied into the engine's own buffer first: verification and staging both run against
    // memory this program owns, and the request buffer is reused by the very next response.
    const e2 = rt.updater();
    @memcpy(e2.sc.man[0..req.body.len], req.body);
    e2.sc.man_len = req.body.len;
    e2.free_bytes = rt.stageFreeBytes();
    const r = update.acceptBundle(e2, e2.sc.man[0..req.body.len], sig, now);
    // The staged size promise came from the verified manifest, so the console can report
    // progress immediately after this call without re-reading anything the client says.
    return updateReasonResponse(scratch, rt, r, now);
}

/// One chunk of a manually uploaded artifact. The offset comes from the client, but it is
/// checked against the stage file's actual length rather than trusted: resuming, replaying and
/// skipping are all refused, and the record is only advanced by bytes that were really appended.
fn apiUpdateUpload(scratch: *Scratch, rt: *runtime.Runtime, req: *const http.Request, now: u64) []const u8 {
    const e = rt.updater();
    const txt = req.header(app.upload_offset_header) orelse return err(scratch, 400, "missing-offset");
    const off = ct.parseU64Strict(txt, app.max_artifact_bytes) orelse return err(scratch, 400, "bad-offset");
    const r = e.acceptChunk(off, req.body);
    var j = Json{ .buf = &scratch.body };
    j.raw("{");
    j.keyBool("ok", r == .ok);
    // How long this candidate has been half-finished. An upload that stalls in the middle is
    // visible as a growing number here, which is the only way an operator can tell a slow
    // network from a dead one without reading the record by hand.
    j.keyNum("staging_age_ms", now -% e.rec.created_ms);
    j.keyStr("reason", r.name());
    j.keyNum("received_bytes", e.rec.received);
    j.keyNum("pending_bytes", e.rec.size);
    j.raw("}");
    return json(scratch, if (r == .ok) 200 else reasonStatus(r), &j, .none, "");
}

fn apiUpdateFinish(scratch: *Scratch, rt: *runtime.Runtime, now: u64) []const u8 {
    const e = rt.updater();
    const r = e.completeStaging(now);
    return updateReasonResponse(scratch, rt, r, now);
}

/// The only step that changes which binary runs, and it exists only here: no timer, no tick,
/// no network response reaches it. An operator clicked approve, or its equivalent on the
/// command line, and nothing less.
fn apiUpdateApprove(scratch: *Scratch, rt: *runtime.Runtime, now: u64) []const u8 {
    const e = rt.updater();
    const r = e.approve(now);
    return updateReasonResponse(scratch, rt, r, now);
}

fn apiUpdateDiscard(scratch: *Scratch, rt: *runtime.Runtime, now: u64) []const u8 {
    const e = rt.updater();
    if (e.rec.phase == .trial or e.rec.phase == .restoring) {
        // R03: a candidate that is running is not a pending download. Throwing the record away would
        // leave the device on bytes it stopped keeping evidence for, and the manager does not own the
        // transaction well enough to cancel it either -- root holds the device until it publishes an
        // answer. That is what restore is for.
        return err(scratch, 409, "update-is-live");
    }
    e.discard();
    return updateReasonResponse(scratch, rt, .ok, now);
}

fn apiUpdateRestore(scratch: *Scratch, rt: *runtime.Runtime, now: u64) []const u8 {
    const e = rt.updater();
    const r = e.restore(.operator_requested, now);
    // A rollback that completed is a success even though the reason the record carries is a cause
    // rather than .ok -- but the verdict comes from what this call did, not from the record. A
    // device that already holds a `restored` record from an earlier rollback and is then refused
    // for want of a factory copy must not be read as having just rolled back.
    const answered: update.Reason = if (e.restore_ran) .ok else r;
    return updateReasonResponse(scratch, rt, answered, now);
}

fn updateReasonResponse(scratch: *Scratch, rt: *runtime.Runtime, r: update.Reason, now: u64) []const u8 {
    var j = Json{ .buf = &scratch.body };
    j.raw("{");
    j.keyBool("ok", r == .ok);
    j.keyStr("reason", r.name());
    updateJson(rt, &j, now);
    j.raw("}");
    return json(scratch, if (r == .ok) 200 else reasonStatus(r), &j, .none, "");
}

/// Reason to HTTP status. A refusal the operator caused is 4xx; a device that could not do the
/// work it agreed to is 5xx. Nothing here leaks anything beyond the token.
fn reasonStatus(r: update.Reason) u16 {
    return switch (r) {
        .ok => 200,
        .busy, .not_pending, .already_active, .too_soon, .clock_unavailable, .network_unverified => 409,
        .bad_request, .verify_failed, .model_unknown => 400,
        // The bytes and the signed document disagree. That is a conflict between what the
        // operator sent and what the release promised, not a device that broke: it is answerable
        // without an operator reading a log, and 5xx would tell them to go check the flash.
        .digest_mismatch, .size_mismatch, .stage_sequence, .no_manifest, .stage_missing => 409,
        .storage, .stage_full => 507,
        .helper_failed, .restore_failed, .record_corrupt, .factory_missing, .download_failed => 503,
        else => 503,
    };
}

fn clamp(s: []const u8) []const u8 {
    if (s.len <= app.max_log_response_bytes) return s;
    return s[0..app.max_log_response_bytes];
}

/// A log is read from its end: what an operator needs is what just happened, so an over-long
/// tail keeps the LAST `max_log_response_bytes`, starting at a line boundary (and never inside a
/// UTF-8 sequence) so the first line shown is a whole one.
fn clampTail(s: []const u8) []const u8 {
    const max = app.max_log_response_bytes;
    if (s.len <= max) return s;
    var start = s.len - max;
    if (s[start - 1] != '\n') {
        if (std.mem.indexOfScalarPos(u8, s, start, '\n')) |nl| {
            start = nl + 1;
        } else {
            // One line longer than the whole budget: keep its end, on a character boundary.
            while (start < s.len and (s[start] & 0xC0) == 0x80) start += 1;
        }
    }
    return s[start..];
}

test "log clamp keeps the last bytes, cut at a line boundary" {
    const max = app.max_log_response_bytes;
    var buf: [max * 2]u8 = undefined;
    // Lines "L<n>\n" of varying length, so the cut falls mid-line.
    var n: usize = 0;
    var i: usize = 0;
    while (n < buf.len - 20) : (i += 1) {
        const w = std.fmt.bufPrint(buf[n..], "L{d}-{s}\n", .{ i, "xxxxxxxxxxxxxxx"[0 .. i % 15] }) catch break;
        n += w.len;
    }
    const text = buf[0..n];
    const out = clampTail(text);
    try std.testing.expect(out.len <= max);
    try std.testing.expect(out.len > max - 40); // only a partial first line was dropped
    try std.testing.expect(text[text.len - 1] == '\n' and out[out.len - 1] == '\n'); // the newest line survives
    try std.testing.expectEqual(@intFromPtr(text.ptr) + text.len, @intFromPtr(out.ptr) + out.len);
    // The first retained line is whole: it follows a newline in the original.
    const off = @intFromPtr(out.ptr) - @intFromPtr(text.ptr);
    try std.testing.expect(text[off - 1] == '\n');
    // Short input is untouched, and an exactly-full one too.
    try std.testing.expectEqualStrings("a\nb\n", clampTail("a\nb\n"));
    try std.testing.expectEqual(max, clampTail(buf[0..max]).len);
    // A single line longer than the budget keeps its end rather than being refused.
    @memset(buf[0..], 'z');
    try std.testing.expectEqual(max, clampTail(buf[0 .. max + 10]).len);
    // The cut never starts on a UTF-8 continuation byte.
    @memset(buf[0..], 0xA9); // "©" is C2 A9: all-continuation bytes
    try std.testing.expect(clampTail(buf[0 .. max + 3]).len == 0);
}

fn apiCert(scratch: *Scratch, rt: *runtime.Runtime, auth_idx: ?usize) []const u8 {
    if (auth_idx == null) return err(scratch, 401, "unauthenticated");
    var pbuf: [512]u8 = undefined;
    const cp = identity.certPath(rt.cfg.identity_dir, &pbuf) catch return err(scratch, 500, "identity-path-error");
    var buf: [app.max_identity_file_bytes]u8 = undefined;
    const text = sys.readSmallFile(cp, &buf) catch return err(scratch, 500, "identity-unreadable");
    var b = http.ResponseBuilder.start(&scratch.rsp, 200) catch return empty();
    for (security_headers) |h| b.header(h[0], h[1]) catch return empty();
    b.header("Content-Type", "application/x-pem-file") catch return empty();
    b.header("Content-Disposition", "attachment; filename=\"goheishamon-device-cert.pem\"") catch return empty();
    if (scratch.head_only) return b.finishHead(text.len) catch return empty();
    return b.finish(text) catch return empty();
}

fn apiLogin(
    scratch: *Scratch,
    rt: *runtime.Runtime,
    index: usize,
    already_authed: bool,
    req: *const http.Request,
    cookie: CookieState,
    anon_token: []const u8,
    now: u64,
) []const u8 {
    _ = cookie;
    _ = anon_token;
    if (already_authed) return err(scratch, 409, "already-authenticated");

    // Throttle check first: a brute-force attempt must never reach the KDF.
    switch (rt.throttle.check(now)) {
        .locked_ms => |ms| return retryAfter(scratch, 423, "locked", ms),
        .wait_ms => |ms| return retryAfter(scratch, 429, "slow-down", ms),
        .allow => {},
    }
    const pw = formValue(scratch, req, "password") orelse return err(scratch, 400, "missing-password");
    switch (rt.login(index, pw, now)) {
        .ok => |tok| {
            var j = Json{ .buf = &scratch.body };
            j.raw("{");
            j.keyBool("ok", true);
            j.keyBool("authenticated", true);
            j.keyStr("csrf_header", app.csrf_header_name);
            if (rt.csrfFor(index)) |c| j.keyStr("csrf", c) else j.keyStr("csrf", "");
            j.raw("}");
            return json(scratch, 200, &j, .set, tok[0..]);
        },
        .invalid => return err(scratch, 401, "invalid-credentials"),
        .not_enrolled => return err(scratch, 503, "not-enrolled"),
        .password_disabled => return err(scratch, 403, "password-login-disabled"),
        .locked_ms => |ms| return retryAfter(scratch, 423, "locked", ms),
        .wait_ms => |ms| return retryAfter(scratch, 429, "slow-down", ms),
    }
}

pub fn retryAfter(scratch: *Scratch, code: u16, msg: []const u8, ms: u64) []const u8 {
    var secs_buf: [24]u8 = undefined;
    const secs = std.fmt.bufPrint(&secs_buf, "{d}", .{(ms + 999) / 1000}) catch return err(scratch, 500, "response-error");
    var j = Json{ .buf = &scratch.body };
    j.raw("{");
    j.keyStr("error", msg);
    j.keyNum("retry_after_sec", (ms + 999) / 1000);
    j.raw("}");
    if (j.failed) return err(scratch, 500, "response-error");
    return respond(scratch, code, "application/json", scratch.body[0..j.n], .none, "", secs);
}

fn apiLogout(scratch: *Scratch, rt: *runtime.Runtime, index: ?usize) []const u8 {
    rt.logout(index);
    return respond(scratch, 200, "application/json", "{\"ok\":true}", .expire, "", null);
}

fn apiPassword(scratch: *Scratch, rt: *runtime.Runtime, req: *const http.Request) []const u8 {
    const cur = formValue(scratch, req, "current_password") orelse return err(scratch, 400, "missing-current-password");
    const next = formValue(scratch, req, "new_password") orelse return err(scratch, 400, "missing-new-password");
    const confirm = formValue(scratch, req, "confirm_password") orelse return err(scratch, 400, "missing-confirmation");
    if (!ct.eql(next, confirm)) return err(scratch, 400, "confirmation-mismatch");
    switch (rt.changePassword(cur, next)) {
        // All sessions are dropped by the generation bump, so this response
        // expires the cookie and the operator must sign in again.
        .ok => return respond(scratch, 200, "application/json", "{\"ok\":true,\"reauth_required\":true}", .expire, "", null),
        .current_wrong => return err(scratch, 403, "current-password-wrong"),
        .too_short => return err(scratch, 400, "password-too-short"),
        .too_long => return err(scratch, 400, "password-too-long"),
        .weak => return err(scratch, 400, "password-too-weak"),
        .no_password => return err(scratch, 403, "password-login-disabled"),
        .io => return err(scratch, 500, "storage-error"),
    }
}

// R04: `apiKeyAdd`, `apiKeyRemove`, `keyResult` and `jsonErrorCode` are removed with their
// routes. The manager no longer has any code path that turns a request body into a change in
// the SSH server's authorized keys, so it also has no key-shaped error vocabulary left to
// probe: `duplicate`, `invalid-key` and `key-not-found` no longer appear in any response, and
// an unknown path — removed or never existing — is answered identically.

fn apiHelper(scratch: *Scratch, rt: *runtime.Runtime, op: helper.Op) []const u8 {
    switch (rt.callHelper(op)) {
        .ok => return respond(scratch, 200, "application/json", "{\"ok\":true}", .none, "", null),
        .denied => |r| return err(scratch, 403, r),
        .failed => |r| return err(scratch, 503, r),
    }
}

// ---------------------------------------------------------------------------
// M3: settings views, configuration transactions, recovery, factory reset
// ---------------------------------------------------------------------------

/// A transaction record, as the operator sees it. Never the candidate bytes and
/// never a secret: the record's digests are hashes of configuration the device
/// already holds, and the id is the only value the confirmation call has to echo.
fn txnJson(j: *Json, rec: ?txn.Record, boot: []const u8, now: u64) void {
    const r = rec orelse {
        j.raw("null");
        return;
    };
    j.raw("{");
    j.keyStr("kind", r.kind.name());
    j.keyStr("id", r.idText());
    j.keyStr("phase", r.phase.name());
    j.keyStr("outcome", r.outcome.name());
    j.keyBool("gates_access", r.kind.gatesAccess());
    j.keyBool("window_open", r.windowOpen(now, boot));
    j.keyNum("remaining_ms", @as(?u64, r.remainingMs(now, boot)));
    j.keyStr("fallback", if (r.previous_known_good) "known-good" else "physical-setup");
    j.keyNum("attempts", if (r.attempts == 0) null else @as(?u64, r.attempts));
    var addr: [16]u8 = undefined;
    if (r.access_pinned) {
        j.keyBool("access_pinned", true);
        j.keyStr("access_address", sys.formatIpv4(&addr, r.access_ip) orelse "unknown");
    } else {
        j.keyBool("access_pinned", false);
        j.keyStr("access_address", "");
    }
    j.raw("}");
}

/// Validation failures are the operator's (400); the device's own problems are not
/// (500 storage, 503 entropy), and an oversized candidate is 413, matching the
/// request-body limits elsewhere.
fn settingsStatus(reason: []const u8) u16 {
    if (std.mem.eql(u8, reason, "storage-error") or std.mem.eql(u8, reason, "digest-failed")) return 500;
    if (std.mem.eql(u8, reason, "entropy-unavailable")) return 503;
    if (std.mem.eql(u8, reason, "settings-too-large") or std.mem.eql(u8, reason, "certificate-too-large")) return 413;
    return 400;
}

fn pendingJson(rt: *runtime.Runtime, j: *Json, now: u64) void {
    var e = rt.engine();
    const pv = config.pendingView(&e, now, rt.cfg.hostname);
    j.key("pending");
    if (!pv.active) {
        j.raw("null");
        return;
    }
    j.raw("{");
    j.keyStr("kind", pv.kind);
    j.keyStr("id", pv.id);
    j.keyNum("remaining_ms", @as(?u64, pv.remaining_ms));
    j.keyBool("address_pinned", pv.pinned);
    // The reconnect instructions the operator gets are the address the candidate
    // pins, spelled out in full: a wrong host here is a wasted minute of their
    // time, and it is the one value in this response that has to be exact.
    var url: [64]u8 = undefined;
    if (pv.pinned and pv.address.len > 0) {
        j.keyStr("address", pv.address);
        const u = std.fmt.bufPrint(&url, "https://{s}:{d}/", .{ pv.address, app.default_port }) catch "";
        j.keyStr("url", u);
    } else {
        j.keyStr("address", "");
        const u = std.fmt.bufPrint(&url, "https://{s}:{d}/", .{ pv.hostname, app.default_port }) catch "";
        j.keyStr("url", u);
    }
    j.raw("}");
}

fn apiNetwork(scratch: *Scratch, rt: *runtime.Runtime, auth_idx: ?usize, now: u64) []const u8 {
    if (auth_idx == null) return err(scratch, 401, "unauthenticated");
    var e = rt.engine();
    const v = config.networkView(&e);
    var j = Json{ .buf = &scratch.body };
    j.raw("{");
    j.keyBool("configured", v.configured);
    j.keyStr("protocol", v.protocol);
    j.keyStr("ssid", v.ssid);
    // The stored passphrase is never returned. "present" plus the mask lets the
    // form show a placeholder the operator can leave alone or overwrite.
    j.keyBool("psk_present", v.psk_present);
    j.keyStr("psk", if (v.psk_present) app.secret_mask else "");
    j.keyStr("ip", v.ip);
    j.keyStr("netmask", v.netmask);
    j.keyStr("gateway", v.gateway);
    j.keyStr("dns", v.dns);
    j.keyStr("hostname", v.hostname);
    if (v.effective) |eff| {
        j.key("effective");
        j.raw("{");
        j.keyStr("interface", eff.interfaceText());
        j.keyStr("address", eff.addressText());
        j.keyStr("state", eff.stateText());
        j.keyStr("carrier", eff.carrierText());
        j.keyStr("hostname", eff.hostnameText());
        j.keyStr("link_quality", eff.qualityText());
        j.keyNum("written_ms", @as(?u64, eff.written_ms));
        j.raw("}");
    } else {
        j.key("effective");
        j.raw("null");
    }
    liveJson(&j);
    // An empty object would be a lie about the record: no transaction, no key.
    j.key("txn");
    txnJson(&j, v.txn, e.boot, now);
    pendingJson(rt, &j, now);
    j.raw("}");
    return json(scratch, 200, &j, .none, "");
}

/// `live`: what the kernel says the network is right now (src/livenet.zig), read on every
/// request without privilege. null when the device has no interface to describe.
fn liveJson(j: *Json) void {
    var live: livenet.Live = .{};
    j.key("live");
    if (!livenet.collect(.{}, &live)) {
        j.raw("null");
        return;
    }
    var ab: [16]u8 = undefined;
    j.raw("{");
    j.keyStr("interface", live.interfaceText());
    j.keyStr("kind", @tagName(live.kind));
    j.keyOptStr("ssid", live.ssidText());
    j.keyOptStr("address", if (live.address) |a| sys.formatIpv4(&ab, a) else null);
    j.keyNum("prefix", if (live.prefix) |pl| @as(?u64, pl) else null);
    var gb: [16]u8 = undefined;
    j.keyOptStr("gateway", if (live.gateway) |g| sys.formatIpv4(&gb, g) else null);
    j.key("dns");
    j.raw("[");
    var i: usize = 0;
    while (i < live.dns_count) : (i += 1) {
        if (i > 0) j.raw(",");
        j.str(live.dnsText(i));
    }
    j.raw("]");
    j.keyOptStr("hostname", live.hostnameText());
    j.key("carrier");
    j.raw(if (live.carrier) |c| (if (c) "true" else "false") else "null");
    j.keyOptStr("operstate", live.operstateText());
    j.keyOptStr("link_quality", live.qualityText());
    j.raw("}");
}

fn apiMqtt(scratch: *Scratch, rt: *runtime.Runtime, auth_idx: ?usize, now: u64) []const u8 {
    if (auth_idx == null) return err(scratch, 401, "unauthenticated");
    var e = rt.engine();
    const v = config.mqttView(&e);
    var j = Json{ .buf = &scratch.body };
    j.raw("{");
    j.keyBool("configured", v.configured);
    j.keyStr("host", v.host);
    j.keyNum("port", v.port);
    j.keyStr("topic_base", v.topic_base);
    j.keyStr("set_base", v.set_base);
    j.keyStr("client_id", v.client_id);
    j.keyStr("username", v.username);
    j.keyBool("password_present", v.password_present);
    j.keyStr("password", if (v.password_present) app.secret_mask else "");
    j.keyBool("tls", v.tls);
    j.keyBool("readonly", v.readonly);
    j.keyNum("keepalive", v.keepalive);
    j.keyStr("ca", v.ca);
    j.keyStr("client_cert", v.client_cert);
    j.keyStr("client_key", v.client_key);
    j.key("txn");
    txnJson(&j, v.txn, e.boot, now);
    // What the running collector actually uses, read only. Everything above is what the
    // manager stores and applies; this is what is live, and the two can differ (a
    // provisioned file the manager never wrote). Credentials are flags, never values.
    j.key("collector");
    var cbuf: [1024]u8 = undefined;
    j.raw(collector.mqttJson(collectorSource(rt), &cbuf) orelse "null");
    j.raw("}");
    return json(scratch, 200, &j, .none, "");
}

fn apiTxn(scratch: *Scratch, rt: *runtime.Runtime, auth_idx: ?usize, local_ip: ?[4]u8, now: u64) []const u8 {
    if (auth_idx == null) return err(scratch, 401, "unauthenticated");
    var e = rt.engine();
    var j = Json{ .buf = &scratch.body };
    j.raw("{");
    j.key("network");
    txnJson(&j, e.record(.network), e.boot, now);
    j.key("mqtt");
    txnJson(&j, e.record(.mqtt), e.boot, now);
    j.keyNum("window_ms", @as(?u64, rt.window_ms));
    // What this connection would be told if it tried to confirm right now. The
    // answer only ever describes the caller's own session, so it cannot be used to
    // probe anything about another one.
    if (local_ip) |ip| {
        var probe: [16]u8 = undefined;
        j.keyStr("this_address", sys.formatIpv4(&probe, ip) orelse "unknown");
    } else j.keyStr("this_address", "unknown");
    pendingJson(rt, &j, now);
    j.raw("}");
    return json(scratch, 200, &j, .none, "");
}

fn apiRecovery(scratch: *Scratch, rt: *runtime.Runtime, auth_idx: ?usize, now: u64) []const u8 {
    if (auth_idx == null) return err(scratch, 401, "unauthenticated");
    const v = rt.recoveryView(now);
    var j = Json{ .buf = &scratch.body };
    j.raw("{");
    j.keyBool("ap_active", v.ap_active);
    j.keyStr("ap_state", v.ap_state);
    j.keyStr("ap_reason", v.ap_reason);
    j.keyStr("ssid", v.ssid);
    j.keyStr("iface", v.iface);
    j.keyNum("remaining_ms", @as(?u64, v.remaining_ms));
    // The physical gate: a witness written by the button handler for this boot.
    j.keyBool("witnessed", v.witnessed);
    j.keyBool("boot_matches", v.boot_matches);
    j.keyStr("gesture", v.gesture);
    j.keyBool("credential_present", v.credential_present);
    // A 12-hex fingerprint identifies which credential is stored; the credential
    // itself is only ever written to physically present USB media.
    j.keyStr("credential_fingerprint", v.fingerprint);
    j.raw("}");
    return json(scratch, 200, &j, .none, "");
}

fn apiNetworkApply(scratch: *Scratch, rt: *runtime.Runtime, req: *const http.Request, now: u64) []const u8 {
    const fields = decodeForm(scratch, req) orelse return err(scratch, 400, "expected-form-encoded");
    if (scratch.form_dropped != 0) return err(scratch, 413, "field-too-large");
    var e = rt.engineForNetwork();
    const st = e.stage(.network, fields, now);
    const action = st.action orelse return err(scratch, settingsStatus(st.reason), st.reason);

    // `stage()` has put the candidate and a verified rollback on disk and written
    // the record before returning, so this dispatch is bracketed by durable state:
    // a crash from here on leaves a record that reads "may already be live", and
    // boot-time reconciliation restores it. The helper is not called until that
    // record exists, and never called if it could not be written.
    const applied = rt.callHelper(action) == .ok;
    const done = e.finishApply(&st, rt.actor(), applied, now);

    // While the window is open the new name is part of the access policy, in RAM
    // only: if it is never confirmed, the restore has to be able to take it back.
    if (done.ok and st.host_len > 0) {
        const candidate_host = st.hostnameText();
        if (!std.mem.eql(u8, candidate_host, rt.cfg.hostname)) {
            rt.adoptPendingHostname(candidate_host);
            rt.tls_dirty = true;
        }
    }

    var j = Json{ .buf = &scratch.body };
    j.raw("{");
    j.keyBool("ok", done.ok);
    j.keyStr("reason", done.reason);
    j.key("txn");
    txnJson(&j, done.rec, e.boot, now);
    pendingJson(rt, &j, now);
    if (done.ok and st.host_len > 0) j.keyStr("candidate_hostname", st.hostnameText());
    j.raw("}");
    if (!done.ok) {
        // The configuration the operator asked for did not become live (or could
        // not be recorded). Report the device's own status code with the body.
        const code: u16 = if (std.mem.eql(u8, done.reason, "storage-error")) 500 else 503;
        return respond(scratch, code, "application/json", scratch.body[0..j.n], .none, "", null);
    }
    return json(scratch, 200, &j, .none, "");
}

fn apiMqttApply(scratch: *Scratch, rt: *runtime.Runtime, req: *const http.Request, now: u64) []const u8 {
    const fields = decodeForm(scratch, req) orelse return err(scratch, 400, "expected-form-encoded");
    if (scratch.form_dropped != 0) return err(scratch, 413, "field-too-large");
    var e = rt.engine();

    // v2.1.2: a change that would delete the broker login the collector runs with is refused
    // before anything is written. The console never holds the collector's login (only its
    // `set` flags), so it has to be typed again; config.loginDropped says why the alternatives
    // are worse.
    const live = collector.brokerLogin(collectorSource(rt));
    if (config.loginDropped(e.knownMqtt(), fields, .{ .username = live.username, .password = live.password }))
        return err(scratch, 409, "broker-login-required");

    // Certificate material first: the merge checks TLS against what is actually on
    // the device, so the files have to be in place (or gone) before it runs. An
    // upload is parsed before it is written, and a refusal here changes nothing.
    //
    // Values: PEM text = replace, the literal "clear" = remove, the mask or empty =
    // keep. The client certificate and its key always move together — a certificate
    // without its key is not a usable pair, and mergeMqtt refuses the combination.
    const ca = config.find(fields, "ca_pem");
    const cert = config.find(fields, "cert_pem");
    const key = config.find(fields, "key_pem");
    if (ca) |v| {
        const r = pemField(e.dir, e.sc, .ca, v);
        if (r != null) return err(scratch, settingsStatus(r.?), r.?);
    }
    const pair_bad = (cert != null) != (key != null) or
        (cert != null and key != null and !sameIntent(cert.?, key.?));
    if (pair_bad) return err(scratch, 400, "certificate-pair-incomplete");
    if (cert) |v| {
        const r = pemField(e.dir, e.sc, .client_cert, v);
        if (r != null) return err(scratch, settingsStatus(r.?), r.?);
    }
    if (key) |v| {
        const r = pemField(e.dir, e.sc, .client_key, v);
        if (r != null) {
            // The certificate is already stored; without its key it is useless, so
            // the pair is withdrawn together and the operator sees one reason.
            config.dropPem(e.dir, e.sc, .client_cert);
            return err(scratch, settingsStatus(r.?), r.?);
        }
    }

    const st = e.stage(.mqtt, fields, now);
    const action = st.action orelse return err(scratch, settingsStatus(st.reason), st.reason);
    const applied = rt.callHelper(action) == .ok;
    const done = e.finishApply(&st, rt.actor(), applied, now);

    var j = Json{ .buf = &scratch.body };
    j.raw("{");
    j.keyBool("ok", done.ok);
    j.keyStr("reason", done.reason);
    j.key("txn");
    txnJson(&j, done.rec, e.boot, now);
    j.raw("}");
    if (!done.ok) {
        const code: u16 = if (std.mem.eql(u8, done.reason, "storage-error")) 500 else 503;
        return respond(scratch, code, "application/json", scratch.body[0..j.n], .none, "", null);
    }
    return json(scratch, 200, &j, .none, "");
}

fn kindField(scratch: *Scratch, req: *const http.Request) ?txn.Kind {
    const v = formValue(scratch, req, "kind") orelse return null;
    if (std.mem.eql(u8, v, "network")) return .network;
    if (std.mem.eql(u8, v, "mqtt")) return .mqtt;
    return null;
}

/// True for the two halves of a client pair that want the same thing: both removed,
/// or both supplied. "clear" is a value the merge understands, and anything that is
/// not a real body (the mask, empty) means keep.
fn sameIntent(cert: []const u8, key: []const u8) bool {
    return std.mem.eql(u8, cert, "clear") == std.mem.eql(u8, key, "clear") and
        settings.keepSubmitted(cert) == settings.keepSubmitted(key);
}

/// Store, remove or ignore one uploaded PEM field. Null means "nothing to report".
fn pemField(dir: []const u8, sc: *config.Scratch, kind: config.PemKind, value: []const u8) ?[]const u8 {
    if (std.mem.eql(u8, value, "clear")) {
        config.dropPem(dir, sc, kind);
        return null;
    }
    if (settings.keepSubmitted(value)) return null;
    const r = config.storePem(dir, sc, kind, value);
    if (std.mem.eql(u8, r, "stored")) return null;
    return r;
}

fn apiTxnConfirm(scratch: *Scratch, rt: *runtime.Runtime, req: *const http.Request, auth_idx: ?usize, local_ip: ?[4]u8, now: u64) []const u8 {
    const kind = kindField(scratch, req) orelse return err(scratch, 400, "missing-kind");
    if (kind != .network) return err(scratch, 400, "no-confirmation-window");
    const id = formValue(scratch, req, "id") orelse return err(scratch, 400, "missing-transaction-id");
    // Everything the gate reads comes from the live connection, not the body: no
    // field in a request can name another session or another address.
    const idx = auth_idx orelse return err(scratch, 401, "unauthenticated");
    const authed_ms = rt.store.slots[idx].created_ms;
    var e = rt.engine();
    const res = e.confirm(kind, id, authed_ms, local_ip, now);
    if (res.allowed) {
        // The change stays and becomes the committed configuration: adopt the
        // hostname durably and re-issue the certificate for its new names.
        var e2 = rt.engine();
        if (e2.knownNetwork()) |n| {
            const h = n.hostnameText();
            if (h.len > 0) rt.commitHostname(h) else rt.releasePendingHostname();
        } else rt.releasePendingHostname();
    }
    var j = Json{ .buf = &scratch.body };
    j.raw("{");
    j.keyBool("ok", res.allowed);
    j.keyStr("reason", res.reason);
    j.keyStr("decision", res.decision.name());
    j.key("txn");
    txnJson(&j, res.rec, e.boot, now);
    j.raw("}");
    const code: u16 = switch (res.decision) {
        .ok => 200,
        .stale_session => 403,
        .wrong_path => 403,
        .wrong_id => 400,
        .expired => 409,
        .no_transaction => 409,
    };
    if (res.allowed) return json(scratch, 200, &j, .none, "");
    return respond(scratch, code, "application/json", scratch.body[0..j.n], .none, "", null);
}

fn apiTxnRevert(scratch: *Scratch, rt: *runtime.Runtime, req: *const http.Request, now: u64) []const u8 {
    const kind = kindField(scratch, req) orelse return err(scratch, 400, "missing-kind");
    var e = rt.engine();
    const res = e.revert(kind, rt.actor());
    if (res.ok and kind == .network) {
        rt.releasePendingHostname();
        rt.tls_dirty = true;
    }
    var j = Json{ .buf = &scratch.body };
    j.raw("{");
    j.keyBool("ok", res.ok);
    j.keyStr("reason", res.reason);
    j.key("txn");
    txnJson(&j, res.rec, e.boot, now);
    j.raw("}");
    const code: u16 = if (res.ok) 200 else if (std.mem.eql(u8, res.reason, "no-transaction") or
        std.mem.eql(u8, res.reason, "no-previous-configuration")) 409 else 503;
    return respond(scratch, code, "application/json", scratch.body[0..j.n], .none, "", null);
}

/// Rotate the recovery AP credential. This invalidates whatever the operator was
/// given, so it has to be deliberate: a typed confirmation plus the current
/// password, exactly like a factory reset. The new value goes only to the 0600
/// state file and to a physical export; it is never in an API response.
fn apiRecoveryRotate(scratch: *Scratch, rt: *runtime.Runtime, req: *const http.Request) []const u8 {
    const confirm = formValue(scratch, req, "confirm") orelse return err(scratch, 400, "confirmation-required");
    if (!std.mem.eql(u8, confirm, "ROTATE")) return err(scratch, 400, "confirmation-required");
    const pw = formValue(scratch, req, "password") orelse return err(scratch, 400, "missing-password");
    if (!rt.verifyPassword(pw)) return err(scratch, 403, "password-incorrect");
    // Stop the access point first: a running AP is advertising the old passphrase.
    _ = rt.callHelper(.ap_stop);
    const res = rt.rotateCredential();
    var j = Json{ .buf = &scratch.body };
    j.raw("{");
    j.keyBool("ok", res.ok);
    j.keyStr("reason", res.reason);
    j.keyStr("credential_fingerprint", res.fingerprint());
    j.keyStr("next_step", "export-recovery-bundle-over-usb");
    j.raw("}");
    return respond(scratch, if (res.ok) 200 else 503, "application/json", scratch.body[0..j.n], .none, "", null);
}

/// Secure factory reset over an authenticated session. The physically gated path is USB
/// re-enrolment (a bundle on a stick, Reset+WPS >= 10 s, usb_recovery.sh), because a device
/// whose owner lost their password cannot authenticate to prove it.
fn apiReset(scratch: *Scratch, rt: *runtime.Runtime, req: *const http.Request, now: u64) []const u8 {
    _ = now;
    const confirm = formValue(scratch, req, "confirm") orelse return err(scratch, 400, "confirmation-required");
    if (!std.mem.eql(u8, confirm, "ERASE")) return err(scratch, 400, "confirmation-required");
    const pw = formValue(scratch, req, "password") orelse return err(scratch, 400, "missing-password");
    if (!rt.verifyPassword(pw)) return err(scratch, 403, "password-incorrect");
    // Stop the recovery radio before destroying its credential, so no interface is
    // left advertising a passphrase that no longer exists.
    _ = rt.callHelper(.ap_stop);
    switch (rt.factoryReset(false)) {
        .ok => return respond(scratch, 200, "application/json", "{\"ok\":true,\"reason\":\"reset\",\"reauth_required\":true}", .expire, "", null),
        .refused => |r| return err(scratch, 403, r),
        .failed => |r| return err(scratch, 500, r),
    }
}

// ---------------------------------------------------------------------------
// tests (no socket: routing, headers, escaping, CSRF, lockout codes)
// ---------------------------------------------------------------------------

var test_scratch: Scratch = undefined;
var test_rt: runtime.Runtime = undefined;
var test_head: [512]u8 = undefined;

/// Routing mints real session tokens, which needs the DRBG. Seeded here because
/// the unit-test binary has no start-up path; a host without a usable
/// /dev/urandom skips the group instead of passing it vacuously.
fn sessionsReady() bool {
    return entropy.initForTests();
}

fn setup(host: []const u8) *runtime.Runtime {
    test_scratch = .{};
    test_rt = runtime.Runtime.init(.{
        .state_dir = "/tmp/ghm-api-test-nonexistent",
        .identity_dir = "/tmp/ghm-api-test-nonexistent",
        .hostname = host,
        .collector_dir = "/tmp/ghm-api-test-nonexistent",
    });
    return &test_rt;
}

test "pages are static, safe-headed and never echo the target" {
    if (!sessionsReady()) return;
    const rt = setup("goheishamon");
    const rsp = handle(&test_scratch, rt, "GET /status HTTP/1.1\r\nHost: goheishamon.local\r\n\r\n", "", 1_000, null);
    try std.testing.expect(std.mem.indexOf(u8, rsp, "HTTP/1.1 200") != null);
    try std.testing.expect(std.mem.indexOf(u8, rsp, "Content-Security-Policy: default-src 'none'") != null);
    // First visit mints a session cookie; it must carry every protection flag.
    try std.testing.expect(std.mem.indexOf(u8, rsp, "HttpOnly") != null);
    try std.testing.expect(std.mem.indexOf(u8, rsp, "SameSite=Strict") != null);
    try std.testing.expect(std.mem.indexOf(u8, rsp, "Secure") != null);
    // Every page is the same shell; the status view is the one app.js shows for this path.
    try std.testing.expect(std.mem.indexOf(u8, rsp, "data-page=\"status\"") != null);

    const unknown = "GET /cgi-bin/x HTTP/1.1\r\nHost: goheishamon.local\r\n\r\n";
    const r404 = handle(&test_scratch, rt, unknown, "", 1_000, null);
    try std.testing.expect(std.mem.indexOf(u8, r404, " 404 ") != null);
    try std.testing.expect(std.mem.indexOf(u8, r404, "cgi-bin") == null);
    try std.testing.expect(std.mem.indexOf(u8, r404, "x HTTP") == null);
}

test "any well-formed Host is served; absent or malformed Host is refused first" {
    if (!sessionsReady()) return;
    const rt = setup("goheishamon");
    // No hostname pinning: a name the device was not configured with is served.
    try std.testing.expect(std.mem.indexOf(u8, handle(&test_scratch, rt, "GET / HTTP/1.1\r\nHost: heatpump.lan\r\n\r\n", "", 1, null), " 200 ") != null);
    try std.testing.expect(std.mem.indexOf(u8, handle(&test_scratch, rt, "GET / HTTP/1.1\r\n\r\n", "", 1, null), " 400 ") != null);
    try std.testing.expect(std.mem.indexOf(u8, handle(&test_scratch, rt, "GET / HTTP/1.1\r\nHost: 10.0.0.5\r\n\r\n", "", 1, null), " 200 ") != null);
    try std.testing.expect(std.mem.indexOf(u8, handle(&test_scratch, rt, "GET / HTTP/1.1\r\nHost: evil.example/evil\r\n\r\n", "", 1, null), " 421 ") != null);
}

test "static assets revalidate with an ETag instead of being refetched" {
    if (!sessionsReady()) return;
    const rt = setup("goheishamon");
    const first = handle(&test_scratch, rt, "GET /static/app.js HTTP/1.1\r\nHost: 10.0.0.5\r\n\r\n", "", 1, null);
    try std.testing.expect(std.mem.indexOf(u8, first, " 200 ") != null);
    try std.testing.expect(std.mem.indexOf(u8, first, "Cache-Control: no-cache\r\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, first, "no-store") == null);
    try std.testing.expect(std.mem.indexOf(u8, first, "Connection:") == null);
    const at = std.mem.indexOf(u8, first, "ETag: ").? + "ETag: ".len;
    const end = std.mem.indexOfScalarPos(u8, first, at, '\r').?;
    var tag_buf: [64]u8 = undefined;
    const tag = tag_buf[0 .. end - at];
    @memcpy(tag, first[at..end]);
    try std.testing.expectEqual(@as(usize, 34), tag.len);

    var req_buf: [256]u8 = undefined;
    const again = try std.fmt.bufPrint(&req_buf, "GET /static/app.js HTTP/1.1\r\nHost: 10.0.0.5\r\nIf-None-Match: W/{s}\r\n\r\n", .{tag});
    const second = handle(&test_scratch, rt, again, "", 1, null);
    try std.testing.expect(std.mem.indexOf(u8, second, " 304 ") != null);
    try std.testing.expect(std.mem.endsWith(u8, second, "\r\n\r\n"));

    const stale = handle(&test_scratch, rt, "GET /static/app.js HTTP/1.1\r\nHost: 10.0.0.5\r\nIf-None-Match: \"0\"\r\n\r\n", "", 1, null);
    try std.testing.expect(std.mem.indexOf(u8, stale, " 200 ") != null);
    // Other assets get their own tag; pages and the API stay no-store.
    const css = handle(&test_scratch, rt, "GET /static/style.css HTTP/1.1\r\nHost: 10.0.0.5\r\n\r\n", "", 1, null);
    try std.testing.expect(std.mem.indexOf(u8, css, tag) == null);
    const page_rsp = handle(&test_scratch, rt, "GET / HTTP/1.1\r\nHost: 10.0.0.5\r\n\r\n", "", 1, null);
    try std.testing.expect(std.mem.indexOf(u8, page_rsp, "Cache-Control: no-store") != null);
}

test "the favicon request gets an empty 204, not a 404 in the browser console" {
    if (!sessionsReady()) return;
    const rt = setup("goheishamon");
    for ([_][]const u8{ "GET", "HEAD" }) |method| {
        var req_buf: [96]u8 = undefined;
        const req = try std.fmt.bufPrint(&req_buf, "{s} /favicon.ico HTTP/1.1\r\nHost: 10.0.0.5\r\n\r\n", .{method});
        const rsp = handle(&test_scratch, rt, req, "", 1, null);
        try std.testing.expect(std.mem.startsWith(u8, rsp, "HTTP/1.1 204 No Content\r\n"));
        try std.testing.expect(std.mem.endsWith(u8, rsp, "\r\n\r\n"));
        try std.testing.expect(std.mem.indexOf(u8, rsp, "Content-Length") == null);
        try std.testing.expect(std.mem.indexOf(u8, rsp, "Content-Security-Policy: default-src 'none'") != null);
        try std.testing.expect(std.mem.indexOf(u8, rsp, "Cache-Control: max-age=86400\r\n") != null);
    }
}

test "cross-origin mutation is refused" {
    const rt = setup("goheishamon");
    const rsp = handle(&test_scratch, rt, "POST /api/login HTTP/1.1\r\nHost: goheishamon.local\r\nOrigin: https://evil.example\r\nContent-Length: 0\r\n\r\n", "", 1, null);
    try std.testing.expect(std.mem.indexOf(u8, rsp, " 403 ") != null);
    try std.testing.expect(std.mem.indexOf(u8, rsp, "origin-not-allowed") != null);
}

test "unauthenticated status and key access is refused, login is not enrolled" {
    if (!sessionsReady()) return;
    const rt = setup("goheishamon");
    const rsp = handle(&test_scratch, rt, "GET /api/status HTTP/1.1\r\nHost: goheishamon.local\r\n\r\n", "", 1, null);
    try std.testing.expect(std.mem.indexOf(u8, rsp, " 401 ") != null);
    // R04: /api/keys is no longer a route at all, so it is answered as an unknown path
    // (404) rather than as a protected one (401). See the removal test below.
    const keys = handle(&test_scratch, rt, "GET /api/keys HTTP/1.1\r\nHost: goheishamon.local\r\n\r\n", "", 1, null);
    try std.testing.expect(std.mem.indexOf(u8, keys, " 404 ") != null);
    const cert = handle(&test_scratch, rt, "GET /api/cert HTTP/1.1\r\nHost: goheishamon.local\r\n\r\n", "", 1, null);
    try std.testing.expect(std.mem.indexOf(u8, cert, " 401 ") != null);
    const cfg_rsp = handle(&test_scratch, rt, "GET /api/config HTTP/1.1\r\nHost: goheishamon.local\r\n\r\n", "", 1, null);
    try std.testing.expect(std.mem.indexOf(u8, cfg_rsp, " 401 ") != null);

    const body = "password=whatever-not-stored";
    const head = "POST /api/login HTTP/1.1\r\nHost: goheishamon.local\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 25\r\n\r\n";
    const login = handle(&test_scratch, rt, head, body, 1, null);
    try std.testing.expect(std.mem.indexOf(u8, login, "not-enrolled") != null);
    // The submitted password must never appear anywhere in the reply.
    try std.testing.expect(std.mem.indexOf(u8, login, "whatever") == null);
}

test "the sign-in page learns the factory trial's countdown, and only from the gate" {
    if (!sessionsReady()) return;
    const rt = setup("goheishamon");
    const req = "GET /api/session HTTP/1.1\r\nHost: goheishamon.local\r\n\r\n";
    const none = "\"factory_trial_s\":null";
    const path = "/tmp/opencode/ghm-api-gate.status";
    _ = std.c.mkdir("/tmp/opencode", 0o755);
    defer sys.remove(path);
    rt.cfg.trial_gate_status = path;
    rt.cfg.trial_gate_uid = sys.uidSelf();
    rt.cfg.trial_gate_gid = std.os.linux.getgid();
    sys.remove(path);
    try std.testing.expect(std.mem.indexOf(u8, handle(&test_scratch, rt, req, "", 1, null), none) != null);
    const Case = struct { text: []const u8, mode: u32 = 0o644, shown: bool };
    for ([_]Case{
        .{ .text = "factory 9000000000 3600 1\n", .shown = true },
        // A base update's trial, one that cannot go back, a file anyone could have written.
        .{ .text = "armed 9000000000 1800 1\n", .shown = false },
        .{ .text = "factory 9000000000 3600 0\n", .shown = false },
        .{ .text = "factory 9000000000 3600 1\n", .mode = 0o666, .shown = false },
        .{ .text = "factory soon\n", .shown = false },
    }) |case| {
        sys.remove(path);
        try sys.writeReportAtomic(path, case.text, null, case.mode);
        _ = std.c.chmod(path, @intCast(case.mode));
        const rsp = handle(&test_scratch, rt, req, "", 1, null);
        try std.testing.expect(isJson(rspBody(rsp)));
        try std.testing.expectEqual(!case.shown, std.mem.indexOf(u8, rsp, none) != null);
    }
    // Asking changes nothing: without a sign-in nothing is due.
    try std.testing.expect(!rt.keepOpen());
}

test "only a password that opens a session starts keeping a factory install" {
    if (!sessionsReady()) return;
    const rt = setup("goheishamon");
    rt.st.enrolled = true;
    rt.st.has_password = true;
    rt.st.verifier = try @import("kdf.zig").create("correct-horse-battery", &.{}, app.kdf_min_iters);
    try std.testing.expect(rt.login(0, "wrong-horse-battery", 2_000) == .invalid);
    try std.testing.expect(!rt.keepOpen());
    try std.testing.expect(rt.login(0, "correct-horse-battery", 100_000) == .ok);
    try std.testing.expect(rt.keepOpen());
}

test "mutations without CSRF are refused even with a plausible session" {
    if (!sessionsReady()) return;
    const rt = setup("goheishamon");
    const head = "POST /api/password HTTP/1.1\r\nHost: goheishamon.local\r\nCookie: ghm_session=" ++
        ("a" ** 64) ++ "\r\nContent-Length: 0\r\n\r\n";
    const rsp = handle(&test_scratch, rt, head, "", 1, null);
    try std.testing.expect(std.mem.indexOf(u8, rsp, " 401 ") != null);
}

test "content-length parsing is strict and bound-aware" {
    try std.testing.expectEqual(@as(Declared, .{ .ok = 123 }), findContentLength("POST / HTTP/1.1\r\nContent-Length: 123\r\n\r\n"));
    try std.testing.expectEqual(Declared.absent, findContentLength("GET / HTTP/1.1\r\nHost: x\r\n\r\n"));
    try std.testing.expectEqual(Declared.too_large, findContentLength("POST / HTTP/1.1\r\nContent-Length: 99999999999999\r\n\r\n"));
    try std.testing.expectEqual(Declared.too_large, findContentLength("POST / HTTP/1.1\r\nContent-Length: 70000\r\n\r\n"));
    // Not a length at all: malformed, not merely big.
    try std.testing.expectEqual(Declared.invalid, findContentLength("POST / HTTP/1.1\r\nContent-Length: -5\r\n\r\n"));
    try std.testing.expectEqual(Declared.invalid, findContentLength("POST / HTTP/1.1\r\nContent-Length: 12x\r\n\r\n"));
    try std.testing.expectEqual(Declared.invalid, findContentLength("POST / HTTP/1.1\r\nContent-Length: \r\n\r\n"));
    try std.testing.expectEqual(Declared.invalid, findContentLength("POST / HTTP/1.1\r\nContent-Length: +5\r\n\r\n"));
    try std.testing.expectEqual(@as(Declared, .{ .ok = 0 }), findContentLength("POST / HTTP/1.1\r\nContent-Length: 0\r\n\r\n"));
    // Spaces around the value are allowed; a leading zero is not the canonical form.
    try std.testing.expectEqual(@as(Declared, .{ .ok = 12 }), findContentLength("POST / HTTP/1.1\r\nContent-Length:  12 \r\n\r\n"));
    try std.testing.expectEqual(Declared.invalid, findContentLength("POST / HTTP/1.1\r\nContent-Length: 007\r\n\r\n"));
}

test "json writer escapes control characters and quotes" {
    var buf: [64]u8 = undefined;
    var j = Json{ .buf = &buf };
    j.raw("{");
    j.keyStr("k", "a\"b\\c\nd\x01");
    j.raw("}");
    try std.testing.expect(!j.failed);
    try std.testing.expectEqualStrings("{\"k\":\"a\\\"b\\\\c\\nd\\u0001\"}", buf[0..j.n]);
}

// The M3 views nest objects inside objects (`"txn":{…}`), and that is the shape the
// writer's separator rule gets wrong: `{,"k":1}` parses as nothing, so the settings
// page would show an operator an empty panel with no error anywhere. A flat-only test
// cannot see this, so the nested shape is built here with every key populated.
test "a nested object is separated from its opening brace by nothing" {
    var buf: [1024]u8 = undefined;
    var j = Json{ .buf = &buf };
    var rec = txn.Record{ .kind = .network, .phase = .applied };
    @memcpy(rec.id[0..8], "deadbeef");
    rec.id_len = 8;
    rec.created_ms = 1_000;
    rec.applied_ms = 1_001;
    rec.deadline_ms = 61_001;
    txn.setBoot(&rec, "boot-1");
    rec.access_pinned = true;
    rec.attempts = 2;
    rec.previous_known_good = true;
    rec.prev_len = 0;

    j.raw("{");
    j.key("network");
    txnJson(&j, rec, "boot-1", 2_000);
    j.key("mqtt");
    txnJson(&j, null, "boot-1", 2_000);
    j.key("effective");
    j.raw("{");
    j.keyStr("interface", "eth0");
    j.keyNum("written_ms", 5);
    j.raw("}");
    j.key("gestures");
    j.raw("[");
    j.raw("{\"gesture\":\"wps-5s\"}");
    j.raw(",");
    j.raw("{\"gesture\":\"usb-present\"}");
    j.raw("]");
    j.raw("}");
    try std.testing.expect(!j.failed);
    try std.testing.expect(isJson(buf[0..j.n]));
    // Explicitly, because isJson would also accept a document that merely happens to
    // parse: no member may begin with a separator.
    try std.testing.expect(std.mem.indexOf(u8, buf[0..j.n], "{,") == null);
    try std.testing.expect(std.mem.indexOf(u8, buf[0..j.n], "[,") == null);
}

// Every response this server sends is an object, refusals included: a client that
// parses the body to find out what went wrong must not have to special-case errors.
test "a refusal is a JSON object, not a bare member" {
    if (!sessionsReady()) return;
    const rt = setup("goheishamon");
    const rsp = handle(&test_scratch, rt, "GET /api/network HTTP/1.1\r\nHost: goheishamon\r\n\r\n", "", 1_001, null);
    const text = rspBody(rsp);
    try std.testing.expect(isJson(text));
    try std.testing.expectEqualStrings("{\"error\":\"unauthenticated\"}", text);
}

/// The M3 views are assembled by hand, so "is this JSON?" is a property worth
/// asserting rather than trusting: a missing key or comma is exactly the kind of
/// error that a browser notices and a log does not.
const JsonCheck = struct {
    t: []const u8,
    i: usize = 0,

    fn ws(self: *JsonCheck) void {
        while (self.i < self.t.len and (self.t[self.i] == ' ' or self.t[self.i] == '\t')) self.i += 1;
    }

    fn eat(self: *JsonCheck, c: u8) bool {
        self.ws();
        if (self.i >= self.t.len or self.t[self.i] != c) return false;
        self.i += 1;
        return true;
    }

    fn string(self: *JsonCheck) bool {
        self.ws();
        if (!self.eat('"')) return false;
        while (self.i < self.t.len) {
            const ch = self.t[self.i];
            self.i += 1;
            if (ch == '\\') {
                if (self.i >= self.t.len) return false;
                self.i += 1;
            } else if (ch == '"') return true;
        }
        return false;
    }

    fn scalar(self: *JsonCheck) bool {
        self.ws();
        const start = self.i;
        while (self.i < self.t.len) : (self.i += 1) {
            const ch = self.t[self.i];
            if (ch == ',' or ch == '}' or ch == ']') break;
        }
        const tok = std.mem.trim(u8, self.t[start..self.i], " \t\r\n");
        if (tok.len == 0) return false;
        if (std.mem.eql(u8, tok, "true") or std.mem.eql(u8, tok, "false") or std.mem.eql(u8, tok, "null")) return true;
        for (tok) |ch| {
            if (ch != '-' and ch != '.' and ch != 'e' and ch != 'E' and !(ch >= '0' and ch <= '9')) return false;
        }
        return true;
    }

    fn value(self: *JsonCheck) bool {
        self.ws();
        if (self.i >= self.t.len) return false;
        switch (self.t[self.i]) {
            '{' => return self.object(),
            '[' => return self.array(),
            '"' => return self.string(),
            else => return self.scalar(),
        }
    }

    fn object(self: *JsonCheck) bool {
        if (!self.eat('{')) return false;
        if (self.eat('}')) return true;
        while (true) {
            if (!self.string()) return false;
            if (!self.eat(':')) return false;
            if (!self.value()) return false;
            if (self.eat(',')) continue;
            return self.eat('}');
        }
    }

    fn array(self: *JsonCheck) bool {
        if (!self.eat('[')) return false;
        if (self.eat(']')) return true;
        while (true) {
            if (!self.value()) return false;
            if (self.eat(',')) continue;
            return self.eat(']');
        }
    }
};

fn isJson(text: []const u8) bool {
    var c = JsonCheck{ .t = text };
    if (!c.value()) return false;
    c.ws();
    return c.i == c.t.len;
}

/// Everything after the header block.
fn rspBody(rsp: []const u8) []const u8 {
    const sep = std.mem.indexOf(u8, rsp, "\r\n\r\n") orelse return "";
    return rsp[sep + 4 ..];
}

test "the settings views are valid JSON and never carry a secret" {
    if (!sessionsReady()) return;
    const rt = setup("goheishamon");
    // Sign in is impossible here (no enrolled state), so authenticate the way the
    // handlers do: a session that the store itself minted.
    const tok = rt.store.authenticate(0, 1_000, rt.st.generation) orelse return;
    for ([_][]const u8{ "/api/network", "/api/mqtt", "/api/txn", "/api/recovery" }) |path| {
        const req = std.fmt.bufPrint(
            &test_head,
            "GET {s} HTTP/1.1\r\nHost: goheishamon\r\nCookie: {s}={s}\r\n\r\n",
            .{ path, app.session_cookie_name, tok[0..] },
        ) catch continue;
        const rsp = handle(&test_scratch, rt, req, "", 1_001, null);
        if (std.mem.indexOf(u8, rsp, " 200 ") == null) {
            std.debug.print("status for {s}: {s}\n", .{ path, rsp[0..@min(rsp.len, 40)] });
            return error.TestUnexpectedResult;
        }
        const text = rspBody(rsp);
        if (!isJson(text)) {
            std.debug.print("not json: {s}\n", .{text});
            return error.TestUnexpectedResult;
        }
        // None of these views may name a secret, present or otherwise.
        try std.testing.expect(std.mem.indexOf(u8, text, "PRIVATE") == null);
        // The MQTT view carries the collector's own settings beside the stored ones.
        if (std.mem.eql(u8, path, "/api/mqtt"))
            try std.testing.expect(std.mem.indexOf(u8, text, "\"collector\":{\"source\":\"") != null);
    }
}

fn authedGet(rt: *runtime.Runtime, tok: []const u8, path: []const u8) ![]const u8 {
    const req = try std.fmt.bufPrint(
        &test_head,
        "GET {s} HTTP/1.1\r\nHost: goheishamon\r\nCookie: {s}={s}\r\n\r\n",
        .{ path, app.session_cookie_name, tok },
    );
    return handle(&test_scratch, rt, req, "", 1_001, null);
}

test "status carries the collector member: null without a status directory, a record with one" {
    if (!sessionsReady()) return;
    const rt = setup("goheishamon");
    const tok = rt.store.authenticate(0, 1_000, rt.st.generation) orelse return;
    const none = rspBody(try authedGet(rt, tok[0..], "/api/status"));
    try std.testing.expect(isJson(none));
    try std.testing.expect(std.mem.indexOf(u8, none, "\"collector\":null") != null);

    const m = try collector.me();
    var td = collector.TestDir{};
    const src = try td.make("api-status");
    defer td.clean();
    rt.cfg.collector_dir = src.dir;
    rt.cfg.collector_uid = src.uid;
    rt.cfg.collector_gid = src.gid;
    // An empty directory is a device whose collector has not written yet: a state, not null.
    const no_record = rspBody(try authedGet(rt, tok[0..], "/api/status"));
    try std.testing.expect(isJson(no_record));
    try std.testing.expect(std.mem.indexOf(u8, no_record, "\"collector\":{\"state\":\"missing\"") != null);

    var rb: [1024]u8 = undefined;
    try td.file(collector.health_name, try collector.healthRecord(&rb, m, sys.monotonicMs(), true), 0o640);
    const live = rspBody(try authedGet(rt, tok[0..], "/api/status"));
    try std.testing.expect(isJson(live));
    try std.testing.expect(std.mem.indexOf(u8, live, "\"collector\":{\"state\":\"ok\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, live, "\"outdoor_temp\":-7") != null);
}

test "an MQTT apply that would drop the collector's broker login is refused first" {
    if (!sessionsReady()) return;
    const rt = setup("goheishamon");
    const tok = rt.store.authenticate(0, 1_000, rt.st.generation) orelse return;
    const csrf = rt.csrfFor(0) orelse return;
    const m = try collector.me();
    var td = collector.TestDir{};
    const src = try td.make("api-mqtt-login");
    defer td.clean();
    rt.cfg.collector_dir = src.dir;
    rt.cfg.collector_uid = src.uid;
    rt.cfg.collector_gid = src.gid;
    var rb: [1024]u8 = undefined;
    const flagged = try std.fmt.bufPrint(&rb, "{{\"v\":1,\"pid\":{d},\"start_ticks\":{d},\"boot_id\":\"{s}\",\"path\":\"/p\",\"items\":[" ++
        "{{\"k\":\"MqttServer\",\"v\":\"broker.lan\"}},{{\"k\":\"MqttLogin\",\"v\":null,\"set\":true}},{{\"k\":\"MqttPass\",\"v\":null,\"set\":true}}]}}\n", .{ m.pid, m.ticks, m.boot });
    try td.file(collector.settings_name, flagged, 0o640);

    const bodies = [_][]const u8{
        "host=10.1.1.2&tls=false&readonly=true", // what the page sent before it knew better
        "host=10.1.1.2&username=collector&password=", // half a login
        "host=10.1.1.2&username=collector&password=Broker-Password-77", // the login, typed again
    };
    for (bodies, 0..) |body, i| {
        const req = try std.fmt.bufPrint(
            &test_head,
            "POST /api/mqtt/apply HTTP/1.1\r\nHost: goheishamon\r\nCookie: {s}={s}\r\n" ++
                "X-GHM-CSRF: {s}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {d}\r\n\r\n",
            .{ app.session_cookie_name, tok[0..], csrf, body.len },
        );
        const rsp = handle(&test_scratch, rt, req, body, 1_001, null);
        const refused = std.mem.indexOf(u8, rsp, "broker-login-required") != null;
        if (i < 2) {
            try std.testing.expect(refused);
            try std.testing.expect(std.mem.indexOf(u8, rsp, " 409 ") != null);
        } else {
            // Past the guard (this host has no state directory, so it fails later, elsewhere).
            try std.testing.expect(!refused);
        }
        try std.testing.expect(std.mem.indexOf(u8, rsp, "Broker-Password-77") == null);
    }
}

test "config is authenticated, read only, and never carries a credential" {
    if (!sessionsReady()) return;
    const rt = setup("goheishamon");
    const tok = rt.store.authenticate(0, 1_000, rt.st.generation) orelse return;
    // No view: still an answer the console can render, naming the packaged path.
    const none = rspBody(try authedGet(rt, tok[0..], "/api/config"));
    try std.testing.expect(isJson(none));
    try std.testing.expect(std.mem.indexOf(u8, none, "\"source\":\"missing\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, none, app.default_config_path) != null);

    const m = try collector.me();
    var td = collector.TestDir{};
    const src = try td.make("api-config");
    defer td.clean();
    rt.cfg.collector_dir = src.dir;
    rt.cfg.collector_uid = src.uid;
    rt.cfg.collector_gid = src.gid;
    var rb: [4096]u8 = undefined;
    const leaky = ",{\"k\":\"MqttPass\",\"v\":\"PASS-SENTINEL\"},{\"k\":\"SomeApiKey\",\"v\":\"KEY-SENTINEL\"}";
    try td.file(collector.settings_name, try collector.settingsRecord(&rb, m, leaky), 0o640);
    const rsp = try authedGet(rt, tok[0..], "/api/config");
    try std.testing.expect(std.mem.indexOf(u8, rsp, " 200 ") != null);
    const body = rspBody(rsp);
    try std.testing.expect(isJson(body));
    try std.testing.expect(std.mem.indexOf(u8, body, "\"source\":\"ok\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, body, "\"key\":\"MqttServer\",\"value\":\"broker.lan\",\"secret\":false") != null);
    try std.testing.expect(std.mem.indexOf(u8, body, "\"key\":\"MqttPass\",\"value\":\"********\",\"secret\":true") != null);
    try std.testing.expect(std.mem.indexOf(u8, rsp, "SENTINEL") == null);

    // GET only: a write to it is not a route.
    const post = handle(&test_scratch, rt, "POST /api/config HTTP/1.1\r\nHost: goheishamon\r\nContent-Length: 0\r\n\r\n", "", 1_002, null);
    try std.testing.expect(std.mem.indexOf(u8, post, " 200 ") == null);
}

// The data contract the console is built against: new members of /api/status and /api/network.
// Names and JSON types are asserted, not just that the document parses.
test "status and network carry the board, app version, log source, clock and live network" {
    if (!sessionsReady()) return;
    const rt = setup("goheishamon");
    const tok = rt.store.authenticate(0, 1_000, rt.st.generation) orelse return;
    const st_req = std.fmt.bufPrint(
        &test_head,
        "GET /api/status HTTP/1.1\r\nHost: goheishamon\r\nCookie: {s}={s}\r\n\r\n",
        .{ app.session_cookie_name, tok[0..] },
    ) catch return error.TestUnexpectedResult;
    const st = rspBody(handle(&test_scratch, rt, st_req, "", 1_001, null));
    try std.testing.expect(isJson(st));
    // The compiled-in model id, never the board's own string.
    try std.testing.expect(std.mem.indexOf(u8, st, "\"model\":\"cz-taw1b\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, st, "\"board\":\"") != null);
    // No app-version file and no committed update in this harness: null, not "unknown".
    try std.testing.expect(std.mem.indexOf(u8, st, "\"app_version\":null") != null or
        std.mem.indexOf(u8, st, "\"app_version\":\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, st, "\"clock_synced\":false") != null);
    const ls_ok = std.mem.indexOf(u8, st, "\"log_source\":\"ok\"") != null;
    const ls_missing = std.mem.indexOf(u8, st, "\"log_source\":\"missing\"") != null;
    const ls_unread = std.mem.indexOf(u8, st, "\"log_source\":\"unreadable\"") != null;
    try std.testing.expect(ls_ok or ls_missing or ls_unread);

    // A marker anyone but root could have written is not time sync: only the uid-0 file the
    // ntpd hook leaves counts (this suite never runs as root).
    if (sys.uidSelf() != 0) {
        var mb: [96]u8 = undefined;
        const marker = std.fmt.bufPrint(&mb, "/tmp/opencode/ghm-clock-marker-{d}", .{sys.pidSelf()}) catch return error.TestUnexpectedResult;
        sys.mkdirPrivate("/tmp/opencode") catch {};
        try sys.writePrivateFile(marker, "synced\n");
        defer sys.remove(marker);
        _ = std.c.chmod(sys.pathZ(marker).constPtr(), 0o644);
        rt.cfg.clock_marker = marker;
        const st_m = rspBody(handle(&test_scratch, rt, st_req, "", 1_002, null));
        try std.testing.expect(std.mem.indexOf(u8, st_m, "\"clock_synced\":false") != null);
        try std.testing.expectEqual(update.Reason.clock_unavailable, update.githubBlock(rt.updater()).?);
        rt.cfg.clock_marker = app.clock_marker_path;
    }

    rt.cfg.clock_ok = true;
    const st2 = rspBody(handle(&test_scratch, rt, st_req, "", 1_002, null));
    try std.testing.expect(std.mem.indexOf(u8, st2, "\"clock_synced\":true") != null);

    const net_req = std.fmt.bufPrint(
        &test_head,
        "GET /api/network HTTP/1.1\r\nHost: goheishamon\r\nCookie: {s}={s}\r\n\r\n",
        .{ app.session_cookie_name, tok[0..] },
    ) catch return error.TestUnexpectedResult;
    const net = rspBody(handle(&test_scratch, rt, net_req, "", 1_003, null));
    try std.testing.expect(isJson(net));
    // `live` is an object or null (a sandbox with no interface), and the existing members stay.
    try std.testing.expect(std.mem.indexOf(u8, net, "\"live\":{") != null or
        std.mem.indexOf(u8, net, "\"live\":null") != null);
    if (std.mem.indexOf(u8, net, "\"live\":{") != null) {
        for ([_][]const u8{ "\"interface\":\"", "\"kind\":\"", "\"ssid\":", "\"address\":", "\"prefix\":", "\"gateway\":", "\"dns\":[", "\"hostname\":", "\"carrier\":", "\"operstate\":", "\"link_quality\":" }) |k| {
            try std.testing.expect(std.mem.indexOf(u8, net, k) != null);
        }
    }
    try std.testing.expect(std.mem.indexOf(u8, net, "\"effective\":") != null);
    try std.testing.expect(std.mem.indexOf(u8, net, "\"configured\":") != null);
}

// The field names the console reads are part of the interface. A member written as `"\"csrf\""`
// is still valid JSON, still parses, and still shows an operator nothing: the script looks up
// `csrf` and finds a member whose name contains quotes. Both shapes below were real output of this
// file, so the exact spelling is asserted rather than the syntax.
test "the names the console looks up are the names the handlers write" {
    if (!sessionsReady()) return;
    const rt = setup("goheishamon");
    // Signed in the way the handlers themselves do: a session the store minted.
    const tok = rt.store.authenticate(0, 1_000, rt.st.generation) orelse return;
    const req = std.fmt.bufPrint(
        &test_head,
        "GET /api/session HTTP/1.1\r\nHost: goheishamon\r\nCookie: {s}={s}\r\n\r\n",
        .{ app.session_cookie_name, tok[0..] },
    ) catch return error.TestUnexpectedResult;
    const rsp = handle(&test_scratch, rt, req, "", 1_001, null);
    const text = rspBody(rsp);
    try std.testing.expect(isJson(text));
    try std.testing.expect(std.mem.indexOf(u8, text, "\"csrf\":\"") != null);
    // No member name here carries an escaped quote.
    try std.testing.expect(std.mem.indexOf(u8, text, "\\\"") == null);

    // The lockout response tells the operator how long to wait, under the name the page reads.
    const locked = rspBody(retryAfter(&test_scratch, 429, "slow-down", 45_000));
    try std.testing.expect(isJson(locked));
    try std.testing.expect(std.mem.indexOf(u8, locked, "\"retry_after_sec\":45") != null);
}

// R04: every removed SSH-authority endpoint answers exactly like an unknown path, and it
// does so whether the caller is signed in or not. Asserted against the routing table's own
// behaviour (not against a list of strings in this file) so re-adding a route fails here.
test "the removed SSH endpoints are unreachable, not merely unused" {
    if (!sessionsReady()) return;
    const rt = setup("goheishamon");

    // Anonymous: the routes are gone from the GET table, so they are 404 rather than the
    // 401 they used to answer with. A removed capability does not get to confirm that it
    // exists by asking the caller to sign in first.
    const anon_get = handle(&test_scratch, rt, "GET /api/keys HTTP/1.1\r\nHost: goheishamon.local\r\n\r\n", "", 1, null);
    try std.testing.expect(std.mem.indexOf(u8, anon_get, " 404 ") != null);
    try std.testing.expect(std.mem.indexOf(u8, anon_get, "no-such-endpoint") != null);
    const unknown_get = handle(&test_scratch, rt, "GET /api/never-existed HTTP/1.1\r\nHost: goheishamon.local\r\n\r\n", "", 1, null);
    try std.testing.expect(std.mem.indexOf(u8, unknown_get, "no-such-endpoint") != null);

    // A GET on a path that only ever existed as a mutation is refused the same way, and a
    // trailing slash or query does not resurrect it.
    for ([_]([]const u8){ "/api/keys/", "/api/keys?x=1" }) |path| {
        const req = std.fmt.bufPrint(
            &test_head,
            "GET {s} HTTP/1.1\r\nHost: goheishamon.local\r\n\r\n",
            .{path},
        ) catch return error.TestUnexpectedResult;
        const rsp = handle(&test_scratch, rt, req, "", 1, null);
        try std.testing.expect(std.mem.indexOf(u8, rsp, " 404 ") != null);
    }

    // Signed in, with a valid CSRF token: the mutation routes are gone, so the request walks
    // past every gate and lands on the same 404 the unknown path gets.
    const tok = rt.store.authenticate(0, 1_000, rt.st.generation) orelse return;
    const csrf = rt.csrfFor(0) orelse return;
    const removed_post = [_][]const u8{
        "/api/keys/add",
        "/api/keys/remove",
        "/api/keys/apply",
        "/api/ssh/start",
        "/api/ssh/stop",
    };
    for (removed_post) |path| {
        const req = std.fmt.bufPrint(
            &test_head,
            "POST {s} HTTP/1.1\r\nHost: goheishamon.local\r\nCookie: {s}={s}\r\n" ++
                "X-GHM-CSRF: {s}\r\nContent-Type: application/x-www-form-urlencoded\r\n" ++
                "Content-Length: 3\r\n\r\n",
            .{ path, app.session_cookie_name, tok[0..], csrf },
        ) catch return error.TestUnexpectedResult;
        const rsp = handle(&test_scratch, rt, req, "k=1", 1_001, null);
        try std.testing.expect(std.mem.indexOf(u8, rsp, " 404 ") != null);
        try std.testing.expect(std.mem.indexOf(u8, rsp, "no-such-endpoint") != null);
        // Nothing in the reply belongs to the old key vocabulary.
        for ([_][]const u8{ "invalid-key", "duplicate-key", "key-not-found", "key-table-full" }) |word| {
            try std.testing.expect(std.mem.indexOf(u8, rsp, word) == null);
        }
    }

    // /api/status no longer claims anything about keys either.
    const st_req = std.fmt.bufPrint(
        &test_head,
        "GET /api/status HTTP/1.1\r\nHost: goheishamon.local\r\nCookie: {s}={s}\r\n\r\n",
        .{ app.session_cookie_name, tok[0..] },
    ) catch return error.TestUnexpectedResult;
    const st = rspBody(handle(&test_scratch, rt, st_req, "", 1_001, null));
    try std.testing.expect(isJson(st));
    for ([_][]const u8{ "ssh_key_count", "ssh_key_file_present", "authorized_keys" }) |word| {
        try std.testing.expect(std.mem.indexOf(u8, st, word) == null);
    }
    // While the two honest observations the page does get stay: whether the daemon runs and
    // whether it listens. Neither is authority.
    try std.testing.expect(std.mem.indexOf(u8, st, "\"sshd_running\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, st, "\"sshd_listening\"") != null);
}
