//! Bounded HTTPS GET for release fetching (M4).
//!
//! Design source: docs/device-management.md "Update flow" and docs/m4-ota.md §4. This is the
//! only outbound client in the manager, and it is deliberately not general:
//!
//!   * the host must be one of `app.release_hosts` (a compile-time list) and the port must be
//!     443 — there is no http:// path and no configurable release URL;
//!   * the first connection may only be to `app.release_initial_hosts`; a redirect may name
//!     any host on the allowlist and nothing else, so GitHub's CDN hop works and an
//!     off-list hop does not;
//!   * no credentials of any kind are ever sent: no cookie, no authorization header, no
//!     session. A redirect therefore has nothing to leak, and this is stated rather than
//!     implied by the absence of a header;
//!   * one call is one connection and at most `max_bytes` of body. The release downloader
//!     asks for one `Range` per server tick, so no single step can hold the manager away
//!     from the serial loop, and a process killed mid-download loses one chunk;
//!   * a response that asks for more work than that — chunked transfer encoding, a body
//!     longer than the bound, a `200` where a `206` was requested — is refused, not adapted.
//!
//! TLS is Mbed TLS 3.6.2 in client mode, the same configuration the probe in src/tlsprobe.zig
//! exercises: TLS 1.2 (1.3 is not compiled in), a pinned CA file, and hostname verification
//! through SNI. `--release-ca` and `--resolve host=ip` exist because a device with no DNS and
//! no clock still has to be testable; both are startup-only, and docs/m4-ota.md §4 explains
//! why that is not a weakening of the trust model.
//!
//! No memory is allocated here: the caller owns every buffer.

const std = @import("std");
const app = @import("app.zig");
const c = @import("mbedtls.zig").c;
const sys = @import("sys.zig");
const ct = @import("ct.zig");
const http = @import("http.zig");
const entropy = @import("entropy.zig");

const net = @cImport({
    @cInclude("netdb.h");
    @cInclude("sys/socket.h");
    @cInclude("netinet/in.h");
});

/// Refusals. Stable tokens: the console shows them, the tests assert on them, and none of
/// them contains anything the server sent.
pub const Reason = enum {
    ok,
    host_not_allowed,
    port_not_allowed,
    host_invalid,
    path_invalid,
    resolve_failed,
    connect_failed,
    tls_setup,
    handshake_failed,
    certificate_invalid,
    send_failed,
    head_too_large,
    response_invalid,
    status_refused,
    chunked_unsupported,
    range_ignored,
    range_mismatch,
    length_mismatch,
    body_too_large,
    sink_refused,
    closed,
    timed_out,
    location_invalid,
    redirect_offsite,
    redirect_limit,

    pub fn name(self: Reason) []const u8 {
        return switch (self) {
            .ok => "ok",
            .host_not_allowed => "release-host-not-allowed",
            .port_not_allowed => "release-port-not-https",
            .host_invalid => "release-host-invalid",
            .path_invalid => "release-path-invalid",
            .resolve_failed => "dns-failed",
            .connect_failed => "connect-failed",
            .tls_setup => "tls-setup-failed",
            .handshake_failed => "tls-handshake-failed",
            .certificate_invalid => "tls-certificate-invalid",
            .send_failed => "request-send-failed",
            .head_too_large => "response-head-too-large",
            .response_invalid => "response-invalid",
            .status_refused => "http-status-refused",
            .chunked_unsupported => "chunked-encoding-unsupported",
            .range_ignored => "range-not-respected",
            .range_mismatch => "range-mismatch",
            .length_mismatch => "content-length-mismatch",
            .body_too_large => "body-too-large",
            .sink_refused => "staging-refused",
            .closed => "connection-closed",
            .timed_out => "timed-out",
            .location_invalid => "redirect-location-invalid",
            .redirect_offsite => "redirect-off-allowlist",
            .redirect_limit => "redirect-limit",
        };
    }
};

/// A host override for tests and for a device with no resolver: `--resolve host=ip`.
pub const Mapping = struct { host: []const u8, ip: []const u8 };

pub const Options = struct {
    /// PEM trust anchor. Empty with `verify = false` is the probe mode used by the unit
    /// tests only; the release path always passes a CA and always verifies.
    ca_file: []const u8 = "",
    verify: bool = true,
    resolves: []const Mapping = &.{},
    /// Hard cap on body bytes handed to the sink in one call.
    max_bytes: usize = app.download_chunk_bytes,
    /// The port contacted. 443 is the only one a published release URL may name, and this
    /// exists so a test server can be the release host without the suite needing root: like
    /// `--resolve` and `--release-ca`, it is startup configuration that no request can change.
    port: u16 = app.release_port,
    connect_timeout_ms: u64 = app.release_connect_timeout_ms,
    handshake_timeout_ms: u64 = app.release_handshake_timeout_ms,
    transfer_timeout_ms: u64 = app.release_transfer_timeout_ms,
};

/// Where body bytes go. Returning false stops the transfer: this is how the staging layer
/// enforces its own bound and its own write failures without this module knowing what a
/// candidate file is.
pub const Sink = struct {
    ptr: *anyopaque,
    write: *const fn (ctx: *anyopaque, bytes: []const u8) bool,

    pub fn emit(self: Sink, bytes: []const u8) bool {
        if (bytes.len == 0) return true;
        return self.write(self.ptr, bytes);
    }
};

/// Request paths, redirect targets and hostnames are all bounded by this. A named constant
/// rather than `Scratch.path.len`, because a struct type's field is not a value.
pub const max_url_bytes = 512;

pub const Scratch = struct {
    head: [app.max_response_head_bytes]u8 = [_]u8{0} ** app.max_response_head_bytes,
    req: [512]u8 = [_]u8{0} ** 512,
    io: [4096]u8 = [_]u8{0} ** 4096,
    location: [max_url_bytes]u8 = [_]u8{0} ** max_url_bytes,
    path: [max_url_bytes]u8 = [_]u8{0} ** max_url_bytes,
    /// The host actually connected to. It outlives the read buffer it is described next to,
    /// so it gets its own: a redirect's hostname must still be readable after the body has
    /// filled `io`.
    host_buf: [256]u8 = [_]u8{0} ** 256,
    host_len: usize = 0,
};

pub const Reply = struct {
    reason: Reason = .ok,
    status: u16 = 0,
    /// body bytes handed to the sink
    delivered: usize = 0,
    content_length: ?u64 = null,
    /// bytes of response head held in the scratch buffer
    head_len: usize = 0,
    /// the range the server says it returned (`206` only)
    range_from: u64 = 0,
    range_total: ?u64 = null,
    redirects: u8 = 0,
    final_host: []const u8 = "",

    pub fn ok(self: *const Reply) bool {
        return self.reason == .ok;
    }
};

// ---------------------------------------------------------------------------
// allowlists and URL shapes (pure, unit-tested)
// ---------------------------------------------------------------------------

/// Only these hosts, ever. Exact match, lowercase: no suffix matching, because
/// `github.com.evil.example` must not look like an allowlisted host to anything.
pub fn hostAllowed(host: []const u8) bool {
    for (app.release_hosts) |h| {
        if (std.mem.eql(u8, h, host)) return true;
    }
    return false;
}

pub fn initialHostAllowed(host: []const u8) bool {
    for (app.release_initial_hosts) |h| {
        if (std.mem.eql(u8, h, host)) return true;
    }
    return false;
}

/// A release path is built from pinned constants plus a validated version, never taken
/// whole from a document. This is the check that keeps that statement true.
pub fn pathAllowed(path: []const u8) bool {
    if (path.len == 0 or path.len >= max_url_bytes) return false;
    if (path[0] != '/') return false;
    if (std.mem.indexOf(u8, path, "..") != null) return false;
    // A control byte or a space here means the path was assembled from something that was
    // not a version, and the request line would be forged.
    for (path) |ch| {
        if (ch < 0x20 or ch == 0x7f or ch == ' ') return false;
        if (ch == '\\') return false;
    }
    return std.mem.startsWith(u8, path, app.release_path_prefix) or
        std.mem.startsWith(u8, path, "/releases/download/") or
        std.mem.startsWith(u8, path, "/releases/");
}

/// A parsed `Location`. `port` is null when the URL simply says "https://host/…" — which is
/// what GitHub's redirects do — and that means "the port this connection is already on", not
/// "443". Only an explicit port is a claim to check.
const Url = struct { host: []const u8 = "", path: []const u8 = "", port: ?u16 = null };

/// Parses the `Location` of a redirect. Only `https://host/path` is a shape this module
/// will follow; anything else — another scheme, an authority without a host, a user info
/// component, a port other than 443 — is a refusal.
pub fn parseLocation(text: []const u8, dst: []u8) ?Url {
    const scheme = "https://";
    if (!std.mem.startsWith(u8, text, scheme)) return null;
    var rest = text[scheme.len..];
    if (rest.len == 0) return null;
    if (std.mem.indexOfScalar(u8, rest, '@') != null) return null; // no userinfo, ever
    const slash = std.mem.indexOfScalar(u8, rest, '/');
    var authority = rest;
    var path: []const u8 = "/";
    if (slash) |i| {
        authority = rest[0..i];
        path = rest[i..];
    }
    if (authority.len == 0) return null;
    var host = authority;
    var port: ?u16 = null;
    if (std.mem.indexOfScalar(u8, authority, ':')) |i| {
        host = authority[0..i];
        const ptxt = authority[i + 1 ..];
        // Port 0 is not a destination, and anything that parses as a port but is not one is a
        // reason to refuse the whole location.
        const p = ct.parseU64Strict(ptxt, 65535) orelse return null;
        if (p == 0) return null;
        port = @intCast(p);
    }
    if (host.len > 253) return null;
    for (host) |ch| {
        const ok = switch (ch) {
            'a'...'z', 'A'...'Z', '0'...'9', '-', '.' => true,
            else => false,
        };
        if (!ok) return null;
    }
    if (host[0] == '-' or host[host.len - 1] == '.') return null;
    if (dst.len < path.len) return null;
    @memcpy(dst[0..path.len], path);
    return .{ .host = host, .path = dst[0..path.len], .port = port };
}

/// The request line set. No body, no cookie, no authorization: a redirect from this request
/// has no credential to be handed to, because there is none to hand.
fn buildRequest(scratch: *Scratch, host: []const u8, path: []const u8, from: ?u64, to: ?u64) ?[]const u8 {
    var n: usize = 0;
    const line = std.fmt.bufPrint(scratch.req[n..], "GET {s} HTTP/1.1\r\n", .{path}) catch return null;
    n += line.len;
    const h = std.fmt.bufPrint(scratch.req[n..], "Host: {s}\r\n", .{host}) catch return null;
    n += h.len;
    const ua = std.fmt.bufPrint(scratch.req[n..], "User-Agent: goheishamon-manager/{s}\r\n", .{app.manager_version}) catch return null;
    n += ua.len;
    const acc = std.fmt.bufPrint(scratch.req[n..], "Accept: application/octet-stream\r\n", .{}) catch return null;
    n += acc.len;
    if (from) |f| {
        // An open-ended range is a legal request shape and the only honest one when the
        // caller knows a start but not an end; the bound is enforced while reading.
        const r = if (to) |t|
            std.fmt.bufPrint(scratch.req[n..], "Range: bytes={d}-{d}\r\n", .{ f, t }) catch return null
        else
            std.fmt.bufPrint(scratch.req[n..], "Range: bytes={d}-\r\n", .{f}) catch return null;
        n += r.len;
    }
    const close = std.fmt.bufPrint(scratch.req[n..], "Connection: close\r\n\r\n", .{}) catch return null;
    n += close.len;
    return scratch.req[0..n];
}

// Header lookup lives in http.zig with the request parser it mirrors, and is unit-tested
// there: a response head has to be read line by line, stopping at the blank line, tolerating a
// final line with no newline (which is what a head sliced at CRLFCRLF is), refusing duplicates
// and over-long heads. Getting that wrong by one line is how Content-Length goes missing.

const Status = struct { code: u16 };

fn parseStatus(head: []const u8) ?Status {
    // Only HTTP/1.x is a shape this client speaks, and the version token has to be exact:
    // "HTTP/1. 200" is not a version, and reading it as one means trusting a peer that is
    // describing itself in a way no HTTP implementation does.
    if (!std.mem.startsWith(u8, head, "HTTP/1.1 ") and !std.mem.startsWith(u8, head, "HTTP/1.0 ")) return null;
    const rest = head[9..];
    if (rest.len < 3) return null;
    for (rest[0..3]) |ch| {
        if (ch < '0' or ch > '9') return null;
    }
    // A fourth digit is not a status code; neither is a code glued to the reason phrase.
    if (rest.len > 3 and rest[3] != ' ' and rest[3] != '\r') return null;
    const code = ct.parseU64Strict(rest[0..3], 999) orelse return null;
    return .{ .code = @intCast(code) };
}

/// `Content-Range: bytes 1024-2047/1687460`
const ContentRange = struct { from: u64, to: u64, total: ?u64 };

fn parseContentRange(text: []const u8) ?ContentRange {
    const unit = "bytes ";
    if (!std.mem.startsWith(u8, text, unit)) return null;
    var rest = text[unit.len..];
    const dash = std.mem.indexOfScalar(u8, rest, '-') orelse return null;
    const from = ct.parseU64Strict(rest[0..dash], std.math.maxInt(u64)) orelse return null;
    rest = rest[dash + 1 ..];
    const slash = std.mem.indexOfScalar(u8, rest, '/') orelse return null;
    const to = ct.parseU64Strict(rest[0..slash], std.math.maxInt(u64)) orelse return null;
    var total: ?u64 = null;
    const t = rest[slash + 1 ..];
    // `*` is the one legal way to say "unknown"; anything else has to be a number, because a
    // garbage total that is silently read as unknown would disarm the size bound.
    if (!std.mem.eql(u8, t, "*")) total = ct.parseU64Strict(t, std.math.maxInt(u64)) orelse return null;
    if (to < from) return null;
    if (total) |tt| {
        if (tt != 0 and to >= tt) return null;
        if (from >= tt and tt != 0) return null;
    }
    return .{ .from = from, .to = to, .total = total };
}

// ---------------------------------------------------------------------------
// DNS
// ---------------------------------------------------------------------------

fn resolveOverride(opts: *const Options, host: []const u8) ?[]const u8 {
    for (opts.resolves) |m| {
        if (std.mem.eql(u8, m.host, host)) return m.ip;
    }
    return null;
}

/// The address to connect to: a `--resolve` override if one exists, otherwise the first IPv4
/// from the system resolver. This board has no systemd-resolved and no /etc/hosts entry for
/// GitHub, so the resolver is musl's; its syscall footprint was audited before this call was
/// allowed to exist (docs/m4-ota.md §6) and it touches no forbidden syscall.
pub fn resolve(opts: *const Options, host: []const u8, dst: []u8) ?[]const u8 {
    if (resolveOverride(opts, host)) |ip| {
        if (sys.parseIpv4(ip) == null) return null;
        if (dst.len < ip.len) return null;
        @memcpy(dst[0..ip.len], ip);
        return dst[0..ip.len];
    }
    if (host.len > 253) return null;
    const zh = sys.pathZ(host);
    if (!zh.ok) return null;
    var hints = std.mem.zeroes(net.addrinfo);
    hints.ai_family = net.AF_INET;
    hints.ai_socktype = net.SOCK_STREAM;
    var res: ?*net.addrinfo = null;
    const rc = net.getaddrinfo(zh.constPtr(), null, &hints, &res);
    if (rc != 0) return null;
    defer net.freeaddrinfo(res);
    var it = res;
    while (it) |ai| {
        defer it = ai.ai_next;
        if (ai.ai_addr == null) continue;
        if (ai.ai_addr.*.sa_family != net.AF_INET) continue;
        const sin: *align(4) const net.sockaddr_in = @ptrCast(@alignCast(ai.ai_addr));
        const bytes = std.mem.asBytes(&sin.sin_addr.s_addr);
        // The resolver can return 0.0.0.0 for a name with no A record; connecting to that
        // would be a bug, not a network failure.
        if (bytes[0] == 0) continue;
        var octets: [4]u8 = undefined;
        @memcpy(&octets, bytes);
        return sys.formatIpv4(dst, octets);
    }
    return null;
}

// ---------------------------------------------------------------------------
// transport
// ---------------------------------------------------------------------------

const Bio = struct { fd: sys.Fd, deadline: u64 };

fn bioRecv(ctx: ?*anyopaque, buf: [*c]u8, len: usize) callconv(.c) c_int {
    const b: *Bio = @ptrCast(@alignCast(ctx orelse return c.MBEDTLS_ERR_SSL_INTERNAL_ERROR));
    const n = sys.recvSome(b.fd, buf[0..len], b.deadline) catch |e| {
        return if (e == error.Closed) 0 else c.MBEDTLS_ERR_SSL_TIMEOUT;
    };
    if (n == 0) return 0;
    return @intCast(n);
}

fn bioSend(ctx: ?*anyopaque, buf: [*c]const u8, len: usize) callconv(.c) c_int {
    const b: *Bio = @ptrCast(@alignCast(ctx orelse return c.MBEDTLS_ERR_SSL_INTERNAL_ERROR));
    sys.sendAll(b.fd, buf[0..len], b.deadline) catch return c.MBEDTLS_ERR_SSL_TIMEOUT;
    return @intCast(len);
}

/// One HTTPS GET: connect, handshake, send, stream at most `opts.max_bytes` into `sink`,
/// close. Redirects are followed here because the hop has to be re-checked against the same
/// allowlist before any new connection is opened.
pub fn fetch(
    opts: *const Options,
    initial_host: []const u8,
    initial_path: []const u8,
    from: ?u64,
    to: ?u64,
    sink: Sink,
    sc: *Scratch,
) Reply {
    var rep = Reply{ .final_host = initial_host };
    if (!initialHostAllowed(initial_host)) {
        rep.reason = .host_not_allowed;
        return rep;
    }
    if (!pathAllowed(initial_path)) {
        rep.reason = .path_invalid;
        return rep;
    }
    var host = initial_host;
    var path = initial_path;

    var hops: u8 = 0;
    while (true) {
        if (!hostAllowed(host)) {
            rep.reason = if (hops > 0) .redirect_offsite else .host_not_allowed;
            rep.final_host = host;
            return rep;
        }
        if (!pathAllowed(path)) {
            rep.reason = .path_invalid;
            return rep;
        }
        const r = once(opts, host, path, from, to, sink, sc, &rep);
        rep.reason = r;
        rep.final_host = host;
        if (r != .status_refused or rep.status < 300 or rep.status >= 400) return rep;
        const loc = http.headerOnce(sc.head[0..rep.head_len], "location", app.max_response_headers) orelse {
            rep.reason = .location_invalid;
            return rep;
        };
        // Nothing is re-sent to the new host: the request is rebuilt from scratch, without a
        // cookie or an authorization header, because none exists.
        const u = parseLocation(loc, &sc.location) orelse {
            rep.reason = .location_invalid;
            return rep;
        };
        // An explicit port that is not ours is refused. A Location with no port at all is the
        // normal shape of a GitHub redirect and stays on the configured port, which is what
        // `connect` is about to use: refusing it would refuse every real release, while
        // accepting `https://host:8080/…` would let a document move the transfer to an
        // endpoint this build does not treat as TLS-verified-by-port.
        if (u.port) |want| {
            if (want != opts.port) {
                rep.reason = .port_not_allowed;
                return rep;
            }
        }
        if (!hostAllowed(u.host)) {
            rep.reason = .redirect_offsite;
            return rep;
        }
        hops += 1;
        if (hops > app.max_redirect_hops) {
            rep.reason = .redirect_limit;
            return rep;
        }
        rep.redirects = hops;
        // A redirect for a ranged request re-requests the same range at the new host: that
        // is what makes the CDN hop transparent to the staging layer.
        host = copyHost(sc, u.host) orelse {
            rep.reason = .host_invalid;
            return rep;
        };
        path = u.path;
        rep.delivered = 0;
        rep.status = 0;
    }
}

/// One HTTPS connection: resolve, connect, handshake, send the request, stream the body into
/// `sink`, close. Everything it can decide is returned as a `Reason`; nothing it reads is
/// interpreted beyond the four headers this path needs.
fn once(
    opts: *const Options,
    host: []const u8,
    path: []const u8,
    from: ?u64,
    to: ?u64,
    sink: Sink,
    sc: *Scratch,
    rep: *Reply,
) Reason {
    if (path.len == 0 or path.len >= sc.path.len) return .path_invalid;
    @memcpy(sc.path[0..path.len], path);
    const p = sc.path[0..path.len];

    var ipb: [64]u8 = undefined;
    const ip = resolve(opts, host, &ipb) orelse return .resolve_failed;
    const fd = sys.connectTcp(ip, opts.port, opts.connect_timeout_ms) orelse return .connect_failed;
    defer sys.closeFd(fd);

    var conf: c.mbedtls_ssl_config = undefined;
    c.mbedtls_ssl_config_init(&conf);
    defer c.mbedtls_ssl_config_free(&conf);
    if (c.mbedtls_ssl_config_defaults(&conf, c.MBEDTLS_SSL_IS_CLIENT, c.MBEDTLS_SSL_TRANSPORT_STREAM, c.MBEDTLS_SSL_PRESET_DEFAULT) != 0)
        return .tls_setup;
    // TLS 1.2 in both directions: 1.3 is not compiled into this configuration, and a peer
    // that insists on something else is not the peer this manager is willing to talk to.
    const tls12: c.mbedtls_ssl_protocol_version = @intCast(c.MBEDTLS_SSL_VERSION_TLS1_2);
    c.mbedtls_ssl_conf_min_tls_version(&conf, tls12);
    c.mbedtls_ssl_conf_max_tls_version(&conf, tls12);
    c.mbedtls_ssl_conf_rng(&conf, entropy.drbgRandom, entropy.drbgCtx());

    var ca: c.mbedtls_x509_crt = undefined;
    c.mbedtls_x509_crt_init(&ca);
    defer c.mbedtls_x509_crt_free(&ca);
    var have_ca = false;
    if (opts.verify) {
        if (opts.ca_file.len == 0) return .tls_setup;
        var buf: [app.max_identity_file_bytes]u8 = undefined;
        const text = sys.readSmallFile(opts.ca_file, &buf) catch return .tls_setup;
        if (text.len + 1 > buf.len) return .tls_setup;
        buf[text.len] = 0;
        const zp: [*:0]const u8 = @ptrCast(&buf);
        if (c.mbedtls_x509_crt_parse(&ca, zp, text.len + 1) != 0) return .certificate_invalid;
        c.mbedtls_ssl_conf_ca_chain(&conf, &ca, null);
        have_ca = true;
    }
    // Without a CA there is nothing to verify against, so the only honest mode left is the
    // probe's: no verification at all. The device path always verifies (docs/m4-ota.md §4).
    c.mbedtls_ssl_conf_authmode(&conf, if (have_ca and opts.verify) c.MBEDTLS_SSL_VERIFY_REQUIRED else c.MBEDTLS_SSL_VERIFY_NONE);

    var ssl: c.mbedtls_ssl_context = undefined;
    c.mbedtls_ssl_init(&ssl);
    defer c.mbedtls_ssl_free(&ssl);
    if (c.mbedtls_ssl_setup(&ssl, &conf) != 0) return .tls_setup;
    const zh = sys.pathZ(host);
    if (!zh.ok) return .host_invalid;
    // SNI plus the certificate hostname check: the peer must be the release host, not merely
    // some server the pinned CA happens to have signed.
    if (c.mbedtls_ssl_set_hostname(&ssl, zh.constPtr()) != 0) return .certificate_invalid;

    const now = sys.monotonicMs();
    var bio = Bio{ .fd = fd, .deadline = now +% opts.handshake_timeout_ms };
    c.mbedtls_ssl_set_bio(&ssl, &bio, bioSend, bioRecv, null);

    var spins: usize = 0;
    while (true) {
        const r = c.mbedtls_ssl_handshake(&ssl);
        if (r == 0) break;
        if (r == c.MBEDTLS_ERR_SSL_WANT_READ or r == c.MBEDTLS_ERR_SSL_WANT_WRITE) {
            spins += 1;
            if (spins > 200_000) return .timed_out;
            if (sys.monotonicMs() > bio.deadline) return .timed_out;
            continue;
        }
        if (r == c.MBEDTLS_ERR_X509_CERT_VERIFY_FAILED or
            (r & 0x007f) == (c.MBEDTLS_ERR_X509_CERT_VERIFY_FAILED & 0x007f)) return .certificate_invalid;
        return .handshake_failed;
    }

    bio.deadline = sys.monotonicMs() +% opts.transfer_timeout_ms;
    const req = buildRequest(sc, host, p, from, to) orelse return .response_invalid;
    var sent: usize = 0;
    while (sent < req.len) {
        const w = c.mbedtls_ssl_write(&ssl, req.ptr + sent, req.len - sent);
        if (w == c.MBEDTLS_ERR_SSL_WANT_WRITE) continue;
        if (w == c.MBEDTLS_ERR_SSL_TIMEOUT) return .timed_out;
        if (w <= 0) return .send_failed;
        sent += @intCast(w);
        if (sys.monotonicMs() > bio.deadline) return .timed_out;
    }

    // Read the head, bounded, before interpreting a single byte of it.
    var hn: usize = 0;
    var head_end: ?usize = null;
    while (head_end == null) {
        if (hn >= sc.head.len) return .head_too_large;
        const r = c.mbedtls_ssl_read(&ssl, &sc.head[hn], sc.head.len - hn);
        if (r == c.MBEDTLS_ERR_SSL_WANT_READ) {
            if (sys.monotonicMs() > bio.deadline) return .timed_out;
            continue;
        }
        if (r == 0 or r == c.MBEDTLS_ERR_SSL_CONN_EOF) return .closed;
        if (r < 0) {
            if (r == c.MBEDTLS_ERR_SSL_TIMEOUT) return .timed_out;
            return .response_invalid;
        }
        hn += @intCast(r);
        head_end = std.mem.indexOf(u8, sc.head[0..hn], "\r\n\r\n");
        if (sys.monotonicMs() > bio.deadline) return .timed_out;
    }
    // The head is everything up to the blank line, and the client reads it *without* that
    // terminator -- so its last header line has no newline of its own. http.zig parses that
    // shape (it is the shape every CDN response is in when Content-Length happens to be last);
    // headText and bodyStart are the one place the "+4" of CRLFCRLF is written down.
    const framed = sc.head[0 .. head_end.? + http.head_terminator.len];
    const head = http.headText(framed);
    const after = http.bodyStart(framed);
    const st = parseStatus(head) orelse return .response_invalid;
    rep.status = st.code;
    rep.head_len = head.len;
    rep.content_length = if (http.headerOnce(head, "content-length", app.max_response_headers)) |v|
        ct.parseU64Strict(v, std.math.maxInt(u64))
    else
        null;

    if (st.code >= 300 and st.code < 400) return .status_refused; // the caller reads `location`
    if (st.code != 200 and st.code != 206) return .status_refused;

    if (http.headerOnce(head, "transfer-encoding", app.max_response_headers) != null) {
        // Chunked means the length is encoded in the stream, which is exactly the unbounded
        // shape this module exists to refuse.
        return .chunked_unsupported;
    }
    const want_range = from != null;
    if (st.code == 200 and want_range) return .range_ignored;
    if (st.code == 206) {
        if (!want_range) return .range_mismatch;
        const cr = http.headerOnce(head, "content-range", app.max_response_headers) orelse return .range_mismatch;
        const parsed = parseContentRange(cr) orelse return .range_mismatch;
        rep.range_from = parsed.from;
        rep.range_total = parsed.total;
        if (parsed.from != from.?) return .range_mismatch;
        if (to) |t| {
            if (parsed.to > t) return .range_mismatch;
        }
        const span = rep.content_length orelse return .length_mismatch;
        if (parsed.to - parsed.from + 1 != span) return .length_mismatch;
    }

    const clen = rep.content_length orelse return .length_mismatch;
    if (clen > opts.max_bytes) return .body_too_large;

    var got: usize = 0;
    // Whatever arrived past the head is already in the buffer.
    const already = hn - after;
    if (already > 0) {
        const take = @min(already, @as(usize, @intCast(clen)));
        if (!sink.emit(sc.head[after .. after + take])) return .sink_refused;
        got += take;
    }
    while (got < clen) {
        const r = c.mbedtls_ssl_read(&ssl, &sc.io, sc.io.len);
        if (r == c.MBEDTLS_ERR_SSL_WANT_READ) {
            if (sys.monotonicMs() > bio.deadline) return .timed_out;
            continue;
        }
        if (r == 0 or r == c.MBEDTLS_ERR_SSL_CONN_EOF) return .closed;
        if (r < 0) {
            if (r == c.MBEDTLS_ERR_SSL_TIMEOUT) return .timed_out;
            return .response_invalid;
        }
        const n: usize = @intCast(r);
        const take = @min(n, @as(usize, @intCast(clen - got)));
        if (!sink.emit(sc.io[0..take])) return .sink_refused;
        got += take;
        if (sys.monotonicMs() > bio.deadline) return .timed_out;
    }
    rep.delivered = got;
    _ = c.mbedtls_ssl_close_notify(&ssl);
    return .ok;
}

/// Copies a redirect's host into the scratch buffer so the slice outlives the `Location`
/// string it came from.
fn copyHost(sc: *Scratch, text: []const u8) ?[]const u8 {
    if (text.len == 0 or text.len > sc.host_buf.len) return null;
    @memcpy(sc.host_buf[0..text.len], text);
    sc.host_len = text.len;
    return sc.host_buf[0..text.len];
}

// ---------------------------------------------------------------------------
// tests
// ---------------------------------------------------------------------------

test "only the pinned hosts and shapes are fetchable" {
    try std.testing.expect(hostAllowed("github.com"));
    try std.testing.expect(hostAllowed("objects.githubusercontent.com"));
    try std.testing.expect(!hostAllowed("GitHub.com")); // exact, lowercase: no case tricks
    try std.testing.expect(!hostAllowed("github.com.evil.example"));
    try std.testing.expect(!hostAllowed("evil.github.com"));
    try std.testing.expect(!hostAllowed("github.co"));
    try std.testing.expect(!hostAllowed(""));
    try std.testing.expect(!hostAllowed("127.0.0.1"));

    try std.testing.expect(initialHostAllowed("github.com"));
    try std.testing.expect(!initialHostAllowed("objects.githubusercontent.com"));

    try std.testing.expect(pathAllowed("/pando85/GoHeishaMon/releases/latest/manifest-stable.json"));
    try std.testing.expect(pathAllowed("/releases/download/v2.0.3/goheishamon-mips-linux-softfloat"));
    try std.testing.expect(!pathAllowed(""));
    try std.testing.expect(!pathAllowed("manifest-stable.json")); // must be absolute
    try std.testing.expect(!pathAllowed("/../../etc/shadow"));
    try std.testing.expect(!pathAllowed("/pando85/GoHeishaMon/releases/download/v/..%2f"));
    try std.testing.expect(!pathAllowed("/evil/path"));
    try std.testing.expect(!pathAllowed("/releases/\r\nX-Injected: 1"));
}

test "a redirect is followed only to an allowlisted https host" {
    var dst: [512]u8 = undefined;
    const good = parseLocation("https://objects.githubusercontent.com/file/1234?sig=abc", &dst) orelse
        return error.TestUnexpectedResult;
    try std.testing.expectEqualStrings("objects.githubusercontent.com", good.host);
    try std.testing.expectEqualStrings("/file/1234?sig=abc", good.path);
    // No port in the text: "the port we are already on", not an assertion about 443.
    try std.testing.expectEqual(@as(?u16, null), good.port);
    try std.testing.expect(hostAllowed(good.host));

    const ported = parseLocation("https://github.com:8443/x", &dst) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(@as(?u16, 8443), ported.port);

    // An off-allowlist host parses (it is a well-formed URL) and is refused by `fetch`: the
    // two jobs are separate so the reason the console shows is the real one.
    const offsite = parseLocation("https://evil.example/x", &dst) orelse return error.TestUnexpectedResult;
    try std.testing.expect(!hostAllowed(offsite.host));
    // A numeric host is a well-formed URL and a refused fetch: this manager never resolves an
    // address that a document handed it.
    // A bare host has no path, and "/" is the only path it can mean.
    const bare = parseLocation("https://github.com", &dst) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualStrings("/", bare.path);
    const numeric = parseLocation("https://198.51.100.7/x", &dst) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualStrings("198.51.100.7", numeric.host);
    try std.testing.expect(!hostAllowed(numeric.host));

    // Every one of these is a refusal at parse time, not a name to look up.
    for ([_][]const u8{
        "",
        "http://github.com/x",
        "https://",
        "https:///x",
        "https://user@evil.example/x",
        "https:/github.com/x",
        "ftp://github.com/x",
        "https://github.com:0/x",
        "https://github.com:65536/x",
        "https://github.com:notaport/x",
    }) |bad| {
        if (parseLocation(bad, &dst) != null) {
            std.debug.print("accepted location: {s}\n", .{bad});
            return error.TestUnexpectedResult;
        }
    }
}

test "response headers are read the way a client must read them" {
    const head = "HTTP/1.1 206 Partial Content\r\n" ++
        "Content-Length: 1024\r\n" ++
        "Content-Range: bytes 65536-66559/1687460\r\n" ++
        "Accept-Ranges: bytes\r\n" ++
        "Connection: close\r\n" ++
        "\r\n";
    const st = parseStatus(head) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(@as(u16, 206), st.code);
    try std.testing.expectEqualStrings("1024", http.headerOnce(head, "content-length", app.max_response_headers) orelse return error.TestUnexpectedResult);
    try std.testing.expectEqualStrings("close", http.headerValue(head, "CONNECTION") orelse return error.TestUnexpectedResult);
    try std.testing.expect(http.headerOnce(head, "location", app.max_response_headers) == null);

    const cr = parseContentRange(http.headerOnce(head, "content-range", app.max_response_headers).?) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(@as(u64, 65536), cr.from);
    try std.testing.expectEqual(@as(u64, 66559), cr.to);
    try std.testing.expectEqual(@as(?u64, 1687460), cr.total);

    // Duplicates are a smuggling vector, so a head that says a thing twice has no answer.
    const dup = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 9\r\n\r\n";
    try std.testing.expect(http.headerOnce(dup, "content-length", app.max_response_headers) == null);
    try std.testing.expect(http.headerValue(dup, "content-length") != null); // the naive read finds one

    for ([_][]const u8{ "bytes 5-4/10", "bytes */10", "items 0-1/2", "bytes 0-", "bytes a-b/c", "bytes 0-1/x" }) |bad| {
        if (parseContentRange(bad) != null) {
            std.debug.print("accepted range: {s}\n", .{bad});
            return error.TestUnexpectedResult;
        }
    }
    // An unknown total is legal and must not be read as a bound.
    const star = parseContentRange("bytes 0-9/*") orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(@as(?u64, null), star.total);

    for ([_][]const u8{ "", "not-http", "HTTP/1.1 OK\r\n", "HTTP/1. 200\r\n", "HTTP/1.1 abc\r\n" }) |bad| {
        if (parseStatus(bad) != null) return error.TestUnexpectedResult;
    }
}

test "a head sliced the way the client slices it keeps its last header" {
    // readReply hands the parser everything before the blank line, so the final header line
    // arrives without a terminator. That is the shape a real CDN response is in when
    // Content-Length happens to be last -- losing it turns every download into
    // length_mismatch, which no local test whose server writes Connection: close last can show.
    const raw = "HTTP/1.1 206 Partial Content\r\n" ++
        "Content-Range: bytes 65536-66559/1687460\r\n" ++
        "Accept-Ranges: bytes\r\n" ++
        "Connection: close\r\n" ++
        "Content-Length: 1024\r\n" ++
        "\r\n";
    const sliced = raw[0 .. std.mem.indexOf(u8, raw, "\r\n\r\n").?];
    try std.testing.expectEqual(sliced.len, http.headText(raw).len);
    try std.testing.expectEqual(raw.len, http.bodyStart(raw));
    try std.testing.expectEqual(@as(?usize, 1024), http.contentLength(sliced, app.max_response_headers, 1 << 20));
    try std.testing.expectEqualStrings(
        "bytes 65536-66559/1687460",
        http.headerOnce(sliced, "content-range", app.max_response_headers) orelse return error.TestUnexpectedResult,
    );
    // A head that is only a status line is not a head with one header, and a body is not a head.
    try std.testing.expectEqual(@as(?usize, null), http.contentLength("HTTP/1.1 200 OK", app.max_response_headers, 1 << 20));
    try std.testing.expectEqual(@as(?usize, null), http.contentLength("HTTP/1.1 200 OK\r\n\r\nContent-Length: 5", app.max_response_headers, 1 << 20));
}

test "a request is built without credentials and with exactly one range" {
    var sc = Scratch{};
    const req = buildRequest(&sc, "github.com", "/pando85/GoHeishaMon/releases/latest/manifest-stable.json", 100, 199) orelse
        return error.TestUnexpectedResult;
    try std.testing.expect(std.mem.startsWith(u8, req, "GET /pando85/GoHeishaMon/releases/latest/manifest-stable.json HTTP/1.1\r\n"));
    try std.testing.expect(std.mem.indexOf(u8, req, "Range: bytes=100-199\r\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, req, "Host: github.com\r\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, req, "Connection: close\r\n\r\n") != null);
    // No credential of any kind exists in the request, so nothing can be forwarded on a
    // redirect. Asserted, not assumed.
    for ([_][]const u8{ "cookie", "authorization", "proxy-", "x-ghm" }) |forbidden| {
        try std.testing.expect(std.mem.indexOf(u8, req, forbidden) == null);
    }

    const open = buildRequest(&sc, "github.com", "/releases/download/v1/x", 4096, null) orelse return error.TestUnexpectedResult;
    try std.testing.expect(std.mem.indexOf(u8, open, "Range: bytes=4096-\r\n") != null);
    const plain = buildRequest(&sc, "github.com", "/releases/download/v1/x", null, null) orelse return error.TestUnexpectedResult;
    try std.testing.expect(std.mem.indexOf(u8, plain, "Range:") == null);
}

test "a redirected host survives the buffer it arrived in" {
    var sc = Scratch{};
    const h = copyHost(&sc, "objects.githubusercontent.com") orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualStrings("objects.githubusercontent.com", h);
    // Reads must not be able to reach it.
    @memset(sc.io[0..], 'x');
    try std.testing.expectEqualStrings("objects.githubusercontent.com", h);
    try std.testing.expect(copyHost(&sc, "") == null);
}
