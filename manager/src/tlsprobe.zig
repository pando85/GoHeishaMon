//! tls-probe: a real TLS 1.2 client used by the integration tests.
//!
//! The point of M2's tests is that a genuine TLS stack (Mbed TLS, the same
//! library the server uses but in client mode, with its own socket) performs the
//! handshake, sends the request and reads the reply. Nothing here talks to the
//! manager through internal functions, so the tests cover framing, timeouts,
//! certificate handling and HTTP parsing exactly as a browser would meet them.
//!
//! Exit codes:
//!   0  success (handshake ok, request sent, response head parsed)
//!   3  TCP connect failed
//!   4  TLS handshake failed
//!   5  certificate verification failed (includes hostname mismatch)
//!   6  request/response I/O failed or timed out
//!   2  bad usage

const std = @import("std");
const app = @import("app.zig");
const c = @import("mbedtls.zig").c;
const sys = @import("sys.zig");
const ct = @import("ct.zig");
const entropy = @import("entropy.zig");
const http = @import("http.zig");

const usage =
    \\usage: tls-probe --port N [--host H] [--sni NAME] [--ca FILE] [--verify]
    \\                [--method M] [--path P] [--header "Name: value"]...
    \\                [--body FILE] [--raw FILE] [--fill-head N]
    \\                [--max-version 1.2|1.3] [--min-version 1.2|1.3] [--timeout-ms N]
    \\
;

const Exit = struct {
    pub const ok: u8 = 0;
    pub const usage_bad: u8 = 2;
    pub const connect: u8 = 3;
    pub const handshake: u8 = 4;
    pub const verify: u8 = 5;
    pub const io: u8 = 6;
};

var out_buf: [4096]u8 = undefined;

fn out(line: []const u8) void {
    sys.writeAll(1, line) catch {};
}

fn fail(e: u8, msg: []const u8) u8 {
    const line = std.fmt.bufPrint(&out_buf, "probe: {s}\n", .{msg}) catch return e;
    out(line);
    return e;
}

const FlagName = struct { bit: u32, name: []const u8 };

/// The X509 verify flag word, decoded. This is the evidence a TLS test actually
/// needs: one handshake error covers an untrusted pin, a wrong hostname and an
/// unusable key-usage extension, and those are different findings.
fn describeFlags(dst: []u8, flags_raw: c_uint) []const u8 {
    const flags: u32 = @intCast(flags_raw);
    const known = [_]FlagName{
        .{ .bit = c.MBEDTLS_X509_BADCERT_EXPIRED, .name = "expired" },
        .{ .bit = c.MBEDTLS_X509_BADCERT_REVOKED, .name = "revoked" },
        .{ .bit = c.MBEDTLS_X509_BADCERT_CN_MISMATCH, .name = "cn-mismatch" },
        .{ .bit = c.MBEDTLS_X509_BADCERT_NOT_TRUSTED, .name = "not-trusted" },
        .{ .bit = c.MBEDTLS_X509_BADCRL_NOT_TRUSTED, .name = "crl-not-trusted" },
        .{ .bit = c.MBEDTLS_X509_BADCRL_EXPIRED, .name = "crl-expired" },
        .{ .bit = c.MBEDTLS_X509_BADCERT_MISSING, .name = "missing" },
        .{ .bit = c.MBEDTLS_X509_BADCERT_SKIP_VERIFY, .name = "skip-verify" },
        .{ .bit = c.MBEDTLS_X509_BADCERT_OTHER, .name = "other" },
        .{ .bit = c.MBEDTLS_X509_BADCERT_FUTURE, .name = "not-yet-valid" },
        .{ .bit = c.MBEDTLS_X509_BADCRL_FUTURE, .name = "crl-future" },
        .{ .bit = c.MBEDTLS_X509_BADCERT_KEY_USAGE, .name = "key-usage" },
        .{ .bit = c.MBEDTLS_X509_BADCERT_EXT_KEY_USAGE, .name = "ext-key-usage" },
        .{ .bit = c.MBEDTLS_X509_BADCERT_NS_CERT_TYPE, .name = "ns-cert-type" },
        .{ .bit = c.MBEDTLS_X509_BADCERT_BAD_MD, .name = "bad-md" },
        .{ .bit = c.MBEDTLS_X509_BADCERT_BAD_PK, .name = "bad-pk" },
        .{ .bit = c.MBEDTLS_X509_BADCERT_BAD_KEY, .name = "bad-key" },
    };
    var at: usize = 0;
    const head = std.fmt.bufPrint(dst[at..], "verify failed (flags 0x{x}", .{flags}) catch
        return "certificate verification failed";
    at += head.len;
    for (known) |k| {
        if (flags & k.bit == 0) continue;
        if (at + k.name.len + 2 > dst.len) break;
        dst[at] = ' ';
        at += 1;
        @memcpy(dst[at .. at + k.name.len], k.name);
        at += k.name.len;
    }
    if (at + 1 > dst.len) return "certificate verification failed";
    dst[at] = ')';
    return dst[0 .. at + 1];
}

pub fn main(init: std.process.Init.Minimal) !u8 {
    var it = init.args.iterate();
    _ = it.next(); // argv[0]

    var host: []const u8 = "127.0.0.1";
    var port: u16 = 0;
    var sni: []const u8 = "";
    var ca_file: []const u8 = "";
    var verify = false;
    var method: []const u8 = "GET";
    var path: []const u8 = "/status";
    var body_file: []const u8 = "";
    var raw_file: []const u8 = "";
    var fill_head: usize = 0;
    var max_version: []const u8 = "1.2";
    var min_version: []const u8 = "1.2";
    var timeout_ms: u64 = 10_000;
    var headers: [16][]const u8 = [_][]const u8{""} ** 16;
    var header_count: usize = 0;

    while (it.next()) |arg| {
        if (eq(arg, "--host")) host = nxt(&it) else if (eq(arg, "--port")) {
            port = ct.parseU16Strict(nxt(&it)) orelse return fail(Exit.usage_bad, "bad --port");
        } else if (eq(arg, "--sni")) sni = nxt(&it) else if (eq(arg, "--ca")) ca_file = nxt(&it) else if (eq(arg, "--verify")) verify = true else if (eq(arg, "--method")) method = nxt(&it) else if (eq(arg, "--path")) path = nxt(&it) else if (eq(arg, "--header")) {
            if (header_count >= headers.len) return fail(Exit.usage_bad, "too many --header");
            headers[header_count] = nxt(&it);
            header_count += 1;
        } else if (eq(arg, "--body")) body_file = nxt(&it) else if (eq(arg, "--raw")) raw_file = nxt(&it) else if (eq(arg, "--fill-head")) {
            fill_head = ct.parseUsize(nxt(&it), 1 << 22) orelse
                return fail(Exit.usage_bad, "bad --fill-head");
        } else if (eq(arg, "--max-version")) max_version = nxt(&it) else if (eq(arg, "--min-version")) {
            min_version = nxt(&it);
        } else if (eq(arg, "--timeout-ms")) {
            timeout_ms = ct.parseU64Strict(nxt(&it), 120_000) orelse
                return fail(Exit.usage_bad, "bad --timeout-ms");
        } else return fail(Exit.usage_bad, "unknown option");
    }
    if (port == 0) return fail(Exit.usage_bad, "--port is required");

    entropy.init(64) catch return fail(Exit.io, "entropy unavailable for the client RNG");
    defer entropy.deinit();

    var conf: c.mbedtls_ssl_config = undefined;
    c.mbedtls_ssl_config_init(&conf);
    defer c.mbedtls_ssl_config_free(&conf);

    if (c.mbedtls_ssl_config_defaults(
        &conf,
        c.MBEDTLS_SSL_IS_CLIENT,
        c.MBEDTLS_SSL_TRANSPORT_STREAM,
        c.MBEDTLS_SSL_PRESET_DEFAULT,
    ) != 0) return fail(Exit.handshake, "config_defaults failed");

    // Mbed TLS 3.6.2 removed TLS 1.0 and 1.1 from the library itself, so the
    // lowest version a client can offer is 1.2. The downgrade test therefore
    // goes the other way: a client that can only speak 1.3 must fail against
    // this TLS 1.2-only server (proof that we did not enable 1.3 by accident).
    const Vsn = c.mbedtls_ssl_protocol_version;
    const vsn = struct {
        fn parse(text: []const u8) ?Vsn {
            if (std.mem.eql(u8, text, "1.2")) return @intCast(c.MBEDTLS_SSL_VERSION_TLS1_2);
            if (std.mem.eql(u8, text, "1.3")) return @intCast(c.MBEDTLS_SSL_VERSION_TLS1_3);
            return null;
        }
    };
    const maxv = vsn.parse(max_version) orelse return fail(Exit.usage_bad, "bad --max-version");
    const minv = vsn.parse(min_version) orelse return fail(Exit.usage_bad, "bad --min-version");
    c.mbedtls_ssl_conf_max_tls_version(&conf, maxv);
    c.mbedtls_ssl_conf_min_tls_version(&conf, minv);
    c.mbedtls_ssl_conf_rng(&conf, entropy.drbgRandom, entropy.drbgCtx());

    var ca: c.mbedtls_x509_crt = undefined;
    c.mbedtls_x509_crt_init(&ca);
    // The trust anchor must outlive the handshake. Initialising it inside the
    // option block and freeing it there (a defer scoped to that block) leaves
    // conf.ca_chain dangling, and every certificate then verifies as
    // not-trusted - which silently turns a passing TLS test into a vacuous one.
    defer c.mbedtls_x509_crt_free(&ca);
    var have_ca = false;
    if (ca_file.len > 0 or verify) {
        if (ca_file.len == 0) return fail(Exit.usage_bad, "--verify needs --ca FILE");
        var buf: [app.max_identity_file_bytes]u8 = undefined;
        const text = sys.readSmallFile(ca_file, &buf) catch return fail(Exit.usage_bad, "cannot read --ca file");
        buf[text.len] = 0;
        if (c.mbedtls_x509_crt_parse(&ca, &buf, text.len + 1) != 0) {
            return fail(Exit.usage_bad, "cannot parse --ca file");
        }
        c.mbedtls_ssl_conf_ca_chain(&conf, &ca, null);
        have_ca = true;
    }
    c.mbedtls_ssl_conf_authmode(&conf, if (have_ca and verify) c.MBEDTLS_SSL_VERIFY_REQUIRED else c.MBEDTLS_SSL_VERIFY_NONE);

    const fd = sys.connectTcp(host, port, timeout_ms) orelse return fail(Exit.connect, "connect failed");
    defer sys.closeFd(fd);

    var ssl: c.mbedtls_ssl_context = undefined;
    c.mbedtls_ssl_init(&ssl);
    defer c.mbedtls_ssl_free(&ssl);

    if (c.mbedtls_ssl_setup(&ssl, &conf) != 0) return fail(Exit.handshake, "ssl_setup failed");
    if (sni.len > 0) {
        var sni_z: [256:0]u8 = .{0} ** 256;
        if (sni.len >= sni_z.len) return fail(Exit.usage_bad, "--sni too long");
        @memcpy(sni_z[0..sni.len], sni);
        if (c.mbedtls_ssl_set_hostname(&ssl, &sni_z) != 0) return fail(Exit.verify, "hostname not in certificate");
    }

    const deadline = sys.monotonicMs() +% timeout_ms;
    var bio = Bio{ .fd = fd, .deadline = deadline };
    c.mbedtls_ssl_set_bio(&ssl, &bio, bioSend, bioRecv, null);

    var spins: usize = 0;
    while (true) {
        const r = c.mbedtls_ssl_handshake(&ssl);
        if (r == 0) break;
        if (r == c.MBEDTLS_ERR_SSL_WANT_READ or r == c.MBEDTLS_ERR_SSL_WANT_WRITE) {
            spins += 1;
            if (spins > 100_000) return fail(Exit.handshake, "handshake stalled");
            continue;
        }
        // MBEDTLS_ERR_X509_CERT_VERIFY_FAILED means the pin/hostname/clock check
        // the test is asserting on. The X509 flag word says which one, so it is
        // reported: "verification failed" alone is not evidence of anything.
        // These are the only two codes Mbed TLS uses to reject a peer certificate
        // (primary and secondary checks). Anything else - the server closing the
        // socket (SSL_CONN_EOF), a fatal alert - is a handshake failure and must not
        // be reported as a certificate finding; its code is printed instead.
        if (r == c.MBEDTLS_ERR_X509_CERT_VERIFY_FAILED or r == c.MBEDTLS_ERR_SSL_BAD_CERTIFICATE) {
            var fbuf: [192]u8 = undefined;
            const msg = describeFlags(&fbuf, c.mbedtls_ssl_get_verify_result(&ssl));
            return fail(Exit.verify, msg);
        }
        var hbuf: [64]u8 = undefined;
        const code: u32 = @intCast(-r);
        const hmsg = std.fmt.bufPrint(&hbuf, "handshake refused (-0x{x:0>4})", .{code}) catch "handshake refused";
        return fail(Exit.handshake, hmsg);
    }

    const version = c.mbedtls_ssl_get_version_number(&ssl);
    const tls12: c.mbedtls_ssl_protocol_version = @intCast(c.MBEDTLS_SSL_VERSION_TLS1_2);
    if (version < tls12) return fail(Exit.handshake, "negotiated below TLS 1.2");

    // Build the request. Sized above app.max_head_bytes so the tests can send
    // an oversized head and see the server refuse it.
    // The request is assembled in one buffer. The size has to hold the largest body a
    // test wants to send, which is deliberately bigger than the server's per-field
    // bound: proving a 24 KiB field is refused as `field-too-large` means being able
    // to ask for it.
    var req: [98304]u8 = undefined;
    var n: usize = 0;
    if (raw_file.len > 0) {
        var buf: [98304]u8 = undefined;
        const raw = sys.readSmallFile(raw_file, &buf) catch return fail(Exit.usage_bad, "cannot read --raw file");
        @memcpy(req[0..raw.len], raw);
        n = raw.len;
    } else {
        var body: [81920]u8 = undefined;
        const body_text: []const u8 = if (body_file.len > 0)
            (sys.readSmallFile(body_file, &body) catch return fail(Exit.usage_bad, "cannot read --body file"))
        else
            "";
        const line = std.fmt.bufPrint(&req, "{s} {s} HTTP/1.1\r\n", .{ method, path }) catch
            return fail(Exit.io, "request too large");
        n = line.len;
        // A caller-supplied --header Host wins: sending two Host lines is a
        // duplicate this server refuses, and testing the Host policy requires
        // being able to set it.
        var has_host = false;
        for (headers[0..header_count]) |h| {
            if (std.ascii.startsWithIgnoreCase(h, "host:")) has_host = true;
        }
        if (!has_host) {
            const l = std.fmt.bufPrint(req[n..], "Host: {s}\r\n", .{if (sni.len > 0) sni else host}) catch
                return fail(Exit.io, "request too large");
            n += l.len;
        }
        for (headers[0..header_count]) |h| {
            if (h.len == 0) continue;
            const l = std.fmt.bufPrint(req[n..], "{s}\r\n", .{h}) catch return fail(Exit.io, "request too large");
            n += l.len;
        }
        // A form body without a Content-Type is not a form: the manager (correctly)
        // refuses to interpret it. Browsers set this header, so the client does too
        // unless the test overrides it with its own --header Content-Type.
        if (body_text.len > 0) {
            var has_type = false;
            for (headers[0..header_count]) |h| {
                if (std.ascii.startsWithIgnoreCase(h, "content-type:")) has_type = true;
            }
            if (!has_type) {
                const t = std.fmt.bufPrint(req[n..], "Content-Type: application/x-www-form-urlencoded\r\n", .{}) catch
                    return fail(Exit.io, "request too large");
                n += t.len;
            }
        }
        const cl = std.fmt.bufPrint(req[n..], "Content-Length: {d}\r\n", .{body_text.len}) catch
            return fail(Exit.io, "request too large");
        n += cl.len;
        // Padding header used by the oversized-request test: many bytes of
        // well-formed headers with no terminator, so the server must refuse.
        if (fill_head > 0) {
            var i: usize = 0;
            while (i < fill_head) : (i += 1) {
                if (n + 1 > req.len - 2) return fail(Exit.io, "request too large to build");
                req[n] = if (i % 60 == 0) '\n' else 'x';
                n += 1;
            }
            if (n + 2 > req.len) return fail(Exit.io, "request too large to build");
            req[n] = '\r';
            req[n + 1] = '\n';
            n += 2;
        }
        const end = std.fmt.bufPrint(req[n..], "\r\n", .{}) catch return fail(Exit.io, "request too large");
        n += end.len;
        if (body_text.len > 0) {
            if (n + body_text.len > req.len) return fail(Exit.io, "request too large");
            @memcpy(req[n .. n + body_text.len], body_text);
            n += body_text.len;
        }
    }

    var written: usize = 0;
    while (written < n) {
        const r = c.mbedtls_ssl_write(&ssl, req[written..].ptr, n - written);
        if (r == c.MBEDTLS_ERR_SSL_WANT_WRITE) continue;
        if (r <= 0) return fail(Exit.io, "write failed");
        written += @intCast(r);
    }

    // Read the response head, then the declared body.
    // Bound the head the way a server bounds one, and refuse to read a body that could not
    // have been declared: a caller that asks for a page gets a page, not a stream.
    const max_head_lines = 64;
    const max_reported_body = 1 << 20;
    var rsp: [131072]u8 = undefined;
    var got: usize = 0;
    var head_end: ?usize = null;
    var no_length = false;
    while (got < rsp.len) {
        const r = c.mbedtls_ssl_read(&ssl, rsp[got..].ptr, rsp.len - got);
        if (r == c.MBEDTLS_ERR_SSL_WANT_READ) continue;
        if (r == 0 or r == c.MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY) break;
        if (r < 0) break;
        got += @intCast(r);
        if (head_end == null) head_end = std.mem.indexOf(u8, rsp[0..got], "\r\n\r\n");
        if (head_end) |he| {
            // A declared length means the body is done when it arrives. No usable length is
            // not the same as a zero-length body: this server closes after responding, so the
            // only sound reading is to keep going until it does.
            const cl_len = http.contentLength(rsp[0..he], max_head_lines, max_reported_body) orelse {
                no_length = true;
                continue;
            };
            if (got >= he + http.head_terminator.len + cl_len) break;
        }
    }
    if (got == 0) return fail(Exit.io, "empty response (server closed without replying)");
    if (no_length) out("probe: warning: the response declared no usable Content-Length\n");

    if (head_end) |he| {
        const status_line = rsp[0..he];
        const first = std.mem.indexOfScalar(u8, status_line, '\n') orelse he;
        const line = std.fmt.bufPrint(&out_buf, "probe: head {d} bytes, status line: {s}\n", .{ he + http.head_terminator.len, std.mem.trim(u8, status_line[0..first], "\r") }) catch
            return fail(Exit.io, "response too large to report");
        out(line);
    } else {
        const line = std.fmt.bufPrint(&out_buf, "probe: {d} bytes, no terminating head\n", .{got}) catch
            return fail(Exit.io, "report failed");
        out(line);
    }
    // The full response goes to stdout so the test can grep headers and JSON.
    sys.writeAll(1, rsp[0..got]) catch {};
    _ = c.mbedtls_ssl_close_notify(&ssl);
    return Exit.ok;
}


fn nxt(it: *std.process.Args.Iterator) []const u8 {
    return it.next() orelse "";
}

fn eq(a: []const u8, b: []const u8) bool {
    return std.mem.eql(u8, a, b);
}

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
