//! Bounded HTTP/1.1 request parsing and response writing.
//!
//! Everything is parsed in place inside fixed caller-provided buffers: no heap,
//! no allocations, hard caps on every count and length (docs/device-management.md
//! "Bound request bodies, headers, upload sizes, concurrent connections and
//! idle/read timeouts"). Deliberately unsupported and rejected: chunked transfer
//! encoding, bare-LF line endings, obs-fold continuations, absolute-form targets,
//! HTTP/1.0, trailers, more than one Content-Length.

const std = @import("std");
const app = @import("app.zig");
const ct = @import("ct.zig");

pub const Method = enum { get, post, head, options };

pub const Header = struct {
    name: []const u8,
    value: []const u8,
};

pub const Error = error{
    BadRequest,
    TooLarge,
    UnsupportedMethod,
    UnsupportedVersion,
    UnsupportedEncoding,
    TargetTooLong,
    DuplicateHeader,
};

pub const Request = struct {
    method: Method = .get,
    target: []const u8 = "",
    /// Path part of the target, percent-decoding NOT applied (the manager has no
    /// dynamic paths, so any percent escape is a mismatch).
    path: []const u8 = "",
    query: []const u8 = "",
    headers: [app.max_headers]Header = [_]Header{.{ .name = "", .value = "" }} ** app.max_headers,
    header_count: usize = 0,
    body: []const u8 = "",
    content_length: usize = 0,

    pub fn header(self: *const Request, name: []const u8) ?[]const u8 {
        for (self.headers[0..self.header_count]) |h| {
            if (std.ascii.eqlIgnoreCase(h.name, name)) return h.value;
        }
        return null;
    }

    /// Exactly one occurrence of `name`, else null (duplicates are rejected by
    /// parse for the few headers that must be unique).
    pub fn cookie(self: *const Request, name: []const u8) ?[]const u8 {
        const raw = self.header("cookie") orelse return null;
        return findCookie(raw, name);
    }

    pub fn host(self: *const Request) ?[]const u8 {
        return self.header("host");
    }
};

pub fn findCookie(raw: []const u8, name: []const u8) ?[]const u8 {
    var rest = raw;
    while (rest.len > 0) {
        const semi = std.mem.indexOfScalar(u8, rest, ';') orelse rest.len;
        var pair = rest[0..semi];
        pair = std.mem.trim(u8, pair, " \t");
        if (std.mem.startsWith(u8, pair, name)) {
            const after = pair[name.len..];
            if (after.len > 0 and after[0] == '=') {
                const v = std.mem.trim(u8, after[1..], " \t");
                if (v.len > 0) return v;
            }
        }
        if (semi >= rest.len) break;
        rest = rest[semi + 1 ..];
    }
    return null;
}

fn methodOf(text: []const u8) ?Method {
    if (std.mem.eql(u8, text, "GET")) return .get;
    if (std.mem.eql(u8, text, "POST")) return .post;
    if (std.mem.eql(u8, text, "HEAD")) return .head;
    if (std.mem.eql(u8, text, "OPTIONS")) return .options;
    return null;
}

fn isTokenChar(ch: u8) bool {
    return switch (ch) {
        'a'...'z', 'A'...'Z', '0'...'9', '-', '_', '.', '!' | '#' | '$' | '%' | '&' | '\'' | '*' | '+' | '^' | '`' | '|' | '~' => true,
        else => false,
    };
}

/// RFC 3986 unreserved plus the sub-delimiters and structural characters a
/// same-origin redirect target may legitimately contain. Written as an explicit
/// set instead of a switch prong list: a duplicated character in a switch is a
/// compile error, and this form is easier to audit.
fn isSafeTargetByte(ch: u8) bool {
    if (ch >= 'a' and ch <= 'z') return true;
    if (ch >= 'A' and ch <= 'Z') return true;
    if (ch >= '0' and ch <= '9') return true;
    const extra = "-_.~%/?=&:@+,;!$()*'";
    return std.mem.indexOfScalar(u8, extra, ch) != null;
}

/// Parse the request head from buf[0..n]. buf must contain the full head
/// (including the terminating blank line) and the body afterwards.
pub fn parseHead(buf: []const u8, body: []const u8) Error!Request {
    var req = Request{ .body = body };

    const sep = std.mem.indexOf(u8, buf, "\r\n\r\n") orelse return Error.BadRequest;
    const head = buf[0 .. sep + 2]; // keep the final CRLF so splitting is uniform
    if (head.len > app.max_head_bytes) return Error.TooLarge;

    var it = std.mem.splitScalar(u8, head, '\n');
    const line0 = std.mem.trim(u8, it.first(), "\r");
    if (line0.len == 0) return Error.BadRequest;

    // request line
    const sp1 = std.mem.indexOfScalar(u8, line0, ' ') orelse return Error.BadRequest;
    const mtxt = line0[0..sp1];
    const rest1 = line0[sp1 + 1 ..];
    const sp2 = std.mem.indexOfScalar(u8, rest1, ' ') orelse return Error.BadRequest;
    const target = rest1[0..sp2];
    const version = rest1[sp2 + 1 ..];

    req.method = methodOf(mtxt) orelse return Error.UnsupportedMethod;
    if (!std.mem.eql(u8, version, "HTTP/1.1")) return Error.UnsupportedVersion;
    if (target.len == 0 or target.len > app.max_target_bytes) return Error.TargetTooLong;
    if (target[0] != '/') return Error.BadRequest; // no absolute-form, no '*-form'
    for (target) |ch| {
        if (!isSafeTargetByte(ch)) return Error.BadRequest;
    }
    if (std.mem.indexOf(u8, target, "//") != null) return Error.BadRequest;
    if (std.mem.indexOf(u8, target, "/./") != null or std.mem.indexOf(u8, target, "/../") != null) return Error.BadRequest;
    if (std.mem.indexOfScalar(u8, target, '%') != null) return Error.BadRequest; // no encoded paths in M2
    req.target = target;
    if (std.mem.indexOfScalar(u8, target, '?')) |q| {
        req.path = target[0..q];
        req.query = target[q + 1 ..];
    } else {
        req.path = target;
    }

    // headers
    var first = true;
    while (it.next()) |raw| {
        if (first) {
            // The first element after the request line is the rest of the head;
            // the sentinel blank line ends the loop.
            first = false;
        }
        const line = std.mem.trim(u8, raw, "\r");
        if (line.len == 0) break;
        if (req.header_count >= app.max_headers) return Error.TooLarge;
        const colon = std.mem.indexOfScalar(u8, line, ':') orelse return Error.BadRequest;
        const name = line[0..colon];
        if (name.len == 0 or name.len > 64) return Error.BadRequest;
        for (name) |ch| {
            if (!isTokenChar(ch)) return Error.BadRequest;
        }
        var value = line[colon + 1 ..];
        if (value.len > app.max_header_value) return Error.TooLarge;
        value = std.mem.trim(u8, value, " \t");
        for (value) |ch| {
            if (ch < 0x20 and ch != '\t') return Error.BadRequest;
            if (ch == 0x7f) return Error.BadRequest;
        }
        // Reject duplicates of the headers with security meaning.
        if (std.ascii.eqlIgnoreCase(name, "content-length") or
            std.ascii.eqlIgnoreCase(name, "host") or
            std.ascii.eqlIgnoreCase(name, "origin") or
            std.ascii.eqlIgnoreCase(name, "cookie") or
            std.ascii.eqlIgnoreCase(name, "x-csrf-token") or
            std.ascii.eqlIgnoreCase(name, "transfer-encoding") or
            std.ascii.eqlIgnoreCase(name, "authorization"))
        {
            for (req.headers[0..req.header_count]) |existing| {
                if (std.ascii.eqlIgnoreCase(existing.name, name)) return Error.DuplicateHeader;
            }
        }
        if (std.ascii.eqlIgnoreCase(name, "transfer-encoding")) return Error.UnsupportedEncoding;
        req.headers[req.header_count] = .{ .name = name, .value = value };
        req.header_count += 1;
    }

    if (req.header("host") == null) return Error.BadRequest;

    if (req.header("content-length")) |cl_txt| {
        const v = ct.parseU64Strict(cl_txt, app.max_body_bytes) orelse return Error.BadRequest;
        req.content_length = @intCast(v);
    }
    return req;
}

/// True when the buffer holds a complete head, with bounds enforced.
pub fn headComplete(buf: []const u8) bool {
    if (buf.len > app.max_head_bytes) return false;
    return std.mem.indexOf(u8, buf, "\r\n\r\n") != null;
}

// ---------------------------------------------------------------------------
// reading a head someone else sent
// ---------------------------------------------------------------------------
//
// parseHead above deals with requests this server receives. This half is for a client
// reading a response, and it exists as one tested implementation because reading a head
// line by line has one trap that is invisible until it costs you the whole message: the
// caller's slice usually stops *before* the blank line, so the last header has no
// terminating newline. A loop keyed on "find the next newline, else stop" then discards
// exactly that one line — and the line a client cannot afford to lose is `Content-Length`.

/// The two CRLFs that end an HTTP head. Public, and named, so that a client which has just
/// found the terminator with its own `indexOf` still converts it to an offset through one
/// definition rather than through the literal 4 that the shape happens to have.
pub const head_terminator = "\r\n\r\n";

/// The head, without the blank line that ends it.
pub fn headText(head: []const u8) []const u8 {
    const end = std.mem.indexOf(u8, head, head_terminator) orelse return head;
    return head[0..end];
}

/// The bytes after the head, i.e. the beginning of the body.
pub fn bodyStart(head: []const u8) usize {
    const end = std.mem.indexOf(u8, head, head_terminator) orelse return head.len;
    return end + head_terminator.len;
}

/// Header lines, in order, excluding the status line and anything after the blank line.
/// A line that ends at the end of the slice — the usual case for a sliced head — counts,
/// and a leading space (obsolete line folding) does not begin one.
pub const HeadLines = struct {
    rest: []const u8,
    count: usize = 0,

    pub fn init(head: []const u8) HeadLines {
        const text = headText(head);
        // Skip the status line, wherever its newline is: a head that is nothing but a
        // status line has no headers, and must not report one.
        const line = std.mem.indexOfScalar(u8, text, '\n') orelse text.len;
        return .{ .rest = text[@min(line + 1, text.len)..] };
    }

    pub fn next(self: *HeadLines) ?[]const u8 {
        while (self.rest.len > 0) {
            const at = std.mem.indexOfScalar(u8, self.rest, '\n') orelse self.rest.len;
            const raw = std.mem.trim(u8, self.rest[0..at], "\r\n");
            self.rest = self.rest[@min(at + 1, self.rest.len)..];
            if (raw.len == 0) return null; // the blank line: the head is over
            if (raw[0] == ' ' or raw[0] == '\t') continue; // folded, not a header
            self.count += 1;
            return raw;
        }
        return null;
    }
};

fn nameOf(line: []const u8) ?[]const u8 {
    const colon = std.mem.indexOfScalar(u8, line, ':') orelse return null;
    return line[0..colon];
}

fn valueOf(line: []const u8) []const u8 {
    const colon = std.mem.indexOfScalar(u8, line, ':') orelse return "";
    return std.mem.trim(u8, line[colon + 1 ..], " \t\r");
}

/// First value of `name`, case-insensitive. A field that may not appear twice wants
/// `headerOnce`, not this.
pub fn headerValue(head: []const u8, name: []const u8) ?[]const u8 {
    var it = HeadLines.init(head);
    while (it.next()) |line| {
        const line_name = nameOf(line) orelse continue;
        if (std.ascii.eqlIgnoreCase(line_name, name)) return valueOf(line);
    }
    return null;
}

/// The value of `name`, or null when it is absent, says something more than once, or the
/// head has more lines than `max_lines`. A two-valued `Content-Length` is a request-smuggling
/// shape, and a head that overruns its budget is not a head — guessing either way is worse
/// than refusing.
pub fn headerOnce(head: []const u8, name: []const u8, max_lines: usize) ?[]const u8 {
    var it = HeadLines.init(head);
    var found: ?[]const u8 = null;
    while (it.next()) |line| {
        if (it.count > max_lines) return null;
        const line_name = nameOf(line) orelse continue;
        if (!std.ascii.eqlIgnoreCase(line_name, name)) continue;
        if (found != null) return null;
        found = valueOf(line);
    }
    return found;
}

/// The declared body length of a response, or null when the head does not state one it can
/// be trusted to read: absent, duplicated, signed, padded, or larger than `max_bytes`.
/// Null means "unknown", never zero — a client that conflates the two stops after the first
/// record and serves its caller a truncated page as if it were the whole thing.
pub fn contentLength(head: []const u8, max_lines: usize, max_bytes: usize) ?usize {
    const raw = headerOnce(head, "content-length", max_lines) orelse return null;
    return ct.parseUsize(raw, max_bytes);
}

pub const QueryField = struct {
    name: []const u8,
    value: []const u8,
};

/// Form / query decoding.
///
/// There is deliberately no `parseForm(dst, src)` variant: decoded names and
/// values need storage that outlives the call, and per-field stack buffers are
/// how a parser ends up returning slices of a dead frame. `FieldSink` decodes
/// everything into one caller-owned buffer (api.zig passes a per-connection
/// static array), so the returned slices stay valid for the request.
pub const FieldSink = struct {
    buf: []u8,
    used: usize = 0,
    /// Pairs that could not be decoded (over-long name or value, no room left,
    /// or the field cap reached). A handler that requires a field must treat this
    /// as a refusal: acting on a silently shortened field list is how an oversized
    /// upload becomes a change that skipped its confirmation.
    dropped: usize = 0,

    pub fn init(buf: []u8) FieldSink {
        return .{ .buf = buf };
    }

    /// Decode all pairs into one buffer and return slices; keeps parseForm
    /// allocation-free for request bodies.
    pub fn decodeAll(self: *FieldSink, dst: []QueryField, src: []const u8) []const QueryField {
        var out: []QueryField = dst[0..0];
        var rest = src;
        while (rest.len > 0) {
            const amp = std.mem.indexOfScalar(u8, rest, '&') orelse rest.len;
            const pair = rest[0..amp];
            if (pair.len > 0) {
                if (out.len >= dst.len) {
                    self.dropped += 1;
                    break;
                }
                const eq = std.mem.indexOfScalar(u8, pair, '=');
                const raw_name = if (eq) |e| pair[0..e] else pair;
                const raw_val = if (eq) |e| pair[e + 1 ..] else "";
                if (raw_name.len > app.max_field_name or raw_val.len > app.max_field_value) {
                    self.dropped += 1;
                    return out;
                }
                const name = self.take(raw_name) orelse {
                    self.dropped += 1;
                    return out;
                };
                const value = self.take(raw_val) orelse {
                    self.dropped += 1;
                    return out;
                };
                out.len += 1;
                out[out.len - 1] = .{ .name = name, .value = value };
            }
            if (amp >= rest.len) break;
            rest = rest[amp + 1 ..];
        }
        return out;
    }

    fn take(self: *FieldSink, raw: []const u8) ?[]const u8 {
        if (raw.len > self.buf.len - self.used) return null;
        const dst = self.buf[self.used .. self.used + raw.len];
        const dec = urlDecode(dst, raw) orelse return null;
        self.used += dec.len;
        return dec;
    }
};

/// In-place percent/plus decode. Returns null on malformed escapes or overflow.
pub fn urlDecode(dst: []u8, src: []const u8) ?[]const u8 {
    var di: usize = 0;
    var si: usize = 0;
    while (si < src.len) : (si += 1) {
        if (di >= dst.len) return null;
        const ch = src[si];
        if (ch == '%') {
            if (si + 2 >= src.len) return null;
            const hi = fromHex(src[si + 1]) orelse return null;
            const lo = fromHex(src[si + 2]) orelse return null;
            dst[di] = hi * 16 + lo;
            di += 1;
            si += 2;
        } else if (ch == '+') {
            dst[di] = ' ';
            di += 1;
        } else {
            dst[di] = ch;
            di += 1;
        }
    }
    return dst[0..di];
}

fn fromHex(ch: u8) ?u8 {
    return switch (ch) {
        '0'...'9' => ch - '0',
        'a'...'f' => ch - 'a' + 10,
        'A'...'F' => ch - 'A' + 10,
        else => null,
    };
}

// ---------------------------------------------------------------------------
// responses
// ---------------------------------------------------------------------------

pub fn reasonFor(status: u16) []const u8 {
    return switch (status) {
        200 => "OK",
        204 => "No Content",
        302 => "Found",
        304 => "Not Modified",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        413 => "Content Too Large",
        414 => "URI Too Long",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        501 => "Not Implemented",
        503 => "Service Unavailable",
        else => "Unknown",
    };
}

pub const ResponseError = error{ResponseTooLarge};

/// Minimal fixed-buffer HTTP response builder.
/// Fixed-buffer HTTP response builder. The caller supplies the buffer (a
/// per-connection static array); nothing is allocated and any overflow is an
/// error rather than a truncated reply.
pub const ResponseBuilder = struct {
    buf: []u8,
    used: usize = 0,
    status: u16,
    headers_done: bool = false,

    pub fn start(buf: []u8, status: u16) ResponseError!ResponseBuilder {
        var self = ResponseBuilder{ .buf = buf, .status = status };
        const line = std.fmt.bufPrint(self.buf, "HTTP/1.1 {d} {s}\r\n", .{ status, reasonFor(status) }) catch
            return error.ResponseTooLarge;
        self.used = line.len;
        return self;
    }

    pub fn header(self: *ResponseBuilder, name: []const u8, value: []const u8) ResponseError!void {
        if (self.headers_done) return error.ResponseTooLarge;
        if (name.len == 0) return error.ResponseTooLarge;
        for (value) |ch| {
            // Header injection guard: no CR/LF/NUL/control bytes can reach a
            // response header, whatever the source of the value.
            if (ch < 0x20 or ch == 0x7f) return error.ResponseTooLarge;
        }
        const room = self.buf[self.used..];
        const line = std.fmt.bufPrint(room, "{s}: {s}\r\n", .{ name, value }) catch
            return error.ResponseTooLarge;
        self.used += line.len;
    }

    pub fn headerInt(self: *ResponseBuilder, name: []const u8, value: u64) ResponseError!void {
        var tmp: [24]u8 = undefined;
        const s = std.fmt.bufPrint(&tmp, "{d}", .{value}) catch return error.ResponseTooLarge;
        try self.header(name, s);
    }

    /// Close the head with an explicit body length (use with `sendBody` later,
    /// for HEAD requests). A 204 has no body and, per RFC 9110 §8.6, no Content-Length.
    pub fn finishHead(self: *ResponseBuilder, body_len: usize) ResponseError![]const u8 {
        if (self.headers_done) return error.ResponseTooLarge;
        if (self.status == 204 and body_len != 0) return error.ResponseTooLarge;
        const room = self.buf[self.used..];
        const line = (if (self.status == 204)
            std.fmt.bufPrint(room, "\r\n", .{})
        else
            std.fmt.bufPrint(room, "Content-Length: {d}\r\n\r\n", .{body_len})) catch
            return error.ResponseTooLarge;
        self.used += line.len;
        self.headers_done = true;
        return self.buf[0..self.used];
    }

    /// Append the body after the head and return the full response.
    pub fn finish(self: *ResponseBuilder, body: []const u8) ResponseError![]const u8 {
        _ = try self.finishHead(body.len);
        if (self.used + body.len > self.buf.len) return error.ResponseTooLarge;
        @memcpy(self.buf[self.used .. self.used + body.len], body);
        self.used += body.len;
        return self.buf[0..self.used];
    }
};

test "parse a minimal request" {
    const raw = "GET /status HTTP/1.1\r\nHost: goheishamon.local\r\nCookie: ghm_session=deadbeef\r\n\r\n";
    const req = try parseHead(raw, "");
    try std.testing.expectEqual(Method.get, req.method);
    try std.testing.expectEqualStrings("/status", req.path);
    try std.testing.expectEqualStrings("goheishamon.local", req.host().?);
    try std.testing.expectEqualStrings("deadbeef", req.cookie("ghm_session").?);
    try std.testing.expectEqual(@as(?[]const u8, null), req.cookie("other"));
}

test "reject unsupported or malformed requests" {
    try std.testing.expectError(Error.UnsupportedVersion, parseHead("GET / HTTP/1.0\r\nHost: a\r\n\r\n", ""));
    try std.testing.expectError(Error.UnsupportedMethod, parseHead("TRACE / HTTP/1.1\r\nHost: a\r\n\r\n", ""));
    try std.testing.expectError(Error.BadRequest, parseHead("GET http://evil/ HTTP/1.1\r\nHost: a\r\n\r\n", ""));
    try std.testing.expectError(Error.BadRequest, parseHead("GET / HTTP/1.1\r\n\r\n", ""));
    try std.testing.expectError(Error.BadRequest, parseHead("GET / HTTP/1.1\nHost: a\n\n", ""));
    try std.testing.expectError(Error.BadRequest, parseHead("GET / HTTP/1.1\r\nHost: a\r\n", ""));
    try std.testing.expectError(Error.UnsupportedEncoding, parseHead("POST /x HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n", ""));
    try std.testing.expectError(Error.BadRequest, parseHead("GET /a/../b HTTP/1.1\r\nHost: a\r\n\r\n", ""));
    try std.testing.expectError(Error.BadRequest, parseHead("GET /a%2fb HTTP/1.1\r\nHost: a\r\n\r\n", ""));
    try std.testing.expectError(Error.BadRequest, parseHead("GET / HTTP/1.1\r\nHost: a\r\nX: b\x00c\r\n\r\n", ""));

    var big: [8192]u8 = undefined;
    const head = "GET / HTTP/1.1\r\nHost: a\r\n";
    @memcpy(big[0..head.len], head);
    var i: usize = head.len;
    var n: usize = 0;
    while (n < app.max_headers + 1) : (n += 1) {
        const l = std.fmt.bufPrint(big[i..], "X-A{d}: 1\r\n", .{n}) catch break;
        i += l.len;
    }
    const tail = "\r\n";
    @memcpy(big[i .. i + tail.len], tail);
    try std.testing.expectError(Error.TooLarge, parseHead(big[0 .. i + tail.len], ""));
}

test "duplicate security-relevant headers rejected" {
    try std.testing.expectError(Error.DuplicateHeader, parseHead("GET / HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n", ""));
    try std.testing.expectError(Error.DuplicateHeader, parseHead(
        "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 1\r\nContent-Length: 1\r\n\r\nx",
        "",
    ));
}

test "content length bounds" {
    const raw = "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 4\r\n\r\n";
    const req = try parseHead(raw, "abcd");
    try std.testing.expectEqual(@as(usize, 4), req.content_length);
    try std.testing.expectError(Error.BadRequest, parseHead("POST / HTTP/1.1\r\nHost: a\r\nContent-Length: x\r\n\r\n", ""));
    try std.testing.expectError(Error.BadRequest, parseHead("POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 999999999\r\n\r\n", ""));
    try std.testing.expectError(Error.BadRequest, parseHead("POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 007\r\n\r\n", ""));
}

test "form parsing decodes and bounds" {
    var fields: [app.max_fields]QueryField = undefined;
    var buf: [1024]u8 = undefined;
    var sink = FieldSink.init(&buf);
    const got = sink.decodeAll(&fields, "a=1&b=hello%20world&c=&plus=1+2");
    try std.testing.expectEqual(@as(usize, 4), got.len);
    try std.testing.expectEqualStrings("a", got[0].name);
    try std.testing.expectEqualStrings("hello world", got[1].value);
    try std.testing.expectEqualStrings("", got[2].value);
    try std.testing.expectEqualStrings("1 2", got[3].value);

    var many: [4]QueryField = undefined;
    var buf2: [1024]u8 = undefined;
    var sink2 = FieldSink.init(&buf2);
    const got2 = sink2.decodeAll(&many, "a=1&b=2&c=3&d=4&e=5&f=6");
    try std.testing.expect(got2.len <= many.len);

    var sink_buf: [64]u8 = undefined;
    var sink_big = FieldSink.init(&sink_buf);
    var out: [4]QueryField = undefined;
    const r = sink_big.decodeAll(&out, "x=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa&y=1");
    try std.testing.expectEqual(@as(usize, 0), r.len);

    var sink2_buf: [128]u8 = undefined;
    var sink_ok = FieldSink.init(&sink2_buf);
    const r2 = sink_ok.decodeAll(&out, "x=ab%20cd&y=1");
    try std.testing.expectEqual(@as(usize, 2), r2.len);
    try std.testing.expectEqualStrings("ab cd", r2[0].value);
}

// The documented worst case for a form body: an MQTT apply that moves all three
// certificate files at once alongside its ordinary fields. If this stops fitting, the
// request fails as field-too-large and an operator cannot install a client certificate
// at all, so the bound is asserted here instead of trusted from arithmetic in a comment.
test "three maximum-size uploads fit the field buffer" {
    var fields: [app.max_fields]QueryField = undefined;
    var buf: [app.max_field_storage]u8 = undefined;
    var sink = FieldSink.init(&buf);
    // Exactly max_pem_field_bytes long: 28 + body + 29.
    const pem = "-----BEGIN CERTIFICATE-----\n" ++
        ("A" ** (app.max_pem_field_bytes - 57)) ++ "\n-----END CERTIFICATE-----\n";
    const body = "ca_pem=" ++ pem ++ "&cert_pem=" ++ pem ++ "&key_pem=" ++ pem ++
        "&host=192.168.1.9&port=8883&tls=true&readonly=false";
    const got = sink.decodeAll(&fields, body);
    try std.testing.expectEqual(@as(usize, 0), sink.dropped);
    try std.testing.expectEqual(@as(usize, 7), got.len);
    try std.testing.expectEqualStrings("192.168.1.9", got[3].value);
    try std.testing.expectEqualStrings("false", got[6].value);
}

test "an over-long field value is counted, never truncated" {
    var fields: [app.max_fields]QueryField = undefined;
    var buf: [app.max_field_storage]u8 = undefined;
    var sink = FieldSink.init(&buf);
    const huge = "x=" ++ ("a" ** (app.max_field_value + 1)) ++ "&y=1";
    const got = sink.decodeAll(&fields, huge);
    try std.testing.expectEqual(@as(usize, 0), got.len);
    try std.testing.expectEqual(@as(usize, 1), sink.dropped);
}

test "urlDecode strictness" {
    var buf: [16]u8 = undefined;
    try std.testing.expectEqualStrings("a b", urlDecode(&buf, "a%20b").?);
    try std.testing.expectEqualStrings("a b", urlDecode(&buf, "a+b").?);
    try std.testing.expectEqual(@as(?[]const u8, null), urlDecode(&buf, "a%2"));
    try std.testing.expectEqual(@as(?[]const u8, null), urlDecode(&buf, "a%zz"));
    try std.testing.expectEqual(@as(?[]const u8, null), urlDecode(buf[0..2], "abcdef"));
}

test "cookie parsing" {
    try std.testing.expectEqualStrings("v", findCookie("a=1; b=v; c=3", "b").?);
    try std.testing.expectEqual(@as(?[]const u8, null), findCookie("ab=1", "b"));
    try std.testing.expectEqual(@as(?[]const u8, null), findCookie("b=", "b"));
}

test "response builder refuses injection and overflow" {
    var buf: [256]u8 = undefined;
    var r = try ResponseBuilder.start(&buf, 401);
    try r.header("X-Reason", "invalid-credentials");
    const msg = try r.finish("{}\n");
    try std.testing.expect(std.mem.startsWith(u8, msg, "HTTP/1.1 401 Unauthorized\r\n"));
    try std.testing.expect(std.mem.indexOf(u8, msg, "Content-Length: 3\r\n\r\n{}\n") != null);

    var buf2: [64]u8 = undefined;
    var r2 = try ResponseBuilder.start(&buf2, 200);
    try std.testing.expectError(error.ResponseTooLarge, r2.header("X", "evil\r\nInjected: yes"));

    var r3 = try ResponseBuilder.start(&buf2, 200);
    try std.testing.expectError(error.ResponseTooLarge, r3.finish("xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"));

    // A 204 ends at its blank line: no Content-Length, and no body to carry.
    var r4 = try ResponseBuilder.start(&buf, 204);
    try r4.header("X", "y");
    try std.testing.expectEqualStrings("HTTP/1.1 204 No Content\r\nX: y\r\n\r\n", try r4.finish(""));
    var r5 = try ResponseBuilder.start(&buf, 204);
    try std.testing.expectError(error.ResponseTooLarge, r5.finish("x"));
}
