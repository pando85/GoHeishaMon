//! Host / Origin validation.
//!
//! Host: the manager answers on any name it is reached by. It used to accept only
//! its configured hostname, two mDNS aliases and IPv4 literals (a DNS-rebinding
//! defence), but devices are reached by whatever address the LAN, a VPN or a
//! router's DNS hands out, and refusing every name not configured on the device
//! made the console unreachable or slow to reach in exactly those setups. The owner
//! chose access over that defence. What a rebinding page could still do is limited
//! by the rest of the stack: the session cookie is SameSite=Strict and HttpOnly and
//! is only ever set for the name the operator logged in on, every mutation needs the
//! X-GHM-CSRF token from that session, and the certificate is self-signed, so a
//! browser warns before it talks to the device under any name.
//!
//! The Host value must still be well-formed: present, bounded, no userinfo, path,
//! escape or control characters, and a valid port if one is given. It is echoed
//! into same-origin checks, so it has to be a plain authority.
//!
//! If an Origin header is present it must be exactly the same https origin as the
//! request's own Host, with the default port normalised away. That check does not
//! depend on any configured name.

const std = @import("std");
const app = @import("app.zig");
const sys = @import("sys.zig");

pub const Verdict = enum {
    ok,
    host_missing,
    host_too_long,
    host_invalid,
    origin_invalid,
    origin_not_allowed,
};

pub const Policy = struct {
    pub fn checkHost(host: []const u8) Verdict {
        if (host.len == 0) return .host_missing;
        if (host.len > app.max_host_bytes) return .host_too_long;
        for (host) |ch| {
            if (ch <= ' ' or ch >= 0x7f) return .host_invalid;
            if (ch == '@' or ch == '/' or ch == '\\' or ch == '%' or ch == '?' or ch == '#') return .host_invalid;
        }
        const name = sys.stripPort(host) orelse return .host_invalid;
        if (name.len == 0) return .host_invalid;
        return .ok;
    }

    /// `origin` is the raw Origin header value; `host` the validated Host value.
    pub fn checkOrigin(origin: []const u8, host: []const u8) Verdict {
        const scheme = "https://";
        if (!std.mem.startsWith(u8, origin, scheme)) return .origin_not_allowed;
        const rest = origin[scheme.len..];
        if (rest.len == 0) return .origin_invalid;
        // An origin carries no path; anything after '/' or '?' is out of policy.
        if (std.mem.indexOfAny(u8, rest, "/?#") != null) return .origin_invalid;
        for (rest) |ch| {
            if (ch == '@' or ch == '\\') return .origin_invalid;
        }
        const origin_name = normalizeAuthority(rest) orelse return .origin_invalid;
        const host_name = normalizeAuthority(sys.stripPort(host) orelse return .origin_invalid) orelse return .origin_invalid;

        // Ports: compare the numeric port if either side states one.
        const op = portOf(rest);
        const hp = portOf(host);
        if (op != null or hp != null) {
            const a = op orelse 443;
            const b = hp orelse 443;
            if (a != b) return .origin_not_allowed;
        }
        return if (equalsIgnoreCase(origin_name, host_name)) Verdict.ok else .origin_not_allowed;
    }
};

fn normalizeAuthority(text: []const u8) ?[]const u8 {
    const name = sys.stripPort(text) orelse return null;
    if (name.len == 0) return null;
    return name;
}

fn portOf(text: []const u8) ?u16 {
    const i = std.mem.indexOfScalar(u8, text, ':') orelse return null;
    return ct_port(text[i + 1 ..]);
}

fn ct_port(text: []const u8) ?u16 {
    if (text.len == 0 or text.len > 5) return null;
    var v: u32 = 0;
    for (text) |ch| {
        if (ch < '0' or ch > '9') return null;
        v = v * 10 + (ch - '0');
        if (v > 65535) return null;
    }
    return @intCast(v);
}

fn equalsIgnoreCase(a: []const u8, b: []const u8) bool {
    if (a.len != b.len) return false;
    for (a, b) |x, y| {
        if (std.ascii.toLower(x) != std.ascii.toLower(y)) return false;
    }
    return true;
}

test "any well-formed host is accepted" {
    const ok = [_][]const u8{
        "goheishamon",         "goheishamon:8443",  "GoHeishaMon.Local",
        "gh.local",            "192.168.1.50",      "192.168.1.50:8443",
        "attacker.example",    "heatpump.lan:8443", "999.1.1.1",
        "my-router.fritz.box",
    };
    for (ok) |h| try std.testing.expectEqual(Verdict.ok, Policy.checkHost(h));
}

test "malformed hosts are still refused" {
    try std.testing.expectEqual(Verdict.host_missing, Policy.checkHost(""));
    try std.testing.expectEqual(Verdict.host_invalid, Policy.checkHost("goheishamon@evil.example"));
    try std.testing.expectEqual(Verdict.host_invalid, Policy.checkHost("goheishamon/evil"));
    try std.testing.expectEqual(Verdict.host_invalid, Policy.checkHost("a b"));
    try std.testing.expectEqual(Verdict.host_invalid, Policy.checkHost("a%2f"));
    try std.testing.expectEqual(Verdict.host_invalid, Policy.checkHost("a\tb"));
    try std.testing.expectEqual(Verdict.host_invalid, Policy.checkHost(":8443"));
    var long: [app.max_host_bytes + 1]u8 = undefined;
    @memset(&long, 'a');
    try std.testing.expectEqual(Verdict.host_too_long, Policy.checkHost(&long));
}

test "origin must be same-origin https" {
    try std.testing.expectEqual(Verdict.ok, Policy.checkOrigin("https://goheishamon.local:8443", "goheishamon.local:8443"));
    try std.testing.expectEqual(Verdict.ok, Policy.checkOrigin("https://goheishamon.local", "goheishamon.local"));
    // default port normalisation
    try std.testing.expectEqual(Verdict.ok, Policy.checkOrigin("https://goheishamon.local:443", "goheishamon.local"));
    try std.testing.expectEqual(Verdict.origin_not_allowed, Policy.checkOrigin("http://goheishamon.local", "goheishamon.local"));
    try std.testing.expectEqual(Verdict.origin_not_allowed, Policy.checkOrigin("https://evil.example", "goheishamon.local"));
    try std.testing.expectEqual(Verdict.origin_not_allowed, Policy.checkOrigin("https://goheishamon.local:9999", "goheishamon.local"));
    try std.testing.expectEqual(Verdict.origin_invalid, Policy.checkOrigin("https://", "goheishamon.local"));
    try std.testing.expectEqual(Verdict.origin_invalid, Policy.checkOrigin("https://goheishamon.local/path", "goheishamon.local"));
    // "null" is a real origin token but never this device's: not allowed, and
    // the distinction from a malformed value only matters for the log message.
    try std.testing.expectEqual(Verdict.origin_not_allowed, Policy.checkOrigin("null", "goheishamon.local"));
}
