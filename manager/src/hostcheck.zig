//! Strict Host / Origin validation.
//!
//! This is the DNS-rebinding defence required by docs/device-management.md:
//! the manager accepts only names it knows it is addressed by, or a literal
//! IPv4 address (LAN and VPN clients often have no DNS). Any attacker-chosen
//! hostname is rejected, so a rebinding attempt cannot reach a mutation.
//!
//! If an Origin header is present it must be exactly the same https origin as
//! the validated Host, with the default port normalised away.

const std = @import("std");
const app = @import("app.zig");
const sys = @import("sys.zig");

pub const Verdict = enum {
    ok,
    host_missing,
    host_too_long,
    host_invalid,
    host_not_allowed,
    origin_invalid,
    origin_not_allowed,
};

pub const Policy = struct {
    /// Primary hostname from configuration (no trailing dot, lowercase).
    hostname: []const u8,
    /// Additional exact names, e.g. the mDNS name.
    aliases: []const []const u8 = &app.default_host_aliases,

    pub fn checkHost(self: Policy, host: []const u8) Verdict {
        if (host.len == 0) return .host_missing;
        if (host.len > app.max_host_bytes) return .host_too_long;
        for (host) |ch| {
            if (ch == '@' or ch == '/' or ch == '\\' or ch == ' ' or ch == '%') return .host_invalid;
        }
        const name = sys.stripPort(host) orelse return .host_invalid;
        if (name.len == 0) return .host_invalid;

        if (sys.isIpv4Literal(host)) return .ok;

        if (equalsIgnoreCase(name, self.hostname)) return .ok;
        for (self.aliases) |a| {
            if (equalsIgnoreCase(name, a)) return .ok;
        }
        // <hostname>.local is always allowed for the configured hostname so a
        // single setting covers mDNS use.
        var buf: [256]u8 = undefined;
        const suffixed = std.fmt.bufPrint(&buf, "{s}.local", .{self.hostname}) catch return .host_invalid;
        if (equalsIgnoreCase(name, suffixed)) return .ok;
        return .host_not_allowed;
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

const policy = Policy{ .hostname = "goheishamon" };

test "allowed hosts" {
    try std.testing.expectEqual(Verdict.ok, policy.checkHost("goheishamon"));
    try std.testing.expectEqual(Verdict.ok, policy.checkHost("goheishamon:8443"));
    try std.testing.expectEqual(Verdict.ok, policy.checkHost("GoHeishaMon.Local"));
    try std.testing.expectEqual(Verdict.ok, policy.checkHost("gh.local"));
    try std.testing.expectEqual(Verdict.ok, policy.checkHost("192.168.1.50"));
    try std.testing.expectEqual(Verdict.ok, policy.checkHost("192.168.1.50:8443"));
}

test "rejected hosts" {
    try std.testing.expectEqual(Verdict.host_missing, policy.checkHost(""));
    try std.testing.expectEqual(Verdict.host_not_allowed, policy.checkHost("attacker.example"));
    try std.testing.expectEqual(Verdict.host_not_allowed, policy.checkHost("goheishamon.attacker.example"));
    try std.testing.expectEqual(Verdict.host_not_allowed, policy.checkHost("evil-goheishamon.local"));
    try std.testing.expectEqual(Verdict.host_invalid, policy.checkHost("goheishamon@evil.example"));
    try std.testing.expectEqual(Verdict.host_invalid, policy.checkHost("goheishamon/evil"));
    try std.testing.expectEqual(Verdict.host_invalid, policy.checkHost(":8443"));
    // 999.1.1.1 is not a literal, and must not slip through as a name.
    try std.testing.expectEqual(Verdict.host_not_allowed, policy.checkHost("999.1.1.1"));
    var long: [app.max_host_bytes + 1]u8 = undefined;
    @memset(&long, 'a');
    try std.testing.expectEqual(Verdict.host_too_long, policy.checkHost(&long));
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
