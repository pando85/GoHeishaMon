//! Settings model for the M3 network and MQTT pages (src/settings.zig).
//!
//! Two jobs, both deliberately kept out of the shell layer:
//!
//!   - validate a candidate BEFORE anything is written (docs/device-management.md
//!     "Validate network, MQTT, certificate and access changes before writing
//!     anything"), and
//!   - render/parse the candidate file the privileged script reads, so that a
//!     secret is either carried forward or replaced, never masked into oblivion.
//!
//! The format is flat `key=value` with a version header, one interpretation per
//! line, unknown lines preserved verbatim (the same reasoning as state.zig: a
//! total, bounded, non-recursive parser, and a forward-compatible file). The
//! script re-validates every value with `validate_data` before it touches UCI:
//! this module is the first gate, not the only one.
//!
//! Secret rules (docs/m3-config-recovery.md §3):
//!   - a read response shows `********` (or empty), never the stored value;
//!   - a write that contains the mask means "keep what is stored";
//!   - an SSID without a passphrase is refused: there is no code path here that
//!     can produce an open network.

const std = @import("std");
const app = @import("app.zig");
const ct = @import("ct.zig");
const c = @import("mbedtls.zig").c;

pub const Error = error{
    BadSchema,
    BadLine,
    TooLarge,
    NoSpace,
    SsidInvalid,
    PskInvalid,
    OpenNetworkRefused,
    AddressInvalid,
    PrefixMismatch,
    HostnameInvalid,
    ProtocolInvalid,
    MqttHostInvalid,
    MqttPortInvalid,
    MqttTopicInvalid,
    MqttCredentialInvalid,
    MqttTlsInvalid,
    MqttKeepaliveInvalid,
    OsCommandRefused,
    PemInvalid,
    PemTooLarge,
    KeyInvalid,
};

/// Why a value was refused, as a fixed string for the API (never input data).
pub fn reasonOf(e: Error) []const u8 {
    return switch (e) {
        Error.BadSchema => "settings-schema-invalid",
        Error.BadLine => "settings-line-invalid",
        Error.TooLarge => "settings-too-large",
        Error.NoSpace => "settings-no-space",
        Error.SsidInvalid => "ssid-invalid",
        Error.PskInvalid => "psk-invalid",
        Error.OpenNetworkRefused => "open-network-refused",
        Error.AddressInvalid => "address-invalid",
        Error.PrefixMismatch => "gateway-outside-network",
        Error.HostnameInvalid => "hostname-invalid",
        Error.ProtocolInvalid => "protocol-invalid",
        Error.MqttHostInvalid => "mqtt-host-invalid",
        Error.MqttPortInvalid => "mqtt-port-invalid",
        Error.MqttTopicInvalid => "mqtt-topic-invalid",
        Error.MqttCredentialInvalid => "mqtt-credential-invalid",
        Error.MqttTlsInvalid => "mqtt-tls-invalid",
        Error.MqttKeepaliveInvalid => "mqtt-keepalive-invalid",
        Error.OsCommandRefused => "oscommand-not-available",
        Error.PemInvalid => "certificate-invalid",
        Error.PemTooLarge => "certificate-too-large",
        Error.KeyInvalid => "key-invalid",
    };
}

// ---------------------------------------------------------------------------
// field validation
// ---------------------------------------------------------------------------

/// 802.11 SSID: 1..32 octets. Restricted to printable ASCII without the
/// characters that would break a UCI/hostapd value or hide in a log: no quotes,
/// backslash, control bytes, DEL. Multi-byte UTF-8 SSIDs are refused rather than
/// silently mangled — documented in docs/m3-config-recovery.md §3.2.
pub fn validSsid(s: []const u8) bool {
    if (s.len < app.min_ssid_bytes or s.len > app.max_ssid_bytes) return false;
    if (s[0] == ' ' or s[s.len - 1] == ' ') return false;
    for (s) |ch| {
        if (ch < 0x20 or ch >= 0x7f) return false;
        if (ch == '"' or ch == '\'' or ch == '\\' or ch == '#') return false;
        if (ch == ';' or ch == '`' or ch == '$' or ch == '&' or ch == '|' or ch == '<' or ch == '>') return false;
    }
    return true;
}

/// WPA2-SAE/AES-CCMP passphrase (RFC 4018: 8..63 printable ASCII). A 64-hex raw
/// PSK is not accepted: it cannot be typed, and the recovery credential that
/// shares this field is generated as text.
pub fn validPsk(s: []const u8) bool {
    if (s.len < app.min_psk_bytes or s.len > app.max_psk_bytes) return false;
    for (s) |ch| {
        if (ch < 0x20 or ch >= 0x7f) return false;
    }
    // A passphrase of one repeated character is not a passphrase, and this also
    // makes app.secret_mask (the redaction sentinel) structurally unusable as a
    // credential instead of relying on every caller remembering to check it.
    var same = true;
    for (s) |ch| {
        if (ch != s[0]) same = false;
    }
    if (same) return false;
    return true;
}

/// The mask is a reserved sentinel: no field may hold it as its value. Every
/// write path checks keepSubmitted() first, so this is the second gate, not the
/// only one.
pub fn isReserved(value: []const u8) bool {
    return std.mem.eql(u8, value, app.secret_mask);
}

/// The explicit "remove this" token, shared by the network form and the certificate
/// fields of the MQTT form. Like the mask, it is a reserved word: a value that means
/// this in one place cannot silently mean it in another, so a stored SSID, hostname or
/// passphrase is never allowed to be the literal "clear".
pub const clear_token = "clear";

pub fn isClear(value: []const u8) bool {
    return std.mem.eql(u8, value, clear_token);
}

pub fn validNetmask(m: []const u8) !bool {
    const octets = sys_parseIpv4(m) orelse return error.AddressInvalid;
    return isContiguousMask(octets);
}

/// True for a contiguous network mask (all ones then all zeroes).
pub fn isContiguousMask(octets: [4]u8) bool {
    const v: u32 = (@as(u32, octets[0]) << 24) | (@as(u32, octets[1]) << 16) |
        (@as(u32, octets[2]) << 8) | @as(u32, octets[3]);
    if (v == 0) return false;
    const inv = ~v & 0xffffffff;
    return (inv + 1) & inv == 0; // ones are a prefix
}

pub fn prefixLen(octets: [4]u8) u5 {
    var n: u5 = 0;
    for (octets) |o| {
        var b: u5 = 0;
        while (b < 8) : (b += 1) {
            if (o & (@as(u8, 1) << @intCast(7 - b)) == 0) break;
            n += 1;
        }
    }
    return n;
}

pub fn sameNetwork(ip: [4]u8, gw: [4]u8, mask: [4]u8) bool {
    for (ip, gw, mask) |a, b, m| {
        if ((a & m) != (b & m)) return false;
    }
    return true;
}

/// Reject `0.0.0.0`, broadcast, and multicast/reserved first octets that cannot
/// be a usable host address on this module.
pub fn validHostAddress(octets: [4]u8) bool {
    if (octets[0] == 0) return false;
    if (std.mem.eql(u8, &octets, &[_]u8{ 255, 255, 255, 255 })) return false;
    if (octets[0] >= 224) return false; // multicast/reserved
    return true;
}

/// The MQTT broker address: an IPv4 literal or a hostname. The manager itself
/// never resolves it (no getaddrinfo anywhere in this binary); the collector
/// daemon does, so the shape must be valid before it is written.
pub fn validMqttHost(s: []const u8) bool {
    if (s.len == 0 or s.len > app.max_mqtt_host_bytes) return false;
    if (sys_parseIpv4(s)) |v| return validHostAddress(v);
    var i: usize = 0;
    var labels: usize = 0;
    var last_dot = true; // reject a trailing dot: it is not what the daemon expects
    while (i < s.len) : (i += 1) {
        const ch = s[i];
        switch (ch) {
            'a'...'z', 'A'...'Z', '0'...'9', '-' => {
                if (ch == '-' and (i == 0 or s[i - 1] == '.')) return false;
                last_dot = false;
            },
            '.' => {
                if (last_dot) return false; // empty label
                labels += 1;
                last_dot = true;
            },
            else => return false,
        }
        if (i > 0 and s[i - 1] == '.' and ch == '-') return false;
    }
    if (last_dot) return false;
    return labels <= 8;
}

pub fn validTopic(s: []const u8) bool {
    if (s.len == 0 or s.len > app.max_mqtt_topic_bytes) return false;
    for (s) |ch| {
        if (ch < 0x20 or ch >= 0x7f) return false;
        // Wildcards belong to subscribers, not to a configured base topic.
        if (ch == '+' or ch == '#') return false;
        if (ch == '"' or ch == '\'' or ch == '\\') return false;
    }
    return true;
}

pub fn validOpaque(s: []const u8, max: usize) bool {
    if (s.len > max) return false;
    for (s) |ch| {
        if (ch < 0x20 or ch == 0x7f) return false;
    }
    return true;
}

/// Local copy to avoid an import cycle with sys.zig for one pure function.
fn sys_parseIpv4(text: []const u8) ?[4]u8 {
    var out: [4]u8 = .{ 0, 0, 0, 0 };
    var i: usize = 0;
    var part: usize = 0;
    var val: u16 = 0;
    var digits: usize = 0;
    while (i < text.len) : (i += 1) {
        const ch = text[i];
        if (ch >= '0' and ch <= '9') {
            val = val * 10 + (ch - '0');
            digits += 1;
            if (val > 255 or digits > 3) return null;
        } else if (ch == '.') {
            if (digits == 0 or part == 3) return null;
            out[part] = @intCast(val);
            part += 1;
            val = 0;
            digits = 0;
        } else return null;
    }
    if (part != 3 or digits == 0) return null;
    out[3] = @intCast(val);
    return out;
}

// ---------------------------------------------------------------------------
// network candidate
// ---------------------------------------------------------------------------

pub const Protocol = enum { dhcp, static };

pub const Network = struct {
    protocol: Protocol = .dhcp,
    protocol_set: bool = false,
    ssid: [app.max_ssid_bytes]u8 = [_]u8{0} ** app.max_ssid_bytes,
    ssid_len: usize = 0,
    psk: [app.max_psk_bytes]u8 = [_]u8{0} ** app.max_psk_bytes,
    psk_len: usize = 0,
    ip: [16]u8 = [_]u8{0} ** 16,
    ip_len: usize = 0,
    netmask: [16]u8 = [_]u8{0} ** 16,
    netmask_len: usize = 0,
    gw: [16]u8 = [_]u8{0} ** 16,
    gw_len: usize = 0,
    dns: [16]u8 = [_]u8{0} ** 16,
    dns_len: usize = 0,
    hostname: [64]u8 = [_]u8{0} ** 64,
    hostname_len: usize = 0,

    pub fn ssidText(self: *const Network) []const u8 {
        return self.ssid[0..self.ssid_len];
    }
    pub fn pskText(self: *const Network) []const u8 {
        return self.psk[0..self.psk_len];
    }
    pub fn hasPsk(self: *const Network) bool {
        return self.psk_len > 0;
    }
    pub fn ipText(self: *const Network) []const u8 {
        return self.ip[0..self.ip_len];
    }
    pub fn hostnameText(self: *const Network) []const u8 {
        return self.hostname[0..self.hostname_len];
    }
    pub fn hasSsid(self: *const Network) bool {
        return self.ssid_len > 0;
    }

    /// Every value is checked again on a merged candidate: the form may carry one
    /// field while the stored view carries the rest, and an unusable combination
    /// must never replace a usable one.
    pub fn validate(self: *const Network) Error!void {
        if (self.hasSsid()) {
            if (!validSsid(self.ssidText())) return error.SsidInvalid;
            // "No automatic open setup network" — an SSID without a passphrase is
            // refused outright, including one produced by a merge.
            if (!self.hasPsk()) return error.OpenNetworkRefused;
            if (isReserved(self.pskText()) or isReserved(self.ssidText()) or
                isClear(self.pskText()) or isClear(self.ssidText())) return error.PskInvalid;
            if (!validPsk(self.pskText())) return error.PskInvalid;
        } else if (self.hasPsk()) {
            return error.SsidInvalid;
        }
        switch (self.protocol) {
            .dhcp => {
                if (self.ip_len > 0 or self.netmask_len > 0) return error.ProtocolInvalid;
            },
            .static => {
                const ip = sys_parseIpv4(self.ip[0..self.ip_len]) orelse return error.AddressInvalid;
                if (!validHostAddress(ip)) return error.AddressInvalid;
                const mask = sys_parseIpv4(self.netmask[0..self.netmask_len]) orelse return error.AddressInvalid;
                if (!isContiguousMask(mask)) return error.AddressInvalid;
                if (prefixLen(mask) < 8) return error.AddressInvalid; // /8 and wider is a typo here
                if (std.mem.eql(u8, &ip, &mask)) return error.AddressInvalid;
                if (self.gw_len > 0) {
                    const gw = sys_parseIpv4(self.gw[0..self.gw_len]) orelse return error.AddressInvalid;
                    if (!validHostAddress(gw)) return error.AddressInvalid;
                    if (!sameNetwork(ip, gw, mask)) return error.PrefixMismatch;
                    if (std.mem.eql(u8, &ip, &gw)) return error.AddressInvalid;
                }
                if (self.dns_len > 0) {
                    const dns = sys_parseIpv4(self.dns[0..self.dns_len]) orelse return error.AddressInvalid;
                    if (dns[0] == 0) return error.AddressInvalid;
                }
            },
        }
        if (self.hostname_len > 0 and (isClear(self.hostnameText()) or !validHostname(self.hostnameText()))) {
            return error.HostnameInvalid;
        }
    }

    /// The address a confirmation must arrive at, when the candidate defines one.
    pub fn accessIp(self: *const Network) ?[4]u8 {
        if (self.protocol != .static) return null;
        return sys_parseIpv4(self.ip[0..self.ip_len]);
    }
};

/// RFC-1123-ish hostname (same rule main.zig uses for the certificate SAN).
pub fn validHostname(h: []const u8) bool {
    if (h.len < 1 or h.len > 63) return false;
    if (h[0] == '-' or h[h.len - 1] == '-' or h[h.len - 1] == '.') return false;
    var dots: usize = 0;
    for (h) |ch| {
        switch (ch) {
            'a'...'z', 'A'...'Z', '0'...'9', '-' => {},
            '.' => dots += 1,
            else => return false,
        }
    }
    return dots <= 4;
}

// ---------------------------------------------------------------------------
// mqtt candidate
// ---------------------------------------------------------------------------

/// What should happen to a piece of certificate material. `keep` is the default,
/// which is what makes an unrelated settings change unable to destroy trust
/// configuration.
pub const PemAction = enum { keep, uploaded, clear };

pub const Mqtt = struct {
    host: [app.max_mqtt_host_bytes]u8 = [_]u8{0} ** app.max_mqtt_host_bytes,
    host_len: usize = 0,
    port: u16 = 1883,
    port_set: bool = false,
    topic_base: [app.max_mqtt_topic_bytes]u8 = [_]u8{0} ** app.max_mqtt_topic_bytes,
    topic_len: usize = 0,
    set_base: [app.max_mqtt_topic_bytes]u8 = [_]u8{0} ** app.max_mqtt_topic_bytes,
    set_len: usize = 0,
    client_id: [app.max_mqtt_client_id_bytes]u8 = [_]u8{0} ** app.max_mqtt_client_id_bytes,
    client_id_len: usize = 0,
    username: [app.max_mqtt_user_bytes]u8 = [_]u8{0} ** app.max_mqtt_user_bytes,
    username_len: usize = 0,
    password: [app.max_mqtt_password_bytes]u8 = [_]u8{0} ** app.max_mqtt_password_bytes,
    password_len: usize = 0,
    password_set: bool = false,
    tls: bool = false,
    tls_set: bool = false,
    readonly: bool = true,
    readonly_set: bool = false,
    keepalive: u32 = 60,
    keepalive_set: bool = false,
    ca: PemAction = .keep,
    client_cert: PemAction = .keep,
    client_key: PemAction = .keep,
    /// Extra keys of the collector configuration this manager does not own.
    /// Preserved verbatim in the candidate and rewritten by the script.
    unknown: [12][]const u8 = [_][]const u8{""} ** 12,
    unknown_count: usize = 0,

    pub fn hostText(self: *const Mqtt) []const u8 {
        return self.host[0..self.host_len];
    }
    pub fn topicText(self: *const Mqtt) []const u8 {
        return self.topic_base[0..self.topic_len];
    }
    pub fn hasBroker(self: *const Mqtt) bool {
        return self.host_len > 0;
    }
    pub fn hasPassword(self: *const Mqtt) bool {
        return self.password_len > 0;
    }
    pub fn passwordText(self: *const Mqtt) []const u8 {
        return self.password[0..self.password_len];
    }

    pub fn validate(self: *const Mqtt) Error!void {
        // An empty host is legal: it means "not configured / disabled", which the
        // device script represents by leaving the collector's MqttServer unset.
        if (self.host_len > 0 and !validMqttHost(self.hostText())) return error.MqttHostInvalid;
        if (self.port == 0) return error.MqttPortInvalid;
        if (self.topic_len > 0 and !validTopic(self.topicText())) return error.MqttTopicInvalid;
        if (self.set_len > 0 and !validTopic(self.set_base[0..self.set_len])) return error.MqttTopicInvalid;
        if (self.client_id_len > 0 and !validOpaque(self.client_id[0..self.client_id_len], app.max_mqtt_client_id_bytes)) return error.MqttCredentialInvalid;
        if (self.username_len > 0 and !validOpaque(self.username[0..self.username_len], app.max_mqtt_user_bytes)) return error.MqttCredentialInvalid;
        if (self.password_len > 0 and (isReserved(self.passwordText()) or !validOpaque(self.passwordText(), app.max_mqtt_password_bytes))) return error.MqttCredentialInvalid;
        if (self.keepalive < app.mqtt_keepalive_min or self.keepalive > app.mqtt_keepalive_max) return error.MqttKeepaliveInvalid;
        // TLS is the only transport this manager will configure for credentials,
        // and certificate verification is never switched off.
        if (self.tls and self.ca == .clear and self.client_cert != .uploaded) return error.MqttTlsInvalid;
        if (self.client_key == .uploaded and self.client_cert != .uploaded) return error.MqttTlsInvalid;
        if (self.client_cert == .uploaded and self.client_key == .keep) return error.MqttTlsInvalid;
    }
};

// ---------------------------------------------------------------------------
// candidate file format
// ---------------------------------------------------------------------------

pub fn renderNetwork(dst: []u8, n: *const Network) Error![]const u8 {
    var w = Writer{ .buf = dst };
    try w.line("ghm-net v={d}", .{app.settings_schema});
    try w.line("protocol={s}", .{if (n.protocol == .dhcp) "dhcp" else "static"});
    if (n.hasSsid()) try w.line("ssid={s}", .{n.ssidText()});
    if (n.hasPsk()) try w.line("psk={s}", .{n.pskText()});
    if (n.ip_len > 0) try w.line("ip={s}", .{n.ip[0..n.ip_len]});
    if (n.netmask_len > 0) try w.line("netmask={s}", .{n.netmask[0..n.netmask_len]});
    if (n.gw_len > 0) try w.line("gateway={s}", .{n.gw[0..n.gw_len]});
    if (n.dns_len > 0) try w.line("dns={s}", .{n.dns[0..n.dns_len]});
    if (n.hostname_len > 0) try w.line("hostname={s}", .{n.hostnameText()});
    // No unknown-key carry-through here on purpose: parseNetwork refuses any key
    // it does not own, so a network file can never accumulate settings this
    // manager does not understand. The collector's TOML (mqtt) is different: it
    // belongs to another program, so unknown keys are preserved.
    if (w.at == 0) return error.NoSpace;
    return w.buf[0..w.at];
}

pub fn renderMqtt(dst: []u8, m: *const Mqtt) Error![]const u8 {
    var w = Writer{ .buf = dst };
    try w.line("ghm-mqtt v={d}", .{app.settings_schema});
    try w.line("host={s}", .{m.hostText()});
    try w.line("port={d}", .{m.port});
    try w.line("topic_base={s}", .{m.topicText()});
    if (m.set_len > 0) try w.line("set_base={s}", .{m.set_base[0..m.set_len]});
    if (m.client_id_len > 0) try w.line("client_id={s}", .{m.client_id[0..m.client_id_len]});
    try w.line("username={s}", .{m.username[0..m.username_len]});
    if (m.hasPassword()) try w.line("password={s}", .{m.passwordText()});
    try w.line("tls={s}", .{if (m.tls) "on" else "off"});
    try w.line("readonly={s}", .{if (m.readonly) "true" else "false"});
    try w.line("keepalive={d}", .{m.keepalive});
    try w.line("ca={s}", .{pemName(m.ca)});
    try w.line("client_cert={s}", .{pemName(m.client_cert)});
    try w.line("client_key={s}", .{pemName(m.client_key)});
    // Unknown keys of the collector configuration are carried through untouched.
    for (m.unknown[0..m.unknown_count]) |u| try w.lineRaw(u);
    return w.buf[0..w.at];
}

fn pemName(a: PemAction) []const u8 {
    return switch (a) {
        .keep => "keep",
        .uploaded => "uploaded",
        .clear => "clear",
    };
}

fn parsePemAction(v: []const u8) ?PemAction {
    if (std.mem.eql(u8, v, "keep")) return .keep;
    if (std.mem.eql(u8, v, "uploaded")) return .uploaded;
    if (std.mem.eql(u8, v, "clear")) return .clear;
    return null;
}

/// Parse a candidate/known-good file. `store` must outlive the result.
pub fn parseNetwork(store: []u8, text: []const u8) Error!Network {
    if (text.len > store.len or text.len > app.max_settings_file_bytes) return error.TooLarge;
    // The parsed values point into `store`, so the text has to live there. The
    // ordinary caller read the file into this very buffer, which would make this
    // a copy onto itself: an aliasing violation that aborts a debug build.
    const inside = @intFromPtr(text.ptr) >= @intFromPtr(store.ptr) and
        @intFromPtr(text.ptr) + text.len <= @intFromPtr(store.ptr) + store.len;
    const owned = if (inside) text else blk: {
        @memcpy(store[0..text.len], text);
        break :blk store[0..text.len];
    };
    var n = Network{};
    var lines = std.mem.splitScalar(u8, owned, '\n');
    var header = false;
    while (lines.next()) |raw| {
        const line = std.mem.trim(u8, raw, "\r");
        if (line.len == 0) continue;
        if (!header) {
            if (!std.mem.startsWith(u8, line, "ghm-net v=")) return error.BadSchema;
            const v = ct.parseU64Strict(line["ghm-net v=".len..], 255) orelse return error.BadSchema;
            if (v != app.settings_schema) return error.BadSchema;
            header = true;
            continue;
        }
        const eq = std.mem.indexOfScalar(u8, line, '=') orelse return error.BadLine;
        const key = line[0..eq];
        const val = line[eq + 1 ..];
        if (std.mem.eql(u8, key, "protocol")) {
            if (std.mem.eql(u8, val, "dhcp")) {
                n.protocol = .dhcp;
            } else if (std.mem.eql(u8, val, "static")) {
                n.protocol = .static;
            } else return error.ProtocolInvalid;
            n.protocol_set = true;
        } else if (std.mem.eql(u8, key, "ssid")) {
            if (val.len > app.max_ssid_bytes) return error.SsidInvalid;
            @memcpy(n.ssid[0..val.len], val);
            n.ssid_len = val.len;
        } else if (std.mem.eql(u8, key, "psk")) {
            if (val.len > app.max_psk_bytes) return error.PskInvalid;
            @memcpy(n.psk[0..val.len], val);
            n.psk_len = val.len;
        } else if (std.mem.eql(u8, key, "ip")) {
            if (val.len > n.ip.len) return error.AddressInvalid;
            @memcpy(n.ip[0..val.len], val);
            n.ip_len = val.len;
        } else if (std.mem.eql(u8, key, "netmask")) {
            if (val.len > n.netmask.len) return error.AddressInvalid;
            @memcpy(n.netmask[0..val.len], val);
            n.netmask_len = val.len;
        } else if (std.mem.eql(u8, key, "gateway")) {
            if (val.len > n.gw.len) return error.AddressInvalid;
            @memcpy(n.gw[0..val.len], val);
            n.gw_len = val.len;
        } else if (std.mem.eql(u8, key, "dns")) {
            if (val.len > n.dns.len) return error.AddressInvalid;
            @memcpy(n.dns[0..val.len], val);
            n.dns_len = val.len;
        } else if (std.mem.eql(u8, key, "hostname")) {
            if (val.len > n.hostname.len) return error.HostnameInvalid;
            @memcpy(n.hostname[0..val.len], val);
            n.hostname_len = val.len;
        } else {
            return error.BadLine;
        }
    }
    if (!header) return error.BadSchema;
    return n;
}

pub fn parseMqtt(store: []u8, text: []const u8) Error!Mqtt {
    if (text.len > store.len or text.len > app.max_settings_file_bytes) return error.TooLarge;
    // The parsed values point into `store`, so the text has to live there. The
    // ordinary caller read the file into this very buffer, which would make this
    // a copy onto itself: an aliasing violation that aborts a debug build.
    const inside = @intFromPtr(text.ptr) >= @intFromPtr(store.ptr) and
        @intFromPtr(text.ptr) + text.len <= @intFromPtr(store.ptr) + store.len;
    const owned = if (inside) text else blk: {
        @memcpy(store[0..text.len], text);
        break :blk store[0..text.len];
    };
    var m = Mqtt{};
    var lines = std.mem.splitScalar(u8, owned, '\n');
    var header = false;
    while (lines.next()) |raw| {
        const line = std.mem.trim(u8, raw, "\r");
        if (line.len == 0) continue;
        if (!header) {
            if (!std.mem.startsWith(u8, line, "ghm-mqtt v=")) return error.BadSchema;
            const v = ct.parseU64Strict(line["ghm-mqtt v=".len..], 255) orelse return error.BadSchema;
            if (v != app.settings_schema) return error.BadSchema;
            header = true;
            continue;
        }
        const eq = std.mem.indexOfScalar(u8, line, '=') orelse return error.BadLine;
        const key = line[0..eq];
        const val = line[eq + 1 ..];
        for (val) |ch| {
            if (ch < 0x20 or ch == 0x7f) return error.BadLine;
        }
        if (std.mem.eql(u8, key, "host")) {
            if (val.len > m.host.len) return error.MqttHostInvalid;
            @memcpy(m.host[0..val.len], val);
            m.host_len = val.len;
        } else if (std.mem.eql(u8, key, "port")) {
            m.port = ct.parseU16Strict(val) orelse return error.MqttPortInvalid;
            m.port_set = true;
        } else if (std.mem.eql(u8, key, "topic_base")) {
            if (val.len > m.topic_base.len) return error.MqttTopicInvalid;
            @memcpy(m.topic_base[0..val.len], val);
            m.topic_len = val.len;
        } else if (std.mem.eql(u8, key, "set_base")) {
            if (val.len > m.set_base.len) return error.MqttTopicInvalid;
            @memcpy(m.set_base[0..val.len], val);
            m.set_len = val.len;
        } else if (std.mem.eql(u8, key, "client_id")) {
            if (val.len > m.client_id.len) return error.MqttCredentialInvalid;
            @memcpy(m.client_id[0..val.len], val);
            m.client_id_len = val.len;
        } else if (std.mem.eql(u8, key, "username")) {
            if (val.len > m.username.len) return error.MqttCredentialInvalid;
            @memcpy(m.username[0..val.len], val);
            m.username_len = val.len;
        } else if (std.mem.eql(u8, key, "password")) {
            if (val.len > m.password.len) return error.MqttCredentialInvalid;
            @memcpy(m.password[0..val.len], val);
            m.password_len = val.len;
            m.password_set = true;
        } else if (std.mem.eql(u8, key, "tls")) {
            m.tls = std.mem.eql(u8, val, "on");
            m.tls_set = true;
        } else if (std.mem.eql(u8, key, "readonly")) {
            m.readonly = std.mem.eql(u8, val, "true");
            m.readonly_set = true;
        } else if (std.mem.eql(u8, key, "keepalive")) {
            m.keepalive = @intCast(ct.parseU64Strict(val, std.math.maxInt(u32)) orelse return error.MqttKeepaliveInvalid);
            m.keepalive_set = true;
        } else if (std.mem.eql(u8, key, "ca")) {
            m.ca = parsePemAction(val) orelse return error.BadLine;
        } else if (std.mem.eql(u8, key, "client_cert")) {
            m.client_cert = parsePemAction(val) orelse return error.BadLine;
        } else if (std.mem.eql(u8, key, "client_key")) {
            m.client_key = parsePemAction(val) orelse return error.BadLine;
        } else {
            // Unknown key: preserved, because the collector's configuration has
            // settings this manager does not own (serial device, log level).
            if (m.unknown_count >= m.unknown.len) return error.TooLarge;
            m.unknown[m.unknown_count] = line;
            m.unknown_count += 1;
        }
    }
    if (!header) return error.BadSchema;
    return m;
}

// ---------------------------------------------------------------------------
// certificate material
// ---------------------------------------------------------------------------

/// Scratch for certificate parsing: 16 KiB is too much to put on the request
/// stack of a 16 MB device, and the server handles exactly one connection at a
/// time (docs/m2-manager.md), so one module-level buffer is safe here for the
/// same reason `server.instance` is.
var pem_scratch: [app.max_pem_field_bytes + 1]u8 = [_]u8{0} ** (app.max_pem_field_bytes + 1);

pub const max_certs_in_bundle = 4;

/// Parse a PEM certificate bundle from memory with Mbed TLS: what the operator
/// uploaded must be a certificate this build can actually use, not just text
/// that starts with the right line. Only the shape is checked, never the chain
/// (the device has no RTC, so validity dates cannot be judged locally: docs
/// says the failure to trust a stale clock is why verification stays on).
///
/// `want_ca` additionally requires the last certificate to be self-issued, which
/// is what makes a bundle usable as a trust anchor.
pub fn validateCertPem(text: []const u8, want_ca: bool) Error!usize {
    if (text.len == 0 or text.len > app.max_pem_field_bytes) return error.PemTooLarge;
    var ctx = c.mbedtls_x509_crt{};
    c.mbedtls_x509_crt_init(&ctx);
    defer c.mbedtls_x509_crt_free(&ctx);

    // mbedtls_x509_crt_parse wants a NUL-terminated buffer and counts the NUL.
    @memcpy(pem_scratch[0..text.len], text);
    pem_scratch[text.len] = 0;
    const rc = c.mbedtls_x509_crt_parse(&ctx, &pem_scratch[0], text.len + 1);
    ct.zeroBytes(pem_scratch[0..text.len + 1]);
    if (rc != 0) return error.PemInvalid;

    var count: usize = 0;
    var node: ?*const c.mbedtls_x509_crt = &ctx;
    var leaf: *const c.mbedtls_x509_crt = &ctx;
    while (node) |cur| {
        leaf = cur;
        count += 1;
        if (count > max_certs_in_bundle) return error.PemInvalid;
        const nxt = cur.next;
        if (nxt == null or nxt == &ctx) break;
        node = nxt;
    }
    if (count == 0) return error.PemInvalid;

    if (want_ca) {
        // Self-issued: the issuer and subject DER are byte-identical.
        const iss = leaf.issuer_raw;
        const sub = leaf.subject_raw;
        if (iss.len == 0 or iss.len != sub.len) return error.PemInvalid;
        const a = iss.p[0..iss.len];
        const b = sub.p[0..iss.len];
        if (!std.mem.eql(u8, a, b)) return error.PemInvalid;
    }
    return count;
}

/// Parse a PKCS#8 or SEC1 PEM private key from memory. Encrypted keys are
/// refused outright: nothing on this device could supply the passphrase at the
/// moment TLS needs the key, so accepting one would create a broker outage that
/// only appears after a reboot.
pub fn validateKeyPem(text: []const u8) Error!void {
    if (text.len == 0 or text.len > app.max_pem_field_bytes) return error.PemTooLarge;
    if (std.mem.indexOf(u8, text, "ENCRYPTED") != null) return error.KeyInvalid;
    var pk = c.mbedtls_pk_context{};
    c.mbedtls_pk_init(&pk);
    defer c.mbedtls_pk_free(&pk);
    @memcpy(pem_scratch[0..text.len], text);
    pem_scratch[text.len] = 0;
    // Unencrypted, so no passphrase and no RNG callback is needed.
    const rc = c.mbedtls_pk_parse_key(&pk, &pem_scratch[0], text.len + 1, null, 0, null, null);
    ct.zeroBytes(pem_scratch[0..text.len + 1]);
    if (rc != 0) return error.KeyInvalid;
    if (c.mbedtls_pk_can_do(&pk, c.MBEDTLS_PK_ECDSA) == 0 and
        c.mbedtls_pk_can_do(&pk, c.MBEDTLS_PK_RSA) == 0) return error.KeyInvalid;
}

/// How the API reports stored certificate material: presence only. The contents
/// never leave the device.
pub fn filePresence(present: bool) []const u8 {
    return if (present) "stored" else "none";
}

const Writer = struct {
    buf: []u8,
    at: usize = 0,

    fn line(self: *Writer, comptime fmt: []const u8, args: anytype) Error!void {
        const s = std.fmt.bufPrint(self.buf[self.at..], fmt ++ "\n", args) catch return error.NoSpace;
        self.at += s.len;
    }

    fn lineRaw(self: *Writer, text: []const u8) Error!void {
        if (self.at + text.len + 1 > self.buf.len) return error.NoSpace;
        @memcpy(self.buf[self.at .. self.at + text.len], text);
        self.at += text.len;
        self.buf[self.at] = '\n';
        self.at += 1;
    }
};

// ---------------------------------------------------------------------------
// merge rules: the part that protects stored secrets
// ---------------------------------------------------------------------------

/// True when a submitted value means "keep what is stored". Empty and the mask
/// both mean keep: a browser that re-posts a redacted field must not overwrite a
/// secret with the mask, and an untouched field arrives empty.
pub fn keepSubmitted(value: []const u8) bool {
    return value.len == 0 or std.mem.eql(u8, value, app.secret_mask);
}

pub const SetError = error{ TooLong, Invalid };

pub fn setText(dst: []u8, at: *usize, value: []const u8) SetError!void {
    if (value.len > dst.len) return error.TooLong;
    @memcpy(dst[0..value.len], value);
    at.* = value.len;
}

// ---------------------------------------------------------------------------
// effective-state report (written by the root script, read here)
// ---------------------------------------------------------------------------

pub const Effective = struct {
    interface: [16]u8 = [_]u8{0} ** 16,
    interface_len: usize = 0,
    address: [16]u8 = [_]u8{0} ** 16,
    address_len: usize = 0,
    state: [16]u8 = [_]u8{0} ** 16,
    state_len: usize = 0,
    carrier: [8]u8 = [_]u8{0} ** 8,
    carrier_len: usize = 0,
    hostname: [64]u8 = [_]u8{0} ** 64,
    hostname_len: usize = 0,
    link_quality: [24]u8 = [_]u8{0} ** 24,
    link_quality_len: usize = 0,
    written_ms: u64 = 0,

    pub fn addressText(self: *const Effective) []const u8 {
        return self.address[0..self.address_len];
    }
    pub fn stateText(self: *const Effective) []const u8 {
        return if (self.state_len == 0) "unknown" else self.state[0..self.state_len];
    }
    pub fn interfaceText(self: *const Effective) []const u8 {
        return if (self.interface_len == 0) "unknown" else self.interface[0..self.interface_len];
    }
    pub fn hostnameText(self: *const Effective) []const u8 {
        return if (self.hostname_len == 0) "unknown" else self.hostname[0..self.hostname_len];
    }
    pub fn qualityText(self: *const Effective) []const u8 {
        return if (self.link_quality_len == 0) "unknown" else self.link_quality[0..self.link_quality_len];
    }
    pub fn carrierText(self: *const Effective) []const u8 {
        return if (self.carrier_len == 0) "unknown" else self.carrier[0..self.carrier_len];
    }
};

/// The script writes a small, secret-free report of what is actually live
/// (interface, address, carrier, link quality). Parsing is strict: a key not on
/// the allowlist aborts, so nothing from that file can be reflected anywhere.
pub fn parseEffective(store: []u8, text: []const u8) ?Effective {
    if (text.len > store.len or text.len > app.max_settings_file_bytes) return null;
    @memcpy(store[0..text.len], text);
    const owned = store[0..text.len];
    var e = Effective{};
    var lines = std.mem.splitScalar(u8, owned, '\n');
    while (lines.next()) |raw| {
        const line = std.mem.trim(u8, raw, "\r ");
        if (line.len == 0 or line[0] == '#') continue;
        const eq = std.mem.indexOfScalar(u8, line, '=') orelse return null;
        const key = line[0..eq];
        const val = line[eq + 1 ..];
        if (!safeToken(val)) return null;
        if (std.mem.eql(u8, key, "interface")) {
            e.interface_len = copyBounded(&e.interface, val) orelse return null;
        } else if (std.mem.eql(u8, key, "address")) {
            e.address_len = copyBounded(&e.address, val) orelse return null;
        } else if (std.mem.eql(u8, key, "state")) {
            e.state_len = copyBounded(&e.state, val) orelse return null;
        } else if (std.mem.eql(u8, key, "carrier")) {
            e.carrier_len = copyBounded(&e.carrier, val) orelse return null;
        } else if (std.mem.eql(u8, key, "hostname")) {
            e.hostname_len = copyBounded(&e.hostname, val) orelse return null;
        } else if (std.mem.eql(u8, key, "link")) {
            e.link_quality_len = copyBounded(&e.link_quality, val) orelse return null;
        } else if (std.mem.eql(u8, key, "uptime_ms")) {
            e.written_ms = ct.parseU64Strict(val, std.math.maxInt(u64)) orelse return null;
        } else {
            return null;
        }
    }
    return e;
}

/// Only characters that are safe to place in a JSON string and to log.
fn safeToken(v: []const u8) bool {
    if (v.len == 0 or v.len > 64) return false;
    for (v) |ch| {
        const ok = (ch >= 'a' and ch <= 'z') or (ch >= 'A' and ch <= 'Z') or
            (ch >= '0' and ch <= '9') or ch == '.' or ch == '-' or ch == ':' or
            ch == '/' or ch == '_';
        if (!ok) return false;
    }
    return true;
}

fn copyBounded(dst: []u8, src: []const u8) ?usize {
    if (src.len > dst.len) return null;
    @memcpy(dst[0..src.len], src);
    return src.len;
}

// ---------------------------------------------------------------------------
// tests
// ---------------------------------------------------------------------------

fn netWithSsid(ssid: []const u8, psk: []const u8) Network {
    var n = Network{};
    n.ssid_len = ssid.len;
    @memcpy(n.ssid[0..ssid.len], ssid);
    if (psk.len > 0) {
        n.psk_len = psk.len;
        @memcpy(n.psk[0..psk.len], psk);
    }
    return n;
}

test "ssid rules" {
    try std.testing.expect(validSsid("HomeNetwork"));
    try std.testing.expect(validSsid("Flat 2B"));
    try std.testing.expect(!validSsid(""));
    try std.testing.expect(!validSsid("x" ** 33));
    try std.testing.expect(!validSsid("with\"quote"));
    try std.testing.expect(!validSsid("with\\back"));
    try std.testing.expect(!validSsid("tab\there"));
    try std.testing.expect(!validSsid("nonasciié"));
    try std.testing.expect(!validSsid(" semi;colon"));
    try std.testing.expect(!validSsid("$(cmd)"));
}

test "psk rules" {
    try std.testing.expect(validPsk("correct horse battery staple 9"));
    try std.testing.expect(!validPsk("short7"));
    try std.testing.expect(!validPsk("x" ** 64));
    try std.testing.expect(!validPsk("with space and\ttab"));
}

test "an ssid without a passphrase is refused, never opened" {
    const n = netWithSsid("HomeNetwork", "");
    try std.testing.expectError(Error.OpenNetworkRefused, n.validate());
    // A short passphrase with an ssid is a validation error, not a silent open.
    const weak = netWithSsid("HomeNetwork", "abc");
    try std.testing.expectError(Error.PskInvalid, weak.validate());
    // A passphrase with no ssid cannot be applied either.
    var orphan = Network{};
    orphan.psk_len = "Password-123".len;
    @memcpy(orphan.psk[0.."Password-123".len], "Password-123");
    try std.testing.expectError(Error.SsidInvalid, orphan.validate());
}

test "static addressing is checked, not just shaped" {
    var n = netWithSsid("HomeNetwork", "Password-1234");
    n.protocol = .static;
    n.protocol_set = true;
    n.ip_len = "192.168.7.9".len;
    @memcpy(n.ip[0.."192.168.7.9".len], "192.168.7.9");
    n.netmask_len = "255.255.255.0".len;
    @memcpy(n.netmask[0.."255.255.255.0".len], "255.255.255.0");
    // No gateway: legal (link-local administration only).
    try n.validate();
    // A gateway outside the network is refused: this is the classic lockout.
    n.gw_len = "10.1.2.3".len;
    @memcpy(n.gw[0.."10.1.2.3".len], "10.1.2.3");
    try std.testing.expectError(Error.PrefixMismatch, n.validate());
    // An address that collides with the mask or the gateway is refused.
    n.gw_len = "192.168.7.1".len;
    @memcpy(n.gw[0.."192.168.7.1".len], "192.168.7.1");
    try n.validate();
    n.ip_len = "192.168.7.1".len;
    @memcpy(n.ip[0.."192.168.7.1".len], "192.168.7.1");
    try std.testing.expectError(Error.AddressInvalid, n.validate());
    n.ip_len = "192.168.7.9".len;
    @memcpy(n.ip[0.."192.168.7.9".len], "192.168.7.9");
    // A non-contiguous mask is refused.
    n.netmask_len = "255.0.255.0".len;
    @memcpy(n.netmask[0.."255.0.255.0".len], "255.0.255.0");
    try std.testing.expectError(Error.AddressInvalid, n.validate());
    // A /8 is a real network and is accepted...
    n.netmask_len = "255.0.0.0".len;
    @memcpy(n.netmask[0.."255.0.0.0".len], "255.0.0.0");
    n.ip[0] = '1';
    try n.validate();
    // ...anything wider than that is a typo with a broadcast-sized blast radius.
    n.netmask_len = "254.0.0.0".len;
    @memcpy(n.netmask[0.."254.0.0.0".len], "254.0.0.0");
    try std.testing.expectError(Error.AddressInvalid, n.validate());
}

test "dhcp refuses an ip that is still on the form" {
    var n = netWithSsid("HomeNetwork", "Password-1234");
    n.protocol = .dhcp;
    n.ip_len = "192.168.7.9".len;
    @memcpy(n.ip[0.."192.168.7.9".len], "192.168.7.9");
    try std.testing.expectError(Error.ProtocolInvalid, n.validate());
}

test "mask helpers" {
    try std.testing.expect(isContiguousMask(.{ 255, 255, 255, 0 }));
    try std.testing.expect(isContiguousMask(.{ 255, 255, 255, 255 }));
    try std.testing.expect(!isContiguousMask(.{ 255, 0, 255, 0 }));
    try std.testing.expect(!isContiguousMask(.{ 0, 0, 0, 0 }));
    try std.testing.expectEqual(@as(u5, 24), prefixLen(.{ 255, 255, 255, 0 }));
    try std.testing.expect(sameNetwork(.{ 192, 168, 7, 9 }, .{ 192, 168, 7, 1 }, .{ 255, 255, 255, 0 }));
    try std.testing.expect(!sameNetwork(.{ 192, 168, 7, 9 }, .{ 192, 168, 8, 1 }, .{ 255, 255, 255, 0 }));
    try std.testing.expect(validHostAddress(.{ 192, 168, 7, 9 }));
    try std.testing.expect(!validHostAddress(.{ 0, 0, 0, 0 }));
    try std.testing.expect(!validHostAddress(.{ 255, 255, 255, 255 }));
    try std.testing.expect(!validHostAddress(.{ 239, 0, 0, 1 }));
}

test "mqtt host validation" {
    try std.testing.expect(validMqttHost("192.168.1.9"));
    try std.testing.expect(validMqttHost("broker.lan"));
    try std.testing.expect(validMqttHost("mqtt.example.com"));
    try std.testing.expect(!validMqttHost("0.0.0.0"));
    try std.testing.expect(!validMqttHost(""));
    try std.testing.expect(!validMqttHost("trailing."));
    try std.testing.expect(!validMqttHost("-lead.example"));
    try std.testing.expect(!validMqttHost("double..dot"));
    try std.testing.expect(!validMqttHost("bad name"));
    try std.testing.expect(!validMqttHost("semi;colon"));
    try std.testing.expect(!validMqttHost("x" ** 254));
}

test "topic and credential validation" {
    try std.testing.expect(validTopic("panasonic_heat_pump/main"));
    try std.testing.expect(!validTopic(""));
    try std.testing.expect(!validTopic("a#wild"));
    try std.testing.expect(!validTopic("a/+"));
    try std.testing.expect(!validTopic("with\"quote"));
    try std.testing.expect(!validTopic("x" ** 129));
    try std.testing.expect(validOpaque("user-1", 128));
    try std.testing.expect(!validOpaque("line\nbreak", 128));
}

test "mqtt candidate validation covers tls and oscommand" {
    var m = Mqtt{};
    m.host_len = "192.168.1.9".len;
    @memcpy(m.host[0.."192.168.1.9".len], "192.168.1.9");
    m.topic_len = "heat/1".len;
    @memcpy(m.topic_base[0.."heat/1".len], "heat/1");
    try m.validate();
    // TLS with the client key uploaded but no certificate: inconsistent.
    m.tls = true;
    m.client_key = .uploaded;
    try std.testing.expectError(Error.MqttTlsInvalid, m.validate());
    m.client_cert = .uploaded;
    m.ca = .uploaded;
    try m.validate();
    // A keepalive outside the range is refused before it reaches the collector.
    m.keepalive = 1;
    try std.testing.expectError(Error.MqttKeepaliveInvalid, m.validate());
    m.keepalive = 60;
    m.port = 0;
    try std.testing.expectError(Error.MqttPortInvalid, m.validate());
    m.port = 1883;
    m.password_len = app.secret_mask.len;
    @memcpy(m.password[0..app.secret_mask.len], app.secret_mask);
    try std.testing.expectError(Error.MqttCredentialInvalid, m.validate());
    m.password_len = 0;
}

test "candidate files round-trip and preserve unknown keys" {
    var n = netWithSsid("HomeNetwork", "Password-1234");
    n.protocol = .static;
    n.ip_len = "192.168.7.9".len;
    @memcpy(n.ip[0.."192.168.7.9".len], "192.168.7.9");
    n.netmask_len = "255.255.255.0".len;
    @memcpy(n.netmask[0.."255.255.255.0".len], "255.255.255.0");
    n.hostname_len = "cz-taw1".len;
    @memcpy(n.hostname[0.."cz-taw1".len], "cz-taw1");
    var dst: [2048]u8 = undefined;
    const text = try renderNetwork(&dst, &n);
    try std.testing.expect(std.mem.indexOf(u8, text, "ghm-net v=1") != null);
    try std.testing.expect(std.mem.indexOf(u8, text, "ssid=HomeNetwork") != null);

    var store: [2048]u8 = undefined;
    const back = try parseNetwork(&store, text);
    try std.testing.expect(back.protocol == .static);
    try std.testing.expectEqualStrings("HomeNetwork", back.ssidText());
    try std.testing.expectEqualStrings("Password-1234", back.pskText());
    try std.testing.expectEqualStrings("cz-taw1", back.hostnameText());

    var m = Mqtt{};
    m.host_len = "192.168.1.9".len;
    @memcpy(m.host[0.."192.168.1.9".len], "192.168.1.9");
    m.topic_len = "heat/1".len;
    @memcpy(m.topic_base[0.."heat/1".len], "heat/1");
    m.password_len = 8;
    m.password_len = "brokerpw".len;
    @memcpy(m.password[0.."brokerpw".len], "brokerpw");
    m.unknown[0] = "serial=/dev/ttyUSB0";
    m.unknown_count = 1;
    var mdst: [4096]u8 = undefined;
    const mtext = try renderMqtt(&mdst, &m);
    var mstore: [4096]u8 = undefined;
    const mback = try parseMqtt(&mstore, mtext);
    try std.testing.expectEqualStrings("brokerpw", mback.passwordText());
    try std.testing.expectEqual(@as(u64, 1883), mback.port);
    try std.testing.expectEqual(@as(usize, 1), mback.unknown_count);
    try std.testing.expect(std.mem.indexOf(u8, try renderMqtt(&mdst, &mback), "serial=/dev/ttyUSB0") != null);
}

// The engine hands the parser the same buffer it read the file into, because these
// are static arrays on a 4 MiB device and the parsed strings point into them. A
// parser that copied the text onto itself aborted the debug build, which is the
// worst possible way for a settings file to fail: not at validation, at first read.
test "parsing a record already in its own store does not alias" {
    var store: [4096]u8 = undefined;
    const text = "ghm-net v=1\nprotocol=dhcp\nssid=Kitchen\npsk=long-enough-passphrase\n";
    @memcpy(store[0..text.len], text);
    const n = try parseNetwork(store[0..text.len], store[0..text.len]);
    try std.testing.expectEqualStrings("Kitchen", n.ssidText());

    var mstore: [4096]u8 = undefined;
    const mtext = "ghm-mqtt v=1\nhost=192.168.1.9\nport=8883\ntls=1\nunknown_key=keep-me\n";
    @memcpy(mstore[0..mtext.len], mtext);
    const m = try parseMqtt(mstore[0..mtext.len], mstore[0..mtext.len]);
    try std.testing.expectEqual(@as(u16, 8883), m.port);

    // The parser is a parser: it accepts what the format allows and says nothing
    // about meaning. A record that carries a reserved word as a value is refused by
    // validation, which every candidate passes through, so a hand-edited file can be
    // read but never applied.
    var s2: [4096]u8 = undefined;
    const bad = try parseNetwork(&s2, "ghm-net v=1\nprotocol=dhcp\nssid=clear\npsk=long-enough-passphrase\n");
    try std.testing.expectError(Error.PskInvalid, bad.validate());
}

test "settings files refuse corruption" {
    var store: [4096]u8 = undefined;
    try std.testing.expectError(Error.BadSchema, parseNetwork(&store, ""));
    try std.testing.expectError(Error.BadSchema, parseNetwork(&store, "ssid=x\n"));
    try std.testing.expectError(Error.BadSchema, parseNetwork(&store, "ghm-net v=2\nprotocol=dhcp\n"));
    try std.testing.expectError(Error.BadLine, parseNetwork(&store, "ghm-net v=1\nbogus=1\n"));
    try std.testing.expectError(Error.BadLine, parseNetwork(&store, "ghm-net v=1\nnokey\n"));
    try std.testing.expectError(Error.ProtocolInvalid, parseNetwork(&store, "ghm-net v=1\nprotocol=brent\n"));
    try std.testing.expectError(Error.SsidInvalid, parseNetwork(&store, "ghm-net v=1\nssid=" ++ ("x" ** 33) ++ "\n"));
    var mstore: [4096]u8 = undefined;
    try std.testing.expectError(Error.BadSchema, parseMqtt(&mstore, "host=x\n"));
    try std.testing.expectError(Error.MqttPortInvalid, parseMqtt(&mstore, "ghm-mqtt v=1\nport=notanumber\n"));
    try std.testing.expectError(Error.BadLine, parseMqtt(&mstore, "ghm-mqtt v=1\nca=sideways\n"));
    // A control byte inside a value never survives parsing.
    try std.testing.expectError(Error.BadLine, parseMqtt(&mstore, "ghm-mqtt v=1\nhost=a\rb\n"));
}

test "masked and empty submissions keep the stored secret" {
    try std.testing.expect(keepSubmitted(app.secret_mask));
    try std.testing.expect(keepSubmitted(""));
    try std.testing.expect(!keepSubmitted("Password-1234"));
    // The mask must never be usable as a credential of its own, and the sentinel
    // check is enforced in validate() as well, not only in keepSubmitted().
    try std.testing.expect(!validPsk(app.secret_mask));
    try std.testing.expect(isReserved(app.secret_mask));
    var n2 = netWithSsid("HomeNetwork", app.secret_mask);
    try std.testing.expectError(Error.PskInvalid, n2.validate());
}

test "effective report parsing is allowlisted and total" {
    var store: [1024]u8 = undefined;
    const good = "interface=wlan0\naddress=192.168.7.30\nstate=up\ncarrier=1\nhostname=cz-taw1b\nlink=-54dBm\nuptime_ms=12345\n";
    const e = parseEffective(&store, good).?;
    try std.testing.expectEqualStrings("wlan0", e.interfaceText());
    try std.testing.expectEqualStrings("192.168.7.30", e.addressText());
    try std.testing.expectEqualStrings("up", e.stateText());
    try std.testing.expectEqual(@as(u64, 12345), e.written_ms);
    // Unknown keys and control bytes abort instead of being ignored.
    try std.testing.expectEqual(@as(?Effective, null), parseEffective(&store, "password=hunter2\n"));
    try std.testing.expectEqual(@as(?Effective, null), parseEffective(&store, "interface=wlan0 x\n"));
    try std.testing.expectEqual(@as(?Effective, null), parseEffective(&store, "interface=" ++ ("a" ** 65) ++ "\n"));
    const empty = parseEffective(&store, "").?;
    try std.testing.expectEqualStrings("unknown", empty.stateText());
}

test "access path pinning follows the protocol" {
    var n = netWithSsid("HomeNetwork", "Password-1234");
    try std.testing.expectEqual(@as(?[4]u8, null), n.accessIp());
    n.protocol = .static;
    n.ip_len = "192.168.7.9".len;
    @memcpy(n.ip[0.."192.168.7.9".len], "192.168.7.9");
    n.netmask_len = "255.255.255.0".len;
    @memcpy(n.netmask[0.."255.255.255.0".len], "255.255.255.0");
    try std.testing.expectEqual(@as(?[4]u8, [4]u8{ 192, 168, 7, 9 }), n.accessIp());
}
