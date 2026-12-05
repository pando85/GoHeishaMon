//! The network as it is RIGHT NOW, read by the manager itself and without privilege.
//!
//! `effective` in /api/network is a report that root's settings script writes while it applies
//! a change, so on a device that has only ever been configured by hand (or one that booted and
//! got an address from DHCP) it is simply absent. The console still has to say what address and
//! gateway this device is using, so this module reads it from the kernel on request:
//! /sys/class/net, /proc/net/route, /proc/net/wireless, the resolver file netifd writes, the
//! hostname, and one SIOCGIFADDR/SIOCGIFNETMASK pair on a throwaway datagram socket.
//!
//! Every parser is a pure function over text so it can be tested with fixtures; only `collect`
//! touches the system. Every value is bounded and validated before it can reach a response, and
//! anything that cannot be established is null rather than guessed.

const std = @import("std");
const builtin = @import("builtin");
const sys = @import("sys.zig");

const c = @cImport({
    @cInclude("sys/socket.h");
    @cInclude("sys/ioctl.h");
    @cInclude("net/if.h");
    @cInclude("unistd.h");
});

pub const max_iface = 15; // IFNAMSIZ - 1
pub const max_dns = 4;
pub const dns_text_max = 46; // a full IPv6 literal with an embedded IPv4 tail
pub const max_ssid = 32;
pub const max_hostname = 63;
/// The scale `/proc/net/wireless` link quality is reported against by the mac80211 wext
/// compatibility layer (signal + 110, capped), which is what iwinfo's "Quality: n/70" uses too.
pub const quality_scale = 70;

pub const Kind = enum { wired, wifi };

pub const Sources = struct {
    sys_net: []const u8 = "/sys/class/net",
    route_path: []const u8 = "/proc/net/route",
    wireless_path: []const u8 = "/proc/net/wireless",
    resolv_paths: []const []const u8 = &.{ "/tmp/resolv.conf.auto", "/etc/resolv.conf" },
    hostname_path: []const u8 = "/proc/sys/kernel/hostname",
    /// Where netifd leaves the supplicant's generated configuration, as
    /// `<dir>/wpa_supplicant-<iface>.conf`. Only the `ssid=` line is ever read from it, and only
    /// if this uid is allowed to open the file; otherwise the SSID is simply unknown.
    wpa_dir: []const u8 = "/var/run",
    /// Tests have no interface to ask: they skip the ioctl and get a null address.
    query_address: bool = true,
};

pub const Live = struct {
    iface: [max_iface]u8 = undefined,
    iface_len: usize = 0,
    kind: Kind = .wired,
    ssid: [max_ssid]u8 = undefined,
    ssid_len: ?usize = null,
    address: ?[4]u8 = null,
    prefix: ?u8 = null,
    gateway: ?[4]u8 = null,
    dns: [max_dns][dns_text_max]u8 = undefined,
    dns_len: [max_dns]u8 = [_]u8{0} ** max_dns,
    dns_count: usize = 0,
    hostname: [max_hostname]u8 = undefined,
    hostname_len: ?usize = null,
    carrier: ?bool = null,
    operstate: [16]u8 = undefined,
    operstate_len: ?usize = null,
    quality: [8]u8 = undefined,
    quality_len: ?usize = null,

    pub fn interfaceText(self: *const Live) []const u8 {
        return self.iface[0..self.iface_len];
    }
    pub fn ssidText(self: *const Live) ?[]const u8 {
        return if (self.ssid_len) |n| self.ssid[0..n] else null;
    }
    pub fn hostnameText(self: *const Live) ?[]const u8 {
        return if (self.hostname_len) |n| self.hostname[0..n] else null;
    }
    pub fn operstateText(self: *const Live) ?[]const u8 {
        return if (self.operstate_len) |n| self.operstate[0..n] else null;
    }
    pub fn qualityText(self: *const Live) ?[]const u8 {
        return if (self.quality_len) |n| self.quality[0..n] else null;
    }
    pub fn dnsText(self: *const Live, i: usize) []const u8 {
        return self.dns[i][0..self.dns_len[i]];
    }
};

// ---------------------------------------------------------------------------
// pure parsers
// ---------------------------------------------------------------------------

pub const Route = struct {
    iface: []const u8,
    gateway: [4]u8,
    metric: u32,
};

/// An interface name is used to build a /sys path and is shown to the operator, so it has to be
/// a plain token: no separators, no dots-only names, nothing the kernel would not itself allow.
pub fn validIface(name: []const u8) bool {
    if (name.len == 0 or name.len > max_iface) return false;
    if (std.mem.eql(u8, name, ".") or std.mem.eql(u8, name, "..")) return false;
    for (name) |ch| {
        const ok = (ch >= 'a' and ch <= 'z') or (ch >= 'A' and ch <= 'Z') or
            (ch >= '0' and ch <= '9') or ch == '.' or ch == '-' or ch == '_';
        if (!ok) return false;
    }
    return true;
}

fn hexU32(text: []const u8) ?u32 {
    if (text.len == 0 or text.len > 8) return null;
    return std.fmt.parseInt(u32, text, 16) catch null;
}

/// /proc/net/route prints each address as `%08X` of the raw network-order word read as a
/// host-order integer, so the same route is `0156A8C0` on a little-endian host and `C0A85601` on
/// the big-endian MIPS board. `endian` is the host's, passed in so both can be tested.
fn ipv4FromRouteWord(word: u32, endian: std.builtin.Endian) [4]u8 {
    var out: [4]u8 = undefined;
    std.mem.writeInt(u32, &out, word, endian);
    return out;
}

/// The default route with the lowest metric: destination 0.0.0.0/0, flags UP|GATEWAY.
/// Columns: Iface Destination Gateway Flags RefCnt Use Metric Mask MTU Window IRTT.
pub fn defaultRoute(text: []const u8, endian: std.builtin.Endian) ?Route {
    var best: ?Route = null;
    var lines = std.mem.splitScalar(u8, text, '\n');
    while (lines.next()) |line| {
        var f = std.mem.tokenizeAny(u8, line, " \t\r");
        const iface = f.next() orelse continue;
        const dest = f.next() orelse continue;
        const gw = f.next() orelse continue;
        const flags = f.next() orelse continue;
        _ = f.next(); // RefCnt
        _ = f.next(); // Use
        const metric = f.next() orelse continue;
        const mask = f.next() orelse continue;
        if (!validIface(iface)) continue;
        const d = hexU32(dest) orelse continue; // the header's "Destination" is not hex
        const m = hexU32(mask) orelse continue;
        const g = hexU32(gw) orelse continue;
        const fl = hexU32(flags) orelse continue;
        if (d != 0 or m != 0) continue;
        if (fl & 0x3 != 0x3) continue; // RTF_UP | RTF_GATEWAY
        const met = std.fmt.parseInt(u32, metric, 10) catch continue;
        if (best == null or met < best.?.metric) {
            best = .{ .iface = iface, .gateway = ipv4FromRouteWord(g, endian), .metric = met };
        }
    }
    return best;
}

/// Number of leading one bits when `mask` is a contiguous netmask; null for anything else,
/// because a /prefix that was not the mask would be a statement the kernel never made.
pub fn prefixFromMask(mask: [4]u8) ?u8 {
    const v = std.mem.readInt(u32, &mask, .big);
    const ones: u8 = @intCast(@clz(~v));
    if (v == 0) return 0;
    const expected: u32 = if (ones == 0) 0 else (~@as(u32, 0)) << @intCast(32 - ones);
    return if (v == expected) ones else null;
}

fn ipv6Like(tok: []const u8) bool {
    if (tok.len < 2 or tok.len > dns_text_max) return false;
    var colons: usize = 0;
    for (tok) |ch| {
        switch (ch) {
            ':' => colons += 1,
            '0'...'9', 'a'...'f', 'A'...'F', '.' => {},
            else => return false,
        }
    }
    return colons >= 2;
}

/// `nameserver <ip>` lines, in file order. Anything that is not an IPv4 or IPv6 literal is
/// ignored (no names: the resolver file is not a place the console resolves anything), and
/// scoped link-local addresses (`fe80::1%eth0`) are dropped rather than shown half-parsed.
pub fn parseResolv(text: []const u8, out: *Live) void {
    var lines = std.mem.splitScalar(u8, text, '\n');
    while (lines.next()) |line| {
        if (out.dns_count >= max_dns) return;
        var f = std.mem.tokenizeAny(u8, line, " \t\r");
        const key = f.next() orelse continue;
        if (!std.mem.eql(u8, key, "nameserver")) continue;
        const val = f.next() orelse continue;
        if (!(sys.parseIpv4(val) != null or ipv6Like(val))) continue;
        const i = out.dns_count;
        @memcpy(out.dns[i][0..val.len], val);
        out.dns_len[i] = @intCast(val.len);
        out.dns_count += 1;
    }
}

/// The link quality of `iface` from /proc/net/wireless as "n/70", or null when the interface is
/// not listed or has no usable reading. Columns after the name: status, link, level, noise...;
/// the kernel prints the link figure with a trailing dot ("56.").
pub fn wirelessQuality(text: []const u8, iface: []const u8, dst: []u8) ?[]const u8 {
    var lines = std.mem.splitScalar(u8, text, '\n');
    while (lines.next()) |line| {
        const colon = std.mem.indexOfScalar(u8, line, ':') orelse continue;
        const name = std.mem.trim(u8, line[0..colon], " \t");
        if (!std.mem.eql(u8, name, iface)) continue;
        var f = std.mem.tokenizeAny(u8, line[colon + 1 ..], " \t\r");
        _ = f.next() orelse return null; // status
        const link_raw = f.next() orelse return null;
        const link = std.mem.trimEnd(u8, link_raw, ".");
        const n = std.fmt.parseInt(u32, link, 10) catch return null;
        if (n > quality_scale) return null;
        return std.fmt.bufPrint(dst, "{d}/{d}", .{ n, quality_scale }) catch null;
    }
    return null;
}

pub fn listedWireless(text: []const u8, iface: []const u8) bool {
    var lines = std.mem.splitScalar(u8, text, '\n');
    while (lines.next()) |line| {
        const colon = std.mem.indexOfScalar(u8, line, ':') orelse continue;
        if (std.mem.eql(u8, std.mem.trim(u8, line[0..colon], " \t"), iface)) return true;
    }
    return false;
}

/// The `ssid="..."` line of a generated wpa_supplicant configuration. The file also carries the
/// pre-shared key; nothing but this one value is looked at or returned. A hex-encoded SSID
/// (`ssid=4142`, which the supplicant writes for names it cannot quote) is not decoded: null.
pub fn wpaSsid(text: []const u8) ?[]const u8 {
    var lines = std.mem.splitScalar(u8, text, '\n');
    while (lines.next()) |raw| {
        const line = std.mem.trim(u8, raw, " \t\r");
        if (!std.mem.startsWith(u8, line, "ssid=\"")) continue;
        const rest = line[6..];
        if (rest.len == 0 or rest[rest.len - 1] != '"') return null;
        const name = rest[0 .. rest.len - 1];
        if (name.len == 0 or name.len > max_ssid) return null;
        return name;
    }
    return null;
}

fn validHostname(name: []const u8) bool {
    if (name.len == 0 or name.len > max_hostname) return false;
    for (name) |ch| {
        const ok = (ch >= 'a' and ch <= 'z') or (ch >= 'A' and ch <= 'Z') or
            (ch >= '0' and ch <= '9') or ch == '-' or ch == '.' or ch == '_';
        if (!ok) return false;
    }
    return true;
}

fn validOperstate(s: []const u8) bool {
    if (s.len == 0 or s.len > 16) return false;
    for (s) |ch| if (!((ch >= 'a' and ch <= 'z') or ch == '-')) return false;
    return true;
}

// ---------------------------------------------------------------------------
// reading the system
// ---------------------------------------------------------------------------

/// Up to `dst.len` bytes of a file; a longer file is truncated, not refused, because the files
/// read this way are tables whose interesting rows come first.
fn readPrefix(path: []const u8, dst: []u8) ?[]const u8 {
    const fd = sys.openRead(path) catch return null;
    defer _ = std.os.linux.close(fd);
    var total: usize = 0;
    while (total < dst.len) {
        const r = std.posix.read(fd, dst[total..]) catch return null;
        if (r == 0) break;
        total += r;
    }
    return dst[0..total];
}

fn dirExists(path: []const u8) bool {
    var d = sys.Dir.open(path) orelse return false;
    d.close();
    return true;
}

fn ifacePath(buf: []u8, src: Sources, iface: []const u8, leaf: []const u8) ?[]const u8 {
    return std.fmt.bufPrint(buf, "{s}/{s}/{s}", .{ src.sys_net, iface, leaf }) catch null;
}

/// IPv4 address and prefix of `iface` from the kernel, through the same two ioctls ifconfig
/// uses. A datagram socket is enough and needs no privilege.
fn queryAddress(iface: []const u8) ?struct { addr: [4]u8, prefix: ?u8 } {
    const fd = c.socket(c.AF_INET, c.SOCK_DGRAM, 0);
    if (fd < 0) return null;
    defer _ = c.close(fd);

    var ifr = std.mem.zeroes(c.struct_ifreq);
    @memcpy(ifr.ifr_ifrn.ifrn_name[0..iface.len], iface);
    if (c.ioctl(fd, c.SIOCGIFADDR, &ifr) != 0) return null;
    // struct sockaddr_in laid over struct sockaddr: family(2) port(2) addr(4).
    const sa = std.mem.asBytes(&ifr.ifr_ifru.ifru_addr);
    const addr: [4]u8 = sa[4..8].*;

    var prefix: ?u8 = null;
    var mr = std.mem.zeroes(c.struct_ifreq);
    @memcpy(mr.ifr_ifrn.ifrn_name[0..iface.len], iface);
    if (c.ioctl(fd, c.SIOCGIFNETMASK, &mr) == 0) {
        const mb = std.mem.asBytes(&mr.ifr_ifru.ifru_netmask);
        prefix = prefixFromMask(mb[4..8].*);
    }
    return .{ .addr = addr, .prefix = prefix };
}

/// Without a default route (link up but no gateway, or the cable is out) the console still
/// wants to show the interface that is carrying the device's address: the first Ethernet-type
/// interface, preferring one that is up, with ties broken by name so the answer is stable.
fn fallbackInterface(src: Sources, out: *[max_iface]u8) ?usize {
    var d = sys.Dir.open(src.sys_net) orelse return null;
    defer d.close();
    var best_len: usize = 0;
    var best_up = false;
    while (d.next()) |name| {
        if (!validIface(name) or std.mem.eql(u8, name, "lo")) continue;
        var pb: [128]u8 = undefined;
        var tb: [16]u8 = undefined;
        const tp = ifacePath(&pb, src, name, "type") orelse continue;
        const t = sys.readSmallFile(tp, &tb) catch continue;
        if (!std.mem.eql(u8, std.mem.trim(u8, t, " \r\n"), "1")) continue; // ARPHRD_ETHER
        var ob: [16]u8 = undefined;
        const op = ifacePath(&pb, src, name, "operstate") orelse continue;
        const up = if (sys.readSmallFile(op, &ob)) |o| std.mem.eql(u8, std.mem.trim(u8, o, " \r\n"), "up") else |_| false;
        const better = best_len == 0 or (up and !best_up) or (up == best_up and std.mem.lessThan(u8, name, out[0..best_len]));
        if (better) {
            @memcpy(out[0..name.len], name);
            best_len = name.len;
            best_up = up;
        }
    }
    return if (best_len == 0) null else best_len;
}

/// Collect the live view. Returns false when there is no interface to describe at all.
pub fn collect(src: Sources, out: *Live) bool {
    out.* = .{};
    var rbuf: [4096]u8 = undefined;
    var gateway: ?[4]u8 = null;
    if (readPrefix(src.route_path, &rbuf)) |t| {
        if (defaultRoute(t, builtin.cpu.arch.endian())) |r| {
            @memcpy(out.iface[0..r.iface.len], r.iface);
            out.iface_len = r.iface.len;
            gateway = r.gateway;
        }
    }
    if (out.iface_len == 0) {
        out.iface_len = fallbackInterface(src, &out.iface) orelse return false;
    }
    out.gateway = gateway;
    const iface = out.interfaceText();

    var pb: [128]u8 = undefined;
    var sb: [32]u8 = undefined;
    if (ifacePath(&pb, src, iface, "operstate")) |p| {
        if (sys.readSmallFile(p, &sb)) |t| {
            const s = std.mem.trim(u8, t, " \r\n");
            if (validOperstate(s)) {
                @memcpy(out.operstate[0..s.len], s);
                out.operstate_len = s.len;
            }
        } else |_| {}
    }
    if (ifacePath(&pb, src, iface, "carrier")) |p| {
        // Reading carrier on an interface that is down fails with EINVAL: that is "unknown".
        if (sys.readSmallFile(p, &sb)) |t| {
            const s = std.mem.trim(u8, t, " \r\n");
            if (std.mem.eql(u8, s, "1")) out.carrier = true else if (std.mem.eql(u8, s, "0")) out.carrier = false;
        } else |_| {}
    }

    var wbuf: [2048]u8 = undefined;
    const wireless = readPrefix(src.wireless_path, &wbuf);
    var is_wifi = false;
    if (ifacePath(&pb, src, iface, "wireless")) |p| is_wifi = dirExists(p);
    if (!is_wifi) {
        if (ifacePath(&pb, src, iface, "phy80211")) |p| is_wifi = dirExists(p);
    }
    if (!is_wifi) {
        if (wireless) |w| is_wifi = listedWireless(w, iface);
    }
    out.kind = if (is_wifi) .wifi else .wired;
    if (is_wifi) {
        if (wireless) |w| {
            if (wirelessQuality(w, iface, &out.quality)) |q| out.quality_len = q.len;
        }
        var cb: [512]u8 = undefined;
        if (std.fmt.bufPrint(&pb, "{s}/wpa_supplicant-{s}.conf", .{ src.wpa_dir, iface })) |p| {
            if (readPrefix(p, &cb)) |t| {
                if (wpaSsid(t)) |name| {
                    @memcpy(out.ssid[0..name.len], name);
                    out.ssid_len = name.len;
                }
            }
        } else |_| {}
    }

    if (src.query_address) {
        if (queryAddress(iface)) |a| {
            out.address = a.addr;
            out.prefix = a.prefix;
        }
    }

    var dbuf: [2048]u8 = undefined;
    for (src.resolv_paths) |p| {
        if (readPrefix(p, &dbuf)) |t| {
            parseResolv(t, out);
            if (out.dns_count > 0) break;
        }
    }

    var hb: [96]u8 = undefined;
    if (sys.readSmallFile(src.hostname_path, &hb)) |t| {
        const h = std.mem.trim(u8, t, " \r\n");
        if (validHostname(h)) {
            @memcpy(out.hostname[0..h.len], h);
            out.hostname_len = h.len;
        }
    } else |_| {}
    return true;
}

// ---------------------------------------------------------------------------
// tests
// ---------------------------------------------------------------------------

// The real thing, as the kernel prints it. 192.168.86.1 is C0.A8.56.01: on a little-endian host
// the word is 0156A8C0, on the big-endian board it is C0A85601.
const route_le =
    "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n" ++
    "br-lan\t00000000\t0156A8C0\t0003\t0\t0\t0\t00000000\t0\t0\t0\n" ++
    "br-lan\t0056A8C0\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0\n";
const route_be =
    "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n" ++
    "br-lan\t00000000\tC0A85601\t0003\t0\t0\t0\t00000000\t0\t0\t0\n" ++
    "br-lan\tC0A85600\t00000000\t0001\t0\t0\t0\tFFFFFF00\t0\t0\t0\n";

test "default route is read in the host's own byte order" {
    const le = defaultRoute(route_le, .little).?;
    try std.testing.expectEqualStrings("br-lan", le.iface);
    try std.testing.expectEqualSlices(u8, &.{ 192, 168, 86, 1 }, &le.gateway);
    // The same route as the big-endian MIPS board prints it.
    const be = defaultRoute(route_be, .big).?;
    try std.testing.expectEqualStrings("br-lan", be.iface);
    try std.testing.expectEqualSlices(u8, &.{ 192, 168, 86, 1 }, &be.gateway);
}

test "default route selection: lowest metric, UP+GATEWAY only, no default means none" {
    const two =
        "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n" ++
        "wlan0\t00000000\t0101A8C0\t0003\t0\t0\t20\t00000000\t0\t0\t0\n" ++
        "eth0.2\t00000000\t0156A8C0\t0003\t0\t0\t10\t00000000\t0\t0\t0\n" ++
        "eth1\t00000000\t0156A8C0\t0001\t0\t0\t1\t00000000\t0\t0\t0\n"; // not a gateway route
    const r = defaultRoute(two, .little).?;
    try std.testing.expectEqualStrings("eth0.2", r.iface);
    try std.testing.expectEqual(@as(u32, 10), r.metric);
    try std.testing.expect(defaultRoute("Iface\tDestination\n", .little) == null);
    try std.testing.expect(defaultRoute("", .little) == null);
    // A name that is not an interface name cannot become a path.
    try std.testing.expect(defaultRoute("../x\t00000000\t0156A8C0\t0003\t0\t0\t0\t00000000\n", .little) == null);
    try std.testing.expect(!validIface("a/b"));
    try std.testing.expect(!validIface(""));
    try std.testing.expect(!validIface("0123456789abcdef")); // 16 chars
    try std.testing.expect(validIface("br-lan"));
    try std.testing.expect(validIface("eth0.2"));
}

test "netmask to prefix" {
    try std.testing.expectEqual(@as(?u8, 24), prefixFromMask(.{ 255, 255, 255, 0 }));
    try std.testing.expectEqual(@as(?u8, 16), prefixFromMask(.{ 255, 255, 0, 0 }));
    try std.testing.expectEqual(@as(?u8, 32), prefixFromMask(.{ 255, 255, 255, 255 }));
    try std.testing.expectEqual(@as(?u8, 25), prefixFromMask(.{ 255, 255, 255, 128 }));
    try std.testing.expectEqual(@as(?u8, 0), prefixFromMask(.{ 0, 0, 0, 0 }));
    try std.testing.expectEqual(@as(?u8, null), prefixFromMask(.{ 255, 0, 255, 0 }));
    try std.testing.expectEqual(@as(?u8, null), prefixFromMask(.{ 0, 255, 255, 255 }));
}

test "resolver file: nameservers in order, literals only, bounded" {
    var l: Live = .{};
    parseResolv(
        \\# Interface wan
        \\search lan
        \\nameserver 192.168.86.1
        \\nameserver   8.8.8.8
        \\nameserver dns.example
        \\nameserver fe80::1%eth0
        \\nameserver 2001:4860:4860::8888
        \\nameserver 1.1.1.1
        \\nameserver 9.9.9.9
        \\
    , &l);
    try std.testing.expectEqual(@as(usize, 4), l.dns_count);
    try std.testing.expectEqualStrings("192.168.86.1", l.dnsText(0));
    try std.testing.expectEqualStrings("8.8.8.8", l.dnsText(1));
    try std.testing.expectEqualStrings("2001:4860:4860::8888", l.dnsText(2));
    try std.testing.expectEqualStrings("1.1.1.1", l.dnsText(3));
    var none: Live = .{};
    parseResolv("search lan\n", &none);
    try std.testing.expectEqual(@as(usize, 0), none.dns_count);
}

test "wireless quality is link over the mac80211 scale" {
    const w =
        \\Inter-| sta-|   Quality        |   Discarded packets               | Missed | WE
        \\ face | tus | link level noise |  nwid  crypt   frag  retry   misc | beacon | 22
        \\ wlan0: 0000   56.  -54.  -256        0      0      0      0      0        0
        \\
    ;
    var q: [8]u8 = undefined;
    try std.testing.expectEqualStrings("56/70", wirelessQuality(w, "wlan0", &q).?);
    try std.testing.expect(wirelessQuality(w, "wlan1", &q) == null);
    try std.testing.expect(wirelessQuality(w, "face", &q) == null);
    try std.testing.expect(wirelessQuality(" wlan0: 0000   99.  -54.  -256 0 0 0 0 0 0\n", "wlan0", &q) == null);
    try std.testing.expect(listedWireless(w, "wlan0"));
    try std.testing.expect(!listedWireless(w, "eth0"));
}

test "supplicant config: only the quoted ssid line, never the key" {
    const conf =
        \\network={
        \\    scan_ssid=1
        \\    ssid="Home Net"
        \\    psk="correct horse"
        \\    key_mgmt=WPA-PSK
        \\}
        \\
    ;
    try std.testing.expectEqualStrings("Home Net", wpaSsid(conf).?);
    try std.testing.expect(wpaSsid("network={\n\tssid=486f6d65\n}\n") == null); // hex form: not decoded
    try std.testing.expect(wpaSsid("network={\n\tssid=\"\"\n}\n") == null);
    try std.testing.expect(wpaSsid("network={\n\tssid=\"0123456789012345678901234567890123\"\n}\n") == null);
    try std.testing.expect(wpaSsid("") == null);
}

fn mkdirAll(path: []const u8) void {
    var b: [256]u8 = undefined;
    var i: usize = 1;
    while (i <= path.len) : (i += 1) {
        if (i == path.len or path[i] == '/') {
            @memcpy(b[0..i], path[0..i]);
            sys.mkdirPublic(b[0..i]) catch {};
        }
    }
}

fn put(root: []const u8, rel: []const u8, text: []const u8) !void {
    var b: [256]u8 = undefined;
    const p = try std.fmt.bufPrint(&b, "{s}/{s}", .{ root, rel });
    mkdirAll(sys.dirName(p) catch return error.BadPath);
    try sys.writePrivateFile(p, text);
}

test "collect assembles the live view from a fake /sys and /proc" {
    var rb: [96]u8 = undefined;
    const root = std.fmt.bufPrint(&rb, "/tmp/opencode/ghm-livenet-{d}", .{sys.pidSelf()}) catch return;
    mkdirAll(root);
    var rootz: [128:0]u8 = undefined;
    _ = std.fmt.bufPrintZ(&rootz, "{s}", .{root}) catch return;
    defer {
        const argv = [_:null]?[*:0]const u8{ "/bin/rm", "-rf", &rootz, null };
        _ = sys.runFixed(&argv, 2000);
    }
    put(root, "sys/wlan0/operstate", "up\n") catch return error.SkipZigTest;
    put(root, "sys/wlan0/carrier", "1\n") catch return error.SkipZigTest;
    put(root, "sys/wlan0/type", "1\n") catch return error.SkipZigTest;
    put(root, "sys/wlan0/wireless/.keep", "") catch return error.SkipZigTest;
    put(root, "sys/lo/operstate", "unknown\n") catch return error.SkipZigTest;
    put(root, "route", route_le_wlan) catch return error.SkipZigTest;
    put(root, "wireless", " wlan0: 0000   41.  -69.  -256 0 0 0 0 0 0\n") catch return error.SkipZigTest;
    put(root, "resolv", "nameserver 192.168.86.1\n") catch return error.SkipZigTest;
    put(root, "hostname", "cz-taw1b\n") catch return error.SkipZigTest;
    put(root, "run/wpa_supplicant-wlan0.conf", "network={\n\tssid=\"Attic\"\n\tpsk=\"x\"\n}\n") catch return error.SkipZigTest;

    var p_sys: [160]u8 = undefined;
    var p_route: [160]u8 = undefined;
    var p_wl: [160]u8 = undefined;
    var p_res: [160]u8 = undefined;
    var p_host: [160]u8 = undefined;
    var p_run: [160]u8 = undefined;
    const resolvs = [_][]const u8{
        "/nonexistent/ghm-resolv",
        std.fmt.bufPrint(&p_res, "{s}/resolv", .{root}) catch return,
    };
    const src = Sources{
        .sys_net = std.fmt.bufPrint(&p_sys, "{s}/sys", .{root}) catch return,
        .route_path = std.fmt.bufPrint(&p_route, "{s}/route", .{root}) catch return,
        .wireless_path = std.fmt.bufPrint(&p_wl, "{s}/wireless", .{root}) catch return,
        .resolv_paths = &resolvs,
        .hostname_path = std.fmt.bufPrint(&p_host, "{s}/hostname", .{root}) catch return,
        .wpa_dir = std.fmt.bufPrint(&p_run, "{s}/run", .{root}) catch return,
        .query_address = false,
    };
    var live: Live = .{};
    try std.testing.expect(collect(src, &live));
    try std.testing.expectEqualStrings("wlan0", live.interfaceText());
    try std.testing.expectEqual(Kind.wifi, live.kind);
    try std.testing.expectEqualStrings("Attic", live.ssidText().?);
    try std.testing.expectEqualStrings("up", live.operstateText().?);
    try std.testing.expectEqual(@as(?bool, true), live.carrier);
    try std.testing.expectEqualStrings("41/70", live.qualityText().?);
    try std.testing.expectEqualStrings("cz-taw1b", live.hostnameText().?);
    try std.testing.expectEqual(@as(usize, 1), live.dns_count);
    try std.testing.expectEqualStrings("192.168.86.1", live.dnsText(0));
    try std.testing.expect(live.address == null);

    // No default route: the Ethernet-type interface that is up is still described, without a gateway.
    put(root, "route", "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n") catch return error.SkipZigTest;
    try std.testing.expect(collect(src, &live));
    try std.testing.expectEqualStrings("wlan0", live.interfaceText());
    try std.testing.expect(live.gateway == null);
}

const route_le_wlan =
    "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n" ++
    "wlan0\t00000000\t0156A8C0\t0003\t0\t0\t0\t00000000\t0\t0\t0\n";

test "a live address query on loopback answers through the real ioctls" {
    // lo exists in any sandbox that has a network namespace; without one this is a no-op.
    const a = queryAddress("lo") orelse return;
    try std.testing.expectEqualSlices(u8, &.{ 127, 0, 0, 1 }, &a.addr);
    try std.testing.expectEqual(@as(?u8, 8), a.prefix);
}
