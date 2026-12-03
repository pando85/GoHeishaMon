//! Status gathering for the Status page.
//!
//! Everything is read from /proc plus two small files, into caller-owned fixed
//! buffers: uptime, memory, flash, daemon liveness, versions and a bounded,
//! redacted log tail. Any missing source degrades to an explicit "unknown" —
//! never a guess.

const std = @import("std");
const c = @cImport({
    @cInclude("sys/stat.h");
});
const app = @import("app.zig");
const ct = @import("ct.zig");
const sys = @import("sys.zig");
const redact = @import("redact.zig");

pub const Sources = struct {
    uptime_path: []const u8 = "/proc/uptime",
    meminfo_path: []const u8 = "/proc/meminfo",
    mtd_path: []const u8 = "/proc/mtd",
    overlay_path: []const u8 = "/",
    log_path: []const u8 = app.default_log_path,
    base_version_file: []const u8 = "/etc/gh/base-version",
    /// The board's own description of what it is. The release manifest names a model, and the
    /// only honest source for the device's side of that comparison is the hardware itself.
    model_file: []const u8 = app.default_model_file,
    process_names: []const []const u8 = &daemon_names,
    /// The SSH daemon is reported separately: knowing it is alive is not the same
    /// as knowing the app is, and the Access page needs both.
    sshd_names: []const []const u8 = &sshd_names,
    sshd_port: u16 = 22,
    net_tcp_paths: []const []const u8 = &net_tcp_paths,
};

const daemon_names = [_][]const u8{ "goheishamon", "taw2mqtt" };
const sshd_names = [_][]const u8{ "dropbear", "sshd" };
const net_tcp_paths = [_][]const u8{ "/proc/net/tcp", "/proc/net/tcp6" };

pub const Snapshot = struct {
    device_id: []const u8 = "unknown",
    manager_version: []const u8 = app.manager_version,
    base_version: []const u8 = "unknown",
    /// Reported as "unknown" when the board says nothing, which is also what makes a manifest
    /// that names a model refuse to install here rather than match an empty string.
    model: []const u8 = "unknown",
    uptime_sec: ?u64 = null,
    daemon_running: bool = false,
    daemon_pid: ?u32 = null,
    mem_total_kb: ?u64 = null,
    mem_avail_kb: ?u64 = null,
    flash_total_bytes: ?u64 = null,
    overlay_free_bytes: ?u64 = null,
    sshd_pid: ?u32 = null,
    sshd_running: bool = false,
    sshd_listening: bool = false,
    // R04: no key-file field. What root will accept for login is decided by
    // /etc/dropbear/authorized_keys, which is root-owned 0600 and outside every directory
    // this uid may read — and reporting the manager's own key list instead would be worse
    // than reporting nothing: `ssh_key_count: 2` next to `sshd_running: false` would tell
    // an operator their owner keys were in place when the file the server reads may not
    // even exist. The Access page states the policy, and /etc/init.d/dropbear enforces it.
    overlay_total_bytes: ?u64 = null,
    log_lines: []const u8 = "",
    log_dropped: usize = 0,
    enrolled: bool = false,
    entropy_bits: ?u64 = null,
};

pub const Scratch = struct {
    proc: [app.max_proc_bytes]u8 = undefined,
    log: [app.max_log_tail_bytes]u8 = undefined,
    red: [app.max_log_tail_bytes]u8 = undefined,
    small: [256]u8 = undefined,
    model: [64]u8 = undefined,
    device_id: [128]u8 = undefined,
    base: [128]u8 = undefined,
    device_id_path: [512]u8 = undefined,
    device_id_str: []const u8 = "",
};

/// Collect the snapshot. `scratch` must outlive the returned Snapshot.
pub fn collect(scratch: *Scratch, src: Sources, identity_dir: []const u8, enrolled: bool) Snapshot {
    var s = Snapshot{ .enrolled = enrolled };

    scratch.device_id_str = if (sys.joinInto(&scratch.device_id_path, identity_dir, app.device_id_file_name)) |p|
        (sys.readSmallFile(p, &scratch.device_id) catch "unknown")
    else |_|
        "unknown";
    if (scratch.device_id_str.len > 0) s.device_id = std.mem.trim(u8, scratch.device_id_str, " \r\n");

    if (sys.readSmallFile(src.uptime_path, &scratch.proc)) |t| {
        s.uptime_sec = parseUptime(t);
    } else |_| {}

    if (sys.readSmallFile(src.meminfo_path, &scratch.proc)) |t| {
        s.mem_total_kb = findKb(t, "MemTotal:");
        s.mem_avail_kb = findKb(t, "MemAvailable:");
    } else |_| {}

    if (sys.readSmallFile(src.mtd_path, &scratch.proc)) |t| {
        var total: u64 = 0;
        if (parseMtdSizes(t, &total)) s.flash_total_bytes = total;
    } else |_| {}

    if (sys.readSmallFile(src.base_version_file, &scratch.base)) |t| {
        s.base_version = std.mem.trim(u8, t, " \r\n");
    } else |_| {}

    if (sys.readSmallFile(src.model_file, &scratch.model)) |t| {
        const trimmed = std.mem.trim(u8, t, " \r\n\t");
        if (trimmed.len > 0 and printable(trimmed)) s.model = trimmed;
    } else |_| {}

    if (overlaySpace(src.overlay_path)) |sp| {
        s.overlay_free_bytes = sp.free;
        s.overlay_total_bytes = sp.total;
    }

    if (findDaemon(src.process_names)) |pid| {
        s.daemon_pid = pid;
        s.daemon_running = true;
    }

    // SSH is answered from what the daemon can actually see, never from what a
    // config file claims: the process and the listener. The key file the server reads is
    // deliberately not part of this (see the note on Snapshot): root owns it, this uid
    // cannot read it, and no operation left on the helper socket can write it either.
    s.sshd_pid = findDaemon(src.sshd_names);
    s.sshd_running = s.sshd_pid != null;
    s.sshd_listening = if (s.sshd_pid != null) listeningOn(src.net_tcp_paths, src.sshd_port) else false;

    s.entropy_bits = entropyBits();

    // Bounded, redacted log tail. Nothing from the log reaches a response before
    // the redactor has run over it.
    if (readTail(src.log_path, &scratch.log)) |n| {
        var dropped: usize = 0;
        if (redact.tailAndRedact(&scratch.red, scratch.log[0..n], app.max_log_tail_lines, &dropped)) |out| {
            s.log_lines = out;
            s.log_dropped = dropped;
        } else |_| {
            s.log_lines = "[log unavailable]";
        }
    } else {
        s.log_lines = "";
    }
    return s;
}

pub fn parseUptime(text: []const u8) ?u64 {
    const sp = std.mem.indexOfScalar(u8, text, ' ') orelse return null;
    const dot = std.mem.indexOfScalar(u8, text[0..sp], '.') orelse return null;
    return ct.parseU64Strict(text[0..dot], std.math.maxInt(u64));
}

pub fn findKb(text: []const u8, key: []const u8) ?u64 {
    var lines = std.mem.splitScalar(u8, text, '\n');
    while (lines.next()) |line| {
        if (!std.mem.startsWith(u8, line, key)) continue;
        const rest = std.mem.trim(u8, line[key.len..], " \t");
        const end = std.mem.indexOfScalar(u8, rest, ' ') orelse rest.len;
        return ct.parseU64Strict(rest[0..end], std.math.maxInt(u64) / 1024);
    }
    return null;
}

/// /proc/mtd lists `mtd0: 00650000 00010000 "rootfs"` — sum the hex sizes so the
/// operator sees real flash, not a partition-table guess.
pub fn parseMtdSizes(text: []const u8, total: *u64) bool {
    var sum: u64 = 0;
    var found = false;
    var lines = std.mem.splitScalar(u8, text, '\n');
    while (lines.next()) |line| {
        const colon = std.mem.indexOfScalar(u8, line, ':') orelse continue;
        const after = std.mem.trim(u8, line[colon + 1 ..], " \t");
        const sp = std.mem.indexOfScalar(u8, after, ' ') orelse continue;
        const size_txt = after[0..sp];
        if (size_txt.len == 0 or size_txt.len > 16) continue;
        var v: u64 = 0;
        var i: usize = 0;
        while (i < size_txt.len) : (i += 1) {
            const d: u64 = switch (size_txt[i]) {
                '0'...'9' => size_txt[i] - '0',
                'a'...'f' => size_txt[i] - 'a' + 10,
                'A'...'F' => size_txt[i] - 'A' + 10,
                else => break,
            };
            v = v * 16 + d;
            if (v > (1 << 34)) return false; // absurd value: refuse to report
        }
        if (i != size_txt.len) continue;
        sum +%= v;
        found = true;
    }
    total.* = sum;
    return found;
}

/// A model name is printed on the console and compared against a manifest field, so it is
/// only usable if it cannot carry control characters or a quote that would break a shell
/// argument downstream. Anything else reports "unknown".
fn printable(text: []const u8) bool {
    if (text.len > 64) return false;
    for (text) |ch| {
        const ok = (ch >= 'a' and ch <= 'z') or (ch >= 'A' and ch <= 'Z') or
            (ch >= '0' and ch <= '9') or ch == '.' or ch == '-' or ch == '_' or ch == ' ';
        if (!ok) return false;
    }
    return true;
}

/// Free bytes of the filesystem that would hold a candidate, or null when statfs cannot say.
/// src/update.zig's storage gate is measured against this rather than a compiled-in number,
/// which is what makes "insufficient flash" an answer about this device and not about the
/// datasheet.
pub fn freeSpace(path: []const u8) ?u64 {
    return if (overlaySpace(path)) |sp| sp.free else null;
}

/// Free and total bytes of the writable overlay via statfs: the real question an
/// operator asks is "can this device still write its logs and config".
fn overlaySpace(path: []const u8) ?Space {
    return sys.statfsSpace(path);
}

/// Kept for the status page tests: same source, explicit types.
pub const Space = sys.Space;

fn entropyBits() ?u64 {
    var buf: [32]u8 = undefined;
    const t = sys.readSmallFile("/proc/sys/kernel/random/entropy_avail", &buf) catch return null;
    return ct.parseU64Strict(std.mem.trim(u8, t, " \r\n"), 1 << 32);
}

/// Liveness by process name: scans /proc/<pid>/comm for one of the configured
/// daemon names. A stale PID file is therefore ignored, and a renamed binary is
/// reported as not running rather than guessed at.
pub fn findDaemon(names: []const []const u8) ?u32 {
    var dir = sys.Dir.open("/proc") orelse return null;
    defer dir.close();
    while (dir.next()) |name| {
        if (!allDigits(name)) continue;
        if (matchesComm(name, names)) |pid| return pid;
    }
    return null;
}

/// True when `port` has a LISTEN socket in one of the given /proc/net/tcp files.
///
/// A listening socket is not something to infer from a config file, so this reads
/// it from the kernel: the local address column is "IP:HEXPORT" and state 0A is
/// TCP_LISTEN. The file is scanned in chunks rather than loaded whole, so a long
/// connection table cannot push the listener past a fixed buffer. Any row that
/// cannot be parsed is skipped; an unreadable file answers false.
fn listeningOn(paths: []const []const u8, port: u16) bool {
    var buf: [4096]u8 = undefined;
    for (paths) |path| {
        const fd = sys.openRead(path) catch continue;
        defer _ = std.os.linux.close(fd);
        var carry: usize = 0; // an unfinished last line, kept across reads
        while (true) {
            if (carry == buf.len) carry = 0; // a pathological line: drop it
            const r = std.posix.read(fd, buf[carry..]) catch break;
            if (r == 0) break;
            const text = buf[0 .. carry + r];
            const last_nl = std.mem.lastIndexOfScalar(u8, text, '\n');
            const complete = if (last_nl) |nl| text[0 .. nl + 1] else text;
            if (hasListen(complete, port)) return true;
            carry = if (last_nl) |nl| text.len - (nl + 1) else text.len;
            if (carry > 0) std.mem.copyForwards(u8, buf[0..carry], text[text.len - carry ..]);
        }
    }
    return false;
}

fn hasListen(text: []const u8, port: u16) bool {
    var it = std.mem.splitScalar(u8, text, '\n');
    while (it.next()) |line| {
        // "   0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 ..."
        const colon = std.mem.indexOfScalar(u8, line, ':') orelse continue;
        // tokenizeAny collapses the runs of spaces /proc pads with, so the
        // columns are local, remote, state in that order.
        var fields = std.mem.tokenizeAny(u8, line[colon + 1 ..], " \t");
        const local = fields.next() orelse continue;
        _ = fields.next(); // remote address
        const st = fields.next() orelse continue;
        if (!std.ascii.eqlIgnoreCase(st, "0A")) continue;
        const port_dot = std.mem.lastIndexOfScalar(u8, local, ':') orelse continue;
        const p = std.fmt.parseInt(u16, local[port_dot + 1 ..], 16) catch continue;
        if (p == port) return true;
    }
    return false;
}

fn allDigits(name: []const u8) bool {
    if (name.len == 0 or name.len > 8) return false;
    for (name) |ch| {
        if (ch < '0' or ch > '9') return false;
    }
    return true;
}

fn matchesComm(pid_dir: []const u8, names: []const []const u8) ?u32 {
    var path_buf: [64]u8 = undefined;
    const p = std.fmt.bufPrint(&path_buf, "/proc/{s}/comm", .{pid_dir}) catch return null;
    var comm: [64]u8 = undefined;
    const t = sys.readSmallFile(p, &comm) catch return null;
    const text = std.mem.trim(u8, t, "\r\n");
    for (names) |name| {
        if (std.ascii.eqlIgnoreCase(text, name)) {
            const v = ct.parseU64Strict(pid_dir, 4194304) orelse return null;
            return @intCast(v);
        }
    }
    return null;
}

/// Read the last dst.len bytes of a file without loading it whole.
pub fn readTail(path: []const u8, dst: []u8) ?usize {
    const pz = sys.pathZ(path);
    if (!pz.ok) return null;
    const fd = std.posix.openatZ(std.posix.AT.FDCWD, pz.constPtr(), .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, 0) catch
        return null;
    defer sys.closeFd(fd);

    // Size via libc lseek: std.os.linux.lseek is 64-bit-only (32-bit MIPS needs
    // llseek) and the cimport leaves struct stat opaque, so the seek-to-end
    // return value is the portable way to learn the length. Reading is done with
    // pread so the file's own cursor is never touched.
    const end = std.c.lseek(fd, 0, 2); // SEEK_END
    if (end < 0) return null;
    const size: i64 = end;
    var pos: i64 = if (size > @as(i64, @intCast(dst.len))) size - @as(i64, @intCast(dst.len)) else 0;

    var total: usize = 0;
    while (pos < size and total < dst.len) {
        const r_raw = std.os.linux.pread(fd, dst[total..].ptr, dst.len - total, pos);
        const r: isize = @bitCast(r_raw);
        if (r < 0) {
            if (std.os.linux.errno(r_raw) == .INTR) continue;
            return null;
        }
        if (r == 0) break; // the file shrank under us
        total += @intCast(r);
        pos += @as(i64, @intCast(r));
    }
    if (total == 0) return null;
    return total;
}

test "uptime and meminfo parsing" {
    try std.testing.expectEqual(@as(?u64, 123), parseUptime("123.45 400.00\n"));
    try std.testing.expectEqual(@as(?u64, null), parseUptime("not-a-number"));
    try std.testing.expectEqual(@as(?u64, null), parseUptime("123"));
    const mi =
        \\MemTotal:          61744 kB
        \\MemFree:            8000 kB
        \\MemAvailable:      32100 kB
    ;
    try std.testing.expectEqual(@as(?u64, 61744), findKb(mi, "MemTotal:"));
    try std.testing.expectEqual(@as(?u64, 32100), findKb(mi, "MemAvailable:"));
    try std.testing.expectEqual(@as(?u64, null), findKb(mi, "Buffers:"));
    try std.testing.expectEqual(@as(?u64, null), findKb("MemTotal: oops kB", "MemTotal:"));
}

test "mtd parsing sums hex sizes" {
    const mtd =
        \\dev:    size   erasesize  name
        \\mtd0: 00650000 00010000 "linux"
        \\mtd1: 00170000 00010000 "rootfs"
    ;
    var total: u64 = 0;
    try std.testing.expect(parseMtdSizes(mtd, &total));
    try std.testing.expectEqual(@as(u64, 0x650000 + 0x170000), total);
    total = 0;
    try std.testing.expect(!parseMtdSizes("garbage\n", &total));
    total = 0;
    try std.testing.expect(!parseMtdSizes("mtd0: fffffffffffffffff 1 \"x\"\n", &total));
}

test "daemon lookup is a real /proc scan" {
    try std.testing.expectEqual(@as(?u32, null), findDaemon(&.{"ghm-definitely-not-running"}));
    // Something must be running on any Linux system this test executes on; a
    // sandbox without /proc only gets the negative half.
    var buf: [64]u8 = undefined;
    const t = sys.readSmallFile("/proc/1/comm", &buf) catch return;
    const name = std.mem.trim(u8, t, "\r\n");
    if (name.len > 0) {
        try std.testing.expectEqual(@as(?u32, 1), findDaemon(&.{name}));
    }
}

test "tail read is bounded and reads the end" {
    var pbuf: [64]u8 = undefined;
    const p = std.fmt.bufPrint(&pbuf, "/tmp/ghm-tail-test-{d}", .{sys.pidSelf()}) catch return;
    var data: [300]u8 = undefined;
    for (&data, 0..) |*b, i| b.* = if (i % 2 == 0) 'a' else '\n';
    sys.writePrivateFile(p, &data) catch return;
    defer _ = sys.remove(p);

    var dst: [128]u8 = undefined;
    const n = readTail(p, &dst) orelse return std.testing.expect(false);
    try std.testing.expectEqual(dst.len, n);
    // Missing files are simply "no log", not an error.
    try std.testing.expectEqual(@as(?usize, null), readTail("/tmp/ghm-does-not-exist", &dst));
}

test "tcp LISTEN parsing" {
    // Header line, loopback on 22 (0x0016), and an established 1883 row.
    const tcp =
        \\  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
        \\   0: 0100007F:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 12345 1 0
        \\   1: 00000000:075B 0100007F:C000 01 00000000:00000000 00:00000000 00000000  1000        0 23456 1 0
        \\
    ;
    try std.testing.expect(hasListen(tcp, 22));
    try std.testing.expect(!hasListen(tcp, 1883));
    try std.testing.expect(!hasListen("", 22));
    // A state other than 0A on the same port is not a listener.
    const not_listen = "   0: 00000000:0016 0100007F:C000 01 00 0 0 0 0 0\n";
    try std.testing.expect(!hasListen(not_listen, 22));
    // A hex port is parsed as hex: 0x1F90 is 8080, not 1F90 decimal.
    try std.testing.expect(hasListen("   0: 00000000:1F90 00000000:0000 0A 0 0 0 0 0 0\n", 8080));
}

// R04: the manager no longer reports on any authorized_keys file. This is asserted from
// the struct itself rather than from a list of removed names, because the failure worth
// preventing is a later re-addition: a field that claims to describe root's key file
// invites the same chain this change deletes.
test "the status surface describes no key material" {
    const T = struct {
        fn check(comptime S: type, comptime label: []const u8) !void {
            inline for (std.meta.fields(S)) |f| {
                for ([_][]const u8{ "key", "auth", "authorized" }) |bad| {
                    if (std.mem.indexOf(u8, f.name, bad) != null) {
                        std.debug.print("{s}.{s} mentions {s}\n", .{ label, f.name, bad });
                        return error.TestUnexpectedResult;
                    }
                }
            }
        }
    };
    try T.check(Snapshot, "Snapshot");
    try T.check(Sources, "Sources");
}
