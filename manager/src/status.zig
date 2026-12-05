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
    /// The helper's redacted copy of the log tail, read only when log_path cannot be
    /// opened by this uid. Null: no copy is consulted.
    log_mirror: ?[]const u8 = null,
    log_mirror_owner: u32 = 0,
    log_mirror_group: u32 = app.manager_gid,
    base_version_file: []const u8 = app.default_base_version_file,
    app_version_file: []const u8 = app.default_app_version_file,
    /// The board's own description of what it is, reported verbatim as `board`. It is not the
    /// model id: the release manifest names `app.device_model`, a compiled-in constant, so that
    /// the manager and root compare the same string.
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
    /// The compiled-in model id (`app.device_model`), the same value root's activation policy uses.
    model: []const u8 = app.device_model,
    /// The board's own string from /tmp/sysinfo/model; "unknown" when the board says nothing.
    board: []const u8 = "unknown",
    /// The collector version as shipped in the image (the factory writes it); null when absent.
    /// api.zig prefers the version of a committed update, which this file does not follow.
    app_version: ?[]const u8 = null,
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
    log_source: LogSource = .missing,
    log_dropped: usize = 0,
    enrolled: bool = false,
    entropy_bits: ?u64 = null,
};

/// Whether the log tail could be read: "missing" is a file that does not exist (nothing writes it
/// yet), "unreadable" is one that exists and cannot be opened by this uid, "ok" includes an empty
/// file. The distinction is what lets the console say which of the two to fix.
pub const LogSource = enum {
    ok,
    missing,
    unreadable,

    pub fn name(self: LogSource) []const u8 {
        return @tagName(self);
    }
};

pub const Scratch = struct {
    proc: [app.max_proc_bytes]u8 = undefined,
    log: [app.max_log_tail_bytes]u8 = undefined,
    red: [app.max_log_tail_bytes]u8 = undefined,
    small: [256]u8 = undefined,
    model: [64]u8 = undefined,
    device_id: [128]u8 = undefined,
    base: [128]u8 = undefined,
    app_ver: [64]u8 = undefined,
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
        const v = std.mem.trim(u8, t, " \r\n");
        if (v.len > 0 and printable(v)) s.base_version = v;
    } else |_| {}

    if (sys.readSmallFile(src.app_version_file, &scratch.app_ver)) |t| {
        const v = std.mem.trim(u8, t, " \r\n");
        if (v.len > 0 and printable(v)) s.app_version = v;
    } else |_| {}

    if (sys.readSmallFile(src.model_file, &scratch.model)) |t| {
        const trimmed = std.mem.trim(u8, t, " \r\n\t");
        if (trimmed.len > 0 and printable(trimmed)) s.board = trimmed;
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
    switch (readRotatedTail(src.log_path, &scratch.log, null)) {
        .ok => |n| setLog(&s, scratch, scratch.log[0..n], 0),
        .missing => s.log_source = .missing,
        .unreadable => {
            s.log_source = .unreadable;
            // logd keeps the file root-only. The helper's copy, when there is one, is the
            // same tail already redacted by root; it is redacted again here all the same.
            if (src.log_mirror) |mp| {
                if (readMirror(mp, src.log_mirror_owner, src.log_mirror_group, &scratch.log)) |m| {
                    switch (m.state) {
                        .ok => setLog(&s, scratch, m.body, m.dropped),
                        else => s.log_source = m.state,
                    }
                }
            }
        },
    }
    return s;
}

fn setLog(s: *Snapshot, scratch: *Scratch, text: []const u8, dropped_before: usize) void {
    s.log_source = .ok;
    var dropped: usize = 0;
    if (text.len == 0) {
        s.log_lines = "";
    } else if (redact.tailAndRedact(&scratch.red, text, app.max_log_tail_lines, &dropped)) |out| {
        s.log_lines = out;
        s.log_dropped = dropped_before + dropped;
    } else |_| {
        s.log_lines = "[log unavailable]";
    }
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

/// /proc/mtd lists `mtd0: 00650000 00010000 "rootfs"`. The flash size is the size of the chip,
/// not the sum of every row: OpenWrt's `rootfs_data` is carved out of the tail of the `rootfs`
/// partition, so adding it counts those bytes twice (a 16 MiB board reported 17.06 MiB). Rows
/// whose name marks them as nested are skipped; a row that names the whole chip, when the kernel
/// has one, is the answer by itself. The table gives sizes and no offsets, so nesting is decided
/// by name, which is the only thing the file offers.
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
        const name = mtdName(after[sp..]);
        if (isWholeChip(name)) {
            total.* = v;
            return true;
        }
        if (isNestedPartition(name)) continue;
        sum +%= v;
        found = true;
    }
    total.* = sum;
    return found;
}

/// The quoted name at the end of a /proc/mtd row, or "" when there is none.
fn mtdName(rest: []const u8) []const u8 {
    const open = std.mem.indexOfScalar(u8, rest, '"') orelse return "";
    const close = std.mem.lastIndexOfScalar(u8, rest, '"') orelse return "";
    if (close <= open) return "";
    return rest[open + 1 .. close];
}

/// Partitions the kernel's rootfs splitter creates inside another one.
fn isNestedPartition(name: []const u8) bool {
    return std.mem.eql(u8, name, "rootfs_data");
}

/// A row that spans the whole chip. None of the names a stock ar71xx kernel creates for this
/// board is one of these (its "firmware" is kernel plus rootfs only), so on the CZ-TAW1B this
/// never fires and the sum of the top-level partitions is used.
fn isWholeChip(name: []const u8) bool {
    return std.ascii.eqlIgnoreCase(name, "ALL") or std.ascii.eqlIgnoreCase(name, "flash");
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

pub const TailState = union(enum) {
    ok: usize,
    missing,
    unreadable,
};

/// The rotated sibling logd leaves behind: `logread -F FILE -S SIZE` renames FILE to
/// FILE.old when it fills, and starts an empty FILE.
pub const rotated_suffix = ".old";

/// The tail of a log that rotates. When the live file holds less than `dst` can take, the
/// end of the rotated file is put in front of it, so the tail does not collapse to a few
/// lines the moment logd starts a new file. A read that starts inside a line drops that
/// partial line. `owner`, when set, is the account both files must belong to (see
/// sys.logFileOk); the helper passes its own uid, a direct read passes null. Neither file
/// is ever opened through a symlink, and anything but a regular file is unreadable.
pub fn readRotatedTail(path: []const u8, dst: []u8, owner: ?u32) TailState {
    if (dst.len < 2) return .unreadable;
    const cur = openLog(path, owner) catch |e| return switch (e) {
        error.Missing => .missing,
        error.Unreadable => .unreadable,
    };
    defer sys.closeFd(cur);
    const size = fdSize(cur) orelse return .unreadable;
    if (size >= dst.len) {
        const got = tailFd(cur, dst, size) orelse return .unreadable;
        return .{ .ok = got };
    }

    // Room left for the rotated file, keeping one byte for a newline it may lack.
    var k: usize = 0;
    const room: usize = dst.len - @as(usize, @intCast(size)) - 1;
    if (room > 0) {
        var name_buf: [512]u8 = undefined;
        if (std.fmt.bufPrint(&name_buf, "{s}" ++ rotated_suffix, .{path})) |old_path| {
            if (openLog(old_path, owner)) |old| {
                defer sys.closeFd(old);
                // A rotation between the two opens can make the "old" name the file already
                // read as current: never show the same lines twice.
                if (!sys.sameRegularFile(cur, old)) {
                    if (fdSize(old)) |old_size| {
                        if (old_size > 0) k = tailFd(old, dst[0..room], old_size) orelse 0;
                    }
                }
            } else |_| {}
        } else |_| {}
        if (k > 0 and dst[k - 1] != '\n') {
            dst[k] = '\n';
            k += 1;
        }
    }

    // The live file from its start. It may have grown since it was measured: read what
    // fits, which is still its oldest-first content after the rotated lines.
    var total: usize = k;
    var pos: i64 = 0;
    while (total < dst.len) {
        const r_raw = std.os.linux.pread(cur, dst[total..].ptr, dst.len - total, pos);
        const r: isize = @bitCast(r_raw);
        if (r < 0) {
            if (std.os.linux.errno(r_raw) == .INTR) continue;
            return .unreadable;
        }
        if (r == 0) break;
        total += @intCast(r);
        pos += @as(i64, @intCast(r));
    }
    return .{ .ok = total };
}

/// Whether this uid can open the log at all, without reading it.
pub fn probeLog(path: []const u8) LogSource {
    const fd = openLog(path, null) catch |e| return switch (e) {
        error.Missing => .missing,
        error.Unreadable => .unreadable,
    };
    sys.closeFd(fd);
    return .ok;
}

const OpenLogError = error{ Missing, Unreadable };

fn openLog(path: []const u8, owner: ?u32) OpenLogError!sys.Fd {
    // NONBLOCK: a FIFO planted under the name must not hang the reader in open().
    const fd = std.posix.openat(std.posix.AT.FDCWD, path, .{
        .ACCMODE = .RDONLY,
        .CLOEXEC = true,
        .NOFOLLOW = true,
        .NONBLOCK = true,
    }, 0) catch |e| return switch (e) {
        error.FileNotFound, error.NotDir => error.Missing,
        else => error.Unreadable,
    };
    const ok = if (owner) |o| sys.logFileOk(fd, o) else sys.fdIsRegular(fd);
    if (!ok) {
        sys.closeFd(fd);
        return error.Unreadable;
    }
    return fd;
}

fn fdSize(fd: sys.Fd) ?u64 {
    // libc lseek: std.os.linux.lseek is 64-bit-only (32-bit MIPS needs llseek).
    const end = std.c.lseek(fd, 0, 2); // SEEK_END
    if (end < 0) return null;
    return @intCast(end);
}

/// The last dst.len bytes of a file of `size` bytes, moved to the front of `dst`. When the
/// read starts inside the file, the partial first line is dropped. Returns the byte count.
fn tailFd(fd: sys.Fd, dst: []u8, size: u64) ?usize {
    const want: u64 = @min(size, dst.len);
    var pos: i64 = @intCast(size - want);
    const started_inside = pos > 0;
    var total: usize = 0;
    while (total < want) {
        const r_raw = std.os.linux.pread(fd, dst[total..].ptr, @intCast(want - total), pos);
        const r: isize = @bitCast(r_raw);
        if (r < 0) {
            if (std.os.linux.errno(r_raw) == .INTR) continue;
            return null;
        }
        if (r == 0) break; // the file shrank under us
        total += @intCast(r);
        pos += @as(i64, @intCast(r));
    }
    if (!started_inside) return total;
    const nl = std.mem.indexOfScalar(u8, dst[0..total], '\n') orelse return 0;
    const keep = total - (nl + 1);
    std.mem.copyForwards(u8, dst[0..keep], dst[nl + 1 .. total]);
    return keep;
}

/// The helper's copy of the log tail (app.log_tail_path): a header line, then lines the
/// helper has already passed through redact.tailAndRedact.
pub const mirror_magic = "#ghm-log-tail v=1";

/// Header for a mirror: `#ghm-log-tail v=1 state=ok dropped=12`.
pub fn mirrorHeader(dst: []u8, state: LogSource, dropped: usize) ?[]const u8 {
    return std.fmt.bufPrint(dst, mirror_magic ++ " state={s} dropped={d}\n", .{ state.name(), dropped }) catch null;
}

pub const Mirror = struct {
    state: LogSource,
    dropped: usize,
    body: []const u8,
};

/// Parse a mirror. Anything that is not exactly the header this build writes is refused.
pub fn parseMirror(text: []const u8) ?Mirror {
    const nl = std.mem.indexOfScalar(u8, text, '\n') orelse return null;
    const head = text[0..nl];
    if (!std.mem.startsWith(u8, head, mirror_magic ++ " state=")) return null;
    var rest = head[(mirror_magic ++ " state=").len..];
    const sp = std.mem.indexOfScalar(u8, rest, ' ') orelse return null;
    const state = std.meta.stringToEnum(LogSource, rest[0..sp]) orelse return null;
    rest = rest[sp + 1 ..];
    if (!std.mem.startsWith(u8, rest, "dropped=")) return null;
    const dropped = ct.parseU64Strict(rest["dropped=".len..], 1 << 32) orelse return null;
    const body = text[nl + 1 ..];
    if (state != .ok and body.len != 0) return null;
    return .{ .state = state, .dropped = @intCast(dropped), .body = body };
}

/// Read the helper's mirror: never through a symlink, and only a file root wrote for the
/// manager's group at exactly 0640 (sys.rootReportOk). Null for anything else.
pub fn readMirror(path: []const u8, owner: u32, group: u32, dst: []u8) ?Mirror {
    const fd = std.posix.openat(std.posix.AT.FDCWD, path, .{
        .ACCMODE = .RDONLY,
        .CLOEXEC = true,
        .NOFOLLOW = true,
        .NONBLOCK = true,
    }, 0) catch return null;
    defer sys.closeFd(fd);
    if (!sys.rootReportOk(fd, owner, group, 0o640)) return null;
    const n = sys.readBounded(fd, dst) catch return null;
    return parseMirror(dst[0..n]);
}

/// readTail, but telling an absent file from one that cannot be opened and from an empty one.
pub fn readTailState(path: []const u8, dst: []u8) TailState {
    const pz = sys.pathZ(path);
    if (!pz.ok) return .unreadable;
    const fd = std.posix.openatZ(std.posix.AT.FDCWD, pz.constPtr(), .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, 0) catch |e| {
        return switch (e) {
            error.FileNotFound, error.NotDir => .missing,
            else => .unreadable,
        };
    };
    sys.closeFd(fd);
    // Opened once: an empty file is a log with nothing in it yet, which readTail reports as null.
    return .{ .ok = readTail(path, dst) orelse 0 };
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

// The board's real table: mtdparts is 256k(u-boot), 64k(u-boot-env), 6464k(rootfs1), 6464k(rootfs),
// 64k(apl), 64k(config), 1472k(kernel1), 1472k(kernel2), 64k(art) = exactly 16 MiB, and the
// kernel's rootfs splitter adds rootfs_data INSIDE the active rootfs. Summing every row gave
// 17.06 MiB on the device.
const real_mtd =
    \\dev:    size   erasesize  name
    \\mtd0: 00040000 00010000 "u-boot"
    \\mtd1: 00010000 00010000 "u-boot-env"
    \\mtd2: 00650000 00010000 "rootfs1"
    \\mtd3: 00650000 00010000 "rootfs"
    \\mtd4: 00010000 00010000 "apl"
    \\mtd5: 00010000 00010000 "config"
    \\mtd6: 00170000 00010000 "kernel1"
    \\mtd7: 00170000 00010000 "kernel2"
    \\mtd8: 00010000 00010000 "art"
    \\mtd9: 0010f000 00010000 "rootfs_data"
    \\
;

test "mtd: real layout reports the chip, not the partitions double counted" {
    var total: u64 = 0;
    try std.testing.expect(parseMtdSizes(real_mtd, &total));
    try std.testing.expectEqual(@as(u64, 16 * 1024 * 1024), total);
}

test "mtd: a whole-chip row is the answer by itself" {
    const t =
        \\dev:    size   erasesize  name
        \\mtd0: 01000000 00010000 "ALL"
        \\mtd1: 00040000 00010000 "u-boot"
        \\mtd2: 00650000 00010000 "rootfs"
        \\
    ;
    var total: u64 = 0;
    try std.testing.expect(parseMtdSizes(t, &total));
    try std.testing.expectEqual(@as(u64, 0x1000000), total);
}

test "log source distinguishes missing, unreadable and empty" {
    var dst: [64]u8 = undefined;
    try std.testing.expect(readTailState("/tmp/ghm-no-such-log-file", &dst) == .missing);
    try std.testing.expect(readTailState("/tmp/ghm-no-such-dir/log", &dst) == .missing);

    var pbuf: [80]u8 = undefined;
    const p = std.fmt.bufPrint(&pbuf, "/tmp/ghm-logsrc-test-{d}", .{sys.pidSelf()}) catch return;
    sys.writePrivateFile(p, "") catch return;
    defer _ = sys.remove(p);
    switch (readTailState(p, &dst)) {
        .ok => |n| try std.testing.expectEqual(@as(usize, 0), n),
        else => return error.TestUnexpectedResult,
    }
    sys.writePrivateFile(p, "hello\n") catch return;
    switch (readTailState(p, &dst)) {
        .ok => |n| try std.testing.expectEqual(@as(usize, 6), n),
        else => return error.TestUnexpectedResult,
    }
    // A file this uid cannot open is "unreadable", not "missing". root opens anything, so the
    // assertion only holds for an unprivileged test run.
    if (sys.uidSelf() != 0) {
        const pz = sys.pathZ(p);
        _ = std.c.chmod(pz.constPtr(), 0);
        try std.testing.expect(readTailState(p, &dst) == .unreadable);
    }
}

test "board string is reported separately from the compiled-in model id" {
    var sc: Scratch = .{};
    var pbuf: [96]u8 = undefined;
    const p = std.fmt.bufPrint(&pbuf, "/tmp/ghm-board-test-{d}", .{sys.pidSelf()}) catch return;
    sys.writePrivateFile(p, "Qualcomm Atheros CUS531 reference board\n") catch return;
    defer _ = sys.remove(p);
    const snap = collect(&sc, .{ .model_file = p, .log_path = "/nonexistent/ghm" }, "/nonexistent", false);
    try std.testing.expectEqualStrings("cz-taw1b", snap.model);
    try std.testing.expectEqualStrings("Qualcomm Atheros CUS531 reference board", snap.board);
    try std.testing.expect(snap.log_source == .missing);
}

test "rotation: the tail reaches back into the .old file and never across a symlink" {
    var pbuf: [96]u8 = undefined;
    const p = std.fmt.bufPrint(&pbuf, "/tmp/ghm-rot-test-{d}", .{sys.pidSelf()}) catch return;
    var obuf: [100]u8 = undefined;
    const old = std.fmt.bufPrint(&obuf, "{s}" ++ rotated_suffix, .{p}) catch return;
    defer _ = sys.remove(p);
    defer _ = sys.remove(old);

    sys.writePrivateFile(old, "old-1\nold-2\nold-3\n") catch return;
    sys.writePrivateFile(p, "new-1\n") catch return;
    var dst: [64]u8 = undefined;
    switch (readRotatedTail(p, &dst, null)) {
        .ok => |n| try std.testing.expectEqualStrings("old-1\nold-2\nold-3\nnew-1\n", dst[0..n]),
        else => return error.TestUnexpectedResult,
    }
    // A small budget keeps the newest lines and drops the partial one it starts inside.
    var small: [16]u8 = undefined;
    switch (readRotatedTail(p, &small, null)) {
        .ok => |n| try std.testing.expectEqualStrings("old-3\nnew-1\n", small[0..n]),
        else => return error.TestUnexpectedResult,
    }
    // Just rotated: the live file is empty and the whole tail is the old one.
    sys.writePrivateFile(p, "") catch return;
    switch (readRotatedTail(p, &dst, null)) {
        .ok => |n| try std.testing.expectEqualStrings("old-1\nold-2\nold-3\n", dst[0..n]),
        else => return error.TestUnexpectedResult,
    }
    // A live file larger than the budget is read alone, from a line boundary.
    sys.writePrivateFile(p, "aaaaaaaaaa\nbbbbbbbbbb\ncccccccccc\n") catch return;
    switch (readRotatedTail(p, &small, null)) {
        .ok => |n| try std.testing.expectEqualStrings("cccccccccc\n", small[0..n]),
        else => return error.TestUnexpectedResult,
    }
    // An owner check: a file of this uid passes for this uid and fails for any other.
    try std.testing.expect(readRotatedTail(p, &dst, sys.uidSelf()) == .ok);
    try std.testing.expect(readRotatedTail(p, &dst, sys.uidSelf() +% 1) == .unreadable);
    // A symlink in place of the log is unreadable, never followed.
    var lbuf: [100]u8 = undefined;
    const link = std.fmt.bufPrint(&lbuf, "{s}-link", .{p}) catch return;
    const lz = sys.pathZ(link);
    const pz = sys.pathZ(p);
    _ = std.c.symlink(pz.constPtr(), lz.constPtr());
    defer _ = sys.remove(link);
    try std.testing.expect(readRotatedTail(link, &dst, null) == .unreadable);
    try std.testing.expect(readRotatedTail("/tmp/ghm-no-such-rotated-log", &dst, null) == .missing);
}

test "the log mirror: exact header, state and dropped count, nothing else" {
    var hb: [80]u8 = undefined;
    const h = mirrorHeader(&hb, .ok, 7).?;
    try std.testing.expectEqualStrings("#ghm-log-tail v=1 state=ok dropped=7\n", h);
    const m = parseMirror("#ghm-log-tail v=1 state=ok dropped=7\nline\n").?;
    try std.testing.expect(m.state == .ok);
    try std.testing.expectEqual(@as(usize, 7), m.dropped);
    try std.testing.expectEqualStrings("line\n", m.body);
    try std.testing.expect(parseMirror("#ghm-log-tail v=1 state=missing dropped=0\n").?.state == .missing);
    try std.testing.expect(parseMirror("#ghm-log-tail v=1 state=missing dropped=0\nstray\n") == null);
    try std.testing.expect(parseMirror("#ghm-log-tail v=2 state=ok dropped=0\n") == null);
    try std.testing.expect(parseMirror("#ghm-log-tail v=1 state=maybe dropped=0\n") == null);
    try std.testing.expect(parseMirror("#ghm-log-tail v=1 state=ok dropped=x\n") == null);
    try std.testing.expect(parseMirror("no header") == null);

    // A mirror that is not a 0640 report is ignored: here, this uid's own 0600 file.
    var pbuf: [96]u8 = undefined;
    const p = std.fmt.bufPrint(&pbuf, "/tmp/ghm-mirror-test-{d}", .{sys.pidSelf()}) catch return;
    sys.writePrivateFile(p, "#ghm-log-tail v=1 state=ok dropped=0\nx\n") catch return;
    defer _ = sys.remove(p);
    var dst: [256]u8 = undefined;
    const gid = std.os.linux.getegid();
    try std.testing.expect(readMirror(p, sys.uidSelf(), gid, &dst) == null);
    // The same kind of bytes written as a report for this uid's own group at 0640 are accepted.
    sys.writeReportAtomic(p, "#ghm-log-tail v=1 state=ok dropped=3\nx password=hunter2secret\n", null, 0o640) catch return;
    const got = readMirror(p, sys.uidSelf(), gid, &dst) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(@as(usize, 3), got.dropped);

    // collect() consults it only when the log exists and cannot be opened, and redacts again.
    var sc: Scratch = .{};
    const snap = collect(&sc, .{
        .log_path = "/nonexistent/ghm",
        .log_mirror = p,
        .log_mirror_owner = sys.uidSelf(),
        .log_mirror_group = gid,
    }, "/nonexistent", false);
    try std.testing.expect(snap.log_source == .missing);
    if (sys.uidSelf() != 0) {
        var lb: [96]u8 = undefined;
        const lp = std.fmt.bufPrint(&lb, "/tmp/ghm-unreadable-log-{d}", .{sys.pidSelf()}) catch return;
        sys.writePrivateFile(lp, "secret\n") catch return;
        defer _ = sys.remove(lp);
        _ = std.c.chmod(sys.pathZ(lp).constPtr(), 0);
        var sc2: Scratch = .{};
        const s2 = collect(&sc2, .{
            .log_path = lp,
            .log_mirror = p,
            .log_mirror_owner = sys.uidSelf(),
            .log_mirror_group = gid,
        }, "/nonexistent", false);
        try std.testing.expect(s2.log_source == .ok);
        try std.testing.expectEqual(@as(usize, 3), s2.log_dropped);
        try std.testing.expect(std.mem.indexOf(u8, s2.log_lines, "hunter2secret") == null);
        try std.testing.expect(std.mem.indexOf(u8, s2.log_lines, "[redacted]") != null);
    }
}
