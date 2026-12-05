//! Thin POSIX shim for the manager.
//!
//! This is the whole OS surface of the manager (plus what Mbed TLS itself
//! calls), which keeps the Linux 3.14 syscall audit in docs/m2-manager.md
//! honest. Everything is libc-backed (`link_libc = true`, static musl on the
//! target): musl resolves the legacy MIPS socket/time syscalls for us, which is
//! what the migration plan asks for instead of newer Zig OS abstractions.
//! Deliberately unused: getrandom, statx, openat2, memfd_create, copy_file_range,
//! close_range, io_uring.

const std = @import("std");
const c = @cImport({
    @cInclude("sys/socket.h");
    @cInclude("netinet/in.h");
    @cInclude("netinet/tcp.h");
    @cInclude("sys/un.h");
    @cInclude("poll.h");
    @cInclude("fcntl.h");
    @cInclude("sys/stat.h");
    @cInclude("sys/vfs.h");
    @cInclude("sys/file.h");
    @cInclude("time.h");
    @cInclude("errno.h");
    @cInclude("unistd.h");
    @cInclude("sys/wait.h");
    @cInclude("signal.h");
    @cInclude("stdio.h");
});

pub const Fd = c_int;
pub const invalid_fd: Fd = -1;

pub const Cred = extern struct {
    pid: c_int,
    uid: c_uint,
    gid: c_uint,
};

const SockAddrIn = extern struct {
    family: c.sa_family_t,
    port: [2]u8, // network byte order, explicit
    addr: [4]u8, // network byte order, explicit
    zero: [8]u8,
};

const SockAddrUn = extern struct {
    family: c.sa_family_t,
    path: [108]u8,
};

pub fn errnoNow() c_int {
    return std.c._errno().*;
}

// ---------------------------------------------------------------------------
// time
// ---------------------------------------------------------------------------

/// Milliseconds on CLOCK_MONOTONIC. The target has no RTC, so only monotonic
/// time may be used for deadlines and expiry.
///
/// std.c/std.posix are used instead of the Mbed TLS @cImport for these: the
/// cimport leaves kernel structs opaque on some ABIs (MIPS), and the point is a
/// correct timespec layout, not fewer imports.
pub fn monotonicMs() u64 {
    var ts = std.mem.zeroes(std.c.timespec);
    if (std.c.clock_gettime(.MONOTONIC, &ts) != 0) return 0;
    const sec: u64 = @intCast(if (ts.sec < 0) 0 else ts.sec);
    const nsec: u64 = @intCast(if (ts.nsec < 0) 0 else ts.nsec);
    return sec *% 1000 + nsec / 1_000_000;
}

pub fn sleepMs(ms: u64) void {
    var ts = std.mem.zeroes(std.c.timespec);
    ts.sec = @intCast(@min(ms / 1000, std.math.maxInt(i64)));
    ts.nsec = @intCast((ms % 1000) * 1_000_000);
    while (std.c.nanosleep(&ts, &ts) != 0 and errnoNow() == c.EINTR) {}
}

// ---------------------------------------------------------------------------
// directories
// ---------------------------------------------------------------------------

const c_dir = @cImport({
    @cInclude("dirent.h");
});

/// Prefix of musl's `struct dirent`: ino_t, off_t, unsigned short d_reclen,
/// unsigned char d_type, then d_name. On both shipped ABIs (x86_64 and
/// mips-musl) that header is 19 bytes. It is derived here instead of hardcoded
/// so a wrong assumption becomes a compile-time or runtime failure rather than
/// silent garbage names: `name_offset` is checked against every record.
const dirent_name_offset = @offsetOf(std.os.linux.dirent64, "name");

extern "c" fn opendir(path: [*:0]const u8) ?*anyopaque;
extern "c" fn readdir(dp: *anyopaque) ?[*]u8;
extern "c" fn closedir(dp: *anyopaque) c_int;

/// Directory listing through libc readdir().
///
/// This is the one place the manager uses the libc directory API, and it is
/// deliberate: hand-parsing getdents output means hardcoding a per-ABI dirent
/// layout, and the raw syscall wrapper is not usable on 32-bit MIPS. readdir
/// returns one record at a time and libc owns the buffer.
pub const Dir = struct {
    dp: *anyopaque,

    pub fn open(path: []const u8) ?Dir {
        const pz = pathZ(path);
        if (!pz.ok) return null;
        const dp = opendir(pz.constPtr()) orelse return null;
        return .{ .dp = dp };
    }

    /// Next entry name, valid until the next call or close. "." and ".." are
    /// returned; callers filter. A record whose declared length cannot hold a
    /// name ends the scan rather than being misread.
    pub fn next(self: *Dir) ?[]const u8 {
        const ent = readdir(self.dp) orelse return null;
        const off = @offsetOf(std.os.linux.dirent64, "reclen");
        const reclen = std.mem.readInt(u16, @ptrCast(ent + off), @import("builtin").target.cpu.arch.endian());
        if (reclen <= dirent_name_offset) return null;
        return std.mem.sliceTo(ent + dirent_name_offset, 0);
    }

    pub fn close(self: *Dir) void {
        _ = closedir(self.dp);
    }
};

// ---------------------------------------------------------------------------
// files
// ---------------------------------------------------------------------------

pub const ReadFileError = error{ NotFound, TooLarge, Io };

/// Read at most dst.len bytes from a regular file, refusing to truncate. Used for
/// small proc files and for the managed key file, where a partial read would be a
/// wrong answer rather than a slow one.
pub fn readBounded(fd: Fd, dst: []u8) ReadFileError!usize {
    var total: usize = 0;
    while (true) {
        if (total >= dst.len) return error.TooLarge;
        const r = std.posix.read(fd, dst[total..]) catch return error.Io;
        if (r == 0) break;
        total += r;
    }
    return total;
}

/// Read at most dst.len bytes; refuse larger files instead of truncating silently.
pub fn readSmallFile(path: []const u8, dst: []u8) ReadFileError![]const u8 {
    const fd = openRead(path) catch return error.NotFound;
    defer _ = std.os.linux.close(fd);
    const total = try readBounded(fd, dst);
    return dst[0..total];
}

pub fn openRead(path: []const u8) !Fd {
    return std.posix.openat(std.posix.AT.FDCWD, path, .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, 0);
}

/// Managed records: do not confuse an inaccessible or malformed path with absence.
pub fn readPrivateRecord(path: []const u8, dst: []u8) ReadFileError![]const u8 {
    const fd = std.posix.openat(std.posix.AT.FDCWD, path, .{
        .ACCMODE = .RDONLY,
        .CLOEXEC = true,
        .NOFOLLOW = true,
        .NONBLOCK = true,
    }, 0) catch |err| return if (err == error.FileNotFound) error.NotFound else error.Io;
    defer closeFd(fd);
    if (ghm_fd_is_regular(fd) != 1) return error.Io;
    return dst[0..try readBounded(fd, dst)];
}

/// Absence is success; all other unlink errors and failed directory barriers are not.
pub fn removeChecked(path: []const u8) !void {
    const pz = pathZ(path);
    if (!pz.ok) return error.NameTooLong;
    if (c.unlink(pz.constPtr()) != 0 and errnoNow() != c.ENOENT) return error.Io;
    if (!syncDirChecked(path)) return error.Io;
}

/// Read-only, never through a symlink. For anything under a world-writable directory
/// (`/tmp`), where the difference between "the file that is there" and "the file this name
/// points at" is the whole security argument.
pub fn openReadNoFollow(path: []const u8) !Fd {
    return std.posix.openat(std.posix.AT.FDCWD, path, .{
        .ACCMODE = .RDONLY,
        .CLOEXEC = true,
        .NOFOLLOW = true,
    }, 0);
}

/// True when `fd` is a regular, unlinked-onto file written by `owner` for `group` to read
/// at exactly `mode`. See the C comment: this is the provenance test a report has to pass
/// before the manager treats it as a fact about the device.
pub fn rootReportOk(fd: Fd, owner: u32, group: u32, mode: u32) bool {
    return ghm_root_report_ok(fd, owner, group, mode) == 1;
}

/// A marker only root can have left: `path` itself (never followed through a symlink) is a
/// regular, single-link file owned by 0:0 with mode 0644. Its content is not read: no
/// other account can create a uid-0 file, which is the whole of the evidence.
pub fn rootMarker(path: []const u8) bool {
    const fd = std.posix.openat(std.posix.AT.FDCWD, path, .{ .ACCMODE = .RDONLY, .NOFOLLOW = true, .NONBLOCK = true, .CLOEXEC = true }, 0) catch return false;
    defer _ = std.os.linux.close(fd);
    return rootReportOk(fd, 0, 0, 0o644);
}

/// A log file the helper may copy from: regular, one link, owned by `owner`, and not
/// group- or world-writable.
pub fn logFileOk(fd: Fd, owner: u32) bool {
    return ghm_log_file_ok(fd, owner) == 1;
}

pub fn fdIsRegular(fd: Fd) bool {
    return ghm_fd_is_regular(fd) == 1;
}

/// Both descriptors name the same regular file (same device and inode).
pub fn sameRegularFile(a: Fd, b: Fd) bool {
    return ghm_same_regular_file(a, b) == 1;
}

extern "c" fn ghm_same_regular_file(a: Fd, b: Fd) c_int;
extern "c" fn ghm_log_file_ok(fd: Fd, owner: u32) c_int;
extern "c" fn ghm_root_report_ok(fd: Fd, owner: u32, group: u32, mode: u32) c_int;
extern "c" fn ghm_fd_is_regular(fd: Fd) c_int;

/// Number of lines in a regular file, or null when it is absent, oversize or
/// unreadable. Bounded by `dst`, which is the manager's own key file limit.
pub fn countLines(path: []const u8, dst: []u8) ?usize {
    const text = readSmallFile(path, dst) catch return null;
    var n: usize = 0;
    var it = std.mem.splitScalar(u8, text, '\n');
    while (it.next()) |line| {
        const t = std.mem.trim(u8, line, " \t\r");
        if (t.len == 0 or t[0] == '#') continue;
        n += 1;
    }
    return n;
}

/// True when `path` yields data on the first read: the witness test for the
/// managed key file. Directories fail the read (EISDIR) and a zero-length file
/// proves nothing, so both answer false.
pub fn regularFile(path: []const u8, dst: []u8) bool {
    const fd = openRead(path) catch return false;
    defer _ = std.os.linux.close(fd);
    const n = std.posix.read(fd, dst) catch return false;
    return n > 0;
}

/// Take ownership of parsed text in `dst`.
///
/// Every record parser in this program is handed the same static buffer its caller
/// read the file into — the parsed fields point into it, which is the whole reason a
/// 4 MiB device can read a settings file without allocating. Copying that text onto
/// itself is an aliasing violation: `@memcpy` notices in Debug and aborts the
/// process, so a file that exists would crash the manager instead of being parsed or
/// refused. This is the one place the rule lives.
pub fn own(dst: []u8, text: []const u8) []const u8 {
    const inside = @intFromPtr(text.ptr) >= @intFromPtr(dst.ptr) and
        @intFromPtr(text.ptr) + text.len <= @intFromPtr(dst.ptr) + dst.len;
    if (inside) return text;
    @memcpy(dst[0..text.len], text);
    return dst[0..text.len];
}

/// Create/replace with mode 0644 — only for deliberately public output (the
/// exported device certificate), never for keys, state or logs.
pub fn openWritePublic(path: []const u8) !Fd {
    return std.posix.openat(
        std.posix.AT.FDCWD,
        path,
        .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true, .CLOEXEC = true },
        0o644,
    );
}

/// Create (or replace) a file with mode 0600 and write the whole buffer.
/// Used for state, keys and certificates: never group/world readable.
pub fn writePrivateFile(path: []const u8, bytes: []const u8) !void {
    const fd = try std.posix.openat(
        std.posix.AT.FDCWD,
        path,
        .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true, .CLOEXEC = true },
        0o600,
    );
    errdefer _ = std.os.linux.close(fd);
    try writeAll(fd, bytes);
    if (std.os.linux.fsync(fd) != 0) return error.Io;
    _ = std.os.linux.close(fd);
    // Re-assert the mode: an existing file keeps its old mode on O_TRUNC.
    if (c.chmod(pathZ(path).constPtr(), 0o600) != 0) return error.Io;
    syncDirFor(path);
}

/// Open for append with mode 0600, creating when absent. The release staging path writes
/// one chunk per request and keeps no descriptor between requests: a descriptor that
/// outlives a killed process is state a file cannot recover from, and O_APPEND means two
/// writers of the same chunk land at the end instead of both at offset zero.
pub fn openAppendPrivate(path: []const u8) !Fd {
    return std.posix.openat(
        std.posix.AT.FDCWD,
        path,
        .{ .ACCMODE = .WRONLY, .CREAT = true, .APPEND = true, .CLOEXEC = true },
        0o600,
    );
}

/// Length of a file, or null when it cannot be opened or sized. Used to reconcile the
/// bytes this process wrote in earlier requests with what the filesystem now holds — the
/// question a chunked upload always has to answer.
///
/// Size comes from libc lseek rather than fstat, for the reason src/status.zig documents:
/// std.os.linux.lseek is 64-bit-only and the cimport leaves `struct stat` opaque on MIPS.
/// This is an equality check only; what a file actually IS gets proven by reading it
/// (src/update.zig re-hashes the bytes), so a non-regular path here cannot pass for real.
pub fn fileSize(path: []const u8) ?u64 {
    const pz = pathZ(path);
    if (!pz.ok) return null;
    const fd = std.posix.openatZ(std.posix.AT.FDCWD, pz.constPtr(), .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, 0) catch
        return null;
    defer closeFd(fd);
    const end = std.c.lseek(fd, 0, 2); // SEEK_END
    if (end < 0) return null;
    return @intCast(end);
}

/// One read(): a short count is normal and null means an error. Streaming a
/// multi-megabyte artifact through a fixed buffer needs exactly this, not `readBounded`.
pub fn readSome(fd: Fd, dst: []u8) ?usize {
    return std.posix.read(fd, dst) catch null;
}

/// fsync one descriptor. Exposed so the staging layer can flush a candidate once, at the
/// point where it becomes durable, instead of on every chunk.
pub fn syncFd(fd: Fd) bool {
    return std.os.linux.fsync(fd) == 0;
}

/// Atomic replacement: write a sibling with 0600, fsync, rename, fsync dir.
/// Directory sync errors are discarded (best-effort).
pub fn writePrivateFileAtomic(dir: []const u8, path: []const u8, bytes: []const u8) !void {
    var tmp: [512]u8 = undefined;
    const tmp_path = std.fmt.bufPrint(&tmp, "{s}/.{s}.new", .{ dir, baseName(path) }) catch return error.NameTooLong;
    const tmp_z = pathZ(tmp_path);
    if (!tmp_z.ok) return error.NameTooLong;
    try writePrivateFile(tmp_path, bytes);
    if (c.rename(tmp_z.constPtr(), pathZ(path).constPtr()) != 0) {
        _ = c.unlink(tmp_z.constPtr());
        return error.Io;
    }
    syncDirFor(path);
}

/// Atomic replacement with checked directory sync: write a sibling with 0600, fsync the
/// file, rename, fsync the directory. Returns an error if any fsync fails. Use this for
/// enrollment journal and pre-image writes where a silent fsync failure would violate the
/// transaction invariant.
pub fn writePrivateFileAtomicChecked(dir: []const u8, path: []const u8, bytes: []const u8) !void {
    var tmp: [512]u8 = undefined;
    const tmp_path = std.fmt.bufPrint(&tmp, "{s}/.{s}.new", .{ dir, baseName(path) }) catch return error.NameTooLong;
    const tmp_z = pathZ(tmp_path);
    if (!tmp_z.ok) return error.NameTooLong;
    try writePrivateFile(tmp_path, bytes);
    if (c.rename(tmp_z.constPtr(), pathZ(path).constPtr()) != 0) {
        _ = c.unlink(tmp_z.constPtr());
        return error.Io;
    }
    // Checked directory sync: fsync failure is an error, not best-effort.
    if (!syncDirChecked(path)) return error.Io;
}

/// Write a file with mode 0644 (root-owned, world-readable). The manager reads
/// published evidence but must not write it; 0644 lets uid 423 read, not modify.
pub fn writePublicFile(path: []const u8, bytes: []const u8) !void {
    const fd = try std.posix.openat(
        std.posix.AT.FDCWD,
        path,
        .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true, .CLOEXEC = true },
        0o644,
    );
    errdefer _ = std.os.linux.close(fd);
    try writeAll(fd, bytes);
    if (std.os.linux.fsync(fd) != 0) return error.Io;
    _ = std.os.linux.close(fd);
    // Re-assert the mode: an existing file keeps its old mode on O_TRUNC.
    if (c.chmod(pathZ(path).constPtr(), 0o644) != 0) return error.Io;
    syncDirFor(path);
}

/// Atomic replacement with mode 0644: write a sibling, fsync, rename, fsync dir.
/// Used to publish root evidence the manager reads (counter, committed record).
pub fn writePublicFileAtomic(dir: []const u8, path: []const u8, bytes: []const u8) !void {
    var tmp: [512]u8 = undefined;
    const tmp_path = std.fmt.bufPrint(&tmp, "{s}/.{s}.new", .{ dir, baseName(path) }) catch return error.NameTooLong;
    const tmp_z = pathZ(tmp_path);
    if (!tmp_z.ok) return error.NameTooLong;
    try writePublicFile(tmp_path, bytes);
    if (c.rename(tmp_z.constPtr(), pathZ(path).constPtr()) != 0) {
        _ = c.unlink(tmp_z.constPtr());
        return error.Io;
    }
    syncDirFor(path);
}

/// Atomic replacement of a report another account reads: the sibling is created fresh
/// (O_EXCL, never through a symlink), given `gid` (when set) and `mode` on the descriptor
/// before a byte is written, then renamed over `path`. For tmpfs reports that are rebuilt
/// on demand, so there is no fsync: a crash loses nothing that the next request does not
/// rewrite.
pub fn writeReportAtomic(path: []const u8, bytes: []const u8, gid: ?u32, mode: u32) !void {
    var tmp: [512]u8 = undefined;
    const dir = dirName(path) catch return error.NameTooLong;
    const tmp_path = std.fmt.bufPrint(&tmp, "{s}/.{s}.new", .{ dir, baseName(path) }) catch return error.NameTooLong;
    const tmp_z = pathZ(tmp_path);
    if (!tmp_z.ok) return error.NameTooLong;
    _ = c.unlink(tmp_z.constPtr());
    const fd = try std.posix.openat(std.posix.AT.FDCWD, tmp_path, .{
        .ACCMODE = .WRONLY,
        .CREAT = true,
        .EXCL = true,
        .NOFOLLOW = true,
        .CLOEXEC = true,
    }, 0o600);
    var ok = false;
    defer if (!ok) {
        _ = c.unlink(tmp_z.constPtr());
    };
    {
        defer _ = std.os.linux.close(fd);
        if (gid) |g| {
            if (c.fchown(fd, @as(c_uint, @bitCast(@as(c_int, -1))), g) != 0) return error.Io;
        }
        if (c.fchmod(fd, @intCast(mode)) != 0) return error.Io;
        try writeAll(fd, bytes);
    }
    if (c.rename(tmp_z.constPtr(), pathZ(path).constPtr()) != 0) return error.Io;
    ok = true;
}

pub fn syncDirFor(path: []const u8) void {
    const dir = dirName(path) catch return;
    if (std.posix.openat(std.posix.AT.FDCWD, dir, .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, 0)) |fd| {
        _ = std.os.linux.fsync(fd);
        _ = std.os.linux.close(fd);
    } else |_| {}
}

/// Checked directory sync: returns false if the directory cannot be opened or fsynced.
/// Use this for transaction-critical writes where silent fsync failure would violate the
/// durability invariant.
pub fn syncDirChecked(path: []const u8) bool {
    const dir = dirName(path) catch return false;
    const fd = std.posix.openat(std.posix.AT.FDCWD, dir, .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, 0) catch return false;
    defer _ = std.os.linux.close(fd);
    return std.os.linux.fsync(fd) == 0;
}

pub fn mkdirPrivate(path: []const u8) !void {
    if (c.mkdir(pathZ(path).constPtr(), 0o700) == 0) return;
    if (errnoNow() == c.EEXIST) return;
    return error.Io;
}

// ---------------------------------------------------------------------------
// enrollment lock
// ---------------------------------------------------------------------------

/// The fixed lock file name for enrollment serialization. Lives in the state directory
/// so it is per-device and per-filesystem.
pub const enroll_lock_name = ".enroll.lock";

/// Try to acquire the enrollment lock. Returns the lock fd on success, or null if
/// another process holds it. The caller must call `enrollUnlock` when done.
///
/// Uses flock(LOCK_EX | LOCK_NB) for non-blocking exclusive lock. The lock is advisory
/// but honored by all enrollment paths (CLI import-bundle, re-enroll, and startup recovery).
pub fn enrollTryLock(state_dir: []const u8) ?Fd {
    var buf: [512]u8 = undefined;
    const path = joinInto(&buf, state_dir, enroll_lock_name) catch return null;
    const fd = std.posix.openat(
        std.posix.AT.FDCWD,
        path,
        .{ .ACCMODE = .WRONLY, .CREAT = true, .CLOEXEC = true },
        0o600,
    ) catch return null;
    // Non-blocking exclusive lock.
    if (c.flock(fd, c.LOCK_EX | c.LOCK_NB) != 0) {
        _ = std.os.linux.close(fd);
        return null;
    }
    return fd;
}

/// Release the enrollment lock. Closes the fd, which also releases the flock.
pub fn enrollUnlock(fd: Fd) void {
    _ = c.flock(fd, c.LOCK_UN);
    _ = std.os.linux.close(fd);
}

/// Create a directory with mode 0755 (root-owned, world-readable). Used for the
/// parent of root-published evidence the manager reads but must not write.
pub fn mkdirPublic(path: []const u8) !void {
    if (c.mkdir(pathZ(path).constPtr(), 0o755) == 0) return;
    if (errnoNow() == c.EEXIST) return;
    return error.Io;
}

pub fn chmodPrivate(path: []const u8) !void {
    if (c.chmod(pathZ(path).constPtr(), 0o600) != 0) return error.Io;
}

/// Fixed-argv diagnostics. Every element comes from compile-time constants, so
/// echoing the command leaks nothing the operator did not configure, and the
/// operator can see what a dry run would do instead of trusting a label.
pub fn logExec(argv: [*:null]const ?[*:0]const u8) void {
    var buf: [256]u8 = undefined;
    const prefix = "helper: exec";
    @memcpy(buf[0..prefix.len], prefix);
    var n: usize = prefix.len;
    var i: usize = 0;
    while (i < 4) : (i += 1) {
        const arg = argv[i] orelse break;
        const text = std.mem.sliceTo(arg, 0);
        if (n + text.len + 2 > buf.len) break;
        buf[n] = ' ';
        n += 1;
        @memcpy(buf[n .. n + text.len], text);
        n += text.len;
    }
    buf[n] = '\n';
    writeAll(stderr, buf[0 .. n + 1]) catch {};
}

pub fn baseName(path: []const u8) []const u8 {
    if (std.mem.lastIndexOfScalar(u8, path, '/')) |i| return path[i + 1 ..];
    return path;
}

pub const JoinError = error{BadPath};

/// Join a directory and a single file name. Refuses separators in the name so a
/// parsed value can never become a path.
pub fn joinInto(dst: []u8, dir: []const u8, name: []const u8) JoinError![]const u8 {
    if (dir.len == 0 or name.len == 0) return error.BadPath;
    if (std.mem.indexOfScalar(u8, name, '/') != null) return error.BadPath;
    if (std.mem.indexOfScalar(u8, name, 0) != null) return error.BadPath;
    if (std.mem.endsWith(u8, dir, "/")) {
        return std.fmt.bufPrint(dst, "{s}{s}", .{ dir, name }) catch error.BadPath;
    }
    return std.fmt.bufPrint(dst, "{s}/{s}", .{ dir, name }) catch error.BadPath;
}

pub fn remove(path: []const u8) void {
    const pz = pathZ(path);
    if (!pz.ok) return;
    _ = std.os.linux.unlink(pz.constPtr());
}

pub fn dirName(path: []const u8) ![]const u8 {
    const i = std.mem.lastIndexOfScalar(u8, path, '/') orelse return error.NameTooLong;
    if (i == 0) return "/";
    return path[0..i];
}

/// Stack-allocated NUL-terminated copy of a path, bounded like everything else.
pub const PathZ = struct {
    buf: [512]u8 = [_]u8{0} ** 512,
    len: usize = 0,
    ok: bool = false,

    pub fn constPtr(self: *const PathZ) [*:0]const u8 {
        return @as([*:0]const u8, @ptrCast(&self.buf));
    }
};

pub fn pathZ(text: []const u8) PathZ {
    var p: PathZ = .{};
    if (text.len == 0 or text.len >= p.buf.len) return p;
    @memcpy(p.buf[0..text.len], text);
    p.buf[text.len] = 0;
    p.len = text.len;
    p.ok = true;
    return p;
}

// ---------------------------------------------------------------------------
// descriptors
// ---------------------------------------------------------------------------

pub fn writeAll(fd: Fd, bytes: []const u8) !void {
    var off: usize = 0;
    while (off < bytes.len) {
        const n = std.os.linux.write(fd, bytes[off..].ptr, bytes.len - off);
        const r: isize = @bitCast(n);
        if (r < 0) {
            if (-r == c.EINTR) continue;
            return error.Io;
        }
        if (r == 0) return error.Io;
        off += @intCast(r);
    }
}

/// Filesystem space via statvfs.
///
/// The struct is declared here rather than taken from the C import because Zig
/// leaves musl's stat types opaque on MIPS, which is exactly the target this has
/// to work on. The declaration follows musl (`unsigned long` words, `fsblkcnt_t`
/// counters, 64-bit counters where a word is 32 bits) and was checked against
/// `df` on x86_64 and under qemu-mips: f_bsize, f_blocks and f_bavail come out
/// identical on both. Only those three fields are read.
const Statvfs = extern struct {
    f_bsize: c_ulong,
    f_frsize: c_ulong,
    f_blocks: BlkCnt,
    f_bfree: BlkCnt,
    f_bavail: BlkCnt,
    f_files: BlkCnt,
    f_ffree: BlkCnt,
    f_favail: BlkCnt,
    f_fsid: c_ulong,
    f_flag: c_ulong,
    f_namemax: c_ulong,
    f_reserved: [6]c_int,
};

/// musl widens the block counters to 64-bit on ABIs whose word is 32-bit.
const BlkCnt = if (@bitSizeOf(usize) == 64) c_ulong else u64;

extern "c" fn statvfs(path: [*:0]const u8, buf: *Statvfs) c_int;

pub const Space = struct { free: u64, total: u64 };

/// Free space on the filesystem holding `path`. On the device this is the
/// writable overlay, which is what runs out first.
pub fn statfsSpace(path: []const u8) ?Space {
    const pz = pathZ(path);
    if (!pz.ok) return null;
    var st: Statvfs = undefined;
    if (statvfs(pz.constPtr(), &st) != 0) return null;
    const bsize: u64 = @intCast(if (st.f_bsize == 0) 1 else st.f_bsize);
    const free: u64 = @intCast(st.f_bavail);
    const total: u64 = @intCast(st.f_blocks);
    return .{ .free = free *% bsize, .total = total *% bsize };
}

pub const PollResult = struct {
    readable: bool = false,
    writable: bool = false,
    error_: bool = false,
    hangup: bool = false,
    timeout: bool = false,
};

/// readlink into `buf`; null on any error (the helper's peer-executable check
/// must fail closed rather than guess).
pub fn readlinkInto(path: [*:0]const u8, buf: []u8) ?[]const u8 {
    const n = c.readlink(path, buf.ptr, buf.len);
    if (n < 0) return null;
    return buf[0..@intCast(n)];
}

pub fn poll(fd: Fd, want_read: bool, want_write: bool, timeout_ms: u64) PollResult {
    var events: c_short = 0;
    if (want_read) events |= c.POLLIN;
    if (want_write) events |= c.POLLOUT;
    var pfd = c.struct_pollfd{
        .fd = fd,
        .events = events,
        .revents = 0,
    };
    const r = c.poll(&pfd, 1, @intCast(@min(timeout_ms, 2_000_000_000)));
    if (r < 0) return .{ .error_ = true };
    if (r == 0) return .{ .timeout = true };
    return .{
        .readable = pfd.revents & c.POLLIN != 0,
        .writable = pfd.revents & c.POLLOUT != 0,
        .error_ = pfd.revents & c.POLLERR != 0,
        .hangup = pfd.revents & c.POLLHUP != 0,
    };
}

pub const IoError = error{ WouldBlock, Closed, Io };

pub fn recvSome(fd: Fd, buf: []u8, deadline_ms: u64) IoError!usize {
    while (true) {
        const now = monotonicMs();
        if (now >= deadline_ms) return error.Io;
        const wait = deadline_ms - now;
        const pr = poll(fd, true, false, @min(wait, 1000));
        if (pr.timeout) continue;
        if (pr.error_) return error.Io;
        const n = c.recv(fd, buf.ptr, buf.len, c.MSG_DONTWAIT);
        if (n < 0) {
            const e = errnoNow();
            if (e == c.EAGAIN or e == c.EWOULDBLOCK or e == c.EINTR) continue;
            return error.Io;
        }
        if (n == 0) return error.Closed;
        return @intCast(n);
    }
}

/// One nonblocking read: `WouldBlock` when nothing is waiting, `Closed` at EOF. The
/// HTTPS server uses it while a connection sits idle, so a silent client costs a
/// poll slot rather than the whole accept loop.
pub fn recvNow(fd: Fd, buf: []u8) IoError!usize {
    while (true) {
        const n = c.recv(fd, buf.ptr, buf.len, c.MSG_DONTWAIT);
        if (n < 0) {
            const e = errnoNow();
            if (e == c.EINTR) continue;
            if (e == c.EAGAIN or e == c.EWOULDBLOCK) return error.WouldBlock;
            return error.Io;
        }
        if (n == 0) return error.Closed;
        return @intCast(n);
    }
}

pub const PollFd = c.struct_pollfd;
pub const poll_in: c_short = c.POLLIN;
pub const poll_err: c_short = c.POLLERR;
pub const poll_hup: c_short = c.POLLHUP;
pub const poll_nval: c_short = c.POLLNVAL;

/// poll() over several descriptors. Returns the number ready, 0 on timeout, and 0 on
/// EINTR as well: every caller re-polls in a loop, and a signal is not an error.
pub fn pollMany(fds: []PollFd, timeout_ms: u64) usize {
    const r = c.poll(fds.ptr, @intCast(fds.len), @intCast(@min(timeout_ms, 2_000_000_000)));
    if (r <= 0) return 0;
    return @intCast(r);
}

/// Accept one pending connection without waiting. The listener is nonblocking, so a
/// client that reset between poll() and accept() cannot park the server in accept().
pub fn acceptNow(fd: Fd) AcceptError!Fd {
    while (true) {
        const client = c.accept(fd, null, null);
        if (client >= 0) return client;
        const e = errnoNow();
        if (e == c.EINTR) continue;
        if (e == c.EAGAIN or e == c.EWOULDBLOCK) return error.WouldBlock;
        // A connection aborted before accept is the client's problem, not the listener's.
        if (e == c.ECONNABORTED) return error.WouldBlock;
        return error.Io;
    }
}

pub fn setNonblocking(fd: Fd) bool {
    const flags: c_int = c.fcntl(fd, c.F_GETFL, @as(c_int, 0));
    if (flags < 0) return false;
    return c.fcntl(fd, c.F_SETFL, flags | c.O_NONBLOCK) == 0;
}

/// Send each write as soon as it is made. The HTTPS server writes whole TLS records,
/// and without this the short last segment of a response waits for the peer's
/// delayed ACK (about 40 ms) on every reply over a kept-alive connection.
pub fn setNoDelay(fd: Fd) void {
    const one: c_int = 1;
    _ = c.setsockopt(fd, c.IPPROTO_TCP, c.TCP_NODELAY, &one, @sizeOf(c_int));
}

pub fn sendAll(fd: Fd, bytes: []const u8, deadline_ms: u64) IoError!void {
    var off: usize = 0;
    while (off < bytes.len) {
        const now = monotonicMs();
        if (now >= deadline_ms) return error.Io;
        const pr = poll(fd, false, true, @min(deadline_ms - now, 1000));
        if (pr.timeout) continue;
        if (pr.error_) return error.Io;
        const n = c.send(fd, bytes[off..].ptr, bytes.len - off, c.MSG_NOSIGNAL);
        if (n < 0) {
            const e = errnoNow();
            if (e == c.EAGAIN or e == c.EWOULDBLOCK or e == c.EINTR) continue;
            return error.Io;
        }
        off += @intCast(n);
    }
}

// ---------------------------------------------------------------------------
// sockets
// ---------------------------------------------------------------------------

pub const BindError = error{ BadAddress, Io, NameTooLong };

/// Parse a dotted-quad into 4 network-order octets. No DNS: the manager never
/// resolves names (getaddrinfo would add a network-facing parser).
pub fn parseIpv4(text: []const u8) ?[4]u8 {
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

pub fn formatIpv4(dst: []u8, octets: [4]u8) ?[]const u8 {
    var tmp: [16]u8 = undefined;
    const s = std.fmt.bufPrint(&tmp, "{d}.{d}.{d}.{d}", .{ octets[0], octets[1], octets[2], octets[3] }) catch return null;
    if (dst.len < s.len) return null;
    @memcpy(dst[0..s.len], s);
    return dst[0..s.len];
}

/// True when the Host header value is a literal IPv4 address (with or without a
/// port). Used by the Host policy: literal addresses are allowed because DNS
/// rebinding needs a name.
pub fn isIpv4Literal(host: []const u8) bool {
    const h = stripPort(host) orelse return false;
    return parseIpv4(h) != null;
}

pub fn stripPort(host: []const u8) ?[]const u8 {
    // Only IPv4 literals and names here: no IPv6 bracket parsing in M2 (the
    // manager binds AF_INET only), so the first ':' delimits the port.
    if (host.len == 0) return null;
    if (std.mem.indexOfScalar(u8, host, ':')) |i| return host[0..i];
    return host;
}

/// AF_INET listener. Port 0 lets the kernel choose (used by tests); the bound
/// port is returned.
pub fn listenTcp(address: []const u8, port: u16, backlog: u32) struct { fd: Fd, port: u16 } {
    const fd = c.socket(c.AF_INET, c.SOCK_STREAM, 0);
    if (fd < 0) return .{ .fd = invalid_fd, .port = 0 };
    var one: c_int = 1;
    _ = c.setsockopt(fd, c.SOL_SOCKET, c.SO_REUSEADDR, &one, @sizeOf(c_int));

    var addr = SockAddrIn{
        .family = @intCast(c.AF_INET),
        .port = .{ 0, 0 },
        .addr = .{ 0, 0, 0, 0 },
        .zero = .{0} ** 8,
    };
    std.mem.writeInt(u16, &addr.port, port, .big);
    if (address.len == 0 or std.mem.eql(u8, address, "0.0.0.0")) {
        addr.addr = .{ 0, 0, 0, 0 }; // INADDR_ANY
    } else if (parseIpv4(address)) |v| {
        addr.addr = v;
    } else {
        _ = std.os.linux.close(fd);
        return .{ .fd = invalid_fd, .port = 0 };
    }

    if (c.bind(fd, @ptrCast(&addr), @sizeOf(SockAddrIn)) != 0) {
        _ = std.os.linux.close(fd);
        return .{ .fd = invalid_fd, .port = 0 };
    }
    if (c.listen(fd, @intCast(backlog)) != 0) {
        _ = std.os.linux.close(fd);
        return .{ .fd = invalid_fd, .port = 0 };
    }
    var bound: SockAddrIn = undefined;
    var len: c.socklen_t = @sizeOf(SockAddrIn);
    if (c.getsockname(fd, @ptrCast(&bound), &len) == 0) {
        return .{ .fd = fd, .port = std.mem.readInt(u16, &bound.port, .big) };
    }
    return .{ .fd = fd, .port = port };
}

/// Connect an AF_INET stream socket, honouring `timeout_ms` for the handshake.
/// Only used by the test client (tls-probe): the manager itself never connects
/// out, which keeps its attack surface to the listener.
pub fn connectTcp(address: []const u8, port: u16, timeout_ms: u64) ?Fd {
    const octets = parseIpv4(address) orelse return null; // no DNS by design
    const fd = c.socket(c.AF_INET, c.SOCK_STREAM, 0);
    if (fd < 0) return null;
    var addr = SockAddrIn{
        .family = @intCast(c.AF_INET),
        .port = .{ 0, 0 },
        .addr = octets,
        .zero = .{0} ** 8,
    };
    std.mem.writeInt(u16, &addr.port, port, .big);

    // Non-blocking connect, then poll for writability and read SO_ERROR. No
    // blocking wait that a dead listener could turn into a hang.
    var flags: c_int = c.fcntl(fd, c.F_GETFL, @as(c_int, 0));
    _ = c.fcntl(fd, c.F_SETFL, flags | c.O_NONBLOCK);
    const r = c.connect(fd, @ptrCast(&addr), @sizeOf(SockAddrIn));
    if (r != 0) {
        const e = errnoNow();
        if (e != c.EINPROGRESS and e != c.EWOULDBLOCK) {
            closeFd(fd);
            return null;
        }
        const pr = poll(fd, false, true, timeout_ms);
        if (!pr.writable) {
            closeFd(fd);
            return null;
        }
        var err: c_int = 0;
        var len: c.socklen_t = @sizeOf(c_int);
        if (c.getsockopt(fd, c.SOL_SOCKET, c.SO_ERROR, &err, &len) != 0 or err != 0) {
            closeFd(fd);
            return null;
        }
    }
    flags = c.fcntl(fd, c.F_GETFL, @as(c_int, 0));
    _ = c.fcntl(fd, c.F_SETFL, flags & ~c.O_NONBLOCK);
    return fd;
}

pub fn listenUnix(path: []const u8, backlog: u32) BindError!Fd {
    const fd = c.socket(c.AF_UNIX, c.SOCK_STREAM, 0);
    if (fd < 0) return error.Io;
    const pz = pathZ(path);
    if (!pz.ok) {
        _ = std.os.linux.close(fd);
        return error.NameTooLong;
    }
    var addr: SockAddrUn = .{ .family = @intCast(c.AF_UNIX), .path = [_]u8{0} ** 108 };
    @memcpy(addr.path[0..path.len], path);

    // A stale socket from a crashed helper would otherwise block startup. Only
    // ever unlinking the operator-configured path, never a parsed value.
    _ = c.unlink(pz.constPtr());

    if (c.bind(fd, @ptrCast(&addr), @sizeOf(SockAddrUn)) != 0) {
        _ = std.os.linux.close(fd);
        return error.Io;
    }
    if (c.chmod(pz.constPtr(), 0o660) != 0) {
        _ = std.os.linux.close(fd);
        return error.Io;
    }
    if (c.listen(fd, @intCast(backlog)) != 0) {
        _ = std.os.linux.close(fd);
        return error.Io;
    }
    return fd;
}

/// Change the group of an existing path without altering its owner. The uid
/// argument is passed as -1 (no change); only the gid is set. Returns true on
/// success, false if the chown syscall failed. The caller must have permission
/// (root on Linux, or the file owner with appropriate capabilities).
pub fn chownGroup(path: []const u8, gid: u32) bool {
    const pz = pathZ(path);
    if (!pz.ok) return false;
    return c.chown(pz.constPtr(), @as(c_uint, @bitCast(@as(c_int, -1))), gid) == 0;
}

pub const AcceptError = error{ WouldBlock, Io };

pub fn accept(fd: Fd, timeout_ms: u64) AcceptError!Fd {
    const deadline = monotonicMs() +% timeout_ms;
    while (true) {
        const now = monotonicMs();
        if (now >= deadline) return error.WouldBlock;
        const pr = poll(fd, true, false, @min(deadline - now, 1000));
        if (pr.timeout) continue;
        if (pr.error_) return error.Io;
        const client = c.accept(fd, null, null);
        if (client < 0) {
            const e = errnoNow();
            if (e == c.EAGAIN or e == c.EWOULDBLOCK or e == c.EINTR) continue;
            return error.Io;
        }
        return client;
    }
}

/// The local address an accepted connection arrived at. This is what makes
/// "confirm only from the new access path" checkable: it comes from the kernel, so
/// a client cannot claim a different address than the one it connected to.
pub fn localIpv4(fd: Fd) ?[4]u8 {
    var addr = SockAddrIn{ .family = 0, .port = [2]u8{ 0, 0 }, .addr = [4]u8{ 0, 0, 0, 0 }, .zero = [_]u8{0} ** 8 };
    var len: c.socklen_t = @sizeOf(SockAddrIn);
    if (c.getsockname(fd, @ptrCast(&addr), &len) != 0) return null;
    if (addr.family != c.AF_INET) return null;
    // sin_addr is already network byte order, and [4]u8 in that order is exactly
    // what parseIpv4/formatIpv4 use elsewhere here.
    return addr.addr;
}

pub fn peerCred(fd: Fd) ?Cred {
    var cred = Cred{ .pid = 0, .uid = 0, .gid = 0 };
    var len: c.socklen_t = @sizeOf(Cred);
    if (c.getsockopt(fd, c.SOL_SOCKET, c.SO_PEERCRED, &cred, &len) != 0) return null;
    if (len < @sizeOf(Cred)) return null;
    return cred;
}

pub fn closeFd(fd: Fd) void {
    _ = std.os.linux.close(fd);
}

pub fn pidSelf() c_int {
    return std.c.getpid();
}

pub fn uidSelf() u32 {
    return std.c.getuid();
}

pub fn gidSelf() u32 {
    return std.c.getgid();
}

/// True when `path` is a real directory (never a symlink), owned by `owner`, mode 0700.
/// This is the check the unprivileged importer makes about the trees it is about to
/// write into, and it is deliberately made through a descriptor rather than a path-based
/// stat: the point is that the object *this* process will write to is the one that was
/// approved. Backed by the same C `fd_meta` the update handoff uses, because `struct
/// stat` has a different layout on the two shipped ABIs and this must not guess.
pub fn directoryOwnedPrivate(path: []const u8, owner: u32) bool {
    return ghm_state_directory_ok(pathZ(path).constPtr(), owner) == 1;
}

extern "c" fn ghm_state_directory_ok(path: [*:0]const u8, owner: u32) c_int;

/// True when `path` is absent (the caller will create it as its own) or is a real directory,
/// reached without following a symlink, owned by `owner`. The mode is deliberately not part of
/// this question: what has to be true for every verb that writes owner material is that the
/// account which will read those records back owns the tree, and the suites build their own
/// scratch state directories at the host's default mode. A tree owned by somebody else is a
/// refusal, because writing into it produces exactly the device R02 describes: it accepts a
/// password, and then the service ignores it because it cannot read the verifier.
pub fn directoryOwned(path: []const u8, owner: u32) bool {
    return ghm_directory_owned_by(pathZ(path).constPtr(), owner) == 1;
}

extern "c" fn ghm_directory_owned_by(path: [*:0]const u8, owner: u32) c_int;

// ---------------------------------------------------------------------------
// process helpers (privileged helper only; argv always compile-time fixed)
// ---------------------------------------------------------------------------

/// fork + execve with a fixed, NUL-terminated argv. No shell, no string
/// construction, empty environment. Returns the wait status, or null when the
/// child had to be killed after `timeout_ms`.
pub fn runFixed(argv: [*:null]const ?[*:0]const u8, timeout_ms: u64) ?u32 {
    const path = argv[0] orelse return null;
    var envp = [_:null]?[*:0]const u8{null};
    const pid_raw = std.os.linux.fork();
    const pid: i32 = @bitCast(@as(u32, @truncate(pid_raw)));
    if (pid < 0) return null;
    if (pid == 0) {
        // Own session and process group, before execve: a script is not one process. `/etc/init.d`
        // helpers and anything they leave behind inherit this group, so the timeout below can clean
        // the whole tree instead of orphaning the children of a killed shell.
        _ = std.os.linux.setsid();
        // Child: no buffered I/O, no cleanup. execve failing exits 127, which the
        // parent reports as a generic error without echoing the path.
        _ = std.os.linux.execve(path, argv, &envp);
        std.os.linux.exit_group(127);
    }
    const deadline = monotonicMs() +% timeout_ms;
    while (monotonicMs() < deadline) {
        var status: u32 = 0;
        const w = std.os.linux.waitpid(pid, &status, std.os.linux.W.NOHANG);
        const wr: i32 = @bitCast(@as(u32, @truncate(w)));
        if (wr == pid) return status;
        if (wr < 0) return null;
        sleepMs(20);
    }
    // Timed out. Kill the group the child leads (its script's children included), then the child
    // itself in case setsid did not happen, then reap. A hung helper must not be able to keep the
    // manager waiting, and must not be able to leave a root-owned process behind either.
    _ = std.os.linux.kill(-pid, .KILL);
    _ = std.os.linux.kill(pid, .KILL);
    var status: u32 = 0;
    _ = std.os.linux.waitpid(pid, &status, 0);
    return null;
}

/// `runFixed` for a root script whose output is evidence: stdout and stderr go to `out_fd`
/// (a file root just created in its own directory), stdin is /dev/null, and the environment is
/// the fixed `envp` the caller passes, never this process's own. Same session, timeout and
/// group kill as `runFixed`.
pub fn runCapture(argv: [*:null]const ?[*:0]const u8, envp: [*:null]const ?[*:0]const u8, out_fd: Fd, timeout_ms: u64) ?u32 {
    const path = argv[0] orelse return null;
    const pid_raw = std.os.linux.fork();
    const pid: i32 = @bitCast(@as(u32, @truncate(pid_raw)));
    if (pid < 0) return null;
    if (pid == 0) {
        _ = std.os.linux.setsid();
        const devnull = c.open("/dev/null", c.O_RDONLY);
        if (devnull < 0) std.os.linux.exit_group(127);
        if (c.dup2(devnull, 0) < 0 or c.dup2(out_fd, 1) < 0 or c.dup2(out_fd, 2) < 0) std.os.linux.exit_group(127);
        _ = std.os.linux.execve(path, argv, envp);
        std.os.linux.exit_group(127);
    }
    const deadline = monotonicMs() +% timeout_ms;
    while (monotonicMs() < deadline) {
        var status: u32 = 0;
        const w = std.os.linux.waitpid(pid, &status, std.os.linux.W.NOHANG);
        const wr: i32 = @bitCast(@as(u32, @truncate(w)));
        if (wr == pid) return status;
        if (wr < 0) return null;
        sleepMs(50);
    }
    _ = std.os.linux.kill(-pid, .KILL);
    _ = std.os.linux.kill(pid, .KILL);
    var status: u32 = 0;
    _ = std.os.linux.waitpid(pid, &status, 0);
    return null;
}

/// Opens (creating 0600, never through a link) and takes a non-blocking exclusive flock on
/// `path`. Null when it cannot be opened or somebody else holds it. Not close-on-exec: the
/// base installer hands this exact descriptor to its detached runner.
pub fn lockFileNoWait(path: []const u8) ?Fd {
    const fd = std.posix.openat(std.posix.AT.FDCWD, path, .{
        .ACCMODE = .WRONLY,
        .CREAT = true,
        .NOFOLLOW = true,
    }, 0o600) catch return null;
    if (c.flock(fd, c.LOCK_EX | c.LOCK_NB) != 0) {
        _ = std.os.linux.close(fd);
        return null;
    }
    return fd;
}

/// A non-blocking exclusive flock on an already open descriptor. Succeeds when this open file
/// description already holds it, which is how an inherited lock is proved.
pub fn lockHeld(fd: Fd) bool {
    return c.flock(fd, c.LOCK_EX | c.LOCK_NB) == 0;
}

/// Bytes the kernel reports as available to new allocations (/proc/meminfo MemAvailable).
pub fn memAvailable(meminfo_path: []const u8) ?u64 {
    var buf: [4096]u8 = undefined;
    const text = readSmallFile(meminfo_path, &buf) catch return null;
    var it = std.mem.splitScalar(u8, text, '\n');
    while (it.next()) |line| {
        if (!std.mem.startsWith(u8, line, "MemAvailable:")) continue;
        var rest = std.mem.trim(u8, line["MemAvailable:".len..], " \t");
        if (!std.mem.endsWith(u8, rest, " kB")) return null;
        rest = std.mem.trimEnd(u8, rest[0 .. rest.len - 3], " ");
        const kb = std.fmt.parseInt(u64, rest, 10) catch return null;
        return std.math.mul(u64, kb, 1024) catch null;
    }
    return null;
}

/// True when a wait status means "exited normally with code 0".
pub fn exitOk(status: u32) bool {
    const raw: u16 = @truncate(status);
    // WIFEXITED: low 7 bits of the flags byte are zero; WEXITSTATUS: high byte.
    if ((raw & 0x7f) != 0) return false;
    return (raw >> 8) == 0;
}

// ---------------------------------------------------------------------------
// logging: fixed prefixes plus numbers/hex the manager produced itself.
// Never log request-controlled strings, credentials or tokens.
// ---------------------------------------------------------------------------

const stderr: Fd = 2;

pub fn logMsg(tag: []const u8, msg: []const u8) void {
    var buf: [256]u8 = undefined;
    const line = std.fmt.bufPrint(&buf, "{s}: {s}\n", .{ tag, msg }) catch return;
    writeAll(stderr, line) catch {};
}

pub fn logNum(tag: []const u8, msg: []const u8, value: i64) void {
    var buf: [256]u8 = undefined;
    const line = std.fmt.bufPrint(&buf, "{s}: {s}={d}\n", .{ tag, msg, value }) catch return;
    writeAll(stderr, line) catch {};
}

pub fn logCode(tag: []const u8, msg: []const u8, code: i32) void {
    var buf: [256]u8 = undefined;
    const line = std.fmt.bufPrint(&buf, "{s}: {s} (-0x{x:0>4})\n", .{ tag, msg, @as(u32, @bitCast(-code)) }) catch return;
    writeAll(stderr, line) catch {};
}

pub fn logHex(tag: []const u8, msg: []const u8, bytes: []const u8) void {
    var buf: [256]u8 = undefined;
    var hex: [48]u8 = undefined;
    const shown = if (bytes.len > 24) bytes[0..24] else bytes;
    const h = @import("ct.zig").hexEncode(&hex, shown) catch return;
    const line = std.fmt.bufPrint(&buf, "{s}: {s} {s}\n", .{ tag, msg, h }) catch return;
    writeAll(stderr, line) catch {};
}

test "ipv4 parse and format" {
    const v = parseIpv4("192.168.4.1").?;
    var buf: [16]u8 = undefined;
    try std.testing.expectEqualStrings("192.168.4.1", formatIpv4(&buf, v).?);
    try std.testing.expectEqual(@as(?[4]u8, null), parseIpv4("192.168.4"));
    try std.testing.expectEqual(@as(?[4]u8, null), parseIpv4("256.0.0.1"));
    try std.testing.expectEqual(@as(?[4]u8, null), parseIpv4("1.2.3.4.5"));
    try std.testing.expectEqual(@as(?[4]u8, null), parseIpv4("1.2.3.a"));
    try std.testing.expect(isIpv4Literal("192.168.4.1:8443"));
    try std.testing.expect(!isIpv4Literal("attacker.example"));
    try std.testing.expectEqualStrings("evil.example", stripPort("evil.example:8443").?);
}

test "enrollment lock name is fixed" {
    // The lock file name is a compile-time constant.
    try std.testing.expectEqualStrings(".enroll.lock", enroll_lock_name);
}

test "readPrivateRecord absent is NotFound" {
    var buf: [64]u8 = undefined;
    const r = readPrivateRecord("/tmp/opencode/definitely-absent-xyz/state", &buf);
    try std.testing.expectError(error.NotFound, r);
}
