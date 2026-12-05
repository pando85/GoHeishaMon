//! `base-preseed`: the root-only verb that turns the device's live state into the overlay tail
//! of the inactive rootfs slot, for an A/B base update (docs/cz-taw1b-ab-base-update.md).
//!
//! A slot partition is [squashfs][0xff to the erase block][JFFS2 preseed][0xff to the end]. The
//! squashfs is the new base image; this verb writes everything after it: the padding, a JFFS2
//! image of the files in `rules` below as they are on the running system right now, and the
//! padding to the end of the partition. `gh_base_slot.sh` concatenates the two and writes them
//! to the inactive slot. Nothing it reads or writes leaves the device.
//!
//! What it carries is a fixed table, not a request. The table is the host builder's allowlist
//! (scripts/build-preseed-overlay.sh) plus the private material that builder must never see:
//! the device identity and TLS key (so the certificate, and every browser's pin of it, survive
//! the update), the manager's owner state and settings records (so the device stays enrolled),
//! and the SSH host key (so every SSH client's known_hosts entry stays valid). It writes four
//! files of its own: `trial-state` = trial, so the new slot boots armed and the trial gate
//! reverts it unless the owner commits, `trial-window`, and the two monotonic floors
//! (src/counter_floor.zig):
//! * `base-counter`: the larger of `--base-counter` (the release being installed) and the floors
//!   the running slot has, so the new slot refuses that base release and every older one;
//! * `app-counter-floor`: the larger of root's committed app counter, its published mirror and
//!   the running slot's floors, so the new slot refuses every app release this device has
//!   already moved past, even though its own transaction records start empty.
//!
//! What it does not carry, and why:
//! * the app update records themselves (`update-counter`, `update-status`, `known-app`,
//!   `app-previous`, staged candidates, `root-txn`): they describe an app installed into the
//!   *old* slot's overlay; the new base boots its own collector from /rom, and a record naming a
//!   binary that is not there would make the manager adopt a version the device is not running.
//!   Only their counter crosses, as the floor above;
//! * transaction scratch (`candidate-*`, `rollback-*`, `provision-*`, `upload-*`, the
//!   enrolment journal and its pre-images, SSH key requests): a base update is refused while an
//!   enrolment is unfinished, and the rest is meaningless outside the boot that made it;
//! * `entropy-seed`: one seed must not start two boot histories (the old slot keeps its copy);
//! * `/etc/shadow` and every other file: the host builder's forbidden list stays forbidden.
//!
//! Every source is opened under the root path one component at a time with O_NOFOLLOW, must be
//! a regular file with exactly one link, and must belong to the owner the table expects. That is
//! what stops a compromised manager (uid 423, which owns /etc/gh/manager and /etc/gh/identity)
//! from turning this root-run copy into a read of someone else's file: a symlink is refused, a
//! hard link to a root file is refused twice (two links, wrong owner), and whatever it plants
//! under its own name lands in the new slot under its own name, owner and 0600 mode, which it
//! could already write.

const std = @import("std");
const app = @import("app.zig");
const ct = @import("ct.zig");
const sys = @import("sys.zig");
const jffs2 = @import("jffs2.zig");
const counter_floor = @import("counter_floor.zig");
const verify = @import("update_verify.zig");

/// One rootfs slot partition (mtdparts `6464k(rootfs…)`), and the flash erase block.
pub const partition_bytes: u32 = 6464 * 1024;
pub const erase_block: u32 = 64 * 1024;
/// The overlay must keep this many erase blocks free beyond the preseed: JFFS2 needs spare
/// blocks to garbage-collect into, the same reserve the app updater keeps (app.zig).
pub const reserve_blocks: u32 = app.update_erase_reserve_blocks;
/// A real base squashfs is 5-6 MB. Anything far smaller is not one, and bounding it from below
/// bounds the 0xff tail this writes.
pub const min_squashfs_bytes: u32 = 1024 * 1024;
pub const max_file_bytes = 16 * 1024;
pub const max_preseed_bytes = 4 * erase_block;
pub const default_trial_window: u32 = 600;
pub const min_trial_window: u32 = 60; // gh_trial_gate.sh MIN_WINDOW
pub const max_trial_window: u32 = 86400; // gh_trial_gate.sh MAX_WINDOW

const mgr: u16 = @intCast(app.manager_uid);
const col: u16 = @intCast(app.collector_uid);

const Source = enum { live, trial_state, trial_window, base_counter, app_floor };

pub const Rule = struct {
    path: []const u8,
    kind: jffs2.Kind,
    perm: u16,
    uid: u16,
    gid: u16,
    required: bool = false,
    source: Source = .live,
};

fn dir(path: []const u8, perm: u16, uid: u16, gid: u16) Rule {
    return .{ .path = path, .kind = .dir, .perm = perm, .uid = uid, .gid = gid };
}

fn file(path: []const u8, perm: u16, uid: u16, gid: u16) Rule {
    return .{ .path = path, .kind = .file, .perm = perm, .uid = uid, .gid = gid };
}

/// The whole carried set. Directory modes are the ones the base image and the manager's init
/// script create (etc/init.d/goheishamon-manager prepare_dirs: identity and manager 0700
/// ghmmanager); file modes are the ones their writers use. The owner is both what the source
/// must have and what the copy gets.
pub const rules = [_]Rule{
    dir("etc", 0o755, 0, 0),
    dir("etc/config", 0o755, 0, 0),
    dir("etc/dropbear", 0o755, 0, 0),
    dir("etc/gh", 0o755, 0, 0),
    dir("etc/gh/identity", 0o700, mgr, mgr),
    dir("etc/gh/manager", 0o700, mgr, mgr),
    dir("etc/gh/mqtt-tls", 0o750, 0, col),
    dir("etc/gh/mqtt-tls/a", 0o750, 0, col),
    dir("etc/gh/mqtt-tls/b", 0o750, 0, col),

    file("etc/config/network", 0o644, 0, 0),
    file("etc/config/wireless", 0o644, 0, 0),
    file("etc/config/dropbear", 0o644, 0, 0),
    file("etc/config/system", 0o644, 0, 0),
    file("etc/config/goheishamon.toml", 0o640, 0, col),
    .{ .path = "etc/dropbear/authorized_keys", .kind = .file, .perm = 0o600, .uid = 0, .gid = 0, .required = true },
    file("etc/dropbear/dropbear_rsa_host_key", 0o600, 0, 0),
    file("etc/gh/base-slots", 0o600, 0, 0),
    .{ .path = "etc/gh/trial-state", .kind = .file, .perm = 0o600, .uid = 0, .gid = 0, .source = .trial_state },
    .{ .path = "etc/gh/trial-window", .kind = .file, .perm = 0o600, .uid = 0, .gid = 0, .source = .trial_window },
    .{ .path = "etc/gh/base-counter", .kind = .file, .perm = 0o644, .uid = 0, .gid = 0, .source = .base_counter },
    .{ .path = "etc/gh/app-counter-floor", .kind = .file, .perm = 0o644, .uid = 0, .gid = 0, .source = .app_floor },
    file("etc/gh/mqtt-tls/a/ca.pem", 0o640, 0, col),
    file("etc/gh/mqtt-tls/a/client.pem", 0o640, 0, col),
    file("etc/gh/mqtt-tls/a/client.key", 0o640, 0, col),
    file("etc/gh/mqtt-tls/b/ca.pem", 0o640, 0, col),
    file("etc/gh/mqtt-tls/b/client.pem", 0o640, 0, col),
    file("etc/gh/mqtt-tls/b/client.key", 0o640, 0, col),

    file("etc/gh/identity/" ++ app.device_id_file_name, 0o600, mgr, mgr),
    file("etc/gh/identity/.generated", 0o600, mgr, mgr),
    file("etc/gh/identity/" ++ app.https_key_file_name, 0o600, mgr, mgr),
    file("etc/gh/identity/" ++ app.https_cert_file_name, 0o600, mgr, mgr),

    file("etc/gh/manager/" ++ app.state_file_name, 0o600, mgr, mgr),
    file("etc/gh/manager/" ++ app.authkeys_file_name, 0o600, mgr, mgr),
    file("etc/gh/manager/" ++ app.known_network_file_name, 0o600, mgr, mgr),
    file("etc/gh/manager/" ++ app.known_mqtt_file_name, 0o600, mgr, mgr),
    file("etc/gh/manager/" ++ app.baseline_network_file_name, 0o600, mgr, mgr),
    file("etc/gh/manager/" ++ app.recovery_credential_file_name, 0o600, mgr, mgr),
};

/// Files whose presence means the device is in the middle of something a base update must not
/// freeze into the new slot.
const blockers = [_][]const u8{
    "etc/gh/manager/" ++ app.enroll_journal_file_name,
};

pub const Outcome = enum(u8) {
    ok = 0,
    usage = 2,
    /// A source is not what the table says (symlink, link count, owner, size, type), a required
    /// file is missing, or the device is mid-enrolment.
    refused = 3,
    /// The result does not fit, or an I/O error.
    failed = 4,
};

/// The error form of `Outcome`'s non-ok values.
pub const Fail = error{ usage, refused, failed };

pub const Config = struct {
    /// Directory the table's paths are relative to. "/" on the device.
    root: []const u8 = "/",
    /// The owner every live source must have; null means the table's owner (the device). Tests
    /// run unprivileged, so their scratch files belong to whoever runs them.
    owner_override: ?u32 = null,
    squashfs_bytes: u32,
    trial_window: u32 = default_trial_window,
    time: u32,
    /// The base counter of the release being written; 0 when the image was not a signed release
    /// (the SSH runbook path), which carries the running slot's floor unchanged.
    base_counter: u64 = 0,
};

/// The two floors as this run computed them, for `generated`.
const Floors = struct { base: u64 = 0, app: u64 = 0 };

const Report = struct {
    buf: [4096]u8 = undefined,
    len: usize = 0,
    fn line(self: *Report, comptime fmt: []const u8, args: anytype) void {
        const l = std.fmt.bufPrint(self.buf[self.len..], fmt ++ "\n", args) catch return;
        self.len += l.len;
    }
    fn text(self: *const Report) []const u8 {
        return self.buf[0..self.len];
    }
};

// One spare byte per slot so a file of exactly `max_file_bytes` reads whole and a larger one is
// refused (readBounded refuses when the buffer fills).
var data_store: [rules.len][max_file_bytes + 1]u8 = undefined;
var image_buf: [max_preseed_bytes]u8 = undefined;

const OpenResult = union(enum) { absent, fd: sys.Fd, refused: []const u8 };

/// Opens `rel` under `root_fd` without following a symlink at any component.
fn openUnder(root_fd: sys.Fd, rel: []const u8) OpenResult {
    var dir_fd = root_fd;
    var owned = false;
    defer if (owned) sys.closeFd(dir_fd);
    var parts = std.mem.splitScalar(u8, rel, '/');
    var part = parts.next() orelse return .{ .refused = "empty path" };
    while (parts.next()) |next| {
        const sub = std.posix.openat(dir_fd, part, .{ .ACCMODE = .RDONLY, .DIRECTORY = true, .NOFOLLOW = true, .CLOEXEC = true }, 0) catch |err| return switch (err) {
            error.FileNotFound => .absent,
            error.SymLinkLoop, error.NotDir => .{ .refused = "a parent directory is a symlink or not a directory" },
            else => .{ .refused = "cannot open a parent directory" },
        };
        if (owned) sys.closeFd(dir_fd);
        dir_fd = sub;
        owned = true;
        part = next;
    }
    const fd = std.posix.openat(dir_fd, part, .{ .ACCMODE = .RDONLY, .NOFOLLOW = true, .NONBLOCK = true, .CLOEXEC = true }, 0) catch |err| return switch (err) {
        error.FileNotFound => .absent,
        error.SymLinkLoop => .{ .refused = "is a symlink" },
        else => .{ .refused = "cannot be opened" },
    };
    return .{ .fd = fd };
}

extern "c" fn ghm_fd_stat(fd: c_int, out: *[4]u32) c_int;

/// The files this verb writes itself, into `dst`.
fn generated(cfg: Config, fl: Floors, src: Source, dst: []u8) []const u8 {
    return switch (src) {
        .live => unreachable,
        .trial_state => std.fmt.bufPrint(dst, "trial\n", .{}) catch unreachable,
        .trial_window => std.fmt.bufPrint(dst, "{d}\n", .{cfg.trial_window}) catch unreachable,
        .base_counter => counter_floor.format(fl.base, dst),
        .app_floor => counter_floor.format(fl.app, dst),
    };
}

/// Reads one root-written source under `root_fd` for a floor: absent is null, anything that is
/// not a regular single-link file of the expected owner, or does not parse, refuses the run.
fn readRootSource(cfg: Config, root_fd: sys.Fd, rel: []const u8, dst: []u8, report: *Report) Fail!?[]const u8 {
    const fd = switch (openUnder(root_fd, rel)) {
        .absent => return null,
        .refused => |why| {
            report.line("refused {s}: {s}", .{ rel, why });
            return error.refused;
        },
        .fd => |fd| fd,
    };
    defer sys.closeFd(fd);
    var m: [4]u32 = undefined;
    if (ghm_fd_stat(fd, &m) != 0 or m[0] & 0o170000 != 0o100000 or m[1] != 1 or m[2] != (cfg.owner_override orelse 0)) {
        report.line("refused {s}: not a single-link regular file owned by root", .{rel});
        return error.refused;
    }
    const n = sys.readBounded(fd, dst) catch {
        report.line("refused {s}: unreadable", .{rel});
        return error.refused;
    };
    return dst[0..n];
}

fn floorFile(cfg: Config, root_fd: sys.Fd, rel: []const u8, report: *Report) Fail!u64 {
    var buf: [32]u8 = undefined;
    const text = try readRootSource(cfg, root_fd, rel, &buf, report) orelse return 0;
    return counter_floor.parse(text) catch {
        report.line("refused {s}: not a decimal counter", .{rel});
        return error.refused;
    };
}

fn recordCounter(cfg: Config, root_fd: sys.Fd, rel: []const u8, report: *Report) Fail!u64 {
    var buf: [512]u8 = undefined;
    const text = try readRootSource(cfg, root_fd, rel, &buf, report) orelse return 0;
    const rec = verify.parseRecord(text) catch {
        report.line("refused {s}: corrupt update record", .{rel});
        return error.refused;
    };
    return rec.counter;
}

/// The floors the new slot inherits: never lower than anything the running slot knows.
fn floors(cfg: Config, root_fd: sys.Fd, report: *Report) Fail!Floors {
    var f = Floors{ .base = cfg.base_counter };
    f.base = @max(f.base, try floorFile(cfg, root_fd, "etc/gh/base-counter", report));
    f.base = @max(f.base, try floorFile(cfg, root_fd, "rom/etc/gh/base-counter", report));
    f.app = try floorFile(cfg, root_fd, "etc/gh/app-counter-floor", report);
    f.app = @max(f.app, try floorFile(cfg, root_fd, "rom/etc/gh/app-counter-floor", report));
    f.app = @max(f.app, try recordCounter(cfg, root_fd, "etc/gh/update-counter", report));
    f.app = @max(f.app, try recordCounter(cfg, root_fd, "etc/gh/root-txn/committed", report));
    report.line("floor base-counter {d} app-counter {d}", .{ f.base, f.app });
    return f;
}

/// Builds the carried tree: reads every live source, checks it, and returns the JFFS2 entries
/// (directories only where something is carried under them).
fn collect(cfg: Config, root_fd: sys.Fd, entries: *[rules.len]jffs2.Entry, report: *Report) Fail!usize {
    for (blockers) |b| {
        switch (openUnder(root_fd, b)) {
            .absent => {},
            .fd => |fd| {
                sys.closeFd(fd);
                report.line("refused {s}: an enrolment is unfinished; finish or roll it back first", .{b});
                return error.refused;
            },
            .refused => |why| {
                report.line("refused {s}: {s}", .{ b, why });
                return error.refused;
            },
        }
    }
    const fl = try floors(cfg, root_fd, report);
    var present = [_]bool{false} ** rules.len;
    var lens = [_]usize{0} ** rules.len;
    for (rules, 0..) |r, i| {
        if (r.kind != .file) continue;
        if (r.source != .live) {
            lens[i] = generated(cfg, fl, r.source, &data_store[i]).len;
            present[i] = true;
            continue;
        }
        const fd = switch (openUnder(root_fd, r.path)) {
            .absent => {
                if (r.required) {
                    report.line("refused {s}: required and missing", .{r.path});
                    return error.refused;
                }
                continue;
            },
            .refused => |why| {
                report.line("refused {s}: {s}", .{ r.path, why });
                return error.refused;
            },
            .fd => |fd| fd,
        };
        defer sys.closeFd(fd);
        var m: [4]u32 = undefined;
        if (ghm_fd_stat(fd, &m) != 0) {
            report.line("refused {s}: cannot stat", .{r.path});
            return error.refused;
        }
        const want_owner: u32 = cfg.owner_override orelse r.uid;
        if (m[0] & 0o170000 != 0o100000) {
            report.line("refused {s}: not a regular file", .{r.path});
            return error.refused;
        }
        if (m[1] != 1) {
            report.line("refused {s}: has {d} links, expected 1", .{ r.path, m[1] });
            return error.refused;
        }
        if (m[2] != want_owner) {
            report.line("refused {s}: owner {d}, expected {d}", .{ r.path, m[2], want_owner });
            return error.refused;
        }
        lens[i] = sys.readBounded(fd, &data_store[i]) catch |err| {
            report.line("refused {s}: {s}", .{ r.path, if (err == error.TooLarge) "larger than 16 KiB" else "read failed" });
            return error.refused;
        };
        present[i] = true;
    }
    var n: usize = 0;
    for (rules, 0..) |r, i| {
        if (r.kind == .dir) {
            // A directory is carried when anything carried lies under it.
            var used = false;
            for (rules, 0..) |o, j| {
                if (present[j] and o.path.len > r.path.len and o.path[r.path.len] == '/' and
                    std.mem.startsWith(u8, o.path, r.path)) used = true;
            }
            if (!used) continue;
            entries[n] = .{ .path = r.path, .kind = .dir, .perm = r.perm, .uid = r.uid, .gid = r.gid };
            n += 1;
        } else if (present[i]) {
            const data: []const u8 = data_store[i][0..lens[i]];
            entries[n] = .{ .path = r.path, .kind = .file, .perm = r.perm, .uid = r.uid, .gid = r.gid, .data = data };
            n += 1;
            report.line("carry {s} {d}", .{ r.path, data.len });
        }
    }
    return n;
}

fn alignUp(n: u32) u32 {
    return (n + erase_block - 1) / erase_block * erase_block;
}

/// The layout check, on its own so it can be tested: the preseed must fit in the overlay that
/// the squashfs leaves, with the GC reserve to spare.
pub fn fits(squashfs_bytes: u32, preseed_bytes: usize) bool {
    if (squashfs_bytes < min_squashfs_bytes or squashfs_bytes > partition_bytes) return false;
    const overlay = partition_bytes - alignUp(squashfs_bytes);
    const used = (@as(u64, preseed_bytes) + erase_block - 1) / erase_block * erase_block;
    return used + @as(u64, reserve_blocks) * erase_block <= overlay;
}

const Built = struct { preseed_len: usize, overlay: u32 };

/// Reads the live tree and builds the JFFS2 image into `image_buf`.
pub fn build(cfg: Config, report: *Report) Fail!Built {
    if (cfg.squashfs_bytes < min_squashfs_bytes or cfg.squashfs_bytes > partition_bytes) {
        report.line("refused: squashfs of {d} bytes is not a base image", .{cfg.squashfs_bytes});
        return error.usage;
    }
    const root_fd = std.posix.openat(std.posix.AT.FDCWD, cfg.root, .{ .ACCMODE = .RDONLY, .DIRECTORY = true, .CLOEXEC = true }, 0) catch {
        report.line("failed: cannot open root {s}", .{cfg.root});
        return error.failed;
    };
    defer sys.closeFd(root_fd);
    var entries: [rules.len]jffs2.Entry = undefined;
    const n = try collect(cfg, root_fd, &entries, report);
    const len = jffs2.build(&image_buf, entries[0..n], .{ .time = cfg.time, .erase_block = erase_block }) catch |err| {
        report.line("failed: preseed image: {s}", .{@errorName(err)});
        return error.failed;
    };
    if (!fits(cfg.squashfs_bytes, len)) {
        report.line("failed: preseed of {d} bytes does not fit the {d}-byte overlay with {d} spare erase blocks", .{ len, partition_bytes - alignUp(cfg.squashfs_bytes), reserve_blocks });
        return error.failed;
    }
    return .{ .preseed_len = len, .overlay = partition_bytes - alignUp(cfg.squashfs_bytes) };
}

fn writeFf(fd: sys.Fd, n: usize) !void {
    var ff: [4096]u8 = undefined;
    @memset(&ff, 0xff);
    var left = n;
    while (left > 0) {
        const k = @min(left, ff.len);
        try sys.writeAll(fd, ff[0..k]);
        left -= k;
    }
}

/// Writes the tail: 0xff to the end of the squashfs's last erase block, the preseed, 0xff to
/// the end of the partition. Exactly `partition_bytes - squashfs_bytes` bytes, to a new file.
pub fn writeTail(cfg: Config, out: []const u8, b: Built) Fail!void {
    const fd = std.posix.openat(std.posix.AT.FDCWD, out, .{
        .ACCMODE = .WRONLY,
        .CREAT = true,
        .EXCL = true,
        .NOFOLLOW = true,
        .CLOEXEC = true,
    }, 0o600) catch return error.failed;
    defer sys.closeFd(fd);
    writeFf(fd, alignUp(cfg.squashfs_bytes) - cfg.squashfs_bytes) catch return error.failed;
    sys.writeAll(fd, image_buf[0..b.preseed_len]) catch return error.failed;
    writeFf(fd, b.overlay - b.preseed_len) catch return error.failed;
    if (!sys.syncFd(fd)) return error.failed;
}

fn eq(a: []const u8, b: []const u8) bool {
    return std.mem.eql(u8, a, b);
}

fn wallSeconds() u32 {
    var ts = std.mem.zeroes(std.c.timespec);
    if (std.c.clock_gettime(.REALTIME, &ts) != 0 or ts.sec < 0) return 0;
    return @intCast(@min(ts.sec, std.math.maxInt(u32)));
}

/// `goheishamon-manager base-preseed --squashfs-bytes N --out PATH [--trial-window S] [--base-counter C]`
///
/// `--root DIR` and `--time T` are for tests: with `--root`, every live source must belong to
/// the caller instead of to the table's owner, so it can run unprivileged against a scratch
/// tree, and it can then never read the device's own files as root.
pub fn cli(it: anytype) u8 {
    var cfg = Config{ .squashfs_bytes = 0, .time = 0 };
    var out: []const u8 = "";
    var test_root = false;
    var time: ?u32 = null;
    while (it.next()) |arg| {
        const v = it.next() orelse return @intFromEnum(Outcome.usage);
        if (v.len == 0 or v.len >= 256) return @intFromEnum(Outcome.usage);
        if (eq(arg, "--squashfs-bytes")) {
            cfg.squashfs_bytes = @intCast(ct.parseU64Strict(v, partition_bytes) orelse return @intFromEnum(Outcome.usage));
        } else if (eq(arg, "--out")) {
            out = v;
        } else if (eq(arg, "--trial-window")) {
            const w = ct.parseU64Strict(v, max_trial_window) orelse return @intFromEnum(Outcome.usage);
            if (w < min_trial_window) return @intFromEnum(Outcome.usage);
            cfg.trial_window = @intCast(w);
        } else if (eq(arg, "--base-counter")) {
            cfg.base_counter = ct.parseU64Strict(v, std.math.maxInt(u64)) orelse return @intFromEnum(Outcome.usage);
        } else if (eq(arg, "--root")) {
            cfg.root = v;
            test_root = true;
        } else if (eq(arg, "--time")) {
            time = @intCast(ct.parseU64Strict(v, std.math.maxInt(u32)) orelse return @intFromEnum(Outcome.usage));
        } else return @intFromEnum(Outcome.usage);
    }
    if (out.len == 0 or cfg.squashfs_bytes == 0) return @intFromEnum(Outcome.usage);
    const euid: u32 = @intCast(std.c.geteuid());
    if (!test_root) {
        if (euid != 0 or time != null) {
            sys.writeAll(2, "base-preseed: refused: must run as root with the packaged paths\n") catch {};
            return @intFromEnum(Outcome.usage);
        }
    } else cfg.owner_override = euid;
    cfg.time = time orelse wallSeconds();

    var report = Report{};
    const built = build(cfg, &report) catch |err| {
        sys.writeAll(2, report.text()) catch {};
        return @intFromEnum(switch (err) {
            error.usage => Outcome.usage,
            error.refused => Outcome.refused,
            error.failed => Outcome.failed,
        });
    };
    writeTail(cfg, out, built) catch {
        sys.writeAll(2, "base-preseed: failed: cannot write the tail file (it must not exist yet)\n") catch {};
        return @intFromEnum(Outcome.failed);
    };
    report.line("preseed {d} overlay {d} tail {d}", .{ built.preseed_len, built.overlay, partition_bytes - cfg.squashfs_bytes });
    sys.writeAll(1, report.text()) catch {};
    return @intFromEnum(Outcome.ok);
}

// ---------------------------------------------------------------------------
// tests
// ---------------------------------------------------------------------------

const tt = std.testing;

test "the table keeps private files private and never carries the forbidden set" {
    for (rules) |r| {
        try tt.expect(!std.mem.startsWith(u8, r.path, "etc/shadow"));
        try tt.expect(!std.mem.startsWith(u8, r.path, "etc/gh/root-txn"));
        try tt.expect(!std.mem.endsWith(u8, r.path, "update-counter"));
        try tt.expect(!std.mem.endsWith(u8, r.path, "entropy-seed"));
        try tt.expect(!std.mem.startsWith(u8, r.path, "etc/init.d"));
        if (std.mem.startsWith(u8, r.path, "etc/gh/identity") or std.mem.startsWith(u8, r.path, "etc/gh/manager")) {
            try tt.expectEqual(mgr, r.uid);
            try tt.expectEqual(mgr, r.gid);
            try tt.expectEqual(@as(u16, if (r.kind == .dir) 0o700 else 0o600), r.perm);
        }
        if (r.kind == .file and std.mem.indexOf(u8, r.path, "key") != null and
            !std.mem.startsWith(u8, r.path, "etc/gh/mqtt-tls"))
        {
            try tt.expectEqual(@as(u16, 0o600), r.perm);
        }
    }
}

test "the overlay must keep the GC reserve" {
    // 5.5 MB squashfs: 84 blocks used, 17 left; a 1-block preseed plus 2 spare fits.
    try tt.expect(fits(5_500_000, 30_000));
    // A squashfs that leaves exactly three blocks fits one block of preseed and not two.
    const three_left = partition_bytes - 3 * erase_block;
    try tt.expect(fits(three_left, erase_block));
    try tt.expect(!fits(three_left, erase_block + 1));
    try tt.expect(!fits(100, 10));
    try tt.expect(!fits(partition_bytes + 1, 10));
}

const scratch = "/tmp/opencode/ghm-unit-preseed";

fn mkdirs(paths: []const [*:0]const u8) void {
    for (paths) |p| _ = std.c.mkdir(p, 0o700);
}

fn writeFixture(rel: []const u8, bytes: []const u8) !void {
    var b: [256]u8 = undefined;
    try sys.writePrivateFile(try std.fmt.bufPrint(&b, scratch ++ "/{s}", .{rel}), bytes);
}

fn cleanScratch() void {
    // Fixed names only; the tree is this test's own.
    const files = [_][*:0]const u8{
        scratch ++ "/etc/dropbear/authorized_keys",   scratch ++ "/etc/gh/identity/device-id",
        scratch ++ "/etc/gh/identity/https-key.pem",  scratch ++ "/etc/gh/manager/state",
        scratch ++ "/etc/gh/manager/enroll-journal",  scratch ++ "/etc/gh/manager/known-mqtt",
        scratch ++ "/etc/gh/manager/entropy-seed",    scratch ++ "/etc/config/network",
        scratch ++ "/etc/gh/manager/known-network",   scratch ++ "/link-target",
        scratch ++ "/etc/gh/base-counter",            scratch ++ "/rom/etc/gh/base-counter",
        scratch ++ "/rom/etc/gh/app-counter-floor",   scratch ++ "/etc/gh/root-txn/committed",
    };
    for (files) |f| _ = std.c.unlink(f);
    const dirs = [_][*:0]const u8{
        scratch ++ "/etc/gh/root-txn", scratch ++ "/rom/etc/gh", scratch ++ "/rom/etc", scratch ++ "/rom",
        scratch ++ "/etc/gh/identity", scratch ++ "/etc/gh/manager", scratch ++ "/etc/gh",
        scratch ++ "/etc/dropbear",    scratch ++ "/etc/config",     scratch ++ "/etc",
        scratch,
    };
    for (dirs) |d| _ = std.c.rmdir(d);
}

test "collects the live tree with the table's owners and refuses what it must not copy" {
    cleanScratch();
    defer cleanScratch();
    _ = std.c.mkdir("/tmp/opencode", 0o755);
    mkdirs(&.{ scratch, scratch ++ "/etc", scratch ++ "/etc/gh", scratch ++ "/etc/gh/identity", scratch ++ "/etc/gh/manager", scratch ++ "/etc/dropbear", scratch ++ "/etc/config" });
    const me: u32 = @intCast(std.c.geteuid());
    const cfg = Config{ .root = scratch, .owner_override = me, .squashfs_bytes = 5_500_000, .time = 1_700_000_000 };

    // authorized_keys is required.
    var r0 = Report{};
    try tt.expectError(error.refused, build(cfg, &r0));
    try tt.expect(std.mem.indexOf(u8, r0.text(), "authorized_keys: required") != null);

    try writeFixture("etc/dropbear/authorized_keys", "ssh-rsa AAAA owner\n");
    try writeFixture("etc/gh/identity/device-id", "0123456789abcdef0123456789abcdef\n");
    try writeFixture("etc/gh/identity/https-key.pem", "KEY");
    try writeFixture("etc/gh/manager/state", "state");
    try writeFixture("etc/gh/manager/entropy-seed", "seed");
    try writeFixture("etc/config/network", "config interface 'lan'\n");

    var r1 = Report{};
    const b = try build(cfg, &r1);
    const t = r1.text();
    try tt.expect(std.mem.indexOf(u8, t, "carry etc/gh/identity/https-key.pem 3") != null);
    try tt.expect(std.mem.indexOf(u8, t, "carry etc/gh/manager/state 5") != null);
    try tt.expect(std.mem.indexOf(u8, t, "carry etc/gh/trial-state 6") != null);
    try tt.expect(std.mem.indexOf(u8, t, "carry etc/gh/trial-window 4") != null);
    // No floors anywhere: both carried as 0.
    try tt.expect(std.mem.indexOf(u8, t, "floor base-counter 0 app-counter 0") != null);
    try tt.expect(std.mem.indexOf(u8, t, "carry etc/gh/base-counter 2") != null);
    try tt.expect(std.mem.indexOf(u8, t, "entropy-seed") == null);
    try tt.expect(std.mem.indexOf(u8, t, "mqtt-tls") == null);
    try tt.expect(b.preseed_len > 0 and b.preseed_len < erase_block);
    // The image names the identity directory 0700 and the key 0600 under 423:423.
    const img = image_buf[0..b.preseed_len];
    var off: usize = 12;
    var saw_key = false;
    var last_name: []const u8 = "";
    while (off < img.len) {
        const kind = std.mem.readInt(u16, img[off + 2 ..][0..2], .big);
        const tot = std.mem.readInt(u32, img[off + 4 ..][0..4], .big);
        if (kind == jffs2.node_dirent) last_name = img[off + 40 ..][0..img[off + 28]];
        if (kind == jffs2.node_inode and eq(last_name, "https-key.pem")) {
            try tt.expectEqual(@as(u32, 0o100600), std.mem.readInt(u32, img[off + 20 ..][0..4], .big));
            try tt.expectEqual(@as(u16, 423), std.mem.readInt(u16, img[off + 24 ..][0..2], .big));
            saw_key = true;
        }
        if (kind == jffs2.node_inode and eq(last_name, "identity")) {
            try tt.expectEqual(@as(u32, 0o040700), std.mem.readInt(u32, img[off + 20 ..][0..4], .big));
        }
        off = (off + tot + 3) & ~@as(usize, 3);
    }
    try tt.expect(saw_key);

    // A symlink where a carried file should be is refused, not followed.
    try writeFixture("link-target", "secret");
    _ = std.c.symlink(scratch ++ "/link-target", scratch ++ "/etc/gh/manager/known-mqtt");
    var r2 = Report{};
    try tt.expectError(error.refused, build(cfg, &r2));
    try tt.expect(std.mem.indexOf(u8, r2.text(), "known-mqtt: is a symlink") != null);
    _ = std.c.unlink(scratch ++ "/etc/gh/manager/known-mqtt");

    // A hard link to another file is refused.
    _ = std.c.link(scratch ++ "/link-target", scratch ++ "/etc/gh/manager/known-network");
    var r3 = Report{};
    try tt.expectError(error.refused, build(cfg, &r3));
    try tt.expect(std.mem.indexOf(u8, r3.text(), "known-network: has 2 links") != null);
    _ = std.c.unlink(scratch ++ "/etc/gh/manager/known-network");

    // The wrong owner is refused.
    var other = cfg;
    other.owner_override = me +% 1;
    var r4 = Report{};
    try tt.expectError(error.refused, build(other, &r4));
    try tt.expect(std.mem.indexOf(u8, r4.text(), "owner") != null);

    // The floors: the release's base counter against the running slot's, and the app counter
    // from root's committed record, its mirror and the running slot's floors. Never lowered.
    mkdirs(&.{ scratch ++ "/rom", scratch ++ "/rom/etc", scratch ++ "/rom/etc/gh", scratch ++ "/etc/gh/root-txn" });
    try writeFixture("etc/gh/base-counter", "4\n");
    try writeFixture("rom/etc/gh/base-counter", "6\n");
    try writeFixture("rom/etc/gh/app-counter-floor", "2000003\n");
    try writeFixture("etc/gh/root-txn/committed", "ghm-root-update v=1\ncounter=2000006\nsize=1000\nsha256=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\nversion=2.1.2\n");
    var with_counter = cfg;
    with_counter.base_counter = 5;
    var rf = Report{};
    _ = try build(with_counter, &rf);
    try tt.expect(std.mem.indexOf(u8, rf.text(), "floor base-counter 6 app-counter 2000006") != null);
    with_counter.base_counter = 9;
    var rg = Report{};
    _ = try build(with_counter, &rg);
    try tt.expect(std.mem.indexOf(u8, rg.text(), "floor base-counter 9 app-counter 2000006") != null);
    try tt.expect(std.mem.indexOf(u8, rg.text(), "carry etc/gh/app-counter-floor 8") != null);
    // A garbled floor refuses the whole preseed rather than carrying 0.
    try writeFixture("etc/gh/base-counter", "4x\n");
    var rh = Report{};
    try tt.expectError(error.refused, build(with_counter, &rh));
    try tt.expect(std.mem.indexOf(u8, rh.text(), "etc/gh/base-counter: not a decimal counter") != null);
    try writeFixture("etc/gh/base-counter", "4\n");
    try writeFixture("etc/gh/root-txn/committed", "garbage\n");
    var ri = Report{};
    try tt.expectError(error.refused, build(with_counter, &ri));
    try tt.expect(std.mem.indexOf(u8, ri.text(), "corrupt update record") != null);
    _ = std.c.unlink(scratch ++ "/etc/gh/root-txn/committed");

    // An unfinished enrolment blocks the whole update.
    try writeFixture("etc/gh/manager/enroll-journal", "j");
    var r5 = Report{};
    try tt.expectError(error.refused, build(cfg, &r5));
    try tt.expect(std.mem.indexOf(u8, r5.text(), "enrolment is unfinished") != null);
}
