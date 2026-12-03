//! Offline-qualified building block for a privileged app-only transaction.
//! No helper dispatch until boot recovery and exact procd probation are wired.
//! Caller supplies only fixed, trusted directory paths; the manager leaf and
//! its two inputs are untrusted. Mutation uses checked directory descriptors.
const std = @import("std");
const app = @import("app.zig");
const manifest = @import("manifest.zig");
const sys = @import("sys.zig");
const trust = @import("trust.zig");
const verify = @import("update_verify.zig");

extern "c" fn ghm_open_private_input(dir: [*:0]const u8, name: [*:0]const u8, owner: u32) c_int;
extern "c" fn ghm_open_update_directory(dir: [*:0]const u8, owner: u32, private: c_int) c_int;
extern "c" fn ghm_open_update_record(dir: c_int, name: [*:0]const u8, owner: u32) c_int;
extern "c" fn ghm_open_update_live(dir: c_int, name: [*:0]const u8, owner: u32) c_int;

const live_name = "goheishamon";
const snapshot_name = "candidate.new";
const pending_name = "pending";
const counter_name = "committed";
const record_temp = "record.new";
const restore_temp = "factory.new";

pub const Error = error{ UnsafeDirectory, Busy, Input, SignatureOrPolicy, Space, Digest, Pending, NoPending, LiveMismatch, NotHealthy, Corrupt, Io };

pub const Paths = struct {
    root_dir: [:0]const u8,
    live_dir: [:0]const u8,
    stage_dir: [:0]const u8,
    factory: []const u8,
    stage_uid: u32,
};

const Txn = struct {
    root: sys.Fd,
    live: sys.Fd,
    owner: u32,

    fn open(paths: Paths) Error!Txn {
        const owner = sys.uidSelf();
        const root = ghm_open_update_directory(paths.root_dir, owner, 1);
        if (root < 0) return error.UnsafeDirectory;
        errdefer sys.closeFd(root);
        // Exclusive, non-blocking, and kernel-released even if the process dies.
        if (std.os.linux.flock(root, 2 | 4) != 0) return error.Busy;
        const live = ghm_open_update_directory(paths.live_dir, owner, 0);
        if (live < 0) return error.UnsafeDirectory;
        return .{ .root = root, .live = live, .owner = owner };
    }

    fn close(self: Txn) void {
        sys.closeFd(self.live);
        sys.closeFd(self.root);
    }

    fn read(self: Txn, name: [*:0]const u8) Error!?verify.Record {
        const fd = ghm_open_update_record(self.root, name, self.owner);
        if (fd == -1 and sys.errnoNow() == @intFromEnum(std.posix.E.NOENT)) return null;
        if (fd < 0) return error.Corrupt;
        defer sys.closeFd(fd);
        var buf: [512]u8 = undefined;
        const n = sys.readBounded(fd, &buf) catch return error.Corrupt;
        const record = verify.parseRecord(buf[0..n]) catch return error.Corrupt;
        if (record.counter == 0 or record.size == 0) return error.Corrupt;
        return record;
    }

    fn write(self: Txn, name: [*:0]const u8, record: *const verify.Record) Error!void {
        var buf: [512]u8 = undefined;
        const text = verify.formatRecord(record, &buf) catch return error.Corrupt;
        const fd = try create(self.root, record_temp);
        defer sys.closeFd(fd);
        defer remove(self.root, record_temp) catch {};
        sys.writeAll(fd, text) catch return error.Io;
        if (!sys.syncFd(fd)) return error.Io;
        if (std.c.renameat(self.root, record_temp, self.root, name) != 0) return error.Io;
        if (!sys.syncFd(self.root)) return error.Io;
    }
};

fn matches(fd: sys.Fd, record: *const verify.Record) bool {
    const actual = verify.streamHashBounded(fd, null, record.size) orelse return false;
    var hex: [verify.hex_len]u8 = undefined;
    const digest = verify.digestHex(&hex, &actual.digest) orelse return false;
    return actual.size == record.size and std.mem.eql(u8, digest, record.digestText());
}

fn openLive(tx: Txn) ?sys.Fd {
    const fd = ghm_open_update_live(tx.live, live_name, tx.owner);
    return if (fd < 0) null else fd;
}

fn remove(dir: sys.Fd, name: [*:0]const u8) Error!void {
    if (std.c.unlinkat(dir, name, 0) != 0 and sys.errnoNow() != @intFromEnum(std.posix.E.NOENT)) return error.Io;
}

fn create(dir: sys.Fd, name: [*:0]const u8) Error!sys.Fd {
    // These names are private to the transaction and serialized by flock.
    try remove(dir, name);
    return std.posix.openatZ(dir, name, .{ .ACCMODE = .WRONLY, .CREAT = true, .EXCL = true, .CLOEXEC = true }, 0o600) catch error.Io;
}

fn releaseRecord(m: *const manifest.Manifest) verify.Record {
    var result = verify.Record{ .counter = m.counter, .size = m.size, .digest_len = m.digestText().len, .version_len = m.version.text().len };
    @memcpy(result.digest[0..result.digest_len], m.digestText());
    @memcpy(result.version[0..result.version_len], m.version.text());
    return result;
}

pub fn activate(paths: Paths, policy: manifest.Policy) Error!void {
    const tx = try Txn.open(paths);
    defer tx.close();
    if (try tx.read(pending_name) != null) return error.Pending;
    const committed = try tx.read(counter_name);
    var p = policy;
    p.known_counter = if (committed) |r| r.counter else policy.known_counter;
    p.allow_older = false;

    const evidence = ghm_open_private_input(paths.stage_dir, app.stage_evidence_file_name, paths.stage_uid);
    if (evidence < 0) return error.Input;
    defer sys.closeFd(evidence);
    var bytes: [trust.sig_bytes + app.max_manifest_bytes + 1]u8 = undefined;
    const n = sys.readBounded(evidence, &bytes) catch return error.Input;
    if (n <= trust.sig_bytes) return error.Input;
    const sig = manifest.signatureFromBytes(bytes[0..trust.sig_bytes]) orelse return error.Input;
    const m = switch (manifest.verifyAndParsePinned(bytes[trust.sig_bytes..n], sig, &p)) {
        .ok => |m| m,
        .bad => return error.SignatureOrPolicy,
    };

    const factory_size = sys.fileSize(paths.factory) orelse return error.Input;
    if (factory_size == 0 or factory_size > app.max_artifact_bytes) return error.Input;
    const reserve = app.update_flash_reserve_bytes + app.update_erase_reserve_blocks * app.default_erase_block_bytes;
    const root_space = sys.statfsSpace(paths.root_dir) orelse return error.Space;
    const live_space = sys.statfsSpace(paths.live_dir) orelse return error.Space;
    const need = m.size + factory_size + reserve;
    if (root_space.free < need or live_space.free < need) return error.Space;

    const in = ghm_open_private_input(paths.stage_dir, app.stage_app_file_name, paths.stage_uid);
    if (in < 0) return error.Input;
    defer sys.closeFd(in);
    const out = try create(tx.root, snapshot_name);
    defer sys.closeFd(out);
    defer remove(tx.root, snapshot_name) catch {};
    const copied = verify.streamHashBounded(in, out, m.size) orelse return error.Digest;
    var hex: [verify.hex_len]u8 = undefined;
    const digest = verify.digestHex(&hex, &copied.digest) orelse return error.Digest;
    if (!verify.candidateMatches(&m, digest, copied.size)) return error.Digest;
    if (std.c.fchmod(out, 0o755) != 0 or !sys.syncFd(out)) return error.Io;

    const record = releaseRecord(&m);
    try tx.write(pending_name, &record);
    // Atomic same-filesystem rename or failure (including EXDEV). Never copy
    // to the live path. Once pending is durable, keep it on uncertain results.
    if (std.c.renameat(tx.root, snapshot_name, tx.live, live_name) != 0) return error.Io;
    if (!sys.syncFd(tx.live) or !sys.syncFd(tx.root)) return error.Io;
}

/// The callback must measure root-owned, exact supervised process evidence while
/// this transaction is locked. No production caller is wired until that exists.
pub fn commit(paths: Paths, context: *anyopaque, healthy: *const fn (*anyopaque, sys.Fd) bool) Error!void {
    const tx = try Txn.open(paths);
    defer tx.close();
    const pending = try tx.read(pending_name) orelse return error.NoPending;
    const previous = try tx.read(counter_name);
    // If a cut happened after the counter rename, boot reconciliation can
    // recognize that pair instead of treating it as a new candidate.
    const fd = openLive(tx) orelse return error.LiveMismatch;
    defer sys.closeFd(fd);
    if (!matches(fd, &pending)) return error.LiveMismatch;
    if (previous) |old| {
        if (old.counter == pending.counter and old.size == pending.size and std.mem.eql(u8, old.digestText(), pending.digestText())) {
            // Make the existing record durable before removing the pending marker.
            if (!sys.syncFd(tx.root)) return error.Io;
            try remove(tx.root, pending_name);
            if (!sys.syncFd(tx.root)) return error.Io;
            return;
        }
        if (pending.counter <= old.counter) return error.Corrupt;
    }
    if (!healthy(context, fd)) return error.NotHealthy;
    try tx.write(counter_name, &pending);
    try remove(tx.root, pending_name);
    if (!sys.syncFd(tx.root)) return error.Io;
}

/// Restore is deliberately to the immutable factory collector, not necessarily
/// the prior update. The committed counter stays monotonic across this action.
pub fn restore(paths: Paths) Error!void {
    const tx = try Txn.open(paths);
    defer tx.close();
    try restoreLocked(tx, paths.factory);
}

/// Must run before the collector is started after a reboot. Without a durably
/// committed record for these exact bytes, never boot a pending candidate.
/// Do not read the manager's journal, and never advance the counter here.
pub fn recoverInterrupted(paths: Paths) Error!void {
    const tx = try Txn.open(paths);
    defer tx.close();
    const pending = try tx.read(pending_name) orelse {
        try remove(tx.root, snapshot_name);
        try remove(tx.root, record_temp);
        if (!sys.syncFd(tx.root)) return error.Io;
        return;
    };
    if (try tx.read(counter_name)) |committed| {
        if (committed.counter == pending.counter and committed.size == pending.size and
            std.mem.eql(u8, committed.digestText(), pending.digestText()))
        {
            if (openLive(tx)) |fd| {
                defer sys.closeFd(fd);
                if (matches(fd, &committed)) {
                    if (!sys.syncFd(tx.root)) return error.Io;
                    try remove(tx.root, pending_name);
                    if (!sys.syncFd(tx.root)) return error.Io;
                    return;
                }
            }
        }
    }
    try restoreLocked(tx, paths.factory);
}

fn restoreLocked(tx: Txn, factory: []const u8) Error!void {
    const in = sys.openRead(factory) catch return error.Input;
    defer sys.closeFd(in);
    const out = try create(tx.live, restore_temp);
    defer sys.closeFd(out);
    defer remove(tx.live, restore_temp) catch {};
    _ = verify.streamHash(in, out) orelse return error.Input;
    if (std.c.fchmod(out, 0o755) != 0 or !sys.syncFd(out)) return error.Io;
    if (std.c.renameat(tx.live, restore_temp, tx.live, live_name) != 0 or !sys.syncFd(tx.live)) return error.Io;
    try remove(tx.root, pending_name);
    try remove(tx.root, snapshot_name);
    if (!sys.syncFd(tx.root)) return error.Io;
}
