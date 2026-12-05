//! Offline-qualified building block for a privileged app-only transaction.
//! R03 dispatches it as one durable root-owned trial (update_trial.zig), after boot recovery
//! and the exact supervised progress probe were wired.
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
extern "c" fn ghm_open_update_factory_link(dir: c_int, name: [*:0]const u8, factory: [*:0]const u8, owner: u32) c_int;
extern "c" fn ghm_make_update_factory_link(dir: c_int, name: [*:0]const u8, factory: [*:0]const u8, owner: u32) c_int;

// Closed component set: no request-controlled path or file name.
pub const Component = enum {
    app,
    manager,

    fn liveName(self: Component) [:0]const u8 {
        return switch (self) {
            .app => "goheishamon",
            .manager => "goheishamon-manager",
        };
    }

    fn stageName(self: Component) [:0]const u8 {
        return switch (self) {
            .app => app.stage_app_file_name,
            .manager => "stage-manager",
        };
    }

    fn evidenceName(self: Component) [:0]const u8 {
        return switch (self) {
            .app => app.stage_evidence_file_name,
            .manager => "stage-manager-evidence",
        };
    }

    fn restoreName(self: Component) [:0]const u8 {
        return switch (self) {
            .app => "factory.new",
            .manager => "manager-factory.new",
        };
    }

    fn manifestComponent(self: Component) manifest.Component {
        return switch (self) {
            .app => .app,
            .manager => .manager,
        };
    }
};
const snapshot_name = "candidate.new";
const pending_name = "pending";
const counter_name = "committed";
const record_temp = "record.new";

pub const Error = error{ UnsafeDirectory, Busy, Input, SignatureOrPolicy, Space, Digest, Pending, NoPending, LiveMismatch, NotHealthy, RestartFailed, RestoreFailed, Corrupt, Io };

pub const Paths = struct {
    component: Component = .app,
    /// Explicit opt-in; factory is a trusted absolute immutable path.
    /// The collector retains its existing byte-copy recovery semantics.
    factory_link: bool = false,
    root_dir: [:0]const u8,
    live_dir: [:0]const u8,
    stage_dir: [:0]const u8,
    factory: []const u8,
    stage_uid: u32,
    /// Optional path where root publishes the committed record for the manager to read.
    /// Empty string means no publish (keeps existing fixture calls working).
    counter_path: [:0]const u8 = "",
    /// Optional path where root publishes the state of the OTA transaction it owns (R03). Same
    /// rule as `counter_path`: empty means the manager gets no mirror, which it must read as
    /// "root has not answered", never as "nothing happened".
    status_path: [:0]const u8 = "",
};

const Txn = struct {
    component: Component,
    factory_link: bool,
    factory: []const u8,
    root: sys.Fd,
    live: sys.Fd,
    owner: u32,
    counter_path: []const u8,

    fn open(paths: Paths) Error!Txn {
        const owner = sys.uidSelf();
        const root = ghm_open_update_directory(paths.root_dir, owner, 1);
        if (root < 0) return error.UnsafeDirectory;
        errdefer sys.closeFd(root);
        // Exclusive, non-blocking, and kernel-released even if the process dies.
        if (std.os.linux.flock(root, 2 | 4) != 0) return error.Busy;
        const live = ghm_open_update_directory(paths.live_dir, owner, 0);
        if (live < 0) return error.UnsafeDirectory;
        return .{ .component = paths.component, .factory_link = paths.factory_link, .factory = paths.factory, .root = root, .live = live, .owner = owner, .counter_path = paths.counter_path };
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

/// Publish the committed record to the manager-readable counter path.
/// Atomic: write sibling temp 0644, fsync, rename, fsync dir.
/// Best-effort: a failure here does not roll back the durable commit.
fn publishCounter(counter_path: []const u8, record: *const verify.Record) void {
    if (counter_path.len == 0) return;
    var buf: [512]u8 = undefined;
    const text = verify.formatRecord(record, &buf) catch return;
    // For relative paths without a directory component, use "." as the dir.
    const dir = sys.dirName(counter_path) catch ".";
    sys.writePublicFileAtomic(dir, counter_path, text) catch {};
}

fn openLive(tx: Txn) ?sys.Fd {
    const fd = ghm_open_update_live(tx.live, tx.component.liveName(), tx.owner);
    if (fd >= 0) return fd;
    if (!tx.factory_link or tx.component != .manager) return null;
    const path = sys.pathZ(tx.factory);
    if (!path.ok) return null;
    const fallback = ghm_open_update_factory_link(tx.live, tx.component.liveName(), path.constPtr(), tx.owner);
    return if (fallback < 0) null else fallback;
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
    try activateLocked(tx, paths, policy);
}

fn activateLocked(tx: Txn, paths: Paths, policy: manifest.Policy) Error!void {
    if (try tx.read(pending_name) != null) return error.Pending;
    const committed = try tx.read(counter_name);
    if (policy.component != paths.component.manifestComponent()) return error.SignatureOrPolicy;
    var p = policy;
    p.known_counter = if (committed) |r| r.counter else policy.known_counter;
    p.allow_older = false;

    const evidence = ghm_open_private_input(paths.stage_dir, paths.component.evidenceName(), paths.stage_uid);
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
    const need = m.size + (if (paths.factory_link and paths.component == .manager) @as(u64, 0) else factory_size) + reserve;
    if (root_space.free < need or live_space.free < need) return error.Space;

    const in = ghm_open_private_input(paths.stage_dir, paths.component.stageName(), paths.stage_uid);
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
    if (std.c.renameat(tx.root, snapshot_name, tx.live, tx.component.liveName()) != 0) return error.Io;
    if (!sys.syncFd(tx.live) or !sys.syncFd(tx.root)) return error.Io;
}

/// The callback must measure root-owned, exact supervised process evidence while
/// this transaction is locked. No production caller is wired until that exists.
pub const HealthCheck = *const fn (*anyopaque, sys.Fd) bool;

pub fn commit(paths: Paths, context: *anyopaque, healthy: HealthCheck) Error!void {
    const tx = try Txn.open(paths);
    defer tx.close();
    try commitLocked(tx, context, healthy);
}

fn commitLocked(tx: Txn, context: *anyopaque, healthy: HealthCheck) Error!void {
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
            // Re-publish the counter so the manager sees the committed record.
            publishCounter(tx.counter_path, &pending);
            return;
        }
        if (pending.counter <= old.counter) return error.Corrupt;
    }
    if (!healthy(context, fd)) return error.NotHealthy;
    try tx.write(counter_name, &pending);
    try remove(tx.root, pending_name);
    if (!sys.syncFd(tx.root)) return error.Io;
    // Publish the committed record to the manager-readable counter path.
    publishCounter(tx.counter_path, &pending);
}

pub const TrialHooks = struct {
    context: *anyopaque,
    restart: *const fn (*anyopaque) bool,
    healthy: HealthCheck,
};

/// The manager cannot split the trial into actions or select its health
/// predicate. Keep the same root lock through restart, evidence and commit.
/// If publication happened but the trial did not commit, restore offline.
pub fn trial(paths: Paths, policy: manifest.Policy, hooks: TrialHooks) Error!void {
    const tx = try Txn.open(paths);
    defer tx.close();
    // Do not mistake someone else's interrupted transaction for our own.
    if (try tx.read(pending_name) != null) return error.Pending;
    activateLocked(tx, paths, policy) catch |err| {
        if (try tx.read(pending_name) != null) try restoreAndRestartLocked(tx, paths, hooks);
        return err;
    };
    if (!hooks.restart(hooks.context)) {
        try restoreAndRestartLocked(tx, paths, hooks);
        return error.RestartFailed;
    }
    commitLocked(tx, hooks.context, hooks.healthy) catch |err| {
        // If a counter rename became visible before an fsync error, never
        // delete or decrease it. Restore still returns to immutable v2.
        try restoreAndRestartLocked(tx, paths, hooks);
        return err;
    };
}

fn restoreAndRestartLocked(tx: Txn, paths: Paths, hooks: TrialHooks) Error!void {
    copyFactoryLocked(tx, paths.factory) catch return error.RestoreFailed;
    // Keep pending durable until the fallback restart succeeds. A runner that
    // dies between rename and restart has not finished restoring the device.
    if (!hooks.restart(hooks.context)) return error.RestoreFailed;
    finishRestoreLocked(tx) catch return error.RestoreFailed;
}

pub fn restore(paths: Paths) Error!void {
    const tx = try Txn.open(paths);
    defer tx.close();
    try restoreLocked(tx, paths.factory);
}

/// Put the factory application back and restart it, as one operation. R03: the manager has no
/// part in this. An operator-requested rollback that restored the file and then issued a separate
/// restart could lose the restart to a dying manager and leave the previous candidate running in
/// memory against factory bytes on disk.
pub fn restoreAndRestart(paths: Paths, hooks: TrialHooks) Error!void {
    const tx = try Txn.open(paths);
    defer tx.close();
    try restoreAndRestartLocked(tx, paths, hooks);
}

/// What the transaction's own durable records and the live file say right now. Read-only: no
/// lock is taken, because a reader must never be able to block the transaction or be refused by
/// it, and every mutation in this module publishes by atomic rename, so a reader sees either the
/// old file or the new one.
///
/// `unknown` is a real answer and means "this program cannot prove anything here": unreadable
/// directory, unreadable records, an unopenable live file. Nothing may treat it as committed.
pub const EvidenceState = enum {
    /// the factory application is live. This is also the state after a deliberate rollback, where
    /// the authoritative counter still names a release that is no longer running.
    factory,
    /// a durable committed record describes the bytes that are live
    committed,
    /// a candidate is installed and pending, with no committed record for it: unproven
    candidate,
    /// the live file is neither the factory app nor any record's bytes
    foreign,
    unknown,
};

pub const Evidence = struct {
    state: EvidenceState,
    /// The durable committed record, when there is one. This is the authoritative counter:
    /// it is never decreased, and it is the only thing that can name a release as installed.
    committed: ?verify.Record = null,
    /// A pending, uncommitted candidate. Present while a trial is running.
    pending: ?verify.Record = null,

    /// Whether the committed record is exactly the identity the caller holds.
    pub fn names(self: *const Evidence, rec: *const verify.Record) bool {
        const c = self.committed orelse return false;
        return c.counter == rec.counter and c.size == rec.size and std.mem.eql(u8, c.digestText(), rec.digestText());
    }
};

pub fn inspect(paths: Paths) Evidence {
    const owner = sys.uidSelf();
    const root = ghm_open_update_directory(paths.root_dir, owner, 1);
    if (root < 0) return .{ .state = .unknown };
    defer sys.closeFd(root);
    const live_dir = ghm_open_update_directory(paths.live_dir, owner, 0);
    if (live_dir < 0) return .{ .state = .unknown };
    defer sys.closeFd(live_dir);
    const tx = Txn{ .component = paths.component, .factory_link = paths.factory_link, .factory = paths.factory, .root = root, .live = live_dir, .owner = owner, .counter_path = paths.counter_path };
    const committed = tx.read(counter_name) catch return .{ .state = .unknown };
    const pending = tx.read(pending_name) catch return .{ .state = .unknown };
    const fd = openLive(tx) orelse return .{ .state = .unknown };
    defer sys.closeFd(fd);
    // A committed record is the only thing that can make bytes authoritative, and it has to
    // describe the file that is actually live: the counter naming bytes that are not running is
    // a torn transaction, not a commit.
    if (committed) |rec| {
        if (matches(fd, &rec)) return .{ .state = .committed, .committed = rec, .pending = pending };
    }
    if (pending) |rec| {
        if (matches(fd, &rec)) return .{ .state = .candidate, .committed = committed, .pending = rec };
    }
    // The factory application being live is not a contradiction of a committed record: a deliberate
    // rollback puts the factory app back and the authoritative counter stays where it was (it is
    // never decreased). So this is checked before anything is called foreign, or every rolled-back
    // device would read as an unexplained binary.
    if (matchesFactory(fd, paths.factory)) return .{ .state = .factory, .committed = committed, .pending = pending };
    return .{ .state = .foreign, .committed = committed, .pending = pending };
}

/// Must run before the collector is started after a reboot. Without a durably
/// committed record for these exact bytes, never boot a pending candidate.
/// Do not read the manager's journal, and never advance the counter here.
pub fn recoverInterrupted(paths: Paths) Error!void {
    const tx = try Txn.open(paths);
    defer tx.close();
    const accepted = try tx.read(counter_name);
    const pending = try tx.read(pending_name) orelse {
        // Missing pending is not permission to run arbitrary overlay bytes.
        // A reboot may leave either the signed committed app or the immutable
        // factory app live (including after a deliberate factory restore).
        if (openLive(tx)) |fd| {
            defer sys.closeFd(fd);
            if (!(if (accepted) |committed| matches(fd, &committed) else false) and
                !matchesFactory(fd, paths.factory)) try restoreLocked(tx, paths.factory);
        } else try restoreLocked(tx, paths.factory);
        try remove(tx.root, snapshot_name);
        try remove(tx.root, record_temp);
        if (!sys.syncFd(tx.root)) return error.Io;
        // Re-publish the committed record so the manager sees it after a power cut
        // between the durable commit and the publish.
        if (accepted) |committed| publishCounter(tx.counter_path, &committed);
        return;
    };
    if (accepted) |committed| {
        if (committed.counter == pending.counter and committed.size == pending.size and
            std.mem.eql(u8, committed.digestText(), pending.digestText()))
        {
            if (openLive(tx)) |fd| {
                defer sys.closeFd(fd);
                if (matches(fd, &committed)) {
                    if (!sys.syncFd(tx.root)) return error.Io;
                    try remove(tx.root, pending_name);
                    if (!sys.syncFd(tx.root)) return error.Io;
                    // Re-publish the committed record after healing the interrupted transaction.
                    publishCounter(tx.counter_path, &committed);
                    return;
                }
            }
        }
    }
    try restoreLocked(tx, paths.factory);
}

fn matchesFactory(live: sys.Fd, factory: []const u8) bool {
    const fd = sys.openRead(factory) catch return false;
    defer sys.closeFd(fd);
    if (std.c.lseek(live, 0, std.os.linux.SEEK.SET) < 0) return false;
    const built_in = verify.streamHashBounded(fd, null, app.max_artifact_bytes) orelse return false;
    const actual = verify.streamHashBounded(live, null, built_in.size) orelse return false;
    return actual.size == built_in.size and std.mem.eql(u8, &built_in.digest, &actual.digest);
}

fn restoreLocked(tx: Txn, factory: []const u8) Error!void {
    try copyFactoryLocked(tx, factory);
    try finishRestoreLocked(tx);
}

fn copyFactoryLocked(tx: Txn, factory: []const u8) Error!void {
    if (tx.factory_link and tx.component == .manager) {
        const path = sys.pathZ(factory);
        if (!path.ok) return error.Input;
        try remove(tx.live, tx.component.restoreName());
        defer remove(tx.live, tx.component.restoreName()) catch {};
        if (ghm_make_update_factory_link(tx.live, tx.component.restoreName(), path.constPtr(), tx.owner) != 0) return error.Input;
        if (std.c.renameat(tx.live, tx.component.restoreName(), tx.live, tx.component.liveName()) != 0 or !sys.syncFd(tx.live)) return error.Io;
        return;
    }
    const in = sys.openRead(factory) catch return error.Input;
    defer sys.closeFd(in);
    const out = try create(tx.live, tx.component.restoreName());
    defer sys.closeFd(out);
    defer remove(tx.live, tx.component.restoreName()) catch {};
    const copied = verify.streamHashBounded(in, out, app.max_artifact_bytes) orelse return error.Input;
    if (copied.size == 0) return error.Input;
    if (std.c.fchmod(out, 0o755) != 0 or !sys.syncFd(out)) return error.Io;
    if (std.c.renameat(tx.live, tx.component.restoreName(), tx.live, tx.component.liveName()) != 0 or !sys.syncFd(tx.live)) return error.Io;
}

fn finishRestoreLocked(tx: Txn) Error!void {
    try remove(tx.root, pending_name);
    try remove(tx.root, snapshot_name);
    if (!sys.syncFd(tx.root)) return error.Io;
}


test "component destinations and staging evidence never alias" {
    const a: Component = .app;
    const m: Component = .manager;
    try std.testing.expectEqualStrings("goheishamon", a.liveName());
    try std.testing.expectEqualStrings("goheishamon-manager", m.liveName());
    try std.testing.expect(!std.mem.eql(u8, a.stageName(), m.stageName()));
    try std.testing.expect(!std.mem.eql(u8, a.evidenceName(), m.evidenceName()));
    try std.testing.expect(!std.mem.eql(u8, a.restoreName(), m.restoreName()));
    try std.testing.expectEqual(manifest.Component.app, a.manifestComponent());
    try std.testing.expectEqual(manifest.Component.manager, m.manifestComponent());
}
