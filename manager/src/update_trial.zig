//! R03: one durable, root-owned OTA transaction.
//!
//! The shipped path used to be a conversation: the manager asked root to activate, then to
//! restart, then it sampled CPU time by itself, then it asked root to commit. Every one of those
//! requests was a place the transaction could lose its owner — the browser closed, the manager
//! was restarted, the helper was killed, the reply timed out — and each of them left the device
//! holding a half-finished decision. This module is the other answer: root is told once that a
//! trial should happen, and root then owns it from installing the verified snapshot through
//! probation to commit or restoration, in a process that is not a child of whoever asked.
//!
//! Three rules hold the design up:
//!
//!   * The transaction's state is a durable file in root's own transaction directory, written
//!     before and after every step that changes the device, and mirrored to a world-readable
//!     path the manager can display. The manager never writes either.
//!   * The state that gets reported is *derived from evidence* — the committed record, the
//!     pending marker and the digest of whatever is live — not from what the transaction hoped it
//!     did. A transaction that died at any point therefore ends in a state the filesystem agrees
//!     with, and `recovery` (not `committed`) is the answer whenever this program cannot prove it.
//!   * Exactly one transaction may hold the device. That is a kernel `flock` on a file inside the
//!     transaction directory, held for the whole transaction and released by the kernel if the
//!     process is killed, so a dead trial cannot wedge the device and a second request is refused
//!     rather than interleaved.
//!
//! Nothing here makes a trust decision that `update_transaction.zig` does not already make: this
//! module owns the *durability and the reporting*, the transaction owns verification.
const std = @import("std");
const app = @import("app.zig");
const ct = @import("ct.zig");
const manifest = @import("manifest.zig");
const sys = @import("sys.zig");
const tx = @import("update_transaction.zig");
const verify = @import("update_verify.zig");

extern "c" fn ghm_open_update_directory(dir: [*:0]const u8, owner: u32, private: c_int) c_int;

const journal_name: [*:0]const u8 = "trial";
/// The same name as a slice, for the tests: `[]const u8` is what the file helpers take, and one name
/// has to mean one file in both directions.
const journal_text: []const u8 = "trial";
const journal_temp: [*:0]const u8 = "trial.new";
const lock_name: [*:0]const u8 = "trial.lock";
const header = "ghm-root-trial v=1\n";
/// A restoration retry count is a small number or it is a broken record. `app.trial_restore_retries`
/// bounds what this program can produce; the rest is headroom for a journal written by a newer
/// version, which must read as "many retries", not as corrupt.
const max_retries_reported = 1000;

pub const Error = error{ UnsafeDirectory, Busy, Corrupt, Io, NoClaim };

/// Where the transaction is. There is deliberately no `claimed`: the process that runs a trial is
/// the process that announces it, under the lock, so an announcement can never exist without an
/// owner. A dispatch whose runner died before announcing leaves the previous state untouched,
/// which is the honest answer (and the dispatch reports it as unacknowledged).
pub const State = enum {
    running,
    committed,
    restored,
    recovery,

    pub fn name(self: State) []const u8 {
        return switch (self) {
            .running => "running",
            .committed => "committed",
            .restored => "restored",
            .recovery => "recovery-required",
        };
    }

    pub fn parse(text: []const u8) ?State {
        for (std.enums.values(State)) |s| {
            if (std.mem.eql(u8, s.name(), text)) return s;
        }
        return null;
    }

    /// A state the transaction cannot leave by itself; nothing further is owed to it.
    pub fn terminal(self: State) bool {
        return self != .running;
    }
};

/// Why the transaction ended the way it did. A fixed vocabulary, never text from a manifest, a
/// request or a filesystem: the manager reflects these tokens to an operator.
pub const Reason = enum {
    none,
    unhealthy,
    restart_failed,
    restore_failed,
    no_space,
    bad_input,
    signature,
    digest,
    pending,
    live_mismatch,
    corrupt,
    io,
    interrupted,
    stalled,
    /// An operator asked for the factory application back. Distinct from a failed trial: nothing
    /// was wrong with the candidate, and saying "health-check-failed" would invent a cause.
    operator_requested,

    pub fn name(self: Reason) []const u8 {
        return switch (self) {
            .none => "none",
            .unhealthy => "health-check-failed",
            .restart_failed => "restart-failed",
            .restore_failed => "restore-failed",
            .no_space => "insufficient-flash",
            .bad_input => "staging-invalid",
            .signature => "manifest-refused",
            .digest => "digest-mismatch",
            .pending => "update-already-running",
            .live_mismatch => "live-mismatch",
            .corrupt => "record-corrupt",
            .io => "storage-error",
            .interrupted => "interrupted",
            .stalled => "trial-stalled",
            .operator_requested => "operator-requested",
        };
    }

    pub fn parse(text: []const u8) ?Reason {
        for (std.enums.values(Reason)) |r| {
            if (std.mem.eql(u8, r.name(), text)) return r;
        }
        return null;
    }

    /// The transaction's own failure vocabulary, in tokens this module is allowed to publish.
    /// Anything unrecognized is `io`: an unexplained failure is not evidence of a specific one.
    pub fn fromError(err: anyerror) Reason {
        return switch (err) {
            error.NotHealthy => .unhealthy,
            error.RestartFailed => .restart_failed,
            error.RestoreFailed => .restore_failed,
            error.Space => .no_space,
            error.Input => .bad_input,
            error.SignatureOrPolicy => .signature,
            error.Digest => .digest,
            error.Pending => .pending,
            error.LiveMismatch => .live_mismatch,
            error.Corrupt => .corrupt,
            error.NoPending => .pending,
            error.Busy => .pending,
            else => .io,
        };
    }
};

/// The durable transaction record. `seq` only ever increases and is what tells a reader (and the
/// manager) whether an answer is newer than the last one it saw.
pub const Entry = struct {
    seq: u64 = 0,
    state: State = .running,
    reason: Reason = .none,
    pid: u32 = 0,
    mono_ms: u64 = 0,
    deadline_ms: u64 = 0,
    retries: u32 = 0,
    counter: u64 = 0,
    size: u64 = 0,
    digest: [verify.hex_len]u8 = [_]u8{0} ** verify.hex_len,
    digest_len: usize = 0,
    version: [app.max_version_bytes]u8 = [_]u8{0} ** app.max_version_bytes,
    version_len: usize = 0,
    boot: [app.max_boot_id_bytes]u8 = [_]u8{0} ** app.max_boot_id_bytes,
    boot_len: usize = 0,

    pub fn digestText(self: *const Entry) []const u8 {
        return self.digest[0..self.digest_len];
    }

    pub fn versionText(self: *const Entry) []const u8 {
        return self.version[0..self.version_len];
    }

    pub fn bootText(self: *const Entry) []const u8 {
        return self.boot[0..self.boot_len];
    }

    /// Identity of the candidate this transaction is about, as a transaction record.
    pub fn record(self: *const Entry) ?verify.Record {
        if (self.digest_len != verify.hex_len or self.counter == 0 or self.size == 0) return null;
        var rec = verify.Record{ .counter = self.counter, .size = self.size, .digest_len = self.digest_len };
        @memcpy(rec.digest[0..self.digest_len], self.digestText());
        rec.version_len = self.version_len;
        @memcpy(rec.version[0..self.version_len], self.versionText());
        return rec;
    }
};

fn setField(dst: []u8, dst_len: *usize, text: []const u8) bool {
    if (text.len > dst.len) return false;
    @memcpy(dst[0..text.len], text);
    dst_len.* = text.len;
    return true;
}

/// Fills the identity fields from one of the transaction's own records.
pub fn entryFromRecord(base: Entry, rec: *const verify.Record) Entry {
    var out = base;
    out.counter = rec.counter;
    out.size = rec.size;
    out.digest_len = 0;
    out.version_len = 0;
    if (rec.digest_len == verify.hex_len) @memcpy(out.digest[0..verify.hex_len], rec.digestText()) else return out;
    out.digest_len = verify.hex_len;
    if (rec.version_len > 0 and rec.version_len <= out.version.len) {
        @memcpy(out.version[0..rec.version_len], rec.versionText());
        out.version_len = rec.version_len;
    }
    return out;
}

// ---------------------------------------------------------------------------
// codec: strict, bounded, one spelling per field
// ---------------------------------------------------------------------------

pub const FormatError = error{ Corrupt, NoSpaceLeft };

/// Appends `text` at `at`, refusing to write past the buffer. Every writer here goes through this so
/// the bound check and the cursor move can never disagree.
fn put(dst: []u8, at: *usize, text: []const u8) FormatError!void {
    if (at.* + text.len > dst.len) return error.NoSpaceLeft;
    @memcpy(dst[at.*..][0..text.len], text);
    at.* += text.len;
}

/// `key=value` on its own line. `key` includes the `=`, `value` does not include the newline.
fn putLine(dst: []u8, at: *usize, key: []const u8, value: []const u8) FormatError!void {
    try put(dst, at, key);
    try put(dst, at, value);
    try put(dst, at, "\n");
}

/// `value` as decimal. `std.fmt` is used rather than a hand-rolled digit loop so the bytes written
/// here are exactly the bytes `parseEntry` will accept, and the caller's scratch is the bound.
fn fmtInt(buf: []u8, value: anytype) FormatError![]const u8 {
    return std.fmt.bufPrint(buf, "{d}", .{value}) catch error.NoSpaceLeft;
}

pub fn formatEntry(entry: *const Entry, dst: []u8) FormatError![]const u8 {
    // A commit without an identity to point at is not a state anybody should read back.
    if (entry.state == .committed and (entry.digest_len != verify.hex_len or entry.counter == 0)) return error.Corrupt;
    var at: usize = 0;
    try put(dst, &at, header);
    var num: [24]u8 = undefined;
    try putLine(dst, &at, "seq=", try fmtInt(&num, entry.seq));
    try putLine(dst, &at, "state=", entry.state.name());
    try putLine(dst, &at, "reason=", entry.reason.name());
    try putLine(dst, &at, "pid=", try fmtInt(&num, entry.pid));
    try putLine(dst, &at, "mono_ms=", try fmtInt(&num, entry.mono_ms));
    try putLine(dst, &at, "deadline_ms=", try fmtInt(&num, entry.deadline_ms));
    try putLine(dst, &at, "retries=", try fmtInt(&num, entry.retries));
    try putLine(dst, &at, "counter=", try fmtInt(&num, entry.counter));
    try putLine(dst, &at, "size=", try fmtInt(&num, entry.size));
    try putLine(dst, &at, "sha256=", entry.digestText());
    try putLine(dst, &at, "version=", entry.versionText());
    try putLine(dst, &at, "boot=", entry.bootText());
    return dst[0..at];
}

/// Every field exactly once, in a known spelling, with a bounded value. Anything else is corrupt:
/// a transaction record that this program cannot read has to stop the machine, not be guessed at.
pub fn parseEntry(text: []const u8) FormatError!Entry {
    var e = Entry{ .state = .running };
    var have = [_]bool{false} ** 12;
    var first = true;
    var it = std.mem.splitScalar(u8, text, '\n');
    while (it.next()) |line| {
        if (line.len == 0) continue;
        if (first) {
            if (!std.mem.eql(u8, line, std.mem.trim(u8, header, "\n"))) return error.Corrupt;
            first = false;
            continue;
        }
        const eq = std.mem.indexOfScalar(u8, line, '=') orelse return error.Corrupt;
        const key = line[0..eq];
        const val = line[eq + 1 ..];
        const i: usize = if (std.mem.eql(u8, key, "seq")) 0 else if (std.mem.eql(u8, key, "state")) 1 else if (std.mem.eql(u8, key, "reason")) 2 else if (std.mem.eql(u8, key, "pid")) 3 else if (std.mem.eql(u8, key, "mono_ms")) 4 else if (std.mem.eql(u8, key, "deadline_ms")) 5 else if (std.mem.eql(u8, key, "retries")) 6 else if (std.mem.eql(u8, key, "counter")) 7 else if (std.mem.eql(u8, key, "size")) 8 else if (std.mem.eql(u8, key, "sha256")) 9 else if (std.mem.eql(u8, key, "version")) 10 else if (std.mem.eql(u8, key, "boot")) 11 else return error.Corrupt;
        if (have[i]) return error.Corrupt;
        have[i] = true;
        switch (i) {
            0 => e.seq = ct.parseU64Strict(val, std.math.maxInt(u64)) orelse return error.Corrupt,
            1 => e.state = State.parse(val) orelse return error.Corrupt,
            2 => e.reason = Reason.parse(val) orelse return error.Corrupt,
            3 => e.pid = std.fmt.parseInt(u32, val, 10) catch return error.Corrupt,
            4 => e.mono_ms = ct.parseU64Strict(val, std.math.maxInt(u64)) orelse return error.Corrupt,
            5 => e.deadline_ms = ct.parseU64Strict(val, std.math.maxInt(u64)) orelse return error.Corrupt,
            6 => e.retries = @intCast(ct.parseU64Strict(val, max_retries_reported) orelse return error.Corrupt),
            7 => e.counter = ct.parseU64Strict(val, std.math.maxInt(u64)) orelse return error.Corrupt,
            8 => e.size = ct.parseU64Strict(val, app.max_artifact_bytes) orelse return error.Corrupt,
            9 => {
                // An empty digest means "this transaction has no candidate identity yet", which is
                // normal for a running trial and is not corruption. A committed entry still has to
                // carry one, and that is checked below.
                if (val.len == 0) continue;
                if (val.len != verify.hex_len) return error.Corrupt;
                for (val) |c| if (!std.ascii.isHex(c) or std.ascii.isUpper(c)) return error.Corrupt;
                if (!setField(&e.digest, &e.digest_len, val)) return error.Corrupt;
            },
            10 => if (val.len > 0 and !setField(&e.version, &e.version_len, val)) return error.Corrupt,
            11 => if (val.len > 0 and !setField(&e.boot, &e.boot_len, val)) return error.Corrupt,
            else => unreachable,
        }
    }
    for (have[0..9]) |seen| if (!seen) return error.Corrupt;
    if (e.state == .committed and (e.counter == 0 or e.digest_len != verify.hex_len)) return error.Corrupt;
    return e;
}

// ---------------------------------------------------------------------------
// the durable lock: one transaction at a time, released by the kernel on death
// ---------------------------------------------------------------------------

pub const Lock = struct {
    root: sys.Fd,
    fd: sys.Fd,

    /// The outcome of trying to take the transaction lock: either the lock, or the reason there is
    /// no lock, with "somebody else owns the device" distinguished from "this directory is not
    /// safe". A caller must not treat either refusal as a licence to proceed.
    pub const Acquired = struct {
        lock: ?Lock = null,
        busy: bool = false,

        pub fn ok(self: Acquired) bool {
            return self.lock != null;
        }
    };

    pub fn tryAcquire(paths: tx.Paths) Acquired {
        const owner = sys.uidSelf();
        const root = ghm_open_update_directory(paths.root_dir, owner, 1);
        if (root < 0) return .{};
        const fd = std.posix.openatZ(root, lock_name, .{ .ACCMODE = .RDWR, .CREAT = true, .CLOEXEC = true, .NOFOLLOW = true }, 0o600) catch {
            sys.closeFd(root);
            return .{};
        };
        // LOCK_EX | LOCK_NB. Held on the open file description for the whole transaction, so a
        // killed runner releases it and a new one can heal what it left behind.
        if (std.os.linux.flock(fd, 2 | 4) != 0) {
            sys.closeFd(fd);
            sys.closeFd(root);
            return .{ .busy = true };
        }
        return .{ .lock = .{ .root = root, .fd = fd } };
    }

    pub fn release(self: Lock) void {
        sys.closeFd(self.fd);
        sys.closeFd(self.root);
    }

    /// Whether anybody holds the transaction lock right now. A read-only probe: it tries and
    /// immediately gives up, so it cannot block a running transaction.
    pub fn held(paths: tx.Paths) bool {
        const owner = sys.uidSelf();
        const root = ghm_open_update_directory(paths.root_dir, owner, 1);
        if (root < 0) return false;
        defer sys.closeFd(root);
        const fd = std.posix.openatZ(root, lock_name, .{ .ACCMODE = .RDWR, .CREAT = false, .CLOEXEC = true, .NOFOLLOW = true }, 0) catch return false;
        defer sys.closeFd(fd);
        return std.os.linux.flock(fd, 2 | 4) != 0;
    }
};

// ---------------------------------------------------------------------------
// journal and published mirror
// ---------------------------------------------------------------------------

fn rootDir(paths: tx.Paths) Error!sys.Fd {
    const fd = ghm_open_update_directory(paths.root_dir, sys.uidSelf(), 1);
    if (fd < 0) return error.UnsafeDirectory;
    return fd;
}

/// Reads the journal. Absent is `null`; present-but-unreadable is an error, never a silent
/// absence, because "no transaction has ever run" and "I cannot tell" are different answers.
pub fn read(paths: tx.Paths) Error!?Entry {
    const root = try rootDir(paths);
    defer sys.closeFd(root);
    const fd = std.posix.openatZ(root, journal_name, .{ .ACCMODE = .RDONLY, .CLOEXEC = true, .NOFOLLOW = true }, 0) catch |err| switch (err) {
        error.FileNotFound => return null,
        else => return error.Io,
    };
    defer sys.closeFd(fd);
    var buf: [1024]u8 = undefined;
    const n = sys.readBounded(fd, &buf) catch return error.Corrupt;
    if (n == 0) return error.Corrupt;
    return parseEntry(buf[0..n]) catch return error.Corrupt;
}

fn removeTemp(root: sys.Fd) void {
    if (std.c.unlinkat(root, journal_temp, 0) != 0 and sys.errnoNow() != @intFromEnum(std.posix.E.NOENT)) return;
}

fn writeJournal(root: sys.Fd, entry: *const Entry) Error!void {
    var buf: [1024]u8 = undefined;
    const text = formatEntry(entry, &buf) catch return error.Corrupt;
    // Same shape as the transaction's own record writes: drop a leftover temp, create an
    // exclusive one, write it, fsync it, rename it, fsync the directory. The temp name belongs to
    // this directory and every writer of it holds the transaction lock.
    removeTemp(root);
    const fd = std.posix.openatZ(root, journal_temp, .{ .ACCMODE = .WRONLY, .CREAT = true, .EXCL = true, .CLOEXEC = true }, 0o600) catch return error.Io;
    defer sys.closeFd(fd);
    sys.writeAll(fd, text) catch {
        removeTemp(root);
        return error.Io;
    };
    if (!sys.syncFd(fd)) {
        removeTemp(root);
        return error.Io;
    }
    if (std.c.renameat(root, journal_temp, root, journal_name) != 0) {
        removeTemp(root);
        return error.Io;
    }
    if (!sys.syncFd(root)) return error.Io;
}

/// The manager-facing mirror: the same bytes, public mode, in a root-owned directory the manager
/// can read and cannot write. A failed mirror never undoes a durable journal — the next status
/// call re-publishes it. Nothing is published at all when the caller has no mirror path, which the
/// manager must then read as "root has not answered".
fn publish(paths: tx.Paths, entry: *const Entry) void {
    if (paths.status_path.len == 0) return;
    var buf: [1024]u8 = undefined;
    const text = formatEntry(entry, &buf) catch return;
    // Avoid rewriting flash for repeated status reads of the same state.
    var current_buf: [1024]u8 = undefined;
    if (sys.readSmallFile(paths.status_path, &current_buf)) |current| {
        if (std.mem.eql(u8, text, current)) return;
    } else |_| {}
    const dir = sys.dirName(paths.status_path) catch return;
    sys.writePublicFileAtomic(dir, paths.status_path, text) catch {};
}

/// Durably records a transaction state and mirrors it for the manager.
///
/// The caller owns the transaction lock: an unlocked writer could publish a state that overtakes a
/// running transaction's own sequence, which would hand the manager an answer older than the truth.
pub fn record(paths: tx.Paths, entry: *const Entry) Error!void {
    const root = try rootDir(paths);
    defer sys.closeFd(root);
    try writeJournal(root, entry);
    publish(paths, entry);
}

// ---------------------------------------------------------------------------
// identity helpers
// ---------------------------------------------------------------------------

pub fn bootId(dst: []u8) ?[]const u8 {
    var buf: [64]u8 = undefined;
    const raw = sys.readSmallFile("/proc/sys/kernel/random/boot_id", &buf) catch return null;
    const text = std.mem.trim(u8, raw, " \r\n");
    if (text.len != 36 or text.len > dst.len) return null;
    for (text, 0..) |c, i| {
        switch (i) {
            8, 13, 18, 23 => if (c != '-') return null,
            else => if (!std.ascii.isHex(c)) return null,
        }
    }
    @memcpy(dst[0..text.len], text);
    return dst[0..text.len];
}

/// This process's id, in the width a journal stores. A pid is never negative, and 0 would read as
/// "no owner", so an unexpected value is published as 0 rather than as a lie about a process.
pub fn selfPid() u32 {
    const p: i32 = std.os.linux.getpid();
    return if (p > 0) @intCast(p) else 0;
}

/// Whether a PID is still a live process in this boot. `ESRCH` means it is not; `EPERM` means it
/// exists and belongs to somebody else, which counts as alive.
pub fn pidAlive(pid: u32) bool {
    if (pid <= 1) return false;
    var path: [64]u8 = undefined;
    const p = std.fmt.bufPrint(&path, "/proc/{d}", .{pid}) catch return false;
    const z = sys.pathZ(p);
    if (!z.ok) return false;
    // The `/proc/<pid>` directory, not the process: a pid that belongs to another user still opens
    // (its `environ` does not, but existence is what is being asked), and a pid that is gone returns
    // ENOENT. No stat is needed, which keeps this off the ABI surface `sys.zig` documents.
    const fd = std.posix.openatZ(std.posix.AT.FDCWD, z.constPtr(), .{
        .ACCMODE = .RDONLY,
        .DIRECTORY = true,
        .NOFOLLOW = true,
        .CLOEXEC = true,
    }, 0) catch return false;
    sys.closeFd(fd);
    return true;
}

/// Records which boot a transaction belongs to. A monotonic clock restarts at zero, so a reader
/// that cannot say which boot wrote a record cannot say whether the transaction it describes is
/// still running.
pub fn setBoot(entry: *Entry, boot: []const u8) bool {
    return setField(&entry.boot, &entry.boot_len, boot);
}

/// Whether a journal entry belongs to a different boot than the one asking. Monotonic time restarts
/// at zero, so `mono_ms` alone cannot tell a running transaction from one that died days ago.
pub fn fromOtherBoot(entry: *const Entry, boot: []const u8) bool {
    return entry.boot_len > 0 and boot.len > 0 and !std.mem.eql(u8, entry.bootText(), boot);
}

/// Whether the transaction the journal describes is still being run by somebody.
pub fn inFlight(paths: tx.Paths, entry: *const Entry, boot: []const u8) bool {
    if (entry.state != .running) return false;
    if (fromOtherBoot(entry, boot)) return false;
    // The lock is the authority; the PID is a secondary check that catches a journal naming a
    // recycled PID after the holder died.
    return Lock.held(paths) or pidAlive(entry.pid);
}

// ---------------------------------------------------------------------------
// settling: what the durable evidence says the transaction achieved
// ---------------------------------------------------------------------------

/// What a derivation produced: the entry to publish, and whether it differs from what was read.
pub const Settled = struct {
    entry: Entry,
    /// The state this function wrote, which is not always what was asked for: a transaction that
    /// could not be restored stays `recovery-required` however often it is polled.
    changed: bool = false,
};

/// Derives the transaction's state from root's own records and the live file. This is the only
/// place a state is decided, so the same function serves the running transaction, a status poll
/// and the reconciliation after a reboot.
///
/// `owned` says whether the transaction the entry describes is *still being run* by somebody. That
/// distinction is what keeps a mid-flight device from being misread: while activate is in progress
/// the live file is still the factory application, and while a rollback is in progress it is a
/// pending candidate. Neither is an outcome. The one transient state that is an outcome is a
/// durable commit of these exact bytes, which is provable and is reported even under an owner.
///
/// `repair` says whether this call may fix what it finds (a pending candidate with no committed
/// record, left by a transaction that died). A new transaction and a rollback do; a status read and
/// a boot reconciliation do not, because an operator asking "where are we?" must not be able to
/// restart a service, and boot recovery owns that decision.
pub fn settle(paths: tx.Paths, base: Entry, repair: bool, hooks: ?tx.TrialHooks, owned: bool) Settled {
    var out = base;
    const evidence = tx.inspect(paths);
    // Factory bytes on disk do not prove that the fallback restarted. A
    // same-boot observation must not erase a failed rollback just because
    // its rename succeeded. Pending survives until the restart succeeds;
    // an operator restore records its intent even when there is no pending.
    const unfinished_restore = base.reason == .restore_failed or
        (evidence.state == .factory and evidence.pending != null);
    if (unfinished_restore and !owned) {
        out.state = .recovery;
        out.reason = .restore_failed;
        if (!repair or hooks == null) {
            // Boot recovery already tried to clear pending. It can reconcile
            // a root journal with factory bytes only if that repair completed.
            if (!repair or evidence.state != .factory or evidence.pending != null) {
                return .{ .entry = out, .changed = out.state != base.state or out.reason != base.reason };
            }
            out.state = .restored;
            out.reason = .interrupted;
            out.counter = if (evidence.committed) |rec| rec.counter else 0;
            return .{ .entry = out, .changed = true };
        }
        out.retries +|= 1;
        if (restoreWithRetries(paths, hooks.?)) {
            out.state = .restored;
            out.reason = .interrupted;
            out.digest_len = 0;
            out.size = 0;
            out.counter = if (evidence.committed) |rec| rec.counter else 0;
        }
        return .{ .entry = out, .changed = true };
    }
    // A `committed` claim is the one state that can never rest on the journal alone. If the live
    // bytes and the authoritative counter do not show it, the claim is false, and it stays false even
    // while a transaction holds the device: this is the case where an owner wrote a commit and
    // something else has since replaced the application.
    if (base.state == .committed and evidence.state != .committed) {
        out.state = .recovery;
        out.reason = if (evidence.state == .unknown) .io else .live_mismatch;
        out.retries = base.retries +| 1;
        return .{ .entry = out, .changed = true };
    }
    switch (evidence.state) {
        .committed => {
            // While a live transaction owns the device its own journal is the answer: the runner
            // publishes `committed` itself after it bumps the counter, and a poll that jumped in
            // front of it would report a finished transaction while root was still working.
            if (owned and base.state != .committed) return .{ .entry = out };
            // The counter record is authoritative and describes the live bytes. Whether or not
            // this journal entry is the one that produced it, the device is committed and the
            // counter has not gone backwards.
            if (evidence.committed) |rec| out = entryFromRecord(base, &rec);
            out.reason = if (base.state == .running and base.reason == .none) .none else base.reason;
            out.state = .committed;
        },
        .factory => {
            if (owned) return .{ .entry = out };
            out.state = .restored;
            if (base.state == .running) out.reason = if (base.reason == .none) .unhealthy else base.reason;
            out.digest_len = 0;
            out.size = 0;
            out.counter = if (evidence.committed) |rec| rec.counter else 0;
        },
        .candidate => {
            // Installed, unproven. A trial still owns it, so it stays running; nobody else may
            // leave it that way, so reconciliation restores it.
            if (owned) return .{ .entry = out };
            if (repair) {
                if (hooks) |h| {
                    if (restoreWithRetries(paths, h)) {
                        out.state = .restored;
                        out.reason = .interrupted;
                        out.retries = base.retries +| 1;
                        out.digest_len = 0;
                        out.size = 0;
                        out.counter = if (evidence.committed) |rec| rec.counter else 0;
                    } else {
                        out.state = .recovery;
                        out.reason = .restore_failed;
                        out.retries = base.retries +| 1;
                    }
                } else {
                    // Nothing to restore with: this call cannot prove the device, and an unproven
                    // candidate with no owner is exactly what recovery-required means.
                    out.state = .recovery;
                    out.reason = .restore_failed;
                }
            } else {
                // No owner, and this call does not mutate: say what is true (root cannot prove
                // these bytes and nobody owns them) rather than keeping a dead promise alive.
                out.state = .recovery;
                out.reason = .interrupted;
                out.digest_len = 0;
                out.size = 0;
                out.counter = if (evidence.committed) |rec| rec.counter else 0;
            }
        },
        // Neither the factory app nor any record's bytes: this is the state the manager must
        // never be told is committed, whatever the journal used to say.
        .foreign, .unknown => {
            if (owned) return .{ .entry = out };
            out.state = .recovery;
            if (out.reason == .none) out.reason = if (evidence.state == .unknown) .io else .live_mismatch;
            out.retries = base.retries +| 1;
        },
    }
    return .{ .entry = out, .changed = out.state != base.state or out.reason != base.reason };
}

/// Bounded restoration retries. The factory application is immutable and on /rom, so retrying is
/// safe; an endless loop against a dying overlay is not, and after `app.trial_restore_retries`
/// the answer becomes a state an operator can see.
fn restoreWithRetries(paths: tx.Paths, hooks: tx.TrialHooks) bool {
    var attempt: u32 = 0;
    while (attempt <= app.trial_restore_retries) : (attempt += 1) {
        tx.restoreAndRestart(paths, hooks) catch {
            if (attempt < app.trial_restore_retries) sys.sleepMs(app.trial_restore_backoff_ms);
            continue;
        };
        const after = tx.inspect(paths);
        if (after.state == .factory or after.state == .committed) return true;
    }
    return false;
}

// ---------------------------------------------------------------------------
// the transaction body
// ---------------------------------------------------------------------------

/// Result of running a trial to its durable end. `busy` refuses to say anything about the device:
/// another transaction owns it, and a second answer would be a guess about work in progress.
pub const Outcome = union(enum) {
    committed: Entry,
    restored: Entry,
    recovery: Entry,
    busy,
    refused: struct { reason: Reason, entry: ?Entry },
};

/// Runs the whole root-owned trial: install the verified snapshot, restart it, let the progress
/// sampler decide, then commit or restore and restart the fallback. Takes the device lock for the
/// duration and refuses if it is already held.
///
/// Every transition is durable before the step that can fail, and the final state is derived from
/// the filesystem rather than from what the transaction intended: a runner killed at any point
/// leaves a journal that reconciliation can finish honestly.
pub fn run(paths: tx.Paths, policy: manifest.Policy, hooks: tx.TrialHooks) Outcome {
    const acquired = Lock.tryAcquire(paths);
    if (acquired.busy) return .busy;
    if (acquired.lock == null) return .{ .refused = .{ .reason = .io, .entry = null } };
    const lock = acquired.lock.?;
    defer lock.release();

    var boot_buf: [app.max_boot_id_bytes]u8 = undefined;
    const boot = bootId(&boot_buf) orelse return .{ .refused = .{ .reason = .corrupt, .entry = null } };

    const previous = read(paths) catch return .{ .refused = .{ .reason = .corrupt, .entry = null } };
    // A transaction that stopped mid-flight is finished here, not joined: the lock we hold proves
    // its owner is gone. Whatever it left pending is unproven, so it goes back to the factory app
    // before a new candidate is installed.
    var retries: u32 = 0;
    if (previous) |p| {
        if (p.state == .running or (p.state == .recovery and p.reason == .restore_failed)) {
            const healed = settle(paths, p, true, hooks, false);
            record(paths, &healed.entry) catch return .{ .refused = .{ .reason = .io, .entry = p } };
            retries = healed.entry.retries;
            if (healed.entry.state == .recovery) return .{ .recovery = healed.entry };
        }
    }

    const now = sys.monotonicMs();
    var start = Entry{
        .seq = if (previous) |p| p.seq + 1 else 1,
        .state = .running,
        .reason = .none,
        .pid = selfPid(),
        .mono_ms = now,
        .deadline_ms = now +% app.trial_budget_ms,
        .retries = retries,
    };
    _ = setField(&start.boot, &start.boot_len, boot);
    record(paths, &start) catch return .{ .refused = .{ .reason = .io, .entry = start } };

    // One attempt, one lock, one health decision: everything inside is the transaction primitive.
    var trial_err: ?tx.Error = null;
    tx.trial(paths, policy, hooks) catch |err| {
        trial_err = err;
    };

    // Derive, never assume. If the counter is durable and matches the live file the trial
    // committed even if the process was killed on its way back from the last fsync; if a candidate
    // is still pending, the trial did not finish and the fallback goes back.
    var base = start;
    if (trial_err) |err| base.reason = Reason.fromError(err);
    const settled = settle(paths, base, true, hooks, false);
    record(paths, &settled.entry) catch {
        // The device may well be correct while the journal could not be written. Say so: an
        // unwritable transaction directory means nothing here can be reported as committed.
        var failed = settled.entry;
        failed.state = .recovery;
        failed.reason = .io;
        return .{ .recovery = failed };
    };
    return switch (settled.entry.state) {
        .committed => .{ .committed = settled.entry },
        .restored => .{ .restored = settled.entry },
        .recovery => .{ .recovery = settled.entry },
        // A pending candidate that survived its own restore is recovery, and `running` cannot be
        // the answer to a transaction that just finished: both are reported as unrecovered.
        .running => .{ .recovery = settled.entry },
    };
}

/// Reconciles the journal after a restart of the device, once `recoverInterrupted` has decided
/// what may run. A transaction that was running when power was lost is finished by evidence: a
/// durable commit is a commit, and anything else was rolled back by the boot recovery itself.
///
/// This never restores anything. Boot recovery owns that decision; if a candidate is still pending
/// here, the recovery did not work, and the honest answer is `recovery-required`.
pub fn reconcileAtBoot(paths: tx.Paths) Error!?Entry {
    const previous = try read(paths) orelse return null;
    var boot_buf: [app.max_boot_id_bytes]u8 = undefined;
    const boot = bootId(&boot_buf) orelse return previous;
    var base = previous;
    _ = setField(&base.boot, &base.boot_len, boot);
    if (base.state == .running) base.reason = .interrupted;
    const settled = settle(paths, base, true, null, false);
    var entry = settled.entry;
    if (entry.state == .committed) entry.reason = .none;
    if (entry.reason == .none and entry.state != .committed) entry.reason = .interrupted;
    // One write per boot, and only when this boot's evidence differs from what the last boot left
    // behind: the journal's boot id is stale by definition after a restart, and refreshing it is
    // what stops a reader from treating a live transaction's record as another boot's promise.
    if (settled.changed or !std.mem.eql(u8, previous.bootText(), boot)) try record(paths, &entry);
    return entry;
}

// ---------------------------------------------------------------------------
// dispatch: tell root to run one trial, and get a durable acknowledgement back
// ---------------------------------------------------------------------------

/// How the trial process is started. Production detaches it; the tests run it in the foreground,
/// which is the same state machine with a different lifetime.
pub const Spawn = *const fn (context: *anyopaque) bool;

pub const SpawnHooks = struct {
    context: *anyopaque,
    spawn: Spawn,
};

pub const Ack = enum {
    /// root durably owns a transaction now; the device will end committed or restored
    accepted,
    /// a transaction already owns the device; nothing was started
    busy,
    /// the transaction finished before the dispatch returned (a fast refusal, usually)
    finished,
    /// root never announced anything: the device state is unknown and must not be reported as ok
    unacknowledged,
};

pub const Dispatch = struct {
    ack: Ack,
    entry: ?Entry = null,
};

/// Asks root to run one trial. The runner is detached, so neither the helper's lifetime nor the
/// manager's nor the browser's is part of the transaction; what the caller gets back is the
/// durable acknowledgement, not the outcome.
///
/// Duplicate requests are refused by the lock the runner takes, and again here by the journal: a
/// second dispatch while one is running answers `busy` without starting anything.
pub fn dispatch(paths: tx.Paths, hooks: SpawnHooks, ack_wait_ms: u64) Dispatch {
    var boot_buf: [app.max_boot_id_bytes]u8 = undefined;
    const boot = bootId(&boot_buf) orelse return .{ .ack = .unacknowledged };
    const before = read(paths) catch return .{ .ack = .unacknowledged };
    if (before) |p| {
        if (inFlight(paths, &p, boot)) return .{ .ack = .busy, .entry = p };
    }
    if (!hooks.spawn(hooks.context)) return .{ .ack = .unacknowledged, .entry = before };

    // Wait for the announcement rather than for the result: the announcement is durable and it is
    // what makes the request acknowledged. A runner that never announces is reported honestly.
    const wait = if (ack_wait_ms == 0) app.trial_ack_wait_ms else ack_wait_ms;
    const deadline = sys.monotonicMs() + wait;
    var last: ?Entry = null;
    while (true) {
        const now = sys.monotonicMs();
        if (now >= deadline) break;
        if (read(paths)) |maybe| {
            if (maybe) |p| {
                if (before == null or p.seq > before.?.seq) {
                    last = p;
                    if (p.state == .running and inFlight(paths, &p, boot)) return .{ .ack = .accepted, .entry = p };
                    if (p.state.terminal()) return .{ .ack = .finished, .entry = p };
                }
            }
        } else |_| {
            return .{ .ack = .unacknowledged, .entry = before };
        }
        sys.sleepMs(20);
    }
    return .{ .ack = .unacknowledged, .entry = last };
}

// ---------------------------------------------------------------------------
// status: what the manager is shown
// ---------------------------------------------------------------------------

pub const Status = struct {
    /// The transaction's own durable state, already corrected against the evidence.
    entry: Entry = .{},
    /// Whether root proved that state on this call.
    proved: bool = false,
    /// A running transaction whose own deadline has passed: root may still be working (the lock is
    /// held), so this is a report, never a verdict.
    overdue: bool = false,
};

/// Reads the journal, corrects it against the durable evidence, and republishes the mirror.
/// `retrying` is false: a status call never mutates the device. Restoring an abandoned candidate
/// is what `run` (a new dispatch) or boot recovery does, and an operator asking "where are we?"
/// must not be able to restart a service.
pub fn status(paths: tx.Paths) Status {
    // Acquire before reading, so a status correction cannot overwrite a
    // newer journal published by a runner that finished between read and lock.
    const acquired = Lock.tryAcquire(paths);
    defer if (acquired.lock) |l| l.release();
    if (!acquired.ok() and !acquired.busy) return .{ .proved = false };
    const entry = (read(paths) catch return .{ .proved = false }) orelse return .{ .proved = true };
    const settled = if (acquired.busy) Settled{ .entry = entry } else settle(paths, entry, false, null, false);
    if (acquired.ok()) {
        if (settled.changed) {
            record(paths, &settled.entry) catch return .{ .proved = false };
        } else {
            // Retry publication if the original mirror write failed.
            publish(paths, &settled.entry);
        }
    }
    const now = sys.monotonicMs();
    return .{
        .entry = settled.entry,
        .proved = true,
        .overdue = settled.entry.state == .running and now >= settled.entry.deadline_ms,
    };
}

/// The outcome of a root-owned rollback, in the three answers the caller can act on.
pub const Restore = enum {
    /// the factory application is live again and the journal says so
    restored,
    /// a transaction owns the device: nothing was changed, and the trial's own outcome stands
    busy,
    /// the rollback could not be proved, which is a state an operator has to see
    failed,
};

/// An operator-requested rollback as one operation (R03): take the device, put the factory
/// application back, restart it, then record what the evidence shows.
///
/// Restore and restart used to be separate privileged calls, so a manager that died in between left
/// factory bytes on disk under a collector still running the candidate in memory. They are one
/// operation here, under one lock, and the state that gets published is derived afterwards rather
/// than announced before.
pub fn restoreNow(paths: tx.Paths, hooks: tx.TrialHooks) Restore {
    const acquired = Lock.tryAcquire(paths);
    if (acquired.busy) return .busy;
    if (acquired.lock == null) return .failed;
    const lock = acquired.lock.?;
    defer lock.release();

    var boot_buf: [app.max_boot_id_bytes]u8 = undefined;
    const previous = read(paths) catch return .failed;
    var base = Entry{
        .seq = if (previous) |p| p.seq +| 1 else 1,
        // Persist an unproven outcome before replacing bytes. If this process
        // dies after the rename but before restart, a poll cannot claim success.
        .state = .recovery,
        .reason = .restore_failed,
        .pid = selfPid(),
        .mono_ms = sys.monotonicMs(),
        .retries = if (previous) |p| p.retries else 0,
    };
    if (bootId(&boot_buf)) |boot| _ = setField(&base.boot, &base.boot_len, boot);
    base.retries +|= 1;
    record(paths, &base) catch return .failed;
    tx.restoreAndRestart(paths, hooks) catch return .failed;
    const evidence = tx.inspect(paths);
    if (evidence.state != .factory and evidence.state != .committed) return .failed;
    base.state = .restored;
    base.reason = .operator_requested;
    base.counter = if (evidence.committed) |rec| rec.counter else 0;
    record(paths, &base) catch return .failed;
    return .restored;
}

// ---------------------------------------------------------------------------
// tests
// ---------------------------------------------------------------------------

test "a transaction entry round-trips exactly" {
    var e = Entry{
        .seq = 7,
        .state = .committed,
        .reason = .none,
        .pid = 4321,
        .mono_ms = 12_345,
        .deadline_ms = 192_345,
        .retries = 2,
    };
    e.counter = 2_000_001;
    e.size = 654_321;
    _ = setField(&e.digest, &e.digest_len, "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef");
    _ = setField(&e.version, &e.version_len, "2.0.0-rc4");
    _ = setField(&e.boot, &e.boot_len, "12345678-9abc-4def-8123-456789abcdef");
    var buf: [1024]u8 = undefined;
    const text = try formatEntry(&e, &buf);
    const back = try parseEntry(text);
    try std.testing.expectEqual(@as(u64, 7), back.seq);
    try std.testing.expectEqual(State.committed, back.state);
    try std.testing.expectEqual(Reason.none, back.reason);
    try std.testing.expectEqual(@as(u32, 4321), back.pid);
    try std.testing.expectEqual(@as(u32, 2), back.retries);
    try std.testing.expectEqualStrings(e.versionText(), back.versionText());
    try std.testing.expectEqualStrings(e.digestText(), back.digestText());
    try std.testing.expectEqualStrings(e.bootText(), back.bootText());
    const rec = back.record().?;
    try std.testing.expectEqual(@as(u64, 2_000_001), rec.counter);
    try std.testing.expectEqual(@as(u64, 654_321), rec.size);
}

test "an unreadable entry is corrupt, never absent" {
    const good = "ghm-root-trial v=1\nseq=1\nstate=running\nreason=none\npid=2\nmono_ms=3\ndeadline_ms=4\nretries=0\ncounter=0\nsize=0\nsha256=\nversion=\nboot=\n";
    _ = good;
    const cases = [_][]const u8{
        "",
        "ghm-root-trial v=2\nseq=1\n",
        "ghm-root v=1\nseq=1\nstate=running\nreason=none\npid=2\nmono_ms=3\ndeadline_ms=4\nretries=0\ncounter=0\nsize=0\n",
        "ghm-root-trial v=1\nseq=1\nstate=running\nreason=none\npid=2\nmono_ms=3\ndeadline_ms=4\nretries=0\ncounter=0\n",
        "ghm-root-trial v=1\nseq=1\nseq=2\nstate=running\nreason=none\npid=2\nmono_ms=3\ndeadline_ms=4\nretries=0\ncounter=0\nsize=0\n",
        // A state this version does not know must not be read as a state it does.
        "ghm-root-trial v=1\nseq=1\nstate=maybe\nreason=none\npid=2\nmono_ms=3\ndeadline_ms=4\nretries=0\ncounter=0\nsize=0\n",
        "ghm-root-trial v=1\nseq=1\nstate=running\nreason=nonsense\npid=2\nmono_ms=3\ndeadline_ms=4\nretries=0\ncounter=0\nsize=0\n",
        "ghm-root-trial v=1\nseq=-1\nstate=running\nreason=none\npid=2\nmono_ms=3\ndeadline_ms=4\nretries=0\ncounter=0\nsize=0\n",
        "ghm-root-trial v=1\nseq=1\nstate=running\nreason=none\npid=2\nmono_ms=3\ndeadline_ms=4\nretries=0\ncounter=0\nsize=0\nsha256=deadbeef\n",
        // Claiming a commit without the identity a commit consists of.
        "ghm-root-trial v=1\nseq=1\nstate=committed\nreason=none\npid=2\nmono_ms=3\ndeadline_ms=4\nretries=0\ncounter=0\nsize=0\n",
    };
    for (cases) |bad| try std.testing.expectError(error.Corrupt, parseEntry(bad));
}

test "committed needs identity and a claim is bounded" {
    var buf: [1024]u8 = undefined;
    var e = Entry{ .state = .committed };
    try std.testing.expectError(error.Corrupt, formatEntry(&e, &buf));
    e.counter = 1;
    _ = setField(&e.digest, &e.digest_len, "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef");
    const text = try formatEntry(&e, &buf);
    try std.testing.expect(text.len < 512);
    const back = try parseEntry(text);
    try std.testing.expectEqual(State.committed, back.state);
    // An oversized value is refused by the parser, not truncated into acceptance.
    try std.testing.expectError(error.Corrupt, parseEntry("ghm-root-trial v=1\nseq=1\nstate=running\nreason=none\npid=2\nmono_ms=3\ndeadline_ms=4\nretries=0\ncounter=0\nsize=99999999999999\n"));
}

test "only the known states and reasons are parseable" {
    for (std.enums.values(State)) |s| try std.testing.expectEqual(s, State.parse(s.name()).?);
    try std.testing.expectEqual(@as(?State, null), State.parse("RUNNING"));
    try std.testing.expectEqual(@as(?State, null), State.parse(""));
    try std.testing.expectEqual(@as(?State, null), State.parse("committed "));
    for (std.enums.values(Reason)) |r| try std.testing.expectEqual(r, Reason.parse(r.name()).?);
    // A token that reads like something else must not sneak in.
    try std.testing.expectEqual(@as(?Reason, null), Reason.parse("ok"));
    try std.testing.expectEqual(@as(?Reason, null), Reason.parse("none; reboot"));
}

test "an error maps to a published token, never to free text" {
    try std.testing.expectEqual(Reason.unhealthy, Reason.fromError(error.NotHealthy));
    try std.testing.expectEqual(Reason.no_space, Reason.fromError(error.Space));
    try std.testing.expectEqual(Reason.signature, Reason.fromError(error.SignatureOrPolicy));
    try std.testing.expectEqual(Reason.digest, Reason.fromError(error.Digest));
    try std.testing.expectEqual(Reason.pending, Reason.fromError(error.Pending));
    try std.testing.expectEqual(Reason.live_mismatch, Reason.fromError(error.LiveMismatch));
    // Unrecognized failures are a storage error, not a claim about what went wrong.
    try std.testing.expectEqual(Reason.io, Reason.fromError(error.UnsafeDirectory));
    try std.testing.expectEqual(Reason.io, Reason.fromError(error.OutOfMemory));
}

test "a boot identity is a boot id and nothing else" {
    try std.testing.expect(fromOtherBoot(&Entry{}, "12345678-9abc-4def-8123-456789abcdef") == false);
    var e = Entry{};
    _ = setField(&e.boot, &e.boot_len, "12345678-9abc-4def-8123-456789abcdef");
    try std.testing.expect(!fromOtherBoot(&e, "12345678-9abc-4def-8123-456789abcdef"));
    try std.testing.expect(fromOtherBoot(&e, "87654321-9abc-4def-8123-456789abcdef"));
    // A journal with no boot recorded is not evidence of a reboot either way.
    try std.testing.expect(!fromOtherBoot(&e, ""));
}

test "the pid probe refuses a nonsense pid and accepts a real one" {
    try std.testing.expect(!pidAlive(0));
    try std.testing.expect(!pidAlive(1));
    try std.testing.expect(pidAlive(selfPid()));
    // A pid nobody can have reached is dead, and must not make a transaction look alive.
    try std.testing.expect(!pidAlive(4_194_300));
}

// ---------------------------------------------------------------------------
// filesystem-backed tests
//
// These run unprivileged, in a directory the test owns, because nothing in this module needs
// root: it needs a directory only the caller can write. The root-owned shapes it reads (a 0600
// record, a 0755 single-link live file) are reproduced exactly, so a pass here exercises the code
// the device runs. The uid-0 dispatch, the real transaction and the packaged scripts are qualified
// by manager/tests/run_root_transaction.sh.
// ---------------------------------------------------------------------------

const scratch_root = "/tmp/opencode/ghm-unit-trial";
const live_binary = "goheishamon";

const Fix = struct {
    base: [128]u8 = [_]u8{0} ** 128,
    root: [160]u8 = [_]u8{0} ** 160,
    live_dir: [160]u8 = [_]u8{0} ** 160,
    stage_dir: [160]u8 = [_]u8{0} ** 160,
    live: [192]u8 = [_]u8{0} ** 192,
    factory: [192]u8 = [_]u8{0} ** 192,
    counter: [192]u8 = [_]u8{0} ** 192,
    status: [192]u8 = [_]u8{0} ** 192,
    rec: [224]u8 = [_]u8{0} ** 224,
    base_len: usize = 0,
    root_len: usize = 0,
    live_dir_len: usize = 0,
    stage_len: usize = 0,
    live_len: usize = 0,
    factory_len: usize = 0,
    counter_len: usize = 0,
    status_len: usize = 0,
    /// false models a transaction directory root refuses to use (world-writable metadata, not
    /// private): every operation must then stop rather than treat the device as unrecorded.
    private_root: bool = true,

    fn keep(self: *Fix, dst: []u8, len: *usize, text: []const u8) void {
        _ = self;
        @memcpy(dst[0..text.len], text);
        dst[text.len] = 0;
        len.* = text.len;
    }

    fn init(self: *Fix, name: []const u8) !void {
        sys.mkdirPrivate(scratch_root) catch {};
        var b: [128]u8 = undefined;
        const base = try std.fmt.bufPrint(&b, "{s}/{s}", .{ scratch_root, name });
        // Start from a known-empty set of paths: these tests assert on what is on disk, and stale
        // bytes from a previous run would be asserted on instead.
        for ([_][]const u8{
            "update-counter", "update-status",   "factory-app",
            "root/committed", "root/pending",    "root/trial",
            "root/trial.new", "root/trial.lock", "live/" ++ live_binary,
        }) |f| {
            var p: [224]u8 = undefined;
            sys.remove(try std.fmt.bufPrint(&p, "{s}/{s}", .{ base, f }));
        }
        try sys.mkdirPrivate(base);
        self.keep(&self.base, &self.base_len, base);

        var t: [160]u8 = undefined;
        self.keep(&self.root, &self.root_len, try std.fmt.bufPrint(&t, "{s}/root", .{base}));
        try sys.mkdirPrivate(self.rootPath());
        if (!self.private_root and std.c.chmod(sys.pathZ(self.rootPath()).constPtr(), 0o755) != 0) return error.Io;
        var l: [160]u8 = undefined;
        self.keep(&self.live_dir, &self.live_dir_len, try std.fmt.bufPrint(&l, "{s}/live", .{base}));
        try sys.mkdirPrivate(self.livePath());
        var s: [160]u8 = undefined;
        self.keep(&self.stage_dir, &self.stage_len, try std.fmt.bufPrint(&s, "{s}/stage", .{base}));
        try sys.mkdirPrivate(self.stagePath());
        var f2: [192]u8 = undefined;
        self.keep(&self.factory, &self.factory_len, try std.fmt.bufPrint(&f2, "{s}/factory-app", .{base}));
        var lv: [192]u8 = undefined;
        self.keep(&self.live, &self.live_len, try std.fmt.bufPrint(&lv, "{s}/{s}", .{ self.livePath(), live_binary }));
        var c: [192]u8 = undefined;
        self.keep(&self.counter, &self.counter_len, try std.fmt.bufPrint(&c, "{s}/update-counter", .{base}));
        var st: [192]u8 = undefined;
        self.keep(&self.status, &self.status_len, try std.fmt.bufPrint(&st, "{s}/update-status", .{base}));
        // The device always starts on the factory application.
        const bytes = factoryBytes();
        try sys.writePrivateFile(self.factoryPath(), &bytes);
        try self.writeLive(&bytes);
    }

    /// A stored path, seen as the NUL-terminated slice the syscalls want. Every writer above puts a
    /// zero byte at the length it recorded, so this is the same bytes, not a reinterpretation.
    fn at(buf: anytype, len: usize) [:0]const u8 {
        return buf[0..len :0];
    }

    fn rootPath(self: *const Fix) [:0]const u8 {
        return at(&self.root, self.root_len);
    }
    fn livePath(self: *const Fix) [:0]const u8 {
        return at(&self.live_dir, self.live_dir_len);
    }
    fn stagePath(self: *const Fix) [:0]const u8 {
        return at(&self.stage_dir, self.stage_len);
    }
    fn liveFile(self: *const Fix) [:0]const u8 {
        return at(&self.live, self.live_len);
    }
    fn factoryPath(self: *const Fix) [:0]const u8 {
        return at(&self.factory, self.factory_len);
    }
    fn counterPath(self: *const Fix) [:0]const u8 {
        return at(&self.counter, self.counter_len);
    }
    fn statusPath(self: *const Fix) [:0]const u8 {
        return at(&self.status, self.status_len);
    }
    /// A single-use path: the next call overwrites it.
    fn recordPath(self: *Fix, name: []const u8) ![:0]const u8 {
        const text = try std.fmt.bufPrint(&self.rec, "{s}/{s}", .{ self.rootPath(), name });
        self.rec[text.len] = 0;
        return at(&self.rec, text.len);
    }

    fn paths(self: *const Fix) tx.Paths {
        return .{
            .root_dir = self.rootPath(),
            .live_dir = self.livePath(),
            .stage_dir = self.stagePath(),
            .factory = self.factoryPath(),
            .stage_uid = sys.uidSelf(),
            .counter_path = self.counterPath(),
            .status_path = self.statusPath(),
        };
    }

    /// The live application, with the mode and single link a transaction requires of it.
    fn writeLive(self: *Fix, bytes: []const u8) !void {
        try sys.writePrivateFile(self.liveFile(), bytes);
        if (std.c.chmod(sys.pathZ(self.liveFile()).constPtr(), 0o755) != 0) return error.Io;
    }

    fn writeRecord(self: *Fix, name: []const u8, rec: *const verify.Record) !void {
        var buf: [512]u8 = undefined;
        const text = verify.formatRecord(rec, &buf) catch return error.Io;
        try sys.writePrivateFile(try self.recordPath(name), text);
    }

    fn dropRecord(self: *Fix, name: []const u8) !void {
        sys.remove(try self.recordPath(name));
    }

    /// The authoritative counter, as root would have published it for the release that is live. What
    /// a transaction is allowed to do to this file is write it with a *newer* release: never delete
    /// it, never lower it.
    fn writeCounter(self: *Fix, rec: *const verify.Record) !void {
        var buf: [512]u8 = undefined;
        const text = verify.formatRecord(rec, &buf) catch return error.Io;
        try sys.writePrivateFile(self.counterPath(), text);
    }

    fn readCounter(self: *Fix, buf: []u8) ![]const u8 {
        return sys.readSmallFile(self.counterPath(), buf) catch return error.Io;
    }

    fn writeJournal(self: *Fix, entry: *const Entry) !void {
        var buf: [1024]u8 = undefined;
        const text = try formatEntry(entry, &buf);
        try sys.writePrivateFile(try self.recordPath(journal_text), text);
    }

    /// Publishes a journal entry the way its owner would: holding the transaction lock.
    fn seed(self: *Fix, entry: *const Entry) !void {
        const acquired = Lock.tryAcquire(self.paths());
        if (acquired.lock) |l| {
            defer l.release();
            try record(self.paths(), entry);
        } else try record(self.paths(), entry);
    }
};

const candidate_bytes = [_]u8{ 'C', 'a', 'n', 'd', 'i', 'd', 'a', 't', 'e', 'B', 'l', 'o', 'b', 's' } ** 32;
const foreign_bytes = [_]u8{ 'R', 'a', 'n', 'd', 'o', 'm', 'O', 't', 'h', 'e', 'r' } ** 40;

fn factoryBytes() [128]u8 {
    var b: [128]u8 = undefined;
    for (&b, 0..) |*c, i| c.* = if (i % 3 == 0) 'F' else @intCast('a' + (i % 26));
    return b;
}

/// The record a transaction would have written for these bytes, with the digest computed by the
/// same streaming hash production uses.
fn recordFor(path: []const u8, counter: u64) !verify.Record {
    const fd = sys.openRead(path) catch return error.Io;
    defer sys.closeFd(fd);
    const hashed = verify.streamHashBounded(fd, null, app.max_artifact_bytes) orelse return error.Io;
    var rec = verify.Record{ .counter = counter, .size = hashed.size, .digest_len = verify.hex_len };
    _ = verify.digestHex(&rec.digest, &hashed.digest) orelse return error.Io;
    _ = setField(&rec.version, &rec.version_len, "2.0.0");
    return rec;
}

const Harness = struct {
    restarts: usize = 0,
    restart_ok: bool = true,
    healthy: bool = true,

    fn hooks(self: *Harness) tx.TrialHooks {
        return .{ .context = @ptrCast(self), .restart = restartHook, .healthy = healthHook };
    }
};

fn restartHook(ctx: *anyopaque) bool {
    const h: *Harness = @ptrCast(@alignCast(ctx));
    h.restarts += 1;
    return h.restart_ok;
}

fn healthHook(ctx: *anyopaque, live: sys.Fd) bool {
    const h: *Harness = @ptrCast(@alignCast(ctx));
    _ = live;
    return h.healthy;
}

/// An entry as its owner would write it: this process, this boot, a full budget ahead.
fn entryAt(state: State, reason: Reason, seq: u64) Entry {
    var e = Entry{
        .seq = seq,
        .state = state,
        .reason = reason,
        .pid = selfPid(),
        .mono_ms = sys.monotonicMs(),
        .deadline_ms = sys.monotonicMs() +% app.trial_budget_ms,
    };
    var boot_buf: [app.max_boot_id_bytes]u8 = undefined;
    if (bootId(&boot_buf)) |boot| _ = setField(&e.boot, &e.boot_len, boot);
    return e;
}

fn deadEntryAt(state: State, reason: Reason, seq: u64) Entry {
    var e = entryAt(state, reason, seq);
    // A pid nobody can have reached, and a boot id that is not this one's: this is a record left
    // behind, not a promise somebody is keeping.
    e.pid = 4_194_300;
    _ = setField(&e.boot, &e.boot_len, "00000000-0000-4000-8000-000000000000");
    return e;
}

const test_policy = manifest.Policy{
    .target = app.target_id,
    .model = "cz-taw1b",
    .base_version = "none",
    .manager_version = app.manager_version,
};

test "the transaction lock admits one owner and a dead owner cannot wedge the device" {
    var f = Fix{};
    try f.init("lock");
    const paths = f.paths();
    try std.testing.expect(!Lock.held(paths));
    const first = Lock.tryAcquire(paths);
    try std.testing.expect(first.lock != null);
    try std.testing.expect(!first.busy);
    // Held: a second transaction is refused, and a reader learns somebody owns the device.
    const second = Lock.tryAcquire(paths);
    try std.testing.expect(second.busy);
    try std.testing.expect(second.lock == null);
    try std.testing.expect(Lock.held(paths));
    // Releasing is what the kernel does for us when the process dies, which is the whole point.
    first.lock.?.release();
    try std.testing.expect(!Lock.held(paths));
    const third = Lock.tryAcquire(paths);
    try std.testing.expect(third.lock != null);
    third.lock.?.release();
    // An unsafe directory is refused without being reported as somebody else's work in progress.
    var bad = Fix{};
    bad.private_root = false;
    try bad.init("lock-unsafe");
    const refused = Lock.tryAcquire(bad.paths());
    try std.testing.expect(!refused.busy);
    try std.testing.expect(refused.lock == null);
    try std.testing.expect(!Lock.held(bad.paths()));
}

test "a journal is durable, mirrored, and readable by the unprivileged manager" {
    var f = Fix{};
    try f.init("journal");
    var e = entryAt(.running, .none, 1);
    e.counter = 200_001;
    e.size = candidate_bytes.len;
    try record(f.paths(), &e);
    const back = (try read(f.paths())).?;
    try std.testing.expectEqual(@as(u64, 1), back.seq);
    try std.testing.expectEqual(State.running, back.state);
    try std.testing.expectEqual(@as(u64, 200_001), back.counter);
    try std.testing.expectEqualStrings(e.bootText(), back.bootText());
    // The mirror exists so a manager that cannot read root's transaction directory can still show
    // the state. That it is readable *by the manager's uid*, and that the journal is not, is a
    // question about modes: manager/tests/run_root_transaction.sh asks it as uid 0 and then as an
    // unprivileged uid, which is the only place modes are real.
    var mirror: [1024]u8 = undefined;
    const text = sys.readSmallFile(f.statusPath(), &mirror) catch @panic("mirror not published");
    var own: [1024]u8 = undefined;
    try std.testing.expectEqualStrings(try formatEntry(&e, &own), text);
    // And the journal holds the same bytes: the mirror is a copy of the record, never a summary.
    var from_journal: [1024]u8 = undefined;
    try std.testing.expectEqualStrings(text, sys.readSmallFile(try f.recordPath(journal_text), &from_journal) catch @panic("journal not durable"));
}

test "an absent journal is not the same answer as an unreadable one" {
    var f = Fix{};
    try f.init("absent");
    try std.testing.expectEqual(@as(?Entry, null), try read(f.paths()));
    // Garbage where a record should be must fail closed: "no transaction has ever run" and "I
    // cannot tell what ran" lead to opposite decisions.
    try sys.writePrivateFile(try f.recordPath(journal_text), "ghm-root-trial v=1\nseq=1\nstate=sunny\n");
    try std.testing.expectError(error.Corrupt, read(f.paths()));
    const st = status(f.paths());
    try std.testing.expect(!st.proved);
    // A transaction directory this program refuses to use is also not an answer.
    var bad = Fix{};
    bad.private_root = false;
    try bad.init("absent-unsafe");
    try std.testing.expectError(error.UnsafeDirectory, read(bad.paths()));
}

test "a state is only reported when root's own records prove it" {
    var f = Fix{};
    try f.init("evidence");
    const paths = f.paths();

    // Factory application live, no records: nothing was installed.
    var s = settle(paths, entryAt(.running, .none, 1), false, null, false);
    try std.testing.expectEqual(State.restored, s.entry.state);
    try std.testing.expect(s.changed);

    // A committed record whose bytes are live: a proof, whatever the journal claimed.
    try f.writeLive(&candidate_bytes);
    const rec = try recordFor(f.liveFile(), 300_001);
    try f.writeRecord("committed", &rec);
    s = settle(paths, entryAt(.running, .none, 2), false, null, false);
    try std.testing.expectEqual(State.committed, s.entry.state);
    try std.testing.expectEqual(@as(u64, 300_001), s.entry.counter);
    try std.testing.expectEqualStrings(rec.digestText(), s.entry.digestText());
    try std.testing.expectEqualStrings(rec.versionText(), s.entry.versionText());

    // While the device is owned, the same filesystem reads as the owner's record and nothing else.
    // A committed record naming the live bytes is durable proof of what is running *now*, but it is
    // not proof of what the owner does next: the commit that ends a transaction is published by the
    // transaction, and a poll that jumped in front of it would tell the manager the choice was made
    // while it was still being made.
    s = settle(paths, entryAt(.running, .none, 2), false, null, true);
    try std.testing.expectEqual(State.running, s.entry.state);
    try std.testing.expect(!s.changed);
    // A terminal entry that the owner has not released yet is the same case: the record is the
    // owner's, and the counter's claim about these bytes does not overwrite it.
    s = settle(paths, entryAt(.restored, .unhealthy, 2), false, null, true);
    try std.testing.expectEqual(State.restored, s.entry.state);
    // Once nobody owns the device, that same committed record is the whole answer: the owner is gone
    // and what it left is provable.
    s = settle(paths, entryAt(.restored, .unhealthy, 2), false, null, false);
    try std.testing.expectEqual(State.committed, s.entry.state);

    // A pending candidate with no committed record: unproven, so recovery. And note what a
    // `committed` claim costs when the bytes contradict it: the reason is the contradiction, not the
    // hope, because this is the one state the manager must never be allowed to repeat as success.
    try f.dropRecord("committed");
    try f.writeRecord("pending", &rec);
    s = settle(paths, entryAt(.committed, .none, 3), false, null, false);
    try std.testing.expectEqual(State.recovery, s.entry.state);
    try std.testing.expectEqual(Reason.live_mismatch, s.entry.reason);
    // While a transaction owns it, the same filesystem reads as running: an in-flight install is
    // not an outcome, and reporting one would close a trial that is still deciding.
    s = settle(paths, entryAt(.running, .none, 3), false, null, true);
    try std.testing.expectEqual(State.running, s.entry.state);
    try std.testing.expect(!s.changed);

    // Bytes no record names are the state a manager must never be told is committed.
    try f.writeLive(&foreign_bytes);
    s = settle(paths, entryAt(.committed, .none, 5), false, null, false);
    try std.testing.expectEqual(State.recovery, s.entry.state);
    try std.testing.expectEqual(Reason.live_mismatch, s.entry.reason);
    // Including when they arrived while a transaction still held the device: the owner gets the
    // benefit of the doubt, and the deadline is what ends it.
    s = settle(paths, entryAt(.running, .none, 6), false, null, true);
    try std.testing.expectEqual(State.running, s.entry.state);
}

test "a device that cannot be proved is recovery, not silence" {
    var f = Fix{};
    try f.init("unreadable");
    // No live application at all: this program cannot say what is running.
    sys.remove(f.liveFile());
    const s = settle(f.paths(), entryAt(.running, .none, 1), false, null, false);
    try std.testing.expectEqual(State.recovery, s.entry.state);
    try std.testing.expectEqual(Reason.io, s.entry.reason);
}

test "a rollback restores the factory application, restarts once, and leaves the counter alone" {
    var f = Fix{};
    try f.init("restore");
    var h = Harness{};
    // A committed release is live, with the authoritative counter naming it.
    try f.writeLive(&candidate_bytes);
    const rec = try recordFor(f.liveFile(), 400_001);
    try f.writeRecord("committed", &rec);
    try f.writeRecord("pending", &rec);
    try f.writeCounter(&rec);
    var before: [512]u8 = undefined;
    const was = try f.readCounter(&before);
    try f.seed(&entryAt(.recovery, .restore_failed, 1));

    const got = restoreNow(f.paths(), h.hooks());
    try std.testing.expectEqual(Restore.restored, got);
    // One operation, one restart: the bytes and the running process move together (R03).
    try std.testing.expectEqual(@as(usize, 1), h.restarts);
    const now = (try read(f.paths())).?;
    try std.testing.expectEqual(State.restored, now.state);
    try std.testing.expectEqual(Reason.operator_requested, now.reason);
    try std.testing.expectEqual(@as(u64, 2), now.seq);
    // The pending marker is gone, and the counter is the exact same bytes it was: an authoritative
    // counter is never deleted, lowered, or rewritten by a rollback (R03).
    try std.testing.expectEqual(@as(?u64, null), sys.fileSize(try f.recordPath("pending")));
    var buf: [512]u8 = undefined;
    const counter = try f.readCounter(&buf);
    try std.testing.expectEqualStrings(was, counter);
    try std.testing.expect(std.mem.indexOf(u8, counter, "counter=400001") != null);
    // The mirror agrees, so a console that reads only the published file shows the same state.
    const text = sys.readSmallFile(f.statusPath(), &buf) catch @panic("mirror missing");
    try std.testing.expect(std.mem.startsWith(u8, text, "ghm-root-trial v=1"));
    try std.testing.expect(std.mem.indexOf(u8, text, "state=restored") != null);
}

test "a rollback that cannot be proved says so and keeps the counter" {
    var f = Fix{};
    try f.init("restore-fail");
    var h = Harness{};
    h.restart_ok = false;
    try f.writeLive(&candidate_bytes);
    const rec = try recordFor(f.liveFile(), 400_002);
    try f.writeRecord("committed", &rec);
    try f.writeCounter(&rec);
    var before: [512]u8 = undefined;
    const was = try f.readCounter(&before);
    const got = restoreNow(f.paths(), h.hooks());
    try std.testing.expectEqual(Restore.failed, got);
    const now = (try read(f.paths())).?;
    try std.testing.expectEqual(State.recovery, now.state);
    try std.testing.expectEqual(Reason.restore_failed, now.reason);
    try std.testing.expectEqual(@as(u32, 1), now.retries);
    // The bytes may be back while the service was not restarted: that is not a completed rollback,
    // and it changes nothing about the release that was committed.
    var buf: [512]u8 = undefined;
    const counter = try f.readCounter(&buf);
    try std.testing.expectEqualStrings(was, counter);
    // Polling must not turn a successful rename into a successful restart.
    const st = status(f.paths());
    try std.testing.expectEqual(State.recovery, st.entry.state);
    try std.testing.expectEqual(Reason.restore_failed, st.entry.reason);
    try std.testing.expectEqual(@as(usize, 1), h.restarts);
    h.restart_ok = true;
    try std.testing.expectEqual(Restore.restored, restoreNow(f.paths(), h.hooks()));
    try std.testing.expectEqual(State.restored, status(f.paths()).entry.state);
}

test "an interrupted rollback with factory bytes but pending restart requires recovery" {
    var f = Fix{};
    try f.init("restore-pending-restart");
    const paths = f.paths();
    try f.writeLive(&candidate_bytes);
    const rec = try recordFor(f.liveFile(), 400_003);
    try f.writeRecord("pending", &rec);
    const fac = factoryBytes();
    try f.writeLive(&fac);
    try f.seed(&deadEntryAt(.running, .none, 3));

    const st = status(paths);
    try std.testing.expectEqual(State.recovery, st.entry.state);
    try std.testing.expectEqual(Reason.restore_failed, st.entry.reason);
    try std.testing.expectEqual(@as(u64, 3), st.entry.seq);
    // Boot recovery may finish the interrupted restore before starting the service.
    try tx.recoverInterrupted(paths);
    const after = (try reconcileAtBoot(paths)).?;
    try std.testing.expectEqual(State.restored, after.state);
    try std.testing.expectEqual(Reason.interrupted, after.reason);
}

test "a rollback does not interrupt a transaction that owns the device" {
    var f = Fix{};
    try f.init("restore-busy");
    var h = Harness{};
    const acquired = (Lock.tryAcquire(f.paths()).lock).?;
    const got = restoreNow(f.paths(), h.hooks());
    try std.testing.expectEqual(Restore.busy, got);
    try std.testing.expectEqual(@as(usize, 0), h.restarts);
    // Nothing was recorded either: the transaction's own sequence stands untouched.
    try std.testing.expectEqual(@as(?Entry, null), try read(f.paths()));
    acquired.release();
}

test "a status poll never restarts a service and never keeps a dead promise" {
    var f = Fix{};
    try f.init("status");
    var h = Harness{};
    _ = &h;
    // A live transaction: published as running, with the mirror left exactly as it was.
    try f.writeLive(&candidate_bytes);
    const rec = try recordFor(f.liveFile(), 500_001);
    try f.writeRecord("pending", &rec);
    const running = entryAt(.running, .none, 1);
    try f.seed(&running);
    var st = blk: {
        const held = (Lock.tryAcquire(f.paths()).lock).?;
        defer held.release();
        break :blk status(f.paths());
    };
    try std.testing.expect(st.proved);
    try std.testing.expectEqual(State.running, st.entry.state);
    try std.testing.expect(!st.overdue);
    try std.testing.expectEqual(@as(usize, 0), h.restarts);

    // A record whose owner is gone, naming a candidate nobody proved: recovery-required. The dead
    // pid alone is not enough to say that, so the boot id has to be this boot's.
    var abandoned = entryAt(.running, .none, 2);
    abandoned.pid = 4_194_300;
    try f.writeJournal(&abandoned);
    st = status(f.paths());
    try std.testing.expectEqual(State.recovery, st.entry.state);
    try std.testing.expectEqual(@as(u64, 2), st.entry.seq);
    // A record from another boot cannot describe anything happening now.
    try f.writeJournal(&deadEntryAt(.running, .none, 3));
    st = status(f.paths());
    try std.testing.expectEqual(State.recovery, st.entry.state);
}

test "status corrects the journal and republishes the mirror from root's evidence" {
    var f = Fix{};
    try f.init("status-publish");
    // No journal at all is a genuine answer: nothing has ever run.
    var st = status(f.paths());
    try std.testing.expect(st.proved);
    try std.testing.expectEqual(@as(u64, 0), st.entry.seq);
    // A committed release, and a journal that still thinks a trial rolled it back. The evidence
    // outranks the record: the state a poll reports is the one root can prove right now.
    try f.writeLive(&candidate_bytes);
    const rec = try recordFor(f.liveFile(), 900_001);
    try f.writeRecord("committed", &rec);
    try f.seed(&entryAt(.restored, .unhealthy, 4));
    st = status(f.paths());
    try std.testing.expectEqual(State.committed, st.entry.state);
    try std.testing.expectEqual(@as(u64, 900_001), st.entry.counter);
    try std.testing.expectEqualStrings(rec.digestText(), st.entry.digestText());
    var buf: [1024]u8 = undefined;
    const text = sys.readSmallFile(f.statusPath(), &buf) catch @panic("mirror missing");
    try std.testing.expect(std.mem.indexOf(u8, text, "state=committed") != null);
    try std.testing.expect(std.mem.indexOf(u8, text, "counter=900001") != null);
    const back = (try read(f.paths())).?;
    try std.testing.expectEqual(State.committed, back.state);
    // A mirror write can fail independently of the journal. Status repairs
    // a missing mirror even when it did not need to correct the journal.
    sys.remove(f.statusPath());
    try std.testing.expect(status(f.paths()).proved);
    const republished = try sys.readSmallFile(f.statusPath(), &buf);
    try std.testing.expect(std.mem.indexOf(u8, republished, "seq=4") != null);
    // While a transaction owns the device, a poll publishes nothing of its own: writing here would
    // hand the manager an answer that overtakes the transaction's own sequence.
    const held = (Lock.tryAcquire(f.paths()).lock).?;
    try f.writeJournal(&entryAt(.restored, .unhealthy, 5));
    st = status(f.paths());
    try std.testing.expectEqual(State.restored, st.entry.state);
    var held_buf: [512]u8 = undefined;
    const mirror = sys.readSmallFile(f.statusPath(), &held_buf) catch @panic("mirror missing");
    try std.testing.expect(std.mem.indexOf(u8, mirror, "seq=4") != null);
    held.release();
}

test "a dispatch acknowledges only a durable announcement" {
    var f = Fix{};
    try f.init("dispatch");
    var sp = SpawnState{ .paths = f.paths() };
    // A runner that announces a transaction: acknowledged, with the entry it announced.
    sp.mode = .announces;
    var d = dispatch(f.paths(), .{ .context = @ptrCast(&sp), .spawn = spawnHook }, 250);
    try std.testing.expectEqual(Ack.accepted, d.ack);
    try std.testing.expect(d.entry != null);
    try std.testing.expectEqual(@as(u64, 1), d.entry.?.seq);

    // The device is owned now: a duplicate request is refused without starting anything.
    sp.calls = 0;
    d = dispatch(f.paths(), .{ .context = @ptrCast(&sp), .spawn = spawnHook }, 250);
    try std.testing.expectEqual(Ack.busy, d.ack);
    try std.testing.expectEqual(@as(usize, 0), sp.calls);

    // A runner that finished before the acknowledgement window closed: the terminal state is the
    // answer, and it is reported as finished rather than as a transaction to wait for.
    var g = Fix{};
    try g.init("dispatch-finish");
    sp = SpawnState{ .paths = g.paths(), .mode = .finishes };
    d = dispatch(g.paths(), .{ .context = @ptrCast(&sp), .spawn = spawnHook }, 250);
    try std.testing.expectEqual(Ack.finished, d.ack);
    try std.testing.expectEqual(State.committed, d.entry.?.state);

    // A runner that never announced anything: not ok, and not a claim about the device either.
    var k = Fix{};
    try k.init("dispatch-quiet");
    sp = SpawnState{ .paths = k.paths(), .mode = .silent };
    d = dispatch(k.paths(), .{ .context = @ptrCast(&sp), .spawn = spawnHook }, 250);
    try std.testing.expectEqual(Ack.unacknowledged, d.ack);

    // A spawn that could not happen at all.
    var m = Fix{};
    try m.init("dispatch-spawn");
    sp = SpawnState{ .paths = m.paths(), .mode = .refuses };
    d = dispatch(m.paths(), .{ .context = @ptrCast(&sp), .spawn = spawnHook }, 250);
    try std.testing.expectEqual(Ack.unacknowledged, d.ack);
    try std.testing.expectEqual(@as(usize, 1), sp.calls);
}

const SpawnState = struct {
    mode: enum { announces, finishes, silent, refuses } = .announces,
    calls: usize = 0,
    paths: tx.Paths = .{
        .root_dir = ".",
        .live_dir = ".",
        .stage_dir = ".",
        .factory = "factory",
        .stage_uid = 0,
    },
};

fn spawnHook(ctx: *anyopaque) bool {
    const s: *SpawnState = @ptrCast(@alignCast(ctx));
    s.calls += 1;
    switch (s.mode) {
        // A runner that execs and then writes nothing, and one that never execs at all: the first
        // is indistinguishable from a device that is merely slow, so both stay unacknowledged.
        .refuses => return false,
        .silent => return true,
        .announces => {
            record(s.paths, &entryAt(.running, .none, 1)) catch return false;
            return true;
        },
        .finishes => {
            var e = entryAt(.committed, .none, 1);
            e.counter = 123;
            e.size = 128;
            _ = setField(&e.digest, &e.digest_len, "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef");
            record(s.paths, &e) catch return false;
            return true;
        },
    }
}

test "a transaction is never started on top of an abandoned candidate" {
    var f = Fix{};
    try f.init("heal");
    var h = Harness{};
    h.restart_ok = false;
    // A dead trial left its candidate installed and pending.
    try f.writeLive(&candidate_bytes);
    const rec = try recordFor(f.liveFile(), 600_001);
    try f.writeRecord("pending", &rec);
    var dead = entryAt(.running, .none, 4);
    dead.pid = 4_194_300;
    try f.writeJournal(&dead);
    // `run` heals first, and if the healing cannot be proved it stops there: a device whose state
    // root cannot show is not a device to install another candidate onto.
    const out = run(f.paths(), test_policy, h.hooks());
    switch (out) {
        .recovery => |e| {
            try std.testing.expectEqual(Reason.restore_failed, e.reason);
            try std.testing.expectEqual(@as(u64, 4), e.seq);
            try std.testing.expectEqual(@as(u32, 1), e.retries);
        },
        else => return error.TestUnexpectedResult,
    }
    try std.testing.expect(h.restarts >= 1);
    // Healing is what touched the device, a transaction is not: the journal still carries the dead
    // owner's sequence, so `run` stopped at the repair instead of starting a second transaction on
    // top of it, and the answer it published is the one root can prove.
    const now = (try read(f.paths())).?;
    try std.testing.expectEqual(@as(u64, 4), now.seq);
    try std.testing.expectEqual(State.recovery, now.state);
    // The abandoned candidate is off the application slot (that was the point of healing) and the
    // authoritative counter never moved, so the release that was pending is not treated as installed.
    var buf: [512]u8 = undefined;
    const live = try sys.readSmallFile(f.liveFile(), &buf);
    const fac = factoryBytes();
    try std.testing.expectEqualStrings(&fac, live);
    try std.testing.expectEqual(@as(?u64, null), sys.fileSize(f.counterPath()));
    var mirror: [1024]u8 = undefined;
    const text = sys.readSmallFile(f.statusPath(), &mirror) catch @panic("mirror missing");
    try std.testing.expect(std.mem.indexOf(u8, text, "state=recovery") != null);
}

test "a transaction that cannot record itself is refused" {
    var f = Fix{};
    try f.init("record-fail");
    var h = Harness{};
    // A corrupt journal must stop the transaction before it changes anything: guessing at what the
    // last one did is how a device ends up with two owners of one binary.
    try sys.writePrivateFile(try f.recordPath(journal_text), "not a transaction record\n");
    const out = run(f.paths(), test_policy, h.hooks());
    switch (out) {
        .refused => |r| {
            try std.testing.expectEqual(Reason.corrupt, r.reason);
            try std.testing.expectEqual(@as(?Entry, null), r.entry);
        },
        else => return error.TestUnexpectedResult,
    }
    try std.testing.expectEqual(@as(usize, 0), h.restarts);
    // A transaction directory root will not use is refused the same way rather than treated as an
    // empty but usable one.
    var bad = Fix{};
    bad.private_root = false;
    try bad.init("record-fail-unsafe");
    const out2 = run(bad.paths(), test_policy, h.hooks());
    switch (out2) {
        .refused => |r| {
            try std.testing.expectEqual(Reason.io, r.reason);
            try std.testing.expectEqual(@as(?Entry, null), r.entry);
        },
        else => return error.TestUnexpectedResult,
    }
}

test "boot reconciliation reports what recovery left, not what the journal hoped" {
    var f = Fix{};
    try f.init("boot");
    // The journal says a trial was running; boot recovery restored the factory application.
    try f.seed(&entryAt(.running, .none, 7));
    var got = (try reconcileAtBoot(f.paths())).?;
    try std.testing.expectEqual(State.restored, got.state);
    try std.testing.expectEqual(Reason.interrupted, got.reason);
    try std.testing.expectEqual(@as(u64, 7), got.seq);
    // A commit that became durable just before power was lost is still a commit.
    try f.writeLive(&candidate_bytes);
    const rec = try recordFor(f.liveFile(), 700_001);
    try f.writeRecord("committed", &rec);
    try f.writeJournal(&deadEntryAt(.running, .interrupted, 8));
    got = (try reconcileAtBoot(f.paths())).?;
    try std.testing.expectEqual(State.committed, got.state);
    try std.testing.expectEqual(Reason.none, got.reason);
    try std.testing.expectEqualStrings(rec.digestText(), got.digestText());
    // A candidate that survived boot recovery is recovery-required: this call restores nothing,
    // because boot recovery already had that chance and its absence is the finding.
    try f.dropRecord("committed");
    try f.writeRecord("pending", &rec);
    try f.writeJournal(&deadEntryAt(.restored, .none, 9));
    got = (try reconcileAtBoot(f.paths())).?;
    try std.testing.expectEqual(State.recovery, got.state);
    try std.testing.expectEqual(Reason.restore_failed, got.reason);
    // And a device with no journal at all has nothing to reconcile.
    var g = Fix{};
    try g.init("boot-clean");
    try std.testing.expectEqual(@as(?Entry, null), try reconcileAtBoot(g.paths()));
}

test "the published identity of a commit is a root record and nothing less" {
    var e = entryAt(.committed, .none, 3);
    try std.testing.expectEqual(@as(?verify.Record, null), e.record());
    e.counter = 800_001;
    e.size = 128;
    _ = setField(&e.digest, &e.digest_len, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    _ = setField(&e.version, &e.version_len, "2.0.0");
    const rec = e.record().?;
    try std.testing.expectEqual(@as(u64, 800_001), rec.counter);
    try std.testing.expectEqual(@as(u64, 128), rec.size);
    var buf: [512]u8 = undefined;
    const text = try verify.formatRecord(&rec, &buf);
    const back = try verify.parseRecord(text);
    try std.testing.expectEqualStrings(e.digestText(), back.digestText());
    try std.testing.expectEqualStrings(e.versionText(), back.versionText());
}
