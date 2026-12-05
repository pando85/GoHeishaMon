//! Fixed-path root entry point for the CZ-TAW1B over-the-air transaction (R03).
//!
//! One operation owns the whole device change: verify the signed candidate, install it, restart the
//! service, let the progress sampler decide, then commit or roll back and restart again. It runs as a
//! detached root process that holds the transaction lock and a durable journal, so no request path
//! outlives it: not the helper's process, not the manager's, not a browser tab.
//!
//! Nothing other than the two checked, signed staging inputs reaches the transaction, and no
//! manager-owned state is trusted: everything reported to the manager is re-derived from root's own
//! records (`update_trial.zig`) before it is published.
const std = @import("std");
const app = @import("app.zig");
const manifest = @import("manifest.zig");
const progress = @import("update_progress.zig");
const supervisor = @import("update_supervisor.zig");
const sys = @import("sys.zig");
const trial = @import("update_trial.zig");
const tx = @import("update_transaction.zig");
const verify = @import("update_verify.zig");
const counter_floor = @import("counter_floor.zig");

/// What `update-trial` and `update-restore` report to the shell script, and through it to the
/// manager. Distinct codes because the answers are different: a busy device is somebody else's work
/// in progress, an unacknowledged one is a state nobody can describe.
pub const Exit = struct {
    pub const accepted: u8 = 0;
    pub const finished: u8 = 20;
    pub const busy: u8 = 10;
    pub const failed: u8 = 11;
    pub const unacknowledged: u8 = 1;
    /// A device where the candidate cannot be watched at all. R12 makes the authenticated sampler the
    /// only criterion for keeping a release, so without a supervised process there is nothing to
    /// judge and no transaction may start: this is a refusal of the request, said as itself rather
    /// than as a generic failure.
    pub const not_supervised: u8 = 12;
};

/// The one set of privileged paths. `live_dir` and `factory` are the pair the transaction swaps,
/// `stage_dir` is the manager's staging area read as the collector's uid, and the two published
/// files are the only thing on this list the manager is allowed to read.
pub const paths: tx.Paths = .{
    .root_dir = verify.root_dir,
    .live_dir = "/usr/bin",
    .stage_dir = app.default_state_dir,
    .stage_uid = 423,
    .factory = app.default_app_factory_path,
    .counter_path = verify.counter_path,
    .status_path = verify.status_path,
};

/// The argument the detached runner re-execs itself with. Not a path: it is this same program, and
/// the only thing the runner learns from the request path is which of its own roles to take.
const runner_arg = "update-trial-run";

/// Creates what the transaction needs and refuses to run on a device that cannot provide it. The
/// published files live in a root-owned directory precisely so the manager cannot plant a symlink at
/// either name (R04's lesson), and the transaction directory must be private to root.
fn prepare() bool {
    if (sys.uidSelf() != 0) return false;
    sys.mkdirPublic("/etc/gh") catch {};
    sys.mkdirPrivate(paths.root_dir) catch {
        sys.logMsg("update-root", "cannot create transaction directory");
        return false;
    };
    return true;
}

/// The compatibility policy, read from the read-only partition. Every field but the base version is
/// compiled in, so a manifest cannot ask to be compatible with something else.
fn policy(base_buf: *[64]u8) manifest.Policy {
    const base_raw = sys.readSmallFile(app.default_base_version_file, base_buf) catch "none";
    return .{
        .target = app.target_id,
        .model = app.device_model,
        .base_version = std.mem.trim(u8, base_raw, " \r\n"),
        .manager_version = app.manager_version,
        // The app counter carried into this slot by a base switch. Malformed is the highest
        // possible floor: nothing installs until root's own files are readable again.
        .known_counter = counter_floor.appFloor() catch std.math.maxInt(u64),
    };
}

/// Iterates only over the fixed factory service, never over request arguments.
fn restart(_: *anyopaque) bool {
    const argv = [_:null]?[*:0]const u8{ app.default_app_init_script, "restart", null };
    return if (sys.runFixed(&argv, 4000)) |status| sys.exitOk(status) else false;
}

/// R12: the sole criterion for a candidate being kept. This is the authenticated sampler that reads
/// advancing progress off the candidate's own socket, running where the candidate runs. The CPU
/// jiffies gate is gone: it measured load, not life, and it disagreed with this one on a healthy
/// device under broker load, which is how a working release got rolled back.
fn health(_: *anyopaque, live: sys.Fd) bool {
    return progress.probation(live, supervisor.supervisedPid, 422, 422);
}

fn hooks(context: *u8) tx.TrialHooks {
    return .{ .context = context, .restart = restart, .healthy = health };
}

// ---------------------------------------------------------------------------
// the detached runner
// ---------------------------------------------------------------------------

/// Directory-scan bound for descriptor cleanup. `close_range` is not available on every kernel this
/// build targets, and a fixed loop is both portable and explicit about what it assumes: nothing in
/// this program keeps a descriptor that high.
const max_inherited_fd = 1024;

/// How long the dispatcher waits for the intermediate child to hand off. The child forks and exits;
/// anything longer is a device problem, and holding the helper's socket is not how it gets fixed.
const handoff_wait_ms = 5_000;

/// A raw syscall return is `-errno` in the pointer-signed form. Anything else, including a positive
/// pid, is success.
fn raw(r: usize) isize {
    return @bitCast(r);
}

fn ok(r: usize) bool {
    const s = raw(r);
    return s >= 0 or s <= -4096;
}

/// Hands 0, 1 and 2 to /dev/null and closes everything else inherited from the request path.
///
/// This matters more than it looks: the helper replies to the manager over descriptors it created
/// before forking. A runner that kept one open would hold the manager's read side alive after the
/// helper exited, and a detached root process that quietly keeps a request open is a hang nobody can
/// attribute.
fn detachStdio() bool {
    const devnull = std.posix.openat(std.posix.AT.FDCWD, "/dev/null", .{ .ACCMODE = .RDWR }, 0) catch return false;
    defer if (devnull > 2) sys.closeFd(devnull);
    var want: i32 = 0;
    while (want < 3) : (want += 1) {
        if (!ok(std.os.linux.dup2(devnull, want))) return false;
    }
    var fd: u32 = 3;
    while (fd < max_inherited_fd) : (fd += 1) {
        const target: sys.Fd = @intCast(fd);
        if (target == devnull) continue;
        sys.closeFd(target);
    }
    return true;
}

/// Starts the transaction runner so that no process on the request path can reach it.
///
/// Two forks with a session boundary between them: the intermediate child exits at once, so the
/// runner is an orphan owned by nothing, and the runner's own `setsid` puts it outside the process
/// group `sys.runFixed` kills when a scripted operation overruns its limit. Without that second half,
/// the helper's own timeout could murder a transaction that was going fine -- the exact failure R03
/// exists to remove.
///
/// `/proc/self/exe` is the kernel's name for the image this process is executing. The transaction
/// replaces `/usr/bin/goheishamon`, never this inode, so the runner is the same verified program that
/// accepted the request even after the file it came from has been renamed out of the way. No path
/// arrives from the request, so nothing a caller controls can choose what gets executed.
fn spawnRunner(_: *anyopaque) bool {
    const first = raw(std.os.linux.fork());
    if (first < 0) return false;
    if (first == 0) {
        const second = raw(std.os.linux.fork());
        if (second < 0) std.os.linux.exit_group(1);
        // The intermediate child's only job is to make the runner an orphan. It never execs, and it
        // must not linger: while it lives it is still the runner's parent.
        if (second > 0) std.os.linux.exit_group(0);
        // The runner: orphaned by construction, about to leave its process group, and execing the
        // image this process is running.
        becomeRunner();
    }
    var status: u32 = 0;
    if (!waitFor(@intCast(first), &status)) return false;
    return sys.exitOk(status);
}

/// The runner's half of the handoff: a new session, no inherited descriptors, this same executable.
/// Reached only from `update-trial-run`, never by the process that answers the helper.
fn becomeRunner() noreturn {
    // A fresh pid cannot already lead a process group, so this fails only if the process is already a
    // session leader -- in which case it is still inside somebody's group and the detached guarantee
    // is gone. Refuse rather than start a transaction a timeout is allowed to kill.
    if (!ok(std.os.linux.setsid())) std.os.linux.exit_group(1);
    if (!detachStdio()) std.os.linux.exit_group(1);
    const exe: [*:0]const u8 = "/proc/self/exe";
    const argv = [_:null]?[*:0]const u8{ "goheishamon-manager", runner_arg, null };
    const envp = [_:null]?[*:0]const u8{null};
    _ = std.os.linux.execve(exe, &argv, &envp);
    // execve failed: this executable is not runnable any more. Nothing was installed and nothing was
    // recorded, so the dispatch reads as unacknowledged and the device keeps what it had.
    std.os.linux.exit_group(127);
}

/// Polls for the intermediate child, which must not outlive its fork. Bounded: a dispatcher that
/// blocked forever would hold the helper's scripted limit with it.
fn waitFor(pid: sys.Fd, status: *u32) bool {
    var waited: u64 = 0;
    while (waited <= handoff_wait_ms) : (waited += 5) {
        const w = raw(std.os.linux.waitpid(pid, status, std.os.linux.W.NOHANG));
        if (w == pid) return true;
        if (w < 0) return false;
        sys.sleepMs(5);
    }
    _ = std.os.linux.kill(pid, .KILL);
    return false;
}

// ---------------------------------------------------------------------------
// verbs
// ---------------------------------------------------------------------------

/// `update-trial`: acknowledge one transaction. Returns before the transaction ends, and never
/// before its record is durable — the acknowledgement is a promise the device can be checked against,
/// not a claim about the outcome.
pub fn dispatchTrial() u8 {
    if (!prepare()) return Exit.unacknowledged;
    // Installing a candidate the collector cannot be supervised for would leave a transaction whose
    // only health criterion (R12) can never be satisfied: refuse before anything is written.
    if (supervisor.supervisedPid() == null) {
        sys.logMsg("update-root", "trial refused: not supervised");
        return Exit.not_supervised;
    }
    var unused: u8 = 0;
    const d = trial.dispatch(paths, .{ .context = &unused, .spawn = spawnRunner }, app.trial_ack_wait_ms);
    if (d.entry) |e| sys.logNum("update-root", "trial ack seq", @intCast(e.seq));
    return switch (d.ack) {
        .accepted => Exit.accepted,
        .finished => Exit.finished,
        .busy => Exit.busy,
        .unacknowledged => Exit.unacknowledged,
    };
}

/// `update-trial-run`: the detached half. Everything privileged happens here, after every caller on
/// the request path has been answered.
pub fn trialRunner() bool {
    if (!prepare()) return false;
    var base_buf: [64]u8 = undefined;
    var context: u8 = 0;
    switch (trial.run(paths, policy(&base_buf), hooks(&context))) {
        // Both are proven states: root recorded them from its own evidence, and the manager will read
        // the same thing from the published mirror.
        .committed, .restored => return true,
        .busy => {
            sys.logMsg("update-root", "trial skipped: another transaction owns the device");
            return false;
        },
        .recovery => |e| {
            sys.logMsg("update-root", e.reason.name());
            return false;
        },
        .refused => |r| {
            sys.logMsg("update-root", r.reason.name());
            return false;
        },
    }
}

/// `update-restore`: an operator's rollback, as the single operation R03 requires. The bytes and the
/// running process move together or the state says it could not be proved.
pub fn restoreTrial() u8 {
    if (!prepare()) return Exit.failed;
    var context: u8 = 0;
    return switch (trial.restoreNow(paths, hooks(&context))) {
        .restored => Exit.accepted,
        .busy => Exit.busy,
        .failed => Exit.failed,
    };
}

/// `update-status`: re-derive the transaction state from root's own records and republish the mirror
/// the manager reads. This changes nothing on the device: it never repairs, never restores and never
/// restarts, because "where are we?" must not be able to move a device.
pub fn statusTrial() bool {
    if (!prepare()) return false;
    const st = trial.status(paths);
    if (!st.proved) sys.logMsg("update-root", "status unproven");
    return st.proved;
}

/// What `update-status` prints: the published transaction state and the authoritative counter, in
/// fixed machine-readable keys. The manager does not parse this (it reads the published mirror); it
/// is for the operator with a serial console, and for the test suites that check the shape of both
/// files against each other.
pub fn writeStatusReport(out: []u8) ?[]const u8 {
    var n: usize = 0;
    const st = trial.status(paths);
    const state = if (st.proved) st.entry.state.name() else "unknown";
    const line = std.fmt.bufPrint(out[n..], "trial={s}\ntrial_seq={d}\ntrial_reason={s}\n", .{
        state, st.entry.seq, st.entry.reason.name(),
    }) catch return null;
    n += line.len;
    if (st.entry.state == .committed) {
        const l2 = std.fmt.bufPrint(out[n..], "trial_counter={d}\n", .{st.entry.counter}) catch return null;
        n += l2.len;
    }
    var buf: [512]u8 = undefined;
    const text = sys.readSmallFile(paths.counter_path, &buf) catch {
        const l3 = std.fmt.bufPrint(out[n..], "status=factory\n", .{}) catch return null;
        return out[0 .. n + l3.len];
    };
    const rec = verify.parseRecord(text) catch {
        const l3 = std.fmt.bufPrint(out[n..], "status=corrupt\n", .{}) catch return null;
        return out[0 .. n + l3.len];
    };
    const l4 = std.fmt.bufPrint(out[n..], "status=committed\ncounter={d}\nversion={s}\ndigest={s}\n", .{
        rec.counter, rec.versionText(), rec.digestText(),
    }) catch return null;
    return out[0 .. n + l4.len];
}

/// Boot reconciliation, before procd is allowed to register the instance. `recoverInterrupted`
/// decides what may run — it never executes overlay bytes that no durable record names — and only then
/// does the journal get rewritten for this boot, so the state the manager reads after a reboot is
/// evidence rather than the last boot's intention.
///
/// Only for the factory collector's boot action. At runtime the root transaction owns recovery.
pub fn recoverBoot() bool {
    if (sys.uidSelf() != 0) return false;
    if (!prepare()) return false;
    tx.recoverInterrupted(paths) catch |err| {
        sys.logMsg("update-root", @errorName(err));
        return false;
    };
    const e = trial.reconcileAtBoot(paths) catch |err| {
        // A journal this version cannot read is a finding in itself: the device is running something
        // nobody can account for. Refuse to pretend the boot was clean.
        sys.logMsg("update-root", @errorName(err));
        return false;
    };
    if (e) |entry| sys.logMsg("update-root", entry.state.name());
    return true;
}
