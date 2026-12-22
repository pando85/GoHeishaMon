//! Root side of the console base update: the `base-*` verbs of this binary.
//!
//!   base-install            the helper's `base-install` operation: take the install lock,
//!   base-install-legacy     publish "queued", start the detached runner, return. The legacy
//!                           form passes --replace-legacy-slot to the slot writer; nothing else
//!                           differs, and the slot writer still decides whether it is needed.
//!   base-install-run        the detached runner (never reachable from the helper): verify the
//!   base-install-legacy-run staged manifest against the pinned key, copy the image into root's
//!                           own directory while hashing it, write the inactive slot with
//!                           gh_base_slot.sh, select the slot, raise the base counter, reboot.
//!   base-status             republish what the console shows: slot, trial, countdown.
//!   base-commit             commit the running slot's trial (gh_trial_commit.sh), then status.
//!
//! No verb takes a path or a value from the manager. The manager's only input is three files in
//! its own 0700 directory, opened here without following links and only when they are regular,
//! single-link, 0600 files of the manager's uid; and the manifest decides everything about the
//! image after its signature has been checked against the compile-time release key. Nothing in
//! this file writes U-Boot, a kernel or the running slot: the only flash writer is
//! gh_base_slot.sh, which refuses the booted slot itself.
const std = @import("std");
const app = @import("app.zig");
const ct = @import("ct.zig");
const sys = @import("sys.zig");
const manifest = @import("manifest.zig");
const counter_floor = @import("counter_floor.zig");
const report = @import("base_report.zig");

extern "c" fn ghm_open_private_input(dir: [*:0]const u8, name: [*:0]const u8, owner: u32) c_int;

pub const VerifyFn = *const fn ([]const u8, [64]u8, *const manifest.Policy) manifest.Result;

/// Everything this file touches. The defaults are the packaged paths; `--test-root DIR` moves
/// every one of them under DIR (factory check 104), and the native tests build their own.
pub const Paths = struct {
    stage_dir: [:0]const u8 = app.base_stage_dir,
    stage_uid: u32 = app.manager_uid,
    work_dir: []const u8 = app.base_work_dir,
    install_report: []const u8 = app.base_install_report,
    status_report: []const u8 = app.base_status_report,
    /// Group the reports are given (the manager's); null leaves the creator's group (tests).
    report_gid: ?u32 = app.manager_gid,
    slot_program: [:0]const u8 = app.default_base_slot_program,
    commit_program: [:0]const u8 = app.default_trial_commit_program,
    reboot_program: [:0]const u8 = app.default_reboot_program,
    gate_status: []const u8 = app.trial_gate_status_path,
    trial_state: []const u8 = app.trial_state_file,
    gate_uid: u32 = 0,
    gate_gid: u32 = 0,
    base_counter: []const u8 = app.base_counter_file,
    base_counter_rom: []const u8 = app.base_counter_rom_file,
    base_version_file: []const u8 = app.default_base_version_file,
    reboot_delay_ms: u64 = app.base_reboot_delay_ms,
    write_timeout_ms: u64 = app.base_write_timeout_ms,
    /// The release key only. The manager's adopted extra anchors never authorize root.
    verify: VerifyFn = manifest.verifyAndParsePinned,
    /// Carried to the detached runner so a test-root dispatch stays a test-root run.
    test_root: []const u8 = "",
};

/// Exit codes of the verbs, as the helper reports them: 0 done or accepted, 1 refused or
/// failed, 2 usage, 10 another install holds the lock.
pub const Exit = struct {
    pub const ok: u8 = 0;
    pub const failed: u8 = 1;
    pub const usage: u8 = 2;
    pub const busy: u8 = 10;
};

comptime {
    // A commit and the status it republishes run inside one helper operation.
    std.debug.assert(app.base_commit_timeout_ms + app.base_status_timeout_ms < app.scripted_runtime_ms);
}

const script_env = [_:null]?[*:0]const u8{ "PATH=/usr/sbin:/usr/bin:/sbin:/bin", null };

// ---------------------------------------------------------------------------
// reports
// ---------------------------------------------------------------------------

fn publishInstall(p: *const Paths, r: *const report.Install) void {
    var buf: [report.max_bytes]u8 = undefined;
    const text = report.formatInstall(&buf, r) orelse return;
    sys.writeReportAtomic(p.install_report, text, p.report_gid, 0o640) catch
        sys.logMsg("base-install", "report write failed");
}

fn fail(p: *const Paths, r: *report.Install, why: report.Reason, detail: []const u8) report.Install {
    r.state = .failed;
    r.reason = why;
    r.detail = detail;
    publishInstall(p, r);
    sys.logMsg("base-install", why.name());
    return r.*;
}

// ---------------------------------------------------------------------------
// the install itself
// ---------------------------------------------------------------------------

var man_buf: [app.max_manifest_bytes + 1]u8 = undefined;
var sig_buf: [256]u8 = undefined;
var copy_buf: [64 * 1024]u8 = undefined;
var log_buf: [4096]u8 = undefined;

fn joinZ(dst: []u8, dir: []const u8, name: []const u8) ?[:0]const u8 {
    return std.fmt.bufPrintZ(dst, "{s}/{s}", .{ dir, name }) catch null;
}

fn readStaged(p: *const Paths, name: [*:0]const u8, dst: []u8) ?[]const u8 {
    const fd = ghm_open_private_input(p.stage_dir.ptr, name, p.stage_uid);
    if (fd < 0) return null;
    defer sys.closeFd(fd);
    const n = sys.readBounded(fd, dst) catch return null;
    return dst[0..n];
}

/// The last few KiB a script wrote: where its REFUSE line is.
fn readTail(path: []const u8) []const u8 {
    const fd = sys.openReadNoFollow(path) catch return "";
    defer sys.closeFd(fd);
    const end = std.c.lseek(fd, 0, 2);
    if (end < 0) return "";
    const cap: i64 = @intCast(log_buf.len);
    const start: i64 = if (end > cap) end - cap else 0;
    if (std.c.lseek(fd, start, 0) < 0) return "";
    var n: usize = 0;
    while (n < log_buf.len) {
        const got = sys.readSome(fd, log_buf[n..]) orelse return "";
        if (got == 0) break;
        n += got;
    }
    return log_buf[0..n];
}

/// Creates (or truncates) a root-private capture file in the work directory.
fn openCapture(path: []const u8) ?sys.Fd {
    sys.remove(path);
    return std.posix.openat(std.posix.AT.FDCWD, path, .{
        .ACCMODE = .WRONLY,
        .CREAT = true,
        .EXCL = true,
        .NOFOLLOW = true,
        .CLOEXEC = true,
    }, 0o600) catch null;
}

const Ran = union(enum) { ok, timeout, refused: []const u8 };

fn runScript(argv: [*:null]const ?[*:0]const u8, log_path: []const u8, timeout_ms: u64) Ran {
    const fd = openCapture(log_path) orelse return .{ .refused = "capture file not created" };
    const exit = sys.runCapture(argv, &script_env, fd, timeout_ms);
    sys.closeFd(fd);
    const st = exit orelse return .timeout;
    if (sys.exitOk(st)) return .ok;
    return .{ .refused = report.lastRefusal(readTail(log_path)) };
}

fn policy(p: *const Paths, base_buf: *[64]u8, counter: u64) manifest.Policy {
    const base_raw = sys.readSmallFile(p.base_version_file, base_buf) catch "none";
    return .{
        .target = app.target_id,
        .model = app.device_model,
        .base_version = std.mem.trim(u8, base_raw, " \r\n"),
        .manager_version = app.manager_version,
        .accept_base = true,
        .base_counter = counter,
    };
}

/// Copies the staged image into root's work directory while hashing it. The manager owns the
/// staged file and could still write to it; it cannot write to the copy, and the copy is what
/// the slot writer is given.
fn copyHashed(p: *const Paths, dst_path: []const u8, want_size: u64, digest: *[32]u8) ?report.Reason {
    const in = ghm_open_private_input(p.stage_dir.ptr, app.base_stage_image, p.stage_uid);
    if (in < 0) return .image_unreadable;
    defer sys.closeFd(in);
    const out = openCapture(dst_path) orelse return .work_dir;
    defer sys.closeFd(out);
    var h = std.crypto.hash.sha2.Sha256.init(.{});
    var total: u64 = 0;
    while (true) {
        const got = sys.readSome(in, &copy_buf) orelse return .image_unreadable;
        if (got == 0) break;
        total += got;
        if (total > want_size) return .size_mismatch;
        h.update(copy_buf[0..got]);
        sys.writeAll(out, copy_buf[0..got]) catch return .work_dir;
    }
    if (total != want_size) return .size_mismatch;
    if (!sys.syncFd(out)) return .work_dir;
    h.final(digest);
    return null;
}

/// The whole install, start to reboot. Every step publishes the report first, so a console
/// polling it sees where a slow or failed install is. Returns the final report.
pub fn install(p: *const Paths, legacy: bool) report.Install {
    var r = report.Install{ .state = .running, .step = .verify };
    publishInstall(p, &r);

    const text = readStaged(p, app.base_stage_manifest, &man_buf) orelse return fail(p, &r, .stage_unreadable, "");
    const sig_text = readStaged(p, app.base_stage_signature, &sig_buf) orelse return fail(p, &r, .signature_unreadable, "");
    const sig = manifest.signatureFromHex(std.mem.trimEnd(u8, sig_text, "\n")) orelse
        return fail(p, &r, .signature_unreadable, "");
    const floor = counter_floor.pair(p.base_counter, p.base_counter_rom) catch return fail(p, &r, .counter_unreadable, "");
    var base_buf: [64]u8 = undefined;
    const pol = policy(p, &base_buf, floor);
    const m = switch (p.verify(text, sig, &pol)) {
        .ok => |m| m,
        .bad => |why| {
            r.manifest_reason = why.name();
            return fail(p, &r, .manifest_refused, "");
        },
    };
    // A base policy still accepts an app manifest: the component is what makes this a base.
    if (m.component != .base) return fail(p, &r, .not_a_base, "");
    r.counter = m.counter;

    r.step = .copy;
    publishInstall(p, &r);
    sys.mkdirPrivate(p.work_dir) catch {};
    if (!sys.directoryOwnedPrivate(p.work_dir, sys.uidSelf())) return fail(p, &r, .work_dir, "");
    var ib: [512]u8 = undefined;
    const image = joinZ(&ib, p.work_dir, "rootfs.bin") orelse return fail(p, &r, .work_dir, "");
    defer sys.remove(image);
    var got: [32]u8 = undefined;
    if (copyHashed(p, image, m.size, &got)) |why| return fail(p, &r, why, "");
    if (!std.mem.eql(u8, &got, &m.digest)) return fail(p, &r, .digest_mismatch, "");
    // The staged copy has served its purpose; on tmpfs it is RAM the write may need.
    var sb: [512]u8 = undefined;
    if (joinZ(&sb, p.stage_dir, app.base_stage_image)) |staged| sys.remove(staged);

    r.step = .write;
    publishInstall(p, &r);
    var lb: [512]u8 = undefined;
    const log_path = joinZ(&lb, p.work_dir, "slot.log") orelse return fail(p, &r, .work_dir, "");
    var hexz: [manifest.digest_hex_len + 1]u8 = undefined;
    @memcpy(hexz[0..manifest.digest_hex_len], m.digestText());
    hexz[manifest.digest_hex_len] = 0;
    var cb: [24]u8 = undefined;
    const counter_z = std.fmt.bufPrintZ(&cb, "{d}", .{m.counter}) catch unreachable;
    const write_argv = [_:null]?[*:0]const u8{
        p.slot_program,                      "write",
        "--squashfs",                        image,
        hexz[0..manifest.digest_hex_len :0], "--base-counter",
        counter_z,                           if (legacy) "--replace-legacy-slot" else null,
        null,
    };
    switch (runScript(&write_argv, log_path, p.write_timeout_ms)) {
        .ok => {},
        .timeout => return fail(p, &r, .write_timeout, ""),
        .refused => |why| return fail(p, &r, .write_refused, why),
    }

    r.step = .select;
    publishInstall(p, &r);
    const select_argv = [_:null]?[*:0]const u8{ p.slot_program, "select-other", null };
    switch (runScript(&select_argv, log_path, app.base_select_timeout_ms)) {
        .ok => {},
        .timeout => return fail(p, &r, .select_refused, "timeout"),
        .refused => |why| return fail(p, &r, .select_refused, why),
    }

    // Selected and read back: only now is the counter spent, before the reboot, so a base that
    // fails its trial and is reverted needs a higher counter. Every refusal of select-other
    // leaves the boot environment naming the running slot (it restores it when the new one does
    // not read back), so a failed select spends nothing and the owner retries the same release.
    // The selected slot already holds this counter in its own floor (--base-counter); if the
    // running slot's copy cannot be saved, a revert would let the same signed, newer image be
    // installed again, never an older one, so the trial goes ahead and the failure is logged.
    counter_floor.raise(p.base_counter, m.counter) catch
        sys.logNum("base-install", "slot selected, but the base counter was not saved; counter", @intCast(m.counter));

    r.step = .reboot;
    r.state = .rebooting;
    publishInstall(p, &r);
    sys.logNum("base-install", "slot selected, rebooting; base counter", @intCast(m.counter));
    sys.sleepMs(p.reboot_delay_ms);
    const reboot_argv = [_:null]?[*:0]const u8{ p.reboot_program, null };
    const st = sys.runFixed(&reboot_argv, 20_000);
    if (st == null or !sys.exitOk(st.?)) return fail(p, &r, .reboot_failed, "the slot is selected: reboot the device");
    return r;
}

// ---------------------------------------------------------------------------
// status and commit
// ---------------------------------------------------------------------------

/// Republishes the status report. True when the slot script answered.
pub fn status(p: *const Paths) bool {
    var s = report.Status{};
    sys.mkdirPrivate(p.work_dir) catch {};
    var answered = false;
    if (sys.directoryOwnedPrivate(p.work_dir, sys.uidSelf())) {
        var lb: [512]u8 = undefined;
        if (joinZ(&lb, p.work_dir, "status.log")) |log_path| {
            const argv = [_:null]?[*:0]const u8{ p.slot_program, "status", null };
            if (runScript(&argv, log_path, app.base_status_timeout_ms) == .ok) {
                report.parseSlotStatus(readTail(log_path), &s);
                answered = true;
            }
            sys.remove(log_path);
        }
    }
    // The gate's countdown, only when it is the gate's: a regular single-link file of the gate's
    // owner at 0644 (it runs as root with umask 022), never through a link.
    if (sys.openReadNoFollow(p.gate_status)) |fd| {
        defer sys.closeFd(fd);
        var gb: [128]u8 = undefined;
        if (sys.rootReportOk(fd, p.gate_uid, p.gate_gid, 0o644)) {
            if (sys.readBounded(fd, &gb)) |n| {
                if (report.parseGate(gb[0..n])) |g| {
                    s.armed = true;
                    s.deadline_s = g.deadline_s;
                    s.window_s = g.window_s;
                    s.revert_ok = g.revert_ok;
                }
            } else |_| {}
        }
    } else |_| {}
    s.base_counter = counter_floor.pair(p.base_counter, p.base_counter_rom) catch null;
    var buf: [report.max_bytes]u8 = undefined;
    const text = report.formatStatus(&buf, &s) orelse return false;
    sys.writeReportAtomic(p.status_report, text, p.report_gid, 0o640) catch return false;
    return answered;
}

pub fn commit(p: *const Paths) bool {
    const argv = [_:null]?[*:0]const u8{ p.commit_program, null };
    const st = sys.runFixed(&argv, app.base_commit_timeout_ms);
    const ok = st != null and sys.exitOk(st.?);
    sys.logMsg("base-commit", if (ok) "trial committed" else "commit refused");
    _ = status(p);
    return ok;
}

/// What a console sign-in runs: keeps this slot if, and only if, its trial is the one the gate
/// starts on the first boot of a factory install. A base update's trial still needs the owner's
/// explicit commit. True when there is nothing left to keep.
pub fn commitFactory(p: *const Paths) bool {
    const factory = isFactoryTrial(p.trial_state) catch |e| {
        sys.logMsg("base-commit-factory", @errorName(e));
        return false;
    };
    if (!factory) return true;
    const argv = [_:null]?[*:0]const u8{ p.commit_program, null };
    const st = sys.runFixed(&argv, app.base_commit_timeout_ms);
    const ok = st != null and sys.exitOk(st.?);
    sys.logMsg("base-commit-factory", if (ok) "signed in: factory trial committed" else "commit refused");
    // Any slot view published before now says "on trial". Without it the console asks again.
    if (ok) sys.remove(p.status_report);
    return ok;
}

fn isFactoryTrial(path: []const u8) !bool {
    const fd = sys.openReadNoFollow(path) catch |e| return if (e == error.FileNotFound) false else e;
    defer sys.closeFd(fd);
    var b: [64]u8 = undefined;
    const n = try sys.readBounded(fd, &b);
    return std.mem.eql(u8, b[0..n], "factory");
}

// ---------------------------------------------------------------------------
// the detached runner
// ---------------------------------------------------------------------------

/// The runner finds the install lock here, handed over by the dispatcher.
const lock_fd: sys.Fd = 3;
const max_inherited_fd = 1024;

fn rawRet(r: usize) isize {
    return @bitCast(r);
}

fn sysOk(r: usize) bool {
    const s = rawRet(r);
    return s >= 0 or s <= -4096;
}

fn lockPath(p: *const Paths, dst: []u8) ?[:0]const u8 {
    return joinZ(dst, p.work_dir, "lock");
}

/// The runner's half: a new session, the lock on fd 3, /dev/null on 0-2, nothing else, then
/// this same image (`/proc/self/exe`) in its runner role. No path comes from a request.
fn becomeRunner(lock: sys.Fd, legacy: bool, test_root: []const u8) noreturn {
    if (!sysOk(std.os.linux.setsid())) std.os.linux.exit_group(1);
    if (lock != lock_fd and !sysOk(std.os.linux.dup2(lock, lock_fd))) std.os.linux.exit_group(1);
    const devnull = std.posix.openat(std.posix.AT.FDCWD, "/dev/null", .{ .ACCMODE = .RDWR }, 0) catch std.os.linux.exit_group(1);
    var want: i32 = 0;
    while (want < 3) : (want += 1) {
        if (!sysOk(std.os.linux.dup2(devnull, want))) std.os.linux.exit_group(1);
    }
    var fd: u32 = 4;
    while (fd < max_inherited_fd) : (fd += 1) sys.closeFd(@intCast(fd));
    var tb: [512]u8 = undefined;
    const verb: [*:0]const u8 = if (legacy) "base-install-legacy-run" else "base-install-run";
    var argv = [_:null]?[*:0]const u8{ "goheishamon-manager", verb, null, null, null };
    if (test_root.len > 0) {
        argv[2] = "--test-root";
        argv[3] = (std.fmt.bufPrintZ(&tb, "{s}", .{test_root}) catch std.os.linux.exit_group(1)).ptr;
    }
    const envp = [_:null]?[*:0]const u8{null};
    _ = std.os.linux.execve("/proc/self/exe", &argv, &envp);
    std.os.linux.exit_group(127);
}

/// `base-install`: take the lock, say "queued", start the runner, answer. The helper's
/// time limit cannot reach the runner: two forks and a new session put it outside the
/// process group the helper kills on a timeout.
pub fn dispatch(p: *const Paths, legacy: bool) u8 {
    sys.mkdirPrivate(p.work_dir) catch {};
    if (!sys.directoryOwnedPrivate(p.work_dir, sys.uidSelf())) return Exit.failed;
    var lb: [512]u8 = undefined;
    const lp = lockPath(p, &lb) orelse return Exit.failed;
    const lock = sys.lockFileNoWait(lp) orelse return Exit.busy;
    defer sys.closeFd(lock);
    const queued = report.Install{ .state = .running, .step = .queued };
    publishInstall(p, &queued);
    const first = rawRet(std.os.linux.fork());
    if (first < 0) return Exit.failed;
    if (first == 0) {
        const second = rawRet(std.os.linux.fork());
        if (second < 0) std.os.linux.exit_group(1);
        if (second > 0) std.os.linux.exit_group(0);
        becomeRunner(lock, legacy, p.test_root);
    }
    var st: u32 = 0;
    var waited: u64 = 0;
    while (waited <= 5_000) : (waited += 5) {
        const w = rawRet(std.os.linux.waitpid(@intCast(first), &st, std.os.linux.W.NOHANG));
        if (w == first) return if (sys.exitOk(st)) Exit.ok else Exit.failed;
        if (w < 0) return Exit.failed;
        sys.sleepMs(5);
    }
    _ = std.os.linux.kill(@intCast(first), .KILL);
    return Exit.failed;
}

/// `base-install-run`: proceeds only holding the install lock on fd 3, so neither a second
/// dispatch nor a hand-started runner can overlap a write.
pub fn runner(p: *const Paths, legacy: bool) u8 {
    var lb: [512]u8 = undefined;
    const lp = lockPath(p, &lb) orelse return Exit.failed;
    const probe = sys.openReadNoFollow(lp) catch return Exit.failed;
    defer sys.closeFd(probe);
    if (!sys.sameRegularFile(lock_fd, probe) or !sys.lockHeld(lock_fd)) {
        sys.logMsg("base-install", "runner refused: the install lock is not on fd 3");
        return Exit.failed;
    }
    const r = install(p, legacy);
    return if (r.state == .rebooting) Exit.ok else Exit.failed;
}

// ---------------------------------------------------------------------------
// command line
// ---------------------------------------------------------------------------

var tr_bufs: [13][512]u8 = undefined;

fn under(i: usize, root: []const u8, rel: []const u8) ?[:0]const u8 {
    return std.fmt.bufPrintZ(&tr_bufs[i], "{s}/{s}", .{ root, rel }) catch null;
}

/// Every path under DIR, owned by whoever runs it: the factory check runs the image's own
/// binary this way under qemu. It reaches nothing outside DIR, so it grants nothing.
fn testPaths(root: []const u8) ?Paths {
    if (root.len == 0 or root[0] != '/' or root.len > 400) return null;
    const me = sys.uidSelf();
    return .{
        .stage_dir = under(0, root, "stage") orelse return null,
        .stage_uid = me,
        .work_dir = under(1, root, "work") orelse return null,
        .install_report = under(2, root, "gh-base-install") orelse return null,
        .status_report = under(3, root, "gh-base-status") orelse return null,
        .report_gid = null,
        .slot_program = under(4, root, "bin/gh_base_slot.sh") orelse return null,
        .commit_program = under(5, root, "bin/gh_trial_commit.sh") orelse return null,
        .reboot_program = under(6, root, "bin/reboot") orelse return null,
        .gate_status = under(7, root, "gate.status") orelse return null,
        .trial_state = under(12, root, "trial-state") orelse return null,
        .gate_uid = me,
        .gate_gid = std.os.linux.getgid(),
        .base_counter = under(8, root, "base-counter") orelse return null,
        .base_counter_rom = under(9, root, "rom-base-counter") orelse return null,
        .base_version_file = under(10, root, "base-version") orelse return null,
        .reboot_delay_ms = 0,
        .test_root = (under(11, root, "") orelse return null)[0..root.len],
    };
}

pub fn cli(command: []const u8, it: anytype) u8 {
    var p = Paths{};
    if (it.next()) |arg| {
        if (!std.mem.eql(u8, arg, "--test-root")) return Exit.usage;
        p = testPaths(it.next() orelse return Exit.usage) orelse return Exit.usage;
        if (it.next() != null) return Exit.usage;
    } else if (sys.uidSelf() != 0) {
        sys.writeAll(2, "base: refused: must run as root (uid 0)\n") catch {};
        return Exit.usage;
    }
    const eq = std.mem.eql;
    if (eq(u8, command, "base-install")) return dispatch(&p, false);
    if (eq(u8, command, "base-install-legacy")) return dispatch(&p, true);
    if (eq(u8, command, "base-install-run")) return runner(&p, false);
    if (eq(u8, command, "base-install-legacy-run")) return runner(&p, true);
    if (eq(u8, command, "base-status")) return if (status(&p)) Exit.ok else Exit.failed;
    if (eq(u8, command, "base-commit")) return if (commit(&p)) Exit.ok else Exit.failed;
    if (eq(u8, command, "base-commit-factory")) return if (commitFactory(&p)) Exit.ok else Exit.failed;
    return Exit.usage;
}

pub fn isVerb(command: []const u8) bool {
    for ([_][]const u8{ "base-install", "base-install-legacy", "base-install-run", "base-install-legacy-run", "base-status", "base-commit", "base-commit-factory" }) |v| {
        if (std.mem.eql(u8, command, v)) return true;
    }
    return false;
}

// ---------------------------------------------------------------------------
// Tests: the whole install against a host shell script standing in for gh_base_slot.sh, with
// a throwaway signing key in place of the release key. The script records its arguments, so
// each case can say which flash operation would have run, and in which order.
// ---------------------------------------------------------------------------

const trust = @import("trust.zig");

const t_root = "/tmp/opencode/ghm-base-install-test";
const t_image_size: usize = app.min_base_bytes;
var t_image: [t_image_size]u8 = undefined;
var t_man: [1024]u8 = undefined;
var t_pair: std.crypto.sign.Ed25519.KeyPair = undefined;
var t_id: []const u8 = "";

const slot_ok =
    \\#!/bin/sh
    \\echo "$*" >> "$(dirname "$0")/../slot.args"
    \\case "$1" in
    \\status) printf 'booted slot: 1 (rootfs = mtd4)\ntrial: committed\nother slot content: recorded v2 base\n' ;;
    \\esac
    \\exit 0
    \\
;
const slot_select_refuses =
    \\#!/bin/sh
    \\echo "$*" >> "$(dirname "$0")/../slot.args"
    \\[ "$1" = select-other ] || exit 0
    \\echo "gh-base-slot: selection did not read back (rc 1); restoring slot 1"
    \\echo "gh-base-slot: REFUSE: slot 2 was not selected; the environment names slot 1 again"
    \\exit 1
    \\
;
const slot_refuses =
    \\#!/bin/sh
    \\echo "$*" >> "$(dirname "$0")/../slot.args"
    \\echo "gh-base-slot: writing slot 2"
    \\echo "gh-base-slot: REFUSE: slot 2 is mounted"
    \\exit 1
    \\
;

fn tPath(dst: []u8, rel: []const u8) [:0]const u8 {
    return std.fmt.bufPrintZ(dst, "{s}/{s}", .{ t_root, rel }) catch unreachable;
}

fn tFile(rel: []const u8, text: []const u8, mode: std.c.mode_t) void {
    var b: [256]u8 = undefined;
    const path = tPath(&b, rel);
    sys.remove(path);
    sys.writePrivateFile(path, text) catch unreachable;
    _ = std.c.chmod(path, mode);
}

fn tRead(rel: []const u8, dst: []u8) []const u8 {
    var b: [256]u8 = undefined;
    return sys.readSmallFile(tPath(&b, rel), dst) catch "";
}

fn tExists(rel: []const u8) bool {
    var b: [256]u8 = undefined;
    return std.c.access(tPath(&b, rel), 0) == 0;
}

fn tClean() void {
    for ([_][]const u8{
        "stage/manifest",         "stage/manifest.sig", "stage/rootfs.bin", "work/rootfs.bin", "work/slot.log",
        "work/status.log",        "work/lock",          "gh-base-install",  "gh-base-status",  "bin/gh_base_slot.sh",
        "bin/gh_trial_commit.sh", "bin/reboot",         "gate.status",      "base-counter",    "rom-base-counter",
        "trial-state",            "committed",          "base-version",     "slot.args",       "anchor.pub",
        "rebooted",
    }) |rel| {
        var b: [256]u8 = undefined;
        _ = std.c.unlink(tPath(&b, rel));
    }
    trust.resetExtras();
}

/// A staged, signed base image and the scripts around it. Returns the paths to install with.
fn tSetup(slot_script: []const u8) !Paths {
    _ = std.c.mkdir("/tmp/opencode", 0o755);
    _ = std.c.mkdir(t_root, 0o700);
    tClean();
    for ([_][]const u8{ "stage", "work", "bin" }) |d| {
        var b: [256]u8 = undefined;
        const path = tPath(&b, d);
        _ = std.c.mkdir(path, 0o700);
        _ = std.c.chmod(path, 0o700);
    }
    tFile("bin/gh_base_slot.sh", slot_script, 0o700);
    tFile("bin/reboot", "#!/bin/sh\ntouch \"$(dirname \"$0\")/../rebooted\"\n", 0o700);
    tFile("bin/gh_trial_commit.sh", "#!/bin/sh\nexit 0\n", 0o700);
    tFile("base-version", "2.1.2\n", 0o600);
    var seed: [32]u8 = undefined;
    @memset(&seed, 0x3c);
    t_pair = try trust.testKeyPair(seed);
    var ab: [256]u8 = undefined;
    t_id = trust.adoptThrowawayAnchor(&t_pair, tPath(&ab, "anchor.pub"), "ghm-base-install") orelse return error.TestUnexpectedResult;
    for (&t_image, 0..) |*x, i| x.* = @truncate(i *% 13 +% 1);
    try tStage(&.{});
    var p = testPaths(t_root) orelse return error.TestUnexpectedResult;
    p.verify = manifest.verifyAndParse;
    return p;
}

/// Stages the image and a manifest for it, signed by the throwaway key, after `edits`.
fn tStage(edits: []const [2][]const u8) !void {
    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(&t_image, &digest, .{});
    var hex: [64]u8 = undefined;
    _ = try ct.hexEncode(&hex, &digest);
    var sb: [32]u8 = undefined;
    var hb: [80]u8 = undefined;
    var kb: [64]u8 = undefined;
    const fixed = [_][2][]const u8{
        .{ "\"size\":5537792", try std.fmt.bufPrint(&sb, "\"size\":{d}", .{t_image_size}) },
        .{ "\"sha256\":\"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\"", try std.fmt.bufPrint(&hb, "\"sha256\":\"{s}\"", .{hex}) },
        .{ "\"key\":\"ghm-release-2026-a\"", try std.fmt.bufPrint(&kb, "\"key\":\"{s}\"", .{t_id}) },
        .{ "\"target\":\"mips-linux-musl-mips32r2-softfloat\"", "\"target\":\"" ++ app.target_id ++ "\"" },
    };
    var a: [1024]u8 = undefined;
    var cur: []const u8 = manifest.base_sample;
    for (&fixed) |e| cur = try tReplace(cur, e, &a);
    for (edits) |e| cur = try tReplace(cur, e, &a);
    tFile("stage/manifest", cur, 0o600);
    const sig = try trust.signWithThrowawayKey(&t_pair, cur);
    var sig_hex: [129]u8 = undefined;
    _ = try ct.hexEncode(sig_hex[0..128], &sig);
    sig_hex[128] = '\n';
    tFile("stage/manifest.sig", &sig_hex, 0o600);
    tFile("stage/rootfs.bin", &t_image, 0o600);
}

fn tReplace(cur: []const u8, e: [2][]const u8, scratch: *[1024]u8) ![]const u8 {
    const n = std.mem.replace(u8, cur, e[0], e[1], scratch);
    if (n != 1) return error.TestUnexpectedResult;
    const len = cur.len - e[0].len + e[1].len;
    @memcpy(t_man[0..len], scratch[0..len]);
    return t_man[0..len];
}

fn tReport() ?report.Install {
    const S = struct {
        var b: [report.max_bytes]u8 = undefined;
    };
    return report.parseInstall(tRead("gh-base-install", &S.b));
}

test "a verified base image is written, its counter spent, the slot selected and the device rebooted" {
    var p = try tSetup(slot_ok);
    defer tClean();
    const r = install(&p, false);
    try std.testing.expectEqual(report.State.rebooting, r.state);
    try std.testing.expectEqual(@as(u64, 3), r.counter);
    try std.testing.expectEqual(report.State.rebooting, tReport().?.state);
    var ab: [1024]u8 = undefined;
    const args = tRead("slot.args", &ab);
    // The copy in root's work directory is what was written, with the signed digest and counter.
    try std.testing.expect(std.mem.startsWith(u8, args, "write --squashfs " ++ t_root ++ "/work/rootfs.bin "));
    try std.testing.expect(std.mem.indexOf(u8, args, " --base-counter 3\nselect-other\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, args, "--replace-legacy-slot") == null);
    var cb: [32]u8 = undefined;
    try std.testing.expectEqualStrings("3\n", tRead("base-counter", &cb));
    try std.testing.expect(tExists("rebooted"));
    // Neither image is left in RAM.
    try std.testing.expect(!tExists("stage/rootfs.bin") and !tExists("work/rootfs.bin"));
    // The legacy form passes the owner's consent on, and nothing else differs.
    p = try tSetup(slot_ok);
    try std.testing.expectEqual(report.State.rebooting, install(&p, true).state);
    try std.testing.expect(std.mem.indexOf(u8, tRead("slot.args", &ab), " --base-counter 3 --replace-legacy-slot\n") != null);
}

test "a refused write spends no counter and selects nothing" {
    const p = try tSetup(slot_refuses);
    defer tClean();
    const r = install(&p, false);
    try std.testing.expectEqual(report.Reason.write_refused, r.reason);
    const rep = tReport().?;
    try std.testing.expectEqual(report.Step.write, rep.step);
    try std.testing.expectEqualStrings("slot 2 is mounted", rep.detail);
    var ab: [1024]u8 = undefined;
    try std.testing.expect(std.mem.indexOf(u8, tRead("slot.args", &ab), "select-other") == null);
    try std.testing.expect(!tExists("base-counter") and !tExists("rebooted"));
}

test "a refused select spends no counter, so the same release can be installed again" {
    var p = try tSetup(slot_select_refuses);
    defer tClean();
    const r = install(&p, false);
    try std.testing.expectEqual(report.Reason.select_refused, r.reason);
    const rep = tReport().?;
    try std.testing.expectEqual(report.Step.select, rep.step);
    try std.testing.expectEqualStrings("slot 2 was not selected; the environment names slot 1 again", rep.detail);
    try std.testing.expect(!tExists("base-counter") and !tExists("rebooted"));
    // The owner uploads the same signed release again; this time the select reads back.
    tFile("bin/gh_base_slot.sh", slot_ok, 0o700);
    try tStage(&.{});
    try std.testing.expectEqual(report.State.rebooting, install(&p, false).state);
    var cb: [32]u8 = undefined;
    try std.testing.expectEqualStrings("3\n", tRead("base-counter", &cb));
}

test "nothing reaches the slot writer unless the signature, counter and bytes all check" {
    var p = try tSetup(slot_ok);
    defer tClean();
    // Unsigned: a signature over other bytes.
    var sb: [256]u8 = undefined;
    const sig = tRead("stage/manifest.sig", &sb);
    var flipped: [129]u8 = undefined;
    @memcpy(&flipped, sig[0..129]);
    flipped[5] = if (flipped[5] == 'a') 'b' else 'a';
    tFile("stage/manifest.sig", &flipped, 0o600);
    var r = install(&p, false);
    try std.testing.expectEqual(report.Reason.manifest_refused, r.reason);
    try std.testing.expectEqualStrings("signature-invalid", tReport().?.manifest_reason);
    // The release key only, on a device: the throwaway anchor proves nothing to root.
    try tStage(&.{});
    p.verify = manifest.verifyAndParsePinned;
    try std.testing.expectEqual(report.Reason.manifest_refused, install(&p, false).reason);
    p.verify = manifest.verifyAndParse;
    // Replayed: this device already holds base counter 3 (the /rom copy counts too).
    tFile("rom-base-counter", "3\n", 0o644);
    r = install(&p, false);
    try std.testing.expectEqualStrings("replay-rejected", tReport().?.manifest_reason);
    tFile("rom-base-counter", "2\n", 0o644);
    // An app manifest is not a base, however well signed.
    try tStage(&.{
        .{ "\"component\":\"base\"", "\"component\":\"app\"" },
        .{ "\"artifact\":\"goheishamon-base-cz-taw1b-rootfs.squashfs\"", "\"artifact\":\"" ++ app.release_asset_app ++ "\"" },
    });
    try std.testing.expectEqual(report.Reason.not_a_base, install(&p, false).reason);
    // The bytes changed after the manager hashed them.
    try tStage(&.{});
    t_image[100] ^= 1;
    tFile("stage/rootfs.bin", &t_image, 0o600);
    try std.testing.expectEqual(report.Reason.digest_mismatch, install(&p, false).reason);
    // A staged file that is not the manager's private file is not read at all.
    try tStage(&.{});
    var b: [256]u8 = undefined;
    _ = std.c.chmod(tPath(&b, "stage/manifest"), 0o644);
    try std.testing.expectEqual(report.Reason.stage_unreadable, install(&p, false).reason);
    var ab: [256]u8 = undefined;
    try std.testing.expectEqualStrings("", tRead("slot.args", &ab));
    try std.testing.expect(!tExists("base-counter"));
}

test "the status report carries the slot view and the gate's countdown" {
    const p = try tSetup(slot_ok);
    defer tClean();
    tFile("gate.status", "armed 1960 1800 1\n", 0o644);
    tFile("base-counter", "4\n", 0o644);
    try std.testing.expect(status(&p));
    var b: [report.max_bytes]u8 = undefined;
    const s = report.parseStatus(tRead("gh-base-status", &b)).?;
    try std.testing.expectEqual(@as(u8, 1), s.booted);
    try std.testing.expectEqual(report.Other.v2, s.other);
    try std.testing.expectEqual(report.Trial.committed, s.trial);
    try std.testing.expect(s.armed and s.revert_ok);
    try std.testing.expectEqual(@as(u64, 1960), s.deadline_s);
    try std.testing.expectEqual(@as(?u64, 4), s.base_counter);
    // A gate file anyone could have written is not the gate's.
    tFile("gate.status", "armed 1960 1800 1\n", 0o666);
    _ = std.c.chmod(t_root ++ "/gate.status", 0o666);
    try std.testing.expect(status(&p));
    try std.testing.expect(!report.parseStatus(tRead("gh-base-status", &b)).?.armed);
    try std.testing.expect(commit(&p));
}

test "a sign-in keeps a factory install and no other trial" {
    const p = try tSetup(slot_ok);
    defer tClean();
    tFile("bin/gh_trial_commit.sh", "#!/bin/sh\ntouch \"$(dirname \"$0\")/../committed\"\n", 0o700);
    // No trial was ever armed, a base update's trial, an earlier commit, near misses: nothing to do.
    try std.testing.expect(commitFactory(&p));
    for ([_][]const u8{ "trial", "committed", "", "factory\n", "factoryx" }) |state| {
        tFile("trial-state", state, 0o600);
        try std.testing.expect(commitFactory(&p));
        try std.testing.expect(!tExists("committed"));
    }
    tFile("trial-state", "factory", 0o600);
    tFile("gh-base-status", "stale\n", 0o640);
    try std.testing.expect(commitFactory(&p));
    try std.testing.expect(tExists("committed"));
    try std.testing.expect(!tExists("gh-base-status"));
    // A commit that fails says so, and leaves the published view alone.
    tFile("bin/gh_trial_commit.sh", "#!/bin/sh\nexit 1\n", 0o700);
    tFile("gh-base-status", "stale\n", 0o640);
    try std.testing.expect(!commitFactory(&p));
    try std.testing.expect(tExists("gh-base-status"));
    // A state that cannot be read is not "nothing to keep".
    tFile("trial-state", "x" ** 100, 0o600);
    try std.testing.expect(!commitFactory(&p));
}

test "a second install is busy, and a runner without the lock on fd 3 does nothing" {
    const p = try tSetup(slot_ok);
    defer tClean();
    var lb: [512]u8 = undefined;
    const held = sys.lockFileNoWait(lockPath(&p, &lb).?).?;
    defer sys.closeFd(held);
    try std.testing.expectEqual(Exit.busy, dispatch(&p, false));
    // fd 3 here is whatever the test runner opened; were it this very lock, the runner would be
    // entitled to proceed, so that case is not a refusal to check.
    if (held != lock_fd) try std.testing.expectEqual(Exit.failed, runner(&p, false));
    try std.testing.expect(tReport() == null);
    var ab: [256]u8 = undefined;
    try std.testing.expectEqualStrings("", tRead("slot.args", &ab));
}
