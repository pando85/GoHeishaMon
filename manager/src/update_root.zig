//! Fixed-path root entry point for the CZ-TAW1B. No manager-owned state
//! other than the two checked, signed staging inputs reaches the transaction.
const std = @import("std");
const app = @import("app.zig");
const progress = @import("update_progress.zig");
const supervisor = @import("update_supervisor.zig");
const sys = @import("sys.zig");
const tx = @import("update_transaction.zig");
const verify = @import("update_verify.zig");

const paths: tx.Paths = .{
    .root_dir = verify.root_dir,
    .live_dir = "/usr/bin",
    .stage_dir = app.default_state_dir,
    .stage_uid = 423,
    .factory = app.default_app_factory_path,
    .counter_path = verify.counter_path,
};

/// Only for the factory collector's boot action, before procd is allowed to
/// register the instance. At runtime the root transaction owns trial recovery.
pub fn recoverBoot() bool {
    if (sys.uidSelf() != 0) return false;
    // Ensure the parent /etc/gh is root-owned 0755 so the published counter
    // (0644) lives in a directory the manager cannot write to.
    sys.mkdirPublic("/etc/gh") catch {};
    sys.mkdirPrivate(paths.root_dir) catch {
        sys.logMsg("update-root", "cannot create transaction directory");
        return false;
    };
    tx.recoverInterrupted(paths) catch |err| {
        sys.logMsg("update-root", @errorName(err));
        return false;
    };
    return true;
}

/// Iterate only over the fixed factory service, never over request arguments.
fn restart(_: *anyopaque) bool {
    const argv = [_:null]?[*:0]const u8{ app.default_app_init_script, "restart", null };
    return if (sys.runFixed(&argv, 4000)) |status| sys.exitOk(status) else false;
}

fn health(_: *anyopaque, live: sys.Fd) bool {
    return progress.probation(live, supervisor.supervisedPid, 422, 422);
}

// Internal entry point for offline integration. The shipped helper does not
// dispatch it until both the manager's result handling and the boot path pass.
pub fn runTrial() bool {
    if (sys.uidSelf() != 0) return false;
    if (supervisor.supervisedPid() == null) return false;
    var base_buf: [64]u8 = undefined;
    const base_raw = sys.readSmallFile("/rom/etc/gh/base-version", &base_buf) catch "none";
    const base = std.mem.trim(u8, base_raw, " \r\n");
    var unused: u8 = 0;
    tx.trial(paths, .{ .target = app.target_id, .model = "cz-taw1b", .base_version = base, .manager_version = app.manager_version }, .{ .context = &unused, .restart = restart, .healthy = health }) catch |err| {
        sys.logMsg("update-root", @errorName(err));
        return false;
    };
    return true;
}
