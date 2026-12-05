//! Independent manager boot reconciliation. Never invoke the live manager
//! until its installed bytes match the immutable factory or a committed record.
//! No activation is exposed here until the independent health gate is qualified.
const sys = @import("sys.zig");
const tx = @import("update_transaction.zig");
const trial = @import("update_trial.zig");
const app = @import("app.zig");

pub const paths: tx.Paths = .{
    .component = .manager,
    .factory_link = true,
    .root_dir = "/etc/gh/root-manager-txn",
    .live_dir = "/usr/bin",
    .stage_dir = app.manager_ota_stage_dir,
    .stage_uid = 423,
    .factory = "/rom/usr/bin/goheishamon-manager",
    .counter_path = "/etc/gh/manager-update-counter",
    .status_path = "/etc/gh/manager-update-status",
};

pub fn recoverBoot() bool {
    if (sys.uidSelf() != 0) return false;
    sys.mkdirPublic("/etc/gh") catch {};
    sys.mkdirPrivate(paths.root_dir) catch {
        sys.logMsg("manager-ota", "cannot create transaction directory");
        return false;
    };
    tx.recoverInterrupted(paths) catch |err| {
        sys.logMsg("manager-ota", @errorName(err));
        return false;
    };
    _ = trial.reconcileAtBoot(paths) catch |err| {
        sys.logMsg("manager-ota", @errorName(err));
        return false;
    };
    return true;
}
