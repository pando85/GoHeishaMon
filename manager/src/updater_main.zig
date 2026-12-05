//! Independent, non-network-facing root OTA entrypoint.
//! First extraction: same collector transaction, records, pin and fixed paths.
//! This executable deliberately does not enable manager/base activation.
const std = @import("std");
const app = @import("app.zig");
const sys = @import("sys.zig");
const root = @import("update_root.zig");

const usage = "usage: goheishamon-updater update-trial|update-restore|update-status|recover-collector-at-boot|recover-manager-at-boot|probe-manager-health\n";

pub fn main(init: std.process.Init.Minimal) !u8 {
    var it = init.args.iterate();
    _ = it.next();
    const verb = it.next() orelse {
        sys.writeAll(2, usage) catch {};
        return app.Exit.usage;
    };
    if (it.next() != null) return app.Exit.usage;
    if (std.mem.eql(u8, verb, "--help")) {
        sys.writeAll(1, usage) catch return app.Exit.config;
        return app.Exit.ok;
    }
    if (sys.uidSelf() != 0) return app.Exit.config;
    if (std.mem.eql(u8, verb, "update-trial")) return root.dispatchTrial();
    // Internal detached runner; update_root re-execs /proc/self/exe.
    if (std.mem.eql(u8, verb, "update-trial-run"))
        return if (root.trialRunner()) app.Exit.ok else app.Exit.update;
    if (std.mem.eql(u8, verb, "update-restore")) return root.restoreTrial();
    if (std.mem.eql(u8, verb, "recover-collector-at-boot"))
        return if (root.recoverBoot()) app.Exit.ok else app.Exit.update;
    if (std.mem.eql(u8, verb, "recover-manager-at-boot"))
        return if (@import("manager_update_root.zig").recoverBoot()) app.Exit.ok else app.Exit.update;
    // Read-only diagnostic: compile and exercise the real root probe before
    // granting it authority to commit a manager update.
    if (std.mem.eql(u8, verb, "probe-manager-health")) {
        // Reuse TLS code in the immutable factory manager, never the active
        // overlay executable. Avoid a second TLS stack in the tiny SquashFS.
        const argv = [_:null]?[*:0]const u8{ "/rom/usr/bin/goheishamon-manager", "probe-manager-health", null };
        const status = sys.runFixed(&argv, 80_000) orelse return app.Exit.update;
        return if (sys.exitOk(status)) app.Exit.ok else app.Exit.update;
    }
    if (std.mem.eql(u8, verb, "update-status")) {
        if (!root.statusTrial()) return app.Exit.update;
        var buf: [1024]u8 = undefined;
        const report = root.writeStatusReport(&buf) orelse return app.Exit.config;
        sys.writeAll(1, report) catch return app.Exit.config;
        return app.Exit.ok;
    }
    // No serve/helper, arbitrary path, or component-selection verbs.
    return app.Exit.usage;
}
