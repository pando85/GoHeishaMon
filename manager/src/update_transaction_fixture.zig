//! Explicit offline fixture. This program is not installed by the default build.
const std = @import("std");
const tx = @import("update_transaction.zig");
const sys = @import("sys.zig");

extern "c" fn chdir([*:0]const u8) c_int;

fn sample(ctx: *anyopaque, _: sys.Fd) bool {
    return @as(*const bool, @ptrCast(ctx)).*;
}

fn restart(_: *anyopaque) bool {
    return true;
}

pub export fn main(argc: c_int, argv: [*][*:0]const u8) c_int {
    if (sys.uidSelf() == 0 or argc != 3) return 2;
    const dir = std.mem.span(argv[1]);
    if (!std.mem.startsWith(u8, dir, "/tmp/opencode/ghm-txn-")) return 2;
    for (dir["/tmp/opencode/".len..]) |c| {
        if (!std.ascii.isAlphanumeric(c) and c != '-') return 2;
    }
    if (chdir(argv[1]) != 0) return 2;
    const raw_op = std.mem.span(argv[2]);
    const manager = std.mem.startsWith(u8, raw_op, "manager-");
    const op = if (manager) raw_op["manager-".len..] else raw_op;
    var factory_buf: [512]u8 = undefined;
    const manager_factory = std.fmt.bufPrintZ(&factory_buf, "{s}/manager-factory", .{dir}) catch return 2;
    const paths = tx.Paths{
        .component = if (manager) .manager else .app,
        .factory_link = manager,
        .root_dir = if (manager) "manager-root" else "root",
        .live_dir = "live",
        .stage_dir = "stage",
        .factory = if (manager) manager_factory else "factory",
        .stage_uid = sys.uidSelf(),
        .counter_path = if (manager) "manager-counter" else "counter",
    };
    var healthy = std.mem.eql(u8, op, "commit-healthy") or std.mem.eql(u8, op, "trial-healthy");
    const policy = @import("manifest.zig").Policy{ .target = "mips-linux-musleabi-mips32r2", .model = "cz-taw1b", .component = if (manager) .manager else .app, .manager_version = "2.0.0" };
    // Compile the actual fixed-path runner on both targets and verify its
    // unprivileged guard; do not make test paths callable by the shipped CLI.
    if (std.mem.eql(u8, op, "root-guard")) return if (@import("update_root.zig").dispatchTrial() == 0) 1 else 0;
    const result = if (std.mem.eql(u8, op, "activate"))
        tx.activate(paths, policy)
    else if (std.mem.eql(u8, op, "trial-healthy") or std.mem.eql(u8, op, "trial-unhealthy"))
        tx.trial(paths, policy, .{ .context = &healthy, .restart = restart, .healthy = sample })
    else if (std.mem.eql(u8, op, "restore"))
        tx.restore(paths)
    else if (std.mem.eql(u8, op, "recover"))
        tx.recoverInterrupted(paths)
    else if (healthy or std.mem.eql(u8, op, "commit-unhealthy"))
        tx.commit(paths, &healthy, sample)
    else
        return 2;
    result catch |e| {
        sys.writeAll(1, @errorName(e)) catch {};
        sys.writeAll(1, "\n") catch {};
        return 1;
    };
    return 0;
}
