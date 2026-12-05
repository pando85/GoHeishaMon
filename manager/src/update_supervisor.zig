//! Root-side procd PID lookup. No process-name, pidfile or path fallback.
const std = @import("std");
const sys = @import("sys.zig");

extern "c" fn ghm_ubus_endpoint_ok() c_int;
extern "c" fn ghm_capture_supervisor(data: [*]u8, cap: usize) c_int;
extern "c" fn ghm_capture_manager_supervisor(data: [*]u8, cap: usize) c_int;

const service = "goheishamon";
const only_instance = "collector";
const max_reply = 4096;

pub fn supervisedPid() ?u32 {
    if (sys.uidSelf() != 0 or ghm_ubus_endpoint_ok() != 1) return null;
    var reply: [max_reply]u8 = undefined;
    const n = ghm_capture_supervisor(&reply, reply.len);
    if (n <= 0 or n >= reply.len or ghm_ubus_endpoint_ok() != 1) return null;
    return parse(reply[0..@intCast(n)]);
}

fn parse(reply: []const u8) ?u32 {
    // Strict fixed-field types and duplicate-field rejection. Unknown metadata
    // is allowed only after showing that the service and instance are unique.
    var scratch: [16 * 1024]u8 = undefined;
    var arena = std.heap.FixedBufferAllocator.init(&scratch);
    const root = std.json.parseFromSliceLeaky(std.json.Value, arena.allocator(), reply, .{}) catch return null;
    if (root != .object or root.object.count() != 1) return null;
    const svc = root.object.get(service) orelse return null;
    if (svc != .object) return null;
    const instances = svc.object.get("instances") orelse return null;
    if (instances != .object or instances.object.count() != 1 or !instances.object.contains(only_instance)) return null;
    const instance = instances.object.get(only_instance).?;
    if (instance != .object) return null;
    const running = instance.object.get("running") orelse return null;
    const pid = instance.object.get("pid") orelse return null;
    if (running != .bool or !running.bool or pid != .integer or pid.integer <= 1 or pid.integer > 4_194_304) return null;
    return @intCast(pid.integer);
}

test "exact named service with one running instance" {
    try std.testing.expectEqual(@as(?u32, 4321), parse("{\"goheishamon\":{\"instances\":{\"collector\":{\"running\":true,\"pid\":4321,\"command\":[\"unused\"]}}}}"));
}

test "missing, ambiguous, malformed, stopped or invalid supervisor answers fail closed" {
    for ([_][]const u8{
        "{}",
        "{\"other\":{\"instances\":{\"collector\":{\"running\":true,\"pid\":42}}}}",
        "{\"goheishamon\":{\"instances\":{\"instance1\":{\"running\":true,\"pid\":42}}}}",
        "{\"goheishamon\":{\"instances\":{\"collector\":{\"running\":true,\"pid\":42},\"other\":{}}}}",
        "{\"goheishamon\":{\"instances\":{\"collector\":{\"running\":true,\"pid\":42}}},\"other\":{}}",
        "{\"goheishamon\":{\"instances\":{\"collector\":{\"running\":false,\"pid\":42}}}}",
        "{\"goheishamon\":{\"instances\":{\"collector\":{\"running\":true,\"pid\":42,\"pid\":43}}}}",
        "{\"goheishamon\":{\"instances\":{\"collector\":{\"running\":true,\"pid\":\"42\"}}}}",
        "{\"goheishamon\":{\"instances\":{\"collector\":{\"running\":true,\"pid\":1}}}}",
        "{\"goheishamon\":{\"instances\":{\"collector\":{\"running\":true,\"pid\":9000000}}}}",
        "{\"goheishamon\":{\"instances\":{\"collector\":{\"running\":true,\"pid\":42}}}} {}",
    }) |bad| try std.testing.expectEqual(@as(?u32, null), parse(bad));
}

pub const ManagerPids = struct { helper: u32, serve: u32 };

pub fn managerPids() ?ManagerPids {
    if (sys.uidSelf() != 0 or ghm_ubus_endpoint_ok() != 1) return null;
    var reply: [max_reply]u8 = undefined;
    const n = ghm_capture_manager_supervisor(&reply, reply.len);
    if (n <= 0 or n >= reply.len or ghm_ubus_endpoint_ok() != 1) return null;
    return parseManager(reply[0..@intCast(n)]);
}

fn runningPid(instance: std.json.Value) ?u32 {
    if (instance != .object) return null;
    const running = instance.object.get("running") orelse return null;
    const pid = instance.object.get("pid") orelse return null;
    if (running != .bool or !running.bool or pid != .integer or pid.integer <= 1 or pid.integer > 4_194_304) return null;
    return @intCast(pid.integer);
}

fn parseManager(reply: []const u8) ?ManagerPids {
    var scratch: [16 * 1024]u8 = undefined;
    var arena = std.heap.FixedBufferAllocator.init(&scratch);
    const root = std.json.parseFromSliceLeaky(std.json.Value, arena.allocator(), reply, .{}) catch return null;
    if (root != .object or root.object.count() != 1) return null;
    const svc = root.object.get("goheishamon-manager") orelse return null;
    if (svc != .object) return null;
    const instances = svc.object.get("instances") orelse return null;
    if (instances != .object or instances.object.count() != 2) return null;
    const h = runningPid(instances.object.get("helper") orelse return null) orelse return null;
    const s = runningPid(instances.object.get("serve") orelse return null) orelse return null;
    if (h == s) return null;
    return .{ .helper = h, .serve = s };
}

test "manager supervisor requires two distinct running named instances" {
    const good = "{\"goheishamon-manager\":{\"instances\":{\"helper\":{\"running\":true,\"pid\":11},\"serve\":{\"running\":true,\"pid\":12}}}}";
    try std.testing.expectEqual(ManagerPids{ .helper = 11, .serve = 12 }, parseManager(good).?);
    for ([_][]const u8{
        "{}",
        "{\"goheishamon-manager\":{\"instances\":{\"helper\":{\"running\":true,\"pid\":11}}}}",
        "{\"goheishamon-manager\":{\"instances\":{\"helper\":{\"running\":true,\"pid\":11},\"serve\":{\"running\":true,\"pid\":11}}}}",
        "{\"goheishamon-manager\":{\"instances\":{\"helper\":{\"running\":false,\"pid\":11},\"serve\":{\"running\":true,\"pid\":12}}}}",
        "{\"goheishamon-manager\":{\"instances\":{\"helper\":{\"running\":true,\"pid\":11},\"serve\":{\"running\":true,\"pid\":12},\"foreign\":{}}}}",
        "{\"goheishamon-manager\":{\"instances\":{\"helper\":{\"running\":true,\"pid\":11,\"pid\":13},\"serve\":{\"running\":true,\"pid\":12}}}}",
    }) |bad| try std.testing.expectEqual(@as(?ManagerPids, null), parseManager(bad));
}
