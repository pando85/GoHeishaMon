//! Internal bridge: copy one bounded PEM from the manager-owned inbox to a
//! descriptor already opened by the settings helper in its root-owned staging
//! directory. The caller chooses only a fixed MQTT material name, never a path.
const std = @import("std");
const app = @import("app.zig");
const ct = @import("ct.zig");
const sys = @import("sys.zig");

extern fn ghm_open_private_input(dir: [*:0]const u8, name: [*:0]const u8, owner: u32) c_int;

pub fn copyToStdout(kind: []const u8) bool {
    if (sys.uidSelf() != 0) return false;
    const name: [:0]const u8 = if (std.mem.eql(u8, kind, "ca")) app.upload_ca_file_name else if
        (std.mem.eql(u8, kind, "client_cert")) app.upload_cert_file_name else if
        (std.mem.eql(u8, kind, "client_key")) app.upload_key_file_name else return false;
    const fd = ghm_open_private_input(app.default_state_dir, name, 423);
    if (fd < 0) return false;
    defer sys.closeFd(fd);
    var buf: [app.max_pem_field_bytes + 1]u8 = undefined;
    defer ct.zeroBytes(&buf);
    const n = sys.readBounded(fd, &buf) catch return false;
    if (n == 0 or n > app.max_pem_field_bytes) return false;
    // The unprivileged manager validates the upload and the unprivileged
    // collector parses it again for TLS. Do not parse PEM as root here.
    sys.writeAll(1, buf[0..n]) catch return false;
    return sys.syncFd(1);
}

// Settings handoffs use the same descriptor boundary as PEM and signed OTA.
fn settingsName(kind: []const u8) ?[:0]const u8 {
    const allowed = [_][:0]const u8{
        app.candidate_network_file_name,
        app.candidate_mqtt_file_name,
        app.rollback_network_file_name,
        app.rollback_mqtt_file_name,
        app.provision_network_file_name,
        app.provision_mqtt_file_name,
    };
    for (allowed) |name| {
        if (std.mem.eql(u8, name, kind)) return name;
    }
    return null;
}

fn readSettingsSnapshot(dir: [:0]const u8, name: [:0]const u8, owner: u32, buf: []u8) ?usize {
    const fd = ghm_open_private_input(dir, name, owner);
    if (fd < 0) return null;
    defer sys.closeFd(fd);
    const n = sys.readBounded(fd, buf) catch return null;
    return if (n == 0 or n > app.max_settings_file_bytes) null else n;
}

pub fn copySettingsToStdout(kind: []const u8) bool {
    if (sys.uidSelf() != 0) return false;
    const name = settingsName(kind) orelse return false;
    var buf: [app.max_settings_file_bytes + 1]u8 = undefined;
    defer ct.zeroBytes(&buf);
    const n = readSettingsSnapshot(app.default_state_dir, name, 423, &buf) orelse return false;
    sys.writeAll(1, buf[0..n]) catch return false;
    return sys.syncFd(1);
}

test "privileged settings bridge only recognizes fixed manager records" {
    try std.testing.expectEqualStrings("candidate-network", settingsName("candidate-network").?);
    try std.testing.expectEqualStrings("rollback-mqtt", settingsName("rollback-mqtt").?);
    try std.testing.expectEqualStrings("provision-network", settingsName("provision-network").?);
    try std.testing.expectEqualStrings("provision-mqtt", settingsName("provision-mqtt").?);
    for ([_][]const u8{ "", "../shadow", "/etc/shadow", "state", "authorized_keys", "candidate-network/extra", "upload-ca.pem" }) |bad| {
        try std.testing.expect(settingsName(bad) == null);
    }
}

test "settings snapshot refuses symlink wrong owner and oversized record" {
    const dir = "/tmp/opencode/ghm-settings-snapshot-test";
    const path = dir ++ "/candidate-network";
    const target = dir ++ "/target";
    sys.mkdirPrivate(dir) catch {};
    defer sys.remove(path);
    defer sys.remove(target);
    sys.remove(path);
    sys.remove(target);
    try sys.writePrivateFile(target, "ghm-net v=1\nprotocol=dhcp\n");
    try std.testing.expectEqual(@as(c_int, 0), std.c.symlink(target, path));
    var buf: [app.max_settings_file_bytes + 1]u8 = undefined;
    try std.testing.expect(readSettingsSnapshot(dir, "candidate-network", sys.uidSelf(), &buf) == null);
    sys.remove(path);
    try sys.writePrivateFile(path, "ghm-net v=1\nprotocol=dhcp\n");
    const n = readSettingsSnapshot(dir, "candidate-network", sys.uidSelf(), &buf) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualStrings("ghm-net v=1\nprotocol=dhcp\n", buf[0..n]);
    try std.testing.expect(readSettingsSnapshot(dir, "candidate-network", sys.uidSelf() +% 1, &buf) == null);
    try std.testing.expectEqual(@as(c_int, 0), std.c.chmod(path, 0o644));
    try std.testing.expect(readSettingsSnapshot(dir, "candidate-network", sys.uidSelf(), &buf) == null);
    try std.testing.expectEqual(@as(c_int, 0), std.c.chmod(path, 0o600));
    sys.remove(target);
    try std.testing.expectEqual(@as(c_int, 0), std.c.link(path, target));
    try std.testing.expect(readSettingsSnapshot(dir, "candidate-network", sys.uidSelf(), &buf) == null);
    sys.remove(target);
    const huge = [_]u8{'x'} ** (app.max_settings_file_bytes + 1);
    try sys.writePrivateFile(path, &huge);
    try std.testing.expect(readSettingsSnapshot(dir, "candidate-network", sys.uidSelf(), &buf) == null);
}
