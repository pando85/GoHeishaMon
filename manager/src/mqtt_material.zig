//! Internal bridge: copy one bounded PEM from the manager-owned inbox to a
//! descriptor already opened by the settings helper in its root-owned staging
//! directory. The caller chooses only a fixed MQTT material name, never a path.
const std = @import("std");
const app = @import("app.zig");
const ct = @import("ct.zig");
const sys = @import("sys.zig");

extern fn ghm_open_private_mqtt_pem(dir: [*:0]const u8, name: [*:0]const u8, owner: u32) c_int;

pub fn copyToStdout(kind: []const u8) bool {
    if (sys.uidSelf() != 0) return false;
    const name: [:0]const u8 = if (std.mem.eql(u8, kind, "ca")) app.upload_ca_file_name else if
        (std.mem.eql(u8, kind, "client_cert")) app.upload_cert_file_name else if
        (std.mem.eql(u8, kind, "client_key")) app.upload_key_file_name else return false;
    const fd = ghm_open_private_mqtt_pem(app.default_state_dir, name, 423);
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
