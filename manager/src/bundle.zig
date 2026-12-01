//! Enrollment bundle: the physically supplied provisioning file.
//!
//! Schema v2 (M3). One flat text file, read-only from the M1 USB mount, bounded
//! in size and line count, no nesting, no recursion, no shell, no scripts:
//!
//!   ghm-bundle v=2
//!   intent=enrol | re-enrol      optional, default enrol. re-enrol is the
//!                                credential-lost path and is destructive
//!   confirm_wipe=yes             REQUIRED with intent=re-enrol: the operator has
//!                                to say out loud that the old credentials die
//!   device=<32 hex chars>        optional for enrol, REQUIRED for re-enrol (the
//!                                bundle is refused if the local identity differs,
//!                                and it must name a device to be burnable at all)
//!   hostname=<label>             optional  <=63 chars [A-Za-z0-9.-]
//!   admin_password=<secret>      one of admin_password / ssh_key required
//!   ssh_key=<algorithm base64 comment> optional, repeatable, <=16 keys
//!   network_ssid=<ssid>          optional provisioning, must come with a psk
//!   network_psk=<passphrase>
//!   mqtt_host=<address>          optional provisioning
//!   mqtt_port=<1-65535>
//!   mqtt_topic_base=<topic>
//!
//! Exactly one interpretation per line, unknown keys are a hard error: an
//! ignored line in a security-critical file is worse than a rejected bundle.
//! The password is never stored: it is converted to a PBKDF2 verifier at import
//! and overwritten out of the parse buffer.
//!
//! Versioning, as docs/device-management.md asks: v1 is still readable, but only
//! for a device with no credentials yet (`allow_legacy` below). A v1 bundle can
//! never replace an existing owner's credential, because the two fields that make
//! re-enrolment safe — an explicit destructive confirmation and a mandatory
//! device binding — do not exist in that version. There is no upgrade path for a
//! v1 bundle into a re-enrolment: it is refused, not reinterpreted.

const std = @import("std");
const app = @import("app.zig");
const ct = @import("ct.zig");
const kdf = @import("kdf.zig");
const settings = @import("settings.zig");
const entropy = @import("entropy.zig");
const sys = @import("sys.zig");

pub const Error = error{
    BadSchema,
    BadLine,
    TooLarge,
    NoCredential,
    DeviceMismatch,
    DeviceRequired,
    WeakCredential,
    TooManyKeys,
    KeyInvalid,
    HostnameInvalid,
    LegacyIntent,
    ConfirmationRequired,
    NetworkInvalid,
    MqttInvalid,
};

pub const Intent = enum {
    enrol,
    re_enrol,

    pub fn name(self: Intent) []const u8 {
        return switch (self) {
            .enrol => "enrol",
            .re_enrol => "re-enrol",
        };
    }
};

pub const Bundle = struct {
    schema: u32 = 0,
    intent: Intent = .enrol,
    confirm_wipe: bool = false,
    device: []const u8 = "",
    hostname: []const u8 = "",
    admin_password: []const u8 = "",
    ssh_keys: [app.max_authkeys][]const u8 = [_][]const u8{""} ** app.max_authkeys,
    ssh_key_count: usize = 0,
    /// Optional first-boot provisioning. Validated here, applied by the caller
    /// through the same transaction engine the web UI uses.
    network_ssid: []const u8 = "",
    network_psk: []const u8 = "",
    mqtt_host: []const u8 = "",
    mqtt_port: u16 = 0,
    mqtt_topic: []const u8 = "",

    pub fn hasCredential(self: *const Bundle) bool {
        return self.admin_password.len > 0 or self.ssh_key_count > 0;
    }

    pub fn hasNetwork(self: *const Bundle) bool {
        return self.network_ssid.len > 0 or self.network_psk.len > 0;
    }

    pub fn hasMqtt(self: *const Bundle) bool {
        return self.mqtt_host.len > 0 or self.mqtt_topic.len > 0 or self.mqtt_port != 0;
    }
};

/// Parse in place; `store` must outlive the returned Bundle.
pub fn parse(store: []u8, text: []const u8) Error!Bundle {
    if (text.len > app.max_bundle_file_bytes) return error.TooLarge;
    const owned = sys.own(store, text);

    var b = Bundle{};
    var lines = std.mem.splitScalar(u8, owned, '\n');
    var index: usize = 0;
    var header_seen = false;
    while (lines.next()) |raw| : (index += 1) {
        if (index >= app.max_bundle_lines) return error.TooLarge;
        const line = std.mem.trim(u8, raw, "\r");
        if (line.len == 0) continue;
        if (line[0] == '#') continue; // comment

        if (!header_seen) {
            if (!std.mem.startsWith(u8, line, "ghm-bundle v=")) return error.BadSchema;
            const v = ct.parseU64Strict(line["ghm-bundle v=".len..], 255) orelse return error.BadSchema;
            if (v != app.bundle_schema and v != app.bundle_schema_legacy) return error.BadSchema;
            b.schema = @intCast(v);
            header_seen = true;
            continue;
        }

        const eq = std.mem.indexOfScalar(u8, line, '=') orelse return error.BadLine;
        const key = line[0..eq];
        const val = line[eq + 1 ..];
        if (val.len == 0) return error.BadLine;
        for (val) |ch| {
            if (ch < 0x20 or ch == 0x7f) return error.BadLine;
        }
        // A v1 bundle has no v2 keys. Accepting them and ignoring them would be
        // the exact failure mode this format refuses, so a v1 file that carries
        // one is a version lie: refuse it.
        if (b.schema == app.bundle_schema_legacy and !isV1Key(key)) return error.BadLine;

        if (std.mem.eql(u8, key, "device")) {
            if (val.len != app.device_id_hex_len) return error.BadLine;
            var probe: [app.device_id_hex_len / 2]u8 = undefined;
            _ = ct.hexDecode(&probe, val) catch return error.BadLine;
            b.device = val;
        } else if (std.mem.eql(u8, key, "intent")) {
            if (std.mem.eql(u8, val, Intent.enrol.name())) {
                b.intent = .enrol;
            } else if (std.mem.eql(u8, val, Intent.re_enrol.name())) {
                b.intent = .re_enrol;
            } else return error.BadLine;
        } else if (std.mem.eql(u8, key, "confirm_wipe")) {
            b.confirm_wipe = std.mem.eql(u8, val, "yes");
            if (!b.confirm_wipe and !std.mem.eql(u8, val, "no")) return error.BadLine;
        } else if (std.mem.eql(u8, key, "hostname")) {
            if (val.len > 63) return error.HostnameInvalid;
            for (val) |ch| {
                if (!(std.ascii.isAlphanumeric(ch) or ch == '-' or ch == '.')) return error.HostnameInvalid;
            }
            if (val[0] == '-' or val[0] == '.' or val[val.len - 1] == '-') return error.HostnameInvalid;
            b.hostname = val;
        } else if (std.mem.eql(u8, key, "admin_password")) {
            if (b.admin_password.len != 0) return error.BadLine;
            if (val.len > app.max_password_bytes) return error.TooLarge;
            b.admin_password = val;
        } else if (std.mem.eql(u8, key, "ssh_key")) {
            if (b.ssh_key_count >= app.max_authkeys) return error.TooManyKeys;
            if (val.len > app.max_authkey_line) return error.TooLarge;
            try checkSshKey(val);
            b.ssh_keys[b.ssh_key_count] = val;
            b.ssh_key_count += 1;
        } else if (std.mem.eql(u8, key, "network_ssid")) {
            if (!settings.validSsid(val)) return error.NetworkInvalid;
            b.network_ssid = val;
        } else if (std.mem.eql(u8, key, "network_psk")) {
            if (!settings.validPsk(val)) return error.NetworkInvalid;
            b.network_psk = val;
        } else if (std.mem.eql(u8, key, "mqtt_host")) {
            if (!settings.validMqttHost(val)) return error.MqttInvalid;
            b.mqtt_host = val;
        } else if (std.mem.eql(u8, key, "mqtt_port")) {
            b.mqtt_port = ct.parseU16Strict(val) orelse return error.MqttInvalid;
            if (b.mqtt_port == 0) return error.MqttInvalid;
        } else if (std.mem.eql(u8, key, "mqtt_topic_base")) {
            if (!settings.validTopic(val)) return error.MqttInvalid;
            b.mqtt_topic = val;
        } else {
            return error.BadLine; // unknown key: refuse, never ignore
        }
    }

    if (!header_seen) return error.BadSchema;
    if (!b.hasCredential()) return error.NoCredential;
    if (b.hasNetwork() and (b.network_ssid.len == 0 or b.network_psk.len == 0)) return error.NetworkInvalid;
    if (b.mqtt_port != 0 and b.mqtt_host.len == 0) return error.MqttInvalid;
    if (b.intent == .re_enrol) {
        // The destructive intent has to be stated twice on purpose: once as the
        // intent, once as an explicit acknowledgement that credentials are erased.
        if (!b.confirm_wipe) return error.ConfirmationRequired;
        if (b.device.len == 0) return error.DeviceRequired;
    }
    return b;
}

fn isV1Key(key: []const u8) bool {
    const v1 = [_][]const u8{ "device", "hostname", "admin_password", "ssh_key" };
    for (v1) |k| {
        if (std.mem.eql(u8, k, key)) return true;
    }
    return false;
}

/// Device binding: a bundle that names a device must match the local identity.
pub fn checkDeviceBinding(b: *const Bundle, device_id: []const u8) Error!void {
    if (b.device.len == 0) return;
    const local = std.mem.trim(u8, device_id, " \r\n");
    if (!std.ascii.eqlIgnoreCase(local, b.device)) return error.DeviceMismatch;
}

pub fn checkSshKey(line: []const u8) Error!void {
    if (line.len == 0 or line.len > app.max_authkey_line) return error.KeyInvalid;
    if (line[0] == '-' or line[0] == '#') return error.KeyInvalid; // no authorized_keys options in M2
    // <algorithm> <base64> [comment]
    const sp1 = std.mem.indexOfScalar(u8, line, ' ') orelse return error.KeyInvalid;
    const alg = line[0..sp1];
    const allowed = [_][]const u8{
        "ssh-ed25519",
        "ssh-rsa",
        "rsa-sha2-256",
        "rsa-sha2-512",
        "ecdsa-sha2-nistp256",
        "ecdsa-sha2-nistp384",
        "ecdsa-sha2-nistp521",
        "sk-ssh-ed25519@openssh.com",
        "sk-ecdsa-sha2-nistp256@openssh.com",
    };
    var ok_alg = false;
    for (allowed) |a| {
        if (std.mem.eql(u8, alg, a)) ok_alg = true;
    }
    if (!ok_alg) return error.KeyInvalid;

    const rest = line[sp1 + 1 ..];
    const sp2 = std.mem.indexOfScalar(u8, rest, ' ') orelse rest.len;
    const body = rest[0..sp2];
    if (body.len < 16) return error.KeyInvalid;
    for (body) |ch| {
        if (!(std.ascii.isAlphanumeric(ch) or ch == '+' or ch == '/' or ch == '=')) return error.KeyInvalid;
    }
    // A real key is at least a couple of hundred base64 characters; anything
    // shorter is a typo or a test string, not a key we will trust.
    if (alg.len >= 4 and std.mem.eql(u8, alg[0..4], "ssh-") and body.len < 60) return error.KeyInvalid;
}

/// Serialize the accepted keys to the canonical authorized_keys content.
pub fn authorizedKeysFile(dst: []u8, b: *const Bundle) Error![]const u8 {
    var w: usize = 0;
    for (b.ssh_keys[0..b.ssh_key_count]) |k| {
        if (w + k.len + 1 > dst.len) return error.TooLarge;
        @memcpy(dst[w .. w + k.len], k);
        w += k.len;
        dst[w] = '\n';
        w += 1;
    }
    return dst[0..w];
}

test "valid bundle" {
    var store: [4096]u8 = undefined;
    const text =
        \\ghm-bundle v=1
        \\device=0123456789abcdef0123456789abcdef
        \\hostname=gh-01
        \\admin_password=Correct-Horse-01
        \\ssh_key=ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleExampleExampleExampleExampleKey admin@laptop
        \\
    ;
    const b = try parse(&store, text);
    try std.testing.expectEqual(@as(u32, 1), b.schema);
    try std.testing.expectEqualStrings("gh-01", b.hostname);
    try std.testing.expectEqual(@as(usize, 1), b.ssh_key_count);
    try std.testing.expect(b.hasCredential());
}

test "bundle without any credential is refused" {
    var store: [4096]u8 = undefined;
    try std.testing.expectError(Error.NoCredential, parse(&store, "ghm-bundle v=1\nhostname=gh-01\n"));
}

test "bundle schema is strict" {
    var store: [8192]u8 = undefined;
    try std.testing.expectError(Error.BadSchema, parse(&store, ""));
    // v3 does not exist yet: an unknown version is refused, never guessed at.
    try std.testing.expectError(Error.BadSchema, parse(&store, "ghm-bundle v=3\nadmin_password=aaaaaaaaaaaaaaaa\n"));
    try std.testing.expectError(Error.BadSchema, parse(&store, "admin_password=aaaaaaaaaaaaaaaa\n"));
    try std.testing.expectError(Error.BadLine, parse(&store, "ghm-bundle v=1\ngovernor=rm -rf /\n"));
    try std.testing.expectError(Error.BadLine, parse(&store, "ghm-bundle v=1\nadmin_password\n"));
    try std.testing.expectError(Error.BadLine, parse(&store, "ghm-bundle v=1\nadmin_password=with\rcr\n"));
    try std.testing.expectError(Error.TooLarge, parse(&store, "ghm-bundle v=1\nadmin_password=" ++ ("a" ** 200) ++ "\n"));
}

test "v2 bundles carry intent, binding and provisioning" {
    var store: [8192]u8 = undefined;
    const text =
        \\ghm-bundle v=2
        \\intent=re-enrol
        \\confirm_wipe=yes
        \\device=0123456789abcdef0123456789abcdef
        \\hostname=gh-01
        \\admin_password=Correct-Horse-01
        \\network_ssid=HomeNetwork
        \\network_psk=Passphrase-1234
        \\mqtt_host=192.168.1.9
        \\mqtt_port=8883
        \\mqtt_topic_base=panasonic_heat_pump/main
        \\
    ;
    const b = try parse(&store, text);
    try std.testing.expectEqual(@as(u32, 2), b.schema);
    try std.testing.expect(b.intent == .re_enrol);
    try std.testing.expect(b.confirm_wipe);
    try std.testing.expect(b.hasNetwork());
    try std.testing.expect(b.hasMqtt());
    try std.testing.expectEqual(@as(u16, 8883), b.mqtt_port);
}

test "re-enrolment must be confirmed and device-bound" {
    var store: [8192]u8 = undefined;
    // Intent without the destructive acknowledgement.
    try std.testing.expectError(Error.ConfirmationRequired, parse(
        &store,
        "ghm-bundle v=2\nintent=re-enrol\nadmin_password=Correct-Horse-01\n",
    ));
    // Acknowledgement without a device binding: an unbound bundle could be
    // written on one device and used to wipe another.
    try std.testing.expectError(Error.DeviceRequired, parse(
        &store,
        "ghm-bundle v=2\nintent=re-enrol\nconfirm_wipe=yes\nadmin_password=Correct-Horse-01\n",
    ));
    // confirm_wipe accepts exactly yes or no. "true" is a format error, not a
    // confirmation: the parser never interprets a value it was not given.
    try std.testing.expectError(Error.BadLine, parse(
        &store,
        "ghm-bundle v=2\nintent=re-enrol\nconfirm_wipe=true\ndevice=0123456789abcdef0123456789abcdef\nadmin_password=Correct-Horse-01\n",
    ));
    // confirm_wipe=no is a well-formed refusal to confirm: still no permission.
    try std.testing.expectError(Error.ConfirmationRequired, parse(
        &store,
        "ghm-bundle v=2\nintent=re-enrol\nconfirm_wipe=no\ndevice=0123456789abcdef0123456789abcdef\nadmin_password=Correct-Horse-01\n",
    ));
}

test "a v1 bundle can never replace an existing owner" {
    if (!entropy.isReady()) return;
    var store: [8192]u8 = undefined;
    const v1 = "ghm-bundle v=1\nhostname=gh-01\nadmin_password=Correct-Horse-01\n";
    // First enrolment: the legacy shape is accepted, so an already-printed stick
    // still works.
    const r = try import(&store, v1, "", 1000, true);
    try std.testing.expect(r.intent == .enrol);
    try std.testing.expect(!r.replaces_owner);

    var store2: [8192]u8 = undefined;
    try std.testing.expectError(Error.LegacyIntent, import(&store2, v1, "", 1000, false));

    // v2 keys in a v1 file are a version lie, not a v2 bundle.
    var store3: [8192]u8 = undefined;
    try std.testing.expectError(ImportErr.BadBundle, import(
        &store3,
        "ghm-bundle v=1\nintent=re-enrol\nadmin_password=Correct-Horse-01\n",
        "",
        1000,
        true,
    ));
}

test "provisioning fields are validated, not stored as typed" {
    var store: [8192]u8 = undefined;
    // An ssid with no passphrase: never an open network, even from USB.
    try std.testing.expectError(Error.NetworkInvalid, parse(
        &store,
        "ghm-bundle v=2\nhostname=gh-01\nadmin_password=Correct-Horse-01\nnetwork_ssid=HomeNetwork\n",
    ));
    try std.testing.expectError(Error.NetworkInvalid, parse(
        &store,
        "ghm-bundle v=2\nhostname=gh-01\nadmin_password=Correct-Horse-01\nnetwork_psk=Passphrase-1234\n",
    ));
    try std.testing.expectError(Error.NetworkInvalid, parse(
        &store,
        "ghm-bundle v=2\nhostname=gh-01\nadmin_password=Correct-Horse-01\nnetwork_ssid=\"quoted\"\nnetwork_psk=Passphrase-1234\n",
    ));
    try std.testing.expectError(Error.MqttInvalid, parse(
        &store,
        "ghm-bundle v=2\nhostname=gh-01\nadmin_password=Correct-Horse-01\nmqtt_port=8883\n",
    ));
    try std.testing.expectError(Error.MqttInvalid, parse(
        &store,
        "ghm-bundle v=2\nhostname=gh-01\nadmin_password=Correct-Horse-01\nmqtt_host=broker;rm -rf/\n",
    ));
}

test "the recovery export names the device and the credential" {
    var dst: [1024]u8 = undefined;
    const text = try renderRecoveryExport(&dst, .{
        .device_id = "0123456789abcdef0123456789abcdef",
        .credential = "ABCD2345EFGHJKLMNPQRSTVWXYZ23456789ABCD",
        .fingerprint = "a1b2c3d4e5f6",
        .intent = .re_enrol,
        .hostname = "gh-01",
    });
    try std.testing.expect(std.mem.indexOf(u8, text, "ghm-recovery v=1") != null);
    try std.testing.expect(std.mem.indexOf(u8, text, "intent=re-enrol") != null);
    try std.testing.expect(std.mem.indexOf(u8, text, "recovery-credential=ABCD2345") != null);
    try std.testing.expect(std.mem.indexOf(u8, text, "recovery-ssid=GHM-RECOVERY-gh-01") != null);
    // The credential line is the value itself: a prefixed form would put a known
    // string in front of the secret the operator has to type onto a phone.
    try std.testing.expect(std.mem.indexOf(u8, text, "recovery-credential=GHM-RECOVERY-") == null);
    try std.testing.expect(std.mem.indexOf(u8, text, "recovery-label=gh-01") != null);

    // A buffer that cannot hold the whole file produces an error, not a truncated
    // credential the operator would later find unusable.
    var small: [64]u8 = undefined;
    try std.testing.expectError(error.NoSpace, renderRecoveryExport(&small, .{
        .device_id = "0123456789abcdef0123456789abcdef",
        .credential = "ABCD2345EFGHJKLMNPQRSTVWXYZ23456789ABCD",
        .fingerprint = "a1b2c3d4e5f6",
        .intent = .enrol,
        .hostname = "gh-01",
    }));
}

test "oversize bundle and line count are refused" {
    var store: [app.max_bundle_file_bytes + 64]u8 = undefined;
    var big: [app.max_bundle_file_bytes + 16]u8 = undefined;
    @memset(&big, 'a');
    try std.testing.expectError(Error.TooLarge, parse(&store, big[0..]));

    // More lines than the cap, each one short enough to pass every other bound.
    var many: [16384]u8 = undefined;
    const header = "ghm-bundle v=1\nadmin_password=aaaaaaaaaaaaaaaa\n";
    @memcpy(many[0..header.len], header);
    var n: usize = header.len;
    var i: usize = 0;
    while (i < app.max_bundle_lines + 8) : (i += 1) {
        const l = std.fmt.bufPrint(many[n..], "#c{d}\n", .{i}) catch break;
        n += l.len;
    }
    try std.testing.expectError(Error.TooLarge, parse(&store, many[0..n]));
}

test "ssh key validation" {
    try checkSshKey("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleExampleExampleExampleExampleKey a@b");
    try std.testing.expectError(Error.KeyInvalid, checkSshKey("command=\"sh\" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleExampleExampleExampleKey"));
    try std.testing.expectError(Error.KeyInvalid, checkSshKey("ssh-ed25519 notbase64!!!"));
    try std.testing.expectError(Error.KeyInvalid, checkSshKey("ssh-dss AAAAB3NzaC1yc2EAAAADAQABAAABExampleExampleExample"));
    try std.testing.expectError(Error.KeyInvalid, checkSshKey("ssh-ed25519 short"));
    try std.testing.expectError(Error.KeyInvalid, checkSshKey("no-spaces-here"));

    var dst: [512]u8 = undefined;
    var b = Bundle{ .admin_password = "x" };
    b.ssh_keys[0] = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleExampleExampleExampleExampleKey";
    b.ssh_key_count = 1;
    const out = try authorizedKeysFile(&dst, &b);
    try std.testing.expect(std.mem.endsWith(u8, out, "Key\n"));
}

/// Full import of a bundle into credential material. Nothing is written here:
/// the caller (runtime) persists the verifier and the key list atomically.
pub const Result = struct {
    verifier: ?kdf.Verifier = null,
    hostname: []const u8 = "",
    ssh_keys: [app.max_authkeys][]const u8 = [_][]const u8{""} ** app.max_authkeys,
    ssh_key_count: usize = 0,
    device_id: []const u8 = "",
    iters: u32 = 0,
    has_password: bool = false,
    intent: Intent = .enrol,
    /// Destructive import: the caller must clear sessions, the old key file, the
    /// stored network and MQTT secrets and the recovery credential along with it.
    replaces_owner: bool = false,
    /// These slices point into the caller's parse `store`, exactly like hostname
    /// and the key lines do. The caller writes them into the candidate file and
    /// then zeroes them there: wiping them here would destroy the returned value.
    network_ssid: []const u8 = "",
    network_psk: []const u8 = "",
    mqtt_host: []const u8 = "",
    mqtt_port: u16 = 0,
    mqtt_topic: []const u8 = "",
};

pub const ImportErr = error{
    BadBundle,
    TooLarge,
    NoCredential,
    DeviceMismatch,
    DeviceRequired,
    WeakCredential,
    KeyInvalid,
    HostnameInvalid,
    LegacyIntent,
    ConfirmationRequired,
    NetworkInvalid,
    MqttInvalid,
    NoEntropy,
    KdfFailed,
    BadParams,
};

/// `allow_legacy` is true only when the device has no credentials yet. A v1
/// bundle is never a way to overwrite a live owner.
pub fn import(store: []u8, text: []const u8, device_id: []const u8, iters: u32, allow_legacy: bool) ImportErr!Result {
    const b = parse(store, text) catch |e| return switch (e) {
        error.BadSchema, error.BadLine => error.BadBundle,
        error.TooLarge => error.TooLarge,
        error.NoCredential => error.NoCredential,
        error.WeakCredential => error.WeakCredential,
        error.TooManyKeys => error.KeyInvalid,
        error.KeyInvalid => error.KeyInvalid,
        error.HostnameInvalid => error.HostnameInvalid,
        error.DeviceMismatch => error.DeviceMismatch,
        error.DeviceRequired => error.DeviceRequired,
        error.ConfirmationRequired => error.ConfirmationRequired,
        error.NetworkInvalid => error.NetworkInvalid,
        error.MqttInvalid => error.MqttInvalid,
        error.LegacyIntent => error.LegacyIntent,
    };
    if (b.schema == app.bundle_schema_legacy and !allow_legacy) return error.LegacyIntent;
    if (device_id.len > 0) checkDeviceBinding(&b, device_id) catch return error.DeviceMismatch;

    var r = Result{
        // null, not undefined: a key-only bundle has no verifier at all, and a
        // placeholder would be persisted as if it were a real credential.
        .verifier = null,
        .hostname = b.hostname,
        .device_id = std.mem.trim(u8, device_id, " \r\n"),
        .iters = iters,
        .intent = b.intent,
        .replaces_owner = b.intent == .re_enrol,
        .network_ssid = b.network_ssid,
        .network_psk = b.network_psk,
        .mqtt_host = b.mqtt_host,
        .mqtt_port = b.mqtt_port,
        .mqtt_topic = b.mqtt_topic,
    };
    for (b.ssh_keys[0..b.ssh_key_count], 0..) |k, i| {
        r.ssh_keys[i] = k;
        r.ssh_key_count += 1;
    }
    if (b.admin_password.len > 0) {
        var forbidden: [1][]const u8 = .{r.device_id};
        r.verifier = kdf.create(b.admin_password, &forbidden, iters) catch |e| switch (e) {
            error.WeakPassword => return error.WeakCredential,
            error.NoEntropy => return error.NoEntropy,
            else => return error.KdfFailed,
        };
        r.has_password = true;
        // Wipe the plaintext from the parse buffer as soon as it is converted.
        ct.zeroBytes(@constCast(b.admin_password));
    }
    // Key-only enrollment leaves verifier == null: password login is refused by
    // the runtime instead of being compared against a placeholder value.
    return r;
}

/// Fixed, non-secret reason strings for the enrollment summary.
pub fn reasonOf(e: anyerror) []const u8 {
    return switch (e) {
        error.BadBundle => "bundle-schema-invalid",
        error.TooLarge => "bundle-too-large",
        error.NoCredential => "bundle-has-no-credential",
        error.DeviceMismatch => "bundle-device-mismatch",
        error.DeviceRequired => "bundle-missing-device-binding",
        error.WeakCredential => "credential-too-weak",
        error.KeyInvalid => "ssh-key-invalid",
        error.HostnameInvalid => "hostname-invalid",
        error.LegacyIntent => "bundle-schema-legacy-not-allowed",
        error.ConfirmationRequired => "bundle-missing-destructive-confirmation",
        error.NetworkInvalid => "bundle-network-invalid",
        error.MqttInvalid => "bundle-mqtt-invalid",
        error.NoEntropy => "entropy-unavailable",
        error.KdfFailed => "kdf-failed",
        error.BadParams => "bundle-params-invalid",
        else => "bundle-error",
    };
}

/// The file the manager writes back to the physically supplied media after a
/// successful enrolment or re-enrolment: the freshly generated recovery
/// credential, which exists nowhere else the operator can read remotely.
///
/// Rendered from a caller-owned buffer and returned as text so the caller can
/// write it with its own bounds; nothing here is parsed again afterwards.
pub const Export = struct {
    device_id: []const u8,
    credential: []const u8,
    fingerprint: []const u8,
    intent: Intent,
    hostname: []const u8,
};

pub fn renderRecoveryExport(dst: []u8, e: Export) ![]const u8 {
    var w: usize = 0;
    const lines = [_][]const u8{
        "ghm-recovery v=1",
        "read-first=This file is the only copy of the device recovery credential.",
        "store=Delete it after saving somewhere offline.",
    };
    for (lines) |l| {
        if (w + l.len + 1 > dst.len) return error.NoSpace;
        @memcpy(dst[w .. w + l.len], l);
        w += l.len;
        dst[w] = '\n';
        w += 1;
    }
    const device = std.fmt.bufPrint(dst[w..], "device={s}\n", .{e.device_id}) catch return error.NoSpace;
    w += device.len;
    const host = std.fmt.bufPrint(dst[w..], "hostname={s}\n", .{if (e.hostname.len > 0) e.hostname else "unset"}) catch return error.NoSpace;
    w += host.len;
    const intent = std.fmt.bufPrint(dst[w..], "intent={s}\n", .{e.intent.name()}) catch return error.NoSpace;
    w += intent.len;
    const fp = std.fmt.bufPrint(dst[w..], "credential-sha256-12={s}\n", .{e.fingerprint}) catch return error.NoSpace;
    w += fp.len;
    const ap = std.fmt.bufPrint(dst[w..], "recovery-ssid=GHM-RECOVERY-{s}\n", .{if (e.hostname.len > 0) e.hostname else "device"}) catch return error.NoSpace;
    w += ap.len;
    const label = std.fmt.bufPrint(dst[w..], "recovery-label={s}\n", .{if (e.hostname.len > 0) e.hostname else "device"}) catch return error.NoSpace;
    w += label.len;
    // The passphrase is the credential itself, not "GHM-RECOVERY-<credential>":
    // docs/recovery-access.md forbids credentials in the SSID, and deriving the
    // passphrase from a public string would leak 40 characters of it to anyone who
    // can scan for networks.
    const cred = std.fmt.bufPrint(dst[w..], "recovery-credential={s}\n", .{e.credential}) catch return error.NoSpace;
    w += cred.len;
    const note = std.fmt.bufPrint(dst[w..], "recovery-ap=Hold WPS for 5 seconds to open it for 10 minutes; it never starts on its own.\n", .{}) catch return error.NoSpace;
    w += note.len;
    return dst[0..w];
}

test "device binding" {
    var b = Bundle{ .admin_password = "x", .device = "0123456789abcdef0123456789abcdef" };
    try checkDeviceBinding(&b, "0123456789abcdef0123456789abcdef\n");
    try std.testing.expectError(Error.DeviceMismatch, checkDeviceBinding(&b, "ffffffffffffffffffffffffffffffff"));
    b.device = "";
    try checkDeviceBinding(&b, "anything");
}

test "import derives a verifier and wipes the secret" {
    if (!entropy.isReady()) return; // needs the DRBG for the KDF salt
    var store: [4096]u8 = undefined;
    const text = "ghm-bundle v=1\nhostname=gh-01\nadmin_password=Correct-Horse-01\n";
    const r = try import(&store, text, "", 1000, true);
    try std.testing.expect(r.has_password);
    try std.testing.expectEqualStrings("gh-01", r.hostname);
    try std.testing.expect(std.mem.indexOf(u8, store[0..text.len], "Correct-Horse-01") == null);
}

test "import reasons are fixed strings" {
    try std.testing.expectEqualStrings("bundle-schema-invalid", reasonOf(error.BadBundle));
    try std.testing.expectEqualStrings("bundle-error", reasonOf(error.OutOfMemory));
}

test "key-only import has no verifier to persist" {
    if (!entropy.isReady()) return; // needs the DRBG for the KDF salt
    var store: [4096]u8 = undefined;
    const text = "ghm-bundle v=1\nhostname=gh-01\nssh_key=ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleExampleExampleExampleExampleKey a@b\n";
    const r = try import(&store, text, "", 1000, true);
    // The distinction matters: an unset-but-defined verifier is serialised as a
    // credential, so password login would compare against uninitialised bytes.
    try std.testing.expect(!r.has_password);
    try std.testing.expectEqual(@as(?kdf.Verifier, null), r.verifier);
    try std.testing.expectEqual(@as(usize, 1), r.ssh_key_count);
}
