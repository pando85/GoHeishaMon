//! Enrollment bundle: the physically supplied provisioning file.
//!
//! Schema v3 (W4). One flat text file, read-only from the M1 USB mount, bounded in size
//! and line count, no nesting, no recursion, no shell, no scripts:
//!
//!   ghm-bundle v=3
//!   intent=enrol | re-enrol | repair-network
//!                                optional, default enrol. re-enrol is the
//!                                credential-lost path and is destructive.
//!                                repair-network (v3) is the R08 path: it changes the
//!                                access path and nothing else, so it carries no
//!                                credential and destroys no owner material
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
//!   ip=<a.b.c.d>                 optional provisioning (v3): a static address on the
//!   netmask=<a.b.c.d>            wired lan. The combination is validated as a
//!   gateway=<a.b.c.d>            settings.Network record, so a bundle cannot describe
//!   dns=<a.b.c.d>                an address the settings engine would refuse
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
//! v1 bundle into a re-enrolment: it is refused, not reinterpreted. The same rule
//! applies down a level: a v2 file that carries a v3-only key, or
//! `intent=repair-network`, is a version lie and is refused rather than read by
//! the weaker schema.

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
    RepairNeedsNetwork,
    RepairCarriesCredential,
};

pub const Intent = enum {
    enrol,
    re_enrol,
    /// W4 (R08): a network repair. The whole point of the distinction is that this one is
    /// *not* a credential operation: it cannot change a password, a key or the recovery
    /// credential, so the class of accident where "the Wi-Fi died, so I plugged in the
    /// stick" also hands the device to someone else is closed at the schema level instead
    /// of by remembering to branch at each call site.
    repair_network,

    pub fn name(self: Intent) []const u8 {
        return switch (self) {
            .enrol => "enrol",
            .re_enrol => "re-enrol",
            .repair_network => "repair-network",
        };
    }

    /// Reaches the previous owner's material. Drives the confirmation and witness rules
    /// and the handout requirement.
    pub fn replacesOwner(self: Intent) bool {
        return self == .re_enrol;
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
    /// v3 static provisioning, on the wired lan. Kept as text (not parsed octets) because
    /// the record these belong to is settings.Network, which validates the combination;
    /// re-deriving a struct here would give two definitions of one address.
    net_ip: []const u8 = "",
    net_netmask: []const u8 = "",
    net_gateway: []const u8 = "",
    net_dns: []const u8 = "",
    mqtt_host: []const u8 = "",
    mqtt_port: u16 = 0,
    mqtt_topic: []const u8 = "",

    pub fn hasCredential(self: *const Bundle) bool {
        return self.admin_password.len > 0 or self.ssh_key_count > 0;
    }

    pub fn hasNetwork(self: *const Bundle) bool {
        return self.network_ssid.len > 0 or self.network_psk.len > 0;
    }

    pub fn hasAddress(self: *const Bundle) bool {
        return self.net_ip.len > 0 or self.net_netmask.len > 0 or
            self.net_gateway.len > 0 or self.net_dns.len > 0;
    }

    /// Anything this bundle would change on the network. A repair with nothing to change is
    /// refused: it would report success while doing nothing, which is the failure mode an
    /// operator in the field cannot distinguish from a device that is simply gone.
    pub fn hasNetworkWork(self: *const Bundle) bool {
        return self.hasNetwork() or self.hasAddress();
    }

    pub fn isRepair(self: *const Bundle) bool {
        return self.intent == .repair_network;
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
            if (v != app.bundle_schema and v != app.bundle_schema_previous and v != app.bundle_schema_legacy) return error.BadSchema;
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
        // Same rule one level up (W4): a v2 file has no v3 keys. The distinction is not
        // cosmetic — `intent=repair-network` and the static-address fields are the two
        // things a v2 reader would misinterpret, the first as a plain enrolment and the
        // second as an unknown key.
        if (b.schema < app.bundle_schema and !isPreV3Key(key)) return error.BadLine;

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
            } else if (std.mem.eql(u8, val, Intent.repair_network.name())) {
                // Refused below schema 3: an older reader would take this as a plain
                // `enrol`, which on an unowned device is harmless and on an owned one is
                // exactly the privilege this intent must not have.
                if (b.schema < app.bundle_schema) return error.BadLine;
                b.intent = .repair_network;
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
        } else if (std.mem.eql(u8, key, "ip")) {
            try takeAddress(&b.net_ip, val);
        } else if (std.mem.eql(u8, key, "netmask")) {
            try takeAddress(&b.net_netmask, val);
        } else if (std.mem.eql(u8, key, "gateway")) {
            try takeAddress(&b.net_gateway, val);
        } else if (std.mem.eql(u8, key, "dns")) {
            try takeAddress(&b.net_dns, val);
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
    if (b.isRepair()) {
        // R08: a network repair is defined by what it may not touch. Refusing the
        // credential material here — instead of accepting it and ignoring it, or leaving
        // each caller to branch on intent — is what makes "the USB repair preserves the
        // owner, their keys and their broker" a property of the format rather than a
        // property of one call site.
        if (b.hasCredential() or b.hasMqtt() or b.confirm_wipe) return error.RepairCarriesCredential;
        // A repair with nothing to repair reports success having done nothing, which in
        // the field is indistinguishable from a device that is simply not on the network.
        if (!b.hasNetworkWork()) return error.RepairNeedsNetwork;
        // Bound to this device, like the destructive intent. It does not need a second
        // acknowledgement: it destroys nothing, and the person holding the stick is already
        // standing at the device.
        if (b.device.len == 0) return error.DeviceRequired;
    } else if (!b.hasCredential()) return error.NoCredential;
    if (b.hasNetwork() and (b.network_ssid.len == 0 or b.network_psk.len == 0)) return error.NetworkInvalid;
    if (b.mqtt_port != 0 and b.mqtt_host.len == 0) return error.MqttInvalid;
    if (b.hasAddress()) try checkAddress(&b);
    if (b.intent == .re_enrol) {
        // The destructive intent has to be stated twice on purpose: once as the
        // intent, once as an explicit acknowledgement that credentials are erased.
        if (!b.confirm_wipe) return error.ConfirmationRequired;
        if (b.device.len == 0) return error.DeviceRequired;
    }
    return b;
}

/// One line per address field, and a literal this device can actually put on an interface.
fn takeAddress(dst: *[]const u8, val: []const u8) Error!void {
    if (dst.len != 0) return error.BadLine;
    const octets = sys.parseIpv4(val) orelse return error.NetworkInvalid;
    // Canonical form only. `192.168.9.020` parses here and means something else to the next
    // reader (a shell builtin, libc, an octal-confusing parser), and this value is written
    // into UCI: the address on the device has to be the address this parser understood.
    var probe: [16]u8 = undefined;
    const canon = sys.formatIpv4(&probe, octets) orelse return error.NetworkInvalid;
    if (!std.mem.eql(u8, canon, val)) return error.NetworkInvalid;
    dst.* = val;
}

/// The four address strings have to add up to a record the settings engine would accept on
/// its own: `protocol=static` needs a netmask with the address, the mask has to be
/// contiguous and no wider than /8, and a gateway outside the prefix makes the device
/// unreachable by design. Checking the combination at parse time — rather than when the
/// root script tries to apply it — is what lets an enrolment refuse before it has replaced
/// anybody's credential.
fn checkAddress(b: *const Bundle) Error!void {
    var n = settings.Network{};
    n.protocol = .static;
    n.protocol_set = true;
    try copyInto(&n.ip, &n.ip_len, b.net_ip);
    try copyInto(&n.netmask, &n.netmask_len, b.net_netmask);
    try copyInto(&n.gw, &n.gw_len, b.net_gateway);
    try copyInto(&n.dns, &n.dns_len, b.net_dns);
    try copyInto(&n.ssid, &n.ssid_len, b.network_ssid);
    try copyInto(&n.psk, &n.psk_len, b.network_psk);
    n.validate() catch return error.NetworkInvalid;
}

fn copyInto(dst: []u8, len: *usize, src: []const u8) Error!void {
    if (src.len > dst.len) return error.NetworkInvalid;
    @memcpy(dst[0..src.len], src);
    len.* = src.len;
}

/// Keys a schema 2 reader understands. Anything else in a v2 file is a version lie.
fn isPreV3Key(key: []const u8) bool {
    if (isV1Key(key)) return true;
    const v2 = [_][]const u8{
        "intent",
        "confirm_wipe",
        "network_ssid",
        "network_psk",
        "mqtt_host",
        "mqtt_port",
        "mqtt_topic_base",
    };
    for (v2) |k| {
        if (std.mem.eql(u8, k, key)) return true;
    }
    return false;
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
    // v4 does not exist yet: an unknown version is refused, never guessed at. v3 is the
    // current schema (W4), and v2 is still readable for the keys it knows.
    try std.testing.expectError(Error.BadSchema, parse(&store, "ghm-bundle v=4\nadmin_password=aaaaaaaaaaaaaaaa\n"));
    try std.testing.expectError(Error.BadSchema, parse(&store, "ghm-bundle v=0\nadmin_password=aaaaaaaaaaaaaaaa\n"));
    _ = try parse(&store, "ghm-bundle v=3\nadmin_password=aaaaaaaaaaaaaaaa\n");
    _ = try parse(&store, "ghm-bundle v=2\nadmin_password=aaaaaaaaaaaaaaaa\n");
    // A v3-only key in a v2 file is a version lie, refused rather than ignored.
    try std.testing.expectError(Error.BadLine, parse(&store, "ghm-bundle v=2\nadmin_password=aaaaaaaaaaaaaaaa\nip=192.168.9.20\n"));
    try std.testing.expectError(Error.BadLine, parse(&store, "ghm-bundle v=2\nintent=repair-network\ndevice=0123456789abcdef0123456789abcdef\nnetwork_ssid=HomeNetwork\nnetwork_psk=Passphrase-1234\n"));
    try std.testing.expectError(Error.BadLine, parse(&store, "ghm-bundle v=1\nadmin_password=aaaaaaaaaaaaaaaa\nnetmask=255.255.255.0\n"));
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

test "v3 adds the R08 repair intent and static provisioning" {
    var store: [8192]u8 = undefined;
    const repair =
        \\ghm-bundle v=3
        \\intent=repair-network
        \\device=0123456789abcdef0123456789abcdef
        \\network_ssid=OfficeGuest
        \\network_psk=Passphrase-1234
        \\ip=192.168.9.20
        \\netmask=255.255.255.0
        \\gateway=192.168.9.1
        \\dns=192.168.9.53
        \\
    ;
    const b = try parse(&store, repair);
    try std.testing.expect(b.isRepair());
    try std.testing.expect(b.hasAddress());
    try std.testing.expect(!b.hasCredential());
    try std.testing.expectEqualStrings("192.168.9.20", b.net_ip);
    try std.testing.expectEqualStrings("255.255.255.0", b.net_netmask);

    // A repair changes the access path only: it never carries, and never needs, the
    // owner's credential.
    const with_password =
        \\ghm-bundle v=3
        \\intent=repair-network
        \\device=0123456789abcdef0123456789abcdef
        \\network_ssid=OfficeGuest
        \\network_psk=Passphrase-1234
        \\admin_password=Correct-Horse-01
        \\
    ;
    try std.testing.expectError(Error.RepairCarriesCredential, parse(&store, with_password));
    const with_key =
        \\ghm-bundle v=3
        \\intent=repair-network
        \\device=0123456789abcdef0123456789abcdef
        \\network_ssid=OfficeGuest
        \\network_psk=Passphrase-1234
        \\ssh_key=ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI0f7vQKw1M2Z8yQvYQ0kY5wQKQ2kY5wQKQ2kY5wQKQ2k operator
        \\
    ;
    try std.testing.expectError(Error.RepairCarriesCredential, parse(&store, with_key));
    // MQTT and the destructive acknowledgement are owner/broker material too.
    try std.testing.expectError(Error.RepairCarriesCredential, parse(&store,
        "ghm-bundle v=3\nintent=repair-network\ndevice=0123456789abcdef0123456789abcdef\nnetwork_ssid=Office\nnetwork_psk=Passphrase-1234\nmqtt_host=192.168.1.9\n"));
    try std.testing.expectError(Error.RepairCarriesCredential, parse(&store,
        "ghm-bundle v=3\nintent=repair-network\nconfirm_wipe=yes\ndevice=0123456789abcdef0123456789abcdef\nnetwork_ssid=Office\nnetwork_psk=Passphrase-1234\n"));
    // Nothing to repair, and no way to know which device the stick was meant for.
    try std.testing.expectError(Error.RepairNeedsNetwork, parse(&store,
        "ghm-bundle v=3\nintent=repair-network\ndevice=0123456789abcdef0123456789abcdef\n"));
    try std.testing.expectError(Error.DeviceRequired, parse(&store,
        "ghm-bundle v=3\nintent=repair-network\nnetwork_ssid=Office\nnetwork_psk=Passphrase-1234\n"));
}

test "an address is validated as a record, not as four strings" {
    var store: [8192]u8 = undefined;
    const head = "ghm-bundle v=3\nadmin_password=Correct-Horse-01\n";
    // A netmask without an address, an address without a mask, a non-contiguous mask, a
    // gateway outside the prefix, and a non-address are all refused before anything is
    // written, because each one describes a device nobody could reach afterwards.
    const bad = [_][]const u8{
        head ++ "ip=192.168.9.20\n",
        head ++ "netmask=255.255.255.0\n",
        head ++ "ip=192.168.9.20\nnetmask=255.0.255.0\n",
        head ++ "ip=192.168.9.20\nnetmask=255.255.255.0\ngateway=10.8.0.1\n",
        head ++ "ip=192.168.9.20\nnetmask=255.255.255.0\ndns=not-an-address\n",
        head ++ "ip=192.168.09.20\nnetmask=255.255.255.0\n",
    };
    for (bad) |t| {
        try std.testing.expectError(Error.NetworkInvalid, parse(&store, t));
    }
    // One line per field: a file that states an address twice does not say which one it
    // meant, and the last line winning is exactly the ambiguity this format refuses.
    try std.testing.expectError(Error.BadLine, parse(&store,
        head ++ "ip=192.168.9.20\nnetmask=255.255.255.0\nip=192.168.9.21\n"));
    // A complete, consistent record parses.
    _ = try parse(&store, head ++ "ip=192.168.9.20\nnetmask=255.255.255.0\ngateway=192.168.9.1\ndns=192.168.9.53\n");
    // An address may stand alone with an ssid, and an ssid still needs its passphrase.
    _ = try parse(&store, head ++ "network_ssid=Office\nnetwork_psk=Passphrase-1234\nip=192.168.9.20\nnetmask=255.255.255.0\n");
    try std.testing.expectError(Error.NetworkInvalid, parse(&store, head ++ "network_ssid=Office\nip=192.168.9.20\nnetmask=255.255.255.0\n"));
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
    /// v3: the static addressing the bundle asked for, as text for settings.Network.
    net_ip: []const u8 = "",
    net_netmask: []const u8 = "",
    net_gateway: []const u8 = "",
    net_dns: []const u8 = "",
    mqtt_host: []const u8 = "",
    mqtt_port: u16 = 0,
    mqtt_topic: []const u8 = "",

    /// Whether the caller has anything to do on the network at all. A repair bundle is
    /// guaranteed by the parser to answer yes; an enrolment may legitimately carry no
    /// network fields and simply enrol credentials.
    pub fn hasNetworkWork(self: *const Result) bool {
        return self.network_ssid.len > 0 or self.network_psk.len > 0 or
            self.net_ip.len > 0 or self.net_netmask.len > 0 or
            self.net_gateway.len > 0 or self.net_dns.len > 0;
    }

    pub fn isRepair(self: *const Result) bool {
        return self.intent == .repair_network;
    }

    /// Whether the bundle says anything about the broker. A repair must not: R08 scopes the
    /// physically gated data-only path to the access network, and a bundle that could carry
    /// MQTT host or topic changes would be a second, undocumented way to move a device's
    /// telemetry destination without the owner confirming it.
    pub fn hasMqtt(self: *const Result) bool {
        return self.mqtt_host.len > 0 or self.mqtt_topic.len > 0 or self.mqtt_port != 0;
    }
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
    RepairNeedsNetwork,
    RepairCarriesCredential,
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
        error.RepairNeedsNetwork => error.RepairNeedsNetwork,
        error.RepairCarriesCredential => error.RepairCarriesCredential,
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
        .replaces_owner = b.intent.replacesOwner(),
        .network_ssid = b.network_ssid,
        .network_psk = b.network_psk,
        .net_ip = b.net_ip,
        .net_netmask = b.net_netmask,
        .net_gateway = b.net_gateway,
        .net_dns = b.net_dns,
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
        error.RepairNeedsNetwork => "bundle-repair-needs-network",
        error.RepairCarriesCredential => "bundle-repair-carries-credential",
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
    const note = std.fmt.bufPrint(dst[w..], "recovery-ap=Not available in this build: no gesture starts it, and it never starts on its own.\n", .{}) catch return error.NoSpace;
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
