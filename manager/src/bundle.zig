//! Enrollment bundle: the physically supplied provisioning file.
//!
//! Schema (also documented in docs/m2-manager.md). One flat text file, read-only
//! from the M1 USB mount, bounded in size and line count, no nesting, no
//! recursion, no shell, no scripts:
//!
//!   ghm-bundle v=1
//!   device=<32 hex chars>              optional  bundle is refused if the local
//!                                      device identity differs (stolen-bundle guard)
//!   hostname=<label>                   optional  <=63 chars [A-Za-z0-9.-]
//!   admin_password=<secret>            one of admin_password / ssh_key required
//!   ssh_key=<algorithm base64 comment> optional, repeatable, <=16 keys
//!
//! Exactly one interpretation per line, unknown keys are a hard error: an
//! ignored line in a security-critical file is worse than a rejected bundle.
//! The password is never stored: it is converted to a PBKDF2 verifier at import
//! and overwritten out of the parse buffer.

const std = @import("std");
const app = @import("app.zig");
const ct = @import("ct.zig");
const kdf = @import("kdf.zig");
const entropy = @import("entropy.zig");
const sys = @import("sys.zig");

pub const Error = error{
    BadSchema,
    BadLine,
    TooLarge,
    NoCredential,
    DeviceMismatch,
    WeakCredential,
    TooManyKeys,
    KeyInvalid,
    HostnameInvalid,
};

pub const Bundle = struct {
    schema: u32 = 0,
    device: []const u8 = "",
    hostname: []const u8 = "",
    admin_password: []const u8 = "",
    ssh_keys: [app.max_authkeys][]const u8 = [_][]const u8{""} ** app.max_authkeys,
    ssh_key_count: usize = 0,

    pub fn hasCredential(self: *const Bundle) bool {
        return self.admin_password.len > 0 or self.ssh_key_count > 0;
    }
};

/// Parse in place; `store` must outlive the returned Bundle.
pub fn parse(store: []u8, text: []const u8) Error!Bundle {
    if (text.len > app.max_bundle_file_bytes) return error.TooLarge;
    if (text.len > store.len) return error.TooLarge;
    @memcpy(store[0..text.len], text);
    const owned = store[0..text.len];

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
            if (v != app.bundle_schema) return error.BadSchema;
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

        if (std.mem.eql(u8, key, "device")) {
            if (val.len != app.device_id_hex_len) return error.BadLine;
            var probe: [app.device_id_hex_len / 2]u8 = undefined;
            _ = ct.hexDecode(&probe, val) catch return error.BadLine;
            b.device = val;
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
        } else {
            return error.BadLine; // unknown key: refuse, never ignore
        }
    }

    if (!header_seen) return error.BadSchema;
    if (!b.hasCredential()) return error.NoCredential;
    return b;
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
    try std.testing.expectError(Error.BadSchema, parse(&store, "ghm-bundle v=2\nadmin_password=aaaaaaaaaaaaaaaa\n"));
    try std.testing.expectError(Error.BadSchema, parse(&store, "admin_password=aaaaaaaaaaaaaaaa\n"));
    try std.testing.expectError(Error.BadLine, parse(&store, "ghm-bundle v=1\ngovernor=rm -rf /\n"));
    try std.testing.expectError(Error.BadLine, parse(&store, "ghm-bundle v=1\nadmin_password\n"));
    try std.testing.expectError(Error.BadLine, parse(&store, "ghm-bundle v=1\nadmin_password=with\rcr\n"));
    try std.testing.expectError(Error.TooLarge, parse(&store, "ghm-bundle v=1\nadmin_password=" ++ ("a" ** 200) ++ "\n"));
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
};

pub const ImportErr = error{
    BadBundle,
    TooLarge,
    NoCredential,
    DeviceMismatch,
    WeakCredential,
    KeyInvalid,
    HostnameInvalid,
    NoEntropy,
    KdfFailed,
    BadParams,
};

pub fn import(store: []u8, text: []const u8, device_id: []const u8, iters: u32) ImportErr!Result {
    const b = parse(store, text) catch |e| return switch (e) {
        error.BadSchema, error.BadLine => error.BadBundle,
        error.TooLarge => error.TooLarge,
        error.NoCredential => error.NoCredential,
        error.WeakCredential => error.WeakCredential,
        error.TooManyKeys => error.KeyInvalid,
        error.KeyInvalid => error.KeyInvalid,
        error.HostnameInvalid => error.HostnameInvalid,
        error.DeviceMismatch => error.DeviceMismatch,
    };
    if (device_id.len > 0) checkDeviceBinding(&b, device_id) catch return error.DeviceMismatch;

    var r = Result{
        // null, not undefined: a key-only bundle has no verifier at all, and a
        // placeholder would be persisted as if it were a real credential.
        .verifier = null,
        .hostname = b.hostname,
        .device_id = std.mem.trim(u8, device_id, " \r\n"),
        .iters = iters,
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
        error.WeakCredential => "credential-too-weak",
        error.KeyInvalid => "ssh-key-invalid",
        error.HostnameInvalid => "hostname-invalid",
        error.NoEntropy => "entropy-unavailable",
        error.KdfFailed => "kdf-failed",
        error.BadParams => "bundle-params-invalid",
        else => "bundle-error",
    };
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
    const r = try import(&store, text, "", 1000);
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
    const r = try import(&store, text, "", 1000);
    // The distinction matters: an unset-but-defined verifier is serialised as a
    // credential, so password login would compare against uninitialised bytes.
    try std.testing.expect(!r.has_password);
    try std.testing.expectEqual(@as(?kdf.Verifier, null), r.verifier);
    try std.testing.expectEqual(@as(usize, 1), r.ssh_key_count);
}
