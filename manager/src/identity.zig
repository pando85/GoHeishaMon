//! Per-device HTTPS identity: one long-lived key pair plus a self-signed
//! certificate, generated exactly once and never silently replaced.
//!
//! Design (docs/device-management.md "Persistent unique device identity and
//! HTTPS private key"):
//!   - ECDSA P-256: the curve already enabled in the proven minimal Mbed TLS
//!     config, so no extra crypto code paths are pulled in, and MIPS 24Kc has no
//!     AES/ECC acceleration either way.
//!   - generation gated on verified entropy — fail closed, retry next boot.
//!   - stored 0600 next to the M1 device id, in the identity directory.
//!   - NEVER regenerated on reboot, app update or manager restart. A key/cert
//!     mismatch is a hard error, not a trigger to mint a new identity.
//!   - validity is not derived from the (nonexistent) RTC: notBefore is a fixed
//!     date in the past, notAfter that plus a bounded lifetime.
//!   - SANs: the configured hostname, `<hostname>.local`, and any
//!     operator-declared IPv4 addresses.
//!   - only the certificate (public) is ever exportable to USB.

const std = @import("std");
const c = @import("mbedtls.zig").c;
const app = @import("app.zig");
const ct = @import("ct.zig");
const entropy = @import("entropy.zig");
const sys = @import("sys.zig");

pub const Error = error{
    NoEntropy,
    KeyGenFailed,
    CertGenFailed,
    ParseFailed,
    Io,
    Corrupt,
    Mismatch,
    TooLarge,
    NameTooLong,
};

pub const Status = enum { present, created };

pub const Options = struct {
    identity_dir: []const u8,
    device_id: []const u8,
    hostname: []const u8,
    ip_sans: []const [4]u8 = &.{},
};

pub fn keyPath(dir: []const u8, dst: []u8) Error![]const u8 {
    return joinInto(dst, dir, app.https_key_file_name);
}

pub fn certPath(dir: []const u8, dst: []u8) Error![]const u8 {
    return joinInto(dst, dir, app.https_cert_file_name);
}

fn joinInto(dst: []u8, dir: []const u8, name: []const u8) Error![]const u8 {
    if (dir.len == 0 or std.mem.indexOfScalar(u8, name, '/') != null) return error.NameTooLong;
    return if (std.mem.endsWith(u8, dir, "/"))
        std.fmt.bufPrint(dst, "{s}{s}", .{ dir, name }) catch error.NameTooLong
    else
        std.fmt.bufPrint(dst, "{s}/{s}", .{ dir, name }) catch error.NameTooLong;
}

fn exists(path: []const u8) bool {
    const pz = sys.pathZ(path);
    if (!pz.ok) return false;
    const fd = std.posix.openatZ(std.posix.AT.FDCWD, pz.constPtr(), .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, 0) catch
        return false;
    _ = std.os.linux.close(fd);
    return true;
}

/// Both halves of the identity are on disk. A report of an existing identity reads the
/// certificate and the state and nothing else, so it needs no entropy (main.zig dispatches it
/// before entropy.init); only a missing half means key material may be minted.
pub fn present(dir: []const u8) bool {
    var pbuf: [512]u8 = undefined;
    var pbuf2: [512]u8 = undefined;
    const kp = keyPath(dir, &pbuf) catch return false;
    const cp = certPath(dir, &pbuf2) catch return false;
    return exists(kp) and exists(cp);
}

/// Verify-or-create. Returns .present when a usable pair already exists.
pub fn ensure(opts: Options) Error!Status {
    var pbuf: [512]u8 = undefined;
    const kp = try keyPath(opts.identity_dir, &pbuf);
    var pbuf2: [512]u8 = undefined;
    const cp = try certPath(opts.identity_dir, &pbuf2);

    const have_key = exists(kp);
    const have_cert = exists(cp);

    if (have_key and have_cert) {
        var m = try load(opts.identity_dir); // parses both and compares the pair
        free(&m);
        return .present;
    }

    // Something is missing, so creating it requires entropy. If init() succeeded,
    // the primary DRBG is securely seeded with kernel entropy. Fail closed rather
    // than generating predictable key material.
    if (!entropy.isReady()) {
        sys.logMsg("identity", "entropy not initialized");
        return error.NoEntropy;
    }

    var pk: c.mbedtls_pk_context = undefined;
    c.mbedtls_pk_init(&pk);
    defer c.mbedtls_pk_free(&pk);

    if (!have_key) {
        // Key generation uses the primary DRBG (securely seeded by init()).
        // The primary DRBG is seeded from kernel entropy, with its own
        // personalization; its security is bounded by the seed and DRBG design.
        const info = c.mbedtls_pk_info_from_type(c.MBEDTLS_PK_ECKEY);
        if (info == null) return error.KeyGenFailed;
        if (c.mbedtls_pk_setup(&pk, info) != 0) return error.KeyGenFailed;
        const g = c.mbedtls_ecp_gen_key(
            c.MBEDTLS_ECP_DP_SECP256R1,
            c.mbedtls_pk_ec(pk),
            entropy.drbgRandom,
            entropy.drbgCtx(),
        );
        if (g != 0) {
            sys.logCode("identity", "ecp_gen_key failed", g);
            return error.KeyGenFailed;
        }
        var pem: [4096]u8 = .{0} ** 4096;
        const w = c.mbedtls_pk_write_key_pem(&pk, &pem, pem.len);
        if (w != 0) {
            sys.logCode("identity", "write_key_pem failed", w);
            ct.zeroBytes(&pem);
            return error.KeyGenFailed;
        }
        const text = std.mem.sliceTo(&pem, 0);
        writePrivate(kp, text) catch {
            ct.zeroBytes(&pem);
            return error.Io;
        };
        ct.zeroBytes(&pem);
        sys.logMsg("identity", "HTTPS key created");
    } else {
        // Only the certificate was missing: reuse the existing key so the
        // identity stays stable.
        var key_buf: [app.max_identity_file_bytes]u8 = undefined;
        const kt = readInto(&key_buf, kp) catch return error.Corrupt;
        key_buf[kt.len] = 0;
        if (c.mbedtls_pk_parse_key(&pk, &key_buf, kt.len + 1, null, 0, entropy.drbgRandom, entropy.drbgCtx()) != 0) {
            ct.zeroBytes(&key_buf);
            return error.Corrupt;
        }
        ct.zeroBytes(&key_buf);
    }

    var w: c.mbedtls_x509write_cert = undefined;
    c.mbedtls_x509write_crt_init(&w);
    defer c.mbedtls_x509write_crt_free(&w);

    var names: [192:0]u8 = .{0} ** 192;
    _ = std.fmt.bufPrint(names[0 .. names.len - 1], "CN=GoHeishaMon {s}", .{trim(opts.device_id)}) catch
        return error.NameTooLong;
    const sn = c.mbedtls_x509write_crt_set_subject_name(&w, &names);
    if (sn != 0) {
        sys.logCode("identity", "set_subject_name failed", sn);
        return error.CertGenFailed;
    }
    const in_ = c.mbedtls_x509write_crt_set_issuer_name(&w, &names);
    if (in_ != 0) {
        sys.logCode("identity", "set_issuer_name failed", in_);
        return error.CertGenFailed;
    }

    var from_buf: [32:0]u8 = .{0} ** 32;
    var to_buf: [32:0]u8 = .{0} ** 32;
    // Validity must be GeneralizedTime; the display format used elsewhere is
    // rejected by this call.
    _ = formatGeneralized(from_buf[0 .. 32 - 1], app.cert_valid_from_epoch) catch return error.CertGenFailed;
    _ = formatGeneralized(to_buf[0 .. 32 - 1], app.cert_valid_from_epoch + app.cert_valid_days * 86400) catch
        return error.CertGenFailed;
    const vr = c.mbedtls_x509write_crt_set_validity(&w, &from_buf, &to_buf);
    if (vr != 0) {
        sys.logCode("identity", "set_validity failed", vr);
        return error.CertGenFailed;
    }

    // CA:TRUE with pathlen:0: this certificate is a per-device trust anchor that
    // may only ever sign a leaf, never another CA. The management docs call for
    // exactly that (export the device's own CA, install it on admin devices), and
    // a TLS verifier needs an anchor it can chain to: a self-signed leaf marked
    // CA:FALSE cannot be verified by any standard client, so the pin would be the
    // only way to use HTTPS at all.
    const bc = c.mbedtls_x509write_crt_set_basic_constraints(&w, 1, 0);
    if (bc != 0) {
        sys.logCode("identity", "set_basic_constraints failed", bc);
        return error.CertGenFailed;
    }
    // digitalSignature (bit 0, 0x80) for the TLS handshake, keyCertSign (bit 5,
    // 0x04) because
    // pathlen:0 above makes this an anchor. Nothing else: no keyEncipherment (no
    // RSA key transport), no crlSign (no revocation list is published), and
    // contentCommitment/dataEncipherment have no use here.
    const ku = c.mbedtls_x509write_crt_set_key_usage(&w, 0x80 | 0x04);
    if (ku != 0) {
        sys.logCode("identity", "set_key_usage failed", ku);
        return error.CertGenFailed;
    }
    c.mbedtls_x509write_crt_set_md_alg(&w, c.MBEDTLS_MD_SHA256);
    c.mbedtls_x509write_crt_set_subject_key(&w, &pk);
    c.mbedtls_x509write_crt_set_issuer_key(&w, &pk);

    var serial: [16]u8 = undefined;
    entropy.randomBytes(&serial) catch return error.NoEntropy;
    serial[0] = (serial[0] & 0x7f) | 0x01; // positive, non-zero
    const sr = c.mbedtls_x509write_crt_set_serial_raw(&w, &serial, serial.len);
    if (sr != 0) {
        sys.logCode("identity", "set_serial_raw failed", sr);
        return error.CertGenFailed;
    }

    try addSans(&w, opts);

    var pem: [4096]u8 = .{0} ** 4096;
    const pr = c.mbedtls_x509write_crt_pem(&w, &pem, pem.len, entropy.drbgRandom, entropy.drbgCtx());
    if (pr != 0) {
        sys.logCode("identity", "crt_pem failed", pr);
        return error.CertGenFailed;
    }
    writePrivate(cp, std.mem.sliceTo(&pem, 0)) catch return error.Io;
    sys.logMsg("identity", "self-signed device certificate created");
    return .created;
}

const san_max: usize = 6;

fn addSans(w: *c.mbedtls_x509write_cert, opts: Options) Error!void {
    var nodes: [san_max]c.mbedtls_x509_san_list = [_]c.mbedtls_x509_san_list{.{}} ** san_max;
    var dns_store: [4][64]u8 = [_][64]u8{.{0} ** 64} ** 4;
    var ip_store: [4][4]u8 = [_][4]u8{.{ 0, 0, 0, 0 }} ** 4;
    var count: usize = 0;

    // Mbed TLS 3.6 wants a linked list of x509_san_list nodes, each holding a
    // typed union. Everything is stored in the fixed buffers above so the list
    // stays alive until set_subject_alternative_name has copied it into the CRT.
    const add = struct {
        fn f(
            nodes_: *[san_max]c.mbedtls_x509_san_list,
            store: [4][]u8,
            n: *usize,
            san_type: c_int,
            text: []const u8,
        ) void {
            if (n.* >= nodes_.len or n.* >= store.len) return;
            const len = @min(text.len, store[n.*].len);
            if (len == 0) return;
            @memcpy(store[n.*][0..len], text[0..len]);
            nodes_[n.*].node.type = san_type;
            nodes_[n.*].node.san.unstructured_name = .{
                .tag = 0,
                .len = len,
                .p = store[n.*].ptr,
            };
            nodes_[n.*].next = null;
            if (n.* > 0) nodes_[n.* - 1].next = &nodes_[n.*];
            n.* += 1;
        }
    }.f;

    const dns_views = [4][]u8{ &dns_store[0], &dns_store[1], &dns_store[2], &dns_store[3] };
    const ip_views = [4][]u8{ &ip_store[0], &ip_store[1], &ip_store[2], &ip_store[3] };

    add(&nodes, dns_views, &count, c.MBEDTLS_X509_SAN_DNS_NAME, opts.hostname);

    var local_buf: [80]u8 = undefined;
    const local = std.fmt.bufPrint(&local_buf, "{s}.local", .{opts.hostname}) catch return error.NameTooLong;
    add(&nodes, dns_views, &count, c.MBEDTLS_X509_SAN_DNS_NAME, local);

    for (opts.ip_sans) |ip| {
        if (count >= nodes.len or count >= ip_store.len) break;
        @memcpy(ip_store[count][0..4], ip[0..4]);
        add(&nodes, ip_views, &count, c.MBEDTLS_X509_SAN_IP_ADDRESS, ip[0..4]);
    }

    if (count == 0) return;
    const r = c.mbedtls_x509write_crt_set_subject_alternative_name(w, &nodes[0]);
    if (r != 0) {
        sys.logCode("identity", "set_san failed", r);
        return error.CertGenFailed;
    }
}

/// The parsed pair, ready for the TLS server.
pub const Material = struct {
    cert: c.mbedtls_x509_crt,
    key: c.mbedtls_pk_context,
    loaded: bool = false,
};

pub fn load(dir: []const u8) Error!Material {
    var m: Material = .{ .cert = undefined, .key = undefined, .loaded = false };
    c.mbedtls_x509_crt_init(&m.cert);
    c.mbedtls_pk_init(&m.key);
    errdefer free(&m);

    var pbuf: [512]u8 = undefined;
    const cp = try certPath(dir, &pbuf);
    var cert_buf: [app.max_identity_file_bytes]u8 = undefined;
    const cert_text = readInto(&cert_buf, cp) catch return error.Corrupt;
    cert_buf[cert_text.len] = 0;
    const rc = c.mbedtls_x509_crt_parse(&m.cert, &cert_buf, cert_text.len + 1);
    if (rc != 0) {
        sys.logCode("identity", "crt_parse failed", rc);
        return error.ParseFailed;
    }

    var pbuf2: [512]u8 = undefined;
    const kp = try keyPath(dir, &pbuf2);
    var key_buf: [app.max_identity_file_bytes]u8 = undefined;
    const key_text = readInto(&key_buf, kp) catch return error.Corrupt;
    key_buf[key_text.len] = 0;
    const rk = c.mbedtls_pk_parse_key(&m.key, &key_buf, key_text.len + 1, null, 0, entropy.drbgRandom, entropy.drbgCtx());
    ct.zeroBytes(&key_buf);
    if (rk != 0) {
        sys.logCode("identity", "pk_parse_key failed", rk);
        return error.ParseFailed;
    }

    // Pair check: compare the public key DER of the certificate and the key.
    var a: [1024]u8 = undefined;
    var b: [1024]u8 = undefined;
    const na = c.mbedtls_pk_write_pubkey_der(&m.key, &a, a.len);
    const nb = c.mbedtls_pk_write_pubkey_der(&m.cert.pk, &b, b.len);
    if (na <= 0 or nb <= 0 or na != nb) return error.Mismatch;
    const sa = a[a.len - @as(usize, @intCast(na)) ..];
    const sb = b[b.len - @as(usize, @intCast(nb)) ..];
    if (!std.mem.eql(u8, sa, sb)) return error.Mismatch;

    m.loaded = true;
    return m;
}

pub fn free(m: *Material) void {
    if (m.loaded) {
        c.mbedtls_x509_crt_free(&m.cert);
        c.mbedtls_pk_free(&m.key);
        m.loaded = false;
    }
}

/// Remove the certificate, keeping the key. A committed transaction can move the
/// hostname, and the certificate carries it as CN and SAN: rather than generate a
/// new identity (which would invalidate every trust-on-first-use pin the operator
/// has), the same key signs a certificate with the current names. The next
/// `ensure` call sees a missing certificate and takes exactly this reuse-key path.
pub fn retire(dir: []const u8) Error!void {
    var pbuf: [512]u8 = undefined;
    const cp = try certPath(dir, &pbuf);
    sys.remove(cp);
}

/// Replace a material pair in place. An SSL config that was given
/// `conf_own_cert(&cert, &key)` stores those addresses, so a re-issue has to change
/// the contents of the same two structs: validating the new pair before freeing the
/// old one means a failed reload leaves the running identity intact.
pub fn reload(m: *Material, dir: []const u8) Error!void {
    const fresh = try load(dir);
    free(m);
    m.* = fresh;
}

/// Export the certificate (public material only) to a directory — the USB trust
/// channel. Never reads or writes the key file.
pub fn exportCert(identity_dir: []const u8, dest_dir: []const u8) Error!void {
    var pbuf: [512]u8 = undefined;
    const cp = try certPath(identity_dir, &pbuf);
    var buf: [app.max_identity_file_bytes]u8 = undefined;
    const text = readInto(&buf, cp) catch return error.Corrupt;
    // The destination is usually a USB mount point that already exists; creating
    // it when it does not keeps the command usable from a fresh directory.
    sys.mkdirPrivate(dest_dir) catch {};
    var out: [512]u8 = undefined;
    const dest = joinInto(&out, dest_dir, "goheishamon-device-cert.pem") catch return error.NameTooLong;
    const fd = sys.openWritePublic(dest) catch return error.Io;
    defer sys.closeFd(fd);
    sys.writeAll(fd, text) catch return error.Io;
    sys.logMsg("identity", "public certificate exported");
}

/// SHA-256 of the certificate DER, lowercase hex: what the admin compares against
/// the value shown on the status page and on the recovery console. The full digest
/// is returned so the comparison is collision-resistant as published.
pub fn fingerprint(dir: []const u8, dst: []u8) ?[]const u8 {
    var pbuf: [512]u8 = undefined;
    const cp = certPath(dir, &pbuf) catch return null;
    var buf: [app.max_identity_file_bytes]u8 = undefined;
    const text = readInto(&buf, cp) catch return null;
    var crt = c.mbedtls_x509_crt{};
    c.mbedtls_x509_crt_init(&crt);
    defer c.mbedtls_x509_crt_free(&crt);
    buf[text.len] = 0;
    if (c.mbedtls_x509_crt_parse(&crt, &buf, text.len + 1) != 0) return null;
    const raw = crt.raw;
    var md: [32]u8 = undefined;
    if (c.mbedtls_md(c.mbedtls_md_info_from_type(c.MBEDTLS_MD_SHA256), raw.p, raw.len, &md) != 0) return null;
    return ct.hexEncode(dst, &md) catch null;
}

fn readInto(buf: []u8, path: []const u8) Error![]const u8 {
    return sys.readSmallFile(path, buf) catch |e| switch (e) {
        error.NotFound => error.Corrupt,
        error.TooLarge => error.TooLarge,
        else => error.Io,
    };
}

fn writePrivate(path: []const u8, bytes: []const u8) Error!void {
    sys.writePrivateFile(path, bytes) catch return error.Io;
}

fn trim(s: []const u8) []const u8 {
    return std.mem.trim(u8, s, " \r\n\t");
}

/// Epoch seconds to Mbed TLS' "YYYY-MM-DD HH:MM:SS" UTC form: days-from-civil,
/// no libc time conversion, no timezone dependence, no wall clock involved.
pub fn formatUtc(dst: []u8, epoch: i64) Error![]const u8 {
    var days: i64 = @divFloor(epoch, 86400);
    const secs: i64 = @mod(epoch, 86400);
    days += 719468;
    const era: i64 = @divFloor(days, 146097);
    const doe: i64 = days - era * 146097;
    const yoe: i64 = @divFloor(doe - @divFloor(doe, 1460) + @divFloor(doe, 36524) - @divFloor(doe, 146096), 365);
    const y: i64 = yoe + era * 400;
    const doy: i64 = doe - (365 * yoe + @divFloor(yoe, 4) - @divFloor(yoe, 100));
    const mp: i64 = @divFloor(5 * doy + 2, 153);
    const d: i64 = doy - @divFloor(153 * mp + 2, 5) + 1;
    const m: i64 = if (mp < 10) mp + 3 else mp - 9;
    const year: i64 = if (m <= 2) y + 1 else y;
    // Unsigned: Zig 0.16 forces a '+' when a signed integer is width-formatted,
    // and an X.509 timestamp must read "2000-01-01 00:00:00".
    const s = std.fmt.bufPrint(dst, "{d:0>4}-{d:0>2}-{d:0>2} {d:0>2}:{d:0>2}:{d:0>2}", .{
        @as(u32, if (year < 0) 0 else @intCast(year)),
        @as(u32, if (m < 0) 0 else @intCast(m)),
        @as(u32, if (d < 0) 0 else @intCast(d)),
        @as(u32, if (secs < 0) 0 else @intCast(@divFloor(secs, 3600))),
        @as(u32, if (secs < 0) 0 else @intCast(@divFloor(@mod(secs, 3600), 60))),
        @as(u32, if (secs < 0) 0 else @intCast(@mod(secs, 60))),
    }) catch return error.TooLarge;
    if (s.len + 1 > dst.len + 1) return error.TooLarge;
    return s;
}

/// ASN.1 GeneralizedTime, "YYYYMMDDHHMMSS": the only form
/// mbedtls_x509write_crt_set_validity() accepts. Reusing the display format here
/// fails the call, so the two are deliberately separate functions.
pub fn formatGeneralized(dst: []u8, epoch: i64) Error![]const u8 {
    var tmp: [32]u8 = undefined;
    const text = try formatUtc(&tmp, epoch);
    var n: usize = 0;
    for (text) |ch| {
        if (ch == '-' or ch == ':' or ch == ' ') continue;
        if (n >= dst.len) return error.TooLarge;
        dst[n] = ch;
        n += 1;
    }
    if (n != 14) return error.TooLarge;
    return dst[0..n];
}

test "generalized time is digits only" {
    var buf: [24]u8 = undefined;
    // 1_600_000_000 is 2020-09-13 12:26:40 UTC.
    try std.testing.expectEqualStrings("20200913122640", try formatGeneralized(&buf, 1_600_000_000));
    try std.testing.expectError(Error.TooLarge, formatGeneralized(buf[0..13], 1_600_000_000));
}

test "utc formatting is stable and bounded" {
    var buf: [32]u8 = undefined;
    try std.testing.expectEqualStrings("2000-01-01 00:00:00", try formatUtc(&buf, 946_684_800));
    try std.testing.expectEqualStrings("2020-09-13 12:26:40", try formatUtc(&buf, 1_600_000_000));
    try std.testing.expectEqualStrings("1970-01-01 00:00:00", try formatUtc(&buf, 0));
    try std.testing.expectError(Error.TooLarge, formatUtc(buf[0..8], 1_600_000_000));
}

test "path helpers refuse traversal" {
    var dst: [256]u8 = undefined;
    try std.testing.expectEqualStrings("/etc/gh/identity/https-cert.pem", try certPath("/etc/gh/identity", &dst));
    try std.testing.expectError(Error.NameTooLong, joinInto(&dst, "/etc/gh/identity", "../evil"));
    try std.testing.expectError(Error.NameTooLong, joinInto(&dst, "", "x"));
}

test "ensure fails closed without entropy" {
    if (entropy.isReady()) return; // only meaningful before init
    var dir_buf: [64]u8 = undefined;
    const dir = std.fmt.bufPrint(&dir_buf, "/tmp/ghm-no-entropy-{d}", .{sys.pidSelf()}) catch unreachable;
    const r = ensure(.{ .identity_dir = dir, .device_id = "00", .hostname = "gh" });
    try std.testing.expectError(Error.NoEntropy, r);
}

test "present needs both the key and the certificate" {
    var dir_buf: [64]u8 = undefined;
    const dir = std.fmt.bufPrint(&dir_buf, "/tmp/ghm-present-{d}", .{sys.pidSelf()}) catch unreachable;
    var pbuf: [512]u8 = undefined;
    var pbuf2: [512]u8 = undefined;
    const kp = try keyPath(dir, &pbuf);
    const cp = try certPath(dir, &pbuf2);
    var dz: [80]u8 = undefined;
    const dirz = try std.fmt.bufPrintZ(&dz, "{s}", .{dir});
    _ = std.os.linux.mkdir(dirz, 0o700);
    defer {
        var kz: [600]u8 = undefined;
        var cz: [600]u8 = undefined;
        _ = std.os.linux.unlink(std.fmt.bufPrintZ(&kz, "{s}", .{kp}) catch unreachable);
        _ = std.os.linux.unlink(std.fmt.bufPrintZ(&cz, "{s}", .{cp}) catch unreachable);
        _ = std.os.linux.rmdir(dirz);
    }
    try std.testing.expect(!present(dir));
    try sys.writePrivateFileAtomic(dir, kp, "k");
    try std.testing.expect(!present(dir)); // a key alone is not an identity to report
    try sys.writePrivateFileAtomic(dir, cp, "c");
    try std.testing.expect(present(dir));
    try std.testing.expect(!present(""));
}
