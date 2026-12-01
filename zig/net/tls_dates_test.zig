/// Certificate validity-period checks.
///
/// These exist because the check is a *compile-time* switch: `x509_crt_verify_chain`
/// guards the expired and not-yet-valid flags with `MBEDTLS_HAVE_TIME_DATE`
/// (library/x509_crt.c:2565 in 3.6.2). A build without that define produces a TLS client
/// that looks entirely healthy — chain, signature and hostname all verified — and accepts
/// a certificate that expired six years ago. Nothing about the handshake reveals the
/// difference, so it has to be pinned here, against certificates whose only distinguishing
/// feature is their dates.
///
/// The fixtures come from `gen_test_date_certs.sh`: one throwaway CA, then three leaves with
/// CN=localhost, all of them signed by that CA and all of them fine except for when they
/// are valid. A single variable means a pass cannot be an accident of something else: the
/// expired and future chains differ from the control only in `notBefore`/`notAfter`.
///
/// Going through `mbedtls_x509_crt_verify` directly, rather than through a handshake, is
/// deliberate: the handshake would need a server role (`MBEDTLS_SSL_SRV_C`), which the
/// shipped configuration omits on purpose, and the tests that need it are skipped. The
/// verification of a chain is the same function either way, and the end-to-end path is
/// covered by the `tls_dates` scenario in `zig/tests/integration/`.

const std = @import("std");
const testing = std.testing;
const tls = @import("secure").tls;
const ffi = tls.ffi;

const CA_PEM = @embedFile("test_dates_ca.pem");
const EXPIRED_PEM = @embedFile("test_expired_cert.pem");
const FUTURE_PEM = @embedFile("test_future_cert.pem");
const VALID_PEM = @embedFile("test_valid_cert.pem");

/// From `include/mbedtls/x509.h`, through the same c import `tls.zig` uses. Spelled as the
/// library's own constants rather than numbers: hand-written values were wrong here on the
/// first attempt (0x80 is SKIP_VERIFY, 0x100 is OTHER, not EXPIRED and FUTURE), which is
/// exactly the kind of mistake that turns a security assertion into a tautology. The
/// comptime checks below make a macro that stops being exported a build failure instead of
/// a comparison against a zero that never matches.
const BAD_EXPIRED: u32 = blk: {
    if (!@hasDecl(ffi, "MBEDTLS_X509_BADCERT_EXPIRED")) @compileError("MBEDTLS_X509_BADCERT_EXPIRED not visible from the c import");
    break :blk ffi.MBEDTLS_X509_BADCERT_EXPIRED;
};
const BAD_FUTURE: u32 = blk: {
    if (!@hasDecl(ffi, "MBEDTLS_X509_BADCERT_FUTURE")) @compileError("MBEDTLS_X509_BADCERT_FUTURE not visible from the c import");
    break :blk ffi.MBEDTLS_X509_BADCERT_FUTURE;
};
/// Everything a sound chain must not raise: untrusted signature, CN mismatch, revocation,
/// skipped verification. Asserting these stay clear is what makes the date flags mean the
/// dates and not some other defect.
const BAD_NOT_DATES: u32 = 0xFFFF & ~@as(u32, BAD_EXPIRED | BAD_FUTURE);

/// Verifies `leaf` against the date-test CA as if it were the peer's certificate for
/// "localhost", and returns the flags Mbed TLS raised.
fn verifyFlags(leaf: []const u8) !u32 {
    // `mbedtls_x509_crt_parse` wants the length to include the terminating NUL, which is
    // why the fixtures are copied into a buffer one byte longer than the PEM.
    var ca_buf: [4096:0]u8 = undefined;
    var leaf_buf: [4096:0]u8 = undefined;
    const ca_z = nulTerminate(CA_PEM, &ca_buf) catch return error.TooLarge;
    const leaf_z = nulTerminate(leaf, &leaf_buf) catch return error.TooLarge;

    var chain: ffi.mbedtls_x509_crt = undefined;
    var ca: ffi.mbedtls_x509_crt = undefined;
    ffi.mbedtls_x509_crt_init(&chain);
    defer ffi.mbedtls_x509_crt_free(&chain);
    ffi.mbedtls_x509_crt_init(&ca);
    defer ffi.mbedtls_x509_crt_free(&ca);

    if (ffi.mbedtls_x509_crt_parse(&ca, ca_z.ptr, ca_z.len) != 0) return error.BadCa;
    if (ffi.mbedtls_x509_crt_parse(&chain, leaf_z.ptr, leaf_z.len) != 0) return error.BadLeaf;

    var flags: u32 = 0;
    // No CRL, no verify callback, no RNG: this is the same call the handshake makes when it
    // authenticates the peer, minus the transport.
    _ = ffi.mbedtls_x509_crt_verify(&chain, &ca, null, "localhost", &flags, null, null);
    return flags;
}

/// Copies `pem` into `buf` and returns the slice with the NUL that Mbed TLS counts.
fn nulTerminate(pem: []const u8, buf: []u8) ![]const u8 {
    if (pem.len >= buf.len) return error.TooLarge;
    @memcpy(buf[0..pem.len], pem);
    buf[pem.len] = 0;
    return buf[0 .. pem.len + 1];
}

test "an expired certificate is reported expired" {
    // notBefore 2020-01-01, notAfter 2020-06-30: past for the rest of the fixture's life.
    const flags = try verifyFlags(EXPIRED_PEM);
    try testing.expect(flags & BAD_EXPIRED != 0);
    try testing.expectEqual(@as(u32, 0), flags & BAD_FUTURE);
    // The chain itself is sound, so the date is the only reason for refusal. Without this
    // assertion a broken CA relationship would satisfy the check above and the test would
    // prove nothing about dates.
    try testing.expectEqual(@as(u32, 0), flags & BAD_NOT_DATES);
}

test "a certificate that is not valid yet is reported future" {
    // notBefore 2099-01-01. This is the case a cold-booted device with no RTC meets: its
    // clock reads 1970, so every real certificate is in the future.
    const flags = try verifyFlags(FUTURE_PEM);
    try testing.expect(flags & BAD_FUTURE != 0);
    try testing.expectEqual(@as(u32, 0), flags & BAD_EXPIRED);
    try testing.expectEqual(@as(u32, 0), flags & BAD_NOT_DATES);
}

test "a certificate inside its window raises no date flag" {
    // The control. Same CA, same CN, same key size, same signature algorithm: only the
    // window is open, and the flags are clear.
    const flags = try verifyFlags(VALID_PEM);
    try testing.expectEqual(@as(u32, 0), flags & (BAD_EXPIRED | BAD_FUTURE));
    try testing.expectEqual(@as(u32, 0), flags);
}
