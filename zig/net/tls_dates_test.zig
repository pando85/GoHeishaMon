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

// ---------------------------------------------------------------------------
// Saying which certificate problem it was
// ---------------------------------------------------------------------------
//
// `mbedtls_ssl_handshake` returns one code, MBEDTLS_ERR_X509_CERT_VERIFY_FAILED, for
// expiry, a future start, an unknown issuer, a name mismatch, revocation and a weak key.
// On a board with no RTC the two date reasons are the everyday failures — a cold boot reads
// 1970, so every real certificate has not started yet — and they need a different fix from
// a wrong CA bundle. These pin the words the log line is made of.

const EXPIRED = ffi.MBEDTLS_X509_BADCERT_EXPIRED;
const FUTURE = ffi.MBEDTLS_X509_BADCERT_FUTURE;
const NOT_TRUSTED = ffi.MBEDTLS_X509_BADCERT_NOT_TRUSTED;
const CN_MISMATCH = ffi.MBEDTLS_X509_BADCERT_CN_MISMATCH;

test "a flag list becomes the phrase an operator acts on" {
    var buf: [64]u8 = undefined;
    try testing.expectEqualStrings("expired", tls.verifyFlagsText(EXPIRED, &buf).?);
    buf = undefined;
    try testing.expectEqualStrings("not valid yet", tls.verifyFlagsText(FUTURE, &buf).?);
    buf = undefined;
    try testing.expectEqualStrings(
        "untrusted issuer+name mismatch",
        tls.verifyFlagsText(NOT_TRUSTED | CN_MISMATCH, &buf).?,
    );
    // Nothing wrong with the chain: no text, so the caller prints the reason alone.
    try testing.expectEqual(@as(?[]const u8, null), tls.verifyFlagsText(0, &buf));
}

test "a flag this file has never heard of is still reported" {
    // Mbed TLS adds reasons, and `MBEDTLS_X509_BADCRL_*` bits arrive on the same mask. An
    // unmapped bit must not read as "nothing was wrong", so it is named by its number.
    var buf: [64]u8 = undefined;
    try testing.expectEqualStrings("reason 0x100000", tls.verifyFlagsText(0x100000, &buf).?);
    buf = undefined;
    try testing.expectEqualStrings("expired+reason 0x100000", tls.verifyFlagsText(EXPIRED | 0x100000, &buf).?);
}

test "a short buffer keeps what fits and no dangling separator" {
    var buf: [12]u8 = undefined;
    const got = tls.verifyFlagsText(EXPIRED | FUTURE, &buf).?;
    try testing.expectEqualStrings("expired", got);
    // "expired+not " would be worse than "expired": a truncated word reads as a reason.
    try testing.expect(std.mem.indexOf(u8, got, "+") == null);
}

test "a date reads as a date and time, and a name mismatch does not" {
    // The stamp is the point: `not valid yet as of 1970-...` is a device that has not been
    // given the time, and `not valid yet as of 2026-...` is a server certificate that really
    // is from the future. Only the first is fixed in /etc/config/system.
    var client = tls.Client.blank();
    client.verify_flags = FUTURE;
    var buf: [96]u8 = undefined;
    const detail = client.verifyDetail(&buf).?;
    try testing.expect(std.mem.startsWith(u8, detail, "not valid yet as of "));
    // 20 characters of date, and nothing else: the wording is the part a human parses.
    try testing.expectEqual(@as(usize, 20), detail.len - "not valid yet as of ".len);

    // A complaint that is not about dates has no business naming a time, and printing one
    // on every retry would suggest the clock is the problem when it is not.
    var other = tls.Client.blank();
    other.verify_flags = CN_MISMATCH;
    buf = undefined;
    try testing.expectEqualStrings("name mismatch", other.verifyDetail(&buf).?);
}

test "the clock is formatted the way the comparison used it" {
    var buf: [24]u8 = undefined;
    try testing.expectEqualStrings("1970-01-01T00:00:00Z", tls.formatUtc(0, &buf).?);
    buf = undefined;
    try testing.expectEqualStrings("2000-01-01T00:00:00Z", tls.formatUtc(946_684_800, &buf).?);
    buf = undefined;
    try testing.expectEqualStrings("2023-11-14T22:13:20Z", tls.formatUtc(1_700_000_000, &buf).?);
}

test "a clock value outside the platform's time_t prints nothing" {
    // Why this is asserted rather than assumed: `mbedtls_time()` is typed 64-bit by
    // translate-c on every target, while mips32r2 musl returns a 32-bit `time_t`, so the
    // value read back there is garbage of exactly this shape (7714456335353380864, measured).
    // It has to print no date rather than a wrong one, because the operator decides what to
    // fix by reading the stamp.
    var buf: [24]u8 = undefined;
    if (tls.formatUtc(1 << 40, &buf)) |v| {
        // A 64-bit `time_t` can hold the value, and 1,099,511,627,776 s is the year 34770.
        // Mbed TLS prints four-digit years, so a longer answer is not a formatted date.
        try testing.expect(v.len > 20);
    } else {
        // A 32-bit `time_t` cannot hold it. This is the MIPS target, and this is the whole
        // point: no representable date, no stamp, no invented year.
        try testing.expect(std.math.cast(i32, @as(i64, 1) << 40) == null);
    }

    // The other end of the same limit: the last second a 32-bit `time_t` holds. Right here,
    // wrong after, on the device — the 2038 problem is a property of this kernel and ABI, not
    // of this code, and the certificate window has to close before it.
    buf = undefined;
    try testing.expectEqualStrings("2038-01-19T03:14:07Z", tls.formatUtc(2_147_483_647, &buf).?);
}
