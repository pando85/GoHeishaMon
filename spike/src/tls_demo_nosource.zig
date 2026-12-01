const std = @import("std");
const linux = std.os.linux;

// C imports for Mbed TLS
const c = @cImport({
    @cInclude("mbedtls/ssl.h");
    @cInclude("mbedtls/entropy.h");
    @cInclude("mbedtls/ctr_drbg.h");
});

// This demo demonstrates the fail-closed behavior when NO entropy sources
// are registered (MBEDTLS_NO_PLATFORM_ENTROPY without custom source).
// ctr_drbg_seed MUST fail because there is no entropy available.

pub fn main() !void {
    const stdout_fd: i32 = 1;

    const msg = "TLS demo (no-source) — fail-closed demonstration\n";
    _ = linux.write(stdout_fd, msg.ptr, msg.len);

    var entropy: c.mbedtls_entropy_context = undefined;
    var ctr_drbg: c.mbedtls_ctr_drbg_context = undefined;

    c.mbedtls_entropy_init(&entropy);
    c.mbedtls_ctr_drbg_init(&ctr_drbg);

    // NO custom entropy source registered — this is the fail-closed path
    const pers = "tls_demo_nosource";
    const ret = c.mbedtls_ctr_drbg_seed(&ctr_drbg, c.mbedtls_entropy_func, &entropy, pers.ptr, pers.len);
    if (ret != 0) {
        // Expected: seed fails because no entropy sources available
        const err_msg = "EXPECTED: ctr_drbg_seed failed (no entropy sources) — fail-closed OK\n";
        _ = linux.write(stdout_fd, err_msg.ptr, err_msg.len);

        c.mbedtls_ctr_drbg_free(&ctr_drbg);
        c.mbedtls_entropy_free(&entropy);
        return; // exit 0 — the failure is the expected behavior
    }

    // If we get here, something is wrong — entropy was found when it shouldn't be
    const warn_msg = "UNEXPECTED: ctr_drbg_seed succeeded without registered sources\n";
    _ = linux.write(stdout_fd, warn_msg.ptr, warn_msg.len);

    c.mbedtls_ctr_drbg_free(&ctr_drbg);
    c.mbedtls_entropy_free(&entropy);
}
