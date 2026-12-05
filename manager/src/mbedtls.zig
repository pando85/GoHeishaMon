//! Single Mbed TLS C binding for the whole manager.
//!
//! Why one file: every `@cImport` produces its own set of distinct Zig types, so
//! two modules that each declare `@cImport{ mbedtls/ssl.h }` cannot pass an
//! `mbedtls_ssl_context` to each other ("cannot cast into pointer type child
//! ..."). Routing every Mbed TLS declaration through this module keeps one type
//! identity across entropy, kdf, identity, server and the test client.
//!
//! The pinned tree is Mbed TLS 3.6.2 and the configuration is
//! config/mbedtls_manager_config.h (selected by MBEDTLS_CONFIG_FILE in build.zig);
//! both are built by scripts/build_mbedtls.sh.
pub const c = @cImport({
    @cInclude("mbedtls/platform.h");
    @cInclude("mbedtls/error.h");
    @cInclude("mbedtls/entropy.h");
    @cInclude("mbedtls/ctr_drbg.h");
    @cInclude("mbedtls/md.h");
    @cInclude("mbedtls/pkcs5.h");
    @cInclude("mbedtls/pk.h");
    @cInclude("mbedtls/ecp.h");
    @cInclude("mbedtls/x509.h");
    // 3.x declares the certificate writer here (there is no x509write_crt.h).
    @cInclude("mbedtls/x509_crt.h");
    @cInclude("mbedtls/ssl.h");
    @cInclude("mbedtls/ssl_cache.h");
});

/// The version this source tree was written and tested against. Checked at
/// runtime in `serve` so a mismatched library cannot be used silently.
pub const expected_version = "Mbed TLS 3.6.2";
