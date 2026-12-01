// Mbed TLS 3.6 minimal configuration for CZ-TAW1B (MIPS32r2, musl, 512 KiB overlay).
//
// Derived from spike/lib-config/mbedtls_minimal_config.h with the following fixes:
//
// 1. Moved MBEDTLS_SSL_TLS_C and KEY_EXCHANGE defines inside the include guard
//    (they were after #endif in the spike, so the compiler ignored them).
// 2. Removed MBEDTLS_NET_C: we provide our own bio callbacks that wrap socket.Tcp,
//    so the Mbed TLS net_sockets module is dead code.
// 3. Added MBEDTLS_NO_DEFAULT_ENTROPY_SOURCES so mbedtls_entropy_init() does not
//    register platform polling sources we would never call.
// 4. Added MBEDTLS_DEPRECATED_REMOVED so the deprecated mbedtls_ssl_conf_min_version
//    is not declared; we use mbedtls_ssl_conf_min_tls_version instead.
// 5. Added MBEDTLS_SSL_SERVER_NAME_INDICATION for mbedtls_ssl_set_hostname (SNI).
//
// Not enabled (deliberate):
// - PSA Crypto: not needed for TLS 1.2 client; avoids pulling in the PSA layer.
// - TLS 1.3: the broker is unlikely to require it, and 1.2 is sufficient.
// - Session tickets / resumption: the daemon reconnects rarely; the code and RAM
//   cost of session state is not justified.
// - Threading: single-threaded daemon.
// - DTLS: stream transport only.

#ifndef GHM_MBEDTLS_CONFIG_H
#define GHM_MBEDTLS_CONFIG_H

// --- System / platform -------------------------------------------------------
#define MBEDTLS_HAVE_TIME
// Date validation. `MBEDTLS_HAVE_TIME` alone only gives Mbed TLS `time()` for
// differences; the expired and not-yet-valid checks in `x509_crt_verify_chain`
// (library/x509_crt.c, 3.6.2) are compiled under `MBEDTLS_HAVE_TIME_DATE`, so
// without this define an expired certificate verifies cleanly and the roadmap's
// "fail closed on expired certificates" is not implemented. Costs `gmtime_r` and
// the calendar conversion; a few hundred bytes.
#define MBEDTLS_HAVE_TIME_DATE
#define MBEDTLS_PLATFORM_C
#define MBEDTLS_PLATFORM_MEMORY
#define MBEDTLS_MEMORY_BUFFER_ALLOC_C

// --- Entropy -----------------------------------------------------------------
// MBEDTLS_NO_PLATFORM_ENTROPY: no getrandom(2) on kernel 3.14, no /dev/urandom
//   polling through Mbed TLS. We seed CTR_DRBG from protocol.entropy.Gate.
// MBEDTLS_NO_DEFAULT_ENTROPY_SOURCES: do not register any platform source.
#define MBEDTLS_ENTROPY_C
#define MBEDTLS_ENTROPY_FORCE_SHA256
#define MBEDTLS_NO_PLATFORM_ENTROPY
#define MBEDTLS_NO_DEFAULT_ENTROPY_SOURCES

// --- Crypto primitives -------------------------------------------------------
#define MBEDTLS_AES_C
#define MBEDTLS_GCM_C
#define MBEDTLS_SHA256_C
#define MBEDTLS_SHA224_C
#define MBEDTLS_ECP_C
#define MBEDTLS_ECP_DP_SECP256R1_ENABLED
#define MBEDTLS_ECDH_C
#define MBEDTLS_ECDSA_C
#define MBEDTLS_RSA_C
#define MBEDTLS_PKCS1_V15
#define MBEDTLS_BIGNUM_C
#define MBEDTLS_MD_C
#define MBEDTLS_OID_C
#define MBEDTLS_ASN1_PARSE_C
#define MBEDTLS_ASN1_WRITE_C
#define MBEDTLS_CIPHER_C
#define MBEDTLS_CTR_DRBG_C
#define MBEDTLS_PEM_PARSE_C
#define MBEDTLS_BASE64_C

// --- PK / X.509 --------------------------------------------------------------
#define MBEDTLS_PK_C
#define MBEDTLS_PK_PARSE_C
#define MBEDTLS_X509_USE_C
#define MBEDTLS_X509_CRT_PARSE_C

// --- TLS 1.2 client ----------------------------------------------------------
#define MBEDTLS_SSL_TLS_C
#define MBEDTLS_SSL_CLI_C
#define MBEDTLS_SSL_PROTO_TLS1_2
#define MBEDTLS_SSL_TLS1_2_COMPAT
#define MBEDTLS_SSL_ALPN
#define MBEDTLS_SSL_MAX_FRAGMENT_LENGTH
#define MBEDTLS_SSL_MAX_CONTENT_LEN 4096
#define MBEDTLS_SSL_SERVER_NAME_INDICATION

// Key exchange: ECDHE-RSA and ECDHE-ECDSA for forward secrecy; plain RSA for
// brokers that do not offer ECDHE (Go's default tls.Config includes it).
#define MBEDTLS_KEY_EXCHANGE_RSA_ENABLED
#define MBEDTLS_KEY_EXCHANGE_ECDHE_RSA_ENABLED
#define MBEDTLS_KEY_EXCHANGE_ECDHE_ECDSA_ENABLED

// --- Build hygiene -----------------------------------------------------------
// Remove deprecated declarations so we cannot accidentally call them.
#define MBEDTLS_DEPRECATED_REMOVED

#endif // MBEDTLS_CONFIG_H
