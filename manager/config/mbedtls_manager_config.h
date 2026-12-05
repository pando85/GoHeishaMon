/*
 * Mbed TLS 3.6.2 configuration for the GoHeishaMon embedded manager (M2).
 *
 * This is spike/lib-config/mbedtls_minimal_config.h (proven for
 * mips-linux-musleabi / mips32r2 / static musl in spike/REPORT.md section 2)
 * plus the smallest set of additions the manager needs. Every added symbol is
 * justified below; nothing else was enabled.
 *
 * Delta vs the proven spike minimal config:
 *
 *   MBEDTLS_SSL_SRV_C        manager terminates HTTPS (server role). The spike
 *                            config only enabled MBEDTLS_SSL_CLI_C.
 *   MBEDTLS_PKCS5_C          PBKDF2-HMAC-SHA256 password KDF (mbedtls_pkcs5_pbkdf2_hmac)
 *                            for the admin credential verifier.
 *   MBEDTLS_PK_WRITE_C       export a generated key / build the certificate to be
 *                            signed. Required by MBEDTLS_X509_CRT_WRITE_C.
 *   MBEDTLS_X509_CRT_WRITE_C generate the per-device self-signed certificate.
 *   MBEDTLS_PEM_WRITE_C      write the exported *public* certificate as PEM for the
 *                            USB trust-export channel.
 *   MBEDTLS_PKCS1_V21        PSS/OAEP, needed if an admin provisions an RSA
 *                            certificate instead of the generated ECDSA one.
 *   MBEDTLS_ERROR_C          mbedtls_strerror() for numeric-only diagnostics.
 *                            No MBEDTLS_DEBUG_C (it prints plaintext key material).
 *
 * Still intentionally absent (kept out of the binary):
 *   MBEDTLS_FS_IO        files are read by Zig and parsed from memory buffers
 *   MBEDTLS_DEBUG_C      leaks secrets into logs
 *   MBEDTLS_SSL_PROTO_TLS1_3 / TLS1_1 / SSL3  TLS 1.2 only (LTS default)
 *   MBEDTLS_SSL_PROTO_DTLS, MBEDTLS_NET_C*   sockets are Zig syscalls, no libc DNS
 *   MBEDTLS_TIMING_C, MBEDTLS_THREADING_C    single-threaded, poll() timeouts
 *   MBEDTLS_CIPHER_PADDING_*, MD5, SHA1, SHA512, DES, 3DES, ARC4, CAMELLIA,
 *  ARIA, CHACHAPOLY(see note), DH, PSA, X.509 CRL/CSR, PKCS#12
 *
 * * MBEDTLS_NET_C was in the spike config; it is dropped here because the manager
 * owns its sockets (bind/accept/poll in Zig, SO_PEERCRED for the helper) and
 * mbedtls_net would add getaddrinfo-based DNS resolution it does not need.
 *
 * Note on ChaCha20-Poly1305: MBEDTLS_POLY1305_C / CHACHAPOLY_C are not enabled.
 * The server therefore offers only AES-GCM suites. MIPS 24Kc has no AES or
 * crypto extensions either way; this is a size decision, revisitable with
 * measurements.
 */

#ifndef MBEDTLS_CONFIG_H
#define MBEDTLS_CONFIG_H

/* ---- System ---------------------------------------------------------- */
#define MBEDTLS_HAVE_TIME
/* MBEDTLS_HAVE_TIME alone is not enough for certificate validation, and the
 * difference is silent: library/x509_crt.c sets MBEDTLS_X509_BADCERT_EXPIRED and
 * MBEDTLS_X509_BADCERT_FUTURE only inside `#if defined(MBEDTLS_HAVE_TIME_DATE)`
 * (x509_crt.c:2565-2573 in 3.6.2), and mbedtls_x509_time_gmtime() -- the clock read behind
 * those comparisons -- is compiled out of x509.c without it either. With HAVE_TIME alone, a
 * server certificate that expired a year ago verifies cleanly and the handshake reports
 * success. docs/device-management.md asks for "HTTPS with valid chain/hostname and time" on
 * the GitHub update path, so date checking is not an extra here: it is one of the three
 * things "verified" is supposed to mean.
 *
 * Defining it makes the check real, and makes the check depend on the system clock: a device
 * whose clock is behind will now refuse a valid certificate. That is the right direction to
 * fail in, and src/update.zig still closes the whole GitHub path until an operator asserts the
 * clock (docs/m4-ota.md §5). What this does not do is make the clock trustworthy -- a bootstrap
 * the device has reason to believe is a release gate, not a config option.
 */
#define MBEDTLS_HAVE_TIME_DATE
#define MBEDTLS_PLATFORM_C
#define MBEDTLS_PLATFORM_MEMORY
#define MBEDTLS_MEMORY_BUFFER_ALLOC_C /* fixed arena, sized from Zig */

/* ---- Entropy (custom source required, see src/entropy.zig) ----------- */
#define MBEDTLS_ENTROPY_C
#define MBEDTLS_ENTROPY_FORCE_SHA256
#define MBEDTLS_NO_PLATFORM_ENTROPY /* no getrandom on Linux 3.14 */
#define MBEDTLS_CTR_DRBG_C

/* ---- Symmetric / hashes --------------------------------------------- */
#define MBEDTLS_AES_C
#define MBEDTLS_GCM_C
#define MBEDTLS_SHA256_C
#define MBEDTLS_SHA224_C
#define MBEDTLS_MD_C
#define MBEDTLS_CIPHER_C

/* ---- Public key / PK ------------------------------------------------ */
#define MBEDTLS_BIGNUM_C
#define MBEDTLS_OID_C
#define MBEDTLS_ECP_C
#define MBEDTLS_ECP_DP_SECP256R1_ENABLED
/* Fast modular reduction for the NIST curves (upstream default, missing from the spike
 * config). Without it every P-256 operation in a handshake -- ECDHE keygen, ECDHE shared
 * secret, ECDSA signature -- goes through the generic bignum reduction, which on the
 * 24Kc made one full handshake cost about half a second of CPU. Same curve, same
 * constant-time code paths; only the reduction step changes. */
#define MBEDTLS_ECP_NIST_OPTIM
#define MBEDTLS_ECDH_C
#define MBEDTLS_ECDSA_C
#define MBEDTLS_RSA_C
#define MBEDTLS_PKCS1_V15
#define MBEDTLS_PKCS1_V21 /* added */
#define MBEDTLS_PK_C
#define MBEDTLS_PK_PARSE_C
#define MBEDTLS_PK_WRITE_C /* added */

/* ---- ASN.1 / PEM --------------------------------------------------- */
#define MBEDTLS_ASN1_PARSE_C
#define MBEDTLS_ASN1_WRITE_C
#define MBEDTLS_BASE64_C
#define MBEDTLS_PEM_PARSE_C
#define MBEDTLS_PEM_WRITE_C /* added */

/* ---- Key derivation (added) ---------------------------------------- */
#define MBEDTLS_PKCS5_C /* PBKDF2-HMAC-SHA256 */

/* ---- X.509 --------------------------------------------------------- */
#define MBEDTLS_X509_USE_C
#define MBEDTLS_X509_CRT_PARSE_C
#define MBEDTLS_X509_CREATE_C /* added: prerequisite of the certificate writer */
#define MBEDTLS_X509_CRT_WRITE_C /* added: self-signed device certificate */

/* ---- TLS ----------------------------------------------------------- */
#define MBEDTLS_SSL_TLS_C
#define MBEDTLS_SSL_CLI_C
#define MBEDTLS_SSL_SRV_C /* added: manager is an HTTPS server */
/* Server-side TLS 1.2 session-ID cache: a browser that reconnects resumes with an
 * abbreviated handshake (no ECDHE, no ECDSA signature) instead of paying for a full
 * one. Bounded by server.zig (entries and lifetime); no session tickets, so no
 * long-lived ticket key exists. */
#define MBEDTLS_SSL_CACHE_C
#define MBEDTLS_SSL_PROTO_TLS1_2
#define MBEDTLS_SSL_ALPN
#define MBEDTLS_SSL_MAX_FRAGMENT_LENGTH
/* 3.6 replaced MBEDTLS_SSL_MAX_CONTENT_LEN with separate in/out limits.

 * The receiving limit has to be 16384, not 4096: RFC 5246 §6.2.1 lets a peer send a
 * plaintext fragment of up to 2^14 bytes, so a smaller buffer cannot hold a legal TLS 1.2
 * record. 4096 appeared to work everywhere it was tested because both ends of every earlier
 * test were this same library, which never writes more than its own limit; the M4 release
 * fetch is the first place the manager talks to software it does not control, and OpenSSL
 * (GitHub) sends full-size records. manager/tests/run_update.sh §5 downloads a 64 KiB chunk
 * and fails with response-invalid on any build where this line is set below 16384, so the
 * limit is covered by a test rather than by argument.

 * The sending limit stays at 4096: mbedtls splits a larger write across records by itself,
 * the manager's own responses are small, and nothing about a peer's choice of record size is
 * affected by it. The cost is about 20 KiB of heap per live TLS context: at most
 * app.max_connections (8) server connections plus the single client context. */
#define MBEDTLS_SSL_IN_CONTENT_LEN 16384
#define MBEDTLS_SSL_OUT_CONTENT_LEN 4096

/* ---- Diagnostics (added, numeric-safe) ---------------------------- */
#define MBEDTLS_ERROR_C

/* ---- Key exchange methods ----------------------------------------- */
#define MBEDTLS_KEY_EXCHANGE_ECDHE_ECDSA_ENABLED
#define MBEDTLS_KEY_EXCHANGE_ECDHE_RSA_ENABLED
#define MBEDTLS_KEY_EXCHANGE_RSA_ENABLED

#endif /* MBEDTLS_CONFIG_H */
