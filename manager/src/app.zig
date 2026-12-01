//! Manager-wide constants: build identity, filesystem layout and every hard bound.
//!
//! Design source: docs/device-management.md ("The manager must have its own CPU,
//! memory, connection and request limits"). Nothing here may be derived from
//! untrusted input.

const std = @import("std");
const options = @import("options");

pub const app_name = "goheishamon-manager";

/// Manager build version, injected by build.zig as the `options` module.
pub const manager_version = options.version;
pub const mbedtls_version_expected = options.mbedtls_version;

/// Protocol/schema versions that become durable once written to flash.
pub const state_schema = 1;
pub const bundle_schema = 1;

// ---------------------------------------------------------------------------
// Hard bounds (all enforced, none grown at runtime)
// ---------------------------------------------------------------------------

/// Maximum accepted request line + headers, in bytes.
pub const max_head_bytes = 16 * 1024;
/// Maximum accepted request body, in bytes. M4 (bundle upload) raises this for
/// a dedicated endpoint only; M2 forms are < 4 KiB.
pub const max_body_bytes = 64 * 1024;
/// Maximum number of header lines.
pub const max_headers = 48;
/// Maximum length of a request target (URI).
pub const max_target_bytes = 2 * 1024;
/// Maximum length of the Host header value.
pub const max_host_bytes = 256;
/// Maximum accepted Cookie header.
pub const max_cookie_bytes = 4 * 1024;
/// Maximum number of cookies parsed.
pub const max_cookies = 8;
/// Maximum number of parsed form fields / query parameters.
pub const max_fields = 16;
/// Longest single field name or value accepted.
pub const max_field_name = 64;
pub const max_field_value = 4096;
/// Longest password accepted (UTF-8 bytes). Bound also protects the KDF cost.
pub const min_password_bytes = 12;
pub const max_password_bytes = 128;
/// Longest single header value we echo into logs or handlers.
pub const max_header_value = 4096;

/// Concurrent TLS sessions accepted at once. M2 serves one request per
/// connection, sequentially; the extra slots exist only so the listen backlog
/// is bounded and explicit.
pub const max_connections = 1;
pub const listen_backlog = 4;

/// Timeouts, milliseconds, all on CLOCK_MONOTONIC. The board has no RTC, so
/// wall-clock time is never used for deadlines.
pub const connect_wait_ms = 30_000;
pub const handshake_timeout_ms = 20_000;
pub const read_timeout_ms = 15_000;
pub const write_timeout_ms = 15_000;
/// A keep-alive idle connection is closed after this. M2 closes after every
/// response; the constant bounds the read loop instead.
pub const max_read_rounds = 64;
/// Hard cap on total service time for one request.
pub const request_deadline_ms = 30_000;

/// Maximum bytes read from a file the manager parses (state, identity, bundle).
pub const max_state_file_bytes = 8 * 1024;
pub const max_identity_file_bytes = 4 * 1024;
pub const max_bundle_file_bytes = 32 * 1024;
/// Maximum number of lines in the enrollment bundle.
pub const max_bundle_lines = 64;
/// Maximum authorized_keys file size and number of keys.
pub const max_authkeys_bytes = 8 * 1024;
pub const max_authkeys = 16;
pub const max_authkey_line = 1024;
/// Maximum bytes scanned for the log tail, and the size of the redacted reply.
pub const max_log_tail_bytes = 64 * 1024;
pub const max_log_tail_lines = 200;
pub const max_log_line_bytes = 512;
pub const max_log_response_bytes = 32 * 1024;
/// Maximum bytes of /proc we read for status gathering.
pub const max_proc_bytes = 64 * 1024;
/// Fixed response buffers. One connection at a time, so the worst case is the
/// sum of these, held statically — no allocation on the request path.
pub const max_api_response_bytes = 112 * 1024;
pub const max_json_body_bytes = 96 * 1024;

/// Sessions held in RAM (never persisted: no flash wear, no session fixation
/// across reboot).
pub const max_sessions = 8;
pub const session_idle_ms = 30 * 60 * 1000;
pub const session_absolute_ms = 12 * 60 * 60 * 1000;

/// Login throttling.
pub const login_max_failures = 5;
pub const login_window_ms = 15 * 60 * 1000;
pub const login_lockout_ms = 15 * 60 * 1000;
pub const login_max_backoff_ms = 60 * 60 * 1000;
/// Minimum spacing between KDF evaluations, so one client cannot burn the CPU.
pub const login_min_interval_ms = 250;

// ---------------------------------------------------------------------------
// Cryptographic parameters
// ---------------------------------------------------------------------------

pub const salt_bytes = 16;
pub const kdf_out_bytes = 32;
/// PBKDF2-HMAC-SHA256 iterations. Default is the value calibrated on emulated
/// MIPS (docs/m2-manager.md "KDF calibration"); override with --kdf-iters.
pub const kdf_default_iters = 20000;
pub const kdf_min_iters = 1000;
pub const kdf_max_iters = 2_000_000;

pub const random_token_bytes = 32;
pub const device_id_hex_len = 32; // M1 writes 16 random bytes as 32 hex chars

/// Self-signed device certificate validity. The board has no RTC, so validity
/// is anchored in the past rather than "now": notBefore must be earlier than
/// every plausible client clock, notAfter bounds the trust lifetime.
pub const cert_valid_from_epoch: i64 = 1_600_000_000; // 2020-09-13T12:26:40Z
pub const cert_valid_days = 3650; // ~10 years, renewal is an explicit operation

// ---------------------------------------------------------------------------
// Filesystem layout (defaults for real devices; every path is overridable on
// the command line so the same binary can be tested in a temp directory)
// ---------------------------------------------------------------------------

pub const default_identity_dir = "/etc/gh/identity"; // created by M1
pub const default_state_dir = "/etc/gh/manager";
pub const default_bind = "0.0.0.0";
pub const default_port: u16 = 8443;
pub const default_hostname = "goheishamon";
pub const default_log_path = "/tmp/log/messages";
pub const default_config_path = "/etc/goheishamon.toml";
pub const default_helper_socket = "/run/goheishamon-helper.sock";
pub const default_app_init_script = "/etc/init.d/goheishamon";
pub const default_ssh_init_script = "/etc/init.d/dropbear";
pub const default_reboot_program = "/sbin/reboot";
pub const default_copy_program = "/bin/cp";
/// The helper's only file copy: manager-owned key list into the dropbear path.
/// Both ends are compile-time constants, never request data.
pub const ssh_key_source_path = "/etc/gh/manager/authorized_keys";
pub const ssh_key_dest_path = "/etc/dropbear/authorized_keys";
pub const device_id_file_name = "device-id"; // from M1's device_identity.sh
pub const https_key_file_name = "https-key.pem";
pub const https_cert_file_name = "https-cert.pem";
pub const state_file_name = "state";
pub const authkeys_file_name = "authorized_keys";

/// Session cookie and CSRF transport names. The CSRF token is delivered only
/// through the authenticated API response, never through a readable cookie.
pub const session_cookie_name = "ghm_session";
pub const csrf_header_name = "X-GHM-CSRF";

/// Names the manager will answer for in the Host header, besides the configured
/// hostname. DNS rebinding is blocked by requiring an exact match against
/// {hostname, hostname.local, these names} or a literal IPv4 address.
pub const default_host_aliases = [_][]const u8{ "goheishamon.local", "gh.local" };

pub const Exit = struct {
    pub const ok: u8 = 0;
    pub const usage: u8 = 2;
    pub const entropy: u8 = 3; // fail closed: no usable entropy
    pub const identity: u8 = 4;
    pub const config: u8 = 5;
    pub const bind: u8 = 6;
    pub const bundle: u8 = 7;
};
