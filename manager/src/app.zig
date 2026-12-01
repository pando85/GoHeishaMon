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
/// M3 raises the enrollment bundle to v2 (re-enrolment intent, recovery
/// credential, network and MQTT provisioning). v1 is still accepted for a FIRST
/// enrolment only — the validated migration path docs/device-management.md asks
/// for — and can never replace an existing owner's credentials.
pub const bundle_schema = 2;
pub const bundle_schema_legacy = 1;
/// Transaction records (src/txn.zig) and candidate settings files
/// (src/settings.zig) have their own version lines: a settings file written by a
/// future manager must not be applied by this one.
pub const txn_schema = 1;
pub const settings_schema = 1;
pub const ap_state_schema = 1;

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
/// Longest single field value, in encoded bytes. M3 raises this from 4 KiB to
/// 24 KiB because the MQTT page uploads PEM material in a form field: a
/// certificate chain (leaf + intermediates) for a 3072-bit key is around
/// 6 KiB of base64, and percent-encoding expands newlines. The total request
/// body stays capped by max_body_bytes, and every field over this limit is
/// counted as dropped and refused (http.FieldSink.dropped), never truncated.
pub const max_field_value = 24 * 1024;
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
// M3: transactions, settings, recovery
// ---------------------------------------------------------------------------

/// Commit-confirmation window for network and access changes (proposal in
/// docs/device-management.md, kept as a named constant so the override used by
/// the tests is visible). Overridable with --txn-window for tests only.
pub const txn_window_ms = 120 * 1000;
/// Bytes in a transaction id (rendered as 2x hex characters).
pub const txn_id_bytes = 16;
/// Maximum bytes of a transaction record and of a candidate settings file.
pub const max_txn_file_bytes = 4 * 1024;
pub const max_settings_file_bytes = 8 * 1024;
pub const max_boot_id_bytes = 64;
/// How often a reconcile check runs inside the server loop (no browser timer is
/// trusted for rollback, so the deadline is evaluated on the device).
pub const txn_tick_ms = 1000;

/// Recovery access point lifetime (docs/device-management.md: "Timeout (proposed
/// 10 minutes) and stop AP after successful reconfiguration or reboot").
pub const ap_window_ms = 10 * 60 * 1000;
/// Fixed documented recovery address; never bridged, never routed.
pub const recovery_ap_address = "192.168.4.1";
pub const recovery_ap_network = "192.168.4.0";
pub const recovery_ap_prefix = 24;
/// SSID carries the device label only: "No credentials in SSID".
pub const recovery_ssid_prefix = "GHM-RECOVERY-";
/// Where the AP script publishes its non-secret state for the manager to read.
/// It is on the tmpfs, so its existence also proves "this boot".
pub const ap_state_path = "/tmp/gh-recovery-ap.state";
pub const max_ap_state_bytes = 2 * 1024;
/// What the privileged scripts report back: the last operation's outcome, and
/// the address the device is actually reachable at. Both are root-written and
/// manager-read; both are parsed against a strict allowlist, and neither can
/// influence any decision beyond what is displayed and the reconnect hint.
pub const op_report_path = "/tmp/gh-op-report";
pub const max_op_report_bytes = 2 * 1024;

/// Length bounds for the settings the manager accepts and validates.
pub const min_ssid_bytes = 1;
pub const max_ssid_bytes = 32; // 802.11 SSID field is 32 octets
pub const min_psk_bytes = 8;
pub const max_psk_bytes = 63; // RFC 4018 passphrase maximum
pub const min_recovery_secret_bytes = 20;
pub const max_recovery_secret_bytes = 128;
pub const max_mqtt_host_bytes = 253;
pub const max_mqtt_topic_bytes = 128;
pub const max_mqtt_user_bytes = 128;
pub const max_mqtt_password_bytes = 256;
pub const max_mqtt_client_id_bytes = 64;
pub const mqtt_keepalive_min = 10;
pub const mqtt_keepalive_max = 3600;
/// Certificate material upload: one CA bundle, one client certificate, one key.
pub const max_pem_field_bytes = 16 * 1024;
/// Storage for decoded form fields. The worst case is one MQTT request that moves
/// all three certificates at once: 3 x max_pem_field_bytes = 48 KiB of PEM, plus the
/// ordinary fields that accompany them (topics, port, hostname, password). Sizing this
/// below that total would make a legitimate triple upload fail as "field-too-large",
/// and sizing it above max_body_bytes would be dead space, since the body cap is what
/// an attacker actually runs into first.
pub const max_field_storage = 56 * 1024;
pub const max_pem_files = 3;

/// How long the helper lets one operation run, and how long the manager waits for
/// its reply. The two numbers differ on purpose: a scripted operation runs a whole
/// uci/netifd or hostapd cycle, which takes seconds on this hardware, and the client
/// has to outlast the server-side limit or it reports a failure for work the device is
/// still doing (and starts a rollback that races the change it gave up on).
pub const helper_max_runtime_ms = 20_000;
pub const scripted_runtime_ms = 45_000;
pub const helper_reply_slack_ms = 10_000;
/// How long the helper waits for a client to send its one-line request.
pub const helper_request_read_ms = 5_000;

/// Mask the API returns in place of a stored secret. A submitted value equal to
/// this means "leave the stored secret alone" — never a new secret.
pub const secret_mask = "********";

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
/// The collector's own configuration. This is the path the daemon reads and nothing
/// else: src/taw2mqtt.go sets `configfile = "/etc/config/goheishamon.toml"` for every
/// non-Windows build, and manager/tests/test_scripts.sh asserts this constant against
/// that line so the two halves cannot drift apart again. A manager that wrote the other
/// path would appear to work — it would restart a collector that kept reading its old
/// file, and report `ok` for a change nobody has.
pub const default_config_path = "/etc/config/goheishamon.toml";
pub const default_helper_socket = "/run/goheishamon-helper.sock";
pub const default_app_init_script = "/etc/init.d/goheishamon";
pub const default_ssh_init_script = "/etc/init.d/dropbear";
pub const default_reboot_program = "/sbin/reboot";
pub const default_copy_program = "/bin/cp";
pub const default_sync_program = "/bin/sync";
/// The helper's only file copy: manager-owned key list into the dropbear path.
/// Both ends are compile-time constants, never request data.
pub const ssh_key_source_path = "/etc/gh/manager/authorized_keys";
pub const ssh_key_dest_path = "/etc/dropbear/authorized_keys";
pub const device_id_file_name = "device-id"; // from M1's device_identity.sh
pub const https_key_file_name = "https-key.pem";
pub const https_cert_file_name = "https-cert.pem";
pub const state_file_name = "state";
pub const authkeys_file_name = "authorized_keys";

/// M3 durable files, all in the state directory (0600, manager-owned).
///
/// `known-*` is the manager's canonical copy of the last configuration it
/// applied, including its secrets: it is what the settings page shows (minus the
/// secrets) and what a candidate is merged onto. `candidate-*` is what the
/// privileged script reads, and `rollback-*` is what it writes back, so a
/// previous secret exists in exactly one extra place, inside the same 0700
/// directory as the TLS key.
pub const known_network_file_name = "known-network";
pub const known_mqtt_file_name = "known-mqtt";
pub const candidate_network_file_name = "candidate-network";
pub const candidate_mqtt_file_name = "candidate-mqtt";
pub const rollback_network_file_name = "rollback-network";
pub const rollback_mqtt_file_name = "rollback-mqtt";
/// The credential the recovery AP's WPA2-AES passphrase is derived from.
pub const recovery_credential_file_name = "recovery-credential";
/// Copies of uploaded certificate material, kept until a transaction commits.
pub const upload_ca_file_name = "upload-ca.pem";
pub const upload_cert_file_name = "upload-client.pem";
pub const upload_key_file_name = "upload-client-key.pem";
/// The physically-gated witness the button handler leaves behind (tmpfs: its
/// existence proves this boot, which is the whole point).
pub const witness_path = "/tmp/gh-recovery-witness";

/// Where the recovery AP is configured. These live under /tmp (tmpfs) on purpose:
/// a recovery network must never be a persisted service, so nothing here can
/// survive a reboot and no failure can leave one enabled.
pub const ap_hostapd_conf_path = "/tmp/gh-recovery-hostapd.conf";
pub const ap_dhcp_conf_path = "/tmp/gh-recovery-udhcpd.conf";
pub const ap_pid_dir = "/tmp/gh-recovery-ap";
pub const boot_id_path = "/proc/sys/kernel/random/boot_id";
pub const effective_network_path = "/tmp/gh-effective-network";

/// The privileged helper's M3 programs. All are operator-supplied absolute paths
/// fixed when the helper starts; no request data ever reaches them.
pub const default_settings_program = "/usr/bin/gh_settings.sh";
pub const default_ap_program = "/usr/bin/gh_recovery_ap.sh";
pub const default_reset_program = "/usr/bin/gh_factory_reset.sh";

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
    pub const txn: u8 = 8; // transaction refused, or reconciliation failed
    pub const recovery: u8 = 9; // physically gated operation without its witness
};
