//! Manager-wide constants: build identity, filesystem layout and every hard bound.
//!
//! Design source: docs/device-management.md ("The manager must have its own CPU,
//! memory, connection and request limits"). Nothing here may be derived from
//! untrusted input.

const std = @import("std");
const builtin = @import("builtin");
const options = @import("options");

pub const app_name = "goheishamon-manager";
/// The collector binary this manager updates and monitors: the process name in
/// /proc/<pid>/comm and the file name the release asset becomes on the device.
pub const collector_daemon = "goheishamon";

/// Manager build version, injected by build.zig as the `options` module.
pub const manager_version = options.version;
/// The release target identity this binary may install: triple, cpu and float ABI, from the
/// build. A manifest whose `target` is not exactly this string is refused, which is what
/// stops an artifact built for another ABI or another board from being offered here.
pub const target_id = if (options.target_id.len > 0)
    options.target_id
else
    // arch-os-abi-cpu. The ABI is part of the identity because that is where this toolchain
    // records musl-eabi (soft float) versus gnu (hard float): a hard-float artifact faults on
    // this board rather than failing cleanly, so the two must never look interchangeable.
    @tagName(builtin.target.cpu.arch) ++ "-" ++ @tagName(builtin.target.os.tag) ++ "-" ++
        @tagName(builtin.target.abi) ++ "-" ++ builtin.target.cpu.model.name;
pub const mbedtls_version_expected = options.mbedtls_version;

/// Protocol/schema versions that become durable once written to flash.
pub const state_schema = 1;
/// M3 raises the enrollment bundle to v2 (re-enrolment intent, recovery
/// credential, network and MQTT provisioning). v1 is still accepted for a FIRST
/// enrolment only — the validated migration path docs/device-management.md asks
/// for — and can never replace an existing owner's credentials.
///
/// W4 (R02/R08) adds v3: the `repair-network` intent, which changes the access path
/// and nothing else, and the static-address fields that let a provisioning bundle
/// describe a device that was found on a static configuration. A v3-only key in an
/// older file is refused exactly as a v2 key in a v1 file is: a bundle that needs a
/// rule an older schema does not have has to say which schema it means.
pub const bundle_schema = 3;
pub const bundle_schema_legacy = 1;
pub const bundle_schema_previous = 2;
/// Transaction records (src/txn.zig) and candidate settings files
/// (src/settings.zig) have their own version lines: a settings file written by a
/// future manager must not be applied by this one.
pub const txn_schema = 1;
pub const settings_schema = 1;
pub const ap_state_schema = 1;
/// M4: the signed release manifest (src/manifest.zig), the update transaction
/// record and the known-good application record (src/update.zig). A manifest from a
/// future schema is refused outright: a verifier that "kept going" past a field it
/// did not understand would be accepting something it never checked.
pub const manifest_schema = 1;
pub const update_schema = 1;
pub const app_schema = 1;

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

/// Connections held open at once. The server is still a single thread, but it
/// multiplexes connections with poll(): a browser's idle keep-alive or speculative
/// (preconnected) sockets no longer hold every other client in the backlog until
/// they time out. A browser opens up to six per origin; two spare slots absorb a
/// second tab. When every slot is taken, the oldest idle connection is closed to
/// make room, which is what any HTTP/1.1 server does to a parked keep-alive socket.
pub const max_connections = 8;
pub const listen_backlog = 16;

/// Timeouts, milliseconds, all on CLOCK_MONOTONIC. The board has no RTC, so
/// wall-clock time is never used for deadlines.
pub const connect_wait_ms = 30_000;
/// From accept to a finished TLS handshake.
pub const handshake_timeout_ms = 10_000;
/// Between bytes of one request head, and for a request body.
pub const read_timeout_ms = 10_000;
pub const write_timeout_ms = 15_000;
/// A connection with no request in progress (fresh after the handshake, or between
/// keep-alive requests) is closed after this long. It costs a slot, nothing else:
/// other connections are served while it waits.
pub const keepalive_idle_ms = 15_000;
/// Requests served on one connection before the server closes it.
pub const max_requests_per_connection = 1000;
/// Bound on reads for one request head.
pub const max_read_rounds = 64;
/// Hard cap on total service time for one request, from its first byte.
pub const request_deadline_ms = 30_000;
/// TLS session-ID cache: entries and lifetime. A resumed handshake costs no
/// public-key operation, which on this CPU is the difference between ~0.5 s and a
/// few milliseconds per new connection.
pub const tls_session_cache_entries = 16;
pub const tls_session_cache_seconds = 3600;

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
// M4: signed releases, staging and activation
// ---------------------------------------------------------------------------

/// The manifest is parsed only after its size and its signature have been checked,
/// so this bound is the "bounded framing" the design asks for: nothing beyond it is
/// ever interpreted, and a download that exceeds it mid-transfer is a failure rather
/// than a bigger buffer.
pub const max_manifest_bytes = 4 * 1024;
/// A detached signature is 64 raw bytes; the upload header carries it as 128 hex
/// characters so no binary has to survive a form encoding.
pub const manifest_sig_bytes = 64;
pub const manifest_sig_hex_len = manifest_sig_bytes * 2;
/// Request headers the release endpoints read. Both carry a fixed-length value that is
/// validated in code, and neither is a name or a path a client gets to choose.
pub const manifest_sig_header = "x-ghm-signature";
pub const upload_offset_header = "x-ghm-offset";
/// Number of manifest fields. Anything else is a schema this verifier does not know.
pub const max_manifest_fields = 20;
/// A release artifact is a static executable: never trivially small (that is a
/// truncated download), never larger than the flash can hold.
pub const min_artifact_bytes = 512;
pub const max_artifact_bytes = 4 * 1024 * 1024;
/// Longest version / artifact-name / model token accepted anywhere in the schema.
pub const max_version_bytes = 32;
pub const max_artifact_name_bytes = 64;
pub const max_model_bytes = 32;
pub const max_notes_bytes = 200;

/// Channels. A device is configured for exactly one at startup; a manifest on
/// another channel is refused, so "testing" releases cannot reach a stable device
/// by being published to the same asset name.
pub const channel_stable = "stable";
pub const channel_testing = "testing";

/// Components. `app` is the heat-pump collector. `base` is the whole root image, written
/// only to the inactive A/B slot by the console base update (docs/cz-taw1b-ab-base-update.md):
/// the running slot is never touched and the trial gate reverts an unhealthy boot, which is
/// the recovery that makes it installable. `manager` is parsed, verified and then refused: its
/// recovery path is not proven, and docs/device-management.md is explicit that an unproven
/// component must not be advertised. The refusal is a distinct reason token so the UI can say
/// why.
pub const component_app = "app";
pub const component_manager = "manager";
pub const component_base = "base";

/// The pinned release location. These are compile-time constants, not configuration:
/// the only thing a manifest contributes to a URL is the version (validated as
/// digits-and-dots) and the asset name (validated against the expected name for its
/// component). There is no arbitrary-URL fetcher anywhere in this path.
pub const release_owner = "pando85";
pub const release_repo = "GoHeishaMon";
pub const release_path_prefix = "/pando85/GoHeishaMon/releases/";
pub const release_latest_manifest = "manifest-stable.json";
pub const release_latest_signature = "manifest-stable.json.sig";
pub const release_asset_app = "goheishamon-mips-linux-softfloat";
pub const release_asset_manager = "goheishamon-manager-mips-linux-softfloat";
/// The signed base image: the generic CZ-TAW1B rootfs squashfs, published with its own
/// manifest and signature next to the app's. Only the console upload installs it; the device
/// never fetches it.
pub const release_asset_base = "goheishamon-base-cz-taw1b-rootfs.squashfs";
pub const release_base_manifest = "manifest-base-stable.json";
pub const release_base_signature = "manifest-base-stable.json.sig";
/// One rootfs slot on the CZ-TAW1B (mtd5 or mtd8). The base squashfs plus the preseeded overlay
/// tail gh_base_slot.sh appends must fit it, so the image itself is refused above the slot minus
/// the three 64 KiB erase blocks the tail needs at least. Below 1 MiB it is not a root image.
pub const base_slot_bytes = 6_619_136;
pub const min_base_bytes = 1024 * 1024;
pub const max_base_bytes = base_slot_bytes - 3 * 64 * 1024;
/// Base update floors. The base counter is the replay defence for base images; the app floor
/// is the app update-counter carried across a base switch, so a new slot cannot accept an app
/// release older than one the device already ran. Each is read from the overlay copy and the
/// read-only copy and the larger wins; both are strict decimal and a malformed one fails closed.
pub const base_counter_file = "/etc/gh/base-counter";
pub const base_counter_rom_file = "/rom/etc/gh/base-counter";
pub const app_floor_file = "/etc/gh/app-counter-floor";
pub const app_floor_rom_file = "/rom/etc/gh/app-counter-floor";
/// Every host this manager will ever open an outbound connection to, and the only
/// ones a redirect may name. `github.com` is the initial target (the stable asset
/// path); the two `objects`/`release-assets` names are GitHub's signed CDN for
/// release downloads. Documented in docs/m4-ota.md §4; adding one is a code change.
pub const release_hosts = [_][]const u8{
    "github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
    "raw.githubusercontent.com",
};
/// Only these may be contacted *first*; a redirect to any host in release_hosts is
/// allowed, so the CDN hop is possible but an off-list hop is not.
pub const release_initial_hosts = [_][]const u8{"github.com"};
pub const release_port: u16 = 443;
pub const max_redirect_hops = 4;
/// Outbound bounds for one fetch (one HTTPS connection, one range).
pub const release_connect_timeout_ms = 10_000;
pub const release_handshake_timeout_ms = 15_000;
pub const release_transfer_timeout_ms = 25_000;

/// The transfer budget for one step of a firmware download, which is deliberately shorter than
/// the general timeout: a fetch step runs inside the server loop, so the time it blocks is time
/// the console does not answer. Chunks are 64 KiB, so ten seconds is generous for a healthy
/// link and bounds the stall on a hostile or stalling one.
pub const release_download_timeout_ms = 10_000;
pub const max_response_head_bytes = 8 * 1024;
pub const max_response_headers = 32;
/// Bytes fetched per step. The download is a sequence of bounded steps so no request,
/// connection or busy loop can hold the manager away from the serial loop for long,
/// and so a killed process loses at most one chunk of work.
pub const download_chunk_bytes = 64 * 1024;
pub const download_step_min_ms = 200;
/// Bytes accepted per upload request: it must fit inside max_body_bytes together with
/// the field names, and the body bound is what an attacker actually runs into.
pub const upload_chunk_bytes = 40 * 1024;
pub const max_upload_chunks = max_artifact_bytes / upload_chunk_bytes + 1;

/// Rate limiting for release checks: a manual check at most this often, and an
/// automatic background check at this interval. Failures back off by doubling up to
/// release_check_backoff_max_ms, which is what keeps a device with no route to
/// GitHub from hammering the network every tick.
pub const release_check_min_interval_ms = 60 * 1000;
pub const release_check_interval_ms = 24 * 60 * 60 * 1000;
pub const release_check_backoff_max_ms = 60 * 60 * 1000;

/// R12: the shipped path no longer samples CPU time. Probation belongs to the root
/// transaction, and its only health criterion is the authenticated progress sampler
/// (update_progress.zig): kernel credentials, the supervisor's PID, the process start
/// ticks, the executable inode of the verified snapshot, this boot, and step counters that
/// advance inside a monotonic window. None of those is a CPU-time heuristic, and none of
/// them needs a broker, a heat pump or a network (docs/device-management.md "Health means
/// local daemon readiness... It does not require broker availability").
///
/// What is left here is the manager's *observation* budget: how often it asks root for the
/// transaction's state, and how long it waits for root to answer before it says so out loud.
/// The root window constants live in update_progress.zig.
pub const probe_interval_ms = 2_000;

/// How long the whole root-owned transaction may take before the manager stops believing it
/// will finish on its own: the sampler's window, twice (an unhealthy first window restores and
/// restarts, which is itself a restart of the collector), plus the bounded flash of one
/// candidate and two service restarts. It has to outlast the root's own budget or the manager
/// would report a stall for a transaction that was still working.
pub const trial_budget_ms = 180_000;

/// How long a dispatch waits for the detached transaction to publish its first durable state.
/// The dispatch is what a browser request is holding open; a transaction that has not claimed
/// within this window is reported as unacknowledged, never as accepted.
pub const trial_ack_wait_ms = 8_000;

/// How many times root retries a restoration that failed before it admits recovery is needed.
/// Bounded on purpose: an endless retry loop against a full or dying flash is worse than a
/// state the operator can see.
pub const trial_restore_retries = 3;

/// How long root waits between restoration attempts. Short: the failure this is meant to outlast
/// is a transient one (a busy overlay, a descriptor held by the dying collector), not a dead chip.
pub const trial_restore_backoff_ms = 250;

/// Storage gate. The device must be able to hold: the staged artifact, the live
/// artifact, and in the keep-previous case a third copy - plus room for the config,
/// identity, certificates, transaction records and the two free erase blocks JFFS2
/// needs to collect garbage. Measured numbers are in docs/m4-ota.md §5.
pub const update_flash_reserve_bytes = 128 * 1024;
pub const update_erase_reserve_blocks = 2;
pub const default_erase_block_bytes = 64 * 1024;

/// Maximum bytes of an update transaction record and of the known-good record.
pub const max_update_file_bytes = 4 * 1024;

pub const known_app_file_name = "known-app";
pub const stage_app_file_name = "stage-app";
/// One atomic handoff containing the raw 64-byte signature followed by the exact manifest.
pub const stage_evidence_file_name = "stage-evidence";
pub const previous_app_file_name = "app-previous";
pub const update_txn_file_name = "update-txn";

/// Where the live application binary is and what the immutable factory copy is.
/// On the device /usr/bin is the writable overlay (the squashfs file is shadowed by
/// the copy-up), /rom is the read-only squashfs: the factory app is therefore always
/// reachable, and restoring it never needs a partition write. Both are overridable
/// (`--app-live-path`, `--app-factory-path`) so the same code runs, unprivileged,
/// against a directory the test suite owns.
pub const default_app_live_path = "/usr/bin/goheishamon";
pub const default_app_factory_path = "/rom/usr/bin/goheishamon";
/// The board's own description of itself ("Qualcomm Atheros CUS531 reference board"). This is
/// reported as `board` and nothing else: it is the vendor's string, not an identity.
pub const default_model_file = "/tmp/sysinfo/model";
/// The model id this firmware is built for, compared against a release manifest's `models`.
/// One compiled-in value that the manager's own check and root's check both use, because the two
/// sides used to derive it separately (the board string here, a literal there) and could not
/// agree: every manual upload failed with `model-mismatch`.
pub const device_model = "cz-taw1b";
/// The version of the read-only base image, written by the factory build into the squashfs.
/// Both the manager (for /api/status and the manifest policy) and root (for the activation
/// policy) read this one path. It is read from /rom so that nothing on the writable overlay can
/// make the base look newer than the image the device actually booted.
pub const default_base_version_file = "/rom/etc/gh/base-version";
/// The version of the running collector as shipped in the image. The factory build writes it;
/// when an update commits, the manager prefers the committed record's version (see
/// api.zig's status handler), so this file only has to be right for the image as flashed.
pub const default_app_version_file = "/etc/gh/app-version";
pub const default_update_program = "/usr/bin/gh_update.sh";
/// What the update script reports back, in the same allowlisted shape as the other
/// root scripts (/tmp/gh-op-report): never a path or a value from a request.
pub const update_report_path = "/var/run/goheishamon-manager/gh-update-report";
pub const max_update_report_bytes = 2 * 1024;

/// Console base update (base_api.zig, base_install.zig). The manager stages the signed base
/// manifest, its hex signature and the uploaded image in its own 0700 directory on tmpfs (the
/// image is never written to flash before root has checked it); root copies the image into its
/// own 0700 work directory while hashing it, so nothing the manager does afterwards can change
/// the bytes that get written.
pub const base_stage_dir = "/tmp/ghm-base";
pub const base_stage_manifest = "manifest";
pub const base_stage_signature = "manifest.sig";
pub const base_stage_image = "rootfs.bin";
pub const base_work_dir = "/var/run/goheishamon-manager/base-work";
pub const base_install_report = "/var/run/goheishamon-manager/gh-base-install";
pub const base_status_report = "/var/run/goheishamon-manager/gh-base-status";
/// The bottom-LED mode (ledmode.zig): root's reading of `LedMode` in the collector config,
/// republished by every `led-mode-*` verb. The manager cannot read the config itself.
pub const led_mode_report = "/var/run/goheishamon-manager/gh-led-mode";
/// The root programs the base verbs run. Fixed paths, never request data.
pub const default_manager_program = "/usr/bin/goheishamon-manager";
pub const default_base_slot_program = "/usr/bin/gh_base_slot.sh";
pub const default_trial_commit_program = "/usr/bin/gh_trial_commit.sh";
/// The trial gate's countdown line (gh_trial_gate.sh), read by root's base-status verb.
pub const trial_gate_status_path = "/tmp/gh-trial-gate.status";
/// The trial gate's durable state: "trial", "factory" (a first install over USB, kept by the
/// first console sign-in) or "committed". Absent on a device no trial was ever armed on.
pub const trial_state_file = "/etc/gh/trial-state";
/// Between two attempts to keep a factory install after a sign-in.
pub const keep_retry_ms: u64 = 15 * 1000;
/// Writing and reading back a 6.3 MiB slot on this NOR flash takes a few minutes; the limit is
/// there to end a wedged write, not to hurry a slow one.
pub const base_write_timeout_ms: u64 = 15 * 60 * 1000;
pub const base_select_timeout_ms: u64 = 3 * 60 * 1000;
pub const base_status_timeout_ms: u64 = 30 * 1000;
/// Commit plus the status republish after it must fit the helper's scripted limit.
pub const base_commit_timeout_ms: u64 = 10 * 1000;
/// Time for the console to read "rebooting" before the board goes away.
pub const base_reboot_delay_ms: u64 = 4_000;
/// Headroom an upload must leave: the image is on tmpfs twice while root copies it, and the
/// device still has to run. Measured on the board: about 36 MiB available, about 30 MiB free
/// in /tmp, so a 5.3 MiB image passes with room to spare and a second concurrent copy does not.
pub const base_mem_margin_bytes: u64 = 8 * 1024 * 1024;
pub const base_tmp_margin_bytes: u64 = 2 * 1024 * 1024;
/// The time-sync marker: BusyBox ntpd runs /usr/bin/ghm-ntp-hook (-S) as root, and the hook
/// leaves this root-owned 0644 file once ntpd has set the clock from a server, and removes it
/// when ntpd reports it lost sync. tmpfs, so a reboot (no RTC: the clock restarts at the build
/// date) clears it. Only a uid-0, single-link regular file counts; see sys.rootMarker.
pub const clock_marker_path = "/var/run/ghm-clock-synced";
/// The console's copy of the system log tail. logd creates /tmp/log/messages root:root 0600,
/// which this uid cannot open, so the helper's `log-tail` operation reads it as root (and the
/// `.old` file logd rotates it to), redacts it with the manager's own redactor, and leaves
/// the result here as root:ghmmanager 0640. /var/run is root's 0755 tmpfs directory: nothing
/// but root can create a name in it. The manager asks at most once per refresh interval.
pub const log_tail_path = "/var/run/ghm-log-tail";
pub const log_tail_refresh_ms: u64 = 2_000;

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
pub const default_helper_socket = "/var/run/goheishamon-manager/helper.sock";
pub const default_app_init_script = "/etc/init.d/goheishamon";
pub const default_reboot_program = "/sbin/reboot";
pub const default_sync_program = "/bin/sync";
// R04: the helper no longer has a file-copy operation, so the two constants that named
// its source and destination are gone with it. `/etc/dropbear/authorized_keys` is now a
// path this program does not know about and cannot write: it is created by the factory
// build (FACTORY_SSH_KEYS_FILE) or by an owner with a preseeded overlay, and read only by
// the SSH server. `authkeys_file_name` below stays, for a different reason: it is the
// manager's own record of the owner key list that an enrollment bundle carried, written
// inside the manager's private state directory and never installed anywhere. It authorises
// nothing; /etc/init.d/dropbear is what decides whether root can log in.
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
pub const provision_network_file_name = "provision-network";
pub const provision_mqtt_file_name = "provision-mqtt";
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
/// The only directory a deployed import may hand a recovery credential to: the
/// mount usb_recovery.sh owns and verified. An arbitrary --export path is not
/// physical authorization.
pub const usb_mount_path = "/mnt/gh-recovery";

/// Where the recovery AP is configured. These live under /tmp (tmpfs) on purpose:
/// a recovery network must never be a persisted service, so nothing here can
/// survive a reboot and no failure can leave one enabled.
pub const ap_hostapd_conf_path = "/tmp/gh-recovery-hostapd.conf";
pub const ap_dhcp_conf_path = "/tmp/gh-recovery-udhcpd.conf";
pub const ap_pid_dir = "/tmp/gh-recovery-ap";
pub const boot_id_path = "/proc/sys/kernel/random/boot_id";
pub const effective_network_path = "/tmp/gh-effective-network";

/// W4 (R09): the live network baseline, in two places with two lifetimes.
///
/// `baseline_capture_path` is what the root side reports about the device *right now*:
/// a tmpfs file written by `gh_settings.sh baseline-network`, group-owned by the manager
/// so that uid can read a file that holds a passphrase, and gone at the next boot. Its
/// existence is the freshness proof — the alternative, a durable "last observed" file, is
/// exactly the stale baseline docs/settings-rollback.md §4.4 says must not be trusted.
///
/// `baseline_network_file_name` is the manager's own durable copy of that capture, made
/// only after it has parsed, validated and cross-checked it, and only ever for a device
/// whose live state the manager can actually represent (`apply_network_uci` refuses what
/// the capture could not round-trip). It is what a first remote change is allowed to roll
/// back to, and a factory reset or an owner replacement deletes it: a rotated PSK must not
/// outlive the ownership change that made it meaningless (docs/settings-rollback.md §4.5).
pub const baseline_capture_path = "/tmp/gh-baseline-network";
pub const baseline_network_file_name = "baseline-network";
pub const max_baseline_capture_bytes = 4 * 1024;
/// The capture's own header version. Separate from `settings_schema` on purpose: the payload
/// inside is a `ghm-net` record and is validated by the settings parser, but the envelope that
/// says who observed it and when is a different contract with a different lifetime.
pub const baseline_schema = 1;
/// How old a live capture may be when the manager adopts it. The manager asks for the capture
/// itself, immediately before the change, so anything older than this is not an answer to the
/// question "what is the device configured with right now" — it is an answer to a question
/// asked earlier, which is precisely the stale-baseline failure docs/settings-rollback.md §4.4
/// says must not be trusted.
pub const baseline_max_age_ms = 30 * 1000;

/// The service account the manager runs as, and the group the root side uses to hand a
/// group-readable report to it. Both come from `factory/factory.env` (`MGR_UID`/`MGR_GID`)
/// and are asserted by the factory build; naming them here is what lets the unprivileged
/// importer state the invariant it is checking instead of comparing against a literal.
///
/// The invariant `import-bundle` enforces is that this process *is* that uid and owns its
/// own state and identity trees. A root-run import would write records the running service
/// cannot read, which is not a failure the operator can see: the device accepts a new
/// password and then ignores it.
pub const manager_uid: u32 = 423;
pub const manager_gid: u32 = 423;

/// The collector's account (`GHM_UID` in factory/factory.env) and the directory its init
/// script makes `goheishamon:ghmmanager` 02750 for the records the manager may read
/// (src/collector.zig). A record there is believed only if this uid owns it.
pub const collector_uid: u32 = 422;
pub const default_collector_status_dir = "/var/run/goheishamon-status";

/// W4 (R11): the enrollment transaction's own durable records, in the state directory
/// at 0600 under the manager uid.
///
/// `enroll-journal` says which step of a credential replacement the device was in when it
/// stopped writing; `state-previous` and `keys-previous` are the pre-images the journal
/// promises to put back. They exist so an interrupted enrolment resolves to *one* owner —
/// the previous one or the new one — rather than to whatever mix of files survived. The
/// names are fixed constants and the journal is deleted on completion: absence is the
/// normal state, and a device that leaves one behind has unfinished work to report.
pub const enroll_journal_file_name = "enroll-journal";
pub const previous_state_file_name = "state-previous";
pub const previous_keys_file_name = "keys-previous";
pub const max_enroll_journal_bytes = 2 * 1024;
pub const enroll_journal_schema = 1;

/// Free bytes the state filesystem must have before an enrolment destroys anything, and
/// before a re-enrolment writes its handout. The numbers are the transaction's own worst
/// case, not a guess: state (8 KiB) + its pre-image (8 KiB) + keys (8 KiB) + pre-image
/// (8 KiB) + journal (2 KiB) + known/rollback/candidate settings (3 x 8 KiB) + two
/// transaction records (2 x 4 KiB), rounded up. Refusing at this reserve is what makes
/// "the credential is half-replaced because the flash filled mid-write" a case the device
/// never enters, rather than one it recovers from.
pub const enroll_reserve_bytes = 96 * 1024;
/// The same question for the stick the handout lands on: one bounded export file plus the
/// vfat cluster a partial write would leave behind.
pub const enroll_handout_reserve_bytes = 8 * 1024;

/// The privileged helper's M3 programs. All are operator-supplied absolute paths
/// fixed when the helper starts; no request data ever reaches them.
pub const default_settings_program = "/usr/bin/gh_settings.sh";
pub const default_ap_program = "/usr/bin/gh_recovery_ap.sh";
pub const default_reset_program = "/usr/bin/gh_factory_reset.sh";
/// v2.1.1: the root side of the SSH key request is the manager binary's own `sshkey-*` verbs
/// (sshkeys.zig). The helper reaches `sshkey-request` and `sshkey-report` only; the verb that
/// writes the key file, `sshkey-confirm`, is run by the button daemon and by nothing else.
pub const default_sshkey_program = "/usr/bin/goheishamon-manager";

/// Session cookie and CSRF transport names. The CSRF token is delivered only
/// through the authenticated API response, never through a readable cookie.
pub const session_cookie_name = "ghm_session";
pub const csrf_header_name = "X-GHM-CSRF";
/// The web password request made before any session exists (pwreset_api.zig): the cookie only the
/// browser that asked holds, and the header a cross-site form cannot send.
pub const password_request_cookie_name = "ghm_pwreq";
pub const password_request_header_name = "X-GHM-Password-Request";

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
    pub const update: u8 = 10; // M4: release verification or activation refused
};
