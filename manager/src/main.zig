//! goheishamon-manager entry point.
//!
//! Subcommands (every path is overridable so the same binary can be tested in a
//! temp directory on the host and on the device):
//!
//!   serve         HTTPS manager (status, access, honest placeholders)
//!   enroll        import a physically supplied USB bundle — there is no network
//!                 enrollment path, by design
//!   identity      report device id, certificate fingerprint and effective paths
//!   cert-export   copy the public certificate to a directory (USB trust)
//!   helper        privileged operation broker on a unix socket
//!   kdf-bench     measure PBKDF2 cost on this CPU (calibration, no secrets)
//!   release-info  print the release identity compiled into this build (no state, no keys)
//!   entropy-probe verify the entropy source; non-zero exit when unusable
//!
//! Fail-closed rules: no verified entropy means no key generation and no
//! serving; missing state means no login is possible; nothing here invents,
//! stores or transmits a default password.

const std = @import("std");
const app = @import("app.zig");
const ct = @import("ct.zig");
const sys = @import("sys.zig");
const kdf = @import("kdf.zig");
const entropy = @import("entropy.zig");
const identity = @import("identity.zig");
const runtime = @import("runtime.zig");
const server = @import("server.zig");
const status = @import("status.zig");
const helper = @import("helper.zig");
const config = @import("config.zig");
const recovery = @import("recovery.zig");
const bundle = @import("bundle.zig");
const trust = @import("trust.zig");
const manifest = @import("manifest.zig");
const https = @import("https.zig");

const usage =
    \\usage: goheishamon-manager <command> [options]
    \\
    \\Commands:
    \\  serve         serve the management UI
    \\  enroll        import a USB enrollment bundle (--bundle PATH); on an
    \\              enrolled device this refuses unless --confirm-replace
    \\              (all three refuse a state tree that is not this uid's: R02)
    \\  re-enroll     physical re-enrollment: --bundle PATH --witness PATH
    \\              (--export DIR writes the recovery handout back to the stick)
    \\  import-bundle the unattended enrollment path for usb_recovery.sh and the
    \\              first boot of a device-specific preseed: the same journaled
    \\              transaction as enroll/re-enroll, refuses to run as root, and
    \\              requires the state and identity directories to belong to the
    \\              unprivileged account that runs them (--bundle PATH
    \\              --witness PATH --export DIR)
    \\  factory-reset wipe the owner's credentials and secrets (--confirm ERASE)
    \\  identity      print device id and certificate fingerprint
    \\  cert-export   write the public certificate to a directory (--to DIR)
    \\  helper        run the privileged operation broker
    \\  helper-call   ask the running helper to do one operation
    \\  kdf-bench     measure PBKDF2 iterations for a target latency
    \\  release-info  print the release identity this build applies to updates
    \\  entropy-probe check the entropy source (exit 3 when unusable)
    \\  sshkey-request, sshkey-report, sshkey-confirm --press-ms N
    \\                root only: the physically confirmed SSH key change (the
    \\                helper runs the first two, the button daemon the third)
    \\  password-request, password-report, password-confirm --press-ms N
    \\                root only: a web password set from the login page and confirmed
    \\                with WPS (the helper runs the first two, the button daemon the
    \\                third)
    \\  base-preseed  root only: build the inactive slot's overlay tail from the live
    \\                state (--squashfs-bytes N --out PATH [--trial-window S])
    \\  base-install, base-install-legacy, base-status, base-commit,
    \\  base-commit-factory
    \\                root only: the console base update (the helper runs these)
    \\
    \\Common options:
    \\  --identity-dir DIR   (default /etc/gh/identity)
    \\  --state-dir DIR      (default /etc/gh/manager)
    \\  --hostname NAME      (default goheishamon)
    \\  --urandom PATH       entropy device (default /dev/random; flag name kept
    \\                       for operator compatibility — R10 requires the
    \\                       kernel-credited source on Linux 3.14)
    \\  --min-entropy BITS   accepted for compatibility; gates nothing (the
    \\                       seed file or 32 /dev/random bytes are required)
    \\  --kdf-iters N        PBKDF2 iterations (default from calibration)
    \\
    \\serve:        --bind ADDR --port N --log-path FILE [--log-tail FILE]
    \\              [--max-connections N]
    \\              [--collector-status-dir DIR] (default /var/run/goheishamon-status)
    \\              [--sshkey-report PATH] (test override: a report there is
    \\              believed only when this uid wrote it)
    \\              [--password-report PATH] (the same override, for the report
    \\              of a password request)
    \\              [--txn-window MS] (--txn-window is a test override only: no
    \\              request or API parameter can set the confirmation window)
    \\enroll:       --bundle PATH [--confirm-replace] [--kdf-iters N]
    \\re-enroll:    --bundle PATH --witness PATH [--export DIR] [--kdf-iters N]
    \\factory-reset: --confirm ERASE
    \\helper:       --socket PATH --allow-uid UID [--allow-uid UID ...]
    \\              [--require-exe PATH] [--dry-run] [--max-connections N]
    \\              [--settings-script PATH] [--ap-script PATH]
    \\              [--reset-script PATH] [--update-script PATH]
    \\              [--app-init-script PATH] [--log-path FILE] [--log-tail FILE]
    \\              [--sshkey-program PATH] [--manager-program PATH]
    \\helper-call:  --op NAME [--socket PATH]
    \\kdf-bench:    --target-ms N
    \\release-info: (no options)
    \\
;

pub const Error = error{Usage};

const Args = struct {
    identity_dir: []const u8 = app.default_identity_dir,
    state_dir: []const u8 = app.default_state_dir,
    hostname: []const u8 = app.default_hostname,
    bind: []const u8 = app.default_bind,
    port: u16 = app.default_port,
    bundle: []const u8 = "",
    dest: []const u8 = "",
    socket: []const u8 = app.default_helper_socket,
    op: []const u8 = "",
    urandom: []const u8 = "/dev/random",
    min_entropy: u64 = 256,
    kdf_iters: u32 = app.kdf_default_iters,
    target_ms: u64 = 400,
    max_connections: ?usize = null,
    dry_run: bool = false,
    require_exe: [:0]const u8 = "",
    allow_uids: [4]u32 = [_]u32{0} ** 4,
    allow_count: usize = 0,
    log_path: []const u8 = app.default_log_path,
    /// `--log-tail`: root's redacted copy of the log tail. The helper writes it, serve reads it.
    log_tail_path: []const u8 = app.log_tail_path,
    /// `enroll --confirm-replace`: an operator who is already on the device
    /// console (SSH with a key, or the recovery shell) may replace the existing
    /// credential and key list. There is no remote equivalent.
    confirm_replace: bool = false,
    /// M3: path of the physical-presence witness (on a device, /tmp/gh-recovery-witness, written
    /// by usb_recovery.sh). Passed explicitly; `re-enroll` refuses without it.
    witness: []const u8 = "",
    /// `--confirm ERASE`: the destructive acknowledgement for factory-reset. There
    /// is no default: an unquoted word the operator had to read.
    confirm_word: []const u8 = "",
    /// Confirmation window override, for the black-box suite only (120 s is longer
    /// than a test should wait). 0 means the documented default.
    txn_window: u64 = 0,
    /// Root scripts the helper is allowed to run (packaged defaults).
    settings_script: [:0]const u8 = "",
    ap_script: [:0]const u8 = "",
    reset_script: [:0]const u8 = "",
    /// The release script the helper may run for an activation (`--update-script`). A path, so
    /// it is a pointer into a static buffer like the others rather than a slice of `Args`.
    update_script: [:0]const u8 = "",
    /// The application's init script (`--app-init-script`), which activation restarts the
    /// application through. Same shape and same reason as the others: packaged default,
    /// operator override at startup, never a value that arrives on the wire.
    app_init_script: [:0]const u8 = "",
    /// `re-enroll --export DIR`: where to write the recovery handout (the new AP
    /// credential and the fingerprint), on the same stick the bundle came from.
    export_dir: []const u8 = "",
    // M4: the release surface. These are values, not slices, because `Args` is passed by
    // value: a slice into this struct's own buffer would point into the copy it was made
    // from. The strings are read out of `release_store` after parsing.
    app_live_path: []const u8 = app.default_app_live_path,
    app_factory_path: []const u8 = app.default_app_factory_path,
    stage_dir: []const u8 = "",
    stage_limit: u64 = 0,
    channel: []const u8 = "stable",
    model_file: []const u8 = app.default_model_file,
    base_version_file: []const u8 = app.default_base_version_file,
    app_version_file: []const u8 = app.default_app_version_file,
    collector_dir: []const u8 = app.default_collector_status_dir,
    ca_file: []const u8 = "",
    clock_ok: bool = false,
    release_port: u16 = app.release_port,
    update_report: []const u8 = "",
    update_status_path: []const u8 = "",
    update_counter_path: []const u8 = "",
    /// v2.1.1: the program the helper runs for `ssh-key-request` / `ssh-key-report`
    /// (packaged: this binary), and where serve reads the root-written report (test only).
    sshkey_program: [:0]const u8 = "",
    manager_program: [:0]const u8 = "",
    sshkey_report: []const u8 = "",
    /// The same override for root's report of a password request (pwreset.zig).
    password_report: []const u8 = "",
};

/// Startup-only release material, held in module scope so the slices handed to the runtime
/// outlive the `Args` copy they were parsed into. Bounded like everything else: four extra
/// trust anchors and four address overrides, no more.
const ReleaseArgs = struct {
    anchor_paths: [trust.max_extra_keys][256]u8 = [_][256]u8{[_]u8{0} ** 256} ** trust.max_extra_keys,
    anchor_lens: [trust.max_extra_keys]usize = [_]usize{0} ** trust.max_extra_keys,
    anchor_count: usize = 0,
    hosts: [4][64]u8 = [_][64]u8{[_]u8{0} ** 64} ** 4,
    ips: [4][128]u8 = [_][128]u8{[_]u8{0} ** 128} ** 4,
    host_lens: [4]usize = [_]usize{0} ** 4,
    ip_lens: [4]usize = [_]usize{0} ** 4,
    resolve_count: usize = 0,

    fn mappings(self: *ReleaseArgs) []https.Mapping {
        var i: usize = 0;
        while (i < self.resolve_count and i < resolve_maps.len) : (i += 1) {
            resolve_maps[i] = .{
                .host = self.hosts[i][0..self.host_lens[i]],
                .ip = self.ips[i][0..self.ip_lens[i]],
            };
        }
        return resolve_maps[0..self.resolve_count];
    }
};

var release_args: ReleaseArgs = .{};
var resolve_maps: [4]https.Mapping = [_]https.Mapping{.{ .host = "", .ip = "" }} ** 4;

fn parseArgs(it: *std.process.Args.Iterator) Error!Args {
    var a = Args{};
    while (it.next()) |arg| {
        // Every option that takes a value must find that value; a missing one is
        // a usage error rather than a silent default.
        if (eq(arg, "--identity-dir")) {
            a.identity_dir = val(it) catch return error.Usage;
        } else if (eq(arg, "--state-dir")) {
            a.state_dir = val(it) catch return error.Usage;
        } else if (eq(arg, "--hostname")) {
            a.hostname = val(it) catch return error.Usage;
            if (!validHostname(a.hostname)) return error.Usage;
        } else if (eq(arg, "--bind")) {
            a.bind = val(it) catch return error.Usage;
        } else if (eq(arg, "--port")) {
            a.port = ct.parseU16Strict(val(it) catch return error.Usage) orelse return error.Usage;
        } else if (eq(arg, "--bundle")) {
            a.bundle = val(it) catch return error.Usage;
        } else if (eq(arg, "--to")) {
            a.dest = val(it) catch return error.Usage;
        } else if (eq(arg, "--socket")) {
            a.socket = val(it) catch return error.Usage;
        } else if (eq(arg, "--op")) {
            a.op = val(it) catch return error.Usage;
        } else if (eq(arg, "--urandom")) {
            a.urandom = val(it) catch return error.Usage;
        } else if (eq(arg, "--min-entropy")) {
            a.min_entropy = ct.parseU64Strict(val(it) catch return error.Usage, 1 << 20) orelse return error.Usage;
        } else if (eq(arg, "--kdf-iters")) {
            const n = ct.parseU64Strict(val(it) catch return error.Usage, app.kdf_max_iters) orelse return error.Usage;
            if (n < app.kdf_min_iters) return error.Usage;
            a.kdf_iters = @intCast(n);
        } else if (eq(arg, "--target-ms")) {
            a.target_ms = ct.parseU64Strict(val(it) catch return error.Usage, 10_000) orelse return error.Usage;
        } else if (eq(arg, "--log-path")) {
            a.log_path = val(it) catch return error.Usage;
        } else if (eq(arg, "--log-tail")) {
            a.log_tail_path = val(it) catch return error.Usage;
        } else if (eq(arg, "--max-connections")) {
            a.max_connections = ct.parseUsize(val(it) catch return error.Usage, 100_000) orelse return error.Usage;
        } else if (eq(arg, "--allow-uid")) {
            if (a.allow_count >= a.allow_uids.len) return error.Usage;
            const n = ct.parseU64Strict(val(it) catch return error.Usage, std.math.maxInt(u32)) orelse return error.Usage;
            a.allow_uids[a.allow_count] = @intCast(n);
            a.allow_count += 1;
        } else if (eq(arg, "--require-exe")) {
            a.require_exe = it.next() orelse return error.Usage;
        } else if (eq(arg, "--dry-run")) {
            a.dry_run = true;
        } else if (eq(arg, "--confirm-replace")) {
            a.confirm_replace = true;
        } else if (eq(arg, "--witness")) {
            a.witness = val(it) catch return error.Usage;
        } else if (eq(arg, "--confirm")) {
            a.confirm_word = val(it) catch return error.Usage;
        } else if (eq(arg, "--txn-window")) {
            a.txn_window = ct.parseU64Strict(val(it) catch return error.Usage, app.txn_window_ms) orelse return error.Usage;
        } else if (eq(arg, "--app-live-path")) {
            a.app_live_path = val(it) catch return error.Usage;
            if (a.app_live_path.len >= 512) return error.Usage;
        } else if (eq(arg, "--app-factory-path")) {
            a.app_factory_path = val(it) catch return error.Usage;
            if (a.app_factory_path.len >= 512) return error.Usage;
        } else if (eq(arg, "--stage-dir")) {
            a.stage_dir = val(it) catch return error.Usage;
            if (a.stage_dir.len >= 512) return error.Usage;
        } else if (eq(arg, "--stage-limit")) {
            a.stage_limit = ct.parseU64Strict(val(it) catch return error.Usage, app.max_artifact_bytes) orelse return error.Usage;
        } else if (eq(arg, "--channel")) {
            a.channel = val(it) catch return error.Usage;
            // An unknown channel is a typo, and a typo that silently became "stable" would
            // install releases the operator never meant to follow.
            if (manifest.Channel.parse(a.channel) == null) return error.Usage;
        } else if (eq(arg, "--model-file")) {
            a.model_file = val(it) catch return error.Usage;
        } else if (eq(arg, "--base-version-file")) {
            a.base_version_file = val(it) catch return error.Usage;
        } else if (eq(arg, "--app-version-file")) {
            a.app_version_file = val(it) catch return error.Usage;
        } else if (eq(arg, "--collector-status-dir")) {
            a.collector_dir = val(it) catch return error.Usage;
            if (a.collector_dir.len == 0 or a.collector_dir.len >= 256) return error.Usage;
        } else if (eq(arg, "--release-ca")) {
            a.ca_file = val(it) catch return error.Usage;
            if (a.ca_file.len >= 512) return error.Usage;
        } else if (eq(arg, "--release-port")) {
            a.release_port = ct.parseU16Strict(val(it) catch return error.Usage) orelse return error.Usage;
            // A release fetch to an unprivileged port is only ever a test: refusing 80 and any
            // other number here keeps "we talked to GitHub over TLS on 443" true on a device.
            if (a.release_port != app.release_port and a.release_port < 1024) return error.Usage;
        } else if (eq(arg, "--update-report")) {
            a.update_report = val(it) catch return error.Usage;
            if (a.update_report.len == 0 or a.update_report.len >= 512) return error.Usage;
        } else if (eq(arg, "--update-status-path")) {
            a.update_status_path = val(it) catch return error.Usage;
            if (a.update_status_path.len == 0 or a.update_status_path.len >= 512) return error.Usage;
        } else if (eq(arg, "--update-counter-path")) {
            a.update_counter_path = val(it) catch return error.Usage;
            if (a.update_counter_path.len == 0 or a.update_counter_path.len >= 512) return error.Usage;
        } else if (eq(arg, "--release-clock")) {
            a.clock_ok = true;
        } else if (eq(arg, "--release-anchor")) {
            addAnchor(val(it) catch return error.Usage) catch return error.Usage;
        } else if (eq(arg, "--resolve")) {
            addResolve(val(it) catch return error.Usage) catch return error.Usage;
        } else if (eq(arg, "--export")) {
            a.export_dir = val(it) catch return error.Usage;
        } else if (eq(arg, "--settings-script")) {
            a.settings_script = it.next() orelse return error.Usage;
        } else if (eq(arg, "--ap-script")) {
            a.ap_script = it.next() orelse return error.Usage;
        } else if (eq(arg, "--reset-script")) {
            a.reset_script = it.next() orelse return error.Usage;
        } else if (eq(arg, "--update-script")) {
            a.update_script = it.next() orelse return error.Usage;
            if (a.update_script.len == 0 or a.update_script.len >= 512) return error.Usage;
        } else if (eq(arg, "--app-init-script")) {
            a.app_init_script = it.next() orelse return error.Usage;
            if (a.app_init_script.len == 0 or a.app_init_script.len >= 512) return error.Usage;
        } else if (eq(arg, "--manager-program")) {
            a.manager_program = it.next() orelse return error.Usage;
            if (a.manager_program.len == 0 or a.manager_program.len >= 512) return error.Usage;
        } else if (eq(arg, "--sshkey-program")) {
            a.sshkey_program = it.next() orelse return error.Usage;
            if (a.sshkey_program.len == 0 or a.sshkey_program.len >= 512) return error.Usage;
        } else if (eq(arg, "--sshkey-report")) {
            a.sshkey_report = val(it) catch return error.Usage;
            if (a.sshkey_report.len == 0 or a.sshkey_report.len >= 256) return error.Usage;
        } else if (eq(arg, "--password-report")) {
            a.password_report = val(it) catch return error.Usage;
            if (a.password_report.len == 0 or a.password_report.len >= 256) return error.Usage;
        } else if (eq(arg, "--help") or eq(arg, "-h")) {
            return error.Usage;
        } else {
            return error.Usage;
        }
    }
    return a;
}

fn val(it: *std.process.Args.Iterator) Error![]const u8 {
    return it.next() orelse error.Usage;
}

fn eq(a: []const u8, b: []const u8) bool {
    return std.mem.eql(u8, a, b);
}

/// RFC-1123-ish hostname: letters, digits, hyphen, dot; no leading/trailing
/// hyphen. It becomes a certificate SAN, so it is validated, not sanitised.
pub fn validHostname(h: []const u8) bool {
    if (h.len < 1 or h.len > 63) return false;
    if (h[0] == '-' or h[h.len - 1] == '-' or h[h.len - 1] == '.') return false;
    var dots: usize = 0;
    for (h) |ch| {
        switch (ch) {
            'a'...'z', 'A'...'Z', '0'...'9', '-' => {},
            '.' => dots += 1,
            else => return false,
        }
    }
    return dots <= 4;
}

var out_buf: [512]u8 = undefined;

fn printLine(line: []const u8) void {
    sys.writeAll(1, line) catch {};
}

fn printKV(keys: []const []const u8, vals: []const []const u8) void {
    var n: usize = 0;
    for (keys, 0..) |k, i| {
        const l = std.fmt.bufPrint(out_buf[n..], "{s}={s}\n", .{ k, vals[i] }) catch break;
        n += l.len;
    }
    printLine(out_buf[0..n]);
}

var runtime_store: runtime.Runtime = undefined;
var identity_opts: identity.Options = undefined;

/// prepare() hands slices of these to the long-lived Runtime, so they must
/// outlive the function: fixed buffers, allocated once, never reallocated.
var prepare_id_buf: [128]u8 = undefined;
var prepare_path_buf: [512]u8 = undefined;
var running: bool = true;

pub fn main(init: std.process.Init.Minimal) !u8 {
    var it = init.args.iterate();
    const cmd = it.next() orelse ""; // argv[0]
    _ = cmd;
    const command = it.next() orelse {
        printLine(usage);
        return app.Exit.usage;
    };

    // This must run at S22 before the collector is registered, independent
    // of management enrollment, TLS, entropy and the manager journal.
    if (eq(command, "recover-collector-at-boot")) {
        if (it.next() != null) return app.Exit.usage;
        return if (@import("update_root.zig").recoverBoot()) app.Exit.ok else app.Exit.update;
    }

    // Internal fixed-argument copy used by the privileged MQTT settings helper.
    if (eq(command, "mqtt-material")) {
        const kind = it.next() orelse return app.Exit.usage;
        if (it.next() != null) return app.Exit.usage;
        return if (@import("mqtt_material.zig").copyToStdout(kind)) app.Exit.ok else app.Exit.usage;
    }

    // Root-only bounded snapshot of a fixed settings record. No arbitrary path.
    if (eq(command, "settings-material")) {
        const kind = it.next() orelse return app.Exit.usage;
        if (it.next() != null) return app.Exit.usage;
        return if (@import("mqtt_material.zig").copySettingsToStdout(kind)) app.Exit.ok else app.Exit.usage;
    }

    // R03: the root-only updater commands, dispatched to `update_root.zig` over fixed paths. Four of
    // them, and the middle one is not reachable from any request: `update-trial-run` is the role the
    // dispatcher's detached runner re-execs itself into, which is how a transaction keeps running
    // after the helper, the manager and the browser tab that started it are all gone.
    //
    // The two steps that used to live here (`update-activate`, `update-commit`) are removed rather
    // than deprecated: an operation the unprivileged manager can call is an operation whose ordering
    // it can get wrong, and the ordering was the bug.
    if (eq(command, "update-trial")) {
        if (it.next() != null) return app.Exit.usage;
        if (refuseNonRoot()) return app.Exit.config;
        return update_root.dispatchTrial();
    }
    if (eq(command, "update-trial-run")) {
        if (it.next() != null) return app.Exit.usage;
        if (refuseNonRoot()) return app.Exit.config;
        return if (update_root.trialRunner()) app.Exit.ok else app.Exit.update;
    }
    if (eq(command, "update-restore")) {
        if (it.next() != null) return app.Exit.usage;
        if (refuseNonRoot()) return app.Exit.config;
        return update_root.restoreTrial();
    }
    if (eq(command, "update-status")) {
        if (it.next() != null) return app.Exit.usage;
        if (refuseNonRoot()) return app.Exit.config;
        return cmdUpdateStatus();
    }

    // v2.1.1: the root side of a physically confirmed SSH key change (sshkeys.zig). Its own
    // options, its own exit codes, no entropy, no state: it only moves one request file and,
    // for `sshkey-confirm`, one key line.
    if (std.mem.startsWith(u8, command, "sshkey-")) return @import("sshkeys.zig").cli(command, &it);

    // The root side of a web password set from the login page and confirmed with WPS
    // (pwreset.zig): it moves one small record that holds nothing secret.
    if (@import("pwreset.zig").isVerb(command)) return @import("pwreset.zig").cli(command, &it);

    // A/B base update: the root-only verb that builds the inactive slot's overlay tail from
    // the device's own live state (base_preseed.zig). Its own options and exit codes, no
    // entropy, no state writes: it reads a fixed table of files and creates one new file.
    if (eq(command, "base-preseed")) return @import("base_preseed.zig").cli(&it);
    // The console base update's root verbs (base_install.zig): the helper reaches
    // `base-install[-legacy]`, `base-status` and `base-commit[-factory]`; the `-run` forms are the
    // detached runner the dispatcher re-execs into and are reachable from no request.
    if (@import("base_install.zig").isVerb(command)) return @import("base_install.zig").cli(command, &it);
    // The console's bottom-LED setting (ledmode.zig): `led-mode-{link,network,off}` set the one
    // `LedMode` line of the collector config to the mode the verb names, `led-mode-status` only
    // republishes root's reading of it. No argument reaches the file.
    if (@import("ledmode.zig").isVerb(command)) return @import("ledmode.zig").cli(command, &it);

    const a = parseArgs(&it) catch {
        printLine(usage);
        return app.Exit.usage;
    };

    ignoreSigPipe();
    watchSignals();
    entropy.setRandomPath(a.urandom);

    if (eq(command, "entropy-probe")) return cmdEntropyProbe(a);
    if (eq(command, "kdf-bench")) return cmdKdfBench(a);
    // Read-only, no state and no key material: this may run on a build host before entropy
    // has any reason to be needed, and a release build must be able to ask it.
    if (eq(command, "release-info")) return cmdReleaseInfo(a);
    if (eq(command, "helper")) return cmdHelper(a);
    if (eq(command, "helper-call")) return cmdHelperCall(a);
    // Read-only verbs: copying the public certificate, and reporting an identity that already
    // exists. Neither mints, signs or stores anything, so neither waits for entropy: as root, on a
    // board whose seed file belongs to the service account, the wait was the full /dev/random
    // collection (about 76 s) just to print a fingerprint. A missing identity still falls through
    // to the entropy gate below, because reporting it means creating it.
    if (eq(command, "cert-export")) return cmdCertExport(a);
    if (eq(command, "identity") and identity.present(a.identity_dir)) return cmdIdentity(a, false);

    // Everything below can touch key material, so entropy comes first: fail
    // closed instead of generating anything from an unseeded source. The seed file
    // the last start left in the state directory makes this immediate; without one
    // it waits for 32 kernel-credited bytes (docs/m2-manager.md).
    entropy.setSeedDir(a.state_dir);
    entropy.init(a.min_entropy) catch {
        sys.logMsg("manager", "entropy unavailable: refusing to start");
        return app.Exit.entropy;
    };
    defer entropy.deinit();

    if (eq(command, "enroll")) return cmdEnroll(a);
    if (eq(command, "identity")) return cmdIdentity(a, true);
    if (eq(command, "serve")) return cmdServe(a);
    if (eq(command, "re-enroll")) return cmdReEnroll(a);
    if (eq(command, "import-bundle")) return cmdImportBundle(a);
    if (eq(command, "factory-reset")) return cmdFactoryReset(a);

    printLine(usage);
    return app.Exit.usage;
}

/// SIGPIPE must stay masked: a client that hangs up mid-response would otherwise
/// kill the manager. The value is 1 (SIG_IGN), which is not a function pointer,
/// so it comes from std's own constant rather than a macro.
fn ignoreSigPipe() void {
    var sa = std.mem.zeroes(std.posix.Sigaction);
    sa.handler = .{ .handler = std.posix.SIG.IGN };
    std.posix.sigaction(.PIPE, &sa, null);
}

fn onTerm(sig: std.posix.SIG) callconv(.c) void {
    _ = sig;
    running = false;
}

fn watchSignals() void {
    var sa = std.mem.zeroes(std.posix.Sigaction);
    sa.handler = .{ .handler = onTerm };
    std.posix.sigaction(.TERM, &sa, null);
    std.posix.sigaction(.INT, &sa, null);
}

fn cmdEntropyProbe(a: Args) u8 {
    // Let init() handle the actual entropy collection with bounded retries.
    // Don't pre-gate on pool estimate - init() will wait for entropy to accumulate.
    entropy.init(a.min_entropy) catch {
        printLine("entropy-probe: FAIL init failed\n");
        return app.Exit.entropy;
    };
    defer entropy.deinit();

    var x: [32]u8 = undefined;
    var y: [32]u8 = undefined;
    entropy.randomBytes(&x) catch {
        printLine("entropy-probe: FAIL randomBytes failed\n");
        return app.Exit.entropy;
    };
    entropy.randomBytes(&y) catch {
        printLine("entropy-probe: FAIL randomBytes failed\n");
        return app.Exit.entropy;
    };
    if (std.mem.eql(u8, &x, &y)) {
        printLine("entropy-probe: FAIL identical output\n");
        return app.Exit.entropy;
    }
    printLine("entropy-probe: ok\n");
    return app.Exit.ok;
}

fn cmdKdfBench(a: Args) u8 {
    entropy.init(a.min_entropy) catch {
        printLine("kdf-bench: entropy unavailable\n");
        return app.Exit.entropy;
    };
    defer entropy.deinit();
    const measured = kdf.calibrate(a.target_ms, app.kdf_min_iters, app.kdf_max_iters) catch {
        printLine("kdf-bench: calibration failed\n");
        return app.Exit.entropy;
    };
    const line = std.fmt.bufPrint(&out_buf, "kdf-bench: iters={d} target_ms={d}\n", .{ measured, a.target_ms }) catch
        return app.Exit.usage;
    printLine(line);
    // One extra timed evaluation so the number is auditable in the test log.
    var out: [app.kdf_out_bytes]u8 = undefined;
    const t0 = sys.monotonicMs();
    kdf.derive(&out, "calibration-password", "0123456789abcdef", measured) catch return app.Exit.entropy;
    const ms = sys.monotonicMs() -% t0;
    const line2 = std.fmt.bufPrint(&out_buf, "kdf-bench: sample_ms={d}\n", .{ms}) catch return app.Exit.usage;
    printLine(line2);
    return app.Exit.ok;
}

/// The release identity as `key=value` lines. Kept as a pure formatter so the exact text a
/// release tool must parse is something a test can pin, rather than a side effect of printing.
///
/// These are the strings a manifest is measured against on the device: a bundle whose `target` or
/// asset name differs by one character from what this build compiled in is refused by every
/// device, and the refusal looks like a bad release rather than a drifted shell variable. So the
/// values are read from the binary that applies them instead of being repeated in a script.
fn releaseInfoText(out: []u8) ?[]const u8 {
    // Joined into its own buffer: `out` is the destination of the text below, and copying a slice
    // out of the buffer being written into is the aliasing bug this whole file keeps avoiding.
    var hosts: [512]u8 = undefined;
    var hosts_len: usize = 0;
    for (app.release_hosts, 0..) |h, i| {
        if (i != 0) {
            if (hosts_len + 1 > hosts.len) return null;
            hosts[hosts_len] = ',';
            hosts_len += 1;
        }
        if (hosts_len + h.len > hosts.len) return null;
        @memcpy(hosts[hosts_len..][0..h.len], h);
        hosts_len += h.len;
    }
    const fmt = "schema=ghm-release-info-v1\n" ++ "target={s}\n" ++ "component_allowed=app\n" ++ "channel_allowed=stable\n" ++ "release_prefix={s}\n" ++ "latest_manifest={s}\n" ++ "latest_signature={s}\n" ++ "asset_app={s}\n" ++ "asset_unproven={s}\n" ++ "hosts={s}\n" ++ "port={d}\n" ++ "max_manifest_bytes={d}\n" ++ "signature_bytes={d}\n" ++ "chunk_bytes={d}\n" ++ "anchor={s}\n" ++ "anchor_extra={d}\n" ++ "asset_base={s}\n" ++ "base_manifest={s}\n" ++ "base_signature={s}\n" ++ "base_model={s}\n" ++ "base_min_bytes={d}\n" ++ "base_max_bytes={d}\n";
    const text = std.fmt.bufPrint(out, fmt, .{
        app.target_id,
        app.release_path_prefix,
        app.release_latest_manifest,
        app.release_latest_signature,
        app.release_asset_app,
        app.release_asset_manager,
        hosts[0..hosts_len],
        app.release_port,
        app.max_manifest_bytes,
        trust.sig_bytes,
        app.upload_chunk_bytes,
        trust.keys[0].id(),
        trust.extraCount(),
        app.release_asset_base,
        app.release_base_manifest,
        app.release_base_signature,
        app.device_model,
        app.min_base_bytes,
        app.max_base_bytes,
    }) catch return null;
    return text;
}

fn cmdReleaseInfo(a: Args) u8 {
    _ = a;
    var buf: [4096]u8 = undefined;
    const text = releaseInfoText(&buf) orelse return app.Exit.usage;
    printLine(text);
    return app.Exit.ok;
}

fn cmdHelper(a: Args) u8 {
    var policy: helper.Policy = .{};
    policy.allow_uids = a.allow_uids;
    policy.allow_count = a.allow_count;
    policy.dry_run = a.dry_run;
    policy.require_exe = a.require_exe.ptr;
    if (a.settings_script.len > 0) policy.paths.settings = a.settings_script;
    if (a.ap_script.len > 0) policy.paths.ap = a.ap_script;
    if (a.reset_script.len > 0) policy.paths.reset = a.reset_script;
    if (a.update_script.len > 0) policy.paths.update = a.update_script;
    if (a.app_init_script.len > 0) policy.paths.app_init = a.app_init_script;
    policy.log_path = a.log_path;
    policy.log_tail_path = a.log_tail_path;
    if (a.sshkey_program.len > 0) policy.paths.sshkey = a.sshkey_program;
    if (a.manager_program.len > 0) policy.paths.manager = a.manager_program;
    // The helper is started by the init system with explicit uids. Refusing to
    // start without any is the fail-closed default.
    if (a.allow_count == 0) {
        printLine("helper: refusing to start without --allow-uid\n");
        return app.Exit.config;
    }
    _ = helper.serve(a.socket, policy, a.max_connections) catch {
        printLine("helper: cannot bind socket\n");
        return app.Exit.config;
    };
    return app.Exit.ok;
}

/// One helper operation, asked over the unix socket. This is also the forced
/// command for management keys in authorized_keys, so it must work with no
/// arguments beyond --op: the SSH key's command= line is fixed text.
fn cmdHelperCall(a: Args) u8 {
    const op = helper.parseOp(a.op) orelse {
        printLine("helper-call: --op NAME is required (see --help)\n");
        return app.Exit.usage;
    };
    const res = helper.call(a.socket, op);
    const line = std.fmt.bufPrint(&out_buf, "helper-call: {s} {s}\n", .{ op.name(), res.code() }) catch
        return app.Exit.config;
    printLine(line);
    return switch (res) {
        .ok => app.Exit.ok,
        .denied => app.Exit.config,
        .failed => app.Exit.config,
    };
}

/// Read the M1 device id, make sure an HTTPS identity exists, load state.
/// The whole command line, translated into the runtime's startup facts. A function rather than
/// a literal inside `prepare` for one reason: every field of it is a flag an operator can pass,
/// and a flag that is parsed and then dropped on the floor is worse than a flag that does not
/// exist -- the manager would report it is using one report file while reading another. Kept
/// pure so a test can compare "flag given" with "config says" without touching a filesystem.
fn runtimeConfig(a: Args) runtime.Runtime.Config {
    return .{
        .state_dir = a.state_dir,
        .identity_dir = a.identity_dir,
        .hostname = a.hostname,
        .helper_socket = a.socket,
        .kdf_iters = a.kdf_iters,
        .log_path = a.log_path,
        .log_tail_path = a.log_tail_path,
        .app_live_path = a.app_live_path,
        .app_factory_path = a.app_factory_path,
        .stage_dir = if (a.stage_dir.len > 0) a.stage_dir else a.state_dir,
        .update_report = if (a.update_report.len > 0) a.update_report else app.update_report_path,
        .update_status_path = if (a.update_status_path.len > 0) a.update_status_path else update_verify.status_path,
        .update_counter_path = if (a.update_counter_path.len > 0) a.update_counter_path else update_verify.counter_path,
        .stage_limit_bytes = if (a.stage_limit > 0) a.stage_limit else null,
        .ca_file = a.ca_file,
        .resolves = release_args.mappings(),
        .release_port = a.release_port,
        .channel = manifest.Channel.parse(a.channel) orelse .stable,
        .clock_ok = a.clock_ok,
        .model_file = a.model_file,
        .base_version_file = a.base_version_file,
        .app_version_file = a.app_version_file,
        .collector_dir = a.collector_dir,
        // A report path other than the packaged one exists only for the host suites, which have
        // no root: there the report is believed when this uid wrote it. On a device the flag is
        // absent and only root's report (root:ghmmanager 0640) is believed.
        .sshkey_report = if (a.sshkey_report.len > 0) a.sshkey_report else @import("sshkeys.zig").default_report_path,
        .sshkey_report_uid = if (a.sshkey_report.len > 0) sys.uidSelf() else 0,
        .sshkey_report_gid = if (a.sshkey_report.len > 0) sys.gidSelf() else app.manager_gid,
        .password_report = if (a.password_report.len > 0) a.password_report else @import("pwreset.zig").default_report_path,
        .password_report_uid = if (a.password_report.len > 0) sys.uidSelf() else 0,
        .password_report_gid = if (a.password_report.len > 0) sys.gidSelf() else app.manager_gid,
    };
}

fn prepare(a: Args) ?*runtime.Runtime {
    sys.mkdirPrivate(a.state_dir) catch {};
    const raw_id = loadRuntime(a) orelse return null;

    // The identity is created for the hostname that is actually committed in state,
    // not for the command line default: after a confirmed hostname change the two
    // disagree, and the certificate has to follow the stored one.
    identity_opts = .{
        .identity_dir = a.identity_dir,
        .device_id = raw_id,
        .hostname = runtime_store.cfg.hostname,
    };
    _ = identity.ensure(identity_opts) catch |e| switch (e) {
        // Deferred, not fatal: retried on the next start, and an existing
        // identity still works.
        error.NoEntropy => sys.logMsg("manager", "identity deferred: entropy"),
        // A mismatch is never auto-repaired: minting a new key would break every
        // trust-on-first-use pin the operator already recorded.
        error.Mismatch => {
            sys.logMsg("manager", "identity key/certificate mismatch");
            return null;
        },
        else => {
            sys.logMsg("manager", "identity unavailable");
            return null;
        },
    };

    return &runtime_store;
}

/// The device id and the durable state, read without creating or writing anything (no state
/// directory is made, no key is parsed or minted). Returns the raw device-id text, empty when
/// it is missing, null only for an identity directory path that does not fit.
fn loadRuntime(a: Args) ?[]const u8 {
    const dp = sys.joinInto(&prepare_path_buf, a.identity_dir, app.device_id_file_name) catch return null;
    const raw_id = sys.readSmallFile(dp, &prepare_id_buf) catch |e| blk: {
        sys.logMsg("manager", switch (e) {
            error.NotFound => "device-id missing (M1 first boot not complete)",
            else => "device-id unreadable",
        });
        break :blk "";
    };

    runtime_store = runtime.Runtime.init(runtimeConfig(a));
    runtime_store.device_id = std.mem.trim(u8, raw_id, " \r\n");
    runtime_store.loadState();
    return raw_id;
}

/// `--release-anchor FILE`: adopt one additional signing key, before anything is served. The
/// file holds an SSH-format public key, exactly like the pinned one. A device started this way
/// reports the count in `/api/status` as `release_extra_anchors`, so a leftover test seam is
/// visible instead of silently widening what the device will accept (docs/m4-ota.md §3).
fn addAnchor(path: []const u8) !void {
    if (path.len == 0 or path.len >= 256) return error.Usage;
    if (release_args.anchor_count >= trust.max_extra_keys) return error.Usage;
    const i = release_args.anchor_count;
    @memcpy(release_args.anchor_paths[i][0..path.len], path);
    release_args.anchor_lens[i] = path.len;
    release_args.anchor_count += 1;
}

/// `--resolve host=addr`: a startup-only address override, so the release path can be exercised
/// against a test server (and so a device with no working resolver can still be told where its
/// release host is). The host must be one the manager is already willing to talk to: an override
/// cannot add a destination to the allowlist, only say where an allowed name lives.
fn addResolve(text: []const u8) !void {
    const sep = std.mem.indexOfScalar(u8, text, '=') orelse return error.Usage;
    const host = text[0..sep];
    const ip = text[sep + 1 ..];
    if (host.len == 0 or host.len >= 64) return error.Usage;
    if (ip.len == 0 or ip.len >= 128) return error.Usage;
    if (!https.hostAllowed(host)) return error.Usage;
    for (release_args.hosts[0..release_args.resolve_count]) |h| {
        if (std.mem.eql(u8, h[0..host.len], host)) return error.Usage;
    }
    const i = release_args.resolve_count;
    @memcpy(release_args.hosts[i][0..host.len], host);
    release_args.host_lens[i] = host.len;
    @memcpy(release_args.ips[i][0..ip.len], ip);
    release_args.ip_lens[i] = ip.len;
    release_args.resolve_count += 1;
}

/// Adopts the command-line anchors. Returns how many were accepted: an anchor file that cannot
/// be read is a startup failure the operator is told about on stderr, never a silent skip,
/// because "the update was refused" and "this device cannot check updates" are different
/// problems to debug.
fn adoptAnchors() usize {
    var ok: usize = 0;
    var i: usize = 0;
    while (i < release_args.anchor_count) : (i += 1) {
        const path = release_args.anchor_paths[i][0..release_args.anchor_lens[i]];
        if (trust.adoptAnchorFile(path) != null) {
            ok += 1;
        } else {
            printLine("serve: release anchor unusable: ");
            printLine(path);
            printLine("\n");
        }
    }
    return ok;
}

fn cmdServe(a: Args) u8 {
    const rt = prepare(a) orelse return app.Exit.identity;
    if (a.txn_window > 0) rt.window_ms = a.txn_window;

    // R11: an interrupted enrollment is settled before anything else decides about the device.
    // This runs whether or not the device looks enrolled, because the case that matters is the
    // one where the answer is not obvious: a first enrolment killed between the state write and
    // the key write leaves a file that says "enrolled" and a key list that belongs to nobody.
    // Nothing here needs a browser, a session, a network or the request loop — the journal in
    // the state directory is the entire input, which is why a device pulled off power mid-import
    // still comes back answering to exactly one owner, and says which.
    // No stick at start-up: this pass completes what it can and reports the rest. An outstanding
    // handout is exactly what a later `import-bundle` onto a writable stick is there to deliver.
    const recovered = rt.recoverEnrollment("");
    if (std.mem.eql(u8, recovered, "clean")) {
        // Nothing outstanding: the ordinary boot.
    } else if (std.mem.eql(u8, recovered, "stale-cleared")) {
        printLine("serve: leftovers from an interrupted enrollment removed\n");
    } else if (std.mem.eql(u8, recovered, "restored-previous")) {
        printLine("serve: interrupted enrollment rolled back to the previous owner\n");
    } else if (std.mem.eql(u8, recovered, "completed-forward")) {
        printLine("serve: interrupted enrollment finished\n");
    } else if (std.mem.eql(u8, recovered, "handout-outstanding")) {
        printLine("serve: enrollment complete, recovery handout outstanding\n");
    } else {
        // Unresolved owner (undetermined / locked / provisioning outstanding): do not
        // serve management on a tree whose ownership or reachability is not settled.
        printLine("serve: enrollment recovery incomplete; refusing to serve until resolved\n");
        return app.Exit.recovery;
    }

    // Boot-time reconciliation, before anything is served: a candidate that was
    // applied and never confirmed (including one whose apply was interrupted by a
    // watchdog reset) is restored here, so the device never comes up in a state
    // nobody voted for. It also puts the access policy back to the committed name.
    if (rt.enrolled()) {
        const acted = rt.reconcile(sys.monotonicMs());
        if (acted > 0) printLine("serve: unconfirmed configuration restored\n");
        if (rt.tls_dirty) {
            // The restore moved the hostname back: re-issue before binding, so the
            // first connection already presents the right certificate.
            rt.tls_dirty = false;
            identity.retire(a.identity_dir) catch {};
            _ = identity.ensure(.{
                .identity_dir = a.identity_dir,
                .device_id = rt.device_id,
                .hostname = rt.cfg.hostname,
            }) catch |e| sys.logMsg("tls", @errorName(e));
        }
    }
    // The recovery AP credential exists from the moment a device is enrolled: the
    // gesture needs it, and generating it at the gesture would mean the first
    // recovery attempt depends on entropy being available at that instant.
    const cred = config.ensureCredential(a.state_dir, &rt.rec.cfg);
    sys.logMsg("recovery", cred.reason);

    // Release trust material is decided here and nowhere else: the pinned anchor plus at most
    // `trust.max_extra_keys` files named on the command line. The count is printed, because an
    // extra anchor is the one startup option that makes the device accept *more*, and an
    // operator has to be able to see that it is running with it.
    const anchors = adoptAnchors();
    if (anchors > 0) {
        // Printed, not just logged: this line describes how much the process is willing to
        // trust, and it should be visible in the terminal that started the manager.
        const line = std.fmt.bufPrint(&out_buf, "serve: release anchors adopted={d}\n", .{anchors}) catch "";
        printLine(line);
    }
    // And the same for the OTA machine: whatever an interrupted activation left behind is
    // settled before the first connection is accepted, so nobody can be served a status page
    // that describes a firmware state the device has not decided about yet.
    rt.reconcileUpdate();

    const srv = server.Server.start(rt, a.bind, a.port) catch {
        printLine("serve: cannot bind or load identity\n");
        return app.Exit.bind;
    };
    const line = std.fmt.bufPrint(&out_buf, "serve: https://{s}:{d}/ version {s}\n", .{
        a.bind, srv.port, app.manager_version,
    }) catch return app.Exit.bind;
    printLine(line);

    var served: usize = 0;
    while (running) {
        if (a.max_connections) |n| {
            if (served >= n) break;
        }
        // One turn of the connection loop; returns how many connections ended.
        // The wait is a short slice rather than the full connection budget so that
        // SIGTERM stops the manager within a second instead of after a read timeout.
        served += srv.step(1_000);
    }
    printLine("serve: stopped\n");
    return app.Exit.ok;
}

/// R02: the enrollment transaction must run as the account that owns the state it writes.
///
/// The factory init script drops to `ghmmanager` (uid 423) through start-stop-daemon, and
/// `usb_recovery.sh` does the same for this command. If that is not true, importing a bundle is
/// a silent failure rather than a refused one: the writes succeed as root, the running service
/// cannot read them, and the operator walks away with a new password the device ignores. That is
/// the exact failure `factory/README.md` gated this path shut for, so the gate is replaced by a
/// precondition the manager checks itself instead of by a build-time refusal.
///
/// The precondition is stated about *this process* — not root, and the owner of both trees — so
/// the same binary can be exercised in a user namespace or by a host suite without pretending
/// otherwise. On the production paths the two together mean the service account, because that is
/// the only account the image creates those trees for; when the default state directory is in
/// play the check tightens to that uid exactly, so a root-owned image cannot pass by accident.
fn refusePrivilegeMismatch(a: Args) bool {
    // The extra half that only the unattended path needs: `usb_recovery.sh` runs as root and is
    // expected to have dropped before it exec'd. If it did not, this is the difference between a
    // recovery that worked and a device that answers to the password the operator just lost.
    if (sys.uidSelf() == 0) {
        printLine("import-bundle: refused: must not run as root; run it as the manager service account\n");
        return true;
    }
    return refuseOwnershipMismatch("import-bundle", a, true);
}

/// One line of operator-facing refusal, in the verb's own name.
fn sayRefused(verb: []const u8, why: []const u8) void {
    const line = std.fmt.bufPrint(&out_buf, "{s}: refused: {s}\n", .{ verb, why }) catch return;
    printLine(line);
}

/// The invariant every verb that writes owner material shares (R02): the account that will serve
/// these records has to own the tree they are written into. A root-written verifier is not a
/// visible failure — the device accepts a new password and then keeps answering with the old one,
/// because the service cannot read what was written, and the LED says the recovery succeeded.
///
/// `strict_mode` is what the unattended importer adds: the tree is not merely the caller's, it is
/// private (0700), read from the descriptor the writes will go through rather than from a path a
/// rename could move between the check and the use. The console verbs do not claim that, because
/// `enroll` has always created its own trees and the host suites build scratch state directories
/// at the umask of whoever runs them; ownership is the part with no excuse in either case.
fn refuseOwnershipMismatch(verb: []const u8, a: Args, strict_mode: bool) bool {
    const uid = sys.uidSelf();
    if (std.mem.eql(u8, a.state_dir, app.default_state_dir) and uid != app.manager_uid) {
        sayRefused(verb, "the production state directory belongs to the manager service account");
        return true;
    }
    if (strict_mode) {
        if (!sys.directoryOwnedPrivate(a.state_dir, uid)) {
            sayRefused(verb, "the state directory is not this uid's at 0700");
            return true;
        }
        if (!sys.directoryOwnedPrivate(a.identity_dir, uid)) {
            sayRefused(verb, "the identity directory is not this uid's at 0700");
            return true;
        }
        return false;
    }
    if (!sys.directoryOwned(a.state_dir, uid)) {
        sayRefused(verb, "the state directory belongs to another account");
        return true;
    }
    if (!sys.directoryOwned(a.identity_dir, uid)) {
        sayRefused(verb, "the identity directory belongs to another account");
        return true;
    }
    return false;
}

/// The enrollment path that needs no console: `usb_recovery.sh`, privilege-dropped to the
/// service account, and the first boot of a device-specific preseed reached over SSH.
///
/// It runs the same transaction as the console verbs, because there is no version of this
/// operation where a partial result is acceptable: the steps are journaled (R11), the flash is
/// measured before anything is destroyed, and the recovery handout is written before the previous
/// owner's credential goes. A device that loses power mid-import resumes into one owner's state,
/// and the next start-up says so.
///
/// `--witness` is what makes the destructive intents possible and nothing else: a bundle that
/// says `intent=re-enrol` without a witness for this boot is refused, and a bundle that says
/// `intent=repair-network` changes the access path only (R08) — it cannot carry a password or a
/// key at all, so the owner, their SSH keys, their broker settings and their application survive
/// it. First enrolment of an unowned device needs no witness, which is what lets a factory flow
/// provision a device that has never had an owner.
fn cmdImportBundle(a: Args) u8 {
    if (a.bundle.len == 0) {
        printLine("import-bundle: --bundle PATH is required\n");
        return app.Exit.usage;
    }
    if (refusePrivilegeMismatch(a)) return app.Exit.identity;
    const rt = prepare(a) orelse return app.Exit.identity;
    var buf: [app.max_bundle_file_bytes]u8 = undefined;
    const text = sys.readSmallFile(a.bundle, &buf) catch {
        printLine("import-bundle: cannot read bundle\n");
        return app.Exit.bundle;
    };
    const physical = a.witness.len > 0 and recovery.physicalWitnessFor(a.witness, sys.monotonicMs(), a.state_dir);
    const res = rt.importBundle(text, .{
        .iters = a.kdf_iters,
        // `--confirm-replace` is deliberately not honoured here. It means "a person typed this
        // while already on the device", and an unattended caller cannot assert that; letting a
        // script set it would turn the witness requirement into a flag.
        .replace = false,
        .physical = physical,
        .export_dir = recovery.exportDirFor(a.export_dir, a.state_dir),
    });
    ct.zeroBytes(&buf);
    switch (res) {
        .ok => |r| {
            const line = std.fmt.bufPrint(&out_buf,
                \\import-bundle: ok intent={s} keys={d} hostname={s} generation={d} handout={s} network={s} mqtt={s} recovered={s}
                \\
            , .{
                r.intent.name(), r.ssh_key_count, r.hostname, r.generation,
                r.handout,       r.network,       r.mqtt,     r.recovered,
            }) catch return app.Exit.bundle;
            printLine(line);
            if (r.fp_len > 0) {
                const fp = std.fmt.bufPrint(&out_buf, "import-bundle: credential={s}\n", .{r.fingerprint()}) catch
                    return app.Exit.bundle;
                printLine(fp);
            }
            // The credential is durable and the device is usable; only the operator's copy of
            // the recovery AP credential is missing, which the journal will report again on
            // every start until a writable stick delivers it. That is worth a distinct exit
            // status, because the run is not complete.
            if (std.mem.eql(u8, r.handout, "pending") or std.mem.eql(u8, r.handout, "unavailable")) {
                printLine("import-bundle: the recovery handout is outstanding; re-run this bundle with the stick mounted writable\n");
                return app.Exit.recovery;
            }
            return app.Exit.ok;
        },
        .refused => |reason| {
            const line = std.fmt.bufPrint(&out_buf, "import-bundle: refused ({s})\n", .{reason}) catch
                return app.Exit.bundle;
            printLine(line);
            return app.Exit.bundle;
        },
    }
}

/// enroll: the console path for a device with no owner yet, and for an operator who is already
/// authenticated on the device and typed `--confirm-replace`.
fn cmdEnroll(a: Args) u8 {
    if (a.bundle.len == 0) {
        printLine("enroll: --bundle PATH is required\n");
        return app.Exit.usage;
    }
    if (refuseOwnershipMismatch("enroll", a, false)) return app.Exit.identity;
    const rt = prepare(a) orelse return app.Exit.identity;
    var buf: [app.max_bundle_file_bytes]u8 = undefined;
    const text = sys.readSmallFile(a.bundle, &buf) catch {
        printLine("enroll: cannot read bundle\n");
        return app.Exit.bundle;
    };
    // A bundle may replace a live owner only when the button was held for this boot
    // (intent=re-enrol) or when the operator typed --confirm-replace on the console. Neither is
    // reachable over the network.
    const physical = a.witness.len > 0 and recovery.physicalWitnessFor(a.witness, sys.monotonicMs(), a.state_dir);
    const res = rt.importBundle(text, .{
        .iters = a.kdf_iters,
        .replace = a.confirm_replace,
        .physical = physical,
        .export_dir = recovery.exportDirFor(a.export_dir, a.state_dir),
    });
    // Plaintext is wiped by the importer; report only non-secret counts.
    ct.zeroBytes(&buf);
    switch (res) {
        .ok => |r| {
            const line = std.fmt.bufPrint(&out_buf, "enroll: ok keys={d} hostname={s} iters={d}\n", .{
                r.ssh_key_count, r.hostname, r.iters,
            }) catch return app.Exit.bundle;
            printLine(line);
            return app.Exit.ok;
        },
        .refused => |reason| {
            const line = std.fmt.bufPrint(&out_buf, "enroll: refused ({s})\n", .{reason}) catch return app.Exit.bundle;
            printLine(line);
            if (std.mem.eql(u8, reason, "already-enrolled")) {
                printLine("enroll: the device has credentials; --confirm-replace overwrites them\n");
            }
            return app.Exit.bundle;
        },
    }
}

/// Physical re-enrolment: the all-credentials-lost path.
///
/// Two things have to be true at the same instant, and neither of them can be produced over the
/// network:
///
///   1. a physical gesture was recorded on this device, in this boot: usb_recovery.sh's
///      witness, written after Reset+WPS >= 10 s for a bundle that is actually in the slot
///      (tmpfs, so it does not survive a reboot). The v2 button watcher refuses WPS >= 5 s and
///      writes no witness of its own. On a device the operator does not run this verb at all:
///      usb_recovery.sh runs `import-bundle` as the manager account; and
///   2. someone plugged in a USB stick carrying a bundle that says `intent=re-enrol` with
///      `confirm_wipe=yes` and this device's id.
///
/// That is the whole authentication for the operation: physical presence plus a deliberately
/// destroyed acknowledgement. There is no password or key involved, because this command exists
/// for the case where the operator no longer has one. `--confirm-replace` does not stand in for
/// the witness here.
fn cmdReEnroll(a: Args) u8 {
    if (a.bundle.len == 0) {
        printLine("re-enroll: --bundle PATH is required\n");
        return app.Exit.usage;
    }
    if (a.witness.len == 0) {
        printLine("re-enroll: --witness PATH is required (usb_recovery.sh writes it: hold Reset+WPS for 10 s with the stick in)\n");
        return app.Exit.usage;
    }
    if (refuseOwnershipMismatch("re-enroll", a, false)) return app.Exit.identity;
    const rt = prepare(a) orelse return app.Exit.identity;
    if (!recovery.physicalWitnessFor(a.witness, sys.monotonicMs(), a.state_dir)) {
        printLine("re-enroll: no witness for this boot (hold Reset+WPS for 10 s with the stick in: usb_recovery.sh writes it and imports the bundle)\n");
        return app.Exit.recovery;
    }
    var buf: [app.max_bundle_file_bytes]u8 = undefined;
    const text = sys.readSmallFile(a.bundle, &buf) catch {
        printLine("re-enroll: cannot read bundle\n");
        return app.Exit.bundle;
    };
    // The handout lands next to the bundle: the same media the operator is holding, which is
    // the only place the recovery credential ever exists outside the state file.
    const dir = recovery.exportDirFor(if (a.export_dir.len > 0) a.export_dir else dirname(a.bundle), a.state_dir);
    const res = rt.importBundle(text, .{
        .iters = a.kdf_iters,
        .replace = false,
        .physical = true,
        .export_dir = dir,
    });
    ct.zeroBytes(&buf);
    switch (res) {
        .ok => |r| {
            const line = std.fmt.bufPrint(&out_buf, "re-enroll: ok keys={d} hostname={s} credential={s}\n", .{
                r.ssh_key_count, r.hostname, r.fingerprint(),
            }) catch return app.Exit.bundle;
            printLine(line);
            if (std.mem.eql(u8, r.handout, "written")) {
                printLine("re-enroll: recovery handout written (the credential itself is in that file, never here)\n");
                return app.Exit.ok;
            }
            // The device is already re-enrolled; the operator has to be told the handout did not
            // make it onto the stick, because it is the only copy outside the state file. The
            // credential is durable, so this is retryable rather than a lockout (R11).
            printLine("re-enroll: ok, but the recovery handout could not be written\n");
            return app.Exit.recovery;
        },
        .refused => |reason| {
            const line = std.fmt.bufPrint(&out_buf, "re-enroll: refused ({s})\n", .{reason}) catch return app.Exit.bundle;
            printLine(line);
            return app.Exit.bundle;
        },
    }
}

/// Directory of a path, without a stat call: the bundle lives on the mount the
/// operator just plugged in, and the handout belongs next to it.
fn dirname(p: []const u8) []const u8 {
    const i = std.mem.lastIndexOfScalar(u8, p, '/') orelse return ".";
    if (i == 0) return "/";
    return p[0..i];
}

/// Secure factory reset from the console. The confirmation word is mandatory and
/// exact: this destroys the owner's password, SSH keys, sessions, network
/// passphrase, broker credentials, uploaded certificate material and the recovery
/// credential. It does not touch the verified application or the stock partition.
fn cmdFactoryReset(a: Args) u8 {
    if (!std.mem.eql(u8, a.confirm_word, "ERASE")) {
        printLine("factory-reset: this destroys the owner's credentials and configuration\n");
        printLine("factory-reset: re-run with --confirm ERASE\n");
        return app.Exit.usage;
    }
    if (refuseOwnershipMismatch("factory-reset", a, false)) return app.Exit.identity;
    const rt = prepare(a) orelse return app.Exit.identity;
    const lock_fd = sys.enrollTryLock(a.state_dir) orelse {
        printLine("factory-reset: refused (enrollment-locked)\n");
        return app.Exit.config;
    };
    defer sys.enrollUnlock(lock_fd);
    switch (rt.factoryReset(true)) {
        .ok => {
            printLine("factory-reset: ok, the device is waiting for enrolment\n");
            return app.Exit.ok;
        },
        .refused => |r| {
            const line = std.fmt.bufPrint(&out_buf, "factory-reset: refused ({s})\n", .{r}) catch return app.Exit.config;
            printLine(line);
            return app.Exit.config;
        },
        .failed => |r| {
            const line = std.fmt.bufPrint(&out_buf, "factory-reset: failed ({s})\n", .{r}) catch return app.Exit.config;
            printLine(line);
            return app.Exit.config;
        },
    }
}

// ---------------------------------------------------------------------------
// Root-only updater commands
// ---------------------------------------------------------------------------

const update_root = @import("update_root.zig");
const update_verify = @import("update_verify.zig");
const tx = @import("update_transaction.zig");
const progress = @import("update_progress.zig");
const supervisor = @import("update_supervisor.zig");
const verify = @import("update_verify.zig");

/// Refuse unless running as root. Returns true if non-root (caller should exit).
fn refuseNonRoot() bool {
    if (sys.uidSelf() != 0) {
        printLine("refused: must run as root (uid 0)\n");
        return true;
    }
    return false;
}

/// update-status: re-derive the transaction state from root's own records, republish it, and print
/// what the operator would want to see. The manager does not parse this output; it reads the mirror
/// file this verb just refreshed (R03), because a reply channel that carries no payload cannot be the
/// transport for state.
fn cmdUpdateStatus() u8 {
    if (!update_root.statusTrial()) return app.Exit.update;
    var buf: [1024]u8 = undefined;
    const text = update_root.writeStatusReport(&buf) orelse return app.Exit.config;
    printLine(text);
    return app.Exit.ok;
}

/// `create` is false when the key and certificate already exist: then this is a report, made
/// before entropy.init, and nothing is created, parsed with a key or written (no seed file, no
/// state directory). The pair check stays with `serve`, which refuses a mismatch at start.
fn cmdIdentity(a: Args, create: bool) u8 {
    const rt = if (create)
        prepare(a) orelse return app.Exit.identity
    else blk: {
        _ = loadRuntime(a) orelse return app.Exit.identity;
        break :blk &runtime_store;
    };
    var fp: [64]u8 = .{0} ** 64;
    const fingerprint = if (identity.fingerprint(rt.cfg.identity_dir, &fp)) |f| f else "unavailable";
    printKV(
        &.{ "device-id", "fingerprint-sha256", "identity-dir", "state-dir", "enrolled", "hostname", "manager" },
        &.{
            rt.device_id,                       fingerprint,
            rt.cfg.identity_dir,                rt.cfg.state_dir,
            if (rt.enrolled()) "yes" else "no", rt.st.hostname,
            app.manager_version,
        },
    );
    return app.Exit.ok;
}

fn cmdCertExport(a: Args) u8 {
    if (a.dest.len == 0) {
        printLine("cert-export: --to DIR is required\n");
        return app.Exit.usage;
    }
    identity.exportCert(a.identity_dir, a.dest) catch {
        printLine("cert-export: failed (the private key is never copied)\n");
        return app.Exit.identity;
    };
    const line = std.fmt.bufPrint(&out_buf, "cert-export: wrote goheishamon-device-cert.pem to {s}\n", .{a.dest}) catch
        return app.Exit.usage;
    printLine(line);
    return app.Exit.ok;
}

test "hostname validation gates the certificate SAN" {
    try std.testing.expect(validHostname("goheishamon"));
    try std.testing.expect(validHostname("gh-01.local"));
    try std.testing.expect(!validHostname(""));
    try std.testing.expect(!validHostname("-lead"));
    try std.testing.expect(!validHostname("trail-"));
    try std.testing.expect(!validHostname("bad name"));
    try std.testing.expect(!validHostname("a" ** 64));
    try std.testing.expect(!validHostname("x/../y"));
    try std.testing.expect(!validHostname(""));
}

test "defaults are the documented production paths" {
    const a = Args{};
    try std.testing.expectEqualStrings(app.default_state_dir, a.state_dir);
    try std.testing.expectEqualStrings(app.default_identity_dir, a.identity_dir);
    try std.testing.expectEqualStrings(app.default_helper_socket, a.socket);
    try std.testing.expectEqual(@as(u16, app.default_port), a.port);
    try std.testing.expectEqual(@as(usize, 0), a.allow_count);
    try std.testing.expect(!a.dry_run);
    try std.testing.expectEqual(@as(?usize, null), a.max_connections);
}

test "the release paths an operator selects reach the runtime" {
    // Every one of these is a flag with a production default. A flag that parses and is then
    // dropped would leave the manager reading the packaged location while reporting the chosen
    // one, so the mapping is asserted in both directions: absent means default, present means
    // exactly what was given. This is the test that the `--update-report` wiring needed.
    const a = Args{
        .state_dir = "/tmp/opencode/ghm-m4-test-state",
        .stage_dir = "/tmp/opencode/ghm-m4-test-stage",
        .stage_limit = 4_194_304,
        .update_report = "/tmp/opencode/ghm-m4-test-report",
        .ca_file = "/tmp/opencode/ghm-m4-test-ca.pem",
        .model_file = "/tmp/opencode/ghm-m4-test-model",
        .base_version_file = "/tmp/opencode/ghm-m4-test-base",
        .app_live_path = "/tmp/opencode/ghm-m4-test-live",
        .app_factory_path = "/tmp/opencode/ghm-m4-test-factory",
        .release_port = 4443,
        .clock_ok = true,
    };
    const c = runtimeConfig(a);
    try std.testing.expectEqualStrings(a.update_report, c.update_report);
    try std.testing.expectEqualStrings(a.stage_dir, c.stage_dir);
    try std.testing.expectEqualStrings(a.ca_file, c.ca_file);
    try std.testing.expectEqualStrings(a.model_file, c.model_file);
    try std.testing.expectEqualStrings(a.base_version_file, c.base_version_file);
    try std.testing.expectEqualStrings(a.app_live_path, c.app_live_path);
    try std.testing.expectEqualStrings(a.app_factory_path, c.app_factory_path);
    try std.testing.expectEqual(@as(u64, 4_194_304), c.stage_limit_bytes.?);
    try std.testing.expectEqual(@as(u16, 4443), c.release_port);
    try std.testing.expect(c.clock_ok);

    // And the defaults: nothing selected still means a real, packaged location rather than an
    // empty path that would make every later open() fail in a way no operator could read.
    const d = runtimeConfig(Args{});
    try std.testing.expectEqualStrings(app.update_report_path, d.update_report);
    try std.testing.expectEqualStrings(app.default_state_dir, d.stage_dir);
    try std.testing.expectEqual(@as(?u64, null), d.stage_limit_bytes);
    try std.testing.expect(!d.clock_ok);
    try std.testing.expectEqualStrings(app.default_collector_status_dir, d.collector_dir);
    const cd = runtimeConfig(Args{ .collector_dir = "/tmp/opencode/ghm-collector-dir" });
    try std.testing.expectEqualStrings("/tmp/opencode/ghm-collector-dir", cd.collector_dir);
    // The SSH key report: root's, at the packaged path, unless a suite points it elsewhere.
    try std.testing.expectEqualStrings("/var/run/goheishamon-manager/sshkey-report", d.sshkey_report);
    try std.testing.expectEqual(@as(u32, 0), d.sshkey_report_uid);
    try std.testing.expectEqual(app.manager_gid, d.sshkey_report_gid);
    const sk = runtimeConfig(Args{ .sshkey_report = "/tmp/opencode/ghm-sshkey-report" });
    try std.testing.expectEqualStrings("/tmp/opencode/ghm-sshkey-report", sk.sshkey_report);
    try std.testing.expectEqual(sys.uidSelf(), sk.sshkey_report_uid);
    try std.testing.expectEqual(@as(u32, 0), sk.password_report_uid);
    // The password report follows the same rule, on its own flag.
    try std.testing.expectEqualStrings("/var/run/goheishamon-manager/password-report", d.password_report);
    try std.testing.expectEqual(@as(u32, 0), d.password_report_uid);
    try std.testing.expectEqual(app.manager_gid, d.password_report_gid);
    const pr = runtimeConfig(Args{ .password_report = "/tmp/opencode/ghm-password-report" });
    try std.testing.expectEqualStrings("/tmp/opencode/ghm-password-report", pr.password_report);
    try std.testing.expectEqual(sys.uidSelf(), pr.password_report_uid);

    // `--stage-dir` is optional and means "the state directory": one place may not silently
    // become two, because the storage gate measures the directory a candidate lands in.
    const s = runtimeConfig(Args{ .state_dir = "/tmp/opencode/ghm-m4-test-state" });
    try std.testing.expectEqualStrings("/tmp/opencode/ghm-m4-test-state", s.stage_dir);
}

// The release tooling reads its constants out of this output instead of repeating them in a shell
// script, so the key names and the shape are a contract worth pinning: a manifest built with a
// target or asset name that differs from what this binary compiled in is refused by every device,
// and the refusal looks like a bad release rather than a drifted variable.
test "release-info states the identity a manifest is measured against" {
    var buf: [4096]u8 = undefined;
    const text = releaseInfoText(&buf) orelse return error.TestUnexpectedResult;
    try std.testing.expect(std.mem.startsWith(u8, text, "schema=ghm-release-info-v1\n"));

    // Every line is `key=value` with a non-empty value and no spaces: the script parses this with
    // sed, and an empty or wrapped value would match nothing while still looking like a success.
    var lines: usize = 0;
    var it = std.mem.splitScalar(u8, text, '\n');
    while (it.next()) |line| {
        if (line.len == 0) continue;
        const sep = std.mem.indexOfScalar(u8, line, '=') orelse return error.TestUnexpectedResult;
        try std.testing.expect(sep > 0);
        try std.testing.expect(sep + 1 < line.len);
        try std.testing.expect(std.mem.indexOfScalar(u8, line, ' ') == null);
        lines += 1;
    }
    try std.testing.expectEqual(@as(usize, 22), lines);
    try std.testing.expect(std.mem.indexOf(u8, text, "asset_base=" ++ app.release_asset_base ++ "\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, text, "base_model=" ++ app.device_model ++ "\n") != null);

    // The values are the ones the update policy actually compares against, not copies.
    try std.testing.expect(std.mem.indexOf(u8, text, "target=" ++ app.target_id ++ "\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, text, "asset_app=" ++ app.release_asset_app ++ "\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, text, "latest_manifest=" ++ app.release_latest_manifest ++ "\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, text, "latest_signature=" ++ app.release_latest_signature ++ "\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, text, "release_prefix=" ++ app.release_path_prefix ++ "\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, text, "\nanchor=") != null);
    // Only the application has a proven way back, and this is what the tooling is told.
    try std.testing.expect(std.mem.indexOf(u8, text, "component_allowed=app\n") != null);
}
