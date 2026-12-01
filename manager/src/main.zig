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

const usage =
    \\usage: goheishamon-manager <command> [options]
    \\
    \\Commands:
    \\  serve         serve the management UI
    \\  enroll        import a USB enrollment bundle (--bundle PATH); on an
    \\              enrolled device this refuses unless --confirm-replace
    \\  re-enroll     physical re-enrollment: --bundle PATH --witness PATH
    \\              (--export DIR writes the recovery handout back to the stick)
    \\  factory-reset wipe the owner's credentials and secrets (--confirm ERASE)
    \\  identity      print device id and certificate fingerprint
    \\  cert-export   write the public certificate to a directory (--to DIR)
    \\  helper        run the privileged operation broker
    \\  helper-call   ask the running helper to do one operation
    \\  kdf-bench     measure PBKDF2 iterations for a target latency
    \\  entropy-probe check the entropy source (exit 3 when unusable)
    \\
    \\Common options:
    \\  --identity-dir DIR   (default /etc/gh/identity)
    \\  --state-dir DIR      (default /etc/gh/manager)
    \\  --hostname NAME      (default goheishamon)
    \\  --urandom PATH       entropy device (default /dev/urandom)
    \\  --min-entropy BITS   required pool bits (default 256)
    \\  --kdf-iters N        PBKDF2 iterations (default from calibration)
    \\
    \\serve:        --bind ADDR --port N --log-path FILE [--max-connections N]
    \\              [--txn-window MS] (--txn-window is a test override only: no
    \\              request or API parameter can set the confirmation window)
    \\enroll:       --bundle PATH [--confirm-replace] [--kdf-iters N]
    \\re-enroll:    --bundle PATH --witness PATH [--export DIR] [--kdf-iters N]
    \\factory-reset: --confirm ERASE
    \\helper:       --socket PATH --allow-uid UID [--allow-uid UID ...]
    \\              [--require-exe PATH] [--dry-run] [--max-connections N]
    \\              [--settings-script PATH] [--ap-script PATH]
    \\              [--reset-script PATH]
    \\helper-call:  --op NAME [--socket PATH]
    \\kdf-bench:    --target-ms N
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
    urandom: []const u8 = "/dev/urandom",
    min_entropy: u64 = 256,
    kdf_iters: u32 = app.kdf_default_iters,
    target_ms: u64 = 400,
    max_connections: ?usize = null,
    dry_run: bool = false,
    require_exe: [:0]const u8 = "",
    allow_uids: [4]u32 = [_]u32{0} ** 4,
    allow_count: usize = 0,
    log_path: []const u8 = app.default_log_path,
    /// `enroll --confirm-replace`: an operator who is already on the device
    /// console (SSH with a key, or the recovery shell) may replace the existing
    /// credential and key list. There is no remote equivalent.
    confirm_replace: bool = false,
    /// M3: path of the button witness (default /tmp/gh-recovery-witness). Passed
    /// explicitly by the button handler; `re-enroll` refuses without it.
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
    /// `re-enroll --export DIR`: where to write the recovery handout (the new AP
    /// credential and the fingerprint), on the same stick the bundle came from.
    export_dir: []const u8 = "",
};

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
        } else if (eq(arg, "--export")) {
            a.export_dir = val(it) catch return error.Usage;
        } else if (eq(arg, "--settings-script")) {
            a.settings_script = it.next() orelse return error.Usage;
        } else if (eq(arg, "--ap-script")) {
            a.ap_script = it.next() orelse return error.Usage;
        } else if (eq(arg, "--reset-script")) {
            a.reset_script = it.next() orelse return error.Usage;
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

    const a = parseArgs(&it) catch {
        printLine(usage);
        return app.Exit.usage;
    };

    ignoreSigPipe();
    watchSignals();
    entropy.setUrandomPath(a.urandom);

    if (eq(command, "entropy-probe")) return cmdEntropyProbe(a);
    if (eq(command, "kdf-bench")) return cmdKdfBench(a);
    if (eq(command, "helper")) return cmdHelper(a);
    if (eq(command, "helper-call")) return cmdHelperCall(a);

    // Everything below can touch key material, so entropy comes first: fail
    // closed instead of generating anything from an unseeded source.
    entropy.init(a.min_entropy) catch {
        sys.logMsg("manager", "entropy unavailable: refusing to start");
        return app.Exit.entropy;
    };
    defer entropy.deinit();

    if (eq(command, "enroll")) return cmdEnroll(a);
    if (eq(command, "identity")) return cmdIdentity(a);
    if (eq(command, "cert-export")) return cmdCertExport(a);
    if (eq(command, "serve")) return cmdServe(a);
    if (eq(command, "re-enroll")) return cmdReEnroll(a);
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
    const r = entropy.checkReady(a.min_entropy);
    if (!r.ok) {
        const line = std.fmt.bufPrint(&out_buf, "entropy-probe: FAIL {s}\n", .{r.reason}) catch return app.Exit.entropy;
        printLine(line);
        return app.Exit.entropy;
    }
    entropy.init(a.min_entropy) catch return app.Exit.entropy;
    defer entropy.deinit();
    var x: [32]u8 = undefined;
    var y: [32]u8 = undefined;
    entropy.randomBytes(&x) catch return app.Exit.entropy;
    entropy.randomBytes(&y) catch return app.Exit.entropy;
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

fn cmdHelper(a: Args) u8 {
    var policy: helper.Policy = .{};
    policy.allow_uids = a.allow_uids;
    policy.allow_count = a.allow_count;
    policy.dry_run = a.dry_run;
    policy.require_exe = a.require_exe.ptr;
    if (a.settings_script.len > 0) policy.paths.settings = a.settings_script;
    if (a.ap_script.len > 0) policy.paths.ap = a.ap_script;
    if (a.reset_script.len > 0) policy.paths.reset = a.reset_script;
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
fn prepare(a: Args) ?*runtime.Runtime {
    sys.mkdirPrivate(a.state_dir) catch {};

    const dp = sys.joinInto(&prepare_path_buf, a.identity_dir, app.device_id_file_name) catch return null;
    const raw_id = sys.readSmallFile(dp, &prepare_id_buf) catch |e| blk: {
        sys.logMsg("manager", switch (e) {
            error.NotFound => "device-id missing (M1 first boot not complete)",
            else => "device-id unreadable",
        });
        break :blk "";
    };

    runtime_store = runtime.Runtime.init(.{
        .state_dir = a.state_dir,
        .identity_dir = a.identity_dir,
        .hostname = a.hostname,
        .helper_socket = a.socket,
        .kdf_iters = a.kdf_iters,
        .log_path = a.log_path,
    });
    runtime_store.device_id = std.mem.trim(u8, raw_id, " \r\n");
    runtime_store.loadState();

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

fn cmdServe(a: Args) u8 {
    const rt = prepare(a) orelse return app.Exit.identity;
    if (a.txn_window > 0) rt.window_ms = a.txn_window;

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
        // One connection at a time; a timeout here just means "nobody called".
        // The wait is a short slice rather than the full connection budget so that
        // SIGTERM stops the manager within a second instead of after a read timeout.
        if (srv.serveOne(1_000)) |_| served += 1 else |_| {}
    }
    printLine("serve: stopped\n");
    return app.Exit.ok;
}

fn cmdEnroll(a: Args) u8 {
    if (a.bundle.len == 0) {
        printLine("enroll: --bundle PATH is required\n");
        return app.Exit.usage;
    }
    const rt = prepare(a) orelse return app.Exit.identity;
    var buf: [app.max_bundle_file_bytes]u8 = undefined;
    const text = sys.readSmallFile(a.bundle, &buf) catch {
        printLine("enroll: cannot read bundle\n");
        return app.Exit.bundle;
    };
    // A bundle may replace a live owner only when the button was held for this
    // boot (intent=re-enrol) or when the operator typed --confirm-replace on the
    // console. Neither is reachable over the network.
    const physical = a.witness.len > 0 and recovery.physicalWitnessOk(a.witness, sys.monotonicMs());
    switch (rt.enrollBundle(text, a.kdf_iters, a.confirm_replace, physical)) {
        .ok => |res| {
            // Plaintext is wiped by the importer; report only non-secret counts.
            ct.zeroBytes(&buf);
            const line = std.fmt.bufPrint(&out_buf, "enroll: ok keys={d} hostname={s} iters={d}\n", .{
                res.ssh_key_count, res.hostname, res.iters,
            }) catch return app.Exit.bundle;
            printLine(line);
            return app.Exit.ok;
        },
        .failed => |reason| {
            ct.zeroBytes(&buf);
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
/// Two things have to be true at the same instant, and neither of them can be
/// produced over the network:
///
///   1. a physical gesture was recorded on this device, in this boot: the button
///      handler's witness after a 5-second WPS hold, or usb_recovery.sh's witness for
///      a bundle that is actually in the slot (tmpfs, so neither survives a reboot), and
///   2. someone plugged in a USB stick carrying a bundle that says
///      `intent=re-enrol` with `confirm_wipe=yes` and this device's id.
///
/// That is the whole authentication for the operation: physical presence plus a
/// deliberately destroyed acknowledgement. There is no password or key involved,
/// because this command exists for the case where the operator no longer has one.
/// `--confirm-replace` does not stand in for the witness here.
fn cmdReEnroll(a: Args) u8 {
    if (a.bundle.len == 0) {
        printLine("re-enroll: --bundle PATH is required\n");
        return app.Exit.usage;
    }
    if (a.witness.len == 0) {
        printLine("re-enroll: --witness PATH is required (hold WPS for 5 seconds)\n");
        return app.Exit.usage;
    }
    const rt = prepare(a) orelse return app.Exit.identity;
    if (!recovery.physicalWitnessOk(a.witness, sys.monotonicMs())) {
        printLine("re-enroll: no witness for this boot (hold WPS for 5 seconds, or run this from usb_recovery.sh with the bundle in the slot)\n");
        return app.Exit.recovery;
    }
    var buf: [app.max_bundle_file_bytes]u8 = undefined;
    const text = sys.readSmallFile(a.bundle, &buf) catch {
        printLine("re-enroll: cannot read bundle\n");
        return app.Exit.bundle;
    };
    switch (rt.enrollBundle(text, a.kdf_iters, false, true)) {
        .ok => |res| {
            ct.zeroBytes(&buf);
            // Fresh recovery credential for the new owner: the old one is gone with
            // the rest of the previous owner's material, and a re-enrolment that
            // reused it would let whoever held the old stick back in.
            const cred = rt.rotateCredential();
            if (!cred.ok) {
                printLine("re-enroll: credentials replaced, recovery credential unavailable\n");
                return app.Exit.recovery;
            }
            const dir = if (a.export_dir.len > 0) a.export_dir else dirname(a.bundle);
            if (!writeRecoveryHandout(rt, dir, res.hostname)) {
                // The device is already re-enrolled; the operator has to be told the
                // handout did not make it onto the stick, because it is the only copy.
                printLine("re-enroll: ok, but the recovery handout could not be written\n");
                return app.Exit.recovery;
            }
            const line = std.fmt.bufPrint(&out_buf, "re-enroll: ok keys={d} hostname={s} credential={s}\n", .{
                res.ssh_key_count, res.hostname, cred.fingerprint(),
            }) catch return app.Exit.bundle;
            printLine(line);
            printLine("re-enroll: recovery handout written (the credential itself is in that file, never here)\n");
            return app.Exit.ok;
        },
        .failed => |reason| {
            ct.zeroBytes(&buf);
            const line = std.fmt.bufPrint(&out_buf, "re-enroll: refused ({s})\n", .{reason}) catch return app.Exit.bundle;
            printLine(line);
            return app.Exit.bundle;
        },
    }
}

/// The recovery handout: SSID, the WPA2 credential and the certificate fingerprint,
/// written 0600 to the media the operator is holding. This is the only place the
/// credential ever appears outside the state file, and the only way it can be read is
/// by being physically present on the device when the re-enrolment succeeded.
fn writeRecoveryHandout(rt: *runtime.Runtime, dir: []const u8, hostname: []const u8) bool {
    if (dir.len == 0) return false;
    var sc: config.Scratch = .{};
    var cred_buf: [128]u8 = undefined;
    const cred = config.readCredential(rt.cfg.state_dir, &sc, &cred_buf) orelse return false;
    var fp: [16]u8 = undefined;
    const fpt = config.credentialFingerprint(rt.cfg.state_dir, &sc, &fp) orelse return false;
    var out: [1024]u8 = undefined;
    const text = bundle.renderRecoveryExport(&out, .{
        .device_id = rt.device_id,
        .credential = cred,
        .fingerprint = fpt,
        .intent = .re_enrol,
        .hostname = hostname,
    }) catch return false;
    ct.zeroBytes(&cred_buf);
    var pbuf: [512]u8 = undefined;
    const path = sys.joinInto(&pbuf, dir, "goheishamon-recovery.txt") catch return false;
    sys.writePrivateFile(path, text) catch return false;
    return true;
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
    const rt = prepare(a) orelse return app.Exit.identity;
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

fn cmdIdentity(a: Args) u8 {
    const rt = prepare(a) orelse return app.Exit.identity;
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
