//! Local restricted helper: the only privileged piece of the manager.
//!
//! The manager itself runs unprivileged. Anything that needs root goes through
//! this Unix socket, from the same binary, as a separate supervised process
//! (`goheishamon-manager helper`) — a privilege boundary, not a new service.
//!
//! Contract (docs/device-management.md "Privilege separation"):
//!   - Unix socket, `SO_PEERCRED` peer check; allowed uids must be stated
//!     explicitly at helper startup, otherwise every request is denied
//!   - optional peer-executable check (`--require-exe`), best effort
//!   - a request is one exact allowlisted operation name, <= 64 bytes, no
//!     arguments, no shell, no composed command lines: argv is a compile-time
//!     table of absolute paths
//!   - one operation per connection, then the connection is closed
//!   - `--dry-run` resolves and reports the argv without executing it, which is
//!     how the integration test proves the allowlist without touching a host
//!   - replies are fixed strings; nothing from the request is echoed back

const std = @import("std");
const app = @import("app.zig");
const ct = @import("ct.zig");
const sys = @import("sys.zig");
const status_mod = @import("status.zig");
const redact = @import("redact.zig");

pub const Op = enum {
    restart_app,
    reboot_module,
    // R04: `install_keys`, `start_ssh` and `stop_ssh` are gone, and they are gone from
    // this enum rather than disabled behind a flag. The question they answered was
    // "may this request from the network-facing manager put a key in place for root and
    // start the daemon that reads it?" — and the answer cannot be yes, because the
    // manager is exactly the thing that must not be able to grant root. Fixed argv and
    // the peer check made each call *narrow*; they never made the authority *separate*.
    // Owner root access is now decided at the only two places where the owner is
    // present: the factory build (`FACTORY_SSH_KEYS_FILE`) and a preseeded overlay.
    // /etc/init.d/dropbear starts the daemon only when such a root-owned key file
    // already exists, and nothing on the manager's side of this socket can create one.
    //
    // M3: the configuration and recovery operations. Every one of them is still
    // exactly "run this fixed script with this fixed argument": the candidate
    // file, the rollback file and the report path are compile-time constants the
    // script knows about, never request data.
    snapshot_network,
    apply_network,
    restore_network,
    apply_mqtt,
    restore_mqtt,
    provision_network,
    provision_mqtt,
    ap_start,
    ap_stop,
    factory_reset,
    // M4: release activation. Still exactly "run this fixed script with this fixed
    // argument": the staged file, the live path, the factory path and the report path are
    // compile-time constants the script knows, never request data. A version string from a
    // manifest can therefore never reach an argument.
    // R03: release activation is one operation. The manager asks root to run the whole transaction
    // -- verify, install, restart, judge, commit or restore -- and root acknowledges a durable
    // record before the helper replies. The two steps the manager used to drive itself
    // (`update-activate`, `update-commit`) are gone: they made the process that held a browser
    // request responsible for a device that had to outlive it.
    update_trial,
    update_restore,
    update_status,
    // v2.1.1: the console's log tail. logd writes /tmp/log/messages root:root 0600, so
    // the manager cannot read the device's own log. This is the one native operation: the
    // helper runs no program for it, it reads the fixed log path (and the `.old` file logd
    // rotates to), redacts it with the same redactor the status page uses, and replaces
    // the fixed mirror path. A request still carries nothing but the name.
    log_tail,
    // v2.1.1: the two halves of an SSH key request that the manager may start. `request` turns
    // the manager's candidate file into the one pending request; `report` republishes what the
    // console may show. Neither installs or removes anything: that is `sshkey-confirm`, which
    // only the button daemon runs, after a person pressed WPS (sshkeys.zig). R04 still holds:
    // nothing on this socket can put a key in place for root.
    ssh_key_request,
    ssh_key_report,
    // The same two halves for a web password set from the login page (pwreset.zig). `request`
    // opens root's one pending record and `report` closes it once its window has passed. The
    // verb that records the WPS press, `password-confirm`, is not here: only the button daemon
    // runs it.
    password_request,
    password_report,
    // The console base update: the manager binary's own `base-*` verbs (base_install.zig). The
    // install operation only starts root's detached installer, which reads nothing from the
    // manager but three files it re-verifies against the release key; the legacy form is the
    // owner's explicit consent to overwrite a slot that is not a recorded v2 base. Status and
    // commit are the trial view and the one action the console takes on it.
    base_install,
    base_install_legacy,
    base_status,
    base_commit,
    // A console sign-in keeps a factory install: root commits only a trial its gate marked
    // `factory`, and does nothing on any other device.
    base_commit_factory,
    // The console's bottom-LED setting: the manager binary's own `led-mode-*` verbs
    // (ledmode.zig). The mode is the operation, one per value of a closed set, so a request
    // still carries nothing but a name: root sets the one `LedMode` line of the collector
    // config to the mode the verb names and republishes what it reads. Status only republishes.
    led_mode_link,
    led_mode_network,
    led_mode_off,
    led_mode_status,

    pub fn name(self: Op) []const u8 {
        return switch (self) {
            .restart_app => "restart-app",
            .reboot_module => "reboot-module",
            .snapshot_network => "snapshot-network",
            .apply_network => "apply-network",
            .restore_network => "restore-network",
            .apply_mqtt => "apply-mqtt",
            .restore_mqtt => "restore-mqtt",
            .provision_network => "provision-network",
            .provision_mqtt => "provision-mqtt",
            .ap_start => "ap-start",
            .ap_stop => "ap-stop",
            .factory_reset => "factory-reset",
            .update_trial => "update-trial",
            .update_restore => "update-restore",
            .update_status => "update-status",
            .log_tail => "log-tail",
            .ssh_key_request => "ssh-key-request",
            .ssh_key_report => "ssh-key-report",
            .password_request => "password-request",
            .password_report => "password-report",
            .base_install => "base-install",
            .base_install_legacy => "base-install-legacy",
            .base_status => "base-status",
            .base_commit => "base-commit",
            .base_commit_factory => "base-commit-factory",
            .led_mode_link => "led-mode-link",
            .led_mode_network => "led-mode-network",
            .led_mode_off => "led-mode-off",
            .led_mode_status => "led-mode-status",
        };
    }

    /// Operations whose effect can take longer than a status update: they run the
    /// whole uci/netifd cycle, so they get the longer runtime limit.
    pub fn isScripted(self: Op) bool {
        return switch (self) {
            .snapshot_network, .apply_network, .restore_network, .apply_mqtt, .restore_mqtt, .provision_network, .provision_mqtt, .ap_start, .ap_stop, .factory_reset => true,
            // R03: a rollback writes and then restarts, so it is a scripted operation. A dispatch
            // is not: it waits only for root's durable acknowledgement (`app.trial_ack_wait_ms`),
            // and the helper's own limit is what keeps a wedged dispatcher from holding the socket.
            // A status poll re-derives evidence from files that are already open. Neither one runs
            // the uci/netifd cycle, and both have to answer well inside the manager's tick.
            .update_restore => true,
            // The slot script's status hashes the other slot, and a commit takes the flash lock
            // and then republishes that status. The install dispatch only hands off.
            .base_status, .base_commit, .base_commit_factory => true,
            .update_trial, .update_status, .log_tail, .base_install, .base_install_legacy => false,
            // One bounded read, one small rename, no restart: the watcher re-reads the key.
            .led_mode_link, .led_mode_network, .led_mode_off, .led_mode_status => false,
            else => false,
        };
    }
};

/// How long this operation may take inside the helper. Not a policy field: the client
/// has to compute the same number without being able to see the helper's configuration,
/// and a reply wait shorter than the run limit turns a slow success into a reported
/// failure — which for an applied network change means rolling back work the device is
/// still doing. One source, no override.
pub fn runtimeMs(op: Op) u64 {
    return if (op.isScripted()) app.scripted_runtime_ms else app.helper_max_runtime_ms;
}

/// What a client waits for the reply: the operation's own limit plus slack for the
/// helper to reap the child and write the line.
pub fn replyWaitMs(op: Op) u64 {
    return runtimeMs(op) + app.helper_reply_slack_ms;
}

pub fn parseOp(text: []const u8) ?Op {
    for (std.enums.values(Op)) |op| {
        if (std.mem.eql(u8, text, op.name())) return op;
    }
    return null;
}

/// Absolute program paths. Fixed at compile time from app.zig; the operator may
/// replace them when starting the helper (test harnesses, non-standard layouts),
/// never through request data.
pub const Paths = struct {
    app_init: [*:0]const u8 = app.default_app_init_script,
    reboot: [*:0]const u8 = app.default_reboot_program,
    settings: [*:0]const u8 = app.default_settings_program,
    ap: [*:0]const u8 = app.default_ap_program,
    reset: [*:0]const u8 = app.default_reset_program,
    update: [*:0]const u8 = app.default_update_program,
    sshkey: [*:0]const u8 = app.default_sshkey_program,
    manager: [*:0]const u8 = app.default_manager_program,
};

/// Maximum argv slots: program, two arguments, NUL terminator. M3 needs no more
/// than M2 did, which is the point: a scripted operation is a subcommand, never
/// a path or a value taken from a request.
pub const Argv = [4]?[*:0]const u8;

pub const Exec = struct {
    argv: Argv,
    label: []const u8,
    op: Op,
    /// Done inside the helper itself (argv is all null): see Op.log_tail.
    native: bool = false,
};

/// Build the fixed argv for an operation. Null for anything unknown.
pub fn plan(paths: Paths, op: Op) ?Exec {
    // One table, one shape: program then subcommand, all of it from
    // compile-time constants. An operation is never given a path, a value or a
    // device name, so there is nothing here a request could influence.
    return switch (op) {
        .restart_app => Exec{
            .argv = .{ paths.app_init, "restart", null, null },
            .label = "restart-app",
            .op = .restart_app,
        },
        .reboot_module => Exec{
            .argv = .{ paths.reboot, null, null, null },
            .label = "reboot-module",
            .op = .reboot_module,
        },
        .snapshot_network => Exec{
            .argv = .{ paths.settings, "snapshot-network", null, null },
            .label = "snapshot-network",
            .op = .snapshot_network,
        },
        .apply_network => Exec{
            .argv = .{ paths.settings, "apply-network", null, null },
            .label = "apply-network",
            .op = .apply_network,
        },
        .restore_network => Exec{
            .argv = .{ paths.settings, "restore-network", null, null },
            .label = "restore-network",
            .op = .restore_network,
        },
        .apply_mqtt => Exec{
            .argv = .{ paths.settings, "apply-mqtt", null, null },
            .label = "apply-mqtt",
            .op = .apply_mqtt,
        },
        .restore_mqtt => Exec{
            .argv = .{ paths.settings, "restore-mqtt", null, null },
            .label = "restore-mqtt",
            .op = .restore_mqtt,
        },
        .provision_network => Exec{
            .argv = .{ paths.settings, "provision-network", null, null },
            .label = "provision-network",
            .op = .provision_network,
        },
        .provision_mqtt => Exec{
            .argv = .{ paths.settings, "provision-mqtt", null, null },
            .label = "provision-mqtt",
            .op = .provision_mqtt,
        },
        .ap_start => Exec{
            .argv = .{ paths.ap, "start", null, null },
            .label = "ap-start",
            .op = .ap_start,
        },
        .ap_stop => Exec{
            .argv = .{ paths.ap, "stop", null, null },
            .label = "ap-stop",
            .op = .ap_stop,
        },
        .factory_reset => Exec{
            .argv = .{ paths.reset, "run", null, null },
            .label = "factory-reset",
            .op = .factory_reset,
        },
        .update_trial => Exec{
            .argv = .{ paths.update, "trial", null, null },
            .label = "update-trial",
            .op = .update_trial,
        },
        .update_restore => Exec{
            .argv = .{ paths.update, "restore", null, null },
            .label = "update-restore",
            .op = .update_restore,
        },

        .update_status => Exec{
            .argv = .{ paths.update, "status", null, null },
            .label = "update-status",
            .op = .update_status,
        },
        .log_tail => Exec{
            .argv = .{ null, null, null, null },
            .label = "log-tail",
            .op = .log_tail,
            .native = true,
        },
        .ssh_key_request => Exec{
            .argv = .{ paths.sshkey, "sshkey-request", null, null },
            .label = "ssh-key-request",
            .op = .ssh_key_request,
        },
        .ssh_key_report => Exec{
            .argv = .{ paths.sshkey, "sshkey-report", null, null },
            .label = "ssh-key-report",
            .op = .ssh_key_report,
        },
        .password_request => Exec{
            .argv = .{ paths.manager, "password-request", null, null },
            .label = "password-request",
            .op = .password_request,
        },
        .password_report => Exec{
            .argv = .{ paths.manager, "password-report", null, null },
            .label = "password-report",
            .op = .password_report,
        },
        .base_install => Exec{
            .argv = .{ paths.manager, "base-install", null, null },
            .label = "base-install",
            .op = .base_install,
        },
        .base_install_legacy => Exec{
            .argv = .{ paths.manager, "base-install-legacy", null, null },
            .label = "base-install-legacy",
            .op = .base_install_legacy,
        },
        .base_status => Exec{
            .argv = .{ paths.manager, "base-status", null, null },
            .label = "base-status",
            .op = .base_status,
        },
        .base_commit => Exec{
            .argv = .{ paths.manager, "base-commit", null, null },
            .label = "base-commit",
            .op = .base_commit,
        },
        .base_commit_factory => Exec{
            .argv = .{ paths.manager, "base-commit-factory", null, null },
            .label = "base-commit-factory",
            .op = .base_commit_factory,
        },
        .led_mode_link => Exec{
            .argv = .{ paths.manager, "led-mode-link", null, null },
            .label = "led-mode-link",
            .op = .led_mode_link,
        },
        .led_mode_network => Exec{
            .argv = .{ paths.manager, "led-mode-network", null, null },
            .label = "led-mode-network",
            .op = .led_mode_network,
        },
        .led_mode_off => Exec{
            .argv = .{ paths.manager, "led-mode-off", null, null },
            .label = "led-mode-off",
            .op = .led_mode_off,
        },
        .led_mode_status => Exec{
            .argv = .{ paths.manager, "led-mode-status", null, null },
            .label = "led-mode-status",
            .op = .led_mode_status,
        },
    };
}

pub const Policy = struct {
    /// Uids allowed to call the helper. Empty means deny everything (default).
    allow_uids: [4]u32 = [_]u32{0} ** 4,
    allow_count: usize = 0,
    require_exe: [*:0]const u8 = "",
    dry_run: bool = false,
    paths: Paths = .{},
    /// log-tail: the log it reads and the mirror it writes. Operator configuration, like
    /// `paths`; a request can name neither.
    log_path: []const u8 = app.default_log_path,
    log_tail_path: []const u8 = app.log_tail_path,

    pub fn allowsUid(self: *const Policy, uid: u32) bool {
        if (self.allow_count == 0) return false;
        for (self.allow_uids[0..self.allow_count]) |u| {
            if (u == uid) return true;
        }
        return false;
    }
};

pub const Decision = union(enum) {
    allow: Exec,
    deny: DenyReason,
};

pub const DenyReason = enum {
    peer_unknown,
    oversize,
    uid_not_allowed,
    exe_mismatch,
    unknown_op,

    pub fn text(self: DenyReason) []const u8 {
        return switch (self) {
            .peer_unknown => "peer-unknown",
            .oversize => "request-too-large",
            .uid_not_allowed => "uid-not-allowed",
            .exe_mismatch => "peer-binary-mismatch",
            .unknown_op => "operation-not-allowed",
        };
    }
};

/// Pure decision function: order matters. Size and uid are checked before the
/// operation name, and the executable check before any process is spawned.
pub fn decide(policy: *const Policy, cred: ?sys.Cred, request: []const u8) Decision {
    const c = cred orelse return .{ .deny = .peer_unknown };
    if (request.len == 0 or request.len > 64) return .{ .deny = .oversize };
    if (!policy.allowsUid(c.uid)) return .{ .deny = .uid_not_allowed };
    if (std.mem.span(policy.require_exe).len > 0 and !peerExeMatches(c.pid, policy.require_exe)) {
        return .{ .deny = .exe_mismatch };
    }
    const op = parseOp(request) orelse return .{ .deny = .unknown_op };
    const exec = plan(policy.paths, op) orelse return .{ .deny = .unknown_op };
    return .{ .allow = exec };
}

fn peerExeMatches(pid: i32, want: [*:0]const u8) bool {
    if (pid <= 0) return false;
    var path_buf: [64]u8 = undefined;
    const p = std.fmt.bufPrint(&path_buf, "/proc/{d}/exe", .{pid}) catch return false;
    var target: [512]u8 = undefined;
    const pz = sys.pathZ(p);
    if (!pz.ok) return false;
    const got = sys.readlinkInto(pz.constPtr(), target[0..]) orelse return false;
    return std.mem.eql(u8, got, std.mem.sliceTo(want, 0));
}

// ---------------------------------------------------------------------------
// helper process side
// ---------------------------------------------------------------------------

pub const ServeError = error{BindFailed};

/// Serve requests. `stop_after` bounds the number of handled connections, which
/// is what the integration test uses; production passes null and runs forever.
///
/// After bind, the socket's group is the helper process' egid (ghmsock, from
/// `start-stop-daemon -c root:ghmsock`). The unprivileged manager (serve,
/// ghmmanager:ghmmanager) must connect to this socket, and on the target device
/// BusyBox 1.19.4's start-stop-daemon does NOT call initgroups() — verified on
/// the real MIPS/Linux-3.14 hardware: /proc/<pid>/status Groups: is empty for
/// serve. So serve has no supplementary groups and cannot reach a ghmsock-group
/// socket or traverse a ghmsock-group directory. The fix: chown the socket's
/// group to the manager's primary gid after bind, so serve connects via its own
/// primary group with no reliance on supplementary groups. The helper runs as
/// root and can chown; the init script creates the socket directory with the
/// manager's group for the same reason.
pub fn serve(socket_path: []const u8, policy: Policy, stop_after: ?usize) ServeError!usize {
    const fd = sys.listenUnix(socket_path, 4) catch return error.BindFailed;
    defer sys.closeFd(fd);
    // The socket's group after bind is the helper's egid (ghmsock). Change it to
    // the manager's primary gid so serve can connect without supplementary groups.
    // Only attempt this when running as root (the production case); in tests the
    // helper runs as the current user and chown would fail.
    if (sys.uidSelf() == 0) {
        if (!sys.chownGroup(socket_path, app.manager_gid)) {
            sys.logMsg("helper", "socket-chown-failed");
            return error.BindFailed;
        }
    }
    sys.logMsg("helper", "listening");
    var handled: usize = 0;
    while (stop_after == null or handled < stop_after.?) {
        const client = sys.accept(fd, 1000) catch |e| switch (e) {
            error.WouldBlock => continue,
            error.Io => return error.BindFailed,
        };
        handle(client, policy);
        handled += 1;
    }
    return handled;
}

fn handle(client: sys.Fd, policy: Policy) void {
    defer sys.closeFd(client);
    const cred = sys.peerCred(client) orelse {
        // Peer credentials are unavailable: refuse rather than assume root.
        sys.logMsg("helper", "peer-unknown");
        reply(client, .denied, "peer-unknown");
        return;
    };
    var buf: [65]u8 = undefined;
    const got = readLine(client, &buf, app.helper_request_read_ms) catch {
        sys.logMsg("helper", "request-too-large");
        reply(client, .denied, "request-too-large");
        return;
    };
    switch (decide(&policy, cred, got)) {
        .deny => |why| {
            sys.logMsg("helper", why.text());
            reply(client, .denied, why.text());
        },
        .allow => |exec| {
            if (exec.native) {
                if (policy.dry_run) {
                    sys.logMsg("helper", "dry-run allowed");
                    sys.logMsg("helper", "native log-tail");
                    reply(client, .ok, "dry-run");
                    return;
                }
                if (writeLogTail(&policy)) reply(client, .ok, "done") else reply(client, .failed, "exit-nonzero");
                return;
            }
            if (policy.dry_run) {
                // Nothing is spawned; the operator sees exactly what would run.
                sys.logMsg("helper", "dry-run allowed");
                sys.logExec(@ptrCast(&exec.argv));
                reply(client, .ok, "dry-run");
                return;
            }
            sys.logMsg("helper", exec.label);
            const argv: [*:null]const ?[*:0]const u8 = @ptrCast(&exec.argv);
            sys.logExec(argv);
            const status = sys.runFixed(argv, runtimeMs(exec.op));
            if (status == null) {
                reply(client, .failed, "timeout");
                return;
            }
            if (sys.exitOk(status.?)) reply(client, .ok, "done") else reply(client, .failed, "exit-nonzero");
        },
    }
}

// One request at a time, so one set of buffers: the raw tail, its redacted form, and the
// mirror (header plus redacted lines). Static rather than on the helper's stack.
var lt_raw: [app.max_log_tail_bytes]u8 = undefined;
var lt_red: [app.max_log_tail_bytes - 128]u8 = undefined;
var lt_out: [app.max_log_tail_bytes]u8 = undefined;

/// log-tail: read the rotation-aware tail of the log as root, redact it, and replace the
/// mirror (root:manager 0640 when the helper is root; a test helper keeps its own group).
/// Both log files must be regular, single-link, owned by the helper's own uid and
/// writable by nobody else: under /tmp a name proves nothing, so the open file is checked.
/// Nothing from the log is logged; the mirror holds only what the redactor returned.
pub fn writeLogTail(policy: *const Policy) bool {
    const self_uid = sys.uidSelf();
    var state: status_mod.LogSource = .ok;
    var dropped: usize = 0;
    var body: []const u8 = "";
    switch (status_mod.readRotatedTail(policy.log_path, &lt_raw, self_uid)) {
        .ok => |n| {
            if (n > 0) {
                body = redact.tailAndRedact(&lt_red, lt_raw[0..n], app.max_log_tail_lines, &dropped) catch blk: {
                    state = .unreadable;
                    break :blk "";
                };
            }
        },
        .missing => state = .missing,
        .unreadable => state = .unreadable,
    }
    const head = status_mod.mirrorHeader(&lt_out, state, dropped) orelse return false;
    if (head.len + body.len > lt_out.len) return false;
    @memcpy(lt_out[head.len .. head.len + body.len], body);
    const gid: ?u32 = if (self_uid == 0) app.manager_gid else null;
    sys.writeReportAtomic(policy.log_tail_path, lt_out[0 .. head.len + body.len], gid, 0o640) catch {
        sys.logMsg("helper", "log-tail write failed");
        return false;
    };
    return true;
}

const ReplyKind = enum { ok, denied, failed };

fn reply(client: sys.Fd, kind: ReplyKind, reason: []const u8) void {
    var buf: [64]u8 = undefined;
    const prefix = switch (kind) {
        .ok => "ok",
        .denied => "denied",
        .failed => "failed",
    };
    const line = std.fmt.bufPrint(&buf, "{s} {s}\n", .{ prefix, reason }) catch return;
    sys.writeAll(client, line) catch {};
}

/// One line, at most dst.len-1 bytes, with a deadline. A longer line is an
/// error: the request is refused, never truncated and interpreted.
/// One line, at most dst.len-1 bytes, with a deadline. `request` reads use the short
/// figure (a client that has not sent anything is not worth waiting for); the reply
/// read uses the operation's own runtime so a slow script is never mistaken for a
/// broken helper.
fn readLine(fd: sys.Fd, dst: []u8, timeout_ms: u64) ![]const u8 {
    const deadline = sys.monotonicMs() + timeout_ms;
    var n: usize = 0;
    while (true) {
        var one: [1]u8 = undefined;
        const got = sys.recvSome(fd, &one, deadline) catch return error.Io;
        if (got == 0) return error.Io;
        if (one[0] == '\n') break;
        if (n >= dst.len) return error.Io;
        dst[n] = one[0];
        n += 1;
    }
    return dst[0..n];
}

// ---------------------------------------------------------------------------
// manager side (unprivileged client)
// ---------------------------------------------------------------------------

pub const CallResult = union(enum) {
    ok,
    denied: []const u8,
    failed: []const u8,

    pub fn code(self: CallResult) []const u8 {
        return switch (self) {
            .ok => "ok",
            .denied => |r| r,
            .failed => |r| r,
        };
    }
};

const UnixAddr = extern struct {
    family: u16,
    path: [108]u8,
};

/// The wire form of a request: the operation name plus a newline. The helper will
/// not interpret an unterminated line, so a client that leaves the terminator out
/// gets no reply. Kept separate from call() so the framing has a unit test: the
/// round trip itself is covered by tests/run.sh, which needs a real socket.
pub fn framedRequest(dst: []u8, op: Op) ?[]const u8 {
    const name = op.name();
    if (name.len + 1 > dst.len) return null;
    @memcpy(dst[0..name.len], name);
    dst[name.len] = '\n';
    return dst[0 .. name.len + 1];
}

pub fn call(socket_path: []const u8, op: Op) CallResult {
    const cc = @cImport({
        @cInclude("sys/socket.h");
        @cInclude("sys/un.h");
    });
    var framed_buf: [64]u8 = undefined;
    const fd = cc.socket(cc.AF_UNIX, cc.SOCK_STREAM, 0);
    if (fd < 0) return .{ .failed = "socket-unavailable" };
    defer sys.closeFd(fd);

    if (socket_path.len == 0 or socket_path.len >= 108) return .{ .failed = "path-invalid" };
    var addr: UnixAddr = .{ .family = @intCast(cc.AF_UNIX), .path = [_]u8{0} ** 108 };
    @memcpy(addr.path[0..socket_path.len], socket_path);
    if (cc.connect(fd, @ptrCast(&addr), @sizeOf(UnixAddr)) != 0) return .{ .failed = "helper-unreachable" };

    // The framing is one line: the helper will not interpret a line it cannot see
    // terminated, so the client must send the newline and then half-close.
    const req = framedRequest(&framed_buf, op) orelse return .{ .failed = "name-too-long" };
    sys.writeAll(fd, req) catch return .{ .failed = "write-failed" };
    _ = cc.shutdown(fd, 1); // SHUT_WR: the helper reads until end of line

    var reply_buf: [64]u8 = undefined;
    const got = readLine(fd, &reply_buf, replyWaitMs(op)) catch {
        return .{ .failed = "no-reply" };
    };
    if (std.mem.startsWith(u8, got, "ok")) return .ok;
    if (std.mem.startsWith(u8, got, "denied ")) {
        // Only the helper's own fixed reason strings are accepted; anything else
        // is reported as a bare "denied" so a compromised helper cannot inject
        // text into a browser response.
        const reason = got["denied ".len..];
        for (std.enums.values(DenyReason)) |why| {
            if (std.mem.eql(u8, reason, why.text())) return .{ .denied = why.text() };
        }
        return .{ .denied = "denied" };
    }
    if (std.mem.startsWith(u8, got, "failed ")) {
        const reason = got["failed ".len..];
        if (std.mem.eql(u8, reason, "timeout")) return .{ .failed = "helper-timeout" };
        if (std.mem.eql(u8, reason, "exit-nonzero")) return .{ .failed = "helper-exit-nonzero" };
        return .{ .failed = "helper-error" };
    }
    return .{ .failed = "helper-error" };
}

// ---------------------------------------------------------------------------
// tests
// ---------------------------------------------------------------------------

test "request framing is one terminated line" {
    // Every operation name fits the helper's own limit and arrives newline
    // terminated: an unterminated line is refused, never guessed at.
    for (std.enums.values(Op)) |op| {
        var buf: [64]u8 = undefined;
        const req = framedRequest(&buf, op) orelse return error.TestUnexpectedResult;
        try std.testing.expectEqual(@as(u8, '\n'), req[req.len - 1]);
        try std.testing.expect(req.len <= 64);
        try std.testing.expectEqualStrings(op.name(), std.mem.trim(u8, req, "\n"));
        try std.testing.expectEqual(op, parseOp(std.mem.trim(u8, req, "\n")).?);
        // A buffer that cannot hold the terminator must fail, not truncate.
        var small: [8]u8 = undefined;
        if (op.name().len + 1 > small.len) {
            try std.testing.expectEqual(@as(?[]const u8, null), framedRequest(&small, op));
        }
    }
}

test "op parsing is exact" {
    try std.testing.expectEqual(@as(?Op, .restart_app), parseOp("restart-app"));
    try std.testing.expectEqual(@as(?Op, .reboot_module), parseOp("reboot-module"));
    try std.testing.expectEqual(@as(?Op, null), parseOp("restart-app; rm -rf /"));
    try std.testing.expectEqual(@as(?Op, null), parseOp("RESTART-APP"));
    try std.testing.expectEqual(@as(?Op, null), parseOp("restart app"));
    try std.testing.expectEqual(@as(?Op, null), parseOp(""));
    try std.testing.expectEqual(@as(?Op, null), parseOp("reboot"));
}

// R04: the three SSH-authorizing verbs are not "disabled", they do not exist. Each
// one is asserted in its wire form, so a re-addition under the same name fails here:
// parseOp yields null, which decide() turns into the existing unknown-op refusal, and
// no operation name in the enum can ever produce one of these strings.
test "the removed SSH verbs are refused as unknown operations" {
    const Form = struct { wire: []const u8, trailing: []const u8, prefixed: []const u8 };
    const removed = [_]Form{
        .{ .wire = "install-ssh-keys", .trailing = "install-ssh-keys ", .prefixed = "ap-install-ssh-keys" },
        .{ .wire = "start-ssh", .trailing = "start-ssh ", .prefixed = "restart-ssh" },
        .{ .wire = "stop-ssh", .trailing = "stop-ssh ", .prefixed = "stop-ssh-now" },
    };
    const policy = Policy{ .allow_uids = .{ 423, 0, 0, 0 }, .allow_count = 1 };
    for (removed) |f| {
        try std.testing.expectEqual(@as(?Op, null), parseOp(f.wire));
        // Also refused in the shapes a client might actually send.
        try std.testing.expectEqual(@as(?Op, null), parseOp(f.trailing));
        try std.testing.expectEqual(@as(?Op, null), parseOp(f.prefixed));
        switch (decide(&policy, .{ .uid = 423, .gid = 423, .pid = 1 }, f.wire)) {
            .deny => |why| try std.testing.expectEqual(DenyReason.unknown_op, why),
            .allow => return error.TestUnexpectedResult,
        }
        // An allowed uid asking for a removed verb is refused for the operation, never for
        // the uid: the ordering that made this chain work in the first place is intact.
        for (std.enums.values(Op)) |op| {
            try std.testing.expect(!std.mem.eql(u8, op.name(), f.wire));
        }
    }
}

test "no operation reaches the SSH server or writes the key file" {
    // Asserted against the enum's own spellings rather than a list of what should be absent:
    // a new operation that names ssh, dropbear or authorized_keys trips here unless it is one
    // of the two request-side SSH key operations, and those run exactly the manager's
    // `sshkey-request` / `sshkey-report` verbs. The verb that writes the key file,
    // `sshkey-confirm`, is reachable from no operation: only the button daemon runs it.
    for (std.enums.values(Op)) |op| {
        const n = op.name();
        const ssh_request_side = op == .ssh_key_request or op == .ssh_key_report;
        for ([_][]const u8{ "ssh", "dropbear", "key", "authorized" }) |bad| {
            if (!ssh_request_side) try std.testing.expect(std.mem.indexOf(u8, n, bad) == null);
        }
        if (plan(.{}, op)) |e| {
            if (e.native) {
                // Runs no program at all.
                for (e.argv) |a| try std.testing.expectEqual(@as(?[*:0]const u8, null), a);
                continue;
            }
            const prog = std.mem.sliceTo(e.argv[0].?, 0);
            for ([_][]const u8{ "dropbear", "/bin/cp", "sshd" }) |bad| {
                try std.testing.expect(std.mem.indexOf(u8, prog, bad) == null);
            }
            const sub = if (e.argv[1]) |a| std.mem.sliceTo(a, 0) else "";
            try std.testing.expect(std.mem.indexOf(u8, sub, "confirm") == null);
            // The base verbs the helper reaches are the dispatch, status and commit forms: the
            // detached `-run` roles are re-exec targets, never helper operations.
            try std.testing.expect(!std.mem.endsWith(u8, sub, "-run"));
            if (ssh_request_side) {
                try std.testing.expectEqualStrings(app.default_sshkey_program, prog);
                try std.testing.expectEqualStrings(if (op == .ssh_key_request) "sshkey-request" else "sshkey-report", sub);
            }
            // Every surviving program is one of the packaged fixed-path constants, and
            // every one of them is a file the manager cannot write.
            const known = [_][]const u8{
                app.default_app_init_script,
                app.default_reboot_program,
                app.default_settings_program,
                app.default_ap_program,
                app.default_reset_program,
                app.default_update_program,
                app.default_sshkey_program,
                app.default_manager_program,
            };
            var found = false;
            for (known) |k| {
                if (std.mem.eql(u8, k, prog)) found = true;
            }
            try std.testing.expect(found);
        } else {
            return error.TestUnexpectedResult;
        }
    }
}

test "every operation's argv is program plus fixed subcommand" {
    // The claim this defends: a request carries no data that can become an argument.
    // Shape is checked for all of them, so an operation added later with an argument
    // derived from anything but a compile-time constant has to break this test.
    for (std.enums.values(Op)) |op| {
        const e = plan(.{}, op) orelse return error.TestUnexpectedResult;
        try std.testing.expectEqualStrings(op.name(), e.label);
        // Only log-tail is native, and a native operation has no argv to shape.
        try std.testing.expectEqual(op == .log_tail, e.native);
        if (e.native) continue;
        try std.testing.expect(e.argv[0] != null);
        const prog = std.mem.sliceTo(e.argv[0].?, 0);
        try std.testing.expectEqual(@as(u8, '/'), prog[0]);
        try std.testing.expectEqualStrings(op.name(), e.label);
        switch (op) {
            // reboot-module is the one operation that takes no subcommand at all.
            .reboot_module => try std.testing.expectEqual(@as(?[*:0]const u8, null), e.argv[1]),
            else => {
                const arg = std.mem.sliceTo(e.argv[1].?, 0);
                try std.testing.expect(arg.len > 0);
                try std.testing.expect(std.mem.indexOfAny(u8, arg, " /\t\n") == null);
            },
        }
        try std.testing.expectEqual(@as(?[*:0]const u8, null), e.argv[2]);
        try std.testing.expectEqual(@as(?[*:0]const u8, null), e.argv[3]);
    }
}

test "the reply wait always outlasts the operation" {
    for (std.enums.values(Op)) |op| {
        try std.testing.expect(replyWaitMs(op) > runtimeMs(op));
        if (op.isScripted()) {
            // The scripted ones run uci/netifd or hostapd: seconds on this hardware.
            try std.testing.expect(runtimeMs(op) > app.helper_max_runtime_ms);
        } else {
            try std.testing.expectEqual(app.helper_max_runtime_ms, runtimeMs(op));
        }
    }
}

test "log-tail: a redacted, rotation-aware copy, and nothing for a file someone else owns" {
    var lb: [96]u8 = undefined;
    const log = std.fmt.bufPrint(&lb, "/tmp/ghm-lt-log-{d}", .{sys.pidSelf()}) catch return;
    var ob: [100]u8 = undefined;
    const old = std.fmt.bufPrint(&ob, "{s}.old", .{log}) catch return;
    var mb: [96]u8 = undefined;
    const mirror = std.fmt.bufPrint(&mb, "/tmp/ghm-lt-mirror-{d}", .{sys.pidSelf()}) catch return;
    defer sys.remove(log);
    defer sys.remove(old);
    defer sys.remove(mirror);
    sys.writePrivateFile(old, "before rotation\n") catch return;
    sys.writePrivateFile(log, "mqtt password=hunter2secret\nafter rotation\n") catch return;

    const policy = Policy{ .log_path = log, .log_tail_path = mirror };
    try std.testing.expect(writeLogTail(&policy));
    var dst: [512]u8 = undefined;
    const m = status_mod.readMirror(mirror, sys.uidSelf(), std.os.linux.getegid(), &dst) orelse
        return error.TestUnexpectedResult;
    try std.testing.expect(m.state == .ok);
    try std.testing.expect(std.mem.indexOf(u8, m.body, "before rotation\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, m.body, "after rotation\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, m.body, "hunter2secret") == null);
    try std.testing.expect(std.mem.indexOf(u8, m.body, "[redacted]") != null);

    // A missing log leaves a mirror that says so, with no lines.
    sys.remove(log);
    sys.remove(old);
    try std.testing.expect(writeLogTail(&policy));
    const gone = status_mod.readMirror(mirror, sys.uidSelf(), std.os.linux.getegid(), &dst) orelse
        return error.TestUnexpectedResult;
    try std.testing.expect(gone.state == .missing);
    try std.testing.expectEqual(@as(usize, 0), gone.body.len);

    // A log reached through a symlink is not read: root would follow it anywhere.
    _ = std.c.symlink("/etc/passwd", sys.pathZ(log).constPtr());
    try std.testing.expect(writeLogTail(&policy));
    const linked = status_mod.readMirror(mirror, sys.uidSelf(), std.os.linux.getegid(), &dst) orelse
        return error.TestUnexpectedResult;
    try std.testing.expect(linked.state == .unreadable);
    try std.testing.expectEqual(@as(usize, 0), linked.body.len);
}

test "plan uses fixed absolute argv only" {
    const p = plan(.{}, .restart_app).?;
    try std.testing.expectEqualStrings(app.default_app_init_script, std.mem.sliceTo(p.argv[0].?, 0));
    try std.testing.expectEqualStrings("restart", std.mem.sliceTo(p.argv[1].?, 0));
    try std.testing.expectEqual(@as(?[*:0]const u8, null), p.argv[2]);

    const s = plan(.{}, .apply_mqtt).?;
    try std.testing.expectEqualStrings(app.default_settings_program, std.mem.sliceTo(s.argv[0].?, 0));
    try std.testing.expectEqualStrings("apply-mqtt", std.mem.sliceTo(s.argv[1].?, 0));

    // Operation data can never change the program that is executed: Paths is operator
    // configuration given to the helper at startup, and the only paths it holds are the
    // packaged scripts. A caller cannot supply one.
    const custom = plan(.{ .settings = "/tmp/zzz-test-script" }, .apply_network).?;
    try std.testing.expectEqualStrings("/tmp/zzz-test-script", std.mem.sliceTo(custom.argv[0].?, 0));
}

test "the LED operations run the manager's own led-mode verbs and nothing else" {
    // Each one is the manager binary with the one verb of the same name, and that verb is one
    // ledmode.zig accepts: the mode travels as the operation, never as an argument.
    const ledmode = @import("ledmode.zig");
    var count: usize = 0;
    for (std.enums.values(Op)) |op| {
        const is_led = std.mem.startsWith(u8, op.name(), "led-mode-");
        const e = plan(.{}, op).?;
        const sub = if (e.argv[1]) |a| std.mem.sliceTo(a, 0) else "";
        // No other operation reaches a led-mode verb.
        try std.testing.expectEqual(is_led, ledmode.isVerb(sub));
        if (!is_led) continue;
        count += 1;
        try std.testing.expectEqualStrings(app.default_manager_program, std.mem.sliceTo(e.argv[0].?, 0));
        try std.testing.expectEqualStrings(op.name(), sub);
        try std.testing.expect(!op.isScripted());
    }
    try std.testing.expectEqual(@as(usize, 4), count);
}

test "no operation can confirm a password request" {
    const pwreset = @import("pwreset.zig");
    for (std.enums.values(Op)) |op| {
        const mine = op == .password_request or op == .password_report;
        const e = plan(.{}, op).?;
        const sub = if (e.argv[1]) |a| std.mem.sliceTo(a, 0) else "";
        // Only these two reach a password verb, and it is the one they are named after.
        try std.testing.expectEqual(mine, pwreset.isVerb(sub));
        try std.testing.expectEqual(mine, std.mem.indexOf(u8, op.name(), "password") != null);
        if (!mine) continue;
        try std.testing.expectEqualStrings(app.default_manager_program, std.mem.sliceTo(e.argv[0].?, 0));
        try std.testing.expectEqualStrings(op.name(), sub);
    }
    try std.testing.expectEqual(@as(?Op, null), parseOp("password-confirm"));
}

test "policy denies by default and in a fixed order" {
    const policy = Policy{};
    try std.testing.expect(!policy.allowsUid(0));
    try std.testing.expect(!policy.allowsUid(1000));

    var p2 = Policy{};
    p2.allow_uids[0] = 600;
    p2.allow_count = 1;
    try std.testing.expect(p2.allowsUid(600));
    try std.testing.expect(!p2.allowsUid(601));

    const cred = sys.Cred{ .pid = 1, .uid = 600, .gid = 600 };
    try std.testing.expect(decide(&p2, cred, "restart-app") == .allow);
    try std.testing.expect(decide(&p2, cred, "restart-app rm -rf /") == .deny);
    try std.testing.expectEqualStrings("operation-not-allowed", decide(&p2, cred, "restart-app rm -rf /").deny.text());
    try std.testing.expectEqualStrings("uid-not-allowed", decide(&p2, sys.Cred{ .pid = 1, .uid = 0, .gid = 0 }, "restart-app").deny.text());
    try std.testing.expectEqualStrings("peer-unknown", decide(&p2, null, "restart-app").deny.text());

    var huge: [200]u8 = undefined;
    @memset(&huge, 'a');
    try std.testing.expectEqualStrings("request-too-large", decide(&p2, cred, &huge).deny.text());
    // Size is checked before uid, so an oversized probe from any peer is refused
    // without consulting the allowlist.
    try std.testing.expectEqualStrings("request-too-large", decide(&p2, sys.Cred{ .pid = 1, .uid = 0, .gid = 0 }, &huge).deny.text());
}
