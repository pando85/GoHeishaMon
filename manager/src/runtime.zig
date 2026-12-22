//! Manager runtime: the authenticated operations behind the API.
//!
//! Split from the HTTP layer so the security-relevant state machine (login,
//! lockout, CSRF, session rotation, credential change, key list) is testable
//! without a socket, and no handler performs ad-hoc I/O.

const std = @import("std");
const counter_floor = @import("counter_floor.zig");
const app = @import("app.zig");
const ct = @import("ct.zig");
const sys = @import("sys.zig");
const kdf = @import("kdf.zig");
const bundle = @import("bundle.zig");
const entropy = @import("entropy.zig");
const sessions = @import("sessions.zig");
const state = @import("state.zig");
const helper = @import("helper.zig");
const config = @import("config.zig");
const settings = @import("settings.zig");
const http = @import("http.zig");
const txn = @import("txn.zig");
const enroll = @import("enroll.zig");
const recovery = @import("recovery.zig");
const update = @import("update.zig");
const verify = @import("update_verify.zig");
const manifest = @import("manifest.zig");
const https = @import("https.zig");
const status = @import("status.zig");
const base_report = @import("base_report.zig");

/// The bundle's declared intent, in the journal's vocabulary. The two enums are separate
/// because one belongs to a file format and the other to recovery logic: a change to the
/// bundle schema must not be able to change what boot recovery believes.
fn journalIntent(i: bundle.Intent) enroll.Intent {
    return switch (i) {
        .enrol => .enrol,
        .re_enrol => .re_enrol,
        .repair_network => .repair_network,
    };
}

/// Fixed, non-secret reason tokens for a failed activation, so the console and the log say
/// what happened without describing the credential that did not make it.
fn enrollmentReason(e: anyerror) []const u8 {
    return switch (e) {
        error.StateError => "state-error",
        error.KeysError => "keys-error",
        error.StorageError => "storage-error",
        else => "enroll-error",
    };
}

pub const Runtime = struct {
    pub const Config = struct {
        state_dir: []const u8 = app.default_state_dir,
        identity_dir: []const u8 = app.default_identity_dir,
        hostname: []const u8 = app.default_hostname,
        helper_socket: []const u8 = app.default_helper_socket,
        kdf_iters: u32 = app.kdf_default_iters,
        log_path: []const u8 = app.default_log_path,
        // M4: the release surface. Everything here is a startup fact - a path, an identity,
        // a trust file - decided before any request exists. None of it may come from an HTTP
        // message or from a manifest, because the manifest is the thing being checked.
        app_live_path: []const u8 = app.default_app_live_path,
        app_factory_path: []const u8 = app.default_app_factory_path,
        stage_dir: []const u8 = app.default_state_dir,
        /// Where the release script writes its report. A path, not a name: the tests point it
        /// somewhere they own, and a device uses the packaged one.
        update_report: []const u8 = app.update_report_path,
        /// Where root publishes the OTA transaction mirror and the authoritative committed
        /// counter. Paths, not names: the tests point them at files they own, and a device
        /// uses the packaged ones. The root runner itself always writes the compile-time
        /// constants; these only redirect what the manager reads.
        update_status_path: []const u8 = verify.status_path,
        update_counter_path: []const u8 = verify.counter_path,
        /// The monotonic floors a base switch carries (src/counter_floor.zig). Paths so the
        /// tests can own them; a device reads the packaged overlay and /rom copies.
        app_floor_path: []const u8 = app.app_floor_file,
        app_floor_rom_path: []const u8 = app.app_floor_rom_file,
        base_counter_path: []const u8 = app.base_counter_file,
        base_counter_rom_path: []const u8 = app.base_counter_rom_file,
        stage_limit_bytes: ?u64 = null,
        /// Where the board says what it is, and which base it runs. Both feed manifest
        /// policy; both are files the manager reads rather than values a request can set.
        model_file: []const u8 = app.default_model_file,
        base_version_file: []const u8 = app.default_base_version_file,
        app_version_file: []const u8 = app.default_app_version_file,
        /// `--release-ca`: the PEM bundle used to verify the release host. Without it the
        /// download path is refused outright, because an unverified TLS peer proves nothing
        /// about who signed the bytes.
        ca_file: []const u8 = "",
        resolves: []const https.Mapping = &.{},
        release_port: u16 = app.release_port,
        channel: manifest.Channel = .stable,
        /// `--release-clock`: the operator asserts this device's wall clock is correct, as an
        /// override. Without it the answer is the time-sync marker (`clock_marker`): there is
        /// no RTC, and without a trustworthy clock certificate validation is meaningless, so
        /// until ntpd has set the clock the GitHub path stays off and only upload runs.
        clock_ok: bool = false,
        /// Where the ntpd hook leaves its root-owned marker. Tests point it elsewhere.
        clock_marker: []const u8 = app.clock_marker_path,
        /// The helper's redacted copy of the log tail (`--log-tail`), read when `log_path`
        /// is root-only. It must be root's (uid 0) report for the manager's group at 0640.
        log_tail_path: []const u8 = app.log_tail_path,
        /// The collector's health and settings records (src/collector.zig): where they are,
        /// and the owner and group a record must carry to be believed. Read only.
        collector_dir: []const u8 = app.default_collector_status_dir,
        collector_uid: u32 = app.collector_uid,
        collector_gid: u32 = app.manager_gid,
        /// v2.1.1: root's SSH key report (sshkeys.zig), and the owner and group it must carry
        /// to be believed. Read only: the manager never writes the request or the key file.
        sshkey_report: []const u8 = "/var/run/goheishamon-manager/sshkey-report",
        sshkey_report_uid: u32 = 0,
        sshkey_report_gid: u32 = app.manager_gid,
        /// Root's report of the web password request (pwreset.zig), believed on the same terms.
        password_report: []const u8 = "/var/run/goheishamon-manager/password-report",
        password_report_uid: u32 = 0,
        password_report_gid: u32 = app.manager_gid,
        /// The bottom-LED setting (led_api.zig): root's report of `LedMode`, and the owner and
        /// group it must carry to be believed. The manager never opens the collector config.
        led_mode_report: []const u8 = app.led_mode_report,
        led_mode_report_uid: u32 = 0,
        led_mode_report_gid: u32 = app.manager_gid,
        /// The console base update (base_api.zig): the manager's own stage directory on tmpfs,
        /// root's two reports and the owner and group they must carry, and where the kernel says
        /// how much memory is free. Paths so the tests can own them.
        base_stage_dir: []const u8 = app.base_stage_dir,
        base_install_report: []const u8 = app.base_install_report,
        base_status_report: []const u8 = app.base_status_report,
        base_report_uid: u32 = 0,
        base_report_gid: u32 = app.manager_gid,
        meminfo_path: []const u8 = "/proc/meminfo",
        /// The trial gate's countdown and the owner it must have.
        trial_gate_status: []const u8 = app.trial_gate_status_path,
        trial_gate_uid: u32 = 0,
        trial_gate_gid: u32 = 0,
    };

    cfg: Config,
    st: state.State = .{},
    /// The OTA state machine and its buffers. Built on first use (after the identity and
    /// state files have been read), because the device's model and base version come from
    /// the filesystem and must not be invented.
    upd: update.Engine = undefined,
    upd_scratch: update.Scratch = .{},
    upd_ready: bool = false,
    upd_model: [64]u8 = [_]u8{0} ** 64,
    upd_model_len: usize = 0,
    upd_base: [32]u8 = [_]u8{0} ** 32,
    upd_base_len: usize = 0,
    /// What boot reconciliation decided, kept for the console: an operator who power-cycled
    /// in the middle of an activation needs to be told what the manager did about it.
    upd_reconciled: bool = false,
    upd_reconcile_action: []const u8 = "",
    upd_reconcile_reason: []const u8 = "",
    store: sessions.Store = undefined,
    throttle: sessions.Throttle = .{},
    state_buf: [app.max_state_file_bytes]u8 = undefined,
    // R04: `key_buf`, `key_lines`, `key_copy`, `key_copy_used` and `merged` existed so the
    // web handlers could read the key list back, merge an added line into it, and hand the
    // result to the helper to copy into /etc/dropbear. There is no such path any more, so
    // none of these buffers are needed: the manager never parses its key file.
    device_id: []const u8 = "",

    // All scratch buffers are declared up front: Zig containers do not allow
    // fields after declarations, and keeping them together makes the static
    // footprint of the manager auditable in one place.
    hostname_buf: [64]u8 = [_]u8{0} ** 64,
    hostname_len: usize = 0,
    /// Path buffer for `keysPath`, used by the one writer of the bundle's key record.
    key_copy_first: [512]u8 = [_]u8{0} ** 512,
    /// Separate buffer for refresh(): its slices must never be handed out, and
    /// it must not alias state_buf, which cfg.hostname may point into.
    refresh_buf: [app.max_state_file_bytes]u8 = [_]u8{0} ** app.max_state_file_bytes,

    // M3: configuration transactions and the recovery inputs.
    rec: recovery.Scratch = .{},
    /// This boot's identifier, read once. Everything monotonic in a transaction
    /// record is stamped with it, which is what makes "the box rebooted during a
    /// confirmation window" decidable after the reboot.
    boot_buf: [app.max_boot_id_bytes]u8 = [_]u8{0} ** app.max_boot_id_bytes,
    boot_len: usize = 0,
    /// The last reconciliation pass, so the server loop ticks about
    /// app.txn_tick_ms instead of once per accepted connection.
    last_tick_ms: u64 = 0,
    /// Set when a committed change made the certificate's names wrong (the
    /// hostname moved), so the loop re-issues between connections.
    tls_dirty: bool = false,
    /// Confirmation window override for the test harness only: 120 s is too long
    /// to exercise in a black-box suite. Never settable by a request.
    window_ms: u64 = app.txn_window_ms,
    /// The hostname as configured at startup, so a transaction that is restored can
    /// put the access policy back exactly as it was.
    base_hostname: []const u8 = app.default_hostname,
    /// When the helper was last asked for a fresh log tail (monotonic ms; 0 = never).
    log_tail_at_ms: u64 = 0,
    /// A console sign-in keeps a factory install. `due` from the first sign-in of this process
    /// until root says there is nothing left to keep; `failed` is `due` after a refusal.
    keep: enum { idle, due, failed, done } = .idle,
    keep_at_ms: u64 = 0,
    pending_host_buf: [64]u8 = [_]u8{0} ** 64,
    pending_host_len: usize = 0,

    /// The OTA engine, built once from startup configuration plus what the device says about
    /// itself. Model and base version come from the same files `/api/status` reports, so the
    /// console and the manifest policy can never disagree about what device this is.
    pub fn updater(self: *Runtime) *update.Engine {
        if (!self.upd_ready) self.initUpdate();
        // Time sync arrives after startup (ntpd needs the network), and can be lost: the
        // engine asks the same question as /api/status every time, never a startup copy.
        self.upd.clock_ok = self.clockSynced();
        return &self.upd;
    }

    /// Is the wall clock trustworthy? The operator's `--release-clock` override, or the
    /// marker root's ntpd hook leaves once a server has set the time.
    pub fn clockSynced(self: *const Runtime) bool {
        return self.cfg.clock_ok or sys.rootMarker(self.cfg.clock_marker);
    }

    fn initUpdate(self: *Runtime) void {
        const src = status.Sources{
            .log_path = self.cfg.log_path,
            // The storage gate measures the filesystem a candidate would land on, which is the
            // stage directory rather than "/" : on this image those are the same overlay, but a
            // test or a future layout where they differ must not be told there is room when the
            // bytes would not fit.
            .overlay_path = self.cfg.stage_dir,
            .model_file = self.cfg.model_file,
            .base_version_file = self.cfg.base_version_file,
        };
        var sc: status.Scratch = .{};
        const snap = status.collect(&sc, src, self.cfg.identity_dir, self.enrolled());
        self.copyInto(&self.upd_model, &self.upd_model_len, snap.model);
        self.copyInto(&self.upd_base, &self.upd_base_len, snap.base_version);
        self.upd = .{
            .dir = self.cfg.state_dir,
            .stage_dir = self.cfg.stage_dir,
            .report_path = self.cfg.update_report,
            .status_path = self.cfg.update_status_path,
            .counter_path = self.cfg.update_counter_path,
            // Malformed fails closed: the highest floor refuses every app release.
            .app_floor = counter_floor.pair(self.cfg.app_floor_path, self.cfg.app_floor_rom_path) catch std.math.maxInt(u64),
            .live_path = self.cfg.app_live_path,
            .factory_path = self.cfg.app_factory_path,
            .target = app.target_id,
            .model = self.upd_model[0..self.upd_model_len],
            .channel = self.cfg.channel,
            .base_version = self.upd_base[0..self.upd_base_len],
            .manager_version = app.manager_version,
            .ca_file = self.cfg.ca_file,
            .resolves = self.cfg.resolves,
            .release_port = self.cfg.release_port,
            .clock_ok = self.cfg.clock_ok,
            .stage_limit_bytes = self.cfg.stage_limit_bytes,
            .boot = self.boot(),
            // R12: no health sampler crosses this seam. The manager's only privileged capability is to
            // ask root to run, observe or undo one transaction; whether a candidate works is decided by
            // root's authenticated progress probe, inside the transaction, where the candidate runs.
            .hooks = .{ .actor = .{ .ptr = self, .call = helperActor } },
            .sc = &self.upd_scratch,
        };
        self.upd_ready = true;
        _ = self.upd.load();
    }

    fn copyInto(self: *Runtime, dst: []u8, len: *usize, text: []const u8) void {
        const n = @min(text.len, dst.len);
        @memcpy(dst[0..n], text[0..n]);
        len.* = n;
        _ = self;
    }

    /// Free bytes on the filesystem that would hold a candidate. Measured when it is needed
    /// rather than cached: the storage gate is a question about this flash right now, and an
    /// operator who frees space should get a different answer without restarting anything.
    pub fn stageFreeBytes(self: *const Runtime) ?u64 {
        return status.freeSpace(self.cfg.stage_dir);
    }

    /// Runs once at startup, before anything is served: what an interrupted transaction means is
    /// decided here, so a device that was unplugged in the middle of an update comes back either on
    /// the known-good application or still inside the root transaction that owns it, never on a
    /// binary nobody can account for.
    ///
    /// Root's counter is adopted first and only upwards: it is the authority on what is installed
    /// (docs/m4-ota.md), a value the manager cannot lower, and a record that disagrees with it means
    /// the manager's journal is the stale one.
    pub fn reconcileUpdate(self: *Runtime) void {
        const e = self.updater();
        const now = sys.monotonicMs();

        // Consult root status before trusting journal.
        // Try to read the root counter file directly (the engine's configured path, so the
        // host suites observe the same code path against a file they own).
        var counter_buf: [512]u8 = undefined;
        if (sys.readSmallFile(e.counter_path, &counter_buf)) |root_status| {
            // File exists: parse it.
            if (verify.parseRecord(root_status)) |root_rec| {
                // If root counter > known.counter, adopt root evidence (root wins).
                if (root_rec.counter > e.known.counter) {
                    e.known.counter = root_rec.counter;
                    if (root_rec.version_len > 0) {
                        _ = e.known.version.set(root_rec.versionText());
                    }
                    if (root_rec.digest_len > 0) {
                        _ = e.known.digestSet(root_rec.digestText());
                    }
                    e.known.factory = false;
                    // Save the adopted known-good record.
                    e.saveKnown() catch {};
                    sys.logMsg("update", "adopted root evidence");
                }
            } else |_| {
                // File exists but is corrupt: fail closed.
                self.upd_reconciled = true;
                self.upd_reconcile_action = "corrupt";
                self.upd_reconcile_reason = "root-status-corrupt";
                sys.logMsg("update", "root status corrupt; refusing updates");
                return;
            }
        } else |_| {
            // File doesn't exist: factory state or test environment, proceed normally.
        }

        const r = update.reconcile(e, now, e.liveIsCandidate());
        self.upd_reconciled = true;
        switch (r) {
            .idle => return,
            .discarded => |why| {
                self.upd_reconcile_action = "discarded";
                self.upd_reconcile_reason = why.name();
            },
            .pending => {
                self.upd_reconcile_action = "pending";
                self.upd_reconcile_reason = e.rec.reason.name();
            },
            .continuing => {
                // Root still owns the transaction the manager dispatched before it restarted. The
                // window is not reopened and the candidate is not re-judged here: that is the
                // transaction's job, and it is still running.
                self.upd_reconcile_action = "trial";
                self.upd_reconcile_reason = e.rec.reason.name();
            },
            .settled => |why| {
                // The transaction answered while nobody was watching. Root's published evidence closes
                // the manager's record, which is the only reason the record existed.
                self.upd_reconcile_action = "settled";
                self.upd_reconcile_reason = why.name();
            },
            .aborted => |why| {
                self.upd_reconcile_action = "aborted";
                self.upd_reconcile_reason = why.name();
            },
            .needs_restore => |why| {
                // The record claims a candidate may be live and the filesystem says it is not.
                // Restoring is the only answer that cannot leave an unproven binary running,
                // and it happens now rather than on some later request: the device is already
                // in a state the operator did not ask for.
                self.upd_reconcile_action = "restored";
                self.upd_reconcile_reason = why.name();
                _ = e.restore(why, now);
            },
            .corrupt => {
                self.upd_reconcile_action = "corrupt";
                self.upd_reconcile_reason = update.Reason.record_corrupt.name();
            },
        }
        sys.logMsg("update", self.upd_reconcile_action);
    }

    /// Time-driven work for the OTA machine, run from the server idle tick: one bounded step of a
    /// download, then one observation of the root-owned transaction. Neither belongs in a request
    /// handler: a stalled network must not be able to hold up the console, and a device nobody is
    /// looking at must still finish deciding about its own firmware. The observation only reads what
    /// root published and asks root to refresh it; deciding is not done here (R12).
    /// Whether the OTA machine needs a scheduled wake-up rather than a knock.
    pub fn updateBusy(self: *Runtime) bool {
        if (!self.upd_ready) return false;
        const e = &self.upd;
        return e.dl.active or e.rec.phase == .trial or e.rec.phase == .restoring;
    }

    pub fn tickUpdate(self: *Runtime, now: u64) void {
        if (!self.upd_ready) return;
        const e = &self.upd;
        if (e.dl.active) {
            e.free_bytes = self.stageFreeBytes();
            _ = update.fetchStep(e, now);
        }
        if (e.rec.phase == .trial) _ = e.tick(now);
    }

    pub fn init(cfg: Config) Runtime {
        return .{
            .cfg = cfg,
            .base_hostname = cfg.hostname,
            .st = .{},
            .store = sessions.Store.init(),
        };
    }

    /// Load persisted state. A missing or corrupt file means "not enrolled",
    /// which is the fail-closed condition: no default password exists anywhere.
    pub fn loadState(self: *Runtime) void {
        var pbuf: [512]u8 = undefined;
        self.st = state.load(self.cfg.state_dir, &pbuf, &self.state_buf) catch {
            self.st = .{};
            sys.logMsg("runtime", "enrollment required");
            return;
        };
        if (self.st.hostname.len > 0) self.cfg.hostname = self.st.hostname;
        if (self.st.locked or self.st.failed_attempts > 0) {
            self.throttle.restore(self.st.failed_attempts, self.st.locked, sys.monotonicMs());
        }
    }

    /// Re-read the durable state so a change made by another process — the CLI
    /// replacing a credential on the device console, or a recovery path clearing
    /// enrolment — takes effect in a running server without a restart. Without
    /// this, `enroll --confirm-replace` over SSH would leave the web interface
    /// accepting the credential it was supposed to destroy.
    ///
    /// Only the credential-bearing fields are adopted. The live counters the
    /// server owns (failed attempts, lockout, session table) stay in RAM, because
    /// a second writer cannot know what this one has seen. The file is replaced
    /// atomically, so the read sees either the whole old version or the whole new
    /// one; the cost is one bounded 8 KiB read per request.
    pub fn refresh(self: *Runtime) bool {
        var pbuf: [512]u8 = undefined;
        const parsed = state.load(self.cfg.state_dir, &pbuf, &self.refresh_buf) catch |err| {
            self.store.dropAll();
            if (err != error.NotFound) return false;
            self.st = .{};
            self.throttle = .{};
            self.releasePendingHostname();
            return true;
        };
        if (parsed.writes == self.st.writes and parsed.generation == self.st.generation and
            parsed.enrolled == self.st.enrolled) return true;
        const invalidated = parsed.generation != self.st.generation or parsed.enrolled != self.st.enrolled;
        // The name the certificate carries now, copied out before the reload: cfg.hostname
        // may be a slice of state_buf, which the reload overwrites.
        var old_host_buf: [64]u8 = undefined;
        const old_host_len = @min(self.cfg.hostname.len, old_host_buf.len);
        @memcpy(old_host_buf[0..old_host_len], self.cfg.hostname[0..old_host_len]);
        // Reload through the persistent backing buffer; no field may retain a slice into refresh_buf.
        self.st = state.load(self.cfg.state_dir, &pbuf, &self.state_buf) catch {
            self.store.dropAll();
            return false;
        };
        if (invalidated) {
            self.store.dropAll();
            self.throttle = .{};
            self.throttle.restore(self.st.failed_attempts, self.st.locked, sys.monotonicMs());
            self.releasePendingHostname();
            // Re-issue only when the certificate's names are now wrong. An enrollment
            // or reset by another process changes who owns the device, not what it is
            // called: a fresh certificate for the same name would only change the
            // fingerprint the owner just pinned (the key itself is never replaced).
            if (old_host_len != self.cfg.hostname.len or self.cfg.hostname.len > old_host_buf.len or
                !std.mem.eql(u8, old_host_buf[0..old_host_len], self.cfg.hostname))
                self.tls_dirty = true;
        }
        sys.logMsg("runtime", "state reloaded");
        return true;
    }

    fn persist(self: *Runtime) !void {
        self.st.hostname = self.cfg.hostname;
        state.save(self.cfg.state_dir, &self.st) catch return error.Io;
    }

    pub fn enrolled(self: *const Runtime) bool {
        return self.st.enrolled;
    }

    // -----------------------------------------------------------------------
    // sessions
    // -----------------------------------------------------------------------

    pub const SessionInfo = struct {
        index: usize,
        token: [sessions.token_hex_len]u8,
        /// True when the caller must (re)send the session cookie.
        fresh: bool,
    };

    pub fn sessionFor(self: *Runtime, presented: ?[]const u8, now: u64) ?SessionInfo {
        if (presented) |t| {
            if (self.store.find(t, now)) |idx| {
                if (self.store.validFor(idx, self.st.generation)) {
                    self.store.touch(idx, now);
                    var tok: [sessions.token_hex_len]u8 = .{0} ** sessions.token_hex_len;
                    @memcpy(tok[0..t.len], t[0..@min(t.len, tok.len)]);
                    return .{ .index = idx, .token = tok, .fresh = false };
                }
                self.store.drop(idx); // stale generation: start clean
            }
        }
        const tok = self.store.create(now, self.st.generation) orelse return null;
        return .{ .index = self.store.find(tok[0..], now) orelse return null, .token = tok, .fresh = true };
    }

    /// Authenticated session for a request, or null.
    pub fn authIndex(self: *Runtime, presented: ?[]const u8, now: u64) ?usize {
        const t = presented orelse return null;
        const idx = self.store.find(t, now) orelse return null;
        if (!self.store.validFor(idx, self.st.generation)) {
            self.store.drop(idx);
            return null;
        }
        if (!self.store.slots[idx].authed) return null;
        self.store.touch(idx, now);
        return idx;
    }

    pub fn csrfFor(self: *Runtime, index: usize) ?[]const u8 {
        return self.store.csrf(index);
    }

    pub fn checkCsrf(self: *const Runtime, index: usize, candidate: []const u8) bool {
        return self.store.checkCsrf(index, candidate);
    }

    // -----------------------------------------------------------------------
    // login
    // -----------------------------------------------------------------------

    pub const LoginResult = union(enum) {
        ok: [sessions.token_hex_len]u8,
        invalid,
        locked_ms: u64,
        wait_ms: u64,
        not_enrolled,
        password_disabled,

        pub fn code(self: LoginResult) []const u8 {
            return switch (self) {
                .ok => "ok",
                .invalid => "invalid-credentials",
                .locked_ms => "locked",
                .wait_ms => "slow-down",
                .not_enrolled => "not-enrolled",
                .password_disabled => "password-login-disabled",
            };
        }
    };

    pub fn login(self: *Runtime, index: usize, password: []const u8, now: u64) LoginResult {
        if (!self.enrolled()) return .not_enrolled;
        if (!self.st.has_password) {
            // Key-only enrollment: no password path exists at all.
            sys.logMsg("auth", "login refused (key-only)");
            return .password_disabled;
        }
        if (self.st.verifier == null) return .not_enrolled;
        switch (self.throttle.check(now)) {
            .locked_ms => |ms| return .{ .locked_ms = ms },
            .wait_ms => |ms| return .{ .wait_ms = ms },
            .allow => {},
        }
        const v = self.st.verifier.?;
        if (kdf.verify(password, v)) {
            const tok = self.store.authenticate(index, now, self.st.generation) orelse return .invalid;
            self.throttle.onSuccess(now);
            self.st.failed_attempts = 0;
            self.st.locked = false;
            self.persist() catch {};
            sys.logMsg("auth", "login ok");
            self.signedIn();
            return .{ .ok = tok };
        }
        self.throttle.onFailure(now);
        self.st.failed_attempts = self.throttle.failures;
        self.st.locked = self.throttle.locked_until_ms > now;
        self.persist() catch {};
        sys.logMsg("auth", "login failed");
        return .invalid;
    }

    /// Every way to open a console session calls this once the owner has proved who they are, and
    /// nothing else does: it is what makes root keep a factory install (gh_trial_gate.sh).
    pub fn signedIn(self: *Runtime) void {
        if (self.keep == .idle) self.keep = .due;
    }

    pub fn keepOpen(self: *const Runtime) bool {
        return self.keep == .due or self.keep == .failed;
    }

    /// Asks root to keep this firmware after a sign-in, again every `app.keep_retry_ms` until it
    /// works. Root decides whether there is a factory trial at all.
    pub fn tickKeep(self: *Runtime, now: u64) void {
        if (!self.keepOpen() or now < self.keep_at_ms) return;
        self.keepResult(self.callHelper(.base_commit_factory) == .ok, now);
    }

    fn keepResult(self: *Runtime, ok: bool, now: u64) void {
        self.keep = if (ok) .done else .failed;
        self.keep_at_ms = now + app.keep_retry_ms;
        if (!ok) sys.logMsg("base", "signed in, but this firmware is not kept yet; trying again");
    }

    /// Seconds until the gate takes a factory install nobody signed in to back to the other side,
    /// or null. The gate's own file, not root's report: the sign-in page needs it before anyone
    /// may ask root for anything.
    pub fn factoryTrialLeft(self: *const Runtime, now: u64) ?u64 {
        const fd = sys.openReadNoFollow(self.cfg.trial_gate_status) catch return null;
        defer sys.closeFd(fd);
        if (!sys.rootReportOk(fd, self.cfg.trial_gate_uid, self.cfg.trial_gate_gid, 0o644)) return null;
        var b: [128]u8 = undefined;
        const n = sys.readBounded(fd, &b) catch return null;
        const g = base_report.parseGate(b[0..n]) orelse return null;
        return if (g.factory and g.revert_ok) g.deadline_s -| now / 1000 else null;
    }

    /// Second confirmation for the destructive operations (factory reset, recovery
    /// credential rotation). The session already proves the password once; this
    /// proves the person in front of the browser still knows it, so a stolen
    /// cookie alone cannot wipe or re-key a device.
    ///
    /// Deliberately outside the login throttle: this path is reachable only from
    /// an authenticated session, and the throttle exists to slow down anonymous
    /// guessing. A refusal is logged either way.
    pub fn verifyPassword(self: *Runtime, password: []const u8) bool {
        const v = self.st.verifier orelse return false;
        const ok = kdf.verify(password, v);
        sys.logMsg("auth", if (ok) "second confirmation ok" else "second confirmation failed");
        return ok;
    }

    pub const Reauth = union(enum) { ok, wrong, locked_ms: u64, wait_ms: u64 };

    /// Second confirmation that *is* throttled, for the SSH key requests (sshkey_api.zig):
    /// the same counter, back-off and lockout as login, persisted the same way. A stolen
    /// session that guesses the password here is slowed and locked exactly as an anonymous
    /// guesser at the login form is, and the lockout it earns locks the login form too.
    pub fn reauth(self: *Runtime, password: []const u8, now: u64) Reauth {
        switch (self.throttle.check(now)) {
            .locked_ms => |ms| return .{ .locked_ms = ms },
            .wait_ms => |ms| return .{ .wait_ms = ms },
            .allow => {},
        }
        if (self.verifyPassword(password)) {
            self.throttle.onSuccess(now);
            if (self.st.failed_attempts != 0 or self.st.locked) {
                self.st.failed_attempts = 0;
                self.st.locked = false;
                self.persist() catch {};
            }
            return .ok;
        }
        self.throttle.onFailure(now);
        self.st.failed_attempts = self.throttle.failures;
        self.st.locked = self.throttle.locked_until_ms > now;
        self.persist() catch {};
        return .wrong;
    }

    pub fn logout(self: *Runtime, index: ?usize) void {
        if (index) |i| self.store.drop(i);
    }

    // -----------------------------------------------------------------------
    // credentials
    // -----------------------------------------------------------------------

    pub const PasswordResult = union(enum) {
        ok,
        current_wrong,
        too_short,
        too_long,
        weak,
        no_password,
        io,

        pub fn code(self: PasswordResult) []const u8 {
            return switch (self) {
                .ok => "ok",
                .current_wrong => "current-password-wrong",
                .too_short => "password-too-short",
                .too_long => "password-too-long",
                .weak => "password-weak",
                .no_password => "password-login-disabled",
                .io => "storage-error",
            };
        }
    };

    /// Change the admin credential. Bumps the generation and clears every
    /// session, so an old cookie proves nothing afterwards.
    pub fn changePassword(self: *Runtime, current: []const u8, next: []const u8) PasswordResult {
        if (!self.enrolled()) return .io;
        // Key-only enrollment has nothing to verify against. Unwrapping null here
        // would take the whole manager down on one API call, so it is a refusal.
        const v = self.st.verifier orelse return .no_password;
        if (!kdf.verify(current, v)) return .current_wrong;

        var forbidden: [1][]const u8 = .{""};
        forbidden[0] = self.device_id;
        const nv = kdf.create(next, &forbidden, self.cfg.kdf_iters) catch |e| return switch (e) {
            error.BadPassword => if (next.len > app.max_password_bytes) .too_long else .too_short,
            else => .weak,
        };
        self.st.verifier = nv;
        self.st.generation +%= 1;
        self.store.dropAll();
        self.persist() catch return .io;
        sys.logMsg("auth", "credential replaced");
        return .ok;
    }

    // -----------------------------------------------------------------------
    // enrollment
    // -----------------------------------------------------------------------

    pub const EnrollResult = union(enum) {
        ok: bundle.Result,
        failed: []const u8,

        pub fn code(self: EnrollResult) []const u8 {
            return switch (self) {
                .ok => "ok",
                .failed => |c| c,
            };
        }
    };

    /// Options for one physically supplied import (R02, R08, R11).
    pub const ImportOptions = struct {
        iters: u32 = app.kdf_default_iters,
        /// The console acknowledgement: someone already on the device (recovery shell, or
        /// SSH with a key) typed `--confirm-replace`. There is no remote equivalent.
        replace: bool = false,
        /// A witness for this boot was verified by the caller: the WPS button held for five
        /// seconds, or the stick physically in the slot. Never obtainable over the network.
        physical: bool = false,
        /// Where the recovery handout goes: the media the bundle came from. Empty means
        /// there is nowhere to hand a credential over, which is fatal for a re-enrolment and
        /// recorded as outstanding work rather than as success.
        export_dir: []const u8 = "",
    };

    /// The outcome of an import. Every field is a copy: the bundle's parse buffer is wiped
    /// before this returns, so a slice into it would be a read of zeroed stack.
    pub const Import = struct {
        intent: bundle.Intent = .enrol,
        /// R08: this import changed the access path and nothing else.
        repair: bool = false,
        ssh_key_count: usize = 0,
        hostname: []const u8 = app.default_hostname,
        iters: u32 = 0,
        generation: u64 = 0,
        /// Fingerprint of the recovery credential, never the credential itself: that exists
        /// only in the state file and in the handout.
        fp_buf: [16]u8 = [_]u8{0} ** 16,
        fp_len: usize = 0,
        handout: []const u8 = "not-required",
        network: []const u8 = "none",
        mqtt: []const u8 = "none",
        /// What boot recovery had to resolve before this import could be trusted. Reported
        /// rather than swallowed, because "the last attempt was interrupted" is the fact an
        /// operator needs in order to trust this one.
        recovered: []const u8 = "clean",

        pub fn fingerprint(self: *const Import) []const u8 {
            return self.fp_buf[0..self.fp_len];
        }

        fn setFingerprint(self: *Import, text: []const u8) void {
            if (text.len > self.fp_buf.len) return;
            @memcpy(self.fp_buf[0..text.len], text);
            self.fp_len = text.len;
        }
    };

    pub const ImportOutcome = union(enum) {
        ok: Import,
        refused: []const u8,

        pub fn code(self: ImportOutcome) []const u8 {
            return switch (self) {
                .ok => "ok",
                .refused => |r| r,
            };
        }
    };

    /// Import a physically supplied bundle: the whole enrollment transaction, and the only
    /// caller of the credential code below it.
    ///
    /// Without `replace` or `physical`, a bundle found on a stick cannot replace a live
    /// owner's credentials: bundle.import() refuses a v1 file outright on an enrolled device,
    /// and a re-enrolment without a witness stops here.
    ///
    /// R11 is the reason this is one function instead of three the caller has to order
    /// correctly. The sequence is:
    ///
    ///   recover whatever the last interrupted import left    (nothing destroyed yet)
    ///   validate the bundle and every rule that makes it acceptable
    ///   measure the flash                                    (nothing destroyed yet)
    ///   journal: begun                                       (nothing destroyed yet)
    ///   copy the pre-images, journal: previous-saved
    ///   write the new credential, journal: activated          (point of no return)
    ///   clear the displaced owner's material
    ///   rotate and hand out the recovery credential
    ///   provision and apply, journal: finalized
    ///   remove the pre-images and the journal
    ///
    /// Everything before `activated` is undone on failure; everything after it is idempotent
    /// and completed by `recoverEnrollment` at the next start. A device that loses power
    /// mid-import therefore comes back answering to one owner, and the journal says which.
    pub fn importBundle(self: *Runtime, text: []const u8, opts: ImportOptions) ImportOutcome {
        var out = Import{};
        const lock_fd = sys.enrollTryLock(self.cfg.state_dir) orelse return .{ .refused = "enrollment-locked" };
        defer sys.enrollUnlock(lock_fd);
        // Fresh state under the lock: a concurrent CLI/console write must not be parsed against.
        if (!self.refresh()) return .{ .refused = "state-invalid" };
        const export_dir = if (opts.physical) opts.export_dir else "";
        out.recovered = self.recoverEnrollmentLocked(export_dir);
        if (std.mem.eql(u8, out.recovered, "undetermined")) return .{ .refused = "enrollment-undetermined" };
        if (std.mem.eql(u8, out.recovered, "handout-outstanding")) return .{ .refused = "enrollment-outstanding" };
        if (std.mem.eql(u8, out.recovered, "provisioning-outstanding")) return .{ .refused = "provisioning-outstanding" };
        // A delivery-only retry: recovery just handed over the owed credential and closed the
        // transaction. Running the bundle again would rotate a second time; the operator asked
        // for delivery, not a new enrollment.
        if (std.mem.eql(u8, out.recovered, "handout-delivered")) {
            out.generation = self.st.generation;
            out.hostname = self.st.hostname;
            out.handout = "written";
            return .{ .ok = out };
        }

        const was_enrolled = self.enrolled();
        if (was_enrolled and !opts.replace and !opts.physical) return .{ .refused = "already-enrolled" };
        var store: [app.max_bundle_file_bytes]u8 = undefined;
        const res = bundle.import(&store, text, self.device_id, opts.iters, !was_enrolled or opts.replace) catch |e| {
            const why = bundle.reasonOf(e);
            ct.zeroBytes(&store);
            return .{ .refused = why };
        };
        out.intent = res.intent;
        out.iters = res.iters;
        out.ssh_key_count = res.ssh_key_count;
        out.generation = self.st.generation;
        self.device_id = res.device_id;

        if (res.isRepair()) {
            const r = self.repairNetwork(&res, opts.physical);
            ct.zeroBytes(&store);
            return r;
        }
        if (res.replaces_owner and !opts.physical) {
            ct.zeroBytes(&store);
            return .{ .refused = "witness-required" };
        }
        // Live ownership transfer on a deployed tree cannot revoke root-owned SSH trust from
        // the manager side (R04). Refuse before any write; the owner-approved factory reset is
        // the separate operation that revokes it. Scratch fixtures may still exercise rotation.
        if (was_enrolled and res.replaces_owner and recovery.deployedState(self.cfg.state_dir)) {
            ct.zeroBytes(&store);
            sys.logMsg("enroll", "ownership transfer refused: factory reset required first");
            return .{ .refused = "factory-reset-required" };
        }
        const cap = self.enrollCapacityOk(export_dir, res.replaces_owner);
        if (!std.mem.eql(u8, cap, "ok")) {
            ct.zeroBytes(&store);
            return .{ .refused = cap };
        }

        var sbuf: [512]u8 = undefined;
        var kbuf: [512]u8 = undefined;
        var record: [app.max_state_file_bytes]u8 = undefined;
        const state_path = sys.joinInto(&sbuf, self.cfg.state_dir, app.state_file_name) catch return .{ .refused = "path-error" };
        const keys_path = sys.joinInto(&kbuf, self.cfg.state_dir, app.authkeys_file_name) catch return .{ .refused = "path-error" };
        const state_text = sys.readPrivateRecord(state_path, &record) catch |err| switch (err) {
            error.NotFound => null,
            else => return .{ .refused = "storage-error" },
        };
        const had_state = state_text != null;
        // A factory reset leaves a state file that says "no owner", so a file without an owner is
        // a first enrolment. An owner without a file is a contradiction, and so is a file that
        // does not say what this process believes.
        if (was_enrolled and !had_state) return .{ .refused = "state-invalid" };
        if (state_text) |stext| {
            const persisted = state.parse(&self.refresh_buf, stext) catch return .{ .refused = "state-invalid" };
            if (persisted.enrolled != was_enrolled) return .{ .refused = "state-invalid" };
        }
        var key_record: [app.max_authkeys_bytes]u8 = undefined;
        const had_keys = blk: {
            _ = sys.readPrivateRecord(keys_path, &key_record) catch |err| {
                if (err == error.NotFound) break :blk false;
                return .{ .refused = "storage-error" };
            };
            break :blk true;
        };

        var j = enroll.Journal{
            .step = .begun, .intent = journalIntent(res.intent),
            .from_generation = self.st.generation,
            .to_generation = self.st.generation +| 1,
            .had_state = had_state, .had_keys = had_keys,
        };
        if (!self.bindJournal(&j) or !self.commitJournal(&j)) return .{ .refused = "storage-error" };

        // Stage the fixed provisioning payloads before activation so a crash can replay them.
        const prov = self.provisionFromBundle(res);
        j.provision_network = std.mem.eql(u8, prov.network, "staged");
        j.provision_mqtt = std.mem.eql(u8, prov.mqtt, "staged");
        const prov_ok = (std.mem.eql(u8, prov.network, "staged") or std.mem.eql(u8, prov.network, "none")) and
            (std.mem.eql(u8, prov.mqtt, "staged") or std.mem.eql(u8, prov.mqtt, "none"));
        if (!prov_ok or !self.commitJournal(&j)) {
            self.discardProvisioning();
            if (!self.finishJournal()) return .{ .refused = "storage-error" };
            return .{ .refused = "storage-error" };
        }

        if (!self.savePreImages(&j)) {
            ct.zeroBytes(&store);
            return .{ .refused = self.undo(&j, "storage-error") };
        }
        j.step = .previous_saved;
        if (!self.commitJournal(&j)) {
            ct.zeroBytes(&store);
            return .{ .refused = self.undo(&j, "storage-error") };
        }

        self.activateCredential(&res, was_enrolled) catch |e| {
            const why = enrollmentReason(e);
            ct.zeroBytes(&store);
            return .{ .refused = self.undo(&j, why) };
        };
        j.step = .activated;
        if (!self.commitJournal(&j)) {
            ct.zeroBytes(&store);
            return .{ .refused = "storage-error" };
        }
        out.generation = self.st.generation;
        out.hostname = self.st.hostname;

        if (res.replaces_owner or was_enrolled) self.clearOwnerMaterial();
        if (res.replaces_owner) {
            const cred = self.rotateCredential();
            out.setFingerprint(cred.fingerprint());
            if (!cred.ok) {
                j.handout_pending = true;
                if (!self.commitJournal(&j)) { ct.zeroBytes(&store); return .{ .refused = "storage-error" }; }
                out.handout = "unavailable";
                ct.zeroBytes(&store);
                return .{ .ok = out };
            }
            j.step = .credential_rotated;
            if (!self.commitJournal(&j)) { ct.zeroBytes(&store); return .{ .refused = "storage-error" }; }
            if (export_dir.len > 0 and self.writeHandout(export_dir, self.st.hostname)) {
                j.step = .handout_written;
                if (!self.commitJournal(&j)) { ct.zeroBytes(&store); return .{ .refused = "storage-error" }; }
                out.handout = "written";
            } else {
                j.handout_pending = true;
                if (!self.commitJournal(&j)) { ct.zeroBytes(&store); return .{ .refused = "storage-error" }; }
                out.handout = "pending";
            }
        }

        const a = self.applyProvisioning(.{
            .network = if (j.provision_network) "staged" else "none",
            .mqtt = if (j.provision_mqtt) "staged" else "none",
        });
        out.network = a.network;
        out.mqtt = a.mqtt;
        const applied = (std.mem.eql(u8, a.network, "applied") or std.mem.eql(u8, a.network, "none")) and
            (std.mem.eql(u8, a.mqtt, "applied") or std.mem.eql(u8, a.mqtt, "none"));
        if (!applied) {
            ct.zeroBytes(&store);
            return .{ .refused = a.network };
        }
        j.step = .finalized;
        if (!self.commitJournal(&j)) { ct.zeroBytes(&store); return .{ .refused = "storage-error" }; }
        if (j.handout_pending) {
            sys.logMsg("enroll", "handout outstanding; the journal stays for the next import");
        } else if (!self.finishJournal()) {
            ct.zeroBytes(&store);
            return .{ .refused = "storage-error" };
        }
        sys.logMsg("enroll", if (was_enrolled) "credentials replaced" else "bundle imported");
        ct.zeroBytes(&store);
        return .{ .ok = out };
    }

    pub const ConfirmedPassword = enum {
        ok,
        /// Another process holds the state tree. Nothing was tried; ask again shortly.
        busy,
        state_invalid,
        /// An earlier enrollment is unfinished in a way that needs the operator's stick or shell.
        enrollment_outstanding,
        no_space,
        storage_error,
        rollback_failed,
    };

    /// Install the verifier of a web password that a person at the device confirmed with WPS
    /// (pwreset_api.zig calls this, once, for the request id root reports as confirmed).
    ///
    /// Only the web password changes. On a device with an owner everything else stays: network,
    /// broker, hostname, the key record, the recovery credential, SSH and the certificate. On a
    /// device without one, this is its first enrollment and ends where an `intent=enrol` bundle
    /// holding only a password ends.
    ///
    /// It runs as an `enrol` transaction in the journal `importBundle` uses, so
    /// `recoverEnrollment` settles a power cut at any step: before `activated` the old state
    /// comes back, from there on the new one stays.
    pub fn setConfirmedPassword(self: *Runtime, verifier: kdf.Verifier) ConfirmedPassword {
        const lock_fd = sys.enrollTryLock(self.cfg.state_dir) orelse return .busy;
        defer sys.enrollUnlock(lock_fd);
        if (!self.refresh()) return .state_invalid;
        const recovered = self.recoverEnrollmentLocked("");
        for ([_][]const u8{ "undetermined", "handout-outstanding", "provisioning-outstanding" }) |open| {
            if (std.mem.eql(u8, recovered, open)) return .enrollment_outstanding;
        }
        if (!std.mem.eql(u8, self.enrollCapacityOk("", false), "ok")) return .no_space;

        const had_state = self.recordExists(app.state_file_name) orelse return .storage_error;
        const had_keys = self.recordExists(app.authkeys_file_name) orelse return .storage_error;
        // A factory reset leaves a state file that says "no owner", so an existing file does not
        // mean an enrolled device. The other way round is a contradiction.
        const was_enrolled = self.enrolled();
        if (was_enrolled and !had_state) return .state_invalid;

        var j = enroll.Journal{
            .step = .begun,
            .intent = .enrol,
            .from_generation = self.st.generation,
            .to_generation = self.st.generation +| 1,
            .had_state = had_state,
            .had_keys = had_keys,
        };
        if (!self.bindJournal(&j) or !self.commitJournal(&j)) return .storage_error;
        if (!self.savePreImages(&j)) return self.undoPassword(&j);
        j.step = .previous_saved;
        if (!self.commitJournal(&j)) return self.undoPassword(&j);

        self.st.enrolled = true;
        self.st.verifier = verifier;
        self.st.has_password = true;
        self.st.generation = j.to_generation;
        self.st.failed_attempts = 0;
        self.st.locked = false;
        self.persist() catch return self.undoPassword(&j);
        if (!was_enrolled) self.saveKeys(&.{}) catch return self.undoPassword(&j);
        j.step = .activated;
        if (!self.commitJournal(&j)) return self.undoPassword(&j);

        // The device answers to the new password from here on. Every session made under the old
        // one is dead, and the failures counted against the old one say nothing about this one.
        self.store.dropAll();
        self.throttle = .{};
        j.step = .finalized;
        if (!self.commitJournal(&j) or !self.finishJournal())
            sys.logMsg("enroll", "password set; the journal is left for the next start");
        sys.logMsg("enroll", if (was_enrolled) "password replaced, confirmed on the device" else "enrolled, confirmed on the device");
        return .ok;
    }

    fn undoPassword(self: *Runtime, j: *enroll.Journal) ConfirmedPassword {
        return if (std.mem.eql(u8, self.undo(j, "storage-error"), "storage-error")) .storage_error else .rollback_failed;
    }

    /// Whether one of the manager's own records exists. Null when that cannot be told.
    fn recordExists(self: *Runtime, name: []const u8) ?bool {
        var pbuf: [512]u8 = undefined;
        var buf: [app.max_state_file_bytes + 1]u8 = undefined;
        const path = sys.joinInto(&pbuf, self.cfg.state_dir, name) catch return null;
        _ = sys.readPrivateRecord(path, &buf) catch |e| return if (e == error.NotFound) false else null;
        return true;
    }

    /// The credential half of an import: verifier, key list, generation, sessions. It destroys
    /// nothing and provisions nothing, so `importBundle` can order the steps that do. Generation
    /// only ever moves forward: a replaced credential must not revive a session token captured
    /// under the old one.
    fn activateCredential(self: *Runtime, res: *const bundle.Result, was_enrolled: bool) !void {
        // Also after a factory reset: the generation it left must not come round again.
        const next_generation = self.st.generation +| 1;
        var st: state.State = .{
            .enrolled = true,
            .verifier = res.verifier,
            .has_password = res.has_password,
            .hostname = res.hostname,
            .generation = next_generation,
        };
        // Serialize once to validate the shape before anything is written.
        var out: [app.max_state_file_bytes]u8 = undefined;
        _ = state.serialize(&st, &out) catch return error.StateError;
        self.st = .{
            .enrolled = true,
            .verifier = res.verifier,
            .has_password = res.has_password,
            .hostname = if (res.hostname.len > 0) blk: {
                @memcpy(self.hostname_buf[0..res.hostname.len], res.hostname);
                self.hostname_len = res.hostname.len;
                break :blk self.hostname_buf[0..self.hostname_len];
            } else self.cfg.hostname,
            .generation = next_generation,
        };
        if (self.cfg.hostname.len == 0) self.cfg.hostname = self.st.hostname;
        const keys: []const []const u8 =
            if (res.ssh_key_count > 0) res.ssh_keys[0..res.ssh_key_count] else &.{};
        // A replacement writes the key file first: if power is lost between the two writes the
        // device keeps the credential it already had, which is the safe direction. A first
        // enrolment has no credential to lose, so the state (which is what makes the device
        // enrolled) is written first. Either way the journal records which order was in use, so
        // recovery does not have to guess it from a directory listing.
        if (was_enrolled) {
            self.saveKeys(keys) catch return error.KeysError;
            self.persist() catch return error.StorageError;
        } else {
            self.persist() catch return error.StorageError;
            self.saveKeys(keys) catch return error.KeysError;
        }
        // R11: old sessions are invalidated by the same act that changes the credential, not
        // by a later step a crash could skip.
        self.store.dropAll();
    }

    /// Free space has to cover the transaction's worst case before it starts. The reserve is
    /// derived in src/app.zig from the files this transaction writes; the export is checked
    /// separately because a full stick is a different failure with a different answer for the
    /// operator ("use another stick"), and it is asked only when there is a handout to write.
    pub fn enrollCapacityOk(self: *Runtime, export_dir: []const u8, replaces: bool) []const u8 {
        // Measurement here, decision in src/enroll.zig: the numbers come from the filesystem and
        // the rule about them is the part worth testing on its own.
        const owed = replaces and export_dir.len > 0;
        const free_state = if (sys.statfsSpace(self.cfg.state_dir)) |sp| sp.free else null;
        const free_export = if (owed)
            (if (sys.statfsSpace(export_dir)) |ep| ep.free else null)
        else
            null;
        return enroll.capacityVerdict(free_state, free_export, owed);
    }

    fn bindJournal(self: *Runtime, j: *enroll.Journal) bool {
        if (self.device_id.len != app.device_id_hex_len) return false;
        @memcpy(j.device[0..self.device_id.len], self.device_id);
        j.device_len = self.device_id.len;
        // The boot id is recorded for the log and for nothing else: the journal is bound by
        // identity, and it has to survive a reboot for recovery to be worth having at all.
        const b = self.boot();
        if (b.len > 0 and b.len <= j.boot.len) {
            @memcpy(j.boot[0..b.len], b);
            j.boot_len = b.len;
        }
        return true;
    }

    /// Persist the journal transition. Returns whether the write succeeded.
    /// Past `activated` the transaction cannot be stopped by a journal write failing,
    /// and quietly proceeding as if it had succeeded would be worse. The caller must
    /// check the result and halt destructive work if it fails.
    fn commitJournal(self: *Runtime, j: *enroll.Journal) bool {
        enroll.save(self.cfg.state_dir, j) catch {
            sys.logMsg("enroll", "journal not durable");
            return false;
        };
        return true;
    }

    /// The journal outlives the pre-images: if removal stops midway, a later pass
    /// sees a completed journal, not an orphaned pre-image that could erase live state.
    fn finishJournal(self: *Runtime) bool {
        enroll.remove(self.cfg.state_dir) catch return false;
        enroll.clearPreImages(self.cfg.state_dir) catch return false;
        return true;
    }

    fn hasPreImages(self: *Runtime) bool {
        var e = self.engine();
        return e.hasFile(app.previous_state_file_name) or e.hasFile(app.previous_keys_file_name);
    }

    /// Copy what is about to be replaced into the pre-images. A first enrolment has nothing to
    /// copy, and that is recorded as `had_state=no` rather than as an empty file, because the
    /// correct rollback for it is removal: an interrupted first enrolment must not leave a
    /// device that looks enrolled with a half-written verifier.
    ///
    /// Uses atomic writes so a power loss during the copy does not leave a truncated pre-image.
    /// Treats non-NotFound read errors as failures: a file that exists but cannot be read is
    /// not the same as a file that does not exist, and proceeding with wrong had_state/had_keys
    /// flags would corrupt the rollback.
    fn savePreImages(self: *Runtime, j: *const enroll.Journal) bool {
        var buf: [app.max_state_file_bytes]u8 = undefined;
        var src: [512]u8 = undefined;
        var dst: [512]u8 = undefined;
        const live = sys.joinInto(&src, self.cfg.state_dir, app.state_file_name) catch return false;
        const prev = enroll.previousStatePath(&dst, self.cfg.state_dir) catch return false;
        // Verify the file existence matches what the journal claims. If it doesn't, the
        // filesystem changed between the probe and the copy, which is a failure.
        const state_exists = blk: {
            _ = sys.readPrivateRecord(live, &buf) catch |err| {
                if (err == error.NotFound) break :blk false;
                return false;
            };
            break :blk true;
        };
        if (state_exists != j.had_state) {
            sys.logMsg("enroll", "state file existence changed during transaction");
            return false;
        }
        if (j.had_state) {
            const text = sys.readPrivateRecord(live, &buf) catch |e| switch (e) {
                error.NotFound => {
                    // File disappeared between existence check and read.
                    sys.logMsg("enroll", "state file vanished during pre-image capture");
                    return false;
                },
                else => {
                    // Io or TooLarge: treat as failure, not "file doesn't exist".
                    sys.logMsg("enroll", "state file unreadable during pre-image capture");
                    return false;
                },
            };
            // Atomic write with checked directory sync: write-to-temp, fsync, rename, fsync dir.
            // The checked variant ensures fsync failures are not silently discarded.
            sys.writePrivateFileAtomicChecked(self.cfg.state_dir, prev, text) catch {
                sys.logMsg("enroll", "state pre-image write failed");
                return false;
            };
        }

        var kbuf: [app.max_authkeys_bytes]u8 = undefined;
        var src2: [512]u8 = undefined;
        var dst2: [512]u8 = undefined;
        const keys_live = sys.joinInto(&src2, self.cfg.state_dir, app.authkeys_file_name) catch return false;
        const keys_prev = enroll.previousKeysPath(&dst2, self.cfg.state_dir) catch return false;
        const keys_exists = blk: {
            _ = sys.readPrivateRecord(keys_live, &kbuf) catch |err| {
                if (err == error.NotFound) break :blk false;
                return false;
            };
            break :blk true;
        };
        if (keys_exists != j.had_keys) {
            sys.logMsg("enroll", "keys file existence changed during transaction");
            return false;
        }
        if (j.had_keys) {
            const text = sys.readPrivateRecord(keys_live, &kbuf) catch |e| switch (e) {
                error.NotFound => {
                    sys.logMsg("enroll", "keys file vanished during pre-image capture");
                    return false;
                },
                else => {
                    sys.logMsg("enroll", "keys file unreadable during pre-image capture");
                    return false;
                },
            };
            sys.writePrivateFileAtomicChecked(self.cfg.state_dir, keys_prev, text) catch {
                sys.logMsg("enroll", "keys pre-image write failed");
                return false;
            };
        }
        return true;
    }

    /// Put the previous owner back, or remove what a first enrolment wrote. Only ever called
    /// while the journal says nothing was activated, so the new credential is by definition not
    /// the one anybody is using.
    /// Undo an import that never reached `activated`, and turn the undo into the answer the
    /// operator needs. A refusal that restored the previous owner is retryable with another
    /// stick; a refusal whose restore *also* failed is not, and saying "storage-error" there
    /// would send the operator to look at the media when the device is the problem. The journal
    /// and the pre-images stay in place on that path precisely so the next boot says so too.
    fn undo(self: *Runtime, j: *enroll.Journal, why: []const u8) []const u8 {
        // R11: the begun branch only cleans precopy state (the journal and any partial
        // pre-images). It never restores or deletes live files, because at begun nothing has
        // been activated yet and the live files are still the previous owner's.
        if (j.step == .begun) {
            self.discardProvisioning();
            if (!self.finishJournal()) return "rollback-failed";
            sys.logMsg("enroll", "begun branch: cleaned precopy state");
            return why;
        }
        // For previous_saved and later, restore the previous owner from pre-images.
        if (self.restorePrevious(j)) return why;
        sys.logMsg("enroll", "rollback failed; the journal is kept for an operator");
        return "rollback-failed";
    }

    fn restorePrevious(self: *Runtime, j: *const enroll.Journal) bool {
        var buf: [app.max_state_file_bytes]u8 = undefined;
        var live: [512]u8 = undefined;
        var prev: [512]u8 = undefined;
        const s = sys.joinInto(&live, self.cfg.state_dir, app.state_file_name) catch return false;
        const sp = enroll.previousStatePath(&prev, self.cfg.state_dir) catch return false;
        if (!j.had_state) {
            sys.removeChecked(s) catch return false;
        } else {
            const text = sys.readPrivateRecord(sp, &buf) catch return false;
            sys.writePrivateFileAtomicChecked(self.cfg.state_dir, s, text) catch return false;
        }
        var kbuf: [app.max_authkeys_bytes]u8 = undefined;
        var klive: [512]u8 = undefined;
        var kprev: [512]u8 = undefined;
        const k = sys.joinInto(&klive, self.cfg.state_dir, app.authkeys_file_name) catch return false;
        const kp = enroll.previousKeysPath(&kprev, self.cfg.state_dir) catch return false;
        if (!j.had_keys) {
            sys.removeChecked(k) catch return false;
        } else {
            const text = sys.readPrivateRecord(kp, &kbuf) catch return false;
            sys.writePrivateFileAtomicChecked(self.cfg.state_dir, k, text) catch return false;
        }
        // The in-RAM state has to match the restored files, and every session issued under the
        // abandoned transaction is dropped: the device behaves as if the import never ran.
        self.loadState();
        self.store.dropAll();
        if (!self.finishJournal()) return false;
        sys.logMsg("enroll", "previous owner restored");
        return true;
    }

    /// Resolve an interrupted import. Runs at start-up before anything is served, before each
    /// import, and from nothing that involves a browser, a session or the network (R11).
    ///
    /// The answer is one of:
    ///
    ///   clean                nothing outstanding (the normal state)
    ///   restored-previous    the interrupted import never activated; the old owner is intact
    ///   completed-forward    the new owner was activated and the rest was finished here
    ///   handout-outstanding  the new owner is intact; only the operator's copy is missing
    ///   stale-cleared        pre-images with no journal: nothing can be waiting for them
    ///   undetermined         a journal that cannot be read, or bound to another identity
    /// Resolve an interrupted enrollment. `export_dir` is the media the operator is holding, and
    /// it is what makes a retry able to *finish* an outstanding handout instead of being told
    /// about it again: with no stick (the boot-time call in `serve`) the recovery can only complete
    /// the transaction, and an outstanding credential stays recorded for the next import.
    /// Resolve an interrupted enrollment. `export_dir` is the media the operator is holding, and
    /// it is what makes a retry able to *finish* an outstanding handout instead of being told
    /// about it again: with no stick (the boot-time call in `serve`) the recovery can only complete
    /// the transaction, and an outstanding credential stays recorded for the next import.
    ///
    /// Acquires the enrollment lock to serialize with CLI import-bundle and startup recovery.
    pub fn recoverEnrollment(self: *Runtime, export_dir: []const u8) []const u8 {
        const lock_fd = sys.enrollTryLock(self.cfg.state_dir) orelse {
            sys.logMsg("enroll", "recovery refused: another enrollment in progress");
            return "enrollment-locked";
        };
        defer sys.enrollUnlock(lock_fd);
        return self.recoverEnrollmentLocked(export_dir);
    }

    /// Resolve an interrupted enrollment, assuming the lock is already held. Called from
    /// `importBundle` which acquires the lock before any transaction work.
    fn recoverEnrollmentLocked(self: *Runtime, export_dir: []const u8) []const u8 {
        var pbuf: [512]u8 = undefined;
        var store: [app.max_enroll_journal_bytes]u8 = undefined;
        // Bound, not switched inline: `finishForward` records that the handout is outstanding,
        // so it has to hold the journal it is completing rather than a read-only view of it.
        var rd = enroll.read(self.cfg.state_dir, &pbuf, &store);
        switch (rd) {
            .absent => {
                if (!self.hasPreImages()) return "clean";
                // Pre-images exist only inside a journaled transaction. With no journal there
                // is no transaction to restore, and leaving the copies in the state directory
                // means the previous owner's verifier outlives their ownership — the exact
                // thing R11 exists to prevent.
                enroll.clearPreImages(self.cfg.state_dir) catch return "undetermined";
                sys.logMsg("enroll", "stale pre-images removed");
                return "stale-cleared";
            },
            .corrupt => {
                // Deliberately inert: the file stays so the operator is told, and guessing at it
                // could destroy a live credential or resurrect a dead one.
                sys.logMsg("enroll", "journal unreadable");
                return "undetermined";
            },
            .journal => |*j| {
                if (j.device_len != self.device_id.len or
                    !std.mem.eql(u8, j.deviceText(), self.device_id))
                {
                    // A journal from another identity means the state directory was moved, and
                    // acting on it would apply one device's interrupted transaction to another
                    // one. Nothing is destroyed either way: this is reported, not repaired.
                    sys.logMsg("enroll", "journal for another device");
                    return "undetermined";
                }
                if (j.intent == .repair_network) {
                    // A repair journal never owns credential pre-images; acting on it here
                    // could delete live owner files. Report, do not repair.
                    sys.logMsg("enroll", "repair journal not actionable by enrollment recovery");
                    return "undetermined";
                }
                if (j.step == .begun) {
                    // Nothing was activated and no pre-image exists yet: clean the precopy
                    // state only. Restoring here would read a pre-image that was never written.
                    self.discardProvisioning();
                    if (!self.finishJournal()) return "undetermined";
                    sys.logMsg("enroll", "begun journal cleaned; live state untouched");
                    return "restored-previous";
                }
                return switch (enroll.decide(j, self.device_id)) {
                    .none, .undetermined => blk: {
                        sys.logMsg("enroll", "journal not actionable");
                        break :blk "undetermined";
                    },
                    .restore_previous => blk: {
                        if (self.restorePrevious(j)) break :blk "restored-previous";
                        // The restore itself failed: the owner is still indeterminate and the
                        // operator has to be told that rather than shown a green light.
                        sys.logMsg("enroll", "restore failed");
                        break :blk "undetermined";
                    },
                    .finish_forward => self.finishForward(j, export_dir),
                };
            },
        }
    }

    /// Complete an import that had already activated the new owner. Every step is idempotent,
    /// which is what makes it safe to run without knowing how far the interrupted attempt got.
    /// Complete a transaction that got far enough to be irreversible, and deliver the operator's
    /// copy of the recovery credential if the media for it is in hand.
    ///
    /// The two returns that matter to the caller are `"handout-outstanding"` and everything else:
    /// an outstanding handout is the one part of an enrollment the operator cannot see from the
    /// device, so it is also the one case where a new import must not be allowed to overwrite the
    /// journal that remembers it (see `importBundle`).
    fn finishForward(self: *Runtime, j: *enroll.Journal, export_dir: []const u8) []const u8 {
        var delivered = false;
        if (j.intent == .re_enrol) {
            if (!j.step.reached(.credential_rotated)) {
                self.clearOwnerMaterial();
                if (!self.rotateCredential().ok) return "undetermined";
                j.step = .credential_rotated;
                if (!self.commitJournal(j)) return "undetermined";
            }
            if (!j.step.reached(.handout_written) and !j.handout_pending) {
                j.handout_pending = true;
                if (!self.commitJournal(j)) return "undetermined";
            }
            if (j.handout_pending) {
                if (export_dir.len > 0 and self.writeHandout(export_dir, self.st.hostname)) {
                    j.step = .handout_written;
                    j.handout_pending = false;
                    if (!self.commitJournal(j)) return "undetermined";
                    delivered = true;
                } else {
                    return "handout-outstanding";
                }
            }
        }
        const a = self.applyProvisioning(.{
            .network = if (j.provision_network) "staged" else "none",
            .mqtt = if (j.provision_mqtt) "staged" else "none",
        });
        const applied = (std.mem.eql(u8, a.network, "applied") or std.mem.eql(u8, a.network, "none")) and
            (std.mem.eql(u8, a.mqtt, "applied") or std.mem.eql(u8, a.mqtt, "none"));
        if (!applied) return "provisioning-outstanding";
        j.step = .finalized;
        if (!self.commitJournal(j)) return "undetermined";
        if (!self.finishJournal()) return "undetermined";
        return if (delivered) "handout-delivered" else "completed-forward";
    }

    /// Physical authorization replaces browser confirmation, not the rollback intent.
    /// Nothing in this path changes credential, broker, SSH, or application state.
    fn repairNetwork(self: *Runtime, res: *const bundle.Result, physical: bool) ImportOutcome {
        if (!physical) return .{ .refused = "witness-required" };
        if (!self.enrolled()) return .{ .refused = "repair-requires-owner" };
        if (!res.hasNetworkWork()) return .{ .refused = "bundle-repair-needs-network" };
        if (res.hasMqtt()) return .{ .refused = "bundle-repair-carries-credential" };
        const cap = self.enrollCapacityOk("", false);
        if (!std.mem.eql(u8, cap, "ok")) return .{ .refused = cap };

        var e = self.engineForNetwork();
        if (e.hasOpen()) return .{ .refused = "settings-transaction-open" };
        // The repair bundle is a full access configuration, unlike a sparse web form.
        const fields = [_]http.QueryField{
            .{ .name = "protocol", .value = if (res.net_ip.len > 0) "static" else "dhcp" },
            .{ .name = "ip", .value = res.net_ip },
            .{ .name = "netmask", .value = res.net_netmask },
            .{ .name = "gateway", .value = if (res.net_gateway.len == 0) "clear" else res.net_gateway },
            .{ .name = "dns", .value = if (res.net_dns.len == 0) "clear" else res.net_dns },
            .{ .name = "ssid", .value = if (res.network_ssid.len == 0) "clear" else res.network_ssid },
            .{ .name = "psk", .value = if (res.network_psk.len == 0) "clear" else res.network_psk },
        };
        var all: [fields.len + 1]http.QueryField = undefined;
        all[0..fields.len].* = fields;
        all[fields.len] = .{ .name = "hostname", .value = res.hostname };
        const now = sys.monotonicMs();
        const st = e.stage(.network, all[0 .. fields.len + @as(usize, @intFromBool(res.hostname.len > 0))], now);
        const op = st.action orelse return .{ .refused = st.reason };
        const applied = self.callHelper(op) == .ok;
        const result = e.finishPhysicalRepair(&st, self.actor(), applied, sys.monotonicMs());
        if (!std.mem.eql(u8, result, "applied")) return .{ .refused = result };
        sys.logMsg("repair", "network access path applied");
        return .{ .ok = .{
            .repair = true,
            .intent = .repair_network,
            .hostname = self.st.hostname,
            .generation = self.st.generation,
            .network = result,
            .mqtt = "none",
        } };
    }

    /// The recovery handout, written to the media the operator is holding. Moved here from
    /// src/main.zig because R11 needs it inside the journal's step ordering: it has to be
    /// durable *before* the previous owner's credential is destroyed, and retryable after if it
    /// is not.
    ///
    /// This is the only place the recovery credential ever appears outside the state file, and
    /// the only way to read it is to be physically present on the device when the re-enrolment
    /// succeeded.
    pub fn writeHandout(self: *Runtime, dir: []const u8, hostname: []const u8) bool {
        if (dir.len == 0) return false;
        var sc: config.Scratch = .{};
        var cred_buf: [128]u8 = undefined;
        const cred = config.readCredential(self.cfg.state_dir, &sc, &cred_buf) orelse return false;
        var fp: [16]u8 = undefined;
        const fpt = config.credentialFingerprint(self.cfg.state_dir, &sc, &fp) orelse return false;
        var out: [1024]u8 = undefined;
        const text = bundle.renderRecoveryExport(&out, .{
            .device_id = self.device_id,
            .credential = cred,
            .fingerprint = fpt,
            .intent = .re_enrol,
            .hostname = hostname,
        }) catch return false;
        ct.zeroBytes(&cred_buf);
        var pbuf: [512]u8 = undefined;
        const path = sys.joinInto(&pbuf, dir, "goheishamon-recovery.txt") catch return false;
        sys.writePrivateFile(path, text) catch return false;
        sys.logMsg("enroll", "recovery handout written");
        return true;
    }

    // -----------------------------------------------------------------------
    // W4 (R09): the live network baseline
    // -----------------------------------------------------------------------

    /// Ask the device what it is configured with right now, and take that as the baseline.
    ///
    /// This is the step docs/settings-rollback.md §4.4 named as missing: syntactic validity is
    /// not currency, and a stored file says nothing about the live device. Three separate
    /// questions have to be answered, and all three are answered here:
    ///
    ///   provenance  the file was written by uid 0 (nothing else on this device can), is a
    ///               regular file with one link, and is mode 0640 root:ghmmanager — so the
    ///               passphrase inside it is readable by this uid and by nobody else, and a
    ///               local process cannot substitute its own "current configuration"
    ///   currency    it names this boot in its own body and it is recent, which together mean
    ///               it cannot be a leftover presented as a fresh observation
    ///   validity    it is a configuration this manager could actually restore: parsed by the
    ///               same settings parser and validated by the same rules as an API candidate
    ///
    /// A host without the helper (the unit suites, a development machine) has no device to ask,
    /// and answers null: the change is refused, which is the same fail-closed behaviour as
    /// before, for a different and better reason.
    pub fn captureLiveNetwork(self: *Runtime) ?settings.Network {
        switch (self.callHelper(.snapshot_network)) {
            .ok => {},
            else => return null,
        }
        var buf: [app.max_baseline_capture_bytes]u8 = undefined;
        const fd = sys.openReadNoFollow(app.baseline_capture_path) catch return null;
        defer sys.closeFd(fd);
        if (!sys.rootReportOk(fd, 0, app.manager_gid, 0o640)) {
            sys.logMsg("baseline", "capture not owned by root");
            return null;
        }
        const n = sys.readBounded(fd, &buf) catch return null;
        const got = config.parseBaselineCapture(&buf, buf[0..n], self.boot(), sys.monotonicMs()) orelse {
            sys.logMsg("baseline", "capture not usable");
            return null;
        };
        return got;
    }

    /// The engine for a remote network change, with the device's current configuration attached
    /// if the manager was able to ask for it (R09).
    ///
    /// The capture is taken here, immediately before staging, and not cached: the claim being
    /// made is "this is what the device is configured with, as of the moment before we changed
    /// it", and a value read at an earlier apply would be a claim about a different device state.
    /// The installed service must refuse when root cannot describe a restorable configuration.
    /// A stored record is not evidence that the unit still runs those settings.
    pub fn engineForNetwork(self: *Runtime) config.Engine {
        var e = self.engine();
        e.live = self.captureLiveNetwork();
        e.require_live_network = recovery.deployedState(self.cfg.state_dir);
        return e;
    }

    // -----------------------------------------------------------------------
    // The enrollment bundle's key record (inert)
    // -----------------------------------------------------------------------
    //
    // R04 left exactly one thing here, and it is worth being precise about what it is not.
    //
    // An enrollment bundle may carry the owner's `ssh_key` lines. The manager writes them
    // into its own private state directory and deletes them again on a factory reset, so the
    // bundle's key list survives the bundle: it is the record of who the owner said their
    // keys are.
    //
    // It is not an authorization. Nothing reads this file: the web API has no key endpoint
    // (manager/src/api.zig), the helper has no operation that copies it (manager/src/
    // helper.zig), and the only file the SSH server consults is /etc/dropbear/authorized_keys
    // — root-owned 0600 in a 0700 root directory, staged by the factory build or by a
    // preseeded overlay, which this uid can neither read nor write nor symlink over without
    // already owning the tree. Dropping `loadKeys`, `addKey`, `removeKey` and `KeyResult`
    // here is what removes the ambiguity: the manager can no longer even parse the list, so a
    // compromise of this process cannot propose a change to it.
    //
    // The bundle's own validation (bundle.checkSshKey) is what this file can contain, and it
    // is unchanged: algorithm allowlist, length bounds, no authorized_keys option prefixes.

    pub fn keysPath(self: *Runtime, dst: []u8) ?[]const u8 {
        return sys.joinInto(dst, self.cfg.state_dir, app.authkeys_file_name) catch null;
    }

    pub fn saveKeys(self: *Runtime, keys: []const []const u8) !void {
        const p = self.keysPath(&self.key_copy_first) orelse return error.Io;
        var out: [app.max_authkeys_bytes]u8 = undefined;
        var w: usize = 0;
        for (keys) |k| {
            if (w + k.len + 1 > out.len) return error.NameTooLong;
            @memcpy(out[w .. w + k.len], k);
            w += k.len;
            out[w] = '\n';
            w += 1;
        }
        sys.writePrivateFileAtomicChecked(self.cfg.state_dir, p, out[0..w]) catch return error.Io;
    }

    // -----------------------------------------------------------------------
    // privileged local operations
    // -----------------------------------------------------------------------

    pub fn callHelper(self: *Runtime, op: helper.Op) helper.CallResult {
        return helper.call(self.cfg.helper_socket, op);
    }

    /// Ask root to refresh its copy of the log tail, at most once per
    /// `app.log_tail_refresh_ms`: a status page polled by several tabs costs one helper
    /// round trip per interval, not one per request. The outcome is not needed here: the
    /// status reader judges the copy itself, and a stale or missing copy reads as before.
    pub fn refreshLogTail(self: *Runtime, now: u64) void {
        if (self.log_tail_at_ms != 0 and now -% self.log_tail_at_ms < app.log_tail_refresh_ms) return;
        self.log_tail_at_ms = if (now == 0) 1 else now;
        _ = self.callHelper(.log_tail);
    }

    /// The one function the config engine needs to reach the device. Bound to the
    /// runtime instance so handlers cannot pass a different actor.
    fn helperActor(ctx: *anyopaque, op: helper.Op) helper.CallResult {
        const self: *Runtime = @ptrCast(@alignCast(ctx));
        return self.callHelper(op);
    }

    pub fn actor(self: *Runtime) config.Actor {
        return .{ .ptr = self, .call = helperActor };
    }

    /// This boot's identifier (empty on a host where /proc has no boot_id, which
    /// makes reconciliation fall back to monotonic ordering — txn.reconcile).
    pub fn boot(self: *Runtime) []const u8 {
        if (self.boot_len == 0) {
            if (recovery.readBootId(&self.boot_buf)) |b| {
                self.boot_len = b.len;
            } else {
                return "";
            }
        }
        return self.boot_buf[0..self.boot_len];
    }

    pub fn engine(self: *Runtime) config.Engine {
        return .{
            .dir = self.cfg.state_dir,
            .sc = &self.rec.cfg,
            .boot = self.boot(),
            .window_ms = self.window_ms,
        };
    }

    pub fn recoveryView(self: *Runtime, now: u64) recovery.View {
        return recovery.view(self.cfg.state_dir, &self.rec, now);
    }

    /// The hostname the transaction window should accept while a change is live.
    /// RAM only: a restored transaction has to be able to take it back, and a
    /// crash must leave the committed name as the authority.
    pub fn pendingHostname(self: *Runtime) []const u8 {
        return self.pending_host_buf[0..self.pending_host_len];
    }

    pub fn adoptPendingHostname(self: *Runtime, host: []const u8) void {
        if (host.len == 0 or host.len > self.pending_host_buf.len) return;
        @memcpy(self.pending_host_buf[0..host.len], host);
        self.pending_host_len = host.len;
        self.cfg.hostname = self.pending_host_buf[0..host.len];
    }

    /// A confirmed hostname change becomes the stored value, and the RAM-only
    /// override is dropped: from here a restore has nothing to undo, and the new
    /// name is what the next boot will use. The certificate has to follow the
    /// name (it carries it as CN and SAN), so the TLS material is marked dirty and
    /// the server loop re-issues it between connections.
    pub fn commitHostname(self: *Runtime, host: []const u8) void {
        if (host.len == 0 or host.len > self.hostname_buf.len) return;
        if (std.mem.eql(u8, self.st.hostname, host) and self.pending_host_len == 0) return;
        @memcpy(self.hostname_buf[0..host.len], host);
        self.hostname_len = host.len;
        self.st.hostname = self.hostname_buf[0..self.hostname_len];
        self.cfg.hostname = self.st.hostname;
        self.base_hostname = self.st.hostname;
        self.pending_host_len = 0;
        self.persist() catch sys.logMsg("config", "hostname persisted in RAM only");
        self.tls_dirty = true;
        sys.logMsg("config", "hostname committed");
    }

    /// Is a physically gated operation permitted? The answer comes from the
    /// witness the button handler left, never from a request.
    pub fn physicalOk(self: *Runtime, now: u64, gesture: []const u8) bool {
        return recovery.physicalOk(self.cfg.state_dir, &self.rec, now, gesture);
    }

    pub fn releasePendingHostname(self: *Runtime) void {
        self.pending_host_len = 0;
        self.cfg.hostname = if (self.st.hostname.len > 0) self.st.hostname else self.base_hostname;
    }

    // -----------------------------------------------------------------------
    // M3: reconciliation, factory reset, credential
    // -----------------------------------------------------------------------

    /// One reconciliation pass: repair anything the last boot or the last tick
    /// left unconfirmed. Returns the number of kinds that were acted on.
    pub fn reconcile(self: *Runtime, now: u64) usize {
        self.last_tick_ms = now;
        var acted: usize = 0;
        var e = self.engine();
        const res = e.reconcile(self.actor(), now);
        for (res) |maybe| {
            const r = maybe orelse continue;
            acted += 1;
            sys.logMsg("config", r.reason);
            if (r.kind == .network) {
                self.releasePendingHostname();
                if (r.did_restore) self.tls_dirty = true;
            }
        }
        return acted;
    }

    pub const ResetResult = union(enum) {
        ok,
        refused: []const u8,
        failed: []const u8,

        pub fn code(self: ResetResult) []const u8 {
            return switch (self) {
                .ok => "ok",
                .refused => |r| r,
                .failed => |r| r,
            };
        }

        pub fn httpCode(self: ResetResult) u16 {
            return switch (self) {
                .ok => 200,
                .refused => 403,
                .failed => 503,
            };
        }
    };

    /// Secure factory reset: destroy the owner's credentials, sessions, network
    /// and MQTT secrets and the recovery credential, and let the root script wipe
    /// what it owns. The verified base application and the stock partition are not
    /// touched: the reset returns the device to "needs enrollment", never to
    /// "unmanaged vendor firmware".
    ///
    /// Credentials go first. If anything fails after that, the device is locked
    /// rather than half-authorized, and the only way back in is the physically
    /// gated enrollment path.
    pub fn factoryReset(self: *Runtime, physical: bool) ResetResult {
        if (!self.enrolled() and !physical) return .{ .refused = "not-enrolled" };
        const res = self.callHelper(.factory_reset);
        if (res != .ok) {
            // The helper may be absent on a development host; the manager still
            // has to be able to destroy its own secrets.
            sys.logMsg("reset", res.code());
        }
        self.st.verifier = null;
        self.st.has_password = false;
        self.st.enrolled = false;
        self.st.generation +%= 1;
        self.st.locked = false;
        self.st.failed_attempts = 0;
        self.store.dropAll();
        self.throttle = .{};

        var e = self.engine();
        const names = [_][]const u8{
            app.known_network_file_name,
            app.known_mqtt_file_name,
            app.candidate_network_file_name,
            app.candidate_mqtt_file_name,
            app.rollback_network_file_name,
            app.rollback_mqtt_file_name,
            app.recovery_credential_file_name,
            app.upload_ca_file_name,
            app.upload_cert_file_name,
            app.upload_key_file_name,
            app.authkeys_file_name,
        };
        for (names) |n| e.removeFile(n);
        // Transaction records go too: after a reset there is nothing to restore
        // to, and a stale record would make the next owner inherit a rollback
        // point from the previous one. Removed rather than rewritten with a
        // "reverted" sentinel: absence is unambiguous, and this is JFFS2.
        for ([_]txn.Kind{ .network, .mqtt }) |k| e.removeFile(k.fileName());
        // A reset revokes ownership: no interrupted enrollment may resurrect the old
        // owner on the next boot. Remove the journal durably before its pre-images.
        enroll.remove(self.cfg.state_dir) catch return .{ .failed = "storage-error" };
        enroll.clearPreImages(self.cfg.state_dir) catch return .{ .failed = "storage-error" };
        self.discardProvisioning();

        self.persist() catch {
            // The in-RAM state is already unenrolled and every session is gone;
            // the next boot would read the old file, so this is a hard failure.
            return .{ .failed = "storage-error" };
        };
        self.releasePendingHostname();
        self.tls_dirty = true;
        sys.logMsg("reset", if (physical) "factory reset (physical)" else "factory reset (authenticated)");
        return .ok;
    }

    /// Create or rotate the recovery AP credential. The plaintext never leaves
    /// this process: the caller sees only whether it was written, and the operator
    /// reads it from the file the physical export writes.
    pub const CredentialResult = struct {
        ok: bool,
        reason: []const u8,
        // The fingerprint is carried by value. credentialFingerprint writes into a
        // buffer this function owns, and the result outlives the frame, so a slice
        // would reach the response - and the console line after a re-enrolment - as
        // whatever happened to be on the stack there.
        fp_buf: [12]u8 = [_]u8{0} ** 12,
        fp_len: usize = 0,

        pub fn fingerprint(self: *const CredentialResult) []const u8 {
            return self.fp_buf[0..self.fp_len];
        }

        /// The one constructor that carries a fingerprint, so no result can hold a
        /// slice into the frame that computed it.
        fn stamped(ok: bool, reason: []const u8, text: []const u8) CredentialResult {
            var out = CredentialResult{ .ok = ok, .reason = reason };
            if (text.len > out.fp_buf.len) return out;
            @memcpy(out.fp_buf[0..text.len], text);
            out.fp_len = text.len;
            return out;
        }
    };

    pub fn rotateCredential(self: *Runtime) CredentialResult {
        var e = self.engine();
        e.removeFile(app.recovery_credential_file_name);
        _ = config.generateCredential(self.cfg.state_dir, &self.rec.cfg) catch {
            return .{ .ok = false, .reason = "entropy-unavailable" };
        };
        var fp: [16]u8 = undefined;
        const text = config.credentialFingerprint(self.cfg.state_dir, &self.rec.cfg, &fp) orelse
            return .{ .ok = false, .reason = "storage-error" };
        sys.logMsg("recovery", "credential rotated");
        return CredentialResult.stamped(true, "rotated", text);
    }

    /// Remove everything a previous owner left that could still be read or used:
    /// candidate/known/rollback settings (they hold passphrases and broker
    /// credentials), uploaded certificate material, and the recovery credential.
    pub fn clearOwnerMaterial(self: *Runtime) void {
        var e = self.engine();
        const names = [_][]const u8{
            app.known_network_file_name,
            app.known_mqtt_file_name,
            app.candidate_network_file_name,
            app.candidate_mqtt_file_name,
            app.rollback_network_file_name,
            app.rollback_mqtt_file_name,
            app.upload_ca_file_name,
            app.upload_cert_file_name,
            app.upload_key_file_name,
            app.recovery_credential_file_name,
            // W4 (R11): the adopted live baseline is the previous owner's passphrase in
            // another file. Leaving it behind would let a rotated PSK outlive the ownership
            // change that made it meaningless, and a repair's rollback slot is the same
            // secret in a third place.
            app.baseline_network_file_name,
        };
        for (names) |n| e.removeFile(n);
        // An open transaction belongs to the owner whose material is being
        // destroyed; nothing in the next owner's state should be interpretable
        // against it. Removed, not rewritten: this is flash, and "no record" is
        // exactly the truth.
        for ([_]txn.Kind{ .network, .mqtt }) |k| e.removeFile(k.fileName());
        self.releasePendingHostname();
        sys.logMsg("enroll", "previous owner material cleared");
    }

    /// Enrollment stages its payload separately from interactive settings. An
    /// interrupted forward activation can retry these fixed inputs without a browser,
    /// and a preseed bundle with no provisioning fields leaves the live settings alone.
    pub const ProvisionReason = struct { network: []const u8, mqtt: []const u8 };

    pub fn provisionFromBundle(self: *Runtime, res: bundle.Result) ProvisionReason {
        var out = ProvisionReason{ .network = "none", .mqtt = "none" };
        // W4: an address counts as network work even with no SSID (a wired static
        // provisioning), which is the case the v1/v2 schemas could not express.
        if (res.hasNetworkWork()) {
            const n = config.networkFromProvisioning(.{
                .ssid = res.network_ssid,
                .psk = res.network_psk,
                .hostname = res.hostname,
                .ip = res.net_ip,
                .netmask = res.net_netmask,
                .gateway = res.net_gateway,
                .dns = res.net_dns,
            }) catch {
                out.network = "bundle-network-invalid";
                return out;
            };
            out.network = config.stageProvisionNetwork(self.cfg.state_dir, &self.rec.cfg, &n);
        }
        if (res.mqtt_host.len > 0) {
            const m = config.mqttFromBundle(res.mqtt_host, res.mqtt_port, res.mqtt_topic) catch {
                out.mqtt = "bundle-mqtt-invalid";
                return out;
            };
            out.mqtt = config.stageProvisionMqtt(self.cfg.state_dir, &self.rec.cfg, &m);
        }
        return out;
    }

    /// Replay uses the same fixed input files as the initial attempt; only an
    /// acknowledged apply can promote its payload to known-good.
    pub fn applyProvisioning(self: *Runtime, staged: ProvisionReason) ProvisionReason {
        return .{
            .network = self.applyProvision(.network, staged.network),
            .mqtt = self.applyProvision(.mqtt, staged.mqtt),
        };
    }

    fn applyProvision(self: *Runtime, kind: txn.Kind, staged: []const u8) []const u8 {
        if (!std.mem.eql(u8, staged, "staged")) return staged;
        const name = if (kind == .network) app.provision_network_file_name else app.provision_mqtt_file_name;
        var e = self.engine();
        var path_buf: [512]u8 = undefined;
        const path = e.path(&path_buf, name) orelse return "storage-error";
        var input: [app.max_settings_file_bytes]u8 = undefined;
        defer ct.zeroBytes(&input);
        _ = sys.readSmallFile(path, &input) catch |err| return switch (err) {
            error.NotFound => "none",
            else => "storage-error",
        };
        const op: helper.Op = if (kind == .network) .provision_network else .provision_mqtt;
        const result = self.callHelper(op);
        if (result != .ok) return result.code();
        config.promoteProvisioning(self.cfg.state_dir, &self.rec.cfg, kind) catch return "storage-error";
        return "applied";
    }

    pub fn discardProvisioning(self: *Runtime) void {
        var e = self.engine();
        e.removeFile(app.provision_network_file_name);
        e.removeFile(app.provision_mqtt_file_name);
    }

    pub fn credential(self: *Runtime) CredentialResult {
        var fp: [16]u8 = undefined;
        if (config.credentialFingerprint(self.cfg.state_dir, &self.rec.cfg, &fp)) |text| {
            return CredentialResult.stamped(true, "present", text);
        }
        return .{ .ok = false, .reason = "absent" };
    }
};

// R04: `keyMatches` went with `removeKey`. Matching a stored key "by fingerprint, ignoring
// the comment" only ever existed to make a web delete do what the clicked row said; with no
// web delete there is nothing left to match, and a helper that no caller uses would invite a
// caller that authorises something.

var model_test_rt: Runtime = undefined;

// The audit's failure: /tmp/sysinfo/model says "Qualcomm Atheros CUS531 reference board", the
// manager used that as the device model, and every release manifest (which names cz-taw1b, as
// root's own policy does) failed with model-mismatch. The manager-side check is exercised here
// end to end: the engine the runtime builds from the board's files, its policy, and a release
// document naming only cz-taw1b.
test "a cz-taw1b manifest passes the manager-side policy on a board that calls itself something else" {
    var pb: [96]u8 = undefined;
    var bb: [96]u8 = undefined;
    const model_path = std.fmt.bufPrint(&pb, "/tmp/opencode/ghm-rt-model-{d}", .{sys.pidSelf()}) catch return;
    const base_path = std.fmt.bufPrint(&bb, "/tmp/opencode/ghm-rt-base-{d}", .{sys.pidSelf()}) catch return;
    sys.writePrivateFile(model_path, "Qualcomm Atheros CUS531 reference board\n") catch return error.SkipZigTest;
    defer _ = sys.remove(model_path);
    sys.writePrivateFile(base_path, "2.0.0\n") catch return error.SkipZigTest;
    defer _ = sys.remove(base_path);

    model_test_rt = Runtime.init(.{
        .state_dir = "/tmp/ghm-runtime-model-nonexistent",
        .identity_dir = "/tmp/ghm-runtime-model-nonexistent",
        .model_file = model_path,
        .base_version_file = base_path,
    });
    const e = model_test_rt.updater();
    try std.testing.expectEqualStrings(app.device_model, e.model);
    try std.testing.expectEqualStrings("2.0.0", e.base_version);
    const policy = update.policyOf(e);

    // The release shape the tooling publishes: models "cz-taw1b", this build's own target.
    const head =
        "{\"ghm_release\":1,\"channel\":\"stable\",\"component\":\"app\",\"version\":\"2.0.3\",\"counter\":200300," ++
        "\"target\":\"";
    const tail =
        "\",\"models\":\"cz-taw1b\",\"min_base\":\"none\",\"min_manager\":\"none\"," ++
        "\"artifact\":\"goheishamon-mips-linux-softfloat\",\"size\":1687460," ++
        "\"sha256\":\"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\"," ++
        "\"notes\":\"n\",\"issued\":\"2026-12-01T09:30:00Z\",\"key\":\"ghm-release-2026-a\"}";
    var buf: [1024]u8 = undefined;
    const text = std.fmt.bufPrint(&buf, "{s}{s}{s}", .{ head, app.target_id, tail }) catch return error.TestUnexpectedResult;
    const m = switch (manifest.parse(text)) {
        .ok => |m| m,
        .bad => |r| {
            std.debug.print("manifest refused: {s}\n", .{r.name()});
            return error.TestUnexpectedResult;
        },
    };
    try std.testing.expectEqual(manifest.Reason.ok, manifest.check(&m, &policy).reason());

    // The behaviour this replaces: the board string as the model is refused.
    var old = policy;
    old.model = "Qualcomm Atheros CUS531 reference board";
    try std.testing.expectEqual(manifest.Reason.model_mismatch, manifest.check(&m, &old).reason());
}

var refresh_test_rt: Runtime = undefined;

// Field report (v2.1.0): the certificate fingerprint changed right after `enroll`. The CLI
// verb bumps the generation, serve's refresh saw the change and re-issued the certificate
// for the very same name: same key, new serial, new fingerprint. Only a name change may
// do that.
test "a sign-in asks root to keep a factory install until root has done it" {
    var rt = Runtime.init(.{ .helper_socket = "/tmp/opencode/ghm-no-such-helper.sock" });
    // Nothing but a sign-in starts it.
    rt.tickKeep(1_000);
    try std.testing.expect(rt.keep == .idle and !rt.keepOpen());
    rt.signedIn();
    try std.testing.expect(rt.keep == .due and rt.keepOpen());
    // Root does not answer: visible, and tried again after the interval, not before.
    rt.tickKeep(2_000);
    try std.testing.expect(rt.keep == .failed and rt.keepOpen());
    try std.testing.expectEqual(2_000 + app.keep_retry_ms, rt.keep_at_ms);
    rt.tickKeep(2_001);
    try std.testing.expectEqual(2_000 + app.keep_retry_ms, rt.keep_at_ms);
    rt.tickKeep(2_000 + app.keep_retry_ms);
    try std.testing.expectEqual(2_000 + 2 * app.keep_retry_ms, rt.keep_at_ms);
    // Another sign-in does not reset it, and a commit ends it for good.
    rt.signedIn();
    try std.testing.expect(rt.keep == .failed);
    rt.keepResult(true, 3_000);
    rt.signedIn();
    try std.testing.expect(rt.keep == .done and !rt.keepOpen());
}

test "a state change by another process re-issues the certificate only when the name moved" {
    var db: [96]u8 = undefined;
    const dir = std.fmt.bufPrint(&db, "/tmp/opencode/ghm-rt-refresh-{d}", .{sys.pidSelf()}) catch return;
    sys.mkdirPrivate("/tmp/opencode") catch {};
    sys.mkdirPrivate(dir) catch return error.SkipZigTest;
    var fb: [128]u8 = undefined;
    const file = std.fmt.bufPrint(&fb, "{s}/{s}", .{ dir, app.state_file_name }) catch return;
    defer {
        sys.remove(file);
        sys.remove(dir);
    }
    var before = state.State{ .hostname = "heatpump", .generation = 1 };
    state.save(dir, &before) catch return error.SkipZigTest;
    refresh_test_rt = Runtime.init(.{ .state_dir = dir, .identity_dir = dir, .hostname = "heatpump" });
    const rt = &refresh_test_rt;
    rt.loadState();
    rt.tls_dirty = false;

    // Enrollment by the CLI verb: new generation, same name. No new certificate.
    var enrolled = state.State{ .enrolled = true, .hostname = "heatpump", .generation = 2 };
    try state.save(dir, &enrolled);
    try std.testing.expect(rt.refresh());
    try std.testing.expect(rt.st.enrolled);
    try std.testing.expect(!rt.tls_dirty);

    // A new name does need one.
    var renamed = state.State{ .enrolled = true, .hostname = "boiler-room", .generation = 3 };
    try state.save(dir, &renamed);
    try std.testing.expect(rt.refresh());
    try std.testing.expectEqualStrings("boiler-room", rt.cfg.hostname);
    try std.testing.expect(rt.tls_dirty);
}
