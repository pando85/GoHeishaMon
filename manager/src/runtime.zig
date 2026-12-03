//! Manager runtime: the authenticated operations behind the API.
//!
//! Split from the HTTP layer so the security-relevant state machine (login,
//! lockout, CSRF, session rotation, credential change, key list) is testable
//! without a socket, and no handler performs ad-hoc I/O.

const std = @import("std");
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
const txn = @import("txn.zig");
const recovery = @import("recovery.zig");
const update = @import("update.zig");
const manifest = @import("manifest.zig");
const https = @import("https.zig");
const status = @import("status.zig");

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
        stage_limit_bytes: ?u64 = null,
        /// Where the board says what it is, and which base it runs. Both feed manifest
        /// policy; both are files the manager reads rather than values a request can set.
        model_file: []const u8 = app.default_model_file,
        base_version_file: []const u8 = "/etc/gh/base-version",
        /// `--release-ca`: the PEM bundle used to verify the release host. Without it the
        /// download path is refused outright, because an unverified TLS peer proves nothing
        /// about who signed the bytes.
        ca_file: []const u8 = "",
        resolves: []const https.Mapping = &.{},
        release_port: u16 = app.release_port,
        channel: manifest.Channel = .stable,
        /// `--release-clock`: the operator asserts this device's wall clock is correct. There
        /// is no RTC and no time service here, so the manager cannot know that by itself, and
        /// without a trustworthy clock certificate validation is meaningless: the GitHub path
        /// stays off and only the manual upload path runs.
        clock_ok: bool = false,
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
    key_buf: [app.max_authkeys_bytes]u8 = undefined,
    key_lines: [app.max_authkeys][]const u8 = [_][]const u8{""} ** app.max_authkeys,
    key_copy: [app.max_authkeys][app.max_authkey_line]u8 =
        [_][app.max_authkey_line]u8{.{0} ** app.max_authkey_line} ** app.max_authkeys,
    key_copy_used: usize = 0,
    device_id: []const u8 = "",

    // All scratch buffers are declared up front: Zig containers do not allow
    // fields after declarations, and keeping them together makes the static
    // footprint of the manager auditable in one place.
    hostname_buf: [64]u8 = [_]u8{0} ** 64,
    hostname_len: usize = 0,
    key_copy_first: [512]u8 = [_]u8{0} ** 512,
    key_copy_second: [512]u8 = [_]u8{0} ** 512,
    merged: [app.max_authkeys][]const u8 = [_][]const u8{""} ** app.max_authkeys,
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
    pending_host_buf: [64]u8 = [_]u8{0} ** 64,
    pending_host_len: usize = 0,

    /// The OTA engine, built once from startup configuration plus what the device says about
    /// itself. Model and base version come from the same files `/api/status` reports, so the
    /// console and the manifest policy can never disagree about what device this is.
    pub fn updater(self: *Runtime) *update.Engine {
        if (!self.upd_ready) self.initUpdate();
        return &self.upd;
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
            .hooks = .{
                .actor = .{ .ptr = self, .call = helperActor },
                .health = update.procHealth,
                .health_ctx = &self.upd_scratch.proc_cpu,
            },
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

    /// Runs once at startup, before anything is served: an interrupted activation is decided
    /// here, so a device that was unplugged in the middle of an update comes back either on
    /// the known-good application or on the candidate with a fresh probation window, never on
    /// a binary nobody can account for.
    pub fn reconcileUpdate(self: *Runtime) void {
        const e = self.updater();
        const now = sys.monotonicMs();

        // Consult root status before trusting journal.
        // Try to read the root counter file directly.
        const verify = @import("update_verify.zig");
        var counter_buf: [512]u8 = undefined;
        if (sys.readSmallFile(verify.counter_path, &counter_buf)) |root_status| {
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
            .reprobated => {
                self.upd_reconcile_action = "probation";
                self.upd_reconcile_reason = e.rec.reason.name();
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

    /// Time-driven work for the OTA machine, run from the server idle tick: one bounded step of
    /// a download, then the health probation that decides whether an activation stays. Neither
    /// belongs in a request handler. A stalled network must not be able to hold up the console,
    /// and a device nobody is looking at must still finish deciding about its own firmware.
    /// Whether the OTA machine needs a scheduled wake-up rather than a knock.
    pub fn updateBusy(self: *Runtime) bool {
        if (!self.upd_ready) return false;
        const e = &self.upd;
        return e.dl.active or e.rec.phase == .probation;
    }

    pub fn tickUpdate(self: *Runtime, now: u64) void {
        if (!self.upd_ready) return;
        const e = &self.upd;
        if (e.dl.active) {
            e.free_bytes = self.stageFreeBytes();
            _ = update.fetchStep(e, now);
        }
        if (e.rec.phase == .probation) _ = e.tick(now);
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
    pub fn refresh(self: *Runtime) void {
        var pbuf: [512]u8 = undefined;
        const p = state.joinInto(&pbuf, self.cfg.state_dir, app.state_file_name) catch return;
        var read: [app.max_state_file_bytes]u8 = undefined;
        const text = sys.readSmallFile(p, &read) catch |e| {
            if (e != error.NotFound or !self.st.enrolled) return;
            // Credentials were destroyed while we were running: fail closed.
            self.st.enrolled = false;
            self.st.verifier = null;
            self.st.has_password = false;
            self.store.dropAll();
            sys.logMsg("runtime", "state file gone; enrollment cleared");
            return;
        };
        // Parse into a private buffer and copy only value-typed fields: every
        // slice the parser returns points into that buffer, so none of them may
        // end up in self.st.
        var parsed = state.parse(&self.refresh_buf, text) catch return;
        if (parsed.writes == self.st.writes and parsed.generation == self.st.generation) return;
        const invalidated = parsed.generation != self.st.generation or
            parsed.enrolled != self.st.enrolled;
        self.st.enrolled = parsed.enrolled;
        self.st.verifier = parsed.verifier;
        self.st.has_password = parsed.has_password;
        self.st.generation = parsed.generation;
        self.st.writes = parsed.writes;
        parsed = .{}; // nothing above borrowed from it
        if (invalidated) self.store.dropAll();
        sys.logMsg("runtime", "state reloaded");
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
            return .{ .ok = tok };
        }
        self.throttle.onFailure(now);
        self.st.failed_attempts = self.throttle.failures;
        self.st.locked = self.throttle.locked_until_ms > now;
        self.persist() catch {};
        sys.logMsg("auth", "login failed");
        return .invalid;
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

    /// Import a physically supplied bundle.
    ///
    /// `replace` is the console path: someone already on the device (recovery shell,
    /// or SSH with a key) typed `--confirm-replace`. `physical` is the M3 path: the
    /// bundle itself declares `intent=re-enrol` with an explicit destructive
    /// confirmation *and* the button handler left a witness proving someone held the
    /// recovery key for this boot.
    ///
    /// Without one of the two, a bundle found on a stick cannot replace a live
    /// owner's credentials: bundle.import() refuses a v1 file outright on an enrolled
    /// device, and a v2 re-enrolment without a witness stops here.
    pub fn enrollBundle(self: *Runtime, text: []const u8, iters: u32, replace: bool, physical: bool) EnrollResult {
        if (self.enrolled() and !replace and !physical) return .{ .failed = "already-enrolled" };
        // The bundle's own declaration has to agree with the gate that let it
        // through: intent=re-enrol is only honoured when a witness backs it, and a
        // plain enrol on a device that already has an owner is a replacement whether
        // the file says so or not.
        const was_enrolled = self.enrolled();
        var store: [app.max_bundle_file_bytes]u8 = undefined;
        // A v1 bundle is readable where there is no owner to displace, or on the
        // console path where the operator typed --confirm-replace: the flag carries
        // the acknowledgement the old schema could not express. The physical re-
        // enrolment path (witness plus stick, no console) requires v2, because that
        // is the one case where nobody is able to say what the file meant.
        const res = bundle.import(&store, text, self.device_id, iters, !self.enrolled() or replace) catch |e| {
            return .{ .failed = bundle.reasonOf(e) };
        };
        self.device_id = res.device_id;
        // Generation only ever moves forward: a replaced credential must not be
        // able to revive a session token captured under the old one.
        const next_generation = if (self.enrolled()) self.st.generation + 1 else 1;
        var st: state.State = .{
            .enrolled = true,
            .verifier = res.verifier,
            .has_password = res.has_password,
            .hostname = res.hostname,
            .generation = next_generation,
        };
        // Serialize once to validate the shape before anything is written.
        var out: [app.max_state_file_bytes]u8 = undefined;
        _ = state.serialize(&st, &out) catch return .{ .failed = "state-error" };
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
        // A replacement writes the key file first: if power is lost between the
        // two writes the device keeps the credential it already had, which is the
        // safe direction. A first enrolment has no credential to lose, so the
        // state (which is what makes the device enrolled) is written first.
        if (replace) self.saveKeys(keys) catch return .{ .failed = "keys-error" };
        self.persist() catch return .{ .failed = "storage-error" };
        if (!replace) self.saveKeys(keys) catch return .{ .failed = "keys-error" };
        self.store.dropAll();

        // A re-enrolment destroys the previous owner's material, not just their
        // password: the network and MQTT secrets they configured, the rollback
        // copies that still contain those secrets, any uploaded certificate
        // material, and the recovery AP credential. The stock application and the
        // base partition are untouched (docs/m3-config-recovery.md §5.5).
        if (res.replaces_owner or was_enrolled) self.clearOwnerMaterial();

        // Optional provisioning from the same stick, validated here and applied by
        // the root script. Only possible when there is nothing to lose, which is
        // exactly the two cases that reach this point.
        if (res.network_ssid.len > 0 or res.mqtt_host.len > 0) {
            const p = self.provisionFromBundle(res);
            sys.logMsg("enroll", p.network);
            sys.logMsg("enroll", p.mqtt);
        }
        sys.logMsg("enroll", if (was_enrolled) "credentials replaced" else "bundle imported");
        return .{ .ok = res };
    }

    // -----------------------------------------------------------------------
    // SSH authorized keys
    // -----------------------------------------------------------------------

    pub fn keysPath(self: *Runtime, dst: []u8) ?[]const u8 {
        return sys.joinInto(dst, self.cfg.state_dir, app.authkeys_file_name) catch null;
    }

    /// Load the key list. Slices point into `key_buf`, which must stay stable
    /// while they are used (callers copy before mutating).
    pub fn loadKeys(self: *Runtime) []const []const u8 {
        const p = self.keysPath(&self.key_copy_first) orelse return &.{};
        const text = sys.readSmallFile(p, &self.key_buf) catch return &.{};
        var n: usize = 0;
        var lines = std.mem.splitScalar(u8, text, '\n');
        while (lines.next()) |raw| {
            if (n >= self.key_lines.len) break;
            const t = std.mem.trim(u8, raw, "\r");
            if (t.len == 0) continue;
            self.key_lines[n] = t;
            n += 1;
        }
        return self.key_lines[0..n];
    }

    pub fn saveKeys(self: *Runtime, keys: []const []const u8) !void {
        const p = self.keysPath(&self.key_copy_second) orelse return error.Io;
        var out: [app.max_authkeys_bytes]u8 = undefined;
        var w: usize = 0;
        for (keys) |k| {
            if (w + k.len + 1 > out.len) return error.NameTooLong;
            @memcpy(out[w .. w + k.len], k);
            w += k.len;
            out[w] = '\n';
            w += 1;
        }
        sys.writePrivateFileAtomic(self.cfg.state_dir, p, out[0..w]) catch return error.Io;
    }

    pub const KeyResult = union(enum) {
        ok,
        invalid_key,
        duplicate,
        not_found,
        full,
        io,

        pub fn code(self: KeyResult) []const u8 {
            return switch (self) {
                .ok => "ok",
                .invalid_key => "invalid-key",
                .duplicate => "duplicate-key",
                .not_found => "key-not-found",
                .full => "key-table-full",
                .io => "storage-error",
            };
        }
    };

    pub fn addKey(self: *Runtime, line: []const u8) KeyResult {
        bundle.checkSshKey(line) catch return .invalid_key;
        const existing = self.loadKeys();
        if (existing.len >= app.max_authkeys) return .full;
        for (existing) |k| {
            if (std.mem.eql(u8, k, line)) return .duplicate;
        }
        var n: usize = 0;
        self.key_copy_used = 0;
        for (existing) |k| {
            const slot = self.copyKey(k) orelse return .io;
            self.merged[n] = slot;
            n += 1;
        }
        const slot = self.copyKey(line) orelse return .io;
        self.merged[n] = slot;
        n += 1;
        self.saveKeys(self.merged[0..n]) catch return .io;
        sys.logMsg("access", "ssh key added");
        return .ok;
    }

    pub fn removeKey(self: *Runtime, needle: []const u8) KeyResult {
        const existing = self.loadKeys();
        var n: usize = 0;
        self.key_copy_used = 0;
        var removed = false;
        for (existing) |k| {
            if (!removed and keyMatches(k, needle)) {
                removed = true;
                continue;
            }
            const slot = self.copyKey(k) orelse return .io;
            self.merged[n] = slot;
            n += 1;
        }
        if (!removed) return .not_found;
        self.saveKeys(self.merged[0..n]) catch return .io;
        sys.logMsg("access", "ssh key removed");
        return .ok;
    }

    /// Copy into a rotating set of buffers so the result outlives key_buf reuse.
    fn copyKey(self: *Runtime, k: []const u8) ?[]const u8 {
        const i = self.key_copy_used;
        if (i >= self.key_copy.len) return null;
        if (k.len > self.key_copy[i].len) return null;
        @memcpy(self.key_copy[i][0..k.len], k);
        self.key_copy_used += 1;
        return self.key_copy[i][0..k.len];
    }

    // -----------------------------------------------------------------------
    // privileged local operations
    // -----------------------------------------------------------------------

    pub fn callHelper(self: *Runtime, op: helper.Op) helper.CallResult {
        return helper.call(self.cfg.helper_socket, op);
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
    fn clearOwnerMaterial(self: *Runtime) void {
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

    /// Persist what the bundle provisioned and let the root script apply it.
    ///
    /// This is deliberately not a transaction: the cases that reach here have no
    /// working configuration to fall back to (a first enrolment, or a re-enrolment
    /// that has just cleared everything), and a confirmation window nobody can
    /// confirm through would roll the device back to nothing. A failure here leaves
    /// the device on the physically gated setup, which is the required behaviour:
    /// provisioning never produces an open network (settings.Network.validate).
    pub const ProvisionReason = struct { network: []const u8, mqtt: []const u8 };

    pub fn provisionFromBundle(self: *Runtime, res: bundle.Result) ProvisionReason {
        var out = ProvisionReason{ .network = "none", .mqtt = "none" };
        if (res.network_ssid.len > 0) {
            const n = config.networkFromBundle(res.network_ssid, res.network_psk, res.hostname) catch {
                out.network = "bundle-network-invalid";
                return out;
            };
            out.network = config.stageKnownNetwork(self.cfg.state_dir, &self.rec.cfg, &n);
            if (std.mem.eql(u8, out.network, "staged") and res.hostname.len > 0) {
                self.adoptPendingHostname(res.hostname);
            }
        }
        if (res.mqtt_host.len > 0) {
            const m = config.mqttFromBundle(res.mqtt_host, res.mqtt_port, res.mqtt_topic) catch {
                out.mqtt = "bundle-mqtt-invalid";
                return out;
            };
            out.mqtt = config.stageKnownMqtt(self.cfg.state_dir, &self.rec.cfg, &m);
        }
        return out;
    }

    /// Ask the device to put the staged provisioning live. Split out from
    /// provisionFromBundle so a host without the helper (a development machine, the
    /// unit tests) still validates and persists, and only the application step is
    /// reported as unavailable.
    pub fn applyProvisioning(self: *Runtime, staged: ProvisionReason) ProvisionReason {
        var out = staged;
        if (std.mem.eql(u8, out.network, "staged")) {
            out.network = switch (self.callHelper(.apply_network)) {
                .ok => "applied",
                else => |r| r.code(),
            };
        }
        if (std.mem.eql(u8, out.mqtt, "staged")) {
            out.mqtt = switch (self.callHelper(.apply_mqtt)) {
                .ok => "applied",
                else => |r| r.code(),
            };
        }
        return out;
    }

    pub fn credential(self: *Runtime) CredentialResult {
        var fp: [16]u8 = undefined;
        if (config.credentialFingerprint(self.cfg.state_dir, &self.rec.cfg, &fp)) |text| {
            return CredentialResult.stamped(true, "present", text);
        }
        return .{ .ok = false, .reason = "absent" };
    }
};

fn keyMatches(stored: []const u8, needle: []const u8) bool {
    if (std.mem.eql(u8, stored, needle)) return true;
    // Removing by fingerprint means matching "algo base64" and ignoring the
    // comment, so a comment edit cannot make a delete silently do nothing.
    const a = std.mem.indexOfScalar(u8, stored, ' ') orelse return false;
    const a2 = std.mem.indexOfScalarPos(u8, stored, a + 1, ' ') orelse stored.len;
    if (needle.len < a2) return false;
    return std.mem.eql(u8, stored[0..a2], needle[0..a2]);
}

test "key matching by prefix and exact" {
    const k = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleExampleExampleExampleExampleKey a@b";
    try std.testing.expect(keyMatches(k, k));
    try std.testing.expect(keyMatches(k, "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleExampleExampleExampleExampleKey"));
    try std.testing.expect(!keyMatches(k, "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOtherOtherOtherOtherOtherOtherOtherKey a@b"));
    try std.testing.expect(!keyMatches(k, "ssh"));
}
