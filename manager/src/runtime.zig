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

pub const Runtime = struct {
    pub const Config = struct {
        state_dir: []const u8 = app.default_state_dir,
        identity_dir: []const u8 = app.default_identity_dir,
        hostname: []const u8 = app.default_hostname,
        helper_socket: []const u8 = app.default_helper_socket,
        kdf_iters: u32 = app.kdf_default_iters,
        log_path: []const u8 = app.default_log_path,
    };

    cfg: Config,
    st: state.State = .{},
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

    pub fn init(cfg: Config) Runtime {
        return .{
            .cfg = cfg,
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

    /// Import a physically supplied bundle. Refuses on an already enrolled
    /// device: re-enrolment requires the destructive reset path (M3), so a
    /// stolen stick cannot silently replace credentials of a live device.
    pub fn enrollBundle(self: *Runtime, text: []const u8, iters: u32, replace: bool) EnrollResult {
        // Re-enrolment is a local, deliberate operation: the device is either
        // unenrolled, or the operator is on the console (recovery shell or SSH
        // with a key) and has typed --confirm-replace. Nothing remote can reach
        // this path, and there is no way to overwrite credentials by accident.
        if (self.enrolled() and !replace) return .{ .failed = "already-enrolled" };
        var store: [app.max_bundle_file_bytes]u8 = undefined;
        const res = bundle.import(&store, text, self.device_id, iters) catch |e| {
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
        sys.logMsg("enroll", if (replace) "credentials replaced" else "bundle imported");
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
