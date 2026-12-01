//! Session and CSRF state.
//!
//! Properties (docs/device-management.md "Enrollment and access security"):
//!   - tokens are 256-bit values from the seeded DRBG, never derived from IDs or time
//!   - only SHA-256(token) is kept in RAM, so a memory dump is not a credential
//!   - the token is rotated when a session becomes authenticated (no fixation)
//!   - idle + absolute expiry on CLOCK_MONOTONIC (the board has no RTC)
//!   - everything is in RAM: a reboot ends all sessions, and nothing is written
//!     to flash per request
//!   - generation binding: bumping the state generation invalidates all sessions

const std = @import("std");
const c = @import("mbedtls.zig").c;
const app = @import("app.zig");
const ct = @import("ct.zig");
const entropy = @import("entropy.zig");

pub const token_hex_len = app.random_token_bytes * 2;

pub const Session = struct {
    in_use: bool = false,
    authed: bool = false,
    id_hash: [32]u8 = [_]u8{0} ** 32,
    csrf: [token_hex_len]u8 = [_]u8{0} ** token_hex_len,
    created_ms: u64 = 0,
    last_ms: u64 = 0,
    generation: u64 = 0,
};

pub const Store = struct {
    slots: [app.max_sessions]Session = [_]Session{.{}} ** app.max_sessions,

    pub fn init() Store {
        return .{};
    }

    fn sha256(dst: *[32]u8, src: []const u8) bool {
        return c.mbedtls_md(c.mbedtls_md_info_from_type(c.MBEDTLS_MD_SHA256), src.ptr, src.len, dst) == 0;
    }

    /// Look up a presented token. Returns the slot index, or null when unknown,
    /// expired or corrupt. Expired slots are reclaimed on the way.
    pub fn find(self: *Store, token_hex: []const u8, now: u64) ?usize {
        var raw: [app.random_token_bytes]u8 = undefined;
        if (token_hex.len != token_hex_len) return null;
        // Structural check first: a cookie that is not hex cannot be one we
        // issued, and rejecting it here costs no hash.
        _ = ct.hexDecode(raw[0..], token_hex) catch {
            ct.zeroBytes(&raw);
            return null;
        };
        ct.zeroBytes(&raw);
        var want: [32]u8 = undefined;
        // The stored digest covers the cookie text exactly as issued (lowercase
        // hex from newToken), so both sides must hash the text, not the decoded
        // bytes. A case-altered token therefore does not match.
        if (!sha256(&want, token_hex)) return null;

        var i: usize = 0;
        while (i < self.slots.len) : (i += 1) {
            const s = &self.slots[i];
            if (!s.in_use) continue;
            if (expired(s.*, now)) {
                clear(s);
                continue;
            }
            if (ct.eql(&want, &s.id_hash)) return i;
        }
        return null;
    }

    pub fn get(self: *const Store, index: usize) ?Session {
        if (index >= self.slots.len) return null;
        const s = self.slots[index];
        return if (s.in_use) s else null;
    }

    pub fn csrf(self: *const Store, index: usize) ?[]const u8 {
        if (index >= self.slots.len) return null;
        if (!self.slots[index].in_use) return null;
        // Slice of the store itself: a copy would make the returned slice dangle.
        return self.slots[index].csrf[0..];
    }

    /// Validate a submitted CSRF token against the session's, constant time.
    pub fn checkCsrf(self: *const Store, index: usize, candidate: []const u8) bool {
        const want = self.csrf(index) orelse return false;
        return ct.eql(want, candidate);
    }

    /// Create a fresh anonymous session. Returns false when the table is full.
    pub fn create(self: *Store, now: u64, generation: u64) ?[token_hex_len]u8 {
        const idx = self.vacant(now) orelse return null;
        const tok = newToken() orelse return null;
        self.slots[idx] = Session{
            .in_use = true,
            .authed = false,
            .id_hash = sha256Of(tok[0..]) orelse return null,
            .csrf = newHex() orelse return null,
            .created_ms = now,
            .last_ms = now,
            .generation = generation,
        };
        return tok;
    }

    /// Bind a session to credentials: rotate the identifier and the CSRF token.
    pub fn authenticate(self: *Store, index: usize, now: u64, generation: u64) ?[token_hex_len]u8 {
        if (index >= self.slots.len) return null;
        const tok = newToken() orelse return null;
        self.slots[index] = Session{
            .in_use = true,
            .authed = true,
            .id_hash = sha256Of(tok[0..]) orelse return null,
            .csrf = newHex() orelse return null,
            .created_ms = now,
            .last_ms = now,
            .generation = generation,
        };
        return tok;
    }

    pub fn touch(self: *Store, index: usize, now: u64) void {
        if (index < self.slots.len) self.slots[index].last_ms = now;
    }

    pub fn drop(self: *Store, index: usize) void {
        if (index < self.slots.len) clear(&self.slots[index]);
    }

    pub fn dropAll(self: *Store) void {
        for (&self.slots) |*s| clear(s);
    }

    /// Is the session still valid for the current credential generation?
    pub fn validFor(self: *const Store, index: usize, generation: u64) bool {
        if (index >= self.slots.len) return false;
        const s = self.slots[index];
        return s.in_use and s.generation == generation;
    }

    fn vacant(self: *Store, now: u64) ?usize {
        var oldest: usize = 0;
        var oldest_ms: u64 = std.math.maxInt(u64);
        var i: usize = 0;
        while (i < self.slots.len) : (i += 1) {
            const s = &self.slots[i];
            if (!s.in_use or expired(s.*, now)) {
                clear(s);
                return i;
            }
            if (s.created_ms < oldest_ms) {
                oldest_ms = s.created_ms;
                oldest = i;
            }
        }
        // Table full: evict the oldest unauthenticated session only. Never
        // displace an authenticated session, so an attacker cannot lock the
        // owner out by opening anonymous sessions.
        if (!self.slots[oldest].authed) {
            clear(&self.slots[oldest]);
            return oldest;
        }
        var j: usize = 0;
        while (j < self.slots.len) : (j += 1) {
            if (self.slots[j].authed) continue;
            clear(&self.slots[j]);
            return j;
        }
        return null;
    }
};

fn expired(s: Session, now: u64) bool {
    if (s.last_ms > now) return true; // clock went backwards: fail closed
    if (now - s.last_ms > app.session_idle_ms) return true;
    if (now - s.created_ms > app.session_absolute_ms) return true;
    return false;
}

fn clear(s: *Session) void {
    s.* = .{};
}

fn sha256Of(bytes: []const u8) ?[32]u8 {
    var out: [32]u8 = .{0} ** 32;
    if (c.mbedtls_md(c.mbedtls_md_info_from_type(c.MBEDTLS_MD_SHA256), bytes.ptr, bytes.len, &out) != 0) {
        return null;
    }
    return out;
}

fn newToken() ?[token_hex_len]u8 {
    var raw: [app.random_token_bytes]u8 = .{0} ** app.random_token_bytes;
    entropy.randomBytes(&raw) catch return null;
    defer ct.zeroBytes(&raw);
    var out: [token_hex_len]u8 = .{0} ** token_hex_len;
    _ = ct.hexEncode(&out, &raw) catch return null;
    return out;
}

fn newHex() ?[token_hex_len]u8 {
    return newToken();
}

// ---------------------------------------------------------------------------
// login throttle
// ---------------------------------------------------------------------------

pub const Throttle = struct {
    failures: u16 = 0,
    first_ms: u64 = 0,
    last_ms: u64 = 0,
    locked_until_ms: u64 = 0,
    backoff_ms: u64 = 0,

    pub const Verdict = union(enum) {
        allow,
        wait_ms: u64,
        locked_ms: u64,
    };

    pub fn check(self: *const Throttle, now: u64) Verdict {
        if (self.locked_until_ms > now) return .{ .locked_ms = self.locked_until_ms - now };
        if (self.backoff_ms > 0 and self.last_ms + self.backoff_ms > now) {
            return .{ .wait_ms = self.last_ms + self.backoff_ms - now };
        }
        return .allow;
    }

    pub fn onFailure(self: *Throttle, now: u64) void {
        if (self.failures == 0 or now - self.first_ms > app.login_window_ms) {
            self.failures = 0;
            self.first_ms = now;
        }
        self.failures +%= 1;
        self.last_ms = now;
        // Fixed spacing keeps the KDF from being used as a CPU amplifier.
        self.backoff_ms = app.login_min_interval_ms;
        if (self.failures >= app.login_max_failures) {
            self.locked_until_ms = now + app.login_lockout_ms;
            self.backoff_ms = @min(self.backoff_ms * 2, app.login_max_backoff_ms);
        }
    }

    pub fn onSuccess(self: *Throttle, now: u64) void {
        // Failures and the lockout are cleared, but the minimum spacing between
        // KDF runs is kept: a successful login must not unlock a faster
        // brute-force loop than a failed one.
        self.* = .{ .last_ms = now, .backoff_ms = app.login_min_interval_ms };
    }

    /// Restore persisted counters after a restart so a lockout cannot be
    /// bypassed by restarting the manager.
    pub fn restore(self: *Throttle, failed: u16, locked: bool, now: u64) void {
        if (locked) {
            self.locked_until_ms = now +% app.login_lockout_ms;
            self.first_ms = now;
        }
        self.failures = if (failed > app.login_max_failures) app.login_max_failures else failed;
    }
};

test "session create, find, rotate and expire" {
    if (!entropy.initForTests()) return; // needs the DRBG
    var store = Store.init();
    const t = store.create(1_000, 1).?;
    const idx = store.find(t[0..], 1_000).?;
    try std.testing.expect(!store.slots[idx].authed);
    try std.testing.expectEqual(@as(?usize, null), store.find("ff", 1_000));

    const t2 = store.authenticate(idx, 2_000, 1).?;
    try std.testing.expectEqual(@as(?usize, null), store.find(t[0..], 2_000)); // old token dead
    const idx2 = store.find(t2[0..], 2_000).?;
    try std.testing.expect(store.slots[idx2].authed);

    // idle expiry
    try std.testing.expectEqual(@as(?usize, null), store.find(t2[0..], 2_000 + app.session_idle_ms + 1));

    // generation invalidation
    const t3 = store.create(3_000, 1).?;
    const slot3 = store.find(t3[0..], 3_000).?;
    try std.testing.expect(store.validFor(slot3, 1));
    try std.testing.expect(!store.validFor(slot3, 2));
}

test "csrf token is per session and constant-time checked" {
    if (!entropy.initForTests()) return;
    var store = Store.init();
    const t = store.create(0, 1).?;
    const idx = store.find(t[0..], 0).?;
    const tok = store.csrf(idx).?;
    try std.testing.expectEqual(token_hex_len, tok.len);
    try std.testing.expect(store.checkCsrf(idx, tok));
    var bad: [token_hex_len]u8 = undefined;
    @memcpy(&bad, tok);
    bad[0] = if (bad[0] == 'a') 'b' else 'a';
    try std.testing.expect(!store.checkCsrf(idx, bad[0..]));
    try std.testing.expect(!store.checkCsrf(idx, ""));
}

test "anonymous sessions cannot evict an authenticated one" {
    if (!entropy.initForTests()) return;
    var store = Store.init();
    const owner = store.create(0, 1).?;
    const oi = store.find(owner[0..], 0).?;
    _ = store.authenticate(oi, 0, 1).?;
    var i: usize = 0;
    while (i < app.max_sessions + 4) : (i += 1) {
        if (store.create(@as(u64, i), 1)) |tok| {
            // keep the table busy
            if (store.find(tok[0..], i)) |idx| store.touch(idx, i);
        }
    }
    // The owner session still exists.
    var found = false;
    for (store.slots) |s| {
        if (s.in_use and s.authed) found = true;
    }
    try std.testing.expect(found);
}

test "throttle locks out and restores" {
    var th = Throttle{};
    try std.testing.expectEqual(Throttle.Verdict.allow, th.check(1000));
    var i: usize = 0;
    while (i < app.login_max_failures) : (i += 1) th.onFailure(1000 + i * 1000);
    switch (th.check(1000 + app.login_max_failures * 1000)) {
        .locked_ms => {},
        else => try std.testing.expect(false),
    }
    // After the lockout window it allows again.
    try std.testing.expectEqual(
        Throttle.Verdict.allow,
        th.check(1000 + app.login_max_failures * 1000 + app.login_lockout_ms + 1),
    );

    var th2 = Throttle{};
    th2.restore(app.login_max_failures, true, 5_000);
    switch (th2.check(5_001)) {
        .locked_ms => {},
        else => try std.testing.expect(false),
    }

    var th3 = Throttle{};
    th3.onFailure(10_000);
    try std.testing.expectEqual(@as(u16, 1), th3.failures);
    th3.onSuccess(11_000);
    try std.testing.expectEqual(@as(u16, 0), th3.failures);
    // Minimum spacing between KDF runs.
    switch (th3.check(11_000)) {
        .wait_ms => {},
        else => try std.testing.expect(false),
    }
    th3.onFailure(11_000);
    try std.testing.expectEqual(@as(u16, 1), th3.failures);
}
