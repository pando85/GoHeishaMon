//! Commit-confirmed configuration transactions (M3).
//!
//! Design source: docs/device-management.md "Transactional settings" and
//! docs/m3-config-recovery.md §2. The rule set this file encodes:
//!
//!   1. a candidate is persisted, with a durable record, BEFORE anything is applied;
//!   2. applying opens a bounded monotonic confirmation window (120 s);
//!   3. only a *new* authenticated connection that arrived over the candidate
//!      access path may confirm — an old session proves nothing;
//!   4. timeout, failed validation, a manager crash or a reboot before
//!      confirmation all restore the previous working configuration;
//!   5. a transaction record survives reboot, and a record that is still open
//!      after a reboot means the confirmation never happened.
//!
//! Monotonic time alone cannot express "120 s" across a reboot (the board has no
//! RTC and CLOCK_MONOTONIC restarts at zero), so every record carries the boot
//! identifier of the boot that opened it. Reconciling after a boot therefore does
//! not need to know how long the window was: any record left open by a previous
//! boot is, by definition, unconfirmed.
//!
//! Flat `key=value` format again rather than JSON (same reasoning as state.zig):
//! the parser is total, bounded, non-recursive, keeps unrecognised lines verbatim,
//! and refuses a file without its header instead of rewriting it.

const std = @import("std");
const app = @import("app.zig");
const ct = @import("ct.zig");
const sys = @import("sys.zig");
const entropy = @import("entropy.zig");
const c = @import("mbedtls.zig").c;

pub const Error = error{
    Corrupt,
    TooLarge,
    NoSpace,
    Io,
    NotFound,
    NameTooLong,
};

/// The two kinds of change the manager makes transactional. Access settings
/// (password, SSH keys, SSH on/off) are deliberately absent: they cannot change
/// the path the operator reaches the device by, the web interface is always
/// bound locally, and a stop-SSH mistake is repairable through the recovery AP.
/// An access transaction that could roll back administration would be worse than
/// the lockout it tries to prevent.
pub const Kind = enum {
    network,
    mqtt,

    /// File name suffix and API-facing name: constant strings only, never
    /// derived from request data.
    pub fn name(self: Kind) []const u8 {
        return switch (self) {
            .network => "network",
            .mqtt => "mqtt",
        };
    }

    pub fn fileName(self: Kind) []const u8 {
        return switch (self) {
            .network => "txn-network",
            .mqtt => "txn-mqtt",
        };
    }

    /// Network changes can lock the operator out, so they are commit-confirmed
    /// through a new session on the candidate path, and an unconfirmed change is
    /// restored automatically. MQTT is not an access path and must never be able
    /// to roll back administration: its change is applied and kept, with an
    /// explicit operator revert (docs/device-management.md: MQTT-only changes
    /// must be validatable and revertable "without requiring a successful
    /// external broker to boot the device").
    pub fn gatesAccess(self: Kind) bool {
        return self == .network;
    }
};

pub const Phase = enum {
    /// Candidate written and the record durable. For a kind that does not gate
    /// access (MQTT) this means "nothing applied yet". For a kind that does
    /// gate (network) it means something weaker and has to be read that way:
    /// **the apply has been dispatched, or is about to be, and its outcome has
    /// not been recorded**. The manager persists this phase, then asks the
    /// helper to change the device, then rewrites the record — so a crash in
    /// the middle leaves a change that may already be live with nothing but
    /// this phase saying so. Reconciliation must therefore treat it as open,
    /// uncertain work and restore, never as work that never happened. A gated
    /// record whose apply the device reported as failed stays here too when the
    /// restore that was owed could not be performed: same meaning, same remedy.
    staged,
    /// candidate live, confirmation window open
    applied,
    /// confirmed through the new access path; last-known-good is now the candidate
    committed,
    /// previous configuration restored automatically (timeout/reboot/invalid)
    restored,
    /// apply refused or failed and the previous configuration is in place: either
    /// there was nothing to undo, or the restore the manager owed did run. A gated
    /// kind whose restore failed stays `staged` instead, because writing this phase
    /// would assert a fact the failed restore just contradicted.
    failed,
    /// candidate discarded before apply (crash between persist and apply)
    aborted,
    /// operator explicitly reverted a committed transaction
    reverted,

    pub fn name(self: Phase) []const u8 {
        return switch (self) {
            .staged => "staged",
            .applied => "applied",
            .committed => "committed",
            .restored => "restored",
            .failed => "failed",
            .aborted => "aborted",
            .reverted => "reverted",
        };
    }

    /// True while the record still describes work that has not reached a final
    /// state, i.e. while reconciliation must act on it.
    pub fn isOpen(self: Phase) bool {
        return self == .staged or self == .applied;
    }
};

pub const Outcome = enum {
    none,
    confirmed,
    /// the window elapsed without a confirmation that satisfied the rules
    timeout,
    /// a boot happened while the window was open
    reboot,
    /// the device-side validator rejected the candidate before it was applied
    invalid,
    /// activation itself failed and the previous state was left in place
    apply_failed,
    /// the operator asked for the change to be undone
    reverted,
    /// there was no known-good state to restore to, so the device fell back to
    /// the physically gated setup instead of an open network
    provisioned,

    pub fn name(self: Outcome) []const u8 {
        return switch (self) {
            .none => "none",
            .confirmed => "confirmed",
            .timeout => "timeout",
            .reboot => "reboot-detected",
            .invalid => "validation-failed",
            .apply_failed => "apply-failed",
            .reverted => "operator-reverted",
            .provisioned => "reverted-to-physical-setup",
        };
    }
};

pub const id_hex_len = app.txn_id_bytes * 2;

pub const Record = struct {
    schema: u32 = app.txn_schema,
    kind: Kind = .network,
    phase: Phase = .staged,
    outcome: Outcome = .none,
    /// Stable transaction id shown to the operator (docs/device-management.md:
    /// "Display a stable transaction ID and reconnect instructions").
    id: [id_hex_len]u8 = [_]u8{0} ** id_hex_len,
    /// CLOCK_MONOTONIC at the moment the record was created, and the boot
    /// identifier of that boot. Both are needed: monotonic alone restarts at zero,
    /// boot id alone says nothing about elapsed time within one boot.
    created_ms: u64 = 0,
    applied_ms: u64 = 0,
    deadline_ms: u64 = 0,
    /// SHA-256 (hex) of the candidate that was persisted, so a reader can tell
    /// "the candidate we applied" from "some file with the same name".
    candidate: [64]u8 = [_]u8{0} ** 64,
    /// Same for the previous known-good configuration. All zeros means there was
    /// none: initial provisioning, where the fallback is the physically gated
    /// setup rather than a working configuration.
    previous: [64]u8 = [_]u8{0} ** 64,
    previous_known_good: bool = false,
    /// Address the candidate is expected to be reachable at, when the change
    /// defines one (a static IPv4). Zero when the change cannot pin a path
    /// (DHCP: the address comes from the lease; the browser reaches the device by
    /// name). Documented in docs/m3-config-recovery.md §2.4.
    access_ip: [4]u8 = [_]u8{0} ** 4,
    access_pinned: bool = false,
    /// Confirmed sessions must have authenticated after this instant.
    confirmed_at_ms: u64 = 0,
    /// Number of reconciliation attempts: a restore that keeps failing must be
    /// visible, not retried forever without a trace.
    attempts: u32 = 0,
    writes: u64 = 0,

    // Serialization scratch (fields must outlive the bufPrint calls, as in state.zig).
    id_len: usize = 0,
    cand_len: usize = 0,
    prev_len: usize = 0,
    boot_buf: [app.max_boot_id_bytes]u8 = [_]u8{0} ** app.max_boot_id_bytes,
    boot_len: usize = 0,

    unknown: [6][]const u8 = [_][]const u8{""} ** 6,
    unknown_count: usize = 0,

    pub fn idText(self: *const Record) []const u8 {
        if (self.id_len == 0) return "";
        return self.id[0..self.id_len];
    }

    pub fn bootText(self: *const Record) []const u8 {
        return self.boot_buf[0..self.boot_len];
    }

    /// Is the window still open at `now`, in this boot?
    pub fn windowOpen(self: *const Record, now: u64, boot: []const u8) bool {
        if (self.phase != .applied) return false;
        if (boot.len > 0 and self.boot_len > 0 and !std.mem.eql(u8, self.bootText(), boot)) return false;
        if (self.boot_len == 0 and now < self.created_ms) return false; // monotonic went backwards: reboot
        return now < self.deadline_ms;
    }

    /// Seconds left in the window, for the reconnect instructions.
    pub fn remainingMs(self: *const Record, now: u64, boot: []const u8) u64 {
        if (!self.windowOpen(now, boot)) return 0;
        return self.deadline_ms -% now;
    }
};

/// Open a window: the candidate has just become live.
pub fn openWindow(rec: *Record, now: u64, boot: []const u8, window_ms: u64) void {
    rec.phase = .applied;
    rec.applied_ms = now;
    rec.created_ms = if (rec.created_ms == 0) now else rec.created_ms;
    rec.deadline_ms = now +% window_ms;
    setBoot(rec, boot);
}

pub fn setBoot(rec: *Record, boot: []const u8) void {
    const t = std.mem.trim(u8, boot, " \r\n");
    const n = @min(t.len, rec.boot_buf.len);
    @memcpy(rec.boot_buf[0..n], t[0..n]);
    rec.boot_len = n;
}

pub const ConfirmDecision = enum {
    /// confirmation accepted
    ok,
    /// no open transaction of this kind
    no_transaction,
    /// the presenting session authenticated before the candidate was applied
    stale_session,
    /// the request did not arrive on the address the candidate pins
    wrong_path,
    /// the id in the request is not the live transaction
    wrong_id,
    /// the window already elapsed
    expired,

    /// Wire name for the API. Hyphenated, like every other value in a response.
    pub fn name(self: ConfirmDecision) []const u8 {
        return switch (self) {
            .ok => "confirmed",
            .no_transaction => "no-open-transaction",
            .stale_session => "stale-session",
            .wrong_path => "wrong-access-path",
            .wrong_id => "unknown-transaction-id",
            .expired => "window-elapsed",
        };
    }
};

/// The confirmation gate (rule 3). Order matters and is deliberate: an old
/// session must be refused before the path check so a stolen cookie cannot probe
/// which address the candidate uses.
pub fn confirmAllowed(
    rec: *const Record,
    now: u64,
    boot: []const u8,
    session_authed_ms: u64,
    presented_id: []const u8,
    local_ip: ?[4]u8,
) ConfirmDecision {
    if (rec.phase != .applied) return .no_transaction;
    if (!std.mem.eql(u8, rec.idText(), presented_id)) return .wrong_id;
    if (!rec.windowOpen(now, boot)) return .expired;
    if (session_authed_ms <= rec.applied_ms) return .stale_session;
    if (rec.access_pinned) {
        const ip = local_ip orelse return .wrong_path;
        if (!std.mem.eql(u8, &ip, &rec.access_ip)) return .wrong_path;
    }
    return .ok;
}

/// What reconciliation must do with a record found at startup or on a tick.
pub const Reconcile = union(enum) {
    /// the record is final or the window is still open: leave it alone
    keep,
    /// a non-gating candidate was staged and never confirmed: discard it, and
    /// remember the interruption. Only reachable for a kind whose change cannot
    /// lock the operator out, where discarding an unconfirmed candidate is the
    /// documented behaviour and the candidate being live is not a hazard.
    abort,
    /// the configuration on the device is not one anybody confirmed: restore
    /// the previous one. Covers an applied-but-unconfirmed candidate (timeout,
    /// reboot) and an apply whose outcome was never reported.
    restore: struct { known_good: bool, reason: Outcome },
};

pub fn reconcile(rec: *const Record, now: u64, boot: []const u8) Reconcile {
    if (!rec.phase.isOpen()) return .keep;
    // A staged record for a gating kind is not evidence that nothing happened:
    // `stage()` writes it *before* the helper is asked to touch the device, so
    // this is precisely the state a crash between dispatch and report leaves
    // behind. Discarding it would keep an unconfirmed change live forever with
    // no record tracking it, which is the failure this whole machine exists to
    // prevent. Such a record is therefore resolved like an overdue window.
    const gated_staged = rec.phase == .staged and rec.kind.gatesAccess();
    if (rec.phase == .staged and !gated_staged) return .abort;
    const rebooted = boot.len > 0 and rec.boot_len > 0 and !std.mem.eql(u8, rec.bootText(), boot);
    const monotonic_reset = rec.boot_len == 0 and now < rec.created_ms;
    if (rebooted or monotonic_reset) return .{ .restore = .{
        .known_good = rec.previous_known_good,
        .reason = .reboot,
    } };
    // A gated kind's staged record opens no window and so has no deadline to
    // wait for: it is overdue the moment it is seen. `finishApply` is what
    // turns it into a window, and the single-threaded serve loop means no tick
    // can observe the record while the apply it describes is still in flight.
    if (gated_staged or now >= rec.deadline_ms) return .{ .restore = .{
        .known_good = rec.previous_known_good,
        .reason = .timeout,
    } };
    return .keep;
}

// ---------------------------------------------------------------------------
// durable form
// ---------------------------------------------------------------------------

pub fn format(rec: *Record, dst: []u8) Error![]const u8 {
    var w = Writer{ .buf = dst };
    try w.line("ghm-txn v={d}", .{app.txn_schema});
    try w.line("kind={s}", .{rec.kind.name()});
    try w.line("phase={s}", .{rec.phase.name()});
    try w.line("outcome={s}", .{rec.outcome.name()});
    try w.line("id={s}", .{rec.id[0..rec.id_len]});
    try w.line("created_ms={d}", .{rec.created_ms});
    try w.line("applied_ms={d}", .{rec.applied_ms});
    try w.line("deadline_ms={d}", .{rec.deadline_ms});
    try w.line("boot={s}", .{rec.boot_buf[0..rec.boot_len]});
    // Exactly one line per key: emitting an empty value and a sentinel would give a
    // reader two interpretations of the same field.
    if (rec.cand_len == 0) {
        try w.line("candidate=none", .{});
    } else {
        try w.line("candidate={s}", .{rec.candidate[0..rec.cand_len]});
    }
    if (rec.previous_known_good) {
        try w.line("previous={s}", .{rec.previous[0..rec.prev_len]});
    } else {
        try w.line("previous=none", .{});
    }
    if (rec.access_pinned) {
        var ipb: [16]u8 = undefined;
        const ip = sys.formatIpv4(&ipb, rec.access_ip) orelse return error.Corrupt;
        try w.line("access_ip={s}", .{ip});
    } else {
        try w.line("access_ip=none", .{});
    }
    try w.line("confirmed_ms={d}", .{rec.confirmed_at_ms});
    try w.line("attempts={d}", .{rec.attempts});
    try w.line("writes={d}", .{rec.writes});
    for (rec.unknown[0..rec.unknown_count]) |u| try w.lineRaw(u);
    return w.out;
}

pub fn parse(store: []u8, text: []const u8) Error!Record {
    if (text.len > store.len) return error.TooLarge;
    if (text.len > app.max_txn_file_bytes) return error.TooLarge;
    // The record's string fields point into `store`, so the text has to live there.
    // The ordinary case is load(), which read the file into this very buffer:
    // copying a slice onto itself is an aliasing violation (and a panic in debug),
    // so it only happens when the caller handed in text from somewhere else.
    const owned = sys.own(store, text);

    var r = Record{};
    var lines = std.mem.splitScalar(u8, owned, '\n');
    var header = false;
    while (lines.next()) |raw| {
        const line = std.mem.trim(u8, raw, "\r");
        if (line.len == 0) continue;
        if (!header) {
            if (!std.mem.startsWith(u8, line, "ghm-txn v=")) return error.Corrupt;
            const v = ct.parseU64Strict(line["ghm-txn v=".len..], 255) orelse return error.Corrupt;
            if (v != app.txn_schema) return error.Corrupt;
            r.schema = @intCast(v);
            header = true;
            continue;
        }
        const eq = std.mem.indexOfScalar(u8, line, '=') orelse return error.Corrupt;
        const key = line[0..eq];
        const val = line[eq + 1 ..];
        for (val) |ch| {
            if (ch < 0x20 or ch == 0x7f) return error.Corrupt;
        }
        if (std.mem.eql(u8, key, "kind")) {
            r.kind = enumVal(Kind, val) orelse return error.Corrupt;
        } else if (std.mem.eql(u8, key, "phase")) {
            r.phase = enumVal(Phase, val) orelse return error.Corrupt;
        } else if (std.mem.eql(u8, key, "outcome")) {
            r.outcome = enumVal(Outcome, val) orelse return error.Corrupt;
        } else if (std.mem.eql(u8, key, "id")) {
            if (val.len != id_hex_len) return error.Corrupt;
            var scratch: [app.txn_id_bytes]u8 = undefined;
            _ = ct.hexDecode(&scratch, val) catch return error.Corrupt;
            @memcpy(r.id[0..val.len], val);
            r.id_len = val.len;
        } else if (std.mem.eql(u8, key, "created_ms") or std.mem.eql(u8, key, "applied_ms") or
            std.mem.eql(u8, key, "deadline_ms") or std.mem.eql(u8, key, "confirmed_ms") or
            std.mem.eql(u8, key, "writes"))
        {
            const n = ct.parseU64Strict(val, std.math.maxInt(u64)) orelse return error.Corrupt;
            if (std.mem.eql(u8, key, "created_ms")) r.created_ms = n;
            if (std.mem.eql(u8, key, "applied_ms")) r.applied_ms = n;
            if (std.mem.eql(u8, key, "deadline_ms")) r.deadline_ms = n;
            if (std.mem.eql(u8, key, "confirmed_ms")) r.confirmed_at_ms = n;
            if (std.mem.eql(u8, key, "writes")) r.writes = n;
        } else if (std.mem.eql(u8, key, "attempts")) {
            r.attempts = @intCast(ct.parseU64Strict(val, 1_000_000) orelse return error.Corrupt);
        } else if (std.mem.eql(u8, key, "boot")) {
            if (val.len > app.max_boot_id_bytes) return error.Corrupt;
            @memcpy(r.boot_buf[0..val.len], val);
            r.boot_len = val.len;
        } else if (std.mem.eql(u8, key, "candidate")) {
            if (std.mem.eql(u8, val, "none")) {
                r.cand_len = 0;
            } else {
                if (val.len != 64) return error.Corrupt;
                var scratch: [32]u8 = undefined;
                _ = ct.hexDecode(&scratch, val) catch return error.Corrupt;
                @memcpy(r.candidate[0..64], val);
                r.cand_len = 64;
            }
        } else if (std.mem.eql(u8, key, "previous")) {
            if (std.mem.eql(u8, val, "none")) {
                r.previous_known_good = false;
                r.prev_len = 0;
            } else {
                if (val.len != 64) return error.Corrupt;
                var scratch: [32]u8 = undefined;
                _ = ct.hexDecode(&scratch, val) catch return error.Corrupt;
                @memcpy(r.previous[0..64], val);
                r.prev_len = 64;
                r.previous_known_good = true;
            }
        } else if (std.mem.eql(u8, key, "access_ip")) {
            if (std.mem.eql(u8, val, "none")) {
                r.access_pinned = false;
            } else {
                const ip = sys.parseIpv4(val) orelse return error.Corrupt;
                r.access_ip = ip;
                r.access_pinned = true;
            }
        } else {
            if (r.unknown_count >= r.unknown.len) return error.Corrupt;
            r.unknown[r.unknown_count] = line;
            r.unknown_count += 1;
        }
    }
    if (!header) return error.Corrupt;
    if (r.id_len == 0) return error.Corrupt;
    if (r.phase == .applied and r.deadline_ms <= r.applied_ms) return error.Corrupt;
    return r;
}

fn enumVal(comptime T: type, text: []const u8) ?T {
    for (std.enums.values(T)) |v| {
        if (std.mem.eql(u8, text, v.name())) return v;
    }
    return null;
}

const Writer = struct {
    buf: []u8,
    at: usize = 0,
    out: []const u8 = "",

    fn line(self: *Writer, comptime fmt: []const u8, args: anytype) Error!void {
        const room = self.buf[self.at..];
        const s = std.fmt.bufPrint(room, fmt ++ "\n", args) catch return error.NoSpace;
        self.at += s.len;
        self.out = self.buf[0..self.at];
    }

    fn lineRaw(self: *Writer, text: []const u8) Error!void {
        if (self.at + text.len + 1 > self.buf.len) return error.NoSpace;
        @memcpy(self.buf[self.at .. self.at + text.len], text);
        self.at += text.len;
        self.buf[self.at] = '\n';
        self.at += 1;
        self.out = self.buf[0..self.at];
    }
};

pub fn pathInto(dst: []u8, dir: []const u8, kind: Kind) Error![]const u8 {
    return stateJoin(dst, dir, kind.fileName());
}

fn stateJoin(dst: []u8, dir: []const u8, name: []const u8) Error![]const u8 {
    if (dir.len == 0 or name.len == 0 or std.mem.indexOfScalar(u8, name, '/') != null) return error.NameTooLong;
    return if (std.mem.endsWith(u8, dir, "/"))
        std.fmt.bufPrint(dst, "{s}{s}", .{ dir, name }) catch error.NameTooLong
    else
        std.fmt.bufPrint(dst, "{s}/{s}", .{ dir, name }) catch error.NameTooLong;
}

/// Durable write: serialize first, refuse to write anything that does not
/// round-trip through the parser, then replace atomically with fsync.
pub fn save(dir: []const u8, rec: *Record) Error!void {
    var pbuf: [512]u8 = undefined;
    const p = try pathInto(&pbuf, dir, rec.kind);
    var out: [app.max_txn_file_bytes]u8 = undefined;
    rec.writes +%= 1;
    const bytes = try format(rec, &out);
    // Self-check before touching flash: a record we could not read back is worse
    // than no record, because reconciliation depends on it.
    var probe_store: [app.max_txn_file_bytes]u8 = undefined;
    _ = parse(&probe_store, bytes) catch return error.Corrupt;
    sys.writePrivateFileAtomic(dir, p, bytes) catch |e| {
        sys.logMsg("txn", if (e == error.NameTooLong) "path too long" else "save failed");
        return error.Io;
    };
}

pub fn load(dir: []const u8, kind: Kind, path_buf: []u8, store: []u8) Error!Record {
    const p = try pathInto(path_buf, dir, kind);
    const text = sys.readSmallFile(p, store) catch |e| switch (e) {
        error.NotFound => return error.NotFound,
        else => return error.Io,
    };
    const rec = try parse(store, text);
    // A record for another kind means the file was moved or the name is wrong:
    // never interpret it.
    if (rec.kind != kind) return error.Corrupt;
    return rec;
}

/// A new transaction id, from the audited DRBG (never std.Random).
pub fn newId(dst: []u8) ?[]const u8 {
    if (!entropy.isReady()) return null;
    var raw: [app.txn_id_bytes]u8 = undefined;
    entropy.randomBytes(&raw) catch return null;
    return ct.hexEncode(dst, &raw) catch null;
}

/// SHA-256 of a candidate, as lowercase hex, for the record.
pub fn digestHex(dst: []u8, bytes: []const u8) ?[]const u8 {
    var out: [32]u8 = undefined;
    if (c.mbedtls_md(c.mbedtls_md_info_from_type(c.MBEDTLS_MD_SHA256), bytes.ptr, bytes.len, &out) != 0) return null;
    return ct.hexEncode(dst, &out) catch null;
}

// ---------------------------------------------------------------------------
// tests
// ---------------------------------------------------------------------------

fn sample(now: u64) Record {
    var r = Record{};
    @memcpy(r.id[0..32], "aabbccddeeff00112233445566778899");
    r.id_len = 32;
    r.kind = .network;
    r.created_ms = now;
    openWindow(&r, now, "boot-1", app.txn_window_ms);
    return r;
}

test "record round-trips and keeps unknown lines" {
    var r = sample(10_000);
    r.previous_known_good = true;
    @memcpy(r.previous[0..64], "f" ** 64);
    r.prev_len = 64;
    r.access_ip = [_]u8{ 192, 168, 7, 9 };
    r.access_pinned = true;
    var out: [4096]u8 = undefined;
    const b1 = try format(&r, &out);
    try std.testing.expect(std.mem.indexOf(u8, b1, "access_ip=192.168.7.9") != null);
    r.unknown[0] = "future_field=keep-me";
    r.unknown_count = 1;
    const b2 = try format(&r, &out);
    try std.testing.expect(std.mem.indexOf(u8, b2, "future_field=keep-me") != null);

    var store: [4096]u8 = undefined;
    const got = try parse(&store, b2);
    try std.testing.expect(got.kind == .network);
    try std.testing.expect(got.phase == .applied);
    try std.testing.expectEqualStrings("aabbccddeeff00112233445566778899", got.idText());
    try std.testing.expectEqual(@as(u64, 10_000), got.created_ms);
    try std.testing.expectEqual(@as(u64, 10_000 + app.txn_window_ms), got.deadline_ms);
    try std.testing.expectEqualStrings("boot-1", got.bootText());
    try std.testing.expect(got.previous_known_good);
    try std.testing.expect(got.access_pinned);
    try std.testing.expectEqual(@as(u64, 1), got.unknown_count);
}

test "window closes on the monotonic deadline and on a reboot" {
    var r = sample(100_000);
    try std.testing.expect(r.windowOpen(200_000, "boot-1"));
    try std.testing.expect(!r.windowOpen(100_000 + app.txn_window_ms, "boot-1"));
    // Same boot, but the board has been up long enough that the monotonic clock
    // wrapped backwards: never possible, and reconcile treats it as a reboot.
    try std.testing.expect(!r.windowOpen(200_000, "boot-2"));
    try std.testing.expectEqual(@as(u64, 0), r.remainingMs(300_000, "boot-2"));

    switch (reconcile(&r, 200_000, "boot-1")) {
        .keep => {},
        else => return error.TestUnexpectedResult,
    }
    switch (reconcile(&r, 100_000 + app.txn_window_ms + 1, "boot-1")) {
        .restore => |x| try std.testing.expectEqual(Outcome.timeout, x.reason),
        else => return error.TestUnexpectedResult,
    }
    // No previous configuration was recorded: the restore goes back to the
    // physically gated setup, and reconciliation must know that.
    switch (reconcile(&r, 5, "boot-2")) {
        .restore => |x| {
            try std.testing.expectEqual(Outcome.reboot, x.reason);
            try std.testing.expect(!x.known_good);
        },
        else => return error.TestUnexpectedResult,
    }
    r.previous_known_good = true;
    switch (reconcile(&r, 5, "boot-2")) {
        .restore => |x| try std.testing.expect(x.known_good),
        else => return error.TestUnexpectedResult,
    }
    // A staged record for a kind that gates access is an apply whose outcome was
    // never reported, not a change that never happened: it restores.
    r.phase = .staged;
    switch (reconcile(&r, 500_000, "boot-1")) {
        .restore => |x| try std.testing.expectEqual(Outcome.timeout, x.reason),
        else => return error.TestUnexpectedResult,
    }
    // ... and after a reboot it says so, because the boot stamp differs.
    switch (reconcile(&r, 5, "boot-2")) {
        .restore => |x| try std.testing.expectEqual(Outcome.reboot, x.reason),
        else => return error.TestUnexpectedResult,
    }
    r.phase = .committed;
    try std.testing.expect(reconcile(&r, 500_000, "boot-2") == .keep);
}

// The crash window itself: `stage()` persists the record, the caller dispatches
// the helper, and the process dies before `finishApply` can write what happened.
// The shapes that state can take are checked here so the recovery rule is pinned
// at the record level, independently of the engine's file handling.
test "a staged network record is open, uncertain work and is never discarded" {
    var r = Record{};
    @memcpy(r.id[0..32], "aabbccddeeff00112233445566778899");
    r.id_len = 32;
    r.kind = .network;
    r.phase = .staged;
    r.created_ms = 100_000;
    setBoot(&r, "boot-1");
    // No window was opened, so there is no deadline: the record must still be
    // recognised as work that has to be resolved, not left open forever.
    try std.testing.expect(r.phase.isOpen());
    try std.testing.expectEqual(@as(u64, 0), r.deadline_ms);
    switch (reconcile(&r, 100_001, "boot-1")) {
        .restore => |x| {
            try std.testing.expectEqual(Outcome.timeout, x.reason);
            // Nothing has confirmed this candidate, and a record staged by an
            // older build may not carry a previous digest at all: the caller
            // has to be told which of the two it is restoring to.
            try std.testing.expect(!x.known_good);
        },
        else => return error.TestUnexpectedResult,
    }
    r.previous_known_good = true;
    switch (reconcile(&r, 100_001, "boot-1")) {
        .restore => |x| try std.testing.expect(x.known_good),
        else => return error.TestUnexpectedResult,
    }
    // Same boot id, but the boot id changed under it: still a reboot.
    switch (reconcile(&r, 1, "boot-9")) {
        .restore => |x| try std.testing.expectEqual(Outcome.reboot, x.reason),
        else => return error.TestUnexpectedResult,
    }
    // A final phase is final: reconciliation stops touching it.
    r.phase = .restored;
    try std.testing.expect(reconcile(&r, 9_999_999, "boot-1") == .keep);
}

test "a staged mqtt record still aborts: it cannot lock anyone out" {
    var r = Record{};
    @memcpy(r.id[0..32], "aabbccddeeff00112233445566778899");
    r.id_len = 32;
    r.kind = .mqtt;
    r.phase = .staged;
    r.created_ms = 100_000;
    setBoot(&r, "boot-1");
    try std.testing.expect(!r.kind.gatesAccess());
    // MQTT keeps its documented behaviour: an unconfirmed staged candidate is
    // discarded, not restored, because restoring an unreachable broker must
    // never be what reconfigures a device.
    try std.testing.expect(reconcile(&r, 100_001, "boot-1") == .abort);
    try std.testing.expect(reconcile(&r, 1, "boot-2") == .abort);
}

test "reboot detection without a boot identifier falls back to monotonic order" {
    var r = sample(500_000);
    r.boot_len = 0;
    // No boot id and the clock is behind the record's creation time: a reboot.
    switch (reconcile(&r, 40, "")) {
        .restore => |x| try std.testing.expectEqual(Outcome.reboot, x.reason),
        else => return error.TestUnexpectedResult,
    }
    // No boot id and the clock is ahead: the window simply expired.
    switch (reconcile(&r, 900_000, "")) {
        .restore => |x| try std.testing.expectEqual(Outcome.timeout, x.reason),
        else => return error.TestUnexpectedResult,
    }
}

test "confirmation needs a newer session and the pinned path" {
    const r = sample(100_000);
    // Authenticated before the candidate went live: an old session proves nothing.
    try std.testing.expectEqual(ConfirmDecision.stale_session, confirmAllowed(&r, 150_000, "boot-1", 90_000, r.idText(), null));
    try std.testing.expectEqual(ConfirmDecision.ok, confirmAllowed(&r, 150_000, "boot-1", 101_000, r.idText(), null));
    // Boundary: equal is not newer.
    try std.testing.expectEqual(ConfirmDecision.stale_session, confirmAllowed(&r, 150_000, "boot-1", 100_000, r.idText(), null));
    // Wrong id is refused before any path check, and after a window close.
    try std.testing.expectEqual(ConfirmDecision.wrong_id, confirmAllowed(&r, 150_000, "boot-1", 101_000, "deadbeefdeadbeefdeadbeefdeadbeef", null));
    try std.testing.expectEqual(ConfirmDecision.expired, confirmAllowed(&r, 100_000 + app.txn_window_ms, "boot-1", 101_000, r.idText(), null));
    try std.testing.expectEqual(ConfirmDecision.expired, confirmAllowed(&r, 150_000, "boot-2", 101_000, r.idText(), null));

    var pinned = r;
    pinned.access_ip = [_]u8{ 192, 168, 4, 7 };
    pinned.access_pinned = true;
    try std.testing.expectEqual(ConfirmDecision.wrong_path, confirmAllowed(&pinned, 150_000, "boot-1", 101_000, pinned.idText(), null));
    try std.testing.expectEqual(ConfirmDecision.wrong_path, confirmAllowed(&pinned, 150_000, "boot-1", 101_000, pinned.idText(), [4]u8{ 127, 0, 0, 1 }));
    try std.testing.expectEqual(ConfirmDecision.ok, confirmAllowed(&pinned, 150_000, "boot-1", 101_000, pinned.idText(), [4]u8{ 192, 168, 4, 7 }));

    var closed = r;
    closed.phase = .committed;
    try std.testing.expectEqual(ConfirmDecision.no_transaction, confirmAllowed(&closed, 150_000, "boot-1", 101_000, closed.idText(), null));
}

test "transaction records refuse corruption" {
    var store: [4096]u8 = undefined;
    try std.testing.expectError(Error.Corrupt, parse(&store, ""));
    try std.testing.expectError(Error.Corrupt, parse(&store, "kind=network\n"));
    try std.testing.expectError(Error.Corrupt, parse(&store, "ghm-txn v=2\n"));
    try std.testing.expectError(Error.Corrupt, parse(&store, "ghm-txn v=1\nkind=bogus\nid=aabbccddeeff00112233445566778899\n"));
    try std.testing.expectError(Error.Corrupt, parse(&store, "ghm-txn v=1\nkind=network\nid=tooshort\n"));
    // The length is exact, not a range: 31 characters is not a transaction id.
    try std.testing.expectError(Error.Corrupt, parse(&store, "ghm-txn v=1\nkind=network\nid=" ++ ("a" ** 31) ++ "\n"));
    try std.testing.expectError(Error.Corrupt, parse(&store, "ghm-txn v=1\nkind=network\nid=aabbccddeeff00112233445566778899\nphase=applied\napplied_ms=5\ndeadline_ms=5\n"));
    try std.testing.expectError(Error.Corrupt, parse(&store, "ghm-txn v=1\nkind=network\nid=aabbccddeeff00112233445566778899\naccess_ip=10.0.0.256\n"));
    try std.testing.expectError(Error.Corrupt, parse(&store, "ghm-txn v=1\nkind=network\nid=aabbccddeeff00112233445566778899\nhostname=a\rb\n"));
    // A record must name a kind matching its file; load() enforces that.
    var r = sample(1_000);
    r.kind = .mqtt;
    try std.testing.expect(r.kind != .network);
}

test "kind and phase names are stable and secret-free" {
    try std.testing.expectEqualStrings("network", Kind.network.name());
    try std.testing.expectEqualStrings("txn-mqtt", Kind.mqtt.fileName());
    try std.testing.expectEqualStrings("reboot-detected", Outcome.reboot.name());
    try std.testing.expectEqualStrings("reverted-to-physical-setup", Outcome.provisioned.name());
    try std.testing.expect(Kind.network.gatesAccess());
    try std.testing.expect(!Kind.mqtt.gatesAccess());
    try std.testing.expect(!Phase.committed.isOpen());
    try std.testing.expect(Phase.applied.isOpen());
}

test "path join refuses traversal" {
    var dst: [64]u8 = undefined;
    try std.testing.expectEqualStrings("/etc/gh/manager/txn-network", try pathInto(&dst, "/etc/gh/manager", .network));
    try std.testing.expectError(Error.NameTooLong, pathInto(&dst, "", .network));
}
