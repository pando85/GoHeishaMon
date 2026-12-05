//! Update state machine: stage, verify, dispatch one transaction, observe what root publishes (R03).
//!
//! Design source: docs/v2-production-review.md R03 and R12, and docs/m4-ota.md. The whole flow, as
//! implemented here:
//!
//! ```text
//!   idle ──preflight──▶ staging ──bytes complete + digest──▶ staged
//!     staging ──manifest verified + policy ok──▶ pending ──operator approves──▶ trial
//!     trial ──root's own records prove a commit──▶ committed        (known-good record written)
//!     trial ──root's own records prove a restore──▶ restored
//!     trial ──root stops answering past its budget──▶ trial (stalled)
//!     trial ──root publishes recovery and won't restore──▶ failed (recovery required)
//! ```
//!
//! The order of the two irreversible-ish steps is the reason this file exists:
//!
//!   * the digest is checked BEFORE anything is dispatched, by re-reading the staged file
//!     rather than by trusting an incremental hash that a crash would invalidate;
//!   * the durable record is written BEFORE the dispatch step, so a process killed at
//!     any point either has a record saying what it was doing (reconciled at boot) or has
//!     changed nothing at all;
//!   * the transaction itself is one root-owned process that installs, restarts, probes and
//!     commits or restores, so a manager that dies in the middle leaves a transaction that
//!     is still deciding, not a half-activated device;
//!   * nothing here writes to the other firmware side and nothing reboots the device:
//!     the app is a file on the overlay, and the recovery for a bad file is the factory
//!     copy in the read-only squashfs.
//!
//! The manager does not decide whether a candidate is healthy. It reads what root published
//! about the transaction - the authoritative counter record, the live file, and the journal -
//! and closes its record when the evidence is provable (R12). A poll is not an operation: it
//! never restarts anything and never writes a state the owner has not published.
//!
//! Known-good is a separate durable record (`known-app`), because "what is proven to
//! work" must survive both the candidate and the manager's own restart. The security
//! counter lives there, and `manifest.Policy.known_counter` is read from it: that is what
//! makes replay and downgrade refusal persistent across reboots.
//!
//! Every transition is a pure function of (record, event) so the machine can be driven
//! from a test without a network, a socket or a root script. Privileged work goes out
//! through `Actor` (the helper's fixed-argv table), exactly as in src/config.zig.
//!
//! No memory is allocated anywhere in this file.

const std = @import("std");
const app = @import("app.zig");
const ct = @import("ct.zig");
const sys = @import("sys.zig");
const entropy = @import("entropy.zig");
const manifest = @import("manifest.zig");
const trust = @import("trust.zig");
const helper = @import("helper.zig");
const status = @import("status.zig");
const config = @import("config.zig");
const trial = @import("update_trial.zig");
const verify = @import("update_verify.zig");
const mb = @import("mbedtls.zig");
const https = @import("https.zig");

pub const Error = error{
    Io,
    Corrupt,
    NoSpace,
    Busy,
    Storage,
};

pub const hex_len = manifest.digest_hex_len;

/// The durable phase. `none` is the absence of a record, kept in the enum so a reader
/// has one vocabulary for "what is happening" and "nothing is happening".
pub const Phase = enum {
    none,
    /// bytes are arriving (upload chunks or download steps)
    staging,
    /// bytes complete, digest matches the manifest
    staged,
    /// manifest verified and policy accepted; waiting for the operator
    pending,
    /// R03: one durable root-owned transaction is in flight. Root installs the verified
    /// snapshot, restarts it, decides its own health and then commits or restores; the manager
    /// dispatched it and displays what root publishes. This one phase replaces the pair of
    /// manager-owned steps that used to live here, which is the point: there is no longer a
    /// moment where the device is running an unproven candidate that nobody owns.
    trial,
    /// candidate proven, known-good rewritten
    committed,
    /// factory app being put back
    restoring,
    /// factory app is live again
    restored,
    /// refused and cleaned up; the record is kept so the console can show why
    failed,

    pub fn name(self: Phase) []const u8 {
        return switch (self) {
            .none => "none",
            .staging => "staging",
            .staged => "staged",
            .pending => "pending",
            .trial => "trial",
            .committed => "committed",
            .restoring => "restoring",
            .restored => "restored",
            .failed => "failed",
        };
    }

    pub fn parse(text: []const u8) ?Phase {
        // R03 retired the two manager-owned activation phases. A record written by an older
        // version describes a transaction that, from here, is exactly one in-flight root-owned
        // trial, so both old spellings read as `trial`: the surviving record gets reconciled
        // against root's evidence instead of wedging the updater as unreadable.
        if (std.mem.eql(u8, text, "activating") or std.mem.eql(u8, text, "probation")) return .trial;
        for (std.enums.values(Phase)) |p| {
            if (std.mem.eql(u8, p.name(), text)) return p;
        }
        return null;
    }

    /// A phase that still expects something to happen.
    pub fn live(self: Phase) bool {
        return switch (self) {
            .staging, .staged, .pending, .trial, .restoring => true,
            else => false,
        };
    }

    /// A phase where the candidate may already be the live binary: losing the process
    /// here must trigger reconciliation, not just deletion of a temp file.
    pub fn activated(self: Phase) bool {
        return switch (self) {
            .trial, .committed, .restoring => true,
            else => false,
        };
    }
};

pub const Source = enum {
    /// fetched from the pinned GitHub release over HTTPS
    github,
    /// uploaded by the operator as a signed bundle (the path that needs no clock)
    upload,

    pub fn name(self: Source) []const u8 {
        return switch (self) {
            .github => "github",
            .upload => "upload",
        };
    }

    pub fn parse(text: []const u8) ?Source {
        for (std.enums.values(Source)) |s| {
            if (std.mem.eql(u8, s.name(), text)) return s;
        }
        return null;
    }
};

/// Why an update was refused or rolled back. Stable tokens: the API returns them, the UI
/// shows them, the tests assert on them, and none of them contains request data.
pub const Reason = enum {
    ok,
    busy,
    storage,
    stage_full,
    stage_sequence,
    stage_missing,
    digest_mismatch,
    size_mismatch,
    no_manifest,
    verify_failed,
    model_unknown,
    clock_unavailable,
    not_pending,
    already_active,
    helper_failed,
    activation_timeout,
    health_failed,
    reboot_during_probation,
    restore_failed,
    record_corrupt,
    factory_missing,
    download_failed,
    network_unverified,
    too_soon,
    bad_request,
    operator_requested,
    /// R03: root owns the transaction, so these are about the transaction as a whole rather than
    /// about a step the manager performed.
    trial_stalled,
    recovery_required,
    trial_unacknowledged,

    pub fn name(self: Reason) []const u8 {
        return switch (self) {
            .ok => "ok",
            .busy => "update-already-running",
            .storage => "insufficient-flash",
            .stage_full => "staging-full",
            .stage_sequence => "chunk-sequence",
            .stage_missing => "staging-missing",
            .digest_mismatch => "digest-mismatch",
            .size_mismatch => "size-mismatch",
            .no_manifest => "no-manifest",
            .verify_failed => "manifest-refused",
            .model_unknown => "model-unknown",
            .clock_unavailable => "clock-unavailable",
            .not_pending => "no-pending-update",
            .already_active => "already-live",
            .helper_failed => "helper-failed",
            .activation_timeout => "activation-timeout",
            .health_failed => "health-check-failed",
            .reboot_during_probation => "rebooted-during-probation",
            .restore_failed => "restore-failed",
            .record_corrupt => "record-corrupt",
            .factory_missing => "factory-app-missing",
            .download_failed => "download-failed",
            .network_unverified => "release-ca-missing",
            .too_soon => "check-too-soon",
            .bad_request => "bad-request",
            .operator_requested => "operator-requested",
            .trial_stalled => "trial-stalled",
            .recovery_required => "recovery-required",
            .trial_unacknowledged => "trial-unacknowledged",
        };
    }
};

/// Version and name fields: fixed storage so a parsed record can be held in the server's
/// static scratch without owning anything.
const Text = struct {
    buf: [64]u8 = [_]u8{0} ** 64,
    len: usize = 0,

    pub fn set(self: *Text, s: []const u8) bool {
        if (s.len > self.buf.len) return false;
        @memcpy(self.buf[0..s.len], s);
        self.len = s.len;
        return true;
    }

    fn value(self: *const Text) []const u8 {
        return self.buf[0..self.len];
    }
};

pub const Record = struct {
    schema: u32 = app.update_schema,
    phase: Phase = .none,
    source: Source = .upload,
    /// Release identity, copied from the verified manifest. Never re-read from a request
    /// after this point: activation refers to a staged file, not to a version string.
    version: Text = .{},
    counter: u64 = 0,
    /// lowercase hex sha256 of the artifact, as signed
    digest: [hex_len]u8 = [_]u8{0} ** hex_len,
    digest_len: usize = 0,
    size: u64 = 0,
    /// bytes accepted so far
    received: u64 = 0,
    /// stable id shown to the operator, same idea as the M3 transaction id
    id: [app.txn_id_bytes * 2]u8 = [_]u8{0} ** (app.txn_id_bytes * 2),
    id_len: usize = 0,
    created_ms: u64 = 0,
    staged_ms: u64 = 0,
    approved_ms: u64 = 0,
    activated_ms: u64 = 0,
    deadline_ms: u64 = 0,
    /// when the next probation sample is due: the machine is driven by server ticks, so the
    /// schedule has to survive a request that arrives late and a process that restarts.
    next_ms: u64 = 0,
    boot: Text = .{},
    /// root-transaction bookkeeping: how many times the manager asked root what the transaction
    /// had done, and the sequence number of the transaction record it last saw. `seq` only ever
    /// increases, so a reply the manager has already acted on cannot be mistaken for progress.
    samples: u32 = 0,
    trial_seq: u64 = 0,
    /// restoration retries the manager asked root for, bounded by `app.trial_restore_retries`
    attempts: u32 = 0,
    /// last refusal, for the console; `ok` when the record is progressing normally
    reason: Reason = .ok,
    writes: u64 = 0,
    unknown: [6][]const u8 = [_][]const u8{""} ** 6,
    unknown_count: usize = 0,

    pub fn digestSet(self: *Record, hex: []const u8) bool {
        if (hex.len != hex_len) return false;
        for (hex) |ch| {
            switch (ch) {
                '0'...'9', 'a'...'f' => {},
                else => return false,
            }
        }
        @memcpy(self.digest[0..], hex);
        self.digest_len = hex_len;
        return true;
    }

    pub fn idSet(self: *Record, hex: []const u8) bool {
        if (hex.len > self.id.len) return false;
        @memcpy(self.id[0..hex.len], hex);
        self.id_len = hex.len;
        return true;
    }

    pub fn digestText(self: *const Record) []const u8 {
        return self.digest[0..self.digest_len];
    }

    pub fn versionText(self: *const Record) []const u8 {
        return self.version.value();
    }

    pub fn idText(self: *const Record) []const u8 {
        return self.id[0..self.id_len];
    }

    pub fn bootText(self: *const Record) []const u8 {
        return self.boot.value();
    }

    /// Probation has a deadline; monotonic time alone cannot be trusted across a reboot,
    /// so the boot id has to agree as well (the same pair of checks M3 uses).
    pub fn probationOpen(self: *const Record, now: u64, boot: []const u8) bool {
        if (self.phase != .probation) return false;
        if (boot.len > 0 and self.boot.len > 0 and !std.mem.eql(u8, self.bootText(), boot)) return false;
        return now < self.deadline_ms;
    }
};

/// The proven release: what the device believes is known-good and the counter that
/// ordering is measured against. Separate from the update record so a candidate can be
/// thrown away without losing the evidence, and so a commit survives a crash between the
/// activation and the record cleanup.
pub const KnownGood = struct {
    schema: u32 = app.app_schema,
    version: Text = .{},
    counter: u64 = 0,
    digest: [hex_len]u8 = [_]u8{0} ** hex_len,
    digest_len: usize = 0,
    committed_ms: u64 = 0,
    boot: Text = .{},
    /// how many times the device had to restore the factory app after a failed candidate
    restores: u32 = 0,
    /// factory app: no update has ever been committed on this device
    factory: bool = false,

    pub fn digestSet(self: *KnownGood, hex: []const u8) bool {
        if (hex.len != hex_len) return false;
        for (hex) |ch| {
            switch (ch) {
                '0'...'9', 'a'...'f' => {},
                else => return false,
            }
        }
        @memcpy(self.digest[0..], hex);
        self.digest_len = hex_len;
        return true;
    }

    pub fn digestText(self: *const KnownGood) []const u8 {
        return self.digest[0..self.digest_len];
    }

    pub fn versionText(self: *const KnownGood) []const u8 {
        return self.version.value();
    }
};

// ---------------------------------------------------------------------------
// serialization: flat key=value, one line per key, total on unknown input
// ---------------------------------------------------------------------------

const Writer = struct {
    buf: []u8,
    at: usize = 0,
    out: []const u8 = "",

    fn line(self: *Writer, comptime fmt: []const u8, args: anytype) Error!void {
        const s = std.fmt.bufPrint(self.buf[self.at..], fmt ++ "\n", args) catch return error.NoSpace;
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

pub fn format(rec: *Record, dst: []u8) Error![]const u8 {
    var w = Writer{ .buf = dst };
    try w.line("ghm-upd v={d}", .{app.update_schema});
    try w.line("phase={s}", .{rec.phase.name()});
    try w.line("source={s}", .{rec.source.name()});
    try w.line("version={s}", .{rec.versionText()});
    try w.line("counter={d}", .{rec.counter});
    if (rec.digest_len == 0) {
        try w.line("digest=none", .{});
    } else {
        try w.line("digest={s}", .{rec.digestText()});
    }
    try w.line("size={d}", .{rec.size});
    try w.line("received={d}", .{rec.received});
    try w.line("id={s}", .{rec.idText()});
    try w.line("created_ms={d}", .{rec.created_ms});
    try w.line("staged_ms={d}", .{rec.staged_ms});
    try w.line("approved_ms={d}", .{rec.approved_ms});
    try w.line("activated_ms={d}", .{rec.activated_ms});
    try w.line("deadline_ms={d}", .{rec.deadline_ms});
    try w.line("next_ms={d}", .{rec.next_ms});
    try w.line("boot={s}", .{rec.bootText()});
    try w.line("samples={d}", .{rec.samples});
    try w.line("trial_seq={d}", .{rec.trial_seq});
    try w.line("attempts={d}", .{rec.attempts});
    try w.line("reason={s}", .{rec.reason.name()});
    try w.line("writes={d}", .{rec.writes});
    for (rec.unknown[0..rec.unknown_count]) |u| try w.lineRaw(u);
    return w.out;
}

/// The record's keys, in the order `format` writes them. Reflection over the enum keeps
/// the name table and the parse table from drifting, which is the one way a durable
/// format can silently lose a field.
const RKey = enum {
    phase,
    source,
    version,
    counter,
    digest,
    size,
    received,
    id,
    created_ms,
    staged_ms,
    approved_ms,
    activated_ms,
    deadline_ms,
    next_ms,
    boot,
    samples,
    trial_seq,
    attempts,
    reason,
    writes,

    fn text(k: RKey) []const u8 {
        return switch (k) {
            .phase => "phase",
            .source => "source",
            .version => "version",
            .counter => "counter",
            .digest => "digest",
            .size => "size",
            .received => "received",
            .id => "id",
            .created_ms => "created_ms",
            .staged_ms => "staged_ms",
            .approved_ms => "approved_ms",
            .activated_ms => "activated_ms",
            .deadline_ms => "deadline_ms",
            .next_ms => "next_ms",
            .boot => "boot",
            .samples => "samples",
            .trial_seq => "trial_seq",
            .attempts => "attempts",
            .reason => "reason",
            .writes => "writes",
        };
    }
};

fn rkeyOf(name: []const u8) ?RKey {
    // R03 renamed the probation counter. The value it carried (samples the manager had taken)
    // says nothing about a root-owned transaction, so an old record's number is read as a
    // transaction sequence the manager has already acted on rather than rejected as corrupt:
    // the phase, the digest and the deadline are what reconciliation actually trusts.
    if (std.mem.eql(u8, name, "healthy")) return .trial_seq;
    for (std.enums.values(RKey)) |k| {
        if (std.mem.eql(u8, k.text(), name)) return k;
    }
    return null;
}

/// A value that appears twice is a corrupt record, not a last-one-wins race: an attacker
/// who can append lines to this file must not be able to choose which of two phases the
/// device believes it is in.
pub fn parseRecord(store: []u8, text: []const u8) Error!Record {
    var rec = Record{};
    var seen = [_]bool{false} ** @typeInfo(RKey).@"enum".fields.len;
    const owned = sys.own(store, text);
    var lines = std.mem.splitScalar(u8, owned, '\n');
    var header = false;
    while (lines.next()) |raw| {
        const line = std.mem.trim(u8, raw, "\r");
        if (line.len == 0) continue;
        if (!header) {
            if (!std.mem.startsWith(u8, line, "ghm-upd v=")) return error.Corrupt;
            const v = ct.parseU64Strict(line["ghm-upd v=".len..], 255) orelse return error.Corrupt;
            // No forward compatibility: a record from a future schema may describe a
            // candidate this version cannot interpret.
            if (v != app.update_schema) return error.Corrupt;
            rec.schema = @intCast(v);
            header = true;
            continue;
        }
        const eq = std.mem.indexOfScalar(u8, line, '=') orelse return error.Corrupt;
        const key = line[0..eq];
        const val = line[eq + 1 ..];
        const k = rkeyOf(key) orelse {
            // Kept verbatim and re-emitted, as in src/txn.zig: dropping a key this
            // version does not use would rewrite a future version's record.
            if (rec.unknown_count >= rec.unknown.len) return error.Corrupt;
            rec.unknown[rec.unknown_count] = line;
            rec.unknown_count += 1;
            continue;
        };
        const i = @intFromEnum(k);
        if (seen[i]) return error.Corrupt;
        seen[i] = true;

        switch (k) {
            .phase => rec.phase = Phase.parse(val) orelse return error.Corrupt,
            .source => rec.source = Source.parse(val) orelse return error.Corrupt,
            .version => {
                if (!validReleaseToken(val, app.max_version_bytes)) return error.Corrupt;
                if (!rec.version.set(val)) return error.Corrupt;
            },
            .digest => {
                if (std.mem.eql(u8, val, "none")) continue;
                if (!validHexLower(val, hex_len)) return error.Corrupt;
                if (!rec.digestSet(val)) return error.Corrupt;
            },
            .id => {
                if (val.len == 0) continue;
                if (!validHexLower(val, rec.id.len)) return error.Corrupt;
                if (!rec.idSet(val)) return error.Corrupt;
            },
            .boot => {
                if (val.len > app.max_boot_id_bytes) return error.Corrupt;
                if (!rec.boot.set(val)) return error.Corrupt;
            },
            .reason => rec.reason = reasonFromName(val) orelse return error.Corrupt,
            .counter,
            .size,
            .received,
            .created_ms,
            .staged_ms,
            .approved_ms,
            .activated_ms,
            .deadline_ms,
            .next_ms,
            .writes,
            => {
                const n = ct.parseU64Strict(val, std.math.maxInt(u64)) orelse return error.Corrupt;
                switch (k) {
                    .counter => rec.counter = n,
                    .size => rec.size = n,
                    .received => rec.received = n,
                    .created_ms => rec.created_ms = n,
                    .staged_ms => rec.staged_ms = n,
                    .approved_ms => rec.approved_ms = n,
                    .activated_ms => rec.activated_ms = n,
                    .deadline_ms => rec.deadline_ms = n,
                    .next_ms => rec.next_ms = n,
                    else => rec.writes = n,
                }
            },
            .samples, .attempts => {
                const n = ct.parseU64Strict(val, std.math.maxInt(u32)) orelse return error.Corrupt;
                switch (k) {
                    .samples => rec.samples = @intCast(n),
                    else => rec.attempts = @intCast(n),
                }
            },
            .trial_seq => rec.trial_seq = ct.parseU64Strict(val, std.math.maxInt(u64)) orelse return error.Corrupt,
        }
    }
    if (!header) return error.Corrupt;
    // Self-contradictory records are corrupt, not interesting. These are the invariants
    // every writer here maintains, so a file that breaks them came from something else.
    if (rec.phase.activated() and rec.digest_len == 0 and rec.phase != .none) return error.Corrupt;
    if (rec.received > rec.size) return error.Corrupt;
    if (rec.size > app.max_artifact_bytes) return error.Corrupt;
    return rec;
}

fn validHexLower(s: []const u8, max: usize) bool {
    if (s.len == 0 or s.len > max or s.len % 2 != 0) return false;
    for (s) |ch| {
        const ok = switch (ch) {
            '0'...'9', 'a'...'f' => true,
            else => false,
        };
        if (!ok) return false;
    }
    return true;
}

/// Version/label tokens: the same alphabet the manifest uses, so a value that came out of
/// a verified manifest always round-trips through a record.
pub fn validReleaseToken(s: []const u8, max: usize) bool {
    if (s.len == 0 or s.len > max) return false;
    const first = switch (s[0]) {
        'a'...'z', 'A'...'Z', '0'...'9' => true,
        else => false,
    };
    if (!first) return false;
    for (s) |ch| {
        const ok = switch (ch) {
            'a'...'z', 'A'...'Z', '0'...'9', '-', '.', '_' => true,
            else => false,
        };
        if (!ok) return false;
    }
    return true;
}

fn reasonFromName(text: []const u8) ?Reason {
    for (std.enums.values(Reason)) |r| {
        if (std.mem.eql(u8, r.name(), text)) return r;
    }
    return null;
}

// ---------------------------------------------------------------------------
// known-good record
// ---------------------------------------------------------------------------

pub fn formatKnown(k: *const KnownGood, dst: []u8) Error![]const u8 {
    var w = Writer{ .buf = dst };
    try w.line("ghm-app v={d}", .{app.app_schema});
    // A device that has never committed an update has no version to name. Writing an empty
    // value would make the line mean two things, so it gets its own token, as in src/txn.zig.
    if (k.version.len == 0) {
        try w.line("version=none", .{});
    } else {
        try w.line("version={s}", .{k.versionText()});
    }
    try w.line("counter={d}", .{k.counter});
    if (k.digest_len == 0) {
        try w.line("digest=none", .{});
    } else {
        try w.line("digest={s}", .{k.digestText()});
    }
    try w.line("committed_ms={d}", .{k.committed_ms});
    try w.line("boot={s}", .{k.boot.value()});
    try w.line("restores={d}", .{k.restores});
    try w.line("factory={s}", .{if (k.factory) "yes" else "no"});
    return w.out;
}

/// The keys of `ghm-app`, used to reject a record that names one twice. A file an attacker
/// can append to must not get to choose which of two values the device believes.
const KKey = enum {
    version,
    counter,
    digest,
    committed_ms,
    boot,
    restores,
    factory,

    fn text(k: KKey) []const u8 {
        return switch (k) {
            .version => "version",
            .counter => "counter",
            .digest => "digest",
            .committed_ms => "committed_ms",
            .boot => "boot",
            .restores => "restores",
            .factory => "factory",
        };
    }
};

fn kkeyOf(name: []const u8) ?KKey {
    for (std.enums.values(KKey)) |k| {
        if (std.mem.eql(u8, k.text(), name)) return k;
    }
    return null;
}

pub fn parseKnown(store: []u8, text: []const u8) Error!KnownGood {
    var k = KnownGood{};
    const owned = sys.own(store, text);
    var lines = std.mem.splitScalar(u8, owned, '\n');
    var first = true;
    var seen_counter = false;
    var seen = [_]bool{false} ** @typeInfo(KKey).@"enum".fields.len;
    while (lines.next()) |raw| {
        const line = std.mem.trim(u8, raw, "\r");
        if (line.len == 0) continue;
        if (first) {
            first = false;
            if (!std.mem.startsWith(u8, line, "ghm-app v=")) return error.Corrupt;
            const v = ct.parseU64Strict(line["ghm-app v=".len..], 255) orelse return error.Corrupt;
            if (v != app.app_schema) return error.Corrupt;
            continue;
        }
        const eq = std.mem.indexOfScalar(u8, line, '=') orelse return error.Corrupt;
        const key = line[0..eq];
        const val = line[eq + 1 ..];
        const kk = kkeyOf(key) orelse return error.Corrupt; // an unknown key is a schema change
        const ki = @intFromEnum(kk);
        if (seen[ki]) return error.Corrupt;
        seen[ki] = true;
        if (std.mem.eql(u8, key, "version")) {
            if (std.mem.eql(u8, val, "none")) continue;
            if (!validReleaseToken(val, app.max_version_bytes)) return error.Corrupt;
            if (!k.version.set(val)) return error.Corrupt;
        } else if (std.mem.eql(u8, key, "counter")) {
            k.counter = ct.parseU64Strict(val, std.math.maxInt(u64)) orelse return error.Corrupt;
            seen_counter = true;
        } else if (std.mem.eql(u8, key, "digest")) {
            if (std.mem.eql(u8, val, "none")) continue;
            // Exact length, lowercase, even count: a short digest is a truncated file, not
            // a digest this device can compare against a manifest.
            if (!validHexLower(val, hex_len) or !k.digestSet(val)) return error.Corrupt;
        } else if (std.mem.eql(u8, key, "committed_ms") or std.mem.eql(u8, key, "restores")) {
            const n = ct.parseU64Strict(val, std.math.maxInt(u64)) orelse return error.Corrupt;
            if (std.mem.eql(u8, key, "committed_ms")) k.committed_ms = n else k.restores = @intCast(n);
        } else if (std.mem.eql(u8, key, "boot")) {
            if (val.len > app.max_boot_id_bytes) return error.Corrupt;
            if (!k.boot.set(val)) return error.Corrupt;
        } else if (std.mem.eql(u8, key, "factory")) {
            k.factory = std.mem.eql(u8, val, "yes");
        } else {
            return error.Corrupt; // an unknown key is a schema change, and refusing is the only honest answer
        }
    }
    if (first or !seen_counter) return error.Corrupt;
    return k;
}

// ---------------------------------------------------------------------------
// streaming digest
// ---------------------------------------------------------------------------

/// Bytes read per pass: 8 KiB is the largest single allocation this module makes, and it
/// is smaller than the socket buffers so the digest never dominates memory.
pub const digest_chunk_bytes = 8 * 1024;

/// SHA-256 of a file, streamed. Returns lowercase hex.
///
/// This is a re-read, deliberately: an incremental hash kept in memory across a chunked
/// upload would be invalidated by the process kill the tests are built around, and a
/// digest that cannot be recomputed from disk is not evidence. The cost is one pass over
/// the artifact, measured in docs/m4-ota.md §5.
pub fn fileDigest(path: []const u8, dst: *[hex_len]u8) bool {
    var raw: [32]u8 = undefined;
    if (!fileDigestRaw(path, &raw)) return false;
    _ = ct.hexEncode(dst[0..], &raw) catch return false;
    return true;
}

pub fn fileDigestRaw(path: []const u8, dst: *[32]u8) bool {
    const fd = sys.openRead(path) catch return false;
    defer _ = std.os.linux.close(fd);
    const info = mb.c.mbedtls_md_info_from_type(mb.c.MBEDTLS_MD_SHA256);
    if (info == null) return false;
    // init returns void; it cannot fail (it only zeroes the context).
    var ctx: mb.c.mbedtls_md_context_t = undefined;
    mb.c.mbedtls_md_init(&ctx);
    defer mb.c.mbedtls_md_free(&ctx);
    if (mb.c.mbedtls_md_setup(&ctx, info, 0) != 0) return false;
    if (mb.c.mbedtls_md_starts(&ctx) != 0) return false;
    var buf: [digest_chunk_bytes]u8 = undefined;
    var total: usize = 0;
    while (true) {
        const n = sys.readSome(fd, &buf) orelse return false;
        if (n == 0) break;
        if (mb.c.mbedtls_md_update(&ctx, &buf, n) != 0) return false;
        total += n;
        if (total > app.max_artifact_bytes) return false; // bounded even against a lying size
    }
    if (total == 0) return false;
    return mb.c.mbedtls_md_finish(&ctx, dst) == 0;
}

// ---------------------------------------------------------------------------
// preflight: the storage gate, measured before a byte is written
// ---------------------------------------------------------------------------

/// The inputs to the flash decision. `free` comes from statfs on the filesystem that will
/// hold the candidate, so the answer is the space the kernel says exists right now, not a
/// size compiled into the binary.
pub const Gate = struct {
    free_bytes: ?u64 = null,
    artifact_bytes: u64 = 0,
    /// A second copy of the live app is kept so a rollback needs no redownload. The device
    /// image documented in docs/m3-config-recovery.md has 244 KiB free and cannot afford
    /// even one copy, so this flag is what makes "insufficient flash" the honest answer
    /// there and not a guess.
    keep_previous: bool = true,
    reserve_bytes: u64 = app.update_flash_reserve_bytes,
    erase_block_bytes: u64 = app.default_erase_block_bytes,
    erase_blocks: u64 = app.update_erase_reserve_blocks,
    /// Operator/test cap: the largest candidate this device is allowed to stage,
    /// independent of current free space. `--stage-limit`, measured in the tests.
    stage_limit_bytes: ?u64 = null,

    pub fn required(self: Gate) u64 {
        var need: u64 = self.artifact_bytes;
        if (self.keep_previous) need +%= self.artifact_bytes;
        need +%= self.reserve_bytes;
        need +%= self.erase_blocks *% self.erase_block_bytes;
        // Records and the manifest are small but not zero, and rounding them up to one
        // erase block is the unit JFFS2 actually spends.
        need +%= self.erase_block_bytes;
        return need;
    }

    pub fn available(self: Gate) u64 {
        const free = self.free_bytes orelse return 0;
        return free;
    }

    pub fn allowed(self: Gate) struct { ok: bool, required: u64, available: u64 } {
        const need = self.required();
        if (self.artifact_bytes < app.min_artifact_bytes or self.artifact_bytes > app.max_artifact_bytes) {
            return .{ .ok = false, .required = need, .available = self.available() };
        }
        if (self.stage_limit_bytes) |cap| {
            if (self.artifact_bytes > cap) return .{ .ok = false, .required = need, .available = self.available() };
        }
        if (self.free_bytes == null) return .{ .ok = false, .required = need, .available = 0 };
        return .{ .ok = need <= self.available(), .required = need, .available = self.available() };
    }
};

/// Everything the machine must know before it will accept bytes. Deliberately a struct
/// rather than a chain of booleans: the reason for the refusal is what the console shows,
/// and a caller must not be able to forget one of these checks.
pub const Preflight = struct {
    ok: bool = false,
    reason: Reason = .busy,
    required_bytes: u64 = 0,
    available_bytes: u64 = 0,
};

pub const PreflightInput = struct {
    gate: Gate = .{},
    /// the manifest, already verified and accepted by policy
    has_manifest: bool = false,
    component_proven: bool = false,
    model_known: bool = false,
    /// a fetch over HTTPS needs a clock to validate the certificate chain; this board has
    /// no RTC, so the honest answer on the device is "use the upload path" (docs §4).
    clock_available: bool = false,
    wants_github: bool = false,
    busy_phase: Phase = .none,
};

pub fn preflight(in: *const PreflightInput) Preflight {
    var out = Preflight{};
    // Order: cheapest and most certain first, so the reason a user sees is the real
    // blocker rather than whichever check happened to be written first.
    if (in.busy_phase.live()) return .{ .reason = .busy };
    if (!in.has_manifest) return .{ .reason = .no_manifest };
    if (!in.component_proven) return .{ .reason = .verify_failed };
    if (!in.model_known) return .{ .reason = .model_unknown };
    if (in.wants_github and !in.clock_available) return .{ .reason = .clock_unavailable };
    const gate = in.gate.allowed();
    if (!gate.ok) return .{ .ok = false, .reason = .storage, .required_bytes = gate.required, .available_bytes = gate.available };
    out.ok = true;
    out.reason = .ok;
    out.required_bytes = gate.required;
    out.available_bytes = gate.available;
    return out;
}

// ---------------------------------------------------------------------------
// seams: privileged operations and local health
// ---------------------------------------------------------------------------

/// Runs one privileged helper operation. The server passes the runtime's helper call, the
/// tests pass a recorder — exactly the arrangement src/config.zig uses, so the machine can
/// be driven without a socket, a root script or a device.
pub const Actor = struct {
    ptr: *anyopaque,
    call: *const fn (ctx: *anyopaque, op: helper.Op) helper.CallResult,

    pub fn run(self: Actor, op: helper.Op) helper.CallResult {
        return self.call(self.ptr, op);
    }
};

/// Everything the machine can make happen. R03 leaves exactly one seam: ask root to run its own
/// transaction, ask root what happened, and put the factory application back. The machine no
/// longer reaches for a health signal of its own, because it is not the thing that owns the trial.
pub const Hooks = struct {
    actor: Actor,
};

/// Root's published transaction state, read as data and never as permission. The writer is a
/// root-owned file the manager cannot change (`update_trial.zig`), and every field this machine
/// acts on is checked against its own durable record before it means anything.
pub const RootState = union(enum) {
    /// no transaction has ever been recorded here
    absent,
    /// the file exists but this version cannot read it
    unreadable,
    /// a transaction root still owns
    running: trial.Entry,
    /// root committed a candidate, and this is the record it committed
    committed: trial.Entry,
    /// the factory application is live again
    restored: trial.Entry,
    /// root could not reach a proven state and says so
    recovery: trial.Entry,

    pub fn terminal(self: RootState) bool {
        return switch (self) {
            .committed, .restored, .recovery => true,
            else => false,
        };
    }
};

/// R12: there is no health sampler in this file any more. CPU jiffies were never evidence of
/// useful work: a healthy low-CPU collector that has no broker and no heat pump on the wire can
/// sit at a constant count, and a wedged one that spins a retry loop looks perfectly alive. The
/// authoritative criterion is the root-side progress sampler (update_progress.zig), which binds
/// kernel credentials, the supervisor's PID, the process start ticks, the executable inode of the
/// verified snapshot and this boot to event-loop steps that are actually advancing. It is the only
/// thing a commit can rest on, and it runs inside the root transaction that owns the candidate.
///
/// The supervisor's own restart-on-hang behaviour (procd respawning a dead or wedged collector) is
/// a different question, on a different timescale, and must stay independent of OTA probation: an
/// update that has to wait for a runtime watchdog to decide whether a release is good would be
/// borrowing a signal that exists to keep the service up.
pub const Scratch = struct {
    rec: [app.max_update_file_bytes]u8 = [_]u8{0} ** app.max_update_file_bytes,
    known: [app.max_update_file_bytes]u8 = [_]u8{0} ** app.max_update_file_bytes,
    fmt: [app.max_update_file_bytes]u8 = [_]u8{0} ** app.max_update_file_bytes,
    fmt2: [app.max_update_file_bytes]u8 = [_]u8{0} ** app.max_update_file_bytes,
    path: [512]u8 = [_]u8{0} ** 512,
    path2: [512]u8 = [_]u8{0} ** 512,
    path3: [512]u8 = [_]u8{0} ** 512,
    digest: [hex_len]u8 = [_]u8{0} ** hex_len,
    digest2: [hex_len]u8 = [_]u8{0} ** hex_len,
    report: [app.max_update_report_bytes]u8 = [_]u8{0} ** app.max_update_report_bytes,
    // Release fetch buffers: the published manifest and its signature, exactly as signed,
    // plus the URL pieces and whatever Mbed TLS needs for one bounded connection.
    man: [app.max_manifest_bytes]u8 = [_]u8{0} ** app.max_manifest_bytes,
    man_len: usize = 0,
    sig: [trust.sig_bytes]u8 = [_]u8{0} ** trust.sig_bytes,
    sig_len: usize = 0,
    url: [https.max_url_bytes]u8 = [_]u8{0} ** https.max_url_bytes,
    url2: [https.max_url_bytes]u8 = [_]u8{0} ** https.max_url_bytes,
    hsc: https.Scratch = .{},
};

// ---------------------------------------------------------------------------
// the machine
// ---------------------------------------------------------------------------

pub const Engine = struct {
    /// Where the durable records live (the manager's state directory).
    dir: []const u8,
    /// Where the candidate is staged. It must be the same filesystem as `live_path`, and
    /// the release script checks that again at activation time: the manager's word is not
    /// the only evidence.
    stage_dir: []const u8,
    /// What this device is, for manifest policy. None of it comes from a request or from the
    /// manifest: the target id is a build constant, the base version is a file the manager
    /// owns, the model is startup configuration or the board's own model file.
    target: []const u8 = app.target_id,
    model: []const u8 = "",
    channel: manifest.Channel = .stable,
    base_version: []const u8 = "none",
    manager_version: []const u8 = app.manager_version,
    /// HTTPS trust material for the download path. `ca_file` empty means the fetch cannot be
    /// verified, and the fetch is refused rather than run unverified.
    ca_file: []const u8 = "",
    resolves: []const https.Mapping = &.{},
    /// The port the release host is contacted on. `--release-port` sets it for tests; a device
    /// never changes it, and the URL this fetches from is still built from pinned constants.
    release_port: u16 = app.release_port,
    /// `--stage-limit`: the largest candidate this device may stage, independent of current
    /// free space. A test and recovery cap, never a request parameter.
    stage_limit_bytes: ?u64 = null,
    /// Whether this device can validate a certificate chain right now. There is no RTC on
    /// the board, so this is decided by the caller from the clock's actual state and not from
    /// a timer; a false here turns the GitHub path off and leaves the upload path.
    clock_ok: bool = false,
    /// statfs on the stage filesystem, measured by the caller before an attempt.
    free_bytes: ?u64 = null,
    /// The manifest reason behind a refusal, for the console. A static string from
    /// manifest.Reason, never request data.
    verify_detail: []const u8 = "",
    live_path: []const u8 = app.default_app_live_path,
    factory_path: []const u8 = app.default_app_factory_path,
    /// Whether the last `restore` call put the factory application back. Per call, never durable:
    /// it exists so an HTTP handler can answer for the request it is serving.
    restore_ran: bool = false,
    /// Where the release script writes its report. A field, not only the constant, so the
    /// tests observe the same code path against a file they own.
    report_path: []const u8 = app.update_report_path,
    /// Where root publishes the state of the OTA transaction it owns (R03). Root-owned and
    /// world-readable; the manager displays it and treats it as data, never as authority. A field
    /// so the same code path can be observed against a file a test owns.
    status_path: []const u8 = verify.status_path,
    /// Root's authoritative committed-counter record. A commit is accepted only when this names
    /// the same release the transaction state says it committed.
    counter_path: []const u8 = verify.counter_path,
    /// The app counter floor carried across a base switch (src/counter_floor.zig), read at
    /// startup. Policy refuses anything at or below the larger of this and the known counter.
    app_floor: u64 = 0,
    /// /proc/sys/kernel/random/boot_id, as in src/txn.zig: monotonic time alone restarts at
    /// zero, boot id alone says nothing about elapsed time.
    boot: []const u8 = "",
    hooks: Hooks,
    sc: *Scratch,
    /// When the last release check was armed. Rate limiting lives in RAM: it exists to stop a
    /// console that polls GitHub into hammering the endpoint, and a restart is a new operator
    /// decision rather than a continuation of that polling.
    last_check_ms: u64 = 0,
    /// The in-flight release fetch, if any. RAM only on purpose: what a download has achieved
    /// is a fact about the stage file, and a record of intent to fetch bytes from a network is
    /// not worth a durable write.
    dl: Download = .{},

    rec: Record = .{},
    known: KnownGood = .{ .factory = true },
    /// Set when the durable record on disk could not be read. The machine stays closed:
    /// overwriting a record this version cannot interpret would destroy the only evidence
    /// of what the device was doing, so `begin` refuses until an operator clears it.
    corrupt: bool = false,

    // -- paths ---------------------------------------------------------------

    fn txnPath(self: *Engine, dst: []u8) ?[]const u8 {
        return sys.joinInto(dst, self.dir, app.update_txn_file_name) catch null;
    }

    fn knownPath(self: *Engine, dst: []u8) ?[]const u8 {
        return sys.joinInto(dst, self.dir, app.known_app_file_name) catch null;
    }

    pub fn stagePath(self: *Engine, dst: []u8) ?[]const u8 {
        return sys.joinInto(dst, self.stage_dir, app.stage_app_file_name) catch null;
    }

    fn previousPath(self: *Engine, dst: []u8) ?[]const u8 {
        return sys.joinInto(dst, self.stage_dir, app.previous_app_file_name) catch null;
    }

    // -- durable state -------------------------------------------------------

    /// Reads both records. A corrupt update record is a refusal, not a reset: the file says
    /// something this version cannot prove, so the machine stays closed until an operator
    /// looks at it. A missing known-good record is the factory state, which is normal.
    /// The channel this device follows, as the token a manifest is compared against.
    pub fn channelName(self: *const Engine) []const u8 {
        return self.channel.name();
    }

    pub fn load(self: *Engine) Reason {
        if (self.txnPath(&self.sc.path)) |p| {
            const text = sys.readSmallFile(p, &self.sc.rec) catch null;
            if (text) |t| {
                self.rec = parseRecord(&self.sc.rec, t) catch {
                    self.corrupt = true;
                    self.rec = .{ .phase = .failed, .reason = .record_corrupt };
                    return .record_corrupt;
                };
            } else self.rec = .{};
        }
        if (self.knownPath(&self.sc.path2)) |p| {
            const text = sys.readSmallFile(p, &self.sc.known) catch null;
            if (text) |t| {
                self.known = parseKnown(&self.sc.known, t) catch .{ .factory = true };
            }
        }
        return .ok;
    }

    fn saveRec(self: *Engine) Error!void {
        const p = self.txnPath(&self.sc.path) orelse return error.NoSpace;
        // The counter is part of the record, so it is raised before the bytes are rendered:
        // the file on disk says how many writes it took to produce it, including this one.
        self.rec.writes += 1;
        const bytes = format(&self.rec, &self.sc.fmt) catch {
            self.rec.writes -= 1;
            return error.NoSpace;
        };
        sys.writePrivateFileAtomic(self.dir, p, bytes) catch {
            self.rec.writes -= 1;
            return error.Io;
        };
    }

    pub fn saveKnown(self: *Engine) Error!void {
        const p = self.knownPath(&self.sc.path2) orelse return error.NoSpace;
        const bytes = formatKnown(&self.known, &self.sc.fmt) catch return error.NoSpace;
        sys.writePrivateFileAtomic(self.dir, p, bytes) catch return error.Io;
    }

    fn dropRec(self: *Engine) void {
        if (self.txnPath(&self.sc.path)) |p| sys.remove(p);
    }

    fn dropStaged(self: *Engine) void {
        if (self.stagePath(&self.sc.path3)) |p| sys.remove(p);
        if (sys.joinInto(&self.sc.path3, self.stage_dir, app.stage_evidence_file_name)) |p| {
            sys.remove(p);
        } else |_| {}
    }

    fn saveEvidence(self: *Engine, bytes: []const u8, sig: [trust.sig_bytes]u8) !void {
        var envelope: [app.max_manifest_bytes + trust.sig_bytes]u8 = undefined;
        if (bytes.len == 0 or bytes.len > app.max_manifest_bytes) return error.NoSpace;
        @memcpy(envelope[0..trust.sig_bytes], &sig);
        @memcpy(envelope[trust.sig_bytes..][0..bytes.len], bytes);
        var path: [512]u8 = undefined;
        const p = try sys.joinInto(&path, self.stage_dir, app.stage_evidence_file_name);
        try sys.writePrivateFileAtomic(self.stage_dir, p, envelope[0 .. trust.sig_bytes + bytes.len]);
    }

    /// Every transition that matters is one durable write. `writes` in the record is how a
    /// test (and a reader) can see that: it counts the fsynced replacements this update did.
    /// Test-only window into the same durable write every real transition makes, so a test
    /// can create the crash states (a record that says `activating` with no live change)
    /// without a kill -9 and a scheduler.
    fn transitionIn(self: *Engine, phase: Phase, reason: Reason, now: u64) Reason {
        self.rec.approved_ms = now;
        self.transition(phase, reason) catch return .storage;
        return .ok;
    }

    fn transition(self: *Engine, phase: Phase, reason: Reason) Error!void {
        self.rec.phase = phase;
        self.rec.reason = reason;
        try self.saveRec();
    }

    // -- staging -------------------------------------------------------------

    /// Accept the verified manifest and start staging. Nothing is written to the stage file
    /// until the record exists, so a crash after this point has a record describing a
    /// partially received candidate — which is exactly the state `reconcile` handles.
    pub fn begin(self: *Engine, m: *const manifest.Manifest, source: Source, gate: Gate, now: u64) Reason {
        const input = PreflightInput{
            .gate = gate,
            .has_manifest = true,
            .component_proven = m.component == .app,
            .model_known = true,
            .clock_available = self.clock_ok,
            .wants_github = source == .github,
            .busy_phase = self.rec.phase,
        };
        if (self.corrupt) return .record_corrupt;
        const pre = preflight(&input);
        if (!pre.ok) return pre.reason;

        var rec = Record{};
        rec.phase = .staging;
        rec.source = source;
        rec.size = m.size;
        rec.counter = m.counter;
        if (!rec.version.set(m.version.text())) return .verify_failed;
        if (!rec.digestSet(m.digestText())) return .verify_failed;
        // Generated into its own buffer: copying a slice over the slice it points into is
        // undefined, and the id is the one field this code cannot reconstruct later.
        var id_hex: [app.txn_id_bytes * 2]u8 = undefined;
        const hex = newTxnIdHex(&id_hex);
        if (hex.len == 0) return .storage;
        if (!rec.idSet(hex)) return .storage;
        rec.created_ms = now;
        _ = rec.boot.set(self.boot);
        self.rec = rec;
        self.saveRec() catch {
            self.rec = .{};
            return .storage;
        };
        // The stage file starts empty: an old candidate left by a previous attempt must not
        // be the beginning of this one.
        self.dropStaged();
        return .ok;
    }

    fn newTxnIdHex(dst: []u8) []const u8 {
        var raw: [app.txn_id_bytes]u8 = undefined;
        entropy.randomBytes(&raw) catch {
            // No entropy is not a reason to refuse an update id — but inventing one from a
            // counter would make ids predictable. Refuse: begin() turns this into `storage`
            // and the console says so.
            return "";
        };
        defer ct.zeroBytes(&raw);
        return ct.hexEncode(dst, &raw) catch "";
    }

    /// One upload chunk or one downloaded range. `offset` must be exactly what the stage
    /// file holds, which is re-read from the filesystem rather than trusted from memory: a
    /// process that was killed and restarted continues an upload only where the bytes
    /// really are.
    pub fn acceptChunk(self: *Engine, offset: u64, bytes: []const u8) Reason {
        if (self.rec.phase != .staging) return .not_pending;
        if (bytes.len == 0 or bytes.len > app.upload_chunk_bytes) return .stage_sequence;
        const path = self.stagePath(&self.sc.path3) orelse return .stage_full;
        const have = sys.fileSize(path) orelse 0;
        if (have != offset) return .stage_sequence;
        if (offset +% bytes.len > self.rec.size) return .stage_full;
        const fd = sys.openAppendPrivate(path) catch return .stage_full;
        defer _ = std.os.linux.close(fd);
        sys.writeAll(fd, bytes) catch return .stage_full;
        self.rec.received = offset + bytes.len;
        return .ok;
    }

    /// The staged bytes are complete. Size, then digest, then the counter — each one judged
    /// against the durable RECORD, never against a manifest supplied with this call: the
    /// record was written from a verified manifest, and letting a later request restate the
    /// promise would give it a second chance to lie.
    pub fn completeStaging(self: *Engine, now: u64) Reason {
        if (self.rec.phase != .staging and self.rec.phase != .staged) return .not_pending;
        if (self.rec.digest_len == 0 or self.rec.size == 0) return .no_manifest;
        const path = self.stagePath(&self.sc.path3) orelse return .stage_missing;
        const have = sys.fileSize(path) orelse return .stage_missing;
        if (have != self.rec.size) return .size_mismatch;
        if (!fileDigest(path, &self.sc.digest)) return .digest_mismatch;
        if (!std.mem.eql(u8, self.sc.digest[0..], self.rec.digestText())) {
            // The size is exactly what was promised and the bytes are not what was signed: no
            // further chunk can repair this, and a candidate that can never become approvable
            // must not sit on the flash or in the operator's way. Terminal, and cleaned up.
            self.transition(.failed, .digest_mismatch) catch {};
            self.dropStaged();
            return .digest_mismatch;
        }
        if (self.rec.counter <= self.known.counter) {
            // Authentic, in policy for this device, and already superseded: no further bytes
            // or clicks can make this approvable, so it is finished rather than kept.
            self.transition(.failed, .verify_failed) catch {};
            self.dropStaged();
            return .verify_failed;
        }
        self.rec.staged_ms = now;
        self.transition(.pending, .ok) catch return .storage;
        return .ok;
    }

    /// Discard a pending candidate: the operator said no, or a newer release superseded it.
    /// Nothing was activated, so no rollback is involved and the known-good record is
    /// untouched.
    pub fn discard(self: *Engine) void {
        self.corrupt = false;
        self.dropStaged();
        if (self.previousPath(&self.sc.path2)) |p| sys.remove(p);
        self.dropRec();
        self.rec = .{};
    }

    // -- the root-owned transaction ------------------------------------------

    /// The one step that changes what runs, and the only one: it dispatches a single durable
    /// root-owned transaction (install the verified snapshot, restart it, prove it, then commit or
    /// restore it) and returns. Manual by design: no tick, no timer and no network response reaches
    /// it.
    ///
    /// R03 removed the split version of this, which was a conversation — activate, then restart,
    /// then sample CPU time by the manager's own clock, then commit — where every request was a
    /// place the transaction could lose its owner. A reply lost here no longer means a decision
    /// lost: root holds the device until it has published an answer.
    ///
    /// Recheck staging for corruption since `completeStaging`. This is not a trust boundary: the
    /// manager controls both the record and the staged file, and root independently verifies the
    /// signature, the compatibility policy, the counter, the size, the digest and the free space
    /// before it installs anything.
    pub fn approve(self: *Engine, now: u64) Reason {
        if (self.rec.phase == .trial) return .already_active;
        if (self.rec.phase != .pending) return .not_pending;
        const path = self.stagePath(&self.sc.path3) orelse return .stage_missing;
        const have = sys.fileSize(path) orelse return .stage_missing;
        if (have != self.rec.size) return .size_mismatch;
        if (!fileDigest(path, &self.sc.digest)) return .digest_mismatch;
        if (!std.mem.eql(u8, self.sc.digest[0..], self.rec.digestText())) return .digest_mismatch;

        self.rec.approved_ms = now;
        self.rec.activated_ms = now;
        // The manager's observation budget outlasts root's own transaction budget on purpose: it
        // exists to notice that root stopped answering, not to declare a working transaction dead.
        self.rec.deadline_ms = now +% app.trial_budget_ms;
        self.rec.next_ms = now +% app.probe_interval_ms;
        self.rec.samples = 0;
        self.rec.trial_seq = 0;
        self.rec.attempts = 0;
        _ = self.rec.boot.set(self.boot);
        // Durable before the act. A record that says a trial was owed, on a device that received
        // none, is a state reconcile() closes by asking root. The reverse — a device running a
        // candidate the record does not mention — is the one this order cannot produce.
        self.transition(.trial, .ok) catch return .storage;
        switch (self.hooks.actor.run(.update_trial)) {
            .ok => {},
            .denied, .failed => return self.dispatchRefused(.helper_failed),
        }
        // The script reports what it did, in the shared allowlisted shape. A missing or malformed
        // report is not evidence that a root script worked.
        const report = self.trialReport() orelse return self.dispatchRefused(.helper_failed);
        if (report.accepted) return .ok;
        // A clean refusal (root said no, and root's own journal proves nothing started) returns the
        // update to `pending`: the candidate is still staged and the operator can fix the cause and
        // try again. Anything uncertain keeps the `.trial` record and keeps being polled.
        return self.dispatchRefused(report.reason);
    }

    /// The dispatch did not come back as accepted. The answer is not "it failed": the reply and the
    /// device are two different sources, and when they disagree the device wins.
    fn dispatchRefused(self: *Engine, cause: Reason) Reason {
        switch (self.readRootState()) {
            // Root is running one, or finished one, whatever the reply said. Stay in `.trial` and
            // let the tick find out the rest; going back to `.pending` would have the manager
            // offering to dispatch a second transaction over a device root already owns.
            .running, .committed, .restored => return .ok,
            .recovery => {
                self.transition(.failed, .recovery_required) catch return .storage;
                return .recovery_required;
            },
            .absent, .unreadable => {},
        }
        if (self.liveIsCandidate()) {
            // A candidate is live with no transaction behind it: nobody owns this device. Put the
            // fallback back rather than leave an unproven binary running with a record that says
            // nothing is happening.
            return self.restore(cause, self.rec.approved_ms);
        }
        // Nothing changed and nothing is owed. Back to pending, with the reason, so the operator
        // sees why and can retry the same verified candidate.
        self.transition(.pending, cause) catch return .storage;
        return cause;
    }

    /// What root's own transaction report says about the dispatch it just accepted or refused. Only
    /// the allowlisted detail token is read; a report this version cannot parse is treated as no
    /// report, which is the same answer as silence.
    const TrialReport = struct {
        accepted: bool = false,
        reason: Reason = .helper_failed,
    };

    fn trialReport(self: *Engine) ?TrialReport {
        if (!self.reportSays("update-trial")) {
            // Either it refused, or it never spoke. The detail token tells them apart, and the
            // refusal vocabulary is a fixed list: `busy` is another transaction owning the device,
            // everything else is a refusal of this one.
            const detail = self.reportDetail("update-trial") orelse return null;
            const why: Reason = if (std.mem.eql(u8, detail, "busy")) .busy else .helper_failed;
            return .{ .accepted = false, .reason = why };
        }
        return .{ .accepted = true, .reason = .ok };
    }

    fn reportSays(self: *Engine, op: []const u8) bool {
        const r = self.readReport(op) orelse return false;
        return r.result == .ok;
    }

    fn reportDetail(self: *Engine, op: []const u8) ?[]const u8 {
        const r = self.readReport(op) orelse return null;
        return r.detail;
    }

    fn readReport(self: *Engine, op: []const u8) ?config.Report {
        const text = sys.readSmallFile(self.report_path, &self.sc.report) catch return null;
        // The report is read from a file the script rewrote, so the parse buffer must not be the
        // same one that still holds its text.
        var store: [app.max_update_report_bytes]u8 = undefined;
        const copy = if (text.len <= store.len) text else text[0..0];
        @memcpy(store[0..copy.len], copy);
        const r = config.parseReport(&store, store[0..copy.len]) orelse return null;
        if (!std.mem.eql(u8, r.op, op)) return null;
        return r;
    }

    /// Whether the live application is currently the staged candidate. Boot reconciliation
    /// asks this before deciding what the durable record means, and so does the console.
    pub fn liveIsCandidate(self: *Engine) bool {
        if (!fileDigest(self.live_path, &self.sc.digest2)) return false;
        return std.mem.eql(u8, self.sc.digest2[0..], self.rec.digestText());
    }

    fn liveIsFactory(self: *Engine) bool {
        if (!fileDigest(self.factory_path, &self.sc.digest2)) return false;
        if (self.rec.digest_len != 0 and std.mem.eql(u8, self.sc.digest2[0..], self.rec.digestText())) return false;
        return true;
    }

    // -- observing the transaction -------------------------------------------

    /// The device is in a state root cannot prove and will not leave on its own. Only root can put
    /// the fallback back, so the manager asks - a bounded number of times, because an operator's
    /// console that polls forever must not be able to spawn unlimited privileged work - and when the
    /// asking is used up it stops claiming anything happened and says recovery is required.
    fn askRootToRestore(self: *Engine) Reason {
        if (self.rec.attempts < app.trial_restore_retries) {
            self.rec.attempts += 1;
            _ = self.hooks.actor.run(.update_restore);
            return .ok;
        }
        self.transition(.failed, .recovery_required) catch return .storage;
        return .recovery_required;
    }

    /// Drive one observation step. Called from the server's tick, never from a request: the
    /// deadline and the retry schedule need the same clock the machine is running on, and a
    /// request that arrives late must not change the outcome.
    ///
    /// The manager does not decide whether the candidate is healthy. It asks root what the
    /// transaction did, and it believes that answer only when root's evidence names the exact
    /// candidate this record describes.
    pub fn tick(self: *Engine, now: u64) Reason {
        if (self.rec.phase != .trial) return .ok;
        if (now < self.rec.next_ms) return .ok;
        self.rec.samples += 1;
        self.rec.next_ms = now +% app.probe_interval_ms;
        const state = self.readRootState();
        switch (state) {
            .running => |e| {
                // `seq` increases, so seeing a larger one is proof the answer is new; seeing the
                // same one twice is not progress and must not restart any timer.
                if (e.seq > self.rec.trial_seq) self.rec.trial_seq = e.seq;
                if (now < self.rec.deadline_ms) return .ok;
                // Past the budget root was given, the transaction has stopped answering. That is not
                // a commit and not a rollback: the owner may be gone with the candidate installed and
                // running. Record the stall once - the one phase that keeps a second update from
                // being staged onto a device somebody may still own - then ask root to put the
                // fallback back, and say so out loud when the asking is used up.
                if (self.rec.reason != .trial_stalled) {
                    self.transition(.trial, .trial_stalled) catch return .storage;
                    return .trial_stalled;
                }
                return self.askRootToRestore();
            },
            .committed => |e| return self.settleCommitted(e, now),
            .restored => |e| {
                if (e.seq > self.rec.trial_seq) self.rec.trial_seq = e.seq;
                self.rec.reason = if (e.reason == .none) .health_failed else switch (e.reason) {
                    .unhealthy => .health_failed,
                    .restart_failed => .helper_failed,
                    .restore_failed => .restore_failed,
                    .no_space => .storage,
                    .interrupted => .reboot_during_probation,
                    .stalled => .trial_stalled,
                    else => .health_failed,
                };
                self.known.restores += 1;
                _ = self.known.boot.set(self.boot);
                self.saveKnown() catch {};
                self.transition(.restored, self.rec.reason) catch return .storage;
                self.dropStaged();
                if (self.previousPath(&self.sc.path2)) |p| sys.remove(p);
                // `restore_ran` stays false: it answers "did the request you are serving now roll
                // the device back?", and this request only read what root had already done. Root ran
                // the transaction; the manager is a witness. Reporting it as this request's work
                // would let a status poll claim credit for a rollback it never asked for.
                return self.rec.reason;
            },
            .recovery => |e| {
                if (e.seq > self.rec.trial_seq) self.rec.trial_seq = e.seq;
                return self.askRootToRestore();
            },
            .absent, .unreadable => {
                if (now < self.rec.deadline_ms) return .ok;
                // No answer at all, forever, is not a commit. The device may be running a
                // candidate nobody proved, which is exactly the state recovery exists for.
                self.transition(.failed, .recovery_required) catch return .storage;
                return .recovery_required;
            },
        }
    }

    /// Root says the candidate is committed. The manager accepts that only on evidence it can
    /// check itself: the published transaction state, the authoritative counter record, and this
    /// record's own digest and counter all naming the same release.
    fn settleCommitted(self: *Engine, e: trial.Entry, now: u64) Reason {
        if (e.seq > self.rec.trial_seq) self.rec.trial_seq = e.seq;
        if (e.counter != self.rec.counter or e.digest_len != self.rec.digest_len or
            !std.mem.eql(u8, e.digestText(), self.rec.digestText()))
        {
            // Root committed something else. This record's release is not what is running, so
            // nothing here may be written as known-good.
            self.transition(.failed, .recovery_required) catch return .storage;
            return .recovery_required;
        }
        // The counter record is the authority (docs/m4-ota.md): a transaction state that claims a
        // commit root did not durably record is refused.
        if (!self.rootCounterMatches()) {
            if (now < self.rec.deadline_ms) return .ok;
            self.transition(.failed, .recovery_required) catch return .storage;
            return .recovery_required;
        }
        const restores = self.known.restores;
        self.known = .{};
        self.known.restores = restores;
        if (!self.known.version.set(self.rec.versionText())) return .storage;
        self.known.counter = self.rec.counter;
        if (self.rec.digest_len != 0 and !self.known.digestSet(self.rec.digestText())) return .storage;
        self.known.committed_ms = now;
        _ = self.known.boot.set(self.boot);
        self.known.factory = false;
        self.saveKnown() catch {
            self.transition(.failed, .recovery_required) catch {};
            return .storage;
        };
        self.dropStaged();
        if (self.previousPath(&self.sc.path2)) |p| sys.remove(p);
        self.dropRec();
        // Kept in memory for the console until the next load; nothing depends on the file.
        self.rec.phase = .committed;
        self.rec.reason = .ok;
        return .ok;
    }

    /// Reads root's authoritative counter and checks it names this candidate.
    fn rootCounterMatches(self: *Engine) bool {
        var buf: [512]u8 = undefined;
        const text = sys.readSmallFile(self.counter_path, &buf) catch return false;
        const rec = verify.parseRecord(text) catch return false;
        if (rec.counter != self.rec.counter or rec.size != self.rec.size) return false;
        return std.mem.eql(u8, rec.digestText(), self.rec.digestText());
    }

    /// Asks root to re-derive and republish its transaction state, then reads what it published.
    ///
    /// The helper call is what makes this an answer rather than a memory: a published file the
    /// manager happens to be able to read is display data, and root re-deriving from its own
    /// durable records is evidence. To keep that from costing a privileged process per interval,
    /// the file is read first and root is only asked when the file has not already settled.
    fn readRootState(self: *Engine) RootState {
        if (self.readPublished(false)) |st| {
            switch (st) {
                .running, .absent => {},
                else => return self.refreshRootState(),
            }
            return st;
        }
        return self.refreshRootState();
    }

    fn refreshRootState(self: *Engine) RootState {
        // Only a settled answer is re-derived by root; a running one is already known from the
        // mirror, and asking root to hash the live binary twice a second buys nothing.
        if (self.hooks.actor.run(.update_status) != .ok) return self.readPublished(true) orelse .unreadable;
        return self.readPublished(true) orelse .unreadable;
    }

    /// The published transaction state, read as data. `refresh` means root was just asked to write
    /// it, so an unreadable file is a real answer rather than a stale one.
    fn readPublished(self: *Engine, refresh: bool) ?RootState {
        _ = refresh;
        var buf: [1024]u8 = undefined;
        const text = sys.readSmallFile(self.status_path, &buf) catch return if (sys.fileSize(self.status_path) == null) .absent else .unreadable;
        const e = trial.parseEntry(text) catch return .unreadable;
        // A state published for a different boot is not this boot's answer: monotonic time
        // restarts, and a transaction that "ran" three days ago in clock terms may have died here.
        if (e.boot_len > 0 and self.boot.len > 0 and !std.mem.eql(u8, e.bootText(), self.boot)) return .unreadable;
        return switch (e.state) {
            .running => .{ .running = e },
            .committed => .{ .committed = e },
            .restored => .{ .restored = e },
            .recovery => .{ .recovery = e },
        };
    }

    /// Put the factory app back, as one root-owned operation. The known-good record is
    /// deliberately not rewritten, and the consequence differs by how the device got here:
    ///
    ///  - a candidate that was committed and is then rolled back: the counter already names it, so
    ///    the same release is refused as a replay and cannot come back on its own;
    ///  - a candidate that failed before committing: the counter still names the release before it,
    ///    so an operator may offer the same build again (a wedged service, not a bad binary) while
    ///    nothing automatic does so silently.
    ///
    /// R03: the restore and the restart that follows it are one operation on the root side. They
    /// used to be two helper calls, which meant a manager that died in between left factory bytes
    /// on disk under a collector still running the candidate in memory — a rollback that rolled
    /// nothing back. No partition write, no reboot.
    pub fn restore(self: *Engine, reason: Reason, now: u64) Reason {
        // A rollback needs something to roll back to. If the factory copy is gone the device
        // cannot promise a way at all, and writing `restoring` first would leave a durable record
        // claiming an operation that was never possible. Refuse before anything is written.
        self.restore_ran = false;
        const factory_bytes = sys.fileSize(self.factory_path) orelse 0;
        if (factory_bytes == 0) return .factory_missing;
        // R03: a transaction that is running owns the device, and a rollback does not cut in front
        // of it. Asking root to re-derive its answer (rather than reading the last mirror) is what
        // makes this safe: a stale "running" would refuse a legitimate rollback, and root is the one
        // that knows whether the process behind that record is still there.
        if (self.refreshRootState() == .running) return .busy;
        self.rec.reason = reason;
        self.transition(.restoring, reason) catch return .storage;
        switch (self.hooks.actor.run(.update_restore)) {
            .ok => {},
            .denied, .failed => {
                self.transition(.failed, .restore_failed) catch {};
                return .restore_failed;
            },
        }
        if (!self.reportSays("update-restore")) {
            self.transition(.failed, .restore_failed) catch {};
            return .restore_failed;
        }
        if (!self.liveIsFactory()) {
            // The live file is neither the candidate nor the factory app: the device is in a
            // state no record describes, so say so and stop rather than retrying blindly.
            self.transition(.failed, .factory_missing) catch {};
            return .factory_missing;
        }
        self.known.restores += 1;
        _ = self.known.boot.set(self.boot);
        self.saveKnown() catch {};
        self.rec.activated_ms = now;
        self.transition(.restored, reason) catch return .storage;
        self.dropStaged();
        if (self.previousPath(&self.sc.path2)) |p| sys.remove(p);
        // The bytes are back and root restarted the application for it. Recorded separately from
        // the record because the record is history: a device that rolled back once and is then
        // asked to roll back again with no factory copy holds a `restored` record from the first
        // one, and a handler that reads that as this request's answer reports success for an
        // operation the device refused to perform.
        self.restore_ran = true;
        return reason;
    }
    /// A `restored` record is history, not state: it is kept only long enough to be seen.
    /// Called when an update is started while a previous one ended in a rollback.
    pub fn clearHistory(self: *Engine) void {
        if (self.rec.phase == .restored or self.rec.phase == .failed or self.rec.phase == .committed) {
            self.dropRec();
            self.rec = .{};
        }
    }
};

// ---------------------------------------------------------------------------
// reconciliation: what a boot means for each phase
// ---------------------------------------------------------------------------

pub const Reconcile = union(enum) {
    /// nothing to do
    idle,
    /// a staged candidate was thrown away; the device never changed
    discarded: Reason,
    /// the pending candidate survived the restart and can still be approved
    pending,
    /// R03: root still owns the transaction that was running when this process stopped, so
    /// observation resumes in this boot rather than being re-decided here.
    continuing,
    /// the record said a transaction was owed and root says nothing ran: nothing to roll back
    aborted: Reason,
    /// R03: root answered for a transaction that outlived the manager's restart, and the record was
    /// closed according to that answer. The token is what root reported.
    settled: Reason,
    /// the record says the candidate may be live and the filesystem says it is not: a
    /// restore has to run before anything else is possible
    needs_restore: Reason,
    /// the update record could not be read, so the machine stays closed
    corrupt,
};

/// Reconcile after a restart of the manager (or of the device). The rule is the same one
/// M3 uses, and for the same reason: the durable record says what was intended, the
/// filesystem says what happened, and where they disagree the filesystem wins — because the
/// record is a promise and the live binary is the thing running.
pub fn reconcile(e: *Engine, now: u64, live_matches_candidate: bool) Reconcile {
    switch (e.rec.phase) {
        .none => return .idle,
        .committed => {
            // known-good was already written; clean up and forget.
            e.dropRec();
            e.dropStaged();
            e.rec = .{};
            return .{ .discarded = .ok };
        },
        .staging, .staged => {
            e.discard();
            return .{ .discarded = .busy };
        },
        .pending => {
            // Bytes survive on the overlay, so the operator's decision survives too — as
            // long as the file is still the one that was hashed.
            const path = e.stagePath(&e.sc.path3) orelse {
                e.discard();
                return .{ .discarded = .stage_missing };
            };
            const have = sys.fileSize(path) orelse {
                e.discard();
                return .{ .discarded = .stage_missing };
            };
            if (have != e.rec.size) {
                e.discard();
                return .{ .discarded = .size_mismatch };
            }
            if (!fileDigest(path, &e.sc.digest) or !std.mem.eql(u8, e.sc.digest[0..], e.rec.digestText())) {
                e.discard();
                return .{ .discarded = .digest_mismatch };
            }
            return .pending;
        },
        .trial, .restoring => return reconcileTrial(e, now, live_matches_candidate),
        // A failed attempt is history the operator is still reading days later, so it is kept and
        // reported without being re-decided. A rollback that finished is different: the device is
        // on bytes the record guarantees work, there is nothing left to decide, and `restored`
        // sitting on the console forever makes the last recovery indistinguishable from one that
        // is still open. How many rollbacks happened stays durable in the known-good record; the
        // phase does not.
        .failed => return .{ .discarded = e.rec.reason },
        .restored => {
            const why = e.rec.reason;
            e.clearHistory();
            return .{ .discarded = why };
        },
    }
}

/// R03: what a restart means for a transaction root owns.
///
/// The manager's record is a promise; root's journal and the live file are the facts. After a
/// restart of the manager — or of the device, where root's own boot recovery has already decided
/// what may run and rewrote its journal from the durable records — the only honest move is to ask
/// root and close the record accordingly. Nothing here re-probes the candidate: that was the
/// transaction's job, and a second opinion from a process that cannot see the collector's event loop
/// is how the shipped path ended up with two health criteria that disagreed.
fn reconcileTrial(e: *Engine, now: u64, live_matches_candidate: bool) Reconcile {
    switch (e.readRootState()) {
        .running => |t| {
            // Root still owns the device (the manager restarted, not the device). Keep the same
            // deadline discipline: the window is not extended, because a transaction that got a
            // fresh one after every manager restart would never end.
            if (t.seq > e.rec.trial_seq) e.rec.trial_seq = t.seq;
            e.rec.next_ms = now +% app.probe_interval_ms;
            _ = e.rec.boot.set(e.boot);
            e.transition(.trial, .ok) catch return .corrupt;
            return .continuing;
        },
        .committed => |t| {
            const why = e.settleCommitted(t, now);
            return .{ .settled = why };
        },
        .restored => |t| {
            const why: Reason = switch (t.reason) {
                .restore_failed => .restore_failed,
                .interrupted => .reboot_during_probation,
                .no_space => .storage,
                .restart_failed => .helper_failed,
                else => .health_failed,
            };
            if (t.seq > e.rec.trial_seq) e.rec.trial_seq = t.seq;
            _ = e.rec.boot.set(e.boot);
            e.known.restores += 1;
            e.saveKnown() catch {};
            e.transition(.restored, why) catch return .corrupt;
            e.dropStaged();
            if (e.previousPath(&e.sc.path2)) |prev| sys.remove(prev);
            return .{ .settled = why };
        },
        .recovery => |t| {
            // Root could not reach a verified state and said so. The manager does not pretend to
            // know better by restoring again from here: the recovery is root's to retry, and the
            // console shows the state until it succeeds.
            if (t.seq > e.rec.trial_seq) e.rec.trial_seq = t.seq;
            e.transition(.failed, .recovery_required) catch return .corrupt;
            return .{ .settled = .recovery_required };
        },
        .absent, .unreadable => {
            // Root has no journal this version can read. If the live file is the candidate, that is
            // the worst case the review describes: an unproven binary running with nobody keeping
            // evidence for it. Put the fallback back before anything else is possible.
            if (live_matches_candidate) {
                const why: Reason = if (e.rec.phase == .restoring) .restore_failed else .recovery_required;
                e.transition(.restoring, why) catch return .corrupt;
                return .{ .needs_restore = why };
            }
            // Nothing is live and nothing was recorded: the attempt never landed. The record stays as
            // history, and the candidate goes with it. A device with a few hundred kilobytes free
            // cannot hold a download the manager has already given up on, and the next attempt stages
            // whatever is current when the operator asks for one.
            e.transition(.failed, .helper_failed) catch return .corrupt;
            e.dropStaged();
            if (e.previousPath(&e.sc.path2)) |prev| sys.remove(prev);
            return .{ .aborted = .helper_failed };
        },
    }
}

// ---------------------------------------------------------------------------
// the GitHub release path
// ---------------------------------------------------------------------------

/// What the fetch is working on. One field, one step per server tick: the manifest and its
/// signature are two small GETs and the artifact is a sequence of ranged GETs, and a state
/// that fits in a tick cannot starve the serial port or a console request.
pub const FetchStage = enum {
    manifest,
    signature,
    artifact,

    pub fn name(self: FetchStage) []const u8 {
        return switch (self) {
            .manifest => "manifest",
            .signature => "signature",
            .artifact => "artifact",
        };
    }
};

pub const Download = struct {
    active: bool = false,
    stage: FetchStage = .manifest,
    host: []const u8 = "",
    path: [https.max_url_bytes]u8 = [_]u8{0} ** https.max_url_bytes,
    path_len: usize = 0,
    /// next byte the artifact range should start at
    next: u64 = 0,
    total: u64 = 0,
    /// absolute monotonic deadlines: no download is allowed to live forever, and a stalled
    /// network must not leave the machine in `staging` with nobody able to see why.
    deadline_ms: u64 = 0,
    next_ms: u64 = 0,
    fails: u32 = 0,
    /// the last transport refusal, kept as the token the console shows
    reason: []const u8 = "",

    fn setPath(self: *Download, text: []const u8) bool {
        if (text.len == 0 or text.len > self.path.len) return false;
        @memcpy(self.path[0..text.len], text);
        self.path_len = text.len;
        return true;
    }

    fn pathText(self: *const Download) []const u8 {
        return self.path[0..self.path_len];
    }
};

/// `a < b` for monotonic clocks that may have wrapped: subtraction would be wrong here, and a
/// rate limiter that fires early is worse than one that waits a millisecond too long.
fn now_less(a: u64, b: u64) bool {
    return a -% b > std.math.maxInt(u64) / 2;
}

/// Consecutive transport failures before the download is abandoned. Three is enough to ride
/// out a transient DNS or CDN hiccup and small enough that a device with no route stops
/// touching the network quickly.
pub const download_max_fails = 3;

pub const SinkCtx = struct {
    e: *Engine,
    /// where body bytes go: the manifest, the signature, or the staged candidate
    into: SinkKind,
    off: u64 = 0,

    pub fn write(ctx: *anyopaque, bytes: []const u8) bool {
        const self: *SinkCtx = @ptrCast(@alignCast(ctx));
        switch (self.into) {
            .manifest => {
                if (self.e.sc.man_len + bytes.len > self.e.sc.man.len) return false;
                @memcpy(self.e.sc.man[self.e.sc.man_len..][0..bytes.len], bytes);
                self.e.sc.man_len += bytes.len;
                return true;
            },
            .signature => {
                if (self.e.sc.sig_len + bytes.len > self.e.sc.sig.len) return false;
                @memcpy(self.e.sc.sig[self.e.sc.sig_len..][0..bytes.len], bytes);
                self.e.sc.sig_len += bytes.len;
                return true;
            },
            .artifact => {
                // The engine is the only writer of the stage file, so the offset is the
                // engine's own accounting and a refusal here is the engine's refusal.
                const r = self.e.acceptChunk(self.off, bytes);
                if (r != .ok) {
                    self.e.dl.reason = r.name();
                    return false;
                }
                self.off += bytes.len;
                return true;
            },
        }
    }
};

const SinkKind = enum { manifest, signature, artifact };

/// The device's own view of itself, as manifest policy wants it. Everything in it is a build
/// constant, a file the manager owns, or startup configuration: none of it comes from a
/// request or from the document being checked.
pub fn policyOf(e: *const Engine) manifest.Policy {
    return .{
        .target = e.target,
        .model = e.model,
        .channel = e.channel,
        .base_version = e.base_version,
        .manager_version = e.manager_version,
        .known_counter = @max(e.known.counter, e.app_floor),
    };
}

pub const FetchInput = struct {
    now: u64 = 0,
    /// statfs on the filesystem that will hold the candidate, measured by the caller now. The
    /// clock, by contrast, is a startup fact (`--release-clock`): a request cannot grant the
    /// engine a working real-time clock, because the board has none and the honest answer is
    /// then the upload path (docs/m4-ota.md §4).
    free_bytes: ?u64 = null,
};

/// Arms a fetch of the channel's published manifest, then its signature, then the artifact
/// that manifest names. Nothing is written to the stage file here: this only decides what to
/// ask for, and `fetchStep` does one bounded piece of it per server tick.
pub fn startFetch(e: *Engine, in: *const FetchInput) Reason {
    if (e.corrupt) return .record_corrupt;
    // Two guards the operator needs to see separately: "you just asked" and "this device has no
    // trustworthy clock". Refusing the frequent case first keeps a polling console from turning
    // a missing clock into an endless stream of TLS handshakes.
    if (e.last_check_ms != 0 and now_less(in.now, e.last_check_ms +% app.release_check_min_interval_ms)) return .too_soon;
    if (e.rec.phase.live()) return .busy;
    if (e.dl.active) return .busy;
    // The clock is a device fact the runtime sets before every call (the ntpd marker or the
    // operator's override), never something a fetch can grant itself: the board has no RTC,
    // so until a time server has set the clock the honest answer is the upload path.
    if (!e.clock_ok) return .clock_unavailable;
    // Without a trust anchor there is nothing to verify a peer against, and an unverified
    // fetch of bytes that are about to become the application binary is not a mode this
    // manager has. The upload path is the one that works with no clock and no CA.
    if (e.ca_file.len == 0) return .network_unverified;

    // The two paths are derived from pinned constants and then copied into the download
    // state, because the buffer they are rendered into is also the buffer the response is
    // assembled in.
    const paths = manifest.latestPaths(&e.sc.url, &e.sc.url2) orelse return .verify_failed;
    e.last_check_ms = in.now;
    e.sc.man_len = 0;
    e.sc.sig_len = 0;
    e.dl = .{
        .active = true,
        .stage = .manifest,
        .host = app.release_hosts[0],
        .deadline_ms = in.now +% app.release_check_backoff_max_ms,
        .next_ms = in.now,
    };
    if (!e.dl.setPath(paths.manifest)) {
        e.dl.active = false;
        return .verify_failed;
    }
    return .ok;
}

fn downloadOpts(e: *Engine, stage: FetchStage) https.Options {
    return .{
        .ca_file = e.ca_file,
        .port = e.release_port,
        .verify = true,
        .resolves = e.resolves,
        .max_bytes = switch (stage) {
            .manifest => app.max_manifest_bytes,
            .signature => app.manifest_sig_bytes,
            .artifact => app.download_chunk_bytes,
        },
        .transfer_timeout_ms = app.release_download_timeout_ms,
    };
}

/// One bounded step of the fetch. Returns the machine's reason: `.ok` means either progress
/// or "not yet due", and the caller is the server tick, not a request.
pub fn fetchStep(e: *Engine, now: u64) Reason {
    if (!e.dl.active) return .ok;
    if (now >= e.dl.deadline_ms) return abortFetch(e, .download_failed);
    if (now < e.dl.next_ms) return .ok;

    const stage = e.dl.stage;
    var ctx = SinkCtx{ .e = e, .into = switch (stage) {
        .manifest => SinkKind.manifest,
        .signature => SinkKind.signature,
        .artifact => SinkKind.artifact,
    }, .off = e.rec.received };
    const sink = https.Sink{ .ptr = @ptrCast(&ctx), .write = SinkCtx.write };

    const from: ?u64 = if (stage == .artifact) e.dl.next else null;
    const to: ?u64 = if (stage == .artifact)
        @min(e.dl.next + app.download_chunk_bytes, e.dl.total) -| 1
    else
        null;
    const rep = https.fetch(&downloadOpts(e, stage), e.dl.host, e.dl.pathText(), from, to, sink, &e.sc.hsc);
    e.dl.next_ms = now +% app.download_step_min_ms;

    if (rep.reason != .ok) {
        e.dl.reason = rep.reason.name();
        e.dl.fails += 1;
        if (e.dl.fails >= download_max_fails) return abortFetch(e, .download_failed);
        // Backoff doubles: a device with no route must stop hammering GitHub quickly
        // (docs/m4-ota.md §4), and an operator can still press "check" again.
        const step: u64 = app.download_step_min_ms;
        const shift: u6 = @intCast(@min(e.dl.fails, 4));
        e.dl.next_ms = now +% (step << shift);
        return .download_failed;
    }
    e.dl.fails = 0;
    e.dl.reason = "";

    switch (stage) {
        .manifest => {
            if (e.sc.man_len == 0 or e.sc.man_len > app.max_manifest_bytes) return abortFetch(e, .verify_failed);
            const paths = manifest.latestPaths(&e.sc.url, &e.sc.url2) orelse return abortFetch(e, .verify_failed);
            if (!e.dl.setPath(paths.sig)) return abortFetch(e, .verify_failed);
            e.dl.stage = .signature;
            e.sc.sig_len = 0;
            return .ok;
        },
        .signature => return acceptManifest(e, now),
        .artifact => {
            e.dl.next += rep.delivered;
            if (e.dl.next < e.dl.total) return .ok;
            const r = e.completeStaging(now);
            if (r != .ok) return abortFetch(e, r);
            e.dl.active = false;
            return .ok;
        },
    }
}

/// The step that turns two fetched files into a staged candidate: verify the signature over
/// the exact published bytes, apply the device's own policy, then derive the artifact URL from
/// the manifest that survived verification. Split out because it is the whole security argument
/// of the download path, and it is testable without a network by handing it bytes directly.
pub fn acceptManifest(e: *Engine, now: u64) Reason {
    if (e.sc.sig_len != app.manifest_sig_bytes) return abortFetch(e, .verify_failed);
    if (e.sc.man_len == 0 or e.sc.man_len > app.max_manifest_bytes) return abortFetch(e, .verify_failed);
    const m = switch (manifest.verifyAndParse(e.sc.man[0..e.sc.man_len], e.sc.sig, &policyOf(e))) {
        .ok => |mm| mm,
        .bad => |r| {
            e.verify_detail = r.name();
            return abortFetch(e, .verify_failed);
        },
    };
    // Repeated here rather than trusted from `check`: the component decides whether this
    // device has a recovery path at all, and a bug in policy would otherwise become a device
    // that updated a component it cannot restore.
    if (m.component != .app) {
        e.verify_detail = manifest.Reason.component_unproven.name();
        return abortFetch(e, .verify_failed);
    }
    const gate = Gate{
        .free_bytes = e.free_bytes,
        .artifact_bytes = m.size,
        .stage_limit_bytes = e.stage_limit_bytes,
    };
    const r = e.begin(&m, .github, gate, now);
    if (r != .ok) {
        // The reason is the one already computed for the caller; abortFetch only unwinds the
        // machine so it cannot report a download that died as if it were still running.
        _ = abortFetch(e, r);
        return r;
    }
    e.saveEvidence(e.sc.man[0..e.sc.man_len], e.sc.sig) catch return abortFetch(e, .storage);
    var pbuf: [https.max_url_bytes]u8 = undefined;
    const path = manifest.downloadPath(&m, &pbuf) orelse {
        e.discard();
        return abortFetch(e, .verify_failed);
    };
    if (!e.dl.setPath(path)) {
        e.discard();
        return abortFetch(e, .verify_failed);
    }
    e.dl.stage = .artifact;
    e.dl.total = m.size;
    e.dl.next = 0;
    return .ok;
}

/// The manual bundle path: an operator has downloaded a release, checked it themselves, and is
/// handing the device the signed manifest plus its detached signature. This is the only update
/// path that works on a board with no real-time clock, because signature verification does not
/// need a date while certificate verification does (docs/m4-ota.md section 4).
///
/// The signature is checked over the exact bytes that arrived, before the document is parsed,
/// and the policy that decides acceptance is built from this device alone. On success the
/// staging slot is opened for the artifact, which the operator uploads in bounded chunks.
pub fn acceptBundle(e: *Engine, man: []const u8, sig: [trust.sig_bytes]u8, now: u64) Reason {
    if (e.corrupt) return .record_corrupt;
    if (man.len == 0 or man.len > app.max_manifest_bytes) return .bad_request;
    if (e.dl.active) return .busy;
    const m = switch (manifest.verifyAndParse(man, sig, &policyOf(e))) {
        .ok => |mm| mm,
        .bad => |r| {
            e.verify_detail = r.name();
            return .verify_failed;
        },
    };
    if (m.component != .app) {
        e.verify_detail = manifest.Reason.component_unproven.name();
        return .verify_failed;
    }
    e.free_bytes = e.free_bytes orelse status.freeSpace(e.stage_dir);
    const gate = Gate{
        .free_bytes = e.free_bytes,
        .artifact_bytes = m.size,
        .stage_limit_bytes = e.stage_limit_bytes,
    };
    const r = e.begin(&m, .upload, gate, now);
    if (r != .ok) {
        e.verify_detail = r.name();
        return r;
    }
    e.saveEvidence(man, sig) catch {
        e.discard();
        return .storage;
    };
    return .ok;
}

/// The device's reason for refusing the GitHub path right now, as the token the console shows.
/// Computed from configuration, not from a request: the honest answer to "why can't this device
/// update itself from a release?" has to be visible before anyone pushes a button.
pub fn githubBlock(e: *const Engine) ?Reason {
    if (!e.clock_ok) return .clock_unavailable;
    if (e.ca_file.len == 0) return .network_unverified;
    return null;
}

/// Gives up on the fetch and leaves the reason where the console can show it. Staged bytes are
/// dropped: a partial download is not a candidate, and leaving it would tempt a later version
/// into treating it as one.
pub fn abortFetch(e: *Engine, reason: Reason) Reason {
    e.dl.active = false;
    e.dl.fails = 0;
    if (e.rec.phase == .staging) {
        e.dropStaged();
        self_transition_failed(e, reason);
    }
    return reason;
}

fn self_transition_failed(e: *Engine, reason: Reason) void {
    e.transition(.failed, reason) catch {};
}

// ---------------------------------------------------------------------------
// tests
// ---------------------------------------------------------------------------

/// Where the unit tests for this module put their files. Not a temp dir from std: the
/// syscall audit (docs/m4-ota.md §6) looks at exactly these paths, and a fixed name makes
/// a failure reproducible by hand.
const test_scratch_root = "/tmp/opencode/ghm-unit-update";

const test_candidate_size = 1024;

fn candidateBytes() [test_candidate_size]u8 {
    var b: [test_candidate_size]u8 = undefined;
    var i: usize = 0;
    while (i < b.len) : (i += 1) {
        b[i] = if (i % 7 == 0) 'C' else @intCast('A' + (i % 26));
    }
    return b;
}

fn factoryBytes() [test_candidate_size]u8 {
    var b: [test_candidate_size]u8 = undefined;
    var i: usize = 0;
    while (i < b.len) : (i += 1) b[i] = if (i % 3 == 0) 'F' else @intCast('a' + (i % 26));
    return b;
}

/// One-shot SHA-256 of a buffer, for the test's manifest: the streaming file digest is
/// what production uses, and the two must agree — tested against a known vector below.
fn digestHex(bytes: []const u8) [hex_len]u8 {
    var raw: [32]u8 = undefined;
    const info = mb.c.mbedtls_md_info_from_type(mb.c.MBEDTLS_MD_SHA256);
    if (info == null or mb.c.mbedtls_md(info, bytes.ptr, bytes.len, &raw) != 0) return [_]u8{0} ** hex_len;
    var out: [hex_len]u8 = undefined;
    _ = ct.hexEncode(out[0..], &raw) catch return [_]u8{0} ** hex_len;
    return out;
}

/// What the simulated root does with the device when it is handed one durable transaction (R03).
/// This is the whole privileged side of the contract as the manager sees it: it installs, it
/// decides, and it publishes. The manager only ever learns the outcome from root's published
/// evidence, which is exactly the position the shipped device puts it in.
const Root = enum {
    /// the progress probe passed and the candidate is durably committed
    committed,
    /// the probe refused the candidate, so root restored the factory application
    unhealthy,
    /// root is still working: the candidate is installed and pending with no commit
    running,
    /// root could not reach a provable state and said so
    recovery,
    /// another transaction owns the device, so this request was refused outright
    busy,
    /// the dispatch reported nothing at all
    silent,
};

const Sim = struct {
    live: []const u8 = "",
    stage: []const u8 = "",
    factory: []const u8 = "",
    report: []const u8 = "",
    /// root's own transaction journal: the manager must never read this, and the tests never make
    /// it readable, so a pass cannot depend on it.
    journal: []const u8 = "",
    /// the mirror root publishes for the manager to display
    status: []const u8 = "",
    /// the authoritative committed-counter record
    counter: []const u8 = "",
    root: Root = .committed,
    /// whether the transaction reaches its own records at all: false models a dispatcher that
    /// installed bytes and died before publishing anything, the one case R03 leaves the manager no
    /// choice about.
    publish: bool = true,
    boot: []const u8 = "boot-aaaa",
    seq: u64 = 0,
    /// what root would have read off the signed manifest it verified
    counter_value: u64 = 2_000_001,
    version: []const u8 = "2.0.0",
    calls: [24]helper.Op = [_]helper.Op{.restart_app} ** 24,
    call_count: usize = 0,
    /// the helper never reaches the script at all (a dead socket, a refused operation)
    fail_helper: bool = false,
    skip_report: bool = false,
    report_result: []const u8 = "ok",
    report_detail: []const u8 = "none",
    /// a rollback can fail on its own terms: the file is restorable, the service is not restartable
    restore_result: []const u8 = "ok",
    /// what an operator-requested rollback does: put the bytes back, admit it could not, or refuse
    /// because a transaction owns the device
    restore_effect: enum { restored, recovery, refused } = .restored,
    restore_restarts: usize = 0,
    /// the bytes root installs: normally the staged candidate, and the factory copy when a test
    /// needs a script that reports success without having put the right bytes live.
    install_from: []const u8 = "",

    fn opCount(self: *const Sim, op: helper.Op) usize {
        var n: usize = 0;
        for (self.calls[0..@min(self.call_count, self.calls.len)]) |c| {
            if (c == op) n += 1;
        }
        return n;
    }

    fn source(self: *const Sim) []const u8 {
        return if (self.install_from.len > 0) self.install_from else self.stage;
    }

    /// The transaction's durable record, written and then mirrored. Both are root's files: the
    /// manager only ever has the second one.
    fn announce(self: *Sim, state: trial.State, reason: trial.Reason, rec: ?verify.Record) void {
        self.seq += 1;
        self.announceAt(self.seq, state, reason, rec);
    }

    /// Publishes a record at a chosen sequence, which is what a refusal needs: the transaction that
    /// was refused did not advance anything, and neither did the one that refused it.
    fn announceAt(self: *Sim, seq: u64, state: trial.State, reason: trial.Reason, rec: ?verify.Record) void {
        var e = trial.Entry{
            .seq = seq,
            .state = state,
            .reason = reason,
            .pid = trial.selfPid(),
            .mono_ms = sys.monotonicMs(),
            .deadline_ms = sys.monotonicMs() +% app.trial_budget_ms,
        };
        _ = trial.setBoot(&e, self.boot);
        if (rec) |r| e = trial.entryFromRecord(e, &r);
        self.write(e);
    }

    fn write(self: *Sim, e: trial.Entry) void {
        if (!self.publish) return;
        var buf: [1024]u8 = undefined;
        const text = trial.formatEntry(&e, &buf) catch return;
        sys.writePrivateFile(self.journal, text) catch {};
        sys.writePrivateFile(self.status, text) catch {};
    }

    /// Re-derives the published state from root's own evidence, which is what the status verb is
    /// for: a mirror nobody refreshed is not an answer.
    fn refresh(self: *Sim) void {
        var buf: [1024]u8 = undefined;
        const text = sys.readSmallFile(self.journal, &buf) catch return;
        const e = trial.parseEntry(text) catch return;
        self.write(e);
    }

    /// The record for the bytes that are live now, hashed the way root hashes them.
    fn recordOf(path: []const u8, counter: u64, version: []const u8) ?verify.Record {
        const fd = sys.openRead(path) catch return null;
        defer sys.closeFd(fd);
        const hashed = verify.streamHashBounded(fd, null, app.max_artifact_bytes) orelse return null;
        var rec = verify.Record{ .counter = counter, .size = hashed.size, .digest_len = verify.hex_len };
        _ = verify.digestHex(&rec.digest, &hashed.digest) orelse return null;
        var out = rec;
        if (version.len <= out.version.len) {
            @memcpy(out.version[0..version.len], version);
            out.version_len = version.len;
        }
        return out;
    }

    fn publishCounter(self: *Sim, rec: *const verify.Record) void {
        var buf: [512]u8 = undefined;
        const text = verify.formatRecord(rec, &buf) catch return;
        sys.writePrivateFile(self.counter, text) catch {};
    }
};

fn simRun(ctx: *anyopaque, op: helper.Op) helper.CallResult {
    const self: *Sim = @ptrCast(@alignCast(ctx));
    if (self.call_count < self.calls.len) self.calls[self.call_count] = op;
    self.call_count += 1;
    if (self.fail_helper) return .{ .failed = "exit-nonzero" };
    switch (op) {
        // R03: one call, and the call only dispatches. Everything after it is root's own work, and
        // the manager learns of it only from what root publishes afterwards.
        .update_trial => {
            switch (self.root) {
                .busy => {
                    // A second request while a transaction owns the device: refused outright, and the
                    // other transaction's record is left exactly as it was. The owner has installed
                    // the same candidate (this is a console retrying the release it already approved),
                    // which is precisely why a second transaction must not be started on top of it.
                    copyFile(self.source(), self.live) catch return .{ .failed = "copy-failed" };
                    self.restore_restarts += 1;
                    self.announceAt(if (self.seq == 0) 1 else self.seq, .running, .none, null);
                    return simReportRefused(self, "update-trial", "busy");
                },
                // The script ran and acknowledged the dispatch, but it never reached its records: no
                // journal, no mirror. The candidate was not installed either, which is what makes
                // this recoverable rather than dangerous.
                .silent => {
                    if (!self.skip_report) writeReport(self, "update-trial") catch {};
                    return .ok;
                },
                .committed => {
                    copyFile(self.source(), self.live) catch return .{ .failed = "copy-failed" };
                    const rec = Sim.recordOf(self.live, self.counter_value, self.version);
                    if (rec) |r| self.publishCounter(&r);
                    self.announce(.committed, .none, rec);
                },
                .unhealthy => {
                    // Installed, probed, refused, restored, restarted: all of it inside root, with no
                    // further request from the manager in between.
                    copyFile(self.source(), self.live) catch return .{ .failed = "copy-failed" };
                    self.restore_restarts += 1;
                    copyFile(self.factory, self.live) catch return .{ .failed = "copy-failed" };
                    self.restore_restarts += 1;
                    self.announce(.restored, .unhealthy, null);
                },
                .running => {
                    copyFile(self.source(), self.live) catch return .{ .failed = "copy-failed" };
                    self.restore_restarts += 1;
                    self.announce(.running, .none, null);
                },
                .recovery => {
                    // Bytes that no record of root's names: the state a manager must never be
                    // allowed to report as committed.
                    var junk: [256]u8 = undefined;
                    @memset(junk[0..], 'X');
                    sys.writePrivateFile(self.live, junk[0..]) catch return .{ .failed = "copy-failed" };
                    _ = std.c.chmod(sys.pathZ(self.live).constPtr(), 0o755);
                    self.announce(.recovery, .live_mismatch, null);
                },
            }
            if (!self.skip_report) writeReport(self, "update-trial") catch {};
            return .ok;
        },
        // A status poll re-derives and republishes. It changes no device state, so nothing here
        // moves a file or restarts a service.
        .update_status => {
            self.refresh();
            if (!self.skip_report) writeReport(self, "update-status") catch {};
            return .ok;
        },
        // An operator-requested rollback is restore AND restart, as one operation (R03).
        .update_restore => {
            switch (self.restore_effect) {
                // The transaction lock is held by a trial: one operation, one owner, and a rollback
                // cannot cut in front of it.
                .refused => return simReportRefused(self, "update-restore", "busy"),
                .recovery => {
                    self.announce(.recovery, .restore_failed, null);
                    if (!self.skip_report) writeRestoreReport(self) catch {};
                    return .ok;
                },
                .restored => {},
            }
            copyFile(self.factory, self.live) catch return .{ .failed = "copy-failed" };
            self.restore_restarts += 1;
            self.announce(.restored, .operator_requested, null);
            if (!self.skip_report) writeRestoreReport(self) catch {};
            return .ok;
        },
        else => return .ok,
    }
}

/// A refusal that still exits nonzero: the report is how the manager learns which refusal it was.
fn simReportRefused(self: *Sim, op: []const u8, detail: []const u8) helper.CallResult {
    writeReportWith(self, op, "failed", detail) catch {};
    return .{ .failed = "exit-nonzero" };
}

fn writeReport(sim: *const Sim, op: []const u8) !void {
    try writeReportWith(sim, op, sim.report_result, sim.report_detail);
}

fn writeReportWith(sim: *const Sim, op: []const u8, result: []const u8, detail: []const u8) !void {
    var buf: [256]u8 = undefined;
    const text = try std.fmt.bufPrint(&buf, "ghm-report v=1\nop={s}\nresult={s}\ndetail={s}\nsequence=1\n", .{ op, result, detail });
    try sys.writePrivateFile(sim.report, text);
}

fn writeRestoreReport(sim: *const Sim) !void {
    var buf: [256]u8 = undefined;
    const text = try std.fmt.bufPrint(&buf, "ghm-report v=1\nop=update-restore\nresult={s}\ndetail=none\nsequence=2\n", .{sim.restore_result});
    try sys.writePrivateFile(sim.report, text);
}

fn copyFile(from: []const u8, to: []const u8) !void {
    var buf: [4096]u8 = undefined;
    const src = sys.openRead(from) catch return error.Io;
    defer _ = std.os.linux.close(src);
    const n = sys.readSome(src, &buf) orelse return error.Io;
    try sys.writePrivateFile(to, buf[0..n]);
    if (std.c.chmod(sys.pathZ(to).constPtr(), 0o755) != 0) return error.Io;
}

const Harness = struct {
    arena: [4096]u8 = undefined,
    used: usize = 0,
    root: []const u8 = "",
    dir: []const u8 = "",
    stage_dir: []const u8 = "",
    live: []const u8 = "",
    factory: []const u8 = "",
    report: []const u8 = "",
    stage_file: []const u8 = "",
    /// The three files that make up root's side of the transaction: its own journal, the mirror it
    /// publishes, and the authoritative counter record. The engine under test is given only the
    /// last two paths, and reads the mirror rather than the journal.
    journal: []const u8 = "",
    status: []const u8 = "",
    counter: []const u8 = "",
    sc: Scratch = .{},
    sim: Sim = .{},

    fn take(self: *Harness, text: []const u8) []const u8 {
        if (self.used + text.len > self.arena.len) return "";
        @memcpy(self.arena[self.used..][0..text.len], text);
        self.used += text.len;
        return self.arena[self.used - text.len .. self.used];
    }

    fn init(self: *Harness, name: []const u8) !void {
        self.* = .{};
        // The parent is created first: mkdir makes one level, and a run that started from a
        // clean /tmp/opencode would otherwise fail on the first test.
        sys.mkdirPrivate(test_scratch_root) catch {};
        var tmp: [128]u8 = undefined;
        self.root = self.take(try std.fmt.bufPrint(&tmp, "{s}/{s}", .{ test_scratch_root, name }));
        sys.mkdirPrivate(self.root) catch {};

        var b: [160]u8 = undefined;
        self.dir = self.take(try std.fmt.bufPrint(&b, "{s}/state", .{self.root}));
        sys.mkdirPrivate(self.dir) catch {};
        var b2: [160]u8 = undefined;
        self.stage_dir = self.take(try std.fmt.bufPrint(&b2, "{s}/stage", .{self.root}));
        sys.mkdirPrivate(self.stage_dir) catch {};
        var b3: [160]u8 = undefined;
        self.live = self.take(try std.fmt.bufPrint(&b3, "{s}/app-live", .{self.root}));
        var b4: [160]u8 = undefined;
        self.factory = self.take(try std.fmt.bufPrint(&b4, "{s}/app-factory", .{self.root}));
        var b5: [160]u8 = undefined;
        self.report = self.take(try std.fmt.bufPrint(&b5, "{s}/report", .{self.root}));
        var b6: [192]u8 = undefined;
        self.stage_file = self.take(try sys.joinInto(&b6, self.stage_dir, app.stage_app_file_name));
        var b7: [192]u8 = undefined;
        self.journal = self.take(try std.fmt.bufPrint(&b7, "{s}/trial", .{self.dir}));
        var b8: [192]u8 = undefined;
        self.status = self.take(try std.fmt.bufPrint(&b8, "{s}/update-status", .{self.root}));
        var b9: [192]u8 = undefined;
        self.counter = self.take(try std.fmt.bufPrint(&b9, "{s}/update-counter", .{self.root}));
        self.sim = .{
            .live = self.live,
            .stage = self.stage_file,
            .factory = self.factory,
            .report = self.report,
            .journal = self.journal,
            .status = self.status,
            .counter = self.counter,
            .boot = "boot-aaaa",
        };
        // A previous run of this test left its records and files behind. Starting from a
        // known-empty set of paths is the only way a pass means anything: these tests assert
        // on what is on disk, so stale bytes on disk would be asserted on instead.
        self.reset();
        // The device starts on the factory app.
        const f = factoryBytes();
        try sys.writePrivateFile(self.factory, &f);
        try sys.writePrivateFile(self.live, &f);
        sys.remove(self.report);
    }

    fn reset(self: *Harness) void {
        sys.remove(self.live);
        sys.remove(self.factory);
        sys.remove(self.report);
        sys.remove(self.journal);
        sys.remove(self.status);
        sys.remove(self.counter);
        for ([_][]const u8{ app.update_txn_file_name, app.known_app_file_name }) |f| {
            var pb: [192]u8 = undefined;
            const q = sys.joinInto(&pb, self.dir, f) catch continue;
            sys.remove(q);
        }
        for ([_][]const u8{ app.stage_app_file_name, app.previous_app_file_name }) |f| {
            var pb: [192]u8 = undefined;
            const q = sys.joinInto(&pb, self.stage_dir, f) catch continue;
            sys.remove(q);
        }
    }

    fn engine(self: *Harness) Engine {
        return .{
            .dir = self.dir,
            .stage_dir = self.stage_dir,
            .live_path = self.live,
            .factory_path = self.factory,
            .report_path = self.report,
            .status_path = self.status,
            .counter_path = self.counter,
            .boot = "boot-aaaa",
            // R03: the machine has one seam to the privileged side, and it carries no health
            // sampler. Anything that made the manager able to decide whether a candidate was
            // working is deliberately absent, and the tests below pass without it.
            .hooks = .{ .actor = .{ .ptr = @ptrCast(&self.sim), .call = simRun } },
            .sc = &self.sc,
        };
    }

    /// Tells the simulated root which release is on its way, so the record it commits carries the
    /// counter and version the manifest signed.
    fn candidate(self: *Harness, m: *const manifest.Manifest) void {
        self.sim.counter_value = m.counter;
        self.sim.version = m.version.text();
    }

    /// Puts bytes at the live path without root's knowledge: what a test uses to model a device
    /// whose filesystem and published evidence disagree.
    fn putLive(self: *Harness, bytes: []const u8) !void {
        try sys.writePrivateFile(self.live, bytes);
        if (std.c.chmod(sys.pathZ(self.live).constPtr(), 0o755) != 0) return error.Io;
    }

    /// The state a root reaches when its own probe proved the live candidate: an authoritative
    /// record published for the manager, and a transaction journal that names it.
    fn rootCommit(self: *Harness) !void {
        const rec = Sim.recordOf(self.live, self.sim.counter_value, self.sim.version) orelse return error.TestUnexpectedResult;
        self.sim.publishCounter(&rec);
        self.sim.announce(.committed, .none, rec);
    }

    /// A manifest for the candidate, built the way production builds one: parsed from the
    /// published text, then given the size and digest of the bytes this test stages.
    fn manifestFor(size: usize) manifest.Manifest {
        var m = switch (manifest.parse(manifest.sample)) {
            .ok => |mm| mm,
            .bad => unreachable,
        };
        m.size = size;
        const cand = candidateBytes();
        const d = digestHex(cand[0..size]);
        @memcpy(&m.digest_hex, &d);
        _ = ct.hexDecode(&m.digest, &m.digest_hex) catch {};
        return m;
    }

    fn gate(size: usize) Gate {
        return .{
            .free_bytes = 8 * 1024 * 1024,
            .artifact_bytes = size,
            .keep_previous = true,
        };
    }

    /// Reads the durable update record back from disk: what a restarted process would see.
    fn recorded(self: *Harness) ?Record {
        var pbuf: [256]u8 = undefined;
        var store: [app.max_update_file_bytes]u8 = undefined;
        const p = sys.joinInto(&pbuf, self.dir, app.update_txn_file_name) catch return null;
        const text = sys.readSmallFile(p, &store) catch return null;
        return parseRecord(&store, text) catch null;
    }

    fn knownFile(self: *Harness) ?KnownGood {
        var pbuf: [256]u8 = undefined;
        var store: [app.max_update_file_bytes]u8 = undefined;
        const p = sys.joinInto(&pbuf, self.dir, app.known_app_file_name) catch return null;
        const text = sys.readSmallFile(p, &store) catch return null;
        return parseKnown(&store, text) catch null;
    }

    fn liveDigestHex(self: *Harness) [hex_len]u8 {
        var out: [hex_len]u8 = undefined;
        if (!fileDigest(self.live, &out)) return [_]u8{0} ** hex_len;
        return out;
    }

    fn stagedSize(self: *Harness) u64 {
        return sys.fileSize(self.stage_file) orelse 0;
    }
};

test "digestHex and the streaming file digest agree" {
    var h = Harness{};
    try h.init("digest");
    const bytes = candidateBytes();
    try sys.writePrivateFile(h.live, bytes[0..]);
    var hex: [hex_len]u8 = undefined;
    try std.testing.expect(fileDigest(h.live, &hex));
    try std.testing.expectEqualStrings(&digestHex(&bytes), &hex);
    // A published vector, so "agree with each other" is not the only evidence: SHA-256("abc").
    try sys.writePrivateFile(h.live, "abc");
    var hex2: [hex_len]u8 = undefined;
    try std.testing.expect(fileDigest(h.live, &hex2));
    try std.testing.expectEqualStrings(
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        &hex2,
    );
    // Empty and missing files have no digest: an unreadable candidate is not a candidate.
    try std.testing.expect(!fileDigest(h.dir, &hex2));
    try std.testing.expect(!fileDigest("/tmp/opencode/ghm-unit-update/definitely-absent", &hex2));
    var empty: [0]u8 = undefined;
    try sys.writePrivateFile(h.live, &empty);
    try std.testing.expect(!fileDigest(h.live, &hex2));
}

fn stageAll(e: *Engine, m: *const manifest.Manifest) Reason {
    const cand = candidateBytes();
    const size: usize = @intCast(m.size);
    if (size > cand.len) return .stage_full;
    var off: usize = 0;
    while (off < size) {
        const n = @min(app.upload_chunk_bytes, size - off);
        const r = e.acceptChunk(off, cand[off .. off + n]);
        if (r != .ok) return r;
        off += n;
    }
    return .ok;
}

test "record format round-trips and refuses corruption" {
    var store: [app.max_update_file_bytes]u8 = undefined;
    var out: [app.max_update_file_bytes]u8 = undefined;
    var rec = Record{};
    rec.phase = .trial;
    rec.source = .github;
    _ = rec.version.set("2.0.3");
    rec.counter = 200300;
    _ = rec.digestSet("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    _ = rec.idSet("00112233445566778899aabbccddeeff");
    rec.size = 1687460;
    rec.received = 1687460;
    rec.created_ms = 11;
    rec.staged_ms = 22;
    rec.approved_ms = 33;
    rec.activated_ms = 44;
    rec.deadline_ms = 55;
    rec.next_ms = 66;
    rec.writes = 7;
    _ = rec.boot.set("boot-aaaa");
    rec.samples = 2;
    rec.trial_seq = 4;
    rec.attempts = 0;
    rec.reason = .reboot_during_probation;

    const text = try format(&rec, &out);
    var back = try parseRecord(&store, text);
    try std.testing.expectEqual(rec.phase, back.phase);
    try std.testing.expectEqual(rec.source, back.source);
    try std.testing.expectEqualStrings(rec.versionText(), back.versionText());
    try std.testing.expectEqualStrings(rec.digestText(), back.digestText());
    try std.testing.expectEqualStrings(rec.idText(), back.idText());
    try std.testing.expectEqualStrings(rec.bootText(), back.bootText());
    try std.testing.expectEqual(rec.counter, back.counter);
    try std.testing.expectEqual(rec.size, back.size);
    try std.testing.expectEqual(rec.received, back.received);
    try std.testing.expectEqual(rec.deadline_ms, back.deadline_ms);
    try std.testing.expectEqual(rec.next_ms, back.next_ms);
    try std.testing.expectEqual(rec.writes, back.writes);
    try std.testing.expectEqual(rec.samples, back.samples);
    try std.testing.expectEqual(rec.trial_seq, back.trial_seq);
    try std.testing.expectEqual(rec.reason, back.reason);

    store = [_]u8{0} ** app.max_update_file_bytes;
    const again = try format(&back, &store);
    try std.testing.expectEqualStrings(text, again); // no drift, no lost field

    // Rejections: each one is a way a file could stop being the one this code wrote.
    const cases = [_][]const u8{
        "",
        "ghm-upd v=2\nphase=pending\n", // unknown schema: never guess forward
        "ghm-txn v=1\nphase=pending\n", // a different record's header
        "ghm-upd v=1\nphase=nonsense\n",
        "ghm-upd v=1\nphase=pending\nphase=failed\n", // duplicate key: the later one must not win
        "ghm-upd v=1\nphase=probation\ndigest=BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD\n", // uppercase hex
        "ghm-upd v=1\nphase=probation\ndigest=short\n",
        "ghm-upd v=1\nphase=probation\ndigest=none\n", // activated without a digest to compare
        "ghm-upd v=1\nsize=10\nreceived=11\n", // received past the declared size
        "ghm-upd v=1\nsamples=99999999999\n", // a poll counter wider than a counter
        "ghm-upd v=1\nsize=99999999999\n", // over the artifact bound
        "ghm-upd v=1\nversion=../../etc/passwd\n",
        "ghm-upd v=1\nreason=not-a-reason\n",
        "ghm-upd v=1\ncounter=-1\n",
        "ghm-upd v=1\ncounter=0x10\n",
        "ghm-upd v=1\nphase=pending\nboot=" ++ "a" ** 128 ++ "\n",
    };
    for (cases) |bad| {
        store = [_]u8{0} ** app.max_update_file_bytes;
        if (parseRecord(&store, bad)) |_| {
            std.debug.print("accepted: {s}\n", .{bad});
            return error.Unexpected;
        } else |_| {}
    }

    // An unknown key is kept and re-emitted rather than silently rewritten away.
    store = [_]u8{0} ** app.max_update_file_bytes;
    var kept = try parseRecord(&store, "ghm-upd v=1\nphase=staging\nfuture=7\n");
    try std.testing.expectEqual(@as(usize, 1), kept.unknown_count);
    out = [_]u8{0} ** app.max_update_file_bytes;
    const re = try format(&kept, &out);
    try std.testing.expect(std.mem.indexOf(u8, re, "future=7") != null);
    kept.unknown_count = 0;
}

test "known-good record round-trips and refuses corruption" {
    var store: [app.max_update_file_bytes]u8 = undefined;
    var out: [app.max_update_file_bytes]u8 = [_]u8{0} ** app.max_update_file_bytes;
    var k = KnownGood{};
    _ = k.version.set("2.0.3");
    k.counter = 200300;
    try std.testing.expect(k.digestSet("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"));
    k.committed_ms = 1234;
    k.restores = 2;
    _ = k.boot.set("boot-aaaa");
    const text = try formatKnown(&k, &out);
    const back = try parseKnown(&store, text);
    try std.testing.expectEqualStrings(k.versionText(), back.versionText());
    try std.testing.expectEqual(k.counter, back.counter);
    try std.testing.expectEqualStrings(k.digestText(), back.digestText());
    try std.testing.expectEqual(k.committed_ms, back.committed_ms);
    try std.testing.expectEqual(k.restores, back.restores);
    try std.testing.expect(!back.factory);

    for ([_][]const u8{
        "ghm-app v=1\n", // no counter: nothing to order releases against
        "ghm-app v=2\ncounter=1\n",
        "ghm-txn v=1\ncounter=1\n",
        "ghm-app v=1\ncounter=1\ncounter=2\n",
        "ghm-app v=1\ncounter=1\nversion=\n",
        "ghm-app v=1\ncounter=1\ndigest=deadbeef\n",
        "ghm-app v=1\ncounter=1\nnewthing=1\n",
    }) |bad| {
        store = [_]u8{0} ** app.max_update_file_bytes;
        if (parseKnown(&store, bad)) |_| return error.Unexpected else |_| {}
    }
    store = [_]u8{0} ** app.max_update_file_bytes;
    const factory = try parseKnown(&store, "ghm-app v=1\ncounter=0\nfactory=yes\n");
    try std.testing.expect(factory.factory);
}

test "preflight refuses before a byte is written" {
    const m = Harness.manifestFor(test_candidate_size);
    const ok_gate = Gate{ .free_bytes = 8 * 1024 * 1024, .artifact_bytes = test_candidate_size };
    try std.testing.expect(ok_gate.allowed().ok);

    // The storage gate is arithmetic on what statfs said, so the test says what the
    // device's own image says: 244 KiB free against a candidate that needs two copies.
    const tight = Gate{ .free_bytes = 244 * 1024, .artifact_bytes = 1687460 };
    const tight_verdict = tight.allowed();
    try std.testing.expect(!tight_verdict.ok);
    try std.testing.expect(tight_verdict.required > tight_verdict.available);

    var inp = PreflightInput{
        .gate = ok_gate,
        .has_manifest = true,
        .component_proven = true,
        .model_known = true,
        .clock_available = true,
    };
    try std.testing.expectEqual(Reason.ok, preflight(&inp).reason);

    inp.busy_phase = .staging;
    try std.testing.expectEqual(Reason.busy, preflight(&inp).reason);
    inp.busy_phase = .trial;
    try std.testing.expectEqual(Reason.busy, preflight(&inp).reason);
    inp.busy_phase = .none;

    inp.has_manifest = false;
    try std.testing.expectEqual(Reason.no_manifest, preflight(&inp).reason);
    inp.has_manifest = true;
    inp.component_proven = false;
    try std.testing.expectEqual(Reason.verify_failed, preflight(&inp).reason);
    inp.component_proven = true;
    inp.model_known = false;
    try std.testing.expectEqual(Reason.model_unknown, preflight(&inp).reason);
    inp.model_known = true;

    // A fetch over HTTPS needs a clock this board does not have; the upload path does not.
    inp.wants_github = true;
    inp.clock_available = false;
    try std.testing.expectEqual(Reason.clock_unavailable, preflight(&inp).reason);
    inp.clock_available = true;
    try std.testing.expectEqual(Reason.ok, preflight(&inp).reason);
    inp.wants_github = false;

    // The operator cap makes "insufficient flash" testable on a host with a full disk.
    const capped = Gate{
        .free_bytes = 8 * 1024 * 1024,
        .artifact_bytes = 1687460,
        .stage_limit_bytes = 1024 * 1024,
    };
    try std.testing.expect(!capped.allowed().ok);
    const zero_free = Gate{ .free_bytes = null, .artifact_bytes = test_candidate_size };
    try std.testing.expect(!zero_free.allowed().ok);
    const too_small = Gate{ .free_bytes = 8 * 1024 * 1024, .artifact_bytes = 16 };
    try std.testing.expect(!too_small.allowed().ok);
    const too_big = Gate{ .free_bytes = 8 * 1024 * 1024, .artifact_bytes = app.max_artifact_bytes + 1 };
    try std.testing.expect(!too_big.allowed().ok);
    _ = m;
}

test "happy path: stage, verify, dispatch one transaction, observe the commit" {
    var h = Harness{};
    try h.init("happy");
    var e = h.engine();
    try std.testing.expectEqual(Reason.ok, e.load());
    try std.testing.expectEqual(Phase.none, e.rec.phase);
    try std.testing.expect(e.known.factory);

    const m = Harness.manifestFor(test_candidate_size);
    try std.testing.expectEqual(Reason.ok, e.begin(&m, .upload, Harness.gate(test_candidate_size), 1000));
    try std.testing.expectEqual(Phase.staging, e.rec.phase);
    // The record exists before any byte does: a crash now leaves something to reconcile.
    var on_disk = h.recorded() orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(Phase.staging, on_disk.phase);
    try std.testing.expectEqual(@as(u64, test_candidate_size), on_disk.size);
    try std.testing.expectEqualStrings(m.digestText(), on_disk.digestText());
    try std.testing.expect(on_disk.id_len > 0);

    try std.testing.expectEqual(Reason.ok, stageAll(&e, &m));
    try std.testing.expectEqual(@as(u64, test_candidate_size), h.stagedSize());
    try std.testing.expectEqual(Reason.ok, e.completeStaging(1500));
    try std.testing.expectEqual(Phase.pending, e.rec.phase);
    on_disk = h.recorded() orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(Phase.pending, on_disk.phase);
    try std.testing.expectEqual(@as(u64, 1500), on_disk.staged_ms);

    // Nothing is live yet, and nothing is live until the operator says so.
    try std.testing.expectEqualStrings(&h.liveDigestHex(), &digestHex(&factoryBytes()));

    h.candidate(&m);
    try std.testing.expectEqual(Reason.ok, e.approve(2000));
    try std.testing.expectEqual(Phase.trial, e.rec.phase);
    // One request for the whole activation. R03 removed the conversation that used to follow it, so
    // the manager owns no step in which the device could be left running an unproven binary.
    try std.testing.expectEqual(@as(usize, 1), h.sim.opCount(.update_trial));
    try std.testing.expectEqual(@as(usize, 0), h.sim.opCount(.restart_app));
    try std.testing.expectEqual(@as(u64, 2000 + app.trial_budget_ms), e.rec.deadline_ms);
    try std.testing.expectEqual(@as(u64, 2000 + app.probe_interval_ms), e.rec.next_ms);
    // The candidate is live: the byte-level proof, not just the phase.
    try std.testing.expectEqualStrings(m.digestText(), &h.liveDigestHex());
    // The manager has not yet seen a single transaction record: it has only the request it made.
    try std.testing.expectEqual(@as(u64, 0), e.rec.trial_seq);

    // Observation, not decision: a tick asks root what the transaction did, and closes the record
    // only when root's authoritative counter names these exact bytes.
    var now: u64 = 2000 + app.probe_interval_ms;
    var guard: usize = 0;
    while (e.rec.phase == .trial and guard < 40) : (guard += 1) {
        try std.testing.expectEqual(Reason.ok, e.tick(now));
        now += app.probe_interval_ms;
    }
    try std.testing.expectEqual(Phase.committed, e.rec.phase);
    try std.testing.expectEqual(@as(usize, 1), h.sim.opCount(.update_trial));
    try std.testing.expectEqual(@as(usize, 0), h.sim.opCount(.update_restore));
    try std.testing.expectEqual(@as(usize, 0), h.sim.opCount(.restart_app));
    try std.testing.expectEqualStrings(m.digestText(), &h.liveDigestHex());

    // Known-good is durable and carries the counter that orders every later release.
    const k = h.knownFile() orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(m.counter, k.counter);
    try std.testing.expectEqualStrings(m.version.text(), k.versionText());
    try std.testing.expectEqualStrings(m.digestText(), k.digestText());
    try std.testing.expect(!k.factory);
    try std.testing.expectEqual(@as(u32, 0), k.restores);
    // The update record is gone: a reboot after a commit has nothing left to roll back.
    try std.testing.expectEqual(@as(?Record, null), h.recorded());
    try std.testing.expectEqual(@as(u64, 0), h.stagedSize());

    // And the counter survives the restart: replaying the same release is now refused.
    var e2 = h.engine();
    try std.testing.expectEqual(Reason.ok, e2.load());
    try std.testing.expectEqual(m.counter, e2.known.counter);
    var replay = Harness.manifestFor(test_candidate_size);
    replay.counter = m.counter;
    try std.testing.expectEqual(Reason.ok, e2.begin(&replay, .upload, Harness.gate(test_candidate_size), 9000));
    try std.testing.expectEqual(Reason.ok, stageAll(&e2, &replay));
    try std.testing.expectEqual(Reason.verify_failed, e2.completeStaging(9500));
    // Refused and finished: the record says so and the bytes are gone, rather than sitting in
    // `staging` waiting for a completion that can never arrive.
    try std.testing.expectEqual(Phase.failed, e2.rec.phase);
    try std.testing.expect(!stageExists(&h));
    var older = Harness.manifestFor(test_candidate_size);
    older.counter = m.counter - 1;
    e2.discard();
    try std.testing.expectEqual(Reason.ok, e2.begin(&older, .upload, Harness.gate(test_candidate_size), 9600));
    try std.testing.expectEqual(Reason.ok, stageAll(&e2, &older));
    try std.testing.expectEqual(Reason.verify_failed, e2.completeStaging(9700));
    try std.testing.expectEqual(Phase.failed, e2.rec.phase);
}

/// Drives the machine to `pending` — the state in which an operator can approve.
fn toPending(e: *Engine) !manifest.Manifest {
    const m = Harness.manifestFor(test_candidate_size);
    try std.testing.expectEqual(Reason.ok, e.begin(&m, .upload, Harness.gate(test_candidate_size), 1000));
    try std.testing.expectEqual(Reason.ok, stageAll(e, &m));
    try std.testing.expectEqual(Reason.ok, e.completeStaging(1500));
    return m;
}

test "refusals: sequence, bounds and the wrong bytes" {
    var h = Harness{};
    try h.init("refusals");
    var e = h.engine();
    const m = Harness.manifestFor(test_candidate_size);

    // Nothing accepted before a record exists.
    const cand = candidateBytes();
    try std.testing.expectEqual(Reason.not_pending, e.acceptChunk(0, cand[0..16]));
    try std.testing.expectEqual(Reason.not_pending, e.approve(1000));

    try std.testing.expectEqual(Reason.ok, e.begin(&m, .upload, Harness.gate(test_candidate_size), 1000));
    // A chunk bigger than the transport's own cap cannot be smuggled through the engine.
    var big: [app.upload_chunk_bytes + 1]u8 = undefined;
    @memset(big[0..], 'Z');
    try std.testing.expectEqual(Reason.stage_sequence, e.acceptChunk(0, big[0..]));
    try std.testing.expectEqual(Reason.stage_sequence, e.acceptChunk(0, cand[0..0]));
    // Out of order, and a gap: the answer comes from the file, not from memory.
    try std.testing.expectEqual(Reason.ok, e.acceptChunk(0, cand[0..100]));
    try std.testing.expectEqual(Reason.stage_sequence, e.acceptChunk(0, cand[0..10]));
    try std.testing.expectEqual(Reason.stage_sequence, e.acceptChunk(200, cand[200..210]));
    try std.testing.expectEqual(@as(u64, 100), h.stagedSize());
    // Incomplete bytes are a size mismatch, not a silent "try again": the signed size is the
    // promise the staging area is measured against.
    try std.testing.expectEqual(Reason.size_mismatch, e.completeStaging(1200));

    // Past the declared size, no matter what the filesystem has room for: the signed size is
    // the contract, so the extra byte is refused before it is written.
    var tiny = Harness.manifestFor(app.min_artifact_bytes);
    e.discard();
    try std.testing.expectEqual(Reason.ok, e.begin(&tiny, .upload, Harness.gate(app.min_artifact_bytes), 1400));
    try std.testing.expectEqual(Reason.stage_full, e.acceptChunk(0, cand[0 .. app.min_artifact_bytes + 1]));
    try std.testing.expectEqual(@as(u64, 0), h.stagedSize());
    e.discard();
    try std.testing.expectEqual(Reason.ok, e.begin(&m, .upload, Harness.gate(test_candidate_size), 1450));

    // The bytes are complete and correct: the record becomes approvable.
    try std.testing.expectEqual(Reason.ok, stageAll(&e, &m));
    try std.testing.expectEqual(Reason.ok, e.completeStaging(1500));
    try std.testing.expectEqual(Phase.pending, e.rec.phase);

    // A second attempt to complete is refused: `pending` is not a state that re-hashes.
    try std.testing.expectEqual(Reason.not_pending, e.completeStaging(1600));
    e.discard();

    // Same length, different bytes: what a silent bit flip, a truncated write that happened
    // to land at the right size, or a second writer looks like. The digest is recomputed
    // from the file, so this cannot pass.
    try std.testing.expectEqual(Reason.ok, e.begin(&m, .upload, Harness.gate(test_candidate_size), 1700));
    var junk: [test_candidate_size]u8 = undefined;
    @memset(junk[0..], 'Z');
    try sys.writePrivateFile(h.stage_file, junk[0..]);
    try std.testing.expectEqual(@as(u64, test_candidate_size), h.stagedSize());
    try std.testing.expectEqual(Reason.digest_mismatch, e.completeStaging(1800));
    // Terminal, and cleaned up: a candidate that can never be approved does not get to occupy
    // the flash or an operator's attention.
    try std.testing.expectEqual(Phase.failed, e.rec.phase);
    try std.testing.expect(!stageExists(&h));
    e.discard();

    // A release at or below the proven counter is a replay or a downgrade, whatever the
    // version string says.
    var replay = Harness.manifestFor(test_candidate_size);
    replay.counter = 0;
    try std.testing.expectEqual(Reason.ok, e.begin(&replay, .upload, Harness.gate(test_candidate_size), 3000));
    try std.testing.expectEqual(Reason.ok, stageAll(&e, &replay));
    try std.testing.expectEqual(Reason.verify_failed, e.completeStaging(3500));
    try std.testing.expectEqual(Phase.failed, e.rec.phase);
    try std.testing.expect(!stageExists(&h));
    e.discard();
    // Nothing was dispatched on any of these paths.
    const want_factory = digestHex(&factoryBytes());
    try std.testing.expectEqualStrings(&want_factory, &h.liveDigestHex());
    try std.testing.expectEqual(@as(?KnownGood, null), h.knownFile());
    try std.testing.expectEqual(@as(usize, 0), h.sim.opCount(.update_trial));
}

test "a dispatch that never reached root leaves the candidate approvable" {
    var h = Harness{};
    try h.init("dispatch-fail");
    var e = h.engine();
    const m = try toPending(&e);
    h.candidate(&m);

    // The helper does not answer at all. That is a refusal of the request, not a verdict on the
    // release: the bytes stay staged and the record goes back to being approvable.
    h.sim.fail_helper = true;
    try std.testing.expectEqual(Reason.helper_failed, e.approve(2000));
    try std.testing.expectEqual(Phase.pending, e.rec.phase);
    try std.testing.expectEqualStrings(&h.liveDigestHex(), &digestHex(&factoryBytes()));
    // The refusal is durable: a console that restarts still shows why.
    const on_disk = h.recorded() orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(Phase.pending, on_disk.phase);
    try std.testing.expectEqual(Reason.helper_failed, on_disk.reason);
    // root published nothing: the mirror does not exist. An absent file and an unreadable one are
    // different answers to the manager, and this is the absent one.
    try std.testing.expect(sys.fileSize(h.status) == null);

    // A retry works without re-staging anything, because the candidate was never doubted.
    h.sim.fail_helper = false;
    try std.testing.expectEqual(Reason.ok, e.approve(2300));
    try std.testing.expectEqual(Phase.trial, e.rec.phase);
    try std.testing.expectEqual(@as(usize, 2), h.sim.opCount(.update_trial));
    try std.testing.expectEqualStrings(m.digestText(), &h.liveDigestHex());
}

test "a duplicate request is refused without a second transaction" {
    var h = Harness{};
    try h.init("duplicate");
    var e = h.engine();
    const m = try toPending(&e);
    h.candidate(&m);
    h.sim.root = .busy;
    // root answers "another transaction owns this device". The manager must not pretend the request
    // was carried out, and must not start a second one either: it takes over observation of the
    // transaction that is actually running.
    try std.testing.expectEqual(Reason.ok, e.approve(2000));
    try std.testing.expectEqual(Phase.trial, e.rec.phase);
    try std.testing.expectEqual(@as(usize, 1), h.sim.opCount(.update_trial));
    const on_disk = h.recorded() orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(Phase.trial, on_disk.phase);
    // Approving twice in a row is refused on the manager's own record as well.
    try std.testing.expectEqual(Reason.already_active, e.approve(2100));
    // And the other transaction's answer closes this record like any other.
    try h.rootCommit();
    try std.testing.expectEqual(Reason.ok, e.tick(2000 + app.probe_interval_ms));
    try std.testing.expectEqual(Phase.committed, e.rec.phase);
    try std.testing.expectEqual(@as(usize, 1), h.sim.opCount(.update_trial));
}

test "a device with no factory copy does not promise a rollback" {
    var h = Harness{};
    try h.init("no-factory");
    var e = h.engine();
    const m = try toPending(&e);
    h.candidate(&m);
    h.sim.root = .running;
    try std.testing.expectEqual(Reason.ok, e.approve(2000));
    try std.testing.expectEqual(Phase.trial, e.rec.phase);

    // The safety net is gone: the file a rollback would copy does not exist. Asking for one has to
    // be a refusal, not a record that claims `restoring` and then fails.
    sys.remove(h.factory);
    try std.testing.expectEqual(Reason.factory_missing, e.restore(.operator_requested, 2100));
    try std.testing.expectEqual(Phase.trial, e.rec.phase);
    try std.testing.expectEqual(@as(usize, 0), h.sim.opCount(.update_restore));
    // Nothing durable was written about a rollback that did not happen.
    const on_disk = h.recorded() orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(Phase.trial, on_disk.phase);
    // The transaction keeps being observed, so the device is still being judged rather than parked
    // in a state only a reboot can leave. The refusal is repeatable and inert.
    try std.testing.expectEqual(Reason.factory_missing, e.restore(.operator_requested, 2102));
    try std.testing.expectEqual(Phase.trial, e.rec.phase);
    try std.testing.expectEqual(@as(usize, 0), h.sim.opCount(.update_restore));
}

test "an operator rollback is one root operation that restarts what it restored" {
    var h = Harness{};
    try h.init("operator-restore");
    var e = h.engine();
    const m = try toPending(&e);
    h.candidate(&m);
    h.sim.root = .committed;
    try std.testing.expectEqual(Reason.ok, e.approve(2000));
    try std.testing.expectEqual(Reason.ok, e.tick(2000 + app.probe_interval_ms));
    try std.testing.expectEqual(Phase.committed, e.rec.phase);
    try std.testing.expectEqual(@as(usize, 0), h.sim.opCount(.update_restore));

    // The console asks for the way back. One request carries both halves of it: the bytes and the
    // process, which used to be two calls with a place to die in between.
    try std.testing.expectEqual(Reason.operator_requested, e.restore(.operator_requested, 2300));
    try std.testing.expectEqual(Phase.restored, e.rec.phase);
    try std.testing.expect(e.restore_ran);
    try std.testing.expectEqual(@as(usize, 1), h.sim.opCount(.update_restore));
    try std.testing.expectEqual(@as(usize, 1), h.sim.restore_restarts);
    try std.testing.expectEqualStrings(&digestHex(&factoryBytes()), &h.liveDigestHex());
    // The authoritative counter is not rewound by a rollback, so the same release cannot come back
    // by itself: the device refuses it as a replay until an operator offers a newer one.
    const k = h.knownFile() orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(m.counter, k.counter);
    try std.testing.expectEqual(@as(u32, 1), k.restores);
    const on_disk = h.recorded() orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(Phase.restored, on_disk.phase);
    try std.testing.expectEqual(Reason.operator_requested, on_disk.reason);
}

test "a rollback cannot cut in front of a transaction that owns the device" {
    var h = Harness{};
    try h.init("restore-busy");
    var e = h.engine();
    const m = try toPending(&e);
    h.candidate(&m);
    h.sim.root = .running;
    try std.testing.expectEqual(Reason.ok, e.approve(2000));
    try std.testing.expectEqual(Phase.trial, e.rec.phase);
    // root holds the device for the whole transaction, so it refuses to have a rollback interleaved
    // with it. Refused is the truth; claiming a rollback the device did not perform would not be.
    h.sim.restore_effect = .refused;
    try std.testing.expectEqual(Reason.busy, e.restore(.operator_requested, 2100));
    try std.testing.expect(!e.restore_ran);
    try std.testing.expectEqual(Phase.trial, e.rec.phase);
    try std.testing.expectEqualStrings(m.digestText(), &h.liveDigestHex());
    // The transaction goes on owning the device, and the record still says so.
    try h.rootCommit();
    try std.testing.expectEqual(Reason.ok, e.tick(2102 + app.probe_interval_ms));
    try std.testing.expectEqual(Phase.committed, e.rec.phase);
    const k = h.knownFile() orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(m.counter, k.counter);
    try std.testing.expectEqual(@as(u32, 0), k.restores);
}

test "a second refusal does not inherit the first rollback's success" {
    // The shape an operator actually walks into: the device rolled back once, so a `restored`
    // record is what it holds. Then the factory copy disappears (a wiped overlay, a reflash that
    // did not keep /rom) and someone asks for the way back again. The refusal has to read as a
    // refusal: the leftover record says the opposite, and it stays on screen either way.
    var h = Harness{};
    try h.init("restale");
    var e = h.engine();
    const m = try toPending(&e);
    h.candidate(&m);
    h.sim.root = .unhealthy;
    try std.testing.expectEqual(Reason.ok, e.approve(2100));
    // root restored the device by itself; the manager learns it from the published evidence and
    // performs no rollback of its own.
    try std.testing.expectEqual(Reason.health_failed, e.tick(2100 + app.probe_interval_ms));
    try std.testing.expectEqual(Phase.restored, e.rec.phase);
    try std.testing.expect(!e.restore_ran);
    try std.testing.expectEqual(@as(usize, 0), h.sim.opCount(.update_restore));

    // The safety net is gone. Asking again is refused, and the device changes nothing at all.
    sys.remove(h.factory);
    try std.testing.expectEqual(Reason.factory_missing, e.restore(.operator_requested, 9100));
    try std.testing.expect(!e.restore_ran);
    // History survives a refusal: the device did not roll back again, so it must not claim it
    // failed to, and it must not overwrite the record that explains why the factory bytes run.
    try std.testing.expectEqual(Phase.restored, e.rec.phase);
    try std.testing.expectEqual(@as(usize, 0), h.sim.opCount(.update_restore));
    const k = h.knownFile() orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(@as(u32, 1), k.restores);
}

test "silence from the root script is not evidence" {
    for ([_]bool{ true, false }) |skip| {
        var h = Harness{};
        try h.init(if (skip) "silent-1" else "silent-2");
        var e = h.engine();
        const m = try toPending(&e);
        h.candidate(&m);
        // Either the script never wrote its report, or it wrote one that says it failed. In both
        // cases the transaction is not trusted: nothing was announced, so the candidate stays
        // staged and uninstalled, and the device is still running the factory application.
        h.sim.root = .silent;
        h.sim.skip_report = skip;
        h.sim.report_result = "failed";
        try std.testing.expectEqual(Reason.helper_failed, e.approve(2000));
        try std.testing.expectEqual(Phase.pending, e.rec.phase);
        try std.testing.expectEqualStrings(&digestHex(&factoryBytes()), &h.liveDigestHex());
        try std.testing.expectEqual(@as(u64, 0), e.known.counter);
        try std.testing.expectEqual(@as(?KnownGood, null), h.knownFile());
    }
}

test "a commit the manager cannot prove is not a commit" {
    var h = Harness{};
    try h.init("lying-report");
    var e = h.engine();
    const m = try toPending(&e);
    h.candidate(&m);
    h.sim.root = .committed;
    // The helper claims a transaction completed and publishes a journal that agrees with itself, but
    // the bytes it installed are not the ones the manifest signed. Root's own counter is what says
    // so, and a commit that does not name this release can never be written as known-good.
    h.sim.install_from = h.factory;
    try std.testing.expectEqual(Reason.ok, e.approve(2000));
    try std.testing.expectEqual(Reason.recovery_required, e.tick(2000 + app.probe_interval_ms));
    try std.testing.expectEqual(Phase.failed, e.rec.phase);
    try std.testing.expectEqual(Reason.recovery_required, e.rec.reason);
    const live_hex = h.liveDigestHex();
    try std.testing.expect(!std.mem.eql(u8, live_hex[0..], m.digestText()));
    try std.testing.expectEqual(@as(?KnownGood, null), h.knownFile());
    try std.testing.expectEqual(@as(u64, 0), e.known.counter);
    // And the machine stops asking: an unprovable state is reported, not retried into a success.
    try std.testing.expectEqual(@as(usize, 0), h.sim.opCount(.update_restore));
}

test "a counter that names an older release is never accepted as this commit" {
    var h = Harness{};
    try h.init("wrong-counter");
    var e = h.engine();
    const m = try toPending(&e);
    h.candidate(&m);
    h.sim.root = .committed;
    try std.testing.expectEqual(Reason.ok, e.approve(2000));
    // The published commit is real, but the authoritative record behind it names a different
    // counter: two root files that disagree mean root cannot say what happened.
    h.sim.seq += 1;
    var buf: [512]u8 = undefined;
    const older = Sim.recordOf(h.factory, m.counter - 1, "1.9.9") orelse return error.TestUnexpectedResult;
    h.sim.publishCounter(&older);
    const text = verify.formatRecord(&older, &buf) catch return error.TestUnexpectedResult;
    try std.testing.expect(text.len > 0);
    const deadline = e.rec.deadline_ms;
    try std.testing.expectEqual(Reason.ok, e.tick(2000 + app.probe_interval_ms));
    try std.testing.expectEqual(Phase.trial, e.rec.phase);
    try std.testing.expectEqual(@as(?KnownGood, null), h.knownFile());
    try std.testing.expectEqual(Reason.recovery_required, e.tick(deadline));
    try std.testing.expectEqual(Phase.failed, e.rec.phase);
    try std.testing.expectEqual(@as(?KnownGood, null), h.knownFile());
}

test "approve re-verifies the staged digest before calling the helper" {
    // Staging verified the digest at reception, but flash corruption or a writer
    // can still change the bytes before approval.
    var h = Harness{};
    try h.init("approve-redigest");
    var e = h.engine();
    _ = try toPending(&e);
    // The staged file is now the correct candidate bytes and the record says pending.
    // Tamper with the staged file: same size, different content.
    var junk: [test_candidate_size]u8 = undefined;
    @memset(junk[0..], 'Z');
    try sys.writePrivateFile(h.stage_file, junk[0..]);
    // approve() must refuse before calling the helper: the size matches but the digest
    // does not, and the manager's own re-hash is the gate.
    try std.testing.expectEqual(Reason.digest_mismatch, e.approve(2000));
    // The helper was never called: the refusal happened before the privileged step.
    try std.testing.expectEqual(@as(usize, 0), h.sim.opCount(.update_trial));
    // The live file is still the factory app: nothing was activated.
    try std.testing.expectEqualStrings(&digestHex(&factoryBytes()), &h.liveDigestHex());
    // And a different size is still caught by the size check first, before the digest.
    h.init("approve-redigest-size") catch {};
    var e2 = h.engine();
    _ = try toPending(&e2);
    try sys.writePrivateFile(h.stage_file, junk[0..100]); // wrong size
    try std.testing.expectEqual(Reason.size_mismatch, e2.approve(3000));
    try std.testing.expectEqual(@as(usize, 0), h.sim.opCount(.update_trial));
}

test "a candidate the root probe refuses is restored by root, and recorded by the manager" {
    var h = Harness{};
    try h.init("unhealthy");
    var e = h.engine();
    const m = try toPending(&e);
    h.candidate(&m);
    h.sim.root = .unhealthy;
    try std.testing.expectEqual(Reason.ok, e.approve(2000));
    try std.testing.expectEqual(Reason.health_failed, e.tick(2000 + app.probe_interval_ms));
    try std.testing.expectEqual(Phase.restored, e.rec.phase);
    try std.testing.expectEqualStrings(&h.liveDigestHex(), &digestHex(&factoryBytes()));
    // The whole trial, including the restarts, happened on the root side. The manager made one
    // request and then read an answer: R12's sampler is the only thing that decided any of this, and
    // it runs where the candidate is, not here.
    const want_ops = [_]helper.Op{ .update_trial, .update_status };
    try std.testing.expectEqual(want_ops.len, h.sim.call_count);
    for (want_ops[0..], 0..) |want, i| try std.testing.expectEqual(want, h.sim.calls[i]);
    try std.testing.expectEqual(@as(usize, 0), h.sim.opCount(.restart_app));
    try std.testing.expectEqual(@as(usize, 0), h.sim.opCount(.update_restore));
    try std.testing.expectEqual(@as(usize, 2), h.sim.restore_restarts);
    try std.testing.expectEqual(@as(u64, 1), e.rec.trial_seq);

    // Rollback does not rewrite the security counter: the failed release cannot be replayed
    // with a newer timestamp, and the device records that it had to restore.
    const k = h.knownFile() orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(@as(u64, 0), k.counter);
    try std.testing.expectEqual(@as(u32, 1), k.restores);
    try std.testing.expect(k.factory);
    try std.testing.expectEqual(@as(u64, 0), h.stagedSize());
}

test "a transaction that stops answering ends stalled, never committed" {
    var h = Harness{};
    try h.init("stalled");
    var e = h.engine();
    const m = try toPending(&e);
    h.candidate(&m);
    h.sim.root = .running;
    try std.testing.expectEqual(Reason.ok, e.approve(2000));
    // Before the next poll is due, and before the budget runs out: nothing decided yet.
    try std.testing.expectEqual(Reason.ok, e.tick(2000 + 1));
    try std.testing.expectEqual(Phase.trial, e.rec.phase);
    try std.testing.expectEqual(@as(u32, 0), e.rec.samples);
    // Past the budget root was given: that is not a commit and not a rollback. The record stays in
    // the one phase that keeps a second update from being staged onto a device somebody may still
    // own, and it says what is true: the transaction stopped answering.
    try std.testing.expectEqual(Reason.trial_stalled, e.tick(2000 + app.trial_budget_ms));
    try std.testing.expectEqual(Phase.trial, e.rec.phase);
    try std.testing.expectEqual(@as(?KnownGood, null), h.knownFile());
    const on_disk = h.recorded() orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(Phase.trial, on_disk.phase);
    try std.testing.expectEqual(Reason.trial_stalled, on_disk.reason);

    // root then admits it cannot prove the device. The manager asks it to restore, a bounded number
    // of times, and only then says so out loud.
    h.sim.restore_effect = .recovery;
    var now: u64 = 2000 + app.trial_budget_ms + app.probe_interval_ms;
    var guard: usize = 0;
    while (e.rec.phase == .trial and guard < 40) : (guard += 1) {
        _ = e.tick(now);
        now += app.probe_interval_ms;
    }
    try std.testing.expectEqual(Phase.failed, e.rec.phase);
    try std.testing.expectEqual(Reason.recovery_required, e.rec.reason);
    // Exactly the bound, no more: a console polling forever must not be able to spawn unbounded
    // privileged work.
    try std.testing.expectEqual(@as(u32, app.trial_restore_retries), e.rec.attempts);
    try std.testing.expectEqual(@as(usize, app.trial_restore_retries), h.sim.opCount(.update_restore));
    try std.testing.expectEqual(@as(?KnownGood, null), h.knownFile());
}

test "a stalled transaction that root later recovers is closed as a rollback" {
    var h = Harness{};
    try h.init("stalled-recover");
    var e = h.engine();
    const m = try toPending(&e);
    h.candidate(&m);
    h.sim.root = .running;
    try std.testing.expectEqual(Reason.ok, e.approve(2000));
    try std.testing.expectEqual(Reason.trial_stalled, e.tick(2000 + app.trial_budget_ms));
    // root comes back and publishes the restoration it performed on its own.
    h.sim.announce(.restored, .interrupted, null);
    try std.testing.expectEqual(Reason.reboot_during_probation, e.tick(2000 + app.trial_budget_ms + app.probe_interval_ms));
    try std.testing.expectEqual(Phase.restored, e.rec.phase);
    try std.testing.expectEqual(@as(u32, 1), e.known.restores);
    // A rollback needs no counter to move: the release that failed is still refused by policy, and
    // the device is back on the application that shipped with it.
    try std.testing.expectEqual(@as(u64, 0), e.known.counter);
    try std.testing.expectEqual(@as(usize, 0), h.sim.opCount(.update_restore));
}

test "a reboot during a transaction is closed by root's answer, not a second opinion" {
    var h = Harness{};
    try h.init("reboot");
    var e = h.engine();
    const m = try toPending(&e);
    h.candidate(&m);
    h.sim.root = .running;
    try std.testing.expectEqual(Reason.ok, e.approve(2000));
    const deadline = e.rec.deadline_ms;

    // The device lost power with the candidate installed and no durable commit. Root's boot
    // reconciliation ran first: it refuses to boot unproven overlay bytes, so it restored the factory
    // application and rewrote its journal for this boot. The manager does not re-judge a candidate
    // after a reboot -- judging was the transaction's job, and the process that did it is gone.
    h.sim.boot = "boot-bbbb";
    h.sim.announce(.restored, .interrupted, null);
    try h.putLive(&factoryBytes());
    var e2 = h.engine();
    e2.boot = "boot-bbbb";
    try std.testing.expectEqual(Reason.ok, e2.load());
    try std.testing.expectEqual(Phase.trial, e2.rec.phase);
    const r = reconcile(&e2, 500, false);
    try std.testing.expectEqual(Reason.reboot_during_probation, r.settled);
    try std.testing.expectEqual(Phase.restored, e2.rec.phase);
    try std.testing.expectEqual(@as(u32, 1), e2.known.restores);
    // The deadline belonged to the boot that measured it and is gone with it: nothing of that window
    // was carried into this one.
    try std.testing.expect(deadline > 500);
    try std.testing.expectEqual(Reason.reboot_during_probation, e2.rec.reason);
    try std.testing.expectEqualStrings("boot-bbbb", e2.rec.bootText());

    // The other half of the same story: the commit had become durable just before power was lost.
    // Root boots those bytes because its own record names them, and the manager closes its record as
    // a commit from that evidence rather than from the journal's word alone.
    var j = Harness{};
    try j.init("reboot-committed");
    var je = j.engine();
    const jm = try toPending(&je);
    j.candidate(&jm);
    j.sim.root = .committed;
    try std.testing.expectEqual(Reason.ok, je.approve(2000));
    try std.testing.expectEqual(Reason.ok, je.tick(2000 + app.probe_interval_ms));
    try std.testing.expectEqual(Phase.committed, je.rec.phase);
    // A reboot after the commit: the record is already gone, so this boot has nothing to reconcile.
    var je2 = j.engine();
    try std.testing.expectEqual(Reason.ok, je2.load());
    try std.testing.expectEqual(Phase.none, je2.rec.phase);
    try std.testing.expectEqual(jm.counter, je2.known.counter);
    try std.testing.expectEqual(@as(usize, 0), j.sim.opCount(.update_restore));
}

test "a restart of the manager keeps observing the transaction root owns" {
    var h = Harness{};
    try h.init("resume");
    var e = h.engine();
    const m = try toPending(&e);
    h.candidate(&m);

    // Kill the process at the point of no return: the file says what it was doing, and the bytes on
    // disk still hash to what the manifest signed.
    var e2 = h.engine();
    try std.testing.expectEqual(Reason.ok, e2.load());
    try std.testing.expectEqual(Phase.pending, e2.rec.phase);
    try std.testing.expectEqualStrings(m.digestText(), e2.rec.digestText());
    try std.testing.expectEqualStrings(m.version.text(), e2.rec.versionText());
    try std.testing.expectEqual(m.counter, e2.rec.counter);
    try std.testing.expectEqualStrings(e.rec.idText(), e2.rec.idText());
    // Approval is still manual after the restart, and it still dispatches exactly one transaction.
    h.sim.root = .running;
    try std.testing.expectEqual(Reason.ok, e2.approve(9000));
    try std.testing.expectEqual(Phase.trial, e2.rec.phase);
    const deadline = e2.rec.deadline_ms;

    // The manager dies again and comes back. root still owns the device, so observation resumes in
    // this boot: the same transaction, the same window, and no second dispatch.
    var e3 = h.engine();
    try std.testing.expectEqual(Reason.ok, e3.load());
    try std.testing.expectEqual(Phase.trial, e3.rec.phase);
    try std.testing.expect(reconcile(&e3, 10000, true) == .continuing);
    try std.testing.expectEqual(Phase.trial, e3.rec.phase);
    try std.testing.expectEqual(deadline, e3.rec.deadline_ms);
    try std.testing.expectEqual(@as(usize, 1), h.sim.opCount(.update_trial));

    // root then proves the candidate, and the restarted manager closes its record from that answer.
    // Resuming scheduled the next observation, so this is the first poll that is actually due.
    try h.rootCommit();
    try std.testing.expectEqual(Reason.ok, e3.tick(12000));
    try std.testing.expectEqual(Phase.committed, e3.rec.phase);
    try std.testing.expectEqualStrings(m.digestText(), &h.liveDigestHex());
    const k = h.knownFile() orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(m.counter, k.counter);

    // Killed again, after the commit: the known-good record is what survives, and there is nothing
    // left to roll back.
    var e4 = h.engine();
    try std.testing.expectEqual(Reason.ok, e4.load());
    try std.testing.expectEqual(Phase.none, e4.rec.phase);
    try std.testing.expectEqual(m.counter, e4.known.counter);
}

test "a manager that dies mid-transaction never leaves the candidate unowned" {
    // The failure R03 is about: the process that asked for an update is not the process that has to
    // finish it. root's transaction outlives the manager here, and the new manager closes its own
    // record from root's published evidence instead of guessing from what it remembers.
    var h = Harness{};
    try h.init("orphan");
    var e = h.engine();
    const m = try toPending(&e);
    h.candidate(&m);
    h.sim.root = .running;
    try std.testing.expectEqual(Reason.ok, e.approve(3000));
    try std.testing.expectEqualStrings(m.digestText(), &h.liveDigestHex());
    // The first poll is where root's number enters the record: the manager adopts the sequence root
    // published, it never counts observations as transactions.
    try std.testing.expectEqual(Reason.ok, e.tick(3000 + app.probe_interval_ms));
    const seq = e.rec.trial_seq;
    try std.testing.expectEqual(@as(u64, 1), seq);

    var e2 = h.engine();
    try std.testing.expectEqual(Reason.ok, e2.load());
    try std.testing.expectEqual(Phase.trial, e2.rec.phase);
    // root's answer arrived while nobody was watching: a terminal state is still an answer.
    h.sim.root = .unhealthy;
    h.sim.announce(.restored, .unhealthy, null);
    try h.putLive(&factoryBytes());
    const r = reconcile(&e2, 3500, false);
    try std.testing.expectEqual(Reason.health_failed, r.settled);
    try std.testing.expectEqual(Phase.restored, e2.rec.phase);
    try std.testing.expectEqual(@as(usize, 1), h.sim.opCount(.update_trial));
    try std.testing.expectEqual(@as(usize, 0), h.sim.opCount(.update_restore));
    try std.testing.expectEqual(@as(u64, 0), e2.known.counter);
    // The sequence it reports is the one root published, not one the manager invented or kept from
    // its own dispatch: the record was closed by root's answer, at root's number.
    try std.testing.expectEqual(h.sim.seq, e2.rec.trial_seq);
    try std.testing.expect(seq < e2.rec.trial_seq);
}

test "an older record's activation phases read as one transaction" {
    // R03 retired the two manager-owned steps. A device interrupted inside one of them must not come
    // back with an unreadable journal and a wedged updater: what such a record describes is exactly
    // one in-flight root-owned transaction, so that is what the phase has to read as.
    for ([_][]const u8{ "activating", "probation" }) |legacy| {
        var h = Harness{};
        try h.init("legacy");
        var pb: [192]u8 = undefined;
        const p = sys.joinInto(&pb, h.dir, app.update_txn_file_name) catch return error.TestUnexpectedResult;
        var buf: [384]u8 = undefined;
        var cand_bytes = candidateBytes();
        const cand_hex = digestHex(&cand_bytes);
        const text = try std.fmt.bufPrint(&buf, "ghm-upd v=1\nphase={s}\nsource=upload\nversion=2.0.0\ncounter=2000001\ndigest={s}\nsize={d}\nreceived={d}\nid=00112233445566778899aabbccddeeff\ncreated_ms=1000\nstaged_ms=1200\napproved_ms=1300\ndeadline_ms=99000\nnext_ms=1500\nboot=boot-aaaa\nhealthy=1\nattempts=0\nreason=ok\nwrites=1\n", .{ legacy, cand_hex[0..], @as(u64, test_candidate_size), @as(u64, test_candidate_size) });
        try sys.writePrivateFile(p, text);
        var store: [app.max_update_file_bytes]u8 = undefined;
        const back = try parseRecord(&store, text);
        try std.testing.expectEqual(Phase.trial, back.phase);
        try std.testing.expect(back.phase.activated());
        try std.testing.expect(back.phase.live());
        // The wire key is history, so it has to survive being read: this is the record whose
        // candidate root may still be committing.
        try std.testing.expectEqual(@as(u64, 1), back.trial_seq);
        // And the machine loads it and keeps observing rather than calling it corruption.
        var e = h.engine();
        try std.testing.expectEqual(Reason.ok, e.load());
        try std.testing.expectEqual(Phase.trial, e.rec.phase);
        try std.testing.expectEqual(@as(u64, 1), e.rec.trial_seq);
    }
}

test "a corrupt record keeps the machine closed" {
    var h = Harness{};
    try h.init("corrupt");
    var pb: [192]u8 = undefined;
    const p = sys.joinInto(&pb, h.dir, app.update_txn_file_name) catch return error.TestUnexpectedResult;
    const garbage = "ghm-upd v=1\nphase=pending\ndigest=not-hex\n";
    try sys.writePrivateFile(p, garbage);

    var e = h.engine();
    try std.testing.expectEqual(Reason.record_corrupt, e.load());
    try std.testing.expect(e.corrupt);
    const m = Harness.manifestFor(test_candidate_size);
    try std.testing.expectEqual(Reason.record_corrupt, e.begin(&m, .upload, Harness.gate(test_candidate_size), 1000));
    // The uninterpretable file is still there, byte for byte: an operator can read what the
    // device was told, instead of finding a record this version overwrote.
    var store: [app.max_update_file_bytes]u8 = undefined;
    const back = sys.readSmallFile(p, &store) catch return error.TestUnexpectedResult;
    try std.testing.expectEqualStrings(garbage, back);
    try std.testing.expectEqual(@as(usize, 0), h.sim.call_count);
}

test "reconcile maps every phase a reboot can leave behind" {
    var h = Harness{};
    try h.init("reconcile");
    var e = h.engine();
    const m = try toPending(&e);
    h.candidate(&m);
    const factory = digestHex(&factoryBytes());

    // staging: half-received bytes are never a candidate
    e.discard();
    try std.testing.expectEqual(Reason.ok, e.begin(&m, .upload, Harness.gate(test_candidate_size), 1000));
    try std.testing.expectEqual(Reason.ok, e.acceptChunk(0, candidateBytes()[0..10]));
    var r = reconcile(&e, 5000, false);
    try std.testing.expectEqual(@as(Reason, .busy), r.discarded);
    try std.testing.expectEqual(@as(?Record, null), h.recorded());
    try std.testing.expectEqual(@as(u64, 0), h.stagedSize());

    // pending: the bytes survived, so the operator's decision can too
    e.discard();
    _ = try toPending(&e);
    r = reconcile(&e, 6000, false);
    try std.testing.expect(r == .pending);
    try std.testing.expectEqual(Phase.pending, e.rec.phase);
    // ... unless what is on disk no longer hashes to what was signed
    try sys.writePrivateFile(h.stage_file, "tampered");
    r = reconcile(&e, 6100, false);
    try std.testing.expectEqual(@as(Reason, .size_mismatch), r.discarded);

    // A transaction was dispatched and root never answered: nothing installed, nothing to roll back.
    // Note the difference from a refusal: root said it had taken the job (the report is ok), so the
    // manager recorded `trial`, and it is the *reboot* that finds no journal behind it.
    e.discard();
    _ = try toPending(&e);
    h.sim.root = .silent;
    h.sim.skip_report = false;
    h.sim.report_result = "ok";
    try std.testing.expectEqual(Reason.ok, e.approve(6200));
    try std.testing.expectEqual(Phase.trial, e.rec.phase);
    r = reconcile(&e, 6300, false);
    try std.testing.expectEqual(@as(Reason, .helper_failed), r.aborted);
    try std.testing.expectEqualStrings(&factory, &h.liveDigestHex());
    // The attempt stays visible: `failed`, with the reason, on disk. A boot that erased it would
    // leave the operator with a console that says "nothing happened" about an update that nearly
    // happened, and a stale candidate occupying flash that nothing refers to any more.
    try std.testing.expectEqual(Phase.failed, e.rec.phase);
    try std.testing.expectEqual(Reason.helper_failed, e.rec.reason);
    const kept = h.recorded() orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(Phase.failed, kept.phase);
    try std.testing.expectEqual(@as(u64, 0), h.stagedSize());
    // Closed does not mean stuck: the next release can still be offered from here.
    try std.testing.expectEqual(Reason.ok, e.begin(&m, .upload, Harness.gate(test_candidate_size), 6400));

    // A dispatched transaction root is still running: observation continues in this boot, and the
    // window is not reopened.
    e.discard();
    _ = try toPending(&e);
    h.sim.root = .running;
    h.sim.skip_report = false;
    try std.testing.expectEqual(Reason.ok, e.approve(7000));
    const trial_deadline = e.rec.deadline_ms;
    r = reconcile(&e, 7100, true);
    try std.testing.expect(r == .continuing);
    try std.testing.expectEqual(Phase.trial, e.rec.phase);
    try std.testing.expectEqual(trial_deadline, e.rec.deadline_ms);

    // The candidate is live and root has no transaction record for it at all: the worst case the
    // review describes, an unproven binary with nobody keeping evidence. A rollback has to happen
    // before anything else is possible, and the manager cannot make the device look proven.
    e.discard();
    _ = try toPending(&e);
    h.sim.root = .running;
    try std.testing.expectEqual(Reason.ok, e.approve(8000));
    sys.remove(h.status);
    sys.remove(h.journal);
    r = reconcile(&e, 8100, true);
    try std.testing.expectEqual(@as(Reason, .recovery_required), r.needs_restore);
    // `restoring`, not `trial`: the record now describes an operation the manager asked root to
    // perform and has not seen an answer for. It is still a live phase, so a second update cannot be
    // staged onto a device whose state is being repaired.
    try std.testing.expectEqual(Phase.restoring, e.rec.phase);
    try std.testing.expect(e.rec.phase.live());
    // The restore is root's to perform; the manager asked and the device came back.
    h.sim.restore_effect = .restored;
    try std.testing.expectEqual(Reason.recovery_required, e.restore(.recovery_required, 8200));
    try std.testing.expectEqual(Phase.restored, e.rec.phase);
    try std.testing.expectEqualStrings(&h.liveDigestHex(), &digestHex(&factoryBytes()));
    // A finished rollback is history, and boot is where it becomes history rather than state: the
    // console goes back to idle and the durable record goes with it, while the count of rollbacks
    // this device has needed stays written down. Keeping `restored` on screen would make a recovery
    // from last month indistinguishable from one still being watched.
    r = reconcile(&e, 8300, false);
    try std.testing.expectEqual(Reason.recovery_required, r.discarded);
    try std.testing.expectEqual(Phase.none, e.rec.phase);
    try std.testing.expectEqual(@as(?Record, null), h.recorded());
    try std.testing.expectEqual(@as(u32, 1), e.known.restores);
    // Idle, and the refused release can be offered again: rolling back did not wind the counter
    // forward, so the block comes from the operator re-arming it, not from the machine.
    try std.testing.expectEqual(Reason.ok, e.begin(&m, .upload, Harness.gate(test_candidate_size), 8400));

    // committed: known-good was already written; there is nothing left to do
    e.discard();
    _ = try toPending(&e);
    h.sim.root = .committed;
    try std.testing.expectEqual(Reason.ok, e.approve(9000));
    try std.testing.expectEqual(Reason.ok, e.tick(9000 + app.probe_interval_ms));
    try std.testing.expectEqual(Phase.committed, e.rec.phase);
    r = reconcile(&e, 12000, true);
    try std.testing.expect(r == .discarded);
    try std.testing.expectEqual(@as(?Record, null), h.recorded());
    try std.testing.expectEqual(m.counter, e.known.counter);
}
// ---------------------------------------------------------------------------
// the release paths: signed bundles and the fetch loop
// ---------------------------------------------------------------------------

const unit_anchor_path = "/tmp/opencode/ghm-unit-release-anchor.pub";
const unit_anchor_id = "ghm-unit-release";

/// Replaces the first (and only) occurrence of `old`. The result is the exact bytes that get
/// signed, so a test that tampers with one number is tampering with the document rather than
/// with a parsed copy of it.
fn swap(dst: []u8, text: []const u8, old: []const u8, new: []const u8) ![]const u8 {
    var at: ?usize = null;
    var i: usize = 0;
    while (i + old.len <= text.len) : (i += 1) {
        if (std.mem.eql(u8, text[i .. i + old.len], old)) {
            if (at != null) return error.Multiple;
            at = i;
        }
    }
    const atx = at orelse return error.NotFound;
    const out_len = text.len - old.len + new.len;
    if (out_len > dst.len) return error.NoSpace;
    @memcpy(dst[0..atx], text[0..atx]);
    @memcpy(dst[atx..][0..new.len], new);
    @memcpy(dst[atx + new.len ..][0 .. text.len - atx - old.len], text[atx + old.len ..]);
    return dst[0..out_len];
}

fn seedByte(v: u8) [32]u8 {
    var s: [32]u8 = undefined;
    @memset(&s, v);
    return s;
}

/// A harness whose device identity matches the sample release, with a throwaway anchor adopted
/// for signing. Every field set here is a startup fact in production: the point of the exercise
/// is that policy is compared against the device, never against the document.
fn deviceEngine(h: *Harness, seed: u8) !Engine {
    trust.resetExtras();
    var e = h.engine();
    const pair = try trust.testKeyPair(seedByte(seed));
    try std.testing.expect(trust.adoptThrowawayAnchor(&pair, unit_anchor_path, unit_anchor_id) != null);
    e.target = "mips-linux-musl-mips32r2-softfloat";
    e.model = "cz-taw1b";
    e.channel = .stable;
    e.base_version = "1.4.0";
    e.manager_version = "0.4.0";
    e.free_bytes = 8 * 1024 * 1024;
    return e;
}

/// The published manifest for the bytes this harness stages: the real size and digest of the
/// candidate, this device's target and model, the anchor id the test adopted, and a signature
/// over exactly those bytes.
fn releaseDoc(
    dst: []u8,
    work: []u8,
    pair: *const std.crypto.sign.Ed25519.KeyPair,
    sig: *[trust.sig_bytes]u8,
) ![]const u8 {
    const cand = candidateBytes();
    const hex = digestHex(cand[0..]);
    var b1: [64]u8 = undefined;
    var b2: [32]u8 = undefined;
    var b3: [88]u8 = undefined;
    const key_field = try std.fmt.bufPrint(&b1, "\"key\":\"{s}\"", .{unit_anchor_id});
    const size_field = try std.fmt.bufPrint(&b2, "\"size\":{d}", .{cand.len});
    const digest_field = try std.fmt.bufPrint(&b3, "\"sha256\":\"{s}\"", .{&hex});

    var text = try swap(work, manifest.sample, "\"key\":\"ghm-release-2026-a\"", key_field);
    // Each step re-renders into the same working buffer, so the pieces have to be copied out
    // one at a time: an in-place shorten would overlap the text still being read.
    var mid: [1200]u8 = undefined;
    text = try swap(&mid, text, "\"size\":1687460", size_field);
    if (text.len > dst.len) return error.NoSpace;
    @memcpy(dst[0..text.len], text);
    text = try swap(work, dst[0..text.len], "\"sha256\":\"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\"", digest_field);
    if (text.len > dst.len) return error.NoSpace;
    @memcpy(dst[0..text.len], text);
    sig.* = try trust.signWithThrowawayKey(pair, dst[0..text.len]);
    return dst[0..text.len];
}

fn stageExists(h: *const Harness) bool {
    return sys.fileSize(h.stage_file) != null;
}

test "an operator's signed bundle is the whole upload path" {
    var h = Harness{};
    try h.init("bundle");
    defer trust.resetExtras();
    defer sys.remove(unit_anchor_path);
    var e = try deviceEngine(&h, 0x51);
    const pair = try trust.testKeyPair(seedByte(0x51));

    var doc: [1200]u8 = undefined;
    var work: [1200]u8 = undefined;
    var sig: [trust.sig_bytes]u8 = undefined;
    const text = try releaseDoc(&doc, &work, &pair, &sig);

    try std.testing.expectEqual(Reason.ok, acceptBundle(&e, text, sig, 1000));
    try std.testing.expectEqual(Phase.staging, e.rec.phase);
    try std.testing.expectEqual(Source.upload, e.rec.source);
    try std.testing.expectEqual(@as(u64, test_candidate_size), e.rec.size);
    // The record exists before a byte of the artifact is written: everything after this point is
    // recoverable from disk, which is the property the kill tests depend on.
    const rec = h.recorded() orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualStrings(e.rec.digestText(), rec.digestText());
    try std.testing.expectEqual(@as(u64, test_candidate_size), rec.size);
    try std.testing.expectEqual(Phase.staging, rec.phase);

    const cand = candidateBytes();
    var off: usize = 0;
    while (off < cand.len) {
        const n = @min(app.upload_chunk_bytes, cand.len - off);
        try std.testing.expectEqual(Reason.ok, e.acceptChunk(off, cand[off .. off + n]));
        off += n;
    }
    try std.testing.expectEqual(Reason.ok, e.completeStaging(2000));
    try std.testing.expectEqual(Phase.pending, e.rec.phase);
    // Nothing has been installed yet: the live app is still the factory one.
    try std.testing.expect(!e.liveIsCandidate());
    // The bytes on disk, hashed again: the record's promise and the file must agree before an
    // operator is offered an approve button at all.
    var sd: [hex_len]u8 = undefined;
    try std.testing.expect(fileDigest(h.stage_file, &sd));
    try std.testing.expectEqualStrings(e.rec.digestText(), sd[0..]);
}

test "a bundle that is not for this device stages nothing" {
    var h = Harness{};
    try h.init("bundle_refused");
    defer trust.resetExtras();
    defer sys.remove(unit_anchor_path);
    var e = try deviceEngine(&h, 0x52);
    const pair = try trust.testKeyPair(seedByte(0x52));

    var doc: [1200]u8 = undefined;
    var work: [1200]u8 = undefined;
    var sig: [trust.sig_bytes]u8 = undefined;
    const text = try releaseDoc(&doc, &work, &pair, &sig);

    // One changed digit, signature untouched: this is a different document.
    var out: [1200]u8 = undefined;
    const tampered = try swap(&out, text, "\"counter\":200300", "\"counter\":200301");
    try std.testing.expectEqual(Reason.verify_failed, acceptBundle(&e, tampered, sig, 1000));
    try std.testing.expectEqualStrings("signature-invalid", e.verify_detail);
    try std.testing.expectEqual(Phase.none, e.rec.phase);
    try std.testing.expect(h.recorded() == null);

    // A correctly signed release for models this device is not. Re-signed, because the refusal
    // has to come from policy and not from the signature: this document is authentic and it is
    // still wrong for here, which is the whole reason a release names a target and a model.
    const off_model = try swap(&out, text, "\"models\":\"cz-taw1,cz-taw1b\"", "\"models\":\"cz-other\"");
    var msig: [trust.sig_bytes]u8 = undefined;
    msig = try trust.signWithThrowawayKey(&pair, off_model);
    try std.testing.expectEqual(Reason.verify_failed, acceptBundle(&e, off_model, msig, 1000));
    try std.testing.expectEqualStrings("model-mismatch", e.verify_detail);

    // A correctly signed release for another component: this device has no proven way back from
    // replacing the manager or the base, so it refuses rather than trusting the manifest.
    const manager_doc = try swap(&out, text, "\"component\":\"app\"", "\"component\":\"manager\"");
    var gsig: [trust.sig_bytes]u8 = undefined;
    gsig = try trust.signWithThrowawayKey(&pair, manager_doc);
    try std.testing.expectEqual(Reason.verify_failed, acceptBundle(&e, manager_doc, gsig, 1000));
    try std.testing.expectEqualStrings("component-unproven-recovery", e.verify_detail);
    try std.testing.expect(h.recorded() == null);

    // The same bytes, signed by a key the device no longer trusts. Revocation is a property of
    // the anchor list, so dropping the anchor has to change the answer for an identical bundle.
    trust.resetExtras();
    try std.testing.expectEqual(Reason.verify_failed, acceptBundle(&e, text, sig, 1000));
    try std.testing.expect(h.recorded() == null);

    // Malformed input is a refusal and never a partial parse.
    try std.testing.expectEqual(Reason.verify_failed, acceptBundle(&e, text[0..64], sig, 1000));
    try std.testing.expectEqual(Reason.bad_request, acceptBundle(&e, &.{}, sig, 1000));
    try std.testing.expect(h.recorded() == null);
}

test "the flash gate refuses a candidate that does not fit" {
    var h = Harness{};
    try h.init("bundle_gate");
    defer trust.resetExtras();
    defer sys.remove(unit_anchor_path);
    var e = try deviceEngine(&h, 0x53);
    const pair = try trust.testKeyPair(seedByte(0x53));
    var doc: [1200]u8 = undefined;
    var work: [1200]u8 = undefined;
    var sig: [trust.sig_bytes]u8 = undefined;
    const text = try releaseDoc(&doc, &work, &pair, &sig);

    // The gate is arithmetic on measured space, so both halves are checked against the number
    // the code computed rather than against a guess. Just short of it: refused. Just at it:
    // accepted.
    const g = Gate{ .free_bytes = 1, .artifact_bytes = test_candidate_size };
    const need = g.required();
    try std.testing.expect(need > test_candidate_size);
    e.free_bytes = need - 1;
    try std.testing.expectEqual(Reason.storage, acceptBundle(&e, text, sig, 1000));
    try std.testing.expect(h.recorded() == null);
    e.free_bytes = need;
    try std.testing.expectEqual(Reason.ok, acceptBundle(&e, text, sig, 1000));
    try std.testing.expect(h.recorded() != null);
    e.discard();

    // An operator cap refuses with room to spare: `--stage-limit` is a promise about this
    // device's flash that a signed manifest cannot talk its way past.
    e.discard();
    e.stage_limit_bytes = 512;
    e.free_bytes = 8 * 1024 * 1024;
    try std.testing.expectEqual(Reason.storage, acceptBundle(&e, text, sig, 1000));
    try std.testing.expect(h.recorded() == null);
    e.stage_limit_bytes = null;

    // Unmeasured free space is not a guess either: the engine measures the stage filesystem
    // itself, so a caller that forgets to set it cannot leave the gate open.
    e.free_bytes = null;
    try std.testing.expectEqual(Reason.ok, acceptBundle(&e, text, sig, 1000));
    const measured = e.free_bytes orelse return error.TestUnexpectedResult;
    try std.testing.expect(measured >= need);

    // And a stage directory that cannot be measured at all is a refusal rather than an
    // assumption that there is room.
    e.discard();
    e.stage_dir = "/tmp/opencode/ghm-unit-no-such-stage-dir";
    e.free_bytes = null;
    try std.testing.expectEqual(Reason.storage, acceptBundle(&e, text, sig, 1000));
    try std.testing.expect(h.recorded() == null);
}

test "the real device image cannot hold a candidate today" {
    // Measured numbers from docs/m3-config-recovery.md rather than a scenario: the shipped image
    // has 244 KiB of free overlay and the packed MIPS application is 1,687,460 bytes. A release
    // of that size cannot be staged on that image, and this asserts the gate says so - which is
    // why the base-image cutover (a smaller squashfs root, more overlay) is a prerequisite for
    // over-the-air updates rather than a nicety (docs/m4-ota.md §5).
    const g = Gate{
        .free_bytes = 244 * 1024,
        .artifact_bytes = 1_687_460,
    };
    const a = g.allowed();
    try std.testing.expect(!a.ok);
    try std.testing.expectEqual(@as(u64, 244 * 1024), a.available);
    try std.testing.expect(g.required() > a.available);
    // A 4 MiB candidate - the ceiling this manager will ever accept - needs even more, and the
    // ceiling itself is what keeps a hostile or mistaken manifest from asking for the whole flash.
    const big = Gate{ .free_bytes = 244 * 1024, .artifact_bytes = app.max_artifact_bytes };
    try std.testing.expect(!big.allowed().ok);
    // And with the post-cutover overlay the same artifact does fit, which is the other half of
    // the same measurement.
    // After the base-image cutover the same application does fit, without a second copy: the
    // rollback is the immutable factory binary in /rom, which costs nothing on the overlay.
    const after = Gate{
        .free_bytes = 2_400 * 1024,
        .artifact_bytes = 1_687_460,
        .keep_previous = false,
    };
    try std.testing.expectEqual(
        1_687_460 + app.update_flash_reserve_bytes +
            (app.update_erase_reserve_blocks + 1) * app.default_erase_block_bytes,
        after.required(),
    );
    try std.testing.expect(after.allowed().ok);
}

test "the release check is closed until the device can verify what it downloads" {
    var h = Harness{};
    try h.init("fetch_gate");
    defer trust.resetExtras();
    var e = try deviceEngine(&h, 0x54);

    // No real-time clock on this board, so a certificate chain cannot be validated: the GitHub
    // path stays off and the reason is reported instead of a failure later.
    try std.testing.expect(githubBlock(&e) != null);
    try std.testing.expectEqual(Reason.clock_unavailable, githubBlock(&e).?);
    try std.testing.expectEqual(Reason.clock_unavailable, startFetch(&e, &.{ .now = 1000 }));
    try std.testing.expect(!e.dl.active);

    e.clock_ok = true;
    // A clock without a trust anchor is no better: nothing can be verified about the peer.
    try std.testing.expectEqual(Reason.network_unverified, githubBlock(&e).?);
    try std.testing.expectEqual(Reason.network_unverified, startFetch(&e, &.{ .now = 1000 }));
    try std.testing.expect(!e.dl.active);

    e.ca_file = "/tmp/opencode/ghm-unit-release-ca.pem";
    try std.testing.expect(githubBlock(&e) == null);
    try std.testing.expectEqual(Reason.ok, startFetch(&e, &.{ .now = 1000 }));
    try std.testing.expect(e.dl.active);
    try std.testing.expectEqual(FetchStage.manifest, e.dl.stage);
    // The first thing this device asks for is known without asking it: the path is built from
    // pinned constants, not read from anywhere.
    try std.testing.expectEqualStrings(app.release_path_prefix ++ "latest/download/" ++ app.release_latest_manifest, e.dl.pathText());

    // A second press inside the interval is refused rather than repeated: a console that polls
    // must not turn a device with no route into a handshake per click.
    try std.testing.expectEqual(Reason.too_soon, startFetch(&e, &.{ .now = 1000 + app.release_check_min_interval_ms - 1 }));
    // And once a fetch is running, a new one is refused as busy rather than superseded.
    try std.testing.expectEqual(Reason.busy, startFetch(&e, &.{ .now = 1000 + app.release_check_min_interval_ms }));
    e.dl.active = false;
    try std.testing.expectEqual(Reason.ok, startFetch(&e, &.{ .now = 1000 + app.release_check_min_interval_ms }));
}

test "a stalled download leaves no candidate behind" {
    var h = Harness{};
    try h.init("fetch_stall");
    defer trust.resetExtras();
    var e = try deviceEngine(&h, 0x55);
    const pair = try trust.testKeyPair(seedByte(0x55));
    var doc: [1200]u8 = undefined;
    var work: [1200]u8 = undefined;
    var sig: [trust.sig_bytes]u8 = undefined;
    const text = try releaseDoc(&doc, &work, &pair, &sig);

    // Bytes are already arriving when the network dies.
    e.ca_file = "/tmp/opencode/ghm-unit-release-ca.pem";
    try std.testing.expectEqual(Reason.ok, acceptBundle(&e, text, sig, 1100));
    e.dl = .{ .active = true, .stage = .artifact, .host = app.release_hosts[0], .total = e.rec.size, .deadline_ms = 2000 };
    const cand = candidateBytes();
    try std.testing.expectEqual(Reason.ok, e.acceptChunk(0, cand[0..400]));
    try std.testing.expect(stageExists(&h));

    // Past the overall deadline: abandoned, staged bytes dropped, and the record says why. No
    // request, tick budget or server response can extend this.
    try std.testing.expectEqual(Reason.download_failed, fetchStep(&e, 2001));
    try std.testing.expect(!e.dl.active);
    try std.testing.expectEqual(Phase.failed, e.rec.phase);
    try std.testing.expect(!stageExists(&h));
    try std.testing.expectEqualStrings("download-failed", e.rec.reason.name());
    const rec = h.recorded() orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(Phase.failed, rec.phase);
}

test "a published manifest is judged exactly like an uploaded bundle" {
    var h = Harness{};
    try h.init("fetch_manifest");
    defer trust.resetExtras();
    var e = try deviceEngine(&h, 0x56);
    const pair = try trust.testKeyPair(seedByte(0x56));
    var doc: [1200]u8 = undefined;
    var work: [1200]u8 = undefined;
    var sig: [trust.sig_bytes]u8 = undefined;
    const text = try releaseDoc(&doc, &work, &pair, &sig);

    // What the two GETs would have produced, sitting in the engine's own buffers.
    e.clock_ok = true;
    e.ca_file = "/tmp/opencode/ghm-unit-release-ca.pem";
    try std.testing.expectEqual(Reason.ok, startFetch(&e, &.{ .now = 1000 }));
    @memcpy(e.sc.man[0..text.len], text);
    e.sc.man_len = text.len;
    @memcpy(&e.sc.sig, &sig);
    e.sc.sig_len = sig.len;

    try std.testing.expectEqual(Reason.ok, acceptManifest(&e, 1500));
    try std.testing.expectEqual(FetchStage.artifact, e.dl.stage);
    try std.testing.expectEqual(@as(u64, test_candidate_size), e.dl.total);
    try std.testing.expectEqual(Phase.staging, e.rec.phase);
    try std.testing.expectEqual(Source.github, e.rec.source);
    // The artifact path is derived from the verified manifest. Nothing the document can say
    // about a URL, a note or a filename moves this device to ask for different bytes.
    try std.testing.expect(std.mem.startsWith(u8, e.dl.pathText(), app.release_path_prefix ++ "download/v2.0.3/"));
    try std.testing.expectEqualStrings(app.release_asset_app, e.dl.pathText()[app.release_path_prefix.len + "download/v2.0.3/".len ..]);

    // A signature that did not arrive whole is not a candidate, whatever the manifest claims.
    e.sc.sig_len = sig.len - 1;
    try std.testing.expectEqual(Reason.verify_failed, acceptManifest(&e, 1600));
    try std.testing.expectEqual(Phase.failed, e.rec.phase);
    try std.testing.expect(!e.dl.active);
}

test "the downloader reaches no address a document chose" {
    const maps = [_]https.Mapping{.{ .host = "github.com", .ip = "127.0.0.1" }};
    const opts = https.Options{
        .ca_file = "",
        .verify = true,
        .resolves = &maps,
        .port = 1,
    };
    var sc: https.Scratch = .{};
    var got: usize = 0;
    const sink = https.Sink{ .ptr = @ptrCast(&got), .write = countSink };

    // Nothing is listening on 127.0.0.1:1, so this is as far as the transport is driven here: the
    // refusal happens at the connection, before a peer gets to say anything. The TLS, redirect and
    // range behaviour is covered against a real server in manager/tests/run.sh.
    const rep = https.fetch(&opts, "github.com", app.release_path_prefix ++ "latest/download/manifest-stable.json", null, null, sink, &sc);
    try std.testing.expectEqual(https.Reason.connect_failed, rep.reason);
    try std.testing.expectEqual(@as(usize, 0), got);

    // A host that is not the pinned release host is refused without resolving or connecting, and
    // a path outside the release tree never becomes a request line.
    try std.testing.expectEqual(https.Reason.host_not_allowed, https.fetch(&opts, "evil.example", "/x", null, null, sink, &sc).reason);
    try std.testing.expectEqual(https.Reason.path_invalid, https.fetch(&opts, "github.com", "/etc/shadow", null, null, sink, &sc).reason);
}

fn countSink(ctx: *anyopaque, bytes: []const u8) bool {
    const n: *usize = @ptrCast(@alignCast(ctx));
    n.* += bytes.len;
    return true;
}

test "the report is read from the path the manager was started with" {
    // The regression this exists for: `--update-report` (or its absence) decides which file holds the
    // root script's claim about what it did. If the parsed flag were dropped, the manager would keep
    // reading the packaged default while the operator believes it is reading a chosen path -- and
    // every dispatch would then be judged against a leftover report from some other run.
    var h = Harness{};
    try h.init("report-path");
    var e = h.engine();
    const m = try toPending(&e);
    h.candidate(&m);

    // The script writes its claim somewhere else: a path this manager instance was never told about.
    // Nothing is published about the transaction either, so the manager has a candidate on disk and
    // no evidence that anybody owns it -- the one case R03 leaves it no choice about.
    var stray_buf: [256]u8 = undefined;
    const stray = try std.fmt.bufPrint(&stray_buf, "{s}/other-report", .{h.root});
    sys.remove(stray);
    h.sim.report = stray;
    h.sim.publish = false;

    try std.testing.expectEqual(Reason.restore_failed, e.approve(2000));
    try std.testing.expectEqual(Phase.failed, e.rec.phase);
    try std.testing.expectEqual(Reason.restore_failed, e.rec.reason);
    // The candidate is off the slot: root did put the factory application back. What is refused is
    // the *claim*, not the bytes - a rollback this manager cannot read an answer for is a rollback
    // it may not report as done.
    try std.testing.expectEqualStrings(&digestHex(&factoryBytes()), &h.liveDigestHex());
    try std.testing.expect(sys.fileSize(stray) != null);
    try std.testing.expect(sys.fileSize(h.report) == null);
    try std.testing.expectEqual(@as(?KnownGood, null), h.knownFile());
    // The rollback is one root operation that also restarted the application, and none of the
    // decisions above read the stray file: the configured path is the only report this trusts.
    try std.testing.expectEqual(@as(usize, 1), h.sim.opCount(.update_restore));
    try std.testing.expectEqual(@as(usize, 1), h.sim.restore_restarts);

    // The same device and the same script, with the claim now landing where the manager was told to
    // look: the rollback becomes provable and the record closes. Nothing else about the run changed,
    // which is the whole point of the flag.
    h.sim.report = h.report;
    try std.testing.expectEqual(Reason.operator_requested, e.restore(.operator_requested, 2100));
    try std.testing.expectEqual(Phase.restored, e.rec.phase);
    try std.testing.expect(e.restore_ran);
    try std.testing.expect(sys.fileSize(h.report) != null);
    try std.testing.expectEqual(@as(usize, 2), h.sim.opCount(.update_restore));

    // Now the same machine with the script writing where it was told to: nothing else about the run
    // changes, and the dispatch is acknowledged.
    var h2 = Harness{};
    try h2.init("report-path-ok");
    var e2 = h2.engine();
    const m2 = try toPending(&e2);
    h2.candidate(&m2);
    try std.testing.expectEqual(Reason.ok, e2.approve(2000));
    try std.testing.expectEqual(Phase.trial, e2.rec.phase);
    try std.testing.expectEqual(@as(usize, 0), h2.sim.opCount(.update_restore));
    try std.testing.expect(sys.fileSize(h2.report) != null);
}
