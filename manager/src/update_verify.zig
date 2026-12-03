//! Privileged activation boundary: the independent evidence root requires before it
//! publishes an executable or advances the anti-rollback counter.
//!
//! The unprivileged manager stages a candidate, verifies a manifest and drives probation.
//! None of that is root's authorization: the manager controls its own journal, its staged
//! file and its process name, so a digest read from `update-txn` or a comm-name health probe
//! is a claim, not proof. This module is what the root helper uses instead:
//!
//!   * the manifest signature is checked against the compile-time pinned anchor ONLY
//!     (`manifest.verifyAndParsePinned`), never the runtime-adopted extra anchors;
//!   * the candidate's SHA-256 and size are computed by root over a root-owned copy, and
//!     must equal what the signed manifest promises — not what a journal says;
//!   * the counter that refuses replay/downgrade is a root-owned file, advanced only after
//!     the live bytes are re-hashed and matched to the verified candidate.
//!
//! The copy-then-hash primitive (`copyHash`) closes the verify-then-rename TOCTOU: root
//! streams the manager's staged file into root-owned space hashing as it goes, and only the
//! verified root copy is ever published. After the copy, manager mutations are irrelevant.
//!
//! This module is the evidence layer. R03 wired it as one root-owned operation: the helper's
//! `update-trial` verb dispatches a detached runner that calls `update_transaction.trial`, which
//! uses everything above to install, prove, commit or restore, and records the outcome durably
//! (`update_trial.zig`). The split `activate`/`commit` verbs are gone, so there is no externally
//! callable step that leaves a candidate installed and unowned. Downloading a candidate is still
//! refused (R07) and the JFFS2 power-cut qualification of the committed path is still open
//! (docs/m4-ota.md).

const std = @import("std");
const app = @import("app.zig");
const ct = @import("ct.zig");
const sys = @import("sys.zig");
const manifest = @import("manifest.zig");
const trust = @import("trust.zig");
const mb = @import("mbedtls.zig");

pub const hex_len = manifest.digest_hex_len;
pub const chunk_bytes = 8 * 1024;

/// Root-owned transaction space. Deliberately NOT under the manager's state dir: the
/// manager must not be able to write, replace or truncate anything root uses as evidence.
pub const root_dir = "/etc/gh/root-txn";
pub const counter_path = "/etc/gh/update-counter";
/// The root-owned OTA transaction's own state, published for the manager to display (R03).
/// Same directory and same rules as the counter: root-owned, world-readable, never
/// manager-writable, and never the authority for a decision root has not made.
pub const status_path = "/etc/gh/update-status";

// ---------------------------------------------------------------------------
// independent candidate verification
// ---------------------------------------------------------------------------

/// What root knows about itself, from compile-time facts and the root-owned counter —
/// never from the manifest, a request, or the manager's journal.
pub const RootPolicy = struct {
    target: []const u8 = app.target_id,
    model: []const u8 = "",
    base_version: []const u8 = "none",
    manager_version: []const u8 = app.manager_version,
    /// The root-owned committed counter. 0 in factory state.
    known_counter: u64 = 0,
};

/// Verify a candidate the way root must: pinned-only signature over the exact manifest
/// bytes, full policy, AND the actual root-computed digest/size equal to the signed promise.
/// `actual_digest` is lowercase hex computed by root over its own copy; `actual_size` is the
/// byte count root copied. A mismatch in either is a refusal even with a valid signature.
pub fn verifyCandidate(
    manifest_bytes: []const u8,
    signature: [trust.sig_bytes]u8,
    actual_digest: []const u8,
    actual_size: u64,
    policy: *const RootPolicy,
) manifest.Result {
    const mp = manifest.Policy{
        .target = policy.target,
        .model = policy.model,
        .channel = .stable,
        .base_version = policy.base_version,
        .manager_version = policy.manager_version,
        .known_counter = policy.known_counter,
        .allow_older = false,
    };
    const m = switch (manifest.verifyAndParsePinned(manifest_bytes, signature, &mp)) {
        .ok => |m| m,
        .bad => |r| return .{ .bad = r },
    };
    // The signed promise must describe exactly the bytes root holds. This is the check the
    // manager's journal cannot substitute for: root computed these itself.
    if (!candidateMatches(&m, actual_digest, actual_size)) {
        return .{ .bad = if (actual_size != m.size) .candidate_size_mismatch else .candidate_digest_mismatch };
    }
    return .{ .ok = m };
}

/// Whether the bytes root holds match the signed promise exactly: same size and same
/// lowercase-hex SHA-256. Pure so the gate is testable without a pinned signature.
pub fn candidateMatches(m: *const manifest.Manifest, actual_digest: []const u8, actual_size: u64) bool {
    if (actual_size != m.size) return false;
    if (actual_digest.len != hex_len) return false;
    return std.mem.eql(u8, actual_digest, m.digestText());
}

// ---------------------------------------------------------------------------
// root-owned record: counter + digest + version, never torn apart
// ---------------------------------------------------------------------------

/// One durable record carrying the committed counter together with the digest and version
/// it names. Counter and digest live in the same file and are written by one atomic rename,
/// so a power cut can never leave a counter that names bytes the record does not describe.
pub const Record = struct {
    counter: u64 = 0,
    digest: [hex_len]u8 = [_]u8{0} ** hex_len,
    digest_len: usize = 0,
    size: u64 = 0,
    version: [app.max_version_bytes]u8 = [_]u8{0} ** app.max_version_bytes,
    version_len: usize = 0,

    pub fn digestText(self: *const Record) []const u8 {
        return self.digest[0..self.digest_len];
    }
    pub fn versionText(self: *const Record) []const u8 {
        return self.version[0..self.version_len];
    }
};

pub const RecordError = error{ Corrupt, NoSpace, Io };

pub fn formatRecord(rec: *const Record, dst: []u8) RecordError![]const u8 {
    if (rec.digest_len != hex_len) return error.Corrupt;
    var at: usize = 0;
    const header = "ghm-root-update v=1\n";
    if (header.len > dst.len) return error.NoSpace;
    @memcpy(dst[0..header.len], header);
    at = header.len;
    const counter_line = std.fmt.bufPrint(dst[at..], "counter={d}\n", .{rec.counter}) catch return error.NoSpace;
    at += counter_line.len;
    const size_line = std.fmt.bufPrint(dst[at..], "size={d}\n", .{rec.size}) catch return error.NoSpace;
    at += size_line.len;
    const digest_line = std.fmt.bufPrint(dst[at..], "sha256={s}\n", .{rec.digestText()}) catch return error.NoSpace;
    at += digest_line.len;
    const version_line = std.fmt.bufPrint(dst[at..], "version={s}\n", .{rec.versionText()}) catch return error.NoSpace;
    at += version_line.len;
    return dst[0..at];
}

/// Strict parse: every field exactly once, lowercase hex digest of the right length, a
/// numeric counter and size, a bounded version. Anything else is corrupt, never guessed.
pub fn parseRecord(text: []const u8) RecordError!Record {
    var rec = Record{};
    var seen_counter = false;
    var seen_size = false;
    var seen_digest = false;
    var seen_version = false;
    var first = true;
    var it = std.mem.splitScalar(u8, text, '\n');
    while (it.next()) |line| {
        if (line.len == 0) continue;
        if (first) {
            if (!std.mem.eql(u8, line, "ghm-root-update v=1")) return error.Corrupt;
            first = false;
            continue;
        }
        const eq = std.mem.indexOfScalar(u8, line, '=') orelse return error.Corrupt;
        const key = line[0..eq];
        const val = line[eq + 1 ..];
        if (std.mem.eql(u8, key, "counter")) {
            if (seen_counter) return error.Corrupt;
            rec.counter = ct.parseU64Strict(val, std.math.maxInt(u64)) orelse return error.Corrupt;
            seen_counter = true;
        } else if (std.mem.eql(u8, key, "size")) {
            if (seen_size) return error.Corrupt;
            rec.size = ct.parseU64Strict(val, app.max_artifact_bytes) orelse return error.Corrupt;
            seen_size = true;
        } else if (std.mem.eql(u8, key, "sha256")) {
            if (seen_digest or val.len != hex_len) return error.Corrupt;
            for (val) |ch| switch (ch) {
                '0'...'9', 'a'...'f' => {},
                else => return error.Corrupt,
            };
            @memcpy(rec.digest[0..], val);
            rec.digest_len = hex_len;
            seen_digest = true;
        } else if (std.mem.eql(u8, key, "version")) {
            if (seen_version or val.len == 0 or val.len > app.max_version_bytes) return error.Corrupt;
            @memcpy(rec.version[0..val.len], val);
            rec.version_len = val.len;
            seen_version = true;
        } else return error.Corrupt;
    }
    if (first or !seen_counter or !seen_size or !seen_digest or !seen_version) return error.Corrupt;
    return rec;
}

/// Read the root counter. Absent means factory state (counter 0, no digest). A present but
/// corrupt file is an error, not a silent reset to 0: resetting would re-open replay.
pub fn readCounter(path: []const u8) RecordError!Record {
    var buf: [512]u8 = undefined;
    const text = sys.readSmallFile(path, &buf) catch |e| switch (e) {
        error.NotFound => return Record{},
        else => return error.Io,
    };
    return parseRecord(text);
}

pub fn writeCounter(path: []const u8, rec: *const Record) RecordError!void {
    var buf: [512]u8 = undefined;
    const text = formatRecord(rec, &buf) catch return error.NoSpace;
    const dir = sys.dirName(path) catch return error.Io;
    sys.writePrivateFileAtomic(dir, path, text) catch return error.Io;
}

/// Whether root may advance the counter to the pending candidate: the live bytes must hash
/// to exactly the verified digest, and the pending counter must exceed the committed one.
/// Pure so the decision is testable without a filesystem.
pub fn shouldCommit(live_digest: []const u8, pending: *const Record, committed: *const Record) bool {
    if (pending.digest_len != hex_len) return false;
    if (live_digest.len != hex_len or !std.mem.eql(u8, live_digest, pending.digestText())) return false;
    return pending.counter > committed.counter;
}

// ---------------------------------------------------------------------------
// copy-then-hash: root-owned snapshot, one pass, TOCTOU closed
// ---------------------------------------------------------------------------

pub const CopyResult = struct { digest: [32]u8, size: u64 };

/// Stream `src` into a fresh root-owned file at `dst`, hashing while copying. The digest is
/// over the bytes root wrote, not over the manager's file after the fact. Bounded by the
/// artifact ceiling even against a lying source. The destination is created 0600 and fsynced.
pub fn copyHash(src: []const u8, dst: []const u8) ?CopyResult {
    const in = sys.openRead(src) catch return null;
    defer sys.closeFd(in);
    const out = std.posix.openat(
        std.posix.AT.FDCWD,
        dst,
        .{ .ACCMODE = .WRONLY, .CREAT = true, .EXCL = true, .CLOEXEC = true },
        0o600,
    ) catch return null;
    defer sys.closeFd(out);
    const result = streamHash(in, out);
    if (result == null or !sys.syncFd(out)) {
        sys.remove(dst);
        return null;
    }
    return result;
}

/// The privileged caller supplies an already checked regular input fd and, for
/// staging, an exclusive file in root-controlled storage. Hash exactly what is written.
pub fn streamHash(in: sys.Fd, out: ?sys.Fd) ?CopyResult {
    return streamHashBounded(in, out, app.max_artifact_bytes);
}

pub fn streamHashBounded(in: sys.Fd, out: ?sys.Fd, limit: u64) ?CopyResult {
    if (limit > app.max_artifact_bytes) return null;
    const info = mb.c.mbedtls_md_info_from_type(mb.c.MBEDTLS_MD_SHA256);
    if (info == null) return null;
    var ctx: mb.c.mbedtls_md_context_t = undefined;
    mb.c.mbedtls_md_init(&ctx);
    defer mb.c.mbedtls_md_free(&ctx);
    if (mb.c.mbedtls_md_setup(&ctx, info, 0) != 0) return null;
    if (mb.c.mbedtls_md_starts(&ctx) != 0) return null;

    var buf: [chunk_bytes]u8 = undefined;
    var total: u64 = 0;
    while (true) {
        const n = sys.readSome(in, &buf) orelse return null;
        if (n == 0) break;
        total += n;
        if (total > limit) return null;
        if (mb.c.mbedtls_md_update(&ctx, &buf, n) != 0) return null;
        if (out) |fd| sys.writeAll(fd, buf[0..n]) catch return null;
    }
    if (total == 0) return null;
    var raw: [32]u8 = undefined;
    if (mb.c.mbedtls_md_finish(&ctx, &raw) != 0) return null;
    return .{ .digest = raw, .size = total };
}

/// Lowercase hex of a raw digest, into `dst` (hex_len bytes). Null on a wrong-sized buffer.
pub fn digestHex(dst: []u8, raw: *const [32]u8) ?[]const u8 {
    if (dst.len < hex_len) return null;
    return ct.hexEncode(dst[0..hex_len], raw) catch null;
}

// ---------------------------------------------------------------------------
// tests
// ---------------------------------------------------------------------------

const test_seed = [_]u8{0x42} ** 32;

fn testPolicy() RootPolicy {
    return .{
        .target = "mips-linux-musl-mips32r2-softfloat",
        .model = "cz-taw1b",
        .base_version = "1.4.0",
        .manager_version = "0.4.0",
        .known_counter = 0,
    };
}

// A manifest signed by a throwaway key that is NOT pinned: verifyCandidate must refuse it
// even though the signature is cryptographically valid. This is the pinned-only guarantee.
test "verifyCandidate refuses a valid signature from a non-pinned key" {
    const pair = try trust.testKeyPair(test_seed);
    const sig = try trust.signWithThrowawayKey(&pair, manifest.sample);
    const m = switch (manifest.parse(manifest.sample)) {
        .ok => |m| m,
        .bad => return error.TestUnexpectedResult,
    };
    const r = verifyCandidate(manifest.sample, sig, m.digestText(), m.size, &testPolicy());
    try std.testing.expectEqual(manifest.Reason.bad_signature, r.reason());
}

test "the candidate gate matches the signed size and digest exactly" {
    const m = switch (manifest.parse(manifest.sample)) {
        .ok => |m| m,
        .bad => return error.TestUnexpectedResult,
    };
    // The exact signed promise passes.
    try std.testing.expect(candidateMatches(&m, m.digestText(), m.size));
    // A same-length but different digest is refused.
    const other = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";
    try std.testing.expect(!candidateMatches(&m, other, m.size));
    // A different size is refused even with the right digest.
    try std.testing.expect(!candidateMatches(&m, m.digestText(), m.size + 1));
    // A truncated or uppercase digest is refused.
    try std.testing.expect(!candidateMatches(&m, m.digestText()[0..32], m.size));
}

test "the pinned boundary refuses an anchor the fetch path would adopt" {
    // A throwaway key adopted as an extra anchor is accepted by trust.verify (the fetch
    // path) but MUST be refused by trust.verifyPinned (the root activation boundary).
    trust.resetExtras();
    defer trust.resetExtras();
    const pair = try trust.testKeyPair(test_seed);
    const anchor_path = "/tmp/opencode/ghm-update-verify-anchor.pub";
    defer sys.remove(anchor_path);
    _ = trust.adoptThrowawayAnchor(&pair, anchor_path, "ghm-verify-extra") orelse return error.TestUnexpectedResult;
    var doc: [1024]u8 = undefined;
    const text = try std.fmt.bufPrint(&doc, "{s}", .{manifest.sample});
    // Re-key the sample to name the adopted anchor so the signature/key claim agree.
    const at = std.mem.indexOf(u8, text, "\"key\":\"ghm-release-2026-a\"") orelse return error.TestUnexpectedResult;
    const head = text[0..at];
    const tail = text[at + "\"key\":\"ghm-release-2026-a\"".len ..];
    var rekeyed: [1024]u8 = undefined;
    const body = try std.fmt.bufPrint(&rekeyed, "{s}\"key\":\"ghm-verify-extra\"{s}", .{ head, tail });
    const sig = try trust.signWithThrowawayKey(&pair, body);
    try std.testing.expect(trust.verify(body, sig) != null);
    try std.testing.expect(trust.verifyPinned(body, sig) == null);
}

test "record round-trips and refuses corruption" {
    var rec = Record{ .counter = 2000300, .size = 1687460 };
    const hex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    @memcpy(rec.digest[0..], hex);
    rec.digest_len = hex_len;
    const ver = "2.0.3";
    @memcpy(rec.version[0..ver.len], ver);
    rec.version_len = ver.len;

    var buf: [512]u8 = undefined;
    const text = try formatRecord(&rec, &buf);
    const back = try parseRecord(text);
    try std.testing.expectEqual(rec.counter, back.counter);
    try std.testing.expectEqual(rec.size, back.size);
    try std.testing.expectEqualStrings(hex, back.digestText());
    try std.testing.expectEqualStrings(ver, back.versionText());

    // A duplicated field, an uppercase digest, a missing field and a bad header all refuse.
    try std.testing.expectError(error.Corrupt, parseRecord("ghm-root-update v=1\ncounter=1\ncounter=2\nsize=1\nsha256=" ++ hex ++ "\nversion=x\n"));
    try std.testing.expectError(error.Corrupt, parseRecord("ghm-root-update v=1\ncounter=1\nsize=1\nsha256=ABCDEF\nversion=x\n"));
    try std.testing.expectError(error.Corrupt, parseRecord("ghm-root-update v=1\ncounter=1\nsize=1\nversion=x\n"));
    try std.testing.expectError(error.Corrupt, parseRecord("wrong header\ncounter=1\nsize=1\nsha256=" ++ hex ++ "\nversion=x\n"));
}

test "shouldCommit binds the counter bump to the exact live bytes" {
    const hex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    var pending = Record{ .counter = 2000300 };
    @memcpy(pending.digest[0..], hex);
    pending.digest_len = hex_len;
    const committed = Record{ .counter = 2000000 };

    try std.testing.expect(shouldCommit(hex, &pending, &committed));
    // Wrong live bytes: never commit, even though the counter would advance.
    const other = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";
    try std.testing.expect(!shouldCommit(other, &pending, &committed));
    // Replay: an equal counter is not an advance.
    const same = Record{ .counter = 2000300 };
    try std.testing.expect(!shouldCommit(hex, &pending, &same));
}

test "copyHash snapshots bytes root owns and hashes what it wrote" {
    const dir = "/tmp/opencode/ghm-update-verify-test";
    sys.mkdirPrivate(dir) catch {};
    defer sys.remove(dir ++ "/src");
    defer sys.remove(dir ++ "/dst");
    const payload = "candidate-binary-content-for-root-verification";
    try sys.writePrivateFile(dir ++ "/src", payload);
    const r = copyHash(dir ++ "/src", dir ++ "/dst") orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(@as(u64, payload.len), r.size);
    // The digest matches an independent hash of the same bytes.
    var expect: [32]u8 = undefined;
    const info = mb.c.mbedtls_md_info_from_type(mb.c.MBEDTLS_MD_SHA256);
    try std.testing.expect(info != null);
    try std.testing.expectEqual(@as(c_int, 0), mb.c.mbedtls_md(info, payload.ptr, payload.len, &expect));
    try std.testing.expectEqualSlices(u8, &expect, &r.digest);
    // The root copy holds exactly the source bytes.
    var buf: [128]u8 = undefined;
    const got = try sys.readSmallFile(dir ++ "/dst", &buf);
    try std.testing.expectEqualStrings(payload, got);
}

test "counter absent is factory state, corrupt is an error" {
    const path = "/tmp/opencode/ghm-update-verify-counter";
    sys.remove(path);
    const absent = try readCounter(path);
    try std.testing.expectEqual(@as(u64, 0), absent.counter);
    try std.testing.expectEqual(@as(usize, 0), absent.digest_len);
    try sys.writePrivateFile(path, "ghm-root-update v=1\ncounter=not-a-number\n");
    try std.testing.expectError(error.Corrupt, readCounter(path));
    sys.remove(path);
}