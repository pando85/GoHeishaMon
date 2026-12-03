//! Pinned release signing keys: the trust anchor for signed updates (M4).
//!
//! Design source: docs/device-management.md "OTA update protocol" — "Pin release
//! verification keys in immutable base firmware. Define rotation/revocation with
//! authenticated trust metadata and protected offline recovery keys before
//! production."
//!
//! What lives here is only ever the PUBLIC half. The private key is held in the
//! owner's password store and is read by `scripts/sign-release.sh` on the owner's
//! machine at signing time; no code path in this repository, this binary or this
//! test suite can derive or request it.
//!
//! ## Rotation and revocation, as implemented
//!
//! * Every anchor has an immutable `id` and a `generation`. A manifest names the
//!   `key` id it was signed with; verification tries each anchor and then requires
//!   the declared id to be the one that actually produced the signature, so a key
//!   cannot be re-labelled by a manifest.
//! * Adding an anchor means a new manager/base release with one more entry in
//!   `keys`. Revoking one means dropping its entry, which is why that list is a
//!   compile-time table and not a file the device can rewrite.
//! * Interim revocation without a base update is what the monotonic security
//!   counter is for: `counter` never decreases per component and the device keeps
//!   the highest counter it has committed, so a replay of an old release fails even
//!   while its key is still pinned. Revoking a key that was used for a *future*
//!   release needs the offline recovery route — re-enrolment gesture plus a
//!   physically supplied bundle — which is the "protected offline recovery keys" the
//!   design asks for and which is hardware-gated (docs/m4-ota.md §6).
//!
//! ## The test seam, and why it is not a hole
//!
//! Tests cannot obtain the private release key, so an end-to-end test needs a key it
//! *can* sign with. `--release-anchor <file>` appends public keys read as
//! `ssh-ed25519 <base64> <comment>` lines to a separate, in-memory table (`extras`).
//! The file path is a daemon operator's argument, never request data, and adopting an
//! anchor therefore requires the ability to change root's init script and restart the
//! daemon — which is already full control of the device. The count is surfaced by
//! `/api/status` as `release_extra_anchors` so a device left running with a test
//! anchor is visible, and it is logged at startup. Nothing in the request path can
//! reach this function.
//!
//! Ed25519 comes from Zig's standard library (`std.crypto.sign.Ed25519`), not from
//! Mbed TLS: 3.6 has no Ed25519 support, and importing a second crypto library for one
//! signature scheme would be a new dependency, which the migration plan forbids.
//! Verification uses the cofactorless (`verifyStrict`) equation: it never rejects a
//! signature produced by `sign()`, and it rejects the small-order and non-canonical
//! forms the interoperable variant tolerates.

const std = @import("std");
const app = @import("app.zig");
const ct = @import("ct.zig");
const sys = @import("sys.zig");
const pin = @import("release_trust");

pub const sig_bytes = 64;
pub const key_bytes = 32;

pub const max_id_bytes = 32;

/// An anchor. The id is stored inline, not as a slice: adopted ids come from a file
/// that is read once at startup into a temporary buffer, and an anchor that outlives
/// that buffer would be a dangling name a later manifest could match by accident.
pub const Key = struct {
    id_buf: [max_id_bytes]u8 = [_]u8{0} ** max_id_bytes,
    id_len: u8 = 0,
    generation: u8 = 1,
    bytes: [key_bytes]u8 = [_]u8{0} ** key_bytes,
    /// Informational, and always a string literal: what the key is for, so `strings` on
    /// the binary tells the rotation story without needing the source.
    label: []const u8 = "",

    pub fn id(self: *const Key) []const u8 {
        return self.id_buf[0..self.id_len];
    }
};

/// Builds a compile-time anchor. Every field is checked here rather than at runtime, so
/// a malformed table is a build failure and not a device that cannot verify releases.
fn anchor(comptime id: []const u8, comptime generation: u8, comptime hex: []const u8, comptime label: []const u8) Key {
    comptime {
        if (id.len == 0 or id.len > max_id_bytes) @compileError("anchor id must be 1..32 bytes");
        var k = Key{ .generation = generation, .bytes = hexKey(hex), .label = label };
        @memcpy(k.id_buf[0..id.len], id);
        k.id_len = @intCast(id.len);
        return k;
    }
}

/// The release trust anchor for GoHeishaMon: raw 32-byte Ed25519 public keys.
///
/// `ghm-release-2026-a` is the public half of the owner's release keypair, mirrored in
/// manager/trust/release-signing.pub. The test at the bottom decodes that file and
/// compares it with this constant, so the two cannot drift apart silently.
pub const keys = [_]Key{anchor(
    "ghm-release-2026-a",
    1,
    "7b6ed79f5d5e84a9995643c6e077dcb692ab3ea430cf40799ea0eba75cc51163",
    "GoHeishaMon release signing key 2026-A",
)};

fn hexKey(comptime hex: []const u8) [key_bytes]u8 {
    comptime {
        if (hex.len != key_bytes * 2) @compileError("anchor must be 64 hex characters");
        var out: [key_bytes]u8 = undefined;
        var i: usize = 0;
        while (i < key_bytes) : (i += 1) {
            const hi = hexNibble(hex[i * 2]) orelse @compileError("non-hex anchor");
            const lo = hexNibble(hex[i * 2 + 1]) orelse @compileError("non-hex anchor");
            out[i] = hi * 16 + lo;
        }
        return out;
    }
}

fn hexNibble(ch: u8) ?u8 {
    return switch (ch) {
        '0'...'9' => ch - '0',
        'a'...'f' => ch - 'a' + 10,
        else => null, // uppercase is refused: anchors have exactly one spelling
    };
}

// ---------------------------------------------------------------------------
// operator-supplied extra anchors (test seam, see module header)
// ---------------------------------------------------------------------------

pub const max_extra_keys = 4;

var extras: [max_extra_keys]Key = undefined;
var extra_len: usize = 0;

/// Startup-only. Returns the adopted id, or null if the file was unusable, malformed,
/// a duplicate of something already trusted, or the table is full. Never called from
/// a request path.
pub fn adoptAnchorFile(path: []const u8) ?[]const u8 {
    if (extra_len >= max_extra_keys) return null;
    var buf: [256]u8 = undefined;
    const text = sys.readSmallFile(path, &buf) catch return null;
    const parsed = parseSshPublicKey(text) orelse return null;
    if (extra_len > 0) {
        for (extras[0..extra_len]) |k| {
            if (std.mem.eql(u8, &k.bytes, &parsed.bytes)) return null;
        }
    }
    if (lookup(parsed.id()) != null) return null;
    // The adopted key is copied into a global slot, so the returned id stays valid for
    // the lifetime of the process instead of pointing at this function's buffer.
    extras[extra_len] = parsed;
    extra_len += 1;
    return extras[extra_len - 1].id();
}

pub fn extraCount() usize {
    return extra_len;
}

/// Test hygiene: a suite that adopted anchors drops them again, so a later test cannot
/// inherit trust it did not ask for.
pub fn resetExtras() void {
    for (extras[0..extra_len]) |*k| {
        ct.zeroBytes(&k.bytes);
        ct.zeroBytes(&k.id_buf);
        k.id_len = 0;
    }
    extra_len = 0;
}

pub fn lookup(id: []const u8) ?Key {
    for (keys) |k| {
        if (std.mem.eql(u8, k.id(), id)) return k;
    }
    for (extras[0..extra_len]) |k| {
        if (std.mem.eql(u8, k.id(), id)) return k;
    }
    return null;
}

/// Signature over the exact manifest bytes. Returns the id of the anchor that accepted
/// it, or null. No key material and no error detail: the caller reports one fixed
/// reason token, so a rejected release cannot influence a log line.
pub fn verify(manifest: []const u8, signature: [sig_bytes]u8) ?[]const u8 {
    if (manifest.len == 0 or manifest.len > app.max_manifest_bytes) return null;
    const sig = std.crypto.sign.Ed25519.Signature.fromBytes(signature);
    // Iterated by reference on purpose: the returned id is a slice of the anchor, and a
    // by-value loop would hand back the address of a copy that dies at the end of the
    // iteration. That is the kind of bug that passes a unit test and then mis-verifies a
    // key claim on a device, so `accepts` and the loop both take pointers.
    for (&keys) |*k| {
        if (accepts(k, manifest, sig)) return k.id();
    }
    for (extras[0..extra_len]) |*k| {
        if (accepts(k, manifest, sig)) return k.id();
    }
    return null;
}

/// Pinned-only verification for the privileged activation boundary. The root
/// verifier must never inherit the runtime-adopted extra anchors the unprivileged
/// manager supports at startup: those are an operator convenience for the fetch
/// path, not an authorization to publish an executable. Only the compile-time
/// release anchor may sign a candidate that root installs.
pub fn verifyPinned(manifest: []const u8, signature: [sig_bytes]u8) ?[]const u8 {
    if (manifest.len == 0 or manifest.len > app.max_manifest_bytes) return null;
    const sig = std.crypto.sign.Ed25519.Signature.fromBytes(signature);
    for (&keys) |*k| {
        if (accepts(k, manifest, sig)) return k.id();
    }
    return null;
}

fn accepts(k: *const Key, manifest: []const u8, sig: std.crypto.sign.Ed25519.Signature) bool {
    // A non-canonical public key cannot be a valid Ed25519 key: refuse to even try,
    // rather than let a degenerate point decide the outcome.
    const pk = std.crypto.sign.Ed25519.PublicKey.fromBytes(k.bytes) catch return false;
    sig.verifyStrict(manifest, pk) catch return false;
    return true;
}

/// A throwaway key pair from a fixed seed: deterministic, so a failure reproduces, and
/// never written to disk. This is what "tests use throwaway keys" means; the release
/// key is never involved.
pub fn testKeyPair(seed: [32]u8) !std.crypto.sign.Ed25519.KeyPair {
    return std.crypto.sign.Ed25519.KeyPair.generateDeterministic(seed);
}

pub fn signWithThrowawayKey(pair: *const std.crypto.sign.Ed25519.KeyPair, msg: []const u8) ![sig_bytes]u8 {
    const sig = pair.sign(msg, null) catch return error.SigningFailed;
    return sig.toBytes();
}

// ---------------------------------------------------------------------------
// ssh-ed25519 public keys (release tooling and the anchor cross-check)
// ---------------------------------------------------------------------------

/// Parse an `ssh-ed25519 <base64> [comment]` line into an anchor. The comment becomes
/// the key id when it is a well-formed token; otherwise `unknown-anchor`, because the
/// id is what manifests name and it must not be an arbitrary string.
pub fn parseSshPublicKey(line: []const u8) ?Key {
    const trimmed = std.mem.trim(u8, line, " \t\r\n");
    const sp = std.mem.indexOfScalar(u8, trimmed, ' ') orelse return null;
    if (!std.mem.eql(u8, trimmed[0..sp], "ssh-ed25519")) return null;
    const rest = std.mem.trim(u8, trimmed[sp + 1 ..], " \t");
    if (rest.len == 0) return null;
    const sp2 = std.mem.indexOfScalar(u8, rest, ' ') orelse rest.len;
    const b64 = rest[0..sp2];
    var comment: []const u8 = "";
    if (sp2 < rest.len) comment = std.mem.trim(u8, rest[sp2 + 1 ..], " \t\r\n");
    if (comment.len > 32 or !validToken(comment)) comment = "";

    var raw: [128]u8 = undefined;
    const n = std.base64.standard.Decoder.calcSizeForSlice(b64) catch return null;
    if (n == 0 or n > raw.len) return null;
    std.base64.standard.Decoder.decode(raw[0..n], b64) catch return null;
    const bytes = parseSshBlob(raw[0..n]) orelse return null;

    const id: []const u8 = if (comment.len > 0) comment else "unknown-anchor";
    var k = Key{
        .generation = if (comment.len > 0) 2 else 255,
        .bytes = bytes,
        .label = "adopted release anchor",
    };
    if (id.len > max_id_bytes) return null;
    @memcpy(k.id_buf[0..id.len], id);
    k.id_len = @intCast(id.len);
    return k;
}

/// Blob layout: u32 length + "ssh-ed25519", u32 length + 32 key bytes. Both lengths are
/// checked against the remaining buffer: a blob that claims 0x20 and holds 16 bytes is
/// a truncation, not a key. A hand-written reader that trusted the length field would
/// be a silent key-substitution bug, so it is written explicitly and tested.
pub fn parseSshBlob(blob: []const u8) ?[key_bytes]u8 {
    if (blob.len < 8) return null;
    const tlen = u32At(blob, 0) orelse return null;
    if (tlen != 11 or blob.len < 4 + tlen + 4) return null;
    if (!std.mem.eql(u8, blob[4 .. 4 + tlen], "ssh-ed25519")) return null;
    const klen = u32At(blob, 4 + tlen) orelse return null;
    if (klen != key_bytes) return null;
    const start = 4 + tlen + 4;
    if (blob.len < start + key_bytes) return null;
    var out: [key_bytes]u8 = undefined;
    @memcpy(&out, blob[start .. start + key_bytes]);
    return out;
}

/// Big-endian, as ssh blobs are. Explicit arithmetic: a wrong byte order here is a
/// wrong length, and a wrong length is a key substitution.
fn u32At(b: []const u8, at: usize) ?u32 {
    if (at + 4 > b.len) return null;
    return (@as(u32, b[at]) << 24) | (@as(u32, b[at + 1]) << 16) |
        (@as(u32, b[at + 2]) << 8) | @as(u32, b[at + 3]);
}

fn validToken(s: []const u8) bool {
    if (s.len == 0) return false;
    for (s) |ch| {
        const ok = switch (ch) {
            'a'...'z', 'A'...'Z', '0'...'9', '-', '.', '_' => true,
            else => false,
        };
        if (!ok) return false;
    }
    return true;
}

// ---------------------------------------------------------------------------
// tests
// ---------------------------------------------------------------------------

test "the pinned anchor matches the published public key file" {
    const parsed = parseSshPublicKey(pin.release_signing_pub) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualStrings("ghm-release-2026-a", keys[0].id());
    try std.testing.expectEqualSlices(u8, &keys[0].bytes, &parsed.bytes);
}

test "ssh public key parsing refuses malformed blobs" {
    try std.testing.expect(parseSshPublicKey("") == null);
    try std.testing.expect(parseSshPublicKey("ssh-rsa AAAA x") == null);
    try std.testing.expect(parseSshPublicKey("ssh-ed25519 not base64!! x") == null);
    try std.testing.expect(parseSshPublicKey("ssh-ed25519") == null);
    // Right type string, key length field claims 32 bytes, blob holds 16: refused by
    // the length check, not by luck. This is the truncation case.
    var short: [15 + 4 + 16]u8 = undefined;
    @memcpy(short[0..4], &[_]u8{ 0, 0, 0, 11 });
    @memcpy(short[4..15], "ssh-ed25519");
    @memcpy(short[15..19], &[_]u8{ 0, 0, 0, 32 });
    @memset(short[19..], 7);
    try std.testing.expect(parseSshBlob(&short) == null);
    // Everything well formed except the algorithm name.
    var wrong: [15 + 4 + 32]u8 = undefined;
    @memcpy(wrong[0..4], &[_]u8{ 0, 0, 0, 11 });
    @memcpy(wrong[4..15], "ssh-rsa0000");
    @memcpy(wrong[15..19], &[_]u8{ 0, 0, 0, 32 });
    @memset(wrong[19..], 9);
    try std.testing.expect(parseSshBlob(&wrong) == null);
    // And the real key parses to exactly the embedded constant.
    const good = parseSshPublicKey(pin.release_signing_pub).?;
    try std.testing.expectEqualSlices(u8, &keys[0].bytes, &good.bytes);
}

test "a signature from an unpinned key is refused, and the same key pinned is not" {
    var seed: [32]u8 = undefined;
    @memset(&seed, 0x5a);
    const pair = try testKeyPair(seed);
    const manifest = "{\"ghm_release\":1}\n";
    const raw = try signWithThrowawayKey(&pair, manifest);

    // Without adoption: refused. The failure must come from the trust table, so the
    // next lines adopt the same key and show the signature path itself works.
    try std.testing.expect(verify(manifest, raw) == null);
    resetExtras();
    var buf: [256]u8 = undefined;
    const id = "ghm-test-throwaway";
    const line = try sshPublicKeyLine(&buf, pair.public_key.bytes, id);
    const path = "/tmp/opencode/ghm-trust-test-anchor.pub";
    try sys.writePrivateFile(path, line);
    defer sys.remove(path);
    const adopted = adoptAnchorFile(path) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualStrings(id, adopted);
    try std.testing.expect(verify(manifest, raw) != null);
    // A different message is a different signature.
    try std.testing.expect(verify("{\"ghm_release\":2}\n", raw) == null);
    resetExtras();
    try std.testing.expect(verify(manifest, raw) == null);
    try std.testing.expectEqual(@as(usize, 0), extraCount());
}

test "adoptAnchorFile refuses duplicates, garbage and a full table" {
    resetExtras();
    const dir = "/tmp/opencode/ghm-trust-test";
    sys.mkdirPrivate(dir) catch {};
    var seed: [32]u8 = undefined;
    @memset(&seed, 0x11);
    const pair = try testKeyPair(seed);
    var buf: [512]u8 = undefined;
    const good = try sshPublicKeyLine(&buf, pair.public_key.bytes, "ghm-test-a");
    const p1 = dir ++ "/a.pub";
    try sys.writePrivateFile(p1, good);
    try sys.writePrivateFile(dir ++ "/junk.pub", "not a key\n");
    try std.testing.expect(adoptAnchorFile(dir ++ "/junk.pub") == null);
    try std.testing.expect(adoptAnchorFile(dir ++ "/missing.pub") == null);
    const id = adoptAnchorFile(p1) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualStrings("ghm-test-a", id);
    // The same key again, under a different comment, is still the same key.
    var buf2: [512]u8 = undefined;
    const dup = try sshPublicKeyLine(&buf2, pair.public_key.bytes, "ghm-test-b");
    try sys.writePrivateFile(dir ++ "/b.pub", dup);
    try std.testing.expect(adoptAnchorFile(dir ++ "/b.pub") == null);
    // A comment that is not a token falls back to the fixed id, never to the input.
    try std.testing.expectEqualStrings("unknown-anchor", (parseSshPublicKey(
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHtu159dXoSpmVZDxuB33LaSqz6kMM9AeZ6g66dcxRFj two words here\n",
    ) orelse return error.TestUnexpectedResult).id());
    // Fill the table: max_extra_keys adoptions in total, and the next one fails.
    var n: usize = 0;
    while (extraCount() < max_extra_keys) : (n += 1) {
        var s2: [32]u8 = undefined;
        @memset(&s2, @intCast(0x20 + n));
        const p2 = try testKeyPair(s2);
        var idbuf: [32]u8 = undefined;
        const idtok = try std.fmt.bufPrint(&idbuf, "ghm-test-fill{d}", .{n});
        var b3: [512]u8 = undefined;
        const line = try sshPublicKeyLine(&b3, p2.public_key.bytes, idtok);
        const path = try std.fmt.allocPrint(std.testing.allocator, "{s}/fill{d}.pub", .{ dir, n });
        defer std.testing.allocator.free(path);
        try sys.writePrivateFile(path, line);
        try std.testing.expect(adoptAnchorFile(path) != null);
    }
    try std.testing.expectEqual(max_extra_keys, extraCount());
    try std.testing.expect(adoptAnchorFile(p1) == null);
    resetExtras();
    try std.testing.expectEqual(@as(usize, 0), extraCount());
}

test "verify is bounded and rejects degenerate input" {
    const sig = [_]u8{0} ** sig_bytes;
    try std.testing.expect(verify("", sig) == null);
    var big: [app.max_manifest_bytes + 1]u8 = undefined;
    @memset(&big, '{');
    try std.testing.expect(verify(&big, sig) == null);
    // An all-zero signature is not a valid signature for any pinned key.
    var m: [256]u8 = undefined;
    @memset(&m, 'a');
    try std.testing.expect(verify(&m, sig) == null);
}

test "anchors are unique, well formed and ordered by generation" {
    for (keys, 0..) |k, i| {
        try std.testing.expect(k.id().len > 0 and k.id().len <= max_id_bytes);
        try std.testing.expect(validToken(k.id()));
        var j = i + 1;
        while (j < keys.len) : (j += 1) {
            try std.testing.expect(!std.mem.eql(u8, k.id(), keys[j].id()));
            try std.testing.expect(!std.mem.eql(u8, &k.bytes, &keys[j].bytes));
            try std.testing.expect(k.generation != keys[j].generation);
        }
        // The pinned key must be canonical: fromBytes is the same check the standard
        // library does before it will use a public key at all.
        _ = std.crypto.sign.Ed25519.PublicKey.fromBytes(k.bytes) catch return error.TestUnexpectedResult;
    }
    // The shipped table is exactly one key: adding one is a deliberate act, and a test
    // that silently grows it would change the trust model for every other test.
    try std.testing.expectEqual(@as(usize, 1), keys.len);
}

/// Builds a full `ssh-ed25519 <base64> <comment>` line in the caller's buffer. Public
/// because the release tooling's checks and the manifest tests both need to write anchor
/// files for keys they generated, and the encoder returns a slice of its own destination
/// so no caller can end up pointing at a temporary.
pub fn sshPublicKeyLine(dst: []u8, bytes: [key_bytes]u8, comment: []const u8) ![]const u8 {
    var blob: [15 + 4 + key_bytes]u8 = undefined;
    blob[0] = 0;
    blob[1] = 0;
    blob[2] = 0;
    blob[3] = 11;
    @memcpy(blob[4..15], "ssh-ed25519");
    blob[15] = 0;
    blob[16] = 0;
    blob[17] = 0;
    blob[18] = 32;
    @memcpy(blob[19..], &bytes);
    // encode() writes exactly calcSize() bytes and asserts the destination is big
    // enough, so the slice is sized to the answer rather than to the buffer.
    const n = std.base64.standard.Encoder.calcSize(blob.len);
    var enc: [128]u8 = undefined;
    if (n > enc.len) return error.EncodingFailed;
    const b64 = std.base64.standard.Encoder.encode(enc[0..n], &blob);
    return std.fmt.bufPrint(dst, "ssh-ed25519 {s} {s}\n", .{ b64, comment });
}

/// Writes an anchor file for a throwaway key and adopts it, for tests that need the
/// signature path itself. Returns the adopted id. The file lives under the test's own
/// directory and the caller removes it; the private half never leaves memory.
pub fn adoptThrowawayAnchor(pair: *const std.crypto.sign.Ed25519.KeyPair, path: []const u8, id: []const u8) ?[]const u8 {
    var line: [256]u8 = undefined;
    const text = sshPublicKeyLine(&line, pair.public_key.bytes, id) catch return null;
    sys.writePrivateFile(path, text) catch return null;
    return adoptAnchorFile(path);
}

test "regression: adopted anchors survive only until reset" {
    resetExtras();
    var seed: [32]u8 = undefined;
    @memset(&seed, 0x77);
    const pair = try testKeyPair(seed);
    var line: [256]u8 = undefined;
    const text = try sshPublicKeyLine(&line, pair.public_key.bytes, "ghm-reset-check");
    const path = "/tmp/opencode/ghm-trust-reset.pub";
    try sys.writePrivateFile(path, text);
    defer sys.remove(path);
    try std.testing.expect(adoptAnchorFile(path) != null);
    try std.testing.expectEqual(@as(usize, 1), extraCount());
    resetExtras();
    try std.testing.expectEqual(@as(usize, 0), extraCount());
    try std.testing.expect(lookup("ghm-reset-check") == null);
}
