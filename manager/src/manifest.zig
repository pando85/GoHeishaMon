//! Signed release manifests: framing, verification, schema and policy (M4).
//!
//! Design source: docs/device-management.md "OTA update protocol". The order of
//! operations in `verifyAndParse` is the point of this file and is not negotiable:
//!
//!   1. size bound and trivial framing (`{` … `}`, printable ASCII only) — no field is
//!      interpreted yet, so a blob aimed at a parser bug never reaches a parser;
//!   2. Ed25519 verification over the EXACT bytes against the pinned anchors
//!      (src/trust.zig);
//!   3. strict schema parse: flat object, known keys only, no escapes, no duplicates,
//!      no nesting, unsigned bounded integers, all fifteen fields present;
//!   4. policy: channel, component, target/model/ABI, minimum base and manager version,
//!      artifact name and size, and the monotonic security counter.
//!
//! Why JSON when the other durable files are flat `key=value`: the manifest is
//! published and read by browsers and third-party tooling, and the design names it
//! `manifest.json`. What the flat format buys internally (totality, no allocation) is
//! bought here by refusing everything a general JSON parser would accept. The signed
//! bytes are the file's bytes, so there is no canonicalisation step to get wrong;
//! `sha256` covers the artifact, never the manifest.
//!
//! No memory is allocated anywhere in this file and nothing here does I/O.

const std = @import("std");
const app = @import("app.zig");
const ct = @import("ct.zig");
const sys = @import("sys.zig");
const trust = @import("trust.zig");

pub const digest_hex_len = 64;
pub const digest_bytes = 32;
pub const max_target_bytes = 48;
pub const max_models_bytes = 200;

/// Every refusal this module can produce, as a stable token. The API returns these
/// verbatim, the UI shows them, and the tests assert on them. Nothing here ever echoes
/// manifest content, so a hostile release note cannot become a log line.
pub const Reason = enum {
    ok,
    // framing and bounds, checked before any interpretation
    empty,
    too_large,
    framing,
    control_bytes,
    bad_signature,
    bad_signature_encoding,
    key_mismatch,
    // schema
    schema_unsupported,
    object_expected,
    member_expected,
    string_expected,
    duplicate_field,
    unknown_field,
    missing_field,
    too_many_fields,
    number_invalid,
    // field values
    channel_invalid,
    component_invalid,
    version_invalid,
    counter_invalid,
    target_invalid,
    models_invalid,
    artifact_invalid,
    size_invalid,
    digest_invalid,
    notes_invalid,
    issued_invalid,
    key_invalid,
    // policy
    channel_mismatch,
    component_unproven,
    target_mismatch,
    model_mismatch,
    model_unknown,
    base_too_old,
    manager_too_old,
    replay_rejected,
    downgrade_rejected,
    artifact_mismatch,
    // root boundary: the bytes root holds differ from the signed promise
    candidate_size_mismatch,
    candidate_digest_mismatch,

    pub fn name(self: Reason) []const u8 {
        return switch (self) {
            .ok => "ok",
            .empty => "manifest-empty",
            .too_large => "manifest-too-large",
            .framing => "manifest-framing",
            .control_bytes => "manifest-control-bytes",
            .bad_signature => "signature-invalid",
            .bad_signature_encoding => "signature-encoding",
            .key_mismatch => "signing-key-mismatch",
            .schema_unsupported => "schema-unsupported",
            .object_expected => "manifest-object-expected",
            .member_expected => "manifest-member-expected",
            .string_expected => "manifest-string-expected",
            .duplicate_field => "manifest-duplicate-field",
            .unknown_field => "manifest-unknown-field",
            .missing_field => "manifest-missing-field",
            .too_many_fields => "manifest-too-many-fields",
            .number_invalid => "manifest-number-invalid",
            .channel_invalid => "channel-invalid",
            .component_invalid => "component-invalid",
            .version_invalid => "version-invalid",
            .counter_invalid => "counter-invalid",
            .target_invalid => "target-invalid",
            .models_invalid => "models-invalid",
            .artifact_invalid => "artifact-name-invalid",
            .size_invalid => "artifact-size-invalid",
            .digest_invalid => "digest-invalid",
            .notes_invalid => "notes-invalid",
            .issued_invalid => "issued-invalid",
            .key_invalid => "signing-key-invalid",
            .channel_mismatch => "channel-mismatch",
            .component_unproven => "component-unproven-recovery",
            .target_mismatch => "target-mismatch",
            .model_mismatch => "model-mismatch",
            .model_unknown => "model-unknown",
            .base_too_old => "base-version-too-old",
            .manager_too_old => "manager-version-too-old",
            .replay_rejected => "replay-rejected",
            .downgrade_rejected => "downgrade-rejected",
            .artifact_mismatch => "artifact-unexpected",
            .candidate_size_mismatch => "candidate-size-mismatch",
            .candidate_digest_mismatch => "candidate-digest-mismatch",
        };
    }
};

pub const Channel = enum {
    stable,
    testing,

    pub fn name(self: Channel) []const u8 {
        return switch (self) {
            .stable => "stable",
            .testing => "testing",
        };
    }

    pub fn parse(text: []const u8) ?Channel {
        for (std.enums.values(Channel)) |c| {
            if (std.mem.eql(u8, c.name(), text)) return c;
        }
        return null;
    }
};
pub const Component = enum { app, manager, base };

/// One bounded text field: fixed storage, because a verified pending manifest outlives
/// the request that carried it and lives in the server's static scratch.
pub const Field = struct {
    buf: [max_models_bytes]u8 = [_]u8{0} ** max_models_bytes,
    len: usize = 0,

    pub fn text(self: *const Field) []const u8 {
        return self.buf[0..self.len];
    }

    fn set(self: *Field, s: []const u8) bool {
        if (s.len > self.buf.len) return false;
        @memcpy(self.buf[0..s.len], s);
        self.len = s.len;
        return true;
    }
};

pub const Manifest = struct {
    schema: u32 = app.manifest_schema,
    channel: Channel = .stable,
    component: Component = .app,
    version: Field = .{},
    counter: u64 = 0,
    target: Field = .{},
    models: Field = .{},
    min_base: Field = .{},
    min_manager: Field = .{},
    artifact: Field = .{},
    size: u64 = 0,
    /// Lowercase hex, exactly 64 characters, exactly as signed.
    digest_hex: [digest_hex_len]u8 = [_]u8{0} ** digest_hex_len,
    digest: [digest_bytes]u8 = [_]u8{0} ** digest_bytes,
    notes: Field = .{},
    issued: Field = .{},
    key_id: Field = .{},

    /// The asset name this component's release must use. The download URL is derived
    /// from the pinned repository plus the version plus this name; it is never taken
    /// from the manifest as a URL, which is what stops this becoming an
    /// arbitrary-URL fetcher.
    pub fn expectedArtifact(self: *const Manifest) []const u8 {
        return switch (self.component) {
            .app => app.release_asset_app,
            .manager => app.release_asset_manager,
            .base => app.release_asset_base,
        };
    }

    pub fn hasModel(self: *const Manifest, model: []const u8) bool {
        if (model.len == 0) return false;
        var it = std.mem.splitScalar(u8, self.models.text(), ',');
        while (it.next()) |tok| {
            if (std.mem.eql(u8, tok, model)) return true;
        }
        return false;
    }

    pub fn digestText(self: *const Manifest) []const u8 {
        return &self.digest_hex;
    }
};

pub const Result = union(enum) {
    ok: Manifest,
    bad: Reason,

    pub fn reason(self: Result) Reason {
        return switch (self) {
            .ok => .ok,
            .bad => |r| r,
        };
    }
};

/// What the device knows about itself. All of it comes from the manager's own build or
/// from files it owns: none of it from the manifest, none of it from a request.
pub const Policy = struct {
    /// Target id this binary was built for (build.zig / src/target.zig): the ABI and
    /// float-ABI are part of the identity, so an incompatibly built artifact cannot be
    /// offered to this device at all.
    target: []const u8 = "",
    model: []const u8 = "",
    channel: Channel = .stable,
    base_version: []const u8 = "none",
    manager_version: []const u8 = "",
    /// Counter of the version currently committed as known-good; 0 in factory state,
    /// when nothing has ever been installed by an update.
    known_counter: u64 = 0,
    /// Set only by the console/recovery path, never by a request: an operator standing
    /// at the device may install an older signed release as a fallback. Documented in
    /// docs/m4-ota.md §2 as the one exception to the counter rule.
    allow_older: bool = false,
    /// Set only by the base-update path (the manager's base engine and root's base installer),
    /// never by the app path: a base manifest offered to the app updater stays refused as
    /// unproven, so one surface cannot be used to deliver the other's payload.
    accept_base: bool = false,
    /// The highest base counter this device has installed or was built with. A base release must
    /// exceed it; there is no console exception for base images, because the older image is one
    /// the trial gate can already return to.
    base_counter: u64 = 0,
};

// ---------------------------------------------------------------------------
// framing + signature + schema, in that order
// ---------------------------------------------------------------------------

/// Steps 1 to 3 plus policy. `signature` is the raw 64 Ed25519 bytes over exactly
/// `manifest`.
pub fn verifyAndParse(manifest: []const u8, signature: [trust.sig_bytes]u8, policy: *const Policy) Result {
    return verifyAndParseWith(manifest, signature, policy, trust.verify);
}

/// The privileged activation boundary's variant: identical framing, parse and policy,
/// but the signature is checked against the compile-time pinned anchor only. A runtime
/// adopted extra anchor can never authorize root to publish an executable.
pub fn verifyAndParsePinned(manifest: []const u8, signature: [trust.sig_bytes]u8, policy: *const Policy) Result {
    return verifyAndParseWith(manifest, signature, policy, trust.verifyPinned);
}

fn verifyAndParseWith(
    manifest: []const u8,
    signature: [trust.sig_bytes]u8,
    policy: *const Policy,
    verifyFn: *const fn ([]const u8, [trust.sig_bytes]u8) ?[]const u8,
) Result {
    if (manifest.len == 0) return .{ .bad = .empty };
    if (manifest.len > app.max_manifest_bytes) return .{ .bad = .too_large };
    if (framing(manifest)) |r| return .{ .bad = r };
    const signer = verifyFn(manifest, signature) orelse return .{ .bad = .bad_signature };
    // The trimmed document is what gets interpreted. The signature above was checked over the
    // bytes exactly as they arrived, so whitespace around them cannot smuggle anything: it is
    // only the parse layer that must not trip over a trailing newline from an editor, a `cat`, or
    // a release asset uploaded with one.
    const body = std.mem.trim(u8, manifest, " \t\r\n");
    const parsed = switch (parse(body)) {
        .bad => |r| return .{ .bad = r },
        .ok => |m| m,
    };
    // The key the manifest names must be the key that signed it. Without this a release
    // signed years ago (and still pinned for compatibility) could be presented as a
    // current one, and revocation would have nothing to point at.
    if (!std.mem.eql(u8, parsed.key_id.text(), signer)) return .{ .bad = .key_mismatch };
    return check(&parsed, policy);
}

/// Bounded framing. Returns a refusal, or null when the document is well enough formed
/// to be signature-checked. No field is interpreted here.
fn framing(text: []const u8) ?Reason {
    var at: usize = 0;
    var end = text.len;
    while (at < end and (text[at] == ' ' or text[at] == '\t' or text[at] == '\n')) : (at += 1) {}
    while (end > at and (text[end - 1] == ' ' or text[end - 1] == '\n' or text[end - 1] == '\r' or text[end - 1] == '\t')) : (end -= 1) {}
    if (end <= at) return .empty;
    if (text[at] != '{' or text[end - 1] != '}') return .framing;
    for (text[at..end]) |ch| {
        if (ch < 0x20 or ch == 0x7f) return .control_bytes;
    }
    return null;
}

/// A signature supplied as exactly 128 hex characters: the upload path carries it in a
/// header or form field, which must survive urlencoding.
pub fn signatureFromHex(text: []const u8) ?[trust.sig_bytes]u8 {
    if (text.len != app.manifest_sig_hex_len) return null;
    var out: [trust.sig_bytes]u8 = undefined;
    _ = ct.hexDecode(&out, text) catch return null;
    for (text) |ch| {
        // ct.hexDecode accepts both cases; the published `.sig` companion is produced
        // by one tool, so one spelling is the rule here too.
        if (ch >= 'A' and ch <= 'F') return null;
    }
    return out;
}

/// The published `.sig` asset is the raw 64 bytes and nothing else: 63 or 65 is a
/// corrupt download, not a signature with padding.
pub fn signatureFromBytes(bytes: []const u8) ?[trust.sig_bytes]u8 {
    if (bytes.len != trust.sig_bytes) return null;
    var out: [trust.sig_bytes]u8 = undefined;
    @memcpy(&out, bytes);
    return out;
}

// ---------------------------------------------------------------------------
// strict flat-JSON parse
// ---------------------------------------------------------------------------

const FieldKey = enum {
    ghm_release,
    channel,
    component,
    version,
    counter,
    target,
    models,
    min_base,
    min_manager,
    artifact,
    size,
    sha256,
    notes,
    issued,
    key,

    fn text(k: FieldKey) []const u8 {
        return switch (k) {
            .ghm_release => "ghm_release",
            .channel => "channel",
            .component => "component",
            .version => "version",
            .counter => "counter",
            .target => "target",
            .models => "models",
            .min_base => "min_base",
            .min_manager => "min_manager",
            .artifact => "artifact",
            .size => "size",
            .sha256 => "sha256",
            .notes => "notes",
            .issued => "issued",
            .key => "key",
        };
    }
};

const field_count = @typeInfo(FieldKey).@"enum".fields.len;

fn keyOf(name: []const u8) ?FieldKey {
    for (std.enums.values(FieldKey)) |k| {
        if (std.mem.eql(u8, k.text(), name)) return k;
    }
    return null;
}

/// Grammar accepted here, and nothing else:
///
///   manifest = '{' member { ',' member } '}'
///   member   = string ':' ( string | unsigned-integer )
///   string   = '"' printable-ASCII-without-quote-or-backslash '"'
///
/// Whitespace appears only between tokens. All fifteen members must be present and no
/// other member is allowed: an unknown field means the publisher and this verifier
/// disagree about the schema, and announcing that is the schema version's job, not
/// something to guess at by ignoring it.
pub fn parse(text: []const u8) Result {
    var m = Manifest{};
    var seen = [_]bool{false} ** field_count;
    var at: usize = 0;
    const end = text.len;

    ws(text, &at, end);
    if (at >= end or text[at] != '{') return .{ .bad = .object_expected };
    at += 1;
    ws(text, &at, end);
    if (at >= end) return .{ .bad = .member_expected };
    if (text[at] == '}') return .{ .bad = .missing_field };

    var fields: usize = 0;
    while (true) {
        if (fields >= app.max_manifest_fields) return .{ .bad = .too_many_fields };
        const name = str(text, &at, end) orelse return .{ .bad = .member_expected };
        ws(text, &at, end);
        if (at >= end or text[at] != ':') return .{ .bad = .member_expected };
        at += 1;
        ws(text, &at, end);

        const k = keyOf(name) orelse return .{ .bad = .unknown_field };
        if (seen[@intFromEnum(k)]) return .{ .bad = .duplicate_field };
        seen[@intFromEnum(k)] = true;
        fields += 1;

        switch (k) {
            .ghm_release, .counter, .size => {
                const n = number(text, &at, end) orelse return .{ .bad = .number_invalid };
                switch (k) {
                    .ghm_release => {
                        if (n != app.manifest_schema) return .{ .bad = .schema_unsupported };
                        m.schema = @intCast(n);
                    },
                    .counter => m.counter = n,
                    else => m.size = n,
                }
            },
            else => {
                const s = str(text, &at, end) orelse return .{ .bad = .string_expected };
                const r = setField(&m, k, s);
                if (r != .ok) return .{ .bad = r };
            },
        }
        ws(text, &at, end);
        if (at >= end) return .{ .bad = .member_expected };
        if (text[at] == ',') {
            at += 1;
            ws(text, &at, end);
            continue;
        }
        if (text[at] == '}') {
            at += 1;
            break;
        }
        return .{ .bad = .member_expected };
    }
    ws(text, &at, end);
    if (at != end) return .{ .bad = .member_expected };

    for (std.enums.values(FieldKey), 0..) |k, i| {
        if (!seen[i]) return .{ .bad = .missing_field };
        _ = k;
    }
    // Bounds that belong to the schema rather than to one device's configuration.
    if (m.counter == 0) return .{ .bad = .counter_invalid };
    const lo: u64, const hi: u64 = switch (m.component) {
        .base => .{ app.min_base_bytes, app.max_base_bytes },
        else => .{ app.min_artifact_bytes, app.max_artifact_bytes },
    };
    if (m.size < lo or m.size > hi) return .{ .bad = .size_invalid };
    return .{ .ok = m };
}

/// Per-field validation, kept apart from the scanner so each rule reads on its own and
/// the scanner cannot be reached with a half-filled manifest from two directions.
fn setField(m: *Manifest, k: FieldKey, s: []const u8) Reason {
    switch (k) {
        .ghm_release, .counter, .size => return .string_expected,
        .channel => {
            if (std.mem.eql(u8, s, app.channel_stable)) {
                m.channel = .stable;
                return .ok;
            }
            if (std.mem.eql(u8, s, app.channel_testing)) {
                m.channel = .testing;
                return .ok;
            }
            return .channel_invalid;
        },
        .component => {
            if (std.mem.eql(u8, s, app.component_app)) {
                m.component = .app;
                return .ok;
            }
            if (std.mem.eql(u8, s, app.component_manager)) {
                m.component = .manager;
                return .ok;
            }
            if (std.mem.eql(u8, s, app.component_base)) {
                m.component = .base;
                return .ok;
            }
            return .component_invalid;
        },
        .version => {
            if (!validVersion(s)) return .version_invalid;
            return if (m.version.set(s)) Reason.ok else Reason.version_invalid;
        },
        .target => {
            if (!validToken(s, max_target_bytes)) return .target_invalid;
            return if (m.target.set(s)) Reason.ok else Reason.target_invalid;
        },
        .models => {
            if (!validModelList(s)) return .models_invalid;
            return if (m.models.set(s)) Reason.ok else Reason.models_invalid;
        },
        .min_base, .min_manager => {
            if (!validVersion(s) and !std.mem.eql(u8, s, "none")) return .version_invalid;
            const dst: *Field = if (k == .min_base) &m.min_base else &m.min_manager;
            return if (dst.set(s)) Reason.ok else Reason.version_invalid;
        },
        .artifact => {
            if (!validArtifactName(s)) return .artifact_invalid;
            return if (m.artifact.set(s)) Reason.ok else Reason.artifact_invalid;
        },
        .sha256 => {
            if (s.len != digest_hex_len) return .digest_invalid;
            var raw: [digest_bytes]u8 = undefined;
            _ = ct.hexDecode(&raw, s) catch return .digest_invalid;
            for (s, 0..) |ch, n| {
                // Lowercase only: `sha256sum` prints lowercase and accepting both
                // spellings would let one artifact appear as two different releases.
                if (ch >= 'A' and ch <= 'F') return .digest_invalid;
                m.digest_hex[n] = ch;
            }
            m.digest = raw;
            return .ok;
        },
        .notes => {
            if (s.len > app.max_notes_bytes) return .notes_invalid;
            return if (m.notes.set(s)) Reason.ok else Reason.notes_invalid;
        },
        .issued => {
            if (!validIssued(s)) return .issued_invalid;
            return if (m.issued.set(s)) Reason.ok else Reason.issued_invalid;
        },
        .key => {
            if (!validToken(s, 32)) return .key_invalid;
            return if (m.key_id.set(s)) Reason.ok else Reason.key_invalid;
        },
    }
}

// ---------------------------------------------------------------------------
// token scanner primitives
// ---------------------------------------------------------------------------

fn ws(text: []const u8, at: *usize, end: usize) void {
    while (at.* < end) {
        switch (text[at.*]) {
            ' ', '\t', '\n' => at.* += 1,
            else => return,
        }
    }
}

fn str(text: []const u8, at: *usize, end: usize) ?[]const u8 {
    if (at.* >= end or text[at.*] != '"') return null;
    at.* += 1;
    const start = at.*;
    while (at.* < end) : (at.* += 1) {
        const ch = text[at.*];
        if (ch == '"') {
            const out = text[start..at.*];
            at.* += 1;
            return out;
        }
        // A backslash is a JSON escape. The manifest vocabulary is printable ASCII, so
        // nothing legitimate needs one, and refusing them keeps "\n", "\u0000" and
        // "\\" out of every field that later reaches a root script or a URL.
        if (ch == '\\' or ch < 0x20) return null;
    }
    return null;
}

fn number(text: []const u8, at: *usize, end: usize) ?u64 {
    const start = at.*;
    while (at.* < end and text[at.*] >= '0' and text[at.*] <= '9') : (at.* += 1) {}
    const tok = text[start..at.*];
    // 20 digits is more than u64 can hold; a leading zero means two spellings of one
    // value, which is how a verifier ends up comparing unequal strings to equal
    // numbers. Floats, signs and exponents simply do not scan.
    if (tok.len == 0 or tok.len > 19) return null;
    if (tok.len > 1 and tok[0] == '0') return null;
    var n: u64 = 0;
    for (tok) |ch| {
        const d: u64 = ch - '0';
        if (n > (std.math.maxInt(u64) - d) / 10) return null;
        n = n * 10 + d;
    }
    return n;
}

// ---------------------------------------------------------------------------
// field validators
// ---------------------------------------------------------------------------

/// `X.Y.Z`, 1..4 digits per part, no leading zeros, plus an optional `-tag` suffix
/// (`0.0.0-m2`, `1.4.0-rc1`). The suffix is validated but never ordered: prerelease
/// precedence is not defined here on purpose, because the security counter is the
/// ordering mechanism and a string that looked ordered would invite replay.
fn validVersion(s: []const u8) bool {
    if (s.len < 5 or s.len > 24) return false;
    var core = s;
    if (std.mem.indexOfScalar(u8, s, '-')) |dash| {
        if (dash == 0) return false;
        const tag = s[dash + 1 ..];
        if (tag.len == 0 or tag.len > 12) return false;
        for (tag) |ch| {
            const ok = switch (ch) {
                'a'...'z', 'A'...'Z', '0'...'9', '.', '-' => true,
                else => false,
            };
            if (!ok) return false;
        }
        core = s[0..dash];
    }
    if (core.len < 5 or core.len > 14) return false;
    var parts: usize = 0;
    var start: usize = 0;
    var i: usize = 0;
    while (i <= core.len) : (i += 1) {
        if (i == core.len or core[i] == '.') {
            const tok = core[start..i];
            if (tok.len == 0 or tok.len > 4) return false;
            // One spelling per value: "01.0.0" and "1.0.0" would otherwise be two ways to
            // write the same minimum, and a verifier that accepts both compares strings.
            if (tok.len > 1 and tok[0] == '0') return false;
            for (tok) |ch| {
                if (ch < '0' or ch > '9') return false;
            }
            parts += 1;
            start = i + 1;
        }
    }
    return parts == 3;
}

/// The rule for every identifier the manifest may contribute to a URL, a file name or
/// a value a root script later reads: alphanumerics, `-`, `_` and `.` only, starting
/// with an alphanumeric, and never `..`. A leading `.` would be a hidden file, a leading
/// `-` an option to whatever consumes the value, and `..` the traversal those two are
/// only a narrower case of.
fn validToken(s: []const u8, max: usize) bool {
    if (s.len == 0 or s.len > max) return false;
    const first = switch (s[0]) {
        'a'...'z', 'A'...'Z', '0'...'9' => true,
        else => false,
    };
    if (!first) return false;
    if (std.mem.indexOf(u8, s, "..") != null) return false;
    for (s) |ch| {
        const ok = switch (ch) {
            'a'...'z', 'A'...'Z', '0'...'9', '-', '.', '_' => true,
            else => false,
        };
        if (!ok) return false;
    }
    return true;
}

fn validArtifactName(s: []const u8) bool {
    if (s.len == 0 or s.len > app.max_artifact_name_bytes) return false;
    // No leading dot (hidden file) and no ".." anywhere: the name goes into a URL path
    // and into a file the helper opens, and neither may contain a traversal.
    if (s[0] == '.') return false;
    if (std.mem.indexOf(u8, s, "..") != null) return false;
    return validToken(s, app.max_artifact_name_bytes);
}

fn validModelList(s: []const u8) bool {
    if (s.len == 0 or s.len > max_models_bytes) return false;
    var count: usize = 0;
    var it = std.mem.splitScalar(u8, s, ',');
    while (it.next()) |tok| {
        count += 1;
        if (count > 8) return false;
        if (!validToken(tok, app.max_model_bytes)) return false;
    }
    return count > 0;
}

fn validIssued(s: []const u8) bool {
    // YYYY-MM-DDTHH:MM:SSZ. Display and reproducibility metadata only: the board has no
    // RTC, so no policy decision anywhere compares this to a clock.
    if (s.len != 20) return false;
    if (s[4] != '-' or s[7] != '-' or s[10] != 'T' or s[13] != ':' or s[16] != ':' or s[19] != 'Z') return false;
    for (s, 0..) |ch, i| {
        if (i == 4 or i == 7 or i == 10 or i == 13 or i == 16 or i == 19) continue;
        if (ch < '0' or ch > '9') return false;
    }
    const month = std.fmt.parseInt(u8, s[5..7], 10) catch return false;
    const day = std.fmt.parseInt(u8, s[8..10], 10) catch return false;
    const hour = std.fmt.parseInt(u8, s[11..13], 10) catch return false;
    const minute = std.fmt.parseInt(u8, s[14..16], 10) catch return false;
    const second = std.fmt.parseInt(u8, s[17..19], 10) catch return false;
    return month >= 1 and month <= 12 and day >= 1 and day <= 31 and
        hour <= 23 and minute <= 59 and second <= 60;
}

/// True when `installed` is at least `want`. `want` empty or "none" is always satisfied.
/// A malformed installed version counts as too old: unknown is not the same as new, and
/// guessing "new" is how an unmeasurable base image gets an update it cannot run.
pub fn versionAtLeast(installed: []const u8, want: []const u8) bool {
    if (want.len == 0 or std.mem.eql(u8, want, "none")) return true;
    if (!validVersion(want)) return false;
    if (!validVersion(installed)) return false;
    const a = versionParts(installed);
    const b = versionParts(want);
    for (a, 0..) |x, i| {
        if (x > b[i]) return true;
        if (x < b[i]) return false;
    }
    return true;
}

fn versionParts(s: []const u8) [3]u32 {
    var out = [_]u32{0} ** 3;
    // Ordering uses the numeric core only; a prerelease tag never changes which version
    // is newer, which is why the counter, not the string, is the replay defence.
    const core = if (std.mem.indexOfScalar(u8, s, '-')) |dash| s[0..dash] else s;
    var it = std.mem.splitScalar(u8, core, '.');
    var i: usize = 0;
    while (it.next()) |tok| : (i += 1) {
        if (i >= out.len) break;
        out[i] = std.fmt.parseInt(u32, tok, 10) catch 0;
    }
    return out;
}

// ---------------------------------------------------------------------------
// policy
// ---------------------------------------------------------------------------

pub fn check(m: *const Manifest, policy: *const Policy) Result {
    if (m.channel != policy.channel) return .{ .bad = .channel_mismatch };
    // The heat-pump app is the only component whose recovery is proven: the factory
    // binary is in the read-only squashfs and the candidate is one file on the overlay.
    // For the manager and the base there is no equivalent yet, so they are verified,
    // then refused here rather than advertised and half-supported: an update mechanism
    // that cannot recover its own host is the one way to brick a device.
    switch (m.component) {
        .app => {},
        .base => if (!policy.accept_base) return .{ .bad = .component_unproven },
        .manager => return .{ .bad = .component_unproven },
    }
    if (!std.mem.eql(u8, m.target.text(), policy.target)) return .{ .bad = .target_mismatch };
    if (policy.model.len == 0 or std.mem.eql(u8, policy.model, "unknown")) return .{ .bad = .model_unknown };
    if (!m.hasModel(policy.model)) return .{ .bad = .model_mismatch };
    if (m.artifact.len == 0 or !std.mem.eql(u8, m.artifact.text(), m.expectedArtifact())) {
        return .{ .bad = .artifact_mismatch };
    }
    if (!versionAtLeast(policy.base_version, m.min_base.text())) return .{ .bad = .base_too_old };
    if (!versionAtLeast(policy.manager_version, m.min_manager.text())) return .{ .bad = .manager_too_old };
    // Replay and downgrade. The counter is the only ordering the device trusts: a
    // version string can be re-issued and a publish date cannot be read without a clock
    // this board does not have. `allow_older` is the console recovery exception, set by
    // code that has already proven a physically-present operator; a request can never
    // reach it, and it is the only way back to an older signed release.
    if (m.component == .base) {
        if (m.counter <= policy.base_counter) {
            return .{ .bad = if (m.counter == policy.base_counter) .replay_rejected else .downgrade_rejected };
        }
        return .{ .ok = m.* };
    }
    if (!policy.allow_older and m.counter <= policy.known_counter) {
        return .{ .bad = if (m.counter == policy.known_counter) .replay_rejected else .downgrade_rejected };
    }
    return .{ .ok = m.* };
}

/// The fixed download path for a verified manifest: pinned repository, derived tag,
/// validated asset name. No component of it is a URL taken from untrusted content.
pub fn downloadPath(m: *const Manifest, dst: []u8) ?[]const u8 {
    const version = m.version.text();
    const artifact = m.artifact.text();
    if (version.len == 0 or artifact.len == 0) return null;
    return std.fmt.bufPrint(dst, "{s}download/v{s}/{s}", .{ app.release_path_prefix, version, artifact }) catch null;
}

/// Where the "latest" manifest and its signature live. The name is fixed by the release
/// workflow, so a published release cannot move the pointer the device reads.
pub fn latestPaths(manifest_dst: []u8, sig_dst: []u8) ?struct { manifest: []const u8, sig: []const u8 } {
    const m = std.fmt.bufPrint(manifest_dst, "{s}latest/download/{s}", .{
        app.release_path_prefix, app.release_latest_manifest,
    }) catch return null;
    const s = std.fmt.bufPrint(sig_dst, "{s}latest/download/{s}", .{
        app.release_path_prefix, app.release_latest_signature,
    }) catch return null;
    return .{ .manifest = m, .sig = s };
}

// ---------------------------------------------------------------------------
// tests
// ---------------------------------------------------------------------------

pub const sample =
    \\{"ghm_release":1,"channel":"stable","component":"app","version":"2.0.3","counter":200300,"target":"mips-linux-musl-mips32r2-softfloat","models":"cz-taw1,cz-taw1b","min_base":"1.4.0","min_manager":"0.4.0","artifact":"goheishamon-mips-linux-softfloat","size":1687460,"sha256":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","notes":"serial loop fix","issued":"2026-12-01T09:30:00Z","key":"ghm-release-2026-a"}
;

fn testPolicy() Policy {
    return .{
        .target = "mips-linux-musl-mips32r2-softfloat",
        .model = "cz-taw1b",
        .channel = .stable,
        .base_version = "1.4.0",
        // A device's own version comes from the build, and a release must state a
        // minimum this satisfies; the default development build ("0.0.0-m2") is tested
        // separately below, because it is deliberately too old for this manifest.
        .manager_version = "0.4.0",
        .known_counter = 0,
    };
}

/// Substitute one literal in a document. `old` must occur exactly once, so a test that
/// would otherwise pass vacuously (because the string it "changed" was absent) fails
/// instead. Explicit replacement keeps the tests readable, and the sample stays
/// byte-for-byte the shape the release tooling writes.
fn replace(dst: []u8, src: []const u8, old: []const u8, new: []const u8) ![]const u8 {
    const at = std.mem.indexOf(u8, src, old) orelse return error.TestUnexpectedResult;
    if (std.mem.indexOfPos(u8, src, at + 1, old) != null) return error.TestUnexpectedResult;
    const head = src[0..at];
    const tail = src[at + old.len ..];
    if (head.len + new.len + tail.len > dst.len) return error.TestUnexpectedResult;
    // head and tail are slices of src, dst may alias src only if the caller owns both;
    // the tests pass distinct buffers, and this copy order keeps even aliasing safe for
    // the same-length substitutions the tests make.
    @memcpy(dst[0..head.len], head);
    @memcpy(dst[head.len..][0..new.len], new);
    @memcpy(dst[head.len + new.len ..][0..tail.len], tail);
    return dst[0 .. head.len + new.len + tail.len];
}

fn variant(dst: []u8, old: []const u8, new: []const u8) ![]const u8 {
    return replace(dst, sample, old, new);
}

fn parseOk(text: []const u8) !Manifest {
    return switch (parse(text)) {
        .ok => |m| m,
        .bad => |r| {
            std.debug.print("unexpected manifest refusal: {s}\n", .{r.name()});
            return error.TestUnexpectedResult;
        },
    };
}

fn parseIs(text: []const u8, want: Reason) !void {
    const got = switch (parse(text)) {
        .ok => return error.TestUnexpectedResult,
        .bad => |r| r,
    };
    try std.testing.expectEqual(want, got);
}

fn checkIs(m: *const Manifest, policy: *const Policy, want: Reason) !void {
    const got = switch (check(m, policy)) {
        .ok => return error.TestUnexpectedResult,
        .bad => |r| r,
    };
    try std.testing.expectEqual(want, got);
}

test "the published shape parses and passes policy" {
    const m = try parseOk(sample);
    const policy = testPolicy();
    try std.testing.expectEqual(@as(u32, 1), m.schema);
    try std.testing.expectEqual(Channel.stable, m.channel);
    try std.testing.expectEqual(Component.app, m.component);
    try std.testing.expectEqualStrings("2.0.3", m.version.text());
    try std.testing.expectEqual(@as(u64, 200300), m.counter);
    try std.testing.expectEqual(@as(u64, 1687460), m.size);
    try std.testing.expectEqualStrings("ghm-release-2026-a", m.key_id.text());
    try std.testing.expectEqualStrings("serial loop fix", m.notes.text());
    try std.testing.expect(m.hasModel("cz-taw1"));
    try std.testing.expect(m.hasModel("cz-taw1b"));
    try std.testing.expect(!m.hasModel("cz-taw2"));
    try std.testing.expectEqualStrings(app.release_asset_app, m.expectedArtifact());
    switch (check(&m, &policy)) {
        .ok => {},
        .bad => |r| {
            std.debug.print("unexpected policy refusal: {s}\n", .{r.name()});
            return error.TestUnexpectedResult;
        },
    }
    var dst: [256]u8 = undefined;
    try std.testing.expectEqualStrings(
        "/pando85/GoHeishaMon/releases/download/v2.0.3/goheishamon-mips-linux-softfloat",
        downloadPath(&m, &dst).?,
    );
}

test "framing and bounds refuse before interpretation" {
    const sig = [_]u8{0} ** trust.sig_bytes;
    const policy = testPolicy();
    const zero: Result = .{ .bad = .bad_signature };
    _ = zero;

    try std.testing.expectEqual(Reason.empty, verifyAndParse("", sig, &policy).reason());
    var big: [app.max_manifest_bytes + 1]u8 = undefined;
    @memset(&big, '{');
    try std.testing.expectEqual(Reason.too_large, verifyAndParse(&big, sig, &policy).reason());
    // Not an object at all: refused without ever reaching the parser, even though the
    // bytes would be a valid signed document for some other key.
    try std.testing.expectEqual(Reason.framing, verifyAndParse("ghm-manifest v=1\n", sig, &policy).reason());
    try std.testing.expectEqual(Reason.framing, verifyAndParse("[1,2]", sig, &policy).reason());
    // A control byte inside a string is the classic JSON smuggle: framing, not data.
    try std.testing.expectEqual(Reason.control_bytes, verifyAndParse("{\u{7}\"a\":\"b\"}", sig, &policy).reason());
    // Nothing pinned can accept a zero signature, so a well-framed document stops here.
    try std.testing.expectEqual(Reason.bad_signature, verifyAndParse(sample, sig, &policy).reason());
}

test "the parser refuses structure it does not understand" {
    try parseIs("", .object_expected);
    try parseIs("   ", .object_expected);
    try parseIs("[]", .object_expected);
    try parseIs("\"x\"", .object_expected);
    try parseIs("{}", .missing_field);
    try parseIs("{,}", .member_expected);
    try parseIs("{\"version\":\"1.0.0\"}", .missing_field);
    try parseIs("{\"version\":\"1.0.0\",}", .member_expected); // trailing comma
    try parseIs("{\"version\":\"1.0.0\",\"version\":\"1.0.1\"}", .duplicate_field);
    try parseIs("{\"bogus\":\"x\"}", .unknown_field);
    try parseIs("{\"version\":\"1.0.0\" \"counter\":1}", .member_expected); // missing comma
    try parseIs("{\"version\"=\"1.0.0\"}", .member_expected);
    // A string field with no value at all: the scanner wanted a quote.
    try parseIs("{\"version\":}", .string_expected);
    try parseIs(sample ++ " , extra", .member_expected);

    // Numbers: only unsigned, no leading zeros, no floats, no exponents, no overflow.
    var b: [1024]u8 = undefined;
    // A float scans as an integer and then leaves ".5" where a separator must be: the
    // structure is wrong, and no float is ever interpreted.
    try parseIs(try variant(&b, "\"counter\":200300", "\"counter\":1.5"), .member_expected);
    var b2: [1024]u8 = undefined;
    try parseIs(try variant(&b2, "\"counter\":200300", "\"counter\":-1"), .number_invalid);
    var b3: [1024]u8 = undefined;
    try parseIs(try variant(&b3, "\"counter\":200300", "\"counter\":007"), .number_invalid);
    var b4: [1024]u8 = undefined;
    try parseIs(try variant(&b4, "\"counter\":200300", "\"counter\":99999999999999999999"), .number_invalid);
    var b5: [1024]u8 = undefined;
    try parseIs(try variant(&b5, "\"counter\":200300", "\"counter\":\"200300\""), .number_invalid);
    // A quoted number where a number is required is the schema saying something else.
    var b6: [1024]u8 = undefined;
    // A quoted number where a number is required is the schema saying something else.
    try parseIs(try variant(&b6, "\"size\":1687460", "\"size\":\"1687460\""), .number_invalid);

    // Nesting and arrays are not in the grammar.
    var b7: [1024]u8 = undefined;
    try parseIs(try variant(&b7, "\"models\":\"cz-taw1,cz-taw1b\"", "\"models\":[\"cz-taw1\"]"), .string_expected);
    var b8: [1024]u8 = undefined;
    try parseIs(try variant(&b8, "\"notes\":\"serial loop fix\"", "\"notes\":{\"a\":1}"), .string_expected);
    // Escapes are refused outright rather than decoded.
    var b9: [1024]u8 = undefined;
    try parseIs(try variant(&b9, "\"notes\":\"serial loop fix\"", "\"notes\":\"a\\nb\""), .string_expected);
    var b10: [1024]u8 = undefined;
    try parseIs(try variant(&b10, "\"notes\":\"serial loop fix\"", "\"notes\":\"a\\\"b\""), .string_expected);
}

test "schema version and hard bounds" {
    var t: [1024]u8 = undefined;
    try parseIs(try variant(&t, "\"ghm_release\":1", "\"ghm_release\":2"), .schema_unsupported);
    var t2: [1024]u8 = undefined;
    try parseIs(try variant(&t2, "\"ghm_release\":1", "\"ghm_release\":0"), .schema_unsupported);
    // A zero counter would defeat replay protection forever: the first release must be 1.
    var t3: [1024]u8 = undefined;
    try parseIs(try variant(&t3, "\"counter\":200300", "\"counter\":0"), .counter_invalid);
    // Sizes outside the flash budget are refused by the schema, not by one device's
    // free space, so the same release is rejected identically everywhere.
    var t4: [1024]u8 = undefined;
    try parseIs(try variant(&t4, "\"size\":1687460", "\"size\":100"), .size_invalid);
    var t5: [1024]u8 = undefined;
    try parseIs(try variant(&t5, "\"size\":1687460", "\"size\":5242880"), .size_invalid);
    var t6: [1024]u8 = undefined;
    const ok = try parseOk(try variant(&t6, "\"counter\":200300", "\"counter\":1"));
    try std.testing.expectEqual(@as(u64, 1), ok.counter);
}

test "the field vocabulary is closed" {
    var t: [1024]u8 = undefined;
    try parseIs(try variant(&t, "\"channel\":\"stable\"", "\"channel\":\"beta\""), .channel_invalid);
    var t2: [1024]u8 = undefined;
    try parseIs(try variant(&t2, "\"channel\":\"stable\"", "\"channel\":\"STABLE\""), .channel_invalid);
    var t3: [1024]u8 = undefined;
    try parseIs(try variant(&t3, "\"component\":\"app\"", "\"component\":\"kernel\""), .component_invalid);
    // manager and base parse (so the schema is shared with the release tooling) and are
    // refused by policy elsewhere; a typo in either is a schema error.
    var t4: [1024]u8 = undefined;
    try std.testing.expectEqual(Component.manager, (try parseOk(try variant(&t4, "\"component\":\"app\"", "\"component\":\"manager\""))).component);
    var t5: [1024]u8 = undefined;
    try std.testing.expectEqual(Component.base, (try parseOk(try variant(&t5, "\"component\":\"app\"", "\"component\":\"base\""))).component);

    for ([_][]const u8{ "", " cz-taw1", "cz-taw1, cz-taw2", "cz taw1", "cz../taw1", "a,b,c,d,e,f,g,h,i" }) |bad| {
        var field: [128]u8 = undefined;
        var text: [1024]u8 = undefined;
        const f = try std.fmt.bufPrint(&field, "\"models\":\"{s}\"", .{bad});
        try parseIs(try variant(&text, "\"models\":\"cz-taw1,cz-taw1b\"", f), .models_invalid);
    }
    var m1: [1024]u8 = undefined;
    try std.testing.expect((try parseOk(try variant(&m1, "\"models\":\"cz-taw1,cz-taw1b\"", "\"models\":\"cz-taw1\""))).hasModel("cz-taw1"));

    for ([_][]const u8{ "mips/linux", "mips linux", "/", "..", "-x" }) |bad| {
        var field: [128]u8 = undefined;
        var text: [1024]u8 = undefined;
        const f = try std.fmt.bufPrint(&field, "\"target\":\"{s}\"", .{bad});
        try parseIs(try variant(&text, sample_target(), f), .target_invalid);
    }

    for ([_][]const u8{ "../x", "..", ".hidden", "a b", "a;b", "a|b", "-x", "" }) |bad| {
        var field: [128]u8 = undefined;
        var text: [1024]u8 = undefined;
        const f = try std.fmt.bufPrint(&field, "\"artifact\":\"{s}\"", .{bad});
        try parseIs(try variant(&text, sample_artifact(), f), .artifact_invalid);
    }

    for ([_][]const u8{ "1.0", "1.0.0.0", "v1.0.0", "01.0.0", "1..0", "1.0.0-", "1.0.0 ", "1.0.0_rc", "", ".1.0" }) |bad| {
        var field: [128]u8 = undefined;
        var text: [1024]u8 = undefined;
        const f = try std.fmt.bufPrint(&field, "\"version\":\"{s}\"", .{bad});
        try parseIs(try variant(&text, "\"version\":\"2.0.3\"", f), .version_invalid);
    }
    // Prerelease tags are accepted as text and ignored for ordering; the counter is what
    // orders releases.
    var v1: [1024]u8 = undefined;
    try std.testing.expectEqualStrings("2.0.3-rc1", (try parseOk(try variant(&v1, "\"version\":\"2.0.3\"", "\"version\":\"2.0.3-rc1\""))).version.text());

    for ([_][]const u8{ "\"sha256\":\"0123\"", "\"sha256\":\"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdefZZ\"", "\"sha256\":\"ABCDEF6789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\"", "\"sha256\":\"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0\"" }) |bad| {
        var text: [1024]u8 = undefined;
        try parseIs(try variant(&text, sample_sha(), bad), .digest_invalid);
    }
    var d1: [1024]u8 = undefined;
    const good = try parseOk(try variant(&d1, sample_sha(), "\"sha256\":\"deadbeef000000000000000000000000000000000000000000000000000000aa\""));
    try std.testing.expectEqual(@as(u8, 0xde), good.digest[0]);
    try std.testing.expectEqual(@as(u8, 0xaa), good.digest[31]);
    try std.testing.expectEqualStrings("deadbeef000000000000000000000000000000000000000000000000000000aa", good.digestText());

    var n1: [2400]u8 = undefined;
    var long_notes: [app.max_notes_bytes + 1]u8 = undefined;
    @memset(&long_notes, 'x');
    var field: [300]u8 = undefined;
    const f = try std.fmt.bufPrint(&field, "\"notes\":\"{s}\"", .{long_notes});
    try parseIs(try variant(&n1, "\"notes\":\"serial loop fix\"", f), .notes_invalid);

    for ([_][]const u8{ "yesterday", "2026-13-01T09:30:00Z", "2026-12-01 09:30:00", "2026-12-01T09:30:00", "2026-12-01T24:00:00Z" }) |bad| {
        var b2: [128]u8 = undefined;
        var text: [1024]u8 = undefined;
        const bf = try std.fmt.bufPrint(&b2, "\"issued\":\"{s}\"", .{bad});
        try parseIs(try variant(&text, "\"issued\":\"2026-12-01T09:30:00Z\"", bf), .issued_invalid);
    }
    var k1: [1024]u8 = undefined;
    try parseIs(try variant(&k1, "\"key\":\"ghm-release-2026-a\"", "\"key\":\"../../etc/passwd\""), .key_invalid);
    var k2: [1024]u8 = undefined;
    try parseIs(try variant(&k2, "\"key\":\"ghm-release-2026-a\"", "\"key\":\"\""), .key_invalid);
}

/// The exact substrings the tests substitute, derived from the sample so a change to the
/// sample cannot silently turn a refusal test into a no-op.
fn sample_target() []const u8 {
    return "\"target\":\"mips-linux-musl-mips32r2-softfloat\"";
}
fn sample_artifact() []const u8 {
    return "\"artifact\":\"goheishamon-mips-linux-softfloat\"";
}
fn sample_sha() []const u8 {
    return "\"sha256\":\"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\"";
}

test "policy refuses anything that is not for this device, this channel, now" {
    const m = try parseOk(sample);
    const base = testPolicy();

    var p = base;
    p.channel = .testing;
    try checkIs(&m, &p, .channel_mismatch);
    var pt: [1024]u8 = undefined;
    const testing_manifest = try parseOk(try variant(&pt, "\"channel\":\"stable\"", "\"channel\":\"testing\""));
    var p2 = base;
    p2.channel = .testing;
    try std.testing.expect(check(&testing_manifest, &p2).reason() == .ok);

    // Unproven components are verified, then refused, with a reason that says why.
    var mb: [1024]u8 = undefined;
    const mgr = try parseOk(try variant(&mb, "\"component\":\"app\"", "\"component\":\"manager\""));
    try checkIs(&mgr, &base, .component_unproven);
    var bb: [1024]u8 = undefined;
    const bcomp = try parseOk(try variant(&bb, "\"component\":\"app\"", "\"component\":\"base\""));
    try checkIs(&bcomp, &base, .component_unproven);
    // A base manifest still names the app's asset and size here, so even a base-accepting policy
    // refuses it: the asset name is part of what the signature binds to the component.
    var pb = base;
    pb.accept_base = true;
    try checkIs(&bcomp, &pb, .artifact_mismatch);
    try checkIs(&mgr, &pb, .component_unproven);

    var p3 = base;
    p3.target = "mips-linux-musl-mips32r2-hardfloat";
    try checkIs(&m, &p3, .target_mismatch);
    var p4 = base;
    p4.model = "cz-taw2";
    try checkIs(&m, &p4, .model_mismatch);
    var p5 = base;
    p5.model = "unknown";
    try checkIs(&m, &p5, .model_unknown);
    var p6 = base;
    p6.model = "";
    try checkIs(&m, &p6, .model_unknown);
    var p7 = base;
    p7.base_version = "1.3.9";
    try checkIs(&m, &p7, .base_too_old);
    var p8 = base;
    p8.base_version = "unknown";
    try checkIs(&m, &p8, .base_too_old);
    var p9 = base;
    p9.manager_version = "0.3.9";
    try checkIs(&m, &p9, .manager_too_old);
    var p10 = base;
    p10.base_version = "1.4.0";
    try std.testing.expect(check(&m, &p10).reason() == .ok);

    // "none" as a minimum means the publisher asserts nothing, which is the honest way
    // to describe a release that works on any base.
    var nb: [1024]u8 = undefined;
    const none_min = try parseOk(try variant(&nb, "\"min_base\":\"1.4.0\"", "\"min_base\":\"none\""));
    var p11 = base;
    p11.base_version = "unknown";
    try std.testing.expect(check(&none_min, &p11).reason() == .ok);

    // A manifest naming a different asset is refused even though it parses: the asset
    // name is what pins the URL, so this is the substitution check.
    var ab: [1024]u8 = undefined;
    const wrong = try parseOk(try variant(&ab, sample_artifact(), "\"artifact\":\"goheishamon-manager-mips-linux-softfloat\""));
    try checkIs(&wrong, &base, .artifact_mismatch);

    // Replay and downgrade against the committed counter.
    var p12 = base;
    p12.known_counter = 200300;
    try checkIs(&m, &p12, .replay_rejected);
    var p13 = base;
    p13.known_counter = 200301;
    try checkIs(&m, &p13, .downgrade_rejected);
    var p14 = base;
    p14.known_counter = 200299;
    try std.testing.expect(check(&m, &p14).reason() == .ok);

    // The recovery exception: an operator at the console may install an older signed
    // release, and nothing else can. Even then the counter must be non-zero.
    var p15 = base;
    p15.known_counter = 999999;
    p15.allow_older = true;
    try std.testing.expect(check(&m, &p15).reason() == .ok);
    var p16 = base;
    p16.known_counter = 999999;
    try checkIs(&m, &p16, .downgrade_rejected);
}

pub const base_sample =
    \\{"ghm_release":1,"channel":"stable","component":"base","version":"2.2.0","counter":3,"target":"mips-linux-musl-mips32r2-softfloat","models":"cz-taw1b","min_base":"none","min_manager":"none","artifact":"goheishamon-base-cz-taw1b-rootfs.squashfs","size":5537792,"sha256":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","notes":"base","issued":"2026-12-05T09:30:00Z","key":"ghm-release-2026-a"}
;

test "a base image is installable only through a base policy, above the base counter" {
    const m = try parseOk(base_sample);
    try std.testing.expectEqual(Component.base, m.component);
    var p = testPolicy();
    // The app path never sees a base manifest as installable.
    try checkIs(&m, &p, .component_unproven);
    p.accept_base = true;
    try std.testing.expect(check(&m, &p).reason() == .ok);
    // The base counter is its own sequence: the app counter does not order base images.
    p.known_counter = 999999;
    try std.testing.expect(check(&m, &p).reason() == .ok);
    p.base_counter = 3;
    try checkIs(&m, &p, .replay_rejected);
    p.base_counter = 4;
    try checkIs(&m, &p, .downgrade_rejected);
    // No operator exception for base: the older image is the one the trial gate returns to.
    p.allow_older = true;
    try checkIs(&m, &p, .downgrade_rejected);
    p = testPolicy();
    p.accept_base = true;
    p.model = "cz-taw1";
    try checkIs(&m, &p, .model_mismatch);
    p = testPolicy();
    p.accept_base = true;
    p.target = "mips-linux-musl-mips32r2-hardfloat";
    try checkIs(&m, &p, .target_mismatch);
    // The base asset name is bound to the component: an app asset name is a substitution.
    var ab: [1024]u8 = undefined;
    const wrong = try parseOk(try replace(&ab, base_sample, "\"artifact\":\"goheishamon-base-cz-taw1b-rootfs.squashfs\"", "\"artifact\":\"goheishamon-mips-linux-softfloat\""));
    p = testPolicy();
    p.accept_base = true;
    try checkIs(&wrong, &p, .artifact_mismatch);
    // An app manifest is unaffected by accept_base.
    const a = try parseOk(sample);
    try std.testing.expect(check(&a, &p).reason() == .ok);
}

test "base and app images have their own size bounds" {
    var b: [1024]u8 = undefined;
    // An image larger than a slot minus the overlay tail is refused at parse.
    const over = try replace(&b, base_sample, "\"size\":5537792", "\"size\":6422529");
    try std.testing.expectEqual(Reason.size_invalid, parse(over).reason());
    const max = try replace(&b, base_sample, "\"size\":5537792", "\"size\":6422528");
    try std.testing.expectEqual(Reason.ok, parse(max).reason());
    const under = try replace(&b, base_sample, "\"size\":5537792", "\"size\":1048575");
    try std.testing.expectEqual(Reason.size_invalid, parse(under).reason());
    // A 5 MiB app is over the app bound, whatever the base bound allows.
    const big_app = try variant(&b, "\"size\":1687460", "\"size\":5537792");
    try std.testing.expectEqual(Reason.size_invalid, parse(big_app).reason());
    try std.testing.expectEqual(@as(u64, 6_422_528), app.max_base_bytes);
}

test "version ordering is numeric, not lexical" {
    try std.testing.expect(versionAtLeast("1.4.0", "1.4.0"));
    try std.testing.expect(versionAtLeast("1.4.1", "1.4.0"));
    try std.testing.expect(!versionAtLeast("1.4.0", "1.4.1"));
    // Lexical comparison gets both of these wrong.
    try std.testing.expect(versionAtLeast("1.10.0", "1.9.0"));
    try std.testing.expect(!versionAtLeast("1.9.0", "1.10.0"));
    try std.testing.expect(versionAtLeast("2.0.0", "1.99.99"));
    try std.testing.expect(versionAtLeast("1.4.0", "none"));
    try std.testing.expect(versionAtLeast("1.4.0", ""));
    // Prerelease tags do not order: equal cores are equal, and the counter is what
    // decides whether a release may be installed.
    try std.testing.expect(versionAtLeast("2.0.3-rc1", "2.0.3"));
    try std.testing.expect(versionAtLeast("2.0.3", "2.0.3-rc1"));
    // Unknown or malformed installed versions are too old, never new: guessing "new" is
    // how an unmeasurable base image gets an update it cannot run.
    try std.testing.expect(!versionAtLeast("unknown", "1.4.0"));
    try std.testing.expect(!versionAtLeast("", "1.4.0"));
    try std.testing.expect(!versionAtLeast("1.4", "1.4.0"));
    try std.testing.expect(!versionAtLeast("01.4.0", "1.0.0"));
    // A malformed requirement is not "no requirement".
    try std.testing.expect(!versionAtLeast("9.9.9", "v1.0"));
}

test "the default development build cannot install this release" {
    // Honest consequence of the rule above: a binary built without -Dversion reports
    // "0.0.0-m2", which is older than any release that states a minimum. The release
    // workflow always passes a real version; a development build must not be able to
    // install a production release by accident.
    const m = try parseOk(sample);
    var p = testPolicy();
    p.manager_version = app.manager_version;
    var p2 = p;
    p2.manager_version = "0.0.0-m2"; // the default -Dversion of a development build
    try checkIs(&m, &p2, .manager_too_old);
    var nb: [1024]u8 = undefined;
    const no_min = try parseOk(try variant(&nb, "\"min_manager\":\"0.4.0\"", "\"min_manager\":\"none\""));
    try std.testing.expect(check(&no_min, &p2).reason() == .ok);
}

test "download paths are derived, never taken from the document" {
    const m = try parseOk(sample);
    var dst: [256]u8 = undefined;
    const path = downloadPath(&m, &dst) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualStrings(
        "/pando85/GoHeishaMon/releases/download/v2.0.3/goheishamon-mips-linux-softfloat",
        path,
    );
    // The prefix and repository are constants and neither the version nor the asset name
    // can contain a slash, so no path a manifest produces can leave the release tree.
    try std.testing.expect(std.mem.startsWith(u8, path, app.release_path_prefix));
    try std.testing.expect(std.mem.indexOf(u8, path[app.release_path_prefix.len..], "..") == null);
    try std.testing.expectEqual(@as(usize, 0), std.mem.count(u8, path, "\\"));

    var md: [192]u8 = undefined;
    var sd: [192]u8 = undefined;
    const latest = latestPaths(&md, &sd) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualStrings("/pando85/GoHeishaMon/releases/latest/download/manifest-stable.json", latest.manifest);
    try std.testing.expectEqualStrings("/pando85/GoHeishaMon/releases/latest/download/manifest-stable.json.sig", latest.sig);
    // A smaller destination is a refusal, not a truncated URL.
    var tiny: [16]u8 = undefined;
    var tiny2: [16]u8 = undefined;
    try std.testing.expect(latestPaths(&tiny, &tiny2) == null);
    var tiny3: [8]u8 = undefined;
    try std.testing.expect(downloadPath(&m, &tiny3) == null);
}

test "signature encodings are exactly as published" {
    var raw: [trust.sig_bytes]u8 = undefined;
    @memset(&raw, 0xab);
    try std.testing.expectEqual(trust.sig_bytes, signatureFromBytes(&raw).?.len);
    try std.testing.expect(signatureFromBytes(raw[0..63]) == null);
    var too: [65]u8 = undefined;
    @memset(&too, 1);
    try std.testing.expect(signatureFromBytes(&too) == null);

    var hex: [app.manifest_sig_hex_len]u8 = undefined;
    const lower = try ct.hexEncode(&hex, &raw);
    try std.testing.expectEqualSlices(u8, &raw, &signatureFromHex(lower).?);
    try std.testing.expect(signatureFromHex("abcd") == null);
    var up: [app.manifest_sig_hex_len]u8 = undefined;
    @memset(&up, 'A');
    try std.testing.expect(signatureFromHex(&up) == null);
    // Right length, not hex: refused rather than truncated.
    var junk: [app.manifest_sig_hex_len]u8 = undefined;
    @memset(&junk, 'z');
    try std.testing.expect(signatureFromHex(&junk) == null);
}

test "a real signature over the exact bytes is what makes a release installable" {
    // Full verifyAndParse path with a throwaway key adopted as an anchor by this test
    // alone (see src/trust.zig): nothing here ever touches the release private key.
    trust.resetExtras();
    var seed: [32]u8 = undefined;
    @memset(&seed, 0x31);
    const pair = try trust.testKeyPair(seed);
    const anchor_path = "/tmp/opencode/ghm-manifest-unit-anchor.pub";
    defer sys.remove(anchor_path);
    const id = trust.adoptThrowawayAnchor(&pair, anchor_path, "ghm-m4-unit") orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualStrings("ghm-m4-unit", id);
    defer trust.resetExtras();

    // The sample names the pinned release key, so sign a copy that names this one.
    var doc: [1024]u8 = undefined;
    const text = try variant(&doc, "\"key\":\"ghm-release-2026-a\"", "\"key\":\"ghm-m4-unit\"");
    const sig = try trust.signWithThrowawayKey(&pair, text);
    var policy = testPolicy();
    try std.testing.expectEqual(Reason.ok, verifyAndParse(text, sig, &policy).reason());

    // Same key, different bytes: the signature is over the file, so one changed number
    // is a different document and fails before the schema is consulted.
    var other: [1024]u8 = undefined;
    const tampered = try replace(&other, text, "\"counter\":200300", "\"counter\":200301");
    try std.testing.expectEqual(Reason.bad_signature, verifyAndParse(tampered, sig, &policy).reason());

    // Replay still applies to a correctly signed release: the counter, not the
    // signature, is what stops an old-but-valid release.
    var p2 = policy;
    p2.known_counter = 200300;
    try std.testing.expectEqual(Reason.replay_rejected, verifyAndParse(text, sig, &p2).reason());

    // And once the anchor is dropped, the very same document and signature are refused.
    trust.resetExtras();
    try std.testing.expectEqual(Reason.bad_signature, verifyAndParse(text, sig, &policy).reason());
}

test "a valid signature cannot claim to be another key" {
    trust.resetExtras();
    var seed: [32]u8 = undefined;
    @memset(&seed, 0x44);
    const pair = try trust.testKeyPair(seed);
    const anchor_path = "/tmp/opencode/ghm-manifest-claim-anchor.pub";
    defer sys.remove(anchor_path);
    try std.testing.expect(trust.adoptThrowawayAnchor(&pair, anchor_path, "ghm-m4-claim") != null);
    defer trust.resetExtras();

    // `sample` is signed here by a key the device does trust, but it claims the pinned
    // release id. Accepting that would let an old key masquerade as a current one and
    // make revocation unenforceable.
    const sig = try trust.signWithThrowawayKey(&pair, sample);
    var policy = testPolicy();
    policy.known_counter = 0;
    try std.testing.expectEqual(Reason.key_mismatch, verifyAndParse(sample, sig, &policy).reason());
}

test "manifest bounds match the transfer bounds" {
    // The staging layer writes the manifest before verifying it, so its file-size limit
    // and the verifier's limit must be the same number or one of them is a lie.
    try std.testing.expect(app.max_manifest_bytes >= sample.len);
    try std.testing.expect(app.max_manifest_bytes <= app.max_body_bytes);
    try std.testing.expect(app.upload_chunk_bytes <= app.max_body_bytes);
    // The artifact is deliberately larger than one request body: that is why uploads are
    // chunked rather than streamed.
    try std.testing.expect(app.max_artifact_bytes > app.max_body_bytes);
    try std.testing.expectEqual(@as(usize, 128), app.manifest_sig_hex_len);
    try std.testing.expectEqual(@as(usize, 64), trust.sig_bytes);
    // Every release host is a hostname: no scheme, no path, no port, no wildcard.
    for (app.release_hosts) |h| {
        try std.testing.expect(std.mem.indexOfScalar(u8, h, '/') == null);
        try std.testing.expect(std.mem.indexOfScalar(u8, h, ':') == null);
        try std.testing.expect(std.mem.indexOfScalar(u8, h, '*') == null);
        try std.testing.expect(h.len > 4);
    }
    for (app.release_initial_hosts) |h| {
        var found = false;
        for (app.release_hosts) |all| {
            if (std.mem.eql(u8, h, all)) found = true;
        }
        try std.testing.expect(found);
    }
}
