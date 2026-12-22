//! Physically confirmed root SSH key changes (v2.1.1).
//!
//! R04 took every SSH key path away from the network-facing manager, and this module does not
//! give it back. What it adds is a request: the manager may ask root to *propose* one change to
//! /etc/dropbear/authorized_keys, and the change happens only if a person presses WPS on the
//! device while the proposal is pending. The pieces, and who runs them:
//!
//!   manager (uid 423)  validates the pasted key, writes `sshkey-candidate` into its own state
//!                      directory, asks the helper for `ssh-key-request`, and polls
//!                      `ssh-key-report`. It cannot read the request or write the key file.
//!   helper (root)      `sshkey-request`: re-validates the candidate and writes ONE pending
//!                      request (root, 0600) under /var/run/goheishamon-manager, replacing any
//!                      older one. `sshkey-report`: expires a stale request and republishes a
//!                      report (root:ghmmanager 0640) with fingerprints only.
//!   buttons (root)     sees the pending request, blinks the LED, and on the WPS confirm
//!                      gesture runs `sshkey-confirm --press-ms N`, which is the only code that
//!                      writes the key file. No helper operation reaches it.
//!
//! So a compromised manager can at most create a pending request; installing it takes a hand on
//! the button inside the 120 s window. docs/m3-config-recovery.md ("Root SSH keys") has the
//! threat model, README.md the gesture.
//!
//! The device's Dropbear is 2014.63, which reads only `ssh-rsa` and `ssh-dss` from
//! authorized_keys. DSA is refused outright and RSA must be at least 2048 bits, so `ssh-rsa`
//! >= 2048 is the whole allowlist. The file must also pass /etc/init.d/dropbear's own gate
//! (<= 8192 bytes, <= 16 lines, every line an algorithm-prefixed key, root-owned 0600/0400), or
//! the daemon will not start: every limit here is at least that strict.

const std = @import("std");
const app = @import("app.zig");
const ct = @import("ct.zig");
const pwreset = @import("pwreset.zig");
const sys = @import("sys.zig");

pub const max_keys: usize = 8;
pub const max_line: usize = app.max_authkey_line;
pub const max_file_bytes: usize = app.max_authkeys_bytes;
pub const max_file_lines: usize = app.max_authkeys;
pub const window_ms: u64 = 120_000;
/// How long after expiry a confirmation for a press made *inside* the window is still accepted:
/// the hold itself takes up to four seconds and the daemon samples once a second.
pub const confirm_grace_ms: u64 = 10_000;
pub const min_rsa_bits: u32 = 2048;
pub const fp_len: usize = "SHA256:".len + 43;
pub const max_comment_shown: usize = 64;
pub const max_report_bytes: usize = 4096;
const max_blob: usize = (max_line / 4) * 3;
const max_request_bytes: usize = 2048;
const max_candidate_bytes: usize = max_line + 64;

pub const request_name = "sshkey-request";
pub const report_name = "sshkey-report";
/// One lock for both kinds of physically confirmed request (this and pwreset.zig), so "is the
/// other kind pending?" and "write mine" are one step.
pub const lock_name = ".sshkey.lock";
pub const candidate_name = "sshkey-candidate";
pub const default_dir = "/var/run/goheishamon-manager";
pub const default_keys = "/etc/dropbear/authorized_keys";
pub const default_dropbear_init = "/etc/init.d/dropbear";
pub const default_report_path = default_dir ++ "/" ++ report_name;

/// Every refusal, as the fixed token the console shows. Never request text.
pub const Reason = enum {
    none,
    empty,
    too_long,
    control_character,
    non_ascii,
    multiple_lines,
    options_not_allowed,
    unknown_format,
    dsa_refused,
    unsupported_algorithm,
    bad_encoding,
    rsa_too_small,
    too_many_keys,
    duplicate,
    not_installed,
    last_key,
    file_unsafe,
    file_too_large,
    bad_candidate,
    io,
    expired,
    press_before_request,
    press_after_expiry,
    no_request,
    replaced,
    /// A web password request is waiting for its WPS press, or has only just ended
    /// (pwreset.zig): one press must never be able to confirm the other kind.
    other_request_pending,

    pub fn text(self: Reason) []const u8 {
        return switch (self) {
            inline else => |r| comptime dashed(@tagName(r)),
        };
    }

    pub fn parse(s: []const u8) ?Reason {
        for (std.enums.values(Reason)) |r| {
            if (std.mem.eql(u8, r.text(), s)) return r;
        }
        return null;
    }
};

fn dashed(comptime s: []const u8) []const u8 {
    comptime {
        var out: [s.len]u8 = undefined;
        for (s, 0..) |ch, i| out[i] = if (ch == '_') '-' else ch;
        const final = out;
        return &final;
    }
}

pub const Op = enum {
    add,
    remove,

    pub fn parse(s: []const u8) ?Op {
        return std.meta.stringToEnum(Op, s);
    }
};

pub const State = enum {
    none,
    pending,
    confirmed,
    refused,
    expired,

    pub fn parse(s: []const u8) ?State {
        return std.meta.stringToEnum(State, s);
    }
};

// ---------------------------------------------------------------------------
// key lines
// ---------------------------------------------------------------------------

pub const Key = struct {
    alg: []const u8 = "",
    b64: []const u8 = "",
    comment: []const u8 = "",
    bits: u32 = 0,
    fp: [fp_len]u8 = [_]u8{'-'} ** fp_len,
};

const known_algs = [_][]const u8{
    "ssh-rsa",
    "ssh-dss",
    "ssh-ed25519",
    "ssh-ed448",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
    "sk-ssh-ed25519@openssh.com",
    "sk-ecdsa-sha2-nistp256@openssh.com",
};

fn knownAlg(t: []const u8) bool {
    for (known_algs) |a| if (std.mem.eql(u8, a, t)) return true;
    return std.mem.endsWith(u8, t, "-cert-v01@openssh.com");
}

/// "SHA256:" + unpadded base64 of SHA-256(blob): the form `ssh-keygen -lf` prints.
pub fn fingerprint(blob: []const u8) [fp_len]u8 {
    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(blob, &digest, .{});
    var out: [fp_len]u8 = undefined;
    @memcpy(out[0..7], "SHA256:");
    _ = std.base64.standard_no_pad.Encoder.encode(out[7..], &digest);
    return out;
}

/// A fingerprint as it may appear in a candidate: exactly the shape `fingerprint` makes.
pub fn validFingerprint(s: []const u8) bool {
    if (s.len != fp_len or !std.mem.startsWith(u8, s, "SHA256:")) return false;
    for (s[7..]) |ch| switch (ch) {
        'A'...'Z', 'a'...'z', '0'...'9', '+', '/' => {},
        else => return false,
    };
    return true;
}

const Blob = struct {
    rest: []const u8,

    fn string(self: *Blob) ?[]const u8 {
        if (self.rest.len < 4) return null;
        const n = std.mem.readInt(u32, self.rest[0..4], .big);
        if (n > self.rest.len - 4) return null;
        const s = self.rest[4 .. 4 + n];
        self.rest = self.rest[4 + n ..];
        return s;
    }
};

/// Bit length of an SSH mpint that must be positive and minimally encoded. Null otherwise.
fn mpintBits(m: []const u8) ?u32 {
    if (m.len == 0 or m[0] & 0x80 != 0) return null;
    var i: usize = 0;
    if (m[0] == 0) {
        // One leading zero is allowed only to keep the sign bit clear.
        if (m.len < 2 or m[1] & 0x80 == 0) return null;
        i = 1;
    }
    const top = m[i];
    if (top == 0) return null;
    const lead: u32 = @clz(top);
    return @as(u32, @intCast(m.len - i)) * 8 - lead;
}

/// The RSA modulus size in bits, or null when the blob is not exactly string "ssh-rsa",
/// mpint e, mpint n.
fn rsaBits(blob: []const u8) ?u32 {
    var b = Blob{ .rest = blob };
    const name = b.string() orelse return null;
    if (!std.mem.eql(u8, name, "ssh-rsa")) return null;
    const e = b.string() orelse return null;
    const n = b.string() orelse return null;
    if (b.rest.len != 0) return null;
    const ebits = mpintBits(e) orelse return null;
    if (ebits < 2 or ebits > 64 or e[e.len - 1] & 1 == 0) return null;
    return mpintBits(n);
}

fn decode(b64: []const u8, dst: []u8) ?[]const u8 {
    const d = std.base64.standard.Decoder;
    const n = d.calcSizeForSlice(b64) catch return null;
    if (n == 0 or n > dst.len) return null;
    d.decode(dst[0..n], b64) catch return null;
    return dst[0..n];
}

/// Validate one key as the owner pasted it, and write its canonical form
/// (`ssh-rsa <base64>[ <comment>]`) into `out`. Surrounding whitespace and one trailing line
/// ending are forgiven; everything else that is not a plain ssh-rsa >= 2048 line is a refusal
/// with a fixed reason.
pub fn checkNew(input: []const u8, out: []u8, key: *Key) union(enum) { ok: []const u8, refused: Reason } {
    const t = std.mem.trim(u8, input, " \r\n");
    if (t.len == 0) return .{ .refused = .empty };
    if (std.mem.indexOfAny(u8, t, "\r\n") != null) return .{ .refused = .multiple_lines };
    if (t.len > max_line) return .{ .refused = .too_long };
    for (t) |ch| {
        if (ch < 0x20 or ch == 0x7f) return .{ .refused = .control_character };
        if (ch >= 0x80) return .{ .refused = .non_ascii };
    }
    var tok = std.mem.tokenizeScalar(u8, t, ' ');
    const alg = tok.next() orelse return .{ .refused = .empty };
    if (!knownAlg(alg)) {
        // `command="..." ssh-rsa AAAA...`, `no-pty ssh-ed25519 ...`: a key type after the first
        // field means the first field is an option list, which this path never installs.
        while (tok.next()) |later| if (knownAlg(later)) return .{ .refused = .options_not_allowed };
        return .{ .refused = .unknown_format };
    }
    if (std.mem.eql(u8, alg, "ssh-dss")) return .{ .refused = .dsa_refused };
    if (!std.mem.eql(u8, alg, "ssh-rsa")) return .{ .refused = .unsupported_algorithm };
    const b64 = tok.next() orelse return .{ .refused = .bad_encoding };
    const comment = std.mem.trim(u8, tok.rest(), " ");
    var blob_buf: [max_blob]u8 = undefined;
    const blob = decode(b64, &blob_buf) orelse return .{ .refused = .bad_encoding };
    const bits = rsaBits(blob) orelse return .{ .refused = .bad_encoding };
    if (bits < min_rsa_bits) return .{ .refused = .rsa_too_small };

    const len = alg.len + 1 + b64.len + (if (comment.len > 0) comment.len + 1 else 0);
    if (len > out.len) return .{ .refused = .too_long };
    var w: usize = 0;
    for ([_][]const u8{ alg, " ", b64 }) |part| {
        @memcpy(out[w .. w + part.len], part);
        w += part.len;
    }
    if (comment.len > 0) {
        out[w] = ' ';
        @memcpy(out[w + 1 .. w + 1 + comment.len], comment);
        w += 1 + comment.len;
    }
    const line = out[0..w];
    key.* = .{
        .alg = line[0..alg.len],
        .b64 = line[alg.len + 1 .. alg.len + 1 + b64.len],
        .comment = if (comment.len > 0) line[w - comment.len ..] else "",
        .bits = bits,
        .fp = fingerprint(blob),
    };
    return .{ .ok = line };
}

/// Describe a line that is already installed. Lenient on purpose: it is used for listing and
/// for matching fingerprints, never for deciding what may be added, and an installed line this
/// code cannot read still has to be preserved and shown.
pub fn describe(line: []const u8) ?Key {
    var tok = std.mem.tokenizeAny(u8, line, " \t");
    const alg = tok.next() orelse return null;
    if (!knownAlg(alg)) return null;
    const b64 = tok.next() orelse return null;
    var blob_buf: [max_blob]u8 = undefined;
    const blob = decode(b64, &blob_buf) orelse return null;
    var k = Key{ .alg = alg, .b64 = b64, .comment = std.mem.trim(u8, tok.rest(), " \t\r"), .fp = fingerprint(blob) };
    if (std.mem.eql(u8, alg, "ssh-rsa")) k.bits = rsaBits(blob) orelse 0;
    if (std.mem.eql(u8, alg, "ssh-ed25519")) k.bits = 256;
    return k;
}

/// Lines of an authorized_keys text that hold something (blank lines are not keys).
pub const Lines = struct {
    it: std.mem.SplitIterator(u8, .scalar),

    pub fn init(text: []const u8) Lines {
        return .{ .it = std.mem.splitScalar(u8, text, '\n') };
    }

    pub fn next(self: *Lines) ?[]const u8 {
        while (self.it.next()) |raw| {
            if (std.mem.trim(u8, raw, " \t\r").len > 0) return raw;
        }
        return null;
    }
};

pub fn countKeys(text: []const u8) usize {
    var n: usize = 0;
    var it = Lines.init(text);
    while (it.next()) |_| n += 1;
    return n;
}

fn hasFingerprint(text: []const u8, fp: []const u8) bool {
    var it = Lines.init(text);
    while (it.next()) |line| {
        const k = describe(line) orelse continue;
        if (std.mem.eql(u8, &k.fp, fp)) return true;
    }
    return false;
}

pub const Edit = union(enum) { ok: []const u8, refused: Reason };

/// The existing file with one line appended. Every existing byte is kept as it was; only a
/// missing final newline is supplied, because the appended key must start on a line of its own.
pub fn addKey(existing: []const u8, line: []const u8, fp: []const u8, out: []u8) Edit {
    if (hasFingerprint(existing, fp)) return .{ .refused = .duplicate };
    if (countKeys(existing) >= max_keys) return .{ .refused = .too_many_keys };
    const sep: usize = if (existing.len > 0 and existing[existing.len - 1] != '\n') 1 else 0;
    const total = existing.len + sep + line.len + 1;
    if (total > max_file_bytes or total > out.len) return .{ .refused = .file_too_large };
    @memcpy(out[0..existing.len], existing);
    var w = existing.len;
    if (sep == 1) {
        out[w] = '\n';
        w += 1;
    }
    @memcpy(out[w .. w + line.len], line);
    w += line.len;
    out[w] = '\n';
    w += 1;
    if (std.mem.count(u8, out[0..w], "\n") > max_file_lines) return .{ .refused = .file_too_large };
    return .{ .ok = out[0..w] };
}

/// The existing file without the line(s) whose key has fingerprint `fp`. Never leaves the file
/// without a key: an owner who removes their last key is locked out of root over SSH, and the
/// SSH server would refuse to start at the next boot anyway.
pub fn removeKey(existing: []const u8, fp: []const u8, out: []u8) Edit {
    var w: usize = 0;
    var removed: usize = 0;
    var kept: usize = 0;
    var it = std.mem.splitScalar(u8, existing, '\n');
    while (it.next()) |raw| {
        if (it.index == null and raw.len == 0) break; // the empty tail after a final newline
        const is_key = std.mem.trim(u8, raw, " \t\r").len > 0;
        if (is_key) {
            if (describe(raw)) |k| {
                if (std.mem.eql(u8, &k.fp, fp)) {
                    removed += 1;
                    continue;
                }
            }
            kept += 1;
        }
        if (w + raw.len + 1 > out.len) return .{ .refused = .file_too_large };
        @memcpy(out[w .. w + raw.len], raw);
        w += raw.len;
        out[w] = '\n';
        w += 1;
    }
    if (removed == 0) return .{ .refused = .not_installed };
    if (kept == 0) return .{ .refused = .last_key };
    return .{ .ok = out[0..w] };
}

// ---------------------------------------------------------------------------
// the pending request (root, 0600) and the timing rule
// ---------------------------------------------------------------------------

pub const Request = struct {
    op: Op = .add,
    state: State = .none,
    reason: Reason = .none,
    created_ms: u64 = 0,
    expires_ms: u64 = 0,
    fp: [fp_len]u8 = [_]u8{'-'} ** fp_len,
    /// The canonical key line, present only while an `add` is pending.
    key: []const u8 = "",

    pub fn pendingAt(self: *const Request, now: u64) bool {
        return self.state == .pending and now < self.expires_ms;
    }

    /// Close the request in a final state. The key line goes with it: nothing is installed from a
    /// request that is no longer pending, so there is no reason to keep it.
    pub fn close(self: *Request, state: State, reason: Reason) void {
        self.state = state;
        self.reason = reason;
        self.key = "";
    }
};

const request_magic = "ghm-sshkey-request v=1";

pub fn formatRequest(r: *const Request, out: []u8) ?[]const u8 {
    return std.fmt.bufPrint(out, request_magic ++ "\nop={s}\nstate={s}\nreason={s}\ncreated_ms={d}\nexpires_ms={d}\nfp={s}\nkey={s}\n", .{
        @tagName(r.op), @tagName(r.state), r.reason.text(), r.created_ms, r.expires_ms, &r.fp, r.key,
    }) catch null;
}

/// Exactly the record `formatRequest` writes, field for field, in order. The key slice points
/// into `text`.
pub fn parseRequest(text: []const u8) ?Request {
    var it = std.mem.splitScalar(u8, text, '\n');
    if (!std.mem.eql(u8, it.next() orelse return null, request_magic)) return null;
    var r = Request{};
    r.op = Op.parse(field(it.next(), "op") orelse return null) orelse return null;
    r.state = State.parse(field(it.next(), "state") orelse return null) orelse return null;
    r.reason = Reason.parse(field(it.next(), "reason") orelse return null) orelse return null;
    r.created_ms = ct.parseU64Strict(field(it.next(), "created_ms") orelse return null, std.math.maxInt(u64)) orelse return null;
    r.expires_ms = ct.parseU64Strict(field(it.next(), "expires_ms") orelse return null, std.math.maxInt(u64)) orelse return null;
    const fp = field(it.next(), "fp") orelse return null;
    if (fp.len != fp_len) return null;
    @memcpy(&r.fp, fp);
    r.key = field(it.next(), "key") orelse return null;
    if (!std.mem.eql(u8, it.next() orelse return null, "")) return null;
    if (it.next() != null) return null;
    if (r.state == .pending and (r.expires_ms <= r.created_ms or !validFingerprint(fp))) return null;
    if (r.state == .pending and r.op == .add and r.key.len == 0) return null;
    return r;
}

fn field(line: ?[]const u8, name: []const u8) ?[]const u8 {
    const l = line orelse return null;
    if (l.len < name.len + 1 or !std.mem.startsWith(u8, l, name) or l[name.len] != '=') return null;
    return l[name.len + 1 ..];
}

/// The rule the confirmation is judged by. The press must start after the request existed and
/// before it expired, and the confirmation must arrive soon after: a press recorded long ago
/// proves nothing about the request that is pending now.
pub fn judge(r: *const Request, press_ms: u64, now_ms: u64) Reason {
    if (r.state != .pending) return .no_request;
    if (press_ms <= r.created_ms or press_ms > now_ms) return .press_before_request;
    if (press_ms >= r.expires_ms) return .press_after_expiry;
    if (now_ms >= r.expires_ms +| confirm_grace_ms) return .expired;
    return .none;
}

// ---------------------------------------------------------------------------
// the report (root:ghmmanager 0640) the manager reads
// ---------------------------------------------------------------------------

const report_magic = "ghm-sshkey-report v=1";

/// Comment text as the console may show it: printable ASCII, no field separators, bounded.
fn shownComment(dst: []u8, c: []const u8) []const u8 {
    var w: usize = 0;
    for (c) |ch| {
        if (w >= dst.len) break;
        dst[w] = if (ch >= 0x21 and ch < 0x7f) ch else if (ch == ' ') ' ' else '?';
        w += 1;
    }
    return std.mem.trim(u8, dst[0..w], " ");
}

pub fn formatReport(r: *const Request, now: u64, keys_text: ?[]const u8, out: []u8) ?[]const u8 {
    const remaining: u64 = if (r.pendingAt(now)) r.expires_ms - now else 0;
    var w = (std.fmt.bufPrint(out, report_magic ++ "\nstate={s}\nop={s}\nfp={s}\nremaining_ms={d}\nreason={s}\nkeys={s}\n", .{
        @tagName(r.state), @tagName(r.op), &r.fp, remaining, r.reason.text(), if (keys_text == null) "unreadable" else "ok",
    }) catch return null).len;
    var it = Lines.init(keys_text orelse "");
    var shown: usize = 0;
    while (it.next()) |line| {
        if (shown >= max_file_lines) break;
        shown += 1;
        var cbuf: [max_comment_shown]u8 = undefined;
        const k = describe(line) orelse Key{ .alg = "unknown" };
        const row = std.fmt.bufPrint(out[w..], "k={s} {d} {s} {s}\n", .{
            k.alg, k.bits, &k.fp, shownComment(&cbuf, k.comment),
        }) catch return null;
        w += row.len;
    }
    return out[0..w];
}

pub const Row = struct {
    alg: []const u8,
    bits: u32,
    fp: []const u8,
    comment: []const u8,
};

pub const Report = struct {
    state: State = .none,
    op: Op = .add,
    fp: []const u8 = "",
    remaining_ms: u64 = 0,
    reason: Reason = .none,
    keys_ok: bool = false,
    rows: [max_file_lines]Row = undefined,
    count: usize = 0,
};

/// The manager's reader. Strict: a report that does not parse is treated as no report.
pub fn parseReport(text: []const u8) ?Report {
    var it = std.mem.splitScalar(u8, text, '\n');
    if (!std.mem.eql(u8, it.next() orelse return null, report_magic)) return null;
    var r = Report{};
    r.state = State.parse(field(it.next(), "state") orelse return null) orelse return null;
    r.op = Op.parse(field(it.next(), "op") orelse return null) orelse return null;
    r.fp = field(it.next(), "fp") orelse return null;
    if (r.fp.len != fp_len) return null;
    r.remaining_ms = ct.parseU64Strict(field(it.next(), "remaining_ms") orelse return null, window_ms) orelse return null;
    r.reason = Reason.parse(field(it.next(), "reason") orelse return null) orelse return null;
    const keys = field(it.next(), "keys") orelse return null;
    r.keys_ok = std.mem.eql(u8, keys, "ok");
    if (!r.keys_ok and !std.mem.eql(u8, keys, "unreadable")) return null;
    while (it.next()) |line| {
        if (line.len == 0) {
            if (it.next() != null) return null;
            return r;
        }
        const row = field(line, "k") orelse return null;
        if (r.count >= r.rows.len) return null;
        var parts = std.mem.splitScalar(u8, row, ' ');
        const alg = parts.next() orelse return null;
        const bits = ct.parseU64Strict(parts.next() orelse return null, 65536) orelse return null;
        const fp = parts.next() orelse return null;
        if (fp.len != fp_len) return null;
        r.rows[r.count] = .{ .alg = alg, .bits = @intCast(bits), .fp = fp, .comment = parts.rest() };
        r.count += 1;
    }
    return null; // no terminating newline: a truncated report
}

// ---------------------------------------------------------------------------
// root side: files, locking, audit
// ---------------------------------------------------------------------------

extern "c" fn ghm_fd_stat(fd: c_int, out: *[4]u32) c_int;
extern "c" fn ghm_open_private_input(dir: [*:0]const u8, name: [*:0]const u8, owner: u32) c_int;

pub const Meta = struct { mode: u32, links: u32, owner: u32, group: u32 };

pub fn meta(fd: sys.Fd) ?Meta {
    var m: [4]u32 = undefined;
    if (ghm_fd_stat(fd, &m) != 0) return null;
    return .{ .mode = m[0], .links = m[1], .owner = m[2], .group = m[3] };
}

pub const S_IFMT: u32 = 0o170000;
pub const S_IFREG: u32 = 0o100000;
const S_IFDIR: u32 = 0o040000;

/// Where the root side works and whom it believes. Production values are the defaults; the
/// suites point every path at a directory they own.
pub const Root = struct {
    dir: []const u8 = default_dir,
    keys: []const u8 = default_keys,
    candidate_dir: []const u8 = app.default_state_dir,
    candidate_uid: u32 = app.manager_uid,
    report_gid: u32 = app.manager_gid,
    dropbear_init: []const u8 = default_dropbear_init,
    owner: u32 = 0,
    now_ms: ?u64 = null,

    fn now(self: *const Root) u64 {
        return self.now_ms orelse sys.monotonicMs();
    }
};

pub fn openDir(path: []const u8) ?sys.Fd {
    const pz = sys.pathZ(path);
    if (!pz.ok) return null;
    return std.posix.openatZ(std.posix.AT.FDCWD, pz.constPtr(), .{
        .ACCMODE = .RDONLY,
        .DIRECTORY = true,
        .NOFOLLOW = true,
        .CLOEXEC = true,
    }, 0) catch null;
}

/// A directory only `owner` can change: reached without a symlink, owned by `owner`, writable by
/// nobody else. For the key directory the mode must also be one /etc/init.d/dropbear accepts.
pub fn dirOk(fd: sys.Fd, owner: u32, dropbear_modes: bool) bool {
    const m = meta(fd) orelse return false;
    if (m.mode & S_IFMT != S_IFDIR or m.owner != owner) return false;
    const perm = m.mode & 0o7777;
    if (dropbear_modes) return perm == 0o700 or perm == 0o750 or perm == 0o755 or perm == 0o711;
    return perm & 0o022 == 0;
}

pub const Loaded = union(enum) { ok: []const u8, absent, unsafe, too_large };

/// Read a root-side record without following a link, and only if it is a regular, single-link
/// file of `owner` that no one else can read or write.
pub fn loadPrivate(dirfd: sys.Fd, name: [*:0]const u8, owner: u32, modes: []const u32, buf: []u8) Loaded {
    const fd = std.posix.openatZ(dirfd, name, .{
        .ACCMODE = .RDONLY,
        .NOFOLLOW = true,
        .NONBLOCK = true,
        .CLOEXEC = true,
    }, 0) catch |e| return if (e == error.FileNotFound) .absent else .unsafe;
    defer sys.closeFd(fd);
    const m = meta(fd) orelse return .unsafe;
    if (m.mode & S_IFMT != S_IFREG or m.owner != owner or m.links != 1) return .unsafe;
    var mode_ok = false;
    for (modes) |want| mode_ok = mode_ok or (m.mode & 0o7777) == want;
    if (!mode_ok) return .unsafe;
    const n = sys.readBounded(fd, buf) catch |e| return if (e == error.TooLarge) .too_large else .unsafe;
    return .{ .ok = buf[0..n] };
}

/// Replace `name` in `dirfd` atomically: a fresh sibling (O_EXCL, never through a link), the
/// bytes, the mode and owner asserted on the descriptor, fsync, rename, fsync of the directory.
/// A crash leaves either the old file or the new one, never a mix.
pub fn replaceAt(dirfd: sys.Fd, name: []const u8, bytes: []const u8, mode: u32, owner: u32, group: ?u32) bool {
    return replaceAtStatus(dirfd, name, bytes, mode, owner, group) == .durable;
}

/// How far `replaceAt` got: `none` left the old file in place, `renamed` replaced it but could not
/// sync the directory (the new file is in place; a power cut may still bring the old one back),
/// and `durable` is done.
pub const Replaced = enum { none, renamed, durable };

pub fn replaceAtStatus(dirfd: sys.Fd, name: []const u8, bytes: []const u8, mode: u32, owner: u32, group: ?u32) Replaced {
    var tmp_buf: [96]u8 = undefined;
    const tmp = std.fmt.bufPrintZ(&tmp_buf, ".{s}.ghm-new", .{name}) catch return .none;
    var name_buf: [64]u8 = undefined;
    const final = std.fmt.bufPrintZ(&name_buf, "{s}", .{name}) catch return .none;
    _ = std.c.unlinkat(dirfd, tmp, 0);
    const fd = std.posix.openatZ(dirfd, tmp, .{
        .ACCMODE = .WRONLY,
        .CREAT = true,
        .EXCL = true,
        .NOFOLLOW = true,
        .CLOEXEC = true,
    }, 0o600) catch return .none;
    var ok = true;
    sys.writeAll(fd, bytes) catch {
        ok = false;
    };
    if (ok and group != null and std.c.fchown(fd, owner, group.?) != 0) ok = false;
    if (ok and std.c.fchmod(fd, @intCast(mode)) != 0) ok = false;
    if (ok and std.c.fsync(fd) != 0) ok = false;
    sys.closeFd(fd);
    if (ok and std.c.renameat(dirfd, tmp, dirfd, final) != 0) ok = false;
    if (!ok) {
        _ = std.c.unlinkat(dirfd, tmp, 0);
        return .none;
    }
    return if (std.c.fsync(dirfd) == 0) .durable else .renamed;
}

/// Whether audit lines also go to syslog: only when running as root. The host suites run these
/// verbs as an ordinary user and must not write into the build machine's auth log.
var audit_syslog = false;

fn audit(comptime fmt: []const u8, args: anytype) void {
    var buf: [256]u8 = undefined;
    const msg = std.fmt.bufPrintZ(&buf, fmt, args) catch return;
    sys.logMsg("sshkey", msg);
    if (!audit_syslog) return;
    // LOG_AUTH | LOG_NOTICE. Fingerprints only: never the key, never request text.
    std.c.openlog("goheishamon-manager", 0x01, 4 << 3);
    std.c.syslog((4 << 3) | 5, "sshkey: %s", msg.ptr);
}

var req_buf: [max_request_bytes]u8 = undefined;
var req_out: [max_request_bytes]u8 = undefined;
var keys_buf: [max_file_bytes + 1]u8 = undefined;
var keys_out: [max_file_bytes + max_line + 2]u8 = undefined;
var report_out: [max_report_bytes]u8 = undefined;
var cand_buf: [max_candidate_bytes + 1]u8 = undefined;
var line_buf: [max_line]u8 = undefined;

/// Root's run directory, checked and locked.
pub const Locked = struct {
    dir: sys.Fd,
    lock: sys.Fd,

    pub fn open(path: []const u8, owner: u32) ?Locked {
        const d = openDir(path) orelse return null;
        if (!dirOk(d, owner, false)) {
            sys.closeFd(d);
            return null;
        }
        const l = std.posix.openatZ(d, lock_name, .{
            .ACCMODE = .WRONLY,
            .CREAT = true,
            .NOFOLLOW = true,
            .CLOEXEC = true,
        }, 0o600) catch {
            sys.closeFd(d);
            return null;
        };
        // LOCK_EX: a request, a report and a confirmation never interleave.
        if (std.c.flock(l, 2) != 0) {
            sys.closeFd(l);
            sys.closeFd(d);
            return null;
        }
        return .{ .dir = d, .lock = l };
    }

    pub fn close(self: *const Locked) void {
        sys.closeFd(self.lock);
        sys.closeFd(self.dir);
    }
};

/// The SSH key record as pwreset.zig needs it, read under the shared lock. `unsafe` is a record
/// that exists and cannot be believed.
pub const Peek = union(enum) { absent, unsafe, record: struct { state: State, expires_ms: u64 } };

pub fn peek(dir: sys.Fd, owner: u32) Peek {
    var buf: [max_request_bytes]u8 = undefined;
    const text = switch (loadPrivate(dir, request_name, owner, &.{0o600}, &buf)) {
        .ok => |t| t,
        .absent => return .absent,
        else => return .unsafe,
    };
    const r = parseRequest(text) orelse return .unsafe;
    return .{ .record = .{ .state = r.state, .expires_ms = r.expires_ms } };
}

const Ctx = struct {
    root: *const Root,
    dir: sys.Fd,
    lock: sys.Fd,
    req: Request = .{},

    fn open(root: *const Root) ?Ctx {
        const l = Locked.open(root.dir, root.owner) orelse return null;
        var c = Ctx{ .root = root, .dir = l.dir, .lock = l.lock };
        switch (loadPrivate(l.dir, request_name, root.owner, &.{0o600}, &req_buf)) {
            .ok => |text| c.req = parseRequest(text) orelse Request{},
            else => {},
        }
        return c;
    }

    fn deinit(self: *Ctx) void {
        sys.closeFd(self.lock);
        sys.closeFd(self.dir);
    }

    fn saveRequest(self: *Ctx) bool {
        const text = formatRequest(&self.req, &req_out) orelse return false;
        return replaceAt(self.dir, request_name, text, 0o600, self.root.owner, null);
    }

    /// The key file as it is now, after the same checks /etc/init.d/dropbear makes.
    fn loadKeys(self: *Ctx) union(enum) { ok: []const u8, refused: Reason } {
        _ = self;
        const kd = keysDir() orelse return .{ .refused = .file_unsafe };
        defer sys.closeFd(kd.fd);
        return switch (loadPrivate(kd.fd, kd.name.ptr, kd.owner, &.{ 0o600, 0o400 }, &keys_buf)) {
            .ok => |t| if (t.len > max_file_bytes) .{ .refused = .file_too_large } else .{ .ok = t },
            .absent => .{ .ok = "" },
            .unsafe => .{ .refused = .file_unsafe },
            .too_large => .{ .refused = .file_too_large },
        };
    }

    fn publish(self: *Ctx) bool {
        const keys: ?[]const u8 = switch (self.loadKeys()) {
            .ok => |t| t,
            .refused => null,
        };
        const text = formatReport(&self.req, self.root.now(), keys, &report_out) orelse return false;
        return replaceAt(self.dir, report_name, text, 0o640, self.root.owner, self.root.report_gid);
    }

    /// A pending request whose window has closed becomes `expired`, here and nowhere else, so
    /// every reader sees the same answer.
    fn expire(self: *Ctx) void {
        if (self.req.state != .pending or self.root.now() < self.req.expires_ms) return;
        self.req.close(.expired, .expired);
        _ = self.saveRequest();
        audit("request expired fp={s}", .{&self.req.fp});
    }
};

const KeysDir = struct { fd: sys.Fd, name: [:0]const u8, owner: u32 };
var keys_root: *const Root = undefined;
var keys_name_buf: [64]u8 = undefined;

fn keysDir() ?KeysDir {
    const root = keys_root;
    const slash = std.mem.lastIndexOfScalar(u8, root.keys, '/') orelse return null;
    const dir = if (slash == 0) "/" else root.keys[0..slash];
    const base = root.keys[slash + 1 ..];
    if (base.len == 0) return null;
    const name = std.fmt.bufPrintZ(&keys_name_buf, "{s}", .{base}) catch return null;
    const fd = openDir(dir) orelse return null;
    if (!dirOk(fd, root.owner, true)) {
        sys.closeFd(fd);
        return null;
    }
    return .{ .fd = fd, .name = name, .owner = root.owner };
}

fn writeKeys(text: []const u8) bool {
    const kd = keysDir() orelse return false;
    defer sys.closeFd(kd.fd);
    return replaceAt(kd.fd, kd.name, text, 0o600, kd.owner, null);
}

pub const Outcome = enum(u8) { ok = 0, refused = 1, usage = 2, unsafe = 3 };

/// `sshkey-request`: turn the manager's candidate into the one pending request.
pub fn request(root: *const Root) Outcome {
    keys_root = root;
    var c = Ctx.open(root) orelse return .unsafe;
    defer c.deinit();
    c.expire();
    const now = root.now();
    var next = Request{ .created_ms = now, .expires_ms = now + window_ms };
    const reason = if (pwreset.blocksSshKey(c.dir, root.owner, now)) .other_request_pending else candidate(root, &next);
    if (c.req.state == .pending and reason == .none) audit("pending request replaced fp={s}", .{&c.req.fp});
    if (reason != .none) {
        // A refused candidate still replaces the pending request: the owner asked for something
        // else, and an older proposal they may have forgotten must not stay armed.
        next.close(.refused, reason);
        c.req = next;
        _ = c.saveRequest();
        _ = c.publish();
        audit("request refused reason={s}", .{reason.text()});
        return .refused;
    }
    c.req = next;
    if (!c.saveRequest()) return .unsafe;
    _ = c.publish();
    audit("{s} request pending fp={s} window_s={d}", .{ @tagName(next.op), &next.fp, window_ms / 1000 });
    return .ok;
}

/// Read and re-validate the candidate. Root trusts nothing the manager wrote: the file must be
/// the manager's own, private, single-link and small, and its content passes the same checks the
/// manager made.
fn candidate(root: *const Root, next: *Request) Reason {
    var dz_buf: [256]u8 = undefined;
    const dz = std.fmt.bufPrintZ(&dz_buf, "{s}", .{root.candidate_dir}) catch return .bad_candidate;
    const fd = ghm_open_private_input(dz.ptr, candidate_name, root.candidate_uid);
    if (fd < 0) return .bad_candidate;
    defer sys.closeFd(fd);
    const n = sys.readBounded(fd, &cand_buf) catch return .bad_candidate;
    const text = std.mem.trimEnd(u8, cand_buf[0..n], "\n");
    if (std.mem.indexOfScalar(u8, text, '\n') != null) return .multiple_lines;
    const sp = std.mem.indexOfScalar(u8, text, ' ') orelse return .bad_candidate;
    next.op = Op.parse(text[0..sp]) orelse return .bad_candidate;
    const arg = text[sp + 1 ..];
    var c = Ctx{ .root = root, .dir = -1, .lock = -1 };
    const existing = switch (c.loadKeys()) {
        .ok => |t| t,
        .refused => |r| return r,
    };
    switch (next.op) {
        .add => {
            var key: Key = .{};
            const line = switch (checkNew(arg, &line_buf, &key)) {
                .ok => |l| l,
                .refused => |r| return r,
            };
            next.fp = key.fp;
            next.key = line;
            switch (addKey(existing, line, &key.fp, &keys_out)) {
                .ok => {},
                .refused => |r| return r,
            }
        },
        .remove => {
            if (!validFingerprint(arg)) return .bad_candidate;
            @memcpy(&next.fp, arg);
            switch (removeKey(existing, arg, &keys_out)) {
                .ok => {},
                .refused => |r| return r,
            }
        },
    }
    next.state = .pending;
    return .none;
}

/// `sshkey-report`: expire a stale request and republish what the manager may show.
pub fn report(root: *const Root) Outcome {
    keys_root = root;
    var c = Ctx.open(root) orelse return .unsafe;
    defer c.deinit();
    c.expire();
    return if (c.publish()) .ok else .unsafe;
}

/// `sshkey-confirm --press-ms N`: run by the button daemon when the owner made the confirm
/// gesture. The only writer of the key file.
pub fn confirm(root: *const Root, press_ms: u64) Outcome {
    keys_root = root;
    var c = Ctx.open(root) orelse return .unsafe;
    defer c.deinit();
    const now = root.now();
    if (c.req.state != .pending) {
        audit("press ignored: no pending request", .{});
        return .refused;
    }
    const verdict = judge(&c.req, press_ms, now);
    if (verdict != .none) {
        c.req.close(if (verdict == .expired or verdict == .press_after_expiry) .expired else .refused, verdict);
        _ = c.saveRequest();
        _ = c.publish();
        audit("confirmation refused reason={s} fp={s}", .{ verdict.text(), &c.req.fp });
        return .refused;
    }
    const op = c.req.op;
    const result: Reason = blk: {
        const existing = switch (c.loadKeys()) {
            .ok => |t| t,
            .refused => |r| break :blk r,
        };
        const edit = switch (op) {
            .add => inner: {
                var key: Key = .{};
                // Re-validated: the request file is root's, but the rule is the rule.
                const line = switch (checkNew(c.req.key, &line_buf, &key)) {
                    .ok => |l| l,
                    .refused => |r| break :blk r,
                };
                if (!std.mem.eql(u8, &key.fp, &c.req.fp)) break :blk .bad_encoding;
                break :inner addKey(existing, line, &key.fp, &keys_out);
            },
            .remove => removeKey(existing, &c.req.fp, &keys_out),
        };
        switch (edit) {
            .ok => |text| break :blk if (writeKeys(text)) .none else .io,
            .refused => |r| break :blk r,
        }
    };
    if (result != .none) {
        c.req.close(.refused, result);
        _ = c.saveRequest();
        _ = c.publish();
        audit("confirmation refused reason={s} fp={s}", .{ result.text(), &c.req.fp });
        return .refused;
    }
    c.req.close(.confirmed, .none);
    _ = c.saveRequest();
    _ = c.publish();
    audit("{s}, confirmed on device fp={s}", .{ if (op == .add) "key installed" else "key removed", &c.req.fp });
    if (op == .add and root.dropbear_init.len > 0) {
        // The SSH server does not start without a valid key file, so the first key needs a start.
        // procd's start is idempotent when it is already running.
        var pbuf: [256]u8 = undefined;
        const pz = std.fmt.bufPrintZ(&pbuf, "{s}", .{root.dropbear_init}) catch return .ok;
        const argv = [_:null]?[*:0]const u8{ pz.ptr, "start" };
        _ = sys.runFixed(&argv, app.helper_max_runtime_ms);
    }
    return .ok;
}

// ---------------------------------------------------------------------------
// command line (root): sshkey-request | sshkey-report | sshkey-confirm
// ---------------------------------------------------------------------------

/// Parse the options and run one verb. Every override is for the host suites; without
/// `--dir` the defaults are the device paths and the verb refuses to run as anyone but root.
pub fn cli(verb: []const u8, it: anytype) u8 {
    var root = Root{};
    var press: ?u64 = null;
    var test_paths = false;
    while (it.next()) |arg| {
        const v = it.next() orelse return @intFromEnum(Outcome.usage);
        if (v.len == 0 or v.len >= 256) return @intFromEnum(Outcome.usage);
        if (eq(arg, "--dir")) {
            root.dir = v;
            test_paths = true;
        } else if (eq(arg, "--keys")) {
            root.keys = v;
        } else if (eq(arg, "--candidate-dir")) {
            root.candidate_dir = v;
        } else if (eq(arg, "--candidate-uid")) {
            root.candidate_uid = @intCast(ct.parseU64Strict(v, std.math.maxInt(u32)) orelse return 2);
        } else if (eq(arg, "--group")) {
            root.report_gid = @intCast(ct.parseU64Strict(v, std.math.maxInt(u32)) orelse return 2);
        } else if (eq(arg, "--dropbear-init")) {
            root.dropbear_init = if (eq(v, "none")) "" else v;
        } else if (eq(arg, "--now-ms")) {
            root.now_ms = ct.parseU64Strict(v, std.math.maxInt(u63)) orelse return 2;
        } else if (eq(arg, "--press-ms")) {
            press = ct.parseU64Strict(v, std.math.maxInt(u63)) orelse return 2;
        } else return @intFromEnum(Outcome.usage);
    }
    const euid: u32 = @intCast(std.c.geteuid());
    // Overrides other than the press time are test-only: they need --dir, and none of them can
    // point a root process at a file someone else owns, because every check is against euid.
    if (!test_paths) {
        if (euid != 0 or root.now_ms != null or !eql(root.keys, default_keys) or
            !eql(root.candidate_dir, app.default_state_dir) or !eql(root.dropbear_init, default_dropbear_init))
        {
            sys.logMsg("sshkey", "refused: must run as root with the packaged paths");
            return @intFromEnum(Outcome.usage);
        }
    }
    root.owner = euid;
    audit_syslog = euid == 0;
    const out: Outcome = if (eq(verb, "sshkey-request"))
        if (press != null) .usage else request(&root)
    else if (eq(verb, "sshkey-report"))
        if (press != null) .usage else report(&root)
    else if (eq(verb, "sshkey-confirm"))
        confirm(&root, press orelse return @intFromEnum(Outcome.usage))
    else
        .usage;
    return @intFromEnum(out);
}

fn eq(a: []const u8, b: []const u8) bool {
    return std.mem.eql(u8, a, b);
}
const eql = eq;

// ---------------------------------------------------------------------------
// tests
// ---------------------------------------------------------------------------

const tt = std.testing;

/// Build an ssh-rsa public key line with a modulus of `bits` bits (content is irrelevant to the
/// checks, only the encoding and the size are).
/// A syntactically valid ssh-rsa line of the given size (not a usable key). Tests only.
pub fn testKey(buf: []u8, bits: u32, comment: []const u8) []const u8 {
    var blob: [600]u8 = undefined;
    var w: usize = 0;
    const put = struct {
        fn s(b: []u8, at: *usize, bytes: []const u8) void {
            std.mem.writeInt(u32, b[at.*..][0..4], @intCast(bytes.len), .big);
            @memcpy(b[at.* + 4 .. at.* + 4 + bytes.len], bytes);
            at.* += 4 + bytes.len;
        }
    };
    put.s(&blob, &w, "ssh-rsa");
    put.s(&blob, &w, &.{ 0x01, 0x00, 0x01 });
    var n: [513]u8 = undefined;
    const len = bits / 8 + 1;
    n[0] = 0;
    @memset(n[1..len], 0xa5);
    n[1] = 0xc3; // top bit set: needs the leading zero
    put.s(&blob, &w, n[0..len]);
    var b64: [900]u8 = undefined;
    const enc = std.base64.standard.Encoder.encode(&b64, blob[0..w]);
    return std.fmt.bufPrint(buf, "ssh-rsa {s}{s}{s}", .{ enc, if (comment.len > 0) " " else "", comment }) catch unreachable;
}

test "a pasted key is accepted only as plain ssh-rsa of at least 2048 bits" {
    var kb: [1100]u8 = undefined;
    var out: [max_line]u8 = undefined;
    var k: Key = .{};
    const good = testKey(&kb, 3072, "owner@laptop");
    const ok = checkNew(good, &out, &k);
    try tt.expectEqualStrings(good, ok.ok);
    try tt.expectEqual(@as(u32, 3072), k.bits);
    try tt.expectEqualStrings("owner@laptop", k.comment);
    try tt.expect(validFingerprint(&k.fp));
    // Surrounding whitespace and one line ending are forgiven, and the result is canonical.
    var padded: [1200]u8 = undefined;
    const p = try std.fmt.bufPrint(&padded, "  {s}\r\n", .{good});
    try tt.expectEqualStrings(good, checkNew(p, &out, &k).ok);
    // 2048 is the floor.
    var kb2: [1100]u8 = undefined;
    _ = checkNew(testKey(&kb2, 2048, ""), &out, &k).ok;
    try tt.expectEqual(@as(u32, 2048), k.bits);
    try tt.expectEqual(Reason.rsa_too_small, checkNew(testKey(&kb2, 1024, "x"), &out, &k).refused);
    try tt.expectEqual(Reason.rsa_too_small, checkNew(testKey(&kb2, 2040, "x"), &out, &k).refused);

    const Case = struct { in: []const u8, why: Reason };
    for ([_]Case{
        .{ .in = "", .why = .empty },
        .{ .in = "   \n", .why = .empty },
        .{ .in = "ssh-dss AAAAB3NzaC1kc3MAAACBAP", .why = .dsa_refused },
        .{ .in = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIA== a@b", .why = .unsupported_algorithm },
        .{ .in = "ecdsa-sha2-nistp256 AAAA a@b", .why = .unsupported_algorithm },
        .{ .in = "sk-ssh-ed25519@openssh.com AAAA a@b", .why = .unsupported_algorithm },
        .{ .in = "command=\"/bin/sh\" ssh-rsa AAAA a@b", .why = .options_not_allowed },
        .{ .in = "no-pty,from=\"*\" ssh-rsa AAAA", .why = .options_not_allowed },
        .{ .in = "hello world", .why = .unknown_format },
        .{ .in = "ssh-rsa", .why = .bad_encoding },
        .{ .in = "ssh-rsa !!!notbase64", .why = .bad_encoding },
        .{ .in = "ssh-rsa AAAAB3NzaC1yc2E=", .why = .bad_encoding },
        .{ .in = "ssh-rsa AAAA\tcomment", .why = .control_character },
        .{ .in = "ssh-rsa AAAA a\x00b", .why = .control_character },
        .{ .in = "ssh-rsa AAAA a\x7fb", .why = .control_character },
        .{ .in = "ssh-rsa AAAA caf\xc3\xa9", .why = .non_ascii },
        .{ .in = "ssh-rsa AAAA x\nssh-rsa AAAA y", .why = .multiple_lines },
        .{ .in = "ssh-rsa AAAA x\rssh-rsa", .why = .multiple_lines },
    }) |case| {
        try tt.expectEqual(case.why, checkNew(case.in, &out, &k).refused);
    }
    // A key line longer than authorized_keys lines may be here.
    var long: [max_line + 10]u8 = undefined;
    @memset(&long, 'A');
    @memcpy(long[0..8], "ssh-rsa ");
    try tt.expectEqual(Reason.too_long, checkNew(&long, &out, &k).refused);
    // An ssh-rsa label around a blob of another type is not an RSA key.
    const ed_blob = "AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl";
    var mixed: [200]u8 = undefined;
    try tt.expectEqual(Reason.bad_encoding, checkNew(try std.fmt.bufPrint(&mixed, "ssh-rsa {s}", .{ed_blob}), &out, &k).refused);
}

test "fingerprints match ssh-keygen" {
    // `ssh-keygen -lf` on these two public keys prints exactly these fingerprints.
    const rsa = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQC5hOtE7o9xHVF6Bs8izXuQW9LXBuCHwnDjeSfAXCie08vZ189Cx+VKNAKLTgAwxvMl5WSSa5HNZ6nwNGtgtZkC4isS3kxGmwsgJc527BiI1aETxSUfp/fIpBE7K85ofkN48O4tgin1JlHP6qR9Ww3kEyGDi3lBR3k1RwZRLM4E2SyxggqusJztR0qRFZ0ADg375eFM89nzlEOcq+ifWOgCnQX7wxnMRMJ25MS0tSca2SerItMEdtPlfnOZqRDJUUc4zdeQ+OXRwPD2yPoRba8+s6nLO6f5Lx6Sm4TW4HL8ZZ9RnX1tZBgKrqjWk9HEeEcEnr4E0kUTHe5CqX4xX7QJ vector@test";
    var out: [max_line]u8 = undefined;
    var k: Key = .{};
    try tt.expectEqualStrings(rsa, checkNew(rsa, &out, &k).ok);
    try tt.expectEqualStrings("SHA256:YqYdZ3AtczyrFvm68hVROcicsC1+zAwbkdgiIEVl5Z0", &k.fp);
    try tt.expectEqual(@as(u32, 2048), k.bits);
    try tt.expectEqualStrings("vector@test", k.comment);
    const d = describe(rsa).?;
    try tt.expectEqualStrings(&k.fp, &d.fp);
    try tt.expectEqual(@as(u32, 2048), d.bits);

    const ed = describe("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl test").?;
    try tt.expectEqualStrings("SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU", &ed.fp);
    try tt.expectEqual(@as(u32, 256), ed.bits);
    try tt.expectEqualStrings("test", ed.comment);
    try tt.expect(describe("not a key") == null);
    try tt.expect(describe("") == null);
    try tt.expect(!validFingerprint("SHA256:short"));
    try tt.expect(!validFingerprint("MD5:7nkk08QJ5zBHvRd3H1skpPAWPLPP4Rrt1mXwqthAg+o1234"));
    try tt.expect(!validFingerprint("SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOq="));
    try tt.expect(validFingerprint(&ed.fp));
}

test "adding preserves every existing line and refuses duplicates and the ninth key" {
    var kb: [1100]u8 = undefined;
    var out: [max_line]u8 = undefined;
    var k: Key = .{};
    const line = checkNew(testKey(&kb, 3072, "new"), &out, &k).ok;
    const existing = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl old";
    var buf: [max_file_bytes + max_line + 2]u8 = undefined;
    const added = addKey(existing, line, &k.fp, &buf).ok;
    try tt.expect(std.mem.startsWith(u8, added, existing ++ "\n"));
    try tt.expect(std.mem.endsWith(u8, added[0 .. added.len - 1], line) and added[added.len - 1] == '\n');
    try tt.expectEqual(@as(usize, 2), countKeys(added));
    var again: [max_file_bytes + max_line + 2]u8 = undefined;
    try tt.expectEqual(Reason.duplicate, addKey(added, line, &k.fp, &again).refused);
    // An empty file becomes a one-line file.
    const fresh = addKey("", line, &k.fp, &again).ok;
    try tt.expectEqualStrings(line, fresh[0 .. fresh.len - 1]);
    try tt.expectEqual(@as(usize, line.len + 1), fresh.len);
    // Eight keys is the ceiling.
    var many: [max_file_bytes]u8 = undefined;
    var w: usize = 0;
    for (0..max_keys) |i| {
        var one: [1100]u8 = undefined;
        var o2: [max_line]u8 = undefined;
        var c: [8]u8 = undefined;
        var kk: Key = .{};
        const l = checkNew(testKey(&one, 2048, try std.fmt.bufPrint(&c, "k{d}", .{i})), &o2, &kk).ok;
        // Different comments, same blob: same fingerprint, so vary the blob through the size.
        _ = l;
        const l2 = checkNew(testKey(&one, 2048 + 8 * @as(u32, @intCast(i)), "k"), &o2, &kk).ok;
        @memcpy(many[w .. w + l2.len], l2);
        w += l2.len;
        many[w] = '\n';
        w += 1;
    }
    try tt.expectEqual(max_keys, countKeys(many[0..w]));
    try tt.expectEqual(Reason.too_many_keys, addKey(many[0..w], line, &k.fp, &again).refused);
}

test "removing never removes the last key and keeps the other lines verbatim" {
    var kb: [1100]u8 = undefined;
    var out: [max_line]u8 = undefined;
    var k: Key = .{};
    const line = checkNew(testKey(&kb, 3072, "new"), &out, &k).ok;
    const other = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl old";
    var file: [4096]u8 = undefined;
    const text = try std.fmt.bufPrint(&file, "{s}\n{s}\n", .{ other, line });
    var buf: [4096]u8 = undefined;
    try tt.expectEqualStrings(other ++ "\n", removeKey(text, &k.fp, &buf).ok);
    const only = try std.fmt.bufPrint(&file, "{s}\n", .{line});
    try tt.expectEqual(Reason.last_key, removeKey(only, &k.fp, &buf).refused);
    try tt.expectEqual(Reason.not_installed, removeKey(other ++ "\n", &k.fp, &buf).refused);
    // No final newline: the kept line still ends with one.
    const ed_fp = describe(other).?.fp;
    const no_nl = try std.fmt.bufPrint(&file, "{s}\n{s}", .{ line, other });
    try tt.expectEqualStrings(try std.fmt.bufPrint(&kb, "{s}\n", .{line}), removeKey(no_nl, &ed_fp, &buf).ok);
}

test "a confirmation counts only for a press inside the window" {
    var r = Request{ .op = .add, .state = .pending, .created_ms = 10_000, .expires_ms = 10_000 + window_ms };
    // Valid: after creation, before expiry, confirmed promptly.
    try tt.expectEqual(Reason.none, judge(&r, 12_000, 15_000));
    try tt.expectEqual(Reason.none, judge(&r, r.expires_ms - 1, r.expires_ms + 3_000));
    // A press that began before the request existed (held through its creation, or replayed).
    try tt.expectEqual(Reason.press_before_request, judge(&r, 9_000, 15_000));
    try tt.expectEqual(Reason.press_before_request, judge(&r, 10_000, 15_000));
    // A press time in the future is not a press.
    try tt.expectEqual(Reason.press_before_request, judge(&r, 20_000, 15_000));
    // After expiry.
    try tt.expectEqual(Reason.press_after_expiry, judge(&r, r.expires_ms, r.expires_ms + 1));
    try tt.expectEqual(Reason.press_after_expiry, judge(&r, r.expires_ms + 5_000, r.expires_ms + 6_000));
    // A press inside the window whose confirmation arrives far too late.
    try tt.expectEqual(Reason.expired, judge(&r, 12_000, r.expires_ms + confirm_grace_ms));
    // Nothing pending: nothing to confirm.
    r.state = .confirmed;
    try tt.expectEqual(Reason.no_request, judge(&r, 12_000, 15_000));
    try tt.expect(!r.pendingAt(12_000));
}

test "request and report records round-trip and refuse anything else" {
    var r = Request{ .op = .add, .state = .pending, .created_ms = 5, .expires_ms = 5 + window_ms, .key = "ssh-rsa AAAA c" };
    r.fp = describe("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl").?.fp;
    var buf: [max_request_bytes]u8 = undefined;
    const text = formatRequest(&r, &buf).?;
    const back = parseRequest(text).?;
    try tt.expectEqual(r.state, back.state);
    try tt.expectEqual(r.expires_ms, back.expires_ms);
    try tt.expectEqualStrings(r.key, back.key);
    try tt.expect(parseRequest(text[0 .. text.len - 1]) == null);
    try tt.expect(parseRequest("ghm-sshkey-request v=2\n") == null);
    var extra: [max_request_bytes + 8]u8 = undefined;
    try tt.expect(parseRequest(try std.fmt.bufPrint(&extra, "{s}x=1\n", .{text})) == null);
    r.close(.confirmed, .none);
    try tt.expectEqualStrings("", r.key);

    // The report carries fingerprints, sizes and comments, never a key body.
    const keys = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl a b\x01c\n\ngarbage\n";
    var rb: [max_report_bytes]u8 = undefined;
    var pending = back;
    const rep = formatReport(&pending, 6 + 1000, keys, &rb).?;
    try tt.expect(std.mem.indexOf(u8, rep, "AAAAC3") == null);
    const parsed = parseReport(rep).?;
    try tt.expectEqual(State.pending, parsed.state);
    try tt.expectEqual(window_ms - 1001, parsed.remaining_ms);
    try tt.expectEqual(@as(usize, 2), parsed.count);
    try tt.expectEqualStrings("ssh-ed25519", parsed.rows[0].alg);
    try tt.expectEqualStrings("a b?c", parsed.rows[0].comment);
    try tt.expectEqualStrings("unknown", parsed.rows[1].alg);
    try tt.expect(parsed.keys_ok);
    try tt.expect(parseReport(rep[0 .. rep.len - 1]) == null);
    // Past expiry the report says nothing is left of the window.
    try tt.expectEqual(@as(u64, 0), parseReport(formatReport(&pending, 5 + window_ms, null, &rb).?).?.remaining_ms);
    try tt.expect(!parseReport(formatReport(&pending, 5 + window_ms, null, &rb).?).?.keys_ok);
}

test "reason tokens are dashed and parse back" {
    try tt.expectEqualStrings("rsa-too-small", Reason.rsa_too_small.text());
    try tt.expectEqualStrings("none", Reason.none.text());
    for (std.enums.values(Reason)) |r| try tt.expectEqual(r, Reason.parse(r.text()).?);
}

// The root verbs end to end, against a scratch tree owned by whoever runs the tests: the same
// code the device runs, with euid standing in for root.
test "request, report and confirm against a scratch tree" {
    const base = "/tmp/opencode/ghm-sshkeys-test";
    const run_dir = base ++ "/run";
    const cand_dir = base ++ "/state";
    const db_dir = base ++ "/dropbear";
    const keys_path = db_dir ++ "/authorized_keys";
    const tree = struct {
        const files = [_][*:0]const u8{
            run_dir ++ "/" ++ request_name,      run_dir ++ "/" ++ report_name,
            run_dir ++ "/" ++ lock_name,         run_dir ++ "/." ++ request_name ++ ".ghm-new",
            run_dir ++ "/." ++ report_name ++ ".ghm-new", cand_dir ++ "/" ++ candidate_name,
            keys_path,                           db_dir ++ "/.authorized_keys.ghm-new",
        };
        const dirs = [_][*:0]const u8{ run_dir, cand_dir, db_dir, base };
        fn clean() void {
            for (files) |f| _ = std.c.unlink(f);
            for (dirs) |d| _ = std.c.rmdir(d);
        }
        fn mk(path: [*:0]const u8, mode: std.c.mode_t) !void {
            if (std.c.mkdir(path, mode) != 0) return error.Mkdir;
            _ = std.c.chmod(path, mode);
        }
    };
    tree.clean();
    _ = std.c.mkdir("/tmp/opencode", 0o755);
    try tree.mk(base, 0o700);
    defer tree.clean();
    try tree.mk(run_dir, 0o750);
    try tree.mk(cand_dir, 0o700);
    try tree.mk(db_dir, 0o700);
    const me: u32 = @intCast(std.c.geteuid());
    const root = Root{
        .dir = run_dir,
        .keys = keys_path,
        .candidate_dir = cand_dir,
        .candidate_uid = me,
        .report_gid = @intCast(std.c.getegid()),
        .dropbear_init = "",
        .owner = me,
        .now_ms = 1_000_000,
    };
    var kb: [1100]u8 = undefined;
    var cb: [1200]u8 = undefined;
    const key = testKey(&kb, 3072, "owner");
    try sys.writePrivateFile(cand_dir ++ "/" ++ candidate_name, try std.fmt.bufPrint(&cb, "add {s}\n", .{key}));

    // Without a candidate nothing is pending; with one, exactly one request is.
    try tt.expectEqual(Outcome.ok, request(&root));
    var rb: [max_report_bytes]u8 = undefined;
    const rep = try sys.readSmallFile(run_dir ++ "/" ++ report_name, &rb);
    const parsed = parseReport(rep).?;
    try tt.expectEqual(State.pending, parsed.state);
    try tt.expectEqual(window_ms, parsed.remaining_ms);
    try tt.expectEqual(@as(usize, 0), parsed.count);

    // A press before the request: refused, and the request is closed, not left armed.
    var early = root;
    early.now_ms = 1_002_000;
    try tt.expectEqual(Outcome.refused, confirm(&early, 999_000));
    try tt.expect(sys.fileSize(keys_path) == null);
    try tt.expectEqual(State.refused, parseReport(try sys.readSmallFile(run_dir ++ "/" ++ report_name, &rb)).?.state);

    // A fresh request, and a press after it expired.
    try tt.expectEqual(Outcome.ok, request(&root));
    var late = root;
    late.now_ms = 1_000_000 + window_ms + 2_000;
    try tt.expectEqual(Outcome.refused, confirm(&late, 1_000_000 + window_ms + 1_000));
    try tt.expect(sys.fileSize(keys_path) == null);
    try tt.expectEqual(State.expired, parseReport(try sys.readSmallFile(run_dir ++ "/" ++ report_name, &rb)).?.state);

    // A request nobody confirms expires when the report runs after the window.
    try tt.expectEqual(Outcome.ok, request(&root));
    try tt.expectEqual(Outcome.ok, report(&late));
    const exp = parseReport(try sys.readSmallFile(run_dir ++ "/" ++ report_name, &rb)).?;
    try tt.expectEqual(State.expired, exp.state);
    try tt.expectEqual(Reason.expired, exp.reason);
    // and a press after that finds nothing pending.
    try tt.expectEqual(Outcome.refused, confirm(&late, 1_000_000 + 5_000));

    // The valid case: created, pressed inside the window, confirmed promptly.
    try tt.expectEqual(Outcome.ok, request(&root));
    var ok_time = root;
    ok_time.now_ms = 1_010_000;
    try tt.expectEqual(Outcome.ok, confirm(&ok_time, 1_007_000));
    var keys_read: [max_file_bytes]u8 = undefined;
    const installed = try sys.readSmallFile(keys_path, &keys_read);
    try tt.expectEqualStrings(key, std.mem.trimEnd(u8, installed, "\n"));
    const done = parseReport(try sys.readSmallFile(run_dir ++ "/" ++ report_name, &rb)).?;
    try tt.expectEqual(State.confirmed, done.state);
    try tt.expectEqual(@as(usize, 1), done.count);
    try tt.expectEqual(@as(u32, 3072), done.rows[0].bits);
    var first_fp: [fp_len]u8 = undefined;
    @memcpy(&first_fp, done.rows[0].fp);
    // The same press cannot be replayed into a second change.
    try tt.expectEqual(Outcome.refused, confirm(&ok_time, 1_007_000));

    // Duplicates are refused at request time, and the refusal replaces the pending request.
    try tt.expectEqual(Outcome.refused, request(&root));
    try tt.expectEqual(Reason.duplicate, parseReport(try sys.readSmallFile(run_dir ++ "/" ++ report_name, &rb)).?.reason);

    // Removing the only key is refused.
    var fb: [80]u8 = undefined;
    try sys.writePrivateFile(cand_dir ++ "/" ++ candidate_name, try std.fmt.bufPrint(&fb, "remove {s}\n", .{&first_fp}));
    try tt.expectEqual(Outcome.refused, request(&root));
    try tt.expectEqual(Reason.last_key, parseReport(try sys.readSmallFile(run_dir ++ "/" ++ report_name, &rb)).?.reason);

    // A candidate the manager could not have written (wrong mode) is refused.
    _ = std.c.chmod(cand_dir ++ "/" ++ candidate_name, 0o644);
    try tt.expectEqual(Outcome.refused, request(&root));
    try tt.expectEqual(Reason.bad_candidate, parseReport(try sys.readSmallFile(run_dir ++ "/" ++ report_name, &rb)).?.reason);

    // A key file someone else could write is never touched.
    _ = std.c.chmod(keys_path, 0o644);
    try sys.writePrivateFile(cand_dir ++ "/" ++ candidate_name, try std.fmt.bufPrint(&cb, "add {s}\n", .{testKey(&kb, 4096, "second")}));
    try tt.expectEqual(Outcome.refused, request(&root));
    try tt.expectEqual(Reason.file_unsafe, parseReport(try sys.readSmallFile(run_dir ++ "/" ++ report_name, &rb)).?.reason);
    _ = std.c.chmod(keys_path, 0o600);
    // A key directory that is group-writable is not one the SSH server would accept.
    _ = std.c.chmod(db_dir, 0o770);
    try tt.expectEqual(Outcome.refused, request(&root));
    _ = std.c.chmod(db_dir, 0o700);

    // A second key, then the first removed: the other line survives byte for byte.
    try tt.expectEqual(Outcome.ok, request(&root));
    try tt.expectEqual(Outcome.ok, confirm(&ok_time, 1_007_000));
    try sys.writePrivateFile(cand_dir ++ "/" ++ candidate_name, try std.fmt.bufPrint(&fb, "remove {s}\n", .{&first_fp}));
    try tt.expectEqual(Outcome.ok, request(&root));
    try tt.expectEqual(Outcome.ok, confirm(&ok_time, 1_007_000));
    const after = try sys.readSmallFile(keys_path, &keys_read);
    try tt.expectEqual(@as(usize, 1), countKeys(after));
    try tt.expect(std.mem.indexOf(u8, after, " second") != null);
}
