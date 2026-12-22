//! /api/base*: the console's side of a signed base image update.
//!
//! The owner downloads the release's base manifest, its signature and the rootfs image from
//! GitHub and uploads them through the same form as an app update; the manifest's `component`
//! decides which surface takes it. The manager does here what it can check without privilege:
//! the signature (release key only, as root will), the model, the component, the size bounds,
//! the base counter against the device's floor, and the SHA-256 of the bytes as they arrive.
//! It stages the three files in its own 0700 directory under /tmp and asks the helper for
//! ONE operation, `base-install`, which takes nothing from the request. Root then re-verifies
//! everything from the staged files (base_install.zig); nothing the manager decides here is
//! trusted on the other side of the socket.
//!
//! Commit is the one trial action the console takes: it asks root to run gh_trial_commit.sh.
//! There is no console revert: an uncommitted trial reverts by itself when the gate's window
//! closes, and a committed one is reverted by installing a newer signed base.

const std = @import("std");
const app = @import("app.zig");
const ct = @import("ct.zig");
const sys = @import("sys.zig");
const http = @import("http.zig");
const trust = @import("trust.zig");
const status = @import("status.zig");
const manifest = @import("manifest.zig");
const counter_floor = @import("counter_floor.zig");
const report = @import("base_report.zig");
const runtime = @import("runtime.zig");
const api = @import("api.zig");

const Sha256 = std.crypto.hash.sha2.Sha256;

pub const Phase = enum { idle, uploading, ready };

/// What this process staged. It lives in memory only: a manager that restarts forgets an
/// upload and the owner starts it again, which costs a few minutes and never trusts a file
/// whose hashing this process did not see from the first byte.
const Stage = struct {
    phase: Phase = .idle,
    size: u64 = 0,
    received: u64 = 0,
    counter: u64 = 0,
    digest: [32]u8 = [_]u8{0} ** 32,
    hasher: Sha256 = Sha256.init(.{}),
    version: [32]u8 = undefined,
    version_len: usize = 0,
};

var stage: Stage = .{};

/// The release key only, as root checks it. The tests swap in the variant that also accepts
/// an adopted throwaway anchor; a device never does, so the console cannot stage what root
/// would refuse for its signer.
pub var verify_fn: *const fn ([]const u8, [trust.sig_bytes]u8, *const manifest.Policy) manifest.Result = manifest.verifyAndParsePinned;

/// RAM the device must keep free beyond the image: the stage file and root's copy both live on
/// tmpfs until the write starts, so an install holds two images in memory at its peak.
pub fn memoryNeeded(size: u64) u64 {
    return 2 * size + app.base_mem_margin_bytes;
}

pub fn tmpNeeded(size: u64) u64 {
    return 2 * size + app.base_tmp_margin_bytes;
}

fn stagePath(rt: *runtime.Runtime, dst: []u8, name: []const u8) ?[]const u8 {
    return sys.joinInto(dst, rt.cfg.base_stage_dir, name) catch null;
}

fn clearFiles(rt: *runtime.Runtime) void {
    for ([_][]const u8{ app.base_stage_manifest, app.base_stage_signature, app.base_stage_image }) |name| {
        var b: [512]u8 = undefined;
        if (stagePath(rt, &b, name)) |path| sys.remove(path);
    }
}

fn discardStage(rt: *runtime.Runtime) void {
    clearFiles(rt);
    stage = .{};
}

// ---------------------------------------------------------------------------
// root's reports
// ---------------------------------------------------------------------------

var install_buf: [report.max_bytes]u8 = undefined;
var status_buf: [report.max_bytes]u8 = undefined;

/// One open and one read, so a caller can tell an absent report (error.FileNotFound) from a
/// broken one from the same look at the file.
fn readRootReport(rt: *runtime.Runtime, path: []const u8, dst: []u8) ![]const u8 {
    const fd = try sys.openReadNoFollow(path);
    defer sys.closeFd(fd);
    if (!sys.rootReportOk(fd, rt.cfg.base_report_uid, rt.cfg.base_report_gid, 0o640)) {
        sys.logMsg("base", "report not owned by root");
        return error.NotRootOwned;
    }
    const n = try sys.readBounded(fd, dst);
    return dst[0..n];
}

fn readInstall(rt: *runtime.Runtime) ?report.Install {
    return report.parseInstall(readRootReport(rt, rt.cfg.base_install_report, &install_buf) catch return null);
}

fn readStatus(rt: *runtime.Runtime) ?report.Status {
    return report.parseStatus(readRootReport(rt, rt.cfg.base_status_report, &status_buf) catch return null);
}

fn installJson(j: *api.Json, r: ?report.Install) void {
    j.key("install");
    const x = r orelse return j.raw("null");
    j.raw("{");
    j.keyStr("state", @tagName(x.state));
    j.keyStr("step", @tagName(x.step));
    j.keyNum("counter", x.counter);
    j.keyStr("reason", x.reason.name());
    j.keyOptStr("manifest_reason", if (x.manifest_reason.len > 0) x.manifest_reason else null);
    j.keyOptStr("detail", if (x.detail.len > 0) x.detail else null);
    j.raw("}");
}

/// Root's slot view as the console gets it. `slots` is null without a complete view, and
/// `pending` says whether asking root again (POST /api/base/status) can bring one:
/// - no report: root has not published one since boot (it lives on tmpfs, so it is gone after
///   every restart, and nothing asks root until the console or an install does);
/// - a report without the booted slot: root answered, but its slot script failed or timed out
///   (it hashes the other slot, which is slow right after boot), so every slot field is unknown.
/// An unreadable, malformed or foreign report is not pending: it is broken, not on its way, and
/// the console says so instead of asking root again.
/// `incomplete` is that report without a booted slot: the gate's countdown is all it is read for.
const SlotView = struct { slots: ?report.Status = null, pending: bool = false, incomplete: ?report.Status = null };

fn slotView(rt: *runtime.Runtime) SlotView {
    const text = readRootReport(rt, rt.cfg.base_status_report, &status_buf) catch |e|
        return .{ .pending = e == error.FileNotFound };
    const s = report.parseStatus(text) orelse return .{};
    return if (s.booted == 0) .{ .pending = true, .incomplete = s } else .{ .slots = s };
}

/// Seconds until the gate reverts, 0 once its deadline has passed, null when it is not armed.
/// The deadline is an uptime second and so is the manager's clock (CLOCK_MONOTONIC): the
/// countdown is a subtraction, with no wall clock involved.
fn trialRemaining(s: report.Status, now: u64) ?u64 {
    return if (s.armed) s.deadline_s -| now / 1000 else null;
}

/// `slots` is root's complete view, or null; `slots_pending` says which null it is (see slotView).
/// Without the view, a gate still counting down adds a top-level `trial_remaining_s`, and nothing
/// that says which slot is on trial.
fn statusJson(j: *api.Json, v: SlotView, now: u64) void {
    j.key("slots");
    const x = v.slots orelse {
        j.raw("null");
        j.keyBool("slots_pending", v.pending);
        if (v.incomplete) |s| {
            if (trialRemaining(s, now)) |left| if (left > 0) j.keyNum("trial_remaining_s", left);
        }
        return;
    };
    j.raw("{");
    j.keyNum("booted", x.booted);
    j.keyStr("other", @tagName(x.other));
    j.keyStr("trial", @tagName(x.trial));
    j.keyBool("armed", x.armed);
    j.keyNum("trial_remaining_s", trialRemaining(x, now));
    j.keyNum("trial_window_s", if (x.armed) x.window_s else null);
    j.keyBool("revert_ready", x.armed and x.revert_ok);
    j.keyNum("base_counter", x.base_counter);
    j.raw("}");
    j.keyBool("slots_pending", false);
}

fn stageJson(j: *api.Json) void {
    j.key("stage");
    j.raw("{");
    j.keyStr("phase", @tagName(stage.phase));
    j.keyNum("size", if (stage.phase != .idle) stage.size else null);
    j.keyNum("received", if (stage.phase != .idle) stage.received else null);
    j.keyNum("counter", if (stage.phase != .idle) stage.counter else null);
    j.keyOptStr("version", if (stage.phase != .idle) stage.version[0..stage.version_len] else null);
    j.raw("}");
}

fn view(scratch: *api.Scratch, rt: *runtime.Runtime, code: u16, reason: []const u8, now: u64) []const u8 {
    var j = api.Json{ .buf = &scratch.body };
    j.raw("{");
    j.keyBool("ok", code < 300);
    if (code >= 300) j.keyStr("error", reason) else j.keyStr("reason", reason);
    stageJson(&j);
    installJson(&j, readInstall(rt));
    statusJson(&j, slotView(rt), now);
    j.keyNum("upload_chunk_bytes", app.upload_chunk_bytes);
    j.raw("}");
    return api.json(scratch, code, &j, .none, "");
}

/// GET /api/base
pub fn get(scratch: *api.Scratch, rt: *runtime.Runtime, auth_idx: ?usize, now: u64) []const u8 {
    if (auth_idx == null) return api.err(scratch, 401, "unauthenticated");
    return view(scratch, rt, 200, "ok", now);
}

// ---------------------------------------------------------------------------
// staging
// ---------------------------------------------------------------------------

fn appUpdateLive(rt: *runtime.Runtime) bool {
    const e = rt.updater();
    return e.rec.phase == .trial or e.rec.phase == .restoring;
}

fn basePolicy(rt: *runtime.Runtime, floor: u64) manifest.Policy {
    // The same facts root's installer checks against: the compile-time target and model, the
    // running base, and the base counter floor. The app counter has no say over a base image.
    return .{
        .target = app.target_id,
        .model = app.device_model,
        .base_version = if (rt.upd_base_len > 0) rt.upd_base[0..rt.upd_base_len] else "none",
        .manager_version = app.manager_version,
        .accept_base = true,
        .base_counter = floor,
    };
}

var man_copy: [app.max_manifest_bytes]u8 = undefined;

/// POST /api/base/manifest: the base manifest in the body, its signature in the header.
pub fn postManifest(scratch: *api.Scratch, rt: *runtime.Runtime, req: *const http.Request, now: u64) []const u8 {
    if (req.body.len == 0) return api.err(scratch, 400, manifest.Reason.empty.name());
    if (req.body.len > app.max_manifest_bytes) return api.err(scratch, 413, "manifest-too-large");
    const hex = req.header(app.manifest_sig_header) orelse return api.err(scratch, 400, "missing-signature");
    if (hex.len != app.manifest_sig_hex_len) return api.err(scratch, 400, "bad-signature-length");
    const sig = manifest.signatureFromHex(hex) orelse return api.err(scratch, 400, "bad-signature-hex");
    if (appUpdateLive(rt)) return api.err(scratch, 409, "update-is-live");
    const floor = counter_floor.pair(rt.cfg.base_counter_path, rt.cfg.base_counter_rom_path) catch
        return api.err(scratch, 503, "counter-unreadable");

    @memcpy(man_copy[0..req.body.len], req.body);
    const text = man_copy[0..req.body.len];
    const pol = basePolicy(rt, floor);
    const m = switch (verify_fn(text, sig, &pol)) {
        .ok => |m| m,
        .bad => |why| return api.err(scratch, switch (why) {
            .size_invalid => 413,
            else => 400,
        }, why.name()),
    };
    // A base policy still accepts an app manifest; that one belongs to /api/update/manifest.
    if (m.component != .base) return api.err(scratch, 400, "not-a-base-manifest");

    // Room for the image twice (this stage and root's copy) plus a margin, measured now.
    const mem = sys.memAvailable(rt.cfg.meminfo_path) orelse return api.err(scratch, 503, "memory-unknown");
    if (mem < memoryNeeded(m.size)) return api.err(scratch, 507, "not-enough-memory");

    // A new manifest replaces whatever was staged, finished or not.
    discardStage(rt);
    sys.mkdirPrivate(rt.cfg.base_stage_dir) catch {};
    if (!sys.directoryOwnedPrivate(rt.cfg.base_stage_dir, sys.uidSelf())) return api.err(scratch, 503, "stage-dir-unusable");
    const free = status.freeSpace(rt.cfg.base_stage_dir) orelse return api.err(scratch, 503, "storage-unknown");
    if (free < tmpNeeded(m.size)) return api.err(scratch, 507, "stage-full");

    var b1: [512]u8 = undefined;
    var b2: [512]u8 = undefined;
    var b3: [512]u8 = undefined;
    const mp = stagePath(rt, &b1, app.base_stage_manifest) orelse return api.err(scratch, 500, "storage-error");
    const sp = stagePath(rt, &b2, app.base_stage_signature) orelse return api.err(scratch, 500, "storage-error");
    const ip = stagePath(rt, &b3, app.base_stage_image) orelse return api.err(scratch, 500, "storage-error");
    var sig_line: [app.manifest_sig_hex_len + 1]u8 = undefined;
    @memcpy(sig_line[0..hex.len], hex);
    sig_line[hex.len] = '\n';
    sys.writePrivateFile(mp, text) catch return failStorage(scratch, rt);
    sys.writePrivateFile(sp, &sig_line) catch return failStorage(scratch, rt);
    sys.writePrivateFile(ip, "") catch return failStorage(scratch, rt);

    stage = .{
        .phase = .uploading,
        .size = m.size,
        .counter = m.counter,
        .digest = m.digest,
    };
    const v = m.version.text();
    stage.version_len = @min(v.len, stage.version.len);
    @memcpy(stage.version[0..stage.version_len], v[0..stage.version_len]);
    return view(scratch, rt, 200, "manifest-accepted", now);
}

fn failStorage(scratch: *api.Scratch, rt: *runtime.Runtime) []const u8 {
    discardStage(rt);
    return api.err(scratch, 507, "storage");
}

/// POST /api/base/upload: one chunk at the offset the manager already holds.
pub fn postChunk(scratch: *api.Scratch, rt: *runtime.Runtime, req: *const http.Request, now: u64) []const u8 {
    if (stage.phase != .uploading) return api.err(scratch, 409, "no-manifest");
    const txt = req.header(app.upload_offset_header) orelse return api.err(scratch, 400, "missing-offset");
    const off = ct.parseU64Strict(txt, app.max_base_bytes) orelse return api.err(scratch, 400, "bad-offset");
    if (off != stage.received) return api.err(scratch, 409, "stage-sequence");
    if (req.body.len == 0 or req.body.len > app.upload_chunk_bytes) return api.err(scratch, 400, "bad-chunk");
    if (stage.size - stage.received < req.body.len) return api.err(scratch, 413, "too-large");
    var b: [512]u8 = undefined;
    const ip = stagePath(rt, &b, app.base_stage_image) orelse return failStorage(scratch, rt);
    // What is on disk must be what this process wrote, or the running hash says nothing.
    if (sys.fileSize(ip) != stage.received) return failStorage(scratch, rt);
    const fd = sys.openAppendPrivate(ip) catch return failStorage(scratch, rt);
    defer sys.closeFd(fd);
    sys.writeAll(fd, req.body) catch return failStorage(scratch, rt);
    stage.hasher.update(req.body);
    stage.received += req.body.len;
    return view(scratch, rt, 200, "chunk-accepted", now);
}

/// POST /api/base/upload/finish: every byte arrived and they are the signed ones.
pub fn postFinish(scratch: *api.Scratch, rt: *runtime.Runtime, now: u64) []const u8 {
    if (stage.phase != .uploading) return api.err(scratch, 409, "no-manifest");
    if (stage.received != stage.size) return api.err(scratch, 409, "size-mismatch");
    var got: [32]u8 = undefined;
    var h = stage.hasher;
    h.final(&got);
    if (!ct.eql(&got, &stage.digest)) {
        discardStage(rt);
        return api.err(scratch, 409, "digest-mismatch");
    }
    stage.phase = .ready;
    return view(scratch, rt, 200, "ready-to-install", now);
}

/// POST /api/base/discard
pub fn postDiscard(scratch: *api.Scratch, rt: *runtime.Runtime, now: u64) []const u8 {
    discardStage(rt);
    return view(scratch, rt, 200, "discarded", now);
}

// ---------------------------------------------------------------------------
// root operations
// ---------------------------------------------------------------------------

/// POST /api/base/install (replace_legacy_slot=true when the other slot is not a v2 base).
pub fn postInstall(scratch: *api.Scratch, rt: *runtime.Runtime, req: *const http.Request, now: u64) []const u8 {
    if (stage.phase != .ready) return api.err(scratch, 409, "nothing-staged");
    if (appUpdateLive(rt)) return api.err(scratch, 409, "update-is-live");
    const consent = if (api.formValue(scratch, req, "replace_legacy_slot")) |v| std.mem.eql(u8, v, "true") else false;
    // Root's view of the slots, fresh: the consent question is about what the other slot holds
    // now, and a write into an uncommitted trial is refused by the slot writer anyway.
    _ = rt.callHelper(.base_status);
    const s = readStatus(rt) orelse return api.err(scratch, 503, "base-status-unavailable");
    if (s.trial == .uncommitted) return view(scratch, rt, 409, "trial-not-committed", now);
    if (s.other == .legacy and !consent) return view(scratch, rt, 409, "legacy-slot-needs-consent", now);
    const res = rt.callHelper(if (consent) .base_install_legacy else .base_install);
    switch (res) {
        .ok => {
            // Root owns the staged files now; the console follows root's report from here.
            stage = .{};
            return view(scratch, rt, 202, "install-started", now);
        },
        else => return view(scratch, rt, 503, res.code(), now),
    }
}

/// POST /api/base/commit: keep the running base; the gate will not revert it.
pub fn postCommit(scratch: *api.Scratch, rt: *runtime.Runtime, now: u64) []const u8 {
    const res = rt.callHelper(.base_commit);
    return switch (res) {
        .ok => view(scratch, rt, 200, "committed", now),
        else => view(scratch, rt, 409, "commit-refused", now),
    };
}

/// POST /api/base/status: ask root to republish the slot view (it hashes the other slot).
pub fn postStatus(scratch: *api.Scratch, rt: *runtime.Runtime, now: u64) []const u8 {
    const res = rt.callHelper(.base_status);
    return switch (res) {
        .ok => view(scratch, rt, 200, "ok", now),
        else => view(scratch, rt, 503, res.code(), now),
    };
}

pub fn resetForTests() void {
    stage = .{};
    verify_fn = manifest.verifyAndParsePinned;
}

// ---------------------------------------------------------------------------
// Route tests. No helper socket exists here, so an install that passes every gate ends at
// "root did not answer"; the root side is tested in base_install.zig and factory check 104.
// ---------------------------------------------------------------------------

const entropy = @import("entropy.zig");
const kdf = @import("kdf.zig");
const sessions = @import("sessions.zig");

var t_scratch: api.Scratch = undefined;
var t_rt: runtime.Runtime = undefined;
var t_head: [1024]u8 = undefined;
const t_dir = "/tmp/opencode/ghm-base-api-test";
const t_stage = t_dir ++ "/stage";
const t_password = "correct horse battery staple";
const t_anchor = t_dir ++ "/anchor.pub";
const t_image_size: usize = app.min_base_bytes;
var t_image: [t_image_size]u8 = undefined;

const T = struct { rt: *runtime.Runtime, tok: [sessions.token_hex_len]u8, csrf: []const u8, pair: std.crypto.sign.Ed25519.KeyPair, id: []const u8 };

fn tWrite(name: []const u8, text: []const u8) void {
    var b: [256]u8 = undefined;
    const path = std.fmt.bufPrint(&b, "{s}/{s}", .{ t_dir, name }) catch unreachable;
    sys.writePrivateFile(path, text) catch unreachable;
}

fn tSetup(meminfo: []const u8) !?T {
    if (!entropy.initForTests()) return null;
    resetForTests();
    trust.resetExtras();
    t_last = 1_000;
    _ = std.c.mkdir("/tmp/opencode", 0o755);
    _ = std.c.mkdir(t_dir, 0o700);
    tCleanup();
    tWrite("meminfo", meminfo);
    t_scratch = .{};
    t_rt = runtime.Runtime.init(.{
        .state_dir = t_dir,
        .identity_dir = t_dir,
        .stage_dir = t_dir,
        .hostname = "goheishamon",
        .collector_dir = "/tmp/ghm-api-test-nonexistent",
        .helper_socket = t_dir ++ "/no-helper.sock",
        .base_stage_dir = t_stage,
        .base_install_report = t_dir ++ "/no-install-report",
        .base_status_report = t_dir ++ "/no-status-report",
        .meminfo_path = t_dir ++ "/meminfo",
        .base_counter_path = t_dir ++ "/base-counter",
        .base_counter_rom_path = t_dir ++ "/rom-base-counter",
        .app_floor_path = t_dir ++ "/app-floor",
        .app_floor_rom_path = t_dir ++ "/rom-app-floor",
        .update_report = t_dir ++ "/update-report",
        .update_status_path = t_dir ++ "/update-status",
        .update_counter_path = t_dir ++ "/update-counter",
    });
    t_rt.st.verifier = try kdf.create(t_password, &.{}, app.kdf_min_iters);
    const tok = t_rt.store.authenticate(0, 1_000, t_rt.st.generation) orelse return null;
    const csrf = t_rt.csrfFor(0) orelse return null;
    var seed: [32]u8 = undefined;
    @memset(&seed, 0x5b);
    const pair = try trust.testKeyPair(seed);
    const id = trust.adoptThrowawayAnchor(&pair, t_anchor, "ghm-base-api") orelse return error.TestUnexpectedResult;
    verify_fn = manifest.verifyAndParse;
    for (&t_image, 0..) |*b, i| b.* = @truncate(i *% 31 +% 7);
    return .{ .rt = &t_rt, .tok = tok, .csrf = csrf, .pair = pair, .id = id };
}

fn tCleanup() void {
    var b: [160]u8 = undefined;
    for ([_][]const u8{ "stage/manifest", "stage/manifest.sig", "stage/rootfs.bin", "meminfo", "anchor.pub", "base-counter", "state", ".state.new", "state-previous" }) |name| {
        const path = std.fmt.bufPrintZ(&b, "{s}/{s}", .{ t_dir, name }) catch continue;
        _ = std.c.unlink(path);
    }
    _ = std.c.rmdir(t_stage);
    resetForTests();
    trust.resetExtras();
}

const plenty = "MemTotal: 60000 kB\nMemFree: 1000 kB\nMemAvailable: 36000 kB\n";

var t_man: [1024]u8 = undefined;
var t_man2: [1024]u8 = undefined;

/// The base sample re-signed by the throwaway anchor, with this test's size, digest and counter.
fn tManifest(s: *const T, edits: []const [2][]const u8, out: []u8) ![]const u8 {
    var digest: [32]u8 = undefined;
    Sha256.hash(&t_image, &digest, .{});
    var hex: [64]u8 = undefined;
    _ = try ct.hexEncode(&hex, &digest);
    var a: [1024]u8 = undefined;
    var b: [1024]u8 = undefined;
    var cur: []const u8 = manifest.base_sample;
    var sb: [32]u8 = undefined;
    const size_field = try std.fmt.bufPrint(&sb, "\"size\":{d}", .{t_image_size});
    var hb: [80]u8 = undefined;
    const sha_field = try std.fmt.bufPrint(&hb, "\"sha256\":\"{s}\"", .{hex});
    var kb: [64]u8 = undefined;
    const key_field = try std.fmt.bufPrint(&kb, "\"key\":\"{s}\"", .{s.id});
    const base_edits = [_][2][]const u8{
        .{ "\"size\":5537792", size_field },
        .{ "\"sha256\":\"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\"", sha_field },
        .{ "\"key\":\"ghm-release-2026-a\"", key_field },
        // The policy's target is this build's; a native test build is not the board's.
        .{ "\"target\":\"mips-linux-musl-mips32r2-softfloat\"", "\"target\":\"" ++ app.target_id ++ "\"" },
    };
    var flip = false;
    for (&base_edits) |e| {
        const dst = if (flip) &a else &b;
        const n = std.mem.replace(u8, cur, e[0], e[1], dst);
        if (n != 1) return error.TestUnexpectedResult;
        cur = dst[0 .. cur.len - e[0].len + e[1].len];
        flip = !flip;
    }
    for (edits) |e| {
        const dst = if (flip) &a else &b;
        const n = std.mem.replace(u8, cur, e[0], e[1], dst);
        if (n != 1) return error.TestUnexpectedResult;
        cur = dst[0 .. cur.len - e[0].len + e[1].len];
        flip = !flip;
    }
    @memcpy(out[0..cur.len], cur);
    return out[0..cur.len];
}

fn tSig(s: *const T, text: []const u8, out: *[128]u8) ![]const u8 {
    const sig = try trust.signWithThrowawayKey(&s.pair, text);
    _ = try ct.hexEncode(out, &sig);
    return out;
}

/// The test clock never runs backwards: a session does not survive time travel.
var t_last: u64 = 1_000;

fn tPost(s: *const T, path: []const u8, csrf: ?[]const u8, extra_head: []const u8, body: []const u8, want_now: u64) []const u8 {
    const now = @max(want_now, t_last + 1);
    t_last = now;
    var csrf_line: [128]u8 = undefined;
    const cl = if (csrf) |c| std.fmt.bufPrint(&csrf_line, "{s}: {s}\r\n", .{ app.csrf_header_name, c }) catch unreachable else "";
    const head = std.fmt.bufPrint(
        &t_head,
        "POST {s} HTTP/1.1\r\nHost: goheishamon.local\r\nCookie: {s}={s}\r\n{s}{s}" ++
            "Content-Type: application/x-www-form-urlencoded\r\nContent-Length: {d}\r\n\r\n",
        .{ path, app.session_cookie_name, s.tok[0..], cl, extra_head, body.len },
    ) catch unreachable;
    return api.handle(&t_scratch, s.rt, head, body, now, null);
}

fn tSendManifest(s: *const T, text: []const u8, sig_hex: []const u8) []const u8 {
    var hb: [200]u8 = undefined;
    const h = std.fmt.bufPrint(&hb, "{s}: {s}\r\n", .{ app.manifest_sig_header, sig_hex }) catch unreachable;
    return tPost(s, "/api/base/manifest", s.csrf, h, text, 5_000);
}

fn tUpload(s: *const T, bytes: []const u8) ![]const u8 {
    var off: usize = 0;
    var last: []const u8 = "";
    while (off < bytes.len) {
        const n = @min(app.upload_chunk_bytes, bytes.len - off);
        var hb: [64]u8 = undefined;
        const h = try std.fmt.bufPrint(&hb, "{s}: {d}\r\n", .{ app.upload_offset_header, off });
        last = tPost(s, "/api/base/upload", s.csrf, h, bytes[off..][0..n], 6_000);
        if (!has(last, " 200 ")) return last;
        off += n;
    }
    return last;
}

fn has(rsp: []const u8, needle: []const u8) bool {
    return std.mem.indexOf(u8, rsp, needle) != null;
}

fn expectHas(rsp: []const u8, needle: []const u8) !void {
    if (!has(rsp, needle)) {
        std.debug.print("want {s}, got {s}\n", .{ needle, rsp[0..@min(rsp.len, 600)] });
        return error.TestUnexpectedResult;
    }
}

fn stagedExists(name: []const u8) bool {
    var b: [160]u8 = undefined;
    const path = std.fmt.bufPrintZ(&b, "{s}/{s}", .{ t_stage, name }) catch return false;
    return std.c.access(path, 0) == 0;
}

test "base routes need a session and the CSRF token" {
    const s = (try tSetup(plenty)) orelse return;
    defer tCleanup();
    const anon = api.handle(&t_scratch, s.rt, "GET /api/base HTTP/1.1\r\nHost: goheishamon.local\r\n\r\n", "", 1_001, null);
    try expectHas(anon, " 401 ");
    const posts = [_][]const u8{ "/api/base/manifest", "/api/base/upload", "/api/base/upload/finish", "/api/base/install", "/api/base/commit", "/api/base/discard", "/api/base/status" };
    for (posts) |path| {
        try expectHas(tPost(&s, path, null, "", "", 1_002), "csrf-check-failed");
        try expectHas(tPost(&s, path, "0" ** 64, "", "", 1_002), "csrf-check-failed");
    }
    var gb: [256]u8 = undefined;
    const get_req = try std.fmt.bufPrint(&gb, "GET /api/base HTTP/1.1\r\nHost: goheishamon.local\r\nCookie: {s}={s}\r\n\r\n", .{ app.session_cookie_name, s.tok[0..] });
    const view_rsp = api.handle(&t_scratch, s.rt, get_req, "", 2_000, null);
    try expectHas(view_rsp, " 200 ");
    try expectHas(view_rsp, "\"phase\":\"idle\"");
    // No root report yet: shown as unknown, never as a default slot state.
    try expectHas(view_rsp, "\"install\":null");
    // Not yet published since boot: null, and it says so rather than looking broken.
    try expectHas(view_rsp, "\"slots\":null,\"slots_pending\":true");
    // Anonymous last: each one takes a session slot of its own.
    for (posts) |path| {
        var hb: [256]u8 = undefined;
        const anon_post = try std.fmt.bufPrint(&hb, "POST {s} HTTP/1.1\r\nHost: goheishamon.local\r\nContent-Length: 0\r\n\r\n", .{path});
        try expectHas(api.handle(&t_scratch, s.rt, anon_post, "", 2_001, null), " 401 ");
    }
}

test "a base manifest is refused for its signature, model, component, counter and size" {
    const s = (try tSetup(plenty)) orelse return;
    defer tCleanup();
    var sb: [128]u8 = undefined;
    const good = try tManifest(&s, &.{}, &t_man);
    // Bad signature: one flipped hex digit.
    var bad_sig: [128]u8 = undefined;
    @memcpy(&bad_sig, try tSig(&s, good, &sb));
    bad_sig[0] = if (bad_sig[0] == '0') '1' else '0';
    try expectHas(tSendManifest(&s, good, &bad_sig), "signature-invalid");
    try std.testing.expect(!stagedExists("manifest"));
    // Signed by a key the release does not have: the pinned check refuses what the adopted
    // anchor would accept, which is exactly what root will do.
    verify_fn = manifest.verifyAndParsePinned;
    try expectHas(tSendManifest(&s, good, try tSig(&s, good, &sb)), " 400 ");
    verify_fn = manifest.verifyAndParse;
    // Wrong model.
    const wrong_model = try tManifest(&s, &.{.{ "\"models\":\"cz-taw1b\"", "\"models\":\"cz-taw1\"" }}, &t_man2);
    try expectHas(tSendManifest(&s, wrong_model, try tSig(&s, wrong_model, &sb)), "model-mismatch");
    // An app manifest, validly signed: not a base.
    const app_man = try tManifest(&s, &.{
        .{ "\"component\":\"base\"", "\"component\":\"app\"" },
        .{ "\"artifact\":\"goheishamon-base-cz-taw1b-rootfs.squashfs\"", "\"artifact\":\"" ++ app.release_asset_app ++ "\"" },
        .{ "\"size\":1048576", "\"size\":1000" },
    }, &t_man2);
    try expectHas(tSendManifest(&s, app_man, try tSig(&s, app_man, &sb)), "not-a-base-manifest");
    // Replayed counter: the device already holds base counter 3.
    tWrite("base-counter", "3\n");
    try expectHas(tSendManifest(&s, good, try tSig(&s, good, &sb)), "replay-rejected");
    tWrite("base-counter", "9\n");
    try expectHas(tSendManifest(&s, good, try tSig(&s, good, &sb)), "downgrade-rejected");
    tWrite("base-counter", "2\n");
    // Oversize: larger than a slot can hold.
    const big = try tManifest(&s, &.{.{ "\"size\":1048576", "\"size\":6422529" }}, &t_man2);
    try expectHas(tSendManifest(&s, big, try tSig(&s, big, &sb)), " 413 ");
    try std.testing.expect(!stagedExists("manifest"));
    try expectHas(tSendManifest(&s, good, "zz"), "bad-signature-length");
    try expectHas(tSendManifest(&s, good, "g" ** 128), "bad-signature-hex");
    // And the good one is staged: three private files, the image empty.
    try expectHas(tSendManifest(&s, good, try tSig(&s, good, &sb)), "manifest-accepted");
    try std.testing.expect(stagedExists("manifest") and stagedExists("manifest.sig") and stagedExists("rootfs.bin"));
}

test "a base manifest is refused when the device lacks the memory for it" {
    const s = (try tSetup("MemAvailable: 9000 kB\n")) orelse return;
    defer tCleanup();
    var sb: [128]u8 = undefined;
    const good = try tManifest(&s, &.{}, &t_man);
    try expectHas(tSendManifest(&s, good, try tSig(&s, good, &sb)), "not-enough-memory");
    try std.testing.expect(!stagedExists("manifest"));
}

test "the upload is hashed as it arrives and a mismatch discards it" {
    const s = (try tSetup(plenty)) orelse return;
    defer tCleanup();
    var sb: [128]u8 = undefined;
    const good = try tManifest(&s, &.{}, &t_man);
    try expectHas(tSendManifest(&s, good, try tSig(&s, good, &sb)), "manifest-accepted");
    // Out of order is refused.
    try expectHas(tPost(&s, "/api/base/upload", s.csrf, app.upload_offset_header ++ ": 7\r\n", "abc", 6_000), "stage-sequence");
    // Install before the upload finished is refused.
    try expectHas(tPost(&s, "/api/base/install", s.csrf, "", "", 6_000), "nothing-staged");
    // One wrong byte: every chunk lands, the finish refuses and nothing stays staged.
    t_image[t_image_size / 2] ^= 0xff;
    try expectHas(try tUpload(&s, &t_image), "chunk-accepted");
    // A byte beyond the signed size is refused.
    try expectHas(tPost(&s, "/api/base/upload", s.csrf, app.upload_offset_header ++ ": 1048576\r\n", "x", 6_000), "too-large");
    try expectHas(tPost(&s, "/api/base/upload/finish", s.csrf, "", "", 6_100), "digest-mismatch");
    try std.testing.expect(!stagedExists("manifest") and !stagedExists("rootfs.bin"));
    t_image[t_image_size / 2] ^= 0xff;
    // The right bytes: ready, and an install that passes the gates reaches the helper, which
    // is absent here, so the slot view is unavailable.
    try expectHas(tSendManifest(&s, good, try tSig(&s, good, &sb)), "manifest-accepted");
    try expectHas(try tUpload(&s, &t_image), "chunk-accepted");
    try expectHas(tPost(&s, "/api/base/upload/finish", s.csrf, "", "", 6_200), "ready-to-install");
    try expectHas(tPost(&s, "/api/base/install", s.csrf, "", "", 6_300), "base-status-unavailable");
    try expectHas(tPost(&s, "/api/base/discard", s.csrf, "", "", 6_400), "\"phase\":\"idle\"");
    try std.testing.expect(!stagedExists("rootfs.bin"));
}

test "an install over a legacy slot needs the owner's explicit consent" {
    const s = (try tSetup(plenty)) orelse return;
    defer tCleanup();
    var sb: [128]u8 = undefined;
    const good = try tManifest(&s, &.{}, &t_man);
    try expectHas(tSendManifest(&s, good, try tSig(&s, good, &sb)), "manifest-accepted");
    try expectHas(try tUpload(&s, &t_image), "chunk-accepted");
    try expectHas(tPost(&s, "/api/base/upload/finish", s.csrf, "", "", 6_200), "ready-to-install");
    // Root's status report, as root would leave it, says the other slot is not a v2 base. The
    // report's owner must be the configured one: here, whoever runs the test.
    s.rt.cfg.base_status_report = t_dir ++ "/status-report";
    s.rt.cfg.base_report_uid = sys.uidSelf();
    s.rt.cfg.base_report_gid = @intCast(std.os.linux.getgid());
    defer sys.remove(t_dir ++ "/status-report");
    const st = report.Status{ .booted = 1, .other = .legacy, .trial = .committed, .base_counter = 2 };
    var rb: [report.max_bytes]u8 = undefined;
    try sys.writeReportAtomic(s.rt.cfg.base_status_report, report.formatStatus(&rb, &st).?, null, 0o640);
    try expectHas(tPost(&s, "/api/base/install", s.csrf, "", "", 7_000), "legacy-slot-needs-consent");
    try expectHas(tPost(&s, "/api/base/install", s.csrf, "", "replace_legacy_slot=false", 7_001), "legacy-slot-needs-consent");
    // With consent the request reaches the helper (absent here: 503, the stage kept).
    const consented = tPost(&s, "/api/base/install", s.csrf, "", "replace_legacy_slot=true", 7_002);
    try expectHas(consented, " 503 ");
    try expectHas(consented, "\"phase\":\"ready\"");
    // A running uncommitted trial refuses before any consent question.
    const trial = report.Status{ .booted = 2, .other = .v2, .trial = .uncommitted, .armed = true, .deadline_s = 100, .window_s = 1800, .revert_ok = true, .base_counter = 3 };
    try sys.writeReportAtomic(s.rt.cfg.base_status_report, report.formatStatus(&rb, &trial).?, null, 0o640);
    const r = tPost(&s, "/api/base/install", s.csrf, "", "", 40_000);
    try expectHas(r, "trial-not-committed");
    // The countdown is the gate's deadline less the uptime: 100 s - 40 s.
    try expectHas(r, "\"trial_remaining_s\":60");
    try expectHas(r, "\"slots_pending\":false");
}

test "slots_pending says whether asking root again can bring the slot view" {
    const s = (try tSetup(plenty)) orelse return;
    defer tCleanup();
    s.rt.cfg.base_status_report = t_dir ++ "/status-report";
    s.rt.cfg.base_report_uid = sys.uidSelf();
    s.rt.cfg.base_report_gid = @intCast(std.os.linux.getgid());
    defer sys.remove(t_dir ++ "/status-report");
    var gb: [256]u8 = undefined;
    const get_req = try std.fmt.bufPrint(&gb, "GET /api/base HTTP/1.1\r\nHost: goheishamon.local\r\nCookie: {s}={s}\r\n\r\n", .{ app.session_cookie_name, s.tok[0..] });
    const pending = "\"slots\":null,\"slots_pending\":true";
    const broken = "\"slots\":null,\"slots_pending\":false";
    // Absent: root has not been asked yet this boot.
    try expectHas(api.handle(&t_scratch, s.rt, get_req, "", 2_000, null), pending);
    // Root answered but its slot script did not (failed or timed out): the report has the
    // gate's countdown and the counter but no booted slot, so the view is incomplete, and
    // asking again can complete it. Never a slot view with "booted":null.
    const unanswered = report.Status{ .armed = true, .deadline_s = 100, .window_s = 1800, .revert_ok = true, .base_counter = 2 };
    var rb: [report.max_bytes]u8 = undefined;
    try sys.writeReportAtomic(s.rt.cfg.base_status_report, report.formatStatus(&rb, &unanswered).?, null, 0o640);
    const half = api.handle(&t_scratch, s.rt, get_req, "", 2_001, null);
    try expectHas(half, pending);
    try std.testing.expect(std.mem.indexOf(u8, half, "\"booted\"") == null);
    // Malformed (outside the vocabulary): the report is broken, not on its way.
    try sys.writeReportAtomic(s.rt.cfg.base_status_report, "booted=1\nother=bogus\n", null, 0o640);
    try expectHas(api.handle(&t_scratch, s.rt, get_req, "", 2_002, null), broken);
    // Too large to be root's report: unreadable, also not pending.
    try sys.writeReportAtomic(s.rt.cfg.base_status_report, "x" ** report.max_bytes, null, 0o640);
    try expectHas(api.handle(&t_scratch, s.rt, get_req, "", 2_003, null), broken);
    // Present and good: the view, and nothing pending.
    const st = report.Status{ .booted = 1, .other = .v2, .trial = .committed, .base_counter = 2 };
    try sys.writeReportAtomic(s.rt.cfg.base_status_report, report.formatStatus(&rb, &st).?, null, 0o640);
    const ok = api.handle(&t_scratch, s.rt, get_req, "", 2_004, null);
    try expectHas(ok, "\"slots\":{\"booted\":1");
    try expectHas(ok, "\"slots_pending\":false");
    // Not root's (here: the wrong owner configured): unreadable, not pending.
    s.rt.cfg.base_report_uid = sys.uidSelf() +% 1;
    try expectHas(api.handle(&t_scratch, s.rt, get_req, "", 2_005, null), broken);
}

test "an incomplete report gives the trial countdown and nothing else of the slots" {
    const s = (try tSetup(plenty)) orelse return;
    defer tCleanup();
    s.rt.cfg.base_status_report = t_dir ++ "/status-report";
    s.rt.cfg.base_report_uid = sys.uidSelf();
    s.rt.cfg.base_report_gid = @intCast(std.os.linux.getgid());
    defer sys.remove(t_dir ++ "/status-report");
    var gb: [256]u8 = undefined;
    const get_req = try std.fmt.bufPrint(&gb, "GET /api/base HTTP/1.1\r\nHost: goheishamon.local\r\nCookie: {s}={s}\r\n\r\n", .{ app.session_cookie_name, s.tok[0..] });
    const pending = "\"slots\":null,\"slots_pending\":true";
    var rb: [report.max_bytes]u8 = undefined;

    const armed = report.Status{ .armed = true, .deadline_s = 100, .window_s = 1800, .revert_ok = true, .base_counter = 2 };
    try sys.writeReportAtomic(s.rt.cfg.base_status_report, report.formatStatus(&rb, &armed).?, null, 0o640);
    // Uptime 40 s, deadline 100 s.
    var first: [2048]u8 = undefined;
    const got = api.handle(&t_scratch, s.rt, get_req, "", 40_000, null);
    @memcpy(first[0..got.len], got);
    const half = first[0..got.len];
    try expectHas(half, pending ++ ",\"trial_remaining_s\":60,");
    // Nothing that names a slot, a trial state or offers the commit.
    for ([_][]const u8{ "\"booted\"", "\"trial\":", "\"armed\"", "\"revert_ready\"", "\"other\"", "\"base_counter\"" }) |key|
        try std.testing.expect(std.mem.indexOf(u8, half, key) == null);
    // Asking root again (no helper here: 503) answers with the same view as GET.
    const asked = tPost(&s, "/api/base/status", s.csrf, "", "", 40_000);
    try expectHas(asked, " 503 ");
    const from = "\"stage\":";
    try std.testing.expectEqualStrings(half[std.mem.indexOf(u8, half, from).?..], asked[std.mem.indexOf(u8, asked, from).?..]);

    // Expired, at the deadline and after it: no countdown, not even 0:00.
    for ([_]u64{ 100_000, 150_000 }) |now| {
        const late = api.handle(&t_scratch, s.rt, get_req, "", now, null);
        try expectHas(late, pending);
        try std.testing.expect(std.mem.indexOf(u8, late, "trial_remaining_s") == null);
    }

    // No trial: a disarmed gate, whatever its deadline field says.
    const idle = report.Status{ .deadline_s = 500, .base_counter = 2 };
    try sys.writeReportAtomic(s.rt.cfg.base_status_report, report.formatStatus(&rb, &idle).?, null, 0o640);
    const quiet = api.handle(&t_scratch, s.rt, get_req, "", 160_000, null);
    try expectHas(quiet, pending);
    try std.testing.expect(std.mem.indexOf(u8, quiet, "trial_remaining_s") == null);

    // A malformed deadline makes the whole report unreadable, as for a complete one.
    try sys.writeReportAtomic(s.rt.cfg.base_status_report, "booted=0\nother=unknown\ntrial=unknown\narmed=1\ndeadline=-1\nwindow=1800\nrevert=1\nbase_counter=2\n", null, 0o640);
    const bad = api.handle(&t_scratch, s.rt, get_req, "", 161_000, null);
    try expectHas(bad, "\"slots\":null,\"slots_pending\":false");
    try std.testing.expect(std.mem.indexOf(u8, bad, "trial_remaining_s") == null);

    // Not root's (here: the wrong owner configured): no countdown from it either.
    var later = armed;
    later.deadline_s = 200;
    try sys.writeReportAtomic(s.rt.cfg.base_status_report, report.formatStatus(&rb, &later).?, null, 0o640);
    s.rt.cfg.base_report_uid = sys.uidSelf() +% 1;
    const foreign = api.handle(&t_scratch, s.rt, get_req, "", 162_000, null);
    try std.testing.expect(std.mem.indexOf(u8, foreign, "trial_remaining_s") == null);
    s.rt.cfg.base_report_uid = sys.uidSelf();

    // A complete report is served as before, expired deadline included (0).
    var full = later;
    full.booted = 2;
    full.other = .v2;
    full.trial = .uncommitted;
    try sys.writeReportAtomic(s.rt.cfg.base_status_report, report.formatStatus(&rb, &full).?, null, 0o640);
    const view_full = "\"slots\":{\"booted\":2,\"other\":\"v2\",\"trial\":\"uncommitted\",\"armed\":true,\"trial_remaining_s\":";
    const view_tail = ",\"trial_window_s\":1800,\"revert_ready\":true,\"base_counter\":2},\"slots_pending\":false,\"upload_chunk_bytes\":";
    try expectHas(api.handle(&t_scratch, s.rt, get_req, "", 170_000, null), view_full ++ "30" ++ view_tail);
    try expectHas(api.handle(&t_scratch, s.rt, get_req, "", 201_000, null), view_full ++ "0" ++ view_tail);
}
