//! Recovery-mode inputs: what the hardware and the root scripts tell us.
//!
//! Two files, both on the tmpfs under `/tmp`, both written by root and read here:
//!
//!   /tmp/gh-recovery-witness  — left by the button handler when the WPS key has
//!     been held for 5 s. Its existence proves physical presence *for this boot*:
//!     tmpfs is gone after a reboot, so a witness can never be replayed across
//!     one, and nothing in the manager can create it.
//!
//!   /tmp/gh-recovery-ap.state — the access point's own account of what it is
//!     doing (which SSID, how long left, why it stopped).
//!
//! Both are parsed against a strict allowlist, and a file that fails to parse is
//! reported as absent rather than partially believed: these two inputs are the
//! only untrusted-but-privileged data the manager reads, and the recovery banner
//! plus the physical-re-enrolment gate are the only things they drive.
//!
//! The manager never starts the radio. It reads the state the gesture produced,
//! and it can stop it (ap-stop is always a safe direction).

const std = @import("std");
const app = @import("app.zig");
const ct = @import("ct.zig");
const sys = @import("sys.zig");
const config = @import("config.zig");

pub const Error = error{ Corrupt, TooLarge, Io };

pub const ApPhase = enum {
    idle,
    starting,
    up,
    stopping,
    failed,

    pub fn name(self: ApPhase) []const u8 {
        return switch (self) {
            .idle => "idle",
            .starting => "starting",
            .up => "up",
            .stopping => "stopping",
            .failed => "failed",
        };
    }

    pub fn active(self: ApPhase) bool {
        return self == .starting or self == .up;
    }
};

pub const ApReason = enum {
    none,
    gesture,
    /// The gesture never happened (or happened on an earlier boot): the script's own
    /// witness check refused, before it touched a radio.
    no_witness,
    timeout,
    confirmed,
    operator_stopped,
    hostapd_missing,
    radio_busy,
    config_failed,
    already_running,

    pub fn name(self: ApReason) []const u8 {
        return switch (self) {
            .none => "none",
            .gesture => "gesture",
            .no_witness => "no-witness",
            .timeout => "timeout",
            .confirmed => "confirmed",
            .operator_stopped => "operator-stopped",
            .hostapd_missing => "hostapd-missing",
            .radio_busy => "radio-busy",
            .config_failed => "config-failed",
            .already_running => "already-running",
        };
    }
};

fn apPhaseOf(v: []const u8) ?ApPhase {
    for (std.enums.values(ApPhase)) |p| {
        if (std.mem.eql(u8, p.name(), v)) return p;
    }
    return null;
}

fn apReasonOf(v: []const u8) ?ApReason {
    for (std.enums.values(ApReason)) |r| {
        if (std.mem.eql(u8, r.name(), v)) return r;
    }
    return null;
}

pub const ApState = struct {
    schema: u32 = app.ap_state_schema,
    phase: ApPhase = .idle,
    reason: ApReason = .none,
    ssid: [64]u8 = [_]u8{0} ** 64,
    ssid_len: usize = 0,
    iface: [16]u8 = [_]u8{0} ** 16,
    iface_len: usize = 0,
    started_ms: u64 = 0,
    expires_ms: u64 = 0,
    clients: u8 = 0,
    sequence: u64 = 0,

    pub fn ssidText(self: *const ApState) []const u8 {
        return self.ssid[0..self.ssid_len];
    }

    pub fn ifaceText(self: *const ApState) []const u8 {
        if (self.iface_len == 0) return "unknown";
        return self.iface[0..self.iface_len];
    }

    /// Seconds the operator has left, from the script's own deadline. Clamped: a
    /// stale file (the script died) must show zero, never a countdown that lies.
    pub fn remainingMs(self: *const ApState, now: u64) u64 {
        if (self.phase != .up and self.phase != .starting) return 0;
        if (self.expires_ms <= self.started_ms) return 0;
        if (now >= self.expires_ms) return 0;
        return self.expires_ms - now;
    }
};

/// The SSID is derived from the device hostname by the script; anything that is
/// not "<prefix><label>" is refused, so no text from that file can reach a
/// browser response.
fn acceptSsid(dst: []u8, at: *usize, v: []const u8) bool {
    if (v.len <= app.recovery_ssid_prefix.len or v.len > dst.len) return false;
    if (!std.mem.startsWith(u8, v, app.recovery_ssid_prefix)) return false;
    const label = v[app.recovery_ssid_prefix.len..];
    for (label) |ch| {
        const ok = (ch >= 'a' and ch <= 'z') or (ch >= 'A' and ch <= 'Z') or
            (ch >= '0' and ch <= '9') or ch == '-' or ch == '.';
        if (!ok) return false;
    }
    @memcpy(dst[0..v.len], v);
    at.* = v.len;
    return true;
}

fn acceptIface(dst: []u8, at: *usize, v: []const u8) bool {
    if (v.len == 0 or v.len > dst.len) return false;
    if (!std.mem.startsWith(u8, v, "wl")) return false; // wlan0 / wlan1 only
    for (v) |ch| {
        if (!(std.ascii.isAlphanumeric(ch))) return false;
    }
    @memcpy(dst[0..v.len], v);
    at.* = v.len;
    return true;
}

pub fn parseApState(store: []u8, text: []const u8) ?ApState {
    if (text.len > store.len or text.len > app.max_ap_state_bytes) return null;
    const owned = sys.own(store, text);
    var s = ApState{};
    var lines = std.mem.splitScalar(u8, owned, '\n');
    var header = false;
    var have_phase = false;
    while (lines.next()) |raw| {
        const line = std.mem.trim(u8, raw, "\r ");
        if (line.len == 0 or line[0] == '#') continue;
        if (!header) {
            if (!std.mem.startsWith(u8, line, "ghm-ap v=")) return null;
            const v = ct.parseU64Strict(line["ghm-ap v=".len..], 255) orelse return null;
            if (v != app.ap_state_schema) return null;
            s.schema = @intCast(v);
            header = true;
            continue;
        }
        const eq = std.mem.indexOfScalar(u8, line, '=') orelse return null;
        const key = line[0..eq];
        const val = line[eq + 1 ..];
        if (std.mem.eql(u8, key, "state")) {
            s.phase = apPhaseOf(val) orelse return null;
            have_phase = true;
        } else if (std.mem.eql(u8, key, "reason")) {
            s.reason = apReasonOf(val) orelse return null;
        } else if (std.mem.eql(u8, key, "ssid")) {
            if (std.mem.eql(u8, val, "none")) continue;
            if (!acceptSsid(&s.ssid, &s.ssid_len, val)) return null;
        } else if (std.mem.eql(u8, key, "iface")) {
            if (std.mem.eql(u8, val, "none")) continue;
            if (!acceptIface(&s.iface, &s.iface_len, val)) return null;
        } else if (std.mem.eql(u8, key, "started_ms") or std.mem.eql(u8, key, "expires_ms") or
            std.mem.eql(u8, key, "sequence"))
        {
            const n = ct.parseU64Strict(val, std.math.maxInt(u64)) orelse return null;
            if (std.mem.eql(u8, key, "started_ms")) s.started_ms = n;
            if (std.mem.eql(u8, key, "expires_ms")) s.expires_ms = n;
            if (std.mem.eql(u8, key, "sequence")) s.sequence = n;
        } else if (std.mem.eql(u8, key, "clients")) {
            s.clients = @intCast(ct.parseU64Strict(val, 32) orelse return null);
        } else return null;
    }
    if (!header or !have_phase) return null;
    // An "up" state that names no SSID or no interface is not a state, it is a
    // bug in the script: report it as no state at all.
    if (s.phase == .up and (s.ssid_len == 0 or s.iface_len == 0)) return null;
    return s;
}

pub const Witness = struct {
    gesture: []const u8 = "",
    boot: [app.max_boot_id_bytes]u8 = [_]u8{0} ** app.max_boot_id_bytes,
    boot_len: usize = 0,
    uptime_ms: u64 = 0,
    sequence: u64 = 0,

    pub fn bootText(self: *const Witness) []const u8 {
        return self.boot[0..self.boot_len];
    }
};

const gestures = [_][]const u8{ "wps-5s", "usb-present" };

pub fn parseWitness(store: []u8, text: []const u8) ?Witness {
    if (text.len > store.len or text.len > app.max_ap_state_bytes) return null;
    const owned = sys.own(store, text);
    var w = Witness{};
    var lines = std.mem.splitScalar(u8, owned, '\n');
    var header = false;
    var have_gesture = false;
    var have_boot = false;
    while (lines.next()) |raw| {
        const line = std.mem.trim(u8, raw, "\r ");
        if (line.len == 0 or line[0] == '#') continue;
        if (!header) {
            if (!std.mem.startsWith(u8, line, "ghm-witness v=1")) return null;
            header = true;
            continue;
        }
        const eq = std.mem.indexOfScalar(u8, line, '=') orelse return null;
        const key = line[0..eq];
        const val = line[eq + 1 ..];
        if (std.mem.eql(u8, key, "gesture")) {
            var known = false;
            for (gestures) |g| {
                if (std.mem.eql(u8, g, val)) known = true;
            }
            if (!known) return null;
            w.gesture = val;
            have_gesture = true;
        } else if (std.mem.eql(u8, key, "boot")) {
            if (val.len == 0 or val.len > w.boot.len) return null;
            for (val) |ch| {
                if (!safeBootChar(ch)) return null;
            }
            @memcpy(w.boot[0..val.len], val);
            w.boot_len = val.len;
            have_boot = true;
        } else if (std.mem.eql(u8, key, "uptime_ms")) {
            w.uptime_ms = ct.parseU64Strict(val, std.math.maxInt(u64)) orelse return null;
        } else if (std.mem.eql(u8, key, "sequence")) {
            w.sequence = ct.parseU64Strict(val, std.math.maxInt(u64)) orelse return null;
        } else return null;
    }
    if (!header or !have_gesture or !have_boot) return null;
    return w;
}

fn safeBootChar(ch: u8) bool {
    return (ch >= 'a' and ch <= 'f') or (ch >= '0' and ch <= '9') or ch == '-' or
        (ch >= 'A' and ch <= 'F');
}

/// This boot's identifier. The recovery paths trust it to mean "same boot": it
/// changes on every reboot and cannot be chosen by a client.
pub fn readBootId(dst: []u8) ?[]const u8 {
    var buf: [128]u8 = undefined;
    const raw = sys.readSmallFile(app.boot_id_path, &buf) catch return null;
    const t = std.mem.trim(u8, raw, " \r\n");
    if (t.len == 0 or t.len > dst.len) return null;
    for (t) |ch| {
        if (!safeBootChar(ch)) return null;
    }
    @memcpy(dst[0..t.len], t);
    return dst[0..t.len];
}

pub const Scratch = struct {
    ap: [app.max_ap_state_bytes]u8 = [_]u8{0} ** app.max_ap_state_bytes,
    witness: [app.max_ap_state_bytes]u8 = [_]u8{0} ** app.max_ap_state_bytes,
    probe: [app.max_ap_state_bytes]u8 = [_]u8{0} ** app.max_ap_state_bytes,
    boot: [app.max_boot_id_bytes]u8 = [_]u8{0} ** app.max_boot_id_bytes,
    fp: [16]u8 = [_]u8{0} ** 16,
    cfg: config.Scratch = .{},
};

/// The recovery banner and the physical-gate answer for the API.
pub const View = struct {
    /// The AP is up (or coming up) right now.
    ap_active: bool = false,
    ap_state: []const u8 = "absent",
    ap_reason: []const u8 = "none",
    ssid: []const u8 = "",
    iface: []const u8 = "",
    remaining_ms: u64 = 0,
    /// A valid witness for this boot exists, i.e. someone pressed the key.
    witnessed: bool = false,
    gesture: []const u8 = "",
    boot_matches: bool = false,
    credential_present: bool = false,
    fingerprint: []const u8 = "",
};

pub fn view(state_dir: []const u8, sc: *Scratch, now: u64) View {
    var v = View{};
    const boot = readBootId(&sc.boot) orelse "";
    if (sys.readSmallFile(app.ap_state_path, &sc.ap)) |text| {
        if (parseApState(&sc.ap, text)) |st| {
            v.ap_active = st.phase.active();
            v.ap_state = st.phase.name();
            v.ap_reason = st.reason.name();
            v.ssid = st.ssidText();
            v.iface = st.ifaceText();
            v.remaining_ms = st.remainingMs(now);
        }
    } else |_| {}

    if (sys.readSmallFile(app.witness_path, &sc.witness)) |text| {
        if (parseWitness(&sc.witness, text)) |w| {
            v.gesture = w.gesture;
            v.boot_matches = boot.len > 0 and w.boot_len > 0 and
                std.mem.eql(u8, w.bootText(), boot);
            // The witness also has to be recent enough to mean "just now":
            // /proc/uptime and CLOCK_MONOTONIC agree on this board (no suspend),
            // and the tmpfs lifetime is the part that cannot be forged.
            if (v.boot_matches) {
                const age = witnessAge(now, w.uptime_ms) orelse app.ap_window_ms + 1;
                v.witnessed = age <= app.ap_window_ms;
            }
        }
    } else |_| {}

    if (config.credentialFingerprint(state_dir, &sc.cfg, &sc.fp)) |fp| {
        v.credential_present = true;
        v.fingerprint = fp;
    }
    return v;
}

/// How old the witness is, or null when it claims to be from the future. A
/// timestamp ahead of our own clock means the writer and the reader disagree about
/// monotonic time, which on this board can only mean the box rebooted between the
/// two reads or one of them is lying: refuse rather than guess.
pub fn witnessAge(now: u64, uptime_ms: u64) ?u64 {
    if (uptime_ms > now) return null;
    return now - uptime_ms;
}

/// Is `path` a witness for this boot that names the gesture `want` and is recent?
///
/// The answer is never "probably": missing, unreadable, foreign-boot, wrong-gesture
/// or stale all mean no. The path is a parameter because the console commands run in
/// a different process from the server, and the button handler names the file it
/// wrote; the server always uses the documented one.
pub fn witnessOk(path: []const u8, now: u64, want: []const u8) bool {
    var store: [app.max_ap_state_bytes]u8 = undefined;
    const text = sys.readSmallFile(path, &store) catch return false;
    const w = parseWitness(&store, text) orelse return false;
    if (!std.mem.eql(u8, w.gesture, want)) return false;
    var boot: [app.max_boot_id_bytes]u8 = undefined;
    const b = readBootId(&boot) orelse return false;
    if (w.boot_len == 0 or !std.mem.eql(u8, w.bootText(), b)) return false;
    const age = witnessAge(now, w.uptime_ms) orelse return false;
    return age <= app.ap_window_ms;
}

/// Is a physically gated operation permitted right now?
///
/// Either physical gesture counts, and both are written by root during this boot:
/// the WPS key held for five seconds (`wps-5s`: a v2 build's button watcher refuses that
/// gesture and never writes it), or the vendor USB path recording that a bundle was in
/// the slot (`usb-present`, written by usb_recovery.sh after Reset+WPS >= 10 s). They mean the same thing to the gate — a person was standing at
/// this device — and neither can be produced by anything on the network.
pub fn physicalWitnessOk(path: []const u8, now: u64) bool {
    return witnessOk(path, now, "wps-5s") or witnessOk(path, now, "usb-present");
}

/// A deployed witness must be the fixed root-published file, read without following
/// a symlink, regular, single-link, root:root 0644. Boot/age/gesture alone are not
/// provenance: a manager-writable name in /tmp could otherwise assert presence.
fn witnessRootProvenance(path: []const u8) bool {
    const fd = sys.openReadNoFollow(path) catch return false;
    defer sys.closeFd(fd);
    return sys.rootReportOk(fd, 0, 0, 0o644);
}

/// Physical authorization for an import against `state_dir`. On a deployed tree the
/// witness path is fixed and must pass root provenance; scratch fixtures keep the
/// parameterized path so the suites can exercise the gate without root.
pub fn physicalWitnessFor(path: []const u8, now: u64, state_dir: []const u8) bool {
    if (deployedState(state_dir)) {
        if (!std.mem.eql(u8, path, app.witness_path)) return false;
        if (!witnessRootProvenance(path)) return false;
    }
    return physicalWitnessOk(path, now);
}

/// The export directory a deployed import may write a handout to: only the verified
/// USB mount. Anything else is not physical media the operator is holding.
pub fn exportDirFor(dir: []const u8, state_dir: []const u8) []const u8 {
    if (dir.len == 0) return "";
    if (deployedState(state_dir) and !std.mem.eql(u8, dir, app.usb_mount_path)) return "";
    return dir;
}

/// `want` names the gesture it needs. Same rules as witnessOk, reading the file the
/// button handler is documented to write.
pub fn physicalOk(state_dir: []const u8, sc: *Scratch, now: u64, want: []const u8) bool {
    _ = state_dir;
    const text = sys.readSmallFile(app.witness_path, &sc.witness) catch return false;
    const w = parseWitness(&sc.witness, text) orelse return false;
    if (!std.mem.eql(u8, w.gesture, want)) return false;
    const boot = readBootId(&sc.boot) orelse return false;
    if (w.boot_len == 0 or !std.mem.eql(u8, w.bootText(), boot)) return false;
    const age = witnessAge(now, w.uptime_ms) orelse return false;
    return age <= app.ap_window_ms;
}

/// True when `state_dir` is the production state directory or an alias of it
/// (a symlink whose target resolves to the production path).
///
/// Production is the fixed path compiled into the image (`/etc/gh/manager`).
/// Tests and scratch suites use different directories that may be owned by the
/// same uid (423), so uid alone cannot classify: the path itself is what
/// distinguishes a live device tree from a fixture.
///
/// A symlink to the production path is still production — an alias does not
/// opt out of the fail-closed invariants the live tree requires. A path that
/// cannot be resolved (too long, not a symlink, unreadable) is treated as
/// non-production: the caller fails closed rather than guessing.
pub fn deployedState(state_dir: []const u8) bool {
    if (statePathEq(state_dir, app.default_state_dir)) return true;
    // One level of symlink resolution: a link pointing at the production path
    // is the same tree, not a different one. Anything that is not a symlink
    // (a plain directory at a different path) is not production.
    var buf: [512]u8 = undefined;
    const pz = sys.pathZ(state_dir);
    if (!pz.ok) return false;
    const target = sys.readlinkInto(pz.constPtr(), &buf) orelse return false;
    return statePathEq(target, app.default_state_dir);
}

/// Path equality that tolerates a single trailing slash, so `/etc/gh/manager`
/// and `/etc/gh/manager/` compare equal. The production path itself has no
/// trailing slash; the tolerance is for the operator or script that passes one.
fn statePathEq(a: []const u8, b: []const u8) bool {
    return std.mem.eql(u8, stripOneTrailingSlash(a), stripOneTrailingSlash(b));
}

fn stripOneTrailingSlash(p: []const u8) []const u8 {
    if (p.len > 1 and p[p.len - 1] == '/') return p[0 .. p.len - 1];
    return p;
}

/// Stop the access point through the privileged helper. Stopping is always
/// allowed: it is the safe direction, and the operator may want the radio off
/// without waiting for the script's own timeout.
pub fn stop(actor: config.Actor) helperStop {
    return .{ .ok = actor.run(.ap_stop) == .ok };
}

pub const helperStop = struct { ok: bool };

// ---------------------------------------------------------------------------
// tests
// ---------------------------------------------------------------------------

test "ap state parses only the shapes the script writes" {
    var store: [1024]u8 = undefined;
    const up =
        \\ghm-ap v=1
        \\state=up
        \\reason=gesture
        \\ssid=GHM-RECOVERY-gh-01
        \\iface=wlan1
        \\started_ms=100000
        \\expires_ms=700000
        \\clients=1
        \\sequence=4
        \\
    ;
    const s = parseApState(&store, up).?;
    try std.testing.expect(s.phase == .up);
    try std.testing.expectEqualStrings("GHM-RECOVERY-gh-01", s.ssidText());
    try std.testing.expectEqualStrings("wlan1", s.ifaceText());
    try std.testing.expectEqual(@as(u64, 600_000), s.remainingMs(100_000));
    try std.testing.expectEqual(@as(u64, 0), s.remainingMs(800_000));

    var s2: [1024]u8 = undefined;
    const idle = "ghm-ap v=1\nstate=idle\nreason=timeout\nssid=none\niface=none\nstarted_ms=5\nexpires_ms=5\nsequence=9\n";
    const i = parseApState(&s2, idle).?;
    try std.testing.expect(i.phase == .idle);
    try std.testing.expectEqualStrings("timeout", i.reason.name());
    try std.testing.expectEqual(@as(u64, 0), i.remainingMs(10));
    try std.testing.expectEqualStrings("unknown", i.ifaceText());
}

test "ap state refuses anything else" {
    var store: [1024]u8 = undefined;
    // Unknown phase or reason.
    try std.testing.expectEqual(@as(?ApState, null), parseApState(&store, "ghm-ap v=1\nstate=evil\n"));
    try std.testing.expectEqual(@as(?ApState, null), parseApState(&store, "ghm-ap v=1\nstate=up\nreason=bogus\n"));
    // A future version is not downgraded and interpreted.
    try std.testing.expectEqual(@as(?ApState, null), parseApState(&store, "ghm-ap v=2\nstate=idle\n"));
    // An SSID that is not ours, including one carrying markup or a control byte.
    try std.testing.expectEqual(@as(?ApState, null), parseApState(&store, "ghm-ap v=1\nstate=up\nssid=Other\niface=wlan1\nstarted_ms=1\nexpires_ms=2\n"));
    try std.testing.expectEqual(@as(?ApState, null), parseApState(&store, "ghm-ap v=1\nstate=up\nssid=GHM-RECOVERY-<script>\niface=wlan1\nstarted_ms=1\nexpires_ms=2\n"));
    try std.testing.expectEqual(@as(?ApState, null), parseApState(&store, "ghm-ap v=1\nstate=up\nssid=GHM-RECOVERY-a b\niface=wlan1\nstarted_ms=1\nexpires_ms=2\n"));
    // An interface the script would never name.
    try std.testing.expectEqual(@as(?ApState, null), parseApState(&store, "ghm-ap v=1\nstate=up\nssid=GHM-RECOVERY-x\niface=br-lan\nstarted_ms=1\nexpires_ms=2\n"));
    // Up without a path to reach it on.
    try std.testing.expectEqual(@as(?ApState, null), parseApState(&store, "ghm-ap v=1\nstate=up\nstarted_ms=1\nexpires_ms=2\n"));
    // Unknown keys and missing headers.
    try std.testing.expectEqual(@as(?ApState, null), parseApState(&store, "ghm-ap v=1\nstate=idle\ncolor=red\n"));
    try std.testing.expectEqual(@as(?ApState, null), parseApState(&store, "state=idle\n"));
    // A number that does not fit.
    try std.testing.expectEqual(@as(?ApState, null), parseApState(&store, "ghm-ap v=1\nstate=idle\nclients=999\n"));
}

test "the witness must name a known gesture and this boot" {
    var store: [512]u8 = undefined;
    const w = parseWitness(&store, "ghm-witness v=1\ngesture=wps-5s\nboot=11111111-2222-3333-4444-555555555555\nuptime_ms=5000\nsequence=2\n").?;
    try std.testing.expectEqualStrings("wps-5s", w.gesture);
    try std.testing.expectEqual(@as(u64, 5000), w.uptime_ms);
    try std.testing.expectEqualStrings("11111111-2222-3333-4444-555555555555", w.bootText());

    var s2: [512]u8 = undefined;
    // An invented gesture, a missing boot id, markup in the id: all no witness.
    try std.testing.expectEqual(@as(?Witness, null), parseWitness(&s2, "ghm-witness v=1\ngesture=root-shell\nboot=aaaa\n"));
    try std.testing.expectEqual(@as(?Witness, null), parseWitness(&s2, "ghm-witness v=1\ngesture=wps-5s\n"));
    try std.testing.expectEqual(@as(?Witness, null), parseWitness(&s2, "ghm-witness v=1\ngesture=wps-5s\nboot=zzzz\n"));
    try std.testing.expectEqual(@as(?Witness, null), parseWitness(&s2, "ghm-witness v=1\ngesture=wps-5s\nboot=\nuptime_ms=1\n"));
    try std.testing.expectEqual(@as(?Witness, null), parseWitness(&s2, "ghm-witness v=1\ngesture=wps-5s\nboot=aaaa\nextra=1\n"));
}

test "a stale or foreign-boot witness does not open a physical gate" {
    const now = app.ap_window_ms * 4;
    const fresh = now - (app.ap_window_ms / 2);
    const stale = now - (app.ap_window_ms * 2);
    try std.testing.expectEqual(@as(?u64, app.ap_window_ms / 2), witnessAge(now, fresh));
    try std.testing.expectEqual(@as(?u64, app.ap_window_ms * 2), witnessAge(now, stale));
    // Exactly at the limit is still inside it, and one further is outside: this is
    // the boundary a stale witness would slip through.
    const edge = witnessAge(now, now - app.ap_window_ms).?;
    try std.testing.expectEqual(@as(u64, app.ap_window_ms), edge);
    try std.testing.expect(witnessAge(now, now - app.ap_window_ms - 1).? > app.ap_window_ms);
    // A witness that claims the future is refused, never treated as fresh.
    try std.testing.expectEqual(@as(?u64, null), witnessAge(now, now + 1));
    try std.testing.expectEqual(@as(?u64, 0), witnessAge(now, now));
}

test "the recovery ssid prefix is what the docs promise" {
    try std.testing.expectEqualStrings("GHM-RECOVERY-", app.recovery_ssid_prefix);
    var store: [256]u8 = undefined;
    const s = parseApState(&store, "ghm-ap v=1\nstate=up\nssid=GHM-RECOVERY-goheishamon\niface=wlan1\nstarted_ms=1\nexpires_ms=600000\n").?;
    try std.testing.expectEqualStrings("GHM-RECOVERY-goheishamon", s.ssidText());
}

test "deployedState recognises the production path and its textual variants" {
    // The exact production path is always recognised.
    try std.testing.expect(deployedState(app.default_state_dir));
    try std.testing.expect(deployedState("/etc/gh/manager"));
    // A trailing slash is the same path.
    try std.testing.expect(deployedState("/etc/gh/manager/"));
    // The production identity directory is not the state directory.
    try std.testing.expect(!deployedState(app.default_identity_dir));
    try std.testing.expect(!deployedState("/etc/gh/identity"));
}

test "deployedState refuses scratch and test paths" {
    // Scratch directories used by the test suites are not production, even
    // though they may be owned by uid 423 (the manager service account).
    try std.testing.expect(!deployedState("/tmp/opencode/ghm-test-state"));
    try std.testing.expect(!deployedState("/tmp/ghm-scratch"));
    try std.testing.expect(!deployedState(""));
    // A path that merely contains the production name as a substring is not
    // the production path.
    try std.testing.expect(!deployedState("/tmp/etc/gh/manager"));
    try std.testing.expect(!deployedState("/etc/gh/manager-backup"));
}

test "statePathEq tolerates a trailing slash and nothing else" {
    try std.testing.expect(statePathEq("/etc/gh/manager", "/etc/gh/manager"));
    try std.testing.expect(statePathEq("/etc/gh/manager/", "/etc/gh/manager"));
    try std.testing.expect(statePathEq("/etc/gh/manager", "/etc/gh/manager/"));
    try std.testing.expect(!statePathEq("/etc/gh/manager", "/etc/gh/identity"));
    try std.testing.expect(!statePathEq("/etc/gh/manager", "/etc/gh/manage"));
    // Root alone is preserved, not trimmed to empty.
    try std.testing.expect(statePathEq("/", "/"));
    try std.testing.expect(!statePathEq("/", ""));
}
