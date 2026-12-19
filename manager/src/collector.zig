//! The collector, as the manager may see it: its health record and its settings view.
//!
//! Both files are written by the collector (uid 422) into a directory the collector's
//! init script makes `goheishamon:ghmmanager` 02750 (factory/overlay/etc/init.d/goheishamon).
//! The setgid bit gives every file the manager's group and the collector makes them 0640, so
//! the manager can read them and nobody else on the box can. Nothing flows the other way:
//! the manager never writes there, and root never reads there.
//!
//! What the manager trusts, and why:
//!   - a file is read only if it is a regular file, opened without following a link and
//!     without blocking, owned by the collector uid and the manager gid, mode exactly 0640,
//!     with one link. A FIFO, a symlink or a hard link to something else is refused.
//!   - the record names its writer (pid, start time, boot). The manager checks those against
//!     /proc itself, so a record left behind by a collector that died says "stale", and one
//!     from a previous boot says nothing at all.
//!   - nothing from the files reaches the reply as free text except option values the
//!     manager's own allowlist calls safe, and the configuration path. Broker state and
//!     operating mode are mapped to the manager's own tokens; numbers are numbers.
//!   - a setting not on the allowlist is never echoed, whatever the file says: its value is
//!     "********" with `secret: true`. The collector already writes those as null, so the
//!     password is withheld twice, and a collector bug cannot undo the manager's half.
//!
//! The files are display data. Nothing here gates an update, a login or a write.

const std = @import("std");
const app = @import("app.zig");
const sys = @import("sys.zig");
const progress = @import("update_progress.zig");

pub const health_name = "health.json";
pub const settings_name = "settings.json";
/// The collector's own limits (zig/src/progress.zig `MAX_TEXT`, `SETTINGS_MAX`).
pub const max_health_bytes = 1024;
pub const max_settings_bytes = 8 * 1024;
/// What a record that does not say how soon it goes stale is held to: the collector's own
/// floor (`MIN_STALE_MS`).
const default_stale_ms: u64 = 5000;
/// Longest option value and key the view passes on. The collector's own strings are bounded
/// by its config parser; this is the manager's bound, not a guess at theirs.
const max_value_bytes = 256;
const max_key_bytes = 64;
const max_items = 64;
pub const mask = "********";

/// Where to look and whom to believe. Production: the packaged directory, the collector
/// uid, the manager gid. Tests: a directory they own, with their own uid and gid.
pub const Source = struct {
    dir: []const u8,
    uid: u32,
    gid: u32,
    mode: u32 = 0o640,
};

pub const State = enum {
    ok,
    stale,
    missing,

    pub fn name(self: State) []const u8 {
        return @tagName(self);
    }
};

pub const Readings = struct {
    outdoor_temp: ?i32 = null,
    inlet_temp: ?i32 = null,
    outlet_temp: ?i32 = null,
    outlet_target_temp: ?i32 = null,
    dhw_temp: ?i32 = null,
    dhw_target_temp: ?i32 = null,
    compressor_hz: ?i32 = null,
    operating_mode: ?[]const u8 = null,
    heatpump_on: ?bool = null,
    defrosting: ?bool = null,
};

pub const Health = struct {
    state: State = .missing,
    age_ms: ?u64 = null,
    up_ms: ?u64 = null,
    polls: ?u64 = null,
    frames: ?u64 = null,
    sent: ?u64 = null,
    pump_online: ?bool = null,
    mqtt_online: ?bool = null,
    broker_state: ?[]const u8 = null,
    last_frame_age_ms: ?u64 = null,
    last_publish_age_ms: ?u64 = null,
    readings: ?Readings = null,
};

/// The collector's record, as far as the manager reads it. Every field has a default so an
/// older record (no health fields) still parses, and unknown fields are skipped.
const Record = struct {
    v: u32 = 0,
    pid: u32 = 0,
    boot_id: []const u8 = "",
    start_ticks: u64 = 0,
    mono_ms: i64 = 0,
    stale_ms: i64 = 0,
    up_ms: i64 = -1,
    polls: ?u64 = null,
    sent: ?u64 = null,
    frames: ?u64 = null,
    pump_online: ?u8 = null,
    mqtt_online: ?u8 = null,
    broker: ?[]const u8 = null,
    last_frame_ms: i64 = 0,
    last_publish_ms: i64 = 0,
    t_outdoor: ?i32 = null,
    t_inlet: ?i32 = null,
    t_outlet: ?i32 = null,
    t_outlet_target: ?i32 = null,
    t_dhw: ?i32 = null,
    t_dhw_target: ?i32 = null,
    compressor_hz: ?i32 = null,
    op_mode: ?i32 = null,
    hp_on: ?i32 = null,
    defrost: ?i32 = null,
};

/// `set` comes only with a withheld value: whether the collector has one configured.
/// A view from a collector older than that flag has none, which reads as "unknown".
const SettingsItem = struct { k: []const u8, v: ?[]const u8 = null, set: ?bool = null };
const SettingsRecord = struct {
    v: u32 = 0,
    pid: u32 = 0,
    boot_id: []const u8 = "",
    start_ticks: u64 = 0,
    path: []const u8 = "",
    items: []const SettingsItem = &.{},
};

/// The collector's broker words (zig/src/progress.zig `Broker`). The reply carries these
/// constants, never the record's own bytes.
const broker_tokens = [_][]const u8{ "closed", "resolving", "entropy", "connecting", "handshake", "online", "backoff", "failed", "stopping" };

/// Operating_Mode_State as the HeishaMon topic documentation names it, by code.
const op_mode_labels = [_][]const u8{
    "Heat",           "Cool",       "Auto(Heat)",     "DHW",  "Heat+DHW", "Cool+DHW",
    "Auto(Heat)+DHW", "Auto(Cool)", "Auto(Cool)+DHW", "Auto", "Auto+DHW",
};

pub fn opModeLabel(code: ?i32) ?[]const u8 {
    const c = code orelse return null;
    if (c < 0 or c >= op_mode_labels.len) return null;
    return op_mode_labels[@intCast(c)];
}

fn brokerToken(text: ?[]const u8) ?[]const u8 {
    const t = text orelse return null;
    for (broker_tokens) |b| {
        if (std.mem.eql(u8, b, t)) return b;
    }
    return null;
}

fn flag(v: ?i32) ?bool {
    const x = v orelse return null;
    return switch (x) {
        0 => false,
        1 => true,
        else => null,
    };
}

fn bit(v: ?u8) ?bool {
    const x = v orelse return null;
    return switch (x) {
        0 => false,
        1 => true,
        else => null,
    };
}

// ---------------------------------------------------------------------------
// reading
// ---------------------------------------------------------------------------

const Dir = union(enum) {
    absent,
    unreadable,
    fd: sys.Fd,
};

fn openDir(path: []const u8) Dir {
    const fd = std.posix.openat(std.posix.AT.FDCWD, path, .{
        .ACCMODE = .RDONLY,
        .CLOEXEC = true,
        .DIRECTORY = true,
        .NOFOLLOW = true,
    }, 0) catch |e| return if (e == error.FileNotFound) .absent else .unreadable;
    return .{ .fd = fd };
}

const File = union(enum) {
    absent,
    untrusted,
    text: []const u8,
};

/// One record, or why not. Never follows a link, never blocks on a FIFO, and refuses
/// anything whose owner, group, mode or link count is not exactly what the collector makes.
fn readFile(dir: sys.Fd, name: [:0]const u8, src: Source, buf: []u8) File {
    const fd = std.posix.openatZ(dir, name, .{
        .ACCMODE = .RDONLY,
        .CLOEXEC = true,
        .NOFOLLOW = true,
        .NONBLOCK = true,
    }, 0) catch |e| return if (e == error.FileNotFound) .absent else .untrusted;
    defer sys.closeFd(fd);
    if (!sys.rootReportOk(fd, src.uid, src.gid, src.mode)) return .untrusted;
    const n = sys.readBounded(fd, buf) catch return .untrusted;
    return .{ .text = buf[0..n] };
}

/// Whether the record was written in this boot. A record from another boot has a clock
/// that means nothing here.
fn sameBoot(boot_id: []const u8) bool {
    var buf: [64]u8 = undefined;
    const raw = sys.readSmallFile("/proc/sys/kernel/random/boot_id", &buf) catch return false;
    const mine = std.mem.trimEnd(u8, raw, "\n");
    return mine.len == 36 and std.mem.eql(u8, mine, boot_id);
}

/// Whether the process that wrote the record is still the one running under that pid.
fn writerAlive(pid: u32, start_ticks: u64) bool {
    if (pid <= 1 or start_ticks == 0) return false;
    var path: [32]u8 = undefined;
    const p = std.fmt.bufPrint(&path, "/proc/{d}/stat", .{pid}) catch return false;
    var buf: [1024]u8 = undefined;
    const text = sys.readSmallFile(p, &buf) catch return false;
    return progress.startTicks(text, pid) == start_ticks;
}

fn sinceMs(now: u64, then: i64) ?u64 {
    if (then <= 0) return null;
    const t: u64 = @intCast(then);
    return now -| t;
}

// One request at a time (the server is single-threaded): the buffers live here rather than
// on a stack the size of which is not this module's to assume.
var health_text: [max_health_bytes + 1]u8 = undefined;
var health_arena: [8 * 1024]u8 = undefined;
var settings_text: [max_settings_bytes + 1]u8 = undefined;
var settings_arena: [48 * 1024]u8 = undefined;

/// The collector's health, or null when this image has no status directory at all (an
/// older factory image, or the manager run somewhere else). `now_ms` is CLOCK_MONOTONIC,
/// the clock the collector stamps its record with.
pub fn readHealth(src: Source, now_ms: u64) ?Health {
    const dir = switch (openDir(src.dir)) {
        .absent => return null,
        .unreadable => return .{},
        .fd => |fd| fd,
    };
    defer sys.closeFd(dir);
    const text = switch (readFile(dir, health_name, src, &health_text)) {
        .absent, .untrusted => return .{},
        .text => |t| t,
    };
    var fba = std.heap.FixedBufferAllocator.init(&health_arena);
    const r = std.json.parseFromSliceLeaky(Record, fba.allocator(), text, .{ .ignore_unknown_fields = true }) catch return .{};
    if (r.v != 1 or !sameBoot(r.boot_id)) return .{};

    var h = Health{};
    h.age_ms = sinceMs(now_ms, r.mono_ms) orelse return .{};
    const stale_ms: u64 = if (r.stale_ms > 0) @intCast(r.stale_ms) else default_stale_ms;
    // A record whose writer is gone is that writer's last word, however recent.
    h.state = if (h.age_ms.? > stale_ms or !writerAlive(r.pid, r.start_ticks)) .stale else .ok;
    h.up_ms = if (r.up_ms >= 0) @intCast(r.up_ms) else null;
    h.polls = r.polls;
    h.frames = r.frames;
    h.sent = r.sent;
    h.pump_online = bit(r.pump_online);
    h.mqtt_online = bit(r.mqtt_online);
    h.broker_state = brokerToken(r.broker);
    h.last_frame_age_ms = sinceMs(now_ms, r.last_frame_ms);
    h.last_publish_age_ms = sinceMs(now_ms, r.last_publish_ms);
    // Readings exist once a frame has: before that every one of them would be a null
    // pretending to be a measurement.
    if (r.last_frame_ms > 0) h.readings = .{
        .outdoor_temp = r.t_outdoor,
        .inlet_temp = r.t_inlet,
        .outlet_temp = r.t_outlet,
        .outlet_target_temp = r.t_outlet_target,
        .dhw_temp = r.t_dhw,
        .dhw_target_temp = r.t_dhw_target,
        .compressor_hz = r.compressor_hz,
        .operating_mode = opModeLabel(r.op_mode),
        .heatpump_on = flag(r.hp_on),
        .defrosting = flag(r.defrost),
    };
    return h;
}

// ---------------------------------------------------------------------------
// writing (a fixed buffer, everything escaped)
// ---------------------------------------------------------------------------

const Out = struct {
    buf: []u8,
    n: usize = 0,
    failed: bool = false,

    fn raw(self: *Out, s: []const u8) void {
        if (self.failed) return;
        if (self.n + s.len > self.buf.len) {
            self.failed = true;
            return;
        }
        @memcpy(self.buf[self.n .. self.n + s.len], s);
        self.n += s.len;
    }

    /// A JSON string. Control bytes are escaped; text that is not valid UTF-8 has its high
    /// bytes replaced, so the reply is always a document a browser will parse.
    fn str(self: *Out, s: []const u8) void {
        const utf8 = std.unicode.utf8ValidateSlice(s);
        self.raw("\"");
        for (s) |ch| {
            switch (ch) {
                '"' => self.raw("\\\""),
                '\\' => self.raw("\\\\"),
                '\n' => self.raw("\\n"),
                '\r' => self.raw("\\r"),
                '\t' => self.raw("\\t"),
                else => if (ch < 0x20 or ch == 0x7f) {
                    var esc: [6]u8 = undefined;
                    self.raw(std.fmt.bufPrint(&esc, "\\u{x:0>4}", .{ch}) catch unreachable);
                } else if (ch >= 0x80 and !utf8) self.raw("?") else self.raw(&.{ch}),
            }
        }
        self.raw("\"");
    }

    fn key(self: *Out, k: []const u8) void {
        if (self.n > 0) {
            const prev = self.buf[self.n - 1];
            if (prev != '{' and prev != '[') self.raw(",");
        }
        self.raw("\"");
        self.raw(k);
        self.raw("\":");
    }

    fn optStr(self: *Out, k: []const u8, v: ?[]const u8) void {
        self.key(k);
        if (v) |s| self.str(s) else self.raw("null");
    }

    fn optBool(self: *Out, k: []const u8, v: ?bool) void {
        self.key(k);
        self.raw(if (v) |b| (if (b) "true" else "false") else "null");
    }

    fn optNum(self: *Out, k: []const u8, v: anytype) void {
        self.key(k);
        if (v) |x| {
            var b: [24]u8 = undefined;
            self.raw(std.fmt.bufPrint(&b, "{d}", .{x}) catch unreachable);
        } else self.raw("null");
    }
};

/// `h` as the `collector` member of /api/status: an object, or `null`.
pub fn writeHealth(h: ?Health, buf: []u8) ?[]const u8 {
    var o = Out{ .buf = buf };
    const v = h orelse {
        o.raw("null");
        return if (o.failed) null else buf[0..o.n];
    };
    o.raw("{");
    o.optStr("state", v.state.name());
    o.optNum("age_ms", v.age_ms);
    o.optNum("up_ms", v.up_ms);
    o.optNum("polls", v.polls);
    o.optNum("frames", v.frames);
    o.optNum("sent", v.sent);
    o.optBool("pump_online", v.pump_online);
    o.optBool("mqtt_online", v.mqtt_online);
    o.optStr("broker_state", v.broker_state);
    o.optNum("last_frame_age_ms", v.last_frame_age_ms);
    o.optNum("last_publish_age_ms", v.last_publish_age_ms);
    o.key("readings");
    if (v.readings) |r| {
        o.raw("{");
        o.optNum("outdoor_temp", r.outdoor_temp);
        o.optNum("inlet_temp", r.inlet_temp);
        o.optNum("outlet_temp", r.outlet_temp);
        o.optNum("outlet_target_temp", r.outlet_target_temp);
        o.optNum("dhw_temp", r.dhw_temp);
        o.optNum("dhw_target_temp", r.dhw_target_temp);
        o.optNum("compressor_hz", r.compressor_hz);
        o.optStr("operating_mode", r.operating_mode);
        o.optBool("heatpump_on", r.heatpump_on);
        o.optBool("defrosting", r.defrosting);
        o.raw("}");
    } else o.raw("null");
    o.raw("}");
    return if (o.failed) null else buf[0..o.n];
}

var status_buf: [1024]u8 = undefined;

/// The `collector` member of /api/status, read now. Never fails: a value that does not fit
/// (it always does; the bound is for the reviewer) is reported as `null`.
pub fn statusJson(src: Source, now_ms: u64) []const u8 {
    return writeHealth(readHealth(src, now_ms), &status_buf) orelse "null";
}

// ---------------------------------------------------------------------------
// settings view
// ---------------------------------------------------------------------------

const Spec = struct { key: []const u8, section: []const u8, safe: bool };

/// Every option the collector knows (zig/src/config.zig), the section the console shows it
/// under, and whether its value may be shown. The list is the allowlist: an option that is
/// not here, or is here with `safe = false`, is masked. Certificate and key *file names* are
/// safe; the material stays in the files, which this view never opens.
const specs = [_]Spec{
    .{ .key = "Device", .section = "serial", .safe = true },
    .{ .key = "Readonly", .section = "serial", .safe = true },
    .{ .key = "EnableCommand", .section = "serial", .safe = true },
    .{ .key = "ReadInterval", .section = "serial", .safe = true },
    .{ .key = "ForceRefreshTime", .section = "serial", .safe = true },
    .{ .key = "SleepAfterCommand", .section = "serial", .safe = true },
    .{ .key = "LogLevel", .section = "general", .safe = true },
    .{ .key = "MqttServer", .section = "mqtt", .safe = true },
    .{ .key = "MqttPort", .section = "mqtt", .safe = true },
    .{ .key = "MqttLogin", .section = "mqtt", .safe = false },
    .{ .key = "MqttPass", .section = "mqtt", .safe = false },
    .{ .key = "MqttClientID", .section = "mqtt", .safe = true },
    .{ .key = "MqttKeepalive", .section = "mqtt", .safe = true },
    .{ .key = "Mqtt_topic_base", .section = "mqtt", .safe = true },
    .{ .key = "Mqtt_set_base", .section = "mqtt", .safe = true },
    .{ .key = "MqttUseTLS", .section = "tls", .safe = true },
    .{ .key = "MqttTLSInsecure", .section = "tls", .safe = true },
    .{ .key = "MqttCaCertFile", .section = "tls", .safe = true },
    .{ .key = "MqttClientCertFile", .section = "tls", .safe = true },
    .{ .key = "MqttClientKeyFile", .section = "tls", .safe = true },
    .{ .key = "HAAutoDiscover", .section = "integration", .safe = true },
    .{ .key = "ExtraDataBlock", .section = "integration", .safe = true },
    .{ .key = "Aquarea2mqttCompatible", .section = "integration", .safe = true },
    .{ .key = "Aquarea2mqttPumpID", .section = "integration", .safe = true },
};

fn specFor(k: []const u8) ?Spec {
    for (specs) |s| {
        if (std.mem.eql(u8, s.key, k)) return s;
    }
    return null;
}

pub const ConfigSource = enum {
    ok,
    missing,
    unreadable,
};

/// The parsed settings view, or why there is none. Items borrow from module buffers and
/// are valid until the next call.
const Settings = struct {
    source: ConfigSource,
    record: SettingsRecord = .{},
};

fn readSettings(src: Source) Settings {
    const dir = switch (openDir(src.dir)) {
        .absent => return .{ .source = .missing },
        .unreadable => return .{ .source = .unreadable },
        .fd => |fd| fd,
    };
    defer sys.closeFd(dir);
    const text = switch (readFile(dir, settings_name, src, &settings_text)) {
        .absent => return .{ .source = .missing },
        .untrusted => return .{ .source = .unreadable },
        .text => |t| t,
    };
    var fba = std.heap.FixedBufferAllocator.init(&settings_arena);
    const r = std.json.parseFromSliceLeaky(SettingsRecord, fba.allocator(), text, .{ .ignore_unknown_fields = true }) catch
        return .{ .source = .unreadable };
    if (r.v != 1) return .{ .source = .unreadable };
    // A view left by a collector that is no longer running describes a configuration
    // nothing is using: as good as no view.
    if (!sameBoot(r.boot_id) or !writerAlive(r.pid, r.start_ticks)) return .{ .source = .missing };
    return .{ .source = .ok, .record = r };
}

fn clampText(s: []const u8, max: usize) []const u8 {
    return s[0..@min(s.len, max)];
}

/// The whole /api/config body: `{source, path, items: [{section, key, value, secret}]}`.
/// `fallback_path` is reported when there is no view to take the collector's path from.
/// Null only if `buf` is too small.
pub fn configJson(src: Source, fallback_path: []const u8, buf: []u8) ?[]const u8 {
    const s = readSettings(src);
    var o = Out{ .buf = buf };
    o.raw("{");
    o.optStr("source", @tagName(s.source));
    const path = if (s.source == .ok and s.record.path.len > 0) clampText(s.record.path, max_value_bytes) else fallback_path;
    o.optStr("path", path);
    o.key("items");
    o.raw("[");
    if (s.source == .ok) {
        for (s.record.items[0..@min(s.record.items.len, max_items)], 0..) |it, i| {
            const spec = specFor(it.k);
            // The allowlist decides, not the file: a value is shown only for an option
            // the manager knows to be safe, whatever the collector wrote for it.
            const shown: ?[]const u8 = if (spec != null and spec.?.safe) it.v else null;
            if (i > 0) o.raw(",");
            o.raw("{");
            o.optStr("section", if (spec) |sp| sp.section else "other");
            o.optStr("key", clampText(it.k, max_key_bytes));
            o.optStr("value", if (shown) |v| clampText(v, max_value_bytes) else mask);
            o.optBool("secret", shown == null);
            o.raw("}");
        }
    }
    o.raw("]");
    o.raw("}");
    return if (o.failed) null else buf[0..o.n];
}

/// The broker settings the running collector actually uses, from the same view: the
/// `collector` member of /api/mqtt. These can differ from what the manager stores (a
/// provisioned config file the manager has never written, or a change not yet picked
/// up), which is why the console shows both. Credentials are never values here: the
/// login and password are only `*_set` flags, from the collector's own `set` marker.
///
///   {"source":"ok","host":…,"port":…,"topic_base":…,"set_base":…,"client_id":…,
///    "keepalive":…,"tls":bool,"readonly":bool,"username_set":bool,"password_set":bool}
///
/// Every member is null when the collector does not say (or `source` is not ok).
pub fn mqttJson(src: Source, buf: []u8) ?[]const u8 {
    const s = readSettings(src);
    var o = Out{ .buf = buf };
    o.raw("{");
    o.optStr("source", @tagName(s.source));
    const items = if (s.source == .ok) s.record.items[0..@min(s.record.items.len, max_items)] else &[_]SettingsItem{};
    o.optStr("host", safeValue(items, "MqttServer"));
    o.optNum("port", numValue(items, "MqttPort"));
    o.optStr("topic_base", safeValue(items, "Mqtt_topic_base"));
    o.optStr("set_base", safeValue(items, "Mqtt_set_base"));
    o.optStr("client_id", safeValue(items, "MqttClientID"));
    o.optNum("keepalive", numValue(items, "MqttKeepalive"));
    o.optBool("tls", boolValue(items, "MqttUseTLS"));
    o.optBool("readonly", boolValue(items, "Readonly"));
    o.optBool("username_set", setFlag(items, "MqttLogin"));
    o.optBool("password_set", setFlag(items, "MqttPass"));
    o.raw("}");
    return if (o.failed) null else buf[0..o.n];
}

/// The running collector's broker login, as its own `set` flags: true only when the current
/// view says the option is set. No view, an older collector that writes no flag, or a flag
/// that is false are all "not known to be set". The values are never read here.
pub const Login = struct { username: bool = false, password: bool = false };

pub fn brokerLogin(src: Source) Login {
    const s = readSettings(src);
    if (s.source != .ok) return .{};
    const items = s.record.items[0..@min(s.record.items.len, max_items)];
    return .{
        .username = setFlag(items, "MqttLogin") orelse false,
        .password = setFlag(items, "MqttPass") orelse false,
    };
}

fn findItem(items: []const SettingsItem, k: []const u8) ?SettingsItem {
    for (items) |it| {
        if (std.mem.eql(u8, it.k, k)) return it;
    }
    return null;
}

/// A value, only for an option the allowlist calls safe (whatever the file says).
fn safeValue(items: []const SettingsItem, comptime k: []const u8) ?[]const u8 {
    comptime std.debug.assert(specFor(k).?.safe);
    const it = findItem(items, k) orelse return null;
    return clampText(it.v orelse return null, max_value_bytes);
}

fn numValue(items: []const SettingsItem, comptime k: []const u8) ?u32 {
    return std.fmt.parseInt(u32, safeValue(items, k) orelse return null, 10) catch null;
}

fn boolValue(items: []const SettingsItem, comptime k: []const u8) ?bool {
    const v = safeValue(items, k) orelse return null;
    if (std.mem.eql(u8, v, "true")) return true;
    if (std.mem.eql(u8, v, "false")) return false;
    return null;
}

/// Whether a withheld option is configured: the collector's flag, never its value.
fn setFlag(items: []const SettingsItem, comptime k: []const u8) ?bool {
    comptime std.debug.assert(!specFor(k).?.safe);
    const it = findItem(items, k) orelse return null;
    return it.set;
}

// ---------------------------------------------------------------------------
// tests
// ---------------------------------------------------------------------------

const testing = std.testing;

/// A scratch directory of this test process's own, and the source that trusts what this
/// process writes into it, exactly as production trusts what the collector writes.
pub const TestDir = struct {
    path_buf: [128]u8 = undefined,
    path: []const u8 = "",

    pub fn make(self: *TestDir, tag: []const u8) !Source {
        self.path = try std.fmt.bufPrint(&self.path_buf, "/tmp/ghm-collector-test-{d}-{s}", .{ sys.pidSelf(), tag });
        self.clean();
        var z: [129]u8 = undefined;
        @memcpy(z[0..self.path.len], self.path);
        z[self.path.len] = 0;
        if (std.c.mkdir(@ptrCast(&z), 0o700) != 0) return error.SkipZigTest;
        return .{ .dir = self.path, .uid = sys.uidSelf(), .gid = sys.gidSelf() };
    }

    pub fn file(self: *TestDir, name: []const u8, text: []const u8, mode: u32) !void {
        var p: [192]u8 = undefined;
        const full = try std.fmt.bufPrintZ(&p, "{s}/{s}", .{ self.path, name });
        _ = std.c.unlink(full);
        const fd = try std.posix.openatZ(std.posix.AT.FDCWD, full, .{ .ACCMODE = .WRONLY, .CREAT = true, .EXCL = true, .CLOEXEC = true }, 0o600);
        defer sys.closeFd(fd);
        var off: usize = 0;
        while (off < text.len) {
            const n = std.c.write(fd, text[off..].ptr, text.len - off);
            if (n <= 0) return error.Write;
            off += @intCast(n);
        }
        if (std.c.fchmod(fd, @intCast(mode)) != 0) return error.Chmod;
    }

    pub fn clean(self: *TestDir) void {
        for ([_][]const u8{ health_name, settings_name, "link" }) |n| {
            var p: [192]u8 = undefined;
            const full = std.fmt.bufPrintZ(&p, "{s}/{s}", .{ self.path, n }) catch continue;
            _ = std.c.unlink(full);
        }
        var z: [129]u8 = undefined;
        @memcpy(z[0..self.path.len], self.path);
        z[self.path.len] = 0;
        _ = std.c.rmdir(@ptrCast(&z));
    }
};

pub const Me = struct {
    pid: u32,
    ticks: u64,
    boot: [36]u8,
};

pub fn me() !Me {
    const pid: u32 = @intCast(sys.pidSelf());
    var path: [32]u8 = undefined;
    const p = try std.fmt.bufPrint(&path, "/proc/{d}/stat", .{pid});
    var buf: [1024]u8 = undefined;
    const ticks = progress.startTicks(sys.readSmallFile(p, &buf) catch return error.SkipZigTest, pid) orelse return error.SkipZigTest;
    var bb: [64]u8 = undefined;
    const boot = std.mem.trimEnd(u8, sys.readSmallFile("/proc/sys/kernel/random/boot_id", &bb) catch return error.SkipZigTest, "\n");
    if (boot.len != 36) return error.SkipZigTest;
    var out = Me{ .pid = pid, .ticks = ticks, .boot = undefined };
    @memcpy(&out.boot, boot);
    return out;
}

/// A record in the collector's exact shape (zig/src/progress.zig `render`).
pub fn healthRecord(buf: []u8, m: Me, mono_ms: u64, with_frame: bool) ![]const u8 {
    const readings = if (with_frame)
        ",\"t_outdoor\":-7,\"t_inlet\":30,\"t_outlet\":35,\"t_outlet_target\":36,\"t_dhw\":48,\"t_dhw_target\":50,\"compressor_hz\":42,\"op_mode\":4,\"hp_on\":1,\"defrost\":0"
    else
        ",\"t_outdoor\":null,\"t_inlet\":null,\"t_outlet\":null,\"t_outlet_target\":null,\"t_dhw\":null,\"t_dhw_target\":null,\"compressor_hz\":null,\"op_mode\":null,\"hp_on\":null,\"defrost\":null";
    return std.fmt.bufPrint(buf, "{{\"v\":1,\"seq\":12,\"nonce\":\"\",\"pid\":{d},\"uid\":422,\"boot_id\":\"{s}\",\"start_ticks\":{d}," ++
        "\"mono_ms\":{d},\"interval_ms\":500,\"stale_ms\":5000,\"steps\":900,\"last_step_ms\":{d},\"up_ms\":360000," ++
        "\"polls\":720,\"sent\":15000,\"frames\":700,\"pump_online\":1,\"entropy_open\":1,\"cfg_hash\":\"0123456789abcdef\"," ++
        "\"cfg_len\":812,\"unknown_keys\":0,\"mqtt_online\":1,\"broker\":\"online\",\"last_frame_ms\":{d},\"last_publish_ms\":{d}{s}}}\n", .{
        m.pid, m.boot, m.ticks, mono_ms, mono_ms, if (with_frame) mono_ms - 300 else 0, mono_ms - 100, readings,
    });
}

test "a fresh record from a live writer is ok, with every reading mapped" {
    const m = try me();
    var td = TestDir{};
    const src = try td.make("ok");
    defer td.clean();
    var rb: [1024]u8 = undefined;
    try td.file(health_name, try healthRecord(&rb, m, 100_000, true), 0o640);

    const h = readHealth(src, 101_000) orelse return error.NoHealth;
    try testing.expectEqual(State.ok, h.state);
    try testing.expectEqual(@as(?u64, 1000), h.age_ms);
    try testing.expectEqual(@as(?u64, 360_000), h.up_ms);
    try testing.expectEqual(@as(?u64, 720), h.polls);
    try testing.expectEqual(@as(?u64, 700), h.frames);
    try testing.expectEqual(@as(?u64, 15_000), h.sent);
    try testing.expectEqual(@as(?bool, true), h.pump_online);
    try testing.expectEqual(@as(?bool, true), h.mqtt_online);
    try testing.expectEqualStrings("online", h.broker_state.?);
    try testing.expectEqual(@as(?u64, 1300), h.last_frame_age_ms);
    try testing.expectEqual(@as(?u64, 1100), h.last_publish_age_ms);
    const r = h.readings orelse return error.NoReadings;
    try testing.expectEqual(@as(?i32, -7), r.outdoor_temp);
    try testing.expectEqual(@as(?i32, 36), r.outlet_target_temp);
    try testing.expectEqual(@as(?i32, 42), r.compressor_hz);
    try testing.expectEqualStrings("Heat+DHW", r.operating_mode.?);
    try testing.expectEqual(@as(?bool, true), r.heatpump_on);
    try testing.expectEqual(@as(?bool, false), r.defrosting);

    var out: [1024]u8 = undefined;
    const text = writeHealth(h, &out) orelse return error.TooLarge;
    var arena: [8192]u8 = undefined;
    var fba = std.heap.FixedBufferAllocator.init(&arena);
    const v = try std.json.parseFromSliceLeaky(std.json.Value, fba.allocator(), text, .{});
    try testing.expectEqualStrings("ok", v.object.get("state").?.string);
    try testing.expectEqual(@as(i64, -7), v.object.get("readings").?.object.get("outdoor_temp").?.integer);
    try testing.expectEqualStrings("online", v.object.get("broker_state").?.string);
}

test "staleness: an old record, or one whose writer is gone, is stale" {
    const m = try me();
    var td = TestDir{};
    const src = try td.make("stale");
    defer td.clean();
    var rb: [1024]u8 = undefined;
    try td.file(health_name, try healthRecord(&rb, m, 100_000, false), 0o640);
    // Exactly at the bound is still ok; one past it is not.
    try testing.expectEqual(State.ok, readHealth(src, 105_000).?.state);
    const old = readHealth(src, 105_001).?;
    try testing.expectEqual(State.stale, old.state);
    try testing.expectEqual(@as(?u64, 5001), old.age_ms);
    // No frame yet: no readings, rather than a row of nulls posing as measurements.
    try testing.expect(old.readings == null);
    try testing.expect(old.last_frame_age_ms == null);

    // Same boot, same pid, different start time: a predecessor's record.
    var other = m;
    other.ticks += 1;
    try td.file(health_name, try healthRecord(&rb, other, 100_000, true), 0o640);
    try testing.expectEqual(State.stale, readHealth(src, 100_100).?.state);
}

test "a record the manager cannot trust is missing, and says nothing" {
    const m = try me();
    var td = TestDir{};
    const src = try td.make("trust");
    defer td.clean();
    var rb: [1024]u8 = undefined;
    const good = try healthRecord(&rb, m, 100_000, true);

    // No file at all.
    try testing.expectEqual(State.missing, readHealth(src, 100_100).?.state);
    // Readable by others, or not group-readable: not what the collector makes.
    for ([_]u32{ 0o644, 0o600, 0o660 }) |mode| {
        try td.file(health_name, good, mode);
        const h = readHealth(src, 100_100).?;
        try testing.expectEqual(State.missing, h.state);
        try testing.expect(h.age_ms == null and h.readings == null and h.broker_state == null);
    }
    // The wrong owner or group.
    try td.file(health_name, good, 0o640);
    var wrong = src;
    wrong.uid +%= 1;
    try testing.expectEqual(State.missing, readHealth(wrong, 100_100).?.state);
    wrong = src;
    wrong.gid +%= 1;
    try testing.expectEqual(State.missing, readHealth(wrong, 100_100).?.state);
    // A symlink to a perfectly good record is not followed.
    var hz: [192]u8 = undefined;
    var lz: [192]u8 = undefined;
    const health_path = try std.fmt.bufPrintZ(&hz, "{s}/{s}", .{ td.path, health_name });
    const link_target = try std.fmt.bufPrintZ(&lz, "{s}/link", .{td.path});
    if (std.c.rename(health_path, link_target) != 0) return error.Rename;
    if (std.c.symlink(link_target, health_path) != 0) return error.Symlink;
    try testing.expectEqual(State.missing, readHealth(src, 100_100).?.state);
    _ = std.c.unlink(health_path);
    // Another boot's record, garbage, and an oversized file.
    var bad = m;
    bad.boot[0] = if (bad.boot[0] == '0') '1' else '0';
    try td.file(health_name, try healthRecord(&rb, bad, 100_000, true), 0o640);
    try testing.expectEqual(State.missing, readHealth(src, 100_100).?.state);
    try td.file(health_name, "{\"v\":1,\"pid\":", 0o640);
    try testing.expectEqual(State.missing, readHealth(src, 100_100).?.state);
    const big = [_]u8{' '} ** (max_health_bytes + 10);
    try td.file(health_name, &big, 0o640);
    try testing.expectEqual(State.missing, readHealth(src, 100_100).?.state);

    // No directory at all: no collector view on this image, `null`.
    td.clean();
    try testing.expect(readHealth(src, 100_100) == null);
    var out: [16]u8 = undefined;
    try testing.expectEqualStrings("null", writeHealth(null, &out).?);
}

test "an older record without the health fields still reads, with nulls" {
    const m = try me();
    var td = TestDir{};
    const src = try td.make("older");
    defer td.clean();
    var rb: [1024]u8 = undefined;
    const text = try std.fmt.bufPrint(&rb, "{{\"v\":1,\"seq\":3,\"nonce\":\"\",\"pid\":{d},\"uid\":422,\"boot_id\":\"{s}\",\"start_ticks\":{d}," ++
        "\"mono_ms\":50000,\"interval_ms\":500,\"stale_ms\":5000,\"steps\":9,\"last_step_ms\":50000,\"up_ms\":4000," ++
        "\"polls\":8,\"sent\":0,\"frames\":3,\"pump_online\":1,\"entropy_open\":1,\"cfg_hash\":\"0123456789abcdef\",\"cfg_len\":10,\"unknown_keys\":0}}\n", .{ m.pid, m.boot, m.ticks });
    try td.file(health_name, text, 0o640);
    const h = readHealth(src, 50_500).?;
    try testing.expectEqual(State.ok, h.state);
    try testing.expectEqual(@as(?u64, 3), h.frames);
    try testing.expect(h.mqtt_online == null and h.broker_state == null and h.readings == null);
    var out: [1024]u8 = undefined;
    var arena: [8192]u8 = undefined;
    var fba = std.heap.FixedBufferAllocator.init(&arena);
    _ = try std.json.parseFromSliceLeaky(std.json.Value, fba.allocator(), writeHealth(h, &out).?, .{});
}

test "broker and mode are the manager's own words, never the record's" {
    try testing.expect(brokerToken("online\"<script>") == null);
    try testing.expectEqualStrings("backoff", brokerToken("backoff").?);
    try testing.expect(opModeLabel(-1) == null);
    try testing.expect(opModeLabel(11) == null);
    try testing.expectEqualStrings("Heat", opModeLabel(0).?);
    try testing.expectEqualStrings("Auto+DHW", opModeLabel(10).?);
    try testing.expect(flag(2) == null);
}

/// A settings view in the collector's shape, plus whatever extra items a test wants to
/// smuggle in.
pub fn settingsRecord(buf: []u8, m: Me, extra: []const u8) ![]const u8 {
    return std.fmt.bufPrint(buf, "{{\"v\":1,\"pid\":{d},\"start_ticks\":{d},\"boot_id\":\"{s}\",\"path\":\"/etc/config/goheishamon.toml\",\"items\":[" ++
        "{{\"k\":\"Device\",\"v\":\"/dev/ttyS0\"}},{{\"k\":\"MqttServer\",\"v\":\"broker.lan\"}},{{\"k\":\"MqttPort\",\"v\":\"1883\"}}," ++
        "{{\"k\":\"MqttLogin\",\"v\":null}},{{\"k\":\"MqttPass\",\"v\":null}},{{\"k\":\"MqttUseTLS\",\"v\":\"false\"}}," ++
        "{{\"k\":\"Mqtt_topic_base\",\"v\":\"panasonic_heat_pump\\\"<b>\"}}{s}]}}\n", .{ m.pid, m.ticks, m.boot, extra });
}

test "the config view shows allowlisted values and masks everything else" {
    const m = try me();
    var td = TestDir{};
    const src = try td.make("cfg");
    defer td.clean();
    var rb: [4096]u8 = undefined;
    // A collector that got it wrong: the password and login in clear, and an option the
    // manager has never heard of. None of the three values may reach the reply.
    const leaky = ",{\"k\":\"MqttPass\",\"v\":\"PASS-SENTINEL-hunter2\"},{\"k\":\"MqttLogin\",\"v\":\"LOGIN-SENTINEL\"}," ++
        "{\"k\":\"FutureToken\",\"v\":\"TOKEN-SENTINEL\"}";
    try td.file(settings_name, try settingsRecord(&rb, m, leaky), 0o640);

    var out: [16 * 1024]u8 = undefined;
    const text = configJson(src, app.default_config_path, &out) orelse return error.TooLarge;
    try testing.expect(std.mem.indexOf(u8, text, "SENTINEL") == null);
    try testing.expect(std.mem.indexOf(u8, text, "hunter2") == null);

    const Item = struct { section: []const u8, key: []const u8, value: []const u8, secret: bool };
    const View = struct { source: []const u8, path: []const u8, items: []const Item };
    var arena: [32 * 1024]u8 = undefined;
    var fba = std.heap.FixedBufferAllocator.init(&arena);
    const view = try std.json.parseFromSliceLeaky(View, fba.allocator(), text, .{});
    try testing.expectEqualStrings("ok", view.source);
    try testing.expectEqualStrings("/etc/config/goheishamon.toml", view.path);
    try testing.expectEqual(@as(usize, 10), view.items.len);
    var masked: usize = 0;
    for (view.items) |it| {
        if (it.secret) {
            masked += 1;
            try testing.expectEqualStrings(mask, it.value);
        }
        if (std.mem.eql(u8, it.key, "Device")) {
            try testing.expectEqualStrings("serial", it.section);
            try testing.expectEqualStrings("/dev/ttyS0", it.value);
            try testing.expect(!it.secret);
        }
        if (std.mem.eql(u8, it.key, "MqttUseTLS")) try testing.expectEqualStrings("tls", it.section);
        if (std.mem.eql(u8, it.key, "Mqtt_topic_base")) try testing.expectEqualStrings("panasonic_heat_pump\"<b>", it.value);
        if (std.mem.eql(u8, it.key, "FutureToken")) {
            try testing.expectEqualStrings("other", it.section);
            try testing.expect(it.secret);
        }
    }
    // Login and password twice each (the collector's nulls and the smuggled values), plus
    // the unknown option.
    try testing.expectEqual(@as(usize, 5), masked);
}

test "the config view says where it came from when there is nothing to show" {
    const m = try me();
    var td = TestDir{};
    const src = try td.make("cfgsrc");
    defer td.clean();
    var out: [4096]u8 = undefined;
    try testing.expectEqualStrings("{\"source\":\"missing\",\"path\":\"/etc/config/goheishamon.toml\",\"items\":[]}", configJson(src, "/etc/config/goheishamon.toml", &out).?);

    var rb: [4096]u8 = undefined;
    try td.file(settings_name, try settingsRecord(&rb, m, ""), 0o644);
    try testing.expectEqualStrings("{\"source\":\"unreadable\",\"path\":\"/x\",\"items\":[]}", configJson(src, "/x", &out).?);
    try td.file(settings_name, "not json", 0o640);
    try testing.expectEqualStrings("{\"source\":\"unreadable\",\"path\":\"/x\",\"items\":[]}", configJson(src, "/x", &out).?);
    // A view from a collector that is no longer running is no view.
    var gone = m;
    gone.ticks += 1;
    try td.file(settings_name, try settingsRecord(&rb, gone, ""), 0o640);
    try testing.expectEqualStrings("{\"source\":\"missing\",\"path\":\"/x\",\"items\":[]}", configJson(src, "/x", &out).?);

    // And a buffer too small for the answer is a refusal, not half a document.
    try td.file(settings_name, try settingsRecord(&rb, m, ""), 0o640);
    var tiny: [64]u8 = undefined;
    try testing.expect(configJson(src, "/x", &tiny) == null);

    td.clean();
    try testing.expectEqualStrings("{\"source\":\"missing\",\"path\":\"/x\",\"items\":[]}", configJson(src, "/x", &out).?);
}

test "the effective MQTT view: the collector's broker settings, credentials as flags only" {
    const m = try me();
    var td = TestDir{};
    const src = try td.make("mqtt");
    defer td.clean();
    var out: [2048]u8 = undefined;
    // No view: every member null, the source says why.
    try testing.expectEqualStrings("{\"source\":\"missing\",\"host\":null,\"port\":null,\"topic_base\":null,\"set_base\":null," ++
        "\"client_id\":null,\"keepalive\":null,\"tls\":null,\"readonly\":null,\"username_set\":null,\"password_set\":null}", mqttJson(src, &out).?);
    // No view: no login is known to exist, so nothing can be said to be dropped.
    try testing.expect(!brokerLogin(src).username and !brokerLogin(src).password);

    var rb: [4096]u8 = undefined;
    // A collector that leaked the password as a value and flagged the login: the value
    // is never shown, the flags are.
    const extra = ",{\"k\":\"Readonly\",\"v\":\"true\"},{\"k\":\"MqttKeepalive\",\"v\":\"x60\"}," ++
        "{\"k\":\"MqttLogin\",\"v\":\"LOGIN-SENTINEL\",\"set\":true},{\"k\":\"MqttPass\",\"v\":\"PASS-SENTINEL\",\"set\":false}";
    // settingsRecord's own MqttLogin/MqttPass come first, without a flag (an older
    // collector); the first match is what counts.
    try td.file(settings_name, try settingsRecord(&rb, m, extra), 0o640);
    const text = mqttJson(src, &out) orelse return error.TooLarge;
    try testing.expect(std.mem.indexOf(u8, text, "SENTINEL") == null);
    const View = struct {
        source: []const u8,
        host: ?[]const u8,
        port: ?u32,
        topic_base: ?[]const u8,
        set_base: ?[]const u8,
        client_id: ?[]const u8,
        keepalive: ?u32,
        tls: ?bool,
        readonly: ?bool,
        username_set: ?bool,
        password_set: ?bool,
    };
    var arena: [8192]u8 = undefined;
    var fba = std.heap.FixedBufferAllocator.init(&arena);
    const v = try std.json.parseFromSliceLeaky(View, fba.allocator(), text, .{});
    try testing.expectEqualStrings("ok", v.source);
    try testing.expectEqualStrings("broker.lan", v.host.?);
    try testing.expectEqual(@as(?u32, 1883), v.port);
    try testing.expectEqualStrings("panasonic_heat_pump\"<b>", v.topic_base.?);
    try testing.expect(v.set_base == null and v.client_id == null);
    // Not a number: not shown as one.
    try testing.expect(v.keepalive == null);
    try testing.expectEqual(@as(?bool, false), v.tls);
    try testing.expectEqual(@as(?bool, true), v.readonly);
    try testing.expect(v.username_set == null and v.password_set == null);
    // An older collector's unflagged items are not "set".
    try testing.expect(!brokerLogin(src).username and !brokerLogin(src).password);

    // The current collector's shape: flags on the withheld items.
    const flagged = try std.fmt.bufPrint(&rb, "{{\"v\":1,\"pid\":{d},\"start_ticks\":{d},\"boot_id\":\"{s}\",\"path\":\"/p\",\"items\":[" ++
        "{{\"k\":\"MqttLogin\",\"v\":null,\"set\":true}},{{\"k\":\"MqttPass\",\"v\":null,\"set\":false}}]}}\n", .{ m.pid, m.ticks, m.boot });
    try td.file(settings_name, flagged, 0o640);
    const t2 = mqttJson(src, &out).?;
    try testing.expect(std.mem.indexOf(u8, t2, "\"username_set\":true,\"password_set\":false}") != null);
    // The same flags, as the MQTT apply guard reads them.
    const login = brokerLogin(src);
    try testing.expect(login.username and !login.password);
    var tiny: [32]u8 = undefined;
    try testing.expect(mqttJson(src, &tiny) == null);
}

test "every option the collector names has a decision here" {
    // The collector's list (zig/src/progress.zig setting_specs), by key. A new option there
    // that is not added here is masked, which is safe; this test makes it visible instead.
    const collector_keys = [_][]const u8{
        "Device",            "Readonly",      "EnableCommand",   "LogLevel",               "ReadInterval",       "ForceRefreshTime",
        "SleepAfterCommand", "MqttServer",    "MqttPort",        "MqttLogin",              "MqttPass",           "MqttClientID",
        "MqttKeepalive",     "MqttUseTLS",    "MqttTLSInsecure", "MqttCaCertFile",         "MqttClientCertFile", "MqttClientKeyFile",
        "Mqtt_topic_base",   "Mqtt_set_base", "HAAutoDiscover",  "Aquarea2mqttCompatible", "Aquarea2mqttPumpID", "ExtraDataBlock",
    };
    try testing.expectEqual(collector_keys.len, specs.len);
    for (collector_keys) |k| try testing.expect(specFor(k) != null);
    try testing.expect(!specFor("MqttPass").?.safe);
    try testing.expect(!specFor("MqttLogin").?.safe);
}
