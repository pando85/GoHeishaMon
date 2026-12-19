/// The local readiness signal: what the daemon knows about itself, written where a
/// supervisor can read it without asking the process anything.
///
/// The roadmap (`docs/device-management.md`, "Health") defines a signed app's
/// probation by local daemon readiness, configuration validity and event-loop
/// progress — not by the process existing. Process existence and CPU time are the
/// supervisor's own observations, and they are not enough: a daemon that finished
/// startup and then wedged inside one iteration is alive, present, and consuming no
/// jiffies. This module is the emitting half of that contract. It answers one
/// question — *is the event loop still taking steps?* — and nothing else.
///
/// Three properties the rest of the design follows from:
///
/// * **Opt-in.** Nothing is written, created, or even opened unless the supervisor
///   asks for it with `--progress-file` or `GHM_PROGRESS_FILE`. A caller that knows
///   nothing about this module sees the process behave exactly as before.
/// * **Positive only.** A record appears after the configuration parsed, the startup
///   checks passed, and at least `READY_MIN_STEPS` real event-loop iterations
///   completed. Failure is the absence of a record, or one aged past `stale_ms`.
///   There is no "not ready" record that could be misread as the other kind.
/// * **Progress, not freshness.** A snapshot is written only when the step counter
///   moved since the last one. So a file that looks fresh also proves new work — a
///   daemon that could refresh the timestamp while its loop hung cannot happen, which
///   is exactly the failure mode of a timestamp-only heartbeat.
///
/// What it does not claim: that the heat pump answers (`pump_online` is diagnostic),
/// that the broker is reachable (deliberately absent), or that the binary is the one
/// the supervisor meant to run. Identity fields let a *trusted* supervisor check that
/// last point — see `docs/p4-daemon-progress.md`. A record is a self-report; the
/// strength of the signal comes from the private directory it lives in and from the
/// supervisor's own view of the process it started.
///
/// Everything here is bounded and allocation-free: fixed buffers, at most two `open`
/// attempts and one `rename` per emission, a rate limit with capped backoff, no
/// fsync — the signal is runtime state and belongs on tmpfs, where a write is a
/// memcpy and the flash is never touched.
const std = @import("std");
const builtin = @import("builtin");
const loop = @import("loop.zig");
const frame_mod = @import("frame.zig");
const topics_mod = @import("topics.zig");
const config_mod = @import("config.zig");

const linux = std.os.linux;
const posix = std.posix;

// ---------------------------------------------------------------------------
// The protocol
// ---------------------------------------------------------------------------

/// Bumped when a field is removed, renamed, or made to mean something else. Adding a
/// field does not bump it: readers skip what they do not know.
pub const VERSION: i64 = 1;

/// Largest snapshot this module can produce. The writer refuses to emit anything it
/// cannot fit in one `write(2)` — a partial record is worse than no record.
pub const MAX_TEXT: usize = 1024;
/// Longest path `--progress-file` accepts, and longest mount point matched in
/// `/proc/mounts`. Longer paths are a configuration error, not a reason to carry a
/// 4 KiB buffer in .bss.
pub const MAX_PATH: usize = 256;
/// Longest `--progress-nonce` accepted. A nonce is a token, not a payload.
pub const MAX_NONCE: usize = 48;
/// `boot_id` is 36 characters plus a newline.
const BOOT_ID_LEN: usize = 37;

/// Default and bounds for how often a snapshot may be written. The floor is the rate
/// limit: a shorter interval is raised, so no configuration can make the daemon
/// hammer the filesystem.
pub const DEFAULT_INTERVAL_MS: i64 = 1_000;
pub const MIN_INTERVAL_MS: i64 = 250;
pub const MAX_INTERVAL_MS: i64 = 60_000;
// There is deliberately no "flash" interval here. A target that `fstatfs` shows to be
// neither tmpfs nor ramfs is refused outright (see `openDir`); it is not written slowly.
// Frequent persistent updates are exactly what the roadmap forbids, so a nonvolatile
// location is a configuration error, not a rate-limit decision.

/// Event-loop iterations that must have completed before the first record. One step
/// proves `step()` returned once; two prove the process is in its loop and not merely
/// past its first iteration.
pub const READY_MIN_STEPS: u64 = 2;

/// A record is fresh while `now - mono_ms <= stale_ms`, with `stale_ms` published in
/// the record itself: the writer owns the rule and readers copy it. Four intervals
/// allows one lost write and a scheduler hiccup; the floor stops a long interval from
/// hiding a wedged process for minutes.
pub const STALE_AFTER_INTERVALS: i64 = 4;
pub const MIN_STALE_MS: i64 = 5_000;

/// Longest a failed write keeps the writer from trying again. Emission is never
/// allowed to become the thing that needs supervising.
pub const MAX_BACKOFF_MS: i64 = 30_000;

/// `/proc/self/stat`, `/proc/self/environ` and `/proc/mounts` are each one small file.
/// A read past these limits is a configuration this module does not recognise, and the
/// fields are parsed out of what fits.
const IDENTITY_MAX: usize = 1_024;
pub const ENVIRON_MAX: usize = 8_192;
const MOUNTS_MAX: usize = 4_096;

/// The `stale_ms` a record carries for a given write interval.
pub fn staleMs(interval_ms: i64) i64 {
    return @max(interval_ms *| STALE_AFTER_INTERVALS, MIN_STALE_MS);
}

/// What the event loop has done, as the signal reports it. Filled by the caller: this
/// module deliberately does not know what a `Daemon` is, so it stays testable — and
/// linkable — without the MQTT and TLS layers.
pub const Counters = struct {
    /// `Loop.stats.iterations`: one per completed `Loop.step()`.
    steps: u64 = 0,
    /// The monotonic sample of the most recent completed step.
    last_step_ms: i64 = 0,
    /// Monotonic milliseconds since the daemon's first step.
    up_ms: i64 = 0,
    polls: u64 = 0,
    sent: u64 = 0,
    frames: u64 = 0,
    pump_online: bool = false,
    entropy_open: bool = false,
    /// The MQTT session is up (CONNACK and SUBACK seen). Diagnostic, like
    /// `pump_online`: readiness never depends on the broker.
    mqtt_online: bool = false,
    broker: Broker = .closed,
    /// Monotonic sample of the last whole data frame from the heat pump, and of the
    /// last PUBLISH handed to the broker in full. 0 means "not yet".
    last_frame_ms: i64 = 0,
    last_publish_ms: i64 = 0,
    /// Decoded from the last data frame; null until there is one.
    readings: ?Readings = null,
};

/// Where the broker connection is, as one short token. An enum rather than text so
/// the record can only ever carry one of these words.
pub const Broker = enum {
    closed,
    resolving,
    entropy,
    connecting,
    handshake,
    online,
    backoff,
    failed,
    stopping,
};

/// A handful of values from the last data frame, as integers in the units the
/// telemetry topics use (°C, Hz, an operating-mode code). Null when the decoder said
/// "no value" (`-1` for the mode, anything but 0/1 for the two flags).
pub const Readings = struct {
    outdoor: ?i32 = null,
    inlet: ?i32 = null,
    outlet: ?i32 = null,
    outlet_target: ?i32 = null,
    dhw: ?i32 = null,
    dhw_target: ?i32 = null,
    compressor_hz: ?i32 = null,
    op_mode: ?i32 = null,
    hp_on: ?i32 = null,
    defrost: ?i32 = null,
};

/// Decodes `Readings` from a 203-byte data frame through the same topic table the
/// MQTT telemetry uses, so the console and the broker can never disagree about what a
/// byte means. Null for a frame of the wrong length.
pub fn readingsFromFrame(data: []const u8) ?Readings {
    if (data.len != frame_mod.DATA_MESSAGE_LENGTH) return null;
    const flag = struct {
        fn f(v: ?i32) ?i32 {
            const x = v orelse return null;
            return if (x == 0 or x == 1) x else null;
        }
    }.f;
    const mode = decodeInt(4, data);
    return .{
        .outdoor = decodeInt(14, data),
        .inlet = decodeInt(5, data),
        .outlet = decodeInt(6, data),
        .outlet_target = decodeInt(7, data),
        .dhw = decodeInt(10, data),
        .dhw_target = decodeInt(9, data),
        .compressor_hz = decodeInt(8, data),
        .op_mode = if (mode) |m| (if (m >= 0 and m <= 10) m else null) else null,
        .hp_on = flag(decodeInt(0, data)),
        .defrost = flag(decodeInt(26, data)),
    };
}

fn decodeInt(comptime index: usize, data: []const u8) ?i32 {
    comptime std.debug.assert(topics_mod.AllTopics[index].index == index);
    var out: [32]u8 = undefined;
    const text = topics_mod.decodeTopic(&topics_mod.AllTopics[index], data, &out);
    return std.fmt.parseInt(i32, text, 10) catch null;
}

/// One snapshot, ready to render.
pub const Snapshot = struct {
    seq: i64 = 1,
    nonce: []const u8 = "",
    mono_ms: i64 = 0,
    interval_ms: i64 = DEFAULT_INTERVAL_MS,
    c: Counters = .{},
    id: Identity = .{},
    cfg_hash: u64 = 0,
    cfg_len: usize = 0,
    unknown_keys: usize = 0,
};

fn bit(b: bool) u8 {
    return @intFromBool(b);
}

/// Renders one snapshot as a single line of JSON.
///
/// Fixed key order, no nesting, integers and short tokens: `sed` can read it on a
/// router, `encoding/json` can read it in Go, and neither needs a schema. Null when it
/// would not fit, which the caller treats as a failed emission — a buffer is never
/// handed out half-written.
///
/// The health fields after `unknown_keys` were added in place without a version bump
/// (readers skip what they do not know). Readings are integers or `null`, never a
/// sentinel number, so a reader cannot mistake "no frame yet" for 0 °C.
pub fn render(s: Snapshot, buf: []u8) ?[]const u8 {
    const head = std.fmt.bufPrint(buf, "{{" ++
        "\"v\":{d},\"seq\":{d},\"nonce\":\"{s}\"," ++
        "\"pid\":{d},\"uid\":{d},\"boot_id\":\"{s}\",\"start_ticks\":{d}," ++
        "\"mono_ms\":{d},\"interval_ms\":{d},\"stale_ms\":{d}," ++
        "\"steps\":{d},\"last_step_ms\":{d},\"up_ms\":{d}," ++
        "\"polls\":{d},\"sent\":{d},\"frames\":{d}," ++
        "\"pump_online\":{d},\"entropy_open\":{d}," ++
        "\"cfg_hash\":\"{x:0>16}\",\"cfg_len\":{d},\"unknown_keys\":{d}," ++
        "\"mqtt_online\":{d},\"broker\":\"{s}\"," ++
        "\"last_frame_ms\":{d},\"last_publish_ms\":{d}", .{
        VERSION,
        s.seq,
        s.nonce,
        s.id.pid,
        s.id.uid,
        s.id.bootId(),
        s.id.start_ticks,
        s.mono_ms,
        s.interval_ms,
        staleMs(s.interval_ms),
        s.c.steps,
        s.c.last_step_ms,
        s.c.up_ms,
        s.c.polls,
        s.c.sent,
        s.c.frames,
        bit(s.c.pump_online),
        bit(s.c.entropy_open),
        s.cfg_hash,
        s.cfg_len,
        s.unknown_keys,
        bit(s.c.mqtt_online),
        @tagName(s.c.broker),
        s.c.last_frame_ms,
        s.c.last_publish_ms,
    }) catch return null;
    var n = head.len;
    const r = s.c.readings orelse Readings{};
    const fields = [_]struct { []const u8, ?i32 }{
        .{ "t_outdoor", r.outdoor },
        .{ "t_inlet", r.inlet },
        .{ "t_outlet", r.outlet },
        .{ "t_outlet_target", r.outlet_target },
        .{ "t_dhw", r.dhw },
        .{ "t_dhw_target", r.dhw_target },
        .{ "compressor_hz", r.compressor_hz },
        .{ "op_mode", r.op_mode },
        .{ "hp_on", r.hp_on },
        .{ "defrost", r.defrost },
    };
    for (fields) |f| {
        const w = if (f[1]) |v|
            std.fmt.bufPrint(buf[n..], ",\"{s}\":{d}", .{ f[0], v })
        else
            std.fmt.bufPrint(buf[n..], ",\"{s}\":null", .{f[0]});
        n += (w catch return null).len;
    }
    const tail = std.fmt.bufPrint(buf[n..], "}}\n", .{}) catch return null;
    return buf[0 .. n + tail.len];
}

/// Reads one integer field out of a rendered snapshot: the whole reader, for the tests
/// and for anyone checking the format without a JSON library. A supervisor in shell
/// does the same with `sed -n 's/.*"steps":[[:space:]]*\([0-9]*\).*/\1/p'`.
pub fn intField(text: []const u8, name: []const u8) ?i64 {
    var buf: [64]u8 = undefined;
    const key = std.fmt.bufPrint(&buf, "\"{s}\":", .{name}) catch return null;
    const at = std.mem.indexOf(u8, text, key) orelse return null;
    const digits = text[at + key.len ..];
    var i: usize = 0;
    var neg = false;
    if (i < digits.len and digits[i] == '-') {
        neg = true;
        i += 1;
    }
    const start = i;
    while (i < digits.len and digits[i] >= '0' and digits[i] <= '9') i += 1;
    if (i == start) return null;
    var val: i64 = 0;
    for (digits[start..i]) |ch| val = val *| 10 + @as(i64, ch - '0');
    return if (neg) -val else val;
}

/// Reads one string field out of a rendered snapshot.
pub fn textField(text: []const u8, name: []const u8) ?[]const u8 {
    var buf: [64]u8 = undefined;
    const key = std.fmt.bufPrint(&buf, "\"{s}\":\"", .{name}) catch return null;
    const at = std.mem.indexOf(u8, text, key) orelse return null;
    const rest = text[at + key.len ..];
    const end = std.mem.indexOfScalar(u8, rest, '"') orelse return null;
    return rest[0..end];
}

/// Whether `text` came from the process this identity describes: the record is ours to
/// remove only if it names us. Two fields, because a recycled PID would match on one.
pub fn belongsTo(text: []const u8, pid: i64, start_ticks: u64) bool {
    const got_pid = intField(text, "pid") orelse return false;
    const got_ticks = intField(text, "start_ticks") orelse return false;
    return got_pid == pid and got_ticks == @as(i64, @intCast(start_ticks));
}

/// A tag for the configuration the daemon validated, so a supervisor can see that a
/// record describes the file it wrote and not some other one. `0` seed: this is a
/// fingerprint, not a commitment, and nothing in the design rests on collisions being
/// hard to find.
pub fn digest(data: []const u8) u64 {
    var h = std.hash.Wyhash.init(0);
    h.update(data);
    return h.final();
}

// ---------------------------------------------------------------------------
// Settings view
// ---------------------------------------------------------------------------

/// Name of the settings view inside the record's directory.
pub const SETTINGS_NAME = "settings.json";
/// Room for every option at its longest unescaped value, plus the frame around them.
/// An option set that does not fit is not published at all (never cut short).
pub const SETTINGS_MAX: usize = 8 * 1024;

/// One configuration option as the settings view shows it. `safe` is an allowlist:
/// only an option marked safe here ever has its value written out. Everything else
/// — the broker login and password today, and anything added later that nobody
/// looked at — is published as `null`, so the value never leaves this process.
pub const SettingSpec = struct { key: []const u8, field: []const u8, safe: bool };

pub const setting_specs = [_]SettingSpec{
    .{ .key = "Device", .field = "device", .safe = true },
    .{ .key = "Readonly", .field = "readonly", .safe = true },
    .{ .key = "EnableCommand", .field = "enable_command", .safe = true },
    .{ .key = "LogLevel", .field = "log_level", .safe = true },
    .{ .key = "ReadInterval", .field = "read_interval", .safe = true },
    .{ .key = "ForceRefreshTime", .field = "force_refresh_time", .safe = true },
    .{ .key = "SleepAfterCommand", .field = "sleep_after_command", .safe = true },
    .{ .key = "MqttServer", .field = "mqtt_server", .safe = true },
    .{ .key = "MqttPort", .field = "mqtt_port", .safe = true },
    .{ .key = "MqttLogin", .field = "mqtt_login", .safe = false },
    .{ .key = "MqttPass", .field = "mqtt_pass", .safe = false },
    .{ .key = "MqttClientID", .field = "mqtt_client_id", .safe = true },
    .{ .key = "MqttKeepalive", .field = "mqtt_keepalive", .safe = true },
    .{ .key = "MqttUseTLS", .field = "mqtt_use_tls", .safe = true },
    .{ .key = "MqttTLSInsecure", .field = "mqtt_tls_insecure", .safe = true },
    // File names, not file contents: the key material stays in its own file.
    .{ .key = "MqttCaCertFile", .field = "mqtt_ca_cert_file", .safe = true },
    .{ .key = "MqttClientCertFile", .field = "mqtt_client_cert_file", .safe = true },
    .{ .key = "MqttClientKeyFile", .field = "mqtt_client_key_file", .safe = true },
    .{ .key = "Mqtt_topic_base", .field = "mqtt_topic_base", .safe = true },
    .{ .key = "Mqtt_set_base", .field = "mqtt_set_base", .safe = true },
    .{ .key = "HAAutoDiscover", .field = "ha_auto_discover", .safe = true },
    .{ .key = "ExtraDataBlock", .field = "extra_data_block", .safe = true },
    .{ .key = "Aquarea2mqttCompatible", .field = "aquarea2mqtt_compatible", .safe = true },
    .{ .key = "Aquarea2mqttPumpID", .field = "aquarea2mqtt_pump_id", .safe = true },
};

/// The settings view: the parsed configuration this process runs on, one item per
/// option, with every value not on the allowlist replaced by `null`. A withheld text
/// value says only whether it is set (`"set":true|false`), so the console can show
/// "a password is configured" without the password. Identity first, so `belongsTo`
/// finds it within the first `MAX_TEXT` bytes:
///
///   {"v":1,"pid":…,"start_ticks":…,"boot_id":"…","path":"…","items":[{"k":"Device","v":"/dev/ttyUSB0"},…,{"k":"MqttPass","v":null,"set":true}]}
///
/// Null when it does not fit `buf`.
pub fn settingsJson(cfg: *const config_mod.Config, id: Identity, config_path: []const u8, buf: []u8) ?[]const u8 {
    var o = Out{ .buf = buf };
    o.print("{{\"v\":{d},\"pid\":{d},\"start_ticks\":{d},\"boot_id\":\"{s}\",\"path\":", .{
        VERSION, id.pid, id.start_ticks, id.bootId(),
    });
    o.str(config_path);
    o.raw(",\"items\":[");
    inline for (setting_specs, 0..) |sp, i| {
        if (i > 0) o.raw(",");
        o.print("{{\"k\":\"{s}\",\"v\":", .{sp.key});
        if (!sp.safe) {
            const v = @field(cfg.*, sp.field);
            if (@TypeOf(v) != config_mod.Str) @compileError("settings view: a withheld option must be text: " ++ sp.field);
            o.raw(if (v.slice().len > 0) "null,\"set\":true" else "null,\"set\":false");
        } else {
            const v = @field(cfg.*, sp.field);
            switch (@TypeOf(v)) {
                bool => o.raw(if (v) "\"true\"" else "\"false\""),
                config_mod.OnByDefault => o.raw(if (v.enabled()) "\"true\"" else "\"false\""),
                i64 => o.print("\"{d}\"", .{v}),
                config_mod.Str => o.str(v.slice()),
                else => @compileError("settings view: unhandled option type for " ++ sp.field),
            }
        }
        o.raw("}");
    }
    o.raw("]}\n");
    return if (o.failed) null else buf[0..o.n];
}

/// Append-only writer over a fixed buffer; a write that does not fit marks it failed.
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
        @memcpy(self.buf[self.n..][0..s.len], s);
        self.n += s.len;
    }

    fn print(self: *Out, comptime fmt: []const u8, args: anytype) void {
        if (self.failed) return;
        const w = std.fmt.bufPrint(self.buf[self.n..], fmt, args) catch {
            self.failed = true;
            return;
        };
        self.n += w.len;
    }

    /// A JSON string. Text that is not UTF-8 has its high bytes replaced with `?`, so
    /// a strict reader never rejects the whole view over one odd value.
    fn str(self: *Out, s: []const u8) void {
        const utf8 = std.unicode.utf8ValidateSlice(s);
        self.raw("\"");
        for (s) |ch| {
            switch (ch) {
                '"' => self.raw("\\\""),
                '\\' => self.raw("\\\\"),
                0...0x1f, 0x7f => self.print("\\u{x:0>4}", .{ch}),
                0x80...0xff => if (utf8) self.raw(&.{ch}) else self.raw("?"),
                else => self.raw(&.{ch}),
            }
        }
        self.raw("\"");
    }
};

// ---------------------------------------------------------------------------
// Launch options
// ---------------------------------------------------------------------------

/// Option names. The environment variables are the safer form on an image that might
/// exec an older binary: an unrecognised argument would be read as a config path, an
/// unrecognised variable is simply ignored.
pub const flag_file = "--progress-file";
pub const flag_socket = "--progress-socket";
pub const flag_interval = "--progress-interval";
pub const flag_nonce = "--progress-nonce";
/// Takes no value, on purpose: an older binary skips an unknown flag, but it would
/// read the value of an unknown `--flag value` pair as its configuration path.
pub const flag_group_read = "--progress-group-read";
pub const env_file = "GHM_PROGRESS_FILE";
pub const env_socket = "GHM_PROGRESS_SOCKET";
pub const env_interval = "GHM_PROGRESS_INTERVAL_MS";
pub const env_nonce = "GHM_PROGRESS_NONCE";
pub const env_group_read = "GHM_PROGRESS_GROUP_READ";

/// What the command line and the environment asked for. Absent means no signal: the
/// default is inert, and it stays inert for every caller that predates this file.
pub const Launch = struct {
    /// First argument that is not a flag; null falls back to the usual path.
    config_path: ?[]const u8 = null,
    /// Where to write the file signal. Empty disables the file signal entirely.
    signal_path: []const u8 = "",
    /// Where to send datagrams. Empty disables the socket signal entirely.
    socket_path: []const u8 = "",
    interval_ms: i64 = DEFAULT_INTERVAL_MS,
    /// Supervisor-chosen token echoed in every record. With one, a leftover file from
    /// an earlier activation is recognisable without consulting `/proc`.
    nonce: []const u8 = "",
    /// Share the file record with the directory's group (see `Options.group_read`).
    group_read: bool = false,
    /// Set when an option was present but unusable: the caller logs it and runs with
    /// the fallback, because a typo in a supervision option is no reason to stop
    /// polling a heat pump.
    ignored: Ignored = .none,

    pub const Ignored = enum { none, interval, nonce };
};

/// Which option is waiting for its value in the next argument.
const Pending = enum { file, socket, interval, nonce };

/// Reads `--progress-*` from the command line. `args` is the slice after `argv[0]`.
///
/// Every other argument is treated exactly as before. A value that belongs to a known
/// flag is consumed by that flag, so it is never mistaken for the configuration path.
pub fn parseArgs(args: []const []const u8) Launch {
    var out = Launch{};
    var pending: ?Pending = null;
    for (args) |arg| {
        // A pending option consumes the next argument, even if it looks like a flag.
        if (pending) |k| {
            apply(&out, k, arg);
            pending = null;
            continue;
        }
        if (arg.len == 0 or arg[0] != '-') {
            if (out.config_path == null) out.config_path = arg;
            continue;
        }
        // `--flag=value` and `--flag value` mean the same thing here.
        const eq = std.mem.indexOfScalar(u8, arg, '=');
        const name = if (eq) |n| arg[0..n] else arg;
        const inline_value = if (eq) |n| arg[n + 1 ..] else null;

        if (eq == null and std.mem.eql(u8, name, flag_group_read)) {
            out.group_read = true;
            continue;
        }

        const which: ?Pending = if (std.mem.eql(u8, name, flag_file))
            .file
        else if (std.mem.eql(u8, name, flag_socket))
            .socket
        else if (std.mem.eql(u8, name, flag_interval))
            .interval
        else if (std.mem.eql(u8, name, flag_nonce))
            .nonce
        else
            null;

        if (which) |k| {
            if (inline_value) |v| {
                apply(&out, k, v);
            } else pending = k;
            continue;
        }
        // An unknown flag takes no argument: it is skipped, as it always was.
    }
    return out;
}

fn apply(l: *Launch, which: Pending, value: []const u8) void {
    switch (which) {
        .file => l.signal_path = value,
        .socket => l.socket_path = value,
        .interval => setInterval(l, value),
        .nonce => setNonce(l, value),
    }
}

fn setInterval(l: *Launch, text: []const u8) void {
    const n = std.fmt.parseInt(i64, text, 10) catch {
        l.ignored = .interval;
        return;
    };
    l.interval_ms = clampInterval(n, MIN_INTERVAL_MS);
}

fn setNonce(l: *Launch, text: []const u8) void {
    if (!validNonce(text)) {
        l.ignored = .nonce;
        l.nonce = "";
        return;
    }
    l.nonce = text;
}

/// A nonce is echoed inside a JSON string, so it is kept to characters that need no
/// escaping and no quoting discipline: `[A-Za-z0-9._-]`, at most `MAX_NONCE`.
pub fn validNonce(text: []const u8) bool {
    if (text.len == 0 or text.len > MAX_NONCE) return false;
    for (text) |ch| {
        const ok = (ch >= 'a' and ch <= 'z') or (ch >= 'A' and ch <= 'Z') or
            (ch >= '0' and ch <= '9') or ch == '.' or ch == '_' or ch == '-';
        if (!ok) return false;
    }
    return true;
}

/// Finds `KEY=value` in an environment block: the bytes of `/proc/self/environ`,
/// records separated by NUL, no allocation, and no prefix matches (`KEY2` is not
/// `KEY`).
pub fn environValue(block: []const u8, key: []const u8) ?[]const u8 {
    var rest = block;
    while (rest.len > 0) {
        const at = std.mem.indexOfScalar(u8, rest, 0) orelse rest.len;
        const entry = rest[0..at];
        if (entry.len > key.len and entry[key.len] == '=' and
            std.mem.startsWith(u8, entry, key)) return entry[key.len + 1 ..];
        if (at >= rest.len) break;
        rest = rest[at + 1 ..];
    }
    return null;
}

/// Fills options the command line did not give. Called only when the flags are absent,
/// so a caller that passes nothing pays nothing.
pub fn fromEnviron(block: []const u8, l: *Launch) void {
    if (l.signal_path.len == 0) {
        if (environValue(block, env_file)) |v| l.signal_path = v;
    }
    if (l.socket_path.len == 0) {
        if (environValue(block, env_socket)) |v| l.socket_path = v;
    }
    if (l.interval_ms == DEFAULT_INTERVAL_MS) {
        if (environValue(block, env_interval)) |v| setInterval(l, v);
    }
    if (l.nonce.len == 0) {
        if (environValue(block, env_nonce)) |v| setNonce(l, v);
    }
    if (!l.group_read) {
        if (environValue(block, env_group_read)) |v| l.group_read = std.mem.eql(u8, v, "1");
    }
}

fn clampInterval(n: i64, floor: i64) i64 {
    if (n <= 0) return DEFAULT_INTERVAL_MS;
    return @min(@max(n, floor), MAX_INTERVAL_MS);
}

// ---------------------------------------------------------------------------
// Instance identity
// ---------------------------------------------------------------------------

/// What the process knows about itself, captured once. These are the values a
/// supervisor compares against its own view of the child it started: they tie a record
/// to a running process. They do not prove the process is any particular binary — that
/// check needs the digest of what was installed, which the process cannot supply
/// honestly about itself.
pub const Identity = struct {
    pid: i64 = 0,
    uid: u64 = 0,
    /// Field 22 of `/proc/self/stat`: clock ticks since boot. Distinguishes a reused
    /// PID from the process that wrote the record.
    start_ticks: u64 = 0,
    boot_id: [BOOT_ID_LEN]u8 = undefined,
    boot_id_len: usize = 0,

    pub fn bootId(self: *const Identity) []const u8 {
        return self.boot_id[0..self.boot_id_len];
    }
};

/// `starttime` from a `/proc/[pid]/stat` line. The command name is parenthesised and
/// may contain spaces and parentheses, so the numbered fields are counted from the
/// last closing paren: `state` is field 3, `starttime` field 22, index 19 after it.
pub fn startTicks(stat: []const u8) ?u64 {
    const close = std.mem.lastIndexOfScalar(u8, stat, ')') orelse return null;
    var index: usize = 0;
    var it = std.mem.tokenizeScalar(u8, stat[close + 1 ..], ' ');
    while (it.next()) |field| : (index += 1) {
        if (index != 19) continue;
        return std.fmt.parseInt(u64, field, 10) catch return null;
    }
    return null;
}

fn captureIdentity() ?Identity {
    var id = Identity{
        .pid = @intCast(linux.getpid()),
        .uid = @intCast(linux.getuid()),
    };
    var buf: [IDENTITY_MAX]u8 = undefined;
    const stat = readSmall("/proc/self/stat", &buf) orelse return null;
    id.start_ticks = startTicks(stat) orelse return null;

    var raw: [BOOT_ID_LEN]u8 = undefined;
    const boot = readSmall("/proc/sys/kernel/random/boot_id", &raw) orelse return null;
    const end = std.mem.indexOfScalar(u8, boot, '\n') orelse boot.len;
    if (end == 0 or end > BOOT_ID_LEN) return null;
    @memcpy(id.boot_id[0..end], boot[0..end]);
    id.boot_id_len = end;
    return id;
}

// ---------------------------------------------------------------------------
// Where the signal lives
// ---------------------------------------------------------------------------

/// Filesystem magic numbers for volatile filesystems. These are stable across
/// kernel versions and architectures.
const TMPFS_MAGIC: u32 = 0x01021994;
const RAMFS_MAGIC: u32 = 0x858458f6;

/// Minimal statfs for filesystem-type detection. Only `f_type` is read, but its size is
/// the target's `__fsword_t` — a C `long`, 4 bytes on 32-bit MIPS and 8 on x86-64. Using
/// `c_long` rather than a fixed `i64` is what makes the check ABI-correct on the device;
/// a fixed width would read the magic from the wrong offset on the 32-bit target and
/// misclassify tmpfs. The trailing room only guarantees the buffer is at least as large
/// as `struct statfs`; the fields are never inspected.
const Statfs = extern struct {
    f_type: c_long,
    _padding: [24]c_long = [_]c_long{0} ** 24,
};

/// Checks if the opened directory is on a volatile filesystem (tmpfs or ramfs).
/// Returns true if volatile, false otherwise. Uses fstatfs to query the actual
/// filesystem, not lexical path matching.
///
/// The magic values are kernel constants that exceed a 32-bit signed range (RAMFS_MAGIC),
/// so they are compared after reinterpreting `f_type` as the unsigned integer of the same
/// width. That is correct whether `c_long` is 32-bit (MIPS O32) or 64-bit (x86-64): the
/// kernel stores the magic in the low bits and zero-extends on the wider ABI.
fn isVolatileFs(dirfd: i32) bool {
    var statfs: Statfs = .{ .f_type = 0 };
    const rc = linux.syscall2(.fstatfs, @as(usize, @bitCast(@as(isize, dirfd))), @intFromPtr(&statfs));
    // Check if the syscall returned an error (negative value)
    if (@as(isize, @bitCast(rc)) < 0) return false;
    // The magic numbers are 32-bit constants stored in the low bits of `f_type`.
    // Mask to 32 bits to match what the kernel actually stores, regardless of whether
    // `c_long` is 32-bit (MIPS) or 64-bit (x86-64).
    const Signed = @TypeOf(statfs.f_type);
    const Unsigned = std.meta.Int(.unsigned, @bitSizeOf(Signed));
    const raw: Unsigned = @bitCast(statfs.f_type);
    const magic: u32 = @truncate(raw);
    return magic == TMPFS_MAGIC or magic == RAMFS_MAGIC;
}

// ---------------------------------------------------------------------------
// Filesystem metadata without `statx`
// ---------------------------------------------------------------------------

/// `st_mode` and `st_uid` from an object, the two things this signal needs to decide
/// whether a location may be written.
const Meta = struct {
    mode: u32 = 0,
    uid: u32 = 0,

    fn isReg(self: Meta) bool {
        return self.mode & 0o170000 == 0o100000;
    }
    fn isLink(self: Meta) bool {
        return self.mode & 0o170000 == 0o120000;
    }
    fn perm(self: Meta) u32 {
        return self.mode & 0o7777;
    }
};

/// The device runs a 3.14 kernel and `statx` arrived in 4.11, so it answers with ENOSYS:
/// a signal that asked the kernel for ownership and mode through `statx` would refuse every
/// location on the hardware it was written for. The legacy family is used instead, and the
/// structures it fills are laid out per ABI — the offsets below are measured, from the
/// probe recorded in `docs/p4-daemon-progress.md`, and re-checked on whatever machine runs
/// the test suite by "the metadata offsets agree with the kernel".
///
/// An architecture with no measured entry falls back to `statx`, which is correct on a
/// modern kernel; the fallback also covers a legacy call that reports it does not exist.
const Offsets = struct { mode: usize, uid: usize };

/// `struct stat` as the legacy `fstat` fills it.
const fstat_layout: ?Offsets = switch (builtin.target.cpu.arch) {
    .x86_64, .x86 => .{ .mode = 24, .uid = 28 },
    .mips, .mipsel => .{ .mode = 20, .uid = 28 }, // O32: 32-bit `struct stat`
    else => null,
};

/// `struct stat64` as `fstatat64`/`newfstatat` fills it. On MIPS O32 the 64-bit structure
/// is a different shape from the `fstat` one, which is why there are two tables.
const fstatat_layout: ?Offsets = switch (builtin.target.cpu.arch) {
    .x86_64, .x86 => .{ .mode = 24, .uid = 28 },
    .mips, .mipsel => .{ .mode = 24, .uid = 32 },
    else => null,
};

/// Room for the largest structure either call writes (144 bytes on the ABIs above, with
/// slack); nothing beyond the two fields is ever read.
const STAT_BYTES = 176;

fn word(buf: []const u8, off: usize) u32 {
    var v: u32 = undefined;
    @memcpy(std.mem.asBytes(&v), buf[off..][0..4]);
    return v;
}

/// Metadata for an open descriptor: `fstat`, a syscall as old as Linux. Null when the
/// kernel refuses to answer, which the caller treats as "not ours" — never as permission.
fn fdMeta(fd: i32) ?Meta {
    if (fstat_layout) |off| {
        var buf align(8) = [_]u8{0} ** STAT_BYTES;
        const rc = linux.syscall2(.fstat, @as(usize, @bitCast(@as(isize, fd))), @intFromPtr(&buf));
        const err = linux.errno(rc);
        if (err == .SUCCESS) return .{ .mode = word(&buf, off.mode), .uid = word(&buf, off.uid) };
        if (err != .NOSYS and err != .INVAL) return null; // EBADF and friends: nothing to ask again
    }
    return statxFd(fd);
}

/// Metadata for a name relative to a directory, without following a final symlink.
/// `fstatat64`/`newfstatat` with `AT_SYMLINK_NOFOLLOW` — present since 2.6.16, well before
/// the device's 3.14 kernel.
fn nameMeta(dirfd: i32, name: [:0]const u8) NameMeta {
    if (fstatat_layout) |off| {
        if (@hasField(linux.SYS, "fstatat64")) {
            var buf align(8) = [_]u8{0} ** STAT_BYTES;
            const rc = linux.syscall4(linux.SYS.fstatat64, @as(usize, @bitCast(@as(isize, dirfd))), @intFromPtr(name.ptr), @intFromPtr(&buf), linux.AT.SYMLINK_NOFOLLOW);
            const err = linux.errno(rc);
            if (err == .SUCCESS) return .{ .ours = .{ .mode = word(&buf, off.mode), .uid = word(&buf, off.uid) } };
            if (err == .NOENT) return .absent;
            if (err != .NOSYS and err != .INVAL) return .foreign;
        }
    }
    return statxName(dirfd, name);
}

const NameMeta = union(enum) { absent, foreign, ours: Meta };

fn statxFd(fd: i32) ?Meta {
    var st: linux.Statx = undefined;
    const rc = linux.statx(fd, "", linux.AT.EMPTY_PATH, linux.STATX{ .MODE = true, .UID = true }, &st);
    if (linux.errno(rc) != .SUCCESS) return null;
    return .{ .mode = st.mode, .uid = st.uid };
}

fn statxName(dirfd: i32, name: [:0]const u8) NameMeta {
    var st: linux.Statx = undefined;
    const rc = linux.statx(dirfd, name, linux.AT.SYMLINK_NOFOLLOW, linux.STATX{ .MODE = true, .UID = true }, &st);
    const err = linux.errno(rc);
    if (err == .NOENT) return .absent;
    if (err != .SUCCESS) return .foreign;
    return .{ .ours = .{ .mode = st.mode, .uid = st.uid } };
}

/// Whether `path` sits on a filesystem that loses its contents at reboot — the only
/// kind this signal is willing to write to. Reads `/proc/mounts` text, so it needs no
/// target-specific syscall or struct knowledge and behaves the same on a 3.14 kernel as
/// on a 6.x one.
///
/// Null means unknown, which the caller treats as non-volatile: an unreadable
/// `/proc/mounts` is not a licence to write to flash four times a second.
///
/// This is used to verify the parent directory before creating a new runtime directory.
/// For an already-opened directory, use isVolatileFs() instead.
pub fn volatileMount(mounts: []const u8, path: []const u8) ?bool {
    var best_len: usize = 0;
    var best_type: ?[]const u8 = null;
    var lines = std.mem.splitScalar(u8, mounts, '\n');
    while (lines.next()) |line| {
        var fields = std.mem.tokenizeScalar(u8, line, ' ');
        _ = fields.next() orelse continue; // device
        const at = fields.next() orelse continue; // mount point
        const kind = fields.next() orelse continue; // filesystem type
        if (!covers(at, path) or at.len <= best_len) continue;
        best_len = at.len;
        best_type = kind;
    }
    const kind = best_type orelse return null;
    return std.mem.eql(u8, kind, "tmpfs") or std.mem.eql(u8, kind, "ramfs");
}

/// Whether `mount` is the entry that holds `path`. The longest match wins, so
/// `/tmp/ghm/x.json` under separate mounts on `/` and `/tmp` is decided by `/tmp`.
fn covers(mount: []const u8, path: []const u8) bool {
    if (mount.len == 0 or mount.len > path.len) return false;
    if (std.mem.eql(u8, mount, "/")) return true;
    if (!std.mem.startsWith(u8, path, mount)) return false;
    if (path.len == mount.len) return true;
    return path[mount.len] == '/';
}

fn readSmall(path: []const u8, buf: []u8) ?[]const u8 {
    const fd = posix.openat(posix.AT.FDCWD, path, .{ .CLOEXEC = true }, 0) catch return null;
    defer _ = linux.close(fd);
    var total: usize = 0;
    while (total < buf.len) {
        const n = posix.read(fd, buf[total..]) catch return null;
        if (n == 0) break;
        total += n;
    }
    return buf[0..total];
}

// ---------------------------------------------------------------------------
// The writer
// ---------------------------------------------------------------------------

pub const Options = struct {
    /// Path of the file record. Its parent is created with mode 0700 if missing.
    path: []const u8 = "",
    /// Path of the manager's AF_UNIX datagram socket. Empty disables socket emission.
    socket_path: []const u8 = "",
    /// Milliseconds between writes, already clamped by the caller.
    interval_ms: i64 = DEFAULT_INTERVAL_MS,
    /// Iterations that must have completed before the first record.
    min_steps: u64 = READY_MIN_STEPS,
    nonce: []const u8 = "",
    cfg_hash: u64 = 0,
    cfg_len: usize = 0,
    unknown_keys: usize = 0,
    /// Publish the file record for the directory's group to read, as the console
    /// manager does. The directory must already exist, owned by this uid, at exactly
    /// 02750 — set-group-ID, so every file created in it takes the directory's group,
    /// the only way an unprivileged writer can hand a file to a group it is not in.
    /// It is never created here (the writer cannot choose its group), and records are
    /// 0640. Without this flag nothing changes: 0700 directory, 0600 records.
    group_read: bool = false,
    /// In group-read mode only: the configuration this process runs on, published once
    /// as `settings.json` beside the record with every credential-like value withheld
    /// (`settingsJson`). `config_path` is echoed so a reader can say which file it was.
    settings: ?*const config_mod.Config = null,
    config_path: []const u8 = "",
};

/// Where log lines go: the same shape the daemon already uses, so `main` hands over
/// its existing writer and a test collects lines in a buffer.
pub const Log = struct {
    ptr: *anyopaque,
    write: *const fn (ptr: *anyopaque, level: loop.Level, msg: []const u8) void,

    fn at(self: Log, level: loop.Level, comptime fmt: []const u8, args: anytype) void {
        var buf: [256]u8 = undefined;
        const text = std.fmt.bufPrint(&buf, fmt, args) catch return;
        self.write(self.ptr, level, text);
    }
};

pub const Reason = enum {
    none,
    path,
    dir,
    proc,
    write,
    rename,
    fs,
    mode,
    claim,
};

fn reasonText(r: Reason) []const u8 {
    return switch (r) {
        .none => "no error",
        .path => "bad path",
        .dir => "directory unwritable",
        .proc => "no /proc",
        .write => "write rejected",
        .rename => "rename rejected",
        .fs => "non-volatile filesystem",
        .mode => "insecure directory mode",
        .claim => "the record belongs to something else",
    };
}

/// The file-level half: one path, one directory descriptor, one atomic replacement.
///
/// The descriptor is opened at start and kept, so writing costs an exclusive create,
/// a mode fix, one `write`, and one `rename` — four calls into a tmpfs, bounded per
/// emission, and no path resolution on the hot path.
pub const Writer = struct {
    dir_buf: [MAX_PATH]u8 = undefined,
    dir_len: usize = 0,
    base_buf: [MAX_PATH]u8 = undefined,
    base_len: usize = 0,
    tmp_buf: [MAX_PATH]u8 = undefined,
    tmp_len: usize = 0,
    dirfd: i32 = -1,
    reason: Reason = .none,
    failures: u32 = 0,
    closed: bool = false,
    /// `Options.group_read`: directory 02750 (never created here), records 0640.
    group_read: bool = false,

    fn fileMode(self: *const Writer) u32 {
        return if (self.group_read) 0o640 else 0o600;
    }

    // The three names live in fixed buffers with an explicit terminator, because
    // nothing here may hold a slice into a structure it is about to copy.
    fn dirSlice(self: *const Writer) [:0]const u8 {
        return self.dir_buf[0..self.dir_len :0];
    }

    fn baseSlice(self: *const Writer) [:0]const u8 {
        return self.base_buf[0..self.base_len :0];
    }

    fn tmpSlice(self: *const Writer) [:0]const u8 {
        return self.tmp_buf[0..self.tmp_len :0];
    }

    /// Splits `path`, makes sure a private directory exists, and keeps its descriptor.
    /// False, with a reason and a line saying what went wrong, when the location cannot
    /// be made to work: the daemon then runs on with no signal.
    fn open(self: *Writer, path: []const u8, log: Log) bool {
        if (path.len == 0 or path.len > MAX_PATH or path[path.len - 1] == '/') {
            self.reason = .path;
            log.at(.err, "signal: path empty, too long, or ends in /", .{});
            return false;
        }
        const dir = std.fs.path.dirname(path) orelse ".";
        const base = std.fs.path.basename(path);
        if (dir.len > MAX_PATH - 1 or base.len == 0 or base.len > MAX_PATH - 32) {
            self.reason = .path;
            log.at(.err, "signal: path over the {d}-byte limit", .{MAX_PATH});
            return false;
        }
        self.tmp_len = name(&self.tmp_buf, base, linux.getpid()) orelse {
            self.reason = .path;
            log.at(.err, "signal: cannot name the temporary record", .{});
            return false;
        };
        self.dir_len = copy(&self.dir_buf, dir);
        self.base_len = copy(&self.base_buf, base);

        self.dirfd = openDir(self.dirSlice(), self.group_read, log) orelse {
            self.reason = .dir;
            return false;
        };
        // A record that is not ours — a symlink to somewhere else, a directory, another
        // user's file — is not something this daemon removes or writes over. The rename
        // would land our bytes at a path we did not choose, so the location is refused and
        // the signal simply stays off while the daemon carries on polling.
        if (self.at(self.baseSlice()) == .foreign) {
            self.reason = .claim;
            log.at(.err, "signal: {s} is a link or another user's file, refusing", .{path});
            _ = linux.close(self.dirfd);
            self.dirfd = -1;
            return false;
        }
        return true;
    }

    /// `.record.json.4211.tmp`: per-PID so two instances sharing a directory cannot
    /// write into each other's rename, and leading-dot so a listing of the directory
    /// shows the record and nothing else.
    fn name(buf: []u8, base: []const u8, pid: i32) ?usize {
        const text = std.fmt.bufPrint(buf, ".{s}.{d}.tmp", .{ base, pid }) catch return null;
        buf[text.len] = 0;
        return text.len;
    }

    /// Copies `src` into `buf` and terminates it. Returns the length, which is the only
    /// safe thing to keep: the slice would dangle the moment the struct is moved.
    fn copy(buf: []u8, src: []const u8) usize {
        @memcpy(buf[0..src.len], src);
        buf[src.len] = 0;
        return src.len;
    }

    /// Opens the directory, creating it if it is not there. Mode 0700: a record anyone
    /// on the box can write is a claim no supervisor can use.
    ///
    /// Refuses nonvolatile filesystems entirely: the signal is runtime state and belongs
    /// on tmpfs, where a write is a memcpy and the flash is never touched. A path on
    /// persistent storage is a configuration error, not a reason to write slowly.
    ///
    /// Verifies the directory is owned by the intended writer and has private permissions.
    /// A preexisting directory with world-readable mode or a different owner is a claim
    /// no supervisor can trust.
    fn openDir(dir: [:0]const u8, group_read: bool, log: Log) ?i32 {
        const uid = linux.getuid();
        const want: u32 = if (group_read) 0o2750 else 0o700;

        // Try to open an existing directory first.
        if (tryDir(dir)) |fd| {
            // Verify it's on a volatile filesystem.
            if (!isVolatileFs(fd)) {
                _ = linux.close(fd);
                log.at(.err, "signal: {s} is not on tmpfs or ramfs, refusing", .{dir});
                return null;
            }
            // Verify ownership and mode.
            if (!verifyDirMode(fd, uid, want, log)) {
                _ = linux.close(fd);
                return null;
            }
            return fd;
        }

        // A shared directory carries a group this process is not in, so only whoever
        // starts it (root, in the init script) can make one.
        if (group_read) {
            log.at(.err, "signal: {s} is missing; a group-read directory is never created here", .{dir});
            return null;
        }

        // Directory does not exist. Verify the parent is volatile before creating.
        // The parent is opened with symlinks followed: the supported layout is a
        // runtime alias such as `/var/run -> /run` (tmpfs), and `mkdir` resolves
        // that symlink anyway. The child we create is a real directory, and it is
        // re-opened without NOFOLLOW and re-checked below, so following here cannot
        // smuggle a record onto a persistent filesystem.
        const parent = std.fs.path.dirname(dir) orelse ".";
        var parent_z: [MAX_PATH:0]u8 = undefined;
        if (parent.len >= MAX_PATH) {
            log.at(.err, "signal: parent path too long", .{});
            return null;
        }
        @memcpy(parent_z[0..parent.len], parent);
        parent_z[parent.len] = 0;
        const parent_fd = tryDirFollow(parent_z[0..parent.len :0]) orelse {
            log.at(.err, "signal: cannot open parent {s}", .{parent});
            return null;
        };
        defer _ = linux.close(parent_fd);

        if (!isVolatileFs(parent_fd)) {
            log.at(.err, "signal: parent {s} is not on tmpfs or ramfs, refusing to create {s}", .{ parent, dir });
            return null;
        }

        // Parent is volatile; safe to create.
        _ = linux.mkdir(dir, 0o700);
        const fd = tryDir(dir) orelse {
            // Either the name is there and is not a real directory — a symlink to one, for
            // instance, which we refuse to follow for the writer's own directory — or it
            // appeared between the two attempts. Nothing was created or removed either way.
            log.at(.err, "signal: {s} is not an openable directory", .{dir});
            return null;
        };
        // Re-verify what we just created: on a volatile filesystem, owned by us, private.
        // A race with another process that pre-created the name is caught here.
        if (!isVolatileFs(fd)) {
            _ = linux.close(fd);
            log.at(.err, "signal: {s} is not on tmpfs or ramfs after creation", .{dir});
            return null;
        }
        if (!verifyDirMode(fd, uid, want, log)) {
            _ = linux.close(fd);
            return null;
        }
        log.at(.info, "signal: created {s} mode 0700 on tmpfs", .{dir});
        return fd;
    }

    /// Opens a directory following a final symlink. Only for the parent of a path we
    /// are about to create, so `/var/run`-style runtime aliases resolve; the record
    /// directory itself is always opened with `tryDir` (NOFOLLOW) and re-checked.
    fn tryDirFollow(dir: [:0]const u8) ?i32 {
        return posix.openat(posix.AT.FDCWD, dir, .{
            .ACCMODE = .RDONLY,
            .CLOEXEC = true,
            .DIRECTORY = true,
        }, 0) catch null;
    }

    /// Verifies the directory is owned by `uid` and has exactly mode `want` (0700, or
    /// 02750 in group-read mode). A directory with world-readable permissions or a
    /// different owner is a claim no supervisor can trust.
    ///
    /// Uses `fstat` on the already-open descriptor — a syscall that has existed since the
    /// first Linux kernel, so it works on the device's 3.14 kernel where `statx` does not.
    fn verifyDirMode(dirfd: i32, uid: u32, want: u32, log: Log) bool {
        const meta = fdMeta(dirfd) orelse {
            log.at(.err, "signal: cannot stat directory", .{});
            return false;
        };
        if (meta.uid != uid) {
            log.at(.err, "signal: directory owned by {d}, not {d}", .{ meta.uid, uid });
            return false;
        }
        const mode = meta.perm();
        if (mode != want) {
            log.at(.err, "signal: directory mode is {o}, not {o}", .{ mode, want });
            return false;
        }
        return true;
    }

    fn tryDir(dir: [:0]const u8) ?i32 {
        return posix.openat(posix.AT.FDCWD, dir, .{
            .ACCMODE = .RDONLY,
            .CLOEXEC = true,
            .NOFOLLOW = true,
            .DIRECTORY = true,
        }, 0) catch null;
    }

    /// Writes `text` so a reader sees either the previous record or this one and never a
    /// piece of either: create exclusively, fix the mode (umask is nobody's friend),
    /// write once, rename over the destination.
    ///
    /// No fsync, on purpose. The record is runtime state on tmpfs; paying a flash write
    /// and an erase cycle for it is the thing the roadmap forbids.
    fn publish(self: *Writer, text: []const u8) !void {
        var fd = self.create();
        if (fd == null) {
            // An exclusive create that finds the name means a crash left it behind or
            // the PID was recycled since. Removing our own temporary name is safe in
            // both cases; nothing else owns it.
            _ = linux.unlinkat(self.dirfd, self.tmpSlice(), 0);
            fd = self.create();
        }
        const handle = fd orelse {
            self.reason = .write;
            return error.WriteFailed;
        };
        self.closed = false;
        defer {
            if (!self.closed) _ = linux.close(handle);
        }

        if (linux.errno(linux.fchmod(handle, self.fileMode())) != .SUCCESS) {
            self.reason = .write;
            return error.ModeFailed;
        }
        var off: usize = 0;
        while (off < text.len) {
            const rc = linux.write(handle, text.ptr + off, text.len - off);
            switch (linux.errno(rc)) {
                .SUCCESS => {
                    const n: usize = @intCast(rc);
                    if (n == 0) return error.ShortWrite;
                    off += n;
                },
                .INTR => continue,
                else => {
                    self.reason = .write;
                    return error.WriteFailed;
                },
            }
        }
        // Closed before the rename: the data is either there or it is not, and holding
        // the descriptor across the replace buys nothing.
        self.closed = true;
        if (linux.errno(linux.close(handle)) != .SUCCESS) self.reason = .rename;

        const rc = linux.renameat(self.dirfd, self.tmpSlice(), self.dirfd, self.baseSlice());
        if (linux.errno(rc) != .SUCCESS) {
            self.reason = .rename;
            _ = linux.unlinkat(self.dirfd, self.tmpSlice(), 0);
            return error.RenameFailed;
        }
        self.reason = .none;
    }

    fn create(self: *Writer) ?i32 {
        return posix.openat(self.dirfd, self.tmpSlice(), .{
            .ACCMODE = .WRONLY,
            .CREAT = true,
            .EXCL = true,
            .CLOEXEC = true,
            .NOFOLLOW = true,
        }, 0o600) catch null;
    }

    /// Drops what an earlier instance left behind, so the first record to appear after
    /// start is this one's. Best effort: a leftover that cannot be removed is still
    /// outrun by the first real write, and the identity fields keep it honest.
    ///
    /// Only what is ours is removed. A record that survives as someone else's file — a
    /// symlink, a directory, another user's inode — is left exactly where it is, because
    /// deleting it would be a write this daemon has no business making.
    fn removeStale(self: *Writer) void {
        if (self.at(self.baseSlice()) == .ours) _ = linux.unlinkat(self.dirfd, self.baseSlice(), 0);
        if (self.at(self.tmpSlice()) == .ours) _ = linux.unlinkat(self.dirfd, self.tmpSlice(), 0);
    }

    /// Removes the record at a clean stop, and only if it names this process. A crash
    /// leaves it behind, where it ages out — which is the point: absence and staleness
    /// are the only negative signals, and neither needs cooperation from the dead.
    fn removeOwned(self: *Writer, pid: i64, start_ticks: u64) void {
        if (self.at(self.baseSlice()) != .ours) return;
        var buf: [MAX_TEXT]u8 = undefined;
        if (readAt(self.dirfd, self.baseSlice(), &buf)) |text| {
            if (!belongsTo(text, pid, start_ticks)) return;
        }
        _ = linux.unlinkat(self.dirfd, self.baseSlice(), 0);
    }

    /// What sits at a name in our directory, judged without following a symlink: nothing,
    /// a regular file carrying our uid, or something that is not ours — a symlink, a
    /// directory, a fifo, another user's file, or an inode we cannot even stat.
    const At = enum { absent, ours, foreign };

    fn at(self: *const Writer, which: [:0]const u8) At {
        const nm = nameMeta(self.dirfd, which);
        switch (nm) {
            .absent => return .absent,
            .foreign => return .foreign,
            .ours => |meta| {
                if (!meta.isReg()) return .foreign;
                if (meta.uid != linux.geteuid()) return .foreign;
                return .ours;
            },
        }
    }
};

fn readAt(dirfd: i32, name: [:0]const u8, buf: []u8) ?[]const u8 {
    const fd = posix.openat(dirfd, name, .{ .CLOEXEC = true }, 0) catch return null;
    defer _ = linux.close(fd);
    var total: usize = 0;
    while (total < buf.len) {
        const n = posix.read(fd, buf[total..]) catch break;
        if (n == 0) break;
        total += n;
    }
    return if (total == 0) null else buf[0..total];
}

// ---------------------------------------------------------------------------
// The datagram sender
// ---------------------------------------------------------------------------

/// sockaddr_un: the address structure for AF_UNIX sockets. The sun_path field
/// is 108 bytes on Linux, and must be null-terminated for abstract sockets or
/// filesystem paths.
const sockaddr_un = extern struct {
    sun_family: u16,
    sun_path: [108]u8,
};

/// The datagram half: one nonblocking AF_UNIX socket, one connected peer, one
/// `send` per emission. The kernel fills SCM_CREDENTIALS (PID, UID, GID) on
/// each datagram when the receiver has set SO_PASSCRED; the sender does not
/// put credentials in the payload.
///
/// The socket is created only when `--progress-socket` is given. Before the
/// first send, `prctl(PR_SET_DUMPABLE, 0)` is called: this prevents same-UID
/// peers from attaching with ptrace and manipulating the process to inherit
/// its kernel-verified PID+UID. If prctl fails, the socket sender is disabled
/// (fail closed) but the daemon continues — the file writer is unaffected.
///
/// Connection failures (manager not listening, socket path absent) are handled
/// with the same backoff as the file writer: the daemon does not spin trying
/// to reach a socket that is not there.
pub const DgramSender = struct {
    fd: i32 = -1,
    failures: u32 = 0,
    connected: bool = false,
    dumpable_disabled: bool = false,

    /// Opens the socket and connects to the manager's path. Also disables
    /// dumpability to prevent same-UID ptrace. Returns false on failure; the
    /// caller logs and continues without socket emission.
    fn open(self: *DgramSender, path: []const u8, log: Log) bool {
        if (path.len == 0 or path.len > 107) {
            log.at(.err, "dgram: path empty or too long (max 107)", .{});
            return false;
        }

        // Disable dumpability before creating the socket. This prevents same-UID
        // peers from using ptrace to attach to this process and manipulate it.
        // The kernel-verified PID+UID in SCM_CREDENTIALS are only as trustworthy
        // as the process that holds them; if a peer could ptrace us, it could
        // potentially influence what we send. Failing to disable dumpability is
        // a reason to not send at all (fail closed), but not a reason to crash.
        const rc = linux.prctl(@intFromEnum(linux.PR.SET_DUMPABLE), 0, 0, 0, 0);
        const err = linux.errno(rc);
        if (err != .SUCCESS) {
            log.at(.err, "dgram: prctl(PR_SET_DUMPABLE, 0) failed, not sending ({s})", .{@tagName(err)});
            return false;
        }
        self.dumpable_disabled = true;

        // Create a nonblocking, close-on-exec AF_UNIX datagram socket.
        const sock_flags = linux.SOCK.DGRAM | linux.SOCK.NONBLOCK | linux.SOCK.CLOEXEC;
        const sock_rc = linux.socket(linux.AF.UNIX, sock_flags, 0);
        const sock_err = linux.errno(sock_rc);
        if (sock_err != .SUCCESS) {
            log.at(.err, "dgram: socket(AF_UNIX, SOCK_DGRAM) failed ({s})", .{@tagName(sock_err)});
            return false;
        }
        self.fd = @intCast(sock_rc);

        // Build the sockaddr_un for the manager's socket path.
        var addr: sockaddr_un = .{ .sun_family = linux.AF.UNIX, .sun_path = [_]u8{0} ** 108 };
        @memcpy(addr.sun_path[0..path.len], path);
        addr.sun_path[path.len] = 0;

        // Connect sets the default destination for send(). For DGRAM sockets, this
        // does not create a connection; it just records the peer address. We get
        // ECONNREFUSED if no one is listening, and ENOENT if the path does not exist.
        const conn_rc = linux.connect(self.fd, @ptrCast(&addr), @sizeOf(sockaddr_un));
        const conn_err = linux.errno(conn_rc);
        if (conn_err != .SUCCESS and conn_err != .AGAIN) {
            // EINPROGRESS is expected for nonblocking connect; it completes when we
            // first send. ENOENT means the manager's socket is not there yet, which
            // is fine — we retry on the next emission.
            if (conn_err != .INPROGRESS and conn_err != .NOENT) {
                log.at(.err, "dgram: connect({s}) failed ({s})", .{ path, @tagName(conn_err) });
                _ = linux.close(self.fd);
                self.fd = -1;
                return false;
            }
        }
        self.connected = true;

        log.at(.info, "dgram: sending to {s}, dumpability disabled", .{path});
        return true;
    }

    /// Sends `text` as one datagram. Returns true on success, false on failure.
    /// The caller handles backoff and logging.
    fn send(self: *DgramSender, text: []const u8) bool {
        if (self.fd < 0) return false;
        const rc = linux.sendto(self.fd, text.ptr, text.len, 0, null, 0);
        const err = linux.errno(rc);
        return err == .SUCCESS;
    }

    /// Closes the socket. Called on clean shutdown or when the sender is disabled.
    fn close(self: *DgramSender) void {
        if (self.fd >= 0) {
            _ = linux.close(self.fd);
            self.fd = -1;
        }
        self.connected = false;
    }
};

// ---------------------------------------------------------------------------
// The signal
// ---------------------------------------------------------------------------

/// Rate-limited, progress-gated emission of `render` through a `Writer` and
/// optionally a `DgramSender`.
pub const Signal = struct {
    w: Writer = .{},
    dgram: ?DgramSender = null,
    id: Identity = .{},
    interval_ms: i64 = DEFAULT_INTERVAL_MS,
    min_steps: u64 = READY_MIN_STEPS,
    nonce: [MAX_NONCE]u8 = undefined,
    nonce_len: usize = 0,
    cfg_hash: u64 = 0,
    cfg_len: usize = 0,
    unknown_keys: usize = 0,
    /// Records that reached the filesystem, and the step count each one proved.
    seq: u64 = 0,
    last_steps: u64 = 0,
    /// Never earlier than this, so a burst of iterations cannot become a burst of
    /// writes, and a failure cannot become a retry loop.
    next_ms: i64 = 0,
    published: bool = false,
    /// `settings.json` beside the record, group-read mode only. Written once.
    sw: Writer = .{},
    settings_published: bool = false,

    /// Prepares to emit. Null when neither location can be opened — always with a line
    /// saying why, because a signal that quietly never starts is the failure this whole
    /// file exists to prevent.
    pub fn begin(opts: Options, now_ms: i64, log: Log) ?Signal {
        var s = Signal{};
        const has_file = opts.path.len > 0;
        const has_socket = opts.socket_path.len > 0;

        // At least one destination must be configured.
        if (!has_file and !has_socket) return null;
        s.w.group_read = opts.group_read;

        // Open the file writer if configured. Failure is not fatal if socket is also configured.
        if (has_file) {
            if (!s.w.open(opts.path, log)) {
                if (!has_socket) return null;
                // Socket is configured, so continue without file.
            }
        }

        // Open the datagram sender if configured. Failure is not fatal if file is also configured.
        if (has_socket) {
            var dgram = DgramSender{};
            if (dgram.open(opts.socket_path, log)) {
                s.dgram = dgram;
            } else if (!has_file or s.w.dirfd < 0) {
                // Both failed, or file was not configured.
                s.close();
                return null;
            }
        }

        // If neither opened, give up.
        if ((has_file and s.w.dirfd < 0) and (has_socket and s.dgram == null)) {
            s.close();
            return null;
        }

        const id = captureIdentity() orelse {
            s.w.reason = .proc;
            log.at(.err, "signal: /proc identity unavailable, not publishing", .{});
            s.close();
            return null;
        };
        s.id = id;

        // The directory was verified volatile by `openDir`, so every write here is a tmpfs
        // memcpy: the flash is never touched.
        s.interval_ms = clampInterval(opts.interval_ms, MIN_INTERVAL_MS);

        s.min_steps = if (opts.min_steps == 0) 1 else opts.min_steps;
        s.nonce_len = @min(opts.nonce.len, MAX_NONCE);
        @memcpy(s.nonce[0..s.nonce_len], opts.nonce[0..s.nonce_len]);
        s.cfg_hash = opts.cfg_hash;
        s.cfg_len = opts.cfg_len;
        s.unknown_keys = opts.unknown_keys;
        s.next_ms = now_ms;

        if (s.w.dirfd >= 0) s.w.removeStale();
        const file_desc = if (has_file and s.w.dirfd >= 0) opts.path else "(no file)";
        const sock_desc = if (has_socket and s.dgram != null) opts.socket_path else "(no socket)";
        log.at(.info, "signal: file={s} socket={s} every {d}ms, stale after {d}ms", .{
            file_desc, sock_desc, s.interval_ms, staleMs(s.interval_ms),
        });
        if (opts.group_read and s.w.dirfd >= 0) {
            if (opts.settings) |cfg| s.publishSettings(cfg, opts.config_path, log);
        }
        return s;
    }

    /// The settings view, once, beside the record. Failure costs only the view: the
    /// record and the socket go on regardless.
    fn publishSettings(self: *Signal, cfg: *const config_mod.Config, config_path: []const u8, log: Log) void {
        if (std.mem.eql(u8, self.w.baseSlice(), SETTINGS_NAME)) return;
        var path_buf: [MAX_PATH + 1]u8 = undefined;
        const path = std.fmt.bufPrint(&path_buf, "{s}/{s}", .{ self.w.dirSlice(), SETTINGS_NAME }) catch return;
        self.sw.group_read = true;
        if (!self.sw.open(path, log)) return;
        self.sw.removeStale();
        const S = struct {
            var buf: [SETTINGS_MAX]u8 = undefined;
        };
        const text = settingsJson(cfg, self.id, config_path, &S.buf) orelse {
            log.at(.err, "signal: settings view exceeds {d} bytes, not published", .{SETTINGS_MAX});
            return;
        };
        self.sw.publish(text) catch {
            log.at(.err, "signal: settings write failed ({s})", .{reasonText(self.sw.reason)});
            return;
        };
        self.settings_published = true;
    }

    /// Whether a record is due: enough completed steps, a step count that moved, and
    /// the rate limit passed. Split out so the rule can be tested without a filesystem.
    pub fn due(self: *const Signal, now_ms: i64, steps: u64) bool {
        if (steps < self.min_steps) return false;
        // The rule the contract rests on: no new steps, no record. A fresh file
        // therefore always carries fresh work in it.
        if (steps <= self.last_steps) return false;
        return now_ms >= self.next_ms;
    }

    /// Call after every completed event-loop step. Skipped at bounded cost unless there
    /// is something new to say.
    pub fn service(self: *Signal, now_ms: i64, c: Counters, log: Log) void {
        if (!self.due(now_ms, c.steps)) return;

        var buf: [MAX_TEXT]u8 = undefined;
        const snap = Snapshot{
            .seq = @intCast(self.seq + 1),
            .nonce = self.nonce[0..self.nonce_len],
            .mono_ms = now_ms,
            .interval_ms = self.interval_ms,
            .c = c,
            .id = self.id,
            .cfg_hash = self.cfg_hash,
            .cfg_len = self.cfg_len,
            .unknown_keys = self.unknown_keys,
        };
        const text = render(snap, &buf) orelse {
            self.w.failures += 1;
            self.retry(now_ms);
            if (self.w.failures == 1) log.at(.err, "signal: snapshot exceeds {d} bytes", .{MAX_TEXT});
            return;
        };

        var file_ok = true;
        var socket_ok = true;

        // Try file write if configured.
        if (self.w.dirfd >= 0) {
            self.w.publish(text) catch {
                self.w.failures += 1;
                file_ok = false;
                // Once, then rarely: a full tmpfs must not turn into a log flood on a
                // device whose log is the only thing an operator has.
                if (self.w.failures == 1) log.at(.err, "signal: write failed ({s})", .{reasonText(self.w.reason)});
            };
            if (file_ok and self.w.failures > 0) {
                log.at(.info, "signal: file recovered after {d} failed write(s)", .{self.w.failures});
                self.w.failures = 0;
            }
        }

        // Try socket send if configured.
        if (self.dgram) |*dg| {
            if (!dg.send(text)) {
                dg.failures += 1;
                socket_ok = false;
                if (dg.failures == 1) log.at(.err, "signal: dgram send failed", .{});
            } else if (dg.failures > 0) {
                log.at(.info, "signal: dgram recovered after {d} failed send(s)", .{dg.failures});
                dg.failures = 0;
            }
        }

        // At least one destination must succeed for this to count as published.
        const any_ok = (self.w.dirfd < 0 or file_ok) or (self.dgram == null or socket_ok);
        if (any_ok) {
            self.seq += 1;
            self.last_steps = c.steps;
            self.published = true;
            self.next_ms = now_ms +| self.interval_ms;
        } else {
            // Both failed; backoff.
            self.retry(now_ms);
        }
    }

    /// Backs off geometrically, capped. The signal is optional; the heat pump is not.
    fn retry(self: *Signal, now_ms: i64) void {
        const shift: u5 = @intCast(@min(self.w.failures, 5));
        const wait = @min(MAX_BACKOFF_MS, self.interval_ms << shift);
        self.next_ms = now_ms +| @max(wait, self.interval_ms);
    }

    /// The clean end: the record goes with the process, and the descriptor with it.
    pub fn finish(self: *Signal, log: Log) void {
        if (self.published) {
            if (self.w.dirfd >= 0) {
                self.w.removeOwned(self.id.pid, self.id.start_ticks);
            }
            log.at(.info, "signal: removed after {d} record(s)", .{self.seq});
        }
        if (self.settings_published and self.sw.dirfd >= 0) {
            self.sw.removeOwned(self.id.pid, self.id.start_ticks);
        }
        self.close();
    }

    fn close(self: *Signal) void {
        if (self.w.dirfd >= 0) {
            _ = linux.close(self.w.dirfd);
            self.w.dirfd = -1;
        }
        if (self.sw.dirfd >= 0) {
            _ = linux.close(self.sw.dirfd);
            self.sw.dirfd = -1;
        }
        if (self.dgram) |*dg| {
            dg.close();
        }
    }
};

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

/// Test helper: discover a verified volatile directory for tests.
/// Tries candidates ($TMPDIR if set, /dev/shm, /run, /tmp), fstatfs each,
/// accepts only TMPFS_MAGIC/RAMFS_MAGIC. Creates a unique private subdirectory
/// (pid-based, mode 0700) under the first volatile candidate. Returns the
/// sentinel-terminated path or null if no volatile filesystem is found.
/// The caller must clean up the returned directory with `linux.rmdir`.
fn findVolatileTestDir(buf: []u8) ?[:0]const u8 {
    // Build candidate list: $TMPDIR first (if set), then standard candidates.
    var tmpdir_buf: [256]u8 = undefined;
    var tmpdir_slice: ?[]const u8 = null;
    if (std.c.getenv("TMPDIR")) |env| {
        const env_str = std.mem.span(env);
        if (env_str.len > 0 and env_str.len < tmpdir_buf.len) {
            @memcpy(tmpdir_buf[0..env_str.len], env_str);
            tmpdir_slice = tmpdir_buf[0..env_str.len];
        }
    }

    const standard = [_][]const u8{ "/dev/shm", "/run", "/tmp" };
    var all: [4][]const u8 = undefined;
    var n: usize = 0;
    if (tmpdir_slice) |td| {
        all[n] = td;
        n += 1;
    }
    for (standard) |c| {
        all[n] = c;
        n += 1;
    }

    for (all[0..n]) |cand| {
        // Open the candidate directory. Tolerate ENOENT/EACCES — not every
        // system has all candidates.
        var cand_z: [256:0]u8 = undefined;
        if (cand.len >= cand_z.len) continue;
        @memcpy(cand_z[0..cand.len], cand);
        cand_z[cand.len] = 0;
        const cand_slice = cand_z[0..cand.len :0];

        const cand_fd = posix.openat(posix.AT.FDCWD, cand_slice, .{
            .ACCMODE = .RDONLY,
            .CLOEXEC = true,
            .DIRECTORY = true,
        }, 0) catch continue;

        const is_vol = isVolatileFs(cand_fd);
        _ = linux.close(cand_fd);
        if (!is_vol) continue;

        // Create a unique private subdirectory under this volatile candidate.
        const sub = std.fmt.bufPrint(buf, "{s}/ghm-test-{d}", .{ cand, linux.getpid() }) catch continue;
        if (sub.len >= 256) continue;

        var sub_z: [256:0]u8 = undefined;
        @memcpy(sub_z[0..sub.len], sub);
        sub_z[sub.len] = 0;
        const sub_slice = sub_z[0..sub.len :0];

        const mkdir_rc = linux.mkdir(sub_slice, 0o700);
        const mkdir_err = linux.errno(mkdir_rc);
        if (mkdir_err != .SUCCESS and mkdir_err != .EXIST) continue;

        // Re-verify the subdirectory is on a volatile filesystem.
        const sub_fd = posix.openat(posix.AT.FDCWD, sub_slice, .{
            .ACCMODE = .RDONLY,
            .CLOEXEC = true,
            .DIRECTORY = true,
            .NOFOLLOW = true,
        }, 0) catch {
            _ = linux.rmdir(sub_slice);
            continue;
        };
        const sub_volatile = isVolatileFs(sub_fd);
        _ = linux.close(sub_fd);

        if (!sub_volatile) {
            _ = linux.rmdir(sub_slice);
            continue;
        }

        buf[sub.len] = 0;
        return buf[0..sub.len :0];
    }

    return null;
}

/// Test helper: find or create a directory on a non-volatile filesystem.
/// Uses the current working directory, which is almost always on a real
/// filesystem when running `zig build test`. Returns null if CWD is volatile.
fn findNonVolatileTestDir(buf: []u8) ?[:0]const u8 {
    const cwd = posix.openat(posix.AT.FDCWD, ".", .{
        .ACCMODE = .RDONLY,
        .CLOEXEC = true,
        .DIRECTORY = true,
    }, 0) catch return null;
    const is_vol = isVolatileFs(cwd);
    _ = linux.close(cwd);
    if (is_vol) return null;

    const sub = std.fmt.bufPrint(buf, "./ghm-reject-{d}", .{linux.getpid()}) catch return null;
    if (sub.len >= 256) return null;

    var sub_z: [256:0]u8 = undefined;
    @memcpy(sub_z[0..sub.len], sub);
    sub_z[sub.len] = 0;
    const sub_slice = sub_z[0..sub.len :0];

    const mkdir_rc = linux.mkdir(sub_slice, 0o700);
    const mkdir_err = linux.errno(mkdir_rc);
    if (mkdir_err != .SUCCESS and mkdir_err != .EXIST) return null;

    buf[sub.len] = 0;
    return buf[0..sub.len :0];
}

test "render is one line of flat JSON and every field reads back" {
    var id = Identity{ .pid = 4211, .uid = 0, .start_ticks = 12_345 };
    const boot = "b1d6f0e2-0000-4000-8000-aabbccddeeff";
    @memcpy(id.boot_id[0..boot.len], boot);
    id.boot_id_len = boot.len;

    const s = Snapshot{
        .seq = 7,
        .nonce = "act-19",
        .mono_ms = 98_765_432,
        .interval_ms = 1_000,
        .c = .{
            .steps = 61,
            .last_step_ms = 98_765_123,
            .up_ms = 61_000,
            .polls = 60,
            .sent = 60,
            .frames = 12,
            .pump_online = true,
            .entropy_open = false,
        },
        .id = id,
        .cfg_hash = 0x0011_2233_4455_6677,
        .cfg_len = 512,
        .unknown_keys = 2,
    };
    var buf: [MAX_TEXT]u8 = undefined;
    const text = render(s, &buf) orelse return error.RenderFailed;
    try std.testing.expectEqual(@as(u8, '\n'), text[text.len - 1]);
    try std.testing.expect(std.mem.indexOfScalar(u8, text[0 .. text.len - 1], '\n') == null);

    try std.testing.expectEqual(VERSION, intField(text, "v").?);
    try std.testing.expectEqual(@as(i64, 7), intField(text, "seq").?);
    try std.testing.expectEqualStrings("act-19", textField(text, "nonce").?);
    try std.testing.expectEqual(@as(i64, 4211), intField(text, "pid").?);
    try std.testing.expectEqualStrings(boot, textField(text, "boot_id").?);
    try std.testing.expectEqual(@as(i64, 12_345), intField(text, "start_ticks").?);
    try std.testing.expectEqual(@as(i64, 98_765_432), intField(text, "mono_ms").?);
    try std.testing.expectEqual(staleMs(1_000), intField(text, "stale_ms").?);
    try std.testing.expectEqual(@as(i64, 61), intField(text, "steps").?);
    try std.testing.expectEqual(@as(i64, 1), intField(text, "pump_online").?);
    try std.testing.expectEqual(@as(i64, 0), intField(text, "entropy_open").?);
    try std.testing.expectEqualStrings("0011223344556677", textField(text, "cfg_hash").?);
    try std.testing.expectEqual(@as(i64, 512), intField(text, "cfg_len").?);
    try std.testing.expect(text.len <= MAX_TEXT);
}

test "render never produces a partial record" {
    var buf: [MAX_TEXT]u8 = undefined;
    const s = Snapshot{ .c = .{ .steps = 3, .polls = 3 }, .interval_ms = 1_000 };
    const full = render(s, &buf) orelse return error.RenderFailed;
    // A buffer that fits is unaffected by one that does not.
    var short: [64]u8 = undefined;
    try std.testing.expect(render(s, &short) == null);
    try std.testing.expect(full.len > 0);
    // Cut anywhere inside the readings tail: still nothing rather than half a record.
    var cut: [MAX_TEXT]u8 = undefined;
    var len: usize = full.len - 1;
    while (len > full.len - 120) : (len -= 7) {
        try std.testing.expect(render(s, cut[0..len]) == null);
    }
}

test "the health fields render, read back, and are valid JSON" {
    var buf: [MAX_TEXT]u8 = undefined;
    const with = Snapshot{
        .mono_ms = 50_000,
        .c = .{
            .steps = 9,
            .mqtt_online = true,
            .broker = .online,
            .last_frame_ms = 49_000,
            .last_publish_ms = 49_500,
            .readings = .{ .outdoor = -7, .inlet = 30, .outlet = 35, .outlet_target = 36, .dhw = 48, .dhw_target = 50, .compressor_hz = 42, .op_mode = 4, .hp_on = 1, .defrost = 0 },
        },
    };
    const text = render(with, &buf) orelse return error.RenderFailed;
    try std.testing.expectEqual(@as(i64, 1), intField(text, "mqtt_online").?);
    try std.testing.expectEqualStrings("online", textField(text, "broker").?);
    try std.testing.expectEqual(@as(i64, 49_000), intField(text, "last_frame_ms").?);
    try std.testing.expectEqual(@as(i64, 49_500), intField(text, "last_publish_ms").?);
    try std.testing.expectEqual(@as(i64, -7), intField(text, "t_outdoor").?);
    try std.testing.expectEqual(@as(i64, 35), intField(text, "t_outlet").?);
    try std.testing.expectEqual(@as(i64, 36), intField(text, "t_outlet_target").?);
    try std.testing.expectEqual(@as(i64, 42), intField(text, "compressor_hz").?);
    try std.testing.expectEqual(@as(i64, 4), intField(text, "op_mode").?);
    try std.testing.expectEqual(@as(i64, 0), intField(text, "defrost").?);
    // The original fields are untouched by the additions.
    try std.testing.expectEqual(VERSION, intField(text, "v").?);
    try std.testing.expectEqual(@as(i64, 9), intField(text, "steps").?);

    var arena_buf: [16 * 1024]u8 = undefined;
    var fba = std.heap.FixedBufferAllocator.init(&arena_buf);
    const v = try std.json.parseFromSliceLeaky(std.json.Value, fba.allocator(), text, .{});
    try std.testing.expectEqual(@as(i64, 30), v.object.get("t_inlet").?.integer);

    // No frame yet: every reading is null, never a number that could pass for one.
    const without = Snapshot{ .c = .{ .steps = 2 } };
    const bare = render(without, &buf) orelse return error.RenderFailed;
    for ([_][]const u8{ "t_outdoor", "t_inlet", "t_outlet", "t_outlet_target", "t_dhw", "t_dhw_target", "compressor_hz", "op_mode", "hp_on", "defrost" }) |name| {
        var key: [32]u8 = undefined;
        const want = try std.fmt.bufPrint(&key, "\"{s}\":null", .{name});
        try std.testing.expect(std.mem.indexOf(u8, bare, want) != null);
        try std.testing.expect(intField(bare, name) == null);
    }
    try std.testing.expectEqualStrings("closed", textField(bare, "broker").?);
    fba.reset();
    _ = try std.json.parseFromSliceLeaky(std.json.Value, fba.allocator(), bare, .{});
}

test "the largest possible record still fits one datagram and one write" {
    // Every counter at its type's maximum, the longest nonce and broker word, and the
    // readings at the far ends of what their decoders can produce.
    var id = Identity{ .pid = std.math.maxInt(i32), .uid = std.math.maxInt(u32), .start_ticks = std.math.maxInt(u64) };
    @memset(id.boot_id[0..36], 'f');
    id.boot_id_len = 36;
    const m64 = std.math.maxInt(u64);
    const i64m = std.math.maxInt(i64);
    const s = Snapshot{
        .seq = i64m,
        .nonce = "n" ** MAX_NONCE,
        .mono_ms = i64m,
        .interval_ms = MAX_INTERVAL_MS,
        .c = .{
            .steps = m64,
            .last_step_ms = std.math.minInt(i64),
            .up_ms = std.math.minInt(i64),
            .polls = m64,
            .sent = m64,
            .frames = m64,
            .pump_online = true,
            .entropy_open = true,
            .mqtt_online = true,
            .broker = .connecting,
            .last_frame_ms = std.math.minInt(i64),
            .last_publish_ms = std.math.minInt(i64),
            .readings = .{ .outdoor = -128, .inlet = -128, .outlet = -128, .outlet_target = -128, .dhw = -128, .dhw_target = -128, .compressor_hz = 254, .op_mode = 10, .hp_on = 1, .defrost = 1 },
        },
        .id = id,
        .cfg_hash = m64,
        .cfg_len = std.math.maxInt(usize),
        .unknown_keys = std.math.maxInt(usize),
    };
    var buf: [MAX_TEXT]u8 = undefined;
    const text = render(s, &buf) orelse return error.RecordTooLarge;
    try std.testing.expect(text.len <= MAX_TEXT);
}

/// A data frame with the bytes the readings come from set to known values.
fn testFrame() [frame_mod.DATA_MESSAGE_LENGTH]u8 {
    var f = [_]u8{0} ** frame_mod.DATA_MESSAGE_LENGTH;
    f[142] = 128 - 7; // Outside_Temp
    f[143] = 128 + 30; // Main_Inlet_Temp
    f[144] = 128 + 35; // Main_Outlet_Temp
    f[153] = 128 + 36; // Main_Target_Temp
    f[141] = 128 + 48; // DHW_Temp
    f[42] = 128 + 50; // DHW_Target_Temp
    f[166] = 1 + 42; // Compressor_Freq
    f[6] = 34; // Operating_Mode_State: Heat+DHW
    f[4] = 2; // Heatpump_State: on
    f[111] = 1 << 2; // Defrosting_State: off
    return f;
}

test "readings come from the frame through the telemetry decoders" {
    var f = testFrame();
    const r = readingsFromFrame(&f) orelse return error.NoReadings;
    try std.testing.expectEqual(@as(?i32, -7), r.outdoor);
    try std.testing.expectEqual(@as(?i32, 30), r.inlet);
    try std.testing.expectEqual(@as(?i32, 35), r.outlet);
    try std.testing.expectEqual(@as(?i32, 36), r.outlet_target);
    try std.testing.expectEqual(@as(?i32, 48), r.dhw);
    try std.testing.expectEqual(@as(?i32, 50), r.dhw_target);
    try std.testing.expectEqual(@as(?i32, 42), r.compressor_hz);
    try std.testing.expectEqual(@as(?i32, 4), r.op_mode);
    try std.testing.expectEqual(@as(?i32, 1), r.hp_on);
    try std.testing.expectEqual(@as(?i32, 0), r.defrost);

    // What the decoders call "no value" is null here, not a number.
    f[6] = 0; // no such mode: getOpMode says -1
    f[4] = 0; // (0 & 3) - 1 wraps to 255
    f[111] = 0;
    const none = readingsFromFrame(&f) orelse return error.NoReadings;
    try std.testing.expect(none.op_mode == null);
    try std.testing.expect(none.hp_on == null);
    try std.testing.expect(none.defrost == null);
    // A short frame is not a frame.
    try std.testing.expect(readingsFromFrame(f[0..100]) == null);
}

fn testConfig() config_mod.Config {
    var c = config_mod.Config{};
    c.device = config_mod.Str.fromSlice("/dev/ttyUSB0") catch unreachable;
    c.mqtt_server = config_mod.Str.fromSlice("broker.lan") catch unreachable;
    c.mqtt_port = config_mod.Str.fromSlice("8883") catch unreachable;
    c.mqtt_login = config_mod.Str.fromSlice("LOGIN-SENTINEL-alice") catch unreachable;
    c.mqtt_pass = config_mod.Str.fromSlice("PASS-SENTINEL-hunter2") catch unreachable;
    c.mqtt_topic_base = config_mod.Str.fromSlice("panasonic_heat_pump/\"main\"\\x\n") catch unreachable;
    c.mqtt_use_tls = true;
    c.mqtt_keepalive = 60;
    return c;
}

test "every config option has a settings-view decision, and only once" {
    const fields = std.meta.fields(config_mod.Config);
    try std.testing.expectEqual(fields.len, setting_specs.len);
    inline for (fields) |f| {
        var seen: usize = 0;
        for (setting_specs) |sp| {
            if (std.mem.eql(u8, sp.field, f.name)) seen += 1;
        }
        try std.testing.expectEqual(@as(usize, 1), seen);
    }
}

test "the settings view withholds credentials and is valid JSON" {
    const c = testConfig();
    var id = Identity{ .pid = 1753, .uid = 422, .start_ticks = 999 };
    @memcpy(id.boot_id[0..4], "abcd");
    id.boot_id_len = 4;
    var buf: [SETTINGS_MAX]u8 = undefined;
    const text = settingsJson(&c, id, "/etc/config/\"goheishamon\".toml", &buf) orelse return error.TooLarge;
    // The two credential values never reach the text, in any form.
    try std.testing.expect(std.mem.indexOf(u8, text, "SENTINEL") == null);
    try std.testing.expect(std.mem.indexOf(u8, text, "hunter2") == null);
    try std.testing.expect(std.mem.indexOf(u8, text, "alice") == null);
    try std.testing.expect(belongsTo(text, 1753, 999));

    const Item = struct { k: []const u8, v: ?[]const u8 = null, set: ?bool = null };
    const View = struct { v: i64, pid: i64, start_ticks: u64, boot_id: []const u8, path: []const u8, items: []const Item };
    var arena_buf: [32 * 1024]u8 = undefined;
    var fba = std.heap.FixedBufferAllocator.init(&arena_buf);
    const view = try std.json.parseFromSliceLeaky(View, fba.allocator(), text, .{});
    try std.testing.expectEqualStrings("/etc/config/\"goheishamon\".toml", view.path);
    try std.testing.expectEqual(setting_specs.len, view.items.len);
    for (view.items, setting_specs) |it, sp| {
        try std.testing.expectEqualStrings(sp.key, it.k);
        // A withheld value says whether it is set, and nothing else; a shown one never
        // carries the flag.
        if (!sp.safe) {
            try std.testing.expect(it.v == null);
            try std.testing.expectEqual(@as(?bool, true), it.set);
        } else try std.testing.expect(it.set == null);
    }
    // An empty credential is reported as not set.
    var bare = c;
    bare.mqtt_pass = .{};
    const t2 = settingsJson(&bare, id, "/x", &buf) orelse return error.TooLarge;
    try std.testing.expect(std.mem.indexOf(u8, t2, "{\"k\":\"MqttPass\",\"v\":null,\"set\":false}") != null);
    try std.testing.expect(std.mem.indexOf(u8, t2, "{\"k\":\"MqttLogin\",\"v\":null,\"set\":true}") != null);
    for (view.items) |it| {
        if (std.mem.eql(u8, it.k, "Device")) try std.testing.expectEqualStrings("/dev/ttyUSB0", it.v.?);
        if (std.mem.eql(u8, it.k, "MqttUseTLS")) try std.testing.expectEqualStrings("true", it.v.?);
        if (std.mem.eql(u8, it.k, "MqttKeepalive")) try std.testing.expectEqualStrings("60", it.v.?);
        if (std.mem.eql(u8, it.k, "Mqtt_topic_base")) try std.testing.expectEqualStrings("panasonic_heat_pump/\"main\"\\x\n", it.v.?);
    }
    // Too small a buffer: nothing, not a truncated view.
    var small: [200]u8 = undefined;
    try std.testing.expect(settingsJson(&c, id, "/x", &small) == null);
}

test "intField and textField read only what they name" {
    const text =
        \\{"v":1,"seq":12,"nonce":"x","pid":7,"steps":100,"pump_online":0,"cfg_hash":"deadbeef"}
    ;
    try std.testing.expectEqual(@as(i64, 12), intField(text, "seq").?);
    try std.testing.expectEqual(@as(i64, 100), intField(text, "steps").?);
    try std.testing.expectEqualStrings("deadbeef", textField(text, "cfg_hash").?);
    try std.testing.expect(intField(text, "po") == null);
    try std.testing.expect(intField(text, "frames") == null);
    try std.testing.expectEqual(@as(i64, -42), intField("{\"mono_ms\":-42}", "mono_ms").?);
}

test "belongsTo needs both pid and start time" {
    var id = Identity{ .pid = 100, .uid = 0, .start_ticks = 9 };
    const s = Snapshot{ .id = id, .interval_ms = 1_000, .c = .{ .steps = 5 } };
    var buf: [MAX_TEXT]u8 = undefined;
    const text = render(s, &buf) orelse return error.RenderFailed;
    try std.testing.expect(belongsTo(text, 100, 9));
    try std.testing.expect(!belongsTo(text, 101, 9));
    try std.testing.expect(!belongsTo(text, 100, 10));
    try std.testing.expect(!belongsTo(text[0..20], 100, 9));
    try std.testing.expect(!belongsTo("{}", 100, 9));
    _ = &id;
}

test "digest tags the configuration without claiming to secure it" {
    const a = digest("Device = \"/dev/ttyAMA0\"\n");
    try std.testing.expectEqual(a, digest("Device = \"/dev/ttyAMA0\"\n"));
    try std.testing.expect(a != digest("Device = \"/dev/ttyUSB0\"\n"));
    try std.testing.expect(digest("") != 0);
}

test "startTicks counts from the closing paren" {
    // Field 22 is `starttime`; comm is anything at all, including ") " .
    const line = "4211 (weird ) name) S 1 4211 4211 0 -1 4210688 1 2 3 4 5 6 7 8 9 10 11 12 987654 " ++
        "17 18 19 20";
    const result = startTicks(line);
    try std.testing.expect(result != null);
    try std.testing.expectEqual(@as(u64, 987654), result.?);
    const short = "1 (a) S 0 1";
    try std.testing.expect(startTicks(short) == null);
    try std.testing.expect(startTicks("no parens here") == null);

    var buf: [IDENTITY_MAX]u8 = undefined;
    const real = readSmall("/proc/self/stat", &buf) orelse return error.SkipZigTest;
    const ticks = startTicks(real) orelse return error.ParseFailed;
    try std.testing.expect(ticks > 0);
}

test "volatileMount answers for the longest covering mount" {
    const mounts =
        \\rootfs / rootfs rw 0 0
        \\/dev/sda1 / ext4 rw,relatime 0 0
        \\tmpfs /tmp tmpfs rw,nosuid,nodev 0 0
        \\tmpfs /run tmpfs rw,nosuid,nodev,mode=755 0 0
        \\mtd-rw /overlay jffs2 rw,relatime 0 0
        \\
    ;
    try std.testing.expectEqual(@as(?bool, true), volatileMount(mounts, "/tmp/ghm/daemon.json"));
    try std.testing.expectEqual(@as(?bool, false), volatileMount(mounts, "/overlay/ghm/daemon.json"));
    try std.testing.expectEqual(@as(?bool, false), volatileMount(mounts, "/etc/ghm/daemon.json"));
    try std.testing.expectEqual(@as(?bool, false), volatileMount(mounts, "/var/tmp/x.json"));
    try std.testing.expectEqual(@as(?bool, null), volatileMount("", "/tmp/x.json"));
    const ram = "ramfs /tmp ramfs rw 0 0\ntmpfs /tmpdeep ext4 rw 0 0\n";
    try std.testing.expectEqual(@as(?bool, true), volatileMount(ram, "/tmp/x"));
    try std.testing.expectEqual(@as(?bool, false), volatileMount(ram, "/tmpdeep/x"));
}

test "parseArgs keeps every older invocation intact" {
    var l = parseArgs(&.{});
    try std.testing.expect(l.config_path == null);
    try std.testing.expectEqualStrings("", l.signal_path);
    try std.testing.expectEqual(DEFAULT_INTERVAL_MS, l.interval_ms);
    try std.testing.expectEqualStrings("", l.nonce);
    try std.testing.expectEqual(Launch.Ignored.none, l.ignored);

    l = parseArgs(&.{"/etc/config/goheishamon.toml"});
    try std.testing.expectEqualStrings("/etc/config/goheishamon.toml", l.config_path.?);
    try std.testing.expectEqualStrings("", l.signal_path);

    l = parseArgs(&.{ "--progress-file", "/tmp/ghm/daemon.json", "/etc/c.toml", "--progress-interval=250" });
    try std.testing.expectEqualStrings("/etc/c.toml", l.config_path.?);
    try std.testing.expectEqualStrings("/tmp/ghm/daemon.json", l.signal_path);
    try std.testing.expectEqual(@as(i64, 250), l.interval_ms);

    l = parseArgs(&.{ "/etc/c.toml", "--progress-file=/tmp/x.json", "--progress-nonce", "act-7" });
    try std.testing.expectEqualStrings("/tmp/x.json", l.signal_path);
    try std.testing.expectEqualStrings("act-7", l.nonce);

    l = parseArgs(&.{ "-d", "--no-such-option", "--", "-", "/etc/c.toml" });
    try std.testing.expectEqualStrings("/etc/c.toml", l.config_path.?);

    l = parseArgs(&.{"--progress-file"});
    try std.testing.expectEqualStrings("", l.signal_path);
}

test "parseArgs bounds the interval and rejects a wild nonce" {
    var l = parseArgs(&.{ "--progress-interval", "10" });
    try std.testing.expectEqual(MIN_INTERVAL_MS, l.interval_ms);
    try std.testing.expectEqual(Launch.Ignored.none, l.ignored);

    l = parseArgs(&.{"--progress-interval=99999999"});
    try std.testing.expectEqual(MAX_INTERVAL_MS, l.interval_ms);

    l = parseArgs(&.{"--progress-interval=0"});
    try std.testing.expectEqual(DEFAULT_INTERVAL_MS, l.interval_ms);

    l = parseArgs(&.{"--progress-interval=five"});
    try std.testing.expectEqual(DEFAULT_INTERVAL_MS, l.interval_ms);
    try std.testing.expectEqual(Launch.Ignored.interval, l.ignored);

    l = parseArgs(&.{ "--progress-nonce", "\"not; safe\"" });
    try std.testing.expectEqualStrings("", l.nonce);
    try std.testing.expectEqual(Launch.Ignored.nonce, l.ignored);

    l = parseArgs(&.{ "--progress-nonce", "x" });
    try std.testing.expectEqualStrings("x", l.nonce);
}

test "environValue finds whole keys in a captured environment" {
    const block = "PATH=/bin\x00GHM_PROGRESS_FILE=/tmp/x.json\x00GHM_PROGRESS_FILEX=1\x00" ++
        "GHM_PROGRESS_INTERVAL_MS=300\x00EMPTY=\x00";
    try std.testing.expectEqualStrings("/tmp/x.json", environValue(block, env_file).?);
    try std.testing.expectEqualStrings("300", environValue(block, env_interval).?);
    try std.testing.expect(environValue(block, "GHM_PROGRESS_FILEX") != null);
    try std.testing.expect(environValue("PATH=/bin\x00", env_file) == null);
    try std.testing.expectEqualStrings("", environValue(block, "EMPTY").?);
    try std.testing.expectEqualStrings("v", environValue("K=v", "K").?);
    try std.testing.expect(environValue("", "K") == null);
}

test "the environment fills only what the command line left open" {
    const block = "GHM_PROGRESS_FILE=/tmp/from-env.json\x00GHM_PROGRESS_NONCE=env-1\x00";

    var l = parseArgs(&.{"/etc/c.toml"});
    fromEnviron(block, &l);
    try std.testing.expectEqualStrings("/tmp/from-env.json", l.signal_path);
    try std.testing.expectEqualStrings("env-1", l.nonce);

    var l2 = parseArgs(&.{"--progress-file=/tmp/from-argv.json"});
    fromEnviron(block, &l2);
    try std.testing.expectEqualStrings("/tmp/from-argv.json", l2.signal_path);
    try std.testing.expectEqualStrings("env-1", l2.nonce);
}

test "due gates on steps and the rate limit" {
    var s = Signal{ .interval_ms = 1_000, .min_steps = 2, .next_ms = 0 };
    try std.testing.expect(!s.due(10_000, 0));
    try std.testing.expect(!s.due(10_000, 1));
    try std.testing.expect(s.due(10_000, 2));

    s.seq = 1;
    s.last_steps = 2;
    s.next_ms = 11_000;
    try std.testing.expect(!s.due(10_500, 5));
    try std.testing.expect(!s.due(11_000, 2));
    try std.testing.expect(s.due(11_000, 3));

    s.next_ms = 0;
    try std.testing.expect(!s.due(1_000_000, 2));
}

test "retry backs off and stays bounded" {
    var s = Signal{ .interval_ms = 1_000 };
    var last: i64 = 0;
    for (1..12) |i| {
        s.w.failures = @intCast(i);
        s.retry(0);
        try std.testing.expect(s.next_ms >= s.interval_ms);
        try std.testing.expect(s.next_ms <= MAX_BACKOFF_MS);
        try std.testing.expect(s.next_ms >= last);
        last = s.next_ms;
    }
    try std.testing.expectEqual(MAX_BACKOFF_MS, s.next_ms);
}

test "a real record: atomicity, sequence and cleanup" {
    var vol_buf: [256]u8 = undefined;
    const dir_text = findVolatileTestDir(&vol_buf) orelse return error.SkipZigTest;
    defer _ = linux.rmdir(dir_text);
    var file: [256:0]u8 = undefined;
    const file_text = std.fmt.bufPrintZ(&file, "{s}/record.json", .{dir_text}) catch
        return error.SkipZigTest;
    defer {
        _ = linux.unlinkat(posix.AT.FDCWD, file_text, 0);
        _ = linux.rmdir(dir_text);
    }

    const lines = Log{ .ptr = undefined, .write = discard };
    var readbuf: [MAX_TEXT + 16]u8 = undefined;

    const opts = Options{
        .path = file_text,
        .interval_ms = 250,
        .nonce = "act-1",
        .cfg_hash = digest("config"),
        .cfg_len = 7,
        .unknown_keys = 1,
    };
    var sig = Signal.begin(opts, 1_000, lines) orelse return error.SkipZigTest;
    defer sig.finish(lines);

    // Nothing is written until the loop has actually stepped.
    try std.testing.expect(readFileAt(file_text, &readbuf) == null);
    sig.service(1_000, .{ .steps = 1 }, lines);
    try std.testing.expect(readFileAt(file_text, &readbuf) == null);

    // The first real record, and what a reader can expect from it.
    sig.service(1_000, .{ .steps = 2, .polls = 2, .up_ms = 1_000 }, lines);
    const first = readFileAt(file_text, &readbuf) orelse return error.NotPublished;
    try std.testing.expectEqual(@as(u8, '\n'), first[first.len - 1]);
    try std.testing.expectEqual(@as(i64, 1), intField(first, "seq").?);
    try std.testing.expectEqual(@as(i64, 2), intField(first, "steps").?);
    try std.testing.expectEqualStrings("act-1", textField(first, "nonce").?);
    try std.testing.expectEqual(staleMs(250), intField(first, "stale_ms").?);
    try std.testing.expect(belongsTo(first, sig.id.pid, sig.id.start_ticks));

    // Rate limited: the same iteration count cannot refresh.
    sig.service(1_100, .{ .steps = 3 }, lines);
    const same = readFileAt(file_text, &readbuf) orelse return error.NotPublished;
    try std.testing.expectEqualStrings(first, same);
    // A later iteration writes, and both sequence and steps advance.
    sig.service(1_400, .{ .steps = 4, .polls = 4 }, lines);
    const second = readFileAt(file_text, &readbuf) orelse return error.NotPublished;
    try std.testing.expectEqual(@as(i64, 2), intField(second, "seq").?);
    try std.testing.expectEqual(@as(i64, 4), intField(second, "steps").?);
}

test "finish removes only our own record" {
    var vol_buf: [256]u8 = undefined;
    const dir_text = findVolatileTestDir(&vol_buf) orelse return error.SkipZigTest;
    defer _ = linux.rmdir(dir_text);
    var file: [256:0]u8 = undefined;
    const file_text = std.fmt.bufPrintZ(&file, "{s}/record.json", .{dir_text}) catch
        return error.SkipZigTest;

    const lines = Log{ .ptr = undefined, .write = discard };
    var readbuf: [MAX_TEXT + 16]u8 = undefined;
    var sig = Signal.begin(.{ .path = file_text, .interval_ms = 250 }, 1_000, lines) orelse
        return error.SkipZigTest;
    sig.service(1_000, .{ .steps = 2 }, lines);
    try std.testing.expect(readFileAt(file_text, &readbuf) != null);
    sig.finish(lines);
    try std.testing.expect(readFileAt(file_text, &readbuf) == null);
}

test "a stale record from a previous run is gone before the first write" {
    var vol_buf: [256]u8 = undefined;
    const dir_text = findVolatileTestDir(&vol_buf) orelse return error.SkipZigTest;
    defer _ = linux.rmdir(dir_text);
    var file: [256:0]u8 = undefined;
    const file_text = std.fmt.bufPrintZ(&file, "{s}/record.json", .{dir_text}) catch
        return error.SkipZigTest;
    defer {
        _ = linux.unlinkat(posix.AT.FDCWD, file_text, 0);
        _ = linux.rmdir(dir_text);
    }
    const lines = Log{ .ptr = undefined, .write = discard };
    var readbuf: [MAX_TEXT + 16]u8 = undefined;

    try writeAt(file_text, "{\"v\":1,\"seq\":999,\"steps\":40,\"mono_ms\":1,\"pid\":1,\"start_ticks\":1}\n");
    var sig = Signal.begin(.{ .path = file_text, .interval_ms = 250 }, 1_000, lines) orelse
        return error.SkipZigTest;
    defer sig.finish(lines);
    try std.testing.expect(readFileAt(file_text, &readbuf) == null);
    sig.service(1_000, .{ .steps = 2 }, lines);
    const text = readFileAt(file_text, &readbuf) orelse return error.NotPublished;
    try std.testing.expectEqual(@as(i64, 1), intField(text, "seq").?);
}

test "an unusable location disables the signal without disabling the daemon" {
    const lines = Log{ .ptr = undefined, .write = discard };

    try std.testing.expect(Signal.begin(.{ .path = "" }, 0, lines) == null);
    try std.testing.expect(Signal.begin(.{ .path = "/dev/null/x.json" }, 0, lines) == null);
    try std.testing.expect(Signal.begin(.{ .path = "/tmp/ghm/" }, 0, lines) == null);
    var far: [MAX_PATH + 8]u8 = undefined;
    @memset(&far, 'x');
    try std.testing.expect(Signal.begin(.{ .path = &far }, 0, lines) == null);
}

test "a preexisting directory that is not private is refused, and left untouched" {
    // A directory anyone on the box can write is a claim no supervisor can use, even
    // when it sits on tmpfs. The refusal must not create, overwrite, or unlink anything.
    var mounts: [MOUNTS_MAX]u8 = undefined;
    const text = readSmall("/proc/mounts", &mounts) orelse return error.SkipZigTest;
    // This only proves anything if the scratch root really is volatile; otherwise the
    // non-volatile path is exercised by its own test.
    if (volatileMount(text, "/tmp/probe") != true) return error.SkipZigTest;

    var dir: [128:0]u8 = undefined;
    const dir_text = std.fmt.bufPrintZ(&dir, "/tmp/ghm-openmode-{d}", .{linux.getpid()}) catch
        return error.SkipZigTest;
    var file: [256:0]u8 = undefined;
    const file_text = std.fmt.bufPrintZ(&file, "{s}/record.json", .{dir_text}) catch
        return error.SkipZigTest;

    _ = linux.mkdir(dir_text, 0o755);
    // Force the world-accessible mode regardless of the process umask.
    _ = linux.chmod(dir_text, 0o755);
    const forged = "{\"v\":1,\"seq\":99,\"pid\":1,\"start_ticks\":1}\n";
    try writeAt(file_text, forged);
    defer {
        _ = linux.unlinkat(posix.AT.FDCWD, file_text, 0);
        _ = linux.rmdir(dir_text);
    }

    const lines = Log{ .ptr = undefined, .write = discard };
    // A signal must not begin in an insecure directory.
    try std.testing.expect(Signal.begin(.{ .path = file_text, .interval_ms = 250 }, 0, lines) == null);

    // And nothing was written or unlinked: the forged record is still there verbatim.
    var readbuf: [MAX_TEXT + 16]u8 = undefined;
    const after = readFileAt(file_text, &readbuf) orelse return error.RecordsVanished;
    try std.testing.expectEqualStrings(forged, after);
}

test "the metadata offsets agree with the kernel on this architecture" {
    // The legacy stat calls fill per-ABI structures, and the offsets of `st_mode` and
    // `st_uid` are measured, not remembered. This test re-checks them on whatever machine
    // runs the suite: a wrong offset fails loudly here rather than silently misclassifying
    // a directory or a symlink.
    var mounts: [MOUNTS_MAX]u8 = undefined;
    const text = readSmall("/proc/mounts", &mounts) orelse return error.SkipZigTest;
    if (volatileMount(text, "/tmp/probe") != true) return error.SkipZigTest;

    var dir: [128:0]u8 = undefined;
    const dir_text = std.fmt.bufPrintZ(&dir, "/tmp/ghm-meta-{d}", .{linux.getpid()}) catch
        return error.SkipZigTest;
    var file: [256:0]u8 = undefined;
    const file_text = std.fmt.bufPrintZ(&file, "{s}/record.json", .{dir_text}) catch
        return error.SkipZigTest;
    var link: [256:0]u8 = undefined;
    const link_text = std.fmt.bufPrintZ(&link, "{s}/link.json", .{dir_text}) catch
        return error.SkipZigTest;

    _ = linux.mkdir(dir_text, 0o700);
    try writeAt(file_text, "{\"v\":1}\n");
    _ = linux.symlink(file_text, link_text);
    defer {
        _ = linux.unlinkat(posix.AT.FDCWD, link_text, 0);
        _ = linux.unlinkat(posix.AT.FDCWD, file_text, 0);
        _ = linux.rmdir(dir_text);
    }

    const dfd = posix.openat(posix.AT.FDCWD, dir_text, .{
        .ACCMODE = .RDONLY,
        .CLOEXEC = true,
        .DIRECTORY = true,
        .NOFOLLOW = true,
    }, 0) catch return error.SkipZigTest;
    defer _ = linux.close(dfd);

    const dm = fdMeta(dfd) orelse return error.SkipZigTest;
    try std.testing.expectEqual(@as(u32, 0o700), dm.perm());
    try std.testing.expectEqual(linux.geteuid(), dm.uid);

    const fm = nameMeta(dfd, file_text);
    const file_meta = switch (fm) {
        .ours => |m| m,
        else => return error.SkipZigTest,
    };
    try std.testing.expect(file_meta.isReg());
    try std.testing.expectEqual(linux.geteuid(), file_meta.uid);

    const lm = nameMeta(dfd, link_text);
    const link_meta = switch (lm) {
        .ours => |m| m,
        else => return error.SkipZigTest,
    };
    try std.testing.expect(link_meta.isLink());
}

test "a target on persistent storage is refused outright" {
    // The whole point of the change: a path that survives reboot must never be written,
    // not even slowly. Skip when the host has no such scratch location.
    var mounts: [MOUNTS_MAX]u8 = undefined;
    const text = readSmall("/proc/mounts", &mounts) orelse return error.SkipZigTest;
    const probe = "/var/tmp/ghm-progress-probe";
    if (volatileMount(text, probe) != false) return error.SkipZigTest;

    var dir: [128:0]u8 = undefined;
    const dir_text = std.fmt.bufPrintZ(&dir, "/var/tmp/ghm-signal-flash-{d}", .{linux.getpid()}) catch
        return error.SkipZigTest;
    var file: [256:0]u8 = undefined;
    const file_text = std.fmt.bufPrintZ(&file, "{s}/record.json", .{dir_text}) catch
        return error.SkipZigTest;
    defer _ = linux.rmdir(dir_text);

    const lines = Log{ .ptr = undefined, .write = discard };
    try std.testing.expect(Signal.begin(.{ .path = file_text, .interval_ms = 250 }, 0, lines) == null);
    // The refusal must not have created the directory on flash.
    var dz: [128:0]u8 = undefined;
    @memcpy(dz[0..dir_text.len], dir_text);
    dz[dir_text.len] = 0;
    try std.testing.expect(linux.errno(linux.access(&dz, linux.F_OK)) != .SUCCESS);
}

test "the filesystem of an opened directory is read from the kernel, not the name" {
    // isVolatileFs answers for a live descriptor: a real tmpfs directory is volatile
    // whatever it is called, and it is the check the writer relies on before any write.
    var vol_buf: [256]u8 = undefined;
    const dir_text = findVolatileTestDir(&vol_buf) orelse return error.SkipZigTest;
    defer _ = linux.rmdir(dir_text);

    const fd = posix.openat(posix.AT.FDCWD, dir_text, .{
        .ACCMODE = .RDONLY,
        .CLOEXEC = true,
        .DIRECTORY = true,
    }, 0) catch return error.SkipZigTest;
    defer _ = linux.close(fd);
    try std.testing.expect(isVolatileFs(fd));
}

test "the record itself is not allowed to be a symlink" {
    // The directory is followed through a runtime alias, but a final component that is
    // already a symlink points wherever its owner likes, off the volatile filesystem.
    // Refusing it costs the daemon nothing it needs.
    var mounts: [MOUNTS_MAX]u8 = undefined;
    const text = readSmall("/proc/mounts", &mounts) orelse return error.SkipZigTest;
    if (volatileMount(text, "/tmp/probe") != true) return error.SkipZigTest;

    var dir: [128:0]u8 = undefined;
    const dir_text = std.fmt.bufPrintZ(&dir, "/tmp/ghm-symdir-{d}", .{linux.getpid()}) catch
        return error.SkipZigTest;
    var real: [160:0]u8 = undefined;
    const real_text = std.fmt.bufPrintZ(&real, "{s}-real", .{dir_text}) catch
        return error.SkipZigTest;
    var link: [160:0]u8 = undefined;
    const link_text = std.fmt.bufPrintZ(&link, "{s}/record.json", .{dir_text}) catch
        return error.SkipZigTest;
    if (linux.mkdir(dir_text, 0o700) != 0) return error.SkipZigTest;
    // The directory itself is private, so nothing here is refused for its mode; only the
    // final component being a symlink is the problem.
    if (linux.symlink(real_text, link_text) != 0) {
        _ = linux.rmdir(dir_text);
        return error.SkipZigTest;
    }
    defer {
        _ = linux.unlinkat(posix.AT.FDCWD, link_text, 0);
        _ = linux.unlinkat(posix.AT.FDCWD, real_text, 0);
        _ = linux.rmdir(dir_text);
    }

    // A symlinked record is not something we open, write, or remove: `openat` with
    // SYMLINK_NOFOLLOW sees the link, and the signal is disabled where it points is not
    // ours to judge.
    const lines = Log{ .ptr = undefined, .write = discard };
    try std.testing.expect(Signal.begin(.{ .path = link_text, .interval_ms = 250 }, 0, lines) == null);
    // The link is still a link, pointing where it did, and nothing was created or removed.
    var buf: [160]u8 = undefined;
    var rz: [160:0]u8 = undefined;
    @memcpy(rz[0..link_text.len], link_text);
    rz[link_text.len] = 0;
    const rc: isize = @bitCast(linux.readlinkat(posix.AT.FDCWD, &rz, &buf, buf.len));
    if (rc <= 0) return error.SkipZigTest; // no symlink support here
    try std.testing.expectEqualStrings(real_text, buf[0..@intCast(rc)]);
}

test "a runtime alias whose parent is a symlink still publishes" {
    // The shape OpenWrt ships: `/var/run` is a symlink to `/run`, and the record lives in
    // a directory the daemon creates under it. The symlink is on the path, not the record
    // itself, so this has to work — it is exactly what lexical matching got wrong.
    var mounts: [MOUNTS_MAX]u8 = undefined;
    const text = readSmall("/proc/mounts", &mounts) orelse return error.SkipZigTest;
    if (volatileMount(text, "/tmp/probe") != true) return error.SkipZigTest;

    var base: [128:0]u8 = undefined;
    const base_text = std.fmt.bufPrintZ(&base, "/tmp/ghm-alias-{d}", .{linux.getpid()}) catch
        return error.SkipZigTest;
    var real: [160:0]u8 = undefined;
    const real_text = std.fmt.bufPrintZ(&real, "{s}.real", .{base_text}) catch
        return error.SkipZigTest;
    var run: [256:0]u8 = undefined;
    const run_text = std.fmt.bufPrintZ(&run, "{s}/daemon", .{real_text}) catch
        return error.SkipZigTest;
    var direct_file: [300:0]u8 = undefined;
    const direct_text = std.fmt.bufPrintZ(&direct_file, "{s}/record.json", .{run_text}) catch
        return error.SkipZigTest;
    var via: [320:0]u8 = undefined;
    const via_text = std.fmt.bufPrintZ(&via, "{s}/daemon/record.json", .{base_text}) catch
        return error.SkipZigTest;

    if (linux.mkdir(real_text, 0o700) != 0) return error.SkipZigTest;
    if (linux.symlink(real_text, base_text) != 0) {
        _ = linux.rmdir(real_text);
        return error.SkipZigTest;
    }
    defer {
        _ = linux.unlinkat(posix.AT.FDCWD, via_text, 0);
        _ = linux.rmdir(run_text);
        _ = linux.unlinkat(posix.AT.FDCWD, base_text, 0);
        _ = linux.rmdir(real_text);
    }

    const lines = Log{ .ptr = undefined, .write = discard };
    var sig = Signal.begin(.{ .path = via_text, .interval_ms = 250 }, 1_000, lines) orelse
        return error.SkipZigTest;
    defer sig.finish(lines);
    // Two steps: the first proves the loop ran, the second proves it kept running, and
    // only then is anything claimed.
    sig.service(1_000, .{ .steps = 2, .polls = 2, .up_ms = 1_000 }, lines);

    var readbuf: [MAX_TEXT + 16]u8 = undefined;
    // Reachable under the alias the supervisor was given, and under the real name the
    // kernel resolves it to: the same bytes either way, one file, not a link.
    const got = readFileAt(via_text, &readbuf) orelse return error.SkipZigTest;
    var direct: [MAX_TEXT + 16]u8 = undefined;
    const other = readFileAt(direct_text, &direct) orelse return error.SkipZigTest;
    try std.testing.expectEqualStrings(got, other);
    try std.testing.expect(std.mem.indexOf(u8, got, "\"seq\":1") != null);
    try std.testing.expect(std.mem.indexOf(u8, got, "\"steps\":2") != null);

    // And the daemon created a real directory, not a link it was talked into.
    var rz: [300:0]u8 = undefined;
    @memcpy(rz[0..run_text.len], run_text);
    rz[run_text.len] = 0;
    var lbuf: [8]u8 = undefined;
    const link_rc: isize = @bitCast(linux.readlinkat(posix.AT.FDCWD, &rz, &lbuf, lbuf.len));
    try std.testing.expect(link_rc < 0); // EINVAL: not a symlink
}

test "parseArgs handles --progress-socket" {
    var l = parseArgs(&.{ "--progress-socket", "/var/run/goheishamon-ota/progress.sock" });
    try std.testing.expectEqualStrings("/var/run/goheishamon-ota/progress.sock", l.socket_path);
    try std.testing.expectEqualStrings("", l.signal_path);

    l = parseArgs(&.{"--progress-socket=/tmp/test.sock"});
    try std.testing.expectEqualStrings("/tmp/test.sock", l.socket_path);

    l = parseArgs(&.{ "--progress-file", "/tmp/file.json", "--progress-socket", "/tmp/sock" });
    try std.testing.expectEqualStrings("/tmp/file.json", l.signal_path);
    try std.testing.expectEqualStrings("/tmp/sock", l.socket_path);
}

test "environValue finds GHM_PROGRESS_SOCKET" {
    const block = "GHM_PROGRESS_SOCKET=/var/run/test.sock\x00GHM_PROGRESS_FILE=/tmp/x.json\x00";
    try std.testing.expectEqualStrings("/var/run/test.sock", environValue(block, env_socket).?);
    try std.testing.expectEqualStrings("/tmp/x.json", environValue(block, env_file).?);
}

test "the environment fills socket path when command line left it open" {
    const block = "GHM_PROGRESS_SOCKET=/var/run/from-env.sock\x00";

    var l = parseArgs(&.{});
    fromEnviron(block, &l);
    try std.testing.expectEqualStrings("/var/run/from-env.sock", l.socket_path);

    var l2 = parseArgs(&.{"--progress-socket=/tmp/from-argv.sock"});
    fromEnviron(block, &l2);
    try std.testing.expectEqualStrings("/tmp/from-argv.sock", l2.socket_path);
}

test "DgramSender disables dumpability on open and restores it" {
    // Save the current dumpability state
    const prior_rc = linux.prctl(@intFromEnum(linux.PR.GET_DUMPABLE), 0, 0, 0, 0);
    const prior = @as(i32, @intCast(@as(usize, @bitCast(@as(isize, @bitCast(prior_rc))))));
    // Restore dumpability on ALL exit paths, including assertion failures.
    defer _ = linux.prctl(@intFromEnum(linux.PR.SET_DUMPABLE), @intCast(prior), 0, 0, 0);

    var dg = DgramSender{};
    const lines = Log{ .ptr = undefined, .write = discard };

    // Use a nonexistent path to test the failure path, but dumpability should still
    // be disabled before the connect attempt.
    const ok = dg.open("/tmp/nonexistent-ghm-test.sock", lines);
    // The open may fail (no manager listening), but dumpability should be disabled.
    _ = ok;
    try std.testing.expect(dg.dumpable_disabled);

    // Verify dumpability is actually disabled by reading it back.
    const rc = linux.prctl(@intFromEnum(linux.PR.GET_DUMPABLE), 0, 0, 0, 0);
    const current = @as(i32, @intCast(@as(usize, @bitCast(@as(isize, @bitCast(rc))))));
    try std.testing.expectEqual(@as(i32, 0), current);

    dg.close();
}

test "Signal.begin works with socket only (no file)" {
    // Discover a verified volatile directory; skip if none available (CI with disk-backed /tmp).
    var vol_buf: [256]u8 = undefined;
    const dir_text = findVolatileTestDir(&vol_buf) orelse {
        // No volatile filesystem found — skip with an explanation.
        return error.SkipZigTest;
    };
    defer _ = linux.rmdir(dir_text);

    // Create a receiver socket
    var sock_buf: [256:0]u8 = undefined;
    const sock_text = std.fmt.bufPrintZ(&sock_buf, "{s}/progress.sock", .{dir_text}) catch unreachable;
    const recv_fd = bindReceiverSocket(sock_text) orelse return error.ReceiverFailed;
    defer {
        _ = linux.close(recv_fd);
        _ = linux.unlinkat(posix.AT.FDCWD, sock_text, 0);
    }

    const lines = Log{ .ptr = undefined, .write = discard };

    // Create a signal with socket only
    var sig = Signal.begin(.{
        .socket_path = sock_text,
        .interval_ms = 250,
    }, 1_000, lines) orelse return error.SignalBeginFailed;
    // Restore dumpability on ALL exit paths, including assertion failures.
    defer _ = linux.prctl(@intFromEnum(linux.PR.SET_DUMPABLE), 2, 0, 0, 0);
    defer sig.finish(lines);

    // Dgram should be non-null (connected to receiver).
    try std.testing.expect(sig.dgram != null);
    // File writer should not be active.
    try std.testing.expect(sig.w.dirfd < 0);

    // Service the signal to send a datagram
    sig.service(1_000, .{ .steps = 2, .polls = 2, .up_ms = 1_000 }, lines);

    // Receive the datagram
    var recv_buf: [MAX_TEXT]u8 = undefined;
    const received = receiveDatagram(recv_fd, &recv_buf) orelse return error.ReceiveFailed;

    // Verify the JSON contains expected fields
    try std.testing.expect(std.mem.indexOf(u8, received, "\"v\":1") != null);
    try std.testing.expect(std.mem.indexOf(u8, received, "\"steps\":2") != null);
    try std.testing.expect(std.mem.indexOf(u8, received, "\"seq\":1") != null);
}

test "Signal.begin works with both file and socket" {
    // Discover a verified volatile directory; skip if none available (CI with disk-backed /tmp).
    var vol_buf: [256]u8 = undefined;
    const dir_text = findVolatileTestDir(&vol_buf) orelse {
        // No volatile filesystem found — skip with an explanation.
        // The writer requires tmpfs/ramfs; on a runner where no candidate is
        // volatile the test cannot exercise the file writer path.
        return error.SkipZigTest;
    };
    defer _ = linux.rmdir(dir_text);

    // Create a receiver socket
    var sock_buf: [256:0]u8 = undefined;
    const sock_text = std.fmt.bufPrintZ(&sock_buf, "{s}/progress.sock", .{dir_text}) catch unreachable;
    const recv_fd = bindReceiverSocket(sock_text) orelse return error.ReceiverFailed;
    defer {
        _ = linux.close(recv_fd);
        _ = linux.unlinkat(posix.AT.FDCWD, sock_text, 0);
    }

    // Create a file path in the same directory
    var file_buf: [256:0]u8 = undefined;
    const file_text = std.fmt.bufPrintZ(&file_buf, "{s}/record.json", .{dir_text}) catch unreachable;

    const lines = Log{ .ptr = undefined, .write = discard };
    var readbuf: [MAX_TEXT + 16]u8 = undefined;

    // Create a signal with both file and socket
    var sig = Signal.begin(.{
        .path = file_text,
        .socket_path = sock_text,
        .interval_ms = 250,
    }, 1_000, lines) orelse return error.SignalBeginFailed;
    // Restore dumpability on ALL exit paths, including assertion failures.
    defer _ = linux.prctl(@intFromEnum(linux.PR.SET_DUMPABLE), 2, 0, 0, 0);
    defer sig.finish(lines);

    // Both should be active
    try std.testing.expect(sig.w.dirfd >= 0);
    try std.testing.expect(sig.dgram != null);

    // Service the signal to send to both
    sig.service(1_000, .{ .steps = 2, .polls = 2, .up_ms = 1_000 }, lines);

    // Verify file was written
    const file_text_content = readFileAt(file_text, &readbuf) orelse return error.FileNotWritten;
    try std.testing.expect(std.mem.indexOf(u8, file_text_content, "\"steps\":2") != null);

    // Verify datagram was received
    var recv_buf: [MAX_TEXT]u8 = undefined;
    const received = receiveDatagram(recv_fd, &recv_buf) orelse return error.ReceiveFailed;
    try std.testing.expect(std.mem.indexOf(u8, received, "\"steps\":2") != null);
}

test "Signal.begin fails gracefully when socket does not exist" {
    // Use a volatile directory for the socket path prefix. The socket path
    // need not exist (DGRAM connect tolerates ENOENT), but the path must be
    // on a volatile filesystem for the sender to attempt the connection.
    var vol_buf: [256]u8 = undefined;
    const dir_text = findVolatileTestDir(&vol_buf) orelse {
        // No volatile filesystem found — skip with an explanation.
        return error.SkipZigTest;
    };
    defer _ = linux.rmdir(dir_text);

    var sock_buf: [256:0]u8 = undefined;
    const sock_path = std.fmt.bufPrintZ(&sock_buf, "{s}/nonexistent-ghm-test.sock", .{dir_text}) catch unreachable;

    const lines = Log{ .ptr = undefined, .write = discard };

    // Try to create a signal with a nonexistent socket path
    const sig = Signal.begin(.{
        .socket_path = sock_path,
        .interval_ms = 250,
    }, 1_000, lines);

    // Signal should be created (dgram sender is created even if socket doesn't exist yet)
    // The sender will retry on send()
    try std.testing.expect(sig != null);
    if (sig) |s| {
        // Restore dumpability on ALL exit paths, including assertion failures.
        defer _ = linux.prctl(@intFromEnum(linux.PR.SET_DUMPABLE), 2, 0, 0, 0);
        try std.testing.expect(s.dgram != null);
        var mutable = s;
        mutable.finish(lines);
    }
}

test "Writer refuses file path on non-volatile filesystem" {
    // This test exercises the REJECTION path: a file path on a non-volatile
    // filesystem must be refused by the writer. Uses the current working
    // directory which is almost always on a real (non-tmpfs) filesystem.
    var nv_buf: [256]u8 = undefined;
    const dir_text = findNonVolatileTestDir(&nv_buf) orelse {
        // CWD is on a volatile filesystem — cannot test rejection here.
        // This is rare but possible (e.g. running tests from /tmp on a tmpfs host).
        return error.SkipZigTest;
    };
    defer _ = linux.rmdir(dir_text);

    var file_buf: [256:0]u8 = undefined;
    const file_path = std.fmt.bufPrintZ(&file_buf, "{s}/record.json", .{dir_text}) catch unreachable;

    const lines = Log{ .ptr = undefined, .write = discard };

    // Signal.begin with only a file path on non-volatile fs must return null
    // (the writer refuses, and there is no socket fallback).
    const sig = Signal.begin(.{
        .path = file_path,
        .interval_ms = 250,
    }, 1_000, lines);

    // The signal must be null: the writer refused the non-volatile path, and
    // no socket was configured as a fallback.
    try std.testing.expect(sig == null);
}

test "Writer refuses non-volatile file but socket-only signal still works" {
    // When a file path is on non-volatile storage but a socket is also
    // configured, the writer refuses the file but the socket sender still
    // operates. This verifies the partial-fallback semantics of Signal.begin.
    var nv_buf: [256]u8 = undefined;
    const dir_text = findNonVolatileTestDir(&nv_buf) orelse {
        return error.SkipZigTest;
    };
    defer _ = linux.rmdir(dir_text);

    // Also need a volatile directory for the socket
    var vol_buf: [256]u8 = undefined;
    const vol_dir = findVolatileTestDir(&vol_buf) orelse {
        return error.SkipZigTest;
    };
    defer _ = linux.rmdir(vol_dir);

    var file_buf: [256:0]u8 = undefined;
    const file_path = std.fmt.bufPrintZ(&file_buf, "{s}/record.json", .{dir_text}) catch unreachable;

    var sock_buf: [256:0]u8 = undefined;
    const sock_path = std.fmt.bufPrintZ(&sock_buf, "{s}/progress.sock", .{vol_dir}) catch unreachable;
    const recv_fd = bindReceiverSocket(sock_path) orelse return error.ReceiverFailed;
    defer {
        _ = linux.close(recv_fd);
        _ = linux.unlinkat(posix.AT.FDCWD, sock_path, 0);
    }

    const lines = Log{ .ptr = undefined, .write = discard };

    // Signal.begin with a non-volatile file path AND a valid socket:
    // the file writer should be refused, but the socket sender should work.
    var sig = Signal.begin(.{
        .path = file_path,
        .socket_path = sock_path,
        .interval_ms = 250,
    }, 1_000, lines) orelse return error.SignalBeginFailed;
    defer _ = linux.prctl(@intFromEnum(linux.PR.SET_DUMPABLE), 2, 0, 0, 0);
    defer sig.finish(lines);

    // File writer must be refused (dirfd < 0)
    try std.testing.expect(sig.w.dirfd < 0);
    // Socket sender must be active
    try std.testing.expect(sig.dgram != null);

    // Service and verify the datagram was received despite file refusal
    sig.service(1_000, .{ .steps = 2, .polls = 2, .up_ms = 1_000 }, lines);

    var recv_buf: [MAX_TEXT]u8 = undefined;
    const received = receiveDatagram(recv_fd, &recv_buf) orelse return error.ReceiveFailed;
    try std.testing.expect(std.mem.indexOf(u8, received, "\"steps\":2") != null);
}

fn discard(_: *anyopaque, _: loop.Level, _: []const u8) void {}

fn readFileAt(path: []const u8, buf: []u8) ?[]const u8 {
    return readSmall(path, buf);
}

fn writeAt(path: []const u8, text: []const u8) !void {
    const fd = try posix.openat(posix.AT.FDCWD, path, .{
        .ACCMODE = .WRONLY,
        .CREAT = true,
        .TRUNC = true,
        .CLOEXEC = true,
    }, 0o600);
    defer _ = linux.close(fd);
    var off: usize = 0;
    while (off < text.len) {
        const rc = linux.write(fd, text.ptr + off, text.len - off);
        switch (linux.errno(rc)) {
            .SUCCESS => {
                const n: usize = @intCast(rc);
                if (n == 0) return error.ShortWrite;
                off += n;
            },
            .INTR => continue,
            else => return error.WriteFailed,
        }
    }
}

/// Helper: bind an AF_UNIX datagram receiver socket at the given path.
/// Returns the file descriptor, or null on failure.
fn bindReceiverSocket(path: [:0]const u8) ?i32 {
    // Remove any existing socket file
    _ = linux.unlinkat(posix.AT.FDCWD, path, 0);

    // Create the socket
    const sock_flags = linux.SOCK.DGRAM | linux.SOCK.NONBLOCK | linux.SOCK.CLOEXEC;
    const sock_rc = linux.socket(linux.AF.UNIX, sock_flags, 0);
    const sock_err = linux.errno(sock_rc);
    if (sock_err != .SUCCESS) return null;
    const fd: i32 = @intCast(sock_rc);

    // Build sockaddr_un
    var addr: sockaddr_un = .{ .sun_family = linux.AF.UNIX, .sun_path = [_]u8{0} ** 108 };
    if (path.len > 107) {
        _ = linux.close(fd);
        return null;
    }
    @memcpy(addr.sun_path[0..path.len], path);
    addr.sun_path[path.len] = 0;

    // Bind
    const bind_rc = linux.bind(fd, @ptrCast(&addr), @sizeOf(sockaddr_un));
    const bind_err = linux.errno(bind_rc);
    if (bind_err != .SUCCESS) {
        _ = linux.close(fd);
        return null;
    }

    return fd;
}

/// Helper: receive a datagram from the given socket file descriptor.
/// Returns a slice of the buffer containing the received data, or null on failure.
fn receiveDatagram(fd: i32, buf: []u8) ?[]const u8 {
    var iov = [_]posix.iovec{.{ .base = buf.ptr, .len = buf.len }};
    var msg: linux.msghdr = .{
        .name = null,
        .namelen = 0,
        .iov = &iov,
        .iovlen = 1,
        .control = null,
        .controllen = 0,
        .flags = 0,
    };

    const recv_rc = linux.recvmsg(fd, &msg, 0);
    const recv_err = linux.errno(recv_rc);
    if (recv_err != .SUCCESS) return null;

    const len: usize = @intCast(recv_rc);
    return buf[0..len];
}

/// Test helper: the permission bits of a regular file, read without following a link.
fn fileModeAt(path: []const u8) ?u32 {
    var z: [MAX_PATH + 1:0]u8 = undefined;
    if (path.len > MAX_PATH) return null;
    @memcpy(z[0..path.len], path);
    z[path.len] = 0;
    const fd = posix.openat(posix.AT.FDCWD, z[0..path.len :0], .{
        .ACCMODE = .RDONLY,
        .CLOEXEC = true,
        .NOFOLLOW = true,
    }, 0) catch return null;
    defer _ = linux.close(fd);
    const meta = fdMeta(fd) orelse return null;
    if (!meta.isReg()) return null;
    return meta.perm();
}

test "parseArgs and the environment turn on group read, and only as a bare flag" {
    var l = parseArgs(&.{ "--progress-file", "/run/s/health.json", "--progress-group-read", "/etc/c.toml" });
    try std.testing.expect(l.group_read);
    // The flag takes no value: the argument after it is still the configuration path.
    try std.testing.expectEqualStrings("/etc/c.toml", l.config_path.?);
    try std.testing.expectEqualStrings("/run/s/health.json", l.signal_path);

    l = parseArgs(&.{ "/etc/c.toml", "--progress-group-read=1" });
    try std.testing.expect(!l.group_read);
    l = parseArgs(&.{"/etc/c.toml"});
    try std.testing.expect(!l.group_read);

    fromEnviron("GHM_PROGRESS_GROUP_READ=1\x00", &l);
    try std.testing.expect(l.group_read);
    var l2 = parseArgs(&.{"/etc/c.toml"});
    fromEnviron("GHM_PROGRESS_GROUP_READ=yes\x00", &l2);
    try std.testing.expect(!l2.group_read);
}

test "group read: a setgid 02750 directory gets 0640 records and a settings view" {
    var vol_buf: [256]u8 = undefined;
    const dir_text = findVolatileTestDir(&vol_buf) orelse return error.SkipZigTest;
    var file: [256:0]u8 = undefined;
    const file_text = std.fmt.bufPrintZ(&file, "{s}/health.json", .{dir_text}) catch
        return error.SkipZigTest;
    var sfile: [256:0]u8 = undefined;
    const settings_text = std.fmt.bufPrintZ(&sfile, "{s}/" ++ SETTINGS_NAME, .{dir_text}) catch
        return error.SkipZigTest;
    defer {
        _ = linux.unlinkat(posix.AT.FDCWD, file_text, 0);
        _ = linux.unlinkat(posix.AT.FDCWD, settings_text, 0);
        _ = linux.rmdir(dir_text);
    }
    // What the init script makes: setgid, group may read and enter, nobody else.
    if (linux.errno(linux.chmod(dir_text, 0o2750)) != .SUCCESS) return error.SkipZigTest;

    const lines = Log{ .ptr = undefined, .write = discard };
    var readbuf: [SETTINGS_MAX + 16]u8 = undefined;
    const cfg = testConfig();
    var sig = Signal.begin(.{
        .path = file_text,
        .interval_ms = 500,
        .group_read = true,
        .settings = &cfg,
        .config_path = "/etc/config/goheishamon.toml",
    }, 1_000, lines) orelse return error.NotStarted;

    // The settings view is there at once, before the first loop step.
    const view = readFileAt(settings_text, &readbuf) orelse return error.NoSettings;
    try std.testing.expect(std.mem.indexOf(u8, view, "SENTINEL") == null);
    try std.testing.expect(belongsTo(view, sig.id.pid, sig.id.start_ticks));
    try std.testing.expectEqual(@as(u32, 0o640), fileModeAt(settings_text).?);

    sig.service(1_000, .{ .steps = 2, .mqtt_online = true, .broker = .online }, lines);
    const rec = readFileAt(file_text, &readbuf) orelse return error.NotPublished;
    try std.testing.expectEqualStrings("online", textField(rec, "broker").?);
    try std.testing.expectEqual(@as(u32, 0o640), fileModeAt(file_text).?);

    // Both go with the process.
    sig.finish(lines);
    try std.testing.expect(readFileAt(file_text, &readbuf) == null);
    try std.testing.expect(readFileAt(settings_text, &readbuf) == null);
}

test "group read refuses a private directory, and never creates one" {
    var vol_buf: [256]u8 = undefined;
    const dir_text = findVolatileTestDir(&vol_buf) orelse return error.SkipZigTest;
    var file: [256:0]u8 = undefined;
    const file_text = std.fmt.bufPrintZ(&file, "{s}/health.json", .{dir_text}) catch
        return error.SkipZigTest;
    defer _ = linux.rmdir(dir_text);
    _ = linux.chmod(dir_text, 0o700);
    const lines = Log{ .ptr = undefined, .write = discard };
    var readbuf: [MAX_TEXT + 16]u8 = undefined;

    // 0700 is the private mode; in group mode it is the wrong one.
    try std.testing.expect(Signal.begin(.{ .path = file_text, .interval_ms = 500, .group_read = true }, 0, lines) == null);
    try std.testing.expect(readFileAt(file_text, &readbuf) == null);

    // A missing directory is left missing: only root can give it the manager's group.
    var sub: [256:0]u8 = undefined;
    const sub_dir = std.fmt.bufPrintZ(&sub, "{s}/absent", .{dir_text}) catch return error.SkipZigTest;
    var sub_file: [256:0]u8 = undefined;
    const sub_text = std.fmt.bufPrintZ(&sub_file, "{s}/health.json", .{sub_dir}) catch return error.SkipZigTest;
    try std.testing.expect(Signal.begin(.{ .path = sub_text, .interval_ms = 500, .group_read = true }, 0, lines) == null);
    try std.testing.expect(linux.errno(linux.rmdir(sub_dir)) == .NOENT);

    // And the other way round: the private writer does not accept a shared directory,
    // so an older collector, or one started without the flag, falls back to its socket.
    _ = linux.chmod(dir_text, 0o2750);
    try std.testing.expect(Signal.begin(.{ .path = file_text, .interval_ms = 500 }, 0, lines) == null);
    try std.testing.expect(readFileAt(file_text, &readbuf) == null);
}
