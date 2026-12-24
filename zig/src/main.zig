/// The process: read the configuration, build the parts, run the daemon until the
/// supervisor says to stop.
///
/// This file is the only one that knows where things live in the filesystem, that
/// a file descriptor can be polled, and that a signal exists. Everything of
/// consequence — what a frame means, what the broker may ask the heat pump to do,
/// when to reconnect — is in `daemon.zig` and the layers below it, where it can be
/// tested without a device, a broker or a second process.
///
/// Log lines go to stdout with no timestamp of their own: procd captures stdout and
/// hands it to the system log, which adds the time and the service name. Nothing
/// here opens a log file, either: the overlay has 244 KiB free, and a daemon that
/// survives by writing its own logs into it will not survive the winter.
const std = @import("std");
const daemon = @import("daemon");
const protocol = @import("protocol");
const net = @import("net");
const secure = @import("secure");
const build_options = @import("build_options");

const broker_mod = secure.broker;
const clock = protocol.clock;
const config = protocol.config;
const entropy = protocol.entropy;
const loop = protocol.loop;
const progress = protocol.progress;
const serial_posix = protocol.serial_posix;
const tls = secure.tls;

const dns = net.dns;
const tr = net.transport;
const linux = std.os.linux;

/// The configuration file. Go ignores its arguments and always reads this path;
/// the argument here is so an operator can try a candidate file without writing it
/// to the overlay, and it defaults to the same place.
const default_config_path = "/etc/config/goheishamon.toml";
/// The whole file must fit. A truncated read is refused rather than parsed, because
/// a cut-off certificate or a half-read key means something else entirely.
const MAX_CONFIG: usize = 16 * 1024;
/// Longest sleep between iterations. Signals and clock drift are noticed within
/// this, and it is short enough that a stall timer cannot be missed by much.
const MAX_SLEEP_MS: i64 = 1_000;
/// Floor for a poll that was told to return immediately. Without it, a session with
/// a full socket buffer would spin the CPU at the loop's own speed.
const MIN_SLEEP_MS: i64 = 5;

/// Everything the process owns: one of each, in .bss. A device with no swap should
/// not be asked to fragment a heap it does not have, and none of these need to be
/// freed while the process runs.
const State = struct {
    parsed: config.Result = .{},
    d: daemon.Daemon = undefined,
    brk: broker_mod.Broker = undefined,
    creds: tls.Credentials = undefined,
    gate: entropy.Gate = .{},
    time: clock.System = .{},
    opener: serial_posix.Opener = .{ .path = "" },
    servers: [dns.MAX_SERVERS]dns.Server = undefined,
    config_text: [MAX_CONFIG]u8 = undefined,
    config_len: usize = 0,
    log_level: Level = .info,
    launch: progress.Launch = .{},
    environ: [progress.ENVIRON_MAX]u8 = undefined,
    environ_len: usize = 0,
    signal: ?progress.Signal = null,
};

var state: State = .{};
/// Written by the signal handler, read by the loop. `bool` is enough: the only
/// decision is whether to keep going.
var stopping = std.atomic.Value(bool).init(false);

pub fn main(init: std.process.Init.Minimal) void {
    var it = init.args.iterate();
    _ = it.next(); // argv[0]
    var args_buf: [64][]const u8 = undefined;
    var argc: usize = 0;
    while (it.next()) |a| : (argc += 1) {
        if (argc >= args_buf.len) break;
        args_buf[argc] = a;
    }
    // `--version` answers before anything else is read: a version query must work on a
    // device whose configuration is missing or broken, which is exactly when it is asked.
    for (args_buf[0..argc]) |a| {
        if (std.mem.eql(u8, a, "--version")) {
            writeBytes("goheishamon " ++ build_options.version ++ "\n");
            exit(0);
        }
    }
    state.launch = progress.parseArgs(args_buf[0..argc]);
    if (state.launch.signal_path.len == 0) {
        // The flags are absent, so check the environment before giving up on the signal.
        const n = readFile("/proc/self/environ", &state.environ) catch 0;
        state.environ_len = n;
        progress.fromEnviron(state.environ[0..n], &state.launch);
    }

    const path = state.launch.config_path orelse default_config_path;
    const n = readFile(path, &state.config_text) catch |err| {
        logAt(.err, "{s}: {s}", .{ path, @errorName(err) });
        exit(1);
    };
    state.config_len = n;

    run(path) catch |err| {
        logAt(.err, "fatal: {s}", .{@errorName(err)});
        exit(1);
    };
    exit(0);
}

fn run(path: []const u8) RunError!void {
    state.parsed = config.parse(state.config_text[0..state.config_len]);
    if (state.parsed.failed()) {
        const e = state.parsed.err.?;
        logAt(.err, "{s}:{d}: {s}: {s}", .{ path, e.line, @tagName(e.tag), e.detail });
        return error.BadConfig;
    }
    const c = &state.parsed.config;
    state.log_level = Level.from(c.log_level.slice());
    logAt(.info, "goheishamon {s} starting", .{build_options.version});

    // Keys the config struct does not have. Go decodes them into nothing and says
    // nothing, so a typo in `MqttCaCertFile` leaves the daemon running without a
    // trust anchor while the operator believes TLS is verified. One line each, and
    // only a warning: an unknown key is not a reason to stop polling a heat pump.
    for (state.parsed.undecoded[0..state.parsed.undecoded_len]) |key| {
        logAt(.warn, "unknown config option: {s}", .{key.slice()});
    }

    if (c.device.len == 0) return error.NoDevice;
    if (c.mqtt_server.len == 0) return error.NoBroker;

    installSignalHandlers();

    const n_servers = readResolv();
    const servers = state.servers[0..n_servers];

    // The broker object first, and TLS set up before anything can fail: an
    // unreadable CA is a configuration error, and starting a session that silently
    // skips verification is the one thing this daemon must not do. Go logs and
    // continues; this refuses to start (CE-021).
    state.brk = broker_mod.Broker.init(.{
        .host = c.mqtt_server.slice(),
        .port = brokerPort(c),
        .use_tls = c.mqtt_use_tls,
        .insecure_skip_verify = c.mqtt_tls_insecure,
    }, servers, &state.gate, state.time.source());

    if (c.mqtt_use_tls) {
        // TLS with nothing to verify the broker against is a contradiction, and this
        // is the one place it can be caught before a connection is attempted.
        if (c.mqtt_ca_cert_file.len == 0) return error.NoCaFile;
        // Parsing happens here and at most once more, when the entropy pool has
        // warmed up enough to seed a key parse. It never happens on a reconnect, and
        // it never falls back to an unverified connection: a CA file the operator got
        // wrong is reported through the transport's failure reason instead (CE-021).
        state.brk.prepareCredentials(.{
            .ca_file = c.mqtt_ca_cert_file.slice(),
            .cert_file = c.mqtt_client_cert_file.slice(),
            .key_file = c.mqtt_client_key_file.slice(),
        }, tls.PosixFileReader.reader(), &state.creds);
    }

    // The daemon is last: it keeps pointers into `state`, so nothing it refers to
    // may move after this point.
    state.opener = .{ .path = c.device.slice() };
    daemon.Daemon.build(.{
        .parsed = state.parsed,
        .serial = state.opener.serialOpener(),
        .time = state.time.source(),
        .gate = &state.gate,
        .entropy_files = entropy.PosixReader.reader(),
        .files = .{ .ptr = undefined, .read = readFileHook },
        .broker = .{
            .ptr = @ptrCast(&state.brk),
            .transport = brokerTransport,
            .service = brokerService,
            .deadline = brokerDeadline,
            .describe = brokerDescribe,
        },
        .wait = .{ .ptr = undefined, .until = waitFor },
        .sink = .{ .ptr = undefined, .write = writeLog },
    }, &state.d);

    // The readiness signal only begins after every startup check has passed. Config,
    // TLS credentials, the broker and the daemon itself are all wired; the next thing
    // that happens is the first event-loop step. A bad configuration never reaches
    // here, so a broken option cannot overwrite or delete a previous record.
    if (state.launch.ignored != .none) {
        logAt(.warn, "ignored progress option: {s}", .{@tagName(state.launch.ignored)});
    }
    if (state.launch.signal_path.len > 0 or state.launch.socket_path.len > 0) {
        state.signal = progress.Signal.begin(.{
            .path = state.launch.signal_path,
            .socket_path = state.launch.socket_path,
            .interval_ms = state.launch.interval_ms,
            .nonce = state.launch.nonce,
            .cfg_hash = progress.digest(state.config_text[0..state.config_len]),
            .cfg_len = state.config_len,
            .unknown_keys = state.parsed.undecoded_len,
            .group_read = state.launch.group_read,
            .settings = &state.parsed.config,
            .config_path = path,
        }, state.d.nowMs(), .{ .ptr = undefined, .write = writeLog });
    }

    while (!stopping.load(.unordered)) {
        state.d.step();
        if (state.signal) |*sig| {
            sig.service(state.d.nowMs(), signalCounters(&state.d), .{ .ptr = undefined, .write = writeLog });
        }
        var wake = state.d.wake(state.d.nowMs());
        // The record goes out on its own interval, not on whatever woke the loop last.
        if (state.signal) |*sig| wake = @min(wake, sig.next_ms);
        waitFor(undefined, wake);
    }

    if (state.signal) |*sig| sig.finish(.{ .ptr = undefined, .write = writeLog });
    state.d.requestStop();
    const spent = state.d.drain();
    logAt(.info, "stopped after {d}ms of flush", .{spent});
    state.brk.deinit();
}

pub const RunError = error{
    BadConfig,
    NoDevice,
    NoBroker,
    NoCaFile,
};

/// The loop's own tallies, as the readiness signal reports them.
fn signalCounters(d: *daemon.Daemon) progress.Counters {
    const s = d.lp.stats;
    return .{
        .steps = s.iterations,
        .last_step_ms = d.lp.last_now,
        .up_ms = d.nowMs() -| d.boot_ms,
        .polls = s.polls + s.extra_polls,
        .sent = s.totalSent(),
        .frames = s.data_frames + s.extra_frames + s.optional_frames,
        .pump_online = d.lp.online,
        .entropy_open = d.gate_was_ready,
        .mqtt_online = d.online,
        .broker = brokerState(d.sess.state, state.brk.stage),
        .last_frame_ms = if (d.lp.has_frame) d.lp.last_frame_ms else 0,
        .last_publish_ms = d.sess.stats.last_publish_ms,
        .readings = if (d.lp.has_frame) progress.readingsFromFrame(&d.lp.last_frame) else null,
    };
}

/// One word for where the broker connection is: the session's own state, and while it
/// is connecting, which step of the transport it is on.
fn brokerState(sess: secure.mqtt.SessionState, stage: broker_mod.Stage) progress.Broker {
    return switch (sess) {
        .closed => .closed,
        .online => .online,
        .backoff => .backoff,
        .stopping => .stopping,
        .connecting => switch (stage) {
            .resolving => .resolving,
            .entropy => .entropy,
            .handshake => .handshake,
            .failed => .failed,
            .idle, .connect, .ready => .connecting,
        },
    };
}

/// The port as configured. Go's default is 1883; with TLS on and no port given,
/// 8883 is what every broker listens on and what an operator who set only
/// `MqttUseTLS` expects.
fn brokerPort(c: *const config.Config) u16 {
    return std.fmt.parseInt(u16, c.mqtt_port.slice(), 10) catch if (c.mqtt_use_tls) 8883 else 1883;
}

// ---------------------------------------------------------------------------
// Files
// ---------------------------------------------------------------------------

/// Reads a whole file into `buf`. A file that does not fit is `TooLarge`, never
/// silently truncated.
fn readFile(path: []const u8, buf: []u8) FileError!usize {
    const fd = std.posix.openat(std.posix.AT.FDCWD, path, .{ .CLOEXEC = true }, 0) catch
        return FileError.NotFound;
    defer _ = linux.close(fd);
    var total: usize = 0;
    while (total < buf.len) {
        const n = std.posix.read(fd, buf[total..]) catch return FileError.Unreadable;
        if (n == 0) break;
        total += n;
    }
    if (total == buf.len) {
        var probe: [1]u8 = undefined;
        if (std.posix.read(fd, &probe) catch 1 > 0) return FileError.TooLarge;
    }
    return total;
}

const FileError = error{ NotFound, Unreadable, TooLarge };

fn readFileHook(_: *anyopaque, path: []const u8, buf: []u8) daemon.FileError!usize {
    const n = readFile(path, buf) catch |err| switch (err) {
        FileError.NotFound => return daemon.FileError.NotFound,
        FileError.Unreadable => return daemon.FileError.Unreadable,
        FileError.TooLarge => return daemon.FileError.TooLarge,
    };
    return n;
}

fn readResolv() usize {
    var buf: [1024]u8 = undefined;
    const n = readFile("/etc/resolv.conf", &buf) catch |err| {
        logAt(.warn, "resolv.conf: {s}", .{@errorName(err)});
        return 0;
    };
    const count = dns.parseResolvConf(buf[0..n], &state.servers);
    if (count == 0) logAt(.warn, "no nameserver in /etc/resolv.conf", .{});
    return count;
}

// ---------------------------------------------------------------------------
// Broker hook
// ---------------------------------------------------------------------------

fn asBroker(ptr: *anyopaque) *broker_mod.Broker {
    return @ptrCast(@alignCast(ptr));
}

fn brokerTransport(ptr: *anyopaque) tr.Transport {
    return asBroker(ptr).transport();
}

fn brokerService(ptr: *anyopaque, now_ms: i64) void {
    _ = asBroker(ptr).service(now_ms);
}

fn brokerDeadline(ptr: *anyopaque, now_ms: i64) i64 {
    return asBroker(ptr).deadline(now_ms);
}

/// A few words for the log line, so "broker online" also says how: TLS over TCP, or
/// plain TCP, and what the last failure was when there is one.
fn brokerDescribe(ptr: *anyopaque, buf: []u8) []const u8 {
    const b = asBroker(ptr);
    var out: [160]u8 = undefined;
    var combined: [160]u8 = undefined;
    const head = if (b.opts.use_tls) "tls" else "tcp";
    var detail: []const u8 = switch (b.stage) {
        .ready => "",
        .failed => tr.reasonText(b.why),
        .resolving => "resolving",
        .entropy => "waiting for entropy",
        .connect => "connecting",
        .handshake => "handshaking",
        // Between attempts the transport is torn down, but the reason outlives it, and the
        // retry wait is when an operator reads it.
        .idle => if (b.why == .none) "idle" else tr.reasonText(b.why),
    };
    // A TLS failure carries the Mbed TLS text with it: the reason alone ("TLS
    // handshake failed") sends whoever reads the log looking at the wrong thing.
    const tls_text = b.tlsError();
    if (tls_text.len > 0) {
        detail = std.fmt.bufPrint(&combined, "{s} | {s}", .{ detail, tls_text }) catch detail;
    }
    const text = std.fmt.bufPrint(&out, "{s}{s}{s}", .{
        head,
        if (detail.len == 0) "" else " ",
        detail,
    }) catch return buf[0..0];
    if (buf.len < text.len) return buf[0..0];
    @memcpy(buf[0..text.len], text);
    return buf[0..text.len];
}

// ---------------------------------------------------------------------------
// Waiting and signals
// ---------------------------------------------------------------------------

/// Blocks until the serial port, the broker socket, the resolver's datagram socket
/// or the deadline moves. The device runs one other process and needs its CPU, so
/// an idle daemon sleeps in `poll` rather than counting milliseconds.
fn waitFor(_: *anyopaque, wake_ms: i64) void {
    const now = state.time.nowMs();
    var timeout: i64 = wake_ms -| now;
    if (timeout > MAX_SLEEP_MS) timeout = MAX_SLEEP_MS;
    // A deadline that has passed means there is work to do, but "work" here can be
    // a write the broker's socket will not take yet. Polling for writability with a
    // short floor is what keeps that from becoming a spin loop.
    if (timeout < MIN_SLEEP_MS) timeout = MIN_SLEEP_MS;
    const ms: i32 = @intCast(@min(timeout, MAX_SLEEP_MS));

    var fds: [3]linux.pollfd = undefined;
    var n: usize = 0;
    // Only descriptors somebody will service: `poll` reports a condition until it is
    // consumed. During the shutdown flush nobody reads the pump's answers any more.
    // While the rest of a frame is on the wire each byte would be a wakeup for nothing:
    // the loop's deadline already covers that wait, and only the port sits it out.
    if (!state.d.stopping and state.d.link.quietUntil(now) == null) {
        if (state.opener.device) |*dev| {
            fds[n] = .{ .fd = dev.fd, .events = linux.POLL.IN, .revents = 0 };
            n += 1;
        }
    }
    if (state.brk.descriptor()) |fd| {
        const sess = &state.d.sess;
        if (state.brk.pollEvents(sess.active(), sess.wantsWrite())) |ev| {
            fds[n] = .{ .fd = fd, .events = ev, .revents = 0 };
            n += 1;
        }
    }
    if (state.brk.dnsDescriptor()) |fd| {
        fds[n] = .{ .fd = fd, .events = linux.POLL.IN, .revents = 0 };
        n += 1;
    }
    // With nothing to wait for, the timeout is the whole wait: that is the serial
    // port's reopen backoff, and the poll interval covers the rest.
    if (n == 0) {
        var none = [1]linux.pollfd{.{ .fd = -1, .events = 0, .revents = 0 }};
        _ = linux.poll(&none, 0, ms);
        return;
    }
    // EINTR is how a signal arrives: return, and let the caller look at `stopping`
    // before doing anything else. No SA_RESTART, for the same reason.
    _ = linux.poll(&fds, n, ms);
}

fn onSignal(sig: std.posix.SIG) callconv(.c) void {
    _ = sig;
    stopping.store(true, .unordered);
}

/// SIGTERM and SIGINT ask for the graceful end: stop polling, take the availability
/// topic offline, flush what is queued, say DISCONNECT. SIGHUP means the same here,
/// because the way an operator reloads this service is by restarting it. The last
/// will is what announces a crash, so this hand is only for the ordinary case of a
/// restart or an upgrade.
fn installSignalHandlers() void {
    const action = std.posix.Sigaction{
        .handler = .{ .handler = onSignal },
        .mask = std.posix.sigemptyset(),
        .flags = 0,
    };
    std.posix.sigaction(std.posix.SIG.TERM, &action, null);
    std.posix.sigaction(std.posix.SIG.INT, &action, null);
    std.posix.sigaction(std.posix.SIG.HUP, &action, null);
    // The logger pipe going away must not kill the thing that feeds it: the write
    // simply fails and the heat pump keeps being polled.
    std.posix.sigaction(std.posix.SIG.PIPE, &.{
        .handler = .{ .handler = std.posix.SIG.IGN },
        .mask = std.posix.sigemptyset(),
        .flags = 0,
    }, null);
}

// ---------------------------------------------------------------------------
// Logging
// ---------------------------------------------------------------------------

/// `LogLevel` from the configuration, which Go's logger reads the same way. Lines
/// below the configured level are dropped here, so the daemon itself stays free of
/// level checks.
pub const Level = enum {
    debug,
    info,
    warn,
    err,

    /// The strings Go's `logger.SetLevelString` understands. Anything else is the
    /// default, which is what Go does too.
    pub fn from(text: []const u8) Level {
        if (std.mem.eql(u8, text, "debug")) return .debug;
        if (std.mem.eql(u8, text, "warn")) return .warn;
        if (std.mem.eql(u8, text, "error")) return .err;
        return .info;
    }
};

/// Writes one daemon line, if the configured level allows it.
fn writeLog(_: *anyopaque, level: loop.Level, line: []const u8) void {
    if (lineOrder(level) < configuredOrder()) return;
    var buf: [daemon.MAX_LOG_LEN + 16]u8 = undefined;
    writeBytes(daemon.formatLine(level, line, &buf));
}

/// A line this file has to write itself, before or around the daemon: the format is
/// joined at compile time so the level tag stays in front and no allocation is
/// needed for something that may be the only line an operator ever sees.
fn logAt(level: loop.Level, comptime fmt: []const u8, args: anytype) void {
    if (lineOrder(level) < configuredOrder()) return;
    var msg: [daemon.MAX_LOG_LEN]u8 = undefined;
    var buf: [daemon.MAX_LOG_LEN + 16]u8 = undefined;
    const text = std.fmt.bufPrint(&msg, fmt, args) catch return;
    writeBytes(daemon.formatLine(level, text, &buf));
}

fn lineOrder(l: loop.Level) u8 {
    return switch (l) {
        .info => 1,
        .warn => 2,
        .err => 3,
    };
}

fn configuredOrder() u8 {
    const l = state.log_level;
    return switch (l) {
        .debug => 0,
        .info => 1,
        .warn => 2,
        .err => 3,
    };
}

fn writeBytes(data: []const u8) void {
    var off: usize = 0;
    while (off < data.len) {
        const rc = linux.write(1, data.ptr + off, data.len - off);
        switch (linux.errno(rc)) {
            .SUCCESS => {
                const n: usize = @intCast(rc);
                if (n == 0) return;
                off += n;
            },
            .INTR => continue,
            else => return,
        }
    }
}

fn exit(code: u8) noreturn {
    // exit_group, not exit: nothing else is running in this process, and it is the
    // call that cannot leave another thread mid-write.
    linux.exit_group(code);
}
