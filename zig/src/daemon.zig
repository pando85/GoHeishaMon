/// The daemon: what the configuration means, and what happens between the serial
/// port and the broker.
///
/// Everything below the protocol core (P1/P2) and above `main` lives here: the
/// serial link and poll loop, the MQTT session and what it subscribes to, the
/// Home Assistant discovery documents, the command path from an inbound publish
/// into the queue, and the log lines. `main.zig` is deliberately thin: it opens
/// files, builds the broker transport, installs the signal handler and calls
/// `step` until told to stop, so all of this stays testable without a device, a
/// broker or a second process.
///
/// Three properties the rest of the design depends on:
///
/// - No blocking. The only wait is `Wait`, called by the owner with a deadline
///   this file computed; every step here is bounded work on a non-blocking
///   transport (CE-009).
/// - The loop owns the command queue. MQTT messages reach the heat pump only
///   through `policy` and `Loop.queueCommand`, so readonly enforcement and the
///   command time-to-live cannot be bypassed by a broker side-channel.
/// - A `Daemon` is built in place. It holds pointers to its own fields (`Loop`
///   points at the link, the loop's `Io` points at the daemon), so moving one
///   after `build` would leave those pointers behind.
const std = @import("std");
const protocol = @import("protocol");
const net = @import("net");
const secure = @import("secure");

const clock = protocol.clock;
const commands = protocol.commands;
const config = protocol.config;
const discovery = protocol.discovery;
const dns = net.dns;
const entropy = protocol.entropy;
const loop = protocol.loop;
const mqtt = secure.mqtt;
const policy = protocol.policy;
const serial = protocol.serial;
const telemetry = protocol.telemetry;
const topics = protocol.topics;
const tr = net.transport;

/// Maximum length of one log line. Anything longer is cut: a log line must not be
/// able to need a heap allocation.
pub const MAX_LOG_LEN: usize = 256;
/// Room for the broker's one-line state: "TLS" plus a failure reason is short, and
/// the transport's reason texts are compile-time strings.
pub const BROKER_STATE_LEN: usize = 96;
/// Discovery documents offered to the outbox per step. Bounded so a reconnect
/// burst cannot take every slot away from telemetry (CE-019).
pub const DISCOVERY_PER_STEP: usize = 8;
/// Payload ceiling for an inbound command. A raw frame is written as hex, so the
/// longest thing the queue can hold (110 bytes) arrives as 220 characters, plus
/// room for the whitespace the encoder trims. Anything longer is refused before
/// the encoder sees it, which keeps a 400 KB publish from being decoded at all.
pub const MAX_COMMAND_PAYLOAD: usize = 256;

/// A byte source that reads a whole file into a caller-provided buffer. Injected
/// so the daemon's decisions can be tested without a filesystem.
pub const Files = struct {
    ptr: *anyopaque,
    read: *const fn (ptr: *anyopaque, path: []const u8, buf: []u8) FileError!usize,
};

pub const FileError = error{ NotFound, Unreadable, TooLarge };

/// Where log lines go. `main` writes them to stdout, which is what procd turns
/// into syslog entries; a test collects them in a buffer.
pub const Sink = struct {
    ptr: *anyopaque,
    write: *const fn (ptr: *anyopaque, level: loop.Level, line: []const u8) void,
};

/// Sleep until an absolute millisecond reading. The implementation may return
/// early (a signal, a ready descriptor); it may not return late, because the
/// serial stall timer is measured against the same clock.
pub const Wait = struct {
    ptr: *anyopaque,
    until: *const fn (ptr: *anyopaque, wake_ms: i64) void,
};

/// The broker side, as the daemon sees it: a transport, plus when it next wants to
/// run. `net/broker.zig` supplies the functions for the real one; a test hands the
/// daemon an in-memory transport and a hook that never wants to run.
pub const BrokerHook = struct {
    ptr: *anyopaque,
    transport: *const fn (ptr: *anyopaque) tr.Transport,
    service: *const fn (ptr: *anyopaque, now_ms: i64) void,
    deadline: *const fn (ptr: *anyopaque, now_ms: i64) i64,
    /// A few words for the log: "tcp", "tls ready", "resolving", "entropy", ...
    describe: *const fn (ptr: *anyopaque, buf: []u8) []const u8,
};

/// What the daemon counted, beyond what the loop and the session already track.
pub const Stats = struct {
    inbound: u64 = 0,
    commands_queued: u64 = 0,
    commands_refused: u64 = 0,
    /// Messages on a topic this daemon does not act on, including the
    /// `aquarea/+/+/set` compatibility filter it deliberately ignores.
    unmatched: u64 = 0,
    discovery_published: u64 = 0,
    broker_cycles_online: u64 = 0,
};

pub const Options = struct {
    /// Parsed configuration, with the warnings to repeat at startup.
    parsed: config.Result = .{},
    serial: serial.Opener = .{ .ptr = undefined, .open = noOpen },
    time: clock.Source = .{ .ptr = undefined, .now_ms = noTime },
    gate: *entropy.Gate = &fallback_gate,
    /// Where the gate reads its seed and its pool estimate from. The daemon boots
    /// the gate at start and services it every step, because whether the pool is
    /// open decides whether TLS can happen at all (CE-011).
    entropy_files: entropy.Reader = .{ .ptr = undefined, .read = noSeed },
    files: Files = .{ .ptr = undefined, .read = noRead },
    broker: BrokerHook = .{
        .ptr = undefined,
        .transport = noTransport,
        .service = noService,
        .deadline = noDeadline,
        .describe = noDescribe,
    },
    wait: Wait = .{ .ptr = undefined, .until = noWait },
    sink: Sink = .{ .ptr = undefined, .write = noSink },
    /// Read once, at start, for the resolver's servers.
    resolv_path: []const u8 = "/etc/resolv.conf",
};

pub const Daemon = struct {
    opts: Options,
    cfg: config.Config = .{},
    link: serial.Link = undefined,
    lp: loop.Loop = undefined,
    sess: mqtt.Session = undefined,
    disc: discovery.Options = .{},
    stats: Stats = .{},

    /// Discovery cursor: which document is next, and whether a run is in progress.
    /// A run the outbox interrupted resumes where it stopped rather than starting
    /// over, so a slow broker still gets every document.
    disc_next: usize = 0,
    disc_total: usize = 0,
    disc_running: bool = false,
    /// Whether this broker session has been offered the extra data block sensors.
    /// They wait for the pump's first extra frame, often after the main run has
    /// started: advertising the block is not proof it will ever answer, and a
    /// sensor announced in error stays in Home Assistant's registry.
    disc_extra_offered: bool = false,

    stopping: bool = false,
    started: bool = false,
    gate_was_ready: bool = false,
    online: bool = false,
    boot_ms: i64 = 0,
    online_ms: i64 = 0,
    /// Set when a message arrived that could not be acted on, so the reason is
    /// logged once per step instead of once per message.
    last_refusal: Refusal = .none,
    /// Whether the current discovery run has been reported as deferred. Out of the
    /// broker's reach is the normal state of a device whose MQTT server is still
    /// catching up, so the run says it once and the completion line says the rest.
    disc_defer_warned: bool = false,
    /// The last broker state worth a log line, so a change is reported once.
    broker_state: [BROKER_STATE_LEN]u8 = [_]u8{0} ** BROKER_STATE_LEN,
    broker_state_len: usize = 0,

    scratch: [serial.MAX_FRAME_LEN]u8 = undefined,
    topic_buf: [discovery.MAX_DISC_TOPIC_LEN]u8 = undefined,
    payload_buf: [discovery.MAX_PAYLOAD_LEN]u8 = undefined,
    status_buf: [telemetry.MAX_TOPIC_LEN]u8 = undefined,

    pub const Refusal = enum {
        none,
        unknown_topic,
        readonly,
        bad_payload,
        os_command,
        discovery_deferred,
    };

    /// Assembles the parts in place. Nothing here opens a descriptor or talks to a
    /// broker: `step` does that on its first call, so a failure is reported at a
    /// known point and a test can build a daemon it never runs.
    pub fn build(opts: Options, out: *Daemon) void {
        out.* = .{ .opts = opts, .cfg = opts.parsed.config };
        out.link = serial.Link.init(opts.serial, opts.time, serial.Options{
            // Silence past this point means the answer is not coming, and
            // reopening the port is what recovers it.
            .stall_ms = stallMs(&out.cfg),
        });
        out.disc = .{
            .mqtt_login = out.cfg.mqtt_login.slice(),
            .topic_base = out.cfg.mqtt_topic_base.slice(),
            .set_base = out.cfg.mqtt_set_base.slice(),
        };
        out.sess = mqtt.Session.init(
            opts.broker.transport(opts.broker.ptr),
            mqttOptions(&out.cfg, &out.status_buf),
        );
        out.lp = loop.Loop.init(.{
            .link = &out.link,
            .io = loopIo(out),
            .time = opts.time,
            .timings = .{
                .poll_ms = pollMs(&out.cfg),
                .sleep_after_command_ms = config.sleepAfterCommandMs(out.cfg),
                .refresh_ms = config.forceRefreshMs(out.cfg),
            },
            .topics = .{
                .topic_base = out.cfg.mqtt_topic_base.slice(),
                // `Aquarea2mqttCompatible` decides whether the old Aquarea2mqtt
                // topics are published as well; `Aquarea2mqttPumpID` is the
                // identifier inside them.
                .a2m = out.cfg.aquarea2mqtt_compatible,
                .a2m_pump_id = out.cfg.aquarea2mqtt_pump_id.slice(),
            },
            .extra_block = out.cfg.extra_data_block.enabled(),
        });
    }

    /// One clock sample and everything the iteration has to do: the loop's step
    /// (serial, availability, commands, broker tick), then the work that can only
    /// happen between steps, which is the discovery run.
    pub fn step(self: *Daemon) void {
        if (!self.started) self.start(self.nowMs());
        // The loop's own sample is the time for everything else in this iteration,
        // so the serial deadline and the broker deadline agree on what now is.
        const now = self.lp.step();
        // Keeps an open gate reseeded and retries a closed one on its backoff: the
        // only thing that can turn TLS from refused to possible.
        if (self.opts.gate.service(self.opts.entropy_files, now)) {
            if (!self.gate_was_ready) {
                self.gate_was_ready = true;
                self.logf(.info, "entropy gate open; TLS may proceed", .{});
            }
        }
        self.serviceOnlineEdge(now);
        self.serviceBrokerState();
        self.serviceExtraDiscovery();
        self.serviceDiscovery();
        self.reportRefusal();
    }

    /// Absolute time this daemon next wants to run. `main` polls until then, so the
    /// process sleeps through an idle second and wakes for the serial port, a
    /// broker deadline or a signal.
    pub fn wake(self: *Daemon, now_ms: i64) i64 {
        const lp_due = self.lp.deadline(now_ms);
        if (!self.sess.active()) return lp_due;
        return @min(lp_due, self.opts.broker.deadline(self.opts.broker.ptr, now_ms));
    }

    /// Asks for a graceful end: the loop stops polling, and the session flushes
    /// what is queued, says `offline` and sends DISCONNECT.
    pub fn requestStop(self: *Daemon) void {
        if (self.stopping) return;
        self.stopping = true;
        self.lp.should_stop = true;
        // A clean DISCONNECT tells the broker *not* to publish the Will, so the
        // goodbye has to be an ordinary retained message: without this, Home
        // Assistant keeps a pump that was stopped on purpose marked "online".
        const base = self.cfg.mqtt_topic_base.slice();
        if (telemetry.statusTopic(&self.status_buf, base)) |status| {
            self.sess.publish(status, "offline", .at_least_once, true, mqtt.PRIORITY_STATUS) catch {
                // Full outbox: the Will at the broker still says the truth once the
                // keepalive expires, and the flush below reports the backlog.
                self.logf(.warn, "goodbye did not fit in the outbox", .{});
            };
        }
        self.sess.stop(self.nowMs());
        self.logf(.info, "stopping: {d} message(s) queued", .{self.sess.pending()});
    }

    /// True once the session has finished saying goodbye, or gave up trying.
    pub fn stopped(self: *const Daemon) bool {
        return self.sess.state == .closed;
    }

    /// Drives the shutdown hand to completion. Bounded by wall time, not by an
    /// iteration count: the goodbye is a QoS 1 publish, so it needs a round trip, and
    /// a loop that only counted its own passes would leave long before the broker's
    /// PUBACK arrived and close the socket on top of it. Each pass waits on the
    /// broker's descriptor, capped at the flush budget, because procd sends SIGKILL
    /// after its own timeout and an unreachable broker is the broker's problem.
    ///
    /// Returns how long the flush took.
    pub fn drain(self: *Daemon) i64 {
        const begun = self.nowMs();
        const limit = begun +| mqtt.FLUSH_BUDGET_MS;
        // The wall clock bounds a hung broker; the count bounds a caller whose clock
        // does not move, which is what the unit harness's fake time source is.
        var passes: usize = 0;
        while (!self.stopped() and passes < 1_000) : (passes += 1) {
            const now = self.nowMs();
            if (now >= limit) break;
            if (self.sess.active()) self.opts.broker.service(self.opts.broker.ptr, now);
            self.sess.service(now);
            if (self.stopped()) break;
            // Not `wake`: the poll loop has stopped, so its deadlines are in the past
            // and nobody is going to move them.
            const due = @min(nextDeadline(self, now), limit);
            self.opts.wait.until(self.opts.wait.ptr, due);
        }
        return self.nowMs() -| begun;
    }

    pub fn nowMs(self: *const Daemon) i64 {
        return self.opts.time.now_ms(self.opts.time.ptr);
    }

    /// Reads the resolver's servers. Called at start and not again: the device has
    /// one uplink, and `resolv.conf` changes when a script rewrites it and restarts
    /// this service.
    pub fn readServers(self: *Daemon, out: *[dns.MAX_SERVERS]dns.Server) usize {
        var buf: [1024]u8 = undefined;
        const n = self.opts.files.read(self.opts.files.ptr, self.opts.resolv_path, &buf) catch |err| {
            self.logf(.warn, "{s}: {s}", .{ self.opts.resolv_path, @errorName(err) });
            return 0;
        };
        const count = dns.parseResolvConf(buf[0..n], out[0..dns.MAX_SERVERS]);
        if (count == 0) self.logf(.warn, "no nameserver in {s}", .{self.opts.resolv_path});
        return count;
    }

    /// The Last Will topic, which is also the availability topic the loop publishes.
    pub fn statusTopic(self: *Daemon) []const u8 {
        return telemetry.statusTopic(&self.status_buf, self.cfg.mqtt_topic_base.slice()) orelse "";
    }

    // -----------------------------------------------------------------------
    // Startup
    // -----------------------------------------------------------------------

    fn start(self: *Daemon, now_ms: i64) void {
        self.started = true;
        self.boot_ms = now_ms;
        self.logConfig();
        const report = self.opts.gate.boot(self.opts.entropy_files, now_ms);
        // The transition line in `step` says when the gate opens later; a gate that was
        // already open at boot has nothing to transition, and printing both would say the
        // same fact twice within one iteration.
        self.gate_was_ready = report.gate_open;
        self.logf(if (report.gate_open) .info else .err, "{s}", .{report.detail()});
        self.subscribeCommands();
        self.sess.setHandler(.{ .ptr = @ptrCast(self), .on_message = onMqttMessage });
        self.sess.start(now_ms);
        if (self.cfg.mqtt_topic_base.len == 0) {
            self.logf(.err, "no topic base configured; telemetry cannot be published", .{});
        }
    }

    /// The configuration as the operator left it, and the warnings the config layer
    /// raised. The point of repeating them at startup is that whoever set
    /// `MqttTLSInsecure`, or left TLS off, sees it in the log: the daemon has to
    /// honour the choice, but it should not look like an accident.
    fn logConfig(self: *Daemon) void {
        const c = &self.cfg;
        self.logf(.info, "starting: device={s} broker={s}://{s}:{s}", .{
            c.device.slice(),
            config.brokerScheme(c.*),
            c.mqtt_server.slice(),
            c.mqtt_port.slice(),
        });
        self.logf(.info, "client id {s} keepalive {d}s base {s}", .{
            c.mqtt_client_id.slice(),
            config.keepaliveSec(c.*),
            c.mqtt_topic_base.slice(),
        });
        var buf: [MAX_LOG_LEN]u8 = undefined;
        for (self.opts.parsed.warnings[0..self.opts.parsed.warnings_len]) |w| {
            const text = std.fmt.bufPrint(&buf, "config: {s}", .{config.warningText(w)}) catch break;
            self.logAt(.warn, text);
        }
    }

    /// Subscriptions, repeated on every connect because the session is a clean
    /// one. `OSCommand` is absent on purpose: arbitrary command execution over MQTT
    /// is removed from this design (docs/recovery-access.md), and the startup log
    /// says so when `EnableCommand` is set.
    fn subscribeCommands(self: *Daemon) void {
        const set_base = self.cfg.mqtt_set_base.slice();
        // The compatibility filter the Go daemon subscribes to and does nothing
        // with. Kept, because a missing subscription would look like a regression
        // to anyone watching the broker.
        if (!self.sess.subscribe("aquarea/+/+/set", .exactly_once)) {
            self.logf(.err, "cannot subscribe to the compatibility filter", .{});
        }
        for (Commands) |cmd| {
            const room = set_base.len + 1 + cmd.name.len;
            if (room > mqtt.MAX_TOPIC) {
                self.logf(.err, "command topic too long: {s}", .{cmd.name});
                continue;
            }
            var buf: [mqtt.MAX_TOPIC]u8 = undefined;
            @memcpy(buf[0..set_base.len], set_base);
            buf[set_base.len] = '/';
            @memcpy(buf[set_base.len + 1 ..][0..cmd.name.len], cmd.name);
            const topic = buf[0..room];
            if (!self.sess.subscribe(topic, .exactly_once)) {
                self.logf(.err, "cannot subscribe to {s}", .{topic});
            }
        }
    }

    // -----------------------------------------------------------------------
    // Availability and discovery
    // -----------------------------------------------------------------------

    /// The edge, not the level: a session that came online has to be told about the
    /// device, and told again after every reconnect, because the discovery
    /// documents are published unretained and a broker restart loses them.
    fn serviceOnlineEdge(self: *Daemon, now_ms: i64) void {
        const up = self.sess.isOnline();
        if (up == self.online) return;
        self.online = up;
        if (!up) {
            self.logf(.warn, "broker offline after {d}ms online", .{now_ms -| self.online_ms});
            return;
        }
        self.stats.broker_cycles_online += 1;
        self.online_ms = now_ms;
        var buf: [96]u8 = undefined;
        const how = self.opts.broker.describe(self.opts.broker.ptr, &buf);
        self.logf(.info, "broker online ({s}) after {d}ms", .{ how, now_ms -| self.boot_ms });
        if (self.cfg.ha_auto_discover) self.startDiscovery();
    }

    /// One line per distinct state of the broker transport, and none in between. An
    /// operator reading `logread` has to be able to tell "the name does not resolve"
    /// from "the CA file is wrong" without strace, and a device that retries every
    /// thirty seconds must not say so every thirty seconds.
    fn serviceBrokerState(self: *Daemon) void {
        if (self.online) return;
        var buf: [BROKER_STATE_LEN]u8 = undefined;
        const how = self.opts.broker.describe(self.opts.broker.ptr, &buf);
        if (how.len == self.broker_state_len and
            std.mem.eql(u8, self.broker_state[0..how.len], how)) return;
        const n = @min(how.len, self.broker_state.len);
        @memcpy(self.broker_state[0..n], how[0..n]);
        self.broker_state_len = n;
        self.logf(.warn, "broker not connected: {s}", .{self.broker_state[0..n]});
    }

    fn startDiscovery(self: *Daemon) void {
        self.disc_next = 0;
        self.disc_running = true;
        self.disc_defer_warned = false;
        self.disc_total = DISC_BASE;
        self.disc_extra_offered = self.lp.extra_answered;
        if (self.disc_extra_offered) self.disc_total += telemetry.NUMBER_OF_EXTRA_TOPICS;
        self.logf(.info, "publishing {d} discovery documents", .{self.disc_total});
    }

    /// Sensors and switches; the extra block sensors, when there are any, follow.
    const DISC_BASE = topics.NUMBER_OF_TOPICS + discovery.NUMBER_OF_SWITCHES;

    /// Adds the extra block sensors to this session's discovery once the pump has
    /// answered an extra query: appended to a run still in progress, or as a run of their
    /// own after a finished one. A pump without the block never gets them.
    fn serviceExtraDiscovery(self: *Daemon) void {
        if (!self.online or !self.cfg.ha_auto_discover) return;
        if (!self.lp.extra_answered or self.disc_extra_offered) return;
        self.disc_extra_offered = true;
        if (!self.disc_running) {
            self.disc_next = DISC_BASE;
            self.disc_running = true;
            self.disc_defer_warned = false;
        }
        self.disc_total = DISC_BASE + telemetry.NUMBER_OF_EXTRA_TOPICS;
        self.logf(.info, "publishing {d} extra data block discovery documents", .{telemetry.NUMBER_OF_EXTRA_TOPICS});
    }

    /// Offers up to `DISCOVERY_PER_STEP` documents and stops the moment the outbox
    /// says no. Telemetry outranks discovery in practice, because the outbox fills
    /// with telemetry first, and a document that did not fit is offered again on the
    /// next step.
    fn serviceDiscovery(self: *Daemon) void {
        if (!self.disc_running) return;
        var sent: usize = 0;
        while (self.disc_next < self.disc_total and sent < DISCOVERY_PER_STEP) {
            const index = self.disc_next;
            const is_sensor = index < topics.NUMBER_OF_TOPICS;
            const is_extra = index >= DISC_BASE;
            const which = if (is_sensor) index else if (is_extra) index - DISC_BASE else index - topics.NUMBER_OF_TOPICS;

            const topic = (if (is_sensor)
                discovery.sensorDiscTopic(&self.topic_buf, self.disc, which)
            else if (is_extra)
                discovery.extraSensorDiscTopic(&self.topic_buf, self.disc, which)
            else
                discovery.switchDiscTopic(&self.topic_buf, self.disc, which)) catch |err| {
                self.disc_next += 1;
                self.logf(.err, "discovery topic {d}: {s}", .{ index, @errorName(err) });
                continue;
            };
            const payload = (if (is_sensor)
                discovery.sensorPayload(&self.payload_buf, self.disc, which)
            else if (is_extra)
                discovery.extraSensorPayload(&self.payload_buf, self.disc, which)
            else
                discovery.switchPayload(&self.payload_buf, self.disc, which)) catch |err| {
                self.disc_next += 1;
                self.logf(.err, "discovery payload {d}: {s}", .{ index, @errorName(err) });
                continue;
            };

            self.sess.publish(topic, payload, .at_most_once, false, mqtt.PRIORITY_NORMAL) catch |err| switch (err) {
                // A document the session can never carry (a topic base so long that
                // `homeassistant/<type>/<node_id>/<name>/config` passes `mqtt.MAX_TOPIC`)
                // is skipped, not retried: offering it again would hold the run, and every
                // document behind it, for good.
                error.TooLong => {
                    self.disc_next += 1;
                    self.logf(.err, "discovery document {d} does not fit the session: topic is {d} bytes, limit {d}", .{ index, topic.len, mqtt.MAX_TOPIC });
                    continue;
                },
                error.NoRoom => {
                    self.last_refusal = .discovery_deferred;
                    break;
                },
            };
            self.disc_next += 1;
            self.stats.discovery_published += 1;
            sent += 1;
        }
        if (self.disc_next >= self.disc_total) {
            self.disc_running = false;
            self.logf(.info, "discovery complete: {d} documents", .{self.stats.discovery_published});
        }
    }

    fn reportRefusal(self: *Daemon) void {
        const r = self.last_refusal;
        self.last_refusal = .none;
        switch (r) {
            .none => {},
            .unknown_topic => self.logf(.warn, "message on a topic this daemon does not set", .{}),
            .readonly => self.logf(.warn, "command refused: Readonly is set", .{}),
            .bad_payload => self.logf(.warn, "command refused: payload is not valid for that command", .{}),
            .os_command => self.logf(.warn, "OSCommand refused: not implemented in this build", .{}),
            // Once per episode, not once per document. A broker that is slower than
            // the discovery burst is normal, and the device writes this stream to a
            // 512 KiB overlay: 103 lines saying "still waiting" would push the real
            // warnings out of whatever log the operator can still read.
            .discovery_deferred => {
                if (!self.disc_defer_warned) {
                    self.disc_defer_warned = true;
                    self.logf(.warn, "discovery deferred: broker outbox full", .{});
                }
            },
        }
    }

    // -----------------------------------------------------------------------
    // Commands from the broker
    // -----------------------------------------------------------------------

    /// Inbound handler. It runs on the session's stack, inside the loop's step, so
    /// the only things it may do are copy what it needs and enqueue: no waiting, no
    /// re-entering the session.
    fn onMqttMessage(ptr: *anyopaque, msg: mqtt.Incoming) void {
        const self: *Daemon = @ptrCast(@alignCast(ptr));
        self.deliver(msg);
    }

    /// The command path, separate from the vtable so a test can feed it a message
    /// without running a broker.
    pub fn deliver(self: *Daemon, msg: mqtt.Incoming) void {
        self.stats.inbound += 1;

        const set_base = self.cfg.mqtt_set_base.slice();
        const under_set = msg.topic.len > set_base.len + 1 and msg.topic[set_base.len] == '/' and
            std.mem.eql(u8, msg.topic[0..set_base.len], set_base);
        if (!under_set) {
            // `aquarea/<pump>/<name>/set`, or anything else: the Go daemon
            // subscribes to the compatibility filter and does nothing with it.
            self.stats.unmatched += 1;
            return;
        }
        const name = msg.topic[set_base.len + 1 ..];
        if (std.mem.eql(u8, name, "OSCommand")) {
            // Never subscribed to, and refused if a broker's wildcard delivers it
            // anyway: silence would be worse than a refusal the operator can see.
            self.last_refusal = .os_command;
            self.stats.commands_refused += 1;
            return;
        }
        for (Commands) |cmd| {
            if (!std.mem.eql(u8, cmd.name, name)) continue;
            self.applyCommand(cmd, msg.payload);
            return;
        }
        self.last_refusal = .unknown_topic;
        self.stats.unmatched += 1;
    }

    fn applyCommand(self: *Daemon, cmd: Command, payload: []const u8) void {
        const trimmed = std.mem.trim(u8, payload, " \t\r\n");
        if (trimmed.len == 0 or trimmed.len > MAX_COMMAND_PAYLOAD) {
            self.last_refusal = .bad_payload;
            self.stats.commands_refused += 1;
            return;
        }
        const frame = policy.validateAndEncode(.{ .readonly = self.cfg.readonly }, cmd.id, trimmed, &self.scratch) catch |err| {
            self.stats.commands_refused += 1;
            self.last_refusal = switch (err) {
                policy.PolicyError.ReadonlyEnforced => .readonly,
                else => .bad_payload,
            };
            return;
        };
        self.lp.queueCommand(frame);
        self.stats.commands_queued += 1;
        self.logf(.info, "command {s} = \"{s}\" queued", .{ cmd.name, trimmed });
    }

    // -----------------------------------------------------------------------
    // The loop's outside world
    // -----------------------------------------------------------------------

    fn loopIo(self: *Daemon) loop.Io {
        return .{
            .ptr = @ptrCast(self),
            .publish = publishMessage,
            .tick = tick,
            .next_deadline = nextDeadline,
            .wait = wait,
            .log = logLine,
        };
    }

    /// Hands one message to the outbox. False is backpressure, and the loop turns
    /// that into "leave it un-cached and try again with the next frame" (CE-009).
    fn publishMessage(ptr: *anyopaque, msg: loop.Message) bool {
        const self: *Daemon = @ptrCast(@alignCast(ptr));
        const priority: u8 = if (std.mem.endsWith(u8, msg.topic, "/Status"))
            mqtt.PRIORITY_STATUS
        else
            mqtt.PRIORITY_NORMAL;
        const qos: mqtt.QoS = switch (msg.qos) {
            0 => .at_most_once,
            1 => .at_least_once,
            else => .exactly_once,
        };
        self.sess.publish(msg.topic, msg.value, qos, msg.retained, priority) catch return false;
        return true;
    }

    fn tick(ptr: *anyopaque, now_ms: i64) void {
        const self: *Daemon = @ptrCast(@alignCast(ptr));
        // Only advance the transport while the session owns an attempt or live
        // link. During `.backoff`, `Session.service` calls `Session.start` (which
        // calls `tp.service`) once `next_retry_ms` expires; advancing `Broker`
        // earlier opens a silent TCP socket that the broker's pre-CONNECT idle
        // timeout closes before the backoff finishes.
        if (self.sess.active()) {
            self.opts.broker.service(self.opts.broker.ptr, now_ms);
        }
        self.sess.service(now_ms);
    }

    fn nextDeadline(ptr: *anyopaque, now_ms: i64) i64 {
        const self: *Daemon = @ptrCast(@alignCast(ptr));
        const sess_due = self.sess.nextDeadline(now_ms);
        if (!self.sess.active()) return sess_due;
        return @min(sess_due, self.opts.broker.deadline(self.opts.broker.ptr, now_ms));
    }

    fn wait(ptr: *anyopaque, wake_ms: i64) void {
        const self: *Daemon = @ptrCast(@alignCast(ptr));
        self.opts.wait.until(self.opts.wait.ptr, wake_ms);
    }

    fn logLine(ptr: *anyopaque, level: loop.Level, msg: []const u8) void {
        const self: *Daemon = @ptrCast(@alignCast(ptr));
        self.logAt(level, msg);
    }

    pub fn logf(self: *Daemon, level: loop.Level, comptime fmt: []const u8, args: anytype) void {
        var buf: [MAX_LOG_LEN]u8 = undefined;
        const line = std.fmt.bufPrint(&buf, fmt, args) catch "log line too long";
        self.logAt(level, line);
    }

    fn logAt(self: *const Daemon, level: loop.Level, line: []const u8) void {
        self.opts.sink.write(self.opts.sink.ptr, level, line);
    }
};

// ---------------------------------------------------------------------------
// Configuration translation
// ---------------------------------------------------------------------------

/// The commands the daemon acts on, in the order Go subscribes to them. `name` is
/// the last label of the topic, which is what an operator types in Home Assistant.
pub const Command = struct {
    name: []const u8,
    id: commands.CommandId,
};

pub const Commands = [_]Command{
    .{ .name = "SetHeatpump", .id = .set_heatpump },
    .{ .name = "SetQuietMode", .id = .set_quiet_mode },
    .{ .name = "SetZ1HeatRequestTemperature", .id = .set_z1_heat_request_temp },
    .{ .name = "SetZ1CoolRequestTemperature", .id = .set_z1_cool_request_temp },
    .{ .name = "SetZ2HeatRequestTemperature", .id = .set_z2_heat_request_temp },
    .{ .name = "SetZ2CoolRequestTemperature", .id = .set_z2_cool_request_temp },
    .{ .name = "SetOperationMode", .id = .set_operation_mode },
    .{ .name = "SetForceDHW", .id = .set_force_dhw },
    .{ .name = "SetForceDefrost", .id = .set_force_defrost },
    .{ .name = "SetForceSterilization", .id = .set_force_sterilization },
    .{ .name = "SetHolidayMode", .id = .set_holiday_mode },
    .{ .name = "SetPowerfulMode", .id = .set_powerful_mode },
    .{ .name = "SetDHWTemp", .id = .set_dhw_temp },
    .{ .name = "SendRawValue", .id = .send_raw_value },
};

/// Looks up a command by the last label of its topic. Public because the discovery
/// generator and the log line both want the same name-to-id agreement.
pub fn commandByName(name: []const u8) ?Command {
    for (Commands) |cmd| {
        if (std.mem.eql(u8, cmd.name, name)) return cmd;
    }
    return null;
}

/// The session's options, from the same fields Go's `MakeMQTTConn` feeds Paho: the
/// credentials, the client id, the keepalive, and the Last Will that makes the
/// broker announce the device as gone.
/// The slices in here point into the daemon's own configuration, which outlives the
/// session: taking the config by value would hand the session strings living in a
/// frame that is already gone.
fn mqttOptions(c: *const config.Config, status_buf: *[telemetry.MAX_TOPIC_LEN]u8) mqtt.Options {
    const base = c.mqtt_topic_base.slice();
    return .{
        .client_id = c.mqtt_client_id.slice(),
        .username = c.mqtt_login.slice(),
        .password = c.mqtt_pass.slice(),
        .keepalive_s = config.keepaliveSec(c.*),
        .will_topic = telemetry.statusTopic(status_buf, base) orelse "",
        .will_payload = "offline",
        .will_qos = .at_least_once,
        .will_retained = true,
    };
}

/// One line of program output: the level tag, the message, a newline, and nothing
/// else. `main` writes it to stdout and the init script pipes that through `logger`,
/// which is where a timestamp comes from on the device; a time here would be a second
/// one, and the device's clock is not set until NTP says otherwise (docs/p3-service.md).
pub fn formatLine(level: loop.Level, message: []const u8, buf: []u8) []const u8 {
    return std.fmt.bufPrint(buf, "{s} {s}\n", .{ logTag(level), message }) catch buf[0..0];
}

/// The fixed-width tag that starts every line. Three characters plus a space, so the
/// messages of the two levels an operator separates by eye stay in one column.
pub fn logTag(level: loop.Level) []const u8 {
    return switch (level) {
        .info => "INFO ",
        .warn => "WARN ",
        .err => "ERROR",
    };
}

/// Milliseconds between queries. Go reads `ReadInterval` as seconds and the config
/// layer clamped a missing or non-positive one to the default (CE-008).
fn pollMs(c: *const config.Config) i64 {
    const s = if (c.read_interval > 0) c.read_interval else 1;
    return std.math.mul(i64, s, 1_000) catch 1_000;
}

/// Silence that ends the link, in Go's terms: `defaultStallTimeout` is 30 s and
/// `main` raises it to five poll intervals when five of them are longer than that
/// (src/taw2mqtt.go:301). The pump answers every query, so one quiet interval means
/// a slow answer or a poll that has not been due yet — declaring the link gone then
/// would reopen the port on a healthy device. The floor is a second, so a clamped
/// interval (CE-008) cannot make the timer fire before the first poll is even due.
pub fn stallMs(c: *const config.Config) i64 {
    return @max(serial.DEFAULT_STALL_MS, std.math.mul(i64, 5, pollMs(c)) catch serial.DEFAULT_STALL_MS);
}

// ---------------------------------------------------------------------------
// Placeholders for options that were not supplied
// ---------------------------------------------------------------------------

var fallback_gate: entropy.Gate = .{};

fn noOpen(_: *anyopaque) serial.OpenError!serial.Transport {
    return serial.OpenError.OpenFailed;
}
fn noTime(_: *anyopaque) i64 {
    return 0;
}
fn noRead(_: *anyopaque, _: []const u8, _: []u8) FileError!usize {
    return FileError.NotFound;
}
fn noSeed(_: *anyopaque, _: []const u8, _: []u8) entropy.ReadError!usize {
    return entropy.ReadError.Unavailable;
}
fn noTransport(_: *anyopaque) tr.Transport {
    return tr.stall();
}
fn noService(_: *anyopaque, _: i64) void {}
fn noDeadline(_: *anyopaque, now_ms: i64) i64 {
    return now_ms;
}
fn noDescribe(_: *anyopaque, buf: []u8) []const u8 {
    return if (buf.len >= 4) "none"[0..4] else buf[0..0];
}
fn noWait(_: *anyopaque, _: i64) void {}
fn noSink(_: *anyopaque, _: loop.Level, _: []const u8) void {}

test "broker is not serviced or woken early while session is in backoff" {
    const FakeBroker = struct {
        services: usize = 0,
        st: tr.State = .failed,
        why: tr.Reason = .conn_refused,

        fn transport(ptr: *anyopaque) tr.Transport {
            return .{
                .ptr = ptr,
                .service = vtService,
                .read = vtRead,
                .write = vtWrite,
                .close = vtClose,
                .fd = vtFd,
                .state = vtState,
                .reason = vtReason,
            };
        }
        fn vtService(ptr: *anyopaque, _: i64) tr.State {
            const self: *@This() = @ptrCast(@alignCast(ptr));
            self.services += 1;
            return self.st;
        }
        fn vtRead(_: *anyopaque, _: []u8) tr.Error!usize {
            return tr.Error.WouldBlock;
        }
        fn vtWrite(_: *anyopaque, _: []const u8) tr.Error!usize {
            return tr.Error.Closed;
        }
        fn vtClose(ptr: *anyopaque) void {
            const self: *@This() = @ptrCast(@alignCast(ptr));
            self.st = .idle;
        }
        fn vtFd(_: *anyopaque) ?std.posix.fd_t {
            return null;
        }
        fn vtState(ptr: *anyopaque) tr.State {
            const self: *@This() = @ptrCast(@alignCast(ptr));
            return self.st;
        }
        fn vtReason(ptr: *anyopaque) tr.Reason {
            const self: *@This() = @ptrCast(@alignCast(ptr));
            return self.why;
        }
        fn brokerService(ptr: *anyopaque, now_ms: i64) void {
            _ = vtService(ptr, now_ms);
        }
        fn brokerDeadline(_: *anyopaque, now_ms: i64) i64 {
            // Mirrors `Broker.deadline()` when `stage == .idle`.
            return now_ms;
        }
    };

    var now_ms: i64 = 1_000;
    const FakeClock = struct {
        fn now(ptr: *anyopaque) i64 {
            return @as(*const i64, @ptrCast(@alignCast(ptr))).*;
        }
    };

    const parsed = config.parse("MqttServer = \"127.0.0.1\"\nDevice = \"/dev/null\"\n");
    var fb = FakeBroker{};
    var gate = entropy.Gate{};
    var d: Daemon = undefined;
    Daemon.build(.{
        .parsed = parsed,
        .time = .{ .ptr = @ptrCast(&now_ms), .now_ms = FakeClock.now },
        .gate = &gate,
        .broker = .{
            .ptr = @ptrCast(&fb),
            .transport = FakeBroker.transport,
            .service = FakeBroker.brokerService,
            .deadline = FakeBroker.brokerDeadline,
        },
    }, &d);

    // First step starts the session, sees the failed dial, and enters `.backoff`.
    d.step();
    try std.testing.expectEqual(mqtt.SessionState.backoff, d.sess.state);
    const services_after_fail = fb.services;
    const retry_at = d.sess.next_retry_ms;
    try std.testing.expect(retry_at > now_ms);

    // Advancing time inside the backoff window must neither poll `broker.service`
    // prematurely nor let an idle `broker.deadline` force `wake == now_ms`.
    now_ms += 200;
    try std.testing.expect(now_ms < retry_at);
    d.step();
    try std.testing.expectEqual(services_after_fail, fb.services);
    try std.testing.expect(d.wake(now_ms) > now_ms);

    // Once the backoff expires, `Session.service` starts a fresh attempt.
    now_ms = retry_at;
    fb.st = .ready;
    d.step();
    try std.testing.expect(fb.services > services_after_fail);
    try std.testing.expectEqual(mqtt.SessionState.connecting, d.sess.state);
}
