//! Immutable CZ-TAW1B panel watcher, launched directly by S24 under procd.
const std = @import("std");
const panel = @import("panel.zig");
const confirm = @import("confirm.zig");
const led = @import("led.zig");
const libc = std.c;
extern "c" fn ghm_same_file(a: [*:0]const u8, b: [*:0]const u8) c_int;
extern "c" fn ghm_read_private(dir: [*:0]const u8, name: [*:0]const u8, buf: [*]u8, cap: c_int) c_int;
extern "c" fn ghm_monotonic_ms() c_longlong;

pub fn main(init: std.process.Init.Minimal) u8 {
    var args = init.args.iterate();
    _ = args.next();
    if (args.next()) |arg| {
        if (std.mem.eql(u8, arg, "--self-test") and args.next() == null) {
            // No GPIO writes, subprocesses or privileged operations in this probe.
            if (!selfTest()) return 1;
            log("goheishamon-buttons self-test ok\n");
            return 0;
        }
        log("usage: goheishamon-buttons [--self-test]\n");
        return 2;
    }
    if (libc.geteuid() != 0) {
        log("goheishamon-buttons: GPIO service requires root\n");
        return 1;
    }
    var board: Board = .{};
    board.init();
    log("goheishamon-buttons: watching CZ-TAW1B panel\n");
    var gesture: panel.Gesture = .{};
    var gpio_buf: [4096]u8 = undefined;
    var wps_since: ?u64 = null;
    var blink = false;
    var bottom: led.Controller = .{};
    var cfg_buf: [led.max_config_bytes]u8 = undefined;
    while (true) {
        const sample = if (readBounded("/sys/kernel/debug/gpio", &gpio_buf)) |bytes| panel.parseGpio(bytes) else panel.Snapshot{};
        // LedMode is re-read every few ticks, so a config change applies without a restart.
        if (bottom.reloadDue()) bottom.setMode(loadLedMode(&cfg_buf, bottom.mode));
        const bottom_step = bottom.step(sample.cn_cnt, if (bottom.mode == .network) readCounters() else null);
        if (bottom_step.warn) |w| log(led.warningText(w));
        if (bottom_step.reassert) board.bottom = null; // another writer may have changed GPIO3
        board.setBottom(bottom_step.on);
        // The press time sent with a confirmation is the first tick WPS was seen down.
        const now = monotonicMs();
        const wps_down = if (sample.buttons) |b| b.wps else false;
        if (wps_down and wps_since == null) wps_since = now;
        const press_ms = wps_since;
        if (!wps_down) wps_since = null;
        const pending = if (now) |n| requestPending(n) else null;
        board.press_ms = press_ms;
        switch (gesture.tickWith(sample.buttons, pending)) {
            .none => {},
            .release_hint => {
                board.setMiddle(panel.release_hint.color);
                pause(panel.release_hint.ms);
                board.setMiddle(board.idle);
                pause(panel.tick_ms - panel.release_hint.ms);
                continue;
            },
            .released => |action| {
                switch (action) {
                    .ap_unavailable => log("goheishamon-buttons: recovery AP is disabled\n"),
                    .side_switch => log("goheishamon-buttons: switching to the other firmware side\n"),
                    .ssh_confirm => log("goheishamon-buttons: SSH key request confirmed on the panel\n"),
                    .password_confirm => log("goheishamon-buttons: password request confirmed on the panel\n"),
                    else => {},
                }
                perform(&board, action);
                // No GPIO was sampled during the action/result. Do not count
                // a press that might have started while the controls were busy.
                gesture = .{};
            },
        }
        if (sample.buttons == null or sample.buttons.?.idle()) {
            board.idle = if (collectorPresent("/var/run/goheishamon/collector.pid", "/usr/bin/goheishamon")) .white else .off;
            // A request waiting for the WPS confirm blinks the middle LED: blue over the idle
            // colour for an SSH key, purple over dark for a web password.
            blink = pending != null and !blink;
            const password = pending == .password_confirm;
            board.setMiddle(if (blink)
                (if (password) panel.password_blink else panel.pending_blink)
            else if (password) .off else board.idle);
        }
        pause(panel.tick_ms);
    }
}

const config_path = "/etc/config/goheishamon.toml";

/// The configured bottom LED mode. Only a missing file means the default; a read that fails,
/// is oversized or comes back empty (a rewrite in progress, say) keeps the mode in force.
fn loadLedMode(buf: []u8, current: led.Mode) led.Mode {
    return switch (readBoundedResult(config_path, buf)) {
        .missing => .link,
        .failed => current,
        .ok => |text| if (text.len == 0) current else led.parseMode(text),
    };
}

fn readCounters() ?led.Counters {
    var buf: [32]u8 = undefined;
    const base = "/sys/class/net/" ++ led.iface ++ "/statistics/";
    const rx = led.parseCounter(readBounded(base ++ "rx_packets", &buf) orelse return null) orelse return null;
    const tx = led.parseCounter(readBounded(base ++ "tx_packets", &buf) orelse return null) orelse return null;
    return .{ .rx = rx, .tx = tx };
}

fn selfTest() bool {
    const inputs = "gpio-1 (wps) in lo\ngpio-16 (check) in hi\ngpio-10 (link) in hi\n";
    const idle = panel.parseGpio(inputs ++ "gpio-0 (reset) in lo\n");
    const pressed = panel.parseGpio(inputs ++ "gpio-0 (reset) in hi\n");
    if (!(idle.buttons orelse return false).idle() or idle.cn_cnt != true) return false;
    if (monotonicMs() == null or confirm.parse("") != null or confirm.parsePassword("") != null) return false;
    if (led.parseMode("LedMode = \"network\"\n") != .network or led.parseMode("") != .link) return false;
    var gesture: panel.Gesture = .{};
    if (gesture.tick(idle.buttons) != .none or gesture.tick(pressed.buttons) != .none or
        gesture.tick(pressed.buttons) != .none) return false;
    const action = gesture.tick(idle.buttons);
    if (action != .released or action.released != .restart) return false;
    return sameFile("/dev/null", "/dev/null") and !sameFile("/dev/null", "/dev/zero") and
        panel.result(.usb, 7).len == 7;
}

const Board = struct {
    middle: ?panel.Color = null,
    bottom: ?bool = null,
    idle: panel.Color = .off,
    press_ms: ?u64 = null,

    fn init(self: *Board) void {
        // Export may return EBUSY for GPIOs already exported by board setup.
        for ([_][:0]const u8{ "0", "1", "16", "10", "2", "13", "15", "3" }) |pin| {
            _ = writeNode("/sys/class/gpio/export", pin);
        }
        // Do not change the direction of button or CN-CNT inputs.
        self.setMiddle(.off);
        self.setBottom(false);
    }

    fn setMiddle(self: *Board, color: panel.Color) void {
        if (self.middle == color) return;
        const channels = [_][:0]const u8{
            "/sys/class/gpio/gpio2/direction",
            "/sys/class/gpio/gpio13/direction",
            "/sys/class/gpio/gpio15/direction",
        };
        const bits = @intFromEnum(color);
        var ok = true;
        for (channels, 0..) |path, i| {
            if (!writeNode(path, if (bits & (@as(u3, 1) << @as(u2, @intCast(i))) != 0) "high" else "low")) ok = false;
        }
        self.middle = if (ok) color else null; // Retry failed GPIO writes on later frames.
    }

    fn setBottom(self: *Board, link: bool) void {
        if (self.bottom == link) return;
        self.bottom = if (writeNode("/sys/class/gpio/gpio3/direction", if (link) "low" else "high")) link else null;
    }

    fn run(self: *Board, action: panel.Action) ?u8 {
        return runAction(action, self.press_ms);
    }

    fn wait(_: *Board, ms: u16) void {
        pause(ms);
    }

    fn reboot(_: *Board) ?u8 {
        return spawn("reboot", &reboot_argv);
    }
};

fn perform(board: anytype, action: panel.Action) void {
    const rc = switch (action) {
        .restart, .usb, .ssh_confirm, .password_confirm, .side_switch => blk: {
            board.setMiddle(panel.working);
            break :blk board.run(action);
        },
        .ap_unavailable => null,
    };
    show(board, panel.result(action, rc));
    // Only a switch that read back exactly reboots. Any refusal, failure, signal or failed
    // start leaves the device running where it is.
    if (action == .side_switch and rc == 0 and board.reboot() != 0) show(board, panel.result(action, null));
}

fn show(board: anytype, frames: []const panel.Frame) void {
    for (frames) |frame| {
        board.setMiddle(frame.color);
        board.wait(frame.ms);
    }
}

fn log(text: []const u8) void {
    _ = libc.write(2, text.ptr, text.len);
}

/// Proves the other side boots, points the boot environment at it and does not reboot. It needs
/// no owner, login, manager or collector.
const side_switch_argv = [_:null]?[*:0]const u8{ "/usr/bin/gh_base_slot.sh", "switch-side" };
const reboot_argv = [_:null]?[*:0]const u8{"/sbin/reboot"};

fn runAction(action: panel.Action, press_ms: ?u64) ?u8 {
    const path: [:0]const u8 = switch (action) {
        .restart => "/etc/init.d/goheishamon",
        .usb => "/usr/bin/usb_recovery.sh",
        .ssh_confirm, .password_confirm => "/usr/bin/goheishamon-manager",
        .side_switch => return spawn(@tagName(action), &side_switch_argv),
        .ap_unavailable => return null,
    };
    var press_buf: [24]u8 = undefined;
    const argv = switch (action) {
        .restart => [_:null]?[*:0]const u8{ path, "restart", null, null },
        // The only caller of the two confirm verbs. Each judges the press time against its
        // request under root's lock; this process only reports when the press began.
        .ssh_confirm, .password_confirm => [_:null]?[*:0]const u8{ path, if (action == .ssh_confirm) "sshkey-confirm" else "password-confirm", "--press-ms", confirm.pressArg(&press_buf, press_ms orelse return null) orelse return null },
        else => [_:null]?[*:0]const u8{ path, null, null, null },
    };
    return spawn(@tagName(action), &argv);
}

/// Runs argv[0] and waits. Null means it did not start or did not exit by itself.
fn spawn(name: []const u8, argv: [*:null]const ?[*:0]const u8) ?u8 {
    const env = [_:null]?[*:0]const u8{"PATH=/usr/sbin:/usr/bin:/sbin:/bin"};
    // Fixed executable and arguments; no command string or network API.
    const pid = libc.fork();
    if (pid < 0) return null;
    if (pid == 0) {
        _ = libc.execve(argv[0].?, argv, &env);
        std.os.linux.exit(127);
    }
    var status: c_int = 0;
    while (true) {
        const waited = libc.waitpid(pid, &status, 0);
        if (waited == pid) break;
        if (libc.errno(waited) != .INTR) return null;
    }
    const bits: u32 = @bitCast(status);
    const rc = if (libc.W.IFEXITED(bits)) libc.W.EXITSTATUS(bits) else return null;
    var buf: [100]u8 = undefined;
    log(std.fmt.bufPrint(&buf, "goheishamon-buttons: {s} exited {d}\n", .{ name, rc }) catch unreachable);
    return rc;
}

fn pause(ms: u16) void {
    // Use the legacy kernel ABI directly: these short intervals need no time64.
    const linux = std.os.linux;
    var req: linux.timespec = .{ .sec = ms / 1000, .nsec = @as(isize, ms % 1000) * std.time.ns_per_ms };
    var rem: linux.timespec = undefined;
    while (linux.errno(linux.nanosleep(&req, &rem)) == .INTR) {
        req = rem;
    }
}

fn monotonicMs() ?u64 {
    const ms = ghm_monotonic_ms();
    return if (ms < 0) null else @intCast(ms);
}

/// What a WPS hold would confirm now, if anything. A request file is read only if it is root's
/// own and private (file_identity.c); anything else, including a manager-planted file, is "no
/// request". Root never has both kinds pending, so finding both means neither can be trusted.
fn requestPending(now: u64) ?panel.Action {
    var buf: [confirm.max_bytes]u8 = undefined;
    const key = confirm.armed(confirm.parse(readRequest(confirm.name, &buf)), now);
    const password = confirm.armed(confirm.parsePassword(readRequest(confirm.password_name, &buf)), now);
    return if (key == password) null else if (key) .ssh_confirm else .password_confirm;
}

fn readRequest(name: [:0]const u8, buf: *[confirm.max_bytes]u8) []const u8 {
    const n = ghm_read_private(confirm.dir, name, buf, buf.len);
    return if (n < 0) "" else buf[0..@intCast(n)];
}

const ReadResult = union(enum) { ok: []const u8, missing, failed };

fn readBoundedResult(path: [:0]const u8, buf: []u8) ReadResult {
    const fd = libc.open(path, .{ .CLOEXEC = true, .NONBLOCK = true });
    if (fd < 0) return if (libc.errno(fd) == .NOENT) .missing else .failed;
    defer _ = libc.close(fd);
    var len: usize = 0;
    while (len < buf.len) {
        const n = libc.read(fd, buf[len..].ptr, buf.len - len);
        if (n == 0) return .{ .ok = buf[0..len] };
        if (n > 0) {
            len += @intCast(n);
        } else if (libc.errno(n) != .INTR) return .failed;
    }
    return .failed; // Never act on a truncated snapshot.
}

fn readBounded(path: [:0]const u8, buf: []u8) ?[]const u8 {
    return switch (readBoundedResult(path, buf)) {
        .ok => |bytes| bytes,
        else => null,
    };
}

fn writeNode(path: [:0]const u8, bytes: []const u8) bool {
    const fd = libc.open(path, .{ .ACCMODE = .WRONLY, .CLOEXEC = true });
    if (fd < 0) return false;
    defer _ = libc.close(fd);
    return libc.write(fd, bytes.ptr, bytes.len) == @as(isize, @intCast(bytes.len));
}

fn collectorPresent(pidfile: [:0]const u8, target: [:0]const u8) bool {
    var buf: [32]u8 = undefined;
    const pid = parsePid(readBounded(pidfile, &buf) orelse return false) orelse return false;
    var exe_buf: [32]u8 = undefined;
    const exe = std.fmt.bufPrintZ(&exe_buf, "/proc/{d}/exe", .{pid}) catch unreachable;
    return sameFile(exe, target);
}

fn parsePid(text: []const u8) ?u31 {
    const digits = std.mem.trimEnd(u8, text, "\n");
    for (digits) |ch| if (!std.ascii.isDigit(ch)) return null;
    const pid = std.fmt.parseInt(u31, digits, 10) catch return null;
    return if (pid > 0) pid else null;
}

fn sameFile(a: [:0]const u8, b: [:0]const u8) bool {
    return ghm_same_file(a, b) != 0;
}

test "presence uses inode identity and strict positive PID parsing" {
    const t = std.testing;
    try t.expect(sameFile("/dev/null", "/dev/null"));
    try t.expect(!sameFile("/dev/null", "/dev/zero"));
    try t.expect(!sameFile("", "/dev/null"));
    try t.expectEqual(@as(?u31, 123), parsePid("123\n"));
    for ([_][]const u8{ "", "0", "-1", "+1", " 1", "1_2", "1\n2", "4294967296" }) |invalid| {
        try t.expectEqual(@as(?u31, null), parsePid(invalid));
    }
}

test "a bounded read tells a missing file from an unreadable one" {
    const t = std.testing;
    var buf: [16]u8 = undefined;
    try t.expect(readBoundedResult("/nonexistent/ghm-led-test", &buf) == .missing);
    try t.expect(readBoundedResult("/proc/self", &buf) == .failed); // a directory: read fails
    try t.expectEqualStrings("", readBoundedResult("/dev/null", &buf).ok);
    // Larger than the buffer: refused, not truncated.
    try t.expect(readBoundedResult("/proc/self/maps", buf[0..1]) == .failed);
}

test "dispatch renders outcomes, never invokes the AP and reboots only after a good switch" {
    const Mock = struct {
        rc: ?u8,
        reboot_rc: ?u8 = 0,
        calls: usize = 0,
        reboots: usize = 0,
        used: usize = 0,
        colors: [12]panel.Color = undefined,
        durations: [12]u16 = undefined,
        fn setMiddle(self: *@This(), color: panel.Color) void {
            self.colors[self.used] = color;
            self.durations[self.used] = 0;
            self.used += 1;
        }
        fn run(self: *@This(), _: panel.Action) ?u8 {
            self.calls += 1;
            std.debug.assert(self.used == 1 and self.colors[0] == .amber);
            return self.rc;
        }
        fn wait(self: *@This(), ms: u16) void {
            self.durations[self.used - 1] = ms;
        }
        fn reboot(self: *@This()) ?u8 {
            self.reboots += 1;
            return self.reboot_rc;
        }
    };
    const t = std.testing;
    const Case = struct { action: panel.Action, rc: ?u8, calls: usize, reboots: usize = 0, reboot_rc: ?u8 = 0, colors: []const panel.Color, times: []const u16 };
    const success = [_]panel.Color{ .amber, .off, .green, .off, .green, .off };
    const failed = [_]panel.Color{ .amber, .off, .red, .off };
    const disabled = [_]panel.Color{ .off, .red, .off };
    for ([_]Case{
        .{ .action = .usb, .rc = 7, .calls = 1, .colors = &.{ .amber, .off, .amber, .off, .amber, .off, .amber, .off }, .times = &.{ 0, 300, 300, 300, 300, 300, 300, 300 } },
        .{ .action = .usb, .rc = 0, .calls = 1, .colors = &success, .times = &.{ 0, 300, 300, 300, 300, 300 } },
        .{ .action = .usb, .rc = 6, .calls = 1, .colors = &failed, .times = &.{ 0, 300, 2000, 300 } },
        .{ .action = .restart, .rc = 0, .calls = 1, .colors = &success, .times = &.{ 0, 300, 300, 300, 300, 300 } },
        .{ .action = .restart, .rc = 7, .calls = 1, .colors = &failed, .times = &.{ 0, 300, 2000, 300 } },
        .{ .action = .usb, .rc = null, .calls = 1, .colors = &failed, .times = &.{ 0, 300, 2000, 300 } },
        .{ .action = .ap_unavailable, .rc = 0, .calls = 0, .colors = &disabled, .times = &.{ 300, 2000, 300 } },
        // The side switch: amber, then green twice and a reboot only for exit 0. A refusal (1),
        // a usage error (2), a missing program (127) or a signal (null) is one long red, no reboot.
        .{ .action = .side_switch, .rc = 0, .calls = 1, .reboots = 1, .colors = &success, .times = &.{ 0, 300, 300, 300, 300, 300 } },
        .{ .action = .side_switch, .rc = 1, .calls = 1, .colors = &failed, .times = &.{ 0, 300, 2000, 300 } },
        .{ .action = .side_switch, .rc = 2, .calls = 1, .colors = &failed, .times = &.{ 0, 300, 2000, 300 } },
        .{ .action = .side_switch, .rc = 127, .calls = 1, .colors = &failed, .times = &.{ 0, 300, 2000, 300 } },
        .{ .action = .side_switch, .rc = null, .calls = 1, .colors = &failed, .times = &.{ 0, 300, 2000, 300 } },
        // The switch worked but the reboot did not start: red after the green, asking for a power cycle.
        .{ .action = .side_switch, .rc = 0, .calls = 1, .reboots = 1, .reboot_rc = null, .colors = &(success ++ disabled), .times = &.{ 0, 300, 300, 300, 300, 300, 300, 2000, 300 } },
        // The SSH key confirm: amber while root works, green twice when the key file changed,
        // one long red for any refusal (expired, press too early, unsafe file, last key).
        .{ .action = .ssh_confirm, .rc = 0, .calls = 1, .colors = &success, .times = &.{ 0, 300, 300, 300, 300, 300 } },
        .{ .action = .ssh_confirm, .rc = 1, .calls = 1, .colors = &failed, .times = &.{ 0, 300, 2000, 300 } },
        .{ .action = .ssh_confirm, .rc = 3, .calls = 1, .colors = &failed, .times = &.{ 0, 300, 2000, 300 } },
        .{ .action = .ssh_confirm, .rc = null, .calls = 1, .colors = &failed, .times = &.{ 0, 300, 2000, 300 } },
        // The password confirm: green means the press was accepted; the page shows the rest.
        .{ .action = .password_confirm, .rc = 0, .calls = 1, .colors = &success, .times = &.{ 0, 300, 300, 300, 300, 300 } },
        .{ .action = .password_confirm, .rc = 1, .calls = 1, .colors = &failed, .times = &.{ 0, 300, 2000, 300 } },
        .{ .action = .password_confirm, .rc = null, .calls = 1, .colors = &failed, .times = &.{ 0, 300, 2000, 300 } },
    }) |case| {
        var mock: Mock = .{ .rc = case.rc, .reboot_rc = case.reboot_rc };
        perform(&mock, case.action);
        try t.expectEqual(case.calls, mock.calls);
        try t.expectEqual(case.reboots, mock.reboots);
        try t.expectEqualSlices(panel.Color, case.colors, mock.colors[0..mock.used]);
        try t.expectEqualSlices(u16, case.times, mock.durations[0..mock.used]);
    }
}

test "the side switch and the reboot are fixed command lines, and a signal is not an exit code" {
    const t = std.testing;
    try t.expectEqual(@as(usize, 2), side_switch_argv.len);
    try t.expectEqualStrings("/usr/bin/gh_base_slot.sh", std.mem.span(side_switch_argv[0].?));
    try t.expectEqualStrings("switch-side", std.mem.span(side_switch_argv[1].?));
    try t.expectEqual(@as(usize, 1), reboot_argv.len);
    try t.expectEqualStrings("/sbin/reboot", std.mem.span(reboot_argv[0].?));
    try t.expectEqual(@as(?u8, 3), spawn("t", &[_:null]?[*:0]const u8{ "/bin/sh", "-c", "exit 3" }));
    try t.expectEqual(@as(?u8, null), spawn("t", &[_:null]?[*:0]const u8{ "/bin/sh", "-c", "kill -KILL $$" }));
    try t.expectEqual(@as(?u8, 127), spawn("t", &[_:null]?[*:0]const u8{"/nonexistent/ghm"}));
}

test "a key request is read only from a private file of this user, never through a link" {
    const t = std.testing;
    const base = "/tmp/opencode/ghm-buttons-confirm-test";
    const file = base ++ "/" ++ confirm.name;
    const link = base ++ "/link";
    _ = libc.mkdir("/tmp/opencode", 0o755);
    _ = libc.unlink(file);
    _ = libc.unlink(link);
    _ = libc.rmdir(base);
    try t.expectEqual(@as(c_int, 0), libc.mkdir(base, 0o700));
    defer {
        _ = libc.unlink(file);
        _ = libc.unlink(link);
        _ = libc.rmdir(base);
    }
    var buf: [confirm.max_bytes]u8 = undefined;
    try t.expectEqual(@as(c_int, -1), ghm_read_private(base, confirm.name, &buf, buf.len));
    const text = "ghm-sshkey-request v=1\nop=add\nstate=pending\nreason=none\ncreated_ms=10\nexpires_ms=120010\n";
    const fd = libc.open(file, .{ .ACCMODE = .WRONLY, .CREAT = true, .EXCL = true }, @as(libc.mode_t, 0o600));
    try t.expect(fd >= 0);
    try t.expectEqual(@as(isize, text.len), libc.write(fd, text, text.len));
    _ = libc.close(fd);
    const n = ghm_read_private(base, confirm.name, &buf, buf.len);
    try t.expectEqual(@as(c_int, text.len), n);
    try t.expect(confirm.armed(confirm.parse(buf[0..@intCast(n)]), 60_000));
    // Too large for the buffer: refused, not truncated.
    try t.expectEqual(@as(c_int, -1), ghm_read_private(base, confirm.name, &buf, 16));
    // Readable by others, a second link, or reached through a symlink: no request.
    try t.expectEqual(@as(c_int, 0), libc.chmod(file, 0o644));
    try t.expectEqual(@as(c_int, -1), ghm_read_private(base, confirm.name, &buf, buf.len));
    try t.expectEqual(@as(c_int, 0), libc.chmod(file, 0o600));
    try t.expectEqual(@as(c_int, 0), libc.link(file, link));
    try t.expectEqual(@as(c_int, -1), ghm_read_private(base, confirm.name, &buf, buf.len));
    _ = libc.unlink(link);
    try t.expectEqual(@as(c_int, 0), libc.symlink(file, link));
    try t.expectEqual(@as(c_int, -1), ghm_read_private(base, "link", &buf, buf.len));
    // A directory others can write is not a place a private record can live.
    try t.expectEqual(@as(c_int, 0), libc.chmod(base, 0o777));
    try t.expectEqual(@as(c_int, -1), ghm_read_private(base, confirm.name, &buf, buf.len));
    try t.expectEqual(@as(c_int, 0), libc.chmod(base, 0o700));
    try t.expect(ghm_read_private(base, confirm.name, &buf, buf.len) > 0);
    try t.expect(monotonicMs() != null);
}

test {
    _ = panel;
    _ = confirm;
    _ = led;
}
