//! Immutable CZ-TAW1B panel watcher, launched directly by S24 under procd.
const std = @import("std");
const panel = @import("panel.zig");
const libc = std.c;
extern "c" fn ghm_same_file(a: [*:0]const u8, b: [*:0]const u8) c_int;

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
    while (true) {
        const sample = if (readBounded("/sys/kernel/debug/gpio", &gpio_buf)) |bytes| panel.parseGpio(bytes) else panel.Snapshot{};
        board.setBottom(sample.cn_cnt orelse false);
        switch (gesture.tick(sample.buttons)) {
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
                    .side_switch_unavailable => log("goheishamon-buttons: firmware-side switching is disabled\n"),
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
            board.setMiddle(board.idle);
        }
        pause(panel.tick_ms);
    }
}

fn selfTest() bool {
    const inputs = "gpio-1 (wps) in lo\ngpio-16 (check) in hi\ngpio-10 (link) in hi\n";
    const idle = panel.parseGpio(inputs ++ "gpio-0 (reset) in lo\n");
    const pressed = panel.parseGpio(inputs ++ "gpio-0 (reset) in hi\n");
    if (!(idle.buttons orelse return false).idle() or idle.cn_cnt != true) return false;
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

    fn run(_: *Board, action: panel.Action) ?u8 {
        return runAction(action);
    }

    fn wait(_: *Board, ms: u16) void {
        pause(ms);
    }
};

fn perform(board: anytype, action: panel.Action) void {
    const rc = switch (action) {
        .restart, .usb => blk: {
            board.setMiddle(panel.working);
            break :blk board.run(action);
        },
        .ap_unavailable, .side_switch_unavailable => null,
    };
    for (panel.result(action, rc)) |frame| {
        board.setMiddle(frame.color);
        board.wait(frame.ms);
    }
}

fn log(text: []const u8) void {
    _ = libc.write(2, text.ptr, text.len);
}

fn runAction(action: panel.Action) ?u8 {
    const path: [:0]const u8 = switch (action) {
        .restart => "/etc/init.d/goheishamon",
        .usb => "/usr/bin/usb_recovery.sh",
        else => return null,
    };
    const argv = [_:null]?[*:0]const u8{ path, if (action == .restart) "restart" else null };
    const env = [_:null]?[*:0]const u8{"PATH=/usr/sbin:/usr/bin:/sbin:/bin"};
    // Fixed executable and arguments; no command string or network API.
    const pid = libc.fork();
    if (pid < 0) return null;
    if (pid == 0) {
        _ = libc.execve(path, &argv, &env);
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
    log(std.fmt.bufPrint(&buf, "goheishamon-buttons: {s} exited {d}\n", .{ @tagName(action), rc }) catch unreachable);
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

fn readBounded(path: [:0]const u8, buf: []u8) ?[]const u8 {
    const fd = libc.open(path, .{ .CLOEXEC = true, .NONBLOCK = true });
    if (fd < 0) return null;
    defer _ = libc.close(fd);
    var len: usize = 0;
    while (len < buf.len) {
        const n = libc.read(fd, buf[len..].ptr, buf.len - len);
        if (n == 0) return buf[0..len];
        if (n > 0) {
            len += @intCast(n);
        } else if (libc.errno(n) != .INTR) return null;
    }
    return null; // Never act on a truncated snapshot.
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

test "dispatch renders outcomes and never invokes the disabled actions" {
    const Mock = struct {
        rc: ?u8,
        calls: usize = 0,
        used: usize = 0,
        colors: [8]panel.Color = undefined,
        durations: [8]u16 = undefined,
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
    };
    const t = std.testing;
    const Case = struct { action: panel.Action, rc: ?u8, calls: usize, colors: []const panel.Color, times: []const u16 };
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
        .{ .action = .side_switch_unavailable, .rc = 0, .calls = 0, .colors = &disabled, .times = &.{ 300, 2000, 300 } },
    }) |case| {
        var mock: Mock = .{ .rc = case.rc };
        perform(&mock, case.action);
        try t.expectEqual(case.calls, mock.calls);
        try t.expectEqualSlices(panel.Color, case.colors, mock.colors[0..mock.used]);
        try t.expectEqualSlices(u16, case.times, mock.durations[0..mock.used]);
    }
}

test {
    _ = panel;
}
