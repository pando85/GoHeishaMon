//! Root-side validation of collector probation evidence. Socket credentials,
//! the supervisor's PID, kernel instance identity and the verified live fd
//! must all agree. A file written by the collector UID is not evidence.
const std = @import("std");
const sys = @import("sys.zig");

extern "c" fn ghm_same_regular_file(a: c_int, b: c_int) c_int;
extern "c" fn ghm_open_progress_socket(dir: c_int, collector_group: u32) c_int;
extern "c" fn ghm_read_progress_packet(fd: c_int, data: [*]u8, cap: usize, pid: *u32, uid: *u32) c_int;

pub const socket_dir = "/var/run/goheishamon-ota";
pub const socket_path = socket_dir ++ "/progress.sock";
const max_age_ms = 2500;
const minimum_probation_ms = 4000;
const maximum_probation_ms = 15_000;

const Sample = struct {
    v: u32,
    pid: u32,
    uid: u32,
    boot_id: []const u8,
    start_ticks: u64,
    seq: u64,
    steps: u64,
    last_step_ms: u64,
    mono_ms: u64,
};

const Point = struct { seq: u64, steps: u64, last_step_ms: u64, mono_ms: u64 };
const Trial = struct {
    first: ?Point = null,
    last: ?Point = null,
    advancing: u8 = 0,
    // qemu-user fabricates /proc start_ticks, so the offline MIPS probe skips
    // the ticks cross-check (native probation always enforces it).
    check_ticks: bool = true,

    fn observe(self: *Trial, sample: Sample, identity: Identity, expected_uid: u32, boot: []const u8, since: u64, now: u64) bool {
        if (sample.v != 1 or sample.pid != identity.pid or sample.uid != expected_uid or
            (self.check_ticks and sample.start_ticks != identity.start_ticks) or
            !std.mem.eql(u8, sample.boot_id, boot) or
            sample.seq == 0 or sample.steps < 2 or now < sample.mono_ms or
            sample.mono_ms < sample.last_step_ms or sample.last_step_ms < since or
            now - sample.last_step_ms > max_age_ms) return false;
        const point: Point = .{ .seq = sample.seq, .steps = sample.steps, .last_step_ms = sample.last_step_ms, .mono_ms = sample.mono_ms };
        if (self.last) |last| {
            if (point.seq <= last.seq or point.steps <= last.steps or
                point.last_step_ms <= last.last_step_ms or point.mono_ms <= last.mono_ms) return false;
            if (point.last_step_ms - last.last_step_ms > max_age_ms) {
                // A long gap is not evidence of continuously making progress.
                self.* = .{ .first = point, .last = point, .check_ticks = self.check_ticks };
                return false;
            }
            self.advancing +|= 1;
        } else self.first = point;
        self.last = point;
        return self.advancing >= 2 and point.last_step_ms - self.first.?.last_step_ms >= minimum_probation_ms;
    }
};

const Identity = struct { pid: u32, start_ticks: u64 };

pub fn startTicks(text: []const u8, pid: u32) ?u64 {
    const left = std.mem.indexOf(u8, text, " (") orelse return null;
    const right = std.mem.lastIndexOfScalar(u8, text, ')') orelse return null;
    if (right <= left + 1 or right + 3 >= text.len or text[right + 1] != ' ') return null;
    if ((std.fmt.parseInt(u32, text[0..left], 10) catch return null) != pid) return null;
    var fields = std.mem.tokenizeAny(u8, text[right + 2 ..], " \n");
    const state = fields.next() orelse return null;
    if (state.len != 1 or state[0] == 'Z' or state[0] == 'X' or state[0] == 'x' or state[0] == 'T' or state[0] == 't') return null;
    for (0..18) |_| _ = fields.next() orelse return null;
    const ticks = std.fmt.parseInt(u64, fields.next() orelse return null, 10) catch return null;
    return if (ticks > 0) ticks else null;
}

fn readTicks(proc_dir: sys.Fd, pid: u32) ?u64 {
    const fd = std.posix.openatZ(proc_dir, "stat", .{ .CLOEXEC = true, .NOFOLLOW = true }, 0) catch return null;
    defer sys.closeFd(fd);
    var buf: [1024]u8 = undefined;
    const n = sys.readBounded(fd, &buf) catch return null;
    return startTicks(buf[0..n], pid);
}

fn verifyProcess(proc_dir: sys.Fd, pid: u32, live: sys.Fd, check_exe: bool) ?Identity {
    const ticks = readTicks(proc_dir, pid) orelse return null;
    if (check_exe) {
        // procfs magic link intentionally followed, scoped to an open PID directory.
        const exe = std.posix.openatZ(proc_dir, "exe", .{ .CLOEXEC = true, .NONBLOCK = true }, 0) catch return null;
        defer sys.closeFd(exe);
        if (ghm_same_regular_file(live, exe) != 1) return null;
    }
    if (readTicks(proc_dir, pid) != ticks) return null;
    return .{ .pid = pid, .start_ticks = ticks };
}

fn validBootId(text: []const u8) bool {
    if (text.len != 36) return false;
    for (text, 0..) |ch, idx| {
        switch (idx) {
            8, 13, 18, 23 => if (ch != '-') return false,
            else => if (!std.ascii.isHex(ch)) return false,
        }
    }
    return true;
}

pub const Supervisor = *const fn () ?u32;

/// Must be called under the root transaction lock. Bounded and fail-closed;
/// the probation window belongs to one instance, not a series of respawns.
/// `socket_dir` must be a factory-created root:collector 0750 directory on
/// volatile storage. Only the supervisor callback may nominate a PID.
const ProgressSocket = struct {
    dir: sys.Fd,
    fd: sys.Fd,

    fn open(path: [:0]const u8, gid: u32) ?ProgressSocket {
        // Diagnostic failure stages never include request-controlled data.
        const dir = std.posix.openatZ(std.posix.AT.FDCWD, path, .{ .CLOEXEC = true, .DIRECTORY = true, .NOFOLLOW = true }, 0) catch return null;
        if (ghm_progress_directory_ok(dir, gid) != 1) {
            sys.logMsg("update", "progress-directory-check-failed");
            sys.closeFd(dir);
            return null;
        }
        const fd = ghm_open_progress_socket(dir, gid);
        if (fd < 0) {
            sys.logNum("update", "progress-socket-errno", sys.errnoNow());
            sys.closeFd(dir);
            return null;
        }
        return .{ .dir = dir, .fd = fd };
    }

    fn close(self: ProgressSocket) void {
        _ = std.c.unlinkat(self.dir, "progress.sock", 0);
        sys.closeFd(self.fd);
        sys.closeFd(self.dir);
    }
};

pub fn probation(live: sys.Fd, supervisedPid: Supervisor, collector_uid: u32, collector_gid: u32) bool {
    const socket = ProgressSocket.open(socket_dir, collector_gid) orelse return false;
    defer socket.close();
    const fd = socket.fd;
    var boot_buf: [64]u8 = undefined;
    const raw_boot = sys.readSmallFile("/proc/sys/kernel/random/boot_id", &boot_buf) catch return false;
    const boot = std.mem.trimEnd(u8, raw_boot, "\n");
    if (!validBootId(boot)) return false;

    const since = sys.monotonicMs();
    if (since == 0) return false;
    const deadline = since + maximum_probation_ms;
    var trial: Trial = .{};
    var packet_pid: u32 = undefined;
    var packet_uid: u32 = undefined;
    var buf: [1024]u8 = undefined;
    var pid: ?u32 = null;
    var proc_dir: ?sys.Fd = null;
    defer if (proc_dir) |p| sys.closeFd(p);
    var identity: ?Identity = null;
    var next_query: u64 = since;
    while (true) {
        const now = sys.monotonicMs();
        if (now < since or now >= deadline) return false;
        if (now >= next_query) {
            const reported = supervisedPid();
            if (pid != null and reported != pid) return false;
            if (reported) |p| {
                if (p <= 1) return false;
                if (proc_dir == null) {
                    var path: [32]u8 = undefined;
                    const proc = std.fmt.bufPrintZ(&path, "/proc/{d}", .{p}) catch return false;
                    // A tracked PID can still be in start-stop-daemon. Don't bind
                    // the instance until it has exec'd the verified candidate.
                    if (std.posix.openatZ(std.posix.AT.FDCWD, proc, .{ .CLOEXEC = true, .DIRECTORY = true, .NOFOLLOW = true }, 0)) |d| {
                        if (verifyProcess(d, p, live, true)) |id| {
                            proc_dir = d;
                            identity = id;
                            pid = p;
                        } else sys.closeFd(d);
                    } else |_| {}
                }
            }
            next_query = now + 1000;
        }
        const ready = sys.poll(fd, true, false, 100);
        if (ready.error_ or ready.hangup) return false;
        if (!ready.readable) continue;
        const n = ghm_read_progress_packet(fd, &buf, buf.len, &packet_pid, &packet_uid);
        if (n == -1) return false;
        if (n < 0 or pid == null or packet_pid != pid.? or packet_uid != collector_uid) continue;
        const observed = verifyProcess(proc_dir.?, packet_pid, live, true) orelse return false;
        if (observed.start_ticks != identity.?.start_ticks) return false;
        var parse_buf: [4096]u8 = undefined;
        var alloc = std.heap.FixedBufferAllocator.init(&parse_buf);
        const sample = std.json.parseFromSliceLeaky(Sample, alloc.allocator(), buf[0..@intCast(n)], .{ .ignore_unknown_fields = true }) catch continue;
        const sampled = sys.monotonicMs();
        if (sampled < since or sampled >= deadline) return false;
        if (trial.observe(sample, observed, collector_uid, boot, since, sampled)) {
            if (supervisedPid() != pid) return false;
            const final = verifyProcess(proc_dir.?, packet_pid, live, true) orelse return false;
            const ended = sys.monotonicMs();
            return final.start_ticks == observed.start_ticks and ended >= sampled and ended < deadline and
                ended - sample.last_step_ms <= max_age_ms;
        }
    }
}

extern "c" fn ghm_progress_directory_ok(fd: c_int, group: u32) c_int;

pub const ProbeSource = struct {
    pid: u32,
    uid: u32,
    bytes: []const u8,
};
pub const Probe = *const fn (*anyopaque) ?ProbeSource;
pub const ProbeAfterSend = *const fn () bool;
pub const ProbePid = *const fn () ?u32;

/// Offline proof uses the actual socket and /proc readers but an injected
/// sender/supervisor identity. Never called by the shipped updater.
pub fn probeAt(context: *anyopaque, socket_parent: [:0]const u8, live: sys.Fd, source: Probe, pid_source: ProbePid, after_send: ProbeAfterSend, uid: u32, gid: u32, check_exe: bool) bool {
    const expected_pid = pid_source() orelse return false;
    const socket = ProgressSocket.open(socket_parent, gid) orelse {
        sys.logMsg("probe", "socket-open-failed");
        return false;
    };
    defer socket.close();
    const fd = socket.fd;
    var boot_buf: [64]u8 = undefined;
    const boot = std.mem.trimEnd(u8, sys.readSmallFile("/proc/sys/kernel/random/boot_id", &boot_buf) catch return false, "\n");
    if (!validBootId(boot)) {
        sys.logMsg("probe", "boot-id-invalid");
        return false;
    }
    var path: [32]u8 = undefined;
    const proc_path = std.fmt.bufPrintZ(&path, "/proc/{d}", .{expected_pid}) catch return false;
    const proc_dir = std.posix.openatZ(std.posix.AT.FDCWD, proc_path, .{ .CLOEXEC = true, .DIRECTORY = true, .NOFOLLOW = true }, 0) catch {
        sys.logNum("probe", "proc-open-errno", sys.errnoNow());
        return false;
    };
    defer sys.closeFd(proc_dir);
    const identity = verifyProcess(proc_dir, expected_pid, live, check_exe) orelse {
        sys.logMsg("probe", "identity-failed");
        return false;
    };
    const since = sys.monotonicMs();
    var trial: Trial = .{ .check_ticks = check_exe };
    var buf: [1024]u8 = undefined;
    var pid: u32 = undefined;
    var packet_uid: u32 = undefined;
    while (sys.monotonicMs() - since < maximum_probation_ms) {
        const s = source(context) orelse {
            sys.logMsg("probe", "source-null");
            return false;
        };
        if (pid_source() != expected_pid or s.pid != expected_pid) {
            sys.logMsg("probe", "pid-mismatch");
            return false;
        }
        const n = ghm_read_progress_packet(fd, &buf, buf.len, &pid, &packet_uid);
        if (n <= 0 or pid != expected_pid or packet_uid != uid or !std.mem.eql(u8, buf[0..@intCast(n)], s.bytes)) {
            sys.logNum("probe", "packet-pid", pid);
            sys.logNum("probe", "packet-uid", packet_uid);
            sys.logNum("probe", "packet-len", n);
            return false;
        }
        var parse_buf: [4096]u8 = undefined;
        var alloc = std.heap.FixedBufferAllocator.init(&parse_buf);
        const sample = std.json.parseFromSliceLeaky(Sample, alloc.allocator(), s.bytes, .{ .ignore_unknown_fields = true }) catch {
            sys.logMsg("probe", "parse-failed");
            return false;
        };
        if (!after_send()) return false;
        const observed = verifyProcess(proc_dir, expected_pid, live, check_exe) orelse {
            sys.logMsg("probe", "reverify-failed");
            return false;
        };
        if (observed.start_ticks != identity.start_ticks) return false;
        const now = sys.monotonicMs();
        if (trial.observe(sample, observed, uid, boot, since, now)) return pid_source() == expected_pid;
        sys.sleepMs(50);
    }
    sys.logMsg("probe", "probation-timeout");
    return false;
}

test "stat binds PID and handles parenthesized comm" {
    const row = "47 (a) b) S 0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 987 55\n";
    try std.testing.expectEqual(@as(?u64, 987), startTicks(row, 47));
    try std.testing.expectEqual(@as(?u64, null), startTicks(row, 48));
    try std.testing.expectEqual(@as(?u64, null), startTicks("47 (a) Z 0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 987", 47));
}

test "probation refuses stale, borrowed, future or non-advancing progress" {
    var t: Trial = .{};
    const id: Identity = .{ .pid = 47, .start_ticks = 987 };
    const boot = "12345678-9abc-4def-8123-456789abcdef";
    var s: Sample = .{ .v = 1, .pid = 47, .uid = 422, .boot_id = boot, .start_ticks = 987, .seq = 6, .steps = 7, .last_step_ms = 11500, .mono_ms = 11600 };
    try std.testing.expect(!t.observe(s, id, 422, boot, 11_000, 11_550));
    try std.testing.expect(!t.observe(s, id, 422, boot, 11_600, 11_700));
    try std.testing.expect(!t.observe(s, id, 422, boot, 11_000, 15_000));
    try std.testing.expect(!t.observe(s, .{ .pid = 47, .start_ticks = 988 }, 422, boot, 11_000, 11_700));
    try std.testing.expect(!t.observe(s, id, 422, "different boot", 11_000, 11_700));
    try std.testing.expect(t.first == null);
    try std.testing.expect(!t.observe(s, id, 422, boot, 11_000, 11_700));
    try std.testing.expect(!t.observe(s, id, 422, boot, 11_000, 11_900));
    for (0..4) |i| {
        s.seq += 1;
        s.steps += 1;
        s.last_step_ms += 1000;
        s.mono_ms += 1000;
        try std.testing.expectEqual(i == 3, t.observe(s, id, 422, boot, 11_000, s.mono_ms + 100));
    }
}

test "probation accepts the collector's extended health record" {
    // The record as the collector now renders it: the original fields, then broker
    // state, frame and publish times and the readings (negative, null) after them.
    // The trial reads the fields it knows and skips the rest.
    const boot = "12345678-9abc-4def-8123-456789abcdef";
    const fmt = "{{\"v\":1,\"seq\":{d},\"nonce\":\"\",\"pid\":47,\"uid\":422,\"boot_id\":\"" ++ boot ++
        "\",\"start_ticks\":987,\"mono_ms\":{d},\"interval_ms\":500,\"stale_ms\":5000," ++
        "\"steps\":{d},\"last_step_ms\":{d},\"up_ms\":360000,\"polls\":720,\"sent\":15000,\"frames\":700," ++
        "\"pump_online\":1,\"entropy_open\":1,\"cfg_hash\":\"0123456789abcdef\",\"cfg_len\":812,\"unknown_keys\":0," ++
        "\"mqtt_online\":1,\"broker\":\"online\",\"last_frame_ms\":11200,\"last_publish_ms\":11400," ++
        "\"t_outdoor\":-7,\"t_inlet\":30,\"t_outlet\":35,\"t_outlet_target\":36,\"t_dhw\":48,\"t_dhw_target\":50," ++
        "\"compressor_hz\":42,\"op_mode\":4,\"hp_on\":1,\"defrost\":null}}\n";
    const id: Identity = .{ .pid = 47, .start_ticks = 987 };
    var t: Trial = .{};
    var seq: u64 = 6;
    var steps: u64 = 7;
    var last: u64 = 11_500;
    // Five records a second apart: the fifth completes the four-second window.
    for (0..5) |i| {
        var text: [1024]u8 = undefined;
        const line = try std.fmt.bufPrint(&text, fmt, .{ seq, last + 100, steps, last });
        // Within the datagram the trial receives into.
        try std.testing.expect(line.len <= 1024);
        var parse_buf: [4096]u8 = undefined;
        var alloc = std.heap.FixedBufferAllocator.init(&parse_buf);
        const sample = try std.json.parseFromSliceLeaky(Sample, alloc.allocator(), line, .{ .ignore_unknown_fields = true });
        try std.testing.expectEqual(i == 4, t.observe(sample, id, 422, boot, 11_000, last + 200));
        seq += 1;
        steps += 1;
        last += 1000;
    }
}
