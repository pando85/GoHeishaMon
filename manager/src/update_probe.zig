//! Offline diagnostic for the real root progress/procd readers. Never ships.
//! Runs only inside operator-created scratch directories. In a private user
//! namespace the mapped-root case uses UID 0 for the peer (host UID stays
//! unprivileged); outside it drops to the collector UID 422. The sender and
//! supervisor sources are injected here; this does not qualify procd itself.
const std = @import("std");
const progress = @import("update_progress.zig");
const supervisor = @import("update_supervisor.zig");
const sys = @import("sys.zig");

extern "c" fn exit(code: c_int) noreturn;
extern "c" fn fork() c_int;
extern "c" fn waitpid(pid: c_int, status: *c_int, flags: c_int) c_int;
extern "c" fn socket(domain: c_int, kind: c_int, proto: c_int) c_int;
extern "c" fn connect(fd: c_int, addr: *const std.os.linux.sockaddr.un, len: std.os.linux.socklen_t) c_int;
extern "c" fn send(fd: c_int, data: [*]const u8, len: usize, flags: c_int) isize;
extern "c" fn setgroups(n: usize, list: [*]const u32) c_int;
extern "c" fn setresuid(real: u32, effective: u32, saved: u32) c_int;
extern "c" fn setresgid(real: u32, effective: u32, saved: u32) c_int;
extern "c" fn ghm_same_regular_file(a: c_int, b: c_int) c_int;

// Globals survive fork as private copies; the parent never mutates them
// after the fork, so the child's slices stay valid.
var parent_buf: [192:0]u8 = undefined;
var pid_buf: [192:0]u8 = undefined;
var socket_parent: [:0]const u8 = "";
var probe_pid_path: [:0]const u8 = "";
var pid_bytes: [32]u8 = undefined;
var mutate_probe = false;
var mutation_done = false;
var probe_check_exe = true;

fn injectedSupervisor() ?u32 {
    const text = sys.readSmallFile(probe_pid_path, &pid_bytes) catch return null;
    return std.fmt.parseInt(u32, std.mem.trim(u8, text, "\n"), 10) catch null;
}

fn mutateProbe() bool {
    if (!mutate_probe or mutation_done) return true;
    mutation_done = true;
    return std.c.unlinkat(std.posix.AT.FDCWD, probe_pid_path.ptr, 0) == 0;
}

const ProbeState = struct {
    sender: c_int,
    path: []const u8,
    expected: u32,
    sequence: u64 = 0,
    bytes: [1024]u8 = undefined,

    fn next(context: *anyopaque) ?progress.ProbeSource {
        const self: *ProbeState = @ptrCast(@alignCast(context));
        const sender_uid = sys.uidSelf();
        var addr: std.os.linux.sockaddr.un = .{ .path = [_]u8{0} ** 108 };
        if (self.path.len > addr.path.len) return null;
        @memcpy(addr.path[0..self.path.len], self.path);
        var connected = false;
        for (0..40) |_| {
            if (connect(self.sender, &addr, @sizeOf(@TypeOf(addr))) == 0) {
                connected = true;
                break;
            }
            sys.sleepMs(50);
        }
        if (!connected) {
            sys.logMsg("sender", "connect-failed");
            return null;
        }
        var stat_buf: [1024]u8 = undefined;
        // Read by explicit PID (not /proc/self): qemu-user remaps /proc/self/*
        // but not /proc/<pid>/*, so this matches the receiver's stat source.
        var stat_path: [40]u8 = undefined;
        const stat_path_s = std.fmt.bufPrint(&stat_path, "/proc/{d}/stat", .{self.expected}) catch return null;
        const stat_fd = sys.openRead(stat_path_s) catch {
            sys.logNum("sender", "stat-open-errno", sys.errnoNow());
            return null;
        };
        const stat_n = sys.readBounded(stat_fd, &stat_buf) catch {
            sys.logNum("sender", "stat-read-errno", sys.errnoNow());
            sys.closeFd(stat_fd);
            return null;
        };
        sys.closeFd(stat_fd);
        const stat = stat_buf[0..stat_n];
        const ticks = progress.startTicks(stat, self.expected) orelse {
            sys.logMsg("sender", "ticks-invalid");
            return null;
        };
        var boot: [64]u8 = undefined;
        const boot_id = std.mem.trimEnd(u8, sys.readSmallFile("/proc/sys/kernel/random/boot_id", &boot) catch {
            sys.logMsg("sender", "boot-read-failed");
            return null;
        }, "\n");
        const now = sys.monotonicMs();
        self.sequence += 1;
        const text = std.fmt.bufPrint(&self.bytes, "{{\"v\":1,\"seq\":{d},\"pid\":{d},\"uid\":{d},\"boot_id\":\"{s}\",\"start_ticks\":{d},\"mono_ms\":{d},\"steps\":{d},\"last_step_ms\":{d}}}\n", .{ self.sequence, self.expected, sender_uid, boot_id, ticks, now, self.sequence + 1, now }) catch {
            sys.logMsg("sender", "render-failed");
            return null;
        };
        const sent = send(self.sender, text.ptr, text.len, 0);
        if (sent != @as(isize, @intCast(text.len))) {
            sys.logNum("sender", "send-rc", sent);
            sys.logNum("sender", "send-errno", sys.errnoNow());
            return null;
        }
        return .{ .pid = self.expected, .uid = sender_uid, .bytes = text };
    }
};

fn childMain(sender: c_int, live: sys.Fd) noreturn {
    const peer_uid: u32 = if (sys.uidSelf() == 0) 0 else 422;
    const peer_gid = peer_uid;
    const peer_groups = [_]u32{peer_gid};
    // setgroups may fail in a single-mapping user namespace; that is fine as
    // long as the effective GID matches. UID/GID must hold exactly.
    _ = setgroups(1, &peer_groups);
    if (setresgid(peer_gid, peer_gid, peer_gid) != 0 or setresuid(peer_uid, peer_uid, peer_uid) != 0) exit(3);
    var path_buf: [256]u8 = undefined;
    const socket_path = std.fmt.bufPrint(&path_buf, "{s}/progress.sock", .{socket_parent}) catch exit(3);
    var state: ProbeState = .{ .sender = sender, .path = socket_path, .expected = @intCast(std.os.linux.getpid()) };
    // The parent publishes the injected supervisor PID right after fork. Wait
    // for it (bounded) rather than guessing a fixed delay, which races under load.
    var waited: u32 = 0;
    while (injectedSupervisor() == null and waited < 100) : (waited += 1) sys.sleepMs(20);
    const ok = progress.probeAt(&state, socket_parent, live, ProbeState.next, injectedSupervisor, mutateProbe, peer_uid, peer_gid, probe_check_exe);
    exit(if (ok) 0 else 1);
}

pub export fn main(argc: c_int, argv: [*][*:0]const u8) c_int {
    // samefile A B: prove the fstat64 dev/inode comparison ABI directly, without
    // /proc/exe (which qemu-user remaps). Exit 0 iff both are the same regular
    // file. This is the exact primitive production probation uses for exe identity.
    if (argc >= 2 and std.mem.eql(u8, std.mem.span(argv[1]), "samefile")) {
        if (argc != 4) return 2;
        const a = sys.openRead(std.mem.span(argv[2])) catch return 1;
        defer sys.closeFd(a);
        const b = sys.openRead(std.mem.span(argv[3])) catch return 1;
        defer sys.closeFd(b);
        return if (ghm_same_regular_file(a, b) == 1) 0 else 1;
    }
    if (argc != 3) return 2;
    const dir = std.mem.span(argv[1]);
    if (!std.mem.startsWith(u8, dir, "/tmp/opencode/ghm-probe-")) return 2;
    socket_parent = std.fmt.bufPrintZ(&parent_buf, "{s}/ota", .{dir}) catch return 2;
    probe_pid_path = std.fmt.bufPrintZ(&pid_buf, "{s}/probe-pid", .{socket_parent}) catch return 2;
    const op = std.mem.span(argv[2]);
    if (std.mem.eql(u8, op, "pid")) {
        sys.logNum("probe", "pid", supervisor.supervisedPid() orelse return 1);
        return 0;
    }
    // The sender child is a fork of this process, so its /proc/PID/exe is this
    // process's executable. Reference the parent's exe by explicit PID (not
    // /proc/self/exe, which qemu-user remaps to the guest image while leaving
    // /proc/<pid>/exe as the host interpreter). Native: the probe binary;
    // qemu-user: the interpreter on both sides. Same inode either way.
    var exe_path: [40]u8 = undefined;
    const exe_ref = std.fmt.bufPrint(&exe_path, "/proc/{d}/exe", .{@as(u32, @intCast(std.os.linux.getpid()))}) catch return 1;
    const live = sys.openRead(exe_ref) catch return 1;
    defer sys.closeFd(live);
    if (std.mem.eql(u8, op, "health")) return if (progress.probation(live, supervisor.supervisedPid, 422, 422)) 0 else 1;
    const positive = std.mem.eql(u8, op, "socket-probe") or std.mem.eql(u8, op, "socket-creds-probe");
    const negative = std.mem.eql(u8, op, "socket-missing-supervisor") or std.mem.eql(u8, op, "socket-creds-missing-supervisor");
    if (!positive and !negative) return 2;
    // qemu-user remaps /proc/<own-pid>/exe inconsistently across fork, so the
    // exe-inode equality is only meaningful natively. The "-creds-" variants
    // exercise kernel credentials + boot/start-ticks + advancing progress on
    // MIPS without the exe comparison (the fstat64 ABI is separately proven by
    // the root-transaction suite). Production probation always checks exe.
    probe_check_exe = !(std.mem.eql(u8, op, "socket-creds-probe") or std.mem.eql(u8, op, "socket-creds-missing-supervisor"));
    mutate_probe = negative;
    const sender = socket(std.os.linux.AF.UNIX, std.os.linux.SOCK.DGRAM, 0);
    if (sender < 0) return 1;
    const child = fork();
    if (child < 0) {
        sys.closeFd(sender);
        return 1;
    }
    if (child == 0) childMain(sender, live);
    sys.closeFd(sender);
    var pid_text: [40]u8 = undefined;
    const parent_text = std.fmt.bufPrint(&pid_text, "{d}\n", .{child}) catch return 1;
    sys.writePrivateFile(probe_pid_path, parent_text) catch return 1;
    var status: c_int = undefined;
    while (waitpid(child, &status, 0) != child) {
        if (sys.errnoNow() != 4) return 1; // EINTR
    }
    _ = std.c.unlinkat(std.posix.AT.FDCWD, probe_pid_path.ptr, 0);
    const success = sys.exitOk(@intCast(status));
    return if (positive == success) 0 else 1;
}
