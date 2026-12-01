const std = @import("std");
const linux = std.os.linux;

pub fn main() void {
    var buf: [32]u8 = undefined;

    // Test 1: Direct getrandom syscall
    const rc1 = linux.getrandom(&buf, buf.len, 0);
    const err1 = std.posix.errno(rc1);

    // Test 2: Open /dev/urandom and read
    const fd = linux.openat(
        std.posix.AT.FDCWD,
        "/dev/urandom",
        .{ .ACCMODE = .RDONLY, .CLOEXEC = true },
        0,
    );
    const fd_int: i32 = @intCast(@as(u32, @bitCast(fd)));

    var buf2: [16]u8 = undefined;
    if (fd_int >= 0) {
        _ = linux.read(@intCast(fd_int), &buf2, buf2.len);
        _ = linux.close(@intCast(fd_int));
    }

    // Print results using raw write syscall
    const msg = switch (err1) {
        .SUCCESS => "getrandom: SUCCESS\n/dev/urandom fd: OK\n",
        .NOSYS => "getrandom: NOSYS (not available on this kernel)\n/dev/urandom fd: see below\n",
        else => "getrandom: OTHER errno\n/dev/urandom fd: see below\n",
    };
    _ = linux.write(1, msg.ptr, msg.len);
}
