/// The service layer calls the kernel through `std.os.linux` rather than libc so
/// a blocked call cannot abort the process, and so the same code path runs on the
/// device's kernel 3.14. Those raw syscalls report failure in the *return value*;
/// they never touch libc's thread-local `errno`. `std.posix.errno` becomes
/// `std.c.errno` as soon as libc is linked, so it reads that untouched variable
/// and calls a failed syscall a success — the fd it hands back is then a negative
/// number used as if it were valid.
///
/// These tests pin the decoding rule every raw call site has to follow.
const std = @import("std");
const testing = std.testing;
const linux = std.os.linux;
const builtin = @import("builtin");

test "a raw failure is visible in the return value" {
    // -1 means "an error happened, ask errno": a libc convention. A raw syscall
    // reports it as -EINVAL, so the -1 case is what makes the wrong mapper look
    // plausible rather than obviously broken.

    const path = "/no/such/file/for-the-errno-test";
    const rc = linux.open(path, .{ .ACCMODE = .RDONLY }, 0);
    const signed: isize = @bitCast(rc);

    // Kernel ABI: -EPERM .. -ERANGE is an error, everything else is a result.
    try testing.expect(signed < 0);
    try testing.expect(signed > -4096);
    try testing.expectEqual(linux.E.NOENT, linux.errno(rc));
}

test "the libc errno mapper is not usable on a raw result" {
    // Without libc, `std.posix.errno` already *is* the raw mapper, so the trap
    // this test documents does not exist.
    if (!builtin.link_libc) return;

    const inval: isize = -@as(isize, @intFromEnum(linux.E.INVAL));
    const rc: usize = @bitCast(inval);
    try testing.expectEqual(linux.E.INVAL, linux.errno(rc));

    // Nothing in this test has failed a libc call, so libc's own errno is still
    // zero and `std.posix.errno` reports the raw -EINVAL above as SUCCESS. If a
    // future Zig makes that reader see the value, the expectation flips and this
    // file says why the distinction mattered.
    std.c._errno().* = 0;
    try testing.expectEqual(std.posix.E.SUCCESS, std.posix.errno(rc));
}

test "a success maps to SUCCESS and the value is the result" {
    var fds: [2]linux.fd_t = undefined;
    const rc = linux.socketpair(linux.AF.UNIX, linux.SOCK.STREAM, 0, &fds);
    try testing.expectEqual(linux.E.SUCCESS, linux.errno(rc));
    // A pipe fd is a small non-negative number, not a bit pattern to decode.
    try testing.expect(@as(isize, @bitCast(rc)) >= 0);
    _ = linux.close(fds[0]);
    _ = linux.close(fds[1]);
}

test "a read that would block is not mistaken for end of file" {
    var fds: [2]linux.fd_t = undefined;
    const rc = linux.socketpair(linux.AF.UNIX, linux.SOCK.STREAM | linux.SOCK.NONBLOCK, 0, &fds);
    try testing.expectEqual(linux.E.SUCCESS, linux.errno(rc));
    defer {
        _ = linux.close(fds[0]);
        _ = linux.close(fds[1]);
    }

    var buf: [8]u8 = undefined;
    const n = linux.read(fds[1], &buf, buf.len);
    try testing.expectEqual(linux.E.AGAIN, linux.errno(n));
}
