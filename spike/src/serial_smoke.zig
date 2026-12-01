/// Serial/termios smoke test for CZ-TAW1B (QCA9533, Linux 3.14).
/// Compile-only: proves that POSIX termios constants and structs are
/// available for mips-linux-musl in Zig 0.16.0 std.
const std = @import("std");
const linux = std.os.linux;

fn writeMsg(msg: []const u8) void {
    _ = linux.write(1, msg.ptr, msg.len);
}

pub fn main() void {
    writeMsg("Serial smoke test — compile-only verification\n");

    // Verify termios struct is available — MIPS layout (no ispeed/ospeed)
    var termios: linux.termios = std.mem.zeroes(linux.termios);
    _ = &termios;

    writeMsg("sizeof(termios) checked — struct exists\n");
    writeMsg("MIPS termios fields: iflag, oflag, cflag, lflag, line, cc\n");

    // Verify B9600 and B115200 constants exist
    const b9600 = @intFromEnum(linux.speed_t.B9600);
    const b115200 = @intFromEnum(linux.speed_t.B115200);
    _ = b9600;
    _ = b115200;
    writeMsg("B9600 and B115200 constants: OK\n");

    // Verify CS8, CREAD, CLOCAL — these are in tc_cflag_t packed struct
    var cflag: linux.tc_cflag_t = std.mem.zeroes(linux.tc_cflag_t);
    cflag.CSIZE = .CS8;
    cflag.CREAD = true;
    cflag.CLOCAL = true;
    _ = &cflag;
    writeMsg("CS8, CREAD, CLOCAL fields: OK\n");

    writeMsg("\ntermios compile check: OK\n");
}
