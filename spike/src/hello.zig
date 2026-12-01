const std = @import("std");
const linux = std.os.linux;

pub fn main() void {
    const msg = "Hello from Zig on MIPS32r2 BE soft-float!\n";
    _ = linux.write(1, msg.ptr, msg.len);

    const msg2 = "sizeof(usize) = 4 (expect 4 on 32-bit MIPS)\n";
    _ = linux.write(1, msg2.ptr, msg2.len);
}
