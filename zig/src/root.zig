/// GoHeishaMon protocol core library.
///
/// Pure functions and state machines for the Panasonic heat pump protocol.
/// No OS/network I/O — suitable for cross-compilation and testing.

pub const checksum = @import("checksum.zig");
pub const frame = @import("frame.zig");
pub const decoders = @import("decoders.zig");
pub const topics = @import("topics.zig");
pub const commands = @import("commands.zig");
pub const policy = @import("policy.zig");
pub const queue = @import("queue.zig");

// Service layer (P3)
pub const clock = @import("clock.zig");
pub const serial = @import("serial.zig");
pub const serial_posix = @import("serial_posix.zig");
pub const config = @import("config.zig");
pub const telemetry = @import("telemetry.zig");
pub const loop = @import("loop.zig");
pub const entropy = @import("entropy.zig");
pub const discovery = @import("discovery.zig");
pub const progress = @import("progress.zig");
