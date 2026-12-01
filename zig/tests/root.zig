/// Root test file — imports all test modules.
/// Differential tests load testdata fixtures and verify exact parity with the
/// Go oracle; the service tests drive the state machines directly.

const std = @import("std");

comptime {
    _ = @import("checksum_test.zig");
    _ = @import("frame_test.zig");
    _ = @import("decoder_test.zig");
    _ = @import("topic_test.zig");
    _ = @import("command_test.zig");
    _ = @import("queue_test.zig");
    _ = @import("policy_test.zig");
    _ = @import("serial_test.zig");
    _ = @import("config_test.zig");
    _ = @import("loop_test.zig");
    _ = @import("discovery_test.zig");
    _ = @import("errno_test.zig");
    _ = @import("dns_test.zig");
    _ = @import("udp_test.zig");
    _ = @import("socket_test.zig");
}
