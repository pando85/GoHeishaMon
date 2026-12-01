/// Root test file — imports all differential test modules.
/// Tests load testdata fixtures and verify exact parity with the Go oracle.

const std = @import("std");

// Import test modules (each contains its own test declarations)
comptime {
    _ = @import("checksum_test.zig");
    _ = @import("frame_test.zig");
    _ = @import("decoder_test.zig");
    _ = @import("topic_test.zig");
    _ = @import("command_test.zig");
    _ = @import("queue_test.zig");
    _ = @import("policy_test.zig");
}
