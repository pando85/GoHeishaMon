// Entry point for the test blocks written inside the core modules.
//
// Zig collects `test` declarations only from the root source file of a test
// module, so `zig test src/root.zig` silently runs none of the inline tests.
// This file references every core module, which is what makes
// `zig build test` execute them.
//
// Nothing here belongs to the library: `build.zig` points only the `core_tests`
// step at this file.

comptime {
    // Protocol core (P1, P2).
    _ = @import("checksum.zig");
    _ = @import("frame.zig");
    _ = @import("decoders.zig");
    _ = @import("topics.zig");
    _ = @import("commands.zig");
    _ = @import("policy.zig");
    _ = @import("queue.zig");
    _ = @import("discovery.zig");
    // Service layer (P3).
    _ = @import("clock.zig");
    _ = @import("serial.zig");
    _ = @import("serial_posix.zig");
    _ = @import("config.zig");
    _ = @import("telemetry.zig");
    _ = @import("loop.zig");
    _ = @import("entropy.zig");
    _ = @import("progress.zig");
}
