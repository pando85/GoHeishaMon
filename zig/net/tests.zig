/// Tests for the modules that need a C library. Registered by `zig build test`
/// only when both `-Dcoremqtt-src` and `-Dmbedtls-src` point at a source tree.

const std = @import("std");

comptime {
    _ = @import("mqtt_test.zig");
    _ = @import("tls_test.zig");
    _ = @import("tls_dates_test.zig");
    _ = @import("tls_handshake_test.zig");
    _ = @import("broker_test.zig");
}
