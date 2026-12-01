/// Helper for reading test fixture files.
/// Uses std.Io for file I/O compatible with Zig 0.16.0.

const std = @import("std");

/// Read entire file contents into allocator-provided buffer.
pub fn readFixture(allocator: std.mem.Allocator, path: []const u8) ![]const u8 {
    return std.Io.Dir.cwd().readFileAlloc(std.testing.io, path, allocator, .limited(10 * 1024 * 1024));
}
