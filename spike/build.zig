const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    // Hello world
    const hello = b.addExecutable(.{
        .name = "hello",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/hello.zig"),
            .target = target,
            .optimize = optimize,
        }),
    });
    b.installArtifact(hello);

    // Serial/termios smoke test
    const serial = b.addExecutable(.{
        .name = "serial_smoke",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/serial_smoke.zig"),
            .target = target,
            .optimize = optimize,
        }),
    });
    b.installArtifact(serial);
}
