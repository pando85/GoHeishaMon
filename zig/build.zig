const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    // Core protocol library module
    const protocol_module = b.createModule(.{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = optimize,
    });

    // Unit + differential tests
    const test_module = b.createModule(.{
        .root_source_file = b.path("tests/root.zig"),
        .target = target,
        .optimize = optimize,
    });
    test_module.addImport("protocol", protocol_module);

    const unit_tests = b.addTest(.{
        .root_module = test_module,
    });

    // Run tests (native only — cross targets just compile)
    const run_unit_tests = b.addRunArtifact(unit_tests);
    run_unit_tests.setCwd(.{ .cwd_relative = ".." });
    // Skip foreign execution when cross-compiling
    run_unit_tests.skip_foreign_checks = true;

    const test_step = b.step("test", "Run unit and differential tests");
    test_step.dependOn(&run_unit_tests.step);
}
