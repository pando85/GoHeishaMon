const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    // PTY tests drive a real tty through libc, which only the host kernel can
    // do faithfully: cross runs go through qemu-user, and qemu passes the ioctl
    // structs to the host driver without translating the target's termios
    // layout, so termios programming there proves nothing about the device.
    const pty_tests = b.option(bool, "pty-tests", "Run the pseudo-terminal tests") orelse
        (target.result.cpu.arch == b.graph.host.result.cpu.arch and
            target.result.os.tag == b.graph.host.result.os.tag);
    const cfg = b.addOptions();
    cfg.addOption(bool, "pty_tests", pty_tests);
    const test_cfg = cfg.createModule();

    // Core protocol library module
    const protocol_module = b.createModule(.{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = optimize,
        // The service layer (clock, termios, PTY) talks to the C library.
        .link_libc = true,
    });

    // Network layer that needs no C library: the transport interface, the
    // non-blocking socket, and the resolver. These are testable on their own,
    // without the two libraries below.
    const net_module = b.createModule(.{
        .root_source_file = b.path("net/root.zig"),
        .target = target,
        .optimize = optimize,
    });

    // Unit + differential tests
    const test_module = b.createModule(.{
        .root_source_file = b.path("tests/root.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    test_module.addImport("protocol", protocol_module);
    test_module.addImport("net", net_module);
    test_module.addImport("test_cfg", test_cfg);

    const unit_tests = b.addTest(.{
        .root_module = test_module,
    });

    // Tests written inline in src/. Zig collects test blocks only from a module's
    // root file, so src/self_test.zig exists to reference them all.
    const core_test_module = b.createModule(.{
        .root_source_file = b.path("src/self_test.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    const core_tests = b.addTest(.{
        .root_module = core_test_module,
    });

    // Run tests (native only — cross targets just compile)
    const run_unit_tests = b.addRunArtifact(unit_tests);
    run_unit_tests.setCwd(.{ .cwd_relative = ".." });
    // Skip foreign execution when cross-compiling
    run_unit_tests.skip_foreign_checks = true;

    const run_core_tests = b.addRunArtifact(core_tests);
    run_core_tests.setCwd(.{ .cwd_relative = ".." });
    run_core_tests.skip_foreign_checks = true;

    const test_step = b.step("test", "Run unit and differential tests");
    test_step.dependOn(&run_unit_tests.step);
    test_step.dependOn(&run_core_tests.step);
}
