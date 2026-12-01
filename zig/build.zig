const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    // PTY tests drive a real tty through libc, which only the host kernel can
    // do faithfully: cross runs go through qemu-user, and qemu passes the ioctl
    // structs to the host driver without translating the target's termios
    // layout, so termios programming there proves nothing about the device.
    const native_run = target.result.cpu.arch == b.graph.host.result.cpu.arch and
        target.result.os.tag == b.graph.host.result.os.tag;
    const pty_tests = b.option(bool, "pty-tests", "Run the pseudo-terminal tests") orelse native_run;
    const cfg = b.addOptions();
    cfg.addOption(bool, "pty_tests", pty_tests);
    // Cross runs go through qemu-user, which forwards the host kernel's socket
    // errors untranslated when they arrive in a buffer rather than as an errno —
    // `SO_ERROR` is one of them. Tests that assert a specific connection failure are
    // therefore host-only, while everything else still runs under the emulator.
    cfg.addOption(bool, "native_run", native_run);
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

    // MQTT and TLS come from two C libraries that are not in this tree: coreMQTT
    // for the packet codec, Mbed TLS for the transport. Without their paths the
    // service layer is not part of the build at all.
    const coremqtt_src = b.option(
        std.Build.LazyPath,
        "coremqtt-src",
        "Path to a coreMQTT 2.1 source tree (needed for the MQTT session)",
    );
    if (coremqtt_src) |cm| {
        addNetModules(b, target, optimize, cm, test_step);
    }
}

/// Builds the `mqtt` module against coreMQTT, and its tests.
///
/// The module's root is `net/mqtt.zig` itself: coreMQTT is only a packet codec,
/// so the MQTT session must build and run without a TLS stack in the link.
fn addNetModules(
    b: *std.Build,
    target: std.Build.ResolvedTarget,
    optimize: std.builtin.OptimizeMode,
    coremqtt_src: std.Build.LazyPath,
    test_step: *std.Build.Step,
) void {
    // `-DNDEBUG` is not optional: both libraries leave `assert()` calls in the
    // hot paths, and an abort on a device meant to run for months unsupervised
    // is a worse failure than whatever the assertion guards.
    const c_flags = [_][]const u8{ "-Os", "-DNDEBUG", "-w" };

    const net_module = b.createModule(.{
        .root_source_file = b.path("net/root.zig"),
        .target = target,
        .optimize = optimize,
    });

    // --- coreMQTT: the 3.1.1 packet codec ------------------------------------
    const cm_mod = b.createModule(.{
        .target = target,
        .optimize = optimize,
        // The C sources need the C library headers (`string.h`, `stdlib.h`).
        .link_libc = true,
    });
    cm_mod.addCSourceFiles(.{
        .root = coremqtt_src,
        .files = &.{
            "source/core_mqtt.c",
            "source/core_mqtt_serializer.c",
            "source/core_mqtt_state.c",
        },
        .flags = &c_flags,
    });
    cm_mod.addIncludePath(coremqtt_src.path(b, "source/include"));
    cm_mod.addIncludePath(coremqtt_src.path(b, "source/interface"));
    cm_mod.addIncludePath(b.path("lib-config"));
    const coremqtt_lib = b.addLibrary(.{
        .name = "coremqtt",
        .linkage = .static,
        .root_module = cm_mod,
    });

    const mqtt_module = b.createModule(.{
        .root_source_file = b.path("net/mqtt.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    mqtt_module.addImport("net", net_module);
    // `-I`, not `-isystem`: zig puts `-isystem` after the system directories, and
    // a distro that ships its own coreMQTT headers would win the lookup.
    mqtt_module.addIncludePath(coremqtt_src.path(b, "source/include"));
    mqtt_module.addIncludePath(coremqtt_src.path(b, "source/interface"));
    mqtt_module.addIncludePath(b.path("lib-config"));
    mqtt_module.linkLibrary(coremqtt_lib);

    // --- tests ---------------------------------------------------------------
    const net_test_module = b.createModule(.{
        .root_source_file = b.path("net/tests.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    net_test_module.addImport("net", net_module);
    net_test_module.addImport("mqtt", mqtt_module);
    net_test_module.addIncludePath(coremqtt_src.path(b, "source/include"));
    net_test_module.addIncludePath(coremqtt_src.path(b, "source/interface"));
    net_test_module.addIncludePath(b.path("lib-config"));

    const net_tests = b.addTest(.{ .root_module = net_test_module });
    const run_net_tests = b.addRunArtifact(net_tests);
    run_net_tests.setCwd(.{ .cwd_relative = ".." });
    run_net_tests.skip_foreign_checks = true;
    test_step.dependOn(&run_net_tests.step);
}
