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
    const mbedtls_src = b.option(
        std.Build.LazyPath,
        "mbedtls-src",
        "Path to an Mbed TLS 3.6 source tree (needed for the TLS transport)",
    );
    const coremqtt_src = b.option(
        std.Build.LazyPath,
        "coremqtt-src",
        "Path to a coreMQTT 2.1 source tree (needed for the MQTT session)",
    );
    if ((mbedtls_src == null) != (coremqtt_src == null)) {
        std.debug.panic("the MQTT and TLS modules need both -Dmbedtls-src and -Dcoremqtt-src", .{});
    }
    if (mbedtls_src) |mb| {
        const secure_module = addSecureModules(
            b,
            target,
            optimize,
            net_module,
            protocol_module,
            mb,
            coremqtt_src.?,
            test_step,
            test_cfg,
        );

        // The daemon is the only thing that needs both the broker transport and
        // the MQTT session, so it is built after them and only when they exist.
        const daemon_module = b.createModule(.{
            .root_source_file = b.path("src/daemon.zig"),
            .target = target,
            .optimize = optimize,
            .link_libc = true,
        });
        daemon_module.addImport("protocol", protocol_module);
        daemon_module.addImport("net", net_module);
        daemon_module.addImport("secure", secure_module);

        const main_module = b.createModule(.{
            .strip = optimize != .Debug,
            .root_source_file = b.path("src/main.zig"),
            .target = target,
            .optimize = optimize,
            .link_libc = true,
        });
        main_module.addImport("protocol", protocol_module);
        main_module.addImport("net", net_module);
        main_module.addImport("secure", secure_module);
        main_module.addImport("daemon", daemon_module);
        // The collector's own version, reported by `--version` and in its first log line.
        // Release builds pass the release version (the same string the manager is built
        // with); a bare `zig build` is a development build and says so.
        const version = b.option([]const u8, "version", "collector version string") orelse "0.0.0-dev";
        const build_options = b.addOptions();
        build_options.addOption([]const u8, "version", version);
        main_module.addOptions("build_options", build_options);

        const daemon = b.addExecutable(.{
            .name = "goheishamon-zig",
            .root_module = main_module,
        });
        const install_daemon = b.addInstallArtifact(daemon, .{});
        b.getInstallStep().dependOn(&install_daemon.step);

        // `zig build daemon-size` prints the sizes the roadmap asks about, because
        // "does it fit in the overlay" is the only question the binary has to
        // answer that a source tree cannot.
        const size_step = b.step("daemon-size", "Report the daemon binary size, packed and not");
        const size_run = b.addSystemCommand(&.{
            "sh",
            "-c",
            "f=$(find .zig-cache -name goheishamon-zig -type f | head -1); " ++
                "ls -l \"$f\"; upx -q \"$f\" >/dev/null 2>&1; ls -l \"$f\"",
        });
        size_run.step.dependOn(&install_daemon.step);
        size_step.dependOn(&size_run.step);

        addDaemonTests(b, target, optimize, net_module, protocol_module, daemon_module, secure_module, test_step);
    }
}

/// Builds the `secure` module — the MQTT session, the TLS client and the broker
/// transport that ties them to the resolver — against the two C libraries, plus
/// the tests for all three.
///
/// One module, not one per file: `mqtt.zig` needs coreMQTT, `tls.zig` needs Mbed
/// TLS, and `broker.zig` needs both, so splitting them would only duplicate the
/// link flags without making anything testable that is not already.
fn addSecureModules(
    b: *std.Build,
    target: std.Build.ResolvedTarget,
    optimize: std.builtin.OptimizeMode,
    net_module: *std.Build.Module,
    protocol_module: *std.Build.Module,
    mbedtls_src: std.Build.LazyPath,
    coremqtt_src: std.Build.LazyPath,
    test_step: *std.Build.Step,
    test_cfg: *std.Build.Module,
) *std.Build.Module {
    // `-DNDEBUG` is not optional: both libraries leave `assert()` calls in the
    // hot paths, and an abort on a device meant to run for months unsupervised
    // is a worse failure than whatever the assertion guards.
    const c_flags = [_][]const u8{ "-Os", "-DNDEBUG", "-w" };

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
    // `-I`, not `-isystem`: zig puts `-isystem` after the system directories, and
    // a distro that ships its own coreMQTT or Mbed TLS headers would win the
    // lookup. (This host has an mbed TLS 4.x tree in /usr/include.)
    cm_mod.addIncludePath(coremqtt_src.path(b, "source/include"));
    cm_mod.addIncludePath(coremqtt_src.path(b, "source/interface"));
    cm_mod.addIncludePath(b.path("lib-config"));
    const coremqtt_lib = b.addLibrary(.{
        .name = "coremqtt",
        .linkage = .static,
        .root_module = cm_mod,
    });

    // --- Mbed TLS: the client transport --------------------------------------
    const mb_mod = b.createModule(.{
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    mb_mod.addCSourceFiles(.{
        .root = mbedtls_src,
        .files = mbedtlsSources(b, mbedtls_src),
        .flags = &c_flags,
    });
    mb_mod.addIncludePath(mbedtls_src.path(b, "include"));
    mb_mod.addIncludePath(b.path("lib-config"));
    // The name has to be one the library's own tree does not contain: a quoted
    // `#include "mbedtls_config.h"` from `build_info.h` is resolved relative to
    // `include/mbedtls/` first, which is exactly where the default config lives,
    // and the build would silently get TLS 1.3, PSA and platform entropy.
    mb_mod.addCMacro("MBEDTLS_CONFIG_FILE", "\"ghm_mbedtls_config.h\"");
    const mbedtls_lib = b.addLibrary(.{
        .name = "mbedtls",
        .linkage = .static,
        .root_module = mb_mod,
    });

    // --- the module itself ---------------------------------------------------
    const secure_module = b.createModule(.{
        .root_source_file = b.path("net/secure.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    secure_module.addImport("net", net_module);
    secure_module.addImport("protocol", protocol_module);
    secure_module.addIncludePath(coremqtt_src.path(b, "source/include"));
    secure_module.addIncludePath(coremqtt_src.path(b, "source/interface"));
    secure_module.addIncludePath(mbedtls_src.path(b, "include"));
    secure_module.addIncludePath(b.path("lib-config"));
    secure_module.addCMacro("MBEDTLS_CONFIG_FILE", "\"ghm_mbedtls_config.h\"");
    secure_module.linkLibrary(coremqtt_lib);
    secure_module.linkLibrary(mbedtls_lib);

    // --- tests ---------------------------------------------------------------
    const net_test_module = b.createModule(.{
        .root_source_file = b.path("net/tests.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    net_test_module.addImport("net", net_module);
    net_test_module.addImport("secure", secure_module);
    net_test_module.addImport("protocol", protocol_module);
    net_test_module.addImport("test_cfg", test_cfg);
    net_test_module.addIncludePath(coremqtt_src.path(b, "source/include"));
    net_test_module.addIncludePath(coremqtt_src.path(b, "source/interface"));
    net_test_module.addIncludePath(mbedtls_src.path(b, "include"));
    net_test_module.addIncludePath(b.path("lib-config"));
    net_test_module.addCMacro("MBEDTLS_CONFIG_FILE", "\"ghm_mbedtls_config.h\"");

    const net_tests = b.addTest(.{ .root_module = net_test_module });
    const run_net_tests = b.addRunArtifact(net_tests);
    run_net_tests.setCwd(.{ .cwd_relative = ".." });
    run_net_tests.skip_foreign_checks = true;
    test_step.dependOn(&run_net_tests.step);

    return secure_module;
}

/// Tests for the daemon, which lives in its own module because it is the only
/// thing that has to see the MQTT session and the protocol core at once.
fn addDaemonTests(
    b: *std.Build,
    target: std.Build.ResolvedTarget,
    optimize: std.builtin.OptimizeMode,
    net_module: *std.Build.Module,
    protocol_module: *std.Build.Module,
    daemon_module: *std.Build.Module,
    secure_module: *std.Build.Module,
    test_step: *std.Build.Step,
) void {
    const daemon_test_module = b.createModule(.{
        .root_source_file = b.path("src/daemon_test.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    daemon_test_module.addImport("protocol", protocol_module);
    daemon_test_module.addImport("net", net_module);
    daemon_test_module.addImport("daemon", daemon_module);
    daemon_test_module.addImport("secure", secure_module);

    const daemon_tests = b.addTest(.{ .root_module = daemon_test_module });
    const run_daemon_tests = b.addRunArtifact(daemon_tests);
    run_daemon_tests.setCwd(.{ .cwd_relative = ".." });
    run_daemon_tests.skip_foreign_checks = true;
    test_step.dependOn(&run_daemon_tests.step);
}

/// Every `.c` file in the Mbed TLS `library` directory. The list is read at
/// configure time so a point release that adds or renames a file does not break
/// the build; the archive keeps the binary the same size either way, because an
/// unreferenced member is never pulled into the link.
fn mbedtlsSources(b: *std.Build, src: std.Build.LazyPath) []const []const u8 {
    const io = b.graph.io;
    const root = src.getPath2(b, null);
    const lib_dir = std.Io.Dir.openDirAbsolute(
        io,
        b.pathJoin(&.{ root, "library" }),
        .{ .iterate = true },
    ) catch |err| std.debug.panic("cannot read {s}/library: {s}", .{ root, @errorName(err) });
    defer lib_dir.close(io);

    var list: std.ArrayList([]const u8) = .empty;
    var it = lib_dir.iterate();
    while (it.next(io) catch |err| std.debug.panic("reading {s}/library: {s}", .{
        root, @errorName(err),
    })) |entry| {
        if (entry.kind == .directory) continue;
        if (!std.mem.endsWith(u8, entry.name, ".c")) continue;
        list.append(b.allocator, b.fmt("library/{s}", .{entry.name})) catch @panic("OOM");
    }
    if (list.items.len == 0) std.debug.panic("no C sources under {s}/library", .{root});
    return list.items;
}
