//! Build for the GoHeishaMon embedded manager (M2).
//!
//! Native build (host) is used for unit and integration tests.
//! Cross build (device):
//!   zig build -Dtarget=mips-linux-musleabi -Dcpu=mips32r2 -Doptimize=ReleaseSmall
//!
//! Mbed TLS must be built first with manager/scripts/build_mbedtls.sh. Both the
//! native and the MIPS trees are configured from this repository's config header,
//! so the tests exercise the same crypto configuration as the device binary.

const std = @import("std");

const MbedTLS = struct {
    include_dir: []const u8,
    build_dir: []const u8,
};

fn mbedtlsFor(base: []const u8, override: ?[]const u8, b: *std.Build, arch: std.Target.Cpu.Arch) MbedTLS {
    const build_dir = if (override) |o| o else blk: {
        const mips = arch == .mips or arch == .mips64 or arch == .mipsel or arch == .mips64el;
        break :blk std.fmt.allocPrint(b.allocator, "{s}/{s}", .{
            base,
            if (mips) "build-mips-manager" else "build-native-manager",
        }) catch @panic("out of memory");
    };
    return .{
        .include_dir = std.fmt.allocPrint(b.allocator, "{s}/include", .{base}) catch @panic("oom"),
        .build_dir = build_dir,
    };
}

fn linkMbedtls(b: *std.Build, exe: *std.Build.Step.Compile, mb: MbedTLS) void {
    const mod = exe.root_module;
    // addIncludePath (-I), not -isystem: this host has a distro /usr/include/mbedtls
    // and the manager must build against the pinned 3.6.2 headers only. -I is
    // searched before the system directories, so the two trees cannot mix.
    mod.addIncludePath(.{ .cwd_relative = mb.include_dir });
    mod.addIncludePath(b.path("config"));
    mod.addCMacro("MBEDTLS_CONFIG_FILE", "\"mbedtls_manager_config.h\"");
    const libs = [_][]const u8{ "mbedtls", "mbedx509", "mbedcrypto" };
    for (libs) |name| {
        mod.addObjectFile(.{ .cwd_relative = std.fmt.allocPrint(
            b.allocator,
            "{s}/library/lib{s}.a",
            .{ mb.build_dir, name },
        ) catch @panic("oom") });
    }
}

fn webModule(b: *std.Build, target: std.Build.ResolvedTarget) *std.Build.Module {
    // Assets must be embedded from a module rooted in manager/web (Zig 0.16
    // resolves @embedFile relative to the importing file and rejects "../").
    return b.createModule(.{
        .root_source_file = b.path("web/assets.zig"),
        .target = target,
    });
}

fn buildExe(
    b: *std.Build,
    name: []const u8,
    root: []const u8,
    target: std.Build.ResolvedTarget,
    optimize: std.builtin.OptimizeMode,
    mb: MbedTLS,
    options: *std.Build.Step.Options,
) *std.Build.Step.Compile {
    const exe = b.addExecutable(.{
        .name = name,
        .root_module = b.createModule(.{
            .root_source_file = b.path(root),
            .target = target,
            .optimize = optimize,
            .link_libc = true,
        }),
    });
    linkMbedtls(b, exe, mb);
    exe.root_module.addOptions("options", options);
    exe.root_module.addImport("web_assets", webModule(b, target));
    return exe;
}

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    const version = b.option([]const u8, "version", "manager version string") orelse "0.0.0-m2";
    const options = b.addOptions();
    options.addOption([]const u8, "version", version);
    options.addOption([]const u8, "mbedtls_version", "3.6.2");

    const base = b.option([]const u8, "mbedtls-dir", "Mbed TLS source directory") orelse
        "/tmp/opencode/mbedtls-3.6.2";
    const override = b.option([]const u8, "mbedtls-build", "Mbed TLS build directory");

    const mb = mbedtlsFor(base, override, b, target.result.cpu.arch);

    const manager = buildExe(b, "goheishamon-manager", "src/main.zig", target, optimize, mb, options);
    b.installArtifact(manager);

    // Real TLS client used by the integration tests (no curl/openssl dependency).
    const probe = buildExe(b, "tls-probe", "src/tlsprobe.zig", target, optimize, mb, options);
    b.installArtifact(probe);

    // Native unit tests always run on the host with the native Mbed TLS tree.
    const native = mbedtlsFor(base, @as(?[]const u8, null), b, b.graph.host.result.cpu.arch);
    const test_exe = b.addTest(.{
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/tests.zig"),
            .target = b.graph.host,
            .link_libc = true,
        }),
    });
    linkMbedtls(b, test_exe, native);
    test_exe.root_module.addOptions("options", options);
    test_exe.root_module.addImport("web_assets", webModule(b, b.graph.host));
    const run_test = b.addRunArtifact(test_exe);
    const test_step = b.step("test", "Run native unit tests");
    test_step.dependOn(&run_test.step);
}
