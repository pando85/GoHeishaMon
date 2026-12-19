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

/// SHA-256 of the crypto configuration this source tree compiles against, lowercase hex: the
/// same text sha256sum writes, and the same text scripts/build_mbedtls.sh records next to the
/// libraries it built.
fn configDigest(b: *std.Build, io: std.Io) []const u8 {
    const path = b.pathFromRoot("config/mbedtls_manager_config.h");
    const data = std.Io.Dir.cwd().readFileAlloc(io, path, b.allocator, .limited(1 << 20)) catch return "";
    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(data, &digest, .{});
    const digits = "0123456789abcdef";
    const hex = b.allocator.alloc(u8, 64) catch @panic("oom");
    for (digest, 0..) |byte, i| {
        hex[i * 2] = digits[byte >> 4];
        hex[i * 2 + 1] = digits[byte & 0x0f];
    }
    return hex;
}

/// True when dir holds the three static libraries and records this exact header as their source.
fn mbedtlsTreeMatches(b: *std.Build, io: std.Io, dir: []const u8, want: []const u8) bool {
    if (want.len != 64) return false;
    const record = std.fmt.allocPrint(b.allocator, "{s}/config.sha256", .{dir}) catch return false;
    const text = std.Io.Dir.cwd().readFileAlloc(io, record, b.allocator, .limited(256)) catch return false;
    if (!std.mem.eql(u8, std.mem.trim(u8, text, " \r\n"), want)) return false;
    for ([_][]const u8{ "mbedtls", "mbedx509", "mbedcrypto" }) |lib| {
        const ar = std.fmt.allocPrint(b.allocator, "{s}/library/lib{s}.a", .{ dir, lib }) catch
            return false;
        std.Io.Dir.cwd().access(io, ar, .{}) catch return false;
    }
    return true;
}

fn mbedtlsFor(base: []const u8, override: ?[]const u8, b: *std.Build, arch: std.Target.Cpu.Arch) MbedTLS {
    const io = b.graph.io;
    const mips = arch == .mips or arch == .mips64 or arch == .mipsel or arch == .mips64el;
    const name = if (mips) "mips-manager" else "native-manager";
    const which = if (mips) "mips" else "native";
    const want = configDigest(b, io);

    // The library is compiled from config/mbedtls_manager_config.h and Zig reads the same header
    // to lay out `mbedtls_ssl_context`. If the two disagree, every TLS call writes through the
    // wrong layout: no error, just a handshake that fails against software the manager does not
    // control. So the tree has to prove which header it came from.
    const build_dir = if (override) |o| o else blk: {
        const per_config = std.fmt.allocPrint(b.allocator, "{s}/build-{s}-{s}", .{ base, name, want }) catch
            @panic("oom");
        if (mbedtlsTreeMatches(b, io, per_config, want)) break :blk per_config;
        // A tree built before the records existed keeps its old name.
        const legacy = std.fmt.allocPrint(b.allocator, "{s}/build-{s}", .{ base, name }) catch
            @panic("oom");
        if (mbedtlsTreeMatches(b, io, legacy, want)) break :blk legacy;
        @panic(std.fmt.allocPrint(
            b.allocator,
            "Mbed TLS libraries under {s} were not built from this tree's config/mbedtls_manager_config.h ({s}). Rebuild them with: manager/scripts/build_mbedtls.sh {s}",
            .{ base, want[0..8], which },
        ) catch "Mbed TLS configuration does not match the prebuilt libraries");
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

fn trustModule(b: *std.Build, target: std.Build.ResolvedTarget, pin_file: []const u8) *std.Build.Module {
    // Same reason as webModule: @embedFile resolves relative to the importing file and
    // cannot reach above it, so the trust directory gets its own module root.
    return b.createModule(.{
        .root_source_file = b.path(pin_file),
        .target = target,
    });
}

fn ledModule(b: *std.Build, target: std.Build.ResolvedTarget) *std.Build.Module {
    // The bottom-LED policy lives with the button watcher that acts on it. The manager imports
    // the same file, so the console and the watcher read and write `LedMode` with one scanner.
    return b.createModule(.{
        .root_source_file = b.path("../buttons/src/led.zig"),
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
    pin_file: []const u8,
) *std.Build.Step.Compile {
    const exe = b.addExecutable(.{
        .name = name,
        .root_module = b.createModule(.{
            .strip = optimize != .Debug,
            .root_source_file = b.path(root),
            .target = target,
            .optimize = optimize,
            .link_libc = true,
        }),
    });
    // Ubuntu glibc's fortified open/openat macros (active when __OPTIMIZE__>0)
    // break translate-c: the __error__ attribute calls inside the macro bodies
    // are hard errors during C import. The manager does not rely on FORTIFY
    // (Zig's safety checks and the bounded sys.zig wrappers are the guard), so
    // disable it for every C import and C source in these modules.
    exe.root_module.addCMacro("_FORTIFY_SOURCE", "0");
    linkMbedtls(b, exe, mb);
    exe.root_module.addOptions("options", options);
    exe.root_module.addImport("web_assets", webModule(b, target));
    exe.root_module.addImport("release_trust", trustModule(b, target, pin_file));
    exe.root_module.addImport("led", ledModule(b, target));
    return exe;
}

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    const version = b.option([]const u8, "version", "manager version string") orelse "0.0.0-m2";
    // The release identity a manifest must name for this binary to install anything. Derived
    // from the build target so it cannot drift from what was compiled, and overridable so a
    // release build can pin the exact string the manifest carries.
    // Empty means "derive it from the compiled target" (src/app.zig). A release build pins it
    // so the manifest and the binary agree on a name even if the toolchain's triple changes.
    const target_id = b.option([]const u8, "target-id", "release target identity for manifests") orelse "";
    const options = b.addOptions();
    options.addOption([]const u8, "version", version);
    options.addOption([]const u8, "target_id", target_id);
    // Keep in sync with factory/factory.env (R05 single source of truth);
    // scripts/build-release-bundle.sh refuses a mismatch at release time.
    options.addOption([]const u8, "mbedtls_version", "3.6.8");

    const base = b.option([]const u8, "mbedtls-dir", "Mbed TLS source directory") orelse
        "/tmp/opencode/mbedtls-3.6.8";
    const override = b.option([]const u8, "mbedtls-build", "Mbed TLS build directory");

    const mb = mbedtlsFor(base, override, b, target.result.cpu.arch);

    const manager = buildExe(b, "goheishamon-manager", "src/main.zig", target, optimize, mb, options, "trust/pin.zig");
    manager.root_module.addCSourceFile(.{ .file = b.path("src/mqtt_material.c"), .flags = &.{} });
    b.installArtifact(manager);

    // Real TLS client used by the integration tests (no curl/openssl dependency).
    const probe = buildExe(b, "tls-probe", "src/tlsprobe.zig", target, optimize, mb, options, "trust/pin.zig");
    // The probe seeds its DRBG through src/entropy.zig, whose seed-file reader uses the
    // same descriptor checks as the manager.
    probe.root_module.addCSourceFile(.{ .file = b.path("src/mqtt_material.c"), .flags = &.{} });
    b.installArtifact(probe);

    // Explicit, non-shipped harness. It runs only in operator-created scratch directories.
    const txn_probe = buildExe(b, "update-transaction-fixture", "src/update_transaction_fixture.zig", target, optimize, mb, options, "tests/fixtures/rc2-pin.zig");
    txn_probe.root_module.addCSourceFile(.{ .file = b.path("src/mqtt_material.c"), .flags = &.{} });
    const txn_install = b.addInstallArtifact(txn_probe, .{});
    b.step("transaction-fixture", "Build the offline update transaction fixture (not installed by default)").dependOn(&txn_install.step);

    const update_probe = buildExe(b, "update-probe", "src/update_probe.zig", target, optimize, mb, options, "trust/pin.zig");
    update_probe.root_module.addCSourceFile(.{ .file = b.path("src/mqtt_material.c"), .flags = &.{} });
    const update_probe_install = b.addInstallArtifact(update_probe, .{});
    b.step("update-probe", "Build the offline root-reader diagnostic (not installed by default)").dependOn(&update_probe_install.step);

    // The served app.js, written out so CI can parse it (see src/served_assets.zig).
    const served = b.addExecutable(.{
        .name = "served-assets",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/served_assets.zig"),
            .target = b.graph.host,
            .link_libc = true,
        }),
    });
    served.root_module.addImport("web_assets", webModule(b, b.graph.host));
    const served_js = b.addRunArtifact(served).captureStdOut(.{});
    const served_install = b.addInstallFile(served_js, "web/app.js");
    b.step("served-assets", "Write app.js as served (compacted) to zig-out/web/app.js").dependOn(&served_install.step);

    // Native unit tests always run on the host with the native Mbed TLS tree.
    const native = mbedtlsFor(base, @as(?[]const u8, null), b, b.graph.host.result.cpu.arch);
    const test_exe = b.addTest(.{
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/tests.zig"),
            .target = b.graph.host,
            .optimize = optimize,
            .link_libc = true,
        }),
    });
    test_exe.root_module.addCMacro("_FORTIFY_SOURCE", "0");
    // The update transaction's path guards live in C (they are the ones that must survive a Zig
    // ABI change), and `update_trial.zig` and `update_transaction.zig` call them from their own test
    // blocks. Without this the test binary links against symbols the manager has.
    test_exe.root_module.addCSourceFile(.{ .file = b.path("src/mqtt_material.c"), .flags = &.{} });
    linkMbedtls(b, test_exe, native);
    test_exe.root_module.addOptions("options", options);
    test_exe.root_module.addImport("web_assets", webModule(b, b.graph.host));
    test_exe.root_module.addImport("release_trust", trustModule(b, b.graph.host, "trust/pin.zig"));
    test_exe.root_module.addImport("led", ledModule(b, b.graph.host));
    const run_test = b.addRunArtifact(test_exe);
    const test_step = b.step("test", "Run native unit tests");
    test_step.dependOn(&run_test.step);
}
