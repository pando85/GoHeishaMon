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

    // Random/entropy syscall test
    const random_test = b.addExecutable(.{
        .name = "random_test",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/random_test.zig"),
            .target = target,
            .optimize = optimize,
        }),
    });
    b.installArtifact(random_test);

    // TLS demo (links Mbed TLS) — with custom entropy source
    const tls_demo = b.addExecutable(.{
        .name = "tls_demo",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/tls_demo.zig"),
            .target = target,
            .optimize = optimize,
            .link_libc = true,
        }),
    });
    tls_demo.root_module.addIncludePath(.{ .cwd_relative = "/tmp/opencode/mbedtls-3.6.2/include" });
    tls_demo.root_module.addCMacro("MBEDTLS_CONFIG_FILE", "\"/tmp/opencode/mbedtls-3.6.2/build-mips/mbedtls_minimal_config.h\"");
    tls_demo.root_module.addObjectFile(.{ .cwd_relative = "/tmp/opencode/mbedtls-3.6.2/build-mips-minimal/library/libmbedtls.a" });
    tls_demo.root_module.addObjectFile(.{ .cwd_relative = "/tmp/opencode/mbedtls-3.6.2/build-mips-minimal/library/libmbedx509.a" });
    tls_demo.root_module.addObjectFile(.{ .cwd_relative = "/tmp/opencode/mbedtls-3.6.2/build-mips-minimal/library/libmbedcrypto.a" });
    b.installArtifact(tls_demo);

    // TLS demo (no-source) — fail-closed demonstration
    const tls_demo_nosource = b.addExecutable(.{
        .name = "tls_demo_nosource",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/tls_demo_nosource.zig"),
            .target = target,
            .optimize = optimize,
            .link_libc = true,
        }),
    });
    tls_demo_nosource.root_module.addIncludePath(.{ .cwd_relative = "/tmp/opencode/mbedtls-3.6.2/include" });
    tls_demo_nosource.root_module.addCMacro("MBEDTLS_CONFIG_FILE", "\"/tmp/opencode/mbedtls-3.6.2/build-mips/mbedtls_minimal_config.h\"");
    tls_demo_nosource.root_module.addObjectFile(.{ .cwd_relative = "/tmp/opencode/mbedtls-3.6.2/build-mips-minimal/library/libmbedtls.a" });
    tls_demo_nosource.root_module.addObjectFile(.{ .cwd_relative = "/tmp/opencode/mbedtls-3.6.2/build-mips-minimal/library/libmbedx509.a" });
    tls_demo_nosource.root_module.addObjectFile(.{ .cwd_relative = "/tmp/opencode/mbedtls-3.6.2/build-mips-minimal/library/libmbedcrypto.a" });
    b.installArtifact(tls_demo_nosource);
}
