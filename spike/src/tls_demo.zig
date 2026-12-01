const std = @import("std");
const linux = std.os.linux;

// C imports for Mbed TLS
const c = @cImport({
    @cInclude("mbedtls/ssl.h");
    @cInclude("mbedtls/entropy.h");
    @cInclude("mbedtls/ctr_drbg.h");
    @cInclude("mbedtls/net_sockets.h");
    @cInclude("mbedtls/x509_crt.h");
    @cInclude("mbedtls/error.h");
});

// Custom entropy callback that reads from /dev/urandom (for Linux 3.14 compatibility)
export fn custom_entropy_func(data: ?*anyopaque, output: [*c]u8, len: usize, olen: [*c]usize) c_int {
    _ = data;
    const fd = linux.openat(
        std.posix.AT.FDCWD,
        "/dev/urandom",
        .{ .ACCMODE = .RDONLY, .CLOEXEC = true },
        0,
    );
    const fd_int: i32 = @intCast(@as(u32, @bitCast(fd)));
    if (fd_int < 0) return -1;
    
    const ret = linux.read(@intCast(fd_int), output, len);
    _ = linux.close(@intCast(fd_int));
    
    if (ret < 0) return -1;
    olen.* = @intCast(ret);
    return 0;
}

pub fn main() !void {
    const stdout_fd: i32 = 1;
    
    // Print startup message
    const msg = "TLS demo — Mbed TLS linked\n";
    _ = linux.write(stdout_fd, msg.ptr, msg.len);
    
    // Initialize Mbed TLS entropy and DRBG
    var entropy: c.mbedtls_entropy_context = undefined;
    var ctr_drbg: c.mbedtls_ctr_drbg_context = undefined;
    var ssl: c.mbedtls_ssl_context = undefined;
    var conf: c.mbedtls_ssl_config = undefined;
    
    c.mbedtls_entropy_init(&entropy);
    c.mbedtls_ctr_drbg_init(&ctr_drbg);
    
    // Register custom entropy source (urandom reader for Linux 3.14)
    const ret_add = c.mbedtls_entropy_add_source(&entropy, custom_entropy_func, null, 32, c.MBEDTLS_ENTROPY_SOURCE_STRONG);
    if (ret_add != 0) {
        const err_msg = "ERROR: entropy_add_source failed\n";
        _ = linux.write(stdout_fd, err_msg.ptr, err_msg.len);
        return;
    }
    
    const pers = "tls_demo";
    const ret = c.mbedtls_ctr_drbg_seed(&ctr_drbg, c.mbedtls_entropy_func, &entropy, pers.ptr, pers.len);
    if (ret != 0) {
        const err_msg = "ERROR: ctr_drbg_seed failed\n";
        _ = linux.write(stdout_fd, err_msg.ptr, err_msg.len);
        return;
    }
    
    const msg2 = "Entropy + DRBG initialized OK\n";
    _ = linux.write(stdout_fd, msg2.ptr, msg2.len);
    
    // Initialize SSL config
    c.mbedtls_ssl_config_init(&conf);
    c.mbedtls_ssl_init(&ssl);
    
    const ret2 = c.mbedtls_ssl_config_defaults(&conf, c.MBEDTLS_SSL_IS_CLIENT, c.MBEDTLS_SSL_TRANSPORT_STREAM, c.MBEDTLS_SSL_PRESET_DEFAULT);
    if (ret2 != 0) {
        const err_msg = "ERROR: ssl_config_defaults failed\n";
        _ = linux.write(stdout_fd, err_msg.ptr, err_msg.len);
        return;
    }
    
    c.mbedtls_ssl_conf_rng(&conf, c.mbedtls_ctr_drbg_random, &ctr_drbg);
    
    const msg3 = "SSL config initialized OK\nTLS demo complete\n";
    _ = linux.write(stdout_fd, msg3.ptr, msg3.len);
    
    // Cleanup
    c.mbedtls_ssl_free(&ssl);
    c.mbedtls_ssl_config_free(&conf);
    c.mbedtls_ctr_drbg_free(&ctr_drbg);
    c.mbedtls_entropy_free(&entropy);
}
