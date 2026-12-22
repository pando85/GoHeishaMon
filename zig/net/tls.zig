/// TLS 1.2 client over a non-blocking `socket.Tcp`, using Mbed TLS 3.6.
///
/// Responsibility boundary:
/// - DNS resolution and TCP connect are `socket.Tcp`'s job; this module only
///   wraps an already-connected (or connecting) socket.
/// - The TLS handshake, record layer, and certificate verification live here.
/// - MQTT framing is `net/mqtt.zig`; it sees a `transport.Transport` and does
///   not know whether the bytes go through TLS or plain TCP.
///
/// Why verification is fail-closed:
/// Go's `MakeMQTTConn` logs a TLS error and falls back to system roots (or no
/// TLS at all) when the configured CA file is unreadable. On the CZ-TAW1B there
/// are no system roots and no fallback: an unreadable CA, an unparseable client
/// cert, or a key that does not match the cert is a hard error from `load`, and
/// the daemon refuses to start the transport. This is deliberate; see the
/// compatibility exception report.
///
/// Entropy:
/// The CZ-TAW1B has no `getrandom(2)` (kernel 3.14), no hardware RNG, and no
/// RTC. Mbed TLS is built with `MBEDTLS_NO_PLATFORM_ENTROPY` and
/// `MBEDTLS_NO_DEFAULT_ENTROPY_SOURCES`; the CTR_DRBG is seeded exclusively
/// from `protocol.entropy.Gate`, which is itself seeded from `/dev/urandom`
/// plus an optional persisted seed file. If the gate is closed, the RNG
/// callback returns an error and the handshake fails with
/// `Reason.tls_entropy_closed`; there is no fallback to weak randomness.
///
/// Non-blocking contract:
/// The daemon's loop has one owner (`src/loop.zig`); nothing here may block.
/// `mbedtls_ssl_set_bio` is given send/recv callbacks that wrap `socket.Tcp`
/// and map `WouldBlock` to `MBEDTLS_ERR_SSL_WANT_READ`/`WANT_WRITE`. The
/// handshake is driven by `service(now_ms)`, which calls
/// `mbedtls_ssl_handshake` and returns immediately on `WANT_*`. The handshake
/// deadline is enforced by wall-clock comparison, not by Mbed TLS's own timeout
/// (which would require a blocking recv_timeout callback).
const std = @import("std");
const net = @import("net");
const tr = net.transport;
const socket = net.socket;
const protocol = @import("protocol");
const entropy = protocol.entropy;

const State = tr.State;
const Error = tr.Error;
const Reason = tr.Reason;

const c = @cImport({
    @cInclude("mbedtls/ssl.h");
    @cInclude("mbedtls/ctr_drbg.h");
    @cInclude("mbedtls/x509_crt.h");
    @cInclude("mbedtls/x509.h");
    @cInclude("mbedtls/pk.h");
    @cInclude("mbedtls/net_sockets.h");
});

// ---------------------------------------------------------------------------
// Configuration tripwire
// ---------------------------------------------------------------------------
//
// The Mbed TLS library ships with a default `include/mbedtls/mbedtls_config.h`
// that enables TLS 1.3, PSA Crypto, platform entropy (getrandom/urandom),
// net_sockets, threading, and session tickets — exactly the features this
// minimal build forbids. `-DMBEDTLS_CONFIG_FILE` therefore names our file
// `ghm_mbedtls_config.h`, and not `mbedtls_config.h`: a quoted include from
// `build_info.h` is resolved relative to `include/mbedtls/` first, which is
// exactly where the library's own default of that name lives, so the intended
// config would be silently ignored and TLS 1.3, PSA and platform entropy would
// be compiled in.
//
// These comptime checks turn that silent misconfiguration into a compile error
// with an actionable message. They probe macros that translate-c emits as
// `pub const` integers; if the wrong config is in use, the build fails here
// rather than shipping a daemon that violates the security mandate.
comptime {
    // Certificate dates must be checked, and this check comes first on purpose: when the
    // config file is not the one we think it is, translate-c produces a degraded c import
    // and every check below fires as well. The one an operator needs to read first is this.
    // It is a floor, not a ceiling: without MBEDTLS_HAVE_TIME_DATE the expired and
    // not-yet-valid comparisons are compiled out of `x509_crt_verify_chain` entirely, so an
    // expired chain verifies cleanly and the client looks healthy. `tls_dates_test.zig` is
    // the runtime proof; this is the build-time one, because the failure mode is silent.
    if (!@hasDecl(c, "MBEDTLS_HAVE_TIME_DATE")) {
        @compileError(
            "MBEDTLS_HAVE_TIME_DATE is not defined; Mbed TLS would accept expired and " ++
                "not-yet-valid certificates. See lib-config/ghm_mbedtls_config.h.",
        );
    }
    // TLS 1.3 must be off: the protocol floor and ceiling are both 1.2.
    if (@hasDecl(c, "MBEDTLS_SSL_PROTO_TLS1_3")) {
        @compileError(
            "MBEDTLS_SSL_PROTO_TLS1_3 is enabled; the minimal config must disable it. " ++
                "Check that -DMBEDTLS_CONFIG_FILE names lib-config/ghm_mbedtls_config.h, " ++
                "and that no file of that name sits in the Mbed TLS include directory.",
        );
    }
    // Platform entropy must be off: entropy comes only from protocol.entropy.Gate.
    if (!@hasDecl(c, "MBEDTLS_NO_PLATFORM_ENTROPY")) {
        @compileError(
            "MBEDTLS_NO_PLATFORM_ENTROPY is not defined; the minimal config must set it. " ++
                "Without it, Mbed TLS calls getrandom/urandom, bypassing the entropy gate.",
        );
    }
    // PSA Crypto must be off: the minimal config uses classic crypto only.
    if (@hasDecl(c, "MBEDTLS_PSA_CRYPTO_C")) {
        @compileError(
            "MBEDTLS_PSA_CRYPTO_C is enabled; the minimal config must disable it.",
        );
    }
    // net_sockets must be off: the daemon uses socket.Tcp, not Mbed TLS's own I/O.
    if (@hasDecl(c, "MBEDTLS_NET_C")) {
        @compileError(
            "MBEDTLS_NET_C is enabled; the minimal config must disable it.",
        );
    }
    // Session tickets must be off: no resumption, no tickets.
    if (@hasDecl(c, "MBEDTLS_SSL_SESSION_TICKETS")) {
        @compileError(
            "MBEDTLS_SSL_SESSION_TICKETS is enabled; the minimal config must disable it.",
        );
    }
}

// ---------------------------------------------------------------------------
// Credential loading
// ---------------------------------------------------------------------------

/// Maximum size of a PEM file (CA, client cert, or client key). The CZ-TAW1B
/// overlay is 512 KiB; a 16 KiB limit is generous for a single CA bundle and a
/// client cert/key pair, and keeps the read buffer stack-allocatable.
pub const MAX_PEM_SIZE: usize = 16 * 1024;

pub const LoadError = error{
    /// The CA file could not be opened or was empty.
    CaUnreadable,
    /// The CA file exceeded `MAX_PEM_SIZE`.
    CaTooLarge,
    /// The CA file contained no parseable certificates.
    CaInvalid,
    /// The client certificate file could not be opened or was empty.
    CertUnreadable,
    /// The client certificate file exceeded `MAX_PEM_SIZE`.
    CertTooLarge,
    /// The client certificate could not be parsed.
    CertInvalid,
    /// The client key file could not be opened or was empty.
    KeyUnreadable,
    /// The client key file exceeded `MAX_PEM_SIZE`.
    KeyTooLarge,
    /// The client key could not be parsed.
    KeyInvalid,
    /// The client key does not match the client certificate.
    KeyMismatch,
    /// A cert was provided without a key, or vice versa.
    IncompleteClientIdentity,
};

/// File reader for credential loading; injected so tests need no real
/// filesystem. Same shape as `entropy.Reader`: path → bytes into a
/// caller-provided buffer, bounded by the buffer length.
pub const FileReader = struct {
    ptr: *anyopaque,
    read: *const fn (ptr: *anyopaque, path: []const u8, buf: []u8) FileReadError!usize,
};

pub const FileReadError = error{
    NotFound,
    TooLarge,
    Unreadable,
};

/// RNG callback type for `mbedtls_pk_parse_key` (used during credential
/// loading for RSA blinding). Same C signature as Mbed TLS's f_rng: an
/// optional context pointer, an optional C pointer to bytes, and a length.
pub const RngFn = *const fn (ctx: ?*anyopaque, buf: [*c]u8, len: usize) callconv(.c) c_int;

/// Parsed credentials, loaded once at startup. Holds the Mbed TLS structures
/// directly (no heap); the caller owns the lifetime.
pub const Credentials = struct {
    ca: c.mbedtls_x509_crt,
    /// Present when a client identity was configured (mutual TLS).
    client_cert: c.mbedtls_x509_crt,
    client_key: c.mbedtls_pk_context,
    has_client_identity: bool = false,

    pub const LoadOptions = struct {
        ca_path: []const u8,
        cert_path: ?[]const u8 = null,
        key_path: ?[]const u8 = null,
        /// RNG for `mbedtls_pk_parse_key` and `mbedtls_pk_check_pair`.
        rng: RngFn,
        rng_ptr: ?*anyopaque,
    };

    /// Loads and parses a CA bundle, and optionally a client cert+key pair.
    /// Fail-closed: any unreadable, empty, or unparseable input is an error.
    /// A cert without a matching key (or vice versa) is also an error. This
    /// differs from Go's `MakeMQTTConn` which logs and continues; on the CZ-
    /// TAW1B there are no system roots to fall back to.
    pub fn load(reader: FileReader, opts: LoadOptions) LoadError!Credentials {
        var creds = Credentials{
            .ca = undefined,
            .client_cert = undefined,
            .client_key = undefined,
            .has_client_identity = false,
        };
        c.mbedtls_x509_crt_init(&creds.ca);
        c.mbedtls_x509_crt_init(&creds.client_cert);
        c.mbedtls_pk_init(&creds.client_key);

        // Load CA.
        var ca_buf: [MAX_PEM_SIZE + 1]u8 = undefined;
        const ca_n = readFull(reader, opts.ca_path, &ca_buf) catch |err| {
            return switch (err) {
                FileReadError.NotFound => LoadError.CaUnreadable,
                FileReadError.TooLarge => LoadError.CaTooLarge,
                FileReadError.Unreadable => LoadError.CaUnreadable,
            };
        };
        if (ca_n == 0) {
            c.mbedtls_x509_crt_free(&creds.ca);
            return LoadError.CaUnreadable;
        }
        // PEM parsing requires the length to include the NUL terminator.
        const ca_rc = c.mbedtls_x509_crt_parse(&creds.ca, &ca_buf, ca_n + 1);
        if (ca_rc != 0) {
            c.mbedtls_x509_crt_free(&creds.ca);
            return LoadError.CaInvalid;
        }

        // Client identity: both cert and key, or neither.
        const has_cert = opts.cert_path != null;
        const has_key = opts.key_path != null;
        if (has_cert != has_key) {
            c.mbedtls_x509_crt_free(&creds.ca);
            return LoadError.IncompleteClientIdentity;
        }

        if (has_cert) {
            // Parse client certificate.
            var cert_buf: [MAX_PEM_SIZE + 1]u8 = undefined;
            const cert_n = readFull(reader, opts.cert_path.?, &cert_buf) catch |err| {
                c.mbedtls_x509_crt_free(&creds.ca);
                return switch (err) {
                    FileReadError.NotFound => LoadError.CertUnreadable,
                    FileReadError.TooLarge => LoadError.CertTooLarge,
                    FileReadError.Unreadable => LoadError.CertUnreadable,
                };
            };
            if (cert_n == 0) {
                c.mbedtls_x509_crt_free(&creds.ca);
                return LoadError.CertUnreadable;
            }
            const cert_rc = c.mbedtls_x509_crt_parse(
                &creds.client_cert,
                &cert_buf,
                cert_n + 1,
            );
            if (cert_rc != 0) {
                c.mbedtls_x509_crt_free(&creds.ca);
                c.mbedtls_x509_crt_free(&creds.client_cert);
                return LoadError.CertInvalid;
            }

            // Parse client key.
            var key_buf: [MAX_PEM_SIZE + 1]u8 = undefined;
            const key_n = readFull(reader, opts.key_path.?, &key_buf) catch |err| {
                c.mbedtls_x509_crt_free(&creds.ca);
                c.mbedtls_x509_crt_free(&creds.client_cert);
                return switch (err) {
                    FileReadError.NotFound => LoadError.KeyUnreadable,
                    FileReadError.TooLarge => LoadError.KeyTooLarge,
                    FileReadError.Unreadable => LoadError.KeyUnreadable,
                };
            };
            if (key_n == 0) {
                c.mbedtls_x509_crt_free(&creds.ca);
                c.mbedtls_x509_crt_free(&creds.client_cert);
                return LoadError.KeyUnreadable;
            }
            const key_rc = c.mbedtls_pk_parse_key(
                &creds.client_key,
                &key_buf,
                key_n + 1,
                null,
                0,
                opts.rng,
                opts.rng_ptr,
            );
            if (key_rc != 0) {
                c.mbedtls_x509_crt_free(&creds.ca);
                c.mbedtls_x509_crt_free(&creds.client_cert);
                c.mbedtls_pk_free(&creds.client_key);
                return LoadError.KeyInvalid;
            }

            // Verify the public key in the cert matches the private key.
            const pair_rc = c.mbedtls_pk_check_pair(
                &creds.client_cert.pk,
                &creds.client_key,
                opts.rng,
                opts.rng_ptr,
            );
            if (pair_rc != 0) {
                c.mbedtls_x509_crt_free(&creds.ca);
                c.mbedtls_x509_crt_free(&creds.client_cert);
                c.mbedtls_pk_free(&creds.client_key);
                return LoadError.KeyMismatch;
            }

            creds.has_client_identity = true;
        }

        return creds;
    }

    /// Releases the Mbed TLS structures. Safe to call once.
    pub fn free(self: *Credentials) void {
        c.mbedtls_x509_crt_free(&self.ca);
        if (self.has_client_identity) {
            c.mbedtls_x509_crt_free(&self.client_cert);
            c.mbedtls_pk_free(&self.client_key);
        }
    }
};

/// Reads a file into `buf`, returning the byte count. Adds a NUL at buf[n] so
/// the caller can pass n+1 to PEM parsers which require it. Returns TooLarge if
/// the file is >= buf.len bytes.
fn readFull(reader: FileReader, path: []const u8, buf: []u8) FileReadError!usize {
    std.debug.assert(buf.len == MAX_PEM_SIZE + 1);
    const n = try reader.read(reader.ptr, path, buf[0..MAX_PEM_SIZE]);
    if (n >= MAX_PEM_SIZE) return FileReadError.TooLarge;
    buf[n] = 0;
    return n;
}

// ---------------------------------------------------------------------------
// POSIX file reader
// ---------------------------------------------------------------------------

/// Reads a file using POSIX syscalls (no `std.fs`, no allocation). Bounded by
/// the buffer size; returns `TooLarge` if the file would not fit.
pub const PosixFileReader = struct {
    fn posixRead(_: *anyopaque, path: []const u8, buf: []u8) FileReadError!usize {
        const fd = std.posix.openat(std.posix.AT.FDCWD, path, .{ .CLOEXEC = true }, 0) catch
            return FileReadError.NotFound;
        defer _ = std.os.linux.close(fd);
        var total: usize = 0;
        while (total < buf.len) {
            const n = std.posix.read(fd, buf[total..]) catch return FileReadError.Unreadable;
            if (n == 0) break;
            total += n;
        }
        // Probe for one more byte to detect TooLarge.
        if (total >= buf.len) {
            var probe: [1]u8 = undefined;
            const extra = std.posix.read(fd, &probe) catch 0;
            if (extra > 0) return FileReadError.TooLarge;
        }
        return total;
    }

    pub fn reader() FileReader {
        return .{ .ptr = undefined, .read = posixRead };
    }
};

// ---------------------------------------------------------------------------
// TLS Client
// ---------------------------------------------------------------------------

pub const Options = struct {
    /// Server hostname for SNI and certificate verification.
    server_name: []const u8,
    /// Honours Go's `MqttTLSInsecure`. The config layer already warns about it.
    /// When true, authmode is VERIFY_NONE (but CA must still be loadable).
    insecure_skip_verify: bool = false,
    /// Handshake timeout in milliseconds. Zero falls back to 10 seconds.
    handshake_timeout_ms: i64 = 10_000,
    /// Entropy gate; must be seeded before the handshake starts.
    gate: *entropy.Gate,
};

/// A non-blocking TLS client connection. All Mbed TLS state is embedded
/// directly (no heap); the whole struct can sit in static memory.
pub const Client = struct {
    // Mbed TLS contexts (embedded).
    ssl: c.mbedtls_ssl_context = undefined,
    conf: c.mbedtls_ssl_config = undefined,
    ctr_drbg: c.mbedtls_ctr_drbg_context = undefined,

    /// Wrapped TCP socket; the caller retains ownership.
    tcp: *socket.Tcp,
    creds: *Credentials,
    opts: Options,

    st: State = .idle,
    why: Reason = .none,
    handshake_start_ms: i64 = 0,
    /// The handshake stopped on a full socket buffer rather than on a missing reply,
    /// so writability is what the loop has to poll for.
    want_write: bool = false,
    /// Raw Mbed TLS error code from the last failed handshake; kept for debug
    /// output only. The daemon uses `why`, not this. Zero when no error.
    last_hs_rc: c_int = 0,
    /// NUL-terminated copy of `opts.server_name` for mbedtls_ssl_set_hostname.
    hostname_buf: [256]u8 = [_]u8{0} ** 256,
    /// Why Mbed TLS distrusted the peer's chain, as the `MBEDTLS_X509_BAD*` flags of the
    /// last handshake. Observed, never acted on: the verdict stays the library's.
    verify_flags: u32 = 0,

    /// A client that has not been started: the pointer members have to exist for the
    /// struct to be constructible, and `start` is the only thing that may run next.
    pub fn blank() Client {
        return .{ .tcp = undefined, .creds = undefined, .opts = undefined };
    }

    /// Prepares a client in place. `self` must be a stable address: Mbed TLS keeps
    /// pointers from the `ssl` context into the `conf` beside it, so a value that is
    /// copied after this call (returning one, say) leaves `ssl->conf` pointing at a
    /// dead frame and the handshake fails with -0x7100.
    pub fn start(
        self: *Client,
        tcp: *socket.Tcp,
        creds: *Credentials,
        opts: Options,
    ) void {
        self.* = .{
            .tcp = tcp,
            .creds = creds,
            .opts = opts,
        };

        // Copy the hostname for mbedtls_ssl_set_hostname (needs a C string).
        const hlen = @min(opts.server_name.len, self.hostname_buf.len - 1);
        @memcpy(self.hostname_buf[0..hlen], opts.server_name[0..hlen]);
        self.hostname_buf[hlen] = 0;

        c.mbedtls_ssl_init(&self.ssl);
        c.mbedtls_ssl_config_init(&self.conf);
        c.mbedtls_ctr_drbg_init(&self.ctr_drbg);

        // Assert the gate is open before seeding (fail-closed).
        if (!opts.gate.isReady()) {
            self.st = .failed;
            self.why = .tls_entropy_closed;
            return;
        }

        // Seed CTR_DRBG from the entropy gate via our callback.
        const drbg_rc = c.mbedtls_ctr_drbg_seed(
            &self.ctr_drbg,
            entropyCallback,
            opts.gate,
            "ghm-tls",
            7,
        );
        if (drbg_rc != 0) {
            self.last_hs_rc = drbg_rc;
            self.st = .failed;
            self.why = .tls_entropy_closed;
            return;
        }

        // TLS config: client, stream transport, default preset.
        const conf_rc = c.mbedtls_ssl_config_defaults(
            &self.conf,
            c.MBEDTLS_SSL_IS_CLIENT,
            c.MBEDTLS_SSL_TRANSPORT_STREAM,
            c.MBEDTLS_SSL_PRESET_DEFAULT,
        );
        if (conf_rc != 0) {
            self.last_hs_rc = conf_rc;
            self.st = .failed;
            self.why = .tls_handshake;
            return;
        }

        // Pin to TLS 1.2 only (the protocol floor).
        c.mbedtls_ssl_conf_min_tls_version(&self.conf, c.MBEDTLS_SSL_VERSION_TLS1_2);
        c.mbedtls_ssl_conf_max_tls_version(&self.conf, c.MBEDTLS_SSL_VERSION_TLS1_2);

        // RNG: CTR_DRBG seeded from the gate.
        c.mbedtls_ssl_conf_rng(
            &self.conf,
            mbedtlsCtrDrbgRandomShim,
            &self.ctr_drbg,
        );

        // Authmode: REQUIRED unless insecure_skip_verify. The CA is still
        // configured in both cases (a blank trust store must never silently
        // accept anything even in insecure mode; the CA was already validated
        // at Credentials.load time).
        const authmode: c_int = if (opts.insecure_skip_verify)
            c.MBEDTLS_SSL_VERIFY_NONE
        else
            c.MBEDTLS_SSL_VERIFY_REQUIRED;
        c.mbedtls_ssl_conf_authmode(&self.conf, authmode);

        // CA chain for verification.
        c.mbedtls_ssl_conf_ca_chain(&self.conf, &creds.ca, null);

        // Client identity (mutual TLS), if present.
        if (creds.has_client_identity) {
            _ = c.mbedtls_ssl_conf_own_cert(
                &self.conf,
                &creds.client_cert,
                &creds.client_key,
            );
        }

        // Bind the config to the SSL context.
        const setup_rc = c.mbedtls_ssl_setup(&self.ssl, &self.conf);
        if (setup_rc != 0) {
            self.last_hs_rc = setup_rc;
            self.st = .failed;
            self.why = .tls_handshake;
            return;
        }

        // Watch, do not judge. The callback records the flags the library computed and
        // refuses nothing, which leaves the verdict exactly as it would be without it.
        // It is here because a rejected chain reports one code,
        // `MBEDTLS_ERR_X509_CERT_VERIFY_FAILED`, for six different things an operator would
        // investigate one at a time. Per-connection, so it survives `start` on a reused
        // Client and needs no config-level state.
        c.mbedtls_ssl_set_verify(&self.ssl, verifyObserve, self);

        // SNI hostname + certificate name check.
        const sni_rc = c.mbedtls_ssl_set_hostname(
            &self.ssl,
            @ptrCast(&self.hostname_buf),
        );
        if (sni_rc != 0) {
            self.last_hs_rc = sni_rc;
            self.st = .failed;
            self.why = .tls_handshake;
            return;
        }

        // Bio callbacks wrapping socket.Tcp (non-blocking send/recv, no timeout).
        c.mbedtls_ssl_set_bio(
            &self.ssl,
            tcp,
            bioSend,
            bioRecv,
            null,
        );

        // Ready to start the handshake via `service`.
        return;
    }

    /// Advances the state machine by one non-blocking step. The loop calls this
    /// once per iteration while the transport is not `.ready`. It is idempotent
    /// when nothing has changed and cheap after the handshake completes.
    ///
    /// While the wrapped TCP is still resolving or connecting, the client's
    /// state mirrors the socket's; the first call that finds it `.ready` starts
    /// the handshake and arms the deadline.
    pub fn service(self: *Client, now_ms: i64) State {
        switch (self.st) {
            .ready, .failed => return self.st,
            else => {},
        }

        // TLS requires an established TCP connection.
        const tcp_st = self.tcp.getState();
        if (tcp_st != .ready) {
            if (tcp_st == .failed) self.why = self.tcp.getReason();
            self.st = tcp_st;
            return self.st;
        }
        if (self.st != .handshaking) {
            self.st = .handshaking;
            self.handshake_start_ms = now_ms;
        }

        // Enforce the handshake deadline.
        const timeout: i64 = if (self.opts.handshake_timeout_ms > 0)
            self.opts.handshake_timeout_ms
        else
            10_000;
        if (now_ms -| self.handshake_start_ms >= timeout) {
            self.st = .failed;
            self.why = .tls_handshake;
            return self.st;
        }

        // Re-check the gate: it can close between init and a later service call
        // if the periodic reseed fails (entropy.zig `Gate.service` wipes on
        // refresh failure). Without this, CTR_DRBG would produce predictable
        // session keys after the gate closed.
        if (!self.opts.gate.isReady()) {
            self.st = .failed;
            self.why = .tls_entropy_closed;
            return self.st;
        }

        // Drive the handshake forward. mbedtls_ssl_handshake returns WANT_READ
        // or WANT_WRITE when the bio callbacks report WouldBlock; 0 on success;
        // any other value is a fatal error.
        const hs_rc = c.mbedtls_ssl_handshake(&self.ssl);
        self.want_write = hs_rc == c.MBEDTLS_ERR_SSL_WANT_WRITE;
        if (hs_rc == 0) {
            self.st = .ready;
            self.why = .none;
            return self.st;
        }
        if (hs_rc == c.MBEDTLS_ERR_SSL_WANT_READ or
            hs_rc == c.MBEDTLS_ERR_SSL_WANT_WRITE)
        {
            self.st = .handshaking;
            return self.st;
        }
        // Handshake failed.
        self.st = .failed;
        self.last_hs_rc = @intCast(hs_rc);
        self.why = mapHandshakeError(@intCast(hs_rc));
        return self.st;
    }

    /// The raw Mbed TLS error code for the last failed handshake, as the code an
    /// operator searches for: "-0x2700". `mbedtls_strerror` would be friendlier but
    /// lives in `library/error.c`, which carries the whole error table — several
    /// kilobytes on a device with 244 KiB of free overlay, for one log line. The
    /// number plus the mapped `Reason` is enough to look it up.
    ///
    /// Null when no handshake has failed or the buffer is too small.
    pub fn lastError(self: *const Client, buf: []u8) ?[]const u8 {
        if (self.last_hs_rc == 0) return null;
        const code = std.fmt.bufPrint(buf, "-0x{x:0>4}", .{@abs(self.last_hs_rc)}) catch
            return null;
        if (buf.len - code.len < 3) return code;
        buf[code.len] = ' ';
        // The detail gets whatever is left; a truncated reason is still a reason.
        const detail = self.verifyDetail(buf[code.len + 1 ..]) orelse return code;
        return buf[0 .. code.len + 1 + detail.len];
    }

    /// What the last handshake found wrong with the chain, and when the complaint is about
    /// dates, the wall clock it was compared against, spelled out: `expired as of …`. The board has no RTC, so a cold boot
    /// reads 1970 and every real certificate is "not valid yet"; without the stamp that looks
    /// like a broken CA bundle, and the two need different fixes.
    ///
    /// Reporting only. Nothing here relaxes or withholds verification, and a clock at 1970 is
    /// used as if it were true, which is why the handshake fails: see the time section of
    /// `docs/p3-service.md` for why the daemon cannot do better than say so.
    pub fn verifyDetail(self: *const Client, buf: []u8) ?[]const u8 {
        const flags = self.verify_flags;
        const text = verifyFlagsText(flags, buf) orelse return null;
        const about_dates = flags & (c.MBEDTLS_X509_BADCERT_EXPIRED |
            c.MBEDTLS_X509_BADCERT_FUTURE) != 0;
        if (!about_dates) return text;
        var stamp: [24]u8 = undefined;
        // `clock_gettime` rather than `mbedtls_time()`: translate-c types the latter's
        // return as 64 bits on every target, while mips32r2 musl returns a 32-bit `time_t`,
        // so the upper half comes back as register garbage. Measured on the MIPS build of
        // this file: 7714456335353380864 where `clock_gettime(CLOCK_REALTIME)` says
        // 1796161834. Same clock the library reads, read without the ABI mismatch.
        var ts: std.c.timespec = undefined;
        if (std.c.clock_gettime(.REALTIME, &ts) != 0) return text;
        const now = formatUtc(@intCast(ts.sec), &stamp) orelse return text;
        // "as of", not "@": `expired @2026-01-01T00:00:00Z` reads as the day the certificate
        // expires, which is the opposite of what it is. This is the clock the comparison ran
        // against; the certificate's own window is in the file, and `openssl x509 -enddate` is
        // the tool for reading it. Words cost fewer bytes than a wrong diagnosis costs time.
        const sep = put(buf, text.len, " as of ") orelse return text;
        const end = put(buf, sep, now) orelse return text;
        return buf[0..end];
    }

    /// Reads decrypted application data. Returns `WouldBlock` when the TLS
    /// record layer needs more ciphertext from the network.
    pub fn read(self: *Client, buf: []u8) Error!usize {
        if (self.st != .ready) return Error.WouldBlock;
        const rc = c.mbedtls_ssl_read(&self.ssl, buf.ptr, buf.len);
        if (rc > 0) return @intCast(rc);
        if (rc == 0) return Error.Closed; // clean shutdown reported by bioRecv
        return mapIoError(@intCast(rc));
    }

    /// Decrypted bytes a `read` would return without touching the socket: the rest of a
    /// record that did not fit the caller's buffer. `poll` cannot see these.
    pub fn buffered(self: *const Client) usize {
        if (self.st != .ready) return 0;
        return c.mbedtls_ssl_get_bytes_avail(&self.ssl);
    }

    /// Encrypts and sends data. Returns the number of plaintext bytes consumed
    /// (short writes are passed through, not buffered inside TLS).
    pub fn write(self: *Client, data: []const u8) Error!usize {
        if (self.st != .ready) return Error.WouldBlock;
        if (data.len == 0) return 0;
        const rc = c.mbedtls_ssl_write(&self.ssl, data.ptr, data.len);
        if (rc > 0) return @intCast(rc);
        if (rc == 0) return Error.Closed;
        return mapIoError(@intCast(rc));
    }

    /// Releases the Mbed TLS contexts. Does NOT close the TCP socket (owned by
    /// `socket.Tcp`). Safe to call on an already-closed or never-initialized
    /// client.
    pub fn close(self: *Client) void {
        c.mbedtls_ssl_free(&self.ssl);
        c.mbedtls_ssl_config_free(&self.conf);
        c.mbedtls_ctr_drbg_free(&self.ctr_drbg);
        if (self.st != .failed) self.st = .idle;
    }

    /// The underlying TCP descriptor, for the loop's poll.
    pub fn fd(self: *const Client) ?std.posix.fd_t {
        return self.tcp.getFd();
    }

    /// Erases an error so a new attempt can start. Does NOT reset the wrapped
    /// Tcp; the caller must also reset that.
    pub fn reset(self: *Client) void {
        self.close();
        self.st = .idle;
        self.why = .none;
        self.handshake_start_ms = 0;
    }

    /// Returns a `transport.Transport` vtable so the MQTT layer can be handed
    /// either a plain `Tcp` or a TLS-wrapped one without knowing which.
    pub fn transport(self: *Client) tr.Transport {
        return .{
            .ptr = @ptrCast(self),
            .service = vtService,
            .read = vtRead,
            .write = vtWrite,
            .close = vtClose,
            .fd = vtFd,
            .state = vtState,
            .reason = vtReason,
        };
    }

    pub fn getState(self: *const Client) State {
        return self.st;
    }

    pub fn getReason(self: *const Client) Reason {
        return self.why;
    }
};

// ---------------------------------------------------------------------------
// Transport vtable implementations
// ---------------------------------------------------------------------------

fn vtService(ptr: *anyopaque, now_ms: i64) State {
    const self: *Client = @ptrCast(@alignCast(ptr));
    return self.service(now_ms);
}

fn vtRead(ptr: *anyopaque, buf: []u8) Error!usize {
    const self: *Client = @ptrCast(@alignCast(ptr));
    return self.read(buf);
}

fn vtWrite(ptr: *anyopaque, data: []const u8) Error!usize {
    const self: *Client = @ptrCast(@alignCast(ptr));
    return self.write(data);
}

fn vtClose(ptr: *anyopaque) void {
    const self: *Client = @ptrCast(@alignCast(ptr));
    self.close();
}

fn vtFd(ptr: *anyopaque) ?std.posix.fd_t {
    const self: *Client = @ptrCast(@alignCast(ptr));
    return self.fd();
}

fn vtState(ptr: *anyopaque) State {
    const self: *Client = @ptrCast(@alignCast(ptr));
    return self.getState();
}

fn vtReason(ptr: *anyopaque) Reason {
    const self: *Client = @ptrCast(@alignCast(ptr));
    return self.getReason();
}

// ---------------------------------------------------------------------------
// Bio callbacks
// ---------------------------------------------------------------------------

/// Send callback for `mbedtls_ssl_set_bio`. Wraps `socket.Tcp.write` and maps
/// `Error.WouldBlock` → `MBEDTLS_ERR_SSL_WANT_WRITE`, close/fail → NET_SEND.
/// Returns a positive count of bytes sent (bounded by `len`), which fits in
/// `c_int` because Mbed TLS asks at most MBEDTLS_SSL_MAX_CONTENT_LEN bytes.
fn bioSend(ctx: ?*anyopaque, buf: ?[*]const u8, len: usize) callconv(.c) c_int {
    const tcp: *socket.Tcp = @ptrCast(@alignCast(ctx orelse return -1));
    const b = buf orelse return 0;
    const data = b[0..len];
    const n = tcp.write(data) catch |err| return switch (err) {
        Error.WouldBlock => c.MBEDTLS_ERR_SSL_WANT_WRITE,
        Error.Closed, Error.Failed => c.MBEDTLS_ERR_NET_SEND_FAILED,
    };
    if (n > std.math.maxInt(c_int)) return c.MBEDTLS_ERR_NET_SEND_FAILED;
    return @intCast(n);
}

/// Recv callback for `mbedtls_ssl_set_bio`. Wraps `socket.Tcp.read` and maps
/// `Error.WouldBlock` → `MBEDTLS_ERR_SSL_WANT_READ`, close/fail → NET_RECV.
fn bioRecv(ctx: ?*anyopaque, buf: ?[*]u8, len: usize) callconv(.c) c_int {
    const tcp: *socket.Tcp = @ptrCast(@alignCast(ctx orelse return -1));
    const b = buf orelse return 0;
    const data = b[0..len];
    const n = tcp.read(data) catch |err| return switch (err) {
        Error.WouldBlock => c.MBEDTLS_ERR_SSL_WANT_READ,
        // Tcp.read returns Closed when the kernel reports EOF or reset. Map to
        // 0 so Mbed TLS treats it as a clean peer shutdown (it will surface as
        // MBEDTLS_ERR_SSL_CONN_EOF on the caller's read/handshake).
        Error.Closed => 0,
        Error.Failed => c.MBEDTLS_ERR_NET_RECV_FAILED,
    };
    if (n > std.math.maxInt(c_int)) return c.MBEDTLS_ERR_NET_RECV_FAILED;
    return @intCast(n);
}

// ---------------------------------------------------------------------------
// Entropy and RNG callbacks (C-callable)
// ---------------------------------------------------------------------------

/// Entropy callback for `mbedtls_ctr_drbg_seed`. Draws from the Gate; returns
/// nonzero when the gate is closed. Never zeros, never a fallback. The context
/// is a `*entropy.Gate`.
fn entropyCallback(ctx: ?*anyopaque, buf: ?[*]u8, len: usize) callconv(.c) c_int {
    const gate: *entropy.Gate = @ptrCast(@alignCast(ctx orelse return -1));
    const b = buf orelse return -1;
    if (!gate.isReady()) return -1;
    gate.fill(b[0..len]) catch return -1;
    return 0;
}

/// RNG callback for `mbedtls_ssl_conf_rng` and `mbedtls_pk_*`. Delegates to
/// the CTR_DRBG, which draws from the entropy gate. Mbed TLS's own rng must be
/// set via this indirection rather than calling mbedtls_ctr_drbg_random
/// directly; we use an inline wrapper so the signature matches Zig types.
fn mbedtlsCtrDrbgRandomShim(
    ctx: ?*anyopaque,
    buf: ?[*]u8,
    len: usize,
) callconv(.c) c_int {
    const drbg: *c.mbedtls_ctr_drbg_context = @ptrCast(@alignCast(ctx orelse return -1));
    const b = buf orelse return -1;
    return c.mbedtls_ctr_drbg_random(drbg, b, len);
}

// ---------------------------------------------------------------------------
// Error mapping
// ---------------------------------------------------------------------------

/// Maps a `mbedtls_ssl_read`/`mbedtls_ssl_write` negative return code to the
/// transport error set. WANT_READ/WANT_WRITE → WouldBlock (the caller polls and
/// retries); PEER_CLOSE_NOTIFY / NET_* → Closed (terminal, reconnect).
pub fn mapIoError(rc: c_int) Error {
    return switch (rc) {
        c.MBEDTLS_ERR_SSL_WANT_READ,
        c.MBEDTLS_ERR_SSL_WANT_WRITE,
        => Error.WouldBlock,
        c.MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY,
        c.MBEDTLS_ERR_SSL_CONN_EOF,
        c.MBEDTLS_ERR_NET_SEND_FAILED,
        c.MBEDTLS_ERR_NET_RECV_FAILED,
        c.MBEDTLS_ERR_NET_CONN_RESET,
        => Error.Closed,
        else => Error.Failed,
    };
}

/// `mbedtls_x509_verify_callback`: ORs the per-certificate flags into the client and
/// returns success. Returning non-zero would itself be a verification failure
/// (`x509_crt_merge_flags_with_cb` aborts with it), so this stays an observer.
fn verifyObserve(
    ptr: ?*anyopaque,
    crt: ?*c.mbedtls_x509_crt,
    depth: c_int,
    flags: ?*u32,
) callconv(.c) c_int {
    _ = crt;
    _ = depth;
    const self: *Client = @ptrCast(@alignCast(ptr orelse return 0));
    if (flags) |f| self.verify_flags |= f.*;
    return 0;
}

/// One phrase per flag, ordered by what an operator can act on. Terse because the whole
/// broker state is capped at `daemon.BROKER_STATE_LEN` characters, and "certificate
/// validation failed" alone sends the reader to the CA file when the likeliest answer on
/// this hardware is the clock.
const FlagText = struct { bit: u32, text: []const u8 };
const FLAG_TEXTS = [_]FlagText{
    .{ .bit = c.MBEDTLS_X509_BADCERT_EXPIRED, .text = "expired" },
    .{ .bit = c.MBEDTLS_X509_BADCERT_FUTURE, .text = "not valid yet" },
    .{ .bit = c.MBEDTLS_X509_BADCERT_NOT_TRUSTED, .text = "untrusted issuer" },
    .{ .bit = c.MBEDTLS_X509_BADCERT_CN_MISMATCH, .text = "name mismatch" },
    .{ .bit = c.MBEDTLS_X509_BADCERT_REVOKED, .text = "revoked" },
    .{ .bit = c.MBEDTLS_X509_BADCERT_MISSING, .text = "no certificate" },
    .{ .bit = c.MBEDTLS_X509_BADCERT_SKIP_VERIFY, .text = "verification skipped" },
    .{ .bit = c.MBEDTLS_X509_BADCERT_BAD_KEY, .text = "weak key" },
    .{ .bit = c.MBEDTLS_X509_BADCERT_BAD_MD, .text = "weak digest" },
    .{ .bit = c.MBEDTLS_X509_BADCERT_BAD_PK, .text = "unsupported key type" },
    .{ .bit = c.MBEDTLS_X509_BADCERT_KEY_USAGE, .text = "key usage" },
    .{ .bit = c.MBEDTLS_X509_BADCERT_EXT_KEY_USAGE, .text = "extended key usage" },
    .{ .bit = c.MBEDTLS_X509_BADCERT_NS_CERT_TYPE, .text = "nsCertType" },
};

comptime {
    // A macro that stopped being visible would quietly delete a reason from the log, which
    // is the whole failure mode this is here to prevent.
    for (FLAG_TEXTS) |f| {
        if (f.bit == 0) @compileError("an MBEDTLS_X509_BADCERT_* flag is missing from the c import");
    }
}

/// Appends `text` at `at`. Null when it would not fit, leaving the buffer untouched.
fn put(buf: []u8, at: usize, text: []const u8) ?usize {
    if (text.len > buf.len - at) return null;
    @memcpy(buf[at..][0..text.len], text);
    return at + text.len;
}

/// The flags as `"expired+not valid yet"`, as much as fits. Null when there is nothing to
/// say, so a caller can print the reason alone.
pub fn verifyFlagsText(flags: u32, buf: []u8) ?[]const u8 {
    if (flags == 0) return null;
    var out: usize = 0;
    var seen: u32 = 0;
    for (FLAG_TEXTS) |f| {
        if (flags & f.bit == 0) continue;
        seen |= f.bit;
        const sep: []const u8 = if (out == 0) "" else "+";
        const at = put(buf, out, sep) orelse break;
        const next = put(buf, at, f.text) orelse break;
        out = next;
    }
    if (flags & ~seen != 0) {
        // A flag this list has never heard of: say the number rather than nothing.
        var hex: [24]u8 = undefined;
        const rest = flags & ~seen;
        if (std.fmt.bufPrint(&hex, "reason 0x{x}", .{rest})) |text| {
            const at = put(buf, out, if (out == 0) "" else "+") orelse return finish(buf, out);
            out = put(buf, at, text) orelse out;
        } else |_| {}
    }
    return finish(buf, out);
}

fn finish(buf: []u8, len: usize) ?[]const u8 {
    if (len == 0) return null;
    return buf[0..len];
}

/// Formats a Unix timestamp as the UTC the certificate comparison would see. Mbed TLS's own
/// calendar conversion is used so the printed time and the compared time cannot disagree.
///
/// Null when the value is outside what this platform's `time_t` can carry, which is also when
/// the library's comparison stops meaning anything: mips32r2 musl has a 32-bit `time_t`, so
/// a date past 2038 is not representable here at all.
pub fn formatUtc(seconds: i64, buf: []u8) ?[]const u8 {
    const tt: c.mbedtls_time_t = std.math.cast(c.mbedtls_time_t, seconds) orelse return null;
    var t: c.mbedtls_x509_time = undefined;
    if (c.mbedtls_x509_time_gmtime(tt, &t) != 0) return null;
    // Cast to unsigned: `{d:0>4}` on a signed integer puts the sign first and yields
    // "+1970-+1-+1T+0:+0:+0Z", which is not a timestamp anyone can read. The fields are
    // `int` because Mbed TLS stores them that way, not because they go negative.
    return std.fmt.bufPrint(buf, "{d:0>4}-{d:0>2}-{d:0>2}T{d:0>2}:{d:0>2}:{d:0>2}Z", .{
        @as(u32, @intCast(t.year)),
        @as(u32, @intCast(t.mon)),
        @as(u32, @intCast(t.day)),
        @as(u32, @intCast(t.hour)),
        @as(u32, @intCast(t.min)),
        @as(u32, @intCast(t.sec)),
    }) catch null;
}

/// Maps a handshake failure code to the `Reason` enum. The mapping is lossy on
/// purpose: Mbed TLS has dozens of error codes and the daemon's log lines carry
/// the reason text, not the numeric. Codes that mean "bad certificate" → .tls_verify;
/// fatal alerts → .tls_alert; entropy unavailable → .tls_entropy_closed; the
/// peer going away (close_notify, EOF, conn reset) → .closed; everything else
/// → .tls_handshake (generic).
pub fn mapHandshakeError(rc: c_int) Reason {
    return switch (rc) {
        c.MBEDTLS_ERR_SSL_BAD_CERTIFICATE,
        c.MBEDTLS_ERR_SSL_CA_CHAIN_REQUIRED,
        c.MBEDTLS_ERR_X509_CERT_VERIFY_FAILED,
        => .tls_verify,
        c.MBEDTLS_ERR_SSL_FATAL_ALERT_MESSAGE => .tls_alert,
        c.MBEDTLS_ERR_SSL_NO_RNG => .tls_entropy_closed,
        c.MBEDTLS_ERR_NET_SEND_FAILED,
        c.MBEDTLS_ERR_NET_RECV_FAILED,
        c.MBEDTLS_ERR_NET_CONN_RESET,
        c.MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY,
        c.MBEDTLS_ERR_SSL_CONN_EOF,
        => .closed,
        else => .tls_handshake,
    };
}

/// Exposes the raw Mbed TLS import for tests that need to build credential
/// structures without going through `Credentials.load`. The daemon itself
/// never calls these; the MQTT layer sees only `Client` and `Transport`.
pub const ffi = c;
