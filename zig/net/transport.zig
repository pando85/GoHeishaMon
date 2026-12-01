/// Byte-level transport contract used by the MQTT layer.
///
/// The daemon's one owner (see `src/loop.zig`) may not block on a socket, so a
/// transport is driven in small steps: `service` performs whatever progress is
/// possible without waiting, and `read`/`write` return `WouldBlock` when the
/// kernel has nothing to give or no room to take. The loop wakes on the
/// descriptor returned by `fd`, so a readable or writable socket is noticed
/// between iterations rather than inside one.
///
/// A transport is either plain TCP or TCP wrapped in a TLS handshake; the MQTT
/// client does not care which, and neither does the loop. That is what lets the
/// same state machine be tested against an in-memory pair of buffers.

const std = @import("std");

pub const State = enum {
    /// No attempt made yet.
    idle,
    /// Name resolution in progress (only a TLS/TCP transport with a hostname
    /// can report this).
    resolving,
    /// TCP connect() returned EINPROGRESS; waiting for writability.
    connecting,
    /// Socket is connected, the TLS handshake is still running.
    handshaking,
    /// Bytes may be exchanged.
    ready,
    /// Terminal for this attempt: call `close` before starting over.
    failed,
};

pub const Error = error{ WouldBlock, Closed, Failed };

/// Short explanation of the last failure, always a static string so it can be
/// logged without a buffer of its own.
pub const Reason = enum {
    none,
    dns_timeout,
    dns_nxdomain,
    dns_no_servers,
    dns_malformed,
    conn_refused,
    conn_unreachable,
    conn_timeout,
    tls_ca_unreadable,
    tls_cert_unreadable,
    tls_key_unreadable,
    tls_handshake,
    tls_verify,
    tls_entropy_closed,
    tls_alert,
    closed,
    io,
};

pub fn reasonText(reason: Reason) []const u8 {
    return switch (reason) {
        .none => "no error",
        .dns_timeout => "DNS lookup timed out",
        .dns_nxdomain => "DNS name does not exist",
        .dns_no_servers => "no resolver configured",
        .dns_malformed => "DNS answer malformed",
        .conn_refused => "connection refused",
        .conn_unreachable => "host unreachable",
        .conn_timeout => "connect timed out",
        .tls_ca_unreadable => "CA file could not be loaded",
        .tls_cert_unreadable => "client certificate could not be loaded",
        .tls_key_unreadable => "client key could not be loaded",
        .tls_handshake => "TLS handshake failed",
        .tls_verify => "certificate validation failed",
        .tls_entropy_closed => "entropy gate closed",
        .tls_alert => "TLS alert",
        .closed => "connection closed",
        .io => "socket error",
    };
}

pub const Transport = struct {
    ptr: *anyopaque,
    /// Advances the state machine by one non-blocking step. Called at least once
    /// per loop iteration while the transport is not `ready`, and may be called
    /// again after that; it must be cheap and idempotent when nothing changed.
    service: *const fn (ptr: *anyopaque, now_ms: i64) State,
    /// Reads available bytes. `WouldBlock` means "nothing right now", which is
    /// the normal answer for a quiet connection.
    read: *const fn (ptr: *anyopaque, buf: []u8) Error!usize,
    /// Writes as much as the kernel takes. A short write is normal and the
    /// caller keeps the rest; `WouldBlock` means the send buffer is full.
    write: *const fn (ptr: *anyopaque, data: []const u8) Error!usize,
    /// Releases the descriptor. Safe to call twice.
    close: *const fn (ptr: *anyopaque) void,
    /// The descriptor to add to `poll`, or null while none exists yet.
    fd: *const fn (ptr: *anyopaque) ?std.posix.fd_t,
    /// Current state, without advancing anything.
    state: *const fn (ptr: *anyopaque) State,
    /// Why the transport last failed. Valid whenever `state` is `failed`.
    reason: *const fn (ptr: *anyopaque) Reason,
};

/// A transport that never gets anywhere: `service` reports `connecting` forever
/// and no bytes move. Only for tests, which need to check what the layers above
/// do about an attempt that neither succeeds nor fails, without depending on a
/// network that behaves that way on demand.
pub fn stall() Transport {
    return .{
        .ptr = undefined,
        .service = serviceFn,
        .read = readFn,
        .write = writeFn,
        .close = closeFn,
        .fd = fdFn,
        .state = stateFn,
        .reason = reasonFn,
    };
}

fn serviceFn(_: *anyopaque, _: i64) State {
    return .connecting;
}
fn readFn(_: *anyopaque, _: []u8) Error!usize {
    return Error.WouldBlock;
}
fn writeFn(_: *anyopaque, _: []const u8) Error!usize {
    return Error.WouldBlock;
}
fn closeFn(_: *anyopaque) void {}
fn fdFn(_: *anyopaque) ?std.posix.fd_t {
    return null;
}
fn stateFn(_: *anyopaque) State {
    return .connecting;
}
fn reasonFn(_: *anyopaque) Reason {
    return .conn_timeout;
}
