/// Non-blocking TCP transport.
///
/// Go reaches the broker through `net.Dial` inside Paho, which blocks the calling
/// goroutine for the whole DNS + connect + TLS sequence; the daemon tolerates it
/// because the reader is a different goroutine. Here the loop has one owner, so
/// `connect` must not wait: the socket is opened `O_NONBLOCK`, and readiness is
/// discovered by the same `poll` that waits for the serial port.
///
/// The state machine has three interesting properties, all tested:
///
/// - `service` never blocks: it asks `poll` with a zero timeout, so an
///   unreachable broker costs one syscall per iteration, not seconds;
/// - a connect that neither succeeds nor fails is abandoned at
///   `connect_timeout_ms`. Without this, a black-holed host (SYN dropped) leaves
///   the socket in `connecting` for the kernel's two-minute default;
/// - the real reason a connect failed is read from `SO_ERROR`, not guessed from
///   the writability that always follows a failure.

const std = @import("std");
const linux = std.os.linux;
const posix = std.posix;
const tr = @import("transport.zig");
const dns = @import("dns.zig");

const State = tr.State;
const Error = tr.Error;
const Reason = tr.Reason;

/// A resolved endpoint. Address bytes are in network order, which is what
/// `dns.Addr` produces and what the kernel wants.
pub const Endpoint = union(enum) {
    v4: struct { ip: [4]u8, port: u16 },
    v6: struct { ip: [16]u8, port: u16 },

    pub fn format(self: Endpoint, buf: []u8) []const u8 {
        return switch (self) {
            .v4 => |v4| std.fmt.bufPrint(buf, "{d}.{d}.{d}.{d}:{d}", .{
                v4.ip[0], v4.ip[1], v4.ip[2], v4.ip[3], v4.port,
            }) catch "?",
            .v6 => |v6| std.fmt.bufPrint(buf, "[{x}:{x}:{x}:{x}:{x}:{x}:{x}:{x}]:{d}", .{
                std.mem.readInt(u16, v6.ip[0..2], .big),  std.mem.readInt(u16, v6.ip[2..4], .big),
                std.mem.readInt(u16, v6.ip[4..6], .big),  std.mem.readInt(u16, v6.ip[6..8], .big),
                std.mem.readInt(u16, v6.ip[8..10], .big), std.mem.readInt(u16, v6.ip[10..12], .big),
                std.mem.readInt(u16, v6.ip[12..14], .big), std.mem.readInt(u16, v6.ip[14..16], .big),
                v6.port,
            }) catch "?",
        };
    }
};

pub const Options = struct {
    /// Abandon an attempt that has not completed. `0` falls back to the default.
    connect_timeout_ms: i64 = 10_000,
    /// MQTT packets are small and latency-bound; Nagle would wait for an ACK
    /// behind every publish.
    nodelay: bool = true,
    /// Kernel backstop for a half-open connection (a roaming Wi-Fi client, a
    /// NAT that forgot the flow): MQTT's own PINGREQ is the primary check, but
    /// these let the kernel end the socket even if that check never runs.
    /// Probes start after `keepidle_s` of silence and repeat every
    /// `keepintvl_s`. While `user_timeout_ms` is set Linux ignores `keepcnt`
    /// and aborts at the first probe that finds nothing received for the user
    /// timeout, so an idle dead peer goes at about 90 s; `keepcnt` only counts
    /// when the user timeout is 0. Every option here is best effort; a kernel
    /// that refuses one still gets a working socket.
    keepalive: bool = true,
    keepidle_s: i32 = 60,
    keepintvl_s: i32 = 10,
    keepcnt: i32 = 3,
    /// Data written and not acknowledged for this long, or keepalive probes
    /// unanswered for this long, ends the connection with `ETIMEDOUT`
    /// (`TCP_USER_TIMEOUT`, Linux 2.6.37+). Without it a black-holed
    /// peer keeps unacknowledged telemetry retransmitting for the kernel's
    /// default of about fifteen minutes. `0` leaves the kernel default.
    user_timeout_ms: u32 = 90_000,
};

pub const Tcp = struct {
    fd: ?posix.fd_t = null,
    endpoint: Endpoint = .{ .v4 = .{ .ip = .{ 0, 0, 0, 0 }, .port = 0 } },
    st: State = .idle,
    why: Reason = .none,
    deadline_ms: i64 = 0,
    opts: Options = .{},
    /// Whether an attempt may be started at all. Set by `init` and `begin`; false
    /// for a zero-initialised socket, so nothing can dial 0.0.0.0:0 by accident.
    armed: bool = false,
    /// Bytes written and read, for the log line on disconnect.
    tx_bytes: u64 = 0,
    rx_bytes: u64 = 0,

    pub fn init(endpoint: Endpoint, opts: Options) Tcp {
        return .{
            .endpoint = endpoint,
            .armed = true,
            .opts = blk: {
                var o = opts;
                if (o.connect_timeout_ms == 0) o.connect_timeout_ms = 10_000;
                break :blk o;
            },
        };
    }

    /// Re-arms for another attempt at `endpoint`, without touching the kernel: the
    /// socket is created and `connect` issued by the next `service`. This is what
    /// makes reconnects work, since `close` leaves nothing behind, and it is how
    /// the caller hands over an address the resolver has just produced.
    ///
    /// A queued session calls it through the transport's `dial` hook, so that a
    /// broker whose name resolved once at startup is still retried at the right
    /// port, and a caller that re-resolves between attempts can aim at a new
    /// address without the session knowing.
    pub fn begin(self: *Tcp, endpoint: Endpoint, now_ms: i64) void {
        self.close();
        self.endpoint = endpoint;
        self.st = .idle;
        self.why = .none;
        self.armed = true;
        self.deadline_ms = now_ms +| self.opts.connect_timeout_ms;
    }

    /// Opens the socket and starts `connect()`. Returns false when the socket
    /// could not be created at all, which is reported as `failed`.
    pub fn start(self: *Tcp, now_ms: i64) bool {
        self.close();
        if (!self.armed) {
            self.st = .idle;
            return false;
        }
        self.why = .none;
        const domain: u32 = switch (self.endpoint) {
            .v4 => linux.AF.INET,
            .v6 => linux.AF.INET6,
        };
        const type_flags = linux.SOCK.STREAM | linux.SOCK.NONBLOCK | linux.SOCK.CLOEXEC;
        const rc = linux.socket(domain, type_flags, 0);
        const err = linux.errno(rc);
        if (err != .SUCCESS) {
            self.st = .failed;
            self.why = .io;
            return false;
        }
        const fd: posix.fd_t = @intCast(rc);
        self.fd = fd;
        self.deadline_ms = now_ms +| self.opts.connect_timeout_ms;

        if (self.opts.nodelay) self.applyNoDelay();
        self.applyLiveness();

        var sa_buf: [28]u8 = undefined;
        const addr = self.writeSockaddr(&sa_buf) orelse {
            self.st = .failed;
            self.why = .io;
            return false;
        };
        const connect_rc = linux.connect(fd, addr.ptr, addr.len);
        switch (linux.errno(connect_rc)) {
            .SUCCESS => self.st = .ready,
            // The normal answer for a non-blocking connect.
            .INPROGRESS, .AGAIN, .INTR => self.st = .connecting,
            .ISCONN => self.st = .ready,
            else => {
                // A fast refusal (nothing listening on loopback) is known at
                // once; anything else still has to be read from SO_ERROR.
                self.st = .connecting;
            },
        }
        return true;
    }

    const Sockaddr = struct {
        /// Valid only while `buf` lives, which is why the caller owns it: a pointer
        /// to a struct built inside a helper is dangling by the time `connect` sees
        /// it, and the kernel reads whatever the stack happened to hold there.
        ptr: *const anyopaque,
        len: posix.socklen_t,

        fn fromBytes(bytes: []const u8) Sockaddr {
            return .{ .ptr = bytes.ptr, .len = @intCast(bytes.len) };
        }
    };

    /// Writes the endpoint as sockaddr bytes into `out`, which must be at least 28
    /// bytes for v6 and 16 for v4. Null when `out` is too small.
    pub fn writeSockaddr(self: *const Tcp, out: []u8) ?Sockaddr {
        const len: ?usize = switch (self.endpoint) {
                        .v4 => |v4| (dns.Addr{ .v4 = v4.ip }).fillSockaddr(out, v4.port),
                        .v6 => |v6| (dns.Addr{ .v6 = v6.ip }).fillSockaddr(out, v6.port),
        };
        const n = len orelse return null;
        return Sockaddr.fromBytes(out[0..n]);
    }

    fn applyNoDelay(self: *Tcp) void {
        const fd = self.fd orelse return;
        const one: i32 = 1;
        _ = linux.setsockopt(
            fd,
            linux.IPPROTO.TCP,
            linux.TCP.NODELAY,
            @ptrCast(&one),
            @sizeOf(i32),
        );
    }

    /// SO_KEEPALIVE with its timers, and TCP_USER_TIMEOUT. Failures are ignored:
    /// these are a second line behind the MQTT keepalive, not a precondition.
    fn applyLiveness(self: *Tcp) void {
        const fd = self.fd orelse return;
        if (self.opts.keepalive) {
            setInt(fd, linux.SOL.SOCKET, linux.SO.KEEPALIVE, 1);
            setInt(fd, linux.IPPROTO.TCP, linux.TCP.KEEPIDLE, self.opts.keepidle_s);
            setInt(fd, linux.IPPROTO.TCP, linux.TCP.KEEPINTVL, self.opts.keepintvl_s);
            setInt(fd, linux.IPPROTO.TCP, linux.TCP.KEEPCNT, self.opts.keepcnt);
        }
        if (self.opts.user_timeout_ms > 0) {
            const ms: i32 = @intCast(@min(self.opts.user_timeout_ms, std.math.maxInt(i32)));
            setInt(fd, linux.IPPROTO.TCP, linux.TCP.USER_TIMEOUT, ms);
        }
    }

    fn setInt(fd: posix.fd_t, level: i32, opt: u32, value: i32) void {
        _ = linux.setsockopt(fd, level, opt, @ptrCast(&value), @sizeOf(i32));
    }

    /// One non-blocking step. See the module comment for the contract.
    pub fn service(self: *Tcp, now_ms: i64) State {
        if (self.fd == null and self.armed and (self.st == .idle or self.st == .failed)) {
            // Nothing is open and an endpoint is known, so this is a request to
            // dial: a session in its reconnect backoff needs only the transport
            // it already holds, and no descriptor exists between attempts.
            if (!self.start(now_ms)) return self.st;
        }
        switch (self.st) {
            .idle, .resolving, .ready, .failed, .handshaking => return self.st,
            .connecting => {},
        }
        const fd = self.fd orelse {
            self.st = .failed;
            self.why = .io;
            return self.st;
        };

        // Zero timeout: `poll` tells us whether the attempt finished, it never
        // waits for it to. The loop's own poll is what sleeps.
        var pfd = [1]posix.pollfd{.{ .fd = fd, .events = posix.POLL.OUT, .revents = 0 }};
        const rc = linux.poll(&pfd, 1, 0);
        const err = linux.errno(rc);
        if (err == .INTR) return self.st;
        if (err != .SUCCESS) {
            self.st = .failed;
            self.why = .io;
            return self.st;
        }
        if (rc == 0) {
            // Still trying. Without this deadline the kernel would keep trying
            // for minutes and the daemon would never fall back or retry.
            if (now_ms >= self.deadline_ms) {
                self.st = .failed;
                self.why = .conn_timeout;
                self.close();
            }
            return self.st;
        }

        // A failed connect also reports "writable", so ask the kernel what
        // actually happened.
        var so_error: i32 = 0;
        var len: posix.socklen_t = @sizeOf(i32);
        const get = linux.getsockopt(fd, linux.SOL.SOCKET, linux.SO.ERROR, @ptrCast(&so_error), &len);
        const get_err = linux.errno(get);
        if (get_err != .SUCCESS or len != @sizeOf(i32)) {
            self.st = .failed;
            self.why = .io;
            self.close();
            return self.st;
        }
        if (so_error != 0) {
            self.st = .failed;
            self.why = classify(@enumFromInt(@as(u32, @bitCast(@as(i32, @truncate(so_error))))));
            self.close();
            return self.st;
        }
        self.st = .ready;
        return self.st;
    }

    fn classify(err: posix.E) Reason {
        return switch (err) {
            .CONNREFUSED => .conn_refused,
            .HOSTUNREACH, .NETUNREACH, .NETDOWN, .HOSTDOWN, .NETRESET => .conn_unreachable,
            .TIMEDOUT, .AGAIN, .INTR => .conn_timeout,
            else => .io,
        };
    }

    pub fn read(self: *Tcp, buf: []u8) Error!usize {
        const fd = self.fd orelse return Error.Closed;
        const rc = linux.recvfrom(fd, buf.ptr, buf.len, 0, null, null);
        return switch (linux.errno(rc)) {
            .SUCCESS => blk: {
                const n: usize = @intCast(rc);
                if (n == 0) return Error.Closed; // peer did a clean shutdown
                self.rx_bytes += n;
                break :blk n;
            },
            .AGAIN, .INTR => Error.WouldBlock,
            .CONNRESET, .PIPE => Error.Closed,
            else => Error.Failed,
        };
    }

    pub fn write(self: *Tcp, data: []const u8) Error!usize {
        const fd = self.fd orelse return Error.Closed;
        if (data.len == 0) return 0;
        const rc = linux.sendto(fd, data.ptr, data.len, 0, null, 0);
        return switch (linux.errno(rc)) {
            .SUCCESS => blk: {
                const n: usize = @intCast(rc);
                self.tx_bytes += n;
                break :blk n;
            },
            .AGAIN, .INTR => Error.WouldBlock,
            .CONNRESET, .PIPE, .SHUTDOWN => Error.Closed,
            else => Error.Failed,
        };
    }

    pub fn close(self: *Tcp) void {
        const fd = self.fd orelse return;
        _ = linux.shutdown(fd, linux.SHUT.RDWR);
        _ = linux.close(fd);
        self.fd = null;
        if (self.st != .failed) self.st = .idle;
    }

    pub fn getFd(self: *const Tcp) ?posix.fd_t {
        return self.fd;
    }

    /// An already-connected descriptor, for tests that want real bytes through the
    /// kernel without a network: see `pair`. The daemon never uses this, since a
    /// socket it did not open has no endpoint to redial.
    pub fn fromFd(fd: posix.fd_t) Tcp {
        var self = Tcp{ .fd = fd, .st = .ready, .armed = false };
        if (self.opts.connect_timeout_ms == 0) self.opts.connect_timeout_ms = 10_000;
        return self;
    }

    /// Two connected sockets, both ends usable as independent transports. The
    /// MQTT tests drive a real session over these: the bytes go through the
    /// kernel socket layer, so short reads, `EAGAIN` and EOF are the genuine
    /// thing, and no broker process is needed.
    pub fn pair() ?[2]Tcp {
        var fds: [2]posix.fd_t = undefined;
        const rc = linux.socketpair(
            linux.AF.UNIX,
            linux.SOCK.STREAM | linux.SOCK.NONBLOCK | linux.SOCK.CLOEXEC,
            0,
            &fds,
        );
        if (linux.errno(rc) != .SUCCESS) return null;
        return .{ fromFd(fds[0]), fromFd(fds[1]) };
    }

    pub fn getState(self: *const Tcp) State {
        return self.st;
    }

    pub fn getReason(self: *const Tcp) Reason {
        return self.why;
    }

    /// Erases any failure so another attempt can start.
    pub fn reset(self: *Tcp) void {
        self.close();
        self.st = .idle;
        self.why = .none;
    }

    pub fn transport(self: *Tcp) tr.Transport {
        return .{
            .ptr = @ptrCast(self),
            .service = serviceFn,
            .read = readFn,
            .write = writeFn,
            .close = closeFn,
            .fd = fdFn,
            .state = stateFn,
            .reason = reasonFn,
        };
    }

    fn serviceFn(ptr: *anyopaque, now_ms: i64) State {
        const self: *Tcp = @ptrCast(@alignCast(ptr));
        return self.service(now_ms);
    }
    fn readFn(ptr: *anyopaque, buf: []u8) Error!usize {
        const self: *Tcp = @ptrCast(@alignCast(ptr));
        return self.read(buf);
    }
    fn writeFn(ptr: *anyopaque, data: []const u8) Error!usize {
        const self: *Tcp = @ptrCast(@alignCast(ptr));
        return self.write(data);
    }
    fn closeFn(ptr: *anyopaque) void {
        const self: *Tcp = @ptrCast(@alignCast(ptr));
        self.close();
    }
    fn fdFn(ptr: *anyopaque) ?posix.fd_t {
        const self: *Tcp = @ptrCast(@alignCast(ptr));
        return self.getFd();
    }
    fn stateFn(ptr: *anyopaque) State {
        const self: *Tcp = @ptrCast(@alignCast(ptr));
        return self.getState();
    }
    fn reasonFn(ptr: *anyopaque) Reason {
        const self: *Tcp = @ptrCast(@alignCast(ptr));
        return self.getReason();
    }
};

/// A transport over two in-memory buffers, for tests and for the loop's own
/// harness: the MQTT client can be driven through a whole session without a
/// network stack.
pub const Loopback = struct {
    /// Bytes the client reads (server → client).
    rx: [8192]u8 = [_]u8{0} ** 8192,
    rx_len: usize = 0,
    /// Bytes the client wrote (client → server).
    tx: [8192]u8 = [_]u8{0} ** 8192,
    tx_len: usize = 0,
    st: State = .ready,
    why: Reason = .none,
    /// Caps the next writes, to exercise a full socket buffer.
    write_limit: usize = 0,
    reads: usize = 0,
    writes: usize = 0,

    pub fn feed(self: *Loopback, data: []const u8) void {
        std.debug.assert(self.rx_len + data.len <= self.rx.len);
        @memcpy(self.rx[self.rx_len..][0..data.len], data);
        self.rx_len += data.len;
    }

    /// Consumes the first `n` written bytes, as a broker's ack would.
    fn takeTx(self: *Loopback, n: usize) void {
        std.debug.assert(n <= self.tx_len);
        const rest = self.tx_len - n;
        std.mem.copyForwards(u8, self.tx[0..rest], self.tx[n..self.tx_len]);
        self.tx_len = rest;
    }

    fn serviceFn(ptr: *anyopaque, _: i64) State {
        const self: *Loopback = @ptrCast(@alignCast(ptr));
        return self.st;
    }
    fn readFn(ptr: *anyopaque, buf: []u8) Error!usize {
        const self: *Loopback = @ptrCast(@alignCast(ptr));
        self.reads += 1;
        if (self.st == .failed) return Error.Failed;
        if (self.st != .ready) return Error.WouldBlock;
        const n = @min(buf.len, self.rx_len);
        if (n == 0) return Error.WouldBlock;
        @memcpy(buf[0..n], self.rx[0..n]);
        std.mem.copyForwards(u8, self.rx[0..self.rx_len - n], self.rx[n..self.rx_len]);
        self.rx_len -= n;
        return n;
    }
    fn writeFn(ptr: *anyopaque, data: []const u8) Error!usize {
        const self: *Loopback = @ptrCast(@alignCast(ptr));
        self.writes += 1;
        if (self.st == .failed) return Error.Failed;
        if (self.st != .ready) return Error.WouldBlock;
        var n = data.len;
        if (self.write_limit != 0) n = @min(n, self.write_limit);
        if (self.tx_len + n > self.tx.len) n = self.tx.len - self.tx_len;
        @memcpy(self.tx[self.tx_len..][0..n], data[0..n]);
        self.tx_len += n;
        return n;
    }
    fn closeFn(ptr: *anyopaque) void {
        const self: *Loopback = @ptrCast(@alignCast(ptr));
        self.st = .idle;
    }
    fn fdFn(ptr: *anyopaque) ?posix.fd_t {
        _ = ptr;
        return null;
    }
    fn stateFn(ptr: *anyopaque) State {
        const self: *Loopback = @ptrCast(@alignCast(ptr));
        return self.st;
    }
    fn reasonFn(ptr: *anyopaque) Reason {
        const self: *Loopback = @ptrCast(@alignCast(ptr));
        return self.why;
    }

    pub fn transport(self: *Loopback) tr.Transport {
        return .{
            .ptr = @ptrCast(self),
            .service = serviceFn,
            .read = readFn,
            .write = writeFn,
            .close = closeFn,
            .fd = fdFn,
            .state = stateFn,
            .reason = reasonFn,
        };
    }
};
