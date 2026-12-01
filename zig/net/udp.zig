/// One non-blocking UDP socket for the DNS resolver.
///
/// The resolver is written against `dns.Udp`, a send-to / receive-from vtable,
/// because it must never own a blocking socket (CE-012). This is the socket
/// behind that vtable, and it is *connected* to the server it is asking, which
/// is what makes a reply's origin trustworthy: the kernel discards anything from
/// another source before the resolver sees it, so the only checks the resolver
/// has to make are the transaction ID and the question section (CE-016).
///
/// A connected datagram socket refuses `sendto()` with a destination, so the
/// address the resolver passes in is used as the *peer* instead: the first send
/// connects, and a server rotation reconnects. That is also why `reset` has
/// nothing to do — rotation shows up as a different destination.
const std = @import("std");
const dns = @import("dns.zig");
const linux = std.os.linux;

/// `sockaddr_in6` is 28 bytes, which is the largest peer this can hold. It is
/// aligned like a `sockaddr` because the kernel calls take a pointer to one.
pub const MAX_SOCKADDR: usize = 28;

pub const AddrBuf = extern struct {
    bytes: [MAX_SOCKADDR]u8 align(@alignOf(linux.sockaddr)) = [_]u8{0} ** MAX_SOCKADDR,

    /// Writes the sockaddr bytes for `addr:port`, returning how many are used.
    pub fn fill(self: *AddrBuf, addr: dns.Addr, port: u16) ?usize {
        return addr.fillSockaddr(&self.bytes, port);
    }

    /// The same bytes as the type the syscalls want.
    pub fn sockaddr(self: *const AddrBuf) *const linux.sockaddr {
        return @ptrCast(&self.bytes);
    }
};

pub const Error = error{
    SocketFailed,
    ConnectFailed,
};

pub const Socket = struct {
    fd: ?std.posix.fd_t = null,
    /// Peer the descriptor is currently connected to, as sockaddr bytes.
    peer: AddrBuf = .{},
    peer_len: usize = 0,
    /// The descriptor's address family, taken from the peer it was last pointed
    /// at: a socket cannot change family, so a v4 to v6 rotation closes it.
    family: u32 = linux.AF.INET,

    pub fn close(self: *Socket) void {
        const fd = self.fd orelse return;
        _ = linux.close(fd);
        self.fd = null;
        self.peer_len = 0;
    }

    /// The descriptor to poll, or -1 while the socket does not exist yet.
    pub fn descriptor(self: *const Socket) i32 {
        return self.fd orelse -1;
    }

    /// Points the socket at `server`, creating or reconnecting as needed.
    pub fn useServer(self: *Socket, server: dns.Server) Error!void {
        var buf: AddrBuf = .{};
        const len = buf.fill(server.addr, server.port) orelse return Error.ConnectFailed;
        self.connectTo(buf.bytes[0..len]) catch return Error.ConnectFailed;
    }

    /// The descriptor for `dst`, reconnected or re-created when the peer changed.
    fn connectTo(self: *Socket, dst: []const u8) Error!void {
        const family: u32 = if (dst.len > 16) linux.AF.INET6 else linux.AF.INET;
        if (self.fd != null and family != self.family) self.close();
        if (self.fd != null and dst.len == self.peer_len and
            std.mem.eql(u8, self.peer.bytes[0..dst.len], dst)) return;

        const fd = try self.ensure(family);
        const rc = linux.connect(fd, asSockaddr(dst), @intCast(dst.len));
        if (linux.errno(rc) != .SUCCESS) {
            // A peer we cannot connect to leaves the descriptor unusable for this
            // server; drop it so the next attempt starts from a clean one.
            self.close();
            return Error.ConnectFailed;
        }
        @memcpy(self.peer.bytes[0..dst.len], dst);
        self.peer_len = dst.len;
    }

    fn ensure(self: *Socket, family: u32) Error!std.posix.fd_t {
        if (self.fd) |fd| return fd;
        const flags = linux.SOCK.DGRAM | linux.SOCK.NONBLOCK | linux.SOCK.CLOEXEC;
        const rc = linux.socket(family, flags, 0);
        if (linux.errno(rc) != .SUCCESS) return Error.SocketFailed;
        const fd: std.posix.fd_t = @intCast(rc);
        self.fd = fd;
        self.family = family;
        return fd;
    }

    /// Adapts this socket to the resolver's transport interface.
    pub fn transport(self: *Socket) dns.Udp {
        return .{
            .ptr = @ptrCast(self),
            .send_to = sendTo,
            .recv_from = recvFrom,
            .fd = descriptorOf,
            .reset = reset,
        };
    }

    /// Connects if needed and sends. False on any failure: the resolver treats
    /// that as a round to retry, with the next server.
    fn sendTo(ptr: *anyopaque, data: []const u8, dst: []const u8, dst_len: usize) bool {
        const self: *Socket = @ptrCast(@alignCast(ptr));
        if (data.len == 0 or dst_len == 0 or dst_len > self.peer.bytes.len) return false;
        self.connectTo(dst[0..dst_len]) catch return false;
        const fd = self.fd orelse return false;
        // No destination argument: the connected peer is the destination, which is
        // the reason the socket is connected.
        const rc = linux.sendto(fd, data.ptr, data.len, 0, null, 0);
        return linux.errno(rc) == .SUCCESS;
    }

    /// One datagram, or 0 when there is nothing to read. Because the socket is
    /// connected, 0 also covers the hostile case: a reply from a source that is
    /// not the server never reaches this buffer.
    fn recvFrom(ptr: *anyopaque, buf: []u8) usize {
        const self: *Socket = @ptrCast(@alignCast(ptr));
        const fd = self.fd orelse return 0;
        if (buf.len == 0) return 0;
        const rc = linux.recvfrom(fd, buf.ptr, buf.len, 0, null, null);
        if (linux.errno(rc) != .SUCCESS) return 0; // EAGAIN, or ECONNREFUSED from an ICMP error
        return @intCast(rc);
    }

    fn descriptorOf(ptr: *anyopaque) i32 {
        const self: *Socket = @ptrCast(@alignCast(ptr));
        return self.descriptor();
    }

    /// Nothing to forget: the resolver only wants its buffers cleared, and a
    /// server change shows up as a different destination on the next send.
    fn reset(ptr: *anyopaque) void {
        _ = ptr;
    }
};

/// The resolver hands over raw sockaddr bytes; the kernel wants them typed. The
/// buffer they came from is an `AddrBuf`, so the alignment assertion holds.
fn asSockaddr(bytes: []const u8) *const linux.sockaddr {
    return @ptrCast(@alignCast(bytes.ptr));
}
