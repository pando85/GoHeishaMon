/// Tests for the TCP endpoint against a real kernel socket.
///
/// The loopback and pair-based tests elsewhere drive the state machine without
/// touching the network stack, which is what makes them deterministic. That also
/// means they never hand an address to the kernel, and an address encoded with the
/// wrong byte order is invisible until the daemon runs on the device: a family
/// written as one byte is EAFNOSUPPORT on big-endian MIPS, and an address written as
/// a host-order `u32` connects to a scrambled host on little-endian x86. These tests
/// close that gap by binding a listener and connecting to it for real.
///
/// Assertions about byte layout read the fields back as the target's own types rather
/// than comparing fixed offsets, so one test is meaningful on both endiannesses.

const std = @import("std");
const cfg = @import("test_cfg");
const linux = std.os.linux;
const posix = std.posix;
const testing = std.testing;
const net = @import("net");

const socket = net.socket;
const dns = net.dns;
const tr = net.transport;

const Tcp = socket.Tcp;

/// Binds a listening socket on the loopback and keeps the port the kernel chose, so
/// the tests need no free-port coordination.
const Listener = struct {
    fd: posix.fd_t,
    port: u16,

    fn open() !Listener {
        const rc = linux.socket(linux.AF.INET, linux.SOCK.STREAM | linux.SOCK.CLOEXEC, 0);
        try testing.expectEqual(linux.E.SUCCESS, linux.errno(rc));
        const fd: posix.fd_t = @intCast(rc);

        var buf: [28]u8 align(4) = undefined;
        const len = (dns.Addr{ .v4 = .{ 127, 0, 0, 1 } }).fillSockaddr(&buf, 0).?;
        if (linux.errno(linux.bind(fd, @ptrCast(&buf), @intCast(len))) != .SUCCESS) {
            _ = linux.close(fd);
            return error.BindFailed;
        }

        var stored: [16]u8 align(@alignOf(posix.sockaddr)) = undefined;
        var stored_len: linux.socklen_t = stored.len;
        if (linux.errno(linux.getsockname(fd, @ptrCast(&stored), &stored_len)) != .SUCCESS) {
            _ = linux.close(fd);
            return error.NameFailed;
        }
        if (linux.errno(linux.listen(fd, 4)) != .SUCCESS) {
            _ = linux.close(fd);
            return error.ListenFailed;
        }
        // sin_port is network order: first octet first, whatever the host is.
        return .{ .fd = fd, .port = (@as(u16, stored[2]) << 8) | stored[3] };
    }

    /// Waits for and takes the next connection, so a test cannot lose the peer.
    fn accept(self: *const Listener) !posix.fd_t {
        var pfd = [1]linux.pollfd{.{ .fd = self.fd, .events = linux.POLL.IN, .revents = 0 }};
        _ = linux.poll(&pfd, 1, 2000);
        const rc = linux.accept(self.fd, null, null);
        if (linux.errno(rc) != .SUCCESS) return error.AcceptFailed;
        return @intCast(rc);
    }

    fn close(self: *const Listener) void {
        _ = linux.close(self.fd);
    }
};

/// Writes through the loopback peer's descriptor: `std.posix` has no blocking write
/// helper in this Zig, and the test wants the kernel's own call.
fn writeAll(fd: posix.fd_t, data: []const u8) !void {
    var off: usize = 0;
    while (off < data.len) {
        const rc = linux.write(fd, data.ptr + off, data.len - off);
        try testing.expectEqual(linux.E.SUCCESS, linux.errno(rc));
        const n: usize = @intCast(rc);
        if (n == 0) return error.WriteFailed;
        off += n;
    }
}

test "sockaddr bytes read back as the family, port and address they claim" {
    var buf: [28]u8 align(4) = undefined;

    const FamilyPortAddr = extern struct {
        family: u16,
        port: [2]u8,
        addr: [4]u8,
    };
    const V6Layout = extern struct {
        family: u16,
        port: [2]u8,
        flow: u32,
        addr: [16]u8,
    };

    const v4_len = (dns.Addr{ .v4 = .{ 203, 0, 113, 7 } }).fillSockaddr(&buf, 8883).?;
    try testing.expectEqual(@as(usize, 16), v4_len);
    const sa: *align(1) const FamilyPortAddr = @ptrCast(&buf);
    try testing.expectEqual(@as(u16, linux.AF.INET), sa.family);
    try testing.expectEqual(@as(u8, 8883 >> 8), sa.port[0]);
    try testing.expectEqual(@as(u8, 8883 & 0xFF), sa.port[1]);
    try testing.expectEqualSlices(u8, &[_]u8{ 203, 0, 113, 7 }, &sa.addr);

    const v6_len = (dns.Addr{ .v6 = .{
        0xFE, 0x80, 0, 0, 0, 0, 0, 0,
        0,    0,    0, 0, 0, 0, 0, 1,
    } }).fillSockaddr(&buf, 1883).?;
    try testing.expectEqual(@as(usize, 28), v6_len);
    const sa6: *align(1) const V6Layout = @ptrCast(&buf);
    try testing.expectEqual(@as(u16, linux.AF.INET6), sa6.family);
    try testing.expectEqual(@as(u8, 1883 >> 8), sa6.port[0]);
    try testing.expectEqual(@as(u8, 1883 & 0xFF), sa6.port[1]);
    try testing.expectEqual(@as(u32, 0), sa6.flow);
    try testing.expectEqual(@as(u8, 0xFE), sa6.addr[0]);
    try testing.expectEqual(@as(u8, 0x01), sa6.addr[15]);
}

test "an endpoint too large for the buffer is refused, not truncated" {
    var buf: [16]u8 align(4) = undefined;
    try testing.expectEqual(@as(usize, 16), (dns.Addr{ .v4 = .{ 1, 1, 1, 1 } }).fillSockaddr(&buf, 53).?);
    try testing.expect((dns.Addr{ .v6 = .{0} ** 16 }).fillSockaddr(&buf, 53) == null);
}

test "a TCP endpoint connects to a real listener and moves bytes both ways" {
    var srv = try Listener.open();
    defer srv.close();

    var client = Tcp.init(.{ .v4 = .{ .ip = .{ 127, 0, 0, 1 }, .port = srv.port } }, .{});
    defer client.close();
    try testing.expect(client.start(1_000));

    // Settle the handshake by service(), with no sleeping and no assumption about
    // how quickly the loopback completes: a few iterations is all it takes anywhere.
    var guard: usize = 0;
    while (client.service(1_000 + @as(i64, @intCast(guard))) != .ready and guard < 50) : (guard += 1) {}
    try testing.expectEqual(tr.State.ready, client.getState());

    const peer = try srv.accept();
    defer _ = linux.close(peer);

    try testing.expectEqual(@as(usize, 5), try client.write("hello"));
    var from_client: [5]u8 = undefined;
    try testing.expectEqual(@as(usize, 5), try posix.read(peer, &from_client));
    try testing.expectEqualStrings("hello", &from_client);

    try writeAll(peer, "ack");
    var to_client: [3]u8 = undefined;
    var n: usize = 0;
    guard = 0;
    while (n == 0 and guard < 50) : (guard += 1) {
        if (client.service(2_000 + @as(i64, @intCast(guard))) != .ready) return error.LostPeer;
        n = client.read(&to_client) catch |err| switch (err) {
            tr.Error.WouldBlock => 0,
            else => return err,
        };
    }
    try testing.expectEqual(@as(usize, 3), n);
    try testing.expectEqualStrings("ack", to_client[0..n]);
}

/// Reads back an integer socket option as the kernel holds it.
fn sockOpt(fd: posix.fd_t, level: i32, opt: u32) !i32 {
    var v: i32 = 0;
    var len: posix.socklen_t = @sizeOf(i32);
    if (linux.errno(linux.getsockopt(fd, level, opt, @ptrCast(&v), &len)) != .SUCCESS) return error.GetSockOpt;
    return v;
}

test "the TCP socket carries the kernel keepalive and user timeout backstop" {
    var srv = try Listener.open();
    defer srv.close();

    var client = Tcp.init(.{ .v4 = .{ .ip = .{ 127, 0, 0, 1 }, .port = srv.port } }, .{});
    defer client.close();
    try testing.expect(client.start(1_000));
    const fd = client.getFd().?;
    const o = socket.Options{};
    try testing.expect(try sockOpt(fd, linux.SOL.SOCKET, linux.SO.KEEPALIVE) != 0);
    try testing.expectEqual(o.keepidle_s, try sockOpt(fd, linux.IPPROTO.TCP, linux.TCP.KEEPIDLE));
    try testing.expectEqual(o.keepintvl_s, try sockOpt(fd, linux.IPPROTO.TCP, linux.TCP.KEEPINTVL));
    try testing.expectEqual(o.keepcnt, try sockOpt(fd, linux.IPPROTO.TCP, linux.TCP.KEEPCNT));
    try testing.expectEqual(@as(i32, @intCast(o.user_timeout_ms)), try sockOpt(fd, linux.IPPROTO.TCP, linux.TCP.USER_TIMEOUT));
}

test "connecting to a port with no listener fails instead of hanging" {
    var srv = try Listener.open();
    const dead_port = srv.port + 1; // bound once, so nothing accepts there
    srv.close();

    var client = Tcp.init(.{ .v4 = .{ .ip = .{ 127, 0, 0, 1 }, .port = dead_port } }, .{});
    defer client.close();
    try testing.expect(client.start(1_000));

    var guard: usize = 0;
    var st = client.service(1_000);
    while (st != .failed and guard < 200) : (guard += 1) st = client.service(1_000 + @as(i64, @intCast(guard)));
    try testing.expectEqual(tr.State.failed, st);
    // The reason comes from SO_ERROR, which is the difference between "refused" and
    // "no route": the daemon backs off on both, but only one is worth a warning.
    //
    // `SO_ERROR` is read out of a buffer, not returned as the syscall's errno, so
    // qemu-user passes the host's ECONNREFUSED (111) where a MIPS kernel would report
    // 146. The mapping is asserted on the host; under the emulator only the outcome
    // (failed, not hung) is meaningful.
    if (cfg.native_run) try testing.expectEqual(tr.Reason.conn_refused, client.getReason());
}
