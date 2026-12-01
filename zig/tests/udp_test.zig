/// Tests for the resolver's datagram socket (`net/udp.zig`).
///
/// These do touch the loopback interface, because the point of the file is that
/// a connected UDP socket — and not the caller's bookkeeping — is what makes the
/// peer and the rotation honest. No name server has to be running: the tests bind
/// their own.

const std = @import("std");
const udp = @import("net").udp;
const dns = @import("net").dns;
const linux = std.os.linux;

const testing = std.testing;
const AddrBuf = udp.AddrBuf;

fn sockaddrOf(ip: dns.Addr, port: u16, buf: *AddrBuf) usize {
    return buf.fill(ip, port) orelse unreachable;
}

test "the first send connects the socket and a rotation reconnects it" {
    var sock = udp.Socket{};
    defer sock.close();
    try testing.expectEqual(@as(i32, -1), sock.descriptor());

    var a: AddrBuf = .{};
    const a_len = sockaddrOf(.{ .v4 = .{ 127, 0, 0, 1 } }, 5354, &a);
    var b: AddrBuf = .{};
    const b_len = sockaddrOf(.{ .v4 = .{ 127, 0, 0, 2 } }, 5354, &b);

    // Nothing has to be listening: what matters is that a descriptor exists and is
    // pointed at the first server, then at the second.
    const tp = sock.transport();
    _ = tp.send_to(tp.ptr, "query", &a.bytes, a_len);
    const fd = sock.descriptor();
    try testing.expect(fd >= 0);
    try testing.expectEqual(a_len, sock.peer_len);

    _ = tp.send_to(tp.ptr, "query", &b.bytes, b_len);
    try testing.expectEqual(b_len, sock.peer_len);
    try testing.expectEqual(fd, sock.descriptor()); // re-connected in place
}

test "a socket with no descriptor reports nothing readable" {
    var sock = udp.Socket{};
    defer sock.close();
    const tp = sock.transport();
    var addr: AddrBuf = .{};
    const len = sockaddrOf(.{ .v4 = .{ 127, 0, 0, 1 } }, 53, &addr);
    var sink: [16]u8 = undefined;
    try testing.expectEqual(@as(usize, 0), tp.recv_from(tp.ptr, &sink));
    try testing.expectEqual(@as(i32, -1), tp.fd(tp.ptr));
    // A malformed request is refused rather than dialled blindly.
    try testing.expect(!tp.send_to(tp.ptr, "x", &addr.bytes, 0));
    try testing.expect(!tp.send_to(tp.ptr, "", &addr.bytes, len));
    try testing.expectEqual(@as(i32, -1), sock.descriptor());
}

test "a datagram reaches the server and the reply comes back" {
    var client = udp.Socket{};
    defer client.close();

    // A stand-in name server on the loopback, on a port the kernel chooses.
    const srv = linux.socket(linux.AF.INET, linux.SOCK.DGRAM | linux.SOCK.CLOEXEC, 0);
    try testing.expectEqual(linux.E.SUCCESS, linux.errno(srv));
    const srv_fd: std.posix.fd_t = @intCast(srv);
    defer _ = linux.close(srv_fd);

    var bind_addr: AddrBuf = .{};
    const bind_len = sockaddrOf(.{ .v4 = .{ 127, 0, 0, 1 } }, 0, &bind_addr);
    const bound = linux.bind(srv_fd, bind_addr.sockaddr(), @intCast(bind_len));
    try testing.expectEqual(linux.E.SUCCESS, linux.errno(bound));

    var stored: AddrBuf = .{};
    var stored_len: linux.socklen_t = stored.bytes.len;
    const named = linux.getsockname(srv_fd, @ptrCast(&stored), &stored_len);
    try testing.expectEqual(linux.E.SUCCESS, linux.errno(named));
    const port = std.mem.readInt(u16, stored.bytes[2..4], .big);
    try testing.expect(port != 0);

    try client.useServer(.{ .addr = .{ .v4 = .{ 127, 0, 0, 1 } }, .port = port });
    const tp = client.transport();
    var query_addr: AddrBuf = .{};
    const query_len = sockaddrOf(.{ .v4 = .{ 127, 0, 0, 1 } }, port, &query_addr);
    try testing.expect(tp.send_to(tp.ptr, "ping", &query_addr.bytes, query_len));

    // The server sees the datagram with the client's address as its source, which
    // is what the connected socket filters on.
    var from: AddrBuf = .{};
    var from_len: linux.socklen_t = from.bytes.len;
    var rx: [16]u8 = undefined;
    const n = linux.recvfrom(srv_fd, &rx, rx.len, 0, @ptrCast(&from), &from_len);
    try testing.expectEqual(linux.E.SUCCESS, linux.errno(n));
    try testing.expectEqual(@as(usize, 4), @as(usize, @intCast(n)));
    try testing.expectEqual(std.mem.order(u8, "ping", rx[0..4]), .eq);
    const replied = linux.sendto(srv_fd, "pong", 4, 0, from.sockaddr(), @intCast(from_len));
    try testing.expectEqual(linux.E.SUCCESS, linux.errno(replied));

    var got: [16]u8 = undefined;
    var wait: usize = 0;
    while (wait < 50) : (wait += 1) {
        const r = tp.recv_from(tp.ptr, &got);
        if (r != 0) {
            try testing.expectEqualStrings("pong", got[0..r]);
            break;
        }
        var pfd = [1]linux.pollfd{.{ .fd = client.descriptor(), .events = linux.POLL.IN, .revents = 0 }};
        _ = linux.poll(&pfd, 1, 20);
    } else return error.Fail;

    // The queue is drained: the resolver's next call reads nothing rather than the
    // same datagram twice.
    try testing.expectEqual(@as(usize, 0), tp.recv_from(tp.ptr, &got));
}

test "closing is idempotent and a fresh send starts over" {
    var sock = udp.Socket{};
    try sock.useServer(.{ .addr = .{ .v4 = .{ 127, 0, 0, 53 } }, .port = 5353 });
    try testing.expect(sock.fd != null);
    sock.close();
    try testing.expectEqual(@as(i32, -1), sock.descriptor());
    sock.close(); // must not touch a closed descriptor
    try sock.useServer(.{ .addr = .{ .v4 = .{ 127, 0, 0, 53 } }, .port = 5353 });
    try testing.expect(sock.fd != null);
    sock.close();
}
