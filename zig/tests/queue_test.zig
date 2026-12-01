/// Tests for the command queue state machine.

const std = @import("std");
const protocol = @import("protocol");
const q = protocol.queue;

var fake_time: i64 = 0;

fn fakeClockNow() i64 {
    return fake_time;
}

test "queue basic enqueue and dequeue" {
    fake_time = 0;
    const clock = q.Clock{ .now_ms = fakeClockNow };
    var queue = q.CommandQueue.init(clock);

    try std.testing.expect(queue.isEmpty());
    try std.testing.expectEqual(@as(usize, 0), queue.len());

    // Enqueue a command
    try queue.enqueue(&.{ 0xF1, 0x6C, 0x01, 0x10, 0x01 });
    try std.testing.expectEqual(@as(usize, 1), queue.len());
    try std.testing.expect(!queue.isEmpty());

    // Dequeue it
    const cmd = queue.dequeue();
    try std.testing.expect(cmd != null);
    try std.testing.expectEqual(@as(usize, 5), cmd.?.len);
    try std.testing.expectEqual(@as(u8, 0xF1), cmd.?[0]);

    try std.testing.expect(queue.isEmpty());
}

test "queue FIFO order" {
    fake_time = 0;
    const clock = q.Clock{ .now_ms = fakeClockNow };
    var queue = q.CommandQueue.init(clock);

    try queue.enqueue(&.{1});
    try queue.enqueue(&.{2});
    try queue.enqueue(&.{3});

    const cmd1 = queue.dequeue();
    try std.testing.expectEqual(@as(u8, 1), cmd1.?[0]);

    const cmd2 = queue.dequeue();
    try std.testing.expectEqual(@as(u8, 2), cmd2.?[0]);

    const cmd3 = queue.dequeue();
    try std.testing.expectEqual(@as(u8, 3), cmd3.?[0]);

    try std.testing.expect(queue.dequeue() == null);
}

test "queue expiry" {
    fake_time = 0;
    const clock = q.Clock{ .now_ms = fakeClockNow };
    var queue = q.CommandQueue.init(clock);

    try queue.enqueue(&.{1});
    try queue.enqueue(&.{2});

    // Advance time past TTL
    fake_time = q.COMMAND_TTL_MS + 1;

    // Dequeue should expire old commands
    const cmd = queue.dequeue();
    try std.testing.expect(cmd == null);
    try std.testing.expect(queue.isEmpty());
}

test "queue partial expiry" {
    fake_time = 0;
    const clock = q.Clock{ .now_ms = fakeClockNow };
    var queue = q.CommandQueue.init(clock);

    try queue.enqueue(&.{1}); // at t=0

    fake_time = 60_000; // 60 seconds
    try queue.enqueue(&.{2}); // at t=60s

    fake_time = 120_500; // 120.5 seconds
    // First command should expire (120.5s > 120s TTL)
    // Second command should still be valid (60.5s < 120s TTL)
    const cmd = queue.dequeue();
    try std.testing.expect(cmd != null);
    try std.testing.expectEqual(@as(u8, 2), cmd.?[0]);

    try std.testing.expect(queue.dequeue() == null);
}

test "queue full rejection" {
    fake_time = 0;
    const clock = q.Clock{ .now_ms = fakeClockNow };
    var queue = q.CommandQueue.init(clock);

    // Fill the queue
    for (0..q.MAX_QUEUED_COMMANDS) |i| {
        try queue.enqueue(&.{@intCast(i & 0xFF)});
    }

    try std.testing.expect(queue.isFull());
    try std.testing.expectEqual(@as(usize, q.MAX_QUEUED_COMMANDS), queue.len());

    // Next enqueue should fail
    const result = queue.enqueue(&.{0xFF});
    try std.testing.expectError(q.QueueError.QueueFull, result);
}

test "queue empty input rejection" {
    fake_time = 0;
    const clock = q.Clock{ .now_ms = fakeClockNow };
    var queue = q.CommandQueue.init(clock);

    const result = queue.enqueue(&.{});
    try std.testing.expectError(q.QueueError.EmptyInput, result);
}

test "queue peek does not remove" {
    fake_time = 0;
    const clock = q.Clock{ .now_ms = fakeClockNow };
    var queue = q.CommandQueue.init(clock);

    try queue.enqueue(&.{42});

    const peeked = queue.peek();
    try std.testing.expect(peeked != null);
    try std.testing.expectEqual(@as(u8, 42), peeked.?[0]);

    // Still there
    try std.testing.expectEqual(@as(usize, 1), queue.len());

    const dequeued = queue.dequeue();
    try std.testing.expectEqual(@as(u8, 42), dequeued.?[0]);

    try std.testing.expect(queue.isEmpty());
}
