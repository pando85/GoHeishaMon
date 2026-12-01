/// Bounded FIFO command queue with expiry.
///
/// Pure state machine with injectable clock for testing.
/// - Maximum 256 commands
/// - Expiry: 120 seconds (commands older than this are discarded)
/// - No replay after expiry or ambiguous write
/// - Commands are deliberately ephemeral: replaying a heating command
///   hours after the requester sent it would be unsafe.

const std = @import("std");

pub const MAX_QUEUED_COMMANDS: usize = 256;
pub const COMMAND_TTL_MS: i64 = 120 * 1000; // 120 seconds in milliseconds

pub const QueueError = error{
    QueueFull,
    EmptyInput,
};

/// A queued command with its enqueue timestamp.
pub const QueuedCommand = struct {
    data: []const u8,
    queued_at_ms: i64,
};

/// Clock interface for injectable time.
pub const Clock = struct {
    now_ms: *const fn () i64,
};

/// FIFO command queue with bounded capacity and TTL expiry.
pub const CommandQueue = struct {
    commands: [MAX_QUEUED_COMMANDS]QueuedCommand,
    /// Storage for command data (each command can be up to 110 bytes).
    storage: [MAX_QUEUED_COMMANDS][110]u8,
    lengths: [MAX_QUEUED_COMMANDS]usize,
    head: usize,
    tail: usize,
    count: usize,
    clock: Clock,

    pub fn init(clock: Clock) CommandQueue {
        var q: CommandQueue = .{
            .commands = undefined,
            .storage = undefined,
            .lengths = undefined,
            .head = 0,
            .tail = 0,
            .count = 0,
            .clock = clock,
        };
        @memset(&q.lengths, 0);
        return q;
    }

    /// Enqueue a command. Returns error if queue is full or input is empty.
    /// The command bytes are copied into the queue's internal storage.
    pub fn enqueue(self: *CommandQueue, data: []const u8) QueueError!void {
        if (data.len == 0) return QueueError.EmptyInput;
        if (self.count >= MAX_QUEUED_COMMANDS) return QueueError.QueueFull;

        const now = (self.clock.now_ms)();
        const idx = self.tail;

        // Copy data into storage
        const copy_len = @min(data.len, 110);
        @memcpy(self.storage[idx][0..copy_len], data[0..copy_len]);
        self.lengths[idx] = copy_len;
        self.commands[idx] = .{
            .data = self.storage[idx][0..copy_len],
            .queued_at_ms = now,
        };

        self.tail = (self.tail + 1) % MAX_QUEUED_COMMANDS;
        self.count += 1;
    }

    /// Expire old commands from the head of the queue.
    /// Returns the number of commands expired.
    pub fn expireOld(self: *CommandQueue) usize {
        const now = (self.clock.now_ms)();
        var expired: usize = 0;
        while (self.count > 0) {
            const cmd = &self.commands[self.head];
            if (now - cmd.queued_at_ms >= COMMAND_TTL_MS) {
                self.lengths[self.head] = 0;
                self.head = (self.head + 1) % MAX_QUEUED_COMMANDS;
                self.count -= 1;
                expired += 1;
            } else {
                break;
            }
        }
        return expired;
    }

    /// Dequeue the next non-expired command.
    /// First expires old commands, then returns the head if any remain.
    /// Returns null if queue is empty after expiry.
    pub fn dequeue(self: *CommandQueue) ?[]const u8 {
        _ = self.expireOld();
        if (self.count == 0) return null;

        const idx = self.head;
        const cmd = self.commands[idx];
        self.lengths[idx] = 0;
        self.head = (self.head + 1) % MAX_QUEUED_COMMANDS;
        self.count -= 1;
        return cmd.data;
    }

    /// Peek at the next command without removing it.
    /// First expires old commands.
    pub fn peek(self: *CommandQueue) ?[]const u8 {
        _ = self.expireOld();
        if (self.count == 0) return null;
        return self.commands[self.head].data;
    }

    /// Drops the head without sending it. Paired with `peek` for the caller that
    /// has to decide whether the peeked command may be discarded: after a write
    /// whose outcome is ambiguous, the command is consumed here rather than
    /// replayed.
    pub fn consume(self: *CommandQueue) ?[]const u8 {
        if (self.count == 0) return null;
        const idx = self.head;
        const data = self.commands[idx].data;
        self.lengths[idx] = 0;
        self.head = (self.head + 1) % MAX_QUEUED_COMMANDS;
        self.count -= 1;
        return data;
    }

    /// Return the current number of commands in the queue.
    pub fn len(self: *const CommandQueue) usize {
        return self.count;
    }

    /// Check if the queue is full.
    pub fn isFull(self: *const CommandQueue) bool {
        return self.count >= MAX_QUEUED_COMMANDS;
    }

    /// Check if the queue is empty.
    pub fn isEmpty(self: *const CommandQueue) bool {
        return self.count == 0;
    }
};
