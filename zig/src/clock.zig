/// Monotonic clock source with an injectable implementation.
///
/// All service-layer deadlines are computed from a single monotonic sample
/// taken once per event-loop iteration, so no two subsystems can disagree
/// about "now" and a clock read can never block the serial path.
///
/// CLOCK_MONOTONIC exists since Linux 2.6.19 and needs no RTC, which matters
/// on the CZ-TAW1B (kernel 3.14, no battery-backed clock).
const std = @import("std");

pub const Source = struct {
    ptr: *anyopaque,
    now_ms: *const fn (ptr: *anyopaque) i64,
};

/// Clock sample for the current loop iteration. Refreshed by `sample`.
///
/// The P2 `queue.CommandQueue` takes a context-free function pointer, so the
/// loop publishes its sample here instead of carrying a `Source` into the
/// queue. Nothing else should read this.
pub var sample_ms: i64 = 0;

/// Adapter for `queue.Clock.now_ms`.
pub fn queueNowMs() i64 {
    return sample_ms;
}

/// Reads the monotonic clock and stores it as the current sample.
pub fn sample(source: Source) i64 {
    sample_ms = source.now_ms(source.ptr);
    return sample_ms;
}

/// System monotonic clock, backed by clock_gettime(2).
pub const System = struct {
    /// nanoseconds since an unspecified boot-relative epoch
    ns: i64 = 0,

    pub fn nowMs(self: *System) i64 {
        self.update();
        return @divTrunc(self.ns, 1_000_000);
    }

    pub fn update(self: *System) void {
        var ts: std.c.timespec = undefined;
        // CLOCK_MONOTONIC cannot fail on any Linux we target; a failure would
        // mean the vDSO/syscall is gone, which is a fatal environment error.
        if (std.c.clock_gettime(.MONOTONIC, &ts) != 0) @panic("clock_gettime(MONOTONIC) failed");
        self.ns = @as(i64, @intCast(ts.sec)) * 1_000_000_000 + @as(i64, @intCast(ts.nsec));
    }

    pub fn source(self: *System) Source {
        return .{ .ptr = @ptrCast(self), .now_ms = readMs };
    }

    fn readMs(ptr: *anyopaque) i64 {
        const self: *System = @ptrCast(@alignCast(ptr));
        return self.nowMs();
    }
};

/// Fixed clock for tests.
pub const Fake = struct {
    ms: i64 = 0,

    pub fn source(self: *Fake) Source {
        return .{ .ptr = @ptrCast(self), .now_ms = readMs };
    }

    pub fn advance(self: *Fake, delta_ms: i64) void {
        self.ms += delta_ms;
    }

    fn readMs(ptr: *anyopaque) i64 {
        const self: *Fake = @ptrCast(@alignCast(ptr));
        return self.ms;
    }
};

test "fake clock advances and samples" {
    var f = Fake{ .ms = 1_000 };
    const src = f.source();
    try std.testing.expectEqual(@as(i64, 1_000), sample(src));
    try std.testing.expectEqual(@as(i64, 1_000), sample_ms);
    f.advance(500);
    try std.testing.expectEqual(@as(i64, 1_500), sample(src));
    try std.testing.expectEqual(@as(i64, 1_500), queueNowMs());
}

test "system clock is monotonic" {
    var s = System{};
    const a = s.nowMs();
    const b = s.nowMs();
    try std.testing.expect(b >= a);
}
