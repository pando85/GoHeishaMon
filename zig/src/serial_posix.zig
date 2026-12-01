/// POSIX serial transport: raw termios at 9600 8E1, nonblocking.
///
/// Matches what the Go reference uses (`github.com/tarm/serial` with
/// `Baud: 9600, Parity: ParityEven, StopBits: Stop1`), but opens the device
/// with `O_NONBLOCK` so the event loop can poll it instead of blocking a
/// thread in `read`.
///
/// Baud rate handling is architecture specific: on MIPS the classic `termios`
/// struct has no speed fields at all, so the rate is programmed through
/// `TCGETS2`/`TCSETS2` (available since Linux 2.6.19, present on the target's
/// 3.14 kernel). On other architectures the speed lives in `termios`.
///
/// Raw mode plus `O_NONBLOCK` also means `VMIN`/`VTIME` are irrelevant: the
/// kernel returns `EAGAIN` when the input queue is empty, which the link state
/// machine turns into "nothing to do this cycle".
const std = @import("std");
const builtin = @import("builtin");
const serial = @import("serial.zig");

/// The link's error set, widened by what the kernel can actually say. `Device.open` is
/// the only producer.
pub const OpenError = serial.OpenError;

/// The call that failed and what the kernel said about it, e.g. "open:NXIO" or
/// "tcsetattr:Unexpected". Fixed size: the transport is used by a daemon that allocates
/// nothing after startup, and this string only ever exists to be copied into a log line.
pub const Detail = struct {
    buf: [40]u8 = undefined,
    len: usize = 0,

    fn set(self: *Detail, stage: []const u8, reason: []const u8) void {
        self.len = 0;
        self.len = self.put(stage);
        self.len = self.put(":");
        self.len = self.put(reason);
    }

    fn put(self: *Detail, s: []const u8) usize {
        const n = @min(s.len, self.buf.len - self.len);
        @memcpy(self.buf[self.len..][0..n], s);
        return self.len + n;
    }

    pub fn slice(self: *const Detail) []const u8 {
        return self.buf[0..self.len];
    }
};

pub const Settings = struct {
    /// UART settings of the Panasonic IoT connector: 9600 baud, 8 data bits,
    /// even parity, 1 stop bit.
    baud: std.os.linux.speed_t = .B9600,
    parity_even: bool = true,
    stop_bits: u2 = 1,
};

pub const Device = struct {
    fd: std.posix.fd_t,
    path: []const u8,
    settings: Settings = .{},

    /// Opens the device and programs termios. The file descriptor is owned by
    /// the returned value; `close` releases it. `path` must outlive the device
    /// (it comes from the process configuration). `detail` records the call and the reason
    /// when it fails: the error set says what an operator can act on, this says what the
    /// kernel actually answered, and the difference matters exactly when nobody predicted
    /// the failure.
    pub fn openSimple(path: []const u8, settings: Settings) OpenError!Device {
        return openDetail(path, settings, null);
    }

    pub fn openDetail(path: []const u8, settings: Settings, detail: ?*Detail) OpenError!Device {
        const cpath = std.posix.toPosixPath(path) catch |err| return failed(err, "path", detail);
        // The raw call, not `std.posix.openat`: std folds the errnos it has no name for
        // into `error.Unexpected`, which is the one thing worth reporting.
        const rc = std.os.linux.openat(std.os.linux.AT.FDCWD, &cpath, .{
            .ACCMODE = .RDWR,
            .NOCTTY = true,
            .NONBLOCK = true,
            .CLOEXEC = true,
        }, 0);
        const e = std.os.linux.errno(rc);
        if (e != .SUCCESS) return errno_to(e, "open", detail);
        const fd: std.posix.fd_t = @intCast(rc);

        var dev = Device{ .fd = fd, .path = path, .settings = settings };
        dev.configureDevice(detail) catch |err| {
            _ = std.os.linux.close(fd);
            return err;
        };
        return dev;
    }

    /// Maps a kernel errno to a cause, and writes both the call and the errno into `detail`.
    fn errno_to(e: std.os.linux.E, stage: []const u8, detail: ?*Detail) OpenError {
        if (detail) |d| d.set(stage, @tagName(e));
        const tag = @tagName(e);
        if (is(tag, "NOENT") or is(tag, "NXIO") or is(tag, "NODEV") or is(tag, "ISDIR") or is(tag, "NAMETOOLONG")) {
            return error.NoDevice;
        }
        if (is(tag, "PERM") or is(tag, "ACCES")) return error.Permission;
        if (is(tag, "BUSY")) return error.Busy;
        if (is(tag, "NOTTY") or is(tag, "INVAL")) return error.Termios;
        return error.OpenFailed;
    }

    /// The same for a failure that only std's error set knows about.
    fn failed(err: anyerror, stage: []const u8, detail: ?*Detail) OpenError {
        if (detail) |d| d.set(stage, @errorName(err));
        return why(err);
    }

    /// Maps a std error (the termios calls go through `std.posix`, which has already
    /// turned the errno into one of its own names) to a cause. Comparison is by name
    /// rather than a `switch` over the error set because which members exist depends on
    /// the OS module and the target: this file compiles for the host and for
    /// mips-linux-musleabi, and a `switch` correct on one is a compile error on the other.
    /// A name that does not exist simply never matches, and the answer falls back to
    /// `OpenFailed` — which is why the log line carries `Detail` beside it.
    fn why(err: anyerror) OpenError {
        const name = @errorName(err);
        if (is(name, "FileNotFound") or is(name, "NoDevice") or is(name, "IsDir") or is(name, "NameTooLong")) {
            return error.NoDevice;
        }
        if (is(name, "AccessDenied") or is(name, "PermissionDenied")) return error.Permission;
        if (is(name, "DeviceBusy")) return error.Busy;
        if (is(name, "NotATerminal") or is(name, "InvalidArgument")) return error.Termios;
        return error.OpenFailed;
    }

    fn is(a: []const u8, b: []const u8) bool {
        return std.mem.eql(u8, a, b);
    }

    /// Applies `Settings` to the open descriptor.
    fn configureDevice(self: *Device, detail: ?*Detail) OpenError!void {
        if (builtin.target.cpu.arch == .mips) return self.configureMips(detail);
        return self.configureGeneric(detail);
    }

    fn configureGeneric(self: *Device, detail: ?*Detail) OpenError!void {
        // The raw ioctls rather than `std.posix.tcgetattr`/`tcsetattr`, for the same reason
        // `open` above is raw: std only names the errnos it expects here — `.INVAL` is even an
        // `unreachable` — and folds the rest into `error.Unexpected`, which is precisely the
        // thing an operator cannot act on. A hosted runner's devpts has been observed to
        // refuse the set while accepting the get; whether that is ENOTTY, ENODEV or ERESTARTSYS
        // decides what to do about it, and only the kernel can say.
        var t: std.posix.termios = std.mem.zeroes(std.posix.termios);
        const get = std.os.linux.tcgetattr(self.fd, &t);
        const get_e = std.os.linux.errno(get);
        if (get_e != .SUCCESS) return errno_to(get_e, "tcgetattr", detail);

        applyFlags(&t.cflag, self.settings);
        t.iflag = .{};
        t.oflag = .{};
        t.lflag = .{};
        t.ispeed = self.settings.baud;
        t.ospeed = self.settings.baud;

        // `t` carries the `c_cc` array TCGETS filled, so the driver's per-character settings
        // survive; only the flags and the speed are replaced.
        const set = std.os.linux.tcsetattr(self.fd, .NOW, &t);
        const set_e = std.os.linux.errno(set);
        if (set_e != .SUCCESS) return errno_to(set_e, "tcsetattr", detail);
    }

    fn configureMips(self: *Device, detail: ?*Detail) OpenError!void {
        var t: mips.Termios = std.mem.zeroes(mips.Termios);
        const get = std.os.linux.ioctl(self.fd, mips.TCGETS, @intFromPtr(&t));
        const get_e = std.os.linux.errno(get);
        if (get_e != .SUCCESS) return errno_to(get_e, "tcgetattr", detail);

        // Keep the driver's c_cc and line discipline, replace everything that
        // defines the link: 8 data bits, even parity, one stop bit, receiver
        // enabled, no modem lines, raw flow control, 9600 baud.
        const baud: u32 = @intFromEnum(self.settings.baud);
        var cflag: u32 = t.cflag & ~(mips.CSIZE | mips.CSTOPB | mips.PARENB | mips.PARODD | mips.CBAUD);
        cflag |= mips.CS8 | mips.CREAD | mips.CLOCAL | baud;
        if (self.settings.parity_even) cflag |= mips.PARENB;
        if (self.settings.stop_bits == 2) cflag |= mips.CSTOPB;

        t.cflag = cflag;
        t.iflag = 0;
        t.oflag = 0;
        t.lflag = 0;
        t.ispeed = baud;
        t.ospeed = baud;

        const set = std.os.linux.ioctl(self.fd, mips.TCSETS, @intFromPtr(&t));
        const set_e = std.os.linux.errno(set);
        if (set_e != .SUCCESS) return errno_to(set_e, "tcsetattr", detail);
    }

    pub fn close(self: *Device) void {
        if (self.fd >= 0) {
            _ = std.os.linux.close(self.fd);
            self.fd = -1;
        }
    }

    /// Discards data arriving on the device (called right after opening).
    /// This is `tcflush(fd, TCIFLUSH)`: the request is `TCFLSH` with the
    /// TCIFLUSH queue, and only the ioctl number differs per architecture.
    pub fn flushInput(self: *Device) void {
        const req: u32 = if (builtin.target.cpu.arch == .mips) mips.TCFLSH else 0x540B;
        _ = std.os.linux.ioctl(self.fd, req, mips.TCIFLUSH);
    }

    pub fn read(self: *Device, buf: []u8) serial.ReadError!usize {
        if (self.fd < 0 or buf.len == 0) return serial.ReadError.Io;
        const n = std.posix.read(self.fd, buf) catch |err| switch (err) {
            error.WouldBlock => return serial.ReadError.WouldBlock,
            // EIO is what a USB-serial adapter returns once it is gone; every
            // other failure is treated the same way and closes the link.
            else => return serial.ReadError.Io,
        };
        // A non-blocking descriptor reports 0 bytes only at end of file, which
        // for a tty means the peer or the device is gone for good. Go treats
        // `io.EOF` as harmless and waits for the stall timer; treating it as a
        // lost link here reacts immediately and reopens, which is what the
        // stall timer would decide a few seconds later anyway.
        if (n == 0) return serial.ReadError.Io;
        return n;
    }

    pub fn write(self: *Device, data: []const u8) serial.WriteError!usize {
        if (self.fd < 0) return serial.WriteError.Io;
        while (true) {
            const rc = std.os.linux.write(self.fd, data.ptr, data.len);
            switch (std.os.linux.errno(rc)) {
                .SUCCESS => return @intCast(rc),
                .INTR => continue, // interrupted before any byte was transferred
                .AGAIN => return serial.WriteError.WouldBlock,
                else => return serial.WriteError.Io,
            }
        }
    }

    /// Adapts this device to the link state machine's transport interface.
    pub fn transport(self: *Device) serial.Transport {
        return .{
            .ptr = @ptrCast(self),
            .read = transportRead,
            .write = transportWrite,
            .flush = transportFlush,
            .close = transportClose,
        };
    }

    fn transportRead(ptr: *anyopaque, buf: []u8) serial.ReadError!usize {
        const self: *Device = @ptrCast(@alignCast(ptr));
        return self.read(buf);
    }

    fn transportWrite(ptr: *anyopaque, data: []const u8) serial.WriteError!usize {
        const self: *Device = @ptrCast(@alignCast(ptr));
        return self.write(data);
    }

    fn transportFlush(ptr: *anyopaque) void {
        const self: *Device = @ptrCast(@alignCast(ptr));
        self.flushInput();
    }

    fn transportClose(ptr: *anyopaque) void {
        const self: *Device = @ptrCast(@alignCast(ptr));
        self.close();
    }
};

/// MIPS programs the UART through the classic `TCGETS`/`TCSETS` pair, which on
/// this architecture already carries the baud rate: the kernel's
/// `struct mips_ktermios` ends with `c_ispeed`/`c_ospeed`, which is why both
/// musl and `golang.org/x/sys/unix` put the speeds in their MIPS `termios`.
///
/// The struct is spelled out here instead of using `std.os.linux.termios2`
/// because that type follows `c_cc` with `c_line` and sizes `c_cc` with the
/// generic `NCCS`; the MIPS ABI has `c_line` before a 23-entry `c_cc`, so the
/// Zig layout would write the speeds at the wrong offset. Getting this wrong is
/// silent: the ioctl succeeds and the port keeps the old rate.
const mips = struct {
    const NCCS: usize = 23;

    const Termios = extern struct {
        iflag: u32,
        oflag: u32,
        cflag: u32,
        lflag: u32,
        line: u8,
        cc: [NCCS]u8,
        ispeed: u32,
        ospeed: u32,
    };

    // arch/mips/include/uapi/asm/ioctls.h
    const TCGETS: u32 = 0x540D;
    const TCSETS: u32 = 0x540E;
    const TCFLSH: u32 = 0x5407;

    // arch/mips/include/uapi/asm/termbits.h. Note CBAUD covers the CBAUDEX bit
    // as well, so clearing it clears any high-range rate selection too.
    const CBAUD: u32 = 0x0000_100f;
    const CSIZE: u32 = 0x0000_0030;
    const CS8: u32 = 0x0000_0030;
    const CSTOPB: u32 = 0x0000_0040;
    const CREAD: u32 = 0x0000_0080;
    const PARENB: u32 = 0x0000_0100;
    const PARODD: u32 = 0x0000_0200;
    const CLOCAL: u32 = 0x0000_0800;

    /// tcflush(fd, TCIFLUSH)
    const TCIFLUSH: usize = 0;
};

test "mips termios matches the kernel ABI" {
    // Offsets from struct mips_ktermios in arch/mips/include/asm/termios.h.
    try std.testing.expectEqual(@as(usize, 48), @sizeOf(mips.Termios));
    try std.testing.expectEqual(@as(usize, 16), @offsetOf(mips.Termios, "line"));
    try std.testing.expectEqual(@as(usize, 17), @offsetOf(mips.Termios, "cc"));
    try std.testing.expectEqual(@as(usize, 40), @offsetOf(mips.Termios, "ispeed"));
    try std.testing.expectEqual(@as(usize, 44), @offsetOf(mips.Termios, "ospeed"));
}

/// Programs the control-mode bits. Only the fields that matter for the heat
/// pump's link are written; the driver's defaults are kept for the rest.
///
/// The bit positions come from the generic termios layout, which MIPS shares:
/// CSIZE 0x30, CSTOPB 0x40, CREAD 0x80, PARENB 0x100, PARODD 0x200, CLOCAL 0x800.
fn applyFlags(cflag: *std.os.linux.tc_cflag_t, settings: Settings) void {
    cflag.* = .{
        .CSIZE = .CS8,
        .CREAD = true,
        .CLOCAL = true,
        .PARENB = settings.parity_even,
        .PARODD = false,
        .CSTOPB = settings.stop_bits == 2,
    };
}

/// Opens a device and hands it to the link state machine.
pub const Opener = struct {
    path: []const u8,
    settings: Settings = .{},
    device: ?Device = null,
    /// Why the last open failed, in the kernel's words. Read by the loop's log line.
    why: Detail = .{},

    pub fn serialOpener(self: *Opener) serial.Opener {
        return .{ .ptr = @ptrCast(self), .open = openTransport, .detail = detailFn };
    }

    fn detailFn(ptr: *anyopaque) []const u8 {
        const self: *Opener = @ptrCast(@alignCast(ptr));
        return self.why.slice();
    }

    fn openTransport(ptr: *anyopaque) serial.OpenError!serial.Transport {
        const self: *Opener = @ptrCast(@alignCast(ptr));
        // One device handle at a time: the previous one is closed by
        // `Link.onLinkLost` before a reopen is attempted.
        if (self.device) |*old| {
            old.close();
            self.device = null;
        }
        self.why.len = 0;
        const dev = Device.openDetail(self.path, self.settings, &self.why) catch |err| return err;
        self.device = dev;
        return self.device.?.transport();
    }
};

test "settings describe the Panasonic UART" {
    const s: Settings = .{};
    try std.testing.expect(s.parity_even);
    try std.testing.expectEqual(@as(u1, 1), s.stop_bits);
    try std.testing.expectEqual(std.os.linux.speed_t.B9600, s.baud);
}

test "applyFlags programs 8E1" {
    var cflag: std.os.linux.tc_cflag_t = std.mem.zeroes(std.os.linux.tc_cflag_t);
    applyFlags(&cflag, .{});
    try std.testing.expectEqual(std.os.linux.CSIZE.CS8, cflag.CSIZE);
    try std.testing.expect(cflag.CREAD);
    try std.testing.expect(cflag.CLOCAL);
    try std.testing.expect(cflag.PARENB);
    try std.testing.expect(!cflag.PARODD);
    try std.testing.expect(!cflag.CSTOPB);

    applyFlags(&cflag, .{ .parity_even = false, .stop_bits = 2 });
    try std.testing.expect(!cflag.PARENB);
    try std.testing.expect(cflag.CSTOPB);
}
