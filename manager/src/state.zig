//! Durable manager state (0600, one small file in the state directory).
//!
//! Deliberately line-oriented rather than JSON: the parser is total, bounded and
//! has no recursion, so a corrupted file cannot take the manager down or become
//! an attack surface. Unknown lines are preserved verbatim on rewrite so a later
//! phase cannot lose fields written by an earlier one.
//!
//! Not stored here, on purpose: sessions (RAM only), private keys (identity
//! directory), plain-text passwords (never, anywhere).

const std = @import("std");
const app = @import("app.zig");
const ct = @import("ct.zig");
const kdf = @import("kdf.zig");
const sys = @import("sys.zig");

pub const Error = error{
    Corrupt,
    TooLarge,
    NoSpace,
    Io,
    NotFound,
};

pub const State = struct {
    schema: u32 = app.state_schema,
    enrolled: bool = false,
    verifier: ?kdf.Verifier = null,
    /// Whether the enrollment bundle supplied an admin password. With key-only
    /// enrollment there is no password verifier at all and login is refused
    /// rather than compared against a placeholder.
    has_password: bool = false,
    hostname: []const u8 = app.default_hostname,
    /// Bumped on enrollment and on every password change. Sessions carry the
    /// generation they were created in, so a password change invalidates all of
    /// them without needing a list.
    generation: u64 = 0,
    /// Persisted so a brute-force lockout survives a manager restart.
    failed_attempts: u16 = 0,
    locked: bool = false,
    writes: u64 = 0,

    unknown: [8][]const u8 = [_][]const u8{""} ** 8,
    unknown_count: usize = 0,

    // Scratch used when serializing: fields must outlive the bufferPrint calls.
    host_buf: [64]u8 = [_]u8{0} ** 64,
    host_len: usize = 0,
    ver_buf: [kdf.max_verifier_len]u8 = [_]u8{0} ** kdf.max_verifier_len,
    ver_len: usize = 0,
};

/// Parse an already-read buffer. `store` must outlive the returned State: all
/// slices point into it.
pub fn parse(store: []u8, text: []const u8) Error!State {
    if (text.len > store.len) return error.TooLarge;
    @memcpy(store[0..text.len], text);
    const owned = store[0..text.len];

    var st = State{};
    var lines = std.mem.splitScalar(u8, owned, '\n');
    var seen_header = false;
    while (lines.next()) |raw| {
        const line = std.mem.trim(u8, raw, "\r");
        if (line.len == 0) continue;
        if (!seen_header) {
            if (!std.mem.startsWith(u8, line, "ghm-state v=")) return error.Corrupt;
            const v = ct.parseU64Strict(line["ghm-state v=".len..], 255) orelse return error.Corrupt;
            st.schema = @intCast(v);
            if (st.schema != app.state_schema) return error.Corrupt;
            seen_header = true;
            continue;
        }
        const eq = std.mem.indexOfScalar(u8, line, '=') orelse {
            try rememberUnknown(&st, line);
            continue;
        };
        const key = line[0..eq];
        const val = line[eq + 1 ..];
        if (std.mem.eql(u8, key, "enrolled")) {
            st.enrolled = std.mem.eql(u8, val, "1");
        } else if (std.mem.eql(u8, key, "hostname")) {
            if (val.len == 0 or val.len > 63) return error.Corrupt;
            for (val) |ch| {
                if (!(std.ascii.isAlphanumeric(ch) or ch == '-' or ch == '.')) return error.Corrupt;
            }
            st.hostname = val;
        } else if (std.mem.eql(u8, key, "generation")) {
            st.generation = ct.parseU64Strict(val, std.math.maxInt(u64)) orelse return error.Corrupt;
        } else if (std.mem.eql(u8, key, "writes")) {
            st.writes = ct.parseU64Strict(val, std.math.maxInt(u64)) orelse return error.Corrupt;
        } else if (std.mem.eql(u8, key, "failed")) {
            st.failed_attempts = @intCast(ct.parseU64Strict(val, 100000) orelse return error.Corrupt);
        } else if (std.mem.eql(u8, key, "locked")) {
            st.locked = std.mem.eql(u8, val, "1");
        } else if (std.mem.eql(u8, key, "kdf")) {
            if (std.mem.eql(u8, val, "none")) {
                st.verifier = null;
            } else {
                st.verifier = kdf.parse(val) catch return error.Corrupt;
            }
        } else if (std.mem.eql(u8, key, "auth")) {
            if (std.mem.eql(u8, val, "password")) {
                st.has_password = true;
            } else if (std.mem.eql(u8, val, "keys")) {
                st.has_password = false;
            } else return error.Corrupt;
        } else {
            try rememberUnknown(&st, line);
        }
    }
    if (!seen_header) return error.Corrupt;
    if (st.has_password and st.verifier == null) return error.Corrupt;
    return st;
}

fn rememberUnknown(st: *State, line: []const u8) Error!void {
    if (st.unknown_count >= st.unknown.len) return error.Corrupt;
    st.unknown[st.unknown_count] = line;
    st.unknown_count += 1;
}

pub fn serialize(st: *State, dst: []u8) Error![]const u8 {
    var w = Writer{ .buf = dst };
    try w.line("ghm-state v={d}", .{app.state_schema});
    try w.line("enrolled={d}", .{@intFromBool(st.enrolled)});
    if (st.hostname.len > 0) {
        @memcpy(st.host_buf[0..st.hostname.len], st.hostname);
        st.host_len = st.hostname.len;
        try w.line("hostname={s}", .{st.host_buf[0..st.host_len]});
    }
    if (st.verifier) |v| {
        const text = kdf.format(&st.ver_buf, v) catch return error.NoSpace;
        st.ver_len = text.len;
        try w.line("kdf={s}", .{st.ver_buf[0..st.ver_len]});
    } else {
        try w.line("kdf=none", .{});
    }
    const auth: []const u8 = if (st.has_password) "password" else "keys";
    try w.line("auth={s}", .{auth});
    try w.line("generation={d}", .{st.generation});
    try w.line("failed={d}", .{st.failed_attempts});
    try w.line("locked={d}", .{@intFromBool(st.locked)});
    try w.line("writes={d}", .{st.writes});
    for (st.unknown[0..st.unknown_count]) |u| try w.lineRaw(u);
    return w.out;
}

const Writer = struct {
    buf: []u8,
    at: usize = 0,
    out: []const u8 = "",

    fn line(self: *Writer, comptime fmt: []const u8, args: anytype) Error!void {
        const room = self.buf[self.at..];
        const s = std.fmt.bufPrint(room, fmt ++ "\n", args) catch return error.NoSpace;
        self.at += s.len;
        self.out = self.buf[0..self.at];
    }

    fn lineRaw(self: *Writer, text: []const u8) Error!void {
        if (self.at + text.len + 1 > self.buf.len) return error.NoSpace;
        @memcpy(self.buf[self.at .. self.at + text.len], text);
        self.at += text.len;
        self.buf[self.at] = '\n';
        self.at += 1;
        self.out = self.buf[0..self.at];
    }
};

pub const path = app.state_file_name;

pub fn load(dir: []const u8, path_buf: []u8, store: []u8) Error!State {
    const p = joinInto(path_buf, dir, app.state_file_name) catch return error.Corrupt;
    var read: [app.max_state_file_bytes]u8 = undefined;
    const text = sys.readSmallFile(p, &read) catch |e| switch (e) {
        error.NotFound => return error.NotFound,
        else => return error.Io,
    };
    return parse(store, text);
}

pub fn save(dir: []const u8, st: *State) Error!void {
    var pbuf: [512]u8 = undefined;
    const p = joinInto(&pbuf, dir, app.state_file_name) catch return error.Corrupt;
    var out: [app.max_state_file_bytes]u8 = undefined;
    st.writes +%= 1;
    const bytes = serialize(st, &out) catch return error.NoSpace;
    sys.writePrivateFileAtomic(dir, p, bytes) catch |e| {
        sys.logMsg("state", if (e == error.NameTooLong) "path too long" else "save failed");
        return error.Io;
    };
}

pub fn joinInto(dst: []u8, dir: []const u8, name: []const u8) ![]const u8 {
    if (dir.len == 0 or name.len == 0 or std.mem.indexOfScalar(u8, name, '/') != null) return error.Corrupt;
    const s = if (std.mem.endsWith(u8, dir, "/"))
        std.fmt.bufPrint(dst, "{s}{s}", .{ dir, name }) catch return error.Corrupt
    else
        std.fmt.bufPrint(dst, "{s}/{s}", .{ dir, name }) catch return error.Corrupt;
    return s;
}

test "key-only state serialises without any verifier" {
    // auth=keys means no password exists; writing a placeholder verifier would
    // turn uninitialised memory into a credential on disk.
    var st = State{ .enrolled = true, .has_password = false };
    var out: [4096]u8 = undefined;
    const bytes = try serialize(&st, &out);
    try std.testing.expect(std.mem.indexOf(u8, bytes, "kdf=none") != null);
    try std.testing.expect(std.mem.indexOf(u8, bytes, "auth=keys") != null);
    try std.testing.expect(std.mem.indexOf(u8, bytes, "pbkdf2") == null);

    var store: [4096]u8 = undefined;
    const got = try parse(&store, bytes);
    try std.testing.expect(got.enrolled);
    try std.testing.expect(!got.has_password);
    try std.testing.expectEqual(@as(?kdf.Verifier, null), got.verifier);
}

test "state roundtrip preserves fields and unknown lines" {
    var v = kdf.Verifier{ .iters = 5000, .salt = undefined, .hash = undefined };
    for (&v.salt, 0..) |*b, i| b.* = @intCast(i);
    for (&v.hash, 0..) |*b, i| b.* = @intCast(i * 3);
    var st = State{ .enrolled = true, .has_password = true, .verifier = v, .hostname = "gh-42", .generation = 7, .failed_attempts = 2 };
    var store: [4096]u8 = undefined;
    var out: [4096]u8 = undefined;
    const bytes = try serialize(&st, &out);
    st.unknown[0] = "future_field=keep-me";
    st.unknown_count = 1;
    const bytes2 = try serialize(&st, &out);
    try std.testing.expect(std.mem.indexOf(u8, bytes2, "future_field=keep-me") != null);

    const got = try parse(&store, bytes2);
    try std.testing.expect(got.enrolled);
    try std.testing.expectEqualStrings("gh-42", got.hostname);
    try std.testing.expectEqual(@as(u64, 7), got.generation);
    try std.testing.expectEqual(@as(u16, 2), got.failed_attempts);
    try std.testing.expect(got.verifier != null);
    try std.testing.expectEqual(v.iters, got.verifier.?.iters);
    try std.testing.expectEqualSlices(u8, &v.hash, &got.verifier.?.hash);
    try std.testing.expectEqual(@as(u64, 1), got.unknown_count);
    _ = bytes;
}

test "state rejects corruption" {
    var store: [4096]u8 = undefined;
    try std.testing.expectError(Error.Corrupt, parse(&store, ""));
    try std.testing.expectError(Error.Corrupt, parse(&store, "ghm-state v=99\nenrolled=0\n"));
    try std.testing.expectError(Error.Corrupt, parse(&store, "enrolled=1\n")); // no header
    try std.testing.expectError(Error.Corrupt, parse(&store, "ghm-state v=1\nenrolled=1\nauth=password\nkdf=none\n"));
    try std.testing.expectError(Error.Corrupt, parse(&store, "ghm-state v=1\nhostname=../../etc\n"));
    try std.testing.expectError(Error.Corrupt, parse(&store, "ghm-state v=1\nkdf=pbkdf2-sha256$v=1$i=1$" ++ "ab" ** 16 ++ "$" ++ "cd" ** 32 ++ "\n"));
    try std.testing.expectError(Error.Corrupt, parse(&store, "ghm-state v=1\ngeneration=-5\n"));
    // Control bytes inside a value must not survive parsing (header injection).
    try std.testing.expectError(Error.Corrupt, parse(&store, "ghm-state v=1\nhostname=a\rb\n"));
    // A stray header-looking line is only ever kept as an unknown field: it is
    // never interpreted and never reaches a response header.
    const kept = try parse(&store, "ghm-state v=1\nenrolled=0\nSet-Cookie: x=1\n");
    try std.testing.expectEqual(@as(u64, 1), kept.unknown_count);
}

test "path join refuses traversal" {
    var dst: [64]u8 = undefined;
    try std.testing.expectEqualStrings("/etc/gh/manager/state", try joinInto(&dst, "/etc/gh/manager", "state"));
    try std.testing.expectError(Error.Corrupt, joinInto(&dst, "/etc/gh/manager", "../passwd"));
    try std.testing.expectError(Error.Corrupt, joinInto(&dst, "", "state"));
}
