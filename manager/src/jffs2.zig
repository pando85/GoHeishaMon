//! A minimal JFFS2 image writer: big-endian, uncompressed, one fixed tree.
//!
//! This exists for one job: building the preseed overlay of the inactive rootfs slot on the
//! device itself, from the device's own live state, so an A/B base update carries the
//! configuration, identity and enrolment without the private material ever leaving the board
//! (docs/cz-taw1b-ab-base-update.md). The host has `mkfs.jffs2`; the device does not.
//!
//! The output is meant to be byte-for-byte what `mkfs.jffs2 -b -m none -e 65536 -s 256` writes
//! for the same tree, owners, modes and timestamps, because that is the image the device's
//! kernel has already mounted in the field (scripts/build-preseed-overlay.sh). The factory check
//! 103 compares the two on a fixture. Matching it means following its layout decisions exactly:
//!
//! * a clean marker at the start of every erase block;
//! * no node straddles an erase block: when one does not fit, the rest of the block is 0xff;
//! * entries are written one directory at a time, children in byte order of their names, each
//!   child's dirent followed by its inode nodes, and only then are the child directories
//!   descended into; inode numbers are handed out in that write order, starting at 2;
//! * dirent versions are one counter for the whole image, starting at 0; inode versions count
//!   per inode from 1;
//! * file data is cut at the page size, and at the end of an erase block;
//! * nodes are padded to four bytes with 0xff, and the image ends after the last node.
//!
//! Only uncompressed data is written: this target's kernel JFFS2 has no zlib (the builder's note
//! in scripts/build-preseed-overlay.sh), and uncompressed nodes are the ones the preseed checker
//! (scripts/check-preseed-jffs2.py) accepts.

const std = @import("std");

pub const magic: u16 = 0x1985;
pub const node_dirent: u16 = 0xE001;
pub const node_inode: u16 = 0xE002;
pub const node_cleanmarker: u16 = 0x2003;

const cleanmarker_bytes = 12;
const dirent_bytes = 40;
const inode_bytes = 68;
/// mkfs.jffs2's JFFS2_MIN_DATA_LEN: a data node is not started with less room than this.
const min_data_bytes = 128;
const dt_dir: u8 = 4;
const dt_reg: u8 = 8;
const s_ifdir: u32 = 0o040000;
const s_ifreg: u32 = 0o100000;

pub const max_entries = 64;
pub const max_name_bytes = 255;
pub const max_depth = 8;

pub const Kind = enum { dir, file };

pub const Entry = struct {
    /// Relative to the overlay root, no leading or trailing '/', e.g. "etc/gh/identity".
    path: []const u8,
    kind: Kind,
    /// Permission bits only (0o7777); the file type comes from `kind`.
    perm: u16,
    uid: u16,
    gid: u16,
    data: []const u8 = "",
};

pub const Options = struct {
    erase_block: u32 = 64 * 1024,
    page: u32 = 256,
    /// atime, mtime, ctime and dirent mctime of every node.
    time: u32,
};

pub const Error = error{ NoSpace, BadTree };

/// The JFFS2 CRC: reflected CRC-32 (0xEDB88320) seeded with 0 and not inverted at either end,
/// which is the kernel's crc32(0, ...) the filesystem uses, not the zlib/IEEE convention.
pub fn crc32(seed: u32, bytes: []const u8) u32 {
    var crc = seed;
    for (bytes) |b| {
        crc ^= b;
        var k: u4 = 0;
        while (k < 8) : (k += 1) {
            crc = if (crc & 1 != 0) (crc >> 1) ^ 0xEDB88320 else crc >> 1;
        }
    }
    return crc;
}

fn baseName(path: []const u8) []const u8 {
    const i = std.mem.lastIndexOfScalar(u8, path, '/') orelse return path;
    return path[i + 1 ..];
}

fn parentOf(path: []const u8) []const u8 {
    const i = std.mem.lastIndexOfScalar(u8, path, '/') orelse return "";
    return path[0..i];
}

const Writer = struct {
    out: []u8,
    pos: usize = 0,
    opt: Options,
    dirent_version: u32 = 0,
    next_ino: u32 = 2,

    fn put(self: *Writer, bytes: []const u8) Error!void {
        if (self.out.len - self.pos < bytes.len) return error.NoSpace;
        @memcpy(self.out[self.pos..][0..bytes.len], bytes);
        self.pos += bytes.len;
    }

    fn fill(self: *Writer, n: usize) Error!void {
        if (self.out.len - self.pos < n) return error.NoSpace;
        @memset(self.out[self.pos..][0..n], 0xff);
        self.pos += n;
    }

    fn padWord(self: *Writer) Error!void {
        try self.fill((4 - self.pos % 4) % 4);
    }

    fn inBlock(self: *const Writer) usize {
        return self.pos % self.opt.erase_block;
    }

    fn cleanmarker(self: *Writer) Error!void {
        var n: [cleanmarker_bytes]u8 = undefined;
        std.mem.writeInt(u16, n[0..2], magic, .big);
        std.mem.writeInt(u16, n[2..4], node_cleanmarker, .big);
        std.mem.writeInt(u32, n[4..8], cleanmarker_bytes, .big);
        std.mem.writeInt(u32, n[8..12], crc32(0, n[0..8]), .big);
        try self.put(&n);
    }

    /// mkfs.jffs2's pad_block_if_less_than: a clean marker opens every block, and a node that
    /// would cross into the next block moves there instead.
    fn reserve(self: *Writer, req: usize) Error!void {
        if (self.inBlock() == 0) try self.cleanmarker();
        if (self.inBlock() + req > self.opt.erase_block) try self.fill(self.opt.erase_block - self.inBlock());
        if (self.inBlock() == 0) try self.cleanmarker();
    }

    fn dirent(self: *Writer, pino: u32, ino: u32, name: []const u8, kind: Kind) Error!void {
        try self.reserve(dirent_bytes + name.len);
        var n: [dirent_bytes]u8 = undefined;
        std.mem.writeInt(u16, n[0..2], magic, .big);
        std.mem.writeInt(u16, n[2..4], node_dirent, .big);
        std.mem.writeInt(u32, n[4..8], @intCast(dirent_bytes + name.len), .big);
        std.mem.writeInt(u32, n[8..12], crc32(0, n[0..8]), .big);
        std.mem.writeInt(u32, n[12..16], pino, .big);
        std.mem.writeInt(u32, n[16..20], self.dirent_version, .big);
        self.dirent_version += 1;
        std.mem.writeInt(u32, n[20..24], ino, .big);
        std.mem.writeInt(u32, n[24..28], self.opt.time, .big);
        n[28] = @intCast(name.len);
        n[29] = if (kind == .dir) dt_dir else dt_reg;
        n[30] = 0;
        n[31] = 0;
        std.mem.writeInt(u32, n[32..36], crc32(0, n[0..32]), .big);
        std.mem.writeInt(u32, n[36..40], crc32(0, name), .big);
        try self.put(&n);
        try self.put(name);
        try self.padWord();
    }

    fn inodeNode(self: *Writer, e: Entry, ino: u32, version: u32, offset: u32, data: []const u8) Error!void {
        var n: [inode_bytes]u8 = undefined;
        const mode: u32 = (if (e.kind == .dir) s_ifdir else s_ifreg) | (e.perm & 0o7777);
        const size: u32 = if (e.kind == .dir) 0 else @intCast(e.data.len);
        std.mem.writeInt(u16, n[0..2], magic, .big);
        std.mem.writeInt(u16, n[2..4], node_inode, .big);
        std.mem.writeInt(u32, n[4..8], @intCast(inode_bytes + data.len), .big);
        std.mem.writeInt(u32, n[8..12], crc32(0, n[0..8]), .big);
        std.mem.writeInt(u32, n[12..16], ino, .big);
        std.mem.writeInt(u32, n[16..20], version, .big);
        std.mem.writeInt(u32, n[20..24], mode, .big);
        std.mem.writeInt(u16, n[24..26], e.uid, .big);
        std.mem.writeInt(u16, n[26..28], e.gid, .big);
        std.mem.writeInt(u32, n[28..32], size, .big);
        std.mem.writeInt(u32, n[32..36], self.opt.time, .big);
        std.mem.writeInt(u32, n[36..40], self.opt.time, .big);
        std.mem.writeInt(u32, n[40..44], self.opt.time, .big);
        std.mem.writeInt(u32, n[44..48], offset, .big);
        std.mem.writeInt(u32, n[48..52], @intCast(data.len), .big);
        std.mem.writeInt(u32, n[52..56], @intCast(data.len), .big);
        n[56] = 0; // JFFS2_COMPR_NONE
        n[57] = 0;
        std.mem.writeInt(u16, n[58..60], 0, .big);
        std.mem.writeInt(u32, n[60..64], crc32(0, data), .big);
        std.mem.writeInt(u32, n[64..68], crc32(0, n[0..60]), .big);
        try self.put(&n);
        try self.put(data);
        try self.padWord();
    }

    fn inode(self: *Writer, e: Entry, ino: u32) Error!void {
        if (e.kind == .dir or e.data.len == 0) {
            try self.reserve(inode_bytes);
            return self.inodeNode(e, ino, 1, 0, "");
        }
        var version: u32 = 0;
        var offset: usize = 0;
        while (offset < e.data.len) {
            // mkfs.jffs2 reads the file a page at a time and then cuts each page at the end
            // of the erase block, so a node never holds more than the rest of its page.
            const page_end = @min(e.data.len, offset + self.opt.page);
            var chunk_end = page_end;
            while (offset < page_end) {
                try self.reserve(inode_bytes + min_data_bytes);
                const space = self.opt.erase_block - self.inBlock() - inode_bytes;
                chunk_end = @min(page_end, offset + space);
                version += 1;
                try self.inodeNode(e, ino, version, @intCast(offset), e.data[offset..chunk_end]);
                offset = chunk_end;
            }
        }
    }

    fn directory(self: *Writer, entries: []const Entry, parent: []const u8, pino: u32, depth: usize) Error!void {
        if (depth > max_depth) return error.BadTree;
        var children: [max_entries]usize = undefined;
        var inos: [max_entries]u32 = undefined;
        var n: usize = 0;
        for (entries, 0..) |e, i| {
            if (!std.mem.eql(u8, parentOf(e.path), parent)) continue;
            // Insertion sort by name: alphasort in the C locale is a byte comparison.
            var j = n;
            while (j > 0 and std.mem.order(u8, baseName(entries[children[j - 1]].path), baseName(e.path)) == .gt) : (j -= 1) {
                children[j] = children[j - 1];
            }
            children[j] = i;
            n += 1;
        }
        for (children[0..n], 0..) |i, k| {
            const e = entries[i];
            const ino = self.next_ino;
            self.next_ino += 1;
            inos[k] = ino;
            try self.dirent(pino, ino, baseName(e.path), e.kind);
            try self.inode(e, ino);
        }
        for (children[0..n], 0..) |i, k| {
            if (entries[i].kind == .dir) try self.directory(entries, entries[i].path, inos[k], depth + 1);
        }
    }
};

/// Validates the tree: unique paths, sane names, every parent present as a directory, and
/// nothing a reader could misplace ('.', '..', empty components, a slash at either end).
fn validate(entries: []const Entry) Error!void {
    if (entries.len == 0 or entries.len > max_entries) return error.BadTree;
    for (entries, 0..) |e, i| {
        if (e.path.len == 0 or e.path[0] == '/' or e.path[e.path.len - 1] == '/') return error.BadTree;
        var parts = std.mem.splitScalar(u8, e.path, '/');
        while (parts.next()) |p| {
            if (p.len == 0 or p.len > max_name_bytes or std.mem.eql(u8, p, ".") or std.mem.eql(u8, p, ".."))
                return error.BadTree;
        }
        if (e.kind == .dir and e.data.len != 0) return error.BadTree;
        if (e.data.len > std.math.maxInt(u32)) return error.BadTree;
        const parent = parentOf(e.path);
        var found = parent.len == 0;
        for (entries, 0..) |o, j| {
            if (j != i and std.mem.eql(u8, o.path, e.path)) return error.BadTree;
            if (!found and o.kind == .dir and std.mem.eql(u8, o.path, parent)) found = true;
        }
        if (!found) return error.BadTree;
    }
}

/// Writes the image into `out` and returns its length. Nothing past the returned length is
/// written: the caller pads to the partition with 0xff.
pub fn build(out: []u8, entries: []const Entry, opt: Options) Error!usize {
    if (opt.erase_block < 4096 or opt.erase_block % 4 != 0 or opt.page == 0) return error.BadTree;
    try validate(entries);
    var w = Writer{ .out = out, .opt = opt };
    try w.directory(entries, "", 1, 0);
    return w.pos;
}

// ---------------------------------------------------------------------------
// tests
// ---------------------------------------------------------------------------

const testing = std.testing;

test "crc32 is the unseeded, uninverted kernel convention" {
    try testing.expectEqual(@as(u32, 0), crc32(0, ""));
    // The clean marker header every mkfs.jffs2 -b image starts with: 1985 2003 0000000c f060dc98.
    try testing.expectEqual(@as(u32, 0xf060dc98), crc32(0, &[_]u8{ 0x19, 0x85, 0x20, 0x03, 0, 0, 0, 0x0c }));
}

test "first nodes match mkfs.jffs2 byte for byte" {
    // Reference bytes from `mkfs.jffs2 -b -m none -e 65536 -s 256` over a tree whose only
    // top-level entry is etc/ (0755, 0:0, mtime 1700000000): clean marker, dirent, inode.
    const want = [_]u8{
        0x19, 0x85, 0x20, 0x03, 0x00, 0x00, 0x00, 0x0c, 0xf0, 0x60, 0xdc, 0x98,
        0x19, 0x85, 0xe0, 0x01, 0x00, 0x00, 0x00, 0x2b, 0x3e, 0x42, 0x24, 0x27,
        0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02,
        0x65, 0x53, 0xf1, 0x00, 0x03, 0x04, 0x00, 0x00, 0xef, 0x5e, 0x41, 0x48,
        0xd1, 0xf4, 0x85, 0xdb, 0x65, 0x74, 0x63, 0xff, 0x19, 0x85, 0xe0, 0x02,
        0x00, 0x00, 0x00, 0x44, 0xa4, 0xef, 0x22, 0x3e, 0x00, 0x00, 0x00, 0x02,
        0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x41, 0xed, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x65, 0x53, 0xf1, 0x00, 0x65, 0x53, 0xf1, 0x00,
        0x65, 0x53, 0xf1, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0xb6, 0xac, 0x43, 0x8c,
    };
    var buf: [4096]u8 = undefined;
    const entries = [_]Entry{.{ .path = "etc", .kind = .dir, .perm = 0o755, .uid = 0, .gid = 0 }};
    const len = try build(&buf, &entries, .{ .time = 1_700_000_000 });
    try testing.expectEqualSlices(u8, &want, buf[0..len]);
}

test "order: one directory at a time, names in byte order, inos in write order" {
    var buf: [8192]u8 = undefined;
    const entries = [_]Entry{
        .{ .path = "etc", .kind = .dir, .perm = 0o755, .uid = 0, .gid = 0 },
        .{ .path = "etc/gh", .kind = .dir, .perm = 0o755, .uid = 0, .gid = 0 },
        .{ .path = "etc/config", .kind = .dir, .perm = 0o755, .uid = 0, .gid = 0 },
        .{ .path = "etc/gh/x", .kind = .file, .perm = 0o600, .uid = 423, .gid = 423, .data = "abc" },
        .{ .path = "etc/config/system", .kind = .file, .perm = 0o644, .uid = 0, .gid = 0, .data = "" },
    };
    const len = try build(&buf, &entries, .{ .time = 1 });
    // Walk the nodes: dirent names in order.
    var names: [8][]const u8 = undefined;
    var inos: [8]u32 = undefined;
    var count: usize = 0;
    var off: usize = cleanmarker_bytes;
    while (off < len) {
        const kind = std.mem.readInt(u16, buf[off + 2 ..][0..2], .big);
        const tot = std.mem.readInt(u32, buf[off + 4 ..][0..4], .big);
        if (kind == node_dirent) {
            const nsize = buf[off + 28];
            names[count] = buf[off + 40 ..][0..nsize];
            inos[count] = std.mem.readInt(u32, buf[off + 20 ..][0..4], .big);
            count += 1;
        }
        off = (off + tot + 3) & ~@as(usize, 3);
    }
    try testing.expectEqual(@as(usize, 5), count);
    const want = [_][]const u8{ "etc", "config", "gh", "system", "x" };
    for (want, 0..) |w, i| {
        try testing.expectEqualStrings(w, names[i]);
        try testing.expectEqual(@as(u32, @intCast(i + 2)), inos[i]);
    }
}

test "no node crosses an erase block and every block opens with a clean marker" {
    var data: [9000]u8 = undefined;
    for (&data, 0..) |*b, i| b.* = @truncate(i);
    const entries = [_]Entry{
        .{ .path = "f", .kind = .file, .perm = 0o600, .uid = 0, .gid = 0, .data = &data },
        .{ .path = "g", .kind = .file, .perm = 0o600, .uid = 0, .gid = 0, .data = &data },
    };
    var buf: [32 * 1024]u8 = undefined;
    const len = try build(&buf, &entries, .{ .time = 1, .erase_block = 4096 });
    var off: usize = 0;
    var total_data: usize = 0;
    while (off < len) {
        if (std.mem.readInt(u32, buf[off..][0..4], .little) == 0xffffffff) {
            off += 4;
            continue;
        }
        if (off % 4096 == 0) try testing.expectEqual(node_cleanmarker, std.mem.readInt(u16, buf[off + 2 ..][0..2], .big));
        const kind = std.mem.readInt(u16, buf[off + 2 ..][0..2], .big);
        const tot = std.mem.readInt(u32, buf[off + 4 ..][0..4], .big);
        try testing.expectEqual(off / 4096, (off + tot - 1) / 4096);
        try testing.expectEqual(crc32(0, buf[off..][0..8]), std.mem.readInt(u32, buf[off + 8 ..][0..4], .big));
        if (kind == node_inode) {
            const csize = std.mem.readInt(u32, buf[off + 48 ..][0..4], .big);
            try testing.expect(csize <= 256);
            try testing.expectEqual(crc32(0, buf[off + 68 ..][0..csize]), std.mem.readInt(u32, buf[off + 60 ..][0..4], .big));
            total_data += csize;
        }
        off = (off + tot + 3) & ~@as(usize, 3);
    }
    try testing.expectEqual(@as(usize, 18000), total_data);
}

test "refuses a tree it could not represent" {
    var buf: [4096]u8 = undefined;
    const orphan = [_]Entry{.{ .path = "etc/x", .kind = .file, .perm = 0o600, .uid = 0, .gid = 0 }};
    try testing.expectError(error.BadTree, build(&buf, &orphan, .{ .time = 1 }));
    const dotdot = [_]Entry{.{ .path = "..", .kind = .dir, .perm = 0o755, .uid = 0, .gid = 0 }};
    try testing.expectError(error.BadTree, build(&buf, &dotdot, .{ .time = 1 }));
    const dup = [_]Entry{
        .{ .path = "a", .kind = .dir, .perm = 0o755, .uid = 0, .gid = 0 },
        .{ .path = "a", .kind = .dir, .perm = 0o755, .uid = 0, .gid = 0 },
    };
    try testing.expectError(error.BadTree, build(&buf, &dup, .{ .time = 1 }));
    var tiny: [16]u8 = undefined;
    const one = [_]Entry{.{ .path = "a", .kind = .dir, .perm = 0o755, .uid = 0, .gid = 0 }};
    try testing.expectError(error.NoSpace, build(&tiny, &one, .{ .time = 1 }));
}
