//! `zig build served-assets`: app.js exactly as the manager serves it, after web/assets.zig has
//! compacted it, installed as zig-out/web/app.js. CI runs `node --check` on that file: the
//! compaction only joins lines, and this is the proof that the joined script still parses.
const std = @import("std");
const web = @import("web_assets");

pub fn main() u8 {
    var rest: []const u8 = web.app_js;
    while (rest.len > 0) {
        const n = std.c.write(1, rest.ptr, rest.len);
        if (n <= 0) return 1;
        rest = rest[@intCast(n)..];
    }
    return 0;
}
