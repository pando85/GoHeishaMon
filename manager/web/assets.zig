//! Embedded web assets. Everything the browser loads comes from this binary:
//! no CDN, no framework, no build step, no Node dependency (the manager is a
//! single static MIPS ELF, and the device has no internet access at enroll
//! time).
//!
//! This file is a separate build module on purpose: Zig 0.16 resolves
//! `@embedFile` relative to the importing file and refuses paths that escape
//! its directory, so the assets and their manifest live together in manager/web.
//! Import it as `web_assets` (see build.zig).
//!
//! One HTML shell serves every page; app.js renders the view named by
//! location.pathname.

const std = @import("std");

pub const index_html = @embedFile("index.html");
pub const app_js = compact(.js, @embedFile("app.js"));
pub const style_css = compact(.css, @embedFile("style.css"));

/// The sources stay readable; the board stores and sends them without what a browser ignores.
/// Only line structure changes, never a byte inside a line, so no tokenizer is needed:
///
/// - js: leading tabs, blank lines and whole-line comments go; a newline goes where it cannot
///   end a statement: after `; { , ( [`, before `} ) ]`, and between a block's `}` and a
///   word (joined, `}x` is a syntax error if the `}` closed an expression, never a silent
///   change). Anything that would make this unsound refuses to compile: a template literal
///   (a newline inside a string), a carriage return, or `//` or `/*` after code on a line
///   (a trailing comment would swallow the joined line).
/// - css: every rule already sits on one line; the newline after `}` or `{` goes.
///
/// CI parses the result: `zig build served-assets` writes the served app.js and the
/// qualification workflow runs `node --check` on it.
const Lang = enum { js, css };

fn compact(comptime lang: Lang, comptime src: []const u8) *const [shrink(lang, src, null):0]u8 {
    comptime {
        var out: [shrink(lang, src, null):0]u8 = undefined;
        _ = shrink(lang, src, &out);
        out[out.len] = 0;
        const final = out;
        return &final;
    }
}

/// Writes the compacted `src` into `out` when given; returns its length either way.
fn shrink(comptime lang: Lang, comptime src: []const u8, comptime out: ?[]u8) usize {
    comptime {
        @setEvalBranchQuota(100 * src.len + 1000);
        if (lang == .js and (std.mem.indexOfScalar(u8, src, '`') != null or std.mem.indexOfScalar(u8, src, '\r') != null))
            @compileError("app.js: no template literals or CR line ends, or the compaction is unsound");
        var n: usize = 0;
        var prev: []const u8 = "";
        var lines = std.mem.splitScalar(u8, src, '\n');
        while (lines.next()) |raw| {
            var i: usize = 0;
            while (i < raw.len and raw[i] == '\t') i += 1;
            const line = raw[i..];
            if (line.len == 0) continue;
            if (lang == .js) {
                if (std.mem.startsWith(u8, line, "//")) continue;
                if (std.mem.startsWith(u8, line, "/*") and std.mem.endsWith(u8, line, "*/")) continue;
                if (std.mem.indexOf(u8, line, "//") != null or std.mem.indexOf(u8, line, "/*") != null)
                    @compileError("app.js: a comment after code (or // in a string) would swallow the next line: " ++ line);
            }
            if (prev.len != 0 and newlineMatters(lang, prev, line)) {
                if (out) |o| o[n] = '\n';
                n += 1;
            }
            if (out) |o| @memcpy(o[n..][0..line.len], line);
            n += line.len;
            prev = line;
        }
        return n;
    }
}

fn newlineMatters(comptime lang: Lang, comptime a: []const u8, comptime b: []const u8) bool {
    const last = a[a.len - 1];
    const first = b[0];
    return switch (lang) {
        .css => !(last == '}' or last == '{'),
        .js => !(std.mem.indexOfScalar(u8, ";{,([", last) != null or
            std.mem.indexOfScalar(u8, "})]", first) != null or
            (last == '}' and (std.ascii.isAlphabetic(first) or first == '_' or first == '$'))),
    };
}

/// Every asset the manager serves. tests.zig proves none references an external origin.
pub const all = [_][]const u8{
    index_html,
    app_js,
    style_css,
};
