//! The root side of the console's bottom-LED setting: `goheishamon-manager led-mode-*`.
//!
//! `LedMode` lives in the collector config (/etc/config/goheishamon.toml, root:collector 0640),
//! which the manager can neither read nor write. The helper reaches four fixed verbs of this
//! binary, one per operation, and none of them takes an argument:
//!
//!   led-mode-link | led-mode-network | led-mode-off   set the mode the verb names
//!   led-mode-status                                    only republish the report
//!
//! The value is the verb itself, chosen from a closed set at compile time, so no request text
//! reaches the file, and the only change a verb can make is to the one top-level `LedMode` line
//! (buttons/src/led.zig `rewrite`, the same scanner the watcher reads it with), plus removing a
//! repeated `LedMode` line. Every other line, the file's owner, group and mode are kept, and the
//! replacement is atomic. A file the scanner cannot follow (one that may hold a string
//! spanning lines) is refused, not rewritten. This is not a file writer: it cannot write another path,
//! another key or a value of its choosing.
//!
//! Every verb ends by publishing root's reading of the key for the manager to show, and why a
//! change was refused if it was: /var/run/goheishamon-manager/gh-led-mode, root:ghmmanager 0640.
//!
//! What the report says is root's reading with this verb's checks; it is not always what the
//! watcher does. The watcher (buttons/src/main.zig) follows a symlink and does not check the
//! owner or link count, so it may obey a file reported `unreadable`; and for an empty file it
//! keeps its previous mode, where this reports `link` from `default`.

const std = @import("std");
const app = @import("app.zig");
const sys = @import("sys.zig");
const sshkeys = @import("sshkeys.zig");
pub const led = @import("led");

pub const default_config = app.default_config_path;
pub const default_report = app.led_mode_report;
pub const max_report_bytes: usize = 96;
const report_magic = "ghm-led-mode v=2";

/// What the report can say about the config file.
pub const Source = enum {
    /// A valid top-level key.
    set,
    /// No key: the watcher uses `link` (but keeps its previous mode for an empty file).
    default,
    /// A key the collector would refuse or that names no mode: the watcher uses `link`.
    invalid,
    /// The file may hold a string that spans lines (`"""`, `'''`, or a quote left open on its
    /// line), which the collector joins and the line scanner does not follow: the mode is the
    /// watcher's reading, and the console will not rewrite such a file.
    unsupported,
    /// No config file: the watcher uses `link`.
    missing,
    /// This verb would not read the file: a link, not root's, more than one link, a directory
    /// that is not root's alone, 16 KiB or more, or a NUL. The watcher's mode is not known from
    /// here: it may keep its previous mode, or (for a link, another owner or a second link,
    /// which it does not check) obey the file anyway.
    unreadable,
};

/// Why the last change was refused, for the console to say: `none` when this report is from a
/// status request or a change that was made. Every refusal but `write_failed` is one that
/// retrying cannot fix.
pub const Refused = enum {
    none,
    /// No config file (never created here).
    missing,
    /// The file or its directory failed a check, or could not be read or replaced.
    unsafe,
    /// The file may hold a string spanning lines, or would not read back as the mode.
    unsupported,
    /// The new line would take the file to 16 KiB or more.
    too_large,
    /// The new file could not be written (a full or failing filesystem); the old one is intact.
    write_failed,
};

pub const Report = struct {
    /// Null when the file was unreadable: the watcher's mode is then not known from here.
    mode: ?led.Mode,
    source: Source,
    refused: Refused = .none,
};

pub fn formatReport(r: Report, out: []u8) ?[]const u8 {
    return std.fmt.bufPrint(out, report_magic ++ "\nmode={s}\nsource={s}\nrefused={s}\n", .{
        if (r.mode) |m| @tagName(m) else "unknown",
        @tagName(r.source),
        @tagName(r.refused),
    }) catch null;
}

/// Exactly the four lines `formatReport` writes, values from the closed sets, nothing else.
pub fn parseReport(text: []const u8) ?Report {
    var lines = std.mem.splitScalar(u8, text, '\n');
    if (!std.mem.eql(u8, lines.next() orelse return null, report_magic)) return null;
    const mode_text = field(lines.next(), "mode=") orelse return null;
    const source = std.meta.stringToEnum(Source, field(lines.next(), "source=") orelse return null) orelse
        return null;
    const refused = std.meta.stringToEnum(Refused, field(lines.next(), "refused=") orelse return null) orelse
        return null;
    if (!std.mem.eql(u8, lines.next() orelse return null, "")) return null;
    if (lines.next() != null) return null;
    const mode: ?led.Mode = if (std.mem.eql(u8, mode_text, "unknown"))
        null
    else
        std.meta.stringToEnum(led.Mode, mode_text) orelse return null;
    // An unreadable file has no mode, and every other source has one.
    if ((mode == null) != (source == .unreadable)) return null;
    return .{ .mode = mode, .source = source, .refused = refused };
}

fn field(line: ?[]const u8, prefix: []const u8) ?[]const u8 {
    const l = line orelse return null;
    if (!std.mem.startsWith(u8, l, prefix)) return null;
    return l[prefix.len..];
}

/// The verb's mode, or null for `led-mode-status`. Anything else is not a verb.
pub const Verb = union(enum) {
    status,
    set: led.Mode,

    pub fn parse(text: []const u8) ?Verb {
        if (std.mem.eql(u8, text, "led-mode-status")) return .status;
        if (!std.mem.startsWith(u8, text, "led-mode-")) return null;
        const m = std.meta.stringToEnum(led.Mode, text["led-mode-".len..]) orelse return null;
        return .{ .set = m };
    }
};

pub fn isVerb(text: []const u8) bool {
    return Verb.parse(text) != null;
}

/// Where the verbs work and whom they believe. Production values are the defaults; the host
/// suites point both paths at files they own, which is only possible when not running as root.
pub const Root = struct {
    config: []const u8 = default_config,
    report: []const u8 = default_report,
    report_gid: u32 = app.manager_gid,
    /// The owner every file and directory must have: the effective uid.
    owner: u32 = 0,
};

pub const Outcome = enum(u8) { ok = 0, refused = 1, usage = 2, unsafe = 3 };

/// The config file, opened without following a link, from a directory only `owner` can change.
const Config = struct {
    dir: sys.Fd,
    name: [:0]const u8,
    fd: sys.Fd,
    meta: sshkeys.Meta,

    fn close(self: *Config) void {
        sys.closeFd(self.fd);
        sys.closeFd(self.dir);
    }
};

const Opened = union(enum) { ok: Config, missing, unsafe };

var name_buf: [64]u8 = undefined;

fn split(path: []const u8) ?struct { dir: []const u8, base: []const u8 } {
    const slash = std.mem.lastIndexOfScalar(u8, path, '/') orelse return null;
    const base = path[slash + 1 ..];
    if (base.len == 0 or path[0] != '/') return null;
    return .{ .dir = if (slash == 0) "/" else path[0..slash], .base = base };
}

fn openConfig(root: *const Root) Opened {
    const parts = split(root.config) orelse return .unsafe;
    const name = std.fmt.bufPrintZ(&name_buf, "{s}", .{parts.base}) catch return .unsafe;
    const dir = sshkeys.openDir(parts.dir) orelse return .unsafe;
    if (!sshkeys.dirOk(dir, root.owner, false)) {
        sys.closeFd(dir);
        return .unsafe;
    }
    const fd = std.posix.openatZ(dir, name, .{
        .ACCMODE = .RDONLY,
        .NOFOLLOW = true,
        .NONBLOCK = true,
        .CLOEXEC = true,
    }, 0) catch |e| {
        sys.closeFd(dir);
        return if (e == error.FileNotFound) .missing else .unsafe;
    };
    // A regular, single-link file of root's: never a link, a device or someone else's file
    // that a rename would quietly hand to root.
    const m = sshkeys.meta(fd) orelse {
        sys.closeFd(fd);
        sys.closeFd(dir);
        return .unsafe;
    };
    if (m.mode & sshkeys.S_IFMT != sshkeys.S_IFREG or m.links != 1 or m.owner != root.owner) {
        sys.closeFd(fd);
        sys.closeFd(dir);
        return .unsafe;
    }
    return .{ .ok = .{ .dir = dir, .name = name, .fd = fd, .meta = m } };
}

/// The watcher refuses a file this size or larger (buttons/src/main.zig reads into a buffer of
/// exactly this many bytes and calls a full buffer a failure), so this verb does too, and never
/// writes one.
var config_buf: [led.max_config_bytes]u8 = undefined;
var config_out: [led.max_config_bytes - 1]u8 = undefined;

fn readConfig(c: *const Config) ?[]const u8 {
    const n = sys.readBounded(c.fd, &config_buf) catch return null;
    const text = config_buf[0..n];
    // A NUL is not TOML; the collector refuses such a file, so nothing here edits one.
    if (std.mem.indexOfScalar(u8, text, 0) != null) return null;
    return text;
}

fn reading(text: []const u8) Report {
    const r = led.inspect(text);
    return .{ .mode = r.mode, .source = switch (r.source) {
        .set => .set,
        .default => .default,
        .invalid => .invalid,
        .unsupported => .unsupported,
    } };
}

/// Root's reading of the config now. `missing` is the watcher's `link`; `unreadable` says the
/// watcher's mode cannot be known from here.
fn current(root: *const Root) Report {
    var c = switch (openConfig(root)) {
        .ok => |c| c,
        .missing => return .{ .mode = .link, .source = .missing },
        .unsafe => return .{ .mode = null, .source = .unreadable },
    };
    defer c.close();
    const text = readConfig(&c) orelse return .{ .mode = null, .source = .unreadable };
    return reading(text);
}

var report_out: [max_report_bytes]u8 = undefined;

fn publish(root: *const Root, r: Report) bool {
    const parts = split(root.report) orelse return false;
    const dir = sshkeys.openDir(parts.dir) orelse return false;
    defer sys.closeFd(dir);
    if (!sshkeys.dirOk(dir, root.owner, false)) return false;
    const text = formatReport(r, &report_out) orelse return false;
    return sshkeys.replaceAt(dir, parts.base, text, 0o640, root.owner, root.report_gid);
}

/// Set `LedMode` to `mode`: one line of the config replaced atomically, nothing else.
pub fn set(root: *const Root, mode: led.Mode) Outcome {
    var c = switch (openConfig(root)) {
        .ok => |c| c,
        // Not created: a device without a collector config has nothing for this to edit, and
        // a file root makes from nothing would have none of the collector's settings.
        .missing => {
            _ = publish(root, .{ .mode = .link, .source = .missing, .refused = .missing });
            log("refused: no config file");
            return .refused;
        },
        .unsafe => {
            _ = publish(root, .{ .mode = null, .source = .unreadable, .refused = .unsafe });
            log("refused: config file or directory unsafe");
            return .unsafe;
        },
    };
    defer c.close();
    const text = readConfig(&c) orelse {
        _ = publish(root, .{ .mode = null, .source = .unreadable, .refused = .unsafe });
        log("refused: config unreadable, too large or not text");
        return .unsafe;
    };
    const next = switch (led.rewrite(text, mode, &config_out)) {
        .ok => |n| n,
        .refused => |why| {
            var r = reading(text);
            r.refused = switch (why) {
                .too_large => .too_large,
                .unsupported => .unsupported,
            };
            _ = publish(root, r);
            log(switch (why) {
                .too_large => "refused: the config would grow to 16 KiB or more",
                .unsupported => "refused: the config may hold a string spanning lines, or would not read back",
            });
            return .refused;
        },
    };
    if (std.mem.eql(u8, next, text)) return if (publish(root, reading(next))) .ok else .unsafe;
    switch (sshkeys.replaceAtStatus(c.dir, c.name, next, c.meta.mode & 0o7777, c.meta.owner, c.meta.group)) {
        .none => {
            var r = reading(text);
            r.refused = .write_failed;
            _ = publish(root, r);
            log("failed: config not replaced");
            return .unsafe;
        },
        .renamed => {
            // The new file is in place, so the report says so; the verb still fails, because a
            // power cut before the directory reaches flash could bring the old one back.
            _ = publish(root, reading(next));
            logMode("LedMode set (directory not synced)", mode);
            return .unsafe;
        },
        .durable => logMode("LedMode set", mode),
    }
    return if (publish(root, reading(next))) .ok else .unsafe;
}

pub fn status(root: *const Root) Outcome {
    return if (publish(root, current(root))) .ok else .unsafe;
}

fn log(msg: []const u8) void {
    sys.logMsg("led-mode", msg);
}

fn logMode(comptime what: []const u8, mode: led.Mode) void {
    var b: [64]u8 = undefined;
    log(std.fmt.bufPrint(&b, what ++ " to {s}", .{@tagName(mode)}) catch what);
}

/// Parse the options and run one verb. Without options the paths are the device's and the verb
/// refuses to run as anyone but root. `--config`, `--report` and `--group` are for the host
/// suites only, and are refused as root: root edits the packaged config and nothing else.
pub fn cli(verb_text: []const u8, it: anytype) u8 {
    const verb = Verb.parse(verb_text) orelse return @intFromEnum(Outcome.usage);
    var root = Root{};
    var overridden = false;
    while (it.next()) |arg| {
        const v = it.next() orelse return @intFromEnum(Outcome.usage);
        if (v.len == 0 or v.len >= 256) return @intFromEnum(Outcome.usage);
        if (eq(arg, "--config")) {
            root.config = v;
        } else if (eq(arg, "--report")) {
            root.report = v;
        } else if (eq(arg, "--group")) {
            root.report_gid = std.fmt.parseInt(u32, v, 10) catch return @intFromEnum(Outcome.usage);
        } else return @intFromEnum(Outcome.usage);
        overridden = true;
    }
    const euid: u32 = @intCast(std.c.geteuid());
    if ((euid == 0) == overridden) {
        log(if (overridden) "refused: path overrides are for tests, not root" else "refused: must run as root");
        return @intFromEnum(Outcome.usage);
    }
    root.owner = euid;
    const out = switch (verb) {
        .status => status(&root),
        .set => |m| set(&root, m),
    };
    return @intFromEnum(out);
}

fn eq(a: []const u8, b: []const u8) bool {
    return std.mem.eql(u8, a, b);
}

// ---------------------------------------------------------------------------
// tests
// ---------------------------------------------------------------------------

const tt = std.testing;

test "verbs are the closed set, and nothing else parses" {
    try tt.expectEqual(Verb.status, Verb.parse("led-mode-status").?);
    try tt.expectEqual(led.Mode.network, Verb.parse("led-mode-network").?.set);
    try tt.expectEqual(led.Mode.link, Verb.parse("led-mode-link").?.set);
    try tt.expectEqual(led.Mode.off, Verb.parse("led-mode-off").?.set);
    for ([_][]const u8{ "led-mode-", "led-mode-cn-cnt", "led-mode-Network", "led-mode-off ", "led-mode", "led-mode-set", "ledmode-off" }) |bad|
        try tt.expect(Verb.parse(bad) == null);
}

test "the report round-trips and refuses anything but its own shape" {
    var b: [max_report_bytes]u8 = undefined;
    for (std.enums.values(led.Mode)) |m| {
        for ([_]Source{ .set, .default, .invalid, .unsupported, .missing }) |s| {
            for (std.enums.values(Refused)) |why| {
                const r = parseReport(formatReport(.{ .mode = m, .source = s, .refused = why }, &b).?).?;
                try tt.expectEqual(Report{ .mode = m, .source = s, .refused = why }, r);
            }
        }
    }
    const u = parseReport(formatReport(.{ .mode = null, .source = .unreadable, .refused = .unsafe }, &b).?).?;
    try tt.expect(u.mode == null and u.source == .unreadable and u.refused == .unsafe);
    for ([_][]const u8{
        "",
        "ghm-led-mode v=2\nmode=off\nsource=set\nrefused=none",
        "ghm-led-mode v=2\nmode=off\nsource=set\nrefused=none\nextra\n",
        "ghm-led-mode v=1\nmode=off\nsource=set\n",
        "ghm-led-mode v=2\nmode=off\nsource=set\n",
        "ghm-led-mode v=2\nmode=off\nsource=set\nrefused=maybe\n",
        "ghm-led-mode v=2\nmode=blink\nsource=set\nrefused=none\n",
        "ghm-led-mode v=2\nmode=unknown\nsource=set\nrefused=none\n",
        "ghm-led-mode v=2\nmode=off\nsource=unreadable\nrefused=none\n",
        "ghm-led-mode v=2\nsource=set\nmode=off\nrefused=none\n",
    }) |bad| try tt.expect(parseReport(bad) == null);
}

const t_dir = "/tmp/opencode/ghm-ledmode-test";

fn tPaths(cb: *[128]u8, rb: *[128]u8) Root {
    _ = std.c.mkdir("/tmp/opencode", 0o755);
    _ = std.c.mkdir(t_dir, 0o700);
    _ = std.c.chmod(t_dir, 0o700);
    return .{
        .config = std.fmt.bufPrint(cb, "{s}/goheishamon.toml", .{t_dir}) catch unreachable,
        .report = std.fmt.bufPrint(rb, "{s}/gh-led-mode", .{t_dir}) catch unreachable,
        .report_gid = @intCast(std.os.linux.getegid()),
        .owner = @intCast(std.c.geteuid()),
    };
}

fn tWrite(path: []const u8, text: []const u8, mode: u32) !void {
    var b: [160]u8 = undefined;
    const pz = try std.fmt.bufPrintZ(&b, "{s}", .{path});
    _ = std.c.unlink(pz);
    try sys.writePrivateFile(path, text);
    _ = std.c.chmod(pz, @intCast(mode));
}

var t_read: [led.max_config_bytes + 1]u8 = undefined;

fn tRead(path: []const u8) ![]const u8 {
    return sys.readSmallFile(path, &t_read);
}

fn tReport(root: *const Root) !Report {
    var b: [max_report_bytes + 1]u8 = undefined;
    const fd = try sys.openReadNoFollow(root.report);
    defer sys.closeFd(fd);
    try tt.expect(sys.rootReportOk(fd, root.owner, root.report_gid, 0o640));
    const n = try sys.readBounded(fd, &b);
    return parseReport(b[0..n]) orelse error.TestUnexpectedResult;
}

fn tMode(path: []const u8) !u32 {
    const fd = try sys.openReadNoFollow(path);
    defer sys.closeFd(fd);
    return (sshkeys.meta(fd) orelse return error.TestUnexpectedResult).mode & 0o7777;
}

test "set rewrites the one line, keeps the file's mode, and reports what root reads" {
    var cb: [128]u8 = undefined;
    var rb: [128]u8 = undefined;
    const root = tPaths(&cb, &rb);
    // A stray CRLF on a later line is kept as it is; the first line decides the inserted ending.
    const shipped = "# head\nDevice = \"/dev/ttyUSB0\"\nMqttPass = \"s3cret\"\r\n\n# LedMode = \"link\"\n";
    try tWrite(root.config, shipped, 0o640);
    // Status first: no key yet, so the default.
    try tt.expectEqual(Outcome.ok, status(&root));
    try tt.expectEqual(Report{ .mode = .link, .source = .default }, try tReport(&root));
    // Set: the key is added at the end, every other byte as it was, the mode kept.
    try tt.expectEqual(Outcome.ok, set(&root, .network));
    try tt.expectEqualStrings(shipped ++ "LedMode = \"network\"\n", try tRead(root.config));
    try tt.expectEqual(@as(u32, 0o640), try tMode(root.config));
    try tt.expectEqual(Report{ .mode = .network, .source = .set }, try tReport(&root));
    // Again with another mode: the line is replaced, not added twice.
    try tt.expectEqual(Outcome.ok, set(&root, .off));
    try tt.expectEqualStrings(shipped ++ "LedMode = \"off\"\n", try tRead(root.config));
    // The same mode again: nothing to write, still ok.
    try tt.expectEqual(Outcome.ok, set(&root, .off));
    try tt.expectEqualStrings(shipped ++ "LedMode = \"off\"\n", try tRead(root.config));
    // The report never carries anything from the file but the mode.
    var b: [256]u8 = undefined;
    const fd = try sys.openReadNoFollow(root.report);
    defer sys.closeFd(fd);
    const n = try sys.readBounded(fd, &b);
    try tt.expect(std.mem.indexOf(u8, b[0..n], "s3cret") == null);
    // An invalid value is reported as such, with the watcher's link.
    try tWrite(root.config, "LedMode = \"blink\"\n", 0o600);
    try tt.expectEqual(Outcome.ok, status(&root));
    try tt.expectEqual(Report{ .mode = .link, .source = .invalid }, try tReport(&root));
    try tt.expectEqual(Outcome.ok, set(&root, .link));
    try tt.expectEqualStrings("LedMode = \"link\"\n", try tRead(root.config));
    try tt.expectEqual(@as(u32, 0o600), try tMode(root.config));
}

test "set refuses a missing, linked, oversized or non-text config and writes nothing" {
    var cb: [128]u8 = undefined;
    var rb: [128]u8 = undefined;
    const root = tPaths(&cb, &rb);
    var zb: [160]u8 = undefined;
    const cz = try std.fmt.bufPrintZ(&zb, "{s}", .{root.config});
    // Missing: not created.
    _ = std.c.unlink(cz);
    try tt.expectEqual(Outcome.refused, set(&root, .off));
    try tt.expect(std.c.access(cz, 0) != 0);
    try tt.expectEqual(Report{ .mode = .link, .source = .missing, .refused = .missing }, try tReport(&root));
    // A symlink to a file the verb would otherwise edit: refused, the target untouched.
    var tb: [160]u8 = undefined;
    const target = try std.fmt.bufPrintZ(&tb, "{s}/target", .{t_dir});
    try tWrite(target, "A = 1\n", 0o600);
    _ = std.c.symlink(target, cz);
    try tt.expectEqual(Outcome.unsafe, set(&root, .off));
    try tt.expectEqualStrings("A = 1\n", try tRead(target));
    try tt.expectEqual(Report{ .mode = null, .source = .unreadable, .refused = .unsafe }, try tReport(&root));
    _ = std.c.unlink(cz);
    // A second hard link: the rename would split the two names, so refused.
    _ = std.c.link(target, cz);
    try tt.expectEqual(Outcome.unsafe, set(&root, .off));
    try tt.expectEqualStrings("A = 1\n", try tRead(target));
    _ = std.c.unlink(cz);
    _ = std.c.unlink(target);
    // As large as the watcher refuses: refused here too.
    var big: [led.max_config_bytes]u8 = undefined;
    @memset(&big, '#');
    big[big.len - 1] = '\n';
    try tWrite(root.config, &big, 0o640);
    try tt.expectEqual(Outcome.unsafe, set(&root, .off));
    // One byte under, but the added line would make it too large: refused, unchanged.
    try tWrite(root.config, big[1..], 0o640);
    try tt.expectEqual(Outcome.refused, set(&root, .off));
    try tt.expectEqual(big.len - 1, (try tRead(root.config)).len);
    try tt.expectEqual(Refused.too_large, (try tReport(&root)).refused);
    // A status request reports the file again and clears the refusal.
    try tt.expectEqual(Outcome.ok, status(&root));
    try tt.expectEqual(Report{ .mode = .link, .source = .default }, try tReport(&root));
    // A NUL byte.
    try tWrite(root.config, "A = 1\n\x00\n", 0o640);
    try tt.expectEqual(Outcome.unsafe, set(&root, .off));
    try tt.expectEqualStrings("A = 1\n\x00\n", try tRead(root.config));
    // A directory anyone can write to: refused before anything is read.
    try tWrite(root.config, "A = 1\n", 0o640);
    var db: [64]u8 = undefined;
    const dz = try std.fmt.bufPrintZ(&db, "{s}", .{t_dir});
    _ = std.c.chmod(dz, 0o777);
    defer _ = std.c.chmod(dz, 0o700);
    try tt.expectEqual(Outcome.unsafe, set(&root, .off));
    try tt.expectEqualStrings("A = 1\n", try tRead(root.config));
}

test "a change that cannot be written is reported as such, not as an unsafe file" {
    var cb: [128]u8 = undefined;
    var rb: [128]u8 = undefined;
    var root = tPaths(&cb, &rb);
    // The config in a directory the verb may trust but cannot create the new file in; the report
    // goes elsewhere, so only the config's replacement fails.
    const ro = t_dir ++ "/ro";
    _ = std.c.mkdir(ro, 0o700);
    var pb: [128]u8 = undefined;
    root.config = try std.fmt.bufPrint(&pb, "{s}/goheishamon.toml", .{ro});
    try tWrite(root.config, "A = 1\n", 0o640);
    _ = std.c.chmod(ro, 0o500);
    defer {
        _ = std.c.chmod(ro, 0o700);
        _ = std.c.unlink(ro ++ "/goheishamon.toml");
        _ = std.c.rmdir(ro);
    }
    if (std.c.geteuid() == 0) return; // root writes through 0500
    try tt.expectEqual(Outcome.unsafe, set(&root, .off));
    try tt.expectEqualStrings("A = 1\n", try tRead(root.config));
    try tt.expectEqual(Report{ .mode = .link, .source = .default, .refused = .write_failed }, try tReport(&root));
}

test "set refuses a config where a string may span lines (triple quotes, or a quote left open on a line), and says so" {
    var cb: [128]u8 = undefined;
    var rb: [128]u8 = undefined;
    const root = tPaths(&cb, &rb);
    // The reviewer's cases: in each, a line scanner would edit text inside a string value.
    for ([_][]const u8{
        "MqttPass = '''\nLedMode = \"a\" '''\n",
        "MqttPass = \"\"\"\nLedMode = \"x\"\n\"\"\"\n",
        "MqttPass = \"\"\"\n[abc]\n\"\"\"\n",
        "MqttPass = \"\"\"\nsecret\n\"\"\"\nLedMode = \"off\"\n",
        // A one-quote string left open on its line, which the collector also joins.
        "MqttPass = 'abc\nLedMode = \"off\"\ndef'\n",
        "MqttPass = \"abc\nLedMode = 'off'\ndef\"\n",
        "MqttPass = \"abc\n[t]\ndef\"\n",
    }) |text| {
        try tWrite(root.config, text, 0o640);
        for (std.enums.values(led.Mode)) |m| {
            try tt.expectEqual(Outcome.refused, set(&root, m));
            try tt.expectEqualStrings(text, try tRead(root.config));
            const r = try tReport(&root);
            try tt.expectEqual(Source.unsupported, r.source);
            try tt.expectEqual(Refused.unsupported, r.refused);
        }
        // Status says so too, rather than `set`.
        try tt.expectEqual(Outcome.ok, status(&root));
        try tt.expectEqual(Source.unsupported, (try tReport(&root)).source);
    }
    // Short strings are not mistaken for one: the key is added as usual.
    try tWrite(root.config, "A = \"a\"\nB = ''\n", 0o640);
    try tt.expectEqual(Outcome.ok, set(&root, .off));
    try tt.expectEqualStrings("A = \"a\"\nB = ''\nLedMode = \"off\"\n", try tRead(root.config));
}

test "the command line runs as root with the packaged paths, or as a user with test paths" {
    const Args = struct {
        items: []const []const u8,
        i: usize = 0,
        fn next(self: *@This()) ?[]const u8 {
            if (self.i >= self.items.len) return null;
            defer self.i += 1;
            return self.items[self.i];
        }
    };
    if (std.c.geteuid() == 0) return; // the suites never run as root
    // No overrides as a user: refused, like every root verb.
    var none = Args{ .items = &.{} };
    try tt.expectEqual(@intFromEnum(Outcome.usage), cli("led-mode-off", &none));
    var bad = Args{ .items = &.{ "--config", "/x", "--nope", "1" } };
    try tt.expectEqual(@intFromEnum(Outcome.usage), cli("led-mode-off", &bad));
    var unknown = Args{ .items = &.{} };
    try tt.expectEqual(@intFromEnum(Outcome.usage), cli("led-mode-blink", &unknown));
    var cb: [128]u8 = undefined;
    var rb: [128]u8 = undefined;
    const root = tPaths(&cb, &rb);
    try tWrite(root.config, "A = 1\n", 0o640);
    var gb: [16]u8 = undefined;
    const gid = try std.fmt.bufPrint(&gb, "{d}", .{root.report_gid});
    var ok = Args{ .items = &.{ "--config", root.config, "--report", root.report, "--group", gid } };
    try tt.expectEqual(@intFromEnum(Outcome.ok), cli("led-mode-network", &ok));
    try tt.expectEqualStrings("A = 1\nLedMode = \"network\"\n", try tRead(root.config));
}
