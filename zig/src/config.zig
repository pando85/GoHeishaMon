/// TOML configuration, backward compatible with the Go daemon's file.
///
/// `parse` accepts the subset of TOML a GoHeishaMon configuration uses: blank
/// lines, `#` comments, `key = value` assignments, bare and quoted keys,
/// booleans, integers (decimal, hex, octal, binary, with `_` separators),
/// basic strings with escapes, literal strings, and the multi-line forms of
/// both. Anything else is reported rather than guessed at.
///
/// Compatibility rules taken from the Go implementation, which decodes into its
/// `Config` struct with BurntSushi/toml:
///
/// - Option names are matched case-insensitively, so `MqttServer`,
///   `mqttserver` and `MQTT_SERVER` all fill the same option.
/// - Keys the struct does not have are ignored and reported in `undecoded`, in
///   document order, like Go's `MetaData.Undecoded()`.
/// - Keys inside a `[table]` are ignored as well: the Go struct is flat, so the
///   decoder cannot map them.
/// - Options that are absent keep their zero value. The Go daemon applies no
///   defaults at all (testdata/config_empty.json is the evidence), so neither do
///   we. The derived accessors at the bottom are where safe minima live.
///
/// One deliberate divergence: Go logs the decode error and continues with the
/// partially parsed file. A typo that stops `MqttUseTLS` from being read would
/// then turn a TLS deployment into plaintext, so parsing here is all-or-nothing
/// and the caller must refuse to start. See CE-007.
///
/// No file I/O and no allocation: the daemon reads the file and hands the
/// buffer to `parse`, which leaves strings in a fixed-size struct.
const std = @import("std");

/// Longest a string option may hold. Go has no limit; a bounded one keeps the
/// parsed config inside a fixed struct and rejects nonsense early.
pub const MAX_STRING_LEN: usize = 255;
/// Most unknown keys reported back.
pub const MAX_UNDECODED: usize = 32;

/// A string that lives inside the config struct: no allocator, no borrowed
/// view of the file buffer, so the parsed `Config` stays valid after the file
/// contents are overwritten.
pub const Str = struct {
    pub const Error = error{TooLong};

    data: [MAX_STRING_LEN]u8 = undefined,
    len: usize = 0,

    pub fn fromSlice(s: []const u8) Error!Str {
        if (s.len > MAX_STRING_LEN) return Error.TooLong;
        var out: Str = .{};
        out.len = s.len;
        @memcpy(out.data[0..s.len], s);
        return out;
    }

    pub fn slice(self: *const Str) []const u8 {
        return self.data[0..self.len];
    }

    pub fn append(self: *Str, ch: u8) Error!void {
        if (self.len >= MAX_STRING_LEN) return Error.TooLong;
        self.data[self.len] = ch;
        self.len += 1;
    }

    pub fn appendSlice(self: *Str, s: []const u8) Error!void {
        if (self.len + s.len > MAX_STRING_LEN) return Error.TooLong;
        @memcpy(self.data[self.len..][0..s.len], s);
        self.len += s.len;
    }
};

pub const Config = struct {
    readonly: bool = false,
    log_level: Str = .{},
    device: Str = .{},
    read_interval: i64 = 0,
    mqtt_server: Str = .{},
    mqtt_port: Str = .{},
    mqtt_login: Str = .{},
    aquarea2mqtt_compatible: bool = false,
    mqtt_topic_base: Str = .{},
    mqtt_set_base: Str = .{},
    aquarea2mqtt_pump_id: Str = .{},
    mqtt_pass: Str = .{},
    mqtt_client_id: Str = .{},
    mqtt_keepalive: i64 = 0,
    mqtt_use_tls: bool = false,
    mqtt_tls_insecure: bool = false,
    mqtt_ca_cert_file: Str = .{},
    mqtt_client_cert_file: Str = .{},
    mqtt_client_key_file: Str = .{},
    force_refresh_time: i64 = 0,
    enable_command: bool = false,
    sleep_after_command: i64 = 0,
    ha_auto_discover: bool = false,
    /// `ExtraDataBlock`: read the extra data block (`0x21`, HeishaMon's XTOP
    /// power topics) from a pump that advertises it. Not a Go key; on by default
    /// because a pump that does not advertise the block is never asked (CE-033).
    extra_data_block: OnByDefault = .on,
};

/// A boolean option that is on unless the file turns it off. Its zero value is
/// `.on`, so a default `Config` stays all zero bytes: a `bool = true` default
/// makes the compiler keep non-zero copies of the struct in `.rodata`, about
/// 12 KiB on the MIPS build.
pub const OnByDefault = enum(u1) {
    on = 0,
    off = 1,

    pub fn enabled(self: OnByDefault) bool {
        return self == .on;
    }
};

/// What went wrong. `Result.err` pairs it with the line it happened on.
pub const ErrorTag = enum {
    /// A line that is neither blank, a comment, a table header nor `key = value`.
    syntax,
    /// The same option twice: TOML forbids it and the Go decoder errors on it.
    duplicate_key,
    /// Float, date, array or inline table. Nothing in this config needs them,
    /// and coercing one would be a guess.
    unsupported_value,
    /// Integer outside the range Go's `int` field can hold.
    value_out_of_range,
    /// Value does not fit the option's type, such as a string in a bool field.
    type_mismatch,
    /// String longer than `MAX_STRING_LEN`.
    value_too_long,
};

const ParseError = Str.Error || error{ syntax, unsupported_value, value_out_of_range, type_mismatch, value_too_long };

pub const Result = struct {
    config: Config = .{},
    /// Keys present in the file that the config struct does not know, in
    /// document order (Go's `MetaData.Undecoded()`).
    undecoded: [MAX_UNDECODED]Str = [_]Str{.{}} ** MAX_UNDECODED,
    undecoded_len: usize = 0,
    warnings: [8]Warning = [_]Warning{.plaintext_mqtt} ** 8,
    warnings_len: usize = 0,
    /// First problem found. Go keeps decoding and surfaces the last error; the
    /// first is the one worth acting on.
    err: ?struct { line: usize, tag: ErrorTag, detail: []const u8 } = null,

    pub fn failed(self: Result) bool {
        return self.err != null;
    }

    fn setErr(self: *Result, line: usize, tag: ErrorTag, detail: []const u8) void {
        if (self.err == null) self.err = .{ .line = line, .tag = tag, .detail = detail };
    }

    fn addWarning(self: *Result, w: Warning) void {
        if (self.warnings_len < self.warnings.len) {
            self.warnings[self.warnings_len] = w;
            self.warnings_len += 1;
        }
    }

    pub fn hasWarning(self: Result, w: Warning) bool {
        for (self.warnings[0..self.warnings_len]) |have| {
            if (have == w) return true;
        }
        return false;
    }

    fn noteUndecoded(self: *Result, key: []const u8) void {
        if (self.undecoded_len >= self.undecoded.len) return;
        self.undecoded[self.undecoded_len] = Str.fromSlice(key) catch Str{};
        self.undecoded_len += 1;
    }
};

/// Insecurity the operator should hear about, without refusing to start.
pub const Warning = enum {
    /// Plaintext broker connection: supported for a trusted legacy LAN.
    plaintext_mqtt,
    /// Certificate and hostname verification switched off.
    tls_insecure,
    /// `OSCommand` (arbitrary command execution over MQTT) is enabled.
    command_enabled,
    /// TLS asked for with no CA file, so nothing can be verified.
    tls_without_ca,
    /// `ReadInterval` absent or not positive, which would spin the poll loop.
    read_interval_invalid,
    /// No serial device configured.
    device_missing,
    /// No broker host configured.
    mqtt_server_missing,
};

/// One line per warning, for the startup log. These are the choices the daemon
/// honours but does not hide: an operator who set `MqttTLSInsecure`, or who turned
/// on `EnableCommand` on the assumption the new binary behaves like the old one,
/// has to be able to see that in the log and in `docs`.
pub fn warningText(w: Warning) []const u8 {
    return switch (w) {
        .plaintext_mqtt => "the broker connection is not encrypted",
        .tls_insecure => "certificate and hostname verification are switched off",
        .command_enabled => "EnableCommand is set; this build does not implement OSCommand",
        .tls_without_ca => "TLS is enabled with no CA file, so nothing can be verified",
        .read_interval_invalid => "ReadInterval is missing or not positive; using the default",
        .device_missing => "no serial device configured",
        .mqtt_server_missing => "no broker host configured",
    };
}

/// One option, named exactly as the Go struct names it. Matching is
/// case-insensitive, which is what BurntSushi/toml falls back to when no exact
/// field name exists.
const Field = enum {
    readonly,
    log_level,
    device,
    read_interval,
    mqtt_server,
    mqtt_port,
    mqtt_login,
    aquarea2mqtt_compatible,
    mqtt_topic_base,
    mqtt_set_base,
    aquarea2mqtt_pump_id,
    mqtt_pass,
    mqtt_client_id,
    mqtt_keepalive,
    mqtt_use_tls,
    mqtt_tls_insecure,
    mqtt_ca_cert_file,
    mqtt_client_cert_file,
    mqtt_client_key_file,
    force_refresh_time,
    enable_command,
    sleep_after_command,
    ha_auto_discover,
    extra_data_block,
    led_mode,

    const Spec = struct { name: []const u8, field: Field };
    const specs = [_]Spec{
        .{ .name = "Readonly", .field = .readonly },
        .{ .name = "LogLevel", .field = .log_level },
        .{ .name = "Device", .field = .device },
        .{ .name = "ReadInterval", .field = .read_interval },
        .{ .name = "MqttServer", .field = .mqtt_server },
        .{ .name = "MqttPort", .field = .mqtt_port },
        .{ .name = "MqttLogin", .field = .mqtt_login },
        .{ .name = "Aquarea2mqttCompatible", .field = .aquarea2mqtt_compatible },
        .{ .name = "Mqtt_topic_base", .field = .mqtt_topic_base },
        .{ .name = "Mqtt_set_base", .field = .mqtt_set_base },
        .{ .name = "Aquarea2mqttPumpID", .field = .aquarea2mqtt_pump_id },
        .{ .name = "MqttPass", .field = .mqtt_pass },
        .{ .name = "MqttClientID", .field = .mqtt_client_id },
        .{ .name = "MqttKeepalive", .field = .mqtt_keepalive },
        .{ .name = "MqttUseTLS", .field = .mqtt_use_tls },
        .{ .name = "MqttTLSInsecure", .field = .mqtt_tls_insecure },
        .{ .name = "MqttCaCertFile", .field = .mqtt_ca_cert_file },
        .{ .name = "MqttClientCertFile", .field = .mqtt_client_cert_file },
        .{ .name = "MqttClientKeyFile", .field = .mqtt_client_key_file },
        .{ .name = "ForceRefreshTime", .field = .force_refresh_time },
        .{ .name = "EnableCommand", .field = .enable_command },
        .{ .name = "SleepAfterCommand", .field = .sleep_after_command },
        .{ .name = "HAAutoDiscover", .field = .ha_auto_discover },
        .{ .name = "ExtraDataBlock", .field = .extra_data_block },
        // Read only by goheishamon-buttons (bottom LED); known here so it is not reported as unknown.
        .{ .name = "LedMode", .field = .led_mode },
    };

    fn lookup(key: []const u8) ?Field {
        for (specs) |s| {
            if (std.ascii.eqlIgnoreCase(s.name, key)) return s.field;
        }
        return null;
    }
};

/// Value of one `key = value` line.
const Value = union(enum) {
    boolean: bool,
    integer: i64,
    string: Str,
};

/// Parses `text`, which must be a complete file. Never allocates. When the
/// result reports an error the config inside it is incomplete and must not be
/// used.
pub fn parse(text: []const u8) Result {
    var res = Result{};
    var seen = [_]bool{false} ** Field.specs.len;
    var in_table = false;

    var pos: usize = 0;
    var line_no: usize = 0;
    while (pos < text.len) {
        const start = pos;
        var end = std.mem.indexOfScalarPos(u8, text, pos, '\n') orelse text.len;
        pos = if (end < text.len) end + 1 else text.len;
        line_no += 1;

        // A multi-line string continues onto the following lines. The physical
        // lines are contiguous in the source, so the logical line is one slice.
        while (opensUnterminatedString(text[start..end])) {
            if (pos >= text.len) break;
            const next = std.mem.indexOfScalarPos(u8, text, pos, '\n') orelse text.len;
            end = next;
            pos = if (next < text.len) next + 1 else text.len;
            line_no += 1;
        }

        const line = trimRight(stripCr(std.mem.trim(u8, text[start..end], " \t\r\n")));
        if (line.len == 0) continue;

        if (line[0] == '#') continue;

        if (line[0] == '[') {
            if (line.len < 2 or line[line.len - 1] != ']') {
                res.setErr(line_no, .syntax, line);
                return res;
            }
            in_table = true;
            res.noteUndecoded(std.mem.trim(u8, line[1 .. line.len - 1], " \t"));
            continue;
        }

        const eq = std.mem.indexOfScalar(u8, line, '=') orelse {
            res.setErr(line_no, .syntax, line);
            return res;
        };
        const key_raw = std.mem.trim(u8, line[0..eq], " \t");
        const value_raw = std.mem.trim(u8, line[eq + 1 ..], " \t");
        const key = unquoteKey(key_raw) orelse {
            res.setErr(line_no, .syntax, key_raw);
            return res;
        };

        const parsed = parseValue(value_raw) catch |e| {
            res.setErr(line_no, tagFor(e), value_raw);
            return res;
        } orelse {
            res.setErr(line_no, .unsupported_value, value_raw);
            return res;
        };

        // Go's decoder cannot reach into a table with a flat struct, so neither
        // can we: the keys are simply not applied.
        if (in_table) continue;

        const field = Field.lookup(key) orelse {
            res.noteUndecoded(key);
            continue;
        };
        const idx = @intFromEnum(field);
        if (seen[idx]) {
            res.setErr(line_no, .duplicate_key, key);
            return res;
        }
        seen[idx] = true;

        assign(&res.config, field, parsed) catch |e| {
            res.setErr(line_no, tagFor(e), key);
            return res;
        };
    }

    if (res.err == null) checkOptions(&res);
    return res;
}

fn tagFor(e: ParseError) ErrorTag {
    return switch (e) {
        Str.Error.TooLong => .value_too_long,
        error.syntax => .syntax,
        error.unsupported_value => .unsupported_value,
        error.value_out_of_range => .value_out_of_range,
        error.type_mismatch => .type_mismatch,
        error.value_too_long => .value_too_long,
    };
}

/// Warns about the insecure options instead of silently honouring them. Nothing
/// here refuses to start: plaintext MQTT remains a supported deployment for an
/// isolated legacy LAN, and the roadmap asks for a clear warning, not a block.
fn checkOptions(res: *Result) void {
    const c = &res.config;
    if (!c.mqtt_use_tls) res.addWarning(.plaintext_mqtt);
    if (c.mqtt_tls_insecure) res.addWarning(.tls_insecure);
    if (c.enable_command) res.addWarning(.command_enabled);
    if (c.mqtt_use_tls and c.mqtt_ca_cert_file.len == 0) res.addWarning(.tls_without_ca);
    if (c.read_interval <= 0) res.addWarning(.read_interval_invalid);
    if (c.device.len == 0) res.addWarning(.device_missing);
    if (c.mqtt_server.len == 0) res.addWarning(.mqtt_server_missing);
}

fn assign(cfg: *Config, field: Field, v: Value) ParseError!void {
    switch (field) {
        .readonly => cfg.readonly = try asBoolean(v),
        .log_level => cfg.log_level = try asString(v),
        .device => cfg.device = try asString(v),
        .read_interval => cfg.read_interval = try asInteger(v),
        .mqtt_server => cfg.mqtt_server = try asString(v),
        .mqtt_port => cfg.mqtt_port = try asString(v),
        .mqtt_login => cfg.mqtt_login = try asString(v),
        .aquarea2mqtt_compatible => cfg.aquarea2mqtt_compatible = try asBoolean(v),
        .mqtt_topic_base => cfg.mqtt_topic_base = try asString(v),
        .mqtt_set_base => cfg.mqtt_set_base = try asString(v),
        .aquarea2mqtt_pump_id => cfg.aquarea2mqtt_pump_id = try asString(v),
        .mqtt_pass => cfg.mqtt_pass = try asString(v),
        .mqtt_client_id => cfg.mqtt_client_id = try asString(v),
        .mqtt_keepalive => cfg.mqtt_keepalive = try asInteger(v),
        .mqtt_use_tls => cfg.mqtt_use_tls = try asBoolean(v),
        .mqtt_tls_insecure => cfg.mqtt_tls_insecure = try asBoolean(v),
        .mqtt_ca_cert_file => cfg.mqtt_ca_cert_file = try asString(v),
        .mqtt_client_cert_file => cfg.mqtt_client_cert_file = try asString(v),
        .mqtt_client_key_file => cfg.mqtt_client_key_file = try asString(v),
        .force_refresh_time => cfg.force_refresh_time = try asInteger(v),
        .enable_command => cfg.enable_command = try asBoolean(v),
        .sleep_after_command => cfg.sleep_after_command = try asInteger(v),
        .ha_auto_discover => cfg.ha_auto_discover = try asBoolean(v),
        .extra_data_block => cfg.extra_data_block = if (try asBoolean(v)) .on else .off,
        .led_mode => {},
    }
}

fn asBoolean(v: Value) ParseError!bool {
    return switch (v) {
        .boolean => |b| b,
        else => error.type_mismatch,
    };
}

fn asString(v: Value) ParseError!Str {
    return switch (v) {
        .string => |s| s,
        else => error.type_mismatch,
    };
}

/// Go reads the numeric options into `int` (32 bits on MIPS); the decoder
/// rejects anything larger, so the daemon never sees a wrapped interval.
fn asInteger(v: Value) ParseError!i64 {
    const n = switch (v) {
        .integer => |i| i,
        else => return error.type_mismatch,
    };
    if (n < std.math.minInt(i32) or n > std.math.maxInt(i32)) return error.value_out_of_range;
    return n;
}

/// Parses the right-hand side of an assignment. Null means a shape this subset
/// does not accept (float, date, array, inline table, empty).
fn parseValue(text: []const u8) ParseError!?Value {
    if (text.len == 0) return null;

    if (text[0] == '"' or text[0] == '\'') {
        const quote = text[0];
        const triple = opensTriple(text);
        const delim_len: usize = if (triple) 3 else 1;
        const end = findStringEnd(text, quote, triple) orelse return error.syntax;
        var body = text[delim_len .. end - delim_len];

        // A multi-line basic string drops one newline directly after the opener.
        if (triple) {
            if (std.mem.startsWith(u8, body, "\r\n")) body = body[2..];
            if (body.len > 0 and body[0] == '\n') body = body[1..];
        }

        var out: Str = .{};
        if (quote == '"') {
            try unescape(&out, body);
        } else {
            try out.appendSlice(body);
        }

        // Only a comment may follow the closing quote. A trailing `#` was
        // already excluded because a basic string cannot contain a bare `#`
        // outside quotes, so the tail here is either empty or garbage.
        const tail = std.mem.trim(u8, text[end..], " \t");
        if (tail.len > 0 and tail[0] != '#') return error.syntax;
        return .{ .string = out };
    }

    const word = stripComment(text);
    if (std.ascii.eqlIgnoreCase(word, "true")) return .{ .boolean = true };
    if (std.ascii.eqlIgnoreCase(word, "false")) return .{ .boolean = false };
    if (word.len == 0) return null;

    // Floats, dates, times, arrays and inline tables: not needed here, and
    // coercing one into an int or string would be a guess.
    if (std.mem.indexOfAny(u8, word, ".eEtT,:{}[]Z") != null) return null;

    return parseIntValue(word);
}

/// Decimal, hex, octal and binary integers with `_` separators, as TOML writes
/// them. Null when the text is not an integer at all.
fn parseIntValue(word: []const u8) ParseError!?Value {
    var i: usize = 0;
    var negative = false;
    if (word[i] == '+' or word[i] == '-') {
        negative = word[i] == '-';
        i += 1;
    }
    var base: u8 = 10;
    if (i + 1 < word.len and word[i] == '0') {
        switch (word[i + 1]) {
            'x', 'X' => {
                base = 16;
                i += 2;
            },
            'o', 'O' => {
                base = 8;
                i += 2;
            },
            'b', 'B' => {
                base = 2;
                i += 2;
            },
            else => {},
        }
    }
    if (i >= word.len) return null;

    var value: u64 = 0;
    var any = false;
    while (i < word.len) : (i += 1) {
        const ch = word[i];
        if (ch == '_') {
            // Underscores must sit between digits.
            if (!any or i + 1 >= word.len) return null;
            continue;
        }
        const d = std.fmt.charToDigit(ch, base) catch return null;
        value = std.math.mul(u64, value, base) catch return error.value_out_of_range;
        value = std.math.add(u64, value, d) catch return error.value_out_of_range;
        any = true;
    }
    if (!any) return null;
    if (value > std.math.maxInt(i64)) return error.value_out_of_range;
    const signed: i64 = @bitCast(@as(u64, value));
    return .{ .integer = if (negative) -signed else signed };
}

/// Resolves TOML basic-string escapes into `out`.
fn unescape(out: *Str, body: []const u8) ParseError!void {
    var i: usize = 0;
    while (i < body.len) {
        const ch = body[i];
        if (ch != '\\') {
            try out.append(ch);
            i += 1;
            continue;
        }
        if (i + 1 >= body.len) return error.syntax;
        const esc = body[i + 1];
        i += 2;
        switch (esc) {
            'n' => try out.append('\n'),
            't' => try out.append('\t'),
            'r' => try out.append('\r'),
            'b' => try out.append(0x08),
            'f' => try out.append(0x0C),
            '"' => try out.append('"'),
            '\\' => try out.append('\\'),
            'e' => try out.append(0x1B),
            'u', 'U' => {
                const width: usize = if (esc == 'u') 4 else 8;
                if (i + width > body.len) return error.syntax;
                const cp = std.fmt.parseInt(u21, body[i .. i + width], 16) catch return error.syntax;
                i += width;
                var tmp: [4]u8 = undefined;
                const n = std.unicode.utf8Encode(cp, &tmp) catch return error.syntax;
                try out.appendSlice(tmp[0..n]);
            },
            // Line continuation in a multi-line basic string: a backslash
            // followed only by whitespace (which must include a newline) trims
            // the whole run.
            ' ', '\t', '\r', '\n' => {
                var j = i - 1;
                var saw_newline = false;
                while (j < body.len and (body[j] == ' ' or body[j] == '\t' or body[j] == '\r' or body[j] == '\n')) : (j += 1) {
                    if (body[j] == '\n' or body[j] == '\r') saw_newline = true;
                }
                if (!saw_newline) return error.syntax;
                i = j;
            },
            else => return error.syntax,
        }
    }
}

/// Index just past the closing quote, or null when the string is not closed.
///
/// A multi-line string ends at the first run of three or more quotes; when that
/// run is longer than three, the extra quotes are content and the closing
/// delimiter is the last three of them.
///
/// A backslash escapes only in a basic (`"`) string. In a literal (`'`) one it
/// is an ordinary character, so `'C:\'` closes at its second quote (#93).
fn findStringEnd(text: []const u8, quote: u8, triple: bool) ?usize {
    var i: usize = if (triple) 3 else 1;
    while (i < text.len) {
        if (!triple and quote == '"' and text[i] == '\\') {
            i += 2;
            continue;
        }
        if (text[i] == quote) {
            if (!triple) return i + 1;
            var run: usize = 1;
            while (i + run < text.len and text[i + run] == quote) run += 1;
            if (run >= 3) return i + run;
            i += run;
            continue;
        }
        i += 1;
    }
    return null;
}

/// Whether the value part of `line` starts a string that never closes on this
/// line, which makes the next line part of the same logical line.
fn opensUnterminatedString(line: []const u8) bool {
    const eq = std.mem.indexOfScalar(u8, line, '=') orelse return false;
    const value = std.mem.trim(u8, line[eq + 1 ..], " \t");
    if (value.len == 0) return false;
    const quote = value[0];
    if (quote != '"' and quote != '\'') return false;
    return findStringEnd(value, quote, opensTriple(value)) == null;
}

/// Whether a quoted value opens a multi-line string: its first three bytes are all the same
/// quote. Checking only the third byte took a one-character string such as `"a"` for an opener
/// that never closes, and refused the whole file (#91).
fn opensTriple(value: []const u8) bool {
    return value.len >= 3 and value[1] == value[0] and value[2] == value[0];
}

/// Bare keys are `[A-Za-z0-9_-]+`. Quoted keys are allowed. Dotted keys are
/// rejected: the flat Go struct cannot map them, so accepting them would be a
/// silent difference from the Go decoder.
fn unquoteKey(raw: []const u8) ?[]const u8 {
    if (raw.len == 0) return null;
    if (std.mem.indexOfScalar(u8, raw, '.') != null) return null;
    const first = raw[0];
    if (first == '"' or first == '\'') {
        if (raw.len < 2 or raw[raw.len - 1] != first) return null;
        return raw[1 .. raw.len - 1];
    }
    for (raw) |ch| {
        if (!std.ascii.isAlphanumeric(ch) and ch != '_' and ch != '-') return null;
    }
    return raw;
}

fn stripCr(s: []const u8) []const u8 {
    if (s.len > 0 and s[s.len - 1] == '\r') return s[0 .. s.len - 1];
    return s;
}

fn trimRight(s: []const u8) []const u8 {
    return std.mem.trimEnd(u8, s, " \t");
}

/// Trailing comment, ignoring `#` inside quotes.
fn stripComment(s: []const u8) []const u8 {
    var quote: u8 = 0;
    for (s, 0..) |ch, i| {
        if (quote != 0) {
            if (ch == quote) {
                // The rest of the line after the closing quote may still be a
                // comment; keep scanning from here.
                quote = 0;
            }
            continue;
        }
        if (ch == '"' or ch == '\'') {
            quote = ch;
            continue;
        }
        if (ch == '#') return std.mem.trimEnd(u8, s[0..i], " \t");
    }
    return std.mem.trimEnd(u8, s, " \t");
}

// ---------------------------------------------------------------------------
// Derived values used by the service layer
// ---------------------------------------------------------------------------

pub const MIN_POLL_MS: i64 = 1_000;

/// Milliseconds between heat-pump queries. Go uses the configured value
/// verbatim, so 0 would spin the loop; this clamps to one second and the
/// parser warns about it (CE-008).
pub fn pollIntervalMs(c: Config) i64 {
    return @max(secondsToMs(c.read_interval), MIN_POLL_MS);
}

/// Silence after which the serial link is reopened: Go uses
/// `max(5 * ReadInterval, 30 s)`.
pub fn stallTimeoutMs(c: Config) i64 {
    return @max(secondsToMs(c.read_interval) *| 5, 30_000);
}

/// Keepalive used when `MqttKeepalive` is absent, zero or negative: what the
/// shipped sample and the factory config set, and Paho's own default.
pub const DEFAULT_KEEPALIVE_S: u16 = 60;

/// MQTT keepalive in seconds. Saturates rather than wrapping: Go passes the
/// value to Paho as a duration, and a wrapped keepalive would silently disable
/// dead-peer detection.
///
/// A missing key leaves `mqtt_keepalive` at Go's zero value, and Go hands that
/// zero to Paho, which then never pings: a half-open link (a roaming Wi-Fi
/// client, a NAT that forgot the flow) is never noticed. Absent and zero cannot
/// be told apart here, and neither has ever been documented as "off", so both
/// get the default instead. The manager only offers 10-3600 s.
pub fn keepaliveSec(c: Config) u16 {
    if (c.mqtt_keepalive <= 0) return DEFAULT_KEEPALIVE_S;
    return @intCast(@min(c.mqtt_keepalive, std.math.maxInt(u16)));
}

/// Go waits this long after a command attempt so the heat pump can answer.
pub fn sleepAfterCommandMs(c: Config) i64 {
    return secondsToMs(c.sleep_after_command);
}

/// Go clears the published-value cache after this many seconds so every topic
/// is re-published. Non-positive disables the refresh: Go would sleep for zero
/// and clear the cache in a hot loop (CE-008).
pub fn forceRefreshMs(c: Config) i64 {
    return secondsToMs(c.force_refresh_time);
}

fn secondsToMs(s: i64) i64 {
    if (s <= 0) return 0;
    return std.math.mul(i64, s, 1_000) catch std.math.maxInt(i64);
}

/// `tcp` or `ssl`, the scheme pair Go puts in front of `host:port`.
pub fn brokerScheme(c: Config) []const u8 {
    return if (c.mqtt_use_tls) "ssl" else "tcp";
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

const testing = std.testing;

test "parses the sample configuration" {
    const r = parse(
        \\Readonly=true
        \\Device="/dev/ttyUSB0"
        \\LogLevel="info"
        \\ReadInterval=1
        \\Aquarea2mqttCompatible=false
        \\Aquarea2mqttPumpID=""
        \\Mqtt_topic_base="panasonic_heat_pump/main"
        \\Mqtt_set_base="panasonic_heat_pump/commands"
        \\ForceRefreshTime=300
        \\MqttServer="127.0.0.1"
        \\MqttPort="1883"
        \\MqttLogin=""
        \\MqttPass=""
        \\SleepAfterCommand=1
        \\MqttClientID="GoHeishaMon-pub"
        \\MqttKeepalive=60
        \\MqttUseTLS=false
        \\MqttTLSInsecure=false
        \\MqttCaCertFile=""
        \\MqttClientCertFile=""
        \\MqttClientKeyFile=""
        \\EnableCommand=true
        \\HAAutoDiscover=true
        \\
    );
    try testing.expect(!r.failed());
    const c = r.config;
    try testing.expect(c.readonly);
    try testing.expectEqualStrings("info", c.log_level.slice());
    try testing.expectEqualStrings("/dev/ttyUSB0", c.device.slice());
    try testing.expectEqual(@as(i64, 1), c.read_interval);
    try testing.expect(!c.aquarea2mqtt_compatible);
    try testing.expectEqualStrings("panasonic_heat_pump/main", c.mqtt_topic_base.slice());
    try testing.expectEqualStrings("panasonic_heat_pump/commands", c.mqtt_set_base.slice());
    try testing.expectEqual(@as(i64, 300), c.force_refresh_time);
    try testing.expectEqualStrings("127.0.0.1", c.mqtt_server.slice());
    try testing.expectEqualStrings("1883", c.mqtt_port.slice());
    try testing.expectEqualStrings("GoHeishaMon-pub", c.mqtt_client_id.slice());
    try testing.expectEqual(@as(i64, 60), c.mqtt_keepalive);
    try testing.expect(c.enable_command);
    try testing.expect(c.ha_auto_discover);
    try testing.expectEqual(@as(usize, 0), r.undecoded_len);
    // The sample asks for plaintext MQTT and enables OSCommand: both warn.
    try testing.expect(r.hasWarning(.plaintext_mqtt));
    try testing.expect(r.hasWarning(.command_enabled));
}

test "ExtraDataBlock is on unless the file turns it off" {
    try testing.expect(parse("").config.extra_data_block.enabled());
    const off = parse("ExtraDataBlock = false\n");
    try testing.expect(!off.failed());
    try testing.expectEqual(@as(usize, 0), off.undecoded_len);
    try testing.expect(!off.config.extra_data_block.enabled());
    try testing.expect(parse("extradatablock = true\n").config.extra_data_block.enabled());
    // The default is the zero value, so a default Config is all zero bytes.
    const default: Config = .{};
    try testing.expectEqual(@as(u1, 0), @intFromEnum(default.extra_data_block));
    try testing.expect(parse("ExtraDataBlock = \"yes\"\n").failed());
}

test "LedMode is a known key: it parses, changes nothing and is not reported" {
    const r = parse("Device = \"/dev/ttyUSB0\"\nLedMode = \"network\"\n");
    try testing.expect(!r.failed());
    try testing.expectEqual(@as(usize, 0), r.undecoded_len);
    try testing.expectEqualStrings("/dev/ttyUSB0", r.config.device.slice());
    // Case-insensitive like every other key, and still a duplicate if repeated.
    const lower = parse("ledmode = \"off\"\n");
    try testing.expect(!lower.failed());
    try testing.expectEqual(@as(usize, 0), lower.undecoded_len);
    try testing.expectEqual(ErrorTag.duplicate_key, parse("LedMode = \"off\"\nLEDMODE = \"off\"\n").err.?.tag);
}

test "empty configuration leaves every option at its zero value" {
    const r = parse("");
    try testing.expect(!r.failed());
    try testing.expectEqual(@as(i64, 0), r.config.read_interval);
    try testing.expectEqual(@as(i64, 0), r.config.mqtt_keepalive);
    // The raw value stays Go's zero; the accessor is where the default lives.
    try testing.expectEqual(DEFAULT_KEEPALIVE_S, keepaliveSec(r.config));
    try testing.expectEqual(@as(usize, 0), r.config.mqtt_client_id.len);
    try testing.expect(!r.config.readonly);
    try testing.expectEqual(@as(i64, 0), forceRefreshMs(r.config));
}

test "keys match case-insensitively and unknown ones are reported" {
    const r = parse(
        \\Readonly = true
        \\mqttserver = "192.168.1.100"
        \\MQTT_TOPIC_BASE = "heatpump/main"
        \\UnknownKey = "should be ignored"
        \\AnotherUnknown = 42
        \\
    );
    try testing.expect(!r.failed());
    try testing.expectEqualStrings("192.168.1.100", r.config.mqtt_server.slice());
    try testing.expectEqualStrings("heatpump/main", r.config.mqtt_topic_base.slice());
    try testing.expectEqual(@as(usize, 2), r.undecoded_len);
    try testing.expectEqualStrings("UnknownKey", r.undecoded[0].slice());
    try testing.expectEqualStrings("AnotherUnknown", r.undecoded[1].slice());
}

test "comments, blank lines and spacing" {
    const r = parse(
        \\# leading comment
        \\
        \\Device = "/dev/ttyUSB0"   # trailing comment
        \\LogLevel = "debug" # what about this
        \\ReadInterval = 5
        \\
    );
    try testing.expect(!r.failed());
    try testing.expectEqualStrings("/dev/ttyUSB0", r.config.device.slice());
    try testing.expectEqualStrings("debug", r.config.log_level.slice());
    try testing.expectEqual(@as(i64, 5), r.config.read_interval);
}

test "a hash inside a string is not a comment" {
    const r = parse("MqttPass = \"secret#1\" # not the password\n");
    try testing.expect(!r.failed());
    try testing.expectEqualStrings("secret#1", r.config.mqtt_pass.slice());
}

test "literal strings keep backslashes" {
    const r = parse("Device = 'C:\\temp\\port'\n");
    try testing.expect(!r.failed());
    try testing.expectEqualStrings("C:\\temp\\port", r.config.device.slice());
}

test "escapes are resolved in basic strings" {
    const r = parse("MqttClientID = \"a\\tb\\nc\\\\d\\\"e\"\n");
    try testing.expect(!r.failed());
    try testing.expectEqualStrings("a\tb\nc\\d\"e", r.config.mqtt_client_id.slice());
}

test "a backslash is an ordinary character in a literal string (#93)" {
    for ([_]struct { line: []const u8, want: []const u8 }{
        .{ .line = "MqttPass = 'C:\\'\n", .want = "C:\\" },
        .{ .line = "MqttPass = 'C:\\' # a comment\n", .want = "C:\\" },
        .{ .line = "MqttPass = 'C:\\' # it's quoted\r\n", .want = "C:\\" },
        .{ .line = "MqttPass = '\\'\n", .want = "\\" },
        .{ .line = "MqttPass = '''C:\\'''\n", .want = "C:\\" },
        .{ .line = "MqttPass = '''C:\\''' # a comment\n", .want = "C:\\" },
        .{ .line = "MqttPass = '''\nC:\\\n'''\n", .want = "C:\\\n" },
        .{ .line = "MqttPass = \"a\\\"b\"\n", .want = "a\"b" },
    }) |case| {
        var buf: [96]u8 = undefined;
        const text = try std.fmt.bufPrint(&buf, "{s}MqttLogin = 'user'\n", .{case.line});
        const r = parse(text);
        try testing.expect(!r.failed());
        try testing.expectEqualStrings(case.want, r.config.mqtt_pass.slice());
        // The string closed where it should: the next line is still its own line.
        try testing.expectEqualStrings("user", r.config.mqtt_login.slice());
    }
    // Closes after `a\`, so `b'` is trailing junk.
    const junk = parse("MqttPass = 'a\\'b'\n");
    try testing.expect(junk.failed());
    try testing.expectEqual(ErrorTag.syntax, junk.err.?.tag);
    // A basic string still escapes its closing quote, so this one stays open.
    const open = parse("MqttPass = \"C:\\\"\n");
    try testing.expect(open.failed());
    try testing.expectEqual(ErrorTag.syntax, open.err.?.tag);
}

test "multi-line basic string" {
    // TOML trims one newline right after the opening delimiter and keeps the
    // rest verbatim, so a value written on its own line carries the trailing
    // newline; that is what Go's decoder produces as well.
    const a = parse("LogLevel = \"\"\"\ninfo\n\"\"\"\n");
    try testing.expect(!a.failed());
    try testing.expectEqualStrings("info\n", a.config.log_level.slice());

    const b = parse("LogLevel = \"\"\"info\"\"\"\n");
    try testing.expect(!b.failed());
    try testing.expectEqualStrings("info", b.config.log_level.slice());

    // Quoted content that is not the closing delimiter survives.
    const c = parse("MqttPass = \"\"\"a\"\"b\"\"\"\n");
    try testing.expect(!c.failed());
    try testing.expectEqualStrings("a\"\"b", c.config.mqtt_pass.slice());

    // Content after the closing delimiter is not a comment: syntax error.
    const d = parse("MqttPass = \"\"\"x\"\"\" trailing\n");
    try testing.expect(d.failed());
    try testing.expectEqual(ErrorTag.syntax, d.err.?.tag);
}

test "one-character and empty strings are ordinary strings, not multi-line openers (#91)" {
    const Case = struct { line: []const u8, want: []const u8 };
    for ([_]Case{
        .{ .line = "MqttPass = \"a\"\n", .want = "a" },
        .{ .line = "MqttPass = 'a'\n", .want = "a" },
        .{ .line = "MqttPass = \"\"\n", .want = "" },
        .{ .line = "MqttPass = ''\n", .want = "" },
        .{ .line = "MqttPass = \"a\" # comment\n", .want = "a" },
        .{ .line = "MqttPass = \"\\\"\"\n", .want = "\"" },
        .{ .line = "MqttPass = \"\"\"a\"\"\"\n", .want = "a" },
        .{ .line = "MqttPass = '''a'''\n", .want = "a" },
        .{ .line = "MqttPass = \"\"\"\na\n\"\"\"\n", .want = "a\n" },
        .{ .line = "MqttPass = '''\na\n'''\n", .want = "a\n" },
    }) |c| {
        const r = parse(c.line);
        if (r.err) |e| {
            std.debug.print("{s}: line {d} {s}\n", .{ c.line, e.line, @tagName(e.tag) });
            return error.TestUnexpectedResult;
        }
        try testing.expectEqualStrings(c.want, r.config.mqtt_pass.slice());
    }
}

test "a one-character value does not swallow the rest of a full config (#91)" {
    const r = parse(
        \\Device = "/dev/ttyS1"
        \\MqttLogin = 'u'
        \\MqttPass = "x"
        \\MqttServer = "192.168.1.10"
        \\ReadInterval = 5
        \\LedMode = "off"
        \\[extra]
        \\Key = "y"
        \\
    );
    if (r.err) |e| {
        std.debug.print("line {d} {s}\n", .{ e.line, @tagName(e.tag) });
        return error.TestUnexpectedResult;
    }
    try testing.expectEqualStrings("u", r.config.mqtt_login.slice());
    try testing.expectEqualStrings("x", r.config.mqtt_pass.slice());
    try testing.expectEqualStrings("192.168.1.10", r.config.mqtt_server.slice());
    try testing.expectEqual(@as(i64, 5), r.config.read_interval);
}

test "values in a table are not applied" {
    const r = parse(
        \\Device = "/dev/ttyUSB0"
        \\[section]
        \\Device = "/dev/ttyUSB1"
        \\
    );
    try testing.expect(!r.failed());
    try testing.expectEqualStrings("/dev/ttyUSB0", r.config.device.slice());
    try testing.expectEqual(@as(usize, 1), r.undecoded_len);
    try testing.expectEqualStrings("section", r.undecoded[0].slice());
}

test "unterminated string is a syntax error" {
    const r = parse("Device = \"/dev/ttyUSB0\n");
    try testing.expect(r.failed());
    try testing.expectEqual(ErrorTag.syntax, r.err.?.tag);
}

test "missing equals is a syntax error" {
    const r = parse("[oops\n");
    try testing.expect(r.failed());
    try testing.expectEqual(ErrorTag.syntax, r.err.?.tag);
}

test "dotted keys are rejected" {
    const r = parse("section.Device = \"x\"\n");
    try testing.expect(r.failed());
}

test "duplicate keys are rejected" {
    const r = parse(
        \\Device = "/dev/ttyUSB0"
        \\Device = "/dev/ttyUSB1"
        \\
    );
    try testing.expect(r.failed());
    try testing.expectEqual(ErrorTag.duplicate_key, r.err.?.tag);
    try testing.expectEqual(@as(usize, 2), r.err.?.line);
}

test "wrong type is rejected, not coerced" {
    // Go's decoder fails on these too, but then runs on the partial result.
    {
        const r = parse("Readonly = \"yes\"\n");
        try testing.expect(r.failed());
        try testing.expectEqual(ErrorTag.type_mismatch, r.err.?.tag);
    }
    {
        const r = parse("ReadInterval = \"fast\"\n");
        try testing.expect(r.failed());
        try testing.expectEqual(ErrorTag.type_mismatch, r.err.?.tag);
    }
    {
        const r = parse("MqttServer = 8083\n");
        try testing.expect(r.failed());
        try testing.expectEqual(ErrorTag.type_mismatch, r.err.?.tag);
    }
}

test "unsupported value shapes are rejected" {
    // A float would silently truncate into an int field.
    const r = parse("ReadInterval = 1.5\n");
    try testing.expect(r.failed());
    try testing.expectEqual(ErrorTag.unsupported_value, r.err.?.tag);
}

test "negative interval parses, then clamps at the accessor" {
    // Go's decoder accepts the value; the poll loop would compute a negative
    // duration. The accessors clamp and the parser warns.
    const r = parse("ReadInterval = -5\n");
    try testing.expect(!r.failed());
    try testing.expectEqual(@as(i64, -5), r.config.read_interval);
    try testing.expect(r.hasWarning(.read_interval_invalid));
    try testing.expectEqual(@as(i64, 1_000), pollIntervalMs(r.config));
    try testing.expectEqual(@as(i64, 30_000), stallTimeoutMs(r.config));
}

test "integer outside Go's int is rejected" {
    const r = parse("ReadInterval = 99999999999999\n");
    try testing.expect(r.failed());
    try testing.expectEqual(ErrorTag.value_out_of_range, r.err.?.tag);
}

test "hex, octal and binary integers and underscores" {
    {
        const r = parse("ReadInterval = 0x10\n");
        try testing.expect(!r.failed());
        try testing.expectEqual(@as(i64, 16), r.config.read_interval);
    }
    {
        const r = parse("ReadInterval = 0o10\n");
        try testing.expect(!r.failed());
        try testing.expectEqual(@as(i64, 8), r.config.read_interval);
    }
    {
        const r = parse("ReadInterval = 0b101\n");
        try testing.expect(!r.failed());
        try testing.expectEqual(@as(i64, 5), r.config.read_interval);
    }
    {
        const r = parse("ForceRefreshTime = 1_200\n");
        try testing.expect(!r.failed());
        try testing.expectEqual(@as(i64, 1200), r.config.force_refresh_time);
    }
}

test "overlong value is rejected" {
    const prefix = "Device = \"";
    const value_len = MAX_STRING_LEN + 1;
    var buf: [prefix.len + value_len + 2]u8 = undefined;
    @memcpy(buf[0..prefix.len], prefix);
    @memset(buf[prefix.len..][0..value_len], 'x');
    buf[prefix.len + value_len] = '"';
    buf[buf.len - 1] = '\n';
    const r = parse(&buf);
    try testing.expect(r.failed());
    try testing.expectEqual(ErrorTag.value_too_long, r.err.?.tag);
}

test "windows line endings" {
    const r = parse("Device = \"/dev/ttyUSB0\"\r\nReadInterval = 2\r\n");
    try testing.expect(!r.failed());
    try testing.expectEqualStrings("/dev/ttyUSB0", r.config.device.slice());
    try testing.expectEqual(@as(i64, 2), r.config.read_interval);
}

test "derived broker scheme follows MqttUseTLS" {
    var c = Config{};
    try testing.expectEqualStrings("tcp", brokerScheme(c));
    c.mqtt_use_tls = true;
    try testing.expectEqualStrings("ssl", brokerScheme(c));
    try testing.expect(r_parse_tls_warning());
}

fn r_parse_tls_warning() bool {
    const r = parse("MqttUseTLS = true\n");
    return !r.failed() and r.hasWarning(.tls_without_ca) and !r.hasWarning(.plaintext_mqtt);
}

test "keepalive saturates instead of wrapping" {
    var c = Config{};
    c.mqtt_keepalive = 70_000;
    try testing.expectEqual(@as(u16, std.math.maxInt(u16)), keepaliveSec(c));
    c.mqtt_keepalive = 60;
    try testing.expectEqual(@as(u16, 60), keepaliveSec(c));
    c.mqtt_keepalive = 0;
    try testing.expectEqual(@as(u16, 60), keepaliveSec(c));
}

test "a missing or non-positive keepalive means 60 s, not no keepalive" {
    const absent = parse("MqttServer = \"broker.lan\"\n");
    try testing.expect(!absent.failed());
    try testing.expectEqual(@as(u16, 60), keepaliveSec(absent.config));
    const negative = parse("MqttKeepalive = -5\n");
    try testing.expect(!negative.failed());
    try testing.expectEqual(@as(u16, 60), keepaliveSec(negative.config));
    const explicit = parse("MqttKeepalive = 120\n");
    try testing.expect(!explicit.failed());
    try testing.expectEqual(@as(u16, 120), keepaliveSec(explicit.config));
}

test "stall timeout follows Go's max(5*interval, 30s)" {
    var c = Config{};
    c.read_interval = 1;
    try testing.expectEqual(@as(i64, 30_000), stallTimeoutMs(c));
    c.read_interval = 20;
    try testing.expectEqual(@as(i64, 100_000), stallTimeoutMs(c));
    try testing.expectEqual(@as(i64, 20_000), pollIntervalMs(c));
}
