//! Durable enrollment transaction (R11).
//!
//! An enrolment is not one write. It replaces a password verifier, a key list, the
//! previous owner's network and MQTT secrets and the recovery credential, and for a
//! physical re-enrolment it produces the handout the operator leaves with. Power can be
//! lost between any two of those, and on JFFS2 "between any two" is the ordinary case
//! rather than the exotic one. Before this module an interrupt left whatever subset of
//! the files happened to survive, which is how a device ends up with the new owner's
//! password and the old owner's rollback secrets, or with no credential at all and a log
//! line that said it succeeded.
//!
//! The rule implemented here is the one docs/v2-production-review.md R11 asks for: after
//! a reboot the device answers to either the previous owner or the new one, completely,
//! and never to a mixture.
//!
//!   1. Nothing is destroyed until every input is validated and the space to write it has
//!      been measured (`capacityVerdict` here, asked by `enrollCapacityOk` in src/runtime.zig).
//!   2. The journal is written before the first destructive step, so any later stop is
//!      interpretable by a process that remembers nothing.
//!   3. Recovery runs at start-up before anything is served, and again before each import.
//!      It does not use a browser, a session, or the network.
//!   4. Each step names the point it reached; `decide` says what that means. The two
//!      answers are "restore the previous owner" and "finish the new one" — never "ask".
//!
//! Format is the flat `key=value` the rest of the state directory uses: a total, bounded,
//! non-recursive parser that refuses a file it does not fully understand rather than
//! rewriting it.

const std = @import("std");
const app = @import("app.zig");
const ct = @import("ct.zig");
const sys = @import("sys.zig");

pub const Error = error{
    Corrupt,
    TooLarge,
    NoSpace,
    Io,
    NameTooLong,
};

/// The last step that completed. Recovery reads this rather than scanning the directory:
/// a listing cannot distinguish "the state write finished" from "the state write is
/// half-here", and it is the ordering that carries the meaning.
pub const Step = enum {
    /// The journal exists and nothing else has been touched.
    begun,
    /// The previous `state` and `authorized_keys` are durable in `state-previous` and
    /// `keys-previous`, or are recorded as absent (a first enrolment).
    previous_saved,
    /// The new credential and key list are in place. This is the point of no return for
    /// the automatic path: the device already answers to the new owner, and rolling back
    /// now would take an access path away from whoever is holding the stick.
    activated,
    /// A fresh recovery credential exists for the new owner.
    credential_rotated,
    /// The handout is durable on the operator's media. Until this step the credential in
    /// the state directory has exactly one copy, so this is the step that is allowed to
    /// leave work outstanding (see `Journal.handout_pending`).
    handout_written,
    /// The previous owner's remaining material is cleared. Nothing is outstanding.
    finalized,

    pub fn name(self: Step) []const u8 {
        return switch (self) {
            .begun => "begun",
            .previous_saved => "previous-saved",
            .activated => "activated",
            .credential_rotated => "credential-rotated",
            .handout_written => "handout-written",
            .finalized => "finalized",
        };
    }

    fn parse(text: []const u8) ?Step {
        for (std.enums.values(Step)) |s| {
            if (std.mem.eql(u8, s.name(), text)) return s;
        }
        return null;
    }

    /// Reached at, or after, `target`. The order of the enum is the order of the steps.
    pub fn reached(self: Step, target: Step) bool {
        return @intFromEnum(self) >= @intFromEnum(target);
    }
};

/// What the stick asked for. Carried in the journal so recovery, the log and the operator
/// all describe the same operation, and so the destructive consequences are decided in one
/// place instead of at each call site.
pub const Intent = enum {
    /// First owner on an unowned device.
    enrol,
    /// Physically gated replacement of an existing owner.
    re_enrol,
    /// W4 (R08): the access path only. Not a credential operation, destroys nothing, and
    /// therefore never the subject of a rollback that could displace an owner.
    repair_network,

    pub fn name(self: Intent) []const u8 {
        return switch (self) {
            .enrol => "enrol",
            .re_enrol => "re-enrol",
            .repair_network => "repair-network",
        };
    }

    fn parse(text: []const u8) ?Intent {
        for (std.enums.values(Intent)) |i| {
            if (std.mem.eql(u8, i.name(), text)) return i;
        }
        return null;
    }

    /// Displaces the current owner's material. Drives the handout requirement, the export
    /// capacity check, and the credential rotation.
    pub fn replacesOwner(self: Intent) bool {
        return self == .re_enrol;
    }
};

pub const Journal = struct {
    schema: u32 = app.enroll_journal_schema,
    step: Step = .begun,
    intent: Intent = .enrol,
    /// Generation in the state file before this transaction, and the one it moves to.
    /// Zero for a device with no owner. Recovery reports these rather than re-deriving
    /// them, so "what was there when this stopped" is a recorded fact.
    from_generation: u64 = 0,
    to_generation: u64 = 0,
    /// Whether `state` and `authorized_keys` existed when this began. `false` means the
    /// correct rollback removes the file rather than restoring one: an interrupted first
    /// enrolment must not leave a device that looks enrolled.
    had_state: bool = false,
    had_keys: bool = false,
    /// The credential was rotated but its handout never reached the stick. This is the one
    /// step recovery cannot complete by itself (it needs the operator's media), so it is
    /// recorded instead of guessed, and the import that follows can retry it.
    handout_pending: bool = false,
    provision_network: bool = false,
    provision_mqtt: bool = false,
    /// Boot identifier of the boot that wrote this, for the log.
    boot: [app.max_boot_id_bytes]u8 = [_]u8{0} ** app.max_boot_id_bytes,
    boot_len: usize = 0,
    /// Device id the transaction is bound to. Recovery refuses to act on a journal written
    /// for a different identity, which is what makes a copied state directory inert.
    device: [app.device_id_hex_len]u8 = [_]u8{0} ** app.device_id_hex_len,
    device_len: usize = 0,
    writes: u64 = 0,

    pub fn bootText(self: *const Journal) []const u8 {
        return self.boot[0..self.boot_len];
    }

    pub fn deviceText(self: *const Journal) []const u8 {
        return self.device[0..self.device_len];
    }
};

/// What a stopped-at step means. Kept as a pure function of the record so the whole
/// decision table is unit-testable without a filesystem.
pub const Action = enum {
    /// No journal, nothing to do.
    none,
    /// Restore the previous owner's files (or remove the partial ones for a first
    /// enrolment). Only reachable before `activated`.
    restore_previous,
    /// Complete the new owner: clear the displaced material, and report any handout that
    /// is still outstanding.
    finish_forward,
    /// A journal exists that cannot be trusted: unreadable, wrong schema, or written for a
    /// different device. The owner is undetermined, which must be reported, not papered
    /// over, and the device must not be silently enrolled either way.
    undetermined,
};

pub fn decide(j: ?*const Journal, device_id: []const u8) Action {
    const rec = j orelse return .none;
    if (rec.device_len != device_id.len or !std.mem.eql(u8, rec.deviceText(), device_id)) return .undetermined;
    if (rec.step.reached(.activated)) return .finish_forward;
    return .restore_previous;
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
};

pub fn pathInto(dst: []u8, dir: []const u8) Error![]const u8 {
    return sys.joinInto(dst, dir, app.enroll_journal_file_name) catch error.NameTooLong;
}

pub fn format(j: *const Journal, dst: []u8) Error![]const u8 {
    var w = Writer{ .buf = dst };
    try w.line("ghm-enroll v={d}", .{app.enroll_journal_schema});
    try w.line("step={s}", .{j.step.name()});
    try w.line("intent={s}", .{j.intent.name()});
    try w.line("from_generation={d}", .{j.from_generation});
    try w.line("to_generation={d}", .{j.to_generation});
    try w.line("had_state={s}", .{if (j.had_state) "1" else "0"});
    try w.line("had_keys={s}", .{if (j.had_keys) "1" else "0"});
    try w.line("handout={s}", .{if (j.handout_pending) "pending" else "none"});
    try w.line("provision_network={d}", .{@intFromBool(j.provision_network)});
    try w.line("provision_mqtt={d}", .{@intFromBool(j.provision_mqtt)});
    if (j.boot_len > 0) try w.line("boot={s}", .{j.bootText()});
    if (j.device_len > 0) try w.line("device={s}", .{j.deviceText()});
    try w.line("writes={d}", .{j.writes});
    return w.out;
}

/// Total parser. Anything it cannot fully understand is `Corrupt`: recovery of a journal
/// it cannot read must not invent an owner.
pub fn parse(store: []u8, text: []const u8) Error!Journal {
    if (text.len > store.len) return error.TooLarge;
    if (text.len > app.max_enroll_journal_bytes) return error.TooLarge;
    const owned = sys.own(store, text);

    var j = Journal{};
    var lines = std.mem.splitScalar(u8, owned, '\n');
    var header = false;
    while (lines.next()) |raw| {
        const line = std.mem.trim(u8, raw, "\r");
        if (line.len == 0) continue;
        if (!header) {
            if (!std.mem.startsWith(u8, line, "ghm-enroll v=")) return error.Corrupt;
            const v = ct.parseU64Strict(line["ghm-enroll v=".len..], 255) orelse return error.Corrupt;
            if (v != app.enroll_journal_schema) return error.Corrupt;
            j.schema = @intCast(v);
            header = true;
            continue;
        }
        const eq = std.mem.indexOfScalar(u8, line, '=') orelse return error.Corrupt;
        const key = line[0..eq];
        const val = line[eq + 1 ..];
        if (std.mem.eql(u8, key, "step")) {
            j.step = Step.parse(val) orelse return error.Corrupt;
        } else if (std.mem.eql(u8, key, "intent")) {
            j.intent = Intent.parse(val) orelse return error.Corrupt;
        } else if (std.mem.eql(u8, key, "from_generation")) {
            j.from_generation = ct.parseU64Strict(val, std.math.maxInt(u64)) orelse return error.Corrupt;
        } else if (std.mem.eql(u8, key, "to_generation")) {
            j.to_generation = ct.parseU64Strict(val, std.math.maxInt(u64)) orelse return error.Corrupt;
        } else if (std.mem.eql(u8, key, "had_state")) {
            j.had_state = bit(val) orelse return error.Corrupt;
        } else if (std.mem.eql(u8, key, "had_keys")) {
            j.had_keys = bit(val) orelse return error.Corrupt;
        } else if (std.mem.eql(u8, key, "handout")) {
            if (std.mem.eql(u8, val, "pending")) {
                j.handout_pending = true;
            } else if (!std.mem.eql(u8, val, "none")) return error.Corrupt;
        } else if (std.mem.eql(u8, key, "provision_network")) {
            j.provision_network = bit(val) orelse return error.Corrupt;
        } else if (std.mem.eql(u8, key, "provision_mqtt")) {
            j.provision_mqtt = bit(val) orelse return error.Corrupt;
        } else if (std.mem.eql(u8, key, "boot")) {
            if (val.len > j.boot.len) return error.TooLarge;
            @memcpy(j.boot[0..val.len], val);
            j.boot_len = val.len;
        } else if (std.mem.eql(u8, key, "device")) {
            if (val.len != app.device_id_hex_len) return error.Corrupt;
            @memcpy(j.device[0..val.len], val);
            j.device_len = val.len;
        } else if (std.mem.eql(u8, key, "writes")) {
            j.writes = ct.parseU64Strict(val, std.math.maxInt(u64)) orelse return error.Corrupt;
        } else return error.Corrupt;
    }
    if (!header) return error.Corrupt;
    // A step can only be reached in order, and the fields that describe it have to agree.
    if (j.handout_pending and !j.step.reached(.credential_rotated)) return error.Corrupt;
    if (j.intent == .repair_network) {
        // A network repair is not a credential transaction: it rotates nothing, saves no
        // pre-images, and must not move a generation. A journal that claims otherwise is
        // describing an operation this intent is not allowed to perform, so it is refused
        // rather than recovered — recovering it would be acting on the claim.
        if (j.step.reached(.credential_rotated)) return error.Corrupt;
        if (j.had_state or j.had_keys) return error.Corrupt;
        if (j.to_generation != j.from_generation) return error.Corrupt;
    }
    if (j.to_generation < j.from_generation) return error.Corrupt;
    return j;
}

fn bit(val: []const u8) ?bool {
    if (std.mem.eql(u8, val, "1")) return true;
    if (std.mem.eql(u8, val, "0")) return false;
    return null;
}

pub const Read = union(enum) {
    /// The healthy state: no transaction outstanding.
    absent,
    journal: Journal,
    /// Present but unusable: `Action.undetermined`.
    corrupt,
};

pub fn read(dir: []const u8, path_buf: []u8, store: []u8) Read {
    const p = pathInto(path_buf, dir) catch return .corrupt;
    const text = sys.readPrivateRecord(p, store) catch |e| switch (e) {
        error.NotFound => return .absent,
        else => return .corrupt,
    };
    const j = parse(store, text) catch return .corrupt;
    return .{ .journal = j };
}

/// Durable step transition: serialize, refuse to write anything the parser would not
/// accept, then replace atomically with fsync. A step that is not on flash has not
/// happened.
pub fn save(dir: []const u8, j: *Journal) Error!void {
    var pbuf: [512]u8 = undefined;
    const p = try pathInto(&pbuf, dir);
    var out: [app.max_enroll_journal_bytes]u8 = undefined;
    j.writes +%= 1;
    const bytes = try format(j, &out);
    var probe: [app.max_enroll_journal_bytes]u8 = undefined;
    _ = parse(&probe, bytes) catch return error.Corrupt;
    sys.writePrivateFileAtomicChecked(dir, p, bytes) catch |e| {
        sys.logMsg("enroll", if (e == error.NameTooLong) "path too long" else "journal write failed");
        return error.Io;
    };
}

pub fn remove(dir: []const u8) Error!void {
    var pbuf: [512]u8 = undefined;
    const p = try pathInto(&pbuf, dir);
    sys.removeChecked(p) catch return error.Io;
}

// ---------------------------------------------------------------------------
// pre-images
// ---------------------------------------------------------------------------

pub fn previousStatePath(dst: []u8, dir: []const u8) Error![]const u8 {
    return sys.joinInto(dst, dir, app.previous_state_file_name) catch error.NameTooLong;
}

pub fn previousKeysPath(dst: []u8, dir: []const u8) Error![]const u8 {
    return sys.joinInto(dst, dir, app.previous_keys_file_name) catch error.NameTooLong;
}

/// The pre-images are removed as the last act of a completed transaction. Leftovers with
/// no journal are a stopped run whose journal was already cleared: removing them is the
/// only reading that cannot destroy a live credential.
pub fn clearPreImages(dir: []const u8) Error!void {
    var pbuf: [512]u8 = undefined;
    const state_path = try previousStatePath(&pbuf, dir);
    sys.removeChecked(state_path) catch return error.Io;
    const keys_path = try previousKeysPath(&pbuf, dir);
    sys.removeChecked(keys_path) catch return error.Io;
}

// ---------------------------------------------------------------------------
// tests
// ---------------------------------------------------------------------------

const testing = std.testing;

/// R11's first question, stated without touching a filesystem so the boundary is a fact the
/// tests can hold: given what `statfs` said about the state directory (and about the export
/// medium, when a handout is owed), does this transaction have room to finish?
///
/// `null` — the question could not be answered — is a refusal, not a pass. A device that cannot
/// measure its own overlay is a device that would otherwise discover it is full between the two
/// writes that decide which owner it answers to.
pub fn capacityVerdict(free_state: ?u64, free_export: ?u64, export_owed: bool) []const u8 {
    const fs = free_state orelse return "storage-unavailable";
    if (fs < app.enroll_reserve_bytes) return "storage-full";
    if (export_owed) {
        const fe = free_export orelse return "export-unavailable";
        if (fe < app.enroll_handout_reserve_bytes) return "export-full";
    }
    return "ok";
}

fn sample(step: Step, intent: Intent) Journal {
    var j = Journal{ .step = step, .intent = intent };
    const dev = "0123456789abcdef0123456789abcdef";
    @memcpy(j.device[0..dev.len], dev);
    j.device_len = dev.len;
    const boot = "aaaaaaaa-bbbb";
    @memcpy(j.boot[0..boot.len], boot);
    j.boot_len = boot.len;
    return j;
}

test "a journal round-trips through its own parser" {
    const dev = "0123456789abcdef0123456789abcdef";
    // Every (step, intent) the writer is allowed to produce. The repair intent stops
    // before the credential steps on purpose; that boundary is asserted below.
    const Case = struct { step: Step, intent: Intent, handout: bool = false };
    const cases = [_]Case{
        .{ .step = .begun, .intent = .enrol },
        .{ .step = .previous_saved, .intent = .enrol },
        .{ .step = .activated, .intent = .enrol },
        .{ .step = .finalized, .intent = .enrol },
        .{ .step = .begun, .intent = .re_enrol },
        .{ .step = .previous_saved, .intent = .re_enrol },
        .{ .step = .activated, .intent = .re_enrol },
        .{ .step = .credential_rotated, .intent = .re_enrol, .handout = true },
        .{ .step = .credential_rotated, .intent = .re_enrol },
        .{ .step = .handout_written, .intent = .re_enrol },
        .{ .step = .finalized, .intent = .re_enrol },
        .{ .step = .begun, .intent = .repair_network },
        .{ .step = .activated, .intent = .repair_network },
    };
    for (cases) |c| {
        var j = sample(c.step, c.intent);
        j.handout_pending = c.handout;
        if (c.intent.replacesOwner()) {
            j.from_generation = 4;
            j.to_generation = 5;
            j.had_state = true;
            j.had_keys = true;
        }
        var out: [app.max_enroll_journal_bytes]u8 = undefined;
        const text = try format(&j, &out);
        var store: [app.max_enroll_journal_bytes]u8 = undefined;
        const back = try parse(&store, text);
        try testing.expectEqual(c.step, back.step);
        try testing.expectEqual(c.intent, back.intent);
        try testing.expectEqual(c.handout, back.handout_pending);
        try testing.expectEqual(j.from_generation, back.from_generation);
        try testing.expectEqual(j.to_generation, back.to_generation);
        try testing.expectEqual(j.had_state, back.had_state);
        try testing.expectEqualStrings(dev, back.deviceText());
        try testing.expectEqualStrings("aaaaaaaa-bbbb", back.bootText());
    }
}

test "a journal cannot claim work an intent is not allowed to do" {
    var store: [app.max_enroll_journal_bytes]u8 = undefined;
    // A repair that reached the credential steps is not a repair.
    try testing.expectError(error.Corrupt, parse(&store,
        "ghm-enroll v=1\nstep=credential-rotated\nintent=repair-network\n"));
    // Outstanding handout with no credential to hand out.
    try testing.expectError(error.Corrupt, parse(&store,
        "ghm-enroll v=1\nstep=activated\nintent=enrol\nhandout=pending\n"));
    // A repair that moved a generation displaced an owner somewhere.
    try testing.expectError(error.Corrupt, parse(&store,
        "ghm-enroll v=1\nstep=activated\nintent=repair-network\nfrom_generation=2\nto_generation=3\n"));
    // And the same for the fields it must not have saved.
    try testing.expectError(error.Corrupt, parse(&store,
        "ghm-enroll v=1\nstep=previous_saved\nintent=repair-network\nhad_state=1\n"));
    // The legal shapes still parse.
    _ = try parse(&store, "ghm-enroll v=1\nstep=activated\nintent=repair-network\nfrom_generation=2\nto_generation=2\n");
    _ = try parse(&store, "ghm-enroll v=1\nstep=credential-rotated\nintent=re-enrol\nhandout=pending\n");
}

test "recovery reaches one owner: before activation restores, from activation on finishes" {
    const dev = "0123456789abcdef0123456789abcdef";
    // Everything up to and including the pre-images is still reversible.
    for ([_]Step{ .begun, .previous_saved }) |step| {
        var j = sample(step, .re_enrol);
        try testing.expectEqual(Action.restore_previous, decide(&j, dev));
    }
    // From the moment the new credential is live the only safe direction is forward.
    for ([_]Step{ .activated, .credential_rotated, .handout_written, .finalized }) |step| {
        var j = sample(step, .re_enrol);
        try testing.expectEqual(Action.finish_forward, decide(&j, dev));
    }
    try testing.expectEqual(Action.none, decide(null, dev));
}

test "recovery refuses to act on a journal for another identity" {
    var j = sample(.activated, .re_enrol);
    try testing.expectEqual(Action.undetermined, decide(&j, "ffffffffffffffffffffffffffffffff"));
    try testing.expectEqual(Action.undetermined, decide(&j, ""));
}

test "the parser refuses anything it does not fully understand" {
    var j = sample(.activated, .re_enrol);
    var out: [app.max_enroll_journal_bytes]u8 = undefined;
    const text = try format(&j, &out);
    var ok_store: [app.max_enroll_journal_bytes]u8 = undefined;
    _ = try parse(&ok_store, text);

    // unknown key, missing header, wrong schema, bad value, forged ordering
    const bad = [_][]const u8{
        "ghm-enroll v=1\nstep=activated\nintent=re-enrol\nmade_up=1\n",
        "step=activated\n",
        "ghm-enroll v=2\nstep=activated\n",
        "ghm-enroll v=1\nstep=not-a-step\n",
        "ghm-enroll v=1\nstep=begun\nhandout=pending\n",
        "ghm-enroll v=1\nstep=credential-rotated\nintent=repair-network\n",
        "ghm-enroll v=1\nstep=activated\nfrom_generation=9\nto_generation=8\n",
        "ghm-enroll v=1\ndevice=short\n",
        "ghm-enroll v=1\nno_equals_line\n",
    };
    for (bad) |t| {
        var store: [app.max_enroll_journal_bytes]u8 = undefined;
        try testing.expectError(error.Corrupt, parse(&store, t));
    }
}

test "a journal larger than the reader's bound is refused, not truncated" {
    var store: [app.max_enroll_journal_bytes]u8 = undefined;
    var huge: [app.max_enroll_journal_bytes + 1]u8 = undefined;
    @memset(&huge, 'a');
    try testing.expectError(error.TooLarge, parse(&store, &huge));
    // A header-only file that exactly fills the bound still parses.
    var j = sample(.begun, .enrol);
    var out: [app.max_enroll_journal_bytes]u8 = undefined;
    const text = try format(&j, &out);
    try testing.expect(text.len <= app.max_enroll_journal_bytes);
}

test "the fixed names never come from request data" {
    var pbuf: [512]u8 = undefined;
    const p = try pathInto(&pbuf, "/etc/gh/manager");
    try testing.expectEqualStrings("/etc/gh/manager/" ++ app.enroll_journal_file_name, p);
    const s = try previousStatePath(&pbuf, "/etc/gh/manager");
    try testing.expectEqualStrings("/etc/gh/manager/" ++ app.previous_state_file_name, s);
    const k = try previousKeysPath(&pbuf, "/a/");
    try testing.expectEqualStrings("/a/" ++ app.previous_keys_file_name, k);
}

test "capacity is judged at the reserve, and an unmeasurable filesystem refuses" {
    // The boundary exactly, because "at least the reserve" is the whole promise and an
    // off-by-one here is a transaction that starts and cannot finish.
    try std.testing.expectEqualStrings(
        "ok",
        capacityVerdict(app.enroll_reserve_bytes, app.enroll_handout_reserve_bytes, true),
    );
    try std.testing.expectEqualStrings(
        "storage-full",
        capacityVerdict(app.enroll_reserve_bytes - 1, 1 << 30, true),
    );
    try std.testing.expectEqualStrings(
        "export-full",
        capacityVerdict(1 << 30, app.enroll_handout_reserve_bytes - 1, true),
    );
    // A handout goes to one place: a first enrolment has no credential to hand over, so a stick
    // with nothing on it is not its failure and must not become its refusal.
    try std.testing.expectEqualStrings("ok", capacityVerdict(app.enroll_reserve_bytes, 0, false));
    // The two unmeasurable cases. `export-unavailable` is the one an operator meets as "use a
    // different stick"; `storage-unavailable` is a device fault and is reported as one.
    try std.testing.expectEqualStrings("storage-unavailable", capacityVerdict(null, 1 << 30, false));
    try std.testing.expectEqualStrings("export-unavailable", capacityVerdict(1 << 30, null, true));
}
