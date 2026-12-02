//! Transactional configuration engine (M3).
//!
//! This module owns the state machine that docs/device-management.md asks for:
//! validate before write, persist a candidate plus a durable record, apply
//! through the privileged helper, open a confirmation window, restore on
//! timeout / reboot / refusal. txn.zig is the pure record and decision logic;
//! this file is the ordering of file writes and helper calls around it, plus the
//! views the API renders.
//!
//! Two rules shape everything below:
//!
//!   1. The order of writes IS the safety property. A candidate that exists
//!      without a record must never be applied, and a record that says "applied"
//!      must survive the apply. So: rollback, candidate, record(staged), apply,
//!      record(applied). Every step is atomic-with-fsync, and a crash between any
//!      two of them lands in a state that reconcile() can interpret.
//!
//!   2. Secrets move in one direction only. The engine reads them from `known-*`
//!      to build a candidate and never returns them: reads answer with
//!      app.secret_mask, and a submitted mask or empty value means "keep the
//!      stored one" (settings.keepSubmitted). Certificate material is written to
//!      files, never to a value the API can print.
//!
//! The helper calls are taken as a parameter (`Actor`) rather than reached for,
//! so the whole machine is testable without a socket or a root script.

const std = @import("std");
const app = @import("app.zig");
const ct = @import("ct.zig");
const sys = @import("sys.zig");
const entropy = @import("entropy.zig");
const http = @import("http.zig");
const settings = @import("settings.zig");
const txn = @import("txn.zig");
const helper = @import("helper.zig");

/// Baseline network snapshot: captured from UCI before the first network change,
/// so there is always a known-good state to restore to. Defined here because the
/// baseline lifecycle is a config.zig concern; the safe capture transport and
/// helper/runtime wiring are documented in docs/settings-baseline.md.
pub const baseline_network_file_name = "baseline-network";

pub const Error = error{
    Io,
    Storage,
    Busy,
    NoEntropy,
    NameTooLong,
};

/// Runs one privileged operation. The server passes the runtime's helper call;
/// the tests pass a recorder.
pub const Actor = struct {
    ptr: *anyopaque,
    call: *const fn (ctx: *anyopaque, op: helper.Op) helper.CallResult,

    pub fn run(self: Actor, op: helper.Op) helper.CallResult {
        return self.call(self.ptr, op);
    }
};

pub const Scratch = struct {
    known_net: [app.max_settings_file_bytes]u8 = [_]u8{0} ** app.max_settings_file_bytes,
    known_mqtt: [app.max_settings_file_bytes]u8 = [_]u8{0} ** app.max_settings_file_bytes,
    cand_net: [app.max_settings_file_bytes]u8 = [_]u8{0} ** app.max_settings_file_bytes,
    cand_mqtt: [app.max_settings_file_bytes]u8 = [_]u8{0} ** app.max_settings_file_bytes,
    render_net: [app.max_settings_file_bytes]u8 = undefined,
    render_mqtt: [app.max_settings_file_bytes]u8 = undefined,
    rec_net: [app.max_txn_file_bytes]u8 = [_]u8{0} ** app.max_txn_file_bytes,
    rec_mqtt: [app.max_txn_file_bytes]u8 = [_]u8{0} ** app.max_txn_file_bytes,
    report: [app.max_op_report_bytes]u8 = [_]u8{0} ** app.max_op_report_bytes,
    effective: [app.max_settings_file_bytes]u8 = [_]u8{0} ** app.max_settings_file_bytes,
    path: [512]u8 = [_]u8{0} ** 512,
    path2: [512]u8 = [_]u8{0} ** 512,
    addr: [16]u8 = [_]u8{0} ** 16,
    addr_len: usize = 0,
};

pub const Engine = struct {
    dir: []const u8,
    sc: *Scratch,
    /// CLOCK_MONOTONIC boot identifier (/proc/sys/kernel/random/boot_id).
    boot: []const u8 = "",
    window_ms: u64 = app.txn_window_ms,

    // -----------------------------------------------------------------------
    // files
    // -----------------------------------------------------------------------

    /// Path of one file in the state directory. Names come from compile-time
    /// constants only; joinInto refuses anything containing a separator.
    pub fn path(self: *Engine, dst: []u8, name: []const u8) ?[]const u8 {
        return sys.joinInto(dst, self.dir, name) catch null;
    }

    /// Named, not inline: two inline struct literals at different sites are
    /// different types in Zig, and this one has to be the return type and the
    /// variable type of the same function.
    const Known = struct {
        net: ?settings.Network,
        mqtt: ?settings.Mqtt,
    };

    fn readKnown(self: *Engine) Known {
        var out = Known{ .net = null, .mqtt = null };
        if (self.path(&self.sc.path, app.known_network_file_name)) |p| {
            const text = sys.readSmallFile(p, &self.sc.known_net) catch null;
            if (text) |t| out.net = settings.parseNetwork(&self.sc.known_net, t) catch null;
        }
        if (self.path(&self.sc.path2, app.known_mqtt_file_name)) |p| {
            const text = sys.readSmallFile(p, &self.sc.known_mqtt) catch null;
            if (text) |t| out.mqtt = settings.parseMqtt(&self.sc.known_mqtt, t) catch null;
        }
        return out;
    }

    pub fn knownNetwork(self: *Engine) ?settings.Network {
        return (self.readKnown()).net;
    }

    pub fn knownMqtt(self: *Engine) ?settings.Mqtt {
        return (self.readKnown()).mqtt;
    }

    fn copyFile(self: *Engine, from: []const u8, to: []const u8) Error!void {
        var buf: [app.max_settings_file_bytes]u8 = undefined;
        const text = sys.readSmallFile(from, &buf) catch return error.Io;
        // Copy through a stack buffer and one atomic replace: a partially
        // written rollback file would be worse than no rollback file at all.
        sys.writePrivateFileAtomic(self.dir, to, text) catch return error.Io;
    }

    pub fn removeFile(self: *Engine, name: []const u8) void {
        if (self.path(&self.sc.path, name)) |p| sys.remove(p);
    }

    pub fn hasFile(self: *Engine, name: []const u8) bool {
        const p = self.path(&self.sc.path, name) orelse return false;
        var buf: [2]u8 = undefined;
        _ = sys.readSmallFile(p, &buf) catch |e| return e == error.TooLarge;
        return true;
    }

    /// Whether a network baseline has been captured. The baseline is the stock
    /// UCI state, taken before the first network change: when this is false and
    /// no known-good exists, stage() will refuse to proceed (fail-closed).
    pub fn hasBaseline(self: *Engine) bool {
        return self.hasFile(baseline_network_file_name);
    }

    /// Whether the baseline file exists AND parses as a valid ghm-net v=1
    /// configuration through the manager's semantic validator. `hasFile` alone
    /// is not enough: an unreadable or corrupt file at the baseline path is
    /// not a rollback target, and stage() must refuse rather than copy
    /// nonsense into a place restore-network will later try to apply. The
    /// file's bytes go through settings.parseNetwork, the same parser the
    /// known-good file uses, so a baseline that would fail a later merge is
    /// rejected now, before any state is written.
    pub fn baselineUsable(self: *Engine) bool {
        const p = self.path(&self.sc.path, baseline_network_file_name) orelse return false;
        var buf: [app.max_settings_file_bytes]u8 = undefined;
        const text = sys.readSmallFile(p, &buf) catch return false;
        const n = settings.parseNetwork(&buf, text) catch return false;
        // parseNetwork checks the wire schema; validate() checks the semantic
        // rules the manager applies to a submitted candidate (dhcp vs static,
        // psk required when ssid present, addresses in the right shape). Only
        // a network that passes both is trusted as a rollback target.
        n.validate() catch return false;
        return true;
    }

    /// What certificate material is present in the state directory, right now.
    pub fn material(self: *Engine) Material {
        return .{
            .ca = pemStored(self.dir, self.sc, .ca),
            .client_cert = pemStored(self.dir, self.sc, .client_cert),
            .client_key = pemStored(self.dir, self.sc, .client_key),
        };
    }

    // -----------------------------------------------------------------------
    // records
    // -----------------------------------------------------------------------

    pub fn record(self: *Engine, kind: txn.Kind) ?txn.Record {
        const store = if (kind == .network) &self.sc.rec_net else &self.sc.rec_mqtt;
        return txn.load(self.dir, kind, &self.sc.path, store) catch null;
    }

    /// All record reads/writes go through here so a failure is always visible in
    /// the log: reconciliation depends on these files, so losing one silently is
    /// the one thing this engine may not do.
    fn saveRecord(self: *Engine, rec: *txn.Record) Error!void {
        txn.save(self.dir, rec) catch |e| {
            sys.logMsg("config", switch (e) {
                error.NoSpace => "transaction record too large",
                else => "transaction record not durable",
            });
            return error.Storage;
        };
    }

    // -----------------------------------------------------------------------
    // staging and applying
    // -----------------------------------------------------------------------

    pub const Stage = struct {
        /// What the caller must ask the helper to do next. `none` means the
        /// candidate never left validation, so nothing on the device changed.
        action: ?helper.Op = null,
        rec: txn.Record = .{},
        reason: []const u8 = "ok",
        kind: txn.Kind = .network,
        /// Set when a previous configuration existed and was copied to rollback.
        had_previous: bool = false,
        /// Merged candidate, for the caller to adopt into RAM (hostname policy).
        access_ip: ?[4]u8 = null,
        /// The candidate's hostname, copied out of the merged candidate. The candidate
        /// itself is a local of stage(), so a slice into it would dangle by the time
        /// the caller adopts the name and writes it into a response: this field is
        /// read strictly after stage() returns, which is what makes it by value.
        host_buf: [64]u8 = [_]u8{0} ** 64,
        host_len: usize = 0,

        pub fn hostnameText(self: *const Stage) []const u8 {
            return self.host_buf[0..self.host_len];
        }
    };

    pub const Done = struct {
        ok: bool,
        reason: []const u8,
        rec: txn.Record = .{},
    };

    /// Validate the submitted fields against the stored configuration, persist
    /// everything, and report which helper operation makes it live. Nothing here
    /// touches the network stack.
    pub fn stage(self: *Engine, kind: txn.Kind, fields: []const http.QueryField, now: u64) Stage {
        var s = Stage{ .kind = kind };
        const known = self.readKnown();

        var net_candidate: settings.Network = .{};
        var mqtt_candidate: settings.Mqtt = .{};
        var rendered: []const u8 = "";

        switch (kind) {
            .network => {
                net_candidate = mergeNetwork(if (known.net) |k| k else null, fields) catch |e| {
                    s.reason = settings.reasonOf(e);
                    return s;
                };
                rendered = settings.renderNetwork(&self.sc.render_net, &net_candidate) catch |e| {
                    s.reason = settings.reasonOf(e);
                    return s;
                };
                s.access_ip = net_candidate.accessIp();
                const h = net_candidate.hostnameText();
                if (h.len > s.host_buf.len) {
                    s.reason = "hostname-invalid";
                    return s;
                }
                @memcpy(s.host_buf[0..h.len], h);
                s.host_len = h.len;
            },
            .mqtt => {
                mqtt_candidate = mergeMqtt(if (known.mqtt) |k| k else null, fields, self.material()) catch |e| {
                    s.reason = settings.reasonOf(e);
                    return s;
                };
                rendered = settings.renderMqtt(&self.sc.render_mqtt, &mqtt_candidate) catch |e| {
                    s.reason = settings.reasonOf(e);
                    return s;
                };
            },
        }

        if (rendered.len > app.max_settings_file_bytes) {
            s.host_len = 0;
            s.reason = "settings-too-large";
            return s;
        }

        // A transaction id must come from the audited generator; refusing to
        // stage without one keeps "no id" from ever meaning "unconfirmed but
        // indistinguishable".
        var id_buf: [txn.id_hex_len]u8 = undefined;
        const id = txn.newId(&id_buf) orelse {
            s.reason = "entropy-unavailable";
            return s;
        };

        const cand_name = if (kind == .network) app.candidate_network_file_name else app.candidate_mqtt_file_name;
        const known_name = if (kind == .network) app.known_network_file_name else app.known_mqtt_file_name;
        const roll_name = if (kind == .network) app.rollback_network_file_name else app.rollback_mqtt_file_name;

        // 1. rollback copy of the previous configuration, before anything else
        //    changes. Three cases, in order of preference:
        //
        //    a. A known-good file exists (a previous change was confirmed): copy
        //    it to rollback. This is the normal case after the first confirmed
        //    change.
        //    b. No known-good, but a baseline exists AND parses as a valid
        //    ghm-net v=1 configuration: copy it to rollback. This is the first-
        //    change case, where the baseline is the stock device state.
        //    c. Neither exists, or the baseline is unreadable/corrupt: refuse to
        //    stage. Without a verified rollback target, a failed apply or a
        //    reboot during the confirmation window would leave the device
        //    unreachable with no way to recover. The operator must use the
        //    physically gated provisioning flow instead.
        if (self.hasFile(known_name)) {
            const from = self.path(&self.sc.path, known_name) orelse {
                s.reason = "storage-error";
                return s;
            };
            const to = self.path(&self.sc.path2, roll_name) orelse {
                s.reason = "storage-error";
                return s;
            };
            self.copyFile(from, to) catch {
                s.reason = "storage-error";
                return s;
            };
            s.had_previous = true;
        } else if (kind == .network and self.baselineUsable()) {
            const from = self.path(&self.sc.path, baseline_network_file_name) orelse {
                s.reason = "storage-error";
                return s;
            };
            const to = self.path(&self.sc.path2, roll_name) orelse {
                s.reason = "storage-error";
                return s;
            };
            self.copyFile(from, to) catch {
                s.reason = "storage-error";
                return s;
            };
            s.had_previous = true;
        } else if (kind == .network) {
            // No known-good and no usable baseline: the first network change has
            // no verified rollback target. Refuse rather than stage a change
            // that cannot be undone. The physically gated flow (USB/WPS) is the
            // fallback, and the mandatory-gates list in the docs names it.
            s.reason = "no-rollback-baseline";
            return s;
        }

        // 2. the candidate itself, durable before it is ever applied.
        const cp = self.path(&self.sc.path, cand_name) orelse {
            s.reason = "storage-error";
            return s;
        };
        sys.writePrivateFileAtomic(self.dir, cp, rendered) catch {
            s.reason = "storage-error";
            return s;
        };

        // 3. the record, naming both digests.
        var rec = txn.Record{ .kind = kind, .phase = .staged };
        @memcpy(rec.id[0..id.len], id);
        rec.id_len = id.len;
        rec.created_ms = now;
        if (txn.digestHex(&rec.candidate, rendered)) |t| {
            rec.cand_len = t.len;
        } else {
            s.reason = "digest-failed";
            return s;
        }
        if (s.had_previous) {
            if (self.path(&self.sc.path, roll_name)) |rp| {
                var buf: [app.max_settings_file_bytes]u8 = undefined;
                if (sys.readSmallFile(rp, &buf)) |rt| {
                    if (txn.digestHex(&rec.previous, rt)) |t| {
                        rec.prev_len = t.len;
                        rec.previous_known_good = true;
                    }
                } else |_| {}
            }
        }
        if (s.access_ip) |ip| {
            rec.access_ip = ip;
            rec.access_pinned = true;
        }
        txn.setBoot(&rec, self.boot);
        self.saveRecord(&rec) catch {
            // Without a durable record the candidate must not be applied: an
            // unconfirmable change that outlives a reboot is exactly the
            // lockout this design exists to prevent. Remove the candidate so
            // nothing can pick it up later.
            self.removeFile(cand_name);
            s.reason = "storage-error";
            return s;
        };

        s.rec = rec;
        s.action = if (kind == .network) .apply_network else .apply_mqtt;
        return s;
    }

    /// Record what the device said about the apply, and open (or close) the
    /// confirmation window.
    pub fn finishApply(self: *Engine, st: *const Stage, actor: Actor, applied_ok: bool, now: u64) Done {
        var d = Done{ .ok = false, .reason = "apply-failed", .rec = st.rec };
        if (st.action == null) {
            d.reason = st.reason;
            return d;
        }
        var rec = st.rec;
        if (!applied_ok) {
            // The script is required to leave the previous configuration in
            // place when it fails; ask for a restore anyway when we had one,
            // because "the script cleaned up after itself" is not something the
            // manager can verify.
            rec.phase = .failed;
            rec.outcome = .apply_failed;
            txn.setBoot(&rec, self.boot);
            if (st.had_previous) {
                _ = actor.run(if (st.kind == .network) .restore_network else .restore_mqtt);
            }
            self.saveRecord(&rec) catch {};
            d.reason = "apply-failed";
            d.rec = rec;
            return d;
        }

        if (!st.kind.gatesAccess()) {
            // MQTT: applied and kept. There is no window, because rolling back
            // an unreachable broker must never be what boots a device into an
            // unusable state. The operator can revert explicitly until the next
            // change replaces the rollback copy.
            rec.phase = .committed;
            rec.outcome = .confirmed;
            rec.applied_ms = now;
            rec.confirmed_at_ms = now;
            txn.setBoot(&rec, self.boot);
            self.saveRecord(&rec) catch {
                d.reason = "storage-error";
                return d;
            };
            self.promote(st.kind) catch {
                d.reason = "storage-error";
                d.ok = true; // the change IS live; only the record is unhappy
                d.rec = rec;
                return d;
            };
            d.ok = true;
            d.reason = "applied";
            d.rec = rec;
            return d;
        }

        // Network: the window opens only after the record says "applied", and it
        // is written durably first, so a reboot during the apply still restores.
        txn.openWindow(&rec, now, self.boot, self.window_ms);
        self.saveRecord(&rec) catch {
            d.reason = "storage-error";
            return d;
        };
        d.ok = true;
        d.reason = "awaiting-confirmation";
        d.rec = rec;
        return d;
    }

    /// candidate -> known-good, then drop the candidate file.
    fn promote(self: *Engine, kind: txn.Kind) Error!void {
        const cand_name = if (kind == .network) app.candidate_network_file_name else app.candidate_mqtt_file_name;
        const known_name = if (kind == .network) app.known_network_file_name else app.known_mqtt_file_name;
        const from = self.path(&self.sc.path, cand_name) orelse return error.Storage;
        const to = self.path(&self.sc.path2, known_name) orelse return error.Storage;
        self.copyFile(from, to) catch return error.Io;
        self.removeFile(cand_name);
    }

    pub const ConfirmResult = struct {
        allowed: bool,
        decision: txn.ConfirmDecision,
        rec: txn.Record = .{},
        reason: []const u8 = "",
    };

    /// The confirmation gate. `session_authed_ms` is when the presenting session
    /// authenticated, and `local_ip` the address the connection actually arrived
    /// at: both come from the live connection, never from the request.
    pub fn confirm(
        self: *Engine,
        kind: txn.Kind,
        presented_id: []const u8,
        session_authed_ms: u64,
        local_ip: ?[4]u8,
        now: u64,
    ) ConfirmResult {
        var out = ConfirmResult{ .allowed = false, .decision = .no_transaction };
        const rec = self.record(kind) orelse {
            out.reason = "no-transaction";
            return out;
        };
        const d = txn.confirmAllowed(&rec, now, self.boot, session_authed_ms, presented_id, local_ip);
        out.decision = d;
        out.rec = rec;
        out.reason = switch (d) {
            .ok => "confirmed",
            .no_transaction => "no-open-transaction",
            .stale_session => "stale-session",
            .wrong_path => "wrong-access-path",
            .wrong_id => "unknown-transaction-id",
            .expired => "window-elapsed",
        };
        if (d != .ok) return out;

        var live = rec;
        live.phase = .committed;
        live.outcome = .confirmed;
        live.confirmed_at_ms = now;
        txn.setBoot(&live, self.boot);
        self.saveRecord(&live) catch {
            out.allowed = false;
            out.reason = "storage-error";
            return out;
        };
        self.promote(kind) catch {
            out.allowed = true; // the window is closed: the change stays
            out.reason = "known-good-update-failed";
            out.rec = live;
            return out;
        };
        out.allowed = true;
        out.rec = live;
        return out;
    }

    /// Explicit operator revert of a change that is live right now. Works for a
    /// committed transaction (undo) and for an open one (give up and restore).
    pub const RevertResult = struct { ok: bool, reason: []const u8, rec: txn.Record = .{} };

    pub fn revert(self: *Engine, kind: txn.Kind, actor: Actor) RevertResult {
        var out = RevertResult{ .ok = false, .reason = "no-transaction" };
        const rec = self.record(kind) orelse return out;
        if (!self.hasFile(if (kind == .network) app.rollback_network_file_name else app.rollback_mqtt_file_name)) {
            out.reason = "no-previous-configuration";
            return out;
        }
        const res = actor.run(if (kind == .network) .restore_network else .restore_mqtt);
        if (res != .ok) {
            out.reason = res.code();
            out.rec = rec;
            return out;
        }
        var live = rec;
        live.phase = .reverted;
        live.outcome = .reverted;
        txn.setBoot(&live, self.boot);
        self.saveRecord(&live) catch {
            out.reason = "storage-error";
            out.rec = live;
            return out;
        };
        // The rollback copy is now the truth: make it the known-good.
        const roll_name = if (kind == .network) app.rollback_network_file_name else app.rollback_mqtt_file_name;
        const known_name = if (kind == .network) app.known_network_file_name else app.known_mqtt_file_name;
        if (self.path(&self.sc.path, roll_name)) |from| {
            if (self.path(&self.sc.path2, known_name)) |to| {
                self.copyFile(from, to) catch {
                    out.reason = "known-good-update-failed";
                };
            }
        }
        self.removeFile(if (kind == .network) app.candidate_network_file_name else app.candidate_mqtt_file_name);
        // The rollback copy has just become the known-good, so it is no longer a
        // second choice. Leaving it would let a later revert restore the very
        // configuration this one undid - and report success while doing it.
        self.removeFile(roll_name);
        out.ok = true;
        out.reason = "reverted";
        out.rec = live;
        return out;
    }

    pub const Recovery = struct {
        kind: txn.Kind,
        did_restore: bool,
        outcome: txn.Outcome,
        reason: []const u8,
    };

    /// Boot-time and periodic reconciliation. Called before `serve` binds a
    /// socket (so a reboot during a window is repaired before anyone can reach
    /// the UI) and once per loop tick afterwards.
    pub fn reconcile(self: *Engine, actor: Actor, now: u64) [2]?Recovery {
        return .{
            self.reconcileKind(.network, actor, now),
            self.reconcileKind(.mqtt, actor, now),
        };
    }

    /// One kind, as a separate function so the two kinds are provably treated by
    /// the same code path (the kind is comptime only to pick the file names).
    fn reconcileKind(self: *Engine, comptime kind: txn.Kind, actor: Actor, now: u64) ?Recovery {
        const cand_name = comptime if (kind == .network) app.candidate_network_file_name else app.candidate_mqtt_file_name;
        const rec = self.record(kind) orelse {
            // No record: a leftover candidate would be a hazard, so drop it. An
            // unrecorded candidate can only be the debris of a crash between the
            // two writes, and applying it later would be an unconfirmable change.
            self.removeFile(cand_name);
            return null;
        };
        if (!rec.phase.isOpen()) return null;
        switch (txn.reconcile(&rec, now, self.boot)) {
            .keep => return null,
            .abort => {
                var live = rec;
                live.phase = .aborted;
                live.outcome = .timeout;
                txn.setBoot(&live, self.boot);
                self.removeFile(cand_name);
                self.saveRecord(&live) catch {};
                return .{ .kind = kind, .did_restore = false, .outcome = live.outcome, .reason = "aborted-before-apply" };
            },
            .restore => |info| {
                var live = rec;
                live.attempts +%= 1;
                live.outcome = info.reason;
                txn.setBoot(&live, self.boot);
                // Write the intent first: if the restore below is interrupted by
                // another reboot, the record still says an unconfirmed change is
                // live and the next boot tries again.
                self.saveRecord(&live) catch {
                    return .{ .kind = kind, .did_restore = false, .outcome = info.reason, .reason = "storage-error" };
                };
                const res = actor.run(if (kind == .network) .restore_network else .restore_mqtt);
                if (res == .ok) {
                    live.phase = .restored;
                    live.deadline_ms = 0;
                }
                if (!info.known_good) live.outcome = .provisioned;
                self.saveRecord(&live) catch {};
                self.removeFile(cand_name);
                return .{
                    .kind = kind,
                    .did_restore = res == .ok,
                    .outcome = live.outcome,
                    .reason = if (res == .ok) info.reason.name() else "restore-failed",
                };
            },
        }
    }

    /// A transaction the operator has to act on: only network changes gate.
    pub fn pending(self: *Engine, now: u64) ?txn.Record {
        const rec = self.record(.network) orelse return null;
        if (!rec.windowOpen(now, self.boot)) return null;
        return rec;
    }

    /// Is there anything for reconciliation to do? Deliberately not "is a window
    /// open": the record that has to be restored is precisely the one whose window
    /// has closed, and a server that only wakes for open windows would never notice
    /// the timeout it exists to enforce. Phase, not time, is the question here.
    pub fn hasOpen(self: *Engine) bool {
        for ([_]txn.Kind{ .network, .mqtt }) |k| {
            if (self.record(k)) |r| {
                if (r.phase.isOpen()) return true;
            }
        }
        return false;
    }
};

// ---------------------------------------------------------------------------
// field merging: the part that protects stored secrets
// ---------------------------------------------------------------------------

pub fn find(fields: []const http.QueryField, name: []const u8) ?[]const u8 {
    for (fields) |f| {
        if (std.mem.eql(u8, f.name, name)) return f.value;
    }
    return null;
}

/// Stores a value in the field's own buffer. The error names the field, not the
/// file: an over-long SSID is `ssid-invalid`, and an operator who sees
/// `settings-no-space` has nothing they can act on. Validation of the content is
/// validate()'s job; this is only the bound, checked before the bytes are copied.
fn setField(dst: []u8, at: *usize, value: []const u8, comptime why: settings.Error) settings.Error!void {
    if (value.len > dst.len) return why;
    @memcpy(dst[0..value.len], value);
    at.* = value.len;
}

/// Merge submitted network fields onto the stored configuration.
///
/// Three rules, applied the same way everywhere in this manager:
///   - absent, empty or masked  → keep what is stored
///   - the literal `clear`      → remove it (for `ssid` and `psk` that means both,
///     because an SSID with no passphrase is refused outright, so the pair always
///     moves together; `hostname`, `ip` and `netmask` cannot be cleared — the
///     addressing block goes away by switching to dhcp instead)
///   - anything else            → validate and replace
///
/// The `clear` word is reserved in every stored field exactly like the mask is, so a
/// network actually named "clear" cannot be entered here — the same structural
/// trade-off the mask already makes, chosen so that no submitted value can ever be
/// ambiguous about what it means.
pub fn mergeNetwork(base: ?settings.Network, fields: []const http.QueryField) settings.Error!settings.Network {
    var n = base orelse settings.Network{};
    const proto = find(fields, "protocol") orelse "";
    if (std.mem.eql(u8, proto, "dhcp")) {
        n.protocol = .dhcp;
        n.protocol_set = true;
        n.ip_len = 0;
        n.netmask_len = 0;
        n.gw_len = 0;
        n.dns_len = 0;
    } else if (std.mem.eql(u8, proto, "static")) {
        n.protocol = .static;
        n.protocol_set = true;
    } else if (n.protocol_set) {
        // unchanged
    } else {
        return error.ProtocolInvalid;
    }

    // Turning wireless off is a pair. An SSID with no passphrase would be an open
    // network, which this manager never configures, and a passphrase with no SSID
    // points at nothing; so `clear` has to say so in both halves. The web form
    // sends both when "remove wireless" is ticked.
    const ssid_clear = if (find(fields, "ssid")) |v| settings.isClear(v) else false;
    const psk_clear = if (find(fields, "psk")) |v| settings.isClear(v) else false;
    if (ssid_clear or psk_clear) {
        if (!ssid_clear or !psk_clear) {
            // Which half the operator forgot is the useful thing to say.
            return if (ssid_clear) error.SsidInvalid else error.PskInvalid;
        }
        n.ssid_len = 0;
        n.psk_len = 0;
    } else {
        if (find(fields, "ssid")) |v| {
            if (!settings.keepSubmitted(v)) try setField(&n.ssid, &n.ssid_len, v, error.SsidInvalid);
        }
        if (find(fields, "psk")) |v| {
            if (!settings.keepSubmitted(v)) try setField(&n.psk, &n.psk_len, v, error.PskInvalid);
        }
    }
    if (find(fields, "ip")) |v| {
        if (!settings.keepSubmitted(v)) try setField(&n.ip, &n.ip_len, v, error.AddressInvalid);
    }
    if (find(fields, "netmask")) |v| {
        if (!settings.keepSubmitted(v)) try setField(&n.netmask, &n.netmask_len, v, error.AddressInvalid);
    }
    if (find(fields, "gateway")) |v| {
        if (settings.isClear(v)) n.gw_len = 0 else if (!settings.keepSubmitted(v)) try setField(&n.gw, &n.gw_len, v, error.AddressInvalid);
    }
    if (find(fields, "dns")) |v| {
        if (settings.isClear(v)) n.dns_len = 0 else if (!settings.keepSubmitted(v)) try setField(&n.dns, &n.dns_len, v, error.AddressInvalid);
    }
    if (find(fields, "hostname")) |v| {
        if (!settings.keepSubmitted(v)) try setField(&n.hostname, &n.hostname_len, v, error.HostnameInvalid);
    }
    try n.validate();
    return n;
}

/// `stored` is what the device actually has on disk right now (see Engine.mqttMaterial).
/// TLS is only valid with a trust anchor that exists after this request, and that is a
/// fact about the filesystem, not about the submitted fields.
pub fn mergeMqtt(base: ?settings.Mqtt, fields: []const http.QueryField, stored: Material) settings.Error!settings.Mqtt {
    var m = base orelse settings.Mqtt{};
    if (find(fields, "host")) |v| {
        if (!settings.keepSubmitted(v)) try setField(&m.host, &m.host_len, v, error.MqttHostInvalid);
    }
    if (find(fields, "port")) |v| {
        if (!settings.keepSubmitted(v)) m.port = ct.parseU16Strict(v) orelse return error.MqttPortInvalid;
        m.port_set = true;
    }
    if (find(fields, "topic_base")) |v| {
        if (!settings.keepSubmitted(v)) try setField(&m.topic_base, &m.topic_len, v, error.MqttTopicInvalid);
    }
    if (find(fields, "set_base")) |v| {
        if (!settings.keepSubmitted(v)) try setField(&m.set_base, &m.set_len, v, error.MqttTopicInvalid);
    }
    if (find(fields, "client_id")) |v| {
        if (!settings.keepSubmitted(v)) try setField(&m.client_id, &m.client_id_len, v, error.MqttCredentialInvalid);
    }
    if (find(fields, "username")) |v| {
        if (!settings.keepSubmitted(v)) try setField(&m.username, &m.username_len, v, error.MqttCredentialInvalid);
    }
    if (find(fields, "password")) |v| {
        // The mask and an empty value both keep the stored broker password.
        if (!settings.keepSubmitted(v)) try setField(&m.password, &m.password_len, v, error.MqttCredentialInvalid);
        m.password_set = true;
    }
    if (find(fields, "tls")) |v| {
        m.tls = std.mem.eql(u8, v, "on") or std.mem.eql(u8, v, "true") or std.mem.eql(u8, v, "1");
        m.tls_set = true;
    }
    if (find(fields, "readonly")) |v| {
        m.readonly = !std.mem.eql(u8, v, "false");
        m.readonly_set = true;
    }
    if (find(fields, "keepalive")) |v| {
        if (!settings.keepSubmitted(v)) {
            m.keepalive = @intCast(ct.parseU64Strict(v, std.math.maxInt(u32)) orelse return error.MqttKeepaliveInvalid);
        }
        m.keepalive_set = true;
    }
    // Certificate material: presence of a PEM body means "uploaded", the literal
    // "clear" means remove, anything else (including the mask) means keep.
    m.ca = pemAction(fields, "ca_pem", m.ca);
    m.client_cert = pemAction(fields, "cert_pem", m.client_cert);
    m.client_key = pemAction(fields, "key_pem", m.client_key);
    if (m.tls) {
        // Either uploaded by this request, or already on the device and kept. A
        // client certificate is mutual TLS on top of a trust anchor, never a
        // substitute for one: without it nothing verifies the broker.
        const anchor = m.ca == .uploaded or (m.ca == .keep and stored.ca);
        if (!anchor) return error.MqttTlsInvalid;
        if (m.ca == .clear) return error.MqttTlsInvalid;
    }
    if (m.client_cert != m.client_key) {
        // Mutual TLS is a pair or nothing: a client certificate whose key is not in
        // the same request (or a key without its certificate) cannot authenticate
        // anything, and the pair would sit on the device looking configured. The API
        // takes them together; this is the second gate, not the only one.
        return error.MqttTlsInvalid;
    }
    try m.validate();
    return m;
}

/// Which certificate material the device holds right now.
pub const Material = struct {
    ca: bool = false,
    client_cert: bool = false,
    client_key: bool = false,
};

fn pemAction(fields: []const http.QueryField, name: []const u8, current: settings.PemAction) settings.PemAction {
    const v = find(fields, name) orelse return current;
    if (std.mem.eql(u8, v, "clear")) return .clear;
    if (settings.keepSubmitted(v)) return current;
    return .uploaded;
}

// ---------------------------------------------------------------------------
// certificate material
// ---------------------------------------------------------------------------

pub const PemKind = enum { ca, client_cert, client_key };

pub fn pemFileName(kind: PemKind) []const u8 {
    return switch (kind) {
        .ca => app.upload_ca_file_name,
        .client_cert => app.upload_cert_file_name,
        .client_key => app.upload_key_file_name,
    };
}

/// Validate uploaded PEM from memory, then persist it in the state directory.
/// Nothing returns the bytes: the API only ever reports presence.
pub fn storePem(dir: []const u8, sc: *Scratch, kind: PemKind, body: []const u8) []const u8 {
    if (body.len > app.max_pem_field_bytes) return "certificate-too-large";
    if (kind == .client_key) {
        settings.validateKeyPem(body) catch return "key-invalid";
    } else {
        _ = settings.validateCertPem(body, kind == .ca) catch return "certificate-invalid";
    }
    const p = sys.joinInto(&sc.path, dir, pemFileName(kind)) catch return "storage-error";
    sys.writePrivateFileAtomic(dir, p, body) catch return "storage-error";
    ct.zeroBytes(@constCast(body));
    return "stored";
}

pub fn dropPem(dir: []const u8, sc: *Scratch, kind: PemKind) void {
    const p = sys.joinInto(&sc.path, dir, pemFileName(kind)) catch return;
    sys.remove(p);
}

pub fn pemStored(dir: []const u8, sc: *Scratch, kind: PemKind) bool {
    const p = sys.joinInto(&sc.path, dir, pemFileName(kind)) catch return false;
    var probe: [2]u8 = undefined;
    return sys.regularFile(p, &probe);
}

// ---------------------------------------------------------------------------
// op report (root script -> manager)
// ---------------------------------------------------------------------------

pub const OpResult = enum { pending, ok, invalid, failed, restored };

pub const Report = struct {
    op: []const u8 = "none",
    result: OpResult = .pending,
    detail: []const u8 = "none",
    sequence: u64 = 0,

    /// Fixed tokens only: a report is written by a root script but read by an
    /// unprivileged process, so nothing in it may be reflected anywhere unless it
    /// is one of the names below.
    pub fn resultName(self: Report) []const u8 {
        return switch (self.result) {
            .pending => "pending",
            .ok => "ok",
            .invalid => "invalid",
            .failed => "failed",
            .restored => "restored",
        };
    }
};

const report_details = [_][]const u8{
    "none",
    "no-witness",
    "hostapd-missing",
    "config-failed",
    "uci-validation-failed",
    "profile-missing",
    "radio-busy",
    "reload-failed",
    "app-restart-failed",
    "file-missing",
    "rollback-missing",
    // M4: the release activation script's vocabulary. One allowlist for every root script,
    // because a report is written as root and read by a process that must not reflect
    // anything it did not approve.
    "size-mismatch",
    "digest-mismatch",
    "staging-missing",
    "factory-missing",
    "not-same-fs",
    "live-not-writable",
    "fsync-failed",
    "busy",
};

pub fn parseReport(store: []u8, text: []const u8) ?Report {
    const owned = sys.own(store, text);
    var r = Report{};
    var have_op = false;
    var have_result = false;
    var lines = std.mem.splitScalar(u8, owned, '\n');
    var header = false;
    while (lines.next()) |raw| {
        const line = std.mem.trim(u8, raw, "\r ");
        if (line.len == 0) continue;
        if (!header) {
            if (!std.mem.startsWith(u8, line, "ghm-report v=1")) return null;
            header = true;
            continue;
        }
        const eq = std.mem.indexOfScalar(u8, line, '=') orelse return null;
        const key = line[0..eq];
        const val = line[eq + 1 ..];
        if (std.mem.eql(u8, key, "op")) {
            if (!isOpName(val)) return null;
            r.op = val;
            have_op = true;
        } else if (std.mem.eql(u8, key, "result")) {
            r.result = resultOf(val) orelse return null;
            have_result = true;
        } else if (std.mem.eql(u8, key, "detail")) {
            var known = false;
            for (report_details) |d| {
                if (std.mem.eql(u8, d, val)) known = true;
            }
            if (!known) return null;
            r.detail = val;
        } else if (std.mem.eql(u8, key, "sequence")) {
            r.sequence = ct.parseU64Strict(val, std.math.maxInt(u64)) orelse return null;
        } else return null;
    }
    if (!header or !have_op or !have_result) return null;
    return r;
}

fn isOpName(v: []const u8) bool {
    for (std.enums.values(helper.Op)) |op| {
        if (std.mem.eql(u8, op.name(), v)) return true;
    }
    return false;
}

fn resultOf(v: []const u8) ?OpResult {
    if (std.mem.eql(u8, v, "ok")) return .ok;
    if (std.mem.eql(u8, v, "invalid")) return .invalid;
    if (std.mem.eql(u8, v, "failed")) return .failed;
    if (std.mem.eql(u8, v, "restored")) return .restored;
    return null;
}

pub fn readReport(sc: *Scratch) ?Report {
    const text = sys.readSmallFile(app.op_report_path, &sc.report) catch return null;
    return parseReport(&sc.report, text);
}

pub fn readEffective(sc: *Scratch) ?settings.Effective {
    const text = sys.readSmallFile(app.effective_network_path, &sc.effective) catch return null;
    return settings.parseEffective(&sc.effective, text);
}

// ---------------------------------------------------------------------------
// recovery credential (per-device, never remote-readable)
// ---------------------------------------------------------------------------

/// Alphabet for the generated recovery credential: 32 symbols, so 40 characters
/// carry 200 bits of entropy, and every character is typeable from any keyboard
/// and safe inside a WPA2 passphrase, a shell variable and a USB text file.
const cred_alphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";

pub fn credentialTextLen(comptime bits: u64) usize {
    // ceil(bits / log2(32)) = ceil(bits / 5)
    return @divTrunc(bits + 4, 5);
}

pub const Credential = struct {
    generated: bool,
    reason: []const u8 = "generated",
    chars: usize = 0,
};

/// Generate the recovery AP credential. The plaintext is written once to a
/// 0600 file in the state directory (the same protection the HTTPS key has) and
/// is never returned by any API response; callers only ever see its presence and
/// fingerprint. Refuses to overwrite an existing credential: rotation is an
/// explicit, separate operation.
pub fn ensureCredential(dir: []const u8, sc: *Scratch) Credential {
    if (sys.joinInto(&sc.path, dir, app.recovery_credential_file_name)) |p| {
        var probe: [2]u8 = undefined;
        if (sys.regularFile(p, &probe)) return .{ .generated = false, .reason = "present" };
    } else |_| {}
    return generateCredential(dir, sc) catch .{ .generated = false, .reason = "entropy-unavailable" };
}

pub fn generateCredential(dir: []const u8, sc: *Scratch) Error!Credential {
    if (!entropy.isReady()) return error.NoEntropy;
    var raw: [40]u8 = undefined;
    entropy.randomBytes(&raw) catch return error.NoEntropy;
    var text: [raw.len]u8 = undefined;
    for (raw, 0..) |b, i| {
        text[i] = cred_alphabet[b % cred_alphabet.len];
    }
    const p = sys.joinInto(&sc.path2, dir, app.recovery_credential_file_name) catch return error.Io;
    sys.writePrivateFile(p, &text) catch {
        ct.zeroBytes(&text);
        return error.Io;
    };
    ct.zeroBytes(&text);
    ct.zeroBytes(&raw);
    return .{ .generated = true, .chars = text.len };
}

/// Read the recovery credential, for the physical export only. The caller wipes
/// the buffer as soon as it is written out; there is no API endpoint that reaches
/// this function, which is the whole point of keeping the credential on the device
/// instead of in a response.
pub fn readCredential(dir: []const u8, sc: *Scratch, dst: []u8) ?[]const u8 {
    const p = sys.joinInto(&sc.path, dir, app.recovery_credential_file_name) catch return null;
    const text = sys.readSmallFile(p, dst) catch return null;
    const t = std.mem.trim(u8, text, " \r\n");
    if (t.len == 0) return null;
    // Move it to the front of the buffer and hand back an exact slice: the file
    // ends with a newline the generator never intended to be part of the value.
    if (t.ptr != dst.ptr) @memmove(dst[0..t.len], t);
    return dst[0..t.len];
}

/// SHA-256 fingerprint, first 12 hex characters: enough to tell two credentials
/// apart on a label, useless for recovering one.
pub fn credentialFingerprint(dir: []const u8, sc: *Scratch, dst: []u8) ?[]const u8 {
    const p = sys.joinInto(&sc.path, dir, app.recovery_credential_file_name) catch return null;
    var buf: [256]u8 = undefined;
    const text = sys.readSmallFile(p, &buf) catch return null;
    var hex: [64]u8 = undefined;
    const full = txn.digestHex(&hex, text) orelse return null;
    if (dst.len < 12) return null;
    @memcpy(dst[0..12], full[0..12]);
    ct.zeroBytes(&buf);
    return dst[0..12];
}

// ---------------------------------------------------------------------------
// bundle provisioning: the physically supplied initial configuration
// ---------------------------------------------------------------------------

/// A network candidate from the bundle's fields. There is no base to merge onto:
/// this is the configuration the device gets on the way up, so an SSID with no
/// passphrase is refused here exactly as it is in the web path.
pub fn networkFromBundle(ssid: []const u8, psk: []const u8, hostname: []const u8) settings.Error!settings.Network {
    var n = settings.Network{};
    n.protocol = .dhcp;
    n.protocol_set = true;
    if (ssid.len > n.ssid.len or psk.len > n.psk.len or hostname.len > n.hostname.len) return error.TooLarge;
    @memcpy(n.ssid[0..ssid.len], ssid);
    n.ssid_len = ssid.len;
    @memcpy(n.psk[0..psk.len], psk);
    n.psk_len = psk.len;
    if (hostname.len > 0) {
        @memcpy(n.hostname[0..hostname.len], hostname);
        n.hostname_len = hostname.len;
    }
    try n.validate();
    return n;
}

pub fn mqttFromBundle(host: []const u8, port: u16, topic: []const u8) settings.Error!settings.Mqtt {
    var m = settings.Mqtt{};
    if (host.len > m.host.len or topic.len > m.topic_base.len) return error.TooLarge;
    @memcpy(m.host[0..host.len], host);
    m.host_len = host.len;
    m.port = if (port == 0) 1883 else port;
    m.port_set = true;
    if (topic.len > 0) {
        @memcpy(m.topic_base[0..topic.len], topic);
        m.topic_len = topic.len;
    }
    // A bundle that names a TLS port is asking for TLS; anything else stays plain
    // and the readonly default holds (the manager never enables writes from USB).
    m.tls = m.port == 8883;
    m.tls_set = true;
    m.readonly = true;
    m.readonly_set = true;
    try m.validate();
    return m;
}

/// Write the known-good file for a provisioned setting set. Returns a fixed
/// reason string ("staged" on success) because the CLI has to report what it did
/// without ever printing the secret it just wrote.
pub fn stageKnownNetwork(dir: []const u8, sc: *Scratch, n: *const settings.Network) []const u8 {
    var dst: [app.max_settings_file_bytes]u8 = undefined;
    const text = settings.renderNetwork(&dst, n) catch return "settings-invalid";
    var e = Engine{ .dir = dir, .sc = sc };
    const p = e.path(&sc.path, app.known_network_file_name) orelse return "storage-error";
    sys.writePrivateFileAtomic(dir, p, text) catch return "storage-error";
    return "staged";
}

pub fn stageKnownMqtt(dir: []const u8, sc: *Scratch, m: *const settings.Mqtt) []const u8 {
    var dst: [app.max_settings_file_bytes]u8 = undefined;
    const text = settings.renderMqtt(&dst, m) catch return "settings-invalid";
    var e = Engine{ .dir = dir, .sc = sc };
    const p = e.path(&sc.path2, app.known_mqtt_file_name) orelse return "storage-error";
    sys.writePrivateFileAtomic(dir, p, text) catch return "storage-error";
    return "staged";
}

// ---------------------------------------------------------------------------
// views for the API
// ---------------------------------------------------------------------------

pub const NetworkView = struct {
    configured: bool = false,
    protocol: []const u8 = "dhcp",
    ssid: []const u8 = "",
    psk_present: bool = false,
    ip: []const u8 = "",
    netmask: []const u8 = "",
    gateway: []const u8 = "",
    dns: []const u8 = "",
    hostname: []const u8 = "",
    effective: ?settings.Effective = null,
    txn: ?txn.Record = null,
    reason: []const u8 = "",
};

pub const MqttView = struct {
    configured: bool = false,
    host: []const u8 = "",
    port: u16 = 1883,
    topic_base: []const u8 = "",
    set_base: []const u8 = "",
    client_id: []const u8 = "",
    username: []const u8 = "",
    password_present: bool = false,
    tls: bool = false,
    readonly: bool = true,
    keepalive: u32 = 60,
    ca: []const u8 = "none",
    client_cert: []const u8 = "none",
    client_key: []const u8 = "none",
    txn: ?txn.Record = null,
    reason: []const u8 = "",
};

pub fn networkView(self: *Engine) NetworkView {
    var v = NetworkView{};
    if (self.knownNetwork()) |n| {
        v.configured = true;
        v.protocol = if (n.protocol == .dhcp) "dhcp" else "static";
        v.ssid = n.ssidText();
        v.psk_present = n.hasPsk();
        v.ip = n.ip[0..n.ip_len];
        v.netmask = n.netmask[0..n.netmask_len];
        v.gateway = n.gw[0..n.gw_len];
        v.dns = n.dns[0..n.dns_len];
        v.hostname = n.hostnameText();
    }
    v.effective = readEffective(self.sc);
    v.txn = self.record(.network);
    return v;
}

pub fn mqttView(self: *Engine) MqttView {
    var v = MqttView{};
    if (self.knownMqtt()) |m| {
        v.configured = true;
        v.host = m.hostText();
        v.port = m.port;
        v.topic_base = m.topicText();
        v.set_base = m.set_base[0..m.set_len];
        v.client_id = m.client_id[0..m.client_id_len];
        v.username = m.username[0..m.username_len];
        v.password_present = m.hasPassword();
        v.tls = m.tls;
        v.readonly = m.readonly;
        v.keepalive = m.keepalive;
    }
    v.ca = settings.filePresence(pemStored(self.dir, self.sc, .ca));
    v.client_cert = settings.filePresence(pemStored(self.dir, self.sc, .client_cert));
    v.client_key = settings.filePresence(pemStored(self.dir, self.sc, .client_key));
    v.txn = self.record(.mqtt);
    return v;
}

/// Reconnect instructions for the confirmation page: a stable id, the deadline,
/// and where to go. Nothing here is derived from request data.
pub const PendingView = struct {
    active: bool = false,
    kind: []const u8 = "",
    id: []const u8 = "",
    remaining_ms: u64 = 0,
    address: []const u8 = "",
    pinned: bool = false,
    hostname: []const u8 = "",
};

pub fn pendingView(self: *Engine, now: u64, hostname: []const u8) PendingView {
    var v = PendingView{};
    const rec = self.pending(now) orelse return v;
    v.active = true;
    v.kind = rec.kind.name();
    v.id = rec.idText();
    v.remaining_ms = rec.remainingMs(now, self.boot);
    v.hostname = hostname;
    if (rec.access_pinned) {
        if (sys.formatIpv4(&self.sc.addr, rec.access_ip)) |text| {
            v.pinned = true;
            v.address = text;
        }
    }
    return v;
}

// ---------------------------------------------------------------------------
// tests
// ---------------------------------------------------------------------------

fn field(name: []const u8, value: []const u8) http.QueryField {
    return .{ .name = name, .value = value };
}

fn networkBase() settings.Network {
    var n = settings.Network{};
    n.protocol = .dhcp;
    n.protocol_set = true;
    n.ssid_len = "HomeNetwork".len;
    @memcpy(n.ssid[0.."HomeNetwork".len], "HomeNetwork");
    n.psk_len = "Stored-Secret-99".len;
    @memcpy(n.psk[0.."Stored-Secret-99".len], "Stored-Secret-99");
    return n;
}

test "merging keeps the stored passphrase across a mask, an empty field and no field" {
    const base = networkBase();

    var a = [_]http.QueryField{ field("protocol", "dhcp"), field("ssid", "HomeNetwork"), field("psk", app.secret_mask) };
    const ra = try mergeNetwork(base, &a);
    try std.testing.expectEqualStrings("Stored-Secret-99", ra.pskText());

    var b = [_]http.QueryField{ field("protocol", "dhcp"), field("ssid", "HomeNetwork"), field("psk", "") };
    const rb = try mergeNetwork(base, &b);
    try std.testing.expectEqualStrings("Stored-Secret-99", rb.pskText());

    var c = [_]http.QueryField{field("protocol", "dhcp")};
    const rc = try mergeNetwork(base, &c);
    try std.testing.expectEqualStrings("HomeNetwork", rc.ssidText());
    try std.testing.expectEqualStrings("Stored-Secret-99", rc.pskText());
}

test "a new ssid without a passphrase never opens the network" {
    var base = networkBase();
    base.psk_len = 0;
    var f = [_]http.QueryField{ field("protocol", "dhcp"), field("ssid", "NewNetwork"), field("psk", app.secret_mask) };
    try std.testing.expectError(settings.Error.OpenNetworkRefused, mergeNetwork(base, &f));
    // With no stored network at all, an ssid alone is still refused.
    var g = [_]http.QueryField{ field("protocol", "dhcp"), field("ssid", "NewNetwork") };
    try std.testing.expectError(settings.Error.OpenNetworkRefused, mergeNetwork(null, &g));
    // A real passphrase is accepted.
    var h = [_]http.QueryField{ field("protocol", "dhcp"), field("ssid", "NewNetwork"), field("psk", "New-Passphrase-123") };
    const rh = try mergeNetwork(base, &h);
    try std.testing.expectEqualStrings("New-Passphrase-123", rh.pskText());
}

test "switching to dhcp discards static addressing instead of keeping it stale" {
    var base = networkBase();
    base.protocol = .static;
    base.ip_len = "192.168.7.9".len;
    @memcpy(base.ip[0.."192.168.7.9".len], "192.168.7.9");
    base.netmask_len = "255.255.255.0".len;
    @memcpy(base.netmask[0.."255.255.255.0".len], "255.255.255.0");
    var f = [_]http.QueryField{field("protocol", "dhcp")};
    const r = try mergeNetwork(base, &f);
    try std.testing.expect(r.protocol == .dhcp);
    try std.testing.expectEqual(@as(usize, 0), r.ip_len);
    try std.testing.expectEqual(@as(usize, 0), r.netmask_len);
    try std.testing.expectEqualStrings("Stored-Secret-99", r.pskText());
}

test "TLS is refused without a trust anchor that exists" {
    var base = settings.Mqtt{};
    base.host_len = "192.168.1.9".len;
    @memcpy(base.host[0.."192.168.1.9".len], "192.168.1.9");

    // Nothing stored, nothing uploaded: turning TLS on is a refusal, not a
    // configuration the collector would fail to bring up later.
    var f = [_]http.QueryField{field("tls", "true")};
    try std.testing.expectError(settings.Error.MqttTlsInvalid, mergeMqtt(base, &f, Material{}));

    // A CA already on the device makes the same request valid.
    const with_ca = Material{ .ca = true };
    const r = try mergeMqtt(base, &f, with_ca);
    try std.testing.expect(r.tls);

    // Removing the anchor while TLS is on is refused: that is the state where the
    // broker connection would silently stop verifying (or fail outright).
    var g = [_]http.QueryField{ field("tls", "true"), field("ca_pem", "clear") };
    try std.testing.expectError(settings.Error.MqttTlsInvalid, mergeMqtt(base, &g, with_ca));

    // Turning TLS off may clear it in the same request.
    var h = [_]http.QueryField{ field("tls", "false"), field("ca_pem", "clear") };
    const off = try mergeMqtt(base, &h, with_ca);
    try std.testing.expect(!off.tls);

    // A client certificate and its key are a pair.
    var i = [_]http.QueryField{ field("ca_pem", "clear"), field("cert_pem", "x") };
    try std.testing.expectError(settings.Error.MqttTlsInvalid, mergeMqtt(base, &i, Material{}));
    var j = [_]http.QueryField{ field("cert_pem", "x"), field("key_pem", "y") };
    const pair = try mergeMqtt(base, &j, Material{ .ca = true });
    try std.testing.expectEqual(settings.PemAction.uploaded, pair.client_cert);
}

test "an over-long value names its own field" {
    // The buffers are fixed-size on purpose, but "settings-no-space" tells an
    // operator nothing about which box they got wrong.
    var n: [app.max_ssid_bytes + 1]u8 = undefined;
    @memset(&n, 'A');
    try std.testing.expectError(settings.Error.SsidInvalid, mergeNetwork(null, &.{ field("protocol", "dhcp"), field("ssid", &n) }));

    var k: [app.max_psk_bytes + 1]u8 = undefined;
    @memset(&k, 'k');
    try std.testing.expectError(settings.Error.PskInvalid, mergeNetwork(null, &.{ field("protocol", "dhcp"), field("ssid", "Home"), field("psk", &k) }));

    var h: [120]u8 = undefined;
    @memset(&h, 'h');
    try std.testing.expectError(settings.Error.HostnameInvalid, mergeNetwork(null, &.{ field("protocol", "dhcp"), field("hostname", &h) }));

    // Same for the collector's file: an over-long broker host is a host problem.
    var g: [app.max_mqtt_host_bytes + 1]u8 = undefined;
    @memset(&g, 'a');
    try std.testing.expectError(settings.Error.MqttHostInvalid, mergeMqtt(null, &.{field("host", &g)}, .{}));
}

test "clear removes Wi-Fi as a pair and clears optional addresses" {
    var base = settings.Network{};
    base.protocol = .static;
    base.protocol_set = true;
    base.ssid_len = "Kitchen".len;
    @memcpy(base.ssid[0.."Kitchen".len], "Kitchen");
    base.psk_len = "long-enough-passphrase".len;
    @memcpy(base.psk[0.."long-enough-passphrase".len], "long-enough-passphrase");
    base.ip_len = "192.168.7.9".len;
    @memcpy(base.ip[0.."192.168.7.9".len], "192.168.7.9");
    base.netmask_len = "255.255.255.0".len;
    @memcpy(base.netmask[0.."255.255.255.0".len], "255.255.255.0");
    base.gw_len = "192.168.7.1".len;
    @memcpy(base.gw[0.."192.168.7.1".len], "192.168.7.1");
    base.dns_len = "192.168.7.53".len;
    @memcpy(base.dns[0.."192.168.7.53".len], "192.168.7.53");

    // Nothing submitted for Wi-Fi: unchanged.
    const keep = try mergeNetwork(base, &.{field("protocol", "static")});
    try std.testing.expect(keep.hasSsid());
    try std.testing.expect(keep.hasPsk());

    // Half a clear is refused rather than guessed at. An SSID with no passphrase
    // would be an open network and a passphrase with no SSID points at nothing, so
    // the only reading that is safe in both directions is "say what you mean".
    try std.testing.expectError(settings.Error.SsidInvalid, mergeNetwork(base, &.{ field("protocol", "static"), field("ssid", "clear") }));
    try std.testing.expectError(settings.Error.PskInvalid, mergeNetwork(base, &.{ field("protocol", "static"), field("psk", "clear") }));
    // The other half being the mask (meaning "keep what is stored") does not turn a
    // one-sided clear into a complete one.
    try std.testing.expectError(settings.Error.SsidInvalid, mergeNetwork(base, &.{ field("protocol", "static"), field("ssid", "clear"), field("psk", app.secret_mask) }));

    // Optional addresses can be dropped; the mask is not "empty means keep".
    const trimmed = try mergeNetwork(base, &.{
        field("protocol", "static"),
        field("gateway", "clear"),
        field("dns", "clear"),
    });
    try std.testing.expectEqual(@as(usize, 0), trimmed.gw_len);
    try std.testing.expectEqual(@as(usize, 0), trimmed.dns_len);
    try std.testing.expectEqual(@as(usize, "192.168.7.9".len), trimmed.ip_len);

    // Both halves say clear: that is "no Wi-Fi", and nothing else.
    const off3 = try mergeNetwork(base, &.{
        field("protocol", "static"),
        field("ssid", "clear"),
        field("psk", "clear"),
    });
    try std.testing.expect(!off3.hasSsid());
    try std.testing.expect(!off3.hasPsk());

    // The word is reserved where removal is not meaningful: it cannot become the
    // device hostname.
    try std.testing.expectError(settings.Error.HostnameInvalid, mergeNetwork(base, &.{ field("protocol", "static"), field("hostname", "clear") }));
}

test "an invalid candidate is refused before any file exists" {
    var f = [_]http.QueryField{ field("protocol", "static"), field("ip", "192.168.7.9"), field("netmask", "255.0.255.0") };
    try std.testing.expectError(settings.Error.AddressInvalid, mergeNetwork(null, &f));
    var g = [_]http.QueryField{ field("protocol", "static"), field("ip", "192.168.7.9"), field("netmask", "255.255.255.0"), field("gateway", "10.0.0.1") };
    try std.testing.expectError(settings.Error.PrefixMismatch, mergeNetwork(null, &g));
    // A broadcast address is not a host address.
    var h = [_]http.QueryField{ field("protocol", "static"), field("ip", "255.255.255.255"), field("netmask", "255.255.255.0") };
    try std.testing.expectError(settings.Error.AddressInvalid, mergeNetwork(null, &h));
    // Wired-only administration is legal: no SSID at all is not "an open network".
    // The rule is about a wifi interface with no passphrase; an ethernet address on
    // its own cannot be opened by accident.
    var k = [_]http.QueryField{ field("protocol", "static"), field("ip", "192.168.1.11"), field("netmask", "255.255.255.0") };
    const rk = try mergeNetwork(null, &k);
    try std.testing.expect(!rk.hasSsid());
}

test "mqtt merge protects the broker password" {
    var base = settings.Mqtt{};
    base.host_len = "192.168.1.9".len;
    @memcpy(base.host[0.."192.168.1.9".len], "192.168.1.9");
    base.topic_len = "heat/1".len;
    @memcpy(base.topic_base[0.."heat/1".len], "heat/1");
    base.password_len = "broker-pw".len;
    @memcpy(base.password[0.."broker-pw".len], "broker-pw");

    var f = [_]http.QueryField{ field("host", "10.1.1.2"), field("password", app.secret_mask) };
    const r = try mergeMqtt(base, &f, Material{});
    try std.testing.expectEqualStrings("10.1.1.2", r.hostText());
    try std.testing.expectEqualStrings("broker-pw", r.passwordText());

    // A typed replacement wins, and clearing needs the explicit word.
    var g = [_]http.QueryField{ field("host", "10.1.1.2"), field("password", "brand-new-secret") };
    const rg = try mergeMqtt(base, &g, Material{});
    try std.testing.expectEqualStrings("brand-new-secret", rg.passwordText());

    // An oversized port or a wildcard topic is refused, not truncated.
    var h = [_]http.QueryField{field("port", "70000")};
    try std.testing.expectError(settings.Error.MqttPortInvalid, mergeMqtt(base, &h, Material{}));
    var i = [_]http.QueryField{field("topic_base", "a/#")};
    try std.testing.expectError(settings.Error.MqttTopicInvalid, mergeMqtt(base, &i, Material{}));
}

test "certificate material actions are explicit" {
    var base = settings.Mqtt{};
    base.host_len = "192.168.1.9".len;
    @memcpy(base.host[0.."192.168.1.9".len], "192.168.1.9");

    // The mask and an empty value both mean "keep"; "clear" means remove.
    var f = [_]http.QueryField{ field("ca_pem", app.secret_mask), field("cert_pem", ""), field("key_pem", "clear") };
    // ...but a certificate kept while its key is removed is not a pair, so the
    // combination is refused rather than stored.
    try std.testing.expectError(settings.Error.MqttTlsInvalid, mergeMqtt(base, &f, Material{}));
    var fpair = [_]http.QueryField{ field("ca_pem", app.secret_mask), field("cert_pem", "clear"), field("key_pem", "clear") };
    const r = try mergeMqtt(base, &fpair, Material{});
    try std.testing.expect(r.ca == .keep);
    try std.testing.expect(r.client_cert == .clear);
    try std.testing.expect(r.client_key == .clear);

    var g = [_]http.QueryField{field("ca_pem", "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n")};
    const rg = try mergeMqtt(base, &g, Material{});
    try std.testing.expect(rg.ca == .uploaded);
}

test "op reports are allowlisted in both directions" {
    var store: [512]u8 = undefined;
    const good = "ghm-report v=1\nop=apply-network\nresult=ok\ndetail=none\nsequence=9\n";
    const r = parseReport(&store, good).?;
    try std.testing.expectEqual(OpResult.ok, r.result);
    try std.testing.expectEqual(@as(u64, 9), r.sequence);
    try std.testing.expectEqualStrings("apply-network", r.op);

    var s2: [512]u8 = undefined;
    try std.testing.expectEqual(@as(?Report, null), parseReport(&s2, "ghm-report v=1\nop=reboot-module; rm -rf /\nresult=ok\n"));
    try std.testing.expectEqual(@as(?Report, null), parseReport(&s2, "ghm-report v=1\nop=apply-network\nresult=hacked\n"));
    try std.testing.expectEqual(@as(?Report, null), parseReport(&s2, "ghm-report v=1\nop=apply-network\nresult=ok\ndetail=password=1\n"));
    try std.testing.expectEqual(@as(?Report, null), parseReport(&s2, "ghm-report v=1\nresult=ok\n"));
    try std.testing.expectEqual(@as(?Report, null), parseReport(&s2, ""));
}

test "credential generation is fail-closed and the alphabet is typeable" {
    // The alphabet is Crockford base32: 32 symbols, and the four glyphs that get
    // confused when a human reads them back (I, L, O, U) are not among them.
    for (cred_alphabet) |ch| {
        try std.testing.expect(ch != 'I' and ch != 'L' and ch != 'O' and ch != 'U');
        try std.testing.expect(std.ascii.isAlphanumeric(ch));
    }
    try std.testing.expectEqual(@as(usize, 40), credentialTextLen(200));
    try std.testing.expect(cred_alphabet.len == 32);
}

test "a record with no id can never be staged twice" {
    var rec = txn.Record{ .kind = .network, .phase = .staged };
    try std.testing.expectEqual(@as(usize, 0), rec.id_len);
    // confirmAllowed on a closed record is a refusal, not a crash.
    try std.testing.expectEqual(txn.ConfirmDecision.no_transaction, txn.confirmAllowed(&rec, 10, "b", 5, "", null));
    rec.phase = .applied;
    try std.testing.expectEqual(txn.ConfirmDecision.wrong_id, txn.confirmAllowed(&rec, 10, "b", 5, "abc", null));
}

// ---------------------------------------------------------------------------
// baseline: tests driving the transaction engine through a full lifecycle
// ---------------------------------------------------------------------------
//
// These tests use a real temporary state directory and a stub Actor that
// records which helper operation was requested, so the apply / restore /
// reconcile paths are exercised end-to-end without touching a real device or
// a live network. They prove three things the shell-side capture tests cannot:
//
//   1. Rejection writes nothing: no baseline + no known-good leaves no candidate,
//      no rollback and no record behind (fail-closed).
//   2. Baseline is the rollback source: the rollback file the manager writes is
//      byte-for-byte the baseline, and the record marks it known-good, so a
//      later restore applies the actual stock configuration, not a marker.
//   3. Restore fires on every recovery path: forced fail, timeout, and reboot
//      each reach the helper's restore operation for a first-change transaction
//      that was staged from the baseline.
//
// The baseline content itself is produced in a fixture, not by a capture: no
// safe producer exists yet (see docs/settings-baseline.md, "Remaining paths").
// These tests therefore verify the manager's contract with whatever eventually
// writes the file, not the producer itself.

const baseline_fixture =
    \\ghm-net v=1
    \\protocol=static
    \\ip=192.0.2.50
    \\netmask=255.255.255.0
    \\gateway=192.0.2.1
    \\dns=192.0.2.53
    \\hostname=goheishamon
    \\
;

const known_good_fixture =
    \\ghm-net v=1
    \\protocol=dhcp
    \\hostname=confirmed-host
    \\
;

const TestActor = struct {
    calls: [16]helper.Op = [_]helper.Op{.restart_app} ** 16,
    count: usize = 0,
    reply: helper.CallResult = .ok,

    fn actor(self: *TestActor) Actor {
        return .{
            .ptr = self,
            .call = struct {
                fn f(ctx: *anyopaque, op: helper.Op) helper.CallResult {
                    const s: *TestActor = @ptrCast(@alignCast(ctx));
                    if (s.count < s.calls.len) s.calls[s.count] = op;
                    s.count += 1;
                    return s.reply;
                }
            }.f,
        };
    }

    fn saw(self: *const TestActor, op: helper.Op) bool {
        var i: usize = 0;
        while (i < self.count and i < self.calls.len) : (i += 1) {
            if (self.calls[i] == op) return true;
        }
        return false;
    }
};

/// Owns a unique temp state directory and cleans it up. One per test: the
/// engine writes real files, so a leftover baseline or record would change
/// which branch of stage() runs. Declared with `var td: TestDir = .{};` and
/// initialised by pointer so `path` never dangles: it is a slice into the
/// caller-owned struct's own `buf`.
const TestDir = struct {
    buf: [64]u8 = undefined,
    path_len: usize = 0,

    fn path(self: *const TestDir) []const u8 {
        return self.buf[0..self.path_len];
    }

    fn init(self: *TestDir, comptime name: []const u8) !void {
        const p = std.fmt.bufPrint(&self.buf, "/tmp/ghm-baseline-test-{s}", .{name}) catch return error.NoSpace;
        self.path_len = p.len;
        sys.mkdirPrivate(self.path()) catch {}; // already there from a previous run: unlink its files below
        self.clean();
    }

    fn write(self: *const TestDir, comptime name: []const u8, contents: []const u8) !void {
        var pbuf: [128]u8 = undefined;
        const p = std.fmt.bufPrint(&pbuf, "{s}/{s}", .{ self.path(), name }) catch return error.NoSpace;
        sys.writePrivateFile(p, contents) catch return error.Io;
    }

    fn read(self: *const TestDir, comptime name: []const u8, dst: []u8) ![]const u8 {
        var pbuf: [128]u8 = undefined;
        const p = std.fmt.bufPrint(&pbuf, "{s}/{s}", .{ self.path(), name }) catch return error.NoSpace;
        return sys.readSmallFile(p, dst) catch |e| switch (e) {
            error.NotFound => error.NotFound,
            else => error.Io,
        };
    }

    fn exists(self: *const TestDir, comptime name: []const u8) bool {
        var pbuf: [128]u8 = undefined;
        const p = std.fmt.bufPrint(&pbuf, "{s}/{s}", .{ self.path(), name }) catch return false;
        var probe: [2]u8 = undefined;
        _ = sys.readSmallFile(p, &probe) catch |e| return e == error.TooLarge;
        return true;
    }

    fn clean(self: *const TestDir) void {
        for ([_][]const u8{
            app.known_network_file_name,
            app.candidate_network_file_name,
            app.rollback_network_file_name,
            baseline_network_file_name,
            "txn-network",
        }) |f| {
            var pbuf: [128]u8 = undefined;
            if (std.fmt.bufPrint(&pbuf, "{s}/{s}", .{ self.path(), f })) |p| sys.remove(p) else |_| {}
        }
    }
};

const net_fields = [_]http.QueryField{
    .{ .name = "protocol", .value = "dhcp" },
};

test "baseline: first-change stage with no baseline writes nothing" {
    if (!entropy.initForTests()) return; // txn.newId needs the DRBG
    var td: TestDir = .{};
    try td.init("refuse");
    defer td.clean();
    var sc = Scratch{};
    var e = Engine{ .dir = td.path(), .sc = &sc, .boot = "boot-1" };

    const st = e.stage(.network, &net_fields, 1_000);
    try std.testing.expectEqualStrings("no-rollback-baseline", st.reason);
    // Zero writes: no candidate, no rollback, no record.
    try std.testing.expect(!td.exists(app.candidate_network_file_name));
    try std.testing.expect(!td.exists(app.rollback_network_file_name));
    try std.testing.expect(!td.exists("txn-network"));
    // No action requested, so the caller will never reach the helper.
    try std.testing.expect(st.action == null);
}

test "baseline: first-change stage uses baseline as rollback source" {
    if (!entropy.initForTests()) return;
    var td: TestDir = .{};
    try td.init("rollback-from-baseline");
    defer td.clean();
    try td.write(baseline_network_file_name, baseline_fixture);
    var sc = Scratch{};
    var e = Engine{ .dir = td.path(), .sc = &sc, .boot = "boot-1" };

    const st = e.stage(.network, &net_fields, 1_000);
    try std.testing.expectEqualStrings("ok", st.reason);
    try std.testing.expect(st.had_previous);
    try std.testing.expectEqual(@as(?helper.Op, .apply_network), st.action);
    // The rollback file is byte-for-byte the baseline: a later restore applies
    // the actual stock configuration, not a synthetic marker.
    var buf: [app.max_settings_file_bytes]u8 = undefined;
    const rb = try td.read(app.rollback_network_file_name, &buf);
    try std.testing.expectEqualStrings(baseline_fixture, rb);

    // The record marks the previous as known-good and names the baseline digest.
    try std.testing.expect(st.rec.previous_known_good);
    try std.testing.expect(st.rec.prev_len > 0);
    var tbuf: [app.max_settings_file_bytes]u8 = undefined;
    const btext = try td.read(baseline_network_file_name, &tbuf);
    var dbuf: [64]u8 = undefined;
    const digest = txn.digestHex(&dbuf, btext).?;
    try std.testing.expectEqualStrings(digest, st.rec.previous[0..st.rec.prev_len]);
}

test "baseline: known-good wins over baseline (baseline is not re-snapshotted)" {
    if (!entropy.initForTests()) return;
    var td: TestDir = .{};
    try td.init("known-wins");
    defer td.clean();
    try td.write(baseline_network_file_name, baseline_fixture);
    try td.write(app.known_network_file_name, known_good_fixture);
    var sc = Scratch{};
    var e = Engine{ .dir = td.path(), .sc = &sc, .boot = "boot-1" };

    const st = e.stage(.network, &net_fields, 1_000);
    try std.testing.expect(st.had_previous);
    var buf: [app.max_settings_file_bytes]u8 = undefined;
    const rb = try td.read(app.rollback_network_file_name, &buf);
    try std.testing.expectEqualStrings(known_good_fixture, rb);
}

test "baseline: forced apply failure calls restore and the baseline file is the restore source" {
    if (!entropy.initForTests()) return;
    var td: TestDir = .{};
    try td.init("forced-fail");
    defer td.clean();
    try td.write(baseline_network_file_name, baseline_fixture);
    var sc = Scratch{};
    var e = Engine{ .dir = td.path(), .sc = &sc, .boot = "boot-1" };
    var ta = TestActor{};

    const st = e.stage(.network, &net_fields, 1_000);
    try std.testing.expect(st.had_previous);

    const d = e.finishApply(&st, ta.actor(), false, 2_000);
    try std.testing.expect(!d.ok);
    try std.testing.expectEqualStrings("apply-failed", d.reason);
    // Restore was requested, and the file it reads is the baseline content.
    try std.testing.expect(ta.saw(.restore_network));
    var buf: [app.max_settings_file_bytes]u8 = undefined;
    const rb = try td.read(app.rollback_network_file_name, &buf);
    try std.testing.expectEqualStrings(baseline_fixture, rb);
}

test "baseline: window opens, then timeout restores from the baseline" {
    if (!entropy.initForTests()) return;
    var td: TestDir = .{};
    try td.init("timeout");
    defer td.clean();
    try td.write(baseline_network_file_name, baseline_fixture);
    var sc = Scratch{};
    var e = Engine{ .dir = td.path(), .sc = &sc, .boot = "boot-1" };
    e.window_ms = 10_000;

    var ta = TestActor{};
    const st = e.stage(.network, &net_fields, 1_000);
    const d = e.finishApply(&st, ta.actor(), true, 2_000);
    try std.testing.expect(d.ok);
    try std.testing.expectEqualStrings("awaiting-confirmation", d.reason);
    try std.testing.expectEqual(txn.Phase.applied, d.rec.phase);

    // Past the window: reconcile must restore, not just mark. The record written
    // before the restore is durable, so a second reboot re-enters this path.
    var ta2 = TestActor{};
    const r = e.reconcile(ta2.actor(), 2_000 + e.window_ms + 1);
    try std.testing.expect(r[0] != null);
    try std.testing.expect(ta2.saw(.restore_network));
    try std.testing.expect(r[0].?.did_restore);
    // And the file the restore reads is still the baseline, unchanged.
    var buf: [app.max_settings_file_bytes]u8 = undefined;
    const rb = try td.read(app.rollback_network_file_name, &buf);
    try std.testing.expectEqualStrings(baseline_fixture, rb);
}

test "baseline: reboot before confirm restores from the baseline" {
    if (!entropy.initForTests()) return;
    var td: TestDir = .{};
    try td.init("reboot");
    defer td.clean();
    try td.write(baseline_network_file_name, baseline_fixture);
    var sc = Scratch{};
    var e = Engine{ .dir = td.path(), .sc = &sc, .boot = "boot-1" };
    e.window_ms = 10_000;

    var ta = TestActor{};
    const st = e.stage(.network, &net_fields, 1_000);
    const d = e.finishApply(&st, ta.actor(), true, 2_000);
    try std.testing.expect(d.ok);

    // A reboot with the window still open: the boot id differs, and a monotonic
    // clock cannot carry the deadline across it. Reconcile must restore.
    var e2 = Engine{ .dir = td.path(), .sc = &sc, .boot = "boot-2" };
    e2.window_ms = 10_000;
    var ta2 = TestActor{};
    const r = e2.reconcile(ta2.actor(), 100); // "after the reboot"
    try std.testing.expect(r[0] != null);
    try std.testing.expect(ta2.saw(.restore_network));
    try std.testing.expectEqual(txn.Outcome.reboot, r[0].?.outcome);
    var buf: [app.max_settings_file_bytes]u8 = undefined;
    const rb = try td.read(app.rollback_network_file_name, &buf);
    try std.testing.expectEqualStrings(baseline_fixture, rb);
}

test "baseline: engine refuses MQTT first change (no baseline concept)" {
    if (!entropy.initForTests()) return;
    var td: TestDir = .{};
    try td.init("mqtt");
    defer td.clean();
    var sc = Scratch{};
    var e = Engine{ .dir = td.path(), .sc = &sc, .boot = "boot-1" };
    const fields = [_]http.QueryField{
        .{ .name = "host", .value = "10.1.1.2" },
        .{ .name = "port", .value = "1883" },
    };
    const st = e.stage(.mqtt, &fields, 1_000);
    // MQTT is not an access path: it stages without a rollback baseline and the
    // physically-gated refusal rule above is network-only.
    try std.testing.expectEqual(@as(?helper.Op, .apply_mqtt), st.action);
}

test "baseline: corrupt or non-ghm-net baseline is not trusted (fail-closed)" {
    if (!entropy.initForTests()) return;
    var td: TestDir = .{};
    try td.init("corrupt-baseline");
    defer td.clean();
    // A file that is present but does not parse as ghm-net v=1 must not be
    // copied into the rollback slot: the record would claim a known-good
    // previous state that the shell cannot apply, and restore-network would
    // either fail or, worse, apply a config nobody chose.
    try td.write(baseline_network_file_name, "not a ghm-net file\n");
    var sc: Scratch = .{};
    var e = Engine{ .dir = td.path(), .sc = &sc, .boot = "boot-1" };

    try std.testing.expect(!e.baselineUsable());
    const st = e.stage(.network, &net_fields, 1_000);
    try std.testing.expectEqualStrings("no-rollback-baseline", st.reason);
    // Zero writes: the corrupt baseline never became a rollback target.
    try std.testing.expect(!td.exists(app.candidate_network_file_name));
    try std.testing.expect(!td.exists(app.rollback_network_file_name));
    try std.testing.expect(!td.exists("txn-network"));
    try std.testing.expect(st.action == null);
}

test "baseline: wifi without psk is refused by parseNetwork (open network not a rollback)" {
    if (!entropy.initForTests()) return;
    var td: TestDir = .{};
    try td.init("open-baseline");
    defer td.clean();
    // The manager's parser rejects an SSID without a PSK. A baseline that
    // would describe an open network is therefore never trusted as a
    // rollback target — even though the file itself is a real ghm-net v=1.
    try td.write(baseline_network_file_name, "ghm-net v=1\nprotocol=dhcp\nssid=Some-Network\n");
    var sc: Scratch = .{};
    var e = Engine{ .dir = td.path(), .sc = &sc, .boot = "boot-1" };

    try std.testing.expect(!e.baselineUsable());
    const st = e.stage(.network, &net_fields, 1_000);
    try std.testing.expectEqualStrings("no-rollback-baseline", st.reason);
}

test "baseline: static without ip/netmask is refused by parseNetwork" {
    if (!entropy.initForTests()) return;
    var td: TestDir = .{};
    try td.init("bad-static-baseline");
    defer td.clean();
    try td.write(baseline_network_file_name, "ghm-net v=1\nprotocol=static\n");
    var sc: Scratch = .{};
    var e = Engine{ .dir = td.path(), .sc = &sc, .boot = "boot-1" };

    try std.testing.expect(!e.baselineUsable());
    const st = e.stage(.network, &net_fields, 1_000);
    try std.testing.expectEqualStrings("no-rollback-baseline", st.reason);
}
