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
    /// W4 (R09): what the device is configured with *right now*, captured from live UCI by the
    /// caller. Null means "nobody could ask the device" — a host without the helper, a capture
    /// that failed its provenance or freshness checks — which is not the same as "the device
    /// has no configuration", and the difference is why this is an option rather than a record
    /// with empty fields.
    ///
    /// It is used in two places in `stage()`, both about the same problem: a stored known-good
    /// says what this manager last wrote, which is not evidence about what is running. When
    /// there is no stored record, the capture is the only truthful rollback target; when there
    /// is one and the device disagrees with it, the capture is the better one.
    live: ?settings.Network = null,
    /// A device must not substitute old manager history when a fresh UCI capture failed.
    /// Host fixtures that have no UCI can still exercise the stored-record transaction.
    require_live_network: bool = false,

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

    /// The live capture, for the one kind that has one. MQTT administration is deliberately
    /// outside the scope of R09: the broker record is not an access path, and a device that
    /// cannot be reached is not restored by rolling back a hostname.
    fn liveNetwork(self: *Engine, kind: txn.Kind) ?settings.Network {
        if (kind != .network) return null;
        return self.live;
    }

    /// Put the live capture in the rollback slot. Same atomic-replace discipline as `copyFile`,
    /// and rendered through the settings writer rather than copied as text: the capture arrived
    /// as a file the root side wrote, and what goes into the slot has to be a record *this*
    /// program can produce, which is a thing a round trip proves and a byte copy does not.
    /// The caller resolves the path: the scratch buffers are already holding two of them here.
    fn writeLiveRollback(self: *Engine, to: []const u8, n: *const settings.Network) Error!void {
        var dst: [app.max_settings_file_bytes]u8 = undefined;
        const text = settings.renderNetwork(&dst, n) catch return error.Storage;
        sys.writePrivateFileAtomic(self.dir, to, text) catch return error.Storage;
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

    /// Whether the stored configuration for `kind` is a rollback target the
    /// manager may actually use: it reads, it parses through the same schema the
    /// manager itself writes, and (for network) it passes the same semantic
    /// validation a submitted candidate has to pass.
    ///
    /// `hasFile` is not enough. `restore-network` applies these bytes verbatim,
    /// so a known-good that is truncated, from another schema, or semantically
    /// invalid — an SSID with no passphrase, a static block with no address, a
    /// field over its limit — would put the device somewhere nobody chose, which
    /// is the failure the rollback exists to prevent. Presence and validity are
    /// different claims, and only the second one earns a `previous_known_good`.
    ///
    /// What this deliberately does not claim: that the live device still matches the file.
     /// `fileIsRollback` proves a file is *usable as* a rollback target; it cannot prove the
     /// device is currently configured that way. W4 (R09) closes that gap at the one point it
     /// matters — before a first remote change — by asking the root side to report live UCI
     /// (`gh_settings.sh snapshot-network`) and adopting that capture, cross-checked against
     /// the effective-state file, instead of trusting a stored record. See
     /// `Runtime.captureLiveNetwork` and docs/settings-rollback.md §2.
     pub fn rollbackUsable(self: *Engine, kind: txn.Kind) bool {
        const known_name = if (kind == .network) app.known_network_file_name else app.known_mqtt_file_name;
        return self.fileIsRollback(kind, known_name);
    }

    /// Same question, asked of a file by name. Public because the baseline capture is written
    /// to the rollback slot first, and a rollback target that cannot be read back is not one.
    pub fn rollbackUsableFile(self: *Engine, kind: txn.Kind, name: []const u8) bool {
        return self.fileIsRollback(kind, name);
    }

    /// The same question asked of a file by name, so the copy in the rollback slot
    /// can be checked after it has been written: what the restore path consumes is
    /// that file, not the known-good it came from.
    fn fileIsRollback(self: *Engine, kind: txn.Kind, name: []const u8) bool {
        const p = self.path(&self.sc.path, name) orelse return false;
        var buf: [app.max_settings_file_bytes]u8 = undefined;
        const text = sys.readSmallFile(p, &buf) catch return false;
        if (kind == .network) {
            const n = settings.parseNetwork(&buf, text) catch return false;
            n.validate() catch return false;
            return true;
        }
        // MQTT keeps its existing behaviour: no confirmation window, and its
        // rollback is only ever used by an operator-initiated revert, which
        // reports the script's own failure instead of acting on a guess here.
        _ = settings.parseMqtt(&buf, text) catch return false;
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
        if (kind == .network and self.require_live_network and self.live == null) {
            s.reason = "baseline-unavailable";
            return s;
        }
        const known = self.readKnown();

        var net_candidate: settings.Network = .{};
        var mqtt_candidate: settings.Mqtt = .{};
        var rendered: []const u8 = "";

        switch (kind) {
            .network => {
                // R09: omissions preserve what is live, not what the manager last wrote.
                // Otherwise a hostname-only change could restore old Wi-Fi settings as the
                // candidate, even though its rollback correctly reflects current UCI.
                const base = self.live orelse known.net;
                net_candidate = mergeNetwork(base, fields) catch |e| {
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

        // 1. The rollback target, durable and verified before anything on the
        //    device can change. For a kind that gates access this is a hard
        //    precondition, not a preference: the record written below says
        //    "the apply may already have happened", and every path that has to
        //    undo it — a failed apply, an elapsed window, a reboot, a crash
        //    between dispatch and report — resolves by restoring this file. A
        //    gated change with nothing verified to go back to is refused here,
        //    with nothing written, rather than staged and left unrecoverable.
        //
        //    a. A known-good exists, and either there is no live capture or the capture says
        //    the same thing: copy it to rollback. Normal case after a confirmed change.
        //    b. A known-good exists but cannot be trusted as a restore target: refuse. Copying
        //    it anyway would record a `previous_known_good` the shell cannot apply, and a later
        //    restore would fail on the device instead of failing here where the operator can
        //    still act.
        //    c. No known-good and no live capture: refuse. Reaching this over the API means
        //    provisioning a device whose current configuration nobody can report, so there is
        //    nothing honest to write in the slot — see docs/device-management.md and
        //    docs/settings-rollback.md.
        //    d. W4 (R09): no known-good, but the caller captured what the device is running
        //    now. The capture becomes the rollback target and the change is allowed. This is
        //    the case a device-specific preseed produces: the manager has never written a
        //    configuration, the device nevertheless has one, and "you may not change anything
        //    until a stick has changed something first" was the old, untrue reason to refuse.
        //    e. W4 (R09): a known-good exists and the device disagrees with it, because UCI was
        //    edited on the console or a confirmed change did not survive. The capture wins: the
        //    slot's job is to be able to return the device to where it actually was, and a
        //    stored record the device stopped matching is not where it was.
        //
        //    MQTT has no window and must never roll back administration, so it keeps its
        //    existing behaviour: a known-good is copied when there is one, and its absence is
        //    not a reason to refuse. `liveNetwork` answers null for it, so nothing below changes
        //    the MQTT path.
        const live = self.liveNetwork(kind);
        if (self.hasFile(known_name)) {
            if (kind.gatesAccess() and !self.rollbackUsable(kind)) {
                s.reason = "known-file-invalid";
                return s;
            }
            const to = self.path(&self.sc.path2, roll_name) orelse {
                s.reason = "storage-error";
                return s;
            };
            if (live) |lv| {
                self.writeLiveRollback(to, &lv) catch {
                    s.reason = "storage-error";
                    return s;
                };
            } else {
                const from = self.path(&self.sc.path, known_name) orelse {
                    s.reason = "storage-error";
                    return s;
                };
                self.copyFile(from, to) catch {
                    s.reason = "storage-error";
                    return s;
                };
            }
            s.had_previous = true;
        } else if (kind.gatesAccess()) {
            const lv = live orelse {
                s.reason = "no-known-configuration";
                return s;
            };
            const to = self.path(&self.sc.path2, roll_name) orelse {
                s.reason = "storage-error";
                return s;
            };
            self.writeLiveRollback(to, &lv) catch {
                s.reason = "storage-error";
                return s;
            };
            s.had_previous = true;
        }

        // Whether the rollback slot now holds a configuration the restore path can
        // actually use. Decided here, before the candidate is written, so a refusal
        // leaves the state directory exactly as it was found: `copyFile` is atomic,
        // but a rollback that was copied from a known-good the shell cannot apply is
        // worse than none, because the record would claim a way back that fails on
        // the device instead of failing here where the operator can still act.
        if (kind.gatesAccess() and !self.fileIsRollback(kind, roll_name)) {
            self.removeFile(roll_name);
            s.reason = if (s.had_previous) "rollback-unverified" else "no-known-configuration";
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
        //
        // This write is the apply intent for a kind that gates access: it is
        // durable, with a verified rollback slot behind it, before the caller is
        // handed an action to dispatch. `txn.reconcile` therefore reads a gated
        // `staged` record as "the device may already be live and nobody has
        // confirmed it" and restores, so a crash anywhere between here and
        // `finishApply` cannot leave an unconfirmed change with no record.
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
        if (kind.gatesAccess() and !rec.previous_known_good) {
            // The slot was verified moments ago and cannot now be read back and
            // digested: a record without the digest of a real rollback is a record
            // that promises a way back it does not have, so nothing is left behind.
            self.removeFile(roll_name);
            self.removeFile(cand_name);
            s.reason = "storage-error";
            return s;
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
            rec.outcome = .apply_failed;

            // Whether the record may close depends on what that restore did.
            // `failed` asserts the previous configuration is in place, and a
            // refused or unavailable restore has not established that: the
            // candidate may well be live. Closing anyway would finalise an
            // unconfirmed change, and `reconcile` skips closed records, so the
            // restore the manager just failed to perform would never be tried
            // again. For a kind that gates access the record therefore stays
            // open, keeping its verified rollback, until a restore succeeds.
            var owed_restore = false;
            if (st.kind.gatesAccess()) {
                owed_restore = !st.had_previous or actor.run(.restore_network) != .ok;
            } else if (st.had_previous) {
                // MQTT keeps its behaviour: the result is discarded, because a
                // broker configuration that never arrived is not an access
                // hazard and the record has no window to owe.
                _ = actor.run(.restore_mqtt);
            }
            if (owed_restore) {
                // `staged` is the phase that already means "dispatched, outcome
                // not settled, a restore is owed", so the next tick - or the next
                // boot, if this is where the process ends - resolves it the same
                // way it resolves the dispatch-to-report crash. Both the rollback
                // and the candidate stay put: reconcile clears them when it
                // finishes the job.
                rec.phase = .staged;
                rec.attempts +%= 1;
                txn.setBoot(&rec, self.boot);
                self.saveRecord(&rec) catch {};
                d.reason = "apply-failed";
                d.rec = rec;
                return d;
            }

            rec.phase = .failed;
            txn.setBoot(&rec, self.boot);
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

    /// Physical repair is authorized at the device and needs no browser confirmation.
    /// A crash before this commit still leaves the ordinary staged rollback intent.
    pub fn finishPhysicalRepair(self: *Engine, st: *const Stage, actor: Actor, applied_ok: bool, now: u64) []const u8 {
        if (st.kind != .network or st.action == null) return st.reason;
        if (!applied_ok) return self.finishApply(st, actor, false, now).reason;
        var rec = st.rec;
        rec.phase = .committed;
        rec.outcome = .confirmed;
        rec.applied_ms = now;
        rec.confirmed_at_ms = now;
        txn.setBoot(&rec, self.boot);
        self.saveRecord(&rec) catch return "storage-error";
        self.promote(.network) catch return "known-good-update-failed";
        return "applied";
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
                // `info.reason` is what the window looks like from here, not what
                // happened. A record that already carries a real reason - an apply
                // the device reported as failed, whose first restore also failed
                // and was left open for retry - keeps it. Rewriting that as
                // `timeout` would record a confirmation window that never elapsed.
                if (live.outcome == .none) live.outcome = info.reason;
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
    // These are per-request instructions, not inherited upload actions. The
    // helper resolves keep against the live slot, never against the upload inbox.
    m.ca = pemAction(fields, "ca_pem");
    m.client_cert = pemAction(fields, "cert_pem");
    m.client_key = pemAction(fields, "key_pem");
    if (m.tls) {
        // The helper verifies the live slot even if an old record or staged
        // inbox makes a CA appear to exist here.
        const had_ca = if (base) |previous| previous.tls else false;
        const anchor = m.ca == .uploaded or (m.ca == .keep and (stored.ca or had_ca));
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

/// The broker login the running collector reports, as flags (collector.brokerLogin).
pub const LiveLogin = struct { username: bool = false, password: bool = false };

/// True when applying `fields` over `base` would leave the collector without a broker login it
/// has now. The root side rewrites MqttLogin/MqttPass from the manager's record alone
/// (gh_settings.sh apply_mqtt_toml): an empty one deletes them. The manager only ever sees the
/// collector's `set` flags, never the values, so it cannot carry them over; and a root-side
/// carry-over would leave the console's record (and its rollback copy) describing a broker
/// login that is not the one in use. So the login has to be in the record: submitted in this
/// request, or already stored by an earlier apply. Otherwise the apply is refused before
/// anything (certificate uploads included) is written.
pub fn loginDropped(base: ?settings.Mqtt, fields: []const http.QueryField, live: LiveLogin) bool {
    const user = submitted(fields, "username") or (if (base) |b| b.username_len > 0 else false);
    const pass = submitted(fields, "password") or (if (base) |b| b.hasPassword() else false);
    return (live.username and !user) or (live.password and !pass);
}

fn submitted(fields: []const http.QueryField, name: []const u8) bool {
    const v = find(fields, name) orelse return false;
    return !settings.keepSubmitted(v);
}

/// Which certificate material the device holds right now.
pub const Material = struct {
    ca: bool = false,
    client_cert: bool = false,
    client_key: bool = false,
};

fn pemAction(fields: []const http.QueryField, name: []const u8) settings.PemAction {
    const v = find(fields, name) orelse return .keep;
    if (std.mem.eql(u8, v, "clear")) return .clear;
    if (settings.keepSubmitted(v)) return .keep;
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
    /// Fields from update-status reports: root evidence of a committed release.
    counter: u64 = 0,
    has_counter: bool = false,
    digest: []const u8 = "",
    version: []const u8 = "",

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
    // The activation script has no independent verifier: the manager's journal is not
    // a trust anchor (the same process wrote both the staged file and the journal).
    // Until an immutable verifier is qualified, activation refuses with this token.
    "verify-unqualified",
    "rollback-unverified",
    // Wired updater vocabulary: the manager binary now performs the privileged work.
    "activation-failed",
    "restore-failed",
    "commit-failed",
    // R03: the transaction dispatcher's refusals. `dispatch-failed` is a runner that never announced
    // anything, which is a state nobody can describe, and `not-supervised` is a device where the
    // candidate could not be judged at all. Both are refusals of the request, never a verdict on the
    // release, and neither may be reported as committed.
    "dispatch-failed",
    "not-supervised",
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
        } else if (std.mem.eql(u8, key, "counter")) {
            r.counter = ct.parseU64Strict(val, std.math.maxInt(u64)) orelse return null;
            r.has_counter = true;
        } else if (std.mem.eql(u8, key, "digest")) {
            // Lowercase hex, exactly 64 chars (SHA-256).
            if (val.len != 64) return null;
            for (val) |ch| {
                switch (ch) {
                    '0'...'9', 'a'...'f' => {},
                    else => return null,
                }
            }
            r.digest = val;
        } else if (std.mem.eql(u8, key, "version")) {
            if (val.len == 0 or val.len > 64) return null;
            r.version = val;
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
/// Everything a provisioning bundle says about the network, in the shapes the bundle parser
/// accepted. Address fields stay as text because the record that validates them is
/// settings.Network: re-deriving an address struct here would give the manager two
/// definitions of one address, and a half-static record is precisely what must not reach a
/// device that then cannot be reached.
pub const Provisioning = struct {
    ssid: []const u8 = "",
    psk: []const u8 = "",
    hostname: []const u8 = "",
    ip: []const u8 = "",
    netmask: []const u8 = "",
    gateway: []const u8 = "",
    dns: []const u8 = "",
};

pub fn networkFromProvisioning(p: Provisioning) settings.Error!settings.Network {
    var n = settings.Network{};
    // An address in the bundle is the operator asking for a static configuration. Without
    // one the device keeps what the DHCP server offers, exactly as before W4: the presence
    // of an address is the selection, so a bundle cannot ask for static and get dhcp.
    n.protocol = if (p.ip.len > 0 or p.netmask.len > 0) .static else .dhcp;
    n.protocol_set = true;
    try putField(&n.ssid, &n.ssid_len, p.ssid);
    try putField(&n.psk, &n.psk_len, p.psk);
    try putField(&n.hostname, &n.hostname_len, p.hostname);
    try putField(&n.ip, &n.ip_len, p.ip);
    try putField(&n.netmask, &n.netmask_len, p.netmask);
    try putField(&n.gw, &n.gw_len, p.gateway);
    try putField(&n.dns, &n.dns_len, p.dns);
    try n.validate();
    return n;
}

fn putField(dst: []u8, len: *usize, src: []const u8) settings.Error!void {
    if (src.len > dst.len) return error.TooLarge;
    @memcpy(dst[0..src.len], src);
    len.* = src.len;
}

pub fn networkFromBundle(ssid: []const u8, psk: []const u8, hostname: []const u8) settings.Error!settings.Network {
    return networkFromProvisioning(.{ .ssid = ssid, .psk = psk, .hostname = hostname });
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

/// Stage a physical provisioning payload separately from web candidates and known-good.
pub fn stageProvisionNetwork(dir: []const u8, sc: *Scratch, n: *const settings.Network) []const u8 {
    var dst: [app.max_settings_file_bytes]u8 = undefined;
    const text = settings.renderNetwork(&dst, n) catch return "settings-invalid";
    var e = Engine{ .dir = dir, .sc = sc };
    const p = e.path(&sc.path, app.provision_network_file_name) orelse return "storage-error";
    sys.writePrivateFileAtomic(dir, p, text) catch return "storage-error";
    return "staged";
}

pub fn stageProvisionMqtt(dir: []const u8, sc: *Scratch, m: *const settings.Mqtt) []const u8 {
    var dst: [app.max_settings_file_bytes]u8 = undefined;
    const text = settings.renderMqtt(&dst, m) catch return "settings-invalid";
    var e = Engine{ .dir = dir, .sc = sc };
    const p = e.path(&sc.path2, app.provision_mqtt_file_name) orelse return "storage-error";
    sys.writePrivateFileAtomic(dir, p, text) catch return "storage-error";
    return "staged";
}

/// Publish only a payload the helper has actually applied. Replay after a process
/// interruption either sees the pending input or the already-promoted record.
pub fn promoteProvisioning(dir: []const u8, sc: *Scratch, kind: txn.Kind) !void {
    var e = Engine{ .dir = dir, .sc = sc };
    const from = e.path(&sc.path, if (kind == .network) app.provision_network_file_name else app.provision_mqtt_file_name) orelse return error.NameTooLong;
    const to = e.path(&sc.path2, if (kind == .network) app.known_network_file_name else app.known_mqtt_file_name) orelse return error.NameTooLong;
    var from_z: [512:0]u8 = undefined;
    var to_z: [512:0]u8 = undefined;
    @memcpy(from_z[0..from.len], from);
    @memcpy(to_z[0..to.len], to);
    from_z[from.len] = 0;
    to_z[to.len] = 0;
    if (std.c.rename(&from_z, &to_z) != 0) return error.Io;
    sys.syncDirFor(to);
}

/// W4 (R09): adopt a live capture as a rollback target.
///
/// It goes into the rollback slot, not the known-good slot. The distinction is the claim
/// being made: known-good means "a configuration this manager produced and someone
/// confirmed", and a capture is only "what the device was running when we looked". A
/// network transaction consumes the rollback file either way, which is what a first remote
/// change needs and does not pretend the manager authored state it merely observed.
///
/// Verified by reading it back through the same predicate `stage()` applies to its own copy.
/// A rollback file that cannot be parsed and validated after the write is not a way back, and
/// adopting one would be worse than refusing.
pub fn adoptRollbackNetwork(dir: []const u8, sc: *Scratch, n: *const settings.Network) []const u8 {
    var dst: [app.max_settings_file_bytes]u8 = undefined;
    const text = settings.renderNetwork(&dst, n) catch return "baseline-invalid";
    var e = Engine{ .dir = dir, .sc = sc };
    const p = e.path(&sc.path2, app.rollback_network_file_name) orelse return "storage-error";
    sys.writePrivateFileAtomic(dir, p, text) catch return "storage-error";
    if (!e.rollbackUsableFile(.network, app.rollback_network_file_name)) return "rollback-unverified";
    return "baseline";
}



/// W4 (R09): put the manager's own known-good where a restore can find it, and prove it
/// survived the trip.
///
/// `stage()` does this as part of a transaction. This exists for the physically gated repair,
/// which is not a transaction — nobody is able to confirm it — and so needs the same guarantee
/// by other means: the file the restore path consumes must be one that can be read back and
/// applied, checked after the write rather than assumed from the write succeeding.
pub fn copyKnownToRollback(dir: []const u8, sc: *Scratch) []const u8 {
    var e = Engine{ .dir = dir, .sc = sc };
    const from = e.path(&sc.path, app.known_network_file_name) orelse return "storage-error";
    const to = e.path(&sc.path2, app.rollback_network_file_name) orelse return "storage-error";
    e.copyFile(from, to) catch return "storage-error";
    if (!e.rollbackUsableFile(.network, app.rollback_network_file_name)) return "rollback-unverified";
    return "baseline";
}

/// W4 (R09): the envelope the root side writes for the manager, and the rules for believing it.
///
/// The file is two records in one: a provenance header this function owns, then the payload in
/// exactly the `ghm-net v=1` form `settings.parseNetwork` accepts. That is deliberate. The
/// thing being adopted as a rollback target *is* a network record, so it is parsed and validated
/// by the same code as a candidate submitted through the API: a baseline gets no exemption from
/// the rules about open networks and unusable static blocks, because restoring a device to a
/// configuration nobody chose is exactly the failure this file is supposed to prevent.
///
/// `boot` is this boot's identifier, empty on a host where /proc has none — the binding is then
/// skipped and the age bound alone decides currency. `now_ms` is the same monotonic clock the
/// transaction records use, so the two ages mean the same thing.
///
/// What this does *not* claim is that the capture is complete: `ghm-net v=1` carries the fields
/// the manager owns, and the root side refuses to report a device whose live configuration
/// touches anything else (docs/settings-rollback.md §4.3). A partial baseline is worse than no
/// baseline only when it is silent, and the refusal is on the producer's side for that reason.
pub fn parseBaselineCapture(store: []u8, text: []const u8, boot: []const u8, now_ms: u64) ?settings.Network {
    if (text.len > store.len or text.len > app.max_baseline_capture_bytes) return null;
    const owned = sys.own(store, text);
    // The payload is found by its header line rather than read as "the rest of the file after
    // the first line that starts with it": the record continues for however many options the
    // device has, and only settings.parseNetwork gets to decide what those mean.
    const at = std.mem.indexOf(u8, owned, "\nghm-net v=") orelse return null;
    const head = owned[0..at];
    const body = owned[at + 1 ..];

    var boot_seen: []const u8 = "";
    var captured_ms: ?u64 = null;
    var lines = std.mem.splitScalar(u8, head, '\n');
    var i: usize = 0;
    while (lines.next()) |raw| : (i += 1) {
        const line = std.mem.trim(u8, raw, "\r");
        if (i == 0) {
            if (!std.mem.startsWith(u8, line, "ghm-netbase v=")) return null;
            const v = ct.parseU64Strict(line["ghm-netbase v=".len..], 255) orelse return null;
            if (v != app.baseline_schema) return null;
            continue;
        }
        if (line.len == 0) continue;
        const eq = std.mem.indexOfScalar(u8, line, '=') orelse return null;
        const key = line[0..eq];
        const val = line[eq + 1 ..];
        if (std.mem.eql(u8, key, "boot")) {
            // A repeated provenance key is not a hint about which one to believe.
            if (boot_seen.len != 0) return null;
            boot_seen = val;
        } else if (std.mem.eql(u8, key, "captured_ms")) {
            if (captured_ms != null) return null;
            captured_ms = ct.parseU64Strict(val, std.math.maxInt(u64)) orelse return null;
        } else return null; // an unknown provenance key is a version lie, not a hint
    }
    const got = captured_ms orelse return null;
    // Currency: this boot, and recent. A capture from a previous boot is a stale baseline
    // wearing a fresh envelope, which is the one case §4.4 says must not be trusted. The
    // binding is skipped only where the manager has no boot id to compare against (a host
    // without /proc), and the age bound still applies.
    if (boot.len > 0 and !std.mem.eql(u8, boot, boot_seen)) return null;
    if (got > now_ms or now_ms - got > app.baseline_max_age_ms) return null;
    const n = settings.parseNetwork(store, body) catch return null;
    n.validate() catch return null;
    return n;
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

test "an MQTT apply never drops the collector's broker login" {
    const both = LiveLogin{ .username = true, .password = true };
    // First apply from the console (no record yet), the collector has a login: the host-only
    // form the page used to send would have deleted it.
    var host_only = [_]http.QueryField{ field("host", "10.1.1.2"), field("tls", "false") };
    try std.testing.expect(loginDropped(null, &host_only, both));
    // Empty values and the mask are "keep", which keeps nothing when nothing is stored.
    var empty = [_]http.QueryField{ field("host", "10.1.1.2"), field("username", ""), field("password", app.secret_mask) };
    try std.testing.expect(loginDropped(null, &empty, both));
    // Only half of it: still a dropped login.
    var user_only = [_]http.QueryField{ field("host", "10.1.1.2"), field("username", "collector") };
    try std.testing.expect(loginDropped(null, &user_only, both));
    try std.testing.expect(!loginDropped(null, &user_only, .{ .username = true }));
    // Entered again: applied.
    var full = [_]http.QueryField{ field("username", "collector"), field("password", "Broker-Password-77") };
    try std.testing.expect(!loginDropped(null, &full, both));
    // A collector without a login (or with no current view): nothing to drop.
    try std.testing.expect(!loginDropped(null, &host_only, .{}));

    // A record that already holds the login keeps it, so a change that does not mention it
    // is fine; one that holds only the username is not enough for a password-protected broker.
    var base = settings.Mqtt{};
    base.username_len = "collector".len;
    @memcpy(base.username[0.."collector".len], "collector");
    try std.testing.expect(loginDropped(base, &host_only, both));
    base.password_len = "broker-pw".len;
    @memcpy(base.password[0.."broker-pw".len], "broker-pw");
    try std.testing.expect(!loginDropped(base, &host_only, both));
    try std.testing.expect(!loginDropped(base, &empty, both));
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

test "changing broker settings keeps published TLS material instead of replaying the upload" {
    const base = settings.Mqtt{ .tls = true, .ca = .uploaded, .client_cert = .uploaded, .client_key = .uploaded };
    const r = try mergeMqtt(base, &.{field("host", "broker.example")}, .{});
    try std.testing.expect(r.tls);
    try std.testing.expectEqual(settings.PemAction.keep, r.ca);
    try std.testing.expectEqual(settings.PemAction.keep, r.client_cert);
    try std.testing.expectEqual(settings.PemAction.keep, r.client_key);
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
// rollback gating and the crash window: tests driving the transaction engine
// ---------------------------------------------------------------------------
//
// These tests use a real temporary state directory and a stub Actor that records
// which helper operation was requested, so stage / apply / reconcile / restore
// run end to end without touching a device or a network. They cover two things:
//
//   1. A gated change is only stageable when a rollback target has been verified
//      from flash. No known-good, or a known-good the shell could not apply, is
//      refused before a single byte is written.
//   2. The record `stage()` persists is the apply intent. It is durable before
//      the caller is handed an action, so a process that dies between the
//      dispatch and `finishApply` leaves an open record that reconciliation
//      restores rather than discards. The crash-window cases below stop exactly
//      there: they never call `finishApply`.
//
// The known-good content comes from a fixture the test seeds, not from a capture:
// no safe producer writes it on this build (docs/settings-rollback.md).

const known_fixture =
    \\ghm-net v=1
    \\protocol=static
    \\ip=192.0.2.50
    \\netmask=255.255.255.0
    \\gateway=192.0.2.1
    \\dns=192.0.2.53
    \\hostname=goheishamon
    \\
;

const dhcp_fixture =
    \\ghm-net v=1
    \\protocol=dhcp
    \\hostname=stock-host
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

    fn times(self: *const TestActor, op: helper.Op) usize {
        var n: usize = 0;
        var i: usize = 0;
        while (i < self.count and i < self.calls.len) : (i += 1) {
            if (self.calls[i] == op) n += 1;
        }
        return n;
    }
};

/// Owns a unique temp state directory and cleans up after itself. One per test:
/// the engine reads real files, so a leftover known-good or record would change
/// which branch of stage() runs. Declared with `var td: TestDir = .{};` and
/// initialised through a pointer so `path` never dangles: it is a slice into the
/// caller-owned struct's own `buf`.
const TestDir = struct {
    buf: [64]u8 = undefined,
    path_len: usize = 0,

    fn path(self: *const TestDir) []const u8 {
        return self.buf[0..self.path_len];
    }

    fn init(self: *TestDir, comptime name: []const u8) !void {
        const p = std.fmt.bufPrint(&self.buf, "/tmp/ghm-rollback-test-{s}", .{name}) catch return error.NoSpace;
        self.path_len = p.len;
        // Anything a previous, interrupted run left behind is removed *before* the
        // directory is created: a known-good from the last test would silently take
        // the other branch of stage() and turn a refusal assertion into a pass.
        self.clean();
        sys.mkdirPrivate(self.path()) catch return error.Io;
    }

    fn file(self: *const TestDir, dst: []u8, name: []const u8) ?[]const u8 {
        return std.fmt.bufPrint(dst, "{s}/{s}", .{ self.path(), name }) catch null;
    }

    fn write(self: *const TestDir, name: []const u8, contents: []const u8) !void {
        var pbuf: [128]u8 = undefined;
        const p = self.file(&pbuf, name) orelse return error.NoSpace;
        sys.writePrivateFile(p, contents) catch return error.Io;
    }

    fn read(self: *const TestDir, name: []const u8, dst: []u8) ![]const u8 {
        var pbuf: [128]u8 = undefined;
        const p = self.file(&pbuf, name) orelse return error.NoSpace;
        return sys.readSmallFile(p, dst) catch |e| switch (e) {
            error.NotFound => error.NotFound,
            else => error.Io,
        };
    }

    fn exists(self: *const TestDir, name: []const u8) bool {
        var pbuf: [128]u8 = undefined;
        const p = self.file(&pbuf, name) orelse return false;
        var probe: [2]u8 = undefined;
        _ = sys.readSmallFile(p, &probe) catch |e| return e == error.TooLarge;
        return true;
    }

    /// Every file this suite is allowed to create. Names, not globs: the point of
    /// the zero-writes assertions is that nothing appeared, so the list has to be
    /// the engine's own constants rather than a directory scan.
    const files = [_][]const u8{
        app.known_network_file_name,
        app.known_mqtt_file_name,
        app.candidate_network_file_name,
        app.candidate_mqtt_file_name,
        app.rollback_network_file_name,
        app.rollback_mqtt_file_name,
        "txn-network",
        "txn-mqtt",
    };

    /// True when the state directory holds none of `files`.
    fn holdsNothing(self: *const TestDir) bool {
        for (files) |f| if (self.exists(f)) return false;
        return true;
    }

    fn clean(self: *const TestDir) void {
        for (files) |f| {
            var pbuf: [128]u8 = undefined;
            if (self.file(&pbuf, f)) |p| sys.remove(p);
        }
        // The directory too, not just the files in it: after a full run the suite
        // should leave nothing behind, so `ls /tmp` proves it created none of this.
        const z = sys.pathZ(self.path());
        if (z.ok) _ = std.os.linux.rmdir(z.constPtr());
    }
};

const net_fields = [_]http.QueryField{
    .{ .name = "protocol", .value = "dhcp" },
    .{ .name = "hostname", .value = "applied-host" },
};

const mqtt_fields = [_]http.QueryField{
    .{ .name = "host", .value = "10.1.1.2" },
    .{ .name = "port", .value = "1883" },
};

// --- the gate ---------------------------------------------------------------

test "stage: a gated change with no known-good is refused and writes nothing" {
    if (!entropy.initForTests()) return; // txn.newId needs the DRBG
    var td: TestDir = .{};
    try td.init("refuse");
    defer td.clean();
    var sc = Scratch{};
    var e = Engine{ .dir = td.path(), .sc = &sc, .boot = "boot-1" };

    const st = e.stage(.network, &net_fields, 1_000);
    try std.testing.expectEqualStrings("no-known-configuration", st.reason);
    // No action, so the caller can never reach the helper.
    try std.testing.expectEqual(@as(?helper.Op, null), st.action);
    // And the state directory is untouched: no candidate, no rollback, no record.
    try std.testing.expect(td.holdsNothing());
}

test "stage: a known-good the shell could not apply is refused, not copied to rollback" {
    if (!entropy.initForTests()) return;
    // Presence and validity are different claims. Each of these is a file that
    // exists, is named correctly, and is not a configuration `restore-network`
    // could put on the device. The reason differs by which rule sees it first: a
    // stored block the candidate inherits is reported by the candidate validator,
    // and one the candidate happens not to inherit is reported by the rollback
    // gate. Either way the answer is a refusal with nothing written.
    const Case = struct { body: []const u8, reason: []const u8 };
    const cases = [_]Case{
        .{ .body = "not a ghm-net file\n", .reason = "known-file-invalid" },
        .{ .body = "ghm-net v=2\nprotocol=dhcp\n", .reason = "known-file-invalid" },
        .{ .body = "ghm-net v=1\nprotocol=dhcp\nserial=/dev/ttyUSB0\n", .reason = "known-file-invalid" },
        .{ .body = "ghm-net v=1\nprotocol=static\n", .reason = "known-file-invalid" },
        .{ .body = "ghm-net v=1\nprotocol=static\nip=999.1.1.1\nnetmask=255.255.255.0\n", .reason = "known-file-invalid" },
        .{ .body = "ghm-net v=1\nprotocol=dhcp\nhostname=Not A Hostname\n", .reason = "known-file-invalid" },
        .{ .body = "ghm-net v=1\nprotocol=dhcp\nssid=Some-Network\n", .reason = "open-network-refused" },
    };
    var sc = Scratch{};
    for (cases) |case| {
        var td: TestDir = .{};
        try td.init("unusable");
        defer td.clean();
        try td.write(app.known_network_file_name, case.body);
        var e = Engine{ .dir = td.path(), .sc = &sc, .boot = "boot-1" };

        // The stored file is never a usable rollback target, whatever the merge
        // makes of it.
        try std.testing.expect(!e.rollbackUsable(.network));
        const st = e.stage(.network, &net_fields, 1_000);
        try std.testing.expectEqualStrings(case.reason, st.reason);
        try std.testing.expectEqual(@as(?helper.Op, null), st.action);
        // The known-good is the operator's file and stays; nothing else appeared.
        try std.testing.expect(td.exists(app.known_network_file_name));
        try std.testing.expect(!td.exists(app.candidate_network_file_name));
        try std.testing.expect(!td.exists(app.rollback_network_file_name));
        try std.testing.expect(!td.exists("txn-network"));
    }
}

test "stage: a usable known-good becomes the rollback, byte for byte and by digest" {
    if (!entropy.initForTests()) return;
    var td: TestDir = .{};
    try td.init("verified");
    defer td.clean();
    try td.write(app.known_network_file_name, known_fixture);
    var sc = Scratch{};
    var e = Engine{ .dir = td.path(), .sc = &sc, .boot = "boot-1" };

    const st = e.stage(.network, &net_fields, 1_000);
    try std.testing.expectEqualStrings("ok", st.reason);
    try std.testing.expectEqual(@as(?helper.Op, .apply_network), st.action);
    try std.testing.expect(st.had_previous);
    try std.testing.expectEqual(txn.Phase.staged, st.rec.phase);

    // The rollback file is the actual previous configuration, not a marker: this
    // is the exact bytes every recovery path hands to `restore-network`.
    var buf: [app.max_settings_file_bytes]u8 = undefined;
    const rb = try td.read(app.rollback_network_file_name, &buf);
    try std.testing.expectEqualStrings(known_fixture, rb);

    // And the record names them.
    try std.testing.expect(st.rec.previous_known_good);
    var dbuf: [64]u8 = undefined;
    const digest = txn.digestHex(&dbuf, known_fixture).?;
    try std.testing.expectEqualStrings(digest, st.rec.previous[0..st.rec.prev_len]);
}

// --- the crash window -------------------------------------------------------

// The hazard: `stage()` persists the record, the caller dispatches the helper,
// and the process dies before `finishApply` can write what happened. On a gated
// kind the device may already be live, so the record has to be treated as open,
// uncertain work and resolved by restoring — not discarded as "never applied".
// Nothing here calls `finishApply`; that absence is the crash being modelled.
test "crash after dispatch, same boot: the change is restored, not discarded" {
    if (!entropy.initForTests()) return;
    var td: TestDir = .{};
    try td.init("crash-same-boot");
    defer td.clean();
    try td.write(app.known_network_file_name, known_fixture);
    var sc = Scratch{};

    var e = Engine{ .dir = td.path(), .sc = &sc, .boot = "boot-1" };
    const st = e.stage(.network, &net_fields, 1_000);
    try std.testing.expectEqual(@as(?helper.Op, .apply_network), st.action);
    // The intent is already durable before the helper is reached.
    var rbuf: [app.max_txn_file_bytes]u8 = undefined;
    const on_disk = try td.read("txn-network", &rbuf);
    try std.testing.expect(std.mem.indexOf(u8, on_disk, "phase=staged") != null);

    // The process dies. A new engine, same boot id, later clock: no window was
    // ever opened, so only the phase says an apply is outstanding.
    var sc2 = Scratch{};
    var after = Engine{ .dir = td.path(), .sc = &sc2, .boot = "boot-1" };
    try std.testing.expect(after.hasOpen());
    var repair = TestActor{};
    const r = after.reconcile(repair.actor(), 5_000);

    try std.testing.expect(r[0] != null);
    try std.testing.expect(repair.saw(.restore_network));
    try std.testing.expect(r[0].?.did_restore);
    // Not `aborted`: discarding the candidate is precisely the bug.
    try std.testing.expectEqual(txn.Outcome.timeout, r[0].?.outcome);
    var rbuf2: [app.max_txn_file_bytes]u8 = undefined;
    const rec = try td.read("txn-network", &rbuf2);
    try std.testing.expect(std.mem.indexOf(u8, rec, "phase=restored") != null);
    try std.testing.expect(std.mem.indexOf(u8, rec, "phase=aborted") == null);
    // The restore consumed the verified rollback, and the candidate is gone.
    try std.testing.expect(!td.exists(app.candidate_network_file_name));
    var buf: [app.max_settings_file_bytes]u8 = undefined;
    try std.testing.expectEqualStrings(known_fixture, try td.read(app.rollback_network_file_name, &buf));
    // Nothing was confirmed: the known-good is still the pre-change configuration.
    var buf2: [app.max_settings_file_bytes]u8 = undefined;
    try std.testing.expectEqualStrings(known_fixture, try td.read(app.known_network_file_name, &buf2));
}

// The same crash, but the device also rebooted before the manager came back.
test "crash after dispatch, across a reboot: the change is restored as a reboot" {
    if (!entropy.initForTests()) return;
    var td: TestDir = .{};
    try td.init("crash-reboot");
    defer td.clean();
    try td.write(app.known_network_file_name, known_fixture);
    var sc = Scratch{};

    var e = Engine{ .dir = td.path(), .sc = &sc, .boot = "boot-1" };
    _ = e.stage(.network, &net_fields, 1_000);

    // Rebooted: a monotonic clock cannot carry a deadline across it, and there is
    // no deadline in this record to carry. The boot stamp is the only evidence.
    var sc2 = Scratch{};
    var after = Engine{ .dir = td.path(), .sc = &sc2, .boot = "boot-2" };
    var repair = TestActor{};
    const r = after.reconcile(repair.actor(), 10);

    try std.testing.expect(r[0] != null);
    try std.testing.expect(repair.saw(.restore_network));
    try std.testing.expectEqual(txn.Outcome.reboot, r[0].?.outcome);
    var buf: [app.max_settings_file_bytes]u8 = undefined;
    try std.testing.expectEqualStrings(known_fixture, try td.read(app.rollback_network_file_name, &buf));
}

// An apply nobody reported must not be confirmable either: the operator voting
// "keep it" would commit a configuration whose arrival was never observed.
test "crash after dispatch: the outstanding apply cannot be confirmed" {
    if (!entropy.initForTests()) return;
    var td: TestDir = .{};
    try td.init("crash-unconfirmable");
    defer td.clean();
    try td.write(app.known_network_file_name, known_fixture);
    var sc = Scratch{};
    var e = Engine{ .dir = td.path(), .sc = &sc, .boot = "boot-1" };
    e.window_ms = 60_000;
    const st = e.stage(.network, &net_fields, 1_000);

    var sc2 = Scratch{};
    var after = Engine{ .dir = td.path(), .sc = &sc2, .boot = "boot-1" };
    const c = after.confirm(.network, st.rec.idText(), 9_000, null, 9_000);
    try std.testing.expect(!c.allowed);
    try std.testing.expectEqual(txn.ConfirmDecision.no_transaction, c.decision);
    // And the view reports no window: `pending` is about a change awaiting a vote,
    // and this one never got as far as asking for one.
    try std.testing.expect(after.pending(9_000) == null);
}

// A restore that fails is not the end of the story. Finalising the record would
// leave the unconfirmed change live with a closed record claiming it was dealt
// with, so the phase has to stay open for the next tick to try again.
test "a failed restore is retried, not finalised" {
    if (!entropy.initForTests()) return;
    var td: TestDir = .{};
    try td.init("restore-retry");
    defer td.clean();
    try td.write(app.known_network_file_name, known_fixture);
    var sc = Scratch{};
    var e = Engine{ .dir = td.path(), .sc = &sc, .boot = "boot-1" };

    _ = e.stage(.network, &net_fields, 1_000);

    // One actor across both ticks, so the retry itself is what is counted.
    var ta = TestActor{ .reply = .{ .failed = "helper-exit-nonzero" } };

    // First attempt: the helper cannot restore (radio busy, script failed).
    const first = e.reconcile(ta.actor(), 5_000);
    try std.testing.expect(first[0] != null);
    try std.testing.expect(!first[0].?.did_restore);
    try std.testing.expectEqualStrings("restore-failed", first[0].?.reason);
    // The record is still open work, still asking for the same thing.
    try std.testing.expect(e.hasOpen());
    var rbuf: [app.max_txn_file_bytes]u8 = undefined;
    var rec = try td.read("txn-network", &rbuf);
    try std.testing.expect(std.mem.indexOf(u8, rec, "phase=staged") != null);
    try std.testing.expect(std.mem.indexOf(u8, rec, "attempts=1") != null);
    try std.testing.expect(std.mem.indexOf(u8, rec, "phase=restored") == null);
    try std.testing.expectEqual(@as(usize, 1), ta.times(.restore_network));

    // Second tick: the helper succeeds, and only now is the record final.
    ta.reply = .ok;
    const second = e.reconcile(ta.actor(), 6_000);
    try std.testing.expect(second[0] != null);
    try std.testing.expect(second[0].?.did_restore);
    try std.testing.expect(!e.hasOpen());
    var rbuf2: [app.max_txn_file_bytes]u8 = undefined;
    rec = try td.read("txn-network", &rbuf2);
    try std.testing.expect(std.mem.indexOf(u8, rec, "phase=restored") != null);
    try std.testing.expect(std.mem.indexOf(u8, rec, "attempts=2") != null);
    try std.testing.expectEqual(@as(usize, 2), ta.times(.restore_network));
    // A third tick has nothing left to do: the work is closed, not merely quiet.
    const after = e.reconcile(ta.actor(), 7_000);
    try std.testing.expect(after[0] == null);
    try std.testing.expectEqual(@as(usize, 2), ta.times(.restore_network));
}

// --- the paths that already worked, still working ---------------------------

test "apply failure asks for a restore of the verified rollback" {
    if (!entropy.initForTests()) return;
    var td: TestDir = .{};
    try td.init("forced-fail");
    defer td.clean();
    try td.write(app.known_network_file_name, known_fixture);
    var sc = Scratch{};
    var e = Engine{ .dir = td.path(), .sc = &sc, .boot = "boot-1" };
    var ta = TestActor{};

    const st = e.stage(.network, &net_fields, 1_000);
    const d = e.finishApply(&st, ta.actor(), false, 2_000);
    try std.testing.expect(!d.ok);
    try std.testing.expectEqualStrings("apply-failed", d.reason);
    try std.testing.expect(ta.saw(.restore_network));
    // The restore worked, so the record is entitled to say so and close.
    try std.testing.expectEqual(txn.Phase.failed, d.rec.phase);
    try std.testing.expect(!e.hasOpen());
    var buf: [app.max_settings_file_bytes]u8 = undefined;
    try std.testing.expectEqualStrings(known_fixture, try td.read(app.rollback_network_file_name, &buf));
}

// The bug this test exists for: `finishApply` used to discard the result of that
// restore and write `failed` regardless. `failed` is a claim that the previous
// configuration is in place, and a refused or unavailable restore has not earned
// it. Worse, a closed record is invisible to `reconcile`, so the restore the
// manager failed to perform would never be attempted again - leaving a change the
// device reported as failed possibly live, with a tidy record saying otherwise.
//
// The shape checked here is the one the owner described: apply fails, the first
// restore fails too, and the recovery comes from a *new* startup finding the open
// record. One actor across all three calls, so the retry is what is counted.
test "a failed apply whose restore also failed stays open until the device is back" {
    if (!entropy.initForTests()) return;
    var td: TestDir = .{};
    try td.init("failed-restore");
    defer td.clean();
    try td.write(app.known_network_file_name, known_fixture);
    var sc = Scratch{};
    var e = Engine{ .dir = td.path(), .sc = &sc, .boot = "boot-1" };
    e.window_ms = 10_000;
    var ta = TestActor{ .reply = .{ .failed = "helper-busy" } };

    const st = e.stage(.network, &net_fields, 1_000);
    try std.testing.expectEqual(@as(?helper.Op, .apply_network), st.action);
    const d = e.finishApply(&st, ta.actor(), false, 2_000);
    try std.testing.expect(!d.ok);
    try std.testing.expectEqualStrings("apply-failed", d.reason);
    // The restore was attempted, and it is the attempt that failed.
    try std.testing.expectEqual(@as(usize, 1), ta.times(.restore_network));
    // So nothing closed: the work is still owed.
    try std.testing.expectEqual(txn.Phase.staged, d.rec.phase);
    try std.testing.expectEqual(txn.Outcome.apply_failed, d.rec.outcome);
    try std.testing.expect(e.hasOpen());

    // What that looks like on flash: still open, still holding both files, with
    // the rollback the retry needs intact.
    var rbuf: [app.max_txn_file_bytes]u8 = undefined;
    const rec = try td.read("txn-network", &rbuf);
    try std.testing.expect(std.mem.indexOf(u8, rec, "phase=staged") != null);
    try std.testing.expect(std.mem.indexOf(u8, rec, "phase=failed") == null);
    try std.testing.expect(std.mem.indexOf(u8, rec, "outcome=apply-failed") != null);
    try std.testing.expect(std.mem.indexOf(u8, rec, "attempts=1") != null);
    try std.testing.expect(std.mem.indexOf(u8, rec, "previous=none") == null);
    try std.testing.expect(td.exists(app.rollback_network_file_name));
    try std.testing.expect(td.exists(app.candidate_network_file_name));
    // It is owed work, not a window: there is nothing for the operator to confirm,
    // so it must not appear as pending either.
    try std.testing.expect(e.pending(3_000) == null);

    // A new startup (fresh engine, same state directory) finds it and finishes the
    // job once the helper can act again.
    ta.reply = .ok;
    var sc2 = Scratch{};
    var after = Engine{ .dir = td.path(), .sc = &sc2, .boot = "boot-1" };
    const r = after.reconcile(ta.actor(), 4_000);
    try std.testing.expect(r[0] != null);
    try std.testing.expect(r[0].?.did_restore);
    try std.testing.expectEqual(@as(usize, 2), ta.times(.restore_network));
    try std.testing.expect(!after.hasOpen());

    // And the record it leaves tells the truth about why: an apply that failed, not
    // a confirmation window that timed out. `timeout` here would be a fiction - no
    // window was ever opened for this change.
    var rbuf2: [app.max_txn_file_bytes]u8 = undefined;
    const done = try td.read("txn-network", &rbuf2);
    try std.testing.expect(std.mem.indexOf(u8, done, "phase=restored") != null);
    try std.testing.expect(std.mem.indexOf(u8, done, "outcome=apply-failed") != null);
    try std.testing.expect(std.mem.indexOf(u8, done, "outcome=timeout") == null);
    try std.testing.expect(std.mem.indexOf(u8, done, "attempts=2") != null);
    // The unconfirmed candidate is gone, the rollback survives, and the committed
    // configuration was never touched: the change never made it past the device.
    try std.testing.expect(!td.exists(app.candidate_network_file_name));
    var buf: [app.max_settings_file_bytes]u8 = undefined;
    try std.testing.expectEqualStrings(known_fixture, try td.read(app.rollback_network_file_name, &buf));
    var buf2: [app.max_settings_file_bytes]u8 = undefined;
    try std.testing.expectEqualStrings(known_fixture, try td.read(app.known_network_file_name, &buf2));

    // Closed means closed: the next tick has nothing to do and asks for nothing.
    const again = after.reconcile(ta.actor(), 5_000);
    try std.testing.expect(again[0] == null);
    try std.testing.expectEqual(@as(usize, 2), ta.times(.restore_network));
}

// MQTT is not an access path, so a failed apply there owes nothing nobody can see:
// it closes even when the restore fails. If the gated rule ever leaks into this kind,
// the record would stay open forever and the broker change would keep being
// "repaired" - the opposite of what MQTT recovery is allowed to do.
test "mqtt: a failed apply still closes when its restore fails" {
    if (!entropy.initForTests()) return;
    var td: TestDir = .{};
    try td.init("mqtt-failed-restore");
    defer td.clean();
    try td.write(app.known_mqtt_file_name, "ghm-mqtt v=1\nhost=10.1.1.1\nport=1883\n");
    var sc = Scratch{};
    var e = Engine{ .dir = td.path(), .sc = &sc, .boot = "boot-1" };
    var ta = TestActor{ .reply = .{ .failed = "helper-busy" } };

    const st = e.stage(.mqtt, &mqtt_fields, 1_000);
    try std.testing.expectEqual(@as(?helper.Op, .apply_mqtt), st.action);
    try std.testing.expect(st.had_previous);
    const d = e.finishApply(&st, ta.actor(), false, 2_000);
    try std.testing.expect(!d.ok);
    try std.testing.expectEqualStrings("apply-failed", d.reason);
    try std.testing.expectEqual(txn.Phase.failed, d.rec.phase);
    try std.testing.expect(!e.hasOpen());
    var rbuf: [app.max_txn_file_bytes]u8 = undefined;
    const rec = try td.read("txn-mqtt", &rbuf);
    try std.testing.expect(std.mem.indexOf(u8, rec, "phase=failed") != null);
    try std.testing.expect(std.mem.indexOf(u8, rec, "outcome=apply-failed") != null);

    // Reconciliation agrees there is nothing left to retry.
    const r = e.reconcile(ta.actor(), 3_000);
    try std.testing.expect(r[1] == null);
    try std.testing.expectEqual(@as(usize, 1), ta.times(.restore_mqtt));
}

test "an elapsed window restores the verified rollback" {
    if (!entropy.initForTests()) return;
    var td: TestDir = .{};
    try td.init("timeout");
    defer td.clean();
    try td.write(app.known_network_file_name, known_fixture);
    var sc = Scratch{};
    var e = Engine{ .dir = td.path(), .sc = &sc, .boot = "boot-1" };
    e.window_ms = 10_000;

    var ta = TestActor{};
    const st = e.stage(.network, &net_fields, 1_000);
    const d = e.finishApply(&st, ta.actor(), true, 2_000);
    try std.testing.expect(d.ok);
    try std.testing.expectEqual(txn.Phase.applied, d.rec.phase);

    var ta2 = TestActor{};
    const r = e.reconcile(ta2.actor(), 2_000 + e.window_ms + 1);
    try std.testing.expect(r[0] != null);
    try std.testing.expect(ta2.saw(.restore_network));
    try std.testing.expect(r[0].?.did_restore);
    var buf: [app.max_settings_file_bytes]u8 = undefined;
    try std.testing.expectEqualStrings(known_fixture, try td.read(app.rollback_network_file_name, &buf));
}

test "a reboot inside the window restores the verified rollback" {
    if (!entropy.initForTests()) return;
    var td: TestDir = .{};
    try td.init("reboot");
    defer td.clean();
    try td.write(app.known_network_file_name, known_fixture);
    var sc = Scratch{};
    var e = Engine{ .dir = td.path(), .sc = &sc, .boot = "boot-1" };
    e.window_ms = 10_000;

    var ta = TestActor{};
    const st = e.stage(.network, &net_fields, 1_000);
    try std.testing.expect(e.finishApply(&st, ta.actor(), true, 2_000).ok);

    var sc2 = Scratch{};
    var after = Engine{ .dir = td.path(), .sc = &sc2, .boot = "boot-2" };
    after.window_ms = 10_000;
    var ta2 = TestActor{};
    const r = after.reconcile(ta2.actor(), 100);
    try std.testing.expect(r[0] != null);
    try std.testing.expect(ta2.saw(.restore_network));
    try std.testing.expectEqual(txn.Outcome.reboot, r[0].?.outcome);
    var buf: [app.max_settings_file_bytes]u8 = undefined;
    try std.testing.expectEqualStrings(known_fixture, try td.read(app.rollback_network_file_name, &buf));
}

test "a confirmed change supersedes the rollback it came from" {
    if (!entropy.initForTests()) return;
    var td: TestDir = .{};
    try td.init("superseded");
    defer td.clean();
    try td.write(app.known_network_file_name, known_fixture);
    var sc = Scratch{};
    var e = Engine{ .dir = td.path(), .sc = &sc, .boot = "boot-1" };
    e.window_ms = 10_000;

    var ta = TestActor{};
    const st = e.stage(.network, &net_fields, 1_000);
    _ = e.finishApply(&st, ta.actor(), true, 2_000);
    var sc2 = Scratch{};
    var e2 = Engine{ .dir = td.path(), .sc = &sc2, .boot = "boot-1" };
    e2.window_ms = 10_000;
    // A session opened after the change went live, confirming through it.
    const c = e2.confirm(.network, st.rec.idText(), 3_000, null, 3_000);
    try std.testing.expect(c.allowed);
    var buf: [app.max_settings_file_bytes]u8 = undefined;
    const now_known = try td.read(app.known_network_file_name, &buf);
    try std.testing.expect(std.mem.indexOf(u8, now_known, "hostname=applied-host") != null);

    // The next rollback therefore comes from what was confirmed, not from the
    // stale configuration the first change replaced.
    var sc3 = Scratch{};
    var e3 = Engine{ .dir = td.path(), .sc = &sc3, .boot = "boot-1" };
    const st2 = e3.stage(.network, &net_fields, 4_000);
    try std.testing.expectEqualStrings("ok", st2.reason);
    var buf2: [app.max_settings_file_bytes]u8 = undefined;
    const rb = try td.read(app.rollback_network_file_name, &buf2);
    try std.testing.expectEqualStrings(now_known, rb);
    try std.testing.expect(std.mem.indexOf(u8, rb, "hostname=goheishamon") == null);
}

// --- MQTT: unchanged --------------------------------------------------------

// MQTT is not an access path, so it never had a window and its staged candidate
// really can be discarded. The new rule is gated kinds only: this test fails if
// the crash-window change leaks into MQTT, and the `aborted` outcome is asserted
// rather than merely not-restored so the difference is visible in the record.
test "mqtt keeps its behaviour: no gate, no window, staged work aborts" {
    if (!entropy.initForTests()) return;
    var td: TestDir = .{};
    try td.init("mqtt");
    defer td.clean();
    var sc = Scratch{};
    var e = Engine{ .dir = td.path(), .sc = &sc, .boot = "boot-1" };

    // No known-mqtt at all: staging still proceeds, because a discarded broker
    // configuration cannot lock the operator out of the device.
    const st = e.stage(.mqtt, &mqtt_fields, 1_000);
    try std.testing.expectEqualStrings("ok", st.reason);
    try std.testing.expectEqual(@as(?helper.Op, .apply_mqtt), st.action);
    try std.testing.expect(!st.had_previous);
    try std.testing.expect(!td.exists(app.rollback_mqtt_file_name));
    try std.testing.expectEqual(txn.Outcome.none, st.rec.outcome);

    // Die before the report. Reconciliation discards: the change is not restored,
    // because rolling back an unreachable broker must never be what reconfigures
    // a device (docs/device-management.md).
    var sc2 = Scratch{};
    var after = Engine{ .dir = td.path(), .sc = &sc2, .boot = "boot-1" };
    var ta = TestActor{};
    const r = after.reconcile(ta.actor(), 5_000);
    try std.testing.expect(r[1] != null);
    try std.testing.expect(!ta.saw(.restore_mqtt));
    try std.testing.expect(!r[1].?.did_restore);
    try std.testing.expectEqualStrings("aborted-before-apply", r[1].?.reason);
    var rbuf: [app.max_txn_file_bytes]u8 = undefined;
    const rec = try td.read("txn-mqtt", &rbuf);
    try std.testing.expect(std.mem.indexOf(u8, rec, "phase=aborted") != null);
    try std.testing.expect(!td.exists(app.candidate_mqtt_file_name));
}

test "an unconfirmed mqtt change is committed by the apply, not by a window" {
    if (!entropy.initForTests()) return;
    var td: TestDir = .{};
    try td.init("mqtt-commit");
    defer td.clean();
    var sc = Scratch{};
    var e = Engine{ .dir = td.path(), .sc = &sc, .boot = "boot-1" };
    var ta = TestActor{};

    const st = e.stage(.mqtt, &mqtt_fields, 1_000);
    const d = e.finishApply(&st, ta.actor(), true, 2_000);
    try std.testing.expect(d.ok);
    try std.testing.expectEqual(txn.Phase.committed, d.rec.phase);
    try std.testing.expectEqual(txn.Outcome.confirmed, d.rec.outcome);
    try std.testing.expect(!ta.saw(.restore_mqtt));
    // Nothing left open for reconciliation, and the known-good is the candidate.
    try std.testing.expect(!e.hasOpen());
    var buf: [app.max_settings_file_bytes]u8 = undefined;
    const known = try td.read(app.known_mqtt_file_name, &buf);
    try std.testing.expect(std.mem.indexOf(u8, known, "host=10.1.1.2") != null);
}

// ---------------------------------------------------------------------------
// W4 (R09): the live network baseline
// ---------------------------------------------------------------------------

/// A capture of a device that was configured on the console rather than by this manager: WPA2 on
/// the station, dhcp on the wire, a hostname somebody chose. This is the preseed's first boot and
/// every device that has had Wi-Fi set up by hand, and until W4 the manager had no way to know
/// any of it.
fn lab_capture() settings.Network {
    return networkFromProvisioning(.{
        .ssid = "LabNet",
        .psk = "Passw0rd-for-the-lab-network",
        .hostname = "ghm-stock",
    }) catch unreachable;
}

const good_capture =
    \\ghm-netbase v=1
    \\boot=cd0e1234-5678-4abc-8def-0123456789ab
    \\captured_ms=1234560
    \\ghm-net v=1
    \\protocol=static
    \\ip=192.0.2.44
    \\netmask=255.255.255.0
    \\gateway=192.0.2.1
    \\dns=192.0.2.53
    \\hostname=ghm-live
    \\
;

test "baseline: a live capture is adopted as the way back for a first remote change" {
    if (!entropy.initForTests()) return;
    var td: TestDir = .{};
    try td.init("live-first");
    defer td.clean();
    var sc = Scratch{};
    var e = Engine{ .dir = td.path(), .sc = &sc, .boot = "boot-1", .live = lab_capture() };

    // Exactly the request the no-baseline case above refuses. What changed is not the request; it
    // is that somebody can now say what the device would be restored to.
    const st = e.stage(.network, &net_fields, 1_000);
    try std.testing.expectEqualStrings("ok", st.reason);
    try std.testing.expect(st.had_previous);
    try std.testing.expect(st.rec.previous_known_good);

    var rbuf: [app.max_settings_file_bytes]u8 = undefined;
    const roll = try td.read(app.rollback_network_file_name, &rbuf);
    try std.testing.expect(std.mem.indexOf(u8, roll, "ssid=LabNet") != null);
    try std.testing.expect(std.mem.indexOf(u8, roll, "psk=Passw0rd-for-the-lab-network") != null);

    // And the candidate is merged *against* the capture: the form asked for dhcp and a new name,
    // not for the passphrase to be forgotten. Dropping it here is how a device leaves a network
    // it was never told to leave.
    var cbuf: [app.max_settings_file_bytes]u8 = undefined;
    const cand = try td.read(app.candidate_network_file_name, &cbuf);
    try std.testing.expect(std.mem.indexOf(u8, cand, "protocol=dhcp") != null);
    try std.testing.expect(std.mem.indexOf(u8, cand, "hostname=applied-host") != null);
    try std.testing.expect(std.mem.indexOf(u8, cand, "ssid=LabNet") != null);
}

test "baseline: where the device disagrees with the stored record, the device wins" {
    if (!entropy.initForTests()) return;
    var td: TestDir = .{};
    try td.init("live-contradicts");
    defer td.clean();
    // The manager's record says static, no Wi-Fi. The capture says the device is on LabNet with
    // dhcp. Restoring the first would put the device somewhere it has not been for months.
    try td.write(app.known_network_file_name, known_fixture);
    var sc = Scratch{};
    var e = Engine{ .dir = td.path(), .sc = &sc, .boot = "boot-1", .live = lab_capture() };

    const st = e.stage(.network, &net_fields, 1_000);
    try std.testing.expectEqualStrings("ok", st.reason);
    var rbuf: [app.max_settings_file_bytes]u8 = undefined;
    const roll = try td.read(app.rollback_network_file_name, &rbuf);
    try std.testing.expect(std.mem.indexOf(u8, roll, "ssid=LabNet") != null);
    try std.testing.expect(std.mem.indexOf(u8, roll, "ip=192.0.2.50") == null);
    var cbuf: [app.max_settings_file_bytes]u8 = undefined;
    const cand = try td.read(app.candidate_network_file_name, &cbuf);
    try std.testing.expect(std.mem.indexOf(u8, cand, "ssid=LabNet") != null);
    try std.testing.expect(std.mem.indexOf(u8, cand, "psk=Passw0rd-for-the-lab-network") != null);
    // The known-good is the manager's own history and is not rewritten by an observation.
    var kbuf: [app.max_settings_file_bytes]u8 = undefined;
    const known = try td.read(app.known_network_file_name, &kbuf);
    try std.testing.expectEqualStrings(known_fixture, known);
}

test "baseline: installed service refuses unavailable live capture despite a stored record" {
    var td: TestDir = .{};
    try td.init("live-required");
    defer td.clean();
    try td.write(app.known_network_file_name, known_fixture);
    var sc = Scratch{};
    var e = Engine{ .dir = td.path(), .sc = &sc, .require_live_network = true };
    const st = e.stage(.network, &net_fields, 1_000);
    try std.testing.expectEqualStrings("baseline-unavailable", st.reason);
    try std.testing.expect(st.action == null);
    try std.testing.expect(!td.exists(app.rollback_network_file_name));
    try std.testing.expect(!td.exists(app.candidate_network_file_name));
    try std.testing.expect(!td.exists(txn.Kind.network.fileName()));
}

test "baseline: a capture is a network fact and never an MQTT one" {
    if (!entropy.initForTests()) return;
    var td: TestDir = .{};
    try td.init("live-mqtt");
    defer td.clean();
    var sc = Scratch{};
    var e = Engine{ .dir = td.path(), .sc = &sc, .boot = "boot-1", .live = lab_capture() };

    // R09 is about the access path. A broker change is not one, and letting an observed network
    // record stand in for a rollback the manager never wrote would put a passphrase-shaped
    // assumption into a kind that has no confirmation window at all.
    const st = e.stage(.mqtt, &mqtt_fields, 1_000);
    try std.testing.expectEqualStrings("ok", st.reason);
    try std.testing.expect(!st.had_previous);
    try std.testing.expect(!td.exists(app.rollback_mqtt_file_name));
    try std.testing.expect(!td.exists(app.rollback_network_file_name));
}

test "baseline: only a fresh capture of this boot is an observation" {
    if (!entropy.initForTests()) return;
    const boot = "cd0e1234-5678-4abc-8def-0123456789ab";
    var store: [app.max_baseline_capture_bytes]u8 = undefined;

    const n = parseBaselineCapture(&store, good_capture, boot, 1_234_560 + 1_000) orelse
        return error.TestUnexpectedResult;
    try std.testing.expectEqual(settings.Protocol.static, n.protocol);
    var ibuf: [app.max_settings_file_bytes]u8 = undefined;
    const rendered = try settings.renderNetwork(&ibuf, &n);
    try std.testing.expect(std.mem.indexOf(u8, rendered, "ip=192.0.2.44") != null);
    try std.testing.expect(std.mem.indexOf(u8, rendered, "hostname=ghm-live") != null);

    // Each of these is the good capture with one thing wrong, and each has to be refused: an
    // adopted baseline becomes the configuration a restore writes, so "close enough" here is a
    // device returned to something nobody chose.
    const Case = struct { body: []const u8, why: []const u8 };
    const cases = [_]Case{
        .{ .body = "ghm-netbase v=2\nboot=" ++ boot ++ "\ncaptured_ms=1234560\nghm-net v=1\nprotocol=dhcp\n", .why = "schema" },
        .{ .body = "ghm-net v=1\nprotocol=dhcp\n", .why = "no envelope" },
        .{ .body = "ghm-netbase v=1\nboot=aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee\ncaptured_ms=1234560\nghm-net v=1\nprotocol=dhcp\n", .why = "another boot" },
        .{ .body = "ghm-netbase v=1\ncaptured_ms=1234560\nghm-net v=1\nprotocol=dhcp\n", .why = "no boot" },
        .{ .body = "ghm-netbase v=1\nboot=" ++ boot ++ "\nghm-net v=1\nprotocol=dhcp\n", .why = "no timestamp" },
        .{ .body = "ghm-netbase v=1\nboot=" ++ boot ++ "\ncaptured_ms=999999999999\nghm-net v=1\nprotocol=dhcp\n", .why = "from the future" },
        .{ .body = "ghm-netbase v=1\nboot=" ++ boot ++ "\ncaptured_ms=nonsense\nghm-net v=1\nprotocol=dhcp\n", .why = "unreadable timestamp" },
        .{ .body = "ghm-netbase v=1\nboot=" ++ boot ++ "\nboot=" ++ boot ++ "\ncaptured_ms=1234560\nghm-net v=1\nprotocol=dhcp\n", .why = "two boots" },
        .{ .body = "ghm-netbase v=1\nboot=" ++ boot ++ "\ncaptured_ms=1234560\nssid=Smuggled\nghm-net v=1\nprotocol=dhcp\n", .why = "extra provenance key" },
        .{ .body = "ghm-netbase v=1\nboot=" ++ boot ++ "\ncaptured_ms=1234560\n", .why = "no payload" },
        .{ .body = "ghm-netbase v=1\nboot=" ++ boot ++ "\ncaptured_ms=1234560\nghm-net v=1\nprotocol=dhcp\nssid=Open-Lab\n", .why = "open network" },
        .{ .body = "ghm-netbase v=1\nboot=" ++ boot ++ "\ncaptured_ms=1234560\nghm-net v=1\nprotocol=static\nip=192.0.2.44\n", .why = "static without a netmask" },
        .{ .body = "ghm-netbase v=1\nboot=" ++ boot ++ "\ncaptured_ms=1234560\nghm-net v=1\nprotocol=static\nip=999.1.1.1\nnetmask=255.255.255.0\n", .why = "not an address" },
        .{ .body = "ghm-netbase v=1\nboot=" ++ boot ++ "\ncaptured_ms=1234560\nghm-net v=2\nprotocol=dhcp\n", .why = "payload schema" },
    };
    for (cases) |case| {
        var buf: [app.max_baseline_capture_bytes]u8 = undefined;
        if (parseBaselineCapture(&buf, case.body, boot, 1_234_560 + 1_000) != null) {
            std.debug.print("baseline accepted: {s}\n", .{case.why});
            return error.TestUnexpectedResult;
        }
    }

    // Age is the other half of currency: the manager asks immediately before a change, so a
    // capture older than the bound is an answer to a question asked at a different time.
    var stale: [app.max_baseline_capture_bytes]u8 = undefined;
    try std.testing.expect(parseBaselineCapture(&stale, good_capture, boot, 1_234_560 + app.baseline_max_age_ms + 1) == null);
}

test "baseline: an adopted capture is verified by reading it back" {
    if (!entropy.initForTests()) return;
    var td: TestDir = .{};
    try td.init("adopt");
    defer td.clean();
    var sc = Scratch{};
    var cap = lab_capture();
    try std.testing.expectEqualStrings("baseline", adoptRollbackNetwork(td.path(), &sc, &cap));
    var e = Engine{ .dir = td.path(), .sc = &sc, .boot = "boot-1" };
    try std.testing.expect(e.rollbackUsableFile(.network, app.rollback_network_file_name));
    // And a record that cannot be read back as one the shell could apply is not adopted, whatever
    // the caller believed about it. This is an inconsistent record built by hand rather than one
    // that came from the parser: an SSID with its passphrase removed renders as an open network,
    // which is exactly what a rollback target must never be.
    var broken = lab_capture();
    broken.psk_len = 0;
    try std.testing.expectEqualStrings("rollback-unverified", adoptRollbackNetwork(td.path(), &sc, &broken));
}
