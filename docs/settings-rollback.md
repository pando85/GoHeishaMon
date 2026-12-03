# Network Rollback: The Crash Window and the Refusal

- **Status**: Crash window closed; first-change rollback still blocked (no approved producer)
- **Date**: 2026-12-02
- **Scope**: `manager/src/txn.zig`, `manager/src/config.zig`, `manager/tests/run.sh`,
  `manager/tests/mkrecord.py`, one comment in `manager/src/api.zig`
- **Supersedes**: `docs/settings-baseline.md`

## 1. The two gaps

`stage()` snapshots only manager-known files, so a device that has never had a change
confirmed has no rollback. Two distinct failures follow from that.

**Gap A — the crash window.** `apiNetworkApply` stages the record, calls the helper,
then calls `finishApply`. The record on disk during the helper call says `phase=staged`,
and `txn.reconcile` returned `.abort` for any `staged` record: *candidate was never
applied, discard it*. That assumption is false. A process killed after the UCI commit
and before the report — power loss, watchdog reset, OOM — left the new configuration
live, the candidate deleted, the record closed as `aborted`, and nothing anywhere
saying an unconfirmed change was running. The comment above the dispatch claimed the
opposite. `finishApply` was only ever tested after it had run.

**Gap B — no verified way back.** With no `known-network` there is no rollback file, so
`restore-network` reports `rollback-missing` and every recovery path resolves to nothing.
Reaching this over the API means initial provisioning.

## 2. What this change does

**Gap A is closed by reading the phase honestly.** For a kind that gates access,
`staged` now means *dispatched, outcome unrecorded* and reconciles to a restore, exactly
like an elapsed window. Nothing else moves: no new phase name, no new record write, no
extra flash cost on the confirm path, and the same code still resolves a record left by
an older build. `abort` survives for MQTT, which has no window and must never roll back
administration — a discarded broker config cannot lock anyone out, and the candidate
being live is not a hazard there.

This is only sound because of what Gap B's fix guarantees: **a gated record is never
persisted without a verified rollback behind it.** `stage()` writes, in order, the
rollback copy, the candidate, then the record, and the record write *is* the apply
intent. The helper is not reachable before it. So the restore always has a target, and
treating `staged` as "may have applied" costs a re-assertion of unchanged config in the
case where the crash happened before dispatch — never a change to something nobody chose.

**Gap B is closed by refusing.** `stage()` now gates on a rollback it has verified from
flash, not on one it hopes for:

| State of `known-<kind>` | Gated kind (network) | MQTT |
| --- | --- | --- |
| absent, and no live capture either | refused: `no-known-configuration` | proceeds, no rollback |
| absent, with a live capture this boot | staged against the capture (§2.1) | unchanged |
| present, does not parse as the manager's own schema | refused: `known-file-invalid` | proceeds (unchanged) |
| present, parses, fails `validate()` | refused: `known-file-invalid` | proceeds (unchanged) |
| present and usable | copied to rollback, digested, staged | same as before |

The copy is then read back from the state directory, re-validated and digested before
the record is written; if that fails the rollback slot is removed and the reason is
`rollback-unverified`. A refusal writes nothing at all — no candidate, no rollback, no
record, no helper operation.

Syntactic validity is not proof that the live device matches the file, and this does not
claim it is. The manager has a live observation channel (`/tmp/gh-effective-network`,
surfaced in the view as `effective`) but it carries interface, address, state, carrier,
hostname and link quality — not ssid, psk, netmask, gateway or dns — so it cannot confirm
a rollback target. Proving liveness needs the helper to report UCI back through a channel
the manager owns, which does not exist yet. The response is to refuse rather than trust:
**this build consumes no baseline file and ships no capture.** The earlier
`baseline-network` mechanism was removed for exactly that reason — with no approved
producer it was speculative code reading a file nothing could write safely, and its
capture was lossy enough to put a device somewhere its owner never chose.

### 2.1 The live capture: what `absent` stopped meaning (W4, R09)

The first row of that table used to be the whole story, and on a device-specific preseed it was
wrong. A provisioned device that has never been configured through this manager is nevertheless
sitting on somebody's Wi-Fi; `known-network` is absent because *the manager* never wrote it, not
because no configuration exists. Its first remote change therefore recorded `previous=none`, which
is not a rollback but a declaration that the change can only be abandoned — protected by the
timeout, as `docs/m3-config-recovery.md` §13 said, and by nothing else.

The missing fact is now obtained from the device instead of assumed. `gh_settings.sh
snapshot-network`, running as root, publishes `/tmp/gh-baseline-network`: a `ghm-netbase v=1` header
carrying `boot=` and `captured_ms=`, followed by a `ghm-net v=1` payload in `settings.Network`'s own
key vocabulary, at 0640 `root:ghmmanager`. `stage()` adopts that as the rollback target where there
is no known-good, and prefers it where the known-good contradicts it — the slot's job is to return
the device to where it actually was, and a stored record the device stopped matching is not where it
was. Four things have to hold before adoption:

- **provenance.** Written by uid 0 (nothing else on this device is in a position to read UCI and be
  believed), a regular file, one link, that mode, that group. A passphrase inside a file any local
  process could write is not a fact about the device; it is an offer.
- **Currency.** It names this boot identifier in its own body, and it is younger than
  `baseline_max_age_ms` (30 s). Either half alone is refutable; together they mean the manager is
  reading an observation and not a leftover.
- **Validity.** `parseBaselineCapture` then `validate()` — the same parser and the same rules an
  API candidate must pass, because the thing being promised is a configuration that can be restored.
- **Single use.** A change consumes it. `apply-network` and `restore-network` remove the file: the
  moment the network moves, what the capture described stopped being true, and a stale capture is
  the original finding, not a fixed one.

Nothing else changes shape. MQTT has no live observation channel, so a capture never reaches it
(`liveNetwork` answers null for that kind, and the MQTT path is byte-for-byte the old one).
`no-known-configuration` survives, for the case it was always honest about: a device nobody could
describe, because the helper is unreachable or UCI says something the record cannot hold. And an
adopted capture is not promoted to `known-network` — it is a rollback target and nothing more, and
it is deleted with the rest of an owner's material when ownership changes (R11).

## 3. What is proven

Unit (`zig build test`, **193/193**, 15 new: 13 in `config.zig`, 2 in `txn.zig`). A real temporary state directory and a stub
`Actor` that records which helper operation was requested:

- `stage: a gated change with no known-good is refused and writes nothing` — asserted
  against the engine's own file-name constants, not a directory scan.
- `stage: a known-good the shell could not apply is refused, not copied to rollback` —
  seven unusable files (not-ghm-net, wrong schema, unknown key, static with no address,
  unparsable address, bad hostname, SSID without PSK).
- `stage: a usable known-good becomes the rollback, byte for byte and by digest`.
- `crash after dispatch, same boot: the change is restored, not discarded` — stages,
  **never calls `finishApply`**, builds a new `Engine` over the same directory, reconciles:
  `.restore_network` is requested, the record becomes `restored`, and it explicitly
  asserts `phase=aborted` is *not* what got written.
- `crash after dispatch, across a reboot: … restored as a reboot` and `crash after
  dispatch: the outstanding apply cannot be confirmed` — nobody reported the apply, so
  there is nothing for the operator to vote on.
- `a failed restore is retried, not finalised` — one actor whose reply flips: the record
  stays open with `attempts=1`, a second tick restores with `attempts=2`, a third has
  nothing to do.
- `mqtt keeps its behaviour: no gate, no window, staged work aborts` — asserts
  `phase=aborted` and that no restore was requested, so the new rule cannot leak.
- plus apply-failure, elapsed-window, reboot-in-window, confirmed-supersedes-rollback.
- In `txn.zig`: `a staged network record is open, uncertain work and is never discarded`,
  `a staged mqtt record still aborts: it cannot lock anyone out`.

Black-box (`manager/tests/run.sh`, **571/571**, was 531/531 at `95d1127`):

- `gate:` — over real TLS, a fresh enrolled device's first apply is 400
  `no-known-configuration` with no candidate, rollback or record; a `known-network` that
  `restore-network` could not apply is 400 `known-file-invalid` and is not copied.
- `crash:` — applies against a verified rollback, `kill -9`s the process, rewinds the
  record to the bytes that window leaves (`phase=staged`, `deadline_ms=0`), restarts:
  `phase":"restored"`, `fallback":"known-good"`, candidate gone, known-good unchanged, and
  the log contains no `aborted-before-apply`. `mkrecord.py` writes that record, and its
  key list is compared against one the manager wrote itself so the fixture cannot drift.
- `provision:` — a never-configured device is refused, and a `previous=none` record left by
  an older build resolves on the next boot to `reverted-to-physical-setup` rather than
  being discarded, so `reverted-to-physical-setup` stays covered.

Causality was checked, not assumed, by reverting each half on its own. Reverting only the
`txn.reconcile` rule fails **5 unit tests** and **7 black-box checks**, and the black-box
text is the bug itself: `found '"phase":"aborted"'`. Reverting only the `stage()` gate fails
**13 black-box checks — 9 `gate:` and 4 `provision:` — and no `crash:` check at all**, which
is what shows the two halves are independent: the refusal makes the restore safe, and the
reconcile rule makes the crash visible.

Scripts (`manager/tests/test_scripts.sh`, **679/679**, unchanged): no shell script was
modified.

## 4. What is not proven, and what remains

1. ~~**No producer.**~~ Closed in W4: `gh_settings.sh snapshot-network` writes it, and
   `stage()` adopts it (§2.1). A first network change over the API on a preseeded device is no
   longer refused; a first change on a device that cannot be described still is, which was always
   the honest half. Not closed: the producer has only been executed under `sh -n` and the suite's
   `ash`-shaped stubs, never on the packaged image.
2. ~~**Transport and ownership.**~~ Closed in W4 the way the text asked for: one file, `0640`
   `root:ghmmanager`, group given by name to a path the manager owns. No recursive `chown`, no
   privileged redirection of the state directory, no directory the service can write into.
3. ~~**Bounded capture.**~~ Closed in W4 by refusing rather than dropping: an ambiguous `wlan`
   binding, an AP-mode or disabled section, encryption other than `psk2`/`none`, an SSID with no
   passphrase, more than one DNS server, a static interface without a netmask, and a protocol the
   record cannot name (`none`) are each a device that produces no file. `t_present`/`t_keys_are`
   assertions in `manager/tests/test_scripts.sh` pin the vocabulary on both sides.
4. ~~**Liveness.**~~ Partly closed, and the remainder is now the interesting part. A live capture
   makes currency an input to the gate. Validity is still not proof that the device is
   *currently* answering on that configuration — the capture is what UCI says, not what `udhcpc`
   got — and the manager still cannot read UCI by itself. A UCI read-back on the device, or a
   carrier check, is the version of this that would be worth automating next.
5. ~~**Freshness and secrets.**~~ Closed in W4: the capture is consumed by any change it makes
   false, is superseded by `known-network` when one exists, and is removed by `clearOwnerMaterial`
   and by factory reset, so a rotated PSK cannot outlive the ownership change that made it
   meaningless.
6. **MQTT keeps its own crash window.** Deliberate: non-gating, and its candidate being
   live unrecorded is not an access hazard. If a future change gives MQTT a reportable
   apply state, the same intent rule can extend to it.
7. **Corrupt `known-mqtt` is still copied to `rollback-mqtt`** without validation, because
   refusing it would be an unrequested behaviour change to a kind that cannot lock anyone
   out. Same shape as the network gate if it is ever wanted.
8. **API surface.** `no-known-configuration`, `known-file-invalid` and
   `rollback-unverified` map to 400 through the existing default in `settingsStatus`, so no
   new status code and no new field. They are new *reason strings* on an endpoint whose
   error body is already free-form, and `/api/txn` gained no field. Anything beyond that —
   surfacing the refusal in the web form as "provision this device from the console instead"
   — needs coordinating.

## 5. Files

- `manager/src/txn.zig` — `Phase.staged` documented per kind; `reconcile` resolves a gated
  `staged` record as an overdue window; `Reconcile.abort` narrowed to non-gating kinds;
  two new record-level tests.
- `manager/src/config.zig` — `rollbackUsable` / `fileIsRollback`; verified-rollback gate in
  `stage()`; the rollback re-read, re-validated and digested before the record exists;
  13 lifecycle tests with a real state directory and a recording actor.
- `manager/src/api.zig` — one comment, corrected to say what the code now guarantees.
- `manager/tests/mkrecord.py` — new: writes a `ghm-txn` record the manager can read back.
- `manager/tests/run.sh` — `gate:`, `crash:` and rewritten `provision:` groups; known-good
  fixtures seeded where a positive path is under test; test names that said "first change"
  renamed, because they were not.
- `docs/m3-config-recovery.md` — the `staged`-means-dispatched rule in the record spec.

## 6. W4: the producer, and what it had to be wrapped in

The items above were closed together, because a baseline that nobody is allowed to read, or a file
a browser can overwrite, is the same finding with a new name. What arrived:

Unit (`zig build test`, **262/262**, was 193/193 here):

- `parseBaselineCapture` — provenance, boot binding, age, unknown keys, and a payload that would
  not validate are each refused; a capture is never accepted as MQTT material.
- `stage()` with a live capture — adopted where no known-good exists, preferred where the stored
  record contradicts it, and still refused as `no-known-configuration` when neither is available.
- `adoptRollbackNetwork` — the adopted record is written, read back, re-validated and digested
  exactly like a copied known-good; an unusable one yields `rollback-unverified` and no slot.
- `enroll.zig` — the credential-replacement journal's codec, its step ordering, and `decide()`: a
  transaction interrupted before `activated` restores, one interrupted after it finishes forward,
  and one that cannot be told apart says so instead of guessing.

Black-box (`manager/tests/run.sh`, **736/736**, was 571/571 here):

- `usb:` — the import as the service account (`import-bundle` refuses uid 0 and refuses a state
  tree it does not own privately), the three intents, the repair's rules (no credential may ride
  along, the bundle must change something, the device must be named), v3 schema handling, and the
  journal across a handout that could not be delivered.
- `nolisten:` — the rollback's independence from the served API, which is what R16 needs: state
  left as `phase=staged`, the port occupied by a process that is not the manager, and the restore
  nevertheless dispatched before the bind failure. A blocked or broken page cannot be a
  prerequisite for undoing a change.

Scripts (`manager/tests/test_scripts.sh`, **991/991**, was 679/679 here): the producer side of
§2.1 (what is published, what is refused, what is consumed, what is left behind when the group
cannot be given) and the root half of R02 (`usb_recovery.sh`'s import ordering, its pre-check of
schema v3, and that a refusal has no side effects).

Still not proven here, and deliberately not claimed: the packaged `ash` execution of
`gh_settings.sh` and `usb_recovery.sh` under QEMU, the firewall half of R16, and any hardware gate
(`factory/README.md` keeps USB enrollment open pending that run).
