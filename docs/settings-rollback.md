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
| absent | refused: `no-known-configuration` | proceeds, no rollback |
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

1. **No producer.** Nothing writes a pre-manager baseline, so a first network change over
   the API is refused on this build. Initial provisioning stays on the physically gated
   path (USB recovery, WPS, console factory reset) — see `docs/device-management.md` §4,
   and it belongs on the mandatory-gates list until item 2 lands.
2. **Transport and ownership.** `gh_settings.sh` runs as root; the manager runs as
   `ghmmanager:ghmmanager` (uid 423) with the state directory `0750` and its files `0600`.
   A root-created `0600` file is unreadable by the manager and a `0644` file leaks the PSK
   to any local user. The answer is an approved helper→manager transport (`0640`
   group-owned by `ghmmanager`, or the helper writing through a channel the manager owns) —
   not a privileged redirection or a recursive `chown` inside a manager-writable directory.
3. **Bounded capture.** `ghm-net v=1` cannot round-trip everything `apply_network_uci`
   touches: a DNS list, a Wi-Fi section bound to `wlan` that is not in client mode (an
   owner's AP), encryption other than `psk2`, an explicit disabled state, the `network.wlan`
   side effect. A producer must refuse on those, not drop them.
4. **Liveness.** Validity is not currency (above). A gate that reads UCI back would let the
   manager both verify a rollback and detect configuration made outside it.
5. **Freshness and secrets.** A baseline, when one exists, must be superseded by
   `known-network` and deleted on factory reset, so a rotated PSK does not outlive an
   ownership reset.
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
