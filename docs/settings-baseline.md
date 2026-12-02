# Settings Baseline: Fail-Closed Change and Remaining Paths

- **Status**: Fail-closed refusal only. No safe baseline capture this round.
- **Date**: 2026-12-02
- **Scope**: `manager/src/config.zig`
- **Not in scope**: `helper.zig`, `runtime.zig`, `app.zig`, `gh_settings.sh`, factory, USB, `gh_update.sh`

## Gap

`config.zig:stage()` snapshotted only manager-known files. On the first-ever
network change, no `known-network` exists, no rollback file is written, and
`had_previous` is false. A forced apply failure skips restore entirely; a
reboot or timeout during the window reaches `restore-network` against a
missing `rollback-network`, and `gh_settings.sh` reports `rollback-missing`.
Either way the device keeps a configuration nobody confirmed, and the only
way out is the physically gated flow.

## What this change does

Only the manager-side half: **refuse a first network change when there is no
verified rollback baseline**. It does not add a capture mechanism.

- New constant `baseline_network_file_name = "baseline-network"` (a file the
  manager can read; production is left to a later, safe transport).
- New method `Engine.baselineUsable()`: reads the file and runs it through
  `settings.parseNetwork` and `Network.validate`. Presence alone is not
  trust; a corrupt or semantically invalid baseline (open SSID, static
  without address, unknown schema) is rejected exactly like a bad candidate.
- `stage()` network branch, three cases:
  1. `known-network` present → copy to `rollback-network` (existing).
  2. No `known-network` but a usable baseline → copy baseline to
     `rollback-network` and mark the record `previous_known_good`.
  3. Neither → refuse with reason `no-rollback-baseline`. No candidate, no
     rollback, no transaction record. Zero writes.

MQTT staging is unchanged: it never gates access, so it never needed a
baseline. `finishApply`, `reconcile`, `revert`, `promote` and the record
format are unchanged; the recovery paths already honour `had_previous` and
`previous_known_good`, so once a trusted baseline is in the slot, the
existing reboot/timeout restore fires against it.

## What is proven

The tests drive the transaction engine with a stub actor and a temporary
state directory. The baseline bytes come from a fixture, not from a shell
capture, because no safe capture exists yet — the point of these tests is
the manager's contract with whatever eventually produces that file.

- **Zero writes on refusal**: no `candidate-network`, no
  `rollback-network`, no `txn-network`; `action` is null.
- **Baseline is the rollback source**: `rollback-network` is byte-for-byte
  the fixture, not a marker; the record's `previous` digest matches the
  baseline file's SHA-256; `previous_known_good` is set.
- **Known-good wins over baseline**: once the operator confirms a change,
  the later rollback comes from `known-network`, not from a stale baseline.
- **Forced apply failure calls `.restore_network`** through the actor, and
  the file it reads is still the baseline content.
- **Timeout in the window** drives `reconcile → .restore`, and the actor
  sees `.restore_network`; `did_restore` is true against the stub.
- **Reboot before confirm** drives `reconcile → .restore` with a new boot
  id; the record's outcome becomes `reboot` and the actor again sees
  `.restore_network`.
- **Corrupt baseline refused**: not usable, zero writes.
- **Open-SSID baseline refused** (parse + validate).
- **Static-without-address baseline refused** (parse + validate).

`zig build test`: 188/188 pass (9 new baseline tests).
`manager/tests/test_scripts.sh`: 679/679 pass — unchanged.
`git diff --check`: clean.

## What is NOT proven (remaining paths)

The manager side is fail-closed but a first network change is **still
blocked** on this build, because nothing writes `baseline-network`. The
following must land before the change can be called a first-change rollback
or a provisioning path.

1. **Producer.** Nothing on the device writes `baseline-network`. A follow-
   up needs to capture the stock UCI state — either a `snapshot-baseline`
   subcommand in `gh_settings.sh`, or an equivalent privileged path — with
   the same allowlist discipline already in place for candidates and
   reports.

2. **Transport / ownership.** `gh_settings.sh` runs as root; the manager
   runs as `ghmmanager:ghmmanager` (uid 423) in `/etc/gh/manager` mode
   `0750`. A root-created file with mode `0600` is unreadable by the
   manager; mode `0644` leaks the PSK to any local user. Neither is
   acceptable. The safe answer is an approved helper-to-manager transport
   (for example, a `0640` file group-owned by `ghmmanager`, or the helper
   writing through a channel the manager owns). A privileged redirection
   or recursive `chown` inside a manager-writable directory is not the
   answer.

3. **Bounded scope of the capture.** `ghm-net v=1` cannot round-trip every
   field `apply_network_uci` touches: a DNS list, a Wi-Fi section bound to
   `wlan` but not in `sta` mode (an owner's AP), a non-`psk2` encryption,
   or an explicit `disabled=1` state. The producer must refuse to capture
   when any of these is present, not silently drop them — otherwise
   `restore-network` puts the device somewhere the operator never chose.

4. **Freshness.** A baseline is only trustworthy while the live
   configuration still matches what it says. Once the operator confirms a
   change, `known-network` supersedes it (case 1 above); the baseline file
   becomes a stale record of pre-manager state. The producer (or a later
   policy) must delete the baseline on factory reset and stop treating it
   as a fallback once a `known-network` exists — otherwise a secret the
   operator rotated away continues to live in the state directory after an
   ownership reset.

5. **Wiring.** The new constant is currently in `config.zig`; the follow-
   up should move it to `app.zig` with the other `*_file_name` constants,
   register `snapshot-baseline` in `helper.Op`, add it to
   `helper.plan()`, list the file in `runtime.zig`'s state-directory
   tables (currently lines ~870 and ~947), and teach `api.zig` to surface
   `no-rollback-baseline` as a user-visible reason rather than a
   `settings-error` catch-all.

## Provisioning status

The task list is unchanged from what `docs/device-management.md §4` already
said: initial provisioning with no known-good state reverts to physically
gated setup. This change makes that reversion explicit — a refusal, not a
half-staged apply — and gives it a distinct reason string. **Initial
provisioning via the Web API is still a remaining blocker until item 1 and
item 2 land.** The physically gated flow (USB recovery, WPS, console
factory reset) is unaffected.

## Files touched

- `manager/src/config.zig` (+414 / -3): constant, `baselineUsable`,
  three-branch `stage()`, nine lifecycle tests with a stub actor and
  temporary state directory.
- `docs/settings-baseline.md` (this file).

No changes to `gh_settings.sh`, `helper.zig`, `runtime.zig`, `app.zig`,
`main.zig`, `update.zig`, `factory/`, USB scripts, or `gh_update.sh`.
