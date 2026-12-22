# M1: Immutable supervised recovery foundation

> This describes the shell handler `check_buttons.sh`. The v2 image does not ship it: the Zig
> watcher `goheishamon-buttons` replaced it. In releases after v2.2.7 the all-three gesture is
> supported there, through `gh_base_slot.sh switch-side` and not `fwupdate sw`
> ([A/B base update, section 3.6](cz-taw1b-ab-base-update.md#36-side-switch-with-the-buttons)).
> The hardware gate below ("side switching") is still open.

## What changed

### 1. Button handler (`OS/RootFS/usr/bin/check_buttons.sh`)

**Removed:**
- Manual `kill` + relaunch of the Go daemon (fragile, bypasses supervision)
- Shared root password restore via `/root/pass.sh` (insecure, public in repo)
- Immediate action on button combinations without debounce or gesture recognition

**Added:**
- Gesture state machine with debounce, duration tracking, and release-triggered actions
- Combinations take priority over single presses (all-three > WPS+Reset > WPS > Reset)
- No shorter destructive action fires during a longer hold
- Actions execute once per release cycle
- LED patterns indicate state (see below)
- Supervisor restart via `/etc/init.d/goheishamon restart` (respects procd supervision)
- Firmware side switching is gated off: the all-three gesture is recognised and refused
  until A/B switching has been validated on the board (`FIRMWARE_SIDE_SWITCH_VALIDATED=0`;
  see [m3-config-recovery.md](m3-config-recovery.md) §12). It replaced an unconditional
  `fwupdate sw` + reboot, whose only precondition was that `fwupdate` printed a line
  containing "active", "side" or "current"

### 2. USB recovery (`OS/RootFS/usr/bin/usb_recovery.sh`)

**New hardened script replacing `usb_mount.sh` for the button-triggered path:**
- Mounts read-only with `noexec,nodev,nosuid`, at a staging point of its own
  (`/mnt/gh-recovery`). `/mnt/usb` is left to the vendor scripts, which mount there with
  none of the checks in this file: reading, remounting or unmounting a filesystem this run
  did not create is not something a root script gets to do by arriving second
- File validation: names, types, regular file check, bounded sizes
- Symlink rejection
- Lock serialization via atomic `mkdir` (POSIX)
- Mount ownership: the run records whether it made the mount (or adopted a provably-identical
  leftover from a killed run) and consults `/proc/mounts` for the source and the flag list.
  A foreign or unhardened mount is refused and left exactly where it is; the cleanup unmounts
  only an owned mount; only an owned mount is ever remounted read-write, and only to hand a
  new recovery credential back to the stick it came from
- GPIO 11 power sequencing: the port is powered **before** the stick is looked for,
  because the supply is off until this script turns it on and an unpowered port is
  indistinguishable from an absent stick. The fixed `sleep 3` that used to hide inside
  `usb_power_on` is a bounded probe instead — `USB_PROBE_TRIES` looks, `USB_PROBE_DELAY`
  seconds apart — so an absent stick is a refusal rather than a hang
- Explicit unmount on all exit paths via trap
- An absent stick is one log line and a fast exit (code 2) after that bounded probe —
  critical for the polling loop from the Go daemon
- Exit codes: 0=a provisioning bundle was imported, 2=no device on the powered port,
  3=lock held, 4=mount failure (including a mount point this run does not own),
  5=validation failure, 6=a bundle was found and not imported (it belongs to another
  device, or the manager that would import it is not installed), 7=the stick was read and
  nothing was applied. Nothing in the file returns 0 for a stick that changed the device in
  no way. A run that cannot import is a failure, not a green LED: `apply_bundle` refuses
  without `$MANAGER_BIN`, and `process_settings` says `settings.txt NOT APPLIED` because this
  build imports nothing from USB
- `check_buttons.sh` turns those codes into what the operator sees: green blink only for an
  import that happened, yellow for a stick that was validated only, red for 2/4/5/6 — with the
  code in the log

### 3. Device identity (`OS/RootFS/usr/bin/device_identity.sh`)

**New first-boot script:**
- Generates a persistent 128-bit device ID from kernel-credited `/dev/random` bytes
  via the static `ghm_entropy_acquire` helper (bounded, nonblocking, partial-read
  accumulation; no `/dev/urandom` fallback and no shared build-time secret)
- No input-pool precheck: `entropy_avail` is a diagnostic, not a reservation. The
  helper acquires the actual 16 bytes within a 60 s budget and fails closed on timeout
- Fails closed if entropy insufficient — retried on next boot
- Stored in `/etc/gh/identity/device-id` with `0600` permissions
- Never regenerated on reboot or app update (marker file + existence check); a valid
  existing ID is preserved and the marker backfilled
- No RTC dependency (board has none)
- HTTPS key generation deferred to M2 (documented interface in script)

### 4. Boot integration (`OS/RootFS/etc/rc.local`)

- `device_identity.sh` runs before button handler (generates identity early)
- Button handler launches as background process (unchanged pattern)

### 5. Removed references

- `pass.sh` invocation removed from button handler entirely
- `pass.sh` file left in place for stock compatibility (no other references)
- `usb_mount.sh` kept for backward compatibility; button path uses `usb_recovery.sh`

## Gesture table

| Gesture | Hold | LED feedback | Action |
| --- | --- | --- | --- |
| Reset (short) | <5s, released | Yellow blink ×3 | `/etc/init.d/goheishamon restart` |
| WPS (long) | >=5s | Blue blink ×5 | Recovery AP placeholder (M3) — logs and exits |
| WPS + Reset | >=10s | Green blink ×3 on success, red on failure | USB recovery mode via `usb_recovery.sh` |
| All three | >=10s | Red blink ×5 | Refused: `fwupdate sw` + reboot is gated until validated (§12 of the M3 document) |

**Priority:** all-three > WPS+Reset > WPS > Reset-short. Combinations are recognized
before singles. No action fires until all buttons are released.

## LED patterns

| Pattern | Meaning |
| --- | --- |
| White (all) | Daemon running (normal status) |
| Off | Daemon not running / no gesture active |
| Yellow | Supervisor restart in progress |
| Blue | Recovery AP / waiting state |
| Green | USB recovery active |
| Red | Failure indication; also the refusal pattern for the gated side switch |
| Blink pattern | Confirmation of completed action (200ms on/off) |

GPIO mapping (CZ-TAW1B): gpio2=red, gpio13=green, gpio15=blue, gpio3=CNCNT link.

## Test evidence

### Shellcheck (`shellcheck -s sh`)

All three new/modified scripts pass clean:
- `OS/RootFS/usr/bin/check_buttons.sh` — clean
- `OS/RootFS/usr/bin/usb_recovery.sh` — clean (SC2329 suppressed: trap-invoked functions)
- `OS/RootFS/usr/bin/device_identity.sh` — clean

### Gesture state machine unit tests

`tests/gesture_state_machine_test.sh` — **12/12 pass** on host:
1. Reset short press → supervisor_restart ✓
2. Reset below debounce → none ✓
3. WPS 5s → recovery_ap ✓
4. WPS below threshold → none ✓
5. WPS+Reset 10s → usb_recovery ✓
6. All three 10s → side_switch ✓ (recognised; the action itself is gated)
7. All-three priority over WPS+Reset ✓
8. Check glitch (1 tick) ignored during WPS+Reset ✓
9. No buttons → none ✓
10. Reset long alone → none (only short press defined) ✓
11. Gesture fires exactly once per release ✓
12. WPS+Reset below threshold → none ✓

Tests use the same awk-extracted state machine logic as the shell script,
ensuring the shell and awk implementations remain in sync.

## Hardware-validation gates (M1 exit criteria)

These can ONLY be validated on real CZ-TAW1B hardware:

| Gate | What to test | How |
| --- | --- | --- |
| GPIO debounce timing | POLL_INTERVAL=1s sufficient? | Measure button bounce with oscilloscope/log |
| LED patterns | Correct GPIO→color mapping | Visual inspection on hardware |
| Reset short vs long | 5s threshold practical? | Multiple operators, various press styles |
| WPS+Reset 10s | Achievable with two hands | Ergonomic test on physical board |
| All-three 10s | Achievable, not accidental | Verify no false triggers |
| fwupdate side switching | Both slots boot; the switch and the way back work | Spare hardware only. Until this is done the handler keeps `FIRMWARE_SIDE_SWITCH_VALIDATED=0` and refuses the gesture |
| USB GPIO 11 power | Device enumerates within the bounded probe (`USB_PROBE_TRIES` × `USB_PROBE_DELAY`) | Hotplug test with multiple USB sticks |
| USB mount ro,noexec,nodev,nosuid | Accepted by kernel on FAT | Mount test on actual filesystem |
| Entropy availability | 128 bits by first rc.local | Boot-time measurement (no RTC, cold boot) |
| Identity persistence | Survives reboot + app update | Reboot ×10, update app, check file |
| Lock serialization | Concurrent access rejected | Simultaneous trigger test |
| procd restart | `/etc/init.d/goheishamon restart` works when daemon stopped | Kill daemon, trigger gesture, verify recovery |

## Rollback

All changes are in git history. To revert to the original scripts:

```sh
git log --oneline -- OS/RootFS/usr/bin/check_buttons.sh
git show <commit-before-m1>:OS/RootFS/usr/bin/check_buttons.sh > OS/RootFS/usr/bin/check_buttons.sh
```

The original `usb_mount.sh` and `usb_umount.sh` remain unchanged for backward
compatibility. The `pass.sh` file was never in this repo (it lives at
`/root/pass.sh` on the device); only the button handler reference was removed.

## Files modified/added

| File | Status | Purpose |
| --- | --- | --- |
| `OS/RootFS/usr/bin/check_buttons.sh` | Rewritten | Gesture state machine, supervisor restart |
| `OS/RootFS/usr/bin/usb_recovery.sh` | New | Hardened USB recovery mount+validate |
| `OS/RootFS/usr/bin/device_identity.sh` | New | First-boot identity generation |
| `OS/RootFS/etc/rc.local` | Modified | Launch device_identity.sh |
| `OS/RootFS/etc/gh/nextboot.sh.disabled` | Modified | Use usb_recovery.sh |
| `tests/gesture_state_machine_test.sh` | New | Host-side gesture tests |
| `docs/m1-recovery-foundation.md` | New | This document |

## What remains for later phases

- **M2:** HTTPS key generation and self-signed certificate (interface documented in device_identity.sh), embedded manager, trusted TLS enrollment
- **M3:** Actual recovery AP implementation (placeholder logs only), USB provisioning bundle schema validation and import, transactional network settings
- **M4:** Signed OTA updates
- **Hardware validation:** All gates listed above require the physical CZ-TAW1B
