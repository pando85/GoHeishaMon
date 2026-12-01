# M1: Immutable supervised recovery foundation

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
- Side switch validates `fwupdate` status before executing, refuses if unknown

### 2. USB recovery (`OS/RootFS/usr/bin/usb_recovery.sh`)

**New hardened script replacing `usb_mount.sh` for the button-triggered path:**
- Mounts read-only with `noexec,nodev,nosuid`
- File validation: names, types, regular file check, bounded sizes
- Symlink rejection
- Lock serialization via atomic `mkdir` (POSIX)
- GPIO 11 power sequencing preserved
- Explicit unmount on all exit paths via trap
- Fast exit (code 2) with no log spam when no USB device present — critical for
  the 5-minute polling loop from the Go daemon
- Exit codes: 0=success, 2=no device, 3=lock held, 4=mount failure, 5=validation failure

### 3. Device identity (`OS/RootFS/usr/bin/device_identity.sh`)

**New first-boot script:**
- Generates persistent 128-bit device ID from `/dev/urandom`
- Entropy gate: checks `/dev/urandom` readable, `entropy_avail >= 128`, test read succeeds
- Fails closed if entropy insufficient — retried on next boot
- Stored in `/etc/gh/identity/device-id` with `0600` permissions
- Never regenerated on reboot or app update (marker file + existence check)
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
| All three | >=10s | Red blink ×3 then reboot | Validate `fwupdate` status → `fwupdate sw` → sync → reboot |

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
| Red | Side switch / failure indication |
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
6. All three 10s → side_switch ✓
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
| fwupdate status output | Grep pattern matches actual output | Run `fwupdate` and capture output |
| USB GPIO 11 power | Device enumerates in 3s | Hotplug test with multiple USB sticks |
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
- **M4:** Signed OTA updates, fwupdate side-switch validation hardened with manifest checks
- **Hardware validation:** All gates listed above require the physical CZ-TAW1B
