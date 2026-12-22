# CZ-TAW1B firmware boot-trial gate

**Status:** the immutable recovery target supersedes the rc4 overlay-backed design. Offline tests do not establish recovery on the production board.

## Overview

The trial gate is a firmware boot-path component that makes a production-only
cutover survivable without serial access. It runs independently of the manager,
collector, and all other services, started as S01 in rc.d order (before S22
collector, S23 manager, S24 buttons).

On every v2 boot, the gate reads a trial marker from the overlay. If the marker
is absent, unreadable, or not "committed", the gate is **armed**. The one
exception is a USB install that was in use before this release: see
[the trial of a factory install](#the-trial-of-a-factory-install). While armed,
a bounded timer runs; on expiry the gate writes the revert target's
`bootcmd`/`bootargs` with `fw_setenv` and reboots into the **other slot**.

The revert target (`resolve_revert_target`):

- The booted slot comes from the rootfs pair on `/proc/cmdline`
  (`6464k(rootfs),6464k(rootfs2)` is slot 1, `6464k(rootfs1),6464k(rootfs)` is slot 2).
- A captured env (`/etc/gh/trial-revert-env`, the 1.2.0 cutover) that names the
  other slot is used as captured.
- A captured env that names the booted slot is ignored: it would boot the trial again.
- Without a captured env (an [A/B base update](cz-taw1b-ab-base-update.md) from
  v2), the target is the canonical env of the other slot, but only if that
  partition exists by name, has the slot geometry and starts with a squashfs
  superblock.

## Fail-safe direction

The fail-safe direction is **revert to the other slot**: 1.2.0 after the cutover,
the previous v2 slot after an A/B update. Every ambiguity, missing file, invalid
env, or power loss mid-trial leaves the gate armed on the next boot. The gate
never writes invalid env to u-boot: if a present revert env fails validation, if
the booted slot is unknown, or if the other slot does not look bootable, the gate
logs loudly and keeps polling without writing anything.

## The trial of a factory install

Releases after v2.2.7. **Not tested on hardware yet.** It exists because of issue #99: a device
installed over USB, that nobody could sign in to, stayed on v2 for ever.

A USB install has no `trial-state` and no captured env. On its first boot the gate writes
`factory` to `/etc/gh/trial-state` and arms a trial of 3600 s. Other trials keep their own windows.

**What keeps v2.** The first successful sign-in to the console. The manager asks root for
`base-commit-factory`, and root runs `gh_trial_commit.sh` only if `trial-state` is exactly
`factory`. A sign-in never commits the trial of a base update. If the commit fails, the manager
tries again every 15 s and the console shows an alert. `gh_trial_commit.sh` over SSH also works.

**What does not keep it.** Enrolment (USB bundle, `ghm-enroll`, or a password set on the login page
and [confirmed with WPS](cz-taw1b-management-access.md#setting-or-replacing-the-web-password-with-the-wps-button)), an SSH login, a failed sign-in,
or just opening the page. A device that is enrolled but where nobody signed in goes back too: the
password may be mistyped or the network wrong, and that is the lockout this trial is for. An owner
who only uses SSH keys has no console password, so they must run `gh_trial_commit.sh`.

**At the end of the hour** the gate runs `gh_base_slot.sh check-other`. These are the checks of
the three-button switch: the rootfs, the kernel with its CRCs, and the interrupted-write marker.
If they pass, it goes back like any other trial. If not, it stays on v2 and logs `CRITICAL:
staying here without an owner` with the reason. It tries again after the next restart.

**Which devices never get it.** Any device that was used before. The gate looks for an entry in
`/etc/gh` that the image does not ship (the manager creates `identity` on its first boot, and an
owner factory reset keeps it), or an SSH host key or root key in `/etc/dropbear`. So a USB install of
an older release is not touched, enrolled or not. A private image with a root key in it is not
touched either. If `factory` cannot be written and read back, no trial starts, because the next
boot could not tell the device from one with an owner.

| Event | Result |
|---|---|
| Restart or power cut during the hour | `factory` is still there. The hour starts again. The time comes from `/proc/uptime` and counted polls, so a clock change does nothing. |
| Power cut before the first boot has finished | Until the end of the boot, the overlay is in RAM. The next boot is a first boot again. |
| Power cut while the boot copies the overlay to flash | If `/etc/gh/identity` was saved and `trial-state` was not, the device looks used and stays on v2 without a trial. |
| Owner factory reset | Keeps `trial-state`: a kept device stays kept, and a trial goes on. |
| The overlay is lost on a device with an owner | It cannot be told from a first boot. The owner has an hour to enrol and sign in. If not, the device goes to its other side: Panasonic, or the previous v2. |
| Both sides are v2 without an owner | They would send the device back and forth. `/etc/gh/trial-returns` counts, and a side stops after 3 returns. |
| Back on Panasonic | The buttons there do not lead back to v2. Install v2 again over USB. The new install has a new overlay and a new hour. |

The countdown on the sign-in page, also shown while a password is being set, comes from the gate's status file, whose first word is `factory`.
Anyone who can open the page can see the time left.

## Commit via SSH

After verifying that v2 is working correctly (Wi-Fi, MQTT, collector, manager),
the owner commits over SSH:

```sh
ssh root@<device> gh_trial_commit.sh
```

This atomically writes "committed" to `/etc/gh/trial-state` (temp file + mv +
sync). On the next boot, the gate reads "committed" and exits 0 immediately.

The commit marker is designed to persist across reboots and is preserved by an
owner factory reset. If the writable overlay is lost, the marker is lost with it:
the gate re-arms (on a generic image, as the first boot of a factory install), and the immutable recovery target remains available if `/rom`
is mounted. This is the intended fail-safe direction, not hardware evidence.

## Revert rehearsal procedure

After writing v2 to the inactive side (without changing boot selection), flip
boot with the gate armed and do nothing:

1. `fw_setenv bootcmd 'bootm 0x9fE80000'` (or the inactive side's kernel).
2. `reboot`.
3. Observe over SSH: the device boots v2, the gate starts armed, and after the
   window (default 1800s = 30 min) the gate writes the captured 1.2.0 env and
   reboots back to 1.2.0.
4. Repeat until reliable.

This is a non-destructive, real-hardware proof of the recovery path before any
provisioning is attempted.

## What the gate does NOT cover

**Honest limit:** the gate runs only if userspace starts. A catastrophic
procd/rc.d failure, kernel panic, or flash corruption that prevents userspace
from starting still strands the device. The only exit in that case is the
emergency contingency (open the case, connect serial).

Kernel identity and SHA-256 readback reduce write and boot risk; they do not prove that the image boots. Specifically, if the overlay fails, verify that the board still reaches S01 with the immutable SquashFS available at `/rom`. Also verify the actual boot-environment update and readback behavior on the board. The software tests cannot prove either condition.

## Files

| Path | Purpose |
|---|---|
| `factory/overlay/usr/bin/gh_trial_gate.sh` | The gate script (ash, BusyBox 1.19.4 safe). |
| `factory/overlay/usr/bin/gh_trial_commit.sh` | Atomic commit script. |
| `factory/overlay/etc/init.d/ghm-trial-gate` | procd init script (START=1). |
| `OS/RootFS/usr/bin/gh_factory_reset.sh` | Carries the three trial files across an owner reset. |
| `scripts/build-preseed-overlay.sh` | Host tool to build the uncompressed big-endian JFFS2 preseed overlay (requires Python 3 for the node check). The target kernel has JFFS2 LZMA/RTIME support but no JFFS2 zlib; the host `mkfs.jffs2` default is incompatible. |
| `scripts/extract-trial-revert-env.sh` | Derive `trial-revert-env` from the Phase A `fw_printenv` capture. |
| `scripts/preseed-device-table.example` | Device table for mkfs.jffs2 ownership/mode. |
| `scripts/test-preseed-overlay.sh` | Synthetic tests for the preseed builder. |
| `factory/checks/095-trial-gate.sh` | Factory qualification check. |
| `factory/checks-negative/trial-gate-mutations.sh` | Negative mutation tests. |

## Preseed builder

The preseed overlay builder creates a device-specific jffs2 image for writing
to the inactive side's rootfs tail. It carries the settings needed for first
boot: Wi-Fi/network uci, collector TOML, MQTT TLS material, SSH keys, and the
trial-gate state files.

### Usage

```sh
# 1. Derive the revert env from the Phase A capture (tier0_inventory.sh's
#    fw_printenv.txt). Refuses anything the gate itself would refuse.
scripts/extract-trial-revert-env.sh /path/to/dump/fw_printenv.txt \
  /path/to/staging/etc/gh/trial-revert-env

# 2. Build the device-specific SquashFS with the same captured bytes.
FACTORY_TRIAL_REVERT_ENV_FILE=/path/to/staging/etc/gh/trial-revert-env \
  FACTORY_OUT=/path/to/private/factory-out factory/build.sh

# 3. Build the overlay (staging also holds trial-state = "trial", the UCI
#    configs, collector TOML, TLS material and owner keys).
scripts/build-preseed-overlay.sh \
  --staging /path/to/staging \
  --rootfs /path/to/rootfs-squashfs.bin \
  --out /path/to/overlay.jffs2 \
  [--device-table scripts/preseed-device-table.example] \
  [--window 1800]

# Check one revert-env capture without building anything (it reads
# <staging>/etc/gh/trial-revert-env):
scripts/build-preseed-overlay.sh --staging /path/to/staging --validate-env
```

### Privacy rules

The preseed image and its inputs are **device-bound secrets**:

- Encrypted off-device storage.
- Never committed to git.
- Never published or included in release artifacts.
- Never logged (the builder refuses to include etc/shadow, password hashes,
  etc/gh/manager, etc/gh/root-txn, or OSCommand references).

### Allowlisted staging content

| Path | Purpose |
|---|---|
| `etc/config/network` | UCI network config. |
| `etc/config/wireless` | UCI wireless config. |
| `etc/config/dropbear` | UCI dropbear config. |
| `etc/config/goheishamon.toml` | Collector config (root:422, 0640). |
| `etc/dropbear/authorized_keys` | Owner SSH keys (root:root, 0600). |
| `etc/gh/trial-state` | Must be "trial" (first boot is a trial). |
| `etc/gh/trial-revert-env` | Captured 1.2.0 bootcmd/bootargs. |
| `etc/gh/trial-window` | Trial window in seconds (default 1800). |
| `etc/gh/mqtt-tls/{a,b}/{ca,client,client.key}.pem` | MQTT TLS material. |

## Environment validation rules

The runtime revert environment is read from `/rom/etc/gh/trial-revert-env`, never from the writable overlay. The staging copy is used to check the immutable image matches the Phase A capture. Before any `fw_setenv` write the gate validates:

1. **bootcmd** must be exactly `bootm 0x9fD10000` (kernel1) or
   `bootm 0x9fE80000` (kernel2). No other values are accepted.

2. **bootargs** must:
   - Start with `board=CUS531 console=ttyS0,115200 mtdparts=spi0.0:`.
   - Contain `rootfstype=squashfs,jffs2`.
   - Contain the full partition size sequence:
     `256k...64k...6464k...6464k...64k...64k...1472k...1472k...64k`.

Invalid or missing env causes the gate to log `CRITICAL` and keep polling
without writing. A gate that cannot revert must not brick the boot by writing
garbage.

## Timing

| Constant | Value | Meaning |
|---|---|---|
| `DEFAULT_WINDOW` | 1800s | Used when `trial-window` is missing, non-numeric, or out of range. |
| `FACTORY_WINDOW` | 3600s | The first boot of a USB install. `trial-window` does not change it. |
| `MAX_RETURNS` | 3 | How often one side ends a factory trial by going back. |
| `MIN_WINDOW` / `MAX_WINDOW` | 60 / 86400 | Accepted range for `trial-window`. |
| `POLL_INTERVAL` | 5s | Re-reads `trial-state` (and re-validates a bad env) every poll. |
| `RETRY_INTERVAL` | 30s | Wait between `fw_setenv` retry rounds after the deadline. |
| `RETRY_LIMIT` | 0 = forever | The device never stops trying to move back to 1.2.0. |

`MAX_POLLS = window / poll_interval`, floored at 1, so a window shorter than the
poll interval still reaches its deadline once instead of reverting on arrival.

## Test-only overrides

Three environment hooks exist so the factory check can execute the gate without
waiting thirty minutes and without a writable `fw_env`. They default to the
production values and are not used on a device, where the gate starts from
`rc.common` with an empty environment:

| Variable | Effect |
|---|---|
| `GH_TRIAL_STATE_DIR` | Directory holding the three trial files (`/etc/gh`). |
| `GH_TRIAL_POLL_INTERVAL` | Poll period in seconds (5). |
| `GH_TRIAL_RETRY_LIMIT` | Bound on `fw_setenv` retry rounds (0 = unbounded). |

## How the reset and the commit hold their guarantees

`gh_factory_reset.sh` is an owner reset, not a firmware revert, so it carries
`trial-state`, `trial-window` and `trial-revert-env` across the wipe of
`/etc/gh/mqtt-tls`: `trial_files_preserve` copies them to `/tmp` (a
directory it walks by name, so nothing of the previous owner's TLS material can
ride along), and `trial_files_restore` writes back only what the wipe destroyed,
at mode 0600. Today those three files are siblings of the wiped directory rather
than children of it; the copy-and-restore is what keeps a reset safe if a future
edit widens the wipe.

`gh_trial_commit.sh` writes `committed` with `umask 077`, an explicit
`chmod 600` on the temp name, then `sync`, `mv -f`, `sync` — the mode is set
before the path the gate reads ever exists.

## Verification

The gate is checked by execution, not by reading its source.

```sh
# 1. Builder tests (host only, no device needed).
scripts/test-preseed-overlay.sh

# 2. The gate, run under the image's own BusyBox ash with stubbed
#    fw_setenv/fw_printenv/reboot/logger/sleep/id.
QSCRATCH=<extracted-image-parent> factory/checks/095-trial-gate.sh

# 3. The mutations that prove 2 is worth anything.
FACTORY_NEG_ROOT=<extracted-image-parent>/rootfs \
    factory/checks-negative/trial-gate-mutations.sh
```

Check 095 asserts: the scripts ship executable; the rc.d link is S01 and precedes
S22/S23/S24; a non-root uid is refused and nothing else happens; `committed`
disarms without touching the environment; anything other than exactly `committed`
arms; at the deadline the gate writes exactly the validated `bootcmd` and
`bootargs` in order and then reboots; a commit that lands mid-window stops it;
each validation rule independently prevents a write; a `fw_setenv` that fails or
a readback that disagrees does not end in a reboot; the commit is root-only,
atomic, 0600, and disarms the next run; and the factory reset carries the three
files across the wipe. Test 14 covers the factory trial: who gets it, its hour, a restart, a
commit, a dead other side and the limit on returns. Check 103 covers `check-other`, and check 104
covers `base-commit-factory` with the image's own manager.

The mutation suite breaks one property at a time (root guard, each validation
rule, the poll loop, the readback check, the reboot, the commit mode, the reset's
preserve and restore calls, the rc.d ordering) and requires check 095 to fail
naming that property.

## mkfs.jffs2 notes for the preseed builder

- The `-D` device table field order is `name type mode uid gid major minor start
  count`. Getting uid and gid backwards is silent: the image builds and mounts,
  and the collector cannot read its own TOML. `scripts/test-preseed-overlay.sh`
  reads the ownership back out of the raw inode nodes (+20 mode, +24 gid, +28
  isize in the big-endian layout this host's mtd-utils produces) rather than
  trusting the table.
- Host `mkfs.jffs2` here writes **big-endian** nodes (magic `19 85`), which is
  what the MIPS target expects natively. Verify with
  `jffs2dump -c -b <image>` before flashing.
- Every path in the table must exist in the staging tree or `mkfs.jffs2` errors
  out, which is why the builder generates the table from the staging contents
  and only the ownership rules are hand-maintained.
- Overlay capacity is `6464k − round_up(rootfs_size, erase_size)`; the builder
  refuses an overlay that does not fit rather than producing an image that
  overflows the partition.

## Not wired yet

`factory/build.sh` stages the two scripts, the init script, and the S01 link, and
`qualify.sh` picks up `factory/checks/095-trial-gate.sh` by glob. The host-side
capture path is committed (`tier0_inventory.sh` → `extract-trial-revert-env.sh` →
`build-preseed-overlay.sh --validate-env`). What is left to the operator is
running that capture against the live 1.2.0 device, and the hardware rehearsal
above.

## P0: independent immutable recovery target

The migration-specific factory build must set `FACTORY_TRIAL_REVERT_ENV_FILE` to the exact validated Phase A capture. The gate reads `/rom/etc/gh/trial-revert-env`; it does not fall back to `/etc/gh/trial-revert-env`. The preseed builder refuses a generic SquashFS or a mismatched capture. The mutable commit marker remains separate. A missing overlay therefore leaves an armed gate with a usable rollback target, provided the kernel mounts the immutable root and starts the gate. This does not establish real bootloader/environment write durability; verify the exact image and live revert rehearsal before approval. Generic factory artifacts are offline-only.
