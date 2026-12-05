# CZ-TAW1B: A/B base update from v2

A device that runs v2 writes a new base image into its **inactive** rootfs slot, carries its
own private state into that slot, selects it, and boots it under the trial gate. The previous
v2 slot stays intact and is the revert target. 1.2.0 is no longer the flashing side.

This document is the design: layout facts, the two flows, space, the threat model, and the
failure table. The operator runbook is [cz-taw1b-base-update.md](cz-taw1b-base-update.md);
it keeps the path through 1.2.0 as the bootstrap.

> **Bootstrap.** The writer (`/usr/bin/gh_base_slot.sh`) and the preseed verb
> (`goheishamon-manager base-preseed`) live in the base image. A device gets them only through
> **one more reflash on the 1.2.0 path** (runbook section 6). Every update after that can use
> the direct path.

## 1. Layout facts

These facts come from the bootloader environment, `/proc/mtd` and partition dumps of the
reference device. They are the same on both slots.

| Partition | Size | Notes |
| --- | --- | --- |
| `u-boot` | 256k, ro | never written |
| `u-boot-env` | 64k (`mtd1`) | `bootcmd`, `bootargs` |
| slot A | 6464k | `rootfs` when slot 1 boots, `rootfs1` when slot 2 boots |
| slot B | 6464k | `rootfs2` when slot 1 boots, `rootfs` when slot 2 boots |
| `apl`, `config` | 64k each | never written |
| `kernel1`, `kernel2` | 1472k each | never written |
| `art` | 64k (`mtd9`) | calibration, never written |

**The selector.** Slot 1 is `bootcmd=bootm 0x9fD10000` with the pair
`6464k(rootfs),6464k(rootfs2)` in `bootargs`. Slot 2 is `bootm 0x9fE80000` with
`6464k(rootfs1),6464k(rootfs)`. The kernel mounts the partition **named** `rootfs`, so
`bootcmd` and `bootargs` must change together. One `fw_setenv -s -` writes both.

**The kernels are identical.** `kernel1` and `kernel2` are byte-identical: sha256 `b15af965…`
over the 1,245,184-byte image, the same kernel every v2 release ships. Choosing a slot
therefore chooses only a rootfs. No code path in this design writes a kernel. A release that
changes the kernel cannot use this path.

**`/proc/mtd` numbering moves.** The kernel inserts `rootfs_data` (the overlay) right after
the partition named `rootfs`:

| Booted | mtd2 | mtd3 | mtd4 |
| --- | --- | --- | --- |
| slot 1 | `rootfs` | `rootfs_data` | `rootfs2` (target) |
| slot 2 | `rootfs1` (target) | `rootfs` | `rootfs_data` |

`art` is `mtd9` in both. The writer finds the target **by name** from the booted pair. It
never uses a fixed index.

**What a slot holds.** 6,619,136 bytes (101 × 64 KiB): the squashfs, 0xff to the next erase
block, a JFFS2 preseed, then 0xff to the end. The kernel starts `rootfs_data` at the erase
block after the squashfs `bytes_used`, so the squashfs file must end in the same erase block
as `bytes_used`. The writer checks that. The overlay gets 101 − ceil(squashfs / 64 KiB)
blocks. v2.1.2's squashfs is 5,529,600 bytes, which leaves 16 blocks (1 MiB). Two blocks
stay free for JFFS2 garbage collection.

## 2. Components

| Piece | Where | Runs as | Does |
| --- | --- | --- | --- |
| `goheishamon-manager base-preseed` | `manager/src/base_preseed.zig`, `jffs2.zig` | root only | Builds the slot tail (pad, JFFS2, pad) from the live files in a fixed table. Its output is byte-identical to `mkfs.jffs2 -b -m none -e 65536 -s 256`. |
| `gh_base_slot.sh write` | `factory/overlay/usr/bin/`, 0700 root | root | Verifies the input, builds the tail, writes the inactive slot, reads it all back. Does not touch the boot environment. |
| `gh_base_slot.sh select-other` | same | root | In the same boot as a verified write: re-hashes the slot, writes `bootcmd` and `bootargs` together, reads both back. Does not reboot. |
| `gh_base_slot.sh status` | same | root | Booted slot, target, trial state, whether the other slot is a recorded v2. |
| `gh_trial_gate.sh` | changed | root, boot | Reverts to the **other slot**, worked out from the booted slot (section 5). |
| `/etc/gh/base-slots` | overlay, root 0600, carried | | `slotN BLOCKS SHA256` for each slot known to hold a v2 base. |

## 3. Flows

### 3.1 Direct from v2 (SSH)

On a committed v2 device, with the release's `rootfs-squashfs.bin` verified on the host
(runbook section 3):

```sh
scp rootfs-squashfs.bin root@<device>:/tmp/base.sq
ssh root@<device> gh_base_slot.sh status
ssh root@<device> gh_base_slot.sh write --squashfs /tmp/base.sq <sha256> [--trial-window 600] [--replace-legacy-slot]
ssh root@<device> gh_base_slot.sh select-other
ssh root@<device> reboot
# within the trial window, after acceptance:
ssh root@<device> gh_trial_commit.sh
```

`write` does these steps in order. Any failure stops it with exit 1 and a `REFUSE:` line:

1. Takes a lock. The running slot's trial must be `committed`.
2. Resolves the slots: the booted pair from `/proc/cmdline`, the booted and target devices
   from `/proc/mtd` by name with the slot geometry (`00650000`, erase `00010000`). The target
   must not be the booted `rootfs` and must not be mounted.
3. Checks the file: a regular file of 1 MiB up to the partition minus 3 blocks, a squashfs
   superblock whose `bytes_used` ends in the file's last erase block, and the given SHA-256.
4. Checks the other slot. If `/etc/gh/base-slots` records it and the flash matches the record,
   it is a v2 base. Anything else (1.2.0, a foreign image, an interrupted write) needs
   `--replace-legacy-slot` (section 3.3).
5. Records the booted slot's own entry, so the new slot will know its fallback is a v2.
6. Runs `goheishamon-manager base-preseed` into `/tmp/gh-base-slot/tail.PID` (0700 directory).
   Checks that squashfs + tail is exactly 6,619,136 bytes and hashes it.
7. Removes the target's record entry, then `cat squashfs tail | mtd write - rootfsN`.
8. Reads back all 101 blocks. The hash must equal step 6, otherwise: "do NOT select it".
9. Records the target's entry and a `verified` marker in `/tmp` (this boot only), then prints
   `OK: slot N written and read back (sha256 …)`.

`select-other` refuses without a verified marker for this target. It re-hashes all 101 blocks
and refuses if anything changed. It checks that `/etc/fw_env.config` is the canonical one and
takes the trial gate's flash lock. It then writes `bootcmd` and `bootargs` with one
`fw_setenv -s -` and reads both back. If the readback differs, it writes the booted slot's
pair back and exits 1. If that readback also fails it prints `CRITICAL … do NOT reboot`.
On success it prints `OK: slot N selected`.

Exit codes for every command: 0 done, 1 refused or failed, 2 usage. The `OK:` lines and exit
codes are the interface for an orchestrator.

### 3.2 Host-staged image (`--image`)

`write --image FILE SHA256` writes a full 6,619,136-byte slot built on a host by
`scripts/build-slot1-image.sh`. The device carries nothing: whatever the host staged is what
boots. This keeps the option of a preseed that is reviewed on the host. The trade-off is that
the host then holds the device's private material (TLS key, enrolment, host key) or the
device loses it. The default is `--squashfs`, where secrets never leave the device.

### 3.3 Replacing 1.2.0 (the first direct update)

After the 1.2.0 cutover, slot 1 holds v2 and slot 2 still holds vendor 1.2.0, the old
fallback. The first direct update from slot 1 overwrites slot 2. `write` refuses this unless
the owner passes `--replace-legacy-slot`. What is lost:

- the vendor 1.2.0 firmware and its saved settings on that slot;
- 1.2.0 as the trial revert target: from now on the trial reverts to the previous v2 slot;
- the SSH path the runbook uses to flash from 1.2.0. A later return to 1.2.0 needs the
  [stock install](cz-taw1b-stock-install.md) procedure.

The same flag is needed for any other slot that is not a recorded v2: after an interrupted
write, or when the record was lost.

### 3.4 What is carried, and what is not

Carried, from the live overlay, by the root-run builder: UCI `network`, `wireless`,
`dropbear`, `system`; `goheishamon.toml` (0640 root:goheishamon); `authorized_keys`
(required); the SSH host key; `/etc/gh/base-slots`; the MQTT TLS material (0640
root:goheishamon); the device identity (`device-id`, `.generated`, the HTTPS key and
certificate, 0600 ghmmanager 423); the manager's owner state, authorised keys, known network
and MQTT records, baseline and recovery credential (0600 ghmmanager). Two files are generated:
`trial-state` = `trial` and `trial-window`. Directories keep their modes: identity and manager
are 0700 ghmmanager, `mqtt-tls` is 0750 root:goheishamon (422).

The effect: **same certificate, same enrolment, same SSH host key**. There is no browser
re-trust and no `ghm-enroll` after an update.

Not carried:

- app update records (`update-counter`, `update-status`, `known-app`, `app-previous`,
  `stage-*`, `update-txn`, `root-txn`). The new base boots its own collector from `/rom`. **The
  app anti-rollback counter restarts at the factory floor**, as after any reflash.
- `entropy-seed`: one seed must not start two boot histories.
- transaction scratch (`candidate-*`, `rollback-*`, `provision-*`, `upload-*`,
  `state-previous`, `keys-previous`, `sshkey-*`).
- `/etc/shadow` (the root password returns to the image default; SSH uses keys) and
  `trial-revert-env` (the gate uses the canonical other-slot env, section 5).

An unfinished enrolment (`enroll-journal` present) blocks the write.

## 4. Space and streaming

| Resource | Measured | Used by a write |
| --- | --- | --- |
| `/tmp` tmpfs | about 30 MB | squashfs about 5.3 MiB + tail about 1.0 MiB = about 6.3 MiB |
| MemAvailable | about 44 MB | the same 6.3 MiB (tmpfs is RAM) plus the manager's 16 × 16 KiB buffers |
| Overlay free | about 0.8 MiB | nothing: the tail never touches the running overlay |

Streaming straight from the network into `mtd write` would save the 5.3 MiB copy. It would
also mean writing the slot before the SHA-256 has been checked, so a truncated or wrong
download would only be found at readback. That is still safe, because the boot environment is
untouched until `select-other`, but it costs a wasted erase cycle. Both inputs fit in `/tmp`
with room to spare, so the design stages first and verifies before writing. The tail is not
staged twice: it streams through `cat squashfs tail | mtd write -`. The readback hashes the
partition through `dd | openssl dgst` without copying it.

## 5. Trial gate: revert to the other slot

Before, the gate reverted only to a captured 1.2.0 environment (`/etc/gh/trial-revert-env`).
Now (`resolve_revert_target`):

- The **booted slot** comes from the pair in `/proc/cmdline`.
- If a captured env exists and names the other slot, it is used (the 1.2.0 bootstrap).
- If it names the booted slot, it is ignored: reverting there would boot the trial again.
- With no captured env, the target is the **canonical env of the other slot**: the bootcmd
  and bootargs constants above.
- Before reverting to the canonical env, the gate checks that the other slot exists by name,
  has the slot geometry, and starts with a squashfs superblock. If not, it stays on the trial.
  An uncommitted trial beats booting an erased slot.
- An unknown booted slot or an invalid captured env: no revert target. That is the same fail
  direction as before.

Commit stays explicit: `gh_trial_commit.sh`. A manual rollback to the previous v2 after a
commit is `cutover-boot-select.sh slot1|slot2` followed by a reboot.

## 6. Threat model

**Assets:** the bootloader, the kernels, the running slot (must never be written); the
private state (TLS key, enrolment, host key, owner keys); the ability to revert.

| Threat | Mitigation |
| --- | --- |
| A bug writes the running slot | The target is the partition named `rootfs2` or `rootfs1` for the booted pair, never `rootfs`. The script compares devices, refuses a mounted target, and checks the geometry. The factory check's `mtd` stub fails any write to `rootfs`. |
| A bug writes a kernel or U-Boot | No code path names those partitions. `mtd write` gets a name, and the name is one of two constants. |
| A truncated or wrong image boots | SHA-256 before the write; full readback after; `select-other` re-hashes before selecting; the trial gate reverts. |
| An interrupted write | The env is untouched, so the device keeps booting the old slot. The record entry was removed first, so the next write needs `--replace-legacy-slot`, and `status` says why. |
| Power cut during `select-other` | One `fw_setenv -s -` rewrites the single env sector once, with its CRC. A cut during that write is the same exposure as `cutover-boot-select.sh` today (UART contingency), with one write instead of two. |
| **A compromised manager process (uid 423)** | It cannot run `gh_base_slot.sh` (0700 root), `mtd` or `fw_setenv` (root). `base-preseed` refuses unless euid is 0. Through the files it owns (`/etc/gh/identity`, `/etc/gh/manager`), it can make the root builder copy what it plants. The builder opens every path one component at a time with `O_NOFOLLOW`, requires a regular file with one link and the owner from the table, and bounds the size at 16 KiB. So a symlink or hard link to a root file is refused, and anything planted lands in the new slot under the manager's own name, owner and 0600 mode, which it could already write. The manager cannot select a slot or make one boot. |
| Secrets leave the device | Default mode: the tail is built on the device into a 0700 directory under `/tmp`, written to flash, then deleted. `--image` is the opt-in exception (section 3.2). |
| Stale or revoked credentials resurrected | The carried state is the live state at write time, not a host capture. |
| Replay of an older base | The SSH path trusts the owner, as the 1.2.0 path does. The console path (PR-B, [m4](m4-ota.md)) adds a signed manifest and a strictly increasing base counter. |

## 7. Failure and recovery

| Situation | State | Action |
| --- | --- | --- |
| `write` refuses before step 7 | Nothing written | Fix the cause (commit the trial, the hash, the flag) and re-run. |
| `base-preseed` refuses | Nothing written | The line names the file: a symlink, wrong owner, an oversize file, an unfinished enrolment. Fix it and re-run. |
| `mtd write` fails, or readback mismatch | Target unusable, env untouched, no record | Re-run `write ... --replace-legacy-slot`. Do not run `select-other` (it refuses anyway). |
| `select-other` readback mismatch, restore OK | env names the booted slot | Re-run `select-other`. |
| `CRITICAL` from `select-other` | env matches neither slot | Do not reboot. `cutover-boot-select.sh slot<booted>`, check the readback. |
| New slot does not come up or acceptance fails | Trial, uncommitted | Wait: the gate reverts to the previous v2 slot at the window's end. |
| New slot is up but the other slot is not bootable | Gate stays on the trial and logs why | Commit if acceptable; otherwise UART. |
| Kernel or flash fault (no userspace) | | UART contingency, select the previous slot by hand. |

## 8. Tests

- `manager/src/jffs2.zig`, `base_preseed.zig`: unit tests (in `zig build test`).
- Byte identity against `mkfs.jffs2` with a device table, including across erase blocks.
- `factory/checks/095-trial-gate.sh` test 13 (slot-derived revert target), with mutations in
  `factory/checks-negative/trial-gate-mutations.sh`.
- `factory/checks/103-base-slot.sh`: the writer under the image's own BusyBox ash, applets,
  openssl and manager (qemu-mips), with fake partitions. It covers every refusal, the write
  from slot 1 and slot 2, byte identity of the written preseed, the record, `select-other`
  including a lying readback, `--image`, and a corrupted write.
- `factory/checks-negative/base-slot-mutations.sh`: 15 mutations of the writer (root guard,
  commit check, SHA-256, squashfs end, legacy flag, mounted target, a write to `rootfs`, trial
  window, readback, record, stale marker, re-hash, `fw_env.config`, readback trust, restore).
  Check 103 must catch each one.

## 9. Not done yet

- `scripts/cutover-run.sh --mode direct` is reserved and still refuses. **TODO:** wire it to
  `gh_base_slot.sh` with the gates: preflight (`status`, committed), push the squashfs and
  compare its sha256, `write` (expect `OK: slot N written`), `select-other` (expect
  `OK: slot N selected`), reboot, the existing acceptance checks, commit. G7 (enrol) and the
  browser re-trust go away.
- Console OTA of a signed base image ([m4-ota.md](m4-ota.md) section 7.4). Not implemented.
  What it needs, from what this path already provides:
  - **Manifest:** `component=base` with its own asset name (the release's
    `rootfs-squashfs.bin`), its own size bounds (1 MiB to partition − 3 blocks; today's
    `max_artifact_bytes` is 4 MiB, too small), and its own counter. The counter must be
    strictly increasing and **carried** in the preseed table, otherwise a base update
    would reset its own anti-rollback floor.
  - **Release workflow:** publish the squashfs as the base asset with a signed
    `manifest-base-<channel>.json`, and check it the way the app manifest is checked.
  - **Manager:** an owner-session upload that streams into a 0700 staging file in `/tmp`
    with a running SHA-256 (6.3 MiB fits; section 4), verifies signature, model, component
    and counter before handing it over, and records nothing durable until the write is
    verified.
  - **Root helper:** one new verb with a fixed argv: `gh_base_slot.sh write --squashfs
    <fixed staging path> <sha256 from the verified manifest>`. Selecting stays a second,
    owner-confirmed verb (`select-other`), and the reboot is a third.
  - **UI:** the web assets are at 74,997 of 75,000 bytes. A base row in Updates does not
    fit without first moving bytes out elsewhere.
