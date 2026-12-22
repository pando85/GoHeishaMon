# CZ-TAW1B: A/B base update from v2

A device that runs v2 writes a new base image into its **inactive** rootfs slot, carries its
own private state into that slot, selects it, and boots it under the trial gate. The previous
v2 slot stays intact and is the revert target. 1.2.0 is no longer the flashing side.

This document is the design: layout facts, the flows (SSH and console), space, the threat
model, and the failure table. The operator runbook is
[cz-taw1b-base-update.md](cz-taw1b-base-update.md); it keeps the path through 1.2.0 as the
bootstrap.

> **Bootstrap.** The writer (`/usr/bin/gh_base_slot.sh`) and the preseed verb
> (`goheishamon-manager base-preseed`) live in the base image. A device gets them only through
> **one more reflash on the 1.2.0 path** (runbook section 6). Every update after that can use
> the direct path; the console path (section 3.5) needs that reflash to be a **base release**
> (one with a base counter), since the console's routes and root's `base-*` verbs are in it.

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
| `gh_base_slot.sh switch-side` | same | root; the button watcher runs it | Proves the other slot can boot, then writes `bootcmd` and `bootargs` for it like `select-other`. Needs no write, trial or owner. Does not reboot (section 3.6). |
| `gh_base_slot.sh check-other` | same | root; the trial gate runs it | The checks of `switch-side` on the other slot. Writes nothing. |
| `gh_base_slot.sh status` | same | root | Booted slot, target, trial state, whether the other slot is a recorded v2, whether a write of it was interrupted. |
| `gh_trial_gate.sh` | changed | root, boot | Reverts to the **other slot**, worked out from the booted slot (section 5). |
| `/etc/gh/base-slots` | overlay, root 0600, carried | | `slotN BLOCKS SHA256` for each slot known to hold a v2 base. |
| `/etc/gh/base-write-pending` | overlay, root 0600, not carried | | Names the slot being written, from before the erase until the readback has matched. While it exists, `switch-side` refuses. |
| `/etc/gh/base-counter` | overlay, root 0644, carried; `/rom/etc/gh/base-counter` in a base release | | The base anti-rollback floor: the larger of the two is the highest base counter this device accepts no longer. |
| `/etc/gh/app-counter-floor` | overlay, root 0644, carried; `/rom/...` in a base release | | The app floor a slot starts from: the larger of the two, and of the committed app counter, orders app releases after a base change. |
| `/api/base/*` | `manager/src/base_api.zig` | manager (uid 423) | Console upload of a signed base image into `/tmp`, verified before root sees it (section 3.5). |
| `goheishamon-manager base-install[-legacy]`, `base-status`, `base-commit` | `manager/src/base_install.zig`, helper verbs | root | Re-verify the staged manifest against the pinned key, copy and re-hash the image, `write`, `select-other`, raise the base counter, reboot; publish the slot view; commit. |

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
7. Writes the marker `/etc/gh/base-write-pending` and flushes it, removes the target's record
   entry, then `cat squashfs tail | mtd write - rootfsN`.
8. Reads back all 101 blocks. The hash must equal step 6, otherwise: "do NOT select it".
9. Records the target's entry, removes the marker, and leaves a `verified` marker in `/tmp` (this boot only), then prints
   `OK: slot N written and read back (sha256 …)`.

`select-other` refuses without a verified marker for this target. It re-hashes all 101 blocks
and refuses if anything changed. It checks that `/etc/fw_env.config` is the canonical one, runs
the trial gate's own environment checks (`gh_trial_gate.sh --check-fw-env`), takes the gate's
flash lock, and refuses if the environment does not read cleanly. It then writes `bootcmd` and `bootargs` with one
`fw_setenv -s -` and reads both back. If the readback differs, it writes the booted slot's
pair back (up to three tries) and exits 1. If that never reads back it prints `CRITICAL … do NOT reboot`.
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
  `stage-*`, `update-txn`, `root-txn`). The new base boots its own collector from `/rom`.
  Only the app counter crosses, as `app-counter-floor`: the larger of the committed app counter
  and the running slot's floors, so the new slot still refuses every app release this device
  has already passed. `base-counter` is carried the same way (never lower than this slot's).
- `entropy-seed`: one seed must not start two boot histories.
- transaction scratch (`candidate-*`, `rollback-*`, `provision-*`, `upload-*`,
  `state-previous`, `keys-previous`, `sshkey-*`).
- `/etc/shadow` (the root password returns to the image default; SSH uses keys) and
  `trial-revert-env` (the gate uses the canonical other-slot env, section 5).

An unfinished enrolment (`enroll-journal` present) blocks the write.

### 3.5 Console: a signed base image

The owner uploads the release's `goheishamon-base-cz-taw1b-rootfs.squashfs` with
`manifest-base-stable.json` and its `.sig` in **Update → Upload a signed bundle**. The page
reads the manifest's `component` and sends a `base` manifest to `/api/base/*`, anything else to
`/api/update/*`; each route verifies the signed component again.

1. **Manager, `POST /api/base/manifest`.** Signature against the release anchors, target,
   model, `component=base`, the base asset name, size between 1 MiB and the slot minus 3 blocks
   (6,422,528 bytes), and a counter **strictly above** the base floor (`/etc/gh/base-counter`
   and `/rom/etc/gh/base-counter`, the larger wins; unreadable fails closed). Refused while an
   app update is live. Then MemAvailable must cover twice the image plus a margin, and `/tmp`
   free space the same; only then are the manifest, the signature and an empty image file
   written into the manager's 0700 directory under `/tmp`.
2. **`POST /api/base/upload`** chunks at the offset the manager holds, hashed while they arrive;
   **`/upload/finish`** compares the running SHA-256 with the manifest. Nothing durable is written.
3. **`POST /api/base/install`** asks root for a fresh slot view first. It refuses while the
   running slot's trial is uncommitted, and refuses a write over a slot that is not a recorded
   v2 base unless the form carries `replace_legacy_slot=true` (the console shows that
   checkbox only then; section 3.3 says what is lost). It then calls one fixed helper verb,
   `base-install` or `base-install-legacy`, and answers `202`.
4. **Root (`base_install.zig`)** takes a lock, starts a detached runner and returns. The runner
   opens the three staged files without following links (regular, one link, 0600, the
   manager's uid), verifies the manifest again against the **compile-time release key only**
   and the same floors, copies the image into its own 0700 directory while hashing it, and
   runs `gh_base_slot.sh write --squashfs <copy> <sha256> --base-counter <counter>
   [--replace-legacy-slot]`, then `select-other`. Only after the selection has read back does
   it raise `/etc/gh/base-counter` and reboot. Each step is published in
   a root-owned 0640 report the console polls.
5. **After the reboot** the new slot boots armed (`trial-state` = `trial`, 600 s window). The
   console shows the booted slot, "on trial" and the gate's countdown (from the gate's own
   0644 status file), and a **Commit this base** button that runs `base-commit`
   (`gh_trial_commit.sh`). Without a commit the gate reverts to the previous slot.

No WPS press is part of this flow. The image is signed by the release key, the counter only
moves forward, the owner session and CSRF token are required, the legacy slot needs an explicit
consent, and nothing is kept unless the owner commits within the window, while the trial gate
reverts without the manager's help. A WPS gate would add a physical step to every base update
without closing a path this list leaves open; the SSH key path needs one because it grants a
new credential, which a base image does not.

### 3.6 Side switch with the buttons

Reset + WPS + Check held for at least 10 s goes to the other firmware side. It is for a person at
the device who has no other way in: enrollment failed, or the password and the SSH key are lost.
It needs no owner, login, network, manager or collector. The button watcher
(`goheishamon-buttons`, root) runs one fixed command, `/usr/bin/gh_base_slot.sh switch-side`.
Only if that exits 0 does it run `/sbin/reboot`. Any other result, a crash included, is one long
red pulse and no reboot.

`switch-side` does these steps in order. Nothing is written before step 6.

1. Takes the same lock as `write`, so it refuses during a base write.
2. Resolves the slots like `write` does.
3. **Rootfs of the other slot.** Refuses if `/etc/gh/base-write-pending` exists. The slot must
   start with a squashfs superblock whose `bytes_used` fits the partition. A Panasonic rootfs may
   leave less overlay room than ours, so the write limit of 98 blocks does not apply here.
   - If `/etc/gh/base-slots` records the slot, the flash must match the recorded SHA-256.
   - If not (Panasonic, 1.2.0), there is no hash to compare. The last table of the squashfs must be
     where the superblock says, and there must be no run of 64 or more 0xff bytes inside the image.
     A write that stopped early fails one or the other. Bytes that changed later can go unseen.
4. **Kernel of the other slot**, `kernel1` or `kernel2` by name. The layout on the kernel command
   line must be exactly ours, because `bootm` uses a fixed address. The partition must hold a
   MIPS Linux uImage with a sane size, a correct header CRC and a correct data CRC. U-Boot checks
   the same CRCs and stops at its prompt on a bad one, which only the UART can leave. The image
   has no `crc32` tool, so the script reads the CRC from the trailer of `gzip -c`.
5. The environment checks of `select-other`, and the gate's flash lock. It refuses while the gate
   is reverting.
6. Writes `bootcmd` and `bootargs` with one `fw_setenv -s -`, reads both back, and puts the booted
   slot's pair back on a mismatch. This is the same code as `select-other`.
7. Keeps both locks. Until the reboot, nothing may overwrite the slot that is now selected.

It does not need a committed trial: leaving an uncommitted slot is what the gate does by itself.
It does not arm a trial on the other side either. That side boots in whatever state it was left:
a committed v2 stays, a v2 still on trial starts its window again.

**The constants match the vendor's.** `bootcmd` and `bootargs` for each side are the strings that
`fwupdate` builds in `switch_boot_side()`, in the 1.x script and in the script inside
`OS/original_firmware.tgz` (the two differ only in `FOR_DEBUG`).

**The marker.** Each slot has its own overlay, and a marker there only speaks about the other
slot. It is not carried into a new slot, and rewriting a slot removes the overlay it was in. A
release without the marker leaves none when its write is interrupted, but that release does not
have the gesture either. To be used, the gesture needs a newer base, and that base is in the slot
the older release wrote, complete. A marker can outlive its reason if another tool (the vendor's
`fwupdate`, a UART write) rewrites the slot. The switch then refuses until a `write` succeeds.

**What is on the other side.** Panasonic after a stock install; 1.2.0 after the migration; the
previous v2 after any base update. The gesture cannot bring back a firmware that a base update
overwrote.

This has not been tested on hardware yet, and devices on v2.2.7 or older do not have it.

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

- A factory install without an owner has its own trial of one hour. Before it goes back, the gate
  also runs `gh_base_slot.sh check-other`. See
  [the trial gate](cz-taw1b-trial-gate.md#the-trial-of-a-factory-install).

The commit of a base update stays explicit: `gh_trial_commit.sh` or the console's button. Only a
factory install is kept by a sign-in. A manual rollback to the previous v2 after a
commit is `cutover-boot-select.sh slot1|slot2` followed by a reboot.

## 6. Threat model

**Assets:** the bootloader, the kernels, the running slot (must never be written); the
private state (TLS key, enrolment, host key, owner keys); the ability to revert.

| Threat | Mitigation |
| --- | --- |
| A bug writes the running slot | The target is the partition named `rootfs2` or `rootfs1` for the booted pair, never `rootfs`. The script compares devices, refuses a mounted target, and checks the geometry. The factory check's `mtd` stub fails any write to `rootfs`. |
| A bug writes a kernel or U-Boot | No code path names those partitions. `mtd write` gets a name, and the name is one of two constants. |
| A truncated or wrong image boots | SHA-256 before the write; full readback after; `select-other` re-hashes before selecting; the trial gate reverts. |
| An interrupted write | The env is untouched, so the device keeps booting the old slot. The record entry was removed first, so the next write needs `--replace-legacy-slot`, and `status` says why. The marker makes the buttons refuse that slot. |
| **Someone at the device goes to an older side** | Accepted. Holding three buttons for 10 s needs no login, and the other side may be an older v2, 1.2.0 or Panasonic. This goes around the base anti-rollback floor: the floor says what may be *written*, and the older side is already there. It gives no access to this side's data or credentials, but the older side has its own passwords and its own known bugs. Physical presence is the authority, as it is for the UART. Nothing on the network can start it: the manager has no verb for it. |
| The buttons select a side that cannot boot | Section 3.6: the checks on the rootfs and the kernel, and the refusal after an interrupted write. They prove the bytes are whole, not that the firmware works. |
| Power cut during `select-other` | One `fw_setenv -s -` rewrites the single env sector once, with its CRC. A cut during that write is the same exposure as `cutover-boot-select.sh` today (UART contingency), with one write instead of two. |
| **A compromised manager process (uid 423)** | It cannot run `gh_base_slot.sh` (0700 root), `mtd` or `fw_setenv` (root). `base-preseed` refuses unless euid is 0. Through the files it owns (`/etc/gh/identity`, `/etc/gh/manager`), it can make the root builder copy what it plants. The builder opens every path one component at a time with `O_NOFOLLOW`, requires a regular file with one link and the owner from the table, and bounds the size at 16 KiB. So a symlink or hard link to a root file is refused, and anything planted lands in the new slot under the manager's own name, owner and 0600 mode, which it could already write. The manager cannot select a slot or make one boot. |
| Secrets leave the device | Default mode: the tail is built on the device into a 0700 directory under `/tmp`, written to flash, then deleted. `--image` is the opt-in exception (section 3.2). |
| Stale or revoked credentials resurrected | The carried state is the live state at write time, not a host capture. |
| Replay of an older base | The SSH path trusts the owner, as the 1.2.0 path does. The console path (section 3.5) requires a signed manifest whose base counter is strictly above the floor, checked by the manager and again by root. There is no "allow older" exception for base images: the older image is the one the trial gate returns to. |
| **A compromised manager process, console path** | It can upload, ask for an install, and **commit an uncommitted trial** (`base-commit` is a helper verb it may call). It cannot install an unsigned or older base: root re-reads the staged files itself, verifies against the compile-time key only (adopted extra anchors never authorize root) and the floors, and re-hashes its own copy. It cannot choose a path, an argument or a slot: the verbs take none. It cannot skip the readback, the select or the trial: those are `gh_base_slot.sh` and the gate, root-owned. A planted consent (`replace_legacy_slot`) can cost the 1.2.0 fallback, as section 3.3 describes, but only for a signed newer image. |
| A reverted base after its counter was spent | The counter is raised after `select-other` has read back and **before** the reboot, so a base that fails its trial and is reverted has used its counter: retrying it is refused as a replay, and the fix ships as a release with a higher base counter. A write or a select that fails spends nothing: every refusal of `select-other` leaves the environment naming the running slot (it restores it when the new one does not read back), so nothing new can boot and the owner retries the same release from the console. Raising it before the select would spend the counter on an image that never booted. If the running slot's copy cannot be saved after a good select, the install goes on and logs it: the selected slot carries the counter in its own floor (`--base-counter`), and a revert would at worst allow the same signed, newer image again, never an older one. |
| Residual: an unmountable preseed | If the new slot's JFFS2 tail fails to mount, the overlay starts empty and there is no `trial-state`. The device boots the new base like a fresh USB install (no enrolment, no keys). Since the factory trial, the gate arms for one hour and then goes back to the previous slot. The three buttons do it at once. If nothing can be written to the overlay at all, no trial starts and only the buttons or the UART are left. The write and readback make this unlikely. |

## 7. Failure and recovery

| Situation | State | Action |
| --- | --- | --- |
| `write` refuses before step 7 | Nothing written | Fix the cause (commit the trial, the hash, the flag) and re-run. |
| `base-preseed` refuses | Nothing written | The line names the file: a symlink, wrong owner, an oversize file, an unfinished enrolment. Fix it and re-run. |
| `mtd write` fails, or readback mismatch | Target unusable, env untouched, no record | Re-run `write ... --replace-legacy-slot`. Do not run `select-other` (it refuses anyway). |
| `select-other` readback mismatch, restore OK | env names the booted slot | Re-run `select-other`. |
| Three buttons: one long red pulse, no restart | Nothing changed (or see the next row) | `logread \| grep gh-base-slot` says why. Without a login: power-cycle and try again, which clears a stale lock. |
| Three buttons: green twice, then red | env names the other slot, the reboot did not start | Power-cycle. |
| Three buttons: the device does not come back | The other side does not boot | UART contingency. |
| `CRITICAL` from `select-other` or `switch-side` | env matches neither slot | Do not reboot. `cutover-boot-select.sh slot<booted>`, check the readback. |
| Console: install failed at `verify`, `copy` or `write` | Nothing selected, no counter spent | The console shows the reason and the script's last refusal. Upload the same release again once the cause is fixed. |
| Console: install failed at `select` (`select-refused`) | env names the booted slot, no counter spent | Upload the same release again from the console (it writes and selects again). If the detail starts with `CRITICAL`, do not reboot: follow the row above over SSH or the UART. |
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
  including a lying readback, `--image`, and a corrupted write. It also runs `switch-side` from
  both slots onto the real Panasonic files, and every refusal of section 3.6.
- `factory/checks-negative/base-slot-mutations.sh`: breaks one guard of the script at a time, for
  the writer, the selection and the side switch. Check 103 must catch each one.
- `buttons/src/`: the gesture, the LED result and the rule that only exit 0 reboots.
  `factory/checks/090-boot-wiring.sh` checks that the shipped watcher carries the two commands.
- Console path: `manager/src/base_api.zig` (the API end to end over the real HTTP server: every
  refusal, consent, memory and space checks, 202 install), `base_install.zig` (root verbs with a
  fake slot writer: verification, counter order, a failed write spending nothing),
  `counter_floor.zig`, `manifest.zig` (base policy and size bounds).
- `factory/checks/104-base-install.sh`: the image's own manager runs the `base-*` verbs under
  qemu-mips with a test root.
- Release: `scripts/test-base-manifest.sh` (the manifest generator against the manager's
  constants), `scripts/test-counter-ledger.sh` (base counters), `factory/checks/101` (the
  counter floors are in the image exactly when the build was given them).

## 9. Not done yet

- The side switch (section 3.6) has not run on hardware: neither the gesture, nor the time the
  checks take, nor the boot into a Panasonic side.
- `scripts/cutover-run.sh --mode direct` is reserved and still refuses. **TODO:** wire it to
  `gh_base_slot.sh` with the gates: preflight (`status`, committed), push the squashfs and
  compare its sha256, `write` (expect `OK: slot N written`), `select-other` (expect
  `OK: slot N selected`), reboot, the existing acceptance checks, commit. G7 (enrol) and the
  browser re-trust go away.
- The console path (section 3.5) needs a base that has it: a device gets there with one
  bootstrap reflash to a base release (runbook). It has not run on hardware yet.
- The unmountable-preseed case in section 6, on hardware.
