# CZ-TAW1B: rehearse v2 on the inactive firmware side

**Status: NO-GO for writes.** This is a joint rehearsal plan, not flash authorization. Do not infer the active side or a writable target from examples or MTD numbers in the source. Stop if the other side is the only bootable Panasonic copy: putting v2 there would remove that fallback. Use an isolated spare or obtain a separate decision and a verified independent recovery plan before sacrificing that copy.

## Forward-only migration

The supported path is **1.2.0 → 2.0.0**, ending with v2 as the normal boot side. There is no downgrade feature, no reverse settings conversion, and no requirement to keep 1.2.0 supported after acceptance. Leaving the original side untouched is a precaution while writing and verifying v2, not a second operating mode. If the first v2 boot fails, stop and use the local recovery procedure; do not make a failed trial the default boot.

## Why not use the legacy installer?

[`fwupdate`](../OS/RootFS/usr/sbin/fwupdate) detects the active side from `rootfs_data` and resolves the other side by label. The kernel's command line aliases the active rootfs as `rootfs`; MTD indices can move when the overlay is discovered. The vendor `fw-write` operation erases and writes the inactive kernel and rootfs, **rewrites shared `config`**, and changes persistent boot settings. Even the debug `fw-write2` path switches boot sides. The legacy `S09fw` path can consume, import and erase that shared config archive at boot. Neither legacy operation is the two-partition, write-only procedure this rehearsal needs. `apl` and `art` are distinct regions; preserve both, as well as bootloader and shared config.

## Joint checkpoints

| Checkpoint | Evidence needed before proceeding |
| --- | --- |
| Read-only inventory | Capture model/revision, `/proc/mtd`, `/proc/cmdline`, mounts/overlay, corroborating flash offsets and erase sizes, and the boot selection visible through a known-safe local console. Agree which side is the running 1.2.0 and what the inactive side currently contains. Treat labels and `/proc/mtd` alone as insufficient: it doesn't give offsets. Keep captures private and redact logs before sharing. |
| Backup and recovery | Verify an encrypted off-device backup of compatible settings and a recoverable image/map of both sides and shared regions, including bootloader environment, `config`, `apl` and `art`. Prepare local bootloader access and verify that it can return to the intact 1.2.0 **without a booting v2, network, or a button daemon**. Do not assume that a volatile boot override, a switch gesture, or automatic fallback works. |
| Write-only window | Authorize the exact device, byte ranges and image digests separately. Leave active kernel/rootfs/overlay, shared regions and persistent boot selection untouched. Read back the entire expected image range of both inactive targets, compare against the approved hashes, and verify protected regions before selecting v2. Stop on any ambiguity, read error or mismatch. |
| First v2 boot | Separately approve the boot step. Prefer an independently verified one-time selection that does not save the environment. Confirm v2 does not consume shared config or affect the old side; check cold boot, HTTPS and USB access, restore compatible settings through validated v2 paths, and verify read-only telemetry. If any gate fails, return to 1.2.0; do not improvise partition writes. |
| App-only proof | Use the manager to install two separately signed collector releases with increasing counters. Rehearse a failed or interrupted trial and offline rollback on a spare; confirm that firmware sides and settings did not change. RC1 and RC2 share a counter and cannot prove the sequence. |

For the first checkpoint only, read `cat /proc/mtd`, `cat /proc/cmdline` and `cat /proc/mounts` from a shell the owner already controls. These commands do not pick a write target. Compare with the local console before interpreting the map, and redact sensitive boot parameters before sharing.

The local artifact screen checks size and basic image headers only. A passing result is **not** an MTD map, signature verification, hardware compatibility, or permission to write:

```sh
python3 scripts/preflight-dual-slot-rehearsal.py --kernel /path/to/kernel.bin \
    --rootfs /path/to/rootfs-squashfs.bin
```

The manager's no-reflash scope is the **collector only**. Changes to the manager, recovery watcher, kernel or immutable base are not installable by that path. Do not start the one-time flash with an updater that still refuses activation and assume its own fix can be delivered later. See the [migration plan](cz-taw1b-migration-plan.md) and [full cutover checklist](cz-taw1b-cutover.md).
