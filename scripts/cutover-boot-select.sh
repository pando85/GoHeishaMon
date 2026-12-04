#!/bin/sh
# cutover-boot-select.sh — switch the U-Boot boot selector between slots.
# Runs ON THE DEVICE (BusyBox ash). Committed operator tool.
#
# Usage: cutover-boot-select.sh slot1|slot2
#   slot1 = v2 trial:  kernel1 + mtd2 named "rootfs"
#   slot2 = 1.2.0:     kernel2 + mtd3 named "rootfs" (captured live state)
#
# CRITICAL: this kernel selects rootfs by the partition NAME "rootfs" in the
# bootargs mtdparts string (mtd_find_rootfs_from), NOT by the bootm address.
# Switching slots therefore requires writing BOTH bootcmd AND bootargs with
# the partition names swapped, exactly as the vendor's /usr/sbin/fwupdate does.
# Writing bootcmd alone boots the other kernel but still mounts the old rootfs.
#
# Writes ONLY bootcmd and bootargs, reads both back exactly. Does NOT reboot.
set -eu

die() { printf 'cutover-boot-select: REFUSE: %s\n' "$1" >&2; exit 1; }

[ "$#" = 1 ] || { echo 'usage: cutover-boot-select.sh slot1|slot2' >&2; exit 2; }

# Side-2 (1.2.0, captured live state): mtd2="rootfs1", mtd3="rootfs".
BOOTCMD_2='bootm 0x9fE80000'
BOOTARGS_2='board=CUS531 console=ttyS0,115200 mtdparts=spi0.0:256k(u-boot)ro,64k(u-boot-env),6464k(rootfs1),6464k(rootfs),64k(apl),64k(config),1472k(kernel1),1472k(kernel2),64k(art) rootfstype=squashfs,jffs2 noinitrd'

# Side-1 (v2 trial): mtd2="rootfs", mtd3="rootfs2". Kernel mounts mtd2.
BOOTCMD_1='bootm 0x9fD10000'
BOOTARGS_1='board=CUS531 console=ttyS0,115200 mtdparts=spi0.0:256k(u-boot)ro,64k(u-boot-env),6464k(rootfs),6464k(rootfs2),64k(apl),64k(config),1472k(kernel1),1472k(kernel2),64k(art) rootfstype=squashfs,jffs2 noinitrd'

case "$1" in
	slot1) target_cmd="$BOOTCMD_1"; target_args="$BOOTARGS_1" ;;
	slot2) target_cmd="$BOOTCMD_2"; target_args="$BOOTARGS_2" ;;
	*) die "unknown slot: $1" ;;
esac

before_cmd=$(fw_printenv bootcmd 2>/dev/null | sed -n 's/^bootcmd=//p')
before_args=$(fw_printenv bootargs 2>/dev/null | sed -n 's/^bootargs=//p')
[ -n "$before_cmd" ] || die "cannot read current bootcmd"
[ -n "$before_args" ] || die "cannot read current bootargs"

if [ "$before_cmd" = "$target_cmd" ] && [ "$before_args" = "$target_args" ]; then
	printf 'already at %s (bootcmd and bootargs match) — nothing to do\n' "$1"
	exit 0
fi

fw_setenv bootcmd "$target_cmd" || die "fw_setenv bootcmd failed"
fw_setenv bootargs "$target_args" || die "fw_setenv bootargs failed"

after_cmd=$(fw_printenv bootcmd 2>/dev/null | sed -n 's/^bootcmd=//p')
after_args=$(fw_printenv bootargs 2>/dev/null | sed -n 's/^bootargs=//p')
[ "$after_cmd" = "$target_cmd" ] || die "readback mismatch: bootcmd is '$after_cmd'"
[ "$after_args" = "$target_args" ] || die "readback mismatch: bootargs differs from target"

printf 'OK: %s selected. bootcmd=%s; bootargs names swapped (read back exactly). Reboot is a separate action.\n' "$1" "$target_cmd"