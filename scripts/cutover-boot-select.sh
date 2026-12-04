#!/bin/sh
# cutover-boot-select.sh — switch the U-Boot boot selector between slots.
# Runs ON THE DEVICE (BusyBox ash). Committed operator tool.
#
# Usage: cutover-boot-select.sh slot1|slot2
#   slot1 = 'bootm 0x9fD10000' (v2 trial)
#   slot2 = 'bootm 0x9fE80000' (1.2.0, the verified live state)
#
# Writes ONLY bootcmd, reads it back exactly, and confirms bootargs is
# unchanged. Does NOT reboot — reboot is a separate, explicit action.
set -eu

die() { printf 'cutover-boot-select: REFUSE: %s\n' "$1" >&2; exit 1; }

[ "$#" = 1 ] || { echo 'usage: cutover-boot-select.sh slot1|slot2' >&2; exit 2; }
case "$1" in
	slot1) target='bootm 0x9fD10000' ;;
	slot2) target='bootm 0x9fE80000' ;;
	*) die "unknown slot: $1" ;;
esac

before_args=$(fw_printenv bootargs 2>/dev/null | sed -n 's/^bootargs=//p')
[ -n "$before_args" ] || die "cannot read current bootargs"
before_cmd=$(fw_printenv bootcmd 2>/dev/null | sed -n 's/^bootcmd=//p')
[ -n "$before_cmd" ] || die "cannot read current bootcmd"

if [ "$before_cmd" = "$target" ]; then
	printf 'bootcmd already %s — nothing to do\n' "$target"
	exit 0
fi

fw_setenv bootcmd "$target" || die "fw_setenv failed"

after_cmd=$(fw_printenv bootcmd 2>/dev/null | sed -n 's/^bootcmd=//p')
[ "$after_cmd" = "$target" ] || die "readback mismatch: bootcmd is '$after_cmd'"
after_args=$(fw_printenv bootargs 2>/dev/null | sed -n 's/^bootargs=//p')
[ "$after_args" = "$before_args" ] || die "bootargs changed during the write — environment suspect"

printf 'OK: bootcmd=%s (read back exactly; bootargs unchanged). Reboot is a separate action.\n' "$target"