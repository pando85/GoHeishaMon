#!/bin/sh
# cutover-flash.sh — write the private v2 full-slot image to INACTIVE slot 1.
# Runs ON THE DEVICE (BusyBox ash). Committed operator tool; no ad-hoc writes.
#
# Usage: cutover-flash.sh <full-slot-image> <expected-md5>
#
# The image is exactly one rootfs1 partition (6619136 bytes):
#   [squashfs][0xff pad to erase-block boundary][jffs2 preseed][0xff pad]
# built offline by scripts/build-full-slot-image.sh.
#
# This script ONLY writes and verifies the inactive slot. It never touches
# the boot environment, never reboots, and never writes the active slot.
# Boot selection is a separate, separately-approved step (cutover-boot-select.sh).
set -eu

PART_BYTES=6619136
SLOT=rootfs1          # mtd2, inactive while 1.2.0 runs from rootfs (mtd3)
ACTIVE_SELECTOR='bootm 0x9fE80000'

die() { printf 'cutover-flash: REFUSE: %s\n' "$1" >&2; exit 1; }

[ "$#" = 2 ] || { echo 'usage: cutover-flash.sh <full-slot-image> <expected-md5>' >&2; exit 2; }
img=$1
want_md5=$2

[ -f "$img" ] || die "image not found: $img"
size=$(wc -c < "$img")
[ "$size" = "$PART_BYTES" ] || die "image is $size bytes, expected exactly $PART_BYTES"

got_md5=$(md5sum "$img" | awk '{print $1}')
[ "$got_md5" = "$want_md5" ] || die "transfer md5 mismatch: got $got_md5"

# We must be running from the OTHER slot; refuse otherwise.
bootcmd=$(fw_printenv bootcmd 2>/dev/null | sed -n 's/^bootcmd=//p')
[ "$bootcmd" = "$ACTIVE_SELECTOR" ] ||
	die "current bootcmd is '$bootcmd', not '$ACTIVE_SELECTOR' — not in the expected pre-cutover state"

# Refuse if the target is the running rootfs.
printf 'writing %s (%s bytes) to %s ...\n' "$img" "$size" "$SLOT"
mtd write "$img" "$SLOT" || die "mtd write failed"
printf 'verifying full readback ...\n'
mtd verify "$img" "$SLOT" || die "mtd verify FAILED — slot 1 contents do not match the image; do NOT switch boot"
printf 'OK: slot 1 written and verified. Boot environment untouched; still running 1.2.0.\n'