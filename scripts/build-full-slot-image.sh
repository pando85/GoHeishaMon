#!/bin/sh
# build-full-slot-image.sh — assemble the exact one-partition image for slot 1.
# Runs on the HOST. Output: [squashfs][0xff pad to block boundary][preseed][0xff pad]
# sized exactly 6619136 bytes (101 erase blocks), so `mtd write` + `mtd verify`
# cover the whole slot including the preseed overlay in one pass.
#
# Usage: build-full-slot-image.sh <rootfs-squashfs> <preseed-jffs2> <out>
set -eu

PART_BYTES=6619136
BLOCK=65536

die() { printf 'build-full-slot-image: %s\n' "$1" >&2; exit 1; }
[ "$#" = 3 ] || { echo 'usage: build-full-slot-image.sh <squashfs> <preseed> <out>' >&2; exit 2; }
sq=$1; pre=$2; out=$3
[ -f "$sq" ] || die "squashfs not found: $sq"
[ -f "$pre" ] || die "preseed not found: $pre"
SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)
python3 "$SCRIPT_DIR/check-preseed-jffs2.py" "$pre" || die "incompatible preseed"

sq_size=$(wc -c < "$sq")
pre_size=$(wc -c < "$pre")
sq_blocks=$(( (sq_size + BLOCK - 1) / BLOCK ))
overlay_off=$(( sq_blocks * BLOCK ))
overlay_cap=$(( PART_BYTES - overlay_off ))
[ "$pre_size" -le "$overlay_cap" ] || die "preseed ($pre_size) exceeds overlay capacity ($overlay_cap)"

tmp="${out}.tmp.$$"
trap 'rm -f "$tmp"' EXIT
cp "$sq" "$tmp"
# pad squashfs to the erase-block boundary with 0xff (NOR erased state)
pad1=$(( overlay_off - sq_size ))
if [ "$pad1" -gt 0 ]; then
	head -c "$pad1" /dev/zero | tr '\000' '\377' >> "$tmp"
fi
cat "$pre" >> "$tmp"
pad2=$(( PART_BYTES - overlay_off - pre_size ))
if [ "$pad2" -gt 0 ]; then
	head -c "$pad2" /dev/zero | tr '\000' '\377' >> "$tmp"
fi
final=$(wc -c < "$tmp")
[ "$final" = "$PART_BYTES" ] || die "assembled $final bytes, expected $PART_BYTES"
mv -f "$tmp" "$out"
trap - EXIT
printf 'built %s: %s bytes (squashfs %s @0, preseed %s @%s, overlay capacity %s)\n' \
	"$out" "$final" "$sq_size" "$pre_size" "$overlay_off" "$overlay_cap"
md5sum "$out"
sha256sum "$out"