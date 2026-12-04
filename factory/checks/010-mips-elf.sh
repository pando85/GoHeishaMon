#!/bin/sh
# check 010: inspect the exact plain ELF binaries shipped in the image.
set -eu
cd "$QSCRATCH/rootfs"

for f in "$DAEMON_BIN" "$MANAGER_BIN" "$UPDATER_BIN" "$BUTTONS_BIN"; do
	[ -f "$f" ] && [ -x "$f" ] || { echo "missing executable $f"; exit 1; }
	cmp -s "$f" "$OUT/artifacts/$(basename "$f").raw" || {
		echo "$f: shipped bytes differ from raw build"; exit 1; }
	readelf -h "$f" | grep -q 'Class:.*ELF32' || { echo "$f: not ELF32"; exit 1; }
	readelf -h "$f" | grep -q 'Data:.*big endian' || { echo "$f: not big-endian"; exit 1; }
	readelf -h "$f" | grep -q 'Flags:.*o32' || { echo "$f: not O32"; exit 1; }
	readelf -A "$f" | grep -q 'ISA: MIPS32r2' || { echo "$f: not MIPS32r2"; exit 1; }
	readelf -A "$f" | grep -q 'FP ABI: Soft float' || { echo "$f: not soft float"; exit 1; }
	readelf -A "$f" | grep -q 'CPR1 size: 0' || { echo "$f: has FPU registers"; exit 1; }
	if readelf -l "$f" | grep -q 'INTERP'; then
		echo "$f: has a dynamic loader"; exit 1
	fi
	if readelf -S "$f" | grep -qE '\.go\.|gopclntab' || strings -a "$f" | grep -qE '^go1\.'; then
		echo "$f: contains Go markers"; exit 1
	fi
done

echo 'all four shipped binaries match the raw static big-endian MIPS32r2/O32 soft-float ELFs; no Go markers'
