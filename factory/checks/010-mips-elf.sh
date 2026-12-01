#!/bin/sh
# check 010: binary provenance — the shipped binaries are MIPS32r2/O32/soft-float
# ELF, not Go, and the UPX round-trip is byte-identical to the raw build.
set -eu
cd "$QSCRATCH/rootfs"

# --- canonical paths exist ---------------------------------------------------
for f in "$DAEMON_BIN" "$MANAGER_BIN"; do
	[ -f "$f" ] || { echo "missing $f"; exit 1; }
done

# --- ABI: MIPS32r2, soft float, no FPU registers ----------------------------
# The packed binary in the tree has no sections (UPX compresses them); the ABI
# flags are in the raw build. Check the raw binary from OUT/artifacts/.
for f in "$DAEMON_BIN" "$MANAGER_BIN"; do
	case "$f" in
		"$DAEMON_BIN") raw="$OUT/artifacts/goheishamon.raw" ;;
		"$MANAGER_BIN") raw="$OUT/artifacts/goheishamon-manager.raw" ;;
	esac
	readelf -A "$raw" | grep -q "ISA: MIPS32r2" || { echo "$f: not MIPS32r2"; exit 1; }
	readelf -A "$raw" | grep -q "FP ABI: Soft float" || { echo "$f: not soft float"; exit 1; }
	readelf -A "$raw" | grep -q "CPR1 size: 0" || { echo "$f: has FPU registers"; exit 1; }
done

# --- not Go: no .go.* sections, no go1. buildversion ------------------------
# Checked on the raw binaries (the packed form has no sections to inspect).
for f in "$DAEMON_BIN" "$MANAGER_BIN"; do
	case "$f" in
		"$DAEMON_BIN") raw="$OUT/artifacts/goheishamon.raw" ;;
		"$MANAGER_BIN") raw="$OUT/artifacts/goheishamon-manager.raw" ;;
	esac
	if readelf -S "$raw" | grep -qE '\.go\.|gopclntab'; then
		echo "$f: contains Go sections"
		exit 1
	fi
	if strings -a "$raw" | grep -qE '^go1\.'; then
		echo "$f: contains Go buildversion"
		exit 1
	fi
done

# --- UPX: magic, round-trip --------------------------------------------------
for f in "$DAEMON_BIN" "$MANAGER_BIN"; do
	upx -t "$f" >/dev/null || { echo "$f: UPX test failed"; exit 1; }
	case "$f" in
		"$DAEMON_BIN") raw="$OUT/artifacts/goheishamon.raw" ;;
		"$MANAGER_BIN") raw="$OUT/artifacts/goheishamon-manager.raw" ;;
	esac
	upx -d -q -o "$QSCRATCH/rt-$(basename "$f")" "$f" >/dev/null
	if ! cmp -s "$QSCRATCH/rt-$(basename "$f")" "$raw"; then
		echo "$f: UPX round-trip differs from raw build"
		exit 1
	fi
done

echo "both binaries: MIPS32r2 soft-float, no Go markers, UPX round-trip identical"
