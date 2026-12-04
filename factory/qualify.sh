#!/bin/sh
# factory/qualify.sh — qualification of a P4 factory build.
#
# Runs the check suite in factory/checks/, plus the negative suite in
# factory/checks-negative/, against the output directory produced by
# factory/build.sh. The checks unpack the image with unsquashfs (no root
# needed), read the binaries with readelf and strings, and exercise both
# binaries under qemu-user. Nothing here touches a device, signs, publishes,
# or escalates.
#
# Usage:
#   factory/qualify.sh [OUT]
#   OUT=/tmp/opencode/factory-out factory/qualify.sh
#
# Exit codes: 0 = all checks pass, 1 = one or more checks failed, 2 = usage.
set -eu

SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$SCRIPT_DIR/.." && pwd)
. "$SCRIPT_DIR/factory.env"

OUT=${1:-/tmp/opencode/factory-out}
[ -d "$OUT" ] || { printf 'factory qualify: %s is not a directory (run build.sh first)\n' "$OUT" >&2; exit 2; }
[ -f "$OUT/manifest.env" ] || { printf 'factory qualify: %s has no manifest.env\n' "$OUT" >&2; exit 2; }

# Scratch for unpacking the image; kept separate from build's scratch so a
# qualification run does not disturb a warm build tree.
QSCRATCH=${FACTORY_QUALIFY_SCRATCH:-/tmp/opencode/factory-qualify}
rm -rf "$QSCRATCH"
mkdir -p "$QSCRATCH/rootfs"

# unpack without root: unsquashfs preserves the file content; ownership in the
# listing is what -ls reports, which is what checks/020 asserts.
unsquashfs -d "$QSCRATCH/rootfs" -no-progress "$OUT/rootfs-squashfs.bin" >/dev/null

export OUT QSCRATCH REPO SCRIPT_DIR
export FACTORY_MIPS_TARGET FACTORY_MIPS_CPU
export MBEDTLS_VERSION MBEDTLS_SHA256 COREMQTT_VERSION COREMQTT_SHA256 KERNEL_NAME
export ROOTFS_BUDGET KERNEL_BUDGET ERASE_BLOCK
export GHM_USER GHM_UID GHM_GID MGR_USER MGR_GROUP MGR_UID MGR_GID SOCK_GROUP SOCK_GID
export SOCK_DIR SOCK_PATH DAEMON_BIN MANAGER_BIN UPDATER_BIN BUTTONS_BIN MANAGER_START DAEMON_INIT MANAGER_INIT BUTTONS_INIT SSD_PATH
export GH_ROOT IDENTITY_DIR STATE_DIR IDENTITY_SCRIPT IDENTITY_MODE STATE_MODE SOCKDIR_MODE
export BOOT_TOOLS BOOT_TOOLS_ABSENT
export BANNED_SECRET_TOKEN BANNED_POLLER_MARKERS

total=0 passed=0 failed=0
results=
record() {
	name=$1; status=$2; note=${3:-}
	total=$((total + 1))
	case "$status" in
		ok) passed=$((passed + 1)) ;;
		fail) failed=$((failed + 1)) ;;
	esac
	results="$results
$(printf '  %-3s %-40s %s' "$status" "$name" "$note")"
}

for c in "$SCRIPT_DIR"/checks/*.sh; do
	[ -x "$c" ] || { printf 'check is not executable (would be silently skipped): %s\n' "$c" >&2; exit 2; }
	name=$(basename "$c")
	if sh "$c" > "$QSCRATCH/$name.out" 2>&1; then
		record "$name" ok "$(head -1 "$QSCRATCH/$name.out")"
	else
		record "$name" fail "$(head -1 "$QSCRATCH/$name.out")"
	fi
done

# A passing check is worth only as much as its failures. The negative suite copies
# the extracted image to a throwaway tree, breaks one boot-path guarantee at a time,
# and requires checks/090 to fail naming the property it broke. Set FACTORY_NEG=0 to
# skip it (it re-runs check 090 sixteen times); the results are meaningless without it.
if [ "${FACTORY_NEG:-1}" = 1 ]; then
	for c in "$SCRIPT_DIR"/checks-negative/*.sh; do
		[ -x "$c" ] || { printf 'negative check is not executable (would be silently skipped): %s\n' "$c" >&2; exit 2; }
		name=$(basename "$c")
		if FACTORY_NEG_ROOT="$QSCRATCH/rootfs" FACTORY_QUALIFY_SCRATCH="$QSCRATCH" \
			sh "$c" > "$QSCRATCH/$name.out" 2>&1; then
			record "$name" ok "$(tail -1 "$QSCRATCH/$name.out")"
		else
			record "$name" fail "$(grep -m1 NOT.CAUGHT "$QSCRATCH/$name.out" | cut -c1-60)"
		fi
	done
fi

printf '\nP4 qualification: %d/%d passed, %d failed\n%s\n' "$passed" "$total" "$failed" "$results"
[ "$failed" -eq 0 ]
