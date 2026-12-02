#!/bin/sh
# factory/qualify.sh — static qualification of a P4a factory build.
#
# Runs every check in factory/checks/ against the output directory produced by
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
export GHM_USER GHM_UID GHM_GID MGR_USER MGR_UID MGR_GID SOCK_GROUP SOCK_GID
export SOCK_DIR SOCK_PATH DAEMON_BIN MANAGER_BIN DAEMON_INIT MANAGER_INIT BUTTONS_INIT SSD_PATH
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
	[ -x "$c" ] || continue
	name=$(basename "$c")
	if sh "$c" > "$QSCRATCH/$name.out" 2>&1; then
		record "$name" ok "$(head -1 "$QSCRATCH/$name.out")"
	else
		record "$name" fail "$(head -1 "$QSCRATCH/$name.out")"
	fi
done

printf '\nP4a qualification: %d/%d passed, %d failed\n%s\n' "$passed" "$total" "$failed" "$results"
[ "$failed" -eq 0 ]
