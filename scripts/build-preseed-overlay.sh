#!/bin/sh
# scripts/build-preseed-overlay.sh — build a jffs2 preseed overlay image.
#
# This tool creates a device-specific jffs2 overlay image for writing to the
# inactive side's rootfs tail. The overlay carries the settings needed for
# first boot: Wi-Fi/network uci, collector TOML, MQTT TLS material, SSH keys,
# and the trial-gate state files.
#
# Usage:
#   scripts/build-preseed-overlay.sh --staging DIR --rootfs IMAGE --out FILE \
#       [--device-table FILE] [--window N] [--validate-env]
#
# Arguments:
#   --staging DIR        Directory containing the files to include.
#   --rootfs IMAGE       The rootfs squashfs image (used to compute overlay capacity).
#   --out FILE           Output jffs2 image path.
#   --device-table FILE  Device table for mkfs.jffs2 ownership/mode (default: scripts/preseed-device-table.example).
#   --window N           Trial window in seconds (default: 1800). Written to etc/gh/trial-window.
#   --validate-env       Only validate the revert env in staging; do not build.
#
# Environment:
#   MKFS_JFFS2           Path to mkfs.jffs2 (default: /tmp/opencode/tools/mkfs.jffs2).
#   JFFS2DUMP            Path to jffs2dump (default: /tmp/opencode/tools/jffs2dump).
#
# Privacy: the preseed image and its inputs are device-bound secrets.
# Never commit, publish, or log private material.

set -e

SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$SCRIPT_DIR/.." && pwd)

MKFS_JFFS2=${MKFS_JFFS2:-/tmp/opencode/tools/mkfs.jffs2}
JFFS2DUMP=${JFFS2DUMP:-/tmp/opencode/tools/jffs2dump}

# Flash geometry.
ERASE_BLOCK=65536
PAGE_SIZE=256
PARTITION_SIZE=6619136  # 6464K = 101 erase blocks

# --- allowlist of staging content -------------------------------------------
# These are the ONLY paths allowed in the staging directory. Anything else is
# refused. This prevents accidental inclusion of secrets or legacy material.
ALLOWED_PATHS="
etc/config/network
etc/config/wireless
etc/config/dropbear
etc/config/goheishamon.toml
etc/dropbear/authorized_keys
etc/gh/trial-state
etc/gh/trial-revert-env
etc/gh/trial-window
etc/gh/mqtt-tls/a/ca.pem
etc/gh/mqtt-tls/a/client.pem
etc/gh/mqtt-tls/a/client.key
etc/gh/mqtt-tls/b/ca.pem
etc/gh/mqtt-tls/b/client.pem
etc/gh/mqtt-tls/b/client.key
"

# Explicitly forbidden paths (refused even if they match an allowed pattern).
FORBIDDEN_PATTERNS="
etc/shadow
etc/gh/manager
etc/gh/root-txn
"

die() { printf 'build-preseed-overlay: %s\n' "$1" >&2; exit 1; }

# --- validate revert env ----------------------------------------------------
# Shared validation logic with gh_trial_gate.sh. The rules are:
#   - File must exist and be readable.
#   - Exactly two lines: bootcmd=<value> and bootargs=<value>.
#   - bootcmd must be "bootm 0x9fD10000" or "bootm 0x9fE80000".
#   - bootargs must start with "board=CUS531 console=ttyS0,115200 mtdparts=spi0.0:"
#   - bootargs must contain "rootfstype=squashfs,jffs2"
#   - bootargs must contain the partition size sequence: 256k..64k..6464k..6464k..64k..64k..1472k..1472k..64k
validate_revert_env() {
	_file="$1"
	if [ ! -f "$_file" ] || [ ! -r "$_file" ]; then
		printf 'revert env file missing or unreadable: %s\n' "$_file" >&2
		return 1
	fi

	_bootcmd=""
	_bootargs=""

	while IFS= read -r _line || [ -n "$_line" ]; do
		[ -z "$_line" ] && continue
		case "$_line" in
			bootcmd=*)
				_bootcmd="${_line#bootcmd=}"
				;;
			bootargs=*)
				_bootargs="${_line#bootargs=}"
				;;
			*)
				printf 'revert env has unexpected line: %s\n' "$_line" >&2
				return 1
				;;
		esac
	done < "$_file"

	if [ -z "$_bootcmd" ]; then
		printf 'revert env missing bootcmd\n' >&2
		return 1
	fi
	if [ -z "$_bootargs" ]; then
		printf 'revert env missing bootargs\n' >&2
		return 1
	fi

	# Validate bootcmd.
	if [ "$_bootcmd" != "bootm 0x9fD10000" ] && [ "$_bootcmd" != "bootm 0x9fE80000" ]; then
		printf 'bootcmd "%s" is not a valid kernel entry point\n' "$_bootcmd" >&2
		return 1
	fi

	# Validate bootargs prefix.
	case "$_bootargs" in
		"board=CUS531 console=ttyS0,115200 mtdparts=spi0.0:"*) ;;
		*)
			printf 'bootargs does not start with expected prefix\n' >&2
			return 1
			;;
	esac

	# Validate rootfstype.
	case "$_bootargs" in
		*"rootfstype=squashfs,jffs2"*) ;;
		*)
			printf 'bootargs missing rootfstype=squashfs,jffs2\n' >&2
			return 1
			;;
	esac

	# Validate partition size sequence.
	if ! printf '%s' "$_bootargs" | grep -qE '256k.*64k.*6464k.*6464k.*64k.*64k.*1472k.*1472k.*64k'; then
		printf 'bootargs missing expected partition size sequence\n' >&2
		return 1
	fi

	return 0
}

# --- parse arguments --------------------------------------------------------
STAGING=""
ROOTFS=""
OUT=""
DEVICE_TABLE=""
WINDOW=1800
VALIDATE_ONLY=0

while [ $# -gt 0 ]; do
	case "$1" in
		--staging)    STAGING="$2"; shift 2 ;;
		--rootfs)     ROOTFS="$2"; shift 2 ;;
		--out)        OUT="$2"; shift 2 ;;
		--device-table) DEVICE_TABLE="$2"; shift 2 ;;
		--window)     WINDOW="$2"; shift 2 ;;
		--validate-env) VALIDATE_ONLY=1; shift ;;
		*)            die "unknown argument: $1" ;;
	esac
done

[ -n "$STAGING" ] || die "--staging is required"
[ -d "$STAGING" ] || die "staging directory does not exist: $STAGING"

# --- validate-only mode -----------------------------------------------------
if [ "$VALIDATE_ONLY" = 1 ]; then
	_env_file="$STAGING/etc/gh/trial-revert-env"
	if [ ! -f "$_env_file" ]; then
		die "no etc/gh/trial-revert-env in staging"
	fi
	if validate_revert_env "$_env_file"; then
		printf 'revert env is valid\n'
		exit 0
	else
		die "revert env validation failed"
	fi
fi

# --- required arguments for build mode --------------------------------------
[ -n "$ROOTFS" ] || die "--rootfs is required"
[ -f "$ROOTFS" ] || die "rootfs image does not exist: $ROOTFS"
[ -n "$OUT" ] || die "--out is required"
[ -x "$MKFS_JFFS2" ] || die "mkfs.jffs2 not found at $MKFS_JFFS2 (set MKFS_JFFS2)"

# Default device table.
# The device table is auto-generated from the staging directory contents.
# The example file (scripts/preseed-device-table.example) documents the expected
# ownership/mode but is not used directly because it may reference optional files
# (like MQTT TLS material) that are not present in every staging directory.
DEVICE_TABLE=""

# --- validate staging content -----------------------------------------------
# Check for forbidden paths.
_forbidden_found=""
for _pat in $FORBIDDEN_PATTERNS; do
	if [ -e "$STAGING/$_pat" ]; then
		_forbidden_found="$_forbidden_found $_pat"
	fi
done
# Also check for forbidden patterns as substrings of any path.
_found=$(cd "$STAGING" && find . -type f | sed 's|^\./||' | while read -r _f; do
	for _pat in etc/shadow etc/gh/manager etc/gh/root-txn; do
		case "$_f" in
			$_pat|$_pat/*) printf '%s\n' "$_f"; break ;;
		esac
	done
	# Also refuse OSCommand references and legacy init scripts.
	case "$_f" in
		*OSCommand*) printf '%s\n' "$_f" ;;
		etc/init.d/S[0-9]*) printf '%s\n' "$_f" ;;
	esac
done)
if [ -n "$_found" ]; then
	die "forbidden paths in staging: $_found"
fi
if [ -n "$_forbidden_found" ]; then
	die "forbidden paths in staging:$_forbidden_found"
fi

# Check all files are in the allowlist.
_unexpected=$(cd "$STAGING" && find . -type f | sed 's|^\./||' | while read -r _f; do
	_ok=0
	for _allowed in $ALLOWED_PATHS; do
		if [ "$_f" = "$_allowed" ]; then
			_ok=1
			break
		fi
	done
	if [ "$_ok" -eq 0 ]; then
		printf '%s\n' "$_f"
	fi
done)
if [ -n "$_unexpected" ]; then
	die "unexpected paths in staging (not in allowlist): $_unexpected"
fi

# --- validate trial-state ---------------------------------------------------
_state_file="$STAGING/etc/gh/trial-state"
if [ -f "$_state_file" ]; then
	_state=$(cat "$_state_file")
	if [ "$_state" != "trial" ]; then
		die "trial-state must be 'trial' in the preseed (got '$_state')"
	fi
else
	die "etc/gh/trial-state is required in staging"
fi

# --- validate revert env ----------------------------------------------------
_env_file="$STAGING/etc/gh/trial-revert-env"
if [ ! -f "$_env_file" ]; then
	die "etc/gh/trial-revert-env is required in staging"
fi
if ! validate_revert_env "$_env_file"; then
	die "revert env validation failed"
fi

# --- write trial-window if specified ----------------------------------------
if [ "$WINDOW" != "1800" ] || [ ! -f "$STAGING/etc/gh/trial-window" ]; then
	printf '%s' "$WINDOW" > "$STAGING/etc/gh/trial-window"
fi

# --- generate device table --------------------------------------------------
# Always generate the device table from the staging directory contents.
# This ensures only files that actually exist are referenced.
_AUTO_DEVTABLE=$(mktemp /tmp/opencode/preseed-devtable.XXXXXX)
{
	# Directories first (mindepth 1 excludes . itself).
	# Device table format: name type mode uid gid major minor start inc count
	(cd "$STAGING" && find . -mindepth 1 -type d | sed 's|^\./|/|' | sort) | while read -r _d; do
		printf '%s\td\t755\t0\t0\t-\t-\t-\t-\t-\n' "$_d"
	done
	# Files with ownership based on path.
	(cd "$STAGING" && find . -mindepth 1 -type f | sed 's|^\./|/|' | sort) | while read -r _f; do
		# Determine mode based on path.
		_mode=644
		case "$_f" in
			*/authorized_keys|*/trial-state|*/trial-revert-env|*/trial-window)
				_mode=600 ;;
			*/goheishamon.toml|*/mqtt-tls/*/*.pem|*/mqtt-tls/*/*.key)
				_mode=640 ;;
		esac
		# Determine gid based on path.
		_gid=0
		case "$_f" in
			*/goheishamon.toml|*/mqtt-tls/*)
				_gid=422 ;;  # goheishamon group
		esac
		printf '%s\tf\t%s\t0\t%s\t-\t-\t-\t-\t-\n' "$_f" "$_mode" "$_gid"
	done
} > "$_AUTO_DEVTABLE"
DEVICE_TABLE="$_AUTO_DEVTABLE"

# --- compute overlay capacity -----------------------------------------------
_rootfs_size=$(wc -c < "$ROOTFS")
# Align up to erase block boundary.
_aligned=$(( (_rootfs_size + ERASE_BLOCK - 1) / ERASE_BLOCK * ERASE_BLOCK ))
_capacity=$((PARTITION_SIZE - _aligned))
if [ "$_capacity" -le 0 ]; then
	die "rootfs image ($_rootfs_size bytes) exceeds partition size ($PARTITION_SIZE bytes)"
fi
printf 'rootfs: %d bytes, aligned: %d, overlay capacity: %d bytes (%d erase blocks)\n' \
	"$_rootfs_size" "$_aligned" "$_capacity" "$((_capacity / ERASE_BLOCK))"

# --- build the jffs2 image --------------------------------------------------
_tmp_out="${OUT}.tmp"
rm -f "$_tmp_out"

"$MKFS_JFFS2" -b -e "$ERASE_BLOCK" -s "$PAGE_SIZE" -q \
	-r "$STAGING" -D "$DEVICE_TABLE" -o "$_tmp_out" || die "mkfs.jffs2 failed"

# Note: mkfs.jffs2 produces images with native or target endianness depending
# on the build. On this host with mtd-utils 2.3.1, the output is big-endian
# (magic bytes 19 85), matching the MIPS BE target. If the output were LE,
# the caller would need jffs2dump -e to convert before writing to flash.

# Check size against capacity.
_out_size=$(wc -c < "$_tmp_out")
if [ "$_out_size" -gt "$_capacity" ]; then
	rm -f "$_tmp_out"
	die "produced image ($_out_size bytes) exceeds overlay capacity ($_capacity bytes)"
fi

mv -f "$_tmp_out" "$OUT"
printf 'built: %s (%d bytes)\n' "$OUT" "$_out_size"

# --- verify with jffs2dump --------------------------------------------------
if [ -x "$JFFS2DUMP" ]; then
	printf '\njffs2dump summary:\n'
	# Detect whether the output is BE or LE by checking the magic bytes.
	_jffs2_magic=$(od -An -tx1 -N2 "$OUT" | tr -d ' \n')
	_dump_endian="-b"  # JFFS2 magic 0x1985 as bytes 19 85 = big-endian.
	[ "$_jffs2_magic" = "8519" ] && _dump_endian="-l"
	_dump=$("$JFFS2DUMP" -c $_dump_endian "$OUT" 2>&1) || true
	_nodes=$(printf '%s' "$_dump" | grep -cE '^\s+(Cleanmarker|Dirent|Data|Inode)' || true)
	printf 'jffs2dump verification: nodes=%s\n' "${_nodes:-0}"
	# List Dirent entries to show file names.
	printf '%s\n' "$_dump" | grep -E 'Dirent' | head -20 || true
	printf 'end of summary\n\n'
else
	printf 'jffs2dump not found at %s; skipping verification\n' "$JFFS2DUMP"
fi

printf 'preseed overlay built successfully\n'

# Cleanup auto-generated device table.
[ -n "$_AUTO_DEVTABLE" ] && [ -f "$_AUTO_DEVTABLE" ] && rm -f "$_AUTO_DEVTABLE"
