#!/bin/ash
# gh_trial_gate.sh — firmware boot-trial gate (§5 of docs/v2-rc4-combined-plan.md).
#
# Fail-safe direction: if the trial is not committed within the window, point
# the u-boot env at the other rootfs slot and reboot. Which slot that is comes
# from the kernel command line (resolve_revert_target): after the first
# cutover it is 1.2.0 on slot 2, after a v2-to-v2 base update it is the
# previous v2 slot (docs/cz-taw1b-ab-base-update.md).
#
# Started as S01ghm-trial-gate, before every service that could hang.
# Independent of the manager, collector, and all other services.
#
# State machine:
#   /etc/gh/trial-state contains exactly "committed" -> exit 0 (disarmed).
#   /etc/gh/trial-state absent AND no captured /rom/etc/gh/trial-revert-env AND
#     /rom is visible -> a factory install; the cutover preseed and base-preseed
#     both write "trial", and a cutover image also carries the captured env.
#       - Used before (used_before: an identity, manager state, any other file of
#         ours, or an SSH key): exit 0, no trial was ever armed. It is an install
#         of an older release, or a private image with its owner's key in it.
#       - A blank overlay: its first boot. trial-state becomes "factory" and it is
#         ARMED for FACTORY_WINDOW. The first console sign-in commits it
#         (goheishamon-manager base-commit-factory).
#   "factory" -> ARMED again after a reboot, with a full window.
#   Anything else (present but not "committed", unreadable, a symlink, or absent
#     on a cutover image) -> ARMED.
#
# While armed it publishes ${GH_TRIAL_GATE_STATUS:-/tmp/gh-trial-gate.status},
# one line "armed DEADLINE_UPTIME_S WINDOW_S REVERT_VALID" ("factory ..." for a
# factory install's trial), for the console's countdown (goheishamon-manager
# base-status reads it as root, and the sign-in page reads the factory one). It is
# removed when the trial disarms. Nothing reads it back into this script.
#
# Armed behavior:
#   1. Read window from /etc/gh/trial-window (default 1800, validate 60..86400).
#   2. Resolve the revert target (resolve_revert_target): the captured env in
#      /rom/etc/gh/trial-revert-env (two lines: bootcmd=... bootargs=...) when
#      it names the other slot, else this script's own constants for the other
#      slot. Never the booted slot, never anything from the overlay.
#   3. STRICT validation of the revert env before any fw_setenv.
#   4. Poll every 5s: if state becomes "committed" -> exit 0.
#   5. Deadline reached -> fw_setenv -s -, verify readback, reboot. A factory
#      install first has gh_base_slot.sh prove that the other slot boots, and
#      stays here if it does not.
#
# This script never trusts overlay bytes as code. It reads only its own marker
# and the captured env strings stored in root-only locations.

# --- constants ---------------------------------------------------------------
TRIAL_STATE_FILE="${GH_TRIAL_STATE_DIR:-/etc/gh}/trial-state"
TRIAL_WINDOW_FILE="${GH_TRIAL_STATE_DIR:-/etc/gh}/trial-window"
TRIAL_REVERT_ENV_FILE="${GH_TRIAL_ROM_DIR:-/rom/etc/gh}/trial-revert-env"
GATE_STATUS_FILE="${GH_TRIAL_GATE_STATUS:-/tmp/gh-trial-gate.status}"
PROC_UPTIME="${GH_PROC_UPTIME:-/proc/uptime}"
SSH_DIR="${GH_SSH_DIR:-/etc/dropbear}"
BASE_SLOT="${GH_BASE_SLOT:-/usr/bin/gh_base_slot.sh}"
# How often this slot sent the device back at the end of a factory trial.
RETURNS_FILE="${GH_TRIAL_STATE_DIR:-/etc/gh}/trial-returns"

DEFAULT_WINDOW=1800
MIN_WINDOW=60
MAX_WINDOW=86400
FACTORY_WINDOW="${GH_TRIAL_FACTORY_WINDOW:-3600}"
# Two sides that both wait for a first sign-in would send the device back and
# forth for ever. After this many returns a slot stops doing so.
MAX_RETURNS=3
POLL_INTERVAL=${GH_TRIAL_POLL_INTERVAL:-5}
RETRY_INTERVAL=30
# Retries once the environment block refuses a write. Zero (the device default)
# means never stop trying: a device that cannot be moved back to vendor firmware
# is worse off than one that keeps trying, and a commit that lands later still
# disarms it. The factory check bounds it so the path terminates.
RETRY_LIMIT=${GH_TRIAL_RETRY_LIMIT:-0}

# Expected bootcmd values (the only two valid kernel entry points).
VALID_BOOTCMD_1="bootm 0x9fD10000"
VALID_BOOTCMD_2="bootm 0x9fE80000"

# Expected bootargs prefix and required substrings.
BOOTARGS_PREFIX="board=CUS531 console=ttyS0,115200 mtdparts=spi0.0:"
BOOTARGS_REQUIRED_ROOTFS="rootfstype=squashfs,jffs2"
# The full partition size sequence that must appear in bootargs.
BOOTARGS_REQUIRED_SIZES="256k.*64k.*6464k.*6464k.*64k.*64k.*1472k.*1472k.*64k"

# fw_env.config validation (fail-closed before any fw_setenv/fw_printenv).
# Canonical config in immutable squashfs; view in overlay.
FW_ENV_CANONICAL="${GH_FW_ENV_CANONICAL:-/rom/etc/fw_env.config}"
FW_ENV_CONFIG="${GH_FW_ENV_CONFIG:-/etc/fw_env.config}"
FW_ENV_DEVICE="${GH_FW_ENV_DEVICE:-/dev/mtd1}"
FW_ENV_SIZE="${GH_FW_ENV_SIZE:-65536}"
FW_ENV_ERASE="${GH_FW_ENV_ERASE:-65536}"
# Volatile flash exclusion lock (prevents late commit after flash work starts).
FLASH_LOCK="${GH_FLASH_LOCK:-/tmp/gh-trial-gate-flash.lock}"

# The booted slot. This kernel mounts the mtd NAMED "rootfs"; which of the two
# 6464k partitions carries that name is the slot. The pair is the whole truth:
# kernel1 and kernel2 are byte-identical, so bootcmd does not decide the root.
PROC_CMDLINE="${GH_PROC_CMDLINE:-/proc/cmdline}"
PROC_MTD="${GH_PROC_MTD:-/proc/mtd}"
MTD_DEV_DIR="${GH_MTD_DEV_DIR:-/dev}"
SLOT_PAIR_1="6464k(rootfs),6464k(rootfs2)"
SLOT_PAIR_2="6464k(rootfs1),6464k(rootfs)"
# The canonical env of each slot, the same strings scripts/cutover-boot-select.sh
# writes and the vendor fwupdate uses. Part of the immutable squashfs.
CANON_BOOTCMD_1="$VALID_BOOTCMD_1"
CANON_BOOTARGS_1="board=CUS531 console=ttyS0,115200 mtdparts=spi0.0:256k(u-boot)ro,64k(u-boot-env),$SLOT_PAIR_1,64k(apl),64k(config),1472k(kernel1),1472k(kernel2),64k(art) rootfstype=squashfs,jffs2 noinitrd"
CANON_BOOTCMD_2="$VALID_BOOTCMD_2"
CANON_BOOTARGS_2="board=CUS531 console=ttyS0,115200 mtdparts=spi0.0:256k(u-boot)ro,64k(u-boot-env),$SLOT_PAIR_2,64k(apl),64k(config),1472k(kernel1),1472k(kernel2),64k(art) rootfstype=squashfs,jffs2 noinitrd"

log() {
	logger -t gh_trial_gate "$1" 2>/dev/null
}

# --- validate fw_env prerequisites -------------------------------------------
# Fail-closed validation before any fw_setenv/fw_printenv call. The standard
# uboot-envtools always read from /etc/fw_env.config (no explicit config path
# option). This function verifies:
#   1. /etc/fw_env.config is byte-identical to /rom/etc/fw_env.config (exact equality).
#   2. Live MTD geometry from sysfs matches expected device/size/erase.
#   3. /dev/mtd1 is a char device matching sysfs dev number.
#   4. /var points to /tmp, /tmp is tmpfs, create /tmp/lock if needed.
# If any check fails, the gate refuses to call fw_setenv/fw_printenv.
validate_fw_env_prerequisites() {
	# 1. Exact equality: /etc/fw_env.config must be byte-identical to canonical.
	if [ ! -f "$FW_ENV_CANONICAL" ]; then
		log "refuse: canonical fw_env.config missing: $FW_ENV_CANONICAL"
		return 1
	fi
	if [ ! -f "$FW_ENV_CONFIG" ]; then
		log "refuse: fw_env.config missing: $FW_ENV_CONFIG"
		return 1
	fi
	if [ -L "$FW_ENV_CONFIG" ]; then
		log "refuse: fw_env.config is a symlink: $FW_ENV_CONFIG"
		return 1
	fi
	if ! cmp -s "$FW_ENV_CANONICAL" "$FW_ENV_CONFIG"; then
		log "refuse: fw_env.config differs from canonical $FW_ENV_CANONICAL"
		return 1
	fi

	# 2. Live MTD geometry from sysfs.
	_mtd_sysfs="${GH_MTD_SYSFS:-/sys/class/mtd}/mtd1"
	if [ ! -d "$_mtd_sysfs" ]; then
		log "refuse: sysfs mtd1 directory missing: $_mtd_sysfs"
		return 1
	fi

	# Name must be "u-boot-env".
	_mtd_name=$(cat "$_mtd_sysfs/name" 2>/dev/null | tr -d ' \n')
	if [ "$_mtd_name" != "u-boot-env" ]; then
		log "refuse: mtd1 name is '$_mtd_name', expected 'u-boot-env'"
		return 1
	fi

	# Size must match expected.
	_mtd_size=$(cat "$_mtd_sysfs/size" 2>/dev/null | tr -d ' \n')
	if [ "$_mtd_size" != "$FW_ENV_SIZE" ]; then
		log "refuse: mtd1 size is $_mtd_size, expected $FW_ENV_SIZE"
		return 1
	fi

	# Erase size must match expected.
	_mtd_erase=$(cat "$_mtd_sysfs/erasesize" 2>/dev/null | tr -d ' \n')
	if [ "$_mtd_erase" != "$FW_ENV_ERASE" ]; then
		log "refuse: mtd1 erasesize is $_mtd_erase, expected $FW_ENV_ERASE"
		return 1
	fi

	# 3. Char node validation: /dev/mtd1 must be a char device matching sysfs dev.
	# This check can be skipped in tests via GH_FW_ENV_SKIP_CHAR_CHECK.
	if [ -z "${GH_FW_ENV_SKIP_CHAR_CHECK:-}" ]; then
		if [ ! -c "$FW_ENV_DEVICE" ]; then
			log "refuse: $FW_ENV_DEVICE is not a char device"
			return 1
		fi

		# Read sysfs dev number (major:minor).
		_mtd_dev=$(cat "$_mtd_sysfs/dev" 2>/dev/null | tr -d ' \n')
		if [ -z "$_mtd_dev" ]; then
			log "refuse: cannot read sysfs dev for mtd1"
			return 1
		fi

		# Read actual device major:minor from ls -l.
		# BusyBox 1.19.4 format: crw-r--r-- 1 root root 90,   2 Jan 1 1970 /dev/mtd1
		# Field 5 is "90," (major with comma), field 6 is "2" (minor).
		# Extract major (strip trailing comma) and minor, format as "major:minor".
		_actual_dev=$(ls -l "$FW_ENV_DEVICE" 2>/dev/null | awk '{m=$5; sub(/,$/,"",m); printf "%s:%s", m, $6}')
		if [ "$_actual_dev" != "$_mtd_dev" ]; then
			log "refuse: $FW_ENV_DEVICE dev is $_actual_dev, sysfs says $_mtd_dev"
			return 1
		fi
	fi

	# 4. RAM lock resolution: /var must point to /tmp, /tmp must be tmpfs.
	# Verify /var is a symlink to /tmp or similar.
	_var_path="${GH_VAR_PATH:-/var}"
	_var_target=$(readlink "$_var_path" 2>/dev/null)
	if [ "$_var_target" != "/tmp" ] && [ "$_var_target" != "tmp" ]; then
		log "refuse: /var is not a symlink to /tmp (target: $_var_target)"
		return 1
	fi

	# Verify /tmp is tmpfs via /proc/mounts (configurable for testing).
	_proc_mounts="${GH_PROC_MOUNTS:-/proc/mounts}"
	if ! grep -q '^tmpfs /tmp tmpfs' "$_proc_mounts" 2>/dev/null; then
		log "refuse: /tmp is not tmpfs"
		return 1
	fi

	# Create /tmp/lock if it doesn't exist.
	_lock_dir="/tmp/lock"
	if [ ! -d "$_lock_dir" ]; then
		if ! mkdir -p "$_lock_dir" 2>/dev/null; then
			log "refuse: cannot create $_lock_dir"
			return 1
		fi
		if ! chmod 0755 "$_lock_dir" 2>/dev/null; then
			log "refuse: cannot chmod $_lock_dir"
			return 1
		fi
	fi

	# Verify lock directory is writable.
	if [ ! -w "$_lock_dir" ]; then
		log "refuse: lock directory is not writable: $_lock_dir"
		return 1
	fi

	return 0
}

# --- validate revert env -----------------------------------------------------
# The single source of truth for the revert-env rules. The preseed builder
# (scripts/build-preseed-overlay.sh) invokes this script with --validate-env
# so the image it builds can never pass rules the gate itself would refuse.
#
# The revert env file must contain exactly two lines:
#   bootcmd=<value>
#   bootargs=<value>
# (in either order, one per line).
validate_revert_env() {
	_file="$1"
	if [ ! -f "$_file" ] || [ -L "$_file" ] || [ ! -r "$_file" ]; then
		log "refuse: revert env file missing or unreadable: $_file"
		return 1
	fi

	_size=$(wc -c < "$_file") || return 1
	[ "$_size" -gt 0 ] && [ "$_size" -le 4096 ] || return 1
	_bootcmd=""
	_bootargs=""
	_linecount=0

	while IFS= read -r _line || [ -n "$_line" ]; do
		# Skip empty lines
		[ -z "$_line" ] && continue
		_linecount=$((_linecount + 1))
		case "$_line" in
			bootcmd=*)
				[ -z "$_bootcmd" ] || return 1
				_bootcmd="${_line#bootcmd=}"
				;;
			bootargs=*)
				[ -z "$_bootargs" ] || return 1
				_bootargs="${_line#bootargs=}"
				;;
			*)
				log "refuse: revert env has unexpected line: $_line"
				return 1
				;;
		esac
	done < "$_file"

	[ "$_linecount" -eq 2 ] || return 1
	# Both must be present.
	if [ -z "$_bootcmd" ]; then
		log "refuse: revert env missing bootcmd"
		return 1
	fi
	if [ -z "$_bootargs" ]; then
		log "refuse: revert env missing bootargs"
		return 1
	fi

	# Validate bootcmd: must be exactly one of the two valid values.
	if [ "$_bootcmd" != "$VALID_BOOTCMD_1" ] && [ "$_bootcmd" != "$VALID_BOOTCMD_2" ]; then
		log "refuse: bootcmd '$_bootcmd' is not a valid kernel entry point"
		return 1
	fi

	# Validate bootargs: must start with the expected prefix.
	case "$_bootargs" in
		"$BOOTARGS_PREFIX"*) ;;
		*)
			log "refuse: bootargs does not start with expected prefix"
			return 1
			;;
	esac

	# Must contain rootfstype=squashfs,jffs2.
	case "$_bootargs" in
		*"$BOOTARGS_REQUIRED_ROOTFS"*) ;;
		*)
			log "refuse: bootargs missing rootfstype=squashfs,jffs2"
			return 1
			;;
	esac

	# Must contain the full partition size sequence.
	if ! printf '%s' "$_bootargs" | grep -qE "$BOOTARGS_REQUIRED_SIZES"; then
		log "refuse: bootargs missing expected partition size sequence"
		return 1
	fi

	# Export validated values via global variables.
	VALIDATED_BOOTCMD="$_bootcmd"
	VALIDATED_BOOTARGS="$_bootargs"
	return 0
}

# Which slot a bootargs string mounts: 1, 2, or empty when it names neither pair.
slot_of_bootargs() {
	case "$1" in
		*"$SLOT_PAIR_1"*) printf '1' ;;
		*"$SLOT_PAIR_2"*) printf '2' ;;
	esac
}

# The slot this boot runs from: 1, 2, or empty when the command line says neither.
booted_slot() {
	[ -f "$PROC_CMDLINE" ] || return 0
	slot_of_bootargs "$(head -c 4096 "$PROC_CMDLINE" 2>/dev/null)"
}

# The other slot's rootfs must exist under its current-layout name with the
# slot geometry and start with a squashfs superblock. A slot that does not is
# no revert target: booting it would leave a kernel without a root, which only
# serial or USB recovers. Staying on the trial slot is the better failure.
other_slot_looks_bootable() {
	case "$1" in
		1) _want='"rootfs2"' ;;
		2) _want='"rootfs1"' ;;
		*) return 1 ;;
	esac
	_dev=""
	while read -r _d _size _erase _name; do
		if [ "$_name" = "$_want" ]; then
			[ "$_size" = "00650000" ] && [ "$_erase" = "00010000" ] || {
				log "refuse: $_want has size $_size erase $_erase, not the slot geometry"
				return 1
			}
			_dev=${_d%:}
		fi
	done < "$PROC_MTD"
	case "$_dev" in
		mtd[0-9]|mtd[0-9][0-9]) ;;
		*) log "refuse: no $_want partition in $PROC_MTD"; return 1 ;;
	esac
	if [ "$(head -c 4 "$MTD_DEV_DIR/$_dev" 2>/dev/null)" != "hsqs" ]; then
		log "refuse: $_dev ($_want) does not start with a squashfs superblock"
		return 1
	fi
	return 0
}

# Sets VALIDATED_BOOTCMD, VALIDATED_BOOTARGS and REVERT_TARGET, or returns 1.
#   - Booted slot unknown: the captured env, validated, exactly as before.
#   - Captured env present: it must validate. If it names the other slot it is
#     used (the first cutover: 1.2.0 on slot 2). If it names the booted slot
#     (a private image that was written into the other slot by a base update),
#     reverting to it would reboot into this same trial: the other slot's
#     canonical env is used instead.
#   - No captured env (a generic release image) and the slot is known: the
#     other slot's canonical env, when that slot holds a squashfs.
resolve_revert_target() {
	BOOTED_SLOT=$(booted_slot)
	if [ -e "$TRIAL_REVERT_ENV_FILE" ] || [ -L "$TRIAL_REVERT_ENV_FILE" ] || [ -z "$BOOTED_SLOT" ]; then
		validate_revert_env "$TRIAL_REVERT_ENV_FILE" || return 1
		_env_slot=$(slot_of_bootargs "$VALIDATED_BOOTARGS")
		if [ -z "$BOOTED_SLOT" ] || [ -z "$_env_slot" ]; then
			REVERT_TARGET="the captured env"
			return 0
		fi
		if [ "$_env_slot" != "$BOOTED_SLOT" ]; then
			REVERT_TARGET="slot $_env_slot (captured env)"
			return 0
		fi
		log "captured env names the booted slot $BOOTED_SLOT; using the other slot's canonical env"
	fi
	if [ "$BOOTED_SLOT" = 1 ]; then _other=2; else _other=1; fi
	other_slot_looks_bootable "$BOOTED_SLOT" || return 1
	if [ "$_other" = 1 ]; then
		VALIDATED_BOOTCMD="$CANON_BOOTCMD_1"
		VALIDATED_BOOTARGS="$CANON_BOOTARGS_1"
	else
		VALIDATED_BOOTCMD="$CANON_BOOTCMD_2"
		VALIDATED_BOOTARGS="$CANON_BOOTARGS_2"
	fi
	REVERT_TARGET="slot $_other"
	return 0
}

# Host-side validation mode: no root needed, no state touched, no writes.
if [ "${1:-}" = "--validate-env" ]; then
	[ -n "${2:-}" ] || exit 2
	if validate_revert_env "$2"; then
		exit 0
	fi
	exit 1
fi

# The environment-write prerequisites alone, for gh_base_slot.sh: no writes to
# flash, no state touched.
if [ "${1:-}" = "--check-fw-env" ]; then
	if validate_fw_env_prerequisites; then
		exit 0
	fi
	exit 1
fi

# --- root guard --------------------------------------------------------------
if [ "$(id -u)" != "0" ]; then
	log "refuse: not root"
	exit 1
fi

# --- state check -------------------------------------------------------------
read_state() {
	if [ ! -f "$TRIAL_STATE_FILE" ]; then
		return 1
	fi
	if [ ! -r "$TRIAL_STATE_FILE" ]; then
		return 1
	fi
	# Read the whole marker, bounded: anything beyond the exact word (extra
	# lines, trailing garbage) means not committed. Fail-safe direction.
	_val=$(head -c 64 "$TRIAL_STATE_FILE" 2>/dev/null) || return 1
	[ "$_val" = "committed" ] && return 0
	return 1
}

# If already committed, disarm and exit.
if read_state; then
	rm -f "$GATE_STATUS_FILE" 2>/dev/null
	log "disarmed: trial-state is committed"
	exit 0
fi

# True when this overlay is not a first boot: it holds a file of ours that the
# image does not ship (the manager makes its identity on the first boot, and a
# factory reset keeps it), or the SSH server already has a host key or an owner's
# key. A release image ships neither.
used_before() {
	for _f in "$SSH_DIR"/*; do
		[ -s "$_f" ] && return 0
	done
	for _f in "${TRIAL_STATE_FILE%/*}"/* "${TRIAL_STATE_FILE%/*}"/.[!.]*; do
		[ -e "$_f" ] || [ -L "$_f" ] || continue
		[ -e "${TRIAL_REVERT_ENV_FILE%/*}/${_f##*/}" ] || return 0
	done
	return 1
}

# Makes the factory trial durable. Without the file the next boot could not tell
# this device from one that has an owner, so a trial that cannot be recorded is
# not started. The state is in RAM until S95done moves the overlay to flash; a
# power cut before that is simply a first boot again.
start_factory_trial() {
	_tmp="$TRIAL_STATE_FILE.tmp.$$"
	( umask 077; printf 'factory' > "$_tmp" ) && mv -f "$_tmp" "$TRIAL_STATE_FILE" || {
		rm -f "$_tmp"
		return 1
	}
	sync
	[ "$(head -c 64 "$TRIAL_STATE_FILE" 2>/dev/null)" = factory ]
}

# A factory install boots a generic image with no trial-state. /rom must be
# visible (the canonical fw_env.config is in it), or the absence of the captured
# env would prove nothing.
if [ ! -e "$TRIAL_STATE_FILE" ] && [ ! -L "$TRIAL_STATE_FILE" ] &&
	[ ! -e "$TRIAL_REVERT_ENV_FILE" ] && [ ! -L "$TRIAL_REVERT_ENV_FILE" ] &&
	[ -f "$FW_ENV_CANONICAL" ]; then
	rm -f "$GATE_STATUS_FILE" 2>/dev/null
	if used_before; then
		log "disarmed: no trial was ever armed (no trial-state, no captured revert env: factory install)"
		exit 0
	fi
	if ! start_factory_trial; then
		log "CRITICAL: cannot record a factory trial in $TRIAL_STATE_FILE; staying here without one"
		exit 0
	fi
	log "first boot of a factory install: trial started, the first console sign-in keeps this firmware"
fi

FACTORY=0
if [ -f "$TRIAL_STATE_FILE" ] && [ ! -L "$TRIAL_STATE_FILE" ] &&
	[ "$(head -c 64 "$TRIAL_STATE_FILE" 2>/dev/null)" = factory ]; then
	FACTORY=1
fi

returns() {
	_n=$(head -c 8 "$RETURNS_FILE" 2>/dev/null)
	case "$_n" in ''|*[!0-9]*) _n=0 ;; esac
	printf '%s' "$_n"
}

if [ "$FACTORY" = 1 ] && [ "$(returns)" -ge "$MAX_RETURNS" ]; then
	rm -f "$GATE_STATUS_FILE" 2>/dev/null
	log "staying here: this side already went back $(returns) times without a sign-in"
	exit 0
fi

log "armed: trial-state is not committed"

# --- read window -------------------------------------------------------------
read_window() {
	_w=$DEFAULT_WINDOW
	if [ -f "$TRIAL_WINDOW_FILE" ] && [ -r "$TRIAL_WINDOW_FILE" ]; then
		_raw=$(head -n 1 "$TRIAL_WINDOW_FILE" 2>/dev/null) || _raw=""
		case "$_raw" in
			''|*[!0-9]*) _w=$DEFAULT_WINDOW ;;
			*)
				if [ "$_raw" -ge "$MIN_WINDOW" ] && [ "$_raw" -le "$MAX_WINDOW" ]; then
					_w=$_raw
				else
					log "window $_raw out of range $MIN_WINDOW..$MAX_WINDOW, using default $DEFAULT_WINDOW"
					_w=$DEFAULT_WINDOW
				fi
				;;
		esac
	fi
	printf '%s' "$_w"
}

WINDOW=$(read_window)
GATE_WORD=armed
if [ "$FACTORY" = 1 ]; then
	WINDOW=$FACTORY_WINDOW
	GATE_WORD=factory
fi
log "trial window: ${WINDOW}s"

# Validate the revert env at startup. If invalid, we cannot revert, so we
# must not write anything — keep polling and logging loudly.
REVERT_VALID=0
REVERT_TARGET=""
if resolve_revert_target; then
	REVERT_VALID=1
	log "revert env validated: $REVERT_TARGET bootcmd='$VALIDATED_BOOTCMD'"
else
	log "CRITICAL: revert env is invalid or missing; gate CANNOT revert safely"
	log "CRITICAL: will keep polling for commit; will NEVER write invalid env"
fi

# --- deadline tracking -------------------------------------------------------
# Use a simple counter approach: count poll iterations.
# Total polls = WINDOW / POLL_INTERVAL, but never zero: a window shorter than the
# poll interval still has to reach its deadline once.
MAX_POLLS=$((WINDOW / POLL_INTERVAL))
[ "$MAX_POLLS" -lt 1 ] && MAX_POLLS=1
_poll=0

# The countdown the console shows. Best effort: a failure here changes nothing
# about the trial. Written with noclobber to a fresh name and renamed, so a
# file or link someone else left in /tmp is never followed. The deadline is
# fixed the first time, so a later republish does not restart the countdown.
GATE_DEADLINE=""
publish_status() {
	if [ -z "$GATE_DEADLINE" ]; then
		_up=$(head -c 32 "$PROC_UPTIME" 2>/dev/null)
		_up=${_up%%.*}
		case "$_up" in ''|*[!0-9]*) return 0 ;; esac
		GATE_DEADLINE=$((_up + MAX_POLLS * POLL_INTERVAL))
	fi
	_tmp="$GATE_STATUS_FILE.$$"
	rm -f "$_tmp" 2>/dev/null
	if ( set -C; umask 022; printf '%s %s %s %s\n' "$GATE_WORD" "$GATE_DEADLINE" "$WINDOW" "$REVERT_VALID" > "$_tmp" ) 2>/dev/null; then
		mv -f "$_tmp" "$GATE_STATUS_FILE" 2>/dev/null || rm -f "$_tmp" 2>/dev/null
	fi
	return 0
}
publish_status

# --- fw_setenv paired write via -s - -----------------------------------------
# Use fw_setenv -s - for atomic paired write of both bootcmd and bootargs.
# Captures stderr and exit status. Requires clean exact readback.
# NOTE: This function is lock-free. The caller (do_revert) holds the flash lock.
write_env() {
	# Paired write via -s -.
	_stderr=$(printf 'bootcmd %s\nbootargs %s\n' "$VALIDATED_BOOTCMD" "$VALIDATED_BOOTARGS" | \
		fw_setenv -s - 2>&1)
	_rc=$?

	if [ $_rc -ne 0 ]; then
		log "fw_setenv -s - failed (exit $_rc): $_stderr"
		return 1
	fi

	# Check stderr for warnings/errors.
	if [ -n "$_stderr" ]; then
		log "fw_setenv -s - stderr: $_stderr"
		# If stderr contains "CRC" or "error", treat as failure.
		case "$_stderr" in
			*CRC*|*error*|*Error*)
				log "refuse: fw_setenv reported CRC or error"
				return 1
				;;
		esac
	fi

	return 0
}

# Exact readback verification: capture stderr, check exit status, compare exact values.
verify_env() {
	_stderr=""
	_readback_cmd=$(fw_printenv bootcmd 2>"$FLASH_LOCK.stderr")
	_rc=$?
	if [ $_rc -ne 0 ]; then
		_stderr=$(cat "$FLASH_LOCK.stderr" 2>/dev/null)
		log "fw_printenv bootcmd failed (exit $_rc): $_stderr"
		rm -f "$FLASH_LOCK.stderr" 2>/dev/null
		return 1
	fi
	rm -f "$FLASH_LOCK.stderr" 2>/dev/null

	# Extract value after "bootcmd=".
	_readback_cmd=${_readback_cmd#bootcmd=}

	if [ "$_readback_cmd" != "$VALIDATED_BOOTCMD" ]; then
		log "readback mismatch: bootcmd is '$_readback_cmd', expected '$VALIDATED_BOOTCMD'"
		return 1
	fi

	_stderr=""
	_readback_args=$(fw_printenv bootargs 2>"$FLASH_LOCK.stderr")
	_rc=$?
	if [ $_rc -ne 0 ]; then
		_stderr=$(cat "$FLASH_LOCK.stderr" 2>/dev/null)
		log "fw_printenv bootargs failed (exit $_rc): $_stderr"
		rm -f "$FLASH_LOCK.stderr" 2>/dev/null
		return 1
	fi
	rm -f "$FLASH_LOCK.stderr" 2>/dev/null

	_readback_args=${_readback_args#bootargs=}

	if [ "$_readback_args" != "$VALIDATED_BOOTARGS" ]; then
		log "readback mismatch: bootargs does not match expected"
		return 1
	fi

	return 0
}

do_revert() {
	if [ "$REVERT_VALID" -ne 1 ]; then
		log "CRITICAL: cannot revert — revert env was never valid"
		return 1
	fi

	# Fail-closed: validate fw_env prerequisites before any fw_setenv/fw_printenv.
	if ! validate_fw_env_prerequisites; then
		log "CRITICAL: fw_env prerequisites validation failed; cannot revert safely"
		return 1
	fi

	log "deadline reached: reverting to $REVERT_TARGET (bootcmd='$VALIDATED_BOOTCMD')"

	# Acquire flash lock ONCE using mkdir (POSIX-atomic) to prevent late commit.
	# mkdir is atomic: if it succeeds, we have exclusive access; if it fails,
	# someone else holds the lock.
	if ! mkdir "$FLASH_LOCK" 2>/dev/null; then
		# Lock acquisition failed. Check if commit landed.
		if read_state; then
			log "state became committed; cannot acquire lock but disarming"
			exit 0
		fi
		log "refuse: cannot acquire flash lock $FLASH_LOCK (already held by commit)"
		return 1
	fi
	# Store PID inside the lock directory for debugging. Because the lock dir
	# is non-empty, every release path must use rm -rf, not rmdir.
	printf '%s\n' "$$" > "$FLASH_LOCK/pid" 2>/dev/null

	# CRITICAL: After acquiring the lock, re-check state. A commit may have
	# landed between the deadline check and lock acquisition. If committed,
	# release the lock and disarm.
	if read_state; then
		log "state became committed during lock acquisition; disarming"
		rm -rf "$FLASH_LOCK" 2>/dev/null
		exit 0
	fi

	_write_ok=0
	_retries=0
	while [ $_write_ok -eq 0 ]; do
		if write_env; then
			_write_ok=1
			break
		fi

		# Re-validate prerequisites before retry.
		if ! validate_fw_env_prerequisites; then
			log "CRITICAL: prerequisites failed during retry; giving up"
			rm -rf "$FLASH_LOCK" 2>/dev/null
			return 1
		fi

		# Re-check state: maybe committed while we were retrying.
		if read_state; then
			log "state became committed during retry; disarming"
			rm -rf "$FLASH_LOCK" 2>/dev/null
			exit 0
		fi

		_retries=$((_retries + 1))
		if [ "$RETRY_LIMIT" -gt 0 ] && [ "$_retries" -ge "$RETRY_LIMIT" ]; then
			log "CRITICAL: giving up after $_retries retries; the environment block is not writable"
			rm -rf "$FLASH_LOCK" 2>/dev/null
			return 1
		fi
		log "CRITICAL: fw_setenv failed; retrying in ${RETRY_INTERVAL}s (attempt $_retries)"
		sleep "$RETRY_INTERVAL"
	done

	# Verify readback. A mismatch may be transient (env block mid-wear); retry
	# the write+verify a bounded number of times. Never reboot on a mismatch:
	# an unverified environment could name a corrupt kernel entry point.
	_verify_attempt=0
	while ! verify_env; do
		_verify_attempt=$((_verify_attempt + 1))
		if [ "$_verify_attempt" -ge 3 ]; then
			log "CRITICAL: fw_setenv readback verification failed after $_verify_attempt attempts; not rebooting"
			rm -rf "$FLASH_LOCK" 2>/dev/null
			return 1
		fi
		log "readback mismatch; rewriting (attempt $_verify_attempt/3)"

		# Re-validate prerequisites before rewrite.
		if ! validate_fw_env_prerequisites; then
			log "CRITICAL: prerequisites failed during verify retry; giving up"
			rm -rf "$FLASH_LOCK" 2>/dev/null
			return 1
		fi

		if ! write_env; then
			log "CRITICAL: rewrite after readback mismatch failed"
			rm -rf "$FLASH_LOCK" 2>/dev/null
			return 1
		fi
	done

	log "revert env written and verified; rebooting"
	reboot
	# If reboot returned (test stub), exit 0: the revert was successful.
	# In production, reboot never returns. In tests, we exit 0 to indicate
	# success.
	# NOTE: Lock is intentionally NOT released here. It survives until reboot
	# to prevent any late commit during the reboot sequence.
	exit 0
}

# --- main poll loop ----------------------------------------------------------
while [ "$_poll" -lt "$MAX_POLLS" ]; do
	sleep "$POLL_INTERVAL"
	_poll=$((_poll + 1))

	# Check state.
	if read_state; then
		rm -f "$GATE_STATUS_FILE" 2>/dev/null
		log "disarmed at poll $_poll/$MAX_POLLS: trial-state is committed"
		exit 0
	fi

	# Recheck immutable path if /rom was not yet visible; never use overlay metadata.
	if [ "$REVERT_VALID" -ne 1 ]; then
		if resolve_revert_target; then
			REVERT_VALID=1
			log "revert env now valid after re-check: $REVERT_TARGET"
			publish_status
		fi
	fi
done

# Deadline reached.
log "deadline reached after $MAX_POLLS polls ($(( MAX_POLLS * POLL_INTERVAL ))s)"
if [ "$FACTORY" = 1 ]; then
	# A person may be watching the countdown: from here it has no meaning.
	rm -f "$GATE_STATUS_FILE" 2>/dev/null
	# The checks of the three-button switch: the rootfs, the kernel's CRCs and the
	# interrupted-write marker. A dead side is worse than one without an owner.
	if ! _why=$("$BASE_SLOT" check-other 2>&1); then
		log "CRITICAL: staying here without an owner; the other side does not look able to start: $_why"
		exit 1
	fi
	# Best effort: losing the count costs a retry, not going back costs a lockout.
	printf '%s' $(($(returns) + 1)) > "$RETURNS_FILE" 2>/dev/null
	sync
fi
do_revert
