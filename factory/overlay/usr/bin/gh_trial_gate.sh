#!/bin/ash
# gh_trial_gate.sh — firmware boot-trial gate (§5 of docs/v2-rc4-combined-plan.md).
#
# Fail-safe direction: if the trial is not committed within the window, revert
# the u-boot env to the captured 1.2.0 bootcmd/bootargs and reboot.
#
# Started as S01ghm-trial-gate, before every service that could hang.
# Independent of the manager, collector, and all other services.
#
# State machine:
#   /etc/gh/trial-state contains exactly "committed" -> exit 0 (disarmed).
#   Anything else (missing, unreadable, wrong content) -> ARMED.
#
# Armed behavior:
#   1. Read window from /etc/gh/trial-window (default 1800, validate 60..86400).
#   2. Read revert env from /rom/etc/gh/trial-revert-env (two lines: bootcmd=... bootargs=...).
#   3. STRICT validation of the revert env before any fw_setenv.
#   4. Poll every 5s: if state becomes "committed" -> exit 0.
#   5. Deadline reached -> fw_setenv, verify readback, reboot.
#
# This script never trusts overlay bytes as code. It reads only its own marker
# and the captured env strings stored in root-only locations.

# --- constants ---------------------------------------------------------------
TRIAL_STATE_FILE="${GH_TRIAL_STATE_DIR:-/etc/gh}/trial-state"
TRIAL_WINDOW_FILE="${GH_TRIAL_STATE_DIR:-/etc/gh}/trial-window"
TRIAL_REVERT_ENV_FILE="${GH_TRIAL_ROM_DIR:-/rom/etc/gh}/trial-revert-env"

DEFAULT_WINDOW=1800
MIN_WINDOW=60
MAX_WINDOW=86400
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
FW_ENV_CONFIG="${GH_FW_ENV_CONFIG:-/etc/fw_env.config}"
FW_ENV_DEVICE="${GH_FW_ENV_DEVICE:-/dev/mtd1}"
FW_ENV_OFFSET="${GH_FW_ENV_OFFSET:-0x0}"
FW_ENV_SIZE="${GH_FW_ENV_SIZE:-0x10000}"
FW_ENV_SECSIZE="${GH_FW_ENV_SECSIZE:-0x10000}"
LOCK_DIR="${GH_FW_ENV_LOCK_DIR:-/var/lock}"

log() {
	logger -t gh_trial_gate "$1" 2>/dev/null
}

# --- validate fw_env prerequisites -------------------------------------------
# Fail-closed validation before any fw_setenv/fw_printenv call. The standard
# uboot-envtools always read from /etc/fw_env.config (no explicit config path
# option). This function verifies:
#   1. /etc/fw_env.config exists and contains exactly one valid line.
#   2. The line matches the expected device, offset, envsize, and secsize.
#   3. /dev/mtd1 exists and is named "u-boot-env" in /sys/class/mtd/mtd1/name.
#   4. /var/lock exists and is writable (fw_setenv needs it for fw_setenv.lock).
# If any check fails, the gate refuses to call fw_setenv/fw_printenv.
validate_fw_env_prerequisites() {
	# 1. Verify /etc/fw_env.config exists and is a regular file.
	if [ ! -f "$FW_ENV_CONFIG" ]; then
		log "refuse: fw_env.config missing: $FW_ENV_CONFIG"
		return 1
	fi
	if [ -L "$FW_ENV_CONFIG" ]; then
		log "refuse: fw_env.config is a symlink: $FW_ENV_CONFIG"
		return 1
	fi
	if [ ! -r "$FW_ENV_CONFIG" ]; then
		log "refuse: fw_env.config unreadable: $FW_ENV_CONFIG"
		return 1
	fi

	# 2. Read and validate the config content. Must be exactly one non-comment line.
	_line=""
	_linecount=0
	while IFS= read -r _l || [ -n "$_l" ]; do
		case "$_l" in
			'#'*|'') continue ;;
		esac
		_linecount=$((_linecount + 1))
		if [ "$_linecount" -eq 1 ]; then
			_line="$_l"
		fi
	done < "$FW_ENV_CONFIG"

	if [ "$_linecount" -eq 0 ]; then
		log "refuse: fw_env.config is empty"
		return 1
	fi
	if [ "$_linecount" -gt 1 ]; then
		log "refuse: fw_env.config has $_linecount lines (expected exactly 1)"
		return 1
	fi

	# Parse the four fields: device offset envsize secsize [numsec]
	set -- $_line
	_dev="$1"
	_off="$2"
	_env="$3"
	_sec="$4"

	if [ -z "$_dev" ] || [ -z "$_off" ] || [ -z "$_env" ] || [ -z "$_sec" ]; then
		log "refuse: fw_env.config has fewer than 4 fields"
		return 1
	fi

	# Validate against expected values.
	if [ "$_dev" != "$FW_ENV_DEVICE" ]; then
		log "refuse: fw_env.config device is $_dev, expected $FW_ENV_DEVICE"
		return 1
	fi
	if [ "$_off" != "$FW_ENV_OFFSET" ]; then
		log "refuse: fw_env.config offset is $_off, expected $FW_ENV_OFFSET"
		return 1
	fi
	if [ "$_env" != "$FW_ENV_SIZE" ]; then
		log "refuse: fw_env.config envsize is $_env, expected $FW_ENV_SIZE"
		return 1
	fi
	if [ "$_sec" != "$FW_ENV_SECSIZE" ]; then
		log "refuse: fw_env.config secsize is $_sec, expected $FW_ENV_SECSIZE"
		return 1
	fi

	# 3. Verify /dev/mtd1 exists.
	if [ ! -e "$FW_ENV_DEVICE" ]; then
		log "refuse: device does not exist: $FW_ENV_DEVICE"
		return 1
	fi

	# 4. Verify /dev/mtd1 is named "u-boot-env" in /sys/class/mtd/mtd1/name.
	_mtd_name_file="/sys/class/mtd/mtd1/name"
	if [ -f "$_mtd_name_file" ]; then
		_mtd_name=$(cat "$_mtd_name_file" 2>/dev/null | tr -d ' \n')
		if [ "$_mtd_name" != "u-boot-env" ]; then
			log "refuse: mtd1 name is '$_mtd_name', expected 'u-boot-env'"
			return 1
		fi
	else
		log "warning: cannot verify mtd1 name (sysfs not available); proceeding with config validation only"
	fi

	# 5. Verify /var/lock exists and is writable.
	if [ ! -d "$LOCK_DIR" ]; then
		log "refuse: lock directory does not exist: $LOCK_DIR"
		return 1
	fi
	if [ ! -w "$LOCK_DIR" ]; then
		log "refuse: lock directory is not writable: $LOCK_DIR"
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

# Host-side validation mode: no root needed, no state touched, no writes.
if [ "${1:-}" = "--validate-env" ]; then
	[ -n "${2:-}" ] || exit 2
	if validate_revert_env "$2"; then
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
	log "disarmed: trial-state is committed"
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
log "trial window: ${WINDOW}s"

# Validate the revert env at startup. If invalid, we cannot revert, so we
# must not write anything — keep polling and logging loudly.
REVERT_VALID=0
if validate_revert_env "$TRIAL_REVERT_ENV_FILE"; then
	REVERT_VALID=1
	log "revert env validated: bootcmd='$VALIDATED_BOOTCMD'"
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

# --- fw_setenv with bounded retries ------------------------------------------
write_env() {
	_rc=1
	_attempt=0
	_max_attempts=3
	while [ "$_attempt" -lt "$_max_attempts" ]; do
		_attempt=$((_attempt + 1))
		# Write bootcmd
		if ! fw_setenv bootcmd "$VALIDATED_BOOTCMD" 2>/dev/null; then
			log "fw_setenv bootcmd failed (attempt $_attempt/$_max_attempts)"
			continue
		fi
		# Write bootargs
		if ! fw_setenv bootargs "$VALIDATED_BOOTARGS" 2>/dev/null; then
			log "fw_setenv bootargs failed (attempt $_attempt/$_max_attempts)"
			continue
		fi
		_rc=0
		break
	done
	return $_rc
}

verify_env() {
	_readback_cmd=$(fw_printenv bootcmd 2>/dev/null | sed 's/^bootcmd=//')
	_readback_args=$(fw_printenv bootargs 2>/dev/null | sed 's/^bootargs=//')
	if [ "$_readback_cmd" != "$VALIDATED_BOOTCMD" ]; then
		log "readback mismatch: bootcmd is '$_readback_cmd', expected '$VALIDATED_BOOTCMD'"
		return 1
	fi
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

	log "deadline reached: reverting to 1.2.0 (bootcmd='$VALIDATED_BOOTCMD')"

	if ! write_env; then
		log "CRITICAL: fw_setenv failed after $_max_attempts attempts; retrying every ${RETRY_INTERVAL}s"
		_retries=0
		while true; do
			sleep "$RETRY_INTERVAL"
			# Re-check state: maybe committed while we were retrying.
			if read_state; then
				log "state became committed during retry; disarming"
				exit 0
			fi
			if write_env; then
				log "fw_setenv succeeded after retry"
				break
			fi
			_retries=$((_retries + 1))
			if [ "$RETRY_LIMIT" -gt 0 ] && [ "$_retries" -ge "$RETRY_LIMIT" ]; then
				log "CRITICAL: giving up after $_retries retries; the environment block is not writable"
				return 1
			fi
			log "CRITICAL: fw_setenv still failing; retrying in ${RETRY_INTERVAL}s"
		done
	fi

	# Verify readback. A mismatch may be transient (env block mid-wear); retry
	# the write+verify a bounded number of times. Never reboot on a mismatch:
	# an unverified environment could name a corrupt kernel entry point.
	_verify_attempt=0
	while ! verify_env; do
		_verify_attempt=$((_verify_attempt + 1))
		if [ "$_verify_attempt" -ge 3 ]; then
			log "CRITICAL: fw_setenv readback verification failed after $_verify_attempt attempts; not rebooting"
			return 1
		fi
		log "readback mismatch; rewriting (attempt $_verify_attempt/3)"
		if ! write_env; then
			log "CRITICAL: rewrite after readback mismatch failed"
			return 1
		fi
	done

	log "revert env written and verified; rebooting"
	reboot
	# If reboot returned (test stub), exit non-zero: the gate did its job but
	# the boot attempt is over.
	exit 1
}

# --- main poll loop ----------------------------------------------------------
while [ "$_poll" -lt "$MAX_POLLS" ]; do
	sleep "$POLL_INTERVAL"
	_poll=$((_poll + 1))

	# Check state.
	if read_state; then
		log "disarmed at poll $_poll/$MAX_POLLS: trial-state is committed"
		exit 0
	fi

	# Recheck immutable path if /rom was not yet visible; never use overlay metadata.
	if [ "$REVERT_VALID" -ne 1 ]; then
		if validate_revert_env "$TRIAL_REVERT_ENV_FILE"; then
			REVERT_VALID=1
			log "revert env now valid after re-check"
		fi
	fi
done

# Deadline reached.
log "deadline reached after $MAX_POLLS polls ($(( MAX_POLLS * POLL_INTERVAL ))s)"
do_revert
