#!/bin/sh
# Negative test for checks/103: prove the check fails when the base-slot
# writer's guarantees are broken.
#
# Copies the extracted image to its own scratch tree, breaks one property of
# usr/bin/gh_base_slot.sh at a time, runs checks/103 against that copy, and
# requires it to fail naming the property that was broken.
#
# Usage (after build.sh and qualify.sh):
#   FACTORY_NEG_ROOT=<qualify scratch>/rootfs OUT=<factory out> \
#       factory/checks-negative/base-slot-mutations.sh
#
# Exit codes: 0 = every mutation was caught and both baselines passed,
#             1 = something slipped through, 2 = the harness could not run.
set -eu

SCRIPT_DIR=$(cd "$(dirname "$0")/.." && pwd)
REPO=$(cd "$SCRIPT_DIR/.." && pwd)

SRC=${FACTORY_NEG_ROOT:-${QSCRATCH:-/tmp/opencode/factory-qualify}/rootfs}
[ -f "$SRC/usr/bin/gh_base_slot.sh" ] || {
	printf 'no extracted image with gh_base_slot.sh at %s (run build.sh and qualify.sh first)\n' "$SRC" >&2
	exit 2; }
CHECK=$REPO/factory/checks/103-base-slot.sh
[ -f "$CHECK" ] || { echo "missing $CHECK" >&2; exit 2; }

N=${FACTORY_QUALIFY_SCRATCH:-/tmp/opencode/factory-qualify}/neg-base-slot
TOOL=usr/bin/gh_base_slot.sh
fails=0
skips=0

fresh() {
	rm -rf "$N"
	mkdir -p "$N"
	cp -a "$SRC" "$N/rootfs"
}

# Literal substring replacement, every line that contains it.
mutate() {
	_from=$1; _to=$2
	_p=$N/rootfs/$TOOL
	awk -v from="$_from" -v to="$_to" '
		index($0, from) > 0 { $0 = substr($0, 1, index($0, from) - 1) to substr($0, index($0, from) + length(from)) }
		{ print }' "$_p" >"$_p.tmp"
	# cat, not mv: the target keeps its inode, so its 0700 mode survives.
	cat "$_p.tmp" >"$_p"
	rm -f "$_p.tmp"
	! cmp -s "$_p" "$SRC/$TOOL"
}

# Deletes every line matching a regex.
drop() {
	_p=$N/rootfs/$TOOL
	grep -v -- "$1" "$_p" >"$_p.tmp" || true
	cat "$_p.tmp" >"$_p"
	rm -f "$_p.tmp"
	! cmp -s "$_p" "$SRC/$TOOL"
}

run_check() {
	(
		cd "$REPO"
		QSCRATCH=$N REPO=$REPO OUT=${OUT:-/tmp/opencode/factory-out} \
			timeout 600 sh "$CHECK" 2>&1 || true
	)
}

verdict() { printf '  %-4s %-44s %s\n' "$1" "$2" "$3"; }

report() {
	_name=$1; _want=$2
	_out=$(run_check)
	if printf '%s' "$_out" | grep -q -- "$_want"; then
		verdict ok "$_name" "caught: $(printf '%s' "$_out" | grep -- "$_want" | head -1 | cut -c1-60)"
	else
		verdict FAIL "$_name" "NOT CAUGHT: $(printf '%s' "$_out" | grep -v 'ld.so.cache' | tail -1 | cut -c1-60)"
		fails=$((fails + 1))
	fi
}

case_run() { # NAME WANT FROM TO
	fresh
	if mutate "$3" "$4"; then report "$1" "$2"; else verdict skip "$1" "pattern did not match"; skips=$((skips + 1)); fi
}

drop_run() { # NAME WANT REGEX
	fresh
	if drop "$3"; then report "$1" "$2"; else verdict skip "$1" "regex did not match"; skips=$((skips + 1)); fi
}

baseline() {
	_out=$(run_check)
	if printf '%s' "$_out" | grep -q '^base-slot writer executed'; then
		verdict ok "$1" "check passes on the unmodified image"
	else
		verdict FAIL "$1" "check fails on the unmodified image: $(printf '%s' "$_out" | grep -v 'ld.so.cache' | tail -1 | cut -c1-60)"
		fails=$((fails + 1))
	fi
}

fresh
baseline "baseline (before)"

case_run "root guard removed" "non-root: " \
	'[ "$(id -u)" = 0 ] ||' 'true ||'
case_run "write without a committed trial" "uncommitted: accepted" \
	'committed || die "the running slot'"'"'s trial is not committed; commit it' 'true || die "x'
# The flash prefix hash still refuses afterwards, but only once the slot is
# already overwritten: the up-front check is what must name the mismatch.
case_run "sha-256 not checked" "sha mismatch: accepted\|sha mismatch: not refused for the expected reason" \
	'[ "$_got" = "$_want" ] ||' 'true ||'
case_run "squashfs end not matched to its block" "padded squashfs: accepted" \
	'[ "$_mode" = image ] || [ $(( (_size + BLOCK - 1) / BLOCK )) -eq "$_blocks" ] ||' 'true ||'
case_run "legacy slot replaced without the flag" "legacy slot without the flag: accepted" \
	'elif [ "$_replace" = 1 ]; then' 'elif true; then'
case_run "mounted target written" "target mounted: accepted" \
	'die "$TARGET_NAME ($TARGET_DEV) is mounted"' ':'
case_run "booted rootfs written" "a write reached the booted rootfs" \
	'| mtd write - "$TARGET_NAME"' '| mtd write - rootfs'
drop_run "trial window not passed to the preseed" "preseed builder was not called as expected" \
	'set -- "$@" --trial-window'
drop_run "base counter not passed to the preseed" "preseed builder was not called as expected" \
	'set -- "$@" --base-counter'
case_run "factory trial counted as committed" "factory trial: accepted" \
	'"$TRIAL_STATE_FILE" 2>/dev/null)" = "committed" ]' '"$TRIAL_STATE_FILE" 2>/dev/null)" != trial ]'
case_run "absent state committed on a cutover image" "absent state, captured env: accepted" \
	'[ ! -e "$TRIAL_REVERT_ENV_FILE" ] && [ ! -L "$TRIAL_REVERT_ENV_FILE" ] && [ -f "$FW_ENV_CANONICAL" ]' 'true'
case_run "factory install not committed" "a factory install is not committed" \
	'if [ ! -e "$TRIAL_STATE_FILE" ] && [ ! -L "$TRIAL_STATE_FILE" ]; then' 'if false; then'
case_run "flash prefix not hashed against the caller's sha" "changed after its hash check was written as verified" \
	'[ "$_pre" = "$_want" ] ||' 'true ||'
case_run "readback not checked" "corrupted write was reported as verified\|corrupted write was not caught by the readback" \
	'[ "$_read" = "$_expect" ] ||' 'true ||'
drop_run "written slot not recorded" "still needed the flag\|slot record for slot 2 is wrong" \
	'record_put "$OTHER" "$_tb $_th"'
drop_run "stale verified marker kept" "select after a failed write: not refused\|select after a failed write: accepted" \
	'rm -f "$VERIFIED_FILE"'
case_run "select without re-hashing" "select after change: accepted" \
	'[ "$_read" = "$3" ] ||' 'true ||'
case_run "select with a foreign fw_env.config" "foreign fw_env.config: accepted\|foreign fw_env.config: not refused for the expected reason" \
	'cmp -s "$FW_ENV_CONFIG" "$FW_ENV_CANONICAL" ||' 'true ||'
case_run "select trusts its readback blindly" "trusted a lying readback" \
	'if env_is "$_cmd" "$_args" && [ "$_rc" -eq 0 ] && [ -z "$_err" ]; then' 'if true; then'
drop_run "no restore after a bad readback" "did not put the booted slot back" \
	'| fw_setenv -s - >/dev/null 2>&1'

# --- switch-side, the three-button gesture --------------------------------------
case_run "switch: superblock not checked" "erased slot: \|bad squashfs magic: " \
	'[ -n "$(squashfs_blocks "$_dev" "$PART_BLOCKS")" ] ||' 'true ||'
case_run "switch: size not bounded by the slot" "squashfs larger than the slot: " \
	'[ "$_blocks" -le "$_max" ]' 'true'
case_run "switch: record not compared" "recorded slot changed: accepted" \
	'other_is_recorded_v2 || die "slot $OTHER ($TARGET_NAME) does not match' 'true || die "x'
case_run "switch: truncation not checked" "truncated squashfs: \|half-replaced squashfs: " \
	'[ -n "$_ids" ] && [ "$_ids" -ge 96 ] && [ "$_ids" -lt "$_index" ] ||' 'return 0; true ||'
case_run "switch: last table not checked" "truncated squashfs: not refused for the expected reason\|half-replaced squashfs: accepted" \
	'die "slot $OTHER ($TARGET_NAME) is truncated: ' ': "'
case_run "switch: erased hole not noticed" "erased hole: accepted" \
	'grep -q FFFFFFFF' 'false FFFFFFFF'
case_run "switch: interrupted write not noticed" "marker with a whole-looking slot: accepted\|switch after an interrupted write: not refused for the expected reason" \
	'if [ -e "$PENDING_FILE" ] || [ -L "$PENDING_FILE" ]; then' 'if false; then'
case_run "write: no marker before the erase" "marker was not on flash before the erase\|an interrupted write left no marker" \
	'other_write_begins() {' 'other_write_begins() { record_put "$OTHER" ""; return 0'
drop_run "write: marker not flushed before the erase" "marker was not on flash before the erase" \
	'^	sync$'
case_run "write: marker not read back" "write without a durable marker: " \
	'= "slot$OTHER" ] || die "$PENDING_FILE does not read back"' '= x ] || true'
drop_run "write: marker kept after a verified write" "cannot remove\|still needed the flag\|the write from slot 1 failed" \
	'rm -f "$PENDING_FILE"$'
case_run "write: marker removed before the readback" "an interrupted write left no marker" \
	'log "writing slot $OTHER ($TARGET_NAME, $TARGET_DEV): squashfs' 'other_write_verified; log "x'
drop_run "switch: kernel not checked" "erased kernel: accepted" \
	'^	prove_other_kernel$'
drop_run "switch: rootfs not checked" "erased slot: accepted" \
	'^	prove_other_rootfs$'
case_run "switch: kernel magic not checked" "erased kernel: not refused for the expected reason" \
	'[ "$1 $2 $3 $4" = "39 5 25 86" ]' 'true'
case_run "switch: kernel type not checked" "kernel for another architecture: " \
	'[ "${29} ${30} ${31}" = "5 5 2" ] ||' 'true ||'
case_run "switch: kernel size not bounded" "kernel larger than its partition: " \
	'[ "$_ksize" -le $((KERNEL_BYTES - UIMAGE_HEADER)) ] ||' 'true ||'
case_run "switch: kernel header CRC not checked" "bad kernel header CRC: " \
	'[ "$_got" = "$_hcrc $UIMAGE_HEADER" ] ||' 'true ||'
case_run "switch: kernel data CRC not checked" "bad kernel data CRC: accepted" \
	'[ "$_got" = "$_dcrc $_ksize" ] ||' 'true ||'
case_run "switch: checks the booted kernel" "stock device, slot 1: \|bad kernel data CRC: \|erased kernel: " \
	'kernel$OTHER' 'kernel$BOOTED'
case_run "switch: kernel geometry not checked" "kernel partition geometry: accepted" \
	'die "kernel$OTHER has size $_size erase $_erase, not the kernel geometry"' ':'
case_run "switch: kernel address not checked" "kernels at another address: accepted" \
	'*"mtdparts=$_layout"*) ;;' '*) ;;'
drop_run "switch: gate prerequisites skipped" "mtd1 is not the environment: accepted" \
	'"$TRIAL_GATE" --check-fw-env'
case_run "switch: environment CRC warning ignored" "environment with a bad CRC: " \
	'*) die "the boot environment does not read cleanly' '*) : "'
case_run "switch: flash lock ignored" "switch while the gate writes: accepted\|released its locks before the reboot" \
	'mkdir "$FLASH_LOCK" 2>/dev/null ||' 'true ||'
case_run "switch: script lock ignored" "switch during a base write: accepted\|released its locks before the reboot" \
	'cmd_switch() {' 'cmd_switch() { take_lock() { :; }'
drop_run "switch: locks released before the reboot" "released its locks before the reboot" \
	'^	HOLD_LOCK=0$'
case_run "switch: wrong slot selected" "stock device, slot 1: \|did not write exactly slot 2's env" \
	'if [ "$OTHER" = 1 ]; then _cmd=$BOOTCMD_1; _args=$BOOTARGS_1; else _cmd=$BOOTCMD_2; _args=$BOOTARGS_2; fi' \
	'if [ "$OTHER" = 2 ]; then _cmd=$BOOTCMD_1; _args=$BOOTARGS_1; else _cmd=$BOOTCMD_2; _args=$BOOTARGS_2; fi'
case_run "check-other: rootfs not checked" "half-replaced squashfs: check-other accepted" \
	'usage; cmd_check ;;' 'usage; resolve_slots; prove_other_kernel ;;'
case_run "check-other: kernel not checked" "bad kernel data CRC: check-other accepted" \
	'usage; cmd_check ;;' 'usage; resolve_slots; prove_other_rootfs ;;'
case_run "check-other: switches" "check-other wrote" \
	'usage; cmd_check ;;' 'usage; cmd_switch ;;'
case_run "restore tried only once" "the restore was not retried" \
	'for _try in 1 2 3; do' 'for _try in 1; do'

fresh
baseline "baseline (after)"

rm -rf "$N"
printf '\nchecks/103 negative test: %d not caught, %d skipped\n' "$fails" "$skips"
[ "$fails" -eq 0 ] || exit 1
[ "$skips" -eq 0 ] || exit 1
