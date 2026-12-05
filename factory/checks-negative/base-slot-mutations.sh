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
case_run "select with a foreign fw_env.config" "foreign fw_env.config: accepted" \
	'cmp -s "$FW_ENV_CONFIG" "$FW_ENV_CANONICAL" ||' 'true ||'
case_run "select trusts its readback blindly" "trusted a lying readback" \
	'if [ "$_rc" -eq 0 ] && [ -z "$_err" ] && [ "$_rcmd" = "$_cmd" ] && [ "$_rargs" = "$_args" ]; then' 'if true; then'
drop_run "no restore after a bad readback" "did not put the booted slot back" \
	'| fw_setenv -s - >/dev/null 2>&1'

fresh
baseline "baseline (after)"

rm -rf "$N"
printf '\nchecks/103 negative test: %d not caught, %d skipped\n' "$fails" "$skips"
[ "$fails" -eq 0 ] || exit 1
[ "$skips" -eq 0 ] || exit 1
