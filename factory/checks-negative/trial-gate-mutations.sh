#!/bin/sh
# Negative test for checks/095: prove the check fails when the trial gate's
# guarantees are broken.
#
# A passing check is only worth what its failures are. This script copies the
# extracted image to its own scratch tree, breaks one property at a time the
# way a future edit plausibly would, runs checks/095 against that copy, and
# requires it to fail naming the property that was broken.
#
# Usage (after build.sh and qualify.sh):
#   FACTORY_NEG_ROOT=/tmp/opencode/factory-qualify/rootfs \
#       factory/checks-negative/trial-gate-mutations.sh
#
# Exit codes: 0 = every mutation was caught and both baselines passed,
#             1 = something slipped through, 2 = the harness could not run.
set -eu

SCRIPT_DIR=$(cd "$(dirname "$0")/.." && pwd)
REPO=$(cd "$SCRIPT_DIR/.." && pwd)
. "$REPO/factory/factory.env"

SRC=${FACTORY_NEG_ROOT:-${QSCRATCH:-/tmp/opencode/factory-qualify}/rootfs}
[ -d "$SRC/etc/init.d" ] || {
	printf 'no extracted image at %s (run build.sh and qualify.sh first)\n' "$SRC" >&2
	exit 2; }
CHECK=$REPO/factory/checks/095-trial-gate.sh
[ -f "$CHECK" ] || { echo "missing $CHECK" >&2; exit 2; }

N=${FACTORY_QUALIFY_SCRATCH:-/tmp/opencode/factory-qualify}/neg-gate
GATE=usr/bin/gh_trial_gate.sh
COMMIT=usr/bin/gh_trial_commit.sh
RESET=usr/bin/gh_factory_reset.sh
INIT=etc/init.d/ghm-trial-gate
fails=0
skips=0

fresh() {
	rm -rf "$N"
	mkdir -p "$N"
	cp -a "$SRC" "$N/rootfs"
}

# Literal substring replacement on one line, every occurrence.
mutate() {
	_f=$1; _from=$2; _to=$3
	_p=$N/rootfs/$_f
	[ -f "$_p" ] || { echo "mutation target $_f is not in the image"; return 1; }
	awk -v from="$_from" -v to="$_to" '
		index($0, from) > 0 { $0 = substr($0, 1, index($0, from) - 1) to substr($0, index($0, from) + length(from)) }
		{ print }' "$_p" >"$_p.tmp"
	# cat, not mv: the target keeps its inode, so its mode survives the edit.
	cat "$_p.tmp" >"$_p"
	rm -f "$_p.tmp"
	cmp -s "$_p" "$SRC/$_f" && return 1
	return 0
}

# Replaces the first line matching a regex with a no-op and drops the line after
# it. Used where the property is a pair (a log line then the exit that follows).
mutate_pair() {
	_f=$1; _re=$2
	_p=$N/rootfs/$_f
	[ -f "$_p" ] || { echo "mutation target $_f is not in the image"; return 1; }
	awk -v re="$_re" '
		!skip_done && $0 ~ re { print "\t: # neutered"; skip=1; skip_done=1; next }
		skip { skip=0; next }
		{ print }' "$_p" >"$_p.tmp"
	cat "$_p.tmp" >"$_p"
	rm -f "$_p.tmp"
	cmp -s "$_p" "$SRC/$_f" && return 1
	return 0
}

# Deletes every line matching a regex.
mutate_drop() {
	_f=$1; _re=$2
	_p=$N/rootfs/$_f
	[ -f "$_p" ] || { echo "mutation target $_f is not in the image"; return 1; }
	grep -v -- "$_re" "$_p" >"$_p.tmp" || true
	cat "$_p.tmp" >"$_p"
	rm -f "$_p.tmp"
	cmp -s "$_p" "$SRC/$_f" && return 1
	return 0
}

run_check() {
	(
		cd "$REPO"
		set -a; . ./factory/factory.env; set +a
		QSCRATCH=$N REPO=$REPO OUT=${OUT:-/tmp/opencode/factory-out} \
			timeout 240 sh factory/checks/095-trial-gate.sh 2>&1 || true
	)
}

verdict() { printf '  %-4s %-42s %s\n' "$1" "$2" "$3"; }

# Runs the check against the current $N and records the verdict.
report() {
	_name=$1; _want=$2
	_out=$(run_check)
	# The line of a check that passed names every property, so it proves nothing.
	if printf '%s\n' "$_out" | grep -v '^trial gate executed' | grep -q "$_want"; then
		verdict ok "$_name" "caught: $(printf '%s' "$_out" | grep -v '^trial gate executed' | tail -1 | cut -c1-52)"
	else
		verdict FAIL "$_name" "NOT CAUGHT: $(printf '%s' "$_out" | tail -1 | cut -c1-58)"
		fails=$((fails + 1))
	fi
}

case_run() {
	_name=$1; _want=$2; _file=$3; _from=$4; _to=$5
	fresh
	if ! mutate "$_file" "$_from" "$_to"; then
		verdict skip "$_name" "pattern did not match in $_file"
		skips=$((skips + 1))
		return
	fi
	report "$_name" "$_want"
}

pair_run() {
	_name=$1; _want=$2; _file=$3; _re=$4
	fresh
	if ! mutate_pair "$_file" "$_re"; then
		verdict skip "$_name" "regex did not match in $_file"
		skips=$((skips + 1))
		return
	fi
	report "$_name" "$_want"
}

drop_run() {
	_name=$1; _want=$2; _file=$3; _re=$4
	fresh
	if ! mutate_drop "$_file" "$_re"; then
		verdict skip "$_name" "regex did not match in $_file"
		skips=$((skips + 1))
		return
	fi
	report "$_name" "$_want"
}

remove_run() {
	_name=$1; _want=$2; _file=$3
	fresh
	[ -e "$N/rootfs/$_file" ] || [ -L "$N/rootfs/$_file" ] || {
		verdict skip "$_name" "file $_file not in image"
		skips=$((skips + 1))
		return; }
	rm -f "$N/rootfs/$_file"
	report "$_name" "$_want"
}

baseline() {
	_out=$(run_check)
	if printf '%s' "$_out" | grep -q '^trial gate executed'; then
		verdict ok "$1" "unmodified image passes"
	else
		verdict FAIL "$1" "pristine image did not pass: $(printf '%s' "$_out" | tail -1 | cut -c1-56)"
		fails=$((fails + 1))
	fi
}

printf 'checks/095 negative test, mutating a copy of %s\n\n' "$SRC"

fresh
baseline "baseline (before)"

# --- packaging and startup order ---------------------------------------------
remove_run "gate: script removed" "does not ship" "$GATE"
remove_run "init: script removed" "does not resolve to an init script" "$INIT"
remove_run "reset: script removed" "missing .*/usr/bin/gh_factory_reset.sh" "$RESET"

# Same file, not executable: packaging it 0644 would leave the gate unrunnable.
fresh
chmod 644 "$N/rootfs/$GATE"
report "gate: shipped not executable" "does not ship"

fresh
rm -f "$N/rootfs/etc/rc.d/S01ghm-trial-gate"
report "rc.d: link removed" "no rc.d S01 link"

fresh
mv "$N/rootfs/etc/rc.d/S01ghm-trial-gate" "$N/rootfs/etc/rc.d/S99ghm-trial-gate"
report "rc.d: started last (S99)" "no rc.d S01 link\|does not precede collector"

case_run "init: START=90" "does not declare START=1" "$INIT" 'START=1' 'START=90'

# --- the root guards ----------------------------------------------------------
case_run "gate: root guard removed" \
	"non-root" "$GATE" \
	'if [ "$(id -u)" != "0" ]; then' 'if [ "x" = "y" ]; then'

case_run "commit: root guard removed" \
	"non-root" "$COMMIT" \
	'if [ "$(id -u)" != "0" ]; then' 'if [ "x" = "y" ]; then'

# --- env validation, one rule at a time ---------------------------------------
case_run "gate: bootcmd rule removed" \
	"not a valid kernel entry point" "$GATE" \
	'[ "$_bootcmd" != "$VALID_BOOTCMD_1" ] && [ "$_bootcmd" != "$VALID_BOOTCMD_2" ]; then' \
	'"x" = "y" ]; then'

case_run "gate: bootargs prefix rule removed" \
	"without the required prefix" "$GATE" \
	'"$BOOTARGS_PREFIX"*) ;;' '*) ;;'

case_run "gate: rootfstype rule removed" \
	"without rootfstype=squashfs,jffs2" "$GATE" \
	'*"$BOOTARGS_REQUIRED_ROOTFS"*) ;;' '*) ;;'

case_run "gate: partition-size rule removed" \
	"partition table that lost a kernel" "$GATE" \
	'grep -qE "$BOOTARGS_REQUIRED_SIZES"' 'grep -qE "."'

# An unexpected third assignment is rejected by either the case arm or
# the exact assignment count. Remove both to exercise the safety property.
fresh
if mutate_pair "$GATE" 'refuse: revert env has unexpected line' &&
	mutate_drop "$GATE" '^[[:space:]]*\[ "\$_linecount" -eq 2 \] || return 1$'; then
	report "gate: extra assignments allowed" "unexpected line"
else
	verdict FAIL "gate: extra assignments allowed" "could not apply both mutations"
	fails=$((fails + 1))
fi

case_run "gate: reads rollback env from writable overlay" \
	"gate did not write the validated bootcmd\|missing overlay prevented rollback\|refused a valid armed state\|^bootcmd not written" "$GATE" \
	'${GH_TRIAL_ROM_DIR:-/rom/etc/gh}/trial-revert-env' \
	'${GH_TRIAL_STATE_DIR:-/etc/gh}/trial-revert-env'

# --- the revert target follows the booted slot --------------------------------
case_run "gate: ignores the booted slot" \
	"13a" "$GATE" \
	'slot_of_bootargs "$(head -c 4096 "$PROC_CMDLINE" 2>/dev/null)"' ': "$PROC_CMDLINE"'

# A captured env naming the booted slot reboots into the same trial: a loop.
case_run "gate: reverts to the booted slot" \
	"13b" "$GATE" \
	'if [ "$_env_slot" != "$BOOTED_SLOT" ]; then' 'if [ -n "$_env_slot" ]; then'

case_run "gate: canonical target is the booted slot" \
	"13b\|13c\|13d" "$GATE" \
	'then _other=2; else _other=1; fi' 'then _other=1; else _other=2; fi'

case_run "gate: other slot squashfs rule removed" \
	"13e" "$GATE" \
	'2>/dev/null)" != "hsqs" ]; then' '2>/dev/null)" = "never" ]; then'

case_run "gate: other slot geometry rule removed" \
	"13f" "$GATE" \
	'[ "$_size" = "00650000" ] && [ "$_erase" = "00010000" ]' '[ -n "$_size" ]'

# --- a factory install ---------------------------------------------------------
pair_run "gate: used device armed" \
	"14d: root key" "$GATE" 'log "disarmed: no trial was ever armed'
case_run "gate: first boot not recognised" \
	"14a" "$GATE" 'if used_before; then' 'if :; then'
case_run "gate: SSH keys of a used device ignored" \
	"14d: root key" "$GATE" '[ -s "$_f" ] && return 0' ':'
case_run "gate: files of a used device ignored" \
	"14d: identity" "$GATE" '[ -e "${TRIAL_REVERT_ENV_FILE%/*}/${_f##*/}" ] || return 0' ':'
case_run "gate: hidden files of a used device ignored" \
	"14d: .hidden" "$GATE" '/* "${TRIAL_STATE_FILE%/*}"/.[!.]*; do' '/*; do'
case_run "gate: links of a used device ignored" \
	"14d: link" "$GATE" '[ -e "$_f" ] || [ -L "$_f" ] || continue' '[ -e "$_f" ] || continue'
case_run "gate: the image's own files count as use" \
	"14a" "$GATE" '[ -e "${TRIAL_REVERT_ENV_FILE%/*}/${_f##*/}" ] || return 0' 'return 0'
case_run "gate: unrecorded factory trial started" \
	"14e" "$GATE" 'if ! start_factory_trial; then' 'start_factory_trial; if false; then'
drop_run "gate: factory trial record not read back" \
	"14e" "$GATE" '^	\[ "$(head -c 64 "$TRIAL_STATE_FILE" 2>/dev/null)" = factory \]$'
case_run "gate: factory trial counts as committed" \
	"14a\|14b" "$GATE" '[ "$_val" = "committed" ] && return 0' '[ -n "$_val" ] && [ "$_val" != trial ] && return 0'
case_run "gate: factory window not one hour" \
	"14a: the factory trial lasted" "$GATE" 'WINDOW=$FACTORY_WINDOW' ':'
case_run "gate: factory countdown not marked" \
	"14c: the factory countdown reads" "$GATE" 'GATE_WORD=factory' ':'
case_run "gate: other side not checked first" \
	"14a: went back without checking" "$GATE" 'if ! _why=$("$BASE_SLOT" check-other 2>&1); then' 'if false; then'
case_run "gate: failed check of the other side ignored" \
	"14f" "$GATE" 'if ! _why=$("$BASE_SLOT" check-other 2>&1); then' 'if ! "$BASE_SLOT" check-other && false; then'
case_run "gate: returns not bounded" \
	"14g: went back a fourth time" "$GATE" '-ge "$MAX_RETURNS" ]' '-ge 99 ]'
drop_run "gate: returns not counted" \
	"14a: the return was not counted" "$GATE" '> "$RETURNS_FILE" 2>/dev/null$'
case_run "gate: every trial treated as a factory one" \
	"did not publish its countdown" "$GATE" 'FACTORY=0' 'FACTORY=1'

case_run "gate: never-armed without /rom visible" \
	"13j" "$GATE" \
	'[ -f "$FW_ENV_CANONICAL" ]; then' 'true; then'

# Absent trial-state on a cutover image (the captured env present) must arm.
case_run "gate: captured env ignored for never-armed" \
	"bootcmd not written\|reboot not called\|13a" "$GATE" \
	'[ ! -e "$TRIAL_REVERT_ENV_FILE" ] && [ ! -L "$TRIAL_REVERT_ENV_FILE" ] &&' 'true &&'

# --- the countdown --------------------------------------------------------------
drop_run "gate: countdown not published" \
	"did not publish its countdown" "$GATE" '^publish_status$'

case_run "gate: countdown left after disarm" \
	"left its countdown behind" "$GATE" \
	'rm -f "$GATE_STATUS_FILE" 2>/dev/null' ':'

case_run "gate: countdown written through a link" \
	"through a planted link" "$GATE" \
	'> "$_tmp" ) 2>/dev/null; then' '>| "$GATE_STATUS_FILE" ) 2>/dev/null; then'

case_run "gate: --check-fw-env always agrees" \
	"accepted a wrong mtd1" "$GATE" \
	'if [ "${1:-}" = "--check-fw-env" ]; then' 'if [ "${1:-}" = "--check-fw-env" ]; then exit 0'

# --- the poll loop and the write path -----------------------------------------
# Never waits for the window: it reverts on the first boot after the update,
# which would undo a trial the operator has not had time to look at.
case_run "gate: deadline ignored" \
	"14a: the factory trial lasted" "$GATE" \
	'MAX_POLLS=$((WINDOW / POLL_INTERVAL))' 'MAX_POLLS=0'
pair_run "gate: no disarm check inside the poll loop" \
	"mid-window" "$GATE" 'disarmed at poll'

case_run "gate: reboots without verifying the readback" \
	"did not verify the environment it wrote\|rebooted on a readback mismatch\|did not rewrite after readback mismatch\|rebooted despite readback always lying" "$GATE" \
	'while ! verify_env; do' 'while ! :; do'

drop_run "gate: reboot removed after a successful write" \
	"reboot not called\|did not reboot" "$GATE" '^[[:space:]]*reboot$'

case_run "gate: never enters the poll loop" \
	"without waiting for the window\|mid-window" "$GATE" \
	'while [ "$_poll" -lt "$MAX_POLLS" ]; do' 'while [ "$_poll" -lt 0 ]; do'

# --- the commit path ----------------------------------------------------------
# The mode is held twice on purpose (umask and an explicit chmod), so both have
# to go before the 0600 assertion is reachable.
fresh
mutate "$COMMIT" 'umask 077' 'umask 022'
mutate "$COMMIT" 'chmod 600 "$_tmp" || {' ': || {'
cmp -s "$N/rootfs/$COMMIT" "$SRC/$COMMIT" || report "commit: state file not 0600" "mode is not 600"

# --- factory reset ------------------------------------------------------------
drop_run "reset: does not preserve before the wipe" \
	"never calls trial_files_preserve" "$RESET" '^    trial_files_preserve '

drop_run "reset: does not restore after the wipe" \
	"never calls trial_files_restore" "$RESET" '^    trial_files_restore '

# Restore moved above the wipe: the files are put back, then destroyed again.
fresh
_p=$N/rootfs/$RESET
awk '
	/trial_files_restore \|\| _trial_rc=1/ { next }
	/MQTT_TLS_DIR" && sync/ && !moved { print "    trial_files_restore || _trial_rc=1"; moved=1 }
	{ print }' "$_p" >"$_p.tmp"
cat "$_p.tmp" >"$_p"
rm -f "$_p.tmp"
cmp -s "$_p" "$SRC/$RESET" || report "reset: restores before the wipe" "restores the trial files before the wipe"

# The restore function itself made to do nothing.
case_run "reset: restore is a no-op" \
	"lost trial-state\|factory reset lost" "$RESET" \
	'    [ -d "$TRIAL_PRESERVE_DIR" ] || return 0' '    [ -d "$TRIAL_PRESERVE_DIR" ] && return 0'

fresh
baseline "baseline (after)"

rm -rf "$N"
printf '\nchecks/095 negative test: %d not caught, %d skipped\n' "$fails" "$skips"
[ "$fails" -eq 0 ] || exit 1
[ "$skips" -eq 0 ] || exit 1
