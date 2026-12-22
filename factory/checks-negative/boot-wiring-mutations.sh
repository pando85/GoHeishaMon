#!/bin/sh
# Negative test for checks/090: prove the check fails when the boot path's
# guarantees are broken.
#
# A passing check is only worth what its failures are. This script copies the
# extracted image to its own scratch tree, breaks one property at a time the way a
# future edit plausibly would, runs checks/090 against that copy, and requires it to
# fail naming the property that was broken. The repository and the qualification tree
# are never modified; every mutation happens on a throwaway copy.
#
# Usage (after build.sh and qualify.sh):
#   FACTORY_NEG_ROOT=/tmp/opencode/factory-qualify/rootsh factory/checks-negative/boot-wiring-mutations.sh
#   FACTORY_NEG_ROOT=/tmp/opencode/factory-qualify/rootfs factory/checks-negative/boot-wiring-mutations.sh
#
# Exit codes: 0 = every mutation was caught and both baselines passed,
#             1 = something slipped through, 2 = the harness could not run.
set -eu

SCRIPT_DIR=$(cd "$(dirname "$0")/.." && pwd)
REPO=$(cd "$SCRIPT_DIR/.." && pwd)
. "$REPO/factory/factory.env"

SRC=${FACTORY_NEG_ROOT:-${QSCRATCH:-/tmp/opencode/factory-qualify}/rootfs}
[ -d "$SRC/etc/init.d" ] || { printf 'no extracted image at %s (run build.sh and qualify.sh first)\n' "$SRC" >&2; exit 2; }
CHECK=$REPO/factory/checks/090-boot-wiring.sh
[ -f "$CHECK" ] || { echo "missing $CHECK" >&2; exit 2; }

N=${FACTORY_QUALIFY_SCRATCH:-/tmp/opencode/factory-qualify}/neg
fails=0
skips=0

fresh() {
	rm -rf "$N"
	mkdir -p "$N"
	cp -a "$SRC" "$N/rootfs"
}

# Literal substring replacement, one occurrence per line. Sed patterns for these
# strings need four levels of quoting and silently miss; index()/substr() cannot.
mutate() {
	_f=$1; _from=$2; _to=$3
	_p=$N/rootfs/$_f
	[ -f "$_p" ] || { echo "mutation target $_f is not in the image"; return 1; }
	awk -v from="$_from" -v to="$_to" '
		index($0, from) > 0 { $0 = substr($0, 1, index($0, from) - 1) to substr($0, index($0, from) + length(from)) }
		{ print }' "$_p" >"$_p.new"
	mv "$_p.new" "$_p"
	# A mutation that matched nothing would make the run meaningless, so it has to be
	# visible: compare the file to the pristine copy.
	cmp -s "$_p" "$SRC/$_f" && return 1
	return 0
}

run_check() {
	(
		cd "$REPO"
		set -a; . ./factory/factory.env; set +a
		QSCRATCH=$N REPO=$REPO OUT=${OUT:-/tmp/opencode/factory-out} \
			sh factory/checks/090-boot-wiring.sh 2>&1 || true
	)
}

verdict() { printf '  %-4s %-44s %s\n' "$1" "$2" "$3"; }

# Each case: file, exact text to remove, what to put instead, and the phrase the
# check's failure must contain.
case_run() {
	_name=$1; _want=$2; _file=$3; _from=$4; _to=$5
	fresh
	if ! mutate "$_file" "$_from" "$_to"; then
		verdict skip "$_name" "mutation did not match anything in $_file"
		skips=$((skips + 1))
		return
	fi
	_out=$(run_check)
	if printf '%s' "$_out" | grep -q "$_want"; then
		verdict ok "$_name" "caught: $(printf '%s' "$_out" | tail -1 | cut -c1-56)"
	else
		verdict FAIL "$_name" "NOT CAUGHT: $(printf '%s' "$_out" | tail -1 | cut -c1-64)"
		fails=$((fails + 1))
	fi
}

baseline() {
	_out=$(run_check)
	if printf '%s' "$_out" | grep -q '^boot path executed'; then
		verdict ok "$1" "unmodified image passes"
	else
		verdict FAIL "$1" "pristine image did not pass: $(printf '%s' "$_out" | tail -1 | cut -c1-60)"
		fails=$((fails + 1))
	fi
}

printf 'checks/090 negative test, mutating a copy of %s\n\n' "$SRC"

fresh
baseline "baseline (before)"

# --- the wrapper's directory gate -------------------------------------------
case_run "wrapper: mode check removed" \
	"0755 identity directory" usr/bin/goheishamon-manager-start \
	'if [ "$_mode" != "drwx------" ]; then' 'if [ "x" = "y" ]; then'

case_run "wrapper: owner check removed" \
	"does not own" usr/bin/goheishamon-manager-start \
	'if [ "$_own_uid" != "$_uid" ]; then' 'if [ "x" = "y" ]; then'

case_run "wrapper: repairs instead of refusing" \
	"recursive ownership repair" usr/bin/goheishamon-manager-start \
	'check_private_dir "$STATE_DIR" state "$MY_UID" || exit 1' \
	'chown -R "$MY_UID" "$STATE_DIR" 2>/dev/null
	check_private_dir "$STATE_DIR" state "$MY_UID" || exit 1'

# --- ordering ----------------------------------------------------------------
case_run "rc.local: root-side identity again" \
	"generates identity as root" etc/rc.local \
	'logger -t rc.local "Execute nextboot.sh"' \
	'/usr/bin/device_identity.sh
logger -t rc.local "Execute nextboot.sh"'

case_run "rc.local: duplicate button watcher" \
	"unsupervised button watcher" etc/rc.local \
	'logger "Start watchdog"' \
	'logger "Start watchdog"
(/usr/bin/check_buttons.sh > /dev/null 2>&1) &'

# The watcher must stay independent: pointing it at the collector binary (or the
# legacy script) breaks the physical-recovery guarantee that buttons work when
# the collector is dead.
case_run "buttons: watcher points at collector" \
	"depends on the collector" etc/init.d/goheishamon-buttons \
	'BUTTONS=/usr/bin/goheishamon-buttons' \
	'BUTTONS=/usr/bin/goheishamon'

case_run "buttons: watcher points at legacy script" \
	"depends on the collector" etc/init.d/goheishamon-buttons \
	'BUTTONS=/usr/bin/goheishamon-buttons' \
	'BUTTONS=/usr/bin/check_buttons.sh'

# The side switch is the way back for a device nobody can log in to.
case_run "side switch: slot script without the verb" \
	"no switch-side verb" usr/bin/gh_base_slot.sh \
	'	switch-side) ' '	switch-sides) '

# The watcher is a binary: same-length replacement, so the ELF stays intact.
fresh
LC_ALL=C sed 's/switch-side/select-othr/' "$SRC/$BUTTONS_BIN" >"$N/rootfs/$BUTTONS_BIN"
_out=$(run_check)
if cmp -s "$SRC/$BUTTONS_BIN" "$N/rootfs/$BUTTONS_BIN"; then
	verdict skip "side switch: watcher runs another verb" "pattern did not match"
	skips=$((skips + 1))
elif printf '%s' "$_out" | grep -q "does not carry 'switch-side'"; then
	verdict ok "side switch: watcher runs another verb" "caught"
else
	verdict FAIL "side switch: watcher runs another verb" "NOT CAUGHT: $(printf '%s' "$_out" | tail -1 | cut -c1-60)"
	fails=$((fails + 1))
fi

# --- the collector's health record for the manager -------------------------
case_run "collector: health record dropped" \
	"health record for the manager" etc/init.d/goheishamon \
	'--progress-file "$STATUS_DIR/health.json" --progress-group-read "$CONF"' '"$CONF"'

case_run "collector: status dir world-readable" \
	"status directory is not 2750" etc/init.d/goheishamon \
	'chmod 2750 "$STATUS_DIR"' 'chmod 2755 "$STATUS_DIR"'

case_run "collector: status dir follows a symlink" \
	"symlink was followed" etc/init.d/goheishamon \
	'rm -f "$STATUS_DIR"' ':'

case_run "init: START no longer 23" \
	"the manager is not START=23" etc/init.d/goheishamon-manager \
	'START=23' 'START=25'

# The other half of the same property: START kept, link renamed. The walk follows the
# link name, so this is the one a reviewer would miss.
fresh
mv "$N/rootfs/etc/rc.d/S23goheishamon-manager" "$N/rootfs/etc/rc.d/S25goheishamon-manager"
_out=$(run_check)
if printf '%s' "$_out" | grep -qE "its rc.d link is S25|does not precede buttons"; then
	verdict ok "rc.d: link renamed behind START" "caught"
else
	verdict FAIL "rc.d: link renamed behind START" "NOT CAUGHT: $(printf '%s' "$_out" | tail -1 | cut -c1-60)"
	fails=$((fails + 1))
fi

# The shipped-leaf case is not a text mutation, so it is written out: the image
# carrying a root-owned /etc/gh/identity is exactly what the boot path must not inherit.
fresh
mkdir -p "$N/rootfs/etc/gh/identity"
_out=$(run_check)
if printf '%s' "$_out" | grep -q "ships etc/gh/identity"; then
	verdict ok "image ships the private leaf" "caught"
else
	verdict FAIL "image ships the private leaf" "NOT CAUGHT: $(printf '%s' "$_out" | tail -1 | cut -c1-60)"
	fails=$((fails + 1))
fi

# --- the USB import path (R02, R08) -------------------------------------------
#
# The gate these cases used to break is gone: what has to stay true is *how the import runs*, so
# every mutation here is a way the script could go back to writing the manager's tree as root, or
# to trusting a bundle it should not. Each one has to be caught by the executed section 8, not by
# a comment saying not to do it.

# The privilege drop itself, in its three plausible half-measures.
case_run "usb: import runs without the uid drop" \
	"does not run as the service account" usr/bin/usb_recovery.sh \
	'-S -c "$MGR_USER:$MGR_GROUP" -p "$IMPORT_PIDFILE" -x "$MANAGER_BIN"' '-S -p "$IMPORT_PIDFILE" -x "$MANAGER_BIN"'

# Issue #99: without -p, start-stop-daemon finds the running serve/helper (same binary) and
# refuses to start the importer.
case_run "usb: import collides with the running manager" \
	"does not run as the service account" usr/bin/usb_recovery.sh \
	' -p "$IMPORT_PIDFILE" -x "$MANAGER_BIN"' ' -x "$MANAGER_BIN"'

case_run "usb: import forks instead of exec-ing" \
	"does not run as the service account" usr/bin/usb_recovery.sh \
	'"$SSD_BIN" -S -c' '"$SSD_BIN" -x'

case_run "usb: import drops to root" \
	"does not run as the service account" usr/bin/usb_recovery.sh \
	'-c "$MGR_USER:$MGR_GROUP"' '-c root:root'

case_run "usb: import bypasses start-stop-daemon" \
	"does not run as the service account" usr/bin/usb_recovery.sh \
	'run_manager "$SSD_BIN" -S -c "$MGR_USER:$MGR_GROUP" -p "$IMPORT_PIDFILE" -x "$MANAGER_BIN" -- \' \
	'run_manager "$MANAGER_BIN" import-bundle --bundle "$_b" --witness "$WITNESS_FILE" --export "$USB_MOUNT"; return $?'

# Without the drop present, an import here is a root import. Refusing is the whole point.
case_run "usb: missing privilege drop tolerated" \
	"does not run as the service account" usr/bin/usb_recovery.sh \
	'if [ ! -x "$SSD_BIN" ]; then' 'if false; then'

case_run "usb: read-only stick tolerated for re-enrol" \
	"does not run as the service account" usr/bin/usb_recovery.sh \
	'if [ "$_intent" = "re-enrol" ] && ! prepare_export_dir; then' 'if false; then'

case_run "usb: enrol remounts the stick writable" \
	"does not run as the service account" usr/bin/usb_recovery.sh \
	'if [ "$_intent" = "re-enrol" ] && ! prepare_export_dir; then' \
	'if ! prepare_export_dir; then'

# The kill switch has to keep being a switch.
case_run "usb: kill switch neutered" \
	"does not run as the service account" usr/bin/usb_recovery.sh \
	'if [ -n "$USB_ENROLL_PRIVILEGE_GATE" ]; then' 'if false; then'

case_run "usb: manager presence unchecked" \
	"does not run as the service account" usr/bin/usb_recovery.sh \
	'if [ ! -x "$MANAGER_BIN" ]; then' 'if false; then'

# The bundle pre-check (R08): each mutation turns one refused bundle into an accepted one.
case_run "usb: repair bundle may carry a credential" \
	"does not enforce the v3 rules" usr/bin/usb_recovery.sh \
	'if [ "$_credential" -eq 1 ]; then' 'if false; then'

case_run "usb: repair bundle may change nothing" \
	"does not enforce the v3 rules" usr/bin/usb_recovery.sh \
	'if [ "$_network" -eq 0 ]; then' 'if false; then'

case_run "usb: unknown bundle keys tolerated" \
	"does not enforce the v3 rules" usr/bin/usb_recovery.sh \
	'*) _unknown="$_unknown $_key" ;;' '*) _unknown="" ;;'

case_run "usb: v1 bundle may re-enrol" \
	"does not enforce the v3 rules" usr/bin/usb_recovery.sh \
	'            2 | 3) ;;' '            1 | 2 | 3) ;;'

case_run "usb: repair needs no device binding" \
	"does not enforce the v3 rules" usr/bin/usb_recovery.sh \
	'if [ "$_intent" = "re-enrol" ] || [ "$_intent" = "repair-network" ]; then' \
	'if [ "$_intent" = "re-enrol" ]; then'

# The negative half of R02, made concrete: a chown is the primitive the finding is about, and it
# is caught as text even though no executed case in 090 can run it.
case_run "usb: recursive chown of the state tree reintroduced" \
	"contains a chown" usr/bin/usb_recovery.sh \
	'    if [ ! -x "$MANAGER_BIN" ]; then' \
	'    chown -R "$MGR_USER:$MGR_GROUP" /etc/gh/manager
    if [ ! -x "$MANAGER_BIN" ]; then'

# --- the privilege drops the init script registers ----------------------------
case_run "init: serve instance runs as root" \
	"root-side path does not behave" etc/init.d/goheishamon-manager \
	'-c "$MGR_USER:$MGR_GROUP" -p "$SERVE_PID"' '-c root:root -p "$SERVE_PID"'

case_run "init: helper loses the socket group" \
	"root-side path does not behave" etc/init.d/goheishamon-manager \
	'-c "root:$SOCK_GROUP" -p "$HELPER_PID"' '-c root:root -p "$HELPER_PID"'

case_run "init: serve bypasses the wrapper" \
	"root-side path does not behave" etc/init.d/goheishamon-manager \
	'-m -x "$WRAPPER" --' '-m -x "$BIN" --'

# The wrapper checks the leaves by path and then hands serve its argv. If the paths
# stop being forwarded, the two processes can be looking at different trees and the
# verification proves nothing about what the daemon reads.
case_run "wrapper: serve not given the verified paths" \
	"not exec'd with the directories" usr/bin/goheishamon-manager-start \
	'exec "$BIN" serve --identity-dir "$IDENTITY_DIR" --state-dir "$STATE_DIR" --socket "$SOCKET"' \
	'exec "$BIN" serve --socket "$SOCKET"'

# Injected into stop_service, which the executed sections do not call: this is the
# case the static sweep-detection exists for, so nothing else may be what catches it.
case_run "init: recursive chown sweep reintroduced" \
	"recursive ownership repair" etc/init.d/goheishamon-manager \
	'rm -f "$SOCK" "$HELPER_PID" "$SERVE_PID"' \
	'chown -R "$MGR_USER:$MGR_GROUP" /etc/gh
	rm -f "$SOCK" "$HELPER_PID" "$SERVE_PID"'

case_run "group: manager removed from ghmsock" \
	"is not listed in $SOCK_GROUP" etc/group \
	"ghmsock:x:$SOCK_GID:$MGR_USER" "ghmsock:x:$SOCK_GID:"

# --- the socket directory's group ----------------------------------------------
# start-stop-daemon on the target does not call initgroups(), so serve reaches the
# helper socket through its primary group only. The directory has to be created
# and verified with the manager's group; going back to ghmsock leaves serve unable
# to traverse it (every settings apply fails as helper-unreachable).
case_run "init: socket directory created as ghmsock" \
	"root-side path does not behave" etc/init.d/goheishamon-manager \
	'ensure_leaf_dir "$SOCK_DIR" "root:$MGR_GROUP"' 'ensure_leaf_dir "$SOCK_DIR" "root:$SOCK_GROUP"'

case_run "init: socket directory verified as ghmsock" \
	"root-side path does not behave" etc/init.d/goheishamon-manager \
	'verify_dir_owner_mode "$SOCK_DIR" 0 "$MGR_GID"' 'verify_dir_owner_mode "$SOCK_DIR" 0 "$SOCK_GID"'

# Both halves reverted together pass the script's own preflight, so only 090's own
# owner assertions (the chown it was asked for, the gid it ends up with) stand
# between this and a shipped regression.
fresh
if mutate etc/init.d/goheishamon-manager \
	'ensure_leaf_dir "$SOCK_DIR" "root:$MGR_GROUP"' 'ensure_leaf_dir "$SOCK_DIR" "root:$SOCK_GROUP"' &&
	mutate etc/init.d/goheishamon-manager \
		'verify_dir_owner_mode "$SOCK_DIR" 0 "$MGR_GID"' 'verify_dir_owner_mode "$SOCK_DIR" 0 "$SOCK_GID"' &&
	# mutate() compares against the pristine file, which the first edit already
	# changed, so the second one is confirmed by its own text.
	grep -qF 'verify_dir_owner_mode "$SOCK_DIR" 0 "$SOCK_GID"' "$N/rootfs/etc/init.d/goheishamon-manager"; then
	_out=$(run_check)
	if printf '%s' "$_out" | grep -qE "socket directory (was not created as root:|has gid)"; then
		verdict ok "init: socket directory back to ghmsock" "caught"
	else
		verdict FAIL "init: socket directory back to ghmsock" "NOT CAUGHT: $(printf '%s' "$_out" | tail -1 | cut -c1-60)"
		fails=$((fails + 1))
	fi
else
	verdict skip "init: socket directory back to ghmsock" "mutation did not match the init script"
	skips=$((skips + 1))
fi

fresh
baseline "baseline (after)"

rm -rf "$N"
printf '\nchecks/090 negative test: %d not caught, %d skipped\n' "$fails" "$skips"
[ "$fails" -eq 0 ] || exit 1
