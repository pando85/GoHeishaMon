#!/bin/sh
# check 095: the trial gate, executed.
#
# This does not grep the gate script for strings that look right. It runs the
# gate under the image's own BusyBox ash with stubs for fw_setenv, fw_printenv,
# reboot, logger, sleep and id, and asserts what actually happened: exit status,
# which programs ran, in what order, with what arguments.
#
# The one part that cannot be run here is the factory reset: do_reset stops
# sshd and rewrites UCI on absolute host paths, so driving it outside the device
# would damage the build machine. What is run instead is the half that concerns
# the gate (trial_files_preserve / trial_files_restore, sourced from the image's
# own copy with its paths pointed at a scratch tree), plus an ordering assertion
# that do_reset actually calls them around the wipe.
#
# Executed here:
#   1. Gate and commit scripts shipped root-owned executable.
#   2. rc.d S01 link exists and 01 precedes the collector, manager and buttons.
#   3. Gate refuses non-root: logs the refusal, does nothing else.
#   4. Committed state exits 0 without touching fw_setenv or rebooting.
#   5. Armed with a valid env: at the deadline it writes EXACTLY the validated
#      bootcmd and bootargs, verifies the readback, and reboots.
#   5b. Committed mid-window: stops, writes nothing, exits 0.
#   6. A revert env that fails any validation rule is NEVER written.
#   7. Commit refuses non-root and writes "committed" atomically.
#   8. Factory reset carries the three trial files across its wipe.
set -eu
cd "$QSCRATCH/rootfs"

WB=$QSCRATCH/095
BB=$QSCRATCH/rootfs/bin/busybox
GATE=$QSCRATCH/rootfs/usr/bin/gh_trial_gate.sh
COMMIT=$QSCRATCH/rootfs/usr/bin/gh_trial_commit.sh
RESET=$QSCRATCH/rootfs/usr/bin/gh_factory_reset.sh

# qemu-user for running the image's own ash.
QEMU=${QEMU_MIPS:-}
if [ -z "$QEMU" ]; then
	for c in qemu-mips-static qemu-mips /usr/bin/qemu-mips-static /usr/bin/qemu-mips; do
		if command -v "$c" >/dev/null 2>&1; then QEMU=$(command -v "$c"); break; fi
	done
fi
[ -n "$QEMU" ] || { echo "qemu-mips is not available to execute the gate"; exit 1; }
[ -x "$BB" ] || { echo "image busybox is missing"; exit 1; }

rm -rf "$WB"
mkdir -p "$WB/bin" "$WB/trace" "$WB/root/etc/gh" "$WB/rom/etc/gh"

# --- stubs -------------------------------------------------------------------
TRACE=$WB/trace/main
STATE=$WB/root/etc/gh/trial-state

# logger stub: records every call.
printf '#!/bin/sh\nprintf "logger:%%s\\n" "$*" >>"$GHM_TRACE"\n' >"$WB/bin/logger"

# sleep stub: records calls, and can flip the gate to committed partway through
# the window so the poll loop's disarm path is actually executed.
cat >"$WB/bin/sleep" <<'EOF'
#!/bin/sh
printf 'sleep:%s\n' "${1:-}" >>"$GHM_TRACE"
if [ -n "${GHM_COMMIT_AFTER:-}" ]; then
	_n=$(cat "$GHM_TRACE.count" 2>/dev/null || echo 0)
	_n=$((_n + 1))
	printf '%s' "$_n" >"$GHM_TRACE.count"
	if [ "$_n" -ge "$GHM_COMMIT_AFTER" ]; then
		printf 'committed' >"$GHM_STATE_FILE"
	fi
fi
EOF

# id stub: controllable UID.
cat >"$WB/bin/id" <<'EOF'
#!/bin/sh
printf '%s\n' "${GHM_FAKE_UID:-0}"
EOF

# fw_setenv stub: records calls, controllable success/failure, and remembers what
# it "wrote" so the gate's readback can be checked against the write.
cat >"$WB/bin/fw_setenv" <<'EOF'
#!/bin/sh
printf 'fw_setenv:%s:%s\n' "$1" "$2" >>"$GHM_TRACE"
printf '%s\n' "$2" >"$GHM_ENV_DIR/$1"
case "${GHM_FW_SETENV_RESULT:-ok}" in
	fail) exit 1 ;;
	*) exit 0 ;;
esac
EOF

# fw_printenv stub: returns what fw_setenv stored, or a lie on request.
cat >"$WB/bin/fw_printenv" <<'EOF'
#!/bin/sh
if [ -n "${GHM_PRINTENV_BROKEN:-}" ]; then
	printf '%s=garbage\n' "$1"
	exit 0
fi
if [ -f "$GHM_ENV_DIR/$1" ]; then
	printf '%s=%s\n' "$1" "$(cat "$GHM_ENV_DIR/$1")"
	exit 0
fi
printf '%s=\n' "$1"
exit 1
EOF

mkdir -p "$WB/env"

# reboot stub: records the call.
printf '#!/bin/sh\nprintf "reboot\\n" >>"$GHM_TRACE"\nexit 0\n' >"$WB/bin/reboot"

chmod 0755 "$WB/bin"/*

# --- helpers -----------------------------------------------------------------
# GH_TRIAL_POLL_INTERVAL=60 with the minimum window of 60 gives exactly one poll,
# so the deadline path is reached in one step instead of sixty.
run_gate() {
	GHM_TRACE="$TRACE" \
	GHM_STATE_FILE="$STATE" \
	GHM_ENV_DIR="$WB/env" \
	GHM_FAKE_UID="${GHM_FAKE_UID:-0}" \
	GHM_FW_SETENV_RESULT="${GHM_FW_SETENV_RESULT:-ok}" \
	GH_TRIAL_STATE_DIR="$WB/root/etc/gh" \
	GH_TRIAL_ROM_DIR="$WB/rom/etc/gh" \
	GH_TRIAL_POLL_INTERVAL="${GH_TRIAL_POLL_INTERVAL:-60}" \
	GH_TRIAL_RETRY_LIMIT="${GH_TRIAL_RETRY_LIMIT:-2}" \
	GHM_COMMIT_AFTER="${GHM_COMMIT_AFTER:-}" \
	GHM_PRINTENV_BROKEN="${GHM_PRINTENV_BROKEN:-}" \
	PATH="$WB/bin:/usr/bin:/bin" \
	"$QEMU" -L "$QSCRATCH/rootfs" "$BB" ash "$GATE"
}

run_commit() {
	GHM_TRACE="$TRACE" \
	GHM_STATE_FILE="$STATE" \
	GHM_FAKE_UID="${GHM_FAKE_UID:-0}" \
	GH_TRIAL_STATE_DIR="$WB/root/etc/gh" \
	PATH="$WB/bin:/usr/bin:/bin" \
	"$QEMU" -L "$QSCRATCH/rootfs" "$BB" ash "$COMMIT"
}

# Valid revert env values.
VALID_BOOTCMD="bootm 0x9fD10000"
VALID_BOOTARGS="board=CUS531 console=ttyS0,115200 mtdparts=spi0.0:256k(u-boot)ro,64k(u-boot-env),6464k(rootfs1|rootfs),6464k(rootfs2|rootfs),64k(apl),64k(config),1472k(kernel1),1472k(kernel2),64k(art) rootfstype=squashfs,jffs2 noinitrd"

write_revert_env() {
	printf 'bootcmd=%s\nbootargs=%s\n' "$VALID_BOOTCMD" "$VALID_BOOTARGS" \
		>"$WB/rom/etc/gh/trial-revert-env"
}

armed() {
	unset GHM_COMMIT_AFTER
	rm -f "$STATE"
	write_revert_env
	printf '60' >"$WB/root/etc/gh/trial-window"
	: >"$TRACE"
	: >"$WB/trace/main.count"
	rm -f "$WB/env/bootcmd" "$WB/env/bootargs"
}

never_wrote() {
	if grep -q '^fw_setenv:' "$TRACE"; then
		echo "$1"; exit 1
	fi
}

# --- 1: scripts shipped executable ------------------------------------------
[ -x "$GATE" ] || { echo "the image does not ship usr/bin/gh_trial_gate.sh executable"; exit 1; }
[ -x "$COMMIT" ] || { echo "the image does not ship usr/bin/gh_trial_commit.sh executable"; exit 1; }

# --- 2: rc.d S01 link exists and precedes everything that can hang ----------
_gate_link=""
for _f in etc/rc.d/S01*; do
	[ -L "$_f" ] || continue
	case "$(readlink "$_f")" in
		*ghm-trial-gate*) _gate_link=$_f ;;
	esac
done
[ -n "$_gate_link" ] || { echo "no rc.d S01 link for ghm-trial-gate"; exit 1; }
[ -f "etc/init.d/ghm-trial-gate" ] || { echo "rc.d S01 link does not resolve to an init script"; exit 1; }
grep -q '^START=1$' etc/init.d/ghm-trial-gate || {
	echo "the init script does not declare START=1"; exit 1; }

_gate_order=${_gate_link##*/S}
_gate_order=${_gate_order%%[!0-9]*}
_col_order=""
_mgr_order=""
_btn_order=""
for _f in etc/rc.d/S[0-9][0-9]*; do
	[ -L "$_f" ] || continue
	_num=${_f##*/S}
	_num=${_num%%[!0-9]*}
	case "${_f##*/}" in
		S*goheishamon) [ -z "$_col_order" ] && _col_order=$_num ;;
		S*goheishamon-manager) [ -z "$_mgr_order" ] && _mgr_order=$_num ;;
		S*goheishamon-buttons) [ -z "$_btn_order" ] && _btn_order=$_num ;;
	esac
done
[ -n "$_col_order" ] && [ -n "$_mgr_order" ] && [ -n "$_btn_order" ] || {
	echo "missing rc.d links for collector/manager/buttons"; exit 1; }
[ "$_gate_order" -lt "$_col_order" ] || { echo "gate S$_gate_order does not precede collector S$_col_order"; exit 1; }
[ "$_col_order" -lt "$_mgr_order" ] || { echo "collector S$_col_order does not precede manager S$_mgr_order"; exit 1; }
[ "$_mgr_order" -lt "$_btn_order" ] || { echo "manager S$_mgr_order does not precede buttons S$_btn_order"; exit 1; }

# --- 3: gate refuses non-root and does nothing else -------------------------
armed
if GHM_FAKE_UID=1000 run_gate >/dev/null 2>&1; then
	echo "gate succeeded as non-root"; exit 1
fi
grep -q 'refuse: not root' "$TRACE" || {
	echo "gate did not log 'refuse: not root' for a non-root uid"; exit 1; }
grep -q 'armed:' "$TRACE" && { echo "gate went armed as a non-root uid"; exit 1; }
never_wrote "gate wrote fw_setenv as a non-root uid"

# --- 4: committed state disarms without touching the environment ------------
armed
printf 'committed' >"$STATE"
if ! GHM_FAKE_UID=0 run_gate >/dev/null 2>&1; then
	echo "gate exited non-zero with a committed state"; exit 1
fi
grep -q 'disarmed: trial-state is committed' "$TRACE" || {
	echo "gate did not log disarming with a committed state"; exit 1; }
never_wrote "gate called fw_setenv with a committed state"
grep -q '^reboot$' "$TRACE" && { echo "gate rebooted with a committed state"; exit 1; }

# Any content other than exactly "committed" means the trial is not proven good.
armed
printf 'committed-ish' >"$STATE"
GHM_FAKE_UID=0 run_gate >/dev/null 2>&1 || true
grep -q 'armed: trial-state is not committed' "$TRACE" || {
	echo "gate treated a state other than 'committed' as committed"; exit 1; }

# --- 5: armed with a valid env writes exactly that env and reboots ----------
armed
grep -q '^fw_setenv:bootcmd:' "$TRACE" && { echo "gate wrote before its deadline"; exit 1; }
if ! GHM_FAKE_UID=0 run_gate >/dev/null 2>&1; then
	# The gate exits non-zero once it has reverted: its boot attempt is over.
	:
fi
grep -q "^fw_setenv:bootcmd:$VALID_BOOTCMD$" "$TRACE" || {
	echo "gate did not write the validated bootcmd at the deadline"; exit 1; }
grep -q "^fw_setenv:bootargs:$VALID_BOOTARGS$" "$TRACE" || {
	echo "gate did not write the validated bootargs at the deadline"; exit 1; }
grep -q '^reboot$' "$TRACE" || { echo "gate did not reboot after writing the env"; exit 1; }
# It has to have waited for the window, not reverted the moment it started.
_sleeps=$(grep -c '^sleep:' "$TRACE" || true)
[ "$_sleeps" -ge 1 ] || { echo "gate reverted without waiting for the window"; exit 1; }
# bootcmd must be written before bootargs and reboot after both.
_c=$(grep -n '^fw_setenv:bootcmd:' "$TRACE" | head -1 | cut -d: -f1)
_a=$(grep -n '^fw_setenv:bootargs:' "$TRACE" | head -1 | cut -d: -f1)
_r=$(grep -n '^reboot$' "$TRACE" | head -1 | cut -d: -f1)
[ "$_c" -lt "$_a" ] && [ "$_a" -lt "$_r" ] || {
	echo "gate wrote bootcmd/bootargs/reboot out of order"; exit 1; }

# A completely missing overlay must not remove the rollback target.
armed
rm -rf "$WB/root/etc/gh"
GHM_FAKE_UID=0 run_gate >/dev/null 2>&1 || true
grep -q "^fw_setenv:bootcmd:$VALID_BOOTCMD$" "$TRACE" || {
	echo "missing overlay prevented rollback"; exit 1; }
grep -q '^reboot
# Three polls of 20s against the 60s window; the stub commits after the second.
armed
if ! GHM_FAKE_UID=0 GHM_COMMIT_AFTER=2 GH_TRIAL_POLL_INTERVAL=20 run_gate >/dev/null 2>&1; then
	echo "gate did not exit cleanly when the commit landed mid-window"; exit 1
fi
grep -q 'disarmed at poll' "$TRACE" || {
	echo "gate did not notice a commit that landed mid-window"; exit 1; }
never_wrote "gate wrote the env after the trial was committed"

# --- 5c: a write the readback contradicts is not trusted --------------------
armed
GHM_FAKE_UID=0 GHM_PRINTENV_BROKEN=1 run_gate >/dev/null 2>&1 || true
grep -q 'readback mismatch' "$TRACE" || {
	echo "gate did not verify the environment it wrote"; exit 1; }
grep -q '^reboot$' "$TRACE" && { echo "gate rebooted on a readback mismatch"; exit 1; }

# --- 6: an env that fails validation is never written -----------------------
# One case per rule, so a mutation that removes a rule breaks exactly that case.

# bootcmd is not one of the two kernel entry points.
armed
printf 'bootcmd=bootm 0xdeadbeef\nbootargs=%s\n' "$VALID_BOOTARGS" >"$WB/rom/etc/gh/trial-revert-env"
GHM_FAKE_UID=0 run_gate >/dev/null 2>&1 || true
never_wrote "gate wrote a bootcmd that is not a valid kernel entry point"
grep -q "refuse: bootcmd 'bootm 0xdeadbeef' is not a valid kernel entry point" "$TRACE" || {
	echo "gate did not say why it refused the bootcmd"; exit 1; }

# bootargs lost its board/console/mtdparts prefix. Everything else about it is
# still correct, so only the prefix rule can refuse it.
armed
printf 'bootcmd=%s\nbootargs=%s\n' "$VALID_BOOTCMD" \
	"$(printf '%s' "$VALID_BOOTARGS" | sed 's/board=CUS531/board=OTHERBOARD/')" \
	>"$WB/rom/etc/gh/trial-revert-env"
GHM_FAKE_UID=0 run_gate >/dev/null 2>&1 || true
never_wrote "gate wrote bootargs without the required prefix"

# bootargs no longer names the squashfs+jffs2 root.
armed
printf 'bootcmd=%s\nbootargs=%s\n' "$VALID_BOOTCMD" \
	"$(printf '%s' "$VALID_BOOTARGS" | sed 's/rootfstype=squashfs,jffs2/rootfstype=squashfs/')" \
	>"$WB/rom/etc/gh/trial-revert-env"
GHM_FAKE_UID=0 run_gate >/dev/null 2>&1 || true
never_wrote "gate wrote bootargs without rootfstype=squashfs,jffs2"

# bootargs no longer describes every partition.
armed
printf 'bootcmd=%s\nbootargs=%s\n' "$VALID_BOOTCMD" \
	"$(printf '%s' "$VALID_BOOTARGS" | sed 's/1472k(kernel2),//')" \
	>"$WB/rom/etc/gh/trial-revert-env"
GHM_FAKE_UID=0 run_gate >/dev/null 2>&1 || true
never_wrote "gate wrote bootargs with a partition table that lost a kernel"

# A line that is neither bootcmd nor bootargs.
armed
write_revert_env
printf 'bootdelay=0\n' >>"$WB/rom/etc/gh/trial-revert-env"
GHM_FAKE_UID=0 run_gate >/dev/null 2>&1 || true
never_wrote "gate wrote an env file that contained an unexpected line"

# Only one of the two variables.
armed
printf 'bootcmd=%s\n' "$VALID_BOOTCMD" >"$WB/rom/etc/gh/trial-revert-env"
GHM_FAKE_UID=0 run_gate >/dev/null 2>&1 || true
never_wrote "gate wrote an env file that was missing bootargs"

# No env file at all.
armed
rm -f "$WB/rom/etc/gh/trial-revert-env"
GHM_FAKE_UID=0 run_gate >/dev/null 2>&1 || true
never_wrote "gate wrote fw_setenv with no revert env captured"

# A write that the environment rejects is retried, not trusted.
armed
GHM_FAKE_UID=0 GHM_FW_SETENV_RESULT=fail run_gate >/dev/null 2>&1 || true
grep -q 'revert env written and verified; rebooting' "$TRACE" && {
	echo "gate rebooted after fw_setenv failed"; exit 1; }
grep -q 'fw_setenv bootcmd failed' "$TRACE" || {
	echo "gate did not report a failing fw_setenv"; exit 1; }

# --- 7: commit refuses non-root, then writes atomically ---------------------
armed
rm -f "$STATE"
if GHM_FAKE_UID=1000 run_commit >/dev/null 2>&1; then
	echo "commit succeeded as non-root"; exit 1
fi
[ ! -e "$STATE" ] || { echo "commit wrote trial-state as a non-root uid"; exit 1; }

rm -f "$STATE"
if ! GHM_FAKE_UID=0 run_commit >/dev/null 2>&1; then
	echo "commit failed as root"; exit 1
fi
[ "$(cat "$STATE")" = "committed" ] || {
	echo "trial-state is not exactly 'committed': $(od -c "$STATE" | head -2)"; exit 1; }
[ "$(stat -c %a "$STATE" 2>/dev/null || echo unknown)" = "600" ] || {
	echo "trial-state mode is not 600"; exit 1; }
# No temporary left behind by the atomic rename.
_left=$(ls -1 "$WB/root/etc/gh" | grep -v -e '^trial-state$' -e '^trial-window$' -e '^trial-revert-env$' || true)
[ -z "$_left" ] || { echo "commit left scratch files in the state dir: $_left"; exit 1; }

# Committing must disarm the gate on the next run.
: >"$TRACE"
printf '60' >"$WB/root/etc/gh/trial-window"
if ! GHM_FAKE_UID=0 run_gate >/dev/null 2>&1; then
	echo "gate did not disarm after a commit"; exit 1
fi
never_wrote "gate reverted after the trial was committed"

# --- 8: factory reset carries the trial files across its wipe ---------------
[ -f "$RESET" ] || { echo "missing $RESET"; exit 1; }

SB=$WB/reset
rm -rf "$SB"
mkdir -p "$SB/rootfs/etc/gh" "$SB/tmp"

# Sourcing the image's own copy is how manager/tests/test_scripts.sh drives it:
# the file only runs main() when it is executed, so this defines the functions
# without touching anything.
(
	. "$RESET"
	TRIAL_STATE_DIR="$SB/rootfs/etc/gh"
	TRIAL_PRESERVE_DIR="$SB/tmp/gh-trial-preserve"
	log() { :; }
	sync() { :; }

	mkdir -p "$TRIAL_STATE_DIR"
	printf 'trial' >"$TRIAL_STATE_DIR/trial-state"
	printf 'bootcmd=%s\nbootargs=%s\n' "$VALID_BOOTCMD" "$VALID_BOOTARGS" \
		>"$TRIAL_STATE_DIR/trial-revert-env"
	printf '1800' >"$TRIAL_STATE_DIR/trial-window"
	mkdir -p "$TRIAL_STATE_DIR/mqtt-tls/a"
	printf 'secret' >"$TRIAL_STATE_DIR/mqtt-tls/a/client.key"

	trial_files_preserve || { echo "trial_files_preserve failed"; exit 1; }

	# The wipe, taken further than the reset does today: the whole directory is
	# gone, which is what a preserved-file test has to survive.
	rm -rf -- "$TRIAL_STATE_DIR"
	[ ! -d "$TRIAL_STATE_DIR" ] || { echo "the simulated wipe did not happen"; exit 1; }

	trial_files_restore || { echo "trial_files_restore failed"; exit 1; }

	for _n in trial-state trial-revert-env trial-window; do
		[ -f "$TRIAL_STATE_DIR/$_n" ] || { echo "factory reset lost $_n"; exit 1; }
	done
	[ "$(cat "$TRIAL_STATE_DIR/trial-state")" = "trial" ] || {
		echo "factory reset restored trial-state with the wrong content"; exit 1; }
	grep -q "^bootcmd=$VALID_BOOTCMD$" "$TRIAL_STATE_DIR/trial-revert-env" || {
		echo "factory reset restored trial-revert-env with the wrong content"; exit 1; }
	[ "$(cat "$TRIAL_STATE_DIR/trial-window")" = "1800" ] || {
		echo "factory reset restored trial-window with the wrong content"; exit 1; }
	for _n in trial-state trial-revert-env trial-window; do
		_m=$(stat -c %a "$TRIAL_STATE_DIR/$_n" 2>/dev/null || echo unknown)
		[ "$_m" = "600" ] || { echo "restored $_n has mode $_m, expected 600"; exit 1; }
	done
	# Nothing of the owner's survives: the TLS material is not carried back.
	[ ! -f "$TRIAL_STATE_DIR/mqtt-tls/a/client.key" ] || {
		echo "factory reset restored the previous owner's TLS material"; exit 1; }
	# The staging copy is removed once the restore is done.
	[ ! -e "$TRIAL_PRESERVE_DIR" ] || {
		echo "the preserved trial files were left on disk after the restore"; exit 1; }
) || exit 1

# And do_reset has to call them around the wipe, not somewhere else.
_body=$(awk '/^do_reset\(\) \{/,/^\}/' "$RESET")
[ -n "$_body" ] || { echo "cannot find do_reset in $RESET"; exit 1; }
for _fn in trial_files_preserve trial_files_restore; do
	printf '%s\n' "$_body" | grep -q "^\s*$_fn\b\|^\s*$_fn ||" || {
		echo "do_reset never calls $_fn: a factory reset would not preserve the trial files"; exit 1; }
done
_pre=$(printf '%s\n' "$_body" | grep -n 'trial_files_preserve' | head -1 | cut -d: -f1)
_wipe=$(printf '%s\n' "$_body" | grep -n 'MQTT_TLS_DIR' | head -1 | cut -d: -f1)
_post=$(printf '%s\n' "$_body" | grep -n 'trial_files_restore' | head -1 | cut -d: -f1)
[ "$_pre" -lt "$_wipe" ] || { echo "do_reset preserves the trial files after the wipe"; exit 1; }
[ "$_wipe" -lt "$_post" ] || { echo "do_reset restores the trial files before the wipe"; exit 1; }

echo "trial gate executed: shipped executable and started S01 before collector/manager/buttons; non-root refused without touching anything; committed state disarms; a valid env is written exactly and in order at the deadline, then reboot; a commit landing mid-window stops the gate; every failed validation rule refuses to write; a rejected fw_setenv is not trusted; commit is root-only, atomic and disarms the next run; factory reset carries the three trial files across its wipe"
 "$TRACE" || { echo "missing overlay prevented reboot"; exit 1; }
mkdir -p "$WB/root/etc/gh"

# An overlay file cannot override the immutable recovery target.
armed
printf 'bootcmd=bootm 0x9fE80000\nbootargs=%s\n' "$VALID_BOOTARGS" >"$WB/root/etc/gh/trial-revert-env"
GHM_FAKE_UID=0 run_gate >/dev/null 2>&1 || true
grep -q "^fw_setenv:bootcmd:$VALID_BOOTCMD$" "$TRACE" || {
	echo "overlay overrode immutable recovery target"; exit 1; }
rm -f "$WB/root/etc/gh/trial-revert-env"

# --- 5b: commit lands mid-window, gate stops without writing ----------------
# Three polls of 20s against the 60s window; the stub commits after the second.
armed
if ! GHM_FAKE_UID=0 GHM_COMMIT_AFTER=2 GH_TRIAL_POLL_INTERVAL=20 run_gate >/dev/null 2>&1; then
	echo "gate did not exit cleanly when the commit landed mid-window"; exit 1
fi
grep -q 'disarmed at poll' "$TRACE" || {
	echo "gate did not notice a commit that landed mid-window"; exit 1; }
never_wrote "gate wrote the env after the trial was committed"

# --- 5c: a write the readback contradicts is not trusted --------------------
armed
GHM_FAKE_UID=0 GHM_PRINTENV_BROKEN=1 run_gate >/dev/null 2>&1 || true
grep -q 'readback mismatch' "$TRACE" || {
	echo "gate did not verify the environment it wrote"; exit 1; }
grep -q '^reboot$' "$TRACE" && { echo "gate rebooted on a readback mismatch"; exit 1; }

# --- 6: an env that fails validation is never written -----------------------
# One case per rule, so a mutation that removes a rule breaks exactly that case.

# bootcmd is not one of the two kernel entry points.
armed
printf 'bootcmd=bootm 0xdeadbeef\nbootargs=%s\n' "$VALID_BOOTARGS" >"$WB/rom/etc/gh/trial-revert-env"
GHM_FAKE_UID=0 run_gate >/dev/null 2>&1 || true
never_wrote "gate wrote a bootcmd that is not a valid kernel entry point"
grep -q "refuse: bootcmd 'bootm 0xdeadbeef' is not a valid kernel entry point" "$TRACE" || {
	echo "gate did not say why it refused the bootcmd"; exit 1; }

# bootargs lost its board/console/mtdparts prefix. Everything else about it is
# still correct, so only the prefix rule can refuse it.
armed
printf 'bootcmd=%s\nbootargs=%s\n' "$VALID_BOOTCMD" \
	"$(printf '%s' "$VALID_BOOTARGS" | sed 's/board=CUS531/board=OTHERBOARD/')" \
	>"$WB/rom/etc/gh/trial-revert-env"
GHM_FAKE_UID=0 run_gate >/dev/null 2>&1 || true
never_wrote "gate wrote bootargs without the required prefix"

# bootargs no longer names the squashfs+jffs2 root.
armed
printf 'bootcmd=%s\nbootargs=%s\n' "$VALID_BOOTCMD" \
	"$(printf '%s' "$VALID_BOOTARGS" | sed 's/rootfstype=squashfs,jffs2/rootfstype=squashfs/')" \
	>"$WB/rom/etc/gh/trial-revert-env"
GHM_FAKE_UID=0 run_gate >/dev/null 2>&1 || true
never_wrote "gate wrote bootargs without rootfstype=squashfs,jffs2"

# bootargs no longer describes every partition.
armed
printf 'bootcmd=%s\nbootargs=%s\n' "$VALID_BOOTCMD" \
	"$(printf '%s' "$VALID_BOOTARGS" | sed 's/1472k(kernel2),//')" \
	>"$WB/rom/etc/gh/trial-revert-env"
GHM_FAKE_UID=0 run_gate >/dev/null 2>&1 || true
never_wrote "gate wrote bootargs with a partition table that lost a kernel"

# A line that is neither bootcmd nor bootargs.
armed
write_revert_env
printf 'bootdelay=0\n' >>"$WB/rom/etc/gh/trial-revert-env"
GHM_FAKE_UID=0 run_gate >/dev/null 2>&1 || true
never_wrote "gate wrote an env file that contained an unexpected line"

# Only one of the two variables.
armed
printf 'bootcmd=%s\n' "$VALID_BOOTCMD" >"$WB/rom/etc/gh/trial-revert-env"
GHM_FAKE_UID=0 run_gate >/dev/null 2>&1 || true
never_wrote "gate wrote an env file that was missing bootargs"

# No env file at all.
armed
rm -f "$WB/rom/etc/gh/trial-revert-env"
GHM_FAKE_UID=0 run_gate >/dev/null 2>&1 || true
never_wrote "gate wrote fw_setenv with no revert env captured"

# A write that the environment rejects is retried, not trusted.
armed
GHM_FAKE_UID=0 GHM_FW_SETENV_RESULT=fail run_gate >/dev/null 2>&1 || true
grep -q 'revert env written and verified; rebooting' "$TRACE" && {
	echo "gate rebooted after fw_setenv failed"; exit 1; }
grep -q 'fw_setenv bootcmd failed' "$TRACE" || {
	echo "gate did not report a failing fw_setenv"; exit 1; }

# --- 7: commit refuses non-root, then writes atomically ---------------------
armed
rm -f "$STATE"
if GHM_FAKE_UID=1000 run_commit >/dev/null 2>&1; then
	echo "commit succeeded as non-root"; exit 1
fi
[ ! -e "$STATE" ] || { echo "commit wrote trial-state as a non-root uid"; exit 1; }

rm -f "$STATE"
if ! GHM_FAKE_UID=0 run_commit >/dev/null 2>&1; then
	echo "commit failed as root"; exit 1
fi
[ "$(cat "$STATE")" = "committed" ] || {
	echo "trial-state is not exactly 'committed': $(od -c "$STATE" | head -2)"; exit 1; }
[ "$(stat -c %a "$STATE" 2>/dev/null || echo unknown)" = "600" ] || {
	echo "trial-state mode is not 600"; exit 1; }
# No temporary left behind by the atomic rename.
_left=$(ls -1 "$WB/root/etc/gh" | grep -v -e '^trial-state$' -e '^trial-window$' -e '^trial-revert-env$' || true)
[ -z "$_left" ] || { echo "commit left scratch files in the state dir: $_left"; exit 1; }

# Committing must disarm the gate on the next run.
: >"$TRACE"
printf '60' >"$WB/root/etc/gh/trial-window"
if ! GHM_FAKE_UID=0 run_gate >/dev/null 2>&1; then
	echo "gate did not disarm after a commit"; exit 1
fi
never_wrote "gate reverted after the trial was committed"

# --- 8: factory reset carries the trial files across its wipe ---------------
[ -f "$RESET" ] || { echo "missing $RESET"; exit 1; }

SB=$WB/reset
rm -rf "$SB"
mkdir -p "$SB/rootfs/etc/gh" "$SB/tmp"

# Sourcing the image's own copy is how manager/tests/test_scripts.sh drives it:
# the file only runs main() when it is executed, so this defines the functions
# without touching anything.
(
	. "$RESET"
	TRIAL_STATE_DIR="$SB/rootfs/etc/gh"
	TRIAL_PRESERVE_DIR="$SB/tmp/gh-trial-preserve"
	log() { :; }
	sync() { :; }

	mkdir -p "$TRIAL_STATE_DIR"
	printf 'trial' >"$TRIAL_STATE_DIR/trial-state"
	printf 'bootcmd=%s\nbootargs=%s\n' "$VALID_BOOTCMD" "$VALID_BOOTARGS" \
		>"$TRIAL_STATE_DIR/trial-revert-env"
	printf '1800' >"$TRIAL_STATE_DIR/trial-window"
	mkdir -p "$TRIAL_STATE_DIR/mqtt-tls/a"
	printf 'secret' >"$TRIAL_STATE_DIR/mqtt-tls/a/client.key"

	trial_files_preserve || { echo "trial_files_preserve failed"; exit 1; }

	# The wipe, taken further than the reset does today: the whole directory is
	# gone, which is what a preserved-file test has to survive.
	rm -rf -- "$TRIAL_STATE_DIR"
	[ ! -d "$TRIAL_STATE_DIR" ] || { echo "the simulated wipe did not happen"; exit 1; }

	trial_files_restore || { echo "trial_files_restore failed"; exit 1; }

	for _n in trial-state trial-revert-env trial-window; do
		[ -f "$TRIAL_STATE_DIR/$_n" ] || { echo "factory reset lost $_n"; exit 1; }
	done
	[ "$(cat "$TRIAL_STATE_DIR/trial-state")" = "trial" ] || {
		echo "factory reset restored trial-state with the wrong content"; exit 1; }
	grep -q "^bootcmd=$VALID_BOOTCMD$" "$TRIAL_STATE_DIR/trial-revert-env" || {
		echo "factory reset restored trial-revert-env with the wrong content"; exit 1; }
	[ "$(cat "$TRIAL_STATE_DIR/trial-window")" = "1800" ] || {
		echo "factory reset restored trial-window with the wrong content"; exit 1; }
	for _n in trial-state trial-revert-env trial-window; do
		_m=$(stat -c %a "$TRIAL_STATE_DIR/$_n" 2>/dev/null || echo unknown)
		[ "$_m" = "600" ] || { echo "restored $_n has mode $_m, expected 600"; exit 1; }
	done
	# Nothing of the owner's survives: the TLS material is not carried back.
	[ ! -f "$TRIAL_STATE_DIR/mqtt-tls/a/client.key" ] || {
		echo "factory reset restored the previous owner's TLS material"; exit 1; }
	# The staging copy is removed once the restore is done.
	[ ! -e "$TRIAL_PRESERVE_DIR" ] || {
		echo "the preserved trial files were left on disk after the restore"; exit 1; }
) || exit 1

# And do_reset has to call them around the wipe, not somewhere else.
_body=$(awk '/^do_reset\(\) \{/,/^\}/' "$RESET")
[ -n "$_body" ] || { echo "cannot find do_reset in $RESET"; exit 1; }
for _fn in trial_files_preserve trial_files_restore; do
	printf '%s\n' "$_body" | grep -q "^\s*$_fn\b\|^\s*$_fn ||" || {
		echo "do_reset never calls $_fn: a factory reset would not preserve the trial files"; exit 1; }
done
_pre=$(printf '%s\n' "$_body" | grep -n 'trial_files_preserve' | head -1 | cut -d: -f1)
_wipe=$(printf '%s\n' "$_body" | grep -n 'MQTT_TLS_DIR' | head -1 | cut -d: -f1)
_post=$(printf '%s\n' "$_body" | grep -n 'trial_files_restore' | head -1 | cut -d: -f1)
[ "$_pre" -lt "$_wipe" ] || { echo "do_reset preserves the trial files after the wipe"; exit 1; }
[ "$_wipe" -lt "$_post" ] || { echo "do_reset restores the trial files before the wipe"; exit 1; }

echo "trial gate executed: shipped executable and started S01 before collector/manager/buttons; non-root refused without touching anything; committed state disarms; a valid env is written exactly and in order at the deadline, then reboot; a commit landing mid-window stops the gate; every failed validation rule refuses to write; a rejected fw_setenv is not trusted; commit is root-only, atomic and disarms the next run; factory reset carries the three trial files across its wipe"
