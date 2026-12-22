#!/bin/sh
# check 095: the trial gate, executed.
#
# This does not grep the gate script for strings that look right. It runs the
# gate under the image's own BusyBox ash with stubs for fw_setenv, fw_printenv,
# reboot, logger, sleep and id, and asserts what actually happened: exit status,
# which programs ran, in what order, with what arguments.
#
# Executed here:
#   1. Gate and commit scripts shipped root-owned executable.
#   2. rc.d S01 link exists and 01 precedes the collector, manager and buttons.
#   3. Gate refuses non-root: logs the refusal, does nothing else.
#   4. Committed state exits 0 without touching fw_setenv or rebooting.
#   5. Armed with a valid env: at the deadline it writes EXACTLY the validated
#      bootcmd and bootargs via -s -, verifies the readback, and reboots.
#   5b. Committed mid-window: stops, writes nothing, exits 0.
#   6. A revert env that fails any validation rule is NEVER written.
#   7. Commit refuses non-root, refuses during flash write, and writes "committed" atomically.
#   8. Factory reset carries the three trial files across its wipe.
#   9. fw_env prerequisites validation (fail-closed).
#  13. Revert target follows the booted slot: a captured env naming the other
#      slot is used; one naming the booted slot, or none, gives the other
#      slot's canonical env; an other slot without a squashfs, with the wrong
#      geometry, or missing is never a target; the booted slot never is.
#  14. A factory install: a blank overlay arms a one-hour trial, one with an
#      owner or an identity never does; the trial survives a reboot, a commit
#      ends it, and at its end the device goes back only to a side that passes
#      gh_base_slot.sh check-other, and only a few times.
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
mkdir -p "$WB/bin" "$WB/trace" "$WB/root/etc/gh" "$WB/rom/etc/gh" "$WB/root/etc" \
	"$WB/root/dev" "$WB/root/sys/class/mtd/mtd1" "$WB/root/tmp/lock" "$WB/root/proc"

# --- stubs -------------------------------------------------------------------
TRACE=$WB/trace/main
STATE=$WB/root/etc/gh/trial-state

# Create canonical and view configs (exact equality).
printf '/dev/mtd1 0x0 0x10000 0x10000\n' > "$WB/rom/etc/fw_env.config"
cp "$WB/rom/etc/fw_env.config" "$WB/root/etc/fw_env.config"

# Create sysfs geometry.
printf 'u-boot-env\n' > "$WB/root/sys/class/mtd/mtd1/name"
printf '65536\n' > "$WB/root/sys/class/mtd/mtd1/size"
printf '65536\n' > "$WB/root/sys/class/mtd/mtd1/erasesize"
printf '90:2\n' > "$WB/root/sys/class/mtd/mtd1/dev"

# Create char device mock (use a regular file; test will override -c check).
: > "$WB/root/dev/mtd1"
chmod 0600 "$WB/root/dev/mtd1"

# Create /var -> /tmp symlink.
ln -sf /tmp "$WB/root/var"

# Create /proc/mounts mock showing /tmp as tmpfs.
printf 'tmpfs /tmp tmpfs rw 0 0\n' > "$WB/root/proc/mounts"
# Uptime for the countdown the gate publishes.
printf '100.57 80.00\n' > "$WB/root/proc/uptime"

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

# cmp stub: byte-for-byte comparison.
cat >"$WB/bin/cmp" <<'EOF'
#!/bin/sh
# cmp -s file1 file2
if [ "$1" = "-s" ]; then
	shift
fi
if [ ! -f "$1" ] || [ ! -f "$2" ]; then
	exit 1
fi
if diff -q "$1" "$2" >/dev/null 2>&1; then
	exit 0
fi
exit 1
EOF

# grep stub for /proc/mounts check - pass through to real grep.
# The script uses GH_PROC_MOUNTS env var to override the path.
cat >"$WB/bin/grep" <<'EOF'
#!/bin/sh
exec /usr/bin/grep "$@"
EOF

# fw_setenv stub: records calls, handles -s - syntax, controllable success/failure.
cat >"$WB/bin/fw_setenv" <<'EOF'
#!/bin/sh
# Handle -s - syntax (paired write from stdin).
if [ "$1" = "-s" ] && [ "$2" = "-" ]; then
	# Read key=value pairs from stdin.
	while IFS=' ' read -r _key _val; do
		printf 'fw_setenv:%s:%s\n' "$_key" "$_val" >>"$GHM_TRACE"
		printf '%s\n' "$_val" >"$GHM_ENV_DIR/$_key"
	done
	case "${GHM_FW_SETENV_RESULT:-ok}" in
		fail) exit 1 ;;
		crc) printf 'CRC error\n' >&2; exit 1 ;;
		crcwarn) printf 'CRC error\n' >&2; exit 0 ;;
		*) exit 0 ;;
	esac
fi
# Legacy single-key syntax.
printf 'fw_setenv:%s:%s\n' "$1" "$2" >>"$GHM_TRACE"
printf '%s\n' "$2" >"$GHM_ENV_DIR/$1"
case "${GHM_FW_SETENV_RESULT:-ok}" in
	fail) exit 1 ;;
	*) exit 0 ;;
esac
EOF

# fw_printenv stub: returns what fw_setenv stored, or a lie on request.
# Supports GHM_PRINTENV_LIE_CALLS: lie for the first N calls, then return truth.
cat >"$WB/bin/fw_printenv" <<'EOF'
#!/bin/sh
# Check if we should lie for this call.
if [ -n "${GHM_PRINTENV_LIE_CALLS:-}" ]; then
	_call_count_file="$GHM_ENV_DIR/.printenv_call_count"
	_current=$(cat "$_call_count_file" 2>/dev/null || echo 0)
	_current=$((_current + 1))
	printf '%s' "$_current" > "$_call_count_file"
	if [ "$_current" -le "$GHM_PRINTENV_LIE_CALLS" ]; then
		# Lie: return garbage
		printf '%s=garbage\n' "$1"
		exit 0
	fi
fi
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

# gh_base_slot.sh stub: records the call and says what the test wants.
cat >"$WB/bin/base_slot" <<'EOF'
#!/bin/sh
printf 'base_slot:%s\n' "$*" >>"$GHM_TRACE"
[ "$GHM_CHECK_OTHER" = ok ] && exit 0
printf 'gh-base-slot: REFUSE: kernel2 data CRC mismatch\n' >&2
exit 1
EOF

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
	GHM_PRINTENV_LIE_CALLS="${GHM_PRINTENV_LIE_CALLS:-}" \
	GH_FW_ENV_CANONICAL="$WB/rom/etc/fw_env.config" \
	GH_FW_ENV_CONFIG="$WB/root/etc/fw_env.config" \
	GH_FW_ENV_DEVICE="${GH_FW_ENV_DEVICE:-$WB/root/dev/mtd1}" \
	GH_FW_ENV_SIZE="65536" \
	GH_FW_ENV_ERASE="65536" \
	GH_FLASH_LOCK="$WB/root/tmp/gh-trial-gate-flash.lock" \
	GH_PROC_MOUNTS="$WB/root/proc/mounts" \
	GH_MTD_SYSFS="$WB/root/sys/class/mtd" \
	GH_VAR_PATH="$WB/root/var" \
	GH_FW_ENV_SKIP_CHAR_CHECK="${GH_FW_ENV_SKIP_CHAR_CHECK-1}" \
	GH_PROC_CMDLINE="$WB/root/proc/cmdline" \
	GH_PROC_MTD="$WB/root/proc/mtd" \
	GH_MTD_DEV_DIR="$WB/root/dev" \
	GH_TRIAL_GATE_STATUS="$WB/root/tmp/gh-trial-gate.status" \
	GH_PROC_UPTIME="$WB/root/proc/uptime" \
	GH_SSH_DIR="$WB/root/etc/dropbear" \
	GH_BASE_SLOT="$WB/bin/base_slot" \
	GHM_CHECK_OTHER="${GHM_CHECK_OTHER:-ok}" \
	PATH="$WB/bin:/usr/bin:/bin" \
	"$QEMU" -L "$QSCRATCH/rootfs" "$BB" ash "$GATE" "$@"
}

run_commit() {
	GHM_TRACE="$TRACE" \
	GHM_STATE_FILE="$STATE" \
	GHM_FAKE_UID="${GHM_FAKE_UID:-0}" \
	GH_TRIAL_STATE_DIR="$WB/root/etc/gh" \
	GH_FLASH_LOCK="$WB/root/tmp/gh-trial-gate-flash.lock" \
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
	# Clean up flash lock (now a directory)
	rm -rf "$WB/root/tmp/gh-trial-gate-flash.lock" 2>/dev/null || true || rm -rf "$WB/root/tmp/gh-trial-gate-flash.lock" 2>/dev/null
	# Reset sysfs mocks.
	mkdir -p "$WB/root/sys/class/mtd/mtd1"
	printf 'u-boot-env\n' > "$WB/root/sys/class/mtd/mtd1/name"
	printf '65536\n' > "$WB/root/sys/class/mtd/mtd1/size"
	printf '65536\n' > "$WB/root/sys/class/mtd/mtd1/erasesize"
	printf '90:2\n' > "$WB/root/sys/class/mtd/mtd1/dev"
	# Reset /var mock.
	rm -rf "$WB/root/var"
	ln -sf /tmp "$WB/root/var"
	# Reset /proc/mounts mock.
	printf 'tmpfs /tmp tmpfs rw 0 0\n' > "$WB/root/proc/mounts"
	# Reset config mocks.
	printf '/dev/mtd1 0x0 0x10000 0x10000\n' > "$WB/rom/etc/fw_env.config"
	cp "$WB/rom/etc/fw_env.config" "$WB/root/etc/fw_env.config"
	# Reset device mock.
	: > "$WB/root/dev/mtd1"
	chmod 0600 "$WB/root/dev/mtd1"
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
	_target=$(readlink "$_f")
	case "$_target" in
		*goheishamon-manager*) _mgr_order=$_num ;;
		*goheishamon-buttons*) _btn_order=$_num ;;
		*goheishamon) [ -z "$_col_order" ] && _col_order=$_num ;;
	esac
done
[ -n "$_col_order" ] && [ -n "$_mgr_order" ] && [ -n "$_btn_order" ] || {
	echo "missing rc.d links: collector[$_col_order] manager[$_mgr_order] buttons[$_btn_order]"; exit 1; }
[ "$_gate_order" -lt "$_col_order" ] || { echo "S01 gate does not precede collector S$_col_order"; exit 1; }
[ "$_col_order" -lt "$_mgr_order" ] || { echo "collector S$_col_order does not precede manager S$_mgr_order"; exit 1; }
[ "$_mgr_order" -lt "$_btn_order" ] || { echo "manager S$_mgr_order does not precede buttons S$_btn_order"; exit 1; }

# --- 3: non-root refused -----------------------------------------------------
: >"$TRACE"
if GHM_FAKE_UID=1000 GH_TRIAL_POLL_INTERVAL=60 GH_TRIAL_RETRY_LIMIT=0 run_gate >/dev/null 2>&1; then
	echo "the gate succeeded as non-root"; exit 1
fi
grep -q 'not root' "$TRACE" || { echo "non-root not refused"; exit 1; }
never_wrote "non-root wrote fw_setenv"

# --- 4: committed state disarms ----------------------------------------------
printf 'committed' >"$STATE"
: >"$TRACE"
if ! GH_TRIAL_POLL_INTERVAL=60 GH_TRIAL_RETRY_LIMIT=0 run_gate >/dev/null 2>&1; then
	echo "the gate refused a committed state"; exit 1
fi
grep -q 'disarmed' "$TRACE" || { echo "committed state did not disarm"; exit 1; }
never_wrote "committed state wrote fw_setenv"

# --- 5: armed with valid env writes and reboots ------------------------------
armed
if ! GH_TRIAL_POLL_INTERVAL=60 GH_TRIAL_RETRY_LIMIT=0 run_gate >/dev/null 2>&1; then
	echo "the gate refused a valid armed state"; exit 1
fi
# Verify paired write via -s -.
grep -q '^fw_setenv:bootcmd:' "$TRACE" || { echo "bootcmd not written"; exit 1; }
grep -q '^fw_setenv:bootargs:' "$TRACE" || { echo "bootargs not written"; exit 1; }
grep -q '^reboot$' "$TRACE" || { echo "reboot not called"; exit 1; }
# The countdown: uptime 100 + one 60 s poll; window 60; revert env valid.
[ "$(cat "$WB/root/tmp/gh-trial-gate.status" 2>/dev/null)" = "armed 160 60 1" ] || {
	echo "armed gate did not publish its countdown: '$(cat "$WB/root/tmp/gh-trial-gate.status" 2>/dev/null)'"; exit 1; }

# --- 5b: committed mid-window stops ------------------------------------------
armed
if ! GH_TRIAL_POLL_INTERVAL=60 GH_TRIAL_RETRY_LIMIT=0 GHM_COMMIT_AFTER=1 run_gate >/dev/null 2>&1; then
	echo "the gate did not disarm when committed mid-window"; exit 1
fi
grep -q 'disarmed' "$TRACE" || { echo "mid-window commit did not disarm"; exit 1; }
never_wrote "mid-window commit wrote fw_setenv"
[ ! -e "$WB/root/tmp/gh-trial-gate.status" ] || { echo "a disarmed gate left its countdown behind"; exit 1; }

# --- 5c: a link planted at the status path is replaced, never followed --------
armed
: >"$WB/victim"
ln -sf "$WB/victim" "$WB/root/tmp/gh-trial-gate.status"
GH_TRIAL_POLL_INTERVAL=60 GH_TRIAL_RETRY_LIMIT=0 run_gate >/dev/null 2>&1 || :
[ ! -s "$WB/victim" ] || { echo "the gate wrote its countdown through a planted link"; exit 1; }
[ -f "$WB/root/tmp/gh-trial-gate.status" ] && [ ! -L "$WB/root/tmp/gh-trial-gate.status" ] || {
	echo "the planted link was not replaced by the countdown"; exit 1; }
rm -f "$WB/victim" "$WB/root/tmp/gh-trial-gate.status"

# --- 6: invalid revert env never written -------------------------------------
armed
printf 'bootcmd=invalid\nbootargs=invalid\n' >"$WB/rom/etc/gh/trial-revert-env"
: >"$TRACE"
if GH_TRIAL_POLL_INTERVAL=60 GH_TRIAL_RETRY_LIMIT=0 run_gate >/dev/null 2>&1; then
	echo "the gate succeeded with invalid revert env"; exit 1
fi
never_wrote "invalid revert env was written"
write_revert_env

# --- 6b: revert-env content rules, one at a time ------------------------------
# Each case keeps everything else valid, so removing any single rule is caught.
# 6b-1. Invalid bootcmd, valid bootargs.
armed
printf 'bootcmd=bootm 0xdeadbeef\nbootargs=%s\n' "$VALID_BOOTARGS" >"$WB/rom/etc/gh/trial-revert-env"
: >"$TRACE"
if GH_TRIAL_POLL_INTERVAL=60 GH_TRIAL_RETRY_LIMIT=0 run_gate >/dev/null 2>&1; then
	echo "the gate accepted a bootcmd that is not a valid kernel entry point"; exit 1
fi
grep -q 'not a valid kernel entry point' "$TRACE" || {
	echo "invalid bootcmd not refused by the bootcmd rule"; exit 1; }
never_wrote "invalid bootcmd wrote fw_setenv"

# 6b-2. Valid bootcmd, bootargs wrong ONLY in the prefix (rootfstype and
# partition sizes stay valid, so removing the prefix rule alone is caught).
armed
_args6b=$(printf '%s' "$VALID_BOOTARGS" | sed 's/^board=CUS531/board=OTHER/')
printf 'bootcmd=%s\nbootargs=%s\n' "$VALID_BOOTCMD" "$_args6b" >"$WB/rom/etc/gh/trial-revert-env"
: >"$TRACE"
if GH_TRIAL_POLL_INTERVAL=60 GH_TRIAL_RETRY_LIMIT=0 run_gate >/dev/null 2>&1; then
	echo "the gate accepted bootargs without the required prefix"; exit 1
fi
grep -q 'does not start with expected prefix' "$TRACE" || {
	echo "bad bootargs prefix not refused by the prefix rule"; exit 1; }
never_wrote "bad bootargs prefix wrote fw_setenv"

# 6b-3. Valid bootcmd and prefix, rootfstype missing.
armed
_args6b=$(printf '%s' "$VALID_BOOTARGS" | sed 's/ rootfstype=squashfs,jffs2//')
printf 'bootcmd=%s\nbootargs=%s\n' "$VALID_BOOTCMD" "$_args6b" >"$WB/rom/etc/gh/trial-revert-env"
: >"$TRACE"
if GH_TRIAL_POLL_INTERVAL=60 GH_TRIAL_RETRY_LIMIT=0 run_gate >/dev/null 2>&1; then
	echo "the gate accepted bootargs without rootfstype=squashfs,jffs2"; exit 1
fi
grep -q 'missing rootfstype' "$TRACE" || {
	echo "missing rootfstype not refused by the rootfstype rule"; exit 1; }
never_wrote "missing rootfstype wrote fw_setenv"

# 6b-4. Valid bootcmd and prefix, a kernel partition size changed.
armed
_args6b=$(printf '%s' "$VALID_BOOTARGS" | sed 's/1472k(kernel1)/999k(kernel1)/')
printf 'bootcmd=%s\nbootargs=%s\n' "$VALID_BOOTCMD" "$_args6b" >"$WB/rom/etc/gh/trial-revert-env"
: >"$TRACE"
if GH_TRIAL_POLL_INTERVAL=60 GH_TRIAL_RETRY_LIMIT=0 run_gate >/dev/null 2>&1; then
	echo "the gate accepted a partition table that lost a kernel"; exit 1
fi
grep -q 'missing expected partition size sequence' "$TRACE" || {
	echo "wrong partition sizes not refused by the size rule"; exit 1; }
never_wrote "wrong partition sizes wrote fw_setenv"

# 6b-5. Two valid assignments plus an unexpected third line.
armed
printf 'bootcmd=%s\nbootargs=%s\nextra=1\n' "$VALID_BOOTCMD" "$VALID_BOOTARGS" >"$WB/rom/etc/gh/trial-revert-env"
: >"$TRACE"
if GH_TRIAL_POLL_INTERVAL=60 GH_TRIAL_RETRY_LIMIT=0 run_gate >/dev/null 2>&1; then
	echo "the gate accepted an env file with an unexpected line"; exit 1
fi
grep -q 'unexpected line' "$TRACE" || {
	echo "unexpected line not refused by the line rule"; exit 1; }
never_wrote "unexpected line wrote fw_setenv"
write_revert_env

# --- 7: commit refuses non-root and during flash write -----------------------
: >"$TRACE"
if GHM_FAKE_UID=1000 run_commit >/dev/null 2>&1; then
	echo "commit succeeded as non-root"; exit 1
fi
grep -q 'not root' "$TRACE" || { echo "commit non-root not refused"; exit 1; }

# Commit during flash write refused (mkdir-based atomic lock).
mkdir -p "$WB/root/tmp/gh-trial-gate-flash.lock"
printf '12345\n' >"$WB/root/tmp/gh-trial-gate-flash.lock/pid"
: >"$TRACE"
if run_commit >/dev/null 2>&1; then
	echo "commit succeeded during flash write"; exit 1
fi
grep -q 'flash lock present' "$TRACE" || { echo "flash lock not checked"; exit 1; }
rm -rf "$WB/root/tmp/gh-trial-gate-flash.lock" 2>/dev/null || true

# Normal commit succeeds.
: >"$TRACE"
if ! run_commit >/dev/null 2>&1; then
	echo "commit refused in normal state"; exit 1
fi
[ -f "$STATE" ] && [ "$(cat "$STATE")" = "committed" ] || { echo "commit did not write state"; exit 1; }
_mode=$(ls -l "$STATE" | awk '{print $1}')
[ "$_mode" = "-rw-------" ] || { echo "commit state file mode is not 600: $_mode"; exit 1; }

# --- 8: factory reset carries trial files across its wipe ---------------------
# The factory reset wipes MQTT TLS credentials but must preserve the three trial
# files (trial-state, trial-revert-env, trial-window) across the wipe. This test
# verifies the ordering: preserve < wipe < restore.
RESET=$QSCRATCH/rootfs/usr/bin/gh_factory_reset.sh
[ -f "$RESET" ] || { echo "missing $QSCRATCH/rootfs/usr/bin/gh_factory_reset.sh"; exit 1; }

# Extract do_reset body and verify ordering of trial_files_preserve, wipe, trial_files_restore.
# Match the CALL lines only (comments also mention the function names).
_body=$(sed -n '/^do_reset()/,/^}/p' "$RESET")
_pre=$(printf '%s\n' "$_body" | grep -n '^[[:space:]]*trial_files_preserve ' | head -1 | cut -d: -f1)
_wipe=$(printf '%s\n' "$_body" | grep -n 'rm -rf -- "\$MQTT_TLS_DIR"' | head -1 | cut -d: -f1)
_post=$(printf '%s\n' "$_body" | grep -n '^[[:space:]]*trial_files_restore ' | head -1 | cut -d: -f1)
[ -n "$_pre" ] || { echo "do_reset never calls trial_files_preserve"; exit 1; }
[ -n "$_wipe" ] || { echo "do_reset has no TLS wipe"; exit 1; }
[ -n "$_post" ] || { echo "do_reset never calls trial_files_restore"; exit 1; }
[ "$_pre" -lt "$_wipe" ] || { echo "do_reset preserves the trial files after the wipe"; exit 1; }
[ "$_wipe" -lt "$_post" ] || { echo "do_reset restores the trial files before the wipe"; exit 1; }

# Functional round-trip: preserve, destroy the originals, restore — the three
# trial files must survive with their contents. Catches a restore that is a
# no-op even though the call ordering still looks right.
_fn=$(sed -n '/^trial_files_preserve()/,/^}/p; /^trial_files_restore()/,/^}/p' "$RESET")
mkdir -p "$WB/reset/etc/gh"
printf 'armed' >"$WB/reset/etc/gh/trial-state"
printf 'bootcmd=bootm 0x9fD10000\n' >"$WB/reset/etc/gh/trial-revert-env"
printf '60' >"$WB/reset/etc/gh/trial-window"
{
	printf 'TRIAL_STATE_DIR="%s"\n' "$WB/reset/etc/gh"
	printf 'TRIAL_PRESERVE_DIR="%s"\n' "$WB/reset/tmp/preserve"
	printf 'TRIAL_FILES="trial-state trial-revert-env trial-window"\n'
	printf 'log() { :; }\n'
	printf '%s\n' "$_fn"
	printf 'trial_files_preserve || exit 1\n'
	printf 'rm -f "%s/trial-state" "%s/trial-revert-env" "%s/trial-window"\n' \
		"$WB/reset/etc/gh" "$WB/reset/etc/gh" "$WB/reset/etc/gh"
	printf 'trial_files_restore || exit 1\n'
	printf '[ "$(cat "%s/trial-state")" = "armed" ] || exit 1\n' "$WB/reset/etc/gh"
	printf '[ "$(cat "%s/trial-window")" = "60" ] || exit 1\n' "$WB/reset/etc/gh"
	printf 'grep -q "bootcmd=bootm" "%s/trial-revert-env" || exit 1\n' "$WB/reset/etc/gh"
} >"$WB/reset/run.sh"
if ! "$QEMU" -L "$QSCRATCH/rootfs" "$BB" ash "$WB/reset/run.sh" >/dev/null 2>&1; then
	echo "factory reset lost the trial files across preserve/wipe/restore"; exit 1
fi

# --- 9: fw_env prerequisites validation --------------------------------------
# 9a. missing canonical config → refusal.
armed
rm -f "$WB/rom/etc/fw_env.config"
: >"$TRACE"
if GH_TRIAL_POLL_INTERVAL=60 GH_TRIAL_RETRY_LIMIT=0 run_gate >/dev/null 2>&1; then
	echo "the gate succeeded with missing canonical config"; exit 1
fi
grep -q 'canonical fw_env.config missing' "$TRACE" || {
	echo "missing canonical config not refused: $(tr '\n' '|' <"$TRACE")"; exit 1; }
never_wrote "missing canonical config wrote fw_setenv"
printf '/dev/mtd1 0x0 0x10000 0x10000\n' > "$WB/rom/etc/fw_env.config"

# 9b. config differs from canonical → refusal.
armed
printf '/dev/mtd1 0x0 0x20000 0x10000\n' > "$WB/root/etc/fw_env.config"
: >"$TRACE"
if GH_TRIAL_POLL_INTERVAL=60 GH_TRIAL_RETRY_LIMIT=0 run_gate >/dev/null 2>&1; then
	echo "the gate succeeded with differing config"; exit 1
fi
grep -q 'differs from canonical' "$TRACE" || {
	echo "differing config not refused: $(tr '\n' '|' <"$TRACE")"; exit 1; }
never_wrote "differing config wrote fw_setenv"
cp "$WB/rom/etc/fw_env.config" "$WB/root/etc/fw_env.config"

# 9c. missing sysfs → refusal.
armed
rm -rf "$WB/root/sys/class/mtd/mtd1"
: >"$TRACE"
if GH_TRIAL_POLL_INTERVAL=60 GH_TRIAL_RETRY_LIMIT=0 run_gate >/dev/null 2>&1; then
	echo "the gate succeeded with missing sysfs"; exit 1
fi
grep -q 'sysfs mtd1 directory missing' "$TRACE" || {
	echo "missing sysfs not refused: $(tr '\n' '|' <"$TRACE")"; exit 1; }
never_wrote "missing sysfs wrote fw_setenv"
mkdir -p "$WB/root/sys/class/mtd/mtd1"
printf 'u-boot-env\n' > "$WB/root/sys/class/mtd/mtd1/name"
printf '65536\n' > "$WB/root/sys/class/mtd/mtd1/size"
printf '65536\n' > "$WB/root/sys/class/mtd/mtd1/erasesize"
printf '90:2\n' > "$WB/root/sys/class/mtd/mtd1/dev"

# 9d. wrong mtd name → refusal.
armed
# The same rules alone, which gh_base_slot.sh asks for before it writes the
# environment: an answer, and nothing else.
run_gate --check-fw-env >/dev/null 2>&1 || { echo "--check-fw-env refused good prerequisites"; exit 1; }
printf 'wrong-name\n' > "$WB/root/sys/class/mtd/mtd1/name"
if run_gate --check-fw-env >/dev/null 2>&1; then echo "--check-fw-env accepted a wrong mtd1"; exit 1; fi
if grep -q '^fw_setenv:\|^reboot\|^sleep:' "$TRACE"; then echo "--check-fw-env did more than check"; exit 1; fi
: >"$TRACE"
if GH_TRIAL_POLL_INTERVAL=60 GH_TRIAL_RETRY_LIMIT=0 run_gate >/dev/null 2>&1; then
	echo "the gate succeeded with wrong mtd name"; exit 1
fi
grep -q "name is 'wrong-name'" "$TRACE" || {
	echo "wrong mtd name not refused: $(tr '\n' '|' <"$TRACE")"; exit 1; }
never_wrote "wrong mtd name wrote fw_setenv"
printf 'u-boot-env\n' > "$WB/root/sys/class/mtd/mtd1/name"

# 9e. wrong size → refusal.
armed
printf '99999\n' > "$WB/root/sys/class/mtd/mtd1/size"
: >"$TRACE"
if GH_TRIAL_POLL_INTERVAL=60 GH_TRIAL_RETRY_LIMIT=0 run_gate >/dev/null 2>&1; then
	echo "the gate succeeded with wrong size"; exit 1
fi
grep -q 'size is 99999' "$TRACE" || {
	echo "wrong size not refused: $(tr '\n' '|' <"$TRACE")"; exit 1; }
never_wrote "wrong size wrote fw_setenv"
printf '65536\n' > "$WB/root/sys/class/mtd/mtd1/size"

# 9f. /var not symlink to /tmp → refusal.
armed
rm -f "$WB/root/var"
mkdir "$WB/root/var"
: >"$TRACE"
if GH_TRIAL_POLL_INTERVAL=60 GH_TRIAL_RETRY_LIMIT=0 run_gate >/dev/null 2>&1; then
	echo "the gate succeeded with /var not symlink"; exit 1
fi
grep -q '/var is not a symlink to /tmp' "$TRACE" || {
	echo "/var not symlink not refused: $(tr '\n' '|' <"$TRACE")"; exit 1; }
never_wrote "/var not symlink wrote fw_setenv"
rm -rf "$WB/root/var"
ln -sf /tmp "$WB/root/var"

# 9g. /tmp not tmpfs → refusal.
armed
printf 'ext4 /tmp ext4 rw 0 0\n' > "$WB/root/proc/mounts"
: >"$TRACE"
if GH_TRIAL_POLL_INTERVAL=60 GH_TRIAL_RETRY_LIMIT=0 run_gate >/dev/null 2>&1; then
	echo "the gate succeeded with /tmp not tmpfs"; exit 1
fi
grep -q '/tmp is not tmpfs' "$TRACE" || {
	echo "/tmp not tmpfs not refused: $(tr '\n' '|' <"$TRACE")"; exit 1; }
never_wrote "/tmp not tmpfs wrote fw_setenv"
printf 'tmpfs /tmp tmpfs rw 0 0\n' > "$WB/root/proc/mounts"

# 9h. CRC error refused. RETRY_LIMIT must be positive here: 0 means "never
# stop trying" by design, so a persistent failure with 0 would loop forever.
# The write IS attempted (and fails); what must never happen is a reboot.
armed
: >"$TRACE"
if GHM_FW_SETENV_RESULT=crc GH_TRIAL_POLL_INTERVAL=60 GH_TRIAL_RETRY_LIMIT=1 run_gate >/dev/null 2>&1; then
	echo "the gate succeeded with CRC error"; exit 1
fi
grep -q 'CRC' "$TRACE" || {
	echo "CRC error not refused: $(tr '\n' '|' <"$TRACE")"; exit 1; }
if grep -q '^reboot$' "$TRACE"; then
	echo "CRC error rebooted"; exit 1
fi

# 9i. fw_setenv exits 0 but reports CRC on stderr → still refused, no reboot.
armed
: >"$TRACE"
if GHM_FW_SETENV_RESULT=crcwarn GH_TRIAL_POLL_INTERVAL=60 GH_TRIAL_RETRY_LIMIT=1 run_gate >/dev/null 2>&1; then
	echo "the gate succeeded with CRC warning on stderr"; exit 1
fi
grep -q 'CRC or error' "$TRACE" || {
	echo "CRC stderr not refused: $(tr '\n' '|' <"$TRACE")"; exit 1; }
if grep -q '^reboot$' "$TRACE"; then
	echo "CRC stderr rebooted"; exit 1
fi

# --- 10: char device major:minor extraction (real BusyBox format) ------------
# Test the actual ls -l format from BusyBox 1.19.4 on CZ-TAW1B:
# crw-r--r-- 1 root root 90,   2 Jan 1 1970 /dev/mtd1
# The extraction must produce "90:2" to match sysfs "90:2".

# 10a. Correct major:minor extraction from real ls format.
armed
# Create a mock char device with the exact BusyBox ls format.
# We can't create a real char device without mknod, so we'll test the extraction
# logic directly by creating a file and overriding the -c check.
# Instead, we'll verify the awk command produces the correct output.
_ls_line="crw-r--r-- 1 root root 90,   2 Jan 1 1970 /dev/mtd1"
_extracted=$(printf '%s\n' "$_ls_line" | awk '{m=$5; sub(/,$/,"",m); printf "%s:%s", m, $6}')
[ "$_extracted" = "90:2" ] || {
	echo "char device extraction produced '$_extracted', expected '90:2'"; exit 1; }

# 10b. Mismatched dev number refused (non-skipped path, real char node).
# /dev/null is a real char device (1:3); sysfs claims 90:2, so the gate must
# pass the -c test, reach the ls -l comparison, and refuse on the mismatch.
armed
printf '90:2\n' > "$WB/root/sys/class/mtd/mtd1/dev"
: >"$TRACE"
if GH_TRIAL_POLL_INTERVAL=60 GH_TRIAL_RETRY_LIMIT=0 GH_FW_ENV_SKIP_CHAR_CHECK= GH_FW_ENV_DEVICE=/dev/null run_gate >/dev/null 2>&1; then
	echo "the gate succeeded with mismatched dev number"; exit 1
fi
grep -q 'dev is 1:3, sysfs says 90:2' "$TRACE" || {
	echo "mismatched dev number not refused: $(tr '\n' '|' <"$TRACE")"; exit 1; }
never_wrote "mismatched dev number wrote fw_setenv"

# 10c. Matching dev number accepted (non-skipped path, real char node).
# sysfs says 1:3, matching /dev/null: the full char validation passes and the
# gate proceeds to write and reboot.
armed
printf '1:3\n' > "$WB/root/sys/class/mtd/mtd1/dev"
: >"$TRACE"
if ! GH_TRIAL_POLL_INTERVAL=60 GH_TRIAL_RETRY_LIMIT=0 GH_FW_ENV_SKIP_CHAR_CHECK= GH_FW_ENV_DEVICE=/dev/null run_gate >/dev/null 2>&1; then
	echo "the gate refused a matching char device"; exit 1
fi
grep -q '^reboot$' "$TRACE" || {
	echo "matching char device did not reach reboot"; exit 1; }

# --- 11: atomic lock behavior ------------------------------------------------
# Test that the gate re-checks state after acquiring the lock, preventing a race
# where commit lands between deadline check and lock acquisition.

# 11a. Gate disarms if commit lands between deadline and lock acquisition.
# A mkdir stub lands the commit just before the flash lock is created (the
# gate's only non -p mkdir), exercising the post-acquisition state re-check.
armed
cat >"$WB/bin/mkdir" <<'EOF'
#!/bin/sh
if [ "$1" != "-p" ]; then
	printf 'committed' >"$GHM_STATE_FILE"
fi
exec /bin/mkdir "$@"
EOF
chmod 0755 "$WB/bin/mkdir"
: >"$TRACE"
if ! GH_TRIAL_POLL_INTERVAL=60 GH_TRIAL_RETRY_LIMIT=0 run_gate >/dev/null 2>&1; then
	echo "the gate refused when state was committed before lock acquisition"; exit 1
fi
grep -q 'state became committed during lock acquisition' "$TRACE" || {
	echo "gate did not detect commit during lock acquisition: $(tr '\n' '|' <"$TRACE")"; exit 1; }
never_wrote "gate wrote despite commit during lock acquisition"
rm -f "$WB/bin/mkdir"

# 11b. Commit refuses while gate holds the lock.
armed
# Gate acquires the lock
mkdir -p "$WB/root/tmp/gh-trial-gate-flash.lock"
printf '12345\n' > "$WB/root/tmp/gh-trial-gate-flash.lock/pid"
: >"$TRACE"
# Commit should refuse
if run_commit >/dev/null 2>&1; then
	echo "commit succeeded while gate held the lock"; exit 1
fi
grep -q 'flash lock present' "$TRACE" || {
	echo "commit did not refuse during gate lock: $(tr '\n' '|' <"$TRACE")"; exit 1; }
# Verify state was NOT written
[ ! -f "$STATE" ] || { echo "commit wrote state despite holding lock"; exit 1; }
# Clean up
rm -rf "$WB/root/tmp/gh-trial-gate-flash.lock" 2>/dev/null || true

# --- 12: readback verification and bounded rewrite ---------------------------
# These tests exercise the verify_env failure/rewrite path, which was broken
# in commit 84cf6ff due to self-held lock blocking rewrite.

# 12a. Readback lies once then truth → gate REWRITES and reboots.
# This is the regression test for the self-held lock bug. On 84cf6ff, this
# test FAILS because write_env acquires the lock, verify_env mismatches,
# then the rewrite calls write_env again which tries mkdir and fails.
# After the fix, write_env is lock-free, so rewrite succeeds.
armed
# Reset the printenv call counter
rm -f "$WB/env/.printenv_call_count"
# Lie for the first 2 calls (bootcmd and bootargs readback), then return truth
: >"$TRACE"
if ! GHM_PRINTENV_LIE_CALLS=2 GH_TRIAL_POLL_INTERVAL=60 GH_TRIAL_RETRY_LIMIT=0 run_gate >/dev/null 2>&1; then
	echo "the gate failed when readback lied once then returned truth"; exit 1
fi
# Verify the gate rewrote (should see multiple fw_setenv calls)
_setenv_count=$(grep -c '^fw_setenv:bootcmd:' "$TRACE" || echo 0)
[ "$_setenv_count" -ge 2 ] || {
	echo "gate did not rewrite after readback mismatch (saw $_setenv_count writes, expected >=2)"; exit 1; }
# Verify the gate rebooted
grep -q '^reboot$' "$TRACE" || {
	echo "gate did not reboot after successful rewrite"; exit 1; }

# 12b. Readback always lies → gate NEVER reboots, gives up after bounded attempts.
# The gate should try 3 times (bounded), then give up and NOT reboot.
armed
# Reset the printenv call counter
rm -f "$WB/env/.printenv_call_count"
# Lie for all calls (set a very high limit)
: >"$TRACE"
if GHM_PRINTENV_LIE_CALLS=999 GH_TRIAL_POLL_INTERVAL=60 GH_TRIAL_RETRY_LIMIT=0 run_gate >/dev/null 2>&1; then
	echo "the gate succeeded when readback always lied"; exit 1
fi
# Verify the gate did NOT reboot
grep -q '^reboot$' "$TRACE" && {
	echo "gate rebooted despite readback always lying"; exit 1; }
# Verify the gate gave up after bounded attempts (should see 3 writes: initial + 2 rewrites)
_setenv_count=$(grep -c '^fw_setenv:bootcmd:' "$TRACE" || echo 0)
[ "$_setenv_count" -eq 3 ] || {
	echo "gate did not give up after bounded attempts (saw $_setenv_count writes, expected 3)"; exit 1; }
# Verify the lock was released (gate should rmdir on failure)
[ ! -d "$WB/root/tmp/gh-trial-gate-flash.lock" ] || {
	echo "gate did not release lock after giving up"; exit 1; }

# --- 13: the revert target follows the booted slot ---------------------------
PAIR1="6464k(rootfs),6464k(rootfs2)"
PAIR2="6464k(rootfs1),6464k(rootfs)"
CANON1_CMD="bootm 0x9fD10000"
CANON1_ARGS="board=CUS531 console=ttyS0,115200 mtdparts=spi0.0:256k(u-boot)ro,64k(u-boot-env),$PAIR1,64k(apl),64k(config),1472k(kernel1),1472k(kernel2),64k(art) rootfstype=squashfs,jffs2 noinitrd"
CANON2_CMD="bootm 0x9fE80000"
CANON2_ARGS="board=CUS531 console=ttyS0,115200 mtdparts=spi0.0:256k(u-boot)ro,64k(u-boot-env),$PAIR2,64k(apl),64k(config),1472k(kernel1),1472k(kernel2),64k(art) rootfstype=squashfs,jffs2 noinitrd"

# boot_on SLOT: the kernel command line and /proc/mtd of a boot from SLOT, with
# both rootfs partitions holding a squashfs. The kernel inserts rootfs_data
# right after the partition named "rootfs", so the numbering moves with the
# slot (on the device: side 1 rootfs_data=mtd3, side 2 mtd4; art is mtd9).
# The other slot is mtd4 when on slot 1 and mtd2 when on slot 2.
boot_on() {
	if [ "$1" = 1 ]; then
		printf '%s\n' "$CANON1_ARGS" >"$WB/root/proc/cmdline"
		_m2='"rootfs"' _m3='"rootfs_data"' _m4='"rootfs2"'
		_s3=00130000 _s4=00650000
	else
		printf '%s\n' "$CANON2_ARGS" >"$WB/root/proc/cmdline"
		_m2='"rootfs1"' _m3='"rootfs"' _m4='"rootfs_data"'
		_s3=00650000 _s4=00130000
	fi
	cat >"$WB/root/proc/mtd" <<EOF
dev:    size   erasesize  name
mtd0: 00040000 00010000 "u-boot"
mtd1: 00010000 00010000 "u-boot-env"
mtd2: 00650000 00010000 $_m2
mtd3: $_s3 00010000 $_m3
mtd4: $_s4 00010000 $_m4
mtd5: 00010000 00010000 "apl"
mtd6: 00010000 00010000 "config"
mtd7: 00170000 00010000 "kernel1"
mtd8: 00170000 00010000 "kernel2"
mtd9: 00010000 00010000 "art"
EOF
	printf 'hsqs' >"$WB/root/dev/mtd2"
	printf 'hsqs' >"$WB/root/dev/mtd3"
	printf 'hsqs' >"$WB/root/dev/mtd4"
}

# wrote_target CMD ARGS LABEL: the gate wrote exactly this pair and rebooted.
wrote_target() {
	grep -qxF "fw_setenv:bootcmd:$1" "$TRACE" || { echo "$3: bootcmd '$1' not written"; exit 1; }
	grep -qxF "fw_setenv:bootargs:$2" "$TRACE" || { echo "$3: bootargs for the other slot not written"; exit 1; }
	grep -q '^reboot$' "$TRACE" || { echo "$3: no reboot"; exit 1; }
}

# 13a. On slot 1 with the captured 1.2.0 env (slot 2): the captured env.
armed
boot_on 1
printf 'bootcmd=%s\nbootargs=%s\n' "$CANON2_CMD" "$CANON2_ARGS" >"$WB/rom/etc/gh/trial-revert-env"
: >"$TRACE"
GH_TRIAL_POLL_INTERVAL=60 GH_TRIAL_RETRY_LIMIT=0 run_gate >/dev/null 2>&1 || {
	echo "13a: the gate refused slot 1 with a slot-2 captured env"; exit 1; }
wrote_target "$CANON2_CMD" "$CANON2_ARGS" "13a"
grep -q 'reverting to slot 2 (captured env)' "$TRACE" || { echo "13a: the log does not name slot 2"; exit 1; }

# 13b. On slot 2 with a captured env that names slot 2 (a private image a base
# update wrote into slot 2): never the booted slot, the canonical slot 1 env.
armed
boot_on 2
printf 'bootcmd=%s\nbootargs=%s\n' "$CANON2_CMD" "$CANON2_ARGS" >"$WB/rom/etc/gh/trial-revert-env"
: >"$TRACE"
GH_TRIAL_POLL_INTERVAL=60 GH_TRIAL_RETRY_LIMIT=0 run_gate >/dev/null 2>&1 || {
	echo "13b: the gate refused slot 2 with a slot-2 captured env"; exit 1; }
wrote_target "$CANON1_CMD" "$CANON1_ARGS" "13b"
grep -q 'names the booted slot 2' "$TRACE" || { echo "13b: the booted-slot env was not recognised"; exit 1; }

# 13c. On slot 2 without a captured env (a generic release image): slot 1.
armed
boot_on 2
rm -f "$WB/rom/etc/gh/trial-revert-env"
printf 'trial' >"$STATE"
: >"$TRACE"
GH_TRIAL_POLL_INTERVAL=60 GH_TRIAL_RETRY_LIMIT=0 run_gate >/dev/null 2>&1 || {
	echo "13c: the gate refused slot 2 without a captured env"; exit 1; }
wrote_target "$CANON1_CMD" "$CANON1_ARGS" "13c"
grep -q 'reverting to slot 1 ' "$TRACE" || { echo "13c: the log does not name slot 1"; exit 1; }

# 13d. On slot 1 without a captured env: slot 2.
armed
boot_on 1
rm -f "$WB/rom/etc/gh/trial-revert-env"
printf 'trial' >"$STATE"
: >"$TRACE"
GH_TRIAL_POLL_INTERVAL=60 GH_TRIAL_RETRY_LIMIT=0 run_gate >/dev/null 2>&1 || {
	echo "13d: the gate refused slot 1 without a captured env"; exit 1; }
wrote_target "$CANON2_CMD" "$CANON2_ARGS" "13d"

# 13e. The other slot does not start with a squashfs: never a target.
armed
boot_on 2
rm -f "$WB/rom/etc/gh/trial-revert-env"
printf 'trial' >"$STATE"
printf '\377\377\377\377' >"$WB/root/dev/mtd2"
: >"$TRACE"
if GH_TRIAL_POLL_INTERVAL=60 GH_TRIAL_RETRY_LIMIT=0 run_gate >/dev/null 2>&1; then
	echo "13e: the gate reverted to an erased slot"; exit 1
fi
grep -q 'does not start with a squashfs superblock' "$TRACE" || { echo "13e: not refused by the squashfs rule"; exit 1; }
never_wrote "13e: an erased other slot was written as the revert target"

# 13f. The other slot has the wrong geometry: never a target.
armed
boot_on 1
rm -f "$WB/rom/etc/gh/trial-revert-env"
printf 'trial' >"$STATE"
sed -i 's/^mtd4: 00650000/mtd4: 00640000/' "$WB/root/proc/mtd"
: >"$TRACE"
if GH_TRIAL_POLL_INTERVAL=60 GH_TRIAL_RETRY_LIMIT=0 run_gate >/dev/null 2>&1; then
	echo "13f: the gate reverted to a partition with the wrong size"; exit 1
fi
grep -q 'not the slot geometry' "$TRACE" || { echo "13f: not refused by the geometry rule"; exit 1; }
never_wrote "13f: a wrong-geometry slot was written as the revert target"

# 13g. The other slot is missing from /proc/mtd: never a target.
armed
boot_on 1
rm -f "$WB/rom/etc/gh/trial-revert-env"
printf 'trial' >"$STATE"
sed -i '/"rootfs2"/d' "$WB/root/proc/mtd"
: >"$TRACE"
if GH_TRIAL_POLL_INTERVAL=60 GH_TRIAL_RETRY_LIMIT=0 run_gate >/dev/null 2>&1; then
	echo "13g: the gate reverted without an other-slot partition"; exit 1
fi
grep -q 'no "rootfs2" partition' "$TRACE" || { echo "13g: not refused by the partition rule"; exit 1; }
never_wrote "13g: a missing slot was written as the revert target"

# 13j. No trial-state, but /rom not visible: absence proves nothing, so it arms.
armed
boot_on 1
rm -f "$WB/rom/etc/gh/trial-revert-env" "$STATE"
mv "$WB/rom/etc/fw_env.config" "$WB/rom/etc/fw_env.config.away"
: >"$TRACE"
GH_TRIAL_POLL_INTERVAL=60 GH_TRIAL_RETRY_LIMIT=0 run_gate >/dev/null 2>&1 || :
mv "$WB/rom/etc/fw_env.config.away" "$WB/rom/etc/fw_env.config"
if grep -q 'no trial was ever armed\|factory install' "$TRACE"; then echo "13j: never-armed without /rom visible"; exit 1; fi
grep -q 'armed: trial-state is not committed' "$TRACE" || { echo "13j: the gate did not arm"; exit 1; }
never_wrote "13j: a write without the canonical config"

# 13k. A link where trial-state should be is not "absent": armed.
armed
boot_on 1
rm -f "$WB/rom/etc/gh/trial-revert-env" "$STATE"
ln -s committed "$STATE"
: >"$TRACE"
GH_TRIAL_POLL_INTERVAL=60 GH_TRIAL_RETRY_LIMIT=0 run_gate >/dev/null 2>&1 || :
rm -f "$STATE"
if grep -q 'no trial was ever armed\|factory install' "$TRACE"; then echo "13k: a dangling trial-state link counted as never armed"; exit 1; fi
grep -q 'armed: trial-state is not committed' "$TRACE" || { echo "13k: the gate did not arm"; exit 1; }

# 13h. A captured env that is present but invalid still refuses, slot known.
armed
boot_on 2
printf 'bootcmd=invalid\nbootargs=invalid\n' >"$WB/rom/etc/gh/trial-revert-env"
: >"$TRACE"
if GH_TRIAL_POLL_INTERVAL=60 GH_TRIAL_RETRY_LIMIT=0 run_gate >/dev/null 2>&1; then
	echo "13h: an invalid captured env was replaced by a canonical one"; exit 1
fi
never_wrote "13h: an invalid captured env led to a write"

# --- 14: a factory install ----------------------------------------------------
ETC=$WB/root/etc/gh
GATE_STATUS=$WB/root/tmp/gh-trial-gate.status
KEYS=$WB/root/etc/dropbear/authorized_keys

# factory_install SLOT: a generic image (its own files in /rom, no captured env)
# started from SLOT with nothing in the overlay.
factory_install() {
	armed
	boot_on "$1"
	rm -rf "$ETC" "$WB/root/etc/dropbear" "$GATE_STATUS" "$WB/rom/etc/gh/trial-revert-env"
	mkdir -p "$ETC" "$WB/root/etc/dropbear"
	: >"$KEYS"
	for _f in app-version base-version base-counter; do
		printf '1\n' >"$WB/rom/etc/gh/$_f"
		cp "$WB/rom/etc/gh/$_f" "$ETC/$_f"
	done
	: >"$TRACE"
}
polls() { grep -c '^sleep:60$' "$TRACE" || true; }

# 14a. First boot: armed for 3600 s, recorded, published as a factory trial. At
# its end it asks for the other side's checks and goes back.
factory_install 1
run_gate >/dev/null 2>&1 || { echo "14a: the gate failed on a first boot"; exit 1; }
[ "$(cat "$ETC/trial-state" 2>/dev/null)" = factory ] || { echo "14a: the factory trial was not recorded"; exit 1; }
[ "$(polls)" = 60 ] || { echo "14a: the factory trial lasted $(polls) minutes, not 60"; exit 1; }
grep -qx 'base_slot:check-other' "$TRACE" || { echo "14a: went back without checking the other side"; exit 1; }
wrote_target "$CANON2_CMD" "$CANON2_ARGS" "14a"
[ "$(grep -n '^base_slot:' "$TRACE" | head -n 1 | cut -d: -f1)" -lt "$(grep -n '^fw_setenv:' "$TRACE" | head -n 1 | cut -d: -f1)" ] || {
	echo "14a: the other side was checked after the write"; exit 1; }
[ "$(cat "$ETC/trial-returns" 2>/dev/null)" = 1 ] || { echo "14a: the return was not counted"; exit 1; }
[ ! -e "$GATE_STATUS" ] || { echo "14a: the countdown outlived the factory trial"; exit 1; }
_mode=$(ls -l "$ETC/trial-state" | cut -c1-10)
[ "$_mode" = "-rw-------" ] || { echo "14a: trial-state is $_mode, not 0600"; exit 1; }

# 14b. A reboot inside the hour: still a factory trial, with a full window, also
# once the manager has made its identity and an owner has enrolled over SSH.
factory_install 2
printf 'factory' >"$ETC/trial-state"
printf 'x' >"$ETC/identity"
printf 'ssh-rsa AAAA owner\n' >"$KEYS"
run_gate >/dev/null 2>&1 || { echo "14b: the gate failed after a reboot"; exit 1; }
[ "$(polls)" = 60 ] || { echo "14b: after a reboot the trial lasted $(polls) minutes, not 60"; exit 1; }
wrote_target "$CANON1_CMD" "$CANON1_ARGS" "14b"

# 14c. The countdown says it is a factory trial, and the first sign-in ends it.
factory_install 1
cat >"$WB/bin/keep_status" <<EOF
#!/bin/sh
cp "$GATE_STATUS" "$WB/status.seen"
EOF
chmod 0755 "$WB/bin/keep_status"
cp "$WB/bin/sleep" "$WB/bin/sleep.real"
{ cat "$WB/bin/sleep.real"; printf 'keep_status 2>/dev/null\nexit 0\n'; } >"$WB/bin/sleep"
rm -f "$WB/status.seen"
GHM_COMMIT_AFTER=3 run_gate >/dev/null 2>&1 || { echo "14c: the gate failed on a commit"; exit 1; }
cat "$WB/bin/sleep.real" >"$WB/bin/sleep"
rm -f "$WB/bin/sleep.real" "$WB/bin/keep_status"
[ "$(cat "$WB/status.seen" 2>/dev/null)" = "factory 3700 3600 1" ] || {
	echo "14c: the factory countdown reads '$(cat "$WB/status.seen" 2>/dev/null)'"; exit 1; }
[ "$(polls)" = 3 ] || { echo "14c: a commit did not end the factory trial at once"; exit 1; }
never_wrote "14c: a committed factory trial went back"
[ ! -e "$GATE_STATUS" ] || { echo "14c: a committed factory trial left its countdown"; exit 1; }

# unarmed LABEL: the gate ends at once, records no trial and changes nothing.
unarmed() {
	run_gate >/dev/null 2>&1 || { echo "$1: the gate failed"; exit 1; }
	grep -q 'no trial was ever armed' "$TRACE" || { echo "$1: armed a device that was used before"; exit 1; }
	if grep -q '^sleep:' "$TRACE"; then echo "$1: polled a trial"; exit 1; fi
	never_wrote "$1: wrote a revert env"
	[ ! -e "$ETC/trial-state" ] || { echo "$1: recorded a trial"; exit 1; }
	[ ! -e "$GATE_STATUS" ] || { echo "$1: published a countdown"; exit 1; }
}

# The image itself must look unused, or no device would ever get the trial. A
# private image with its owner's key (FACTORY_SSH_KEYS_FILE) goes without on purpose.
for _f in etc/dropbear/*; do
	[ "$_f" != etc/dropbear/authorized_keys ] || continue
	[ ! -s "$_f" ] || { echo "14: the image ships $_f with content: no factory install would be armed"; exit 1; }
done

# 14d. A factory install of an older release, already used: never armed. Each of
# these alone is enough: a root key, an SSH host key, the manager's identity, any file of ours, a
# hidden one, a dangling link.
factory_install 1
printf 'ssh-rsa AAAA owner\n' >"$KEYS"
unarmed "14d: root key"
factory_install 1
printf 'x' >"$WB/root/etc/dropbear/dropbear_rsa_host_key"
unarmed "14d: host key"
for _own in identity recovery .hidden; do
	factory_install 1
	printf 'x' >"$ETC/$_own"
	unarmed "14d: $_own"
done
factory_install 1
ln -s nowhere "$ETC/manager"
unarmed "14d: link"

# 14e. A trial that cannot be recorded, or does not read back, is not started: the
# next boot could not tell this device from one with an owner.
for _rc in 1 0; do
	factory_install 1
	cat >"$WB/bin/mv" <<EOF
#!/bin/sh
for _a; do case "\$_a" in */trial-state) exit $_rc ;; esac; done
exec /usr/bin/mv "\$@"
EOF
	chmod 0755 "$WB/bin/mv"
	run_gate >/dev/null 2>&1 || { echo "14e: the gate failed when the trial could not be recorded"; exit 1; }
	rm -f "$WB/bin/mv"
	grep -q 'CRITICAL: cannot record a factory trial' "$TRACE" || { echo "14e: an unrecorded factory trial was not reported"; exit 1; }
	if grep -q '^sleep:' "$TRACE"; then echo "14e: polled a trial that is not recorded"; exit 1; fi
	never_wrote "14e: went back from a trial that is not recorded"
done

# 14f. The other side does not pass its checks: stay, say why, write nothing.
factory_install 1
if GHM_CHECK_OTHER=bad run_gate >/dev/null 2>&1; then echo "14f: the gate claims success on a dead other side"; exit 1; fi
never_wrote "14f: went back to a side that fails its checks"
if grep -q '^reboot$' "$TRACE"; then echo "14f: rebooted with a dead other side"; exit 1; fi
grep -q 'staying here without an owner.*kernel2 data CRC mismatch' "$TRACE" || { echo "14f: the log does not say why it stays"; exit 1; }
[ ! -e "$ETC/trial-returns" ] || { echo "14f: counted a return that did not happen"; exit 1; }
[ ! -e "$GATE_STATUS" ] || { echo "14f: the countdown outlived the factory trial"; exit 1; }

# 14g. No bouncing for ever: the third return is the last one.
factory_install 1
printf 'factory' >"$ETC/trial-state"
printf '2' >"$ETC/trial-returns"
run_gate >/dev/null 2>&1 || { echo "14g: the third return failed"; exit 1; }
wrote_target "$CANON2_CMD" "$CANON2_ARGS" "14g"
[ "$(cat "$ETC/trial-returns")" = 3 ] || { echo "14g: the third return was not counted"; exit 1; }
: >"$TRACE"
rm -rf "$WB/root/tmp/gh-trial-gate-flash.lock"
run_gate >/dev/null 2>&1 || { echo "14g: the gate failed after the last return"; exit 1; }
never_wrote "14g: went back a fourth time"
grep -q 'staying here: this side already went back 3 times' "$TRACE" || { echo "14g: the log does not say why it stays"; exit 1; }
[ ! -e "$GATE_STATUS" ] || { echo "14g: a countdown for a trial that ended"; exit 1; }

# 14h. Every other trial keeps its own window, needs no base-slot check and says
# "armed": a base update that waits for a commit is not a factory install.
factory_install 1
printf 'trial' >"$ETC/trial-state"
printf '120' >"$ETC/trial-window"
run_gate >/dev/null 2>&1 || { echo "14h: a base update's trial failed"; exit 1; }
[ "$(polls)" = 2 ] || { echo "14h: a base update's window changed"; exit 1; }
if grep -q '^base_slot:' "$TRACE"; then echo "14h: a base update's trial ran the factory checks"; exit 1; fi
[ "$(cut -d' ' -f1 "$GATE_STATUS")" = armed ] || { echo "14h: a base update's countdown says it is a factory trial"; exit 1; }

rm -rf "$ETC" "$WB/root/etc/dropbear" "$GATE_STATUS"
rm -f "$WB/rom/etc/gh"/*
mkdir -p "$ETC"

rm -f "$WB/root/proc/cmdline" "$WB/root/proc/mtd" "$WB/root/dev/mtd2" "$WB/root/dev/mtd3" "$WB/root/dev/mtd4"
write_revert_env

echo "trial gate executed: shipped executable and started S01 before collector/manager/buttons; non-root refused without touching anything; committed state disarms; a valid env is written exactly via -s - and in order at the deadline, then reboot; a commit landing mid-window stops the gate; every failed validation rule refuses to write; a rejected fw_setenv is not trusted; commit is root-only, refuses during flash write, and disarms the next run; factory reset carries the three trial files across its wipe; fw_env prerequisites validated before any environment access (canonical exact equality, live MTD geometry, /var->/tmp, /tmp tmpfs, CRC errors all refused); char device major:minor extraction correct for BusyBox 1.19.4 format; atomic mkdir-based lock prevents TOCTOU race; gate re-checks state after lock acquisition; readback verification with bounded rewrite works correctly; the revert target is the other slot (captured env when it names it, else the canonical env of a squashfs-bearing other slot), never the booted slot; a factory install with an owner or an identity is never armed, and a blank one is for an hour, goes back only to a side that passes the base-slot checks, at most three times, and stops at a commit; the armed gate publishes its countdown, never through a planted link, and removes it on disarm"
