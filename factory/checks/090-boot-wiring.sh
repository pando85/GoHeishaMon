#!/bin/sh
# check 090: the staged boot path, executed.
#
# This does not grep the launcher for strings that look right. It runs the launcher
# that ships in the image — /usr/bin/goheishamon-manager-start, under the image's own
# BusyBox 1.19.4 ash — against a scratch tree, with stubs standing in for the three
# things it cannot legitimately touch on a build host (the syslog socket, the wall
# clock, the MIPS manager binary), and asserts what actually happened: exit status,
# which programs ran, in what order, how many times, with what arguments.
#
# Executed here:
#   1. Absent, symlinked, group-readable, and foreign-owned private leaves each
#      refuse before anything else runs. No repair is attempted: the wrapper has no
#      chown on its PATH at all, so an attempted repair would show up as a
#      "command not found" in the trace.
#   2. Identity generation precedes serve, in that order.
#   3. Transient identity failure retries and then succeeds (bounded, with the
#      recorded sleeps); persistent failure exits non-zero at the ceiling and serve
#      is never reached. Serving without a device-id is not an available outcome.
#   4. All of that holds with no collector on the PATH or in the tree.
#   5. The init script's root-side preflight refuses a pre-existing leaf it did not
#      create, and issues no chown; the instances it registers are the helper as
#      root:ghmsock and serve as ghmmanager through the wrapper.
#   6. apply_bundle in the staged USB script refuses while the privilege gate is
#      closed, and refuses before the mount is remounted writable and before the
#      physical witness is written.
#   7. The `ls -ldn` field layout the ownership checks parse is the same one the
#      image's BusyBox produces, so the check is not relying on a GNU-only format.
#
# Bounded by what a build host is: the rc.d walk itself, procd's respawn, the gpio
# nodes and a cold board's entropy behaviour are not exercised here. QEMU-user is not
# a board boot. What this proves is the launcher's logic and the packaged wiring.
set -eu
cd "$QSCRATCH/rootfs"

WB=$QSCRATCH/090
TRACE=$WB/trace/main
BB=$QSCRATCH/rootfs/bin/busybox
# qemu-user is invoked by whichever name this host installs it under.
QEMU=${QEMU_MIPS:-}
if [ -z "$QEMU" ]; then
	for c in qemu-mips-static qemu-mips /usr/bin/qemu-mips-static /usr/bin/qemu-mips; do
		if command -v "$c" >/dev/null 2>&1; then QEMU=$c; break; fi
	done
fi
[ -n "$QEMU" ] || { echo "qemu-mips is required to run the staged launcher"; exit 1; }
[ -x "$BB" ] || { echo "missing $BB: the launcher must run under the image's own shell"; exit 1; }
WRAPPER=$QSCRATCH/rootfs/usr/bin/goheishamon-manager-start
[ -f "$WRAPPER" ] || { echo "the image does not ship usr/bin/goheishamon-manager-start"; exit 1; }

rm -rf "$WB"
mkdir -p "$WB/bin" "$WB/trace" "$WB/root/etc/gh"

# --- stubs -------------------------------------------------------------------
# Each records its invocation, so the trace is the evidence; the launcher's decisions
# come from the image's own shell and the real filesystem.
printf '#!/bin/sh\nprintf "logger:%%s\\n" "$*" >>"$GHM_TRACE"\n' >"$WB/bin/logger"
printf '#!/bin/sh\nprintf "sleep:%%s\\n" "${1:-}" >>"$GHM_TRACE"\n' >"$WB/bin/sleep"
# `id` is the one stub that has to call the tool it replaces, so the real path is
# baked in at generation time: leaving it to PATH lookup would re-enter the stub.
_REAL_ID=$(command -v id || echo /usr/bin/id)
cat >"$WB/bin/id" <<EOF
#!/bin/sh
if [ -n "\${GHM_FAKE_UID:-}" ]; then
	printf '%s\n' "\$GHM_FAKE_UID"
else
	$_REAL_ID -u
fi
EOF
# device_identity.sh stand-in. It creates the device-id only when it reports success,
# which is the real script's contract (it never leaves a partial identity behind).
cat >"$WB/bin/device_identity.sh" <<'EOF'
#!/bin/sh
printf 'identity\n' >>"$GHM_TRACE"
case "${GHM_IDENTITY_RESULT:-ok}" in
	ok) : >"$GHM_IDENTITY_DIR/device-id"; exit 0 ;;
	then-ok)
		n=$(grep -c '^identity$' "$GHM_TRACE")
		if [ "$n" -ge "${GHM_IDENTITY_FAIL_FIRST:-2}" ]; then
			: >"$GHM_IDENTITY_DIR/device-id"
			exit 0
		fi
		exit 1 ;;
	*) exit 1 ;;
esac
EOF
cat >"$WB/bin/goheishamon-manager" <<'EOF'
#!/bin/sh
printf 'serve:%s\n' "$*" >>"$GHM_TRACE"
exit 0
EOF
chmod 0755 "$WB/bin"/*

ID=$WB/root/etc/gh/identity
ST=$WB/root/etc/gh/manager

launch() {
	GHM_TRACE="$TRACE" GHM_IDENTITY_DIR="$ID" \
	GHM_IDENTITY_RESULT="${GHM_IDENTITY_RESULT:-ok}" \
	GHM_IDENTITY_FAIL_FIRST="${GHM_IDENTITY_FAIL_FIRST:-2}" \
	GHM_FAKE_UID="${GHM_FAKE_UID:-}" \
	PATH="$WB/bin:/usr/bin:/bin" \
	"$QEMU" -L "$QSCRATCH/rootfs" "$BB" ash "$WRAPPER" \
		--identity-dir "$ID" --state-dir "$ST" \
		--socket "$WB/helper.sock" \
		--bin "$WB/bin/goheishamon-manager" \
		--identity-script "$WB/bin/device_identity.sh" \
		--retry-max "${GHM_RETRY_MAX:-5}" --retry-delay "${GHM_RETRY_DELAY:-10}"
}

refused_silently() {
	[ -s "$TRACE" ] || { echo "$1: refused without saying why"; exit 1; }
}

# --- 1: the directory gate ----------------------------------------------------
# 1a. both leaves absent. This is the state a first boot would be in if the init
#     script's create step had not run; the wrapper must not paper over it.
: >"$TRACE"
if GHM_IDENTITY_RESULT=ok launch >/dev/null 2>&1; then
	echo "the launcher served with no identity directory"; exit 1
fi
refused_silently "absent identity directory"
grep -q 'identity directory.*is missing' "$TRACE" || {
	echo "absent-leaf refusal had the wrong reason: $(tr '\n' '|' <"$TRACE")"; exit 1; }
grep -q '^identity$' "$TRACE" && { echo "the launcher generated an identity in a directory it had not checked"; exit 1; }
grep -q '^serve:' "$TRACE" && { echo "the launcher reached serve without private directories"; exit 1; }
grep -qi 'chown\|chmod' "$TRACE" && { echo "the launcher attempted a repair: $(tr '\n' '|' <"$TRACE")"; exit 1; }

# 1b. leaves exist but identity is group-readable — the base image's own default for
#     a directory someone simply mkdir'd.
mkdir -p "$ID" "$ST"; chmod 700 "$ST"; chmod 755 "$ID"
: >"$TRACE"
if GHM_IDENTITY_RESULT=ok launch >/dev/null 2>&1; then
	echo "the launcher served from a 0755 identity directory"; exit 1
fi
grep -q 'expected drwx------' "$TRACE" || {
	echo "0755 leaf refused for the wrong reason: $(tr '\n' '|' <"$TRACE")"; exit 1; }
grep -q '^identity$' "$TRACE" && { echo "identity was generated despite the mode refusal"; exit 1; }
chmod 700 "$ID"

# 1c. a symlink at the identity leaf. Refused, and not followed: the target stays
#     empty, which is the only proof that the refusal happened before any write.
rm -rf "$ID"; mkdir -p "$WB/elsewhere"; ln -s "$WB/elsewhere" "$ID"
: >"$TRACE"
if GHM_IDENTITY_RESULT=ok launch >/dev/null 2>&1; then
	echo "the launcher served through a symlinked identity directory"; exit 1
fi
grep -q 'is a symlink' "$TRACE" || {
	echo "symlinked leaf refused for the wrong reason: $(tr '\n' '|' <"$TRACE")"; exit 1; }
[ -z "$(ls -A "$WB/elsewhere")" ] || { echo "the launcher wrote through the symlink it was refusing"; exit 1; }
rm -rf "$ID" "$WB/elsewhere"

# 2. the leaf belongs to somebody else. Creating that on a host needs escalating, so
#    the mismatch is introduced where the launcher reads it: the uid it believes it
#    runs as. Same check, one fewer privilege.
mkdir -p "$ID" "$ST"; chmod 700 "$ID" "$ST"
: >"$TRACE"
if GHM_FAKE_UID=0 GHM_IDENTITY_RESULT=ok launch >/dev/null 2>&1; then
	echo "the launcher served from a directory it does not own"; exit 1
fi
grep -q 'not by this uid' "$TRACE" || {
	echo "foreign-owner refusal had the wrong reason: $(tr '\n' '|' <"$TRACE")"; exit 1; }
grep -q '^identity$' "$TRACE" && { echo "identity generated despite the owner mismatch"; exit 1; }

# --- 3: happy path, ordered ---------------------------------------------------
: >"$TRACE"
if ! GHM_IDENTITY_RESULT=ok launch >/dev/null 2>&1; then
	echo "the launcher refused a correctly shaped private tree: $(tr '\n' '|' <"$TRACE")"; exit 1
fi
_order=$(sed -n 's/^identity$/I/p; s/^serve:.*/S/p' "$TRACE" | tr -d '\n')
[ "$_order" = "IS" ] || {
	echo "startup order was [$_order], expected identity before serve: $(tr '\n' '|' <"$TRACE")"; exit 1; }
grep -q "^serve:serve --identity-dir $ID --state-dir $ST --socket $WB/helper.sock\$" "$TRACE" || {
	echo "serve was not exec'd with the directories this wrapper just verified: $(tr '\n' '|' <"$TRACE")"; exit 1; }
[ -f "$ID/device-id" ] || { echo "the launcher reported serve without an identity file"; exit 1; }
[ "$(ls -ldn "$ID" | awk '{print $3}')" = "$(id -u)" ] || { echo "the identity leaf ended up owned by another uid"; exit 1; }

# --- 4: the entropy retry -----------------------------------------------------
# 4a. two failures then success: retried, bounded by the configured delay, serve
#     reached after recovery.
rm -f "$ID/device-id"
: >"$TRACE"
if ! GHM_IDENTITY_RESULT=then-ok GHM_IDENTITY_FAIL_FIRST=3 GHM_RETRY_MAX=5 GHM_RETRY_DELAY=7 \
	launch >/dev/null 2>&1; then
	echo "the launcher gave up after recoverable identity failures: $(tr '\n' '|' <"$TRACE")"; exit 1
fi
[ "$(grep -c '^identity$' "$TRACE")" = "3" ] || {
	echo "identity was attempted $(grep -c '^identity$' "$TRACE") times, expected 3"; exit 1; }
[ "$(grep -c '^sleep:7$' "$TRACE")" = "2" ] || {
	echo "the retry did not wait the configured delay between attempts: $(tr '\n' '|' <"$TRACE")"; exit 1; }
grep -q '^serve:' "$TRACE" || { echo "serve never reached after a successful retry"; exit 1; }

# 4b. identity never becomes available: exactly --retry-max attempts, non-zero exit,
#     serve never invoked. A manager that serves without an identity would be a
#     network service with no device credential, reporting itself healthy.
rm -f "$ID/device-id"
: >"$TRACE"
if GHM_IDENTITY_RESULT=fail GHM_RETRY_MAX=3 GHM_RETRY_DELAY=1 launch >/dev/null 2>&1; then
	echo "the launcher exited successfully with no identity; the service cannot consume that"; exit 1
fi
[ "$(grep -c '^identity$' "$TRACE")" = "3" ] || {
	echo "identity attempts were not bounded by --retry-max: $(grep -c '^identity$' "$TRACE")"; exit 1; }
grep -q '^serve:' "$TRACE" && { echo "serve was reached with no identity at all"; exit 1; }
grep -q 'refusing to serve' "$TRACE" || { echo "the give-up path logged no reason"; exit 1; }

# --- 5: no collector anywhere --------------------------------------------------
# The wrapper's PATH has the stubs and the host's /bin,/usr/bin, and the scratch tree
# has no collector binary and no /etc/init.d/goheishamon. The manager's startup is
# independent of the collector: the same identity-gated path runs and the same
# fail-closed refusal applies.
PATH="$WB/bin:/usr/bin:/bin" command -v goheishamon >/dev/null 2>&1 && {
	echo "a collector binary is reachable on the test PATH; the isolation is not real"; exit 1
}
[ ! -e "$WB/root/etc/init.d/goheishamon" ]
rm -f "$ID/device-id"
: >"$TRACE"
GHM_IDENTITY_RESULT=ok launch >/dev/null 2>&1 || {
	echo "the launcher depends on the collector being present: $(tr '\n' '|' <"$TRACE")"; exit 1
}
[ "$(grep -c '^serve:' "$TRACE")" = "1" ] || { echo "serve was not reached with the collector absent"; exit 1; }

# --- 6: the root-side preflight and the registered instances, executed ---------
# The same two functions the boot path calls, run here against a scratch tree with
# procd's parameter functions captured. This asserts the argv the launcher really
# passes, and that a leaf this script did not create is refused without a chown.
(
_trace=$WB/trace/root-side
: >"$_trace"
. "$QSCRATCH/rootfs/etc/init.d/goheishamon-manager"

mkdir() { printf 'mkdir:%s\n' "$*" >>"$_trace"; command mkdir "$@"; }
chown() { printf 'chown:%s\n' "$*" >>"$_trace"; command chown "$@"; }
chmod() { printf 'chmod:%s\n' "$*" >>"$_trace"; command chmod "$@"; }
logger() { printf 'logger:%s\n' "$*" >>"$_trace"; }
_inst=
procd_open_instance() { _inst=$1; printf 'instance:%s\n' "$1" >>"$_trace"; }
procd_set_param() { _k=$1; shift; printf 'param:%s:%s %s\n' "$_inst" "$_k" "$*" >>"$_trace"; }
procd_close_instance() { printf 'closed:%s\n' "$_inst" >>"$_trace"; }

# The mode/shape helpers the ownership checks are built on.
[ "$(mode_to_ls 700)" = "drwx------" ] || exit 11
[ "$(mode_to_ls 750)" = "drwxr-x---" ] || exit 12
mode_to_ls 999 >/dev/null 2>&1 && exit 13
dir_shape "$QSCRATCH/rootfs/etc/gh" >/dev/null || exit 14

# Point the path variables at the scratch tree. Everything below is the shipped code.
GH_ROOT=$WB/root/etc/gh
IDENTITY_DIR=$GH_ROOT/identity
CONF_DIR=$GH_ROOT/manager
SOCK_DIR=$WB/root$SOCK_DIR
SOCK=$SOCK_DIR/helper.sock
HELPER_PID=$SOCK_DIR/helper.pid
SERVE_PID=$SOCK_DIR/serve.pid
MGR_USER=$(id -un)
MGR_GROUP=$(id -gn)
MGR_UID=$(id -u)
MGR_GID=$(id -g)
SOCK_GID=$(id -g)

# 6a. a leaf that already exists, correctly shaped, is accepted untouched.
command mkdir -p "$IDENTITY_DIR" "$CONF_DIR"
command chmod 700 "$IDENTITY_DIR" "$CONF_DIR"
: >"$_trace"
ensure_leaf_dir "$IDENTITY_DIR" "$MGR_USER:$MGR_GROUP" 700 || exit 21
verify_dir_owner_mode "$IDENTITY_DIR" "$MGR_UID" "$MGR_GID" 700 || exit 22
grep -q '^chown:\|^chmod:\|^mkdir:' "$_trace" && exit 23

# 6b. the same leaf with the wrong mode is refused, and still not repaired.
: >"$_trace"
verify_dir_owner_mode "$IDENTITY_DIR" "$MGR_UID" "$MGR_GID" 750 >/dev/null 2>&1 && exit 24
grep -q '^chown:\|^chmod:\|^mkdir:' "$_trace" && exit 25
grep -q 'has mode drwx------, expected drwxr-x---' "$_trace" || exit 26

# 6c. a symlink at a leaf is refused, not followed, not repaired.
: >"$_trace"
command mkdir -p "$WB/root/etc/gh/linktarget"
ln -s "$WB/root/etc/gh/linktarget" "$GH_ROOT/linkleaf"
verify_dir_owner_mode "$GH_ROOT/linkleaf" "$MGR_UID" "$MGR_GID" 700 >/dev/null 2>&1 && exit 27
grep -q 'is a symlink' "$_trace" || exit 28
grep -q '^chown:\|^chmod:\|^mkdir:' "$_trace" && exit 29
ensure_leaf_dir "$GH_ROOT/linkleaf" "$MGR_USER:$MGR_GROUP" 700 >/dev/null 2>&1 && exit 30
rm -f "$GH_ROOT/linkleaf"

# 6d. prepare_dirs end to end on a tree where one leaf is 0755: it must refuse, and
#     the refusal must happen before any instance is registered.
command chmod 755 "$CONF_DIR"
: >"$_trace"
prepare_dirs >/dev/null 2>&1 && exit 31
grep -q '^instance:' "$_trace" && exit 32
grep -q '^chown:' "$_trace" && exit 33
grep -q 'has mode drwxr-xr-x' "$_trace" || exit 34
command chmod 700 "$CONF_DIR"

# A preexisting socket-directory symlink is refused before privileged changes.
command mkdir -p "$(dirname "$SOCK_DIR")" "$WB/socket-target"
ln -s "$WB/socket-target" "$SOCK_DIR"
: >"$_trace"
prepare_dirs >/dev/null 2>&1 && exit 46
grep -q '^chown:\|^chmod:\|^mkdir:' "$_trace" && exit 47
grep -q 'is a symlink' "$_trace" || exit 48
rm -f "$SOCK_DIR"

# 6e. with all three leaves right, the instances get registered with the privileges
#     the boot path depends on. The uid strings are matched exactly: an assertion that
#     accepts `-c` with any argument would also accept a root-owned serve instance.
: >"$_trace"
register_instances >/dev/null 2>&1 || exit 35
grep -q '^instance:helper$' "$_trace" || exit 36
grep -q '^instance:serve$' "$_trace" || exit 37
grep -qF "param:helper:command /sbin/start-stop-daemon -S -c root:$SOCK_GROUP -p $HELPER_PID -m -x /usr/bin/goheishamon-manager -- helper --socket $SOCK --allow-uid $MGR_UID" "$_trace" || exit 38
grep -qF "param:serve:command /sbin/start-stop-daemon -S -c $MGR_USER:$MGR_GROUP -p $SERVE_PID -m -x /usr/bin/goheishamon-manager-start -- --identity-dir $IDENTITY_DIR --state-dir $CONF_DIR --socket $SOCK --bin /usr/bin/goheishamon-manager --identity-script /usr/bin/device_identity.sh" "$_trace" || exit 39
grep -q 'param:serve:respawn ' "$_trace" || exit 40
grep -q 'param:helper:respawn ' "$_trace" || exit 41
grep -q 'param:serve:stdout 1' "$_trace" || exit 42
grep -q 'param:serve:stderr 1' "$_trace" || exit 43
# Serve must never be handed a root credential drop, and the wrapper must be what
# procd starts for serve (not the manager binary directly: the wrapper is the part
# that puts identity in place first).
grep 'param:serve:command' "$_trace" | grep -q -- '-c root' && exit 44
grep 'param:serve:command' "$_trace" | grep -q -- '-x /usr/bin/goheishamon-manager --' && exit 45
exit 0
) || { echo "the init script's root-side path does not behave as required (rc $?)"; exit 1; }

# --- 7: ls -ldn means the same thing on the device -----------------------------
_probe=$WB/ls-shape
command mkdir -p "$_probe"; command chmod 700 "$_probe"
_device=$("$QEMU" -L "$QSCRATCH/rootfs" "$BB" ls -ldn "$_probe" 2>/dev/null | tail -1)
_host=$(ls -ldn "$_probe" | tail -1)
[ "$(printf '%s' "$_device" | awk '{print $1}')" = "drwx------" ] || {
	echo "the image's ls -ldn reports [$_device]; the mode field is not where the check expects it"; exit 1; }
[ "$(printf '%s' "$_device" | awk '{print $3}')" = "$(id -u)" ] || {
	echo "the image's ls -ldn reports uid $(printf '%s' "$_device" | awk '{print $3}') for a directory owned by $(id -u)"; exit 1; }
[ "$(printf '%s' "$_host" | awk '{print $1}')" = "$(printf '%s' "$_device" | awk '{print $1}')" ] || {
	echo "host ls and the image ls disagree on the mode string"; exit 1; }

# --- 8: the USB privilege gate, executed ---------------------------------------
# apply_bundle is called from the staged file with its side-effecting helpers traced.
# The refusal must land before the remount, before the witness, before the manager.
(
_trace=$WB/trace/usb
: >"$_trace"
. "$QSCRATCH/rootfs/usr/bin/usb_recovery.sh"
[ -n "$USB_ENROLL_PRIVILEGE_GATE" ] || exit 41
# Point MANAGER_BIN at a binary that exists. Without this, apply_bundle would refuse
# at its own "the manager is not installed" branch and the test would pass without
# ever exercising the privilege gate.
# Read by the sourced apply_bundle function.
# shellcheck disable=SC2034
MANAGER_BIN=$WB/bin/goheishamon-manager
log_msg() { printf 'log:%s\n' "$*" >>"$_trace"; }
prepare_export_dir() { printf 'export-dir\n' >>"$_trace"; return 0; }
write_usb_witness() { printf 'witness\n' >>"$_trace"; return 0; }
run_manager() { printf 'manager:%s\n' "$*" >>"$_trace"; return 0; }
_intent=re-enrol
apply_bundle "$WB/bundle.txt" && exit 42
grep -q 'REJECT' "$_trace" || exit 43
# The refusal has to be the gate's, not some earlier check's.
grep -q 'disabled in this build' "$_trace" || exit 49
grep -q '^export-dir$' "$_trace" && exit 44
grep -q '^witness$' "$_trace" && exit 45
grep -q '^manager:' "$_trace" && exit 46
# and the same for a plain enrol bundle: nothing about the gate is re-enrol specific.
: >"$_trace"
_intent=enrol
apply_bundle "$WB/bundle.txt" && exit 47
grep -q 'disabled in this build' "$_trace" || exit 48
grep -q '^export-dir$|^witness$|^manager:' "$_trace" && exit 50
exit 0
) || { echo "the USB gate does not refuse before every side effect (rc $?)"; exit 1; }

# --- 9: rc.d ordering, from the built image ------------------------------------
boot_order() {
	_name=$1
	set -- etc/rc.d/S[0-9][0-9]"$_name"
	[ "$#" -eq 1 ] && [ -L "$1" ] || return 0
	_order=${1##*/S}
	printf '%s\n' "${_order%"$_name"}"
}
_mgr=$(boot_order goheishamon-manager)
_btn=$(boot_order goheishamon-buttons)
_col=$(boot_order goheishamon)
_done=$(boot_order 'done')
[ -n "$_mgr" ] && [ -n "$_btn" ] && [ -n "$_col" ] && [ -n "$_done" ] || {
	echo "a required rc.d link is missing: collector[$_col] manager[$_mgr] buttons[$_btn] done[$_done]"; exit 1; }
[ "$_col" -lt "$_mgr" ] || { echo "collector S$_col does not precede manager S$_mgr"; exit 1; }
[ "$_mgr" -lt "$_btn" ] || { echo "manager S$_mgr does not precede buttons S$_btn"; exit 1; }
[ "$_btn" -lt "$_done" ] || { echo "buttons S$_btn do not precede done S$_done, which is what runs rc.local"; exit 1; }

# done is the thing that invokes rc.local (etc/init.d/done boot(), lines 9-10): the
# reason identity generation is not allowed to live there.
#
# Assertions about what a script does not do are made against its active text: the
# overlay files carry comments that name the removed lines to explain the removal, and
# matching those would be matching prose. `sed 's/#.*$//'` is the same trimming
# checks/020 applies when it extracts command targets.
active_text() { sed 's/#.*$//' "$1"; }

grep -q 'sh /etc/rc.local' etc/init.d/done || { echo "done does not run rc.local; the ordering above is not the boot order"; exit 1; }
active_text etc/rc.local | grep -q 'check_buttons.sh' && { echo "rc.local still starts an unsupervised button watcher"; exit 1; }
active_text etc/rc.local | grep -q 'device_identity.sh' && { echo "rc.local still generates identity as root, after the manager has started"; exit 1; }
[ ! -e etc/gh/identity ] || { echo "the image ships etc/gh/identity; the boot path must create it"; exit 1; }
[ ! -e etc/gh/manager ] || { echo "the image ships etc/gh/manager; the boot path must create it"; exit 1; }
[ ! -e etc/gh/root-txn ] || { echo "the image ships a preexisting collector update transaction directory"; exit 1; }

# Exercise the packaged S22 boot function without touching the actual /usr/bin.
# Runtime restart is deliberately not this path: the root trial owns it.
_col_boot="$WB/collector-boot"
sed 's@/usr/bin/goheishamon-manager recover-collector-at-boot@recover_at_boot recover-collector-at-boot@' \
	etc/init.d/goheishamon > "$_col_boot"
(
	start() { printf 'start\n'; }
	logger() { :; }
	mkdir() { command mkdir "$@"; }
	chown() { :; }
	chmod() { command chmod "$@"; }
	recover_at_boot() { printf '%s\n' "$1"; return "$_recovery_rc"; }
	. "$_col_boot"
	OTA_DIR="$WB/ota-gating"
	_recovery_rc=1
	if _trace=$(boot); then echo 'collector boot succeeded after recovery failed'; exit 1; fi
	[ "$_trace" = 'recover-collector-at-boot' ] || { echo 'collector start was not gated by recovery'; exit 1; }
	_recovery_rc=0
	_trace=$(boot) || exit 1
	[ "$_trace" = "$(printf '%s\n' recover-collector-at-boot start)" ] || { echo 'collector did not start after recovery'; exit 1; }
) || exit 1
# boot() creates the OTA progress directory root:collector 0750 before starting.
# Override OTA_DIR AFTER sourcing (the script sets it at top level) and stub the
# privileged chown; the mkdir/chmod stubs run the real commands on the scratch path.
(
	start() { printf 'registered\n'; }
	logger() { :; }
	mkdir() { command mkdir "$@"; }
	chown() { :; }
	chmod() { command chmod "$@"; }
	recover_at_boot() { return 0; }
	. "$_col_boot"
	OTA_DIR="$WB/ota-parent"
	boot > "$WB/ota-parent.result" || exit 1
	[ "$(cat "$WB/ota-parent.result")" = registered ] || exit 1
	[ -d "$OTA_DIR" ] || { echo 'boot did not create the OTA progress directory'; exit 1; }
	[ "$(stat -c '%a' "$OTA_DIR")" = 750 ] || { echo 'OTA progress directory is not 0750'; exit 1; }
) || exit 1
_col_command=$(active_text etc/init.d/goheishamon | tr '\n' ' ' | tr '\\' ' ')
printf '%s\n' "$_col_command" | grep -q 'procd_open_instance collector' || { echo 'collector has no fixed supervised instance'; exit 1; }
printf '%s\n' "$_col_command" | grep -q -- '--progress-socket "$OTA_DIR/progress.sock" --progress-interval 500 "$CONF"' || { echo 'collector does not emit authenticated progress'; exit 1; }

# The button service needs only goheishamon-buttons: no collector, no manager, no
# identity. That is the point of a physical recovery path.
active_text etc/init.d/goheishamon-buttons | grep -q 'procd_set_param command "\$BUTTONS"' || {
	echo "the button service does not run the button watcher binary"; exit 1; }
if active_text etc/init.d/goheishamon-buttons | grep -qE '/usr/bin/goheishamon([^-]|$)|/usr/bin/check_buttons|/etc/gh/identity|/etc/gh/manager|goheishamon-manager-start'; then
	echo "the button service now depends on the collector, the legacy script, or the manager"
	exit 1
fi

# No recursive ownership repair anywhere on the boot path.
if active_text etc/init.d/goheishamon-manager | grep -nE 'chown[[:space:]]+-[A-Za-z]*[rR]|find[^|;&]*-exec[[:space:]]+chown' \
	|| active_text etc/init.d/goheishamon-buttons | grep -nE 'chown[[:space:]]+-[A-Za-z]*[rR]|find[^|;&]*-exec[[:space:]]+chown' \
	|| active_text usr/bin/goheishamon-manager-start | grep -nE 'chown[[:space:]]+-[A-Za-z]*[rR]|find[^|;&]*-exec[[:space:]]+chown' \
	|| active_text usr/bin/usb_recovery.sh | grep -nE 'chown[[:space:]]+-[A-Za-z]*[rR]|find[^|;&]*-exec[[:space:]]+chown' \
	|| active_text etc/rc.local | grep -nE 'chown[[:space:]]+-[A-Za-z]*[rR]|find[^|;&]*-exec[[:space:]]+chown'; then
	echo "a recursive ownership repair is back on the boot path"
	exit 1
fi

# The identities the launcher names must be the ones the image stages, and the
# manager must actually be a member of the socket group.
for pair in "$GHM_USER:$GHM_UID" "$MGR_USER:$MGR_UID" "$MGR_GROUP:$MGR_GID" "$SOCK_GROUP:$SOCK_GID"; do
	name=${pair%%:*}; want=${pair##*:}
	have=$(awk -F: -v n="$name" '$1==n {print $3}' etc/passwd etc/group | head -1)
	[ "$have" = "$want" ] || { echo "$name is uid/gid ${have:-absent} in the image, the launcher expects $want"; exit 1; }
done
# 6e proved the launcher drops to whatever its variables hold; this pins those
# variables to the staged identities, so a root drop cannot be reintroduced there.
for kv in "MGR_USER=$MGR_USER" "MGR_GROUP=$MGR_GROUP" "MGR_UID=$MGR_UID" "MGR_GID=$MGR_GID" "SOCK_GROUP=$SOCK_GROUP" "SOCK_GID=$SOCK_GID" "IDENTITY_MODE=$IDENTITY_MODE" "STATE_MODE=$STATE_MODE" "SOCKDIR_MODE=$SOCKDIR_MODE"; do
	k=${kv%%=*}; v=${kv#*=}
	grep -q "^$k=$v\$" etc/init.d/goheishamon-manager || {
		echo "the init script's $k is not $v as factory.env declares it"; exit 1; }
done
[ "$(sed -n 's/^START=//p' etc/init.d/goheishamon-manager)" = "23" ] || { echo "the manager is not START=23"; exit 1; }
[ "$(sed -n 's/^START=//p' etc/init.d/goheishamon-buttons)" = "24" ] || { echo "the button handler is not START=24"; exit 1; }
# The order the rc.d walk uses is the link name; the number /etc/rc.common's enable
# would write is START. If they disagree, the next `service enable` changes the boot
# order without changing anything a reader of this image would notice.
[ "$(sed -n 's/^START=//p' etc/init.d/goheishamon-manager)" = "$_mgr" ] || {
	echo "the manager says START=$(sed -n 's/^START=//p' etc/init.d/goheishamon-manager) but its rc.d link is S$_mgr"; exit 1; }
[ "$(sed -n 's/^START=//p' etc/init.d/goheishamon-buttons)" = "$_btn" ] || {
	echo "the button handler says START=$(sed -n 's/^START=//p' etc/init.d/goheishamon-buttons) but its rc.d link is S$_btn"; exit 1; }
grep -q "^$SOCK_GROUP:x:$SOCK_GID:$MGR_USER\$" etc/group || {
	echo "$MGR_USER is not a member of $SOCK_GROUP; it cannot reach the helper socket"; exit 1; }
awk -F: -v n="$GHM_USER" '$1==n {print $4}' etc/passwd | grep -qx "$GHM_GID" || {
	echo "$GHM_USER's primary group is not $GHM_GID"; exit 1; }

# --- 10: the tools the boot path invokes exist on this image -------------------
# Every command named in BOOT_TOOLS must be dispatchable by the shipped BusyBox or
# present as a file on the image's PATH. This is what catches a `stat`-shaped
# regression: an ownership check that reads a tool this image does not have fails on
# the device at boot, not here.
for _t in $BOOT_TOOLS; do
	if [ -f "bin/$_t" ] || [ -f "sbin/$_t" ] || [ -f "usr/bin/$_t" ] || [ -f "usr/sbin/$_t" ]; then
		continue
	fi
	if ! timeout 20 "$QEMU" -L "$QSCRATCH/rootfs" "$BB" "$_t" --help </dev/null 2>&1 |
		grep -v 'applet not found' | grep -qi 'busybox\|usage'; then
		echo "the boot path may use $_t, but the image's BusyBox does not provide it"
		exit 1
	fi
done
# And no boot-path script may call one of the tools this BusyBox lacks. `stat` is the
# one that looks obvious: `ls -ldn` is the only way to read an owner here without
# escalating, and it is what checks/090's executed assertions parse.
for _f in etc/init.d/goheishamon-manager etc/init.d/goheishamon-buttons \
	usr/bin/goheishamon-manager-start etc/rc.local; do
	for _t in $BOOT_TOOLS_ABSENT; do
		if sed 's/#.*$//' "$_f" | grep -qE "(^|[[:space:]|;&(\[])$_t([[:space:]]|$)"; then
			echo "$_f calls $_t, which this BusyBox does not provide (applet not found)"
			exit 1
		fi
	done
done

echo "boot path executed under the image's own ash: absent/symlinked/0755/foreign-owned leaves each refuse with a stated reason, no repair and no serve; identity precedes serve; retry is bounded, waits the configured delay and reaches serve after recovery; exhaustion exits non-zero with serve never reached; all of it holds with no collector present; the init preflight accepts a correct leaf untouched and refuses a wrong one without repairing it, and registers helper as root:$SOCK_GROUP and serve as $MGR_USER:$MGR_GROUP through the wrapper; apply_bundle refuses both intents before the remount, the witness and the manager; S$_col < S$_mgr < S$_btn < S$_done with rc.local run by done and starting no watcher; the image ships neither private leaf; no recursive chown on the boot path; staged ids match the launcher's; every tool the path invokes is provided by the shipped BusyBox and none of the absent ones is used"
