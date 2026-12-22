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
#      create, and issues no chown; the socket directory is created with the
#      manager's primary group (not ghmsock: on the target, initgroups is not
#      called); the instances it registers are the helper as root:ghmsock and
#      serve as ghmmanager through the wrapper.
#   6. apply_bundle in the staged USB script imports through the privilege drop, in the
#      order export-dir -> witness -> manager, and refuses before any of them when the
#      stick is not writable, when the drop is missing, when the kill switch is set, or
#      when the manager is not installed; check_bundle enforces the v3 bundle rules; and
#      the script contains no chown, no bare manager invocation and no code from the stick.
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

# 6e-regression: the socket directory must be created with the manager's group
# (not ghmsock). On the target, BusyBox 1.19.4 start-stop-daemon does not call
# initgroups(), so serve has no supplementary groups and must reach the socket
# via its primary gid. The init script creates the directory with $MGR_GROUP,
# and helper.zig serve() chowns the socket to $MGR_GID after bind. This assertion
# catches any regression where the directory group is changed back to ghmsock.
#
# The directory is root-owned, which a build host cannot create unprivileged, and
# above both group ids are the host's own gid, which would make the two groups
# indistinguishable. So, in a nested subshell: the socket group gets an id distinct
# from the manager's, chown is simulated (it records the owner it was asked for,
# resolved through the same names the script uses, without changing the inode),
# and `ls -ldn` on the socket directory reports that recorded owner. prepare_dirs
# itself, ensure_leaf_dir and verify_dir_owner_mode all run unmodified: a script that
# creates the directory as root:$SOCK_GROUP and verifies $SOCK_GID passes its own
# preflight and is refused here by the gid comparison; one that mixes the two is
# refused by its own preflight.
(
SOCK_GROUP=ghmsock-under-test
SOCK_GID=$((MGR_GID + 1))
_owned=$WB/trace/sockdir-owner
rm -f "$_owned"
chown() {
	printf 'chown:%s\n' "$*" >>"$_trace"
	[ "$#" -eq 2 ] && [ "$2" = "$SOCK_DIR" ] || return 1
	case "${1%%:*}" in root) _cu=0 ;; "$MGR_USER") _cu=$MGR_UID ;; *) return 1 ;; esac
	case "${1#*:}" in "$MGR_GROUP") _cg=$MGR_GID ;; "$SOCK_GROUP") _cg=$SOCK_GID ;; root) _cg=0 ;; *) return 1 ;; esac
	printf '%s %s\n' "$_cu" "$_cg" >"$_owned"
}
ls() {
	if [ "$#" -eq 2 ] && [ "$1" = -ldn ] && [ "$2" = "$SOCK_DIR" ] && [ -f "$_owned" ]; then
		read -r _ou _og <"$_owned"
		command ls -ldn "$2" | awk -v u="$_ou" -v g="$_og" '{ $3 = u; $4 = g; print }'
	else
		command ls "$@"
	fi
}
command mkdir -p "$(dirname "$SOCK_DIR")"
: >"$_trace"
prepare_dirs >/dev/null 2>&1 || {
	echo "prepare_dirs refused a fresh socket directory: $(tr '\n' '|' <"$_trace")"; exit 49; }
grep -qxF "chown:root:$MGR_GROUP $SOCK_DIR" "$_trace" || {
	echo "socket directory was not created as root:$MGR_GROUP: $(grep '^chown:' "$_trace" | tr '\n' '|')"; exit 50; }
_shape=$(dir_shape "$SOCK_DIR") || exit 50
_have_gid=${_shape##* }
[ "$_have_gid" = "$MGR_GID" ] || {
	echo "socket directory has gid $_have_gid, expected $MGR_GID (manager primary group, not ghmsock)"
	exit 51
}
command rm -rf "$SOCK_DIR"
) || exit $?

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

# --- 8: the USB import path, executed ----------------------------------------
#
# R02 replaced a build-time refusal with a privilege precondition, so this is no longer a test
# that something refuses: it is a test that the import runs as the service account and that
# everything still refuses *before* the side effects that make a recovery unsafe. apply_bundle is
# called from the staged file with its side-effecting helpers traced, so the trace says what
# would have touched the device, in the order it would have happened.
#
# The shape of the invocation is asserted as a fixed string rather than as a set of greps, for
# the same reason 6e does it for the procd instances: `-c` with any argument, or `-S` missing,
# or the manager binary reached without the drop, all look correct to a permissive pattern and
# are exactly the ways this becomes a root write into /etc/gh/manager again.
(
_trace=$WB/trace/usb
: >"$_trace"
. "$QSCRATCH/rootfs/usr/bin/usb_recovery.sh"
# Read by the sourced apply_bundle function. Both are existence-and-executable tests, so the
# stand-ins have to look like installed programs; neither is ever run here, because run_manager is
# stubbed and the trace is what the assertions read.
# shellcheck disable=SC2034
MANAGER_BIN=$WB/bin/goheishamon-manager
# shellcheck disable=SC2034
SSD_BIN=$WB/bin/start-stop-daemon
printf '#!/bin/sh\nexit 0\n' >"$MANAGER_BIN"
printf '#!/bin/sh\nexit 0\n' >"$SSD_BIN"
chmod +x "$MANAGER_BIN" "$SSD_BIN"
log_msg() { printf 'log:%s\n' "$*" >>"$_trace"; }
prepare_export_dir() { printf 'export-dir\n' >>"$_trace"; return 0; }
write_usb_witness() { printf 'witness\n' >>"$_trace"; return 0; }
run_manager() { printf 'manager:%s\n' "$*" >>"$_trace"; return 0; }

# 8a. the re-enrolment path: export, witness, then the import as the service account.
_intent=re-enrol
apply_bundle "$WB/bundle.txt" || exit 41
grep -qF "manager:$SSD_BIN -S -c $MGR_USER:$MGR_GROUP -p $IMPORT_PIDFILE -x $MANAGER_BIN -- import-bundle --bundle $WB/bundle.txt --witness $WITNESS_FILE --export $USB_MOUNT" "$_trace" || exit 42
# The witness must precede the manager: the import reads the file this writes, so a run that
# recorded presence after the fact would be a run whose physical gate was decided by its result.
_w_export=$(grep -n '^export-dir$' "$_trace" | cut -d: -f1)
_w_witness=$(grep -n '^witness$' "$_trace" | cut -d: -f1)
_w_manager=$(grep -n '^manager:' "$_trace" | cut -d: -f1)
[ -n "$_w_export" ] && [ -n "$_w_witness" ] && [ -n "$_w_manager" ] || exit 43
[ "$_w_export" -lt "$_w_witness" ] || exit 44
[ "$_w_witness" -lt "$_w_manager" ] || exit 45
grep -q 'about to be destroyed' "$_trace" || exit 46

# 8b. a read-only stick is a refusal with no side effects past the mount check: no witness for
#     the boot, no manager, and therefore no destroyed credential.
: >"$_trace"
prepare_export_dir() { printf 'export-attempt\n' >>"$_trace"; return 1; }
_intent=re-enrol
apply_bundle "$WB/bundle.txt" && exit 47
grep -q '^export-attempt$' "$_trace" || exit 48
grep -q '^witness$' "$_trace" && exit 49
grep -q '^manager:' "$_trace" && exit 50
grep -q 'could not be handed over' "$_trace" || exit 51

# 8c. no privilege drop means no import. This is the case the old gate covered by construction,
#     and it has to stay covered by an argument rather than by a default.
: >"$_trace"
SSD_BIN=$WB/bin/no-start-stop-daemon
prepare_export_dir() { printf 'export-dir\n' >>"$_trace"; return 0; }
_intent=re-enrol
apply_bundle "$WB/bundle.txt" && exit 52
grep -q '^witness$' "$_trace" && exit 53
grep -q '^manager:' "$_trace" && exit 54
grep -q 'cannot run as the manager account' "$_trace" || exit 55

# 8d. the kill switch still switches: with USB_ENROLL_PRIVILEGE_GATE set, the run refuses before
#     it remounts, before it witnesses, and before it invokes anything.
: >"$_trace"
SSD_BIN=$WB/bin/start-stop-daemon
USB_ENROLL_PRIVILEGE_GATE=yes
_intent=re-enrol
apply_bundle "$WB/bundle.txt" && exit 56
grep -q '^export-dir$' "$_trace" && exit 57
grep -q '^witness$' "$_trace" && exit 58
grep -q '^manager:' "$_trace" && exit 59
grep -q 'disabled in this build' "$_trace" || exit 60
USB_ENROLL_PRIVILEGE_GATE=

# 8e. and no manager binary, no import — with the same nothing-happened guarantee.
: >"$_trace"
MANAGER_BIN=$WB/bin/no-manager
_intent=enrol
apply_bundle "$WB/bundle.txt" && exit 61
grep -q '^witness$|^manager:' "$_trace" && exit 62
MANAGER_BIN=$WB/bin/goheishamon-manager

# 8f. a plain enrol needs no handout, so it must not remount the stick writable: an import that
#     turns a read-only recovery medium into a writable one for no reason is a side effect the
#     operator never asked for.
: >"$_trace"
_intent=enrol
apply_bundle "$WB/bundle.txt" || exit 63
grep -q '^export-dir$' "$_trace" && exit 64
grep -q '^witness$' "$_trace" || exit 65
grep -qF -- "-- import-bundle --bundle $WB/bundle.txt --witness $WITNESS_FILE --export $USB_MOUNT" "$_trace" || exit 66

# 8g. the repair intent (R08): the medium stays read-only, the witness is recorded, and the log
#     says what the operation preserves. Which fields a repair bundle may not carry is enforced
#     below in check_bundle and again inside the manager.
: >"$_trace"
_intent=repair-network
apply_bundle "$WB/bundle.txt" || exit 67
grep -q '^export-dir$' "$_trace" && exit 68
grep -q '^manager:' "$_trace" || exit 69
grep -q 'access path only' "$_trace" || exit 70
exit 0
) || { echo "the USB import path does not run as the service account (rc $?)"; exit 1; }

# --- 8: the bundle pre-check, v3 (R08) ---------------------------------------
#
# Nothing that fails here reaches the manager, so these refusals are the ones an operator sees
# named on the console at the device. Each case is one key away from the accepted bundle next to
# it: the point is that the rule is about that key and not about the fixture.
(
_trace=$WB/trace/bundle
: >"$_trace"
. "$QSCRATCH/rootfs/usr/bin/usb_recovery.sh"
log_msg() { printf 'log:%s\n' "$*" >>"$_trace"; }
IDENTITY_DIR=$WB/identity
mkdir -p "$IDENTITY_DIR"
printf 'aabbccddeeff00112233445566778899\n' >"$IDENTITY_DIR/device-id"
_good="$WB/good-bundle.txt"

_bundle_ok() {
    printf 'ghm-bundle v=3\ndevice=aabbccddeeff00112233445566778899\n%s\n' "$1" >"$_bundle_ok_path"
    check_bundle "$_bundle_ok_path"
}
_bundle_ok_path=$WB/case-bundle.txt

# enrol with static provisioning is accepted: `ip=` is a v3 key and must not be an unknown one.
_bundle_ok 'intent=enrol
admin_password=CorrectHorseBatteryStaple1
ssh_key=ssh-rsa AAAAB3NzaC1yc2E fixture@host
network_ssid=LabNet
network_psk=Passw0rd-for-the-lab-network
ip=192.0.2.10
netmask=255.255.255.0
gateway=192.0.2.1
dns=192.0.2.53' || exit 71
# a repair, accepted: no credential, changes the access path, names this device.
_bundle_ok 'intent=repair-network
network_ssid=OtherNet
network_psk=Passw0rd-for-the-other-network' || exit 72
_bundle_ok 'intent=repair-network
ip=192.0.2.44
netmask=255.255.255.0' || exit 73
# a repair that also carries a credential is not a repair.
_bundle_ok 'intent=repair-network
admin_password=CorrectHorseBatteryStaple1
network_ssid=OtherNet
network_psk=Passw0rd-for-the-other-network' && exit 74
grep -q 'must not carry a credential' "$_trace" || exit 75
_bundle_ok 'intent=repair-network
ssh_key=ssh-rsa AAAAB3NzaC1yc2E fixture@host
network_ssid=OtherNet
network_psk=Passw0rd-for-the-other-network' && exit 76
# a repair that changes nothing is a no-op pretending to be a recovery.
: >"$_trace"
_bundle_ok 'intent=repair-network
hostname=ghm-lab' && exit 77
grep -q 'changes nothing' "$_trace" || exit 78
# repair needs v3: an older file cannot mean it, because the intent did not exist then.
printf 'ghm-bundle v=2\nintent=repair-network\nnetwork_ssid=OtherNet\nnetwork_psk=Passw0rd-for-the-other-network\ndevice=aabbccddeeff00112233445566778899\n' >"$_bundle_ok_path"
check_bundle "$_bundle_ok_path" && exit 79
grep -q 'needs schema v3' "$_trace" || exit 80
# a repair for no particular device is a stick in a random slot.
printf 'ghm-bundle v=3\nintent=repair-network\nnetwork_ssid=OtherNet\nnetwork_psk=Passw0rd-for-the-other-network\n' >"$_bundle_ok_path"
check_bundle "$_bundle_ok_path" && exit 81
grep -q 'must name the device' "$_trace" || exit 82
# and a repair written for another device never reaches the manager either.
printf 'ghm-bundle v=3\nintent=repair-network\ndevice=ffffffffffffffffffffffffffffffff\nnetwork_ssid=OtherNet\nnetwork_psk=Passw0rd-for-the-other-network\n' >"$_bundle_ok_path"
check_bundle "$_bundle_ok_path" && exit 83
grep -q 'written for another device' "$_trace" || exit 84
# an unknown key is still a hard refusal: the pre-check and bundle.zig have to agree about the
# field list, and `dhcp=` is what a hand-edited bundle picks up.
printf 'ghm-bundle v=3\nintent=enrol\nadmin_password=CorrectHorseBatteryStaple1\ndhcp=yes\n' >"$_bundle_ok_path"
check_bundle "$_bundle_ok_path" && exit 85
grep -q 'keys this device does not know' "$_trace" || exit 86
# re-enrol keeps requiring its confirmation, on v3 as on v2.
printf 'ghm-bundle v=3\nintent=re-enrol\nconfirm_wipe=no\ndevice=aabbccddeeff00112233445566778899\nadmin_password=CorrectHorseBatteryStaple1\n' >"$_bundle_ok_path"
check_bundle "$_bundle_ok_path" && exit 87
printf 'ghm-bundle v=1\nintent=re-enrol\nconfirm_wipe=yes\ndevice=aabbccddeeff00112233445566778899\nadmin_password=CorrectHorseBatteryStaple1\n' >"$_bundle_ok_path"
check_bundle "$_bundle_ok_path" && exit 88
grep -q 're-enrol needs schema v2 or v3' "$_trace" || exit 89
# an invented intent is refused by name, not accepted as a default.
printf 'ghm-bundle v=3\nintent=takeover\nadmin_password=CorrectHorseBatteryStaple1\n' >"$_bundle_ok_path"
check_bundle "$_bundle_ok_path" && exit 90
grep -q 'intent must be enrol, re-enrol or repair-network' "$_trace" || exit 91
exit 0
) || { echo "the bundle pre-check does not enforce the v3 rules (rc $?)"; exit 1; }

# --- 8: what the USB script must never do ------------------------------------
#
# R02's negative half. The state tree belongs to the service account and the only correct way to
# write it from a root shell is to stop being root first, so the file must not contain a
# privilege-repair primitive at all: an assertion about absence, made against the active text
# because the comments in this file explain what was removed and why.
(
_usb=$QSCRATCH/rootfs/usr/bin/usb_recovery.sh
active_text() { sed 's/#.*$//' "$1"; }
active_text "$_usb" | grep -Eq '(^|[/[:space:]])chown([[:space:]]|$)' && {
	echo "usb_recovery.sh contains a chown; the state tree is the manager's to own"; exit 1; }
active_text "$_usb" | grep -Eq '(^|[/[:space:]])(setpriv|runuser|nsenter)([[:space:]]|$)' && {
	echo "usb_recovery.sh drops privilege with a tool the image does not ship"; exit 1; }
# The manager is only ever started through the drop. A bare `run_manager "$MANAGER_BIN"` is a
# root import: it succeeds, and the running service cannot read the result.
active_text "$_usb" | grep -E 'run_manager "\$MANAGER_BIN"' && {
	echo "usb_recovery.sh invokes the manager without the privilege drop"; exit 1; }
# Nothing from the stick is executed, sourced or eval'd.
active_text "$_usb" | grep -Eq '(^|[/[:space:]])(source|\.)[[:space:]]+"\$?(USB_MOUNT|_b|BUNDLE_FILE)' && {
	echo "usb_recovery.sh reads code from the stick"; exit 1; }
active_text "$_usb" | grep -Eq '(^|[[:space:]])eval([[:space:]]|$)' && {
	echo "usb_recovery.sh evaluates constructed commands"; exit 1; }
exit 0
) || { echo "the USB path contains a primitive R02 forbids (rc $?)"; exit 1; }

# --- 9: rc.d ordering, from the built image ------------------------------------
boot_order() {
	_name=$1
	set -- etc/rc.d/S[0-9][0-9]"$_name"
	[ "$#" -eq 1 ] && [ -L "$1" ] || return 0
	_order=${1##*/S}
	printf '%s\n' "${_order%"$_name"}"
}
_gate=$(boot_order ghm-trial-gate)
_mgr=$(boot_order goheishamon-manager)
_btn=$(boot_order goheishamon-buttons)
_col=$(boot_order goheishamon)
_done=$(boot_order 'done')
[ -n "$_gate" ] && [ -n "$_mgr" ] && [ -n "$_btn" ] && [ -n "$_col" ] && [ -n "$_done" ] || {
	echo "a required rc.d link is missing: gate[$_gate] collector[$_col] manager[$_mgr] buttons[$_btn] done[$_done]"; exit 1; }
[ "$_gate" -lt "$_col" ] || { echo "trial gate S$_gate does not precede collector S$_col"; exit 1; }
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
printf '%s\n' "$_col_command" | grep -qE -- '--progress-socket "\$OTA_DIR/progress\.sock"[[:space:]]+--progress-interval 500[[:space:]]' || { echo 'collector does not emit authenticated progress'; exit 1; }
# The health record for the manager: a file in the status directory, group-read,
# and the configuration path still last so an older collector reads it as such.
printf '%s\n' "$_col_command" | grep -qE -- '--progress-file "\$STATUS_DIR/health\.json"[[:space:]]+--progress-group-read[[:space:]]+"\$CONF"' || { echo 'collector does not publish its health record for the manager'; exit 1; }
grep -q '^STATUS_DIR=/var/run/goheishamon-status$' etc/init.d/goheishamon || { echo 'collector status directory moved'; exit 1; }
grep -q '^STATUS_OWNER=goheishamon:ghmmanager$' etc/init.d/goheishamon || { echo 'collector status directory is not goheishamon:ghmmanager'; exit 1; }
# prepare_status_dir makes the directory 2750 and replaces a symlink planted at the
# name rather than following it. chown is stubbed (no root here); mkdir, chmod and rm
# are real, against the scratch tree.
(
	logger() { :; }
	chown() { :; }
	recover_at_boot() { return 0; }
	. "$_col_boot"
	STATUS_DIR="$WB/status-fresh"
	prepare_status_dir
	[ -d "$STATUS_DIR" ] && [ ! -L "$STATUS_DIR" ] || { echo 'status directory was not created'; exit 1; }
	[ "$(stat -c '%a' "$STATUS_DIR")" = 2750 ] || { echo 'status directory is not 2750'; exit 1; }
	command mkdir "$WB/status-target"
	command chmod 0700 "$WB/status-target"
	ln -s "$WB/status-target" "$WB/status-link"
	STATUS_DIR="$WB/status-link"
	prepare_status_dir
	[ -d "$STATUS_DIR" ] && [ ! -L "$STATUS_DIR" ] || { echo 'status directory symlink was followed'; exit 1; }
	[ "$(stat -c '%a' "$WB/status-target")" = 700 ] || { echo 'status directory symlink target was changed'; exit 1; }
) || exit 1

# The button service needs only goheishamon-buttons: no collector, no manager, no
# identity. That is the point of a physical recovery path.
active_text etc/init.d/goheishamon-buttons | grep -q 'procd_set_param command "\$BUTTONS"' || {
	echo "the button service does not run the button watcher binary"; exit 1; }
if active_text etc/init.d/goheishamon-buttons | grep -qE '/usr/bin/goheishamon([^-]|$)|/usr/bin/check_buttons|/etc/gh/identity|/etc/gh/manager|goheishamon-manager-start'; then
	echo "the button service now depends on the collector, the legacy script, or the manager"
	exit 1
fi

# The three-button side switch (check 103 executes it): the watcher itself runs the
# slot script and then the reboot, both by fixed path and both in this image. It must
# not go through the vendor's fwupdate, which checks nothing before it switches.
for _s in /usr/bin/gh_base_slot.sh switch-side /sbin/reboot; do
	strings -a "$BUTTONS_BIN" | grep -qF -- "$_s" || {
		echo "the button watcher does not carry '$_s' for the side switch"; exit 1; }
done
grep -q '^	switch-side) ' usr/bin/gh_base_slot.sh || {
	echo "gh_base_slot.sh has no switch-side verb for the button watcher"; exit 1; }
[ -x usr/bin/gh_base_slot.sh ] && [ "$(readlink sbin/reboot)" = ../bin/busybox ] || {
	echo "the side switch has no slot script or no reboot to run"; exit 1; }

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
# The ghmsock group still lists ghmmanager as a member in /etc/group, but on the
# target this membership is NOT effective at runtime (BusyBox 1.19.4 start-stop-daemon
# does not call initgroups(); verified v2.0.0). The socket and directory are owned by
# ghmmanager so serve reaches them via its primary gid. This assertion verifies the
# group entry still exists (for documentation and backward compatibility) but the
# runtime access path does not depend on it.
grep -q "^$SOCK_GROUP:x:$SOCK_GID:$MGR_USER\$" etc/group || {
	echo "$MGR_USER is not listed in $SOCK_GROUP in etc/group (documentation entry)"; exit 1; }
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

echo "boot path executed under the image's own ash: absent/symlinked/0755/foreign-owned leaves each refuse with a stated reason, no repair and no serve; identity precedes serve; retry is bounded, waits the configured delay and reaches serve after recovery; exhaustion exits non-zero with serve never reached; all of it holds with no collector present; the init preflight accepts a correct leaf untouched and refuses a wrong one without repairing it; the socket directory is created with the manager's primary group (not ghmsock); helper is registered as root:$SOCK_GROUP and serve as $MGR_USER:$MGR_GROUP through the wrapper; USB import records the witness before the privilege-dropped invocation and refuses before mutation when its prerequisites fail; S$_gate < S$_col < S$_mgr < S$_btn < S$_done with rc.local run by done and starting no watcher; the image ships neither private leaf; the button watcher carries the fixed side-switch and reboot commands and both exist; no recursive chown on the boot path; staged ids match the launcher's; every tool the path invokes is provided by the shipped BusyBox and none of the absent ones is used"
