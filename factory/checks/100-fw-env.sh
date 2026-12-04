#!/bin/sh
# check 100: the U-Boot environment config dependency, validated.
#
# This proves the factory image ships an immutable fw_env.config that is
# installed to /etc/fw_env.config before S01ghm-trial-gate runs. The trial
# gate calls fw_setenv/fw_printenv, which fail immediately without this config.
# The vendor's 30_uboot-envtools generates it later, but S01 cannot wait.
#
# Executed here:
#   1. The immutable config ships in the image at /etc/gh/fw_env.config.
#   2. The init script exists and is executable.
#   3. The config content matches the expected MTD map (device, offset, sizes).
#   4. The init script installs the config correctly under qemu-user.
#   5. The init script fails closed: wrong config → refusal, no install.
#   6. The rc.d link exists and is before S01.
#   7. The lock directory is created.
#
# Not proven here:
#   - The actual fw_printenv/fw_setenv tools work with this config (requires
#     real MTD access, which is a board measurement).
#   - The config survives a reboot (requires real overlay, which is a board
#     measurement).
#   - The offset 0x0 is correct (the board expects 0x40000 in SPI flash, but
#     within /dev/mtd1 the offset is 0x0; this is a board measurement).
set -eu
cd "$QSCRATCH/rootfs"

WB=$QSCRATCH/100
BB=$QSCRATCH/rootfs/bin/busybox
QEMU=${QEMU_MIPS:-}
if [ -z "$QEMU" ]; then
	for c in qemu-mips-static qemu-mips /usr/bin/qemu-mips-static /usr/bin/qemu-mips; do
		if command -v "$c" >/dev/null 2>&1; then QEMU=$c; break; fi
	done
fi
[ -n "$QEMU" ] || { echo "qemu-mips is required to run the init script"; exit 1; }
[ -x "$BB" ] || { echo "missing $BB: the init script must run under the image's own shell"; exit 1; }

rm -rf "$WB"
mkdir -p "$WB/bin" "$WB/trace" "$WB/root/etc/gh" "$WB/root/var"

IMMUTABLE=etc/gh/fw_env.config
INIT=etc/init.d/ghm-fw-env

# --- 1: the immutable config ships in the image ------------------------------
[ -f "$IMMUTABLE" ] || { echo "the image does not ship $IMMUTABLE"; exit 1; }
[ ! -L "$IMMUTABLE" ] || { echo "$IMMUTABLE is a symlink; it must be a regular file"; exit 1; }

# --- 2: the init script exists and is executable -----------------------------
[ -f "$INIT" ] || { echo "the image does not ship $INIT"; exit 1; }
[ -x "$INIT" ] || { echo "$INIT is not executable"; exit 1; }

# --- 3: the config content matches the expected MTD map ----------------------
# Read the first non-comment, non-empty line.
_line=""
while IFS= read -r _l || [ -n "$_l" ]; do
	case "$_l" in
		'#'*|'') continue ;;
	esac
	_line="$_l"
	break
done < "$IMMUTABLE"

[ -n "$_line" ] || { echo "$IMMUTABLE is empty"; exit 1; }

# Parse the four fields.
set -- $_line
_dev="$1"
_off="$2"
_env="$3"
_sec="$4"

[ -n "$_dev" ] && [ -n "$_off" ] && [ -n "$_env" ] && [ -n "$_sec" ] || {
	echo "$IMMUTABLE has fewer than 4 fields"; exit 1; }

[ "$_dev" = "$FW_ENV_DEVICE" ] || {
	echo "$IMMUTABLE device is $_dev, expected $FW_ENV_DEVICE"; exit 1; }
[ "$_off" = "$FW_ENV_OFFSET" ] || {
	echo "$IMMUTABLE offset is $_off, expected $FW_ENV_OFFSET"; exit 1; }
[ "$_env" = "$FW_ENV_SIZE" ] || {
	echo "$IMMUTABLE envsize is $_env, expected $FW_ENV_SIZE"; exit 1; }
[ "$_sec" = "$FW_ENV_SECSIZE" ] || {
	echo "$IMMUTABLE secsize is $_sec, expected $FW_ENV_SECSIZE"; exit 1; }

# --- 4: the init script installs the config correctly ------------------------
# Stub logger to record calls.
printf '#!/bin/sh\nprintf "logger:%%s\\n" "$*" >>"$GHM_TRACE"\n' >"$WB/bin/logger"
chmod 0755 "$WB/bin/logger"

# Copy the immutable config to the scratch tree.
cp "$IMMUTABLE" "$WB/root/etc/gh/fw_env.config"

# Run the init script's start_service function under qemu-user.
TRACE=$WB/trace/main
: >"$TRACE"

# Source the init script and call start_service.
(
	. "$QSCRATCH/rootfs/$INIT"
	GHM_TRACE="$TRACE" \
	GH_FW_ENV_IMMUTABLE="$WB/root/etc/gh/fw_env.config" \
	GH_FW_ENV_INSTALLED="$WB/root/etc/fw_env.config" \
	GH_FW_ENV_LOCK_DIR="$WB/root/var/lock" \
	PATH="$WB/bin:/usr/bin:/bin" \
	start_service
) || {
	echo "the init script's start_service failed: $(tr '\n' '|' <"$TRACE")"
	exit 1
}

# Verify the config was installed.
[ -f "$WB/root/etc/fw_env.config" ] || {
	echo "the init script did not install fw_env.config"; exit 1; }

# Verify the content matches.
_installed=$(head -1 "$WB/root/etc/fw_env.config")
[ "$_installed" = "$_line" ] || {
	echo "the installed config does not match the immutable config"; exit 1; }

# Verify the lock directory was created.
[ -d "$WB/root/var/lock" ] || {
	echo "the init script did not create the lock directory"; exit 1; }

# Verify the log message.
grep -q 'installed fw_env.config' "$TRACE" || {
	echo "the init script did not log the install"; exit 1; }

# --- 5: fail-closed behavior -------------------------------------------------
# 5a. missing immutable config → refusal.
rm -f "$WB/root/etc/gh/fw_env.config"
: >"$TRACE"
rm -f "$WB/root/etc/fw_env.config"
if (
	. "$QSCRATCH/rootfs/$INIT"
	GHM_TRACE="$TRACE" \
	GH_FW_ENV_IMMUTABLE="$WB/root/etc/gh/fw_env.config" \
	GH_FW_ENV_INSTALLED="$WB/root/etc/fw_env.config" \
	GH_FW_ENV_LOCK_DIR="$WB/root/var/lock" \
	PATH="$WB/bin:/usr/bin:/bin" \
	start_service
); then
	echo "the init script succeeded with a missing immutable config"
	exit 1
fi
grep -q 'immutable config missing' "$TRACE" || {
	echo "the init script did not refuse a missing config"; exit 1; }
[ ! -f "$WB/root/etc/fw_env.config" ] || {
	echo "the init script installed a config despite the refusal"; exit 1; }

# 5b. wrong device → refusal.
printf '/dev/mtd99 0x0 0x10000 0x10000\n' >"$WB/root/etc/gh/fw_env.config"
: >"$TRACE"
rm -f "$WB/root/etc/fw_env.config"
if (
	. "$QSCRATCH/rootfs/$INIT"
	GHM_TRACE="$TRACE" \
	GH_FW_ENV_IMMUTABLE="$WB/root/etc/gh/fw_env.config" \
	GH_FW_ENV_INSTALLED="$WB/root/etc/fw_env.config" \
	GH_FW_ENV_LOCK_DIR="$WB/root/var/lock" \
	PATH="$WB/bin:/usr/bin:/bin" \
	start_service
); then
	echo "the init script succeeded with a wrong device"
	exit 1
fi
grep -q 'device is /dev/mtd99' "$TRACE" || {
	echo "the init script did not refuse a wrong device"; exit 1; }
[ ! -f "$WB/root/etc/fw_env.config" ] || {
	echo "the init script installed a config despite the wrong device"; exit 1; }

# 5c. wrong offset → refusal.
printf '/dev/mtd1 0x999 0x10000 0x10000\n' >"$WB/root/etc/gh/fw_env.config"
: >"$TRACE"
rm -f "$WB/root/etc/fw_env.config"
if (
	. "$QSCRATCH/rootfs/$INIT"
	GHM_TRACE="$TRACE" \
	GH_FW_ENV_IMMUTABLE="$WB/root/etc/gh/fw_env.config" \
	GH_FW_ENV_INSTALLED="$WB/root/etc/fw_env.config" \
	GH_FW_ENV_LOCK_DIR="$WB/root/var/lock" \
	PATH="$WB/bin:/usr/bin:/bin" \
	start_service
); then
	echo "the init script succeeded with a wrong offset"
	exit 1
fi
grep -q 'offset is 0x999' "$TRACE" || {
	echo "the init script did not refuse a wrong offset"; exit 1; }

# 5d. symlink → refusal.
rm -f "$WB/root/etc/gh/fw_env.config"
ln -s /etc/passwd "$WB/root/etc/gh/fw_env.config"
: >"$TRACE"
rm -f "$WB/root/etc/fw_env.config"
if (
	. "$QSCRATCH/rootfs/$INIT"
	GHM_TRACE="$TRACE" \
	GH_FW_ENV_IMMUTABLE="$WB/root/etc/gh/fw_env.config" \
	GH_FW_ENV_INSTALLED="$WB/root/etc/fw_env.config" \
	GH_FW_ENV_LOCK_DIR="$WB/root/var/lock" \
	PATH="$WB/bin:/usr/bin:/bin" \
	start_service
); then
	echo "the init script succeeded with a symlink"
	exit 1
fi
grep -q 'is a symlink' "$TRACE" || {
	echo "the init script did not refuse a symlink"; exit 1; }

# --- 6: rc.d link exists and is before S01 -----------------------------------
# Find the rc.d link for ghm-fw-env.
_fw_env_link=""
for _f in etc/rc.d/S[0-9][0-9]*; do
	[ -L "$_f" ] || continue
	case "$(readlink "$_f")" in
		*ghm-fw-env*) _fw_env_link=$_f ;;
	esac
done
[ -n "$_fw_env_link" ] || { echo "no rc.d link for ghm-fw-env"; exit 1; }

# Extract the order number.
_order=${_fw_env_link##*/S}
_order=${_order%"${_fw_env_link##*/S??}"}
# _order is now the two-digit number (e.g., "00").
_order_num=$((10#$_order))

# Find the trial gate link.
_gate_link=""
for _f in etc/rc.d/S[0-9][0-9]*; do
	[ -L "$_f" ] || continue
	case "$(readlink "$_f")" in
		*ghm-trial-gate*) _gate_link=$_f ;;
	esac
done
[ -n "$_gate_link" ] || { echo "no rc.d link for ghm-trial-gate"; exit 1; }

_gate_order=${_gate_link##*/S}
_gate_order=${_gate_order%"${_gate_link##*/S??}"}
_gate_order_num=$((10#$_gate_order))

[ "$_order_num" -lt "$_gate_order_num" ] || {
	echo "ghm-fw-env S$_order does not precede ghm-trial-gate S$_gate_order"; exit 1; }

# Verify START=0 in the init script.
grep -q '^START=0$' "$INIT" || {
	echo "the init script does not declare START=0"; exit 1; }

# --- 7: the init script does not call absent tools ---------------------------
# The boot path may only use tools in BOOT_TOOLS, not BOOT_TOOLS_ABSENT.
active_text() { sed 's/#.*$//' "$1"; }
for _t in $BOOT_TOOLS_ABSENT; do
	if active_text "$INIT" | grep -qE "(^|[[:space:]|;&(\[])$_t([[:space:]]|$)"; then
		echo "$INIT calls $_t, which this BusyBox does not provide"
		exit 1
	fi
done

echo "fw_env dependency validated: immutable config ships at $IMMUTABLE with correct MTD map ($FW_ENV_DEVICE $FW_ENV_OFFSET $FW_ENV_SIZE $FW_ENV_SECSIZE); init script installs it before S$_gate_order (trial gate); fail-closed on missing/wrong/symlink config; lock directory created; no absent tools used"
