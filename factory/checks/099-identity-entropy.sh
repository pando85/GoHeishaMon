#!/bin/sh
# check 099: the packed identity path, executed.
#
# This runs the real device_identity.sh from the image under the image's own
# BusyBox ash, with a host trampoline that calls the real ghm_entropy_acquire
# helper under qemu-mips. The trampoline pattern follows check 090: host
# scripts in a test bin directory, PATH redirected to find them first.
#
# Tests:
#   1. The entropy helper produces correct hex output under qemu.
#   2. The identity script generates a valid device-id (32 hex chars).
#   3. The identity script preserves existing identity (idempotency).
#   4. The identity script backfills missing marker without regenerating id.
#   5. The identity script fails closed when helper fails.
#   6. The helper in the image is a valid MIPS ELF.
#
# This is not a Linux 3.14 entropy timing test (the host kernel is modern).
# It proves the packed identity path works end-to-end: the script calls the
# helper (via trampoline), the helper reads /dev/random, the device-id is
# written correctly.
#
# Bounded by what a build host is: qemu-user is not a board boot, and the
# host's /dev/random returns immediately (no starvation test). The helper's
# short-read and EAGAIN handling are tested by the native unit test with
# syscall injection (tools/test-ghm-entropy-acquire.sh).
set -eu
cd "$QSCRATCH/rootfs"

QEMU=${QEMU_MIPS:-}
if [ -z "$QEMU" ]; then
	for c in qemu-mips-static qemu-mips /usr/bin/qemu-mips-static /usr/bin/qemu-mips; do
		if command -v "$c" >/dev/null 2>&1; then QEMU=$c; break; fi
	done
fi
[ -n "$QEMU" ] || { echo "qemu-mips is required to run the entropy helper"; exit 1; }

WB=$QSCRATCH/099
BB=$QSCRATCH/rootfs/bin/busybox
[ -x "$BB" ] || { echo "missing $BB: the identity script must run under the image's own shell"; exit 1; }

rm -rf "$WB"
mkdir -p "$WB/identity" "$WB/bin"

# --- trampoline: host script that calls the MIPS helper via qemu ------------
# The identity script hardcodes ENTROPY_ACQUIRE="/usr/bin/ghm_entropy_acquire".
# We override it to point to this trampoline, which is a host shell script that
# calls the real MIPS helper under qemu. The trampoline receives the helper's
# arguments and passes them through.
cat >"$WB/bin/ghm_entropy_acquire_trampoline" <<EOF
#!/bin/sh
exec "$QEMU" -L "$QSCRATCH/rootfs" "$QSCRATCH/rootfs/usr/bin/ghm_entropy_acquire" "\$@"
EOF
chmod 0755 "$WB/bin/ghm_entropy_acquire_trampoline"

# --- test wrapper: runs the identity script with overridden paths -----------
# The identity script uses absolute paths. We create a test wrapper that:
# 1. Overrides IDENTITY_DIR, DEVICE_ID_FILE, GENERATED_MARKER, ENTROPY_ACQUIRE
# 2. Sources the identity script logic (with the overrides)
# This follows the pattern from the native integration test.
make_test_wrapper() {
	_id_dir=$1
	_trampoline=$2
	_out=$3
	cat >"$_out" <<EOF
#!/bin/ash
IDENTITY_DIR="$_id_dir"
DEVICE_ID_FILE="\$IDENTITY_DIR/device-id"
GENERATED_MARKER="\$IDENTITY_DIR/.generated"
DEVICE_ID_BYTES=16
ENTROPY_ACQUIRE="$_trampoline"
$(sed 's|^IDENTITY_DIR=.*||; s|^DEVICE_ID_FILE=.*||; s|^GENERATED_MARKER=.*||; s|^DEVICE_ID_BYTES=.*||; s|^ENTROPY_ACQUIRE=.*||' usr/bin/device_identity.sh)
EOF
	chmod 0755 "$_out"
}

# --- 1: the entropy helper produces correct output under qemu ---------------
# Run the helper directly under qemu and verify the output format.
_helper_out=$("$QEMU" -L "$QSCRATCH/rootfs" usr/bin/ghm_entropy_acquire --hex --bytes 16 2>/dev/null) || {
	echo "entropy helper failed under qemu"; exit 1; }
_len=${#_helper_out}
[ "$_len" -eq 32 ] || { echo "entropy helper output length $_len != 32"; exit 1; }
printf '%s' "$_helper_out" | grep -qE '^[0-9a-f]{32}$' || {
	echo "entropy helper output is not lowercase hex"; exit 1; }

# --- 2: the identity script generates a valid device-id ---------------------
ID=$WB/identity
mkdir -p "$ID"
chmod 0700 "$ID"

make_test_wrapper "$ID" "$WB/bin/ghm_entropy_acquire_trampoline" "$WB/run_identity.sh"

# Run the identity script under the image's ash
"$QEMU" -L "$QSCRATCH/rootfs" "$BB" ash "$WB/run_identity.sh" >/dev/null 2>&1 || {
	echo "identity script failed under qemu"; exit 1; }

# Verify the device-id was created
[ -f "$ID/device-id" ] || { echo "identity script did not create device-id"; exit 1; }
_device_id=$(cat "$ID/device-id")
_len=${#_device_id}
[ "$_len" -eq 32 ] || { echo "device-id length $_len != 32"; exit 1; }
printf '%s' "$_device_id" | grep -qE '^[0-9a-f]{32}$' || {
	echo "device-id is not lowercase hex"; exit 1; }

# Verify the marker was created
[ -f "$ID/.generated" ] || { echo "identity script did not create .generated marker"; exit 1; }

# --- 3: the identity script preserves existing identity (idempotency) -------
_first_id="$_device_id"
"$QEMU" -L "$QSCRATCH/rootfs" "$BB" ash "$WB/run_identity.sh" >/dev/null 2>&1 || {
	echo "identity script failed on second run"; exit 1; }
_second_id=$(cat "$ID/device-id")
[ "$_first_id" = "$_second_id" ] || {
	echo "identity script regenerated the device-id on second run"; exit 1; }

# --- 4: the identity script backfills missing marker without regenerating ---
# Remove the marker but keep the device-id. The script should backfill the
# marker without regenerating the id.
rm -f "$ID/.generated"
"$QEMU" -L "$QSCRATCH/rootfs" "$BB" ash "$WB/run_identity.sh" >/dev/null 2>&1 || {
	echo "identity script failed when backfilling marker"; exit 1; }
_third_id=$(cat "$ID/device-id")
[ "$_first_id" = "$_third_id" ] || {
	echo "identity script regenerated the device-id when backfilling marker"; exit 1; }
[ -f "$ID/.generated" ] || {
	echo "identity script did not backfill the missing marker"; exit 1; }

# --- 5: the identity script fails closed when helper fails ------------------
# Create a failing trampoline
cat >"$WB/bin/ghm_entropy_acquire_failing" <<'EOF'
#!/bin/sh
exit 1
EOF
chmod 0755 "$WB/bin/ghm_entropy_acquire_failing"

# Remove the device-id and marker
rm -f "$ID/device-id" "$ID/.generated"

make_test_wrapper "$ID" "$WB/bin/ghm_entropy_acquire_failing" "$WB/run_identity_failing.sh"

# Run it and expect failure
if "$QEMU" -L "$QSCRATCH/rootfs" "$BB" ash "$WB/run_identity_failing.sh" >/dev/null 2>&1; then
	echo "identity script succeeded with failing helper"; exit 1
fi

# Verify no device-id was created
[ ! -f "$ID/device-id" ] || { echo "identity script created device-id despite failing helper"; exit 1; }

# --- 6: the helper in the image is a valid MIPS ELF -------------------------
readelf -h usr/bin/ghm_entropy_acquire 2>/dev/null | grep -q 'MIPS' || {
	echo "entropy helper is not a MIPS ELF"; exit 1; }

echo "packed identity path: entropy helper produces correct hex output under qemu; identity script generates a valid 32-char hex device-id; identity is preserved on re-run (idempotent); missing marker is backfilled without regenerating id; identity script fails closed when helper fails; helper is a valid MIPS ELF"
