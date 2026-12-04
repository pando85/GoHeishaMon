#!/bin/ash
# device_identity.sh — M1 persistent device identity generation
#
# Generates a persistent unique device ID and prepares for HTTPS identity.
# Runs once at first boot (or when identity is missing).
#
# Design constraints (from docs/device-management.md):
#   - Generate ONLY when entropy is ready
#   - Acquire exactly DEVICE_ID_BYTES from /dev/random via ghm_entropy_acquire
#     (bounded nonblocking, handles short reads / EINTR / EAGAIN)
#   - Fail closed and retry next boot if entropy insufficient
#   - Stored with 0600 perms in persistent path
#   - NEVER regenerated on reboot or app update
#   - No RTC on this board — do not rely on time
#
# Identity files (in persistent overlay /etc/gh/identity/):
#   device-id    — unique device identifier (hex string from /dev/random)
#   .generated   — marker file indicating identity was generated
#
# Entropy acquisition:
#   The helper ghm_entropy_acquire opens /dev/random O_NONBLOCK and reads
#   exactly the requested number of kernel-credited bytes with a bounded
#   retry loop (short reads, EINTR, EAGAIN). No /dev/urandom fallback.
#   On Linux 3.14, /dev/random returns only credited bits, so a short read
#   is the normal path when the pool is partially filled; the helper
#   accumulates across reads until it has exactly what was asked for or
#   its timeout expires.
#
#   The helper's bounded wait is the actual acquisition guarantee. There is
#   no separate entropy_avail precheck: the kernel's estimate was often low
#   on the board and incorrectly gated collection from a blocking pool. The
#   helper's own timeout is the only gate.
#
# Identity preservation:
#   A valid existing device-id (32 hex chars) is never regenerated. If the
#   device-id exists but the .generated marker is missing (interrupted publish),
#   the marker is backfilled without regenerating the id. This prevents id
#   overwrite across interrupted publishes.

# --- Configuration ----------------------------------------------------------

# Persistent identity directory (survives reboot, in JFFS2 overlay)
IDENTITY_DIR="/etc/gh/identity"
DEVICE_ID_FILE="${IDENTITY_DIR}/device-id"
GENERATED_MARKER="${IDENTITY_DIR}/.generated"

# Device ID length: 32 hex chars = 128 bits of randomness
DEVICE_ID_BYTES=16
# Allow a short read to be followed by a refill on the legacy kernel. This
# is per invocation; the launcher separately bounds the number of retries.
# 60 s: the board's measured cold-boot refill is only a few bits/s, so the
# 128-bit ID can legitimately take ~40-60 s to accumulate (Attempt 4 failed
# every 30 s attempt just short of 16 bytes).
DEVICE_ID_WAIT_MS=60000

# Entropy acquisition helper. Staged at /usr/bin by factory/build.sh.
ENTROPY_ACQUIRE="/usr/bin/ghm_entropy_acquire"

# --- Helpers ----------------------------------------------------------------

log_msg() {
    logger -t device_identity "$1"
}

# Check if device-id exists and is valid (32 hex chars)
device_id_valid() {
    [ -f "$DEVICE_ID_FILE" ] || return 1
    _id=$(cat "$DEVICE_ID_FILE" 2>/dev/null) || return 1
    [ ${#_id} -eq 32 ] || return 1
    printf '%s' "$_id" | grep -qE '^[0-9a-f]{32}$' || return 1
    return 0
}

# Generate device ID via the bounded nonblocking entropy acquisition helper.
# The helper reads exactly DEVICE_ID_BYTES from /dev/random, handling short
# reads, EINTR and EAGAIN across a bounded wait. Output is lowercase hex.
# No /dev/urandom fallback: if the helper fails, the identity is not generated.
generate_device_id() {
    # Forward the helper's non-secret progress (bytes acquired / elapsed) to
    # the log so cold-boot entropy rate is measurable; never log the ID itself.
    _errf="${IDENTITY_DIR}/.acquire-err.$$"
    _hex=$("$ENTROPY_ACQUIRE" --hex --bytes "$DEVICE_ID_BYTES" \
        --timeout-ms "$DEVICE_ID_WAIT_MS" 2>"$_errf")
    _rc=$?
    if [ -s "$_errf" ]; then
        log_msg "entropy helper: $(cat "$_errf")"
    fi
    rm -f "$_errf"
    [ "$_rc" -eq 0 ] || return 1

    if [ "${#_hex}" -ne "$((DEVICE_ID_BYTES * 2))" ] ||
        ! printf '%s' "$_hex" | grep -qE '^[0-9a-f]{32}$'; then
        log_msg "ERROR: device ID generation produced invalid data"
        return 1
    fi

    printf '%s' "$_hex"
}

# --- Main -------------------------------------------------------------------

# Create identity directory with restricted permissions if needed
if [ ! -d "$IDENTITY_DIR" ]; then
    if ! mkdir -p "$IDENTITY_DIR"; then
        log_msg "ERROR: failed to create $IDENTITY_DIR"
        exit 1
    fi
    chmod 0700 "$IDENTITY_DIR"
fi

# Check if we have a valid device-id
if device_id_valid; then
    # Valid device-id exists. Check if marker is present.
    if [ ! -f "$GENERATED_MARKER" ]; then
        # Marker missing (interrupted publish). Backfill it without regenerating.
        log_msg "Device identity exists but marker missing; backfilling marker"
        printf 'generated\n' > "$GENERATED_MARKER"
        chmod 0600 "$GENERATED_MARKER"
    else
        # Both present, identity is complete.
        log_msg "Device identity already exists, not regenerating"
    fi
    exit 0
fi

# No valid device-id. Generate one.
log_msg "Generating device identity"
if ! _device_id=$(generate_device_id) || [ -z "$_device_id" ]; then
    log_msg "ERROR: device ID generation failed"
    exit 1
fi

# Write device ID with restricted permissions.
# Write to a temp file first, then rename: avoids a partial device-id if the
# write is interrupted. The rename is atomic on the same filesystem.
_tmp_file="${DEVICE_ID_FILE}.tmp.$$"
if ! printf '%s\n' "$_device_id" > "$_tmp_file"; then
    log_msg "ERROR: failed to write device ID"
    rm -f "$_tmp_file"
    exit 1
fi
chmod 0600 "$_tmp_file"
if ! mv "$_tmp_file" "$DEVICE_ID_FILE"; then
    log_msg "ERROR: failed to install device ID"
    rm -f "$_tmp_file"
    exit 1
fi

# Write generation marker
printf 'generated\n' > "$GENERATED_MARKER"
chmod 0600 "$GENERATED_MARKER"

# Set directory permissions
chmod 0700 "$IDENTITY_DIR"

log_msg "Device identity generated successfully"

# --- HTTPS key generation (deferred to M2) ---------------------------------
#
# M2 interface specification:
#   - Check for existing key: ${IDENTITY_DIR}/https-key.pem
#   - If missing, generate using available crypto tool (openssl or dropbearkey)
#   - Key type: evaluate Ed25519 or RSA-2048 for HTTPS server identity
#   - Store with 0600 permissions
#   - Generate corresponding self-signed certificate with device-id as CN
#   - Never regenerate on reboot
#
# dropbearkey generates SSH host keys (RSA/ECDSA/Ed25519), not X.509/TLS keys.
# For HTTPS identity, we need X.509 certificate generation, which requires
# openssl or a similar tool. Evaluate availability and suitability in M2.

exit 0
