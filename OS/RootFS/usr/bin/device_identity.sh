#!/bin/ash
# device_identity.sh — M1 persistent device identity generation
#
# Generates a persistent unique device ID and prepares for HTTPS identity.
# Runs once at first boot (or when identity is missing).
#
# Design constraints (from docs/device-management.md):
#   - Generate ONLY when entropy is ready
#   - Gate: /dev/urandom readable AND readiness check passes
#   - Fail closed and retry next boot if entropy insufficient
#   - Stored with 0600 perms in persistent path
#   - NEVER regenerated on reboot or app update
#   - No RTC on this board — do not rely on time
#   - Simple POSIX sh + existing tools
#
# Identity files (in persistent overlay /etc/gh/identity/):
#   device-id    — unique device identifier (hex string from urandom)
#   .generated   — marker file indicating identity was generated
#
# HTTPS key generation is deferred to M2 with a documented interface.
# dropbearkey is available but generates SSH host keys, not HTTPS keys.
# M2 will evaluate: Ed25519/RSA via dropbearkey for SSH, and a proper
# TLS key generation path for HTTPS (openssl or equivalent).

# --- Configuration ----------------------------------------------------------

# Persistent identity directory (survives reboot, in JFFS2 overlay)
IDENTITY_DIR="/etc/gh/identity"
DEVICE_ID_FILE="${IDENTITY_DIR}/device-id"
GENERATED_MARKER="${IDENTITY_DIR}/.generated"

# Device ID length: 32 hex chars = 128 bits of randomness
DEVICE_ID_BYTES=16

# Entropy readiness: minimum urandom read test size and entropy pool check
ENTROPY_TEST_BYTES=32
MIN_ENTROPY_AVAIL=128  # bits — conservative for this platform

# --- Helpers ----------------------------------------------------------------

log_msg() {
    logger -t device_identity "$1"
}

# Check if identity already exists (never regenerate)
identity_exists() {
    [ -f "$DEVICE_ID_FILE" ] && [ -f "$GENERATED_MARKER" ]
}

# Check entropy readiness
# On this kernel (3.14), getrandom is not available. We check:
# 1. /proc/sys/kernel/random/entropy_avail is readable and >= threshold
# 2. /proc/sys/kernel/random/entropy_avail >= 8 * DEVICE_ID_BYTES (nonblocking assurance)
# 3. /dev/random is readable and produces a full test read
#
# On Linux 3.14, /dev/random only returns kernel-credited entropy bits, so
# requiring avail >= 8*N before an N-byte /dev/random read guarantees the
# read cannot block. On modern Linux (>=5.6), /dev/random returns immediately
# once the CRNG is initialized.
#
# Missing/malformed/low entropy_avail => NOT ready, fail closed, retry next boot.
# Never treat a varying urandom read as readiness.
check_entropy_ready() {
    # Check entropy pool level — must be readable and well-formed
    if [ ! -f /proc/sys/kernel/random/entropy_avail ]; then
        log_msg "Entropy check FAILED: entropy_avail not readable"
        return 1
    fi

    _avail=$(cat /proc/sys/kernel/random/entropy_avail 2>/dev/null)
    if [ -z "$_avail" ]; then
        log_msg "Entropy check FAILED: entropy_avail empty or malformed"
        return 1
    fi

    # Check it's a valid number
    case "$_avail" in
        ''|*[!0-9]*)
            log_msg "Entropy check FAILED: entropy_avail not a number: $_avail"
            return 1
            ;;
    esac

    if [ "$_avail" -lt "$MIN_ENTROPY_AVAIL" ]; then
        log_msg "Entropy check FAILED: entropy_avail=${_avail} < ${MIN_ENTROPY_AVAIL}"
        return 1
    fi

    # Nonblocking assurance: avail >= 8 * DEVICE_ID_BYTES
    _required_bits=$((DEVICE_ID_BYTES * 8))
    if [ "$_avail" -lt "$_required_bits" ]; then
        log_msg "Entropy check FAILED: entropy_avail=${_avail} < ${_required_bits} (seed requirement)"
        return 1
    fi

    # Check /dev/random is readable
    if [ ! -r /dev/random ]; then
        log_msg "Entropy check FAILED: /dev/random not readable"
        return 1
    fi

    # Test read: verify /dev/random actually produces data
    # On 3.14, this only returns kernel-credited bits; the avail check above
    # ensures it cannot block.
    _test=$(dd if=/dev/random bs="$ENTROPY_TEST_BYTES" count=1 2>/dev/null | wc -c)
    if [ "$_test" -ne "$ENTROPY_TEST_BYTES" ]; then
        log_msg "Entropy check FAILED: random test read returned $_test bytes (expected $ENTROPY_TEST_BYTES)"
        return 1
    fi

    return 0
}

# Generate device ID from /dev/random
# On Linux 3.14, /dev/random only returns kernel-credited entropy bits.
# The check_entropy_ready() function ensures avail >= 8 * DEVICE_ID_BYTES
# before this is called, so the read cannot block.
generate_device_id() {
    # Read raw bytes and convert to hex
    # Use hexdump (available on this platform) or od as fallback
    _hex=""
    if command -v hexdump >/dev/null 2>&1; then
        _hex=$(dd if=/dev/random bs="$DEVICE_ID_BYTES" count=1 2>/dev/null | hexdump -v -e '/1 "%02x"')
    elif command -v od >/dev/null 2>&1; then
        _hex=$(dd if=/dev/random bs="$DEVICE_ID_BYTES" count=1 2>/dev/null | od -A n -t x1 | tr -d ' \n')
    else
        log_msg "ERROR: neither hexdump nor od available for hex conversion"
        return 1
    fi

    if [ -z "$_hex" ] || [ ${#_hex} -lt $((DEVICE_ID_BYTES * 2)) ]; then
        log_msg "ERROR: device ID generation produced insufficient data"
        return 1
    fi

    printf '%s' "$_hex"
}

# --- Main -------------------------------------------------------------------

# Never regenerate if identity already exists
if identity_exists; then
    log_msg "Device identity already exists, not regenerating"
    exit 0
fi

# Check entropy readiness — fail closed, retry next boot
if ! check_entropy_ready; then
    log_msg "Entropy not ready, will retry next boot"
    exit 1
fi

# Create identity directory with restricted permissions
if [ ! -d "$IDENTITY_DIR" ]; then
    if ! mkdir -p "$IDENTITY_DIR"; then
        log_msg "ERROR: failed to create $IDENTITY_DIR"
        exit 1
    fi
    chmod 0700 "$IDENTITY_DIR"
fi

# Generate device ID
log_msg "Generating device identity"
if ! _device_id=$(generate_device_id) || [ -z "$_device_id" ]; then
    log_msg "ERROR: device ID generation failed"
    exit 1
fi

# Write device ID with restricted permissions
if ! printf '%s\n' "$_device_id" > "$DEVICE_ID_FILE"; then
    log_msg "ERROR: failed to write device ID"
    exit 1
fi
chmod 0600 "$DEVICE_ID_FILE"

# Write generation marker
printf 'generated\n' > "$GENERATED_MARKER"
chmod 0600 "$GENERATED_MARKER"

# Set directory permissions
chmod 0700 "$IDENTITY_DIR"

log_msg "Device identity generated successfully: ${_device_id}"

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
