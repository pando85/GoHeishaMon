#!/bin/ash
# gh_trial_commit.sh — atomically commit the firmware trial.
#
# This is the owner's SSH commit path for rc4. The operator, having verified
# that v2 is working correctly (Wi-Fi, MQTT, collector, manager), runs this
# as root over SSH to disarm the trial gate permanently.
#
# Usage: gh_trial_commit.sh
#
# The commit writes "committed" to /etc/gh/trial-state atomically:
#   1. Acquire flash lock using mkdir (atomic mutex).
#   2. Write to a temp file in the same directory.
#   3. sync (flush to flash).
#   4. mv (atomic rename on the same filesystem).
#   5. sync (ensure the rename is durable).
#   6. Release flash lock.
#
# After commit, the trial gate (S01ghm-trial-gate) reads "committed" on the
# next boot and exits 0 immediately — no polling, no revert timer.
#
# This script is root-only. It does not depend on the manager or any service.

TRIAL_STATE_FILE="${GH_TRIAL_STATE_DIR:-/etc/gh}/trial-state"
FLASH_LOCK="${GH_FLASH_LOCK:-/tmp/gh-trial-gate-flash.lock}"

log() {
	logger -t gh_trial_commit "$1" 2>/dev/null
}

# --- root guard --------------------------------------------------------------
if [ "$(id -u)" != "0" ]; then
	log "refuse: not root"
	echo "gh_trial_commit.sh must run as root" >&2
	exit 1
fi

# --- acquire flash lock (atomic mutex) ---------------------------------------
# Use mkdir for atomic lock acquisition. If it fails, the gate is actively
# writing to flash, so we cannot commit safely.
if ! mkdir "$FLASH_LOCK" 2>/dev/null; then
	_pid=$(cat "$FLASH_LOCK/pid" 2>/dev/null || echo "unknown")
	log "refuse: flash lock present (gate PID $_pid is writing); cannot commit"
	echo "refuse: gate is actively writing to flash (PID $_pid)" >&2
	exit 1
fi
# Store our PID for debugging.
printf '%s\n' "commit-$$" > "$FLASH_LOCK/pid" 2>/dev/null

# --- atomic write ------------------------------------------------------------
# 0600 from the first byte: the state file names nothing secret, but the directory
# is root-owned and a world-readable marker invites another uid to write it.
umask 077
_dir=$(dirname "$TRIAL_STATE_FILE")
_tmp="${TRIAL_STATE_FILE}.tmp.$$"

# Write to temp file in the same directory (same filesystem for atomic mv).
printf 'committed' > "$_tmp" || {
	log "failed to write temp file $_tmp"
	rm -f "$_tmp"
	rm -rf "$FLASH_LOCK" 2>/dev/null
	exit 1
}

# Set the mode while it is still the temp name: after the rename there is a
# window in which the committed file exists with whatever the umask allowed.
chmod 600 "$_tmp" || {
	log "failed to set mode on $_tmp"
	rm -f "$_tmp"
	rm -rf "$FLASH_LOCK" 2>/dev/null
	exit 1
}

# Flush to storage.
sync

# Atomic rename.
if ! mv -f "$_tmp" "$TRIAL_STATE_FILE"; then
	log "failed to rename $_tmp to $TRIAL_STATE_FILE"
	rm -f "$_tmp"
	rm -rf "$FLASH_LOCK" 2>/dev/null
	exit 1
fi

# Ensure the rename is durable.
sync

# Release flash lock.
rm -rf "$FLASH_LOCK" 2>/dev/null

log "trial committed: $TRIAL_STATE_FILE now contains 'committed'"
echo "trial committed"
exit 0
