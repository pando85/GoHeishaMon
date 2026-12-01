#!/bin/ash
# usb_recovery.sh — M1 hardened USB recovery mount and validation
#
# Replaces the fragile usb_mount.sh with bounded, validated USB recovery.
# Called by check_buttons.sh on the WPS+Reset 10s gesture.
#
# Design constraints (from docs/device-management.md):
#   - Mount read-only with noexec,nodev,nosuid
#   - Validate expected file names, types, bounded sizes
#   - No script execution from USB
#   - Serialize mount ownership (lock)
#   - Check every mount/unmount error
#   - Explicit unmount on all paths
#   - Keep GPIO 11 power sequencing
#   - Idempotent and quiet when no USB present (exit fast, no log spam)
#     so the existing Go 5-minute polling loop stops flooding.
#
# Exit codes:
#   0 = success (valid USB content found and processed)
#   1 = generic error
#   2 = no USB device present (fast exit, no log spam)
#   3 = lock held by another process
#   4 = mount failure
#   5 = validation failure (bad files)

# --- Configuration ----------------------------------------------------------

USB_DEV="/dev/sda1"
USB_MOUNT="/mnt/usb"
USB_LOCK="/var/lock/usb_recovery.lock"
GPIO_USB_POWER=11

# Expected files and their maximum sizes (bytes)
# settings.txt: network configuration (TOML or key=value)
SETTINGS_MAX_SIZE=65536
# provisioning bundle: future M3 format placeholder
BUNDLE_MAX_SIZE=1048576  # 1 MiB

# --- Helpers ----------------------------------------------------------------

log_msg() {
    logger -t usb_recovery "$1"
}

# Fast exit if no USB device — no log spam for the polling loop
check_usb_present() {
    if [ ! -b "$USB_DEV" ]; then
        exit 2
    fi
}

# Acquire exclusive lock (serialized mount ownership)
acquire_lock() {
    # Use mkdir as an atomic lock (POSIX, works on busybox)
    if ! mkdir "$USB_LOCK" 2>/dev/null; then
        # Check if the lock holder is still alive
        if [ -f "${USB_LOCK}/pid" ]; then
            _holder_pid=$(cat "${USB_LOCK}/pid" 2>/dev/null)
            if [ -n "$_holder_pid" ] && kill -0 "$_holder_pid" 2>/dev/null; then
                log_msg "Lock held by PID $_holder_pid, exiting"
                exit 3
            fi
            # Stale lock — remove and retry
            log_msg "Removing stale lock from PID $_holder_pid"
            rm -rf "$USB_LOCK" 2>/dev/null
            if ! mkdir "$USB_LOCK" 2>/dev/null; then
                log_msg "Failed to acquire lock after stale removal"
                exit 3
            fi
        else
            log_msg "Failed to acquire lock"
            exit 3
        fi
    fi
    echo $$ > "${USB_LOCK}/pid"
}

# --- Cleanup (called via trap) ----------------------------------------------
# shellcheck disable=SC2329  # release_lock, usb_power_off, usb_umount are invoked via trap

release_lock() {
    rm -rf "$USB_LOCK" 2>/dev/null
}

# Power on USB port via GPIO 11
usb_power_on() {
    echo "$GPIO_USB_POWER" > /sys/class/gpio/export 2>/dev/null
    echo out > /sys/class/gpio/gpio${GPIO_USB_POWER}/direction 2>/dev/null
    echo 0 > /sys/class/gpio/gpio${GPIO_USB_POWER}/value 2>/dev/null
    # Wait for device enumeration
    sleep 3
}

# Power off USB port
usb_power_off() {
    echo 1 > /sys/class/gpio/gpio"${GPIO_USB_POWER}"/value 2>/dev/null
    echo "$GPIO_USB_POWER" > /sys/class/gpio/unexport 2>/dev/null
}

# Mount USB read-only with security flags
usb_mount() {
    if [ ! -d "$USB_MOUNT" ]; then
        if ! mkdir -p "$USB_MOUNT" 2>/dev/null; then
            log_msg "Failed to create mount point $USB_MOUNT"
            return 1
        fi
    fi

    # Check if already mounted
    if mount | grep -q "on ${USB_MOUNT} "; then
        log_msg "USB already mounted at $USB_MOUNT"
        return 0
    fi

    # Mount read-only, noexec, nodev, nosuid
    if ! mount -t vfat -o ro,noexec,nodev,nosuid "$USB_DEV" "$USB_MOUNT" 2>/dev/null; then
        # Try without explicit filesystem type
        if ! mount -o ro,noexec,nodev,nosuid "$USB_DEV" "$USB_MOUNT" 2>/dev/null; then
            log_msg "Mount failed for $USB_DEV"
            return 1
        fi
    fi

    # Verify mount succeeded
    if ! mount | grep -q "on ${USB_MOUNT} "; then
        log_msg "Mount appeared to succeed but is not in mount table"
        return 1
    fi

    return 0
}

# Unmount USB with error checking (called via cleanup trap and release_lock)
usb_umount() {
    if mount | grep -q "on ${USB_MOUNT} "; then
        if ! umount "$USB_MOUNT" 2>/dev/null; then
            log_msg "WARNING: umount failed, trying lazy unmount"
            umount -l "$USB_MOUNT" 2>/dev/null
        fi
    fi
    # Clean up mount point
    rmdir "$USB_MOUNT" 2>/dev/null
}

# Validate a file: exists, regular file, bounded size, no symlinks
validate_file() {
    _path=$1
    _max_size=$2
    _name=$3

    if [ ! -e "$_path" ]; then
        return 1  # File not present (not an error — it's optional)
    fi

    # Reject symlinks
    if [ -L "$_path" ]; then
        log_msg "REJECT: $_name is a symlink"
        return 2
    fi

    # Must be regular file
    if [ ! -f "$_path" ]; then
        log_msg "REJECT: $_name is not a regular file"
        return 2
    fi

    # Check size
    _size=$(wc -c < "$_path" 2>/dev/null)
    if [ -z "$_size" ]; then
        log_msg "REJECT: cannot determine size of $_name"
        return 2
    fi

    if [ "$_size" -gt "$_max_size" ]; then
        log_msg "REJECT: $_name exceeds max size (${_size} > ${_max_size})"
        return 2
    fi

    if [ "$_size" -eq 0 ]; then
        log_msg "REJECT: $_name is empty"
        return 2
    fi

    return 0
}

# Validate USB contents
validate_usb_contents() {
    _valid=0
    _found_any=0

    # Check for settings.txt
    if [ -f "${USB_MOUNT}/settings.txt" ]; then
        validate_file "${USB_MOUNT}/settings.txt" "$SETTINGS_MAX_SIZE" "settings.txt"
        _rc=$?
        if [ "$_rc" -eq 0 ]; then
            log_msg "Valid settings.txt found (${_size} bytes)"
            _found_any=1
        elif [ "$_rc" -eq 2 ]; then
            _valid=1
        fi
    fi

    # Check for provisioning bundle (future M3 format)
    # Accept .prov files bounded in size
    for _prov_file in "${USB_MOUNT}"/*.prov; do
        if [ -f "$_prov_file" ]; then
            validate_file "$_prov_file" "$BUNDLE_MAX_SIZE" "provisioning bundle"
            _rc=$?
            if [ "$_rc" -eq 0 ]; then
                log_msg "Valid provisioning bundle found: $(basename "$_prov_file")"
                _found_any=1
            elif [ "$_rc" -eq 2 ]; then
                _valid=1
            fi
        fi
    done

    if [ "$_valid" -ne 0 ]; then
        return 1
    fi

    if [ "$_found_any" -eq 0 ]; then
        log_msg "No recognized files found on USB"
        return 1
    fi

    return 0
}

# Process validated settings.txt (import configuration)
# M1: validate and log only; actual import is M3
process_settings() {
    if [ ! -f "${USB_MOUNT}/settings.txt" ]; then
        return 0
    fi

    log_msg "settings.txt found — M1 validates only, import deferred to M3"
    # Future M3: validate TOML schema, atomic copy to /etc/config/goheishamon.toml
    # with last-known-good preservation
    return 0
}

# --- Main -------------------------------------------------------------------

# Fast exit if no USB device (for the polling loop)
check_usb_present

acquire_lock
# shellcheck disable=SC2064  # Expand variables now, not when trap fires
trap "usb_umount; usb_power_off; release_lock" EXIT

log_msg "USB device detected, starting recovery"

usb_power_on

if ! usb_mount; then
    log_msg "USB recovery failed: mount error"
    exit 4
fi

if ! validate_usb_contents; then
    log_msg "USB recovery failed: validation error"
    exit 5
fi

process_settings

log_msg "USB recovery completed successfully"
exit 0
