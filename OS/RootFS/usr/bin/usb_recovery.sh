#!/bin/ash
# usb_recovery.sh — M1 hardened USB recovery mount and validation
#
# Replaces the fragile usb_mount.sh with bounded, validated USB recovery.
# Called by the goheishamon-buttons watcher on the WPS+Reset 10 s gesture.
#
# Design constraints (from docs/device-management.md):
#   - Mount read-only with noexec,nodev,nosuid
#   - Mount at a point this script owns and created, and never disturb a mount it did not
#     make: /mnt/usb belongs to the vendor scripts, and a stick someone else mounted there
#     is not this run's to read, remount writable, or take away
#   - Validate expected file names, types, bounded sizes
#   - No script execution from USB
#   - Serialize mount ownership (lock)
#   - Check every mount/unmount error
#   - Explicit unmount on all paths, and only of the mount this invocation owns
#   - Keep GPIO 11 power sequencing, and power the port *before* looking for the stick:
#     the supply is off until this script turns it on, so an unpowered port and an absent
#     stick are indistinguishable to a probe that runs first.
#   - Idempotent and quiet when no USB present (one bounded probe after powering the
#     port, then a fast exit) so the existing Go polling loop stops flooding.
#
# Exit codes:
#   0 = a provisioning bundle was imported: the device changed (see apply_bundle)
#   1 = generic error
#   2 = no USB device on the powered port, after the bounded probe
#   3 = lock held by another process
#   4 = mount failure, including a mount point this run does not own
#   5 = validation failure (bad files)
#   6 = a bundle was found and not imported: it belongs to another device, the manager or the
#       privilege drop it needs is not installed, the stick is not writable, or the manager
#       refused it (see apply_bundle)
#   7 = the stick was read and nothing was applied: it held only a settings.txt, and this
#       build does not import one (see process_settings). Not a success: the caller's LED
#       and the boot log have to say so, because "recovery completed" for a file that was
#       never read into the configuration is how a recovery procedure quietly stops working.
#
# A run with an outstanding recovery handout exits nonzero: a changed device is not
# a completed recovery. The journal keeps the handout retryable (R11).
#
# Nothing in this file returns 0 for a stick that changed the device in no way.

# --- Configuration ----------------------------------------------------------

USB_DEV="/dev/sda1"
# FAT32 ownership: the manager (uid 423) must be able to write the recovery handout
# after the remount. These options make all files appear owned by ghmmanager with
# restrictive permissions (fmask=0177: files 0600, dmask=0077: dirs 0700).
# The hardening flags (noexec,nodev,nosuid) are still applied separately.
USB_FS_UID=423
USB_FS_GID=423
# A staging point of this script's own. /mnt/usb is the vendor path: usb_mount.sh,
# specify_ssid_connect.sh, wifi_setting_check.sh and others read and mount there without any
# of the checks in this file, so a run that accepted whatever was already mounted at that
# shared name could be handed a stick (or a directory) by an unrelated script, could export
# a recovery credential onto it, and could unmount it out from under that script on a path
# where this run never mounted anything at all.
USB_MOUNT="/mnt/gh-recovery"
USB_LOCK="/var/lock/usb_recovery.lock"
# /proc/mounts is the authoritative table for filesystem type and effective flags.
MOUNTS_FILE=/proc/mounts
# Set by usb_mount: 1 only when this invocation either created the mount or adopted one it
# can prove is the stick it came to read. Nothing is unmounted and nothing is remounted
# writable unless this says so. See usb_umount and prepare_export_dir.
USB_MOUNT_OWNED=0
# Set when this run made the directory itself, which is the only case in which it removes it
# again.
USB_MOUNTPOINT_CREATED=0
GPIO_USB_POWER=11

# How long to wait for a stick to enumerate after the port is powered: USB_PROBE_TRIES
# looks at the device, with USB_PROBE_DELAY seconds between the looks, so the wait is
# bounded at (TRIES-1)*DELAY seconds. That replaces the fixed `sleep 3` this file used to
# do inside usb_power_on, and it is generous on purpose: the bound has to cover real
# enumeration, and the failure it is allowed to end in is a refusal, not a hang.
USB_PROBE_TRIES=8
USB_PROBE_DELAY=1

# Expected files and their maximum sizes (bytes)
# settings.txt: network configuration (TOML or key=value)
SETTINGS_MAX_SIZE=65536
# Provisioning bundle. The manager's own cap is what actually protects the device
# (manager/src/app.zig max_bundle_file_bytes); this one exists so a 4 GB stick full of
# junk is not read into memory just to be refused.
BUNDLE_MAX_SIZE=65536
BUNDLE_NAMES="goheishamon-bundle.txt ghm-bundle.txt bundle.txt"
IDENTITY_DIR=/etc/gh/identity
MANAGER_BIN=/usr/bin/goheishamon-manager
# The account that owns /etc/gh/manager and the running service. Names, not numbers: the
# image's uid is `factory/factory.env` MGR_UID (423) and the manager refuses an import whose
# state tree this uid does not own, so a build that renamed the account fails closed instead
# of writing records as the wrong user. Used only through start-stop-daemon below.
MGR_USER=ghmmanager
MGR_GROUP=ghmmanager
# The only way this root script can hand a command to another uid without leaving a process
# of its own behind: busybox start-stop-daemon with -S execs in place, which is what makes the
# import's exit status the script's own (asserted by factory/checks/060-qemu.sh).
SSD_BIN=/sbin/start-stop-daemon
# Never created. Without -p, busybox start-stop-daemon -S -x BIN looks for any process already
# running BIN and exits 1 ("already running") without starting anything, and the manager's serve
# and helper always run this same binary, so every import was refused (issue #99). With -p it
# looks only at the pid in that file, and no file means nothing to match. The path sits in this
# run's own root-owned lock directory, so no other account can put a pid there.
IMPORT_PIDFILE="$USB_LOCK/import.pid"
WITNESS_FILE=/tmp/gh-recovery-witness
WITNESS_SEQ_FILE=/tmp/gh-recovery-witness.seq
BOOT_ID_FILE=/proc/sys/kernel/random/boot_id
UPTIME_PROC=/proc/uptime
# Where the manager's transcript is collected before it is logged line by line; see
# run_manager. It is on tmpfs, created 0600, and removed again.
ENROLL_OUT=/tmp/gh-usb-enroll.out
# R02: the privilege gate, and what replaced it.
#
# USB_ENROLL_PRIVILEGE_GATE used to be the whole defence: `usb_recovery.sh` runs as root, so a
# manager invoked from here wrote its records as root into the state tree the running service
# owns as ghmmanager. The service could not read what it had just been given, so a "successful"
# re-enrolment handed the operator a new password the device ignored — a silent failure on the
# one path a locked-out operator trusts. The gate refused the whole operation.
#
# The refusal is now the manager's own precondition rather than a build-time constant:
# `goheishamon-manager import-bundle` refuses to run as uid 0 and refuses any state or identity
# directory that its own euid does not own at 0700. This script therefore drops to the service
# account with start-stop-daemon before the process exists, and hands over only paths on tmpfs
# plus the bundle it already validated. If the drop is unavailable — no start-stop-daemon, no
# such account — the import is refused here, before the mount is remounted writable and before
# any witness is recorded, exactly as the gate used to refuse.
#
# `USB_ENROLL_PRIVILEGE_GATE` remains as the escape hatch it was described as, so a mutation of
# this file that reintroduces a root-run import can still be caught by the factory checks. It
# no longer has to be emptied for enrollment to work, and nothing empties it: when it is unset,
# the privilege assertions in apply_bundle are what stand.
USB_ENROLL_PRIVILEGE_GATE=${USB_ENROLL_PRIVILEGE_GATE:-}
# Whether this stick carried a settings.txt. The file is validated, never imported, by
# this build; the flag is what stops the run from reporting a successful recovery for a
# stick that changed nothing. See process_settings.
SETTINGS_SEEN=0

# --- Helpers ----------------------------------------------------------------

log_msg() {
    logger -t usb_recovery "$1"
}

# Is a stick actually there? Bounded, and never called before the port is powered.
#
# GPIO 11 drives the USB supply (active-low: usb_power_on writes 0), so on a device that
# has not touched the port since boot there is no /dev/sda1 to find, and a probe that runs
# first reports "no USB device" for a stick that is sitting in the socket — which is what
# this file used to do. The bound is what keeps an absent stick quiet instead of endless:
# (USB_PROBE_TRIES - 1) waits of USB_PROBE_DELAY seconds, and the cleanup trap in main()
# turns the port back off whichever way this answers.
check_usb_present() {
    _try=0
    while [ "$_try" -lt "$USB_PROBE_TRIES" ]; do
        if [ -b "$USB_DEV" ]; then
            return 0
        fi
        _try=$((_try + 1))
        [ "$_try" -lt "$USB_PROBE_TRIES" ] && sleep "$USB_PROBE_DELAY"
    done
    return 1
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

# Power on USB port via GPIO 11.
#
# No wait here: the only wait in this file is the bounded probe in check_usb_present, which
# is what turns "the stick has not enumerated yet" into a bounded retry instead of a fixed
# pause followed by a guess. The line is active-low, which is why "on" is 0.
usb_power_on() {
    echo "$GPIO_USB_POWER" > /sys/class/gpio/export 2>/dev/null
    echo out > /sys/class/gpio/gpio${GPIO_USB_POWER}/direction 2>/dev/null
    echo 0 > /sys/class/gpio/gpio${GPIO_USB_POWER}/value 2>/dev/null
}

# Power off USB port
usb_power_off() {
    echo 1 > /sys/class/gpio/gpio"${GPIO_USB_POWER}"/value 2>/dev/null
    echo "$GPIO_USB_POWER" > /sys/class/gpio/unexport 2>/dev/null
}

# What sits at $USB_MOUNT, as `source options`, or nothing when the directory is not a mount
# point.
#
# The kernel's own table is used rather than the `mount` utility's formatting: the fourth
# field of /proc/mounts is where the VFS flags (ro/rw, nodev, noexec, nosuid) actually live,
# and it is the same file the kernel updates when a mount succeeds, so nothing a shell
# wrapper prints can talk this script into believing a mount is read-only when it is not.
usb_mount_state() {
    if [ -r "$MOUNTS_FILE" ]; then
        awk -v m="$USB_MOUNT" '$2 == m { print $1 " " $4; exit }' "$MOUNTS_FILE"
        return 0
    fi
    return 1
}

usb_mount_is_vfat() {
    awk -v m="$USB_MOUNT" '$2 == m { found = ($3 == "vfat"); exit } END { exit !found }' "$MOUNTS_FILE"
}

# Is `options` (the flag list from the mount table) safe for content from removable media,
# and in the read/write state $2 asked for? Every flag has to be named: a filesystem that
# silently ignored noexec would still have been mounted, and the point of mounting read-only
# with those flags is not served by assuming they took effect.
usb_mount_flags_ok() {
    _opt=$1
    _want=$2
    for _f in "$_want" nodev noexec nosuid "uid=$USB_FS_UID" "gid=$USB_FS_GID" fmask=0177 dmask=0077; do
        case ",$_opt," in
            *",$_f,"*) ;;
            *) return 1 ;;
        esac
    done
    return 0
}

# Mount USB read-only with security flags, and take ownership of that mount.
#
# A mount already at the staging point is refused unless it can be shown to be *this*
# stick: same source, same hardening flags, read-only. That is the leftover from a run that
# was killed before its trap could unmount (SIGKILL runs no traps), and refusing outright
# would wedge USB recovery until a reboot — so it is adopted, with ownership recorded so the
# cleanup still unmounts it. Anything else — another device, a bind of a directory, a mount
# without noexec, an entry the table does not describe — is not this run's, is not used, and
# is not taken down.
usb_mount() {
    if [ ! -d "$USB_MOUNT" ]; then
        if ! mkdir -p "$USB_MOUNT" 2>/dev/null; then
            log_msg "Failed to create mount point $USB_MOUNT"
            return 1
        fi
        USB_MOUNTPOINT_CREATED=1
    fi

    _state=$(usb_mount_state) || return 1
    if [ -n "$_state" ]; then
        _src=${_state%% *}
        _opt=${_state#* }
        if [ "$_src" != "$USB_DEV" ] || ! usb_mount_is_vfat || ! usb_mount_flags_ok "$_opt" ro; then
            # Deliberately no umount on this path, and no reuse: whatever is at that
            # directory, some other actor put it there and may still be reading it.
            log_msg "REJECT: something this run did not mount is at $USB_MOUNT; not using it, not unmounting it"
            USB_MOUNT_OWNED=0
            return 1
        fi
        log_msg "Adopting the mount already at $USB_MOUNT from $USB_DEV"
        USB_MOUNT_OWNED=1
        return 0
    fi

    # Mount read-only with hardening flags and explicit FAT32 ownership.
    # The uid/gid options make files appear owned by ghmmanager (423) so the
    # privilege-dropped import can write the recovery handout after remount.
    # fmask=0177 (files appear mode 0600), dmask=0077 (dirs appear mode 0700).
    _mnt_opts="ro,noexec,nodev,nosuid,uid=$USB_FS_UID,gid=$USB_FS_GID,fmask=0177,dmask=0077"
    if ! mount -t vfat -o "$_mnt_opts" "$USB_DEV" "$USB_MOUNT" 2>/dev/null; then
        log_msg "Mount failed for $USB_DEV"
        return 1
    fi
    USB_MOUNT_OWNED=1

    # Verify the mount the kernel actually has, not the exit status of the tool that asked
    # for it: if the flags did not stick, this is the moment to take it back down and say no.
    _state=$(usb_mount_state)
    _src=${_state%% *}
    _opt=${_state#* }
    if [ -z "$_state" ] || [ "$_src" != "$USB_DEV" ] ||
        ! usb_mount_is_vfat || ! usb_mount_flags_ok "$_opt" ro; then
        log_msg "REJECT: the mount at $USB_MOUNT is not read-only and hardened as asked"
        usb_umount
        return 1
    fi

    return 0
}

# Unmount USB with error checking (called via the cleanup trap on every way out).
#
# Two separate permissions, because the two operations destroy different things:
#
#   - Taking a mount down is only ever allowed for the mount this invocation owns. Without
#     that rule a run that found no stick, or that was refused before mounting anything, would
#     remove whatever the legacy scripts had mounted at a shared name and leave them reading
#     an empty directory.
#   - Removing a directory is allowed only when this run created it and nothing is mounted on
#     it. A mount point that already existed is part of the image, not this run's business.
usb_umount() {
    if [ "$USB_MOUNT_OWNED" = "1" ] && [ -n "$(usb_mount_state)" ]; then
        if ! umount "$USB_MOUNT" 2>/dev/null; then
            log_msg "WARNING: umount failed, trying lazy unmount"
            umount -l "$USB_MOUNT" 2>/dev/null
        fi
        USB_MOUNT_OWNED=0
    fi
    if [ "$USB_MOUNTPOINT_CREATED" = "1" ] && [ -z "$(usb_mount_state)" ]; then
        # rmdir only succeeds on an empty directory, so this can never take anything
        # belonging to someone else out of the path.
        rmdir "$USB_MOUNT" 2>/dev/null
    fi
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

    # Check for a provisioning bundle: the documented names first, then any .prov.
    BUNDLE_FILE=""
    for _name in $BUNDLE_NAMES; do
        _cand="${USB_MOUNT}/${_name}"
        if [ -e "$_cand" ] || [ -L "$_cand" ]; then
            validate_file "$_cand" "$BUNDLE_MAX_SIZE" "$_name"
            _rc=$?
            if [ "$_rc" -eq 2 ]; then
                _valid=1
            elif [ "$_rc" -eq 0 ] && [ -z "$BUNDLE_FILE" ]; then
                BUNDLE_FILE="$_cand"
            fi
        fi
    done
    for _prov_file in "${USB_MOUNT}"/*.prov; do
        if [ -f "$_prov_file" ]; then
            validate_file "$_prov_file" "$BUNDLE_MAX_SIZE" "provisioning bundle"
            _rc=$?
            if [ "$_rc" -eq 2 ]; then
                _valid=1
            elif [ "$_rc" -eq 0 ]; then
                log_msg "Valid provisioning bundle found: $(basename "$_prov_file")"
                if [ -z "$BUNDLE_FILE" ]; then
                    BUNDLE_FILE="$_prov_file"
                fi
            fi
            _found_any=1
        fi
    done
    if [ -n "$BUNDLE_FILE" ]; then
        _found_any=1
        if ! check_bundle "$BUNDLE_FILE"; then
            _valid=1
        fi
    fi

    if [ "$_valid" -ne 0 ]; then
        return 1
    fi

    if [ "$_found_any" -eq 0 ]; then
        log_msg "No recognized files found on USB"
        return 1
    fi

    return 0
}

# --------------------------------------------------------------------------
# M3: the enrollment bundle
# --------------------------------------------------------------------------
#
# The authoritative parser is manager/src/bundle.zig, which is where the schema,
# the credential strength rules and the device binding are actually enforced. What
# happens here is a pre-check, and it exists for two reasons: a stick that is
# obviously not a bundle should be reported by name and line to someone standing at
# the device, and nothing malformed should be handed to the manager at all.
#
# Schema v2 added the two fields that make re-enrolment safe (intent=re-enrol with
# confirm_wipe=yes, and a mandatory device= binding). v1 is still readable, but the
# manager will only let it enrol a device with no owner yet — never displace one.
#
# Schema v3 (W4) added two things, and this pre-check has to know about both or it would
# refuse the very bundles R08 exists for:
#
#   intent=repair-network   the data-only access repair. It may not carry a credential at all,
#                           it must change something, and it must name the device: it is the
#                           one bundle whose whole purpose is to preserve the owner, so the
#                           absence of a password is the assertion, not an omission.
#   ip= netmask= gateway= dns=   static provisioning, which is how a device that lost its
#                           network gets one it can be reached on. R09 makes the same bundle
#                           carry the live baseline it can be rolled back to, so a wrong
#                           address is a mistake an operator can undo.
#
# The authoritative rules stay in manager/src/bundle.zig; a key list here only decides what is
# worth handing over, and an unknown key is still a hard refusal in both places.
check_bundle() {
    _b="$1"
    _lines=0
    _have_ver=0
    _ver=0
    _intent=enrol
    _confirm=""
    _device=""
    _credential=0
    _network=0
    _unknown=""
    CR=$(printf '\r')
    while IFS= read -r _line || [ -n "$_line" ]; do
        case "$_line" in
            *"$CR"*)
                log_msg "REJECT: bundle has CRLF line endings (write it as plain text)"
                return 1 ;;
        esac
        case "$_line" in
            '') continue ;;
        esac
        _lines=$((_lines + 1))
        if [ "$_lines" -gt 64 ]; then
            log_msg "REJECT: bundle has more than 64 lines"
            return 1
        fi
        if [ "$_have_ver" -eq 0 ]; then
            case "$_line" in
                'ghm-bundle v=1') _have_ver=1; _ver=1; continue ;;
                'ghm-bundle v=2') _have_ver=1; _ver=2; continue ;;
                'ghm-bundle v=3') _have_ver=1; _ver=3; continue ;;
                *)
                    log_msg "REJECT: bundle does not start with 'ghm-bundle v=1', v=2 or v=3"
                    return 1 ;;
            esac
        fi
        case "$_line" in
            *=*) ;;
            *) log_msg "REJECT: bundle line $_lines is not key=value"; return 1 ;;
        esac
        _key="${_line%%=*}"
        _val="${_line#*=}"
        case "$_key" in
            intent) _intent="$_val" ;;
            confirm_wipe) _confirm="$_val" ;;
            device) _device="$_val" ;;
            admin_password|ssh_key) _credential=1 ;;
            hostname|mqtt_host|mqtt_port|mqtt_topic_base) ;;
            network_ssid|network_psk|ip|netmask|gateway|dns) _network=1 ;;
            *) _unknown="$_unknown $_key" ;;
        esac
    done <"$_b"

    if [ "$_have_ver" -ne 1 ]; then
        log_msg "REJECT: bundle is empty"
        return 1
    fi
    if [ -n "$_unknown" ]; then
        log_msg "REJECT: bundle carries keys this device does not know:$_unknown"
        return 1
    fi
    case "$_intent" in
        enrol | re-enrol | repair-network) ;;
        *) log_msg "REJECT: intent must be enrol, re-enrol or repair-network"; return 1 ;;
    esac
    if [ "$_intent" = "repair-network" ]; then
        # R08: the repair is defined by what it does not touch. A bundle that both claims to be
        # a data-only repair and carries a credential is not a repair with a bonus — it is a
        # re-enrolment wearing the wrong name, and the stick's owner would get an owner change
        # they did not ask for while the log said the owner survived.
        if [ "$_credential" -eq 1 ]; then
            log_msg "REJECT: repair-network must not carry a credential (that is what re-enrol is for)"
            return 1
        fi
        if [ "$_network" -eq 0 ]; then
            log_msg "REJECT: repair-network changes nothing (no ssid, psk, ip, netmask, gateway or dns)"
            return 1
        fi
        if [ "$_ver" != "3" ]; then
            log_msg "REJECT: repair-network needs schema v3 (v1 and v2 have no such intent)"
            return 1
        fi
    elif [ "$_credential" -eq 0 ]; then
        log_msg "REJECT: bundle carries no credential (admin_password or ssh_key)"
        return 1
    fi
    if [ "$_intent" = "re-enrol" ]; then
        case "$_ver" in
            2 | 3) ;;
            *)
                log_msg "REJECT: re-enrol needs schema v2 or v3 (a v1 bundle cannot say what it destroys)"
                return 1 ;;
        esac
        if [ "$_confirm" != "yes" ]; then
            log_msg "REJECT: re-enrol without confirm_wipe=yes"
            return 1
        fi
    fi
    _want=$(head -n 1 "$IDENTITY_DIR/device-id" 2>/dev/null | tr -d ' \r\n')
    case "$_device" in
        '' | *[!0-9a-f]*)
            # A repair changes the device's access path on the strength of being plugged in, so
            # it has to say which device it was written for: the same binding rule as a
            # re-enrolment, for the same reason (a generic stick in a random slot).
            if [ "$_intent" = "re-enrol" ] || [ "$_intent" = "repair-network" ]; then
                log_msg "REJECT: $_intent must name the device this bundle is for"
                return 1
            fi ;;
        *)
            if [ -n "$_want" ] && [ "$_device" != "$_want" ]; then
                log_msg "REJECT: bundle is written for another device"
                return 2
            fi ;;
    esac
    if [ "$_ver" = "1" ] && [ -n "$_want" ]; then
        log_msg "NOTE: schema v1 bundle; the manager accepts it only on an unenrolled device"
    fi
    return 0
}

# --------------------------------------------------------------------------
# root-side file primitives (R04)
# --------------------------------------------------------------------------
#
# Same problem, same fix as in check_buttons.sh: the USB witness and the enrolment
# transcript live at fixed names in /tmp, which is a directory uid 423 may create names in.
# `>"$WITNESS_FILE"` opened whatever that name was, so a link planted by the manager turned a
# physical-presence witness into a root write to a path the manager chose, and `>"$ENROLL_OUT"`
# sent the manager's own transcript to a file the manager chose. `write_atomic` publishes by
# rename; `guarded_transcript` picks an unguessable name the manager cannot have staged.
# Body identical to the copies in gh_settings.sh, gh_recovery_ap.sh and check_buttons.sh.
write_atomic() {
    _wa_target="$1"
    _wa_mode="$2"
    _wa_tmp=$(mktemp "${_wa_target}.XXXXXX" 2>/dev/null) || return 1
    if ! cat >"$_wa_tmp"; then
        rm -f "$_wa_tmp"
        return 1
    fi
    chmod "$_wa_mode" "$_wa_tmp" 2>/dev/null || { rm -f "$_wa_tmp"; return 1; }
    if [ -n "${3:-}" ] && ! chgrp "$3" "$_wa_tmp" 2>/dev/null; then
        rm -f "$_wa_tmp"
        return 1
    fi
    if ! mv -f "$_wa_tmp" "$_wa_target"; then
        rm -f "$_wa_tmp"
        return 1
    fi
    return 0
}

# A stick in the slot is physical presence. This is the only witness a v2 build
# writes (the button watcher refuses WPS long and writes none); the format is its own parser's
# contract (manager/src/recovery.zig) and nothing outside this boot can satisfy it.
write_usb_witness() {
    _boot=$(tr -d ' \n' <"$BOOT_ID_FILE" 2>/dev/null)
    if [ -z "$_boot" ]; then
        return 1
    fi
    _seq=0
    if [ -f "$WITNESS_SEQ_FILE" ]; then
        _seq=$(head -n 1 "$WITNESS_SEQ_FILE" 2>/dev/null)
        case "$_seq" in
            ''|*[!0-9]*) _seq=0 ;;
        esac
    fi
    _seq=$((_seq + 1))
    printf '%s\n' "$_seq" | write_atomic "$WITNESS_SEQ_FILE" 600
    _up=$(cut -d' ' -f1 "$UPTIME_PROC" 2>/dev/null)
    _sec="${_up%%.*}"
    {
        printf 'ghm-witness v=1\n'
        printf 'gesture=usb-present\n'
        printf 'boot=%s\n' "$_boot"
        printf 'uptime_ms=%s000\n' "${_sec:-0}"
        printf 'sequence=%s\n' "$_seq"
    } | write_atomic "$WITNESS_FILE" 644 || return 1
    return 0
}

# The manager writes its own lines and none of them carry a secret (it reports counts
# and names), but the transcript goes to a 0600 file rather than straight into the
# system log: the log is world-readable on this image and a re-enrolment is exactly the
# operation whose output an operator will want to look at again. Piping the command
# straight into a reader would also hide its exit status behind the reader's, which for
# a destructive import is the last thing we want.
run_manager() {
    umask 077
    # R04: the transcript is created by mktemp, not by a redirect to a fixed name, so the
    # manager whose output this is cannot have staged anything at the path it lands on. It is
    # read back for the log and removed here, exactly as before: the name only ever has to
    # survive the run, so the derived template `${ENROLL_OUT}.XXXXXX` is enough and no fixed
    # path is ever opened for writing.
    _out=$(mktemp "${ENROLL_OUT}.XXXXXX" 2>/dev/null) || {
        log_msg "manager: cannot create transcript file"
        return 70
    }
    "$@" >"$_out" 2>&1
    _rc=$?
    while IFS= read -r _line; do
        log_msg "manager: $_line"
    done <"$_out"
    rm -f "$_out" 2>/dev/null
    return "$_rc"
}

# The handout has to land on the stick the operator is holding. That means the mount has
# to become writable, and the only honest order of operations is: ask for the write, and
# if it cannot be had, refuse before anything is destroyed. A re-enrolment that succeeds
# and produces no recovery credential leaves a device with a new password nobody knows
# and an access point nobody can join.
#
# Remounting a filesystem read-write is the one place where this script would be doing to
# someone else's mount exactly what the ownership rule exists to prevent, so it checks the
# rule first and re-checks the kernel's table afterwards: `rw` is only accepted if the
# device is still the one it mounted and noexec/nodev/nosuid are still there.
prepare_export_dir() {
    if [ "$USB_MOUNT_OWNED" != "1" ]; then
        log_msg "REJECT: the mount at $USB_MOUNT is not this run's, so it will not be remounted writable"
        return 1
    fi
    # Remount read-write, preserving the ownership and permission masks that
    # allow uid 423 to write the recovery handout. The kernel remembers the
    # uid/gid/fmask/dmask from the initial mount; the remount only needs rw.
    mount -o remount,rw,noexec,nodev,nosuid "$USB_MOUNT" 2>/dev/null || return 1
    _state=$(usb_mount_state) || return 1
    _src=${_state%% *}
    _opt=${_state#* }
    if [ "$_src" = "$USB_DEV" ] && usb_mount_is_vfat && usb_mount_flags_ok "$_opt" rw; then
        return 0
    fi
    return 1
}

# The applied half: the bundle is imported here, on the device, by a process that is *not* this
# one. The operator holding the stick has no password to authenticate with, so this is the whole
# authentication: a bundle on physically present media, plus the witness written just below,
# plus the manager's own refusal of anything that arrives over a socket.
#
# The order of the checks is the contract, and each one exists to make a specific failure
# impossible:
#
#   1. the manager binary and start-stop-daemon must both be there. Without the second, an
#      import would run as root and write records the service cannot read — the exact failure
#      the privilege gate used to refuse outright. Missing either: refuse, touch nothing.
#   2. a re-enrolment needs the stick to be remountable writable *before* anything is destroyed,
#      because the recovery credential has to leave on the media the operator is holding. A
#      read-only stick is a refusal, not a warning: R11 records an unwritable handout as
#      outstanding work, but an operator who leaves with nothing in their pocket has no way back
#      if the new password does not suit them.
#   3. the witness is recorded last before the import, so a boot cannot carry a "someone was
#      physically here" claim for a run that never got that far.
#   4. the import then runs as the service account (`import-bundle` refuses uid 0 and refuses a
#      state tree its own euid does not own), and its exit status is this function's.
#
# `start-stop-daemon -S` is exec, not fork: the process that becomes the manager is the one this
# shell started, so a refusal or a partial completion cannot be lost. That is asserted against
# the image's own busybox by factory/checks/060-qemu.sh, and against the script text by
# factory/checks/090-boot-wiring.sh.
apply_bundle() {
    _b="$1"
    if [ ! -x "$MANAGER_BIN" ]; then
        # Preserve the diagnostic for images that do not ship the manager.
        log_msg "REJECT: $MANAGER_BIN is not installed, so nothing was imported (the bundle was validated only)"
        return 1
    fi
    if [ ! -x "$SSD_BIN" ]; then
        # R02: there is no correct import this script can perform by itself. Refusing here is
        # the same decision the privilege gate made, for the same reason.
        log_msg "REJECT: $SSD_BIN is not installed, so the import cannot run as the manager account; nothing was imported"
        return 1
    fi
    if [ -n "$USB_ENROLL_PRIVILEGE_GATE" ]; then
        # Kept as an explicit kill switch, not as the design: an image that wants the path shut
        # (a build without the manager-side privilege checks, a qualification run) sets it and
        # refuses before any side effect, exactly as before.
        log_msg "REJECT: USB enrollment is disabled in this build; no bundle was imported and no credential was destroyed. See factory/README.md."
        return 1
    fi
    if [ "$_intent" = "re-enrol" ] && ! prepare_export_dir; then
        log_msg "REJECT: the stick is not writable, so the new recovery credential could not be handed over"
        return 1
    fi
    if ! write_usb_witness; then
        log_msg "REJECT: could not record the physical witness for this boot"
        return 1
    fi
    case "$_intent" in
        re-enrol)
            log_msg "Physical re-enrolment: the current owner's credentials are about to be destroyed"
            ;;
        repair-network)
            log_msg "Network repair: the access path only; the owner, their keys and the broker are untouched"
            ;;
    esac
    run_manager "$SSD_BIN" -S -c "$MGR_USER:$MGR_GROUP" -p "$IMPORT_PIDFILE" -x "$MANAGER_BIN" -- \
        import-bundle --bundle "$_b" --witness "$WITNESS_FILE" --export "$USB_MOUNT"
    return $?
}

# Process validated settings.txt (import configuration)
# M1: validate and log only; actual import is M3
process_settings() {
    if [ ! -f "${USB_MOUNT}/settings.txt" ]; then
        return 0
    fi
    SETTINGS_SEEN=1

    # Saying "validated only" in the log and then exiting 0 under a line that reads
    # "completed successfully" is how a recovery procedure quietly stops working: the
    # operator writes a settings.txt, holds the buttons, sees green, and the file is
    # still sitting on the stick unread. Nothing in this file copies anything to
    # /etc/config/goheishamon.toml, so this is reported as what it is. Import is a cutover
    # blocker tracked in docs/m3-config-recovery.md, not a step that happened.
    log_msg "settings.txt NOT APPLIED: this build validates the file only, and imports no configuration from USB"
    return 0
}

# --- Main -------------------------------------------------------------------

# The whole run is a function for one reason: check_bundle's rules are a contract with
# manager/src/bundle.zig, and manager/tests/test_scripts.sh reads this file with `.` to
# check that contract without mounting anything or powering the USB port on a host.
main() {
    # Power and probe in that order. The port is off until this script turns it on, so a
    # device check that runs first cannot tell an absent stick from an unpowered one — and
    # the old order reported "no USB device" (exit 2) for a stick that was in the socket,
    # which the button handler then showed as a failure with no reason.
    acquire_lock
    # Installed before anything is powered or mounted: every way out of this function,
    # including the early exits below, has to put the port and the lock back.
    # shellcheck disable=SC2064  # Expand variables now, not when trap fires
    trap "usb_umount; usb_power_off; release_lock" EXIT

    usb_power_on

    if ! check_usb_present; then
        # Quiet, bounded, and an exit code the button handler can show as a failure: the
        # device was never there, so there is nothing to mount and nothing to log-spam.
        log_msg "USB recovery found no device on the powered port, giving up after $(( (USB_PROBE_TRIES - 1) * USB_PROBE_DELAY ))s"
        exit 2
    fi

    log_msg "USB device detected, starting recovery"

    if ! usb_mount; then
        log_msg "USB recovery failed: mount error"
        exit 4
    fi

    if ! validate_usb_contents; then
        log_msg "USB recovery failed: validation error"
        exit 5
    fi

    process_settings

    # Only an imported bundle is a recovery that happened. Everything else that gets this far
    # was read, checked, and applied to nothing — and exit 0 here is what the button handler
    # turns into a green LED and the boot log turns into "completed successfully".
    _applied=0
    if [ -n "$BUNDLE_FILE" ]; then
        apply_bundle "$BUNDLE_FILE"
        _rc=$?
        if [ "$_rc" -eq 9 ]; then
            log_msg "USB recovery incomplete: recovery work is OUTSTANDING; retry with a writable stick"
            exit 6
        elif [ "$_rc" -ne 0 ]; then
            log_msg "USB recovery failed: the bundle was not imported (exit $_rc)"
            exit 6
        else
            _applied=1
            log_msg "Bundle imported from $(basename "$BUNDLE_FILE")"
        fi
    fi

    if [ "$_applied" -ne 1 ]; then
        # Nothing on this stick was capable of reaching the device: the only artifact it
        # carried was the one this build does not import.
        if [ "$SETTINGS_SEEN" -eq 1 ]; then
            log_msg "USB recovery applied NOTHING: settings.txt was validated, and this build imports no configuration from USB"
        else
            log_msg "USB recovery applied NOTHING: the stick carried no importable bundle"
        fi
        exit 7
    fi

    log_msg "USB recovery completed: a provisioning bundle was imported"
    exit 0
}

# Executed, not read: `$0` is this script's own name when the button handler runs it,
# and the test's name when it is sourced.
case "${0##*/}" in
    usb_recovery.sh)
        main
        ;;
esac
