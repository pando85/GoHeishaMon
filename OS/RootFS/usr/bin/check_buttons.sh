#!/bin/ash
# check_buttons.sh — M1 immutable supervised recovery foundation
#
# Replaces the fragile button handler that killed+relaunched the Go daemon
# manually and restored a shared root password. Implements the gesture table
# from docs/device-management.md:
#
#   Gesture              | Hold   | Action
#   ---------------------+--------+-------------------------------------------
#   Reset short          | 2–4 ticks | Supervisor restart (/etc/init.d/goheishamon restart)
#   WPS long             | >=5s   | Recovery AP (M3): witness + gh_recovery_ap.sh
#   WPS+Reset long       | >=10s  | USB recovery (mount + validate); the LED answers
#                        |        | "did the device change?" — green only for an import,
#                        |        | yellow for a stick read with nothing applied (exit 7)
#   All three long       | >=10s  | Firmware side switch — inert until validated (see
#                        |        | FIRMWARE_SIDE_SWITCH_VALIDATED)
#
# Combinations take priority over single presses. The entire gesture is
# recognized before acting; act once per release. No shorter destructive
# action fires during a longer hold.
#
# GPIO polarities (measured on CZ-TAW1B):
#   Reset (gpio0):  press=hi
#   WPS   (gpio1):  press=hi
#   Check (gpio16): press=lo
#
# LED mapping (measured):
#   gpio2  = blue channel
#   gpio13 = green channel
#   gpio15 = red channel
#   gpio3  = CNCNT link indicator
#
# Durations are provisional constants pending board validation.

# --- Configuration constants (provisional, documented) ----------------------

# Debounce: ignore transitions shorter than this (seconds)
DEBOUNCE_TICKS=2

# Gesture duration thresholds (in polling ticks, 1 tick = POLL_INTERVAL sec)
POLL_INTERVAL=1
WPS_LONG_TICKS=5        # WPS held >= 5s
# How long the LED keeps the "recovery network is up" colour while the button handler
# waits: the AP's own window is ten minutes (gh_recovery_ap.sh), and holding the LED
# that long would stop the daemon indicator from ever coming back.
AP_LED_HOLD_TICKS=30
COMBO_LONG_TICKS=10     # WPS+Reset or all-three held >= 10s

# Whether A/B firmware side switching has been validated on this board. It has not.
#
# `fwupdate` is the vendor's uClinux utility, and this handler is the only thing in the
# image that would call it destructively: `fwupdate sw` flips the boot side and the device
# reboots into whichever kernel and rootfs the other slot holds. Nothing here has ever
# established that both slots are programmed on a shipped device, that the alternate side
# carries a collector and manager that work, or that the rollback the operator would then
# need is reachable. On a device whose second slot is the factory image, the gesture means
# "leave the configuration you just recovered and boot something older", and a mis-timed
# three-button hold is all it takes.
#
# So the gesture is recognised and refused: the LED pattern says nothing happened, the log
# says why, and no flash is written and no reboot issued. The operator keeps a device that
# boots the system they configured. This constant becomes 1 through a board validation that
# proves both sides boot and that a failed side can be recovered from — see
# docs/m3-config-recovery.md. Flipping it here is the only change that enables the action;
# manager/tests/test_scripts.sh asserts the packaged value stays 0 and that a run with it
# 0 never reaches fwupdate or reboot.
FIRMWARE_SIDE_SWITCH_VALIDATED=0

# (USB recovery uses its own lock — see usb_recovery.sh)

# --- GPIO helpers -----------------------------------------------------------

GPIO_DEBUG_PATH=/sys/kernel/debug/gpio

read_gpio_state() {
    # Read GPIO state from debugfs. Returns "hi", "lo", or "unknown".
    _gpio_num=$1
    _press_polarity=$2  # "hi" or "lo"
    _raw=$(awk -v gpio="gpio-${_gpio_num} " '$0 ~ gpio {print $5}' "$GPIO_DEBUG_PATH" 2>/dev/null)
    case "$_raw" in
        hi|lo) printf '%s' "$_raw" ;;
        *)     printf 'unknown' ;;
    esac
}

read_buttons() {
    # One snapshot per tick, instead of three separate debugfs reads.
    awk '
        $0 ~ /gpio-0 /  { reset = $5 }
        $0 ~ /gpio-1 /  { wps = $5 }
        $0 ~ /gpio-16 / { check = $5 }
        function bit(level, pressed) {
            return level == pressed ? "1" : (level == "hi" || level == "lo" ? "0" : "?")
        }
        END { printf "%s%s%s", bit(reset,"hi"), bit(wps,"hi"), bit(check,"lo") }
    ' "$GPIO_DEBUG_PATH" 2>/dev/null
}

# --- LED helpers ------------------------------------------------------------

# LED GPIOs: 2=blue, 13=green, 15=red
# Writing "high"/"low" to direction controls the LED (active-low on this board,
# but the existing scripts use the same convention so we follow it).

led_off() {
    echo low > /sys/class/gpio/gpio2/direction 2>/dev/null
    echo low > /sys/class/gpio/gpio13/direction 2>/dev/null
    echo low > /sys/class/gpio/gpio15/direction 2>/dev/null
}

led_white() {
    # All on = white (daemon running indicator)
    echo high > /sys/class/gpio/gpio2/direction 2>/dev/null
    echo high > /sys/class/gpio/gpio13/direction 2>/dev/null
    echo high > /sys/class/gpio/gpio15/direction 2>/dev/null
}

led_yellow() {
    # Green + red = yellow (restart or USB validation-only)
    echo low > /sys/class/gpio/gpio2/direction 2>/dev/null
    echo high > /sys/class/gpio/gpio13/direction 2>/dev/null
    echo high > /sys/class/gpio/gpio15/direction 2>/dev/null
}

led_blue() {
    # Blue only = recovery AP / waiting
    echo high > /sys/class/gpio/gpio2/direction 2>/dev/null
    echo low > /sys/class/gpio/gpio13/direction 2>/dev/null
    echo low > /sys/class/gpio/gpio15/direction 2>/dev/null
}

led_green() {
    # Green only = USB recovery active
    echo low > /sys/class/gpio/gpio2/direction 2>/dev/null
    echo high > /sys/class/gpio/gpio13/direction 2>/dev/null
    echo low > /sys/class/gpio/gpio15/direction 2>/dev/null
}

led_red() {
    # Red only = side switch / failure
    echo low > /sys/class/gpio/gpio2/direction 2>/dev/null
    echo low > /sys/class/gpio/gpio13/direction 2>/dev/null
    echo high > /sys/class/gpio/gpio15/direction 2>/dev/null
}

led_blink() {
    # Blink pattern for waiting/active indication
    # $1 = color function name, $2 = count
    _color_fn=$1
    _count=$2
    _i=0
    while [ "$_i" -lt "$_count" ]; do
        led_off
        sleep 0.2
        $_color_fn
        sleep 0.2
        _i=$((_i + 1))
    done
}

# --- Gesture state machine --------------------------------------------------
#
# The state machine tracks button press durations and recognizes gestures.
# States: idle, buttons_down, acting
#
# tests/gesture_state_machine_test.sh feeds samples into these same functions.

# Track consecutive pressed ticks and latch the highest recognized gesture.
reset_ticks=0
wps_ticks=0
check_ticks=0
gesture_armed=0
gesture_seen_other=0
gesture_seen_combo=0
gesture_seen_check=0
gesture_latched=
gesture_event=

# CNCNT link GPIO
CNCNT_GPIO=10
CNCNT_POLARITY="hi"  # link present = hi

init_gpios() {
    logger -t check_buttons "Initializing GPIOs"

    # LED GPIOs
    for _gpio in 2 13 15; do
        echo "$_gpio" > /sys/class/gpio/export 2>/dev/null
        echo out > /sys/class/gpio/gpio"${_gpio}"/direction 2>/dev/null
    done

    # CNCNT link
    echo "$CNCNT_GPIO" > /sys/class/gpio/export 2>/dev/null

    # Button GPIOs
    for _gpio in 0 1 16; do
        echo "$_gpio" > /sys/class/gpio/export 2>/dev/null
    done
}

# Feed one complete sample into the gesture logic. GPIO read errors are not
# releases. Require a clean idle sample at startup and after an invalid read.
button_tick() {
    gesture_event=
    case "$1" in
        000)
            if [ "$gesture_armed" -eq 1 ]; then
                gesture_event=$gesture_latched
                if [ -z "$gesture_event" ] && [ "$gesture_seen_other" -eq 0 ] &&
                    [ "$reset_ticks" -ge "$DEBOUNCE_TICKS" ] && [ "$reset_ticks" -lt "$WPS_LONG_TICKS" ]; then
                    gesture_event=supervisor_restart
                fi
            fi
            gesture_armed=1
            ;;
        001|010|011|100|101|110|111)
            [ "$gesture_armed" -eq 1 ] || return 0
            reset_pressed=${1%??}
            wps_pressed=${1#?}; wps_pressed=${wps_pressed%?}
            check_pressed=${1#??}
            # Remember overlaps even if release is staggered. A combo must not
            # turn into a short Reset, nor WPS alone when a combo falls apart.
            if [ "$wps_pressed$check_pressed" != 00 ]; then gesture_seen_other=1; fi
            if [ "$reset_pressed$check_pressed" != 00 ]; then
                gesture_seen_combo=1
                if [ "$gesture_latched" = recovery_ap ]; then gesture_latched=; fi
            fi
            reset_ticks=$(( (reset_ticks + 1) * reset_pressed ))
            wps_ticks=$(( (wps_ticks + 1) * wps_pressed ))
            check_ticks=$(( (check_ticks + 1) * check_pressed ))
            if [ "$check_ticks" -ge "$DEBOUNCE_TICKS" ]; then
                gesture_seen_check=1
                if [ "$gesture_latched" = usb_recovery ]; then gesture_latched=; fi
            fi
            recognize_gesture
            case "$_recognized:$gesture_latched" in
                side_switch:*|usb_recovery:|recovery_ap:) gesture_latched=$_recognized ;;
            esac
            return 0
            ;;
        *) gesture_armed=0 ;;
    esac
    reset_ticks=0
    wps_ticks=0
    check_ticks=0
    gesture_seen_other=0
    gesture_seen_combo=0
    gesture_seen_check=0
    gesture_latched=
}

# Priority: all-three > WPS+Reset > WPS-long. Reset-short is decided on release.
recognize_gesture() {
    _recognized=
    if [ "$reset_ticks" -ge "$COMBO_LONG_TICKS" ] &&
       [ "$wps_ticks" -ge "$COMBO_LONG_TICKS" ] &&
       [ "$check_ticks" -ge "$COMBO_LONG_TICKS" ]; then
        _recognized=side_switch
    elif [ "$reset_ticks" -ge "$COMBO_LONG_TICKS" ] &&
         [ "$wps_ticks" -ge "$COMBO_LONG_TICKS" ] &&
         [ "$gesture_seen_check" -eq 0 ]; then
        _recognized=usb_recovery
    elif [ "$wps_ticks" -ge "$WPS_LONG_TICKS" ] && [ "$gesture_seen_combo" -eq 0 ]; then
        _recognized=recovery_ap
    fi
}

# --- Actions ----------------------------------------------------------------

action_supervisor_restart() {
    logger -t check_buttons "Gesture: Reset short — supervisor restart"
    led_yellow
    if /etc/init.d/goheishamon restart >/dev/null 2>&1; then
        logger -t check_buttons "Supervisor restart succeeded"
        led_blink led_yellow 3
    else
        logger -t check_buttons "Supervisor restart failed (exit $?)"
        led_red
        sleep 1
    fi
    led_off
}

# The witness: this boot's proof that a human held the key. It is the only thing the
# recovery paths consume as evidence of physical presence, and it is the reason the
# gesture is measured in the button handler rather than trusted from a request.
#
#   /tmp is tmpfs, so the file cannot outlive the boot it describes; the boot id
#   inside has to match /proc/sys/kernel/random/boot_id, which the manager checks
#   again, so a file copied from an older boot is no witness at all.
#   The manager parses this against a fixed key list (gesture, boot, uptime_ms,
#   sequence) and refuses anything else, so this format is a contract between two
#   files in this repository: see manager/src/recovery.zig.
WITNESS_FILE="/tmp/gh-recovery-witness"
WITNESS_SEQ_FILE="/tmp/gh-recovery-witness.seq"
BOOT_ID_FILE="/proc/sys/kernel/random/boot_id"
UPTIME_PROC="/proc/uptime"
RECOVERY_AP_SCRIPT="/usr/bin/gh_recovery_ap.sh"
USB_RECOVERY_SCRIPT="/usr/bin/usb_recovery.sh"

uptime_ms() {
    _up=$(cut -d' ' -f1 "$UPTIME_PROC" 2>/dev/null)
    case "$_up" in
        ''|*[!0-9.]*|*.*.*) printf '0'; return ;;
    esac
    _sec="${_up%%.*}"
    _frac="${_up#*.}"
    if [ "$_frac" = "$_up" ]; then
        _frac=""
    fi
    _frac="${_frac}000"
    printf '%s%s' "$_sec" "$(printf '%s' "$_frac" | cut -c1-3)"
}

# --------------------------------------------------------------------------
# root-side file primitives (R04)
# --------------------------------------------------------------------------
#
# The witness is root's own record that a human held the WPS key, and it lives at a name in
# /tmp that any uid may create first. Written with `>"$WITNESS_FILE"`, a symlink planted by
# the manager (uid 423) turned the operator's gesture into a root write to whatever path the
# manager chose, and it also let that manager decide what the recovery-AP script read back as
# proof of the gesture. `write_atomic` publishes by rename: rename() replaces the destination
# rather than opening it, so a leaf symlink cannot aim the write somewhere else.
#
# The body is identical to the copies in gh_settings.sh and gh_recovery_ap.sh, because the
# factory build stages a fixed list of files and a shared root-side library that nothing
# copies is a library that does not exist on the device.
# manager/tests/test_scripts.sh compares the bodies byte for byte so they cannot drift.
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

write_witness() {
    _gesture="$1"
    _boot=$(tr -d ' \n' <"$BOOT_ID_FILE" 2>/dev/null)
    if [ -z "$_boot" ]; then
        # No boot id means no way to tie the witness to this boot. Refuse to write a
        # file that would be weaker than the one the recovery paths expect.
        logger -t check_buttons "ERROR: no boot id; witness not written"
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
    # 0644: the manager runs unprivileged and must be able to read it. Forging it
    # would take a uid that can already write root-owned files in /tmp, and the only
    # thing it unlocks is a command that itself needs root plus a USB stick.
    {
        printf 'ghm-witness v=1\n'
        printf 'gesture=%s\n' "$_gesture"
        printf 'boot=%s\n' "$_boot"
        printf 'uptime_ms=%s\n' "$(uptime_ms)"
        printf 'sequence=%s\n' "$_seq"
    } | write_atomic "$WITNESS_FILE" 644 || return 1
    return 0
}

action_recovery_ap() {
    logger -t check_buttons "Gesture: WPS 5s — recovery access point"
    led_blue
    if ! write_witness wps-5s; then
        led_blink led_red 3
        led_off
        return 1
    fi
    if [ ! -x "$RECOVERY_AP_SCRIPT" ]; then
        logger -t check_buttons "ERROR: $RECOVERY_AP_SCRIPT missing; witness left in place"
        led_blink led_red 3
        led_off
        return 1
    fi
    "$RECOVERY_AP_SCRIPT" start
    _rc=$?
    if [ "$_rc" -eq 0 ]; then
        logger -t check_buttons "Recovery AP started (10 minute window)"
        # Blue steady while the network is up: the handler is the only thing that
        # knows the gesture happened, and the LED is the operator's confirmation.
        led_blue
        _wait=0
        while [ "$_wait" -lt "$AP_LED_HOLD_TICKS" ]; do
            sleep "$POLL_INTERVAL"
            _wait=$((_wait + 1))
            if [ ! -f /tmp/gh-recovery-ap/hostapd.pid ]; then
                break
            fi
        done
        led_off
    else
        logger -t check_buttons "Recovery AP did not start (exit $_rc); see /tmp/gh-recovery-ap.state"
        # The state file says why (hostapd-missing is the common one on an image that
        # does not ship it). Blink red so the failure is visible without a serial cable.
        led_blink led_red 5
        led_off
    fi
    return "$_rc"
}

action_usb_recovery() {
    logger -t check_buttons "Gesture: WPS+Reset 10s — USB recovery mode"
    led_green
    if [ ! -x "$USB_RECOVERY_SCRIPT" ]; then
        logger -t check_buttons "ERROR: $USB_RECOVERY_SCRIPT not found or not executable"
        led_red
        sleep 2
        led_off
        return 1
    fi
    "$USB_RECOVERY_SCRIPT"
    _rc=$?
    # The LED is the operator's only feedback while holding buttons, so it has to answer the
    # question they are actually asking — "did the device change?" — and not "did the script
    # finish?". usb_recovery.sh distinguishes these and exits 7 for a stick it read and
    # applied nothing from; showing that as the success blink would teach people that a
    # settings.txt on a stick does something on this build, which it does not.
    case "$_rc" in
        0)
            logger -t check_buttons "USB recovery imported a provisioning bundle: the device changed"
            led_blink led_green 3
            ;;
        7)
            logger -t check_buttons "USB recovery applied nothing: the stick was validated only (yellow: read, not applied)"
            led_blink led_yellow 3
            ;;
        *)
            logger -t check_buttons "USB recovery failed (exit $_rc)"
            led_red
            sleep 2
            ;;
    esac
    led_off
    return "$_rc"
}

action_side_switch() {
    # Nothing in this function may run before the gate below. Not the status read: calling
    # a vendor flash utility to find out whether this build is allowed to use it is exactly
    # the kind of "harmless" step that turns into a write when the utility's no-argument
    # behaviour differs on the device.
    if [ "$FIRMWARE_SIDE_SWITCH_VALIDATED" != "1" ]; then
        logger -t check_buttons "Gesture: All three 10s — side switch NOT PERFORMED: A/B firmware switching is not validated on this board (FIRMWARE_SIDE_SWITCH_VALIDATED=$FIRMWARE_SIDE_SWITCH_VALIDATED)"
        led_blink led_red 5
        led_off
        return 1
    fi

    logger -t check_buttons "Gesture: All three 10s — validated side switch"
    led_red

    # Validate: read fwupdate status, refuse if side unknown
    _fwstatus=$(fwupdate 2>&1)
    _rc=$?
    if [ "$_rc" -ne 0 ]; then
        logger -t check_buttons "Side switch REFUSED: fwupdate status failed (exit $_rc)"
        led_blink led_red 5
        led_off
        return 1
    fi

    # Check that we can determine the active side
    if ! printf '%s' "$_fwstatus" | grep -qi 'active\|side\|current'; then
        logger -t check_buttons "Side switch REFUSED: cannot determine active side from fwupdate output"
        led_blink led_red 5
        led_off
        return 1
    fi

    logger -t check_buttons "fwupdate status: $_fwstatus"
    logger -t check_buttons "Switching firmware side"

    fwupdate sw >/dev/null 2>&1
    _rc=$?
    if [ "$_rc" -ne 0 ]; then
        logger -t check_buttons "Side switch FAILED: fwupdate sw exit $_rc"
        led_blink led_red 5
        led_off
        return 1
    fi

    sync
    logger -t check_buttons "Side switch succeeded, rebooting"
    led_blink led_red 3
    reboot
}

# --- CNCNT link indicator ---------------------------------------------------

update_cncnt_led() {
    _link=$(read_gpio_state "$CNCNT_GPIO" "$CNCNT_POLARITY")
    if [ "$_link" = "hi" ]; then
        echo low > /sys/class/gpio/gpio3/direction 2>/dev/null
    else
        echo high > /sys/class/gpio/gpio3/direction 2>/dev/null
    fi
}

# --- Daemon status LED ------------------------------------------------------

collector_present() {
    if [ -z "${GHM_COLLECTOR_PID_FILE:-}" ]; then
        # Legacy Go service, which does not write a collector PID file.
        pgrep -f '/usr/bin/goheishamon' >/dev/null 2>&1
        return $?
    fi
    pidfile_matches_executable "$GHM_COLLECTOR_PID_FILE" /usr/bin/goheishamon
}

pidfile_matches_executable() {
    IFS= read -r _collector_pid 2>/dev/null < "$1" || return 1
    case "$_collector_pid" in
        ''|0|*[!0-9]*) return 1 ;;
    esac
    # The factory supervisor records the PID before exec. Match the executable
    # inode, not command-line text (which also matched the manager). This is
    # process presence only, never evidence of readiness or successful OTA.
    [ "/proc/$_collector_pid/exe" -ef "$2" ]
}

update_daemon_led() {
    if collector_present; then
        led_white
    else
        led_off
    fi
}

# --- Main loop --------------------------------------------------------------

# Everything below is the daemon's own loop. It is a function for one reason: the
# witness format is a security contract between this file and manager/src/recovery.zig,
# and manager/tests/test_scripts.sh reads this file with `.` to check that contract
# without starting a button daemon on a development host.
main_loop() {
    init_gpios

    logger -t check_buttons "M1 button handler started"

    while true; do
        _buttons=$(read_buttons) || _buttons=
        button_tick "$_buttons"
        case "$gesture_event" in
            side_switch) action_side_switch ;;
            usb_recovery) action_usb_recovery ;;
            recovery_ap) action_recovery_ap ;;
            supervisor_restart) action_supervisor_restart ;;
        esac

        # Update status indicators only when all buttons are confirmed released.
        if [ "$_buttons" = 000 ]; then
            update_daemon_led
            update_cncnt_led
        fi

        sleep "$POLL_INTERVAL"
    done
}

# Executed, not read: `$0` is this script's own name when the init script runs it, and
# the test's name when it is sourced.
case "${0##*/}" in
    check_buttons.sh)
        main_loop
        exit $?
        ;;
esac
