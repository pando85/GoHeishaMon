#!/bin/ash
# check_buttons.sh — M1 immutable supervised recovery foundation
#
# Replaces the fragile button handler that killed+relaunched the Go daemon
# manually and restored a shared root password. Implements the gesture table
# from docs/device-management.md:
#
#   Gesture              | Hold   | Action
#   ---------------------+--------+-------------------------------------------
#   Reset short          | <1s    | Supervisor restart (/etc/init.d/goheishamon restart)
#   WPS long             | >=5s   | Recovery AP placeholder (M3) — log and exit
#   WPS+Reset long       | >=10s  | USB recovery mode (mount + validate)
#   All three long       | >=10s  | Validated firmware side switch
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
#   gpio2  = red channel
#   gpio13 = green channel
#   gpio15 = blue channel
#   gpio3  = CNCNT link indicator
#
# Durations are provisional constants pending board validation.

# --- Configuration constants (provisional, documented) ----------------------

# Debounce: ignore transitions shorter than this (seconds)
DEBOUNCE_TICKS=2

# Gesture duration thresholds (in polling ticks, 1 tick = POLL_INTERVAL sec)
POLL_INTERVAL=1
WPS_LONG_TICKS=5        # WPS held >= 5s
COMBO_LONG_TICKS=10     # WPS+Reset or all-three held >= 10s

# (USB recovery uses its own lock — see usb_recovery.sh)

# --- GPIO helpers -----------------------------------------------------------

read_gpio_state() {
    # Read GPIO state from debugfs. Returns "hi", "lo", or "unknown".
    _gpio_num=$1
    _press_polarity=$2  # "hi" or "lo"
    _raw=$(awk -v gpio="gpio-${_gpio_num} " '$0 ~ gpio {print $5}' /sys/kernel/debug/gpio 2>/dev/null)
    case "$_raw" in
        hi|lo) printf '%s' "$_raw" ;;
        *)     printf 'unknown' ;;
    esac
}

is_pressed() {
    # Returns 0 (true) if the button is pressed according to its polarity.
    _gpio=$1
    _polarity=$2
    _state=$(read_gpio_state "$_gpio" "$_polarity")
    [ "$_state" = "$_polarity" ]
}

# --- LED helpers ------------------------------------------------------------

# LED GPIOs: 2=red, 13=green, 15=blue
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
    # Green + Blue = yellow (supervisor restart active)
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
# This logic is extracted into a testable form in
# tests/gesture_state_machine_test.sh for host-side unit testing.

# Track how long each button has been held (in ticks)
reset_ticks=0
wps_ticks=0
check_ticks=0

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

# Read all button states and update tick counters
sample_buttons() {
    # Reset: gpio0, press=hi
    if is_pressed 0 hi; then
        reset_ticks=$((reset_ticks + 1))
    else
        reset_ticks=0
    fi

    # WPS: gpio1, press=hi
    if is_pressed 1 hi; then
        wps_ticks=$((wps_ticks + 1))
    else
        wps_ticks=0
    fi

    # Check: gpio16, press=lo
    if is_pressed 16 lo; then
        check_ticks=$((check_ticks + 1))
    else
        check_ticks=0
    fi
}

# Determine which gesture (if any) is recognized.
# Returns gesture name via stdout. Empty = no gesture yet.
# Priority: all-three > WPS+Reset > WPS-long > Reset-short
# Combinations take priority. No shorter destructive action during longer hold.
recognize_gesture() {
    # All three held >= COMBO_LONG_TICKS => firmware side switch
    if [ "$reset_ticks" -ge "$COMBO_LONG_TICKS" ] && \
       [ "$wps_ticks" -ge "$COMBO_LONG_TICKS" ] && \
       [ "$check_ticks" -ge "$COMBO_LONG_TICKS" ]; then
        printf 'side_switch'
        return
    fi

    # WPS+Reset held >= COMBO_LONG_TICKS (Check not pressed) => USB recovery
    if [ "$reset_ticks" -ge "$COMBO_LONG_TICKS" ] && \
       [ "$wps_ticks" -ge "$COMBO_LONG_TICKS" ] && \
       [ "$check_ticks" -lt "$DEBOUNCE_TICKS" ]; then
        printf 'usb_recovery'
        return
    fi

    # WPS alone held >= WPS_LONG_TICKS => recovery AP (placeholder)
    if [ "$wps_ticks" -ge "$WPS_LONG_TICKS" ] && \
       [ "$reset_ticks" -lt "$DEBOUNCE_TICKS" ] && \
       [ "$check_ticks" -lt "$DEBOUNCE_TICKS" ]; then
        printf 'recovery_ap'
        return
    fi

    # No gesture recognized yet while buttons are down
    printf ''
}

# Check if all buttons have been released
all_released() {
    [ "$reset_ticks" -lt "$DEBOUNCE_TICKS" ] && \
    [ "$wps_ticks" -lt "$DEBOUNCE_TICKS" ] && \
    [ "$check_ticks" -lt "$DEBOUNCE_TICKS" ]
}

# Check if Reset was a short press (pressed then released quickly)
reset_was_short() {
    # Reset was pressed for at least DEBOUNCE_TICKS but less than WPS_LONG_TICKS,
    # and the others were not pressed. We detect this on release.
    [ "$_prev_reset_ticks" -ge "$DEBOUNCE_TICKS" ] && \
    [ "$_prev_reset_ticks" -lt "$WPS_LONG_TICKS" ] && \
    [ "$_prev_wps_ticks" -lt "$DEBOUNCE_TICKS" ] && \
    [ "$_prev_check_ticks" -lt "$DEBOUNCE_TICKS" ]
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

action_recovery_ap_placeholder() {
    logger -t check_buttons "Gesture: WPS 5s — recovery AP (M3 placeholder, logging and exiting safely)"
    led_blue
    # M3 will implement the actual recovery AP. For M1, we log and exit safely.
    led_blink led_blue 5
    led_off
}

action_usb_recovery() {
    logger -t check_buttons "Gesture: WPS+Reset 10s — USB recovery mode"
    led_green
    if [ -f /usr/bin/usb_recovery.sh ]; then
        /usr/bin/usb_recovery.sh
        _rc=$?
        if [ "$_rc" -eq 0 ]; then
            logger -t check_buttons "USB recovery completed successfully"
            led_blink led_green 3
        else
            logger -t check_buttons "USB recovery failed (exit $_rc)"
            led_red
            sleep 2
        fi
    else
        logger -t check_buttons "ERROR: usb_recovery.sh not found"
        led_red
        sleep 2
    fi
    led_off
}

action_side_switch() {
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

update_daemon_led() {
    if pgrep -f '/usr/bin/goheishamon' >/dev/null 2>&1; then
        led_white
    else
        led_off
    fi
}

# --- Main loop --------------------------------------------------------------

init_gpios

# Previous tick values for release detection
_prev_reset_ticks=0
_prev_wps_ticks=0
_prev_check_ticks=0
_last_gesture=""

logger -t check_buttons "M1 button handler started"

while true; do
    sample_buttons

    # Detect gesture while buttons are held
    _current_gesture=$(recognize_gesture)

    # On button release: act on the recognized gesture
    if all_released; then
        if [ -n "$_last_gesture" ]; then
            case "$_last_gesture" in
                side_switch)  action_side_switch ;;
                usb_recovery) action_usb_recovery ;;
                recovery_ap)  action_recovery_ap_placeholder ;;
                *)            ;; # unknown, ignore
            esac
            _last_gesture=""
        elif reset_was_short; then
            action_supervisor_restart
        fi
    else
        # Buttons are down — track the highest-priority gesture seen
        if [ -n "$_current_gesture" ]; then
            _last_gesture="$_current_gesture"
        fi
    fi

    # Save previous tick counts for release detection
    _prev_reset_ticks=$reset_ticks
    _prev_wps_ticks=$wps_ticks
    _prev_check_ticks=$check_ticks

    # Update status indicators only when no gesture is active
    if all_released && [ -z "$_last_gesture" ]; then
        update_daemon_led
        update_cncnt_led
    fi

    sleep "$POLL_INTERVAL"
done

exit 0
