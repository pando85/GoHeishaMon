#!/bin/sh
# gesture_state_machine_test.sh — Host-side unit tests for the gesture logic
#
# Tests the gesture recognition state machine extracted from check_buttons.sh.
# Runs on the development host (no GPIO needed). Uses awk to simulate the
# state machine logic with synthetic button-press sequences.
#
# Usage: sh tests/gesture_state_machine_test.sh
# Exit 0 on success, non-zero on failure.

set -e

TESTS_RUN=0
TESTS_PASSED=0
TESTS_FAILED=0

# --- Test framework ---------------------------------------------------------

assert_eq() {
    _desc=$1
    _expected=$2
    _actual=$3
    TESTS_RUN=$((TESTS_RUN + 1))
    if [ "$_expected" = "$_actual" ]; then
        TESTS_PASSED=$((TESTS_PASSED + 1))
        printf '  PASS: %s\n' "$_desc"
    else
        TESTS_FAILED=$((TESTS_FAILED + 1))
        printf '  FAIL: %s (expected="%s", actual="%s")\n' "$_desc" "$_expected" "$_actual"
    fi
}

assert_contains() {
    _desc=$1
    _needle=$2
    _haystack=$3
    TESTS_RUN=$((TESTS_RUN + 1))
    case "$_haystack" in
        *"$_needle"*)
            TESTS_PASSED=$((TESTS_PASSED + 1))
            printf '  PASS: %s\n' "$_desc"
            ;;
        *)
            TESTS_FAILED=$((TESTS_FAILED + 1))
            printf '  FAIL: %s (expected to contain "%s" in "%s")\n' "$_desc" "$_needle" "$_haystack"
            ;;
    esac
}

# --- Gesture state machine (awk) -------------------------------------------
#
# This awk program implements the same gesture recognition logic as
# check_buttons.sh, but takes a sequence of button states as input and
# outputs the recognized gesture. This is the testable extraction.
#
# Input format: one line per tick, "reset wps check" where each is 0 or 1.
# Output: the gesture name recognized on release, or "none".

GESTURE_AWK='
BEGIN {
    DEBOUNCE_TICKS = 2
    WPS_LONG_TICKS = 5
    COMBO_LONG_TICKS = 10
    RESET_SHORT_MAX_TICKS = 1

    reset_ticks = 0
    wps_ticks = 0
    check_ticks = 0
    last_gesture = ""
    prev_reset_ticks = 0
    prev_wps_ticks = 0
    prev_check_ticks = 0
}

function recognize() {
    # All three >= COMBO_LONG_TICKS => side_switch
    if (reset_ticks >= COMBO_LONG_TICKS && wps_ticks >= COMBO_LONG_TICKS && check_ticks >= COMBO_LONG_TICKS)
        return "side_switch"

    # WPS+Reset >= COMBO_LONG_TICKS, Check not pressed => usb_recovery
    if (reset_ticks >= COMBO_LONG_TICKS && wps_ticks >= COMBO_LONG_TICKS && check_ticks < DEBOUNCE_TICKS)
        return "usb_recovery"

    # WPS alone >= WPS_LONG_TICKS => recovery_ap
    if (wps_ticks >= WPS_LONG_TICKS && reset_ticks < DEBOUNCE_TICKS && check_ticks < DEBOUNCE_TICKS)
        return "recovery_ap"

    return ""
}

function all_released() {
    return (reset_ticks < DEBOUNCE_TICKS && wps_ticks < DEBOUNCE_TICKS && check_ticks < DEBOUNCE_TICKS)
}

function reset_was_short() {
    return (prev_reset_ticks >= DEBOUNCE_TICKS && prev_reset_ticks < WPS_LONG_TICKS && prev_wps_ticks < DEBOUNCE_TICKS && prev_check_ticks < DEBOUNCE_TICKS)
}

{
    r = $1; w = $2; c = $3

    if (r == 1) reset_ticks++; else reset_ticks = 0
    if (w == 1) wps_ticks++; else wps_ticks = 0
    if (c == 1) check_ticks++; else check_ticks = 0

    gesture = recognize()

    if (all_released()) {
        if (last_gesture != "") {
            print last_gesture
            last_gesture = ""
        } else if (reset_was_short()) {
            print "supervisor_restart"
        }
    } else {
        if (gesture != "") {
            last_gesture = gesture
        }
    }

    prev_reset_ticks = reset_ticks
    prev_wps_ticks = wps_ticks
    prev_check_ticks = check_ticks
}
'

# Run a button sequence through the state machine and return the output
run_sequence() {
    _input=$1
    printf '%s\n' "$_input" | awk "$GESTURE_AWK"
}

# Helper: generate N ticks of a button state
# Args: reset wps check count
gen_ticks() {
    _r=$1; _w=$2; _c=$3; _n=$4
    _i=0
    while [ "$_i" -lt "$_n" ]; do
        printf '%d %d %d\n' "$_r" "$_w" "$_c"
        _i=$((_i + 1))
    done
}

# --- Tests ------------------------------------------------------------------

printf '=== Gesture State Machine Tests ===\n\n'

# Test 1: Reset short press (debounce + release within threshold)
printf 'Test 1: Reset short press => supervisor_restart\n'
_seq=$(gen_ticks 1 0 0 2; gen_ticks 0 0 0 1)
_result=$(run_sequence "$_seq")
assert_eq "Reset short press" "supervisor_restart" "$_result"

# Test 2: Reset too short (below debounce) — no gesture
printf '\nTest 2: Reset below debounce => none\n'
_seq=$(gen_ticks 1 0 0 1; gen_ticks 0 0 0 1)
_result=$(run_sequence "$_seq")
assert_eq "Reset below debounce" "" "$_result"

# Test 3: WPS long press (5s) => recovery_ap
printf '\nTest 3: WPS 5s => recovery_ap\n'
_seq=$(gen_ticks 0 1 0 6; gen_ticks 0 0 0 1)
_result=$(run_sequence "$_seq")
assert_eq "WPS 5s long press" "recovery_ap" "$_result"

# Test 4: WPS below threshold — no gesture
printf '\nTest 4: WPS 3s (below threshold) => none\n'
_seq=$(gen_ticks 0 1 0 4; gen_ticks 0 0 0 1)
_result=$(run_sequence "$_seq")
assert_eq "WPS below threshold" "" "$_result"

# Test 5: WPS+Reset 10s => usb_recovery
printf '\nTest 5: WPS+Reset 10s => usb_recovery\n'
_seq=$(gen_ticks 1 1 0 11; gen_ticks 0 0 0 1)
_result=$(run_sequence "$_seq")
assert_eq "WPS+Reset 10s" "usb_recovery" "$_result"

# Test 6: All three 10s => side_switch
printf '\nTest 6: All three 10s => side_switch\n'
_seq=$(gen_ticks 1 1 1 11; gen_ticks 0 0 0 1)
_result=$(run_sequence "$_seq")
assert_eq "All three 10s" "side_switch" "$_result"

# Test 7: Priority — all three takes precedence over WPS+Reset
printf '\nTest 7: All three overrides WPS+Reset (priority)\n'
_seq=$(gen_ticks 1 1 1 11; gen_ticks 0 0 0 1)
_result=$(run_sequence "$_seq")
assert_eq "All-three priority over WPS+Reset" "side_switch" "$_result"

# Test 8: WPS+Reset with Check briefly pressed (below debounce) => still usb_recovery
printf '\nTest 8: WPS+Reset with Check glitch (1 tick) => usb_recovery\n'
# 9 ticks of WPS+Reset, then 1 tick with Check pressed, then 2 more ticks WPS+Reset
_seq=$(gen_ticks 1 1 0 9; gen_ticks 1 1 1 1; gen_ticks 1 1 0 2; gen_ticks 0 0 0 1)
_result=$(run_sequence "$_seq")
assert_eq "Check glitch ignored" "usb_recovery" "$_result"

# Test 9: No buttons pressed — no gesture
printf '\nTest 9: No buttons => none\n'
_seq=$(gen_ticks 0 0 0 5)
_result=$(run_sequence "$_seq")
assert_eq "No buttons" "" "$_result"

# Test 10: Reset held long (>= WPS threshold) without WPS => no gesture
# (Reset long alone is not a defined gesture; only short press counts)
printf '\nTest 10: Reset long alone (>= 5s) => none\n'
_seq=$(gen_ticks 1 0 0 8; gen_ticks 0 0 0 1)
_result=$(run_sequence "$_seq")
assert_eq "Reset long alone" "" "$_result"

# Test 11: Verify gesture fires only once per release
printf '\nTest 11: Gesture fires once per release\n'
_seq=$(gen_ticks 0 1 0 6; gen_ticks 0 0 0 3)
_result=$(run_sequence "$_seq")
_count=$(printf '%s\n' "$_result" | grep -c 'recovery_ap' || true)
assert_eq "recovery_ap fires exactly once" "1" "$_count"

# Test 12: WPS+Reset below threshold then release => no gesture
printf '\nTest 12: WPS+Reset below threshold => none\n'
_seq=$(gen_ticks 1 1 0 5; gen_ticks 0 0 0 1)
_result=$(run_sequence "$_seq")
assert_eq "WPS+Reset below threshold" "" "$_result"

# --- Summary ----------------------------------------------------------------

printf '\n=== Results: %d tests, %d passed, %d failed ===\n' \
    "$TESTS_RUN" "$TESTS_PASSED" "$TESTS_FAILED"

if [ "$TESTS_FAILED" -gt 0 ]; then
    exit 1
fi
exit 0
