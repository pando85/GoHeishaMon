#!/bin/sh
# gesture_state_machine_test.sh — Host-side unit tests for the gesture logic
#
# Feeds simulated GPIO samples to the actual handler, without touching GPIO.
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

# Source without running main_loop. Each subshell gets independent state.
ROOT=$(cd "$(dirname "$0")/.." && pwd)
# shellcheck source=/dev/null
. "$ROOT/OS/RootFS/usr/bin/check_buttons.sh"

run_sequence() (
    button_tick 000
    printf '%s\n' "$1" | while IFS=' ' read -r r w c; do
        button_tick "$r$w$c"
        if [ -n "$gesture_event" ]; then printf '%s\n' "$gesture_event"; fi
    done
)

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

# A staggered release must not replace the recognized all-three with USB.
_seq=$(gen_ticks 1 1 1 11; gen_ticks 1 1 0 2; gen_ticks 0 0 0 1)
assert_eq "all-three stays latched when Check is released first" "side_switch" "$(run_sequence "$_seq")"

_seq=$(gen_ticks 1 1 0 11; gen_ticks 0 1 0 2; gen_ticks 0 0 0 1)
assert_eq "USB stays latched when Reset is released first" "usb_recovery" "$(run_sequence "$_seq")"

_seq=$(gen_ticks 1 1 0 11; gen_ticks 1 1 1 3; gen_ticks 1 1 0 2; gen_ticks 0 0 0 1)
assert_eq "adding Check cancels USB unless all-three reaches its threshold" "" "$(run_sequence "$_seq")"

_seq=$(gen_ticks 1 1 1 11; gen_ticks 0 0 0 1; gen_ticks 1 1 0 11; gen_ticks 0 0 0 1)
assert_eq "a later independent USB hold works after an all-three hold" "$(printf 'side_switch\nusb_recovery')" "$(run_sequence "$_seq")"

_seq=$(gen_ticks 1 1 0 6; gen_ticks 0 1 0 6; gen_ticks 0 0 0 1)
assert_eq "incomplete USB does not turn into WPS alone" "" "$(run_sequence "$_seq")"

_seq=$(gen_ticks 0 1 0 6; gen_ticks 1 1 0 2; gen_ticks 0 0 0 1)
assert_eq "adding Reset cancels lone WPS before USB threshold" "" "$(run_sequence "$_seq")"

_seq=$(gen_ticks 1 1 0 2; gen_ticks 1 0 0 2; gen_ticks 0 0 0 1)
assert_eq "incomplete USB does not turn into short Reset" "" "$(run_sequence "$_seq")"

_seq=$(gen_ticks 1 1 0 11; printf '? ? ?\n'; gen_ticks 1 1 0 11; gen_ticks 0 0 0 1)
assert_eq "invalid GPIO sample cancels a held gesture" "" "$(run_sequence "$_seq")"

_result=$(
    for _i in 1 2 3 4 5 6 7 8 9 10 11; do button_tick 110; done
    button_tick 000
    printf '%s' "$gesture_event"
)
assert_eq "buttons held at startup do not trigger recovery" "" "$_result"

_result=$(
    button_tick 000
    button_tick 110
    button_tick 110
    button_tick 0?0
    button_tick 000
    button_tick 100
    button_tick 100
    button_tick 000
    printf '%s' "$gesture_event"
)
assert_eq "valid idle sample re-arms after GPIO error" "supervisor_restart" "$_result"

_result=$(
    export GPIO_DEBUG_PATH=/dev/stdin
    printf '%s\n' 'gpio-0 ( Reset ) hi' 'gpio-1 ( WPS ) lo' 'gpio-16 ( Check ) lo' | read_buttons
)
assert_eq "GPIO snapshot honors mixed button polarities" "101" "$_result"

_result=$(
    export GPIO_DEBUG_PATH=/dev/stdin
    printf '%s\n' 'gpio-0 ( Reset ) lo' 'gpio-1 ( WPS ) lo' | read_buttons
)
assert_eq "missing Check GPIO is unknown, not released" "00?" "$_result"

_result=$(
    pidfile=$(mktemp "${TMPDIR:-/tmp}/ghm-button-pid.XXXXXX")
    trap 'rm -f "$pidfile"' EXIT
    printf '%s\n' "$$" >"$pidfile"
    if pidfile_matches_executable "$pidfile" "/proc/$$/exe"; then printf 'present '; fi
    if ! pidfile_matches_executable "$pidfile" /dev/null; then printf 'wrong-exe-rejected '; fi
    printf '%s\n' invalid >"$pidfile"
    if ! pidfile_matches_executable "$pidfile" "/proc/$$/exe"; then printf 'bad-pid-rejected '; fi
    if ! pidfile_matches_executable "$pidfile.absent" "/proc/$$/exe"; then printf 'missing-pid-rejected'; fi
)
assert_eq "presence LED checks PID and executable" "present wrong-exe-rejected bad-pid-rejected missing-pid-rejected" "$_result"

# --- Summary ----------------------------------------------------------------

printf '\n=== Results: %d tests, %d passed, %d failed ===\n' \
    "$TESTS_RUN" "$TESTS_PASSED" "$TESTS_FAILED"

if [ "$TESTS_FAILED" -gt 0 ]; then
    exit 1
fi
exit 0
