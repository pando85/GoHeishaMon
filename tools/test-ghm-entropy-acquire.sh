#!/bin/sh
# tools/test-ghm-entropy-acquire.sh — regression tests for the entropy helper.
#
# Two test phases:
#   Phase 1: Native happy-path tests (no shim) — basic correctness.
#   Phase 2: Syscall injection tests (LD_PRELOAD shim) — partial reads,
#            EINTR, EAGAIN, deadline, no output on timeout.
#
# The shim (read_shim.c) overrides read() to inject controlled outcomes.
# This covers the Linux 3.14 short-read path that the host kernel cannot
# reproduce naturally.

set -e

SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)
SRC="$SCRIPT_DIR/ghm_entropy_acquire.c"
SHIM_SRC="$SCRIPT_DIR/read_shim.c"
umask 077
work=$(mktemp -d "${TMPDIR:-/tmp/opencode}/ghm-entropy-test.XXXXXX")
BIN="$work/ghm-entropy-acquire-test"
SHIM="$work/ghm-entropy-read-shim.so"
TRACE="$work/read-trace"

pass=0
fail=0
total=0

cleanup() {
	rm -rf "$work"
}
trap cleanup EXIT

die() { printf 'test-ghm-entropy-acquire: %s\n' "$1" >&2; exit 1; }

record() {
	_name=$1; _status=$2; _note=${3:-}
	total=$((total + 1))
	case "$_status" in
		ok) pass=$((pass + 1)) ;;
		fail) fail=$((fail + 1)) ;;
	esac
	printf '  %-4s %-55s %s\n' "$_status" "$_name" "$_note"
}

[ -f "$SRC" ] || die "source not found at $SRC"
[ -f "$SHIM_SRC" ] || die "shim source not found at $SHIM_SRC"

# Compile helper and shim.
# Fortify must stay off for the helper: glibc _FORTIFY_SOURCE (enabled by
# default on Ubuntu CI hosts) redirects read() to __read_chk(), which bypasses
# the LD_PRELOAD shim and silently turns every injection test into a real
# /dev/random read. This suite tests syscall-level behavior; the shipped
# helper is musl-static and has no glibc fortify.
if ! cc -O2 -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=0 -o "$BIN" "$SRC" 2>/dev/null; then
	die "failed to compile $SRC"
fi
if ! cc -O2 -shared -fPIC -o "$SHIM" "$SHIM_SRC" -ldl 2>/dev/null; then
	die "failed to compile $SHIM_SRC"
fi

printf 'ghm_entropy_acquire tests\n\n'
printf '%s\n' '--- Phase 1: native happy-path ---'
printf '\n'

# --- Test 1: normal operation, hex output -----------------------------------
_out=$("$BIN" --hex --bytes 16 2>/dev/null) || {
	record "normal operation: reads exactly 16 bytes" "fail" "exit non-zero"
	_out=
}
if [ -n "$_out" ]; then
	_len=${#_out}
	if [ "$_len" -eq 32 ]; then
		if printf '%s' "$_out" | grep -qE '^[0-9a-f]{32}$'; then
			record "normal operation: reads exactly 16 bytes" "ok"
		else
			record "normal operation: reads exactly 16 bytes" "fail" "not hex"
		fi
	else
		record "normal operation: reads exactly 16 bytes" "fail" "length $_len != 32"
	fi
fi

# --- Test 2: raw mode -------------------------------------------------------
_raw_out=$("$BIN" --raw --bytes 8 2>/dev/null | wc -c) || {
	record "raw mode: binary output is exactly N bytes" "fail" "exit non-zero"
	_raw_out=0
}
if [ "$_raw_out" -eq 8 ]; then
	record "raw mode: binary output is exactly N bytes" "ok"
else
	record "raw mode: binary output is exactly N bytes" "fail" "got $_raw_out bytes"
fi

# --- Test 3: different byte counts ------------------------------------------
for _n in 1 4 32 64 128 256; do
	_out=$("$BIN" --hex --bytes "$_n" 2>/dev/null) || {
		record "variable byte count: $_n bytes" "fail" "exit non-zero"
		continue
	}
	_want=$((_n * 2))
	_got=${#_out}
	if [ "$_got" -eq "$_want" ]; then
		record "variable byte count: $_n bytes" "ok"
	else
		record "variable byte count: $_n bytes" "fail" "got $_got hex chars"
	fi
done

# --- Test 4: invalid arguments ----------------------------------------------
if "$BIN" --bytes 0 2>/dev/null; then
	record "invalid arguments: --bytes 0 refused" "fail" "exited zero"
else
	record "invalid arguments: --bytes 0 refused" "ok"
fi

if "$BIN" --bytes 999 2>/dev/null; then
	record "invalid arguments: --bytes 999 refused" "fail" "exited zero"
else
	record "invalid arguments: --bytes 999 refused" "ok"
fi

# --- Test 5: multiple invocations produce different output ------------------
_id1=$("$BIN" --hex --bytes 16 2>/dev/null) || {
	record "multiple invocations: produce different output" "fail" "first call failed"
	_id1=
}
_id2=$("$BIN" --hex --bytes 16 2>/dev/null) || {
	record "multiple invocations: produce different output" "fail" "second call failed"
	_id2=
}
if [ -n "$_id1" ] && [ -n "$_id2" ]; then
	if [ "$_id1" != "$_id2" ]; then
		record "multiple invocations: produce different output" "ok"
	else
		record "multiple invocations: produce different output" "fail" "identical output"
	fi
fi

# --- Phase 2: syscall injection tests ---------------------------------------
printf '\n%s\n' '--- Phase 2: syscall injection (LD_PRELOAD shim) ---'
printf '\n'

# Helper: run with a scenario, capture output and exit code
run_scenario() {
	_scenario=$1
	_bytes=${2:-16}
	_timeout=${3:-2000}
	rm -f "$TRACE"
	GHM_SHIM_SCENARIO="$_scenario" GHM_SHIM_TRACE="$TRACE" \
		LD_PRELOAD="$SHIM" \
		"$BIN" --hex --bytes "$_bytes" --timeout-ms "$_timeout" 2>/dev/null
}

# --- Test 6: short-then-full (partial read accumulation) --------------------
_out=$(run_scenario short-then-full 16) || {
	record "short-then-full: accumulates across short reads" "fail" "exit non-zero"
	_out=
}
if [ -n "$_out" ]; then
	_len=${#_out}
	if [ "$_len" -eq 32 ]; then
		# First 4 bytes should be 0xAA, rest 0xBB (from shim)
		_prefix=$(printf '%s' "$_out" | cut -c1-8)
		if [ "$_prefix" = "aaaaaaaa" ]; then
			record "short-then-full: accumulates across short reads" "ok"
		else
			record "short-then-full: accumulates across short reads" "fail" "wrong prefix: $_prefix"
		fi
	else
		record "short-then-full: accumulates across short reads" "fail" "length $_len != 32"
	fi
fi
# Verify trace shows multiple reads
if [ -f "$TRACE" ]; then
	_reads=$(grep -c '^read #' "$TRACE" 2>/dev/null || echo 0)
	if [ "$_reads" -ge 2 ]; then
		record "short-then-full: trace shows multiple reads" "ok" "$_reads reads"
	else
		record "short-then-full: trace shows multiple reads" "fail" "only $_reads reads"
	fi
fi

# --- Test 7: eintr-then-full (signal interruption recovery) -----------------
_out=$(run_scenario eintr-then-full 16) || {
	record "eintr-then-full: recovers from EINTR" "fail" "exit non-zero"
	_out=
}
if [ -n "$_out" ]; then
	_len=${#_out}
	if [ "$_len" -eq 32 ]; then
		record "eintr-then-full: recovers from EINTR" "ok"
	else
		record "eintr-then-full: recovers from EINTR" "fail" "length $_len != 32"
	fi
fi
if [ -f "$TRACE" ]; then
	if grep -q 'EINTR' "$TRACE" 2>/dev/null; then
		record "eintr-then-full: EINTR recorded in trace" "ok"
	else
		record "eintr-then-full: EINTR recorded in trace" "fail" "no EINTR in trace"
	fi
fi

# --- Test 8: eagain-then-full (pool exhaustion recovery) --------------------
_out=$(run_scenario eagain-then-full 16) || {
	record "eagain-then-full: recovers from EAGAIN" "fail" "exit non-zero"
	_out=
}
if [ -n "$_out" ]; then
	_len=${#_out}
	if [ "$_len" -eq 32 ]; then
		record "eagain-then-full: recovers from EAGAIN" "ok"
	else
		record "eagain-then-full: recovers from EAGAIN" "fail" "length $_len != 32"
	fi
fi
if [ -f "$TRACE" ]; then
	if grep -q 'EAGAIN' "$TRACE" 2>/dev/null; then
		record "eagain-then-full: EAGAIN recorded in trace" "ok"
	else
		record "eagain-then-full: EAGAIN recorded in trace" "fail" "no EAGAIN in trace"
	fi
fi

# --- Test 9: partial-progress (three short reads accumulate to 16) ----------
_out=$(run_scenario partial-progress 16) || {
	record "partial-progress: three short reads accumulate" "fail" "exit non-zero"
	_out=
}
if [ -n "$_out" ]; then
	_len=${#_out}
	if [ "$_len" -eq 32 ]; then
		# Should be 4 bytes 0x11, 4 bytes 0x22, 8 bytes 0x33
		_p1=$(printf '%s' "$_out" | cut -c1-8)
		_p2=$(printf '%s' "$_out" | cut -c9-16)
		_p3=$(printf '%s' "$_out" | cut -c17-32)
		if [ "$_p1" = "11111111" ] && [ "$_p2" = "22222222" ] && [ "$_p3" = "3333333333333333" ]; then
			record "partial-progress: three short reads accumulate" "ok"
		else
			record "partial-progress: three short reads accumulate" "fail" "wrong pattern: $_p1 $_p2 $_p3"
		fi
	else
		record "partial-progress: three short reads accumulate" "fail" "length $_len != 32"
	fi
fi

# --- Test 10: timeout (all EAGAIN, helper should time out) ------------------
_out=$(run_scenario timeout 16 100) || {
	# Expected: helper times out and exits non-zero
	record "timeout: helper times out on persistent EAGAIN" "ok"
}
if [ -n "$_out" ]; then
	# Should not produce output on timeout
	record "timeout: helper times out on persistent EAGAIN" "fail" "produced output despite timeout"
fi
# Verify no output was produced (the || above already checked exit code)
if [ -z "$_out" ]; then
	record "timeout: no output on timeout" "ok"
else
	record "timeout: no output on timeout" "fail" "got output: $_out"
fi

# --- Test 11: eof (helper should fail on EOF) -------------------------------
_out=$(run_scenario eof 16) || {
	record "eof: helper fails on EOF" "ok"
}
if [ -n "$_out" ]; then
	record "eof: helper fails on EOF" "fail" "produced output despite EOF"
fi

# --- Test 12: eintr-loop (all EINTR, helper should time out) ----------------
_out=$(run_scenario eintr-loop 16 100) || {
	record "eintr-loop: helper times out on persistent EINTR" "ok"
}
if [ -n "$_out" ]; then
	record "eintr-loop: helper times out on persistent EINTR" "fail" "produced output despite timeout"
fi

rm -f "$TRACE"

# --- summary ----------------------------------------------------------------
printf '\nghm_entropy_acquire tests: %d/%d passed, %d failed\n' "$pass" "$total" "$fail"
[ "$fail" -eq 0 ] || exit 1
