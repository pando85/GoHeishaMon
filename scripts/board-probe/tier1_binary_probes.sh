#!/bin/sh
# tier1_binary_probes.sh — Execute v2 MIPS binaries from tmpfs only.
# Runs over SSH on GoHeishaMon 1.2.0 (BusyBox 1.19.4 ash, Linux 3.14).
# No persistent writes, no service changes, never opens the pump serial port
# while the 1.2.0 collector owns it.
#
# Accepts a directory argument containing binaries the owner scp'd.
# Verifies the directory is on tmpfs before executing anything.
#
# Binaries tested:
#   - goheishamon-buttons --self-test
#   - goheishamon-manager entropy-probe
#   - update-probe (samefile, socket-probe, socket-creds-probe, etc.)
#   - tls-probe --help (existence check only; real TLS test needs broker)
#
# Safety: bounded execution with timeout, PASS/FAIL per probe, no collector.

set -e

# Require exactly one argument: the directory containing binaries
if [ "$#" -ne 1 ]; then
    echo "Usage: $0 <binary-directory>" >&2
    echo "  <binary-directory> must be on tmpfs and contain v2 MIPS binaries" >&2
    exit 2
fi

BIN_DIR="$1"

# Verify the directory exists
if [ ! -d "$BIN_DIR" ]; then
    echo "ERROR: $BIN_DIR is not a directory" >&2
    exit 1
fi

# Verify the directory is on tmpfs
# Check if the path is under a tmpfs mount point
bin_mount=$(df "$BIN_DIR" 2>/dev/null | tail -1 | awk '{print $1}')
if ! grep -q "^${bin_mount} .* tmpfs " /proc/mounts 2>/dev/null; then
    # Fallback: check if /tmp is tmpfs and BIN_DIR is under /tmp
    case "$BIN_DIR" in
        /tmp/*)
            if ! grep -q '^tmpfs /tmp ' /proc/mounts 2>/dev/null; then
                echo "ERROR: $BIN_DIR is not on tmpfs — refusing to execute" >&2
                exit 1
            fi
            ;;
        /dev/shm/*)
            if ! grep -q '^tmpfs /dev/shm ' /proc/mounts 2>/dev/null; then
                echo "ERROR: $BIN_DIR is not on tmpfs — refusing to execute" >&2
                exit 1
            fi
            ;;
        /run/*)
            if ! grep -q '^tmpfs /run ' /proc/mounts 2>/dev/null; then
                echo "ERROR: $BIN_DIR is not on tmpfs — refusing to execute" >&2
                exit 1
            fi
            ;;
        *)
            echo "ERROR: $BIN_DIR is not on tmpfs — refusing to execute" >&2
            exit 1
            ;;
    esac
fi

echo "=== GoHeishaMon Tier 1 Binary Probes ==="
echo "Binary directory: $BIN_DIR (verified tmpfs)"
echo ""

# Determine timeout command
TIMEOUT_CMD=""
if command -v timeout >/dev/null 2>&1; then
    TIMEOUT_CMD="timeout"
fi

# Helper: run a probe with bounded execution
# Usage: run_probe NAME COMMAND [ARGS...]
run_probe() {
    name="$1"
    shift
    printf "%-50s " "$name"

    # Check if the binary exists and is executable
    bin="$1"
    if [ ! -x "$bin" ]; then
        echo "SKIP (binary not found or not executable)"
        return 0
    fi

    # Run with timeout if available
    output=""
    rc=0
    if [ -n "$TIMEOUT_CMD" ]; then
        output=$($TIMEOUT_CMD 10 "$@" 2>&1) || rc=$?
    else
        output=$("$@" 2>&1) || rc=$?
    fi

    # Check result
    if [ $rc -eq 0 ]; then
        echo "PASS"
        # Print first line of output for diagnostics (bounded)
        first_line=$(echo "$output" | head -1)
        if [ -n "$first_line" ]; then
            echo "  -> $first_line"
        fi
    elif [ $rc -eq 124 ] && [ -n "$TIMEOUT_CMD" ]; then
        echo "FAIL (timeout after 10s)"
    else
        echo "FAIL (exit code $rc)"
        # Print first line of error output for diagnostics (bounded)
        first_line=$(echo "$output" | head -1)
        if [ -n "$first_line" ]; then
            echo "  -> $first_line"
        fi
    fi
    return 0
}

# Track results
pass_count=0
fail_count=0
skip_count=0

# Probe 1: goheishamon-buttons --self-test
echo "--- Button driver self-test ---"
buttons_bin="$BIN_DIR/goheishamon-buttons"
if [ -x "$buttons_bin" ]; then
    output=""
    rc=0
    if [ -n "$TIMEOUT_CMD" ]; then
        output=$($TIMEOUT_CMD 10 "$buttons_bin" --self-test 2>&1) || rc=$?
    else
        output=$("$buttons_bin" --self-test 2>&1) || rc=$?
    fi

    printf "%-50s " "goheishamon-buttons --self-test"
    if [ $rc -eq 0 ] && echo "$output" | grep -q "goheishamon-buttons self-test ok"; then
        echo "PASS"
        pass_count=$((pass_count + 1))
    else
        echo "FAIL"
        fail_count=$((fail_count + 1))
        first_line=$(echo "$output" | head -1)
        if [ -n "$first_line" ]; then
            echo "  -> $first_line"
        fi
    fi
else
    printf "%-50s " "goheishamon-buttons --self-test"
    echo "SKIP (binary not found)"
    skip_count=$((skip_count + 1))
fi
echo ""

# Probe 2: goheishamon-manager entropy-probe
echo "--- Manager diagnostics ---"
manager_bin="$BIN_DIR/goheishamon-manager"
if [ -x "$manager_bin" ]; then
    output=""
    rc=0
    if [ -n "$TIMEOUT_CMD" ]; then
        output=$($TIMEOUT_CMD 10 "$manager_bin" entropy-probe 2>&1) || rc=$?
    else
        output=$("$manager_bin" entropy-probe 2>&1) || rc=$?
    fi

    printf "%-50s " "goheishamon-manager entropy-probe"
    if [ $rc -eq 0 ] && echo "$output" | grep -q "entropy-probe: ok"; then
        echo "PASS"
        pass_count=$((pass_count + 1))
    else
        echo "FAIL (exit code $rc)"
        fail_count=$((fail_count + 1))
        first_line=$(echo "$output" | head -1)
        if [ -n "$first_line" ]; then
            echo "  -> $first_line"
        fi
    fi
else
    printf "%-50s " "goheishamon-manager entropy-probe"
    echo "SKIP (binary not found)"
    skip_count=$((skip_count + 1))
fi
echo ""

# Probe 3: update-probe subcommands
echo "--- Update/progress probes ---"
update_probe="$BIN_DIR/update-probe"
if [ -x "$update_probe" ]; then
    # samefile: test fstat64 identity (native only, not MIPS/QEMU)
    run_probe "update-probe samefile (self-identity)" \
        "$update_probe" samefile "$update_probe" "$update_probe"

    # samefile with different file (should fail)
    printf "%-50s " "update-probe samefile (different-file refusal)"
    echo "test-different" > /tmp/ghm-probe-other.$$
    rc=0
    if [ -n "$TIMEOUT_CMD" ]; then
        $TIMEOUT_CMD 10 "$update_probe" samefile "$update_probe" /tmp/ghm-probe-other.$$ >/dev/null 2>&1 || rc=$?
    else
        "$update_probe" samefile "$update_probe" /tmp/ghm-probe-other.$$ >/dev/null 2>&1 || rc=$?
    fi
    rm -f /tmp/ghm-probe-other.$$
    if [ $rc -ne 0 ]; then
        echo "PASS (correctly refused)"
        pass_count=$((pass_count + 1))
    else
        echo "FAIL (should have refused)"
        fail_count=$((fail_count + 1))
    fi

    # socket-probe: kernel credentials + exe inode + start ticks + advancing progress
    run_probe "update-probe socket-probe" \
        "$update_probe" socket-probe

    # socket-creds-probe: same with SCM_CREDENTIALS
    run_probe "update-probe socket-creds-probe" \
        "$update_probe" socket-creds-probe

    # socket-missing-supervisor: should fail (negative test)
    printf "%-50s " "update-probe socket-missing-supervisor (refusal)"
    rc=0
    if [ -n "$TIMEOUT_CMD" ]; then
        $TIMEOUT_CMD 10 "$update_probe" socket-missing-supervisor >/dev/null 2>&1 || rc=$?
    else
        "$update_probe" socket-missing-supervisor >/dev/null 2>&1 || rc=$?
    fi
    if [ $rc -ne 0 ]; then
        echo "PASS (correctly refused)"
        pass_count=$((pass_count + 1))
    else
        echo "FAIL (should have refused)"
        fail_count=$((fail_count + 1))
    fi

    # socket-creds-missing-supervisor: should fail (negative test)
    printf "%-50s " "update-probe socket-creds-missing-supervisor (refusal)"
    rc=0
    if [ -n "$TIMEOUT_CMD" ]; then
        $TIMEOUT_CMD 10 "$update_probe" socket-creds-missing-supervisor >/dev/null 2>&1 || rc=$?
    else
        "$update_probe" socket-creds-missing-supervisor >/dev/null 2>&1 || rc=$?
    fi
    if [ $rc -ne 0 ]; then
        echo "PASS (correctly refused)"
        pass_count=$((pass_count + 1))
    else
        echo "FAIL (should have refused)"
        fail_count=$((fail_count + 1))
    fi
else
    printf "%-50s " "update-probe probes"
    echo "SKIP (binary not found)"
    skip_count=$((skip_count + 1))
fi
echo ""

# Probe 4: tls-probe (existence check only)
echo "--- TLS probe ---"
tls_probe="$BIN_DIR/tls-probe"
if [ -x "$tls_probe" ]; then
    printf "%-50s " "tls-probe --help (existence check)"
    output=""
    rc=0
    if [ -n "$TIMEOUT_CMD" ]; then
        output=$($TIMEOUT_CMD 5 "$tls_probe" --help 2>&1) || rc=$?
    else
        output=$("$tls_probe" --help 2>&1) || rc=$?
    fi
    # tls-probe --help may exit non-zero but should print usage
    if echo "$output" | grep -q "usage:"; then
        echo "PASS (binary runs, usage printed)"
        pass_count=$((pass_count + 1))
    else
        echo "FAIL (no usage output)"
        fail_count=$((fail_count + 1))
    fi
else
    printf "%-50s " "tls-probe"
    echo "SKIP (binary not found)"
    skip_count=$((skip_count + 1))
fi
echo ""

# Summary
echo "=== Probe summary ==="
echo "PASS: $pass_count"
echo "FAIL: $fail_count"
echo "SKIP: $skip_count"
echo ""

if [ $fail_count -gt 0 ]; then
    echo "Some probes failed. Review output above for details."
    exit 1
else
    echo "All executed probes passed."
    exit 0
fi
