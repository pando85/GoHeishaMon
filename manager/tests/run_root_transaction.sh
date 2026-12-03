#!/bin/sh
# Test the independent transaction using already published, pinned-key assets.
# Usage: sh run_root_transaction.sh /path/to/rc2 /path/to/fixture [qemu-mips-static]
# No secrets, network, sudo, real process health, or hardware are involved.
set -eu
[ "$#" = 2 ] || [ "$#" = 3 ] || exit 2
assets=$1
fixture=$2
qemu=${3:-}
mkdir -p /tmp/opencode
work=$(mktemp -d /tmp/opencode/ghm-txn-XXXXXXXX)
trap 'rm -rf -- "$work"' EXIT
trap 'exit 1' HUP INT TERM
export LC_ALL=C
umask 077
mkdir "$work/root" "$work/stage" "$work/live"
printf 'immutable fallback\n' > "$work/factory"
cp "$work/factory" "$work/live/goheishamon"
asset=$assets/goheishamon-mips-linux-softfloat
put_evidence() {
    cat "$assets/manifest-stable.json.sig" "$assets/manifest-stable.json" > "$work/stage/stage-evidence"
}
run() {
    if [ -n "$qemu" ]; then
        if "$qemu" -strace "$fixture" "$work" "$1" 2>"$work/qemu.trace"; then
            rc=0
        else
            rc=$?
        fi
        cat "$work/qemu.trace" >> "$work/all.trace"
        return "$rc"
    fi
    "$fixture" "$work" "$1"
}
p=0
check() { "$@"; p=$((p + 1)); }
refuses() {
    exp=$2
    got=$(run "$1" 2>&1) && { echo "Unexpected success: $1 ($2)" >&2; return 1; }
    if [ "$got" != "$exp" ]; then printf 'Expected %s, got %s\n' "$exp" "$got" >&2; return 1; fi
    p=$((p + 1))
}
absent() { [ ! -e "$1" ]; }
put_evidence
check test -s "$work/stage/stage-evidence"
check run root-guard
refuses activate Input
check cmp "$work/factory" "$work/live/goheishamon"
check absent "$work/root/pending"
cp "$asset" "$work/stage/stage-app"
# Refuse an unsafe source before reading it, and leave the live file unchanged.
chmod 0644 "$work/stage/stage-app"
refuses activate Input
chmod 0600 "$work/stage/stage-app"
mv "$work/stage/stage-app" "$work/asset-copy"
ln -s "$work/asset-copy" "$work/stage/stage-app"
refuses activate Input
rm "$work/stage/stage-app"
mkfifo -m 600 "$work/stage/stage-app"
refuses activate Input
rm "$work/stage/stage-app"
mv "$work/asset-copy" "$work/stage/stage-app"
printf 'not a signature\n' >> "$work/stage/stage-evidence"
refuses activate SignatureOrPolicy
put_evidence
printf '\001' | dd of="$work/stage/stage-app" bs=1 seek=0 conv=notrunc 2>/dev/null
refuses activate Digest
check absent "$work/root/candidate.new"
check cmp "$work/factory" "$work/live/goheishamon"
cp "$asset" "$work/stage/stage-app"
printf 'x\n' > "$work/root/committed"
refuses activate Corrupt
rm "$work/root/committed"
check run activate
check cmp "$asset" "$work/live/goheishamon"
check test -x "$work/live/goheishamon"
check test -s "$work/root/pending"
refuses activate Pending
refuses commit-unhealthy NotHealthy
check absent "$work/root/committed"
# An unhealthy commit must NOT publish a counter.
check absent "$work/counter"
# Manager-side mutation cannot affect a live file copied into trusted storage.
printf 'changed after activation\n' > "$work/stage/stage-app"
check cmp "$asset" "$work/live/goheishamon"
# Live mismatch cannot advance the counter, even with synthetic health.
printf 'unexpected live bytes\n' > "$work/live/goheishamon"
refuses commit-healthy LiveMismatch
check absent "$work/root/committed"
check run recover
check cmp "$work/factory" "$work/live/goheishamon"
check absent "$work/root/pending"
cp "$asset" "$work/stage/stage-app"
check run activate
# A reboot after publication but before health commit must restore locally.
check run recover
check cmp "$work/factory" "$work/live/goheishamon"
check absent "$work/root/pending"
check run activate
check run commit-healthy
check test -s "$work/root/committed"
check absent "$work/root/pending"
# After a successful commit, the counter is published for the manager.
check test -s "$work/counter"
# The published counter must be mode 0644 (manager-readable, not manager-writable).
check test "$(stat -c '%a' "$work/counter")" = "644"
# The published counter content must exactly match the durable committed record.
check cmp "$work/root/committed" "$work/counter"
# nlink must be 1 (atomic rename, not a hard link).
check test "$(stat -c '%h' "$work/counter")" = "1"
# Simulate loss after the counter rename but before removing pending.
cp "$work/root/committed" "$work/root/pending"
check run commit-unhealthy
check absent "$work/root/pending"
refuses activate SignatureOrPolicy
check run restore
check cmp "$work/factory" "$work/live/goheishamon"
refuses activate SignatureOrPolicy
# A missing pending marker cannot make arbitrary live bytes bootable.
printf 'unexpected overlay executable\n' > "$work/live/goheishamon"
check run recover
check cmp "$work/factory" "$work/live/goheishamon"
check test -s "$work/root/committed"
# Boot recovery re-publishes the counter when committed exists.
check test -s "$work/counter"
check cmp "$work/root/committed" "$work/counter"
# Simulate a power cut between durable commit and publish: delete counter, keep committed.
rm "$work/counter"
check absent "$work/counter"
check run recover
# Recovery must re-publish the counter from the durable committed record.
check test -s "$work/counter"
check cmp "$work/root/committed" "$work/counter"
# Start a new independent device snapshot to exercise the all-in-one trial.
rm "$work/root/committed"
rm -f "$work/counter"
refuses trial-unhealthy NotHealthy
check absent "$work/root/committed"
check absent "$work/root/pending"
# An unhealthy trial must NOT publish a counter.
check absent "$work/counter"
check cmp "$work/factory" "$work/live/goheishamon"
check run trial-healthy
check test -s "$work/root/committed"
check absent "$work/root/pending"
# Trial commit also publishes the counter.
check test -s "$work/counter"
check cmp "$work/root/committed" "$work/counter"
check test "$(stat -c '%a' "$work/counter")" = "644"
check cmp "$asset" "$work/live/goheishamon"
check run recover
check cmp "$asset" "$work/live/goheishamon"
refuses trial-healthy SignatureOrPolicy
if [ -n "$qemu" ]; then
    if grep -E 'Unknown syscall|ENOSYS|getrandom|statx|openat2|copy_file_range|memfd_create|renameat2|clock_gettime64' "$work/all.trace"; then
        echo 'Unexpected syscall in Linux 3.14 transaction path' >&2
        exit 1
    fi
    check grep -q 'fstat64(' "$work/all.trace"
fi
printf 'root transaction: %s checks passed\n' "$p"
