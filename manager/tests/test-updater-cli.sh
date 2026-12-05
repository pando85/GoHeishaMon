#!/bin/sh
# Fixed real-device paths: never execute this smoke test as root.
set -eu
[ "$(id -u)" != 0 ] || { echo "refuse root smoke test" >&2; exit 1; }
bin=$1
shift
check_rc() {
    expected=$1
    shift
    actual=0
    "$@" >/dev/null 2>&1 || actual=$?
    [ "$actual" -eq "$expected" ] || {
        echo "expected exit $expected, got $actual: $*" >&2
        exit 1
    }
}
help=$("$@" "$bin" --help)
printf '%s\n' "$help" | grep -q '^usage: goheishamon-updater '
for verb in update-trial update-trial-run update-restore update-status recover-collector-at-boot recover-manager-at-boot probe-manager-health serve helper manager-trial base-trial; do
    check_rc 5 "$@" "$bin" "$verb"
done
check_rc 2 "$@" "$bin"
check_rc 2 "$@" "$bin" --help unexpected
check_rc 2 "$@" "$bin" update-trial /tmp/untrusted
echo "updater CLI boundary passed"
