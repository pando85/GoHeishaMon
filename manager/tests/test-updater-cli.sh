#!/bin/sh
# Fixed real-device paths: never execute this smoke test as root.
set -eu
[ "$(id -u)" != 0 ] || { echo "refuse root smoke test" >&2; exit 1; }
bin=$1
shift
run() {
    if [ "$#" -eq 0 ]; then return 1; fi
    "$@"
}
check_refused() {
    if run "$@" >/dev/null 2>&1; then
        echo "unexpected successful privileged/unsupported command: $*" >&2
        exit 1
    fi
}
run "$@" "$bin" --help | grep -q '^usage: goheishamon-updater '
for verb in update-trial update-trial-run update-restore update-status recover-collector-at-boot serve helper manager-trial base-trial; do
    check_refused "$@" "$bin" "$verb"
done
check_refused "$@" "$bin"
check_refused "$@" "$bin" --help unexpected
check_refused "$@" "$bin" update-trial /tmp/untrusted
echo "updater CLI boundary passed"
