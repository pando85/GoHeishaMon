#!/bin/sh
# Negative test for checks/102: prove the check fails when the image loses a guarantee that only
# a press on the device can confirm an SSH key or a web password.
#
# Every mutation happens on a throwaway copy of the extracted image. Usage and exit codes are
# those of boot-wiring-mutations.sh.
set -eu

SCRIPT_DIR=$(cd "$(dirname "$0")/.." && pwd)
REPO=$(cd "$SCRIPT_DIR/.." && pwd)
. "$REPO/factory/factory.env"
SRC=${FACTORY_NEG_ROOT:-${QSCRATCH:-/tmp/opencode/factory-qualify}/rootfs}
OUT=${OUT:-/tmp/opencode/factory-out}
N=${FACTORY_QUALIFY_SCRATCH:-/tmp/opencode/factory-qualify}/neg-confirm
CHECK=$REPO/factory/checks/102-ssh-key-confirm.sh

[ -d "$SRC/etc/init.d" ] || { echo "no extracted image at $SRC" >&2; exit 2; }
[ -f "$OUT/rootfs-squashfs.bin" ] || { echo "no image at $OUT" >&2; exit 2; }

fails=0
fresh() { rm -rf "${N:?}"; mkdir -p "$N"; cp -a "$SRC" "$N/rootfs"; }
run_check() {
	QSCRATCH=$N OUT=$OUT BUTTONS_BIN=$BUTTONS_BIN MANAGER_BIN=$MANAGER_BIN sh "$CHECK" 2>&1 || true
}
# edit FILE SED: a mutation that changes nothing would prove nothing, so it is a failure.
edit() {
	LC_ALL=C sed "$2" "$SRC/$1" >"$N/rootfs/$1.new"
	if cmp -s "$SRC/$1" "$N/rootfs/$1.new"; then
		printf '  FAIL mutation of %s matched nothing: NOT CAUGHT\n' "$1"
		fails=$((fails + 1))
	fi
	mv "$N/rootfs/$1.new" "$N/rootfs/$1"
}
report() {
	_out=$(run_check)
	if printf '%s' "$_out" | grep -qF -- "$2"; then
		printf '  ok   %-44s caught: %s\n' "$1" "$(printf '%s' "$_out" | tail -1 | cut -c1-60)"
	else
		printf '  FAIL %-44s NOT CAUGHT: %s\n' "$1" "$(printf '%s' "$_out" | tail -1 | cut -c1-60)"
		fails=$((fails + 1))
	fi
}

printf 'checks/102 negative test\n\n'
fresh
report "baseline: unmodified image passes" "ssh key and password confirm: "

fresh; edit "$BUTTONS_BIN" 's/password-confirm/password-c0nfirm/g'
report "button daemon without the password verb" "the button daemon does not carry 'password-confirm'"
fresh; edit "$BUTTONS_BIN" 's/password-request/password-r3quest/g'
report "button daemon that watches no request" "the button daemon does not carry 'password-request'"
fresh; edit "$MANAGER_BIN" 's/password-confirm/password-c0nfirm/g'
report "manager without the password verb" "the manager does not carry 'password-confirm'"
fresh; edit etc/init.d/goheishamon-buttons 's/^\(.*\)procd_set_param command .*/&\
\1procd_set_param user ghmmanager/'
report "button daemon started as the manager" "started as a non-root user"
fresh; edit etc/init.d/goheishamon-manager 's/^SOCKDIR_MODE=.*/SOCKDIR_MODE=770/'
report "run directory writable by the manager" "would let someone other than root"
fresh; edit usr/bin/usb_recovery.sh '$a\
/usr/bin/goheishamon-manager password-confirm --press-ms 1'
report "a script that confirms without a press" "runs a confirm verb"

rm -rf "${N:?}"
printf '\nchecks/102 negative test: %d not caught\n' "$fails"
[ "$fails" -eq 0 ] || exit 1
