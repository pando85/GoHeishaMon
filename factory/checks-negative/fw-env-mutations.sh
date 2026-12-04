#!/bin/sh
# Negative test for checks/100: prove the check fails when the fw_env
# dependency's guarantees are broken.
#
# A passing check is only worth what its failures are. This script copies the
# extracted image to its own scratch tree, breaks one property at a time the way
# a future edit plausibly would, runs checks/100 against that copy, and requires
# it to fail naming the property that was broken.
#
# Usage (after build.sh and qualify.sh):
#   FACTORY_NEG_ROOT=/tmp/opencode/factory-qualify/rootfs factory/checks-negative/fw-env-mutations.sh
#
# Exit codes: 0 = every mutation was caught and both baselines passed,
#             1 = something slipped through, 2 = the harness could not run.
set -eu

SCRIPT_DIR=$(cd "$(dirname "$0")/.." && pwd)
REPO=$(cd "$SCRIPT_DIR/.." && pwd)
. "$REPO/factory/factory.env"

SRC=${FACTORY_NEG_ROOT:-${QSCRATCH:-/tmp/opencode/factory-qualify}/rootfs}
[ -d "$SRC/etc/init.d" ] || { printf 'no extracted image at %s (run build.sh and qualify.sh first)\n' "$SRC" >&2; exit 2; }
CHECK=$REPO/factory/checks/100-fw-env.sh
[ -f "$CHECK" ] || { echo "missing $CHECK" >&2; exit 2; }

N=${FACTORY_QUALIFY_SCRATCH:-/tmp/opencode/factory-qualify}/neg-fw
fails=0
skips=0

fresh() {
	rm -rf "$N"
	mkdir -p "$N"
	cp -a "$SRC" "$N/rootfs"
}

# Literal substring replacement, one occurrence per line.
mutate() {
	_f=$1; _from=$2; _to=$3
	_p=$N/rootfs/$_f
	[ -f "$_p" ] || { echo "mutation target $_f is not in the image"; return 1; }
	awk -v from="$_from" -v to="$_to" '
		index($0, from) > 0 { $0 = substr($0, 1, index($0, from) - 1) to substr($0, index($0, from) + length(from)) }
		{ print }' "$_p" >"$_p.new"
	mv "$_p.new" "$_p"
	cmp -s "$_p" "$SRC/$_f" && return 1
	return 0
}

run_check() {
	(
		cd "$REPO"
		set -a; . ./factory/factory.env; set +a
		QSCRATCH=$N REPO=$REPO OUT=${OUT:-/tmp/opencode/factory-out} \
			sh factory/checks/100-fw-env.sh 2>&1 || true
	)
}

verdict() { printf '  %-4s %-44s %s\n' "$1" "$2" "$3"; }

case_run() {
	_name=$1; _want=$2; _file=$3; _from=$4; _to=$5
	fresh
	if ! mutate "$_file" "$_from" "$_to"; then
		verdict skip "$_name" "mutation did not match anything in $_file"
		skips=$((skips + 1))
		return
	fi
	_out=$(run_check)
	if printf '%s' "$_out" | grep -q "$_want"; then
		verdict ok "$_name" "caught: $(printf '%s' "$_out" | tail -1 | cut -c1-56)"
	else
		verdict FAIL "$_name" "NOT CAUGHT: $(printf '%s' "$_out" | tail -1 | cut -c1-64)"
		fails=$((fails + 1))
	fi
}

baseline() {
	_out=$(run_check)
	if printf '%s' "$_out" | grep -q '^fw_env dependency validated'; then
		verdict ok "$1" "unmodified image passes"
	else
		verdict FAIL "$1" "pristine image did not pass: $(printf '%s' "$_out" | tail -1 | cut -c1-60)"
		fails=$((fails + 1))
	fi
}

printf 'checks/100 negative test, mutating a copy of %s\n\n' "$SRC"

fresh
baseline "baseline (before)"

# --- the immutable config ---------------------------------------------------
# Remove the config entirely.
fresh
rm -f "$N/rootfs/etc/gh/fw_env.config"
_out=$(run_check)
if printf '%s' "$_out" | grep -q "does not ship etc/gh/fw_env.config"; then
	verdict ok "config: removed from image" "caught"
else
	verdict FAIL "config: removed from image" "NOT CAUGHT: $(printf '%s' "$_out" | tail -1 | cut -c1-60)"
	fails=$((fails + 1))
fi

# Wrong device.
case_run "config: wrong device" \
	"device is /dev/mtd99" etc/gh/fw_env.config \
	'/dev/mtd1 0x0 0x10000 0x10000' '/dev/mtd99 0x0 0x10000 0x10000'

# Wrong offset.
case_run "config: wrong offset" \
	"offset is 0x999" etc/gh/fw_env.config \
	'/dev/mtd1 0x0 0x10000 0x10000' '/dev/mtd1 0x999 0x10000 0x10000'

# Wrong envsize.
case_run "config: wrong envsize" \
	"envsize is 0x20000" etc/gh/fw_env.config \
	'/dev/mtd1 0x0 0x10000 0x10000' '/dev/mtd1 0x0 0x20000 0x10000'

# Wrong secsize.
case_run "config: wrong secsize" \
	"secsize is 0x20000" etc/gh/fw_env.config \
	'/dev/mtd1 0x0 0x10000 0x10000' '/dev/mtd1 0x0 0x10000 0x20000'

# Empty config.
fresh
: >"$N/rootfs/etc/gh/fw_env.config"
_out=$(run_check)
if printf '%s' "$_out" | grep -q "is empty"; then
	verdict ok "config: emptied" "caught"
else
	verdict FAIL "config: emptied" "NOT CAUGHT: $(printf '%s' "$_out" | tail -1 | cut -c1-60)"
	fails=$((fails + 1))
fi

# --- the init script --------------------------------------------------------
# Remove the init script.
fresh
rm -f "$N/rootfs/etc/init.d/ghm-fw-env"
_out=$(run_check)
if printf '%s' "$_out" | grep -q "does not ship etc/init.d/ghm-fw-env"; then
	verdict ok "init: removed from image" "caught"
else
	verdict FAIL "init: removed from image" "NOT CAUGHT: $(printf '%s' "$_out" | tail -1 | cut -c1-60)"
	fails=$((fails + 1))
fi

# Init script not executable.
fresh
chmod -x "$N/rootfs/etc/init.d/ghm-fw-env"
_out=$(run_check)
if printf '%s' "$_out" | grep -q "not executable"; then
	verdict ok "init: not executable" "caught"
else
	verdict FAIL "init: not executable" "NOT CAUGHT: $(printf '%s' "$_out" | tail -1 | cut -c1-60)"
	fails=$((fails + 1))
fi

# Init script validation disabled.
case_run "init: device validation disabled" \
	"succeeded with a wrong device\|did not refuse a wrong device" etc/init.d/ghm-fw-env \
	'if [ "$_dev" != "$EXPECTED_DEVICE" ]; then' 'if false; then'

case_run "init: offset validation disabled" \
	"succeeded with a wrong offset\|did not refuse a wrong offset" etc/init.d/ghm-fw-env \
	'if [ "$_off" != "$EXPECTED_OFFSET" ]; then' 'if false; then'

# Init script uses an absent tool.
case_run "init: calls stat (absent)" \
	"calls stat" etc/init.d/ghm-fw-env \
	'log() {' 'stat /etc/fw_env.config
log() {'

# --- the rc.d link ----------------------------------------------------------
# Remove the rc.d link.
fresh
rm -f "$N/rootfs/etc/rc.d/S00ghm-fw-env"
_out=$(run_check)
if printf '%s' "$_out" | grep -q "no rc.d link for ghm-fw-env"; then
	verdict ok "rc.d: link removed" "caught"
else
	verdict FAIL "rc.d: link removed" "NOT CAUGHT: $(printf '%s' "$_out" | tail -1 | cut -c1-60)"
	fails=$((fails + 1))
fi

# rc.d link moved after S01.
fresh
mv "$N/rootfs/etc/rc.d/S00ghm-fw-env" "$N/rootfs/etc/rc.d/S02ghm-fw-env"
_out=$(run_check)
if printf '%s' "$_out" | grep -qE "does not precede|S02"; then
	verdict ok "rc.d: link moved after S01" "caught"
else
	verdict FAIL "rc.d: link moved after S01" "NOT CAUGHT: $(printf '%s' "$_out" | tail -1 | cut -c1-60)"
	fails=$((fails + 1))
fi

# START changed from 0.
case_run "init: START no longer 0" \
	"does not declare START=0" etc/init.d/ghm-fw-env \
	'START=0' 'START=5'

fresh
baseline "baseline (after)"

rm -rf "$N"
printf '\nchecks/100 negative test: %d not caught, %d skipped\n' "$fails" "$skips"
[ "$fails" -eq 0 ]
