#!/bin/sh
# scripts/extract-trial-revert-env.sh — derive the trial gate's revert env from
# a Phase A fw_printenv capture (scripts/board-probe/tier0_inventory.sh writes
# fw_printenv.txt into the dump directory).
#
# Usage: extract-trial-revert-env.sh FW_PRINTENV_FILE OUT_FILE
#
# The output is exactly the two lines the gate validates:
#   bootcmd=<the value the device boots 1.2.0 with today>
#   bootargs=<the matching kernel arguments>
# These are the values the gate restores if a v2 trial is never committed, so
# they must come from the LIVE device's environment, not from a repo template.
#
# Fail-closed: missing/duplicate variables, CR contamination, or a value the
# gate's own validator refuses all abort without leaving an output file.
# The validation is the shipped gate's --validate-env mode (single source of
# truth), never a second implementation.
set -e

SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)
GATE_SCRIPT="$SCRIPT_DIR/../factory/overlay/usr/bin/gh_trial_gate.sh"

die() { printf 'extract-trial-revert-env: %s\n' "$1" >&2; exit 1; }

[ "$#" = 2 ] || { echo "usage: extract-trial-revert-env.sh FW_PRINTENV_FILE OUT_FILE" >&2; exit 2; }
in=$1
out=$2
[ -f "$in" ] && [ -r "$in" ] || die "capture file missing or unreadable: $in"
[ -f "$GATE_SCRIPT" ] || die "gate script not found: $GATE_SCRIPT"

# No CR anywhere: a CRLF capture would smuggle \r into the env values.
if grep -q "$(printf '\r')" "$in"; then
	die "capture contains CR bytes; re-retrieve it in binary mode"
fi

n_cmd=$(grep -c '^bootcmd=' "$in" || true)
n_args=$(grep -c '^bootargs=' "$in" || true)
[ "$n_cmd" = 1 ] || die "expected exactly one bootcmd= line, found $n_cmd"
[ "$n_args" = 1 ] || die "expected exactly one bootargs= line, found $n_args"

bootcmd=$(sed -n 's/^bootcmd=//p' "$in")
bootargs=$(sed -n 's/^bootargs=//p' "$in")
[ -n "$bootcmd" ] || die "bootcmd value is empty"
[ -n "$bootargs" ] || die "bootargs value is empty"

tmp="${out}.tmp.$$"
printf 'bootcmd=%s\nbootargs=%s\n' "$bootcmd" "$bootargs" > "$tmp"
if sh "$GATE_SCRIPT" --validate-env "$tmp"; then
	mv -f "$tmp" "$out"
	printf 'revert env written: %s\n' "$out"
else
	rm -f "$tmp"
	die "the gate's validator refused the captured environment; no output written"
fi