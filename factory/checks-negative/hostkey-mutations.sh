#!/bin/sh
# Negative test for checks/097: prove the host-key contract check fails when
# the image disagrees with the manifest. Runs the applicable branch for the
# image under test (generic = no key; private migration = embedded key).
set -eu

SCRIPT_DIR=$(cd "$(dirname "$0")/.." && pwd)
REPO=$(cd "$SCRIPT_DIR/.." && pwd)
SRC=${FACTORY_NEG_ROOT:-${QSCRATCH:-/tmp/opencode/factory-qualify}/rootfs}
OUT=${OUT:-/tmp/opencode/factory-out}
N=${FACTORY_QUALIFY_SCRATCH:-/tmp/opencode/factory-qualify}/neg-hostkey
CHECK=$REPO/factory/checks/097-hostkey.sh
KEY=etc/dropbear/dropbear_rsa_host_key
DSS=etc/dropbear/dropbear_dss_host_key

[ -d "$SRC/etc/init.d" ] || { echo "no extracted image at $SRC" >&2; exit 2; }
[ -f "$OUT/manifest.env" ] || { echo "no manifest at $OUT" >&2; exit 2; }
hk=$(sed -n 's/^dropbear_hostkey_sha256=//p' "$OUT/manifest.env")
[ -n "$hk" ] || { echo "manifest lacks dropbear_hostkey_sha256" >&2; exit 2; }

fails=0
fresh() { rm -rf "$N"; mkdir -p "$N"; cp -a "$SRC" "$N/rootfs"; }
run_check() { QSCRATCH=$N OUT=$OUT sh "$CHECK" 2>&1 || true; }
report() {
	_name=$1; _want=$2
	_out=$(run_check)
	if printf '%s' "$_out" | grep -q "$_want"; then
		printf '  ok   %-42s caught: %s\n' "$_name" "$(printf '%s' "$_out" | tail -1 | cut -c1-52)"
	else
		printf '  FAIL %-42s NOT CAUGHT: %s\n' "$_name" "$(printf '%s' "$_out" | tail -1 | cut -c1-58)"
		fails=$((fails + 1))
	fi
}

branch=embedded
if [ "$hk" = "absent-firstboot-generates" ]; then branch=generic; fi
printf 'checks/097 negative test (%s branch)\n\n' "$branch"

fresh
_out=$(run_check)
if printf '%s' "$_out" | grep -q '^host key contract'; then
	printf '  ok   %-42s unmodified image passes\n' "baseline"
else
	printf '  FAIL %-42s pristine image did not pass\n' "baseline"
	fails=$((fails + 1))
fi

if [ "$hk" = "absent-firstboot-generates" ]; then
	fresh
	mkdir -p "$N/rootfs/etc/dropbear"
	printf 'not-a-real-key' > "$N/rootfs/$KEY"
	report "host key added to generic image" "unexpected host key"

	fresh
	mkdir -p "$N/rootfs/etc/dropbear"
	printf 'not-a-real-key' > "$N/rootfs/$DSS"
	report "dss key added to generic image" "unexpected dss"
else
	fresh
	rm -f "$N/rootfs/$KEY"
	report "embedded key removed" "missing or a symlink"

	fresh
	chmod 0644 "$N/rootfs/$KEY"
	report "embedded key mode 0644" "mode is not 600"

	fresh
	printf 'tamper' >> "$N/rootfs/$KEY"
	report "embedded key content tampered" "sha256 mismatch"

	fresh
	rm -f "$N/rootfs/$KEY"
	ln -s /etc/passwd "$N/rootfs/$KEY"
	report "embedded key symlinked" "missing or a symlink"

	fresh
	printf '\000\000\000\007ssh-dss' > "$N/rootfs/$KEY"
	report "embedded key wrong format" "sha256 mismatch\|not a dropbear ssh-rsa"
fi

rm -rf "$N"
printf '\nchecks/097 negative test: %d not caught\n' "$fails"
[ "$fails" -eq 0 ] || exit 1