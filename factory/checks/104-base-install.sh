#!/bin/sh
# check 104: the console base update's root verbs, executed.
#
# Runs the image's own goheishamon-manager under qemu-user with `--test-root DIR`, which moves
# every path the base verbs touch (stage, work directory, reports, the slot writer, the commit
# script, reboot, the gate's status file, the counters) under DIR and runs as the caller. Host
# shell scripts stand in for gh_base_slot.sh, gh_trial_commit.sh and reboot and record what they
# were asked to do. Nothing here writes flash; check 103 executes the slot writer itself.
#
# Executed here:
#   1. The manager carries the helper operations and the root verbs, and the helper's argv
#      for them names no detached runner.
#   2. Without --test-root, a non-root caller is refused before anything is read.
#   3. base-status publishes the slot view the slot writer printed, the gate's countdown only
#      from a file of the gate's owner at 0644, and the base counter floor.
#   4. base-commit runs the commit script and republishes the status. base-commit-factory,
#      which a console sign-in asks for, runs it only for a trial the gate marked "factory".
#   5. The runner refuses to start without the install lock on fd 3, and writes nothing.
#   6. A staged base manifest that is not signed by the release key compiled into this image is
#      refused as manifest-refused; the slot writer never runs and no counter moves.
#   7. A staged file that is not the stage owner's private 0600 file is never read.
set -eu
umask 077
cd "$QSCRATCH/rootfs"
fail() { printf 'base install: %s\n' "$1"; exit 1; }

R=$QSCRATCH/rootfs
M=$R/usr/bin/goheishamon-manager
W=$QSCRATCH/104

QEMU=${QEMU_MIPS:-}
if [ -z "$QEMU" ]; then
	for c in qemu-mips-static qemu-mips /usr/bin/qemu-mips-static /usr/bin/qemu-mips; do
		if command -v "$c" >/dev/null 2>&1; then QEMU=$(command -v "$c"); break; fi
	done
fi
[ -n "$QEMU" ] || fail "qemu-mips is not available to execute the manager"
[ -f "$M" ] || fail "the image does not ship usr/bin/goheishamon-manager"

# --- 1: carried --------------------------------------------------------------
for s in base-install base-install-legacy base-status base-commit base-commit-factory base-install-run base-install-legacy-run \
	/usr/bin/gh_base_slot.sh /usr/bin/gh_trial_commit.sh /tmp/gh-trial-gate.status /tmp/ghm-base \
	/var/run/goheishamon-manager/gh-base-install /var/run/goheishamon-manager/gh-base-status --replace-legacy-slot; do
	strings -a "$M" | grep -qxF -- "$s" || strings -a "$M" | grep -qF -- "$s" || fail "the manager does not carry '$s'"
done

mgr() {
	"$QEMU" -L "$R" "$M" "$@"
}

reset_root() {
	rm -rf "$W"
	mkdir -p "$W/stage" "$W/work" "$W/bin"
	chmod 700 "$W" "$W/stage" "$W/work" "$W/bin"
	cat >"$W/bin/gh_base_slot.sh" <<'EOF'
#!/bin/sh
echo "$*" >>"$(dirname "$0")/../slot.args"
case "$1" in
status)
	echo "booted slot: 2 (rootfs = mtd5)"
	echo "other slot: 1 (rootfs1 = mtd4)"
	echo "trial: NOT committed (writes refused)"
	echo "other slot content: recorded v2 base"
	;;
esac
exit 0
EOF
	printf '#!/bin/sh\necho commit >>"$(dirname "$0")/../commit.ran"\nexit 0\n' >"$W/bin/gh_trial_commit.sh"
	printf '#!/bin/sh\necho reboot >>"$(dirname "$0")/../reboot.ran"\nexit 0\n' >"$W/bin/reboot"
	chmod 700 "$W/bin/gh_base_slot.sh" "$W/bin/gh_trial_commit.sh" "$W/bin/reboot"
	printf '2.2.0\n' >"$W/base-version"
}

field() { sed -n "s/^$1=//p" "$2"; }

# --- 2: root only ------------------------------------------------------------
reset_root
if [ "$(id -u)" != 0 ]; then
	rc=0
	mgr base-status >"$W/out" 2>&1 || rc=$?
	[ "$rc" = 2 ] || fail "base-status as uid $(id -u) without --test-root exited $rc, not 2"
	grep -q 'must run as root' "$W/out" || fail "the non-root refusal does not say why: $(cat "$W/out")"
	[ ! -e "$W/slot.args" ] || fail "a refused base-status ran the slot writer"
fi
rc=0
mgr base-status --test-root relative >/dev/null 2>&1 || rc=$?
[ "$rc" = 2 ] || fail "a relative --test-root was accepted (exit $rc)"

# --- 3: status ---------------------------------------------------------------
printf 'armed 1960 1800 1\n' >"$W/gate.status"
chmod 644 "$W/gate.status"
printf '5\n' >"$W/base-counter"
printf '7\n' >"$W/rom-base-counter"
chmod 644 "$W/base-counter" "$W/rom-base-counter"
mgr base-status --test-root "$W" >/dev/null || fail "base-status exited $?"
S=$W/gh-base-status
[ -f "$S" ] || fail "base-status published no report"
_mode=$(ls -l "$S" | cut -c1-10)
[ "$_mode" = "-rw-r-----" ] || fail "the status report is $_mode, not 0640"
[ "$(field booted "$S")" = 2 ] || fail "booted is $(field booted "$S"), not 2"
[ "$(field other "$S")" = v2 ] || fail "other is $(field other "$S"), not v2"
[ "$(field trial "$S")" = uncommitted ] || fail "trial is $(field trial "$S"), not uncommitted"
[ "$(field armed "$S")" = 1 ] && [ "$(field deadline "$S")" = 1960 ] && [ "$(field window "$S")" = 1800 ] &&
	[ "$(field revert "$S")" = 1 ] || fail "the gate's countdown did not reach the report: $(tr '\n' ' ' <"$S")"
[ "$(field base_counter "$S")" = 7 ] || fail "base_counter is $(field base_counter "$S"), not the higher /rom floor 7"
[ ! -e "$W/work/status.log" ] || fail "the status capture was left behind"
# A gate file anyone could have written is not the gate's.
chmod 666 "$W/gate.status"
mgr base-status --test-root "$W" >/dev/null || fail "base-status exited $? with a foreign gate file"
[ "$(field armed "$S")" = 0 ] || fail "a 0666 gate file was believed"
chmod 644 "$W/gate.status"

# --- 4: commit ---------------------------------------------------------------
mgr base-commit --test-root "$W" >/dev/null || fail "base-commit exited $?"
[ "$(cat "$W/commit.ran" 2>/dev/null)" = commit ] || fail "base-commit did not run the commit script once"
[ "$(field armed "$S")" = 1 ] || fail "base-commit did not republish the status"
grep -qx 'write.*' "$W/slot.args" && fail "status or commit asked the slot writer to write"

rm -f "$W/commit.ran" "$W/trial-state"
for _state in absent trial committed 'factory ' factoryx; do
	[ "$_state" = absent ] || printf '%s' "$_state" >"$W/trial-state"
	mgr base-commit-factory --test-root "$W" >/dev/null || fail "base-commit-factory exited $? with trial-state '$_state'"
	[ ! -e "$W/commit.ran" ] || fail "a sign-in committed a trial that is not a factory install's: '$_state'"
done
rm -f "$W/trial-state"
ln -s "$W/other-state" "$W/trial-state"
printf 'factory' >"$W/other-state"
mgr base-commit-factory --test-root "$W" >/dev/null || :
[ ! -e "$W/commit.ran" ] || fail "base-commit-factory followed a trial-state link"
rm -f "$W/trial-state"
printf 'factory' >"$W/trial-state"
mgr base-commit-factory --test-root "$W" >/dev/null || fail "base-commit-factory exited $?"
[ "$(cat "$W/commit.ran" 2>/dev/null)" = commit ] || fail "a sign-in did not commit the factory trial once"
printf '#!/bin/sh\nexit 1\n' >"$W/bin/gh_trial_commit.sh"
if mgr base-commit-factory --test-root "$W" >/dev/null; then fail "a failed commit was reported as done"; fi

# --- 5 and 6: the runner -------------------------------------------------------
stage_manifest() {
	# A well-formed base manifest for this image, signed by nobody: the image pins the release key.
	_target=$(strings -a "$M" | grep -m1 -x 'mips-linux-musl-[a-z0-9-]*' || echo mips-linux-musl-mips32r2-softfloat)
	head -c 1048576 /dev/zero >"$W/stage/rootfs.bin"
	_sha=$(sha256sum "$W/stage/rootfs.bin" | cut -d' ' -f1)
	printf '{"ghm_release":1,"channel":"stable","component":"base","version":"2.2.0","counter":9,"target":"%s","models":"cz-taw1b","min_base":"none","min_manager":"none","artifact":"goheishamon-base-cz-taw1b-rootfs.squashfs","size":1048576,"sha256":"%s","notes":"check 104","issued":"2026-12-05T09:30:00Z","key":"ghm-release-2026-a"}' \
		"$_target" "$_sha" >"$W/stage/manifest"
	printf '%0128d\n' 7 >"$W/stage/manifest.sig"
	chmod 600 "$W/stage/manifest" "$W/stage/manifest.sig" "$W/stage/rootfs.bin"
}

reset_root
stage_manifest
rc=0
mgr base-install-run --test-root "$W" >/dev/null 2>&1 || rc=$?
[ "$rc" = 1 ] || fail "the runner without the lock on fd 3 exited $rc, not 1"
[ ! -e "$W/gh-base-install" ] || fail "the runner without the lock published a report"
[ ! -e "$W/slot.args" ] || fail "the runner without the lock ran the slot writer"

rc=0
mgr base-install-run --test-root "$W" 3>>"$W/work/lock" >/dev/null || rc=$?
[ "$rc" = 1 ] || fail "an unsigned base install exited $rc, not 1"
I=$W/gh-base-install
[ -f "$I" ] || fail "the refused install published no report"
[ "$(field state "$I")" = failed ] && [ "$(field reason "$I")" = manifest-refused ] ||
	fail "the unsigned manifest was not refused as manifest-refused: $(tr '\n' ' ' <"$I")"
case "$(field manifest_reason "$I")" in
	signature-invalid | key-unknown | signature-*) ;;
	*) fail "the refusal names $(field manifest_reason "$I"), not the signature" ;;
esac
_mode=$(ls -l "$I" | cut -c1-10)
[ "$_mode" = "-rw-r-----" ] || fail "the install report is $_mode, not 0640"
[ ! -e "$W/slot.args" ] || fail "an unsigned manifest reached the slot writer: $(cat "$W/slot.args")"
[ ! -e "$W/base-counter" ] || fail "an unsigned manifest moved the base counter"
[ ! -e "$W/reboot.ran" ] || fail "an unsigned manifest rebooted the device"

# --- 7: the stage owner's private files only -----------------------------------
reset_root
stage_manifest
chmod 644 "$W/stage/manifest"
rc=0
mgr base-install-legacy-run --test-root "$W" 3>>"$W/work/lock" >/dev/null || rc=$?
[ "$rc" = 1 ] || fail "a world-readable staged manifest was not refused (exit $rc)"
[ "$(field reason "$W/gh-base-install")" = stage-unreadable ] ||
	fail "a 0644 staged manifest was read: $(tr '\n' ' ' <"$W/gh-base-install")"
[ ! -e "$W/slot.args" ] || fail "a 0644 staged manifest reached the slot writer"

rm -rf "$W"
echo "base install verbs: root-only, status and gate countdown, commit, lock on fd 3, release key only, private stage files"
