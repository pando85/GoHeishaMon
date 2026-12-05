#!/usr/bin/env bash
# scripts/test-cutover-run.sh — tests for scripts/cutover-run.sh with NO device.
#
# A fake `ssh`, `scp`, `date`, `sleep`, `mosquitto_sub` and `openssl` are put first on PATH. They
# simulate a CZ-TAW1B (v2 on slot 1 <-> 1.2.0 on slot 2) with a virtual clock: `sleep` advances
# the clock instead of waiting, every call costs a little virtual time, and the device boots,
# opens its broker connection and its TLS port on a schedule. The fake device also runs the REAL
# scripts/cutover-boot-select.sh and scripts/cutover-flash.sh, with fake fw_printenv, fw_setenv
# and mtd, so those scripts' own checks take part in the tests. Nothing here contacts a host.
set -u

SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)
TOOL="$SCRIPT_DIR/cutover-run.sh"
SELECT="$SCRIPT_DIR/cutover-boot-select.sh"

SCRATCH=$(mktemp -d "${TMPDIR:-/tmp}/cutover-run-test.XXXXXX")
trap 'rm -rf "$SCRATCH"' EXIT
REAL_DATE=$(command -v date)

pass=0
fail=0
ok() { pass=$((pass + 1)); printf 'ok   %s\n' "$1"; }
bad() { fail=$((fail + 1)); printf 'FAIL %s\n' "$1"; }
# chk NAME cmd...: ok when the command succeeds.
chk() { local n=$1; shift; if "$@" >/dev/null 2>&1; then ok "$n"; else bad "$n"; fi; }
has() { grep -qF -- "$2" "$1"; }
lacks() { ! grep -qF -- "$2" "$1"; }

PW='Sup3r-Secret-Web-Pw-9f3'
MQTT_PW='mqtt-secret-credential-77'

# --- the fake device and tools ---------------------------------------------------------------------
FAKEBIN="$SCRATCH/fakebin"
mkdir -p "$FAKEBIN"
cat >"$FAKEBIN/fake" <<'FAKE_EOF'
#!/usr/bin/env bash
S=${FAKE_STATE:?}
name=${0##*/}
clk() { cat "$S/clock"; }
adv() { echo $(( $(clk) + $1 )) >"$S/clock"; }
rd() { cat "$S/$1" 2>/dev/null; }
wr() { printf '%s' "$2" >"$S/$1"; }
ev() { printf '%s %s\n' "$(clk)" "$*" >>"$S/events"; }
fake_dir=$(cd "$(dirname "$0")" && pwd)

settle() { # the trial gate: an uncommitted trial reverts to 1.2.0 after 600 s
	if [ "$(rd side)" = v2 ] && [ "$(rd trial)" = trial ] && [ $(( $(clk) - $(rd boot_at) )) -ge 600 ]; then
		wr side legacy; wr bootcmd "$(rd slot2_cmd)"; wr bootargs "$(rd slot2_args)"
		wr cmdline "$(rd slot2_args)"; wr boot_at "$(clk)"; wr boot_id "b$(clk)"
		ev auto-revert
	fi
}
el() { echo $(( $(clk) - $(rd boot_at) )); }
ssh_up() { if [ "$(rd side)" = v2 ]; then [ "$(el)" -ge 60 ]; else [ "$(el)" -ge 30 ]; fi; }
broker_up() {
	if [ "$(rd side)" = v2 ]; then [ -z "${BROKER_NEVER:-}" ] && [ "$(el)" -ge "${BROKER_LATE:-65}" ]; else [ "$(el)" -ge 75 ]; fi
}
mqtt_up() { [ "$(rd side)" = v2 ] && broker_up && [ -z "${MQTT_NEVER:-}" ] && [ "$(el)" -ge 70 ]; }
tls_up() { [ "$(rd side)" = v2 ] && [ "$(el)" -ge 140 ]; }
do_reboot() {
	local prev; prev=$(rd side)
	ev reboot
	if [ "$(rd bootcmd)" = "$(rd slot2_cmd)" ]; then
		wr side legacy
	else
		wr side v2
		if [ "$prev" = legacy ]; then
			wr trial trial; n=$(( $(rd bootn) + 1 )); wr bootn "$n"; wr tls_fp "AA:BB:CC:0$n"
		elif [ -n "${FP_CHANGES:-}" ]; then
			wr tls_fp "DD:EE:FF:$(clk)"
		fi
	fi
	wr cmdline "$(rd bootargs)"; wr boot_at "$(clk)"; wr boot_id "b$(clk)"
}
need_opts() { # the runbook's ssh options must all be present
	local o
	for o in StrictHostKeyChecking=yes GlobalKnownHostsFile=/dev/null HostKeyAlgorithms=ssh-rsa \
		KexAlgorithms=+diffie-hellman-group14-sha1 PubkeyAcceptedAlgorithms=+ssh-rsa UpdateHostKeys=no BatchMode=yes; do
		case " $* " in *" $o "*) ;; *) echo "fake: missing option $o" >&2; exit 99;; esac
	done
}
pin_side() {
	case $1 in *known_hosts_v2) echo v2;; *known_hosts_120) echo legacy;; *) echo "fake: bad pin $1" >&2; exit 99;; esac
}

case $name in
date)
	for a in "$@"; do [ "$a" = -d ] && exec "$FAKE_REAL_DATE" "$@"; done
	case " $* " in *" +%s "*) clk; exit 0;; esac
	for a in "$@"; do case $a in +*) exec "$FAKE_REAL_DATE" -d "@$(clk)" "$@";; esac; done
	exec "$FAKE_REAL_DATE" "$@" ;;
sleep)
	adv "${1%%.*}"; exit 0 ;;
fw_printenv)
	for k in "$@"; do printf '%s=%s\n' "$k" "$(rd "$k")"; done ;;
fw_setenv)
	if [ "$1" = bootargs ] && [ -n "${FW_IGNORE_BOOTARGS:-}" ]; then exit 0; fi
	wr "$1" "$2" ;;
mtd)
	case $1 in
	write) cp "$2" "$S/mtd2"
		if [ -n "${MTD_CORRUPT_SILENT:-}" ]; then printf 'X' | dd of="$S/mtd2" bs=1 seek=4096 conv=notrunc 2>/dev/null; echo silent >"$S/mtd_silent"; fi
		ev mtd-write ;;
	verify) [ -f "$S/mtd_silent" ] && exit 0; cmp -s "$2" "$S/mtd2" ;;
	esac ;;
scp)
	orig="$*"; printf 'scp %s\n' "$orig" >>"$S/argv.log"
	files=(); pin=""; dashO=0
	while [ $# -gt 0 ]; do
		case $1 in
		-O) dashO=1; shift;;
		-F) shift 2;;
		-o) case $2 in UserKnownHostsFile=*) pin=${2#*=};; esac; shift 2;;
		root@*) dest=$1; shift;;
		*) files+=("$1"); shift;;
		esac
	done
	[ "$dashO" = 1 ] || { echo "fake: scp without -O" >&2; exit 99; }
	need_opts $orig
	settle; adv 3
	want=$(pin_side "$pin")
	if [ "$(rd side)" != "$want" ] || ! ssh_up; then echo "Host key verification failed." >&2; exit 255; fi
	for f in "${files[@]}"; do
		cp "$f" "$S/tmp/$(basename "$f")"
		case $f in *.bin) [ -z "${SCP_CORRUPT_IMAGE:-}" ] || printf 'X' | dd of="$S/tmp/$(basename "$f")" bs=1 seek=100 conv=notrunc 2>/dev/null;; esac
		case $f in *cutover-flash.sh) [ -z "${SCP_CORRUPT_SCRIPT:-}" ] || echo '# tampered' >>"$S/tmp/$(basename "$f")";; esac
		ev "scp $(basename "$f")"
	done ;;
ssh)
	orig="$*"; printf 'ssh %s\n' "$orig" >>"$S/argv.log"
	pin=""; cmd=""
	while [ $# -gt 0 ]; do
		case $1 in
		-T) shift;;
		-F) shift 2;;
		-o) case $2 in UserKnownHostsFile=*) pin=${2#*=};; esac; shift 2;;
		root@*) shift; cmd="$*"; break;;
		*) shift;;
		esac
	done
	need_opts $orig
	settle; adv 1
	want=$(pin_side "$pin")
	if [ "$(rd side)" != "$want" ] || ! ssh_up; then echo "Host key verification failed." >&2; exit 255; fi
	side=$(rd side)
	case $cmd in
	true) exit 0;;
	reboot) do_reboot; exit 0;;
	ghm-enroll) cat >"$S/enroll.stdin"; ev enroll; echo "enrolled (fake)"; exit 0;;
	'cat /etc/gh/trial-state') rd trial; echo; exit 0;;
	'fw_printenv bootcmd bootargs') printf 'bootcmd=%s\nbootargs=%s\n' "$(rd bootcmd)" "$(rd bootargs)"; exit 0;;
	'cat /proc/sys/kernel/random/boot_id') rd boot_id; echo; exit 0;;
	'cat /proc/uptime') echo "$(el).00 0.00"; exit 0;;
	'goheishamon-manager identity') echo "fingerprint sha256: $(rd tls_fp)"; exit 0;;
	'/usr/bin/gh_trial_commit.sh')
		echo commit >>"$S/commit.calls"
		if [ "$side" = v2 ] && [ "$(rd trial)" = trial ] && [ "$(el)" -lt 600 ]; then wr trial committed; ev commit; exit 0; fi
		exit 1;;
	'netstat -tn | grep :'*)
		if broker_up; then echo "tcp 0 0 10.0.0.2:40000 10.0.0.1:${cmd##*:} ESTABLISHED"; exit 0; fi
		exit 1;;
	md5sum\ /tmp/*)
		for f in ${cmd#md5sum }; do printf '%s  %s\n' "$(md5sum <"$S/tmp/${f#/tmp/}" | cut -d' ' -f1)" "$f"; done; exit 0;;
	'dd if=/dev/mtd2'*)
		printf '%s  -\n' "$(md5sum <"$S/mtd2" | cut -d' ' -f1)"; printf 'bootcmd=%s\n' "$(rd bootcmd)"; exit 0;;
	'sh /tmp/cutover-'*)
		cmd2=${cmd//\/tmp\//$S/tmp/}
		PATH="$fake_dir:$PATH" sh -c "$cmd2"; exit $?;;
	*@@bootenv*)
		printf '@@bootenv\nbootcmd=%s\nbootargs=%s\n@@cmdline\n%s\n' "$(rd bootcmd)" "$(rd bootargs)" "$(rd cmdline)"
		printf '@@mtd\ndev:    size   erasesize  name\nmtd0: 00040000 00010000 "u-boot"\nmtd1: 00010000 00010000 "u-boot-env"\n'
		printf 'mtd2: 00650000 00010000 "rootfs1"\nmtd3: 00650000 00010000 "rootfs"\n'
		printf '@@hostname\ntesthost\n@@carrier\n1\n@@pid\n123\n@@broker\n'
		broker_up && echo "tcp 0 0 10.0.0.2:40000 10.0.0.1:1883 ESTABLISHED"
		printf '@@tmp\ntmpfs 14000 100 13900 1%% /tmp\n@@end\n'; exit 0;;
	*@@wlan*)
		printf '@@cmdline\n%s\n@@trial\nstate=%s window=600\n@@wlan\ncarrier=1\n    inet 10.0.0.2/24 brd 10.0.0.255 scope global wlan0\n' "$(rd cmdline)" "$(rd trial)"
		printf '@@hostname\ntesthost\n@@pid\n123\n@@version\ngoheishamon %s\n@@broker\n' "${FAKE_VERSION:-2.1.2}"
		broker_up && echo "tcp 0 0 10.0.0.2:40000 10.0.0.1:1883 ESTABLISHED"
		printf '@@manager\npid=42 Uid:\t%s\t%s\t%s\t%s\n@@end\n' "${FAKE_MGR_UID:-423}" "${FAKE_MGR_UID:-423}" "${FAKE_MGR_UID:-423}" "${FAKE_MGR_UID:-423}"
		exit 0;;
	*) echo "fake ssh: unhandled command: $cmd" >&2; exit 98;;
	esac ;;
mosquitto_sub)
	printf 'mosquitto_sub %s\n' "$*" >>"$S/argv.log"
	n=1; w=1
	while [ $# -gt 0 ]; do case $1 in -C) n=$2; shift 2;; -W) w=$2; shift 2;; *) shift;; esac; done
	settle
	if mqtt_up; then
		for _ in $(seq "$n"); do echo "ghm/test/topic"; done; adv 2; exit 0
	fi
	adv "$w"; exit 27 ;;
openssl)
	printf 'openssl %s\n' "$*" >>"$S/argv.log"
	case $1 in
	s_client)
		settle; adv 1
		if tls_up; then
			printf -- '-----BEGIN CERTIFICATE-----\nZmFrZQ==\n-----END CERTIFICATE-----\nSSL handshake has read 900 bytes and written 400 bytes\n'; exit 0
		fi
		echo "connect: Connection refused" >&2; exit 1;;
	x509) cat >/dev/null; printf 'sha256 Fingerprint=%s\n' "$(rd tls_fp)";;
	esac ;;
*) echo "fake: unknown tool $name" >&2; exit 99 ;;
esac
FAKE_EOF
chmod +x "$FAKEBIN/fake"
for t in ssh scp date sleep mosquitto_sub openssl fw_printenv fw_setenv mtd; do ln -s fake "$FAKEBIN/$t"; done

# --- fixtures --------------------------------------------------------------------------------------------
IMG="$SCRATCH/ghm-slot1-full.bin"
head -c 6619136 /dev/urandom >"$IMG"; chmod 600 "$IMG"
IMG_SHA=$(sha256sum "$IMG" | cut -d' ' -f1)
IMG_MD5=$(md5sum "$IMG" | cut -d' ' -f1)
KH120="$SCRATCH/known_hosts_120"; KHV2="$SCRATCH/known_hosts_v2"
printf 'ghm-device ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAAA120\n' >"$KH120"
printf 'ghm-device ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAAAv2v2\n' >"$KHV2"
KH_SUMS=$(md5sum "$KH120" "$KHV2")
MQTT="$SCRATCH/mqtt.opts"
printf -- '-h broker.example.invalid\n-t ghm/#\n-u mqttuser\n-P %s\n' "$MQTT_PW" >"$MQTT"; chmod 600 "$MQTT"
PWFILE="$SCRATCH/pw"; printf '%s\n' "$PW" >"$PWFILE"; chmod 600 "$PWFILE"
ALL_GATES='G1\nG2\nG3\nG4\nG5\nG6\nG7\nG8\n'

BASE_ARGS=(--host 192.0.2.10 --host-alias ghm-device --known-hosts-120 "$KH120" --known-hosts-v2 "$KHV2"
	--image "$IMG" --image-sha256 "$IMG_SHA" --expect-version 2.1.2 --mqtt-config "$MQTT"
	--password-cmd "cat $PWFILE" --expect-hostname testhost)

N=0
SCEN=()
new_dev() { # new_dev [legacy|v2-trial|v2-committed]: fresh fake device, private dir and scenario
	local mode=${1:-v2-committed}
	N=$((N + 1)); D="$SCRATCH/dev$N"; S="$D/state"; PRIV="$D/priv"; OUT="$D/out"
	mkdir -p "$S/tmp"; mkdir -m 700 "$PRIV"
	SCEN=()
	echo 100000 >"$S/clock"
	local f
	for f in 1 2; do
		printf '%s' "$(sed -n "s/^BOOTCMD_$f='\\(.*\\)'\$/\\1/p" "$SELECT")" >"$S/slot${f}_cmd"
		printf '%s' "$(sed -n "s/^BOOTARGS_$f='\\(.*\\)'\$/\\1/p" "$SELECT")" >"$S/slot${f}_args"
	done
	printf '%s' 1 >"$S/bootn"; printf 'AA:BB:CC:01' >"$S/tls_fp"; printf 'b0' >"$S/boot_id"
	printf '%s' 99000 >"$S/boot_at"
	case $mode in
	v2-committed)
		printf v2 >"$S/side"; printf committed >"$S/trial"
		cp "$S/slot1_cmd" "$S/bootcmd"; cp "$S/slot1_args" "$S/bootargs";;
	v2-trial)
		printf v2 >"$S/side"; printf trial >"$S/trial"; printf '%s' 99900 >"$S/boot_at"
		cp "$S/slot1_cmd" "$S/bootcmd"; cp "$S/slot1_args" "$S/bootargs";;
	legacy)
		printf legacy >"$S/side"; printf none >"$S/trial"
		cp "$S/slot2_cmd" "$S/bootcmd"; cp "$S/slot2_args" "$S/bootargs";;
	esac
	cp "$S/bootargs" "$S/cmdline"
}
# run_orch INPUT args...: the orchestrator against the fake device; sets RC, writes $OUT.
run_orch() {
	local input=$1; shift
	printf '%b' "$input" | env PATH="$FAKEBIN:$PATH" FAKE_STATE="$S" FAKE_REAL_DATE="$REAL_DATE" ${SCEN[@]+"${SCEN[@]}"} \
		bash "$TOOL" "${BASE_ARGS[@]}" --private-dir "$PRIV" "$@" >"$OUT" 2>&1
	RC=$?
}
events() { cat "$S/events" 2>/dev/null; }
n_events() { grep -c " $1" "$S/events" 2>/dev/null; true; }
dev_val() { cat "$S/$1" 2>/dev/null; }
logfile() { ls "$PRIV"/cutover-*.log 2>/dev/null | head -1; }

# --- 0. syntax and usage ---------------------------------------------------------------------------------
if bash -n "$TOOL"; then ok "bash -n"; else bad "bash -n"; fi

new_dev
run_orch '' --mode direct
if [ "$RC" -eq 2 ] && has "$OUT" "not implemented"; then ok "--mode direct is refused as not implemented"; else bad "--mode direct is refused (rc=$RC)"; fi
run_orch '' --mode bogus
if [ "$RC" -eq 2 ] && has "$OUT" "unknown --mode"; then ok "unknown --mode refused"; else bad "unknown --mode refused"; fi
run_orch '' --resume-from=G9
if [ "$RC" -eq 2 ]; then ok "--resume-from=G9 refused"; else bad "--resume-from=G9 refused"; fi
chmod 644 "$MQTT"; run_orch '' --dry-run
if [ "$RC" -eq 2 ] && has "$OUT" "must be mode 0600"; then ok "world-readable --mqtt-config refused"; else bad "world-readable --mqtt-config refused"; fi
chmod 600 "$MQTT"
chmod 755 "$PRIV"; run_orch '' --dry-run
if [ "$RC" -eq 2 ] && has "$OUT" "must be mode 0700"; then ok "non-0700 --private-dir refused"; else bad "non-0700 --private-dir refused"; fi
chmod 700 "$PRIV"
run_orch '' --dry-run --image-sha256 "$(printf '%064d' 0)"
if [ "$RC" -eq 1 ] && has "$OUT" "does not equal the expected"; then ok "image sha256 mismatch refused"; else bad "image sha256 mismatch refused (rc=$RC)"; fi
run_orch '' --dry-run --known-hosts-v2 "$KH120"
if [ "$RC" -eq 2 ] && has "$OUT" "must be different files"; then ok "the same file for both pins refused"; else bad "the same file for both pins refused"; fi

# --- 1. dry run: the plan, with no ssh and no files -------------------------------------------------------
new_dev
run_orch '' --dry-run
g_all=1
for g in G1 G2 G3 G4 G5 G6 G7 G8; do has "$OUT" "--- $g: stops for a typed '$g'" || g_all=0; done
if [ "$RC" -eq 0 ] && [ "$g_all" = 1 ]; then ok "dry run prints all eight gates"; else bad "dry run prints all eight gates (rc=$RC)"; fi
if [ ! -e "$S/argv.log" ] && [ ! -e "$S/events" ]; then ok "dry run runs no ssh/scp/openssl/mosquitto_sub"; else bad "dry run touched the tools"; fi
if [ -z "$(ls -A "$PRIV")" ]; then ok "dry run writes nothing to the private dir"; else bad "dry run wrote to the private dir"; fi
if has "$OUT" "StrictHostKeyChecking=yes" && has "$OUT" "GlobalKnownHostsFile=/dev/null" && has "$OUT" "scp -O" &&
	has "$OUT" "diffie-hellman-group14-sha1" && has "$OUT" "UserKnownHostsFile=$KHV2" && has "$OUT" "UserKnownHostsFile=$KH120"; then
	ok "dry run shows the runbook's ssh options and the pinned files"
else bad "dry run shows the runbook's ssh options and the pinned files"; fi
if has "$OUT" "cutover-flash.sh /tmp/ghm-slot1-full.bin $IMG_MD5" && has "$OUT" "expect: bootcmd=bootm 0x9fE80000" && has "$OUT" "type G6" || has "$OUT" "stops for a typed 'G6'"; then
	ok "dry run shows the exact flash command and the expected readback"
else bad "dry run shows the exact flash command and the expected readback"; fi
if lacks "$OUT" "$PW" && lacks "$OUT" "$MQTT_PW" && lacks "$OUT" "pass show"; then ok "dry run prints no secret"; else bad "dry run prints no secret"; fi
run_orch '' --dry-run --yes-through=G2 --resume-from=G3
if [ "$RC" -eq 0 ] && lacks "$OUT" "--- G1" && has "$OUT" "--- G3: stops for a typed 'G3'"; then ok "dry run honours --resume-from"; else bad "dry run honours --resume-from"; fi
run_orch '' --dry-run --yes-through=G2
if has "$OUT" "--- G2: pre-approved by --yes-through=G2" && has "$OUT" "--- G3: stops for"; then ok "dry run shows --yes-through"; else bad "dry run shows --yes-through"; fi

# --- 2. happy path ---------------------------------------------------------------------------------------------
new_dev
run_orch "$ALL_GATES"
LOGF=$(logfile)
if [ "$RC" -eq 0 ] && has "$OUT" "ALL GATES DONE"; then ok "happy path completes G1 to G8"; else bad "happy path completes (rc=$RC: $(tail -3 "$OUT" | tr '\n' '|'))"; fi
if [ "$(dev_val side)" = v2 ] && [ "$(dev_val trial)" = committed ] && [ "$(dev_val bootcmd)" = "$(dev_val slot1_cmd)" ] &&
	[ "$(dev_val bootargs)" = "$(dev_val slot1_args)" ]; then ok "device ends committed on v2 with the slot-1 selectors"; else bad "device end state"; fi
if cmp -s "$IMG" "$S/mtd2"; then ok "slot 1 holds exactly the image"; else bad "slot 1 holds the image"; fi
if [ "$(n_events reboot)" = 3 ] && [ "$(n_events commit)" = 1 ]; then ok "three reboots and exactly one commit"; else bad "reboots/commit count ($(n_events reboot)/$(n_events commit))"; fi
if has "$OUT" "ACCEPTANCE GREEN" && has "$OUT" "COMMITTED: trial-state=committed" && has "$OUT" "PROOF OK"; then ok "acceptance, commit and proof are reported"; else bad "acceptance, commit and proof are reported"; fi
if has "$OUT" "[T+" && has "$OUT" "commit deadline in" && has "$OUT" "auto-revert in"; then ok "countdown against the commit deadline and the revert is visible"; else bad "countdown is visible"; fi
for c in side-1 trial-state collector-version broker manager-uid mqtt tls; do has "$OUT" "PASS  $c" || { bad "acceptance row $c"; c=""; break; }; done
[ -z "$c" ] || ok "all acceptance rows pass (side 1, trial, version, broker, uid, MQTT, TLS)"
if [ -f "$LOGF" ] && [ "$(stat -c %a "$LOGF")" = 600 ] && [ "$(stat -c %a "$PRIV")" = 700 ]; then ok "log is a 0600 file in the 0700 private dir"; else bad "log and private dir modes"; fi
if ! grep -qvE '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z ' "$LOGF"; then ok "every log line carries a timestamp"; else bad "every log line carries a timestamp: $(grep -vnE '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z ' "$LOGF" | head -2)"; fi
if has "$LOGF" "TLS fingerprint before proof reboot: AA:BB:CC:02" && has "$LOGF" "TLS fingerprint after proof reboot: AA:BB:CC:02"; then ok "TLS fingerprint logged before and after the proof reboot"; else bad "fingerprints logged"; fi
if [ "$(md5sum "$KH120" "$KHV2")" = "$KH_SUMS" ]; then ok "pinned known_hosts files are unchanged"; else bad "known_hosts changed"; fi
if grep -q '^ssh ' "$S/argv.log" && ! grep -q 'StrictHostKeyChecking=no' "$S/argv.log" && ! grep -q 'known_hosts ' "$S/argv.log" &&
	! grep '^scp' "$S/argv.log" | grep -qv -- ' -O '; then ok "every ssh/scp call is strict, pinned and scp uses -O"; else bad "ssh/scp options"; fi
if [ "$(tr -d '\n' <"$S/enroll.stdin")" = "$PW" ]; then ok "the password reached ghm-enroll on stdin"; else bad "the password reached ghm-enroll"; fi
if lacks "$S/argv.log" "$PW" && lacks "$LOGF" "$PW" && lacks "$OUT" "$PW" && lacks "$LOGF" "cat $PWFILE" && lacks "$S/argv.log" "cat $PWFILE"; then
	ok "the password never appears in argv, the log or the output"
else bad "the password leaked"; fi
if lacks "$S/argv.log" "$MQTT_PW" && lacks "$LOGF" "$MQTT_PW" && lacks "$OUT" "$MQTT_PW" && has "$S/argv.log" "mosquitto_sub -o $MQTT"; then
	ok "MQTT credentials stay in the options file (never in argv, log or output)"
else bad "MQTT credentials leaked or not passed by file"; fi
if has "$LOGF" "cutover-flash.sh md5" && has "$LOGF" "RUN: ssh pin=120: sh /tmp/cutover-flash.sh /tmp/ghm-slot1-full.bin $IMG_MD5"; then ok "log records the scripts' md5 and the flash command"; else bad "log records the flash step"; fi

# --- 3. G1 readback mismatch -------------------------------------------------------------------------------------
new_dev
SCEN=(FW_IGNORE_BOOTARGS=1)
run_orch "$ALL_GATES"
if [ "$RC" -eq 1 ] && has "$OUT" "G1 readback mismatch" && [ "$(n_events reboot)" = 0 ] && [ "$(dev_val side)" = v2 ]; then
	ok "G1 readback mismatch aborts at once, no reboot"
else bad "G1 readback mismatch (rc=$RC)"; fi

# --- 4. flash failures --------------------------------------------------------------------------------------------
new_dev
SCEN=(SCP_CORRUPT_IMAGE=1)
run_orch "$ALL_GATES"
if [ "$RC" -eq 1 ] && has "$OUT" "md5 of /tmp/ghm-slot1-full.bin on the device" && [ ! -e "$S/mtd2" ]; then
	ok "image corrupted in transfer: aborted before any flash write"
else bad "corrupt transfer (rc=$RC)"; fi

new_dev
SCEN=(SCP_CORRUPT_SCRIPT=1)
run_orch "$ALL_GATES"
if [ "$RC" -eq 1 ] && has "$OUT" "md5 of /tmp/cutover-flash.sh on the device" && [ ! -e "$S/mtd2" ]; then
	ok "a copied script whose md5 differs is never run"
else bad "script md5 mismatch (rc=$RC)"; fi

new_dev
SCEN=(MTD_CORRUPT_SILENT=1)
run_orch "$ALL_GATES"
if [ "$RC" -eq 1 ] && has "$OUT" "READBACK MISMATCH" && [ "$(dev_val bootcmd)" = "$(dev_val slot2_cmd)" ] && [ "$(n_events reboot)" = 1 ]; then
	ok "flash readback md5 mismatch aborts before G4; slot 2 still the boot side"
else bad "flash readback mismatch (rc=$RC, reboots $(n_events reboot))"; fi

# --- 5. no commit: broker never connects, wrong version, wrong uid ------------------------------------------------
new_dev
SCEN=(BROKER_NEVER=1)
run_orch "$ALL_GATES"
if [ "$RC" -eq 3 ] && has "$OUT" "NOT COMMITTING" && has "$OUT" "reverts to 1.2.0" && has "$OUT" "FAIL  broker"; then
	ok "broker never connects: refuses to commit and explains the auto-revert"
else bad "broker never connects (rc=$RC)"; fi
if [ ! -e "$S/commit.calls" ]; then ok "no commit was even attempted (broker)"; else bad "commit attempted"; fi
if [ "$(( $(cat "$S/clock") - 99999 ))" -ge 480 ] 2>/dev/null; then ok "acceptance retried until the commit deadline"; else bad "acceptance retry window"; fi

new_dev
SCEN=(FAKE_VERSION=2.1.1)
run_orch "$ALL_GATES"
if [ "$RC" -eq 3 ] && has "$OUT" "FAIL  collector-version" && [ ! -e "$S/commit.calls" ]; then ok "wrong collector version: no commit"; else bad "wrong version (rc=$RC)"; fi

new_dev
SCEN=(FAKE_MGR_UID=0)
run_orch "$ALL_GATES"
if [ "$RC" -eq 3 ] && has "$OUT" "FAIL  manager-uid" && [ ! -e "$S/commit.calls" ]; then ok "manager running as the wrong uid: no commit"; else bad "wrong uid (rc=$RC)"; fi

new_dev
SCEN=(MQTT_NEVER=1)
run_orch "$ALL_GATES" --mqtt-timeout 10
if [ "$RC" -eq 3 ] && has "$OUT" "FAIL  mqtt" && [ ! -e "$S/commit.calls" ]; then ok "no live MQTT messages: no commit"; else bad "no mqtt (rc=$RC)"; fi

new_dev
SCEN=(BROKER_LATE=520)
run_orch "$ALL_GATES"
if [ "$RC" -eq 3 ] && has "$OUT" "NOT GREEN by the commit deadline" && [ ! -e "$S/commit.calls" ]; then ok "acceptance green only after the deadline: no commit"; else bad "late broker (rc=$RC)"; fi

# --- 6. deadline passes while waiting at the commit prompt (driven through a FIFO) ----------------------------------
wait_for() { # wait_for FILE TEXT: up to 30 s real time
	for _ in $(seq 600); do grep -qF -- "$2" "$1" 2>/dev/null && return 0; "$REAL_SLEEP" 0.05; done
	return 1
}
REAL_SLEEP=$(command -v sleep)
start_driven() { # start_driven [wrapper...] args...: orchestrator reading a FIFO on fd 9; sets PID
	rm -f "$D/fifo"; mkfifo "$D/fifo"
	"$@" <"$D/fifo" >"$OUT" 2>&1 &
	PID=$!
	exec 9>"$D/fifo"
}
new_dev
start_driven env PATH="$FAKEBIN:$PATH" FAKE_STATE="$S" FAKE_REAL_DATE="$REAL_DATE" bash "$TOOL" "${BASE_ARGS[@]}" --private-dir "$PRIV"
printf 'G1\nG2\nG3\nG4\nG5\n' >&9
if wait_for "$OUT" "To proceed, type G6"; then
	echo $(( $(cat "$S/clock") + 400 )) >"$S/clock"   # the operator took a long time
	printf 'G6\n' >&9
fi
exec 9>&-
wait "$PID"; RC=$?
if [ "$RC" -eq 3 ] && has "$OUT" "after waiting for your confirmation" && [ ! -e "$S/commit.calls" ]; then
	ok "deadline passing during the confirmation: no commit"
else bad "deadline during the prompt (rc=$RC)"; fi

# --- 7. Ctrl-C prints the state and what happens next -------------------------------------------------------------
if command -v perl >/dev/null 2>&1; then
	new_dev
	start_driven env PATH="$FAKEBIN:$PATH" FAKE_STATE="$S" FAKE_REAL_DATE="$REAL_DATE" \
		perl -e '$SIG{INT}="DEFAULT"; $SIG{TERM}="DEFAULT"; exec @ARGV' bash "$TOOL" "${BASE_ARGS[@]}" --private-dir "$PRIV"
	printf 'G1\n' >&9
	if wait_for "$OUT" "To proceed, type G2"; then kill -INT "$PID"; fi
	wait "$PID"; RC=$?
	exec 9>&-
	if [ "$RC" -eq 130 ] && has "$OUT" "INTERRUPTED" && has "$OUT" "gate:         G2" && has "$OUT" "next:" && has "$OUT" "resume:       scripts/cutover-run.sh <same flags> --resume-from=G2"; then
		ok "Ctrl-C prints the current gate, the next step and how to resume"
	else bad "Ctrl-C handling (rc=$RC: $(tail -6 "$OUT" | tr '\n' '|'))"; fi
	if [ "$(n_events reboot)" = 0 ]; then ok "Ctrl-C at a prompt changes nothing further"; else bad "Ctrl-C side effects"; fi
else
	ok "Ctrl-C test skipped (no perl to reset the ignored SIGINT of a background job)"
fi

# --- 8. confirmations: --yes-through, EOF, a wrong word ---------------------------------------------------------------
new_dev
run_orch '' --yes-through=G2
if [ "$RC" -eq 1 ] && has "$OUT" "pre-approved by --yes-through=G2" && has "$OUT" "no confirmation received for G3" &&
	[ "$(dev_val side)" = legacy ] && [ "$(n_events reboot)" = 1 ] && [ ! -e "$S/mtd2" ]; then
	ok "--yes-through=G2 runs G1 and G2, then stops for G3 (nothing written)"
else bad "--yes-through=G2 (rc=$RC)"; fi

new_dev
run_orch 'yes\n'
if [ "$RC" -eq 1 ] && has "$OUT" "is not 'G1'" && [ "$(dev_val bootcmd)" = "$(dev_val slot1_cmd)" ] && [ ! -e "$S/events" ]; then
	ok "a wrong typed word stops before G1 changes anything"
else bad "wrong typed word (rc=$RC)"; fi

new_dev
run_orch '' --yes-through=G8
if [ "$RC" -eq 0 ] && [ "$(dev_val trial)" = committed ] && [ "$(n_events commit)" = 1 ]; then ok "--yes-through=G8 runs the whole cycle unattended"; else bad "--yes-through=G8 (rc=$RC: $(tail -2 "$OUT" | tr '\n' '|'))"; fi

# --- 9. resume ---------------------------------------------------------------------------------------------------------
new_dev legacy
cp "$IMG" "$S/mtd2"
run_orch 'G4\nG5\nG6\nG7\nG8\n' --resume-from=G4
if [ "$RC" -eq 0 ] && [ "$(dev_val trial)" = committed ] && [ "$(dev_val side)" = v2 ] && lacks "$OUT" "G1  select"; then
	ok "--resume-from=G4 completes from a flashed 1.2.0 side"
else bad "resume from G4 (rc=$RC: $(tail -3 "$OUT" | tr '\n' '|'))"; fi

new_dev legacy
run_orch 'G4\n' --resume-from=G4
if [ "$RC" -eq 1 ] && has "$OUT" "does not hold the image" && [ "$(dev_val bootcmd)" = "$(dev_val slot2_cmd)" ]; then
	ok "resume at G4 refuses when slot 1 does not hold the image"
else bad "resume G4 without the image (rc=$RC)"; fi

new_dev v2-committed
run_orch 'G5\n' --resume-from=G5
if [ "$RC" -eq 1 ] && has "$OUT" "does not answer under the pinned 1.2.0 host key" && [ ! -e "$S/events" ]; then
	ok "resume at a gate refuses when the device is on the wrong side"
else bad "resume wrong side (rc=$RC)"; fi

new_dev v2-trial
run_orch 'G6\nG7\nG8\n' --resume-from=G6
if [ "$RC" -eq 0 ] && has "$OUT" "T0 derived from the device uptime" && [ "$(dev_val trial)" = committed ]; then
	ok "--resume-from=G6 derives T0 from the uptime, re-runs the acceptance and commits"
else bad "resume at G6 (rc=$RC: $(tail -3 "$OUT" | tr '\n' '|'))"; fi

new_dev v2-trial
echo 100500 >"$S/clock"   # 600 s after boot: the gate has already (or is about to) revert
printf 'v2' >"$S/side"; printf '%s' 99950 >"$S/boot_at"
run_orch 'G6\n' --resume-from=G6
if [ "$RC" -eq 3 ] && has "$OUT" "past the commit deadline" && [ ! -e "$S/commit.calls" ]; then
	ok "resume at G6 after the deadline refuses to commit"
else bad "resume G6 late (rc=$RC)"; fi

# --- 10. proof reboot: a changed certificate is fatal ----------------------------------------------------------------------
new_dev
SCEN=(FP_CHANGES=1)
run_orch "$ALL_GATES"
if [ "$RC" -eq 1 ] && has "$OUT" "TLS FINGERPRINT CHANGED"; then ok "a TLS fingerprint change across the proof reboot is fatal"; else bad "fingerprint change (rc=$RC)"; fi

# --- 11. env file ------------------------------------------------------------------------------------------------------------
new_dev
ENVF="$D/env"
{
	printf 'GHM_HOST=192.0.2.10\nGHM_HOST_ALIAS="ghm-device"\nGHM_KNOWN_HOSTS_120=%s\nGHM_KNOWN_HOSTS_V2=%s\n' "$KH120" "$KHV2"
	printf 'GHM_IMAGE=%s\nGHM_IMAGE_SHA256=%s\nGHM_EXPECT_VERSION=2.1.2\nGHM_MQTT_CONFIG=%s\nGHM_PRIVATE_DIR=%s\n' "$IMG" "$IMG_SHA" "$MQTT" "$PRIV"
	printf "GHM_PASSWORD_CMD='cat %s'\n" "$PWFILE"
} >"$ENVF"
chmod 600 "$ENVF"
if env PATH="$FAKEBIN:$PATH" FAKE_STATE="$S" FAKE_REAL_DATE="$REAL_DATE" bash "$TOOL" --env-file "$ENVF" --dry-run >"$OUT" 2>&1 && has "$OUT" "device: 192.0.2.10 (alias ghm-device)"; then
	ok "inputs can come from a private env file"
else bad "env file ($(head -2 "$OUT" | tr '\n' '|'))"; fi
chmod 644 "$ENVF"
if env PATH="$FAKEBIN:$PATH" FAKE_STATE="$S" bash "$TOOL" --env-file "$ENVF" --dry-run >"$OUT" 2>&1; then bad "world-readable env file accepted"; else
	has "$OUT" "must be mode 0600" && ok "a world-readable env file is refused" || bad "env file mode message"; fi

printf '\n%d passed, %d failed\n' "$pass" "$fail"
[ "$fail" -eq 0 ]
