#!/usr/bin/env bash
# scripts/cutover-run.sh — host-side orchestrator for the CZ-TAW1B base-update flash cycle
# (gates G1 to G8 of docs/cz-taw1b-base-update.md, section 6).
#
# For each gate it prints the exact commands and the expected result, runs them, checks the
# result automatically, and stops for a typed confirmation before every state-changing gate.
# It reuses scripts/cutover-boot-select.sh and scripts/cutover-flash.sh unchanged: it copies
# them to the device, compares their md5 with the local copies, then runs them there.
# It never writes U-Boot, a kernel or the active slot (those scripts enforce that), never
# edits the boot environment itself, never writes known_hosts, and never commits after the
# commit deadline.
#
# Usage:
#   scripts/cutover-run.sh [--env-file FILE] --host IP|NAME [--host-alias NAME]
#       --known-hosts-120 FILE --known-hosts-v2 FILE
#       (--image FILE (--image-md5 HEX | --image-sha256 HEX) | --build-dir DIR [--image-md5 HEX] [--image-sha256 HEX])
#       --expect-version X.Y.Z --mqtt-config FILE --private-dir DIR
#       [--password-cmd CMD] [--expect-hostname NAME]
#       [--mode via-legacy] [--yes-through=Gn] [--resume-from=Gn] [--dry-run]
#       [--commit-deadline SECS] [--trial-window SECS] [--broker-port N]
#       [--manager-port N] [--manager-uid N] [--mqtt-messages N] [--mqtt-timeout SECS]
#
# Inputs (a flag always overrides the env file):
#   --env-file FILE         KEY=VALUE lines (no expansion, optional quotes), mode 0600. Keys:
#                           GHM_HOST GHM_HOST_ALIAS GHM_KNOWN_HOSTS_120 GHM_KNOWN_HOSTS_V2
#                           GHM_IMAGE GHM_IMAGE_MD5 GHM_IMAGE_SHA256 GHM_BUILD_DIR
#                           GHM_EXPECT_VERSION GHM_MQTT_CONFIG GHM_PRIVATE_DIR
#                           GHM_PASSWORD_CMD GHM_EXPECT_HOSTNAME
#   --host                  Device address (ssh HostName).
#   --host-alias            Name used in the pinned known_hosts files and as the ssh user@host
#                           (default: the --host value). Same as the runbook's <device>.
#   --known-hosts-120/-v2   The two pinned known_hosts files (never written).
#   --image / --build-dir   The ghm-slot1-full.bin, or the --out directory of
#                           scripts/build-slot1-image.sh (uses DIR/ghm-slot1-full.bin).
#                           With --image at least one of md5/sha256 is required, taken from
#                           the build output you recorded. With --build-dir they are computed
#                           and shown at G3, and checked if given.
#   --expect-version        Collector version the device must report in the trial.
#   --mqtt-config           A mosquitto_sub options file (mode 0600) with the broker, topic
#                           and credentials, e.g. "-h BROKER", "-t TOPIC/#", "-u USER",
#                           "-P PASSWORD" one per line. Passed as `mosquitto_sub -o FILE`;
#                           its contents are never printed or logged.
#   --private-dir           0700 directory for the log (0600) and the resume state.
#   --password-cmd          Command whose stdout's first line is the web password for G7
#                           (e.g. 'pass show <entry>'). Piped into `ssh ... ghm-enroll`;
#                           never put in argv, an argument or the log.
#
# Control:
#   --mode via-legacy       The only mode today (v2 -> 1.2.0 -> flash slot 1 -> v2). A future
#                           `direct` mode (v2 writes the inactive slot itself) is reserved.
#   --yes-through=Gn        Pre-approve gates G1..Gn (otherwise each gate asks you to type its id).
#   --resume-from=Gn        Start at Gn. The gate's read-only pre-check verifies the device is in
#                           the state Gn expects before anything changes.
#   --dry-run               Print the plan (commands, expected results, timings). No ssh/scp,
#                           no files written.
#   --commit-deadline SECS  Last second after T0 at which G6 may commit (default 480).
#   --trial-window SECS     The trial window the device must report (default 600).
#
# Exit codes: 0 done, 1 aborted (a check or readback failed), 2 usage, 3 acceptance failed or
# deadline passed (nothing committed; the trial gate reverts to 1.2.0), 130 interrupted.
#
# EXTENSION POINT (modes): a mode supplies GATES_<mode> (the ordered gate ids) and, for every
# gate, plan_<mode>_<Gn> (print only) and gate_<mode>_<Gn> (do the work, using the shared
# helpers: rssh, push_files, confirm, preflight_poll, run_acceptance, ...). `direct` would add
# its own set and drop the refusal in mode_init; the dispatcher in main needs no change.
set -u
umask 077

SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
FLASH_SH="$SCRIPT_DIR/cutover-flash.sh"
SELECT_SH="$SCRIPT_DIR/cutover-boot-select.sh"

# --- configuration defaults -----------------------------------------------------------------
HOST=""; ALIAS=""; KH120=""; KHV2=""; IMAGE=""; IMG_MD5=""; IMG_SHA=""; BUILD_DIR=""
EXPECT_VERSION=""; MQTT_CFG=""; PRIVATE=""; PASSWORD_CMD=""; EXPECT_HOSTNAME=""
MODE="via-legacy"; YES_THROUGH=""; RESUME_FROM="G1"; DRY_RUN=0; ENV_FILE=""
COMMIT_DEADLINE=480; TRIAL_WINDOW=600; BROKER_PORT=1883; MGR_PORT=8443; MGR_UID=423
MQTT_N=3; MQTT_TIMEOUT=30
MIN_TMP_KIB=7168   # the image is 6.3 MiB; the runbook asks for at least 7 MiB in /tmp
UID_MARGIN=30      # seconds added when T0 has to be derived from the device uptime

LOG=""; WORK=""; STATE=""
T0=""; ACC_OK=0; ACC_AT=0; TLS_FP=""
CUR_GATE="-"; CUR_STEP="starting"; NEXT_STEP="the first gate"; REBOOT_ISSUED=0
YES_IDX=0
MODE_FN=""
GATES=()

usage() { sed -n '2,/^set -u/p' "$0" | sed '$d' | sed 's/^# \{0,1\}//'; }

# --- logging ---------------------------------------------------------------------------------
ts() { date -u +%Y-%m-%dT%H:%M:%SZ; }
logonly() { # every line of a multi-line message gets its own timestamp
	[ -n "$LOG" ] || return 0
	local t line; t=$(ts)
	while IFS= read -r line; do printf '%s %s\n' "$t" "$line" >>"$LOG"; done <<<"$*"
	return 0
}
say() { printf '%s\n' "$*"; logonly "$*"; }
P() { say "$*"; }
die() {
	printf 'cutover-run: ABORT: %s\n' "$*" >&2
	logonly "ABORT: $*"
	exit 1
}
usage_die() { printf 'cutover-run: %s\n(see --help)\n' "$*" >&2; exit 2; }
cleanup() { [ -n "$WORK" ] && rm -rf -- "$WORK"; }
trap cleanup EXIT

on_interrupt() {
	trap '' INT TERM
	printf '\n\ncutover-run: INTERRUPTED\n'
	printf '  gate:         %s\n  doing:        %s\n  next:         %s\n' "$CUR_GATE" "$CUR_STEP" "$NEXT_STEP"
	if [ "$REBOOT_ISSUED" = 1 ]; then
		printf '  note:         a reboot was already issued; the device may be mid-boot. Wait, then check which side is up.\n'
	fi
	if [ -n "$T0" ]; then
		printf '  trial window: T+%ss of %ss (commit deadline %ss). An uncommitted trial reverts to 1.2.0 on its own.\n' \
			"$(( $(now) - T0 ))" "$TRIAL_WINDOW" "$COMMIT_DEADLINE"
	fi
	printf '  resume:       scripts/cutover-run.sh <same flags> --resume-from=%s\n' "$CUR_GATE"
	logonly "INTERRUPTED in $CUR_GATE doing '$CUR_STEP'; next '$NEXT_STEP'"
	exit 130
}
trap on_interrupt INT TERM

step() { CUR_STEP=$1; NEXT_STEP=${2:-$NEXT_STEP}; logonly "STEP: $1"; }

now() { date +%s; }
have() { command -v "$1" >/dev/null 2>&1; }
tmo() { # tmo SECS cmd...: bounded when coreutils timeout exists
	local s=$1; shift
	if have timeout; then timeout "$s" "$@"; else "$@"; fi
}
file_mode() { stat -c '%a' "$1" 2>/dev/null || stat -f '%Lp' "$1" 2>/dev/null; }
no_group_other() { local m; m=$(file_mode "$1") || return 1; [ $(( 8#$m & 8#077 )) -eq 0 ]; }

# --- argument parsing --------------------------------------------------------------------------
is_uint() { case $1 in ''|*[!0-9]*) return 1;; esac; }
gate_idx() { case $1 in G[1-8]) printf '%s' "${1#G}";; *) return 1;; esac; }

load_env_file() {
	local f=$1 line key val
	[ -f "$f" ] || usage_die "--env-file: not a regular file: $f"
	no_group_other "$f" || usage_die "--env-file must be mode 0600 (no group/other access): $f"
	while IFS= read -r line || [ -n "$line" ]; do
		case $line in ''|'#'*) continue;; esac
		key=${line%%=*}; val=${line#*=}
		[ "$key" != "$line" ] || usage_die "--env-file: line is not KEY=VALUE"
		case $val in
			\"*\") val=${val#\"}; val=${val%\"};;
			\'*\') val=${val#\'}; val=${val%\'};;
		esac
		case $key in
			GHM_HOST) HOST=$val;;
			GHM_HOST_ALIAS) ALIAS=$val;;
			GHM_KNOWN_HOSTS_120) KH120=$val;;
			GHM_KNOWN_HOSTS_V2) KHV2=$val;;
			GHM_IMAGE) IMAGE=$val;;
			GHM_IMAGE_MD5) IMG_MD5=$val;;
			GHM_IMAGE_SHA256) IMG_SHA=$val;;
			GHM_BUILD_DIR) BUILD_DIR=$val;;
			GHM_EXPECT_VERSION) EXPECT_VERSION=$val;;
			GHM_MQTT_CONFIG) MQTT_CFG=$val;;
			GHM_PRIVATE_DIR) PRIVATE=$val;;
			GHM_PASSWORD_CMD) PASSWORD_CMD=$val;;
			GHM_EXPECT_HOSTNAME) EXPECT_HOSTNAME=$val;;
			*) usage_die "--env-file: unknown key $key";;
		esac
	done <"$f"
}

parse_args() {
	local a prev=""
	for a in "$@"; do
		[ "$prev" = "--env-file" ] && ENV_FILE=$a
		case $a in --env-file=*) ENV_FILE=${a#*=};; esac
		prev=$a
	done
	[ -z "$ENV_FILE" ] || load_env_file "$ENV_FILE"

	local k v hasv
	while [ $# -gt 0 ]; do
		case $1 in
			-h|--help) usage; exit 0;;
			--*=*) k=${1%%=*}; v=${1#*=}; hasv=1; shift;;
			--*) k=$1; hasv=0; shift;;
			*) usage_die "unexpected argument: $1";;
		esac
		case $k in
			--dry-run) DRY_RUN=1; continue;;
		esac
		if [ "$hasv" = 0 ]; then
			[ $# -gt 0 ] || usage_die "$k needs a value"
			v=$1; shift
		fi
		case $k in
			--env-file) ENV_FILE=$v;;
			--host) HOST=$v;;
			--host-alias) ALIAS=$v;;
			--known-hosts-120) KH120=$v;;
			--known-hosts-v2) KHV2=$v;;
			--image) IMAGE=$v;;
			--image-md5) IMG_MD5=$v;;
			--image-sha256) IMG_SHA=$v;;
			--build-dir) BUILD_DIR=$v;;
			--expect-version) EXPECT_VERSION=$v;;
			--mqtt-config) MQTT_CFG=$v;;
			--private-dir) PRIVATE=$v;;
			--password-cmd) PASSWORD_CMD=$v;;
			--expect-hostname) EXPECT_HOSTNAME=$v;;
			--mode) MODE=$v;;
			--yes-through) YES_THROUGH=$v;;
			--resume-from) RESUME_FROM=$v;;
			--commit-deadline) COMMIT_DEADLINE=$v;;
			--trial-window) TRIAL_WINDOW=$v;;
			--broker-port) BROKER_PORT=$v;;
			--manager-port) MGR_PORT=$v;;
			--manager-uid) MGR_UID=$v;;
			--mqtt-messages) MQTT_N=$v;;
			--mqtt-timeout) MQTT_TIMEOUT=$v;;
			*) usage_die "unknown option: $k";;
		esac
	done
}

mode_init() {
	case $MODE in
		via-legacy) MODE_FN=via_legacy; GATES=(G1 G2 G3 G4 G5 G6 G7 G8);;
		direct) usage_die "--mode direct is not implemented yet: it is reserved for a direct v2 to v2 inactive-slot writer (see docs/cz-taw1b-base-update.md section 8). Use --mode via-legacy.";;
		*) usage_die "unknown --mode '$MODE' (supported: via-legacy)";;
	esac
}

# --- input validation ---------------------------------------------------------------------------
sel() { sed -n "s/^$1='\\(.*\\)'\$/\\1/p" "$SELECT_SH"; }

validate_inputs() {
	local f idx_resume
	idx_resume=$(gate_idx "$RESUME_FROM") || usage_die "--resume-from must be G1..G8"
	RESUME_IDX=$idx_resume
	if [ -n "$YES_THROUGH" ]; then
		YES_IDX=$(gate_idx "$YES_THROUGH") || usage_die "--yes-through must be G1..G8"
	fi
	for f in COMMIT_DEADLINE TRIAL_WINDOW BROKER_PORT MGR_PORT MGR_UID MQTT_N MQTT_TIMEOUT; do
		is_uint "${!f}" || usage_die "$f must be a non-negative integer"
	done
	[ "$MQTT_N" -ge 1 ] || usage_die "--mqtt-messages must be at least 1"
	[ "$COMMIT_DEADLINE" -lt "$TRIAL_WINDOW" ] || usage_die "--commit-deadline must be below --trial-window"

	[ -n "$HOST" ] || usage_die "--host is required"
	[ -n "$ALIAS" ] || ALIAS=$HOST
	case $HOST$ALIAS in *[!A-Za-z0-9._:-]*) usage_die "--host and --host-alias may only contain letters, digits and . _ : -";; esac
	[ -n "$KH120" ] && [ -n "$KHV2" ] || usage_die "--known-hosts-120 and --known-hosts-v2 are required"
	[ "$KH120" != "$KHV2" ] || usage_die "the 1.2.0 and v2 known_hosts files must be different files (the host keys differ)"
	for f in "$KH120" "$KHV2"; do
		[ -f "$f" ] && [ -s "$f" ] || usage_die "pinned known_hosts file missing or empty: $f"
	done
	[ -n "$PRIVATE" ] || usage_die "--private-dir is required"
	[ -d "$PRIVATE" ] && [ -O "$PRIVATE" ] || usage_die "--private-dir must be a directory you own: $PRIVATE"
	[ "$(file_mode "$PRIVATE")" = 700 ] || usage_die "--private-dir must be mode 0700: $PRIVATE"
	PRIVATE=$(cd "$PRIVATE" && pwd)

	[ -f "$SELECT_SH" ] && [ -f "$FLASH_SH" ] || usage_die "cutover-boot-select.sh / cutover-flash.sh not found next to this script"
	BOOTCMD_1=$(sel BOOTCMD_1); BOOTARGS_1=$(sel BOOTARGS_1)
	BOOTCMD_2=$(sel BOOTCMD_2); BOOTARGS_2=$(sel BOOTARGS_2)
	[ -n "$BOOTCMD_1" ] && [ -n "$BOOTARGS_1" ] && [ -n "$BOOTCMD_2" ] && [ -n "$BOOTARGS_2" ] ||
		usage_die "cannot read the boot selectors from cutover-boot-select.sh"
	PART_BYTES=$(sed -n 's/^PART_BYTES=//p' "$FLASH_SH")
	is_uint "$PART_BYTES" || usage_die "cannot read PART_BYTES from cutover-flash.sh"
	LOCAL_SELECT_MD5=$(md5sum "$SELECT_SH" | awk '{print $1}')
	LOCAL_FLASH_MD5=$(md5sum "$FLASH_SH" | awk '{print $1}')

	if [ "$RESUME_IDX" -le 6 ]; then
		[ -n "$EXPECT_VERSION" ] || usage_die "--expect-version is required"
		[ -n "$MQTT_CFG" ] || usage_die "--mqtt-config is required (the acceptance needs live MQTT messages)"
		[ -f "$MQTT_CFG" ] || usage_die "--mqtt-config: not a file: $MQTT_CFG"
		no_group_other "$MQTT_CFG" || usage_die "--mqtt-config holds credentials and must be mode 0600: $MQTT_CFG"
		grep -Eq '^[[:space:]]*(-h|--host)[[:space:]]' "$MQTT_CFG" || usage_die "--mqtt-config has no '-h BROKER' line"
		grep -Eq '^[[:space:]]*(-t|--topic)[[:space:]]' "$MQTT_CFG" || usage_die "--mqtt-config has no '-t TOPIC' line"
		case $EXPECT_VERSION in *[!0-9A-Za-z._+-]*|'') usage_die "--expect-version has unexpected characters";; esac
	fi
	if [ "$RESUME_IDX" -le 7 ] && [ -z "$PASSWORD_CMD" ]; then
		usage_die "--password-cmd is required for G7 (use --resume-from=G8 to skip enrolment)"
	fi
	if [ "$RESUME_IDX" -le 4 ]; then
		if [ -n "$BUILD_DIR" ]; then
			[ -z "$IMAGE" ] || usage_die "use either --image or --build-dir, not both"
			[ -d "$BUILD_DIR" ] || usage_die "--build-dir: not a directory: $BUILD_DIR"
			IMAGE="$BUILD_DIR/ghm-slot1-full.bin"
		fi
		[ -n "$IMAGE" ] || usage_die "--image or --build-dir is required"
		[ -f "$IMAGE" ] || usage_die "image not found: $IMAGE"
		if [ -z "$BUILD_DIR" ] && [ -z "$IMG_MD5" ] && [ -z "$IMG_SHA" ]; then
			usage_die "--image needs --image-md5 and/or --image-sha256 from your build output"
		fi
		IMG_BASE=$(basename "$IMAGE")
		case $IMG_BASE in *[!A-Za-z0-9._-]*|'') usage_die "image file name may only contain letters, digits and . _ -";; esac
		verify_image_local
	fi
}

verify_image_local() { # sets IMG_MD5_ACT IMG_SHA_ACT; dies on any mismatch
	local size
	[ -f "$IMAGE" ] || die "image not found: $IMAGE"
	size=$(wc -c <"$IMAGE" | tr -d ' ')
	[ "$size" = "$PART_BYTES" ] || die "image is $size bytes, expected exactly $PART_BYTES"
	IMG_MD5_ACT=$(md5sum "$IMAGE" | awk '{print $1}')
	IMG_SHA_ACT=$(sha256sum "$IMAGE" | awk '{print $1}')
	if [ -n "$IMG_SHA" ] && [ "$IMG_SHA" != "$IMG_SHA_ACT" ]; then
		die "image sha256 $IMG_SHA_ACT does not equal the expected $IMG_SHA"
	fi
	if [ -n "$IMG_MD5" ] && [ "$IMG_MD5" != "$IMG_MD5_ACT" ]; then
		die "image md5 $IMG_MD5_ACT does not equal the expected $IMG_MD5"
	fi
}

# --- ssh / scp (the runbook's options; known_hosts is pinned and never written) -------------------
build_ssh_opts() {
	COMMON=(-F /dev/null -o BatchMode=yes -o ConnectTimeout=8 -o "HostName=$HOST" -o "HostKeyAlias=$ALIAS"
		-o GlobalKnownHostsFile=/dev/null -o StrictHostKeyChecking=yes -o UpdateHostKeys=no
		-o HostKeyAlgorithms=ssh-rsa -o KexAlgorithms=+diffie-hellman-group14-sha1
		-o PubkeyAcceptedAlgorithms=+ssh-rsa)
	V2OPTS=("${COMMON[@]}" -o "UserKnownHostsFile=$KHV2")
	LOPTS=("${COMMON[@]}" -o "UserKnownHostsFile=$KH120")
}

# rssh PIN CMD: run CMD on the device under the v2 or 120 host-key pin. Sets R_OUT, R_RC.
rssh() {
	local pin=$1 cmd=$2
	logonly "RUN: ssh pin=$pin: $cmd"
	if [ "$pin" = v2 ]; then
		R_OUT=$(ssh -T "${V2OPTS[@]}" "root@$ALIAS" "$cmd" </dev/null 2>"$WORK/stderr")
	else
		R_OUT=$(ssh -T "${LOPTS[@]}" "root@$ALIAS" "$cmd" </dev/null 2>"$WORK/stderr")
	fi
	R_RC=$?
	logonly "RC: $R_RC"
	[ -z "$R_OUT" ] || logonly "OUT: $(printf '%s' "$R_OUT" | head -40 | tr '\n' '|')"
	[ ! -s "$WORK/stderr" ] || logonly "ERR: $(head -3 "$WORK/stderr" | tr '\n' '|')"
	return 0
}

# push_files PIN FILE...: scp -O the files into /tmp on the device.
push_files() {
	local pin=$1; shift
	local -a o
	if [ "$pin" = v2 ]; then o=("${V2OPTS[@]}"); else o=("${LOPTS[@]}"); fi
	logonly "RUN: scp -O pin=$pin $* -> /tmp/"
	scp -O "${o[@]}" "$@" "root@$ALIAS:/tmp/" </dev/null >"$WORK/scp.out" 2>&1
	local rc=$?
	logonly "RC: $rc $(head -3 "$WORK/scp.out" | tr '\n' '|')"
	return $rc
}

sect() { printf '%s\n' "$1" | awk -v s="@@$2" '$0==s{f=1;next} /^@@/{f=0} f'; }
bootenv_is() { # bootenv_is OUTPUT 1|2: bootcmd and bootargs equal the slot-N selectors exactly
	local c a wc wa
	c=$(printf '%s\n' "$1" | sed -n 's/^bootcmd=//p')
	a=$(printf '%s\n' "$1" | sed -n 's/^bootargs=//p')
	if [ "$2" = 1 ]; then wc=$BOOTCMD_1; wa=$BOOTARGS_1; else wc=$BOOTCMD_2; wa=$BOOTARGS_2; fi
	[ "$c" = "$wc" ] && [ "$a" = "$wa" ]
}

# --- remote command strings (printed in the plan, run verbatim, matched by the test fake) ----------
R_STATE='cat /etc/gh/trial-state'
R_FWENV='fw_printenv bootcmd bootargs'
R_BOOTID='cat /proc/sys/kernel/random/boot_id'
R_UPTIME='cat /proc/uptime'
R_COMMIT='/usr/bin/gh_trial_commit.sh'
R_IDENT='goheishamon-manager identity'
R_MTD2='dd if=/dev/mtd2 bs=65536 2>/dev/null | md5sum; fw_printenv bootcmd'
R_SEL2="sh /tmp/cutover-boot-select.sh slot2 && $R_FWENV"
R_SEL1="sh /tmp/cutover-boot-select.sh slot1 && $R_FWENV"
R_MD5S='md5sum /tmp/cutover-boot-select.sh'

read -r -d '' R_PREFLIGHT <<'EOF' || true
echo @@bootenv; fw_printenv bootcmd bootargs
echo @@cmdline; cat /proc/cmdline
echo @@mtd; cat /proc/mtd
echo @@hostname; cat /proc/sys/kernel/hostname
echo @@carrier; cat /sys/class/net/wlan0/carrier
echo @@pid; pidof goheishamon
echo @@broker; netstat -tn | grep :@PORT@
echo @@tmp; df -k /tmp | tail -1
echo @@end
EOF

read -r -d '' R_ACCEPT <<'EOF' || true
echo @@cmdline; cat /proc/cmdline
echo @@trial; printf "state=%s window=%s\n" "$(cat /etc/gh/trial-state)" "$(cat /etc/gh/trial-window)"
echo @@wlan; printf "carrier=%s\n" "$(cat /sys/class/net/wlan0/carrier)"; ip -4 addr show wlan0 | grep inet
echo @@hostname; cat /proc/sys/kernel/hostname
echo @@pid; pidof goheishamon
echo @@version; /usr/bin/goheishamon --version
echo @@broker; netstat -tn | grep :@PORT@
echo @@manager
for d in /proc/[0-9]*; do
 c=$(tr '\0' ' ' <"$d/cmdline" 2>/dev/null)
 case "$c" in *goheishamon-manage[r]*[s]erve*) printf 'pid=%s %s\n' "${d#/proc/}" "$(grep '^Uid:' "$d/status")";; esac
done
echo @@end
EOF

fill_commands() {
	R_PREFLIGHT=${R_PREFLIGHT//@PORT@/$BROKER_PORT}
	R_ACCEPT=${R_ACCEPT//@PORT@/$BROKER_PORT}
	R_G3="sh /tmp/cutover-flash.sh /tmp/${IMG_BASE:-ghm-slot1-full.bin} ${IMG_MD5_ACT:-<md5 of the image>}"
	R_G3_MD5S="md5sum /tmp/cutover-flash.sh /tmp/cutover-boot-select.sh /tmp/${IMG_BASE:-ghm-slot1-full.bin}"
}

# --- timing helpers ---------------------------------------------------------------------------------
window_str() {
	local el
	if [ -n "$T0" ]; then
		el=$(( $(now) - T0 ))
		printf '[T+%ss | commit deadline in %ss | auto-revert in %ss]' "$el" "$(( COMMIT_DEADLINE - el ))" "$(( TRIAL_WINDOW - el ))"
	else
		printf '[%s]' "$(date +%H:%M:%S)"
	fi
}
tick() {
	logonly "TICK: $*"
	if [ -t 1 ]; then printf '\r\033[K%s %s' "$(window_str)" "$*"; else printf '%s %s\n' "$(window_str)" "$*"; fi
}
tick_end() { if [ -t 1 ]; then printf '\n'; fi; }

# poll TIMEOUT INTERVAL LABEL cmd...: run cmd until it succeeds or TIMEOUT seconds pass.
poll() {
	local timeout=$1 interval=$2 label=$3 start el; shift 3
	start=$(now)
	while :; do
		if "$@"; then tick_end; return 0; fi
		el=$(( $(now) - start ))
		if [ "$el" -ge "$timeout" ]; then tick_end; return 1; fi
		tick "waiting for $label (${el}s of ${timeout}s)"
		sleep "$interval"
	done
}

state_set() {
	local k=$1 v=$2
	{ grep -v "^$k=" "$STATE" 2>/dev/null; printf '%s=%s\n' "$k" "$v"; } >"$STATE.tmp" && mv -f "$STATE.tmp" "$STATE"
}
state_get() { sed -n "s/^$1=//p" "$STATE" 2>/dev/null | tail -1; }

# --- result rows (preflight and acceptance) ----------------------------------------------------------
ROWS=(); ROW_FAIL=0
row_reset() { ROWS=(); ROW_FAIL=0; }
row() { # row NAME ok|fail DETAIL
	if [ "$2" = ok ]; then ROWS+=("  PASS  $1: $3"); else ROWS+=("  FAIL  $1: $3"); ROW_FAIL=$((ROW_FAIL + 1)); fi
}
rows_print() { local r; for r in "${ROWS[@]}"; do say "$r"; done; }
rows_failed_names() { local r out=""; for r in "${ROWS[@]}"; do case $r in '  FAIL  '*) r=${r#  FAIL  }; out="$out ${r%%:*},";; esac; done; printf '%s' "${out%,}"; }

# version_ok TEXT: some whitespace-separated token equals EXPECT_VERSION (optional leading v).
version_ok() {
	local t
	for t in $1; do
		t=${t#v}
		[ "$t" = "$EXPECT_VERSION" ] && return 0
	done
	return 1
}

# --- checks ------------------------------------------------------------------------------------------------
preflight_once() { # 1.2.0 side, read-only
	local o hn av mtd2 mtd3
	row_reset
	rssh 120 "$R_PREFLIGHT"; o=$R_OUT
	if ! printf '%s\n' "$o" | grep -qx '@@end'; then
		row ssh fail "no complete answer from the device under the 1.2.0 pin (rc=$R_RC)"
		return 1
	fi
	row ssh ok "answered under the pinned 1.2.0 host key"
	if bootenv_is "$(sect "$o" bootenv)" 2; then row boot-env ok "slot-2 selectors, exact"; else row boot-env fail "bootcmd/bootargs are not the slot-2 selectors"; fi
	if sect "$o" cmdline | grep -qF '6464k(rootfs1),6464k(rootfs),'; then row cmdline ok "kernel booted with rootfs1,rootfs naming"; else row cmdline fail "cmdline does not show the 1.2.0 partition names"; fi
	mtd2=$(sect "$o" mtd | awk '$1=="mtd2:"{print $4}'); mtd3=$(sect "$o" mtd | awk '$1=="mtd3:"{print $4}')
	if [ "$mtd2" = '"rootfs1"' ] && [ "$mtd3" = '"rootfs"' ]; then row mtd ok "mtd2=rootfs1 (inactive), mtd3=rootfs"; else row mtd fail "mtd2=$mtd2 mtd3=$mtd3, expected rootfs1 and rootfs"; fi
	hn=$(sect "$o" hostname | head -1)
	if [ -z "$EXPECT_HOSTNAME" ]; then row hostname ok "$hn (not checked: no --expect-hostname)"
	elif [ "$hn" = "$EXPECT_HOSTNAME" ]; then row hostname ok "$hn"; else row hostname fail "got '$hn', expected '$EXPECT_HOSTNAME'"; fi
	if [ "$(sect "$o" carrier | head -1)" = 1 ]; then row wlan0 ok "carrier 1"; else row wlan0 fail "wlan0 carrier is not 1"; fi
	if sect "$o" pid | grep -q '[0-9]'; then row collector ok "goheishamon running"; else row collector fail "goheishamon is not running"; fi
	if sect "$o" broker | grep -q 'ESTABLISHED'; then row broker ok "port $BROKER_PORT ESTABLISHED"; else row broker fail "no ESTABLISHED connection on port $BROKER_PORT"; fi
	av=$(sect "$o" tmp | awk '{for(i=1;i<=NF;i++) if($i ~ /%$/){print $(i-1); exit}}')
	if is_uint "${av:-x}" && [ "$av" -ge "$MIN_TMP_KIB" ]; then row tmp ok "${av} KiB free"; else row tmp fail "/tmp has '${av:-?}' KiB free, need $MIN_TMP_KIB"; fi
	[ "$ROW_FAIL" -eq 0 ]
}

mqtt_check() { # sets MQTT_DETAIL; 0 when MQTT_N fresh (non-retained) messages arrived
	local w=$MQTT_TIMEOUT rem out rc n
	if [ -n "$T0" ]; then
		rem=$(( COMMIT_DEADLINE - ($(now) - T0) ))
		[ "$rem" -ge 1 ] || { MQTT_DETAIL="no time left before the commit deadline"; return 1; }
		[ "$rem" -lt "$w" ] && w=$rem
	fi
	[ "$w" -ge 1 ] || w=1
	logonly "RUN: mosquitto_sub -o <mqtt-config> -R -C $MQTT_N -W $w -F %t"
	out=$(mosquitto_sub -o "$MQTT_CFG" -R -C "$MQTT_N" -W "$w" -F '%t' </dev/null 2>"$WORK/mqtt.err"); rc=$?
	n=$(printf '%s\n' "$out" | grep -c .)
	[ ! -s "$WORK/mqtt.err" ] || logonly "ERR: $(head -3 "$WORK/mqtt.err" | tr '\n' '|')"
	logonly "RC: $rc; non-retained messages: $n; topics: $(printf '%s\n' "$out" | sort -u | head -3 | tr '\n' ' ')"
	if [ "$n" -ge "$MQTT_N" ]; then
		MQTT_DETAIL="$n live (non-retained) messages from the broker, seen from this host"
		return 0
	fi
	MQTT_DETAIL="only $n of $MQTT_N live messages within ${w}s (mosquitto_sub rc=$rc)"
	return 1
}

tls_probe() { # sets TLS_FP; 0 when the manager port completes a TLS handshake and shows a certificate
	local out fp
	TLS_FP=""
	logonly "RUN: openssl s_client -connect $HOST:$MGR_PORT"
	out=$(tmo 20 openssl s_client -connect "$HOST:$MGR_PORT" </dev/null 2>&1)
	printf '%s\n' "$out" | grep -q 'BEGIN CERTIFICATE' || return 1
	printf '%s\n' "$out" | grep -q 'SSL handshake has read' || return 1
	fp=$(printf '%s\n' "$out" | openssl x509 -noout -fingerprint -sha256 2>/dev/null | sed -n 's/^.*Fingerprint=//p')
	[ -n "$fp" ] || return 1
	TLS_FP=$fp
	logonly "TLS fingerprint: $fp"
	return 0
}

acceptance_once() { # v2 side in the trial window; read-only; sets ROWS
	local o st hn cl ver mu cheap
	row_reset
	rssh v2 "$R_ACCEPT"; o=$R_OUT
	if ! printf '%s\n' "$o" | grep -qx '@@end'; then
		row ssh fail "no complete answer under the pinned v2 host key (rc=$R_RC)"
		row mqtt fail "skipped: device not answering"
		row tls fail "skipped: device not answering"
		return 1
	fi
	row ssh ok "answered under the pinned v2 host key"
	cl=$(sect "$o" cmdline)
	if printf '%s' "$cl" | grep -qF '6464k(rootfs),6464k(rootfs2),' && ! printf '%s' "$cl" | grep -qF '(rootfs1)'; then
		row side-1 ok "cmdline names the side-1 partitions (rootfs, rootfs2)"
	else
		row side-1 fail "cmdline does not name the side-1 partitions"
	fi
	st=$(sect "$o" trial | head -1)
	if [ "$st" = "state=trial window=$TRIAL_WINDOW" ]; then row trial-state ok "$st"; else row trial-state fail "got '$st', expected 'state=trial window=$TRIAL_WINDOW'"; fi
	if [ "$(sect "$o" wlan | sed -n 1p)" = carrier=1 ] && sect "$o" wlan | grep -q 'inet '; then row wlan0 ok "carrier 1 and an IPv4 address"; else row wlan0 fail "wlan0 has no carrier or no address"; fi
	hn=$(sect "$o" hostname | head -1)
	if [ -z "$EXPECT_HOSTNAME" ]; then row hostname ok "$hn (not checked: no --expect-hostname)"
	elif [ "$hn" = "$EXPECT_HOSTNAME" ]; then row hostname ok "$hn"; else row hostname fail "got '$hn', expected '$EXPECT_HOSTNAME'"; fi
	ver=$(sect "$o" version)
	if sect "$o" pid | grep -q '[0-9]' && version_ok "$ver"; then
		row collector-version ok "running, reports $EXPECT_VERSION"
	else
		row collector-version fail "not running or version differs (reports: $(printf '%s' "$ver" | head -1)), expected $EXPECT_VERSION"
	fi
	if sect "$o" broker | grep -q 'ESTABLISHED'; then row broker ok "port $BROKER_PORT ESTABLISHED"; else row broker fail "no ESTABLISHED connection on port $BROKER_PORT"; fi
	mu=$(sect "$o" manager)
	if [ -n "$mu" ] && printf '%s\n' "$mu" | awk -v u="$MGR_UID" 'BEGIN{ok=1} !($3==u && $4==u){ok=0} END{exit !ok}'; then
		row manager-uid ok "manager serve process runs as uid $MGR_UID"
	else
		row manager-uid fail "manager serve process missing or not uid $MGR_UID"
	fi
	cheap=$ROW_FAIL
	if [ "$cheap" -ne 0 ]; then
		row mqtt fail "skipped until the checks above pass"
		row tls fail "skipped until the checks above pass"
		return 1
	fi
	if mqtt_check; then row mqtt ok "$MQTT_DETAIL"; else row mqtt fail "$MQTT_DETAIL"; fi
	if tls_probe; then row tls ok "TLS handshake on port $MGR_PORT, certificate sha256 $TLS_FP"; else row tls fail "no TLS handshake on port $MGR_PORT"; fi
	[ "$ROW_FAIL" -eq 0 ]
}

# run_acceptance: repeat until green or the commit deadline. 0 green in time; 1 otherwise.
run_acceptance() {
	local el
	ACC_OK=0
	while :; do
		if acceptance_once; then
			el=$(( $(now) - T0 ))
			if [ "$el" -lt "$COMMIT_DEADLINE" ]; then
				tick_end; rows_print
				ACC_OK=1; ACC_AT=$(now)
				say "ACCEPTANCE GREEN at T+${el}s ($(( COMMIT_DEADLINE - el ))s before the commit deadline)."
				return 0
			fi
			tick_end; rows_print
			say "Acceptance went green only at T+${el}s, after the commit deadline (T+${COMMIT_DEADLINE}s)."
			return 1
		fi
		el=$(( $(now) - T0 ))
		if [ "$el" -ge "$COMMIT_DEADLINE" ]; then
			tick_end; rows_print
			say "ACCEPTANCE NOT GREEN by the commit deadline (T+${COMMIT_DEADLINE}s). Failing:$(rows_failed_names)"
			return 1
		fi
		tick "acceptance not green yet; failing:$(rows_failed_names)"
		sleep 5
	done
}

refuse_commit() { # explain; exit 3
	say ""
	say "NOT COMMITTING. $1"
	say "The trial gate is one-shot. At about T+${TRIAL_WINDOW}s it writes the captured 1.2.0 environment and reboots"
	say "into 1.2.0 by itself; nothing here needs to be undone. Next:"
	say "  1. Wait about 3 minutes after T+${TRIAL_WINDOW}s, then confirm 1.2.0 is back:"
	say "       ssh (1.2.0 pin) 'fw_printenv bootcmd bootargs; cat /proc/cmdline'   (slot-2 selectors, rootfs1/rootfs)"
	say "  2. Diagnose offline (read-only): scripts/cutover-diagnose.sh, run on the device if it is reachable."
	say "  3. A retry needs a reflash: fix the cause, then run this script with --resume-from=G3."
	say "  If 1.2.0 does not return 5 minutes after T+${TRIAL_WINDOW}s: UART contingency (docs/cz-taw1b-base-update.md, abort table)."
	logonly "COMMIT REFUSED: $1"
	exit 3
}

# --- confirmation ------------------------------------------------------------------------------------------
confirm() { # confirm Gn
	local g=$1 idx ans
	idx=${g#G}
	if [ "$idx" -le "$YES_IDX" ]; then
		say "  [pre-approved by --yes-through=$YES_THROUGH] proceeding with $g"
		return 0
	fi
	say ""
	say "  $g changes the device state. Nothing has been changed yet."
	printf '  To proceed, type %s (anything else stops here): ' "$g"
	logonly "PROMPT: waiting for typed $g"
	if ! IFS= read -r ans; then
		printf '\n'
		die "no confirmation received for $g (stdin closed or Ctrl-D); nothing was changed by $g"
	fi
	logonly "CONFIRM: operator typed '$ans'"
	[ "$ans" = "$g" ] || die "'$ans' is not '$g'; stopped before $g, nothing was changed by it"
}

banner() { say ""; say "================================================================================"; say "$1"; say "================================================================================"; CUR_GATE=${1%% *}; }

# =============================================================================================================
# Plans (print only). Used by --dry-run and printed before each gate runs.
# =============================================================================================================
indent() { sed 's/^/        /'; }

print_prelude() {
	P "SSH set-up (identical to the runbook; known_hosts is pinned, read-only and never written):"
	P "  common=($(printf '%q ' "${COMMON[@]}" | sed 's/ $//'))"
	P "  v2opts=(\"\${common[@]}\" -o UserKnownHostsFile=$KHV2)"
	P "  lopts=(\"\${common[@]}\" -o UserKnownHostsFile=$KH120)"
	P "  v2ssh() { ssh -T \"\${v2opts[@]}\" root@$ALIAS \"\$@\"; }      # pin: v2 host key"
	P "  lssh()  { ssh -T \"\${lopts[@]}\"  root@$ALIAS \"\$@\"; }      # pin: 1.2.0 host key"
	P "  scp -O ...   (legacy SCP protocol; the device serves no SFTP)"
}

plan_via_legacy_G1() {
	P "G1  select the 1.2.0 side"
	P "    where: v2 (pin v2), committed; the trial gate is not involved"
	P "    changes: bootcmd and bootargs only. No reboot."
	P "    pre-check (read-only):  v2ssh '$R_STATE'            expect: committed"
	P "    1. scp -O \"\${v2opts[@]}\" $SELECT_SH root@$ALIAS:/tmp/"
	P "    2. v2ssh '$R_MD5S'        expect md5 ${LOCAL_SELECT_MD5} (the local file)"
	P "    3. v2ssh '$R_SEL2'"
	P "    expect: bootcmd=$BOOTCMD_2"
	P "            bootargs equal to the slot-2 selector, read back exactly (names rootfs1, rootfs)"
	P "    on a mismatch: stop; v2 is still the boot side. Never edit the environment by hand."
}
plan_via_legacy_G2() {
	P "G2  reboot to 1.2.0"
	P "    pre-check (read-only):  v2ssh '$R_FWENV'    expect: the slot-2 selectors"
	P "    1. v2ssh reboot"
	P "    2. poll lssh until the 1.2.0 host key answers (about 30 s; give up after 240 s)"
	P "    3. preflight, read-only, under the 1.2.0 pin (retried until green, up to 240 s):"
	printf '%s\n' "$R_PREFLIGHT" | indent
	P "    expect: slot-2 selectors; mtd2=rootfs1 (inactive) and mtd3=rootfs; cmdline rootfs1,rootfs;"
	P "            ${EXPECT_HOSTNAME:+hostname $EXPECT_HOSTNAME; }wlan0 carrier 1; goheishamon running; broker ESTABLISHED on :$BROKER_PORT; >= $MIN_TMP_KIB KiB free in /tmp"
}
plan_via_legacy_G3() {
	P "G3  write slot 1 (rootfs1, mtd2) from 1.2.0"
	P "    image: ${IMAGE:-<--image/--build-dir>}   md5 ${IMG_MD5_ACT:-?}   sha256 ${IMG_SHA_ACT:-?}"
	P "    pre-check (read-only): the 1.2.0 preflight above is green; the image is exactly $PART_BYTES bytes and its"
	P "    sha256/md5 equal the values you gave (or are shown here for you to compare with the build output)"
	P "    1. scp -O \"\${lopts[@]}\" ${IMAGE:-IMG} $FLASH_SH $SELECT_SH root@$ALIAS:/tmp/"
	P "    2. lssh '$R_G3_MD5S'"
	P "       expect: the three md5 sums equal the local files"
	P "    3. lssh '$R_G3'"
	P "       (cutover-flash.sh: checks size, md5 and that bootcmd is the slot-2 selector, then mtd write + mtd verify on rootfs1 only)"
	P "    4. lssh '$R_MTD2'"
	P "       expect: the md5 equals ${IMG_MD5_ACT:-the image md5}; bootcmd still $BOOTCMD_2"
	P "    on any failure: stop. The environment is untouched (slot 2 still boots); G3 can be repeated."
}
plan_via_legacy_G4() {
	P "G4  select slot 1"
	P "    pre-check (read-only): lssh '$R_MTD2'   expect md5 ${IMG_MD5_ACT:-the image md5}"
	P "    1. scp -O \"\${lopts[@]}\" $SELECT_SH root@$ALIAS:/tmp/   then   lssh '$R_MD5S'   expect ${LOCAL_SELECT_MD5}"
	P "    2. lssh '$R_SEL1'"
	P "    expect: bootcmd=$BOOTCMD_1"
	P "            bootargs equal to the slot-1 selector, read back exactly (names rootfs, rootfs2)"
}
plan_via_legacy_G5() {
	P "G5  reboot into v2: T0, the ${TRIAL_WINDOW} s trial window starts"
	P "    pre-check (read-only):  lssh '$R_FWENV'    expect: the slot-1 selectors"
	P "    1. record T0; lssh reboot"
	P "    2. poll v2ssh until the v2 host key answers (about T+60 s), live countdown against the ${COMMIT_DEADLINE} s commit deadline"
	P "    3. acceptance, retried until green or T+${COMMIT_DEADLINE}s, all read-only:"
	printf '%s\n' "$R_ACCEPT" | indent
	P "       and from this host:"
	P "         mosquitto_sub -o <mqtt-config, never printed> -R -C $MQTT_N -W $MQTT_TIMEOUT -F '%t'   expect $MQTT_N live non-retained messages"
	P "         openssl s_client -connect $HOST:$MGR_PORT | openssl x509 -noout -fingerprint -sha256  expect a handshake; fingerprint recorded"
	P "    expect: cmdline names rootfs,rootfs2 (side 1); state=trial window=$TRIAL_WINDOW; wlan0 carrier and address;"
	P "            ${EXPECT_HOSTNAME:+hostname $EXPECT_HOSTNAME; }goheishamon running and reporting version $EXPECT_VERSION; broker ESTABLISHED;"
	P "            live MQTT messages seen here; manager serve process uid $MGR_UID; TLS handshake on $MGR_PORT"
	P "    if any check fails: nothing is committed; the gate reverts to 1.2.0 at about T+${TRIAL_WINDOW}s on its own"
}
plan_via_legacy_G6() {
	P "G6  commit the trial (one-shot; only if the acceptance above is green, before T+${COMMIT_DEADLINE}s)"
	P "    pre-check: the acceptance is green (re-run now if this gate is the resume point or it is older than 30 s)"
	P "    1. v2ssh '$R_COMMIT'"
	P "    2. v2ssh '$R_STATE'      expect: committed"
	P "    refused (exit 3) if any check is red or T+${COMMIT_DEADLINE}s has passed: the gate then reverts to 1.2.0 and a retry needs a reflash"
}
plan_via_legacy_G7() {
	P "G7  enrol again (the TLS identity and the web password are new after a reflash)"
	P "    pre-check (read-only):  v2ssh '$R_STATE'    expect: committed"
	P "    1. <password command> | v2ssh ghm-enroll       (stdin only; 12 to 128 bytes, first line used; never in argv or the log)"
	P "    2. v2ssh '$R_IDENT'      (the new certificate fingerprint)"
	P "    then trust the new certificate in the browser by the steps in docs/cz-taw1b-management-access.md; do not click through a warning"
}
plan_via_legacy_G8() {
	P "G8  proof reboot"
	P "    pre-check (read-only): v2ssh '$R_STATE' = committed; slot-1 selectors; TLS fingerprint recorded BEFORE the reboot"
	P "    1. v2ssh '$R_BOOTID'   (so the reboot can be proven), then v2ssh reboot"
	P "    2. poll until SSH, HTTPS and the broker are back (about 40 to 50 s; give up after 240 s)"
	P "    expect: new boot id; state=committed; slot-1 selectors exact; broker ESTABLISHED; the SAME TLS fingerprint"
}

print_plan() {
	local g idx
	say "PLAN (mode $MODE): gates ${RESUME_FROM} to G8"
	for g in "${GATES[@]}"; do
		idx=${g#G}
		[ "$idx" -ge "$RESUME_IDX" ] || continue
		say ""
		if [ "$idx" -le "$YES_IDX" ]; then say "--- $g: pre-approved by --yes-through=$YES_THROUGH"; else say "--- $g: stops for a typed '$g'"; fi
		"plan_${MODE_FN}_$g"
	done
}

# =============================================================================================================
# Gates (mode via-legacy)
# =============================================================================================================
need_v2_up() { # need_v2_up: abort unless the v2 pin answers
	rssh v2 true
	[ "$R_RC" -eq 0 ] || die "the device does not answer under the pinned v2 host key (rc=$R_RC). Is it up on v2? Check the pinned known_hosts_v2, then retry (--resume-from=$CUR_GATE)."
}
need_120_up() {
	rssh 120 true
	[ "$R_RC" -eq 0 ] || die "the device does not answer under the pinned 1.2.0 host key (rc=$R_RC). Is it up on 1.2.0? Retry with --resume-from=$CUR_GATE."
}
v2_answers() { rssh v2 true; [ "$R_RC" -eq 0 ]; }
l_answers() { rssh 120 true; [ "$R_RC" -eq 0 ]; }

# check_push_md5 PIN: after push_files, device md5 of the named files must equal the local files.
check_md5_list() { # check_md5_list "<md5sum output>" file...: every listed local file must match
	local f want got
	for f in "$@"; do
		want=$(md5sum "$f" | awk '{print $1}')
		got=$(printf '%s\n' "$R_OUT" | awk -v p="/tmp/$(basename "$f")" '$2==p{print $1}')
		[ "$got" = "$want" ] || die "md5 of /tmp/$(basename "$f") on the device is '${got:-missing}', local is $want. Nothing was run. Retry the gate."
	done
}

gate_via_legacy_G1() {
	banner "G1  select the 1.2.0 side"
	plan_via_legacy_G1
	step "pre-check on v2" "copy cutover-boot-select.sh and select slot 2"
	need_v2_up
	rssh v2 "$R_STATE"
	[ "$R_OUT" = committed ] || die "G1 expects v2 to be committed; /etc/gh/trial-state is '$R_OUT'"
	say "  pre-check OK: v2 answers under its pin and is committed."
	confirm G1
	step "copy cutover-boot-select.sh to the device" "verify its md5, then run it with slot2"
	push_files v2 "$SELECT_SH" || die "scp of cutover-boot-select.sh failed; nothing was run"
	step "verify the md5 of the copied script" "run it with slot2"
	rssh v2 "$R_MD5S"; check_md5_list "$SELECT_SH"
	say "  md5 of the copied script equals the local file ($LOCAL_SELECT_MD5)."
	step "select slot 2 (writes bootcmd then bootargs, reads both back)" "G2: reboot to 1.2.0"
	rssh v2 "$R_SEL2"
	if [ "$R_RC" -ne 0 ] || ! bootenv_is "$R_OUT" 2; then
		say "$R_OUT"
		die "G1 readback mismatch or script failure (rc=$R_RC). Stopped. v2 is still the boot side if the script refused before writing; do not edit the environment by hand, rerun G1."
	fi
	say "  readback OK: bootcmd=$BOOTCMD_2 and the slot-2 bootargs, exact."
	state_set LAST_GATE G1
}

gate_via_legacy_G2() {
	banner "G2  reboot to 1.2.0"
	plan_via_legacy_G2
	step "pre-check on v2" "reboot, then wait for 1.2.0"
	need_v2_up
	rssh v2 "$R_FWENV"
	bootenv_is "$R_OUT" 2 || die "the boot environment is not the slot-2 selectors; rerun G1 first"
	say "  pre-check OK: the slot-2 selectors are in place."
	confirm G2
	step "issuing the reboot" "wait for the 1.2.0 host key"
	rssh v2 reboot
	REBOOT_ISSUED=1
	step "waiting for 1.2.0 to answer under its pinned host key" "preflight"
	poll 240 5 "1.2.0 SSH (pinned 1.2.0 host key)" l_answers || die "1.2.0 did not answer within 240 s. Wait 5 minutes; if still absent: UART contingency (select slot 1; the previous v2 is intact there)."
	say "  1.2.0 answers."
	step "preflight on the 1.2.0 side" "G3: write slot 1"
	poll 240 10 "preflight (broker needs 60 to 90 s)" preflight_once || { tick_end; rows_print; die "preflight is not green. Fix it or stop; do not flash with a broken 1.2.0 side."; }
	rows_print
	say "  PREFLIGHT GREEN."
	PREFLIGHT_DONE=1
	state_set LAST_GATE G2
}

gate_via_legacy_G3() {
	banner "G3  write slot 1"
	plan_via_legacy_G3
	step "pre-check on 1.2.0" "copy the image and scripts"
	verify_image_local
	say "  image: $PART_BYTES bytes, md5 $IMG_MD5_ACT, sha256 $IMG_SHA_ACT"
	if [ -z "$IMG_SHA" ] && [ -z "$IMG_MD5" ]; then
		say "  NOTE: no expected hashes given (--build-dir): compare these with the output of build-slot1-image.sh before you confirm."
	fi
	need_120_up
	if [ "${PREFLIGHT_DONE:-0}" != 1 ]; then
		poll 60 10 "preflight" preflight_once || { tick_end; rows_print; die "preflight is not green on the 1.2.0 side; not flashing."; }
		rows_print
	fi
	say "  pre-check OK."
	confirm G3
	step "copying the image and both scripts to /tmp on the device" "verify their md5 sums"
	push_files 120 "$IMAGE" "$FLASH_SH" "$SELECT_SH" || die "scp failed; nothing was written to flash"
	step "verifying md5 sums on the device" "run cutover-flash.sh"
	rssh 120 "$R_G3_MD5S"
	check_md5_list "$FLASH_SH" "$SELECT_SH" "$IMAGE"
	say "  md5 of the image and both scripts on the device equal the local files."
	step "cutover-flash.sh: mtd write and mtd verify on rootfs1 (takes a while)" "independent readback md5"
	rssh 120 "$R_G3"
	say "$R_OUT"
	[ "$R_RC" -eq 0 ] || die "cutover-flash.sh failed (rc=$R_RC). The environment is untouched (slot 2 boots); G3 can be repeated."
	step "independent readback of mtd2" "G4: select slot 1"
	rssh 120 "$R_MTD2"
	local got
	got=$(printf '%s\n' "$R_OUT" | head -1 | awk '{print $1}')
	if [ "$got" != "$IMG_MD5_ACT" ]; then
		die "READBACK MISMATCH: dd|md5sum of mtd2 is '${got:-none}', the image is $IMG_MD5_ACT. Stopped. Slot 2 is still the boot side; G3 can be repeated."
	fi
	printf '%s\n' "$R_OUT" | grep -qx "bootcmd=$BOOTCMD_2" || die "bootcmd is no longer the slot-2 selector after the flash; stop and inspect"
	say "  readback OK: mtd2 md5 equals the image ($IMG_MD5_ACT); bootcmd still the slot-2 selector."
	state_set LAST_GATE G3
}

gate_via_legacy_G4() {
	banner "G4  select slot 1"
	plan_via_legacy_G4
	step "pre-check on 1.2.0: slot 1 content" "copy the select script and select slot 1"
	need_120_up
	rssh 120 "$R_MTD2"
	local got
	got=$(printf '%s\n' "$R_OUT" | head -1 | awk '{print $1}')
	[ "$got" = "$IMG_MD5_ACT" ] || die "mtd2 does not hold the image (md5 '${got:-none}' vs $IMG_MD5_ACT); rerun G3"
	say "  pre-check OK: mtd2 md5 equals the image."
	confirm G4
	step "copying cutover-boot-select.sh" "verify md5, select slot 1"
	push_files 120 "$SELECT_SH" || die "scp failed; nothing was run"
	rssh 120 "$R_MD5S"; check_md5_list "$SELECT_SH"
	say "  md5 of the copied script equals the local file."
	step "select slot 1 (writes bootcmd then bootargs, reads both back)" "G5: reboot into v2 (T0)"
	rssh 120 "$R_SEL1"
	if [ "$R_RC" -ne 0 ] || ! bootenv_is "$R_OUT" 1; then
		say "$R_OUT"
		die "G4 readback mismatch or script failure (rc=$R_RC). Stopped. Do not reboot; do not edit the environment by hand; rerun G4."
	fi
	say "  readback OK: bootcmd=$BOOTCMD_1 and the slot-1 bootargs, exact."
	state_set LAST_GATE G4
}

gate_via_legacy_G5() {
	banner "G5  reboot into v2 (T0)"
	plan_via_legacy_G5
	step "pre-check on 1.2.0" "reboot"
	need_120_up
	rssh 120 "$R_FWENV"
	bootenv_is "$R_OUT" 1 || die "the boot environment is not the slot-1 selectors; rerun G4 first"
	say "  pre-check OK: the slot-1 selectors are in place."
	say "  Time rule: the trial window is ${TRIAL_WINDOW}s from the reboot; this script commits only before T+${COMMIT_DEADLINE}s."
	confirm G5
	T0=$(now)
	state_set T0 "$T0"
	say "  T0 = $(date -u -d "@$T0" +%H:%M:%SZ 2>/dev/null || echo "$T0") (recorded in the state file)."
	step "issuing the reboot (T0)" "wait for v2, then acceptance"
	rssh 120 reboot
	REBOOT_ISSUED=1
	step "waiting for v2 to answer under its pinned host key" "acceptance checks"
	poll "$(( COMMIT_DEADLINE - ($(now) - T0) ))" 5 "v2 SSH (pinned v2 host key)" v2_answers ||
		refuse_commit "v2 did not answer before the commit deadline (T+${COMMIT_DEADLINE}s)."
	say "  v2 answers at T+$(( $(now) - T0 ))s."
	step "acceptance checks (read-only)" "G6: commit"
	if ! run_acceptance; then
		refuse_commit "The acceptance checks are not all green in time, so the trial is left to expire."
	fi
	state_set LAST_GATE G5
}

derive_t0() { # G6 resume: find T0 from the state file, checked against the device uptime
	local up t_up t_state
	rssh v2 "$R_UPTIME"
	up=$(printf '%s' "$R_OUT" | awk '{printf "%d", $1}')
	is_uint "${up:-x}" || die "cannot read /proc/uptime from the device; cannot establish the trial window"
	t_up=$(( $(now) - up - UID_MARGIN ))
	t_state=$(state_get T0)
	if is_uint "${t_state:-x}" && [ "$t_state" -ge $(( t_up - 120 )) ] && [ "$t_state" -le $(( t_up + 120 )) ]; then
		T0=$t_state
		say "  T0 taken from the state file (consistent with the device uptime)."
	else
		T0=$t_up
		say "  T0 derived from the device uptime (${up}s) minus a ${UID_MARGIN}s margin: no usable state file."
	fi
}

gate_via_legacy_G6() {
	banner "G6  commit the trial"
	plan_via_legacy_G6
	local el
	step "pre-check on v2" "acceptance, then commit"
	need_v2_up
	if [ -z "$T0" ]; then derive_t0; fi
	el=$(( $(now) - T0 ))
	[ "$el" -lt "$COMMIT_DEADLINE" ] || refuse_commit "T+${el}s is past the commit deadline (T+${COMMIT_DEADLINE}s)."
	rssh v2 "$R_STATE"
	[ "$R_OUT" = trial ] || die "trial-state is '$R_OUT', not 'trial': there is nothing to commit (already committed, or reverted)."
	if [ "$ACC_OK" != 1 ]; then
		step "acceptance checks (read-only)" "commit"
		run_acceptance || refuse_commit "The acceptance checks are not all green in time."
	fi
	say "  $(window_str) acceptance is green."
	confirm G6
	step "re-checking the deadline before the commit" "commit"
	el=$(( $(now) - T0 ))
	[ "$el" -lt "$COMMIT_DEADLINE" ] || refuse_commit "T+${el}s is past the commit deadline (T+${COMMIT_DEADLINE}s) after waiting for your confirmation."
	if [ $(( $(now) - ACC_AT )) -gt 30 ]; then
		say "  the acceptance is older than 30 s; verifying once more before committing."
		if ! acceptance_once; then rows_print; refuse_commit "The acceptance checks went red again before the commit."; fi
		ACC_AT=$(now)
		el=$(( $(now) - T0 ))
		[ "$el" -lt "$COMMIT_DEADLINE" ] || refuse_commit "T+${el}s is past the commit deadline (T+${COMMIT_DEADLINE}s) after the re-check."
	fi
	step "committing the trial (one-shot)" "G7: enrol"
	say "  committing at T+${el}s."
	rssh v2 "$R_COMMIT"
	[ "$R_RC" -eq 0 ] || die "gh_trial_commit.sh failed (rc=$R_RC): $R_OUT. State unknown: check 'cat /etc/gh/trial-state' under the v2 pin right now."
	rssh v2 "$R_STATE"
	[ "$R_OUT" = committed ] || die "after the commit, trial-state is '$R_OUT', not 'committed'. Check the device now."
	say "  COMMITTED: trial-state=committed at T+$(( $(now) - T0 ))s."
	state_set LAST_GATE G6
}

gate_via_legacy_G7() {
	banner "G7  enrol again"
	plan_via_legacy_G7
	local pw rc
	step "pre-check on v2" "enrol with the password from --password-cmd"
	need_v2_up
	rssh v2 "$R_STATE"
	[ "$R_OUT" = committed ] || die "G7 expects a committed v2; trial-state is '$R_OUT'"
	say "  pre-check OK: v2 is committed."
	confirm G7
	step "reading the password from --password-cmd (never logged)" "pipe it into ghm-enroll"
	pw=$(bash -c "$PASSWORD_CMD" </dev/null) || { unset pw; die "the --password-cmd failed; nothing was sent"; }
	pw=${pw%%$'\n'*}
	if [ "$(printf '%s' "$pw" | LC_ALL=C wc -c | tr -d ' ')" -lt 12 ] || [ "$(printf '%s' "$pw" | LC_ALL=C wc -c | tr -d ' ')" -gt 128 ]; then
		unset pw
		die "the password from --password-cmd is not 12 to 128 bytes (first line); nothing was sent"
	fi
	step "ghm-enroll on the device (password on stdin)" "read the new identity"
	logonly "RUN: <password-cmd> | ssh pin=v2 ghm-enroll   (password not logged)"
	say "  --- ghm-enroll output (shown here, not logged) ---"
	printf '%s\n' "$pw" | ssh -T "${V2OPTS[@]}" "root@$ALIAS" ghm-enroll
	rc=$?
	unset pw
	logonly "RC: $rc (ghm-enroll)"
	[ "$rc" -eq 0 ] || die "ghm-enroll failed (rc=$rc). Already enrolled? Then use --resume-from=G8 (or replace the password by hand with --confirm-replace)."
	say "  enrolled."
	step "reading the new identity" "G8: proof reboot"
	rssh v2 "$R_IDENT"
	say "  new identity: $R_OUT"
	say "  Trust the new certificate in the browser now (docs/cz-taw1b-management-access.md); compare it with the line above."
	state_set LAST_GATE G7
}

g8_back() { # after the proof reboot: boot id changed, ssh answers
	rssh v2 "$R_BOOTID"
	[ "$R_RC" -eq 0 ] && [ -n "$R_OUT" ] && [ "$R_OUT" != "$BOOT_ID_BEFORE" ]
}
g8_services() {
	local o
	rssh v2 "$R_STATE"; [ "$R_OUT" = committed ] || return 1
	rssh v2 "netstat -tn | grep :$BROKER_PORT"; printf '%s\n' "$R_OUT" | grep -q ESTABLISHED || return 1
	tls_probe
}

gate_via_legacy_G8() {
	banner "G8  proof reboot"
	plan_via_legacy_G8
	local fp_before fp_after
	step "pre-check on v2" "record the TLS fingerprint, then reboot"
	need_v2_up
	rssh v2 "$R_STATE"
	[ "$R_OUT" = committed ] || die "G8 expects a committed v2; trial-state is '$R_OUT'"
	rssh v2 "$R_FWENV"
	bootenv_is "$R_OUT" 1 || die "the boot environment is not the slot-1 selectors"
	tls_probe || die "no TLS handshake on port $MGR_PORT before the proof reboot; cannot prove the certificate survives"
	fp_before=$TLS_FP
	rssh v2 "$R_BOOTID"; BOOT_ID_BEFORE=$R_OUT
	say "  pre-check OK. TLS fingerprint BEFORE the reboot: $fp_before"
	logonly "TLS fingerprint before proof reboot: $fp_before"
	confirm G8
	step "issuing the proof reboot" "wait for SSH, HTTPS and the broker"
	rssh v2 reboot
	REBOOT_ISSUED=1
	step "waiting for the device to come back" "compare the fingerprint"
	poll 240 5 "v2 SSH after the reboot (new boot id)" g8_back || die "the device did not come back on v2 within 240 s of the proof reboot. UART contingency if it stays absent."
	poll 240 5 "committed state, broker and HTTPS" g8_services || die "after the reboot v2 is up but state, broker or HTTPS is not as expected within 240 s: inspect with scripts/cutover-diagnose.sh"
	fp_after=$TLS_FP
	logonly "TLS fingerprint after proof reboot: $fp_after"
	rssh v2 "$R_FWENV"
	bootenv_is "$R_OUT" 1 || die "after the proof reboot the boot environment is not the slot-1 selectors"
	say "  state=committed, slot-1 selectors exact, broker ESTABLISHED, HTTPS up."
	say "  TLS fingerprint before: $fp_before"
	say "  TLS fingerprint after:  $fp_after"
	[ "$fp_before" = "$fp_after" ] || die "THE TLS FINGERPRINT CHANGED across the proof reboot. Do not trust the new certificate; investigate."
	say "  PROOF OK: the certificate is identical across the reboot."
	state_set LAST_GATE G8
}

# =============================================================================================================
main() {
	parse_args "$@"
	mode_init
	validate_inputs
	build_ssh_opts
	fill_commands

	if [ "$DRY_RUN" = 1 ]; then
		say "cutover-run --dry-run: no ssh, scp or file is touched. Nothing below has been run."
		say "mode: $MODE   resume from: $RESUME_FROM   pre-approved through: ${YES_THROUGH:-none}"
		say "device: $HOST (alias $ALIAS)   expected version: ${EXPECT_VERSION:-n/a}   trial window ${TRIAL_WINDOW}s, commit deadline ${COMMIT_DEADLINE}s"
		say "private dir: $PRIVATE   (the real run writes a 0600 log and a state file there)"
		for t in ssh scp openssl mosquitto_sub; do have "$t" || say "WARNING: $t is not on PATH; the real run needs it"; done
		say ""
		print_prelude
		say ""
		print_plan
		say ""
		say "end of plan (dry run)."
		exit 0
	fi

	local t
	for t in ssh scp openssl mosquitto_sub md5sum sha256sum awk sed; do
		have "$t" || usage_die "required tool not found: $t"
	done
	STATE="$PRIVATE/cutover-state"
	LOG="$PRIVATE/cutover-$(date -u +%Y%m%dT%H%M%SZ)-$$.log"
	: >"$LOG" && chmod 600 "$LOG" || usage_die "cannot create the log in $PRIVATE"
	WORK=$(mktemp -d "$PRIVATE/.work.XXXXXX") || usage_die "cannot create a work directory in $PRIVATE"
	[ -e "$STATE" ] || { : >"$STATE"; chmod 600 "$STATE"; }
	[ "$RESUME_IDX" -ne 1 ] || : >"$STATE"

	say "cutover-run: log $LOG"
	logonly "config: mode=$MODE resume=$RESUME_FROM yes-through=${YES_THROUGH:-none} host=$HOST alias=$ALIAS"
	logonly "config: known-hosts-120=$KH120 known-hosts-v2=$KHV2 image=${IMAGE:-n/a} version=${EXPECT_VERSION:-n/a}"
	logonly "config: window=$TRIAL_WINDOW deadline=$COMMIT_DEADLINE broker-port=$BROKER_PORT manager-port=$MGR_PORT"
	logonly "scripts: cutover-flash.sh md5 $LOCAL_FLASH_MD5; cutover-boot-select.sh md5 $LOCAL_SELECT_MD5"
	logonly "mqtt-config: $MQTT_CFG (contents never read into the log)"
	[ -z "$(state_get LAST_GATE)" ] || say "last completed gate in the state file: $(state_get LAST_GATE)"
	say ""
	print_prelude

	local g idx
	for g in "${GATES[@]}"; do
		idx=${g#G}
		[ "$idx" -ge "$RESUME_IDX" ] || continue
		CUR_GATE=$g
		"gate_${MODE_FN}_$g"
	done
	say ""
	say "ALL GATES DONE (G${RESUME_IDX} to G8). Remaining by hand:"
	say "  - trust the new certificate in the browser and compare its fingerprint (management access guide)"
	say "  - Access -> Root SSH needs a WPS press on the device (2 to 4 s) to confirm a key"
	say "  - the first MQTT apply from the console must include the broker username and password"
	say "log: $LOG"
	exit 0
}

main "$@"
