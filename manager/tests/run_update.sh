#!/bin/sh
# M4 integration tests: signed releases, activation, rollback, and dying in the middle.
#
# Black-box like manager/tests/run.sh: the manager runs as a real process, is reached over real
# TLS by tls-probe, and the release channel is a real HTTPS server (python's `ssl`) with a
# certificate for the pinned host. Nothing calls internal functions. Activation and collector
# health use local stand-ins; these tests do not qualify the device's privileged updater.
#
#   usage: manager/tests/run_update.sh
#   env:   MANAGER_BIN  directory with goheishamon-manager and tls-probe
#          TEST_PORT    TCP port base (default: a free range picked at random)
#          KEEP=1       leave the work directory in place
#
# The signing key is generated for this run, signs nothing but these fixtures, and is deleted with
# the work directory. The project's release key lives in the owner's pass store and is never
# present here (scripts/README.md).

set -u

TESTS=$(cd -- "$(dirname -- "$0")" && pwd)
MGR=$(dirname -- "$TESTS")
BIN=${MANAGER_BIN:-$MGR/zig-out/bin}
MANAGER=$BIN/goheishamon-manager
PROBE=$BIN/tls-probe
PY=${PYTHON:-python3}
ROOT=$(cd -- "$MGR/.." && pwd)
SCRIPTS="$ROOT/OS/RootFS/usr/bin"

WORK=${TEST_TMPDIR:-/tmp}/ghm-m4-it.$$
ID="$WORK/id"
ST="$WORK/st"
STAGE="$WORK/stage"
REL="$WORK/rel"
# The trust anchor the serving instance is started with. Empty means the bundle's own CA; §6b
# points it at a fixture certificate so that the certificate's dates are the only difference
# between a case that must be accepted and a case that must be refused.
REL_CA=""
# Where the mock host publishes, spelled once: `latest/download/` is the alias the device is
# allowed to resolve a release from, so both the fixtures and the assertions mean the same file.
LATEST="$REL/webroot/pando85/GoHeishaMon/releases/latest/download"
SRVLOG="$WORK/server.log"
UID_SELF=$(id -u)

DEV=a1b2c3d4e5f60718293a4b5c6d7e8f90
PW1='Firmware-Update-77-Cat'

pass=0
fail=0
skip=0
LAST=/dev/null

ok() { pass=$((pass + 1)); printf 'ok    %s\n' "$1"; }
bad() {
    fail=$((fail + 1))
    printf 'FAIL  %s\n' "$1"
    if [ -n "${VERBOSE:-}" ] && [ -f "$LAST" ]; then
        sed -n '1,20p' "$LAST" | sed 's/^/      | /'
    fi
}
check() { # check DESC EXPECTED ACTUAL
    if [ "$2" = "$3" ]; then ok "$1"; else bad "$1 (want '$2', got '$3')"; fi
}
has() { # has DESC FILE TEXT
    if grep -qF -- "$3" "$2" 2>/dev/null; then ok "$1"; else bad "$1 (missing '$3')"; fi
}
hasnt() { # hasnt DESC FILE TEXT
    if grep -qF -- "$3" "$2" 2>/dev/null; then bad "$1 (found '$3')"; else ok "$1"; fi
}
mode_of() { stat -c '%a' "$1" 2>/dev/null; }
size_of() { wc -c <"$1" 2>/dev/null | tr -d ' '; }
sha_of() { sha256sum <"$1" 2>/dev/null | cut -d' ' -f1; }
staged_evidence_matches() {
    "$PY" - "$REL/releases/$1/manifest.json" "$STAGE/stage-evidence" <<'PY'
import pathlib, sys
manifest = pathlib.Path(sys.argv[1])
expected = bytes.fromhex(manifest.with_suffix('.json.hex').read_text().strip()) + manifest.read_bytes()
assert pathlib.Path(sys.argv[2]).read_bytes() == expected
PY
}
status_of() { sed -n 's/^HTTP\/1\.[01] \([0-9][0-9][0-9]\).*/\1/p' "$1" 2>/dev/null | head -1; }
cookie_of() { sed -n 's/.*ghm_session=\([0-9a-f]*\).*/\1/p' "$1" 2>/dev/null | head -1; }
csrf_of() { sed -n 's/.*"csrf":"\([0-9a-f]*\).*/\1/p' "$1" 2>/dev/null | head -1; }

# jf FILE KEY: one field out of a JSON body, as text. Empty when absent or unparseable, which is
# how an assertion distinguishes "the manager said no" from "the manager did not answer".
jf() {
    "$PY" - "$1" "$2" <<'PYEOF'
import json
import os
import sys

# "The manager said nothing" and "there is no response file to read" are different claims, and an
# assertion that compares against an empty string cannot tell them apart: a poll loop that ran out
# of iterations leaves the file it then reads nonexistent, the exception goes to stderr, the
# substitution is empty, and the check passes having tested nothing. A missing response is printed
# as a token instead, so it fails every comparison it would otherwise have vacuously satisfied.
if not os.path.isfile(sys.argv[1]):
    print("<no-response-file>")
    sys.exit(0)
raw = open(sys.argv[1], "rb").read()
# tls-probe records the whole exchange, headers included.
split = raw.find(b"\r\n\r\n")
if split < 0:
    sys.exit(0)
try:
    d = json.loads(raw[split + 4:].decode("utf-8", "replace"))
except Exception:
    sys.exit(0)
v = d.get(sys.argv[2], "")
if isinstance(v, bool):
    v = "true" if v else "false"
if v is None:
    v = ""
print(v)
PYEOF
}

die() {
    printf 'setup failed: %s\n' "$1" >&2
    # Without the manager's own log a stop or a restart failure reads as "the suite broke",
    # when what happened is usually one process still holding a port.
    if [ -n "${SLOG:-}" ] && [ -s "$SLOG" ]; then
        printf 'last server log lines:\n' >&2
        tail -20 "$SLOG" >&2 | sed -n 's/^/    /p'
    fi
    exit 1
}

cleanup() {
    stop_app
    for pid in ${PIDS:-}; do kill "$pid" 2>/dev/null; done
    i=0
    while [ "$i" -lt 40 ]; do
        alive=0
        for pid in ${PIDS:-}; do kill -0 "$pid" 2>/dev/null && alive=1; done
        [ "$alive" = 0 ] && break
        i=$((i + 1))
        sleep 0.1
    done
    for pid in ${PIDS:-}; do kill -9 "$pid" 2>/dev/null; done
    for f in "$WORK"/pid.*; do
        [ -f "$f" ] || continue
        p=$(sed -n '1p' "$f")
        [ -n "$p" ] && kill -9 "$p" 2>/dev/null
    done
    # The fixture's transaction is deliberately not one of the suite's tracked processes: a manager
    # that dies must not take the transaction with it. That means it also outlives the helper that
    # started it, so this is where it is stopped, and a run that ends mid-decision must not leave one
    # writing into a directory about to be deleted.
    if [ -f "$WORK/trial-runner.pid" ]; then
        kill -9 "$(sed -n '1p' "$WORK/trial-runner.pid")" 2>/dev/null
    fi
    wait 2>/dev/null
    if [ "${KEEP:-}" = 1 ]; then
        printf 'work directory kept: %s\n' "$WORK"
    else
        rm -rf "$WORK"
    fi
}
PIDS=''
APP_PID=''
# The current production probe uses a global /proc name search. A concurrent
# simulation (or a real collector) could skew both positive and negative checks.
require_no_collector() {
    for comm_path in /proc/[0-9]*/comm; do
        comm_name=$(cat "$comm_path" 2>/dev/null) || continue
        [ "$comm_name" != goheishamon ] || die "another collector is visible at $comm_path; use an isolated test host"
    done
}
start_app() {
    [ -z "$APP_PID" ] || die 'fake collector is already running'
    "$WORK/bin/goheishamon" >/dev/null 2>&1 &
    APP_PID=$!
    app_wait=0
    while [ "$(cat "/proc/$APP_PID/comm" 2>/dev/null)" != goheishamon ]; do
        kill -0 "$APP_PID" 2>/dev/null || die 'fake collector exited during startup'
        [ "$app_wait" -lt 30 ] || die 'fake collector did not exec'
        app_wait=$((app_wait + 1))
        sleep 0.1
    done
}
stop_app() {
    if [ -n "$APP_PID" ]; then
        kill "$APP_PID" 2>/dev/null
        wait "$APP_PID" 2>/dev/null || true
        APP_PID=''
    fi
}
trap 'exit 130' INT TERM
trap 'cleanup' EXIT

start() { # start TAG PROG...: background, log, remember the pid under TAG
    tag=$1
    shift
    ( exec "$@" ) >>"$SRVLOG" 2>&1 &
    pid=$!
    echo "$pid" >"$WORK/pid.$tag"
    PIDS="$PIDS $pid"
}
pid_of() { sed -n '1p' "$WORK/pid.$1" 2>/dev/null; }

# A process that exits is a fact the test depends on: two servers on one state directory would
# both write the same records, and a pass would mean nothing.
stop() { # stop TAG: SIGTERM, waited for
    pid=$(pid_of "$1")
    [ -n "$pid" ] || return 0
    kill "$pid" 2>/dev/null
    i=0
    while kill -0 "$pid" 2>/dev/null && [ "$i" -lt 100 ]; do i=$((i + 1)); sleep 0.05; done
    kill -9 "$pid" 2>/dev/null
}

crash() { # crash TAG: kill -9, which is what a power cut looks like to the filesystem
    pid=$(pid_of "$1")
    [ -n "$pid" ] || return 0
    kill -9 "$pid" 2>/dev/null
    wait "$pid" 2>/dev/null || true
    echo "$pid" >"$WORK/pid.$1.dead"
}

rel_of() { # rel_of NAME FIELD: a value from the published release's own manifest, never retyped
    "$PY" -c 'import json,sys; print(json.load(open(sys.argv[1]))[sys.argv[2]])' \
        "$REL/releases/$1/manifest.json" "$2"
}

setmode() { # setmode MODE: how the mock release host answers the next requests
    printf '%s\n' "$1" >"$WORK/mode"
}

use_release() { # use_release NAME: point the host's `latest` alias at a published release
    src="$REL/releases/$1"
    dst="$LATEST"
    [ -f "$src/manifest-stable.json" ] || die "no published release named $1"
    mkdir -p "$dst"
    cp "$src/manifest-stable.json" "$dst/manifest-stable.json"
    cp "$src/manifest-stable.json.sig" "$dst/manifest-stable.json.sig"
}

# The suite keeps one global `PORT` for tls-probe, so a section that starts a second instance
# sets it before calling these; a session belongs to the process that minted it, which is the
# same reason an instance has to be stopped before another one serves the same state directory.
died_within() { # died_within PID LIMIT: 0 once the pid is gone, so a crash is observed, not assumed
    dw_pid=$1
    dw_limit=$2
    [ -n "$dw_pid" ] || return 1
    dw_i=0
    while [ "$dw_i" -lt "$dw_limit" ]; do
        kill -0 "$dw_pid" 2>/dev/null || return 0
        dw_i=$((dw_i + 1))
        sleep 0.25
    done
    return 1
}

relogin() { # relogin TAG: a fresh session against whatever instance PORT points at
    tag=$1
    p "$WORK/$tag-s" --path /api/session >/dev/null
    ck=$(cookie_of "$WORK/$tag-s")
    body "$WORK/$tag-pw.body" "password=$PW1"
    p "$WORK/$tag-l" --method POST --path /api/login \
        --header "Cookie: ghm_session=$ck" --body "$WORK/$tag-pw.body" >/dev/null
    check "auth: signed in on port $PORT" 200 "$(status_of "$WORK/$tag-l")"
    ck=$(cookie_of "$WORK/$tag-l")
    SESS="Cookie: ghm_session=$ck"
    CSRHDR="X-GHM-CSRF: $(csrf_of "$WORK/$tag-l")"
}

wait_phase() { # wait_phase WANT TAG [TRIES]: poll /api/update until the phase changes
    want=$1
    tag=$2
    tries=${3:-90}
    i=0
    while [ "$i" -lt "$tries" ]; do
        p "$WORK/$tag-w-$i" --path /api/update --header "$SESS" >/dev/null
        got=$(jf "$WORK/$tag-w-$i" update_phase)
        [ "$got" = "$want" ] && return 0
        i=$((i + 1))
        sleep 1
    done
    return 1
}

wait_ready() { # wait_ready PORT
    i=0
    while [ "$i" -lt 150 ]; do
        if "$PROBE" --host 127.0.0.1 --port "$1" --path /api/session --timeout-ms 500 >/dev/null 2>&1; then
            return 0
        fi
        i=$((i + 1))
        sleep 0.1
    done
    return 1
}
# free_port TAG PORT: retire the instance that owns a port, loudly.
#
# A manager that is mid-download is blocked in one read for up to the transfer budget and
# does not look at signals while it is. SIGTERM plus a wait is therefore not a guarantee,
# and a restart that raced past a live predecessor would put two processes on one state
# directory -- which makes every durability result in this file meaningless, because it is
# not clear which process answered. So: ask politely, then kill everything this run started
# by pid, and only then declare the port free.
free_port() { # free_port TAG PORT
    fp_tag=$1
    fp_port=$2
    stop "$fp_tag"
    wait_down "$fp_port" && return 0
    # Only the servers this suite started. The helper, the mock release host and the application
    # stub have pid files too, and killing one of those makes every later fetch fail in a way
    # that looks like a device bug instead of a test bug.
    if [ -f "$WORK/serve.pids" ]; then
        while IFS= read -r pid; do
            [ -n "$pid" ] && kill -9 "$pid" 2>/dev/null
        done <"$WORK/serve.pids"
    fi
    i=0
    while [ "$i" -lt 20 ]; do
        wait_down "$fp_port" && return 0
        i=$((i + 1))
        sleep 0.5
    done
    printf 'free_port: %s still serves %s (pid %s)\n' "$fp_tag" "$fp_port" \
        "$(pid_of "$fp_tag")" >&2
    return 1
}

wait_down() { # wait_down PORT
    i=0
    while [ "$i" -lt 80 ]; do
        "$PROBE" --host 127.0.0.1 --port "$1" --path /api/session --timeout-ms 200 >/dev/null 2>&1 || return 0
        i=$((i + 1))
        sleep 0.1
    done
    return 1
}
require_free() {
    if "$PROBE" --host 127.0.0.1 --port "$1" --path /api/session --timeout-ms 300 >/dev/null 2>&1; then
        die "port $1 is already serving"
    fi
}

# p OUT ARGS...: tls-probe against $PORT.
p() {
    LAST=$1
    shift
    "$PROBE" --host 127.0.0.1 --port "$PORT" "$@" >"$LAST" 2>&1
    echo $?
}
body() { # body FILE raw-text
    printf '%s' "$2" >"$1"
}

pick_base() {
    "$PY" - <<'PYEOF'
import random
import socket

for _ in range(400):
    base = random.randint(20000, 59000)
    free = True
    for off in range(6):
        s = socket.socket()
        try:
            s.bind(("127.0.0.1", base + off))
        except OSError:
            free = False
        s.close()
        if not free:
            break
    if free:
        print(base)
        break
else:
    raise SystemExit("no free port base found")
PYEOF
}
PORT=${TEST_PORT:-$(pick_base)}
SPORT=$PORT
GPORT=$((PORT + 1))
SLOG="$WORK/manager.log"

# ---------------------------------------------------------------------------
# 0. preconditions
# ---------------------------------------------------------------------------

for f in "$MANAGER" "$PROBE"; do
    [ -x "$f" ] || die "missing $f (run: cd manager && zig build)"
done
command -v "$PY" >/dev/null 2>&1 || die "missing $PY"
command -v nm >/dev/null 2>&1 || die "nm is required (§6b asserts certificate-date support in the linked library)"
require_no_collector
"$PY" -c 'import cryptography' >/dev/null 2>&1 || die "python cryptography is required (pip install cryptography)"
[ -x "$SCRIPTS/gh_update.sh" ] || die "missing $SCRIPTS/gh_update.sh"
for t in mkrelease.py m4server.py mkbundle.py; do
    [ -s "$TESTS/$t" ] || die "missing $TESTS/$t"
done

rm -rf "$WORK"
mkdir -p "$ID" "$ST" "$STAGE" "$REL" "$WORK/bin" || die "cannot create $WORK"
printf '%s\n' "$DEV" >"$ID/device-id"

# ---------------------------------------------------------------------------
# 1. the device: enrolled, with an application to replace
# ---------------------------------------------------------------------------

# The "application" is any executable the manager can restart. What the host fixture judges is that a
# collector is running and stays the same process (manager/tests/host_update_fixture.sh); the real
# sampler's identity and advancing-progress checks are qualified by run_update_progress.sh. A renamed
# busy loop is used so the stand-in is unmistakably alive rather than merely present.
BUSY=$(command -v yes || command -v dd)
[ -n "$BUSY" ] || die "no busy-loop helper (yes/dd) to stand in for the collector"
cp "$BUSY" "$WORK/bin/goheishamon"
printf 'factory-application-bytes\n' >"$WORK/app-factory"
cp "$WORK/app-factory" "$WORK/app-live"
chmod 755 "$WORK/app-live"
FACTORY_SHA=$(sha_of "$WORK/app-factory")

"$PY" "$TESTS/mkbundle.py" --device "$DEV" --hostname gh-test --password "$PW1" --keys 1 \
    --seed 11 >"$WORK/good.bundle" || die "mkbundle failed"
"$MANAGER" enroll --identity-dir "$ID" --state-dir "$ST" --bundle "$WORK/good.bundle" \
    --kdf-iters 2000 >"$WORK/enroll.out" 2>&1
check "enroll: the device is commissioned" 0 $?

# The release fixtures are generated twice: once now, to have an anchor and a CA to start the
# manager with, and once after reading this build's target id from the running manager. The second
# pass reuses the same key, so nothing about the trust relationship changes between the two.
"$PY" "$TESTS/mkrelease.py" "$REL" --target not-yet-known || die "could not create release fixtures"
[ -s "$REL/anchor.pub" ] && [ -s "$REL/ca-bundle.pem" ] || die "release fixtures incomplete"
check "fixtures: the private key is not readable by the group" "600" "$(mode_of "$REL/anchor-key.pem")"
has "fixtures: the anchor is an ssh ed25519 line" "$REL/anchor.pub" "ssh-ed25519 "

# The privileged half: the packaged script's own code, with this test's paths. The script's
# locking, argument validation, report format and root gate are the packaged ones; only the three
# verbs are the host fixture, because the device's transaction is the manager binary itself and
# this suite runs a build of it that has no business writing to a real overlay.
cp "$SCRIPTS/gh_update.sh" "$WORK/gh_update_source.sh"
{
echo '#!/bin/sh'
echo '# Host wrapper for manager/tests/run_update.sh'
echo ". \"$WORK/gh_update_source.sh\" || exit 3"
echo ". \"$TESTS/host_update_fixture.sh\" || exit 3"
echo 'do_trial() { fixture_trial; }'
echo 'do_restore() { fixture_restore; }'
echo 'do_status() { fixture_status; }'
echo "STATE_DIR=\"$ST\""
echo "STAGE_DIR=\"$STAGE\""
echo "STAGED_FILE=\"$STAGE/stage-app\""
echo "LIVE_PATH=\"$WORK/app-live\""
echo "FACTORY_PATH=\"$WORK/app-factory\""
echo "PREVIOUS_FILE=\"$STAGE/app-previous\""
echo "UPDATE_TXN=\"$ST/update-txn\""
echo "APP_INIT=\"$WORK/app_init_stub.sh\""
echo "REPORT_FILE=\"$WORK/gh-update-report\""
echo "REPORT_SEQ_FILE=\"$WORK/gh-update-report.seq\""
echo "LOCK_DIR=\"$WORK/gh-update.lock\""
echo "WORK=\"$WORK\""
echo 'case "$1" in'
echo '    trial)   do_trial_check "$@" ;;'
echo '    restore) do_restore_check "$@" ;;'
echo '    status)  do_status ;;'
echo '    *)       exit 2 ;;'
echo 'esac'
} >"$WORK/gh_update_host.sh"
chmod 755 "$WORK/gh_update_host.sh"

# The application's init script: a stub that records the call, because activation is only half an
# update until the thing is running again.
cat >"$WORK/app_init_stub.sh" <<'STUB'
#!/bin/sh
printf '%s\n' "$1" >>"@@WORK@@/restarts.log"
exit 0
STUB
sed -i "s|@@WORK@@|$WORK|" "$WORK/app_init_stub.sh"
chmod 755 "$WORK/app_init_stub.sh"

SOCK="$WORK/helper.sock"
HELPER_TAG=helper
require_free "$SPORT"
start "$HELPER_TAG" "$MANAGER" helper --socket "$SOCK" --allow-uid "$UID_SELF" \
    --update-script "$WORK/gh_update_host.sh" --app-init-script "$WORK/app_init_stub.sh"
i=0
while [ ! -S "$SOCK" ] && [ "$i" -lt 60 ]; do i=$((i + 1)); sleep 0.1; done
[ -S "$SOCK" ] && ok "helper: listening for privileged work" || bad "helper: no socket"

# The tag that currently owns PORT. A restart has to stop the instance that is *running*,
# not the one it is about to name: the tags differ (fetch2, c1, rb...), and stopping a tag
# that was never started stops nothing, leaving two servers on one state directory, which
# makes every durability result below meaningless. `require_free` refuses the second one.
SERVE_TAG=""

start_serve() { # start_serve TAG PORT EXTRA...
    # `ss_`-prefixed on purpose. A plain `tag` here is a global: free_port, relogin,
    # fetch_to_pending and failure_case all assign `tag`, and the instance would then be
    # started -- and later stopped -- under some other section's name.
    ss_tag=$1
    shift
    ss_port=$1
    shift
    # Retirement first: whichever instance is live is about to be replaced, and every
    # instance here shares the same state directory. Two of them writing it would make
    # each durability result below meaningless, because it would not be clear which one
    # answered. Ports differ (SPORT, PORT) but the state does not.
    #
    # The authoritative committed record travels with the state directory: `--update-counter-path` is
    # what an instance adopts at boot and refuses a release against, so a section that serves a
    # different state directory is describing a different device and has to move it too. The trial
    # mirror cannot travel: one helper process serves every instance and its fixture writes one path,
    # so a section that changes device has to clear that file instead of carrying the previous
    # transaction's answer over.
    if [ -n "$SERVE_TAG" ]; then
        free_port "$SERVE_TAG" "$ss_port" || return 1
    fi
    require_free "$ss_port"
    start "$ss_tag" "$MANAGER" serve --bind 127.0.0.1 --port "$ss_port" \
        --identity-dir "$ID" --state-dir "$ST" --log-path "$SLOG" \
        --hostname goheishamon --kdf-iters 2000 --socket "$SOCK" \
        --app-live-path "$WORK/app-live" --app-factory-path "$WORK/app-factory" \
        --stage-dir "$STAGE" --update-report "$WORK/gh-update-report" \
        --update-status-path "$WORK/trial-mirror" \
        --update-counter-path "$ST/update-txn.committed" \
        --model-file "$WORK/model" --base-version-file "$WORK/basever" \
        --release-anchor "$REL/anchor.pub" --release-ca "${REL_CA:-$REL/ca-bundle.pem}" \
        --resolve "github.com=127.0.0.1" \
        --resolve "objects.githubusercontent.com=127.0.0.1" \
        --resolve "release-assets.githubusercontent.com=127.0.0.1" \
        --resolve "raw.githubusercontent.com=127.0.0.1" \
        --release-port "$GPORT" "$@"
    SERVE_TAG=$ss_tag
    pid_of "$ss_tag" >>"$WORK/serve.pids"
}
printf 'cz-taw1b\n' >"$WORK/model"
printf '2.5.0\n' >"$WORK/basever"

# ---------------------------------------------------------------------------
# 2. the update view, before anything has happened
# ---------------------------------------------------------------------------

start_serve u1 "$SPORT"
PORT=$SPORT
wait_ready "$SPORT" || die "the update instance never came up"
ok "serve: ready"

p "$WORK/v0" --path /api/update >/dev/null
check "update: unauthenticated is refused" 401 "$(status_of "$WORK/v0")"
p "$WORK/v-login" --path /api/session >/dev/null
CK=$(cookie_of "$WORK/v-login")
body "$WORK/pw1.body" "password=$PW1"
p "$WORK/v1" --method POST --path /api/login --header "Cookie: ghm_session=$CK" --body "$WORK/pw1.body" >/dev/null
check "auth: signed in" 200 "$(status_of "$WORK/v1")"
CK=$(cookie_of "$WORK/v1")
CSRF=$(csrf_of "$WORK/v1")
SESS="Cookie: ghm_session=$CK"
CSRHDR="X-GHM-CSRF: $CSRF"

p "$WORK/v2" --path /api/update --header "$SESS" >/dev/null
check "update: the view answers once authenticated" 200 "$(status_of "$WORK/v2")"
check "update: nothing is staged" "none" "$(jf "$WORK/v2" update_phase)"
check "update: known-good is the factory application" "true" "$(jf "$WORK/v2" known_good_factory)"
TARGET=$(jf "$WORK/v2" target)
case "$TARGET" in
    ""|unknown) bad "update: the device reports its build target ($TARGET)" ;;
    *) ok "update: the device reports its build target ($TARGET)" ;;
esac
check "update: and its own model" "cz-taw1b" "$(jf "$WORK/v2" model)"
check "update: and its base version" "2.5.0" "$(jf "$WORK/v2" base_version)"
check "update: and its channel" "stable" "$(jf "$WORK/v2" channel)"
check "update: the anchor count is visible" "1" "$(jf "$WORK/v2" release_extra_anchors)"
# The download path is closed until somebody asserts the clock: this board has no RTC and no
# time service, so a certificate chain cannot be validated, and the manager says which fact is
# missing instead of pretending it could tell a valid chain from an expired one. The upload path
# is unaffected -- a signature does not need a date.
check "update: the GitHub path is blocked by the clock, not by the network" "false" "$(jf "$WORK/v2" github_available)"
check "update: and the block is named" "clock-unavailable" "$(jf "$WORK/v2" github_refusal)"
CHUNK=$(jf "$WORK/v2" upload_chunk_bytes)
FREE=$(jf "$WORK/v2" stage_free_bytes)
[ -n "$CHUNK" ] && [ -n "$FREE" ] && ok "update: the upload geometry is reported ($CHUNK byte chunks, $FREE free)" ||
    bad "update: no upload geometry"
p "$WORK/v3" --path /api/status --header "$SESS" >/dev/null
check "status: the summary is on the page an operator already looks at" 200 "$(status_of "$WORK/v3")"
has "status: naming the phase" "$WORK/v3" '"update_phase":"none"'
has "status: and the signing-key count" "$WORK/v3" '"release_extra_anchors":1'

# The target id of this build is a compile-time constant, so the fixtures are written after
# reading it rather than guessed by the test. Re-signing uses the same key as the anchor above.
TARGET=$(jf "$WORK/v2" target)
"$PY" "$TESTS/mkrelease.py" "$REL" --target "$TARGET" --size 150000 || die "could not sign the fixtures"
[ -s "$REL/anchor.pub" ] || die "re-signing lost the anchor"

# ---------------------------------------------------------------------------
# 3. the release host, and every way a signed document can still be wrong
# ---------------------------------------------------------------------------

echo "normal" >"$WORK/mode"
: >"$WORK/access.log"
start release "$PY" "$TESTS/m4server.py" "$REL/webroot" "$GPORT" "$REL/server-cert.pem" \
    "$REL/server-key.pem" "$WORK/access.log" "$WORK/mode"
# Which tag currently owns the release host on $GPORT. §6b runs the same host on several
# certificates, and the tag is what has to be stopped between them: guessing "the last one"
# left the previous host listening, and a port held by an old server makes the next case
# refuse for a reason that has nothing to do with what it is testing.
RELEASE_TAG=release
i=0
while [ "$i" -lt 100 ] && ! grep -q ready "$SRVLOG" 2>/dev/null; do i=$((i + 1)); sleep 0.1; done
grep -q ready "$SRVLOG" && ok "release: the mock host is serving HTTPS" || die "release host never started"

# A refusal has to be total: no staged file, no transaction record, no phase change. This is
# asserted after every single variant, because one variant that leaves debris behind is enough to
# make the next one's answer a lie.
refuse() { # refuse NAME EXPECTED-TOKEN [EXPECTED-STATUS]
    name=$1
    want=$2
    st=${3:-400}
    file="$REL/variants/$name.json"
    hex=$(sed -n '1p' "$REL/variants/$name.json.hex" 2>/dev/null)
    [ -n "$hex" ] || hex=$(printf '00%.0s' 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39 40 41 42 43 44 45 46 47 48 49 50 51 52 53 54 55 56 57 58 59 60 61 62 63 64)
    rm -f "$WORK/gh-update-report"
    p "$WORK/ref-$name" --method POST --path /api/update/manifest --header "$SESS" \
        --header "$CSRHDR" --header "x-ghm-signature: $hex" --body "$file" >/dev/null
    got=$(status_of "$WORK/ref-$name")
    check "refuse/$name: HTTP $st" "$st" "$got"
    detail=$(jf "$WORK/ref-$name" manifest_refusal)
    reason=$(jf "$WORK/ref-$name" reason)
    errv=$(jf "$WORK/ref-$name" error)
    if [ "$want" = "$detail" ] || [ "$want" = "$reason" ] || [ "$want" = "$errv" ]; then
        ok "refuse/$name: says $want"
    else
        bad "refuse/$name: says $reason/$detail (want $want)"
    fi
    phase=$(jf "$WORK/ref-$name" update_phase)
    [ "$phase" = "none" ] || [ -z "$phase" ] && ok "refuse/$name: the machine is still at none" ||
        bad "refuse/$name: left the machine at $phase"
    if [ -e "$STAGE/stage-app" ] || [ -e "$ST/update-txn" ]; then
        bad "refuse/$name: left staging debris behind"
    else
        ok "refuse/$name: nothing staged, no record written"
    fi
    [ -e "$WORK/gh-update-report" ] && bad "refuse/$name: the helper was called" ||
        ok "refuse/$name: no privileged work happened"
}

# Nothing here is a malformed packet: these are well-formed documents, most of them correctly
# signed by a key this device trusts. What makes them wrong is what they say.
refuse tampered_counter signature-invalid
refuse tampered_digest signature-invalid
refuse foreign_signature signature-invalid
# A key this device does not have is refused exactly like a bad signature: the answer must not
# depend on whether the named id is one of the pinned ones, or a probe could read the trust table.
refuse wrong_key signature-invalid
refuse off_target target-mismatch
refuse off_model model-mismatch
refuse other_channel channel-mismatch
refuse manager_component component-unproven-recovery
refuse base_component component-unproven-recovery
refuse unknown_component component-invalid
refuse schema_v2 schema-unsupported
refuse bad_version version-invalid
refuse bad_counter manifest-number-invalid
refuse bad_artifact artifact-name-invalid
refuse bad_models models-invalid
refuse bad_notes manifest-string-expected
refuse long_notes notes-invalid
refuse bad_issued issued-invalid
refuse lowercase_digest digest-invalid
refuse duplicate_field manifest-duplicate-field
refuse unknown_field manifest-unknown-field
refuse array manifest-framing
refuse not_json manifest-framing
refuse empty manifest-empty
refuse too_big artifact-size-invalid
refuse double_object manifest-member-expected

# The one thing the framing layer does tolerate: whitespace around the document, when the
# signature covers it. A release asset published with a trailing newline has to install; the
# signature is over the bytes that arrived, so this cannot change what is being trusted.
refuse_padded() {
    file="$REL/variants/padded.json"
    p "$WORK/pad-post" --method POST --path /api/update/manifest --header "$SESS" \
        --header "$CSRHDR" --header "x-ghm-signature: $(sed -n '1p' "$REL/variants/padded.json.hex")" \
        --body "$file" >/dev/null
    check "framing: whitespace around a signed document is not a refusal" 200 "$(status_of "$WORK/pad-post")"
    check "framing: and the release is accepted for staging" "staging" "$(jf "$WORK/pad-post" update_phase)"
    p "$WORK/pad-discard" --method POST --path /api/update/discard --header "$SESS" --header "$CSRHDR" >/dev/null
    check "framing: discarded again" 200 "$(status_of "$WORK/pad-discard")"
    check "framing: back to none" "none" "$(jf "$WORK/pad-discard" update_phase)"
}
refuse_padded

# The transport-level refusals, which are not about the document at all.
p "$WORK/n-sighdr" --method POST --path /api/update/manifest --header "$SESS" --header "$CSRHDR" \
    --body "$LATEST/manifest-stable.json" >/dev/null
check "unsigned: a manifest with no signature header is 400" 400 "$(status_of "$WORK/n-sighdr")"
has "unsigned: and says which header was missing" "$WORK/n-sighdr" "missing-signature"
SHORT=$(sed -n 's/^\(.\{40\}\).*/\1/p' "$REL/variants/tampered_counter.json.hex")
p "$WORK/n-shortsig" --method POST --path /api/update/manifest --header "$SESS" --header "$CSRHDR" \
    --header "x-ghm-signature: $SHORT" --body "$LATEST/manifest-stable.json" >/dev/null
check "unsigned: a truncated signature is refused by length" 400 "$(status_of "$WORK/n-shortsig")"
has "unsigned: before any crypto runs" "$WORK/n-shortsig" "bad-signature-length"
printf 'zz' >"$WORK/noteven.json"
p "$WORK/n-oddhex" --method POST --path /api/update/manifest --header "$SESS" --header "$CSRHDR" \
    --header "x-ghm-signature: 0" --body "$WORK/noteven.json" >/dev/null
check "unsigned: a signature that is not hex pairs is refused" 400 "$(status_of "$WORK/n-oddhex")"
p "$WORK/n-nocookie" --method POST --path /api/update/manifest --header "$CSRHDR" \
    --header "x-ghm-signature: $(sed -n '1p' "$REL/releases/good/manifest.json.hex")" \
    --body "$REL/releases/good/manifest.json" >/dev/null
check "auth: an unauthenticated upload is refused" 401 "$(status_of "$WORK/n-nocookie")"
[ -e "$STAGE/stage-app" ] && bad "auth: an unauthenticated upload staged something" ||
    ok "auth: nothing staged without a session"
p "$WORK/n-nocsrf" --method POST --path /api/update/manifest --header "$SESS" \
    --header "x-ghm-signature: $(sed -n '1p' "$REL/releases/good/manifest.json.hex")" \
    --body "$REL/releases/good/manifest.json" >/dev/null
check "auth: a session without the CSRF token is refused" 403 "$(status_of "$WORK/n-nocsrf")"
[ -e "$STAGE/stage-app" ] && bad "csrf: an unforged upload staged something" ||
    ok "csrf: no candidate behind a missing token"

# A release that is authentic and in-policy, but lying about the bytes: verification passes, and
# the digest of what actually arrived is what stops it. This is why the file is hashed from disk
# rather than trusted because a signed document said it was fine.
lie() { # lie NAME: stage from a manifest that misdescribes the artifact, then upload the real bytes
    name=$1
    p "$WORK/lie-$name" --method POST --path /api/update/manifest --header "$SESS" \
        --header "$CSRHDR" --header "x-ghm-signature: $(sed -n '1p' "$REL/variants/$name.json.hex")" \
        --body "$REL/variants/$name.json" >/dev/null
    check "lie/$name: the manifest itself is accepted" 200 "$(status_of "$WORK/lie-$name")"
    check "lie/$name: and the machine is staging" "staging" "$(jf "$WORK/lie-$name" update_phase)"
    off=0
    while [ "$off" -lt 150000 ]; do
        dd if="$REL/releases/good/artifact.bin" of="$WORK/liechunk" bs=1 skip="$off" count="$CHUNK" status=none
        p "$WORK/lieup-$name" --method POST --path /api/update/upload --header "$SESS" \
            --header "$CSRHDR" --header "x-ghm-offset: $off" --body "$WORK/liechunk" >/dev/null
        check "lie/$name: chunk at $off accepted" 200 "$(status_of "$WORK/lieup-$name")"
        off=$((off + CHUNK))
    done
    p "$WORK/liefin-$name" --method POST --path /api/update/upload/finish --header "$SESS" --header "$CSRHDR" >/dev/null
    if [ "$name" = digest_lie ]; then
        # Right length, wrong bytes: nothing can repair this, so it ends here and the staged
        # candidate is deleted rather than kept as a promise the device cannot keep.
        check "lie/$name: the bytes fail the manifest's own promise" 409 "$(status_of "$WORK/liefin-$name")"
        check "lie/$name: naming the digest, not a number" "digest-mismatch" "$(jf "$WORK/liefin-$name" reason)"
        check "lie/$name: the machine says failed" "failed" "$(jf "$WORK/liefin-$name" update_phase)"
        [ -e "$STAGE/stage-app" ] && bad "lie/$name: the rejected candidate survived" ||
            ok "lie/$name: the rejected candidate is gone"
    else
        # Too few bytes for the promise: this is resumable, so the machine stays in staging with
        # what arrived, and the operator decides whether to send the rest.
        check "lie/$name: an incomplete artifact is not approvable" 409 "$(status_of "$WORK/liefin-$name")"
        check "lie/$name: naming the size" "size-mismatch" "$(jf "$WORK/liefin-$name" reason)"
        check "lie/$name: the machine is still staging" "staging" "$(jf "$WORK/liefin-$name" update_phase)"
        check "lie/$name: with only what arrived counted" "150000" "$(jf "$WORK/liefin-$name" received_bytes)"
        p "$WORK/liec-$name" --method POST --path /api/update/discard --header "$SESS" --header "$CSRHDR" >/dev/null
        check "lie/$name: discard returns the machine to none" "none" "$(jf "$WORK/liec-$name" update_phase)"
        [ -e "$STAGE/stage-app" ] && bad "lie/$name: discard left the file" ||
            ok "lie/$name: discard removed the staged bytes"
    fi
}
lie digest_lie
lie size_lie

# ---------------------------------------------------------------------------
# 4. the manual upload, end to end: sign, stage, approve, prove, commit
# ---------------------------------------------------------------------------

# The real artifact, in one file. The upload is a sequence of 40 KiB chunks, so the shell has to
# slice it.
ARTIFACT="$REL/releases/good/artifact.bin"
ARTIFACT_SIZE=$(size_of "$ARTIFACT")
ARTIFACT_SHA=$(sha_of "$ARTIFACT")
[ "$ARTIFACT_SIZE" = 150000 ] && ok "fixtures: the candidate is the size the manifest promised" ||
    bad "fixtures: the candidate is $ARTIFACT_SIZE (want 150000)"

# The first request is the manifest, with its detached signature. The manager verifies before it
# parses, so a document that is well-formed but mis-signed is refused before any field is read.
p "$WORK/m-man" --method POST --path /api/update/manifest --header "$SESS" --header "$CSRHDR" \
    --header "x-ghm-signature: $(sed -n '1p' "$REL/releases/good/manifest.json.hex")" \
    --body "$REL/releases/good/manifest.json" >/dev/null
check "upload: the signed manifest is accepted" 200 "$(status_of "$WORK/m-man")"
check "upload: the machine is staging" "staging" "$(jf "$WORK/m-man" update_phase)"
check "upload: the manifest's size is what the record promises" "$ARTIFACT_SIZE" "$(jf "$WORK/m-man" pending_bytes)"
check "upload: the source is recorded as upload" "upload" "$(jf "$WORK/m-man" update_source)"
has "upload: the record file was written" "$ST/update-txn" "ghm-upd v=1"
has "upload: the record names the digest" "$ST/update-txn" "digest=$ARTIFACT_SHA"
check "upload: the record mode is 600" "600" "$(mode_of "$ST/update-txn")"
# The staged evidence preserves exact wire bytes, not a reconstruction of parsed JSON.
staged_evidence_matches good &&
    ok "upload: evidence is the original raw signature and manifest" || bad "upload: wrong staged evidence"
check "upload: the evidence mode is 600" "600" "$(mode_of "$STAGE/stage-evidence")"
# Any artifact left by an earlier attempt is deleted, because an old file plus a new
# promise is exactly the mismatch that a digest check exists to catch.
[ -e "$STAGE/stage-app" ] && bad "upload: the manifest alone staged bytes" ||
    ok "upload: a manifest is a promise, not yet any bytes"
check "upload: and the record counts none" 0 "$(jf "$WORK/m-man" received_bytes)"

# A chunk at the wrong offset is refused by the file's own length, not by the client's claim.
dd if="$ARTIFACT" of="$WORK/chunk0" bs=1 count="$CHUNK" status=none
p "$WORK/m-badoff" --method POST --path /api/update/upload --header "$SESS" --header "$CSRHDR" \
    --header "x-ghm-offset: 100" --body "$WORK/chunk0" >/dev/null
check "upload: a chunk at the wrong offset is refused" 409 "$(status_of "$WORK/m-badoff")"
has "upload: naming the chunk order" "$WORK/m-badoff" '"reason":"chunk-sequence"'
# The first chunk at offset 0 is accepted.
p "$WORK/m-first" --method POST --path /api/update/upload --header "$SESS" --header "$CSRHDR" \
    --header "x-ghm-offset: 0" --body "$WORK/chunk0" >/dev/null
check "upload: the first chunk is accepted" 200 "$(status_of "$WORK/m-first")"
# A duplicate of the first chunk is refused: the file says it already has those bytes.
p "$WORK/m-dup" --method POST --path /api/update/upload --header "$SESS" --header "$CSRHDR" \
    --header "x-ghm-offset: 0" --body "$WORK/chunk0" >/dev/null
check "upload: a duplicate chunk is refused" 409 "$(status_of "$WORK/m-dup")"
# Discard and restart the upload for the real test.
p "$WORK/m-reset" --method POST --path /api/update/discard --header "$SESS" --header "$CSRHDR" >/dev/null
check "upload: discard resets the stage" 200 "$(status_of "$WORK/m-reset")"
# Re-post the manifest to start staging again.
p "$WORK/m-repost" --method POST --path /api/update/manifest --header "$SESS" --header "$CSRHDR" \
    --header "x-ghm-signature: $(sed -n '1p' "$REL/releases/good/manifest.json.hex")" \
    --body "$REL/releases/good/manifest.json" >/dev/null
check "upload: the manifest is accepted again" 200 "$(status_of "$WORK/m-repost")"
# And a chunk that would go past the declared size is refused before it is written.
oversize=$((CHUNK + 1))
dd if="$ARTIFACT" of="$WORK/chunk-big" bs=1 count="$oversize" status=none
p "$WORK/m-over" --method POST --path /api/update/upload --header "$SESS" --header "$CSRHDR" \
    --header "x-ghm-offset: 0" --body "$WORK/chunk-big" >/dev/null
check "upload: a chunk bigger than the cap is refused" 409 "$(status_of "$WORK/m-over")"

# Now the real upload: four chunks, each 40 KiB.
off=0
n=0
while [ "$off" -lt "$ARTIFACT_SIZE" ]; do
    end=$((off + CHUNK))
    [ "$end" -gt "$ARTIFACT_SIZE" ] && end=$ARTIFACT_SIZE
    n=$((n + 1))
    dd if="$ARTIFACT" of="$WORK/chunk-$n" bs=1 skip="$off" count="$((end - off))" status=none
    p "$WORK/m-up-$n" --method POST --path /api/update/upload --header "$SESS" --header "$CSRHDR" \
        --header "x-ghm-offset: $off" --body "$WORK/chunk-$n" >/dev/null
    check "upload: chunk $n at $off accepted" 200 "$(status_of "$WORK/m-up-$n")"
    received=$(jf "$WORK/m-up-$n" received_bytes)
    check "upload: the record counts the bytes" "$end" "$received"
    # The count and the file have to agree: an in-memory number that the filesystem does not
    # back would survive as a promise the activation step then has nothing to read.
    check "upload: and the stage file holds them" "$end" "$(size_of "$STAGE/stage-app")"
    off=$end
done
check "upload: four chunks for 150 KiB" 4 "$n"

# Finish: the file is re-hashed from disk and compared to the manifest's promise.
p "$WORK/m-fin" --method POST --path /api/update/upload/finish --header "$SESS" --header "$CSRHDR" >/dev/null
check "upload: finish is 200" 200 "$(status_of "$WORK/m-fin")"
ls -la "$STAGE/" >"$WORK/stage-after-finish" 2>&1
check "upload: the machine is pending" "pending" "$(jf "$WORK/m-fin" update_phase)"
check "upload: the digest matches the manifest's promise" "$ARTIFACT_SHA" "$(jf "$WORK/m-fin" staged_digest)"
check "upload: and the version is the one the manifest named" "9.9.1" "$(jf "$WORK/m-fin" pending_version)"

# Approve is the only step that changes what runs. The dispatch is synchronous and the decision is
# not: the helper records the transaction, the live file becomes the candidate, the report
# acknowledges the request, and the manager enters trial. Whether it ends in a commit is published
# afterwards, by the transaction.
start_app
ok "daemon: the fake collector is running with the right comm"

ls -la "$STAGE/" >"$WORK/stage-before-approve" 2>&1
p "$WORK/m-appr" --method POST --path /api/update/approve --header "$SESS" --header "$CSRHDR" >/dev/null
ls -la "$STAGE/" >"$WORK/stage-after-approve" 2>&1
check "upload: approve is 200" 200 "$(status_of "$WORK/m-appr")"
check "upload: the machine is in trial" "trial" "$(jf "$WORK/m-appr" update_phase)"
check "upload: the live file is the candidate" "$ARTIFACT_SHA" "$(sha_of "$WORK/app-live")"
has "upload: the trial report says ok" "$WORK/gh-update-report" "op=update-trial"
has "upload: and no detail" "$WORK/gh-update-report" "detail=none"
has "upload: the init script was called" "$WORK/restarts.log" "restart"

# Trial: the manager's tick reads the mirror the transaction published and closes the record.
# Poll until the phase changes or the 60 s timeout expires.
i=0
phase=trial
while [ "$phase" = trial ] && [ "$i" -lt 60 ]; do
    sleep 1
    p "$WORK/m-pol-$i" --path /api/update --header "$SESS" >/dev/null
    phase=$(jf "$WORK/m-pol-$i" update_phase)
    i=$((i + 1))
done
check "upload: trial completes within a minute" "committed" "$phase"
# The loop left `i` one past the response it saw the answer in.
last=$((i - 1))
check "upload: the known-good version is the new one" "9.9.1" "$(jf "$WORK/m-pol-$last" known_good_version)"
check "upload: and the factory is no longer what runs" "false" "$(jf "$WORK/m-pol-$last" known_good_factory)"
has "upload: the known-good record was written" "$ST/known-app" "version=9.9.1"
has "upload: and carries the counter that blocks a replay" "$ST/known-app" "counter=909001"
has "upload: and the digest of what is running" "$ST/known-app" "digest=$ARTIFACT_SHA"
has "upload: and says the factory app is no longer what runs" "$ST/known-app" "factory=no"
check "upload: the known-good record is mode 600" 600 "$(mode_of "$ST/known-app")"
# The update record is gone: the transaction is over, and a leftover record would be a
# promise about a state the device no longer has.
[ -e "$ST/update-txn" ] && bad "upload: the transaction record survived the commit" ||
    ok "upload: the transaction record is gone once committed"
[ -e "$STAGE/stage-app" ] && bad "upload: the staged bytes survived the commit" ||
    ok "upload: the staged bytes are gone once committed"

# A replay of the same release is refused, and the refusal is a different token from a signature
# failure: the document is authentic, the device just has it already.
p "$WORK/m-replay" --method POST --path /api/update/manifest --header "$SESS" --header "$CSRHDR" \
    --header "x-ghm-signature: $(sed -n '1p' "$REL/releases/good/manifest.json.hex")" \
    --body "$REL/releases/good/manifest.json" >/dev/null
check "replay: the same release is refused" 400 "$(status_of "$WORK/m-replay")"
has "replay: naming the counter, not the signature" "$WORK/m-replay" '"manifest_refusal":"replay-rejected"'
# And an older release is refused for the same reason, with a different token.
p "$WORK/m-old" --method POST --path /api/update/manifest --header "$SESS" --header "$CSRHDR" \
    --header "x-ghm-signature: $(sed -n '1p' "$REL/variants/old_counter.json.hex")" \
    --body "$REL/variants/old_counter.json" >/dev/null
check "replay: an older release is refused" 400 "$(status_of "$WORK/m-old")"
has "replay: naming the downgrade, not the signature" "$WORK/m-old" '"manifest_refusal":"downgrade-rejected"'

# The daemon is still running; the trial has nothing more to say.
stop_app

# ---------------------------------------------------------------------------
# 5. the GitHub path: a fetch the device drives itself, and what the host sees
# ---------------------------------------------------------------------------
# This board has no real-time clock, so `--release-clock` is the operator's assertion that time
# is available. A separate instance owns that assertion: the download is a multi-minute sequence
# of ticks and it must not interfere with the upload state machine above.
# The first instance has to be really gone: two servers on one state directory would both write
# the same records, and a pass would prove nothing about which one answered.
stop u1
PORT=$((SPORT + 10))
start_serve fetch2 "$PORT" --release-clock
wait_ready "$PORT" || die "the fetch instance never came up"
ok "fetch: an instance with the clock asserted"
relogin f
p "$WORK/f-view" --path /api/update --header "$SESS" >/dev/null
check "fetch: the GitHub path is open here" "true" "$(jf "$WORK/f-view" github_available)"
check "fetch: and the first instance's update is gone with it" "none" "$(jf "$WORK/f-view" update_phase)"

# The release to fetch has to be one the device does not already have: section 4 committed 9.9.1,
# and fetching it again is the replay case, already proven there. So the alias points at the newer
# release, whose bytes differ, which is also the only way to tell "installed what the manifest
# described" from "installed something".
use_release newer
NEW_SHA=$("$PY" -c 'import json,sys; print(json.load(open(sys.argv[1]))["sha256"])' "$LATEST/manifest-stable.json")
NEW_VER=$("$PY" -c 'import json,sys; print(json.load(open(sys.argv[1]))["version"])' "$LATEST/manifest-stable.json")
NEW_SIZE=$("$PY" -c 'import json,sys; print(json.load(open(sys.argv[1]))["size"])' "$LATEST/manifest-stable.json")
: >"$WORK/access.log"
p "$WORK/f-check" --method POST --path /api/update/check --header "$SESS" --header "$CSRHDR" >/dev/null
check "fetch: asking for a check is accepted" 200 "$(status_of "$WORK/f-check")"
# Arming a fetch is not yet a transaction: the record only appears once a manifest has been
# verified, so "staging" here would mean the device had accepted bytes it had not read. What the
# response must show is which step of the download the machine is on.
check "fetch: nothing is staged by the act of asking" "none" "$(jf "$WORK/f-check" update_phase)"
check "fetch: the download is armed at the manifest step" "manifest" "$(jf "$WORK/f-check" download_stage)"
# A second check, seconds after the first, is refused without touching the network: a polling
# console must not be able to turn "release host is slow" into a queue of handshakes.
p "$WORK/f-rapid" --method POST --path /api/update/check --header "$SESS" --header "$CSRHDR" >/dev/null
check "fetch: asking twice in a row is refused" 409 "$(status_of "$WORK/f-rapid")"
has "fetch: and says the request was too soon" "$WORK/f-rapid" '"reason":"check-too-soon"'

# The fetch is tick-driven: one bounded Range request per step, never one long connection.
i=0
while [ "$i" -lt 120 ]; do
    p "$WORK/f-poll-$i" --path /api/update --header "$SESS" >/dev/null
    [ "pending" = "$(jf "$WORK/f-poll-$i" update_phase)" ] && break
    [ "failed" = "$(jf "$WORK/f-poll-$i" update_phase)" ] && break
    i=$((i + 1))
    sleep 1
done
check "fetch: the release arrives and stands ready" "pending" "$(jf "$WORK/f-poll-$i" update_phase)"
check "fetch: the version is the one the alias named" "$NEW_VER" "$(jf "$WORK/f-poll-$i" pending_version)"
check "fetch: the digest of what arrived is the promised one" "$NEW_SHA" \
    "$(jf "$WORK/f-poll-$i" staged_digest)"
check "fetch: every byte the manifest counted" "$NEW_SIZE" "$(jf "$WORK/f-poll-$i" pending_bytes)"
check "fetch: and it came from GitHub, not from an upload" "github" "$(jf "$WORK/f-poll-$i" update_source)"
# The bytes are the artifact the host published, not merely a file whose digest happens to
# match the manifest: the digest is recomputed here from the source of truth.
check "fetch: the staged file hashes to the published digest" "$NEW_SHA" "$(sha_of "$STAGE/stage-app")"

# What the release host saw. Every one of these is a property of the client that a maintainer
# can only learn from their access log, which is why the mock records them.
grep -c 'GET /pando85/GoHeishaMon/releases/latest/download/manifest-stable.json' "$WORK/access.log" |
    { read -r n; [ "$n" -ge 1 ] && ok "fetch: the manifest was read from the release host ($n)" || bad "fetch: no manifest request"; }
grep -q 'GET /pando85/GoHeishaMon/releases/latest/download/manifest-stable.json.sig' "$WORK/access.log" &&
    ok "fetch: and its detached signature, as a separate object" || bad "fetch: no signature request"
# The candidate is fetched from the versioned path, never the latest alias: the alias
# is the promise, and bytes downloaded from it after the promise was read could be a
# different release than the one that was verified.
art_of=$(rel_of newer version)
grep -q "GET /pando85/GoHeishaMon/releases/download/v$art_of/goheishamon-mips-linux-softfloat" "$WORK/access.log" &&
    ok "fetch: then the artifact by tag" || bad "fetch: no artifact request"
# The order in the log is the invariant: nothing of the candidate may be requested
# before the manifest and its signature have both been read. A client that started
# the download while still deciding would leave bytes on the stack for a release it
# then refused.
sig_line=$(grep -an 'GET .*manifest-stable.json.sig host=' "$WORK/access.log" | sed -n 's/^\([0-9]*\):.*/\1/p' | head -1)
art_line=$(grep -an "GET .*/releases/download/.* host=" "$WORK/access.log" | sed -n 's/^\([0-9]*\):.*/\1/p' | head -1)
if [ -n "$sig_line" ] && [ -n "$art_line" ] && [ "$art_line" -gt "$sig_line" ]; then
    ok "fetch: the candidate was only requested after the signature was read"
else
    bad "fetch: the candidate was requested before it was authenticated (sig line ${sig_line:-none}, artifact line ${art_line:-none})"
fi
# And the alias path is asked for exactly twice: the manifest and the signature.
alias_reqs=$(grep -c 'GET .*latest/download/.* host=' "$WORK/access.log")
check "fetch: the fixed alias is read for the manifest and its signature only" 2 "$alias_reqs"
grep -c ' range=bytes=' "$WORK/access.log" |
    { read -r n; [ "$n" -ge 3 ] && ok "fetch: in bounded Range chunks ($n requests)" || bad "fetch: not fetched in chunks"; }
# Every recorded request must show an absent credential header. Counting the ones that do and
# comparing against the number of requests is the difference between "one request was clean" and
# "none of them leaked".
reqs=$(grep -c ' host=' "$WORK/access.log")
nocook=$(grep -c ' cookie=- ' "$WORK/access.log")
noauth=$(grep -c ' auth=- ' "$WORK/access.log")
check "fetch: every request showed no cookie" "$reqs" "$nocook"
check "fetch: and every request showed no credentials" "$reqs" "$noauth"
check "fetch: none carried credentials either" 0 "$(grep -c ' auth=[^-]' "$WORK/access.log")"
check "fetch: 0 cookies reached the release host" 0 "$(grep -c ' cookie=[^-]' "$WORK/access.log")"
grep -q ' host=github.com ' "$WORK/access.log" && ok "fetch: the Host names the release host" || bad "fetch: no Host"
grep -q ' ua=goheishamon-manager/' "$WORK/access.log" && ok "fetch: and the client identifies itself" || bad "fetch: no user agent"

# Approving a downloaded release is the same transaction path already proven above, so this asserts
# only that it works from `github` rather than from `upload`. The transaction judges the candidate it
# installed, so a collector has to be running for the trial to end in a commit; the fake daemon is
# started again here for exactly that.
start_app
p "$WORK/f-approve" --method POST --path /api/update/approve --header "$SESS" --header "$CSRHDR" >/dev/null
check "fetch: the downloaded release activates" 200 "$(status_of "$WORK/f-approve")"
if wait_phase committed f 60; then
    ok "fetch: trial completes and the release is committed"
else
    bad "fetch: the download never reached committed (phase $(jf "$WORK/f-poll-$i" update_phase))"
fi
stop_app
# Probation passing *is* the commit. There is deliberately no endpoint that lets a console
# declare an unobserved release good, because that would undo the observation window, so a
# request for one is refused rather than pretended to.
p "$WORK/f-commit" --method POST --path /api/update/commit --header "$SESS" --header "$CSRHDR" >/dev/null
check "fetch: no endpoint commits a release by hand" 404 "$(status_of "$WORK/f-commit")"
p "$WORK/f-done" --path /api/update --header "$SESS" >/dev/null
check "fetch: the console shows the release as accepted" "committed" \
    "$(jf "$WORK/f-done" update_phase)"
check "fetch: the committed release is the one fetched" "$(rel_of newer version)" \
    "$(jf "$WORK/f-done" known_good_version)"
check "fetch: with the counter that blocks a replay" "$(rel_of newer counter)" \
    "$(jf "$WORK/f-done" known_good_counter)"
# `committed` is what a process that just applied a release should keep saying; the durable
# record is a different thing, and that one has to be gone: an ended transaction left on
# disk would be reconciled on the next boot as though it were still in flight.
check "fetch: with nothing left to act on" 0 "$([ -e "$ST/update-txn" ] && echo 1 || echo 0)"
[ -e "$STAGE/stage-app" ] && bad "fetch: staged bytes survived the commit" ||
    ok "fetch: the staged candidate is gone once committed"
# The durable half of the promise: known-good names the release that came off GitHub,
# with its counter, its digest, and the fact that the factory binary is no longer what
# runs. Without this record the next release has nothing to be measured against.
has "fetch: known-good records the fetched version" "$ST/known-app" "version=$(rel_of newer version)"
has "fetch: known-good records the fetched counter" "$ST/known-app" "counter=$(rel_of newer counter)"
has "fetch: known-good records the fetched digest" "$ST/known-app" "digest=$NEW_SHA"
has "fetch: known-good says the factory is not what runs" "$ST/known-app" "factory=no"

# And the same truth after a boot, from the record rather than from memory: the console
# has nothing in flight, and the release it considers good is still the one that came off
# GitHub. This is the state every future release is measured against.
free_port "$SERVE_TAG" "$PORT" || die "fetch: the instance would not exit"
start_serve fetch3 "$PORT" --release-clock
wait_ready "$PORT" || die "fetch: the restarted instance never came up"
relogin f
p "$WORK/f-boot" --path /api/update --header "$SESS" >/dev/null
check "fetch: after a restart the console is empty" "none" "$(jf "$WORK/f-boot" update_phase)"
check "fetch: and the release is still the known-good one" "$(rel_of newer version)" \
    "$(jf "$WORK/f-boot" known_good_version)"
check "fetch: with the counter still raised" "$(rel_of newer counter)" \
    "$(jf "$WORK/f-boot" known_good_counter)"


# ---------------------------------------------------------------------------
# 6. the release host misbehaving: the fetch stops, and names what failed
# ---------------------------------------------------------------------------
# Each case restarts the instance. That is deliberate: the minimum interval between checks is a
# minute, so asking twice in quick succession would test the throttle rather than the transport,
# and "this is what a bad answer looks like" is a claim about a fresh machine.
# await_fetch PREFIX LIMIT: wait for the fetch this instance is running to finish, then echo
# the phase it ended in. The phase alone is not a terminal signal: a fresh process reports
# `failed` from the record it reconciled at boot, before the check it was just asked to run
# has made any progress. download_stage is present only while a step is in flight, so "no
# stage, and a terminal phase" is the honest answer to "is the fetch over?".
await_fetch() { # await_fetch PREFIX LIMIT
    prefix=$1
    limit=$2
    i=0
    while [ "$i" -lt "$limit" ]; do
        p "$WORK/$prefix-f-$i" --path /api/update --header "$SESS" >/dev/null
        phase=$(jf "$WORK/$prefix-f-$i" update_phase)
        stage=$(jf "$WORK/$prefix-f-$i" download_stage)
        if [ -z "$stage" ]; then
            case "$phase" in
                pending|staged|failed) printf '%s\n' "$phase"; return 0 ;;
            esac
        fi
        i=$((i + 1))
        sleep 1
    done
    printf 'timeout\n'
    return 1
}

restart_fetch() { # restart_fetch TAG MODE: a serving instance on $PORT, host in MODE
    free_port "${SERVE_TAG:-$1}" "$PORT" ||
        die "the instance ${SERVE_TAG:-$1} would not release $PORT"
    printf '%s\n' "$2" >"$WORK/mode"
    start_serve "$1" "$PORT" --release-clock
    wait_ready "$PORT" || die "the instance on $PORT never came up"
    relogin "$1"
    : >"$WORK/access.log"
    p "$WORK/$1-chk" --method POST --path /api/update/check --header "$SESS" --header "$CSRHDR" >/dev/null
    check "$1: the check is accepted" 200 "$(status_of "$WORK/$1-chk")"
}

# watch_reason TAG: the transport token the download reported, polled while it is still alive.
# The machine's own reason ("download-failed") says something went wrong; the transport token
# says what, and an operator reading the console needs the second one.
watch_reason() { # watch_reason TAG -> prints the token, empty if none was ever visible
    tag=$1
    i=0
    while [ "$i" -lt 40 ]; do
        p "$WORK/$tag-r-$i" --path /api/update --header "$SESS" >/dev/null
        got=$(jf "$WORK/$tag-r-$i" download_reason)
        [ -n "$got" ] && { printf '%s\n' "$got"; return 0; }
        i=$((i + 1))
        sleep 1
    done
    printf '\n'
    return 1
}

use_release next

# fetch_to_pending TAG: ask this instance for a release and wait until the candidate is
# staged or the attempt fails. There is no automatic background check in this build -- the
# device only talks to GitHub when an operator asks -- so every section that needs a pending
# release has to start one itself. The poll is bounded and the caller asserts the outcome, so
# a host that stops answering shows up as a failed check rather than a hung suite.
fetch_to_pending() { # fetch_to_pending TAG
    tag=$1
    p "$WORK/$tag-chk" --method POST --path /api/update/check --header "$SESS" --header "$CSRHDR" >/dev/null
    if [ "200" != "$(status_of "$WORK/$tag-chk")" ]; then
        printf 'no-check(%s)\n' "$(status_of "$WORK/$tag-chk")"
        return 1
    fi
    await_fetch "$tag" 120
}

failure_case() { # failure_case DESC TAG MODE WANT_TOKEN
    desc=$1
    tag=$2
    mode=$3
    want=$4
    restart_fetch "$tag" "$mode"
    got=$(watch_reason "$tag")
    check "$desc: the transport names the failure" "$want" "$got"
    i=0
    while [ "$i" -lt 60 ]; do
        p "$WORK/$tag-f-$i" --path /api/update --header "$SESS" >/dev/null
        [ "failed" = "$(jf "$WORK/$tag-f-$i" update_phase)" ] && break
        i=$((i + 1))
        sleep 1
    done
    check "$desc: the update ends failed rather than stuck" "failed" "$(jf "$WORK/$tag-f-$i" update_phase)"
    check "$desc: and says the download failed" "download-failed" "$(jf "$WORK/$tag-f-$i" update_reason)"
    # Three strikes, then silence: a device on a metered link must not hammer a host that is
    # already answering badly.
    tries=$(grep -c ' host=' "$WORK/access.log")
    [ "$tries" -le 12 ] && ok "$desc: it stopped trying ($tries requests)" ||
        bad "$desc: retried without bound ($tries requests)"
    [ -e "$STAGE/stage-app" ] && bad "$desc: left partial bytes behind" ||
        ok "$desc: no partial candidate survives the failure"
}

failure_case "missing artifact" f404 missing-artifact "http-status-refused"
failure_case "ignored range" fnorange no-range "range-not-respected"
failure_case "short body" fshort truncate "content-length-mismatch"
failure_case "off-allowlist redirect" fredir redirect-artifact "redirect-off-allowlist"
# No request may have left the device for the host the redirect named.
grep -q ' host=evil.example ' "$WORK/access.log" && bad "off-allowlist redirect: asked the refused host" ||
    ok "off-allowlist redirect: never contacted the off-allowlist host"
failure_case "closed connection" fdrop drop "connection-closed"
failure_case "no release at all" fnone missing "http-status-refused"
# A host that accepts the connection and then says nothing. The point of this case is the bound:
# one step blocks the server loop for at most the download transfer budget, and then the fetch
# gives up rather than holding the console open indefinitely.
failure_case "silent host" fhang hang "timed-out"

# The legal hop: GitHub answers a release download with a redirect to its CDN, and a device that
# refused it could not download anything. This must succeed end to end.
restart_fetch flok redirect-allowed
# `pending` here is the whole claim: the hop was followed, the CDN answered, and the bytes
# verified. A refused hop and a truncated body both fail too, so the reason is part of the
# message, and the digests are compared in full because two empty strings are equal.
fl_state=$(await_fetch flok 90)
p "$WORK/flok-final" --path /api/update --header "$SESS" >/dev/null
check "redirect to the CDN: the release still arrives (reason $(jf "$WORK/flok-final" download_reason))" \
    "pending" "$fl_state"
check "redirect to the CDN: with the promised digest" "$(rel_of next sha256)" \
    "$(jf "$WORK/flok-final" staged_digest)"

# A release that arrived but was never approved stays pending until it is thrown away, and the
# next sections want to fetch something. Discarding is the operator's "no", and it has to leave
# nothing behind.
p "$WORK/flok-d" --method POST --path /api/update/discard --header "$SESS" --header "$CSRHDR" >/dev/null
check "redirect to the CDN: and the offer can still be declined" 200 "$(status_of "$WORK/flok-d")"
[ -e "$STAGE/stage-app" ] && bad "discard: the candidate survived a refusal" ||
    ok "discard: declining an offer removes its bytes"
free_port flok "$PORT" || die "the instance on $PORT would not exit"
printf 'normal\n' >"$WORK/mode"

# ---------------------------------------------------------------------------
# 6b. the certificate's dates, because "verified HTTPS" has three parts
# ---------------------------------------------------------------------------
# docs/device-management.md asks for HTTPS with a valid chain, hostname *and time*. The time half
# is not a policy the manager can implement for itself: library/x509_crt.c sets
# MBEDTLS_X509_BADCERT_EXPIRED and MBEDTLS_X509_BADCERT_FUTURE only inside
# `#if defined(MBEDTLS_HAVE_TIME_DATE)` (x509_crt.c:2565-2573 in 3.6.2), and the function that
# reads the clock for those comparisons, mbedtls_x509_time_gmtime, is compiled out without it. So
# with MBEDTLS_HAVE_TIME alone, an expired release host completes the handshake, the chain and the
# hostname both check out, and every other TLS assertion in this file passes while the device has
# verified nothing about dates. These cases are the regression for that.
#
# Each fixture is a separate key and a separate self-signed certificate carrying the same subject,
# the same four SANs, the same extensions and the same signature algorithm; the only thing that
# varies is the validity window. And both ends move together: the host presents that certificate
# and the manager pins that same PEM as its CA, so a refusal cannot be a trust failure wearing a
# date failure's clothes, and the accepted case cannot be a pinning accident.
CERTS="$REL/certs"
# The behavioural cases below are the proof; this is the diagnostic that says which half regressed
# if they ever stop agreeing. mbedtls_x509_time_gmtime exists only when MBEDTLS_HAVE_TIME_DATE is
# defined, so its absence would mean every date in this file is being ignored by the library rather
# than by the device. tls-probe is the binary inspected because it links the same library tree as
# the manager and keeps its symbol table -- the ReleaseSafe MIPS manager is stripped, and the
# guard for that one lives in build_mbedtls.sh, where the tree is built.
check "cert: the linked library can compare certificate dates" 1 \
    "$(nm "$PROBE" 2>/dev/null | grep -c ' mbedtls_x509_time_gmtime$')"
[ -f "$CERTS/valid/server-cert.pem" ] ||
    die "no certificate fixtures (mkrelease.py writes certs/{valid,expired,future})"

cert_state() { # cert_state PEM: valid|expired|future, read from the certificate, not from a name
    "$PY" - "$1" <<'PYCERT'
import datetime
import sys

from cryptography import x509

crt = x509.load_pem_x509_certificate(open(sys.argv[1], "rb").read())
now = datetime.datetime.now(datetime.timezone.utc)
# cryptography >= 42 exposes the *_utc properties; ubuntu-24.04 ships 41.x,
# where the naive properties are already UTC. Support both.
nva = getattr(crt, "not_valid_after_utc", None)
if nva is None:
    nva = crt.not_valid_after.replace(tzinfo=datetime.timezone.utc)
nvb = getattr(crt, "not_valid_before_utc", None)
if nvb is None:
    nvb = crt.not_valid_before.replace(tzinfo=datetime.timezone.utc)
if nva < now:
    print("expired")
elif nvb > now:
    print("future")
else:
    print("valid")
PYCERT
}

port_listening() { # port_listening PORT: 0 while something accepts a connection on loopback:PORT
    "$PY" - "$1" <<'PYCERT'
import socket
import sys

sock = socket.socket()
sock.settimeout(0.3)
try:
    sock.connect(("127.0.0.1", int(sys.argv[1])))
    up = True
except OSError:
    up = False
sock.close()
sys.exit(0 if up else 1)
PYCERT
}

serve_with_cert() { # serve_with_cert LABEL DIR: the release host, on the certificate in DIR
    sc_label=$1
    sc_dir=$2
    [ -f "$sc_dir/server-cert.pem" ] && [ -f "$sc_dir/server-key.pem" ] ||
        die "cert/$sc_label: no certificate material in $sc_dir"
    stop "$RELEASE_TAG"
    stop "release-$sc_label"
    i=0
    while port_listening "$GPORT" && [ "$i" -lt 100 ]; do i=$((i + 1)); sleep 0.1; done
    port_listening "$GPORT" && die "cert/$sc_label: nothing would release port $GPORT"
    sc_mark=$(wc -c <"$SRVLOG")
    start "release-$sc_label" "$PY" "$TESTS/m4server.py" "$REL/webroot" "$GPORT" \
        "$sc_dir/server-cert.pem" "$sc_dir/server-key.pem" "$WORK/access.log" "$WORK/mode"
    # Only what this start appended counts as readiness. The log is shared by every host this
    # suite has run, so an older `ready` line would let a server that never came up be mistaken
    # for a healthy one -- and a TLS section whose host is down proves refusal, not acceptance.
    i=0
    while [ "$i" -lt 100 ]; do
        if tail -c +"$((sc_mark + 1))" "$SRVLOG" 2>/dev/null | grep -q ready; then break; fi
        i=$((i + 1))
        sleep 0.1
    done
    tail -c +"$((sc_mark + 1))" "$SRVLOG" 2>/dev/null | grep -q ready ||
        die "cert/$sc_label: the host never reported ready on $GPORT"
    RELEASE_TAG="release-$sc_label"
    REL_CA="$sc_dir/ca-bundle.pem"
    [ -f "$REL_CA" ] || die "cert/$sc_label: no CA bundle at $REL_CA"
    ok "cert/$sc_label: the host is serving, and the manager pins exactly this PEM"
}

cert_case() { # cert_case NAME WANT: fetch against certs/NAME, expecting WANT to decide the answer
    cc_name=$1
    cc_want=$2
    # Asserted from the PEM itself: a fixture whose window is not what its name claims turns the
    # refusal below into an unexplained event rather than evidence about dates.
    check "cert/$cc_name: the fixture's own window says $cc_want" "$cc_want" \
        "$(cert_state "$CERTS/$cc_name/server-cert.pem")"
    # The helper's report file is what earlier activations left behind, and it is the only record
    # of "the helper was called", so it is cleared before the case rather than interpreted as
    # debris from it. Same reason refuse() in §3 clears it before every manifest variant.
    rm -f "$WORK/gh-update-report"
    serve_with_cert "$cc_name" "$CERTS/$cc_name"
    cc_live=$(sha_of "$WORK/app-live")
    restart_fetch "cc-$cc_name" normal
    if [ "$cc_want" = valid ]; then
        # The control. Without a case that succeeds under identical settings, "the dates are
        # checked" is indistinguishable from "TLS is broken", and the two have opposite fixes.
        cc_state=$(await_fetch "cc-$cc_name" 120)
        p "$WORK/cc-$cc_name-view" --path /api/update --header "$SESS" >/dev/null
        check "cert/valid: a certificate inside its window is accepted (reason $(jf "$WORK/cc-$cc_name-view" download_reason))" \
            "pending" "$cc_state"
        check "cert/valid: with the digest the manifest promised" "$(rel_of next sha256)" \
            "$(jf "$WORK/cc-$cc_name-view" staged_digest)"
        p "$WORK/cc-$cc_name-d" --method POST --path /api/update/discard \
            --header "$SESS" --header "$CSRHDR" >/dev/null
        check "cert/valid: and the offer is declined to leave the state clean" 200 \
            "$(status_of "$WORK/cc-$cc_name-d")"
        return 0
    fi
    got=$(watch_reason "cc-$cc_name")
    check "cert/$cc_name: the transport names the certificate, not the network" \
        "tls-certificate-invalid" "$got"
    # What the machine ends in is worth stating exactly, and it is not `failed`. A handshake
    # refusal happens before any manifest has been verified, so there is no transaction record
    # for anything to fail: abortFetch() transitions a record that is already `staging`, and §5
    # already asserts that arming a fetch creates nothing. So the honest claim here is the
    # stronger one -- nothing durable survives, and nothing stays in flight -- read from the
    # response itself rather than from the last file the loop happened to write.
    cc_phase=""
    cc_stage="unset"
    cc_pending="unset"
    i=0
    while [ "$i" -lt 40 ]; do
        p "$WORK/cc-$cc_name-a-$i" --path /api/update --header "$SESS" >/dev/null
        cc_stage=$(jf "$WORK/cc-$cc_name-a-$i" download_stage)
        cc_phase=$(jf "$WORK/cc-$cc_name-a-$i" update_phase)
        cc_pending=$(jf "$WORK/cc-$cc_name-a-$i" pending_version)
        [ -z "$cc_stage" ] && break
        i=$((i + 1))
        sleep 1
    done
    check "cert/$cc_name: the attempt is over rather than wedged mid-flight" "" "$cc_stage"
    check "cert/$cc_name: no record exists for the refusal to have failed ($cc_phase)" "none" \
        "$cc_phase"
    check "cert/$cc_name: and nothing was written to the state directory" 0 \
        "$([ -e "$ST/update-txn" ] && echo 1 || echo 0)"
    # The order of the claims matters. An expired chain must be refused during the handshake, so
    # the release host never sees an HTTP request: that is what "before any staging or activation"
    # means in observable terms, and it is checkable from the server side rather than only from
    # the device's own account of itself.
    check "cert/$cc_name: the release host answered no request at all" 0 \
        "$(grep -c ' host=' "$WORK/access.log")"
    [ -e "$STAGE/stage-app" ] && bad "cert/$cc_name: left a candidate on the stack" ||
        ok "cert/$cc_name: nothing was staged"
    [ -e "$WORK/gh-update-report" ] && bad "cert/$cc_name: consulted the activation helper" ||
        ok "cert/$cc_name: the helper was never invoked"
    check "cert/$cc_name: the live application is still the bytes it was" "$cc_live" \
        "$(sha_of "$WORK/app-live")"
    check "cert/$cc_name: and the console offers nothing to approve" "" "$cc_pending"
}

# The bundle's own certificate is in its window by construction (mkrelease.py writes a window
# relative to the moment the fixtures are made), and that is checked here because the suite used
# to hardcode 2026-01-01: a fixture with an absolute window turns this whole file into a date
# bomb that goes off as an unexplained TLS failure.
check "cert: the default host certificate is inside its own window" "valid" \
    "$(cert_state "$REL/server-cert.pem")"

cert_case valid valid
cert_case expired expired
cert_case future future

# Back on the bundle's own material for every section below, with the mode file unchanged. The host
# that was serving the last fixture is retired with it: an instance pinning a CA its host no longer
# presents would make every later refusal ambiguous between "the device is wrong" and "the harness
# is", and the ambiguity would land on sections whose subject is not certificates at all. REL_CA is
# then cleared, so §7 onward takes exactly the default the earlier sections used -- the same code
# path as before this section existed -- rather than a bundle PEM reached by a different route.
# (serve_with_cert retires $RELEASE_TAG itself, which is why the tag is tracked: guessing "the
#  last one started" is how a host stays holding $GPORT and the next case fails for a reason
#  that has nothing to do with what it tests.)
serve_with_cert bundle "$REL"
REL_CA=""

# ---------------------------------------------------------------------------
# 7. durability: kill -9 at every step that writes
# ---------------------------------------------------------------------------
# A router loses power without asking. The two files that decide the device's future are the
# transaction record and the staged candidate, so each is caught mid-write: the process is killed
# with no cleanup, no flush and no goodbye, and the restarted manager has to land somewhere a
# human would accept. Anything that cannot be trusted is discarded rather than run.

# 7a. Killed while bytes are arriving. Nothing durable was promised, so the device comes back
# exactly as it was: no update, no record, no half a candidate.
start_serve c1 "$PORT" --release-clock
wait_ready "$PORT" || die "crash: no instance to crash mid-download"
relogin c1
use_release next
setmode normal
: >"$WORK/access.log"
p "$WORK/c1-chk" --method POST --path /api/update/check --header "$SESS" --header "$CSRHDR" >/dev/null
check "crash: the download starts" 200 "$(status_of "$WORK/c1-chk")"
i=0
while [ ! -s "$STAGE/stage-app" ] && [ "$i" -lt 60 ]; do
    p "$WORK/c1-s-$i" --path /api/update --header "$SESS" >/dev/null
    [ "failed" = "$(jf "$WORK/c1-s-$i" update_phase)" ] && break
    i=$((i + 1))
    sleep 0.5
done
partial=$(size_of "$STAGE/stage-app")
lastpoll=$(ls -t "$WORK"/c1-s-* 2>/dev/null | head -1)
if [ "${partial:-0}" -gt 0 ]; then
    ok "crash: bytes had arrived when the power went ($partial of $(rel_of next size))"
else
    bad "crash: nothing had been staged, so this case proved nothing (phase $(jf "$lastpoll" update_phase), reason $(jf "$lastpoll" download_reason))"
fi
crash c1
start_serve c1 "$PORT" --release-clock
wait_ready "$PORT" || die "crash: the manager did not come back"
relogin c1
p "$WORK/c1-after" --path /api/update --header "$SESS" >/dev/null
check "crash: an interrupted download leaves no update" "none" "$(jf "$WORK/c1-after" update_phase)"
check "crash: the console reports it reconciled by discarding" "discarded" "$(jf "$WORK/c1-after" reconcile)"
[ -e "$STAGE/stage-app" ] && bad "crash: a half candidate survived the restart" ||
    ok "crash: the partial candidate is gone"
[ -e "$ST/update-txn" ] && bad "crash: a transaction record survived" ||
    ok "crash: no transaction record for a download nobody promised"
# Section 5 committed the fetched release, so that digest -- not the one uploaded in section 4
# -- is what has to still be here after an interrupted download.
check "crash: the application was never replaced" "$NEW_SHA" "$(sha_of "$WORK/app-live")"
free_port c1 "$PORT" || die "crash: c1 would not exit"

# 7b. Killed after the candidate stood ready. The offer is durable: the device must remember it,
# re-verify the bytes it is holding, and still be able to install them.
start_serve c2 "$PORT" --release-clock
wait_ready "$PORT" || die "crash2: no instance"
relogin c2
# Nothing checks the channel by itself, so this section has to ask -- the same request an
# operator makes in the console, one tick before the power is supposed to go.
c2_state=$(fetch_to_pending c2)
check "crash2: the candidate reached pending" "pending" "$c2_state"
crash c2
start_serve c2 "$PORT" --release-clock
wait_ready "$PORT" || die "crash2: the manager did not come back"
relogin c2
p "$WORK/c2-after" --path /api/update --header "$SESS" >/dev/null
check "crash2: the console answers after an unclean shutdown" 200 "$(status_of "$WORK/c2-after")"
check "crash2: the offer is still there" "pending" "$(jf "$WORK/c2-after" update_phase)"
check "crash2: the same version is promised" "$(rel_of next version)" "$(jf "$WORK/c2-after" pending_version)"
check "crash2: the same digest" "$(rel_of next sha256)" "$(jf "$WORK/c2-after" staged_digest)"
check "crash2: the record was kept, not re-fetched" "pending" "$(jf "$WORK/c2-after" reconcile)"
check "crash2: the bytes on disk still hash to the promise" "$(rel_of next sha256)" \
    "$(sha_of "$STAGE/stage-app")"
staged_evidence_matches next &&
    ok "crash2: the exact signed fetch evidence is still available" || bad "crash2: missing or changed fetch evidence"
start_app
p "$WORK/c2-ap" --method POST --path /api/update/approve --header "$SESS" --header "$CSRHDR" >/dev/null
check "crash2: the recovered candidate still activates" 200 "$(status_of "$WORK/c2-ap")"
if wait_phase committed c2 120; then
    p "$WORK/c2-fin" --path /api/update --header "$SESS" >/dev/null
    check "crash2: and commits after the restart" "$(rel_of next version)" "$(jf "$WORK/c2-fin" known_good_version)"
    # The process that committed keeps saying `committed`; that is the honest in-memory
    # answer to "what did you just do". What must be empty afterwards is the record.
    check "crash2: the process still remembers what it committed" "committed" \
        "$(jf "$WORK/c2-fin" update_phase)"
    check "crash2: and the transaction record is gone" 0 \
        "$([ -e "$ST/update-txn" ] && echo 1 || echo 0)"
else
    p "$WORK/c2-fin" --path /api/update --header "$SESS" >/dev/null
    bad "crash2: never committed (phase $(jf "$WORK/c2-fin" update_phase))"
fi
stop_app
free_port c2 "$PORT" || die "crash2: c2 would not exit"
# A boot is the only place the durable half can be read: the memory of the commit is gone,
# and the known-good record has to carry the release forward on its own.
start_serve c2b "$PORT" --release-clock
wait_ready "$PORT" || die "crash2: the instance after committing did not come back"
relogin c2
p "$WORK/c2-boot" --path /api/update --header "$SESS" >/dev/null
check "crash2: a boot after committing has nothing in flight" "none" \
    "$(jf "$WORK/c2-boot" update_phase)"
check "and it still knows the release it committed" "$(rel_of next version)" \
    "$(jf "$WORK/c2-boot" known_good_version)"
free_port c2b "$PORT" || die "crash2: c2b would not exit"

# The wrappers for the two transaction crashes: the fixture transaction, run by the real helper,
# with the manager killed either before the dispatch is recorded or just after it is acknowledged
# while the transaction is still deciding. This is how the suite reaches a state no orderly request
# can produce: on a device the manager can be rebooted or updated out from under a transaction, and
# neither crash may change what root's records say.
kill_wrapper() { # kill_wrapper NAME WHEN: WHEN is before or after the real transaction
    name=$1
    when=$2
    out="$WORK/gh_update_$name.sh"
    {
    echo '#!/bin/sh'
    echo ". \"$WORK/gh_update_source.sh\" || exit 3"
    echo ". \"$TESTS/host_update_fixture.sh\" || exit 3"
    echo 'do_trial() { fixture_trial; }'
    echo 'do_restore() { fixture_restore; }'
    echo 'do_status() { fixture_status; }'
    echo "STATE_DIR=\"$ST\""
    echo "STAGE_DIR=\"$STAGE\""
    echo "STAGED_FILE=\"$STAGE/stage-app\""
    echo "LIVE_PATH=\"$WORK/app-live\""
    echo "FACTORY_PATH=\"$WORK/app-factory\""
    echo "PREVIOUS_FILE=\"$STAGE/app-previous\""
    echo "UPDATE_TXN=\"$ST/update-txn\""
    echo "APP_INIT=\"$WORK/app_init_stub.sh\""
    echo "REPORT_FILE=\"$WORK/gh-update-report\""
    echo "REPORT_SEQ_FILE=\"$WORK/gh-update-report.seq\""
    echo "LOCK_DIR=\"$WORK/gh-update.lock\""
    echo "WORK=\"$WORK\""
    echo 'kp=$(sed -n "1p" "'"$WORK/kill.pid"'")'
    echo 'case "$1" in'
    if [ "$when" = before ]; then
        echo '    trial) [ -n "$kp" ] && kill -9 "$kp" 2>/dev/null; exit 0 ;;'
    else
        echo '    trial) do_trial_check "$@"; rc=$?'
        echo '        [ -n "$kp" ] && kill -9 "$kp" 2>/dev/null'
        echo '        exit $rc ;;'
    fi
    echo '    restore) do_restore_check "$@" ;;'
    echo '    status)  do_status ;;'
    echo '    *)       exit 2 ;;'
    echo 'esac'
    } >"$out"
    chmod 755 "$out"
    [ -s "$out" ] || die "kill_wrapper: $out is empty"
    printf '%s\n' "$out"
}

use_helper() { # use_helper NAME SCRIPT: restart the privileged helper with a different update script
    stop "$HELPER_TAG"
    i=0
    while [ -S "$SOCK" ] && [ "$i" -lt 50 ]; do i=$((i + 1)); sleep 0.1; done
    rm -f "$SOCK"
    HELPER_TAG="helper-$1"
    start "$HELPER_TAG" "$MANAGER" helper --socket "$SOCK" --allow-uid "$UID_SELF" \
        --update-script "$2" --app-init-script "$WORK/app_init_stub.sh"
    i=0
    while [ ! -S "$SOCK" ] && [ "$i" -lt 60 ]; do i=$((i + 1)); sleep 0.1; done
    [ -S "$SOCK" ] || die "use_helper: no socket after switching to $2"
}

# 7c. Killed at the moment of dispatch: the manager wrote a record promising a transaction, and the
# request died before root ever saw it. The live file is unchanged and root holds no journal. The only
# honest answer is an attempt that failed with the old release still intact and no candidate left
# behind.
kill_wrapper killbefore before >/dev/null
use_helper killbefore "$WORK/gh_update_killbefore.sh"
# 7b committed `next`, so a device at 9.9.3 cannot take 9.9.3 again: the host would be
# answered `replay-rejected` and there would be no candidate to crash on. `last` is the
# release this section installs.
use_release last
# Root's published evidence belongs to the transaction that wrote it. What 7b left behind describes
# 7b, and this section is about a device root was never asked to change, so both files go: without
# this, the crash below would be reconciled against someone else's commit and would prove nothing.
rm -f "$WORK/trial-journal" "$WORK/trial-mirror" "$ST/update-txn.committed" "$WORK/trial-runner.pid"
if [ -e "$WORK/trial-mirror" ] || [ -e "$ST/update-txn.committed" ]; then
    bad "crash3: root still holds evidence from an earlier transaction"
else
    ok "crash3: root starts with no journal and no committed counter"
fi
start_serve c3 "$PORT" --release-clock
wait_ready "$PORT" || die "crash3: no instance"
relogin c3
c3_state=$(fetch_to_pending c3)
check "crash3: a candidate stands ready" "pending" "$c3_state"
pid=$(pid_of c3)
printf '%s\n' "$pid" >"$WORK/kill.pid"
p "$WORK/c3-ap" --method POST --path /api/update/approve --header "$SESS" --header "$CSRHDR" >/dev/null
died_within "$pid" 20 || true
if [ -n "$pid" ] && ! kill -0 "$pid" 2>/dev/null; then
        ok "crash3: the manager died while the record said trial"
else
    bad "crash3: the manager survived (pid $pid), so the crash was not in trial"
fi
start_serve c3 "$PORT" --release-clock
wait_ready "$PORT" || die "crash3: the manager did not come back"
relogin c3
p "$WORK/c3-after" --path /api/update --header "$SESS" >/dev/null
check "crash3: the console answers after the crash" 200 "$(status_of "$WORK/c3-after")"
check "crash3: a dispatch that never reached root is not a success" "aborted" "$(jf "$WORK/c3-after" reconcile)"
check "crash3: the attempt is closed, not waiting" "failed" "$(jf "$WORK/c3-after" update_phase)"
check "crash3: it does not claim a committed update" 0 "$(grep -c '"update_phase":"committed"' "$WORK/c3-after")"
check "crash3: the application that runs is still the previous one" "$(rel_of next version)" "$(jf "$WORK/c3-after" known_good_version)"
[ -e "$STAGE/stage-app" ] && bad "crash3: partial bytes left behind" || ok "crash3: no candidate left in staging"
free_port c3 "$PORT" || die "crash3: c3 would not exit"

# 7d. Killed just after the dispatch was acknowledged. The transaction is root's and outlived the
# manager: the candidate is installed, the application was restarted, and root's journal says
# `running` with the decision still to come. Boot has to reopen that window rather than judge the
# candidate a second time, and the transaction has to finish the job it was already doing.
kill_wrapper killafter after >/dev/null
use_helper killafter "$WORK/gh_update_killafter.sh"
start_serve c4 "$PORT" --release-clock
wait_ready "$PORT" || die "crash4: no instance"
relogin c4
# The wrapper named below is what the helper runs, so the kill lands between the acknowledgement and
# the answer rather than around the whole transaction. A collector has to be running for this: root
# is the one that judges the candidate, and this section needs a transaction that ends in a commit.
start_app
: >"$WORK/trial-hold"
c4_state=$(fetch_to_pending c4)
check "crash4: a candidate stands ready" "pending" "$c4_state"
pid=$(pid_of c4)
printf '%s\n' "$pid" >"$WORK/kill.pid"
p "$WORK/c4-ap" --method POST --path /api/update/approve --header "$SESS" --header "$CSRHDR" >/dev/null
died_within "$pid" 20 || true
if [ -n "$pid" ] && ! kill -0 "$pid" 2>/dev/null; then
        ok "crash4: the manager died exactly after the switch was made"
else
    bad "crash4: the manager survived (pid $pid), so the switch was not followed by a crash"
fi
check "crash4: the live file really is the candidate" "$(rel_of last sha256)" "$(sha_of "$WORK/app-live")"
check "crash4: root's journal says the transaction is still running" "running" \
    "$(sed -n 's/^state=//p' "$WORK/trial-journal" | head -1)"
use_helper back "$WORK/gh_update_host.sh"
start_serve c4 "$PORT" --release-clock
wait_ready "$PORT" || die "crash4: the manager did not come back"
relogin c4
p "$WORK/c4-after" --path /api/update --header "$SESS" >/dev/null
check "crash4: the manager resumes observing the still-running root trial" "trial" "$(jf "$WORK/c4-after" reconcile)"
check "crash4: and the machine is watching, not guessing" "trial" "$(jf "$WORK/c4-after" update_phase)"
# Released: the transaction that survived the crash now makes its own decision, and the manager
# closes its record from the evidence it publishes.
rm -f "$WORK/trial-hold"
if wait_phase committed c4 120; then
    p "$WORK/c4-fin" --path /api/update --header "$SESS" >/dev/null
    check "crash4: the interrupted update finishes as committed" "$(rel_of last version)" "$(jf "$WORK/c4-fin" known_good_version)"
    check "crash4: with the counter that blocks a replay" "$(rel_of last counter)" "$(jf "$WORK/c4-fin" known_good_counter)"
    [ -e "$ST/update-txn" ] && bad "crash4: the record survived the commit" ||
        ok "crash4: the transaction record is gone once committed"
else
    p "$WORK/c4-fin" --path /api/update --header "$SESS" >/dev/null
    bad "crash4: never committed (phase $(jf "$WORK/c4-fin" update_phase))"
fi
stop_app
COMMITTED_VER=$(rel_of last version)

# ---------------------------------------------------------------------------
# 8. the way back: rollback to the release the device shipped with
# ---------------------------------------------------------------------------
# An update that installs cleanly is only half the story. The claim that matters to an owner is
# that a release which fails after booting is walked away from automatically, with no partition
# written and no reboot, and that the same way back is available on request.

# 8a. A candidate that never becomes healthy. R12: the transaction judges the candidate it installed,
# and a release with nothing running behind it fails that judgement. The rollback is the
# transaction's own response, published in root's records - not something the console has to ask for,
# and not something the manager can decide for itself.
require_no_collector
free_port c4 "$PORT" || die "restore: c4 would not exit"
use_release rolled
start_serve rb "$PORT" --release-clock
wait_ready "$PORT" || die "restore: no instance"
relogin rb
# Nothing fetches itself: the release host is contacted when the operator asks, and the clock
# assertion is what makes the GitHub path open here at all. Without this the section polls for a
# candidate that was never requested, and every assertion below it inherits the miss.
p "$WORK/rb-chk" --method POST --path /api/update/check --header "$SESS" --header "$CSRHDR" >/dev/null
check "restore: the way back starts by asking the release host" 200 "$(status_of "$WORK/rb-chk")"
i=0
while [ "$i" -lt 120 ]; do
    p "$WORK/rb-p-$i" --path /api/update --header "$SESS" >/dev/null
    [ "pending" = "$(jf "$WORK/rb-p-$i" update_phase)" ] && break
    [ "failed" = "$(jf "$WORK/rb-p-$i" update_phase)" ] && break
    i=$((i + 1))
    sleep 1
done
check "restore: the candidate stands ready" "pending" "$(jf "$WORK/rb-p-$i" update_phase)"
# The way back has to be a file the device holds, not a promise GitHub keeps: whatever happens to
# the release host, the factory image is what a failed candidate is measured against.
check "restore: the factory image is still there to go back to" "$FACTORY_SHA" "$(sha_of "$WORK/app-factory")"
: >"$WORK/restarts.log"
p "$WORK/rb-ap" --method POST --path /api/update/approve --header "$SESS" --header "$CSRHDR" >/dev/null
check "restore: the switch itself succeeds" 200 "$(status_of "$WORK/rb-ap")"
check "restore: and the candidate is live" "$(rel_of rolled sha256)" "$(sha_of "$WORK/app-live")"
i=0
phase=trial
while [ "$phase" = trial ] && [ "$i" -lt 60 ]; do
    sleep 1
    p "$WORK/rb-w-$i" --path /api/update --header "$SESS" >/dev/null
    phase=$(jf "$WORK/rb-w-$i" update_phase)
    i=$((i + 1))
done
check "restore: a release with nothing running behind it fails its observation" "restored" "$phase"
p "$WORK/rb-post" --path /api/update --header "$SESS" >/dev/null
check "restore: and says why it rolled back" "health-check-failed" "$(jf "$WORK/rb-post" update_reason)"
check "restore: the bytes running again are the factory ones" "$FACTORY_SHA" "$(sha_of "$WORK/app-live")"
# What rolled the device back has to be visible in root's records, not in the manager's: the
# dispatch was acknowledged over the report channel, and the rollback came afterwards, from the
# transaction, as published evidence.
has "restore: the dispatch was acknowledged" "$WORK/gh-update-report" "op=update-trial"
has "restore: root's own journal says it rolled the candidate back" "$WORK/trial-journal" "state=restored"
has "restore: and names the health check as the reason" "$WORK/trial-journal" "reason=health-check-failed"
# A rollback must not move the authoritative counter. The honest form of that is "whatever root has
# durably committed still names the release before this one": after 8a's crash4 the counter names
# `last`, and a record for `rolled` here would mean a build that failed its trial was written down as
# installed. An absent record is also acceptable - nothing was ever committed on this device.
_committed_ver=$(sed -n 's/^version=//p' "$ST/update-txn.committed" 2>/dev/null | head -1)
if [ "$_committed_ver" = "$(rel_of rolled version)" ]; then
    bad "restore: the committed counter records a release that failed its trial"
else
    ok "restore: a candidate that failed never moved the authoritative counter (${_committed_ver:-none})"
fi
check "restore: the application was restarted for the rollback" 2 "$(grep -c restart "$WORK/restarts.log")"
check "restore: the rollback is counted" 1 "$(jf "$WORK/rb-post" restore_count)"
check "restore: known-good still names the last release that worked" "$COMMITTED_VER" "$(jf "$WORK/rb-post" known_good_version)"
if [ -e "$STAGE/stage-app" ]; then
    bad "restore: the rolled-back candidate is still on disk"
else
    ok "restore: the candidate that failed is gone"
fi
hasnt "restore: no firmware partition was touched by the rollback" "$SRVLOG" "fwupdate"

# 8b. The same release can be offered again on purpose: nothing was ever committed, so the counter
# did not move. A device that rolled back is not bricked against that build.
# A reboot first, because the rollback record is history: boot discards it, the device is idle
# again, and the minimum interval between checks is a property of one process, not of the device.
free_port rb "$PORT" || die "retry after rollback: rb would not exit"
start_serve rb2 "$PORT" --release-clock
wait_ready "$PORT" || die "retry after rollback: no instance"
relogin rb2
p "$WORK/rb2-boot" --path /api/update --header "$SESS" >/dev/null
check "retry after rollback: boot forgets a rollback that is over" "discarded" "$(jf "$WORK/rb2-boot" reconcile)"
check "retry after rollback: and the machine is idle" "none" "$(jf "$WORK/rb2-boot" update_phase)"
p "$WORK/rb2-chk" --method POST --path /api/update/check --header "$SESS" --header "$CSRHDR" >/dev/null
check "retry after rollback: the same release is acceptable again" 200 "$(status_of "$WORK/rb2-chk")"
i=0
while [ "$i" -lt 120 ]; do
    p "$WORK/rb2-p-$i" --path /api/update --header "$SESS" >/dev/null
    [ "pending" = "$(jf "$WORK/rb2-p-$i" update_phase)" ] && break
    [ "failed" = "$(jf "$WORK/rb2-p-$i" update_phase)" ] && break
    i=$((i + 1))
    sleep 1
done
check "retry after rollback: the candidate arrives again" "pending" "$(jf "$WORK/rb2-p-$i" update_phase)"
start_app
p "$WORK/rb2-ap" --method POST --path /api/update/approve --header "$SESS" --header "$CSRHDR" >/dev/null
check "retry after rollback: and it installs when the app works" 200 "$(status_of "$WORK/rb2-ap")"
if wait_phase committed rb2 120; then
    p "$WORK/rb2-fin" --path /api/update --header "$SESS" >/dev/null
    check "retry after rollback: committed, so the counter now blocks it" "$(rel_of rolled version)" "$(jf "$WORK/rb2-fin" known_good_version)"
else
    p "$WORK/rb2-fin" --path /api/update --header "$SESS" >/dev/null
    bad "retry after rollback: never committed (phase $(jf "$WORK/rb2-fin" update_phase))"
fi
stop_app

# 8c. And the operator can pull it back by hand, which is the same code path with a different cause.
p "$WORK/rb3-rs" --method POST --path /api/update/restore --header "$SESS" --header "$CSRHDR" >/dev/null
check "operator rollback: asking for the old release is accepted" 200 "$(status_of "$WORK/rb3-rs")"
check "operator rollback: the machine is putting bytes back" "restored" "$(jf "$WORK/rb3-rs" update_phase)"
check "operator rollback: the factory application is live" "$FACTORY_SHA" "$(sha_of "$WORK/app-live")"
check "operator rollback: named as the operator's decision" "operator-requested" "$(jf "$WORK/rb3-rs" update_reason)"
check "operator rollback: counted" 2 "$(jf "$WORK/rb3-rs" restore_count)"
# The counter is not wound back by a rollback: the release that was just running stays refused, so
# an automatic check cannot push the device straight back into it.
p "$WORK/rb3-man" --method POST --path /api/update/manifest --header "$SESS" \
    --header "$CSRHDR" \
    --header "x-ghm-signature: $(sed -n '1p' "$REL/releases/rolled/manifest.json.hex")" \
    --body "$REL/releases/rolled/manifest.json" >/dev/null
check "operator rollback: the same release cannot simply be reinstalled" 400 "$(status_of "$WORK/rb3-man")"
has "operator rollback: refused by the counter, not the signature" "$WORK/rb3-man" '"manifest_refusal":"replay-rejected"'
free_port rb "$PORT" || die "operator rollback: rb would not exit"

# 8d. A device with no factory copy cannot promise a way back, and has to say so out loud rather
# than report a rollback it did not perform.
rm -f "$WORK/app-factory"
start_serve rf "$PORT" --release-clock
wait_ready "$PORT" || die "no-factory: no instance"
relogin rf
helper_calls=$(grep -c . "$WORK/restarts.log" 2>/dev/null || true)
p "$WORK/rf-rs" --method POST --path /api/update/restore --header "$SESS" --header "$CSRHDR" >/dev/null
check "no-factory: a rollback with nothing to roll back to is refused" 503 "$(status_of "$WORK/rf-rs")"
has "no-factory: the answer does not read as success" "$WORK/rf-rs" '"ok":false'
has "no-factory: and it names what is missing" "$WORK/rf-rs" '"reason":"factory-app-missing"'
# A refusal is inert. The record still describes the rollback that really happened in 8c -- the
# device must not rewrite history for an operation it declined to start -- and nothing was counted,
# restarted or written on the strength of a request that went nowhere.
check "no-factory: no second rollback is counted" 2 "$(jf "$WORK/rf-rs" restore_count)"
check "no-factory: the root helper was not called for it" "$helper_calls" "$(grep -c . "$WORK/restarts.log")"
printf 'factory-application-bytes\n' >"$WORK/app-factory"

# ---------------------------------------------------------------------------
# 9. the storage gate, measured
# ---------------------------------------------------------------------------
# The device has 16 MiB of SPI NOR and a 512 KiB overlay; today's image has 244 KiB free. Staging
# a candidate needs the candidate twice (the previous copy is kept so a rollback needs no download)
# plus a reserve and an erase block of slack. "Not now" has to be the answer that a full device
# gives, and it has to come from measurement, not from a guess about the release.
ST2="$WORK/st2"
STAGE2="$WORK/stage2"
rm -rf "$ST2" "$STAGE2"
cp -a "$ST" "$ST2" || die "gate: could not copy the state directory"
# A copy of the state directory is a different device, and 8b committed `rolled` on this one. Root's
# authoritative counter travels with the state directory, so it is left behind here: this device has
# never updated, which is the premise of every assertion below. So is root's published journal, which
# one helper writes for the whole suite and no section here depends on.
rm -f "$ST2/update-txn" "$ST2/known-app" "$ST2/update-txn.committed"
rm -f "$WORK/trial-journal" "$WORK/trial-mirror" "$WORK/trial-runner.pid"
mkdir -p "$STAGE2"
free_port rf "$PORT" || die "gate: rf would not exit"
use_release good
start_serve gate "$PORT" --state-dir "$ST2" --stage-dir "$STAGE2" --stage-limit 1000 \
    --update-counter-path "$ST2/update-txn.committed"
wait_ready "$PORT" || die "gate: no instance"
relogin gate
p "$WORK/g-view" --path /api/update --header "$SESS" >/dev/null
check "gate: the cap the operator set is the cap the console shows" 1000 "$(jf "$WORK/g-view" stage_limit_bytes)"
free_measured=$(df -B1 --output=avail "$STAGE2" 2>/dev/null | tail -1 | tr -d ' ')
free_shown=$(jf "$WORK/g-view" stage_free_bytes)
diff_bytes=$((free_measured - free_shown))
[ "$diff_bytes" -lt 0 ] && diff_bytes=$((-diff_bytes))
[ "$diff_bytes" -lt 1048576 ] && ok "gate: the free space shown is the free space measured ($free_shown vs $free_measured)" ||
    bad "gate: the console claims $free_shown bytes while statfs says $free_measured"
p "$WORK/g-man" --method POST --path /api/update/manifest \
    --header "$SESS" --header "$CSRHDR" \
    --header "x-ghm-signature: $(sed -n '1p' "$REL/releases/good/manifest.json.hex")" \
    --body "$REL/releases/good/manifest.json" >/dev/null
check "gate: a candidate that does not fit is refused" 507 "$(status_of "$WORK/g-man")"
has "gate: and says the flash is the reason" "$WORK/g-man" '"reason":"insufficient-flash"'
p "$WORK/g-after" --path /api/update --header "$SESS" >/dev/null
check "gate: nothing is staged after the refusal" "none" "$(jf "$WORK/g-after" update_phase)"
[ -e "$STAGE2/stage-app" ] && bad "gate: bytes were written anyway" || ok "gate: no bytes were written to a full device"
[ -e "$ST2/update-txn" ] && bad "gate: a record was written anyway" || ok "gate: no transaction record for a refused candidate"
# The same manifest on a device with room: the refusal was about the cap, not about the document.
free_port gate "$PORT" || die "gate: the instance would not exit"
start_serve gate2 "$PORT" --state-dir "$ST2" --stage-dir "$STAGE2" \
    --update-counter-path "$ST2/update-txn.committed"
wait_ready "$PORT" || die "gate2: no instance"
relogin gate2
p "$WORK/g2-man" --method POST --path /api/update/manifest \
    --header "$SESS" --header "$CSRHDR" \
    --header "x-ghm-signature: $(sed -n '1p' "$REL/releases/good/manifest.json.hex")" \
    --body "$REL/releases/good/manifest.json" >/dev/null
check "gate: the same release is accepted where it fits" 200 "$(status_of "$WORK/g2-man")"
check "gate: and the machine begins staging" "staging" "$(jf "$WORK/g2-man" update_phase)"
free_port gate2 "$PORT" || die "gate2: the instance would not exit"

# ---------------------------------------------------------------------------
# 10. the console page
# ---------------------------------------------------------------------------
start_serve page "$PORT" --release-clock
wait_ready "$PORT" || die "page: no instance"
p "$WORK/pg-raw" --path /update >/dev/null
check "page: /update is served" 200 "$(status_of "$WORK/pg-raw")"
has "page: it is the update page" "$WORK/pg-raw" 'data-page="update"'
# The candidate rows (version, counter, size, digest...) are drawn by app.js into this list.
has "page: with the state the API names" "$WORK/pg-raw" 'id="cand-kv"'
has "page: and a way to decline" "$WORK/pg-raw" 'id="discard"'
has "page: and a way to roll back" "$WORK/pg-raw" 'id="restore-form"'
p "$WORK/pg-css" --path /static/style.css >/dev/null
check "page: the stylesheet loads" 200 "$(status_of "$WORK/pg-css")"
p "$WORK/pg-js" --path /static/app.js >/dev/null
check "page: the script loads" 200 "$(status_of "$WORK/pg-js")"
# The page is driven by fields the API really returns: a name the script reads and the server does
# not send is a panel that silently shows nothing. The comparison is between the two sources, not
# against one captured response, because most of these keys are conditional -- `download_stage`
# exists only while a download is in flight, `github_refusal` only when the path is blocked. An
# idle snapshot would therefore "prove" a field missing that the device sends at the only moment
# it matters, and a busy one would hide the fields that are only sent when something was refused.
relogin page
p "$WORK/pg-view" --path /api/update --header "$SESS" >/dev/null
check "page: the update view answers for a signed-in operator" 200 "$(status_of "$WORK/pg-view")"
"$PY" - "$MGR/web/app.js" "$MGR/src/api.zig" "$WORK/pg-view" <<'PYEOF'
import json
import re
import sys

js = open(sys.argv[1]).read()
zig = open(sys.argv[2]).read()

# Only the renderer: it is the one function whose argument is the /api/update state. Reading the
# whole file instead would compare DOM properties (`el.disabled`, `select.add`) and the fields of
# POST responses against a state object they do not belong to.
start = js.index('async function loadUpdate(')
depth = 0
end = start
while True:
    ch = js[end]
    end += 1
    if ch == '{':
        depth += 1
    elif ch == '}':
        depth -= 1
        if depth == 0:
            break
body = js[start:end]

# `d.` on an identifier boundary. Without the lookbehind, `github.disabled` matches as `d.disabled`.
used = set(re.findall(r'(?<![A-Za-z0-9_$.])d\.([a-z_0-9]+)', body))

fn = zig.index('fn updateJson(')
depth = 0
stop = fn
while True:
    ch = zig[stop]
    stop += 1
    if ch == '{':
        depth += 1
    elif ch == '}':
        depth -= 1
        if depth == 0:
            break
emitted = set(re.findall(r'j\.key[A-Za-z]*\("([a-z_0-9]+)"', zig[fn:stop]))

live = open(sys.argv[3]).read()
sent = set(json.loads(live[live.index('{'):]).keys())

# Every update endpoint wraps the state in an envelope: ok / reason / error are the answer to the
# request, not part of the machine's state, so they are not expected inside updateJson.
envelope = {'ok', 'reason', 'error', 'status'}
missing = sorted(used - emitted - envelope)
unreachable = sorted(sent - emitted - envelope)
unused = sorted(emitted - used - sent)
print('update-fields: renderer reads %d, updateJson emits %d, an idle device sends %d'
      % (len(used), len(emitted), len(sent)))
if missing:
    print('read by the console, never sent by the device: %s' % ' '.join(missing))
if unreachable:
    print('in a live response, not in updateJson: %s' % ' '.join(unreachable))
if unused:
    print('sent and never read: %s' % ' '.join(unused))
sys.exit(1 if (missing or unreachable) else 0)
PYEOF
check "page: every field the console reads is one the device can send" 0 $?
# The names the panel writes into have to exist in the markup too, or the renderer sets nothing and
# the operator reads a page of blanks with a 200 response behind it.
"$PY" - "$MGR/web/app.js" "$MGR/web/index.html" <<'PYEOF'
import re
import sys

js = open(sys.argv[1]).read()
html = open(sys.argv[2]).read()
ids = set(re.findall(r'id="([a-z0-9-]+)"', html))
start = js.index('async function loadUpdate(')
depth = 0
end = start
while True:
    ch = js[end]
    end += 1
    if ch == '{':
        depth += 1
    elif ch == '}':
        depth -= 1
        if depth == 0:
            break
writes = set(re.findall(r"(?:setText|note|show|hide)\('([a-z0-9-]+)'", js[start:end]))
missing = sorted(writes - ids)
print('update-elements: writes to %d ids, the page defines %d' % (len(writes), len(ids)))
if missing:
    print('no such element on the page: %s' % ' '.join(missing))
sys.exit(1 if missing else 0)
PYEOF
check "page: every element the renderer writes to is on the page" 0 $?
free_port page "$PORT" || die "page: the instance would not exit"

# ---------------------------------------------------------------------------
# 11. result
# ---------------------------------------------------------------------------
# `sh manager/tests/run_update.sh` is only worth trusting if it can fail. Anything that prints
# FAIL above has to reach the exit status, and the totals go in the log so a reviewer can see
# how much was checked rather than only that nothing broke.
printf '\n%d checks passed, %d failed, %d skipped\n' "$pass" "$fail" "$skip"
[ "$fail" -eq 0 ] || exit 1
exit 0
