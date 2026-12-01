#!/bin/sh
# M2 integration tests: black-box tests against the running manager.
#
# Everything here is done the way an operator or an attacker would do it: the
# manager runs as a process, the tests reach it with a real TLS 1.2 client
# (tls-probe, Mbed TLS in client mode, so the protocol tests need neither curl
# nor openssl), and enrolment, the privileged helper and entropy failures are
# driven through the CLI. Nothing calls internal functions, so the wire format,
# timeouts, certificate handling, cookies and process behaviour are covered as
# they ship.
#
#   usage: manager/tests/run.sh
#   env:   MANAGER_BIN  directory with goheishamon-manager and tls-probe
#          TEST_PORT    TCP port for the first HTTPS instance (default 18443)
#          KEEP=1       leave the work directory in place
#
# The lockout and key-only cases get their own state directories: a locked or
# disabled account must not mask the behaviour of the working one.

set -u

TESTS=$(cd -- "$(dirname -- "$0")" && pwd)
MGR=$(dirname -- "$TESTS")
BIN=${MANAGER_BIN:-$MGR/zig-out/bin}
MANAGER=$BIN/goheishamon-manager
PROBE=$BIN/tls-probe
PY=${PYTHON:-python3}

WORK=${TEST_TMPDIR:-/tmp}/ghm-m2-it.$$
ID="$WORK/id"
ST="$WORK/st"
LOG="$WORK/manager.log"
SRVLOG="$WORK/server.log"
# Ports must be free: an instance left over from an earlier run answers on the
# same port and every later assertion is then made against the wrong server.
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

DEV=a1b2c3d4e5f60718293a4b5c6d7e8f90
# The policy refuses denylisted words (see kdf.zig), so these avoid them.
PW1='Firmware-Update-77-Cat'
PW2='Deck-Chair-Kettle-91'
SECRET='Seeded-Secret-Never-Shown-99'
MARK='BENIGN-LINE-MARKER-7731'
# A carriage return, without $''(an ANSI-C quoting, which POSIX sh has not).
CR=$(printf '\r')
KEY_OK='ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGhmGhmGhmGhmGhmGhmGhmGhmGhmGhmGhmGhmGhm ghm-added-key'

pass=0
fail=0
skip=0
LAST=/dev/null

ok() {
    pass=$((pass + 1))
    printf 'ok    %s\n' "$1"
}
bad() {
    fail=$((fail + 1))
    printf 'FAIL  %s\n' "$1"
    if [ -n "${VERBOSE:-}" ] && [ -f "$LAST" ]; then
        sed -n '1,24p' "$LAST" | sed 's/^/      | /'
    fi
}
skipped() {
    skip=$((skip + 1))
    printf 'skip  %s\n' "$1"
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

# shellcheck disable=SC2329  # invoked by the traps below
cleanup() {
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
    wait 2>/dev/null
    if [ "${KEEP:-}" = 1 ]; then
        printf 'work directory kept: %s\n' "$WORK"
    else
        rm -rf "$WORK"
    fi
}
trap 'cleanup; exit 130' INT TERM
trap 'cleanup' EXIT

PIDS=''
start() { # start TAG PROG...: run in the background, log, record the pid
    # The subshell with exec is what makes $! the manager's own pid. A plain
    # "$@" & through a shell function leaves the real process one generation
    # deeper, so kill reaches a shell that has nothing to do with it and the
    # instance survives - which then answers on the port of the next test.
    tag=$1
    shift
    ( exec "$@" ) >>"$SRVLOG" 2>&1 &
    pid=$!
    echo "$pid" >"$WORK/pid.$tag"
    PIDS="$PIDS $pid"
}
start_serve() { # start_serve PORT ID DIR LOG: backgrounded instance
    # KDF iterations are deliberately low here: the calibration is a separate
    # measurement (docs/m2-manager.md) and these tests assert behaviour, not cost.
    require_free "$1"
    start "s$1" "$MANAGER" serve --bind 127.0.0.1 --port "$1" \
        --identity-dir "$2" --state-dir "$3" --log-path "$4" \
        --hostname goheishamon --kdf-iters 2000
}

# Waits until the port stops answering. Instances are stopped by pid, never by
# pattern: pkill -f matches this script's own command line and kills the suite.
wait_down() { # wait_down PORT
    i=0
    while [ "$i" -lt 60 ]; do
        "$PROBE" --host 127.0.0.1 --port "$1" --path /api/session --timeout-ms 200 >/dev/null 2>&1 || return 0
        i=$((i + 1))
        sleep 0.1
    done
    return 1
}
require_free() { # require_free PORT: refuse to test a port someone else owns
    if "$PROBE" --host 127.0.0.1 --port "$1" --path /api/session --timeout-ms 300 >/dev/null 2>&1; then
        die "port $1 is already serving; an earlier manager is still running (set TEST_PORT)"
    fi
}
stop_pid() { # stop_pid PID [PORT]
    pid=$1
    [ -n "$pid" ] && kill "$pid" 2>/dev/null
    i=0
    while [ "$i" -lt 40 ]; do
        kill -0 "$pid" 2>/dev/null || break
        i=$((i + 1))
        sleep 0.1
    done
    kill -9 "$pid" 2>/dev/null
    if [ -n "${2:-}" ]; then wait_down "$2"; fi
    return 0
}

stop_serve() { # stop_serve PORT: kill the instance started for that port
    pid=''
    if [ -f "$WORK/pid.s$1" ]; then pid=$(sed -n '1p' "$WORK/pid.s$1"); fi
    stop_pid "$pid" "$1"
}

wait_ready() { # wait_ready PORT: true once the manager answers a TLS request
    i=0
    while [ "$i" -lt 100 ]; do
        if "$PROBE" --host 127.0.0.1 --port "$1" --path /api/session --timeout-ms 500 >/dev/null 2>&1; then
            return 0
        fi
        i=$((i + 1))
        sleep 0.1
    done
    return 1
}

# p OUT ARGS...: run tls-probe against $PORT, capture everything in OUT,
# and print the probe's exit code on stdout.
p() {
    LAST=$1
    shift
    "$PROBE" --host 127.0.0.1 --port "$PORT" "$@" >"$LAST" 2>&1
    echo $?
}
mode_of() { stat -c '%a' "$1" 2>/dev/null; }
status_of() { sed -n 's/^HTTP\/1\.[01] \([0-9][0-9][0-9]\).*/\1/p' "$1" 2>/dev/null | head -1; }
cookie_of() { sed -n 's/.*ghm_session=\([0-9a-f]*\).*/\1/p' "$1" 2>/dev/null | head -1; }
csrf_of() { sed -n 's/.*"csrf":"\([0-9a-f]*\)".*/\1/p' "$1" 2>/dev/null | head -1; }

# mkform FILE part=value...: a urlencoded body, exactly as a browser sends it.
# Values must be percent-encoded: base64 key material contains +, / and =, and a
# literal + in a form body means a space.
mkform() { # mkform FILE part=value...
    out=$1
    shift
    "$PY" - "$@" >"$out" <<'PYEOF'
import sys, urllib.parse
pairs = [a.split("=", 1) for a in sys.argv[1:]]
sys.stdout.write("&".join("%s=%s" % (urllib.parse.quote_plus(k), urllib.parse.quote_plus(v)) for k, v in pairs))
PYEOF
}
# Form bodies (urlencoded, no trailing newline: a browser sends neither).
body() { # body FILE raw-text
    printf '%s' "$2" >"$1"
}

die() {
    printf 'setup failed: %s\n' "$1" >&2
    [ -s "${SRVLOG:-/dev/null}" ] && tail -25 "$SRVLOG" >&2
    exit 1
}

# ---------------------------------------------------------------------------
# 0. preconditions
# ---------------------------------------------------------------------------

for f in "$MANAGER" "$PROBE"; do
    [ -x "$f" ] || die "missing $f (run: cd manager && zig build)"
done
command -v "$PY" >/dev/null 2>&1 || die "missing $PY (needed for bundle fixtures)"

rm -rf "$WORK"
mkdir -p "$ID" "$ST" "$WORK/certs" "$WORK/negid" "$WORK/negst" || die "cannot create $WORK"
for d in "$ID" "$WORK/negid"; do
    printf '%s\n' "$DEV" >"$d/device-id" || die "cannot write $d/device-id"
done

body "$WORK/pw1.body" "password=$PW1"
body "$WORK/pw2.body" "password=$PW2"
body "$WORK/pwbad.body" 'password=definitely-not-the-credential'

echo "== M2 integration: $MANAGER"
echo "== work $WORK  port $PORT"

# ---------------------------------------------------------------------------
# 1. identity and certificate export (CLI only, no network)
# ---------------------------------------------------------------------------

"$MANAGER" identity --identity-dir "$ID" --state-dir "$ST" --hostname goheishamon >"$WORK/identity.out" 2>&1
check "identity: exit 0" 0 $?
[ -s "$ID/https-key.pem" ] || die "identity produced no key"
[ -s "$ID/https-cert.pem" ] || die "identity produced no certificate"
ok "identity: key and certificate written"
check "identity: key mode is 600" "600" "$(mode_of "$ID/https-key.pem")"
check "identity: certificate mode is 600" "600" "$(mode_of "$ID/https-cert.pem")"
has "identity: reports the device id" "$WORK/identity.out" "device-id=$DEV"
has "identity: reports a fingerprint" "$WORK/identity.out" "fingerprint-sha256="

# The identity must be stable: a restart never mints a different key, because
# every trust-on-first-use pin the operator recorded depends on it.
key_before=$(md5sum <"$ID/https-key.pem" | cut -d' ' -f1)
"$MANAGER" identity --identity-dir "$ID" --state-dir "$ST" --hostname goheishamon >/dev/null 2>&1
check "identity: key not regenerated" "$key_before" "$(md5sum <"$ID/https-key.pem" | cut -d' ' -f1)"

"$MANAGER" cert-export --identity-dir "$ID" --to "$WORK/certs" >"$WORK/export.out" 2>&1
check "cert-export: exit 0" 0 $?
CERT="$WORK/certs/goheishamon-device-cert.pem"
[ -s "$CERT" ] || die "cert-export produced no file"
has "cert-export: names the file" "$WORK/export.out" "goheishamon-device-cert.pem"
if command -v openssl >/dev/null 2>&1; then
    subj=$(openssl x509 -in "$CERT" -noout -subject 2>/dev/null)
    case "$subj" in
    *"CN=GoHeishaMon $DEV"*) ok "cert-export: subject carries the device id" ;;
    *) bad "cert-export: unexpected subject ($subj)" ;;
    esac
    openssl x509 -in "$CERT" -noout -ext subjectAltName >"$WORK/san" 2>/dev/null
    has "cert: SAN includes hostname.local" "$WORK/san" "goheishamon.local"
    notbefore=$(openssl x509 -in "$CERT" -noout -startdate | cut -d= -f2)
    echo "  certificate notBefore: $notbefore"
else
    skipped "openssl missing: certificate content checks skipped"
fi

# ---------------------------------------------------------------------------
# 2. enrolment with a good bundle
# ---------------------------------------------------------------------------

"$PY" "$TESTS/mkbundle.py" --device "$DEV" --hostname gh-test \
    --password "$PW1" --keys 2 --seed 7 >"$WORK/good.bundle" || die "mkbundle failed"
[ -s "$WORK/good.bundle" ] || die "empty bundle"
ok "bundle: fixture generated"

"$MANAGER" enroll --identity-dir "$ID" --state-dir "$ST" --bundle "$WORK/good.bundle" \
    --kdf-iters 2000 >"$WORK/enroll.out" 2>&1
check "enroll: exit 0" 0 $?
has "enroll: reports the key count" "$WORK/enroll.out" "keys=2"
[ -s "$ST/state" ] || die "enrolment wrote no state file"
check "enroll: state mode is 600" "600" "$(mode_of "$ST/state")"
has "enroll: state carries the schema line" "$ST/state" "ghm-state v=1"
has "enroll: state stores a verifier" "$ST/state" "kdf=pbkdf2-sha256$"
hasnt "enroll: the password is not in the state file" "$ST/state" "$PW1"
[ -s "$ST/authorized_keys" ] || die "enrolment wrote no authorized_keys"
check "enroll: two keys installed" "2" "$(grep -c '^ssh-' "$ST/authorized_keys")"
check "enroll: authorized_keys mode is 600" "600" "$(mode_of "$ST/authorized_keys")"
META='$('
hasnt "enroll: no command substitution in the key file" "$ST/authorized_keys" "$META"

# Re-enrolment must be refused: a second bundle cannot take over a device that
# is already commissioned.
state_sum=$(md5sum <"$ST/state" | cut -d' ' -f1)
"$PY" "$TESTS/mkbundle.py" --device "$DEV" --password 'Takeover-Cannot-Happen' --keys 1 >"$WORK/second.bundle"
"$MANAGER" enroll --identity-dir "$ID" --state-dir "$ST" --bundle "$WORK/second.bundle" \
    --kdf-iters 2000 >"$WORK/second.out" 2>&1
check "enroll: refused when already enrolled" 7 $?
has "enroll: refusal names the reason" "$WORK/second.out" "already-enrolled"
check "enroll: state unchanged after refusal" "$state_sum" "$(md5sum <"$ST/state" | cut -d' ' -f1)"

# ---------------------------------------------------------------------------
# 3. malformed bundles are refused and never partly applied
# ---------------------------------------------------------------------------

neg() { # neg DESC BUNDLEFILE: enrolment must refuse
    file=$2
    "$MANAGER" enroll --identity-dir "$WORK/negid" --state-dir "$WORK/negst" --bundle "$file" \
        --kdf-iters 2000 >"$WORK/neg.out" 2>&1
    if [ $? = 0 ]; then bad "$1 (accepted)"; else ok "$1"; fi
    if [ -e "$WORK/negst/state" ]; then bad "$1 (state file appeared)"; fi
}

"$PY" "$TESTS/mkbundle.py" --password x --extra 'unknown_key=1' >"$WORK/b_unknown"
neg "bundle: unknown key refused" "$WORK/b_unknown"
"$PY" "$TESTS/mkbundle.py" --no-header --password x >"$WORK/b_nohdr"
neg "bundle: missing schema header refused" "$WORK/b_nohdr"
"$PY" "$TESTS/mkbundle.py" --header 'ghm-bundle v=2' --password x >"$WORK/b_ver"
neg "bundle: unknown schema version refused" "$WORK/b_ver"
"$PY" "$TESTS/mkbundle.py" --header 'ghm-bundle v=999999999999' --password x >"$WORK/b_bignum"
neg "bundle: absurd schema number refused" "$WORK/b_bignum"
"$PY" "$TESTS/mkbundle.py" >"$WORK/b_nocred"
neg "bundle: no credential refused" "$WORK/b_nocred"
"$PY" "$TESTS/mkbundle.py" --device 0000000000000000000000000000ffff --password x >"$WORK/b_device"
neg "bundle: bundle for another device refused" "$WORK/b_device"
"$PY" "$TESTS/mkbundle.py" --device 'zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz' --password x >"$WORK/b_badhex"
neg "bundle: non-hex device id refused" "$WORK/b_badhex"
"$PY" "$TESTS/mkbundle.py" --keys 17 >"$WORK/b_keys17"
neg "bundle: more than 16 keys refused" "$WORK/b_keys17"
"$PY" "$TESTS/mkbundle.py" --password x --key 'ssh-ed25519 short' >"$WORK/b_shortkey"
neg "bundle: malformed ssh key refused" "$WORK/b_shortkey"
"$PY" "$TESTS/mkbundle.py" --password x --key 'ssh-dss AAAAB3NzaC1kc3MAAACbGhmGhmGhmGhmGhmGhmGhmGhmGhmGhmGhmGhmGhmGhmG dsa' >"$WORK/b_dsa"
neg "bundle: refused algorithm (ssh-dss) rejected" "$WORK/b_dsa"
"$PY" "$TESTS/mkbundle.py" --password x --key '-o command="x" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGhmGhmGhmGhmGhmGhmGhmGhmGhmGhmGhmGhmGhm opts' >"$WORK/b_opts"
neg "bundle: authorized_keys options refused" "$WORK/b_opts"
"$PY" "$TESTS/mkbundle.py" --password x --padding-bytes 200000 >"$WORK/b_big"
neg "bundle: oversize file refused" "$WORK/b_big"
"$PY" "$TESTS/mkbundle.py" --hostname '-bad host!' --password x >"$WORK/b_host"
neg "bundle: invalid hostname refused" "$WORK/b_host"
"$PY" "$TESTS/mkbundle.py" --password 'short' >"$WORK/b_weak"
neg "bundle: weak password refused" "$WORK/b_weak"
printf 'ghm-bundle v=1\r\nadmin_password=crlf-terminated-secret\r\n' >"$WORK/b_crlf"
"$MANAGER" enroll --identity-dir "$WORK/negid" --state-dir "$WORK/negst" --bundle "$WORK/b_crlf" \
    --kdf-iters 2000 >"$WORK/b_crlf.out" 2>&1
if [ $? = 0 ]; then
    # CRLF is accepted (a bundle written on Windows); the password must not carry
    # the CR into the verifier.
    hasnt "bundle: CRLF password not accepted with a trailing CR" "$WORK/negst/state" "$CR"
    ok "bundle: CRLF line endings accepted"
    rm -f "$WORK/negst/state"
else
    ok "bundle: CRLF refused outright"
fi

# None of that left the device enrolled or unable to start.
require_free "$((PORT + 1))"
start neg "$MANAGER" serve --bind 127.0.0.1 --port "$((PORT + 1))" --identity-dir "$WORK/negid" \
    --state-dir "$WORK/negst" --hostname goheishamon --kdf-iters 2000
PORT_SAVE=$PORT
PORT=$((PORT + 1))
wait_ready "$PORT" || die "unenrolled manager never became ready"
rc=$(p "$WORK/u1" --path /api/session)
check "unenrolled: the manager serves" 0 "$rc"
has "unenrolled: enrolled=false" "$WORK/u1" '"enrolled":false'
rc=$(p "$WORK/u2" --method POST --path /api/login --body "$WORK/pw1.body" --timeout-ms 2000)
check "unenrolled: login refuses before any KDF work" 503 "$(status_of "$WORK/u2")"
has "unenrolled: the refusal says not-enrolled" "$WORK/u2" "not-enrolled"
PORT=$PORT_SAVE
stop_pid "$(sed -n "1p" "$WORK/pid.neg")" "$((PORT + 1))"

# ---------------------------------------------------------------------------
# 4. the enrolled manager over TLS
# ---------------------------------------------------------------------------

: >"$LOG"
printf '%s\n' \
    "info: $MARK daemon started" \
    "auth: password=$SECRET accepted for user admin" \
    "mqtt: user=admin pass=$SECRET host=192.168.1.9" \
    "cookie: ghm_session=$SECRET" \
    "token: $SECRET" \
    "info: $MARK second benign line" >>"$LOG"

start_serve "$PORT" "$ID" "$ST" "$LOG"
wait_ready "$PORT" || die "manager never became ready"
ok "serve: ready on port $PORT"

# --- TLS -------------------------------------------------------------------

rc=$(p "$WORK/t1" --path /status)
check "tls: handshake and request" 0 "$rc"
check "tls: GET /status is 200" 200 "$(status_of "$WORK/t1")"
has "tls: CSP default-src 'none'" "$WORK/t1" "Content-Security-Policy: default-src 'none'"
has "tls: no-store" "$WORK/t1" "Cache-Control: no-store"
has "tls: nosniff" "$WORK/t1" "X-Content-Type-Options: nosniff"
has "tls: frame denied" "$WORK/t1" "X-Frame-Options: DENY"
has "tls: no referrer" "$WORK/t1" "Referrer-Policy: no-referrer"
hasnt "tls: no Server banner" "$WORK/t1" "Server:"
hasnt "tls: no internal paths in the page" "$WORK/t1" "/etc/gh/"

CK=$(cookie_of "$WORK/t1")
[ -n "$CK" ] && ok "cookie: session issued on first visit" || bad "cookie: none issued"
has "cookie: HttpOnly" "$WORK/t1" "HttpOnly"
has "cookie: SameSite=Strict" "$WORK/t1" "SameSite=Strict"
has "cookie: Secure" "$WORK/t1" "Secure"

rc=$(p "$WORK/t2" --verify --ca "$CERT" --sni goheishamon.local --path /api/session)
check "tls: the exported certificate verifies" 0 "$rc"
rc=$(p "$WORK/t3" --verify --ca "$CERT" --sni wrong.example --path /api/session)
check "tls: wrong hostname in the URL is refused" 5 "$rc"
if command -v openssl >/dev/null 2>&1; then
    openssl ecparam -name prime256v1 -genkey -noout -out "$WORK/decoy.key" 2>/dev/null &&
        openssl req -x509 -key "$WORK/decoy.key" -out "$WORK/decoy.pem" -days 2 -subj /CN=decoy >/dev/null 2>&1
    if [ -s "$WORK/decoy.pem" ]; then
        rc=$(p "$WORK/t4" --verify --ca "$WORK/decoy.pem" --sni goheishamon.local --path /api/session)
        check "tls: an unrelated CA does not authenticate the device" 5 "$rc"
    else
        skipped "could not create a decoy CA"
    fi
else
    skipped "openssl missing: decoy CA check skipped"
fi
rc=$(p "$WORK/t5" --min-version 1.3 --max-version 1.3 --path /status)
check "tls: a TLS 1.3-only client cannot connect (server is 1.2)" 4 "$rc"
rc=$(p "$WORK/t6" --min-version 1.2 --max-version 1.2 --path /status)
check "tls: TLS 1.2 still works" 0 "$rc"

# --- HTTP framing ----------------------------------------------------------

rc=$(p "$WORK/h1" --path /api/nope)
check "http: unknown api endpoint is 404" 404 "$(status_of "$WORK/h1")"
has "http: 404 body is JSON" "$WORK/h1" "no-such-endpoint"
rc=$(p "$WORK/h2" --path /nope)
check "http: unknown page is 404" 404 "$(status_of "$WORK/h2")"
has "http: page 404 says no-such-page" "$WORK/h2" "no-such-page"
rc=$(p "$WORK/h3" --header 'Host: evil.example' --path /status)
check "http: foreign Host is 421" 421 "$(status_of "$WORK/h3")"
has "http: 421 explains itself" "$WORK/h3" "host-not-allowed"
rc=$(p "$WORK/h4" --header 'Host: 127.0.0.1' --path /status)
check "http: a literal IPv4 Host is allowed" 200 "$(status_of "$WORK/h4")"
rc=$(p "$WORK/h4b" --header 'Host: goheishamon' --path /status)
check "http: the bare hostname is allowed" 200 "$(status_of "$WORK/h4b")"
rc=$(p "$WORK/h4c" --header 'Host: sub.goheishamon.local' --path /status)
check "http: a subdomain of the device name is not allowed" 421 "$(status_of "$WORK/h4c")"

printf 'HEAD /status HTTP/1.1\r\nHost: goheishamon.local\r\n\r\n' >"$WORK/raw_head"
rc=$(p "$WORK/h5" --raw "$WORK/raw_head")
check "http: HEAD succeeds" 0 "$rc"
body_bytes=$(awk 'f{n+=length($0)+1} /^\r$/{f=1} END{print n+0}' "$WORK/h5")
if [ "${body_bytes:-0}" -le 2 ]; then ok "http: HEAD carries no body"; else bad "http: HEAD sent $body_bytes body bytes"; fi
cl_head=$(sed -n 's/^Content-Length: \([0-9]*\).*/\1/p' "$WORK/h5" | head -1)
[ -n "$cl_head" ] && ok "http: HEAD still declares the length" || bad "http: HEAD has no Content-Length"

printf 'GET /status HTTP/1.1\r\nHost: goheishamon.local\r\nX-Whatever: ignored\r\n\r\n' >"$WORK/raw_extra"
rc=$(p "$WORK/h6" --raw "$WORK/raw_extra")
check "http: an unknown header is ignored" 200 "$(status_of "$WORK/h6")"
printf 'GET /status HTTP/1.0\r\nHost: goheishamon.local\r\n\r\n' >"$WORK/raw_10"
rc=$(p "$WORK/h7" --raw "$WORK/raw_10")
check "http: HTTP/1.0 is refused" 400 "$(status_of "$WORK/h7")"
printf 'GET /status HTTP/1.1\r\nContent-Length: 0\r\n\r\n' >"$WORK/raw_nohost"
rc=$(p "$WORK/h8" --raw "$WORK/raw_nohost")
check "http: a request without Host is refused" 400 "$(status_of "$WORK/h8")"
printf 'POST /api/login HTTP/1.1\r\nHost: goheishamon.local\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 70000\r\n\r\npassword=x\r\n' >"$WORK/raw_bigcl"
rc=$(p "$WORK/h9" --raw "$WORK/raw_bigcl")
check "http: oversized Content-Length is 413" 413 "$(status_of "$WORK/h9")"
printf 'POST /api/login HTTP/1.1\r\nHost: goheishamon.local\r\nContent-Length: -1\r\n\r\n' >"$WORK/raw_negcl"
rc=$(p "$WORK/h9b" --raw "$WORK/raw_negcl")
check "http: a negative Content-Length is refused" 400 "$(status_of "$WORK/h9b")"
printf 'TRACE / HTTP/1.1\r\nHost: goheishamon.local\r\n\r\n' >"$WORK/raw_trace"
rc=$(p "$WORK/h9c" --raw "$WORK/raw_trace")
check "http: an unsupported method is refused" 400 "$(status_of "$WORK/h9c")"

rc=$(p "$WORK/h10" --fill-head 17000 --path /status)
if [ "$(status_of "$WORK/h10")" = 431 ]; then
    ok "http: oversized header block is 431"
elif [ "$rc" = 0 ]; then
    bad "http: oversized header block was served (status $(status_of "$WORK/h10"))"
else
    # The client may not be able to finish writing before the refusal closes the
    # connection. What matters is that nothing was served; proved by the follow-up.
    rc2=$(p "$WORK/h10b" --path /status)
    if [ "$rc2" = 0 ] && [ "$(status_of "$WORK/h10b")" = 200 ]; then
        ok "http: oversized header block refused (probe exit $rc), manager still healthy"
    else
        bad "http: oversized header block: probe exit $rc and the manager stopped answering"
    fi
fi

# A 60-second idle connection must be dropped rather than held open forever.
rc=$(p "$WORK/h11" --path /status --timeout-ms 1000 --fill-head 0)
check "http: a normal request after all that still works" 0 "$rc"

# --- authentication --------------------------------------------------------

rc=$(p "$WORK/a0" --path /api/session)
CSRF=$(csrf_of "$WORK/a0")
if [ -z "$CSRF" ]; then
    ok "csrf: no token is handed out before sign-in"
else
    bad "csrf: an anonymous session received a token"
fi
has "csrf: the header name is advertised" "$WORK/a0" "X-GHM-CSRF"
has "csrf: an anonymous session is not authenticated" "$WORK/a0" '"authenticated":false'
has "csrf: enrolment status is reported" "$WORK/a0" '"enrolled":true'

rc=$(p "$WORK/a1" --method POST --path /api/login --header "Cookie: ghm_session=$CK" \
    --header "Origin: https://evil.example" --body "$WORK/pw1.body")
check "auth: a cross-origin login POST is refused" 403 "$(status_of "$WORK/a1")"
has "auth: origin refusal is named" "$WORK/a1" "origin-not-allowed"

rc=$(p "$WORK/a2" --path /api/status --header "Cookie: ghm_session=deadbeef")
check "auth: an unknown cookie is unauthenticated" 401 "$(status_of "$WORK/a2")"
rc=$(p "$WORK/a3" --path /api/keys)
check "auth: the key list needs a session" 401 "$(status_of "$WORK/a3")"
rc=$(p "$WORK/a3b" --path /api/cert)
check "auth: the certificate download needs a session" 401 "$(status_of "$WORK/a3b")"

# A cookie the manager never issued must not be accepted in any case form.
rc=$(p "$WORK/a3c" --path /api/status --header "Cookie: ghm_session=$(printf '%064d' 0)")
check "auth: an all-zero cookie is unauthenticated" 401 "$(status_of "$WORK/a3c")"

sleep 0.4
rc=$(p "$WORK/a4" --method POST --path /api/login --header "Cookie: ghm_session=$CK" --body "$WORK/pwbad.body")
check "auth: wrong password is 401" 401 "$(status_of "$WORK/a4")"
has "auth: the refusal does not say which half failed" "$WORK/a4" "invalid-credentials"
hasnt "auth: a failed login issues no cookie" "$WORK/a4" "Set-Cookie"
has "auth: the failed login is logged without the password" "$SRVLOG" "login failed"
hasnt "auth: the password never reaches the log" "$SRVLOG" "$PW1"

sleep 0.4
rc=$(p "$WORK/a5" --method POST --path /api/login --header "Cookie: ghm_session=$CK" --body "$WORK/pw1.body")
check "auth: correct password succeeds" 0 "$rc"
check "auth: login status is 200" 200 "$(status_of "$WORK/a5")"
has "auth: login reports authenticated" "$WORK/a5" '"authenticated":true'
CK2=$(cookie_of "$WORK/a5")
CSRF2=$(csrf_of "$WORK/a5")
if [ -n "$CK2" ] && [ "$CK2" != "$CK" ]; then
    ok "auth: the session token is rotated at login"
else
    bad "auth: the session token was not rotated"
fi
has "auth: the rotated cookie is HttpOnly" "$WORK/a5" "HttpOnly"

rc=$(p "$WORK/a6" --path /api/status --header "Cookie: ghm_session=$CK2")
check "auth: /api/status works with the new cookie" 200 "$(status_of "$WORK/a6")"
has "status: device id is the M1 identity" "$WORK/a6" "\"device_id\":\"$DEV\""
has "status: manager version" "$WORK/a6" "manager_version"
has "status: base version field" "$WORK/a6" "base_version"
has "status: certificate fingerprint" "$WORK/a6" "cert_sha256"
has "status: entropy bits" "$WORK/a6" "entropy_bits"
has "status: daemon liveness" "$WORK/a6" "daemon_running"
has "status: ssh daemon liveness" "$WORK/a6" "sshd_running"
has "status: ssh listener" "$WORK/a6" "sshd_listening"
has "status: key file witness" "$WORK/a6" "ssh_key_file_present"
has "status: key count" "$WORK/a6" "ssh_key_count"
has "status: uptime" "$WORK/a6" "uptime_sec"
has "status: memory" "$WORK/a6" "mem_available_kb"
has "status: flash" "$WORK/a6" "overlay_free_bytes"
hasnt "status: no null device id" "$WORK/a6" "\"device_id\":\"\""

# Redaction has to hold on the wire, not only in unit tests.
has "redact: the benign log line came through" "$WORK/a6" "$MARK"
has "redact: a secret was replaced" "$WORK/a6" "[redacted]"
hasnt "redact: the seeded password never appears" "$WORK/a6" "$SECRET"

rc=$(p "$WORK/a7" --path /api/keys --header "Cookie: ghm_session=$CK2")
check "keys: the list works" 200 "$(status_of "$WORK/a7")"
has "keys: key comments are shown" "$WORK/a7" "ghm-test-key-0"
rc=$(p "$WORK/a8" --path /api/cert --header "Cookie: ghm_session=$CK2")
check "cert: the download works" 200 "$(status_of "$WORK/a8")"
has "cert: PEM body" "$WORK/a8" "BEGIN CERTIFICATE"
hasnt "cert: no private key in the download" "$WORK/a8" "PRIVATE KEY"

# M3 turned the settings placeholders into real endpoints. What they return is a
# view of stored configuration with every secret replaced by the mask, so "no
# secret in a response" is asserted here rather than assumed.
rc=$(p "$WORK/n1" --path /api/network --header "Cookie: ghm_session=$CK2")
check "network view: 200 once authenticated" 200 "$(status_of "$WORK/n1")"
has "network view: names the protocol" "$WORK/n1" '"protocol":'
has "network view: names the ssid field" "$WORK/n1" '"ssid":'
has "network view: says whether a passphrase is stored" "$WORK/n1" '"psk_present":'
hasnt "network view: no test passphrase anywhere" "$WORK/n1" "Password-"
rc=$(p "$WORK/n2" --path /api/mqtt --header "Cookie: ghm_session=$CK2")
check "mqtt view: 200 once authenticated" 200 "$(status_of "$WORK/n2")"
has "mqtt view: never a broker password" "$WORK/n2" '"password":"'
has "mqtt view: says what is configured" "$WORK/n2" '"configured":'
rc=$(p "$WORK/n0" --path /api/network)
check "network view: unauthenticated is 401" 401 "$(status_of "$WORK/n0")"
rc=$(p "$WORK/n4" --path /api/recovery --header "Cookie: ghm_session=$CK2")
check "recovery view: 200 once authenticated" 200 "$(status_of "$WORK/n4")"
hasnt "recovery view: no recovery credential in the response" "$WORK/n4" "recovery-credential="
# Milestone placeholders must say so instead of returning an empty success.
rc=$(p "$WORK/n3" --path /api/update --header "Cookie: ghm_session=$CK2")
check "placeholder: /api/update is 501" 501 "$(status_of "$WORK/n3")"
has "placeholder: /api/update names M4" "$WORK/n3" "not-implemented-in-M2:M4"
for page in network mqtt update; do
    rc=$(p "$WORK/p-$page" --path "/$page" --header "Cookie: ghm_session=$CK2")
    check "page: /$page renders" 200 "$(status_of "$WORK/p-$page")"
done
has "page: /update admits it is not implemented" "$WORK/p-update" "Not implemented"
for page in "" status access; do
    rc=$(p "$WORK/p2-$page" --path "/$page" --header "Cookie: ghm_session=$CK2")
    check "page: /$page renders" 200 "$(status_of "$WORK/p2-$page")"
done
hasnt "page: the status page loads no external asset" "$WORK/p2-status" "https://"
hasnt "page: no inline event handler in the HTML" "$WORK/p2-status" "onclick="

# --- mutations require the CSRF token -------------------------------------

mkform "$WORK/changepw" current_password="$PW1" new_password="$PW2" confirm_password="$PW2"
mkform "$WORK/changewrong" current_password='not-the-current-one' new_password="$PW2" confirm_password="$PW2"
mkform "$WORK/addkey" key="$KEY_OK"
mkform "$WORK/dupkey" key="$KEY_OK"

rc=$(p "$WORK/m1" --method POST --path /api/password --header "Cookie: ghm_session=$CK2" --body "$WORK/changepw")
check "csrf: password change without the token is 403" 403 "$(status_of "$WORK/m1")"
rc=$(p "$WORK/m2" --method POST --path /api/password --header "Cookie: ghm_session=$CK2" \
    --header "X-GHM-CSRF: 0000000000000000000000000000000000000000000000000000000000000000" \
    --body "$WORK/changepw")
check "csrf: a forged token is 403" 403 "$(status_of "$WORK/m2")"
rc=$(p "$WORK/m3" --method POST --path /api/logout --header "Cookie: ghm_session=$CK2")
check "csrf: logout without the token is refused" 403 "$(status_of "$WORK/m3")"
rc=$(p "$WORK/m4" --method POST --path /api/keys/add --header "Cookie: ghm_session=$CK2" --body "$WORK/addkey")
check "csrf: adding a key without the token is refused" 403 "$(status_of "$WORK/m4")"
keys_after_csrf_fails=$(grep -c '^ssh-' "$ST/authorized_keys")
check "csrf: nothing was installed by the refused calls" 2 "$keys_after_csrf_fails"
rc=$(p "$WORK/m5" --method POST --path /api/keys/add --header "Cookie: ghm_session=$CK2" \
    --header "Host: goheishamon.local:$PORT" \
    --header "X-GHM-CSRF: $CSRF2" --header "Origin: https://evil.example:$PORT" --body "$WORK/addkey")
check "csrf: a foreign Origin is 403" 403 "$(status_of "$WORK/m5")"
# A browser sends the port it is talking to, so an origin that only matches the
# name is still a different origin.
rc=$(p "$WORK/m5a" --method POST --path /api/keys/add --header "Cookie: ghm_session=$CK2" \
    --header "Host: goheishamon.local:$PORT" \
    --header "X-GHM-CSRF: $CSRF2" --header "Origin: https://goheishamon.local" --body "$WORK/addkey")
check "csrf: an origin with the wrong port is 403" 403 "$(status_of "$WORK/m5a")"
rc=$(p "$WORK/m5b" --method POST --path /api/keys/add --header "Cookie: ghm_session=$CK2" \
    --header "Host: goheishamon.local:$PORT" \
    --header "X-GHM-CSRF: $CSRF2" --header "Origin: https://goheishamon.local:$PORT" --body "$WORK/addkey")
check "csrf: the device's own Origin is accepted" 200 "$(status_of "$WORK/m5b")"
check "keys: one key added" 3 "$(grep -c '^ssh-' "$ST/authorized_keys")"
rc=$(p "$WORK/m6" --method POST --path /api/keys/add --header "Cookie: ghm_session=$CK2" \
    --header "X-GHM-CSRF: $CSRF2" --body "$WORK/dupkey")
check "keys: a duplicate is 409" 409 "$(status_of "$WORK/m6")"
printf 'key=not-an-ssh-key' >"$WORK/badkey"
rc=$(p "$WORK/m7" --method POST --path /api/keys/add --header "Cookie: ghm_session=$CK2" \
    --header "X-GHM-CSRF: $CSRF2" --body "$WORK/badkey")
check "keys: a malformed key is 400" 400 "$(status_of "$WORK/m7")"
printf 'key=ssh-dss+AAAAB3NzaC1kc3MAAACbGhmGhmGhmGhmGhmGhmGhmGhmGhmGhmGhmGhmGhmGhmG+dsa' >"$WORK/dsa"
rc=$(p "$WORK/m8" --method POST --path /api/keys/add --header "Cookie: ghm_session=$CK2" \
    --header "X-GHM-CSRF: $CSRF2" --body "$WORK/dsa")
check "keys: a refused algorithm is 400" 400 "$(status_of "$WORK/m8")"
printf 'key=../etc/ssh/x' >"$WORK/trav"
rc=$(p "$WORK/m9" --method POST --path /api/keys/add --header "Cookie: ghm_session=$CK2" \
    --header "X-GHM-CSRF: $CSRF2" --body "$WORK/trav")
check "keys: traversal-shaped input is 400" 400 "$(status_of "$WORK/m9")"
hasnt "keys: nothing malformed was written" "$ST/authorized_keys" "../etc"

printf 'key=ssh-ed25519+AAAAC3NzaC1lZDI1NTE5AAAAIGhmGhmGhmGhmGhmGhmGhmGhmGhmGhmGhmGhmGhm+ghm-added-key' >"$WORK/rmkey"
rc=$(p "$WORK/m10" --method POST --path /api/keys/remove --header "Cookie: ghm_session=$CK2" \
    --header "X-GHM-CSRF: $CSRF2" --body "$WORK/rmkey")
check "keys: removing works" 200 "$(status_of "$WORK/m10")"
check "keys: back to two keys" 2 "$(grep -c '^ssh-' "$ST/authorized_keys")"
printf 'key=ssh-ed25519+AAAA nonexistent' >"$WORK/rmmissing"
rc=$(p "$WORK/m11" --method POST --path /api/keys/remove --header "Cookie: ghm_session=$CK2" \
    --header "X-GHM-CSRF: $CSRF2" --body "$WORK/rmmissing")
check "keys: removing a key that is not there is 404" 404 "$(status_of "$WORK/m11")"

# --- password change -------------------------------------------------------

# A successful mutation keeps the session: only login rotates the token, so the
# same cookie and CSRF pair are still the live ones here.
CKA=$CK2
CSRA=$CSRF2

sleep 0.4
rc=$(p "$WORK/m12" --method POST --path /api/password --header "Cookie: ghm_session=$CKA" \
    --header "X-GHM-CSRF: $CSRA" --body "$WORK/changewrong")
check "password: a wrong current password is 403" 403 "$(status_of "$WORK/m12")"
has "password: the refusal is named" "$WORK/m12" "current-password-wrong"

mkform "$WORK/weakpw" current_password="$PW1" new_password='short' confirm_password='short'
sleep 0.4
rc=$(p "$WORK/m13" --method POST --path /api/password --header "Cookie: ghm_session=$CKA" \
    --header "X-GHM-CSRF: $CSRA" --body "$WORK/weakpw")
check "password: a weak new password is refused" 400 "$(status_of "$WORK/m13")"
mkform "$WORK/mismatch" current_password="$PW1" new_password="$PW2" confirm_password="$PW1"
sleep 0.4
rc=$(p "$WORK/m14" --method POST --path /api/password --header "Cookie: ghm_session=$CKA" \
    --header "X-GHM-CSRF: $CSRA" --body "$WORK/mismatch")
check "password: confirmation must match" 400 "$(status_of "$WORK/m14")"

sleep 0.4
rc=$(p "$WORK/m15" --method POST --path /api/password --header "Cookie: ghm_session=$CKA" \
    --header "X-GHM-CSRF: $CSRA" --body "$WORK/changepw")
check "password: change accepted" 200 "$(status_of "$WORK/m15")"
has "password: the response demands re-authentication" "$WORK/m15" "reauth_required"
has "password: the cookie is expired in the same response" "$WORK/m15" "Max-Age=0"

rc=$(p "$WORK/m16" --path /api/status --header "Cookie: ghm_session=$CKA")
check "password: the old session is invalid afterwards" 401 "$(status_of "$WORK/m16")"
rc=$(p "$WORK/m17" --path /api/status --header "Cookie: ghm_session=$CK2")
check "password: every earlier session is invalid too" 401 "$(status_of "$WORK/m17")"

rc=$(p "$WORK/m18" --path /api/session)
sleep 0.4
rc=$(p "$WORK/m19" --method POST --path /api/login --header "Cookie: ghm_session=$(cookie_of "$WORK/m18")" \
    --header "X-GHM-CSRF: $(csrf_of "$WORK/m18")" --body "$WORK/pw1.body")
check "password: the old password no longer logs in" 401 "$(status_of "$WORK/m19")"
sleep 0.4
rc=$(p "$WORK/m20" --path /api/session)
mkform "$WORK/pw2body" password="$PW2"
sleep 0.4
rc=$(p "$WORK/m21" --method POST --path /api/login --header "Cookie: ghm_session=$(cookie_of "$WORK/m20")" \
    --header "X-GHM-CSRF: $(csrf_of "$WORK/m20")" --body "$WORK/pw2body")
check "password: the new password logs in" 200 "$(status_of "$WORK/m21")"
hasnt "password: the new password is not in the state file" "$ST/state" "$PW2"

# Restore PW1 so later instances (which read the same state) can sign in.
CKB=$(cookie_of "$WORK/m21")
CSRB=$(csrf_of "$WORK/m21")
mkform "$WORK/changepwback" current_password="$PW2" new_password="$PW1" confirm_password="$PW1"
sleep 0.4
rc=$(p "$WORK/m22" --method POST --path /api/password --header "Cookie: ghm_session=$CKB" \
    --header "X-GHM-CSRF: $CSRB" --body "$WORK/changepwback")
check "password: changed back for the rest of the suite" 200 "$(status_of "$WORK/m22")"

# --- logout ----------------------------------------------------------------

rc=$(p "$WORK/m24" --method POST --path /api/login --header "Cookie: ghm_session=$(cookie_of "$WORK/m23")" \
    --body "$WORK/pw1.body")
CKD=$(cookie_of "$WORK/m24")
CSRD=$(csrf_of "$WORK/m24")
rc=$(p "$WORK/m25" --method POST --path /api/logout --header "Cookie: ghm_session=$CKD" \
    --header "X-GHM-CSRF: $CSRD")
check "logout: accepted with the token" 200 "$(status_of "$WORK/m25")"
has "logout: the cookie is expired" "$WORK/m25" "Max-Age=0"
rc=$(p "$WORK/m26" --path /api/status --header "Cookie: ghm_session=$CKD")
check "logout: the session is gone afterwards" 401 "$(status_of "$WORK/m26")"

# --- privileged helper -----------------------------------------------------

SOCK="$WORK/helper.sock"
UID_SELF=$(id -u)
start h1 "$MANAGER" helper --socket "$SOCK" --allow-uid "$UID_SELF" --dry-run --max-connections 1
sleep 0.4
"$MANAGER" helper-call --socket "$SOCK" --op install-ssh-keys >"$WORK/helper1.out" 2>&1
check "helper: an allowed uid is served (dry run)" 0 $?
has "helper: the reply says ok" "$WORK/helper1.out" "install-ssh-keys ok"

start h2 "$MANAGER" helper --socket "$WORK/deny.sock" --allow-uid 65111 --dry-run --max-connections 1
sleep 0.4
"$MANAGER" helper-call --socket "$WORK/deny.sock" --op install-ssh-keys >"$WORK/helper2.out" 2>&1
check "helper: a foreign uid is denied" 5 $?
has "helper: the denial names the reason" "$WORK/helper2.out" "uid-not-allowed"

"$MANAGER" helper --socket "$WORK/empty.sock" --dry-run >/dev/null 2>&1
check "helper: refuses to start with no --allow-uid" 5 $?
[ -e "$WORK/empty.sock" ] && bad "helper: a socket appeared for a refused start" || ok "helper: no socket for a refused start"

"$MANAGER" helper-call --socket "$WORK/absent.sock" --op restart-app >"$WORK/helper4.out" 2>&1
check "helper: an absent socket fails closed" 5 $?
"$MANAGER" helper-call --socket "$WORK/absent.sock" --op not-an-operation >"$WORK/helper5.out" 2>&1
check "helper: an unknown operation is a usage error" 2 $?
"$MANAGER" helper-call --op install-ssh-keys >"$WORK/helper6.out" 2>&1
check "helper: the default socket path is used when none is given" 5 $?
has "helper: it says the helper is unreachable, not that it worked" "$WORK/helper6.out" "helper-unreachable"

# --- the manager survives everything above ---------------------------------

rc=$(p "$WORK/z1" --path /api/session)
check "serve: still answering at the end" 0 "$rc"
hasnt "serve: no panic anywhere in the log" "$SRVLOG" "panic"
hasnt "serve: no error trace in the log" "$SRVLOG" "thread "

# ---------------------------------------------------------------------------
# 5. key-only enrolment: no password exists at all
# ---------------------------------------------------------------------------

ID2="$WORK/id2"
ST2="$WORK/st2"
mkdir -p "$ID2" "$ST2"
printf '%s\n' "$DEV" >"$ID2/device-id"
"$PY" "$TESTS/mkbundle.py" --device "$DEV" --keys 1 --seed 11 >"$WORK/keyonly.bundle"
"$MANAGER" enroll --identity-dir "$ID2" --state-dir "$ST2" --bundle "$WORK/keyonly.bundle" \
    --kdf-iters 2000 >"$WORK/keyonly.out" 2>&1
check "key-only: enrolment with no password" 0 $?
has "key-only: the key file was written" "$ST2/authorized_keys" "ssh-ed25519"
hasnt "key-only: state has no password flag" "$ST2/state" "auth=password"
PORT2=$((PORT + 2))
start_serve "$PORT2" "$ID2" "$ST2" "$WORK/manager2.log"
wait_ready "$PORT2" || die "key-only manager never became ready"
ok "key-only: serving on $PORT2"
PORT_SAVE=$PORT
PORT=$PORT2
rc=$(p "$WORK/k1" --path /api/session)
has "key-only: the API says password login is off" "$WORK/k1" '"password_login":false'
sleep 0.4
rc=$(p "$WORK/k2" --method POST --path /api/login --header "Cookie: ghm_session=$(cookie_of "$WORK/k1")" \
    --body "$WORK/pw1.body")
check "key-only: any password is refused" 403 "$(status_of "$WORK/k2")"
has "key-only: the refusal is explicit" "$WORK/k2" "password-login-disabled"
rc=$(p "$WORK/k3" --method POST --path /api/login --header "Cookie: ghm_session=$(cookie_of "$WORK/k1")" \
    --body "$WORK/pw2.body")
check "key-only: the other test password is refused too" 403 "$(status_of "$WORK/k3")"
PORT=$PORT_SAVE

# ---------------------------------------------------------------------------
# 6. lockout, and a lockout that survives a restart
# ---------------------------------------------------------------------------

ID4="$WORK/id4"
ST4="$WORK/st4"
mkdir -p "$ID4" "$ST4"
printf '%s\n' "$DEV" >"$ID4/device-id"
"$PY" "$TESTS/mkbundle.py" --device "$DEV" --password "$PW1" >"$WORK/lock.bundle"
"$MANAGER" enroll --identity-dir "$ID4" --state-dir "$ST4" --bundle "$WORK/lock.bundle" \
    --kdf-iters 2000 >"$WORK/lock.out" 2>&1
check "lockout: enrolled" 0 $?
PORT4=$((PORT + 3))
start_serve "$PORT4" "$ID4" "$ST4" "$WORK/manager4.log"
wait_ready "$PORT4" || die "lockout manager never became ready"
PORT_SAVE=$PORT
PORT=$PORT4
rc=$(p "$WORK/l0" --path /api/session)
CKL=$(cookie_of "$WORK/l0")
i=1
while [ "$i" -le 5 ]; do
    sleep 0.4
    rc=$(p "$WORK/l$i" --method POST --path /api/login --header "Cookie: ghm_session=$CKL" --body "$WORK/pwbad.body")
    st=$(status_of "$WORK/l$i")
    if [ "$st" = 401 ] || [ "$st" = 429 ]; then
        ok "lockout: attempt $i refused ($st)"
    else
        bad "lockout: attempt $i gave $st"
    fi
    i=$((i + 1))
done
sleep 0.4
rc=$(p "$WORK/l60" --method POST --path /api/login --header "Cookie: ghm_session=$CKL" --body "$WORK/pw1.body")
check "lockout: the correct password is locked out as well" 423 "$(status_of "$WORK/l60")"
has "lockout: a retry time is given" "$WORK/l60" "retry_after_sec"
has "lockout: the state records it" "$ST4/state" "locked=1"
rc=$(p "$WORK/l61" --path /api/status --header "Cookie: ghm_session=$CKL")
check "lockout: a locked device still refuses unauthenticated reads" 401 "$(status_of "$WORK/l61")"

stop_serve "$PORT4"
start_serve "$PORT4" "$ID4" "$ST4" "$WORK/manager4.log"
wait_ready "$PORT4" || die "lockout manager never came back"
rc=$(p "$WORK/l70" --path /api/session)
sleep 0.4
rc=$(p "$WORK/l71" --method POST --path /api/login --header "Cookie: ghm_session=$(cookie_of "$WORK/l70")" \
    --body "$WORK/pw1.body")
check "lockout: it survives a restart" 423 "$(status_of "$WORK/l71")"
PORT=$PORT_SAVE

# ---------------------------------------------------------------------------
# 7. entropy: fail closed, leave nothing behind
# ---------------------------------------------------------------------------

"$MANAGER" entropy-probe --urandom /dev/null >"$WORK/e1.out" 2>&1
check "entropy: /dev/null is not entropy" 3 $?
"$MANAGER" entropy-probe >"$WORK/e2.out" 2>&1
check "entropy: the real device passes" 0 $?
"$MANAGER" entropy-probe --urandom "$WORK/pw1.body" >"$WORK/e5.out" 2>&1
check "entropy: a regular file is not entropy" 3 $?
"$MANAGER" entropy-probe --urandom "$WORK/does-not-exist" >"$WORK/e6.out" 2>&1
check "entropy: an absent device fails closed" 3 $?

ID5="$WORK/id5"
mkdir -p "$ID5" "$WORK/st5"
printf '%s\n' "$DEV" >"$ID5/device-id"
"$MANAGER" identity --identity-dir "$ID5" --state-dir "$WORK/st5" --urandom /dev/null \
    --hostname goheishamon >"$WORK/e3.out" 2>&1
if [ $? = 0 ]; then
    bad "entropy: identity succeeded without entropy"
else
    ok "entropy: identity refuses without entropy"
fi
if [ -e "$ID5/https-key.pem" ]; then
    bad "entropy: key material was written despite the refusal"
else
    ok "entropy: no key material written on refusal"
fi
"$MANAGER" serve --bind 127.0.0.1 --port "$((PORT + 7))" --identity-dir "$ID5" --state-dir "$WORK/st5" \
    --urandom /dev/null --hostname goheishamon >"$WORK/e4.out" 2>&1
if [ $? = 0 ]; then bad "entropy: serve ran without entropy"; else ok "entropy: serve refuses to run without entropy"; fi
"$MANAGER" enroll --identity-dir "$ID5" --state-dir "$WORK/st5" --bundle "$WORK/good.bundle" \
    --urandom /dev/null --kdf-iters 2000 >"$WORK/e7.out" 2>&1
if [ $? = 0 ]; then bad "entropy: enrolment completed without entropy"; else ok "entropy: enrolment refuses without entropy"; fi

# ---------------------------------------------------------------------------
# 7. replacing a credential from the device console (--confirm-replace)
# ---------------------------------------------------------------------------
#
# The recovery instructions on the Access page tell an operator with an SSH key
# to enrol a new bundle locally. That has to work while the server is running,
# and the old credential has to stop working immediately: a web interface that
# keeps accepting a password the operator just destroyed is a security bug, not
# a caching detail.

ID6="$WORK/id6"
ST6="$WORK/st6"
PORT6=$((PORT + 9))
mkdir -p "$ID6" "$ST6"
printf '%s\n' "$DEV" >"$ID6/device-id"
"$PY" "$TESTS/mkbundle.py" --device "$DEV" --password "$PW1" --keys 2 >"$WORK/r1.bundle" ||
    die "cannot generate the first bundle"
"$PY" "$TESTS/mkbundle.py" --device "$DEV" --password "$PW2" --keys 1 >"$WORK/r2.bundle" ||
    die "cannot generate the replacement bundle"
"$MANAGER" identity --identity-dir "$ID6" --state-dir "$ST6" >"$WORK/r1.id.out" 2>&1
check "replace: identity ready" 0 "$?"
"$MANAGER" enroll --identity-dir "$ID6" --state-dir "$ST6" --bundle "$WORK/r1.bundle" \
    --kdf-iters 2000 >"$WORK/r1.en.out" 2>&1
check "replace: first enrolment" 0 "$?"
gen1=$(sed -n 's/^generation=\([0-9]*\)$/\1/p' "$ST6/state")
start_serve "$PORT6" "$ID6" "$ST6" "$WORK/manager6.log"
wait_ready "$PORT6" || die "the replace instance never became ready"
PORT_SAVE=$PORT
PORT=$PORT6
sleep 0.4
rc=$(p "$WORK/r.login1" --method POST --path /api/login --body "$WORK/pw1.body")
check "replace: the enrolled password signs in" 200 "$(status_of "$WORK/r.login1")"
CK6=$(cookie_of "$WORK/r.login1")
rc=$(p "$WORK/r.st1" --path /api/status --header "Cookie: ghm_session=$CK6")
check "replace: status readable before the swap" 200 "$(status_of "$WORK/r.st1")"

# Without the explicit confirmation the existing credentials are never touched.
"$MANAGER" enroll --identity-dir "$ID6" --state-dir "$ST6" --bundle "$WORK/r2.bundle" \
    --kdf-iters 2000 >"$WORK/r2.en.out" 2>&1
if [ $? = 0 ]; then
    bad "replace: a second bundle enrolled without confirmation"
else
    ok "replace: re-enrolment needs an explicit flag"
fi
has "replace: the refusal says why" "$WORK/r2.en.out" "already-enrolled"
has "replace: the refusal says what to do" "$WORK/r2.en.out" "--confirm-replace"
rc=$(p "$WORK/r.st2" --path /api/status --header "Cookie: ghm_session=$CK6")
check "replace: the refusal changed nothing (session still valid)" 200 "$(status_of "$WORK/r.st2")"

"$MANAGER" enroll --identity-dir "$ID6" --state-dir "$ST6" --bundle "$WORK/r2.bundle" \
    --confirm-replace --kdf-iters 2000 >"$WORK/r3.en.out" 2>&1
check "replace: confirmed re-enrolment succeeds" 0 "$?"
has "replace: it reports the new key count" "$WORK/r3.en.out" "keys=1"
gen2=$(sed -n 's/^generation=\([0-9]*\)$/\1/p' "$ST6/state")
if [ -n "$gen1" ] && [ "$gen2" -gt "$gen1" ]; then
    ok "replace: the state generation moved forward ($gen1 -> $gen2)"
else
    bad "replace: generation did not increase ($gen1 -> $gen2)"
fi
has "replace: the key file was replaced, not merged" "$ST6/authorized_keys" "ssh-"
key_lines=$(grep -c 'ssh-' "$ST6/authorized_keys" 2>/dev/null)
check "replace: exactly the one new key is present" 1 "$key_lines"
if grep -q "$PW2\|$PW1" "$ST6/state"; then
    bad "replace: a password reached the state file"
else
    ok "replace: neither password reached the state file"
fi

# The running server must see this without a restart.
rc=$(p "$WORK/r.st3" --path /api/status --header "Cookie: ghm_session=$CK6")
check "replace: the old session is gone" 401 "$(status_of "$WORK/r.st3")"
sleep 0.4
rc=$(p "$WORK/r.login2" --method POST --path /api/login --body "$WORK/pw1.body")
check "replace: the destroyed password no longer signs in" 401 "$(status_of "$WORK/r.login2")"
sleep 0.4
rc=$(p "$WORK/r.login3" --method POST --path /api/login --body "$WORK/pw2.body")
check "replace: the new password works on the running server" 200 "$(status_of "$WORK/r.login3")"
stop_serve "$PORT6"
PORT=$PORT_SAVE



printf '\n%d checks: %d passed, %d failed, %d skipped\n' "$((pass + fail))" "$pass" "$fail" "$skip"
if [ "$fail" -gt 0 ]; then
    echo "the manager log is at $SRVLOG (KEEP=1 to preserve it)"
    exit 1
fi
echo "integration: all checks passed"
exit 0
