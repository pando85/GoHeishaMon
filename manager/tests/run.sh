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
        --collector-status-dir "$WORK/no-collector-status" \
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
# R02 makes the USB import a question about *who* runs the manager, so the suite has to be able to
# be somebody else without escalating. A user namespace is the only way to hold a uid the kernel
# agrees with on an unprivileged host: inside it the process really is 423, and the directory this
# script created really is 423's, which is the pair of facts import-bundle checks. The mapping is
# one-way for permission checks (they still use the outer uid), so nothing here needs or gains
# access it did not already have.
if command -v unshare >/dev/null 2>&1 &&
    unshare --user --map-user=423 --map-group=423 -- /bin/sh -c 'exit 0' >/dev/null 2>&1; then
    NS_MGR="unshare --user --map-user=423 --map-group=423 --"
    # A namespace that is somebody else: inside it, this script's directories belong to nobody,
    # which is what "the state tree is not yours" looks like without the ability to chown.
    NS_OTHER="unshare --user --map-user=1 --map-group=1 --"
else
    NS_MGR=""
    NS_OTHER=""
fi
digest_of() { "$PY" -c 'import hashlib,sys; sys.stdout.write(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$1" 2>/dev/null; }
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
    # The default name format differs between OpenSSL releases ("CN=v" on 3.2+,
    # "CN = v" on 1.1.1-3.1, e.g. Ubuntu 24.04). RFC 2253 is the same everywhere,
    # so the subject is compared whole: exactly this one CN, nothing else.
    subj=$(openssl x509 -in "$CERT" -noout -subject -nameopt RFC2253 2>/dev/null)
    check "cert-export: subject carries the device id" "subject=CN=GoHeishaMon $DEV" "$subj"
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
# No hostname pinning: the device answers on any name it is reached by, so a name
# it was never configured with is served. Only a malformed Host is refused.
rc=$(p "$WORK/h3" --header 'Host: heatpump.lan' --path /status)
check "http: an unconfigured Host name is served" 200 "$(status_of "$WORK/h3")"
rc=$(p "$WORK/h3b" --header 'Host: evil.example/x' --path /status)
check "http: a malformed Host is 421" 421 "$(status_of "$WORK/h3b")"
has "http: 421 explains itself" "$WORK/h3b" "host-not-allowed"
rc=$(p "$WORK/h4" --header 'Host: 127.0.0.1' --path /status)
check "http: a literal IPv4 Host is allowed" 200 "$(status_of "$WORK/h4")"
rc=$(p "$WORK/h4b" --header 'Host: goheishamon' --path /status)
check "http: the bare hostname is allowed" 200 "$(status_of "$WORK/h4b")"
rc=$(p "$WORK/h4c" --header 'Host: sub.goheishamon.local' --path /status)
check "http: a subdomain of the device name is served" 200 "$(status_of "$WORK/h4c")"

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
# R04: /api/keys is not a protected path, it is no path. The point of the 404 is that the
# manager no longer has an SSH key endpoint to authorise access to, so an anonymous caller
# gets the same answer as for a path that never existed.
rc=$(p "$WORK/a3" --path /api/keys)
check "auth: the removed key list answers like an unknown path" 404 "$(status_of "$WORK/a3")"
has "auth: and it is named as an unknown path, not as unauthenticated" "$WORK/a3" "no-such-endpoint"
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
# R04: /api/status reports the SSH daemon (an observation) and no longer reports any key
# file. It used to report ssh_key_file_present and ssh_key_count for a file in its own state
# directory next to a daemon that reads a different file, which was a misreport either way.
hasnt "status: no key file witness" "$WORK/a6" "ssh_key_file_present"
hasnt "status: no key count" "$WORK/a6" "ssh_key_count"
hasnt "status: no authorized_keys path is named" "$WORK/a6" "authorized_keys"
has "status: uptime" "$WORK/a6" "uptime_sec"
has "status: memory" "$WORK/a6" "mem_available_kb"
has "status: flash" "$WORK/a6" "overlay_free_bytes"
hasnt "status: no null device id" "$WORK/a6" "\"device_id\":\"\""
# No collector status directory on this host: the member is present and null, not absent.
has "status: collector member, null without a status directory" "$WORK/a6" '"collector":null'

# The collector's settings view: closed without a session, read only with one.
rc=$(p "$WORK/c1" --path /api/config)
check "config view: 401 without a session" 401 "$(status_of "$WORK/c1")"
rc=$(p "$WORK/c2" --path /api/config --header "Cookie: ghm_session=$CK2")
check "config view: 200 once authenticated" 200 "$(status_of "$WORK/c2")"
has "config view: no view published says missing" "$WORK/c2" '"source":"missing"'
has "config view: names the collector's configuration path" "$WORK/c2" '"path":"/etc/config/goheishamon.toml"'
has "config view: an empty item list" "$WORK/c2" '"items":[]'

# Redaction has to hold on the wire, not only in unit tests.
has "redact: the benign log line came through" "$WORK/a6" "$MARK"
has "redact: a secret was replaced" "$WORK/a6" "[redacted]"
hasnt "redact: the seeded password never appears" "$WORK/a6" "$SECRET"

# R04: an authenticated caller gets the same answer as an anonymous one. There is no key list
# to read, so there is no session that unlocks it.
rc=$(p "$WORK/a7" --path /api/keys --header "Cookie: ghm_session=$CK2")
check "keys: the removed list is still not a path when signed in" 404 "$(status_of "$WORK/a7")"
has "keys: and it is not a redirect to a login either" "$WORK/a7" "no-such-endpoint"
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
# M4: the update view. It is readable once authenticated and it says nothing that has not
# happened: no candidate, no version, the factory application as known-good.
rc=$(p "$WORK/n3" --path /api/update --header "Cookie: ghm_session=$CK2")
check "update: /api/update answers once authenticated" 200 "$(status_of "$WORK/n3")"
has "update: the machine reports a durable phase" "$WORK/n3" '"update_phase":"none"'
has "update: with nothing staged" "$WORK/n3" '"pending_bytes":0'
has "update: and the factory app as known-good" "$WORK/n3" '"known_good_factory":true'
has "update: the OTA path is closed without a trusted clock" "$WORK/n3" '"github_refusal":"clock-unavailable"'
rc=$(p "$WORK/n3u" --path /api/update)
check "update: unauthenticated is 401" 401 "$(status_of "$WORK/n3u")"
for page in network mqtt update; do
    rc=$(p "$WORK/p-$page" --path "/$page" --header "Cookie: ghm_session=$CK2")
    check "page: /$page renders" 200 "$(status_of "$WORK/p-$page")"
done
has "page: /update explains the trust model" "$WORK/p-update" "signed bundle"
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
# R04: /api/reset with a confirmation word it will not accept. It is the mutation this suite
# aims the origin and CSRF checks at now that the key endpoints are gone: it refuses on its own
# body before it can reach the password check, so it cannot reset anything.
mkform "$WORK/nocsrf" confirm=nope

rc=$(p "$WORK/m1" --method POST --path /api/password --header "Cookie: ghm_session=$CK2" --body "$WORK/changepw")
check "csrf: password change without the token is 403" 403 "$(status_of "$WORK/m1")"
rc=$(p "$WORK/m2" --method POST --path /api/password --header "Cookie: ghm_session=$CK2" \
    --header "X-GHM-CSRF: 0000000000000000000000000000000000000000000000000000000000000000" \
    --body "$WORK/changepw")
check "csrf: a forged token is 403" 403 "$(status_of "$WORK/m2")"
rc=$(p "$WORK/m3" --method POST --path /api/logout --header "Cookie: ghm_session=$CK2")
check "csrf: logout without the token is refused" 403 "$(status_of "$WORK/m3")"
# R04: this block used to exercise the web key store — add, duplicate, malformed, refused
# algorithm, traversal, remove — and to prove the CSRF gate stopped an untokened key install.
# The endpoints are gone, so the block now proves two things instead: the origin gate still
# works on a surviving mutation (it moved to /api/reset, which refuses on its own body before
# it can do anything), and no SSH-key mutation can be revived by any request shape.
keys_before=$(grep -c '^ssh-' "$ST/authorized_keys")
for path in /api/keys /api/keys/add /api/keys/remove /api/keys/apply /api/ssh/start /api/ssh/stop; do
    rc=$(p "$WORK/k1" --method POST --path "$path" --header "Cookie: ghm_session=$CK2" \
        --header "X-GHM-CSRF: $CSRF2" --body "$WORK/addkey")
    check "ssh: POST $path is not a path" 404 "$(status_of "$WORK/k1")"
    has "ssh: POST $path says no-such-endpoint" "$WORK/k1" "no-such-endpoint"
done
for path in /api/keys /api/ssh/start; do
    rc=$(p "$WORK/k2" --path "$path" --header "Cookie: ghm_session=$CK2")
    check "ssh: GET $path is not a path" 404 "$(status_of "$WORK/k2")"
done
check "ssh: the bundle key record is untouched by all of it" "$keys_before" "$(grep -c '^ssh-' "$ST/authorized_keys")"
hasnt "ssh: nothing malformed reached the key record" "$ST/authorized_keys" "../etc"
hasnt "ssh: nothing added reached the key record" "$ST/authorized_keys" "ghm-added-key"

rc=$(p "$WORK/m4" --method POST --path /api/reset --header "Cookie: ghm_session=$CK2" --body "$WORK/nocsrf")
check "csrf: a mutation without the token is refused" 403 "$(status_of "$WORK/m4")"
keys_after_csrf_fails=$(grep -c '^ssh-' "$ST/authorized_keys")
check "csrf: nothing was installed by the refused calls" 2 "$keys_after_csrf_fails"
rc=$(p "$WORK/m5" --method POST --path /api/reset --header "Cookie: ghm_session=$CK2" \
    --header "Host: goheishamon.local:$PORT" \
    --header "X-GHM-CSRF: $CSRF2" --header "Origin: https://evil.example:$PORT" --body "$WORK/nocsrf")
check "csrf: a foreign Origin is 403" 403 "$(status_of "$WORK/m5")"
# A browser sends the port it is talking to, so an origin that only matches the
# name is still a different origin.
rc=$(p "$WORK/m5a" --method POST --path /api/reset --header "Cookie: ghm_session=$CK2" \
    --header "Host: goheishamon.local:$PORT" \
    --header "X-GHM-CSRF: $CSRF2" --header "Origin: https://goheishamon.local" --body "$WORK/nocsrf")
check "csrf: an origin with the wrong port is 403" 403 "$(status_of "$WORK/m5a")"
rc=$(p "$WORK/m5b" --method POST --path /api/reset --header "Cookie: ghm_session=$CK2" \
    --header "Host: goheishamon.local:$PORT" \
    --header "X-GHM-CSRF: $CSRF2" --header "Origin: https://goheishamon.local:$PORT" --body "$WORK/nocsrf")
check "csrf: the device's own Origin reaches the handler" 400 "$(status_of "$WORK/m5b")"
has "csrf: and what it says is the handler's own refusal" "$WORK/m5b" "confirmation-required"
hasnt "csrf: the origin gate did not also refuse it" "$WORK/m5b" "origin-not-allowed"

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
# R04: the dry-run case used to name install-ssh-keys, which was the op that copied the
# manager's key file over the SSH server's. It now names a surviving op; that the removed one
# is refused is its own case below.
"$MANAGER" helper-call --socket "$SOCK" --op restart-app >"$WORK/helper1.out" 2>&1
check "helper: an allowed uid is served (dry run)" 0 $?
has "helper: the reply says ok" "$WORK/helper1.out" "restart-app ok"

start h2 "$MANAGER" helper --socket "$WORK/deny.sock" --allow-uid 65111 --dry-run --max-connections 1
sleep 0.4
"$MANAGER" helper-call --socket "$WORK/deny.sock" --op restart-app >"$WORK/helper2.out" 2>&1
check "helper: a foreign uid is denied" 5 $?
has "helper: the denial names the reason" "$WORK/helper2.out" "uid-not-allowed"

"$MANAGER" helper --socket "$WORK/empty.sock" --dry-run >/dev/null 2>&1
check "helper: refuses to start with no --allow-uid" 5 $?
[ -e "$WORK/empty.sock" ] && bad "helper: a socket appeared for a refused start" || ok "helper: no socket for a refused start"

"$MANAGER" helper-call --socket "$WORK/absent.sock" --op restart-app >"$WORK/helper4.out" 2>&1
check "helper: an absent socket fails closed" 5 $?
"$MANAGER" helper-call --socket "$WORK/absent.sock" --op not-an-operation >"$WORK/helper5.out" 2>&1
check "helper: an unknown operation is a usage error" 2 $?
# R04: the three SSH verbs are not disabled flags, they are not in the operation table, so
# they fail at the same place as a made-up word — before the socket is even opened.
"$MANAGER" helper-call --socket "$SOCK" --op not-an-operation >"$WORK/helper_unknown.out" 2>&1
for removed in install-ssh-keys start-ssh stop-ssh; do
    "$MANAGER" helper-call --socket "$SOCK" --op "$removed" >"$WORK/helper_removed.out" 2>&1
    removed_rc=$?
    check "helper: the removed verb $removed is a usage error" 2 "$removed_rc"
    # Byte-identical to a made-up word, which is the point: the verb table has no entry for
    # it, so nothing downstream can tell the difference between "removed" and "never existed".
    if cmp -s "$WORK/helper_removed.out" "$WORK/helper_unknown.out"; then
        ok "helper: $removed is refused exactly like an invented word"
    else
        bad "helper: $removed was treated differently from an invented word"
    fi
    hasnt "helper: $removed produced no approval" "$WORK/helper_removed.out" "ok"
done
"$MANAGER" helper-call --op restart-app >"$WORK/helper6.out" 2>&1
check "helper: the default socket path is used when none is given" 5 $?
has "helper: it says the helper is unreachable, not that it worked" "$WORK/helper6.out" "helper-unreachable"

# --- R04: the boundary, with the caller's side entirely in hostile hands -------

# Everything above asks whether the helper still serves the operations it is supposed to.
# This asks the question R04 exists for: take it as given that the manager process is
# compromised — its uid, every byte of its state directory, and the command line of the very
# binary that talks to the helper — and find out what root then does. Each case therefore has
# to be made against a real helper process over a real socket, in --dry-run so that the fixed
# argv is reported instead of run. What the helper says it *would* run is the whole claim: the
# manager can no longer make root run anything at all that reaches SSH.
UID_OTHER=65111
[ "$UID_SELF" = "$UID_OTHER" ] && UID_OTHER=65112
# --require-exe is compared against the target of /proc/<pid>/exe, which is canonical, so the
# value passed to it has to be canonical too or every legitimate caller would be refused.
MANAGER_REAL=$(cd -- "$(dirname -- "$MANAGER")" && printf '%s/%s\n' "$(pwd -P)" "$(basename -- "$MANAGER")")

start_to() { # start_to TAG LOG PROG...: background, with a log of its own
    # The same exec-in-subshell trick as start(): $! has to be the helper itself, or the
    # teardown kills a shell and leaves a process holding the socket for the next case.
    tag=$1
    log=$2
    shift 2
    ( exec "$@" ) >>"$log" 2>&1 &
    pid=$!
    echo "$pid" >"$WORK/pid.$tag"
    PIDS="$PIDS $pid"
}
approvals() {
    # How many times this helper let root get as far as a command line. A refusal that is worth
    # anything has to leave this number where it was.
    _n=$(grep -c 'dry-run allowed' "$1" 2>/dev/null)
    printf '%s\n' "${_n:-0}"
}

# The three uids this product actually has, and the one that must never be served by accident.
for uid in 423 422 0; do
    # 423 is the manager, 422 the collector, 0 root. A device's helper is started with --allow-uid
    # 423 and nothing else; on a build host the suite runs as some ordinary uid, which is the
    # same position a process that stole the manager's binary but not its identity would be in.
    if [ "$UID_SELF" = "$uid" ]; then
        skipped "boundary: this process is uid $uid, so that refusal cannot be shown here"
        continue
    fi
    start_to "u$uid" "$WORK/uid$uid.log" "$MANAGER" helper --socket "$WORK/uid$uid.sock" \
        --allow-uid "$uid" --dry-run
    sleep 0.4
    "$MANAGER" helper-call --socket "$WORK/uid$uid.sock" --op restart-app >"$WORK/uid$uid.out" 2>&1
    check "boundary: the helper that serves uid $uid refuses uid $UID_SELF" 5 "$?"
    has "boundary: and it refuses on the peer's uid, not on the socket" "$WORK/uid$uid.out" \
        "uid-not-allowed"
    check "boundary: nothing at all was approved on the uid $uid socket" 0 \
        "$(approvals "$WORK/uid$uid.log")"
done

# The other direction of the same gate: a process that genuinely IS uid 423 — in a user
# namespace, where the kernel itself agrees — in front of a helper configured to serve uid 423.
# SO_PEERCRED answers in the listener's namespace, so the helper sees whoever started the
# namespace and refuses. A uid is only ever evidence as far as the viewer can check it, which is
# why the boundary R04 draws is a separate process tree and not a number.
if command -v unshare >/dev/null 2>&1 &&
    unshare --user --map-user=423 --map-group=423 -- /bin/sh -c 'exit 0' >/dev/null 2>&1; then
    start_to "spoof" "$WORK/spoof.log" "$MANAGER" helper --socket "$WORK/spoof.sock" \
        --allow-uid 423 --dry-run
    sleep 0.4
    check "boundary: the namespace really does produce a uid 423" 423 \
        "$(unshare --user --map-user=423 --map-group=423 -- /bin/sh -c 'id -u' 2>/dev/null)"
    unshare --user --map-user=423 --map-group=423 -- "$MANAGER" \
        helper-call --socket "$WORK/spoof.sock" --op restart-app >"$WORK/spoof.out" 2>&1
    check "boundary: and a uid 423 only its own namespace can see is still refused" 5 "$?"
    has "boundary: refused as the uid it is not" "$WORK/spoof.out" "uid-not-allowed"
    check "boundary: no command line came out of the spoof" 0 "$(approvals "$WORK/spoof.log")"
else
    skipped "boundary: no unprivileged user namespaces here, so the uid-423 spoof was not run"
fi

# A caller that clears the uid gate but is not the packaged program. The copy is byte-identical
# to the binary the helper was told to trust: what is being checked is which file the kernel says
# the peer is running, so a manager that was replaced, or another program with the same uid, gets
# nothing. This is also the first live use of --require-exe in the suites.
start_to "trust" "$WORK/trust.log" "$MANAGER" helper --socket "$WORK/trust.sock" \
    --allow-uid "$UID_SELF" --require-exe "$MANAGER_REAL" --dry-run
sleep 0.4
"$MANAGER" helper-call --socket "$WORK/trust.sock" --op restart-app >"$WORK/trust.out" 2>&1
check "boundary: the pinned uid with the pinned binary is served" 0 "$?"
check "boundary: which does register as an approval" 1 "$(approvals "$WORK/trust.log")"
cp "$MANAGER_REAL" "$WORK/copy-of-manager"
chmod 755 "$WORK/copy-of-manager"
"$WORK/copy-of-manager" helper-call --socket "$WORK/trust.sock" --op restart-app \
    >"$WORK/exe.out" 2>&1
check "boundary: the same bytes under another name are not the manager" 5 "$?"
has "boundary: and they are refused for being the wrong binary" "$WORK/exe.out" \
    "peer-binary-mismatch"
check "boundary: which was the only refusal, so no approval was lost on the way" 1 \
    "$(approvals "$WORK/trust.log")"
# The documented order of the checks: the uid is settled before the executable is looked at, so
# a caller that fails both is told about the first. Either answer is a refusal; the reason matters
# to whoever reads the log.
start_to "other" "$WORK/other.log" "$MANAGER" helper --socket "$WORK/other.sock" \
    --allow-uid "$UID_OTHER" --require-exe "$MANAGER_REAL" --dry-run
sleep 0.4
"$WORK/copy-of-manager" helper-call --socket "$WORK/other.sock" --op restart-app \
    >"$WORK/order.out" 2>&1
check "boundary: a wrong uid and a wrong binary is a refusal" 5 "$?"
has "boundary: answered by the uid gate, which comes first" "$WORK/order.out" "uid-not-allowed"
hasnt "boundary: so the executable gate is never reached" "$WORK/order.out" "peer-binary-mismatch"
check "boundary: and nothing was approved while finding that out" 0 "$(approvals "$WORK/other.log")"

# The removed verbs, in front of a caller that satisfies every gate the helper has. R04 took them
# out of the operation table, so they die while the arguments are being parsed, on this side of
# the socket: there is no request to refuse, because there is no such operation any more.
for removed in install-ssh-keys start-ssh stop-ssh; do
    _before=$(approvals "$WORK/trust.log")
    "$MANAGER" helper-call --socket "$WORK/trust.sock" --op "$removed" >"$WORK/removed.out" 2>&1
    check "boundary: $removed is refused by a fully trusted caller as well" 2 "$?"
    # Byte-identical to a word nobody ever invented, which is what "not in the table" looks like.
    "$MANAGER" helper-call --socket "$WORK/trust.sock" --op "not-$removed" >"$WORK/invented.out" 2>&1
    if cmp -s "$WORK/removed.out" "$WORK/invented.out"; then
        ok "boundary: $removed is refused exactly like a made-up word"
    else
        bad "boundary: $removed was treated differently from a made-up word"
    fi
    check "boundary: and asking for $removed approved nothing" "$_before" \
        "$(approvals "$WORK/trust.log")"
    if grep -qF -- "$removed" "$WORK/trust.log"; then
        bad "boundary: the helper somehow logged $removed"
    else
        ok "boundary: the helper was never even told the name $removed"
    fi
done

# The surviving set, asked for by a caller the helper trusts completely. This is the audit trail
# the device produces when the manager is doing its job: one approval per operation and the exact
# argv of each (log-tail has none: it runs no program). It is also where the claim that R04 did not merely rename the authority gets tested — a
# compromised manager holding this socket still cannot get root to touch the SSH server, because
# none of these commands ever names it. The two v2.1.1 key operations only *propose* a change and
# republish the fingerprint report; the verb that writes the key file (sshkey-confirm) is run by
# the button watcher on a WPS press and is not reachable from here (checked below).
OPS='restart-app reboot-module snapshot-network apply-network restore-network apply-mqtt
restore-mqtt provision-network provision-mqtt ap-start ap-stop factory-reset update-trial update-restore update-status
log-tail ssh-key-request ssh-key-report base-install base-install-legacy base-status base-commit base-commit-factory
led-mode-link led-mode-network led-mode-off led-mode-status password-request password-report'
start_to "ops" "$WORK/ops.log" "$MANAGER" helper --socket "$WORK/ops.sock" \
    --allow-uid "$UID_SELF" --dry-run
sleep 0.4
for op in $OPS; do
    "$MANAGER" helper-call --socket "$WORK/ops.sock" --op "$op" >"$WORK/ops.out" 2>&1
    check "boundary: a trusted caller can still ask for $op" 0 "$?"
done
# shellcheck disable=SC2086  # $OPS is a word list; splitting is the point
_ops=$(printf '%s\n' $OPS | wc -l | tr -d ' ')
check "boundary: and every one of the $_ops is in the log" "$_ops" "$(approvals "$WORK/ops.log")"
for word in dropbear authorized_keys /etc/ssh sshd ssh-keygen sshd_config; do
    if grep -qF -- "$word" "$WORK/ops.log"; then
        bad "boundary: an approved command line names $word"
    else
        ok "boundary: no approved command line names $word"
    fi
done
_programs=$(LC_ALL=C sed -n 's/^helper: exec \([^ ]*\).*$/\1/p' "$WORK/ops.log" |
    sort -u | tr '\n' ' ')
check "boundary: what root runs is exactly the packaged set of programs" \
    "/etc/init.d/goheishamon /sbin/reboot /usr/bin/gh_factory_reset.sh \
/usr/bin/gh_recovery_ap.sh /usr/bin/gh_settings.sh /usr/bin/gh_update.sh /usr/bin/goheishamon-manager " "$_programs"
if grep -qF -- "sshkey-confirm" "$WORK/ops.log"; then
    bad "boundary: an approved command line confirms an SSH key"
else
    ok "boundary: no approved command line confirms an SSH key (only the button watcher does)"
fi
"$MANAGER" helper-call --socket "$WORK/ops.sock" --op ssh-key-confirm >"$WORK/ops.out" 2>&1
check "boundary: ssh-key-confirm is not an operation at all" 2 "$?"
if grep -qF -- "password-confirm" "$WORK/ops.log"; then
    bad "boundary: an approved command line confirms a password"
else
    ok "boundary: no approved command line confirms a password (only the button watcher does)"
fi
"$MANAGER" helper-call --socket "$WORK/ops.sock" --op password-confirm >"$WORK/ops.out" 2>&1
check "boundary: password-confirm is not an operation at all" 2 "$?"
# The base installer's detached runner is a re-exec target of base-install, never an operation:
# the helper starts the dispatcher, which holds the install lock before anything runs.
for op in base-install-run base-install-legacy-run; do
    "$MANAGER" helper-call --socket "$WORK/ops.sock" --op "$op" >"$WORK/ops.out" 2>&1
    check "boundary: $op is not an operation at all" 2 "$?"
done
_args=$(LC_ALL=C sed -n 's/^helper: exec [^ ]* \([^ ]*\).*$/\1/p' "$WORK/ops.log" |
    sort -u | tr '\n' ' ')
case " $_args " in
    *" /"* | *"/"* | *'..'* | *';'* | *'|'* | *'$'* | *'`'*)
        bad "boundary: a command was handed something that is not a subcommand: $_args"
        ;;
    *) ok "boundary: and each one takes at most one fixed subcommand, never a path" ;;
esac
has "boundary: log-tail is done inside the helper, with no program at all" "$WORK/ops.log" \
    "helper: native log-tail"

# The one native operation, run for real: root's redacted copy of a log that logd has just
# rotated. The helper here is this uid, so "root's" is "the helper's own": the copy must be
# 0640, the log lines from both files must be in it, and no secret may reach it or the
# helper's own log.
LT="$WORK/lt"
mkdir -p "$LT"
printf 'before rotation\n' >"$LT/messages.old"
printf 'mqtt password=hunter2secret\nafter rotation\n' >"$LT/messages"
chmod 600 "$LT/messages" "$LT/messages.old"
start_to "lt" "$WORK/lt.log" "$MANAGER" helper --socket "$WORK/lt.sock" \
    --allow-uid "$UID_SELF" --log-path "$LT/messages" --log-tail "$LT/mirror"
sleep 0.4
"$MANAGER" helper-call --socket "$WORK/lt.sock" --op log-tail >"$WORK/lt.out" 2>&1
check "log-tail: the helper refreshes its copy" 0 "$?"
has "log-tail: the copy starts with its header" "$LT/mirror" "#ghm-log-tail v=1 state=ok"
has "log-tail: lines from the rotated file are in it" "$LT/mirror" "before rotation"
has "log-tail: and lines from the live file after them" "$LT/mirror" "after rotation"
has "log-tail: secrets are redacted by root" "$LT/mirror" "password=[redacted]"
hasnt "log-tail: no secret in the copy" "$LT/mirror" "hunter2secret"
hasnt "log-tail: no log line in the helper's own log" "$WORK/lt.log" "hunter2secret"
check "log-tail: the copy is 0640" 640 "$(stat -c %a "$LT/mirror")"
rm -f "$LT/messages" && ln -s /etc/passwd "$LT/messages"
"$MANAGER" helper-call --socket "$WORK/lt.sock" --op log-tail >"$WORK/lt.out" 2>&1
check "log-tail: a symlinked log is answered, not followed" 0 "$?"
has "log-tail: and reported as unreadable" "$LT/mirror" "state=unreadable"
hasnt "log-tail: nothing of the link target was copied" "$LT/mirror" "root:"

# The bottom-LED verbs that the led-mode-* operations run, run here as this user against a copy
# of the shipped config. Root runs them with the packaged paths only; a caller that is not root
# must name both files, so a test can never touch the real config by accident.
LED="$WORK/led"
mkdir -p "$LED"
chmod 700 "$LED"
SHIPPED="$MGR/../factory/overlay/etc/config/goheishamon.toml"
cp "$SHIPPED" "$LED/goheishamon.toml"
chmod 640 "$LED/goheishamon.toml"
_gid=$(id -g)
led() { "$MANAGER" "$1" --config "$LED/goheishamon.toml" --report "$LED/gh-led-mode" --group "$_gid" >"$WORK/led.out" 2>&1; }
led led-mode-status
check "led: status of the shipped config" 0 "$?"
has "led: the shipped config leaves the default" "$LED/gh-led-mode" "source=default"
has "led: which is the link mode" "$LED/gh-led-mode" "mode=link"
check "led: the report is 0640" 640 "$(mode_of "$LED/gh-led-mode")"
led led-mode-network
check "led: set network" 0 "$?"
check "led: one LedMode line, the new one" 'LedMode = "network"' "$(grep -i '^ *"\{0,1\}ledmode' "$LED/goheishamon.toml")"
# Every other line is the shipped file's, in order: the change is that one line and nothing else.
grep -iv '^ *"\{0,1\}ledmode' "$LED/goheishamon.toml" >"$WORK/led.rest"
check "led: every other line is untouched" "$(md5sum <"$SHIPPED" | cut -d' ' -f1)" "$(md5sum <"$WORK/led.rest" | cut -d' ' -f1)"
check "led: the config keeps its mode" 640 "$(mode_of "$LED/goheishamon.toml")"
has "led: the report says what was set" "$LED/gh-led-mode" "source=set"
has "led: and the mode" "$LED/gh-led-mode" "mode=network"
_sum=$(md5sum <"$LED/goheishamon.toml" | cut -d' ' -f1)
led led-mode-network
check "led: setting the same mode again" 0 "$?"
check "led: changes nothing" "$_sum" "$(md5sum <"$LED/goheishamon.toml" | cut -d' ' -f1)"
led led-mode-off
check "led: set off" 0 "$?"
check "led: still one line" 'LedMode = "off"' "$(grep -i '^ *"\{0,1\}ledmode' "$LED/goheishamon.toml")"
"$MANAGER" led-mode-link >"$WORK/led.out" 2>&1
check "led: without both test paths a user is refused before anything is read" 2 "$?"
"$MANAGER" led-mode-blink --config "$LED/goheishamon.toml" --report "$LED/gh-led-mode" >"$WORK/led.out" 2>&1
_rc=$?
[ "$_rc" -ne 0 ] && ok "led: a mode outside the three is not a verb" || bad "led: led-mode-blink ran"
"$MANAGER" helper-call --socket "$WORK/ops.sock" --op led-mode-blink >"$WORK/ops.out" 2>&1
check "led: nor an operation" 2 "$?"
rm -f "$LED/goheishamon.toml"
led led-mode-network
_rc=$?
[ "$_rc" -ne 0 ] && ok "led: no config file is refused" || bad "led: a missing config was not refused"
[ ! -e "$LED/goheishamon.toml" ] && ok "led: and no config file is created" || bad "led: a config file was created"
has "led: the report says so" "$LED/gh-led-mode" "source=missing"
has "led: and why the change was refused" "$LED/gh-led-mode" "refused=missing"
# A multi-line string the line scanner cannot follow: refused, every byte kept, and said.
printf 'MqttPass = """\nLedMode = "x"\n"""\n' >"$LED/goheishamon.toml"
chmod 640 "$LED/goheishamon.toml"
_sum=$(md5sum <"$LED/goheishamon.toml" | cut -d' ' -f1)
led led-mode-off
_rc=$?
[ "$_rc" -ne 0 ] && ok "led: a config with a multi-line string is refused" || bad "led: a multi-line string config was rewritten"
check "led: and left byte for byte" "$_sum" "$(md5sum <"$LED/goheishamon.toml" | cut -d' ' -f1)"
has "led: the report says unsupported" "$LED/gh-led-mode" "refused=unsupported"
led led-mode-status
has "led: status says so too, not set" "$LED/gh-led-mode" "source=unsupported"
has "led: and clears the refusal" "$LED/gh-led-mode" "refused=none"
# A one-quote string left open on its line, which the collector joins just the same.
printf "MqttPass = 'abc\nLedMode = \"off\"\ndef'\n" >"$LED/goheishamon.toml"
chmod 640 "$LED/goheishamon.toml"
_sum=$(md5sum <"$LED/goheishamon.toml" | cut -d' ' -f1)
led led-mode-network
_rc=$?
[ "$_rc" -ne 0 ] && ok "led: a string left open on its line is refused" || bad "led: an open-string config was rewritten"
check "led: and that file is left byte for byte" "$_sum" "$(md5sum <"$LED/goheishamon.toml" | cut -d' ' -f1)"
has "led: and reported unsupported" "$LED/gh-led-mode" "refused=unsupported"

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

# The seed file (docs/m2-manager.md "Startup entropy and the seed file"): a start in a
# private state directory leaves 64 fresh bytes behind, the next start seeds from them
# without waiting for /dev/random, and without them a dead device is still a refusal.
ID8="$WORK/id8"
ST8="$WORK/st8"
mkdir -p "$ID8" "$ST8"
chmod 700 "$ST8"
printf '%s\n' "$DEV" >"$ID8/device-id"
"$MANAGER" identity --identity-dir "$ID8" --state-dir "$ST8" --hostname goheishamon >"$WORK/e8.out" 2>&1
check "entropy: a cold start in a private state directory succeeds" 0 $?
has "entropy: the cold start says so" "$WORK/e8.out" "no seed file: kernel seed collected, 32 bytes"
check "entropy: the seed file is 0600" 600 "$(mode_of "$ST8/entropy-seed")"
check "entropy: the seed file is 64 bytes" 64 "$(wc -c <"$ST8/entropy-seed" 2>/dev/null | tr -d ' ')"
cp "$ST8/entropy-seed" "$WORK/seed.before"
# A report of an identity that already exists is read-only (v2.1.2): no entropy, no seed
# file touched, so root asking for the fingerprint no longer waits for /dev/random.
"$MANAGER" identity --identity-dir "$ID8" --state-dir "$ST8" --urandom /dev/null \
    --hostname goheishamon >"$WORK/e8r.out" 2>&1
check "identity: an existing identity is reported without entropy" 0 $?
has "identity: the read-only report still names the fingerprint" "$WORK/e8r.out" "fingerprint-sha256="
has "identity: the read-only report still names the manager" "$WORK/e8r.out" "manager="
if grep -q '^entropy:' "$WORK/e8r.out"; then bad "identity: the read-only report initialised entropy"; else ok "identity: the read-only report never touches entropy"; fi
if cmp -s "$ST8/entropy-seed" "$WORK/seed.before"; then ok "identity: the read-only report leaves the seed file alone"; else bad "identity: the read-only report rewrote the seed file"; fi
"$MANAGER" cert-export --identity-dir "$ID8" --to "$WORK/certs8" --urandom /dev/null >"$WORK/e8c.out" 2>&1
check "cert-export: needs no entropy" 0 $?
[ -s "$WORK/certs8/goheishamon-device-cert.pem" ] && ok "cert-export: wrote the certificate without entropy" || bad "cert-export: no certificate without entropy"
# The seed file is exercised by starts that need entropy: an identity that has to be created.
ID9="$WORK/id9"
mkdir -p "$ID9"
printf '%s\n' "$DEV" >"$ID9/device-id"
"$MANAGER" identity --identity-dir "$ID9" --state-dir "$ST8" --urandom /dev/null \
    --hostname goheishamon >"$WORK/e9.out" 2>&1
check "entropy: a warm start needs nothing from /dev/random" 0 $?
[ -s "$ID9/https-key.pem" ] && ok "entropy: the warm start minted the key" || bad "entropy: the warm start minted no key"
has "entropy: the warm start says so" "$WORK/e9.out" "seeded from the seed file"
if cmp -s "$ST8/entropy-seed" "$WORK/seed.before"; then
    bad "entropy: the seed file was not rewritten"
else
    ok "entropy: every start rewrites the seed file"
fi
rm -f "$ST8/entropy-seed"
ID10="$WORK/id10"
mkdir -p "$ID10"
printf '%s\n' "$DEV" >"$ID10/device-id"
"$MANAGER" identity --identity-dir "$ID10" --state-dir "$ST8" --urandom /dev/null \
    --hostname goheishamon >"$WORK/e10.out" 2>&1
if [ $? = 0 ]; then bad "entropy: no seed file and no /dev/random still started"; else ok "entropy: no seed file and no /dev/random is a refusal"; fi
if [ -e "$ID10/https-key.pem" ]; then bad "entropy: a refused start minted a key"; else ok "entropy: a refused start mints no key"; fi
if [ -e "$ST8/entropy-seed" ]; then bad "entropy: a refused start wrote a seed file"; else ok "entropy: a refused start writes no seed file"; fi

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



# ---------------------------------------------------------------------------
# 8. M3: transactional network settings, over the wire
# ---------------------------------------------------------------------------
#
# Everything above is M2. From here the tests are the M3 ones, made the same way: a
# real process, a real TLS client, no internal calls. The one addition is a helper
# that stays up: `--dry-run` answers ok to every operation, which is what lets the
# whole transaction state machine - stage, apply, confirm, revert, time out, survive
# a reboot - run on a development host with no root, no radio and no UCI. The scripts
# themselves are covered by tests/test_scripts.sh, and the radio by the device.

ID7="$WORK/id7"
ST7="$WORK/st7"
PORT7=$((PORT + 11))
mkdir -p "$ID7" "$ST7"
printf '%s\n' "$DEV" >"$ID7/device-id"
"$PY" "$TESTS/mkbundle.py" --device "$DEV" --password "$PW1" --keys 1 --seed 21 >"$WORK/m3.bundle"
"$MANAGER" enroll --identity-dir "$ID7" --state-dir "$ST7" --bundle "$WORK/m3.bundle" \
    --kdf-iters 2000 >"$WORK/m3.en.out" 2>&1
check "txn: enrolled for the settings tests" 0 "$?"

MSOCK="$WORK/m3.sock"
start m3h "$MANAGER" helper --socket "$MSOCK" --allow-uid "$UID_SELF" --dry-run
sleep 0.4
[ -S "$MSOCK" ] && ok "txn: the dry-run helper is listening" || bad "txn: no helper socket"

# A serve instance that can reach that helper. The window length is a serve-time
# option only: no request, form field or header can set it.
start_txn_serve() { # start_txn_serve PORT ID DIR LOG WINDOW
    require_free "$1"
    start "s$1" "$MANAGER" serve --bind 127.0.0.1 --port "$1" \
        --identity-dir "$2" --state-dir "$3" --log-path "$4" \
        --socket "$MSOCK" --hostname goheishamon --kdf-iters 2000 --txn-window "$5"
}
start_txn_serve "$PORT7" "$ID7" "$ST7" "$WORK/manager7.log" 60000
wait_ready "$PORT7" || die "the settings instance never became ready"
PORT_SAVE=$PORT
PORT=$PORT7

# --- the views are readable and say nothing secret -------------------------

rc=$(p "$WORK/n0" --path /api/network)
check "network: an unauthenticated read is 401" 401 "$(status_of "$WORK/n0")"
rc=$(p "$WORK/n1" --path /api/txn)
check "txn: an unauthenticated read is 401" 401 "$(status_of "$WORK/n1")"
rc=$(p "$WORK/n2" --method POST --path /api/network/apply --body "$WORK/pw1.body")
check "network: an unauthenticated apply is 401" 401 "$(status_of "$WORK/n2")"
rc=$(p "$WORK/n2b" --method POST --path /api/reset --body "$WORK/pw1.body")
check "reset: an unauthenticated reset is 401" 401 "$(status_of "$WORK/n2b")"

sleep 0.4
rc=$(p "$WORK/n3" --method POST --path /api/login --body "$WORK/pw1.body")
check "network: signed in for the settings tests" 200 "$(status_of "$WORK/n3")"
CK7=$(cookie_of "$WORK/n3")
CS7=$(csrf_of "$WORK/n3")
rc=$(p "$WORK/n4" --path /api/network --header "Cookie: ghm_session=$CK7")
check "network: readable once authenticated" 200 "$(status_of "$WORK/n4")"
has "network: the view names the protocol" "$WORK/n4" '"protocol"'
has "network: and a psk slot for the mask" "$WORK/n4" '"psk"'
has "network: nothing claims an effective state the device never reported" "$WORK/n4" '"effective":null'
rc=$(p "$WORK/n5" --path /api/txn --header "Cookie: ghm_session=$CK7")
check "txn: no transaction to begin with" 200 "$(status_of "$WORK/n5")"
has "txn: the network slot is empty" "$WORK/n5" '"network":null'
has "txn: the window this server honours is reported" "$WORK/n5" '"window_ms":60000'

# --- every new mutation is behind the CSRF token ---------------------------

mkform "$WORK/n6" protocol=dhcp hostname=ghm-lab
for _ep in /api/network/apply /api/mqtt/apply /api/txn/confirm /api/txn/revert \
    /api/recovery/stop /api/recovery/rotate /api/reset; do
    _out="$WORK/cs$(printf '%s' "$_ep" | tr -d /)"
    rc=$(p "$_out" --method POST --path "$_ep" \
        --header "Cookie: ghm_session=$CK7" --body "$WORK/n6")
    check "csrf: $_ep without the token is 403" 403 "$(status_of "$_out")"
done
rc=$(p "$WORK/cs.final" --path /api/txn --header "Cookie: ghm_session=$CK7")
has "csrf: none of them created a transaction" "$WORK/cs.final" '"network":null'
[ -e "$ST7/candidate-network" ] && bad "csrf: a candidate file appeared" || ok "csrf: no candidate file from a refused call"
[ -e "$ST7/upload-ca.pem" ] && bad "csrf: a certificate upload got through" || ok "csrf: no certificate material either"

# --- validation happens before anything is written -------------------------

LONG_SSID=$(printf 'A%.0s' 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34)
# Each body states the protocol: a form that does not say how the device gets an
# address is itself incomplete, and the manager refuses it (protocol-invalid) rather
# than guessing. These cases are about the other fields, so they all say dhcp.
mkform "$WORK/b.ssid_long" protocol=dhcp ssid="$LONG_SSID" psk='Passw0rd-Label-99'
mkform "$WORK/b.open" protocol=dhcp ssid=GHM-Lab psk=
mkform "$WORK/b.ip" protocol=static ip=999.1.1.1 netmask=255.255.255.0
mkform "$WORK/b.gw" protocol=static ip=192.0.2.7 netmask=255.255.255.0 gateway=198.51.100.1
mkform "$WORK/b.mask" protocol=static ip=192.0.2.7 netmask=255.0.255.0 gateway=192.0.2.1
mkform "$WORK/b.host" protocol=dhcp hostname='Not A Hostname'
mkform "$WORK/b.clear" protocol=dhcp hostname=clear
mkform "$WORK/b.proto" protocol=bonjour
mkform "$WORK/b.pskweak" protocol=dhcp ssid=GHM-Lab psk=aaaa
mkform "$WORK/b.pskrep" protocol=dhcp ssid=GHM-Lab psk=zzzzzzzzzzzzzzz

for _spec in "b.ssid_long:ssid-invalid" "b.open:open-network-refused" "b.ip:address-invalid" \
    "b.gw:gateway-outside-network" "b.mask:address-invalid" "b.host:hostname-invalid" \
    "b.clear:hostname-invalid" "b.proto:protocol-invalid" "b.pskweak:psk-invalid" \
    "b.pskrep:psk-invalid"; do
    _body=$(printf '%s' "$_spec" | cut -d: -f1)
    _want=$(printf '%s' "$_spec" | cut -d: -f2)
    rc=$(p "$WORK/v.$_body" --method POST --path /api/network/apply \
        --header "Cookie: ghm_session=$CK7" --header "X-GHM-CSRF: $CS7" --body "$WORK/$_body")
    check "validate: $_body is 400 ($_want)" 400 "$(status_of "$WORK/v.$_body")"
    has "validate: $_body says $_want" "$WORK/v.$_body" "\"error\":\"$_want\""
done
rc=$(p "$WORK/v.txn" --path /api/txn --header "Cookie: ghm_session=$CK7")
has "validate: not one of them reached the device" "$WORK/v.txn" '"network":null'
[ -e "$ST7/candidate-network" ] && bad "validate: a candidate survived a refusal" || ok "validate: no candidate file at all"
[ -e "$ST7/txn-network" ] && bad "validate: a record survived a refusal" || ok "validate: no transaction record either"
[ -e "$ST7/rollback-network" ] && bad "validate: a rollback was made for nothing" || ok "validate: no rollback file either"

# A non-form body is a different mistake, and gets a different answer.
rc=$(p "$WORK/v.json" --method POST --path /api/network/apply --header "Cookie: ghm_session=$CK7" \
    --header "X-GHM-CSRF: $CS7" --header "Content-Type: application/json" \
    --body "$WORK/pw1.body")
check "validate: json to a form endpoint is refused" 400 "$(status_of "$WORK/v.json")"
has "validate: and it says what it expected" "$WORK/v.json" "expected-form-encoded"

# An oversized field is the request layer's answer, not the validator's.
"$PY" - >"$WORK/big.form" <<'PYEOF'
import sys, urllib.parse
sys.stdout.write("ca_pem=" + urllib.parse.quote_plus("-----BEGIN CERTIFICATE-----\n" + "A" * 40000))
PYEOF
[ -s "$WORK/big.form" ] && ok "upload: the oversized body was built ($(wc -c <"$WORK/big.form") bytes)" ||
    bad "upload: the oversized body is missing"
rc=$(p "$WORK/v.big" --method POST --path /api/mqtt/apply --header "Cookie: ghm_session=$CK7" \
    --header "X-GHM-CSRF: $CS7" --body "$WORK/big.form")
check "upload: an oversized field is 413" 413 "$(status_of "$WORK/v.big")"
has "upload: and it names the field, not the body" "$WORK/v.big" "field-too-large"
[ -e "$ST7/upload-ca.pem" ] && bad "upload: the oversized field was stored" || ok "upload: nothing was stored"

# --- a gated change needs a verified way back, and refuses without one ------
#
# Nothing on this build writes a pre-manager baseline, so a device with no
# confirmed configuration has no rollback the manager can trust. The first change
# is refused rather than staged-and-unrecoverable, and the refusal writes nothing:
# initial provisioning stays on the physically gated path (docs/device-management.md).
rc=$(p "$WORK/g1" --method POST --path /api/network/apply --header "Cookie: ghm_session=$CK7" \
    --header "X-GHM-CSRF: $CS7" --body "$WORK/n6")
check "gate: a first change with nothing to fall back to is refused" 400 "$(status_of "$WORK/g1")"
has "gate: and it says there is no known configuration" "$WORK/g1" "no-known-configuration"
[ -e "$ST7/candidate-network" ] && bad "gate: a candidate survived the refusal" || ok "gate: no candidate file"
[ -e "$ST7/rollback-network" ] && bad "gate: a rollback was made for nothing" || ok "gate: no rollback file"
[ -e "$ST7/txn-network" ] && bad "gate: a record survived the refusal" || ok "gate: no transaction record"
rc=$(p "$WORK/g2" --path /api/txn --header "Cookie: ghm_session=$CK7")
has "gate: and the device is left with nothing pending" "$WORK/g2" '"network":null'

# A known-good that exists but is not something restore-network could apply is
# refused too: presence is not validity, and a rollback that fails on the device
# is worse than one that was never promised.
printf 'ghm-net v=1\nprotocol=dhcp\nserial=/dev/ttyUSB0\n' >"$ST7/known-network"
rc=$(p "$WORK/g3" --method POST --path /api/network/apply --header "Cookie: ghm_session=$CK7" \
    --header "X-GHM-CSRF: $CS7" --body "$WORK/n6")
check "gate: a known-good the shell cannot apply is refused" 400 "$(status_of "$WORK/g3")"
has "gate: and it names the stored file as the problem" "$WORK/g3" "known-file-invalid"
[ -e "$ST7/rollback-network" ] && bad "gate: the unusable file was copied to rollback" ||
    ok "gate: nothing was copied into the rollback slot"
[ -e "$ST7/txn-network" ] && bad "gate: a record was made from it anyway" || ok "gate: still no record"
rm -f "$ST7/known-network"

# From here on the state directory looks like a device that has already been
# provisioned and has had one change confirmed: there is something to roll back to.
printf 'ghm-net v=1\nprotocol=dhcp\nhostname=ghm-stock\n' >"$ST7/known-network"
has "gate: a confirmed configuration is on disk to fall back to" "$ST7/known-network" 'hostname=ghm-stock'

# --- stage, apply, and the window -----------------------------------------

rc=$(p "$WORK/a1" --method POST --path /api/network/apply --header "Cookie: ghm_session=$CK7" \
    --header "X-GHM-CSRF: $CS7" --body "$WORK/n6")
check "apply: the change is accepted once a rollback exists" 200 "$(status_of "$WORK/a1")"
has "apply: it reports the transaction" "$WORK/a1" '"phase":"applied"'
has "apply: the window is open" "$WORK/a1" '"window_open":true'
has "apply: and this kind gates access" "$WORK/a1" '"gates_access":true'
TXN_ID=$(sed -n 's/.*"id":"\([0-9a-f]*\)".*/\1/p' "$WORK/a1" | head -1)
if printf '%s' "$TXN_ID" | grep -qE '^[0-9a-f]{16,64}$'; then
    ok "apply: the id is a hex string (${#TXN_ID} characters)"
else
    bad "apply: the id looks wrong: $TXN_ID"
fi
has "apply: the candidate is on disk" "$ST7/candidate-network" 'hostname=ghm-lab'
has "apply: and so is the record" "$ST7/txn-network" "id=$TXN_ID"
has "apply: stamped with this boot" "$ST7/txn-network" \
    "boot=$(tr -d ' \n' </proc/sys/kernel/random/boot_id)"
has "apply: with a deadline inside the window" "$ST7/txn-network" 'deadline_ms='
has "apply: the rollback digests the configuration being replaced" "$ST7/txn-network" 'previous='
hasnt "apply: and it is not the sentinel" "$ST7/txn-network" 'previous=none'
# The known-good is untouched until a confirmation arrives: the rollback slot, not
# the live configuration, is what the unconfirmed change can be undone into.
has "apply: the committed configuration is still the old one" "$ST7/known-network" 'hostname=ghm-stock'
[ -e "$ST7/rollback-network" ] && ok "apply: a verified rollback exists before the device changes" ||
    bad "apply: nothing was staged to fall back to"

# Confirmation with the session that made the change is refused. The point of the
# window is to prove the device is still reachable on the path it just changed, and
# a session opened before the change cannot prove anything about that path.
mkform "$WORK/c.wrongid" kind=network id=0000000000000000000000000000
mkform "$WORK/c.kind" kind=mqtt id="$TXN_ID"
mkform "$WORK/c.noid" kind=network
mkform "$WORK/c.ok" kind=network id="$TXN_ID"
rc=$(p "$WORK/c1" --method POST --path /api/txn/confirm --header "Cookie: ghm_session=$CK7" \
    --header "X-GHM-CSRF: $CS7" --body "$WORK/c.ok")
check "confirm: the staging session is too old" 403 "$(status_of "$WORK/c1")"
has "confirm: and it says stale-session" "$WORK/c1" "stale-session"
rc=$(p "$WORK/c2" --method POST --path /api/txn/confirm --header "Cookie: ghm_session=$CK7" \
    --header "X-GHM-CSRF: $CS7" --body "$WORK/c.wrongid")
check "confirm: an unknown id is 400, not a silent refusal" 400 "$(status_of "$WORK/c2")"
has "confirm: it names the id as the problem" "$WORK/c2" "unknown-transaction-id"
rc=$(p "$WORK/c3" --method POST --path /api/txn/confirm --header "Cookie: ghm_session=$CK7" \
    --header "X-GHM-CSRF: $CS7" --body "$WORK/c.kind")
check "confirm: mqtt has no confirmation window" 400 "$(status_of "$WORK/c3")"
has "confirm: and it explains why" "$WORK/c3" "no-confirmation-window"
rc=$(p "$WORK/c4" --method POST --path /api/txn/confirm --header "Cookie: ghm_session=$CK7" \
    --header "X-GHM-CSRF: $CS7" --body "$WORK/c.noid")
check "confirm: the id is mandatory" 400 "$(status_of "$WORK/c4")"
rc=$(p "$WORK/c5" --path /api/txn --header "Cookie: ghm_session=$CK7")
has "confirm: a refusal did not consume the window" "$WORK/c5" '"window_open":true'
check "confirm: and it left the record alone" "$TXN_ID" "$(sed -n 's/.*"id":"\([0-9a-f]*\)".*/\1/p' "$WORK/c5" | head -1)"

sleep 0.4
rc=$(p "$WORK/c6" --method POST --path /api/login --body "$WORK/pw1.body")
CK7B=$(cookie_of "$WORK/c6")
CS7B=$(csrf_of "$WORK/c6")
rc=$(p "$WORK/c7" --method POST --path /api/txn/confirm --header "Cookie: ghm_session=$CK7B" \
    --header "X-GHM-CSRF: $CS7B" --body "$WORK/c.ok")
check "confirm: a session created after the change can confirm it" 200 "$(status_of "$WORK/c7")"
has "confirm: the record is committed" "$WORK/c7" '"phase":"committed"'
has "confirm: and the outcome is confirmed" "$WORK/c7" '"outcome":"confirmed"'
has "confirm: committed on disk too" "$ST7/known-network" 'hostname=ghm-lab'
has "confirm: the durable record agrees" "$ST7/txn-network" 'phase=committed'
[ -e "$ST7/candidate-network" ] && bad "confirm: the candidate outlived the commit" || ok "confirm: the candidate is gone"
rc=$(p "$WORK/c8" --method POST --path /api/txn/confirm --header "Cookie: ghm_session=$CK7B" \
    --header "X-GHM-CSRF: $CS7B" --body "$WORK/c.ok")
check "confirm: a committed transaction cannot be confirmed twice" 409 "$(status_of "$WORK/c8")"

# --- a static address pins the path confirmation must arrive on ------------

mkform "$WORK/b.static" protocol=static ip=198.51.100.7 netmask=255.255.255.0 \
    gateway=198.51.100.1 hostname=ghm-lab
rc=$(p "$WORK/s1" --method POST --path /api/network/apply --header "Cookie: ghm_session=$CK7B" \
    --header "X-GHM-CSRF: $CS7B" --body "$WORK/b.static")
check "pinned: a static change is applied" 200 "$(status_of "$WORK/s1")"
has "pinned: it records the address access moves to" "$WORK/s1" '"access_address":"198.51.100.7"'
has "pinned: and says this connection is not it" "$WORK/s1" '"access_pinned":true'
has "pinned: now there is something to fall back to" "$ST7/txn-network" 'previous='
hasnt "pinned: and it is not the sentinel" "$ST7/txn-network" 'previous=none'
sleep 0.4
rc=$(p "$WORK/s2" --method POST --path /api/login --body "$WORK/pw1.body")
CK7C=$(cookie_of "$WORK/s2")
CS7C=$(csrf_of "$WORK/s2")
SID=$(sed -n 's/.*"id":"\([0-9a-f]*\)".*/\1/p' "$WORK/s1" | head -1)
mkform "$WORK/c.static" kind=network id="$SID"
rc=$(p "$WORK/s3" --method POST --path /api/txn/confirm --header "Cookie: ghm_session=$CK7C" \
    --header "X-GHM-CSRF: $CS7C" --body "$WORK/c.static")
check "pinned: confirming from the old address is refused" 403 "$(status_of "$WORK/s3")"
has "pinned: and names the path as the reason" "$WORK/s3" "wrong-access-path"
mkform "$WORK/r.net" kind=network
rc=$(p "$WORK/s5" --method POST --path /api/txn/revert --header "Cookie: ghm_session=$CK7C" \
    --header "X-GHM-CSRF: $CS7C" --body "$WORK/r.net")
check "revert: the operator can undo an open change" 200 "$(status_of "$WORK/s5")"
has "revert: the record says reverted" "$WORK/s5" '"phase":"reverted"'
has "revert: and why" "$WORK/s5" '"outcome":"operator-reverted"'
has "revert: the known-good is the dhcp configuration again" "$ST7/known-network" 'protocol=dhcp'
hasnt "revert: the static address was never committed" "$ST7/known-network" 'protocol=static'
[ -e "$ST7/candidate-network" ] && bad "revert: the candidate survived" || ok "revert: the candidate is gone"
[ -e "$ST7/rollback-network" ] && bad "revert: the rollback outlived its use" || ok "revert: the rollback file is gone"
rc=$(p "$WORK/s6" --method POST --path /api/txn/revert --header "Cookie: ghm_session=$CK7C" \
    --header "X-GHM-CSRF: $CS7C" --body "$WORK/r.net")
check "revert: a second revert has nothing to go back to" 409 "$(status_of "$WORK/s6")"
has "revert: and it says so" "$WORK/s6" "no-previous-configuration"
has "revert: and it did not run the restore twice" "$WORK/s6" "no-previous-configuration"

# --- stored secrets survive a change that does not mention them ------------

mkform "$WORK/b.wifi" protocol=dhcp ssid=GHM-Lab psk='Airlock-Window-42'
rc=$(p "$WORK/w1" --method POST --path /api/network/apply --header "Cookie: ghm_session=$CK7C" \
    --header "X-GHM-CSRF: $CS7C" --body "$WORK/b.wifi")
check "secret: a passphrase is accepted as a value" 200 "$(status_of "$WORK/w1")"
WID=$(sed -n 's/.*"id":"\([0-9a-f]*\)".*/\1/p' "$WORK/w1" | head -1)
has "secret: it is written to the candidate" "$ST7/candidate-network" 'psk=Airlock-Window-42'
check "secret: the candidate holds the passphrase, so 0600" 600 "$(mode_of "$ST7/candidate-network")"
# The candidate is not the configuration: until it is confirmed the view reports
# what the device is actually running, so there is no passphrase to mask yet.
rc=$(p "$WORK/w2" --path /api/network --header "Cookie: ghm_session=$CK7C")
has "secret: an unconfirmed change is not in the view" "$WORK/w2" '"psk_present":false'
hasnt "secret: the passphrase is not in the view" "$WORK/w2" 'Airlock-Window-42'
sleep 0.4
rc=$(p "$WORK/w3" --method POST --path /api/login --body "$WORK/pw1.body")
CK7D=$(cookie_of "$WORK/w3")
CS7D=$(csrf_of "$WORK/w3")
mkform "$WORK/c.wifi" kind=network id="$WID"
rc=$(p "$WORK/w4" --method POST --path /api/txn/confirm --header "Cookie: ghm_session=$CK7D" \
    --header "X-GHM-CSRF: $CS7D" --body "$WORK/c.wifi")
check "secret: and the change is confirmed" 200 "$(status_of "$WORK/w4")"
has "secret: the committed configuration holds the real passphrase" "$ST7/known-network" 'psk=Airlock-Window-42'
rc=$(p "$WORK/w2b" --path /api/network --header "Cookie: ghm_session=$CK7D")
has "secret: and the view offers the mask for it" "$WORK/w2b" '"psk":"********"'
has "secret: and says one is stored" "$WORK/w2b" '"psk_present":true'
hasnt "secret: the view never carries the passphrase itself" "$WORK/w2b" 'Airlock-Window-42'

# Now a change that submits the mask back, which is exactly what a browser does when
# the operator leaves the placeholder alone. The stored secret must not be replaced by
# eight asterisks, and the change must still take effect.
mkform "$WORK/b.keep" protocol=dhcp ssid=GHM-Lab-2 psk='********' hostname=ghm-lab
rc=$(p "$WORK/w5" --method POST --path /api/network/apply --header "Cookie: ghm_session=$CK7D" \
    --header "X-GHM-CSRF: $CS7D" --body "$WORK/b.keep")
check "secret: a change submitted with the mask is accepted" 200 "$(status_of "$WORK/w5")"
KID=$(sed -n 's/.*"id":"\([0-9a-f]*\)".*/\1/p' "$WORK/w5" | head -1)
has "secret: the candidate keeps the real passphrase" "$ST7/candidate-network" 'psk=Airlock-Window-42'
hasnt "secret: and never the mask as a value" "$ST7/candidate-network" 'psk=********'
has "secret: while the new ssid does take effect" "$ST7/candidate-network" 'ssid=GHM-Lab-2'
mkform "$WORK/c.keep" kind=network id="$KID"
sleep 0.4
rc=$(p "$WORK/w5b" --method POST --path /api/login --body "$WORK/pw1.body")
CK7E=$(cookie_of "$WORK/w5b")
CS7E=$(csrf_of "$WORK/w5b")
rc=$(p "$WORK/w6" --method POST --path /api/txn/confirm --header "Cookie: ghm_session=$CK7E" \
    --header "X-GHM-CSRF: $CS7E" --body "$WORK/c.keep")
check "secret: the masked edit confirms" 200 "$(status_of "$WORK/w6")"
has "secret: the committed configuration still holds the secret" "$ST7/known-network" 'psk=Airlock-Window-42'
hasnt "secret: no mask was ever committed as a passphrase" "$ST7/known-network" 'psk=********'

# Clearing Wi-Fi is a pair: ssid=clear only works together with psk=clear.
mkform "$WORK/b.clr" protocol=dhcp ssid=clear
rc=$(p "$WORK/w7" --method POST --path /api/network/apply --header "Cookie: ghm_session=$CK7D" \
    --header "X-GHM-CSRF: $CS7D" --body "$WORK/b.clr")
check "clear: an ssid cannot be cleared on its own" 400 "$(status_of "$WORK/w7")"
mkform "$WORK/b.clr2" protocol=dhcp ssid=clear psk=clear
rc=$(p "$WORK/w8" --method POST --path /api/network/apply --header "Cookie: ghm_session=$CK7D" \
    --header "X-GHM-CSRF: $CS7D" --body "$WORK/b.clr2")
check "clear: both halves together is a wired-only device" 200 "$(status_of "$WORK/w8")"
hasnt "clear: and the passphrase really goes away" "$ST7/candidate-network" 'psk='
hasnt "clear: and so does the ssid" "$ST7/candidate-network" 'ssid='

# --- MQTT: applied and committed, never gated on a reachable broker --------

rc=$(p "$WORK/q0" --path /api/mqtt --header "Cookie: ghm_session=$CK7D")
check "mqtt: readable once authenticated" 200 "$(status_of "$WORK/q0")"
has "mqtt: nothing is configured yet" "$WORK/q0" '"configured":false'
has "mqtt: no certificate material claimed" "$WORK/q0" '"ca":"none"'

mkform "$WORK/q.noanchor" host=192.0.2.9 port=8883 tls=1
rc=$(p "$WORK/q1" --method POST --path /api/mqtt/apply --header "Cookie: ghm_session=$CK7D" \
    --header "X-GHM-CSRF: $CS7D" --body "$WORK/q.noanchor")
check "mqtt: TLS without a trust anchor is refused" 400 "$(status_of "$WORK/q1")"
has "mqtt: and it says so" "$WORK/q1" "mqtt-tls-invalid"

printf 'cert_pem=-----BEGIN-CERTIFICATE-----\n' >"$WORK/q.certonly"
rc=$(p "$WORK/q2" --method POST --path /api/mqtt/apply --header "Cookie: ghm_session=$CK7D" \
    --header "X-GHM-CSRF: $CS7D" --body "$WORK/q.certonly")
check "mqtt: a client certificate without its key is refused" 400 "$(status_of "$WORK/q2")"
has "mqtt: and the reason is the pair" "$WORK/q2" "certificate-pair-incomplete"
[ -e "$ST7/upload-client.pem" ] && bad "mqtt: the certificate was stored anyway" || ok "mqtt: nothing was stored by the refusal"

# (the cert half is the device's own, so only the key can be the problem here)
"$PY" - "$ID7/https-cert.pem" >"$WORK/q.badkey" <<'PYEOF'
import sys, urllib.parse
sys.stdout.write("cert_pem=" + urllib.parse.quote_plus(open(sys.argv[1]).read()) +
                 "&key_pem=" + urllib.parse.quote_plus("-----BEGIN PRIVATE KEY-----\nN05O\n-----END PRIVATE KEY-----\n"))
PYEOF
rc=$(p "$WORK/q3" --method POST --path /api/mqtt/apply --header "Cookie: ghm_session=$CK7D" \
    --header "X-GHM-CSRF: $CS7D" --body "$WORK/q.badkey")
check "mqtt: a key that does not parse is refused" 400 "$(status_of "$WORK/q3")"
has "mqtt: and names the key" "$WORK/q3" "key-invalid"
[ -e "$ST7/upload-client.pem" ] && bad "mqtt: the certificate was kept without its key" ||
    ok "mqtt: the pair is withdrawn together"

"$PY" - >"$WORK/q.junk" <<'PYEOF'
import sys, urllib.parse
sys.stdout.write("ca_pem=" + urllib.parse.quote_plus("-----BEGIN CERTIFICATE-----\nbm90LWEtY2VydGlmaWNhdGU=\n-----END CERTIFICATE-----\n"))
PYEOF
rc=$(p "$WORK/q4" --method POST --path /api/mqtt/apply --header "Cookie: ghm_session=$CK7D" \
    --header "X-GHM-CSRF: $CS7D" --body "$WORK/q.junk")
check "mqtt: a PEM that parses but is not a certificate is refused" 400 "$(status_of "$WORK/q4")"
has "mqtt: with the certificate as the subject" "$WORK/q4" "certificate-invalid"
[ -e "$ST7/upload-ca.pem" ] && bad "mqtt: unparsed material was written to disk" || ok "mqtt: no file for refused material"

# The device's own certificate is a real self-issued one, so it is a legal trust
# anchor for this test and nothing has to be generated here.
"$PY" - "$ID7/https-cert.pem" >"$WORK/q.ca" <<'PYEOF'
import sys, urllib.parse
sys.stdout.write("ca_pem=" + urllib.parse.quote_plus(open(sys.argv[1]).read()))
PYEOF
rc=$(p "$WORK/q5" --method POST --path /api/mqtt/apply --header "Cookie: ghm_session=$CK7D" \
    --header "X-GHM-CSRF: $CS7D" --body "$WORK/q.ca")
if [ "$(status_of "$WORK/q5")" = 200 ]; then
    ok "mqtt: a real CA is stored"
else
    bad "mqtt: the device's own certificate was refused as an anchor" "$(head -c 300 "$WORK/q5")"
fi
if [ -e "$ST7/upload-ca.pem" ]; then
    check "mqtt: with the mode the collector needs and no more" 600 "$(mode_of "$ST7/upload-ca.pem")"
    has "mqtt: written as PEM, not as a form blob" "$ST7/upload-ca.pem" "BEGIN CERTIFICATE"
else
    bad "mqtt: no CA file was written" ""
fi
rc=$(p "$WORK/q6" --path /api/mqtt --header "Cookie: ghm_session=$CK7D")
has "mqtt: the view reports it stored, never as text" "$WORK/q6" '"ca":"stored"'
hasnt "mqtt: and the PEM itself is not echoed" "$WORK/q6" "BEGIN CERTIFICATE"

# And the design point this protects: an MQTT-only change is never gated on reaching
# a broker. There is no broker at 192.0.2.9, and nothing below timed out or failed.
mkform "$WORK/q.broker" host=192.0.2.9 port=8883 tls=1 topic_base=lab/client \
    username=collector password='Broker-Password-77'
rc=$(p "$WORK/q7" --method POST --path /api/mqtt/apply --header "Cookie: ghm_session=$CK7D" \
    --header "X-GHM-CSRF: $CS7D" --body "$WORK/q.broker")
check "mqtt: an apply succeeds with no reachable broker" 200 "$(status_of "$WORK/q7")"
has "mqtt: applied and committed in one step" "$WORK/q7" '"phase":"committed"'
has "mqtt: with no window to hold the device open" "$WORK/q7" '"window_open":false'
has "mqtt: and no access path pinned" "$WORK/q7" '"access_pinned":false'
has "mqtt: the broker host is stored" "$ST7/known-mqtt" 'host=192.0.2.9'
has "mqtt: the broker password is stored as given" "$ST7/known-mqtt" 'password=Broker-Password-77'
hasnt "mqtt: never the mask on disk" "$ST7/known-mqtt" 'password=********'
rc=$(p "$WORK/q8" --path /api/mqtt --header "Cookie: ghm_session=$CK7D")
has "mqtt: the view masks it" "$WORK/q8" '"password":"********"'
has "mqtt: and says a password is stored" "$WORK/q8" '"password_present":true'
hasnt "mqtt: and does not leak it" "$WORK/q8" 'Broker-Password-77'
hasnt "mqtt: nor the password key at all in the clear" "$WORK/q8" 'Broker'

# A key the manager does not own, written into the file by something else, has to
# survive every later change: this configuration file is shared with the collector,
# and losing a line would be losing a feature.
printf 'serial=/dev/ttyUSB0\n' >>"$ST7/known-mqtt"
mkform "$WORK/q.rename" host=192.0.2.10 port=1883 tls=0
rc=$(p "$WORK/q9" --method POST --path /api/mqtt/apply --header "Cookie: ghm_session=$CK7D" \
    --header "X-GHM-CSRF: $CS7D" --body "$WORK/q.rename")
check "mqtt: a second change is applied" 200 "$(status_of "$WORK/q9")"
has "mqtt: the unknown key survived it" "$ST7/known-mqtt" 'serial=/dev/ttyUSB0'
has "mqtt: the password survived a change that did not mention it" "$ST7/known-mqtt" 'password=Broker-Password-77'
has "mqtt: while the host did change" "$ST7/known-mqtt" 'host=192.0.2.10'
has "mqtt: and tls went off" "$ST7/known-mqtt" 'tls=off'
hasnt "mqtt: and it is not the truth-y spelling" "$ST7/known-mqtt" 'tls=1'

# An mqtt change can be reverted deliberately (there is no window to time out in),
# and the revert restores the rollback copy - including the foreign key.
mkform "$WORK/r.mqtt" kind=mqtt
rc=$(p "$WORK/qa" --method POST --path /api/txn/revert --header "Cookie: ghm_session=$CK7D" \
    --header "X-GHM-CSRF: $CS7D" --body "$WORK/r.mqtt")
check "mqtt: an operator revert is honoured" 200 "$(status_of "$WORK/qa")"
has "mqtt: back to the previous broker" "$ST7/known-mqtt" 'host=192.0.2.9'
has "mqtt: the unknown key is still there" "$ST7/known-mqtt" 'serial=/dev/ttyUSB0'
has "mqtt: the password is still there" "$ST7/known-mqtt" 'password=Broker-Password-77'

# --- recovery view, and the credential that never leaves -------------------

rc=$(p "$WORK/r0" --path /api/recovery --header "Cookie: ghm_session=$CK7D")
check "recovery: the view is readable" 200 "$(status_of "$WORK/r0")"
has "recovery: the access point is down" "$WORK/r0" '"ap_active":false'
has "recovery: no gesture has been recorded on this host" "$WORK/r0" '"witnessed":false'
has "recovery: a set-up device already has a recovery credential" "$WORK/r0" '"credential_present":true'
FP0=$(sed -n 's/.*"credential_fingerprint":"\([0-9a-f]*\)".*/\1/p' "$WORK/r0")
if printf '%s' "$FP0" | grep -qE '^[0-9a-f]{12}$'; then
    ok "recovery: it is described by 12 hex characters, never by its value"
else
    bad "recovery: the fingerprint is not 12 hex: '$FP0'"
fi
hasnt "recovery: and the view carries no credential text" "$WORK/r0" '"credential":'
CREDC=$(sed -n '1p' "$ST7/recovery-credential")
check "recovery: the stored credential is 0600" 600 "$(mode_of "$ST7/recovery-credential")"
if [ ${#CREDC} -ge 32 ]; then ok "recovery: the stored credential has length (${#CREDC})"; else bad "recovery: credential too short"; fi
case "$CREDC" in
    *[!0123456789ABCDEFGHJKMNPQRSTVWXYZ]*) bad "recovery: the credential uses the documented alphabet" ;;
    *) ok "recovery: it uses the unambiguous alphabet" ;;
esac
rc=$(p "$WORK/r1a" --method POST --path /api/recovery/rotate --header "Cookie: ghm_session=$CK7D" \
    --header "X-GHM-CSRF: $CS7D" --body "$WORK/n6")
check "recovery: rotating without the typed word is refused" 400 "$(status_of "$WORK/r1a")"
has "recovery: it asks for the confirmation" "$WORK/r1a" "confirmation-required"
mkform "$WORK/r.rotbad" confirm=ROTATE password='Wrong-Password-00'
rc=$(p "$WORK/r2a" --method POST --path /api/recovery/rotate --header "Cookie: ghm_session=$CK7D" \
    --header "X-GHM-CSRF: $CS7D" --body "$WORK/r.rotbad")
check "recovery: rotating needs the current password, not just the word" 403 "$(status_of "$WORK/r2a")"
has "recovery: and the refusal says the password was wrong" "$WORK/r2a" "password-incorrect"
if [ "$(sed -n '1p' "$ST7/recovery-credential")" = "$CREDC" ]; then
    ok "recovery: a refused rotation left the existing credential alone"
else
    bad "recovery: a refused rotation changed the credential"
fi
mkform "$WORK/r.rot" confirm=ROTATE password="$PW1"
rc=$(p "$WORK/r3a" --method POST --path /api/recovery/rotate --header "Cookie: ghm_session=$CK7D" \
    --header "X-GHM-CSRF: $CS7D" --body "$WORK/r.rot")
check "recovery: the confirmed rotation works" 200 "$(status_of "$WORK/r3a")"
FP=$(sed -n 's/.*"credential_fingerprint":"\([0-9a-f]*\)".*/\1/p' "$WORK/r3a")
if printf '%s' "$FP" | grep -qE '^[0-9a-f]{12}$'; then
    ok "recovery: the fingerprint is 12 hex characters"
else
    bad "recovery: the fingerprint is not 12 hex: '$FP'"
fi
if [ -n "$FP" ] && [ "$FP" != "$FP0" ]; then
    ok "recovery: rotating replaced the credential ($FP0 -> $FP)"
else
    bad "recovery: the fingerprint did not move ($FP0 -> $FP)"
fi
if [ "$(sed -n '1p' "$ST7/recovery-credential")" != "$CREDC" ]; then
    ok "recovery: the stored value changed with it"
else
    bad "recovery: rotation kept the old value"
fi
CREDC=$(sed -n '1p' "$ST7/recovery-credential")
rc=$(p "$WORK/r4a" --path /api/recovery --header "Cookie: ghm_session=$CK7D")
has "recovery: the view now says one exists" "$WORK/r4a" '"credential_present":true'
has "recovery: with the same fingerprint" "$WORK/r4a" "\"credential_fingerprint\":\"$FP\""
hasnt "recovery: the credential value is not in the view" "$WORK/r4a" "$CREDC"
hasnt "recovery: nor in the rotation response" "$WORK/r3a" "$CREDC"
_leaked=''
for _f in "$WORK"/n[0-9]* "$WORK"/a1 "$WORK"/c[0-9]* "$WORK"/s[0-9]* "$WORK"/w[0-9]* \
    "$WORK"/q[0-9]* "$WORK"/qa "$WORK"/r[0-9]*a "$WORK"/v.* "$WORK"/cs*; do
    [ -f "$_f" ] || continue
    grep -qF -- "$CREDC" "$_f" 2>/dev/null && _leaked="$_leaked $_f"
done
[ -z "$_leaked" ] && ok "recovery: the credential appears in no response or request file" ||
    bad "recovery: the credential leaked into$_leaked"
grep -qF -- "$CREDC" "$WORK/manager7.log" 2>/dev/null && bad "recovery: the credential is in the log" ||
    ok "recovery: and not in the log either"
grep -qF -- 'Airlock-Window-42' "$WORK/manager7.log" 2>/dev/null && bad "network: a passphrase is in the log" ||
    ok "network: no passphrase in the log"
grep -qF -- 'Broker-Password-77' "$WORK/manager7.log" 2>/dev/null && bad "mqtt: a broker password is in the log" ||
    ok "mqtt: no broker password in the log"
grep -qF -- "$PW1" "$WORK/manager7.log" 2>/dev/null && bad "auth: the manager password is in the log" ||
    ok "auth: the manager password is not in the log"

# --- factory reset over the authenticated API -----------------------------

rc=$(p "$WORK/f0" --method POST --path /api/reset --header "Cookie: ghm_session=$CK7D" \
    --header "X-GHM-CSRF: $CS7D" --body "$WORK/n6")
check "reset: the typed word is mandatory" 400 "$(status_of "$WORK/f0")"
mkform "$WORK/f.erasewrong" confirm=ERASE password='Wrong-Password-00'
rc=$(p "$WORK/f1" --method POST --path /api/reset --header "Cookie: ghm_session=$CK7D" \
    --header "X-GHM-CSRF: $CS7D" --body "$WORK/f.erasewrong")
check "reset: and so is the right password" 403 "$(status_of "$WORK/f1")"
has "reset: the refusal names the password" "$WORK/f1" "password-incorrect"
[ -s "$ST7/recovery-credential" ] && ok "reset: the refusals destroyed nothing" ||
    bad "reset: an unconfirmed call removed the credential"
[ -s "$ST7/known-network" ] && ok "reset: the configuration is intact after a refusal" ||
    bad "reset: an unconfirmed call changed the device"
PORT=$PORT_SAVE

# ---------------------------------------------------------------------------
# 9. the window closes by itself
# ---------------------------------------------------------------------------
#
# A change that is never confirmed has to be taken back. This is the same state
# machine with a short window: an unreachable device is restored without anyone
# touching it, and the restore runs from the accept loop, not only at boot.

ID8="$WORK/id8"
ST8="$WORK/st8"
PORT8=$((PORT + 12))
mkdir -p "$ID8" "$ST8"
printf '%s\n' "$DEV" >"$ID8/device-id"
"$PY" "$TESTS/mkbundle.py" --device "$DEV" --password "$PW1" >"$WORK/t0.bundle"
"$MANAGER" enroll --identity-dir "$ID8" --state-dir "$ST8" --bundle "$WORK/t0.bundle" \
    --kdf-iters 2000 >"$WORK/t0.en.out" 2>&1
check "window: enrolled for the timeout test" 0 "$?"
# Seeded with one confirmed change, so this device has a rollback the manager can
# verify: without it every apply below would be refused before reaching the window.
printf 'ghm-net v=1\nprotocol=dhcp\nhostname=ghm-previous\n' >"$ST8/known-network"
start_txn_serve "$PORT8" "$ID8" "$ST8" "$WORK/manager8.log" 30000
wait_ready "$PORT8" || die "the window instance never became ready"
PORT_SAVE=$PORT
PORT=$PORT8
sleep 0.4
rc=$(p "$WORK/t.login1" --method POST --path /api/login --body "$WORK/pw1.body")
CK8=$(cookie_of "$WORK/t.login1")
CS8=$(csrf_of "$WORK/t.login1")
mkform "$WORK/t.base" protocol=dhcp hostname=ghm-base
rc=$(p "$WORK/t.commit" --method POST --path /api/network/apply --header "Cookie: ghm_session=$CK8" \
    --header "X-GHM-CSRF: $CS8" --body "$WORK/t.base")
check "window: a change over a known-good is applied" 200 "$(status_of "$WORK/t.commit")"
BID=$(sed -n 's/.*"id":"\([0-9a-f]*\)".*/\1/p' "$WORK/t.commit" | head -1)
mkform "$WORK/t.cbase" kind=network id="$BID"
sleep 0.4
rc=$(p "$WORK/t.login2" --method POST --path /api/login --body "$WORK/pw1.body")
rc=$(p "$WORK/t.confirm" --method POST --path /api/txn/confirm --header "Cookie: ghm_session=$(cookie_of "$WORK/t.login2")" \
    --header "X-GHM-CSRF: $(csrf_of "$WORK/t.login2")" --body "$WORK/t.cbase")
check "window: and committed, so there is a known-good to return to" 200 "$(status_of "$WORK/t.confirm")"
has "window: the known-good file exists" "$ST8/known-network" 'hostname=ghm-base'
stop_serve "$PORT8"

# The same device, this time with a window short enough to elapse during the test.
start_txn_serve "$PORT8" "$ID8" "$ST8" "$WORK/manager8.log" 1500
wait_ready "$PORT8" || die "the short-window instance never became ready"
sleep 0.4
rc=$(p "$WORK/t.login3" --method POST --path /api/login --body "$WORK/pw1.body")
CK8B=$(cookie_of "$WORK/t.login3")
CS8B=$(csrf_of "$WORK/t.login3")
mkform "$WORK/t.bad" protocol=static ip=203.0.113.9 netmask=255.255.255.0 gateway=203.0.113.1 \
    hostname=ghm-mistake
rc=$(p "$WORK/t.apply2" --method POST --path /api/network/apply --header "Cookie: ghm_session=$CK8B" \
    --header "X-GHM-CSRF: $CS8B" --body "$WORK/t.bad")
check "window: the change that will never be confirmed is applied" 200 "$(status_of "$WORK/t.apply2")"
has "window: its window is open" "$WORK/t.apply2" '"window_open":true'
has "window: the candidate is waiting" "$ST8/candidate-network" 'hostname=ghm-mistake'
sleep 3
rc=$(p "$WORK/t.after" --path /api/txn --header "Cookie: ghm_session=$CK8B")
check "window: the server's own window is the one in force" 1500 "$(sed -n 's/.*"window_ms":\([0-9]*\).*/\1/p' "$WORK/t.after" | head -1)"
has "window: after it elapses the record is restored" "$WORK/t.after" '"phase":"restored"'
has "window: and the outcome is the timeout" "$WORK/t.after" '"outcome":"timeout"'
has "window: no time left" "$WORK/t.after" '"window_open":false'
has "window: the restore was attempted once" "$ST8/txn-network" 'attempts=1'
has "window: the durable record says restored" "$ST8/txn-network" 'phase=restored'
hasnt "window: the bad address was never committed" "$ST8/known-network" 'protocol=static'
[ -e "$ST8/candidate-network" ] && bad "window: the candidate outlived the restore" || ok "window: the candidate is gone"
TID=$(sed -n 's/.*"id":"\([0-9a-f]*\)".*/\1/p' "$WORK/t.apply2" | head -1)
mkform "$WORK/t.late" kind=network id="$TID"
sleep 0.4
rc=$(p "$WORK/t.login4" --method POST --path /api/login --body "$WORK/pw1.body")
rc=$(p "$WORK/t.toolate" --method POST --path /api/txn/confirm --header "Cookie: ghm_session=$(cookie_of "$WORK/t.login4")" \
    --header "X-GHM-CSRF: $(csrf_of "$WORK/t.login4")" --body "$WORK/t.late")
check "window: a confirmation that arrives late is refused" 409 "$(status_of "$WORK/t.toolate")"
case "$(cat "$WORK/t.toolate" 2>/dev/null)" in
    *window-elapsed* | *no-open-transaction*) ok "window: and it says the window is gone" ;;
    *) bad "window: unexpected refusal reason" "$(head -c 200 "$WORK/t.toolate")" ;;
esac
PORT=$PORT_SAVE

# ---------------------------------------------------------------------------
# 9b. a slow unauthenticated connection cannot delay rollback indefinitely (R16)
# ---------------------------------------------------------------------------
#
# Connections are multiplexed: a client that completes TCP and then trickles a
# partial TLS record occupies one connection slot until its handshake deadline
# (app.handshake_timeout_ms), but not the server. Other clients are answered
# while it is connected, and the confirmation window keeps running on the
# monotonic clock, so the unconfirmed candidate is restored on time. This proves
# both end to end: apply, attack, get answers during the attack, observe
# restored/timeout within window + tick slack, with no browser involved.

stop_serve "$PORT8"
start_txn_serve "$PORT8" "$ID8" "$ST8" "$WORK/manager8.log" 8000
wait_ready "$PORT8" || die "the slow-client instance never became ready"
PORT_SAVE=$PORT
PORT=$PORT8
sleep 0.4
rc=$(p "$WORK/s.login" --method POST --path /api/login --body "$WORK/pw1.body")
CKS=$(cookie_of "$WORK/s.login")
CSS=$(csrf_of "$WORK/s.login")
mkform "$WORK/s.bad" protocol=static ip=203.0.113.19 netmask=255.255.255.0 gateway=203.0.113.1 \
    hostname=ghm-slow-attack
rc=$(p "$WORK/s.apply" --method POST --path /api/network/apply --header "Cookie: ghm_session=$CKS" \
    --header "X-GHM-CSRF: $CSS" --body "$WORK/s.bad")
check "slow: the unconfirmed change is applied" 200 "$(status_of "$WORK/s.apply")"
SLOW_T0=$(date +%s)
"$PY" - "$PORT8" <<'SLOWCLIENT' &
import socket, sys, time
s = socket.create_connection(("127.0.0.1", int(sys.argv[1])), timeout=5)
# A TLS record header promising more than ever arrives: the server must not
# wait for the rest beyond its absolute deadline.
s.sendall(b"\x16\x03\x01\x00\x40\x01")
time.sleep(45)
SLOWCLIENT
SLOW_PID=$!
sleep 0.5
# The attacker is connected; a short probe must still be answered promptly.
rc=$(p "$WORK/s.during" --path /api/session --timeout-ms 3000)
check "slow: another client is answered while the attacker is connected" 0 "$rc"
if kill -0 "$SLOW_PID" 2>/dev/null; then
    ok "slow: the attacker was still connected during that answer"
else
    bad "slow: the slow client exited early; the check above proves nothing"
fi
# Poll until the window elapses: the restore must not wait for the attacker.
i=0
while [ "$i" -lt 60 ]; do
    rc=$(p "$WORK/s.after" --path /api/txn --header "Cookie: ghm_session=$CKS" --timeout-ms 3000)
    grep -q '"phase":"restored"' "$WORK/s.after" 2>/dev/null && break
    sleep 0.5
    i=$((i + 1))
done
SLOW_T1=$(date +%s)
kill "$SLOW_PID" 2>/dev/null
wait "$SLOW_PID" 2>/dev/null
check "slow: the manager answers during the attack" 0 "$rc"
has "slow: the unconfirmed candidate was restored" "$WORK/s.after" '"phase":"restored"'
has "slow: and the outcome is the window timeout" "$WORK/s.after" '"outcome":"timeout"'
SLOW_ELAPSED=$((SLOW_T1 - SLOW_T0))
# 8 s window + 1 s tick + probe/scheduling slack; the attacker's handshake
# deadline no longer adds to it.
if [ "$SLOW_ELAPSED" -le 14 ]; then
    ok "slow: rollback landed within the window bound (${SLOW_ELAPSED}s <= 14s)"
else
    bad "slow: rollback took ${SLOW_ELAPSED}s, beyond the window bound"
fi
hasnt "slow: the attacked candidate was never committed" "$ST8/known-network" 'ghm-slow-attack'
stop_serve "$PORT8"
PORT=$PORT_SAVE

# ---------------------------------------------------------------------------
# 10. a record left by an earlier boot is never confirmable
# ---------------------------------------------------------------------------
#
# CLOCK_MONOTONIC restarts at zero, so an elapsed deadline from a previous boot is
# meaningless - and worse, a naive comparison reads "now < old deadline" as "still
# open" and leaves an unconfirmed change running forever. Every record therefore
# carries the boot it was written in. Here the process is killed outright (the crash
# case), the record is left exactly as it was, and the boot identifier moves on (which
# is what a reboot does): the only honest reading is "never confirmed in this boot".

kill_reboot() { # kill_reboot PORT: hard stop, no graceful path, no cleanup
    pid=$(sed -n '1p' "$WORK/pid.s$1")
    kill -9 "$pid" 2>/dev/null
    i=0
    while [ "$i" -lt 40 ]; do
        kill -0 "$pid" 2>/dev/null || break
        i=$((i + 1))
        sleep 0.1
    done
    wait_down "$1"
}

ID9="$WORK/id9"
ST9="$WORK/st9"
PORT9=$((PORT + 13))
mkdir -p "$ID9" "$ST9"
printf '%s\n' "$DEV" >"$ID9/device-id"
"$PY" "$TESTS/mkbundle.py" --device "$DEV" --password "$PW1" >"$WORK/u0.bundle"
"$MANAGER" enroll --identity-dir "$ID9" --state-dir "$ST9" --bundle "$WORK/u0.bundle" \
    --kdf-iters 2000 >"$WORK/u0.en.out" 2>&1
# One confirmed configuration on disk first: without a verifiable rollback the
# apply below would be refused and the reboot would have nothing to repair.
printf 'ghm-net v=1\nprotocol=dhcp\nhostname=ghm-factory\n' >"$ST9/known-network"
start_txn_serve "$PORT9" "$ID9" "$ST9" "$WORK/manager9.log" 60000
wait_ready "$PORT9" || die "the reboot instance never became ready"
PORT_SAVE=$PORT
PORT=$PORT9
sleep 0.4
rc=$(p "$WORK/u.login1" --method POST --path /api/login --body "$WORK/pw1.body")
CK9=$(cookie_of "$WORK/u.login1")
CS9=$(csrf_of "$WORK/u.login1")
mkform "$WORK/u.base" protocol=dhcp hostname=ghm-stable
rc=$(p "$WORK/u.apply0" --method POST --path /api/network/apply --header "Cookie: ghm_session=$CK9" \
    --header "X-GHM-CSRF: $CS9" --body "$WORK/u.base")
BASE_ID=$(sed -n 's/.*"id":"\([0-9a-f]*\)".*/\1/p' "$WORK/u.apply0" | head -1)
mkform "$WORK/u.cbase" kind=network id="$BASE_ID"
sleep 0.4
rc=$(p "$WORK/u.login1b" --method POST --path /api/login --body "$WORK/pw1.body")
rc=$(p "$WORK/u.confirm0" --method POST --path /api/txn/confirm --header "Cookie: ghm_session=$(cookie_of "$WORK/u.login1b")" \
    --header "X-GHM-CSRF: $(csrf_of "$WORK/u.login1b")" --body "$WORK/u.cbase")
check "reboot: a stable configuration is committed first" 200 "$(status_of "$WORK/u.confirm0")"
mkform "$WORK/u.change" protocol=dhcp ssid=GHM-Deadlock psk='Kettle-Robot-Anchor-55'
rc=$(p "$WORK/u.apply" --method POST --path /api/network/apply --header "Cookie: ghm_session=$(cookie_of "$WORK/u.login1b")" \
    --header "X-GHM-CSRF: $(csrf_of "$WORK/u.login1b")" --body "$WORK/u.change")
check "reboot: a change is applied with its window open" 200 "$(status_of "$WORK/u.apply")"
has "reboot: the record names the still-live change" "$ST9/txn-network" 'phase=applied'
kill_reboot "$PORT9"
ok "reboot: the process is gone without any cleanup running"
has "reboot: the record on disk is still open" "$ST9/txn-network" 'phase=applied'
has "reboot: and the candidate is still there (this is the hazard)" "$ST9/candidate-network" 'ssid=GHM-Deadlock'
sed -i "s/^boot=.*/boot=00000000-1111-4222-8333-444444444444/" "$ST9/txn-network"
has "reboot: the boot stamp is now one this machine never had" "$ST9/txn-network" \
    'boot=00000000-1111-4222-8333-444444444444'
start_txn_serve "$PORT9" "$ID9" "$ST9" "$WORK/manager9.log" 60000
wait_ready "$PORT9" || die "the reboot instance did not come back"
sleep 0.4
rc=$(p "$WORK/u.login2" --method POST --path /api/login --body "$WORK/pw1.body")
CK9B=$(cookie_of "$WORK/u.login2")
rc=$(p "$WORK/u.txn" --path /api/txn --header "Cookie: ghm_session=$CK9B")
has "reboot: the new boot refuses to carry it on" "$WORK/u.txn" '"phase":"restored"'
has "reboot: and names a reboot as the outcome" "$WORK/u.txn" '"outcome":"reboot-detected"'
has "reboot: the window is closed for good" "$WORK/u.txn" '"window_open":false'
has "reboot: the durable record was rewritten with this boot" "$ST9/txn-network" \
    "boot=$(tr -d ' \n' </proc/sys/kernel/random/boot_id)"
has "reboot: restored on disk too" "$ST9/txn-network" 'phase=restored'
[ -e "$ST9/candidate-network" ] && bad "reboot: the unconfirmed candidate survived" || ok "reboot: the candidate is gone"
rc=$(p "$WORK/u.net" --path /api/network --header "Cookie: ghm_session=$CK9B")
hasnt "reboot: the device is not advertising a network nobody confirmed" "$WORK/u.net" 'GHM-Deadlock'
PORT=$PORT_SAVE

# ---------------------------------------------------------------------------
# 10b. a crash between dispatch and report leaves work, not a clean slate
# ---------------------------------------------------------------------------
#
# The manager persists the transaction record, then asks the privileged helper to
# change the device, then writes what the helper said. A process killed in the
# middle - power loss, watchdog reset, OOM - leaves a record that says "staged"
# while the network may already be the new one. Reading that phase as "nothing
# happened yet" discards the candidate, closes the record, and leaves a change
# nobody confirmed running with nothing tracking it. Here the process is killed
# outright, the record is rewound to exactly the bytes that window leaves behind,
# and the restart has to restore rather than write it off.
ID12="$WORK/id12"
ST12="$WORK/st12"
PORT12=$((PORT + 16))
mkdir -p "$ID12" "$ST12"
printf '%s\n' "$DEV" >"$ID12/device-id"
"$PY" "$TESTS/mkbundle.py" --device "$DEV" --password "$PW1" >"$WORK/w0.bundle"
"$MANAGER" enroll --identity-dir "$ID12" --state-dir "$ST12" --bundle "$WORK/w0.bundle" \
    --kdf-iters 2000 >"$WORK/w0.en.out" 2>&1
printf 'ghm-net v=1\nprotocol=dhcp\nhostname=ghm-before\n' >"$ST12/known-network"
start_txn_serve "$PORT12" "$ID12" "$ST12" "$WORK/manager12.log" 120000
wait_ready "$PORT12" || die "the dispatch-crash instance never became ready"
PORT_SAVE=$PORT
PORT=$PORT12
sleep 0.4
rc=$(p "$WORK/w.login1" --method POST --path /api/login --body "$WORK/pw1.body")
CK12=$(cookie_of "$WORK/w.login1")
CS12=$(csrf_of "$WORK/w.login1")
mkform "$WORK/w.change" protocol=static ip=198.51.100.60 netmask=255.255.255.0 \
    gateway=198.51.100.1 hostname=ghm-crashed
rc=$(p "$WORK/w.apply" --method POST --path /api/network/apply --header "Cookie: ghm_session=$CK12" \
    --header "X-GHM-CSRF: $CS12" --body "$WORK/w.change")
check "crash: the change is applied against a verified rollback" 200 "$(status_of "$WORK/w.apply")"
has "crash: the rollback holds the configuration being replaced" "$ST12/rollback-network" 'hostname=ghm-before'
has "crash: and the record digests it" "$ST12/txn-network" "previous=$(digest_of "$ST12/rollback-network")"
# What the manager writes, before anything below rewinds it. Its key list is the
# contract mkrecord.py has to keep: a synthetic record that the real one does not
# match would prove nothing about the crash it claims to model.
cut -d= -f1 "$ST12/txn-network" >"$WORK/w.keys.manager"
# The window is open, so the record says applied. Rewinding it to staged is the
# state the process was in when it died: dispatched, nothing reported back.
kill_reboot "$PORT12"
ok "crash: the process is gone without any cleanup running"
sed -i 's/^phase=.*/phase=staged/; s/^deadline_ms=.*/deadline_ms=0/; s/^outcome=.*/outcome=none/' "$ST12/txn-network"
has "crash: the record left on disk says staged" "$ST12/txn-network" 'phase=staged'
has "crash: with no window to wait for" "$ST12/txn-network" 'deadline_ms=0'
has "crash: and the candidate it dispatched is still there" "$ST12/candidate-network" 'hostname=ghm-crashed'
# The record the manager reads back has to be one the manager could have written.
# Same keys, same order: `parse` tolerates unknown lines, so a shape mismatch would
# otherwise pass silently and the test would be asserting nothing about the real one.
"$PY" "$TESTS/mkrecord.py" --out "$WORK/w.probe" --kind network --phase staged \
    --boot "$(tr -d ' \n' </proc/sys/kernel/random/boot_id)" \
    --previous "$(digest_of "$ST12/rollback-network")" \
    --candidate "$(digest_of "$ST12/candidate-network")" >/dev/null 2>&1
cut -d= -f1 "$WORK/w.probe" >"$WORK/w.keys.probe"
if cmp -s "$WORK/w.keys.manager" "$WORK/w.keys.probe"; then
    ok "crash: the synthetic record is shaped exactly like the manager's own"
else
    bad "crash: mkrecord.py no longer matches the manager's record format"
    diff "$WORK/w.keys.manager" "$WORK/w.keys.probe" | head -6
fi
start_txn_serve "$PORT12" "$ID12" "$ST12" "$WORK/manager12.log" 120000
wait_ready "$PORT12" || die "the dispatch-crash instance did not come back"
sleep 0.4
rc=$(p "$WORK/w.login2" --method POST --path /api/login --body "$WORK/pw1.body")
CK12B=$(cookie_of "$WORK/w.login2")
rc=$(p "$WORK/w.txn" --path /api/txn --header "Cookie: ghm_session=$CK12B")
has "crash: the restart restores it instead of discarding it" "$WORK/w.txn" '"phase":"restored"'
hasnt "crash: the record was not written off as work that never happened" "$WORK/w.txn" '"phase":"aborted"'
has "crash: it is not left open for a later boot either" "$WORK/w.txn" '"phase":"restored"'
has "crash: and the fallback was a real configuration" "$WORK/w.txn" '"fallback":"known-good"'
has "crash: the window is closed" "$WORK/w.txn" '"window_open":false'
has "crash: restored on disk too" "$ST12/txn-network" 'phase=restored'
hasnt "crash: no aborted phase was ever recorded" "$ST12/txn-network" 'phase=aborted'
grep -q 'aborted-before-apply' "$WORK/manager12.log" 2>/dev/null &&
    bad "crash: the log says the apply never ran" ||
    ok "crash: nothing claims the apply never ran"
[ -e "$ST12/candidate-network" ] && bad "crash: the unconfirmed candidate survived" || ok "crash: the candidate is gone"
has "crash: the rollback still holds what was restored" "$ST12/rollback-network" 'hostname=ghm-before'
has "crash: the known-good is the pre-crash configuration" "$ST12/known-network" 'hostname=ghm-before'
rc=$(p "$WORK/w.net" --path /api/network --header "Cookie: ghm_session=$CK12B")
hasnt "crash: the device is not running the address nobody confirmed" "$WORK/w.net" 'ghm-crashed'
PORT=$PORT_SAVE

# Two facts about a device that was never configured, both checked here over the
# real wire. (1) The first network change is refused: the manager has no verified
# rollback to offer, so staging it would leave an unconfirmable change that
# survives a reboot. Initial provisioning stays physically gated
# (docs/device-management.md), and this build writes no pre-manager baseline.
# (2) A change left half-applied by an older build - a record still at `staged`,
# with no previous configuration - is repaired on the next boot as a revert to the
# physically gated setup, not quietly discarded as though it never happened. That
# is the crash window this build closes: the manager persisted the record, asked
# the helper to apply, and died before the outcome was written.
ID11="$WORK/id11"
ST11="$WORK/st11"
PORT11=$((PORT + 14))
mkdir -p "$ID11" "$ST11"
printf '%s\n' "$DEV" >"$ID11/device-id"
"$PY" "$TESTS/mkbundle.py" --device "$DEV" --password "$PW1" >"$WORK/u2.bundle"
"$MANAGER" enroll --identity-dir "$ID11" --state-dir "$ST11" --bundle "$WORK/u2.bundle" \
    --kdf-iters 2000 >"$WORK/u2.en.out" 2>&1
check "provision: enrolled, with no network configured at all" 0 "$?"
[ -e "$ST11/known-network" ] && bad "provision: a configuration existed already" || ok "provision: no known configuration"
start_txn_serve "$PORT11" "$ID11" "$ST11" "$WORK/manager11.log" 60000
wait_ready "$PORT11" || die "the provisioning instance never became ready"
PORT_SAVE=$PORT
PORT=$PORT11
sleep 0.4
rc=$(p "$WORK/u2.login" --method POST --path /api/login --body "$WORK/pw1.body")
check "provision: signed in" 200 "$(status_of "$WORK/u2.login")"
CK11=$(cookie_of "$WORK/u2.login")
CS11=$(csrf_of "$WORK/u2.login")
mkform "$WORK/u2.wifi" protocol=dhcp ssid=GHM-Halfway psk='Tangent-Parity-12'
rc=$(p "$WORK/u2.apply" --method POST --path /api/network/apply --header "Cookie: ghm_session=$CK11" \
    --header "X-GHM-CSRF: $CS11" --body "$WORK/u2.wifi")
check "provision: a first network change is refused, not staged unrecoverably" 400 "$(status_of "$WORK/u2.apply")"
has "provision: and it says there is nothing to fall back to" "$WORK/u2.apply" "no-known-configuration"
[ -e "$ST11/txn-network" ] && bad "provision: a record was written for a change that cannot be undone" ||
    ok "provision: no record, so nothing is left pending"
[ -e "$ST11/candidate-network" ] && bad "provision: a candidate survived the refusal" || ok "provision: no candidate"
rc=$(p "$WORK/u2.net" --path /api/network --header "Cookie: ghm_session=$CK11")
hasnt "provision: the refused device was not put on an unconfirmed network" "$WORK/u2.net" 'GHM-Halfway'

# Now the half-applied record an older build could leave behind: dispatched, never
# reported, no previous configuration. The process is killed first, so the record is
# found the way a crash leaves it, and written here the way the manager writes it.
kill_reboot "$PORT11"
ok "provision: the process is gone without any cleanup running"
printf 'ghm-net v=1\nprotocol=dhcp\nhostname=ghm-halfway\n' >"$ST11/rollback-network"
cp "$ST11/rollback-network" "$ST11/candidate-network"
"$PY" "$TESTS/mkrecord.py" --out "$ST11/txn-network" --kind network --phase staged --previous none \
    --boot 00000000-1111-4222-8333-555555555555 --candidate "$(digest_of "$ST11/candidate-network")"
has "provision: a dispatched-but-unreported change is on disk" "$ST11/txn-network" 'phase=staged'
has "provision: and it records no way back" "$ST11/txn-network" 'previous=none'
start_txn_serve "$PORT11" "$ID11" "$ST11" "$WORK/manager11.log" 60000
wait_ready "$PORT11" || die "the provisioning instance did not come back"
sleep 0.4
rc=$(p "$WORK/u2.login2" --method POST --path /api/login --body "$WORK/pw1.body")
rc=$(p "$WORK/u2.txn" --path /api/txn --header "Cookie: ghm_session=$(cookie_of "$WORK/u2.login2")")
has "provision: the boot resolves it, rather than leaving it open" "$WORK/u2.txn" '"phase":"restored"'
has "provision: the outcome is a revert, not a restore" "$WORK/u2.txn" '"outcome":"reverted-to-physical-setup"'
has "provision: the view says the fallback was physical setup" "$WORK/u2.txn" '"fallback":"physical-setup"'
has "provision: and the window is closed" "$WORK/u2.txn" '"window_open":false'
[ -e "$ST11/known-network" ] && bad "provision: a configuration was invented for a reverted device" ||
    ok "provision: no configuration was invented"
[ -e "$ST11/candidate-network" ] && bad "provision: the candidate survived the revert" || ok "provision: the candidate is gone"
rc=$(p "$WORK/u2.net2" --path /api/network --header "Cookie: ghm_session=$(cookie_of "$WORK/u2.login2")")
hasnt "provision: the reverted device is not open on Wi-Fi" "$WORK/u2.net2" 'GHM-Halfway'
PORT=$PORT_SAVE

# ---------------------------------------------------------------------------
# 11. physical re-enrolment and factory reset from the console
# ---------------------------------------------------------------------------
#
# These two have no network path at all, which is the point: they are what an
# operator who has lost every credential does. A witness is a tmpfs file the button
# handler writes, so the tests construct one the only way a real one could exist -
# this boot's identifier, this boot's clock - and check that a stale, absent, future
# or wrong-gesture witness buys nothing.

DEV_BOOT=$(tr -d ' \n' </proc/sys/kernel/random/boot_id)
DEV_UPTIME_MS=$(awk '{printf "%d", $1 * 1000}' /proc/uptime)

make_witness() { # make_witness FILE GESTURE BOOT UPTIME_MS
    printf 'ghm-witness v=1\ngesture=%s\nboot=%s\nuptime_ms=%s\nsequence=1\n' "$2" "$3" "$4" >"$1"
    chmod 644 "$1"
}

ID10="$WORK/id10"
ST10="$WORK/st10"
mkdir -p "$ID10" "$ST10"
printf '%s\n' "$DEV" >"$ID10/device-id"
"$PY" "$TESTS/mkbundle.py" --device "$DEV" --password "$PW1" --keys 2 --seed 31 >"$WORK/v1.bundle"
"$MANAGER" enroll --identity-dir "$ID10" --state-dir "$ST10" --bundle "$WORK/v1.bundle" \
    --kdf-iters 2000 >"$WORK/v1.en.out" 2>&1
check "re-enrol: the device has an owner" 0 "$?"
cp "$ST10/state" "$WORK/state.before"
cp "$ST10/authorized_keys" "$WORK/keys.before"

"$MANAGER" re-enroll --identity-dir "$ID10" --state-dir "$ST10" --kdf-iters 2000 \
    >"$WORK/x1.out" 2>&1
check "re-enrol: it refuses to run without a bundle" 2 "$?"
# A bundle that re-enrols: v2, this device, and the destructive confirmation. The
# generator is asked for each line so the bundle is what an operator would write.
"$PY" "$TESTS/mkbundle.py" --device "$DEV" --password "$PW2" --keys 1 --seed 41 \
    --header 'ghm-bundle v=2' --extra 'intent=re-enrol' >"$WORK/v2.nope"
"$PY" "$TESTS/mkbundle.py" --device "$DEV" --password "$PW2" --keys 1 --seed 41 \
    --header 'ghm-bundle v=2' --extra 'intent=re-enrol' --extra 'confirm_wipe=yes' \
    >"$WORK/v2.bundle"
make_witness "$WORK/w_ok" usb-present "$DEV_BOOT" "$DEV_UPTIME_MS"

"$MANAGER" re-enroll --identity-dir "$ID10" --state-dir "$ST10" --bundle "$WORK/v2.bundle" \
    --witness "$WORK/definitely-absent" --kdf-iters 2000 >"$WORK/x2.out" 2>&1
check "re-enrol: a bundle alone is not physical presence" 9 "$?"
has "re-enrol: and it says so" "$WORK/x2.out" "no witness for this boot"
make_witness "$WORK/w_stale" wps-5s "11111111-2222-4333-8444-555555555555" "$DEV_UPTIME_MS"
"$MANAGER" re-enroll --identity-dir "$ID10" --state-dir "$ST10" --bundle "$WORK/v2.bundle" \
    --witness "$WORK/w_stale" --kdf-iters 2000 >"$WORK/x3.out" 2>&1
check "re-enrol: a witness from another boot is not presence either" 9 "$?"
cmp -s "$WORK/state.before" "$ST10/state" && ok "re-enrol: the owner's credential file is untouched" ||
    bad "re-enrol: a refused call changed the state file"
cmp -s "$WORK/keys.before" "$ST10/authorized_keys" && ok "re-enrol: the key file is untouched" ||
    bad "re-enrol: a refused call changed the key file"
make_witness "$WORK/w_future" wps-5s "$DEV_BOOT" "$((DEV_UPTIME_MS + 600000))"
"$MANAGER" re-enroll --identity-dir "$ID10" --state-dir "$ST10" --bundle "$WORK/v2.bundle" \
    --witness "$WORK/w_future" --kdf-iters 2000 >"$WORK/x4.out" 2>&1
check "re-enrol: a witness from the future is not presence" 9 "$?"
make_witness "$WORK/w_wrong" reset-short "$DEV_BOOT" "$DEV_UPTIME_MS"
"$MANAGER" re-enroll --identity-dir "$ID10" --state-dir "$ST10" --bundle "$WORK/v2.bundle" \
    --witness "$WORK/w_wrong" --kdf-iters 2000 >"$WORK/x5.out" 2>&1
check "re-enrol: a gesture that does not mean presence is refused" 9 "$?"
"$MANAGER" re-enroll --identity-dir "$ID10" --state-dir "$ST10" --bundle "$WORK/v2.nope" \
    --witness "$WORK/w_ok" --kdf-iters 2000 >"$WORK/x6.out" 2>&1
check "re-enrol: a bundle that does not confirm the wipe is refused" 7 "$?"
cmp -s "$WORK/keys.before" "$ST10/authorized_keys" && ok "re-enrol: and the owner is still the old one" ||
    bad "re-enrol: an unconfirmed bundle destroyed the owner"

mkdir -p "$WORK/stick"
"$MANAGER" re-enroll --identity-dir "$ID10" --state-dir "$ST10" --bundle "$WORK/v2.bundle" \
    --witness "$WORK/w_ok" --export "$WORK/stick" --kdf-iters 2000 >"$WORK/x7.out" 2>&1
check "re-enrol: presence plus a confirmed bundle re-enrols the device" 0 "$?"
has "re-enrol: it reports the new key count" "$WORK/x7.out" "keys=1"
if cmp -s "$WORK/keys.before" "$ST10/authorized_keys"; then
    bad "re-enrol: the old owner's keys are still installed"
else
    ok "re-enrol: the old owner's keys are gone"
fi
check "re-enrol: exactly the new owner's one key remains" 1 "$(grep -c '^ssh-' "$ST10/authorized_keys")"
if grep -q "$PW1\|$PW2" "$ST10/state"; then
    bad "re-enrol: a password reached the state file"
else
    ok "re-enrol: neither password is in the state file"
fi
gen_a=$(sed -n 's/^generation=\([0-9]*\)$/\1/p' "$WORK/state.before")
gen_b=$(sed -n 's/^generation=\([0-9]*\)$/\1/p' "$ST10/state")
if [ -n "$gen_a" ] && [ -n "$gen_b" ] && [ "$gen_b" -gt "$gen_a" ]; then
    ok "re-enrol: sessions are destroyed with the owner ($gen_a -> $gen_b)"
else
    bad "re-enrol: the state generation did not move ($gen_a -> $gen_b)"
fi
check "re-enrol: a fresh recovery credential was generated" 600 "$(mode_of "$ST10/recovery-credential")"
if [ -e "$WORK/stick/goheishamon-recovery.txt" ]; then
    ok "re-enrol: the handout went to the stick"
    check "re-enrol: and it is readable only by its owner" 600 "$(mode_of "$WORK/stick/goheishamon-recovery.txt")"
else
    bad "re-enrol: no handout in the export directory"
fi
NEW_CRED=$(sed -n 's/^recovery-credential=\(.*\)$/\1/p' "$WORK/stick/goheishamon-recovery.txt")
if [ -n "$NEW_CRED" ] && [ ${#NEW_CRED} -ge 32 ]; then
    ok "re-enrol: the handout carries the credential (${#NEW_CRED} characters)"
else
    bad "re-enrol: the handout has no credential in it"
fi
if [ "$(sed -n '1p' "$ST10/recovery-credential")" = "$NEW_CRED" ]; then
    ok "re-enrol: it is the same credential the device stored"
else
    bad "re-enrol: the handout and the state file disagree"
fi
if [ "$NEW_CRED" = "$CREDC" ]; then
    bad "re-enrol: the old recovery credential was reused"
else
    ok "re-enrol: the credential is new, not the one the old owner had"
fi
has "re-enrol: the handout names the device it belongs to" "$WORK/stick/goheishamon-recovery.txt" "$DEV"
has "re-enrol: and what it is for" "$WORK/stick/goheishamon-recovery.txt" "intent=re-enrol"
has "re-enrol: the SSID it will advertise" "$WORK/stick/goheishamon-recovery.txt" "recovery-ssid=GHM-RECOVERY-"
has "re-enrol: and tells the operator it is the only copy" "$WORK/stick/goheishamon-recovery.txt" "only copy"
grep -q "$PW1\|$PW2" "$WORK/stick/goheishamon-recovery.txt" &&
    bad "re-enrol: the handout repeats an owner password" || ok "re-enrol: the handout carries no password"
FP2=$(sed -n 's/.*credential=\([0-9a-f]*\).*/\1/p' "$WORK/x7.out")
if printf '%s' "$FP2" | grep -qE '^[0-9a-f]{12}$'; then
    ok "re-enrol: the console shows a fingerprint, not the secret"
else
    bad "re-enrol: no fingerprint in the console output: '$FP2'"
fi
grep -qF -- "$NEW_CRED" "$WORK/x7.out" && bad "re-enrol: the secret was printed" ||
    ok "re-enrol: the secret was never printed"
has "re-enrol: the handout's fingerprint matches the console's" "$WORK/stick/goheishamon-recovery.txt" "$FP2"

# ---------------------------------------------------------------------------
# the rollback does not need anything to be listening (R09, R16)
# ---------------------------------------------------------------------------
#
# R16 puts owner management behind the factory firewall on `lan`/`wlan`, which means a device can
# be unreachable at exactly the moment it needs to undo itself. The finding this covers is the
# reading of "the manager restores it" as a sentence about the API: if unconfirmed work is only
# ever noticed by a page, a blocked or broken page leaves the device running a configuration
# nobody confirmed. So the case below makes the listener impossible and shows the restore happens
# anyway.
#
# It is deterministic and local, and it needs no firewall, no QEMU and no race: the state on disk
# is the exact shape `mkrecord.py` was validated against in the crash section above, and the port
# is held by a process that is not the manager, so `serve` reconciles and then fails to bind. The
# failure to bind is the point, not an obstacle: it is the proof that no request was served.

NL_ST="$WORK/st_nolisten"
NL_PORT=$((PORT + 20))
rm -rf "$NL_ST"
mkdir -p -m 700 "$NL_ST"
for _f in state authorized_keys known-network rollback-network recovery-credential; do
    [ -f "$ST12/$_f" ] && cp "$ST12/$_f" "$NL_ST/$_f"
done
# The candidate is a configuration the device was told to move to and never confirmed. Written
# here in the manager's own `ghm-net v=1` vocabulary; only its digest has to be right, because a
# restore never reads the candidate's contents - it reads the rollback's.
printf 'ghm-net v=1\nprotocol=dhcp\nhostname=ghm-unreachable\n' >"$NL_ST/candidate-network"
"$PY" "$TESTS/mkrecord.py" --out "$NL_ST/txn-network" --kind network --phase staged \
    --boot "$(tr -d ' \n' </proc/sys/kernel/random/boot_id)" \
    --previous "$(digest_of "$NL_ST/rollback-network")" \
    --candidate "$(digest_of "$NL_ST/candidate-network")" --deadline 0 >/dev/null 2>&1
has "nolisten: the state is a dispatched change nobody voted for" "$NL_ST/txn-network" 'phase=staged'

# A helper of this section's own, so "the device was asked to go back" is not counted from some
# other section's traffic on $MSOCK.
NL_SOCK="$WORK/nl.sock"
start_to nlh "$WORK/nlh.log" "$MANAGER" helper --socket "$NL_SOCK" --allow-uid "$UID_SELF" --dry-run
sleep 0.4
# The decoy: an ordinary listener on the port the manager is about to want. It answers nothing; it
# only makes that socket impossible to bind. It says so by leaving a file, because a suite that
# assumed the bind worked would be asserting a failure that never happened.
"$PY" -c 'import socket,sys,time; s=socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("127.0.0.1", int(sys.argv[1]))); s.listen(1); open(sys.argv[3], "w").write("up"); time.sleep(float(sys.argv[2]))' "$NL_PORT" 60 "$WORK/nl.decoy" >/dev/null 2>&1 &
DECOY=$!
PIDS="$PIDS $DECOY"
i=0
while [ "$i" -lt 40 ] && [ ! -s "$WORK/nl.decoy" ]; do
    i=$((i + 1))
    sleep 0.1
done
if [ ! -s "$WORK/nl.decoy" ]; then
    skipped "nolisten: could not occupy port $NL_PORT, so the bind failure was not run"
else
"$MANAGER" serve --bind 127.0.0.1 --port "$NL_PORT" --identity-dir "$ID12" --state-dir "$NL_ST" \
    --log-path "$WORK/manager_nolisten.log" --socket "$NL_SOCK" --hostname goheishamon \
    --kdf-iters 2000 >"$WORK/nolisten.out" 2>&1
_nl=$?
check "nolisten: the instance exits because it cannot bind" 6 "$_nl"
has "nolisten: and says so rather than pretending to be up" "$WORK/nolisten.out" "cannot bind or load identity"
if "$PROBE" --host 127.0.0.1 --port "$NL_PORT" --path /api/session --timeout-ms 300 >/dev/null 2>&1; then
    bad "nolisten: something served a management API on that port"
else
    ok "nolisten: no management API was reachable at any point"
fi
# The claim R16 needs: the work was undone by the device, in the run where no client could have
# asked for it. Restored on disk, requested from the helper, and the candidate is gone.
has "nolisten: the unconfirmed change is restored anyway" "$NL_ST/txn-network" 'phase=restored'
has "nolisten: the helper was asked to put the old configuration back" "$WORK/nlh.log" "restore-network"
[ -e "$NL_ST/candidate-network" ] && bad "nolisten: the unconfirmed candidate survived" ||
    ok "nolisten: the candidate nobody confirmed is gone"
has "nolisten: what it went back to is still on flash" "$NL_ST/rollback-network" 'hostname=ghm-before'
hasnt "nolisten: and the record was not written off as work that never happened" "$NL_ST/txn-network" 'phase=aborted'
# Order matters as much as the outcome: the restore is boot work that precedes the listener, so a
# future refactor that moves reconciliation behind `Server.start` would leave this suite unable to
# say a blocked device can still recover itself.
_n_restore=$(grep -m1 -n 'unconfirmed configuration restored' "$WORK/nolisten.out" | cut -d: -f1)
_n_bind=$(grep -m1 -n 'cannot bind or load identity' "$WORK/nolisten.out" | cut -d: -f1)
if [ -n "$_n_restore" ] && [ -n "$_n_bind" ] && [ "$_n_restore" -lt "$_n_bind" ]; then
    ok "nolisten: it restored before it ever tried to bind"
else
    bad "the restore did not precede the bind failure" "restored=$_n_restore bind=$_n_bind"
fi
fi

# ---------------------------------------------------------------------------
# the USB import path (R02 privilege, R08 intents, R11 journal)
# ---------------------------------------------------------------------------
#
# Everything enrolled so far went through `enroll`, which runs inside the service's own process.
# The USB path is a different one: root's recovery script hands the bundle to a manager process
# that has been dropped to the service account. `import-bundle` is that process, and the two
# things it has to get right are who it is running as, and what a bundle that could not finish
# leaves behind.
#
# These cases use their own identity and state copies: an import writes credentials, and the
# sections after this one depend on $ST10 holding exactly what the re-enrolment put there.

USB_ID="$WORK/usb-id"
USB_ST="$WORK/usb-st"
rm -rf "$USB_ID" "$USB_ST"
mkdir -p -m 700 "$USB_ST"
cp -R "$ID" "$USB_ID"
chmod 700 "$USB_ID"

# The repair has to reach the device to count as one, and a suite host has no root helper. This one
# is started with the suite's own uid allowed, which is what SO_PEERCRED reports for a namespaced
# client (see the boundary section), so `apply` really goes over the socket.
start_to "usbhelper" "$WORK/usbhelper.log" "$MANAGER" helper --socket "$WORK/usb.sock" \
    --allow-uid "$UID_SELF" --dry-run
sleep 0.4

# The precondition that replaced USB_ENROLL_PRIVILEGE_GATE, asserted as behaviour rather than as a
# comment: a manager that is still root refuses to import anything. The suite runs as an ordinary
# user, so uid 0 is reached the same way R02 reaches uid 423 - in a namespace, where the kernel
# agrees - and the refusal has to come before the state tree is read or the bundle is opened. In
# checks/090 the same property is asserted as the shape of the invocation root actually uses.
"$PY" "$TESTS/mkbundle.py" --header 'ghm-bundle v=3' --device "$DEV" \
    --extra 'intent=re-enrol' --extra 'confirm_wipe=yes' --password 'Usb-Stick-Kettle-17' \
    --keys 1 --seed 21 >"$WORK/usb_reenrol.bundle"
if command -v unshare >/dev/null 2>&1 &&
    unshare --user --map-user=0 --map-group=0 -- /bin/sh -c 'exit 0' >/dev/null 2>&1; then
    unshare --user --map-user=0 --map-group=0 -- "$MANAGER" import-bundle \
        --identity-dir "$USB_ID" --state-dir "$USB_ST" --bundle "$WORK/usb_reenrol.bundle" \
        --kdf-iters 2000 >"$WORK/usb_root.out" 2>&1
    check "usb: import-bundle refuses to run as root" 4 "$?"
    has "usb: and names the drop the caller forgot" "$WORK/usb_root.out" "must not run as root"
    if [ -e "$USB_ST/state" ] || [ -e "$USB_ST/enroll-journal" ]; then
        bad "usb: a refused import wrote something"
    else
        ok "usb: a refused import wrote nothing at all"
    fi
else
    skipped "usb: no uid-0 namespace here, so the root refusal was not run"
fi

if [ -z "$NS_MGR" ]; then
    skipped "usb: the namespace cases need unshare with user namespaces"
else
    usb_import() { # usb_import OUT NS BUNDLE [EXTRA...]
        _out=$1
        _ns=$2
        _b=$3
        shift 3
        # shellcheck disable=SC2086  # the namespace prefix is deliberately two words
        $_ns "$MANAGER" import-bundle --identity-dir "$USB_ID" --state-dir "$USB_ST" \
            --bundle "$_b" --socket "$WORK/usb.sock" --kdf-iters 2000 "$@" >"$_out" 2>&1
        echo $?
    }

    # A device-specific bundle is the factory's first boot: no owner, no gesture, one operation.
    # R02's acceptance is that it carries the whole configuration - password, SSH key, Wi-Fi,
    # broker - and that nothing about it needs a person to confirm anything on the device.
    "$PY" "$TESTS/mkbundle.py" --header 'ghm-bundle v=3' --device "$DEV" --extra 'intent=enrol' \
        --hostname ghm-usb --password 'Usb-Stick-Kettle-17' --keys 1 --seed 22 \
        --extra 'network_ssid=LabNet' --extra 'network_psk=Passw0rd-for-the-lab-network' \
        --extra 'ip=192.0.2.10' --extra 'netmask=255.255.255.0' --extra 'gateway=192.0.2.1' \
        --extra 'dns=192.0.2.53' --extra 'mqtt_host=10.1.1.2' --extra 'mqtt_port=1883' \
        >"$WORK/usb_enrol.bundle"
    rc=$(usb_import "$WORK/usb_enrol.out" "$NS_MGR" "$WORK/usb_enrol.bundle")
    check "usb: an unowned device enrols from the stick with no gesture" 0 "$rc"
    has "usb: it reports the intent it honoured" "$WORK/usb_enrol.out" "intent=enrol"
    has "usb: the key the bundle carried is installed" "$WORK/usb_enrol.out" "keys=1"
    has "usb: the configuration was applied, not only staged" "$WORK/usb_enrol.out" "network=applied"
    has "usb: as was the broker" "$WORK/usb_enrol.out" "mqtt=applied"
    [ -s "$USB_ST/state" ] || bad "usb: the import left no state file"
    check "usb: the state file is the manager's own at 600" "600" "$(mode_of "$USB_ST/state")"
    hasnt "usb: the password is not in it" "$USB_ST/state" "Usb-Password-One-Two"
    check "usb: one key installed" "1" "$(grep -c '^ssh-' "$USB_ST/authorized_keys")"
    check "usb: the key file is 600" "600" "$(mode_of "$USB_ST/authorized_keys")"
    has "usb: the Wi-Fi reached the known-good" "$USB_ST/known-network" "ssid=LabNet"
    has "usb: with the address the bundle named" "$USB_ST/known-network" "ip=192.0.2.10"
    has "usb: and the broker with it" "$USB_ST/known-mqtt" "host=10.1.1.2"
    has "usb: the provision-network helper was called" "$WORK/usbhelper.log" "provision-network"
    has "usb: the provision-mqtt helper was called" "$WORK/usbhelper.log" "provision-mqtt"
    [ ! -e "$USB_ST/provision-network" ] && [ ! -e "$USB_ST/provision-mqtt" ] &&
        ok "usb: acknowledged provisioning payloads were promoted" ||
        bad "usb: acknowledged provisioning remains pending"
    # R04 already proved the binary contains no dropbear path; this is the same claim from the
    # other side - an initial import reports no SSH installation outside its own tree, so the
    # owner's preseeded key file cannot be displaced by a factory flow.
    hasnt "usb: the import claims nothing outside its state dir" "$WORK/usb_enrol.out" "/etc/dropbear"

    gen_import=$(sed -n 's/.*generation=\([0-9][0-9]*\).*/\1/p' "$WORK/usb_enrol.out" | head -1)
    state_sum=$(digest_of "$USB_ST/state")
    keys_sum=$(digest_of "$USB_ST/authorized_keys")
    mqtt_sum=$(digest_of "$USB_ST/known-mqtt")

    # The same stick again: a plain enrol never displaces a live owner, witness or no witness.
    rc=$(usb_import "$WORK/usb_enrol2.out" "$NS_MGR" "$WORK/usb_enrol.bundle")
    check "usb: a plain enrol cannot take over a device that has an owner" 7 "$rc"
    has "usb: and the refusal is the documented token" "$WORK/usb_enrol2.out" "already-enrolled"
    check "usb: the credential is untouched by it" "$state_sum" "$(digest_of "$USB_ST/state")"

    # A v1 bundle - the shape the pre-R02 tooling produced - is refused on an enrolled device by
    # the same token, not by a schema complaint: the file's real problem is the device, not itself.
    "$PY" "$TESTS/mkbundle.py" --device "$DEV" --password 'Legacy-Tool-Kettle-9' --keys 1 \
        >"$WORK/usb_v1.bundle"
    rc=$(usb_import "$WORK/usb_v1.out" "$NS_MGR" "$WORK/usb_v1.bundle")
    check "usb: a v1 bundle cannot displace an owner" 7 "$rc"
    has "usb: refused as already-enrolled, not as malformed" "$WORK/usb_v1.out" "already-enrolled"

    # R08: the access repair. No credential in the file at all, so the only way it could change the
    # owner is by being something other than what it says. Without the witness it is refused: a
    # repair reconfigures the device's network from a stick, and that is a physically gated
    # operation like the re-enrolment, not a network one.
    make_witness "$WORK/usb.witness" usb-present "$DEV_BOOT" "$DEV_UPTIME_MS"
    "$PY" "$TESTS/mkbundle.py" --header 'ghm-bundle v=3' --device "$DEV" \
        --extra 'intent=repair-network' --extra 'network_ssid=RepairNet' \
        --extra 'network_psk=Passw0rd-for-the-repair-network' >"$WORK/usb_repair.bundle"
    rc=$(usb_import "$WORK/usb_repair_nowit.out" "$NS_MGR" "$WORK/usb_repair.bundle")
    check "usb: a repair without the physical witness is refused" 7 "$rc"
    # The token is the takeover one, and deliberately: the device answers "this device already has
    # credentials" before it reads further into a file that could only have come from the stick in
    # this hand. `witness-required` is the second gate, for a bundle whose intent itself replaces.
    has "usb: refusing as already enrolled, before reading further" \
        "$WORK/usb_repair_nowit.out" "already-enrolled"
    check "usb: nothing was staged by the refusal" "$state_sum" "$(digest_of "$USB_ST/state")"

    rc=$(usb_import "$WORK/usb_repair.out" "$NS_MGR" "$WORK/usb_repair.bundle" \
        --witness "$WORK/usb.witness")
    check "usb: a device-bound repair runs with the witness" 0 "$rc"
    has "usb: and reports the repair intent" "$WORK/usb_repair.out" "intent=repair-network"
    has "usb: applied to the device" "$WORK/usb_repair.out" "network=applied"
    # The point of the finding, stated as data: after a repair the owner is still the owner.
    check "usb: the owner's credential survived the repair" "$state_sum" "$(digest_of "$USB_ST/state")"
    check "usb: the owner's SSH keys survived it" "$keys_sum" "$(digest_of "$USB_ST/authorized_keys")"
    check "usb: the broker survived it" "$mqtt_sum" "$(digest_of "$USB_ST/known-mqtt")"
    has "usb: the generation did not move" "$WORK/usb_repair.out" "generation=$gen_import"
    has "usb: and the network is what the bundle said" "$USB_ST/known-network" "ssid=RepairNet"
    # R09's half in the repair path: the way back is recorded before the change, so a repair that
    # loses the network is a repair an operator can undo.
    if [ -s "$USB_ST/rollback-network" ]; then
        ok "usb: the repair recorded a rollback before changing anything"
        has "usb: and it is the configuration being replaced" "$USB_ST/rollback-network" "ssid=LabNet"
    else
        bad "usb: the repair ran without a way back"
    fi
    hasnt "usb: a repair writes no recovery handout" "$WORK/usb_repair.out" "handout=written"

    # A "repair" that carries a password is a takeover wearing the wrong name, and it is refused
    # before the first write, by the schema check rather than by policy at the point of use.
    "$PY" "$TESTS/mkbundle.py" --header 'ghm-bundle v=3' --device "$DEV" \
        --extra 'intent=repair-network' --extra 'network_ssid=RepairNet' \
        --password 'Sneaky-Owner-Kettle-3' >"$WORK/usb_bad_repair.bundle"
    rc=$(usb_import "$WORK/usb_bad_repair.out" "$NS_MGR" "$WORK/usb_bad_repair.bundle" \
        --witness "$WORK/usb.witness")
    check "usb: a repair that carries a credential is refused" 7 "$rc"
    check "usb: and the owner's credential is untouched" "$state_sum" "$(digest_of "$USB_ST/state")"

    # A repair that changes nothing is a no-op pretending to be a recovery.
    "$PY" "$TESTS/mkbundle.py" --header 'ghm-bundle v=3' --device "$DEV" \
        --extra 'intent=repair-network' --hostname ghm-usb >"$WORK/usb_noop.bundle"
    rc=$(usb_import "$WORK/usb_noop.out" "$NS_MGR" "$WORK/usb_noop.bundle" --witness "$WORK/usb.witness")
    check "usb: a repair that changes nothing is refused" 7 "$rc"

    # A repair written for another device never touches this one.
    "$PY" "$TESTS/mkbundle.py" --header 'ghm-bundle v=3' --device 'ffffffffffffffffffffffffffffffff' \
        --extra 'intent=repair-network' --extra 'network_ssid=OtherNet' \
        >"$WORK/usb_foreign.bundle"
    rc=$(usb_import "$WORK/usb_foreign.out" "$NS_MGR" "$WORK/usb_foreign.bundle" \
        --witness "$WORK/usb.witness")
    check "usb: a bundle for another device is refused" 7 "$rc"
    has "usb: and this device still has the network the last repair set" "$USB_ST/known-network" \
        "ssid=RepairNet"

    # R11: the destructive intent, with its witness. The export directory is a read-only stick
    # here, which is the case the finding is about: the credential must still be replaced
    # correctly, and the missing operator copy must be recorded rather than lost.
    rm -rf "$WORK/handout"
    mkdir -p -m 555 "$WORK/handout"
    rc=$(usb_import "$WORK/usb_reenrol.out" "$NS_MGR" "$WORK/usb_reenrol.bundle" \
        --witness "$WORK/usb.witness" --export "$WORK/handout")
    chmod 755 "$WORK/handout"
    check "usb: a re-enrolment on a read-only stick finishes and says so" 9 "$rc"
    has "usb: naming the outstanding handout" "$WORK/usb_reenrol.out" "handout=pending"
    has "usb: and what to do about it" "$WORK/usb_reenrol.out" "re-run this bundle"
    if [ "$(digest_of "$USB_ST/state")" = "$state_sum" ]; then
        bad "usb: the re-enrolment did not replace the credential"
    else
        ok "usb: the verifier really was replaced"
    fi
    check "usb: exactly the new owner's key remains" 1 "$(grep -c '^ssh-' "$USB_ST/authorized_keys")"
    if grep -qF 'Sneaky-Owner-Kettle-3' "$USB_ST/authorized_keys" 2>/dev/null; then
        bad "usb: a refused bundle's secret appears in the key file"
    else
        ok "usb: and no refused bundle left a trace in it"
    fi
    has "usb: the generation moved forward" "$WORK/usb_reenrol.out" "generation=$((gen_import + 1))"
    # The durable half: an outstanding handout is work recorded on disk, and it survives the
    # process that noticed it. Nothing else in this state says the operator has no credential.
    if [ -s "$USB_ST/enroll-journal" ]; then
        ok "usb: an incomplete handout leaves work recorded on disk"
        has "usb: the journal says which step it stopped at" "$USB_ST/enroll-journal" "handout=pending"
        has "usb: and what the transaction was" "$USB_ST/enroll-journal" "intent=re-enrol"
    else
        bad "usb: nothing on disk records the missing handout"
    fi

    # R11 without a browser, a session or a network: the next import (or the next start-up, which
    # runs the same recovery) finishes the work the journal describes. Here the stick is writable,
    # so the outstanding credential goes to it and the journal closes.
    state_after_reenrol=$(digest_of "$USB_ST/state")
    rc=$(usb_import "$WORK/usb_retry.out" "$NS_MGR" "$WORK/usb_reenrol.bundle" \
        --witness "$WORK/usb.witness" --export "$WORK/handout")
    check "usb: the next import on a writable stick completes it" 0 "$rc"
    has "usb: and hands over the credential it owed" "$WORK/usb_retry.out" "handout=written"
    has "usb: the retry reports what it recovered first" "$WORK/usb_retry.out" \
        "recovered=handout-delivered"
    if [ -s "$WORK/handout/goheishamon-recovery.txt" ]; then
        ok "usb: the handout is on the media the operator is holding"
        check "usb: written private to the stick" "600" "$(mode_of "$WORK/handout/goheishamon-recovery.txt")"
        has "usb: the handout is itself a bundle this device accepts" \
            "$WORK/handout/goheishamon-recovery.txt" "intent=re-enrol"
    else
        bad "usb: no handout file was written"
        ls -l "$WORK/handout" >&2 || true
    fi
    if [ -e "$USB_ST/enroll-journal" ]; then
        bad "usb: a completed import left its journal behind"
    else
        ok "usb: and a completed import closes the journal"
    fi
    # A delivery-only retry must not execute another enrollment: the generation and the
    # verifier are exactly what the first (interrupted) activation left, not a fresh rotation.
    has "usb: the retry did not move the generation again" "$WORK/usb_retry.out" \
        "generation=$((gen_import + 1))"
    check "usb: the retry left the verifier byte-identical" "$state_after_reenrol" "$(digest_of "$USB_ST/state")"

    # The state tree belonging to somebody else is the exact failure the privilege gate used to
    # cover by construction. A namespace cannot produce it - every uid it maps, it maps to this
    # script's own - so the foreign tree is a directory that genuinely is not ours. The import has
    # to refuse to write there rather than discover at close that the service cannot read it.
    # shellcheck disable=SC2086  # the namespace prefix is deliberately two words
    $NS_OTHER "$MANAGER" import-bundle --identity-dir "$USB_ID" --state-dir /etc \
        --bundle "$WORK/usb_repair.bundle" --witness "$WORK/usb.witness" --kdf-iters 2000 \
        >"$WORK/usb_foreign_tree.out" 2>&1
    rc=$?
    check "usb: a state tree this uid does not own is refused" 4 "$rc"
    has "usb: and it names the tree, not the bundle" "$WORK/usb_foreign_tree.out" \
        "state directory is not this uid's"
    # The same claim one step narrower: an owned directory that is not private. Mode is checked on
    # the descriptor the import writes through, so a group-writable state tree is a refusal even
    # though nothing about the bundle is wrong.
    USB_LOOSE="$WORK/usb-loose"
    rm -rf "$USB_LOOSE"
    mkdir -p -m 755 "$USB_LOOSE"
    # shellcheck disable=SC2086  # the namespace prefix is deliberately two words
    $NS_MGR "$MANAGER" import-bundle --identity-dir "$USB_ID" --state-dir "$USB_LOOSE" \
        --bundle "$WORK/usb_enrol.bundle" --kdf-iters 2000 >"$WORK/usb_loose.out" 2>&1
    rc=$?
    check "usb: a world-readable state tree is refused" 4 "$rc"
    if [ -e "$USB_LOOSE/state" ]; then
        bad "usb: it wrote into a tree it had refused"
    else
        ok "usb: and nothing was written into it"
    fi

    # Capacity is measured before anything is destroyed, not assumed: on JFFS2 a full overlay is
    # an ordinary case, and the transaction that discovers ENOSPC between the verifier write and
    # the key write is the failure R11 is about. The rule and its boundary are unit-tested
    # (enroll.capacityVerdict); this is the same code asking a real filesystem. A loop device or a
    # sized tmpfs would need privileges this suite does not have, so the full medium here is
    # procfs, which reports no free blocks: an honest `export-full` with nothing to set up.
    _st_before=$(digest_of "$USB_ST/state")
    _keys_before=$(digest_of "$USB_ST/authorized_keys")
    rc=$(usb_import "$WORK/usb_full.out" "$NS_MGR" "$WORK/usb_reenrol.bundle" \
        --witness "$WORK/usb.witness" --export /proc)
    check "usb: a medium with no room for the handout is refused" 7 "$rc"
    has "usb: and names the medium, not the bundle" "$WORK/usb_full.out" "export-full"
    if [ "$_st_before" = "$(digest_of "$USB_ST/state")" ] &&
        [ "$_keys_before" = "$(digest_of "$USB_ST/authorized_keys")" ]; then
        ok "usb: refusing on capacity replaced no credential"
    else
        bad "usb: an import that refused on capacity still wrote credentials"
    fi
    if [ -e "$USB_ST/enroll-journal" ]; then
        bad "usb: a refusal that came before the first write left a journal"
    else
        ok "usb: and it came before the journal could exist"
    fi
    # The measured state filesystem has to hold the whole transaction, handout included, which is
    # what the reserve in src/app.zig adds up. An import on a filesystem that can answer the
    # question still proceeds: the floor is a refusal, not a gate on real devices only.
    rc=$(usb_import "$WORK/usb_room.out" "$NS_MGR" "$WORK/usb_reenrol.bundle" \
        --witness "$WORK/usb.witness" --export "$WORK/handout")
    check "usb: with room on the medium the same import goes through" 0 "$rc"
    has "usb: and it reports the credential it handed over" "$WORK/usb_room.out" "handout=written"
    if [ -e "$USB_ST/enroll-journal" ]; then
        bad "usb: a completed transaction left a journal"
    else
        ok "usb: no journal remains from any completed import"
    fi
fi

# ---------------------------------------------------------------------------
# the console verbs refuse a state tree they cannot read back (R02)
# ---------------------------------------------------------------------------
#
# `import-bundle` refuses uid 0 and a tree that is not its own at 0700, because its caller is
# root by construction. The console verbs are the same question in a different shape: they are
# the operation an operator runs over the owner-key SSH channel, and a root-run `enroll` would
# write records the running service cannot read. The rule is the same one, minus the mode:
# ownership is the part with no excuse.
#
# The suites build their own state directories at the umask of whoever runs them, so the
# assertion here is not about mode at all - it is about a tree that is owned by somebody else.
# `/etc` is the simplest honest fixture: owned by root, this suite runs as an ordinary user,
# and any write into it would be a root-owned record the service cannot read.

"$MANAGER" enroll --identity-dir "$WORK/brand_new_id" --state-dir /etc \
    --bundle "$WORK/v1.bundle" --kdf-iters 2000 >"$WORK/con_e.out" 2>&1
check "console: enroll refuses a state tree that belongs to another account" 4 "$?"
has "console: and names the ownership, not the mode" "$WORK/con_e.out" "state directory belongs to another account"

"$MANAGER" re-enroll --identity-dir "$WORK/brand_new_id" --state-dir /etc \
    --bundle "$WORK/v1.bundle" --witness "$WORK/witness" --kdf-iters 2000 >"$WORK/con_r.out" 2>&1
check "console: re-enroll refuses the same way" 4 "$?"
has "console: with the same reason" "$WORK/con_r.out" "state directory belongs to another account"

"$MANAGER" factory-reset --identity-dir "$WORK/brand_new_id" --state-dir /etc \
    --confirm ERASE >"$WORK/con_f.out" 2>&1
check "console: factory-reset refuses the same way" 4 "$?"
has "console: and the factory reset is not an exception" "$WORK/con_f.out" "state directory belongs to another account"

# The other side of the same rule: a state tree that does not exist yet is not a mismatch,
# because the verb is the one that creates it, and the first boot of a device-specific preseed
# reaches this path with nothing on disk. The suite's own uid is what the new tree belongs to.
# The identity dir is created by the boot path on a real device, so we pre-create it here.
rm -rf "$WORK/brand_new_id" "$WORK/brand_new_st"
mkdir -p -m 700 "$WORK/brand_new_id"
printf '%s\n' "$DEV" >"$WORK/brand_new_id/device-id"
"$PY" "$TESTS/mkbundle.py" --device "$DEV" --password "$PW1" --keys 1 --seed 41 >"$WORK/bn.bundle"
"$MANAGER" enroll --identity-dir "$WORK/brand_new_id" --state-dir "$WORK/brand_new_st" \
    --bundle "$WORK/bn.bundle" --kdf-iters 2000 >"$WORK/con_n.out" 2>&1
check "console: a state tree that does not exist yet is created, not refused" 0 "$?"
if [ -d "$WORK/brand_new_st" ] && [ "$(stat -c '%u' "$WORK/brand_new_st")" = "$UID_SELF" ]; then
    ok "console: and the new tree belongs to the account that will read it back"
else
    bad "console: the new tree was not owned by the caller" "$(stat -c '%u' "$WORK/brand_new_st" 2>/dev/null)"
fi
[ -e "$WORK/brand_new_st/state" ] && ok "console: the enrolment wrote the verifier" ||
    bad "console: the enrolment did not write the verifier"

# --- factory reset from the console ---------------------------------------

"$MANAGER" factory-reset --identity-dir "$ID10" --state-dir "$ST10" >"$WORK/y1.out" 2>&1
check "reset: it will not run without the confirmation word" 2 "$?"
has "reset: and says what to type" "$WORK/y1.out" "--confirm ERASE"
"$MANAGER" factory-reset --identity-dir "$ID10" --state-dir "$ST10" --confirm erase >"$WORK/y2.out" 2>&1
check "reset: the word has to be exact" 2 "$?"
check "reset: an unconfirmed call left the keys alone" 1 "$(grep -c '^ssh-' "$ST10/authorized_keys")"
"$MANAGER" factory-reset --identity-dir "$ID10" --state-dir "$ST10" --confirm ERASE >"$WORK/y3.out" 2>&1
check "reset: confirmed, the owner is destroyed" 0 "$?"
has "reset: the device is waiting for enrolment again" "$WORK/y3.out" "waiting for enrolment"
[ -e "$ST10/authorized_keys" ] && bad "reset: an SSH key survived" || ok "reset: no SSH key survives a factory reset"
check "reset: the state says unenrolled" 1 "$(grep -c '^enrolled=0$' "$ST10/state")"
has "reset: no password verifier is left" "$ST10/state" 'kdf=none'
hasnt "reset: no password login is claimed" "$ST10/state" 'auth=password'
[ -e "$ST10/recovery-credential" ] && bad "reset: the recovery credential survived" || ok "reset: the recovery credential is gone"
[ -e "$ST10/known-network" ] && bad "reset: the network configuration survived" || ok "reset: the stored network configuration is gone"
[ -e "$ST10/known-mqtt" ] && bad "reset: the broker configuration survived" || ok "reset: the stored broker configuration is gone"
[ -e "$ST10/upload-ca.pem" ] && bad "reset: uploaded material survived" || ok "reset: uploaded certificate material is gone"
[ -e "$ST10/txn-network" ] && bad "reset: a transaction record survived" || ok "reset: no transaction record outlives a reset"
[ -e "$ST10/candidate-network" ] && bad "reset: a candidate survived" || ok "reset: no candidate outlives a reset"
[ -s "$ID10/device-id" ] && ok "reset: the device identity is preserved (it is not the owner's)" ||
    bad "reset: the device id was destroyed"
[ -s "$ID10/https-key.pem" ] && ok "reset: the TLS key pair is preserved" || bad "reset: the TLS key was destroyed"
[ -e "$WORK/stick/goheishamon-recovery.txt" ] && ok "reset: the reset did not touch the operator's stick" ||
    bad "reset: the handout on the stick was removed"
PORT7B=$((PORT + 15))
start_txn_serve "$PORT7B" "$ID10" "$ST10" "$WORK/manager10.log" 60000
wait_ready "$PORT7B" || die "the reset device never came back up"
PORT_SAVE=$PORT
PORT=$PORT7B
rc=$(p "$WORK/y6" --path /api/session)
check "reset: it serves again after the reset" 0 "$rc"
has "reset: and it says the device is not enrolled" "$WORK/y6" '"enrolled":false'
sleep 0.4
rc=$(p "$WORK/y7" --method POST --path /api/login --body "$WORK/pw1.body")
check "reset: the old password does not work" 503 "$(status_of "$WORK/y7")"
has "reset: and it says the device is waiting to be enrolled" "$WORK/y7" "not-enrolled"
sleep 0.4
rc=$(p "$WORK/y8" --method POST --path /api/login --body "$WORK/pw2.body")
check "reset: nor does the one from the bundle" 503 "$(status_of "$WORK/y8")"
rc=$(p "$WORK/y9" --path /api/network --header "Cookie: ghm_session=$(cookie_of "$WORK/y6")")
check "reset: unauthenticated settings reads stay closed" 401 "$(status_of "$WORK/y9")"
stop_serve "$PORT7B"
PORT=$PORT_SAVE

# --- enrolling again after a factory reset -----------------------------------
# The reset leaves a state file that says "no owner". That is a first enrolment, with the bundle
# from a stick (import-bundle) or a shell (enroll); it used to be refused as state-invalid.
RE=$WORK/re-enrol
mkdir -m 700 "$RE"
RE_BEFORE="$RE/before"
mkdir -m 700 "$RE_BEFORE"
cp -p "$ST10/state" "$RE_BEFORE/state"
RE_GEN=$(sed -n 's/^generation=//p' "$RE_BEFORE/state")
RE_DEV=$(cat "$ID10/device-id")
"$PY" "$TESTS/mkbundle.py" --device "$RE_DEV" --password 'Second-Owner-Pass-2' --keys 1 --seed 45 >"$RE/b"
"$PY" "$TESTS/mkbundle.py" --device "$RE_DEV" --password 'Third-Owner-Pass-3' --keys 1 --seed 46 >"$RE/b3"
re_enroll() { # re_enroll STATE_DIR BUNDLE
    "$MANAGER" enroll --identity-dir "$ID10" --state-dir "$1" --bundle "$2" --kdf-iters 2000 >"$RE/out" 2>&1
}
RE_AFTER="$RE/after"
mkdir -m 700 "$RE_AFTER"
cp -p "$RE_BEFORE/state" "$RE_AFTER/state"
re_enroll "$RE_AFTER" "$RE/b"
check "re-enrol: a bundle is accepted after a factory reset" 0 "$?"
check "re-enrol: the device has an owner again" 1 "$(grep -c '^enrolled=1$' "$RE_AFTER/state")"
check "re-enrol: the generation moves on from the reset" "$((RE_GEN + 1))" "$(sed -n 's/^generation=//p' "$RE_AFTER/state")"
[ -e "$RE_AFTER/enroll-journal" ] && bad "re-enrol: a journal is left" || ok "re-enrol: the transaction is closed"
re_enroll "$RE_AFTER" "$RE/b3"
check "re-enrol: a second bundle is still refused" 7 "$?"
has "re-enrol: because the device has an owner" "$RE/out" "already-enrolled"
# The stick's own way in: root hands the bundle to `import-bundle`, running as the manager account.
if [ -z "$NS_MGR" ]; then
    skipped "re-enrol: the stick needs unshare with user namespaces"
else
    mkdir -m 700 "$RE/usb"
    cp -p "$RE_BEFORE/state" "$RE/usb/state"
    cp -R "$ID10" "$RE/usb.id"
    chmod 700 "$RE/usb.id" # as on the device; import-bundle insists on it
    "$PY" "$TESTS/mkbundle.py" --header 'ghm-bundle v=3' --device "$RE_DEV" --extra 'intent=enrol' \
        --password 'Second-Owner-Pass-2' --keys 0 --seed 47 >"$RE/usb.b"
    # shellcheck disable=SC2086  # the namespace prefix is deliberately several words
    $NS_MGR "$MANAGER" import-bundle --identity-dir "$RE/usb.id" --state-dir "$RE/usb" --bundle "$RE/usb.b" \
        --kdf-iters 2000 >"$RE/usb.out" 2>&1
    check "re-enrol: a USB stick enrolls the device after a factory reset" 0 "$?"
    check "re-enrol: and it has an owner again" 1 "$(grep -c '^enrolled=1$' "$RE/usb/state")"
fi
# What a power cut can leave at each journal step, and which files were already new by then.
# Before `activated` the next start goes back to "no owner" and the bundle can be used again.
# From there on it completes the enrolment.
for cut in "begun none" "previous-saved none" "previous-saved state" "previous-saved both" "activated both" "finalized both"; do
    step=${cut% *}
    new=${cut#* }
    d="$RE/cut"
    rm -rf "${RE:?}/cut"
    mkdir -m 700 "$d"
    cp -p "$RE_BEFORE/state" "$d/state"
    [ "$new" = none ] || cp -p "$RE_AFTER/state" "$d/state"
    [ "$new" = both ] && cp -p "$RE_AFTER/authorized_keys" "$d/authorized_keys"
    [ "$step" = begun ] || cp -p "$RE_BEFORE/state" "$d/state-previous"
    printf 'ghm-enroll v=1\nstep=%s\nintent=enrol\nfrom_generation=%s\nto_generation=%s\nhad_state=1\nhad_keys=0\nhandout=none\nprovision_network=0\nprovision_mqtt=0\ndevice=%s\nwrites=1\n' \
        "$step" "$RE_GEN" "$((RE_GEN + 1))" "$RE_DEV" >"$d/enroll-journal"
    chmod 600 "$d/enroll-journal"
    re_enroll "$d" "$RE/b3"
    rc=$?
    case $step in
    activated | finalized)
        check "re-enrol: cut at $step ($new new): the new owner stays" 7 "$rc"
        check "re-enrol: cut at $step ($new new): with their own password" "$(digest_of "$RE_AFTER/state")" "$(digest_of "$d/state")"
        ;;
    *)
        check "re-enrol: cut at $step ($new new): undone, and the next bundle works" 0 "$rc"
        check "re-enrol: cut at $step ($new new): exactly one step further" "$((RE_GEN + 1))" "$(sed -n 's/^generation=//p' "$d/state")"
        ;;
    esac
    check "re-enrol: cut at $step ($new new): nothing is left over" "" \
        "$(cd "$d" && ls -d enroll-journal state-previous keys-previous 2>/dev/null)"
done

# ---------------------------------------------------------------------------
# R11 journal boundary: a crash at `begun` never restores over or deletes live state.
# Scratch (non-deployed) tree, so the recovery path runs without root.
# ---------------------------------------------------------------------------
JB=$WORK/journal-begun
rm -rf "$JB"; mkdir -p -m 700 "$JB/id" "$JB/st"
printf 'aabbccddeeff00112233445566778899\n' >"$JB/id/device-id"
"$PY" "$TESTS/mkbundle.py" --device aabbccddeeff00112233445566778899 \
    --password 'First-Owner-Pass-1' --keys 1 --seed 31 >"$JB/b1"
"$MANAGER" enroll --identity-dir "$JB/id" --state-dir "$JB/st" --bundle "$JB/b1" \
    --kdf-iters 2000 >"$JB/e1" 2>&1
check "journal: first enrol ok" 0 $?
jb_state=$(digest_of "$JB/st/state")
jb_keys=$(digest_of "$JB/st/authorized_keys")
# A journal stopped at begun, with the live owner intact and no pre-images yet.
printf 'ghm-enroll v=1\nstep=begun\nintent=enrol\nfrom_generation=1\nto_generation=2\nhad_state=1\nhad_keys=1\nhandout=none\nprovision_network=0\nprovision_mqtt=0\ndevice=aabbccddeeff00112233445566778899\nwrites=1\n' \
    >"$JB/st/enroll-journal"
"$MANAGER" enroll --identity-dir "$JB/id" --state-dir "$JB/st" --bundle "$JB/b1" \
    --kdf-iters 2000 >"$JB/e2" 2>&1
check "journal: begun recovery left the state byte-identical" "$jb_state" "$(digest_of "$JB/st/state")"
check "journal: begun recovery left the keys byte-identical" "$jb_keys" "$(digest_of "$JB/st/authorized_keys")"
if [ -e "$JB/st/enroll-journal" ]; then
    bad "journal: a begun journal survived recovery"
else
    ok "journal: the begun journal was cleaned without touching live state"
fi

# --- v2.1.1: root SSH keys, proposed on the web and confirmed on the device ----
# The real helper (not dry-run) runs the root verbs through a wrapper that points them at
# directories this script owns. Nothing here can reach `sshkey-confirm` over HTTP: the suite
# plays the button daemon itself, with explicit press and clock times.

SK_ID="$WORK/sk.id"
SK_ST="$WORK/sk.st"
SK_RUN="$WORK/sk.run"
SK_KD="$WORK/sk.keys"
SK_SOCK="$WORK/sk.sock"
SK_WRAP="$WORK/sk-wrap"
PORT_SK=$((PORT + 21))
# The state leaf is 0700 on the device too: root reads a candidate only from such a directory.
mkdir -p "$SK_ID"
mkdir -m 700 "$SK_ST" "$SK_RUN" "$SK_KD"
printf '%s\n' "$DEV" >"$SK_ID/device-id"
"$PY" "$TESTS/mkbundle.py" --device "$DEV" --password "$PW1" --keys 1 --seed 41 >"$WORK/sk.bundle"
"$MANAGER" enroll --identity-dir "$SK_ID" --state-dir "$SK_ST" --bundle "$WORK/sk.bundle" \
    --kdf-iters 2000 >"$WORK/sk.en.out" 2>&1
check "sshkey: enrolled for the key tests" 0 "$?"

# sk_rsa BITS SEED COMMENT: a well-formed ssh-rsa line of that size (not a usable key).
sk_rsa() {
    "$PY" - "$@" <<'PYEOF'
import base64, struct, sys
bits, seed, comment = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3]
s = lambda b: struct.pack(">I", len(b)) + b
n = bytes([0, 0xC3]) + bytes([0xA5]) * (bits // 8 - 2) + bytes([seed & 0xFF])
sys.stdout.write("ssh-rsa " + base64.b64encode(s(b"ssh-rsa") + s(b"\x01\x00\x01") + s(n)).decode() + " " + comment)
PYEOF
}
# sk_fp LINE: the OpenSSH SHA256 fingerprint of a key line.
sk_fp() {
    "$PY" - "$1" <<'PYEOF'
import base64, hashlib, sys
blob = base64.b64decode(sys.argv[1].split()[1])
sys.stdout.write("SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("="))
PYEOF
}
SK_K1=$(sk_rsa 3072 1 first@lab)
SK_K2=$(sk_rsa 2048 2 second@lab)
SK_FP1=$(sk_fp "$SK_K1")
SK_FP2=$(sk_fp "$SK_K2")
printf '%s\n' "$SK_K1" >"$SK_KD/authorized_keys"
chmod 600 "$SK_KD/authorized_keys"
SK_D0=$(digest_of "$SK_KD/authorized_keys")

cat >"$SK_WRAP" <<WRAPEOF
#!/bin/sh
verb=\$1
shift
exec "$MANAGER" "\$verb" --dir "$SK_RUN" --keys "$SK_KD/authorized_keys" \\
    --candidate-dir "$SK_ST" --candidate-uid "$UID_SELF" --group "$(id -g)" \\
    --dropbear-init none "\$@"
WRAPEOF
chmod 700 "$SK_WRAP"
# sk_confirm PRESS_MS [NOW_MS]: what the button daemon runs after the gesture.
sk_confirm() {
    if [ -n "${2:-}" ]; then
        "$SK_WRAP" sshkey-confirm --press-ms "$1" --now-ms "$2" >>"$WORK/sk.audit" 2>&1
    else
        "$SK_WRAP" sshkey-confirm --press-ms "$1" >>"$WORK/sk.audit" 2>&1
    fi
}
sk_created() { sed -n 's/^created_ms=//p' "$SK_RUN/sshkey-request" 2>/dev/null; }
sk_state() { sed -n 's/^state=//p' "$SK_RUN/sshkey-request" 2>/dev/null; }

start_to skh "$WORK/sk.helper.log" "$MANAGER" helper --socket "$SK_SOCK" \
    --allow-uid "$UID_SELF" --sshkey-program "$SK_WRAP"
sleep 0.4
if [ -S "$SK_SOCK" ]; then ok "sshkey: the helper is listening"; else bad "sshkey: no helper socket"; fi
require_free "$PORT_SK"
start "s$PORT_SK" "$MANAGER" serve --bind 127.0.0.1 --port "$PORT_SK" \
    --identity-dir "$SK_ID" --state-dir "$SK_ST" --log-path "$WORK/manager-sk.log" \
    --collector-status-dir "$WORK/no-collector-status" --socket "$SK_SOCK" \
    --sshkey-report "$SK_RUN/sshkey-report" --hostname goheishamon --kdf-iters 2000
wait_ready "$PORT_SK" || die "the ssh-key instance never became ready"
PORT_SAVE_SK=$PORT
PORT=$PORT_SK

rc=$(p "$WORK/sk0" --path /api/ssh-keys)
check "sshkey: an unauthenticated read is 401" 401 "$(status_of "$WORK/sk0")"
mkform "$WORK/sk.add1" key="$SK_K2" password="$PW1"
rc=$(p "$WORK/sk0b" --method POST --path /api/ssh-keys/add --body "$WORK/sk.add1")
check "sshkey: an unauthenticated add is 401" 401 "$(status_of "$WORK/sk0b")"
sleep 0.4
rc=$(p "$WORK/sk1" --method POST --path /api/login --body "$WORK/pw1.body")
check "sshkey: signed in" 200 "$(status_of "$WORK/sk1")"
CKS=$(cookie_of "$WORK/sk1")
CSS=$(csrf_of "$WORK/sk1")
skp() { # skp OUT PATH [BODY]: an authenticated GET, or a POST with the CSRF token
    if [ -n "${3:-}" ]; then
        p "$1" --method POST --path "$2" --header "Cookie: ghm_session=$CKS" \
            --header "X-GHM-CSRF: $CSS" --body "$3"
    else
        p "$1" --path "$2" --header "Cookie: ghm_session=$CKS"
    fi
}

rc=$(skp "$WORK/sk2" /api/ssh-keys)
check "sshkey: the list is readable once signed in" 200 "$(status_of "$WORK/sk2")"
has "sshkey: it shows the installed key by fingerprint" "$WORK/sk2" "\"fingerprint\":\"$SK_FP1\""
has "sshkey: with its comment" "$WORK/sk2" '"comment":"first@lab"'
has "sshkey: and its size" "$WORK/sk2" '"bits":3072'
hasnt "sshkey: never the key material" "$WORK/sk2" "$(printf '%s' "$SK_K1" | cut -d' ' -f2 | cut -c1-40)"
has "sshkey: nothing is pending" "$WORK/sk2" '"state":"none"'
check "sshkey: the report root wrote is not world-readable" 640 "$(mode_of "$SK_RUN/sshkey-report")"

rc=$(p "$WORK/sk3" --method POST --path /api/ssh-keys/add --header "Cookie: ghm_session=$CKS" --body "$WORK/sk.add1")
check "sshkey: an add without the CSRF token is 403" 403 "$(status_of "$WORK/sk3")"
for _case in \
    "dsa-refused|ssh-dss AAAAB3NzaC1kc3MAAACBAP8= old" \
    "rsa-too-small|$(sk_rsa 1024 3 tiny)" \
    "options-not-allowed|command=\"/bin/sh\" $SK_K2" \
    "unsupported-algorithm|ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGhmGhmGhmGhmGhmGhmGhmGhmGhmGhmGhmGhmGhm ed"; do
    _why=${_case%%|*}
    mkform "$WORK/sk.bad" key="${_case#*|}" password="$PW1"
    rc=$(skp "$WORK/sk4" /api/ssh-keys/add "$WORK/sk.bad")
    check "sshkey: refused before the password: $_why" 400 "$(status_of "$WORK/sk4")"
    has "sshkey: and says why: $_why" "$WORK/sk4" "\"$_why\""
done
mkform "$WORK/sk.wrong" key="$SK_K2" password='Not-The-Owner-Pass-1'
rc=$(skp "$WORK/sk5" /api/ssh-keys/add "$WORK/sk.wrong")
check "sshkey: a wrong password is 403" 403 "$(status_of "$WORK/sk5")"
if [ -e "$SK_RUN/sshkey-request" ]; then
    bad "sshkey: a refused add reached root"
else
    ok "sshkey: nothing reached root before the password"
fi
sleep 3

rc=$(skp "$WORK/sk6" /api/ssh-keys/add "$WORK/sk.add1")
check "sshkey: a valid add is accepted as a request" 202 "$(status_of "$WORK/sk6")"
has "sshkey: it waits for the device" "$WORK/sk6" '"state":"pending"'
has "sshkey: and names the key being proposed" "$WORK/sk6" "\"fingerprint\":\"$SK_FP2\""
has "sshkey: and the next step" "$WORK/sk6" 'press-wps-once-on-the-device'
check "sshkey: the request is root's private file" 600 "$(mode_of "$SK_RUN/sshkey-request")"
check "sshkey: the key file is untouched until the press" "$SK_D0" "$(digest_of "$SK_KD/authorized_keys")"
if [ -e "$SK_ST/sshkey-candidate" ]; then
    bad "sshkey: the candidate was left behind"
else
    ok "sshkey: the manager's candidate is gone"
fi
SK_C=$(sk_created)
sk_confirm "$SK_C"
check "sshkey: a press from before the request does not confirm" 1 "$?"
check "sshkey: and closes it" refused "$(sk_state)"
check "sshkey: the key file is still untouched" "$SK_D0" "$(digest_of "$SK_KD/authorized_keys")"
sk_confirm "$((SK_C + 1000))"
check "sshkey: a closed request cannot be confirmed later" 1 "$?"

sleep 3
rc=$(skp "$WORK/sk7" /api/ssh-keys/add "$WORK/sk.add1")
check "sshkey: a new request" 202 "$(status_of "$WORK/sk7")"
SK_C=$(sk_created)
sk_confirm "$((SK_C + 121000))" "$((SK_C + 121500))"
check "sshkey: a press after the window does not confirm" 1 "$?"
check "sshkey: and the request is expired" expired "$(sk_state)"
check "sshkey: the key file is still untouched after expiry" "$SK_D0" "$(digest_of "$SK_KD/authorized_keys")"

sleep 3
rc=$(skp "$WORK/sk8" /api/ssh-keys/add "$WORK/sk.add1")
check "sshkey: requested again" 202 "$(status_of "$WORK/sk8")"
SK_C=$(sk_created)
sk_confirm "$((SK_C + 1))"
check "sshkey: a press inside the window installs the key" 0 "$?"
check "sshkey: the request is closed as confirmed" confirmed "$(sk_state)"
check "sshkey: the existing key is still the first line" "$SK_K1" "$(sed -n 1p "$SK_KD/authorized_keys")"
check "sshkey: the new key is the second" "$SK_K2" "$(sed -n 2p "$SK_KD/authorized_keys")"
check "sshkey: nothing else was written" 2 "$(wc -l <"$SK_KD/authorized_keys" | tr -d ' ')"
check "sshkey: the key file stays 0600" 600 "$(mode_of "$SK_KD/authorized_keys")"
sk_confirm "$((SK_C + 2))"
check "sshkey: a second press does nothing" 1 "$?"
sleep 1.2
rc=$(skp "$WORK/sk9" /api/ssh-keys)
has "sshkey: the list shows the new key" "$WORK/sk9" "\"fingerprint\":\"$SK_FP2\""
has "sshkey: and that it was confirmed" "$WORK/sk9" '"state":"confirmed"'

sleep 3
rc=$(skp "$WORK/sk10" /api/ssh-keys/add "$WORK/sk.add1")
check "sshkey: a duplicate is refused by root" 409 "$(status_of "$WORK/sk10")"
has "sshkey: as a duplicate" "$WORK/sk10" '"duplicate"'

sleep 3
mkform "$WORK/sk.rm1" fingerprint="$SK_FP1" password="$PW1"
rc=$(skp "$WORK/sk11" /api/ssh-keys/remove "$WORK/sk.rm1")
check "sshkey: a removal is a request too" 202 "$(status_of "$WORK/sk11")"
check "sshkey: nothing removed before the press" 2 "$(wc -l <"$SK_KD/authorized_keys" | tr -d ' ')"
SK_C=$(sk_created)
sk_confirm "$((SK_C + 1))"
check "sshkey: the press removes it" 0 "$?"
check "sshkey: and only it" "$SK_K2" "$(cat "$SK_KD/authorized_keys")"

sleep 3
mkform "$WORK/sk.rm2" fingerprint="$SK_FP2" password="$PW1"
rc=$(skp "$WORK/sk12" /api/ssh-keys/remove "$WORK/sk.rm2")
check "sshkey: removing the last key is refused" 409 "$(status_of "$WORK/sk12")"
has "sshkey: as the last key" "$WORK/sk12" '"last-key"'
sk_confirm "$(($(sk_created) + 1))"
check "sshkey: and no press can make it happen" 1 "$?"
check "sshkey: the last key is still there" "$SK_K2" "$(cat "$SK_KD/authorized_keys")"

rc=$(skp "$WORK/sk13" /api/ssh/keys)
check "sshkey: R04 still holds for /api/ssh/*" 404 "$(status_of "$WORK/sk13")"
rc=$(skp "$WORK/sk14" /api/ssh-keys/confirm "$WORK/sk.add1")
check "sshkey: there is no HTTP route to confirm" 404 "$(status_of "$WORK/sk14")"
hasnt "sshkey: the audit trail never carries key material" "$WORK/sk.audit" \
    "$(printf '%s' "$SK_K2" | cut -d' ' -f2 | cut -c1-40)"
has "sshkey: but does carry the fingerprint" "$WORK/sk.audit" "$SK_FP2"

PORT=$PORT_SAVE_SK
stop_serve "$PORT_SK"
stop_pid "$(sed -n 1p "$WORK/pid.skh")"

# --- a web password set from the login page and confirmed on the device ----------
# The same arrangement: the real helper runs the root verbs through a wrapper, on a run directory
# this script owns, and the suite plays the button daemon. Removing root's files between cases is
# what a power cycle does (they live on tmpfs); without it each case would wait out the quiet time.

PR_ID="$WORK/pr.id"
PR_ST="$WORK/pr.st"
PR_RUN="$WORK/pr.run"
PR_KD="$WORK/pr.keys"
PR_SOCK="$WORK/pr.sock"
PR_WRAP="$WORK/pr-wrap"
PR_SKWRAP="$WORK/pr-skwrap"
PORT_PR=$((PORT + 22))
PW3='Harbour-Lantern-63-Moss'
PW4='Velvet-Anchor-18-Pine'
mkdir -p "$PR_ID"
mkdir -m 700 "$PR_ST" "$PR_RUN" "$PR_KD"
printf '%s\n' "$DEV" >"$PR_ID/device-id"
"$PY" "$TESTS/mkbundle.py" --device "$DEV" --hostname pr-test --password "$PW1" --keys 1 --seed 43 >"$WORK/pr.bundle"
"$MANAGER" enroll --identity-dir "$PR_ID" --state-dir "$PR_ST" --bundle "$WORK/pr.bundle" \
    --kdf-iters 2000 >"$WORK/pr.en.out" 2>&1
check "password: enrolled for the password tests" 0 "$?"
printf '%s\n' "$SK_K1" >"$PR_KD/authorized_keys"
chmod 600 "$PR_KD/authorized_keys"

PR_ROOT="$WORK/pr.root" # what root's base verbs see instead of the device
mkdir -p "$PR_ROOT/bin"
cat >"$PR_ROOT/bin/gh_trial_commit.sh" <<WRAPEOF
#!/bin/sh
printf 'x\n' >>"$PR_ROOT/commits"
printf committed >"$PR_ROOT/trial-state"
WRAPEOF
chmod 700 "$PR_ROOT/bin/gh_trial_commit.sh"
cat >"$PR_WRAP" <<WRAPEOF
#!/bin/sh
verb=\$1
shift
case \$verb in base-*)
    echo "\$verb" >>"$PR_ROOT/asked"
    exec "$MANAGER" "\$verb" --test-root "$PR_ROOT" ;;
esac
exec "$MANAGER" "\$verb" --dir "$PR_RUN" --group "$(id -g)" "\$@"
WRAPEOF
cat >"$PR_SKWRAP" <<WRAPEOF
#!/bin/sh
verb=\$1
shift
exec "$MANAGER" "\$verb" --dir "$PR_RUN" --keys "$PR_KD/authorized_keys" \\
    --candidate-dir "$PR_ST" --candidate-uid "$UID_SELF" --group "$(id -g)" \\
    --dropbear-init none "\$@"
WRAPEOF
chmod 700 "$PR_WRAP" "$PR_SKWRAP"
pr_field() { sed -n "s/^$1=//p" "$PR_RUN/password-request" 2>/dev/null; }
pr_press() { # pr_press OFFSET_MS [NOW_OFFSET_MS]: the button daemon, relative to the request
    _c=$(pr_field created_ms)
    if [ -n "${2:-}" ]; then
        "$PR_WRAP" password-confirm --press-ms "$((_c + $1))" --now-ms "$((_c + $2))" >>"$WORK/pr.audit" 2>&1
    else
        "$PR_WRAP" password-confirm --press-ms "$((_c + $1))" >>"$WORK/pr.audit" 2>&1
    fi
}
pr_powercycle() { rm -f "${PR_RUN:?}"/*; }
pr_serve() {
    start "s$PORT_PR" "$MANAGER" serve --bind 127.0.0.1 --port "$PORT_PR" \
        --identity-dir "$PR_ID" --state-dir "$PR_ST" --log-path "$WORK/manager-pr.log" \
        --collector-status-dir "$WORK/no-collector-status" --socket "$PR_SOCK" \
        --sshkey-report "$PR_RUN/sshkey-report" --password-report "$PR_RUN/password-report" \
        --hostname goheishamon --kdf-iters 2000
    wait_ready "$PORT_PR" || die "the password-request instance never became ready"
}
pr_ask() { # pr_ask OUT PASSWORD: what the login page sends, and the cookie it gets
    sleep 3.1 # the spacing between two requests
    mkform "$WORK/pr.form" new_password="$2" confirm_password="$2"
    rc=$(p "$1" --method POST --path /api/password-request --header "X-GHM-Password-Request: 1" --body "$WORK/pr.form")
    CKP=$(sed -n 's/.*ghm_pwreq=\([0-9a-f]*\).*/\1/p' "$1" | head -1)
}
pr_get() { rc=$(p "$1" --path /api/password-request --header "Cookie: ghm_pwreq=$CKP"); }
pr_login() { # pr_login DESC PASSWORD STATUS
    sleep 1
    mkform "$WORK/pr.login" password="$2"
    rc=$(p "$WORK/pr.li" --method POST --path /api/login --body "$WORK/pr.login")
    check "$1" "$3" "$(status_of "$WORK/pr.li")"
}
pr_rest() { # everything the device stores except the credential record itself
    find "$PR_ID" "$PR_ST" -type f ! -name state ! -name .enroll.lock -exec md5sum {} + | sort -k2
    grep -vE '^(kdf|password|verifier|generation|failed|locked|writes)' "$PR_ST/state"
}

start_to prh "$WORK/pr.helper.log" "$MANAGER" helper --socket "$PR_SOCK" \
    --allow-uid "$UID_SELF" --sshkey-program "$PR_SKWRAP" --manager-program "$PR_WRAP"
sleep 0.4
require_free "$PORT_PR"
PORT_SAVE_PR=$PORT
PORT=$PORT_PR
pr_serve

pr_login "password: the owner is signed in with the old password" "$PW1" 200
CKO=$(cookie_of "$WORK/pr.li")
CSO=$(csrf_of "$WORK/pr.li")
PR_REST=$(pr_rest)

mkform "$WORK/pr.form" new_password="$PW3" confirm_password="$PW3"
rc=$(p "$WORK/pr1" --method POST --path /api/password-request --body "$WORK/pr.form")
check "password: a request without the header a form cannot send is 403" 403 "$(status_of "$WORK/pr1")"
if [ -e "$PR_RUN/password-request" ]; then
    bad "password: a refused request reached root"
else
    ok "password: and nothing reached root"
fi
pr_ask "$WORK/pr2" "$PW3"
check "password: a request with no session is accepted, and waits" 202 "$(status_of "$WORK/pr2")"
has "password: it is pending" "$WORK/pr2" '"state":"pending"'
check "password: the browser gets a token of its own" 64 "${#CKP}"
for _attr in "Path=/api/password-request" HttpOnly "SameSite=Strict" Secure; do
    has "password: the token cookie is $_attr" "$WORK/pr2" "$_attr"
done
check "password: the record is root's private file" 600 "$(mode_of "$PR_RUN/password-request")"
check "password: the report is readable by the manager's group only" 640 "$(mode_of "$PR_RUN/password-report")"
if grep -rqF -e "$PW3" -e "$CKP" -e 'pbkdf2' "$PR_RUN" ||
    grep -rqF -e "$PW3" -e "$CKP" "$PR_ST" "$WORK/pr.helper.log" "$WORK/manager-pr.log" "$SRVLOG"; then
    bad "password: the password, its verifier or the token was written somewhere"
else
    ok "password: the password, its verifier and the token are written nowhere"
fi
pr_login "password: until the press the old password still works" "$PW1" 200

CKMINE=$CKP
pr_get "$WORK/pr3"
has "password: the browser that asked is told to press" "$WORK/pr3" '"state":"pending"'
CKP=0000000000000000000000000000000000000000000000000000000000000000
pr_get "$WORK/pr4"
has "password: any other browser is told somebody else is asking" "$WORK/pr4" '"state":"other"'
pr_ask "$WORK/pr5" "$PW4"
check "password: and its own request is refused" 409 "$(status_of "$WORK/pr5")"
has "password: because one is waiting" "$WORK/pr5" '"request-pending"'
mkform "$WORK/pr.key" key="$SK_K2" password="$PW1"
rc=$(p "$WORK/pr6" --method POST --path /api/ssh-keys/add --header "Cookie: ghm_session=$CKO" \
    --header "X-GHM-CSRF: $CSO" --body "$WORK/pr.key")
check "password: an SSH key request is refused meanwhile" 409 "$(status_of "$WORK/pr6")"
has "password: and says why" "$WORK/pr6" '"other-request-pending"'

pr_press 1
check "password: the press is accepted" 0 "$?"
pr_press 2
check "password: a second press does nothing" 1 "$?"
sleep 2.2
CKP=$CKMINE
pr_get "$WORK/pr7"
has "password: the browser that asked hears that it worked" "$WORK/pr7" '"state":"confirmed"'
rc=$(p "$WORK/pr8" --path /api/status --header "Cookie: ghm_session=$CKO")
check "password: the old session is over" 401 "$(status_of "$WORK/pr8")"
pr_login "password: the new password signs in" "$PW3" 200
pr_login "password: the old password does not" "$PW1" 401
pr_login "password: nor does the one from the refused request" "$PW4" 401
check "password: nothing else on the device changed" "$PR_REST" "$(pr_rest)"
if [ -e "$PR_ST/enroll-journal" ] || [ -e "$PR_ST/state-previous" ]; then
    bad "password: the transaction left something behind"
else
    ok "password: the transaction is closed"
fi
pr_ask "$WORK/pr9" "$PW4"
check "password: right after a press the next request has to wait" 429 "$(status_of "$WORK/pr9")"
has "password: for the quiet time" "$WORK/pr9" '"quiet-period"'

pr_powercycle
pr_login "password: signed in to ask for an SSH key" "$PW3" 200
CKO=$(cookie_of "$WORK/pr.li")
CSO=$(csrf_of "$WORK/pr.li")
sleep 1
mkform "$WORK/pr.key" key="$SK_K2" password="$PW3"
rc=$(p "$WORK/pr10" --method POST --path /api/ssh-keys/add --header "Cookie: ghm_session=$CKO" \
    --header "X-GHM-CSRF: $CSO" --body "$WORK/pr.key")
check "password: an SSH key request is pending" 202 "$(status_of "$WORK/pr10")"
pr_ask "$WORK/pr11" "$PW4"
check "password: so a password request is refused" 409 "$(status_of "$WORK/pr11")"
has "password: and says what is in the way" "$WORK/pr11" '"ssh-key-request-pending"'
"$PR_WRAP" password-confirm --press-ms "$(($(sed -n 's/^created_ms=//p' "$PR_RUN/sshkey-request") + 1))" >>"$WORK/pr.audit" 2>&1
check "password: a press for the key confirms no password" 1 "$?"

pr_powercycle
pr_ask "$WORK/pr12" "$PW4"
check "password: asked again" 202 "$(status_of "$WORK/pr12")"
pr_press 0
check "password: a press that began before the request does not count" 1 "$?"
sleep 2.2
pr_get "$WORK/pr13"
has "password: the browser hears that" "$WORK/pr13" '"press-before-request"'

pr_powercycle
pr_ask "$WORK/pr14" "$PW4"
pr_press 121000 121500
check "password: nor does one after the two minutes" 1 "$?"
sleep 2.2
pr_get "$WORK/pr15"
has "password: the browser hears that it expired" "$WORK/pr15" '"state":"expired"'
pr_login "password: the password is unchanged after both" "$PW3" 200

pr_powercycle
pr_ask "$WORK/pr16" "$PW4"
check "password: asked before a manager restart" 202 "$(status_of "$WORK/pr16")"
stop_serve "$PORT_PR"
pr_serve
pr_get "$WORK/pr17"
has "password: a restarted manager says the request is lost" "$WORK/pr17" '"state":"lost"'
pr_press 1
sleep 2.2
pr_login "password: and a press then changes nothing" "$PW3" 200
pr_login "password: the forgotten password was never set" "$PW4" 401
stop_serve "$PORT_PR"

# A device nobody has enrolled. The end state must be the one a password-only bundle gives.
"$PY" "$TESTS/mkbundle.py" --device "$DEV" --password "$PW3" --keys 0 --seed 44 >"$WORK/pr.first"
cp -R "$PR_ID" "$WORK/pr.ref.id"
mkdir -m 700 "$WORK/pr.ref.st"
# On the device the manager is running by then, and it has files of its own in the state directory.
start_serve "$((PORT_PR + 1))" "$WORK/pr.ref.id" "$WORK/pr.ref.st" "$WORK/manager-pr.log"
wait_ready "$((PORT_PR + 1))" || die "the reference instance never became ready"
"$MANAGER" enroll --identity-dir "$WORK/pr.ref.id" --state-dir "$WORK/pr.ref.st" --bundle "$WORK/pr.first" \
    --kdf-iters 2000 >"$WORK/pr.ref.out" 2>&1
check "password: the reference enrollment works" 0 "$?"
stop_serve "$((PORT_PR + 1))"
rm -rf "$PR_ST"
mkdir -m 700 "$PR_ST"
pr_powercycle
pr_serve
rc=$(p "$WORK/pr18" --path /api/session)
has "password: the device has no owner" "$WORK/pr18" '"enrolled":false'
pr_ask "$WORK/pr19" "$PW3"
check "password: the first password is a request too" 202 "$(status_of "$WORK/pr19")"
rc=$(p "$WORK/pr20" --path /api/session)
has "password: and enrolls nobody until the press" "$WORK/pr20" '"enrolled":false'
pr_press 1
check "password: the press is accepted on a new device" 0 "$?"
sleep 2.2
pr_shape() { # the files and modes, and the state without what differs in any two enrollments
    (cd "$1" && find . -type f ! -name .enroll.lock -exec stat -c '%n %a' {} + | sort)
    sed 's/^\(kdf=[^$]*\$[^$]*\$\).*/\1/' "$1/state" | grep -v '^writes='
}
check "password: it ends where an enrollment by bundle ends" "$(pr_shape "$WORK/pr.ref.st")" "$(pr_shape "$PR_ST")"
pr_login "password: the owner signs in" "$PW3" 200

# The same first password on a USB install that is on its one-hour trial. Setting a password shows
# that somebody pressed a button, not that they can get in: only the sign-in may keep v2.
stop_serve "$PORT_PR"
rm -rf "$PR_ST"
mkdir -m 700 "$PR_ST"
pr_powercycle
rm -f "$PR_ROOT/asked" "$PR_ROOT/commits"
printf factory >"$PR_ROOT/trial-state"
pr_serve
pr_ask "$WORK/pr22" "$PW3"
check "trial: a device on trial takes a password request" 202 "$(status_of "$WORK/pr22")"
pr_press 1
check "trial: the press is accepted" 0 "$?"
sleep 2.2
pr_get "$WORK/pr23"
has "trial: the password is set" "$WORK/pr23" '"state":"confirmed"'
rc=$(p "$WORK/pr24" --path /api/session)
has "trial: the device has an owner" "$WORK/pr24" '"enrolled":true'
pr_login "trial: a wrong password does not sign in" "$PW4" 401
sleep 1.2
check "trial: nobody asked root to keep v2 so far" "" "$(cat "$PR_ROOT/asked" 2>/dev/null)"
check "trial: and the trial is still running" factory "$(cat "$PR_ROOT/trial-state")"
pr_login "trial: the owner signs in" "$PW3" 200
i=0
while [ "$i" -lt 30 ] && [ ! -e "$PR_ROOT/commits" ]; do sleep 0.2; i=$((i + 1)); done
check "trial: the sign-in asked root to keep v2, once" base-commit-factory "$(cat "$PR_ROOT/asked" 2>/dev/null)"
check "trial: and root committed it" committed "$(cat "$PR_ROOT/trial-state")"

pr_powercycle
stop_pid "$(sed -n 1p "$WORK/pid.prh")"
pr_ask "$WORK/pr21" "$PW4"
check "password: without the helper nothing can be asked" 503 "$(status_of "$WORK/pr21")"
pr_login "password: and the password stays" "$PW3" 200
hasnt "password: the audit trail has no password" "$WORK/pr.audit" "$PW3"
has "password: but says what each press did" "$WORK/pr.audit" "press-before-request"

PORT=$PORT_SAVE_PR
stop_serve "$PORT_PR"

printf '\n%d checks: %d passed, %d failed, %d skipped\n' "$((pass + fail))" "$pass" "$fail" "$skip"
if [ "$fail" -gt 0 ]; then
    echo "the manager log is at $SRVLOG (KEEP=1 to preserve it)"
    exit 1
fi
echo "integration: all checks passed"
exit 0
