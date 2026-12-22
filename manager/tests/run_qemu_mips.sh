#!/bin/sh
# M2: runs the MIPS cross-build under qemu-user.
#
# The native suite (tests/run.sh) proves the manager's behaviour on the
# development machine. This script proves the same things about the binary that
# actually ships: the mips32r2 musl static build, plus a syscall audit showing it
# only asks the kernel for things Linux 3.14 provides.
#
# It needs two builds, because the client side has to run on the host:
#
#   zig build                                        # host: zig-out/bin
#   zig build -p zig-out-mips \
#       -Dtarget=mips-linux-musleabi -Dcpu=mips32r2 -Doptimize=ReleaseSafe
#
# and a static qemu for the target architecture:
#
#   QEMU_MIPS=/path/to/qemu-mips-static tests/run_qemu_mips.sh
#
# Missing pieces are reported as skips rather than failures, so the script is
# usable on the device itself (where there is no qemu, and the same binary is
# native) as well as on a development host.

set -u

TESTS=$(cd -- "$(dirname -- "$0")" && pwd)
MGR=$(dirname -- "$TESTS")
BIN=${MIPS_BIN:-$MGR/zig-out-mips/bin}
HOST_BIN=${HOST_BIN:-$MGR/zig-out/bin}
TARGET=$BIN/goheishamon-manager
PROBE=${HOST_BIN}/tls-probe
PY=${PYTHON:-python3}
QEMU=${QEMU_MIPS:-/tmp/opencode/qemu-mips-static}
ARCH=$(uname -m 2>/dev/null || echo unknown)

WORK=${TEST_TMPDIR:-/tmp}/ghm-m2-mips.$$
LOG="$WORK/run.log"
pass=0
fail=0
skip=0

ok() { printf 'ok    %s\n' "$1"; pass=$((pass + 1)); }
bad() { printf 'FAIL  %s\n' "$1"; fail=$((fail + 1)); }
skipped() { printf 'skip  %s\n' "$1"; skip=$((skip + 1)); }
check() { # check DESC WANT GOT
    if [ "$2" = "$3" ]; then ok "$1"; else bad "$1 (want '$2', got '$3')"; fi
}
has() { # has DESC FILE PATTERN
    if grep -qF -- "$3" "$2" 2>/dev/null; then ok "$1"; else bad "$1 (missing '$3')"; fi
}
hasnt() { # hasnt DESC FILE PATTERN: for the fields and verbs R04 removed, absence is the claim
    if grep -qF -- "$3" "$2" 2>/dev/null; then bad "$1 (found '$3')"; else ok "$1"; fi
}
die() { printf 'setup failed: %s\n' "$1"; exit 1; }

cleanup() {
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

DEV=a1b2c3d4e5f60718293a4b5c6d7e8f90
PW='Firmware-Update-77-Cat'

# --------------------------------------------------------------------------
# Prerequisites. Running the target binary directly is only valid on a MIPS
# machine; otherwise qemu is required.
# --------------------------------------------------------------------------

if [ ! -x "$TARGET" ]; then
    printf 'skip  no MIPS build at %s\n' "$TARGET"
    printf '        zig build -p zig-out-mips -Dtarget=mips-linux-musleabi \\\n'
    printf '            -Dcpu=mips32r2 -Doptimize=ReleaseSafe\n'
    printf 'mips checks: 0 passed, 0 failed, 1 skipped\n'
    exit 0
fi

if [ "$ARCH" = "mips" ] && [ "${#QEMU_OVERRIDE:-}" = 0 ]; then
    RUN=""
    ok "running natively on $ARCH"
elif [ -x "$QEMU" ]; then
    RUN="$QEMU"
    ok "running under qemu-user: $QEMU"
else
    die "no qemu for mips (set QEMU_MIPS) and this host is $ARCH"
fi

if [ ! -x "$PROBE" ]; then
    die "host tls-probe missing at $PROBE (run: zig build)"
fi

mkdir -p "$WORK" || die "cannot create $WORK"
ID="$WORK/id"
ST="$WORK/st"
mkdir -p "$ID" "$ST" "$WORK/certs"

pick_base() {
    "$PY" - <<'PYEOF'
import random
import socket

for _ in range(400):
    base = random.randint(20000, 59000)
    free = True
    for off in range(3):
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
    raise SystemExit("no free port found")
PYEOF
}
PORT=$(pick_base) || die "no free port"

# --------------------------------------------------------------------------
# 1. the binary works: usage, entropy, identity
# --------------------------------------------------------------------------

printf '%s\n' "$DEV" >"$ID/device-id"

$RUN "$TARGET" >/dev/null 2>&1
check "usage: non-zero exit without a command" 2 "$?"

$RUN "$TARGET" entropy-probe --identity-dir "$ID" --state-dir "$ST" >"$WORK/entropy.out" 2>&1
check "entropy: /dev/random usable from the target build" 0 "$?"
if [ -s "$WORK/entropy.out" ]; then
    printf '      %s\n' "$(sed -n '1p' "$WORK/entropy.out")"
fi

$RUN "$TARGET" entropy-probe --urandom /dev/null >"$WORK/noent.out" 2>&1
check "entropy: a dead source fails closed" 3 "$?"
has "entropy: it says why" "$WORK/noent.out" "random"

# The seed file from the target build: written 0600 after a start in a private state
# directory, and the next start needs nothing from /dev/random.
mkdir -p "$WORK/seed-id" "$WORK/seed-st"
chmod 700 "$WORK/seed-st"
printf '%s\n' "$DEV" >"$WORK/seed-id/device-id"
$RUN "$TARGET" identity --identity-dir "$WORK/seed-id" --state-dir "$WORK/seed-st" >"$WORK/seed1.out" 2>&1
check "entropy: a cold start leaves a seed file" 0 "$?"
seed_mode=$(ls -l "$WORK/seed-st/entropy-seed" 2>/dev/null | cut -c1-10)
check "entropy: the seed file is 0600" "-rw-------" "$seed_mode"
# An existing identity is only reported (no entropy); a second identity has to be minted,
# so that start is the one that seeds from the file.
mkdir -p "$WORK/seed-id2"
printf '%s\n' "$DEV" >"$WORK/seed-id2/device-id"
$RUN "$TARGET" identity --identity-dir "$WORK/seed-id2" --state-dir "$WORK/seed-st" --urandom /dev/null \
    >"$WORK/seed2.out" 2>&1
check "entropy: the next start seeds from it without /dev/random" 0 "$?"
has "entropy: and says so" "$WORK/seed2.out" "seeded from the seed file"
$RUN "$TARGET" identity --identity-dir "$WORK/seed-id" --state-dir "$WORK/seed-st" --urandom /dev/null \
    >"$WORK/seed3.out" 2>&1
check "identity: an existing identity is reported without entropy" 0 "$?"
if grep -q '^entropy:' "$WORK/seed3.out"; then bad "identity: the report initialised entropy"; else ok "identity: the report never touches entropy"; fi

$RUN "$TARGET" identity --identity-dir "$ID" --state-dir "$ST" >"$WORK/identity.out" 2>&1
check "identity: key and certificate created" 0 "$?"
[ -s "$ID/https-key.pem" ] || die "identity wrote no private key"
[ -s "$ID/https-cert.pem" ] || die "identity wrote no certificate"
ls_modes=$(ls -l "$ID" | awk '/\.pem$/ {print $1}' | tr '\n' ' ')
printf '      permissions: %s\n' "$ls_modes"
case "$ls_modes" in
    *-rw-------*) ok "identity: files are 0600" ;;
    *) bad "identity: file permissions too open ($ls_modes)" ;;
esac
has "identity: fingerprint reported" "$WORK/identity.out" "sha256"

$RUN "$TARGET" cert-export --identity-dir "$ID" --to "$WORK/certs" >"$WORK/export.out" 2>&1
check "cert-export: exit 0" 0 "$?"
CERT="$WORK/certs/goheishamon-device-cert.pem"
[ -s "$CERT" ] || die "cert-export produced no file"
if command -v openssl >/dev/null 2>&1; then
    openssl x509 -in "$CERT" -noout -text >"$WORK/cert.txt" 2>&1
    check "cert-export: openssl parses the certificate" 0 "$?"
    has "cert: it is a pathlen-0 anchor" "$WORK/cert.txt" "CA:TRUE, pathlen:0"
    has "cert: it may sign certificates" "$WORK/cert.txt" "Certificate Sign"
else
    skipped "openssl not available: certificate inspection skipped"
fi

# --------------------------------------------------------------------------
# 2. KDF calibration on the emulated CPU
# --------------------------------------------------------------------------

if $RUN "$TARGET" kdf-bench --target-ms 100 >"$WORK/kdf.out" 2>&1; then
    iters=$(sed -n 's/.*iters=\([0-9]*\).*/\1/p' "$WORK/kdf.out" | head -1)
    ms=$(sed -n 's/sample_ms=\([0-9]*\).*/\1/p' "$WORK/kdf.out" | head -1)
    printf '      target build: iters=%s sample_ms=%s\n' "$iters" "$ms"
    "$HOST_BIN/goheishamon-manager" kdf-bench --target-ms 100 >"$WORK/kdf-host.out" 2>&1
    printf '      host build:   %s\n' "$(tr '\n' ' ' <"$WORK/kdf-host.out")"
    if [ -n "$iters" ] && [ "$iters" -gt 0 ]; then
        ok "kdf-bench: produced a usable iteration count"
    else
        bad "kdf-bench: no iteration count ($iters)"
    fi
else
    bad "kdf-bench: failed"
fi

# --------------------------------------------------------------------------
# 3. enrolment, then a live server that the host can talk TLS to
# --------------------------------------------------------------------------

"$PY" "$TESTS/mkbundle.py" --device "$DEV" --password "$PW" --keys 2 >"$WORK/good.bundle" ||
    die "cannot generate the enrollment bundle"
$RUN "$TARGET" enroll --identity-dir "$ID" --state-dir "$ST" --bundle "$WORK/good.bundle" \
    --kdf-iters 5000 >"$WORK/enroll.out" 2>&1
check "enroll: exit 0" 0 "$?"
has "enroll: keys imported" "$WORK/enroll.out" "keys=2"
has "enroll: state written" "$ST/state" "enrolled=1"
has "enroll: verifier stored" "$ST/state" "kdf=pbkdf2-sha256$"
hasnt_state=$(grep -c "$PW" "$ST/state" 2>/dev/null)
check "enroll: the password is not in the state file" 0 "$hasnt_state"

start() { # start TAG ARGS...: background, record the real pid
    tag=$1
    shift
    ( $RUN "$@" ) >>"$LOG" 2>&1 &
    pid=$!
    echo "$pid" >"$WORK/pid.$tag"
}

serve() { # serve TAG PORT EXTRA...
    tag=$1
    port=$2
    shift 2
    start "$tag" "$TARGET" serve --bind 127.0.0.1 --port "$port" \
        --identity-dir "$ID" --state-dir "$ST" --log-path "$WORK/manager.log" \
        --hostname goheishamon.local --kdf-iters 5000 "$@"
}

wait_ready() { # wait_ready PORT: true once TLS answers
    i=0
    while [ "$i" -lt 200 ]; do
        if "$PROBE" --host 127.0.0.1 --port "$1" --path /api/session --timeout-ms 300 \
            >/dev/null 2>&1; then
            return 0
        fi
        i=$((i + 1))
        sleep 0.1
    done
    return 1
}

p() { # p FILE ARGS...: host-side request against $PORT
    out=$1
    shift
    "$PROBE" --host 127.0.0.1 --port "$PORT" "$@" >"$out" 2>&1
    echo $?
}
status_of() { sed -n 's/.*status line: HTTP\/1.1 \([0-9]*\).*/\1/p' "$1" 2>/dev/null | head -1; }
cookie_of() { sed -n 's/.*ghm_session=\([0-9a-f]*\).*/\1/p' "$1" 2>/dev/null | head -1; }
csrf_of() { sed -n 's/.*"csrf":"\([0-9a-f]*\)".*/\1/p' "$1" 2>/dev/null | head -1; }

printf 'password=%s' "$PW" >"$WORK/login.body"

serve s "$PORT"
wait_ready "$PORT" || die "the MIPS build never became ready under qemu"
ok "serve: listening on $PORT"

# Pinning the exported certificate must succeed: this is the exact check an
# administrator performs when trusting the device over TLS.
rc=$("$PROBE" --host 127.0.0.1 --port "$PORT" --verify --ca "$CERT" \
    --sni goheishamon.local --path /api/session --timeout-ms 8000 2>&1)
check "tls: the pinned certificate verifies from the host" 0 "$?"
printf '      %s\n' "$rc"
"$PROBE" --host 127.0.0.1 --port "$PORT" --verify --ca "$CERT" \
    --sni wrong.example --path /api/session --timeout-ms 8000 >"$WORK/t-wrong.out" 2>&1
check "tls: a wrong hostname is refused" 5 "$?"

"$PROBE" --host 127.0.0.1 --port "$PORT" --max-version 1.2 --min-version 1.2 \
    --path /api/session --timeout-ms 8000 >/dev/null 2>&1
check "tls: TLS 1.2 is accepted" 0 "$?"
"$PROBE" --host 127.0.0.1 --port "$PORT" --min-version 1.3 --max-version 1.3 \
    --path /api/session --timeout-ms 8000 >"$WORK/tls13.out" 2>&1
check "tls: TLS 1.3 is refused (the library has no 1.3 server)" 4 "$?"

rc=$(p "$WORK/a0" --path /api/session)
CK=$(cookie_of "$WORK/a0")
CSRF=$(csrf_of "$WORK/a0")
sleep 0.4
rc=$(p "$WORK/a1" --method POST --path /api/login --header "Cookie: ghm_session=$CK" \
    --body "$WORK/login.body")
check "auth: login over the emulated server" 200 "$(status_of "$WORK/a1")"
CK2=$(cookie_of "$WORK/a1")
CSRF2=$(csrf_of "$WORK/a1")
[ -n "$CK2" ] && [ "$CSRF2" != "$CSRF" ] && ok "auth: the session token rotated" ||
    bad "auth: token rotation did not happen"

rc=$(p "$WORK/s1" --path /api/status --header "Cookie: ghm_session=$CK2")
check "status: served" 200 "$(status_of "$WORK/s1")"
has "status: device id from the M1 file" "$WORK/s1" "\"device_id\":\"$DEV\""
has "status: certificate fingerprint" "$WORK/s1" "cert_sha256"
# R04: /api/status no longer reports an SSH key file at all, and the check has to be the
# negative one: a MIPS build made from a tree that still had the key store would answer with
# ssh_key_count here.
hasnt "status: no key count is reported" "$WORK/s1" "ssh_key_count"
hasnt "status: no key file witness is reported" "$WORK/s1" "ssh_key_file_present"

printf 'password=wrong\n' >"$WORK/pwbad.body"
# A fresh anonymous session: signing in again on an already-authenticated session
# is 409 by design, so this has to be a cold session to test the credential path.
rc=$(p "$WORK/s2" --path /api/session)
CKW=$(cookie_of "$WORK/s2")
sleep 0.4
rc=$(p "$WORK/s3" --method POST --path /api/login --header "Cookie: ghm_session=$CKW" \
    --body "$WORK/pwbad.body")
check "auth: a wrong password is 401" 401 "$(status_of "$WORK/s3")"
rc=$(p "$WORK/s4" --method POST --path /api/login --header "Cookie: ghm_session=$CK2" \
    --body "$WORK/login.body")
check "auth: signing in on a signed-in session is 409" 409 "$(status_of "$WORK/s4")"

# Request-size limits, on the shipping binary. Fill the 16 KiB head buffer
# without terminating the head: any completion would exceed the limit. Send
# exactly one TLS record so an early 431/close cannot race a second client
# write or reset the connection with an unread second record.
"$PY" - >"$WORK/raw_bighead" <<'PYEOF' || die "cannot generate the header limit fixture"
import sys

prefix = b"GET /api/session HTTP/1.1\r\nHost: goheishamon.local\r\nX-Pad: "
sys.stdout.buffer.write(prefix.ljust(16 * 1024, b"x"))
PYEOF
rc=$(p "$WORK/big1" --raw "$WORK/raw_bighead" --timeout-ms 20000)
head_status=$(status_of "$WORK/big1")
check "http: an unterminated head at the size limit is 431" 431 "$head_status"
if [ "$head_status" != 431 ]; then
    printf '      header limit probe exit: %s\n' "$rc"
    tail -n 5 "$WORK/big1"
fi
# The body never has to exist: Content-Length alone is over the limit, and the
# server must refuse before reading it.
printf 'POST /api/login HTTP/1.1\r\nHost: goheishamon.local\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 70000\r\n\r\npassword=x\r\n' \
    >"$WORK/raw_bigcl"
rc=$(p "$WORK/big2" --raw "$WORK/raw_bigcl" --timeout-ms 20000)
check "http: an oversized declared body is 413" 413 "$(status_of "$WORK/big2")"

# Unimplemented milestones stay honest on the target build too.
# M4: the update view answers on the emulated target too, with the same fixed tokens.
rc=$(p "$WORK/n1" --path /api/update --header "Cookie: ghm_session=$CK2")
check "update: /api/update answers under qemu" 200 "$(status_of "$WORK/n1")"
grep -q '"update_phase":"none"' "$WORK/n1" && r=0 || r=1
check "update: the machine reports a durable phase" 0 "$r"

# Replacing the credential from the device console, against the running target
# build: the old password has to stop working without restarting the server.
"$PY" "$TESTS/mkbundle.py" --device "$DEV" --password 'Deck-Chair-Kettle-91' --keys 1 \
    >"$WORK/rep.bundle" || die "cannot generate the replacement bundle"
$RUN "$TARGET" enroll --identity-dir "$ID" --state-dir "$ST" --bundle "$WORK/rep.bundle" \
    --kdf-iters 5000 >"$WORK/rep1.out" 2>&1
if [ $? = 0 ]; then
    bad "replace: re-enrolment accepted without the flag"
else
    ok "replace: re-enrolment needs the explicit flag"
fi
$RUN "$TARGET" enroll --identity-dir "$ID" --state-dir "$ST" --bundle "$WORK/rep.bundle" \
    --confirm-replace --kdf-iters 5000 >"$WORK/rep2.out" 2>&1
check "replace: confirmed re-enrolment works on the target build" 0 "$?"
check "replace: the generation moved forward" 2 "$(sed -n 's/^generation=\([0-9]*\)$/\1/p' "$ST/state")"
grep -c 'Deck-Chair-Kettle-91\|Firmware-Update-77-Cat' "$ST/state" >"$WORK/rep.grep"
check "replace: no password in the state file" 0 "$(cat "$WORK/rep.grep")"
rc=$(p "$WORK/rp1" --path /api/session)
CKR=$(cookie_of "$WORK/rp1")
sleep 0.4
rc=$(p "$WORK/rp2" --method POST --path /api/login --header "Cookie: ghm_session=$CKR" \
    --body "$WORK/login.body")
check "replace: the destroyed password is refused by the running server" 401 "$(status_of "$WORK/rp2")"
printf 'password=Deck-Chair-Kettle-91' >"$WORK/login2.body"
rc=$(p "$WORK/rp3" --path /api/session)
CKR2=$(cookie_of "$WORK/rp3")
sleep 0.4
rc=$(p "$WORK/rp4" --method POST --path /api/login --header "Cookie: ghm_session=$CKR2" \
    --body "$WORK/login2.body")
check "replace: the new password is accepted by the running server" 200 "$(status_of "$WORK/rp4")"

pid=$(sed -n '1p' "$WORK/pid.s")
kill "$pid" 2>/dev/null
i=0
while [ "$i" -lt 40 ]; do
    kill -0 "$pid" 2>/dev/null || break
    i=$((i + 1))
    sleep 0.1
done
kill -9 "$pid" 2>/dev/null

# --------------------------------------------------------------------------
# 4. the privileged helper, driven from the host binary
# --------------------------------------------------------------------------

SOCK="$WORK/helper.sock"
start h "$TARGET" helper --socket "$SOCK" --allow-uid "$(id -u)" --dry-run \
    --max-connections 1
i=0
while [ "$i" -lt 100 ] && [ ! -S "$SOCK" ]; do
    i=$((i + 1))
    sleep 0.05
done
if [ ! -S "$SOCK" ]; then
    bad "helper: never created its socket"
else
    ok "helper: socket created by the target build"
    "$HOST_BIN/goheishamon-manager" helper-call --socket "$SOCK" --op restart-app \
        >"$WORK/helper1.out" 2>&1
    check "helper: an allowed operation from the host binary" 0 "$?"
    has "helper: the reply names the operation" "$WORK/helper1.out" "restart-app ok"
    has "helper: the dry run logged the fixed command" "$LOG" "dry-run"
    has "helper: the command is the audited init script" "$LOG" "/etc/init.d/goheishamon restart"
    # R04: the operation that used to be reachable here was `install-ssh-keys`, whose plan was
    # a fixed `/bin/cp` of the manager's key file onto the SSH server's. What the target binary
    # can show is that the verbs are gone from the operation table rather than refused inside it:
    # those wire names, and that program path, appeared nowhere else in the program, so their
    # absence is the removal. (The dropbear paths do still appear here and must: since v2.1.1 the
    # root-only `sshkey-confirm` verb writes the key file after a WPS press; no helper op names it.)
    for _word in install-ssh-keys start-ssh stop-ssh /bin/cp; do
        if grep -qF -- "$_word" "$TARGET"; then
            bad "the MIPS binary still carries $_word"
        else
            ok "the MIPS binary carries no $_word"
        fi
    done
    start h2 "$TARGET" helper --socket "$WORK/deny.sock" --allow-uid 65111 --dry-run \
        --max-connections 1
    i=0
    while [ "$i" -lt 100 ] && [ ! -S "$WORK/deny.sock" ]; do
        i=$((i + 1))
        sleep 0.05
    done
    "$HOST_BIN/goheishamon-manager" helper-call --socket "$WORK/deny.sock" --op restart-app \
        >"$WORK/helper2.out" 2>&1
    check "helper: a peer outside the allowlist is refused" 5 "$?"
    has "helper: the refusal is named" "$WORK/helper2.out" "uid-not-allowed"
fi
for tag in h h2; do
    [ -f "$WORK/pid.$tag" ] && kill "$(sed -n '1p' "$WORK/pid.$tag")" 2>/dev/null
done

# --------------------------------------------------------------------------
# 4b. v2.1.1: a root SSH key change, proposed and then confirmed, on the target build
# --------------------------------------------------------------------------
# run.sh drives the whole flow through the web. This proves the MIPS binary's file handling
# (no-follow opens, fchown/fchmod, fsync, renameat) under the target ABI, and the strace keeps it
# inside what Linux 3.14 offers.
SKR="$WORK/sk-run"
SKC="$WORK/sk-cand"
SKK="$WORK/sk-keys"
mkdir -m 700 "$SKR" "$SKC" "$SKK"
SK_KEY=$("$PY" -c '
import base64, struct
s = lambda b: struct.pack(">I", len(b)) + b
n = bytes([0, 0xC3]) + bytes([0xA5]) * 382 + b"\x07"
print("ssh-rsa " + base64.b64encode(s(b"ssh-rsa") + s(b"\x01\x00\x01") + s(n)).decode() + " mips@lab")
')
printf 'add %s\n' "$SK_KEY" >"$SKC/sshkey-candidate"
chmod 600 "$SKC/sshkey-candidate"
sk_mips() { # sk_mips [-strace] VERB ARGS...: the target binary on scratch paths
    _pre=
    if [ "$1" = -strace ]; then _pre=-strace; shift; fi
    _v=$1
    shift
    # shellcheck disable=SC2086  # $RUN and $_pre are empty or one word
    $RUN $_pre "$TARGET" "$_v" --dir "$SKR" --keys "$SKK/authorized_keys" --candidate-dir "$SKC" \
        --candidate-uid "$(id -u)" --group "$(id -g)" --dropbear-init none "$@"
}
sk_mips sshkey-request >>"$LOG" 2>&1
check "sshkey: the target build records a pending request" 0 "$?"
check "sshkey: the request is private" 600 "$(stat -c %a "$SKR/sshkey-request" 2>/dev/null)"
sk_mips sshkey-report >>"$LOG" 2>&1
check "sshkey: the target build publishes a report" 0 "$?"
check "sshkey: the report is group-readable only" 640 "$(stat -c %a "$SKR/sshkey-report" 2>/dev/null)"
has "sshkey: the report says pending" "$SKR/sshkey-report" "state=pending"
SK_CREATED=$(sed -n 's/^created_ms=//p' "$SKR/sshkey-request")
if [ -n "$RUN" ]; then
    sk_mips -strace sshkey-confirm --press-ms "$((SK_CREATED + 1))" >>"$LOG" 2>"$WORK/sk-strace.log"
else
    sk_mips sshkey-confirm --press-ms "$((SK_CREATED + 1))" >>"$LOG" 2>&1
fi
check "sshkey: a press inside the window confirms on the target build" 0 "$?"
check "sshkey: the key file holds exactly the key" "$SK_KEY" "$(cat "$SKK/authorized_keys" 2>/dev/null)"
check "sshkey: the key file is 0600" 600 "$(stat -c %a "$SKK/authorized_keys" 2>/dev/null)"
sk_mips sshkey-confirm --press-ms "$((SK_CREATED + 2))" >>"$LOG" 2>&1
check "sshkey: a second press finds nothing pending" 1 "$?"
if [ -n "$RUN" ]; then
    for bad_syscall in renameat2 openat2 statx getrandom; do
        if grep -qE "(^|[ =])$bad_syscall" "$WORK/sk-strace.log" 2>/dev/null; then
            bad "sshkey: confirm called $bad_syscall (Linux 3.14 may not have it)"
        else
            ok "sshkey: confirm makes no $bad_syscall call"
        fi
    done
    has "sshkey: confirm publishes by rename" "$WORK/sk-strace.log" "rename"
fi

# The web password request (pwreset.zig): the same file handling, on its own record.
PWR="$WORK/pw-run"
mkdir -m 700 "$PWR"
pw_mips() { # pw_mips VERB ARGS...
    _v=$1
    shift
    # shellcheck disable=SC2086  # $RUN is empty or one word
    $RUN "$TARGET" "$_v" --dir "$PWR" --group "$(id -g)" "$@"
}
pw_mips password-request >>"$LOG" 2>&1
check "password: the target build records a pending request" 0 "$?"
check "password: the request is private" 600 "$(stat -c %a "$PWR/password-request" 2>/dev/null)"
check "password: the report is group-readable only" 640 "$(stat -c %a "$PWR/password-report" 2>/dev/null)"
has "password: the report says pending" "$PWR/password-report" "state=pending"
pw_mips password-request >>"$LOG" 2>&1
check "password: a second request is refused" 1 "$?"
PW_CREATED=$(sed -n 's/^created_ms=//p' "$PWR/password-request")
pw_mips password-confirm --press-ms "$((PW_CREATED + 1))" >>"$LOG" 2>&1
check "password: a press inside the window confirms on the target build" 0 "$?"
has "password: the report says confirmed" "$PWR/password-report" "state=confirmed"
pw_mips password-confirm --press-ms "$((PW_CREATED + 2))" >>"$LOG" 2>&1
check "password: a second press finds nothing pending" 1 "$?"

# --------------------------------------------------------------------------
# 5. syscall audit: nothing a Linux 3.14 kernel lacks
# --------------------------------------------------------------------------

if [ -n "$RUN" ]; then
    PORT2=$((PORT + 2))
    $RUN -strace "$TARGET" serve --bind 127.0.0.1 --port "$PORT2" \
        --identity-dir "$ID" --state-dir "$ST" --log-path "$WORK/audit.log" \
        --hostname goheishamon.local --kdf-iters 5000 --max-connections 2 \
        >"$WORK/audit.out" 2>"$WORK/strace.log" &
    strace_pid=$!
    echo "$strace_pid" >"$WORK/pid.audit"
    i=0
    while [ "$i" -lt 200 ]; do
        "$PROBE" --host 127.0.0.1 --port "$PORT2" --path /api/session --timeout-ms 300 \
            >/dev/null 2>&1 && break
        i=$((i + 1))
        sleep 0.1
    done
    if [ "$i" -ge 200 ]; then
        bad "audit: the straced server never answered"
    else
        # The credential was replaced by the enrolment test above; this is the
        # current password, and the request also exercises the per-request state
        # refresh, which is what the audit needs to cover.
        "$PROBE" --host 127.0.0.1 --port "$PORT2" --method POST --path /api/login \
            --body "$WORK/login2.body" --timeout-ms 8000 >"$WORK/audit.login" 2>&1
        check "audit: a login served under -strace" 200 "$(status_of "$WORK/audit.login")"
        i=0
        while [ "$i" -lt 100 ]; do
            kill -0 "$strace_pid" 2>/dev/null || break
            i=$((i + 1))
            sleep 0.1
        done
        lines=$(wc -l <"$WORK/strace.log" 2>/dev/null || echo 0)
        printf '      strace lines: %s\n' "$lines"
        for bad_syscall in getrandom statx openat2 copy_file_range memfd_create renameat2; do
            if grep -qE "(^|[ =])$bad_syscall" "$WORK/strace.log" 2>/dev/null; then
                bad "audit: $bad_syscall was called (Linux 3.14 may not have it)"
            else
                ok "audit: no $bad_syscall"
            fi
        done
        if grep -q '/dev/random' "$WORK/strace.log" 2>/dev/null; then
            ok "audit: entropy comes from /dev/random"
        else
            bad "audit: /dev/random never opened"
        fi
        # R10 regression guard: the shipped binary must never seed from
        # /dev/urandom alone — on Linux 3.14 it returns uncredited PRNG output when
        # the pool is drained. The CLI default override once reintroduced it. Since
        # v2.1.1 /dev/urandom is mixed in next to the seed file or the credited
        # bytes, so the claim is the order: /dev/random is opened first, every time,
        # and a dead /dev/random with no seed file is a refusal (checked above).
        rnd_line=$(grep -n '/dev/random' "$WORK/strace.log" 2>/dev/null | head -1 | cut -d: -f1)
        urnd_line=$(grep -n '/dev/urandom' "$WORK/strace.log" 2>/dev/null | head -1 | cut -d: -f1)
        if [ -n "$urnd_line" ] && { [ -z "$rnd_line" ] || [ "$urnd_line" -lt "$rnd_line" ]; }; then
            bad "audit: /dev/urandom opened before /dev/random (R10: seed must be kernel-credited)"
        else
            ok "audit: /dev/urandom only ever follows /dev/random"
        fi
        if grep -qE 'socket|bind|listen' "$WORK/strace.log" 2>/dev/null; then
            ok "audit: the listener uses plain socket calls"
        else
            bad "audit: no socket calls found (did the server run at all?)"
        fi
        printf '      strace log: %s\n' "$WORK/strace.log"
    fi
else
    skipped "audit: -strace needs qemu, this run was native"
fi

# --------------------------------------------------------------------------
# Evidence for the docs: sizes of the shipping binary
# --------------------------------------------------------------------------

printf 'binary sizes:\n'
ls -l "$TARGET" | awk '{ printf "  %-10s %s\n", $5, $NF }'
if command -v upx >/dev/null 2>&1; then
    cp "$TARGET" "$WORK/upx-test"
    upx -q "$WORK/upx-test" >/dev/null 2>&1
    ls -l "$WORK/upx-test" | awk '{ printf "  %-10s %s (upx)\n", $5, $NF }'
else
    printf '  (upx not installed; no compressed measurement)\n'
fi

printf 'mips checks: %d passed, %d failed, %d skipped\n' "$pass" "$fail" "$skip"
[ "$fail" -eq 0 ]
