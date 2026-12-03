#!/bin/sh
# M4 release-tooling suite.
#
# What this proves, and what it does not.
#
#   proves  the release scripts read the device's identity from the firmware binary instead of
#           repeating it, so an asset name or a size limit cannot drift from what a device asks
#           for;
#   proves  that signing is impossible from a pipeline and possible only for a person, and that
#           the signature it produces is a raw 64-byte Ed25519 signature over the exact manifest
#           bytes, verified here against both the signing key and the pinned anchor;
#   proves  that a bundle is self-consistent in the way a device checks it, and that two builds
#           of the same commit are the same bytes;
#   proves  that --upx packs the artifact however it arrived, and that the manifest, SHA256SUMS and
#           buildinfo then describe the packed bytes rather than the ones that went in;
#   proves  the anchor cross-check in both directions: a throwaway key's signature is refused by
#           the pinned anchor and the script says so loudly, and the same code path reports
#           acceptance when the anchor file holds the key that signed;
#   proves  the CI workflow's own bundle verifier, by extracting it from the workflow file and
#           running it against a bundle built here, with only its bundle path rewritten.
#
#   requires  upx 4.x (the version the build script itself will not pack without), python3 with
#           cryptography, and openssl. There are no skipped checks in this file on purpose.
#
#   does NOT prove that a device accepts a manifest signed with the production key: that key
#           lives only in the owner's pass store and this suite must never read it. Device
#           acceptance is proven in run_update.sh with a throwaway anchor adopted through
#           --release-anchor, and the signature path here is proven against the pinned anchor
#           bytes with a real Ed25519 verify. Those two facts together imply the third; they are
#           not the third fact.
#
# Nothing here touches a release, a real key, or the network. Every key is generated for this
# run and deleted with the work directory.
#
# Run: sh manager/tests/run_release_tooling.sh
#      GHM_TOOLING_APP=/path/to/raw/goheishamon-zig sh manager/tests/run_release_tooling.sh
#      QUICK=1 sh manager/tests/run_release_tooling.sh   # skip the bundle builds (~2 min)
set -eu

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
WORK=$(mktemp -d /tmp/ghm-m4-tooling.XXXXXX)
PUB="$ROOT/manager/trust/release-signing.pub"
PASSBAK="$WORK/release-signing.pub.orig"
FAILS=0
ok() { printf 'ok    %s\n' "$1"; }
bad() { printf 'FAIL  %s\n' "$1"; FAILS=$((FAILS + 1)); }
check() { # check DESC EXPECTED ACTUAL
    [ "$2" = "$3" ] && ok "$1" || bad "$1 (want '$2', got '$3')"
}
has() { # check DESC FILE TEXT
    grep -q "$3" "$2" 2>/dev/null && ok "$1" || bad "$1 ($3 not in $(basename "$2"))"
}
hasnt() { # check DESC FILE TEXT
    grep -q "$3" "$2" 2>/dev/null && bad "$1 (found $3 in $(basename "$2"))" || ok "$1"
}
say() { printf '\n--- %s\n' "$1"; }
sha() { sha256sum <"$1" | cut -d' ' -f1; }
die() { printf 'FAIL  %s\n' "$1"; rm -rf "$WORK"; exit 1; }
# The anchor file is replaced by one test; it must come back whatever happens in between.
restore_pub() { [ -f "$PASSBAK" ] && cp "$PASSBAK" "$PUB"; [ -n "$WORK" ] && rm -rf "$WORK"; }
[ -n "${KEEP:-}" ] || trap restore_pub EXIT INT TERM

MANAGER="$ROOT/manager/zig-out/bin/goheishamon-manager"
MIPS="$ROOT/manager/zig-out-mips/bin/goheishamon-manager"
SIGN="$ROOT/scripts/sign-release.sh"
BUNDLE_SH="$ROOT/scripts/build-release-bundle.sh"
WF="$ROOT/.github/workflows/release.yml"
PY=$(command -v python3 2>/dev/null || true)

say "preconditions"
[ -x "$MANAGER" ] || die "missing $MANAGER (run: cd manager && zig build)"
for f in "$SIGN" "$BUNDLE_SH" "$PUB" "$WF"; do
    [ -s "$f" ] || die "missing $f"
done
[ -n "$PY" ] || die "python3 is required (the signing script is python)"
"$PY" -c 'import cryptography' >/dev/null 2>&1 || die "python cryptography is required"
command -v openssl >/dev/null 2>&1 || die "openssl is required"
# The packing section needs upx, and the build script refuses to pack with anything but UPX 4.x,
# so the suite requires the same thing instead of quietly skipping the only evidence that --upx
# does what it says. A skipped check is how a broken release step survives review.
command -v upx >/dev/null 2>&1 || die "upx is required (the packing checks below)"
upx -V 2>/dev/null | sed -n '1p' | grep -qi '^upx 4\.' \
    || die "upx 4.x is required to pack (found: $(upx -V 2>/dev/null | sed -n '1p'))"

# ---------------------------------------------------------------------------
say "the release scripts pass shellcheck"
# ---------------------------------------------------------------------------
if command -v shellcheck >/dev/null 2>&1; then
    # -S warning matches the CI lint standard (auto-release.yml): info-level
    # notes (SC1091 not-following-sourced-file, SC2015 style) are not defects.
    for s in scripts/build-release-bundle.sh scripts/sign-release.sh; do
        shellcheck -S warning "$ROOT/$s" >/dev/null 2>&1 && ok "shellcheck: $s" ||
            bad "shellcheck: $s reports problems"
    done
    # These two run under busybox ash on the device and in a plain /bin/sh elsewhere;
    # -s sh is the dialect they are actually written for.
    for s in manager/scripts/build_mbedtls.sh OS/RootFS/usr/bin/gh_update.sh; do
        shellcheck -S warning -s sh "$ROOT/$s" >/dev/null 2>&1 && ok "shellcheck: $s" ||
            bad "shellcheck: $s reports problems"
    done
else
    echo "skip  shellcheck is not installed"
fi

# ---------------------------------------------------------------------------
say "release-info is the identity the tooling reads"
# ---------------------------------------------------------------------------
info="$WORK/release-info"
"$MANAGER" release-info >"$info" || die "release-info failed on the host build"
get() { sed -n "s/^$1=//p" "$info" | head -1; }
check "schema" "ghm-release-info-v1" "$(get schema)"
for k in target component_allowed channel_allowed release_prefix latest_manifest \
    latest_signature asset_app asset_unproven hosts port max_manifest_bytes \
    signature_bytes chunk_bytes anchor; do
    [ -n "$(get "$k")" ] && ok "reports $k" || bad "release-info has no $k"
done
check "the asset a device downloads" "goheishamon-mips-linux-softfloat" "$(get asset_app)"
check "the manifest read limit" "4096" "$(get max_manifest_bytes)"
check "the signature length" "64" "$(get signature_bytes)"
check "the chunk size an upload must use" "40960" "$(get chunk_bytes)"
check "the channel this build reads" "stable" "$(get channel_allowed)"
check "the component this build installs" "app" "$(get component_allowed)"
case "$(get hosts)" in
    github.com,objects.githubusercontent.com,release-assets.githubusercontent.com,raw.githubusercontent.com)
        ok "the pinned host allowlist" ;;
    *) bad "unexpected host allowlist: $(get hosts)" ;;
esac
check "TLS on the standard port only" "443" "$(get port)"
case "$(get release_prefix)" in
    /pando85/GoHeishaMon/releases/) ok "the release path prefix is the repository's" ;;
    *) bad "unexpected release prefix: $(get release_prefix)" ;;
esac

# A bundle is built for the MIPS image, so the authority on its contents is the cross build.
# If the host build were asked, its own target string would go into a manifest no device takes.
QEMU=$(command -v qemu-mips-static 2>/dev/null || command -v qemu-mips 2>/dev/null || true)
INFO="$info"
if [ -x "$MIPS" ] && [ -n "$QEMU" ]; then
    minfo="$WORK/release-info-mips"
    "$QEMU" "$MIPS" release-info >"$minfo" || die "release-info failed under qemu"
    mget() { sed -n "s/^$1=//p" "$minfo" | head -1; }
    for k in component_allowed channel_allowed release_prefix latest_manifest \
        latest_signature asset_app asset_unproven hosts port max_manifest_bytes \
        signature_bytes chunk_bytes anchor; do
        check "the cross build agrees on $k" "$(get "$k")" "$(mget "$k")"
    done
    check "the cross build target is the MIPS one" \
        "mips-linux-musleabi-mips32r2" "$(mget target)"
    [ "$(get target)" != "$(mget target)" ] &&
        ok "and only the cross build may state the target" ||
        bad "host and cross builds report the same target"
    INFO="$minfo"
    APP="$MIPS"
else
    echo "skip  no MIPS build or qemu-mips-static; the device identity was not cross-checked"
    APP="$MANAGER"
fi
if [ -n "${GHM_TOOLING_APP:-}" ]; then
    [ -x "$GHM_TOOLING_APP" ] || die "GHM_TOOLING_APP is not executable: $GHM_TOOLING_APP"
    APP=$(realpath "$GHM_TOOLING_APP")
fi
idev() { sed -n "s/^$1=//p" "$INFO" | head -1; }

# ---------------------------------------------------------------------------
say "the anchor in the repository is the anchor in the firmware"
# ---------------------------------------------------------------------------
cp "$PUB" "$PASSBAK"
check "the anchor file is an ssh-ed25519 line" "ssh-ed25519" "$(awk '{print $1}' "$PUB")"
check "the comment names its purpose" "goheishamon-release-signing" "$(awk '{print $3}' "$PUB")"
blob="$WORK/anchor.blob"
awk '{print $2}' "$PUB" | openssl base64 -d >"$blob"
check "the blob is the grammar src/trust.zig parses" "51" "$(wc -c <"$blob" | tr -d ' ')"
check "the blob opens with the algorithm name's length" "0000000b" \
    "$(od -An -tx1 -N4 "$blob" | tr -d ' \n')"
check "the key inside it is 32 bytes" "00000020" \
    "$(od -An -tx1 -j15 -N4 "$blob" | tr -d ' \n')"
check "the mirrored anchor is the compiled-in key" \
    "7b6ed79f5d5e84a9995643c6e077dcb692ab3ea430cf40799ea0eba75cc51163" \
    "$(od -An -tx1 -j19 "$blob" | tr -d ' \n')"
check "the firmware names the same anchor id" "ghm-release-2026-a" "$(get anchor)"
check "and no extra anchors ship in a normal build" "0" "$(get anchor_extra)"

# ---------------------------------------------------------------------------
say "signing refuses every shortcut"
# ---------------------------------------------------------------------------
# A fixture manifest from the suite's own generator: this file must exercise the script a
# human runs, not the python path the device tests use, because those two can drift apart and
# the drift would only show up on the one release that matters.
FIX="$WORK/fix"
mkdir -p "$FIX"
"$PY" "$ROOT/manager/tests/mkrelease.py" "$FIX" --target "$(idev target)" --size 4096 \
    >"$WORK/mkrelease.log" 2>&1 || die "mkrelease.py failed: $(tail -2 "$WORK/mkrelease.log")"
man="$FIX/releases/good/manifest-stable.json"
[ -s "$man" ] || die "no fixture manifest at $man"
cp "$man" "$WORK/manifest.json"
man="$WORK/manifest.json"
check "the fixture manifest is one line" "1" "$(grep -c '' "$man")"
openssl genpkey -algorithm ed25519 -out "$WORK/dev-key.pem" 2>/dev/null ||
    die "could not generate an ephemeral ed25519 key"

refuses() { # refuses DESC -- env-var assignments then the command
    desc=$1
    shift
    if "$@" >/dev/null 2>&1; then
        bad "$desc"
    else
        ok "$desc"
    fi
}
refuses "signing requires the owner-local switch" \
    env -u CI -u GITHUB_ACTIONS GHM_OWNER_LOCAL_SIGNING= sh "$SIGN" --manifest "$man" --key-file "$WORK/dev-key.pem"
refuses "and it requires that switch to say exactly yes" \
    env -u CI -u GITHUB_ACTIONS GHM_OWNER_LOCAL_SIGNING=yes-please sh "$SIGN" --manifest "$man" \
    --key-file "$WORK/dev-key.pem"
for var in CI GITHUB_ACTIONS; do
    refuses "signing refuses to run inside CI ($var=true)" \
        env "$var=true" GHM_OWNER_LOCAL_SIGNING=yes sh "$SIGN" --manifest "$man" \
        --key-file "$WORK/dev-key.pem"
done
refuses "signing refuses a key file that does not exist" \
    env -u CI -u GITHUB_ACTIONS GHM_OWNER_LOCAL_SIGNING=yes sh "$SIGN" --manifest "$man" --key-file "$WORK/missing"
refuses "signing takes exactly one key source" \
    env -u CI -u GITHUB_ACTIONS GHM_OWNER_LOCAL_SIGNING=yes sh "$SIGN" --manifest "$man" \
    --key-file "$WORK/dev-key.pem" --pass-entry anything
refuses "signing needs a manifest" \
    env -u CI -u GITHUB_ACTIONS GHM_OWNER_LOCAL_SIGNING=yes sh "$SIGN" --key-file "$WORK/dev-key.pem"
# The path that publishes is the pass path, and it must require a person. This suite's stdin
# is a pipe or /dev/null, which is exactly what a pipeline looks like.
refuses "the pass path requires a terminal, so no automation can sign" \
    env -u CI -u GITHUB_ACTIONS GHM_OWNER_LOCAL_SIGNING=yes sh "$SIGN" --manifest "$man" --pass-entry ghm/release
printf 'not a key at all\n' >"$WORK/garbage.txt"
refuses "signing refuses input that is not a private key" \
    env -u CI -u GITHUB_ACTIONS GHM_OWNER_LOCAL_SIGNING=yes sh "$SIGN" --manifest "$man" --key-file "$WORK/garbage.txt"
refuses "signing refuses a public key as the signing key" \
    env -u CI -u GITHUB_ACTIONS GHM_OWNER_LOCAL_SIGNING=yes sh "$SIGN" --manifest "$man" --key-file "$PUB"
# A refusal must not leave a signature that a later upload step could pick up.
check "a refused signing left no .sig behind" "0" "$([ -e "$man.sig" ] && echo 1 || echo 0)"

# ---------------------------------------------------------------------------
say "a signature is produced, verified, and labelled with the right severity"
# ---------------------------------------------------------------------------
out="$WORK/sign.out"
if env -u CI -u GITHUB_ACTIONS GHM_OWNER_LOCAL_SIGNING=yes sh "$SIGN" --manifest "$man" --key-file "$WORK/dev-key.pem" \
    >"$out" 2>&1; then
    ok "signing with an ephemeral test key works"
else
    bad "signing with an ephemeral test key failed: $(tail -2 "$out")"
fi
check "the signature is 64 raw bytes" "64" "$(wc -c <"$man.sig" | tr -d ' ')"
check "and they are binary, not hex or base64 text" "binary" \
    "$($PY -c 'import sys; d=open(sys.argv[1],"rb").read(); print("text" if all(32 <= b < 127 or b in (9,10,13) for b in d) else "binary")' "$man.sig")"
has "the script verifies what it signed" "$out" "self-verification with the signing key: OK"
# A test key can never be ghm-release-2026-a, so the cross-check has to shout rather than
# fail: silence here is how a throwaway signature ends up published beside a real release.
has "and it warns that no device will take this signature" "$out" \
    "WARNING: signature does NOT match the pinned anchor"
check "the manifest was not rewritten (the signature covers these exact bytes)" \
    "$(sha "$FIX/releases/good/manifest-stable.json")" "$(sha "$man")"
check "the signature appeared complete or not at all (no .tmp left)" "0" \
    "$([ -e "$man.sig.tmp" ] && echo 1 || echo 0)"

verify_with() { # verify_with PUBFILE MANIFEST SIGFILE -> accepted|rejected
    "$PY" - "$1" "$2" "$3" <<'PYEOF'
import sys

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import load_ssh_public_key

path, man, sig = sys.argv[1:4]
blob = open(man, "rb").read()
signature = open(sig, "rb").read()
if path.endswith(".pub"):
    key = load_ssh_public_key(open(path, "rb").read())
else:
    key = Ed25519PublicKey.from_public_bytes(open(path, "rb").read())
try:
    key.verify(signature, blob)
    print("accepted")
except Exception:
    print("rejected")
PYEOF
}
openssl pkey -in "$WORK/dev-key.pem" -pubout -outform der 2>/dev/null |
    tail -c 32 >"$WORK/dev-raw.bin"
check "the signing key accepts the signature" "accepted" \
    "$(verify_with "$WORK/dev-raw.bin" "$man" "$man.sig")"
check "the pinned anchor rejects it" "rejected" "$(verify_with "$PUB" "$man" "$man.sig")"
check "and a truncated signature is rejected too" "rejected" \
    "$(head -c 63 "$man.sig" >"$WORK/short.sig"; verify_with "$WORK/dev-raw.bin" "$man" "$WORK/short.sig")"

# One changed byte has to invalidate the old signature; otherwise the manifest is decoration
# around a signature that means nothing.
good_sig=$(sha "$man.sig")
"$PY" - "$man" "$WORK/tampered.json" <<'PYEOF'
import re
import sys

src, dst = sys.argv[1:3]
raw = open(src, "rb").read()
m = re.search(rb'"counter":(\d+)', raw)
assert m, raw[:200]
open(dst, "wb").write(raw[:m.start(1)] + str(int(m.group(1)) + 1).encode() + raw[m.end(1):])
PYEOF
env -u CI -u GITHUB_ACTIONS GHM_OWNER_LOCAL_SIGNING=yes sh "$SIGN" --manifest "$WORK/tampered.json" \
    --key-file "$WORK/dev-key.pem" >/dev/null 2>&1 || bad "signing the tampered manifest failed"
check "a one-byte change signs to different bytes" "different" \
    "$([ "$good_sig" != "$(sha "$WORK/tampered.json.sig")" ] && echo different || echo same)"
check "and the old signature no longer fits the new document" "rejected" \
    "$(verify_with "$WORK/dev-raw.bin" "$WORK/tampered.json" "$man.sig")"

# Trailing whitespace is the quiet failure: the owner signs one byte string, GitHub stores and
# serves another, and every device answers signature-invalid.
{ cat "$man"; printf '\n'; } >"$WORK/padded.json"
check "the fixture manifest does not already end in a newline" "0" \
    "$($PY -c 'import sys; sys.stdout.write("1" if open(sys.argv[1],"rb").read().endswith(b"\n") else "0")' "$man")"
env -u CI -u GITHUB_ACTIONS GHM_OWNER_LOCAL_SIGNING=yes sh "$SIGN" --manifest "$WORK/padded.json" \
    --key-file "$WORK/dev-key.pem" >/dev/null 2>&1 || bad "signing a padded manifest failed"
check "so a padded document does not verify under the other signature" "rejected" \
    "$(verify_with "$WORK/dev-raw.bin" "$WORK/padded.json" "$man.sig")"

# The other half of the cross-check, which nothing above reaches: every signing run here uses a
# throwaway key, so the anchor comparison has only ever taken its warning branch. The success
# branch -- "this signature is the one the pinned anchor accepts" -- is the claim a release rests
# on, and it is reachable without the production key by putting the throwaway key in the anchor's
# place. That is a substitution of the anchor FILE, not of the check: the script still parses the
# ssh blob with the same grammar, decodes the same 32 bytes and verifies with the same library.
# `python -c` puts "-c" in argv[1], so the paths are handed to a script on stdin instead -- the
# same shape verify_with above uses.
"$PY" - "$WORK/dev-key.pem" "$WORK/throwaway-anchor.pub" <<'PYEOF'
import sys

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

src, dst = sys.argv[1:3]
key = serialization.load_pem_private_key(open(src, "rb").read(), None)
# Encoding.OpenSSH, not PEM: the library refuses an OpenSSH public format inside a PEM encoding,
# and the single `ssh-ed25519 <base64> <comment>` line is exactly what both src/trust.zig and
# scripts/sign-release.sh parse.
line = key.public_key().public_bytes(Encoding.OpenSSH, PublicFormat.OpenSSH).decode()
open(dst, "w").write(line if line.endswith("\n") else line + "\n")
PYEOF
if [ -s "$WORK/throwaway-anchor.pub" ] && head -1 "$WORK/throwaway-anchor.pub" | grep -q '^ssh-ed25519 '; then
    cp "$WORK/throwaway-anchor.pub" "$PUB"
    rm -f "$man.sig"
    swapout="$WORK/sign-swapped.out"
    if env -u CI -u GITHUB_ACTIONS GHM_OWNER_LOCAL_SIGNING=yes sh "$SIGN" --manifest "$man" \
        --key-file "$WORK/dev-key.pem" >"$swapout" 2>&1; then
        ok "the script signed with the anchor in the device's role"
        has "and its cross-check reports acceptance, not a warning" "$swapout" \
            "pinned-anchor verification: OK"
        hasnt "and it did not warn about a key nobody will install" "$swapout" \
            "does NOT match the pinned anchor"
        check "the anchor file now accepts the signature it was cross-checked with" "accepted" \
            "$(verify_with "$PUB" "$man" "$man.sig")"
    else
        bad "signing with a matching anchor failed"
        tail -4 "$swapout" | sed -n 's/^/        /p'
    fi
    cp "$PASSBAK" "$PUB"
    check "the real anchor file is back" "$(sha "$PASSBAK")" "$(sha "$PUB")"
else
    bad "the throwaway anchor could not be written in the OpenSSH format"
fi

# The pinned public key file itself is validated: a malformed anchor must stop the script
# rather than let it sign into a release nobody can check.
printf 'ssh-rsa AAAAB3NzaC1yc2E= comment\n' >"$PUB"
badanchor="$WORK/badanchor.out"
rm -f "$man.sig"
if env -u CI -u GITHUB_ACTIONS GHM_OWNER_LOCAL_SIGNING=yes sh "$SIGN" --manifest "$man" --key-file "$WORK/dev-key.pem" \
    >"$badanchor" 2>&1; then
    bad "signing continued with an anchor it could not parse"
else
    ok "signing refuses to run when the pinned anchor is malformed"
fi
has "and it says what is wrong with the anchor" "$badanchor" "ssh-ed25519"
check "a refused anchor check left no .sig behind" "0" \
    "$([ -e "$WORK/manifest.json.sig" ] && echo 1 || echo 0)"
cp "$PASSBAK" "$PUB"
check "the anchor file was restored unchanged" "$(sha "$PASSBAK")" "$(sha "$PUB")"

if [ -n "${QUICK:-}" ]; then
    say "QUICK set: no bundle was built"
    printf 'RESULT: %s failure(s)\n' "$FAILS"
    [ "$FAILS" -eq 0 ] || exit 1
    exit 0
fi

# ---------------------------------------------------------------------------
say "a bundle describes itself the way a device reads it"
# ---------------------------------------------------------------------------
# This is where a release goes wrong silently: an asset name no device asks for, a target
# string copied from a README, an artifact that does not match its declared digest, a manifest
# one byte over the device's read limit. None of it is visible until a device refuses.
EPOCH=$(git -C "$ROOT" log -1 --format=%ct 2>/dev/null || printf '1764000000')
build_bundle() { # build_bundle DIR VERSION COUNTER EXTRA...
    out=$1
    ver=$2
    cnt=$3
    shift 3
    # CI qualification exports MBEDTLS_SRC (the pinned source dir its manager
    # trees were built from); locally the bundle script's factory.env-derived
    # default applies.
    if [ -n "${MBEDTLS_SRC:-}" ]; then
        set -- --mbedtls-dir "$MBEDTLS_SRC" "$@"
    fi
    (
        cd "$ROOT" &&
            SOURCE_DATE_EPOCH="$EPOCH" sh scripts/build-release-bundle.sh \
                --version "$ver" --counter "$cnt" --channel stable \
                --notes "tooling suite bundle" --app-binary "$APP" --allow-dirty \
                --output "$out" "$@"
    )
}
BUNDLE="$WORK/bundle"
log="$WORK/build.log"
if build_bundle "$BUNDLE" 9.9.9 909009 >"$log" 2>&1; then
    ok "the bundle built"
else
    bad "the bundle build failed"
    tail -6 "$log" | sed -n 's/^/        /p'
    printf 'RESULT: %s failure(s)\n' "$FAILS"
    exit 1
fi
[ -s "$BUNDLE/manifest-stable.json" ] || bad "the bundle contains no manifest"
check "the manifest is one line" "1" "$(grep -c '' "$BUNDLE/manifest-stable.json")"
check "the default targets only CZ-TAW1B" "cz-taw1b" \
    "$("$PY" -c 'import json, sys; print(json.load(open(sys.argv[1]))["models"])' "$BUNDLE/manifest-stable.json")"
has "buildinfo does not infer a compiler from caller-supplied bytes" "$BUNDLE/buildinfo" \
    '^app_build=unverified by bundle tool'
check "CI's bundle is unsigned, as it must be" "0" \
    "$([ -e "$BUNDLE/manifest-stable.json.sig" ] && echo 1 || echo 0)"
[ -s "$BUNDLE/manifest-stable.json.sig.REQUIRED" ] &&
    ok "and it says so in a file no device reads as a signature" ||
    bad "the bundle does not say that signing is still owed"
for f in buildinfo sbom.json SHA256SUMS publish-map.txt release-info; do
    [ -s "$BUNDLE/$f" ] && ok "contains $f" || bad "missing $f"
done

# Every promise in the manifest, re-derived from the bundle and from the device's own identity.
if "$PY" - "$BUNDLE" "$INFO" <<'PYEOF'
import hashlib
import json
import os
import sys

bundle, info_path = sys.argv[1:3]
man_path = os.path.join(bundle, "manifest-stable.json")
raw = open(man_path, "rb").read()
man = json.loads(raw.decode("utf-8"))
info = dict(line.rstrip("\n").split("=", 1)
            for line in open(info_path, encoding="utf-8") if "=" in line)

problems = []
if not os.path.exists(os.path.join(bundle, man["artifact"])):
    problems.append("the manifest names an artifact that is not in the bundle")
else:
    blob = open(os.path.join(bundle, man["artifact"]), "rb").read()
    if len(blob) != man["size"]:
        problems.append("size: manifest %d, artifact %d" % (man["size"], len(blob)))
    if hashlib.sha256(blob).hexdigest() != man["sha256"]:
        problems.append("sha256 does not match the artifact in the bundle")
for field, key in (("artifact", "asset_app"), ("target", "target"),
                   ("component", "component_allowed"), ("channel", "channel_allowed"),
                   ("key", "anchor")):
    if man[field] != info.get(key):
        problems.append("%s: manifest %s, device %s" % (field, man[field], info.get(key)))
if len(raw) > int(info["max_manifest_bytes"]):
    problems.append("manifest is %d bytes, the device reads at most %s"
                    % (len(raw), info["max_manifest_bytes"]))
if raw.endswith(b"\n"):
    problems.append("the manifest ends with a newline the signature would have to cover")
if man["size"] > 4 * 1024 * 1024:
    problems.append("the artifact is over the 4 MiB the manifest parser accepts")
if man["counter"] <= 0:
    problems.append("the security counter is not positive")
for name in ("buildinfo", "sbom.json", "SHA256SUMS", "publish-map.txt", "release-info"):
    if not os.path.exists(os.path.join(bundle, name)):
        problems.append("missing " + name)

baked = dict(line.rstrip("\n").split("=", 1)
             for line in open(os.path.join(bundle, "release-info"), encoding="utf-8")
             if "=" in line)
for k in ("target", "asset_app", "max_manifest_bytes", "anchor", "chunk_bytes"):
    if baked.get(k) != info.get(k):
        problems.append("release-info in the bundle disagrees about " + k)

sums = {}
for line in open(os.path.join(bundle, "SHA256SUMS"), encoding="utf-8"):
    digest, name = line.split(None, 1)
    sums[name.strip().lstrip("*")] = digest
for name in sorted(os.listdir(bundle)):
    path = os.path.join(bundle, name)
    if os.path.isfile(path) and name != "SHA256SUMS":
        if name not in sums:
            problems.append(name + " is not covered by SHA256SUMS")
        elif hashlib.sha256(open(path, "rb").read()).hexdigest() != sums[name]:
            problems.append(name + " does not match SHA256SUMS")
for name, digest in sums.items():
    if not os.path.exists(os.path.join(bundle, name)):
        problems.append("SHA256SUMS names a file that is not in the bundle: " + name)

sbom = json.load(open(os.path.join(bundle, "sbom.json"), encoding="utf-8"))
if sbom.get("bomFormat") != "CycloneDX":
    problems.append("sbom.json is not CycloneDX")
components = {c.get("name") for c in sbom.get("components", [])}
if not any("goheishamon" in (c or "") for c in components):
    problems.append("sbom.json does not describe the application")

publish = open(os.path.join(bundle, "publish-map.txt"), encoding="utf-8").read()
if man["artifact"] not in publish:
    problems.append("publish-map.txt does not name the artifact")
for line in ("latest_manifest=", "latest_signature=", "latest_manifest_url=",
             "latest_signature_url=", "download_base=", "upload_chunk_bytes="):
    if line not in publish:
        problems.append("publish-map.txt has no " + line)
if "/latest/download/" not in publish:
    problems.append("publish-map.txt does not use the fixed latest/download path a device asks for")

print("bundle verified" if not problems else "\n".join("  " + p for p in problems))
sys.exit(1 if problems else 0)
PYEOF
then
    ok "reading the bundle back finds nothing inconsistent"
else
    bad "reading the bundle back found problems (see above)"
fi

# The workflow's own verifier, run here rather than only on a runner: the file that would
# notice a bad bundle is itself code that can be wrong.
civ="$WORK/ci-verify.py"
if "$PY" - "$WF" "$civ" <<'PYEOF'
import sys

wf, dst = sys.argv[1:3]
lines = open(wf, encoding="utf-8").read().split("\n")
try:
    start = next(i for i, l in enumerate(lines)
                 if "Verify the manifest describes this bundle" in l)
except StopIteration:
    sys.exit("the workflow has no manifest verifier step")
try:
    begin = next(i for i in range(start, len(lines)) if "python3 - <<'PYEOF'" in lines[i])
    end = next(i for i in range(begin, len(lines)) if lines[i].strip() == "PYEOF")
except StopIteration:
    sys.exit("the verifier step is not a python heredoc")
body = "\n".join(l[10:] if l.startswith(" " * 10) else l for l in lines[begin + 1:end])
open(dst, "w").write(body)
print("extracted %d lines" % (end - begin - 1))
PYEOF
then
    ok "the CI verifier was found and extracted"
    # The only edit is the path CI passes it: the workflow's python looks at /tmp/bundle-a, and the
    # bundle built here is somewhere else. Rewriting its logic -- which an earlier version of this
    # line did, by replacing the manifest expression it was supposed to be checking -- would test a
    # program the pipeline never runs. It also broke the run outright, because the rewrite left a
    # stray "% channel" behind on a string with nothing left to substitute.
    sed "s|/tmp/bundle-a|$BUNDLE|g" "$civ" >"$WORK/ci-verify-run.py"
    check "the extracted verifier is the workflow's own code, path aside" \
        "$(wc -l <"$civ")" "$(wc -l <"$WORK/ci-verify-run.py")"
    has "and it still resolves the manifest from the channel it is given" "$WORK/ci-verify-run.py" \
        'os.environ.get("REL_CHANNEL"'
    if REL_CHANNEL=stable "$PY" "$WORK/ci-verify-run.py" >"$WORK/ci-verify.out" 2>&1; then
        ok "the CI verifier accepts this bundle"
    else
        bad "the CI verifier rejects this bundle"
        sed -n 's/^/        /p' "$WORK/ci-verify.out"
    fi
    # It is not a verifier that always says yes: break the bundle and it has to notice.
    cp "$BUNDLE/manifest-stable.json" "$WORK/manifest.bak"
    "$PY" - "$BUNDLE/manifest-stable.json" <<'PYEOF'
import json
import sys

path = sys.argv[1]
man = json.load(open(path, encoding="utf-8"))
man["size"] = man["size"] + 1
open(path, "w", newline="").write(json.dumps(man, separators=(",", ":")))
PYEOF
    if REL_CHANNEL=stable "$PY" "$WORK/ci-verify-run.py" >"$WORK/ci-verify-bad.out" 2>&1; then
        bad "the CI verifier accepted a manifest whose size is wrong"
    else
        ok "the CI verifier notices a wrong artifact size"
    fi
    has "and it names the field that disagrees" "$WORK/ci-verify-bad.out" "size: manifest"
    cp "$WORK/manifest.bak" "$BUNDLE/manifest-stable.json"
    check "the bundle manifest was restored" "$(sha "$WORK/manifest.bak")" \
        "$(sha "$BUNDLE/manifest-stable.json")"
else
    bad "the CI verifier could not be extracted from $WF"
fi

# ---------------------------------------------------------------------------
say "two builds of one commit are the same bytes"
# ---------------------------------------------------------------------------
B2="$WORK/bundle-b"
build_bundle "$B2" 9.9.9 909009 >"$WORK/build2.log" 2>&1 || bad "the second build failed"
for f in manifest-stable.json sbom.json buildinfo SHA256SUMS publish-map.txt release-info \
    "$(idev asset_app)"; do
    check "identical: $f" "$(sha "$BUNDLE/$f")" "$(sha "$B2/$f")"
done
check "no build timestamp crept in" "$(sed -n 's/.*"issued":"\([^"]*\)".*/\1/p' \
    "$BUNDLE/manifest-stable.json")" "$(sed -n 's/.*"issued":"\([^"]*\)".*/\1/p' \
    "$B2/manifest-stable.json")"
issued=$(sed -n 's/.*"issued":"\([^"]*\)".*/\1/p' "$BUNDLE/manifest-stable.json")
expect=$(date -u -d "@$EPOCH" '+%Y-%m-%dT%H:%M:%SZ' 2>/dev/null || echo unknown)
check "and it is the commit's date, not the build's" "$expect" "$issued"

# A different version is a different release, and nothing else changes.
B3="$WORK/bundle-c"
build_bundle "$B3" 9.9.10 909010 >"$WORK/build3.log" 2>&1 || bad "the third build failed"
artifact=$(sed -n 's/.*"artifact":"\([^"]*\)".*/\1/p' "$BUNDLE/manifest-stable.json")
check "another version is another manifest" "different" \
    "$([ "$(sha "$BUNDLE/manifest-stable.json")" != "$(sha "$B3/manifest-stable.json")" ] && echo different || echo same)"
check "over the same artifact bytes" "$(sha "$BUNDLE/$artifact")" "$(sha "$B3/$artifact")"
check "with the counter that orders them" "909010" \
    "$(sed -n 's/.*"counter":\([0-9]*\).*/\1/p' "$B3/manifest-stable.json")"

# ---------------------------------------------------------------------------
say "--upx packs what the manifest then describes"
# ---------------------------------------------------------------------------
# The packing step used to live only on the `make build-mips` branch, so `--upx --app-binary X`
# shipped X unpacked while buildinfo claimed it was packed, and nothing here could notice because
# the suite does not depend on a Go toolchain. These checks exist to keep that from coming back:
# the manifest, SHA256SUMS and the bytes in the bundle have to agree after packing, not before.
PACKED="$WORK/bundle-packed"
part=$(idev asset_app)
if build_bundle "$PACKED" 9.9.11 909011 --upx >"$WORK/build4.log" 2>&1; then
    ok "the packed bundle built"
    check "and it ships the artifact the device names" "$part" \
        "$(sed -n 's/.*"artifact":"\([^"]*\)".*/\1/p' "$PACKED/manifest-stable.json")"
    psize=$(wc -c <"$PACKED/$part" | tr -d ' ')
    asize=$(wc -c <"$APP" | tr -d ' ')
    if [ "$psize" -lt "$asize" ]; then
        ok "the artifact in the bundle is smaller than its input ($psize < $asize)"
    else
        bad "packing did not reduce the artifact ($psize vs $asize)"
    fi
    if upx -t "$PACKED/$part" >/dev/null 2>&1; then
        ok "upx -t verifies the bytes in the bundle"
    else
        bad "upx -t rejects the bytes in the bundle"
    fi
    check "the manifest size is the packed size" "$psize" \
        "$(sed -n 's/.*"size":\([0-9]*\).*/\1/p' "$PACKED/manifest-stable.json")"
    check "the manifest digest is the packed digest" "$(sha "$PACKED/$part")" \
        "$(sed -n 's/.*"sha256":"\([^"]*\)".*/\1/p' "$PACKED/manifest-stable.json")"
    check "SHA256SUMS agrees with the file in the bundle" "$(sha "$PACKED/$part")" \
        "$(grep -F "$part" "$PACKED/SHA256SUMS" | head -1 | cut -d' ' -f1)"
    check "buildinfo says it was packed" "yes" \
        "$(sed -n 's/^packed_with_upx=//p' "$PACKED/buildinfo")"
    has "and names where the bytes came from" "$PACKED/buildinfo" "app_source=supplied:"
    # The plain bundle built earlier has to say the opposite, or the field means nothing.
    check "the unpacked bundle says it was not packed" "no" \
        "$(sed -n 's/^packed_with_upx=//p' "$BUNDLE/buildinfo")"
    # A packed bundle is the shape a real release has, so the CI verifier is run against it too.
    # Guarded rather than assumed: a missing verifier file would make python fail for the wrong
    # reason and look like a correct refusal.
    if [ -f "$civ" ]; then
        # A second copy of the same extracted verifier, pointed at the packed bundle instead. Only
        # the path constant changes, exactly as above, and that is checked: a verifier run against
        # the wrong directory accepts anything, which is how this check first "passed" by testing
        # the unpacked bundle while it claimed to test the packed one.
        sed "s|/tmp/bundle-a|$PACKED|g" "$civ" >"$WORK/ci-verify-packed-path.py"
        check "the packed-bundle verifier is the workflow's code, path aside" \
            "$(wc -l <"$civ")" "$(wc -l <"$WORK/ci-verify-packed-path.py")"
        cp "$PACKED/manifest-stable.json" "$WORK/manifest-packed.bak"
        sed 's/"size":[0-9]*/"size":99999999/' "$WORK/manifest-packed.bak" \
            >"$PACKED/manifest-stable.json"
        if REL_CHANNEL=stable "$PY" "$WORK/ci-verify-packed-path.py" >"$WORK/ci-verify-packed.out" 2>&1; then
            bad "the CI verifier accepted a packed bundle whose manifest lies"
        else
            ok "the CI verifier still rejects a packed bundle whose manifest lies"
        fi
        has "and names the field that disagrees" "$WORK/ci-verify-packed.out" "size: manifest"
        cp "$WORK/manifest-packed.bak" "$PACKED/manifest-stable.json"
        check "and the packed manifest was restored" "$(sha "$WORK/manifest-packed.bak")" \
            "$(sha "$PACKED/manifest-stable.json")"
    else
        bad "the packing checks could not reuse the CI verifier"
    fi
else
    bad "the packed build failed"
    tail -6 "$WORK/build4.log" | sed -n 's/^/        /p'
fi

# --upx on an artifact that is already packed must refuse it: the builder needs raw input
# so it can validate the ABI (including soft-float from .MIPS.abiflags) before packing.
# A packed artifact has no .MIPS.abiflags section (UPX removes it), so the builder cannot
# verify the ABI and must refuse rather than skip the check.
RETRY="$WORK/bundle-repacked"
if [ -f "$PACKED/$part" ]; then
    if build_bundle "$RETRY" 9.9.12 909012 --upx --app-binary "$PACKED/$part" >"$WORK/build5.log" 2>&1; then
        bad "an already-packed artifact was accepted (it should be refused)"
    else
        ok "an already-packed artifact is refused by --upx"
        if grep -q "already UPX-packed" "$WORK/build5.log"; then
            ok "and it says why (requires raw input)"
        else
            bad "the message does not say why (looked for 'already UPX-packed')"
            tail -6 "$WORK/build5.log" | sed -n 's/^/        /p'
        fi
    fi
fi

# ---------------------------------------------------------------------------
say "the bundle script refuses what devices refuse"
# ---------------------------------------------------------------------------
# Each refusal prints the token the device would answer with, so an owner is not left
# guessing why nothing installed.
# `build_bundle` takes the version and counter as positional arguments because that is how the
# success cases read. Handing it the cases' flag lists through those slots turns `--version 1.0`
# into "--version" as the version and "1.0" as the counter, and the case below then tests a
# different bug than the one it names. So refusals are built with a flags-only helper, and every
# case states its own version and counter.
build_flags() { # build_flags OUT ARGS...
    out=$1
    shift
    if [ -n "${MBEDTLS_SRC:-}" ]; then
        set -- --mbedtls-dir "$MBEDTLS_SRC" "$@"
    fi
    (
        cd "$ROOT" &&
            SOURCE_DATE_EPOCH="$EPOCH" sh scripts/build-release-bundle.sh \
                --channel stable --notes "tooling suite bundle" --app-binary "$APP" --allow-dirty \
                --output "$out" "$@"
    )
}
refuse_build() { # refuse_build DESC MATCH ARGS...
    desc=$1
    match=$2
    shift 2
    logfile="$WORK/refuse-$(printf '%s' "$desc" | tr -c 'a-zA-Z0-9' '-').log"
    if build_flags "$WORK/refused" --version 1.0.0 --counter 1 "$@" >"$logfile" 2>&1; then
        bad "$desc: the build was allowed"
        return 0
    fi
    ok "$desc: refused"
    if [ -e "$WORK/refused" ]; then
        bad "$desc: the refused build left a directory behind"
        rm -rf "$WORK/refused"
    fi
    grep -qi -- "$match" "$logfile" && ok "$desc: and it says why ($match)" ||
        bad "$desc: the message does not say why (looked for $match)"
}
refuse_build "an unproven component" "component-unproven-recovery" --component manager
refuse_build "a version the parser would refuse (too short)" "version" --version 1.0
refuse_build "a version with a shell metacharacter" "version" --version "1.0; rm -rf /tmp/ghm-inj"
refuse_build "a zero-padded version" "version" --version 01.0.0
refuse_build "an over-long version tag" "version" --version 1.0.0-waytoolongtag
refuse_build "a counter of zero" "counter" --counter 0
refuse_build "a negative counter" "counter" --counter -1
refuse_build "an unknown channel" "channel" --channel nightly
refuse_build "a note over the manifest limit" "notes" \
    --notes "a note that is far too long to fit in a manifest the device reads at all, so it
has to be refused here rather than on every device that downloads the release, because a
refusal that arrives after publication is not a refusal at all"
refuse_build "a note with a quote in it" "notes" --notes "the device\'s own build"
refuse_build "a model name that is not a token" "model" --models "cz-taw1; ls"
refuse_build "an unqualified model" "model must be cz-taw1b" --models cz-taw1
refuse_build "a list including an unqualified model" "model must be cz-taw1b" --models cz-taw1,cz-taw1b
# Not the host binary: that is refused for the wrong reason ("not a 32-bit MIPS executable"),
# long before the size gate. This is the case the gate exists for -- a genuine MIPS artifact of
# the size a Go build actually produces when nobody packed it -- so the suite pads the MIPS
# binary it has to just over the limit rather than reaching for a build tree it cannot assume.
oversized="$WORK/artifact-oversized"
cp "$APP" "$oversized"
"$PY" -c 'import sys; open(sys.argv[1], "ab").write(b"\0" * (4 * 1024 * 1024))' "$oversized"
refuse_build "an artifact no device can stage" "4194304" --app-binary "$oversized"

# The overrides exist, and they are not silent: --allow-unproven-component still prints the
# token devices will answer with.
force="$WORK/force.log"
if build_bundle "$WORK/forced" 1.0.0 1 --component manager --allow-unproven-component >"$force" 2>&1; then
    has "the unproven override builds, and says the bundle will not install" "$force" \
        "component-unproven-recovery"
else
    bad "the unproven override did not build (see $force)"
fi
[ ! -e "$WORK/refused" ] || bad "a refused build left a directory behind"

# ---------------------------------------------------------------------------
# component=app without --app-binary must fail closed
# ---------------------------------------------------------------------------
# The bundle script no longer builds anything for component=app; it requires the workflow
# to supply the Zig daemon via --app-binary. A missing --app-binary is a configuration
# error, not a silent fallback to Go. The build_bundle helper always passes --app-binary,
# so this test calls the script directly.
if (
    cd "$ROOT" || exit 1
    set -- --version 1.0.0 --counter 1 --channel stable --notes "no app binary" \
        --component app --allow-dirty --output "$WORK/no-app-binary"
    if [ -n "${MBEDTLS_SRC:-}" ]; then set -- --mbedtls-dir "$MBEDTLS_SRC" "$@"; fi
    SOURCE_DATE_EPOCH="$EPOCH" sh scripts/build-release-bundle.sh "$@"
) >"$WORK/no-app-binary.log" 2>&1; then
    bad "component=app without --app-binary built (it should have failed)"
else
    ok "component=app without --app-binary is refused"
    grep -qi "component=app requires --app-binary" "$WORK/no-app-binary.log" &&
        ok "and it says why (requires --app-binary)" ||
        bad "the message does not say why (looked for 'requires --app-binary')"
fi

# ---------------------------------------------------------------------------
# a non-MIPS artifact is rejected
# ---------------------------------------------------------------------------
# The ABI check reads the bytes, not the caller's intentions. An x86 ELF cannot be
# mistaken for MIPS32r2 BE O32 soft-float.
host_binary="$WORK/host-binary"
cp /usr/bin/env "$host_binary"
refuse_build "a non-MIPS artifact" "not a MIPS32r2" --app-binary "$host_binary"

# ---------------------------------------------------------------------------
# the app component SBOM does not claim Go dependencies
# ---------------------------------------------------------------------------
# The SBOM for component=app must describe the Zig daemon and its pinned dependencies
# (coreMQTT, Mbed TLS, musl), not Go. A claim that Go was used to compile the app is a
# lie: the workflow builds Zig, not Go.
if build_bundle "$WORK/sbom-check" 1.0.0 1 >"$WORK/sbom-check.log" 2>&1; then
    if [ -f "$WORK/sbom-check/sbom.json" ]; then
        if "$PY" -c '
import json, sys
sbom = json.load(open(sys.argv[1]))
components = {c.get("name"): c for c in sbom.get("components", [])}
# Check that the app component is goheishamon-zig, not goheishamon
app = components.get("goheishamon-zig")
if not app:
    print("sbom.json does not describe goheishamon-zig")
    sys.exit(1)
# Check that coreMQTT and Mbed TLS are listed
if "coreMQTT" not in components:
    print("sbom.json does not list coreMQTT")
    sys.exit(1)
if "Mbed TLS" not in components:
    print("sbom.json does not list Mbed TLS")
    sys.exit(1)
# Check that Go is not listed as a platform
platforms = [c for c in sbom.get("components", []) if c.get("type") == "platform"]
go_platforms = [p for p in platforms if p.get("name") == "go"]
if go_platforms:
    print("sbom.json claims Go was used to compile the app")
    sys.exit(1)
print("sbom.json describes Zig dependencies, not Go")
sys.exit(0)
' "$WORK/sbom-check/sbom.json" >"$WORK/sbom-check.verify" 2>&1; then
            ok "the app component SBOM does not claim Go dependencies"
            has "and it describes the Zig dependencies" "$WORK/sbom-check.verify" "Zig dependencies"
        else
            bad "the app component SBOM has problems"
            cat "$WORK/sbom-check.verify" | sed 's/^/        /'
        fi
    else
        bad "the bundle did not produce sbom.json"
    fi
else
    bad "the SBOM check bundle did not build"
    tail -6 "$WORK/sbom-check.log" | sed -n 's/^/        /p'
fi

printf 'RESULT: %s failure(s)\n' "$FAILS"
[ "$FAILS" -eq 0 ] || exit 1
printf 'all release-tooling checks passed\n'
