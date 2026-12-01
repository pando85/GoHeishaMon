#!/bin/sh
# scripts/sign-release.sh — owner-local Ed25519 manifest signing (M4).
#
# Produces a raw 64-byte Ed25519 signature over the exact bytes of a release
# manifest, matching what manager/src/manifest.zig verifies.  The private key is
# read from the operator's pass store (or from a file for testing) and is never
# written to disk by this script, never placed in a subprocess argv, and never
# logged.
#
# Usage:
#   GHM_OWNER_LOCAL_SIGNING=yes scripts/sign-release.sh \
#       --manifest <file> --pass-entry <pass-path>
#
# Testing (ephemeral key, no pass store required):
#   GHM_OWNER_LOCAL_SIGNING=yes scripts/sign-release.sh \
#       --manifest <file> --key-file <pem-or-hex-file>
#
# Refusals, each with an explicit message:
#   - GHM_OWNER_LOCAL_SIGNING is not exactly "yes"
#   - CI=true or GITHUB_ACTIONS=true (agents and CI must never sign)
#   - stdin is not a terminal (production path only)
#
# Output: <manifest>.sig — exactly 64 raw Ed25519 bytes.

set -eu

# ---------------------------------------------------------------------------
# argument parsing
# ---------------------------------------------------------------------------

manifest=""
pass_entry=""
key_file=""

usage() {
    sed -n '2,/^$/{ s/^# \{0,1\}//; p; }' "$0"
    exit 1
}

while [ $# -gt 0 ]; do
    case "$1" in
        --manifest)    manifest="$2";   shift 2 ;;
        --pass-entry)  pass_entry="$2"; shift 2 ;;
        --key-file)    key_file="$2";   shift 2 ;;
        -h|--help)     usage ;;
        *)
            printf 'ERROR: unknown option: %s\n' "$1" >&2
            usage
            ;;
    esac
done

# ---------------------------------------------------------------------------
# validation
# ---------------------------------------------------------------------------

die() {
    printf 'sign-release: ERROR: %s\n' "$1" >&2
    exit 1
}

# ---------------------------------------------------------------------------
# safety gates — evaluated first, before anything is opened or read.
#
# These come before argument coherence on purpose: the reason a refusal says "no
# signing here" must not depend on whether the caller also passed a usable key
# file, or an agent in CI would see a filesystem error instead of the policy.
# ---------------------------------------------------------------------------

if [ "${GHM_OWNER_LOCAL_SIGNING:-}" != "yes" ]; then
    die "refusing to sign: set GHM_OWNER_LOCAL_SIGNING=yes to confirm you are the owner signing locally"
fi

if [ "${CI:-}" = "true" ] || [ "${GITHUB_ACTIONS:-}" = "true" ]; then
    die "refusing to sign: CI/GITHUB_ACTIONS is set. The private key lives only in the owner's pass store; no agent or CI run may sign a release."
fi

# A human must be at the keyboard. --key-file is the documented testing override
# and relaxes only the TTY requirement, never the gates above.
if [ -z "$key_file" ] && [ ! -t 0 ]; then
    die "refusing to sign: stdin is not a terminal. Signing must be invoked by a human; use --key-file for an ephemeral test key."
fi

# ---------------------------------------------------------------------------
# argument coherence
# ---------------------------------------------------------------------------

[ -n "$manifest" ] || die "--manifest is required"
[ -f "$manifest" ] || die "manifest file not found: $manifest"

# Exactly one key source.
if [ -n "$pass_entry" ] && [ -n "$key_file" ]; then
    die "specify either --pass-entry or --key-file, not both"
fi
if [ -z "$pass_entry" ] && [ -z "$key_file" ]; then
    die "specify --pass-entry <pass-path> or --key-file <file> (testing only)"
fi
if [ -n "$key_file" ] && [ ! -f "$key_file" ]; then
    die "key file not found: $key_file"
fi

if [ -n "$key_file" ]; then
    key_source="file"
else
    key_source="pass"
fi

# ---------------------------------------------------------------------------
# paths
# ---------------------------------------------------------------------------

script_dir=$(cd "$(dirname "$0")" && pwd)
repo_root=$(dirname "$script_dir")
pinned_pub="$repo_root/manager/trust/release-signing.pub"

sigfile="${manifest}.sig"
sigfile_tmp="${sigfile}.tmp"

# A refused signing must leave nothing behind: the .sig either exists complete or
# does not exist at all.
cleanup() {
    rm -f "$sigfile_tmp"
}
trap cleanup EXIT INT TERM

printf '==> signing manifest: %s\n' "$manifest"
printf '    output: %s\n' "$sigfile"

# ---------------------------------------------------------------------------
# sign, self-verify, cross-check the pinned anchor
# ---------------------------------------------------------------------------
#
# python's stdin is this heredoc, so the key cannot arrive through a pipe. In the
# production path python runs `pass show <entry>` itself with captured stdout: the
# key bytes then exist only inside that process, never in argv, never in the
# environment, never on disk. Only the entry NAME is passed down, and an entry name
# is not a secret. GnuTTY pinentry prompts on /dev/tty rather than stdin, so a
# locked gpg-agent still works here.

GHM_MANIFEST="$manifest" \
GHM_SIGFILE="$sigfile_tmp" \
GHM_PINNED_PUB="$pinned_pub" \
GHM_KEY_SOURCE="$key_source" \
GHM_KEY_FILE="$key_file" \
GHM_PASS_ENTRY="$pass_entry" \
python3 -u <<'PYEOF'
import base64
import os
import shutil
import subprocess
import sys

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

manifest_path = os.environ["GHM_MANIFEST"]
sigfile_path = os.environ["GHM_SIGFILE"]
key_source = os.environ["GHM_KEY_SOURCE"]
pinned_pub = os.environ["GHM_PINNED_PUB"]


def fail(msg):
    print(f"sign-release: ERROR: {msg}", file=sys.stderr)
    sys.exit(1)


def load_key(data):
    """Accepts a PEM private key, or a raw 32-byte seed as 64 hex characters."""
    if b"-----BEGIN" in data:
        key = serialization.load_pem_private_key(data, password=None)
        if not isinstance(key, Ed25519PrivateKey):
            fail("PEM key is not an Ed25519 private key")
        return key
    stripped = data.strip()
    if len(stripped) == 64:
        try:
            seed = bytes.fromhex(stripped.decode("ascii"))
        except ValueError:
            fail("key material is not valid hexadecimal")
        return Ed25519PrivateKey.from_private_bytes(seed)
    fail("key material is neither PEM nor a 64-character hex seed")


if key_source == "file":
    with open(os.environ["GHM_KEY_FILE"], "rb") as handle:
        key_data = handle.read()
elif key_source == "pass":
    if shutil.which("pass") is None:
        fail("pass is not installed; install password-store or use --key-file for testing")
    proc = subprocess.run(
        ["pass", "show", os.environ["GHM_PASS_ENTRY"]],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    if proc.returncode != 0:
        # pass' stderr can echo the entry path. Report the status only, so nothing
        # the tooling prints can ever contain key material or a store layout.
        fail(f"could not read the pass entry (pass exited {proc.returncode})")
    key_data = proc.stdout
    proc.stdout = None
    proc.stderr = None
    if not key_data:
        fail("the pass entry is empty")
else:
    fail(f"unknown key source: {key_source}")

private_key = load_key(key_data)
key_data = None  # drop the only reference to the secret before doing anything else

with open(manifest_path, "rb") as handle:
    manifest_bytes = handle.read()

signature = private_key.sign(manifest_bytes)
if len(signature) != 64:
    fail(f"produced {len(signature)} bytes, expected a raw 64-byte Ed25519 signature")

# Self-verification: the derived public key must accept these exact bytes.
public_key = private_key.public_key()
try:
    public_key.verify(signature, manifest_bytes)
except Exception as exc:  # noqa: BLE001 - surfaced as a fixed message below
    fail(f"self-verification failed: {exc.__class__.__name__}")
print("    self-verification with the signing key: OK")

# Cross-check against the anchor compiled into the device, so a wrong-but-valid
# key is caught here instead of on every device that refuses the release.
#
# Severity depends on the key source. With the owner's pass entry a mismatch is
# fatal: the bundle must not be published, and no .sig is left behind. With an
# explicit --key-file (the documented testing path) it is a loud warning, because
# a throwaway key can never match ghm-release-2026-a by construction — that is the
# whole point of testing without the real key.
if os.path.isfile(pinned_pub):
    print(f"    cross-check against pinned anchor: {pinned_pub}")
    parts = open(pinned_pub).read().strip().split()
    if len(parts) < 2 or parts[0] != "ssh-ed25519":
        fail("the pinned public key is not an `ssh-ed25519 <base64>` line")
    blob = base64.b64decode(parts[1])
    # Same blob grammar src/trust.zig parses: u32 11, "ssh-ed25519", u32 32, 32 bytes.
    if len(blob) != 4 + 11 + 4 + 32 or blob[:4] != b"\x00\x00\x00\x0b":
        fail("the pinned public key blob has an unexpected length")
    if blob[4:15] != b"ssh-ed25519" or blob[15:19] != b"\x00\x00\x00\x20":
        fail("the pinned public key blob has an unexpected algorithm or key length")
    anchor = Ed25519PublicKey.from_public_bytes(blob[19:])
    try:
        anchor.verify(signature, manifest_bytes)
        print("    pinned-anchor verification: OK")
    except Exception:
        if key_source == "pass":
            fail(
                "the signature does not match the pinned release anchor. The key used is "
                "valid but is not ghm-release-2026-a; do not publish this bundle."
            )
        print(
            "    WARNING: signature does NOT match the pinned anchor. Expected for a "
            "throwaway test key; NEVER upload this .sig.",
            file=sys.stderr,
        )
else:
    print(f"    note: no pinned anchor at {pinned_pub}; cross-check skipped")

# Write last: a refusal above leaves no .sig behind.
with open(sigfile_path, "wb") as handle:
    handle.write(signature)
print(f"    wrote {len(signature)} raw bytes")
PYEOF

# Atomic move: the .sig appears complete or not at all.
mv "$sigfile_tmp" "$sigfile"

# ---------------------------------------------------------------------------
# summary
# ---------------------------------------------------------------------------

sig_size=$(wc -c < "$sigfile" | tr -d ' ')
if [ "$sig_size" != "64" ]; then
    die "signature file is $sig_size bytes, expected exactly 64"
fi

manifest_size=$(wc -c < "$manifest" | tr -d ' ')
manifest_sha256=$(sha256sum "$manifest" | cut -d' ' -f1)
sig_sha256=$(sha256sum "$sigfile" | cut -d' ' -f1)

printf '\n==> signing complete\n'
printf '    manifest:  %s  %s bytes  sha256:%s\n' "$manifest" "$manifest_size" "$manifest_sha256"
printf '    signature: %s  %s bytes  sha256:%s\n' "$sigfile" "$sig_size" "$sig_sha256"

printf '\n==> next step: upload to the GitHub Release under exactly these asset names\n'
printf '    manifest-stable.json                       (the manifest)\n'
printf '    manifest-stable.json.sig                   (the raw 64-byte signature)\n'
printf '    goheishamon-mips-linux-softfloat           (the packed MIPS application)\n'
