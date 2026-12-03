#!/bin/sh
# scripts/sign-release-ci.sh — CI Ed25519 manifest signing (owner-authorized model).
#
# This is the CI counterpart of scripts/sign-release.sh. The repository owner has
# explicitly moved release signing into CI: the private key is provisioned as the
# GitHub Actions secret GHM_RELEASE_SIGNING_KEY and is read from the environment
# here. The owner-local script (sign-release.sh) and its anti-CI gates are kept
# intact and unchanged; this is a separate, deliberate path.
#
# Trust model note: because CI now holds the key, a compromised runner could mint a
# signature. The mitigations kept here are: the key only ever exists in this one
# process (never argv, never a file, never a log), and the signature is ALWAYS
# cross-checked against the anchor the device trusts
# (manager/trust/release-signing.pub). A wrong-but-valid key is fatal: no .sig is
# written and the release must not be published. There is no warning-only path.
#
# Usage (CI only):
#   scripts/sign-release-ci.sh --manifest <file>
#   key comes from the environment: GHM_RELEASE_SIGNING_KEY (PEM or 64-hex seed)
#
# Refusals, each with an explicit message:
#   - GITHUB_ACTIONS is not "true" (this path is CI-only)
#   - GHM_RELEASE_SIGNING_KEY is empty
#   - the signature does not match the pinned device anchor (fatal)
#
# Output: <manifest>.sig — exactly 64 raw Ed25519 bytes.

set -eu

manifest=""
while [ $# -gt 0 ]; do
    case "$1" in
        --manifest) manifest="$2"; shift 2 ;;
        -h|--help) sed -n '2,/^$/{ s/^# \{0,1\}//; p; }' "$0"; exit 1 ;;
        *) printf 'ERROR: unknown option: %s\n' "$1" >&2; exit 1 ;;
    esac
done

die() { printf 'sign-release-ci: ERROR: %s\n' "$1" >&2; exit 1; }

# --- gates (before any key material is touched) ------------------------------
[ "${GITHUB_ACTIONS:-}" = "true" ] ||
    die "refusing to sign: this path is CI-only (GITHUB_ACTIONS must be true). Owner-local signing uses scripts/sign-release.sh."
[ -n "${GHM_RELEASE_SIGNING_KEY:-}" ] ||
    die "refusing to sign: GHM_RELEASE_SIGNING_KEY is empty. Provision the release key as a repository secret."
[ -n "$manifest" ] || die "--manifest is required"
[ -f "$manifest" ] || die "manifest file not found: $manifest"

script_dir=$(cd "$(dirname "$0")" && pwd)
repo_root=$(dirname "$script_dir")
pinned_pub="$repo_root/manager/trust/release-signing.pub"
[ -f "$pinned_pub" ] || die "pinned trust anchor missing: $pinned_pub"

sigfile="${manifest}.sig"
sigfile_tmp="${sigfile}.tmp"
cleanup() { rm -f "$sigfile_tmp"; }
trap cleanup EXIT INT TERM

printf '==> signing manifest in CI: %s\n' "$manifest"

# The key arrives only through the environment into this single python process.
# It is never placed in argv, never written to a file, never printed.
GHM_MANIFEST="$manifest" \
GHM_SIGFILE="$sigfile_tmp" \
GHM_PINNED_PUB="$pinned_pub" \
python3 -u <<'PYEOF'
import base64
import json
import os
import sys

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

manifest_path = os.environ["GHM_MANIFEST"]
sigfile_path = os.environ["GHM_SIGFILE"]
pinned_pub = os.environ["GHM_PINNED_PUB"]


def fail(msg):
    print(f"sign-release-ci: ERROR: {msg}", file=sys.stderr)
    sys.exit(1)


def load_key(data):
    if b"-----BEGIN" in data:
        key = serialization.load_pem_private_key(data, password=None)
        if not isinstance(key, Ed25519PrivateKey):
            fail("secret is not an Ed25519 private key")
        return key
    stripped = data.strip()
    if len(stripped) == 64:
        try:
            seed = bytes.fromhex(stripped.decode("ascii"))
        except ValueError:
            fail("secret is not valid hexadecimal")
        return Ed25519PrivateKey.from_private_bytes(seed)
    # A raw 32-byte seed encoded as 44 base64 characters (with padding).
    if len(stripped) == 44:
        try:
            seed = base64.b64decode(stripped, validate=True)
        except Exception:
            fail("secret is not valid base64")
        if len(seed) != 32:
            fail("base64 secret does not decode to a 32-byte seed")
        return Ed25519PrivateKey.from_private_bytes(seed)
    fail("secret is neither PEM, a 64-character hex seed, nor a 44-character base64 seed")


key_data = os.environ["GHM_RELEASE_SIGNING_KEY"].encode("utf-8")
private_key = load_key(key_data)
key_data = None  # drop the only reference to the secret

with open(manifest_path, "rb") as handle:
    manifest_bytes = handle.read()

signature = private_key.sign(manifest_bytes)
if len(signature) != 64:
    fail(f"produced {len(signature)} bytes, expected a raw 64-byte Ed25519 signature")

# Self-verification with the derived public half.
try:
    private_key.public_key().verify(signature, manifest_bytes)
except Exception as exc:  # noqa: BLE001
    fail(f"self-verification failed: {exc.__class__.__name__}")
print("    self-verification with the signing key: OK")

# MANDATORY cross-check against the anchor compiled into the device. Unlike the
# owner-local testing path, there is no warning-only mode here: a signature that
# does not match the device pin must never leave CI.
parts = open(pinned_pub).read().strip().split()
if len(parts) != 3 or parts[0] != "ssh-ed25519":
    fail("the pinned public key is not an `ssh-ed25519 <base64> <key-id>` line")
try:
    meta = json.loads(manifest_bytes)
except (UnicodeError, ValueError):
    fail("the manifest is not valid JSON")
if not isinstance(meta, dict) or meta.get("key") != parts[2]:
    fail("the manifest key ID does not match the pinned release anchor")
blob = base64.b64decode(parts[1])
if len(blob) != 4 + 11 + 4 + 32 or blob[:4] != b"\x00\x00\x00\x0b":
    fail("the pinned public key blob has an unexpected length")
if blob[4:15] != b"ssh-ed25519" or blob[15:19] != b"\x00\x00\x00\x20":
    fail("the pinned public key blob has an unexpected algorithm or key length")
anchor = Ed25519PublicKey.from_public_bytes(blob[19:])
try:
    anchor.verify(signature, manifest_bytes)
    print("    pinned-anchor verification: OK")
except Exception:
    fail(
        "the signature does not match the pinned release anchor; do not publish this bundle."
    )

with open(sigfile_path, "wb") as handle:
    handle.write(signature)
print(f"    wrote {len(signature)} raw bytes")
PYEOF

mv "$sigfile_tmp" "$sigfile"

sig_size=$(wc -c < "$sigfile" | tr -d ' ')
[ "$sig_size" = "64" ] || die "signature file is $sig_size bytes, expected exactly 64"
printf '==> CI signing complete: %s (64 bytes)\n' "$sigfile"
