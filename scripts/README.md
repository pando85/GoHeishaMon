# scripts

Host-side tooling for the GoHeishaMon release pipeline (M4: signed OTA updates).

## Files

| File | Runs on | Touches secrets |
| --- | --- | --- |
| `build-release-bundle.sh` | host or CI | no |
| `generate-changelog.sh` | host or CI | no |
| `render-release-notes.sh` | host or CI | no |
| `prepare-legacy-config.py` | operator workstation, offline | reads a private 1.2.0 config backup |
| `build-slot1-image.sh` | operator workstation, offline | reads the private preseed staging tree and a dropbear host key |
| `cutover-run.sh` | operator workstation, talks to the device | reads the pinned known_hosts, the MQTT credentials file and runs a password command (never logged) |
| `sign-release.sh` | owner's machine only | yes (pass store) |
| `sign-release-ci.sh` | CI only | yes (repo secret `GHM_RELEASE_SIGNING_KEY`) |

## Device-bound slot-1 image

`build-slot1-image.sh` builds the image flashed to slot 1 of a CZ-TAW1B by `cutover-flash.sh`:
generic build and qualify first (its rootfs must equal the released asset), then the private build
and qualify, kernel check, preseed overlay, full-slot assembly and a round-trip check of the preseed.
It needs a clean checkout at the release tag, a private Zig cache and about 3 GB free under `--out`,
and checks that up front. `--check-inputs` validates the arguments, the 8-file staging tree and the
host key without building. Inputs, procedure and the flash cycle are in
[docs/cz-taw1b-base-update.md](../docs/cz-taw1b-base-update.md);
`scripts/test-build-slot1-image.sh` covers the argument and input validation (no build).

## Flash-cycle orchestrator

`cutover-run.sh` runs gates G1 to G8 of the base-update runbook from the host: it prints each gate's
exact commands and expected result, runs a read-only pre-check, stops for a typed gate id before every
state-changing step (`--yes-through=Gn` pre-approves), and checks the result itself. It copies
`cutover-boot-select.sh` and `cutover-flash.sh` to the device unchanged and compares their md5 before running
them; any readback mismatch aborts. After the reboot into v2 it runs the acceptance checks inside the trial
window with a countdown (side-1 cmdline, `state=trial`, collector version, broker ESTABLISHED, live MQTT via
`mosquitto_sub -o FILE`, manager uid, TLS handshake) and refuses to commit if any is red or the 480 s commit
deadline has passed. Enrolment pipes the output of `--password-cmd` into `ghm-enroll`. It records the TLS
fingerprint before and after the proof reboot and writes a 0600 timestamped log under `--private-dir`.
Inputs come from flags or a 0600 env file (`--env-file`); `--resume-from=Gn` and `--dry-run` are supported, and
`--mode via-legacy` is the only mode (a direct v2 slot writer is reserved). It never writes known_hosts and uses
the runbook's SSH options. See [docs/cz-taw1b-base-update.md](../docs/cz-taw1b-base-update.md), section 6.
`scripts/test-cutover-run.sh` tests it against a simulated device with fake `ssh`/`scp` (no device needed).

## Release flow

**Two signing models coexist.** The original design keeps the private key only in the
owner's `pass` store (`sign-release.sh`); its anti-CI gates are unchanged. The owner has
**also authorized automatic CI signing**: the key is provisioned as the repository secret
`GHM_RELEASE_SIGNING_KEY`, and `.github/workflows/auto-release.yml` builds the bundle
reproducibly, signs it in CI with `sign-release-ci.sh`, verifies the signature against the
device anchor, and publishes a GitHub Release — all in one run (on a `v*` tag or a manual
dispatch).

Trade-off accepted by the owner: because CI now holds the key, a compromised runner could
mint a signature. The mitigations retained are that the key exists only inside the single
signing process (never argv/file/log) and that `sign-release-ci.sh` **always** cross-checks
the pinned device anchor fatally — a wrong-but-valid key can never leave CI. Automatic
tag releases are published as **prerelease** (not `Latest`) by default; promoting to
stable/Latest is a separate gated dispatch (`prerelease=false` + `allow_stable=true`).
Owner decision 2026-12-04: v2.0.0 was published stable/Latest. Owner decision 2026-12-05:
`factory_assets` defaults to true, so every release adds the generic factory kernel/rootfs
(vendor-named pair) as **unsigned** install assets: the stock -> v2 USB install. A device
already on 1.2.0 migrates instead. The release notes say the direct install is not yet
confirmed on hardware and ask for results.

```
build bundle (CI) -> sign in CI (secret) -> verify anchor -> publish GitHub Release -> operator uploads via the manager
```

### Automatic tagging and changelog

`.github/workflows/auto-tag.yml` (manual dispatch, inputs `version`, `summary`, optional
`reflash` and `since`) automates release preparation. `summary` is required: one line, at
most 200 characters; the run fails before committing anything otherwise. `reflash`
(`auto`/`yes`/`no`, default `auto`) controls the "needs a reflash" wording of the update
guidance; `auto` checks whether `manager/`, `buttons/`, `factory/`, `OS/` or
`scripts/cutover-*` changed since the previous tag (unknown previous tag counts as yes) and
logs the decision.

1. `generate-changelog.sh --version <ver> --summary <text>` builds a `## v<ver> — <date>`
   section (summary, then What's new / Fixes / Other changes) from the non-merge commits
   since the last tag, via `render-release-notes.sh --lists-only`.
2. The section is prepended to `CHANGELOG.md`, and `render-release-notes.sh` writes
   `docs/releases/v<ver>.md` (summary, change lists, how-to-update table, downloads, the
   bullets of `docs/releases/known-limitations.md`) as the GitHub Release body. Both are
   committed to `main` by `github-actions[bot]`. Edit `known-limitations.md` to change what
   every release says; `scripts/test-render-release-notes.sh` covers the renderer.
3. An annotated `v<ver>` tag is created and pushed.
4. Because a tag pushed with `GITHUB_TOKEN` does **not** fire `auto-release.yml`'s `on:push:tags`
   (GitHub blocks recursive workflow triggers), auto-tag **explicitly dispatches** auto-release
   with the counter allocated from `release-counters.json` (unique, strictly increasing),
   `channel=stable`, the `prerelease`/`allow_stable`/`factory_assets` inputs (defaults
   `true`/`false`/`true`), and `notes_file=docs/releases/v<ver>.md`.

```sh
gh workflow run auto-tag.yml -R pando85/GoHeishaMon --ref main -f version=2.0.0-rc2 \
  -f summary="One line on what changed for users."
# stable/Latest (owner-gated); the factory install pair is included by default:
gh workflow run auto-tag.yml -R pando85/GoHeishaMon --ref main -f version=2.0.0 \
  -f summary="One line on what changed for users." \
  -f prerelease=false -f allow_stable=true
```

### Provisioning the CI signing secret (owner)

The `release-signing` environment secret must be the Ed25519 key whose public half
is `manager/trust/release-signing.pub`. The OpenSSH comment is the manifest key ID.
CI refuses a mismatched key or manifest ID.

For a compromised key, generate a fresh key in the owner's trusted environment.
Review a patch replacing the public key and its ID, and increment the generation in
`manager/trust/pin.zig`. Provision the new CI secret and remove the old repository-level
secret before dispatching any release. Never send the private key or seed in chat.
Existing bases that pin the compromised key must not use app OTA to recover trust:
install an independently authenticated base image that pins only the new key. The
historical RC2 pin lives only in the non-shipped transaction test executable.

The pass entry is a **passphrase-protected OpenSSH key**: line 1 is the passphrase, the
remaining lines are the encrypted key. `sign-release-ci.sh` accepts only an unencrypted PEM,
a 64-character hex seed, or a 44-character base64 seed — **not** the encrypted entry. Decrypt
to the raw 32-byte seed and pipe its hex straight into the secret; the seed is never written
to a file or printed to the terminal:

```sh
pass show iot/panasonic_cz-taw1b/goheishamon-release-signing | python3 -c '
import sys
from cryptography.hazmat.primitives.serialization import (
    load_ssh_private_key, Encoding, PrivateFormat, NoEncryption)
raw = sys.stdin.buffer.read()
passphrase, _, block = raw.partition(b"\n")
key = load_ssh_private_key(block, password=passphrase.strip())
sys.stdout.write(key.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption()).hex())
' | gh secret set GHM_RELEASE_SIGNING_KEY --env release-signing -R pando85/GoHeishaMon
```

### 1. Build the bundle

Produces a deterministic, unsigned release bundle: the MIPS application artifact, an
unsigned manifest candidate, SHA256SUMS, a CycloneDX SBOM, buildinfo, the release
identity read back from the device binary, and the asset map for the upload step.

```sh
./scripts/build-release-bundle.sh \
    --version 2.0.3 \
    --counter 200300 \
    --channel stable \
    --notes "serial loop fix" \
    --upx \
    --output /tmp/m4-bundle
```

`--version` is checked against the shape `manager/src/manifest.zig` accepts, not against a
regex the script invented: `[0-9A-Za-z.-]`, 5–24 characters, at most four digits per numeric
core part, no zero padding, no empty part, tag of at most twelve characters. A release named
`2.0.03` is built happily by most tooling and then refused by every device as
`version-invalid`.

The manifest field vocabulary, ordering, bounds and asset names come from the **cross-built
MIPS binary itself**: the script runs `goheishamon-manager release-info` under
`qemu-mips-static` and copies what it answers. Nothing here restates a constant that a device
compares against, so a bundle cannot name an asset or a target the firmware did not compile in.
No trailing newline is written; the signature covers the bytes as they are.

Bundle layout (the artifact name is `release-info`'s `asset_app`):

| File | What it is |
| --- | --- |
| `goheishamon-mips-linux-softfloat` | the application artifact: MIPS softfloat, static, UPX 4.x-packed |
| `manifest-stable.json` | unsigned manifest candidate, 15 fields, one line, ≤4096 bytes |
| `manifest-stable.json.sig.REQUIRED` | a note saying what has to be added, in a name no device reads as a signature |
| `release-info` | the identity the firmware reports, captured verbatim |
| `sbom.json` | CycloneDX 1.5 inventory for the intended Zig build (coreMQTT, Mbed TLS, musl); not a measurement of a caller-supplied executable |
| `buildinfo` | Bundle inputs, packing status, `SOURCE_DATE_EPOCH`, and the separately built manager's toolchain; app provenance is not inferred from the ELF ABI |
| `publish-map.txt` | which file becomes which asset, and the two fixed `latest` names |
| `SHA256SUMS` | digests of every bundle file except itself |

The cutover bundle targets **CZ-TAW1B only**. The workflow records its own Zig
build inputs separately; callers passing `--app-binary` must retain the build evidence
for those bytes. The bundle tool validates the ABI, not source provenance.

There is deliberately **no** `manifest-stable.json.sig` in a CI bundle. A placeholder with the
real name is how an unsigned release gets promoted to `latest` by an upload step that only
checks that the file exists.

The script refuses to run when tracked or untracked **source** under `manager/` or
`zig/` differs from HEAD, unless `--allow-dirty`. Build output
(`.zig-cache`, `zig-out*`) is excluded from that check — it is not source, and the
script creates it — while a new untracked `.zig` file still counts as dirty.

Two properties matter for the reproducible-build gate, and both were measured:
the MIPS binary is byte-identical across builds regardless of `SOURCE_DATE_EPOCH`,
while `manifest-stable.json`, `buildinfo` and `sbom.json` embed the build date and
so require the epoch to be pinned. `release.yml` pins it to the commit timestamp.

In CI, `.github/workflows/release.yml` (workflow_dispatch) runs the build twice
with a pinned `SOURCE_DATE_EPOCH`, fails if the two bundles differ, and uploads
the unsigned bundle as a workflow artifact.

### 2. Sign locally

Reads the Ed25519 key from the pass entry, produces a **raw 64-byte** signature
over the exact manifest bytes, self-verifies, and cross-checks against the pinned
public key in `manager/trust/release-signing.pub`.

```sh
GHM_OWNER_LOCAL_SIGNING=yes \
    ./scripts/sign-release.sh \
        --manifest /tmp/m4-bundle/manifest-stable.json \
        --pass-entry '<your pass entry name>'
```

The entry path is always an argument: nothing in this repository names, stores or
guesses it.

The pass entry holds the private key in either PEM format (`-----BEGIN PRIVATE
KEY-----`) or as a raw 32-byte seed (64 lowercase hex characters).

**How the key moves.** The script hands the entry *name* to python, which runs
`pass show <entry>` itself and captures stdout. The key bytes therefore exist only
inside that one process: never in an argument vector (invisible to `ps`), never in
the environment, never in a temporary file, never in a log. The key cannot come in
on a pipe either, because python's stdin is the script body itself. A locked
gpg-agent is still fine — pinentry prompts on `/dev/tty`, not stdin.

Refusals, checked **before** any key material is read and each with its own
message: `GHM_OWNER_LOCAL_SIGNING` not exactly `yes`; `CI=true` or
`GITHUB_ACTIONS=true` present; stdin not a terminal on the `--pass-entry` path.

Two verifications run after signing: self-verification against the public half
derived from the signing key, and a cross-check against the anchor the device
actually trusts, `manager/trust/release-signing.pub`. The cross-check is fatal for
a pass-signed bundle — a valid signature from the wrong key must never be
published, and no `.sig` is left behind — and a loud warning under `--key-file`,
where a mismatch is expected by construction.

For testing with an ephemeral key (no pass store required):

```sh
openssl genpkey -algorithm ed25519 -out /tmp/ephemeral.pem
GHM_OWNER_LOCAL_SIGNING=yes \
    ./scripts/sign-release.sh \
        --manifest /tmp/m4-bundle/manifest-stable.json \
        --key-file /tmp/ephemeral.pem
```

### 3. Upload to GitHub Releases

The release must carry exactly these asset names (pinned by `src/app.zig`):

| Asset | Content |
| --- | --- |
| `manifest-stable.json` | the manifest, signed |
| `manifest-stable.json.sig` | raw 64-byte Ed25519 signature |
| `goheishamon-manager-mips-linux-softfloat` | the MIPS static binary |

Tag the release `v<version>` — the download URL derives from it as
`/pando85/GoHeishaMon/releases/download/v<version>/<asset>`.

```sh
VERSION=2.0.3
gh release create "v$VERSION" \
    /tmp/m4-bundle/manifest-stable.json \
    /tmp/m4-bundle/manifest-stable.json.sig \
    /tmp/m4-bundle/goheishamon-manager-mips-linux-softfloat \
    --title "GoHeishaMon manager $VERSION" \
    --notes "serial loop fix"
```

The device fetches `releases/latest/download/manifest-stable.json` and the
companion `.sig` via HTTPS from GitHub's pinned hosts, verifies the signature
against the embedded trust anchor, then checks policy (channel, model, ABI,
counter).

## Verifying a bundle by hand

```sh
# checksums
(cd bundle && sha256sum -c SHA256SUMS)

# signature (owner's public key in OpenSSH format)
python3 - <<'EOF'
import base64
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
line = open('manager/trust/release-signing.pub').read().split()
blob = base64.b64decode(line[1])
key = Ed25519PublicKey.from_public_bytes(blob[19:51])
key.verify(open('bundle/manifest-stable.json.sig','rb').read(),
           open('bundle/manifest-stable.json','rb').read())
print('signature valid')
EOF
```

## Tooling prerequisites

- `zig` 0.16.0 (the version pinned by `.github/workflows/zig.yml`)
- Mbed TLS source (version pinned in `factory/factory.env`) + the mips tree, built with
  `manager/scripts/build_mbedtls.sh mips`
- `python3` with the `cryptography` package (signing / verification)
- `shellcheck` 0.11+ for CI lint of these scripts
- `pass` (owner only; not needed to build a bundle)
