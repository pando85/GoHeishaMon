---
name: release
description: Preview changelogs, cut and auto-tag GoHeishaMon releases, troubleshoot CI signing or publishing, and verify published CZ-TAW1B app artifacts. Use when asked to prepare, publish, or verify a release for this repository.
---

# GoHeishaMon release

Run commands from the repository root (`git rev-parse --show-toplevel`). This skill needs no global OpenCode skill or machine-specific checkout path. For GitHub operations, use `gh` authenticated with the appropriate access to `pando85/GoHeishaMon`. Artifact verification also needs `sha256sum`, Python 3, and its `cryptography` package.

## Release boundaries

- By default, automated v2 releases are **experimental, app-only prereleases** (`prerelease=true`, `allow_stable=false`) while device gates remain open. **Owner decision 2026-12-04:** v2.0.0 was published as stable/Latest (`prerelease=false allow_stable=true`) with `factory_assets=true`, adding the generic factory kernel/rootfs (vendor-named pair) as **experimental, unsigned** install assets for the **untested** direct stock USB path; the release notes and README carry the warning and a request to report installation results. Later releases return to the gate-driven default unless the owner decides otherwise. The `stable` manifest channel name is not GitHub's `Latest` status. See [CZ-TAW1B release gates](../../../docs/cz-taw1b-v2-release.md) for device qualification.
- Release operations never touch the production device (`cz-taw1b.iot.grigri`, running v2 since the 2026-12-04 cutover). Signing and verifying an artifact do not qualify it for installation. The [legacy migration guide](../../../docs/cz-taw1b-legacy-migration.md) covers the separate one-time flash and config restore; the signed app bundle is for subsequent updates only.
- CI signs with `GHM_RELEASE_SIGNING_KEY` and must fail if the public key or manifest key ID differs from `manager/trust/release-signing.pub`. Never retrieve, print, or reprovision the key during a normal release. If exposure is suspected, stop publication pending owner-controlled key rotation. See [scripts/README.md](../../../scripts/README.md#provisioning-the-ci-signing-secret-owner). Do not use the owner-local signer in CI.

## Release integrity (R06, R13, R14)

### Counter ledger (R06)

Security counters are allocated from `release-counters.json` at the repo root, a durable ledger that records every allocation as a historical fact. The ledger is the single source of truth for counter values; the old `maj*1e6+min*1e4+pat*100` derivation is removed.

- **Allocation:** `scripts/allocate-counter.sh next` prints max+1; `add VERSION COUNTER` appends atomically.
- **Auto-tag** allocates from the ledger and includes the ledger update in the same commit as the changelog.
- **Auto-release** reads the counter from the ledger for both tag and dispatch paths; fails closed on missing/mismatched entries.
- **Historical collisions** (rc1/rc2/rc3 all at 2000000) are recorded as-is and never rewritten.
- **Concurrency:** auto-tag has a bounded retry loop (max 3 attempts) for push rejection.

### Qualification gate (R13)

The `.github/workflows/qualification.yml` workflow runs the full test suite at the checked-out commit before any signing occurs. Auto-release's build/sign/publish job depends on the qualification job passing.

- **Collector tests:** native + MIPS cross-compile + integration scenarios.
- **Manager tests:** native tests + sequential suites (run_release_tooling, test_scripts, run_qemu_mips, run_root_transaction, run_update_progress, run_update).
- **Factory:** build + qualify with pinned dependency digests from factory.env.
- **`qualify_only` input:** runs qualification and stops before build/sign (for gate testing).

### Immutable artifacts (R14)

`scripts/publish-release.sh` replaces the inline publish step. It never uses `--clobber`.

- **New release:** creates it with `gh release create`.
- **Existing release:** downloads existing assets, compares byte-for-byte. All identical → `idempotent-skip` (metadata edit allowed). Any difference → fails with `IMMUTABILITY VIOLATION` and tells the operator to allocate a new version/counter.
- **Tests:** `scripts/test-publish-immutability.sh` uses a fake `gh` stub to verify identical republish, differing bytes refusal, and missing release creation.

### Release-signing environment

The signing/publishing job in auto-release.yml uses `environment: release-signing`. The maintainer must create this GitHub environment. The `GHM_RELEASE_SIGNING_KEY` secret currently lives at the repository level; the owner should re-add it as an environment secret for the `release-signing` environment to scope it to signing operations only. Until then, the repository-level secret continues to work.

### Maintainer actions required

1. **Create the `release-signing` GitHub environment** in repository Settings → Environments.
2. **Move `GHM_RELEASE_SIGNING_KEY`** from repository secrets to the `release-signing` environment secrets (optional but recommended for least privilege).
3. **Verify the qualification gate** by dispatching auto-release with `qualify_only: true` and confirming all suites pass.
4. **Consider tag protection rules** to prevent force-pushes to release tags.

## Preview or cut

1. Fetch `main` and tags, confirm the requested version (without a leading `v`) and that its tag does not already exist. For a read-only preview, run:

   ```sh
   git fetch origin main --tags
   scripts/generate-changelog.sh --version "$version" --until origin/main
   ```

   Add `--since "$base"` for an explicit base; otherwise the generator uses the nearest reachable tag. This prints the new section without altering the changelog.
2. **Only when the user asks to publish that version**, dispatch the repo's [Auto Tag workflow](../../../.github/workflows/auto-tag.yml):

   ```sh
   gh workflow run auto-tag.yml --repo pando85/GoHeishaMon --ref main -f version="$version"
   ```

   Pass `-f since="$base"` only if a different changelog base is requested. For an owner-authorized stable release with the experimental factory install pair, add `-f prerelease=false -f allow_stable=true -f factory_assets=true` (defaults: prerelease, app-only). The workflow commits `CHANGELOG.md` and `docs/releases/v<version>.md` to `main`, creates the annotated tag, and dispatches [Auto Release](../../../.github/workflows/auto-release.yml) at that exact tag. Auto Release builds twice, compares the bundles, signs and verifies the manifest, then publishes using the generated notes. Track both runs; a successful Auto Tag run does not mean the release is published.
3. The security counter is allocated from the counter ledger (`release-counters.json`). Each version gets a unique, strictly increasing counter. RCs no longer share counters. The next counter is always max(existing)+1.

## Verify an existing release (read-only)

Set `version` to the version being verified (for example `2.0.0`). Use a trusted checkout of the repo for the anchor, not a key downloaded from the release. The following verifies the automatic `stable`-channel app bundle; it does not sign, publish, execute the artifact, or contact the device. When the experimental factory pair was published, `SHA256SUMS` covers those images too (transfer integrity only — the signature binds the app manifest, not the images).

```sh
(
  set -eu
  : "${version:?set version first (without the leading v)}"
  repo=pando85/GoHeishaMon
  root=$(git rev-parse --show-toplevel)
  tag="v$version"
  state=$(gh release view "$tag" --repo "$repo" --json isDraft \
    --jq '.isDraft | not')
  [ "$state" = true ] || { printf '%s\n' 'Expected a published release' >&2; exit 1; }
  assets=$(mktemp -d)
  trap 'rm -rf -- "$assets"' EXIT
  gh release download "$tag" --repo "$repo" --dir "$assets"
  cd "$assets"
  sha256sum --strict --check SHA256SUMS
  python3 - "$root/manager/trust/release-signing.pub" "$version" <<'PY'
import hashlib
import json
from pathlib import Path
import sys

from cryptography.hazmat.primitives.serialization import load_ssh_public_key

anchor, version = sys.argv[1:]
manifest = Path('manifest-stable.json').read_bytes()
signature = Path('manifest-stable.json.sig').read_bytes()
if len(signature) != 64 or manifest.endswith(b'\n'):
    raise SystemExit('Invalid wire format for manifest or signature')
public_line = Path(anchor).read_bytes().strip()
load_ssh_public_key(public_line).verify(signature, manifest)
anchor_id = public_line.split()[2].decode('ascii')
meta = json.loads(manifest)
expected = {
    'ghm_release': 1, 'version': version, 'channel': 'stable', 'component': 'app',
    'target': 'mips-linux-musleabi-mips32r2', 'models': 'cz-taw1b',
    'artifact': 'goheishamon-mips-linux-softfloat', 'key': anchor_id,
}
for key, value in expected.items():
    if meta.get(key) != value:
        raise SystemExit(f'Unexpected manifest {key}: {meta.get(key)!r}')
if type(meta.get('counter')) is not int or meta['counter'] <= 0:
    raise SystemExit('Invalid release counter')
artifact = Path(expected['artifact']).read_bytes()
if len(artifact) != meta['size'] or hashlib.sha256(artifact).hexdigest() != meta['sha256']:
    raise SystemExit('App asset does not match signed manifest')
print(f'v{version}: signature and app verified (counter {meta["counter"]})')
PY
)
```

Compare the release body to `docs/releases/v<version>.md` at the tag and report the release link, prerelease status, signature and checksum results, and any open device gates. `SHA256SUMS` checks transfer integrity; the pinned signature binds the app hash and metadata to the release key.

## If CI stops

- Look at the failed step with `gh run view <run-id> --repo pando85/GoHeishaMon --log-failed`. If only cleanup logs appear, get the job ID from `gh run view <run-id> --json jobs` and use `gh api repos/pando85/GoHeishaMon/actions/jobs/<job-id>/logs`. Do not dump credentials or secret-bearing logs.
- If Auto Tag already created the tag but dispatch failed, do not delete, move, or recreate it. Confirm the tag points to the intended commit and includes the required workflow inputs. With the user's approval, dispatch Auto Release on that tag using the same parameters from Auto Tag. Do not retry on `main` and silently build different sources. The bot's tag push does not itself trigger the release workflow; its explicit dispatch needs `actions: write` and the input (`notes_file`) must exist at the tag.
- Do not rerun an already published version without understanding the immutability check: the publish step now compares byte-for-byte and refuses differing assets on an existing release (allocate a new version/counter instead). Identical re-runs are safe (idempotent-skip). For CI environment and build details, use the checked-in workflow and [scripts/README.md](../../../scripts/README.md), not local path assumptions.
