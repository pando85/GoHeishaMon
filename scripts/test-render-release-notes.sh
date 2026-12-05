#!/bin/sh
# scripts/test-render-release-notes.sh — tests for render-release-notes.sh and
# generate-changelog.sh against a throwaway git repository.
#
# Cases: section classification and prefix stripping, release-bot commit
# exclusion, reflash auto detection (base path changed / not changed / missing
# since), explicit reflash override, factory assets on/off, prerelease line,
# summary validation, changelog section shape.

# shellcheck disable=SC2016  # literal backticks in expected Markdown
set -eu

SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)
RENDER="$SCRIPT_DIR/render-release-notes.sh"
CHANGELOG="$SCRIPT_DIR/generate-changelog.sh"

SCRATCH=$(mktemp -d "${TMPDIR:-/tmp}/render-notes-test.XXXXXX")
trap 'rm -rf "$SCRATCH"' EXIT

pass=0
fail=0

ok() { pass=$((pass + 1)); printf 'ok   %s\n' "$1"; }
bad() { fail=$((fail + 1)); printf 'FAIL %s\n' "$1"; }

# expect_has <name> <file> <fixed string>
expect_has() {
    if grep -qF -- "$3" "$2"; then ok "$1"; else bad "$1 (missing: $3)"; fi
}
expect_lacks() {
    if grep -qF -- "$3" "$2"; then bad "$1 (unexpected: $3)"; else ok "$1"; fi
}

LIMITS="$SCRATCH/limits.md"
printf '# Known limitations\n\nintro text\n\n- First limit.\n- Second limit.\n' > "$LIMITS"

REPO="$SCRATCH/repo"
mkdir -p "$REPO"
cd "$REPO"
git init -q -b main .
git config user.name test
git config user.email test@example.invalid
git config commit.gpgsign false
git config tag.gpgsign false

commit() { # commit <subject> [path]
    _p=${2:-file-$$-$(git rev-list --count HEAD 2>/dev/null || echo 0)}
    mkdir -p "$(dirname "$_p")"
    printf '%s\n' "$1" >> "$_p"
    git add "$_p"
    git commit -q -m "$1"
}

commit "chore: initial" README.md
git tag v1.0.0
commit "feat(ui): add a dashboard (#1)" docs/a.md
commit "fix(manager): stop crashing on empty config (#2)" docs/b.md
commit "docs: explain the update flow (#3)" docs/c.md
commit "ci(release): tidy the workflow (#4)" docs/d.md
commit "docs: changelog, release notes and counter ledger for v1.0.1" CHANGELOG.md
commit "Revert \"docs: changelog, release notes and counter ledger for v1.0.1\"" CHANGELOG.md
commit "plain subject without a prefix (#5)" docs/e.md
git tag v1.0.1
# A release that only touches docs/ci: no base-image change.
commit "fix: typo in a note (#6)" docs/f.md
git tag v1.0.2
# A release touching the base image.
commit "feat: new button behaviour (#7)" buttons/main.sh
git tag v1.0.3

summary="Short summary line."

# --- classification (v1.0.0 -> v1.0.1) --------------------------------------

git checkout -q v1.0.1
sh "$RENDER" --version 1.0.1 --since v1.0.0 --summary "$summary" --reflash no \
    --limitations "$LIMITS" --repo o/r --key-id test-key > "$SCRATCH/n1.md" 2>/dev/null
expect_has "title and summary" "$SCRATCH/n1.md" "# GoHeishaMon 1.0.1"
expect_has "summary text" "$SCRATCH/n1.md" "$summary"
expect_has "feat in What's new" "$SCRATCH/n1.md" "## What's new
- Add a dashboard (#1)"
expect_has "fix in Fixes" "$SCRATCH/n1.md" "## Fixes
- Stop crashing on empty config (#2)"
expect_has "docs in Other changes" "$SCRATCH/n1.md" "- Explain the update flow (#3)"
expect_has "ci in Other changes" "$SCRATCH/n1.md" "- Tidy the workflow (#4)"
expect_has "no-prefix subject in Other changes" "$SCRATCH/n1.md" "- Plain subject without a prefix (#5)"
expect_lacks "release bot commit excluded" "$SCRATCH/n1.md" "counter ledger"
expect_lacks "bot revert excluded" "$SCRATCH/n1.md" "Revert"
expect_lacks "initial commit excluded by range" "$SCRATCH/n1.md" "Initial"
expect_has "known limitations bullets" "$SCRATCH/n1.md" "- First limit.
- Second limit."
expect_lacks "limitations intro not copied" "$SCRATCH/n1.md" "intro text"
expect_has "changelog link" "$SCRATCH/n1.md" "**Full changelog**: https://github.com/o/r/compare/v1.0.0...v1.0.1"
expect_has "key id in downloads" "$SCRATCH/n1.md" 'key `test-key`)'
expect_lacks "no jargon" "$SCRATCH/n1.md" "Open device gates"

# Empty sections are omitted.
git checkout -q v1.0.2
sh "$RENDER" --version 1.0.2 --since v1.0.1 --summary "$summary" --limitations "$LIMITS" \
    --key-id k > "$SCRATCH/n2.md" 2>/dev/null
expect_has "fix-only: Fixes present" "$SCRATCH/n2.md" "## Fixes"
expect_lacks "fix-only: no What's new" "$SCRATCH/n2.md" "## What's new"
expect_lacks "fix-only: no Other changes" "$SCRATCH/n2.md" "## Other changes"

# --- reflash detection -------------------------------------------------------

sh "$RENDER" --version 1.0.2 --since v1.0.1 --summary "$summary" --limitations "$LIMITS" \
    --key-id k --reflash auto > "$SCRATCH/auto-no.md" 2> "$SCRATCH/auto-no.err"
expect_has "auto, no base change: upload text" "$SCRATCH/auto-no.md" 'upload `goheishamon-mips-linux-softfloat` with `manifest-stable.json`'
expect_lacks "auto, no base change: no reflash text" "$SCRATCH/auto-no.md" "needs a reflash"
expect_has "auto, no base change: decision logged" "$SCRATCH/auto-no.err" "reflash=no"

git checkout -q v1.0.3
sh "$RENDER" --version 1.0.3 --since v1.0.2 --summary "$summary" --limitations "$LIMITS" \
    --key-id k --repo o/r --reflash auto > "$SCRATCH/auto-yes.md" 2> "$SCRATCH/auto-yes.err"
expect_has "auto, buttons/ changed: reflash text" "$SCRATCH/auto-yes.md" "it needs a reflash; an app upload is not enough."
expect_has "reflash text links the base-update runbook" "$SCRATCH/auto-yes.md" "https://github.com/o/r/blob/v1.0.3/docs/cz-taw1b-base-update.md"
expect_lacks "reflash text no longer links the cutover checklist" "$SCRATCH/auto-yes.md" "cz-taw1b-cutover.md"
expect_lacks "auto, buttons/ changed: no upload text" "$SCRATCH/auto-yes.md" "Console → **Update**"
expect_has "auto, buttons/ changed: decision logged" "$SCRATCH/auto-yes.err" "reflash=yes"
expect_has "migration doc link" "$SCRATCH/auto-yes.md" "https://github.com/o/r/blob/v1.0.3/docs/cz-taw1b-legacy-migration.md"

# Range spanning a base change from an earlier tag also counts.
sh "$RENDER" --version 1.0.3 --since v1.0.1 --summary "$summary" --limitations "$LIMITS" \
    --key-id k --reflash auto > "$SCRATCH/span.md" 2>/dev/null
expect_has "auto, change in a longer range: reflash" "$SCRATCH/span.md" "needs a reflash"

# Explicit overrides win over detection.
sh "$RENDER" --version 1.0.3 --since v1.0.2 --summary "$summary" --limitations "$LIMITS" \
    --key-id k --reflash no > "$SCRATCH/force-no.md" 2>/dev/null
expect_lacks "explicit no overrides detection" "$SCRATCH/force-no.md" "needs a reflash"
sh "$RENDER" --version 1.0.2 --since v1.0.1 --summary "$summary" --limitations "$LIMITS" \
    --key-id k --reflash yes > "$SCRATCH/force-yes.md" 2>/dev/null
expect_has "explicit yes overrides detection" "$SCRATCH/force-yes.md" "needs a reflash"

# Missing or unresolvable since fails safe to a reflash.
sh "$RENDER" --version 1.0.3 --summary "$summary" --limitations "$LIMITS" \
    --key-id k --reflash auto > "$SCRATCH/nosince.md" 2> "$SCRATCH/nosince.err"
expect_has "missing since: reflash" "$SCRATCH/nosince.md" "needs a reflash"
expect_lacks "missing since: no compare link" "$SCRATCH/nosince.md" "**Full changelog**"
expect_has "missing since: decision logged" "$SCRATCH/nosince.err" "reflash=yes"
sh "$RENDER" --version 1.0.3 --since v9.9.9 --summary "$summary" --limitations "$LIMITS" \
    --key-id k --reflash auto > "$SCRATCH/badsince.md" 2>/dev/null
expect_has "unresolvable since: reflash" "$SCRATCH/badsince.md" "needs a reflash"

# --- factory assets and prerelease ------------------------------------------

sh "$RENDER" --version 1.0.3 --since v1.0.2 --summary "$summary" --limitations "$LIMITS" \
    --key-id k --repo o/r --factory-assets true --counter 7 > "$SCRATCH/fac-on.md" 2>/dev/null
expect_has "factory on: kernel image row" "$SCRATCH/fac-on.md" "openwrt-ar71xx-generic-cus531-16M-kernel.bin"
expect_has "factory on: rootfs image row" "$SCRATCH/fac-on.md" "openwrt-ar71xx-generic-cus531-16M-rootfs-squashfs.bin"
expect_has "factory on: stock row installs the factory images" "$SCRATCH/fac-on.md" "Install the factory images"
expect_has "factory on: README section link" "$SCRATCH/fac-on.md" "https://github.com/o/r/blob/v1.0.3/README.md#install-from-the-factory-image-stock--v2"
expect_has "factory on: honest unconfirmed line" "$SCRATCH/fac-on.md" "Not yet confirmed on hardware"
expect_lacks "factory on: no 1.2.0-first route" "$SCRATCH/fac-on.md" "Install 1.2.0 by USB first"
expect_lacks "factory on: no untested label" "$SCRATCH/fac-on.md" "(untested)"
expect_lacks "factory on: no experimental label" "$SCRATCH/fac-on.md" "Experimental direct install"
expect_has "factory on: downloads row wording" "$SCRATCH/fac-on.md" "Stock → v2 install over USB"
expect_has "counter in downloads" "$SCRATCH/fac-on.md" ", counter 7)"
sh "$RENDER" --version 1.0.3 --since v1.0.2 --summary "$summary" --limitations "$LIMITS" \
    --key-id k --factory-assets false > "$SCRATCH/fac-off.md" 2>/dev/null
expect_lacks "factory off: no image rows" "$SCRATCH/fac-off.md" "openwrt-ar71xx"
expect_lacks "factory off: no factory install instruction" "$SCRATCH/fac-off.md" "Install the factory images"
expect_lacks "factory off: no 1.2.0-first route" "$SCRATCH/fac-off.md" "Install 1.2.0 by USB first"
expect_has "app asset always listed" "$SCRATCH/fac-off.md" '`goheishamon-mips-linux-softfloat` | App update for v2 devices'
expect_lacks "no base counter: no base image row" "$SCRATCH/fac-off.md" "goheishamon-base-cz-taw1b"

# --- signed base image ---------------------------------------------------------

sh "$RENDER" --version 1.0.3 --since v1.0.2 --summary "$summary" --limitations "$LIMITS" \
    --key-id k --repo o/r --reflash yes --base-counter 4 > "$SCRATCH/base.md" 2>/dev/null
expect_has "base: image row" "$SCRATCH/base.md" '`goheishamon-base-cz-taw1b-rootfs.squashfs` | Base image for the console base update'
expect_has "base: manifest row with base counter" "$SCRATCH/base.md" 'Signed base manifest (key `k`, base counter 4)'
expect_has "base: v2 installs it from the console" "$SCRATCH/base.md" "upload \`goheishamon-base-cz-taw1b-rootfs.squashfs\` with \`manifest-base-stable.json\`"
expect_has "base: commit after the reboot" "$SCRATCH/base.md" "press **Commit**"
expect_has "base: bootstrap reflash link" "$SCRATCH/base.md" "https://github.com/o/r/blob/v1.0.3/docs/cz-taw1b-ab-base-update.md"
expect_lacks "base: no generic reflash cell" "$SCRATCH/base.md" "an app upload is not enough"
if sh "$RENDER" --version 1.0.3 --summary "$summary" --limitations "$LIMITS" --key-id k --base-counter 0 >/dev/null 2>&1; then
    bad "base counter 0 accepted"
else
    ok "base counter 0 refused"
fi
expect_has "verification files listed" "$SCRATCH/fac-off.md" '`SHA256SUMS`, `sbom.json`, `buildinfo`'

sh "$RENDER" --version 1.0.3 --since v1.0.2 --summary "$summary" --limitations "$LIMITS" \
    --key-id k --prerelease true > "$SCRATCH/pre-on.md" 2>/dev/null
expect_has "prerelease: line present" "$SCRATCH/pre-on.md" "Prerelease: not promoted to Latest."
sh "$RENDER" --version 1.0.3 --since v1.0.2 --summary "$summary" --limitations "$LIMITS" \
    --key-id k --prerelease false > "$SCRATCH/pre-off.md" 2>/dev/null
expect_lacks "stable: no prerelease line" "$SCRATCH/pre-off.md" "Prerelease"

# --- summary validation ------------------------------------------------------

rejects() { # rejects <name> <summary>
    if sh "$RENDER" --validate-summary --summary "$2" >/dev/null 2>&1; then
        bad "$1 (accepted)"
    else
        ok "$1"
    fi
}
accepts() {
    if sh "$RENDER" --validate-summary --summary "$2" >/dev/null 2>&1; then
        ok "$1"
    else
        bad "$1 (rejected)"
    fi
}
rejects "empty summary rejected" ""
rejects "blank summary rejected" "   "
rejects "multi-line summary rejected" "line one
line two"
rejects "trailing-newline multi-line rejected" "line one

"
rejects "over-length summary rejected" "$(printf 'x%.0s' $(seq 1 201))"
accepts "200-character summary accepted" "$(printf 'x%.0s' $(seq 1 200))"
accepts "normal summary accepted" "$summary"
if sh "$RENDER" --version 1.0.3 --since v1.0.2 --limitations "$LIMITS" --key-id k >/dev/null 2>&1; then
    bad "missing --summary rejected (accepted)"
else
    ok "missing --summary rejected"
fi
if sh "$RENDER" --version 1.0.3 --summary "$summary" --reflash maybe >/dev/null 2>&1; then
    bad "bad --reflash value rejected (accepted)"
else
    ok "bad --reflash value rejected"
fi

# --- changelog section -------------------------------------------------------

git checkout -q v1.0.1
sh "$CHANGELOG" --version 1.0.1 --since v1.0.0 --summary "$summary" --date 2026-01-02 > "$SCRATCH/cl.md"
expect_has "changelog heading" "$SCRATCH/cl.md" "## v1.0.1 — 2026-01-02"
expect_has "changelog summary" "$SCRATCH/cl.md" "$summary"
expect_has "changelog What's new" "$SCRATCH/cl.md" "- Add a dashboard (#1)"
expect_has "changelog Fixes" "$SCRATCH/cl.md" "## Fixes"
expect_lacks "changelog has no update table" "$SCRATCH/cl.md" "How to update"
expect_lacks "changelog has no limitations" "$SCRATCH/cl.md" "Known limitations"
expect_lacks "changelog drops bot commit" "$SCRATCH/cl.md" "counter ledger"

printf '\n%s passed, %s failed\n' "$pass" "$fail"
[ "$fail" -eq 0 ]
