#!/bin/sh
# scripts/generate-changelog.sh — produce a Markdown changelog section from git history.
#
# Emits a "## <version>" heading followed by one bullet per non-merge commit
# between a base ref and an end ref. Conventional-commit prefixes (feat/fix/...)
# are stripped and the subject is capitalized, matching CHANGELOG.md's style.
#
# Usage:
#   scripts/generate-changelog.sh --version <ver> [--since <ref>] [--until <ref>]
#
#   --version   Required. The heading version, e.g. 2.0.0-rc2.
#   --since     Base ref (exclusive). Default: the most recent tag reachable
#               from --until (git describe --tags --abbrev=0). If there is no
#               tag, the whole history up to --until is used.
#   --until     End ref (inclusive). Default: HEAD.
#
# No network, no writes: prints the section to stdout.

set -eu

version=""
since=""
until="HEAD"

die() { printf 'generate-changelog: %s\n' "$1" >&2; exit 1; }

while [ $# -gt 0 ]; do
    case "$1" in
        --version) version="$2"; shift 2 ;;
        --since)   since="$2";   shift 2 ;;
        --until)   until="$2";   shift 2 ;;
        -h|--help) sed -n '2,/^$/{ s/^# \{0,1\}//; p; }' "$0"; exit 0 ;;
        *) die "unknown option: $1" ;;
    esac
done

[ -n "$version" ] || die "--version is required"
git rev-parse --verify --quiet "$until" >/dev/null || die "unknown --until ref: $until"

if [ -z "$since" ]; then
    since=$(git describe --tags --abbrev=0 "$until" 2>/dev/null || true)
fi
if [ -n "$since" ]; then
    git rev-parse --verify --quiet "$since" >/dev/null || die "unknown --since ref: $since"
    range="$since..$until"
else
    range="$until"
fi

printf '## %s\n\n' "$version"

# --no-merges drops merge commits (their subjects duplicate the branch commits).
# --reverse lists oldest first so the changelog reads chronologically.
# Skip release bookkeeping: the auto-tag "docs: changelog ..." commits and their
# reverts are meta-noise, not user-facing changes.
subjects=$(git log --no-merges --reverse --format='%s' "$range" \
    | grep -vE '^docs: changelog and release notes for v|^Revert "docs: changelog and release notes for v' \
    || true)

if [ -z "$subjects" ]; then
    printf -- '- No code changes since %s\n' "${since:-the beginning}"
else
    printf '%s\n' "$subjects" | while IFS= read -r subj; do
        [ -n "$subj" ] || continue
        # Strip a conventional-commit prefix like "fix(release): " or "feat!: ".
        clean=$(printf '%s' "$subj" | sed -E 's/^[a-zA-Z]+(\([^)]*\))?!?:[[:space:]]*//')
        [ -n "$clean" ] || clean="$subj"
        # Capitalize the first character to match the existing CHANGELOG style.
        first=$(printf '%s' "$clean" | cut -c1 | tr '[:lower:]' '[:upper:]')
        rest=$(printf '%s' "$clean" | cut -c2-)
        printf -- '- %s%s\n' "$first" "$rest"
    done
fi
