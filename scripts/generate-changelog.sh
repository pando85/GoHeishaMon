#!/bin/sh
# scripts/generate-changelog.sh — produce a Markdown changelog section from git history.
#
# Emits "## v<version> — <date>", the one-line summary, then the What's new /
# Fixes / Other changes lists (rendered by render-release-notes.sh) for the
# non-merge commits between a base ref and HEAD. Conventional-commit prefixes
# are stripped and the first letter is capitalised; the release bot's own
# "docs: changelog ..." commits are skipped. Empty sections are omitted.
#
# Usage:
#   scripts/generate-changelog.sh --version <ver> --summary <text> [--since <ref>] [--date <YYYY-MM-DD>]
#
#   --version   Required. The heading version, e.g. 2.1.2 (no leading v).
#   --summary   Required. The one-line release summary.
#   --since     Base ref (exclusive). Default: the most recent tag reachable
#               from HEAD (git describe --tags --abbrev=0). If there is no
#               tag, the whole history is used.
#   --date      Heading date (default: today, UTC).
#
# No network, no writes: prints the section to stdout.

set -eu

script_dir=$(cd "$(dirname "$0")" && pwd)

version=""
since=""
summary=""
date_str=""

die() { printf 'generate-changelog: %s\n' "$1" >&2; exit 1; }

while [ $# -gt 0 ]; do
    case "$1" in
        --version) [ $# -ge 2 ] || die "--version needs a value"; version="$2"; shift 2 ;;
        --since)   [ $# -ge 2 ] || die "--since needs a value"; since="$2"; shift 2 ;;
        --summary) [ $# -ge 2 ] || die "--summary needs a value"; summary="$2"; shift 2 ;;
        --date)    [ $# -ge 2 ] || die "--date needs a value"; date_str="$2"; shift 2 ;;
        -h|--help) sed -n '2,/^$/{ s/^# \{0,1\}//; p; }' "$0"; exit 0 ;;
        *) die "unknown option: $1" ;;
    esac
done

[ -n "$version" ] || die "--version is required"
[ -n "$summary" ] || die "--summary is required"
[ -n "$date_str" ] || date_str=$(date -u +%Y-%m-%d)

if [ -z "$since" ]; then
    since=$(git describe --tags --abbrev=0 HEAD 2>/dev/null || true)
fi

printf '## v%s — %s\n\n%s\n\n' "$version" "$date_str" "$summary"

lists=$(sh "$script_dir/render-release-notes.sh" --lists-only ${since:+--since "$since"})
if [ -n "$lists" ]; then
    # Drop the trailing blank line so the caller controls section spacing.
    printf '%s\n' "$lists" | sed -e :a -e '/^\n*$/{$d;N;ba' -e '}'
else
    printf -- '- No code changes since %s\n' "${since:-the beginning}"
fi
