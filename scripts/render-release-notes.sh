#!/bin/sh
# scripts/render-release-notes.sh — render the GitHub release body (or the
# CHANGELOG section lists) from git history.
#
# Usage:
#   scripts/render-release-notes.sh --version <ver> --summary <text> \
#       [--since <ref>] [--prerelease true|false] [--factory-assets true|false] \
#       [--reflash auto|yes|no] [--counter <n>] [--base-counter <n>] [--repo owner/name] \
#       [--key-id <id>] [--limitations <file>]
#   scripts/render-release-notes.sh --validate-summary --summary <text>
#   scripts/render-release-notes.sh --lists-only [--since <ref>]
#
#   --version       Required. Release version without the leading v.
#   --summary       Required. One line, at most 200 characters.
#   --since         Previous tag (exclusive base of the change list and of the
#                   reflash detection). Missing or unresolvable: the whole
#                   history is listed and the release is assumed to need a reflash.
#   --prerelease    true adds the "not promoted to Latest" line (default false).
#   --factory-assets  true adds the factory image pair, the stock -> v2 install (default false; the release workflows pass true).
#   --reflash       auto (default) decides from the files changed since --since:
#                   manager/, buttons/, factory/, OS/, scripts/cutover-* => yes.
#   --counter       Release counter recorded in the Downloads table.
#   --base-counter  This release publishes the signed base image with this base counter:
#                   v2 devices install it from the console (no reflash), and the
#                   Downloads table lists the image and its manifest.
#   --repo          owner/name for links (default pando85/GoHeishaMon).
#   --key-id        Signing key id (default: comment of manager/trust/release-signing.pub).
#   --limitations   Known-limitations file (default docs/releases/known-limitations.md).
#   --validate-summary  Only check --summary and exit.
#   --lists-only    Print only the What's new / Fixes / Other changes sections
#                   (used by generate-changelog.sh).
#
# Reads git history from the current directory. Markdown goes to stdout; the
# reflash decision is logged to stderr.

set -eu

script_dir=$(cd "$(dirname "$0")" && pwd)
root_dir=$(cd "$script_dir/.." && pwd)

version=""
since=""
summary=""
summary_set=false
prerelease=false
factory=false
reflash=auto
counter=""
base_counter=""
repo="pando85/GoHeishaMon"
key_id=""
limitations="$root_dir/docs/releases/known-limitations.md"
mode=release

die() { printf 'render-release-notes: %s\n' "$1" >&2; exit 1; }

while [ $# -gt 0 ]; do
    case "$1" in
        --version)         [ $# -ge 2 ] || die "--version needs a value"; version="$2"; shift 2 ;;
        --since)           [ $# -ge 2 ] || die "--since needs a value"; since="$2"; shift 2 ;;
        --summary)         [ $# -ge 2 ] || die "--summary needs a value"; summary="$2"; summary_set=true; shift 2 ;;
        --prerelease)      [ $# -ge 2 ] || die "--prerelease needs a value"; prerelease="$2"; shift 2 ;;
        --factory-assets)  [ $# -ge 2 ] || die "--factory-assets needs a value"; factory="$2"; shift 2 ;;
        --reflash)         [ $# -ge 2 ] || die "--reflash needs a value"; reflash="$2"; shift 2 ;;
        --counter)         [ $# -ge 2 ] || die "--counter needs a value"; counter="$2"; shift 2 ;;
        --base-counter)    [ $# -ge 2 ] || die "--base-counter needs a value"; base_counter="$2"; shift 2 ;;
        --repo)            [ $# -ge 2 ] || die "--repo needs a value"; repo="$2"; shift 2 ;;
        --key-id)          [ $# -ge 2 ] || die "--key-id needs a value"; key_id="$2"; shift 2 ;;
        --limitations)     [ $# -ge 2 ] || die "--limitations needs a value"; limitations="$2"; shift 2 ;;
        --validate-summary) mode=validate; shift ;;
        --lists-only)      mode=lists; shift ;;
        -h|--help) sed -n '2,/^$/{ s/^# \{0,1\}//; p; }' "$0"; exit 0 ;;
        *) die "unknown option: $1" ;;
    esac
done

check_summary() {
    [ "$summary_set" = true ] || die "--summary is required"
    [ -n "$summary" ] || die "summary must not be empty"
    case "$summary" in
        *[![:space:]]*) ;;
        *) die "summary must not be blank" ;;
    esac
    # A newline survives only inside the value; count lines to reject it.
    lines=$(printf '%s\n' "$summary" | wc -l | tr -d ' ')
    [ "$lines" -eq 1 ] || die "summary must be a single line"
    case "$summary" in
        *"$(printf '\r')"*) die "summary must be a single line" ;;
    esac
    len=$(printf '%s' "$summary" | wc -m | tr -d ' ')
    [ "$len" -le 200 ] || die "summary is $len characters; the limit is 200"
}

case "$prerelease" in true|false) ;; *) die "--prerelease must be true or false" ;; esac
case "$factory" in true|false) ;; *) die "--factory-assets must be true or false" ;; esac
case "$reflash" in auto|yes|no) ;; *) die "--reflash must be auto, yes or no" ;; esac
case "$base_counter" in
    '') ;;
    0*|*[!0-9]*) die "--base-counter must be a positive integer" ;;
esac

if [ "$mode" = validate ]; then
    check_summary
    exit 0
fi

# --- change list -----------------------------------------------------------

range="HEAD"
since_ok=false
if [ -n "$since" ] && git rev-parse --verify --quiet "$since^{commit}" >/dev/null 2>&1; then
    since_ok=true
    range="$since..HEAD"
elif [ -n "$since" ]; then
    printf 'render-release-notes: warning: unknown --since ref %s; listing all history\n' "$since" >&2
fi

# Classify commit subjects: F = feat, X = fix, O = everything else. The release
# bot's own bookkeeping commits (and reverts of them) are dropped. Output is
# "<K><TAB><cleaned subject>", oldest first.
classified=$(git log --no-merges --reverse --format='%s' "$range" \
    | awk '
        /^docs: changelog,? (and )?release notes( and counter ledger)? for v/ { next }
        /^Revert "docs: changelog,? (and )?release notes( and counter ledger)? for v/ { next }
        /^[ \t]*$/ { next }
        {
            s = $0; k = "O"
            if (match(s, /^[A-Za-z]+(\([^)]*\))?!?:[ \t]*/)) {
                pre = substr(s, 1, RLENGTH); rest = substr(s, RLENGTH + 1)
                t = pre; sub(/[^A-Za-z].*$/, "", t); t = tolower(t)
                if (rest != "") { s = rest }
                if (t == "feat") k = "F"
                else if (t == "fix") k = "X"
            }
            printf "%s\t%s%s\n", k, toupper(substr(s, 1, 1)), substr(s, 2)
        }')

emit_section() {
    # $1 kind, $2 heading
    items=$(printf '%s\n' "$classified" | awk -F '\t' -v k="$1" '$1 == k && NF >= 2 { sub(/^[^\t]*\t/, ""); print "- " $0 }')
    [ -n "$items" ] || return 0
    printf '## %s\n%s\n\n' "$2" "$items"
}

emit_lists() {
    emit_section F "What's new"
    emit_section X "Fixes"
    emit_section O "Other changes"
}

if [ "$mode" = lists ]; then
    emit_lists
    exit 0
fi

# --- release body ----------------------------------------------------------

[ -n "$version" ] || die "--version is required"
check_summary
if [ -z "$key_id" ]; then
    key_id=$(awk 'NF >= 3 { print $3; exit }' "$root_dir/manager/trust/release-signing.pub" 2>/dev/null || true)
    [ -n "$key_id" ] || die "cannot read the key id from manager/trust/release-signing.pub; pass --key-id"
fi
[ -f "$limitations" ] || die "known-limitations file not found: $limitations"

# Reflash decision. Fail safe: an unknown base means the base image may differ.
decision="$reflash"
reason="explicit --reflash $reflash"
if [ "$reflash" = auto ]; then
    if [ "$since_ok" != true ]; then
        decision=yes
        reason="auto: no usable --since ref, assuming the base image changed"
    else
        changed=$(git diff --name-only "$since" HEAD | grep -E '^(manager/|buttons/|factory/|OS/|scripts/cutover-)' || true)
        if [ -n "$changed" ]; then
            decision=yes
            reason="auto: base-image paths changed since $since ($(printf '%s\n' "$changed" | wc -l | tr -d ' ') files, e.g. $(printf '%s\n' "$changed" | head -n 1))"
        else
            decision=no
            reason="auto: no base-image paths changed since $since"
        fi
    fi
fi
printf 'render-release-notes: reflash=%s (%s)\n' "$decision" "$reason" >&2

blob="https://github.com/$repo/blob/v$version/docs"

printf '# GoHeishaMon %s\n\n%s\n\n' "$version" "$summary"
if [ "$prerelease" = true ]; then
    printf 'Prerelease: not promoted to Latest.\n\n'
fi

emit_lists

if [ -n "$base_counter" ]; then
    # The base image is published signed: a v2 device with the console base update installs it
    # into its other slot. Only a device without that update still needs the reflash.
    # shellcheck disable=SC2016  # literal backticks are Markdown
    v2_cell='Console → **Update** → upload `goheishamon-base-cz-taw1b-rootfs.squashfs` with `manifest-base-stable.json` and its `.sig`; after the reboot, check the console and press **Commit**. Then upload the app as usual. A v2 device without the console base update needs one reflash first: '"[docs/cz-taw1b-ab-base-update.md]($blob/cz-taw1b-ab-base-update.md)."
elif [ "$decision" = yes ]; then
    v2_cell="**This release changes the base image (console, buttons, system scripts): it needs a reflash; an app upload is not enough.** See [docs/cz-taw1b-base-update.md]($blob/cz-taw1b-base-update.md)."
else
    # shellcheck disable=SC2016  # literal backticks are Markdown
    v2_cell='Console → **Update** → upload `goheishamon-mips-linux-softfloat` with `manifest-stable.json` and its `.sig`.'
fi
if [ "$factory" = true ]; then
    stock_cell="Install the factory images (the two \`openwrt-ar71xx-*\` files below) over USB: [README: Install from the factory image](${blob%/docs}/README.md#install-from-the-factory-image-stock--v2). Set the web password on the login page (confirm with the WPS button) or with a USB bundle, then sign in to the web console within one hour of the first boot, or the device goes back to Panasonic. Not yet confirmed on hardware: keep your vendor files and report the result in an issue."
else
    stock_cell="Factory images are not part of this release; use the latest release that has them."
fi

cat <<TABLE
## How to update

| You are running | What to do |
|---|---|
| v2 | $v2_cell |
| 1.2.0 | Only for a device already on 1.2.0. Migrate over SSH: [docs/cz-taw1b-legacy-migration.md]($blob/cz-taw1b-legacy-migration.md) |
| Stock firmware | $stock_cell |

## Downloads

| File | For |
|---|---|
| \`goheishamon-mips-linux-softfloat\` | App update for v2 devices |
| \`manifest-stable.json\` + \`.sig\` | Signed update manifest (key \`$key_id\`${counter:+, counter $counter}) |
TABLE
if [ -n "$base_counter" ]; then
    # shellcheck disable=SC2016  # literal backticks are Markdown
    printf '%s\n' '| `goheishamon-base-cz-taw1b-rootfs.squashfs` | Base image for the console base update (v2 devices) |'
    printf '| `manifest-base-stable.json` + `.sig` | Signed base manifest (key `%s`, base counter %s) |\n' "$key_id" "$base_counter"
fi
if [ "$factory" = true ]; then
    # shellcheck disable=SC2016  # literal backticks are Markdown
    printf '%s\n' '| `openwrt-ar71xx-generic-cus531-16M-kernel.bin`, `openwrt-ar71xx-generic-cus531-16M-rootfs-squashfs.bin` | Stock → v2 install over USB (factory image) |'
fi
cat <<TABLE
| \`SHA256SUMS\`, \`sbom.json\`, \`buildinfo\` | Verification and provenance |

Verify: \`sha256sum -c SHA256SUMS\`

## Known limitations

TABLE
grep -E '^- ' "$limitations" || true
printf '\n'
if [ "$since_ok" = true ]; then
    printf '**Full changelog**: https://github.com/%s/compare/%s...v%s\n' "$repo" "$since" "$version"
fi
