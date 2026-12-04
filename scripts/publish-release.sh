#!/bin/sh
# scripts/publish-release.sh — immutable release publisher.
#
# Publishes signed release assets to a GitHub Release WITHOUT --clobber.
# If the release already exists:
#   - Downloads existing assets into a temp dir
#   - Compares SHA256SUMS, manifest, signature, and app asset byte-for-byte
#   - ALL identical → idempotent skip (metadata edit allowed)
#   - ANY difference → fail with a clear error (allocate a new version/counter)
#
# Never uses --clobber. A republish of identical bytes is safe; distinct bytes
# on the same release tag are refused.
#
# Usage:
#   scripts/publish-release.sh --tag TAG --artifacts DIR --repo REPO \
#     [--prerelease | --stable] [--extra-assets "NAME ..."] \
#     [--title TITLE] [--notes-file FILE] [--notes TEXT]
#
# The artifacts directory must contain the files listed in publish-map.txt plus
# SHA256SUMS, sbom.json, buildinfo, release-info, publish-map.txt, and every
# name given to --extra-assets (space-free filenames, e.g. the experimental
# factory install pair). Extra assets join the immutability comparison.
#
# --stable marks the release non-prerelease and Latest (owner-gated decision);
# --prerelease keeps it out of Latest. Default: full release (gh default).

set -eu

die() { printf 'publish-release: %s\n' "$1" >&2; exit 1; }

tag=""
artifacts=""
repo=""
prerelease=""
extra_assets=""
title=""
notes_file=""
notes=""

while [ $# -gt 0 ]; do
    case "$1" in
        --tag)        tag="$2"; shift 2 ;;
        --artifacts)  artifacts="$2"; shift 2 ;;
        --repo)       repo="$2"; shift 2 ;;
        --prerelease) prerelease="true"; shift ;;
        --stable)     prerelease="false"; shift ;;
        --extra-assets) extra_assets="$2"; shift 2 ;;
        --title)      title="$2"; shift 2 ;;
        --notes-file) notes_file="$2"; shift 2 ;;
        --notes)      notes="$2"; shift 2 ;;
        *)            die "unknown option: $1" ;;
    esac
done

[ -n "$tag" ]       || die "--tag is required"
[ -n "$artifacts" ] || die "--artifacts is required"
[ -n "$repo" ]      || die "--repo is required"
[ -d "$artifacts" ] || die "artifacts directory not found: $artifacts"
[ -f "$artifacts/publish-map.txt" ] || die "publish-map.txt not found in $artifacts"

# Read asset names from publish-map.txt.
get_map() { sed -n "s/^$1=//p" "$artifacts/publish-map.txt" | head -1; }
artifact=$(get_map artifact)
manifest=$(get_map manifest)
signature=$(get_map signature)

[ -n "$artifact" ] || die "publish-map.txt has no artifact="
[ -n "$manifest" ] || die "publish-map.txt has no manifest="
[ -n "$signature" ] || die "publish-map.txt has no signature="

# Build the list of files to publish.
files="$artifact $manifest $signature SHA256SUMS sbom.json buildinfo release-info publish-map.txt"

# Extra assets (e.g. the experimental factory install pair) join the upload and
# the immutability comparison. Names must be space-free and stay inside the
# artifacts directory.
for f in $extra_assets; do
    case "$f" in
        */*|*..*) die "extra asset must be a plain filename: $f" ;;
    esac
    [ -f "$artifacts/$f" ] || die "extra asset not found: $f"
    files="$files $f"
done

# Check for "latest" variants.
latest_manifest=$(get_map latest_manifest)
latest_signature=$(get_map latest_signature)
extra=""
if [ -n "$latest_manifest" ] && [ "$latest_manifest" != "$manifest" ]; then
    extra="$extra $latest_manifest"
fi
if [ -n "$latest_signature" ] && [ "$latest_signature" != "$signature" ]; then
    extra="$extra $latest_signature"
fi

# Remove the unsigned-bundle reminder if present.
rm -f "$artifacts/$manifest.sig.REQUIRED"

# Copy latest variants if they differ.
if [ -n "$latest_manifest" ] && [ "$latest_manifest" != "$manifest" ]; then
    cp "$artifacts/$manifest" "$artifacts/$latest_manifest"
fi
if [ -n "$latest_signature" ] && [ "$latest_signature" != "$signature" ]; then
    cp "$artifacts/$signature" "$artifacts/$latest_signature"
fi

# Build the metadata arguments without splitting titles, notes, or paths.
# Prerelease/Latest flags are added per path (create vs edit) below.
set --
[ -z "$title" ] || set -- "$@" --title "$title"

# Check if the release already exists.
if gh release view "$tag" --repo "$repo" >/dev/null 2>&1; then
    # Release exists. Download existing assets and compare byte-for-byte.
    tmpdir=$(mktemp -d /tmp/opencode/ghm-publish-compare.XXXXXX)
    trap 'rm -rf "$tmpdir"' EXIT

    gh release download "$tag" --repo "$repo" --dir "$tmpdir" || \
        die "failed to download existing release assets"

    # Compare each file.
    mismatch=""
    for f in $files $extra; do
        if [ -f "$artifacts/$f" ] && [ -f "$tmpdir/$f" ]; then
            if ! cmp -s "$artifacts/$f" "$tmpdir/$f"; then
                mismatch="$mismatch $f"
            fi
        elif [ -f "$artifacts/$f" ] || [ -f "$tmpdir/$f" ]; then
            mismatch="$mismatch $f(presence)"
        fi
    done

    if [ -n "$mismatch" ]; then
        die "IMMUTABILITY VIOLATION: existing release $tag has different bytes for:$mismatch.
Allocate a new version/counter. Never use --clobber to replace signed assets."
    fi

    # All identical — idempotent skip. Metadata edit is allowed.
    echo "idempotent-skip: all assets byte-identical to existing release $tag"
    # Edit metadata (title/prerelease/Latest) if requested.
    if [ "$prerelease" = false ]; then
        set -- "$@" --prerelease=false --latest
    elif [ "$prerelease" = true ]; then
        set -- "$@" --prerelease
    fi
    if [ "$#" -gt 0 ]; then
        gh release edit "$tag" --repo "$repo" "$@"
    fi
    exit 0
fi

# Release does not exist — create it against the already-pushed tag.
if [ "$prerelease" = true ]; then
    set -- "$@" --prerelease
elif [ "$prerelease" = false ]; then
    set -- "$@" --latest
fi
if [ -n "$notes_file" ]; then
    [ -f "$notes_file" ] || die "notes file missing: $notes_file"
    set -- "$@" --notes-file "$notes_file"
elif [ -n "$notes" ]; then
    set -- "$@" --notes "$notes"
fi
cd "$artifacts"
# Asset names in the build-generated map are space-free.
# shellcheck disable=SC2086
gh release create "$tag" $files $extra --repo "$repo" --verify-tag "$@"

echo "Published $tag (prerelease=${prerelease:-false})"
