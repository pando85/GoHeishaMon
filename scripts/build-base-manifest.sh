#!/bin/sh
# scripts/build-base-manifest.sh — the unsigned manifest of a signed base image.
#
# The console base update (docs/cz-taw1b-ab-base-update.md) installs the generic CZ-TAW1B
# rootfs squashfs that factory/build.sh produced, into the inactive A/B slot. The owner
# downloads three release assets and uploads them in the web console:
#
#   goheishamon-base-cz-taw1b-rootfs.squashfs   the image, byte for byte factory/build.sh's
#   manifest-base-stable.json                   this script's output, signed in CI
#   manifest-base-stable.json.sig               64 raw Ed25519 bytes over the manifest
#
# Every name and bound comes from the device binary's own release-info (the bundle build
# already ran it under qemu), so a manifest built here is measured against exactly what the
# shipped manager enforces: component base, the target id, model, 1 MiB..slot-minus-tail size,
# and a base counter that must be above every base counter the device has installed or was
# built with.
#
# The image has to say the same thing as its manifest. The factory build writes the release
# version to /etc/gh/base-version, the base counter to /etc/gh/base-counter and the release's
# app counter to /etc/gh/app-counter-floor; each is read back out of the squashfs here and a
# mismatch is refused. An image built without a base counter cannot be published as a base.
#
# Usage:
#   scripts/build-base-manifest.sh --release-info FILE --rootfs FILE --version VER \
#       --base-counter N --app-counter N [--notes TEXT] --output DIR
#
# Output (in DIR): the image under its asset name and the manifest under its asset name,
# single line, no trailing newline. SOURCE_DATE_EPOCH pins the issued time.

set -eu

die() { printf 'build-base-manifest: %s\n' "$1" >&2; exit 1; }

info=""
rootfs=""
version=""
base_counter=""
app_counter=""
notes=""
out=""
while [ $# -gt 0 ]; do
    [ $# -ge 2 ] || die "option $1 needs a value"
    case "$1" in
        --release-info) info=$2 ;;
        --rootfs)       rootfs=$2 ;;
        --version)      version=$2 ;;
        --base-counter) base_counter=$2 ;;
        --app-counter)  app_counter=$2 ;;
        --notes)        notes=$2 ;;
        --output)       out=$2 ;;
        *) die "unknown option: $1" ;;
    esac
    shift 2
done

[ -n "$info" ] && [ -f "$info" ] || die "--release-info FILE is required (the bundle's release-info)"
[ -n "$rootfs" ] && [ -f "$rootfs" ] || die "--rootfs FILE is required (factory/build.sh's rootfs-squashfs.bin)"
[ -n "$out" ] || die "--output DIR is required"

# The version grammar of build-release-bundle.sh and src/manifest.zig.
case "$version" in
    '') die "--version is required" ;;
    *[!0-9A-Za-z.-]*) die "version has characters the manifest parser refuses: $version" ;;
    [0-9]*) ;;
    *) die "version must begin with a digit: $version" ;;
esac
[ "${#version}" -le 24 ] || die "version is longer than 24 characters: $version"

# Strict decimal, no sign, no leading zero, within u64 by a wide margin.
counter_ok() {
    case "$1" in
        '' | *[!0-9]* | 0*) return 1 ;;
    esac
    [ "${#1}" -le 18 ]
}
counter_ok "$base_counter" || die "--base-counter must be a positive decimal integer: '$base_counter'"
counter_ok "$app_counter" || die "--app-counter must be a positive decimal integer: '$app_counter'"

case "$notes" in
    *\\* | *\"* | *\'*) die "notes must not contain backslash or quote characters" ;;
esac
# Printable ASCII only: the manifest parser refuses control bytes and anything above 0x7e.
[ -z "$(printf '%s' "$notes" | LC_ALL=C tr -d ' -~')" ] || die "notes must be printable ASCII"
[ "${#notes}" -le 200 ] || die "notes are longer than 200 characters"

# --- the device's identity --------------------------------------------------
grep -q '^schema=ghm-release-info-v1$' "$info" ||
    die "release-info is not schema ghm-release-info-v1"
info_get() {
    _v=$(sed -n "s/^$1=//p" "$info" | sed -n '1p')
    [ -n "$_v" ] || die "release-info has no $1 (a manager without the console base update?)"
    printf '%s\n' "$_v"
}
ri_target=$(info_get target)
ri_key=$(info_get anchor)
ri_max_manifest=$(info_get max_manifest_bytes)
ri_asset=$(info_get asset_base)
ri_manifest=$(info_get base_manifest)
ri_model=$(info_get base_model)
ri_min=$(info_get base_min_bytes)
ri_max=$(info_get base_max_bytes)

# --- the image --------------------------------------------------------------
# squashfs 4 is little-endian on every target mksquashfs writes: the magic is "hsqs".
magic=$(head -c 4 "$rootfs" | od -An -c | tr -d ' \n')
[ "$magic" = hsqs ] || die "$rootfs is not a squashfs image (magic '$magic')"
size=$(wc -c < "$rootfs" | tr -d ' ')
[ "$size" -ge "$ri_min" ] || die "the image is $size bytes, under the $ri_min a base image is"
[ "$size" -le "$ri_max" ] ||
    die "the image is $size bytes, over the $ri_max a slot holds with its overlay tail"

command -v unsquashfs >/dev/null 2>&1 || die "unsquashfs (squashfs-tools) is required to read the image's identity"
image_file() {
    # -cat writes the file to stdout; a missing file is an error, not an empty answer.
    unsquashfs -cat "$rootfs" "$1" 2>/dev/null | sed -n '1p' || true
}
img_version=$(image_file etc/gh/base-version)
img_base=$(image_file etc/gh/base-counter)
img_app=$(image_file etc/gh/app-counter-floor)
[ "$img_version" = "$version" ] ||
    die "the image's /etc/gh/base-version is '$img_version', not $version"
[ "$img_base" = "$base_counter" ] ||
    die "the image's /etc/gh/base-counter is '$img_base', not $base_counter (build it with FACTORY_BASE_COUNTER)"
[ "$img_app" = "$app_counter" ] ||
    die "the image's /etc/gh/app-counter-floor is '$img_app', not $app_counter (build it with FACTORY_APP_COUNTER)"

# --- the manifest -----------------------------------------------------------
epoch=${SOURCE_DATE_EPOCH:-$(date +%s)}
issued=$(date -u -d "@$epoch" '+%Y-%m-%dT%H:%M:%SZ' 2>/dev/null) ||
    issued=$(date -u -r "$epoch" '+%Y-%m-%dT%H:%M:%SZ' 2>/dev/null) ||
    die "cannot format the issue time from epoch $epoch"
sha=$(sha256sum "$rootfs" | cut -d' ' -f1)

mkdir -p "$out"
cp "$rootfs" "$out/$ri_asset.tmp"
chmod 0644 "$out/$ri_asset.tmp"
mv "$out/$ri_asset.tmp" "$out/$ri_asset"

# Field order matches manager/src/manifest.zig FieldKey; min_base and min_manager are none: a
# base image replaces both, and the manager that installs it is the one that verifies it.
printf '{"ghm_release":1,"channel":"stable","component":"base","version":"%s","counter":%s,"target":"%s","models":"%s","min_base":"none","min_manager":"none","artifact":"%s","size":%s,"sha256":"%s","notes":"%s","issued":"%s","key":"%s"}' \
    "$version" "$base_counter" "$ri_target" "$ri_model" "$ri_asset" "$size" "$sha" \
    "$notes" "$issued" "$ri_key" > "$out/$ri_manifest.tmp"
msize=$(wc -c < "$out/$ri_manifest.tmp" | tr -d ' ')
[ "$msize" -le "$ri_max_manifest" ] || {
    rm -f "$out/$ri_manifest.tmp"
    die "the manifest is $msize bytes; the device reads at most $ri_max_manifest"
}
chmod 0644 "$out/$ri_manifest.tmp"
mv "$out/$ri_manifest.tmp" "$out/$ri_manifest"
printf 'base manifest: %s (%s bytes) for %s, %s bytes, base counter %s\n' \
    "$out/$ri_manifest" "$msize" "$ri_asset" "$size" "$base_counter"
