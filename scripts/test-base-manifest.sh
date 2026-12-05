#!/bin/sh
# scripts/test-base-manifest.sh — tests for scripts/build-base-manifest.sh.
#
# Proves:
#   - the manifest is the exact single-line bytes the manager parses (component base, the
#     release-info's target, model, asset name, size and key), with no trailing newline;
#   - the published image is the factory image byte for byte;
#   - the image must carry the version, base counter and app counter floor its manifest
#     claims, and an image built without a base counter is refused;
#   - size bounds, the squashfs magic, counter syntax, notes and the manifest size are enforced;
#   - the release-info fixture agrees with manager/src/app.zig, so the fixture cannot drift
#     from what the device enforces;
#   - a refusal leaves no manifest behind.
#
# Requires mksquashfs and unsquashfs (squashfs-tools).
# Usage: sh scripts/test-base-manifest.sh

set -eu

SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)
REPO_ROOT=$(cd "$SCRIPT_DIR/.." && pwd)
GEN="$SCRIPT_DIR/build-base-manifest.sh"
APP_ZIG="$REPO_ROOT/manager/src/app.zig"

pass=0
fail=0
ok()  { pass=$((pass + 1)); printf 'ok    %s\n' "$1"; }
bad() { fail=$((fail + 1)); printf 'FAIL  %s\n' "$1"; }
die() { printf 'SETUP FAIL: %s\n' "$1" >&2; exit 2; }

command -v mksquashfs >/dev/null 2>&1 || die "mksquashfs is required"
command -v unsquashfs >/dev/null 2>&1 || die "unsquashfs is required"

WORK=$(mktemp -d "${TMPDIR:-/tmp}/ghm-base-manifest-test.XXXXXX")
trap 'rm -rf "$WORK"' EXIT

# --- the device's identity, checked against the source ----------------------
zig_str() { sed -n "s/^pub const $1 = \"\\([^\"]*\\)\";.*/\\1/p" "$APP_ZIG"; }
asset=$(zig_str release_asset_base)
manifest_name=$(zig_str release_base_manifest)
model=$(zig_str device_model)
slot=$(sed -n 's/^pub const base_slot_bytes = \([0-9_]*\);.*/\1/p' "$APP_ZIG" | tr -d _)
[ "$asset" = goheishamon-base-cz-taw1b-rootfs.squashfs ] || die "app.zig base asset is '$asset'"
[ "$manifest_name" = manifest-base-stable.json ] || die "app.zig base manifest is '$manifest_name'"
[ "$model" = cz-taw1b ] || die "app.zig device model is '$model'"
[ -n "$slot" ] || die "app.zig has no base_slot_bytes"
grep -q '^pub const min_base_bytes = 1024 \* 1024;' "$APP_ZIG" || die "app.zig min_base_bytes changed"
grep -q '^pub const max_base_bytes = base_slot_bytes - 3 \* 64 \* 1024;' "$APP_ZIG" || die "app.zig max_base_bytes changed"
max=$((slot - 3 * 64 * 1024))
ok "fixture identity agrees with manager/src/app.zig ($asset, $model, 1048576..$max)"

write_info() { # write_info FILE [key=value overrides...]
    f=$1
    shift
    {
        printf 'schema=ghm-release-info-v1\n'
        printf 'target=mips-linux-musl-mips32r2-softfloat\n'
        printf 'max_manifest_bytes=1024\n'
        printf 'anchor=ghm-release-2026-a\n'
        printf 'asset_base=%s\n' "$asset"
        printf 'base_manifest=%s\n' "$manifest_name"
        printf 'base_signature=%s.sig\n' "$manifest_name"
        printf 'base_model=%s\n' "$model"
        printf 'base_min_bytes=1048576\n'
        printf 'base_max_bytes=%s\n' "$max"
    } > "$f"
    for kv in "$@"; do
        k=${kv%%=*}
        if [ "$kv" = "$k" ]; then
            sed -i "/^$k=/d" "$f"
        else
            sed -i "s|^$k=.*|$kv|" "$f"
        fi
    done
}

make_image() { # make_image OUT VERSION BASE APP [PAD_BYTES]
    t="$WORK/tree.$$"
    rm -rf "$t"
    mkdir -p "$t/etc/gh"
    printf '%s\n' "$2" > "$t/etc/gh/base-version"
    [ -z "$3" ] || printf '%s\n' "$3" > "$t/etc/gh/base-counter"
    [ -z "$4" ] || printf '%s\n' "$4" > "$t/etc/gh/app-counter-floor"
    head -c "${5:-1200000}" /dev/urandom > "$t/payload"
    rm -f "$1"
    mksquashfs "$t" "$1" -all-root -noappend -quiet -no-progress >/dev/null 2>&1 ||
        mksquashfs "$t" "$1" -all-root -noappend >/dev/null 2>&1 || die "mksquashfs failed"
    rm -rf "$t"
}

gen() { # gen OUTDIR [args...]: run the generator; output in $WORK/gen.log
    o=$1
    shift
    SOURCE_DATE_EPOCH=1764927000 sh "$GEN" --output "$o" "$@" > "$WORK/gen.log" 2>&1
}

INFO="$WORK/release-info"
write_info "$INFO"
IMG="$WORK/rootfs.bin"
make_image "$IMG" 2.2.0 3 2000007

# ---------------------------------------------------------------------------
printf '\n--- a good base release\n'
# ---------------------------------------------------------------------------
o="$WORK/good"
if gen "$o" --release-info "$INFO" --rootfs "$IMG" --version 2.2.0 --base-counter 3 --app-counter 2000007 --notes "first console base"; then
    ok "the generator accepts a consistent image"
else
    bad "the generator refused a consistent image: $(cat "$WORK/gen.log")"
fi
size=$(wc -c < "$IMG" | tr -d ' ')
sha=$(sha256sum "$IMG" | cut -d' ' -f1)
want=$(printf '{"ghm_release":1,"channel":"stable","component":"base","version":"2.2.0","counter":3,"target":"mips-linux-musl-mips32r2-softfloat","models":"cz-taw1b","min_base":"none","min_manager":"none","artifact":"%s","size":%s,"sha256":"%s","notes":"first console base","issued":"2025-12-05T09:30:00Z","key":"ghm-release-2026-a"}' "$asset" "$size" "$sha")
got=$(cat "$o/$manifest_name" 2>/dev/null || true)
[ "$got" = "$want" ] && ok "the manifest is the exact expected bytes" || bad "manifest: $got"
[ "$(tail -c 1 "$o/$manifest_name" | od -An -c | tr -d ' ')" = '}' ] &&
    ok "the manifest has no trailing newline" || bad "the manifest ends in a newline"
cmp -s "$IMG" "$o/$asset" && ok "the published image is the factory image byte for byte" || bad "the published image differs"
[ "$(ls "$o" | wc -l | tr -d ' ')" = 2 ] && ok "only the image and the manifest are written" || bad "output: $(ls "$o")"

# ---------------------------------------------------------------------------
printf '\n--- the image must say what its manifest says\n'
# ---------------------------------------------------------------------------
refuse() { # refuse DESC PATTERN [generator args...]
    desc=$1
    pat=$2
    shift 2
    o="$WORK/r.$pass.$fail"
    if gen "$o" "$@"; then
        bad "$desc: accepted"
    elif ! grep -q -- "$pat" "$WORK/gen.log"; then
        bad "$desc: refused without '$pat': $(cat "$WORK/gen.log")"
    elif [ -e "$o/$manifest_name" ]; then
        bad "$desc: a manifest was left behind"
    else
        ok "$desc"
    fi
}
std() { printf '%s\n' --release-info "$INFO" --rootfs "$IMG"; }
# shellcheck disable=SC2046
refuse "a base counter the image does not carry" "base-counter is '3', not 4" $(std) --version 2.2.0 --base-counter 4 --app-counter 2000007
# shellcheck disable=SC2046
refuse "an app counter floor the image does not carry" "app-counter-floor is '2000007', not 2000008" $(std) --version 2.2.0 --base-counter 3 --app-counter 2000008
# shellcheck disable=SC2046
refuse "a version the image does not carry" "base-version is '2.2.0', not 2.2.1" $(std) --version 2.2.1 --base-counter 3 --app-counter 2000007
NOBASE="$WORK/nobase.bin"
make_image "$NOBASE" 2.2.0 "" 2000007
refuse "an image built without a base counter" "FACTORY_BASE_COUNTER" --release-info "$INFO" --rootfs "$NOBASE" --version 2.2.0 --base-counter 3 --app-counter 2000007

# ---------------------------------------------------------------------------
printf '\n--- bounds and syntax\n'
# ---------------------------------------------------------------------------
for c in 0 01 -3 3a ""; do
    # shellcheck disable=SC2046
    refuse "base counter '$c'" "base-counter must be" $(std) --version 2.2.0 --base-counter "$c" --app-counter 2000007
done
# shellcheck disable=SC2046
refuse "app counter 0" "app-counter must be" $(std) --version 2.2.0 --base-counter 3 --app-counter 0
# shellcheck disable=SC2046
refuse "a version the parser refuses" "characters the manifest parser refuses" $(std) --version '2.2.0"x' --base-counter 3 --app-counter 2000007
# shellcheck disable=SC2046
refuse "notes with a quote" "quote" $(std) --version 2.2.0 --base-counter 3 --app-counter 2000007 --notes 'say "hi"'
# shellcheck disable=SC2046
refuse "notes with a control byte" "printable ASCII" $(std) --version 2.2.0 --base-counter 3 --app-counter 2000007 --notes "$(printf 'a\tb')"
head -c 2000000 /dev/zero > "$WORK/zero.bin"
refuse "a file that is not a squashfs" "not a squashfs" --release-info "$INFO" --rootfs "$WORK/zero.bin" --version 2.2.0 --base-counter 3 --app-counter 2000007
SMALL="$WORK/small.bin"
make_image "$SMALL" 2.2.0 3 2000007 4096
refuse "an image under 1 MiB" "under the 1048576" --release-info "$INFO" --rootfs "$SMALL" --version 2.2.0 --base-counter 3 --app-counter 2000007
write_info "$WORK/info-tight" "base_max_bytes=1100000"
refuse "an image over the slot's limit" "over the 1100000" --release-info "$WORK/info-tight" --rootfs "$IMG" --version 2.2.0 --base-counter 3 --app-counter 2000007
write_info "$WORK/info-short" "max_manifest_bytes=200"
refuse "a manifest over the device's manifest limit" "reads at most 200" --release-info "$WORK/info-short" --rootfs "$IMG" --version 2.2.0 --base-counter 3 --app-counter 2000007
write_info "$WORK/info-old" "asset_base"
refuse "a manager without the base update" "release-info has no asset_base" --release-info "$WORK/info-old" --rootfs "$IMG" --version 2.2.0 --base-counter 3 --app-counter 2000007
write_info "$WORK/info-schema" "schema=ghm-release-info-v2"
refuse "a release-info of another schema" "not schema ghm-release-info-v1" --release-info "$WORK/info-schema" --rootfs "$IMG" --version 2.2.0 --base-counter 3 --app-counter 2000007

# ---------------------------------------------------------------------------
printf '\nRESULT: %d passed, %d failed\n' "$pass" "$fail"
[ "$fail" -eq 0 ] || exit 1
printf 'all base-manifest checks passed\n'
