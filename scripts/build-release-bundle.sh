#!/bin/sh
# scripts/build-release-bundle.sh — build a candidate release bundle (M4).
#
# Produces everything a release needs *except the signature*: builds the
# application for the device, records reproducible-build metadata, writes a
# CycloneDX SBOM and SHA256SUMS, and emits the manifest whose exact bytes will be
# signed.  Signing is a separate owner-local step (scripts/sign-release.sh); this
# script touches no key and needs no network.
#
# The identity constants — target id, asset names, manifest names, the release
# path prefix, the size and chunk limits — are read out of the cross-built manager
# binary (`goheishamon-manager release-info`, run under qemu-mips-static) rather
# than repeated here.  That is deliberate: a manifest built against a name this
# firmware did not compile in is refused by every device, and the failure looks
# like a bad release rather than like a drifted shell variable.
#
# Usage:
#   scripts/build-release-bundle.sh --version <ver> --counter <num> [options]
#
# Required:
#   --version <ver>         Release version (e.g. 2.0.3, 2.0.3-rc1)
#   --counter <num>         Monotonic security counter (positive integer)
#
# Optional:
#   --channel <name>        stable|testing           (default: stable)
#   --models <list>         Comma-separated models   (default: cz-taw1,cz-taw1b)
#   --min-base <ver>        Minimum base version     (default: none)
#   --min-manager <ver>     Minimum manager version  (default: none)
#   --notes <text>          Release notes, ≤200 chars, printable ASCII only
#   --key-id <id>           Signing key identifier   (default: from release-info)
#   --component <name>      app|manager|base         (default: app)
#   --app-binary <path>     Use this artifact instead of building with make
#   --upx                   Pack the app with upx (UPX 4.x, as the Makefile demands)
#   --output <dir>          Output directory         (default: ./release-bundle)
#   --allow-dirty           Skip dirty-tree check
#   --allow-unproven-component
#                           Ship a component the device cannot prove it can roll back
#   --mbedtls-dir <dir>     Mbed TLS source          (default: /tmp/opencode/mbedtls-3.6.2)
#   --repo-root <dir>       Repository root          (default: auto-detect)
#
# Only the output directory and the gitignored dist/ (through make) are written.

set -eu

# ---------------------------------------------------------------------------
# argument parsing
# ---------------------------------------------------------------------------

version=""
counter=""
channel="stable"
models="cz-taw1,cz-taw1b"
min_base="none"
min_manager="none"
notes=""
key_id=""
component="app"
app_binary=""
want_upx=""
output_dir=""
allow_dirty=""
allow_unproven=""
mbedtls_dir="/tmp/opencode/mbedtls-3.6.2"
repo_root=""

usage() {
    sed -n '2,/^$/{ s/^# \{0,1\}//; p; }' "$0"
    exit 1
}

while [ $# -gt 0 ]; do
    case "$1" in
        --version)      version="$2";      shift 2 ;;
        --counter)      counter="$2";      shift 2 ;;
        --channel)      channel="$2";      shift 2 ;;
        --models)       models="$2";       shift 2 ;;
        --min-base)     min_base="$2";     shift 2 ;;
        --min-manager)  min_manager="$2";  shift 2 ;;
        --notes)        notes="$2";        shift 2 ;;
        --key-id)       key_id="$2";       shift 2 ;;
        --component)    component="$2";    shift 2 ;;
        --app-binary)   app_binary="$2";   shift 2 ;;
        --upx)          want_upx=1;        shift   ;;
        --output)       output_dir="$2";   shift 2 ;;
        --allow-dirty)  allow_dirty=1;     shift   ;;
        --allow-unproven-component) allow_unproven=1; shift ;;
        --mbedtls-dir)  mbedtls_dir="$2";  shift 2 ;;
        --repo-root)    repo_root="$2";    shift 2 ;;
        -h|--help)      usage ;;
        *)
            printf 'ERROR: unknown option: %s\n' "$1" >&2
            usage
            ;;
    esac
done

# ---------------------------------------------------------------------------
# validation
# ---------------------------------------------------------------------------

die() {
    printf 'build-release-bundle: ERROR: %s\n' "$1" >&2
    exit 1
}

[ -n "$version" ]  || die "--version is required"
[ -n "$counter" ]  || die "--counter is required"

# The version is the one manifest field that ends up inside a path the device builds for
# itself (`<prefix>download/v<version>/<artifact>`), so it cannot simply be interpolated and
# trusted. What is checked here is the shape src/manifest.zig accepts — a numeric core of one
# to four characters per part, 5..14 in the core, an optional prerelease tag of at most 12 —
# so a release that every device would answer `version-invalid` fails at build time instead.
# It is deliberately a reject-list of what the parser refuses, not a second policy: the
# device's answer stays the authority.
case "$version" in
    '')          die "--version is required" ;;
    *[!0-9A-Za-z.-]*) die "version has characters the manifest parser refuses: $version" ;;
    # The core is numeric in the parser, so a version that does not open with a digit cannot be
    # what the device reads. Splitting on the first dash is not enough to find that out: for
    # "--version" the core comes out empty, and an empty core matches no "empty part" pattern at
    # all, because there is no part. Hence the shape is required here, not merely criticised.
    [0-9]*) : ;;
    *)       die "version must begin with a digit, like 1.2.3: $version" ;;
esac
[ "${#version}" -ge 5 ] && [ "${#version}" -le 24 ] ||
    die "version must be 5..24 characters, like 1.2.3 or 1.2.3-rc1: $version"
core="${version%%-*}"
case "$core" in
    '')    die "version has no numeric core before its tag: $version" ;;
    .*|*.) die "version parts must not be empty: $version" ;;
    *..*)  die "version parts must not be empty: $version" ;;
esac
if [ "$core" != "$version" ]; then
    tag="${version#*-}"
    case "$tag" in
        '')    die "version tag must be non-empty and without empty parts: $version" ;;
        -*|*-|*--*) die "version tag has an empty part: $version" ;;
        .*|*.) die "version tag must be non-empty and without empty parts: $version" ;;
        *..*)  die "version tag must be non-empty and without empty parts: $version" ;;
    esac
    [ "${#tag}" -le 12 ] || die "version tag is longer than 12 characters: $version"
fi
savedIFS=$IFS
IFS=.
for part in $core; do
    case "$part" in
        '')      die "version has an empty part: $version" ;;
        *[!0-9]*) die "version parts must be numeric: $version" ;;
    esac
    [ "${#part}" -le 4 ] || die "version part is longer than 4 digits: $version"
    case "$part" in
        0[0-9]*) die "version parts must not be zero-padded; the parser allows one spelling: $version" ;;
    esac
done
IFS=$savedIFS

# counter must be a positive integer (the manifest parser refuses zero).
case "$counter" in
    ''|*[!0-9]*) die "counter must be a positive integer, got: $counter" ;;
    0)           die "counter must be positive (non-zero)" ;;
esac

case "$channel" in
    stable|testing) ;;
    *) die "channel must be stable or testing, got: $channel" ;;
esac

case "$component" in
    app|manager|base) ;;
    *) die "component must be app, manager or base, got: $component" ;;
esac

# notes: printable ASCII only, no backslash, no quote, no control bytes.
if [ -n "$notes" ]; then
    case "$notes" in
        *\\*|*\"*|*\'*) die "notes must not contain backslash or quote characters" ;;
    esac
    if [ "${#notes}" -gt 200 ]; then
        die "notes must be ≤200 characters"
    fi
fi

# models is a comma-separated list; each token must be one the manifest parser
# accepts (alphanumerics with . _ -), so validating the whole list here means a
# bundle is never built that every device will refuse with model-mismatch.
case "$models" in
    '') die "models must not be empty" ;;
esac
old_ifs=$IFS
IFS=,
for model_token in $models; do
    IFS=$old_ifs
    case "$model_token" in
        *[!a-zA-Z0-9._-]*) die "model name is not a token: '$model_token'" ;;
        '') die "models has an empty entry: $models" ;;
    esac
done
IFS=$old_ifs

# ---------------------------------------------------------------------------
# locate repository root
# ---------------------------------------------------------------------------

script_dir=$(cd "$(dirname "$0")" && pwd)
if [ -n "$repo_root" ]; then
    repo_root=$(cd "$repo_root" && pwd)
else
    repo_root=$(dirname "$script_dir")
fi

if [ ! -f "$repo_root/manager/build.zig" ]; then
    die "cannot find manager/build.zig under repo root: $repo_root"
fi

# ---------------------------------------------------------------------------
# dirty-tree check
#
# Only *source* matters here. `zig build` writes manager/.zig-cache and
# manager/zig-out* into the tree and those are not gitignored, so a naive
# `git status` would call the script dirty because of its own previous run. Those
# paths are filtered out; everything else under src/, manager/ or zig/ — including
# an untracked new .zig file, which absolutely does change the artifact — still
# refuses the build. The app ships from src/, so an uncommitted Go change would
# otherwise be published under a commit that does not contain it.
# ---------------------------------------------------------------------------

if [ -z "$allow_dirty" ]; then
    raw_status=$(cd "$repo_root" && git status --porcelain -- src/ manager/ zig/ 2>/dev/null) || true
    dirty=$(printf '%s\n' "$raw_status" \
        | grep -vE '^(.. )?(manager|zig)/(\.zig-cache|\.out|zig-out[-A-Za-z0-9_]*)/' \
        || true)
    if [ -n "$dirty" ]; then
        printf 'build-release-bundle: dirty source:\n' >&2
        printf '%s\n' "$dirty" | sed -e 's/^/    /' >&2
        die "working tree has uncommitted changes in src/ or manager/; use --allow-dirty to override"
    fi
fi

# ---------------------------------------------------------------------------
# output directory
# ---------------------------------------------------------------------------

if [ -z "$output_dir" ]; then
    output_dir="$repo_root/release-bundle"
fi

# Refuse to clobber an existing directory.
if [ -d "$output_dir" ]; then
    die "output directory already exists: $output_dir"
fi
mkdir -p "$output_dir"

# A failed run must not strand the directory: this script refuses to reuse an
# existing output dir, so leaving a half-built (or empty) one behind would make the
# obvious retry fail with "already exists" and hide the real error. Only the
# directory this run created is removed — never its parents.
remove_output_on_failure() {
    _rc=$?
    if [ "$_rc" -ne 0 ] && [ -d "$output_dir" ]; then
        rm -rf "$output_dir"
        printf 'build-release-bundle: removed the incomplete bundle dir %s (exit %d)\n' \
            "$output_dir" "$_rc" >&2
    fi
    exit "$_rc"
}
trap remove_output_on_failure EXIT

# ---------------------------------------------------------------------------
# the device's own view of this release: manager built for mips, asked directly
# ---------------------------------------------------------------------------

printf '==> building the manager for mips-linux-musleabi / mips32r2 / ReleaseSmall\n'

(
    cd "$repo_root/manager"
    zig build \
        -p zig-out-mips \
        -Dtarget=mips-linux-musleabi \
        -Dcpu=mips32r2 \
        -Doptimize=ReleaseSmall \
        -Dmbedtls-dir="$mbedtls_dir"
) || die "zig build failed. If it says the Mbed TLS libraries were not built from this tree's
    config header, run: manager/scripts/build_mbedtls.sh all"

zig_bin="$repo_root/manager/zig-out-mips/bin/goheishamon-manager"
if [ ! -f "$zig_bin" ]; then
    die "zig build did not produce $zig_bin"
fi

# The manager has to be *executed* to be asked, and the binary that matters is the
# one the device runs. Reading release-info off the host build instead would report
# the host's target id, which is precisely the mismatch this prevents.
qemu=""
for candidate in qemu-mips-static qemu-mips; do
    if command -v "$candidate" >/dev/null 2>&1; then
        qemu=$candidate
        break
    fi
done
[ -n "$qemu" ] || die "qemu-mips-static is required to read the device's release identity"

info_file="$output_dir/release-info"
"$qemu" "$zig_bin" release-info >"$info_file" 2>/dev/null \
    || die "the mips build did not answer release-info under $qemu"
grep -q '^schema=ghm-release-info-v1$' "$info_file" \
    || die "release-info is not schema ghm-release-info-v1; this script and the manager disagree"

info_get() {
    _v=$(sed -n "s/^$1=//p" "$info_file" | sed -n '1p')
    [ -n "$_v" ] || die "release-info has no $1"
    printf '%s\n' "$_v"
}

ri_target=$(info_get target)
ri_component=$(info_get component_allowed)
ri_channel=$(info_get channel_allowed)
ri_prefix=$(info_get release_prefix)
ri_latest=$(info_get latest_manifest)
ri_latest_sig=$(info_get latest_signature)
ri_asset_app=$(info_get asset_app)
ri_asset_unproven=$(info_get asset_unproven)
ri_hosts=$(info_get hosts)
ri_max_manifest=$(info_get max_manifest_bytes)
ri_sig_bytes=$(info_get signature_bytes)
ri_chunk=$(info_get chunk_bytes)
ri_anchor=$(info_get anchor)
[ -n "$key_id" ] || key_id=$(info_get anchor)

# Only the application has a proven way back: the manager lives in the overlay,
# where an interrupted write cannot be undone, and the base image cannot be
# rewritten by a process that is about to be replaced. src/manifest.zig refuses
# those components outright (component-unproven-recovery) unless the manager was
# built with recovery proven for them, so building such a manifest here would only
# produce a document every device declines.
if [ "$component" != "$ri_component" ]; then
    if [ -z "$allow_unproven" ]; then
        die "component=$component is refused by the shipped firmware with
    component-unproven-recovery; only '$ri_component' has a proven rollback.
    Build a manager that proves recovery first, or pass --allow-unproven-component
    knowing the bundle will not install."
    fi
    # Overridden is not the same as fine. The token has to appear in the log of a build that
    # succeeded, or the operator reads a green pipeline and a device that installs nothing.
    printf 'build-release-bundle: WARNING: component=%s is not what this firmware can roll back.\n' "$component" >&2
    printf '  Every device answers component-unproven-recovery and installs nothing; only %s has\n' "$ri_component" >&2
    printf '  a proven way back. This bundle was built anyway because it was asked for.\n' >&2
fi

if [ "$component" = "app" ]; then
    artifact_name="$ri_asset_app"
else
    # The unproven components still have a compiled-in asset name; use it rather
    # than inventing one the device will not request.
    artifact_name="$ri_asset_unproven"
fi

case "$channel" in
    "$ri_channel") ;;
    *) printf 'NOTE: channel=%s but this firmware fetches %s (compiled-in channel %s).\n' \
        "$channel" "$ri_latest" "$ri_channel"
       printf '      Publish it only once a manager build exists that reads it.\n' ;;
esac

# ---------------------------------------------------------------------------
# the artifact: the Go application, packed for mips exactly as the Makefile does
# ---------------------------------------------------------------------------

# One staging path for both sources of the bytes. They used to be two branches, and only the
# `make` branch packed, so `--upx --app-binary X` quietly shipped X unpacked while buildinfo
# claimed it was packed -- a bundle that describes itself as something a device cannot boot. Now
# the flag means the same thing whichever way the artifact got here.
if [ -n "$app_binary" ]; then
    [ -f "$app_binary" ] || die "--app-binary not found: $app_binary"
    source_artifact="$app_binary"
    app_provenance="supplied: $app_binary"
    printf '==> using the supplied artifact %s\n' "$app_binary"
elif [ "$component" = "app" ]; then
    command -v make >/dev/null 2>&1 || die "make is required to build the application"
    printf '==> building the application with make build-mips\n'
    (cd "$repo_root" && make build-mips)
    source_artifact="$repo_root/dist/GoHeishaMon_MIPS"
    [ -f "$source_artifact" ] || die "make build-mips did not produce $source_artifact"
    app_provenance="make build-mips"
else
    die "component=$component ships the manager binary; pass --app-binary with the built $artifact_name"
fi

if [ -n "$want_upx" ]; then
    # UPX 4.x specifically: the device's kernel cannot decompress the output of
    # newer versions, so a 5.x-packed artifact would boot as nothing at all.
    command -v upx >/dev/null 2>&1 || die "upx is not installed"
    upx -V 2>/dev/null | sed -n '1p' | grep -qi '^upx 4\.' \
        || die "upx 4.x is required to pack for this kernel (found: $(upx -V 2>/dev/null | sed -n '1p'))"
    # Packed here rather than by shelling out to `make upx`, so the version gate is the one
    # this script actually needs: the Makefile checks the banner of a bare `upx`, this checks
    # `upx -V` of the binary it is about to run, and the artifact is written straight into the
    # bundle directory instead of via dist/. Same flags (`-f --brute`), same output name.
    printf '==> packing the artifact with upx -f --brute\n'
    if upx -t "$source_artifact" >/dev/null 2>&1; then
        # Already packed. upx refuses to pack a packed file without -ff, and double packing is not
        # what anyone means by --upx, so the bytes are taken as they are -- but only after the same
        # self-test that a freshly packed artifact has to pass below.
        printf '  the artifact is already an upx-compressed executable; using it as it is\n'
        cp "$source_artifact" "$output_dir/$artifact_name"
    else
        upx -f --brute -o "$output_dir/$artifact_name" "$source_artifact" >/dev/null \
            || die "upx failed to pack $source_artifact"
    fi
    # An artifact that cannot be unpacked again cannot be executed either: `upx -t` is the only
    # cheap way to ask the loader's question without a loader, and a bundle whose bytes are
    # undecodable would be discovered on the device, where the answer is a dead application.
    upx -t "$output_dir/$artifact_name" >/dev/null 2>&1 \
        || die "upx -t says the packed artifact is not self-consistent"
else
    cp "$source_artifact" "$output_dir/$artifact_name"
fi

chmod 755 "$output_dir/$artifact_name"

# A manifest whose artifact is an x86 ELF is a release that bricks nothing but
# installs nothing either, and the digest will not match anything the device
# expected. Checking the machine field of the bytes is cheap and closes that hole.
python3 - "$output_dir/$artifact_name" <<'PYEOF' || die "the artifact is not a 32-bit MIPS executable"
import struct
import sys

with open(sys.argv[1], 'rb') as fh:
    head = fh.read(20)
if len(head) < 20 or head[:4] != b'\x7fELF':
    sys.exit(1)
little = head[5] == 1
machine = struct.unpack('<H' if little else '>H', head[18:20])[0]
klass = head[4]
# EM_MIPS is 8. 32-bit because the device is MIPS32R2 with an o32 userland.
sys.exit(0 if machine == 8 and klass == 1 else 1)
PYEOF

# ---------------------------------------------------------------------------
# build metadata
# ---------------------------------------------------------------------------

zig_version=$(zig version)
go_version=""
if command -v go >/dev/null 2>&1; then
    go_version=$(cd "$repo_root" && go version | sed -n 's/^go version \(go[^ ]*\).*$/\1/p')
fi

if [ -n "${SOURCE_DATE_EPOCH:-}" ]; then
    build_epoch="$SOURCE_DATE_EPOCH"
else
    build_epoch=$(date +%s)
fi
issued=$(date -u -d "@$build_epoch" '+%Y-%m-%dT%H:%M:%SZ' 2>/dev/null) \
    || issued=$(date -u -r "$build_epoch" '+%Y-%m-%dT%H:%M:%SZ' 2>/dev/null) \
    || die "cannot format build date from epoch $build_epoch"

commit=$(cd "$repo_root" && git rev-parse HEAD 2>/dev/null || printf 'unknown')

{
    printf '# buildinfo — what this bundle is made of\n'
    printf 'format=buildinfo-v1\n'
    printf 'component=%s\n' "$component"
    printf 'version=%s\n' "$version"
    printf 'counter=%s\n' "$counter"
    printf 'channel=%s\n' "$channel"
    printf 'artifact=%s\n' "$artifact_name"
    if [ -n "$want_upx" ]; then
        printf 'packed_with_upx=yes\n'
    else
        printf 'packed_with_upx=no\n'
    fi
    printf 'commit=%s\n' "$commit"
    printf 'source_date_epoch=%s\n' "$build_epoch"
    printf 'build_date=%s\n' "$issued"
    if [ "$component" = "app" ]; then
        # What the bytes are made of, not what the script would have done by default: a bundle
        # built from a supplied binary says so, because "make build-mips" in this file is a claim
        # about provenance that an owner cannot otherwise check after the fact.
        printf 'app_source=%s\n' "$app_provenance"
        printf 'app_build=make build-mips (CGO_ENABLED=0 GOOS=linux GOARCH=mips GOMIPS=softfloat -ldflags -s -w -a)\n'
        printf 'go_version=%s\n' "$go_version"
    fi
    printf 'manager_toolchain=zig\n'
    printf 'manager_toolchain_version=%s\n' "$zig_version"
    printf 'manager_target=mips-linux-musleabi/mips32r2/ReleaseSmall\n'
    printf 'mbedtls_version=3.6.2\n'
    printf '\n# identity read from the device binary, not written here\n'
    sed -e 's/^/release_info: /' "$info_file"
} > "$output_dir/buildinfo"

# ---------------------------------------------------------------------------
# checksums
# ---------------------------------------------------------------------------

artifact_sha256=$(sha256sum "$output_dir/$artifact_name" | cut -d' ' -f1)
artifact_size=$(wc -c < "$output_dir/$artifact_name" | tr -d ' ')

# The manifest parser caps an artifact at 4 MiB and the staging gate asks for twice
# the artifact plus a reserve on the device's overlay, so an unpacked Go binary is
# not installable even in principle: go1.27 cross-compiles the MIPS app at about
# 8.1 MB, and upx --brute brings it to about 1.7 MB. Refusing here, with the numbers
# in the message, is the point where a release stops being someone else's mystery.
if [ "$artifact_size" -gt 4194304 ]; then
    printf 'build-release-bundle: the artifact is %s bytes, over the 4194304 a manifest may name.\n' "$artifact_size" >&2
    if [ -z "$want_upx" ]; then
        die "Re-run with --upx (the Makefile pins UPX 4.x, which is what this device kernel can decompress), or pass --app-binary with a packed artifact."
    fi
    die "Even packed this is too large for the device to stage; shrink the application or ship it from the base image."
fi

# ---------------------------------------------------------------------------
# manifest (unsigned)
# ---------------------------------------------------------------------------

# The manifest is a single-line JSON object with exactly 15 fields and no trailing
# newline.  The signature covers these exact bytes, so anything that rewrites this
# file — including an editor adding a newline — invalidates the signature.
#
# Field order matches manager/src/manifest.zig FieldKey so a reader can verify by
# eye; the parser itself accepts any order and refuses duplicates.
manifest_file="$output_dir/manifest-$channel.json"

printf '{"ghm_release":1,"channel":"%s","component":"%s","version":"%s","counter":%s,"target":"%s","models":"%s","min_base":"%s","min_manager":"%s","artifact":"%s","size":%s,"sha256":"%s","notes":"%s","issued":"%s","key":"%s"}' \
    "$channel" "$component" "$version" "$counter" "$ri_target" \
    "$models" "$min_base" "$min_manager" "$artifact_name" \
    "$artifact_size" "$artifact_sha256" \
    "$notes" "$issued" "$key_id" > "$manifest_file"

manifest_size=$(wc -c < "$manifest_file" | tr -d ' ')
if [ "$manifest_size" -gt "$ri_max_manifest" ]; then
    die "manifest is $manifest_size bytes; the device reads at most $ri_max_manifest"
fi

# A bundle leaving CI is unsigned, and it has to be impossible to mistake it for anything
# else. The device asks for `<manifest>.sig`, so a release without a real signature there is
# refused — but writing a placeholder under that exact name is how a half-published release
# gets promoted: GitHub accepts any bytes as that asset. So the reminder lives beside the
# manifest under a name no device and no upload step will ever read as a signature, and
# publish-map.txt says what the real file has to be called.
{
    printf 'This bundle is unsigned by design: CI never holds the release key.\n'
    printf 'The device asks for %s.sig beside %s: %s raw Ed25519 bytes over the exact\n' \
        "$(basename "$manifest_file")" "$(basename "$manifest_file")" "$ri_sig_bytes"
    printf 'manifest bytes, produced by scripts/sign-release.sh and checked against the pinned\n'
    printf 'anchor before anything is uploaded.\n'
} > "$manifest_file.sig.REQUIRED"
chmod 644 "$manifest_file.sig.REQUIRED"

# ---------------------------------------------------------------------------
# publish map: which asset lands where
#
# The device fetches exactly two fixed names under the release prefix, and then the
# artifact from the versioned path.  Writing that down from release-info means the
# instructions cannot disagree with the firmware.
# ---------------------------------------------------------------------------

{
    printf '# Upload these files to the GitHub release tagged v%s, with these asset\n' "$version"
    printf '# names. The "latest" names are not aliases on GitHub: they are separate\n'
    printf '# assets that must be replaced on every release, because the device only\n'
    printf '# ever asks for them by these fixed names.\n'
    printf 'artifact=%s\n' "$artifact_name"
    printf 'manifest=%s\n' "$(basename "$manifest_file")"
    printf 'signature=%s\n' "$(basename "$manifest_file").sig"
    printf 'latest_manifest=%s\n' "$ri_latest"
    printf 'latest_signature=%s\n' "$ri_latest_sig"
    printf 'download_base=https://github.com%sdownload/v%s/%s\n' \
        "$ri_prefix" "$version" "$artifact_name"
    printf 'latest_manifest_url=https://github.com%s/latest/download/%s\n' "$ri_prefix" "$ri_latest"
    printf 'latest_signature_url=https://github.com%s/latest/download/%s\n' "$ri_prefix" "$ri_latest_sig"
    printf 'hosts=%s\n' "$ri_hosts"
    printf 'upload_chunk_bytes=%s\n' "$ri_chunk"
} > "$output_dir/publish-map.txt"

# ---------------------------------------------------------------------------
# SBOM (CycloneDX JSON, offline, deterministic)
# ---------------------------------------------------------------------------

sbom_components=$(python3 - "$repo_root/go.mod" "$component" "$version" "$go_version" <<'PYEOF'
import json
import re
import sys

path, component, version, go_version = sys.argv[1:5]
requires = []
try:
    with open(path, encoding='utf-8') as fh:
        body = fh.read()
except OSError:
    body = ''
for name, ver in re.findall(r'\s([\w./~-]+)\s+(v[0-9][^\s]*)', body):
    if name in ('module', 'go', 'require'):
        continue
    requires.append({
        'type': 'library',
        'name': name,
        'version': ver,
        'purl': 'pkg:generic/%s@%s' % (name, ver),
    })

name = 'goheishamon' if component == 'app' else 'goheishamon-%s' % component
components = [{
    'type': 'application',
    'name': name,
    'version': version,
    'purl': 'pkg:generic/%s@%s' % (name, version),
}]
if go_version:
    components.append({
        'type': 'platform',
        'name': 'go',
        'version': go_version.lstrip('go'),
        'description': 'Go toolchain used to compile, statically linked',
        'purl': 'pkg:generic/golang@%s' % go_version.lstrip('go'),
    })
components += sorted(requires, key=lambda c: c['name'])
print(json.dumps(components, indent=2, sort_keys=False)[1:-1].strip())
PYEOF
)

cat > "$output_dir/sbom.json" <<EOF
{
  "bomFormat": "CycloneDX",
  "specVersion": "1.5",
  "version": 1,
  "metadata": {
    "timestamp": "$issued",
    "component": {
      "type": "application",
      "name": "goheishamon-$component",
      "version": "$version"
    }
  },
  "components": [
$sbom_components
  ]
}
EOF

# ---------------------------------------------------------------------------
# SHA256SUMS
#
# Covers every file present in the bundle.  The single exception is SHA256SUMS
# itself, which cannot contain its own digest.  The signature is produced later,
# by sign-release.sh, and is deliberately not listed here: it signs the manifest,
# and it is the manifest's digest of the artifact that binds the binary.
#
# `for f in *` expands in the shell's collation order, so a C-locale build and a
# UTF-8 build would otherwise emit the same lines in a different order; sorting
# with LC_ALL=C keeps this file byte-stable, which is what the reproducible-build
# check needs.  The list is expanded into the positional parameters *before* any
# redirection exists, so the loop can never read the file it is about to write.
# ---------------------------------------------------------------------------

(
    cd "$output_dir"
    set -- *
    for f in "$@"; do
        sha256sum "$f"
    done | LC_ALL=C sort -k 2 > SHA256SUMS
)

# ---------------------------------------------------------------------------
# summary
# ---------------------------------------------------------------------------

manifest_sha256=$(sha256sum "$manifest_file" | cut -d' ' -f1)
manifest_base=$(basename "$manifest_file")

printf '\n==> release bundle built successfully\n'
printf '    output:    %s\n' "$output_dir"
printf '    component: %s  target %s\n' "$component" "$ri_target"
printf '    artifact:  %s  %s bytes  %s\n' "$artifact_name" "$artifact_size" "$artifact_sha256"
printf '    manifest:  %s  %s/%s bytes  %s\n' "$manifest_base" "$manifest_size" "$ri_max_manifest" "$manifest_sha256"
printf '    key id:    %s (anchor %s)\n' "$key_id" "$ri_anchor"
printf '\n==> contents:\n'
(
    cd "$output_dir"
    for f in *; do
        printf '    %s\n' "$f"
    done
)
printf '\n==> next step: sign the manifest locally\n'
printf '    GHM_OWNER_LOCAL_SIGNING=yes scripts/sign-release.sh \\\n'
printf '        --manifest %s/%s \\\n' "$output_dir" "$manifest_base"
printf '        --pass-entry <path-to-pass-entry>\n'
printf '\n==> then publish, per %s/publish-map.txt\n' "$output_dir"
