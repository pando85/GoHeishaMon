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
#   --models cz-taw1b       Model targeted by this cutover tool (default: cz-taw1b)
#   --min-base <ver>        Minimum base version     (default: none)
#   --min-manager <ver>     Minimum manager version  (default: none)
#   --notes <text>          Release notes, ≤200 chars, printable ASCII only
#   --key-id <id>           Signing key identifier   (default: from release-info)
#   --component <name>      app|manager|base         (default: app)
#   --app-binary <path>     Required for component=app; the Zig daemon built by the workflow
#   --upx                   Pack the app with upx (UPX 4.x, as the Makefile demands)
#   --output <dir>          Output directory         (default: ./release-bundle)
#   --allow-dirty           Skip dirty-tree check
#   --allow-unproven-component
#                           Ship a component the device cannot prove it can roll back
#   --mbedtls-dir <dir>     Mbed TLS source          (default: /tmp/opencode/mbedtls-<factory.env version>)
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
models="cz-taw1b"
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
mbedtls_dir=""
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

# The manifest can name other models, but the cutover build and recovery plan
# qualify only the CZ-TAW1B. Do not claim support for an untested device.
[ "$models" = cz-taw1b ] || die "model must be cz-taw1b for this cutover"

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

# C dependency pins: factory/factory.env is the single source of truth (R05).
. "$repo_root/factory/factory.env"
mbedtls_dir=${mbedtls_dir:-/tmp/opencode/mbedtls-$MBEDTLS_VERSION}
# The manager build graph carries the same version string for its buildinfo;
# drift between the two is a false release statement, so refuse it here.
pinned_mbedtls=$(sed -n 's/.*"mbedtls_version", "\([0-9.]*\)".*/\1/p' "$repo_root/manager/build.zig")
if [ "$pinned_mbedtls" != "$MBEDTLS_VERSION" ]; then
    die "manager/build.zig mbedtls_version ($pinned_mbedtls) != factory.env MBEDTLS_VERSION ($MBEDTLS_VERSION)"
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
# otherwise be published under a commit that does not contain it. The manager also
# compiles buttons/src/led.zig (the LedMode reader and writer it shares with the
# button watcher), so that file counts as manager source.
# ---------------------------------------------------------------------------

if [ -z "$allow_dirty" ]; then
    raw_status=$(cd "$repo_root" && git status --porcelain -- src/ manager/ zig/ buttons/src/led.zig 2>/dev/null) || true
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

printf '==> building the manager for mips-linux-musleabi / mips32r2 / ReleaseSafe\n'

# The bundle's own manager build goes into a separate install prefix so it does
# not overwrite a pre-built artifact the caller supplied via --app-binary. The
# workflow builds the artifact once (without -Dversion) and passes it to every
# bundle invocation; clobbering zig-out-mips/ here would embed the per-version
# string into the artifact and break the reproducibility guarantee that the
# binary is independent of the manifest version.
(
    cd "$repo_root/manager"
    zig build \
        -p zig-out-mips-bundle \
        -Dtarget=mips-linux-musleabi \
        -Dcpu=mips32r2 \
        -Doptimize=ReleaseSafe \
        -Dversion="$version" \
        -Dmbedtls-dir="$mbedtls_dir"
) || die "zig build failed. If it says the Mbed TLS libraries were not built from this tree's
    config header, run: manager/scripts/build_mbedtls.sh all"

zig_bin="$repo_root/manager/zig-out-mips-bundle/bin/goheishamon-manager"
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
# the artifact: the supplied Zig target executable, optionally packed for OTA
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
    # The application component is the Zig daemon (goheishamon-zig), not the Go binary.
    # The workflow builds it explicitly and passes it via --app-binary. A bundle without
    # a supplied artifact is a bundle without an application, which is not a release.
    die "component=app requires --app-binary with the built Zig daemon; the workflow builds it from zig/build.zig"
else
    die "component=$component ships the manager binary; pass --app-binary with the built $artifact_name"
fi

# ---------------------------------------------------------------------------
# the artifact's own ABI, read from its bytes
# ---------------------------------------------------------------------------
# The device is MIPS32 Release 2, big-endian, O32 and soft-float. An artifact for any
# other configuration runs nowhere: a little-endian binary is a different machine
# (mipsel), a hard-float one asks for coprocessor registers this SoC does not have, and
# an N32 or MIPS64 binary is refused at exec time rather than here. The check reads the
# bytes instead of the caller's intentions, so mixing up build directories cannot pass
# it, and it compares against the manager binary this same run built with the same
# pinned Zig -- a reference that exists on the trust of the toolchain, not of a comment.
#
# What this proves is the target the bytes were written for. It does not prove where they
# came from: an ELF header carries no source provenance. `app_source` below therefore
# records the path this run was handed, and the Zig version, the commit and the pinned
# library digests are recorded as facts about this run, not as claims read off the
# artifact.
# The artifact must be raw (unpacked). A UPX-packed binary has no .MIPS.abiflags section
# (UPX 4.2.4 removes it), so the soft-float check cannot run on the section. Refusing
# packed input means the builder validates the bytes it will pack, not bytes that have
# already been packed by an unknown tool with unknown flags.
if upx -t "$source_artifact" >/dev/null 2>&1; then
    die "the artifact is already UPX-packed; the builder requires raw input so it can validate the ABI before packing"
fi

printf '==> checking the artifact is a MIPS32r2 big-endian O32 soft-float executable\n'
python3 - "$source_artifact" "$zig_bin" <<'PYABI' || die "the artifact is not a MIPS32r2 BE O32 soft-float executable"
import struct
import sys


def header(fh):
    """(class, endian, machine, e_flags, section table) for an ELF32 file, or None."""
    fh.seek(0)
    ident = fh.read(16)
    if len(ident) < 16 or ident[:4] != b"\x7fELF":
        return None
    klass, endian = ident[4], ident[5]
    fmt = "<" if endian == 1 else ">"
    if klass != 1:
        return dict(klass=klass, endian=endian, machine=None, flags=None,
                    shoff=0, shentsize=0, shnum=0, shstrndx=0)
    fh.seek(16)
    raw = fh.read(36)
    if len(raw) < 36:
        return None
    # From e_type: e_type e_machine e_version e_entry e_phoff e_shoff e_flags, 24 bytes,
    # so f[5] is e_shoff and f[6] is e_flags. Then 6 bytes of padding to e_shentsize@46,
    # e_shnum@48, e_shstrndx@50.
    f = struct.unpack(fmt + "HHIIIII", raw[:24])
    shentsize, shnum, shstrndx = struct.unpack(fmt + "HHH", raw[30:36])
    return dict(klass=klass, endian=endian, machine=f[1], flags=f[6], shoff=f[5],
                shentsize=shentsize, shnum=shnum, shstrndx=shstrndx)


def abi_section(fh, h):
    """The bytes of .MIPS.abiflags, or None when the file has no such section."""
    if h["shoff"] == 0 or h["shnum"] == 0:
        return None
    fmt = "<" if h["endian"] == 1 else ">"
    fh.seek(h["shoff"] + h["shstrndx"] * h["shentsize"])
    strhdr = fh.read(h["shentsize"])
    if len(strhdr) < 24:
        return None
    str_off, str_size = struct.unpack(fmt + "II", strhdr[16:24])
    fh.seek(str_off)
    names = fh.read(str_size)
    for i in range(h["shnum"]):
        fh.seek(h["shoff"] + i * h["shentsize"])
        sh = fh.read(h["shentsize"])
        if len(sh) < 24:
            continue
        name_off, _type, _flags, _addr, off, size = struct.unpack(fmt + "IIIIII", sh[:24])
        end = names.find(b"\0", name_off)
        if end < 0 or name_off > end:
            continue
        if names[name_off:end] == b".MIPS.abiflags":
            fh.seek(off)
            return fh.read(size)
    return None


def inspect(path):
    with open(path, "rb") as fh:
        h = header(fh)
        if h is None:
            return None
        h["abi"] = abi_section(fh, h)
    return h


def mips32r2_be_o32(d):
    """ELF32, big endian, EM_MIPS, EF_MIPS_ARCH_32R2, and an O32 ABI field."""
    if d is None or d["klass"] != 1 or d["endian"] != 2 or d["machine"] != 8:
        return False
    flags = d["flags"] or 0
    if (flags & 0xF0000000) != 0x70000000:  # EF_MIPS_ARCH_32R2
        return False
    # EF_MIPS_ABI: 0 (unspecified) or 0x1000 (O32). N32 (0x4000) and N64 are not this device.
    return (flags & 0x0000F000) in (0x00000000, 0x00001000)


def soft_float(d):
    """No coprocessor registers, read from .MIPS.abiflags.

    The offset is derived rather than remembered. The same tiny C program, built with
    `zig cc -target mips-linux-musleabi` and `-target mips-linux-musleabihf`
    (both -mcpu=mips32r2 -static), gives:
        soft: 00 00 20 02 01 00 00 03   readelf: CPR1 size 0,  FP ABI: Soft float
        hard: 00 00 20 02 01 01 00 01   readelf: CPR1 size 32, FP ABI: Hard float (double)
    The first differing byte, index 5, is the encoded CPR1 size. A nonzero value asks for
    floating-point registers this SoC does not have; the kernel's answer is ENOEXEC, the
    device's answer is a dead application.
    """
    abi = d.get("abi") if d else None
    return abi is not None and len(abi) >= 8 and abi[5] == 0


want = inspect(sys.argv[1])
ref = inspect(sys.argv[2])
if not mips32r2_be_o32(want):
    print("  artifact: not an ELF32 big-endian MIPS32r2 O32 executable")
    sys.exit(1)
if not soft_float(want):
    print("  artifact: .MIPS.abiflags missing or coprocessor registers requested (hard float)")
    sys.exit(1)
if not mips32r2_be_o32(ref) or not soft_float(ref):
    # The reference is the manager this run built from the same pinned Zig and target. If it
    # is not what this file says it is, the comparison is worthless and so is the bundle.
    print("  reference manager binary is not MIPS32r2 BE O32 soft-float: nothing to compare to")
    sys.exit(1)
if want["flags"] != ref["flags"]:
    print("  artifact e_flags %#010x != the manager built here %#010x" % (want["flags"], ref["flags"]))
    sys.exit(1)
if want["abi"][:8] != ref["abi"][:8]:
    print("  artifact .MIPS.abiflags %r != the manager's %r" % (want["abi"][:8], ref["abi"][:8]))
    sys.exit(1)
print("  ok: ELF32 big-endian MIPS32r2 O32 soft-float, e_flags %#010x, ABI flags %s (as the manager)"
      % (want["flags"], "+".join("%02x" % b for b in want["abi"][:8])))
sys.exit(0)
PYABI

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
# installs nothing either, and the digest will not match anything the device expected.
# The full ABI check above ran on the bytes before packing; it is repeated here for the
# bytes that ship, because UPX is not required to preserve anything. It cannot: UPX
# 4.2.4 removes .MIPS.abiflags and the section header table from a packed MIPS
# executable (measured -- `readelf -x .MIPS.abiflags` on the packed artifact says the
# section does not exist). What survives is the ELF header, so that is what is compared,
# and it is compared against the source artifact rather than against a constant.
python3 - "$output_dir/$artifact_name" "$source_artifact" <<'PYPACKED' || die "packing changed the artifact's class, endianness, machine or MIPS flags"
import struct
import sys


def head_of(path):
    with open(path, "rb") as fh:
        ident = fh.read(16)
        if len(ident) < 16 or ident[:4] != b"\x7fELF":
            return None
        fh.seek(16)
        raw = fh.read(24)
        if len(raw) < 24:
            return None
        fmt = "<" if ident[5] == 1 else ">"
        f = struct.unpack(fmt + "HHIIIII", raw)
        return ident[4], ident[5], f[1], f[6]


packed = head_of(sys.argv[1])
source = head_of(sys.argv[2])
if packed is None or source is None:
    sys.exit(1)
klass, endian, machine, flags = packed
if klass != 1 or endian != 2 or machine != 8 or (flags & 0xF0000000) != 0x70000000:
    sys.exit(1)
sys.exit(0 if packed == source else 1)
PYPACKED

# ---------------------------------------------------------------------------
# build metadata
# ---------------------------------------------------------------------------

zig_version=$(zig version)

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
        # An ABI check does not identify a compiler or prove source provenance.
        # The workflow's independently recorded build steps identify its own input.
        printf 'app_source=%s\n' "$app_provenance"
        printf 'app_build=unverified by bundle tool (caller-supplied executable)\n'
    fi
    printf 'manager_toolchain=zig\n'
    printf 'manager_toolchain_version=%s\n' "$zig_version"
    printf 'manager_target=mips-linux-musleabi/mips32r2/ReleaseSafe\n'
    printf 'mbedtls_version=%s\n' "$MBEDTLS_VERSION"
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
        die "Re-run with --upx and the raw artifact so its ABI can be checked before packing."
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

# Inventory the intended repository build profile. The bundle tool can validate
# a supplied executable's ABI but cannot confirm the source or dependencies it
# was built with; only the workflow or equivalent build evidence can do that.
sbom_components=$(python3 - "$component" "$version" "$zig_version" "$MBEDTLS_VERSION" "$COREMQTT_VERSION" <<'PYEOF'
import json
import sys

component, version, zig_version, mbedtls_ver, coremqtt_ver = sys.argv[1:6]

# The application component is the Zig daemon. Its dependencies are the pinned Zig
# toolchain, coreMQTT and Mbed TLS (versions from factory/factory.env, the single
# source of truth), and musl libc (linked statically via -Dtarget=mips-linux-musleabi).
# The manager component is also Zig-built and links the same Mbed TLS pin.
mbedtls_dep = {
    'type': 'library',
    'name': 'Mbed TLS',
    'version': mbedtls_ver,
    'description': 'TLS library, pinned by digest in factory/factory.env',
    'purl': 'pkg:generic/mbed-tls/mbedtls@' + mbedtls_ver,
}
musl_dep = {
    'type': 'library',
    'name': 'musl',
    'version': 'target-libc',
    'description': 'musl libc, linked statically via mips-linux-musleabi target',
    'purl': 'pkg:generic/musl-libc/musl@target-libc',
}
if component == 'app':
    name = 'goheishamon-zig'
    description = 'Zig daemon for the HeatHeishaMon heat pump controller'
    dependencies = [
        {
            'type': 'library',
            'name': 'coreMQTT',
            'version': coremqtt_ver,
            'description': 'MQTT client library, pinned by digest in factory/factory.env',
            'purl': 'pkg:generic/freertos/coreMQTT@' + coremqtt_ver,
        },
        mbedtls_dep,
        musl_dep,
    ]
else:
    name = 'goheishamon-%s' % component
    description = 'Zig-built %s for the HeatHeishaMon heat pump controller' % component
    dependencies = ([mbedtls_dep] if component == 'manager' else []) + [musl_dep]

components = [
    {
        'type': 'application',
        'name': name,
        'version': version,
        'description': description,
        'purl': 'pkg:generic/pando85/GoHeishaMon/%s@%s' % (name, version),
    },
    {
        'type': 'platform',
        'name': 'zig',
        'version': zig_version,
        'description': 'Zig toolchain, pinned in the workflow',
        'purl': 'pkg:generic/ziglang/zig@%s' % zig_version,
    },
]
components += sorted(dependencies, key=lambda c: c['name'])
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
    "properties": [
      {"name": "goheishamon:inventory-scope", "value": "intended build profile; not verified against supplied executable"}
    ],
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
