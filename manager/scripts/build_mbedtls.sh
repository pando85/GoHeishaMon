#!/bin/sh
# Builds the two Mbed TLS trees the GoHeishaMon manager links against.
#
#   native  build-native-manager   host build, used by `zig build test`
#   mips    build-mips-manager     mips-linux-musleabi / mips32r2 static, the device
#
# Both trees are configured from ../config/mbedtls_manager_config.h, so the
# crypto configuration the unit tests exercise is the one that ships. The pinned
# source is verified by digest: an unverified library is not a pinned library.
#
# Usage:
#   scripts/build_mbedtls.sh [native|mips|all]        (default: all)
#
# Environment:
#   MBEDTLS_DIR     work directory holding mbedtls-<version>   (default: /tmp/opencode)
#   MBEDTLS_TARBALL path to the downloaded release archive     (default: $MBEDTLS_DIR/mbedtls-<version>.tar.bz2)
#   JOBS            parallel make jobs per tree                (default: 4)
#
# Requires: cmake, sh, and for the mips tree a mips-linux-musleabi capable
# compiler wrapper (ZIG_CC below), which is exactly what the spike used.

set -eu

MBEDTLS_VERSION=3.6.2
# Digest of mbedtls-${MBEDTLS_VERSION}.tar.bz2 as published in the Mbed TLS
# release. Re-derive it from the release page when the version is bumped, and
# record the change in docs/m2-manager.md.
MBEDTLS_SHA256=8b54fb9bcf4d5a7078028e0520acddefb7900b3e66fec7f7175bb5b7d85ccdca
RELEASE_URL=https://github.com/Mbed-TLS/mbedtls/releases/download/mbedtls-3.6.2/mbedtls-3.6.2.tar.bz2

WORK=${MBEDTLS_DIR:-/tmp/opencode}
SRC=$WORK/mbedtls-$MBEDTLS_VERSION
TARBALL=${MBEDTLS_TARBALL:-$WORK/mbedtls-$MBEDTLS_VERSION.tar.bz2}
JOBS=${JOBS:-4}

SCRIPT_DIR=$(cd "$(dirname "$0")" 2>/dev/null && pwd) || exit 1
MANAGER_DIR=$(cd "$SCRIPT_DIR/.." 2>/dev/null && pwd) || exit 1
CONFIG=$MANAGER_DIR/config/mbedtls_manager_config.h

# A clang wrapper for the target. zig cc needs no toolchain install and is what
# the M1 spike proved out for this SoC.
ZIG_CC=${ZIG_CC:-$WORK/zig-cc}
MIPS_TARGET='mips-linux-musleabi -mcpu=mips32r2 -static'

die() {
    printf 'build_mbedtls: %s\n' "$1" >&2
    exit 1
}

fetch_source() {
    if [ -d "$SRC" ]; then
        printf 'using %s\n' "$SRC"
        return 0
    fi
    if [ ! -f "$TARBALL" ]; then
        printf 'downloading %s\n' "$RELEASE_URL"
        curl --fail --location --output "$TARBALL" "$RELEASE_URL" ||
            die "download failed; place the release tarball at $TARBALL"
    fi
    printf 'verifying digest\n'
    checksum=$(sha256sum "$TARBALL" | cut -d' ' -f1)
    [ "$checksum" = "$MBEDTLS_SHA256" ] ||
        die "digest mismatch: got $checksum want $MBEDTLS_SHA256"
    printf 'extracting\n'
    tar tjf "$TARBALL" | head -1 | grep -q "^mbedtls-$MBEDTLS_VERSION/\$" ||
        die "unexpected archive layout in $TARBALL"
    tar xjf "$TARBALL" -C "$WORK"
}

# Symbols the manager links; a tree built from a different config will not have
# them, and the failure would otherwise surface at link time with less context.
# mbedtls_x509_time_gmtime is the exception: the manager never calls it, it is
# here as a config assertion. It exists only when MBEDTLS_HAVE_TIME_DATE is
# defined, and without it Mbed TLS skips certificate expiry entirely and reports
# an expired chain as verified. A header edit that drops the define must fail
# here, not silently shrink the security of every HTTPS fetch.
require_symbols() {
    dir=$1
    for pair in "mbedcrypto:mbedtls_pkcs5_pbkdf2_hmac_ext" \
        "mbedcrypto:mbedtls_ctr_drbg_seed" \
        "mbedcrypto:mbedtls_ecp_gen_key" \
        "mbedx509:mbedtls_x509write_crt_pem" \
        "mbedx509:mbedtls_x509write_crt_set_subject_alternative_name" \
        "mbedx509:mbedtls_x509_time_gmtime" \
        "mbedtls:mbedtls_ssl_handshake"; do
        lib=${pair%%:*}
        sym=${pair#*:}
        ar="$dir/library/lib$lib.a"
        [ -f "$ar" ] || die "$ar is missing"
        if ! nm -g "$ar" 2>/dev/null | grep -q " $sym\$"; then
            die "$ar does not export $sym (wrong config header?)"
        fi
    done
    printf 'symbol check ok: %s (config %s)\n' "$(basename "$dir")" "$(sed -n '1p' "$dir/config.sha256" 2>/dev/null || echo unknown)"
}

build_tree() {
    name=$1
    shift
    # The directory is named after the digest of the config header it was built from, for two
    # reasons. build.zig can refuse a tree that does not match the header in the source tree (a
    # silent struct-layout mismatch is memory corruption in every TLS call), and two worktrees on
    # different crypto configurations stop overwriting each other's libraries.
    cfg_digest=$(sha256sum "$CONFIG" | cut -d' ' -f1)
    dir=$SRC/build-$name-$cfg_digest
    printf 'configuring %s\n' "$dir"
    # MBEDTLS_FATAL_WARNINGS=Off: upstream 3.6.2 trips clang's
    # -Wuninitialized-const-pointer in x509_crt.c on MIPS (false positive: `now`
    # is filled by the callee). Warnings stay visible, they just do not abort.
    cmake -S "$SRC" -B "$dir" \
        -DCMAKE_BUILD_TYPE=Release \
        -DMBEDTLS_CONFIG_FILE="$CONFIG" \
        -DMBEDTLS_FATAL_WARNINGS=Off \
        -DUSE_STATIC_MBEDTLS_LIBRARY=On \
        -DUSE_SHARED_MBEDTLS_LIBRARY=Off \
        -DENABLE_TESTING=Off \
        -DGEN_FILES=Off \
        "$@" >/dev/null
    printf 'building %s (-j%s)\n' "$name" "$JOBS"
    # Only the three static libraries the manager links. The upstream demo programs are not
    # part of anything here, and building them on the cross target is both wasted work and
    # fragile: zig's linker has been seen to fault while linking `generic_sum` for mips, which
    # would fail this script for a reason that has nothing to do with the manager.
    make -C "$dir" -j"$JOBS" mbedtls mbedx509 mbedcrypto >/dev/null
    # The crypto configuration is compiled into the library while Zig computes struct layouts
    # from the same header. If the two disagree, the mismatch is silent memory corruption in
    # every TLS call rather than a build error, so the digest of the header this tree was built
    # with is recorded next to it and manager/build.zig refuses a tree whose record disagrees.
    printf '%s\n' "$cfg_digest" > "$dir/config.sha256"
    require_symbols "$dir"
}

build_native() {
    build_tree native-manager
}

build_mips() {
    [ -x "$ZIG_CC" ] || {
        printf 'creating %s\n' "$ZIG_CC"
        cat > "$ZIG_CC" <<EOF
#!/bin/sh
exec zig cc -target $MIPS_TARGET "\$@"
EOF
        chmod +x "$ZIG_CC"
    }
    build_tree mips-manager -DCMAKE_SYSTEM_NAME=Generic -DCMAKE_C_COMPILER="$ZIG_CC"
}

want=${1:-all}
fetch_source
case $want in
    native) build_native ;;
    mips) build_mips ;;
    all)
        build_native
        build_mips
        ;;
    *) die "usage: $0 [native|mips|all]" ;;
esac
printf 'done\n'
