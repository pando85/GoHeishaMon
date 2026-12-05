#!/usr/bin/env bash
# scripts/build-slot1-image.sh — build, qualify and verify the device-bound full
# slot-1 image for a CZ-TAW1B that already runs v2 (or 1.2.0).
# Runs on the HOST. Never contacts a device and never writes outside --out.
#
# Usage:
#   scripts/build-slot1-image.sh --staging DIR --host-key FILE --out DIR \
#       --version X.Y.Z --expect-rootfs-sha256 HEX [--expect-kernel-sha256 HEX] \
#       [--repo DIR] [--min-free-mb N] [--keep-scratch] [--check-inputs]
#
#   --staging DIR              Private preseed staging tree, directory mode 0700, every
#                              file mode 0600. These 8 files are required:
#                                etc/gh/trial-revert-env  etc/gh/trial-state ("trial")
#                                etc/gh/trial-window (seconds, e.g. 600)
#                                etc/config/network  etc/config/wireless
#                                etc/config/system (scripts/seed-hostname.sh)
#                                etc/config/goheishamon.toml
#                                etc/dropbear/authorized_keys
#                              The MQTT TLS files etc/gh/mqtt-tls/{a,b}/{ca,client}.pem and
#                              client.key are optional (only if the broker uses TLS client
#                              material); nothing else is accepted.
#   --host-key FILE            Dropbear-format RSA host private key (0600) to embed,
#                              so the v2 host key can be pinned before first boot.
#   --out DIR                  Output directory (created 0700). Scratch lives under it.
#   --version X.Y.Z            Release version. Becomes FACTORY_VERSION: without it the
#                              image reports X.Y.Z-dev. HEAD must be the commit of tag
#                              vX.Y.Z in a clean checkout.
#   --expect-rootfs-sha256 HEX sha256 of the released generic rootfs-squashfs asset.
#                              The generic image built here must match it byte for byte:
#                              the proof that the private image is the released code.
#   --expect-kernel-sha256 HEX Optional: the kernel must also have this sha256 (the live
#                              device kernel). The private kernel must equal the generic
#                              kernel either way.
#   --repo DIR                 Checkout to build from (default: the one holding this
#                              script). Use it to build an older tag with a newer script.
#   --min-free-mb N            Free space required under --out (default 3072).
#   --keep-scratch             Keep the scratch trees (about 2 GB) after success.
#   --check-inputs             Validate the arguments, staging tree and host key, then
#                              stop: no repository, disk or build checks, no output.
#
# Environment:
#   FACTORY_WORK   REQUIRED (unless --check-inputs): directory holding the pinned
#                  mbedtls and coreMQTT archives (see factory/factory.env).
#   zig            on PATH, the official Zig 0.16.0 x86_64 toolchain (factory/build.sh
#                  refuses any other version).
#   MKFS_JFFS2, JFFS2DUMP, QEMU_MIPS   default to the first match on PATH.
#
# Output: OUT/ghm-slot1-full.bin (6619136 bytes, 0600), plus its md5 and sha256 on
# stdout. The staging tree, host key and every intermediate stay private to --out and
# are removed on success unless --keep-scratch is given.
set -euo pipefail
umask 077

SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)

die() { printf 'build-slot1-image: %s\n' "$1" >&2; exit 1; }
note() { printf 'build-slot1-image: %s\n' "$1"; }
usage() { sed -n '2,/^set -euo/{/^set -euo/!s/^# \{0,1\}//p}' "${BASH_SOURCE[0]}" >&2; exit 2; }

STAGING='' HOST_KEY='' OUT='' VERSION='' EXPECT_ROOTFS='' EXPECT_KERNEL='' REPO=''
MIN_FREE_MB=3072
KEEP=0
CHECK_ONLY=0

need_arg() { [ "$2" -ge 2 ] || die "$1 needs a value"; }
while [ $# -gt 0 ]; do
	case "$1" in
		--staging)              need_arg "$1" $#; STAGING=$2; shift 2 ;;
		--host-key)             need_arg "$1" $#; HOST_KEY=$2; shift 2 ;;
		--out)                  need_arg "$1" $#; OUT=$2; shift 2 ;;
		--version)              need_arg "$1" $#; VERSION=$2; shift 2 ;;
		--expect-rootfs-sha256) need_arg "$1" $#; EXPECT_ROOTFS=$2; shift 2 ;;
		--expect-kernel-sha256) need_arg "$1" $#; EXPECT_KERNEL=$2; shift 2 ;;
		--repo)                 need_arg "$1" $#; REPO=$2; shift 2 ;;
		--min-free-mb)          need_arg "$1" $#; MIN_FREE_MB=$2; shift 2 ;;
		--keep-scratch)         KEEP=1; shift ;;
		--check-inputs)         CHECK_ONLY=1; shift ;;
		-h|--help)              usage ;;
		*)                      die "unknown argument: $1 (see --help)" ;;
	esac
done

# --- arguments ---------------------------------------------------------------
[ -n "$STAGING" ] || die "--staging is required"
[ -n "$HOST_KEY" ] || die "--host-key is required"
[ -n "$OUT" ] || die "--out is required"
[ -n "$VERSION" ] || die "--version is required"
[ -n "$EXPECT_ROOTFS" ] || die "--expect-rootfs-sha256 is required (the sha256 of the released generic rootfs asset)"
[[ $VERSION =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]] && [ "${#VERSION}" -le 24 ] ||
	die "--version must look like X.Y.Z (optionally -suffix, at most 24 characters): '$VERSION'"
[[ $EXPECT_ROOTFS =~ ^[0-9a-f]{64}$ ]] || die "--expect-rootfs-sha256 must be 64 lowercase hex characters"
if [ -n "$EXPECT_KERNEL" ]; then
	[[ $EXPECT_KERNEL =~ ^[0-9a-f]{64}$ ]] || die "--expect-kernel-sha256 must be 64 lowercase hex characters"
fi
[[ $MIN_FREE_MB =~ ^[0-9]+$ ]] || die "--min-free-mb must be a whole number"

REPO=${REPO:-$(cd "$SCRIPT_DIR/.." && pwd)}
[ -d "$REPO/factory" ] && [ -d "$REPO/scripts" ] || die "not a GoHeishaMon checkout: $REPO"
REPO=$(cd "$REPO" && pwd)

# --- private inputs ----------------------------------------------------------
# mode_of FILE: octal permission bits.
mode_of() { stat -c %a -- "$1"; }

[ -d "$STAGING" ] && [ ! -L "$STAGING" ] || die "--staging is not a real directory: $STAGING"
STAGING=$(cd "$STAGING" && pwd)
[ $(( 0$(mode_of "$STAGING") & 077 )) -eq 0 ] || die "staging directory must not be accessible to group or others (chmod 700 it)"

REQUIRED_FILES="etc/config/goheishamon.toml
etc/config/network
etc/config/system
etc/config/wireless
etc/dropbear/authorized_keys
etc/gh/trial-revert-env
etc/gh/trial-state
etc/gh/trial-window"
OPTIONAL_FILES="etc/gh/mqtt-tls/a/ca.pem
etc/gh/mqtt-tls/a/client.key
etc/gh/mqtt-tls/a/client.pem
etc/gh/mqtt-tls/b/ca.pem
etc/gh/mqtt-tls/b/client.key
etc/gh/mqtt-tls/b/client.pem"

other=$(cd "$STAGING" && find . -mindepth 1 ! -type f ! -type d)
[ -z "$other" ] || die "staging holds symlinks or special files: $other"
have=$(cd "$STAGING" && find . -type f | sed 's|^\./||' | LC_ALL=C sort)
missing=$(comm -23 <(printf '%s\n' "$REQUIRED_FILES") <(printf '%s\n' "$have"))
extra=$(comm -13 <(printf '%s\n%s\n' "$REQUIRED_FILES" "$OPTIONAL_FILES" | LC_ALL=C sort) <(printf '%s\n' "$have"))
if [ -n "$missing" ] || [ -n "$extra" ]; then
	printf 'build-slot1-image: staging must hold exactly the 8 required files (plus optionally the MQTT TLS PEMs).\nmissing:\n%s\nnot allowed:\n%s\n' "$missing" "$extra" >&2
	exit 1
fi
while IFS= read -r f; do
	[ -s "$STAGING/$f" ] || die "staging file is empty: $f"
	[ "$(mode_of "$STAGING/$f")" = 600 ] || die "staging file must be mode 0600: $f"
done <<<"$have"

[ "$(tr -d '\n' <"$STAGING/etc/gh/trial-state")" = trial ] || die "etc/gh/trial-state must be exactly 'trial'"
WINDOW=$(tr -d '\n' <"$STAGING/etc/gh/trial-window")
[[ $WINDOW =~ ^[0-9]+$ ]] && [ "$WINDOW" -ge 60 ] && [ "$WINDOW" -le 86400 ] ||
	die "etc/gh/trial-window must be a number of seconds between 60 and 86400 (got '$WINDOW')"

sh "$REPO/scripts/build-preseed-overlay.sh" --staging "$STAGING" --validate-env >/dev/null ||
	die "etc/gh/trial-revert-env is not a valid captured revert environment"

# etc/config/system must be exactly what seed-hostname.sh produces for its hostname.
host=$(sed -n 's/^[[:space:]]*option[[:space:]]\{1,\}hostname[[:space:]]\{1,\}//p' "$STAGING/etc/config/system" | head -1 | tr -d "'\"")
[ -n "$host" ] || die "etc/config/system has no 'option hostname' line (generate it with scripts/seed-hostname.sh)"
chk=$(mktemp -d "${TMPDIR:-/tmp}/ghm-slot1-system.XXXXXX")
sh "$REPO/scripts/seed-hostname.sh" --staging "$chk" --hostname "$host" >/dev/null ||
	{ rm -rf "$chk"; die "hostname '$host' in etc/config/system is not valid"; }
cmp -s "$chk/etc/config/system" "$STAGING/etc/config/system" ||
	{ rm -rf "$chk"; die "etc/config/system differs from the output of scripts/seed-hostname.sh --hostname $host"; }
rm -rf "$chk"

# The collector TOML must parse; Readonly/EnableCommand are the owner's choice, so only warn.
if python3 -c 'import tomllib' 2>/dev/null; then
	python3 -I - "$STAGING/etc/config/goheishamon.toml" <<'PY' || die "etc/config/goheishamon.toml does not parse as TOML"
import sys, tomllib
c = tomllib.load(open(sys.argv[1], 'rb'))
ro, ec = c.get('Readonly'), c.get('EnableCommand')
if ro is False or ec is True:
    print('build-slot1-image: WARNING: the collector TOML allows commands to the heat pump '
          f'(Readonly={ro}, EnableCommand={ec}); that is carried into the image as is')
PY
else
	note "WARNING: python3 tomllib (3.11+) not available; the collector TOML was not parsed"
fi

[ -f "$HOST_KEY" ] && [ ! -L "$HOST_KEY" ] && [ -s "$HOST_KEY" ] || die "--host-key must be a non-empty regular file, not a symlink: $HOST_KEY"
[ "$(mode_of "$HOST_KEY")" = 600 ] || die "--host-key must be mode 0600"
hk_magic=$(head -c 11 "$HOST_KEY" | od -An -tx1 | tr -d ' \n')
[ "$hk_magic" = 000000077373682d727361 ] || die "--host-key is not a dropbear-format ssh-rsa private key"

nfiles=$(printf '%s\n' "$have" | wc -l)
if [ "$CHECK_ONLY" = 1 ]; then
	note "inputs OK (staging ${nfiles} files, trial window ${WINDOW}s, hostname '$host', host key present). Nothing built."
	exit 0
fi

# --- repository: a clean checkout at the release tag --------------------------
[ -n "${FACTORY_WORK:-}" ] || die "FACTORY_WORK is required: the directory with the pinned mbedtls and coreMQTT archives"
[ -d "$FACTORY_WORK" ] || die "FACTORY_WORK is not a directory: $FACTORY_WORK"
git -C "$REPO" rev-parse --git-dir >/dev/null 2>&1 || die "$REPO is not a git checkout"
tag_commit=$(git -C "$REPO" rev-parse --verify -q "refs/tags/v$VERSION^{commit}") ||
	die "tag v$VERSION not found in $REPO (git fetch --tags)"
commit=$(git -C "$REPO" rev-parse HEAD)
[ "$commit" = "$tag_commit" ] || die "HEAD is $commit, not the commit of tag v$VERSION ($tag_commit): git checkout v$VERSION"
[ -z "$(git -C "$REPO" status --porcelain=v1)" ] || die "the checkout is not clean"

# --- tools --------------------------------------------------------------------
command -v zig >/dev/null || die "zig not found on PATH (official Zig 0.16.0 x86_64 toolchain required)"
[ "$(zig version)" = 0.16.0 ] || die "zig $(zig version) found; factory/build.sh requires exactly 0.16.0"
MKFS_JFFS2=${MKFS_JFFS2:-$(command -v mkfs.jffs2 || true)}
JFFS2DUMP=${JFFS2DUMP:-$(command -v jffs2dump || true)}
QEMU_MIPS=${QEMU_MIPS:-$(command -v qemu-mips-static || true)}
[ -x "$MKFS_JFFS2" ] || die "mkfs.jffs2 not found (mtd-utils); set MKFS_JFFS2"
[ -x "$QEMU_MIPS" ] || die "qemu-mips-static not found; set QEMU_MIPS"
[ -n "$JFFS2DUMP" ] || JFFS2DUMP=/nonexistent
export MKFS_JFFS2 JFFS2DUMP QEMU_MIPS FACTORY_WORK
for t in python3 unsquashfs mksquashfs cmake make readelf sha256sum md5sum cmp; do
	command -v "$t" >/dev/null || die "$t is required"
done

# --- output directory and disk space -------------------------------------------
mkdir -p "$OUT"
chmod 700 "$OUT"
[ ! -L "$OUT" ] || die "--out must not be a symlink"
OUT=$(cd "$OUT" && pwd)
FINAL="$OUT/ghm-slot1-full.bin"
[ ! -e "$FINAL" ] && [ ! -L "$FINAL" ] || die "$FINAL already exists; choose a new --out"
free_mb=$(df -Pm "$OUT" | awk 'NR == 2 { print $4 }')
if [ "$free_mb" -lt "$MIN_FREE_MB" ]; then
	die "only ${free_mb} MiB free under $OUT; at least ${MIN_FREE_MB} MiB are needed (one generic plus one private build with qualify used about 2.2 GB). A full tmpfs makes qualify fail with 'No space left on device'. Pick another --out."
fi

R=$(mktemp -d "$OUT/run.XXXXXX")
chmod 700 "$R"
cleanup() {
	rc=$?
	if [ "$rc" -ne 0 ]; then
		printf 'build-slot1-image: FAILED (exit %s); scratch kept for inspection: %s\n' "$rc" "$R" >&2
	elif [ "$KEEP" = 0 ]; then
		rm -rf "$R"
	fi
}
trap cleanup EXIT

# A fresh Zig cache and fresh scratch trees for every run: a stale shared cache once
# broke the 070-repro check. TMPDIR is redirected too, away from a possibly small tmpfs.
mkdir -p "$R/tmp" "$R/zig-cache"
export TMPDIR="$R/tmp"
export ZIG_GLOBAL_CACHE_DIR="$R/zig-cache"
export SOURCE_DATE_EPOCH
SOURCE_DATE_EPOCH=$(git -C "$REPO" log -1 --format=%ct)
export FACTORY_VERSION="$VERSION"
unset FACTORY_TRIAL_REVERT_ENV_FILE FACTORY_SSH_KEYS_FILE FACTORY_DROPBEAR_HOST_KEY_FILE \
	FACTORY_NEG FACTORY_ALLOW_DIRTY FACTORY_STEPS

# Private copy of the inputs, so nothing below can modify the operator's staging tree
# (the preseed builder rewrites etc/gh/trial-window).
mkdir -p "$R/staging"
(cd "$STAGING" && find . -type f) | while IFS= read -r f; do
	install -D -m 600 "$STAGING/$f" "$R/staging/$f"
done
# Normalise the window file (no trailing newline), exactly as the preseed builder writes it.
printf '%s' "$WINDOW" >"$R/staging/etc/gh/trial-window"
install -m 600 "$HOST_KEY" "$R/host-key"

note "version $VERSION, commit $commit, SOURCE_DATE_EPOCH=$SOURCE_DATE_EPOCH, trial window ${WINDOW}s"
note "free space under --out: ${free_mb} MiB"

# --- 1. generic image: reproducibility proof -----------------------------------
G="$R/generic"
note "building and qualifying the generic image (the same bytes as the release assets)"
(
	export FACTORY_OUT="$G/image" FACTORY_SCRATCH="$G/scratch" FACTORY_QUALIFY_SCRATCH="$G/qscratch"
	export FACTORY_OUT2="$G/repro-image" FACTORY_SCRATCH2="$G/repro-scratch"
	cd "$REPO"
	factory/build.sh
	factory/qualify.sh "$FACTORY_OUT"
)
[ "$(git -C "$REPO" rev-parse HEAD)" = "$commit" ] || die "HEAD moved during the generic build"
got=$(sha256sum <"$G/image/rootfs-squashfs.bin" | cut -d' ' -f1)
[ "$got" = "$EXPECT_ROOTFS" ] ||
	die "generic rootfs sha256 $got != released asset $EXPECT_ROOTFS: this is not the released code (toolchain, FACTORY_WORK archives, version or scratch filesystem differ; --out is on $(stat -f -c %T "$OUT"), and a ZFS scratch once produced different SquashFS bytes where tmpfs matched the release). Do not flash anything built from it."
note "generic rootfs equals the release asset ($got)"
# Keep the two small artifacts, free the multi-hundred-MB scratch before the second build.
mkdir -p "$R/generic-keep"
cp "$G/image/rootfs-squashfs.bin" "$G/image/kernel.bin" "$R/generic-keep/"
rm -rf "$G"

# --- 2. private image ------------------------------------------------------------
P="$R/private"
note "building and qualifying the private image (revert env, owner keys, host key)"
(
	export FACTORY_OUT="$P/image" FACTORY_SCRATCH="$P/scratch" FACTORY_QUALIFY_SCRATCH="$P/qscratch"
	export FACTORY_OUT2="$P/repro-image" FACTORY_SCRATCH2="$P/repro-scratch"
	export FACTORY_TRIAL_REVERT_ENV_FILE="$R/staging/etc/gh/trial-revert-env"
	export FACTORY_SSH_KEYS_FILE="$R/staging/etc/dropbear/authorized_keys"
	export FACTORY_DROPBEAR_HOST_KEY_FILE="$R/host-key"
	cd "$REPO"
	factory/build.sh
	factory/qualify.sh "$FACTORY_OUT"
)
[ "$(git -C "$REPO" rev-parse HEAD)" = "$commit" ] || die "HEAD moved during the private build"

# --- 3. the kernel must be unchanged ---------------------------------------------
cmp "$P/image/kernel.bin" "$R/generic-keep/kernel.bin" || die "private kernel differs from the generic kernel"
ksha=$(sha256sum <"$P/image/kernel.bin" | cut -d' ' -f1)
if [ -n "$EXPECT_KERNEL" ] && [ "$ksha" != "$EXPECT_KERNEL" ]; then
	die "kernel sha256 $ksha != expected $EXPECT_KERNEL"
fi
note "kernel check OK: private == generic ($ksha)"

# --- 4. preseed, full slot, round-trip ----------------------------------------------
sh "$REPO/scripts/build-preseed-overlay.sh" --staging "$R/staging" \
	--rootfs "$P/image/rootfs-squashfs.bin" --out "$R/preseed.jffs2" --window "$WINDOW"
sh "$REPO/scripts/build-full-slot-image.sh" "$P/image/rootfs-squashfs.bin" "$R/preseed.jffs2" "$R/slot1-unverified.bin"

python3 -I - "$R" "$WINDOW" <<'PY'
import pathlib, struct, sys
root = pathlib.Path(sys.argv[1])
window = sys.argv[2].encode()
image = root / 'slot1-unverified.bin'
sq = (root / 'private/image/rootfs-squashfs.bin').read_bytes()
pre = (root / 'preseed.jffs2').read_bytes()
blob = image.read_bytes()
off = (len(sq) + 65535) // 65536 * 65536
assert len(blob) == 6619136 and image.stat().st_mode & 0o777 == 0o600, 'slot image size or mode'
assert blob[:len(sq)] == sq and blob[off:off + len(pre)] == pre, 'slot image does not hold the squashfs and preseed'
assert all(b == 255 for b in blob[len(sq):off]), 'padding after the squashfs is not 0xff'
assert all(b == 255 for b in blob[off + len(pre):]), 'padding after the preseed is not 0xff'
cap = len(blob) - off
assert off + len(pre) <= len(blob) and cap >= 1 << 20, ('overlay headroom below 1 MiB', off, cap)
# Walk the raw JFFS2 nodes (big-endian, uncompressed) and rebuild the file tree.
names = {1: ''}
entries = []
parts = {}
i = 0
while i < len(pre):
    if pre[i:i + 4] == b'\xff' * 4:
        i += 4
        continue
    magic, kind, size = struct.unpack_from('>HHI', pre, i)
    assert magic == 0x1985 and size >= 12 and i + size <= len(pre), 'bad JFFS2 node'
    if kind == 0xe001:      # dirent
        parent, version, ino = struct.unpack_from('>III', pre, i + 12)
        n = pre[i + 28]
        entries.append((parent, ino, pre[i + 40:i + 40 + n].decode()))
    elif kind == 0xe002:    # inode data
        ino, version, mode = struct.unpack_from('>III', pre, i + 12)
        ofs, clen, dlen, comp = struct.unpack_from('>IIIB', pre, i + 44)
        assert comp == 0 and clen == dlen and size == 68 + clen, 'compressed or odd data node'
        if mode & 0o170000 == 0o100000:
            parts.setdefault(ino, []).append((ofs, pre[i + 68:i + size]))
    else:
        assert kind in (0x2003, 0x2004), 'unknown JFFS2 node type'
    i = (i + size + 3) & ~3
while entries:
    pending = []
    for parent, ino, name in entries:
        if parent in names:
            assert ino not in names and name not in ('', '.', '..') and '/' not in name
            names[ino] = f'{names[parent]}/{name}'
        else:
            pending.append((parent, ino, name))
    assert len(pending) < len(entries), 'orphan JFFS2 dirent'
    entries = pending
packed = {}
for ino, chunks in parts.items():
    data = bytearray()
    for pos, chunk in sorted(chunks):
        assert pos == len(data), 'hole in a JFFS2 file'
        data.extend(chunk)
    packed[names[ino].lstrip('/')] = bytes(data)
stage = root / 'staging'
expected = {str(f.relative_to(stage)): f.read_bytes() for f in stage.rglob('*') if f.is_file()}
assert packed == expected, 'preseed content differs from staging'
assert len(packed) >= 8, 'preseed must hold at least the 8 required files'
assert packed['etc/gh/trial-state'].strip() == b'trial', 'trial-state'
assert packed['etc/gh/trial-window'] == window, 'trial-window'
print(f'Full slot verified: {len(sq)}-byte SquashFS; {len(pre)}-byte preseed at {off} (0x{off:x}); '
      f'overlay capacity {cap} bytes ({cap / 1048576:.2f} MiB); {len(packed)} files round-tripped')
PY

[ "$(git -C "$REPO" rev-parse HEAD)" = "$commit" ] || die "HEAD moved"
[ -z "$(git -C "$REPO" status --porcelain=v1)" ] || die "the checkout became dirty during the build"
mv -- "$R/slot1-unverified.bin" "$FINAL"
chmod 600 "$FINAL"
note "OFFLINE BUILD COMPLETE. No device action was taken."
printf '%s bytes\n' "$(wc -c <"$FINAL")"
md5sum "$FINAL"
sha256sum "$FINAL"
