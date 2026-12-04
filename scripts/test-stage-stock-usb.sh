#!/bin/sh
# scripts/test-stage-stock-usb.sh — synthetic tests for factory/stage-stock-usb.py.
#
# No secrets, no real device material, no donor images. All inputs are
# generated in a scratch directory and cleaned up on exit. The stager is
# offline qualification tooling: these tests prove its consistency checks
# bite, not that any stock updater accepts the images.
#
# Tests:
#   1. Happy path: exact vendor filenames, unchanged bytes, checksums,
#      manifest copy, NOT-FOR-FLASH marker outside usb-root.
#   2. Refusals: device-specific profile, migration preseed, wrong model,
#      invalid commit, duplicate manifest field, hash/length mismatch,
#      oversize/empty/symlink images, wrong magic, missing inputs,
#      pre-existing destination.
#   3. manifest.env is parsed, never sourced (shell metacharacters inert).

set -e

SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)
STAGER="$SCRIPT_DIR/../factory/stage-stock-usb.py"

SCRATCH=""
pass=0
fail=0
total=0

cleanup() {
	[ -n "$SCRATCH" ] && [ -d "$SCRATCH" ] && rm -rf "$SCRATCH"
}
trap cleanup EXIT

SCRATCH=$(mktemp -d "${TMPDIR:-/tmp/opencode}/stock-usb-test.XXXXXX")

die() { printf 'test-stage-stock-usb: %s\n' "$1" >&2; exit 1; }

record() {
	_name=$1; _status=$2; _note=${3:-}
	total=$((total + 1))
	case "$_status" in
		ok) pass=$((pass + 1)) ;;
		fail) fail=$((fail + 1)) ;;
	esac
	printf '  %-4s %-55s %s\n' "$_status" "$_name" "$_note"
}

[ -f "$STAGER" ] || die "stager not found at $STAGER"
command -v python3 >/dev/null 2>&1 || die "python3 is required"
command -v sha256sum >/dev/null 2>&1 || die "sha256sum is required"

K_MAGIC='\0047\0005\0031\0126'   # 27 05 19 56 — legacy U-Boot uImage
R_MAGIC='hsqs'                   # little-endian SquashFS

write_manifest() {
	_d=$1
	_kb=$(wc -c < "$_d/kernel.bin")
	_rb=$(wc -c < "$_d/rootfs-squashfs.bin")
	_ks=$(sha256sum "$_d/kernel.bin" | cut -d' ' -f1)
	_rs=$(sha256sum "$_d/rootfs-squashfs.bin" | cut -d' ' -f1)
	cat > "$_d/manifest.env" <<-EOF
	# factory image manifest — synthetic fixture
	commit=0123456789abcdef0123456789abcdef01234567
	target_model=CZ-TAW1B
	factory_profile=generic-offline
	trial_revert_env_sha256=absent-offline-only
	repository_inputs=git-archive-HEAD
	kernel_bytes=$_kb
	kernel_sha256=$_ks
	rootfs_image_bytes=$_rb
	rootfs_image_sha256=$_rs
	EOF
}

make_src() {
	# make_src DIR KERNEL_MAGIC ROOTFS_MAGIC
	mkdir -p "$1"
	printf '%b' "$2" > "$1/kernel.bin"
	dd if=/dev/zero bs=1024 count=64 >> "$1/kernel.bin" 2>/dev/null
	printf '%b' "$3" > "$1/rootfs-squashfs.bin"
	dd if=/dev/zero bs=1024 count=128 >> "$1/rootfs-squashfs.bin" 2>/dev/null
	write_manifest "$1"
}

fresh_src() {
	# fresh_src NAME — a private copy of the valid fixture
	make_src "$SCRATCH/$1" "$K_MAGIC" "$R_MAGIC"
	printf '%s' "$SCRATCH/$1"
}

expect_refusal() {
	# expect_refusal NAME SRCDIR
	_dest="$SCRATCH/out-refused-$total"
	if python3 "$STAGER" "$2" "$_dest" > "$SCRATCH/last-err" 2>&1; then
		record "$1" "fail" "accepted"
		return
	fi
	if [ -e "$_dest" ]; then
		record "$1" "fail" "destination left behind"
		return
	fi
	if grep -q 'refused' "$SCRATCH/last-err"; then
		record "$1" "ok"
	else
		record "$1" "fail" "no refusal message"
	fi
}

printf 'stage-stock-usb tests\n\n'
printf '%s\n' '--- Happy path ---'
printf '\n'

SRC=$(fresh_src happy)
DEST="$SCRATCH/out-happy"
if python3 "$STAGER" "$SRC" "$DEST" > "$SCRATCH/last-err" 2>&1; then
	record "happy path: staging succeeds" "ok"
else
	record "happy path: staging succeeds" "fail" "$(head -1 "$SCRATCH/last-err")"
fi

_names=$(ls -A "$DEST/usb-root" 2>/dev/null | sort | tr '\n' ' ')
if [ "$_names" = "openwrt-ar71xx-generic-cus531-16M-kernel.bin openwrt-ar71xx-generic-cus531-16M-rootfs-squashfs.bin " ]; then
	record "happy path: usb-root holds exactly the vendor pair" "ok"
else
	record "happy path: usb-root holds exactly the vendor pair" "fail" "$_names"
fi

if cmp -s "$SRC/kernel.bin" "$DEST/usb-root/openwrt-ar71xx-generic-cus531-16M-kernel.bin" &&
	cmp -s "$SRC/rootfs-squashfs.bin" "$DEST/usb-root/openwrt-ar71xx-generic-cus531-16M-rootfs-squashfs.bin"; then
	record "happy path: staged bytes unchanged" "ok"
else
	record "happy path: staged bytes unchanged" "fail"
fi

if (cd "$DEST" && sha256sum -c sha256sums.txt >/dev/null 2>&1); then
	record "happy path: sha256sums.txt verifies" "ok"
else
	record "happy path: sha256sums.txt verifies" "fail"
fi

if cmp -s "$SRC/manifest.env" "$DEST/manifest.env"; then
	record "happy path: manifest copied verbatim" "ok"
else
	record "happy path: manifest copied verbatim" "fail"
fi

if [ -f "$DEST/NOT-FOR-FLASH.txt" ] && [ ! -e "$DEST/usb-root/NOT-FOR-FLASH.txt" ]; then
	record "happy path: NOT-FOR-FLASH marker outside usb-root" "ok"
else
	record "happy path: NOT-FOR-FLASH marker outside usb-root" "fail"
fi

printf '\n%s\n' '--- Refusals ---'
printf '\n'

D=$(fresh_src profile)
sed -i 's/^factory_profile=.*/factory_profile=device-specific/' "$D/manifest.env"
expect_refusal "refuses device-specific profile" "$D"

D=$(fresh_src preseed)
sed -i 's/^trial_revert_env_sha256=.*/trial_revert_env_sha256=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef/' "$D/manifest.env"
expect_refusal "refuses migration preseed (captured revert env)" "$D"

D=$(fresh_src model)
sed -i 's/^target_model=.*/target_model=CZ-TAW1/' "$D/manifest.env"
expect_refusal "refuses wrong target model" "$D"

D=$(fresh_src commit)
sed -i 's/^commit=.*/commit=deadbeef/' "$D/manifest.env"
expect_refusal "refuses invalid commit" "$D"

D=$(fresh_src dup)
printf 'commit=0123456789abcdef0123456789abcdef01234567\n' >> "$D/manifest.env"
expect_refusal "refuses duplicate manifest field" "$D"

D=$(fresh_src hash)
sed -i 's/^kernel_sha256=.*/kernel_sha256=deadbeef/' "$D/manifest.env"
expect_refusal "refuses kernel hash mismatch" "$D"

D=$(fresh_src len)
sed -i 's/^rootfs_image_bytes=.*/rootfs_image_bytes=999999/' "$D/manifest.env"
expect_refusal "refuses rootfs length mismatch" "$D"

D="$SCRATCH/oversize"
make_src "$D" "$K_MAGIC" "$R_MAGIC"
# 4 magic bytes + 1472 KiB already exceeds the 1472 KiB kernel budget
dd if=/dev/zero bs=1024 count=1472 >> "$D/kernel.bin" 2>/dev/null
write_manifest "$D"
expect_refusal "refuses oversize kernel" "$D"

D=$(fresh_src empty)
: > "$D/kernel.bin"
write_manifest "$D"
expect_refusal "refuses empty image" "$D"

D=$(fresh_src symlink)
mv "$D/rootfs-squashfs.bin" "$D/real-rootfs.bin"
ln -s real-rootfs.bin "$D/rootfs-squashfs.bin"
expect_refusal "refuses symlinked image" "$D"

D="$SCRATCH/badkmagic"
make_src "$D" 'XXXX' "$R_MAGIC"
expect_refusal "refuses wrong kernel magic" "$D"

D="$SCRATCH/badrmagic"
make_src "$D" "$K_MAGIC" 'sqsh'
expect_refusal "refuses wrong rootfs magic" "$D"

D=$(fresh_src missingimg)
rm "$D/kernel.bin"
expect_refusal "refuses missing image" "$D"

D=$(fresh_src missingmanifest)
rm "$D/manifest.env"
expect_refusal "refuses missing manifest" "$D"

D=$(fresh_src existing)
DEST_EXIST="$SCRATCH/out-existing"
mkdir -p "$DEST_EXIST"
printf 'sentinel' > "$DEST_EXIST/sentinel"
if python3 "$STAGER" "$D" "$DEST_EXIST" > "$SCRATCH/last-err" 2>&1; then
	record "refuses pre-existing destination" "fail" "accepted"
elif [ "$(cat "$DEST_EXIST/sentinel" 2>/dev/null)" = "sentinel" ] &&
	[ "$(ls -A "$DEST_EXIST" | tr '\n' ' ')" = "sentinel " ]; then
	record "refuses pre-existing destination" "ok" "untouched"
else
	record "refuses pre-existing destination" "fail" "destination modified"
fi

printf '\n%s\n' '--- Manifest is data, never code ---'
printf '\n'

D=$(fresh_src inject)
printf 'evil=$(touch %s/pwned)\n' "$SCRATCH" >> "$D/manifest.env"
DEST_INJ="$SCRATCH/out-inject"
if python3 "$STAGER" "$D" "$DEST_INJ" > "$SCRATCH/last-err" 2>&1 &&
	[ ! -e "$SCRATCH/pwned" ]; then
	record "shell metacharacters in manifest stay inert" "ok"
else
	record "shell metacharacters in manifest stay inert" "fail"
fi

printf '\nstage-stock-usb tests: %s/%s passed, %s failed\n' "$pass" "$total" "$fail"
[ "$fail" -eq 0 ] || exit 1