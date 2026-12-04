#!/bin/sh
# scripts/test-preseed-overlay.sh — synthetic tests for the preseed overlay builder.
#
# No secrets, no real device material. All inputs are generated in a scratch
# directory and cleaned up on exit.
#
# Tests:
#   1. Happy path: builds and jffs2dump shows correct structure.
#   2. Oversize refusal: rootfs too large for partition.
#   3. Forbidden-path refusal: etc/shadow, etc/gh/manager/x.
#   4. Missing required inputs refusal.
#   5. Invalid revert-env refusal.
#   6. Window bounds validation.
#   7. Capacity math for both rootfs sizes (ReleaseSafe, ReleaseSmall).

set -e

SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)
BUILDER="$SCRIPT_DIR/build-preseed-overlay.sh"
MKFS_JFFS2=${MKFS_JFFS2:-/tmp/opencode/tools/mkfs.jffs2}
JFFS2DUMP=${JFFS2DUMP:-/tmp/opencode/tools/jffs2dump}

SCRATCH=""
pass=0
fail=0
total=0

cleanup() {
	[ -n "$SCRATCH" ] && [ -d "$SCRATCH" ] && rm -rf "$SCRATCH"
}
trap cleanup EXIT

SCRATCH=$(mktemp -d /tmp/opencode/preseed-test.XXXXXX)

die() { printf 'test-preseed: %s\n' "$1" >&2; exit 1; }

record() {
	_name=$1; _status=$2; _note=${3:-}
	total=$((total + 1))
	case "$_status" in
		ok) pass=$((pass + 1)) ;;
		fail) fail=$((fail + 1)) ;;
	esac
	printf '  %-4s %-50s %s\n' "$_status" "$_name" "$_note"
}

# --- valid revert env content -----------------------------------------------
VALID_BOOTCMD="bootm 0x9fD10000"
VALID_BOOTARGS="board=CUS531 console=ttyS0,115200 mtdparts=spi0.0:256k(u-boot)ro,64k(u-boot-env),6464k(rootfs1|rootfs),6464k(rootfs2|rootfs),64k(apl),64k(config),1472k(kernel1),1472k(kernel2),64k(art) rootfstype=squashfs,jffs2 noinitrd"

write_valid_revert_env() {
	_dir=$1
	mkdir -p "$_dir/etc/gh"
	printf 'bootcmd=%s\nbootargs=%s\n' "$VALID_BOOTCMD" "$VALID_BOOTARGS" > "$_dir/etc/gh/trial-revert-env"
}

write_valid_staging() {
	_dir=$1
	mkdir -p "$_dir/etc/gh" "$_dir/etc/config" "$_dir/etc/dropbear"
	printf 'trial' > "$_dir/etc/gh/trial-state"
	write_valid_revert_env "$_dir"
	# Minimal valid files for the allowlist.
	printf '# network config\n' > "$_dir/etc/config/network"
	printf '# wireless config\n' > "$_dir/etc/config/wireless"
	printf '# dropbear config\n' > "$_dir/etc/config/dropbear"
	printf '# goheishamon toml\n' > "$_dir/etc/config/goheishamon.toml"
	printf 'ssh-ed25519 AAAA... test@test\n' > "$_dir/etc/dropbear/authorized_keys"
}

# Real minimal SquashFS with the capture, padded to the target size.
make_rootfs() (
	_path=$1; _size=$2
	_fixture=$(mktemp -d "$SCRATCH/rom.XXXXXX")
	write_valid_revert_env "$_fixture"
	mksquashfs "$_fixture" "$_path" -noappend -processors 1 -no-progress >/dev/null
	truncate -s "$_size" "$_path"
	rm -rf "$_fixture"
)

# --- check tools exist ------------------------------------------------------
[ -x "$MKFS_JFFS2" ] || die "mkfs.jffs2 not found at $MKFS_JFFS2"
[ -f "$BUILDER" ] || die "builder not found at $BUILDER"

printf 'preseed overlay builder tests\n\n'

# --- Test 1: happy path -----------------------------------------------------
_t=$SCRATCH/t1
mkdir -p "$_t/staging" "$_t/out"
write_valid_staging "$_t/staging"
# The old default mkfs mode must compress this fixture, so the regression
# check cannot pass by accident with files too short to compress.
awk 'BEGIN { for (i=0; i<128; i++) print "# wireless preseed fixture" }' > "$_t/staging/etc/config/wireless"
make_rootfs "$_t/rootfs.bin" 5001216  # ReleaseSmall size

if sh "$BUILDER" --staging "$_t/staging" --rootfs "$_t/rootfs.bin" --out "$_t/out/overlay.jffs2" \
	> "$_t/build.log" 2>&1; then
	if [ -f "$_t/out/overlay.jffs2" ] && [ -s "$_t/out/overlay.jffs2" ]; then
		record "happy path: builds successfully" "ok"
	else
		record "happy path: builds successfully" "fail" "no output file"
	fi
else
	record "happy path: builds successfully" "fail" "$(tail -1 "$_t/build.log")"
fi

# Reproduce the old mkfs default and ensure both checks reject the output.
"$MKFS_JFFS2" -b -m priority -e 65536 -s 256 -q -r "$_t/staging" -o "$_t/compressed.jffs2" || die "could not build compressed fixture"
if python3 "$SCRIPT_DIR/check-preseed-jffs2.py" "$_t/compressed.jffs2" > "$_t/compressed.log" 2>&1 ||
   ! grep -q 'compressed inode (type 0x06)' "$_t/compressed.log"; then
	record "default zlib output rejected" "fail" "expected rejection of type 0x06"
else
	record "default zlib output rejected" "ok"
fi
if sh "$SCRIPT_DIR/build-full-slot-image.sh" "$_t/rootfs.bin" "$_t/compressed.jffs2" "$_t/full.bin" > "$_t/full.log" 2>&1 ||
   [ -e "$_t/full.bin" ] || ! grep -q 'incompatible preseed' "$_t/full.log"; then
	record "full-slot builder refuses compressed preseed" "fail"
else
	record "full-slot builder refuses compressed preseed" "ok"
fi

# --- Test 2: jffs2dump shows correct structure ------------------------------
if [ -x "$JFFS2DUMP" ] && [ -f "$_t/out/overlay.jffs2" ]; then
	# Detect endian from the image magic bytes.
	_magic=$(od -An -tx1 -N2 "$_t/out/overlay.jffs2" | tr -d ' \n')
	_edflag="-b"  # Default: big-endian (JFFS2 magic bytes 19 85).
	[ "$_magic" = "8519" ] && _edflag="-l"
	_dump=$("$JFFS2DUMP" -c $_edflag "$_t/out/overlay.jffs2" 2>&1) || true
	_verb=$("$JFFS2DUMP" -c -v $_edflag "$_t/out/overlay.jffs2" 2>&1) || true
	# Check that files are present in the dump.
	if printf '%s' "$_dump" | grep -q "trial-state"; then
		record "jffs2dump: shows trial-state" "ok"
	else
		record "jffs2dump: shows trial-state" "fail" "not found in dump"
	fi
	if printf '%s' "$_dump" | grep -q "goheishamon.toml"; then
		record "jffs2dump: shows goheishamon.toml" "ok"
	else
		record "jffs2dump: shows goheishamon.toml" "fail" "not found in dump"
	fi
	# Verify ownership/mode from raw inode data.
	# Verified empirically: jffs2_raw_inode offsets from node start:
	#   +12: ino, +16: version, +20: mode (Linux S_IFREG|perms BE)
	#   +24: gid (BE uint32), +28: isize (file size BE uint32)
	# uid is encoded differently (same as gid when uid=0); verify gid.
	_toml_ino=$(printf '%s\n' "$_dump" | grep "name goheishamon.toml" | sed 's/.*#ino *\([0-9]*\).*/\1/' | tr -d ' ')
	if [ -n "$_toml_ino" ]; then
		_toml_inode_line=$(printf '%s\n' "$_verb" | grep "Inode" | grep "#ino *$_toml_ino," | head -1)
		_toml_inode_off=$(printf '%s' "$_toml_inode_line" | sed 's/.*node at 0x\([0-9a-fA-F]*\).*/\1/')
		if [ -n "$_toml_inode_off" ]; then
			_mode=$(dd if="$_t/out/overlay.jffs2" bs=1 skip=$((0x$_toml_inode_off + 20)) count=4 2>/dev/null | od -An -tx1 | tr -d ' \n')
			_gid=$(dd if="$_t/out/overlay.jffs2" bs=1 skip=$((0x$_toml_inode_off + 24)) count=4 2>/dev/null | od -An -tx1 | tr -d ' \n')
			# mode=000081a0 (0o100640), gid=000001a6 (422)
			if [ "$_mode" = "000081a0" ] && [ "$_gid" = "000001a6" ]; then
				record "TOML: 0640 gid=422 verified" "ok"
			else
				record "TOML: 0640 gid=422 verified" "fail" "mode=$_mode gid=$_gid"
			fi
		else
			record "TOML: 0640 gid=422 verified" "fail" "could not find inode offset"
		fi
	fi
	# Find authorized_keys inode.
	_keys_ino=$(printf '%s\n' "$_dump" | grep "name authorized_keys" | sed 's/.*#ino *\([0-9]*\).*/\1/' | tr -d ' ')
	if [ -n "$_keys_ino" ]; then
		_keys_inode_line=$(printf '%s\n' "$_verb" | grep "Inode" | grep "#ino *$_keys_ino," | head -1)
		_keys_inode_off=$(printf '%s' "$_keys_inode_line" | sed 's/.*node at 0x\([0-9a-fA-F]*\).*/\1/')
		if [ -n "$_keys_inode_off" ]; then
			_kmode=$(dd if="$_t/out/overlay.jffs2" bs=1 skip=$((0x$_keys_inode_off + 20)) count=4 2>/dev/null | od -An -tx1 | tr -d ' \n')
			_kgid=$(dd if="$_t/out/overlay.jffs2" bs=1 skip=$((0x$_keys_inode_off + 24)) count=4 2>/dev/null | od -An -tx1 | tr -d ' \n')
			# mode=00008180 (0o100600), gid=00000000 (root)
			if [ "$_kmode" = "00008180" ] && [ "$_kgid" = "00000000" ]; then
				record "keys: 0600 gid=0 verified" "ok"
			else
				record "keys: 0600 gid=0 verified" "fail" "mode=$_kmode gid=$_kgid"
			fi
		fi
	fi
else
	record "jffs2dump: structure check" "fail" "jffs2dump not available or no image"
fi

# --- Test 3: oversize refusal -----------------------------------------------
_t=$SCRATCH/t3
mkdir -p "$_t/staging" "$_t/out"
write_valid_staging "$_t/staging"
# Rootfs larger than partition (6619136 bytes).
make_rootfs "$_t/rootfs.bin" 7000000

if sh "$BUILDER" --staging "$_t/staging" --rootfs "$_t/rootfs.bin" --out "$_t/out/overlay.jffs2" \
	> "$_t/build.log" 2>&1; then
	record "oversize refusal" "fail" "builder succeeded when it should have refused"
else
	if grep -qi "exceeds\|capacity\|too large" "$_t/build.log"; then
		record "oversize refusal" "ok"
	else
		record "oversize refusal" "fail" "wrong error: $(tail -1 "$_t/build.log")"
	fi
fi

# --- Test 4: forbidden-path refusal (etc/shadow) ----------------------------
_t=$SCRATCH/t4
mkdir -p "$_t/staging" "$_t/out"
write_valid_staging "$_t/staging"
printf 'root:!:0:0:99999:7:::\n' > "$_t/staging/etc/shadow"
make_rootfs "$_t/rootfs.bin" 5001216

if sh "$BUILDER" --staging "$_t/staging" --rootfs "$_t/rootfs.bin" --out "$_t/out/overlay.jffs2" \
	> "$_t/build.log" 2>&1; then
	record "forbidden path: etc/shadow" "fail" "builder accepted etc/shadow"
else
	if grep -qi "forbidden\|shadow" "$_t/build.log"; then
		record "forbidden path: etc/shadow" "ok"
	else
		record "forbidden path: etc/shadow" "fail" "wrong error: $(tail -1 "$_t/build.log")"
	fi
fi

# --- Test 5: forbidden-path refusal (etc/gh/manager/x) ---------------------
_t=$SCRATCH/t5
mkdir -p "$_t/staging/etc/gh/manager" "$_t/out"
write_valid_staging "$_t/staging"
printf 'something\n' > "$_t/staging/etc/gh/manager/state"
make_rootfs "$_t/rootfs.bin" 5001216

if sh "$BUILDER" --staging "$_t/staging" --rootfs "$_t/rootfs.bin" --out "$_t/out/overlay.jffs2" \
	> "$_t/build.log" 2>&1; then
	record "forbidden path: etc/gh/manager" "fail" "builder accepted etc/gh/manager content"
else
	if grep -qi "forbidden\|manager" "$_t/build.log"; then
		record "forbidden path: etc/gh/manager" "ok"
	else
		record "forbidden path: etc/gh/manager" "fail" "wrong error: $(tail -1 "$_t/build.log")"
	fi
fi

# --- Test 6: missing required inputs ----------------------------------------
_t=$SCRATCH/t6
mkdir -p "$_t/staging/etc/gh" "$_t/out"
# No trial-state, no revert-env.
make_rootfs "$_t/rootfs.bin" 5001216

if sh "$BUILDER" --staging "$_t/staging" --rootfs "$_t/rootfs.bin" --out "$_t/out/overlay.jffs2" \
	> "$_t/build.log" 2>&1; then
	record "missing required inputs" "fail" "builder succeeded without trial-state/revert-env"
else
	record "missing required inputs" "ok"
fi

# --- Test 7: invalid revert-env refusal -------------------------------------
_t=$SCRATCH/t7
mkdir -p "$_t/staging" "$_t/out"
write_valid_staging "$_t/staging"
# Write an invalid bootcmd.
printf 'bootcmd=bootm 0xDEADBEEF\nbootargs=%s\n' "$VALID_BOOTARGS" > "$_t/staging/etc/gh/trial-revert-env"
make_rootfs "$_t/rootfs.bin" 5001216

if sh "$BUILDER" --staging "$_t/staging" --rootfs "$_t/rootfs.bin" --out "$_t/out/overlay.jffs2" \
	> "$_t/build.log" 2>&1; then
	record "invalid revert-env: bad bootcmd" "fail" "builder accepted invalid bootcmd"
else
	if grep -qi "valid\|bootcmd\|refuse" "$_t/build.log"; then
		record "invalid revert-env: bad bootcmd" "ok"
	else
		record "invalid revert-env: bad bootcmd" "fail" "wrong error: $(tail -1 "$_t/build.log")"
	fi
fi

# --- Test 7b: invalid revert-env: bad bootargs prefix -----------------------
_t=$SCRATCH/t7b
mkdir -p "$_t/staging" "$_t/out"
write_valid_staging "$_t/staging"
printf 'bootcmd=%s\nbootargs=board=WRONG %s\n' "$VALID_BOOTCMD" "$VALID_BOOTARGS" > "$_t/staging/etc/gh/trial-revert-env"
make_rootfs "$_t/rootfs.bin" 5001216

if sh "$BUILDER" --staging "$_t/staging" --rootfs "$_t/rootfs.bin" --out "$_t/out/overlay.jffs2" \
	> "$_t/build.log" 2>&1; then
	record "invalid revert-env: bad bootargs prefix" "fail" "builder accepted wrong board"
else
	record "invalid revert-env: bad bootargs prefix" "ok"
fi

# --- Test 7c: invalid revert-env: missing partition sizes -------------------
_t=$SCRATCH/t7c
mkdir -p "$_t/staging" "$_t/out"
write_valid_staging "$_t/staging"
printf 'bootcmd=%s\nbootargs=board=CUS531 console=ttyS0,115200 rootfstype=squashfs,jffs2\n' "$VALID_BOOTCMD" > "$_t/staging/etc/gh/trial-revert-env"
make_rootfs "$_t/rootfs.bin" 5001216

if sh "$BUILDER" --staging "$_t/staging" --rootfs "$_t/rootfs.bin" --out "$_t/out/overlay.jffs2" \
	> "$_t/build.log" 2>&1; then
	record "invalid revert-env: missing partition sizes" "fail" "builder accepted incomplete bootargs"
else
	record "invalid revert-env: missing partition sizes" "ok"
fi

# --- Test 8: trial-state must be "trial" ------------------------------------
_t=$SCRATCH/t8
mkdir -p "$_t/staging" "$_t/out"
write_valid_staging "$_t/staging"
printf 'committed' > "$_t/staging/etc/gh/trial-state"
make_rootfs "$_t/rootfs.bin" 5001216

if sh "$BUILDER" --staging "$_t/staging" --rootfs "$_t/rootfs.bin" --out "$_t/out/overlay.jffs2" \
	> "$_t/build.log" 2>&1; then
	record "trial-state must be 'trial'" "fail" "builder accepted 'committed' state"
else
	if grep -qi "trial\|state" "$_t/build.log"; then
		record "trial-state must be 'trial'" "ok"
	else
		record "trial-state must be 'trial'" "fail" "wrong error: $(tail -1 "$_t/build.log")"
	fi
fi

# --- Test 9: capacity math for ReleaseSafe (5414912 bytes) ------------------
_t=$SCRATCH/t9
mkdir -p "$_t/staging" "$_t/out"
write_valid_staging "$_t/staging"
make_rootfs "$_t/rootfs.bin" 5414912  # ReleaseSafe size

if sh "$BUILDER" --staging "$_t/staging" --rootfs "$_t/rootfs.bin" --out "$_t/out/overlay.jffs2" \
	> "$_t/build.log" 2>&1; then
	# Check capacity math in output.
	if grep -q "overlay capacity" "$_t/build.log"; then
		# ReleaseSafe: 5414912 -> aligned to 5447680 (84*65536)
		# capacity = 6619136 - 5447680 = 1171456 (but actually 83 blocks used -> 83*65536=5447680, wait)
		# 5414912 / 65536 = 82.58 -> ceil = 83 blocks -> 83*65536 = 5439488
		# Hmm, let me recalculate: (5414912 + 65535) / 65536 * 65536 = 5439488
		# capacity = 6619136 - 5439488 = 1179648
		_cap=$(grep "overlay capacity" "$_t/build.log" | sed 's/.*capacity: \([0-9]*\).*/\1/')
		if [ "$_cap" = "1179648" ]; then
			record "capacity math: ReleaseSafe (5414912)" "ok" "capacity=$_cap"
		else
			record "capacity math: ReleaseSafe (5414912)" "fail" "expected 1179648, got $_cap"
		fi
	else
		record "capacity math: ReleaseSafe (5414912)" "fail" "no capacity in output"
	fi
else
	record "capacity math: ReleaseSafe (5414912)" "fail" "$(tail -1 "$_t/build.log")"
fi

# --- Test 10: capacity math for ReleaseSmall (5001216 bytes) ----------------
_t=$SCRATCH/t10
mkdir -p "$_t/staging" "$_t/out"
write_valid_staging "$_t/staging"
make_rootfs "$_t/rootfs.bin" 5001216  # ReleaseSmall size

if sh "$BUILDER" --staging "$_t/staging" --rootfs "$_t/rootfs.bin" --out "$_t/out/overlay.jffs2" \
	> "$_t/build.log" 2>&1; then
	if grep -q "overlay capacity" "$_t/build.log"; then
		# ReleaseSmall: 5001216 -> (5001216 + 65535) / 65536 * 65536 = 5046272
		# capacity = 6619136 - 5046272 = 1572864
		_cap=$(grep "overlay capacity" "$_t/build.log" | sed 's/.*capacity: \([0-9]*\).*/\1/')
		if [ "$_cap" = "1572864" ]; then
			record "capacity math: ReleaseSmall (5001216)" "ok" "capacity=$_cap"
		else
			record "capacity math: ReleaseSmall (5001216)" "fail" "expected 1572864, got $_cap"
		fi
	else
		record "capacity math: ReleaseSmall (5001216)" "fail" "no capacity in output"
	fi
else
	record "capacity math: ReleaseSmall (5001216)" "fail" "$(tail -1 "$_t/build.log")"
fi

# --- Test 11: --validate-env mode -------------------------------------------
_t=$SCRATCH/t11
mkdir -p "$_t/staging/etc/gh"
write_valid_revert_env "$_t/staging"

if sh "$BUILDER" --staging "$_t/staging" --validate-env > "$_t/validate.log" 2>&1; then
	record "validate-env: valid env passes" "ok"
else
	record "validate-env: valid env passes" "fail" "$(tail -1 "$_t/validate.log")"
fi

# --- Test 11b: --validate-env with invalid env ------------------------------
_t=$SCRATCH/t11b
mkdir -p "$_t/staging/etc/gh"
printf 'bootcmd=INVALID\nbootargs=%s\n' "$VALID_BOOTARGS" > "$_t/staging/etc/gh/trial-revert-env"

if sh "$BUILDER" --staging "$_t/staging" --validate-env > "$_t/validate.log" 2>&1; then
	record "validate-env: invalid env refused" "fail" "accepted invalid bootcmd"
else
	record "validate-env: invalid env refused" "ok"
fi

# --- Test 12: symlinks in staging are refused -------------------------------
_t=$SCRATCH/t12
mkdir -p "$_t/staging" "$_t/out"
write_valid_staging "$_t/staging"
ln -s /etc/passwd "$_t/staging/etc/config/extra"
make_rootfs "$_t/rootfs.bin" 5414912

if sh "$BUILDER" --staging "$_t/staging" --rootfs "$_t/rootfs.bin" --out "$_t/out/overlay.jffs2" \
	> "$_t/build.log" 2>&1; then
	record "symlink refusal" "fail" "builder accepted a symlink"
elif grep -q "symlinks are not allowed" "$_t/build.log"; then
	record "symlink refusal" "ok"
else
	record "symlink refusal" "fail" "refused, but not for the symlink: $(tail -1 "$_t/build.log")"
fi

# --- Test 13: non-regular entries (fifo) are refused ------------------------
_t=$SCRATCH/t13
mkdir -p "$_t/staging" "$_t/out"
write_valid_staging "$_t/staging"
mkfifo "$_t/staging/etc/config/fifo"
make_rootfs "$_t/rootfs.bin" 5414912

if sh "$BUILDER" --staging "$_t/staging" --rootfs "$_t/rootfs.bin" --out "$_t/out/overlay.jffs2" \
	> "$_t/build.log" 2>&1; then
	record "fifo refusal" "fail" "builder accepted a fifo"
elif grep -q "non-regular entries" "$_t/build.log"; then
	record "fifo refusal" "ok"
else
	record "fifo refusal" "fail" "refused, but not for the fifo: $(tail -1 "$_t/build.log")"
fi

# --- Test 14: explicit --device-table overrides the auto table --------------
_t=$SCRATCH/t14
mkdir -p "$_t/staging" "$_t/out"
write_valid_staging "$_t/staging"
make_rootfs "$_t/rootfs.bin" 5414912
# The builder writes trial-window before generating ownership; include it.
printf '1800' > "$_t/staging/etc/gh/trial-window"
# authorized_keys 0644 here vs 0600 in the auto table: the readback proves
# which table was actually used.
{
	printf '/etc\td\t755\t0\t0\t-\t-\t-\t-\t-\n'
	printf '/etc/config\td\t755\t0\t0\t-\t-\t-\t-\t-\n'
	printf '/etc/dropbear\td\t755\t0\t0\t-\t-\t-\t-\t-\n'
	printf '/etc/gh\td\t755\t0\t0\t-\t-\t-\t-\t-\n'
	printf '/etc/config/network\tf\t644\t0\t0\t-\t-\t-\t-\t-\n'
	printf '/etc/config/wireless\tf\t644\t0\t0\t-\t-\t-\t-\t-\n'
	printf '/etc/config/dropbear\tf\t644\t0\t0\t-\t-\t-\t-\t-\n'
	printf '/etc/config/goheishamon.toml\tf\t640\t0\t422\t-\t-\t-\t-\t-\n'
	printf '/etc/dropbear/authorized_keys\tf\t644\t0\t0\t-\t-\t-\t-\t-\n'
	printf '/etc/gh/trial-state\tf\t600\t0\t0\t-\t-\t-\t-\t-\n'
	printf '/etc/gh/trial-revert-env\tf\t600\t0\t0\t-\t-\t-\t-\t-\n'
	printf '/etc/gh/trial-window\tf\t600\t0\t0\t-\t-\t-\t-\t-\n'
} > "$_t/custom.table"

if sh "$BUILDER" --staging "$_t/staging" --rootfs "$_t/rootfs.bin" --out "$_t/out/overlay.jffs2" \
	--device-table "$_t/custom.table" > "$_t/build.log" 2>&1; then
	_verb=$("$JFFS2DUMP" -c -v -b "$_t/out/overlay.jffs2" 2>/dev/null)
	_dump=$("$JFFS2DUMP" -c -b "$_t/out/overlay.jffs2" 2>/dev/null)
	_keys_ino=$(printf '%s\n' "$_dump" | grep "name authorized_keys" | sed 's/.*#ino *\([0-9]*\).*/\1/' | tr -d ' ')
	_keys_inode_line=$(printf '%s\n' "$_verb" | grep "Inode" | grep "#ino *$_keys_ino," | head -1)
	_keys_inode_off=$(printf '%s' "$_keys_inode_line" | sed 's/.*node at 0x\([0-9a-fA-F]*\).*/\1/')
	if [ -n "$_keys_inode_off" ]; then
		_kmode=$(dd if="$_t/out/overlay.jffs2" bs=1 skip=$((0x$_keys_inode_off + 20)) count=4 2>/dev/null | od -An -tx1 | tr -d ' \n')
		# mode=000081a4 (0o100644): the custom table, not the auto 0600.
		if [ "$_kmode" = "000081a4" ]; then
			record "device-table override honored" "ok"
		else
			record "device-table override honored" "fail" "mode=$_kmode (auto table used?)"
		fi
	else
		record "device-table override honored" "fail" "could not find inode offset"
	fi
else
	record "device-table override honored" "fail" "$(tail -1 "$_t/build.log")"
fi

# --- Test 14b: unreadable --device-table is refused -------------------------
_t=$SCRATCH/t14b
mkdir -p "$_t/staging"
write_valid_staging "$_t/staging"
make_rootfs "$_t/rootfs.bin" 5414912

if sh "$BUILDER" --staging "$_t/staging" --rootfs "$_t/rootfs.bin" --out "$_t/out.jffs2" \
	--device-table "$_t/missing.table" > "$_t/build.log" 2>&1; then
	record "missing device-table refusal" "fail" "builder accepted a missing table"
elif grep -q "device table does not exist" "$_t/build.log"; then
	record "missing device-table refusal" "ok"
else
	record "missing device-table refusal" "fail" "$(tail -1 "$_t/build.log")"
fi

# --- Test 15: mqtt-tls tree ownership (root:422, dirs 0750, files 0640) -----
_t=$SCRATCH/t15
mkdir -p "$_t/staging" "$_t/out"
write_valid_staging "$_t/staging"
mkdir -p "$_t/staging/etc/gh/mqtt-tls/a"
printf 'ca\n' > "$_t/staging/etc/gh/mqtt-tls/a/ca.pem"
printf 'client\n' > "$_t/staging/etc/gh/mqtt-tls/a/client.pem"
printf 'key\n' > "$_t/staging/etc/gh/mqtt-tls/a/client.key"
make_rootfs "$_t/rootfs.bin" 5414912

if sh "$BUILDER" --staging "$_t/staging" --rootfs "$_t/rootfs.bin" --out "$_t/out/overlay.jffs2" \
	> "$_t/build.log" 2>&1; then
	_verb=$("$JFFS2DUMP" -c -v -b "$_t/out/overlay.jffs2" 2>/dev/null)
	_dump=$("$JFFS2DUMP" -c -b "$_t/out/overlay.jffs2" 2>/dev/null)
	# Directory inode: mode 0o40750 = 000041e8, gid 422 = 000001a6.
	_dir_ino=$(printf '%s\n' "$_dump" | grep "name mqtt-tls" | sed 's/.*#ino *\([0-9]*\).*/\1/' | tr -d ' ')
	_dir_line=$(printf '%s\n' "$_verb" | grep "Inode" | grep "#ino *$_dir_ino," | head -1)
	_dir_off=$(printf '%s' "$_dir_line" | sed 's/.*node at 0x\([0-9a-fA-F]*\).*/\1/')
	# File inode: mode 0o100640 = 000081a0, gid 422.
	_pem_ino=$(printf '%s\n' "$_dump" | grep "name ca.pem" | sed 's/.*#ino *\([0-9]*\).*/\1/' | tr -d ' ')
	_pem_line=$(printf '%s\n' "$_verb" | grep "Inode" | grep "#ino *$_pem_ino," | head -1)
	_pem_off=$(printf '%s' "$_pem_line" | sed 's/.*node at 0x\([0-9a-fA-F]*\).*/\1/')
	if [ -n "$_dir_off" ] && [ -n "$_pem_off" ]; then
		_dmode=$(dd if="$_t/out/overlay.jffs2" bs=1 skip=$((0x$_dir_off + 20)) count=4 2>/dev/null | od -An -tx1 | tr -d ' \n')
		_dgid=$(dd if="$_t/out/overlay.jffs2" bs=1 skip=$((0x$_dir_off + 24)) count=4 2>/dev/null | od -An -tx1 | tr -d ' \n')
		_fmode=$(dd if="$_t/out/overlay.jffs2" bs=1 skip=$((0x$_pem_off + 20)) count=4 2>/dev/null | od -An -tx1 | tr -d ' \n')
		_fgid=$(dd if="$_t/out/overlay.jffs2" bs=1 skip=$((0x$_pem_off + 24)) count=4 2>/dev/null | od -An -tx1 | tr -d ' \n')
		if [ "$_dmode" = "000041e8" ] && [ "$_dgid" = "000001a6" ] &&
			[ "$_fmode" = "000081a0" ] && [ "$_fgid" = "000001a6" ]; then
			record "mqtt-tls: dirs 0750 / files 0640, gid 422" "ok"
		else
			record "mqtt-tls: dirs 0750 / files 0640, gid 422" "fail" "dir=$_dmode/$_dgid file=$_fmode/$_fgid"
		fi
	else
		record "mqtt-tls: dirs 0750 / files 0640, gid 422" "fail" "inode offsets not found"
	fi
else
	record "mqtt-tls: dirs 0750 / files 0640, gid 422" "fail" "$(tail -1 "$_t/build.log")"
fi

# --- Test 16: extract-trial-revert-env from a Phase A capture ---------------
EXTRACT="$SCRIPT_DIR/extract-trial-revert-env.sh"
_t=$SCRATCH/t16
mkdir -p "$_t/staging/etc/gh"
printf 'bootcmd=%s\nbootargs=%s\nother=value\n' "$VALID_BOOTCMD" "$VALID_BOOTARGS" > "$_t/capture.txt"
if sh "$EXTRACT" "$_t/capture.txt" "$_t/staging/etc/gh/trial-revert-env" > "$_t/extract.log" 2>&1 &&
	sh "$BUILDER" --staging "$_t/staging" --validate-env > /dev/null 2>&1; then
	record "extract: valid capture produces gate-valid env" "ok"
else
	record "extract: valid capture produces gate-valid env" "fail" "$(tail -1 "$_t/extract.log")"
fi

# --- Test 16b: missing bootargs refused, no output --------------------------
printf 'bootcmd=%s\n' "$VALID_BOOTCMD" > "$_t/bad1.txt"
if sh "$EXTRACT" "$_t/bad1.txt" "$_t/bad1-env" > "$_t/bad1.log" 2>&1; then
	record "extract: missing bootargs refused" "fail" "accepted"
elif [ ! -e "$_t/bad1-env" ]; then
	record "extract: missing bootargs refused" "ok"
else
	record "extract: missing bootargs refused" "fail" "output left behind"
fi

# --- Test 16c: duplicate bootcmd refused ------------------------------------
printf 'bootcmd=%s\nbootcmd=%s\nbootargs=%s\n' "$VALID_BOOTCMD" "$VALID_BOOTCMD" "$VALID_BOOTARGS" > "$_t/bad2.txt"
if sh "$EXTRACT" "$_t/bad2.txt" "$_t/bad2-env" > "$_t/bad2.log" 2>&1; then
	record "extract: duplicate bootcmd refused" "fail" "accepted"
else
	record "extract: duplicate bootcmd refused" "ok"
fi

# --- Test 16d: invalid bootcmd value refused by the gate validator ----------
printf 'bootcmd=bootm 0xdeadbeef\nbootargs=%s\n' "$VALID_BOOTARGS" > "$_t/bad3.txt"
if sh "$EXTRACT" "$_t/bad3.txt" "$_t/bad3-env" > "$_t/bad3.log" 2>&1; then
	record "extract: invalid bootcmd refused" "fail" "accepted"
elif [ ! -e "$_t/bad3-env" ]; then
	record "extract: invalid bootcmd refused" "ok"
else
	record "extract: invalid bootcmd refused" "fail" "output left behind"
fi

# --- Test 16e: CR contamination refused -------------------------------------
printf 'bootcmd=%s\r\nbootargs=%s\n' "$VALID_BOOTCMD" "$VALID_BOOTARGS" > "$_t/bad4.txt"
if sh "$EXTRACT" "$_t/bad4.txt" "$_t/bad4-env" > "$_t/bad4.log" 2>&1; then
	record "extract: CR contamination refused" "fail" "accepted"
else
	record "extract: CR contamination refused" "ok"
fi

_t=$SCRATCH/t17
mkdir -p "$_t/staging"
write_valid_staging "$_t/staging"
make_rootfs "$_t/rootfs.bin" 5414912
sed -i 's/0x9fD10000/0x9fE80000/' "$_t/staging/etc/gh/trial-revert-env"
if sh "$BUILDER" --staging "$_t/staging" --rootfs "$_t/rootfs.bin" --out "$_t/out.jffs2" >"$_t/build.log" 2>&1; then
	record "different immutable capture refused" fail
else
	if grep -q 'missing matching immutable trial revert env' "$_t/build.log"; then
		record "different immutable capture refused" ok
	else
		record "different immutable capture refused" fail "unexpected failure"
	fi
fi

# A symlink to the correct bytes must still be refused: the gate will
# not read it, even though unsquashfs -cat follows it.
_t=$SCRATCH/t18
mkdir -p "$_t/staging"
write_valid_staging "$_t/staging"
write_valid_revert_env "$_t/rom"
mv "$_t/rom/etc/gh/trial-revert-env" "$_t/rom/etc/gh/actual"
ln -s actual "$_t/rom/etc/gh/trial-revert-env"
mksquashfs "$_t/rom" "$_t/rootfs.bin" -noappend -processors 1 -no-progress >/dev/null
if sh "$BUILDER" --staging "$_t/staging" --rootfs "$_t/rootfs.bin" --out "$_t/out.jffs2" >"$_t/build.log" 2>&1; then
	record "symlinked immutable capture refused" fail
elif grep -q 'immutable trial revert env as a regular file' "$_t/build.log" && [ ! -e "$_t/out.jffs2" ]; then
	record "symlinked immutable capture refused" ok
else
	record "symlinked immutable capture refused" fail "unexpected failure"
fi

# --- Test 19: etc/config/system is accepted in staging ----------------------
_t=$SCRATCH/t19
mkdir -p "$_t/staging" "$_t/out"
write_valid_staging "$_t/staging"
# Seed a hostname into the staging directory.
sh "$SCRIPT_DIR/seed-hostname.sh" --staging "$_t/staging" --hostname "test-pump" > /dev/null 2>&1
make_rootfs "$_t/rootfs.bin" 5414912

if sh "$BUILDER" --staging "$_t/staging" --rootfs "$_t/rootfs.bin" --out "$_t/out/overlay.jffs2" \
	> "$_t/build.log" 2>&1; then
	record "etc/config/system accepted in staging" "ok"
else
	record "etc/config/system accepted in staging" "fail" "$(tail -1 "$_t/build.log")"
fi

# --- Test 20: hostname preserved through JFFS2 (binary grep) ----------------
_t=$SCRATCH/t20
mkdir -p "$_t/staging" "$_t/out"
write_valid_staging "$_t/staging"
sh "$SCRIPT_DIR/seed-hostname.sh" --staging "$_t/staging" --hostname "my-goheishamon" > /dev/null 2>&1
make_rootfs "$_t/rootfs.bin" 5414912

if sh "$BUILDER" --staging "$_t/staging" --rootfs "$_t/rootfs.bin" --out "$_t/out/overlay.jffs2" \
	> "$_t/build.log" 2>&1; then
	if grep -qao 'my-goheishamon' "$_t/out/overlay.jffs2"; then
		record "hostname preserved through JFFS2" "ok"
	else
		record "hostname preserved through JFFS2" "fail" "hostname not in binary"
	fi
else
	record "hostname preserved through JFFS2" "fail" "$(tail -1 "$_t/build.log")"
fi

# --- Test 21: etc/config/system appears in jffs2dump Dirent -----------------
if [ -x "$JFFS2DUMP" ] && [ -f "$_t/out/overlay.jffs2" ]; then
	_dump=$("$JFFS2DUMP" -c -b "$_t/out/overlay.jffs2" 2>&1) || true
	if printf '%s' "$_dump" | grep -q "name system"; then
		record "jffs2dump: shows etc/config/system" "ok"
	else
		record "jffs2dump: shows etc/config/system" "fail" "not found in dump"
	fi
else
	record "jffs2dump: shows etc/config/system" "fail" "jffs2dump not available or no image"
fi

# --- Test 22: fallback hostname (no --hostname) builds successfully ---------
_t=$SCRATCH/t22
mkdir -p "$_t/staging" "$_t/out"
write_valid_staging "$_t/staging"
# Seed without hostname → factory default (OpenWrt).
sh "$SCRIPT_DIR/seed-hostname.sh" --staging "$_t/staging" > /dev/null 2>&1
make_rootfs "$_t/rootfs.bin" 5414912

if sh "$BUILDER" --staging "$_t/staging" --rootfs "$_t/rootfs.bin" --out "$_t/out/overlay.jffs2" \
	> "$_t/build.log" 2>&1; then
	# The factory default hostname "OpenWrt" should be in the image.
	if grep -qao 'OpenWrt' "$_t/out/overlay.jffs2"; then
		record "fallback hostname: OpenWrt in JFFS2" "ok"
	else
		record "fallback hostname: OpenWrt in JFFS2" "fail" "OpenWrt not in binary"
	fi
else
	record "fallback hostname: OpenWrt in JFFS2" "fail" "$(tail -1 "$_t/build.log")"
fi

# --- summary ----------------------------------------------------------------
printf '\npreseed overlay tests: %d/%d passed, %d failed\n' "$pass" "$total" "$fail"
[ "$fail" -eq 0 ] || exit 1
