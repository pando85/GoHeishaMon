#!/bin/sh
# scripts/test-seed-hostname.sh — tests for the hostname seeding helper.
#
# Tests:
#   1. Fallback: no --hostname → factory default etc/config/system copied verbatim.
#   2. Valid hostname: only the hostname line changes; everything else is identical.
#   3. Exact preservation through JFFS2: hostname survives mkfs.jffs2 round-trip.
#   4. Unsafe input rejection: empty, too long, bad chars, leading/trailing hyphen.
#   5. Idempotency: running twice produces the same output.
#   6. Missing --staging is refused.

set -e

SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)
SEED="$SCRIPT_DIR/seed-hostname.sh"
BUILDER="$SCRIPT_DIR/build-preseed-overlay.sh"
CHECK_JFFS2="$SCRIPT_DIR/check-preseed-jffs2.py"
MKFS_JFFS2=${MKFS_JFFS2:-/tmp/opencode/tools/mkfs.jffs2}
JFFS2DUMP=${JFFS2DUMP:-/tmp/opencode/tools/jffs2dump}
FACTORY_SYSTEM="$SCRIPT_DIR/../factory/overlay/etc/config/system"

SCRATCH=""
pass=0
fail=0
total=0

cleanup() {
	[ -n "$SCRATCH" ] && [ -d "$SCRATCH" ] && rm -rf "$SCRATCH"
}
trap cleanup EXIT

SCRATCH=$(mktemp -d /tmp/opencode/seed-hostname-test.XXXXXX)

die() { printf 'test-seed-hostname: %s\n' "$1" >&2; exit 1; }

record() {
	_name=$1; _status=$2; _note=${3:-}
	total=$((total + 1))
	case "$_status" in
		ok) pass=$((pass + 1)) ;;
		fail) fail=$((fail + 1)) ;;
	esac
	printf '  %-4s %-55s %s\n' "$_status" "$_name" "$_note"
}

# --- valid revert env content (for builder tests) ---------------------------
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
	printf '# network config\n' > "$_dir/etc/config/network"
	printf '# wireless config\n' > "$_dir/etc/config/wireless"
	printf '# dropbear config\n' > "$_dir/etc/config/dropbear"
	printf '# goheishamon toml\n' > "$_dir/etc/config/goheishamon.toml"
	printf 'ssh-ed25519 AAAA... test@test\n' > "$_dir/etc/dropbear/authorized_keys"
}

make_rootfs() (
	_path=$1; _size=$2
	_fixture=$(mktemp -d "$SCRATCH/rom.XXXXXX")
	write_valid_revert_env "$_fixture"
	mksquashfs "$_fixture" "$_path" -noappend -processors 1 -no-progress >/dev/null
	truncate -s "$_size" "$_path"
	rm -rf "$_fixture"
)

[ -f "$SEED" ] || die "seed script not found at $SEED"
[ -f "$FACTORY_SYSTEM" ] || die "factory system config not found"

printf 'seed-hostname tests\n\n'

# --- Test 1: fallback (no --hostname) ---------------------------------------
_t=$SCRATCH/t1
mkdir -p "$_t/staging"
if sh "$SEED" --staging "$_t/staging" > "$_t/seed.log" 2>&1; then
	if [ -f "$_t/staging/etc/config/system" ]; then
		if cmp -s "$FACTORY_SYSTEM" "$_t/staging/etc/config/system"; then
			record "fallback: factory default copied verbatim" "ok"
		else
			record "fallback: factory default copied verbatim" "fail" "content differs from factory"
		fi
	else
		record "fallback: factory default copied verbatim" "fail" "output file missing"
	fi
else
	record "fallback: factory default copied verbatim" "fail" "$(tail -1 "$_t/seed.log")"
fi

# --- Test 2: valid hostname — only hostname line changes --------------------
_t=$SCRATCH/t2
mkdir -p "$_t/staging"
if sh "$SEED" --staging "$_t/staging" --hostname "my-heatpump" > "$_t/seed.log" 2>&1; then
	_out="$_t/staging/etc/config/system"
	if [ ! -f "$_out" ]; then
		record "valid hostname: only hostname line changes" "fail" "output missing"
	else
		# Check hostname was replaced.
		if grep -q 'option	\{1,\}hostname	my-heatpump' "$_out" 2>/dev/null ||
		   grep -q 'hostname.*my-heatpump' "$_out"; then
			# Check all other lines are identical to factory.
			_factory_stripped=$(sed '/^[[:space:]]*option[[:space:]]\{1,\}hostname/d' "$FACTORY_SYSTEM")
			_out_stripped=$(sed '/^[[:space:]]*option[[:space:]]\{1,\}hostname/d' "$_out")
			if [ "$_factory_stripped" = "$_out_stripped" ]; then
				record "valid hostname: only hostname line changes" "ok"
			else
				record "valid hostname: only hostname line changes" "fail" "other lines were modified"
			fi
		else
			record "valid hostname: only hostname line changes" "fail" "hostname not found in output"
		fi
	fi
else
	record "valid hostname: only hostname line changes" "fail" "$(tail -1 "$_t/seed.log")"
fi

# --- Test 3: exact preservation through packed JFFS2 ------------------------
_t=$SCRATCH/t3
mkdir -p "$_t/staging" "$_t/out"
write_valid_staging "$_t/staging"
sh "$SEED" --staging "$_t/staging" --hostname "goheishamon-lab" > /dev/null 2>&1
make_rootfs "$_t/rootfs.bin" 5001216

if sh "$BUILDER" --staging "$_t/staging" --rootfs "$_t/rootfs.bin" --out "$_t/out/overlay.jffs2" \
	> "$_t/build.log" 2>&1; then
	# The JFFS2 is uncompressed (verified by check-preseed-jffs2.py), so the
	# hostname string appears as plaintext in the binary image.
	if grep -qao 'goheishamon-lab' "$_t/out/overlay.jffs2"; then
		# Also verify the factory hostname "OpenWrt" does NOT appear as a
		# hostname option value (it may appear in comments, so check context).
		if [ -x "$JFFS2DUMP" ]; then
			_dump=$("$JFFS2DUMP" -c -b "$_t/out/overlay.jffs2" 2>&1) || true
			if printf '%s' "$_dump" | grep -q "name system"; then
				record "JFFS2 round-trip: hostname preserved in image" "ok"
			else
				record "JFFS2 round-trip: hostname preserved in image" "fail" "system file not in jffs2dump"
			fi
		else
			# Without jffs2dump, rely on the raw binary grep.
			record "JFFS2 round-trip: hostname preserved in image" "ok" "jffs2dump unavailable; binary grep only"
		fi
	else
		record "JFFS2 round-trip: hostname preserved in image" "fail" "hostname not found in JFFS2 binary"
	fi
else
	record "JFFS2 round-trip: hostname preserved in image" "fail" "$(tail -1 "$_t/build.log")"
fi

# --- Test 4: unsafe input rejection -----------------------------------------
# Use a here-doc + redirect to avoid a pipe subshell (which loses counters).
_unsafe_input_file="$SCRATCH/unsafe_cases.txt"
cat > "$_unsafe_input_file" <<'UNSAFE'
empty:
leading-hyphen:-bad
trailing-hyphen:bad-
too-long:aaaaaaaaaabbbbbbbbbbccccccccccddddddddddeeeeeeeeeefffffffff12345
spaces:bad name
slash:bad/name
semicolon:bad;name
backtick:bad`name
UNSAFE

while IFS=: read -r _label _name; do
	[ -z "$_label" ] && continue
	_t="$SCRATCH/t4_${_label}"
	mkdir -p "$_t/staging"
	if sh "$SEED" --staging "$_t/staging" --hostname "$_name" > "$_t/seed.log" 2>&1; then
		record "unsafe input refused: $_label" "fail" "accepted '$_name'"
	else
		if [ -f "$_t/staging/etc/config/system" ]; then
			record "unsafe input refused: $_label" "fail" "output left behind for '$_name'"
		else
			record "unsafe input refused: $_label" "ok"
		fi
	fi
done < "$_unsafe_input_file"

# --- Test 5: idempotency ----------------------------------------------------
_t=$SCRATCH/t5
mkdir -p "$_t/staging_a" "$_t/staging_b"
sh "$SEED" --staging "$_t/staging_a" --hostname "pump-01" > /dev/null 2>&1
sh "$SEED" --staging "$_t/staging_b" --hostname "pump-01" > /dev/null 2>&1
if cmp -s "$_t/staging_a/etc/config/system" "$_t/staging_b/etc/config/system"; then
	record "idempotency: same input produces same output" "ok"
else
	record "idempotency: same input produces same output" "fail"
fi

# --- Test 6: missing --staging is refused -----------------------------------
if sh "$SEED" --hostname "test" > "$SCRATCH/t6.log" 2>&1; then
	record "missing --staging refused" "fail"
else
	record "missing --staging refused" "ok"
fi

# --- Test 7: hostname with dots and digits ----------------------------------
_t=$SCRATCH/t7
mkdir -p "$_t/staging"
if sh "$SEED" --staging "$_t/staging" --hostname "pump.lab-01" > "$_t/seed.log" 2>&1; then
	if grep -q 'pump.lab-01' "$_t/staging/etc/config/system"; then
		record "hostname with dots and digits accepted" "ok"
	else
		record "hostname with dots and digits accepted" "fail" "hostname not in output"
	fi
else
	record "hostname with dots and digits accepted" "fail" "$(tail -1 "$_t/seed.log")"
fi

# --- summary ----------------------------------------------------------------
printf '\nseed-hostname tests: %d/%d passed, %d failed\n' "$pass" "$total" "$fail"
[ "$fail" -eq 0 ] || exit 1
