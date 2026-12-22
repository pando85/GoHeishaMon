#!/bin/sh
# check 103: the A/B base-slot writer, executed.
#
# Runs the image's usr/bin/gh_base_slot.sh under the image's own BusyBox ash
# (qemu-user), with the image's own BusyBox applets and openssl, and the
# image's own goheishamon-manager building the preseed. Partitions, the kernel
# command line, /proc/mtd and the boot environment are files; mtd, fw_setenv,
# fw_printenv, logger and id are stubs that record what they were asked to do.
# The squashfs written is this build's own rootfs-squashfs.bin.
#
# Executed here:
#   1. Shipped 0700 and byte-identical to the repository (020 holds the hash).
#   2. Refusals that write nothing: non-root, trial not committed (including an
#      absent trial-state on a cutover image), unknown booted slot, wrong
#      SHA-256, padded squashfs, target mounted, an unfinished enrolment, a
#      legacy (unrecorded) other slot without --replace-legacy-slot, and a
#      malformed --base-counter. A factory install (no trial-state, no
#      captured env) counts as committed.
#   3. A squashfs write from slot 1 goes to the partition named rootfs2 and
#      nothing else; the slot reads back as squashfs, 0xff, a JFFS2 preseed
#      byte-identical to mkfs.jffs2 over the carried tree, 0xff; the preseed
#      passes check-preseed-jffs2.py, carries identity and enrolment with their
#      owners and modes, arms the trial, and leaves out the entropy seed and the
#      update records; the slot record names both slots.
#   4. A recorded v2 other slot needs no flag; one changed on flash does.
#   5. select-other writes the other slot's bootcmd and bootargs with one
#      fw_setenv -s -, reads them back, does not reboot; it refuses without a
#      verified write in this boot or after the slot changed, and puts the
#      booted slot back when the readback lies.
#   6. From slot 2 the target is rootfs1; an --image write is written verbatim.
#   7. A write that does not read back is reported, not recorded, not selectable.
#   8. A file changed after its SHA-256 was checked is caught by the prefix
#      hash of the flash, even though the full readback matches.
#   9. switch-side, what the three-button gesture runs: from slot 1 and slot 2,
#      onto the real Panasonic rootfs and kernel from OS/original_firmware.tgz,
#      on a device with no owner, no trial and no manager; it writes the paired
#      env once, no partition, does not reboot, and keeps both locks so nothing
#      overwrites the selected slot. It refuses, with nothing written: an erased,
#      foreign, truncated, holed or oversized rootfs; a recorded slot that
#      changed; a slot whose write was interrupted; a kernel U-Boot would not
#      start (magic, type, size, header CRC, data CRC) or that is not where bootm
#      looks; either lock held; an environment the trial gate would not write or
#      that does not read cleanly. A lying readback puts the booted slot back.
set -eu
cd "$QSCRATCH/rootfs"

R=$QSCRATCH/rootfs
WB=$QSCRATCH/103
BB=$R/bin/busybox
TOOL=$R/usr/bin/gh_base_slot.sh
SQ=$OUT/rootfs-squashfs.bin

QEMU=${QEMU_MIPS:-}
if [ -z "$QEMU" ]; then
	for c in qemu-mips-static qemu-mips /usr/bin/qemu-mips-static /usr/bin/qemu-mips; do
		if command -v "$c" >/dev/null 2>&1; then QEMU=$(command -v "$c"); break; fi
	done
fi
[ -n "$QEMU" ] || { echo "qemu-mips is not available to execute the slot writer"; exit 1; }
# The writer runs with PATH set to the stub directory only: the path must be absolute.
QEMU=$(command -v "$QEMU") || { echo "qemu-mips ($QEMU_MIPS) is not on PATH"; exit 1; }
MKFS=${MKFS_JFFS2:-$(command -v mkfs.jffs2 || true)}
[ -n "$MKFS" ] || [ ! -x /usr/sbin/mkfs.jffs2 ] || MKFS=/usr/sbin/mkfs.jffs2
[ -n "$MKFS" ] && [ -x "$MKFS" ] || { echo "mkfs.jffs2 is not available (install mtd-utils or set MKFS_JFFS2)"; exit 1; }
[ -x "$BB" ] || { echo "image busybox is missing"; exit 1; }
[ -f "$SQ" ] || { echo "no $SQ"; exit 1; }

# --- 1: shipped --------------------------------------------------------------
[ -f "$TOOL" ] || { echo "the image does not ship usr/bin/gh_base_slot.sh"; exit 1; }
_mode=$(ls -l "$TOOL" | cut -c1-10)
[ "$_mode" = "-rwx------" ] || { echo "usr/bin/gh_base_slot.sh is $_mode, not 0700"; exit 1; }

PART=6619136
BLOCK=65536
T=1700000000
SQ_SIZE=$(wc -c < "$SQ")
SQ_SHA=$(sha256sum "$SQ" | cut -d' ' -f1)
PAD=$(( (SQ_SIZE + BLOCK - 1) / BLOCK * BLOCK - SQ_SIZE ))
SQ_BLOCKS=$(( (SQ_SIZE + BLOCK - 1) / BLOCK ))

rm -rf "$WB"
mkdir -p "$WB/bin" "$WB/dev" "$WB/proc" "$WB/env" "$WB/run" "$WB/rom/etc/gh" "$WB/etc"
TRACE=$WB/trace
GHM_FAKE_UID=0 GHM_MTD_CORRUPT='' GHM_MTD_CUT='' GHM_PRINTENV_LIE='' GHM_PRINTENV_NOISE='' GHM_SWAP=''
FIX=$WB/live

# The image's BusyBox applets, run under qemu, stand in for the host's.
for a in cat cmp chmod dd grep gzip head hexdump mkdir mv readlink rm sed tail tr wc printf; do
	printf '#!/bin/sh\nexec "%s" -L "%s" "%s" %s "$@"\n' "$QEMU" "$R" "$BB" "$a" >"$WB/bin/$a"
done
printf '#!/bin/sh\nexec "%s" -L "%s" "%s/usr/bin/openssl" "$@"\n' "$QEMU" "$R" "$R" >"$WB/bin/openssl"

# sync flushes every filesystem of the host, which can take minutes; what matters
# here is when it is called: whether the interrupted-write marker is there yet.
printf '#!/bin/sh\nif [ -e "%s/etc/gh/base-write-pending" ]; then echo sync:marker; else echo sync; fi >>"%s"\n' "$FIX" "$TRACE" >"$WB/bin/sync"

printf '#!/bin/sh\nprintf "logger:%%s\\n" "$*" >>"%s"\n' "$TRACE" >"$WB/bin/logger"
printf '#!/bin/sh\nprintf "%%s\\n" "${GHM_FAKE_UID:-0}"\n' >"$WB/bin/id"

# mtd: write - NAME | write FILE NAME. Resolves NAME through the fake
# /proc/mtd like the real tool, records it, and refuses "rootfs" outright so a
# write to the booted slot is a test failure whatever the script checks.
cat >"$WB/bin/mtd" <<EOF
#!/bin/sh
PATH=/usr/bin:/bin
[ "\$1" = write ] || { echo "mtd stub: unexpected \$*" >&2; exit 9; }
printf 'mtd:%s %s\n' "\$2" "\$3" >>"$TRACE"
[ "\$3" = rootfs ] && { printf 'mtd:BOOTED-SLOT-WRITE\n' >>"$TRACE"; exit 9; }
dev=\$(grep "\"\$3\"\$" "$WB/proc/mtd" | cut -d: -f1)
[ -n "\$dev" ] || exit 8
if [ "\$2" = - ]; then cat >"$WB/dev/\$dev.new"; else cat "\$2" >"$WB/dev/\$dev.new"; fi
if [ -n "\${GHM_MTD_CORRUPT:-}" ]; then
	printf 'GHMTEST' | dd of="$WB/dev/\$dev.new" bs=1 seek=3000000 conv=notrunc 2>/dev/null
fi
# GHM_MTD_CUT: the write stops half way, over what the slot held before.
if [ -n "\${GHM_MTD_CUT:-}" ]; then
	head -c 3000000 "$WB/dev/\$dev.new" | dd of="$WB/dev/\$dev" conv=notrunc bs=65536 2>/dev/null
	rm -f "$WB/dev/\$dev.new"; exit 1
fi
mv "$WB/dev/\$dev.new" "$WB/dev/\$dev"
EOF

cat >"$WB/bin/fw_setenv" <<EOF
#!/bin/sh
PATH=/usr/bin:/bin
[ "\$1" = -s ] && [ "\$2" = - ] || { printf 'fw_setenv:unpaired:%s\n' "\$*" >>"$TRACE"; exit 1; }
while IFS=' ' read -r k v; do
	printf 'fw_setenv:%s:%s\n' "\$k" "\$v" >>"$TRACE"
	printf '%s\n' "\$v" >"$WB/env/\$k"
done
EOF
cat >"$WB/bin/fw_printenv" <<EOF
#!/bin/sh
PATH=/usr/bin:/bin
[ -n "\${GHM_PRINTENV_NOISE:-}" ] && echo 'Warning: Bad CRC, using default environment' >&2
# A lie is about what was just written: once, or for as long as it is "always".
if [ -n "\${GHM_PRINTENV_LIE:-}" ] && grep -q '^fw_setenv:' "$TRACE" &&
	{ [ "\$GHM_PRINTENV_LIE" = always ] || [ ! -f "$WB/env/.lied" ]; }; then
	: >"$WB/env/.lied"; printf '%s=garbage\n' "\$1"; exit 0
fi
[ -f "$WB/env/\$1" ] && printf '%s=%s\n' "\$1" "\$(cat "$WB/env/\$1")"
EOF
printf '#!/bin/sh\nprintf "reboot\\n" >>"%s"\n' "$TRACE" >"$WB/bin/reboot"

# The manager: the image's own binary, against the fixture tree instead of /.
# GHM_SWAP=FILE changes FILE while the preseed is built: after the writer
# checked its SHA-256 and before it streams it (section 8).
cat >"$WB/bin/manager" <<EOF
#!/bin/sh
printf 'manager:%s\n' "\$*" >>"$TRACE"
[ -n "\${GHM_SWAP:-}" ] && printf 'GHMTEST' | dd of="\$GHM_SWAP" bs=1 seek=100000 conv=notrunc 2>/dev/null
exec "$QEMU" -L "$R" "$R/usr/bin/goheishamon-manager" "\$@" --root "$FIX" --time $T
EOF
# The image's own trial gate, for the environment prerequisites it checks.
printf '#!/bin/sh\nexec "%s" -L "%s" "%s" ash "%s" "$@"\n' "$QEMU" "$R" "$BB" "$R/usr/bin/gh_trial_gate.sh" >"$WB/bin/trial-gate"
chmod 0755 "$WB/bin"/*
mkdir -p "$WB/sys/mtd1"
printf 'u-boot-env\n' >"$WB/sys/mtd1/name"
printf '65536\n' >"$WB/sys/mtd1/size"
printf '65536\n' >"$WB/sys/mtd1/erasesize"
ln -s /tmp "$WB/var"

printf '/dev/mtd1 0x0 0x10000 0x10000\n' >"$WB/rom/etc/fw_env.config"
cp "$WB/rom/etc/fw_env.config" "$WB/etc/fw_env.config"

PAIR1="6464k(rootfs),6464k(rootfs2)"
PAIR2="6464k(rootfs1),6464k(rootfs)"
ARGS1="board=CUS531 console=ttyS0,115200 mtdparts=spi0.0:256k(u-boot)ro,64k(u-boot-env),$PAIR1,64k(apl),64k(config),1472k(kernel1),1472k(kernel2),64k(art) rootfstype=squashfs,jffs2 noinitrd"
ARGS2="board=CUS531 console=ttyS0,115200 mtdparts=spi0.0:256k(u-boot)ro,64k(u-boot-env),$PAIR2,64k(apl),64k(config),1472k(kernel1),1472k(kernel2),64k(art) rootfstype=squashfs,jffs2 noinitrd"

# slot_image SQUASHFS OUT: SQUASHFS then 0xff to the partition size.
slot_image() {
	{ cat "$1"; head -c $((PART - $(wc -c < "$1"))) /dev/zero | tr '\000' '\377'; } >"$2"
}
# A stand-in for 1.2.0: a squashfs magic, then bytes that are not this build.
legacy_image() {
	{ printf 'hsqs'; head -c 2000000 /dev/zero | tr '\000' 'L'; } >"$WB/legacy.sq"
	slot_image "$WB/legacy.sq" "$1"
}

# The firmware a stock device came with, as the vendor's updater leaves it.
VENDOR=$WB/vendor
mkdir -p "$VENDOR"
tar -xzf "$REPO/OS/original_firmware.tgz" -C "$VENDOR"
VENDOR_SQ=$VENDOR/openwrt-ar71xx-generic-cus531-16M-rootfs-squashfs.bin
VENDOR_KERNEL=$VENDOR/$KERNEL_NAME
KERNEL_PART=1507328
kernel_image() {
	{ cat "$1"; head -c $((KERNEL_PART - $(wc -c < "$1"))) /dev/zero | tr '\000' '\377'; } >"$2"
}
# vendor_on SLOT: that firmware, rootfs and kernel, in SLOT.
vendor_on() {
	if [ "$1" = 1 ]; then _r=mtd2 _k=mtd7; else _r=mtd4 _k=mtd8; fi
	slot_image "$VENDOR_SQ" "$WB/dev/$_r"
	kernel_image "$VENDOR_KERNEL" "$WB/dev/$_k"
}

# boot_on SLOT: command line, /proc/mtd (rootfs_data follows "rootfs", as on
# the device), this build in the booted slot and a 1.2.0 stand-in in the other.
boot_on() {
	if [ "$1" = 1 ]; then
		printf '%s\n' "$ARGS1" >"$WB/proc/cmdline"
		m2='"rootfs"' m3='"rootfs_data"' m4='"rootfs2"' s3=00130000 s4=00650000
		slot_image "$SQ" "$WB/dev/mtd2"; legacy_image "$WB/dev/mtd4"
	else
		printf '%s\n' "$ARGS2" >"$WB/proc/cmdline"
		m2='"rootfs1"' m3='"rootfs"' m4='"rootfs_data"' s3=00650000 s4=00130000
		legacy_image "$WB/dev/mtd2"; slot_image "$SQ" "$WB/dev/mtd3"
		: >"$WB/dev/mtd4"
	fi
	cat >"$WB/proc/mtd" <<EOF
dev:    size   erasesize  name
mtd0: 00040000 00010000 "u-boot"
mtd1: 00010000 00010000 "u-boot-env"
mtd2: 00650000 00010000 $m2
mtd3: $s3 00010000 $m3
mtd4: $s4 00010000 $m4
mtd5: 00010000 00010000 "apl"
mtd6: 00010000 00010000 "config"
mtd7: 00170000 00010000 "kernel1"
mtd8: 00170000 00010000 "kernel2"
mtd9: 00010000 00010000 "art"
EOF
	printf 'rootfs / rootfs rw 0 0\n/dev/root /rom squashfs ro 0 0\ntmpfs /tmp tmpfs rw 0 0\n' >"$WB/proc/mounts"
	kernel_image "$OUT/kernel.bin" "$WB/dev/mtd7"
	cp "$WB/dev/mtd7" "$WB/dev/mtd8"
	env_on "$1"
}

# env_on SLOT: the boot environment names SLOT, as on a device that booted it.
env_on() {
	rm -f "$WB/env/.lied"
	if [ "$1" = 1 ]; then
		printf 'bootm 0x9fD10000\n' >"$WB/env/bootcmd"; printf '%s\n' "$ARGS1" >"$WB/env/bootargs"
	else
		printf 'bootm 0x9fE80000\n' >"$WB/env/bootcmd"; printf '%s\n' "$ARGS2" >"$WB/env/bootargs"
	fi
}
env_names() {
	if [ "$1" = 1 ]; then _c="bootm 0x9fD10000" _a=$ARGS1; else _c="bootm 0x9fE80000" _a=$ARGS2; fi
	[ "$(cat "$WB/env/bootcmd")" = "$_c" ] && [ "$(cat "$WB/env/bootargs")" = "$_a" ]
}

# The live overlay: what a provisioned, enrolled device holds.
live_tree() {
	rm -rf "$FIX"
	mkdir -p "$FIX/etc/config" "$FIX/etc/dropbear" "$FIX/etc/gh/identity" "$FIX/etc/gh/manager" "$FIX/etc/gh/mqtt-tls/a"
	printf 'config interface lan\n' >"$FIX/etc/config/network"
	printf 'config wifi-iface\n' >"$FIX/etc/config/wireless"
	printf 'config system\n' >"$FIX/etc/config/system"
	printf 'mqtt_server = "broker"\n' >"$FIX/etc/config/goheishamon.toml"
	printf 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIA owner\n' >"$FIX/etc/dropbear/authorized_keys"
	head -c 805 /dev/urandom >"$FIX/etc/dropbear/dropbear_rsa_host_key"
	printf 'GH-TEST-0001\n' >"$FIX/etc/gh/identity/device-id"
	: >"$FIX/etc/gh/identity/.generated"
	head -c 241 /dev/urandom >"$FIX/etc/gh/identity/https-key.pem"
	head -c 700 /dev/urandom >"$FIX/etc/gh/identity/https-cert.pem"
	head -c 3000 /dev/urandom >"$FIX/etc/gh/manager/state"
	printf 'known\n' >"$FIX/etc/gh/manager/known-network"
	head -c 1200 /dev/urandom >"$FIX/etc/gh/mqtt-tls/a/ca.pem"
	printf 'committed' >"$FIX/etc/gh/trial-state"
	printf 'seed\n' >"$FIX/etc/gh/manager/entropy-seed"
	printf '7\n' >"$FIX/etc/gh/manager/update-counter"
	rm -f "$FIX/etc/gh/base-slots"
}

run() {
	: >"$TRACE"
	GHM_FAKE_UID="${GHM_FAKE_UID:-0}" \
	GHM_MTD_CORRUPT="${GHM_MTD_CORRUPT:-}" \
	GHM_MTD_CUT="${GHM_MTD_CUT:-}" \
	GHM_PRINTENV_LIE="${GHM_PRINTENV_LIE:-}" \
	GHM_PRINTENV_NOISE="${GHM_PRINTENV_NOISE:-}" \
	GHM_SWAP="${GHM_SWAP:-}" \
	GH_PROC_CMDLINE="$WB/proc/cmdline" \
	GH_PROC_MTD="$WB/proc/mtd" \
	GH_PROC_MOUNTS="$WB/proc/mounts" \
	GH_MTD_DEV_DIR="$WB/dev" \
	GH_TRIAL_STATE_DIR="$FIX/etc/gh" \
	GH_TRIAL_ROM_DIR="$WB/rom/etc/gh" \
	GH_BASE_SLOT_RUN_DIR="$WB/run/gh-base-slot" \
	GH_MANAGER="$WB/bin/manager" \
	GH_FLASH_LOCK="$WB/run/flash.lock" \
	GH_FW_ENV_CANONICAL="$WB/rom/etc/fw_env.config" \
	GH_FW_ENV_CONFIG="$WB/etc/fw_env.config" \
	GH_TRIAL_GATE="$WB/bin/trial-gate" \
	GH_FW_ENV_SKIP_CHAR_CHECK=1 \
	GH_MTD_SYSFS="$WB/sys" \
	GH_VAR_PATH="$WB/var" \
	PATH="$WB/bin" \
	"$QEMU" -L "$R" "$BB" ash "$TOOL" "$@" >"$WB/out" 2>&1
	_rc=$?
	if grep -q '^mtd:BOOTED-SLOT-WRITE' "$TRACE"; then
		echo "a write reached the booted rootfs ($*)"; exit 1
	fi
	return $_rc
}

wrote_nothing() {
	if grep -q '^mtd:\|^fw_setenv:' "$TRACE"; then echo "$1 (trace: $(grep '^mtd:\|^fw_setenv:' "$TRACE" | head -1))"; exit 1; fi
}
refused() {
	# refused LABEL PATTERN -- ARGS...
	_label=$1 _pat=$2; shift 3
	if run "$@"; then echo "$_label: accepted"; cat "$WB/out"; exit 1; fi
	grep -q -- "$_pat" "$WB/out" || { echo "$_label: not refused for the expected reason"; cat "$WB/out"; exit 1; }
	wrote_nothing "$_label: wrote anyway"
}

# --- 2: refusals that write nothing -------------------------------------------
live_tree
boot_on 1
GHM_FAKE_UID=1000
refused "non-root" "not root" -- write --squashfs "$SQ" "$SQ_SHA"
GHM_FAKE_UID=0
printf 'trial' >"$FIX/etc/gh/trial-state"
refused "uncommitted" "not committed" -- write --squashfs "$SQ" "$SQ_SHA" --replace-legacy-slot
# Absent trial-state on a cutover image (captured env in /rom): armed, refused.
rm -f "$FIX/etc/gh/trial-state"
printf 'bootcmd=x\nbootargs=y\n' >"$WB/rom/etc/gh/trial-revert-env"
refused "absent state, captured env" "not committed" -- write --squashfs "$SQ" "$SQ_SHA" --replace-legacy-slot
run status || { echo "status failed"; cat "$WB/out"; exit 1; }
grep -qx 'trial: NOT committed (writes refused)' "$WB/out" || { echo "status: absent state with a captured env is not uncommitted"; cat "$WB/out"; exit 1; }
# A link is never absent.
rm -f "$WB/rom/etc/gh/trial-revert-env"
ln -s committed "$FIX/etc/gh/trial-state"
refused "trial-state link" "not committed" -- write --squashfs "$SQ" "$SQ_SHA" --replace-legacy-slot
rm -f "$FIX/etc/gh/trial-state"
# The hour of a factory install that nobody has signed in to yet: not committed.
printf 'factory' >"$FIX/etc/gh/trial-state"
refused "factory trial" "not committed" -- write --squashfs "$SQ" "$SQ_SHA" --replace-legacy-slot
rm -f "$FIX/etc/gh/trial-state"
# Never armed (a factory install of an older release): committed.
run status || { echo "status failed"; cat "$WB/out"; exit 1; }
grep -qx 'trial: committed' "$WB/out" || { echo "status: a factory install is not committed"; cat "$WB/out"; exit 1; }
printf 'committed' >"$FIX/etc/gh/trial-state"
for bad in 01 -1 1x '' 1234567890123456789; do
	if run write --squashfs "$SQ" "$SQ_SHA" --base-counter "$bad" --replace-legacy-slot; then echo "--base-counter '$bad' accepted"; exit 1; fi
	grep -q '^usage' "$WB/out" || { echo "--base-counter '$bad' was not a usage error"; cat "$WB/out"; exit 1; }
	wrote_nothing "--base-counter '$bad' wrote"
done
slot_image "$SQ" "$WB/full.img"
if run write --image "$WB/full.img" "$(sha256sum "$WB/full.img" | cut -d' ' -f1)" --base-counter 5 --replace-legacy-slot; then
	echo "--base-counter with --image accepted"; exit 1; fi
wrote_nothing "--base-counter with --image wrote"
printf 'console=ttyS0 root=/dev/sda\n' >"$WB/proc/cmdline"
refused "unknown slot" "booted slot unknown" -- write --squashfs "$SQ" "$SQ_SHA" --replace-legacy-slot
boot_on 1
refused "sha mismatch" "SHA-256 mismatch" -- write --squashfs "$SQ" "$(printf '%064d' 0)" --replace-legacy-slot
{ cat "$SQ"; head -c $BLOCK /dev/zero; } >"$WB/padded.sq"
refused "padded squashfs" "spans" -- write --squashfs "$WB/padded.sq" "$(sha256sum "$WB/padded.sq" | cut -d' ' -f1)" --replace-legacy-slot
printf '/dev/mtdblock4 /mnt squashfs ro 0 0\n' >>"$WB/proc/mounts"
refused "target mounted" "is mounted" -- write --squashfs "$SQ" "$SQ_SHA" --replace-legacy-slot
boot_on 1
refused "legacy slot without the flag" "replace-legacy-slot" -- write --squashfs "$SQ" "$SQ_SHA"
printf 'x' >"$FIX/etc/gh/manager/enroll-journal"
refused "enrolment unfinished" "enrolment is unfinished" -- write --squashfs "$SQ" "$SQ_SHA" --replace-legacy-slot
rm -f "$FIX/etc/gh/manager/enroll-journal"
[ ! -e "$WB/run/gh-base-slot.lock" ] || { echo "a refusal left the lock behind"; exit 1; }
refused "select without a write" "no write was verified" -- select-other

# --- 3: a squashfs write from slot 1 ------------------------------------------
# From a factory install (no trial-state, no captured env), with the console's
# base counter.
live_tree
rm -f "$FIX/etc/gh/trial-state"
boot_on 1
cp "$WB/dev/mtd2" "$WB/mtd2.before"
run write --squashfs "$SQ" "$SQ_SHA" --replace-legacy-slot --trial-window 900 --base-counter 5 || {
	echo "the write from slot 1 failed"; cat "$WB/out"; exit 1; }
[ "$(grep -c '^mtd:' "$TRACE")" = 1 ] && grep -qx 'mtd:- rootfs2' "$TRACE" || {
	echo "the write did not go to rootfs2 alone: $(grep '^mtd:' "$TRACE" | tr '\n' ' ')"; exit 1; }
cmp -s "$WB/dev/mtd2" "$WB/mtd2.before" || { echo "the booted slot changed"; exit 1; }
[ "$(grep '^sync:marker\|^mtd:' "$TRACE" | head -1)" = sync:marker ] || {
	echo "the interrupted-write marker was not on flash before the erase"; exit 1; }
[ "$(grep '^sync' "$TRACE" | tail -1)" = sync ] || { echo "the marker's removal was not flushed"; exit 1; }
grep -q "^manager:base-preseed --squashfs-bytes $SQ_SIZE --out $WB/run/gh-base-slot/tail\.[0-9]* --trial-window 900 --base-counter 5\$" "$TRACE" || {
	echo "the preseed builder was not called as expected: $(grep '^manager:' "$TRACE")"; exit 1; }
ls "$WB/run/gh-base-slot"/tail.* >/dev/null 2>&1 && { echo "the tail file was left in /tmp"; exit 1; }
[ "$(wc -c < "$WB/dev/mtd4")" = "$PART" ] || { echo "the slot is not $PART bytes"; exit 1; }
head -c "$SQ_SIZE" "$WB/dev/mtd4" | cmp -s - "$SQ" || { echo "the slot does not start with the squashfs"; exit 1; }
[ -z "$(dd if="$WB/dev/mtd4" bs=1 skip="$SQ_SIZE" count="$PAD" 2>/dev/null | tr -d '\377' | head -c 1)" ] || {
	echo "the squashfs is not followed by 0xff to its erase block"; exit 1; }

# The preseed against mkfs.jffs2 over the same tree, owners and modes from a device table.
grep '^gh-base-slot: preseed: carry ' "$WB/out" | sed 's/^gh-base-slot: preseed: carry //' >"$WB/carried"
for p in etc/gh/identity/https-key.pem etc/gh/identity/device-id etc/gh/manager/state etc/dropbear/dropbear_rsa_host_key \
	etc/dropbear/authorized_keys etc/gh/trial-state etc/gh/trial-window etc/gh/base-slots \
	etc/gh/base-counter etc/gh/app-counter-floor; do
	grep -q "^$p " "$WB/carried" || { echo "$p was not carried"; exit 1; }
done
for p in etc/gh/manager/entropy-seed etc/gh/manager/update-counter etc/shadow; do
	grep -q "^$p " "$WB/carried" && { echo "$p was carried"; exit 1; }
done
S=$WB/stage
rm -rf "$S"
while read -r p _; do
	mkdir -p "$S/$(dirname "$p")"
	case $p in
		etc/gh/trial-state) printf 'trial\n' >"$S/$p" ;;
		etc/gh/trial-window) printf '900\n' >"$S/$p" ;;
		etc/gh/base-counter) printf '5\n' >"$S/$p" ;;
		etc/gh/app-counter-floor) printf '0\n' >"$S/$p" ;;
		etc/gh/base-slots) grep '^slot1 ' "$FIX/etc/gh/base-slots" >"$S/$p" ;;
		*) cp "$FIX/$p" "$S/$p" ;;
	esac
done <"$WB/carried"
find "$S" -exec touch -h -d @$T {} +
{
	printf '/etc d 755 0 0 - - - - -\n/etc/config d 755 0 0 - - - - -\n/etc/dropbear d 755 0 0 - - - - -\n'
	printf '/etc/gh d 755 0 0 - - - - -\n/etc/gh/identity d 700 423 423 - - - - -\n/etc/gh/manager d 700 423 423 - - - - -\n'
	printf '/etc/gh/mqtt-tls d 750 0 422 - - - - -\n/etc/gh/mqtt-tls/a d 750 0 422 - - - - -\n'
	while read -r p _; do
		case $p in
			etc/config/goheishamon.toml) m=640 u=0 g=422 ;;
			etc/config/*) m=644 u=0 g=0 ;;
			etc/gh/mqtt-tls/*) m=640 u=0 g=422 ;;
			etc/gh/identity/*|etc/gh/manager/*) m=600 u=423 g=423 ;;
			etc/gh/base-counter|etc/gh/app-counter-floor) m=644 u=0 g=0 ;;
			*) m=600 u=0 g=0 ;;
		esac
		printf '/%s f %s %s %s - - - - -\n' "$p" "$m" "$u" "$g"
	done <"$WB/carried"
} >"$WB/table"
"$MKFS" -b -m none -e $BLOCK -s 256 -q -r "$S" -D "$WB/table" -o "$WB/ref.jffs2"
REF=$(wc -c < "$WB/ref.jffs2")
dd if="$WB/dev/mtd4" bs=$BLOCK skip=$SQ_BLOCKS 2>/dev/null | head -c "$REF" >"$WB/ours.jffs2"
cmp -s "$WB/ref.jffs2" "$WB/ours.jffs2" || { echo "the preseed is not byte-identical to mkfs.jffs2 over the carried tree"; exit 1; }
[ -z "$(dd if="$WB/dev/mtd4" bs=1 skip=$((SQ_BLOCKS * BLOCK + REF)) 2>/dev/null | tr -d '\377' | head -c 1)" ] || {
	echo "the preseed is not followed by 0xff to the partition end"; exit 1; }
python3 "$REPO/scripts/check-preseed-jffs2.py" "$WB/ours.jffs2" >/dev/null || { echo "check-preseed-jffs2.py rejects the preseed"; exit 1; }

_s1=$(sed -n 's/^slot1 //p' "$FIX/etc/gh/base-slots")
_s2=$(sed -n 's/^slot2 //p' "$FIX/etc/gh/base-slots")
[ "$_s1" = "$SQ_BLOCKS $(head -c $((SQ_BLOCKS * BLOCK)) "$WB/dev/mtd2" | sha256sum | cut -d' ' -f1)" ] || { echo "slot record for slot 1 is wrong: $_s1"; exit 1; }
[ "$_s2" = "$SQ_BLOCKS $(head -c $((SQ_BLOCKS * BLOCK)) "$WB/dev/mtd4" | sha256sum | cut -d' ' -f1)" ] || { echo "slot record for slot 2 is wrong: $_s2"; exit 1; }
[ "$(ls -l "$FIX/etc/gh/base-slots" | cut -c1-10)" = "-rw-------" ] || { echo "the slot record is not 0600"; exit 1; }
grep -q '^fw_setenv:\|^reboot' "$TRACE" && { echo "the write touched the boot environment or rebooted"; exit 1; }

# --- 4: a recorded v2 slot needs no flag; a changed one does --------------------
run write --squashfs "$SQ" "$SQ_SHA" || { echo "a recorded v2 other slot still needed the flag"; cat "$WB/out"; exit 1; }
printf 'GHMTEST' | dd of="$WB/dev/mtd4" bs=1 seek=100000 conv=notrunc 2>/dev/null
refused "changed v2 slot" "replace-legacy-slot" -- write --squashfs "$SQ" "$SQ_SHA"
run write --squashfs "$SQ" "$SQ_SHA" --replace-legacy-slot || { echo "the rewrite failed"; cat "$WB/out"; exit 1; }

# --- 5: select-other --------------------------------------------------------------
env_on 1
printf '/dev/mtd1 0x0 0x10000 0x20000\n' >"$WB/etc/fw_env.config"
refused "select with a foreign fw_env.config" "is not the canonical" -- select-other
cp "$WB/rom/etc/fw_env.config" "$WB/etc/fw_env.config"
run select-other || { echo "select-other failed after a verified write"; cat "$WB/out"; exit 1; }
[ "$(grep -c '^fw_setenv:' "$TRACE")" = 2 ] &&
	grep -qxF "fw_setenv:bootcmd:bootm 0x9fE80000" "$TRACE" &&
	grep -qxF "fw_setenv:bootargs:$ARGS2" "$TRACE" || { echo "select-other did not write exactly slot 2's env"; exit 1; }
grep -q '^reboot' "$TRACE" && { echo "select-other rebooted"; exit 1; }
[ ! -d "$WB/run/flash.lock" ] || { echo "select-other left the flash lock"; exit 1; }

printf 'GHMTEST' | dd of="$WB/dev/mtd4" bs=1 seek=6000000 conv=notrunc 2>/dev/null
refused "select after change" "changed since it was verified" -- select-other

run write --squashfs "$SQ" "$SQ_SHA" --replace-legacy-slot || { echo "the rewrite failed"; cat "$WB/out"; exit 1; }
env_on 1
GHM_PRINTENV_LIE=1
if run select-other; then echo "select-other trusted a lying readback"; exit 1; fi
GHM_PRINTENV_LIE=
[ "$(cat "$WB/env/bootcmd")" = "bootm 0x9fD10000" ] && [ "$(cat "$WB/env/bootargs")" = "$ARGS1" ] || {
	echo "select-other did not put the booted slot back after a bad readback"; exit 1; }

# --- 6: from slot 2 the target is rootfs1; --image writes verbatim ------------
live_tree
boot_on 2
slot_image "$SQ" "$WB/full.img"
_full_sha=$(sha256sum "$WB/full.img" | cut -d' ' -f1)
refused "image to legacy slot without the flag" "replace-legacy-slot" -- write --image "$WB/full.img" "$_full_sha"
run write --image "$WB/full.img" "$_full_sha" --replace-legacy-slot || { echo "the --image write from slot 2 failed"; cat "$WB/out"; exit 1; }
[ "$(grep -c '^mtd:' "$TRACE")" = 1 ] && grep -qx "mtd:$WB/full.img rootfs1" "$TRACE" || {
	echo "the image did not go to rootfs1 alone: $(grep '^mtd:' "$TRACE")"; exit 1; }
cmp -s "$WB/dev/mtd2" "$WB/full.img" || { echo "the image was not written verbatim"; exit 1; }
grep -q '^manager:' "$TRACE" && { echo "an --image write built a preseed"; exit 1; }
run select-other || { echo "select-other from slot 2 failed"; cat "$WB/out"; exit 1; }
grep -qxF "fw_setenv:bootargs:$ARGS1" "$TRACE" || { echo "select-other from slot 2 did not select slot 1"; exit 1; }

# --- 7: a write that does not read back ------------------------------------------
live_tree
boot_on 1
GHM_MTD_CORRUPT=1
if run write --squashfs "$SQ" "$SQ_SHA" --replace-legacy-slot; then
	echo "a corrupted write was reported as verified"; exit 1
fi
# Named by the readback itself, not only by the prefix hash that follows it.
grep -q 'does not match what was written' "$WB/out" || {
	echo "a corrupted write was not caught by the readback"; cat "$WB/out"; exit 1; }
grep -q '^slot2 ' "$FIX/etc/gh/base-slots" && { echo "a corrupted write was recorded as v2"; exit 1; }
refused "select after a failed write" "no write was verified" -- select-other
GHM_MTD_CORRUPT=

# --- 8: the file changes between its hash check and the write ----------------------
live_tree
boot_on 1
cp "$SQ" "$WB/swap.sq"
GHM_SWAP=$WB/swap.sq
if run write --squashfs "$WB/swap.sq" "$SQ_SHA" --replace-legacy-slot; then
	echo "a file changed after its hash check was written as verified"; exit 1
fi
GHM_SWAP=
grep -q 'the file changed during the write' "$WB/out" || { echo "a swapped file was not caught by the prefix hash"; cat "$WB/out"; exit 1; }
grep -q '^slot2 ' "$FIX/etc/gh/base-slots" && { echo "a swapped file was recorded as v2"; exit 1; }
refused "select after a swapped file" "no write was verified" -- select-other

# --- 9: switch-side ------------------------------------------------------------------
reboot_device() { rm -rf "${WB:?}/run"; mkdir "$WB/run"; }
MARK=$FIX/etc/gh/base-write-pending
# switches LABEL SLOT: switch-side points the environment at SLOT and does nothing else.
switches() {
	cksum "$WB/dev"/mtd* >"$WB/flash.before"
	run switch-side || { echo "$1: refused"; cat "$WB/out"; exit 1; }
	[ "$(grep -c '^fw_setenv:bootcmd:' "$TRACE")" = 1 ] && [ "$(grep -c '^fw_setenv:' "$TRACE")" = 2 ] && env_names "$2" || {
		echo "$1: did not write exactly slot $2's env once"; exit 1; }
	cksum "$WB/dev"/mtd* | cmp -s - "$WB/flash.before" || { echo "$1: wrote a partition"; exit 1; }
	if grep -q '^mtd:\|^manager:\|^reboot' "$TRACE"; then echo "$1: used mtd, the manager or reboot"; exit 1; fi
	grep -q "OK: slot $2 selected" "$WB/out" || { echo "$1: no OK line"; cat "$WB/out"; exit 1; }
}
# other_ok LABEL / other_refused LABEL PATTERN: check-other, what the gate asks before it takes
# a factory install back. It never writes, and it leaves no lock.
other_quiet() {
	wrote_nothing "$1: check-other wrote"
	[ ! -e "$WB/run/gh-base-slot.lock" ] && [ ! -e "$WB/run/flash.lock" ] || { echo "$1: check-other left a lock"; exit 1; }
}
other_ok() {
	run check-other || { echo "$1: check-other refused"; cat "$WB/out"; exit 1; }
	other_quiet "$1"
}
other_refused() {
	if run check-other; then echo "$1: check-other accepted"; exit 1; fi
	grep -q "$2" "$WB/out" || { echo "$1: check-other refused for another reason"; cat "$WB/out"; exit 1; }
	other_quiet "$1"
}
# side_refused LABEL PATTERN: nothing written, and the script's own lock released.
side_refused() {
	refused "$1" "$2" -- switch-side
	[ ! -e "$WB/run/gh-base-slot.lock" ] || { echo "$1: left the lock behind"; exit 1; }
	env_names "$SIDE" || { echo "$1: the environment changed"; exit 1; }
}
# The issue #99 device: Panasonic in the other slot, no owner, no trial, no record.
stock_device() {
	rm -rf "$FIX"; mkdir -p "$FIX/etc/gh"
	reboot_device
	SIDE=$1
	boot_on "$1"
	if [ "$1" = 1 ]; then vendor_on 2; else vendor_on 1; fi
}
patch_file() { # FILE OFFSET OCTAL
	printf "$3" | dd of="$1" bs=1 seek="$2" conv=notrunc 2>/dev/null
}
# reheader FILE OFFSET HEX: change header bytes and give the header a good CRC again.
reheader() {
	python3 -I - "$@" <<'EOF'
import sys, zlib
path, off, new = sys.argv[1], int(sys.argv[2]), bytes.fromhex(sys.argv[3])
with open(path, "r+b") as f:
    h = bytearray(f.read(64))
    h[off:off + len(new)] = new
    h[4:8] = bytes(4)
    h[4:8] = zlib.crc32(bytes(h)).to_bytes(4, "big")
    f.seek(0); f.write(h)
EOF
}

stock_device 1
GHM_FAKE_UID=1000
side_refused "switch as non-root" "not root"
GHM_FAKE_UID=0
if run switch-side now; then echo "switch-side took an argument"; exit 1; fi
wrote_nothing "switch-side with an argument wrote"
other_ok "stock device, slot 1"
if run check-other now; then echo "check-other took an argument"; exit 1; fi
switches "stock device, slot 1" 2
# The selected slot cannot be overwritten before the reboot.
[ -d "$WB/run/gh-base-slot.lock" ] && [ -d "$WB/run/flash.lock" ] || { echo "switch-side released its locks before the reboot"; exit 1; }
refused "write after a side switch" "another gh_base_slot.sh" -- write --squashfs "$SQ" "$SQ_SHA" --replace-legacy-slot
stock_device 2
switches "stock device, slot 2" 1

# An uncommitted trial can be left: the gate would do the same later.
stock_device 1
printf 'trial' >"$FIX/etc/gh/trial-state"
switches "uncommitted trial" 2

# rootfs
stock_device 1
head -c "$PART" /dev/zero | tr '\000' '\377' >"$WB/dev/mtd4"
side_refused "erased slot" "usable squashfs superblock"
vendor_on 2; patch_file "$WB/dev/mtd4" 0 'x'
side_refused "bad squashfs magic" "usable squashfs superblock"
vendor_on 2; patch_file "$WB/dev/mtd4" 42 '\377'
side_refused "squashfs larger than the slot" "usable squashfs superblock"
# The vendor's updater erases the slot and then writes it: a cut leaves 0xff.
{ head -c 3000000 "$VENDOR_SQ"; head -c $((PART - 3000000)) /dev/zero | tr '\000' '\377'; } >"$WB/dev/mtd4"
side_refused "truncated squashfs" "is truncated"
# mtd write goes block by block over the old image, whose tail is then still there.
vendor_on 2
head -c 3000000 "$SQ" | dd of="$WB/dev/mtd4" conv=notrunc bs=65536 2>/dev/null
side_refused "half-replaced squashfs" "is truncated"
other_refused "half-replaced squashfs" "is truncated"
vendor_on 2
head -c $BLOCK /dev/zero | tr '\000' '\377' | dd of="$WB/dev/mtd4" conv=notrunc bs=$BLOCK seek=20 2>/dev/null
side_refused "erased hole" "has an erased hole"
# One flash page of the last block that was programmed: the smallest hole a cut leaves.
vendor_on 2
head -c 256 /dev/zero | tr '\000' '\377' | dd of="$WB/dev/mtd4" conv=notrunc bs=256 seek=8191 2>/dev/null
side_refused "erased page" "has an erased hole"
vendor_on 2; printf '/dev/mtdblock4 /mnt squashfs ro 0 0\n' >>"$WB/proc/mounts"
side_refused "switch to a mounted slot" "is mounted"

# kernel
stock_device 1
head -c $KERNEL_PART /dev/zero | tr '\000' '\377' >"$WB/dev/mtd8"
side_refused "erased kernel" "no uImage header"
vendor_on 2; patch_file "$WB/dev/mtd8" 700000 'GHM'
side_refused "bad kernel data CRC" "bad data CRC"
other_refused "bad kernel data CRC" "bad data CRC"
vendor_on 2; patch_file "$WB/dev/mtd8" 40 'x'
side_refused "bad kernel header CRC" "bad header CRC"
vendor_on 2; reheader "$WB/dev/mtd8" 12 00170000
side_refused "kernel larger than its partition" "not a sane size"
vendor_on 2; reheader "$WB/dev/mtd8" 29 02
side_refused "kernel for another architecture" "not a MIPS Linux kernel"
vendor_on 2; reheader "$WB/dev/mtd8" 12 00100000
side_refused "kernel with a wrong size" "bad data CRC"
# The kernel of the slot that is booted says nothing about the other one.
vendor_on 2; patch_file "$WB/dev/mtd7" 700000 'GHM'
switches "only the booted kernel is bad" 2
stock_device 1
sed 's/^\(mtd8: \)00170000/\100160000/' "$WB/proc/mtd" >"$WB/mtd.new"; cat "$WB/mtd.new" >"$WB/proc/mtd"
side_refused "kernel partition geometry" "not the kernel geometry"
stock_device 1
sed 's/"kernel2"/"spare"/' "$WB/proc/mtd" >"$WB/mtd.new"; cat "$WB/mtd.new" >"$WB/proc/mtd"
side_refused "no kernel partition" "no partition named kernel2"
stock_device 1
printf '%s\n' "$ARGS1" | sed 's/64k(apl),64k(config)/128k(apl),64k(config)/' >"$WB/proc/cmdline"
side_refused "kernels at another address" "flash layout"

# locks, and the environment
stock_device 1
mkdir "$WB/run/gh-base-slot.lock"
refused "switch during a base write" "another gh_base_slot.sh" -- switch-side
[ -d "$WB/run/gh-base-slot.lock" ] || { echo "switch-side removed a lock it did not hold"; exit 1; }
stock_device 1
mkdir "$WB/run/flash.lock"
side_refused "switch while the gate writes" "flash lock"
[ -d "$WB/run/flash.lock" ] || { echo "switch-side removed a flash lock it did not hold"; exit 1; }
stock_device 1
printf 'apl\n' >"$WB/sys/mtd1/name"
side_refused "mtd1 is not the environment" "trial gate refuses"
printf 'u-boot-env\n' >"$WB/sys/mtd1/name"
GHM_PRINTENV_NOISE=1
side_refused "environment with a bad CRC" "does not read cleanly"
GHM_PRINTENV_NOISE=
GHM_PRINTENV_LIE=1
if run switch-side; then echo "switch-side trusted a lying readback"; exit 1; fi
env_names 1 || { echo "switch-side did not put the booted slot back after a bad readback"; exit 1; }
[ ! -e "$WB/run/flash.lock" ] || { echo "switch-side kept the flash lock after a failure"; exit 1; }
env_on 1
GHM_PRINTENV_LIE=always
if run switch-side; then echo "switch-side trusted an environment that never reads back"; exit 1; fi
grep -q 'CRITICAL: .* do NOT reboot' "$WB/out" || { echo "an unrestorable environment is not reported as critical"; cat "$WB/out"; exit 1; }
[ "$(grep -c '^fw_setenv:bootcmd:' "$TRACE")" = 4 ] || { echo "the restore was not retried"; exit 1; }
GHM_PRINTENV_LIE=

# A recorded slot must be the recorded bytes, even where its structure is intact.
live_tree; reboot_device; SIDE=1; boot_on 1
run write --squashfs "$SQ" "$SQ_SHA" --replace-legacy-slot || { echo "the write failed"; cat "$WB/out"; exit 1; }
[ ! -e "$MARK" ] || { echo "a verified write left its marker"; exit 1; }
switches "recorded v2 slot" 2
reboot_device; env_on 1
patch_file "$WB/dev/mtd4" 100000 'GHM'
side_refused "recorded slot changed" "does not match its record"
other_refused "recorded slot changed" "does not match its record"

# An interrupted write: the marker outlives it, refuses even a slot that looks
# whole, and only a verified write removes it.
live_tree; reboot_device; boot_on 1; vendor_on 2
GHM_MTD_CUT=1
if run write --squashfs "$SQ" "$SQ_SHA" --replace-legacy-slot; then echo "a cut write succeeded"; exit 1; fi
GHM_MTD_CUT=
[ "$(cat "$MARK" 2>/dev/null)" = slot2 ] || { echo "an interrupted write left no marker"; exit 1; }
side_refused "switch after an interrupted write" "interrupted or did not verify"
run status || { echo "status failed"; cat "$WB/out"; exit 1; }
grep -q '^other slot write: interrupted' "$WB/out" || { echo "status does not show the interrupted write"; exit 1; }
vendor_on 2
side_refused "marker with a whole-looking slot" "interrupted or did not verify"
other_refused "marker with a whole-looking slot" "interrupted or did not verify"
run write --squashfs "$SQ" "$SQ_SHA" --replace-legacy-slot || { echo "the rewrite failed"; cat "$WB/out"; exit 1; }
switches "rewritten after an interrupted write" 2
live_tree; reboot_device; boot_on 1
mkdir "$MARK"
refused "write without a durable marker" "does not read back" -- write --squashfs "$SQ" "$SQ_SHA" --replace-legacy-slot
rm -rf "$MARK"

echo "base-slot writer executed with the image's ash, applets, openssl and manager: shipped 0700; non-root, uncommitted, unknown slot, wrong hash, padded squashfs, mounted target, unfinished enrolment and an unrecorded legacy slot all refused without writing; a write from slot 1 reaches rootfs2 alone, leaves the booted slot unchanged, and reads back as squashfs, 0xff, a preseed byte-identical to mkfs.jffs2 ($REF bytes) that passes the preseed checker, then 0xff; identity, enrolment, keys and host key carried, entropy seed and update counter not; the slot record names both slots 0600; a recorded slot needs no flag and a changed one does; select-other writes only the other slot's paired env, does not reboot, refuses without a verified write, after a change or with a foreign fw_env.config, and restores the booted slot on a bad readback; from slot 2 the target is rootfs1 and --image is written verbatim; a write that does not read back is neither recorded nor selectable; a factory install counts as committed, an absent state on a cutover image does not; --base-counter reaches the preseed and is carried; a file changed after its hash check is caught by the flash prefix hash; switch-side selects the real Panasonic firmware from slot 1 and slot 2 with no owner, trial, record or manager, writes one paired env and no partition, keeps its locks until the reboot, and refuses without writing an erased, foreign, truncated, holed, changed or interrupted rootfs, a kernel U-Boot would not start, a held lock and an unsafe environment; check-other gives the same verdicts and never writes"
