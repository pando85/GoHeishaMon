#!/bin/ash
# gh_base_slot.sh — write a v2 base image into the INACTIVE rootfs slot, with the
# device's own private state carried into it, and select that slot for the next
# boot; or switch back to the slot that is already there. Root only. Runs on the
# device (BusyBox 1.19 ash).
# Design, threat model and failure table: docs/cz-taw1b-ab-base-update.md.
#
# Usage:
#   gh_base_slot.sh status
#   gh_base_slot.sh write --squashfs FILE SHA256 [--trial-window S] [--base-counter N] [--replace-legacy-slot]
#   gh_base_slot.sh write --image FILE SHA256 [--replace-legacy-slot]
#   gh_base_slot.sh select-other
#   gh_base_slot.sh switch-side
#   gh_base_slot.sh check-other
#
# write --squashfs: FILE is a release rootfs-squashfs.bin. The slot tail (0xff
#   pad, JFFS2 preseed, 0xff) is generated here by `goheishamon-manager
#   base-preseed` from the live overlay, so config, SSH keys, the SSH host key,
#   the manager identity (TLS key and certificate) and its enrolment never leave
#   the device. The new slot boots armed: it reverts to this slot unless
#   committed (gh_trial_commit.sh) within the trial window. --base-counter is
#   the signed release's base counter (the console path); the new slot carries
#   it as its base floor, and never a lower one than this slot already has.
# write --image: FILE is a full 6619136-byte slot built on a host
#   (scripts/build-slot1-image.sh). Nothing is carried; whatever the host staged
#   is what boots. The trade-off is in the design doc.
#
# Both write forms: the SHA-256 must match before anything is written; the
# target is the partition the kernel did NOT mount, found by name from the
# booted slot on the kernel command line, never "rootfs"; the whole partition
# is read back and hashed before success, and the first SIZE bytes of the
# flash must hash to the SHA-256 the caller gave, so a file changed between
# the check and the write is caught. The boot environment is not touched.
#
# Committed: trial-state is exactly "committed", or no trial was ever armed
# (trial-state absent, no captured revert env in /rom, /rom visible: a factory
# install of a release before the factory trial). The same rule as
# gh_trial_gate.sh, which writes "factory" on a first boot before anything here
# can run; that is not committed until the first console sign-in.
#
# select-other: in the same boot as a verified write, re-hashes the whole target
#   partition, then writes bootcmd and bootargs for it with one fw_setenv -s -
#   and reads both back. It does not reboot.
#
# switch-side: points the boot environment at the other slot as it is, without
#   a write in this boot and without a committed trial: it is what the
#   three-button gesture runs (goheishamon-buttons), so it must work on a device
#   with no owner, no manager and no collector. Before the environment is
#   touched it proves as far as a shell can that the other slot boots: its
#   rootfs matches its record or is a whole squashfs, no write of it was
#   interrupted ($PENDING_FILE), and its kernel passes the CRCs U-Boot checks.
#   It never writes a rootfs or a kernel and does not reboot. After success both
#   locks stay held until the reboot, so nothing can overwrite the slot that is
#   now selected.
#
# check-other: the checks of switch-side alone, writing nothing. The trial gate
#   runs it before it takes a factory install without an owner back.
#
# Replacing 1.2.0: the first base update from slot 1 overwrites slot 2, which
# still holds the vendor 1.2.0 the cutover kept as its fallback. A slot is only
# known to hold v2 when /etc/gh/base-slots records its squashfs hash and the
# flash matches it; any other slot needs --replace-legacy-slot.
#
# Exit codes: 0 done, 1 refused or failed, 2 usage.

PART_BYTES=6619136
PART_BLOCKS=101
BLOCK=65536
MIN_SQUASHFS=1048576
# Three blocks: at least one for the preseed and the two the JFFS2 GC needs.
MAX_SQUASHFS=$((PART_BYTES - 3 * BLOCK))
KERNEL_BYTES=1507328
MIN_KERNEL=65536
UIMAGE_HEADER=64

PROC_CMDLINE="${GH_PROC_CMDLINE:-/proc/cmdline}"
PROC_MTD="${GH_PROC_MTD:-/proc/mtd}"
PROC_MOUNTS="${GH_PROC_MOUNTS:-/proc/mounts}"
MTD_DEV_DIR="${GH_MTD_DEV_DIR:-/dev}"
STATE_DIR="${GH_TRIAL_STATE_DIR:-/etc/gh}"
TRIAL_STATE_FILE="$STATE_DIR/trial-state"
ROM_DIR="${GH_TRIAL_ROM_DIR:-/rom/etc/gh}"
TRIAL_REVERT_ENV_FILE="$ROM_DIR/trial-revert-env"
RECORD_FILE="$STATE_DIR/base-slots"
# Names the slot being written, from before the first erase until the readback
# has matched. A slot's overlay only ever speaks about the other slot: the
# preseed does not carry this file, and rewriting this slot removes it.
PENDING_FILE="$STATE_DIR/base-write-pending"
RUN_DIR="${GH_BASE_SLOT_RUN_DIR:-/tmp/gh-base-slot}"
LOCK_DIR="$RUN_DIR.lock"
VERIFIED_FILE="$RUN_DIR/verified"
MANAGER="${GH_MANAGER:-/usr/bin/goheishamon-manager}"
FLASH_LOCK="${GH_FLASH_LOCK:-/tmp/gh-trial-gate-flash.lock}"
TRIAL_GATE="${GH_TRIAL_GATE:-/usr/bin/gh_trial_gate.sh}"
FW_ENV_CANONICAL="${GH_FW_ENV_CANONICAL:-/rom/etc/fw_env.config}"
FW_ENV_CONFIG="${GH_FW_ENV_CONFIG:-/etc/fw_env.config}"

SLOT_PAIR_1="6464k(rootfs),6464k(rootfs2)"
SLOT_PAIR_2="6464k(rootfs1),6464k(rootfs)"
BOOTCMD_1="bootm 0x9fD10000"
BOOTARGS_1="board=CUS531 console=ttyS0,115200 mtdparts=spi0.0:256k(u-boot)ro,64k(u-boot-env),$SLOT_PAIR_1,64k(apl),64k(config),1472k(kernel1),1472k(kernel2),64k(art) rootfstype=squashfs,jffs2 noinitrd"
BOOTCMD_2="bootm 0x9fE80000"
BOOTARGS_2="board=CUS531 console=ttyS0,115200 mtdparts=spi0.0:256k(u-boot)ro,64k(u-boot-env),$SLOT_PAIR_2,64k(apl),64k(config),1472k(kernel1),1472k(kernel2),64k(art) rootfstype=squashfs,jffs2 noinitrd"

HOLD_LOCK=0
HOLD_FLASH_LOCK=0
TAIL_FILE=""

log() {
	logger -t gh-base-slot -p user.notice "$*" 2>/dev/null
	printf 'gh-base-slot: %s\n' "$*"
}

cleanup() {
	[ -n "$TAIL_FILE" ] && rm -f "$TAIL_FILE"
	[ "$HOLD_FLASH_LOCK" = 1 ] && rm -rf "$FLASH_LOCK"
	[ "$HOLD_LOCK" = 1 ] && rm -rf "$LOCK_DIR"
}
trap cleanup EXIT

die() {
	logger -t gh-base-slot -p user.err "REFUSE: $*" 2>/dev/null
	printf 'gh-base-slot: REFUSE: %s\n' "$*" >&2
	exit 1
}

usage() {
	printf 'usage: gh_base_slot.sh status | write --squashfs FILE SHA256 [--trial-window S] [--base-counter N] [--replace-legacy-slot] | write --image FILE SHA256 [--replace-legacy-slot] | select-other | switch-side | check-other\n' >&2
	exit 2
}

is_sha256() {
	[ "${#1}" -eq 64 ] || return 1
	case "$1" in *[!0-9a-f]*) return 1 ;; esac
	return 0
}

# SHA-256 of stdin, lowercase hex, or nothing.
sha256_stdin() {
	_h=$(openssl dgst -sha256 2>/dev/null | sed 's/^.*= //')
	is_sha256 "$_h" && printf '%s' "$_h"
}

committed() {
	if [ ! -e "$TRIAL_STATE_FILE" ] && [ ! -L "$TRIAL_STATE_FILE" ]; then
		# Never armed (factory install), exactly as gh_trial_gate.sh decides it.
		[ ! -e "$TRIAL_REVERT_ENV_FILE" ] && [ ! -L "$TRIAL_REVERT_ENV_FILE" ] && [ -f "$FW_ENV_CANONICAL" ]
		return
	fi
	[ -f "$TRIAL_STATE_FILE" ] && [ ! -L "$TRIAL_STATE_FILE" ] || return 1
	[ "$(head -c 64 "$TRIAL_STATE_FILE" 2>/dev/null)" = "committed" ]
}

take_lock() {
	mkdir "$LOCK_DIR" 2>/dev/null || die "another gh_base_slot.sh holds $LOCK_DIR"
	HOLD_LOCK=1
}

# Sets BOOTED, OTHER, BOOTED_DEV, TARGET_NAME, TARGET_DEV, or refuses. The
# kernel mounts the partition NAMED "rootfs"; the pair on its command line says
# which of the two slots carries that name. The target is the other one, under
# the name the booted layout gives it, and must not be mounted anywhere.
resolve_slots() {
	[ -f "$PROC_CMDLINE" ] || die "cannot read $PROC_CMDLINE"
	_cl=$(head -c 4096 "$PROC_CMDLINE" 2>/dev/null)
	case "$_cl" in
		*"$SLOT_PAIR_1"*) BOOTED=1; OTHER=2; TARGET_NAME=rootfs2 ;;
		*"$SLOT_PAIR_2"*) BOOTED=2; OTHER=1; TARGET_NAME=rootfs1 ;;
		*) die "the kernel command line names neither rootfs layout; booted slot unknown" ;;
	esac
	BOOTED_DEV=""
	TARGET_DEV=""
	while read -r _d _size _erase _name; do
		case "$_name" in
			'"rootfs"')
				[ "$_size" = 00650000 ] || die "the booted rootfs is $_size bytes, not a 6464k slot"
				BOOTED_DEV=${_d%:} ;;
			"\"$TARGET_NAME\"")
				[ -z "$TARGET_DEV" ] || die "two partitions are named $TARGET_NAME"
				[ "$_size" = 00650000 ] && [ "$_erase" = 00010000 ] ||
					die "$TARGET_NAME has size $_size erase $_erase, not the slot geometry"
				TARGET_DEV=${_d%:} ;;
		esac
	done < "$PROC_MTD"
	case "$BOOTED_DEV" in mtd[0-9]|mtd[0-9][0-9]) ;; *) die "no partition named rootfs in $PROC_MTD" ;; esac
	case "$TARGET_DEV" in mtd[0-9]|mtd[0-9][0-9]) ;; *) die "no partition named $TARGET_NAME in $PROC_MTD" ;; esac
	[ "$TARGET_DEV" != "$BOOTED_DEV" ] || die "the target is the booted rootfs"
	if [ -f "$PROC_MOUNTS" ] && grep -q "^/dev/mtdblock${TARGET_DEV#mtd} " "$PROC_MOUNTS"; then
		die "$TARGET_NAME ($TARGET_DEV) is mounted"
	fi
	[ -e "$MTD_DEV_DIR/$TARGET_DEV" ] || die "no $MTD_DEV_DIR/$TARGET_DEV"
}

# le64_at SOURCE OFFSET: the little-endian 64-bit value there, or nothing when
# it is unreadable or does not fit 32 bits (no offset in a slot is that large).
le64_at() {
	# shellcheck disable=SC2046 # eight decimal byte values, split on purpose
	set -- $(dd if="$1" bs=1 skip="$2" count=8 2>/dev/null | hexdump -v -e '1/1 "%u "')
	[ "$#" -eq 8 ] || return 0
	[ "$5$6$7$8" = 0000 ] || return 0
	printf '%s' $(( $1 + $2 * 256 + $3 * 65536 + $4 * 16777216 ))
}

# squashfs_blocks SOURCE [MAX]: erase blocks the squashfs at the start of SOURCE
# spans (bytes_used, little-endian at offset 40, rounded up), or nothing. MAX is
# what may be written here by default; a slot somebody else wrote may leave less
# room for its overlay.
squashfs_blocks() {
	_max=${2:-$((PART_BLOCKS - 3))}
	[ "$(head -c 4 "$1" 2>/dev/null)" = "hsqs" ] || return 0
	_used=$(le64_at "$1" 40)
	[ -n "$_used" ] || return 0
	_blocks=$(( (_used + BLOCK - 1) / BLOCK ))
	[ "$_blocks" -ge 16 ] && [ "$_blocks" -le "$_max" ] || return 0
	printf '%s' "$_blocks"
}

# crc32_len: "B3 B2 B1 B0 LENGTH" of stdin: its CRC-32 as four decimal bytes,
# most significant first (the order of a uImage header), and its length. This
# image has no crc32 tool; the trailer gzip writes holds exactly these two.
crc32_len() {
	# shellcheck disable=SC2046 # eight decimal byte values, split on purpose
	set -- $(gzip -c 2>/dev/null | tail -c 8 | hexdump -v -e '1/1 "%u "')
	[ "$#" -eq 8 ] || return 0
	printf '%s %s %s %s %s' "$4" "$3" "$2" "$1" $(( $5 + $6 * 256 + $7 * 65536 + $8 * 16777216 ))
}

# region_hash DEV BLOCKS: SHA-256 of the first BLOCKS erase blocks of DEV.
region_hash() {
	dd if="$MTD_DEV_DIR/$1" bs=$BLOCK count="$2" 2>/dev/null | sha256_stdin
}

# record_get SLOT: "BLOCKS HASH" from the record, or nothing. A malformed
# record counts as empty: the safe direction is to ask for the flag.
record_get() {
	[ -f "$RECORD_FILE" ] && [ ! -L "$RECORD_FILE" ] || return 0
	while read -r _s _b _h _extra; do
		[ "$_s" = "slot$1" ] && [ -z "$_extra" ] || continue
		case "$_b" in ''|*[!0-9]*) return 0 ;; esac
		is_sha256 "$_h" || return 0
		printf '%s %s' "$_b" "$_h"
		return 0
	done < "$RECORD_FILE"
}

# record_put SLOT "BLOCKS HASH"|"" : rewrites the record atomically, 0600 root.
record_put() {
	_tmp="$RECORD_FILE.tmp.$$"
	(
		umask 077
		# Every test is an if: a bare `[ ] && printf` would leave the loop's
		# status false when the last slot has no entry, and fail the write.
		for _n in 1 2; do
			if [ "$_n" = "$1" ]; then
				_e=$2
			else
				_e=$(record_get "$_n")
			fi
			if [ -n "$_e" ]; then printf 'slot%s %s\n' "$_n" "$_e"; fi
		done > "$_tmp"
	) || { rm -f "$_tmp"; die "cannot write $_tmp"; }
	chmod 600 "$_tmp" && mv "$_tmp" "$RECORD_FILE" || { rm -f "$_tmp"; die "cannot replace $RECORD_FILE"; }
	sync
}

# The other slot holds the v2 base this record says it does.
other_is_recorded_v2() {
	_e=$(record_get "$OTHER")
	[ -n "$_e" ] || return 1
	set -- $_e
	[ "$(head -c 4 "$MTD_DEV_DIR/$TARGET_DEV" 2>/dev/null)" = "hsqs" ] || return 1
	[ "$(region_hash "$TARGET_DEV" "$1")" = "$2" ]
}

# Before the first byte of the other slot is destroyed: the durable marker, then
# the record entry. Refuses, with nothing written, if the marker does not stick.
other_write_begins() {
	_tmp="$PENDING_FILE.tmp.$$"
	( umask 077; printf 'slot%s\n' "$OTHER" > "$_tmp" ) && mv "$_tmp" "$PENDING_FILE" ||
		{ rm -f "$_tmp"; die "cannot write $PENDING_FILE"; }
	sync
	[ "$(head -c 16 "$PENDING_FILE" 2>/dev/null)" = "slot$OTHER" ] || die "$PENDING_FILE does not read back"
	record_put "$OTHER" ""
}

other_write_verified() {
	rm -f "$PENDING_FILE"
	sync
	[ ! -e "$PENDING_FILE" ] || die "cannot remove $PENDING_FILE"
}

# The other slot's rootfs is whole, or refuse. A recorded slot must match its
# record. An unrecorded one (Panasonic, 1.2.0) has no hash to compare, so it must
# at least have no erased hole and end in the table squashfs writes last: a write
# that stopped early leaves neither.
prove_other_rootfs() {
	if [ -e "$PENDING_FILE" ] || [ -L "$PENDING_FILE" ]; then
		die "a write of slot $OTHER was interrupted or did not verify ($PENDING_FILE); write it again"
	fi
	_dev="$MTD_DEV_DIR/$TARGET_DEV"
	[ -n "$(squashfs_blocks "$_dev" "$PART_BLOCKS")" ] ||
		die "slot $OTHER ($TARGET_NAME) does not start with a usable squashfs superblock"
	if [ -n "$(record_get "$OTHER")" ]; then
		other_is_recorded_v2 || die "slot $OTHER ($TARGET_NAME) does not match its record in $RECORD_FILE"
		return 0
	fi
	_used=$(le64_at "$_dev" 40)
	# The id table index (superblock offset 48) points at one metadata block that
	# ends exactly where the index starts.
	_index=$(le64_at "$_dev" 48)
	_ids=""
	[ -n "$_index" ] && [ "$_index" -gt 96 ] && [ $((_index + 8)) -le "$_used" ] && _ids=$(le64_at "$_dev" "$_index")
	[ -n "$_ids" ] && [ "$_ids" -ge 96 ] && [ "$_ids" -lt "$_index" ] ||
		die "slot $OTHER ($TARGET_NAME) is truncated: its last squashfs table is missing"
	# shellcheck disable=SC2046 # two decimal byte values, split on purpose
	set -- $(dd if="$_dev" bs=1 skip="$_ids" count=2 2>/dev/null | hexdump -v -e '1/1 "%u "')
	[ "$#" -eq 2 ] && [ $((_ids + 2 + ($1 + $2 * 256) % 32768)) -eq "$_index" ] ||
		die "slot $OTHER ($TARGET_NAME) is truncated: its last squashfs table is damaged"
	# Runs of 0xff become lines of F. Compressed data has no run of 64: that is
	# flash that was erased and not written back.
	if head -c "$_used" "$_dev" | tr -cs '\377' '\n' | tr '\377' F |
		grep -q FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF; then
		die "slot $OTHER ($TARGET_NAME) has an erased hole"
	fi
}

# The kernel U-Boot will be told to start is one it will start, or refuse: on a
# bad header or data CRC it stops at its prompt, which only the UART can leave.
prove_other_kernel() {
	# bootm names an address. It is this partition only under the exact layout.
	if [ "$BOOTED" = 1 ]; then _layout=$BOOTARGS_1; else _layout=$BOOTARGS_2; fi
	_layout=${_layout#*mtdparts=}
	_layout=${_layout%% *}
	case "$_cl" in
		*"mtdparts=$_layout"*) ;;
		*) die "the flash layout on the kernel command line is not the CZ-TAW1B one" ;;
	esac
	_dev=""
	while read -r _d _size _erase _name; do
		[ "$_name" = "\"kernel$OTHER\"" ] || continue
		[ -z "$_dev" ] || die "two partitions are named kernel$OTHER"
		[ "$_size" = 00170000 ] && [ "$_erase" = 00010000 ] ||
			die "kernel$OTHER has size $_size erase $_erase, not the kernel geometry"
		_dev=${_d%:}
	done < "$PROC_MTD"
	case "$_dev" in mtd[0-9]|mtd[0-9][0-9]) ;; *) die "no partition named kernel$OTHER in $PROC_MTD" ;; esac
	_dev="$MTD_DEV_DIR/$_dev"
	# shellcheck disable=SC2046 # 64 decimal byte values, split on purpose
	set -- $(head -c $UIMAGE_HEADER "$_dev" 2>/dev/null | hexdump -v -e '1/1 "%u "')
	[ "$#" -eq $UIMAGE_HEADER ] && [ "$1 $2 $3 $4" = "39 5 25 86" ] || die "kernel$OTHER has no uImage header"
	# OS Linux, architecture MIPS, type kernel.
	[ "${29} ${30} ${31}" = "5 5 2" ] || die "kernel$OTHER is not a MIPS Linux kernel image"
	_hcrc="$5 $6 $7 $8"
	_dcrc="${25} ${26} ${27} ${28}"
	_ksize=$(( ${13} * 16777216 + ${14} * 65536 + ${15} * 256 + ${16} ))
	[ "$_ksize" -ge $MIN_KERNEL ] && [ "$_ksize" -le $((KERNEL_BYTES - UIMAGE_HEADER)) ] ||
		die "kernel$OTHER claims $_ksize bytes, which is not a sane size"
	# The header CRC is taken with its own field zeroed.
	_got=$({ head -c 4 "$_dev"; printf '\000\000\000\000'; dd if="$_dev" bs=1 skip=8 count=56 2>/dev/null; } | crc32_len)
	[ "$_got" = "$_hcrc $UIMAGE_HEADER" ] || die "kernel$OTHER has a bad header CRC"
	_got=$(dd if="$_dev" bs=$BLOCK count=$(( (UIMAGE_HEADER + _ksize + BLOCK - 1) / BLOCK )) 2>/dev/null |
		tail -c +$((UIMAGE_HEADER + 1)) | head -c "$_ksize" | crc32_len)
	[ "$_got" = "$_dcrc $_ksize" ] || die "kernel$OTHER has a bad data CRC"
}

cmd_status() {
	resolve_slots
	printf 'booted slot: %s (rootfs = %s)\n' "$BOOTED" "$BOOTED_DEV"
	printf 'other slot: %s (%s = %s)\n' "$OTHER" "$TARGET_NAME" "$TARGET_DEV"
	if committed; then printf 'trial: committed\n'; else printf 'trial: NOT committed (writes refused)\n'; fi
	if other_is_recorded_v2; then
		printf 'other slot content: recorded v2 base\n'
	else
		printf 'other slot content: not a recorded v2 base (1.2.0, another image, or an interrupted write); a write needs --replace-legacy-slot\n'
	fi
	if [ -e "$PENDING_FILE" ] || [ -L "$PENDING_FILE" ]; then
		printf 'other slot write: interrupted or not verified; switch-side refuses it\n'
	fi
	if [ -f "$VERIFIED_FILE" ]; then
		printf 'verified this boot: %s\n' "$(head -c 128 "$VERIFIED_FILE")"
	fi
	return 0
}

cmd_write() {
	_mode=""; _file=""; _want=""; _window=""; _counter=""; _replace=0
	while [ "$#" -gt 0 ]; do
		case "$1" in
			--squashfs|--image)
				[ -z "$_mode" ] && [ "$#" -ge 3 ] || usage
				_mode=${1#--}; _file=$2; _want=$3; shift 3 ;;
			--trial-window)
				[ "$#" -ge 2 ] || usage
				_window=$2; shift 2 ;;
			--base-counter)
				[ "$#" -ge 2 ] && [ -n "$2" ] || usage
				_counter=$2; shift 2 ;;
			--replace-legacy-slot) _replace=1; shift ;;
			*) usage ;;
		esac
	done
	[ -n "$_mode" ] || usage
	is_sha256 "$_want" || usage
	if [ -n "$_window" ]; then
		[ "$_mode" = squashfs ] || usage
		case "$_window" in ''|*[!0-9]*) usage ;; esac
	fi
	if [ -n "$_counter" ]; then
		[ "$_mode" = squashfs ] || usage
		case "$_counter" in ''|*[!0-9]*|0?*) usage ;; esac
		[ "${#_counter}" -le 18 ] || usage
	fi

	take_lock
	committed || die "the running slot's trial is not committed; commit it (gh_trial_commit.sh) before replacing the other slot"
	resolve_slots

	[ -f "$_file" ] && [ ! -L "$_file" ] || die "not a regular file: $_file"
	_size=$(wc -c < "$_file") || die "cannot read $_file"
	if [ "$_mode" = image ]; then
		[ "$_size" -eq "$PART_BYTES" ] || die "image is $_size bytes, expected exactly $PART_BYTES"
	else
		[ "$_size" -ge "$MIN_SQUASHFS" ] && [ "$_size" -le "$MAX_SQUASHFS" ] ||
			die "squashfs is $_size bytes, outside $MIN_SQUASHFS..$MAX_SQUASHFS"
	fi
	_blocks=$(squashfs_blocks "$_file")
	[ -n "$_blocks" ] || die "$_file does not start with a usable squashfs superblock"
	# The kernel puts rootfs_data at the erase block after bytes_used; the
	# preseed goes after the file. They must be the same block.
	[ "$_mode" = image ] || [ $(( (_size + BLOCK - 1) / BLOCK )) -eq "$_blocks" ] ||
		die "the squashfs superblock spans $_blocks erase blocks but the file is $_size bytes"
	_got=$(sha256_stdin < "$_file")
	[ "$_got" = "$_want" ] || die "SHA-256 mismatch: got ${_got:-nothing}"

	if other_is_recorded_v2; then
		log "slot $OTHER holds a recorded v2 base; replacing it"
	elif [ "$_replace" = 1 ]; then
		log "slot $OTHER is not a recorded v2 base (1.2.0 or other); replacing it as requested (--replace-legacy-slot)"
	else
		die "slot $OTHER ($TARGET_NAME) is not a recorded v2 base: it is 1.2.0, another image, or an interrupted write. Writing it destroys that fallback (for 1.2.0: the vendor firmware and its saved settings) and the trial then reverts to this slot instead. Re-run with --replace-legacy-slot to accept that."
	fi

	# The running slot's own entry, before the preseed is built: the new slot
	# carries this record, so from there this slot is a recorded v2 base. The
	# target's entry goes only just before its content is destroyed.
	_bb=$(squashfs_blocks "$MTD_DEV_DIR/$BOOTED_DEV")
	[ -n "$_bb" ] || die "the booted rootfs ($BOOTED_DEV) has no usable squashfs superblock"
	_bh=$(region_hash "$BOOTED_DEV" "$_bb")
	[ -n "$_bh" ] || die "cannot hash the booted rootfs"
	record_put "$BOOTED" "$_bb $_bh"

	mkdir -p "$RUN_DIR" && chmod 700 "$RUN_DIR" || die "cannot create $RUN_DIR"
	rm -f "$VERIFIED_FILE"
	if [ "$_mode" = squashfs ]; then
		TAIL_FILE="$RUN_DIR/tail.$$"
		rm -f "$TAIL_FILE"
		set -- base-preseed --squashfs-bytes "$_size" --out "$TAIL_FILE"
		[ -n "$_window" ] && set -- "$@" --trial-window "$_window"
		[ -n "$_counter" ] && set -- "$@" --base-counter "$_counter"
		_report=$("$MANAGER" "$@" 2>&1) || die "the preseed could not be built: $(printf '%s' "$_report" | tail -n 3 | tr '\n' ' ')"
		printf '%s\n' "$_report" | while IFS= read -r _l; do log "preseed: $_l"; done
		[ -f "$TAIL_FILE" ] || die "the preseed builder left no tail file"
		_len=$(cat "$_file" "$TAIL_FILE" | wc -c)
		[ "$_len" -eq "$PART_BYTES" ] || die "squashfs plus tail is $_len bytes, not $PART_BYTES"
		_expect=$(cat "$_file" "$TAIL_FILE" | sha256_stdin)
		[ -n "$_expect" ] || die "cannot hash the assembled slot"
		other_write_begins
		log "writing slot $OTHER ($TARGET_NAME, $TARGET_DEV): squashfs $_size bytes plus a carried-state tail"
		cat "$_file" "$TAIL_FILE" | mtd write - "$TARGET_NAME" || die "mtd write failed; slot $OTHER is now unusable: do NOT select it"
	else
		_expect=$_want
		other_write_begins
		log "writing slot $OTHER ($TARGET_NAME, $TARGET_DEV): host-built image, nothing carried"
		mtd write "$_file" "$TARGET_NAME" || die "mtd write failed; slot $OTHER is now unusable: do NOT select it"
	fi

	_read=$(region_hash "$TARGET_DEV" "$PART_BLOCKS")
	[ "$_read" = "$_expect" ] || die "readback of $TARGET_NAME does not match what was written (got ${_read:-nothing}); do NOT select it"
	# The bytes on flash are the bytes the caller vouched for, not whatever the
	# file held by the time it was streamed.
	_pre=$(head -c "$_size" "$MTD_DEV_DIR/$TARGET_DEV" 2>/dev/null | sha256_stdin)
	[ "$_pre" = "$_want" ] || die "the first $_size bytes of $TARGET_NAME do not hash to the SHA-256 given (got ${_pre:-nothing}): the file changed during the write; do NOT select it"

	_tb=$(squashfs_blocks "$MTD_DEV_DIR/$TARGET_DEV")
	[ -n "$_tb" ] || die "the written slot has no usable squashfs superblock"
	_th=$(region_hash "$TARGET_DEV" "$_tb")
	record_put "$OTHER" "$_tb $_th"
	other_write_verified
	( umask 077; printf 'slot%s %s %s\n' "$OTHER" "$TARGET_DEV" "$_expect" > "$VERIFIED_FILE" ) ||
		die "cannot record the verified write"
	log "OK: slot $OTHER written and read back (sha256 $_expect). Boot environment untouched; run 'gh_base_slot.sh select-other' to boot it"
	return 0
}

# Writes bootcmd and bootargs for the other slot and reads both back, or puts the
# booted slot's pair back and refuses. The only writer of the environment here.
point_env_at_other() {
	[ -f "$FW_ENV_CONFIG" ] && [ -f "$FW_ENV_CANONICAL" ] && cmp -s "$FW_ENV_CONFIG" "$FW_ENV_CANONICAL" ||
		die "$FW_ENV_CONFIG is not the canonical $FW_ENV_CANONICAL"
	# The trial gate's own rules: mtd1 is the environment, /var/lock is usable.
	"$TRIAL_GATE" --check-fw-env || die "the trial gate refuses to write the boot environment here (see the system log)"
	if [ "$OTHER" = 1 ]; then _cmd=$BOOTCMD_1; _args=$BOOTARGS_1; else _cmd=$BOOTCMD_2; _args=$BOOTARGS_2; fi
	if [ "$BOOTED" = 1 ]; then _bcmd=$BOOTCMD_1; _bargs=$BOOTARGS_1; else _bcmd=$BOOTCMD_2; _bargs=$BOOTARGS_2; fi

	mkdir "$FLASH_LOCK" 2>/dev/null || die "the flash lock $FLASH_LOCK is held"
	HOLD_FLASH_LOCK=1
	printf '%s\n' "$$" > "$FLASH_LOCK/pid" 2>/dev/null
	# With a bad CRC the tool warns and answers from its built-in defaults, and a
	# write would replace the whole environment with them.
	_err=$(fw_printenv bootcmd 2>&1)
	case "$_err" in
		bootcmd=*) ;;
		*) die "the boot environment does not read cleanly (${_err:-nothing}); not writing it" ;;
	esac
	log "selecting slot $OTHER (bootcmd '$_cmd')"
	_err=$(printf 'bootcmd %s\nbootargs %s\n' "$_cmd" "$_args" | fw_setenv -s - 2>&1)
	_rc=$?
	if env_is "$_cmd" "$_args" && [ "$_rc" -eq 0 ] && [ -z "$_err" ]; then
		return 0
	fi
	log "selection did not read back (rc $_rc${_err:+, $_err}); restoring slot $BOOTED"
	for _try in 1 2 3; do
		printf 'bootcmd %s\nbootargs %s\n' "$_bcmd" "$_bargs" | fw_setenv -s - >/dev/null 2>&1
		env_is "$_bcmd" "$_bargs" && die "slot $OTHER was not selected; the environment names slot $BOOTED again"
		log "restoring slot $BOOTED did not read back (attempt $_try)"
	done
	die "CRITICAL: the boot environment matches neither slot; do NOT reboot; fix it with cutover-boot-select.sh slot$BOOTED"
}

# env_is BOOTCMD BOOTARGS: the environment reads back as exactly this pair.
env_is() {
	[ "$(fw_printenv bootcmd 2>/dev/null)" = "bootcmd=$1" ] &&
		[ "$(fw_printenv bootargs 2>/dev/null)" = "bootargs=$2" ]
}

cmd_select() {
	take_lock
	committed || die "the running slot's trial is not committed"
	resolve_slots
	[ -f "$VERIFIED_FILE" ] && [ ! -L "$VERIFIED_FILE" ] ||
		die "no write was verified in this boot; run write first"
	# shellcheck disable=SC2046 # three root-written fields, split on purpose
	set -- $(head -c 256 "$VERIFIED_FILE")
	[ "$#" -eq 3 ] && [ "$1" = "slot$OTHER" ] && [ "$2" = "$TARGET_DEV" ] && is_sha256 "$3" ||
		die "the verified write was not for slot $OTHER ($TARGET_DEV)"
	_read=$(region_hash "$TARGET_DEV" "$PART_BLOCKS")
	[ "$_read" = "$3" ] || die "slot $OTHER changed since it was verified; not selecting it"

	point_env_at_other
	log "OK: slot $OTHER selected (read back exactly). Reboot to start its trial; it reverts to slot $BOOTED unless committed within the window"
}

cmd_switch() {
	take_lock
	resolve_slots
	prove_other_rootfs
	prove_other_kernel
	point_env_at_other
	log "OK: slot $OTHER selected (read back exactly) by a side switch. Reboot to start it"
	# From here a write of the other slot would destroy what the next boot starts.
	HOLD_LOCK=0
	HOLD_FLASH_LOCK=0
}

cmd_check() {
	resolve_slots
	prove_other_rootfs
	prove_other_kernel
	log "OK: slot $OTHER looks able to start"
}

[ "$#" -ge 1 ] || usage
_cmd=$1
shift
[ "$(id -u)" = 0 ] || die "not root"
case "$_cmd" in
	status) [ "$#" -eq 0 ] || usage; cmd_status ;;
	write) cmd_write "$@" ;;
	select-other) [ "$#" -eq 0 ] || usage; cmd_select ;;
	switch-side) [ "$#" -eq 0 ] || usage; cmd_switch ;;
	check-other) [ "$#" -eq 0 ] || usage; cmd_check ;;
	*) usage ;;
esac
