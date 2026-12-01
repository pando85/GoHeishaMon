#!/bin/sh
# factory/build.sh — P4a: offline, reproducible factory image (unsigned, no
# deploy path). See factory/README.md for what the result proves and what it
# deliberately does not.
#
# Inputs are read from the repository checkout and never written to it: the
# staging tree, the binaries, the squashfs and the manifest all live under
# $FACTORY_OUT (default /tmp/opencode/factory-out). Nothing here contacts a
# device, signs anything, or runs vendor flash commands.
#
# Usage:
#   factory/build.sh                 # build into $FACTORY_OUT
#   FACTORY_OUT=... FACTORY_SCRATCH=... SOURCE_DATE_EPOCH=... factory/build.sh
#
# Environment:
#   FACTORY_OUT        output directory   (default /tmp/opencode/factory-out)
#   FACTORY_SCRATCH    build scratch      (default /tmp/opencode/factory-scratch)
#   MBEDTLS_DIR        work dir holding mbedtls-<ver>/ (default /tmp/opencode)
#   COREMQTT_SRC       coreMQTT-<ver> source tree     (default $MBEDTLS_DIR/coremqtt-2.1.1)
#   FACTORY_SSH_KEYS_FILE  optional file of SSH public keys to stage as
#                          /etc/dropbear/authorized_keys (owner keys only: the
#                          image ships no shared default credential)
set -eu

SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$SCRIPT_DIR/.." && pwd)
. "$SCRIPT_DIR/factory.env"

OUT=${FACTORY_OUT:-/tmp/opencode/factory-out}
SCRATCH=${FACTORY_SCRATCH:-/tmp/opencode/factory-scratch}
WORK=${MBEDTLS_DIR:-/tmp/opencode}
MBEDTLS_SRC=$WORK/mbedtls-$MBEDTLS_VERSION
COREMQTT=${COREMQTT_SRC:-$WORK/coremqtt-$COREMQTT_VERSION}

ART=$OUT/artifacts
RUN() { printf '==> %s\n' "$*"; }
die() { printf 'factory build: %s\n' "$1" >&2; exit 1; }

# The kernel artifact is the one already in the repository; it is copied to the
# output, never reflashed here.
KERNEL_SRC=$REPO/OS/Kernel/openwrt-ar71xx-generic-cus531-16M-kernel.bin

# --- 1. preflight -----------------------------------------------------------
# Everything that could be discovered later and would invalidate the build is
# checked first, and the build fails closed instead of substituting.
preflight() {
	RUN "preflight"
	command -v zig >/dev/null || die "zig is required (pinned $FACTORY_ZIG_VERSION)"
	command -v upx >/dev/null || die "upx is required"
	command -v mksquashfs >/dev/null || die "mksquashfs is required"
	command -v unsquashfs >/dev/null || die "unsquashfs is required (qualification unpacks without root)"
	command -v readelf >/dev/null || die "readelf is required"
	command -v sha256sum >/dev/null || die "sha256sum is required"
	# the manager links a cmake-built Mbed TLS tree (manager/scripts/build_mbedtls.sh)
	command -v cmake >/dev/null || die "cmake is required to build the manager's Mbed TLS tree"
	command -v make >/dev/null || die "make is required to build the manager's Mbed TLS tree"

	zigver=$(zig version)
	[ "$zigver" = "$FACTORY_ZIG_VERSION" ] ||
		die "zig $zigver is not the pinned $FACTORY_ZIG_VERSION; the P3 measurements and the daemon ABI assertions belong to that compiler"
	upxver=$(upx --version | head -1 | sed 's/[^0-9]*\([0-9]\).*/\1/')
	[ "$upxver" = "$FACTORY_UPX_MAJOR" ] ||
		die "UPX $FACTORY_UPX_MAJOR.x is required (the kernel of this device cannot run the 3.x self-extractors); got major $upxver"
	maj=$(mksquashfs -version 2>/dev/null | head -1 | sed 's/[^0-9]*\([0-9]*\)\.\([0-9]*\).*/\1/')
	min=$(mksquashfs -version 2>/dev/null | head -1 | sed 's/[^0-9]*\([0-9]*\)\.\([0-9]*\).*/\2/')
	want_maj=${FACTORY_MKSQUASHFS_MIN%.*} want_min=${FACTORY_MKSQUASHFS_MIN#*.}
	{ [ "$maj" -gt "$want_maj" ] || { [ "$maj" -eq "$want_maj" ] && [ "$min" -ge "$want_min" ]; }; } ||
		die "mksquashfs >= $FACTORY_MKSQUASHFS_MIN required for SOURCE_DATE_EPOCH support; got $maj.$min"

	[ -f "$REPO/zig/build.zig" ] || die "$REPO/zig/build.zig is missing"
	[ -f "$REPO/manager/build.zig" ] || die "$REPO/manager/build.zig is missing"
	[ -d "$REPO/OS/RootFS" ] || die "$REPO/OS/RootFS is missing"
	[ -f "$KERNEL_SRC" ] || die "kernel artifact $KERNEL_SRC is missing"
	[ -d "$MBEDTLS_SRC" ] || [ -f "$WORK/mbedtls-$MBEDTLS_VERSION.tar.bz2" ] ||
		die "Mbed TLS $MBEDTLS_VERSION: neither $MBEDTLS_SRC nor its release tarball is present. This build never downloads; place one of them under $WORK (release digest $MBEDTLS_SHA256)."
	[ -d "$COREMQTT" ] || [ -f "$WORK/coremqtt-$COREMQTT_VERSION.tar.gz" ] ||
		die "coreMQTT $COREMQTT_VERSION: neither $COREMQTT nor its release tarball is present. This build never downloads; place one of them under $WORK (release digest $COREMQTT_SHA256)."

	# Tarball digests are verified when the archive is present, and recorded
	# either way; a missing archive degrades the manifest to tree digests,
	# which is stated in the manifest rather than hidden.
	FACTORY_MBEDTLS_PROVENANCE=tree-digest
	if [ -f "$WORK/mbedtls-$MBEDTLS_VERSION.tar.bz2" ]; then
		have=$(sha256sum "$WORK/mbedtls-$MBEDTLS_VERSION.tar.bz2" | cut -d' ' -f1)
		[ "$have" = "$MBEDTLS_SHA256" ] ||
			die "mbedtls tarball digest $have != pinned $MBEDTLS_SHA256"
		FACTORY_MBEDTLS_PROVENANCE="release-tarball"
	fi
	FACTORY_COREMQTT_PROVENANCE=tree-digest
	if [ -f "$WORK/coremqtt-$COREMQTT_VERSION.tar.gz" ]; then
		have=$(sha256sum "$WORK/coremqtt-$COREMQTT_VERSION.tar.gz" | cut -d' ' -f1)
		[ "$have" = "$COREMQTT_SHA256" ] ||
			die "coremqtt tarball digest $have != pinned $COREMQTT_SHA256"
		FACTORY_COREMQTT_PROVENANCE="release-tarball"
	fi

	# Fail closed on a dirty checkout, except inside factory/ itself: the
	# reproducibility claim is about repository inputs.
	dirty=$(git -C "$REPO" status --porcelain 2>/dev/null | grep -v '^.. factory/' || true)
	if [ -n "$dirty" ] && [ -z "${FACTORY_ALLOW_DIRTY:-}" ]; then
		printf '%s\n' "$dirty" >&2
		die "repository inputs are dirty (above); commit or revert them, or set FACTORY_ALLOW_DIRTY=1 to record a non-reproducible build"
	fi

	mkdir -p "$OUT" "$ART" "$SCRATCH"
}

# --- 2. the two binaries ------------------------------------------------------
# The daemon must be the Zig build, never the legacy `make build-mips` Go
# binary (docs/p3-service.md). This build compiles it from zig/build.zig
# directly; checks/010 then proves the result is MIPS32r2/O32/soft-float ELF
# without Go sections, byte-for-byte, on the artifact that went into the image.
build_daemon() {
	RUN "zig build: collector daemon ($FACTORY_MIPS_TARGET -Dcpu=$FACTORY_MIPS_CPU, ReleaseSmall)"
	cd "$REPO/zig"
	zig build \
		-Dtarget="$FACTORY_MIPS_TARGET" -Dcpu="$FACTORY_MIPS_CPU" \
		-Doptimize=ReleaseSmall \
		-Dmbedtls-src="$MBEDTLS_SRC" -Dcoremqtt-src="$COREMQTT" \
		--global-cache-dir "$SCRATCH/zg-cache" --cache-dir "$SCRATCH/zg-local" \
		-p "$SCRATCH/daemon"
	[ -f "$SCRATCH/daemon/bin/goheishamon-zig" ] || die "zig build produced no daemon"
	cp "$SCRATCH/daemon/bin/goheishamon-zig" "$ART/goheishamon.raw"
}

# The manager links the prebuilt Mbed TLS trees; manager/scripts/build_mbedtls.sh
# owns that (source digest verified there, symbols verified there).
build_manager() {
	RUN "zig build: manager ($FACTORY_MIPS_TARGET -Dcpu=$FACTORY_MIPS_CPU, ReleaseSmall)"
	sh "$REPO/manager/scripts/build_mbedtls.sh" mips
	cd "$REPO/manager"
	zig build \
		-Dtarget="$FACTORY_MIPS_TARGET" -Dcpu="$FACTORY_MIPS_CPU" \
		-Doptimize=ReleaseSmall \
		-Dmbedtls-build="$MBEDTLS_SRC/build-mips-manager" \
		--global-cache-dir "$SCRATCH/zg-cache-mgr" --cache-dir "$SCRATCH/zg-local-mgr" \
		-p "$SCRATCH/manager"
	[ -f "$SCRATCH/manager/bin/goheishamon-manager" ] || die "zig build produced no manager"
	cp "$SCRATCH/manager/bin/goheishamon-manager" "$ART/goheishamon-manager.raw"
}

# UPX is what makes the image fit, and the packed bytes are what ships, so the
# pack is verified by round-trip: `upx -d` of the shipped form must reproduce
# the raw build exactly (checks/010 runs this on the unpacked image too).
# --lzma is pinned (not plain -q): on this binary plain gives 255,864 bytes and
# --lzma gives 207,232, the number docs/p3-service.md measured.
pack_upx() {
	RUN "upx --lzma: packing both binaries for the image"
	rm -f "$ART/goheishamon.packed" "$ART/goheishamon-manager.packed"
	upx --lzma -q -o "$ART/goheishamon.packed" "$ART/goheishamon.raw"
	upx --lzma -q -o "$ART/goheishamon-manager.packed" "$ART/goheishamon-manager.raw"
	upx -t "$ART/goheishamon.packed" >/dev/null
	upx -t "$ART/goheishamon-manager.packed" >/dev/null
	for f in goheishamon goheishamon-manager; do
		upx -d -q -f -o "$SCRATCH/rt-$f" "$ART/$f.packed" >/dev/null
		cmp "$SCRATCH/rt-$f" "$ART/$f.raw" || die "UPX round-trip differs from the raw $f build"
	done
}

# --- 3. staging ----------------------------------------------------------------
# OS/RootFS is the base; factory/overlay replaces or adds exactly the files it
# contains; everything else — including the M1–M3 recovery scripts as merged by
# #28 — ships byte-identical (checks/020 proves it per file).
stage() {
	RUN "stage: OS/RootFS + factory/overlay -> $SCRATCH/rootfs"
	STAGE=$SCRATCH/rootfs
	rm -rf "$STAGE"
	mkdir -p "$STAGE"
	cp -a "$REPO/OS/RootFS/." "$STAGE/"

	# -- identities: derived from the base files, so a future added account
	# carries through instead of being silently dropped by a static copy.
	# uid/gid collisions are a hard refusal, not a warning.
	for id in "$GHM_UID" "$MGR_UID"; do
		if grep -q ":x:$id:" "$STAGE/etc/passwd"; then
			die "uid $id already exists in the base passwd"
		fi
	done
	for id in "$SOCK_GID" "$GHM_GID" "$MGR_GID"; do
		if grep -q ":x:$id:" "$STAGE/etc/group"; then
			die "gid $id already exists in the base group"
		fi
	done
	{
		printf 'goheishamon:x:%s:%s:heat-pump collector:/nonexistent:/bin/false\n' "$GHM_UID" "$GHM_GID"
		printf 'ghmmanager:x:%s:%s:management service:/nonexistent:/bin/false\n' "$MGR_UID" "$MGR_GID"
	} >> "$STAGE/etc/passwd"

	{
		printf 'ghmsock:x:%s:%s\n' "$SOCK_GID" "$MGR_USER"
		printf 'goheishamon:x:%s:\n' "$GHM_GID"
		printf 'ghmmanager:x:%s:\n' "$MGR_GID"
	} >> "$STAGE/etc/group"

	# -- shadow: the base image ships the shared default root password here
	# (the legacy install target even advertises it). The factory locks it:
	# `!` matches nothing, so password logins are dead for every account that
	# still has one, and ownership of the box comes from provisioned keys or
	# the physical recovery path, never from a repo-visible hash.
	[ -f "$STAGE/etc/shadow" ] || die "base image has no /etc/shadow"
	if ! grep -q '^root:' "$STAGE/etc/shadow"; then
		die "no root entry in /etc/shadow"
	fi
	sed 's/^root:[^:]*/root:!/' "$STAGE/etc/shadow" > "$STAGE/etc/shadow.new"
	{
		printf 'goheishamon:!:0:0:99999:7:::\n'
		printf 'ghmmanager:!:0:0:99999:7:::\n'
	} >> "$STAGE/etc/shadow.new"
	mv "$STAGE/etc/shadow.new" "$STAGE/etc/shadow"

	# -- overlay files
	cp "$SCRIPT_DIR/overlay/etc/init.d/goheishamon" "$STAGE/etc/init.d/goheishamon"
	cp "$SCRIPT_DIR/overlay/etc/init.d/goheishamon-manager" "$STAGE/etc/init.d/goheishamon-manager"
	chmod 0755 "$STAGE/etc/init.d/goheishamon" "$STAGE/etc/init.d/goheishamon-manager"
	cp "$SCRIPT_DIR/overlay/etc/config/goheishamon.toml" "$STAGE/etc/config/goheishamon.toml"
	cp "$SCRIPT_DIR/overlay/etc/config/dropbear" "$STAGE/etc/config/dropbear"
	# 0644, not 0600: the file carries no secret (checks/040 greps it for one)
	# and the collector reads it as uid 422; a root-owned 0600 config would
	# make the daemon fail at its own startup gate.
	chmod 0644 "$STAGE/etc/config/goheishamon.toml"

	# -- canonical single daemon: the P3 companion script and any binary named
	# goheishamon-zig have no place in this image (one service, one name).
	rm -f "$STAGE/etc/init.d/goheishamon-zig" "$STAGE/usr/bin/goheishamon-zig"

	# -- vendor HTTP boot removed, not merely stopped: no rc.d link for uhttpd.
	# (The files and config stay so nothing that greps for them changes
	# behaviour; #28's nextboot.disabled still names uhttpd — it is inert
	# because /etc/gh/nextboot.sh ships empty and rc.local clears it. checks/030
	# asserts exactly this and nothing stronger.)
	rm -f "$STAGE/etc/rc.d/S50uhttpd" "$STAGE/etc/rc.d/K50uhttpd"

	# -- uci-defaults run on first boot and would undo the staged config:
	# this one rewrites dropbear PasswordAuth back to 'on'.
	rm -f "$STAGE/etc/uci-defaults/dropbear"

	# -- optional owner SSH keys (never a shared default: these are this
	# device's owner's keys, supplied at build time from outside the repo).
	if [ -n "${FACTORY_SSH_KEYS_FILE:-}" ]; then
		[ -f "$FACTORY_SSH_KEYS_FILE" ] || die "FACTORY_SSH_KEYS_FILE set but $FACTORY_SSH_KEYS_FILE is not a file"
		size=$(wc -c < "$FACTORY_SSH_KEYS_FILE")
		[ "$size" -le 8192 ] || die "ssh keys file is $size bytes (> 8192)"
		lines=$(wc -l < "$FACTORY_SSH_KEYS_FILE")
		[ "$lines" -le 16 ] || die "ssh keys file has $lines lines (> 16)"
		if grep -vE '^(ssh-(ed25519|rsa|dss)|ecdsa-sha2-[0-9a-z-]+|sk-[a-z0-9-]+) ' "$FACTORY_SSH_KEYS_FILE"; then
			die "ssh keys file contains non-public-key lines"
		fi
		mkdir -p "$STAGE/etc/dropbear"
		cp "$FACTORY_SSH_KEYS_FILE" "$STAGE/etc/dropbear/authorized_keys"
		chmod 0600 "$STAGE/etc/dropbear/authorized_keys"
		RUN "staged ${lines} owner SSH key line(s)"
	fi

	# -- the binaries, in their shipped (packed) form, under the canonical names.
	cp "$ART/goheishamon.packed" "$STAGE/$DAEMON_BIN"
	cp "$ART/goheishamon-manager.packed" "$STAGE/$MANAGER_BIN"
	chmod 0755 "$STAGE/$DAEMON_BIN" "$STAGE/$MANAGER_BIN"
	mkdir -p "$STAGE/etc/dropbear" # dropbear generates host keys on first start
}

# --- 4. pack ---------------------------------------------------------------------
# Same compressor and flags as the legacy `make compilesquash` (xz, -noappend,
# -always-use-fragments, forced uid/gid) plus the two that make it
# reproducible: a pinned SOURCE_DATE_EPOCH (all inode times, and the
# content-derived UUID, stop depending on the clock) and -processors 1 (block
# ordering across compression threads is not a stable property).
pack() {
	RUN "mksquashfs: $SCRATCH/rootfs -> $OUT/rootfs-squashfs.bin"
	ROOTFS_IMAGE=$OUT/rootfs-squashfs.bin
	rm -f "$ROOTFS_IMAGE"
	SOURCE_DATE_EPOCH="$FACTORY_EPOCH" \
		mksquashfs "$SCRATCH/rootfs" "$ROOTFS_IMAGE" \
		-comp xz -noappend -always-use-fragments \
		-force-uid 0 -force-gid 0 \
		-processors 1 -no-progress >/dev/null
	cp "$KERNEL_SRC" "$OUT/kernel.bin"
}

# --- 5. budget --------------------------------------------------------------------
# Fail closed before writing a manifest that would look publishable.
budgets() {
	RUN "flash budget"
	rootfs_size=$(wc -c < "$OUT/rootfs-squashfs.bin")
	kernel_size=$(wc -c < "$OUT/kernel.bin")
	[ "$rootfs_size" -le "$ROOTFS_BUDGET" ] ||
		die "rootfs image is $rootfs_size bytes > nominal $ROOTFS_BUDGET"
	[ "$kernel_size" -le "$KERNEL_BUDGET" ] ||
		die "kernel artifact is $kernel_size bytes > nominal $KERNEL_BUDGET"
	FACTORY_ROOTFS_TAIL=$((ROOTFS_BUDGET - rootfs_size))
	FACTORY_KERNEL_TAIL=$((KERNEL_BUDGET - kernel_size))
	FACTORY_ROOTFS_BLOCKS=$(( (rootfs_size + ERASE_BLOCK - 1) / ERASE_BLOCK ))
	FACTORY_KERNEL_BLOCKS=$(( (kernel_size + ERASE_BLOCK - 1) / ERASE_BLOCK ))
}

tree_digest() {
	# Deterministic content digest of a source tree: sorted paths + sizes +
	# per-file digests, hash of that summary. Cache directories are excluded
	# because they are build products, not input.
	find "$1" \( -name 'build-*' -o -name '.git' \) -prune -o -type f -printf '%P\n' |
		sort | while read -r f; do
			[ -f "$1/$f" ] && printf '%s %s\n' "$f" "$(sha256sum "$1/$f" | cut -d' ' -f1)"
		done | sha256sum | cut -d' ' -f1
}

manifest() {
	RUN "manifest -> $OUT/manifest.env"
	git -C "$REPO" rev-parse HEAD > "$SCRATCH/head"
	COMMIT=$(cat "$SCRATCH/head")
	DATE_SRC=${SOURCE_DATE_EPOCH:-}
	if [ -z "$DATE_SRC" ]; then
		FACTORY_EPOCH=$(git -C "$REPO" log -1 --format=%ct HEAD)
	else
		FACTORY_EPOCH=$DATE_SRC
	fi
	: "${FACTORY_EPOCH:?}"
	MBT=$(tree_digest "$MBEDTLS_SRC")
	CMT=$(tree_digest "$COREMQTT")
	dsha=$(sha256sum "$ART/goheishamon.raw" | cut -d' ' -f1)
	dpk=$(sha256sum "$ART/goheishamon.packed" | cut -d' ' -f1)
	mbt_sha=$(sha256sum "$ART/goheishamon-manager.raw" | cut -d' ' -f1)
	mbp_sha=$(sha256sum "$ART/goheishamon-manager.packed" | cut -d' ' -f1)
	img=$(sha256sum "$OUT/rootfs-squashfs.bin" | cut -d' ' -f1)
	kern=$(sha256sum "$OUT/kernel.bin" | cut -d' ' -f1)
	dirty=$(git -C "$REPO" status --porcelain 2>/dev/null | grep '^.. factory/' || true)

	{
		echo "# factory image manifest — P4a (offline, unsigned, not for deployment)"
		echo "commit=$COMMIT"
		echo "worktree_dirty_in_factory=$([ -n "$dirty" ] && echo yes || echo no)"
		echo "toolchain_zig=$(zig version)"
		echo "toolchain_upx=$(upx --version | head -1 | cut -d' ' -f2)"
		echo "toolchain_mksquashfs=$(mksquashfs -version | head -1)"
		echo "host=$(uname -sm)"
		echo "source_date_epoch=$FACTORY_EPOCH"
		echo "input_mbedtls_version=$MBEDTLS_VERSION"
		echo "input_mbedtls_provenance=$FACTORY_MBEDTLS_PROVENANCE"
		echo "input_mbedtls_tree_sha256=$MBT"
		echo "input_coremqtt_version=$COREMQTT_VERSION"
		echo "input_coremqtt_provenance=$FACTORY_COREMQTT_PROVENANCE"
		echo "input_coremqtt_tree_sha256=$CMT"
		echo "daemon_raw_sha256=$dsha"
		echo "daemon_raw_bytes=$(wc -c < "$ART/goheishamon.raw")"
		echo "daemon_packed_sha256=$dpk"
		echo "daemon_packed_bytes=$(wc -c < "$ART/goheishamon.packed")"
		echo "manager_raw_sha256=$mbt_sha"
		echo "manager_raw_bytes=$(wc -c < "$ART/goheishamon-manager.raw")"
		echo "manager_packed_sha256=$mbp_sha"
		echo "manager_packed_bytes=$(wc -c < "$ART/goheishamon-manager.packed")"
		echo "rootfs_image_sha256=$img"
		echo "rootfs_image_bytes=$rootfs_size"
		echo "kernel_sha256=$kern"
		echo "kernel_bytes=$kernel_size"
		echo "budget_rootfs_nominal_bytes=$ROOTFS_BUDGET"
		echo "budget_rootfs_nominal_tail_bytes=$FACTORY_ROOTFS_TAIL"
		echo "budget_rootfs_used_erase_blocks=$FACTORY_ROOTFS_BLOCKS/101"
		echo "budget_kernel_nominal_bytes=$KERNEL_BUDGET"
		echo "budget_kernel_nominal_tail_bytes=$FACTORY_KERNEL_TAIL"
		echo "budget_kernel_used_erase_blocks=$FACTORY_KERNEL_BLOCKS/23"
		echo "overlay_erase_block_bytes=$ERASE_BLOCK"
		echo "writable_overlay_measured=no (board-only measurement; see factory/README.md)"
		echo "signed=no; unsigned by design in P4a"
	} > "$OUT/manifest.env"

	(
		cd "$OUT" &&
			sha256sum rootfs-squashfs.bin kernel.bin \
				artifacts/goheishamon.raw artifacts/goheishamon.packed \
				artifacts/goheishamon-manager.raw artifacts/goheishamon-manager.packed
	) > "$OUT/sha256sums.txt"
	cp "$STAGE/etc/passwd" "$ART/staged-passwd"
	cp "$STAGE/etc/group" "$ART/staged-group"
	cp "$STAGE/etc/shadow" "$ART/staged-shadow"
}

# --- main -------------------------------------------------------------------
preflight

# epoch before anything stamps files; manifest() reads it back
DATE_SRC=${SOURCE_DATE_EPOCH:-}
if [ -z "$DATE_SRC" ]; then
	FACTORY_EPOCH=$(git -C "$REPO" log -1 --format=%ct HEAD)
else
	FACTORY_EPOCH=$DATE_SRC
fi
export FACTORY_EPOCH

build_daemon
build_manager
pack_upx
stage
pack
budgets
manifest

RUN "done"
sed -n '1,40p' "$OUT/manifest.env"
