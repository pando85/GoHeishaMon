#!/bin/sh
# factory/build.sh — P4a: offline, reproducible factory image (unsigned, no
# deploy path). See factory/README.md for what the result proves and what it
# deliberately does not.
#
# Input model (this is the reproducibility contract, enforced, not claimed):
#
#   1. Repository content comes from `git archive HEAD` only. No step reads a
#      working-tree file (build scripts and factory.env excepted, and the
#      dirty-tree gate below makes those identical to HEAD anyway). Ignored
#      or untracked files inside OS/RootFS therefore cannot leak into the
#      image, and the build is byte-scoped to a commit.
#   2. C-library inputs are the *pinned release archives*, verified by
#      digest and freshly extracted into the scratch tree for every build.
#      Pre-existing source trees next to the archives are never consulted,
#      and a missing or misdigested archive is a refusal — this build has no
#      download path and no tree fallback.
#   3. Everything is written under $FACTORY_OUT and $FACTORY_SCRATCH, which
#      qualification recreates from scratch; scratch-only operation holds.
#
# Nothing here contacts a device, signs anything, or runs vendor flash commands.
#
# Usage:
#   factory/build.sh                 # build into $FACTORY_OUT
#   FACTORY_OUT=... FACTORY_SCRATCH=... SOURCE_DATE_EPOCH=... factory/build.sh
#
# Environment:
#   FACTORY_OUT        output directory   (default /tmp/opencode/factory-out)
#   FACTORY_SCRATCH    build scratch      (default /tmp/opencode/factory-scratch)
#   FACTORY_WORK       directory holding the pinned release archives
#                      (default /tmp/opencode)
#   FACTORY_STEPS      comma list of steps to run (default all). Used by
#                      checks/080 to exercise preflight/export/extract alone;
#                      a partial run produces no image.
#   SOURCE_DATE_EPOCH  override the squashfs timestamp pin (default: HEAD
#                      commit time)
#   FACTORY_SSH_KEYS_FILE  optional file of SSH public keys to stage as
#                      /etc/dropbear/authorized_keys (owner keys only: the
#                      image ships no shared default credential)
set -eu

SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$SCRIPT_DIR/.." && pwd)
. "$SCRIPT_DIR/factory.env"

OUT=${FACTORY_OUT:-/tmp/opencode/factory-out}
SCRATCH=${FACTORY_SCRATCH:-/tmp/opencode/factory-scratch}
WORK=${FACTORY_WORK:-/tmp/opencode}
STEPS=${FACTORY_STEPS:-all}

SRC=$SCRATCH/src      # committed repository tree, exported via git archive
DEPS=$SCRATCH/deps    # freshly extracted, digest-verified library sources
ART=$OUT/artifacts
RUN() { printf '==> %s\n' "$*"; }
die() { printf 'factory build: %s\n' "$1" >&2; exit 1; }
want() {
	[ "$STEPS" = all ] && return 0
	case ",$STEPS," in
		*",$1,"*) return 0 ;;
	esac
	return 1
}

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
	command -v git >/dev/null || die "git is required (the input model is git archive HEAD)"
	command -v tar >/dev/null || die "tar is required (archive export and dependency extraction)"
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

	# --- pinned release archives: mandatory, digest-verified, never fetched ---
	# The archive is the provenance anchor: manager/scripts/build_mbedtls.sh
	# verifies the same Mbed TLS digest, and a tree without its release
	# archive is not a pinned input. There is deliberately no "use the tree if
	# the archive is absent" path — that is what let an adjacent modified tree
	# be built on unseen.
	MBEDTLS_TARBALL=
	for c in "$WORK/mbedtls-$MBEDTLS_VERSION.tar.bz2" "$WORK/mbedtls.tar.bz2"; do
		[ -f "$c" ] && { MBEDTLS_TARBALL=$c; break; }
	done
	[ -n "$MBEDTLS_TARBALL" ] ||
		die "Mbed TLS $MBEDTLS_VERSION release archive is required and not present under $WORK (expected mbedtls-$MBEDTLS_VERSION.tar.bz2). This build never downloads: place the archive there (release digest $MBEDTLS_SHA256)."
	have=$(sha256sum "$MBEDTLS_TARBALL" | cut -d' ' -f1)
	[ "$have" = "$MBEDTLS_SHA256" ] ||
		die "mbedtls archive $MBEDTLS_TARBALL digest $have != pinned $MBEDTLS_SHA256"

	COREMQTT_TARBALL=
	for c in "$WORK/coremqtt-$COREMQTT_VERSION.tar.gz" "$WORK/coreMQTT-$COREMQTT_VERSION.tar.gz"; do
		[ -f "$c" ] && { COREMQTT_TARBALL=$c; break; }
	done
	[ -n "$COREMQTT_TARBALL" ] ||
		die "coreMQTT $COREMQTT_VERSION release archive is required and not present under $WORK (expected coremqtt-$COREMQTT_VERSION.tar.gz). This build never downloads: place the archive there (release digest $COREMQTT_SHA256)."
	have=$(sha256sum "$COREMQTT_TARBALL" | cut -d' ' -f1)
	[ "$have" = "$COREMQTT_SHA256" ] ||
		die "coremqtt archive $COREMQTT_TARBALL digest $have != pinned $COREMQTT_SHA256"

	# Fail closed on any working-tree difference from HEAD. The build itself
	# only reads HEAD (see export step), so dirt cannot reach the image —
	# but a dirty tree means the manifest's commit would not describe the
	# scripts the operator just ran, which is exactly the confusion this
	# gate prevents.
	dirty=$(git -C "$REPO" status --porcelain 2>/dev/null || true)
	if [ -n "$dirty" ] && [ -z "${FACTORY_ALLOW_DIRTY:-}" ]; then
		printf '%s\n' "$dirty" >&2
		die "working tree differs from HEAD (above). The image is built from \`git archive HEAD\`; commit or revert the changes (FACTORY_ALLOW_DIRTY=1 records that the built tree is HEAD but the scripts are not)"
	fi

	mkdir -p "$OUT" "$ART" "$SCRATCH"
}

# --- 2. committed repository export ------------------------------------------
# One export, every consumer. The base image, the two zig projects, the
# manager's build script and config header, the factory overlay, and the
# kernel artifact are all read from here — never from $REPO's working tree.
export_repo() {
	RUN "export: git archive HEAD -> $SRC"
	rm -rf "$SRC"
	mkdir -p "$SRC"
	git -C "$REPO" archive HEAD | tar -x -C "$SRC"
	[ -f "$SRC/zig/build.zig" ] || die "HEAD does not contain zig/build.zig"
	[ -f "$SRC/manager/build.zig" ] || die "HEAD does not contain manager/build.zig"
	[ -d "$SRC/OS/RootFS" ] || die "HEAD does not contain OS/RootFS"
	[ -f "$SRC/factory/overlay/etc/init.d/goheishamon" ] || die "HEAD does not contain the factory overlay"
	# The kernel artifact is the one committed in the repository; it is copied
	# to the output, never reflashed here.
	KERNEL_SRC=$SRC/OS/Kernel/$KERNEL_NAME
	[ -f "$KERNEL_SRC" ] || die "kernel artifact $KERNEL_SRC is missing from HEAD"
}

# --- 3. digest-verified dependency extraction ---------------------------------
# Fresh extraction for every build, into scratch, from the verified archives.
# $WORK may contain old or modified trees with the same directory names
# (mbedtls-3.6.2/, coremqtt-2.1.1/); this step never looks at them.
extract_deps() {
	RUN "extract: pinned archives -> $DEPS"
	rm -rf "$DEPS"
	mkdir -p "$DEPS" "$SCRATCH/tools"
	# Re-verify at extraction time, not just at preflight: the file could have
	# changed between the two moments (a symlinked or swapped archive).
	have=$(sha256sum "$MBEDTLS_TARBALL" | cut -d' ' -f1)
	[ "$have" = "$MBEDTLS_SHA256" ] || die "mbedtls archive digest changed between preflight and extract"
	tar tjf "$MBEDTLS_TARBALL" | head -1 | grep -q "^mbedtls-$MBEDTLS_VERSION/" ||
		die "unexpected archive layout in $MBEDTLS_TARBALL"
	tar xjf "$MBEDTLS_TARBALL" -C "$DEPS"
	[ -f "$DEPS/mbedtls-$MBEDTLS_VERSION/CMakeLists.txt" ] || die "mbedtls extraction incomplete"

	have=$(sha256sum "$COREMQTT_TARBALL" | cut -d' ' -f1)
	[ "$have" = "$COREMQTT_SHA256" ] || die "coremqtt archive digest changed between preflight and extract"
	# The coreMQTT release archive's top directory is spelled coreMQTT-<ver>.
	tar tzf "$COREMQTT_TARBALL" | head -1 | grep -q "^coreMQTT-$COREMQTT_VERSION/\$" ||
		die "unexpected archive layout in $COREMQTT_TARBALL (expected top directory coreMQTT-$COREMQTT_VERSION/)"
	tar xzf "$COREMQTT_TARBALL" -C "$DEPS"
	[ -f "$DEPS/coreMQTT-$COREMQTT_VERSION/source/core_mqtt.c" ] || die "coreMQTT extraction incomplete"
	[ -f "$DEPS/coreMQTT-$COREMQTT_VERSION/source/include/core_mqtt.h" ] || die "coreMQTT headers incomplete"

	MBEDTLS_SRC=$DEPS/mbedtls-$MBEDTLS_VERSION
	COREMQTT_SRC=$DEPS/coreMQTT-$COREMQTT_VERSION
}

# --- 4. the two binaries ------------------------------------------------------
# The daemon must be the Zig build, never the legacy `make build-mips` Go
# binary (docs/p3-service.md). This build compiles it from zig/build.zig
# directly; checks/010 then proves the result is MIPS32r2/O32/soft-float ELF
# without Go sections, byte-for-byte, on the artifact that went into the image.
build_daemon() {
	RUN "zig build: collector daemon ($FACTORY_MIPS_TARGET -Dcpu=$FACTORY_MIPS_CPU, ReleaseSmall)"
	cd "$SRC/zig"
	zig build \
		-Dtarget="$FACTORY_MIPS_TARGET" -Dcpu="$FACTORY_MIPS_CPU" \
		-Doptimize=ReleaseSmall \
		-Dmbedtls-src="$MBEDTLS_SRC" -Dcoremqtt-src="$COREMQTT_SRC" \
		--global-cache-dir "$SCRATCH/zg-cache" --cache-dir "$SCRATCH/zg-local" \
		-p "$SCRATCH/daemon"
	[ -f "$SCRATCH/daemon/bin/goheishamon-zig" ] || die "zig build produced no daemon"
	cp "$SCRATCH/daemon/bin/goheishamon-zig" "$ART/goheishamon.raw"
}

# The manager links a cmake-built Mbed TLS tree; build it directly with
# ENABLE_PROGRAMS=Off (the demo programs segfault when cross-compiled for MIPS
# on the host, and we only need the libraries). The repository's build_mbedtls.sh
# does configure/build/symbol-check, but we override the cmake invocation to
# skip the programs.
build_manager() {
	RUN "zig build: manager ($FACTORY_MIPS_TARGET -Dcpu=$FACTORY_MIPS_CPU, ReleaseSmall)"
	mkdir -p "$SCRATCH/tools"
	# Build Mbed TLS directly (not via build_mbedtls.sh) to disable programs
	MBEDTLS_DIR="$DEPS" \
		MBEDTLS_TARBALL="$MBEDTLS_TARBALL" \
		ZIG_CC="$SCRATCH/tools/zig-cc" \
		JOBS="$FACTORY_JOBS" \
		SRC="$SRC" \
		MBEDTLS_VERSION="$MBEDTLS_VERSION" \
		sh -c '
			cat > "$ZIG_CC" <<EOF
#!/bin/sh
exec zig cc -target mips-linux-musleabi -mcpu=mips32r2 -static "\$@"
EOF
			chmod +x "$ZIG_CC"
			cd "$MBEDTLS_DIR/mbedtls-$MBEDTLS_VERSION"
			cmake -S . -B build-mips-manager -DCMAKE_BUILD_TYPE=Release \
				-DMBEDTLS_CONFIG_FILE="$SRC/manager/config/mbedtls_manager_config.h" \
				-DMBEDTLS_FATAL_WARNINGS=Off \
				-DUSE_STATIC_MBEDTLS_LIBRARY=On \
				-DUSE_SHARED_MBEDTLS_LIBRARY=Off \
				-DENABLE_TESTING=Off \
				-DENABLE_PROGRAMS=Off \
				-DGEN_FILES=Off \
				-DCMAKE_SYSTEM_NAME=Generic \
				-DCMAKE_C_COMPILER="$ZIG_CC" >/dev/null
			make -C build-mips-manager -j"$JOBS" >/dev/null
		'
	# Symbol check (from build_mbedtls.sh)
	for pair in "mbedcrypto:mbedtls_pkcs5_pbkdf2_hmac_ext" \
		"mbedcrypto:mbedtls_ctr_drbg_seed" \
		"mbedcrypto:mbedtls_ecp_gen_key" \
		"mbedx509:mbedtls_x509write_crt_pem" \
		"mbedx509:mbedtls_x509write_crt_set_subject_alternative_name" \
		"mbedx509:mbedtls_x509_time_gmtime" \
		"mbedtls:mbedtls_ssl_handshake"; do
		lib=${pair%%:*}
		sym=${pair#*:}
		ar="$DEPS/mbedtls-$MBEDTLS_VERSION/build-mips-manager/library/lib$lib.a"
		[ -f "$ar" ] || die "$ar is missing"
		if ! nm -g "$ar" 2>/dev/null | grep -q " $sym\$"; then
			die "$ar does not export $sym (wrong config header?)"
		fi
	done
	RUN "symbol check ok: build-mips-manager"

	cd "$SRC/manager"
	# Config digest: sha256 of the config header this build compiled against.
	# Same check build_mbedtls.sh records as config.sha256; we derive it from
	# the exported tree so the factory build and build_mbedtls.sh cannot drift.
	# This catches a header edit that changes the crypto config without the
	# factory build noticing (the header feeds both the C compile and the Zig
	# cimport, and a mismatch is silent memory corruption on every TLS call).
	MBEDTLS_CFG="$SRC/manager/config/mbedtls_manager_config.h"
	[ -f "$MBEDTLS_CFG" ] || die "manager config header $MBEDTLS_CFG is missing"
	cfg_digest=$(sha256sum "$MBEDTLS_CFG" | cut -d' ' -f1)
	# The build-mips-manager tree records its config digest when built via
	# build_mbedtls.sh. The factory build uses cmake directly, so we record it here
	# and let build.zig's mbedtlsTreeMatches() validate it if the override is removed.
	printf '%s\n' "$cfg_digest" > "$DEPS/mbedtls-$MBEDTLS_VERSION/build-mips-manager/config.sha256"
	RUN "config digest: $cfg_digest (from $MBEDTLS_CFG)"
	zig build \
		-Dtarget="$FACTORY_MIPS_TARGET" -Dcpu="$FACTORY_MIPS_CPU" \
		-Doptimize=ReleaseSmall \
		-Dmbedtls-dir="$DEPS/mbedtls-$MBEDTLS_VERSION" \
		-Dmbedtls-build="$DEPS/mbedtls-$MBEDTLS_VERSION/build-mips-manager" \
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

# --- 5. staging ----------------------------------------------------------------
# The exported OS/RootFS is the base; factory/overlay (from the same export)
# replaces or adds exactly the files it contains; everything else — including
# the M1–M3 recovery scripts as merged by #28 — ships byte-identical (checks/020
# proves it per file against HEAD, not against the worktree).
stage() {
	RUN "stage: exported OS/RootFS + factory/overlay -> $SCRATCH/rootfs"
	STAGE=$SCRATCH/rootfs
	rm -rf "$STAGE"
	mkdir -p "$STAGE"
	cp -a "$SRC/OS/RootFS/." "$STAGE/"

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
	cp "$SRC/factory/overlay/etc/init.d/goheishamon" "$STAGE/etc/init.d/goheishamon"
	cp "$SRC/factory/overlay/etc/init.d/goheishamon-manager" "$STAGE/etc/init.d/goheishamon-manager"
	cp "$SRC/factory/overlay/etc/init.d/goheishamon-buttons" "$STAGE/etc/init.d/goheishamon-buttons"
	chmod 0755 "$STAGE/etc/init.d/goheishamon" "$STAGE/etc/init.d/goheishamon-manager" "$STAGE/etc/init.d/goheishamon-buttons"
	cp "$SRC/factory/overlay/etc/rc.local" "$STAGE/etc/rc.local"
	chmod 0755 "$STAGE/etc/rc.local"
	# The manager startup wrapper runs as ghmmanager under procd: it checks the
	# private directories the init script created, runs device_identity.sh as
	# that uid with a bounded retry, then exec's serve. Identity therefore never
	# comes from a root script writing into a manager-owned tree. It is staged
	# from the overlay, not from OS/RootFS, because it is a factory boot-path
	# component (checks/090 executes the real staged launcher).
	mkdir -p "$STAGE/usr/bin"
	cp "$SRC/factory/overlay/usr/bin/goheishamon-manager-start" "$STAGE/usr/bin/goheishamon-manager-start"
	chmod 0755 "$STAGE/usr/bin/goheishamon-manager-start"
	# /etc/gh is the root-owned parent (0755) shipped by the base image; its
	# identity and manager leaves are created at boot by the init script and are
	# deliberately absent here, so no pre-existing content can confuse ownership
	# (checks/090 asserts neither leaf ships in the image).
	[ ! -e "$STAGE/etc/gh/identity" ] || die "base image ships /etc/gh/identity; the boot path must create it"
	[ ! -e "$STAGE/etc/gh/manager" ] || die "base image ships /etc/gh/manager; the boot path must create it"
	cp "$SRC/factory/overlay/etc/config/goheishamon.toml" "$STAGE/etc/config/goheishamon.toml"
	cp "$SRC/factory/overlay/etc/config/dropbear" "$STAGE/etc/config/dropbear"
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

	# -- enable manager and buttons via rc.d links (factory-only, not in base image)
	# Order, taken from the packaged image rather than assumed: /etc/init.d/rcS
	# runs etc/rc.d/S* in name order, and /etc/init.d/done (S95done) is the thing
	# that executes /etc/rc.local. So the real sequence is
	#   S22goheishamon (collector, already enabled in the base image)
	#   S23goheishamon-manager (this link)
	#   S24goheishamon-buttons (this link)
	#   S95done -> /etc/rc.local
	# Manager (START=23) and buttons (START=24) are factory additions and both run
	# before rc.local, which is why identity setup lives in the manager startup
	# wrapper instead of in rc.local: rc.local happens too late to seed anything a
	# service started at S23 needs.
	ln -sf ../init.d/goheishamon-manager "$STAGE/etc/rc.d/S23goheishamon-manager"
	ln -sf ../init.d/goheishamon-buttons "$STAGE/etc/rc.d/S24goheishamon-buttons"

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

# --- 6. pack ---------------------------------------------------------------------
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

# --- 7. budget --------------------------------------------------------------------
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
	# Deterministic content digest of a source tree: sorted paths + per-file
	# digests, hashed. Build directories are excluded because they are build
	# products, not input.
	find "$1" \( -name 'build-*' -o -name '.git' \) -prune -o -type f -printf '%P\n' |
		sort | while read -r f; do
			[ -f "$1/$f" ] && printf '%s %s\n' "$f" "$(sha256sum "$1/$f" | cut -d' ' -f1)"
		done | sha256sum | cut -d' ' -f1
}

manifest() {
	RUN "manifest -> $OUT/manifest.env"
	COMMIT=$(git -C "$REPO" rev-parse HEAD)
	: "${FACTORY_EPOCH:?}"
	MBT=$(tree_digest "$DEPS/mbedtls-$MBEDTLS_VERSION")
	CMT=$(tree_digest "$DEPS/coreMQTT-$COREMQTT_VERSION")
	dsha=$(sha256sum "$ART/goheishamon.raw" | cut -d' ' -f1)
	dpk=$(sha256sum "$ART/goheishamon.packed" | cut -d' ' -f1)
	mbt_sha=$(sha256sum "$ART/goheishamon-manager.raw" | cut -d' ' -f1)
	mbp_sha=$(sha256sum "$ART/goheishamon-manager.packed" | cut -d' ' -f1)
	img=$(sha256sum "$OUT/rootfs-squashfs.bin" | cut -d' ' -f1)
	kern=$(sha256sum "$OUT/kernel.bin" | cut -d' ' -f1)

	{
		echo "# factory image manifest — P4a (offline, unsigned, not for deployment)"
		echo "commit=$COMMIT"
		echo "repository_inputs=git-archive-HEAD"
		echo "toolchain_zig=$(zig version)"
		echo "toolchain_upx=$(upx --version | head -1 | cut -d' ' -f2)"
		echo "toolchain_mksquashfs=$(mksquashfs -version | head -1)"
		echo "host=$(uname -sm)"
		echo "source_date_epoch=$FACTORY_EPOCH"
		echo "input_mbedtls_version=$MBEDTLS_VERSION"
		echo "input_mbedtls_archive=$(basename "$MBEDTLS_TARBALL")"
		echo "input_mbedtls_archive_sha256=$(sha256sum "$MBEDTLS_TARBALL" | cut -d' ' -f1)"
		echo "input_mbedtls_extracted_tree_sha256=$MBT"
		echo "input_coremqtt_version=$COREMQTT_VERSION"
		echo "input_coremqtt_archive=$(basename "$COREMQTT_TARBALL")"
		echo "input_coremqtt_archive_sha256=$(sha256sum "$COREMQTT_TARBALL" | cut -d' ' -f1)"
		echo "input_coremqtt_extracted_tree_sha256=$CMT"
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
		echo "reproducible_scope=HEAD commit + pinned release archives + pinned toolchain versions, on the same host toolset; independent of the working tree (see factory/README.md)"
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
want preflight || die "FACTORY_STEPS must include preflight"
preflight

# epoch before anything stamps files; manifest() reads it back
DATE_SRC=${SOURCE_DATE_EPOCH:-}
if [ -z "$DATE_SRC" ]; then
	FACTORY_EPOCH=$(git -C "$REPO" log -1 --format=%ct HEAD)
else
	FACTORY_EPOCH=$DATE_SRC
fi
export FACTORY_EPOCH

want export && export_repo
want extract && extract_deps

if [ "$STEPS" != all ]; then
	# Self-test hook (checks/080): a partial run exercises only the requested
	# steps and stops before compiling; it produces no image by design.
	RUN "partial run (FACTORY_STEPS=$STEPS): stopped before compile, no image produced"
	exit 0
fi

build_daemon
build_manager
pack_upx
stage
pack
budgets
manifest

RUN "done"
sed -n '1,40p' "$OUT/manifest.env"
