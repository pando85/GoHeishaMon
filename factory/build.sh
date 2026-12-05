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
#   FACTORY_VERSION    the release version this image is (e.g. 2.0.3 or
#                      2.0.3-rc1; the grammar scripts/build-release-bundle.sh
#                      accepts). It is compiled into the manager and the collector
#                      (-Dversion) and written to /etc/gh/base-version and
#                      /etc/gh/app-version. The release workflow passes the version
#                      it is publishing. Unset, it is derived from HEAD alone: the
#                      newest entry of release-counters.json with "-dev" appended,
#                      so a development image never claims to be a release.
#   FACTORY_BASE_COUNTER  the base counter of a base release (release-counters.json
#                      base_counter), written to /etc/gh/base-counter: a slot written
#                      with this image never accepts a base image at or below it. Unset
#                      for an image that is not published as a signed base.
#   FACTORY_APP_COUNTER  the release's app counter, written to /etc/gh/app-counter-floor:
#                      a slot written with this image never accepts an app release at or
#                      below the collector it ships. Unset: no floor file.
#   FACTORY_TRIAL_REVERT_ENV_FILE  captured legacy boot environment (device-specific migration image only)
#   FACTORY_SSH_KEYS_FILE  optional file of SSH public keys to stage as
#                      /etc/dropbear/authorized_keys (owner keys only: the
#                      image ships no shared default credential)
#   FACTORY_DROPBEAR_HOST_KEY_FILE  optional dropbear-format RSA host PRIVATE
#                      key to embed as /etc/dropbear/dropbear_rsa_host_key
#                      (device-bound identity, generated offline; lets the
#                      operator pin the v2 host key BEFORE first boot instead
#                      of TOFU. Never committed, never logged.)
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
	# Do not leave artifacts from the old UPX factory profile in a reused OUT.
	rm -f "$ART/goheishamon.packed" "$ART/goheishamon-manager.packed"
}

# The image's version identity, resolved once and used for everything that reports it.
# Explicit input first (the release workflow), otherwise a deterministic function of the
# commit: the counter ledger is how releases and tags are numbered (auto-tag.yml allocates
# the entry, auto-release.yml refuses a version without one), so its newest entry names the
# line this commit belongs to, and "-dev" marks that this is not that release.
resolve_version() {
	if [ -n "${FACTORY_VERSION:-}" ]; then
		RELEASE_VERSION=$FACTORY_VERSION
	else
		last=$(git -C "$REPO" show HEAD:release-counters.json 2>/dev/null |
			grep -o '"version": *"[^"]*"' | tail -1 | sed 's/.*"\([^"]*\)"$/\1/')
		[ -n "$last" ] || die "no FACTORY_VERSION and no version in HEAD:release-counters.json"
		RELEASE_VERSION=$last-dev
	fi
	# The grammar of scripts/build-release-bundle.sh: this string ends up in a file the
	# device compares against manifests, and on the console.
	case "$RELEASE_VERSION" in
		*[!0-9A-Za-z.-]*) die "version has characters outside [0-9A-Za-z.-]: $RELEASE_VERSION" ;;
		[0-9]*) ;;
		*) die "version must begin with a digit, like 1.2.3: $RELEASE_VERSION" ;;
	esac
	[ "${#RELEASE_VERSION}" -ge 5 ] && [ "${#RELEASE_VERSION}" -le 24 ] ||
		die "version must be 5..24 characters: $RELEASE_VERSION"
	RUN "version: $RELEASE_VERSION"
	# The counter floors this image carries. The manager reads them strict decimal and fails
	# closed on anything else, so the build refuses what the device would refuse.
	for _c in "${FACTORY_BASE_COUNTER:-}" "${FACTORY_APP_COUNTER:-}"; do
		case "$_c" in
			'') ;;
			0* | *[!0-9]*) die "FACTORY_BASE_COUNTER and FACTORY_APP_COUNTER are positive decimal integers: '$_c'" ;;
			*) [ "${#_c}" -le 18 ] || die "counter is too long: $_c" ;;
		esac
	done
	RUN "counter floors: base ${FACTORY_BASE_COUNTER:-none}, app ${FACTORY_APP_COUNTER:-none}"
}

# --- 2. committed repository export ------------------------------------------
# One export, every consumer. The base image, the two zig projects, the
# manager's build script and config header, the factory overlay, and the
# kernel artifact are all read from here — never from $REPO's working tree.
export_repo() {
	RUN "export: git archive HEAD -> $SRC"
	rm -rf "$SRC"
	mkdir -p "$SRC"
	# The private runbook deliberately uses umask 077 for host artifacts.
	# Do not let that umask remove service-account access in the target OS.
	# Git's archive defaults to group-writable; pin extraction to 022 so
	# paths are traversable without granting group write. Scope it to tar.
	git -C "$REPO" -c tar.umask=0022 archive HEAD | (umask 022; tar -x -C "$SRC")
	[ -f "$SRC/zig/build.zig" ] || die "HEAD does not contain zig/build.zig"
	[ -f "$SRC/manager/build.zig" ] || die "HEAD does not contain manager/build.zig"
	[ -f "$SRC/buttons/src/main.zig" ] || die "HEAD does not contain buttons/src/main.zig"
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
# (mbedtls-3.6.8/, coremqtt-2.3.1/); this step never looks at them.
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
	RUN "zig build: collector daemon ($FACTORY_MIPS_TARGET -Dcpu=$FACTORY_MIPS_CPU, ReleaseSafe)"
	cd "$SRC/zig"
	zig build \
		-Dtarget="$FACTORY_MIPS_TARGET" -Dcpu="$FACTORY_MIPS_CPU" \
		-Doptimize=ReleaseSafe \
		-Dversion="$RELEASE_VERSION" \
		-Dmbedtls-src="$MBEDTLS_SRC" -Dcoremqtt-src="$COREMQTT_SRC" \
		--global-cache-dir "$SCRATCH/zg-cache" --cache-dir "$SCRATCH/zg-local" \
		-p "$SCRATCH/daemon"
	[ -f "$SCRATCH/daemon/bin/goheishamon-zig" ] || die "zig build produced no daemon"
	cp "$SCRATCH/daemon/bin/goheishamon-zig" "$ART/goheishamon.raw"
}

# The buttons watcher is a standalone Zig binary compiled with zig build-exe
# directly (no build.zig). It replaces check_buttons.sh in the v2 factory
# image: no AP action, no fwupdate, USB delegated to usb_recovery.sh, Reset
# delegates to /etc/init.d/goheishamon restart. Supports --self-test for
# factory check 060 (diagnostics only, no GPIO writes, no scripts).
build_buttons() {
	RUN "zig build-exe: buttons watcher ($FACTORY_MIPS_TARGET -mcpu=$FACTORY_MIPS_CPU, ReleaseSafe)"
	mkdir -p "$SCRATCH/zg-cache-btn" "$SCRATCH/zg-local-btn"
	cd "$SRC/buttons"
	zig build-exe src/main.zig src/file_identity.c \
		-lc -static \
		-target "$FACTORY_MIPS_TARGET" \
		-mcpu="$FACTORY_MIPS_CPU" \
		-O ReleaseSafe -fstrip \
		--global-cache-dir "$SCRATCH/zg-cache-btn" \
		--cache-dir "$SCRATCH/zg-local-btn" \
		-femit-bin="$ART/goheishamon-buttons.raw"
	[ -f "$ART/goheishamon-buttons.raw" ] || die "buttons artifact not produced"
}

# The manager build graph resolves both target and host-test libraries. Build
# both from the same verified extraction with the shared config-digest and
# symbol checks. Only the target manager ends up in the image.
build_manager() {
	RUN "zig build: manager ($FACTORY_MIPS_TARGET -Dcpu=$FACTORY_MIPS_CPU, ReleaseSafe)"
	mkdir -p "$SCRATCH/tools"
	# Do not let the shared builder fetch sources if the extraction step was skipped.
	[ -d "$DEPS/mbedtls-$MBEDTLS_VERSION/include/mbedtls" ] || die "verified Mbed TLS extraction is missing"
	MBEDTLS_DIR="$DEPS" \
		MBEDTLS_TARBALL="$MBEDTLS_TARBALL" \
		ZIG_CC="$SCRATCH/tools/zig-cc" \
		JOBS="$FACTORY_JOBS" \
		sh "$SRC/manager/scripts/build_mbedtls.sh" all

	cd "$SRC/manager"
	zig build \
		-Dtarget="$FACTORY_MIPS_TARGET" -Dcpu="$FACTORY_MIPS_CPU" \
		-Doptimize=ReleaseSafe \
		-Dversion="$RELEASE_VERSION" \
		-Dmbedtls-dir="$DEPS/mbedtls-$MBEDTLS_VERSION" \
		--global-cache-dir "$SCRATCH/zg-cache-mgr" --cache-dir "$SCRATCH/zg-local-mgr" \
		-p "$SCRATCH/manager"
	[ -f "$SCRATCH/manager/bin/goheishamon-manager" ] || die "zig build produced no manager"
	cp "$SCRATCH/manager/bin/goheishamon-manager" "$ART/goheishamon-manager.raw"
}

# The entropy acquisition helper: a small static C binary that reads exactly N
# bytes from /dev/random with bounded nonblocking retry (short reads, EINTR,
# EAGAIN). device_identity.sh calls it instead of dd(1), which on Linux 3.14
# reports a short read when the kernel has fewer credited bits than bs and
# cannot accumulate across reads. The helper does the accumulation internally.
# Compiled statically so it has no libc dependency in the target image.
build_entropy_helper() {
	RUN "zig cc: entropy acquisition helper ($FACTORY_MIPS_TARGET -mcpu=$FACTORY_MIPS_CPU, static)"
	mkdir -p "$SCRATCH/zg-cache-ent" "$SCRATCH/zg-local-ent"
	cd "$SRC/tools"
	# Zig 0.16 `zig cc` forwards --cache-dir/--global-cache-dir to Clang (unknown
	# option); the cache locations must be passed as environment variables instead.
	# -g0 + --strip-all: the static musl/compiler-rt objects carry DWARF that embeds
	# their absolute cache/source paths, which differ per scratch dir and break
	# reproducibility (check 070). Stripping yields byte-identical output, matching
	# the -fstrip used for the other shipped binaries.
	ZIG_GLOBAL_CACHE_DIR="$SCRATCH/zg-cache-ent" \
	ZIG_LOCAL_CACHE_DIR="$SCRATCH/zg-local-ent" \
	zig cc \
		-target "$FACTORY_MIPS_TARGET" -mcpu="$FACTORY_MIPS_CPU" \
		-O2 -g0 -static -Wl,--strip-all \
		-o "$ART/ghm_entropy_acquire" \
		ghm_entropy_acquire.c
	[ -f "$ART/ghm_entropy_acquire" ] || die "entropy helper artifact not produced"
}

# --- 5. staging ----------------------------------------------------------------
# The exported OS/RootFS is the base; factory/overlay (from the same export)
# replaces or adds exactly the files it contains; everything else — including
# the M1–M3 recovery scripts as merged by #28 — ships byte-identical (checks/020
# proves it per file against HEAD, not against the worktree).
STAGE=$SCRATCH/rootfs
stage() (
	RUN "stage: exported OS/RootFS + factory/overlay -> $STAGE"
	# Set target defaults only inside the staged filesystem. OUT and SCRATCH
	# remain protected by the caller's umask; sensitive target files are explicit.
	umask 022
	rm -rf "$STAGE"
	mkdir -p "$STAGE"
	cp -a --sparse=never "$SRC/OS/RootFS/." "$STAGE/"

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
	chmod 0600 "$STAGE/etc/shadow"

	# These base scripts are tracked as data but called directly by the
	# factory services. Only the identity helper runs as an unprivileged UID.
	chmod 0755 "$STAGE$IDENTITY_SCRIPT"
	chmod 0700 "$STAGE/usr/bin/gh_factory_reset.sh" "$STAGE/usr/bin/gh_recovery_ap.sh" \
		"$STAGE/usr/bin/gh_settings.sh" "$STAGE/usr/bin/usb_recovery.sh"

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
	# Console password from the device shell (ssh root@device ghm-enroll): root reads the
	# password without echo and runs `enroll` as ghmmanager on a private tmpfs bundle.
	cp "$SRC/factory/overlay/usr/bin/ghm-enroll" "$STAGE/usr/bin/ghm-enroll"
	chmod 0755 "$STAGE/usr/bin/ghm-enroll"
	# Time sync: the base sysntpd plus `-S /usr/bin/ghm-ntp-hook`, whose root-owned marker
	# is how the manager knows a time server has set the clock (the board has no RTC).
	cp "$SRC/factory/overlay/usr/bin/ghm-ntp-hook" "$STAGE/usr/bin/ghm-ntp-hook"
	chmod 0755 "$STAGE/usr/bin/ghm-ntp-hook"
	cp "$SRC/factory/overlay/etc/init.d/sysntpd" "$STAGE/etc/init.d/sysntpd"
	chmod 0755 "$STAGE/etc/init.d/sysntpd"
	# /etc/gh is the root-owned parent (0755) shipped by the base image; its
	# identity and manager leaves are created at boot by the init script and are
	# deliberately absent here, so no pre-existing content can confuse ownership
	# (checks/090 asserts neither leaf ships in the image).
	[ ! -e "$STAGE/etc/gh/identity" ] || die "base image ships /etc/gh/identity; the boot path must create it"
	[ ! -e "$STAGE/etc/gh/manager" ] || die "base image ships /etc/gh/manager; the boot path must create it"
	cp "$SRC/factory/overlay/etc/config/goheishamon.toml" "$STAGE/etc/config/goheishamon.toml"
	cp "$SRC/factory/overlay/etc/config/dropbear" "$STAGE/etc/config/dropbear"
	cp "$SRC/factory/overlay/etc/config/firewall" "$STAGE/etc/config/firewall"
	# The system config adds only a file log: /etc/init.d/log starts `logread -f -F
	# /tmp/log/messages` when log_file is set, which is the file the manager's status page
	# reads. Without it nothing wrote that path and the log tail was always empty.
	cp "$SRC/factory/overlay/etc/config/system" "$STAGE/etc/config/system"
	chmod 0644 "$STAGE/etc/config/system"
	# Version identity. The base image and the collector it ships are one release here, so
	# both files carry the build's version. base-version is read by the manager and by root's
	# activation policy from /rom (the immutable image); app-version is what /api/status
	# reports until an update commits a different collector.
	mkdir -p "$STAGE/etc/gh"
	printf '%s\n' "$RELEASE_VERSION" > "$STAGE/etc/gh/base-version"
	printf '%s\n' "$RELEASE_VERSION" > "$STAGE/etc/gh/app-version"
	chmod 0644 "$STAGE/etc/gh/base-version" "$STAGE/etc/gh/app-version"
	# The floors a slot written with this image starts from (/rom/etc/gh/... on the device);
	# 0644 because the unprivileged manager reads them, and only a release sets them.
	if [ -n "${FACTORY_BASE_COUNTER:-}" ]; then
		printf '%s\n' "$FACTORY_BASE_COUNTER" > "$STAGE/etc/gh/base-counter"
		chmod 0644 "$STAGE/etc/gh/base-counter"
	fi
	if [ -n "${FACTORY_APP_COUNTER:-}" ]; then
		printf '%s\n' "$FACTORY_APP_COUNTER" > "$STAGE/etc/gh/app-counter-floor"
		chmod 0644 "$STAGE/etc/gh/app-counter-floor"
	fi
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

	# A managed appliance must not create automatic port forwards. Remove all
	# factory UPnP/NAT-PMP entry points, not just the boot link: hotplug and
	# uci-defaults otherwise retain separate paths into the service/firewall.
	rm -f "$STAGE/etc/rc.d/S95miniupnpd" "$STAGE/etc/init.d/miniupnpd" \
		"$STAGE/etc/hotplug.d/iface/50-miniupnpd" "$STAGE/etc/uci-defaults/99-miniupnpd" \
		"$STAGE/usr/sbin/miniupnpd"

	# The vendor first-boot loader imports and erases the shared config MTD.
	# v2 restores settings explicitly; merely booting v2 must not consume it.
	rm -f "$STAGE/etc/rc.d/S09fw"

	# -- /etc/crontabs: the stock image has it empty, and git does not keep an
	# empty directory, so the export drops it. Stock S50cron then logs
	# "ls: /etc/crontabs/: No such file or directory" at every boot. Restore it
	# empty: cron's start_service still finds no table and starts no crond.
	mkdir -p "$STAGE/etc/crontabs"
	chmod 0755 "$STAGE/etc/crontabs"

	# -- fw_env: immutable U-Boot environment config at the actual default path.
	# The trial gate (S01) calls fw_setenv/fw_printenv, which always read from
	# /etc/fw_env.config (no explicit config path option). Ship it in the squashfs
	# at /etc/fw_env.config so the overlay makes it available at boot. Remove the
	# vendor's 30_uboot-envtools to prevent it from appending a duplicate.
	cp "$SRC/factory/overlay/etc/fw_env.config" "$STAGE/etc/fw_env.config"
	chmod 0644 "$STAGE/etc/fw_env.config"
	rm -f "$STAGE/etc/uci-defaults/30_uboot-envtools"

	# -- trial gate: boot-path component that reverts to 1.2.0 if the trial is
	# not committed within the window. Starts at S01, before every service that
	# could hang (collector S22, manager S23, buttons S24).
	cp "$SRC/factory/overlay/usr/bin/gh_trial_gate.sh" "$STAGE/usr/bin/gh_trial_gate.sh"
	chmod 0755 "$STAGE/usr/bin/gh_trial_gate.sh"
	# Recovery metadata must survive loss of the writable overlay.
	if [ -n "${FACTORY_TRIAL_REVERT_ENV_FILE:-}" ]; then
		[ -f "$FACTORY_TRIAL_REVERT_ENV_FILE" ] && [ ! -L "$FACTORY_TRIAL_REVERT_ENV_FILE" ] || die "trial revert env must be a regular file"
		mkdir -p "$STAGE/etc/gh"
		cp --sparse=never "$FACTORY_TRIAL_REVERT_ENV_FILE" "$STAGE/etc/gh/trial-revert-env"
		chmod 0600 "$STAGE/etc/gh/trial-revert-env"
		sh "$STAGE/usr/bin/gh_trial_gate.sh" --validate-env "$STAGE/etc/gh/trial-revert-env" || die "invalid immutable trial revert env"
	fi
	cp "$SRC/factory/overlay/usr/bin/gh_trial_commit.sh" "$STAGE/usr/bin/gh_trial_commit.sh"
	chmod 0755 "$STAGE/usr/bin/gh_trial_commit.sh"
	# A/B base update: writes the inactive rootfs slot with the live private state
	# carried in, and selects it (docs/cz-taw1b-ab-base-update.md). Root only.
	cp "$SRC/factory/overlay/usr/bin/gh_base_slot.sh" "$STAGE/usr/bin/gh_base_slot.sh"
	chmod 0700 "$STAGE/usr/bin/gh_base_slot.sh"
	cp "$SRC/factory/overlay/etc/init.d/ghm-trial-gate" "$STAGE/etc/init.d/ghm-trial-gate"
	chmod 0755 "$STAGE/etc/init.d/ghm-trial-gate"

	# -- enable manager and buttons via rc.d links (factory-only, not in base image)
	# Order, taken from the packaged image rather than assumed: /etc/init.d/rcS
	# runs etc/rc.d/S* in name order, and /etc/init.d/done (S95done) is the thing
	# that executes /etc/rc.local. So the real sequence is
	#   S01ghm-trial-gate (trial gate, this link)
	#   S22goheishamon (collector, already enabled in the base image)
	#   S23goheishamon-manager (this link)
	#   S24goheishamon-buttons (this link)
	#   S95done -> /etc/rc.local
	# The trial gate (START=1) runs before every service that could hang the boot.
	# It validates /etc/fw_env.config, /dev/mtd1, and /var/lock before calling
	# fw_setenv/fw_printenv. Manager (START=23) and buttons (START=24) are factory
	# additions and both run before rc.local, which is why identity setup lives in
	# the manager startup wrapper instead of in rc.local: rc.local happens too late
	# to seed anything a service started at S23 needs.
	ln -sf ../init.d/ghm-trial-gate "$STAGE/etc/rc.d/S01ghm-trial-gate"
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
		cp --sparse=never "$FACTORY_SSH_KEYS_FILE" "$STAGE/etc/dropbear/authorized_keys"
		chmod 0600 "$STAGE/etc/dropbear/authorized_keys"
		RUN "staged ${lines} owner SSH key line(s)"
	fi

	# -- optional pre-generated dropbear host key (device identity, not an
	# owner credential). Embedding it lets the operator pin the v2 host key
	# at build time; without it dropbear generates one on first start.
	if [ -n "${FACTORY_DROPBEAR_HOST_KEY_FILE:-}" ]; then
		[ -f "$FACTORY_DROPBEAR_HOST_KEY_FILE" ] && [ ! -L "$FACTORY_DROPBEAR_HOST_KEY_FILE" ] ||
			die "dropbear host key must be a regular non-symlink file"
		hk_size=$(wc -c < "$FACTORY_DROPBEAR_HOST_KEY_FILE")
		[ "$hk_size" -ge 512 ] && [ "$hk_size" -le 4096 ] ||
			die "dropbear host key size $hk_size outside 512..4096 (not a dropbear RSA key?)"
		# dropbear RSA key files start with a length-prefixed "ssh-rsa"
		# (00 00 00 07 73 73 68 2d 72 73 61). Compare as hex: command
		# substitution cannot carry NUL bytes.
		hk_magic=$(head -c 11 "$FACTORY_DROPBEAR_HOST_KEY_FILE" | od -An -tx1 | tr -d ' \n')
		[ "$hk_magic" = "000000077373682d727361" ] ||
			die "dropbear host key does not start with a length-prefixed ssh-rsa"
		mkdir -p "$STAGE/etc/dropbear"
		cp --sparse=never "$FACTORY_DROPBEAR_HOST_KEY_FILE" "$STAGE/etc/dropbear/dropbear_rsa_host_key"
		chmod 0600 "$STAGE/etc/dropbear/dropbear_rsa_host_key"
		RUN "staged pre-generated dropbear RSA host key"
	fi

	# XZ already compresses the immutable image; ship plain ELFs without a loader.
	# --sparse=never is a reproducibility requirement, not an optimization:
	# these binaries round-trip through $ART (which may live on a compressed
	# filesystem, e.g. ZFS lz4). There, st_blocks reflects COMPRESSED allocation,
	# so cp's default --sparse=auto mistakes the ELF zero padding for holes and
	# punches real holes in the staged copy. mksquashfs packs holes differently
	# from compressed zero blocks, so the image bytes would depend on the
	# output filesystem's compression — caught by checks/070 as a 36-byte
	# packing difference with identical logical content. Never infer sparseness
	# from allocation when staging.
	cp --sparse=never "$ART/goheishamon.raw" "$STAGE/$DAEMON_BIN"
	cp --sparse=never "$ART/goheishamon-manager.raw" "$STAGE/$MANAGER_BIN"
	cp --sparse=never "$ART/goheishamon-buttons.raw" "$STAGE/$BUTTONS_BIN"
	chmod 0755 "$STAGE/$DAEMON_BIN" "$STAGE/$MANAGER_BIN" "$STAGE/$BUTTONS_BIN"
	# Entropy acquisition helper: used by device_identity.sh to read exactly
	# N bytes from /dev/random with bounded nonblocking retry. Runs as the
	# manager uid (ghmmanager, 423), so 0755 is correct — it is not a secret,
	# but it must be executable by the service account.
	cp --sparse=never "$ART/ghm_entropy_acquire" "$STAGE/usr/bin/ghm_entropy_acquire"
	chmod 0755 "$STAGE/usr/bin/ghm_entropy_acquire"
	mkdir -p "$STAGE/etc/dropbear" # dropbear generates host keys on first start

	# -- remove legacy check_buttons.sh from the v2 staged image. The source file
	# in OS/RootFS/usr/bin/check_buttons.sh and the legacy stock tree are untouched;
	# only the v2 factory image drops it. The v2 binary goheishamon-buttons replaces
	# it at the same S24 procd service slot (checks/020 and /030 assert the removal).
	rm -f "$STAGE/usr/bin/check_buttons.sh"
)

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
	# products, not input. __pycache__ is excluded for the same reason: the
	# Mbed TLS build runs the framework's Python scripts, which byte-compile
	# into the source tree (host-Python-version-dependent, never an input).
	find "$1" \( -name 'build-*' -o -name '.git' -o -name '__pycache__' \) -prune -o -type f -printf '%P\n' |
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
	mbt_sha=$(sha256sum "$ART/goheishamon-manager.raw" | cut -d' ' -f1)
	btn_sha=$(sha256sum "$ART/goheishamon-buttons.raw" | cut -d' ' -f1)
	img=$(sha256sum "$OUT/rootfs-squashfs.bin" | cut -d' ' -f1)
	kern=$(sha256sum "$OUT/kernel.bin" | cut -d' ' -f1)

	{
		echo "# factory image manifest — P4a (offline, unsigned, not for deployment)"
		echo "commit=$COMMIT"
		echo "target_model=CZ-TAW1B"
		echo "release_version=$RELEASE_VERSION"
		echo "base_counter=${FACTORY_BASE_COUNTER:-}"
		echo "app_counter_floor=${FACTORY_APP_COUNTER:-}"
		if [ -n "${FACTORY_TRIAL_REVERT_ENV_FILE:-}${FACTORY_SSH_KEYS_FILE:-}" ]; then
			echo "factory_profile=device-specific"
		else
			echo "factory_profile=generic-offline"
		fi
		echo "repository_inputs=git-archive-HEAD"
		echo "toolchain_zig=$(zig version)"
		echo "factory_executable_format=raw-elf"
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
		echo "manager_raw_sha256=$mbt_sha"
		echo "manager_raw_bytes=$(wc -c < "$ART/goheishamon-manager.raw")"
		echo "buttons_raw_sha256=$btn_sha"
		echo "buttons_raw_bytes=$(wc -c < "$ART/goheishamon-buttons.raw")"
		ent_sha=$(sha256sum "$ART/ghm_entropy_acquire" | cut -d' ' -f1)
		echo "entropy_helper_raw_sha256=$ent_sha"
		echo "entropy_helper_raw_bytes=$(wc -c < "$ART/ghm_entropy_acquire")"
		if [ -f "$STAGE/etc/gh/trial-revert-env" ]; then
			echo "trial_revert_env_sha256=$(sha256sum "$STAGE/etc/gh/trial-revert-env" | cut -d' ' -f1)"
		else
			echo "trial_revert_env_sha256=absent-offline-only"
		fi
		if [ -f "$STAGE/etc/dropbear/dropbear_rsa_host_key" ]; then
			echo "dropbear_hostkey_sha256=$(sha256sum "$STAGE/etc/dropbear/dropbear_rsa_host_key" | cut -d' ' -f1)"
		else
			echo "dropbear_hostkey_sha256=absent-firstboot-generates"
		fi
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
				artifacts/goheishamon.raw artifacts/goheishamon-manager.raw \
				artifacts/goheishamon-buttons.raw artifacts/ghm_entropy_acquire
	) > "$OUT/sha256sums.txt"
	cp "$STAGE/etc/passwd" "$ART/staged-passwd"
	cp "$STAGE/etc/group" "$ART/staged-group"
	cp "$STAGE/etc/shadow" "$ART/staged-shadow"
}

# --- main -------------------------------------------------------------------
want preflight || die "FACTORY_STEPS must include preflight"
preflight
resolve_version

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
build_buttons
build_entropy_helper
stage
pack
budgets
manifest

RUN "done"
sed -n '1,40p' "$OUT/manifest.env"
