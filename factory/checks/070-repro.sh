#!/bin/sh
# check 070: reproducibility — a second build produces byte-identical artifacts.
#
# The P4a build is offline and deterministic: same commit, same toolchain, same
# inputs → same bytes. This check runs a second build with a fresh scratch
# directory and compares the sha256 of every artifact.
set -eu

OUT2=${FACTORY_OUT2:-/tmp/opencode/factory-out2}
SCRATCH2=${FACTORY_SCRATCH2:-/tmp/opencode/factory-scratch2}

# --- second build ------------------------------------------------------------
# Use the private operator's umask even in the generic qualification run.
(umask 077; FACTORY_OUT="$OUT2" FACTORY_SCRATCH="$SCRATCH2" sh "$REPO/factory/build.sh") >/dev/null 2>&1 || {
	echo "second build failed"
	exit 1
}

# --- compare artifacts -------------------------------------------------------
for f in rootfs-squashfs.bin kernel.bin \
	artifacts/goheishamon.raw artifacts/goheishamon-manager.raw artifacts/goheishamon-updater.raw artifacts/goheishamon-buttons.raw \
	artifacts/ghm_entropy_acquire; do
	a=$(sha256sum "$OUT/$f" | cut -d' ' -f1)
	b=$(sha256sum "$OUT2/$f" | cut -d' ' -f1)
	if [ "$a" != "$b" ]; then
		echo "DIFFER $f: $a != $b"
		exit 1
	fi
done

echo "reproducibility: all artifacts byte-identical across two independent builds"
