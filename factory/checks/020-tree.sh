#!/bin/sh
# check 020: the extracted tree matches the repository's layout contract.
#
# Canonical paths exist, the P3 companion service is gone, vendor HTTP is not
# enabled at boot, and every recovery script that was merged by #28 ships
# byte-identical to the repository at the built commit (so a future edit to
# one of them cannot silently land in the image without being noticed).
set -eu
cd "$QSCRATCH/rootfs"

# --- canonical paths ---------------------------------------------------------
for f in \
	"$DAEMON_BIN" \
	"$MANAGER_BIN" \
	"$DAEMON_INIT" \
	"$MANAGER_INIT" \
	etc/config/goheishamon.toml \
	etc/config/dropbear \
	etc/passwd \
	etc/group \
	etc/shadow \
	etc/gh/nextboot.sh \
	etc/rc.local; do
	[ -f "$f" ] || { echo "missing $f"; exit 1; }
done

# --- single service, single name ---------------------------------------------
[ ! -f usr/bin/goheishamon-zig ] || { echo "usr/bin/goheishamon-zig is present (must not ship)"; exit 1; }
[ ! -f etc/init.d/goheishamon-zig ] || { echo "etc/init.d/goheishamon-zig is present (must not ship)"; exit 1; }

# --- vendor HTTP disabled at boot --------------------------------------------
[ ! -f etc/rc.d/S50uhttpd ] || { echo "S50uhttpd is still enabled at boot"; exit 1; }
[ ! -f etc/uci-defaults/dropbear ] || { echo "uci-defaults/dropbear still present (would re-enable PasswordAuth)"; exit 1; }

# --- nextboot.sh is empty: the factory image does not import from USB --------
size=$(wc -c < etc/gh/nextboot.sh)
[ "$size" -eq 0 ] || { echo "etc/gh/nextboot.sh is $size bytes (must be empty)"; exit 1; }

# --- recovery scripts byte-identical to the repo at the built commit ---------
# The merged #28 rewired these scripts; the factory image must not silently
# diverge from the repo. A future edit to one of them changes the manifest
# only through the commit hash, and this check catches the drift.
for f in \
	usr/bin/check_buttons.sh \
	usr/bin/usb_recovery.sh \
	usr/bin/gh_factory_reset.sh \
	usr/bin/gh_settings.sh \
	usr/bin/gh_recovery_ap.sh \
	usr/bin/device_identity.sh; do
	[ -f "$f" ] || { echo "missing $f"; exit 1; }
	repo_hash=$(sha256sum "$REPO/OS/RootFS/$f" | cut -d' ' -f1)
	image_hash=$(sha256sum "$f" | cut -d' ' -f1)
	[ "$repo_hash" = "$image_hash" ] || {
		echo "$f: image hash $image_hash != repo hash $repo_hash"
		exit 1
	}
done

# --- all files uid=0 gid=0 (mksquashfs -force-uid 0 -force-gid 0) ------------
# unsquashfs -ll lists metadata; the owner field is "uid/gid" (e.g., "root/root").
# grep for any line where the owner is not "root/root".
if unsquashfs -ll "$OUT/rootfs-squashfs.bin" | awk 'NR>2 { split($2, a, "/"); if (a[1] != "root" || a[2] != "root") { print; found=1 } } END { exit found ? 1 : 0 }'; then
	:
else
	echo "non-root uid/gid found in image"
	exit 1
fi

echo "tree contract: canonical paths, single service, vendor HTTP disabled, recovery scripts byte-identical, all files root-owned"
