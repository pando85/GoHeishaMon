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
	"$BUTTONS_BIN" \
	"$MANAGER_START" \
	usr/bin/ghm_entropy_acquire \
	usr/bin/ghm-enroll \
	usr/bin/ghm-ntp-hook \
	etc/init.d/sysntpd \
	"$DAEMON_INIT" \
	"$MANAGER_INIT" \
	"$BUTTONS_INIT" \
	etc/fw_env.config \
	etc/config/goheishamon.toml \
	etc/config/dropbear \
	etc/passwd \
	etc/group \
	etc/shadow \
	etc/gh/nextboot.sh \
	etc/rc.local \
	etc/rc.d/S23goheishamon-manager \
	etc/rc.d/S24goheishamon-buttons; do
	[ -f "$f" ] || [ -L "$f" ] || { echo "missing $f"; exit 1; }
done

# The startup wrapper is the ordering boundary between procd and serve: it is the
# process that puts the device identity in place as ghmmanager before the daemon
# binds. Executable, or the boot path stops at "Permission denied" on a device.
[ -x "$MANAGER_START" ] || { echo "$MANAGER_START is not executable"; exit 1; }
head -1 "$MANAGER_START" | grep -q '^#!/bin/ash' || { echo "$MANAGER_START: unexpected interpreter"; exit 1; }
# Neither private leaf ships in the image. They are created at boot by the init
# script with the manager's ownership; a shipped copy would be root-owned and the
# manager could not write identity or state into it.
[ ! -e etc/gh/identity ] || { echo "etc/gh/identity must not ship: the boot path creates it as ghmmanager's"; exit 1; }
[ ! -e etc/gh/manager ] || { echo "etc/gh/manager must not ship: the boot path creates it as ghmmanager's"; exit 1; }

# --- rc.d links resolve to their init scripts --------------------------------
# The factory adds S23 and S24 links; verify they point to the right targets.
target=$(readlink etc/rc.d/S23goheishamon-manager 2>/dev/null)
[ "$target" = "../init.d/goheishamon-manager" ] || {
	echo "S23goheishamon-manager link target is $target (expected ../init.d/goheishamon-manager)"
	exit 1
}
target=$(readlink etc/rc.d/S24goheishamon-buttons 2>/dev/null)
[ "$target" = "../init.d/goheishamon-buttons" ] || {
	echo "S24goheishamon-buttons link target is $target (expected ../init.d/goheishamon-buttons)"
	exit 1
}

# --- single service, single name ---------------------------------------------
[ ! -f usr/bin/goheishamon-zig ] || { echo "usr/bin/goheishamon-zig is present (must not ship)"; exit 1; }
[ ! -f etc/init.d/goheishamon-zig ] || { echo "etc/init.d/goheishamon-zig is present (must not ship)"; exit 1; }

# --- legacy check_buttons.sh removed from v2 image ---------------------------
# The v2 factory image replaces check_buttons.sh with the goheishamon-buttons
# binary. The source in OS/RootFS and the legacy stock tree are untouched; only
# the v2 image drops it.
[ ! -f usr/bin/check_buttons.sh ] || { echo "usr/bin/check_buttons.sh is present (removed in v2; replaced by goheishamon-buttons)"; exit 1; }

# --- vendor HTTP disabled at boot --------------------------------------------
[ ! -f etc/rc.d/S50uhttpd ] || { echo "S50uhttpd is still enabled at boot"; exit 1; }
[ ! -f etc/uci-defaults/dropbear ] || { echo "uci-defaults/dropbear still present (would re-enable PasswordAuth)"; exit 1; }

# --- /etc/crontabs exists and is empty ----------------------------------------
# Stock S50cron lists it at boot and logs an error when it is missing; empty, it
# starts no crond. No cron job ships in this image.
[ -d etc/crontabs ] && [ ! -L etc/crontabs ] || { echo "etc/crontabs is not a directory (S50cron logs an ls error at boot)"; exit 1; }
[ -z "$(ls -A etc/crontabs)" ] || { echo "etc/crontabs is not empty: no cron job ships in this image"; exit 1; }
[ "$(stat -c %a etc/crontabs)" = 755 ] || { echo "etc/crontabs mode is $(stat -c %a etc/crontabs) (expected 755)"; exit 1; }

# --- nextboot.sh is empty: the factory image does not import from USB --------
size=$(wc -c < etc/gh/nextboot.sh)
[ "$size" -eq 0 ] || { echo "etc/gh/nextboot.sh is $size bytes (must be empty)"; exit 1; }

# --- recovery scripts byte-identical to the repo at the built commit ---------
# The merged #28 rewired these scripts; the factory image must not silently
# diverge from the repo. Compared against `git show HEAD:` (the committed
# bytes), not the working tree, so a worktime edit cannot anchor the check to
# itself. A future edit changes the commit, and this check catches drift.
for f in \
	usr/bin/usb_recovery.sh \
	usr/bin/gh_factory_reset.sh \
	usr/bin/gh_settings.sh \
	usr/bin/gh_update.sh \
	usr/bin/gh_recovery_ap.sh \
	usr/bin/device_identity.sh; do
	[ -f "$f" ] || { echo "missing $f"; exit 1; }
	repo_hash=$(git -C "$REPO" show "HEAD:OS/RootFS/$f" | sha256sum | cut -d' ' -f1)
	image_hash=$(sha256sum "$f" | cut -d' ' -f1)
	[ "$repo_hash" = "$image_hash" ] || {
		echo "$f: image hash $image_hash != HEAD hash $repo_hash"
		exit 1
	}
done

# The settings bridge uses numeric identities because the packaged helper
# runs as root:ghmsock and the collector must be the only non-root reader.
for f in usr/bin/gh_settings.sh usr/bin/gh_factory_reset.sh; do
	grep -Fxq "COLLECTOR_GID=$GHM_GID" "$f" || {
		echo "$f: collector group does not match the factory account"; exit 1
	}
done

# This gate must not silently acquire a factory HTTPS bypass or publish an
# activation report in a directory writable by the network-facing manager.
if grep -Eq -- '--release-(ca|clock)' "$MANAGER_START"; then
	echo "$MANAGER_START: unqualified release TLS wiring"; exit 1
fi
grep -Fxq "REPORT_FILE=\"$SOCK_DIR/gh-update-report\"" usr/bin/gh_update.sh || {
	echo 'update report is outside the protected runtime leaf'; exit 1
}

# --- factory overlay files byte-identical to the repo at HEAD -----------------
# Same rule for the files this build owns rather than inherited: the boot path in
# the image is the boot path in the repository, with no third copy.
for f in \
	etc/rc.local \
	etc/init.d/goheishamon \
	etc/init.d/goheishamon-manager \
	etc/init.d/goheishamon-buttons \
	etc/fw_env.config \
	etc/config/system \
	etc/init.d/sysntpd \
	usr/bin/ghm-enroll \
	usr/bin/ghm-ntp-hook \
	usr/bin/gh_base_slot.sh \
	usr/bin/goheishamon-manager-start; do
	[ -f "$f" ] || { echo "missing $f"; exit 1; }
	repo_hash=$(git -C "$REPO" show "HEAD:factory/overlay/$f" | sha256sum | cut -d' ' -f1)
	image_hash=$(sha256sum "$f" | cut -d' ' -f1)
	[ "$repo_hash" = "$image_hash" ] || {
		echo "$f: image hash $image_hash != HEAD:factory/overlay hash $repo_hash"
		exit 1
	}
done

# --- init-script command targets exist and resolve inside the image ----------
# Every absolute path the staged init scripts execute must exist in the
# extracted tree, resolve to a real file (symlink chains followed with the
# image root as root), stay inside the image, and be executable. This is a
# static assertion on the extracted image — it does not depend on running the
# BusyBox applet under qemu. (The original scripts here called
# /usr/bin/start-stop-daemon, which the image does not ship: the file lives
# at /sbin/start-stop-daemon.)
resolve_in_image() {
	# $1 = absolute path inside the image. Emits the resolved image-rooted
	# path on success; fails on missing, loop, or escape.
	[ "${1#/}" != "$1" ] || { echo "not an absolute path: $1"; return 1; }
	p="$QSCRATCH/rootfs$1"
	n=0
	while [ -L "$p" ]; do
		n=$((n + 1))
		[ "$n" -le 8 ] || { echo "symlink loop at $1"; return 1; }
		t=$(readlink "$p")
		case "$t" in
			/*) p="$QSCRATCH/rootfs$t" ;;
			*) p=$(dirname "$p")/"$t" ;;
		esac
		case "$p" in
			"$QSCRATCH/rootfs"/*) ;;
			*) echo "symlink escapes the image: $1 -> $t"; return 1 ;;
		esac
	done
	[ -f "$p" ] || { echo "$1 does not resolve to a regular file"; return 1; }
	[ -x "$p" ] || { echo "$1 resolves but is not executable"; return 1; }
	echo "$p"
}

# Targets, from non-comment text only (comments legitimately name paths that
# must NOT ship, like the removed goheishamon-zig): the executable token of
# each `procd_set_param command`, absolute binary assignments (DAO=, BIN=),
# invoked paths on their own line (stop_service), and every /bin|/sbin|
# /usr/bin|/usr/sbin token the command arguments consume (--settings-script
# and friends).
missing=0
for init in "$DAEMON_INIT" "$MANAGER_INIT" "$BUTTONS_INIT" etc/init.d/sysntpd; do
	[ -f "$init" ] || { echo "missing $init"; missing=1; continue; }
	body=$(sed 's/#.*$//' "$init")
	targets=$(printf '%s\n' "$body" |
		{
			awk '/procd_set_param command/ { for (i = 3; i <= NF; i++) if ($i ~ /^\//) { print $i; break } }'
			grep -oE '/(usr/)?(s?bin)/[A-Za-z0-9._-]+'
		} |
		sort -u)
	for t in $targets; do
		r=$(resolve_in_image "$t") || { echo "command target unresolvable in $init: $t"; missing=1; continue; }
		# A busybox applet link must name an applet that exists in the shipped
		# busybox; a direct binary just has to be there.
		case "$r" in
			*bin/busybox)
				applet=$(basename "$t")
				strings -a bin/busybox | grep -qxF "$applet" || {
					echo "$t resolves to busybox but the applet name is absent: $applet"
					missing=1
				}
				;;
		esac
	done
	# The interpreter line must also resolve: "#!/bin/sh /etc/rc.common".
	head -1 "$init" | grep -q '^#!/bin/sh' || { echo "$init: unexpected interpreter"; missing=1; }
	[ -e etc/rc.common ] || { echo "$init: /etc/rc.common missing"; missing=1; }
done
[ "$missing" -eq 0 ] || exit 1

# --- the two shell tools the manager's console points at ---------------------
# ghm-enroll is what the sign-in page tells an unenrolled owner to run; the ntpd
# hook is the only thing that can make clock_synced true on a device. Both are
# executable ash/sh scripts, sysntpd hands the hook to ntpd, and every program
# they call is an applet the shipped busybox really has.
for f in usr/bin/ghm-enroll usr/bin/ghm-ntp-hook etc/init.d/sysntpd; do
	[ -x "$f" ] || { echo "$f is not executable"; exit 1; }
done
head -1 usr/bin/ghm-enroll | grep -q '^#!/bin/ash' || { echo "ghm-enroll: unexpected interpreter"; exit 1; }
head -1 usr/bin/ghm-ntp-hook | grep -q '^#!/bin/sh' || { echo "ghm-ntp-hook: unexpected interpreter"; exit 1; }
[ -L etc/rc.d/S98sysntpd ] && [ "$(readlink etc/rc.d/S98sysntpd)" = ../init.d/sysntpd ] ||
	{ echo "sysntpd is not started at boot (etc/rc.d/S98sysntpd)"; exit 1; }
grep -q '^HOOK=/usr/bin/ghm-ntp-hook$' etc/init.d/sysntpd &&
	grep -q 'procd_set_param command "$PROG" -n -S "$HOOK"' etc/init.d/sysntpd ||
	{ echo "sysntpd does not hand ghm-ntp-hook to ntpd"; exit 1; }
for t in /sbin/start-stop-daemon /usr/bin/goheishamon-manager /usr/sbin/ntpd; do
	resolve_in_image "$t" >/dev/null || { echo "ghm tools: $t unresolvable"; exit 1; }
done
for t in /bin/mktemp /bin/chown /bin/chmod /bin/rm /bin/mv /usr/bin/wc /usr/bin/id; do
	resolve_in_image "$t" >/dev/null || { echo "ghm tools: $t unresolvable"; exit 1; }
done
# No stty on this image: the password prompt must use ash's `read -s`.
grep -v '^[[:space:]]*#' usr/bin/ghm-enroll | grep -q 'stty' && { echo "ghm-enroll calls stty, which the image lacks"; exit 1; }
grep -q 'read -r -s pw' usr/bin/ghm-enroll || { echo "ghm-enroll does not read the password without echo"; exit 1; }

# --- all files uid=0 gid=0 (mksquashfs -force-uid 0 -force-gid 0) ------------
# unsquashfs -ll lists metadata; the owner field is "uid/gid" (e.g., "root/root").
# grep for any line where the owner is not "root/root".
if unsquashfs -ll "$OUT/rootfs-squashfs.bin" | awk 'NR>2 { split($2, a, "/"); if (a[1] != "root" || a[2] != "root") { print; found=1 } } END { exit found ? 1 : 0 }'; then
	:
else
	echo "non-root uid/gid found in image"
	exit 1
fi

echo "tree contract: canonical paths (including goheishamon-buttons, ghm_entropy_acquire, fw_env.config), boot links (S23 manager, S24 buttons), single collector, vendor HTTP disabled, legacy check_buttons.sh removed, empty /etc/crontabs, recovery scripts byte-identical to HEAD, factory overlay byte-identical (including fw_env.config), init-script command targets resolve inside the image, all files root-owned"
