#!/bin/sh
# Validate permissions on the packed, root-owned filesystem. Local extraction
# makes the build user the owner, so host test -r/-x and QEMU run as that user
# can miss failures after the firmware drops privileges to UID 422 or 423.
set -eu

listing=$QSCRATCH/098-squashfs-modes
unsquashfs -ll "$OUT/rootfs-squashfs.bin" > "$listing"
expect() {
	path=$1 mode=$2
	awk -v path="squashfs-root$path" -v mode="$mode" '
		$NF == path { seen=1; if ($1 == mode && $2 == "root/root") ok=1 }
		END { exit !(seen && ok) }
	' "$listing" || { printf '%s: expected packed root/root %s\n' "${path:-/}" "$mode"; exit 1; }
}

# Require all ancestors, not just executables. BusyBox and the identity
# helper's shell commands also need the packaged loader and libraries.
for dir in '' /bin /sbin /lib /usr /usr/bin /usr/lib /usr/sbin /etc /etc/config /etc/gh; do
	expect "$dir" drwxr-xr-x
done
for app in /bin/busybox "/$DAEMON_BIN" "/$MANAGER_BIN" "/$MANAGER_START" "$IDENTITY_SCRIPT" /usr/bin/ghm_entropy_acquire; do
	expect "$app" -rwxr-xr-x
done
for file in /etc/passwd /etc/group /etc/config/goheishamon.toml; do
	expect "$file" -rw-r--r--
done
for app in gh_factory_reset.sh gh_recovery_ap.sh gh_settings.sh usb_recovery.sh; do
	expect "/usr/bin/$app" -rwx------
done
expect /etc/shadow -rw-------

printf '%s\n' 'packed service modes: non-root paths accessible; secrets and root-only helpers remain restricted'
