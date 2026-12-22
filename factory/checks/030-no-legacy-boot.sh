#!/bin/sh
# check 030: no Go/vendor HTTP startup, no vendor side switch, config pins.
#
# The factory image must not enable any HTTP server at boot (uhttpd is the
# vendor HTTP server; telnet is already absent in the base image but asserted
# here for completeness). The button watcher must not reach the vendor's side
# switch or a recovery AP. The factory config must pin the three keys
# that gh_factory_reset.sh pins on a reset.
set -eu
cd "$QSCRATCH/rootfs"

# --- no HTTP server enabled at boot ------------------------------------------
# rc.d links are what OpenWrt runs at boot; S50uhttpd is the vendor HTTP server.
# The factory build removes it (build.sh stage()); this check asserts it.
if ls etc/rc.d/S*uhttpd 2>/dev/null | grep -q .; then
	echo "uhttpd is enabled at boot"
	exit 1
fi
if ls etc/rc.d/S*telnet 2>/dev/null | grep -q .; then
	echo "telnet is enabled at boot"
	exit 1
fi

# The inactive-side rehearsal relies on a v2 boot not importing and erasing
# the vendor shared config archive; keep the Go-era S09fw out of the v2 image.
if [ -e etc/rc.d/S09fw ] || [ -L etc/rc.d/S09fw ]; then
	echo "vendor shared-config boot importer is enabled"
	exit 1
fi

# --- manager and buttons are enabled via rc.d links --------------------------
# The factory image enables the manager and button handler via rc.d links.
# The base image starts an unsupervised button handler from rc.local; the factory
# replaces rc.local to remove that, and adds supervised procd services instead.
# This check ensures the rc.d links exist and the legacy rc.local entry is gone.
if ! ls etc/rc.d/S23goheishamon-manager 2>/dev/null | grep -q .; then
	echo "goheishamon-manager is not enabled at boot (missing S23 rc.d link)"
	exit 1
fi
if ! ls etc/rc.d/S24goheishamon-buttons 2>/dev/null | grep -q .; then
	echo "goheishamon-buttons is not enabled at boot (missing S24 rc.d link)"
	exit 1
fi

# --- legacy rc.local must not start unsupervised button handler --------------
# The base image's rc.local starts check_buttons.sh as a background process. The
# factory replaces rc.local so that line is gone and there is one watcher, under
# procd. The comparison is against rc.local with its comments stripped: the overlay
# file documents the removal by naming what was removed, and matching that would be
# matching prose. (020 applies the same trimming when it extracts command targets.)
if sed 's/#.*$//' etc/rc.local | grep -q "check_buttons.sh"; then
	echo "rc.local still starts check_buttons.sh (duplicate watcher)"
	exit 1
fi

# --- identity is not generated from rc.local -----------------------------------
# /etc/init.d/done runs rc.local as S95done, after S23 has already started the
# manager. Identity created there arrives too late to be read, and it would be
# created by root inside a tree the unprivileged manager owns. The startup wrapper
# generates it as ghmmanager instead.
if sed 's/#.*$//' etc/rc.local | grep -q "device_identity.sh"; then
	echo "rc.local generates the device identity as root, after the manager has started"
	exit 1
fi
if ! ls etc/init.d/goheishamon-manager >/dev/null 2>&1; then
	echo "the manager init script is missing"
	exit 1
fi
grep -q 'goheishamon-manager-start' etc/init.d/goheishamon-manager || {
	echo "the manager init script no longer starts serve through the startup wrapper"
	exit 1
}

# --- no vendor side switch ---------------------------------------------------
# In v1 the gate was FIRMWARE_SIDE_SWITCH_VALIDATED=0 in check_buttons.sh. In v2
# the goheishamon-buttons binary replaces it: the watcher switches sides through
# gh_base_slot.sh, which proves the other side first (checks 090 and 103), never
# through the vendor's fwupdate, and has no recovery AP action. Assert the binary and init script carry no
# fwupdate or hostapd references.
if strings -a "$BUTTONS_BIN" | grep -qE 'fwupdate|hostapd'; then
	echo "goheishamon-buttons binary contains fwupdate or hostapd references (v2 has no AP and never uses the vendor side switch)"
	exit 1
fi
if sed 's/#.*$//' etc/init.d/goheishamon-buttons | grep -qE 'fwupdate|hostapd|gh_recovery_ap'; then
	echo "goheishamon-buttons init script references fwupdate, hostapd or recovery AP"
	exit 1
fi

# --- config pins: Readonly=true, EnableCommand=false, MqttTLSInsecure=false --
# The factory toml must pin these three keys (build.sh overlay/etc/config/goheishamon.toml).
# The collector reads this file; the manager's gh_factory_reset.sh pins the same
# values on a reset. A drift here would hand the next owner an open root shell
# (EnableCommand=true) or a writable heat pump (Readonly=false).
for pin in 'Readonly = true' 'EnableCommand = false' 'MqttTLSInsecure = false'; do
	if ! grep -q "^$pin" etc/config/goheishamon.toml; then
		echo "config pin missing: $pin"
		exit 1
	fi
done

# --- dropbear: password auth off ---------------------------------------------
if ! grep -q "option PasswordAuth 'off'" etc/config/dropbear; then
	echo "dropbear PasswordAuth is not off"
	exit 1
fi
if ! grep -q "option RootPasswordAuth 'off'" etc/config/dropbear; then
	echo "dropbear RootPasswordAuth is not off"
	exit 1
fi

# --- no Go poller markers in the daemon binary -------------------------------
# The Go daemon's UpdateConfigLoop (src/taw2mqtt.go:122-159) imports a config
# from any USB stick and feeds a password to /root/pass.sh. The Zig daemon has
# no such code; this check asserts the markers are absent from the shipped binary.
for marker in 'GoHeishaMonConfig.new' 'GoHeishaMonPassword.new' '/root/pass.sh'; do
	if strings -a "$DAEMON_BIN" | grep -q "$marker"; then
		echo "daemon binary contains Go poller marker: $marker"
		exit 1
	fi
done

echo "no HTTP startup, no fwupdate/AP in buttons binary, config pins present, no Go poller markers, manager/buttons enabled via rc.d"
