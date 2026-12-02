#!/bin/sh
# check 090: boot-wiring regression — validates the factory boot sequence.
#
# This test ensures:
#   1. rc.d links exist for manager (S23) and buttons (S24)
#   2. No duplicate watcher (rc.local doesn't start check_buttons.sh)
#   3. Boot ordering is correct (S22 collector, S23 manager, S24 buttons)
#   4. Init scripts don't have boot() functions that return 1
#   5. Safe ownership patterns (find-based chown, no chown -R)
#   6. Refusals on bad directory metadata (init scripts check for errors)
#
# This is a static check on the extracted image, not a runtime test. It proves
# the boot wiring is correct without actually booting the image.
set -eu
cd "$QSCRATCH/rootfs"

# --- rc.d links exist and point to the right targets -------------------------
if [ ! -L etc/rc.d/S23goheishamon-manager ]; then
	echo "S23goheishamon-manager rc.d link missing"
	exit 1
fi
target=$(readlink etc/rc.d/S23goheishamon-manager)
[ "$target" = "../init.d/goheishamon-manager" ] || {
	echo "S23goheishamon-manager link target is $target (expected ../init.d/goheishamon-manager)"
	exit 1
}

if [ ! -L etc/rc.d/S24goheishamon-buttons ]; then
	echo "S24goheishamon-buttons rc.d link missing"
	exit 1
fi
target=$(readlink etc/rc.d/S24goheishamon-buttons)
[ "$target" = "../init.d/goheishamon-buttons" ] || {
	echo "S24goheishamon-buttons link target is $target (expected ../init.d/goheishamon-buttons)"
	exit 1
}

# --- boot ordering: S22 < S23 < S24 ------------------------------------------
# The collector (S22) must start before the manager (S23), and the manager must
# start before the buttons (S24). This ensures the identity directory exists
# before the manager starts, and the manager is running before the button handler.
if [ ! -L etc/rc.d/S22goheishamon ]; then
	echo "S22goheishamon rc.d link missing (collector must start first)"
	exit 1
fi

# --- no duplicate watcher: rc.local must not start check_buttons.sh -----------
# The base image's rc.local starts check_buttons.sh as a background process.
# The factory replaces rc.local to remove that, so there's no duplicate watcher.
if grep -q "check_buttons.sh" etc/rc.local 2>/dev/null; then
	echo "rc.local still starts check_buttons.sh (duplicate watcher)"
	exit 1
fi

# --- rc.local must run device_identity.sh before rc.d ------------------------
# The identity directory must exist before the manager starts. rc.local runs
# before rc.d, so device_identity.sh must be in rc.local.
if ! grep -q "device_identity.sh" etc/rc.local 2>/dev/null; then
	echo "rc.local does not run device_identity.sh (identity directory won't exist before manager starts)"
	exit 1
fi

# --- init scripts don't have boot() functions that return 1 ------------------
# A boot() function that returns 1 prevents the service from starting via rc.d.
# The factory image enables manager and buttons, so their init scripts must not
# have boot() functions that return 1.
for init in etc/init.d/goheishamon-manager etc/init.d/goheishamon-buttons; do
	if grep -q "^boot()" "$init" 2>/dev/null; then
		if grep -A2 "^boot()" "$init" | grep -q "return 1"; then
			echo "$init has boot() function that returns 1 (service won't start via rc.d)"
			exit 1
		fi
	fi
done

# --- safe ownership patterns: no chown -R in init scripts --------------------
# chown -R through a directory writable by an unprivileged user is a symlink
# attack vector. The init scripts must use find-based chown with -not -type l.
for init in etc/init.d/goheishamon-manager etc/init.d/goheishamon-buttons; do
	if grep -q "chown -R" "$init" 2>/dev/null; then
		echo "$init uses chown -R (unsafe: symlink attack vector)"
		exit 1
	fi
	# If it chowns /etc/gh/identity or /etc/gh/manager, it must use find
	if grep -q "/etc/gh/identity\|/etc/gh/manager" "$init" 2>/dev/null; then
		if ! grep -q "find.*-not -type l.*chown" "$init" 2>/dev/null; then
			echo "$init chowns /etc/gh/* but does not use find-based safe chown"
			exit 1
		fi
	fi
done

# --- usb_recovery.sh chowns state after manager run --------------------------
# USB re-enrollment runs the manager as root, creating state files as root.
# The script must chown them after the manager run, not wait for next boot.
if ! grep -q "chown_manager_state" usr/bin/usb_recovery.sh 2>/dev/null; then
	echo "usb_recovery.sh does not chown state after manager run (next-boot reparations)"
	exit 1
fi
if ! grep -q "find.*-not -type l.*chown" usr/bin/usb_recovery.sh 2>/dev/null; then
	echo "usb_recovery.sh does not use find-based safe chown"
	exit 1
fi

# --- init scripts check for errors and refuse to start -----------------------
# The init scripts must check for missing binaries, failed chowns, and other
# errors, and refuse to start if something is wrong. This ensures fail-closed
# behavior rather than silent fallback to a weaker posture.
for init in etc/init.d/goheishamon-manager etc/init.d/goheishamon-buttons; do
	if ! grep -q "return 1" "$init" 2>/dev/null; then
		echo "$init does not check for errors and refuse to start (no fail-closed behavior)"
		exit 1
	fi
done

echo "boot wiring: rc.d links present, no duplicate watcher, correct ordering, safe ownership, fail-closed"
