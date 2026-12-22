#!/bin/sh
# check 060: qemu-user probes — the shipped binaries behave as expected under
# emulation. These are static checks (no network, no device), and they prove
# the binaries are functional, not just well-formed ELF.
set -eu
cd "$QSCRATCH/rootfs"

# --- daemon startup: entropy gate, serial retry, broker offline --------------
# The daemon reads the factory config (loopback broker, no TLS), logs the
# entropy gate opening, and retries the serial port. The EnableCommand=false
# pin means no "EnableCommand is set" warning.
printf 'Device = "/dev/null-nonexistent-serial"\nReadonly = true\nEnableCommand = false\nLogLevel = "info"\nReadInterval = 1\nMqttServer = "127.0.0.1"\nMqttPort = "1883"\nMqtt_topic_base = "panasonic_heat_pump/main"\nMqtt_set_base = "panasonic_heat_pump/commands"\nMqttClientID = "GoHeishaMon-pub"\nMqttKeepalive = 60\nMqttUseTLS = false\nMqttTLSInsecure = false\nHAAutoDiscover = true\nForceRefreshTime = 300\nSleepAfterCommand = 1\n' > "$QSCRATCH/probe.toml"

log=$(timeout 3 qemu-mips-static -L "$QSCRATCH/rootfs" "$DAEMON_BIN" "$QSCRATCH/probe.toml" 2>&1 || true)
echo "$log" | grep -q "entropy gate open" || { echo "daemon did not log entropy gate open"; exit 1; }
echo "$log" | grep -q "serial reopen failed" || { echo "daemon did not retry serial port"; exit 1; }
if echo "$log" | grep -q "EnableCommand is set"; then
	echo "daemon logged EnableCommand warning (should be pinned false)"
	exit 1
fi

# --- manager entropy-probe: exit 0 -------------------------------------------
# The manager's entropy-probe uses the host kernel's /dev/random under qemu.
# This is a startup smoke test, not a Linux 3.14 entropy timing test.
if ! qemu-mips-static -L "$QSCRATCH/rootfs" "$MANAGER_BIN" entropy-probe >/dev/null 2>&1; then
	echo "manager entropy-probe failed under qemu"
	exit 1
fi

# --- manager helper: refuses without --allow-uid -----------------------------
# The helper's contract (manager/src/main.zig) is to refuse to start with an
# empty allowlist. This check asserts that contract under qemu.
if qemu-mips-static -L "$QSCRATCH/rootfs" "$MANAGER_BIN" helper --socket "$QSCRATCH/h.sock" 2>&1 | grep -q "refusing to start without --allow-uid"; then
	:
else
	echo "manager helper did not refuse empty --allow-uid"
	exit 1
fi

# --- buttons --self-test: diagnostics only, no GPIO writes or scripts --------
# The v2 buttons watcher supports --self-test for factory qualification: it prints
# "goheishamon-buttons self-test ok" to stderr and exits 0. No GPIO writes, no
# script invocations, no witness files. Safe under qemu-user.
if ! qemu-mips-static -L "$QSCRATCH/rootfs" "$BUTTONS_BIN" --self-test 2>&1 | grep -q "goheishamon-buttons self-test ok"; then
	echo "buttons --self-test did not report 'goheishamon-buttons self-test ok' under qemu"
	exit 1
fi

# --- start-stop-daemon exec-replacement, through the image's /sbin path ------
# The factory init scripts invoke /sbin/start-stop-daemon. This probe runs the
# same target shape — a sysroot whose /sbin/start-stop-daemon is a relative
# symlink to ../bin/busybox, exactly as the image ships it — so the applet is
# dispatched by argv[0], not by a direct `busybox start-stop-daemon` call.
# It asserts the no-fork exec-replacement (the daemon keeps SSD's pid, which
# is what makes procd supervision correct for the -c drop).
#
# Known limits, restated because they bound the claim: under qemu-user the
# /proc/self/exe match is the emulator (so this proves pid continuity, not
# dedup semantics), and setuid can only run at the *host* uid — no privilege
# escalation is performed or possible here; on the device the caller is
# procd running as root. Supplementary-group behaviour (initgroups) was
# verified NOT to work on the real target at v2.0.0 (BusyBox 1.19.4 does not
# call initgroups(); /proc/<pid>/status Groups: is empty). The helper socket
# fix (chown after bind + directory owned by manager gid) removes the
# dependency on supplementary groups.
command -v qemu-mips-static >/dev/null || { echo "qemu-mips-static is required for the probes"; exit 1; }
mkdir -p "$QSCRATCH/ssd-root/bin" "$QSCRATCH/ssd-root/sbin" "$QSCRATCH/ssd-root/etc" "$QSCRATCH/ssd-root/lib"
ln -sf "$QSCRATCH/rootfs/bin/busybox" "$QSCRATCH/ssd-root/bin/ash"
ln -sf "$QSCRATCH/rootfs/bin/busybox" "$QSCRATCH/ssd-root/bin/busybox"
ln -sf ../bin/busybox "$QSCRATCH/ssd-root/sbin/start-stop-daemon"
# busybox is dynamically linked and needs the interpreter + libc
for l in ld-uClibc.so.0 ld-uClibc-0.9.33.2.so libc.so.0 libuClibc-0.9.33.2.so \
	libcrypt.so.0 libcrypt-0.9.33.2.so libm.so.0 libm-0.9.33.2.so libgcc_s.so.1; do
	[ -f "$QSCRATCH/rootfs/lib/$l" ] || { echo "image is missing lib/$l that busybox needs"; exit 1; }
	ln -sf "$QSCRATCH/rootfs/lib/$l" "$QSCRATCH/ssd-root/lib/$l"
done
# qemu-user rewrites /etc/passwd and /etc/group lookups into the -L sysroot;
# the test identity uses the current host uid because an unprivileged qemu
# cannot emulate a real cross-uid setuid (see limits above).
myuid=$(id -u)
printf 'root:x:0:0:root:/root:/bin/ash\ntest:x:%s:%s:test:/nonexistent:/bin/false\n' "$myuid" "$myuid" > "$QSCRATCH/ssd-root/etc/passwd"
printf 'root:x:0\ntestgrp:x:%s:test\n' "$myuid" > "$QSCRATCH/ssd-root/etc/group"
export QEMU_LD_PREFIX="$QSCRATCH/ssd-root"

# Unique, run-local output path (no host-global /tmp file, no fallback read,
# no pre-existing file accepted): the guest writes exactly here because
# qemu-user does NOT rewrite /tmp — writing a host-visible absolute path is
# the only honest option, so it is this run's scratch path.
PIDF=$QSCRATCH/ssd-exec-probe.pid.$$
[ ! -e "$PIDF" ] || { echo "probe output already exists: $PIDF"; exit 1; }
qemu-mips-static -L "$QSCRATCH/ssd-root" "$QSCRATCH/ssd-root/sbin/start-stop-daemon" \
	-S -c test:testgrp -x "$QSCRATCH/ssd-root/bin/ash" -- -c "echo \$\$ > $PIDF" &
bgpid=$!
wait $bgpid || { echo "SSD probe exited nonzero"; exit 1; }
[ -e "$PIDF" ] || { echo "SSD probe produced no output at $PIDF"; exit 1; }
child_pid=$(cat "$PIDF")
rm -f "$PIDF"
[ "$child_pid" = "$bgpid" ] || {
	echo "SSD did not exec-replace: bgpid=$bgpid child_pid=$child_pid"
	exit 1
}

# --- start-stop-daemon must start a second instance of a running binary ------
# usb_recovery.sh and ghm-enroll start the manager binary while serve and helper
# are already running it. Without -p, busybox refuses with "already running" and
# exit 1 (issue #99: no USB bundle could ever be imported); -p with a file that
# does not exist skips that match. The running instance has to be a native process
# for its /proc/PID/exe to be the path under test, so it is a copy of the emulator
# running the image's own busybox.
DUP=$QSCRATCH/ssd-dup.$$
cp "$(command -v qemu-mips-static)" "$DUP"
"$DUP" -L "$QSCRATCH/rootfs" "$QSCRATCH/rootfs/bin/busybox" sleep 60 &
dup_pid=$!
trap 'kill "$dup_pid" 2>/dev/null; rm -f "$DUP"' EXIT
sleep 1
ssd_dup() {
	qemu-mips-static -L "$QSCRATCH/ssd-root" "$QSCRATCH/ssd-root/sbin/start-stop-daemon" \
		-S -c test:testgrp "$@" -x "$DUP" -- \
		-L "$QSCRATCH/rootfs" "$QSCRATCH/rootfs/bin/busybox" true >/dev/null 2>&1
}
if ssd_dup; then
	echo "SSD probe: the running instance was not matched, so the -p case below proves nothing"
	exit 1
fi
ssd_dup -p "$QSCRATCH/ssd-dup-none.pid" || {
	echo "SSD -S -p <missing pidfile> did not start a second instance of a running binary"
	exit 1
}
[ ! -e "$QSCRATCH/ssd-dup-none.pid" ] || { echo "SSD created the -p pidfile without -m"; exit 1; }
for f in usr/bin/usb_recovery.sh usr/bin/ghm-enroll; do
	grep -v '^[[:space:]]*#' "$QSCRATCH/rootfs/$f" |
		grep -qE '"\$SSD(_BIN)?" -S .*-p "\$(IMPORT_)?PIDFILE" -x ' ||
		{ echo "$f starts the manager without -p, which fails while the service runs"; exit 1; }
done

echo "qemu probes: daemon startup, manager entropy-probe, helper refusal, buttons self-test ok, SSD exec-replacement via /sbin symlink, SSD second instance"
