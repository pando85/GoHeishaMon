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
# The manager's entropy-probe subcommand checks /dev/urandom and the entropy
# pool; under qemu it succeeds (the host's /dev/urandom is visible).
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

# --- start-stop-daemon exec-replacement --------------------------------------
# The factory init scripts use start-stop-daemon without -b, which exec-replaces
# the process after applying -c (privilege drop). This check asserts that the
# running daemon keeps the start-stop-daemon's pid (no intermediate fork).
# Under qemu, the exe matching is not faithful (the host kernel reports the
# emulator as exe), but the pid equivalence is observable.
mkdir -p "$QSCRATCH/ssd-root/bin" "$QSCRATCH/ssd-root/etc" "$QSCRATCH/ssd-root/tmp" "$QSCRATCH/ssd-root/lib"
ln -sf "$QSCRATCH/rootfs/bin/busybox" "$QSCRATCH/ssd-root/bin/ash"
ln -sf "$QSCRATCH/rootfs/bin/busybox" "$QSCRATCH/ssd-root/bin/busybox"
# busybox is dynamically linked and needs the interpreter + libc
ln -sf "$QSCRATCH/rootfs/lib/ld-uClibc.so.0" "$QSCRATCH/ssd-root/lib/ld-uClibc.so.0"
ln -sf "$QSCRATCH/rootfs/lib/ld-uClibc-0.9.33.2.so" "$QSCRATCH/ssd-root/lib/ld-uClibc-0.9.33.2.so"
ln -sf "$QSCRATCH/rootfs/lib/libc.so.0" "$QSCRATCH/ssd-root/lib/libc.so.0"
ln -sf "$QSCRATCH/rootfs/lib/libuClibc-0.9.33.2.so" "$QSCRATCH/ssd-root/lib/libuClibc-0.9.33.2.so"
ln -sf "$QSCRATCH/rootfs/lib/libcrypt.so.0" "$QSCRATCH/ssd-root/lib/libcrypt.so.0"
ln -sf "$QSCRATCH/rootfs/lib/libcrypt-0.9.33.2.so" "$QSCRATCH/ssd-root/lib/libcrypt-0.9.33.2.so"
ln -sf "$QSCRATCH/rootfs/lib/libm.so.0" "$QSCRATCH/ssd-root/lib/libm.so.0"
ln -sf "$QSCRATCH/rootfs/lib/libm-0.9.33.2.so" "$QSCRATCH/ssd-root/lib/libm-0.9.33.2.so"
ln -sf "$QSCRATCH/rootfs/lib/libgcc_s.so.1" "$QSCRATCH/ssd-root/lib/libgcc_s.so.1"
printf 'root:x:0:0:root:/root:/bin/ash\ntest:x:1000:1000:test:/tmp:/bin/ash\n' > "$QSCRATCH/ssd-root/etc/passwd"
printf 'root:x:0\ntestgrp:x:1000:test\n' > "$QSCRATCH/ssd-root/etc/group"
export QEMU_LD_PREFIX="$QSCRATCH/ssd-root"
rm -f "$QSCRATCH/ssd-root/tmp/pid.txt"
qemu-mips-static -L "$QSCRATCH/ssd-root" "$QSCRATCH/rootfs/bin/busybox" start-stop-daemon -S -c test:testgrp -x "$QSCRATCH/ssd-root/bin/ash" -- -c 'echo $$ > /tmp/pid.txt' &
bgpid=$!
wait $bgpid
child_pid=$(cat "$QSCRATCH/ssd-root/tmp/pid.txt" 2>/dev/null || cat /tmp/pid.txt 2>/dev/null || echo "")
[ "$child_pid" = "$bgpid" ] || {
	echo "SSD did not exec-replace: bgpid=$bgpid child_pid=$child_pid"
	exit 1
}

echo "qemu probes: daemon startup, manager entropy-probe, helper refusal, SSD exec-replacement"
