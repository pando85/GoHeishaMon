#!/bin/sh
# tier0_inventory.sh — STRICTLY READ-ONLY inventory of the production device.
# Runs over SSH on GoHeishaMon 1.2.0 (BusyBox 1.19.4 ash, Linux 3.14, procd PID 1).
# No flash writes, no service changes, no reboot, no config changes.
#
# Captures system state and dumps all MTD partitions to a private tmpfs directory.
# Prints exact scp commands for the owner to retrieve the dump off-device.
#
# Requirements: root (mtd devices are root-only).
# Safety: non-mutating reads only. Refuses if /tmp is not tmpfs.

set -e

# Require root
if [ "$(id -u)" -ne 0 ]; then
    echo "ERROR: must run as root (mtd devices are root-only)" >&2
    exit 1
fi

# Verify /tmp is tmpfs before writing anything
if ! grep -q '^tmpfs /tmp ' /proc/mounts 2>/dev/null; then
    echo "ERROR: /tmp is not tmpfs — refusing to write dump" >&2
    exit 1
fi

DUMP_DIR="/tmp/ghm-dump.$$"
mkdir -p "$DUMP_DIR"
chmod 0700 "$DUMP_DIR"

echo "=== GoHeishaMon Tier 0 Inventory ==="
echo "Dump directory: $DUMP_DIR"
echo ""

# System identification
echo "--- uname -a ---"
uname -a 2>&1 | tee "$DUMP_DIR/uname.txt"
echo ""

echo "--- /proc/cmdline ---"
cat /proc/cmdline 2>&1 | tee "$DUMP_DIR/cmdline.txt"
echo ""

echo "--- /proc/mtd ---"
cat /proc/mtd 2>&1 | tee "$DUMP_DIR/mtd.txt"
echo ""

echo "--- /proc/mounts ---"
cat /proc/mounts 2>&1 | tee "$DUMP_DIR/mounts.txt"
echo ""

echo "--- df ---"
df 2>&1 | tee "$DUMP_DIR/df.txt"
echo ""

# Firmware environment
echo "--- fw_printenv ---"
if command -v fw_printenv >/dev/null 2>&1; then
    fw_printenv 2>&1 | tee "$DUMP_DIR/fw_printenv.txt"
else
    echo "(fw_printenv not available)" | tee "$DUMP_DIR/fw_printenv.txt"
fi
echo ""

echo "--- fwupdate cur ---"
if command -v fwupdate >/dev/null 2>&1; then
    fwupdate cur 2>&1 | tee "$DUMP_DIR/fwupdate_cur.txt"
else
    echo "(fwupdate not available)" | tee "$DUMP_DIR/fwupdate_cur.txt"
fi
echo ""

# Services
echo "--- ubus call service list ---"
if command -v ubus >/dev/null 2>&1; then
    ubus call service list 2>&1 | tee "$DUMP_DIR/ubus_services.txt"
else
    echo "(ubus not available)" | tee "$DUMP_DIR/ubus_services.txt"
fi
echo ""

# Entropy
echo "--- /proc/sys/kernel/random/entropy_avail ---"
if [ -r /proc/sys/kernel/random/entropy_avail ]; then
    cat /proc/sys/kernel/random/entropy_avail 2>&1 | tee "$DUMP_DIR/entropy_avail.txt"
else
    echo "(entropy_avail not readable)" | tee "$DUMP_DIR/entropy_avail.txt"
fi
echo ""

# Dropbear
echo "--- dropbear version ---"
if command -v dropbear >/dev/null 2>&1; then
    dropbear -V 2>&1 | tee "$DUMP_DIR/dropbear_version.txt"
else
    echo "(dropbear not available)" | tee "$DUMP_DIR/dropbear_version.txt"
fi
echo ""

# Firewall
echo "--- iptables -L -n ---"
if command -v iptables >/dev/null 2>&1; then
    iptables -L -n 2>&1 | tee "$DUMP_DIR/iptables.txt"
else
    echo "(iptables not available)" | tee "$DUMP_DIR/iptables.txt"
fi
echo ""

# Network interfaces
echo "--- network interfaces ---"
if command -v ip >/dev/null 2>&1; then
    ip addr 2>&1 | tee "$DUMP_DIR/ip_addr.txt"
elif command -v ifconfig >/dev/null 2>&1; then
    ifconfig 2>&1 | tee "$DUMP_DIR/ifconfig.txt"
else
    echo "(neither ip nor ifconfig available)" | tee "$DUMP_DIR/network.txt"
fi
echo ""

# GPIO (read-only, only if already mounted)
echo "--- GPIO values ---"
if [ -d /sys/kernel/debug/gpio ] && [ -r /sys/kernel/debug/gpio ]; then
    cat /sys/kernel/debug/gpio 2>&1 | tee "$DUMP_DIR/gpio_debug.txt"
else
    echo "(/sys/kernel/debug/gpio not available or not mounted)" | tee "$DUMP_DIR/gpio_debug.txt"
fi

if [ -d /sys/class/gpio ]; then
    ls -la /sys/class/gpio 2>&1 | tee "$DUMP_DIR/gpio_class.txt"
    for gpio in /sys/class/gpio/gpio*; do
        if [ -d "$gpio" ] && [ -r "$gpio/value" ]; then
            echo "$(basename "$gpio"): $(cat "$gpio/value" 2>/dev/null)" | tee -a "$DUMP_DIR/gpio_values.txt"
        fi
    done
else
    echo "(/sys/class/gpio not present)" | tee "$DUMP_DIR/gpio_class.txt"
fi
echo ""

# MTD partition dump
echo "--- MTD partition dump ---"
echo "Reading all MTD partitions to $DUMP_DIR ..."

# Parse /proc/mtd and dump each partition by name
# Format: dev:  size erasesize name
# Example: mtd0: 00040000 00001000 "u-boot"
while IFS= read -r line; do
    # Skip header line
    case "$line" in
        dev:*) continue ;;
    esac

    # Extract device and name
    dev=$(echo "$line" | cut -d: -f1 | tr -d ' ')
    name=$(echo "$line" | sed -n 's/.*"\([^"]*\)".*/\1/p')

    if [ -z "$name" ] || [ -z "$dev" ]; then
        continue
    fi

    mtd_device="/dev/$dev"
    dump_file="$DUMP_DIR/${name}.bin"

    if [ -r "$mtd_device" ]; then
        echo "  Reading $name ($mtd_device) ..."
        dd if="$mtd_device" of="$dump_file" bs=4096 2>>"$DUMP_DIR/dd_log.txt"
        if [ -f "$dump_file" ]; then
            size=$(wc -c < "$dump_file" | tr -d ' ')
            echo "    -> $dump_file ($size bytes)"
        fi
    else
        echo "  $mtd_device not readable, skipping $name"
    fi
done < /proc/mtd

echo ""
echo "=== Inventory complete ==="
echo ""
echo "Dump contents:"
ls -lh "$DUMP_DIR" | tee "$DUMP_DIR/ls.txt"
echo ""

echo "=== Retrieval instructions ==="
echo "The dump directory contains system state and full flash contents."
echo "It may include credentials and sensitive configuration."
echo "Retrieve it privately and encrypt it before storage."
echo ""
echo "Exact scp commands (run from your local machine):"
echo "  scp -r root@<device-ip>:$DUMP_DIR ./ghm-dump-\$\$"
echo ""
echo "Or retrieve individual files:"
echo "  scp root@<device-ip>:$DUMP_DIR/*.bin ."
echo "  scp root@<device-ip>:$DUMP_DIR/*.txt ."
echo ""
echo "After retrieval, clean up the device:"
echo "  ssh root@<device-ip> 'rm -rf $DUMP_DIR'"
echo ""
echo "WARNING: The dump contains credentials and must be encrypted/private."
echo "Do not share it unencrypted."
