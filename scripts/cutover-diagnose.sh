#!/bin/sh
# cutover-diagnose.sh — READ-ONLY state capture after a boot attempt.
# Runs ON THE DEVICE (BusyBox ash). Committed operator tool; mutates nothing.
# Detects which system is running (v2 trial vs 1.2.0) and captures the evidence
# needed to diagnose a failed v2 boot or confirm a clean auto-revert.
#
# Usage: cutover-diagnose.sh   (output to stdout; redirect to a file on the host)
set -eu

sep() { printf '\n=== %s ===\n' "$1"; }

sep identity
uptime
cat /proc/cmdline
printf 'host key: '; dropbearkey -y -f /etc/dropbear/dropbear_rsa_host_key 2>/dev/null | grep '^ssh-rsa' | cut -c1-60 || true

sep mtd-map
cat /proc/mtd
printf '\nmounts:\n'; mount | grep -E 'root|jffs2|overlay|mtd'

sep boot-env
fw_printenv bootcmd
fw_printenv bootargs

sep trial-state
if [ -f /etc/gh/trial-state ]; then
	printf 'trial-state: '; cat /etc/gh/trial-state
	printf 'trial-window: '; cat /etc/gh/trial-window 2>/dev/null || true
	printf 'gh_trial_commit present: '; ls /usr/bin/gh_trial_commit.sh 2>/dev/null || echo no
else
	echo "no /etc/gh/trial-state (likely 1.2.0)"
fi

sep network
ip addr 2>/dev/null | grep -E '^[0-9]+:|inet ' || ifconfig 2>/dev/null | grep -E '^[a-z]|inet'
printf '\nwlan carrier: '; cat /sys/class/net/wlan0/carrier 2>/dev/null || echo n/a
printf 'wlan operstate: '; cat /sys/class/net/wlan0/operstate 2>/dev/null || echo n/a
iwinfo 2>/dev/null | head -12 || iw dev 2>/dev/null | head -12 || true

sep gate-and-network-log
logread 2>/dev/null | grep -iE 'gh_trial_gate|trial|netifd|wlan|wifi|mac80211|dhcp|dropbear|panic|error|fail' | tail -40 || true

sep recent-log
logread 2>/dev/null | tail -25 || true

sep collector
ps 2>/dev/null | grep -iE 'goheishamon|netifd|dropbear|procd' | grep -v grep || true

printf '\n=== diagnose done (read-only) ===\n'