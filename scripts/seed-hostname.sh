#!/bin/sh
# scripts/seed-hostname.sh — stage etc/config/system for the preseed overlay.
#
# Produces a narrowly scoped etc/config/system in the preseed staging directory.
# The file is based on the factory image (factory/overlay/etc/config/system) with ONLY
# the hostname option replaced. All other settings (timezone, timeserver, etc.)
# are preserved verbatim from the factory default.
#
# Usage:
#   scripts/seed-hostname.sh --staging DIR [--hostname NAME]
#
# Arguments:
#   --staging DIR        Preseed staging directory; etc/config/system is written here.
#   --hostname NAME      Hostname to preserve from the legacy device. If omitted,
#                        the factory default (OpenWrt) is used unchanged (fallback).
#
# The hostname is validated against the same rules as gh_settings.sh valid_hostname():
#   - Only [A-Za-z0-9.-] allowed
#   - Must not start or end with a hyphen
#   - Maximum 63 characters
#   - Must not be empty
#
# Privacy: no private content is read or logged. The hostname is supplied by the
# operator from a prior legacy-SSH capture; this script never contacts the device.

set -e

SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)
FACTORY_SYSTEM="$SCRIPT_DIR/../factory/overlay/etc/config/system"

die() { printf 'seed-hostname: %s\n' "$1" >&2; exit 1; }

# --- hostname validation (mirrors gh_settings.sh valid_hostname) ------------
valid_hostname() {
	_name="$1"
	# Must not be empty.
	[ -n "$_name" ] || return 1
	# Only alphanumeric, dot, hyphen.
	case "$_name" in
		*[!A-Za-z0-9.-]*) return 1 ;;
	esac
	# Must not start or end with hyphen.
	case "$_name" in
		-*|*-) return 1 ;;
	esac
	# Maximum 63 characters (RFC 1123 label limit).
	[ "${#_name}" -le 63 ] || return 1
	return 0
}

# --- parse arguments --------------------------------------------------------
STAGING=""
HOSTNAME=""
HAS_HOSTNAME=0

while [ $# -gt 0 ]; do
	case "$1" in
		--staging)    STAGING="$2"; shift 2 ;;
		--hostname)   HOSTNAME="$2"; HAS_HOSTNAME=1; shift 2 ;;
		*)            die "unknown argument: $1" ;;
	esac
done

[ -n "$STAGING" ] || die "--staging is required"
[ -d "$STAGING" ] || die "staging directory does not exist: $STAGING"
[ -f "$FACTORY_SYSTEM" ] || die "factory system config not found: $FACTORY_SYSTEM"

# --- validate hostname if provided ------------------------------------------
if [ "$HAS_HOSTNAME" = 1 ]; then
	if ! valid_hostname "$HOSTNAME"; then
		die "invalid hostname: '$HOSTNAME' (must be [A-Za-z0-9.-], no leading/trailing hyphen, max 63 chars)"
	fi
fi

# --- produce etc/config/system in staging -----------------------------------
mkdir -p "$STAGING/etc/config"
_OUT="$STAGING/etc/config/system"

if [ "$HAS_HOSTNAME" = 0 ]; then
	# Fallback: copy factory default verbatim (hostname stays "OpenWrt").
	cp "$FACTORY_SYSTEM" "$_OUT"
else
	# Replace only the hostname option line; preserve everything else.
	# The factory file has exactly one "option hostname" line in the first
	# config system section. sed replaces it; all other lines pass through.
	sed "s/^\([[:space:]]*option[[:space:]]\{1,\}hostname\)[[:space:]]\{1,\}.*/\1	${HOSTNAME}/" \
		"$FACTORY_SYSTEM" > "$_OUT"
	# Verify the replacement actually happened (the hostname must appear).
	if ! grep -q "option[[:space:]]\{1,\}hostname[[:space:]]\{1,\}${HOSTNAME}" "$_OUT"; then
		rm -f "$_OUT"
		die "hostname replacement failed — factory format may have changed"
	fi
	# Verify no other lines were modified: strip the hostname line from both
	# and compare the rest.
	_factory_stripped=$(sed '/^[[:space:]]*option[[:space:]]\{1,\}hostname/d' "$FACTORY_SYSTEM")
	_out_stripped=$(sed '/^[[:space:]]*option[[:space:]]\{1,\}hostname/d' "$_OUT")
	if [ "$_factory_stripped" != "$_out_stripped" ]; then
		rm -f "$_OUT"
		die "hostname replacement altered other lines — refusing"
	fi
fi

printf 'seeded: %s\n' "$_OUT"
