#!/bin/sh
# 097: dropbear host-key contract.
#
# The manifest declares whether a pre-generated host key is embedded:
#   dropbear_hostkey_sha256=absent-firstboot-generates  → the image must ship
#       NO host key (dropbear generates one on first start; generic builds).
#   dropbear_hostkey_sha256=<sha256>                    → the image must ship
#       exactly that key: regular file, mode 0600, dropbear ssh-rsa format.
# Either way the image and the manifest must agree; a private migration image
# whose key drifted from the pinned hash must never pass.
set -eu

OUT=${OUT:?run via qualify.sh}
QSCRATCH=${QSCRATCH:?run via qualify.sh}
ROOT=$QSCRATCH/rootfs
MAN=$OUT/manifest.env

hk=$(sed -n 's/^dropbear_hostkey_sha256=//p' "$MAN")
[ -n "$hk" ] || { echo "manifest has no dropbear_hostkey_sha256 entry"; exit 1; }

KEY=$ROOT/etc/dropbear/dropbear_rsa_host_key
DSS=$ROOT/etc/dropbear/dropbear_dss_host_key

if [ "$hk" = "absent-firstboot-generates" ]; then
	[ ! -e "$KEY" ] || { echo "unexpected host key shipped while manifest says absent"; exit 1; }
	[ ! -e "$DSS" ] || { echo "unexpected dss host key shipped"; exit 1; }
	echo "host key contract: no host key shipped (first boot generates); manifest agrees"
else
	[ -f "$KEY" ] && [ ! -L "$KEY" ] || { echo "embedded host key missing or a symlink"; exit 1; }
	actual=$(sha256sum "$KEY" | cut -d' ' -f1)
	[ "$actual" = "$hk" ] || { echo "host key sha256 mismatch with manifest"; exit 1; }
	mode=$(ls -l "$KEY" | awk '{print $1}')
	[ "$mode" = "-rw-------" ] || { echo "host key mode is not 600: $mode"; exit 1; }
	magic=$(head -c 11 "$KEY" | od -An -tx1 | tr -d ' \n')
	[ "$magic" = "000000077373682d727361" ] || { echo "host key is not a dropbear ssh-rsa key"; exit 1; }
	[ ! -e "$DSS" ] || { echo "unexpected dss host key shipped"; exit 1; }
	echo "host key contract: embedded RSA key matches manifest sha256, mode 0600, dropbear ssh-rsa format, no dss key"
fi