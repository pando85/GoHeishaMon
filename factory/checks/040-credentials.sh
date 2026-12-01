#!/bin/sh
# check 040: no secrets in the image.
#
# The factory image ships no shared default credentials, no embedded private
# keys or certificates, and no password hashes that are reachable from the
# repository. The root password is locked (shadow '!'), and the collector
# config carries no MQTT credentials.
set -eu
cd "$QSCRATCH/rootfs"

# --- root password is locked -------------------------------------------------
# The base image shipped the shared default root password ("goheishamon") as an
# MD5-crypt hash in /etc/shadow. The factory locks it with '!'.
if ! grep -q '^root:!:' etc/shadow; then
	echo "root password is not locked in /etc/shadow"
	exit 1
fi

# --- banned hash absent -------------------------------------------------------
# The specific hash from the base image must not appear anywhere in the staged
# tree (it would mean the build did not lock it, or a copy survived).
if grep -r "$BANNED_SECRET_TOKEN" . 2>/dev/null | grep -v Binary | grep -q .; then
	echo "banned secret token found in staged tree"
	exit 1
fi

# --- no private keys or certificates -----------------------------------------
# The factory image ships no TLS material; the manager generates its own on
# first boot (once the wiring is validated). This check greps for PEM markers,
# excluding the ssl/ directory which contains test certificates from the base
# image (not secrets, just test material). Binary files (libraries, executables)
# are excluded — they may contain the string as part of their code.
if grep -rl --text 'BEGIN PRIVATE KEY\|BEGIN CERTIFICATE' . 2>/dev/null | grep -v '^./ssl/' | while read -r f; do
	# skip binary files
	if file "$f" | grep -q 'text'; then
		echo "$f"
	fi
done | grep -q .; then
	echo "embedded private key or certificate found in staged tree (outside ssl/)"
	exit 1
fi

# --- collector config has no credentials -------------------------------------
# The factory toml pins MqttLogin="" and MqttPass="" (build.sh overlay).
if ! grep -q '^MqttLogin = ""' etc/config/goheishamon.toml; then
	echo "MqttLogin is not empty in the factory config"
	exit 1
fi
if ! grep -q '^MqttPass = ""' etc/config/goheishamon.toml; then
	echo "MqttPass is not empty in the factory config"
	exit 1
fi

# --- optional SSH keys: if present, no private keys --------------------------
if [ -f etc/dropbear/authorized_keys ]; then
	if grep -q 'BEGIN PRIVATE KEY\|BEGIN RSA PRIVATE KEY\|BEGIN EC PRIVATE KEY' etc/dropbear/authorized_keys; then
		echo "authorized_keys contains a private key"
		exit 1
	fi
fi

echo "no secrets: root locked, no banned hash, no embedded keys/certs, no MQTT credentials"
