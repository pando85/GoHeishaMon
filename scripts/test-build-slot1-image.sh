#!/usr/bin/env bash
# scripts/test-build-slot1-image.sh — argument and input validation tests for
# build-slot1-image.sh. Synthetic fixtures only; no factory build, no device, no
# private material. The build itself is exercised by the release qualification and by
# an operator run (docs/cz-taw1b-base-update.md).
set -u

SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)
TOOL="$SCRIPT_DIR/build-slot1-image.sh"
SEED="$SCRIPT_DIR/seed-hostname.sh"

SCRATCH=$(mktemp -d "${TMPDIR:-/tmp}/slot1-test.XXXXXX")
trap 'rm -rf "$SCRATCH"' EXIT

pass=0
fail=0
ok() { pass=$((pass + 1)); printf 'ok   %s\n' "$1"; }
bad() { fail=$((fail + 1)); printf 'FAIL %s\n' "$1"; }

SHA=$(printf '%064d' 0 | tr 0 a)

# expect_fail <name> <message fragment> <command...>: exits non-zero and says why.
expect_fail() {
	_name=$1; _frag=$2; shift 2
	if "$@" >"$SCRATCH/out" 2>&1; then
		bad "$_name (accepted)"
	elif grep -qF -- "$_frag" "$SCRATCH/out"; then
		ok "$_name"
	else
		bad "$_name (wrong reason: $(head -1 "$SCRATCH/out"))"
	fi
}

# --- fixtures ----------------------------------------------------------------
BOOTARGS='board=CUS531 console=ttyS0,115200 mtdparts=spi0.0:256k(u-boot)ro,64k(u-boot-env),6464k(rootfs1),6464k(rootfs),64k(apl),64k(config),1472k(kernel1),1472k(kernel2),64k(art) rootfstype=squashfs,jffs2 noinitrd'

make_staging() { # make_staging DIR
	_d=$1
	mkdir -p "$_d/etc/gh" "$_d/etc/config" "$_d/etc/dropbear"
	printf 'bootcmd=bootm 0x9fE80000\nbootargs=%s\n' "$BOOTARGS" >"$_d/etc/gh/trial-revert-env"
	printf 'trial' >"$_d/etc/gh/trial-state"
	printf '600' >"$_d/etc/gh/trial-window"
	printf 'config interface lan\n' >"$_d/etc/config/network"
	printf 'config wifi-device radio0\n' >"$_d/etc/config/wireless"
	printf 'ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAAB test@example.invalid\n' >"$_d/etc/dropbear/authorized_keys"
	printf 'Readonly = true\nEnableCommand = false\n' >"$_d/etc/config/goheishamon.toml"
	sh "$SEED" --staging "$_d" --hostname testhost >/dev/null
	find "$_d" -type f -exec chmod 600 {} +
	chmod 700 "$_d"
}
make_key() { # make_key FILE
	printf '\000\000\000\007ssh-rsa' >"$1"
	head -c 700 /dev/zero >>"$1"
	chmod 600 "$1"
}

ST="$SCRATCH/staging"
KEY="$SCRATCH/host-key"
make_staging "$ST"
make_key "$KEY"
GOOD=(--staging "$ST" --host-key "$KEY" --out "$SCRATCH/out-dir" --version 2.1.2 --expect-rootfs-sha256 "$SHA")

# --- syntax ------------------------------------------------------------------
if bash -n "$TOOL"; then ok "bash -n"; else bad "bash -n"; fi

# --- argument validation ---------------------------------------------------------
expect_fail "no arguments" "--staging is required" bash "$TOOL"
expect_fail "unknown argument" "unknown argument: --bogus" bash "$TOOL" --bogus
expect_fail "missing value" "--out needs a value" bash "$TOOL" --out
expect_fail "missing host key" "--host-key is required" bash "$TOOL" --staging "$ST"
expect_fail "missing out" "--out is required" bash "$TOOL" --staging "$ST" --host-key "$KEY"
expect_fail "missing version" "--version is required" bash "$TOOL" --staging "$ST" --host-key "$KEY" --out "$SCRATCH/o"
expect_fail "missing rootfs hash" "--expect-rootfs-sha256 is required" \
	bash "$TOOL" --staging "$ST" --host-key "$KEY" --out "$SCRATCH/o" --version 2.1.2
expect_fail "bad version" "--version must look like" bash "$TOOL" "${GOOD[@]}" --version 2.1
expect_fail "bad version chars" "--version must look like" bash "$TOOL" "${GOOD[@]}" --version '2.1.2;rm'
expect_fail "bad rootfs hash" "64 lowercase hex" bash "$TOOL" "${GOOD[@]}" --expect-rootfs-sha256 abc
expect_fail "bad kernel hash" "64 lowercase hex" bash "$TOOL" "${GOOD[@]}" --expect-kernel-sha256 ZZ
expect_fail "bad min free" "--min-free-mb must be a whole number" bash "$TOOL" "${GOOD[@]}" --min-free-mb lots

# --- staging validation ------------------------------------------------------------
expect_fail "staging missing" "not a real directory" bash "$TOOL" "${GOOD[@]}" --staging "$SCRATCH/nope"

T="$SCRATCH/s-extra"; cp -a "$ST" "$T"; printf x >"$T/etc/shadow"; chmod 600 "$T/etc/shadow"
expect_fail "extra file refused" "must hold exactly the 8 required files" bash "$TOOL" "${GOOD[@]}" --staging "$T"

T="$SCRATCH/s-tls"; cp -a "$ST" "$T"; mkdir -p "$T/etc/gh/mqtt-tls/a"; printf x >"$T/etc/gh/mqtt-tls/a/ca.pem"; chmod 600 "$T/etc/gh/mqtt-tls/a/ca.pem"
if bash "$TOOL" "${GOOD[@]}" --staging "$T" --check-inputs >"$SCRATCH/out" 2>&1 && grep -q '9 files' "$SCRATCH/out"; then
	ok "optional MQTT TLS file accepted"
else
	bad "optional MQTT TLS file accepted ($(head -1 "$SCRATCH/out"))"
fi

T="$SCRATCH/s-missing"; cp -a "$ST" "$T"; rm "$T/etc/config/wireless"
expect_fail "missing file refused" "must hold exactly the 8 required files" bash "$TOOL" "${GOOD[@]}" --staging "$T"

T="$SCRATCH/s-mode"; cp -a "$ST" "$T"; chmod 644 "$T/etc/config/network"
expect_fail "file mode refused" "must be mode 0600: etc/config/network" bash "$TOOL" "${GOOD[@]}" --staging "$T"

T="$SCRATCH/s-dir"; cp -a "$ST" "$T"; chmod 755 "$T"
expect_fail "directory mode refused" "must not be accessible to group or others" bash "$TOOL" "${GOOD[@]}" --staging "$T"

T="$SCRATCH/s-link"; cp -a "$ST" "$T"; rm "$T/etc/config/network"; ln -s /etc/hostname "$T/etc/config/network"
expect_fail "symlink refused" "symlinks or special files" bash "$TOOL" "${GOOD[@]}" --staging "$T"

T="$SCRATCH/s-state"; cp -a "$ST" "$T"; printf committed >"$T/etc/gh/trial-state"
expect_fail "trial-state must be trial" "must be exactly 'trial'" bash "$TOOL" "${GOOD[@]}" --staging "$T"

T="$SCRATCH/s-window"; cp -a "$ST" "$T"; printf 5 >"$T/etc/gh/trial-window"
expect_fail "trial-window range" "between 60 and 86400" bash "$TOOL" "${GOOD[@]}" --staging "$T"

T="$SCRATCH/s-env"; cp -a "$ST" "$T"; printf 'bootcmd=bootm 0x1\nbootargs=x\n' >"$T/etc/gh/trial-revert-env"
expect_fail "revert env validated" "not a valid captured revert environment" bash "$TOOL" "${GOOD[@]}" --staging "$T"

T="$SCRATCH/s-sys"; cp -a "$ST" "$T"; printf '\n# edited\n' >>"$T/etc/config/system"
expect_fail "system must come from seed-hostname.sh" "differs from the output of scripts/seed-hostname.sh" \
	bash "$TOOL" "${GOOD[@]}" --staging "$T"

T="$SCRATCH/s-toml"; cp -a "$ST" "$T"; printf 'not = [valid\n' >"$T/etc/config/goheishamon.toml"
if python3 -c 'import tomllib' 2>/dev/null; then
	expect_fail "unparsable TOML refused" "does not parse as TOML" bash "$TOOL" "${GOOD[@]}" --staging "$T"
fi

# --- host key validation ---------------------------------------------------------------
chmod 644 "$KEY"
expect_fail "host key mode" "--host-key must be mode 0600" bash "$TOOL" "${GOOD[@]}" --check-inputs
chmod 600 "$KEY"
printf 'not a key' >"$SCRATCH/bad-key"; chmod 600 "$SCRATCH/bad-key"
expect_fail "host key format" "not a dropbear-format ssh-rsa private key" bash "$TOOL" "${GOOD[@]}" --host-key "$SCRATCH/bad-key" --check-inputs
expect_fail "host key missing" "non-empty regular file" bash "$TOOL" "${GOOD[@]}" --host-key "$SCRATCH/none" --check-inputs

# --- happy path of the input checks; non-owner settings only warn --------------------------
if bash "$TOOL" "${GOOD[@]}" --check-inputs >"$SCRATCH/out" 2>&1 && grep -q 'inputs OK' "$SCRATCH/out"; then
	ok "valid inputs accepted"
else
	bad "valid inputs accepted ($(head -1 "$SCRATCH/out"))"
fi
if [ -e "$SCRATCH/out-dir" ]; then bad "--check-inputs created the output directory"; else ok "--check-inputs writes nothing"; fi

T="$SCRATCH/s-rw"; cp -a "$ST" "$T"; printf 'Readonly = false\nEnableCommand = true\n' >"$T/etc/config/goheishamon.toml"
if python3 -c 'import tomllib' 2>/dev/null; then
	if bash "$TOOL" "${GOOD[@]}" --staging "$T" --check-inputs >"$SCRATCH/out" 2>&1 && grep -q 'WARNING' "$SCRATCH/out"; then
		ok "writable TOML only warns"
	else
		bad "writable TOML only warns"
	fi
fi

# --- the build stage refuses to start outside a prepared environment ---------------------------
expect_fail "FACTORY_WORK required" "FACTORY_WORK is required" env -u FACTORY_WORK bash "$TOOL" "${GOOD[@]}"
expect_fail "unknown tag refused" "not found in" env FACTORY_WORK="$SCRATCH" bash "$TOOL" "${GOOD[@]}" --version 9.9.9

printf '\n%d passed, %d failed\n' "$pass" "$fail"
[ "$fail" -eq 0 ]
