#!/bin/sh
# check 101: the image says what it is, and every binary that reports a version agrees.
#
# One release version (manifest.env release_version) must be:
#   - /etc/gh/base-version  (read by the manager and by root's activation policy)
#   - /etc/gh/app-version   (what /api/status reports for the collector)
#   - the version compiled into the manager (asked under qemu-user)
#   - the version compiled into the collector (asked under qemu-user, --version)
# and the pieces that make the status page truthful must be wired: the file log the manager
# tails, and the one compiled-in model id root and the manager both compare manifests against.
# The counter floors (manifest.env base_counter, app_counter_floor) are in the image exactly
# when the build was given them: /etc/gh/base-counter and /etc/gh/app-counter-floor, one strict
# decimal line, 0644, and absent otherwise.
set -eu
umask 077
cd "$QSCRATCH/rootfs"
fail() { printf 'version identity: %s\n' "$1"; exit 1; }

want=$(sed -n 's/^release_version=//p' "$OUT/manifest.env" | head -1)
[ -n "$want" ] || fail 'manifest.env has no release_version'
case "$want" in
	*[!0-9A-Za-z.-]*|'') fail "release_version is not a version token: $want" ;;
esac
# A development image must not claim to be a release: the default is "<ledger>-dev".
[ "$want" != "0.0.0-m2" ] || fail 'release_version is the default development build string'

# --- the files -----------------------------------------------------------------
for f in etc/gh/base-version etc/gh/app-version; do
	[ -f "$f" ] && [ ! -L "$f" ] || fail "$f is missing or not a regular file"
	[ "$(wc -l < "$f")" -eq 1 ] || fail "$f is not exactly one line"
	got=$(cat "$f")
	[ "$got" = "$want" ] || fail "$f says '$got', manifest.env says '$want'"
	# world-readable: the manager reads it unprivileged
	mode=$(unsquashfs -ll "$OUT/rootfs-squashfs.bin" "$f" | awk -v p="squashfs-root/$f" '$NF == p { print $1 }')
	case "$mode" in
		-rw-r--r--) ;;
		*) fail "$f has mode '$mode' (the unprivileged manager must be able to read it)" ;;
	esac
done

# --- the counter floors ------------------------------------------------------------
for pair in base_counter:etc/gh/base-counter app_counter_floor:etc/gh/app-counter-floor; do
	key=${pair%%:*}
	f=${pair#*:}
	grep -q "^$key=" "$OUT/manifest.env" || fail "manifest.env does not record $key"
	cwant=$(sed -n "s/^$key=//p" "$OUT/manifest.env" | head -1)
	if [ -z "$cwant" ]; then
		[ ! -e "$f" ] && [ ! -L "$f" ] || fail "$f ships although the build was given no $key"
		continue
	fi
	case "$cwant" in 0* | *[!0-9]*) fail "manifest.env $key is not a strict decimal: $cwant" ;; esac
	[ -f "$f" ] && [ ! -L "$f" ] || fail "$f is missing although the build was given $key=$cwant"
	[ "$(wc -l < "$f")" -eq 1 ] && [ "$(cat "$f")" = "$cwant" ] || fail "$f does not say exactly $cwant"
	mode=$(unsquashfs -ll "$OUT/rootfs-squashfs.bin" "$f" | awk -v p="squashfs-root/$f" '$NF == p { print $1 }')
	[ "$mode" = -rw-r--r-- ] || fail "$f has mode '$mode', not 0644"
done
strings -a "$MANAGER_BIN" | grep -qF '/rom/etc/gh/base-counter' || fail 'the manager does not read /rom/etc/gh/base-counter'
strings -a "$MANAGER_BIN" | grep -qF '/rom/etc/gh/app-counter-floor' || fail 'the manager does not read /rom/etc/gh/app-counter-floor'

# --- the binaries, asked rather than grepped --------------------------------------
command -v qemu-mips-static >/dev/null 2>&1 || fail 'qemu-mips-static is required'
work=$(mktemp -d "$QSCRATCH/101-version.XXXXXX")
trap 'rm -rf "$work"' EXIT
mkdir "$work/identity" "$work/state"
printf '0123456789abcdef0123456789abcdef\n' > "$work/identity/device-id"
out=$(qemu-mips-static -L "$QSCRATCH/rootfs" "$MANAGER_BIN" identity \
	--identity-dir "$work/identity" --state-dir "$work/state" 2>&1) ||
	fail "manager identity command failed: $out"
mgr=$(printf '%s\n' "$out" | sed -n 's/^manager[ =:]*//p' | head -1)
[ "$mgr" = "$want" ] || fail "the manager reports version '$mgr', the image is '$want' (zig build -Dversion not passed?)"

col=$(qemu-mips-static -L "$QSCRATCH/rootfs" "$DAEMON_BIN" --version 2>&1) ||
	fail "the collector failed to answer --version: $col"
[ "$col" = "goheishamon $want" ] || fail "the collector reports '$col', the image is 'goheishamon $want'"

# --- one model id, one base-version path -------------------------------------------
# The manager compares manifests against the compiled-in model id (not the board string
# in /tmp/sysinfo/model) and both it and root read the base version from the image.
strings -a "$MANAGER_BIN" | grep -qF 'cz-taw1b' || fail 'the manager binary does not carry the model id cz-taw1b'
strings -a "$MANAGER_BIN" | grep -qF '/rom/etc/gh/base-version' || fail 'the manager does not read /rom/etc/gh/base-version'
strings -a "$MANAGER_BIN" | grep -qF '/etc/gh/app-version' || fail 'the manager does not read /etc/gh/app-version'

# --- the file log the status page tails ----------------------------------------------
# /etc/init.d/log runs `logread -f -F <log_file> -S <log_size>` for a system section that
# names log_file. The manager's default tail path is /tmp/log/messages.
grep -Eq "^[[:space:]]*option[[:space:]]+log_file[[:space:]]+'?/tmp/log/messages'?[[:space:]]*$" etc/config/system ||
	fail 'etc/config/system does not set log_file /tmp/log/messages'
grep -Eq "^[[:space:]]*option[[:space:]]+log_size[[:space:]]+'?64'?[[:space:]]*$" etc/config/system ||
	fail 'etc/config/system does not set log_size 64'
grep -q "'log_file:string'" etc/init.d/log || fail 'etc/init.d/log does not read log_file'
grep -q -- '-F "\$log_file"' etc/init.d/log || fail 'etc/init.d/log does not hand log_file to logread -F'
[ -x sbin/logread ] || fail 'sbin/logread is not in the image'
strings -a sbin/logread | grep -qxF 'ufcs:l:r:F:p:S:P:h:' || fail 'the shipped logread has no -F/-S options'
# etc/config/system is the factory overlay's, byte for byte
repo_hash=$(git -C "$REPO" show HEAD:factory/overlay/etc/config/system | sha256sum | cut -d' ' -f1)
image_hash=$(sha256sum etc/config/system | cut -d' ' -f1)
[ "$repo_hash" = "$image_hash" ] || fail 'etc/config/system differs from HEAD:factory/overlay'

printf '%s\n' "version identity: base-version, app-version, manager and collector all report $want; model id and base-version path compiled in; file log wired to /tmp/log/messages"
