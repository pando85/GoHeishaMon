#!/bin/sh
# check 102: root SSH key changes are confirmed on the device (v2.1.1).
#
# The web console can only propose a key. The key file changes when the root button daemon sees
# the WPS confirm gesture and runs `goheishamon-manager sshkey-confirm`. This check proves the
# image carries both halves and the directory shapes the root verbs insist on:
#   - the button daemon names the manager, the verb and the request it watches;
#   - the manager carries the three root verbs and the two helper operations;
#   - the button daemon runs as root (procd, no user switch), because it is the confirmer;
#   - the manager's run directory is root-owned and not writable by the manager, so the pending
#     request and the report live outside anything uid 423 can change;
#   - /etc/dropbear is root-owned, not a link, in a mode both the verb and the dropbear gate
#     accept, so the first confirmed key can be written at all.
set -eu
umask 077
cd "$QSCRATCH/rootfs"
fail() { printf 'ssh key confirm: %s\n' "$1"; exit 1; }

[ -f "$BUTTONS_BIN" ] || fail "$BUTTONS_BIN is missing"
[ -f "$MANAGER_BIN" ] || fail "$MANAGER_BIN is missing"

for s in /usr/bin/goheishamon-manager sshkey-confirm --press-ms /var/run/goheishamon-manager sshkey-request; do
	strings -a "$BUTTONS_BIN" | grep -qF -- "$s" || fail "the button daemon does not carry '$s'"
done
for s in sshkey-request sshkey-report sshkey-confirm ssh-key-request ssh-key-report /etc/dropbear/authorized_keys; do
	strings -a "$MANAGER_BIN" | grep -qF -- "$s" || fail "the manager does not carry '$s'"
done

# The confirmer must be root: procd starts it with no user parameter.
if sed 's/#.*$//' etc/init.d/goheishamon-buttons | grep -q 'procd_set_param user'; then
	fail 'the button daemon is started as a non-root user, so it cannot confirm a key change'
fi

# The run directory: root-owned, never group- or world-writable.
mode=$(sed -n 's/^SOCKDIR_MODE=//p' etc/init.d/goheishamon-manager | head -1)
case "$mode" in
	700|710|750|755) ;;
	*) fail "the manager run directory mode '$mode' would let someone other than root write the request" ;;
esac
grep -q 'ensure_leaf_dir "$SOCK_DIR" "root:' etc/init.d/goheishamon-manager ||
	fail 'the manager run directory is not created root-owned'

# /etc/dropbear in the image.
line=$(unsquashfs -ll "$OUT/rootfs-squashfs.bin" etc/dropbear | awk '$NF == "squashfs-root/etc/dropbear" { print $1, $2 }')
[ -n "$line" ] || fail '/etc/dropbear is not in the image'
# shellcheck disable=SC2086  # mode and owner, split on purpose
set -- $line
case "$1" in
	drwx------|drwxr-x---|drwxr-xr-x|drwx--x--x) ;;
	*) fail "/etc/dropbear has mode '$1', which the key verb and the dropbear gate refuse" ;;
esac
[ "$2" = root/root ] || fail "/etc/dropbear is owned by $2"

echo 'ssh key confirm: button daemon and root verbs present; request and key directories root-only'
