#!/bin/sh
# Start the manager from the packed image with a synthetic ID, generate its
# certificate on first start, then verify HTTPS using that exact certificate.
# qemu-user uses the host kernel and UID; neither legacy entropy timing nor
# the target privilege drop is demonstrated by this handshake.
set -eu
umask 077
cd "$QSCRATCH/rootfs"
work=$(mktemp -d "$QSCRATCH/100-manager-tls.XXXXXX")
pid=
cleanup() {
	if [ -n "$pid" ]; then
		kill "$pid" 2>/dev/null || true
		wait "$pid" 2>/dev/null || true
	fi
	rm -rf "$work"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
fail() { printf 'packed manager TLS: %s\n' "$1"; tail -n 25 "$work/serve.log" >&2; exit 1; }
mkdir "$work/identity" "$work/state"
printf '0123456789abcdef0123456789abcdef\n' > "$work/identity/device-id"
name=manager-qualify.example
qemu-mips-static -L "$QSCRATCH/rootfs" "$MANAGER_BIN" serve \
	--bind 127.0.0.1 --port 0 --hostname "$name" \
	--identity-dir "$work/identity" --state-dir "$work/state" \
	--log-path "$work/manager.log" --socket "$work/helper.sock" \
	> "$work/serve.log" 2>&1 &
pid=$!
port=
i=0
while [ "$i" -lt 100 ]; do
	port=$(sed -n 's/^serve: https:\/\/127\.0\.0\.1:\([0-9][0-9]*\)\/ version .*/\1/p' "$work/serve.log")
	[ -z "$port" ] || break
	kill -0 "$pid" 2>/dev/null || fail 'manager exited before listening'
	i=$((i + 1))
	sleep 0.1
done
case "$port" in ''|0|*[!0-9]*) fail 'manager did not report its loopback port';; esac
cert=$work/identity/https-cert.pem
[ -s "$cert" ] || fail 'manager did not generate a certificate'
# -ign_eof waits for the response after stdin closes; HTTP requests ask the
# manager to close the connection. timeout bounds both handshake and reply.
printf 'GET /api/session HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n' "$name" > "$work/request"
if ! timeout 10 openssl s_client -quiet -ign_eof -tls1_2 \
	-connect "127.0.0.1:$port" -servername "$name" -verify_hostname "$name" \
	-verify_return_error -CAfile "$cert" \
	< "$work/request" > "$work/reply" 2> "$work/client.log"; then
	tail -n 15 "$work/client.log" >&2
	fail 'TLS handshake with certificate and hostname verification failed'
fi
grep -Eq '^HTTP/1\.[01] [234][0-9][0-9] ' "$work/reply" || fail 'TLS peer did not return an HTTP response'
printf '%s\n' 'packed manager TLS: first-start certificate, pinned TLS 1.2 and HTTP response verified on loopback'
