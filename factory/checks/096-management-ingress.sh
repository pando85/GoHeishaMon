#!/bin/sh
# Validate the shipped policy using the image's UCI parser, not the host's.
# This does not install rules in the host kernel or qualify live netifd/fw3.
set -eu
ROOT=$QSCRATCH/rootfs
fail() { echo "$*"; exit 1; }
# Owner decision 2026-12-04: ship no active firewall, matching the proven legacy
# runtime (empty ACCEPT chains). The hardened policy remains shipped as an
# inactive fallback; the service must stay disabled so outbound-initiated
# connections (MQTT) are never state-filtered on this kernel.
for entry in "$ROOT"/etc/rc.d/*firewall*; do
    [ ! -e "$entry" ] && [ ! -L "$entry" ] || fail "firewall service is enabled: $entry"
done
# The hotplug hook must be inert: the vendor enabled() is unreliable and
# `fw3 -q network` succeeds on the fallback config, which silently reloaded
# rules on ifup in Attempt 7 even with the rc.d link removed.
if grep -v '^[[:space:]]*#' "$ROOT/etc/hotplug.d/iface/20-firewall" | grep -q 'fw3'; then
    fail 'hotplug firewall hook still invokes fw3'
fi
for path in etc/rc.d/S95miniupnpd etc/init.d/miniupnpd etc/hotplug.d/iface/50-miniupnpd etc/uci-defaults/99-miniupnpd usr/sbin/miniupnpd; do
    [ ! -e "$ROOT/$path" ] && [ ! -L "$ROOT/$path" ] || fail "automatic port forwarding remains: $path"
done
policy=$(qemu-mips-static -L "$ROOT" "$ROOT/sbin/uci" -c "$ROOT/etc/config" show firewall 2>"$QSCRATCH/096-uci.err") || fail 'packaged UCI could not parse the firewall policy'
printf '%s\n' "$policy" | awk '
    BEGIN { FS="=" }
    function expect(k, v) {
        if (!(k in seen) || seen[k] != v) {
            print "unexpected firewall value for " k
            bad = 1
        }
        delete seen[k]
    }
    NF != 2 || $1 in seen { bad = 1; next }
    { seen[$1] = $2 }
    END {
        d = "firewall.@defaults[0]"
        expect(d, "defaults")
        expect(d ".syn_flood", "1")
        expect(d ".input", "REJECT")
        expect(d ".output", "ACCEPT")
        expect(d ".forward", "REJECT")
        for (i = 0; i < 2; i++) {
            name = i == 0 ? "lan" : "wlan"
            area = i == 0 ? "wired LAN" : "Wi-Fi station"
            z = "firewall.@zone[" i "]"
            expect(z, "zone")
            expect(z ".name", name)
            expect(z ".network", name)
            expect(z ".input", "REJECT")
            expect(z ".output", "ACCEPT")
            expect(z ".forward", "REJECT")
            for (j = 0; j < 2; j++) {
                r = "firewall.@rule[" (2*i+j) "]"
                expect(r, "rule")
                expect(r ".name", "Owner " (j == 0 ? "SSH" : "HTTPS") " on " area)
                expect(r ".src", name)
                expect(r ".proto", "tcp")
                expect(r ".dest_port", j == 0 ? "22" : "8443")
                expect(r ".target", "ACCEPT")
                if (j == 1) expect(r ".family", "ipv4")
            }
            r = "firewall.@rule[" (4+i) "]"
            expect(r, "rule")
            expect(r ".name", (i == 0 ? "Wired" : "Wi-Fi") " DHCP renewal")
            expect(r ".src", name)
            expect(r ".family", "ipv4")
            expect(r ".proto", "udp")
            expect(r ".src_port", "67")
            expect(r ".dest_port", "68")
            expect(r ".target", "ACCEPT")
            r = "firewall.@rule[" (6+i) "]"
            expect(r, "rule")
            expect(r ".name", "Allow Ping on " area)
            expect(r ".src", name)
            expect(r ".family", "ipv4")
            expect(r ".proto", "icmp")
            expect(r ".icmp_type", "echo-request")
            expect(r ".limit", "100/sec")
            expect(r ".target", "ACCEPT")
        }
        r = "firewall.@rule[8]"
        expect(r, "rule")
        expect(r ".name", "IPv6 control traffic")
        expect(r ".src", "*")
        expect(r ".family", "ipv6")
        expect(r ".proto", "icmp")
        expect(r ".icmp_type", "destination-unreachable packet-too-big time-exceeded bad-header unknown-header-type router-advertisement neighbour-solicitation neighbour-advertisement")
        expect(r ".limit", "1000/sec")
        expect(r ".target", "ACCEPT")
        for (k in seen) { print "unexpected firewall entry: " k; bad = 1 }
        exit bad
    }
' || fail 'factory management ingress policy failed'
echo 'Firewall service disabled (legacy-equivalent empty ACCEPT chains); inactive fallback policy parses: only lan/wlan management, DHCP and IPv6 control exceptions; no forwarding or UPnP entry points'
