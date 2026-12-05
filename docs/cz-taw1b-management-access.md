# CZ-TAW1B management access and browser trust

The v2 factory image uses an IPv4 listener on TCP 8443. It listens on all local IPv4 addresses so DHCP and a network rollback do not require changing the listener address. **The firewall service ships disabled** (owner decision 2026-12-04): the board boots with empty ACCEPT chains, exactly matching the proven legacy 1.2.0 runtime. The earlier hardened ruleset (wlan/lan zone `input REJECT`) broke outbound-initiated connections on this kernel — conntrack state matching never engaged, so MQTT broker SYN-ACKs were rejected and the collector could never connect (Attempt 6 diagnosis). The hardened policy remains shipped at `/etc/config/firewall` as an **inactive fallback** that can be enabled manually; the factory check verifies it stays disabled and still parses. The appliance does not forward traffic or ship automatic UPnP/NAT-PMP port forwarding.

With no device firewall, **the network boundary is the protection**: keep the appliance on the trusted IoT LAN, restrict access at the upstream router/firewall, and use trusted LANs or a routed admin VPN for management. A routed admin VPN must arrive through the intended networks. Never port-forward TCP 22 or 8443 from the internet; do not connect either management interface directly to an untrusted network. Recovery AP stays disabled. Do not copy the legacy firewall configuration into the v2 preseed.

## Establish browser trust before entering credentials

1. Obtain the device's **public** certificate through the physical recovery handout or `goheishamon-manager cert-export --to DIR` over an already trusted owner SSH session. For SSH, verify the device's SSH host key through a separate trusted channel before trusting anything downloaded. Copy only `goheishamon-device-cert.pem`, never the private key.
2. Compare the SHA-256 fingerprint with the one from the trusted handout or `goheishamon-manager identity`. Inspect the names and validity period locally:

   ```sh
   openssl x509 -in goheishamon-device-cert.pem -noout \
     -fingerprint -sha256 -ext subjectAltName -dates
   ```

3. Install that device-specific certificate into the intended admin browser or device trust store, preferably limited to a dedicated management profile. Where the platform requires system-wide trust, treat the certificate as a CA trusted on that admin device. Do not share it between appliances or install it on unmanaged clients. If the browser does not support this certificate as a trust anchor, use an already trusted owner channel instead; do not override the warning.
4. Open `https://<name-listed-in-the-SAN>:8443/`. Use an address only if it is listed as an IP SAN. Verify the browser connects without warnings before signing in. Check both the intended LAN and VPN paths independently. A certificate error is a stop condition, not an instruction to bypass validation.

## Setting or replacing the web password over SSH

From an owner SSH session, `ghm-enroll` sets the console password without a USB bundle:

```sh
ssh -t root@<device> ghm-enroll                     # first enrollment
ssh -t root@<device> ghm-enroll --confirm-replace   # lost or changed password
```

`-t` matters: it gives the command a terminal so the password is read with echo off (asked twice). Without a terminal, the first line of stdin is the password (`printf '%s\n' "$PW" | ssh root@<device> ghm-enroll`). It must be 12–128 bytes. The script runs the manager's `enroll` verb as the `ghmmanager` service account and never puts the password on a command line or in the log. Replacing the password signs out every session and keeps the hostname. It does not touch SSH access or the HTTPS certificate. Details: [m2-manager.md](m2-manager.md), "Replacing a credential locally".

## Hostname changes and renewal

A DNS alias or changed address does not change the certificate. Keep the existing hostname while it remains valid. Before an intentional certificate or hostname change, keep a separate authenticated owner channel available, export and verify the replacement certificate over that channel, and confirm the new SAN, fingerprint, and trust before relying on the browser again. Remove the old trust entry after validation. If the browser reports a changed certificate unexpectedly, stop and verify the device out of band. Seamless renewal and platform-specific browser trust behavior are not yet qualified on the board.

## Cutover evidence still required

The factory check verifies the firewall service is disabled and parses the inactive fallback policy with the image's UCI binary; this does not execute the board's live firewall. Before committing the firmware trial, verify on the unit that the filter chains are empty (legacy-equivalent), that SSH and trusted HTTPS are reachable on the intended paths, and that the collector's outbound MQTT connection establishes. Verify desktop and mobile browsers without warning bypass. Leave the firmware trial uncommitted if the only owner path stops working.
