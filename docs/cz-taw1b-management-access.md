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

## Setting or replacing the web password with the WPS button

Whoever stands at the device can set the web password from the login page. It works on a new device and on one whose password is lost. No session, old password, SSH key or USB stick is needed. The device must be reachable over HTTPS. Releases after v2.2.7. **Not yet tested on real hardware.**

1. On the login page click **Forgot password?** (a device without an owner shows the form at once). Type the new password twice and click **Continue**.
2. The middle LED blinks purple. Hold **WPS** for about 2 s, until the LED flashes blue, and let go. You have 2 minutes.
3. Two green blinks: the press counted. A long red pulse: it did not. The page shows the result a second or two later.
4. Sign in with the new password. On a new USB install this is the step that keeps v2: the page shows the time left, and the password alone does not stop [the one-hour trial](cz-taw1b-trial-gate.md#the-trial-of-a-factory-install).

If no browser reaches the device, hold Reset + WPS + Check for 10 s to go to [the other firmware side](../README.md#the-other-firmware-side). That gesture never confirms a waiting request.

Only the web password changes, and all sessions end. Network, MQTT, collector settings, root SSH keys, the recovery credential and the HTTPS certificate stay.

What the page may tell you:

| Message | Meaning |
| --- | --- |
| Someone else is setting a new password | Another browser made the waiting request. If that is not you, **do not press WPS**. |
| The last request has just ended. Try again in … | No new request is taken for 30 s after one ends, so that a late press cannot confirm somebody else's. |
| An SSH key change is waiting for WPS | Confirm it or let it run out first. One press can only ever mean one thing. |
| WPS was pressed too early | The hold had already begun when the request was made. Ask again, wait for purple, then press. |
| The device restarted | The request was forgotten. Try the new password; if it does not work, ask again. |

### Somebody else keeps asking

Anybody who can reach port 8443 can open a request, and only one can wait at a time. They gain nothing without the press, but they can keep you from making your own request. Then:

1. Do not press WPS while the LED blinks purple for a request you did not make.
2. Keep the other device off the network: turn off Wi-Fi clients, or connect only your computer and the device to one router or cable.
3. Restart the device by its power supply. That clears the waiting request. Make yours first.
4. With an owner SSH key, `ghm-enroll --confirm-replace` (below) needs no request at all.

### Check who you are talking to

On a new or untrusted network, compare the certificate fingerprint first (above). Somebody who intercepts the connection could replace the password you type with one of their own, and your press would confirm theirs. If your new password does not work afterwards, assume that happened: go to a trusted network and set it again.

## Setting or replacing the web password over SSH

From an owner SSH session, `ghm-enroll` sets the console password without a USB bundle:

```sh
ssh -t root@<device> ghm-enroll                     # first enrollment
ssh -t root@<device> ghm-enroll --confirm-replace   # lost or changed password
```

`-t` matters: it gives the command a terminal so the password is read with echo off (asked twice). Without a terminal, the first line of stdin is the password (`printf '%s\n' "$PW" | ssh root@<device> ghm-enroll`). It must be 12–128 bytes. The script runs the manager's `enroll` verb as the `ghmmanager` service account and never puts the password on a command line or in the log. Replacing the password signs out every session and keeps the hostname. It does not touch SSH access or the HTTPS certificate. Details: [m2-manager.md](m2-manager.md), "Replacing a credential locally".

## Lost both the web password and SSH

Use the [WPS button](#setting-or-replacing-the-web-password-with-the-wps-button), then add a root key under **Access → Root SSH**.

**The USB route below does not work on a deployed device today.** Releases up to v2.2.5 refuse every USB bundle ([#99](https://github.com/pando85/GoHeishaMon/issues/99)). Later ones start the import, but the manager still refuses `intent=re-enrol` on a device that has an owner (`factory-reset-required`, [m3-config-recovery](m3-config-recovery.md)), so the result is a long red pulse and nothing changes. The factory reset it asks for needs the web password or SSH. The intended procedure is kept below for reference.

Only someone at the device can do this, and it replaces the owner credential:

1. Find the device ID: the Status page's **Device ID**, the `device=` line of the recovery handout from the last USB enrollment, or the Access page's recovery steps (filled in while signed in).
2. Put `goheishamon-bundle.txt` at the root of a FAT32 stick, which must be writable (the new handout is written back to it):

   ```text
   ghm-bundle v=2
   intent=re-enrol
   confirm_wipe=yes
   device=<device id>
   admin_password=<12 to 128 bytes>
   ```

3. Insert it and hold **WPS + Reset** for at least 10 seconds, until the middle LED flashes blue, then release. Steady amber means it is working; two green blinks mean the import succeeded; three amber blinks mean nothing was applied; a long red pulse is a refusal (wrong device ID, a read-only stick, a malformed bundle).
4. Sign in with the new password. Root SSH keys are not restored by a bundle (`ssh_key=` there grants no root access): add one under **Access → Root SSH** and confirm it with a short WPS press on the device.
5. Keep `goheishamon-recovery.txt` from the stick, and treat it and the bundle as secrets.

A shorter WPS hold confirms a waiting password or SSH key request and does nothing otherwise. A WPS-only hold of five seconds or more is refused in this build and writes no witness; it does not start the recovery access point.

`goheishamon-manager identity` and `cert-export` read the existing key pair and certificate; they do not wait for the entropy seed, so they answer at once on a device whose identity already exists.

## Hostname changes and renewal

A DNS alias or changed address does not change the certificate. Keep the existing hostname while it remains valid. Before an intentional certificate or hostname change, keep a separate authenticated owner channel available, export and verify the replacement certificate over that channel, and confirm the new SAN, fingerprint, and trust before relying on the browser again. Remove the old trust entry after validation. If the browser reports a changed certificate unexpectedly, stop and verify the device out of band. Seamless renewal and platform-specific browser trust behavior are not yet qualified on the board.

## Cutover evidence still required

The factory check verifies the firewall service is disabled and parses the inactive fallback policy with the image's UCI binary; this does not execute the board's live firewall. Before committing the firmware trial, verify on the unit that the filter chains are empty (legacy-equivalent), that SSH and trusted HTTPS are reachable on the intended paths, and that the collector's outbound MQTT connection establishes. Verify desktop and mobile browsers without warning bypass. Leave the firmware trial uncommitted if the only owner path stops working.
