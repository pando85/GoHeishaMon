# GoHeishaMon — CZ-TAW1 / CZ-TAW1B

Local control and monitoring for Panasonic Aquarea heat pumps: replaces the Aquarea
Cloud connection with MQTT telemetry and a local HTTPS management console.
All MQTT topics stay compatible with the [HeishaMon project](https://github.com/Egyras/HeishaMon/blob/master/MQTT-Topics.md).

- **v2 (Zig)** — firmware for the **CZ-TAW1B** only: collector, HTTPS manager,
  supervised button/USB recovery, signed app updates. The newest stable release is
  on the [Releases page](https://github.com/pando85/GoHeishaMon/releases/latest).
- **1.2.0 (Go)** — legacy firmware for CZ-TAW1/CZ-TAW1B, and the collector for
  alternative hardware (Raspberry Pi &c.).

## Start here: choose your path

| You have | Do this |
| --- | --- |
| **Stock Panasonic firmware** on a CZ-TAW1B | [Install from the factory image](#install-from-the-factory-image-stock--v2) over USB. |
| **GoHeishaMon 1.2.0** on a CZ-TAW1B | [Migrate to v2](#migrate-from-120-to-v2-one-time-flash) over SSH, with an automatic-revert trial boot. This is only for devices already on 1.2.0. |
| **GoHeishaMon v2** | [Update a device already on v2](#update-a-device-already-on-v2) in the console's **Update** page, for both app and base updates. |
| **Other hardware** (Raspberry Pi, router, …) | Use the [1.2.0 Go collector](https://github.com/pando85/GoHeishaMon/releases/tag/1.2.0) with a serial interface: see [alternative hardware](#alternative-hardware). |

Design, gates and qualification status: [release plan](docs/cz-taw1b-v2-release.md).

## Install from the factory image (stock → v2)

This is the install path for a stock CZ-TAW1B. Note: the direct USB install has not yet been
confirmed on hardware, and neither has the one-hour trial below. Keep your vendor
firmware files and [report the result in an issue](https://github.com/pando85/GoHeishaMon/issues).
Details: [cz-taw1b-stock-install.md](docs/cz-taw1b-stock-install.md).

1. From the [latest release](https://github.com/pando85/GoHeishaMon/releases/latest) download
   `openwrt-ar71xx-generic-cus531-16M-kernel.bin`,
   `openwrt-ar71xx-generic-cus531-16M-rootfs-squashfs.bin` and `SHA256SUMS`, then run
   `sha256sum --strict --check --ignore-missing SHA256SUMS`.
2. Copy **only the two image files** to the root of a clean FAT32 stick.
3. Insert the stick and hold **Reset + WPS + Check** together for more than 10 s, until the
   middle LED starts cycling. The install takes about 3 minutes and the device reboots; then
   remove the stick.
4. **Enrol.** If the device is wired, open `https://<device>:8443/`, type a password and hold
   **WPS** when the page asks ([how](#set-or-replace-the-web-password-with-the-wps-button);
   releases after v2.2.7). The image has no Wi-Fi and no SSH key, so without a cable use a second stick holding
   `goheishamon-bundle.txt`:

   ```text
   ghm-bundle v=3
   intent=enrol
   admin_password=<12 to 128 characters>
   network_ssid=<your Wi-Fi name>
   network_psk=<your Wi-Fi passphrase>
   ```

   Leave the two network lines out if the device is wired. Once v2 has booted (allow a few
   minutes the first time), insert it, hold **WPS + Reset** for
   at least 10 s and release at the blue flash. Two green blinks mean it worked, a long red
   pulse means it was refused. **Releases up to v2.2.5 always refuse it**
   ([#99](https://github.com/pando85/GoHeishaMon/issues/99)): install a later release. Then open `https://<device>:8443/` and trust the
   device certificate as described in [first boot](#first-boot-enrollment-and-access).
5. **Sign in to the console within one hour of the first boot.** The first sign-in keeps v2. If
   nobody signs in, the device goes back to Panasonic by itself, and you can install again over
   USB. The sign-in page shows the time left. Setting the password (with WPS or a USB bundle) or an
   SSH login is not enough: you must sign in on the web page. After a restart or a power cut the hour starts again. (Releases after
   v2.2.7. Older ones stay on v2 whatever happens.)
6. Set your broker on the console's **MQTT** page and check that telemetry arrives.

## Update a device already on v2

Every release's notes have a **How to update** table. Open `https://<device>:8443/` and go to
**Update**. App and base updates are both done there (base updates since v2.2.0). Download the
files the notes list, check them with `sha256sum --strict --check --ignore-missing SHA256SUMS`,
and upload them.

**App update** (`goheishamon-mips-linux-softfloat`, `manifest-stable.json` and its `.sig`). Press
**Approve and activate**. Settings, credentials and the device identity stay in place. The device
verifies the signature, model and a strictly increasing release counter before it writes anything.
The new collector is kept only if it proves healthy; otherwise the immutable factory collector
comes back, with no network needed. **Restore factory application** does the same on demand.

**Base update** (`goheishamon-base-cz-taw1b-rootfs.squashfs`, `manifest-base-stable.json` and its
`.sig`). The device writes its inactive slot and restarts into it on trial, with the same
certificate and password, and shows a countdown. Press **Commit this base** before it ends, or it
goes back to the previous slot by itself. On a device migrated from 1.2.0, the first time you
also tick the box that lets it replace the old 1.2.0 system in the other slot. A device whose
base predates v2.2.0 needs one SSH or reflash step first. Details:
[base update](docs/cz-taw1b-ab-base-update.md) and
[runbook](docs/cz-taw1b-base-update.md#0a-console-base-update).

The device does not fetch from GitHub itself.

## Migrate from 1.2.0 to v2 (one-time flash)

For devices **already running GoHeishaMon 1.2.0**. A stock device uses the
[factory image](#install-from-the-factory-image-stock--v2) instead.

A forward-only, gated procedure over owner SSH, qualified end-to-end on a production CZ-TAW1B. The
1.2.0 side is never overwritten. Every trial boot **automatically reverts to 1.2.0** when the trial
window ends (600 s in the documented procedure) unless you commit it. The tools never write U-Boot, a
kernel or the active slot.

Guides: [legacy migration](docs/cz-taw1b-legacy-migration.md) ·
[base update runbook](docs/cz-taw1b-base-update.md) (the same flash cycle, step by step) ·
[cutover checklist](docs/cz-taw1b-cutover.md) · [trial gate](docs/cz-taw1b-trial-gate.md).

1. **Back up off-device.** Private encrypted copy of the collector TOML, plus Wi-Fi, MQTT/TLS,
   Home Assistant discovery settings and approved SSH public keys. The flash recreates the
   writable overlay; nothing carries over unless you stage it.
2. **Prepare the config** (Python 3.11+): `python3 scripts/prepare-legacy-config.py backup/goheishamon.toml backup/goheishamon-v2.toml`.
   It keeps supported options, forces read-only operation and refuses insecure broker TLS.
3. **Build the device-bound image from the tag** with `scripts/build-slot1-image.sh` (the runbook lists
   its inputs). Never put credentials or owner keys in a reusable image.
4. **Flash the inactive slot** with `scripts/cutover-flash.sh` (full readback verification), **select
   the trial boot** with `scripts/cutover-boot-select.sh` (exact readback of both selectors), and reboot.
5. **Accept within the window**: telemetry, HTTPS login and device identity. If anything is wrong, do
   nothing: the gate reverts to 1.2.0 by itself.
6. **Commit** with `gh_trial_commit.sh` only after every check passes, then enrol, proof-reboot and re-verify.
   Returning to 1.2.0 afterwards is a manual, operator-gated boot-selector operation, not an everyday workflow.

## First boot, enrollment and access

- **Web UI:** `https://<device-address>:8443/`. The certificate is a per-device
  self-signed identity (SANs `goheishamon.local` / `goheishamon`). Verify its
  SHA-256 fingerprint against `goheishamon-manager identity` over SSH before
  trusting it; export it with `goheishamon-manager cert-export --to DIR`.
- **Enrollment** creates the web password and owner material. If the device is on
  your network, the login page does it with the
  [WPS button](#set-or-replace-the-web-password-with-the-wps-button). Without a
  network: FAT32 stick with `goheishamon-bundle.txt` (schema v3: `ghm-bundle v=3`,
  `intent=enrol`, `admin_password=…`, optional `device=<id>` binding and Wi-Fi
  `network_ssid=` / `network_psk=`), then hold **WPS + Reset ≥ 10 s**. The stick is
  only read; a first enrollment writes nothing back to it. Operators with SSH
  access set the password with `ssh -t root@<device> ghm-enroll` (add
  `--confirm-replace` to replace an existing one); see
  [management access](docs/cz-taw1b-management-access.md).
- **SSH:** key-only, no shared default password. The legacy `goheishamon`
  password does not exist in v2. Since v2.1.1, **Access → Root SSH** adds or
  removes a root key (`ssh-rsa`, ≥ 2048 bits; 3072 recommended). Each change
  waits for a WPS press on the device (below). Dropbear 2014.63 only speaks
  `ssh-rsa`, so OpenSSH 8.8+ clients need
  `-o PubkeyAcceptedAlgorithms=+ssh-rsa`. Threat model:
  [m3-config-recovery §15](docs/m3-config-recovery.md#15-root-ssh-keys-confirmed-on-the-device-v211).
- **Cold boot:** MQTT telemetry within ~1 min and HTTPS about 40–50 s after a
  normal reboot (it starts from the persisted entropy seed). Only the very first
  boot after a flash or a factory reset waits for a kernel-entropy seed: HTTPS is
  up after about 2.5 min. Identity and certificate persist across reboots, but a
  reflash creates a new one.
- **Firewall:** v2 ships with the OpenWrt firewall service disabled (empty
  ACCEPT chains, matching the proven legacy runtime). Your network boundary is
  the protection: keep the device on a trusted LAN/IoT VLAN and never
  port-forward SSH or the manager from the internet.

### Set or replace the web password with the WPS button

You need to be next to the device, and it must be on your network. No old password, SSH key
or USB stick is needed.

1. Open `https://<device-address>:8443/`. Click **Forgot password?**. A device without a
   password asks for one straight away.
2. Type the new password twice (12 to 128 characters) and click **Continue**.
3. The middle LED blinks **purple**. Within 2 minutes, hold **WPS** for about 2 s until the LED
   flashes blue, then let go.
4. Two green blinks mean the press was accepted. The page then says the password is set.
   Sign in with it.

Only the web password changes. MQTT, network, collector settings, SSH keys and the certificate
stay. Everybody who was signed in is signed out.

**If the LED blinks purple and you did not ask for it, do not press WPS.** Somebody else on your
network is asking to set the password. Without the press nothing changes, and the request ends
after 2 minutes. If this keeps you from making your own request, see
[management access](docs/cz-taw1b-management-access.md#somebody-else-keeps-asking).

On a new USB install, sign in right after: the sign-in keeps v2, the password alone does not.

Releases after v2.2.7. This is tested on a host and in emulation, **not yet on real hardware**.

## Recovery

| Situation | Path |
| --- | --- |
| First USB install, not signed in yet | Set a password on the login page with the WPS button, then sign in within the hour. |
| First USB install, nobody signed in to the console for one hour | Automatic return to Panasonic (releases after v2.2.7, not tested on hardware yet), if that side passes the same checks as the three-button switch. If it does not, the device stays on v2 and logs why. |
| Trial boot not committed | Automatic revert to the 1.2.0 side when the trial window ends (600 s in the documented procedure). |
| Lost web password, at the device | **Forgot password?** on the login page, then the [WPS button](#set-or-replace-the-web-password-with-the-wps-button). |
| Lost web password, SSH still works | `ssh -t root@<device> ghm-enroll --confirm-replace`. |
| Lost web password and SSH, or enrolment does not work, at the device | The same WPS button path, as long as a browser reaches the device. Then add a root key under **Access → Root SSH**. If no browser reaches it, hold **all three buttons ≥ 10 s** to go to the other firmware side (releases after v2.2.7, see [below](#the-other-firmware-side)). If that side is Panasonic, you can install v2 again over USB. The USB `intent=re-enrol` bundle is refused with a long red pulse once a device has an owner (`factory-reset-required`). |
| Return to 1.2.0 after commit | Operator-gated `scripts/cutover-boot-select.sh` (both selectors, exact readback). |
| Bad collector update | Automatic health-window rollback to the factory collector; **Restore factory application** on the Updates page does the same on demand. |
| v2 side does not boot at all | The buttons cannot help (the watcher must be running). Re-select the bootable 1.2.0 side from the U-Boot/UART console; see the trial-gate and recovery docs. |

### v2 buttons and LEDs

A standalone GPIO watcher runs under procd, independent of HTTPS and the
collector. A brief **blue flash** on a recognized hold means *release now*.

| Gesture | Action |
| --- | --- |
| Reset only, 2–4 s | Collector restart request (two green blinks acknowledge the command). |
| WPS + Reset ≥ 10 s | USB bundle validation/import (enrollment, re-enrollment). |
| WPS only 2–4 s, while a root SSH key change is pending (blue blink) | Confirms that change (v2.1.1). |
| WPS only 2–4 s, while a new web password is pending (purple blink) | Confirms that password. |
| WPS only 2–4 s, with nothing pending | Nothing. |
| WPS only ≥ 5 s | Recovery AP: unavailable in this build (long red pulse). |
| All three ≥ 10 s | Restarts into the [other firmware side](#the-other-firmware-side) (releases after v2.2.7). It never confirms a waiting password or SSH key. Up to v2.2.7: disabled, long red pulse. |

Middle LED: steady amber while working → 2 green blinks success, 3 amber blinks
nothing applied, 1 long red pulse refusal/failure. While an SSH key change
waits for its press, the middle LED blinks blue; while a new web password waits,
it blinks purple. The two never wait at the same time. Outside gestures, white means
the collector process is running — not proof of telemetry. See [GPIO](docs/GPIO.md).

#### The other firmware side

The flash holds two firmware sides. Hold **Reset + WPS + Check** for at least 10 s and release at
the blue flash. The middle LED is amber while the device checks the other side. Two green blinks
mean it switched, and it restarts. One long red pulse means it refused or failed, and it stays
where it is.

- It needs no enrollment, password, SSH or network. The other side keeps its own settings and
  passwords.
- After a first install from Panasonic, the other side is Panasonic. After a base update it is the
  previous v2, not Panasonic. After a migration it is 1.2.0 until the first base update.
- **Know the way back first.** v2.2.7 and older have neither this gesture nor the WPS password. If the
  other side is one of them, switch only if you know its password or have its SSH key. Otherwise only
  the UART brings the device back.
- It refuses when the other side does not look able to start: a damaged or half-written system, or a
  kernel with a bad checksum. It also refuses during a base update. If it was refused for no clear
  reason, power-cycle the device and try once more.
- Two green blinks and then a red pulse mean the switch worked but the restart did not. Power-cycle
  the device.
- To come back, use the same gesture on a v2 side that has it. Panasonic's own firmware uses these
  buttons for its USB install, not to go back to v2.
- **This has not been tested on hardware yet**, and it does not help a device that already runs
  v2.2.7 or older. Please [report](https://github.com/pando85/GoHeishaMon/issues) how it went.

Details: [A/B base update](docs/cz-taw1b-ab-base-update.md#36-side-switch-with-the-buttons).

Bottom LED (green): choose the mode in the web console (**Collector settings →
Bottom LED**), or set `LedMode` in `/etc/config/goheishamon.toml` yourself; the
watcher re-reads it about every 10 s, so no restart is needed.

| `LedMode` | Bottom LED |
| --- | --- |
| `"link"` (default; `"cn-cnt"` is an alias) | Steady on while the CN-CNT link level (GPIO10) is high. |
| `"network"` | On for one second when the `wlan0` RX/TX packet counters changed since the last second, and always off for the next second, so steady traffic blinks at about 0.5 Hz; off when idle. Shows packets flowing through the Wi-Fi interface, not that MQTT telemetry is being delivered. |
| `"off"` | Always off. |

An unknown or missing value means `link`. If GPIO10 (or, in `network` mode, the
`wlan0` counters) cannot be read, the LED stays off and one line is logged by
`goheishamon-buttons`; that is different from the link being low. The console
shows the mode in effect and why (set, default, or an invalid value read as
`link`). It writes only the canonical names, and changes only the `LedMode` line;
it leaves a file with a string spanning lines (`"""`, `'''`, or a quote left
open on its line) for you to edit by hand. See [Bottom LED mode](docs/configuration.md#bottom-led-mode).

## Legacy Go firmware reference (1.x only)

The instructions in this section are for the **legacy Go firmware**, not v2.
Do not use legacy `make install` or `fwupdate` as a v2 installer or updater. The v2 three-button
gesture is described [above](#the-other-firmware-side); it installs nothing.

### WiFi configuration (stock firmware)

WiFi is configured on the original firmware, without WPS if needed:

1. Create `settings.txt` on a FAT32 USB stick (the CD-ROM HTML utility can write it):

   ```plaintext
   SSID=YourSSIDHere
   KEY=APasswordBetterThanThis
   ```

2. Insert the stick, hold **WPS for 10 s**; the device reads the file and joins
   the network. Remove the stick afterwards.

### Legacy install and remote update

See the [1.2.0 README](https://github.com/pando85/GoHeishaMon/blob/1.2.0/README.md)
for the full USB installation, `make install` remote update and original-firmware
restore instructions. Summary of the dual-slot design: the flash holds two
firmware "sides"; the legacy installer writes the inactive side and switches to
it, keeping the other side bootable. From the legacy firmware, all three buttons
held together switch back to the original Smart Cloud side.

**Warning:** legacy `make install` removes the original firmware on the written
side. Restoring it requires the vendor images and `fwupdate` as described in the
1.2.0 README.

### Legacy buttons and LEDs

- **WPS**: mounts USB, applies `settings.txt` (blue flash).
- **Reset**: restarts the GoHeishaMon application.
- **WPS + Reset**: resets the root password to `goheishamon` (green flash).
- **All three**: switches back to the original firmware.
- **Top LED** green: OS running. **Middle LED** white: GoHeishaMon running.
  **Bottom LED**: CN-CNT link level (GPIO10), steady on while the heat pump
  link is connected; it does not blink with serial traffic.

## Alternative hardware

GoHeishaMon (Go, 1.x) runs on any platform Go supports (Raspberry Pi, Windows,
Linux, OpenWrt routers) after connecting it to the heat pump over an RS232-TTL
interface. The v2 collector is a static MIPS binary for the CZ-TAW1B only.

### Serial connection

Connect via the CN-CNT socket (top to bottom) or the CN-NMODE socket (left to
right): ![Serial Sockets](assets/serial_sockets.png)

| CN-CNT pin | Function | Description |
| --- | --- | --- |
| 1 | +5V | Power supply (250 mA max) |
| 2 | TX | Data FROM heat pump (0–5 V) |
| 3 | RX | Data TO heat pump (0–5 V) |
| 4 | +12V | Power supply (250 mA max) |
| 5 | GND | Ground |

| CN-NMODE pin | Function | Description |
| --- | --- | --- |
| 4 | +5V | Power supply (250 mA max) |
| 3 | TX | Data FROM heat pump (0–5 V) |
| 2 | RX | Data TO heat pump (0–5 V) |
| 1 | GND | Ground |

## Troubleshooting

```sh
logread | grep goheishamon     # historical logs
logread -f | grep goheishamon  # live logs
```

- **v2: HTTPS not up yet** — about 40–50 s after a normal reboot and about
  2.5 min on the first boot after a flash (entropy seed); telemetry arrives sooner.
- **v2: no telemetry** — check the broker reachability and credentials in the
  manager; `Status` reflects serial availability, not the MQTT connection.
- **Legacy Go random crashes** — on the CZ-TAW1 kernel (Linux 3.14, MIPS 24Kc)
  Go's asynchronous preemption corrupts the heap
  ([golang/go#58212](https://github.com/golang/go/issues/58212)); the init script
  sets `GODEBUG=asyncpreemptoff=1`. Set it yourself if you start the binary
  another way. Restart with `/etc/init.d/goheishamon restart` or `reboot`.

Community help: the [HeishaMon Slack](https://github.com/Egyras/HeishaMon).