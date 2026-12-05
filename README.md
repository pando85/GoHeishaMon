# GoHeishaMon — CZ-TAW1 / CZ-TAW1B

Local control and monitoring for Panasonic Aquarea heat pumps: replaces the Aquarea
Cloud connection with MQTT telemetry and a local HTTPS management console.
All MQTT topics stay compatible with the [HeishaMon project](https://github.com/Egyras/HeishaMon/blob/master/MQTT-Topics.md).

- **v2 (Zig)** — firmware for the **CZ-TAW1B** only: collector, HTTPS manager,
  supervised button/USB recovery, signed app updates. **v2.0.0 is the stable
  release (GitHub Latest).**
- **1.2.0 (Go)** — legacy firmware for CZ-TAW1/CZ-TAW1B, and the collector for
  alternative hardware (Raspberry Pi &c.).

## Start here: choose your path

| You have | Do this |
| --- | --- |
| **Stock Panasonic firmware** on a CZ-TAW1B | [Fresh install](#fresh-install-stock-panasonic--v2): the qualified route is 1.2.0 over USB, then the gated SSH migration. A direct stock→v2 USB install is published as an **experimental, untested** option — [report your results](https://github.com/pando85/GoHeishaMon/issues) if you try it. |
| **GoHeishaMon 1.2.0** on a CZ-TAW1B | [One-time migration to v2](#migration-goheishamon-120--v2-one-time-flash) over SSH, with an automatic-revert trial boot. |
| **GoHeishaMon v2** (any rc or earlier build) | [Signed app update](#update-v2--v200-signed-app-bundle) through the HTTPS manager. No reflash, settings preserved. |
| **Other hardware** (Raspberry Pi, router, …) | Use the [1.2.0 Go collector](https://github.com/pando85/GoHeishaMon/releases/tag/1.2.0) with a serial interface — see [alternative hardware](#alternative-hardware). |

**Release status.** [v2.0.0](https://github.com/pando85/GoHeishaMon/releases/tag/v2.0.0)
is the **stable release** for the CZ-TAW1B (owner decision 2026-12-04). Its firmware
source is identical to the build qualified by the production cutover (gated trial
boot, acceptance checks, commit, proof reboot). It ships:

- the **signed app bundle** (collector + signed manifest) — the update path for
  devices already running v2;
- **experimental, unsigned factory images** (vendor-named kernel + rootfs) for a
  direct stock USB fresh-install attempt. **That path is untested** — see the
  warning and report request in [fresh install](#fresh-install-stock-panasonic--v2).

The 1.2.0 → v2 migration remains a one-time, device-bound flash built from the
tagged source. See the [release plan and gates](docs/cz-taw1b-v2-release.md).

## Update: v2 → v2.0.0 (signed app bundle)

Only the collector binary changes. Wi-Fi, MQTT/TLS settings, Home Assistant
discovery identifiers, web credentials, SSH keys and the device identity (TLS
certificate) all stay in place. The immutable factory collector is kept as a
fallback: an update that fails its health window rolls back to the factory
collector automatically, with no network needed.

1. **Download** from the [v2.0.0 release](https://github.com/pando85/GoHeishaMon/releases/tag/v2.0.0):
   `manifest-stable.json`, `manifest-stable.json.sig`, the artifact named in the
   manifest (`goheishamon-mips-linux-softfloat`), and `SHA256SUMS`.
2. **Verify on your computer** (transfer integrity):

   ```sh
   sha256sum --strict --check SHA256SUMS
   ```

   The device independently verifies the Ed25519 signature against the release
   key compiled into the manager, the model, the component and a strictly
   increasing release counter before it writes anything. A release whose
   signature or counter does not check out is refused.
3. **Upload** in the manager: open `https://<device-address>:8443/`, log in, go to
   **Updates**, and upload the three files (manifest, signature, artifact).
4. **Approve and activate.** The manager stages the verified bytes, swaps the
   collector atomically and observes a health window. Success commits the new
   collector as known-good; failure restores the immutable factory collector.
   **Restore factory application** on the same page does the same on demand.

Notes:

- The device does **not** fetch from GitHub itself: direct download stays
  disabled until trusted time and a CA bundle are qualified on the board. The
  signed upload above works with no clock and no route to GitHub.
- There is no OTA for the manager or the base image; those change only through
  the one-time flash procedure below.
- The upload/activation path passes the full host and QEMU qualification suites.
  Perform the first activation on a unit supervised, with SSH console access
  available; on-device JFFS2 power-cut durability is still an open gate.

## Migration: GoHeishaMon 1.2.0 → v2 (one-time flash)

A forward-only, gated procedure over owner SSH. It was qualified end-to-end on a
production CZ-TAW1B on 2026-12-04 (trial boot, acceptance checks, commit, proof
reboot). The 1.2.0 side is never overwritten: it stays bootable as the rollback
side, and every trial boot **automatically reverts to 1.2.0 after 600 s** unless
explicitly committed.

Full guides: [legacy migration](docs/cz-taw1b-legacy-migration.md) ·
[cutover checklist](docs/cz-taw1b-cutover.md) · [trial gate](docs/cz-taw1b-trial-gate.md).

1. **Back up off-device.** Private encrypted copy of the collector TOML, plus an
   inventory of Wi-Fi, MQTT/TLS (certificates, client/topic IDs), Home Assistant
   discovery settings and approved SSH public keys. The flash recreates the
   writable overlay; nothing carries over automatically.
2. **Prepare the compatible config** (host, Python ≥ 3.11):

   ```sh
   python3 scripts/prepare-legacy-config.py backup/goheishamon.toml backup/goheishamon-v2.toml
   ```

   Keeps supported options, forces read-only operation, refuses insecure broker
   TLS. Certificates/keys are migrated separately, never embedded in an image.
3. **Build the v2.0.0 firmware from the tag.** The published generic image pair
   is for the experimental stock USB attempt only; the migration image is
   device-bound (owner keys, hostname, captured trial-revert environment) and
   must be built: reproducible factory build ([factory guide](factory/README.md)),
   then the device-bound preseed and full-slot assembly with the committed tools —
   `scripts/build-preseed-overlay.sh`, `scripts/seed-hostname.sh`,
   `scripts/build-full-slot-image.sh`. Never put credentials or owner keys in a
   reusable image.
4. **Flash the inactive slot** with `scripts/cutover-flash.sh` (refuses unless
   the boot environment matches the expected 1.2.0 side; full readback
   verification). U-Boot, kernels and the active rootfs are never written.
5. **Select the trial boot** with `scripts/cutover-boot-select.sh` — it writes
   both selectors (`bootcmd` and the `bootargs` partition-name swap, exactly like
   the vendor updater) and verifies exact readback.
6. **Reboot and accept.** Telemetry flows within ~1 min; the HTTPS manager binds
   after its entropy seed (~2–3 min on a cold boot — normal, not a fault). Verify
   MQTT telemetry, HTTPS login and device identity. If anything is wrong, do
   nothing: the gate reverts to 1.2.0 by itself.
7. **Commit** with the on-device `gh_trial_commit.sh` only after all acceptance
   checks pass, then proof-reboot and re-verify.
8. **Enroll and restore**: set the owner credential (below) and restore the
   compatible settings through the manager. Do not copy legacy password hashes,
   startup scripts or `OSCommand`.

After commitment, returning to 1.2.0 is a manual, operator-gated boot-selector
operation — not a supported everyday workflow.

## Fresh install: stock Panasonic → v2

### Option A — qualified two-stage route (recommended)

1. **Install GoHeishaMon 1.2.0** with the legacy USB procedure (FAT32 stick, the
   two vendor-named image files plus `GoHeishaMonConfig.new`, all three buttons
   held > 10 s, ~3 minutes). Full instructions:
   [1.2.0 README](https://github.com/pando85/GoHeishaMon/blob/1.2.0/README.md#install-instructions).
   Configure Wi-Fi on the stock firmware first (see [below](#wifi-configuration-stock-firmware)).
2. **Migrate 1.2.0 → v2** with the gated procedure above: every trial boot
   auto-reverts to 1.2.0 unless explicitly committed.

### Option B — direct stock USB install (EXPERIMENTAL, UNTESTED)

v2.0.0 publishes the factory image pair under the historical vendor filenames:
`openwrt-ar71xx-generic-cus531-16M-kernel.bin` and
`openwrt-ar71xx-generic-cus531-16M-rootfs-squashfs.bin`.

**We could not test this path on hardware.** Stock updater acceptance, slot
preservation, calibration safety and independent recovery are unverified, and
the generic image has **no trial-gate auto-revert**. Attempt it only if you
accept that risk and have a recovery plan: keep the vendor firmware files for
a stock USB restore, and know that UART is the last resort. The blocking
qualification gates are documented in
[cz-taw1b-stock-install.md](docs/cz-taw1b-stock-install.md).

If you attempt it:

1. Verify the release checksums: `sha256sum --strict --check SHA256SUMS`.
2. Copy **only the two image files** to the root of a clean FAT32 stick.
3. Insert into the stock CZ-TAW1B and hold **all three buttons (Reset + WPS +
   Check) > 10 s** until the middle LED starts cycling; the update takes about
   3 minutes and reboots the device.
4. **Report your results — success or failure — in a
   [GitHub issue](https://github.com/pando85/GoHeishaMon/issues)**: hardware
   revision, stock firmware version, LED behavior, outcome. Your report is how
   this path gets qualified for everyone.
5. After v2 boots: enroll (below), then verify HTTPS, MQTT and telemetry.

## First boot, enrollment and access

- **Web UI:** `https://<device-address>:8443/`. The certificate is a per-device
  self-signed identity (SANs `goheishamon.local` / `goheishamon`). Verify its
  SHA-256 fingerprint against `goheishamon-manager identity` over SSH before
  trusting it; export it with `goheishamon-manager cert-export --to DIR`.
- **Enrollment** creates the web password and owner material. The physical path:
  FAT32 stick with `goheishamon-bundle.txt` (schema v3: `ghm-bundle v=3`,
  `intent=enrol`, `admin_password=…`, optional `device=<id>` binding and `ssh_key=`),
  then hold **WPS + Reset ≥ 10 s**. Keep the recovery handout the device writes
  back to the stick — it is the credential-lost escape hatch. Operators with SSH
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
- **Cold boot:** MQTT telemetry within ~1 min. HTTPS starts at once from the
  persisted entropy seed; only the very first boot (or one after a factory reset)
  waits for a kernel-entropy seed, about a minute or two. Identity and certificate
  persist across reboots.
- **Firewall:** v2 ships with the OpenWrt firewall service disabled (empty
  ACCEPT chains, matching the proven legacy runtime). Your network boundary is
  the protection: keep the device on a trusted LAN/IoT VLAN and never
  port-forward SSH or the manager from the internet.

## Recovery

| Situation | Path |
| --- | --- |
| Trial boot not committed | Automatic revert to the 1.2.0 side after 600 s. |
| Lost web password, SSH still works | `ssh -t root@<device> ghm-enroll --confirm-replace`. |
| Lost web password and SSH, at the device | Physical re-enrollment: `goheishamon-bundle.txt` (`ghm-bundle v=2`, `intent=re-enrol`, `confirm_wipe=yes`, `device=<id>`, `admin_password=…`) on a writable FAT32 stick, then hold **WPS + Reset ≥ 10 s**. The device ID is on the Status page and on the `device=` line of the recovery handout. Two green blinks: sign in with the new password, then add a root key under **Access → Root SSH** (a bundle `ssh_key=` grants no root access). Destructive to owner material, not to firmware. |
| Return to 1.2.0 after commit | Operator-gated `scripts/cutover-boot-select.sh` (both selectors, exact readback). |
| Bad collector update | Automatic health-window rollback to the factory collector; **Restore factory application** on the Updates page does the same on demand. |
| v2 side does not boot at all | The USB watcher cannot help (it must be running). Re-select the bootable 1.2.0 side from the U-Boot/UART console; see the trial-gate and recovery docs. |

### v2 buttons and LEDs

A standalone GPIO watcher runs under procd, independent of HTTPS and the
collector. A brief **blue flash** on a recognized hold means *release now*.

| Gesture | Action |
| --- | --- |
| Reset only (2–4 ticks) | Collector restart request (two green blinks acknowledge the command). |
| WPS + Reset ≥ 10 ticks | USB bundle validation/import (enrollment, re-enrollment). |
| WPS only 2–4 ticks, while a root SSH key change is pending | Confirms that change (v2.1.1). Inert otherwise. |
| WPS only ≥ 5 ticks | Recovery AP: unavailable in this build (long red pulse). |
| All three ≥ 10 ticks | Firmware side switch: disabled (long red pulse). |

Middle LED: steady amber while working → 2 green blinks success, 3 amber blinks
nothing applied, 1 long red pulse refusal/failure. While an SSH key change
waits for its press, the middle LED blinks blue. Outside gestures, white means
the collector process is running — not proof of telemetry. See [GPIO](docs/GPIO.md).

## Legacy Go firmware reference (1.x only)

The instructions in this section are for the **legacy Go firmware**, not v2.
Do not use legacy `make install`, `fwupdate` or the all-three-button side switch
as a v2 installer or updater.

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
  **Bottom LED**: CN-CNT data pin activity.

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

- **v2: HTTPS not up yet after a reboot** — wait ~2–3 min from cold boot for the
  entropy seed; telemetry arrives sooner. Manager CLI commands also collect a
  fresh seed first and can take ~2 min each; slow is not hung.
- **v2: no telemetry** — check the broker reachability and credentials in the
  manager; `Status` reflects serial availability, not the MQTT connection.
- **Legacy Go random crashes** — on the CZ-TAW1 kernel (Linux 3.14, MIPS 24Kc)
  Go's asynchronous preemption corrupts the heap
  ([golang/go#58212](https://github.com/golang/go/issues/58212)); the init script
  sets `GODEBUG=asyncpreemptoff=1`. Set it yourself if you start the binary
  another way. Restart with `/etc/init.d/goheishamon restart` or `reboot`.

Community help: the [HeishaMon Slack](https://github.com/Egyras/HeishaMon).