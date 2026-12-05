# CZ-TAW1B: migrate 1.2.0 once, then update only the app

**Status: procedure qualified end-to-end on a production CZ-TAW1B on 2026-12-04** (gated trial boot, acceptance checks, commit, proof reboot; see the [cutover checklist](cz-taw1b-cutover.md) and [trial gate](cz-taw1b-trial-gate.md)). This guide is only for a device **already running GoHeishaMon 1.2.0**. A stock Panasonic device installs v2 from the [factory image](../README.md#install-from-the-factory-image-stock--v2) instead ([stock install notes](cz-taw1b-stock-install.md)); do not install 1.2.0 first. The signed v2.0.0 release assets are collector-only, not the initial firmware image: build the migration image from the tagged source with the committed tools below.

## The one-time migration

This is a forward-only upgrade. After acceptance, 2.0.0 is the normal boot side; reverting settings or firmware to 1.2.0 is not a supported workflow. Keep the running side untouched while verifying the new side, and keep local recovery available if the first boot fails.

1. **Back up and verify off-device before flashing.** The writable overlay on the side being flashed is recreated. The untouched 1.2.0 side's settings do not automatically carry over to v2. Keep a private, encrypted recovery backup and separately inventory the working Wi-Fi and network settings, MQTT/TLS settings and certificate files, MQTT client and topic IDs, Home Assistant discovery settings, and approved SSH public keys. Do not put credentials in the reusable factory image, logs, or release assets.
2. **Prepare the compatible collector config offline.** From an existing private 1.2.0 TOML backup, run with Python 3.11 or newer:

   ```sh
   python3 scripts/prepare-legacy-config.py "$private_backup/goheishamon.toml" "$private_backup/goheishamon-v2.toml"
   ```

   This creates a new, owner-only file and leaves the input in place. It keeps supported collector options, including MQTT topics and Home Assistant discovery. It forces `Readonly=true` and `EnableCommand=false`, and refuses insecure broker TLS rather than silently changing the connection. Paths in the output do not copy any certificates or keys: migrate those separately where needed, with permissions that let the non-root collector read its files without exposing them. This is a preparation tool, not a backup, board validator, or restore utility.
3. **On an authorized spare, qualify a one-time flash and restore.** Use the [cutover checklist](cz-taw1b-cutover.md) to prove which side is written, preservation of a bootable Panasonic side and calibration, and independent recovery with the modified side unusable. After boot, enroll v2 and restore the compatible settings through validated v2 paths. Re-enter Wi-Fi/access settings and restore only approved keys; do not copy all of `/etc`, password hashes, legacy startup scripts, or `OSCommand`. Verify LAN/HTTPS access, MQTT/TLS and Home Assistant identifiers and telemetry. A prepared TOML does not replace these steps.

## Later updates: signed collector-only bundles

Updates replace only the collector. Settings, credentials, device identity and the immutable fallback collector stay in place; a failed trial rolls back without needing the network. Never download straight over the live binary or bypass the verifier.

The supported delivery is the **signed app-bundle upload** in the v2 HTTPS manager (Updates page): the operator uploads the manifest, its detached signature and the artifact from the GitHub release; the manager verifies the pinned signature, signed size and digest, model, component, and a strictly increasing release counter before staging. Activation is one root-owned transaction with a health observation window; failure restores the immutable factory collector, which is always retained. This path is implemented and passes the host and QEMU qualification suites; on-device JFFS2 power-cut durability and real overlay headroom remain open gates, so perform the first activation supervised.

**Direct GitHub fetching stays disabled** (R07): normal boot does not yet supply the trusted-time and CA prerequisites on the device. Publishing a CI-signed release proves publication and artifact integrity, not device installation. Release counters are unique and strictly increasing per version (ledger allocation, R06). v2.0.0 is the stable/Latest release (owner decision 2026-12-04); 1.2.0 remains available as the legacy rollback side and for alternative hardware.

## Offline candidate evidence

The `v2.0.0-rc2` tree (`2ff7b8a`) built an unsigned 4,939,776-byte SquashFS (76 of 101 nominal erase blocks) and a 1,245,184-byte kernel. The fixed disk-backed build environment produced byte-identical artifacts and passed 10/10 factory checks, including all 18 boot-wiring mutations. A build using tmpfs for staging produced a different SquashFS hash, despite matching extracted files and binaries; cross-filesystem byte reproducibility is not established. Set both `FACTORY_SCRATCH` and `FACTORY_SCRATCH2` on the same disk filesystem when repeating the [offline build and checks](../factory/README.md#usage).

The 1.2.0 sample TOML prepared by the host tool parsed under the actual v2 Zig config parser in MIPS/QEMU, with compatible values unchanged and the migration policy applied. The settings helper now publishes the live TOML read-only to the collector group (`root:422`, mode `0640`) and stages MQTT TLS material separately without granting traversal of the manager's private directory. The TOML points to the new TLS slot only after it has been prepared; a refused copy leaves the current configuration unchanged. Factory reset removes both published slots. Actual legacy Wi-Fi/MQTT restoration, TLS operation and power-loss behavior still need spare-board evidence. See the [implementation plan](cz-taw1b-migration-plan.md).
