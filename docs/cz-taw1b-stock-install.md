# CZ-TAW1B: direct stock USB installation

Status: **experimental, untested on hardware.** Owner decision 2026-12-04: v2.0.0 publishes the staged vendor-named factory pair as experimental, unsigned release assets so operators can attempt the direct stock USB install. Stock updater acceptance, slot preservation and independent recovery remain unverified; the release notes and README carry the warning and a request to report results (success or failure) in a GitHub issue. The qualification gates below still block calling this path *supported*. No device write or production cutover is authorized by this plan.

## Design

The legacy README documents the Panasonic USB update entry point: FAT32, two vendor-named kernel/rootfs files, Reset+WPS+Check held over ten seconds, cycling middle LED and roughly three minutes to reboot. This is historical evidence, not proof of acceptance of the Zig image by every CZ-TAW1B stock revision. No Go 1.x installation or SSH prerequisite is intended. Do not reuse legacy GoHeishaMonConfig.new, nextboot, default passwords, OSCommand or make install.

Use the existing factory/build.sh offline build and qualification suite. Then run:

    python3 factory/stage-stock-usb.py /tmp/opencode/factory-out /tmp/stock-usb-candidate

The destination must not exist. usb-root/ contains only the two exact historical filenames, with unchanged bytes; manifest, checksums and NOT-FOR-FLASH.txt remain outside that directory. The tool refuses wrong model/profile, migration preseed, inconsistent hashes/lengths and unexpected image magic. These checks are consistency checks, not cryptographic authenticity or proof of updater compatibility. No automatic copy to removable media, firmware write or release upload exists.

After board qualification, the operator procedure should use a clean FAT32 stick, the verified model-specific pair, the stock gesture and confirmed LED sequence. Remove media after the qualified completion indication; do not repeat the stock gesture on v2. Use a separate stick containing the current supported physical enrollment bundle only after v2 boots and the manager and button watcher are ready. Verify trusted HTTPS, network and read-only telemetry. No automatic legacy configuration import. Later updates use signed collector-only OTA.

## Blocking qualification and acceptance

- Identify exact hardware revision and stock firmware version. Inspect donor kernel format, vendor updater acceptance checks, size limits and rootfs format. Record actual accepted image hashes and observed LED timings on an isolated spare.
- Before first flash, establish a board-specific recovery method and record stock slot mapping, boot environment and calibration/config partition digests using an authorized read-only lab method. No assumption that factory SSH is available. If this evidence cannot be collected, stop.
- Prove stock updater targets the inactive kernel/rootfs pair only and preserves stock slot and calibration/config. Test interrupted installation on a recoverable spare; prove independent recovery if v2 never boots.
- Current S01 trial gate relies on immutable captured bootcmd/bootargs. Generic image has no such capture. It must not guess boot arguments or claim automatic rollback. Design and validate stock-specific recovery with both slot orientations, exact layout/identity checks and atomic environment updates or vendor-supported alternative. Keep all flash/side-switch features disabled until proven. A userspace timer is not independent recovery from an unbootable kernel.
- Confirm cold boot, service ordering, physical enrollment, correct permissions, trusted browser access, network repair, and no shared passwords. Test missing/malformed media, no broker, power interruptions and repeat boots. Measure overlay headroom and runtime resource use. Preserve stock on subsequent signed collector-only updates.
- Confirm whether the removed vendor S09fw loader is required for stock initialization; do not re-enable its shared configuration import/erase behavior without proving safety.
- Verify that the source tree and generic staged image contain no owner keys, credentials or per-device data; independently review artifact digests, build provenance and release signature policy. Publish only after exact candidate passes existing factory qualification plus these gates. Document supported stock revisions and reproducible recovery instructions; leave all unsupported revisions blocked.

## Scope of this change

Host-side packaging and explicit build profile metadata only. The factory trial gate, firmware writer, stock boot environment and release workflow are deliberately unchanged pending hardware evidence. Existing 1.x migration stays separate.

The staging consistency checks are regression-tested by `scripts/test-stage-stock-usb.sh` (synthetic fixtures, no device material), and the qualification gate runs that suite plus an offline staging of the exact qualified generic build after every factory qualify. The stager itself never uploads anything; its output directory keeps the NOT-FOR-FLASH marker. Publication of the staged pair as **experimental** release assets happens only in the release pipeline under the explicit owner decision recorded above (`factory_assets=true`), with the untested-path warning and report request in the release notes.
