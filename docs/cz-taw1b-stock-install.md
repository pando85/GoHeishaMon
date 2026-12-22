# CZ-TAW1B: direct stock USB installation

Status: **the primary install path for a stock CZ-TAW1B, not yet confirmed on hardware.** Owner decision 2026-12-05: installing v2 straight from the factory image over USB is THE install path, used in the README, the release notes and every release (the vendor-named pair is published with each release as unsigned assets, `factory_assets` defaults to true). It supersedes the 2026-12-04 decision, which published the pair as experimental. Migrating from 1.2.0 stays, only for devices already running GoHeishaMon 1.2.0. The first install has a one-hour trial in releases after v2.2.7 (see [below](#the-first-hour)); older releases have none. Operators are asked to keep their vendor firmware files and to report the result, success or failure, in a GitHub issue. The items below are open verification items, to be closed by hardware evidence; they are not blockers for offering the path. No claim is made here that it has been tested.

## Design

The legacy README documents the Panasonic USB update entry point: FAT32, two vendor-named kernel/rootfs files, Reset+WPS+Check held over ten seconds, cycling middle LED and roughly three minutes to reboot. This is historical evidence, not proof of acceptance of the Zig image by every CZ-TAW1B stock revision. No Go 1.x installation or SSH prerequisite is intended. Do not reuse legacy GoHeishaMonConfig.new, nextboot, default passwords, OSCommand or make install.

Use the existing factory/build.sh offline build and qualification suite. Then run:

    python3 factory/stage-stock-usb.py /tmp/opencode/factory-out /tmp/stock-usb-candidate

The destination must not exist. usb-root/ contains only the two exact historical filenames, with unchanged bytes; manifest, checksums and NOT-FOR-FLASH.txt remain outside that directory. The tool refuses wrong model/profile, migration preseed, inconsistent hashes/lengths and unexpected image magic. These checks are consistency checks, not cryptographic authenticity or proof of updater compatibility. No automatic copy to removable media, firmware write or release upload exists.

The operator procedure uses a clean FAT32 stick, the verified model-specific pair, the stock gesture and confirmed LED sequence. Remove media after the completion indication (the middle LED stops cycling and the device reboots); do not repeat the stock gesture on v2: there it goes back to the Panasonic side (releases after v2.2.7). Once v2 has booted and the manager and button watcher are ready, set the web password: on the login page, confirmed with the WPS button ([how](cz-taw1b-management-access.md#setting-or-replacing-the-web-password-with-the-wps-button)), or, if the device is not wired, with a separate stick containing the current supported physical enrollment bundle. Sign in to the console within one hour of the first boot, or the device goes back to Panasonic. Verify trusted HTTPS, network and read-only telemetry. No automatic legacy configuration import. Later updates, app and base, use the signed uploads in the console's Update page (base updates since v2.2.0, see [the A/B base update](cz-taw1b-ab-base-update.md)).

## Open verification items

- Identify exact hardware revision and stock firmware version. Inspect donor kernel format, vendor updater acceptance checks, size limits and rootfs format. Record actual accepted image hashes and observed LED timings on an isolated spare.
- Before first flash, establish a board-specific recovery method and record stock slot mapping, boot environment and calibration/config partition digests using an authorized read-only lab method. No assumption that factory SSH is available. If this evidence cannot be collected, treat the install as unverified and keep the vendor files.
- Prove stock updater targets the inactive kernel/rootfs pair only and preserves stock slot and calibration/config. Test interrupted installation on a recoverable spare; prove independent recovery if v2 never boots.
- Current S01 trial gate relies on immutable captured bootcmd/bootargs. Generic image has no such capture. It must not guess boot arguments or claim automatic rollback. Design and validate stock-specific recovery with both slot orientations, exact layout/identity checks and atomic environment updates or vendor-supported alternative. The three-button side switch and the first-hour trial are the exceptions, enabled by owner decision after issue #99 and described below. They use the vendor's own boot constants and check the other side first. A userspace timer is not independent recovery from an unbootable kernel.
- Confirm cold boot, service ordering, physical enrollment, correct permissions, trusted browser access, network repair, and no shared passwords. Test missing/malformed media, no broker, power interruptions and repeat boots. Measure overlay headroom and runtime resource use. Preserve stock on subsequent signed collector-only updates.
- Confirm whether the removed vendor S09fw loader is required for stock initialization; do not re-enable its shared configuration import/erase behavior without proving safety.
- Verify that the source tree and generic staged image contain no owner keys, credentials or per-device data; independently review artifact digests, build provenance and release signature policy. Each release's exact candidate must pass the existing factory qualification. Document supported stock revisions and reproducible recovery instructions as hardware reports arrive.

## The first hour

Releases after v2.2.7 only. The first boot of a USB install starts a trial of one hour. The first
sign-in to the web console keeps v2. If nobody signs in, the device checks the Panasonic side with
the same checks as the three-button switch, and goes back to it. If the check fails, the device
stays on v2 and logs why.

- Setting the password (with WPS, a USB bundle or `ghm-enroll`) or an SSH login does not keep v2. Only a console sign-in does, or `gh_trial_commit.sh`
  over SSH.
- The hour starts again after every restart.
- A device that already runs v2 without this trial never gets it.
- Not tested on hardware yet.

Details: [the trial of a factory install](cz-taw1b-trial-gate.md#the-trial-of-a-factory-install).

## Going back to Panasonic

Releases after v2.2.7 only. Hold Reset + WPS + Check for at least 10 s on v2. The device checks the Panasonic side, switches to it and restarts. It needs no enrollment, so it also works when enrollment is what failed. If a browser reaches the device, try the [WPS button](cz-taw1b-management-access.md#setting-or-replacing-the-web-password-with-the-wps-button) first: it sets a new password without leaving v2. From the Panasonic side the user can install a newer v2 over USB with the same steps as the first time. The vendor updater writes only the side that is not running, so that reinstall replaces v2 and keeps Panasonic.

Limits:

- Not tested on hardware yet. The checks run against the real Panasonic kernel and rootfs (`OS/original_firmware.tgz`), but no device has done the round trip.
- A device that already runs v2.2.7 or older does not have it.
- After a base update from v2, the other side is the previous v2. Panasonic is then gone from the flash.

Design and failure table: [A/B base update, section 3.6](cz-taw1b-ab-base-update.md#36-side-switch-with-the-buttons).

## Scope of the original packaging change

Host-side packaging and explicit build profile metadata only. It left the factory trial gate, firmware writer, stock boot environment and release workflow unchanged. Existing 1.x migration stays separate.

The staging consistency checks are regression-tested by `scripts/test-stage-stock-usb.sh` (synthetic fixtures, no device material), and the qualification gate runs that suite plus an offline staging of the exact qualified generic build after every factory qualify. The stager itself never uploads anything; its output directory keeps the NOT-FOR-FLASH marker. Publication of the staged pair happens only in the release pipeline, for every release under the owner decision recorded above (`factory_assets` defaults to true), with the not-yet-confirmed note and report request in the release notes.
