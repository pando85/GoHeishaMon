# CZ-TAW1B v2: packaging decision and release plan

**Release approach: simulation-first, with an opt-in experimental preview.** This plan is for the Panasonic CZ-TAW1B only. See the [cutover checklist](cz-taw1b-cutover.md) for production acceptance. The production module remains read-only until separately authorized. Publishing a preview is not permission to flash production.

## 1. Factory image versus application updates

**Factory:** Ship the manager and immutable fallback collector as plain static ELFs inside XZ SquashFS. **Application OTA:** Keep UPX 4.x available for the standalone collector, and qualify the exact packed format before deciding what ships. Do not pack the immutable manager or offer a manager OTA in the first release.

The controlled comparison used the exact `bc7804a` factory binaries and staging tree. Only the two executables varied. Every image used the same XZ flags, source epoch, and toolchain (Zig 0.16.0, static musl MIPS32r2 big-endian/O32 soft-float, UPX 4.2.4 `--lzma`, mksquashfs 4.7.5). The both-packed control matched the factory image byte for byte.

| Collector | Manager | Factory SquashFS | Nominal erase blocks used |
| --- | --- | ---: | ---: |
| UPX | UPX | 4,894,720 B | 75/101 |
| UPX | Plain ELF | 4,902,912 B | 75/101 |
| Plain ELF | UPX | 4,898,816 B | 75/101 |
| Plain ELF | Plain ELF | 4,907,008 B | 75/101 |

Packing both saves **12 KiB in the factory image and no whole erase block**. Removing UPX from the immutable image also removes the UPX startup stub from the management/recovery path, makes the exact shipped binaries directly inspectable, and removes a factory build dependency. UPX can reduce flash I/O but adds decompression on each invocation and can increase peak RAM or reduce file-backed page sharing. Do not infer time or RSS changes on the MIPS board from file sizes or use QEMU timing as a substitute.

For **standalone OTA**, the collector was **857,140 B plain vs. 215,444 B packed** with the comparison flags, a saving of **641,696 B (about 75%) per copy** before any JFFS2 compression. The release tooling's packing flags differ: use the actual release artifact size when qualifying. The current gate adds 320 KiB for reserves and metadata; with the comparison binaries, two equal-sized copies would need about **1.95 MiB plain vs. 0.72 MiB packed** on that accounting. These are planning numbers, not actual free-space measurements. The nominal whole-block tail of this image is only 1,664 KiB, before configuration, credentials, filesystem overhead and existing writable binaries.

**Important on the first update:** the current gate prices the previous copy as a second copy of the *candidate*. A small packed candidate does not make the pre-existing plain factory ELF smaller. Do not enable OTA until the privileged activation path reserves based on actual live and staged bytes, or uses the verified immutable factory copy without duplicating it in the overlay. Refuse when neither rollback path fits. Measure actual JFFS2 headroom and retest after repeated updates, not just on a clean flash.

## 2. Factory install and Wi-Fi recovery: operator flows

These are the target instructions for an installable release, not commands to run against the preview. The primary install starts with **stock Panasonic firmware on a CZ-TAW1B**. There is no prerequisite to install GoHeishaMon 1.x. Do not copy legacy installer commands, assume the stock firmware accepts the new image over USB, or guess the target slot.

**Fresh install from stock Panasonic (once):**

```text
Confirm stock Panasonic on CZ-TAW1B → verify model-scoped release files
  → Use the qualified stock entry point to identify the v2 target slot
  → Install v2 there, preserving a bootable Panasonic slot and calibration
  → Boot → provision the owner and network physically → open trusted HTTPS
  → Verify network and MQTT/Home Assistant → keep the recovery instructions
```

The [direct stock USB installation plan](cz-taw1b-stock-install.md) records the historical entry point, offline packaging command and distinct stock rollback gates. **Owner decision 2026-12-05:** the direct stock USB install from the factory image is the primary install path, and every release publishes the model-scoped factory kernel and rootfs (supersedes the 2026-12-04 experimental publication). The release notes say it is not yet confirmed on hardware and ask for results; the open verification items stay listed in the plan. The stock install gesture is separate from the v2 USB recovery gesture. Do not assume stock Wi-Fi carries over. Establish browser trust from locally verified material; DHCP leases help find the device but do not prove its identity.

**Already running GoHeishaMon 1.2.0?** See the [separate legacy migration guide](cz-taw1b-legacy-migration.md). Back up compatible Wi-Fi, MQTT/TLS, and Home Assistant settings off-device before the one-time flash recreates the overlay. Restore compatible settings, not legacy root passwords or `OSCommand`. Later signed v2 collector updates are delivered as signed app-bundle uploads through the manager (implemented and host-qualified); direct GitHub fetching stays disabled until trusted time and a CA bundle are qualified on the device (R07).

**Wi-Fi recovery (no flash, no reset):**

```text
Still reachable by HTTPS (wired if available)?
  Yes → Network → Apply → reconnect at new address → Confirm
        No confirmation → automatic restore of verified prior settings
  No  → Check DHCP leases; try temporarily restoring the old Wi-Fi if practical
        Still unreachable → use physical USB network-only repair (to build)
          → reconnect, verify HTTPS and confirm; retry from USB if needed
```

A previous Wi-Fi setting will not restore reachability if the router no longer offers that network. The recommended missing feature is a data-only, device-bound USB network repair that needs physical presence but does not reset the owner. It changes only network settings and preserves login, SSH keys, HTTPS identity, MQTT, and the application. Require a clear result for a rejected or unapplied bundle and verify connectivity separately in the browser. Keep destructive re-enrollment separate, for lost admin access; if the modified side does not boot, neither USB operation can run. Use the independent stock/vendor recovery route only once documented and verified for the relevant entry point.

Release documentation must present installation and Wi-Fi repair as two short checklists. Simulate invalid input, interrupted applies and failed restores; record what can be observed in approved normal operation. Do not advertise physical USB repair, browser onboarding, or fallback as working until implemented, and mark hardware behavior not yet exercised as unverified.

## 3. What the current USB recovery path does

1. With the modified side running, insert a FAT32 USB stick carrying `goheishamon-bundle.txt` at its root. Hold **WPS + Reset** together for at least 10 seconds, then release. The watcher is separate from the collector and does not need MQTT.
2. The script powers the port, waits for the device with a bounded probe, and mounts its own USB mount read-only with execution, device nodes and setuid disabled. It validates the bundle and its device binding. A legacy `settings.txt` is validation-only; it does not change settings.
3. The script records its own current-boot physical witness (`usb-present`, for the bundle actually in the slot) and runs the manager's `import-bundle` as the manager service account. First enrollment creates the initial owner. Re-enrollment requires a v2 bundle with `intent=re-enrol`, `confirm_wipe=yes`, and this device's ID. It is an owner reset, not a way to preserve configuration: the design replaces credentials and clears prior owner material without rewriting firmware. It checks writable media before resetting and exports a new recovery handout. Treat bundle and handout files as secrets.
4. In the current development build (not `preview1`), a short blue flash means release the buttons; steady amber means validation is running. Two green blinks are reserved for a successful import; three amber blinks mean nothing was applied after validation; a long red pulse means failure/refusal. The script cleans up its own mount and powers down the port. This does not recover an unbootable firmware side: the watcher must already be running.

**Current state (post-cutover, 2026-12-04):** USB import is implemented with privilege separation (the importer runs as the manager service account, never root; checks assert this). First enrollment through the SSH console path is production-proven. The USB path never worked in any release up to v2.2.5: `start-stop-daemon` refused to start the importer because the manager service was already running the same binary (issue #99, exit 6, long red pulse). That is fixed in the script and tested against the image's busybox, not yet on hardware. Re-enrollment of a device that has an owner is still refused by the manager (`factory-reset-required`). The physical WPS+Reset gesture, LED outcomes and re-enrollment handout on actual hardware remain unverified. The recovery AP is still disabled. The three-button firmware side switch is supported in releases after v2.2.7 ([design](cz-taw1b-ab-base-update.md#36-side-switch-with-the-buttons)); it is tested against the image's own shell and tools with the real Panasonic firmware files, not yet on hardware.

## 4. Simulation-first preview and production gates

For an experimental preview, require a clean reproducible build, existing native/MIPS QEMU and script checks, exact hashes, model scoping, and release notes that distinguish passing simulations from known missing features and unknown hardware behavior. Keep the stable channel on 1.2.0. Use an opt-in prerelease such as `2.0.0-preview1`; do not present its unsigned build as a stable upgrade, enable an update channel, or imply production installation is authorized. Don't publish the factory image as an installable asset while no supported first enrollment or recovery path works; a source/build preview can still be useful.

Use native and QEMU runs for parser, ABI, transport and userspace recovery logic; use fixtures for GPIO/USB, helper permissions, failure injection and interrupted transactions. A simulated power-loss transition is not evidence about physical JFFS2 durability. Collect uptime, restarts, serial/MQTT availability, RSS/CPU and overlay headroom during approved normal operation instead of demanding every destructive scenario on a board. Report untested hardware behavior and leave unsupported paths disabled. A known missing recovery path is not a hardware test to defer.

The following are stable/cutover targets, not prerequisites for a source/build preview. If hardware confidence is insufficient, keep the relevant feature or artifact experimental rather than marking it passed.

| Gate | Owner | Evidence required for stable use |
| --- | --- | --- |
| Recovery and provisioning | Implementer; owner supplies an isolated spare | Boot independent manager/helper and exactly one watcher with writable app absent/unusable. Enroll and re-enroll by USB with correct file ownership, working browser trust, prior sessions revoked, and truthful status/LED outcomes. Apply and verify first network/MQTT settings. Prove ordinary network changes have a rollback equivalent to working live settings; interrupt apply and demonstrate restore and retry. |
| OTA | Implementer | Privileged side checks signature and compatibility before installation; stages and installs exactly the verified bytes, with no `stat` applet assumption. Exact supervised candidate must show fresh advancing progress even without pump or broker. Stale, frozen, wrong-instance, or wrong-digest evidence must not commit. Test packed and raw app variants, rollback with no network, space refusal, downgrade refusal, and power cuts through every durable transition. Retain the immutable factory fallback. |
| Hardware and migration | Owner authorizes spare flash; implementer verifies | Capture private encrypted backup; verify restoring Wi-Fi, MQTT/TLS, Home Assistant identifiers and approved operator keys on the spare. Prove the flash preserves Panasonic firmware and calibration and the independent fallback works. Validate actual permissions, browser trust, cold-boot entropy/time, and real JFFS2 headroom. Keep recovery AP and GitHub fetching off unless each is independently qualified. The side switch is on by owner decision (issue #99) and still needs its hardware evidence: both directions, and a Panasonic target. |
| Packaging and runtime | Implementer | Clean-build twice and compare factory kernel/SquashFS and chosen unsigned OTA bytes. Record toolchain/dependency digests, SBOM, artifact format and hashes. On spare compare startup-to-ready, peak and steady RSS/CPU, helper invocation cost and free flash using the exact candidate; repeat under serial/network disturbance. Complete a representative 168-hour hardware soak with zero unexpected restarts and no sustained memory growth. |

**Production cutover evidence (2026-12-04).** The SSH migration path was qualified end-to-end on the production unit: six automatic trial-gate reverts to 1.2.0 were observed across failed attempts, then a committed trial boot and a proof reboot. Real procd supervision, cold-boot entropy timing (device ID ~40 s, manager seed ~150 s), identity/certificate persistence, the disabled-firewall runtime posture and trusted browser access on the LAN were verified live. This evidence covers the migration path only: stock USB installation acceptance, physical USB gestures/LEDs, OTA power-cut durability and the 168-hour soak remain open.

### Offline evidence: standalone Zig watcher (commit `855ffb1`)

The v2 factory image now ships `/usr/bin/goheishamon-buttons` (static MIPS32r2/O32 soft-float ELF, 128,068 B, SHA-256 `b25c3befb6ea403bc8afc78e0c6d63c7e29cd21fd6ba86d4c59a5499291ece7e`) instead of the shell handler; the legacy script is removed from the staged image only. Offline qualification of that commit passed **10/10 checks and 18/18 negative boot-wiring mutations**, including two byte-identical independent builds (rootfs 4,939,776 B, SHA-256 `c1e25e14724a476e3445f99c6014a9c3ffee86e14fb49839414bf9e2e471fd3a`, 76/101 erase blocks; kernel unchanged at 1,245,184 B). Watcher logic passed 12/12 tests on host and under MIPS/QEMU; the shipped binary's `--self-test` passed under QEMU. The watcher contains no `fwupdate`/`hostapd` action and cannot be pointed at the collector or manager (negative-tested). (Releases after v2.2.7 add the side switch, still without `fwupdate`.) **Hardware GPIO colors/timing, USB, and boot remain unverified; this is not an installable release.**

## 5. Publish a source preview through CI

```text
Test the exact source → commit its versioned notes → push the explicit preview tag
  → GitHub Actions checks the tag, notes and recovery scripts
  → separate publish job creates a source-only prerelease, never Latest
```

Use an explicit `2.0.0-previewN` tag on the reviewed preview commit with matching notes at `docs/releases/<tag>.md`. Pushing the tag is the publication trigger. The workflow runs only in the upstream repository. The test job has read-only access; the publishing job uses the short-lived repository `GITHUB_TOKEN` with `contents: write`. It uploads no files, leaves existing releases untouched, and does not use a personal API token or either signing key. Git SSH access is sufficient to push the tag; the local `gh` login is not required for this path. If repository policy denies the write, inspect the Actions run; do not broaden permissions or add a PAT as a workaround without review.

The source-preview workflow is separate from the [CI-signed app prerelease workflow](../scripts/README.md#automatic-tagging-and-changelog). The latter publishes an experimental collector and its signed manifest, not an installable factory image. A source-preview tag does not trigger stable publication.

## 6. Publish the stable release and install only after acceptance

1. Review local integration, merge reviewed changes, then freeze the exact commit for `2.0.0` and reserve a monotonically increasing release counter. Run the unsigned GitHub workflow on the frozen commit and verify it agrees with the local qualified artifacts; retain the provenance and acceptance evidence. A tag or GitHub draft is not hardware qualification.
2. Prepare a release package: model-scoped factory kernel and SquashFS, independent checksums/provenance, signed app manifest and detached signature over the exact manifest bytes plus the verified collector artifact, SBOM, forward-only migration guide, and operator recovery guide. Explain the one-time overlay reset, backup/restore, offline update, and disabled/unvalidated modes. Do not publish a reusable image containing private keys, passwords, or device-specific configuration.
3. Verify that CI signing uses the pinned device trust anchor and that the signed app assets match the intended target, channel, and counter. The [CI signing workflow](../scripts/README.md#release-flow) publishes app-only prereleases by default. Do not publish installable firmware or promote an app release to Latest while acceptance gates are open. **Owner decisions:** 2026-12-04 (v2.0.0 override) promoted the signed app release to stable/Latest. 2026-12-05: the generic factory kernel/rootfs (unsigned install assets for the direct stock USB install) are published with every release. That path is not yet confirmed on hardware; the release notes and README say so and ask for installation results.
4. Separately request explicit production cutover approval with exact artifact hashes, verified backup/restore, identified flash side, approved maintenance window, and a tested independent rollback procedure. Only then perform the single qualified flash and restore compatible configuration. Abort on missing management, recovery, or expected telemetry rather than improvising writes. Follow with 168 hours of read-only production observation.
5. Subsequent collector releases use the qualified signed app-only path, without reflashing the OS or replacing compatible settings. Keep the 1.2.0 release and documented recovery artifacts available.
