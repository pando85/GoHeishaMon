# Independent OTA engine and manager updates (v2.1 proposal)

Status: draft implementation, not installable. The current patch extracts the existing collector root transaction into an explicitly built standalone executable, scopes the manifest policy to a trusted component, and separates fixed live/staging filenames. It does NOT enable manager OTA, package the new engine into the factory image, or change the current collector update path. CI builds the new binary and runs the CLI boundary smoke test for native and MIPS; the existing suites continue to exercise collector transactions. No production device access is required for this work.

## Scope and invariants

- CZ-TAW1B only, same MIPS32r2/O32/softfloat Linux 3.14 target. No cloud backend or additional network listener. Browser upload stays supported; GitHub fetch remains disabled until its trust/time gates pass.
- Independently update collector and manager (including embedded UI and the matching root helper). No arbitrary files, scripts, flash writes, boot-selector changes or updater self-update in this milestone. Later GPIO and CA data updates require separate component-specific policy.
- Trust the pinned release key and root-owned durable state, never the network manager's metadata, paths, decisions or success assertions. Recovery must remain available if manager/helper/collector are absent or crashing. Never overwrite the preserved stock/legacy slot.
- Keep the existing app release schema, asset names, counter, and on-disk records compatible. Manager gets a separate monotonic counter and exact fixed artifact name. Never infer counter from semver or lower it after rollback.
- Preserve owner credentials, TLS key/cert, device ID, network/MQTT config, SSH keys and Home Assistant IDs. No schema migration that makes the immutable fallback unable to read state. Versioned migration and rollback of state are a separate prerequisite if ever needed.

## P1: independent executable (started)

Build from manager/ with:

    zig build updater -Doptimize=ReleaseSafe -Dmbedtls-dir=/path/to/pinned/mbedtls
    zig build updater -p zig-out-mips -Dtarget=mips-linux-musleabi -Dcpu=mips32r2 -Doptimize=ReleaseSafe -Dmbedtls-dir=/path/to/pinned/mbedtls

The fixed CLI delegates to update_root.zig, including its detached runner, and refuses non-root and extra arguments. It has no manager serve/helper verbs or network interface. Existing production callers remain untouched until qualification. Keep tests using the same real engine, including the existing signed collector fixture. Check binary footprint, linkage and syscall compatibility; do not assume the separate executable fits merely because the previous manager did.

## P2: immutable integration and component transactions

1. Place qualified updater in the immutable SquashFS and invoke explicitly through /rom/usr/bin/goheishamon-updater from trusted boot/recovery wiring and the fixed-argv helper. Move collector recovery at S22 off the live manager binary. Never resolve a privileged executable through request paths or PATH. Keep existing collector journal and counter exact; migrate neither silently. Eliminate old duplicate privileged update dispatch after compatibility is proven.
2. Generalize root trial paths for manager with separate root-owned private directories, durable counter/status, staged manager artifact/evidence, and fixed factory/live destinations. The patch adds a closed binary component enum and requires the caller's manifest component to match. Verify both cross-component refusal directions at root, not just at the parser. Add a global transaction lock covering collector, manager, settings/reset and recovery mutations where they conflict. Lock ordering and boot recovery must not deadlock.
3. Independently validate the exact signed bytes, model/ABI/base/manager minimum, channel, counter, size, digest and actual storage; root snapshots staging input by descriptor, syncs and atomically publishes only the verified snapshot. Keep journal until restart and health outcome are proven. Preserve the counter even after fallback. Do not execute arbitrary overlay binaries on boot.
4. Manager/helper both use the same verified executable version and matching protocol. Stop and start both together under procd, verify actual supervisor instance PIDs, executable identity and UID/GID, current boot and advancing monotonic progress; require TLS listener/handshake with existing cert, local health endpoint and authenticated helper round-trip. No internet, broker, pump or operator browser required. Candidate readiness must not be a self-reported Boolean. Bound timeouts incl. cold boot entropy. Keep collector running except where an explicit independent collector operation is requested.
5. The root updater owns probation and rollback across helper/manager death, browser loss and reboot. Reconcile before S23 starts either manager process; restore independently even if candidate fails to exec. Health-check the restored service and report recovery-required if not proven. The button/USB recovery path must invoke a fixed trusted recovery action rather than relying on a broken live manager. Design immutable direct execution fallback to avoid copying large raw factory binaries into JFFS2: verify actual overlay semantics and use an explicit trusted selector if deletion would produce a whiteout. Never erase owner/config state to make room.
6. Measure staging + verified snapshot + live + rollback and reserves in actual bytes, including erase-block/JFFS2 GC behavior. UPX 4.x is optional for writable candidates only after exact packed executable/progress identity, peak RSS and startup qualification; no assumed compression ratio. Refuse insufficient capacity. Existing hardware has not qualified even collector OTA storage/power-cut durability.

## P3: release tooling and UI

Publish separate signed component manifests and signatures with fixed asset names, independent counter allocation and provenance/SBOM, keeping current collector latest names. Sign exact manifests with the pinned CI key only after qualification. Validate release-info from the cross-built updater and manager; no manager assets advertised as installable to v2.0.0. Add an Updates page component selector and independent status/version/counter, upload/approve and restore actions. Never allow a request to choose a raw target path, trust key or root command. Render accepted vs committed/rolled-back distinctly and reconnect after a manager restart using the existing identity. No manager web activation until all root gates are complete. Keep base firmware manual.

## P4: installed v2.0.0 bootstrap

The current manager rejects manager manifests, so a one-time owner-authorized SSH bootstrap (or independently qualified base reinstall) is necessary. Prefer a qualified base image containing immutable independent recovery. An overlay-only SSH bootstrap is not equivalent to immutable recovery: if pursued, require separately verified pinned updater and recovery wiring, durable journal, reversible exact backups, atomic installation, boot/restart test and retained verified rescue path. Never advertise that v2.0.0 can upgrade itself through collector OTA, reuse the legacy fwupdate path, or overwrite the legacy slot. Freeze exact artifacts and obtain separate owner approval before any hardware operation. Document recovery using the original immutable manager and preserved firmware side if bootstrap fails.

## Acceptance checklist before enabling manager OTA

- Native and MIPS/QEMU: existing app regression suites; manager signature/key/ABI/model/version/counter, wrong component/asset, oversized input and corrupted records; verify descriptor boundaries against symlink/rename, replay and concurrent requests; actual signed fixture for manager and failure injection after every durable transition.
- Packaged procd and boot integration: root independent of live manager, helper protocol match, lost browser, dead manager/helper, frozen/wrong PID or executable, failed restart, killed updater, interrupted writes; no unverified overlay startup; recovery and old identity after fallback. Check immutable pin and component paths with negative mutations.
- Hardware on authorized spare: real JFFS2 capacity and interrupted power cases, full overlay, raw/packed ELF, reboot and rollback, failed manager with USB/SSH recovery, no broker/network, settings preserved, collector continuity. Record exact candidate sizes, RAM, CPU and flash headroom. No publication or production deployment until gates pass.

## Current review boundaries

Only P1 scaffolding and component-aware library refactor are implemented. P2–P4 remain follow-up work within this draft before it can be advertised as manager OTA. No production wiring, manager activation, signing changes, release, or hardware writes. Do not merge as a completed updater feature until the missing pieces are implemented and qualified.
