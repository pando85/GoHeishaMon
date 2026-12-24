# Changelog

## v2.3.1 — 2026-12-24

Fixes MQTT staying offline after a broker outage: the collector now connects only when the retry is due (#100). Thanks to @ViRuSTriNiTy for finding and fixing it (#110).

## Fixes
- Dial the broker only when the retry is due (#100) (#111)

## v2.3.0 — 2026-12-22

Recovery at the device: switch firmware side with three buttons, set a lost web password with WPS, and new USB installs go back after one hour unless you sign in (#99).

## What's new
- Switch to the other firmware side with the three-button gesture (#99) (#106)
- One-hour trial for USB installs, kept by the first console sign-in (#99) (#108)
- Set the web password with the WPS button (#99) (#107)

## Fixes
- Accept a bundle after a factory reset (#99) (#109)

## v2.2.7 — 2026-12-22

Cuts the remaining CPU use while the heat pump answers: the collector now waits for whole serial frames instead of waking for every byte (#100).

## Fixes
- Wait for the rest of a serial frame instead of each byte (#105)

## v2.2.6 — 2026-12-22

Fixes the ~90% CPU use while the broker is online (#100) and USB enrollment, which failed on all releases up to 2.2.5 (#99; not yet confirmed on real hardware).

## Fixes
- Treat backslash as ordinary in TOML literal strings (#101)
- Start the bundle importer while the manager is running (#99) (#103)
- Keep the trial countdown while the booted slot is unknown (#95) (#102)
- Let the event loop sleep while the broker is online (#100) (#104)

## v2.2.5 — 2026-12-20

Breaking: HA discovery moves to homeassistant/<type>/<node>/<name>/config and drops the TEST- prefix; switches get new unique ids, so HA re-creates them.

## Fixes
- Publish Home Assistant discovery under homeassistant/ (#98)

## v2.2.4 — 2026-12-19

Collector reads the extra data block (1 W power and heat readings) from K/L/M series heat pumps that advertise it, published under extra/ with Home Assistant discovery (#96).

## What's new
- Read the extra data block from K/L series pumps (#97)

## v2.2.3 — 2026-12-19

Bottom LED mode settable from the web console (#89); collector accepts one-character quoted values (#91); base slot view reads clearly after boot (#88).

## What's new
- Set the bottom LED mode from the web console (#89) (#90)

## Fixes
- Show 'reading' for the base slot view after boot; fix README verify snippet (#88)

## Other changes
- Push the release commit to main with a deploy key (#94)

## v2.2.2 — 2026-12-18

MQTT detects half-open broker connections while publishing (#84); configurable bottom LED mode: link, network, off (#85).

## What's new
- Configurable bottom LED mode (link, network, off) (#85) (#86)

## Fixes
- Detect half-open broker connections while publishing (#84) (#87)

## v2.2.1 — 2026-12-05

Console fixes: aligned base-slot rows on the Update page, no favicon 404, no crontabs error at boot. Factory image is now the install path for stock devices.

## Fixes
- Align base-slot rows on Update, silence favicon 404 and the crontabs boot message (#83)

## Other changes
- Factory image is the primary stock -> v2 install path (#82)

## v2.2.0 — 2026-12-05

Base updates straight from v2: the console installs a signed base image into the other slot and keeps the certificate, enrolment and settings; a one-command flash cycle for the last reflash via 1.2.0.

## What's new
- Cutover-run.sh orchestrator for the flash cycle gates G1-G8, with simulated-device tests (#79)
- A/B base update from v2 (inactive-slot writer, on-device preseed, other-slot trial revert) (#80)
- Console OTA of a signed base image (upload, root install into the other slot, trial, commit) (#81)

## Fixes
- Link the base-update runbook from the reflash row of the update table (#78)

## Other changes
- Base-update runbook, slot-1 build script, shorter README install and update flow (#77)

## v2.1.2 — 2026-12-05

Fixes from verifying v2.1.1 on hardware: a lost-password recovery that works, an MQTT form that keeps the broker login, and an instant identity command.

## Fixes
- V2.1.2 recovery procedure, MQTT form prefill, identity without entropy wait, recovery AP button (#76)

## Other changes
- Concise release notes with update guidance (#75)

## 2.1.1

- V2.1.1 console fixes: entropy seed, ghm-enroll, real clock sync, rotation-safe log tail, collector MQTT view (#73)
- Root SSH keys from the web console, confirmed by a WPS press on the device (#74)

## 2.1.0

- Chown helper socket to manager gid after bind (#66)
- Multiplexed keep-alive HTTPS, faster P-256, no hostname pinning (#67)
- Correct status data — version, model id, base/app version, log tail, flash, live network (#68)
- Single-shell web console with heat-pump dashboard, collector settings and themes (#69)
- Collector health, key heat-pump readings and a redacted settings view in the manager (#70)
- TLS reload no longer drops connections that never touched the old certificate (run.sh window checks) (#71)
- UI/API cross-check fixes (idle update reason, config page wording and headings, collector missing state, form limits) (#72)

## 2.0.0

- Cutover-proven v2 fixes: entropy acquisition/budgets, firewall posture, dual-slot tools, qualification checks (#62)
- Direct Panasonic stock USB installation plan and staging (#61)
- Release v2.0.0 as stable with experimental factory install assets; final update/install README (#63)

## 2.0.0-rc5

- Record v2 production review and actionable remediation gates
- Combined RC4 remediation and smooth-cutover plan
- R01: fix CI-failing progress test without weakening filesystem policy
- Add on-device board-probe tiers 0-1 for pre-cutover qualification
- R05: update Mbed TLS to 3.6.8 and coreMQTT to 2.3.1, centralize pins
- R10: make entropy readiness fail closed on the legacy kernel
- R06: unique monotonic release counters via ledger allocation
- R13: exact-commit qualification gates before signing
- R14: immutable signed release artifacts
- Release-integrity review fixes: fail-closed qualification, robust tag retry
- Run the gate on release-critical PR paths
- -Dmbedtls-dir is the source dir, not the work dir
- Fix three CI-only failures found by the gate's first run
- Fix release-tooling suite and factory qualify on CI
- R10 follow-up: the CLI default still seeded from /dev/urandom
- Progress suite: mount a private tmpfs scratch inside the namespace
- Exclude __pycache__ from the input tree digest
- Run_update.sh: cert-window check works on ubuntu-24.04's cryptography 41.x
- R15: ship ReleaseSafe stripped; measured flash budget and profile rule
- R15: CI daemon builds use the ReleaseSafe shipping profile
- R05 follow-up: remove stale 3.6.2 pins from bundle tool and build graph
- R05 follow-up: SBOM carries the real pinned dependency versions
- Zig.yml: remove mosquitto AppArmor profile without apparmor-utils
- R15: every shipping daemon build uses ReleaseSafe; evidence counts updated
- Pin integration to 24.04; find the mosquitto profile by content
- R04: remove the web-to-root SSH authority chain from the manager
- R04: separate root SSH from manager authority on the root side
- Trial gate: revert to 1.2.0 when a v2 boot is not committed
- Factory reset carries the trial-gate files across its wipe
- Preseed overlay builder for a device-bound first boot
- Check 095: run the trial gate, and mutate it to prove the check bites
- How the trial gate works and how to prove it works
- Trial gate: bounded exact-marker read; retry write+verify on readback mismatch
- Preseed/gate review fixes: one validator, strict staging, honored overrides
- Mqtt-tls dirs match the factory layout (root:422 0750)
- Phase A: extract the trial revert env from the live fw_printenv capture
- Wire the Phase A extractor into the trial-gate operator path
- R03/R12: one root-owned transaction, sole health criterion
- R03: migrate integration test suites to trial semantics
- R03: fix integration test fixtures for trial dispatch
- R03: wire configurable status/counter paths for host testing
- Correct what reconcileTrial does with a candidate nobody installed
- The host OTA suite drives one root-owned transaction (R03, R12)
- Drop the probe pid bound the CPU gate needed (R12)
- Probation judges a packed collector (R12)
- R03: preserve recovery state until fallback restart succeeds
- R03: use one clock when waiting for counter evidence
- Release notes: list the open device gates and the R07 delivery limitation
- R16: restrict factory management ingress to wired LAN and Wi-Fi station
- R16: prove a slow unauthenticated client cannot delay rollback indefinitely
- R02/R08/R09/R11: privilege-correct enrollment, live baseline, journaled recovery
- R02/R09: packaged privilege-separated USB enrollment and baseline capture
- Assert privilege-separated USB enrollment, never weaken the gate
- R02/R08/R09/R11 coverage — privilege, baseline, journal, capacity
- R02/R08/R09/R11 evidence in settings-rollback and m3-config-recovery
- W4: wire live provisioning and physical repair to packaged settings helper
- R11: fail-closed durable enrollment transaction and physical authorization
- W4: prepare anchor rotation tooling — dynamic key ID, generation counter, CI manifest cross-check
- Changelog, release notes and counter ledger for v2.0.0-rc4
- Keep counter qualification independent of live allocations
- Avoid a TLS close race in the MIPS header limit test
- Fix immutable firmware recovery and privileged settings snapshots (#59)

## 2.0.0-rc4

- Record v2 production review and actionable remediation gates
- Combined RC4 remediation and smooth-cutover plan
- R01: fix CI-failing progress test without weakening filesystem policy
- Add on-device board-probe tiers 0-1 for pre-cutover qualification
- R05: update Mbed TLS to 3.6.8 and coreMQTT to 2.3.1, centralize pins
- R10: make entropy readiness fail closed on the legacy kernel
- R06: unique monotonic release counters via ledger allocation
- R13: exact-commit qualification gates before signing
- R14: immutable signed release artifacts
- Release-integrity review fixes: fail-closed qualification, robust tag retry
- Run the gate on release-critical PR paths
- -Dmbedtls-dir is the source dir, not the work dir
- Fix three CI-only failures found by the gate's first run
- Fix release-tooling suite and factory qualify on CI
- R10 follow-up: the CLI default still seeded from /dev/urandom
- Progress suite: mount a private tmpfs scratch inside the namespace
- Exclude __pycache__ from the input tree digest
- Run_update.sh: cert-window check works on ubuntu-24.04's cryptography 41.x
- R15: ship ReleaseSafe stripped; measured flash budget and profile rule
- R15: CI daemon builds use the ReleaseSafe shipping profile
- R05 follow-up: remove stale 3.6.2 pins from bundle tool and build graph
- R05 follow-up: SBOM carries the real pinned dependency versions
- Zig.yml: remove mosquitto AppArmor profile without apparmor-utils
- R15: every shipping daemon build uses ReleaseSafe; evidence counts updated
- Pin integration to 24.04; find the mosquitto profile by content
- R04: remove the web-to-root SSH authority chain from the manager
- R04: separate root SSH from manager authority on the root side
- Trial gate: revert to 1.2.0 when a v2 boot is not committed
- Factory reset carries the trial-gate files across its wipe
- Preseed overlay builder for a device-bound first boot
- Check 095: run the trial gate, and mutate it to prove the check bites
- How the trial gate works and how to prove it works
- Trial gate: bounded exact-marker read; retry write+verify on readback mismatch
- Preseed/gate review fixes: one validator, strict staging, honored overrides
- Mqtt-tls dirs match the factory layout (root:422 0750)
- Phase A: extract the trial revert env from the live fw_printenv capture
- Wire the Phase A extractor into the trial-gate operator path
- R03/R12: one root-owned transaction, sole health criterion
- R03: migrate integration test suites to trial semantics
- R03: fix integration test fixtures for trial dispatch
- R03: wire configurable status/counter paths for host testing
- Correct what reconcileTrial does with a candidate nobody installed
- The host OTA suite drives one root-owned transaction (R03, R12)
- Drop the probe pid bound the CPU gate needed (R12)
- Probation judges a packed collector (R12)
- R03: preserve recovery state until fallback restart succeeds
- R03: use one clock when waiting for counter evidence
- Release notes: list the open device gates and the R07 delivery limitation
- R16: restrict factory management ingress to wired LAN and Wi-Fi station
- R16: prove a slow unauthenticated client cannot delay rollback indefinitely
- R02/R08/R09/R11: privilege-correct enrollment, live baseline, journaled recovery
- R02/R09: packaged privilege-separated USB enrollment and baseline capture
- Assert privilege-separated USB enrollment, never weaken the gate
- R02/R08/R09/R11 coverage — privilege, baseline, journal, capacity
- R02/R08/R09/R11 evidence in settings-rollback and m3-config-recovery
- W4: wire live provisioning and physical repair to packaged settings helper
- R11: fail-closed durable enrollment transaction and physical authorization
- W4: prepare anchor rotation tooling — dynamic key ID, generation counter, CI manifest cross-check

## 2.0.0-rc3

- Add repo-local release skill and offline 1.2.0 migration preparation (#43)
- Prepare v2 settings migration and close unqualified update activation
- Add independent root-side update verification primitives
- Rehearse signed collector transactions and protect dual-slot fallback
- Document forward-only migration to CZ-TAW1B v2
- Stabilize OTA simulation for release-candidate review
- Isolate fake collector lifecycle in OTA simulation
- Wire shipped root update path with authenticated progress probation

## 2.0.0-rc2

- Enable universe so qemu-user-static installs on the runner
- Pin auto-release to ubuntu-24.04 (26.04 dropped qemu-user-static)
- Install python3-cryptography via apt (PEP 668 blocks pip on 24.04)
- Lint at warning severity (info-level SC2015 is advisory)
- Create mbedtls-work dir before downloading the source tarball
- Accept archive whose first entry is a file under the top dir
- Build native+mips mbedtls; robust publish-map asset handling
- Regenerate SHA256SUMS after signing to cover published assets
- Auto-tag workflow + changelog automation
- Auto-tag needs actions:write to dispatch; correct secret docs
- Declare notes_file input and wire REL_NOTES_FILE
- Changelog skips auto-tag bookkeeping commits and their reverts

## 1.2.0

- Refactor logging system to use different log levels
- Rewrite serial connection handling to improve stability
- Fix Operating_Mode_State and SetOperationMode
- Set powerful and quiet modes independently

## 1.1.1

- Add init script to start GoHeishaMon on boot
- Fix stack overflow in read serial goroutines
- Add buttons functionality to recover connection and original firmware restore process
  documentation
- Add status topic to MQTT

## 1.1.0

- Add TLS support to MQTT
- Change config path to `/etc/config/goheishamon.toml`
- Add install target in Makefile for upgrade process
- Implement a buffer for serial communication to fix wrong header error

## 1.0.192

- Use LEDs to monitor GoHeishaMon process and reset button to restart it.

## 1.0.191

- Tested in CZ-TAW1B
- Kernel updated

## 1.0.166

- Add new topics

## 1.0.159

- Removed a2wmain watch
- Start ssh and www from script
- Home Assistant MQTT Discovery https://www.home-assistant.io/docs/mqtt/discovery/

## 1.0.150

- Moved buttons handling from GoHeishaMon to separate script ( in this way , if GoHeishaMon will
  crash it is still possible to go back to orginal via 3 buttons)
