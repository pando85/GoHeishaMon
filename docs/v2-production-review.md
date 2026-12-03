# v2 production readiness review and remediation backlog

**Decision: NO-GO for production cutover.** Review snapshot: [21383b332d82ba41958fbc3c00a7c79b2bcbc422](https://github.com/pando85/GoHeishaMon/commit/21383b332d82ba41958fbc3c00a7c79b2bcbc422), 2026-12-03. Release under review: [v2.0.0-rc3](https://github.com/pando85/GoHeishaMon/releases/tag/v2.0.0-rc3). This document is a handoff for the local implementation agent, not an authorization to deploy, sign, publish, or modify a physical device.

Read [migration design](zig-migration.md), [device management](device-management.md), [cutover gates](cz-taw1b-cutover.md), [release plan](cz-taw1b-v2-release.md) and [legacy migration](cz-taw1b-legacy-migration.md) before changing code. The current qualified stable version remains 1.2.0. Keep stock Panasonic firmware and existing Go release path intact. Scope the factory qualification to CZ-TAW1B; other models require independent evidence.

## How to use this backlog

- Revalidate each finding on the current HEAD before fixing; the reviewed source is pinned below. Distinguish confirmed code defects, deliberately disabled features, risks needing reproduction, and missing evidence. Do not treat every suspected problem as a proven exploitable vulnerability.
- Work in reviewable PRs, reproduce failures with tests first where practical, and include independent review of the combined result. Preserve the existing Go compatibility contract and documented exceptions. Security and reliability precede installation convenience and resource optimization.
- Do not remove fail-closed gates until the replacement implementation passes positive and negative tests. Do not bypass certificate validation, entropy requirements, signature checks, access policy, or stock partition preservation.
- Use the existing test harnesses and minimal standalone architecture (embedded manager, collector and independent recovery). No companion infrastructure or unrelated features. Keep UPX optional and measured.
- Do not flash, change settings, send heat-pump commands, restart, or otherwise mutate the production unit as part of this backlog. Use native tests, isolated simulation, QEMU and an explicitly authorized spare for destructive tests. Do not expose credentials or release signing keys in logs, test fixtures or PRs.
- For each item record the fixing commit/PR, exact tests and results, residual risks, and any hardware-dependent gate. Close only with evidence, not merely a code change. Hardware-dependent items stay open until observed. This review did not execute builds or tests independently; CI results were inspected.

## Summary and traceability

P0 = production blocker; P1 = high priority, resolve or explicitly justify with evidence before cutover. Each checkbox is a tracking item, not an assertion that the fix exists.

| ID | Priority | Status at review | Work |
|---|---|---|---|
| R01 | P0 | Confirmed failing CI; cause suspected | Progress test filesystem isolation |
| R02 | P0 | Confirmed disabled | USB enrollment and privilege-correct recovery |
| R03 | P0 | Confirmed integration gap | Atomic privileged OTA trial/rollback |
| R04 | P0 | Confirmed boundary design gap | Restrict privileged SSH and root-side file operations |
| R05 | P0 | Confirmed outdated dependency | Mbed TLS update and dependency audit |
| R06 | P0 | Confirmed counter collision | Monotonic unique release counters |
| R07 | P0 | Confirmed disabled | GitHub HTTPS/time/trust provisioning |
| R08 | P0 | Confirmed disabled | Physical recovery, network-only repair and stock fallback |
| R09 | P0 | Confirmed integration gap | First network provisioning and real rollback baseline |
| R10 | P1 | Confirmed permissive fallback; hardware risk | Legacy entropy assurance |
| R11 | P1 | Confirmed multi-step writes | Transactional ownership and credential replacement |
| R12 | P1 | Confirmed duplicate heuristic | Authenticated progress as sole OTA probation |
| R13 | P0 | Confirmed workflow gap | Exact-commit release test gates |
| R14 | P1 | Confirmed overwrite capability | Immutable signed release assets and channels |
| R15 | P1 | Confirmed build profile | Runtime safety and footprint qualification |
| R16 | P1 | Confirmed wildcard bind; reachability unverified | Management network exposure and browser trust |
| R17 | P0 | Missing qualification evidence | Full legacy-kernel and physical hardware acceptance |

## R01 — Fix the failing native progress test

- [ ] Reproduce and correct the test without weakening the production filesystem policy.

Evidence: [Zig Tests run 47124272928](https://github.com/pando85/GoHeishaMon/actions/runs/47124272928), code commit d8b691f3792724339464c2d73dcb679e64cdc678. Daemon integration passed; button tests 12/12 passed; native Zig tests reported 334 passed, 12 skipped, 1 failed out of 347. Failure: `progress.test.Signal.begin works with both file and socket`, assertion `sig.w.dirfd >= 0` at [progress.zig:2069](https://github.com/pando85/GoHeishaMon/blob/21383b332d82ba41958fbc3c00a7c79b2bcbc422/zig/src/progress.zig#L2039-L2088). The test uses /tmp/opencode while the writer deliberately requires tmpfs/ramfs. Nonvolatile runner /tmp is the likely cause, not confirmed by an independent run.

Implementation: use a verified volatile test location or dedicated tmpfs fixture; check mkdir and filesystem metadata errors, unique private paths, cleanup and restore process-wide dumpability even on assertion failure. Exercise both supported and rejected filesystems. Do not disable isVolatileFs or relax the real runtime permissions.

Acceptance: reproduce the original failure, pass on CI with disk-backed /tmp and a proper volatile test directory, preserve refusal of persistent storage, rerun native, MIPS and integration checks. Explain each skipped test.

## R02 — Enable usable USB enrollment with correct ownership

- [ ] Replace the intentionally closed USB enrollment path with one that works on the packaged privilege-separated appliance.

Evidence: [usb_recovery.sh:88–105](https://github.com/pando85/GoHeishaMon/blob/21383b332d82ba41958fbc3c00a7c79b2bcbc422/OS/RootFS/usr/bin/usb_recovery.sh#L88-L105), [apply_bundle:622–649](https://github.com/pando85/GoHeishaMon/blob/21383b332d82ba41958fbc3c00a7c79b2bcbc422/OS/RootFS/usr/bin/usb_recovery.sh#L622-L649), [manager init](../factory/overlay/etc/init.d/goheishamon-manager). The root importer would write credentials into a tree read by uid 423; removing the gate alone creates unreadable state.

Implementation: use a bounded, authenticated physical-presence handoff and explicit ownership model. Run manager-state mutations under the manager identity and retain privileged mount, witness and system-config operations separately. Ensure the running service observes the new state and invalidates obsolete sessions. Do not recursively chown an untrusted tree, execute USB content, weaken socket peer checks or make the root helper accept arbitrary paths. Protect the current-boot witness from forgery, replay and symlink races.

Acceptance: real factory-layout UID/GID tests for first enrollment and re-enrollment; valid data imports and invalid data does not mutate live state; old owner access revoked; secure certificate and recovery handout; status and LEDs accurately distinguish success from validation only. Include interruption and insufficient-space tests; see R08–R11. Keep gate closed until these pass.

## R03 — Own OTA activation, probation, commit and rollback at the root boundary

- [ ] Integrate one durable root-owned OTA transaction into the shipped update path.

Evidence: [update.zig:1250–1320](https://github.com/pando85/GoHeishaMon/blob/21383b332d82ba41958fbc3c00a7c79b2bcbc422/manager/src/update.zig#L1250-L1320), [failCommit:1385–1427](https://github.com/pando85/GoHeishaMon/blob/21383b332d82ba41958fbc3c00a7c79b2bcbc422/manager/src/update.zig#L1385-L1427), [update_transaction.zig:218–260](https://github.com/pando85/GoHeishaMon/blob/21383b332d82ba41958fbc3c00a7c79b2bcbc422/manager/src/update_transaction.zig#L218-L260), [update_root.zig](../manager/src/update_root.zig), [gh_update.sh](../OS/RootFS/usr/bin/gh_update.sh). The shipped path splits activation/restart/commit across manager requests. On failed commit it records failure without immediately restoring the running candidate; the root trial primitive already implements a more coherent operation but is not dispatched. Boot recovery is not a substitute for runtime recovery.

Implementation: prefer the existing root trial primitive or an equivalent independently supervised durable state machine. Hold authoritative transaction ownership across activation, restart, probation, commit or restoration. Independently validate signature, compatibility, security counter, size, digest and actual available storage at root; install only the verified snapshot. Keep the manager out of trust decisions. Do not retain externally callable split activation operations that bypass the complete trial. Ensure supervisor restarts, locks, timeout budgets, process-group cleanup, duplicate requests and recovery after helper/manager death are coherent. Check paths and permissions in the extracted factory image. If root probation runs longer than a web request, acknowledge a durable transaction and expose status rather than tying it to the browser. The immutable verified factory app is an acceptable fallback; do not claim immediate previous-version rollback when that is not stored.

Acceptance: execute actual helper, packaged scripts and supervisor wiring with signed raw and packed candidates. Inject failure after each durable transition (including failure of commit, restart, sync and restoration), network/browser loss, helper/manager termination, insufficient storage and power loss. A failed trial must return to a verified executable and restart it, or report a persistent recovery-required state with automatic safe recovery retries. Never report committed on uncertain state or decrease the authoritative counter. Reboot reconciliation must not run arbitrary overlay bytes. Confirm on spare JFFS2 before enabling production OTA.

## R04 — Close privileged SSH and root file-copy boundary gaps

- [ ] Make root access genuinely separate from network-facing manager authority.

Evidence: [helper.zig:148–157](https://github.com/pando85/GoHeishaMon/blob/21383b332d82ba41958fbc3c00a7c79b2bcbc422/manager/src/helper.zig#L148-L157), [api.zig:345–361](https://github.com/pando85/GoHeishaMon/blob/21383b332d82ba41958fbc3c00a7c79b2bcbc422/manager/src/api.zig#L345-L361), [app.zig:410–414](https://github.com/pando85/GoHeishaMon/blob/21383b332d82ba41958fbc3c00a7c79b2bcbc422/manager/src/app.zig#L410-L414), [factory Dropbear config](../factory/overlay/etc/config/dropbear). The manager can request a root cp from a manager-owned file to Dropbear authorized_keys, and start SSH. Passwords are disabled, but root key authorization is not independently constrained. A compromised manager process could acquire privileged shell access through this allowed interface; fixed argv and peer-exe checking do not eliminate that authority. Audit actual Dropbear runtime configuration and symlink/TOCTOU exposure; this is a design gap, not a claim of a demonstrated external exploit.

Implementation: keep SSH disabled by default; remove web-controlled unrestricted privileged key installation or require independently authorized physical enrollment. Prefer an unprivileged diagnostic account if useful, and preserve explicit owner-controlled root recovery outside web authority. Audit every root-side input, including settings, key copy, reset, certificates and update paths: descriptor-based no-follow bounded reads, trusted ownership and parent checks, validated snapshot and atomic writes. No arbitrary commands, path traversal, device-node reads or manager-controlled root shell. Review actual legacy Dropbear version, supported algorithms, forwarding restrictions and relevant CVEs.

Acceptance: exercise a compromised-manager threat model using the actual UID and helper protocol in an isolated test image. Manager cannot authorize root login, copy arbitrary privileged files, execute arbitrary commands, or activate an unsigned app; collector cannot access the helper. Legitimate authorized maintenance and physical recovery still work.

## R05 — Update Mbed TLS and qualify dependencies

- [ ] Replace the pinned Mbed TLS 3.6.2 in both manager and collector with an up-to-date supported security release.

Evidence: [.github/workflows/zig.yml](../.github/workflows/zig.yml), [auto-release.yml](../.github/workflows/auto-release.yml), [factory inputs](../factory/factory.env), [manager TLS config](../manager/config/mbedtls_manager_config.h), [collector TLS config](../zig/lib-config/ghm_mbedtls_config.h). Upstream [releases](https://github.com/Mbed-TLS/mbedtls/releases) include 3.6.8; use at least that or a newer supported 3.6.x after verifying latest advisories. See [CVE-2026-34871](https://mbed-tls.readthedocs.io/en/latest/security-advisories/mbedtls-security-advisory-2026-03-dev-random/) for the legacy Linux entropy issue. The custom entropy callback and TLS 1.2-only config change applicability; do not assert every advisory affects this build. Upstream 3.6 LTS support is scheduled to end March 2027; plan its successor separately.

Implementation: centralize dependency versions/digests across build, factory, scripts and CI; verify official source integrity, update SBOM/provenance and audit coreMQTT, Zig, UPX, musl, vendor kernel/userspace and Dropbear. Record applicable advisories, build flags, mitigations and residual risks. Check updated source/API compatibility and retained legacy entropy callbacks.

Acceptance: native/MIPS full test suites, real TLS/mTLS and HTTPS with hostname/chain/date rejection, malformed input, cold-boot entropy, no plaintext fallback, ABI/syscall checks, reproducible exact artifacts, measured flash and RSS. Document unresolved legacy OS vulnerabilities and isolate the device from internet-facing access.

## R06 — Allocate unique monotonically increasing security counters

- [ ] Separate release identity from a strictly increasing signed counter.

Evidence: [auto-tag.yml:47–55](https://github.com/pando85/GoHeishaMon/blob/21383b332d82ba41958fbc3c00a7c79b2bcbc422/.github/workflows/auto-tag.yml#L47-L55), [auto-release.yml:93–112](https://github.com/pando85/GoHeishaMon/blob/21383b332d82ba41958fbc3c00a7c79b2bcbc422/.github/workflows/auto-release.yml#L93-L112), [manifest.zig:752–754](https://github.com/pando85/GoHeishaMon/blob/21383b332d82ba41958fbc3c00a7c79b2bcbc422/manager/src/manifest.zig#L752-L754). Numeric core ignores the prerelease suffix: RC1, RC2, RC3 and final 2.0.0 derive 2000000 on tag-driven path; auto-tag explicitly passes the derived counter. Equal counters correctly fail replay protection. Revalidate actual published manifests where accessible.

Implementation: serialized allocation backed by durable release history; strictly increasing across distinct releases accepted by the same device/trust domain, including RC-to-RC, RC-to-final, manual dispatch, hotfix and channel transitions. Preserve existing counters and never rewrite already signed artifacts to disguise collisions. Choose next counter above all historical issued counters; fail closed on missing/corrupt history or duplicate allocation. Same exact artifact may be republished idempotently only if its counter, version, digest and signed bytes are identical.

Acceptance: tests for concurrent dispatch, retry, RC progression, final, older version with explicit policy, same-counter different digest and downgrade/replay. Devices that accepted existing counter 2000000 can install the next eligible release with a larger counter.

## R07 — Qualify direct GitHub OTA without weakening TLS

- [ ] Provide an actual deployable trusted time and CA configuration, or explicitly keep GitHub download disabled until qualified.

Evidence: [main.zig:136–147](https://github.com/pando85/GoHeishaMon/blob/21383b332d82ba41958fbc3c00a7c79b2bcbc422/manager/src/main.zig#L136-L147) defaults clock_ok=false and ca_file empty; [factory launcher](../factory/overlay/usr/bin/goheishamon-manager-start) passes neither; [update.zig:1940–1944](https://github.com/pando85/GoHeishaMon/blob/21383b332d82ba41958fbc3c00a7c79b2bcbc422/manager/src/update.zig#L1940-L1944) refuses fetch.

Implementation: use validated time bootstrap appropriate for a board without RTC, with trustworthy persisted or authenticated time evidence and a bounded recovery path. A public NTP response or an epoch floor alone is not proof; do not merely set clock_ok=true. Provision maintained trust anchors and validate hostname, chain, time, redirects and exact signed artifact selection. Keep the signed browser upload path independent of outbound network access. No mandatory external service beyond existing network and public release downloads.

Acceptance: demonstrate one-click download, staging and activation from a qualified release on actual hardware with valid time/trust; wrong CA/host, invalid date, malformed redirect, GitHub outage and insufficient space fail safely. Cold-boot without trusted time refuses download; offline upload still works through trusted local administration. If direct download remains disabled, explicitly document the limitation and keep the original product goal open.

## R08 — Restore reliable physical recovery

- [ ] Implement and qualify recovery that does not depend on existing Wi-Fi, credentials or collector.

Evidence: [buttons/src/main.zig](../buttons/src/main.zig) deliberately dispatches neither AP nor side-switch actions; [usb_recovery.sh](../OS/RootFS/usr/bin/usb_recovery.sh) validates settings.txt without applying. See [release plan](cz-taw1b-v2-release.md) and [recovery design](device-management.md).

Implementation: minimum supported path is physical button + data-only USB network repair preserving owner identity, SSH keys, MQTT settings and app; separate physical owner re-enrollment for loss of all credentials (R02/R11). Validate AP mode and temporary isolated authenticated recovery network if supported. Leave AP disabled with clear documentation if not qualified; working offline USB recovery is non-negotiable. Validate actual GPIO polarity, timing, LED patterns, USB mount ownership and bounded operations, and independent stock/vendor recovery for an unbootable custom side. Do not enable blind firmware-side switching. Never use a shared recovery password or automatic open AP. Preserve bootloader gestures and stock slot/calibration.

Acceptance: real spare with lost Wi-Fi, lost web/SSH credentials, both lost, dead collector, full overlay and interrupted recovery; verified owner recovery without network or old credentials; network-only repair does not wipe MQTT/TLS or identity; recovery handout trustworthy and LEDs truthful. Verify stock recovery independently with exact hardware procedure. If base firmware is unbootable, document physical/vendor recovery rather than promising USB via custom software.

## R09 — Complete initial provisioning and live network rollback

- [ ] Ensure first enrollment creates a reachable, trusted device and that rollback returns to an actually working network.

Evidence: [main.zig:767–802](https://github.com/pando85/GoHeishaMon/blob/21383b332d82ba41958fbc3c00a7c79b2bcbc422/manager/src/main.zig#L767-L802), [runtime.zig:1012–1053](https://github.com/pando85/GoHeishaMon/blob/21383b332d82ba41958fbc3c00a7c79b2bcbc422/manager/src/runtime.zig#L1012-L1053), [config.zig:302–358](https://github.com/pando85/GoHeishaMon/blob/21383b332d82ba41958fbc3c00a7c79b2bcbc422/manager/src/config.zig#L302-L358). Enrollment stages provisioning without guaranteeing application; network mutation refuses missing known configuration. [Cutover checklist](cz-taw1b-cutover.md) notes the saved rollback baseline has not been shown to match live settings.

Implementation: complete physical provisioning with truthful staged/applied/confirmed results; capture and validate a real live network baseline, including relevant UCI state, before a remote change. Preserve configuration not owned by the manager. Require a new authenticated connection over candidate path to confirm. Persist rollback intent, ensure timeout/reboot/manager crash restore independently of browser or current network. Preserve MQTT TLS key generation consistency and verify config actually read by the collector. Reject or recover safely when no baseline exists; no open enrollment as a fallback.

Acceptance: first boot on a clean factory image; migrate legacy supported Wi-Fi/MQTT/TLS settings without restoring legacy root hash or OSCommand; incorrect SSID, static IP, password, firewall and confirmation timeout; power loss and interrupted restore; restore actual working connectivity and verify the result from a browser. Include changes outside the manager and stale baseline tests.

## R10 — Make legacy entropy readiness fail closed

- [ ] Audit both entropy implementations and early-boot identity generation.

Evidence: [manager/src/entropy.zig:95–125](https://github.com/pando85/GoHeishaMon/blob/21383b332d82ba41958fbc3c00a7c79b2bcbc422/manager/src/entropy.zig#L95-L125). If entropy_avail is unavailable the manager permits a successful varying /dev/urandom read to establish readiness. Variation does not establish cryptographic initialization, especially on Linux 3.14. Also inspect [collector entropy](../zig/src/entropy.zig) and [device_identity.sh](../OS/RootFS/usr/bin/device_identity.sh); do not assume they have identical defects.

Implementation: design an explicit kernel-version-appropriate assurance mechanism; unavailable/malformed readiness data cannot be silently treated as success on the legacy target. Evaluate safe /dev/random initialization, approved persistent seed lifecycle and securely provisioned entropy, with bounded nonblocking behavior or a separate worker. Do not equate pool estimate alone to full readiness; document actual kernel semantics and test. No insecure Zig random fallback, predictable keys, or silent plaintext MQTT. Avoid blocking serial operation.

Acceptance: cold boot with no initialized entropy, missing/low/malformed counter, failing/short/static entropy reads, reboot and seed persistence; no keys, session tokens or TLS until safe readiness. Real board observations and regression tests on modern Linux. Verify custom TLS callbacks cannot bypass the gate.

## R11 — Make enrollment and credential replacement transactional

- [ ] Treat password, SSH authorization, recovery credentials and owner-sensitive network/MQTT state as a coherent durable transaction.

Evidence: [runtime.zig:559–635](https://github.com/pando85/GoHeishaMon/blob/21383b332d82ba41958fbc3c00a7c79b2bcbc422/manager/src/runtime.zig#L559-L635) separately writes password state and keys and removes previous owner material; [clearOwnerMaterial](https://github.com/pando85/GoHeishaMon/blob/21383b332d82ba41958fbc3c00a7c79b2bcbc422/manager/src/runtime.zig#L978-L1002); [main.zig:819–875](https://github.com/pando85/GoHeishaMon/blob/21383b332d82ba41958fbc3c00a7c79b2bcbc422/manager/src/main.zig#L819-L875) rotates recovery credential and writes handout after replacement. Power loss or storage errors can leave partial state. Removal of manager files is not by itself proof live OS credentials and collector secrets are revoked.

Implementation: preflight capacity and validate all material before replacing anything; use durable generations/journal with boot recovery, explicit owner reset versus nondestructive credential rotation, atomic activation and verified live revocation. Keep device identity where appropriate, define certificate/key rotation on ownership transfer, ensure old sessions and old SSH authorization are invalidated. If handout cannot be safely produced, avoid irreversible owner lockout; use retryable physical recovery. Root-side cleanup is allowlisted and privilege-safe. Avoid leaking secrets and don't report success on partial provisioning.

Acceptance: interrupt every step, simulate disk full and USB removal; after reboot either previous valid owner or new fully usable owner state (or explicit physically gated recoverable state) with no silent mixed-owner privileges. Old broker/SSH credentials and rollback copies cleared on ownership reset; network-only repair preserves them. Existing sessions revoked; repeat recovery succeeds.

## R12 — Remove duplicate CPU-time probation heuristic

- [ ] Use authenticated advancing event-loop progress bound to the exact supervised candidate as sole authoritative OTA health criterion.

Evidence: [update.zig:890–906](https://github.com/pando85/GoHeishaMon/blob/21383b332d82ba41958fbc3c00a7c79b2bcbc422/manager/src/update.zig#L890-L906), [runtime.zig:125–175](https://github.com/pando85/GoHeishaMon/blob/21383b332d82ba41958fbc3c00a7c79b2bcbc422/manager/src/runtime.zig#L125-L175), [update_progress.zig](../manager/src/update_progress.zig), [update_supervisor.zig](../manager/src/update_supervisor.zig). CPU jiffies do not prove useful work and can remain unchanged for a healthy low-CPU daemon. The new privileged sampler binds kernel credentials, PID, start ticks, executable identity and boot ID to fresh advancing progress. The shipped path still requires the older heuristic first.

Implementation: consolidate with R03; manager shows root-owned trial results, not a competing gate. Audit sender retry/reconnect, UID/GID, socket permissions, exact process selection, boot identity, freshness, sequence/step counters, monotonic deadlines and UPX executable identity on the target. No dependence on an available broker or heat pump. Evaluate supervisor watchdog for real runtime hangs separately from update probation.

Acceptance: healthy low-CPU collector without broker/pump commits; stale/frozen, wrong PID/start time/UID/boot/digest, replayed or foreign progress and respawn sequence do not; failed health restores local factory fallback without network. Exercise the exact shipped binary, supervisor and production probe path, not only injected callbacks.

## R13 — Require release qualification on exact source and artifacts

- [ ] Make signed production publication dependent on complete required CI and explicit acceptance.

Evidence: [.github/workflows/zig.yml](../.github/workflows/zig.yml) covers collector tests and integration but not the complete manager/factory suite; [auto-release.yml](../.github/workflows/auto-release.yml) signs independently of those results. rc3 published as a prerelease while preceding code commit had a failed Zig test; the tag includes a subsequent documentation commit, so do not equate the two SHAs.

Implementation: required PR checks for collector native/cross/integration, manager native and MIPS execution, script/privilege/recovery, signed OTA, release tooling, factory boot wiring and reproducibility. Use existing manager/tests/run.sh, run_update.sh, run_root_transaction.sh, run_update_progress.sh, run_release_tooling.sh, test_scripts.sh, run_qemu_mips.sh, factory/qualify.sh and mutation suites as appropriate. Verify current entrypoint requirements and add missing full-system Linux 3.14 tests. Run applicable suites on exact candidate source and build profile, qualify exact artifact bytes, and fail closed before production signing/publishing. Separate read-only build/test jobs from protected signing and publication jobs; least privilege, pinned actions/toolchains and secret handling. Require owner-controlled approval and hardware evidence for stable promotion; never infer it from workflow_dispatch flags alone.

Acceptance: intentional failure in each mandatory suite blocks production signing/publish; missing/incorrect commit or artifact evidence blocks release; untrusted PR cannot access secrets or physical runners; current candidate all green with explicit justified skips. Preserve experimental source-only publication semantics separately.

## R14 — Make release artifacts immutable and separate trust channels

- [ ] Reject changes to an already published signed release and ensure experimental artifacts cannot enter the normal stable OTA path.

Evidence: [auto-release.yml:271–286](https://github.com/pando85/GoHeishaMon/blob/21383b332d82ba41958fbc3c00a7c79b2bcbc422/.github/workflows/auto-release.yml#L271-L286) uses gh release upload --clobber. Tag path defaults stable manifest channel even for prereleases; GitHub prerelease metadata is not the signed manifest's channel policy.

Implementation: no replacement of signed assets; retry only after matching digest and manifest/signature identity; fail on mismatches and allocate a new version/counter. Use protected tags, protected signing environment, release provenance and independent trust-key verification. Use signed testing channel for experimental releases; ensure stable clients reject testing manifests even via upload unless explicitly switched by an authorized operator and policy permits it. Handle existing stable-channel prereleases explicitly without claiming they can be retroactively revoked by editing GitHub metadata. Document key rotation/revocation and compromised signing response; verify GitHub Latest behavior.

Acceptance: repeated publish of identical bytes is safe; distinct bytes or counter/channel on same release refused; prerelease/test artifact not accepted by normal stable policy; test wrong anchor, modified asset, replay, and concurrent publish. No blanket downgrade bypass.

## R15 — Qualify runtime safety and resource budgets

- [ ] Audit all shipped ReleaseSmall binaries and compare ReleaseSafe.

Evidence: [factory/build.sh:187–240](https://github.com/pando85/GoHeishaMon/blob/21383b332d82ba41958fbc3c00a7c79b2bcbc422/factory/build.sh#L187-L240), [auto-release.yml:180–190](https://github.com/pando85/GoHeishaMon/blob/21383b332d82ba41958fbc3c00a7c79b2bcbc422/.github/workflows/auto-release.yml#L180-L190). Factory and OTA use ReleaseSmall, which disables Zig runtime safety checks by default. Published packed rc3 collector is 216448 bytes vs Go 1.2.0 packed 1687460 bytes (87.2% smaller); this does not include manager and does not prove spare overlay or performance. Historical factory build measurements are in the release plan.

Implementation: test ReleaseSafe and measure raw/packed executable, XZ SquashFS, actual JFFS2 storage, peak/steady RSS, startup and concurrent update/TLS performance. Prefer safety when it fits; justify any ReleaseSmall exception through explicit checked operations, fuzzing, bounds, negative tests and measured need. Audit unsafe casts, integer arithmetic, C parser/FFI and syscall ABI. Pin UPX 4.x if used; keep immutable manager/fallback unpacked unless measurement justifies otherwise. Establish sufficient reserve using actual stage/live/factory bytes and erase blocks; do not assume nominal free space.

Acceptance: identical candidate profile across testing and production, safety-sensitive parsers fuzzed, no unexpected restart or sustained memory growth, no serial starvation, real flash reserve measured with repeated updates and recovery. Update SBOM and reproducible build metadata.

## R16 — Restrict management reachability and establish browser trust

- [ ] Make the embedded HTTPS service safe on the intended LAN/VPN, including enrollment and certificate renewal.

Evidence: [app.zig:395–396](https://github.com/pando85/GoHeishaMon/blob/21383b332d82ba41958fbc3c00a7c79b2bcbc422/manager/src/app.zig#L395-L396) defaults to 0.0.0.0:8443; [factory launcher](../factory/overlay/usr/bin/goheishamon-manager-start) does not override bind. Wildcard bind is confirmed, actual reachability depends on firewall/interfaces. [server.zig](../manager/src/server.zig) handles one connection at a time; [identity.zig](../manager/src/identity.zig) uses self-signed identity. Browser trust and interface restrictions remain unqualified.

Implementation: validate actual device firewall and limit access to approved LAN/VPN paths, deny WAN and forwarding from recovery AP. No direct internet exposure. Establish secure physical certificate trust transfer, SAN/hostname management and renewal on real mobile/desktop browsers without warning bypass; avoid unnecessary identity rotation. Test session/CSRF/origin/Host handling, KDF cost, login limits and request deadlines. Verify a slow unauthenticated connection or concurrent requests cannot indefinitely delay transaction rollback or starve serial servicing; move critical timers into independent supervision if necessary. Disable redundant vendor services and evaluate supported Dropbear release.

Acceptance: intended LAN/VPN clients can securely connect using trusted certificate; unauthorized interfaces cannot; recovery network isolated and time-limited. Host/Origin spoofing, CSRF, session fixation, rate-limit and bounded malformed/slow requests rejected; check recovery/rollback during attack and during hostname/certificate changes. Measure CPU/RSS and retain independent physical recovery.

## R17 — Qualify actual Linux 3.14 and production hardware

- [ ] Collect the evidence required by the existing [cutover checklist](cz-taw1b-cutover.md); no production installation until all mandatory gates are satisfied.

User-mode QEMU translates syscalls through the host kernel. It is not Linux 3.14 system emulation, and full-system Malta emulation is not a Panasonic board. Existing historical reproducibility, native/MIPS and simulation tests are valuable but do not establish the latest exact image on hardware.

Implementation: freeze candidate commit and exact binary/firmware hashes; pin toolchain and dependency digests, build twice, inspect extracted factory image. Reproduce Linux 3.14 full-system integration and audit startup/libc/TLS/serial/progress syscalls. On authorized spare CZ-TAW1B, verify partition selection, stock preservation, calibration, actual JFFS2 capacity, cold-boot entropy/time, manager/helper/watcher independence and privileges, UART/USB, button gestures, valid onboarding and recovery, transactional settings and signed update power cuts. Verify backup/restore and migration of legacy settings and HA identifiers; no legacy password or insecure options restored. Record exact candidate hardware evidence privately where sensitive.

Acceptance: all R01–R16 relevant tests pass and all cutover checklist rows have evidence; 168-hour hardware soak with zero unexpected restarts, no sustained memory growth, bounded queues and repeated network/serial disturbances. Verify independent rollback before requesting explicit production cutover authorization. Observe production read-only for 168 hours after approved migration. Do not perform destructive tests on production.

## Recommended PR sequence

1. **Security/dependencies and runtime safety** — R05, R10, R15.
2. **Privilege and access boundaries** — R04, R16.
3. **Root OTA transaction and GitHub download** — R03, R07, R12; can implement offline signed upload first.
4. **Enrollment, network and physical recovery** — R02, R08, R09, R11.
5. **CI and release integrity** — R01, R06, R13, R14. Start R01 and CI gates immediately, in parallel with other work; never publish production candidates from incomplete tests.
6. **Integrated qualification** — R17 plus combined review of all prior fixes. Hardware-dependent work may be split into separate PRs and evidence documents.

Keep changes focused. The local agent may reorder independent fixes or split work further, but must preserve dependency ordering (privilege/transaction foundations before enabling enrollment or OTA) and maintain this traceability. Add regression tests for every confirmed defect and evidence for each qualified feature. If a hardware prerequisite cannot be satisfied, leave that gate closed rather than inventing a passing result.

## Final go/no-go checklist

- [ ] Current TLS/dependency review and safe entropy.
- [ ] Privilege separation verified in shipped image.
- [ ] Mandatory exact-commit CI suites green.
- [ ] Unique release counter, protected signing and immutable artifacts.
- [ ] First enrollment and all-credentials-lost physical recovery work.
- [ ] Network-only repair and actual network rollback verified.
- [ ] Exact-candidate signed OTA and automatic local rollback work.
- [ ] Trusted HTTPS remote access via existing VPN; GitHub OTA qualified or explicitly outstanding.
- [ ] Linux 3.14 system emulation and actual board compatibility established.
- [ ] Real flash/overlay capacity and power-loss durability measured.
- [ ] Original Panasonic firmware independently recoverable; encrypted backup and tested restore.
- [ ] 168-hour representative hardware soak passed.
- [ ] Owner approves exact hashes and cutover window separately.

The architecture and collector footprint are promising. This backlog is intentionally focused on closing security, reliability and operational gaps rather than adding new features. No claim is made that this static review exhaustively audited every module, reproduced the CI failure locally, verified all CVEs or tested any physical device.
