# v2 RC4: combined remediation and smooth-cutover plan

**Status: plan for review, not an authorization.** Combines the production-readiness
review ([PR #45](https://github.com/pando85/GoHeishaMon/pull/45), `docs/v2-production-review.md`,
findings R01–R17) with the owner's cutover constraints and a smooth-migration design.
Nothing here authorizes a flash, a production mutation, a release, or a gate closure.
The verdict remains **NO-GO** until the evidence below exists and the owner approves
the exact candidate and window separately.

## 1. Owner constraints (recorded 2026-12-03)

1. **One production CZ-TAW1B, no spare.** Destructive qualification on an isolated
   spare is impossible; gates that require it stay **open** and are listed in §9,
   never marked passed.
2. **No planned physical interaction beyond buttons/USB if unavoidable; the owner
   prefers SSH** as in previous 1.x upgrades, and has no physical time to open the
   case. Opening the case + serial is accepted only as an unexercised last-resort
   contingency for the catastrophic-boot case (§5 limits).
3. **Smooth upgrade:** Wi-Fi, MQTT/TLS, Home Assistant identifiers and collector
   settings must carry over; the device must come back reachable on the same network
   without a provisioning gesture (§4).
4. **Minimize the probability of ever needing the contingency** by testing everything
   that can be tested safely on the running 1.2.0 unit before any write (§6).

These constraints deviate from the review's spare-board requirement (R17) and the
cutover checklist's verified-bootloader-access row. The deviation is explicit,
owner-approved, and bounded by the mitigations in §§4–6. Per the review: a gate whose
hardware prerequisite cannot be satisfied stays closed; this plan records owner
acceptance of the residual risk instead of inventing a passing result.

## 2. Verified facts that shape the plan

- **Kernel identity:** the factory kernel, the 1.2.0-tag kernel and HEAD are
  byte-identical (`b15af9652f0518ac4c6637c8c6081a3c728620fae52ae0c0f218d8cc42a377cf`,
  unchanged in git since 1.2.0). `bootm` of the v2 kernel is behavior this board
  already proves; only the rootfs userspace is new at boot. Phase A re-verifies this
  against the *device's* active kernel bytes, not just the repo.
- **Flash map** (from `fwupdate` bootargs, board CUS531, 16 MB): u-boot 256K @0x0,
  u-boot-env 64K @0x40000, rootfs1/rootfs2 6464K @0x50000/0x6A0000, apl 64K @0xCF0000,
  config 64K @0xD00000, kernel1/kernel2 1472K @0xD10000/0xE80000, art 64K @0xFF0000.
  Boot side = persistent `bootcmd`+`bootargs` in u-boot-env. v2 fits: kernel
  1,245,184 B, rootfs 4,997,120 B (77/101 erase blocks; ~1536K overlay tail).
- **Upgrade history:** the device reached 1.2.0 via `make install` (`fwupdate
  fw-write` over SSH). Each such write consumed the then-inactive side; the inactive
  side today is therefore expected to hold an **older GoHeishaMon, not stock
  Panasonic**. Phase A's dump settles this. If it unexpectedly holds the only
  bootable Panasonic copy, the write plan stops (runbook hard rule).
- **`fw-write` semantics:** writes inactive kernel+rootfs with md5 readback, rewrites
  shared `config`, persistently flips boot. `fw-write2` skips the config rewrite but
  still flips boot. Neither is write-only; the cutover uses its own procedure with
  the same proven primitives (`flash_erase`, `dd`, readback) plus SHA-256, no env
  change, no shared-region writes.
- **The factory image ships `fw_printenv`, `fw_setenv`, `flash_erase`** (verified in
  the extracted rc3 image) — the trial gate's revert mechanism exists in the image.
- **Owner SSH keys are a supported build input:** `FACTORY_SSH_KEYS_FILE` stages
  public keys only (≤8192 B, ≤16 lines, format-validated) as
  `/etc/dropbear/authorized_keys`. Dropbear ships with `PasswordAuth off`,
  `RootPasswordAuth off`. This is the R04-compliant "explicit owner-controlled root
  recovery outside web authority" channel.
- **R01 cause confirmed by inspection:** `progress.test.Signal.begin works with both
  file and socket` hardcodes `/tmp/opencode`; the writer requires tmpfs/ramfs
  (`isVolatileFs`), CI runners have disk-backed /tmp, so `sig.w.dirfd >= 0` fails
  there while passing on this host (tmpfs). rc3 was published with that red test —
  exactly the R13 workflow gap.

## 3. What previous upgrades prove — and what they do not

Proven on this exact device: the flash map, `flash_erase`/`dd` writes, `fw_setenv`
boot switching, SSH access, the kernel, and the vendor write-verify pattern. The
cutover reuses all of it. **Not proven:** the v2 userspace boot (new init ordering,
service identities, boot launcher, Zig binaries). Every 1.x upgrade replaced a
GoHeishaMon userspace with a closely related one that had already booted on this
board; v2 is a different userspace. The delta is covered by offline qualification
(10/10 factory checks, boot wiring under the shipped ash), the probe program (§6),
and the trial gate (§5) — not by upgrade history alone.

## 4. Smooth migration: preseeded overlay (constraint 3)

**Decision: carry settings in a device-specific preseeded jffs2 overlay written to
the inactive side's rootfs tail, not via the legacy shared-config importer.**

Rejected alternatives:
- *Re-enable legacy `S09fw`/`uci-load`*: imports the whole legacy `/etc/config`
  (startup scripts, legacy credentials) as root, consumes and erases the shared
  `config` region. Security regression; check 030 asserts it is gone.
- *Bake settings into the squashfs*: breaks the clean reusable image model and
  reproducibility contract; embeds owner material in a build artifact.
- *USB enrollment gesture for first network*: works by design but is a physical
  step the owner wants to avoid; it remains the fallback path if preseeding fails
  validation, and the trial gate (§5) makes a failed preseed recoverable.

Design:
1. **Phase A backup** (read-only, off-device, encrypted): full 16 MB flash dump;
   `/etc/config` (uci wireless/network/dropbear), collector TOML, MQTT TLS material,
   Home Assistant identifiers, approved SSH public keys, u-boot env.
2. **Host-side preparation** (committed tooling, private inputs/outputs):
   - Convert the collector TOML with `scripts/prepare-legacy-config.py` (forces
     `Readonly=true`, `EnableCommand=false`, refuses insecure broker TLS).
   - Translate Wi-Fi/network uci from the backup; validate against the v2 manager's
     `validate_data` rules offline and with the on-device parser probe (§6 tier 1).
   - Build a **jffs2 overlay image** (host `mkfs.jffs2`, big-endian, 64K erase,
     cleanmarkers as the kernel expects) containing: uci network/wireless, the
     published collector TOML slot (`root:422`, 0640), staged MQTT TLS material in
     the helper's slot layout, and `/etc/dropbear/authorized_keys` (owner public
     keys). Ownership encoded via device table; no private keys, no password hashes,
     no legacy scripts, no `OSCommand`.
   - **Manager owner state is NOT preseeded.** Identity is generated on the device
     at first boot under the R10 entropy gate; owner enrollment happens after boot
     through the privilege-correct `import-bundle` path (R02) invoked over the
     owner-key SSH channel — the same uid-423 code path USB enrollment uses.
3. **Write window:** inactive kernel + rootfs + preseeded overlay at the
   erase-block-aligned squashfs end (kernel `mtdsplit`/`mount_root` behavior, same
   mechanism OpenWrt sysupgrade uses). Full-range SHA-256 readback of all three;
   verify env/config/apl/art/active side unchanged against the dump.
4. **Immutable rollback target (P0):** build the device-specific migration SquashFS with `FACTORY_TRIAL_REVERT_ENV_FILE` set to the exact captured legacy boot environment. The gate reads `/rom/etc/gh/trial-revert-env`, never an overlay copy. The preseed builder requires byte-for-byte agreement with that image. Generic offline images lack this input and must not be used for cutover.
5. **Failure behavior:** if the kernel rejects the preseeded jffs2, `mount_root`
   formats a fresh overlay → no Wi-Fi → no network → the trial gate reverts to
   1.2.0 (§5). A bad preseed is therefore recoverable without physical access.
   Host-side validation (`jffs2dump`, structure/ownership checks) plus a read-only
   mount feasibility probe (§6) reduce this probability further.
6. **Privacy:** the preseed image and its inputs are device-bound secrets: encrypted
   off-device storage, never committed, never published, never in logs. The reusable
   factory image stays clean; owner keys enter only via the existing build input.

First boot then looks like: Wi-Fi up from preseed → dropbear up with owner keys →
SSH reachable at the same address → collector publishing MQTT with the migrated
TOML → owner enrolls via SSH `import-bundle` → HTTPS trust established → commit.

## 5. Firmware boot-trial gate (constraints 2 and 4)

New boot-path component, independent of the manager's event loop (R16 starvation
concern): a small root procd-supervised script started early in rc.d order.

- On every v2 boot, read the trial marker from the overlay. **Absent, unreadable or
  uncommitted → armed.** While armed, a bounded timer runs; on expiry the gate
  restores the *exact* `bootcmd`/`bootargs` captured from the device in Phase A via
  `fw_setenv` and reboots into 1.2.0.
- **Commit** is an authenticated owner action over HTTPS (manager → fixed-argv root
  helper → durable marker). Commit persists across reboots; power loss mid-trial
  leaves the gate armed (fail-safe direction is always "return to 1.2.0").
- The gate never trusts overlay bytes as code (R03 reconciliation rule); it reads
  only its own marker and the captured env strings stored in the immutable image or
  a root-only location validated at write time. For this migration the captured environment MUST be in immutable SquashFS; a writable root-only file alone is insufficient.
- **Live revert rehearsal:** after the write window, flip boot with the gate armed
  and do nothing. The device must return to 1.2.0 by itself within the window,
  observable over SSH. This is a non-destructive, real-hardware proof of the
  recovery path before any provisioning is attempted.
- Offline qualification: script suites + mutation checks (gate removed, timer
  broken, wrong env strings, marker spoofing, commit without authentication) in the
  pattern of `checks/090` and `boot-wiring-mutations.sh`.

**Honest limit:** the gate runs only if userspace starts. Kernel identity (§2) and
full readback exclude the bootm and write-corruption cases; a catastrophic
procd/rc.d failure still strands the device, and the only exit is the emergency
contingency (case + serial). The probe program (§6) exists to shrink that
probability as far as physically possible without a spare. The owner accepts this
residual risk explicitly; it is recorded in the cutover approval.

## 6. On-device probe program (constraint 4; closes parts of R17 safely)

All probe scripts are **committed to git before execution** (no ad-hoc remote
mutation), run over the owner's existing SSH on the running 1.2.0, with private
redacted logs. Tiers:

**Tier 0 — pure read-only (no approval beyond SSH access):**
- Flash inventory: `/proc/mtd`, `/proc/cmdline`, `/proc/mounts`, `fw_printenv`,
  `fwupdate cur`; `dd` reads of every region → full 16 MB dump off-device.
  Identify inactive-side contents (host `unsquashfs`); verify active kernel ==
  `b15af965…`; measure real `rootfs_data` size/usage (real JFFS2 headroom, R15/R17).
- Environment: procd/busybox/dropbear versions and applets, `ubus call service list`
  shape (the real-PID-1 JSON gate), `/proc/sys/kernel/random/entropy_avail`,
  GPIO *values* via sysfs/debugfs (polarity reads, no writes), firewall rules and
  interface layout (R16 reachability), USB device tree.

**Tier 1 — execute v2 binaries from tmpfs only (no persistent writes, no service
changes, no serial contention):**
- Real Linux 3.14 ABI probes: the existing `update-probe`/`tls-probe`/progress
  `-creds-` variants under the real kernel — `fstat64`, `SCM_CREDENTIALS`, AF_UNIX
  datagrams, `/proc/<pid>/exe`, `statfs` volatile detection, `clock_gettime64`
  fallback. This replaces qemu-user assumptions with real-kernel evidence.
- `goheishamon-buttons --self-test` (no GPIO writes), manager diagnostics/entropy
  probe, collector config parse of the converted TOML (parse-only; never open the
  pump serial while the 1.2.0 collector owns it).
- Validate the preseeded uci/TOML against the actual v2 parser on the actual kernel.

**Tier 2 — bounded, reversible runtime probes (explicit owner approval per run,
recorded; still no flash writes, no collector disturbance):**
- Register an ephemeral procd test service (fixed name, not `goheishamon`) to prove
  the supervisor PID binding + `SCM_CREDENTIALS` probation chain on real procd as
  PID 1; remove it afterwards. Closes the largest R03/R12/R17 unknown without
  flashing.
- Optional: read-only USB mount probe; GPIO/LED write test (visible, harmless,
  reversible) if the owner wants R08 polarity/timing evidence early.

**Tier 3 — cutover window only (§8):** flash writes, boot selection, first v2 boot,
revert rehearsal, enrollment, commit. Never part of RC remediation.

The review forbids mutating production "as part of this backlog"; tiers 0–1 are
non-mutating (tmpfs execution is ephemeral runtime state), tier 2 requires the
owner's recorded per-run authorization. Reboot-dependent observations (cold-boot
entropy, R10) are deferred to the cutover window's first boot, not performed on
1.2.0 as a test.

## 7. R01–R17 disposition

| ID | Wave | Approach | Closure evidence | Residual / hardware gate |
|---|---|---|---|---|
| R01 | W0 | Test discovers a verified volatile dir (statfs candidates incl. /dev/shm); explicit justified skip if none; keep refusal of persistent fs; add rejected-fs case; restore dumpability on all paths | Reproduce CI failure, green on disk-backed runner, native+MIPS+integration rerun | — |
| R02 | W4 | `import-bundle` manager subcommand under existing privilege drop (uid 423 owns its writes); USB keeps witness; SSH variant = owner-key authority; sessions revoked | Factory-layout UID/GID tests, valid/invalid imports, interruption, space refusal | Real USB gesture end-to-end: cutover window or owner-approved tier-2 |
| R03 | W3 | Dispatch the existing root trial primitive as one durable root-owned transaction (activate→restart→probation→commit/restore); manager displays status; remove bypassing split ops | Packaged scripts + real helper, failure injection at every transition, raw+packed candidates | Real JFFS2 power cuts: **open** (no spare); trial gate + revert rehearsal mitigate |
| R04 | W2 | Remove web→root key-copy and SSH-start authority; dropbear starts only with build-staged owner keys; audit root-side reads (no-follow, ownership, bounded); dropbear CVE audit | Compromised-manager threat model tests at real UIDs; owner SSH channel still works | — |
| R05 | W1 | Mbed TLS ≥3.6.8 (check latest advisories), centralize pins/digests (factory.env, CI, scripts), SBOM update, advisory applicability vs custom entropy callback | Full suites, TLS/mTLS date/chain/host rejection, reproducible artifacts, flash/RSS measured | — |
| R06 | W0 | Durable counter ledger; strictly increasing allocation (rc4 = 2000001); fail closed on corrupt/duplicate history; never rewrite signed artifacts | Concurrency/retry/RC-progression/replay tests; published manifests revalidated | — |
| R07 | W3 | **Keep GitHub fetch disabled for rc4**, documented limitation; offline signed upload is the qualified path; time/CA design stays open | Refusal tests remain green; limitation recorded in release notes | Trusted-time + CA provisioning: **open** |
| R08 | W4 | Data-only USB network repair preserving owner/keys/MQTT/app; re-enrollment separate (R02/R11); AP stays disabled (no hostapd); side-switch stays disabled | Script suites + mutations; GPIO reads via tier 0/2 | Gesture/LED/USB end-to-end on hardware: cutover window; stock recovery: **open** (no Panasonic copy expected; dump is the artifact) |
| R09 | W4 | Capture/validate live uci baseline before remote changes; truthful staged/applied/confirmed; preseed (§4) becomes the first validated baseline; restore independent of browser | First-boot + migration tests, wrong-SSID/timeout/interrupted restore, stale baseline refusal | Real restore on device: cutover window |
| R10 | W1 | Kernel-version-appropriate entropy assurance; no varying-urandom fallback on 3.14; audit collector + device_identity.sh separately; bounded nonblocking | Cold-boot semantics tests + regression on modern Linux; tier-0 reads of real pool | Cold-boot observation: cutover first boot |
| R11 | W4 | Durable generations/journal for credential replacement; preflight capacity; atomic activation; verified live revocation; retryable handout | Interrupt every step, disk-full, USB removal; no mixed-owner state | — |
| R12 | W3 | Consolidate into R03: authenticated advancing progress bound to exact candidate is the sole health gate; remove CPU-jiffies prerequisite | Healthy low-CPU collector commits without broker/pump; stale/frozen/foreign evidence refuses | Real procd binding: tier-2 probe |
| R13 | W0 | Required CI suites at the exact commit before signing; separate read-only build/test from protected signing; factory qualify + manager suites in CI | Intentional failure in each suite blocks publication; rc4 green at tag commit | — |
| R14 | W5 | No `--clobber` of differing bytes; idempotent republish only on identical digest+manifest+signature; testing channel for experimental manifests; protected tags/environment | Replay/tamper/concurrent-publish tests | — |
| R15 | W1 | Measure ReleaseSafe vs ReleaseSmall (raw/packed, squashfs, RSS, startup); prefer safety if it fits; else justify with audits/fuzzing; pin UPX; real overlay reserve from tier-0 measurements | Identical profile across test/production; measured budgets | Real JFFS2 reserve under repeated updates: cutover window |
| R16 | W2 | Firewall/interface validation (tier 0), restrict management reachability; browser trust transfer flow; slow-client starvation: critical timers independent of the single-connection server (trial gate §5 already independent) | Host/Origin/CSRF/rate-limit tests; rollback during slow-client attack | Real LAN/VPN browser trust: cutover window |
| R17 | W0–W6 | Probe program (§6) closes real-kernel ABI, real procd, flash map, JFFS2 headroom, GPIO reads, entropy reads; cutover window closes first-boot/revert/restore observations | Per-row evidence ledger (§9) | Power-cut durability, destructive recovery, pre-cutover 168h soak: **open**, owner-accepted deviation |

## 8. Wave sequence and the cutover window

Dependency order follows the review (privilege/transaction foundations before
enrollment/OTA); R01/CI/counter start immediately in parallel.

- **W0 — release integrity + probes:** R01, R13, R06; probe suite tiers 0–1
  committed and run (read-only). Phase A inventory + full dump + settings backup
  happen here — they are independent of code fixes and inform every later wave.
- **W1 — security foundation:** R05, R10, R15.
- **W2 — privilege boundary:** R04, R16; owner-key SSH design; trial-gate design
  finalized (independent timers).
- **W3 — root OTA:** R03+R12 consolidated; R07 documented-disabled.
- **W4 — provisioning/recovery:** R02, R09, R11, R08; smooth-migration tooling
  (preseed builder + validator); boot-trial gate implementation + mutation suites.
- **W5 — rc4 publication:** unique counter 2000001; full CI green at the exact
  commit (R13); factory rebuild + 10/10 qualify + reproducibility; immutable
  artifacts (R14); release notes state every open gate. rc4 is a **review
  candidate**, not an installable promotion; `Latest` stays 1.2.0.
- **W6 — cutover window (joint, separately approved):**
  1. Re-verify dump freshness; confirm inactive side is not a sole Panasonic copy.
  2. Write-only window: kernel + rootfs + preseed to inactive targets; SHA-256
     readback; protected regions byte-identical. Boot selection untouched.
  3. **Revert rehearsal:** flip boot with trial gate armed, do nothing, observe
     automatic return to 1.2.0 over SSH. Repeat until reliable.
  4. First provisioning boot: flip boot, Wi-Fi/SSH come up from preseed, enroll via
     SSH `import-bundle`, verify HTTPS trust, MQTT/TLS, HA identifiers, read-only
     telemetry. Any failure → gate reverts; iterate.
  5. Commit via authenticated HTTPS; gate disarms; v2 is the normal boot side.
  6. 168 h read-only observation on production (no fault injection, no control
     commands). Keep dump + 1.2.0 side + serial contingency available.
  7. App-only proof afterwards: two signed collector releases with increasing
     counters via manual upload (rc4→rc5), failed-trial rollback offline.

Abort rule unchanged: any ambiguity, readback mismatch, or missed time bound →
stop, revert to 1.2.0 (gate or `fw_setenv` over SSH while 1.2.0 runs), no
improvised partition writes.

## 9. Gate ledger at cutover approval

**Closed by probes/offline evidence before the window:** flash map + inactive
contents, kernel identity on-device, real 3.14 syscall/ABI behavior, real procd
service-list + probation binding (tier 2), real JFFS2 headroom, GPIO polarity
reads, entropy pool reads, firewall/reachability analysis, all R01–R16 code gates
with their suites.

**Closed inside the window (first boot is the evidence):** cold-boot entropy/time
behavior, preseed mount + Wi-Fi restore, enrollment, HTTPS trust, MQTT/HA migration,
live revert rehearsal, commit persistence.

**Remain open — owner-accepted deviation, recorded in the approval:** power-cut
durability at every durable transition on real JFFS2; destructive recovery
scenarios (dead collector + full overlay + lost credentials simultaneously);
pre-cutover 168 h soak; stock/vendor recovery (no Panasonic copy expected);
GitHub direct fetch (disabled). Mitigations: full dump, untouched 1.2.0 side until
commit, trial gate with proven live revert, immutable factory fallback, serial
contingency. The 168 h soak runs post-cutover read-only; a failure there returns to
1.2.0 via the documented route.

## 10. Go/no-go

- **rc4 publication:** W0–W5 complete, R13 suites green at the exact tag commit,
  unique counter, open gates listed in release notes. Publication is not installation
  approval.
- **Cutover:** owner approves exact hashes + window + rollback owner; §9 ledger
  reviewed; revert rehearsal passed; preseed validated; backup restore verified
  off-device. Any unknown → stop.