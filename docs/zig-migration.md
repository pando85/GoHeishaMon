# GoHeishaMon 2.0: secure and reliable embedded appliance

Status: proposed design; no production migration is authorized by this document.
Reference implementation: Go on main at 651ec2a21073ee373c861c01807b5f1f6ee3cedd.
The design is intentionally independent of the final choice of MQTT/TLS library and packaging format.

## Motivation and priorities

GoHeishaMon runs on the Panasonic CZ-TAW1/CZ-TAW1B as well as general-purpose hosts. The legacy MIPS 24Kc / Linux 3.14 environment, limited flash and documented Go runtime crashes motivate evaluating Zig. Rewriting in Zig is a means, not the goal.

Priorities, in order:

1. **Security:** secure defaults, least privilege, authenticated transport and trustworthy updates.
2. **Reliability:** predictable bounded resource usage, independent recovery of serial and MQTT connections, safe command handling and recovery from interruptions.
3. **Installation, upgrades and recovery:** straightforward initial USB installation, application-only updates, preservation of configuration and the original Panasonic firmware.
4. **Resource efficiency:** reduce flash/RAM consumption where measured; preserve UPX as an option.
5. Additional Panasonic functionality, only after the above requirements are satisfied.

Non-goals for 2.0: a new heat-pump dashboard, local automation engine, general-purpose REST API, expanded protocol coverage, mandatory automatic updates, a custom Zig fork, or mandatory kernel replacement. Do not remove UPX merely because the implementation changes language. Do not expand privileges or exposed services for convenience.

The narrowly scoped embedded administration interface, signed GitHub OTA updates and physical access recovery are specified in [Standalone device management](device-management.md). They are part of installation and lifecycle management, not an additional telemetry dashboard.

## Baseline and constraints

See [README](../README.md), [Makefile](../Makefile), [current application](../src/taw2mqtt.go), [serial implementation](../src/serial/serialComms.go), and [published releases](https://github.com/pando85/GoHeishaMon/releases).

| Release | MIPS executable (bytes) | UPX executable (bytes) | SquashFS (bytes) |
| --- | ---: | ---: | ---: |
| 1.1.0 (introduced MQTT TLS) | 7,143,639 | 1,711,448 | 6,062,080 |
| 1.2.0 | 6,947,031 | 1,687,460 | 6,037,504 |

These are published historical artifact sizes, not measurements of current main. TLS is already compiled into the Go executable even when disabled in configuration. The existence of a release image does not establish that it fits every device revision or leaves enough overlay space for safe updates.

The firmware targets 16 MiB flash with two firmware sides. A reported rootfs partition size of 6.3125 MiB is a planning assumption, not a universal hardware guarantee. Record actual /proc/mtd, erase-block size, mounted filesystems and free space on supported hardware revisions before setting hard limits. Account for overlay metadata, bad blocks where applicable, configuration, keys, logs and transactional update overhead. Do not treat nominal unused partition bytes as available writable space.

Measured on the owner's CZ-TAW1B (2026-12-01, read-only SSH survey; other revisions may differ):

- QCA9533 rev 2 (CUS531), MIPS 24Kc V7.4, mips32r2 + mips16 ASE, no FPU (soft-float), big-endian; 64 MB RAM, no swap; Linux 3.14.0, QSDK `NHSS.ILQ` r40838 (Qualcomm OpenWrt fork), procd.
- Flash: 16 MiB SPI NOR, 64 KiB erase blocks. Two sides of 6464 KiB rootfs + 1472 KiB kernel each. The kernel cmdline has no separate `rootfs_data` partition: the JFFS2 overlay is carved dynamically from the tail of the active rootfs side, so **overlay size = side size − squashfs size** and any rootfs rewrite destroys the overlay (config, dropbear keys, authorized_keys).
- Current image: XZ SquashFS 5.9 MiB, overlay 512 KiB (244 KiB free). Go binary 1,687,140 B (UPX 1.2.0) lives in `/rom/usr/bin`; no app-only update path exists today — updates are full `fwupdate` side rewrites.
- No RTC and no exposed hwrng; `entropy_avail` 843 bits at ~2 h uptime; kernel predates `getrandom`. TLS cold-boot time/entropy gating is a hard feasibility test.
- Go daemon footprint: VmRSS 8652 KB, 5 threads (baseline for the reduction targets).
- The deployed image is 1.2.0 (2025-11-05) and predates the async-preemption workaround and the serial-reliability fixes on main.
- The production unit is **read-only for all migration testing**: telemetry observation, frame capture and soak monitoring only. Active-command, destructive-update and candidate-soak tests require the simulator, full-system emulation or a spare module.

The existing install target writes firmware using fwupdate and the README warns that it can replace the original firmware. Routine application updates must not use that path. The current init script disables Go asynchronous preemption (see [Go issue 58212](https://github.com/golang/go/issues/58212)). The new implementation must demonstrate actual stability rather than assume that changing languages fixes every observed failure.

## Architecture and platform policy

Use one application implementation with a small platform interface. Keep protocol parsing/encoding, topic definitions, configuration validation, command policy and state machines independent of OS APIs. Evaluate a single-owner event loop using poll and nonblocking serial/network I/O, explicit deadlines and bounded buffers. Any blocking DNS, TLS, subprocess or filesystem operations must not delay serial servicing; use bounded isolated workers if needed. Avoid mandatory thread creation where possible, but prioritize correct behavior over an arbitrary single-thread requirement.

For legacy Linux, evaluate statically linked musl and a conservative POSIX layer (termios/ioctl, read/write, poll, sockets, clocks, files and process management). Do not rely on newer Zig OS abstractions, io_uring, statx, getrandom or newer syscalls without verified fallbacks. Audit executable startup, libc, compiler runtime, allocator, DNS and transitive dependencies, not just application calls. No custom compiler or standard-library fork. See [Zig platform support](https://ziglang.org/download/), [musl documentation](https://wiki.musl-libc.org/supported-platforms.html).

Use a pinned Zig toolchain, explicit MIPS32r2 big-endian soft-float CPU/ABI configuration, and reproducible dependency versions. Preserve the existing Linux AMD64, MIPS and ARMv5 build targets. Validate Windows behavior documented by the project before claiming support; ARM64, ARMv7, MIPSel and RISC-V can be added as tested secondary targets. Never advertise cross-compilation alone as runtime support. Build with runtime safety checks enabled initially; compare size-optimized builds only with equivalent safety guarantees and tests.

Evaluate maintained embedded MQTT and TLS libraries (e.g. Paho Embedded C or other suitable MQTT clients, Mbed TLS or another maintained TLS library). Evaluate licensing, CVE response, feature parity, nonblocking I/O, MIPS soft-float, legacy entropy, memory and flash footprint. Do not implement cryptography or TLS ourselves. No dependency selection is final until the feasibility tests pass.

## Security requirements

- MQTT TLS and mTLS with hostname and chain verification, custom CA and client certificate support. Fail closed on bad certificates/keys, hostname mismatch, untrusted roots, expired certificates and entropy failure; never silently downgrade to plaintext. Preserve explicitly configured plaintext for trusted legacy deployments, with a clear warning. New provisioning should prefer verified TLS.
- Linux 3.14 predates getrandom; audit the TLS library's entropy path and demonstrate safe cold-boot behavior. No insecure PRNG or silent fallback. If secure entropy or trustworthy time is unavailable, do not establish TLS until safe prerequisites are met.
- Enforce Readonly for every mutating heat-pump command, including raw commands and alternative MQTT namespaces. Queries and telemetry remain allowed.
- Validate command syntax, range, authorization policy and frame lengths before enqueueing. Reject invalid hexadecimal input. Reject stale or retained control messages by default; document any deliberate compatibility changes.
- Arbitrary OSCommand over MQTT must not be enabled in the new design. It is removed only once the replacement management and recovery architecture ([device-management.md](device-management.md): embedded HTTPS manager, privileged helper, physical/USB recovery) is implemented and tested, and it must land before cutover. The as-found access inventory and removal sequencing live in [recovery-access.md](recovery-access.md). Until then the running Go daemon and its configuration are left unchanged. Provide narrowly scoped local administrative operations only if required. Document migration for users of the old feature.
- Run the network-facing daemon with least privilege and restricted access to the serial device and configuration. Separate privileged provisioning, updates and recovery from the daemon. Validate that the actual legacy OpenWrt/procd supports the chosen privilege model.
- Do not log secrets; restrict key and config permissions. Reject or redact credential-bearing diagnostic output. Validate USB provisioning input before applying it, with atomic config replacement and last-known-good recovery.
- No shared default root password in new provisioning; prefer SSH public keys, optional restricted management access and explicit physical recovery. Minimize listening services and firewall exposure. Review existing boot scripts, web server, SSH and firmware-side switching independently.
- Sign release manifests/artifacts using an independently provisioned trust root; verify signatures, version policy, architecture, digest and declared size before applying. A checksum downloaded from the same untrusted source is not authentication. Define key rotation/revocation and offline recovery. Prevent unauthorized downgrade while allowing explicit trusted recovery to a previous known-good release.
- Generate an SBOM, audit dependencies and track vulnerabilities for the pinned toolchain and libraries. Build provenance and release CI should use least privilege and protected signing credentials.
- The legacy kernel and bundled userspace are unsupported upstream and remain a residual risk. Recommend isolated IoT networks, narrow broker ACLs and no internet-facing management. Application hardening does not make the legacy OS fully secure.

Security fixes should land in Go independently where feasible, rather than waiting for the rewrite. Verified candidates on main at 651ec2a: ineffective Readonly (declared, never enforced), arbitrary OSCommand (gated only by `EnableCommand`), certificate-load errors logged and ignored (silent degradation), and malformed raw commands still queued after a hex-decode error. Credential logging was not reproduced on current main and needs a targeted audit before being claimed. Since the production device runs Go until cutover, interim risk reduction is configuration-level (owner-approved) rather than new Go feature work.

## Reliability requirements

- Preserve packet checksums, 203-byte telemetry framing and handling of partial frames; bound and validate all buffers. Recognize optional 20-byte frames without implementing new PCB behavior in 2.0.
- Preserve FIFO, bounded queue (currently 256 commands), expiration (currently 120 seconds), and no replay after ambiguous partial writes. Never execute commands after expiry or after uncertain delivery. Do not persist queued control commands across reboot.
- Keep serial polling alive during broker/DNS/TLS outages, including at startup. Bounded reconnect backoff, timeouts, keepalive and subscription restoration. Coalesce telemetry while disconnected rather than accumulating unbounded data; refresh current state after reconnection.
- Recover from USB disappearance, silent serial ports, malformed responses, interrupted writes and network reconnection. Maintain distinct serial and MQTT health state; preserve public availability semantics.
- Supervisor must observe the actual daemon process and restart it on crash or stalled local progress. Do not count external network/broker/heat-pump outages as daemon hangs. Maintain independent physical recovery.
- Use bounded resource budgets, monotonic deadlines, explicit ownership and checked arithmetic on untrusted inputs. Avoid dynamic allocation on the normal serial path where practical. Gracefully handle allocation failure and storage exhaustion.
- Do not require flash writes for routine telemetry. Log with bounded retention. Preserve configuration and credentials across upgrades and power failure.

## Installation, upgrades and recovery

First installation: keep the existing USB/button workflow where supported. Provide clear model-specific instructions, signed download manifests, a configuration validator/generator (prefer host-side tooling), optional CA/client certificate and SSH key provisioning, and a documented way to return to stock firmware. Do not modify the stock firmware side during routine application operations. Explicitly document any first-install vendor limitations and distinguish firmware installation from app installation.

Routine updates: use a small privileged local updater, invoked manually initially; no MQTT remote shell or automatic update requirement. Verify artifact signatures and compatibility before installation; stage an executable on the same filesystem, verify available capacity, fsync where supported, atomically switch the active version, supervise local health and commit or roll back. Test actual JFFS2 durability and power interruption. Preserve configuration, certificates, Wi-Fi, SSH keys and boot scripts; no silent config migration. Keep the factory binary in immutable SquashFS if feasible, and an independent physical recovery route to stock.

Chosen direction, pending P1 size evidence: **one cutover flash of a Go-free factory image with a small immutable Zig fallback in SquashFS, then signed live application updates staged in the overlay.** Because the overlay is sized dynamically as side − squashfs, shrinking the factory squashfs (exploratory ~4 MiB) grows the overlay (~2.4 MiB) enough for a staged app plus reserve; the 512 KiB overlay of the current image cannot hold even one app binary, so app-only updates are impossible before cutover. Any firmware-side rewrite must back up and restore the overlay contents (config, certificates, SSH keys); a nightly config backup already exists on the owner's infrastructure. Keep the A/B firmware sides as the recovery route to stock. Reject updates before mutating live state when space is insufficient. If factory fallback cannot provide equivalent recovery, document the limitation and do not claim atomic rollback to the immediate prior version. Updates of the OS itself are separate explicit operations, with verified partition selection and backup/recovery instructions.

UPX remains supported if it improves the measured installed footprint without compromising compatibility or reliability. Benchmark raw, stripped, size-optimized and UPX-packed binaries, both standalone and inside XZ SquashFS/JFFS2, including startup time, peak/steady RSS and physical flash consumption. Pin and test any UPX loader used. The existing Makefile specifies UPX 4.x due to kernel compatibility. Prefer the simplest packaging that meets the measured safety margins; no mandatory UPX removal.

## Compatibility contract

The pinned Go implementation is an oracle for existing observable behavior, not an authority on security bugs. Capture representative real frames with secrets removed, synthetic boundary cases and existing regressions before porting.

- Exact supported topic names, values, units and numeric formatting; cover all defined mappings among the 95 topic slots.
- Byte-identical valid command frames and checksums; preserve supported command topics, Aquarea2mqtt mode, and serial framing/timing.
- Preserve MQTT subscriptions, QoS, retain, last will, status and refresh behavior except deliberate documented safety fixes.
- Semantically equivalent Home Assistant discovery JSON and stable entity identifiers.
- Backward-compatible TOML settings, config paths and service behavior; explicitly warn/error on deprecated insecure options rather than silently ignoring them.
- Preserve existing supported platforms, installation paths, and recovery procedures where safe.
- Maintain a versioned compatibility exception list with rationale, migration instructions and tests for each intentional security/reliability deviation.

## Test strategy and CI

| Suite | Coverage | Cadence |
| --- | --- | --- |
| Unit/exhaustive | All 256 byte values per single-byte decoder, multi-byte boundaries, frame validation, commands, config and policy | PR |
| Differential | Go and Zig against pinned fixtures and identical serial/MQTT event traces; exact frames and normalized discovery JSON | PR |
| Integration | Real MQTT broker and Python PTY heat-pump simulator; independent namespaces and client IDs; TLS/mTLS, reconnects and cold boot | PR |
| Negative security | Wrong host/CA, expired certificates, malformed keys, no entropy, read-only bypass attempts, retained commands, invalid signatures and downgrade | PR |
| Fault injection | Partial packets/writes, USB loss, DNS stalls, broker loss, memory/storage exhaustion, timing and queue expiration | PR |
| Cross builds | Existing targets, ELF/ABI/CPU inspection; QEMU user-mode execution for supported targets | PR |
| Legacy system | QEMU system-mode MIPS 24Kc (Malta or suitable machine) with actual Linux 3.14 guest; run complete relevant integration suites | PR |
| Packaging | Measure final images, verify signatures, partition budgets and overlay-space assumptions | PR |
| Extended robustness | Fuzz serial/MQTT/config parsers with safety checks, allocator/leak tests, repeated power-cut/update interruption simulation | Nightly/release |
| Hardware-in-loop | Actual CZ-TAW1 and CZ-TAW1B where claimed; verify UART, USB, watchdog, buttons, time/entropy, networking and partition behavior | Release |
| Soak | At least 168 hours on representative physical legacy hardware, with repeated network/serial disturbances and measured RSS/CPU | Release |

QEMU user-mode translates syscalls to the modern host kernel and cannot establish Linux 3.14 compatibility. Full-system emulation validates generic legacy syscalls but not vendor kernel patches or board hardware. Build a reproducible guest kernel and rootfs, pin the toolchain and configuration, and collect test logs. Use strace or equivalent on the guest to audit unsupported syscalls and fallback behavior. Never run two active controllers on the same heat pump. Use a simulator or isolated test device for active command and destructive update tests.

Gate merges to the Zig implementation on relevant CI; keep the Go release path working until the production gate passes. Physical hardware tests should use a trusted self-hosted runner or documented manual procedure, never execute untrusted PR code with access to real devices or signing keys.

## Measurable acceptance gates

| Gate | Requirement |
| --- | --- |
| Security | All negative security tests pass; no unresolved release-blocking security findings; documented legacy OS residual risks |
| Functional compatibility | All supported Go fixtures and regressions pass, except reviewed and tested intentional changes |
| Legacy compatibility | Actual Linux 3.14 system emulation and claimed physical hardware pass, including TLS cold boot |
| Reliability | 168h soak with zero unexpected restarts, bounded queues and no sustained memory growth; recovery tests pass |
| Flash | Signed TLS-enabled image fits verified partition limits with documented operating and update reserve; stock side preserved |
| Upgrade | Tested power interruption at every transition, insufficient-space rejection, configuration preservation and independent recovery |
| Performance | Compare CPU, steady/peak RSS, raw/packed executable size, installed image size and startup time against Go on identical workloads |

A 50% reduction in idle RSS and raw executable size and a <=5 MiB SquashFS are exploratory targets, not promises or prerequisites ahead of security/reliability. Actual flash and rollback requirements override these numbers. Publish benchmark commands, build flags, toolchain/library versions, hardware revision, measurements and limitations. Retain UPX if it wins without compromising higher priorities.

## Implementation plan (independent reviewable PRs)

- [ ] **P0 — Reference and hardening:** add compatibility fixtures, virtual heat pump, broker integration and security regression tests to Go; land urgent Go fixes separately.
- [ ] **P1 — Feasibility:** minimal Zig + libc + MQTT/TLS executable on MIPS, legacy guest and physical board; measure raw/packed images, entropy, time, DNS, serial and storage; choose dependencies and update strategy only with evidence.
- [ ] **P2 — Protocol and core:** pure Zig codecs, data-driven topic definitions, explicit command policy, bounded state machines; differential tests first.
- [ ] **P3 — Transport and service:** serial and MQTT/TLS, configuration, HA discovery, privilege separation, supervisor, observability and fault-injection tests; complete Go parity.
- [ ] **P4 — Installation and update:** signed release flow, USB provisioning, safe overlay updates, recovery and documentation; validate power-failure scenarios and flash budgets.
- [ ] **P5 — Release candidate:** independent security review, complete CI and hardware matrix, soak and measured comparison; publish opt-in candidate and retain supported Go releases until migration is validated.
- [ ] **P6 — Production decision:** only replace Go after all mandatory gates pass. Use the [CZ-TAW1B qualification and cutover checklist](cz-taw1b-cutover.md) to record evidence and owner approval. If feasibility or security fails, retain Go and ship independent hardening and usability improvements. Additional features follow separately.

## Open decisions and evidence required

- Confirm partition/overlay layout and update reserve on each claimed device revision.
- Select and validate Zig version, MIPS ABI and musl build with legacy runtime tests.
- Select maintained MQTT/TLS libraries after feature, entropy, security, license and resource evaluation.
- Confirm privilege separation, supervisor and trusted signing/key-management approach on vendor OpenWrt.
- Decide exact overlay rollback strategy after capacity and durability measurements.
- Determine how to retain or migrate any existing insecure configuration without silently weakening the new defaults.
- Establish hardware testing access and supported platform policy.
- Set the cold-boot time policy for TLS: which service corrects `CLOCK_REALTIME`, how long it takes with and without a reachable server, and what an isolated network does instead. The Zig daemon now compares certificate dates and prints the clock it used, but it does not establish that time is trustworthy, and a board that has not been given the time refuses every TLS broker (see `p3-service.md`, "Time and certificate dates"). This is unresolved and blocks the "TLS cold boot" gate.
- Validate the entropy floor on the target kernel: `POOL_BITS_MIN` (128) is a reasoned value, not a measured one, and `docs/m1-recovery-foundation.md` still lists the cold-boot measurement as open. Decide the same for the optional seed file, which P3 documents but does not wire — `Gate.persist` has no runtime caller.

No hardware experiment, new binary, CVE remediation, or firmware change is delivered by this document. Keep these questions open until evidence exists.
