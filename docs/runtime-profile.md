# Runtime profile decision (R15): ReleaseSafe, stripped

**Decision: every shipped Zig binary is built `ReleaseSafe` with debug symbols
stripped.** Runtime safety checks (bounds, overflow, unreachable, cast checks)
are active on the device. This record is the R15 evidence required by
`docs/v2-production-review.md`: measure both profiles, prefer safety when it
fits, and keep one identical profile across production, release bundles and
probation/fixture builds.

## Measurement (2026-12-03, Mbed TLS 3.6.8 / coreMQTT 2.3.1, Zig 0.16.0)

Two complete factory builds from committed trees, same host toolset, same
pinned inputs (`factory/build.sh`, fresh scratch caches):

| Artifact | ReleaseSmall | ReleaseSafe (stripped) |
|---|---|---|
| collector raw | 865,444 B | 1,229,156 B |
| manager raw | 1,684,308 B | 2,536,068 B |
| buttons raw | 128,068 B | 522,340 B |
| collector UPX 4.2.4 packed | 216,448 B (rc3, 3.6.2) | 360,800 B |
| **rootfs squashfs (XZ)** | **5,001,216 B = 77/101 blocks** | **5,414,912 B = 83/101 blocks** |
| overlay tail (64K blocks) | 24 blocks = 1,572,864 B | 18 blocks = 1,179,648 B |

ReleaseSafe rootfs SHA-256 `e4387dc3cbb58bbd1240022fb7dd23f3f6c673562c5e043f2e75ebe3c3720ac4`;
ReleaseSmall baseline `1b73050c6875c0a0188abee6859d80080e6c6faf0ed649aeedb8aa8c762d6d89`.
The raw size delta (+1.6 MB) compresses to +413,696 B (+6 erase blocks) under
XZ — safety code compresses well. Kernel unchanged (1,245,184 B, 19/23 blocks).

**Unstripped ReleaseSafe is NOT shippable** (collector 6.3 MB, manager 9.0 MB,
buttons 4.3 MB — debug symbols). The build graphs therefore set
`strip = optimize != .Debug`; the buttons `zig build-exe` uses `-fstrip`.

## Why it fits

- Rootfs budget: 83/101 erase blocks, 18 blocks spare inside the partition.
- The measured 1,179,648 B is a nominal overlay tail, not an OTA capacity
  measurement. The signed app asset is packed (360,800 B in this measurement),
  but root's app transaction reserves space for the verified snapshot, a full
  copy of the raw factory collector for rollback, and erase-block headroom.
  The raw factory collector alone exceeds the measured tail. The factory
  image fits; app OTA on its unmodified overlay is not qualified. Keep the
  storage refusal and measure real JFFS2 capacity before relying on OTA.
- The packed safe collector was verified with UPX 4.2.4 (linux/mips format);
  packing stays optional and measured, and the factory manager/fallback ship
  unpacked.

## Safety evidence

- Native unit suites pass with safety checks active: manager 216/216 and
  collector 345/351 (6 justified skips: 4 `tls_handshake_test` cases require
  `MBEDTLS_SSL_SRV_C`, omitted by the client-only config; 2 R01 progress-writer
  cases need a tmpfs CWD, proven 107/107 from a disk CWD run) in ReleaseSafe,
  same results as Debug. No safety panic in any covered path.
- The C components (Mbed TLS, coreMQTT, `mqtt_material.c`, `file_identity.c`)
  compile `-Os -DNDEBUG` as before: C `assert()` is off by design (a firing
  assert on an unattended device is worse than the guarded condition); their
  input handling is covered by the negative suites (malformed manifests,
  reports, certificates, config) and the 3.14 syscall ABI audits.
- Zig-side unsafe casts, integer arithmetic and syscall ABI remain audited by
  the existing suites; ReleaseSafe now also traps violations at runtime
  instead of silently continuing. A trapped violation restarts the affected
  service under procd; the trial gate and recovery watcher are independent.

## Profile consistency rule

Factory image, OTA release bundle, CI daemon builds, and every
probation/transaction fixture or probe MUST use the same profile
(`ReleaseSafe`, stripped). Harness usage lines and CI steps name it
explicitly; `buildinfo` records `manager_target=…/ReleaseSafe`.

## Still open (hardware-gated, not profile blockers)

Peak/steady RSS, startup-to-ready and concurrent update/TLS performance on
the real device, and real JFFS2 reserve under repeated updates, are measured
by the board-probe program and the cutover window
(`docs/v2-rc4-combined-plan.md` §§6, 8). QEMU cannot measure device RSS.