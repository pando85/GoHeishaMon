# Dependency audit and pin record (R05)

Single source of truth for the C dependency pins: `factory/factory.env`. The
factory build, `manager/scripts/build_mbedtls.sh` and every CI workflow read
those values; no second copy exists. This document records the audit required
by `docs/v2-production-review.md` R05, the advisory applicability analysis for
this exact build configuration, and the bump history.

## Current pins (2026-12-03)

| Dependency | Version | Archive | SHA-256 |
|---|---|---|---|
| Mbed TLS (factory + manager cmake) | 3.6.8 | release `mbedtls-3.6.8.tar.bz2` | `bc54b818e87f49c0b3281dd85d24adaede0e63b4e822e3fbd49c005a38b9595b` |
| Mbed TLS (collector CI source build) | 3.6.8 | GitHub tag `v3.6.8.tar.gz` | `c598679966bb634caa89714fb1b67dc355e99514457f989e0770fd79d2939474` |
| coreMQTT | 2.3.1 | GitHub tag `v2.3.1.tar.gz` | `b8e95044e6ef8381610949b7fe546c5ddf4e52989ce9938209d5dd5f3371b5d7` |
| Zig | 0.16.0 | ziglang.org release | pinned in `factory.env` / workflows |
| UPX (optional packing) | 4.2.4 | host tool, recorded in buildinfo | — |
| musl libc | bundled with Zig 0.16.0 | — | — |
| Dropbear (vendor base) | 2014.63-2 | committed vendor binary | see R04 audit below |
| Linux kernel (vendor) | 3.14 | committed `OS/Kernel` artifact | `b15af9652f0518ac4c6637c8c6081a3c728620fae52ae0c0f218d8cc42a377cf` |

The two Mbed TLS archives carry byte-identical library sources; the release
tarball additionally contains the `framework/` submodule (verified by full
`diff -r` at the 3.6.8 bump). The collector build does not use `framework/`.
The coreMQTT 2.3.1 release was republished upstream on 2026-11-19 "to make the
release immutable"; the pinned digest is of the GitHub tag archive as served
on 2026-12-03 and is re-verified at every build and CI fetch.

## Bump history

- **2026-12-03: Mbed TLS 3.6.2 → 3.6.8** (released 2026-11-16), **coreMQTT
  2.1.1 → 2.3.1** (July 2024, last 2.x release). Pins centralized in
  `factory/factory.env`; workflows resolve versions/digests from it.
  coreMQTT 2.2.0/2.3.0 fixes relevant to this device: keep-alive race
  (#258), timeout/keep-alive overflow handling (#250, #288), empty-string
  publishes (#252), last-received timestamp (#235), strerror correctness
  (#255). coreMQTT 5.x is a major API rewrite — out of scope, tracked
  separately.

## Mbed TLS advisory applicability (this build)

Configuration facts: TLS 1.2 only (`MBEDTLS_SSL_PROTO_TLS1_2`, no TLS 1.3),
`MBEDTLS_NO_PLATFORM_ENTROPY` (manager and collector) plus
`MBEDTLS_NO_DEFAULT_ENTROPY_SOURCES` (collector) — all entropy comes from the
project's own gated source, never the library's platform polling; no ECJPAKE,
no X.509 CRL module, no p256-m driver, no AESNI/PADLOCK (software crypto on
in-order MIPS 24Kc); `MBEDTLS_PKCS5_C` enabled solely for PBKDF2-HMAC-SHA256
password KDF with a fixed project-chosen iteration count.

| Advisory (Nov 2026, fixed in 3.6.8) | Applicability |
|---|---|
| CVE-2026-93843, -115491, -93831, -116375, -115490, -93776 (TLS 1.3 transform/ticket/HRR/version-confusion/resumption) | **Not applicable**: TLS 1.3 compiled out |
| CVE-2026-116462, -90475 (CRL name matching / append allocation) | **Not applicable**: CRL module disabled |
| CVE-2026-90469 (ECJPAKE serialization overflow) | **Not applicable**: ECJPAKE disabled |
| CVE-2026-50582 (PKCS5/PKCS12 unbounded iteration count) | **Low**: no parsing of attacker-supplied PKCS#8/PKCS12 structures; PBKDF2 used only with a fixed local iteration count. KDF cost and login limits are R16 work |
| CVE-2026-93845 (p256-m secret-dependent branches) | **Not applicable**: p256-m driver not enabled |
| CVE-2026-115493, -93833 (Spectre-PHT AES/GCM, cipher CCM) | **Not applicable in practice**: no speculative execution on the in-order MIPS 24Kc target; host-side test builds run on x86 but are not production |
| 4 GiB hash digest bug, numeric OID range fix | Fixed by the bump; inputs here are far below 4 GiB, OID fix hardens certificate parsing |

**CVE-2026-34871 (March 2026, `/dev/urandom` fallback; affects ≤3.6.5):**
not applicable to this build — `MBEDTLS_NO_PLATFORM_ENTROPY` compiles out the
library's platform entropy polling entirely, and 3.6.8 would use `/dev/random`
only where that polling exists. The *underlying concern* (predictable
early-boot randomness on Linux 3.14, which has no `getrandom(2)`) is real for
this device and is owned by **R10**: the project entropy gate must fail closed
on the legacy kernel; see `manager/src/entropy.zig`, `zig/src/entropy.zig` and
`device_identity.sh`. The bump does not change the gate's obligations.

**LTS horizon:** Mbed TLS 3.6 LTS support ends March 2027. Plan the successor
(3.6.x final security releases, then the TF-PSA-Crypto-based line) as separate
work; this pin is current and supported at the time of the bump.

## Other components

- **Zig 0.16.0 / musl:** pinned toolchain; reproducibility is proven by the
  double-build checks. No advisory tracking upstream for the exact pin; the
  runtime-safety profile question is R15.
- **UPX 4.2.4:** optional, measured; the immutable manager/fallback stay
  unpacked unless measurement justifies otherwise (R15).
- **Dropbear 2014.63-2 (vendor binary):** ancient. Known-relevant issues
  include the Terrapin prefix-truncation class (CVE-2023-48795, fixed upstream
  in 2023.83) and older format-string/user-enumeration CVEs. Mitigations in
  this design: key-only auth (no passwords), LAN/VPN-only reachability, no
  internet exposure, and R04 removes all web→root SSH authority. A rebuilt
  modern Dropbear for the MIPS target is the preferred fix and is tracked
  under R04; until then the exposure restriction is the recorded mitigation.
- **Linux 3.14 vendor kernel/userspace:** unpatched legacy OS vulnerabilities
  are documented, not fixable within this project (vendor kernel artifact is
  byte-pinned and proven on the board). The device must stay isolated from
  internet-facing access; management is LAN/VPN only (R16). This residual
  risk is recorded in the cutover approval.