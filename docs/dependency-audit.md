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
| Dropbear (vendor base) | 2014.63-2 | committed vendor binary | see the Dropbear section below |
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

## Dropbear 2014.63-2 advisory applicability (this binary)

The image ships a vendor-built Dropbear; `OS/RootFS/usr/sbin/dropbear` is a
committed binary (MIPS big-endian, dynamically linked against
`/lib/ld-uClibc.so.0`, ident `SSH-2.0-dropbear_2014.63`). Everything below was
read out of that file rather than from a release note, because the release note
describes upstream and not this build:

```sh
strings -a OS/RootFS/usr/sbin/dropbear | grep -E "^(aes|hmac|diffie|kex|ssh-|ecdsa|chacha)"
```

| Aspect | This build |
|---|---|
| Ciphers | `aes128-cbc`, `aes128-ctr`, `aes256-cbc`, `aes256-ctr` |
| MACs | `hmac-md5`, `hmac-sha1` |
| KEX | `diffie-hellman-group1-sha1`, `diffie-hellman-group14-sha1`, `kexguess2@matt.ucc.asn.au` |
| Host keys | RSA, DSS (`dropbearkey -t` offers `rsa`, `dss`) |
| Public-key types in `authorized_keys` | `ssh-rsa`, `ssh-dss` only — no `ssh-ed25519`, no `ecdsa-sha2-*`, no `sk-*`, no libsodium |
| Server flags accepted | `-b -r -R -F -E -w -s -g -B -j -k -a -p -P -W -K -I` |
| `authorized_keys` options parsed | `command="`, `no-pty`, `no-port-forwarding`, `no-agent-forwarding`, `no-X11-forwarding` |

### CVEs in range for a pre-2016.74 server

- **CVE-2016-7406** — format string in the handling of client-supplied username
  and host strings, remote code execution; fixed upstream in 2014.63's successor
  line at 2016.74. This binary predates the fix, so it is in range. Whether the
  vulnerable call site is reachable in *this* configuration (password logins off
  with `-s`, no forced command, so no `-c` expansion) was not established; it is
  treated as live. That is the reason R04 does not stop at narrowing the manager's
  requests and instead makes the listener conditional: a device with no staged
  owner keys has no Dropbear process for anybody to talk to.
- **CVE-2016-7407 / CVE-2016-7408** — the same advisory batch, in `dbclient`'s
  handling of its own `-c`/`-m` arguments: client-side, requires a user to run
  `dbclient` with attacker-controlled arguments. The image ships `dbclient`;
  nothing in this product invokes it, so this is recorded and not mitigated.
- **CVE-2016-7409** — local information disclosure through `-v`, conditional on
  the build having `DEBUG_TRACE`. This binary has no trace strings, so it does
  not apply.
- **CVE-2023-48795 (Terrapin)** — requires `chacha20-poly1305@openssh.com` or an
  encrypt-then-MAC (`*-etm`, `umac-*`) algorithm to perform the
  message-prefix truncation. This build offers neither family (the table above is
  the complete set), so the attack does not apply to it. Recorded here so the
  next audit does not have to re-derive it.
- **Legacy handshake strength** — SHA-1 KEX and MACs, `diffie-hellman-group1`
  (1024-bit), RSA-only host keys with SHA-1 signatures. This is an integrity and
  downgrade concern on a network the operator does not fully control, mitigated
  by the deployment rule that the device is LAN/VPN-only and never reachable from
  the internet (R16), not by anything in this binary.

### Restrictions this product imposes on it

- `/etc/init.d/dropbear` refuses to start unless `/etc/dropbear/authorized_keys`
  is a regular, non-symlink, root-owned file of mode `0600` (or stricter) inside a
  directory nobody but its owner can write, non-empty, at most 8192 bytes and 16
  lines, and composed entirely of lines that begin with an allowed public-key
  algorithm. The bounds are the ones `factory/build.sh` applies to
  `FACTORY_SSH_KEYS_FILE`; `manager/tests/test_scripts.sh` reads the line pattern
  and both numbers out of each file and fails unless they are identical.
- The daemon is started with `-s` and `-g` (no password logins, and no root login by
  password) and `-j -k` (no local, no remote TCP forwarding), and never with `-a`. It
  is also deliberately **not** started with `-w`: that flag disallows root logins
  outright, and a root shell for the owner is the only thing this daemon exists to
  provide. `RootLogin` therefore stays at its validator default of `1` in both
  packaged configs, and `manager/tests/test_scripts.sh` fails the build if either of
  them sets it off.
- The factory image also locks the root password in `/etc/shadow` (recorded in
  `factory/checks/040-credentials.sh`), so `-s`/`-g` are belt and braces rather than
  the only thing standing between a passphrase and a shell.
- The manager (uid 423) has no operation that writes, copies, reads, installs, or
  removes anything at that path, and no endpoint that asks for one (R04).

### Residual risk, accepted for v2

1. **Forwarding cannot be denied by flag.** 2014.63's server has no option for
   X11 or agent forwarding — they arrived in later releases. The only mechanism in
   this binary is the per-key `no-X11-forwarding` / `no-agent-forwarding` /
   `no-port-forwarding` options, and the staging path accepts only bare key lines,
   because `factory/build.sh` rejects any line beginning with an option. So an
   owner's key can request forwarding once it has authenticated as root. The
   follow-up is either to let the staging path and the gate accept a *restricted*
   option set (exactly those three, nothing else), or to replace the binary; both
   touch `factory/build.sh`, which is outside R04. `TCPForwarding` is the one
   posture `dropbear_instance` can enforce, and it does.
2. **The algorithm allowlist is wider than the server's capability.** An owner who
   stages an `ssh-ed25519` key — which is what most people have — will find it
   cannot authenticate, and the gate will not tell them, because the gate matches
   `build.sh`. Until the binary is replaced, an owner key for this device has to be
   RSA. The Access page says so; `factory/build.sh` rejecting a type this build
   cannot verify is the follow-up that would make it impossible to get wrong.
3. **The pre-auth format-string class is still in the shipped binary.** The
   mitigations are the conditional listener above and LAN/VPN-only reachability.
   The fix is a current Dropbear built for `mips-linux-musl` big-endian, staged
   from `factory/overlay` and only after it passes the qemu-mips authentication
   smoke (`manager/tests/run_qemu_mips.sh`). That build was **not** produced in
   the R04 branch; R04 removed the web-to-root authority chain, which is what R04
   was scoped to, and the binary replacement is tracked as its own work item.

## Other components

- **Zig 0.16.0 / musl:** pinned toolchain; reproducibility is proven by the
  double-build checks. No advisory tracking upstream for the exact pin; the
  runtime-safety profile question is R15.
- **UPX 4.2.4:** optional, measured; the immutable manager/fallback stay
  unpacked unless measurement justifies otherwise (R15).
- **Dropbear 2014.63-2 (vendor binary):** audited above rather than
  summarised here, because the applicable set turned out not to be the one
  people quote: Terrapin does not apply to this build (no ChaCha20-Poly1305,
  no encrypt-then-MAC), the 2016.74 format-string class does, and the binary
  cannot verify the ed25519 keys an owner is most likely to stage. The R04
  boundary work plus the conditional listener in `/etc/init.d/dropbear` are
  the mitigations for this release; replacing the binary is tracked as its own
  item.
- **Linux 3.14 vendor kernel/userspace:** unpatched legacy OS vulnerabilities
  are documented, not fixable within this project (vendor kernel artifact is
  byte-pinned and proven on the board). The device must stay isolated from
  internet-facing access; management is LAN/VPN only (R16). This residual
  risk is recorded in the cutover approval.