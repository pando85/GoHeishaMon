# P1 Feasibility Spike — Zig on MIPS32r2 BE soft-float

## Target

| Property | Value |
|---|---|
| SoC | QCA9533 |
| CPU | MIPS 24Kc V7.4 |
| ISA | mips32r2, mips16 ASE |
| FPU | None (soft-float) |
| Endianness | Big-endian |
| Kernel | Linux 3.14.0 (QSDK/OpenWrt fork) |
| Rootfs budget | 6464 KiB (target squashfs ~4 MiB) |
| Go reference | raw 6,947,031 B / UPX 1,687,460 B / squashfs 6,037,504 B |

## Toolchain Versions

| Tool | Version | Path |
|---|---|---|
| Zig | 0.16.0 | `/usr/bin/zig` |
| Go | 1.27 | (reference only) |
| UPX | 4.2.4 | `/usr/local/bin/upx` |
| llvm-strip | (Zig bundled) | `/usr/bin/llvm-strip` |
| qemu-mips | 7.2.0 (static) | `/tmp/opencode/qemu-mips-static` |

## Build Commands

```bash
# Target triple and CPU
zig build -Dtarget=mips-linux-musleabi -Dcpu=mips32r2

# Debug
zig build -Dtarget=mips-linux-musleabi -Dcpu=mips32r2 -Doptimize=Debug

# ReleaseSmall
zig build -Dtarget=mips-linux-musleabi -Dcpu=mips32r2 -Doptimize=ReleaseSmall

# Strip
llvm-strip --strip-all <binary> -o <stripped-binary>

# UPX
/usr/local/bin/upx --best <binary>
```

## Zig 0.16.0 Notes

### Target Naming
- Target triple: `mips-linux-musleabi` (big-endian MIPS32, musl, soft-float EABI)
- CPU: `mips32r2`
- Available MIPS CPUs in 0.16.0: mips32, mips32r2, mips32r3, mips32r5, mips32r6 (and corresponding `el` variants)

### API Changes (vs 0.13/0.14)
- `std.io` removed; replaced by `std.Io` (capital I) with new `Io`, `Writer`, `Reader`, `File` types
- `std.posix.write` removed; use `std.os.linux.write(fd, ptr, len)` for raw syscall
- `std.posix.termios` → `std.os.linux.termios` (MIPS-specific layout: iflag, oflag, cflag, lflag, line, cc — no ispeed/ospeed)
- termios fields are packed structs (not plain integers); baud rates via `linux.speed_t.B9600` enum
- `CS8` is `linux.CSIZE.CS8` (enum field in `tc_cflag_t.CSIZE`)
- `build.zig`: `source_file` renamed to `root_source_file`; use `b.path()` for paths
- `zig strip` command removed; use `llvm-strip --strip-all`

## ELF Verification

```
$ readelf -h zig-out/bin-release/hello
  Class:                             ELF32
  Data:                              2's complement, big endian
  Type:                              EXEC (Executable file)
  Machine:                           MIPS R3000
  Flags:                             0x70001005, noreorder, cpic, o32, mips32r2

$ readelf -A zig-out/bin-release/hello
  ISA: MIPS32r2
  GPR size: 32
  CPR1 size: 0           ← no FPU registers
  FP ABI: Soft float
  ISA Extension: None
```

**All verified:**
- ✅ ELF32
- ✅ Big-endian
- ✅ MIPS R3000
- ✅ mips32r2 ISA
- ✅ O32 ABI
- ✅ Soft-float (CPR1 size = 0)
- ✅ Statically linked (no dynamic section)
- ✅ EXEC type (not DYN — true static binary)

## Size Table

### Hello World

| Configuration | Size (bytes) | Ratio vs Go raw |
|---|---:|---:|
| Debug | 4,150,948 | 59.7% |
| Debug stripped | 1,913,704 | 27.5% |
| Debug stripped + UPX | 548,348 | 7.9% |
| **ReleaseSmall** | **18,304** | **0.26%** |
| **ReleaseSmall stripped** | **2,556** | **0.04%** |
| ReleaseSmall stripped + UPX | N/A (too small) | — |

### Serial Smoke (termios)

| Configuration | Size (bytes) | Ratio vs Go raw |
|---|---:|---:|
| Debug | 4,155,428 | 59.8% |
| Debug stripped | 1,915,768 | 27.6% |
| Debug stripped + UPX | 548,940 | 7.9% |
| **ReleaseSmall** | **18,640** | **0.27%** |
| **ReleaseSmall stripped** | **2,892** | **0.04%** |
| ReleaseSmall stripped + UPX | N/A (too small) | — |

### Go Reference

| Configuration | Size (bytes) |
|---|---:|
| Go raw MIPS | 6,947,031 |
| Go UPX | 1,687,460 |
| Go squashfs | 6,037,504 |

### Key Finding

**Zig ReleaseSmall stripped binaries are ~2.5 KiB** — three orders of magnitude smaller than Go. Even with MQTT+TLS added, the Zig binary should fit comfortably within the 4 MiB squashfs budget. UPX cannot compress these further (reports "file is too small"), which is a good problem to have.

## Execution Proof

Both binaries run successfully under qemu-mips-static (v7.2.0):

```
$ qemu-mips-static zig-out/bin-release/hello
Hello from Zig on MIPS32r2 BE soft-float!
sizeof(usize) = 4 (expect 4 on 32-bit MIPS)

$ qemu-mips-static zig-out/bin-release/serial_smoke
Serial smoke test — compile-only verification
sizeof(termios) checked — struct exists
MIPS termios fields: iflag, oflag, cflag, lflag, line, cc
B9600 and B115200 constants: OK
CS8, CREAD, CLOCAL fields: OK

termios compile check: OK
```

## Kernel 3.14 Compatibility Risks

Zig 0.16.0 std lib exposes newer syscalls that don't exist on kernel 3.14:

| Syscall | Added in kernel | Risk |
|---|---|---|
| `getrandom` | 3.17 | **HIGH** — Zig's `std.Random` may use this at startup for hash seeds / stack canary. No RTC + no hwrng on CZ-TAW1B means no entropy source. |
| `statx` | 4.11 | Medium — used by some file stat paths; fallback to `fstatat` likely exists |
| `openat2` | 5.6 | Low — unlikely used by default |
| `copy_file_range` | 4.5 | Low — not used by default |
| `close_range` | 5.9 | Low — not used by default |

### Mitigations Needed
1. **getrandom**: The biggest risk. Must audit whether Zig's startup path calls it. If so, may need to provide a fallback (e.g., read `/dev/urandom` or use a fixed seed). The CZ-TAW1B has no RTC and no hwrng, so entropy is a real problem.
2. **strace audit**: Milestone 2 should run the binary under `strace` (via qemu-mips -strace or system-mode) to capture the exact syscall sequence and verify no unsupported calls.

## MQTT/TLS Library Candidates (Research Only)

| Library | Language | License | Size estimate | Legacy entropy notes |
|---|---|---|---|---|
| **Paho Embedded C** | C | EPL-2.0 / EDL-1.0 | ~50-100 KiB | No TLS built-in; pair with Mbed TLS. MQTT 3.1.1 focused. |
| **Mbed TLS** | C | Apache-2.0 | ~200-400 KiB (configurable) | Supports custom entropy sources via `mbedtls_entropy_add_source()`. Can use `/dev/urandom` or fixed seed. Well-suited for constrained devices. |
| **wolfSSL** | C | GPL-2.0 (commercial available) | ~100-200 KiB (configurable) | Supports custom RNG. Has "single-shot" API for minimal entropy. |
| **bearssl** | C | MIT | ~70-150 KiB | Designed for small embedded. Uses `br_prng_seeder` for entropy; can work with limited sources. |
| **Eclipse Calver MQTT-C** | C | MIT | ~20-40 KiB | Transport-agnostic, no TLS. Pair with any TLS lib. |
| **zig-mqtt** (if exists) | Zig | varies | unknown | Native Zig would avoid C interop overhead; check ecosystem maturity. |

### Recommendations for Further Evaluation
1. **Mbed TLS + Paho Embedded C** — proven combination, Apache-2.0 license, excellent constrained-device support, custom entropy API
2. **bearssl + MQTT-C** — smallest footprint, MIT license, but less MQTT feature-complete
3. **wolfSSL** — if commercial license is acceptable, smallest TLS footprint with good embedded support

### Legacy Entropy Considerations
- CZ-TAW1B has no RTC, no hwrng, kernel 3.14 (no getrandom)
- Must provide custom entropy source to TLS library
- Options: read `/dev/urandom` (may block at boot), use MAC address + uptime as seed, or accept reduced security for initial connection
- Mbed TLS `mbedtls_entropy_add_source()` is the most flexible option

## Blockers / Decisions Needed

1. **getrandom syscall** — Must verify whether Zig 0.16.0 startup uses it. If yes, need fallback strategy for kernel 3.14.
2. **MQTT/TLS library selection** — Research done; decision needed in Milestone 2.
3. **Serial port configuration** — termios compiles; actual hardware testing on CZ-TAW1B needed.
4. **Memory constraints** — QCA9533 has limited RAM; must profile actual memory usage with MQTT+TLS stack.

## What Passed

- ✅ Zig 0.16.0 cross-compilation for mips-linux-musleabi with mips32r2 CPU
- ✅ Big-endian, soft-float, static musl linkage
- ✅ ELF verification (readelf -h/-A)
- ✅ Execution under qemu-mips-static
- ✅ termios/serial API availability for MIPS
- ✅ Tiny binary sizes (2.5 KiB stripped)
- ✅ UPX 4.2.4 compatibility (for larger builds)

## What Failed / Blocked

- ⚠️ UPX cannot compress ReleaseSmall stripped binaries (too small — not a real failure)
- ⚠️ Kernel 3.14 syscall compatibility not yet audited (deferred to Milestone 2)
- ⚠️ No hardware execution yet (requires CZ-TAW1B access)

## Reproducibility

Run `./build.sh all` to reproduce all builds, then `./build.sh run` for qemu execution.
