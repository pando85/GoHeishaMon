# Zig Protocol Core

Pure functions and state machines implementing the Panasonic CZ-TAW1 heat pump
protocol, verified against Go oracle fixtures.

## Module map

| Module | Purpose | Source |
| --- | --- | --- |
| `checksum` | `calcChecksum(data) -> u8`, `isValidReceiveChecksum(data) -> bool` | `src/checksum.zig` |
| `frame` | 203-byte telemetry validation, header check, 20-byte optional frame recognition | `src/frame.zig` |
| `decoders` | 14 single-byte decoders + multi-byte (`getPumpFlow`, `getErrorInfo`) | `src/decoders.zig` |
| `topics` | Data-driven decode table for all 95 topic slots, exact Go value strings | `src/topics.zig` |
| `commands` | Byte-exact encoding for all `Set*` commands + raw hex path | `src/commands.zig` |
| `policy` | Readonly enforcement, input validation before enqueue | `src/policy.zig` |
| `queue` | FIFO, bounded 256, expiry 120s, injectable clock | `src/queue.zig` |

## Running tests

### Native (x86_64)

```bash
cd zig && zig build test --summary all
```

Expected: `22/22 tests passed`

### MIPS32r2 big-endian cross-build

```bash
cd zig && zig build -Dtarget=mips-linux-musleabi -Dcpu=mips32r2 test --summary all
```

Zig test runner handles cross-execution automatically.

### Explicit QEMU verification

```bash
cd zig && zig build -Dtarget=mips-linux-musleabi -Dcpu=mips32r2 test
# Binary is at .zig-cache/o/<hash>/test
/tmp/opencode/qemu-mips-static <binary>
```

Expected: `All 22 tests passed.`

## Test coverage

| Suite | Fixture | Vectors | Assertions |
| --- | --- | --- | --- |
| Checksum vectors | `checksum_vectors.json` | 12 | 12 |
| Checksum roundtrip | `checksum_roundtrip.json` | 6 | 12 |
| Single-byte decoders | `decoders.json` | 14×256 | 3,584 |
| Multi-byte decoders | `multi_byte_decoders.json` | 9 | 9 |
| Topic table metadata | `topic_table.json` | 95 | 665 |
| Full packet decode | `decode_full_packet.json` | 95 | 95 |
| Command encoding | `commands.json` | 36 | 36 |
| Raw value encoding | `raw_values.json` | 3 | 3 |
| Serial frames | `serial_frames.json` | 6 | 18 |
| Header checks | `header_checks.json` | 8 | 16 |
| Queue state machine | (unit) | — | 6 tests |
| Policy enforcement | (unit) | — | 5 tests |

## Fixture consumption

Tests load JSON fixtures from `testdata/` (relative to repo root). The build
sets CWD to `..` to resolve paths correctly.

`docs/compat-fixtures.md` explains fixture layout and regeneration.

## Deviation policy

Where the roadmap mandates safer behavior than Go on INVALID inputs (e.g.,
Rejecting malformed hex before enqueue, Readonly enforcement), the Zig
implementation diverges intentionally. All deviations are documented in
`docs/compat-exceptions.md` with rationale and tests proving the behavior.

On VALID inputs, the implementation maintains exact parity — no silent
deviations are permitted.

## Constraints

- No OS/network I/O (pure computation only)
- No dynamic allocation on normal decode/encode paths
- All buffers bounded and validated
- Compile-time initialized topic table (data-driven, not hardcoded control flow)
- Compatible with Zig 0.16.0, target `mips-linux-musleabi` + `-Dcpu=mips32r2`
