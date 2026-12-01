# Compatibility Exceptions

This document records intentional deviations from Go oracle behavior in the Zig
implementation. Each entry includes rationale, the affected behavior, and references
to tests proving the new behavior.

## Format

Each entry has:
- **ID**: unique identifier
- **Category**: security, reliability, or correctness
- **Go behavior**: what the Go implementation does
- **Zig behavior**: what the Zig implementation does instead
- **Rationale**: why this is safer/better
- **Test**: which test proves the new behavior

## Exceptions

### CE-001: Readonly enforcement on all mutating commands

| Field | Value |
| --- | --- |
| Category | Security |
| Go behavior | `Readonly` is declared in Config but never enforced. All commands pass through to the serial queue regardless of configuration. |
| Zig behavior | When `readonly = true`, `validateAndEncode` rejects ALL mutating commands (including SendRawValue) with `PolicyError.ReadonlyEnforced`. Only telemetry reads and queries are allowed. |
| Rationale | The roadmap mandates Readonly enforcement as a security requirement (docs/zig-migration.md § Security requirements). Go declares but never checks this field — an acknowledged vulnerability. |
| Test | `policy_test.test.readonly rejects all commands` — verifies all 14 CommandId variants are rejected when readonly=true |

### CE-002: Reject invalid hex in SendRawValue before enqueue

| Field | Value |
| --- | --- |
| Category | Security |
| Go behavior | `HandleSendRawValue` calls `hex.DecodeString(payload)`. On error, it logs the error but proceeds to call `queueCommand(command)` with the partially decoded (or empty) byte slice. This means invalid hex input still queues potentially truncated or empty data. |
| Zig behavior | `validateAndEncode` rejects invalid hex (odd length, non-hex characters) BEFORE enqueue. Returns `PolicyError.InvalidHexChar` or `PolicyError.InvalidHexLength`. No data reaches the queue. |
| Rationale | The roadmap states "Reject invalid hexadecimal input" and "Validate command syntax, range, authorization policy and frame lengths before enqueueing" (docs/zig-migration.md § Security requirements). Queueing empty bytes wastes queue space and creates ambiguous serial writes. |
| Test | `policy_test.test.empty input rejected` verifies empty commands are rejected; `commands.encodeSendRawValue` returns error for odd-length hex and non-hex characters, tested implicitly through the raw_values differential test |

### CE-003: Validate frame length before enqueue

| Field | Value |
| --- | --- |
| Category | Reliability |
| Go behavior | No explicit frame length validation before enqueue. Commands of any length are queued. |
| Zig behavior | `validateFrameLength` checks frame_len >= 2 and <= 111. The queue rejects empty inputs. |
| Rationale | The roadmap states "Validate... frame lengths before enqueueing" (docs/zig-migration.md § Security requirements). A single-byte "command" cannot produce a valid serial transmission. |
| Test | `policy_test.test.frame length validation` |

### CE-004: Bounded queue drops newest, not oldest

| Field | Value |
| --- | --- |
| Category | Reliability |
| Go behavior | When the queue is full (256), Go drops the NEWEST command: "Command queue full (256), dropping the newest command". |
| Zig behavior | Same behavior: returns `QueueError.QueueFull` and does not enqueue. |
| Rationale | No deviation from Go behavior. This entry documents the policy choice: preserving already-queued commands (which were closer to execution) rather than replacing them with newer ones that arrived later. This matches Go and prevents command reordering. |
| Test | `queue_test.test.queue full rejection` |

## Valid input parity

No deviations are permitted on valid inputs. The differential tests load all fixture
vectors and verify byte-exact, string-exact parity:
- 3,584 decoder assertions (14 functions × 256 inputs)
- 36 command encoding vectors
- 95 topic table entries (metadata + full packet decode)
- 12 checksum vectors + 6 roundtrip cases
- 6 serial frame + 8 header check cases
