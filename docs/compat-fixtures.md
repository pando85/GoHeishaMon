# Compatibility Fixtures for Zig Migration

This directory contains golden compatibility fixtures that pin the observable
behavior of the Go implementation. The future Zig port will be differential-tested
against these fixtures to ensure behavioral equivalence.

## Fixture Layout

```
testdata/
├── decoders.json              # All 14 single-byte decoder functions × 256 inputs
├── multi_byte_decoders.json   # Multi-byte decoders (getPumpFlow, getErrorInfo) boundary cases
├── topic_table.json           # Full 95-topic definition table
├── decode_full_packet.json    # Full decode output for a known 203-byte input
├── commands.json              # Exact 110-byte command frames for all Set* handlers
├── raw_values.json            # SendRawValue hex decoding behavior
├── ha_discovery.json          # HA discovery JSON for all sensors and switches
├── config_empty.json          # Config defaults (empty TOML)
├── config_full.json           # Config parsed from goheishamon.toml.sample
├── config_unknown_keys.json   # TOML parsing with unknown keys
├── serial_frames.json         # Valid/invalid 203-byte frames with checksum validation
├── checksum_vectors.json      # calcChecksum() results for representative inputs
├── checksum_roundtrip.json    # calcChecksum + isValidReceiveChecksum consistency
└── header_checks.json         # Header validation (0x71, length, 0x01, 0x10/0x50)
```

## Regeneration

Fixtures are derived from the Go oracle, not hand-written. To regenerate:

```bash
UPDATE_FIXTURES=1 go test ./src/... -run TestCompat
```

This runs all `TestCompat*` tests and overwrites the fixtures with current behavior.
The tests then verify the regenerated fixtures match the code's output.

## Verification

Without `UPDATE_FIXTURES`, the tests verify that the current code produces output
matching the fixtures:

```bash
go test ./src/... -run TestCompat
```

Any deviation indicates a behavioral change that must be reviewed.

## Zig Differential Testing

The Zig port should load these fixtures and verify that its decoders, command
encoders, and discovery generators produce identical output.

### Decoder Functions

Each decoder function is a pure `byte -> string` mapping. The Zig implementation
should reproduce the exact string output for all 256 input bytes.

Example from `decoders.json`:
```json
{
  "function": "getIntMinus128",
  "outputs": {
    "0": "-128",
    "128": "0",
    "255": "127"
  }
}
```

### Command Encoding

Each command handler produces a 110-byte frame. The Zig implementation should
produce byte-identical frames for the same inputs.

Example from `commands.json`:
```json
{
  "handler": "HandleSetHeatpump",
  "input": "1",
  "hex_frame": "f16c011002000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
}
```

### Serial Framing

The Zig implementation must:
1. Validate 203-byte frames with checksum (sum of all bytes == 0)
2. Compute checksums as `(sum ^ 0xFF) + 1`
3. Parse headers: `[0x71, length-3, 0x01, 0x10|0x50]`

### HA Discovery

The Zig implementation should produce identical JSON payloads for Home Assistant
auto-discovery, including:
- Sensor discovery with `device_class`, `unit_of_measurement`, `value_template`
- Switch discovery with `command_topic`, `state_topic`, `payload_on/off`
- Binary sensor discovery with `payload_on="1"`, `payload_off="0"`

## What Is Not Pinned

Some behaviors are not deterministic or depend on runtime state:

- **Map iteration order**: Go's `AllTopics` map iteration is randomized. Tests
  sort by index before comparison.
- **Timestamps**: Command queue expiry uses `time.Now()`. Fixtures capture the
  command bytes, not timing.
- **MQTT connection**: Discovery tests use a fake client; actual MQTT behavior
  (QoS, retained flags) is not fixture'd.
- **Error handling**: Some error paths (e.g., invalid hex in SendRawValue) log
  errors but don't produce output. Fixtures capture the happy path.

## Test Coverage

- `src/compat_decoder_test.go`: All 14 decoder functions, multi-byte decoders,
  topic table, full packet decode
- `src/compat_commands_test.go`: All 12 command handlers with boundary values,
  SendRawValue hex decoding
- `src/compat_discovery_test.go`: HA discovery for 95 sensors + 8 switches
- `src/compat_config_test.go`: TOML parsing (defaults, full sample, unknown keys)
- `src/serial/compat_framing_test.go`: Frame validation, checksum vectors,
  header checks, roundtrip consistency

## Maintenance

When the Go implementation changes intentionally:
1. Review the change to ensure it's a bug fix or intended behavioral change
2. Regenerate fixtures with `UPDATE_FIXTURES=1`
3. Commit the updated fixtures with a clear commit message
4. The Zig port must then be updated to match the new behavior

Do NOT regenerate fixtures to mask bugs. Investigate discrepancies first.
