# P4: Local Daemon Progress Signal

- **Status**: Implemented (branch `feat/p4-daemon-progress`)
- **Date**: 2026-12-02
- **Scope**: `zig/src/progress.zig`, `zig/src/main.zig`, integration tests, docs

## Purpose

Provide a local, broker-independent readiness signal that proves the event loop is taking steps, independent of MQTT broker connectivity or serial device availability. This signal enables supervisor-managed signed-app probation by answering the question: "Is the daemon process alive **and making progress**, or just present?"

## Design Principles

1. **Positive proof of progress**: A record with a fresh timestamp but no step advancement is a lie (wedged daemon). The signal writes only when `steps > last_steps AND now_ms >= next_ms`.
2. **Independent of broker/pump**: The signal begins after config validation and event-loop startup, regardless of whether the broker connects or the serial device responds.
3. **Opt-in**: No `--progress-file` = no signal = no behavior change. Older binaries ignore the flags.
4. **Runtime-only tmpfs, verified from the kernel**: The record lives on a volatile filesystem (tmpfs or ramfs) — the only place a write is a memcpy and the flash is never touched. The filesystem is checked with `fstatfs` on the **opened directory descriptor**, not by matching the path against `/proc/mounts`, so a `/var/run → /run` alias is classified by the real filesystem behind it. A nonvolatile or unrecognised filesystem, and any unknown result, is **refused outright**: the daemon logs one clear line, keeps polling the heat pump, and writes and unlinks nothing. There is no "slow write to flash" fallback — that would still persist frequent updates, which the roadmap forbids.
5. **Atomic writes**: Exclusive create, mode 0600, write, rename over destination. No torn reads.
6. **Identity verification**: Records include `pid`, `uid`, `start_ticks` (from `/proc/self/stat` field 22), and `boot_id`. A supervisor compares these against its own view to detect stale records from crashed instances.
7. **Bounded output**: Rate-limited to `interval_ms` (floor 250ms), only on a verified volatile filesystem. Stale after `4 × interval_ms` (min 5000ms).
8. **Private directory, and only our own files**: The record lives in a directory owned by the intended writer UID with mode 0700, read from the kernel (`statx` with `AT_EMPTY_PATH`) on the opened descriptor; a non-private or foreign-owned preexisting directory is refused. The daemon creates, replaces and unlinks **only what it owns** — a regular file with its own UID. A record that is a symlink, a directory, or another user's file is left exactly where it is, and the signal stays off. Intermediate aliases are followed (so `/var/run → /run` works); a final component that is a symlink is not.

## Protocol Version 1

### Record Format

One JSON object per line, terminated by `\n`. Maximum 1024 bytes. All fields are required.

```json
{
  "v": 1,
  "seq": 42,
  "nonce": "act-7",
  "pid": 3392032,
  "uid": 1000,
  "boot_id": "a6873ac6-41fd-405f-b86d-d772af6e4624",
  "start_ticks": 71834140,
  "mono_ms": 718342164,
  "interval_ms": 250,
  "stale_ms": 5000,
  "steps": 150,
  "last_step_ms": 718342100,
  "up_ms": 2024,
  "polls": 150,
  "sent": 300,
  "frames": 150,
  "pump_online": 0,
  "entropy_open": 1,
  "cfg_hash": "0123456789abcdef",
  "cfg_len": 545,
  "unknown_keys": 0
}
```

### Field Semantics

| Field | Type | Description |
|-------|------|-------------|
| `v` | int | Protocol version (1) |
| `seq` | int | Monotonic sequence number, starts at 1, increments per write |
| `nonce` | string | Supervisor-provided correlation token (max 64 bytes) |
| `pid` | int | Process ID (self-reported; supervisor must verify) |
| `uid` | int | User ID running the daemon |
| `boot_id` | string | Kernel boot UUID from `/proc/sys/kernel/random/boot_id` |
| `start_ticks` | int | Field 22 of `/proc/self/stat` (starttime in clock ticks since boot) |
| `mono_ms` | int | Monotonic timestamp (CLOCK_MONOTONIC, milliseconds) |
| `interval_ms` | int | Actual write interval (clamped to floor) |
| `stale_ms` | int | Freshness window (4 × interval_ms, min 5000ms) |
| `steps` | int | Event-loop iterations since startup |
| `last_step_ms` | int | Monotonic time of the most recent step |
| `up_ms` | int | Uptime in milliseconds (mono_ms - boot_ms) |
| `polls` | int | Serial polls completed |
| `sent` | int | MQTT messages published |
| `frames` | int | Heat-pump data frames received |
| `pump_online` | int | 1 if serial link is up, 0 otherwise |
| `entropy_open` | int | 1 if `/dev/urandom` is accessible, 0 otherwise |
| `cfg_hash` | string | Wyhash of the configuration file (16 hex chars, non-cryptographic) |
| `cfg_len` | int | Configuration file size in bytes |
| `unknown_keys` | int | Number of unrecognized config keys (warned, not fatal) |

### Freshness Rule

A record is **fresh** if:

```
now_mono_ms - record.mono_ms <= record.stale_ms
```

A record is **stale** otherwise. A stale record from a crashed instance is not a readiness signal.

### Identity Verification

A supervisor verifies the record's identity by comparing:

1. **PID**: `record.pid == expected_pid` (the PID the supervisor started)
2. **Start time**: `record.start_ticks == kernel_starttime(record.pid)` (field 22 of `/proc/pid/stat`)
3. **Boot ID**: `record.boot_id == /proc/sys/kernel/random/boot_id`

If any check fails, the record is from a different instance (crashed, recycled PID, or forged).

## Supervisor-Side Contract

### Reading the Record

```python
import json
import time
import os

def read_progress(path):
    """Returns (text, parsed) or (None, None) if the file is missing or torn."""
    try:
        with open(path, "rb") as fh:
            raw = fh.read()
        text = raw.decode("utf-8", "replace")
        return text, json.loads(text)
    except (OSError, ValueError):
        return None, None

def is_fresh(record):
    """A record is fresh if its age is within its own stale_ms window."""
    now_ms = time.clock_gettime(time.CLOCK_MONOTONIC) * 1000.0
    return now_ms - record["mono_ms"] <= record["stale_ms"]

def kernel_starttime(pid):
    """Field 22 of /proc/pid/stat, counted from the closing paren."""
    try:
        with open(f"/proc/{pid}/stat") as fh:
            stat = fh.read()
        tail = stat[stat.rindex(")") + 1:].split()
        return int(tail[19]) if len(tail) > 19 else None
    except (OSError, ValueError):
        return None

def verify_identity(record, expected_pid):
    """Returns True if the record names a live process the supervisor started."""
    if record["pid"] != expected_pid:
        return False
    kernel = kernel_starttime(record["pid"])
    if kernel is None or kernel != record["start_ticks"]:
        return False
    try:
        with open("/proc/sys/kernel/random/boot_id") as fh:
            if record["boot_id"] != fh.read().strip():
                return False
    except OSError:
        return False
    return True
```

### Probation Logic

```python
def check_readiness(progress_path, expected_pid, timeout_s=30):
    """Waits for a fresh, identity-verified record with steps >= 2."""
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        _, record = read_progress(progress_path)
        if record is None:
            time.sleep(0.1)
            continue
        if not is_fresh(record):
            time.sleep(0.1)
            continue
        if not verify_identity(record, expected_pid):
            time.sleep(0.1)
            continue
        if record["steps"] < 2:
            time.sleep(0.1)
            continue
        return True  # Ready
    return False  # Timed out
```

### Required Checks

A supervisor **must** verify:

1. **Freshness**: `now_mono_ms - record.mono_ms <= record.stale_ms`
2. **Identity**: `record.pid`, `record.start_ticks`, `record.boot_id` match the kernel's view
3. **Progress**: `record.steps >= 2` (the daemon has taken real event-loop steps)
4. **Sequence**: `record.seq` advances over time (the daemon is still writing)

A supervisor **should** verify:

5. **Configuration**: `record.cfg_hash` matches the expected configuration digest
6. **Unknown keys**: `record.unknown_keys == 0` (no typos in the config)
7. **Pump online**: `record.pump_online == 1` (if the heat pump is expected to be attached)

A supervisor **must not** assume:

- The binary is correct (check executable digest separately)
- The configuration is valid (check `cfg_hash` against the expected digest)
- The daemon is secure (check TLS configuration separately)

## Command-Line Interface

```bash
# Opt-in via command-line flags
goheishamon-zig --progress-file /run/ghm/progress.json \
                --progress-interval 250 \
                --progress-nonce act-7 \
                /etc/goheishamon.toml

# Opt-in via environment variables (older binaries ignore these)
GHM_PROGRESS_FILE=/run/ghm/progress.json \
GHM_PROGRESS_INTERVAL_MS=250 \
GHM_PROGRESS_NONCE=act-7 \
goheishamon-zig /etc/goheishamon.toml
```

### Flags

| Flag | Environment | Default | Description |
|------|-------------|---------|-------------|
| `--progress-file PATH` | `GHM_PROGRESS_FILE` | (none) | Record location. Absent = no signal. The directory must be on a volatile filesystem (`fstatfs`) and, if it exists, owned by the writer with mode 0700. |
| `--progress-interval MS` | `GHM_PROGRESS_INTERVAL_MS` | 250 | Write interval, floored at 250ms. Only applies once the target is accepted; a nonvolatile target is refused regardless of this value. |
| `--progress-nonce TEXT` | `GHM_PROGRESS_NONCE` | (empty) | Correlation token (max 48 bytes). |

### Behavior

- **No flags**: No signal, no directory created, no log lines about the signal.
- **Invalid config**: Daemon exits before signal initialization. No record written.
- **Nonvolatile or unknown filesystem**: One `ERROR signal: ... not on tmpfs or ramfs, refusing` line; the daemon keeps polling the pump and the broker, and writes and unlinks **nothing**. There is no slow-write fallback. The check is `fstatfs` on the opened descriptor, so it is the real filesystem, not the spelling of the path.
- **Insecure or foreign-owned existing directory**: Refused the same way — mode must be 0700 and the owner must be the writer's UID, both read from the kernel via `statx(AT_EMPTY_PATH)` on the descriptor. A record someone else left there is never overwritten or removed.
- **A path that is not ours**: The record itself, or the record directory, being a symlink is refused (`lstat`-style check via `statx(AT_SYMLINK_NOFOLLOW)` and `O_NOFOLLOW`). A link that was not made by this daemon is not replaced, not followed, and not unlinked — not at start, not at a clean stop. Intermediate aliases are fine: `/var/run/ghm/record.json` works when `/var/run` is a symlink to a tmpfs `/run`.
- **SIGTERM**: Daemon removes the record (if it owns it) and exits cleanly.
- **SIGKILL**: Record remains but ages out. Identity verification fails (process is gone).

## Packaging Requirements

**Who reads the record.** The record (mode 0600) lives in a private directory (mode 0700) owned by the daemon's service user, so it is readable only by that user and by a privileged supervisor (root, or a user in the daemon's group with the appropriate ACL). This is intentional: a signal any local process can forge is not a readiness signal. The supervisor therefore runs **privileged relative to the daemon** — systemd `ExecStartPost`/`ExecStopPost`, an `AmbientCapabilities` helper, or a root-owned manager agent — and reads the file as root or as the daemon user. A non-privileged reader must not be expected to see the file; packaging does not loosen the permissions for it.

Because `RuntimeDirectory=ghm` with `RuntimeDirectoryMode=0700` and the service `User=` create `/run/ghm` owned by the daemon user before `ExecStart`, the directory's owner and mode already satisfy the daemon's checks, and the daemon will not attempt to create or re-permission it. Where the supervisor precreates the directory instead, it must match: same UID as the daemon user, mode 0700.

### systemd Service

```ini
[Unit]
Description=GoHeishaMon Zig Daemon
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=goheishamon
Group=goheishamon
ExecStart=/usr/bin/goheishamon-zig \
    --progress-file /run/ghm/progress.json \
    --progress-interval 250 \
    --progress-nonce %{MACHINE_ID} \
    /etc/goheishamon.toml
RuntimeDirectory=ghm
RuntimeDirectoryMode=0700
PrivateTmp=true
ProtectSystem=strict
ReadWritePaths=/run/ghm

# Supervisor-side readiness check
ExecStartPost=/bin/sh -c 'sleep 5 && /usr/local/bin/check-ghm-readiness $$MAINPID'

[Install]
WantedBy=multi-user.target
```

### Readiness Check Script

```bash
#!/bin/sh
# /usr/local/bin/check-ghm-readiness
PID=$1
PROGRESS_FILE=/run/ghm/progress.json
TIMEOUT=30

end=$(($(date +%s) + TIMEOUT))
while [ $(date +%s) -lt $end ]; do
    if [ -f "$PROGRESS_FILE" ]; then
        RECORD=$(cat "$PROGRESS_FILE")
        STEPS=$(echo "$RECORD" | jq -r '.steps')
        RECORD_PID=$(echo "$RECORD" | jq -r '.pid')
        if [ "$RECORD_PID" = "$PID" ] && [ "$STEPS" -ge 2 ]; then
            echo "Daemon ready (steps=$STEPS)"
            exit 0
        fi
    fi
    sleep 0.5
done
echo "Daemon not ready after ${TIMEOUT}s"
exit 1
```

## Limits of Standalone Tests

The integration tests in `zig/tests/integration/run.py` (scenario `progress`) verify:

- ✅ Opt-in behavior (no flags = no signal)
- ✅ Record published with no broker and no pump
- ✅ All v1 keys present, version 1, nonce echoed
- ✅ Record is one bounded line (≤1024 bytes, single newline)
- ✅ Readiness not declared before real steps (steps >= 2)
- ✅ Mode 0600 in a 0700 directory
- ✅ PID, start_ticks, boot_id match the kernel's view
- ✅ Configuration hash and length reported
- ✅ Freshness rule published and sane
- ✅ Sequence and steps advance over time
- ✅ Writes are rate-limited
- ✅ No torn records in concurrent reads
- ✅ Malformed config exits non-zero, no record written
- ✅ Leftover record cleared before first write of new instance
- ✅ SIGTERM removes the record
- ✅ SIGKILL leaves the record, but it ages out
- ✅ Identity verification fails for a stopped instance
- ✅ Environment variables opt in without command-line changes
- ✅ Nonvolatile target refused: no record, no directory created, daemon keeps polling
- ✅ Insecure or foreign-owned existing directory refused without write or unlink
- ✅ A symlinked record is refused, stays a symlink, and nothing appears at its target
- ✅ The scratch runtime path is proven volatile by the kernel, so the positive case means what it says

Covered deterministically as unit tests in `progress.zig` (they need a symlink and a
second filesystem, which is awkward to arrange from the harness):

- ✅ `/var/run`-style alias — a symlinked parent whose target is tmpfs — publishes, creates a real directory, and the same bytes are visible under both names
- ✅ A record directory that is a symlink is refused without create, write or unlink
- ✅ `isVolatileFs` answers from a live descriptor, and stale cleanup touches only files with our UID

The tests **cannot** verify:

- ❌ The binary is correct (supervisor must check executable digest)
- ❌ The configuration is valid (supervisor must check `cfg_hash`)
- ❌ The daemon is secure (supervisor must check TLS configuration)
- ❌ The supervisor's own identity verification logic (out of scope)

## Evidence

Run on the final head of this branch. Both suites use `GHM_IT_TMP` under a fresh, unique
tmpfs scratch path so concurrent runs never share a broker log or a record file.

- **Native unit tests**: `zig build test` → **248/248 pass, 0 skipped** (22 of them in
  `progress.zig`). The new coverage: insecure existing directory refused and left untouched;
  nonvolatile target refused with nothing created; `isVolatileFs` proven from a live tmpfs
  descriptor; a symlinked record refused and left a symlink; a `/var/run`-style alias whose
  parent is a symlink publishes and creates a real directory.
- **Native integration**: `python3 tests/integration/run.py --only progress` → **55/55 pass**;
  the whole `run.py` suite → **126/126 pass** (no regression in plain/tls/mtls/serial/config).
- **MIPS cross-build**: `zig build -Dtarget=mips-linux-musleabi -Dcpu=mips32r2 -Doptimize=ReleaseSmall`
  → ELF32 big-endian O32 soft-float static binary. This run is where the `f_type` width bug
  surfaced: a fixed 64-bit field misclassified tmpfs on the 32-bit target, so `f_type` is now
  the target's `c_long` and the magic is compared after an unsigned reinterpretation.
- **MIPS under qemu-user**: same `--only progress` scenario driven through
  `/tmp/opencode/qemu-mips-static` → **55/55 pass**, including
  `a non-tmpfs target produces no record` (on the host's zfs `/var/tmp`),
  `the scratch runtime path is volatile` (tmpfs correctly detected through `fstatfs`),
  `a world-accessible directory is refused` with no write and no unlink, and
  `a symlinked record is not claimed`.
- **`git diff --check`**: clean across `docs/p4-daemon-progress.md`, `run.py`, and
  `progress.zig`. (Other whitespace notices in the branch diff belong to `OS/RootFS/*.sh`
  and `manager/web/app.js`, which are outside this task's scope.)

### QEMU-user vs on-target identity

Under `qemu-mips-static`, the guest process **is** a host process: it reads the host
kernel's `/proc/self/stat`, so `start_ticks`, `pid`, `uid`, and `boot_id` are the host's
values, and the host-side `_kernel_starttime(pid)` in the harness normally matches exactly.

Two QEMU-only artifacts the **test harness** tolerates (the production supervisor contract
does not, and must not, soften here):

1. **Start-tick jitter.** A few runs showed the guest's recorded `start_ticks` differing by
   ±1–2 clock ticks from the host `/proc/<pid>/stat` sample, because the guest reads its
   own stat line at a different instant than the harness samples it, and the tick boundary
   can fall between the two. The harness applies a ±2 tick tolerance **only when QEMU is
   detected**; native asserts exact equality.
2. **Sequence sampling.** The harness proves stale-record replacement by **identity and
   freshness** (matching pid + start_ticks, `seq >= 1`), not by requiring the polling
   observer to catch the exact `seq == 1` write, which an under-emulated scheduler can
   skip between polls.

Neither is a requirement on real hardware: on-target the process is scheduled normally,
the identity fields are exact, and a supervisor reads the record directly. The harness
comments distinguish these explicitly so a future reader does not mistake a QEMU
convenience for a contract relaxation.

## Future Work

- **Manager reader**: A separate service that reads the record and exposes it via MQTT or HTTP (out of scope for this branch)
- **Factory service**: A provisioning tool that writes the initial configuration and verifies readiness (out of scope)
- **OTA integration**: The manager reader can check the record before marking an update successful
- **Executable digest**: The supervisor should hash the binary and compare it against a known-good value

## References

- Roadmap: `docs/roadmap.md` (P4: Local readiness signal)
- Device management: `docs/device-management.md` (health requirements)
- Implementation: `zig/src/progress.zig`
- Integration: `zig/src/main.zig` (lines 125-195, 240-260)
- Tests: `zig/tests/integration/run.py` (scenario `progress`)
