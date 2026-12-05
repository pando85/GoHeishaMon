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
8. **Private directory, and only our own files**: The record lives in a directory owned by the intended writer UID with mode 0700, read from the kernel on the opened descriptor; a non-private or foreign-owned preexisting directory is refused. The daemon creates, replaces and unlinks **only what it owns** — a regular file with its own UID. A record that is a symlink, a directory, or another user's file is left exactly where it is, and the signal stays off. Intermediate aliases are followed (so `/var/run → /run` works); a final component that is a symlink is not.
9. **Legacy-compatible metadata, verified per ABI**: The directory's ownership and mode, and the record's type and owner, are read with `fstat` and `fstatat64`/`newfstatat` — syscalls that have existed since the first Linux kernel. The device runs a 3.14 kernel where `statx` (added in 4.11) answers with ENOSYS, so a signal that depended on `statx` would refuse every location on the hardware it was written for. The structures these legacy calls fill are laid out per ABI: on MIPS O32, `fstat` uses a 32-bit `struct stat` with `st_mode` at offset 20 and `st_uid` at 28, while `fstatat64` uses a 64-bit `struct stat64` with `st_mode` at 24 and `st_uid` at 32; on x86-64 both calls use the same layout (mode at 24, uid at 28). The offsets are measured (see the probe output below), re-checked on whatever architecture runs the test suite by "the metadata offsets agree with the kernel", and a seccomp filter that returns ENOSYS for `statx` proves the daemon still publishes — the legacy path is primary, `statx` is only a fallback for architectures with no measured layout.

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

### Health fields (v1, appended)

Collectors that carry the health view append these after `unknown_keys`. The
version stays `1`: they are additions, every earlier field keeps its name, type
and position, and a reader must ignore fields it does not know (the update
trial's probation parses with `ignore_unknown_fields` and is tested against the
extended record, `manager/src/update_progress.zig`). A reader must also accept a
record without them, which is what an older collector writes. The worst case
still fits the 1024-byte record (`zig/src/progress.zig`, "the largest possible
record still fits one datagram and one write").

| Field | Type | Description |
|-------|------|-------------|
| `mqtt_online` | int | 1 if the MQTT session is up, 0 otherwise |
| `broker` | string | Broker stage: `closed`, `resolving`, `entropy`, `connecting`, `handshake`, `online`, `backoff`, `failed`, `stopping` |
| `last_frame_ms` | int | `mono_ms` of the last heat-pump data frame; 0 = none yet |
| `last_publish_ms` | int | `mono_ms` of the last complete MQTT publish; 0 = none yet |
| `t_outdoor`, `t_inlet`, `t_outlet`, `t_outlet_target`, `t_dhw`, `t_dhw_target` | int or null | °C from the last frame, through the same decoders as the telemetry topics |
| `compressor_hz` | int or null | Compressor frequency from the last frame |
| `op_mode` | int or null | Operating-mode code (0 Heat … 10 Auto+DHW); null when the decoder says "no value" |
| `hp_on`, `defrost` | int or null | 1/0 from the last frame; null for anything else |

The readings are `null` until the first frame. Example (the tail of a record):

```json
"unknown_keys":0,"mqtt_online":1,"broker":"online","last_frame_ms":49000,"last_publish_ms":49500,
"t_outdoor":-7,"t_inlet":30,"t_outlet":35,"t_outlet_target":36,"t_dhw":48,"t_dhw_target":50,
"compressor_hz":42,"op_mode":4,"hp_on":1,"defrost":0}
```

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
| `--progress-socket PATH` | `GHM_PROGRESS_SOCKET` | (none) | Also send each record as one datagram to this socket (the update trial's probation reader). |
| `--progress-group-read` | `GHM_PROGRESS_GROUP_READ=1` | off | A bare flag, no value. The record directory must already exist as a setgid 02750 directory owned by the writer; records are 0640 and inherit its group, and `settings.json` is published beside the record. See [Group-read mode](#group-read-mode-the-managers-view). |

### Behavior

- **No flags**: No signal, no directory created, no log lines about the signal.
- **Invalid config**: Daemon exits before signal initialization. No record written.
- **Nonvolatile or unknown filesystem**: One `ERROR signal: ... not on tmpfs or ramfs, refusing` line; the daemon keeps polling the pump and the broker, and writes and unlinks **nothing**. There is no slow-write fallback. The check is `fstatfs` on the opened descriptor, so it is the real filesystem, not the spelling of the path.
- **Insecure or foreign-owned existing directory**: Refused the same way — mode must be 0700 and the owner must be the writer's UID, both read from the kernel via `statx(AT_EMPTY_PATH)` on the descriptor. A record someone else left there is never overwritten or removed.
- **A path that is not ours**: The record itself, or the record directory, being a symlink is refused (`lstat`-style check via `statx(AT_SYMLINK_NOFOLLOW)` and `O_NOFOLLOW`). A link that was not made by this daemon is not replaced, not followed, and not unlinked — not at start, not at a clean stop. Intermediate aliases are fine: `/var/run/ghm/record.json` works when `/var/run` is a symlink to a tmpfs `/run`.
- **SIGTERM**: Daemon removes the record (if it owns it) and exits cleanly.
- **SIGKILL**: Record remains but ages out. Identity verification fails (process is gone).

### Group-read mode: the manager's view

The manager (uid 423, `ghmmanager`) shows the collector's health and settings,
but it has no supplementary groups, the collector (uid 422) has none either, and
the collector's TOML is `root:goheishamon 0640` because it holds the broker
password. Group-read mode is the one exception to "the record is private", and it
is made by root, not by either daemon:

- `/etc/init.d/goheishamon` (`prepare_status_dir`) makes
  `/var/run/goheishamon-status` `goheishamon:ghmmanager` **02750** before every
  start, replacing anything at that name that is not a directory (a planted
  symlink is removed, never followed).
- The collector runs with
  `--progress-file /var/run/goheishamon-status/health.json --progress-group-read`
  next to its existing `--progress-socket`. In this mode it refuses a directory
  that is missing, not 02750, or not its own, and never creates one; the setgid
  bit gives every file the `ghmmanager` group, and the collector writes them 0640
  with the same write-temp-then-rename as before.
- Once at start it writes `settings.json` (≤ 8 KiB, 0640): its identity and the
  options it loaded. `MqttLogin` and `MqttPass` are written as `null`, with
  `"set":true|false` saying only whether the option is non-empty: every option
  has an explicit show/withhold decision in `setting_specs`, tested to cover each
  config field exactly once, and only withheld options carry the flag.

```json
{"v":1,"pid":1753,"start_ticks":999,"boot_id":"…","path":"/etc/config/goheishamon.toml","items":[
 {"k":"Device","v":"/dev/ttyUSB0"},{"k":"MqttServer","v":"broker.lan"},{"k":"MqttPort","v":"8883"},
 {"k":"MqttLogin","v":null,"set":true},{"k":"MqttPass","v":null,"set":true},{"k":"MqttUseTLS","v":"true"}, …]}
```

- On a clean stop both files are removed.

The manager only reads (`manager/src/collector.zig`): no write, no create, no
unlink. Root never reads the directory. Nothing in it gates an update, a login or
a write; the update trial keeps its own socket and its own checks. An older
collector binary skips the unknown bare flag (it takes no value, so the config
path is not swallowed), refuses the 02750 directory because it wants 0700, and
keeps feeding the socket: the manager then reports `missing`, which is true.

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

### ABI: legacy stat calls, measured per architecture

The device runs a 3.14 kernel where `statx` (added in 4.11) answers with ENOSYS. The signal uses `fstat` and `fstatat64`/`newfstatat` instead — syscalls that have existed since the first Linux kernel. The structures these calls fill are laid out per ABI, and the offsets of `st_mode` and `st_uid` are measured, not remembered.

The probe below creates a directory (mode 0700), a regular file (mode 0644), and a dangling symlink, then calls each legacy stat syscall and prints which 32-bit word in the buffer holds the expected mode and uid values. The output is from the actual binaries run under qemu-user for MIPS and natively for x86-64.

**x86-64 (native):**
```
arch=x86_64 usize=8 uid=1000
want dir=16832 reg=33188 link=41471
fstat=5 fstat64=- stat=4 lstat=6 fstatat64=262 newfstatat=- statx=332 fstatfs=138
fstat(dirfd): mode@24 uid@28 uid@32
fstat(regfd): mode@24 uid@28 uid@32
stat(file): mode@24 uid@28 uid@32
lstat(link): mode@24 uid@28 uid@32
fstatat64(file,nofollow): mode@24 uid@28 uid@32
fstatat64(link,nofollow): mode@24 uid@28 uid@32
```

**MIPS O32 (under qemu-user):**
```
arch=mips usize=4 uid=1000
want dir=16832 reg=33188 link=41471
fstat=4108 fstat64=4215 stat=4106 lstat=4107 fstatat64=4293 newfstatat=- statx=4366 fstatfs=4100
fstat(dirfd): mode@20 uid@28 uid@32
fstat(regfd): mode@20 uid@28 uid@32
fstat64(dirfd): mode@24 uid@32 uid@36
stat(file): mode@20 uid@28 uid@32
lstat(link): mode@20 uid@28 uid@32
fstatat64(file,nofollow): mode@24 uid@32 uid@36
fstatat64(link,nofollow): mode@24 uid@32 uid@36
```

On MIPS O32, `fstat` (syscall 4108 = 108+4000) fills the 32-bit `struct stat` with mode at offset 20 and uid at 28; `fstatat64` (syscall 4293 = 293+4000) fills the 64-bit `struct stat64` with mode at 24 and uid at 32. On x86-64, both `fstat` (syscall 5) and `fstatat64`/`newfstatat` (syscall 262) use the same layout: mode at 24, uid at 28.

The test "the metadata offsets agree with the kernel" re-checks these offsets on whatever architecture runs the suite: it creates fixtures, calls `fdMeta` and `nameMeta`, and asserts the returned mode and uid match the kernel's view. A wrong offset fails the test loudly rather than silently misclassifying a directory or a symlink.

The seccomp test "the daemon publishes even when `statx` returns ENOSYS" installs a BPF filter that returns ENOSYS for syscall 332 (x86-64 `statx`) and asserts the daemon still publishes — proving the legacy path is primary. Under qemu-user, the guest's `statx` is translated to the host's, so blocking the host syscall gives the guest ENOSYS; the test runs for both native and MIPS.

**Caveat: qemu-user vs a real 3.14 boot.** The qemu-user translator runs on a 6.x host kernel and translates guest syscalls to host syscalls; the probe output above shows the guest sees the correct offsets for the guest ABI (as modeled by qemu), and the seccomp test proves the daemon's code path doesn't call `statx`. But qemu-user's struct translation is a model of the kernel ABI, not the kernel itself. A real 3.14 boot on the device is the final proof; this work provides the evidence that the code is correct for the measured ABI and doesn't depend on `statx`, which is the dimension a 3.14 kernel differs on.

### Test results

Run on the final head of this branch. Both suites use `GHM_IT_TMP` under a fresh, unique
tmpfs scratch path so concurrent runs never share a broker log or a record file.

- **Native unit tests**: `zig build test` → **249/249 pass, 0 skipped** (23 in `progress.zig`,
  including "the metadata offsets agree with the kernel" which re-checks the per-ABI offsets
  on the running arch).
- **Native integration**: `python3 tests/integration/run.py --only progress` → **56/56 pass**,
  including "the daemon publishes even when `statx` returns ENOSYS" (seccomp filter blocks
  syscall 332); the whole `run.py` suite → **126/126 pass** (no regression in
  plain/tls/mtls/serial/config).
- **MIPS cross-build**: `zig build -Dtarget=mips-linux-musleabi -Dcpu=mips32r2 -Doptimize=ReleaseSmall`
  → ELF32 big-endian O32 soft-float static binary.
- **MIPS under qemu-user**: same `--only progress` scenario driven through
  `/tmp/opencode/qemu-mips-static` → **56/56 pass**, including the seccomp test (qemu-user
  translates guest `statx` to host `statx`, so blocking the host syscall gives the guest ENOSYS).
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

- **Manager reader**: done for display: group-read mode above, read by `manager/src/collector.zig` and shown in `/api/status` and `/api/config` (docs/m2-manager.md §6, §9). It is not a readiness gate.
- **Factory service**: A provisioning tool that writes the initial configuration and verifies readiness (out of scope)
- **OTA integration**: The manager reader can check the record before marking an update successful
- **Executable digest**: The supervisor should hash the binary and compare it against a known-good value

## References

- Roadmap: `docs/roadmap.md` (P4: Local readiness signal)
- Device management: `docs/device-management.md` (health requirements)
- Implementation: `zig/src/progress.zig`
- Integration: `zig/src/main.zig` (lines 125-195, 240-260)
- Tests: `zig/tests/integration/run.py` (scenario `progress`)
