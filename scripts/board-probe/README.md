# Board Probe Scripts

On-device qualification probes for the production CZ-TAW1B running GoHeishaMon 1.2.0.
These scripts run over SSH on the live device before any v2 flash write. They close
parts of R17 (real-kernel ABI, real procd, flash map, JFFS2 headroom, GPIO, entropy)
without mutating the device.

**Target environment:**
- BusyBox 1.19.4 ash (POSIX sh, no bashisms)
- Linux 3.14 (kernel1/kernel2, MIPS big-endian)
- procd as PID 1
- 16 MB SPI flash (CUS531 board)

**Safety guarantees:**
- Tier 0: strictly read-only, no flash writes, no service changes, no reboot, no config changes
- Tier 1: executes v2 binaries from tmpfs only, no persistent writes, no service changes,
  never opens the pump serial port while the 1.2.0 collector owns it
- Both tiers refuse to run if the working directory is not on tmpfs
- Both tiers require root (mtd devices are root-only)

## Tier 0 — Pure read-only inventory

**Script:** `tier0_inventory.sh`

**What it does:**
- Captures system state: `uname -a`, `/proc/cmdline`, `/proc/mtd`, `/proc/mounts`, `df`
- Reads firmware environment: `fw_printenv`, `fwupdate cur`
- Captures service state: `ubus call service list`
- Reads entropy pool: `/proc/sys/kernel/random/entropy_avail`
- Captures versions: `dropbear -V`
- Captures firewall: `iptables -L -n`
- Captures network: `ip addr` or `ifconfig`
- Reads GPIO values (only if debugfs/sysfs already mounted; does not mount anything)
- Dumps all MTD partitions to `/tmp/ghm-dump.$$` (verifies tmpfs before writing)
- Prints exact `scp` commands for the owner to retrieve the dump off-device

**Partition names parsed from `/proc/mtd`:**
- `u-boot`, `u-boot-env`, `rootfs1`, `rootfs2`, `apl`, `config`, `kernel1`, `kernel2`, `art`
- `rootfs_data` (JFFS2 overlay)

**Safety:** non-mutating reads only. Refuses if `/tmp` is not tmpfs. The dump contains
credentials and must be encrypted/private — the script prints a reminder but does not
redact on-device (the owner retrieves it privately).

**Run:**
```sh
scp tier0_inventory.sh root@<device-ip>:/tmp/
ssh root@<device-ip> 'chmod +x /tmp/tier0_inventory.sh && /tmp/tier0_inventory.sh'
```

**Retrieve the dump:**
```sh
scp -r root@<device-ip>:/tmp/ghm-dump.* ./ghm-dump
```

**Clean up:**
```sh
ssh root@<device-ip> 'rm -rf /tmp/ghm-dump.* /tmp/tier0_inventory.sh'
```

**What it closes:**
- R17: real flash map, real kernel bootargs, real JFFS2 headroom (from `df` and `/proc/mounts`)
- R16: real firewall rules and interface layout
- R10: real entropy pool state
- Phase A (combined plan §4): full 16 MB backup for host-side preparation

## Tier 1 — Execute v2 binaries from tmpfs

**Script:** `tier1_binary_probes.sh`

**What it does:**
- Accepts a directory argument containing v2 MIPS binaries the owner scp'd
- Verifies the directory is on tmpfs via `/proc/mounts`
- Runs bounded probes (10s timeout each) with PASS/FAIL per probe:
  - `goheishamon-buttons --self-test` (expect "goheishamon-buttons self-test ok")
  - `goheishamon-manager entropy-probe` (expect "entropy-probe: ok")
  - `update-probe samefile` (fstat64 identity: self-identity accepted, different-file refused)
  - `update-probe socket-probe` (kernel credentials + exe inode + start ticks + advancing progress)
  - `update-probe socket-creds-probe` (same with SCM_CREDENTIALS)
  - `update-probe socket-missing-supervisor` (negative test: correctly refused)
  - `update-probe socket-creds-missing-supervisor` (negative test: correctly refused)
  - `tls-probe --help` (existence check; real TLS test needs broker)

**Safety:** no persistent writes, no service changes, never opens the pump serial port.
The 1.2.0 collector continues running undisturbed. Each probe is bounded with `timeout`
(10s) to prevent hangs.

**Prerequisites:** the owner must scp the v2 MIPS binaries to a tmpfs directory on the
device first. Typical binaries:
- `goheishamon-buttons` (from `buttons/` build)
- `goheishamon-manager` (from `manager/` build)
- `update-probe` (from `manager/` build, `update-probe` step)
- `tls-probe` (from `manager/` build, `tls-probe` step)

**Run:**
```sh
# First, scp the binaries to the device (to /tmp which is tmpfs)
scp goheishamon-buttons goheishamon-manager update-probe tls-probe root@<device-ip>:/tmp/
scp tier1_binary_probes.sh root@<device-ip>:/tmp/

# Then run the probes
ssh root@<device-ip> 'chmod +x /tmp/tier1_binary_probes.sh && /tmp/tier1_binary_probes.sh /tmp'
```

**What it closes:**
- R17: real Linux 3.14 ABI probes (fstat64, SCM_CREDENTIALS, AF_UNIX datagrams, statfs
  volatile detection) — replaces qemu-user assumptions with real-kernel evidence
- R10: real entropy probe on the real kernel
- Partial R15: confirms v2 binaries execute on the real kernel

## What these tiers do NOT do

- **Tier 2** (bounded, reversible runtime probes): register ephemeral procd test service,
  GPIO/LED write tests. Requires explicit owner approval per run. Not included here.
- **Tier 3** (cutover window): flash writes, boot selection, first v2 boot, revert rehearsal.
  Never part of RC remediation.

## Script validation

Both scripts are validated with `sh -n` (syntax check) and `busybox ash -n` if available.
They are POSIX sh (ash-compatible), no bashisms. Every external command is guarded with
`command -v` and degrades gracefully if unavailable (BusyBox 1.19 lacks `stat`, `sha256sum`,
`jsonfilter`).

## References

- `docs/v2-production-review.md` R17
- `docs/v2-rc4-combined-plan.md` §6
- `docs/cz-taw1b-cutover.md` (Phase A inventory)
