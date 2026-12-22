# P4 — Offline, reproducible factory image

Status: **reproducible offline build; production-qualified via the 2026-12-04
cutover.** An image from this tree, with a device-bound preseed, was flashed to
the inactive slot of a production CZ-TAW1B, passed the gated trial boot and
acceptance checks, and was committed with a proof reboot. The generic build
without a preseed remains unsigned and **not approved for direct stock USB
installation** — stock updater acceptance and independent recovery are unverified
(see [cz-taw1b-stock-install.md](../docs/cz-taw1b-stock-install.md)). USB
enrollment is implemented with privilege separation; the physical gesture is
still unverified on the board, while SSH console enrollment is production-proven.
By owner decision (2026-12-05) the generic vendor-named pair is published with
every release as **unsigned install assets**, the primary stock -> v2 install
path (not yet confirmed on hardware); see [cz-taw1b-stock-install.md](../docs/cz-taw1b-stock-install.md).

The boot path is the P4b work in this branch: an unprivileged manager, an identity
created by the process that reads it, a supervised button service, and a qualification
check that *executes* the staged launcher instead of grepping it.

## What it is

A self-contained build that takes the repository's OS/RootFS, the Zig daemon
built in P3 (#26), the manager built in M2, and produces a flashable
SquashFS image and a kernel artifact. The build is offline (no network
fetches), reproducible (two independent builds produce byte-identical
artifacts), and unsigned (no signing keys, no deployment path).

The image ships:
- The Zig collector daemon at `/usr/bin/goheishamon` (canonical name, plain static ELF)
- The manager binary at `/usr/bin/goheishamon-manager` (plain static ELF, enabled via S23 rc.d link)
- The button handler at `/usr/bin/goheishamon-buttons` (v2 standalone binary, enabled via S24 rc.d link)
- Pinned factory configuration (Readonly=true, EnableCommand=false, no credentials)
- Locked root password, key-only SSH (no shared default credentials)
- Vendor HTTP disabled at boot (uhttpd rc.d link removed)
- Firmware side switch through `gh_base_slot.sh switch-side`, never the vendor `fwupdate`
- All M1–M3 recovery scripts byte-identical to the repository at #28
- Safe boot sequence: S22 (collector) → S23 (manager, identity first) → S24 (buttons) → S95done (rc.local)

The image does **not** ship:
- The Go collector (replaced by Zig)
- The P3 companion service `goheishamon-zig` (single service, single name)
- Any shared default credentials or password hashes
- Any embedded TLS material (manager generates its own on first boot)
- Any unsupervised button handler (legacy rc.local entry removed, replaced by procd-supervised service)
- The legacy `check_buttons.sh` script (replaced by the `goheishamon-buttons` binary in v2)

## Boot permission model

The factory image's boot services follow a strict privilege separation model. Every
service runs at the minimum privilege it needs, and every file it reads or writes
has an owner that matches. The model is fail-closed: a permission error prevents
the service from starting, rather than silently falling back to a weaker posture.

### Service identities

| Service | uid:gid | Supplementary | Runs as | Why |
| --- | --- | --- | --- | --- |
| Collector (`goheishamon`) | 422:422 | none | `goheishamon:goheishamon` | Reads config, talks serial+MQTT; no filesystem writes beyond its PID file |
| Manager helper | 0 + egid 421 | none (initgroups NOT called on target; verified v2.0.0) | `root:ghmsock` via SSD | Runs privileged scripts (settings, reset, AP); gated by SO_PEERCRED on the Unix socket. Socket chowned to ghmmanager after bind |
| Manager serve | 423:423 | none (initgroups NOT called on target; verified v2.0.0) | `ghmmanager:ghmmanager` via `goheishamon-manager-start` | Network-facing HTTPS; reads identity and state, talks to helper over the socket. Reaches socket via primary gid (ghmmanager). Started through the wrapper so the identity is in place before it binds |
| Button handler | 0 | n/a | root | GPIO, USB mount delegation; physical recovery path that must work when nothing else does |

### Filesystem ownership

Neither private directory ships in the image. Both are created at boot by the init
script, inside the root-owned `/etc/gh` (0755), already owned by the uid that will
use them. Nothing on the boot path ever changes ownership afterwards.

| Path | Owner | Mode | Who writes | Who reads |
| --- | --- | --- | --- | --- |
| `/etc/gh/` | `root:root` | 0755 | — (immutable squashfs) | the init script, to find its parent |
| `/etc/gh/identity/` | `ghmmanager:ghmmanager` | 0700 | the startup wrapper (as `ghmmanager`) | manager serve |
| `/etc/gh/identity/device-id` | `ghmmanager:ghmmanager` | 0600 | `device_identity.sh`, run by the wrapper as `ghmmanager` | manager serve |
| `/etc/gh/identity/https-key.pem` | `ghmmanager:ghmmanager` | 0600 | identity.zig (manager) | manager serve |
| `/etc/gh/identity/https-cert.pem` | `ghmmanager:ghmmanager` | 0600 | identity.zig (manager) | manager serve (also exported to USB as public) |
| `/etc/gh/manager/` | `ghmmanager:ghmmanager` | 0700 | manager serve | manager serve |
| `/etc/gh/manager/state` | `ghmmanager:ghmmanager` | 0600 | manager serve | manager serve |
| `/etc/gh/manager/known-*` | `ghmmanager:ghmmanager` | 0600 | manager serve | manager serve |
| `/var/run/goheishamon-manager/` | `root:ghmsock` | 0750 | manager init script (every boot, tmpfs) | helper, serve |
| `/var/run/goheishamon-manager/helper.sock` | `root:ghmsock` | 0660 | helper (bind, egid=ghmsock) | serve (member of ghmsock) |
| `/tmp/gh-recovery-witness` | root | 0644 | usb_recovery.sh (on gated USB recovery path) | manager serve |

### Identity: created by the reader, not by root

M1's `device_identity.sh` creates `/etc/gh/identity/device-id`. If it runs as root it
lands root-owned in the directory the manager owns, and the manager cannot read its
own device identity. The earlier revision of this image bridged that with a recursive
chown from the init script. That was wrong twice over: a privileged `chown -R`, or
`find … -exec chown`, over a tree the unprivileged network-facing manager can write
into is not an ownership boundary (it follows whatever that process put there), and it
repairs behind the operator's back a state that should stop the boot and be looked at.

The image now has no ownership repair at all:

1. The init script, as root, creates the two leaves (`identity`, `manager`) with
   `ghmmanager:ghmmanager` and mode 0700, checking `mkdir`, `chown` and `chmod`
   individually, then reads each back with `ls -ldn` and refuses to start if the
   result is not exactly the expected uid, gid and mode. A leaf that already exists
   with the wrong shape is a refusal, not something to fix.
2. Serve is started through `/usr/bin/goheishamon-manager-start`, as `ghmmanager`
   (`start-stop-daemon -c`). The wrapper re-checks both leaves from inside that uid,
   runs `device_identity.sh` as that uid — so the identity files are owned by the
   process that reads them, with no privileged write into a manager-writable tree —
   and only then exec's `serve`.
3. If entropy is not ready, `device_identity.sh` exits 1 and the wrapper retries up to
   5 times with 10 s between attempts, then exits 2 without serving. procd respawns it,
   so the retry continues across the boot with a new clock. Serving without an identity
   is not an available outcome: it would be a network service with no device credential
   reporting itself healthy.

Reading ownership back with `ls -ldn` rather than `stat` is not a style choice: the
BusyBox 1.19.4 on this image has no `stat` applet. That was confirmed by running the
shipped binary (`busybox stat … → stat: applet not found`), and `factory.env` now
declares `stat` (with `hostname`, `su`, `runuser`, `setpriv`) in `BOOT_TOOLS_ABSENT`,
which check 090 enforces against every boot-path script.

### USB enrollment: privilege-separated, not gated off

`usb_recovery.sh` runs as root, and root was the problem this path used to refuse. A manager
invited to import a bundle from here wrote its records as uid 0 into `/etc/gh/manager`, the tree
the running service owns as `ghmmanager` (uid 423). The service could not read them, so the
device kept answering with the password the operator had lost while the LED said the recovery had
succeeded. `USB_ENROLL_PRIVILEGE_GATE` used to shut the whole operation down for exactly that
reason, and this README called it an integration blocker.

It is a precondition now, not a constant. `goheishamon-manager import-bundle` refuses to run as
uid 0, and refuses any state or identity directory that is not its own euid's at `0700`
(`refusePrivilegeMismatch`, `src/sys.zig: directoryOwnedPrivate`) — checked on the descriptor it
will write through, not with a path-based `stat` that a rename could move underneath. The script
hands the import to the service account before the process exists:

```sh
/sbin/start-stop-daemon -S -c "$MGR_USER:$MGR_GROUP" -p "$IMPORT_PIDFILE" \
    -x /usr/bin/goheishamon-manager -- \
    import-bundle --bundle "$_b" --witness "$WITNESS_FILE" --export "$USB_MOUNT"
```

`-p` names a file that never exists. Without it, busybox looks for any process running the same
binary, finds `serve` and `helper`, and exits 1 without starting the import (issue #99).

`-S` is exec, not fork: the process that becomes the manager is the one the script started, so the
import's exit status is the recovery run's own and a partial result cannot be lost in a child that
already exited. `checks/060-qemu.sh` proves that half against the image's own busybox — pid
continuity through the `/sbin` symlink shape the boot scripts use — and it says there that the
*drop* is the part qemu-user cannot show, which is why it is not trusted here: `import-bundle`
refuses uid 0 outright, so a `-c` that silently did nothing is a refused import and not an owner
the service cannot read. `checks/090-boot-wiring.sh` asserts the invocation against the script, and
`checks-negative` catches the two ways to undo it quietly (dropping `-c`, or running the manager
without the wrapper at all).

What the script still owns, because it is the only thing root can do here: the mount, the export
directory it remounts writable on purpose, the `ghm-witness v=1` file recording that someone
physically held this stick during this boot, and the log. What it never does: write in the
manager's tree, change ownership of anything recursively, or execute code from the stick.
`USB_ENROLL_PRIVILEGE_GATE` remains as an explicit kill switch — set it and the path refuses
before any side effect, as before — but it is no longer set by default, and the privilege
assertions are what make the path safe.

Bundle schema v3 is the other half of R08: `intent=repair-network` is a data-only change to the
access path that carries no credential at all, is device-bound, and must change something. The
root-side pre-check refuses a repair bundle naming `admin_password` or `ssh_key` before the
manager ever sees it, so "the USB repair preserved the owner, their keys and their broker" is
enforced twice rather than asserted once.

### Helper socket

The helper binds its Unix socket at `/var/run/goheishamon-manager/helper.sock`. The
directory is created 0750 root:ghmmanager by the init script before the helper
starts. The helper runs via `start-stop-daemon -c root:ghmsock`, so its egid at
bind() time is ghmsock. `manager/src/sys.zig`'s `listenUnix()` chmods the socket
0660, and then `manager/src/helper.zig`'s `serve()` chowns the socket's group to
`app.manager_gid` (423, ghmmanager) before accepting connections. The result is
root:ghmmanager 0660 on the socket, reachable by `serve` via its primary group.

Why the primary group and not supplementary groups: on the target device
(MIPS/Linux-3.14, BusyBox 1.19.4), `start-stop-daemon` does NOT call
`initgroups()`. Verified on the live hardware at v2.0.0: `/proc/<pid>/status
Groups:` is empty for both `serve` and the collector. `/etc/group` lists
`ghmsock:x:421:ghmmanager`, but that membership never reaches the running
process. The socket and directory are therefore owned by ghmmanager so `serve`
reaches them through its primary gid alone. The collector (422, no supplementary
groups, primary gid 422) has no access.

SO_PEERCRED is the real check: `--allow-uid 423` only, so even a ghmmanager user
running as a different uid is refused. `--require-exe` pins the peer to the same
binary.

### What runs at boot, in what order

The order below comes from the packaged links. `/etc/inittab` contains
`::sysinit:/etc/init.d/rcS S boot`. The shipped `/sbin/procd` contains `/etc/rc.d`,
`running %s/%s%s %s`, and `valid format is rcS <S|K> <param>`, consistent with
an internal rc.d walk. `/etc/init.d/done` is `START=95`; its `boot()` runs
`sh /etc/rc.local`:

1. **S22goheishamon** — the collector, as `goheishamon:goheishamon` via
   start-stop-daemon. Already enabled in the base image.
2. **S23goheishamon-manager** — creates and verifies the two private leaves as root,
   then registers two procd instances: the helper (`root:ghmsock`) and serve
   (`ghmmanager:ghmmanager`, through the startup wrapper that generates the identity
   first).
3. **S24goheishamon-buttons** — the button watcher binary, as root, supervised, respawned. It
   needs only `/usr/bin/goheishamon-buttons`: no collector, no manager, no identity. A dead
   collector still leaves a physical way in.
4. **S95done** — runs `/etc/rc.local`, then sets the LEDs.

**rc.local is last, not first.** That is why identity generation is not in it: an
identity created at S95 arrives after S23 has already tried to read it. The factory
overlay's rc.local keeps the watchdog and `nextboot.sh` handling and starts no button
watcher (the base image's unsupervised background start is removed in favour of S24, so
there is exactly one watcher).

The unproven step is the walk itself: there is no `/etc/init.d/rcS` file in the packaged
rootfs (checked against the vendor squashfs inside `OS/original_firmware.tgz` as well as
against `OS/RootFS`), so nothing here demonstrates that the platform reaches these
links. Check 090 proves the launcher's logic and the packaged wiring; the rc.d
invocation is a board question and is listed under integration blockers.

The button watcher can run independently of the manager and collector: it calls
recovery scripts directly, so a failed collector or manager does not prevent
physical recovery.

## Usage

```sh
factory/build.sh                    # build into /tmp/opencode/factory-out
factory/qualify.sh                  # all checks, including the negative suite
FACTORY_NEG=0 factory/qualify.sh    # skip the mutation suite (16 extra check runs)

# the boot-path check on its own, against an unpacked image
QSCRATCH=/tmp/opencode/factory-qualify REPO=$PWD OUT=/tmp/opencode/factory-out \
	sh factory/checks/090-boot-wiring.sh

# and proof that it fails when the guarantees are broken
FACTORY_NEG_ROOT=/tmp/opencode/factory-qualify/rootfs \
	sh factory/checks-negative/boot-wiring-mutations.sh
```

The runtime checks need `qemu-mips-static`. `checks/090` runs the staged
launcher under the image's own shell; `checks/100` starts the packed manager
with a synthetic device ID and uses the `openssl` CLI to verify its generated
certificate and HTTPS response over loopback. QEMU user mode uses the host
kernel and UID, so this does not prove first-boot entropy timing or privilege
drop on the device. The negative suite needs write access to its scratch copy.

The build requires:
- Zig 0.16.0 (pinned)
- mksquashfs >= 4.5 (for SOURCE_DATE_EPOCH support)
- Mbed TLS 3.6.8 release archive (digest verified, no source tree fallback)
- coreMQTT 2.3.1 release archive (digest verified, no source tree fallback)
- cmake, make (for Mbed TLS build)

The build never downloads anything and never consults a pre-existing source
tree. The pinned release archives are mandatory; a missing or misdigested
archive is a refusal. Repository content comes from `git archive HEAD` only,
so ignored or untracked files cannot leak into the image.

## Outputs

```
/tmp/opencode/factory-out/
  rootfs-squashfs.bin         XZ-compressed root filesystem
  kernel.bin                  unchanged kernel artifact from the donor tree
  manifest.env                build metadata, digests, budgets
  sha256sums.txt              all artifact digests
  artifacts/
    goheishamon.raw           collector ELF, identical to the one in rootfs
    goheishamon-manager.raw   manager ELF, identical to the one in rootfs
    goheishamon-buttons.raw   button watcher ELF, identical to the one in rootfs
```

See `manifest.env` for exact current size and nominal partition headroom.
XZ already compresses the immutable executables; the [UPX measurements and v2
release plan](../docs/cz-taw1b-v2-release.md) explain why the factory image
ships plain ELFs. The writable overlay can only be measured on the board.

## Qualification

`factory/qualify.sh` runs all executable checks in `factory/checks/`, then the
negative suite (`FACTORY_NEG=0` skips the latter):

| Check | What it proves |
| --- | --- |
| 010-mips-elf | All three extracted binaries match the raw static big-endian MIPS32r2/O32 soft-float ELF artifacts; no Go markers |
| 020-tree | Canonical paths exist (including the startup wrapper and buttons binary), single service, vendor HTTP disabled, legacy check_buttons.sh removed, recovery scripts and factory overlay files byte-identical to HEAD, init-script command targets resolve inside the image, neither private leaf ships in the image, all files root-owned |
| 030-no-legacy-boot | No HTTP startup, no fwupdate/AP in buttons binary, config pins present, no Go poller markers, no second watcher and no root-side identity in rc.local |
| 040-credentials | No secrets: root locked, no banned hash, no embedded keys/certs, no MQTT credentials |
| 050-size | Flash budget: image fits within nominal partitions, overlay unmeasured |
| 060-qemu | Daemon startup, manager entropy-probe, helper refusal, buttons "self-test ok", SSD exec-replacement via /sbin symlink |
| 070-repro | Reproducibility: all artifacts byte-identical across two independent builds |
| 080-inputs | Input model: missing/misdigested archives refused, adjacent trees ignored, manifest digests = archive digests, staging reads HEAD only |
| 090-boot-wiring | Executes the staged launcher under the image's own BusyBox ash: leaf checks refuse, identity precedes serve, retry is bounded, gate closes USB, rc.d order and ids hold, every tool the path invokes exists |
| 099-identity-entropy | Runs the packed identity script and MIPS entropy helper under QEMU; checks first creation, ID preservation, marker recovery, and failure without an ID. The native `tools/test-ghm-entropy-acquire.sh` suite injects short reads, interrupted reads, and starvation. |
| 100-manager-tls | Runs the actual packed manager under QEMU: generate a first-start certificate, then verify the certificate, hostname, and HTTP response over TLS 1.2 on loopback |

Checks 010 and 060–070 need the compiled artifacts, so they run only against a full
`build.sh` output. Checks 020, 030, 040 and 090 read the extracted tree.

Check 090 is not a source grep. It runs `/usr/bin/goheishamon-manager-start` under
`qemu-mips` with the image's BusyBox as the shell, in scratch paths, with the syslog
socket, the wall clock and the MIPS binary stubbed, and asserts the resulting trace:
exit status, which programs ran, in what order, how many times. `factory/checks-negative/boot-wiring-mutations.sh`
then breaks 16 of those properties one at a time on a throwaway copy of the image —
deleting the wrapper's mode check, replacing a refusal with `chown -R`, putting identity
back in rc.local, renaming an rc.d link, emptying the USB gate, running serve as root,
dropping the manager from `ghmsock` — and requires check 090 to fail, naming the property
that was broken. A check nobody has seen fail is not evidence.

## What it proves

1. **The Zig daemon is the only collector.** The image ships
   `/usr/bin/goheishamon` (Zig-built, plain ELF), not the Go binary. The
   binary is MIPS32r2/O32/soft-float ELF with no Go sections, no Go
   buildversion, and no Go poller markers (GoHeishaMonConfig.new,
   GoHeishaMonPassword.new, /root/pass.sh). The Go daemon's USB import
   loop (src/taw2mqtt.go:122-159) is absent.

2. **The image is reproducible.** Two independent builds (different scratch
   directories, different output directories, same commit) produce
   byte-identical artifacts. The build is offline: no network fetches,
   source digests verified, SOURCE_DATE_EPOCH pinned. The input model is
   archive-only: the pinned release archives are mandatory, digest-verified
   at preflight and again at extraction time, and freshly extracted into
   scratch for every build. A pre-existing source tree next to the archives
   is never consulted. Repository content comes from `git archive HEAD`
   only, so ignored or untracked files cannot leak into the image.

3. **The image fits.** The rootfs image is 4,800,512 bytes, within the
   nominal 6,464 KiB partition. The kernel is 1,245,184 bytes, within the
   nominal 1,472 KiB partition. The writable overlay is unmeasured
   (board-only).

4. **No shared default credentials.** The root password is locked (shadow
   `!`), the legacy MD5-crypt hash is absent, no embedded private keys or
   certificates, no MQTT credentials in the factory config, dropbear is
   key-only (PasswordAuth off, RootPasswordAuth off).

5. **No vendor HTTP startup.** The uhttpd rc.d link is removed, telnet is
   absent, the button watcher does not reach the vendor side switch (`fwupdate`),
   the factory config pins Readonly=true and EnableCommand=false.

6. **The boot wiring is correct, and it was executed rather than read.** The manager
   and the button watcher are enabled as `S23goheishamon-manager` and
   `S24goheishamon-buttons`; `/etc/init.d/done` (S95) is what runs `/etc/rc.local`,
   so rc.local is the last thing on the path, not the first. rc.local starts no
   button watcher. The manager's serve instance is started through
   `/usr/bin/goheishamon-manager-start` as `ghmmanager`, and that wrapper is what
   generates the identity, so identity exists before the daemon binds. There is no
   ownership repair anywhere on the path: the two private directories are created
   once, at fixed paths, with per-step error checks and a read-back of owner and
   mode, and an unexpected existing leaf is a refusal.

   Check 090 runs the staged launcher and the staged init functions under the
   image's own BusyBox ash (qemu-mips) with scratch paths and stubs, and asserts
   what actually happened: exit status, which programs ran, in what order, how many
   times. `factory/checks-negative/boot-wiring-mutations.sh` then breaks the
   guarantees one at a time on a throwaway copy and requires check 090 to fail
   naming the property it broke.

7. **The recovery scripts ship from the repository at HEAD.** The five recovery
   scripts (usb_recovery.sh, gh_factory_reset.sh, gh_settings.sh,
   gh_recovery_ap.sh, device_identity.sh) ship with the
   same sha256 as the repository at the built commit, and so do the five files the
   factory overlay owns (rc.local, the three init scripts, the startup wrapper). The
   image's boot path is the repository's boot path, with no third copy. The legacy
   `check_buttons.sh` is removed from the v2 image; the `goheishamon-buttons` binary
   replaces it.

8. **The binaries are functional under qemu-user.** The daemon starts,
   logs the entropy gate opening, retries the serial port, and does not
   log an EnableCommand warning. The manager's entropy-probe succeeds,
   the helper refuses an empty allowlist, and start-stop-daemon
   exec-replaces (pid equivalence proven).

## What it does not prove

1. **No board validation.** The image has never been booted on a CZ-TAW1B.
   The writable overlay size, the actual flash layout, the GPIO/LED
   gestures, the USB recovery path, the entropy availability at cold boot,
   the TLS cold boot, the manager's HTTPS enrollment, the recovery AP
   (hostapd is not in the image), the firmware side switch,
   and the power-loss resilience are all unmeasured. These are board-only
   measurements.

2. **The rc.d walk itself is not demonstrated.** `/etc/inittab` says
   `::sysinit:/etc/init.d/rcS S boot` and `/sbin/procd` carries the strings that walk
   it (`/etc/rc.d`, `running %s/%s%s %s`, "valid format is rcS <S|K> <param>"), but
   there is no `/etc/init.d/rcS` file in the packaged rootfs — not in `OS/RootFS` and
   not in the vendor squashfs inside `OS/original_firmware.tgz`. The order above is
   read off the rc.d link names and the init scripts' `START=`, and check 090 proves
   the two agree. That the platform reaches those links at all is a board question,
   listed under integration blockers.

3. **The helper socket permission model is board-validated.**
   The socket lives under /var/run/goheishamon-manager (tmpfs). The init script
   creates the directory root:ghmmanager 0750. The helper runs with euid 0 and
   egid ghmsock; after bind, `helper.zig serve()` chowns the socket's group to
   ghmmanager (app.manager_gid) and `sys.zig` chmods 0660. The result is
   root:ghmmanager 0660, reachable by serve via its primary gid. The collector
   (goheishamon uid 422) has no supplementary groups and cannot reach it.
   Check 090 proves the init script registers exactly those drops and that the
   staged identities match what the launcher expects. At v2.0.0 on the real
   hardware, BusyBox 1.19.4 start-stop-daemon was confirmed NOT to call
   initgroups(): /proc/<pid>/status Groups: is empty for both serve and the
   collector. The fix (chown after bind + directory owned by ghmmanager)
   removes the dependency on supplementary groups entirely.

4. **The wrapper's identity step is proven against a stub.** Check 090 runs
   `goheishamon-manager-start` with a scripted stand-in for `device_identity.sh`,
   which is how the ordering (identity before `serve`), the bounded retry and the
   exit codes get proven without a working MIPS manager binary. The real generator's
   contract under uid 423 — writing `device-id` 0600 and exiting 1 while the entropy
   gate is shut — belongs to `OS/RootFS/usr/bin/device_identity.sh` and is a board
   measurement.

5. **The firmware side switch has not run on a board.** The three-button gesture
   runs `gh_base_slot.sh switch-side` and reboots on success. Check 103 executes
   the script under the image's own ash, onto the real Panasonic firmware files.
   The gesture, the LEDs and the reboot into the other side are board measurements.

6. **The recovery AP cannot come up.** hostapd is not in the image
   (OS/RootFS/usr/sbin/ has udhcpd and wpa_supplicant, not hostapd). The
   recovery AP gesture is refused. This is documented in
   docs/m3-config-recovery.md §14.7.

7. **The collector's own USB import loop is not gated.** The Go daemon's
   UpdateConfigLoop (src/taw2mqtt.go:186) imports a config from any USB
   stick and feeds a password to /root/pass.sh. The Zig daemon has no
   such code (CE-023 OSCommand removed, no USB code), but the collector's
   own boundary is the cutover item in docs/m3-config-recovery.md §14.3–4.
   The factory image closes the channel for the daemon that reads the
   factory config (EnableCommand=false), but the collector-side boundary
   itself is a Go change needing the owner's approval.

8. **The first change has no rollback baseline.** The transaction records
   previous=none on a device's first network change, so the fallback is
   reverted-to-physical-setup and not the configuration the device had.
   This is by design (docs/m3-config-recovery.md §3.1), but a factory
   image that has never been configured has never had a known-good either.
   Shipping a baseline alongside the first boot, or documenting "the first
   change cannot be undone, only abandoned", is a release decision.

## Gates

The following are board-validation gates — measurements that can only be
made on a real CZ-TAW1B. They are not code changes; they are decisions
about whether the designed behavior matches the hardware's actual behavior.

1. **Startup.** The init scripts drop privileges via start-stop-daemon -c
   (procd's `user` parameter is a no-op in this image). The board must
   confirm that setgid and setuid work as designed under the 3.14 kernel.
   At v2.0.0, initgroups() was confirmed NOT to be called by BusyBox
   start-stop-daemon on the real hardware. The helper socket's group is set
   explicitly by `helper.zig serve()` (chown after bind), not inherited from
   the process' egid.

2. **Identity is created by the reader.** The init script makes the two private
   leaves with the manager's ownership and the startup wrapper generates the
   identity inside them as `ghmmanager`. Nothing chowns afterwards, so the first
   boot is the only chance to get this right: the board must confirm that
   `mkdir`/`chown`/`chmod` land as expected on the actual JFFS2 overlay, that
   `start-stop-daemon -c ghmmanager:ghmmanager` really drops to uid 423 with
   gid 423 (on the target, initgroups() is NOT called: supplementary groups are
   empty, verified v2.0.0; the helper socket is reachable via the primary gid
   because the init script and helper.zig set its group to ghmmanager
   explicitly), and that `device_identity.sh` succeeds writing into a 0700
   directory it already owns. Check 090 proves the scripts' logic; the kernel
   and filesystem behaviour under it is a board measurement.

3. **Zig readiness.** The daemon logs "entropy gate open" under qemu-user,
   but the board must confirm that /dev/urandom provides sufficient
   entropy at cold boot (before the network is up) and that the TLS
   handshake succeeds without blocking.

4. **Persistent recovery.** The recovery scripts (usb_recovery.sh,
   gh_factory_reset.sh, gh_settings.sh, gh_recovery_ap.sh, device_identity.sh)
   are byte-identical to the repository at #28, but the board must confirm that
   the GPIO/LED gestures work, the USB stick is enumerated within the probe bound
   (USB_PROBE_TRIES=8 × USB_PROBE_DELAY=1), and the factory reset actually reverts
   the device to a known-good state. The v2 `goheishamon-buttons` binary replaces
   the legacy `check_buttons.sh` and its gesture recognition on the board is a
   board-only measurement.

5. **Recovery AP.** hostapd is not in the image (OS/RootFS/usr/sbin/ has
   udhcpd and wpa_supplicant, not hostapd). The recovery AP gesture is
   refused. The board must confirm whether hostapd can be added without
   exceeding the flash budget, or whether the recovery AP is a
   dead-end that should be removed from the gesture table.

6. **VBUS.** GPIO 11 is the VBUS enable, and the port is powered at the
   start of every USB recovery run, but the board must confirm how long
   a real stick takes to appear after that line goes active, whether the
   bound (USB_PROBE_TRIES=8 × USB_PROBE_DELAY=1) covers the slowest
   device anyone will plug in, and what the port does with a stick that
   draws more than the regulator supplies — including whether VBUS is
   shared with anything else on the board and whether re-powering a port
   with a stick in it resets the device instead of bringing it up.

## Integration blockers

Two of these are blockers on *this* branch: the image is a qualification artifact and
is not approved to flash while they stand. The rest are documented in
docs/m3-config-recovery.md §14 and are not resolved by this PR.

1. **The rc.d walk is not yet demonstrated on hardware.** The `rcS S boot`
   inittab action is consistent with the shipped procd handling it internally;
   the absence of an `/etc/init.d/rcS` file is not proof of failure. On an
   approved spare, observe the actual boot and verify the manager, button
   service and `rc.local` run in the packaged order before considering production.

2. **USB re-enrollment: the design gap is closed, the hardware is not.** The import runs as
   `ghmmanager` through `start-stop-daemon -S`, and `import-bundle` refuses to be anything else
   (see "USB enrollment: privilege-separated" above). What has not been done is running it on a
   board: the shipped busybox's `-S -c` behaviour, the permissions a real vfat stick gives uid
   423, and VBUS timing are asserted against the image's applet set and against script text, not
   against a device. The gate that keeps this unqualified is the hardware one, not the code path.

3. **The recovery AP cannot come up.** hostapd is not in the image. The
   recovery AP gesture is refused. This is a hardware validation item.

4. **The firmware side switch has not run on a board.** Check 103 covers the
   script, the watcher's unit tests cover the gesture. See item 5 above.

5. **The collector's own USB import loop is not gated.** The Go daemon's
   UpdateConfigLoop imports a config from any USB stick. The Zig daemon
   has no such code, but the collector's own boundary is a Go change
   needing the owner's approval.

6. **The first change has no rollback baseline: closed in source, unconfirmed on hardware.**
   `gh_settings.sh snapshot-network` publishes `/tmp/gh-baseline-network` — the live UCI
   configuration, `0640 root:ghmmanager`, bound to this boot, and refused rather than guessed
   when the device holds something the manager's record cannot express. A first remote network
   change adopts that capture instead of recording `previous=none`, and a physically gated repair
   refuses outright when no baseline can be obtained. Provenance, boot binding, age and the
   refusal cases are tested without root; reading live UCI is the QEMU half.

## Files

```
factory/
  build.sh                  orchestrator: preflight, export, extract, build (daemon, manager, buttons via zig build-exe -femit-bin), stage, pack, manifest
  qualify.sh                qualification suite driver
  factory.env               single source of truth: identities, paths, modes, boot tools, budgets, versions, digests
  checks/
    010-mips-elf.sh         binary provenance (all three: daemon, manager, buttons)
    020-tree.sh             extracted tree invariants + startup wrapper + init-script command resolution + rc.d links + legacy check_buttons.sh removed
    030-no-legacy-boot.sh   no Go/vendor HTTP startup, no fwupdate/AP in buttons binary, config pins, one watcher, no root-side identity in rc.local
    040-credentials.sh      no secrets
    050-size.sh             flash budget
    060-qemu.sh             qemu-user probes (daemon, manager, buttons "self-test ok", via /sbin symlink layout)
    070-repro.sh            reproducibility
    080-inputs.sh           input model acceptance (archive-only, digest-verified, HEAD-only)
    090-boot-wiring.sh      executes the staged launcher and init functions under the image's own ash
  checks-negative/
    boot-wiring-mutations.sh  breaks 16 guarantees one at a time; check 090 must fail on each
    confirm-mutations.sh      breaks the press-to-confirm guarantees one at a time; check 102 must fail on each
  overlay/
    etc/
      init.d/
        goheishamon         Zig daemon service (canonical name, privilege drop via SSD at /sbin)
        goheishamon-manager creates and verifies the private leaves, registers helper (root:ghmsock) and serve (ghmmanager)
        goheishamon-buttons button watcher service (S24, runs /usr/bin/goheishamon-buttons as root, no collector or identity dependency)
        sysntpd             the base script plus `-S /usr/bin/ghm-ntp-hook` (time-sync marker for the manager)
      config/
        goheishamon.toml    factory defaults (pinned)
        dropbear            key-only SSH
      rc.local              watchdog and nextboot handling only; runs last (from S95done), starts no watcher
    usr/
      bin/
        goheishamon-manager-start  serve's launcher: re-checks the leaves as ghmmanager, generates identity, exec's serve
        ghm-enroll          console password from the device shell (`ssh -t root@<device> ghm-enroll`), runs `enroll` as ghmmanager
        ghm-ntp-hook        ntpd's -S program: writes the root-owned /var/run/ghm-clock-synced marker on a real sync
```

## What changed from the base image

The factory image is derived from OS/RootFS at commit ede90b9 (#28 merged).
The changes are:

- **Added:** goheishamon (Zig daemon), goheishamon-manager, and goheishamon-buttons
  (all plain ELFs), goheishamon-manager init script (enabled via S23 rc.d link),
  goheishamon-manager-start (serve's launcher, run as `ghmmanager`, creates the
  device identity before the daemon binds), goheishamon-buttons init script
  (enabled via S24 rc.d link), ghm-enroll and ghm-ntp-hook (with the base sysntpd
  script replaced to pass the hook to ntpd), factory config, locked shadow, service identities
  (goheishamon uid 422, ghmmanager uid 423, ghmsock gid 421).
- **Removed:** goheishamon-zig init script and binary (single service, single
  name), S50uhttpd rc.d link (vendor HTTP disabled), uci-defaults/dropbear
  (would re-enable PasswordAuth on first boot), legacy unsupervised button
  handler from rc.local, legacy check_buttons.sh (replaced by goheishamon-buttons
  binary). Neither private directory under /etc/gh ships in the image;
  the boot path creates them.
- **Replaced:** init.d/goheishamon (Zig daemon with privilege drop via SSD at /sbin/start-stop-daemon),
  config/goheishamon.toml (factory defaults, pinned), config/dropbear
  (key-only), rc.local (removed the unsupervised button handler and the root-side
  device_identity.sh call, both of which S95done ran after the manager had started).
- **Derived:** passwd, group, shadow (appended service identities, locked root).

The M1–M3 recovery scripts (usb_recovery.sh, gh_factory_reset.sh,
gh_settings.sh, gh_recovery_ap.sh, device_identity.sh) ship byte-identical
to the repository at the built commit. The legacy `check_buttons.sh` is removed
from the v2 image (replaced by the `goheishamon-buttons` binary); its source in
`OS/RootFS` is untouched. `usb_recovery.sh` is the one this branch edits: the
ownership fixup the previous revision added after enrollment is removed, and in
its place `apply_bundle` refuses to import while the privilege gate stands. The
bundle validation, the witness check and the destructive confirmation are
unchanged.

## What is not changed

The factory image does not edit:
- The legacy Makefile install target (out of scope)
- The Go daemon's source (replaced, not edited)
- The manager's source or tests (PR #27 still in flight)
- The recovery scripts, apart from the `usb_recovery.sh` gate above. The legacy
  `check_buttons.sh` source in `OS/RootFS` is untouched; the v2 image drops it
  in favour of the `goheishamon-buttons` binary.
- The CI files (out of scope)
- `device_identity.sh`. Its hardcoded `/etc/gh/identity` and 0700 are exactly what
  the boot path prepares for it, so the wrapper calls it unmodified; it runs as
  `ghmmanager` rather than as root, which is a change in who invokes it, not in it.

## Conventional commits

This PR uses conventional commits:
- `feat(factory): P4a offline reproducible factory image`
- `fix(factory): review fixes — ship-path SSD, archive-pinned inputs, isolated probe`
- `feat(factory): P4b unprivileged manager boot path`
- `docs(factory): P4 README with integration blockers and gates`

No attribution or session links.

## Draft PR

This is a draft PR. The image is structure, not deployment. Board validation
is the next step.
