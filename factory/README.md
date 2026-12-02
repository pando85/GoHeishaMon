# P4a — Offline, reproducible factory image

Status: **draft, structure verified, board validation absent**. This is the
first factory image for the CZ-TAW1B Zig cutover. It is unsigned, not for
deployment, and has never been booted on a board. It is a structure: the
build, the staging, the qualification, and the integration blockers.

## What it is

A self-contained build that takes the repository's OS/RootFS, the Zig daemon
built in P3 (#26), the manager built in M2, and produces a flashable
SquashFS image and a kernel artifact. The build is offline (no network
fetches), reproducible (two independent builds produce byte-identical
artifacts), and unsigned (no signing keys, no deployment path).

The image ships:
- The Zig collector daemon at `/usr/bin/goheishamon` (canonical name, packed)
- The manager binary at `/usr/bin/goheishamon-manager` (packed, enabled via S23 rc.d link)
- The button handler at `/usr/bin/check_buttons.sh` (enabled via S24 rc.d link)
- Pinned factory configuration (Readonly=true, EnableCommand=false, no credentials)
- Locked root password, key-only SSH (no shared default credentials)
- Vendor HTTP disabled at boot (uhttpd rc.d link removed)
- Firmware side switch disabled (FIRMWARE_SIDE_SWITCH_VALIDATED=0)
- All M1–M3 recovery scripts byte-identical to the repository at #28
- Safe boot sequence: rc.local (identity) → S22 (collector) → S23 (manager) → S24 (buttons)

The image does **not** ship:
- The Go collector (replaced by Zig)
- The P3 companion service `goheishamon-zig` (single service, single name)
- Any shared default credentials or password hashes
- Any embedded TLS material (manager generates its own on first boot)
- Any unsupervised button handler (legacy rc.local entry removed, replaced by procd-supervised service)

## Boot permission model

The factory image's boot services follow a strict privilege separation model. Every
service runs at the minimum privilege it needs, and every file it reads or writes
has an owner that matches. The model is fail-closed: a permission error prevents
the service from starting, rather than silently falling back to a weaker posture.

### Service identities

| Service | uid:gid | Supplementary | Runs as | Why |
| --- | --- | --- | --- | --- |
| Collector (`goheishamon`) | 422:422 | none | `goheishamon:goheishamon` | Reads config, talks serial+MQTT; no filesystem writes beyond its PID file |
| Manager helper | 0 + egid 421 | none (initgroups rebuilds from /etc/group) | `root:ghmsock` via SSD | Runs privileged scripts (settings, reset, AP); gated by SO_PEERCRED on the Unix socket |
| Manager serve | 423:423 | ghmsock (421) | `ghmmanager:ghmmanager` | Network-facing HTTPS; reads identity and state, talks to helper over the socket |
| Button handler | 0 | n/a | root | GPIO, USB mount, witness writes; physical recovery path that must work when nothing else does |

### Filesystem ownership

| Path | Owner | Mode | Who writes | Who reads |
| --- | --- | --- | --- | --- |
| `/etc/gh/identity/` | `ghmmanager:ghmmanager` | 0700 | device_identity.sh (root, bridged by manager init), identity.zig (manager) | manager serve |
| `/etc/gh/identity/device-id` | `ghmmanager:ghmmanager` | 0600 | device_identity.sh (root) | manager serve |
| `/etc/gh/identity/https-key.pem` | `ghmmanager:ghmmanager` | 0600 | identity.zig (manager) | manager serve |
| `/etc/gh/identity/https-cert.pem` | `ghmmanager:ghmmanager` | 0600 | identity.zig (manager) | manager serve (also exported to USB as public) |
| `/etc/gh/manager/` | `ghmmanager:ghmmanager` | 0750 | manager serve | manager serve |
| `/etc/gh/manager/state` | `ghmmanager:ghmmanager` | 0600 | manager serve | manager serve |
| `/etc/gh/manager/known-*` | `ghmmanager:ghmmanager` | 0600 | manager serve | manager serve |
| `/var/run/goheishamon/` | `root:ghmsock` | 0750 | manager init script (every boot, tmpfs) | helper, serve |
| `/var/run/goheishamon/helper.sock` | `root:ghmsock` | 0660 | helper (bind, egid=ghmsock) | serve (member of ghmsock) |
| `/tmp/gh-recovery-witness` | root | 0644 | check_buttons.sh, usb_recovery.sh | manager serve |

### Identity directory bridge

M1's `device_identity.sh` runs as root and creates `/etc/gh/identity` with
root:root 0700 and `device-id` with root:root 0600. The manager runs as
`ghmmanager` (uid 423) and needs to read both the device-id and the HTTPS
key/cert. The manager init script bridges this gap:

1. If `/etc/gh/identity` exists and is root-owned, the init script chowns it
   (recursively) to `ghmmanager:ghmmanager`.
2. If it doesn't exist, the init script creates it with `ghmmanager` ownership,
   so `device_identity.sh` writes into a directory the manager can already read.
3. The state directory `/etc/gh/manager` is chowned recursively on every boot,
   because USB re-enrollment (`usb_recovery.sh`) runs the manager binary as root,
   which creates state files as root:root 0600.

This is a one-time migration for existing devices, and a no-op for fresh ones.
The init script runs before the manager service starts, so there is no race.

### USB re-enrollment ownership

`usb_recovery.sh` runs as root and invokes `$MANAGER_BIN re-enroll` directly.
The manager writes state files (known-network, known-mqtt, rollback, etc.) as
root. The script fixes ownership at the point of write: after a successful
manager run, `chown_manager_state` walks `/etc/gh/manager` and `/etc/gh/identity`
without following symlinks (`find -not -type l -exec chown`) and chowns entries
to `ghmmanager:ghmmanager`. This makes the running manager service able to read
its own state immediately, without waiting for the next boot's init script.

The init script also runs the same find-based chown on every boot, as a safety
net for cases where the USB enrollment fails partway through or the manager is
reinstalled. This is a secondary fix, not the primary one.

The witness and destructive-confirmation checks in usb_recovery.sh are preserved:
the physical witness (`/tmp/gh-recovery-witness`) must exist and match this boot,
and a re-enrolment bundle must carry `intent=re-enrol` with `confirm_wipe=yes`.
Removing either check would be a security regression.

### Helper socket

The helper binds its Unix socket at `/var/run/goheishamon/helper.sock`. The
directory is created 0750 root:ghmsock by the init script before the helper
starts. The helper runs via `start-stop-daemon -c root:ghmsock`, so its egid at
bind() time is ghmsock. `manager/src/sys.zig`'s `listenUnix()` chmods the socket
0660 but never chowns it, so the socket inode's group is the binding process'
egid: root:ghmsock 0660. Reachability requires membership in ghmsock — `serve`
has it (factory.env: `ghmsock:x:421:ghmmanager`), the collector (422, no
supplementary groups) does not.

SO_PEERCRED is the real check: `--allow-uid 423` only, so even a ghmsock member
running as a different uid is refused. `--require-exe` pins the peer to the same
binary.

### What is not enabled at boot

The collector (S22goheishamon), manager (S23goheishamon-manager), and button
handler (S24goheishamon-buttons) all start at boot via rc.d links. The boot
sequence is:

1. **rc.local** (runs as root, before rc.d): runs `device_identity.sh` to
   create `/etc/gh/identity` with root:root 0700. The legacy unsupervised
   button handler background start is removed.
2. **S22goheishamon** (collector): starts as `goheishamon:goheishamon` via
   start-stop-daemon.
3. **S23goheishamon-manager** (manager + helper): runs as root, bridges
   `/etc/gh/identity` and `/etc/gh/manager` ownership to `ghmmanager` using
   find-based safe chown (no symlink following), then starts the helper
   (root:ghmsock) and serve (ghmmanager:ghmmanager) via start-stop-daemon.
4. **S24goheishamon-buttons** (button handler): runs as root, supervised by
   procd. Can run independently of the manager and collector.

The button handler can run independently of the manager and collector: it writes
witnesses to tmpfs and calls recovery scripts directly, so a failed collector or
manager does not prevent physical recovery.

## Usage

```sh
factory/build.sh                    # build into /tmp/opencode/factory-out
factory/qualify.sh                  # run all qualification checks
```

The build requires:
- Zig 0.16.0 (pinned)
- UPX 4.x (pinned major version)
- mksquashfs >= 4.5 (for SOURCE_DATE_EPOCH support)
- Mbed TLS 3.6.2 release archive (digest verified, no source tree fallback)
- coreMQTT 2.1.1 release archive (digest verified, no source tree fallback)
- cmake, make (for Mbed TLS build)

The build never downloads anything and never consults a pre-existing source
tree. The pinned release archives are mandatory; a missing or misdigested
archive is a refusal. Repository content comes from `git archive HEAD` only,
so ignored or untracked files cannot leak into the image.

## Outputs

```
/tmp/opencode/factory-out/
  rootfs-squashfs.bin         4,800,512 bytes (74/101 erase blocks)
  kernel.bin                  1,245,184 bytes (19/23 erase blocks)
  manifest.env                build metadata, digests, budgets
  sha256sums.txt              all artifact digests
  artifacts/
    goheishamon.raw           823,476 bytes
    goheishamon.packed        207,232 bytes (UPX --lzma)
    goheishamon-manager.raw   1,126,596 bytes
    goheishamon-manager.packed 202,020 bytes (UPX --lzma)
```

The rootfs image is 4,800,512 bytes, within the nominal 6,464 KiB partition
(1,818,624 bytes tail, 74/101 erase blocks). The kernel is 1,245,184 bytes,
within the nominal 1,472 KiB partition (262,144 bytes tail, 19/23 blocks).
The writable overlay is a separate partition whose size can only be measured
on the device; this build does not claim to have measured it.

## Qualification

The qualification suite (`factory/qualify.sh`) runs 9 checks:

| Check | What it proves |
| --- | --- |
| 010-mips-elf | Both binaries are MIPS32r2/O32/soft-float ELF, not Go, UPX round-trip identical |
| 020-tree | Canonical paths exist, single service, vendor HTTP disabled, recovery scripts byte-identical to HEAD, init-script command targets resolve inside the image, all files root-owned |
| 030-no-legacy-boot | No HTTP startup, side switch disabled, config pins present, no Go poller markers |
| 040-credentials | No secrets: root locked, no banned hash, no embedded keys/certs, no MQTT credentials |
| 050-size | Flash budget: image fits within nominal partitions, overlay unmeasured |
| 060-qemu | Daemon startup, manager entropy-probe, helper refusal, SSD exec-replacement via /sbin symlink |
| 070-repro | Reproducibility: all artifacts byte-identical across two independent builds |
| 080-inputs | Input model: missing/misdigested archives refused, adjacent trees ignored, manifest digests = archive digests, staging reads HEAD only |
| 090-boot-wiring | Boot-wiring regression: rc.d links present, boot ordering (S22 < S23 < S24), no duplicate watcher, safe ownership (find-based chown), fail-closed refusals |

All 9 checks pass. The reproducibility check builds twice with separate
scratch directories and compares sha256 of every artifact: identical. The
input model check exercises the refusal paths (no archive, bad digest,
adjacent poisoned trees) and verifies the manifest digests match the
archive-derived digests.

## What it proves

1. **The Zig daemon is the only collector.** The image ships
   `/usr/bin/goheishamon` (Zig-built, packed), not the Go binary. The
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
   absent, the firmware side switch is gated off (FIRMWARE_SIDE_SWITCH_VALIDATED=0),
   the factory config pins Readonly=true and EnableCommand=false.

6. **The boot wiring is correct.** The factory image enables the manager and
   button handler via rc.d links (S23, S24). The legacy unsupervised button
   handler from rc.local is removed, replaced by a procd-supervised service.
   The boot sequence runs device_identity.sh (root, from rc.local) before the
   manager init script (which bridges ownership) before the manager service
   starts (unprivileged). Ownership fixes use find-based chown (no symlink
   following). USB re-enrollment fixes state ownership at the point of write,
   not on next boot. Check 090 proves all of this statically on the extracted
   image.

7. **The recovery scripts ship from the repository at HEAD.** The six recovery
   scripts (check_buttons.sh, usb_recovery.sh, gh_factory_reset.sh,
   gh_settings.sh, gh_recovery_ap.sh, device_identity.sh) ship with the
   same sha256 as the repository at the built commit. usb_recovery.sh
   adds safe ownership fixup after manager enrollment/re-enrollment;
   the other five are byte-identical to #28.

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
   (hostapd is not in the image), the firmware side switch (gated off),
   and the power-loss resilience are all unmeasured. These are board-only
   measurements.

2. **The helper socket permission model is designed but not board-validated.**
   The socket lives under /var/run/goheishamon (tmpfs), owned root:ghmsock
   0660. The helper runs with euid 0 and egid ghmsock, so the socket's
   group is ghmsock (manager/src/sys.zig:631 chmods 0660 without chown).
   The manager (serve) runs as ghmmanager, member of ghmsock, and can
   reach the socket. The collector (goheishamon uid 422) has no
   supplementary groups and cannot. This is the designed model; the board
   validation of start-stop-daemon's privilege drop (initgroups, setgid,
   setuid) and the socket's actual reachability are open.

3. **The firmware side switch is disabled, not removed.** The gesture is
   recognized and refused (FIRMWARE_SIDE_SWITCH_VALIDATED=0 in
   check_buttons.sh). Enabling it is a board-validation decision, not a
   code change. The image does not claim A/B switching works.

4. **The recovery AP cannot come up.** hostapd is not in the image
   (OS/RootFS/usr/sbin/ has udhcpd and wpa_supplicant, not hostapd). The
   recovery AP gesture is refused. This is documented in
   docs/m3-config-recovery.md §14.7.

5. **The collector's own USB import loop is not gated.** The Go daemon's
   UpdateConfigLoop (src/taw2mqtt.go:186) imports a config from any USB
   stick and feeds a password to /root/pass.sh. The Zig daemon has no
   such code (CE-023 OSCommand removed, no USB code), but the collector's
   own boundary is the cutover item in docs/m3-config-recovery.md §14.3–4.
   The factory image closes the channel for the daemon that reads the
   factory config (EnableCommand=false), but the collector-side boundary
   itself is a Go change needing the owner's approval.

6. **The first change has no rollback baseline.** The transaction records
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
   confirm that initgroups, setgid, and setuid work as designed under the
   3.14 kernel, and that the helper socket's group ownership (inherited
   from the helper's egid at bind time) lands correctly.

2. **Identity directory bridge.** The manager init script chowns
   `/etc/gh/identity` from root to ghmmanager on every boot using find-based
   safe ownership (no symlink following). The board must confirm this works
   correctly with the actual JFFS2 overlay, the actual device_identity.sh
   execution order (rc.local runs before rc.d), and the actual USB
   re-enrollment flow (which chowns state at the point of write).

3. **Zig readiness.** The daemon logs "entropy gate open" under qemu-user,
   but the board must confirm that /dev/urandom provides sufficient
   entropy at cold boot (before the network is up) and that the TLS
   handshake succeeds without blocking.

4. **Persistent recovery.** The recovery scripts (check_buttons.sh,
   usb_recovery.sh, gh_factory_reset.sh, gh_settings.sh,
   gh_recovery_ap.sh, device_identity.sh) are byte-identical to the
   repository at #28, but the board must confirm that the GPIO/LED
   gestures work, the USB stick is enumerated within the probe bound
   (USB_PROBE_TRIES=8 × USB_PROBE_DELAY=1), and the factory reset
   actually reverts the device to a known-good state.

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

The following are documented in docs/m3-config-recovery.md §14 and are not
resolved by this PR:

1. **The recovery AP cannot come up.** hostapd is not in the image. The
   recovery AP gesture is refused. This is a hardware validation item.

2. **The firmware side switch is disabled, not removed.** The gesture is
   recognized and refused. Enabling it is a board-validation decision.

3. **The collector's own USB import loop is not gated.** The Go daemon's
   UpdateConfigLoop imports a config from any USB stick. The Zig daemon
   has no such code, but the collector's own boundary is a Go change
   needing the owner's approval.

4. **The first change has no rollback baseline.** The transaction records
   previous=none on a device's first network change. Shipping a baseline
   alongside the first boot is a release decision.

## Files

```
factory/
  build.sh                  orchestrator: preflight, export, extract, build, stage, pack, manifest
  qualify.sh                qualification suite driver
  factory.env               single source of truth: identities, budgets, versions, digests
  checks/
    010-mips-elf.sh         binary provenance
    020-tree.sh             extracted tree invariants + init-script command resolution + rc.d links
    030-no-legacy-boot.sh   no Go/vendor HTTP startup, config pins, rc.d links present, no duplicate watcher
    040-credentials.sh      no secrets
    050-size.sh             flash budget
    060-qemu.sh             qemu-user probes (via /sbin symlink layout)
    070-repro.sh            reproducibility
    080-inputs.sh           input model acceptance (archive-only, digest-verified, HEAD-only)
    090-boot-wiring.sh      boot-wiring regression: rc.d links, ordering, safe ownership, fail-closed
  overlay/
    etc/
      init.d/
        goheishamon         Zig daemon service (canonical name, privilege drop via SSD at /sbin)
        goheishamon-manager manager + helper (enabled via S23 rc.d link; bridges identity dir ownership)
        goheishamon-buttons button handler (enabled via S24 rc.d link; runs as root, independent of collector)
      config/
        goheishamon.toml    factory defaults (pinned)
        dropbear            key-only SSH
      rc.local              device_identity.sh, no unsupervised button handler
  README.md                 this file
```

## What changed from the base image

The factory image is derived from OS/RootFS at commit ede90b9 (#28 merged).
The changes are:

- **Added:** goheishamon (Zig daemon, packed), goheishamon-manager (packed),
  goheishamon-manager init script (enabled via S23 rc.d link),
  goheishamon-buttons init script (enabled via S24 rc.d link), factory
  config, locked shadow, service identities (goheishamon uid 422, ghmmanager
  uid 423, ghmsock gid 421).
- **Removed:** goheishamon-zig init script and binary (single service, single
  name), S50uhttpd rc.d link (vendor HTTP disabled), uci-defaults/dropbear
  (would re-enable PasswordAuth on first boot), legacy unsupervised button
  handler from rc.local.
- **Replaced:** init.d/goheishamon (Zig daemon with privilege drop via SSD at /sbin/start-stop-daemon),
  config/goheishamon.toml (factory defaults, pinned), config/dropbear
  (key-only), rc.local (removed unsupervised button handler, kept device_identity.sh).
- **Derived:** passwd, group, shadow (appended service identities, locked root).

The M1–M3 recovery scripts (check_buttons.sh, usb_recovery.sh,
gh_factory_reset.sh, gh_settings.sh, gh_recovery_ap.sh, device_identity.sh)
ship byte-identical to the repository at the built commit, except usb_recovery.sh
which adds safe ownership fixup after USB enrollment/re-enrollment.

## What is not changed

The factory image does not edit:
- The legacy Makefile install target (out of scope)
- The Go daemon's source (replaced, not edited)
- The manager's source or tests (PR #27 still in flight)
- The recovery scripts (PR #28 merged, shipped byte-identical)
- The CI files (out of scope)

## Conventional commits

This PR uses conventional commits:
- `feat(factory): P4a offline reproducible factory image`
- `fix(factory): review fixes — ship-path SSD, archive-pinned inputs, isolated probe`
- `docs(factory): P4a README with integration blockers and gates`

No attribution or session links.

## Draft PR

This is a draft PR. The image is structure, not deployment. Board validation
is the next step.
