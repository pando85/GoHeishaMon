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
- The manager binary at `/usr/bin/goheishamon-manager` (packed, not enabled)
- Pinned factory configuration (Readonly=true, EnableCommand=false, no credentials)
- Locked root password, key-only SSH (no shared default credentials)
- Vendor HTTP disabled at boot (uhttpd rc.d link removed)
- Firmware side switch disabled (FIRMWARE_SIDE_SWITCH_VALIDATED=0)
- All M1–M3 recovery scripts byte-identical to the repository at #28

The image does **not** ship:
- The Go collector (replaced by Zig)
- The P3 companion service `goheishamon-zig` (single service, single name)
- Any shared default credentials or password hashes
- Any embedded TLS material (manager generates its own on first boot)
- Any enabled manager service (packaged but not enabled at boot)

## Usage

```sh
factory/build.sh                    # build into /tmp/opencode/factory-out
factory/qualify.sh                  # run all qualification checks
```

The build requires:
- Zig 0.16.0 (pinned)
- UPX 4.x (pinned major version)
- mksquashfs >= 4.5 (for SOURCE_DATE_EPOCH support)
- Mbed TLS 3.6.2 source tree or tarball (digest verified)
- coreMQTT 2.1.1 source tree or tarball (digest verified)
- cmake, make (for Mbed TLS build)

The build never downloads anything. If a source tree is missing but its
release tarball is present (with verified digest), the build uses it. If
neither is present, the build fails with instructions.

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

The qualification suite (`factory/qualify.sh`) runs 7 checks:

| Check | What it proves |
| --- | --- |
| 010-mips-elf | Both binaries are MIPS32r2/O32/soft-float ELF, not Go, UPX round-trip identical |
| 020-tree | Canonical paths exist, single service, vendor HTTP disabled, recovery scripts byte-identical, all files root-owned |
| 030-no-legacy-boot | No HTTP startup, side switch disabled, config pins present, no Go poller markers |
| 040-credentials | No secrets: root locked, no banned hash, no embedded keys/certs, no MQTT credentials |
| 050-size | Flash budget: image fits within nominal partitions, overlay unmeasured |
| 060-qemu | Daemon startup, manager entropy-probe, helper refusal, SSD exec-replacement |
| 070-repro | Reproducibility: all artifacts byte-identical across two independent builds |

All 7 checks pass. The reproducibility check builds twice with separate
scratch directories and compares sha256 of every artifact: identical.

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
   source digests verified, SOURCE_DATE_EPOCH pinned.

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

6. **The recovery scripts are byte-identical to #28.** The six recovery
   scripts (check_buttons.sh, usb_recovery.sh, gh_factory_reset.sh,
   gh_settings.sh, gh_recovery_ap.sh, device_identity.sh) ship with the
   same sha256 as the repository at the built commit.

7. **The binaries are functional under qemu-user.** The daemon starts,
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

2. **The manager is not enabled at boot.** The manager binary is packaged
   and the init script is shipped, but there is no rc.d link. The manager
   cannot run without board validation of the identity directory ownership
   (M1's device_identity.sh writes /etc/gh/identity as root:root 0600;
   the manager runs as ghmmanager uid 423 and cannot read it). This is an
   integration blocker documented in docs/m3-config-recovery.md §14.1.

3. **The helper socket permission model is designed but not board-validated.**
   The socket lives under /var/run/goheishamon (tmpfs), owned root:ghmsock
   0660. The helper runs with euid 0 and egid ghmsock, so the socket's
   group is ghmsock (manager/src/sys.zig:631 chmods 0660 without chown).
   The manager (serve) runs as ghmmanager, member of ghmsock, and can
   reach the socket. The collector (goheishamon uid 422) has no
   supplementary groups and cannot. This is the designed model; the board
   validation of start-stop-daemon's privilege drop (initgroups, setgid,
   setuid) and the socket's actual reachability are open.

4. **The firmware side switch is disabled, not removed.** The gesture is
   recognized and refused (FIRMWARE_SIDE_SWITCH_VALIDATED=0 in
   check_buttons.sh). Enabling it is a board-validation decision, not a
   code change. The image does not claim A/B switching works.

5. **The recovery AP cannot come up.** hostapd is not in the image
   (OS/RootFS/usr/sbin/ has udhcpd and wpa_supplicant, not hostapd). The
   recovery AP gesture is refused. This is documented in
   docs/m3-config-recovery.md §14.7.

6. **The collector's own USB import loop is not gated.** The Go daemon's
   UpdateConfigLoop (src/taw2mqtt.go:186) imports a config from any USB
   stick and feeds a password to /root/pass.sh. The Zig daemon has no
   such code (CE-023 OSCommand removed, no USB code), but the collector's
   own boundary is the cutover item in docs/m3-config-recovery.md §14.3–4.
   The factory image closes the channel for the daemon that reads the
   factory config (EnableCommand=false), but the collector-side boundary
   itself is a Go change needing the owner's approval.

7. **The first change has no rollback baseline.** The transaction records
   previous=none on a device's first network change, so the fallback is
   reverted-to-physical-setup and not the configuration the device had.
   This is by design (docs/m3-config-recovery.md §3.1), but a factory
   image that has never been configured has never had a known-good either.
   Shipping a baseline alongside the first boot, or documenting "the first
   change cannot be undone, only abandoned", is a release decision.

## Integration blockers

The following are documented in docs/m3-config-recovery.md §14 and are not
resolved by this PR:

1. **The manager and helper are not enabled at boot.** The init script is
   packaged but not linked into rc.d. Enabling requires board validation
   of the identity directory ownership (M1's device_identity.sh writes
   /etc/gh/identity as root:root 0600; the manager runs as ghmmanager uid
   423 and cannot read it). This is a wiring item, not a code change.

2. **The recovery AP cannot come up.** hostapd is not in the image. The
   recovery AP gesture is refused. This is a hardware validation item.

3. **The firmware side switch is disabled, not removed.** The gesture is
   recognized and refused. Enabling it is a board-validation decision.

4. **The collector's own USB import loop is not gated.** The Go daemon's
   UpdateConfigLoop imports a config from any USB stick. The Zig daemon
   has no such code, but the collector's own boundary is a Go change
   needing the owner's approval.

5. **The first change has no rollback baseline.** The transaction records
   previous=none on a device's first network change. Shipping a baseline
   alongside the first boot is a release decision.

## Files

```
factory/
  build.sh                  orchestrator: preflight, build, stage, pack, manifest
  qualify.sh                qualification suite driver
  factory.env               single source of truth: identities, budgets, versions, digests
  checks/
    010-mips-elf.sh         binary provenance
    020-tree.sh             extracted tree invariants
    030-no-legacy-boot.sh   no Go/vendor HTTP startup, config pins
    040-credentials.sh      no secrets
    050-size.sh             flash budget
    060-qemu.sh             qemu-user probes
    070-repro.sh            reproducibility
  overlay/
    etc/
      init.d/
        goheishamon         Zig daemon service (canonical name, privilege drop via SSD)
        goheishamon-manager manager + helper (packaged, not enabled)
      config/
        goheishamon.toml    factory defaults (pinned)
        dropbear            key-only SSH
  README.md                 this file
```

## What changed from the base image

The factory image is derived from OS/RootFS at commit ede90b9 (#28 merged).
The changes are:

- **Added:** goheishamon (Zig daemon, packed), goheishamon-manager (packed),
  goheishamon-manager init script, factory config, locked shadow, service
  identities (goheishamon uid 422, ghmmanager uid 423, ghmsock gid 421).
- **Removed:** goheishamon-zig init script and binary (single service, single
  name), S50uhttpd rc.d link (vendor HTTP disabled), uci-defaults/dropbear
  (would re-enable PasswordAuth on first boot).
- **Replaced:** init.d/goheishamon (Zig daemon with privilege drop via SSD),
  config/goheishamon.toml (factory defaults, pinned), config/dropbear
  (key-only).
- **Derived:** passwd, group, shadow (appended service identities, locked root).

The M1–M3 recovery scripts (check_buttons.sh, usb_recovery.sh,
gh_factory_reset.sh, gh_settings.sh, gh_recovery_ap.sh, device_identity.sh)
ship byte-identical to the repository at the built commit.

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
- `test(factory): qualification suite for P4a image`
- `docs(factory): P4a README with integration blockers`

No attribution or session links.

## Draft PR

This is a draft PR. The image is structure, not deployment. Board validation
is the next step.
