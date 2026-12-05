# CZ-TAW1B: updating the base image on a device that already runs v2

Use this when a release changes the base image and an app upload is not enough. Everything
private lives in `$PRIVATE`, a 0700 directory outside any git tree. This repository holds no
hostnames, addresses, keys or credentials; `<device>` and `<device-ip>` are placeholders.

There are three paths:

- **Console (once the device runs a base release that has it).** Upload the signed base image
  in **Update**, then press **Commit this base**. See [section 0a](#0a-console-base-update).
- **Direct from v2 over SSH.** v2 writes the new base into its
  inactive slot with `gh_base_slot.sh`, carries its own config, keys, certificate and
  enrolment, and boots it under the trial gate. The previous v2 slot is the revert target. No
  1.2.0 detour, no new certificate, no re-enrolment. See [section 0](#0-direct-from-v2) and the
  design in [cz-taw1b-ab-base-update.md](cz-taw1b-ab-base-update.md).
- **Via 1.2.0 (the bootstrap).** Sections 1 to 9. It is the repeatable form of the 1.2.0 → v2
  flash in the [legacy migration guide](cz-taw1b-legacy-migration.md): same scripts, same trial
  gate, with one extra hop through the 1.2.0 side. A device whose base predates
  `gh_base_slot.sh` needs this path **once** to get the writer.

A stock device does not use this runbook to get v2: it installs the factory image (see the
[README](../README.md#install-from-the-factory-image-stock--v2)). The 1.2.0 path here is for
devices that already run GoHeishaMon 1.2.0.

## 0. Direct from v2

Check that the device has the writer: `ssh root@<device> gh_base_slot.sh status`. If the
command is missing, use the 1.2.0 path below once.

1. Verify the release on the host (section 3) and note the sha256 of `rootfs-squashfs.bin`.
   The release kernel must be the one on the device (`b15af965…`, unchanged since v2.0);
   this path never writes a kernel.
2. Make sure the running slot is committed and no enrolment is half done.
3. Copy and write:

   ```sh
   scp openwrt-ar71xx-generic-cus531-16M-rootfs-squashfs.bin root@<device>:/tmp/base.sq
   ssh root@<device> gh_base_slot.sh write --squashfs /tmp/base.sq <sha256> --trial-window 600
   ```

   The first time from slot 1, the other slot still holds 1.2.0 and the write refuses. Read
   [what is lost](cz-taw1b-ab-base-update.md#33-replacing-120-the-first-direct-update), then
   add `--replace-legacy-slot`. Expect `OK: slot N written and read back`.
4. `ssh root@<device> gh_base_slot.sh select-other`. Expect `OK: slot N selected`.
5. `ssh root@<device> rm /tmp/base.sq; ssh root@<device> reboot`.
6. Acceptance as in G6 (SSH, version, broker, telemetry from another host, the **same**
   certificate fingerprint). Then `ssh root@<device> gh_trial_commit.sh` before the window
   ends. Without a commit the gate reverts to the previous slot on its own.

`scripts/cutover-run.sh --mode direct` is reserved for this path and not wired yet.

## 0a. Console base update

Needs a device whose base came from a **base release** (the notes list
`goheishamon-base-cz-taw1b-rootfs.squashfs`), committed, with no app update in progress. A
device on v2.1.2 or older gets there with one bootstrap reflash of such a release (section 0 if
it has `gh_base_slot.sh`, otherwise the 1.2.0 path below). Design and threat model:
[section 3.5](cz-taw1b-ab-base-update.md#35-console-a-signed-base-image).

1. From the **next** base release, download `goheishamon-base-cz-taw1b-rootfs.squashfs`,
   `manifest-base-stable.json`, `manifest-base-stable.json.sig` and `SHA256SUMS`, then
   `sha256sum --strict --check --ignore-missing SHA256SUMS`. The base counter in the manifest
   must be above the one the console shows; the release the device was flashed with is refused
   as a replay.
2. **Update → Upload a signed bundle**: the manifest, its `.sig` and the squashfs. The first
   time after the 1.2.0 path, **Other slot** reads `stock 1.2.0` and the form shows **Base image
   may replace the old system in the other slot**: read
   [what is lost](cz-taw1b-ab-base-update.md#33-replacing-120-the-first-direct-update) and tick it.
3. Answer **Install** in the "Install base <version>?" dialog. The note follows root: verify, copy, write, select, then
   "Restarting into the new base". Allow about two minutes.
4. Sign in again (same certificate, same password). **Update** shows the base slot "on trial"
   and **Reverts in m:ss**. Check what matters (version, MQTT from another host, the
   collector), then press **Commit this base** before the countdown ends. Without it the gate
   boots the previous slot on its own.
5. If the release notes also list an app, upload it afterwards as usual.

A refused upload names the reason (`replay-rejected`, `downgrade-rejected`, `model-mismatch`,
`not-enough-memory`, `stage-full`, `trial-not-committed`, `legacy-slot-needs-consent`, ...). A
failed install says which step stopped it; until `select` has read back nothing boots differently
and no counter is spent, so upload the same release again. A detail that starts with `CRITICAL`
means: do not reboot, see the [failure table](cz-taw1b-ab-base-update.md#7-failure-and-recovery).

## 1. Do you need a reflash?

Read the **How to update** table in the release notes. It says "needs a reflash" when the
changes since the previous tag touch `manager/`, `buttons/`, `factory/`, `OS/` or
`scripts/cutover-*` (`scripts/render-release-notes.sh`, `reflash=auto`; the maintainer can force
`yes` or `no`). Everything else, including `zig/` (the collector), is an **app-only release**:
upload `manifest-stable.json`, its `.sig` and the artifact in **Console → Updates**; no reflash,
settings kept (see the [README](../README.md#update-a-device-already-on-v2)). A
new base image is the only way to change the manager, the button watcher, system scripts or
the immutable fallback collector. On a device whose base came from a base release it is a
console upload ([section 0a](#0a-console-base-update)); on one that has `gh_base_slot.sh`, it
is [section 0](#0-direct-from-v2); otherwise a reflash through 1.2.0. The kernel never
changes this way.

## 2. Prerequisites

- **Zig 0.16.0, the official x86_64 tarball** from ziglang.org (check its sha256 against the
  download index). `factory/build.sh` refuses any other version string. A distro Zig is fine for the native
  tests but cannot replace the official one for the factory build: the proof in section 5
  (your generic rootfs must equal the released asset) is what tells you the toolchain is right.
- `qemu-mips-static`, `mksquashfs` ≥ 4.5 and `unsquashfs` (squashfs-tools), `mkfs.jffs2`
  (mtd-utils), `cmake`, `make`, `readelf`, `git`, `python3` (3.11+ to parse the TOML),
  `openssl`.
- The two pinned source archives in a directory `FACTORY_WORK`: `mbedtls-<ver>.tar.bz2`
  (`https://github.com/Mbed-TLS/mbedtls/releases/download/mbedtls-<ver>/mbedtls-<ver>.tar.bz2`) and
  `coreMQTT-<ver>.tar.gz` (`https://github.com/FreeRTOS/coreMQTT/archive/refs/tags/v<ver>.tar.gz`).
  Versions and digests are in `factory/factory.env`; the build verifies the digests and never downloads.
- **About 3 GB free** where you build (`--out`). One generic plus one private build with
  qualify used about 2.2 GB. A tmpfs `/tmp` once ran out and qualify failed with 14 of 20
  checks reporting "No space left on device". Build on tmpfs or ext4 with that much free
  space, **not on ZFS**: see the lessons below.
- A **private `ZIG_GLOBAL_CACHE_DIR` and fresh scratch directories** for every run: a stale
  shared cache once broke check 070 (reproducibility). `scripts/build-slot1-image.sh` creates
  both for you.
- A clean checkout of the release tag: `git fetch --tags && git checkout v<X.Y.Z>`.
- Stable power, an idle heat pump, and you at the device for about 30 minutes.

## 3. Verify the release

Download `SHA256SUMS`, `manifest-stable.json`, `manifest-stable.json.sig` and the factory pair
(`openwrt-ar71xx-generic-cus531-16M-{kernel,rootfs-squashfs}.bin`) into a fresh directory.

```sh
sha256sum -c --strict SHA256SUMS            # add --ignore-missing if you skipped some files

# Ed25519 signature over the exact manifest bytes, against the key pinned in the repo.
# The public key is the last 32 bytes of the OpenSSH blob in manager/trust/release-signing.pub.
python3 - <<'EOF'
import base64
blob = base64.b64decode(open('manager/trust/release-signing.pub').read().split()[1])
open('pub.der', 'wb').write(bytes.fromhex('302a300506032b6570032100') + blob[-32:])
EOF
openssl pkeyutl -verify -pubin -keyform DER -inkey pub.der -rawin \
    -in manifest-stable.json -sigfile manifest-stable.json.sig     # "Signature Verified Successfully"

grep -o '"counter":[0-9]*' manifest-stable.json    # must be greater than the previous release's
grep -o '"counter":[0-9]*' manifest-base-stable.json    # base releases only: the base counter
```

The counter must be strictly greater than the previous release's (`release-counters.json` lists
them); the device refuses a lower one. A base release also carries a `base_counter` there: its
own sequence, starting at 1, strictly increasing over the releases that have one. The factory
rootfs of such a release contains both floors (`/etc/gh/base-counter`,
`/etc/gh/app-counter-floor`), so section 5 must be given them to reproduce it. Note the sha256 of the released
`...-rootfs-squashfs.bin` and `...-kernel.bin` from `SHA256SUMS`: the build in section 5 must
reproduce the rootfs, and the kernel must equal the one already on the device.

## 4. Stage the private preseed

The preseed is a small JFFS2 overlay written after the SquashFS in slot 1. It carries the
device-bound settings; nothing else survives the flash. `scripts/build-preseed-overlay.sh`
allows only these paths and refuses `etc/shadow`, `etc/gh/manager`, `etc/gh/root-txn` and
`OSCommand`. **`/etc/gh/manager` and `/etc/gh/identity` are not carried, by design.** The
reflashed device gets a new TLS identity and has to be enrolled again.

Eight files, each mode **0600**, in a 0700 staging directory:

| File | Where it comes from |
| --- | --- |
| `etc/gh/trial-revert-env` | The captured 1.2.0 `bootcmd`/`bootargs`. Reuse the file from your last build; it should equal the slot-2 values in `scripts/cutover-boot-select.sh`. If lost, read `/rom/etc/gh/trial-revert-env` on the running v2, or derive it again with `scripts/extract-trial-revert-env.sh` from a `fw_printenv` capture of the 1.2.0 side. |
| `etc/gh/trial-state` | `printf trial`. The builder refuses anything else. |
| `etc/gh/trial-window` | `printf 600`. Seconds before an uncommitted trial reverts to 1.2.0. The builder's own default is 1800. |
| `etc/config/network`, `etc/config/wireless` | Copied from the **live device** (`/etc/config/`), not from an old staging tree, so changes made in the console come along. |
| `etc/dropbear/authorized_keys` | Copied from the live device (`/etc/dropbear/`). |
| `etc/config/goheishamon.toml` | Copied from the live device (`/etc/config/`). Mode 0640 on the device, 0600 in staging; the image restores `root:422 0640`. |
| `etc/config/system` | `scripts/seed-hostname.sh --staging DIR --hostname <current hostname>`. It changes only the hostname line of the factory file. |

If the broker uses TLS client material, `scripts/build-slot1-image.sh` also accepts
`etc/gh/mqtt-tls/{a,b}/{ca,client}.pem` and `client.key` from the live `/etc/gh/mqtt-tls/`.

Also keep, in `$PRIVATE`: the dropbear RSA **host key** that goes into the image (generate it once
with `dropbearkey -t rsa -s 2048 -f "$PRIVATE/v2_host_key"` and reuse it, so the pinned v2 host key stays valid), and the two
pinned `known_hosts` files (section 6).

**Before flashing, compare the device's live files with your staged copies.** The device has
`md5sum` but no `sha256sum`:

```sh
v2ssh 'md5sum /etc/config/network /etc/config/wireless /etc/dropbear/authorized_keys /etc/config/goheishamon.toml'
( cd "$STAGING" && md5sum etc/config/network etc/config/wireless etc/dropbear/authorized_keys etc/config/goheishamon.toml )
```

The sums must match pairwise. A difference means a setting changed since you captured it: recapture.

## 5. Build the image

```sh
export FACTORY_WORK=<dir with the two archives>
export PATH=<official zig dir>:$PATH
# Base releases only (release-counters.json, or the two manifests' "counter"):
export FACTORY_BASE_COUNTER=<base_counter> FACTORY_APP_COUNTER=<counter>
scripts/build-slot1-image.sh --staging "$STAGING" --host-key "$PRIVATE/v2_host_key" \
    --out "$PRIVATE/v<X.Y.Z>" --version <X.Y.Z> \
    --expect-rootfs-sha256 <sha256 of the released rootfs asset> \
    [--expect-kernel-sha256 <sha256 of the kernel on the device>]
```

`--check-inputs` validates the staging tree and host key first and stops, without building. Until
the first tag that contains this script, run it from a newer checkout and point it at the tag
with `--repo <tag checkout>`. What the script does, in order, and why:

1. Requires a **clean checkout whose HEAD is the commit of tag `v<X.Y.Z>`**, a private Zig
   cache, fresh scratch under `--out`, and at least 3 GB free (override with `--min-free-mb`);
   it fails early with the numbers otherwise.
2. Sets `FACTORY_VERSION=<X.Y.Z>` (without it the image reports `X.Y.Z-dev`) and
   `SOURCE_DATE_EPOCH` to the tag commit time.
3. Builds and qualifies (20 checks, including a second build for byte-for-byte reproduction)
   the **generic** image, and asserts its rootfs sha256 equals the release asset. That
   is the reproducibility proof that what you are about to flash is the released code. On a mismatch it
   stops: do not flash anything built from that tree.
4. Builds and qualifies the **private** image, with `FACTORY_TRIAL_REVERT_ENV_FILE`,
   `FACTORY_SSH_KEYS_FILE` and `FACTORY_DROPBEAR_HOST_KEY_FILE` set from the staging tree.
5. Asserts the private kernel equals the generic kernel (and `--expect-kernel-sha256`, if given):
   no kernel is ever written.
6. `scripts/build-preseed-overlay.sh`, then `scripts/build-full-slot-image.sh`, then reads the
   JFFS2 nodes back out of the finished image and checks that the files equal the staging
   tree (no compression, big-endian, exact padding, at least 1 MiB of overlay left).

The result is `ghm-slot1-full.bin` (6,619,136 bytes, 0600) with its md5 and sha256 printed.
Record both. Keep the file private: it holds your Wi-Fi and broker settings.

## 6. The flash cycle

Each gate is one deliberate action; stop at any failed check. Timings are from the 2026
hardware runs. Run the multi-word `ssh` lines under bash (zsh does not word-split).

### Orchestrated run: `scripts/cutover-run.sh`

`scripts/cutover-run.sh` runs G1 to G8 for you. It prints each gate's exact commands and expected
result, runs the read-only pre-check, **stops for you to type the gate id** before every state-changing
step, runs the commands, and checks the result itself. It uses the two pinned `known_hosts` files and the
SSH options below, never writes known_hosts, and copies `scripts/cutover-flash.sh` and
`scripts/cutover-boot-select.sh` to the device unchanged and compares their md5 before running them.
Any readback mismatch aborts at once. The manual procedure below stays the reference; the script is
the same gates with the checks automated.

```sh
scripts/cutover-run.sh --env-file "$PRIVATE/cutover.env" --dry-run      # the plan: no ssh, nothing written
scripts/cutover-run.sh --env-file "$PRIVATE/cutover.env"                # type G1 ... G8 as asked
```

`$PRIVATE/cutover.env` (mode 0600, `KEY=VALUE`, no expansion) holds the inputs; flags override it:

```sh
GHM_HOST=<device-ip>
GHM_HOST_ALIAS=<device>                       # the name in the pinned known_hosts files
GHM_KNOWN_HOSTS_120=<$PRIVATE>/known_hosts_120
GHM_KNOWN_HOSTS_V2=<$PRIVATE>/known_hosts_v2
GHM_BUILD_DIR=<$PRIVATE>/v<X.Y.Z>             # the --out of build-slot1-image.sh; or GHM_IMAGE plus GHM_IMAGE_SHA256/GHM_IMAGE_MD5
GHM_EXPECT_VERSION=<X.Y.Z>
GHM_MQTT_CONFIG=<$PRIVATE>/mqtt.opts          # a mosquitto_sub options file, mode 0600 (below)
GHM_PRIVATE_DIR=<$PRIVATE>
GHM_PASSWORD_CMD='<command that prints the new web password on its first line>'
```

The MQTT check file is read by `mosquitto_sub -o FILE`, so the credentials never reach a command line, the
screen or the log: one option per line, for example `-h <broker>`, `-t <topic>/#`, `-u <user>`, `-P <password>`
(add `--cafile` and so on for TLS).

- **Acceptance inside the trial window.** After the G5 reboot the script records T0 and shows a live line
  `[T+Ns | commit deadline in Ns | auto-revert in Ns]` against the 600 s window and the 480 s commit
  deadline (`--trial-window`, `--commit-deadline`). It retries until all of these are green or T+480 s: the
  cmdline names side 1, `state=trial window=600`, wlan0 address, the collector reports the expected
  version, the broker is ESTABLISHED, `mosquitto_sub` receives live (non-retained) messages, the manager
  `serve` process runs as uid 423, and port 8443 completes a TLS handshake (its fingerprint is recorded).
- **It refuses to commit** (exit 3) if any check is red or T+480 s has passed, including while you sat at
  the G6 prompt, and tells you what happens next: the one-shot gate reverts to 1.2.0 at about T+600 s on its
  own, and a retry needs a reflash (`--resume-from=G3`).
- **Re-enrolment (G7)** pipes the first line of `--password-cmd`'s output into `ssh ... ghm-enroll`. The password is
  never in argv, in an argument or in the log. The new certificate fingerprint is printed; the browser trust step stays manual.
- **Proof reboot (G8)** records the TLS fingerprint before and after the reboot and fails if it differs.
- `--yes-through=Gn` pre-approves G1..Gn; `--resume-from=Gn` starts at Gn, after a read-only check that
  the device is on the side Gn expects (a resume at G6 derives T0 from the state file or the uptime and re-runs the
  acceptance); `--dry-run` prints the plan only. Ctrl-C prints the current gate, what it was doing, what comes next and the
  resume flag. A 0600 log with a timestamp per step and a state file go to the 0700 `--private-dir`.
- `--mode via-legacy` (the default) is the flow below. A `direct` mode is reserved for item 3 of the
  [next steps](#8-how-automated-is-a-base-update-today) and is refused for now.

### SSH, set up once

1.2.0 and v2 have **different host keys**; the v2 key is the one embedded in the image. Keep two
pinned files, never let ssh rewrite them, and never use `StrictHostKeyChecking=no`:

```sh
# $PRIVATE/known_hosts_v2:  <device> <the ssh-rsa public key of your embedded host key>
#   printf '<device> %s\n' "$(dropbearkey -y -f "$PRIVATE/v2_host_key" | sed -n 's/^\(ssh-rsa [^ ]*\).*/\1/p')"
# $PRIVATE/known_hosts_120: <device> <the 1.2.0 host key, verified out of band once>
common=(-F /dev/null -o BatchMode=yes -o ConnectTimeout=8 -o HostName=<device-ip> -o HostKeyAlias=<device>
  -o GlobalKnownHostsFile=/dev/null -o StrictHostKeyChecking=yes -o UpdateHostKeys=no
  -o HostKeyAlgorithms=ssh-rsa -o KexAlgorithms=+diffie-hellman-group14-sha1
  -o PubkeyAcceptedAlgorithms=+ssh-rsa)
v2opts=("${common[@]}" -o UserKnownHostsFile="$PRIVATE/known_hosts_v2")
lopts=("${common[@]}" -o UserKnownHostsFile="$PRIVATE/known_hosts_120")
v2ssh() { ssh -T "${v2opts[@]}" root@<device> "$@"; }
lssh()  { ssh -T "${lopts[@]}"  root@<device> "$@"; }
```

The old dropbear only speaks `ssh-rsa` host keys and keys, and Diffie-Hellman group 14 with
SHA-1, hence the three `+ssh-rsa` / `+diffie-hellman-group14-sha1` options. `scp` needs **`-O`**
(OpenSSH 9 otherwise tries SFTP, which this device does not serve; `-O` forces the legacy SCP protocol).

### The gates

**G1: select the 1.2.0 side** (on v2, committed, so the trial gate is not involved):

```sh
scp -O "${v2opts[@]}" scripts/cutover-boot-select.sh root@<device>:/tmp/
v2ssh 'md5sum /tmp/cutover-boot-select.sh'; md5sum scripts/cutover-boot-select.sh   # must match
v2ssh 'sh /tmp/cutover-boot-select.sh slot2; fw_printenv bootcmd bootargs'
```

Expect `bootcmd=bootm 0x9fE80000` and the partition names `rootfs1`, `rootfs`, read back exactly. On a
mismatch stop: v2 is still the boot side. Never edit the environment by hand.

**G2: reboot to 1.2.0** (`v2ssh reboot`). SSH answers in about 30 s; the broker connection is
ESTABLISHED after about 60–90 s. Telemetry continues from 1.2.0.

**Preflight** (read-only, 1.2.0 pin):

```sh
lssh 'fw_printenv bootcmd bootargs; cat /proc/cmdline; cat /proc/mtd; cat /proc/sys/kernel/hostname;
      cat /sys/class/net/wlan0/carrier; pidof goheishamon; netstat -tn | grep :1883; df -k /tmp | tail -1'
```

Require: the slot-2 selectors, `mtd2` named `rootfs1` and inactive (`mtd3` is `rootfs`), the expected hostname, `wlan0`
carrier 1, the collector running, the broker ESTABLISHED, and at least 7 MiB free in `/tmp` (the image is 6.3 MiB).

**G3: write slot 1.** `IMG` is the `ghm-slot1-full.bin` from section 5.

```sh
printf '%s  %s\n' "<sha256 of your image>" "$IMG" | sha256sum -c - &&
scp -O "${lopts[@]}" "$IMG" scripts/cutover-flash.sh scripts/cutover-boot-select.sh root@<device>:/tmp/ &&
lssh "sh /tmp/cutover-flash.sh /tmp/$(basename "$IMG") <md5 of your image>" &&
lssh 'dd if=/dev/mtd2 bs=65536 2>/dev/null | md5sum; fw_printenv bootcmd'
```

`cutover-flash.sh` checks the exact size, the transfer md5 and that `bootcmd` is the slot-2 selector, then
runs `mtd write` and a full `mtd verify` on `rootfs1` only. It never touches the environment or reboots.
The independent `dd | md5sum` must equal your image's md5. On any failure stop: slot 2 is still the boot side
and G3 can be repeated.

**G4: select slot 1.** `lssh 'sh /tmp/cutover-boot-select.sh slot1'`. Expect `bootm 0x9fD10000` and the
names `rootfs`, `rootfs2`, read back exactly.

**G5: reboot** (`lssh reboot`). **This is T0 and the 600 s trial window starts.** Measured on the first boot:
v2 SSH at about T+60 s, broker at about T+65 s, HTTPS at about T+140 s (the first boot collects the
entropy seed; the preseed does not carry one).

**Acceptance** (before T+480 s, all of it):

```sh
v2ssh 'cat /proc/cmdline; cat /sys/class/net/wlan0/carrier; ip -4 addr show wlan0 | grep inet;
       cat /proc/sys/kernel/hostname; printf "state=%s window=%s\n" "$(cat /etc/gh/trial-state)" "$(cat /etc/gh/trial-window)";
       pidof goheishamon; netstat -tn | grep :1883; /usr/bin/goheishamon --version; ps | grep goheishamon-manager'
echo | openssl s_client -connect <device-ip>:8443 2>/dev/null | openssl x509 -noout -fingerprint -sha256
```

1. The `cmdline` names the side-1 partitions (`rootfs`, `rootfs2`); `wlan0` has its address; the hostname is right; `state=trial window=600`.
2. The collector runs and reports the release version; the broker is ESTABLISHED.
3. **Live MQTT messages arrive at another host** (subscribe from your computer with your broker client; values must change, not only retained ones). Keep the credentials off the command line.
4. The manager `serve` process runs as `ghmmanager` (uid 423), and port 8443 completes a TLS handshake.

**G6: commit**, only if all of that is green with time to spare:

```sh
v2ssh '/usr/bin/gh_trial_commit.sh' && v2ssh 'cat /etc/gh/trial-state'     # committed
```

Commit before about T+480 s. The gate is **one-shot**: if you do not commit, it writes the captured 1.2.0 environment and
reboots into 1.2.0 at about T+600 s, and a retry needs a reflash (back to G3). Practically the commit lands around T+175–180 s.

**G7: enrol again.** The identity is new, so the web password is not set. The password goes in on stdin, never on a command line:

```sh
<read the password from your password manager> | v2ssh ghm-enroll       # one line, 12–128 bytes
v2ssh 'goheishamon-manager identity'                                     # the new certificate fingerprint
```

The **TLS certificate is new after every reflash**: remove the old trust entry and trust the new certificate by the steps in
[management access](cz-taw1b-management-access.md#establish-browser-trust-before-entering-credentials). The Access page
shows the fingerprint; compare it with `identity`. Do not click through a warning.

**G8: proof reboot.** `v2ssh reboot`. SSH and HTTPS are back in about 40–50 s. Check
`state=committed`, the slot-1 selectors, the broker ESTABLISHED, and the **same certificate fingerprint**.

### Safety invariants

- Never write U-Boot, a kernel, or the active slot. The flash script writes `rootfs1` only, the select script writes `bootcmd` and `bootargs` only.
- `cutover-flash.sh` refuses unless `bootcmd` is the slot-2 selector. It checks `bootcmd` only; the readback in G1 and the `mtd2 = rootfs1` preflight are what prove the partition names, so do not skip them.
- `cutover-boot-select.sh` writes `bootcmd`, then `bootargs`. A power cut between the two writes, or during either, can leave a bad environment (UART recovery). Keep power stable through G1 and G4.
- The gate only runs if userspace starts ([trial gate](cz-taw1b-trial-gate.md#what-the-gate-does-not-cover)). A kernel or flash fault still needs the serial console.

### Abort table

| Situation | Action |
| --- | --- |
| G1 readback mismatch | Stop on v2 (still committed and bootable). Rerun the script; never edit the environment by hand. |
| 1.2.0 does not come up after G2 | Wait 5 minutes, then the UART contingency: select slot 1 (the previous v2 is still intact there). |
| Preflight not green | Fix it or stop. Do not flash with a broken 1.2.0 side. |
| `mtd verify` or `dd` md5 mismatch | Stop. The environment is untouched (slot 2); retry G3. |
| v2 is up but Wi-Fi, SSH or MQTT is wrong | Do not commit. Capture diagnostics if reachable (`scripts/cutover-diagnose.sh`, read-only). The gate reverts to 1.2.0 at about 600 s. |
| Acceptance not green by T+480 s | Do not commit. Verify the revert under the 1.2.0 pin and diagnose offline. A retry needs a reflash. |
| Still no 1.2.0 after 600 s plus margin | UART contingency. |
| Power cut during G1 or G4 | Environment CRC risk: UART contingency. Mitigation: stable power, a seconds-long window. |
| Something is wrong after the commit | The new v2 stays. Collector issues are fixed by an app update; base issues need G1 to G8 again. |

## 7. After the update

- **The first MQTT apply from the console must include the broker username and password**, or
  it is refused with `409 broker-login-required` (by design since v2.1.2): the console never sees the
  collector's login, so an apply without it would silently delete it. The form prefills the other fields.
- **Root SSH keys** added in **Access → Root SSH** wait for a **WPS press on the device**: press WPS
  alone for 2–4 s within 120 s of the request. A hold of 5 s or more does nothing and writes no witness.
- Keep `$PRIVATE` for the next release: the staging tree, the host key and both `known_hosts` files.

## 8. How automated is a base update today

| Automated | Scripted, manual gate | Manual |
| --- | --- | --- |
| `auto-tag.yml` (inputs `version`, `summary`, `since`, `prerelease`, `allow_stable`, `factory_assets`, `reflash=auto`): changelog, notes with the reflash decision, counter from the ledger, tag | Building the private image (`scripts/build-slot1-image.sh`) | Deciding whether a release needs a reflash |
| `auto-release.yml`: reproducible build twice, CI signing, `SHA256SUMS`, concise notes, publish | Writing the slot (`cutover-flash.sh`) and selecting boots (`cutover-boot-select.sh`) | Every gate G1 to G8 is a typed human decision, driven by `scripts/cutover-run.sh` |
| `qualify` (20 checks, including reproduction) | The flash cycle G1 to G8 with its acceptance checks (including live MQTT seen from another host, manager uid, TLS handshake), commit (`gh_trial_commit.sh`) and enrolment (`ghm-enroll`): `scripts/cutover-run.sh` | Browser re-trust of the new certificate; the WPS press for SSH keys |
| The flash script's safety checks and the exact readback of boot selection | | Capturing the staging files from the live device and comparing checksums |
| Trial-gate auto-revert at the window's end | | |

**What it costs.** Two extra reboots through 1.2.0 (v2 → 1.2.0 → v2), plus the proof reboot: three
boots of 45–90 s each without v2 telemetry, 1.2.0 reports in between, and the acceptance window adds
more (plan for about 10 minutes of gaps). A **new TLS identity and a re-enrolment on every reflash**, and
a new browser trust step. About 30 minutes of attended work.

The costs above are for the 1.2.0 path. The direct path ([section 0](#0-direct-from-v2)) has one
reboot plus the proof reboot, keeps the certificate and enrolment, and needs no browser re-trust.

**Next steps, ranked.** None is tracked in an issue today (items 1 to 3 are done).

1. **Carry the manager identity and enrolment across a reflash** (done for the direct path:
   `goheishamon-manager base-preseed` copies them on the device, so they never leave it; see
   [cz-taw1b-ab-base-update.md](cz-taw1b-ab-base-update.md#34-what-is-carried-and-what-is-not)).
   The 1.2.0 path still mints a new identity. Staging them on the host remains possible with
   `gh_base_slot.sh write --image`; the trade-off is that the host image becomes as sensitive as the
   device, and a stale capture would resurrect a revoked credential.
2. **One orchestrator script** (done: `scripts/cutover-run.sh`, see section 6). It runs G1 to G8 with the acceptance
   checks above, prints each command and the expected result, and stops for a typed confirmation before every
   state-changing gate. It removes transcription errors and shortens the window; it does not change what can fail.
   `scripts/test-cutover-run.sh` exercises it against a simulated device (happy path, readback and md5
   mismatches, a broker that never connects, the deadline passing, resume, dry run, no password in argv or the log).
3. **Write the inactive slot directly from v2** (done: `gh_base_slot.sh`, section 0). This removes two reboots and the
   1.2.0 telemetry detour. What is lost: the flashing side used to be a separate, proven OS that was
   untouched while slot 1 was rewritten; now the writer is part of the thing it replaces. The trial
   gate's revert target is the previous v2 slot, and the first direct update replaces 1.2.0 for good
   (`--replace-legacy-slot`). `cutover-run.sh --mode direct` is not wired yet.
4. **A console base update** (done: [section 0a](#0a-console-base-update)). The owner uploads the
   signed base image; root verifies it again, writes the inactive slot, selects it and reboots into a
   trial the owner commits from the console. The device still does not fetch it from GitHub itself
   (that needs trusted time and a CA bundle on the board, R07, open).

## 9. Lessons learned

- **ENOSPC in qualify.** A full tmpfs made 14 of 20 checks fail with "No space left on device". Build on a disk with about 3 GB free; the script checks first.
- **The scratch filesystem can change the SquashFS bytes.** With `--out` on ZFS the generic
  build qualified 20/20 (including its own reproduction check) yet its rootfs was 12 bytes
  shorter than the release asset, with identical file contents and metadata. The same run on tmpfs matched the
  release byte for byte and the whole script completed. A mismatch means do not flash; try another filesystem
  before suspecting the toolchain.
- **Stale Zig cache.** A shared cache broke check 070 (reproducibility). Use a private `ZIG_GLOBAL_CACHE_DIR` and fresh scratch every run.
- **`FACTORY_VERSION`.** Without the release version the image reports `X.Y.Z-dev`. The release workflow sets it; the script does too.
- **A new certificate after every reflash.** The identity is not carried, so the browser must trust the new fingerprint, and the password is set again.
- **WPS held 5 s or more.** It is refused and writes no witness; a key confirm needs 2–4 s. The v2.1.2 docs say so.
- **MQTT form dropped the login.** An apply without the broker login silently removed it; since v2.1.2 it is refused with `409 broker-login-required`.
- **Slow `identity` as root.** It waited for the entropy seed (about 76 s); since v2.1.2 it answers at once.
- **First-boot TLS latency.** HTTPS is up at about T+140 s on the first boot after a reflash (entropy seed) but 40–50 s afterwards; do not panic at an empty port in the first two minutes.
