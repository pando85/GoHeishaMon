# Backup and recovery access: measured inventory and removal contract

Status: measured facts plus the OSCommand removal contract. **The replacement design is
[device-management.md](device-management.md)** (embedded HTTPS manager, signed GitHub OTA,
recovery AP/USB, physical gestures). An earlier revision of this document proposed a
restricted MQTT admin channel; that design is **superseded** — the management plan adds no
new MQTT control channel. Kept here: the as-found access inventory and the removal
sequencing, so the contract has one home.

Measured on the owner's CZ-TAW1B, 2026-12-01 (read-only). Production device policy:
read-only for all testing; any live change needs explicit owner approval.

## Access inventory (as found)

| Path | Mechanism | Assessment |
| --- | --- | --- |
| SSH | dropbear :22, `PasswordAuth on`, `RootPasswordAuth on`, root password set | primary; password auth + likely shared default password (see below) is the weak point |
| OSCommand | MQTT `<set_base>/OSCommand`, gated by `EnableCommand=true` | de-facto backup exec channel; arbitrary root shell for any broker publisher; to be replaced by the manager + helper |
| Web | uhttpd `0.0.0.0:80`/`:443`, LuCI, 1024-bit self-signed cert | vendor surface; replaced by the embedded manager in the 2.0 image |
| USB | `usb_mount.sh` (GPIO 11 power, `/dev/sda1`, `settings.txt`), polled every 5 min by the Go config-update loop; WPS button triggers Wi-Fi reprovisioning | network-less provisioning; input unvalidated; source of the log-ring flood. The loop is more than an unvalidated read: `UpdateConfig` copies `/mnt/usb/GoHeishaMonConfig.new` over `/etc/config/goheishamon.toml` and reboots (`src/taw2mqtt.go:135`, `:143`), and `UpdatePassword` runs `/root/pass.sh` with the contents of a file from the stick (`:156`, `:159`) |
| Buttons | `check_buttons.sh` polls GPIO 0/1/16 | physical recovery, see matrix |
| UART | `console=ttyS0,115200`, u-boot with TFTP flash commands | ultimate recovery |

### Button matrix (measured from `/usr/bin/check_buttons.sh`)

| Reset (gpio0) | WPS (gpio1) | Check (gpio16) | LED | Action |
| --- | --- | --- | --- | --- |
| pressed | – | pressed | yellow | restart GoHeishaMon |
| – | pressed | pressed | blue | mount USB, connect Wi-Fi from `settings.txt` |
| pressed | pressed | pressed | green | **restore root password to factory default** (`/root/pass.sh`, script is public in this repo) |
| pressed | pressed | – | red | **firmware side switch** (`fwupdate sw`) + reboot |

`fwupdate` (no args) prints status incl. the active side; `fwupdate sw` switches sides;
`fwupdate fw-write <kernel> <rootfs>` writes images. Physical A/B recovery therefore exists
and is independent of the OS. The management plan's proposed gesture table supersedes these
combos in the 2.0 image, pending board validation; the green-button default-password restore
is removed outright (no shared default password in 2.0).

The table above is a historical inventory of the 1.x script. In v2, up to v2.2.7, the Zig watcher recognised the all-three gesture and refused it with a long red pulse. That left a user whose USB enrollment failed with no way back but the UART (issue #99). Later releases support it: the watcher runs `gh_base_slot.sh switch-side`, which checks the other side before it switches, and reboots only if that worked. It never uses the vendor's `fwupdate sw`, which checks nothing. It needs no owner, login, manager or collector. It is not tested on hardware yet. Design and limits: [A/B base update, section 3.6](cz-taw1b-ab-base-update.md#36-side-switch-with-the-buttons). See the [v2 operator table](../README.md#v2-buttons-and-leds) for current behavior.

## Removal sequencing (the contract)

The replacement is the device-management architecture: embedded HTTPS manager + narrow
privileged helper + immutable recovery foundation, with key-only SSH disabled by default
and opt-in, hardened USB recovery, and physical gestures.

1. Management phases M1 (immutable supervised recovery foundation, shared-password restore
   removed, bounded USB recovery) and M2 (minimal embedded manager, enrollment, restricted
   helper) implemented and negative-tested per device-management.md.
2. Owner review; provision unique admin/recovery credentials and optional SSH keys
   (owner-approved live change).
3. Only then: `EnableCommand=false` on the running Go daemon (owner-approved), or cutover
   removes Go and OSCommand with it. Never before step 1 is tested.
4. The 2.0 factory image ships with no default password, no OSCommand, legacy uhttpd
   replaced by the manager, and SSH off unless explicitly enabled.

## Open items

- Verify the three-button side switch on hardware, from both slots and onto a Panasonic side.
  Switching sides by the boot environment itself is proven: the trial gate and the cutover did it
  on the production unit.
- Confirm procd respawn semantics for supervisor-driven restarts (respawn limits
  600/10/40 measured).
- GPIO gesture durations/polarities and AP support (ath9k/hostapd) are provisional in the
  management plan until validated on the actual board.
- Two layout facts about this image are now constants under test rather than assumptions, so
  a packaging change cannot diverge from them silently (`manager/tests/test_scripts.sh`,
  m3-config-recovery.md §10.2): the collector reads exactly
  `/etc/config/goheishamon.toml` (`src/taw2mqtt.go`, and the packaged init script builds no
  service without it), and the station is an anonymous `wifi-iface` identified by its
  `network=wlan` binding — there is no `wireless.wlan` section, and creating one writes a
  configuration no radio reads.
- OSCommand cannot be turned on by the management layer any more (`gh_settings.sh` pins
  `EnableCommand = false` on every path, `gh_factory_reset.sh` writes the pin, and the
  first-boot script no longer copies a stick's `settings.txt` over the collector config).
  That is not the boundary: `src/taw2mqtt.go` gates `HandleOSCommand` on `EnableCommand` and
  does not enforce `Readonly`, so step 3 above is still what closes the channel — and the
  repo's own `goheishamon.toml.sample` still sets it to `true` (m3-config-recovery.md §14).
- USB recovery reads a stick and imports nothing: `settings.txt` is validated and reported
  `NOT APPLIED`, and a bundle cannot be imported because the manager binary is not in the
  image — a run now fails with exit 6 instead of reporting success, and a stick that was read
  without anything being applied is exit 7, not a green LED (m3-config-recovery.md
  §14, items 1 and 2).
- The vendor's own USB path is untouched and still unvalidated: `usb_mount.sh`, `usb_umount.sh`
  and `usbupd.sh` mount removable media at the shared `/mnt/usb` with none of the size, type,
  symlink or lock checks the hardened reader has. `usb_recovery.sh` therefore stages at its own
  point (`/mnt/gh-recovery`) and will not read, remount read-write, or unmount a mount it did
  not make — which stops the two from interfering, but does not make the vendor path safe.
  The unvalidated import is still live in the collector that polls it every five minutes
  (m3-config-recovery.md §14, item 4). Removing or gating that is a Go change with the
  owner's approval.