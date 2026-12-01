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
| USB | `usb_mount.sh` (GPIO 11 power, `/dev/sda1`, `settings.txt`), polled every 5 min by the Go config-update loop; WPS button triggers Wi-Fi reprovisioning | network-less provisioning; input unvalidated; source of the log-ring flood |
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

- Verify `fwupdate sw` behavior and u-boot env side selection on spare hardware (never on
  the production unit) before the cutover runbook relies on it.
- Confirm procd respawn semantics for supervisor-driven restarts (respawn limits
  600/10/40 measured).
- GPIO gesture durations/polarities and AP support (ath9k/hostapd) are provisional in the
  management plan until validated on the actual board.