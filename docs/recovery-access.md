# Backup and recovery access design (OSCommand replacement)

Status: proposed design; no live change is authorized by this document.
Companion to [zig-migration.md](zig-migration.md). OSCommand is removed only once the
mechanism here is implemented and tested (P3), before cutover (P5). Until then the running
Go daemon and its configuration are left unchanged.

Measured on the owner's CZ-TAW1B, 2026-12-01 (read-only). Production device policy:
read-only for all testing; any live change needs explicit owner approval.

## Access inventory (as found)

| Path | Mechanism | Assessment |
| --- | --- | --- |
| SSH | dropbear :22, `PasswordAuth on`, `RootPasswordAuth on`, root password set | primary; password auth + likely shared default password (see below) is the weak point |
| OSCommand | MQTT `<set_base>/OSCommand`, gated by `EnableCommand=true` | de-facto backup exec channel; arbitrary root shell for any broker publisher; to be replaced |
| Web | uhttpd `0.0.0.0:80`/`:443`, LuCI, 1024-bit self-signed cert | vendor surface, unreviewed; candidate for disable in 2.0 image |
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
and is independent of the OS.

## Target design

### 1. Primary: SSH, key-only

- 2.0 image: `PasswordAuth off`, `RootPasswordAuth off`; two authorized keys (daily + recovery).
- Keys live in the overlay; every firmware rewrite must back up/restore them (the update
  flow already requires overlay preservation). A second copy of the recovery public key is
  baked into the factory SquashFS so a wiped overlay still admits the recovery key.
- Legacy algorithms (`ssh-rsa`, `diffie-hellman-group1-sha1`) remain required by the 3.14
  dropbear; document client config. Replacing dropbear is out of scope.
- The green-button default-password restore is removed from the 2.0 image; its replacement
  is USB provisioning of `authorized_keys` (below). No shared default password exists.

### 2. Backup remote channel: restricted MQTT admin (replaces OSCommand)

Rides the daemon's existing MQTT connection, so it survives SSH loss exactly as OSCommand
does — without a shell.

- Topics: request `<set_base>/admin/<op>`, response `<set_base>/admin/out` (bounded, not retained).
- Operation allowlist (compiled-in, parameterized, range-checked; nothing else exists):
  - `restart-service` — daemon exits; procd respawns. Unprivileged.
  - `reboot-module` — via a narrow root helper (`ghm-admin`, unix socket, peer-credential
    check, single capability: reboot). The daemon itself stays unprivileged.
  - `get-health` — version, uptime, serial/MQTT state, RSS, queue depth.
  - `get-logs` — bounded tail of the daemon's own ring buffer. No credential-bearing lines.
  - `apply-config` — signed TOML payload: validate → atomic replace → last-known-good
    rollback on failed restart. Never executes anything from the payload.
- Explicitly NOT available over MQTT: arbitrary execution, firmware writes, side switching,
  key/password changes. Those remain local/physical operations.
- Authentication: ed25519 signature over `(device-id, op, sha256(payload), nonce, timestamp)`
  with a **dedicated admin key, separate from the release-signing key**
  (`pass iot/panasonic_cz-taw1b/goheishamon-admin-signing`, created at implementation time;
  release key stays `.../goheishamon-release-signing`). Compromise of one grants neither the
  other. Public admin key provisioned at first install / via USB.
- Replay/freshness: reject retained messages, timestamps older than 60 s (monotonic grace
  for clock-less cold boot: require a trusted-time gate before accepting admin ops), and
  reused nonces (bounded LRU). Fail closed on malformed/unsigned input; respond with a
  bounded error, never a stack trace or config dump.
- Broker ACL: admin topics writable only by the owner's admin client; the daemon subscribes
  read-only. Plaintext-broker deployments get a loud warning; TLS deployments preferred.

### 3. USB provisioning (kept, hardened)

- Keep the button-triggered path (blue combo) for Wi-Fi reprovisioning and extend
  `settings.txt` handling to: config TOML, CA/client certificates, `authorized_keys`.
- Validate everything before applying (syntax, ranges, key formats); atomic replacement
  with last-known-good; reject oversized files; never execute USB content.
- Replace the 5-minute polling loop with button/event-driven mounting (removes the log
  flood that destroyed the incident evidence). GPIO 11 USB power sequencing preserved.

### 4. Physical recovery runbook (documented, unchanged hardware paths)

- Yellow combo: restart bridge. Red combo: switch firmware side + reboot (A/B recovery).
- UART ttyS0 115200: console + u-boot; TFTP flash commands per u-boot env (`lu`, `lf`, `lk`).
- Stock restore: flash the vendor image to the inactive side via u-boot/TFTP, then red combo.
- 2.0 additions: recovery key in factory SquashFS; USB key provisioning replaces the
  default-password combo.

## Removal sequencing (the contract)

1. P3: implement admin channel + helper + hardened USB path in Zig; negative tests
   (unsigned, replayed, retained, stale, oversized, malformed) must pass.
2. Owner review; provision admin key and recovery keys (owner-approved live change).
3. Only then: `EnableCommand=false` on the running Go daemon (owner-approved), or cutover
   removes Go and OSCommand with it. Never before step 1 is tested.
4. The 2.0 factory image ships with password auth off, no default password, no OSCommand,
   uhttpd disabled unless a concrete need is documented.

## Open items

- Verify `fwupdate sw` behavior and u-boot env side selection on spare hardware (never on
  the production unit) before the cutover runbook relies on it.
- Confirm procd respawn semantics for `restart-service` (respawn limits 600/10/40 measured).
- Decide whether `get-logs` should expose the procd/logd ring or only the daemon's own buffer
  (current design: own buffer only, bounded).