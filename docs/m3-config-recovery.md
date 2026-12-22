# M3 — transactional settings, recovery access point, physical re-enrolment

Implementation: `manager/` (Zig 0.16) plus four root-owned scripts in
`OS/RootFS/usr/bin/`. Design source: [device-management.md](device-management.md)
milestone M3, [recovery-access.md](recovery-access.md). Prior evidence reused:
[m1-recovery-foundation.md](m1-recovery-foundation.md) (buttons, gestures, LED,
identity), [m2-manager.md](m2-manager.md) (TLS posture, sessions, CSRF, helper,
bundle v1, state file).

What M3 delivers: the Network, MQTT and Recovery pages do what they say. A settings
change is a **transaction** — validated before anything is written, applied through
the helper, and only believed once someone reaches the device on the path the change
just moved. If nobody does, the device takes itself back. On top of that: a recovery
access point behind a five-second button hold, physical re-enrolment for the
"every credential is lost" case, and a factory reset that destroys the owner's
secrets without touching the verified base.

What M3 deliberately does not deliver: signed updates and LAN bundle upload (M4),
`/api/config` (the vendor TOML, also M4), and any change to the Go app, the zig
compat fixtures or the SPI flash layout. `/api/update` still answers `501`.

---

## 1. Build

Unchanged from M2 (§1 of [m2-manager.md](m2-manager.md)): same Zig, same pinned
Mbed TLS, same two builds.

```sh
cd manager && zig build                                  # host:   zig-out/bin
cd manager && zig build -p zig-out-mips \
    -Dtarget=mips-linux-musleabi -Dcpu=mips32r2 -Doptimize=ReleaseSmall
```

### Size budget

| Artifact | M2 | M3 |
| --- | --- | --- |
| MIPS static ReleaseSmall `goheishamon-manager` | 961 044 B | **1 126 596 B** |
| same, `upx -q` | 207 764 B | **247 316 B** |
| `tls-probe` (test client, not shipped) | — | 405 892 B (MIPS) |

The growth is the settings engine, the transaction record format, the recovery view
and the much larger `web/app.js` — the three pages went from placeholders to real
forms, and the JS is embedded. It is still one static ELF with no dependencies on
the module.

---

## 2. Files the manager owns

Everything below lives in `--state-dir` (default `/etc/gh/manager`, JFFS2 overlay,
512 KiB) and is `0600`; the directory is `0700`.

| File | Written by | Contents |
| --- | --- | --- |
| `state` | manager | M2's `ghm-state v=1`, unchanged schema |
| `known-network` | manager, after confirmation | the last-good network configuration (`ghm-net v=1`) |
| `known-mqtt` | manager, after apply | the collector's TOML-adjacent settings (`ghm-mqtt v=1`) |
| `candidate-network` / `candidate-mqtt` | manager, during a transaction | the change that is live but unconfirmed |
| `rollback-network` / `rollback-mqtt` | manager, during a transaction | the copy of `known-*` taken before applying |
| `txn-network` / `txn-mqtt` | manager, on every transition | the transaction record (§3) |
| `recovery-credential` | manager | the recovery AP passphrase, 40 chars, `0600` |
| `upload-ca.pem`, `upload-client.pem`, `upload-client-key.pem` | manager | certificate material uploaded through the MQTT page |
| `authorized_keys` | manager | M2 |

Two of these are shared with other programs and that shapes their format:
`known-mqtt` is read by the collector, so **unknown keys are preserved verbatim**
through every change; `known-network` is rendered into UCI by the helper script, so
the manager owns every key in it and refuses to parse a file it does not understand.

On flash: a transaction costs one record write per transition (`staged` → `applied`
→ `committed`/`restored`), so a normal confirmed change is three writes and a timed
out one is two. The board has no RTC, which is why the record carries a boot
identifier and monotonic milliseconds instead of wall-clock time (§3.3).

---

## 3. The settings transaction

### 3.1 Rules

A network change is not a file edit. It is a transaction with these properties, all
of which are tested (§10):

1. **Validate before writing.** Nothing reaches the device until every field parses
   and the merged candidate is internally consistent. A refusal creates no
   candidate, no rollback and no record — verified on disk, not just by status code.
2. **Persist before applying.** The candidate and its record are on disk before the
   helper is asked to do anything. A crash after that point is recoverable, because
   the record says what happened.
3. **A bounded window.** `txn_window_ms` is 120 000 ms and comes from the server
   process, never from a request (`--txn-window` is a serve-time test override).
   The clock is monotonic, so the deadline cannot be fooled by the clock jumping.
4. **Confirmation means reachability.** It is only accepted from a **new**
   authenticated connection whose source address is the one the change produced
   (§3.4). A session that existed before the change proves nothing about the new
   path.
5. **Anything unexpected restores.** Window elapsed, apply refused by the device,
   process crash, reboot before confirmation — all end with the previous
   configuration reinstalled and the candidate gone.
6. **First provisioning reverts to physical setup.** If there was no known-good
   state, the fallback is the factory, physically gated configuration
   (`outcome=reverted-to-physical-setup`) — never an open network. A half-applied
   enrolment must not become a way in.
7. **Mutations are serialised.** One connection at a time, one transaction per kind,
   and an apply that would overwrite an open transaction is refused (`409`).
8. **Secrets are never overwritten by their own mask.** `********` in a submitted
   value means "leave the stored secret alone"; it is never stored, never rendered.

`txn.Kind` is exactly `network` and `mqtt`. There is no `access` kind on purpose:
an automatic rollback of authentication settings could destroy the ability to
administer the device, which is the opposite of what a rollback is for. Access
changes stay immediate and explicit (M2).

### 3.2 Record format (`ghm-txn v=1`)

```
ghm-txn v=1
kind=network
phase=applied
outcome=none
id=6f1c…                 (32 hex, from the audited generator)
created_ms=4213
applied_ms=4520
deadline_ms=124520
boot=1f2e…-…             /proc/sys/kernel/random/boot_id of the boot that wrote it
candidate=known          candidate-network
previous=known           known-network, or previous=none
access_ip=198.51.100.7   the address confirmation must arrive on, or access_ip=none
confirmed_ms=0
attempts=0               restore attempts, so a failing loop is visible
writes=3                 records written for this transaction (flash budget)
```

Phases: `staged`, `applied`, `committed`, `restored`, `failed`, `aborted`,
`reverted`. Outcomes: `none`, `confirmed`, `timeout`, `reboot-detected`,
`validation-failed`, `apply-failed`, `operator-reverted`,
`reverted-to-physical-setup`.

`staged` means different things to the two kinds, and the difference is the crash
window. The manager persists the record, *then* asks the helper to change the device,
*then* writes what the helper reported. For MQTT, which has no confirmation window and
must never roll back administration, `staged` still means "not applied yet" and an
unconfirmed candidate is discarded (`aborted`). For a network change it cannot mean
that: a process killed between the dispatch and the report leaves a live configuration
with only this phase to say so, so `staged` is read as **"already dispatched, outcome
unrecorded"** and resolved by restoring the rollback, like an elapsed window. That is
only safe because staging a gated change is refused unless a verified rollback exists
first (docs/settings-rollback.md), so the restore always has something to restore.

A record that cannot be parsed is treated as absent, and an absent record means
"nothing is pending" — the fail-open direction is only ever taken when there is
nothing to fail open *to*, which is the factory state.

### 3.3 Why the boot identifier is in there

CLOCK_MONOTONIC restarts at zero. A deadline of 124 520 ms from a previous boot
looks, to a naive comparison, like it is still open for another two minutes — so
the device would keep running an unconfirmed configuration forever. `boot=` makes
"open after a different boot" impossible to misread: reconciliation compares the
stamp, sees a different boot, restores (or reverts to physical setup), rewrites the
record with the current boot and `outcome=reboot-detected`. The black-box test does
this by `kill -9`-ing the process and editing the stamp, because that is exactly the
two facts a reboot presents.

### 3.4 The confirmation gate, in order

```
1. phase must be applied            → 409 no-open-transaction
2. id must match the record          → 400 unknown-transaction-id
3. window must not have elapsed      → 409 window-elapsed
4. the session must be newer than
   the apply                         → 403 stale-session
5. if the candidate pinned an access
   address, this connection's local
   address must be it                → 403 wrong-access-path
```

Order matters: the cheap, unambiguous checks come first so a refusal never leaks
more than "your proof is not valid yet". A DHCP change pins nothing (the address is
not known here), a static change always pins, and a change that keeps the same
address pins that address.

`/api/txn/revert` is the operator's undo. It needs a rollback copy
(otherwise `409 no-previous-configuration`), restores it, promotes it to
known-good, and **consumes it** — a second revert has nothing to go back to. Unlike
the window this is deliberate and works for both kinds; MQTT has no window, so an
explicit revert is the only way back.

### 3.5 MQTT is not a transaction in the same sense

An MQTT change applies and commits in one step: it does not move the access path,
and the broker does not have to be reachable for the device to boot and serve. No
code path here connects to a broker. There is no window (`window_open:false`) and
no pinned path; the rollback copy exists so the operator can revert. This is the
property that keeps a typo in a broker hostname from looking like a network outage.

---

## 4. Network settings

| Field | Rule | Refusal |
| --- | --- | --- |
| `protocol` | `dhcp` or `static`, required for a change that mentions addressing | `protocol-invalid` |
| `ssid` | 1–32 octets, printable ASCII | `ssid-invalid` |
| `psk` | 8–63 octets, printable ASCII (RFC 4018); a single repeated character is refused | `psk-invalid` |
| ssid without psk | refused — an SSID is never configured open | `open-network-refused` |
| psk without ssid | refused | `ssid-invalid` |
| `ip`, `netmask` | dotted quad; mask must be contiguous and at least /8; no network/broadcast addresses | `address-invalid` |
| `gateway` | must be in the interface's own network | `gateway-outside-network` |
| `dns` | valid address, must not start at `0.` | `address-invalid` |
| `hostname` | RFC-1123 label(s) | `hostname-invalid` |
| `clear` | reserved word; in `ssid`+`psk` it means "remove wireless", and only as a pair | `ssid-invalid` / `psk-invalid` |

Wired-only static addressing with no SSID at all is legal; so is DHCP with nothing
but a hostname. The mask (`********`) in `psk` means keep. An empty `psk` means keep
too, which is what makes the browser's placeholder behaviour harmless.

Applied by `gh_settings.sh`: candidate → `uci set` per key → `uci commit wireless` /
`network` → `netifd reload`, hostname by writing `/proc/sys/kernel/hostname` (the
image has no `hostname` binary). Restore re-applies the rollback copy the same way.
The wireless half addresses the section that is really bound to `wlan`: before staging
anything, `resolve_wifi_section` scans a bounded range of `wireless.@wifi-iface[N]`, treats
`network=wlan` as the station's identity (`ifname` only breaks a tie, because this
generation of OpenWrt names the radio there), and skips a section whose mode is not `sta`.
No section, or more than one, is a refusal — an SSID written to a name the radio does not
read, or to a stranger's access point, is a change that reports success and does nothing.
`iwinfo`/`uci show`/`ifstatus` output reaches the manager only through allowlisted
parsers in `settings.zig`, which accept a fixed vocabulary and discard the rest; an
unparseable report is reported as absent, never guessed.

---

## 5. MQTT settings

`host` (address or hostname, ≤253), `port` (1–65535), `topic_base`, `set_base`,
`client_id`, `username`, `password` (masked), `tls` (`on`/`off` in the stored file),
`readonly`, `keepalive` (10–3600). TLS without a trust anchor after this request is
`mqtt-tls-invalid`: a `tls=on` with no CA and no system trust would silently stop
collecting, so it is refused instead.

Three collector keys are pinned by `gh_settings.sh` and `gh_factory_reset.sh` and are never
taken from a record: `EnableCommand` (always `false`), `MqttTLSInsecure` (always `false`),
and `Readonly` (written only from this request's `readonly` field — turning read-only mode
off is a request to control the heat pump over MQTT, which is not a request to hand the
device's shell to whoever can publish to the broker, so the two options are decoupled and no
combination of them re-enables the command channel). Any other collector key in the candidate
is carried through verbatim, because the file belongs to the collector; the three pinned
names are the exception, and a record that carries one is dropped rather than duplicated — a
second copy of a TOML key makes the whole file unparseable, and a daemon that cannot read its
configuration runs with none of it. The dropped key is named in the log; its value is not.

Certificate material is handled as a unit:

* `ca_pem`, `cert_pem`, `key_pem` are parsed **in memory** with Mbed TLS before any
  of them is written; a PEM that parses but holds the wrong object is
  `certificate-invalid`, a key that does not parse is `key-invalid`, a PEM over
  `max_pem_field_bytes` (16 KiB) is `certificate-too-large`, and a field the request
  layer had to drop is `413 field-too-large`.
* A client certificate without its key (or the reverse) is
  `certificate-pair-incomplete`. A rejected key **withdraws the certificate**: half
  a pair authenticates nothing, so storing one half would leave a device that looks
  configured and cannot connect.
* The views report `"ca":"stored"|"none"`, never the PEM. Stored material is
  referenced by name in `known-mqtt`, and the files are the only place the bytes
  live.
* `ca_pem=clear` / `cert_pem=clear` + `key_pem=clear` remove material; an unrelated
  change never touches it (`keep` is the default action for all three).
* Factory reset deletes all three files.

The broker login is never shown and never prefilled (v2.1.2). Before the first console
apply, the form takes its non-secret fields from the collector's own view
(`/api/mqtt` `collector`, when `configured` is false), and the collector reports only
whether `MqttLogin` / `MqttPass` are set. `gh_settings.sh` writes those two keys only from
the manager's record, so an apply whose merged record lacks a login the collector has would
silently drop it. The manager cannot carry the value over (it never sees it), so it refuses
the apply first, before any PEM is written: `409 broker-login-required`. Re-enter the login
and password in the form. A deliberate removal of a broker login is not offered by the
console.

---

## 6. Recovery access point

**v2 builds:** the access point is unavailable. The v2 button watcher
(`buttons/src/panel.zig`) refuses a WPS hold of five seconds or more with a long red pulse
and writes no witness, so the flow below never starts on a v2 device. It is kept as the
design record. The Access page shows **Turn the access point off** only while the helper
reports the access point as starting or active.

### 6.1 Flow

```
operator holds WPS ≥5s
   → check_buttons.sh writes /tmp/gh-recovery-witness (tmpfs, this boot, monotonic)
   → blue LED, then asks the helper: ap_start
   → gh_recovery_ap.sh start
        verifies the witness for THIS boot (no witness → state=failed reason=no-witness,
        radio untouched)
        picks the wireless interface, checks hostapd exists
        generates /tmp/gh-recovery-hostapd.conf (0600) and a udhcpd config
        brings the interface up alone: no bridge, no default route
        iptables: FORWARD dropped both ways; INPUT only DHCP + the manager's port
        starts hostapd + udhcpd + a 600 s watchdog
        writes /tmp/gh-recovery-ap.state (ghm-ap v=1)
   → /api/recovery shows ap_active, ssid, remaining_ms, and the credential's
     12-hex fingerprint — never the credential
confirming a pending network change, or stopping it from the UI, or rebooting,
or the 600 s watchdog, takes it down and removes every trace (tmpfs)
```

`gh_recovery_ap.sh` never auto-starts: no init script enables it, nothing calls it
without the witness. Its state file is the only thing the manager reads, and only
through an allowlist parser (`ApState`, `ApReason`: `none`, `gesture`,
`no-witness`, `timeout`, `confirmed`, `operator-stopped`, `hostapd-missing`,
`radio-busy`, `config-failed`, `already-running`).

### 6.2 The credential

`recovery-credential` is 40 characters from `0123456789ABCDEFGHJKMNPQRSTVWXYZ`
(no `I`, `L`, `O`, `U`, no digits that read as letters), generated from
`/dev/urandom` through the audited entropy module — never `std.Random`, and the
generation fails closed if the pool is short. `serve` ensures one at startup, so the
gesture never depends on entropy being available at the instant someone holds the
button; rotation replaces it (`/api/recovery/rotate`, console re-enrolment), factory
reset removes it.

It is the **WPA2 passphrase**, not a login credential. The manager on the recovery
interface still requires a session, still checks CSRF/Host/Origin, and still cannot
be bypassed: an operator who has lost every password uses physical re-enrolment (§7),
not this network. The plaintext is never returned by any API or logged; it is only
ever written to USB media that is physically present, in the re-enrolment handout.

### 6.3 Recovery portal posture

The pages served over the recovery interface are the normal manager pages with one
addition: the Network page's "device unreachable? confirm from this network" flow.
Deliberately absent: any shell, any file browser, any way to run something that is
not one of the helper's fixed operations, and any route to signed update code (M4).
Isolation is a property of the interface, not of the page.

### 6.4 Hardware gate — what is and is not proven here

**`hostapd` is not in the shipped image** (verified against the extracted root
filesystem; `dnsmasq` is absent too, hence `udhcpd` from busybox for addressing,
which *is* present). Nothing in M3 pretends around that: the script reports
`hostapd-missing` and leaves the radio alone, and no test claims an access point
came up.

Proven on the development host: witness gating, hostapd/udhcpd config generation
(contents and modes), the state machine and its nine reason tokens, the 600 s
timeout, the iptables command sequence, teardown ordering, and the manager's strict
parsing of the state file.

Requires the board:

| Item | What has to be observed |
| --- | --- |
| hostapd present and able to drive this radio | `hostapd -v debug` on `ralink`/`mt76`, AP-mode support in the driver |
| the wireless interface name | `wl*` selection when both `eth0` and the AP/VAP exist |
| real isolation | a client on `GHM-RECOVERY-*` cannot reach the LAN or the internet, and cannot reach dropbear |
| LED during the window | blue, and the AP indicator's relationship to the white "running" state |
| gesture timing | 5 s on a bouncing contact, with the debounce constants from M1 |
| power | the radio in AP mode alongside the app on the module's budget |
| watchdog | hostapd/udhcpd dying without leaving the interface configured |

---

## 7. Physical re-enrolment (all credentials lost)

The one flow with no network path at all, and the one the Access page's recovery steps
describe for an owner who has lost both the web password and root SSH. The operator needs
the device ID: it is on the Status page, on the `device=` line of the last recovery handout,
and filled into the Access page's bundle template while signed in.

```
1. WPS + Reset ≥10s → usb_recovery.sh (M1's gesture, unchanged)
2. the stick must carry a v2 bundle with intent=re-enrol, confirm_wipe=yes,
   device=<this device id>, and the new owner's credentials
3. usb_recovery.sh writes its own witness (usb-present) and runs the importer as the
   service account, never as itself:
       start-stop-daemon -S -c ghmmanager:ghmmanager -p <missing file> \
           -x goheishamon-manager -- \
           import-bundle --bundle … --witness … --export …
   (`-S` is an exec, so the manager's status is the run's status; there is no other
   privilege drop in the image, and without it the import is refused before the stick
   is made writable or the witness is recorded — see factory/README.md and R02)
4. the manager checks the witness is from THIS boot and a real recovery gesture,
   then destroys the old owner's material and installs the new one
5. it writes a freshly generated recovery AP credential — a new, per-device
   secret, never a shared or default password
6. the handout goheishamon-recovery.txt (0600) lands on the stick: the new AP
   credential, its fingerprint, the recovery SSID, the device id, and the intent
7. the operator is told this file is the only copy
8. root SSH is not restored: a bundle `ssh_key=` never reaches authorized_keys. The
   owner signs in with the new password and adds a key under Access → Root SSH,
   confirmed by a WPS press (§15)
```

On a v2 build the handout's AP credential opens nothing (§6): its `recovery-ap=` line says
so. The rest of the handout (device id, certificate fingerprint) is still the trusted record.

What is destroyed: the password verifier, `authorized_keys`, all sessions
(`generation` moves forward), network and MQTT configuration, uploaded certificate
material, the recovery credential, and any open transaction. What is preserved: the
device identity and TLS key pair (they are the device's, not the owner's), and the
verified base partitions — re-enrolment never touches application code or the
firmware partitions.

Guards, each with a test: no bundle → usage error; bundle without the witness →
refused, nothing changed; witness from another boot, from the future, or from a
gesture that does not mean presence (`reset-short`) → refused; v1 bundle → refused
unless the device is unenrolled or the operator is on the console with
`--confirm-replace`; bundle for a different device → refused *before* destroying
anything; export directory not writable, or not this run's mount, → refused *before* destroying
anything.

Bundle schema is now `ghm-bundle v=2` (`manager/src/bundle.zig`), adding `intent`
(`enrol` | `re-enrol`) and `confirm_wipe=yes` as the two things that make a
destructive bundle unambiguous, plus a mandatory `device=` binding for re-enrolment.
`usb_recovery.sh`'s own validation was extended to match so the script and the
manager cannot disagree about what a bundle claims.

The run's exit code answers "did the device change?", not "did the script finish?":
`0` only for a bundle that was actually imported, `6` for a bundle that was found and not
imported (written for another device, or no manager installed to import it), `7` for a
stick that was read and applied to nothing — which is what a `settings.txt`-only stick is
on this build. The codes are in the file's header table, and a case asserts that table
against the branch in `check_buttons.sh` that turns them into an LED.

The mount is a staging point of the script's own (`/mnt/gh-recovery`, not the vendor's
`/mnt/usb`), and the run records whether it made that mount. Content is read only from a
mount it owns; a leftover from a run that was killed before its trap could fire is adopted
only when the source and the hardening flags in the kernel's mount table say it is this
stick; anything else there is refused without being touched and without being unmounted;
and the read-write remount the handout needs is asked only of an owned mount, then
re-checked against the table before a credential is written to it.

---

## 8. Factory reset

Two ways in, same destruction:

* **authenticated**: `POST /api/reset` with `confirm=ERASE` **and** the current
  password, verified outside the login throttle. Missing the word → `400
  confirmation-required`; wrong password → `403 password-incorrect` and nothing is
  touched (checked on disk).
* **physically gated**: `goheishamon-manager factory-reset --confirm ERASE` on the
  console, or the USB flow. The word is mandatory and exact — `erase` is a usage
  error.

Both call the helper's `factory_reset` operation (`gh_factory_reset.sh`), which
removes the manager's own state and stops the recovery AP if it is up. The manager
then removes every owner secret listed in §2 and bumps `generation`, invalidating
all sessions. An unenrolled device answers `ok` to a physically requested reset
(there is nothing to destroy, and the operator standing there is the point) but
`not-enrolled` to a remote one.

What a factory reset does **not** do: erase or reflash the verified base, change the
device identity, or install anything. Afterwards the device serves HTTPS on the same
port, waits for enrolment, and refuses both passwords it used to know.

---

## 9. LED and gesture map

This table records the M3 shell handler. For the standalone Zig watcher and its newer
LED patterns, see the [v2 operator table](../README.md#v2-buttons-and-leds).

Colours below are the ones `check_buttons.sh` produces on **CZ-TAW1B**, where the
GPIO→channel mapping was measured in M1. The mapping for **CZ-TAW1** (non-B) is
unverified — same script, different board revision; see the hardware gates table in
[m1-recovery-foundation.md](m1-recovery-foundation.md).

| Gesture | Hold | LED | Action |
| --- | --- | --- | --- |
| Reset, short | <5 s, released | yellow blink ×3 | supervisor restart (M1) |
| WPS, long | ≥5 s | blue while the AP comes up, then restored | recovery access point for 10 minutes (M3) |
| WPS + Reset | ≥10 s | green blink ×3 only when a bundle was imported; yellow blink ×3 when the stick was read and nothing was applied; red on failure | USB recovery / re-enrolment (M1 discovery, M3 re-enrolment) |
| All three | ≥10 s | red blink ×5, nothing else | refused: firmware side switching is gated until validated on the board (`FIRMWARE_SIDE_SWITCH_VALIDATED=0` in `check_buttons.sh`). The v2 watcher replaces this script and supports the gesture after v2.2.7 ([section 3.6](cz-taw1b-ab-base-update.md#36-side-switch-with-the-buttons)) |

| LED state | Meaning |
| --- | --- |
| white | manager and app running normally |
| off | nothing running, or no gesture active |
| yellow | supervisor restart in progress; also a stick that was read and applied to nothing |
| blue | recovery access point up or coming up |
| green | USB recovery running, and the colour of the success blink only for an import that happened |
| red | failure indication |
| blink ×3 | action completed (200 ms on/off) |

`AP_LED_HOLD_TICKS=30` is why blue does not stay on for the whole ten minutes: the
button handler is not the AP's supervisor, it just shows that the gesture was
accepted. The AP's own watchdog owns the ten minutes.

GPIO mapping (CZ-TAW1B, measured): gpio2 = red, gpio13 = green, gpio15 = blue,
gpio3 = CNCNT link. gpio0 = Reset, gpio1 = WPS, gpio16 = Check (active low).

---

## 10. Test evidence

| Suite | Result | What it is |
| --- | --- | --- |
| `zig build test` | **120 pass, 0 fail** | unit: txn engine, settings parse/render/validate, recovery allowlists, bundle v2, API routing and views, JSON well-formedness |
| `manager/tests/run.sh` | **527 checks, 0 failed, 0 skipped** | black-box: real process, real TLS client (§10.1) |
| `manager/tests/test_scripts.sh` | **612 checks, 0 failed (63 cases)** | the root scripts' contracts, driven on the host |
| `tests/gesture_state_machine_test.sh` | **12 pass** | M1's gesture state machine, still green |
| `manager/tests/run_qemu_mips.sh` | **56 pass** | the shipping MIPS binary under qemu-mips + syscall audit |

### 10.1 How the transaction is tested without a radio

The M2 harness grew a persistent helper: `helper --dry-run` answers `ok` to every
operation, so the whole state machine runs on a development host with no root, no
UCI and no wireless. The scripts' real behaviour is the job of `test_scripts.sh`,
and the radio's is the board's (§6.4). What the 527 checks cover, in sections 8–11:

* the three new views are readable, well-formed JSON, and carry no secret in any
  field (mask only), plus `401` for every one of them unauthenticated;
* **CSRF on all seven new mutation endpoints** — and that a refused call left no
  candidate, no record and no uploaded file behind;
* ten invalid network bodies, each refused with its own reason, none of them
  reaching disk; `400 expected-form-encoded` for JSON; `413 field-too-large` for a
  40 KB field, with nothing stored;
* stage → apply → commit: id shape, boot stamp, deadline inside the server's
  window, `previous=none` on a first change, and no known-good before confirmation;
* every refusal path of confirm: stale session, unknown id, wrong kind
  (`no-confirmation-window`), missing id, and that a refusal does not consume the
  window; then a session created after the change confirming it;
* a static change pinning its own address, `403 wrong-access-path` when the
  confirmation arrives on 127.0.0.1, and the operator revert that follows;
* a passphrase stored, masked in the view, kept through a change that submits the
  mask back, and never committed as `********`; `clear` working only as a pair;
* MQTT: TLS without an anchor refused, a half certificate pair refused and
  withdrawn together, an unparseable key and an unparseable CA refused, a real CA
  stored `0600` as PEM, an apply that succeeds with no reachable broker at all, a
  foreign key (`serial=…`) surviving every later change and the revert;
* the recovery credential's alphabet, length, mode and fingerprint, that rotating
  it moves the fingerprint, and that its value appears in **no** response file,
  request file or log line (grep over the whole work directory) — along with the
  Wi-Fi passphrase, the broker password and the login password;
* a 1.5 s window that elapses with nobody confirming: `phase=restored`,
  `outcome=timeout`, `attempts=1`, the bad address never committed, the candidate
  and rollback gone, and a confirmation that arrives late refused;
* `kill -9` plus a changed `boot=` (the reboot case): `outcome=reboot-detected`,
  the record rewritten with the current boot, the unconfirmed candidate gone, the
  device not advertising a network nobody confirmed;
* the same event on a never-configured device: `outcome=reverted-to-physical-setup`,
  `fallback=physical-setup`, and no configuration invented;
* console re-enrolment and console factory reset, including every refusal that has
  to happen **before** destruction, the handout's contents and mode, the generation
  bump, and that after a reset both old passwords are refused (`503 not-enrolled`).

### 10.1.1 Enrollment durability (R11)

The import is one journaled transaction under an exclusive `flock` on
`.enroll.lock`, shared by `import-bundle`, console `re-enroll`, startup recovery,
factory reset and the HTTPS request path. The journal records `had_state` /
`had_keys` and the staged provisioning flags **before** the first durable write,
so a power loss at `begun` can only clean precopy state — it never restores over
or deletes a live credential. Pre-images and every journal transition use checked
atomic writes (`fsync` of file and directory); a failed transition halts the
transaction and leaves the evidence for the next boot rather than advancing.

Provisioning payloads (`provision-network`, `provision-mqtt`) are staged before
activation and promoted to `known-*` only after the helper acknowledges the apply.
An interrupted activation replays those fixed inputs forward; an incomplete apply
returns nonzero and keeps the journal. The journal is removed durably **before**
its pre-images, so an orphaned pre-image can never be mistaken for a live rollback.

On a deployed tree (`/etc/gh/manager`, including a symlink alias) live ownership
transfer is refused before any write (`factory-reset-required`): the manager
cannot revoke root-owned SSH trust (R04), and the owner-approved factory reset is
the separate operation that does. A deployed witness must be the fixed
root-published file (`/tmp/gh-recovery-witness`, regular, single-link, root:root
0644, this boot, recent); a handout is written only to the verified USB mount
(`/mnt/gh-recovery`). Scratch fixtures keep parameterized paths so the suites can
exercise the gate without root.

Still open (hardware/owner-reserved): real JFFS2 power-cut interruption at each
journal boundary, measured overlay capacity refusal, and the physical USB gesture
end-to-end. The software invariants above are tested; the flash endurance is not.

### 10.2 The shell contracts, and the image they are checked against

The three root scripts (`gh_settings.sh`, `gh_recovery_ap.sh`, `gh_factory_reset.sh`), the
button handler and `usb_recovery.sh` are tested by `test_scripts.sh`, which reads each file
with `.` inside a subshell, reassigns the paths it must not touch, and replaces the handful
of commands that talk to a live system with stubs that record what they were asked to do.
Everything that could damage the host — `reboot`, `firstboot`, `mtd`, `sysupgrade`,
`fwupdate` — is a tripwire that writes `DANGER` instead of running, and the cases assert the
marker never appears.

Two kinds of assertion matter there beyond the usual "the refusal wrote nothing":

* **the vocabulary is the manager's.** Report files and witness files are checked against
  key and token lists read out of `manager/src/config.zig`, so a script cannot invent a
  detail string the parser would silently discard.
* **the layout is the image's.** A case that drives a script with its own constants
  reassigned cannot notice a constant that points somewhere nothing reads. So a separate
  group reads the shipped artefacts instead of running them: the collector's configuration
  path comes out of `src/taw2mqtt.go` and out of the packaged init script
  `OS/RootFS/etc/init.d/goheishamon` (which refuses to build a service instance without
  that file) and is asserted against both shell scripts and `manager/src/app.zig`;
  the wireless section is asserted against the six vendor scripts that write
  `wireless.@wifi-iface[0]`; `nextboot.sh.disabled` is asserted to install nothing and to
  unmount nothing it does not own; the
  reset is driven against a scratch tree laid out like the device so the wiped artifact is
  the one under `/etc/config`.

* **the mount table is the kernel's.** `usb_recovery.sh`'s mount functions are not stubbed in
  the whole-run cases — `mount`, `umount` and `/proc/mounts` are modelled (a scratch file with
  the real column layout, a directory whose contents appear only while the model says something
  is mounted, and a tripwire that writes `DANGER` if a path outside the case's own tree is ever
  unmounted). Which mount a run owns is a property of the code under test, so overriding the
  functions that decide it would assert nothing.

`tests/gesture_state_machine_test.sh` (12 checks) covers the button state machine itself and
is unchanged.

### 10.3 Syscall audit

Unchanged in kind from M2 §11 and still clean on the shipping binary: no `getrandom`,
`statx`, `openat2`, `copy_file_range`, `memfd_create`, `renameat2`, `rseq`; entropy
comes from `/dev/urandom`; the listener uses plain socket calls. The new operations
add no syscalls — they are `fork`/`exec` of fixed argv through the helper, and one
more file in `/tmp`.

---

## 11. API surface added in M3

All of it behind M2's request limits, Host/Origin checks, session cookies
(`HttpOnly; SameSite=Strict; Secure`), and the `X-GHM-CSRF` header for mutations.

| Endpoint | Method | Notes |
| --- | --- | --- |
| `/api/network` | GET | stored configuration, secrets as mask, `effective` when the device reported it, open transaction |
| `/api/mqtt` | GET | same, plus `ca`/`client_cert`/`client_key` as `stored`/`none` |
| `/api/recovery` | GET | AP state, witness, gesture, credential presence + fingerprint |
| `/api/txn` | GET | both kinds, the server's `window_ms`, remaining time, pinned path |
| `/api/network/apply` | POST | stages and applies; `200` with the transaction, or `400`/`409`/`413`/`503` |
| `/api/mqtt/apply` | POST | applies and commits; may carry PEM fields |
| `/api/txn/confirm` | POST | `kind` + `id`, subject to §3.4 |
| `/api/txn/revert` | POST | `kind`, needs a rollback copy |
| `/api/recovery/stop` | POST | helper operation `ap_stop` |
| `/api/recovery/rotate` | POST | `confirm=ROTATE` + current password |
| `/api/reset` | POST | `confirm=ERASE` + current password |

Status mapping for the settings endpoints: storage or digest failure `500`, entropy
unavailable `503`, an oversized field `413`, everything the validator refused `400`,
a transaction that is not in a confirmable state `409`, and an insufficient proof
`403`. Reason strings are fixed vocabulary — never submitted data.

Helper operations added: `snapshot_network`, `apply_network`, `restore_network`,
`apply_mqtt`, `restore_mqtt`, `ap_start`, `ap_stop`, `factory_reset`. The protocol is
unchanged: fixed argv chosen from a table in `helper.zig`, no argument comes from a
request, and the scripted operations get a longer runtime budget
(`scripted_runtime_ms` 45 s vs `helper_max_runtime_ms` 20 s) with the client's reply
wait derived from it, so the manager never reports failure for work the device is
still doing and then races it with a rollback.

CLI additions: `re-enroll` (needs `--bundle` and `--witness`, optional `--export`),
`import-bundle` (the same operation for the physically gated USB path, where the caller
is root and the process must not be), and `factory-reset` (needs `--confirm ERASE`).
`import-bundle` refuses to run as uid 0 and refuses a state or identity tree it does not
own privately; `enroll`, `re-enroll` and `factory-reset` refuse a state or identity tree
that belongs to another account, so a root-run console import is the same refusal as a
root-run USB import. The privilege question is answered by the process that writes the
records rather than by the script that noticed the stick.

The SSH variant of the first-boot import is the same subcommand, run by the owner over
the owner-key channel (docs/v2-rc4-combined-plan.md §4): the shell is root, so the
invocation is the same privilege drop `usb_recovery.sh` uses —
`start-stop-daemon -S -c ghmmanager:ghmmanager -p <missing file> -x
/usr/bin/goheishamon-manager -- import-bundle --bundle …` (without `-p`, busybox refuses
because the service already runs that binary) — without `--witness` for a first enrolment and with
`--export` pointing to a directory the operator can read afterwards if a handout is
owed. A first enrolment has no credential to hand over, so the operator leaves with the
device's own credential and the device's own HTTPS trust.

Exit codes: `0` ok, `2` usage, `3` entropy, `4` identity or privilege, `5` config,
`6` bind, `7` bundle refused, `8` transaction, `9` recovery gate — and, from
`import-bundle`, `9` for an import that succeeded with the recovery handout still
outstanding, which is why `usb_recovery.sh` treats 9 as "the device changed" rather than
as a failure.

---

## 12. Hardware-gated items

1. Everything in §6.4 — the access point end to end. `hostapd` has to be added to
   the image (and its size accounted for in the 512 KiB overlay budget) or the
   gesture stays a log line.
2. `udhcpd` leases on a real interface, and whether the vendor wireless driver
   accepts `ieee80211n`/channel settings from the generated config.
3. The recovery interface name (`wl*`) and the assumption that it is not already a
   member of `br-lan`.
4. Whether `iptables -m comment` exists in the shipped kernel build; the rules are
   installed with a marker so teardown is exact, and teardown is tested only as a
   command sequence.
5. Applying a hostname: writing `/proc/sys/kernel/hostname` works on the emulated
   board; on hardware the certificate's SAN and any mDNS advertisement must agree
   with it, which is a boot-order question.
6. The JFFS2 write budget in §2 — the numbers are what the code does, not what the
   flash endures.
7. `attempts` behaviour when the restore itself fails on hardware (netifd refusing
   to come back, radio wedged): the record keeps the transaction open and retries on
   the next boot, which needs a board to confirm is not a loop worth worrying about.
8. Re-enrolment against a real stick with a real v2 bundle, including the handout's
   file mode on vfat (where `0600` is advisory at best).
9. Firmware side switching. `fwupdate sw` and the bootloader's side selection have never
   been exercised on spare hardware for this image, and nothing establishes that the
   alternate slot holds a bootable system on a device that has been updated since it left
   the vendor. The gesture is therefore recognised and refused
   (`FIRMWARE_SIDE_SWITCH_VALIDATED=0`); it becomes real only with a board that has booted
   both sides and a way back from the wrong one.
10. The wireless section the station lives in. The scripts resolve it from the device
    (`network=wlan`, §6.1) rather than from a name, and the resolution is tested against
    described layouts. On the board it has to agree with whatever the vendor's own scripts
    left behind, including a config that carries `ifname=radio0` — the spelling this
    generation of OpenWrt writes when it writes that option at all.
11. USB port power and enumeration. GPIO 11 is the VBUS enable and the port is powered at the
    start of every run, but nothing has measured how long a real stick takes to appear after
    that line goes active, whether the bound (`USB_PROBE_TRIES=8` × `USB_PROBE_DELAY=1`) covers
    the slowest device anyone will plug in, or what the port does with a stick that draws more
    than the regulator supplies — including whether VBUS is shared with anything else on the
    board and whether re-powering a port with a stick in it resets the device instead of
    bringing it up. A stick that never enumerates is a refusal (exit 2 after the bound, red
    LED), which is the safe answer but not a proven one.
12. Importing the baseline configuration. §14 item 2 is not a hardware question, but its test
    is: whether a stick mounted read-only and remounted read-write on this kernel, on this
    vfat, actually delivers a handout the operator can read on a laptop afterwards. Everything
    the code can decide about that path is asserted on the host; nothing here claims the write
    succeeded on hardware until someone has held the stick.

## 13. Known limitations, by design

* One connection at a time still. The window's timeout is enforced by a 1 s tick in
  the accept loop (`txn_tick_ms`), so an idle device still restores on time — but a
  client that holds the connection past `connect_wait_ms` delays the tick.
* The window is 120 s for every network change. Long enough for a phone to reassociate
  and an operator to click; short enough that a mistake cannot linger.
* MQTT has no confirmation window (§3.5). An unreachable broker is not a loss of
  access, and holding the device's network configuration hostage to it would be worse.
* The recovery AP and the normal configuration share the radio. Bringing the AP up
  means the station interface goes down for a moment; there is no simultaneous
  AP+STA on this driver.
* No certificate chain validation for uploaded CAs beyond "parses as a certificate"
  and, for a client pair, "the key matches". Revocation is not checked, and cannot
  be on a device with no reliable clock.
* Re-enrolment trusts the stick because someone held two buttons for ten seconds
  while holding the stick. That is the whole of the authentication for that flow,
  and it is why it requires explicit destruction in the bundle.
* The recovery handout is written once. Lose it and the flow to redo it is another
  physical re-enrolment.
* `/api/config` and `/api/update` remain `501`. The vendor TOML and signed updates
  are M4; nothing in M3 depends on them.

---

## 14. What still blocks the cutover

M1–M3 are wired correctly against each other now (§10.2). They are not wired into a
shippable image. Before a device leaves a box with this stack on it, each of these has to
be closed by its owner, and none of them is a code change that can be made defensively in
this branch:

1. **The manager and helper are not packaged, and nothing starts them.**
   `make compilesquash` (Makefile:73-76) copies one binary — the Go collector — into
   `OS/RootFS/usr/bin/goheishamon`; there is no target that installs
   `manager/zig-out/bin/*`, and `OS/RootFS/etc/init.d/` has no entry for the manager
   (`goheishamon` there is the collector's). Every path that reaches the manager from the
   device is therefore unreachable on a flashed board. The one that is observable is
   `usb_recovery.sh`: with no `$MANAGER_BIN` it now fails the run loudly (exit 6, reason in
   the log) instead of reporting a successful recovery, but the flow it fails is the flow
   that still has to be packaged. M4's manager-OTA owns the install and init script.
2. **Nothing is imported from USB.** `process_settings` validates `settings.txt` and says
   `NOT APPLIED`; `nextboot.sh.disabled` no longer copies it over the collector's
   configuration either. Factory provisioning from a stick is not implemented — it needs
   the manager's transaction so a bad file can be rolled back, which is also why it cannot
   be a boot script. The run that does nothing is now a non-success on every surface that
   could hide it: exit 7, a yellow LED instead of a green one in `check_buttons.sh`, and a
   boot log that says "validated only — nothing was applied" rather than "completed".
3. **The command channel's remaining door is the collector, not these scripts.**
   `Readonly` is written and preserved by the manager and the reset, but
   `src/taw2mqtt.go` does not enforce it: what gates `HandleOSCommand` is `EnableCommand`.
   Pinning `EnableCommand = false` on every path these scripts own is defence in depth, not
   the boundary. The boundary is either `EnableCommand=false` on the running daemon or
   removing OSCommand at cutover, and both are owner-approved live changes
   ([recovery-access.md](recovery-access.md) §Removal sequencing step 3).
4. **The collector imports a configuration from any stick, unvalidated, and reboots.**
   `src/taw2mqtt.go:186` is a loop started unconditionally at `src/taw2mqtt.go:282`, and every
   five minutes it runs `/usr/bin/usb_mount.sh` (`:122`) and looks for
   `/mnt/usb/GoHeishaMonConfig.new` (`:126`). If the stick has one, it is copied over
   `/etc/config/goheishamon.toml` (`:135`) and the device is rebooted (`:143`). Nothing
   validates that file: no size bound, no schema, no device binding, no signature, no
   confirmation, and the copy is a root write by the daemon that owns the pinned keys §5
   protects. A `GoHeishaMonPassword.new` on the same stick is `chmod +x`'d `/root/pass.sh` and
   fed the file's contents as an argument (`:156`, `:159`) — the shared-default-password
   restore M1 removed from the button handler, still reachable by inserting a USB stick.
   So the import this shell layer refuses (`settings.txt NOT APPLIED`, exit 7) already exists
   in the shipped daemon, on the shared `/mnt/usb` name — which is the concrete reason the
   recovery reader moved to its own staging point. Removing or gating it is a Go change that
   needs the owner's approval, so it is recorded here rather than done in a branch about shell
   wiring.
5. **The repo's TOML template still enables it.** `goheishamon.toml.sample:22` is
   `EnableCommand=true`, and `testdata/config_full.json:24` is generated from that sample
   ([compat-fixtures.md](compat-fixtures.md), `src/compat_config_test.go`). Changing either
   is a Go-side fixture regeneration, so it is recorded here rather than done in a branch
   about shell wiring. Whoever packages the factory image must not assemble it from this
   sample as it stands.
6. **A first change has no rollback baseline** — closed in source, unconfirmed on
   hardware. `gh_settings.sh snapshot-network` now publishes the live configuration as a
   bounded root report (`/tmp/gh-baseline-network`, 0640 `root:ghmmanager`, bound to this
   boot), and `stage()` adopts it when there is no known-good and prefers it when the
   stored record contradicts the device. The first remote change on a preseeded device
   therefore has a way back, and a device that cannot be described is still refused with
   `no-known-configuration` rather than recorded as `previous=none`. The producer has run
   under the suite's `ash` stubs and `sh -n`, not on the image: the QEMU pass over
   `snapshot-network` and one real remote change is what closes this item. See
   [settings-rollback.md](settings-rollback.md) §2.1.
7. **The recovery access point cannot come up on this image.** `hostapd` is not installed
   (`OS/RootFS/usr/sbin/` has `udhcpd` and `wpa_supplicant`, and the `hostapd-common`
   package contributes only `/lib/netifd/hostapd.sh`), so `gh_recovery_ap.sh` refuses with
   `hostapd-missing` — correctly, and only after it has checked. Adding the binary has to
   be paid for out of the 512 KiB overlay (§12.1) before the gesture means anything, and
   §12's other radio items (interface name, `iptables -m comment`, channel/`ieee80211n`
   acceptance) are still open.
8. **The listening services the cutover is supposed to replace are still there.**
   `OS/RootFS/etc/config/uhttpd` listens on `0.0.0.0:80` and `:443`, and
   `OS/RootFS/etc/config/dropbear` still has `PasswordAuth 'on'` and `RootPasswordAuth 'on'`.
   `nextboot.sh` starts dropbear and enables uhttpd. The
   factory reset removes credentials and authorized keys, but the image as packaged today
   would boot with the legacy web listener and password SSH enabled, which is the opposite
   of the removal contract's step 4.
9. **Side switching is inert** (§12.9), so the physical A/B recovery the base image offered
   is not currently available from the button handler on purpose. Until it is validated, a
   device that cannot boot its active side needs the vendor's own recovery, which is why
   the vendor instructions stay in the documentation even though the gesture exists.

These blockers were written down while preparing the packaging branch that carries the
fixes §10.2 now tests: `fix: never let the settings layer enable the legacy OSCommand
channel`, `fix: target the collector configuration the daemons actually read`,
`fix: power the USB port before probing it, and fail when nothing can import`,
`fix: address the wireless station through the section that owns it`,
`fix: make the unvalidated firmware side switch non-operational`,
`fix: stop first-boot provisioning from installing a stick's configuration`, and
`fix: let the USB reader own only the mount it made`.

---

## 15. Root SSH keys, confirmed on the device (v2.1.1)

R04 removed every way for the web console to put a key into
`/etc/dropbear/authorized_keys`. v2.1.1 adds one back, but the web can only *propose*: the
key file changes only after a person presses WPS on the device. Code:
`manager/src/sshkeys.zig` (root side), `manager/src/sshkey_api.zig` (routes),
`buttons/src/confirm.zig` (gesture).

### 15.1 Flow

1. **Access → Root SSH.** The owner pastes one public key and enters the current password.
   Removal uses the same form: the password field plus a key's Remove button.
2. **Manager (uid 423)** checks the session, the CSRF token and the password. The password
   check counts against the login throttle, and requests that reach root are at least 3 s
   apart (`429 slow-down`).
   - It validates the key (rules in 15.2) and writes the line to `sshkey-candidate` in its
     own `0700` state directory.
   - It then asks the helper for `ssh-key-request`. The answer is `202` with the fingerprint.
3. **Helper (root)** runs `goheishamon-manager sshkey-request` with a fixed argv and an empty
   environment.
   - It reads the candidate without following links. The file must be a single-link
     regular file of uid 423, in a `0700` directory of uid 423, and is read with a size
     bound.
   - It applies the same rules again and rejects duplicates, a ninth key and removing the
     last key.
   - It writes **one** request, `/var/run/goheishamon-manager/sshkey-request` (root, `0600`,
     in the `root:ghmmanager 0750` run directory). The request records monotonic
     `created_ms` and `expires_ms = created_ms + 120 000` and replaces any older key request.
   - It refuses (`other-request-pending`) while a web password request is waiting, or ended
     without being confirmed less than 30 s ago
     ([device-management](device-management.md#web-password-confirmed-by-button)). One press can
     never confirm the other kind.
   - Root removes the candidate. The manager cannot read the request.
4. **The console** polls `GET /api/ssh-keys`. The manager reads root's report
   (`sshkey-report`, `root:ghmmanager 0640`; any other owner or mode is ignored) and
   refreshes it through the helper's `ssh-key-report` at most once a second. That op also
   drops an expired request.
   - The page shows the fingerprint, a countdown and "Press WPS once on the device to
     confirm".
   - Neither the report nor any API answer carries key material. They give only the
     algorithm, the size, a truncated comment and the SHA256 fingerprint.
5. **Button daemon (root)** reads the request once per tick.
   - While a request is pending and in date, the middle LED blinks blue on every other idle
     tick and the confirm gesture is armed.
   - The gesture is **WPS alone, held 2–4 ticks, then released**. A blue flash at tick 2
     means "let go now".
   - On release, the daemon runs `goheishamon-manager sshkey-confirm --press-ms <start of
     the press>` and shows amber while it runs.
6. **`sshkey-confirm`** takes the lock (`.sshkey.lock`) and re-reads the request. It accepts
   the press only if `created_ms < press_ms < expires_ms`, `press_ms <= now`, and the
   confirmation arrives within 10 s of expiry.
   - It re-validates the key, re-reads the key file, and checks the directory and the file
     against `/etc/init.d/dropbear`'s own gate: owner, mode, no symlink, one link, bounds.
   - It writes the new file to a fresh sibling (`O_CREAT|O_EXCL|O_NOFOLLOW`), sets
     `fchown`/`fchmod 0600`, runs `fsync`, renames it over the old file and fsyncs the
     directory. Existing lines are kept byte for byte, and removal drops exactly one line.
   - It closes the request (`confirmed`, or `refused` with a reason) and writes a
     `LOG_AUTH` line that names the fingerprint and never the key.
   - After the first key is added it runs `/etc/init.d/dropbear start`, so the gate decides
     whether the server starts.
   - LED: two green flashes on success, one 2 s red on any refusal or failure.

`sshkey-confirm` is not a helper operation. No socket request reaches it. Only the root
daemon that sees the GPIO runs it.

### 15.2 What a key must be

The device's Dropbear (2014.63) reads only `ssh-rsa` and `ssh-dss`. Every rule below is at
least as strict as `/etc/init.d/dropbear`'s gate:

- one line of at most 1024 bytes, with no control characters;
- no `authorized_keys` options and no forced commands;
- `ssh-rsa` only. `ssh-dss` is refused; `ssh-ed25519`, ECDSA and `sk-*` are refused as
  unsupported;
- a well-formed blob whose algorithm name matches the line;
- RSA modulus ≥ 2048 bits. 3072 is recommended, and the UI says so;
- at most 8 keys, no duplicates, and removing the last key is refused.

OpenSSH 8.8 and newer disables `ssh-rsa` signatures by default. Clients need
`-o PubkeyAcceptedAlgorithms=+ssh-rsa` (and `HostKeyAlgorithms=+ssh-rsa`) until Dropbear
is replaced (`docs/dependency-audit.md`).

### 15.3 Threat model

| Attacker | What they can do | What stops the rest |
| --- | --- | --- |
| Network, no session | nothing: 401, as for every other route | sessions, CSRF |
| Stolen session cookie, no password | nothing: every request re-checks the password | re-auth under the login throttle |
| Owner's password (phished or guessed) | create one pending request; it expires after 120 s | nobody presses WPS: nothing changes |
| Compromised manager process (uid 423) | create, replace or flood pending requests; lie in its own UI | root re-validates every candidate; a press is needed; it cannot read the request, write the report, or reach `sshkey-confirm` |
| Attacker swaps the key while the owner is about to press | a new request replaces the old one, with a new fingerprint and a new window | the press must come after the *current* request was created; the console, the LED window and the audit line show the fingerprint being confirmed |
| A press that was not meant as a confirmation | none: the gesture is armed only while a request is pending, and differs from every other gesture | WPS ≥ 5 ticks is still the (refused) AP gesture; combinations are their own gestures |
| Local root | anything | out of scope |

What remains:

- **Social engineering.** The press confirms *whatever is pending*. An attacker who has the
  password and can get the owner to press WPS within two minutes of their request has a key
  installed. The fingerprint on the owner's own screen is the defence: compare it with
  `ssh-keygen -lf key.pub` before pressing.
- **Availability.** A compromised manager can keep replacing the pending request. That
  blocks the owner from confirming their own key, but it cannot install anything.
- **Audit.** The audit trail is syslog (`logread | grep sshkey`). It does not persist
  across reboots.

### 15.4 Hardware-gated

These are proven on the host suites, not yet on a board:

- the GPIO timing, including the 1 s quantisation of the press time;
- the visibility of the blue pending blink;
- that Dropbear 2014.63 accepts an appended key;
- that the server starts after the first key;
- the `LOG_AUTH` lines;
- that the button daemon and the manager read the same `CLOCK_MONOTONIC`.
