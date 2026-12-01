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

---

## 6. Recovery access point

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

The one flow with no network path at all.

```
1. WPS + Reset ≥10s → usb_recovery.sh (M1's gesture, unchanged)
2. the stick must carry a v2 bundle with intent=re-enrol, confirm_wipe=yes,
   device=<this device id>, and the new owner's credentials
3. usb_recovery.sh writes its own witness (usb-present) and runs:
       goheishamon-manager re-enroll --bundle … --witness … --export …
4. the manager checks the witness is from THIS boot and a real recovery gesture,
   then destroys the old owner's material and installs the new one
5. it writes a freshly generated recovery AP credential — a new, per-device
   secret, never a shared or default password
6. the handout goheishamon-recovery.txt (0600) lands on the stick: the new AP
   credential, its fingerprint, the recovery SSID, the device id, and the intent
7. the operator is told this file is the only copy
```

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
anything; export directory not writable → refused *before* destroying anything.

Bundle schema is now `ghm-bundle v=2` (`manager/src/bundle.zig`), adding `intent`
(`enrol` | `re-enrol`) and `confirm_wipe=yes` as the two things that make a
destructive bundle unambiguous, plus a mandatory `device=` binding for re-enrolment.
`usb_recovery.sh`'s own validation was extended to match so the script and the
manager cannot disagree about what a bundle claims. Exit code 6 means "a bundle was
found but it belongs to another device".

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

Colours below are the ones `check_buttons.sh` produces on **CZ-TAW1B**, where the
GPIO→channel mapping was measured in M1. The mapping for **CZ-TAW1** (non-B) is
unverified — same script, different board revision; see the hardware gates table in
[m1-recovery-foundation.md](m1-recovery-foundation.md).

| Gesture | Hold | LED | Action |
| --- | --- | --- | --- |
| Reset, short | <5 s, released | yellow blink ×3 | supervisor restart (M1) |
| WPS, long | ≥5 s | blue while the AP comes up, then restored | recovery access point for 10 minutes (M3) |
| WPS + Reset | ≥10 s | green blink ×3 on success, red on failure | USB recovery / re-enrolment (M1 discovery, M3 re-enrolment) |
| All three | ≥10 s | red blink ×3 then reboot | `fwupdate sw` (base image) |

| LED state | Meaning |
| --- | --- |
| white | manager and app running normally |
| off | nothing running, or no gesture active |
| yellow | supervisor restart in progress |
| blue | recovery access point up or coming up |
| green | USB recovery active |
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
| `manager/tests/test_scripts.sh` | **297 checks, 0 failed (37 cases)** | the root scripts' contracts, driven on the host |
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

### 10.2 Syscall audit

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

CLI additions: `re-enroll` (needs `--bundle` and `--witness`, optional `--export`)
and `factory-reset` (needs `--confirm ERASE`). Exit codes: `0` ok, `2` usage,
`3` entropy, `4` identity, `5` config, `6` bind, `7` bundle, `8` transaction,
`9` recovery gate.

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
