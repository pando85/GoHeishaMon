# Standalone device management, OTA and physical recovery

Status: proposed implementation plan, complementing [the security-first Zig migration](zig-migration.md). This is an appliance-management interface, not a heat-pump dashboard.

## Goals and scope

1. Secure local administration from a normal desktop or mobile browser, including from outside the home through an existing VPN.
2. Simple application-only updates using signed public GitHub Releases artifacts, with manual upload as an offline fallback.
3. Recover from lost network configuration, web credentials, SSH keys and broken application binaries using physical buttons and a temporary recovery network or USB.
4. Keep administration available independently of the heat-pump daemon. Preserve the Panasonic firmware side and last-known-good state.
5. Keep flash, RAM, dependencies and operational complexity small; security and reliability override size and convenience.

No cloud service, companion server, Kubernetes, external management CLI, device fleet, database, new MQTT control channel, or permanent recovery AP. No direct internet exposure, automatic installation by default, heat-pump dashboard, or general-purpose REST service. A modern device should work without extra infrastructure beyond its existing LAN; remote access requires an already functioning VPN or equivalent private route.

## Existing implementation

The current [button script](../OS/RootFS/usr/bin/check_buttons.sh) starts and kills processes manually, reads GPIO debug output, restores a shared root password, and switches firmware sides. [USB mounting](../OS/RootFS/usr/bin/usb_mount.sh), [unmounting](../OS/RootFS/usr/bin/usb_umount.sh) and [first boot](../OS/RootFS/etc/gh/nextboot.sh.disabled) are ad hoc. [Dropbear](../OS/RootFS/etc/config/dropbear) enables password and root-password authentication. [uhttpd](../OS/RootFS/etc/config/uhttpd) exposes legacy web listeners. [Makefile](../Makefile) uses fwupdate for upgrades and the README explicitly warns that this can replace the original firmware. These paths need replacement or hardening, not additional parallel mechanisms.

## Minimal architecture

```mermaid
flowchart TD
    B[Browser on LAN or existing VPN] -->|HTTPS| M[Embedded manager]
    G[GitHub Releases] -->|HTTPS / signed artifacts| M
    M -->|Restricted local operations| H[Privileged helper and supervisor]
    H --> A[Unprivileged heat-pump daemon]
    P[Physical buttons and USB] --> R[Immutable recovery entry point]
    R --> H
    A -->|MQTT TLS| Q[MQTT broker]
```

Two main executables: the heat-pump daemon and a small management service, preferably Zig using the same audited legacy POSIX layer. The manager serves static compiled browser assets and a narrowly scoped internal API; Svelte is an option, but plain HTML/JS is acceptable if simpler or smaller. No Node runtime on the device. Share maintained TLS/crypto code and build configuration where practical; measure any duplication in separately linked binaries.

The network-facing manager and daemon must run with separate least-privilege identities. Privileged operations use a small allowlisted local helper (an internal subcommand of the manager binary or existing audited OS facilities), not a root HTTP server or shell. Use a protected Unix socket or equivalent OS permissions, validate peer identity and every request, and keep key material away from the daemon. A minimal immutable boot/recovery entry point and procd supervision must work even when the daemon or writable application is corrupted. No untrusted shell command construction. A separate privileged helper process is a security boundary, not a new external service.

Keep the existing kernel/driver ABI; qualify every dependency and syscall for MIPS32r2 big-endian soft-float and Linux 3.14 using the migration plan. Use a maintained HTTP parser and TLS implementation, not bespoke protocol or crypto. The manager must have its own CPU, memory, connection and request limits so it cannot starve the serial loop, including during downloads and TLS handshakes.

## Browser experience

Five compact, mobile-friendly sections:

| Page | Required operations |
| --- | --- |
| Status | Device/model ID, app/base versions, uptime, local daemon health, serial/MQTT state, free flash/RAM, bounded redacted logs, restart app |
| Network | DHCP/static settings, SSID, hostname, current addresses and signal, apply/confirm/rollback |
| MQTT | Broker and TLS settings, custom CA/client cert/key upload, connection status, read-only setting, validation; never return stored secrets |
| Access | Change web password, add/remove SSH public keys, enable/disable SSH, certificate trust, recovery instructions |
| Update | Installed/latest stable version, changelog, preflight storage, update progress, manual signed bundle upload, rollback when available |

Serve only the assets and explicit management endpoints needed by these pages. Read endpoints must not mutate state; mutations require authentication, CSRF protection and explicit confirmation where disruptive. Return structured error codes and a transaction ID for long operations. UI reconnects and reads status after browser or network interruption. No reliance on browser timers for on-device rollback. Do not promise current/previous rollback if only factory fallback exists.

Use DHCP and a configurable hostname by default. mDNS discovery is optional if it fits and works reliably; also document router DHCP leases and explicit DNS/IP. Discovery never establishes trust. Remote use is the same HTTPS URL over an existing home VPN, with firewall rules allowing management access only from intended LAN/VPN clients. No port forwarding or new VPN agent on the Panasonic device. No remote recovery promise if the device has lost all network connectivity.

## Enrollment and access security

- No shared default or recovery passwords, no automatic open setup network, no default unrestricted root SSH, no MQTT OSCommand.
- On initial installation, use the existing vendor USB/button installation workflow where validated. Provision Wi-Fi, unique administrator credential, recovery credential, and optional SSH public keys via a physically supplied data-only configuration bundle. A host-side browser or simple documented OS commands may generate it; no permanent tooling needed. Never ship identical keys or secrets in a release.
- Persistent unique device identity and HTTPS private key, generated using verified secure entropy, or provisioned securely over USB when early-boot entropy is unavailable. Never regenerate identity on normal reboot or app update. Protect private keys and password verifiers using filesystem permissions. No browser warning click-through as the normal trust model.
- HTTPS trust must be practical: support a user-provisioned certificate/key and CA, and evaluate a per-device local certificate with trust material transferred over the physical provisioning channel (e.g. export the public device CA/certificate to USB, install trust on admin devices, then use a matching hostname). Document hostname/SAN and certificate renewal; never accept arbitrary certificates or globally disable verification. A device-specific CA must not be shared with other devices. Validate supported mobile/desktop browsers before release; if trustworthy browser onboarding cannot fit or work reliably, do not enable insecure network management as a workaround.
- Use maintained cryptography and a salted password KDF with a calibrated memory/time cost suitable for the real hardware, constant-time verification, bounded login attempts, session expiry, secure HttpOnly SameSite cookies, session invalidation on password reset and rate limiting. No secrets in URL, logs, status, exports or error messages. Strict Host/Origin checks and CSRF tokens, conservative CSP, no permissive CORS, no remote JS/CDN assets. Bound request bodies, headers, upload sizes, concurrent connections and idle/read timeouts.
- Optional maintained Dropbear with key-only access; disabled by default on new installations, restricted to management network when enabled. Validate host key trust, modern key algorithms, permissions, forwarding policy and version on Linux 3.14. Warn and require explicit opt-in for interactive privileged shell; don't expose it in the web UI.
- Remove or disable legacy HTTP, telnet, redundant web services and unauthenticated recovery paths. Firewall restrictions must be enforced at the device and recommended upstream. An obsolete kernel remains a residual risk; no direct internet exposure.

## Transactional settings

Validate network, MQTT, certificate and access changes before writing anything. Retain the last-known-good state and use a durable transaction record, atomic replacement and fsync where supported. Serialize mutations and updates. Preserve unknown existing configuration fields where safe. Never overwrite secrets with masked placeholders.

Network and access changes use commit-confirmed:
1. Save current working state and persist a pending candidate before activation.
2. Apply candidate and start a bounded monotonic confirmation window (proposed 120 seconds).
3. Confirm only after a new authenticated connection using the candidate access path; do not allow an old session to prove new credentials work. Display a stable transaction ID and reconnect instructions.
4. On timeout, failed validation, manager crash or reboot before confirmation, restore the previous working configuration automatically. On initial provisioning with no known-good state, revert to physically gated setup rather than an open network.

MQTT failure must not block network administration or serial polling. MQTT-only changes should allow explicit validation/revert without requiring a successful external broker to boot the device. Invalid configurations must not replace a usable one.

## OTA update protocol

Use the repository's [GitHub Releases](https://github.com/pando85/GoHeishaMon/releases). A release contains a signed manifest plus architecture-specific executable(s). Start with only the heat-pump application OTA; manager/base firmware upgrades are separate, explicit and must retain an independently bootable recovery implementation. Do not advertise safe manager OTA until its own recovery is proven.

Example artifact names (proposed):
- goheishamon-mips-linux-softfloat
- goheishamon-arm-linux-armv5
- goheishamon-amd64-linux
- manifest.json and manifest.sig

Manifest fields: schema version, release version and monotonic security/release counter, channel, component, target/model and ABI, minimum base/manager version, exact artifact size, SHA-256 digest and artifact name. Sign exact manifest bytes with a maintained signature implementation (evaluate Ed25519); verify before parsing untrusted contents beyond bounded framing. Pin release verification keys in immutable base firmware. Define rotation/revocation with authenticated trust metadata and protected offline recovery keys before production. Verify signature and artifact independently on the device, even for uploads. Prevent arbitrary downgrade/replay; explicitly authorized local known-good recovery is the exception, not acceptance of arbitrary old binaries.

Two update methods:
- **Update from GitHub:** automatic low-frequency stable release checks with manual approval to install. Use HTTPS with valid chain/hostname and time; bounded response sizes, redirect count and timeouts. Accept only expected repository artifacts and documented HTTPS GitHub/CDN redirect destinations; no arbitrary URL fetcher, credentials forwarded to redirects, or TLS downgrade. Rate-limit checks/back off on failure. No GitHub token required. Avoid fetching full release histories; use a fixed latest-stable signed manifest asset if feasible.
- **Upload signed release bundle:** same validation and transaction, usable when GitHub is inaccessible or device clock/HTTPS bootstrap is blocked. Do not weaken signature checks. Browser can download artifacts externally and upload without a separate service.

The device downloads/streams into a bounded staging file rather than buffering entire releases in RAM. Preflight exact installed sizes, free erase blocks, configuration and transaction overhead; enforce bounds while streaming. Do not touch the live executable before signature/digest/target/version verification and successful staging. Keep UPX as an option if measured flash and runtime compatibility warrant it; authenticate the exact packed bytes delivered.

### Update state machine

```mermaid
flowchart TD
    S[Idle] --> V[Verify signed manifest and preflight]
    V --> D[Download or upload into bounded staging]
    D --> F[Verify digest and persist pending transaction]
    F --> A[Activate candidate and restart app]
    A --> H[Local health and supervision]
    H -->|Pass| C[Commit known-good version]
    H -->|Fail or interrupted before commit| R[Restore known-good or immutable factory app]
    R --> S
    C --> S
    V -->|Reject| S
    D -->|Reject or disconnect| S
```

Use same-filesystem atomic activation where supported, fsync data and relevant directories, durable transaction metadata and boot-time reconciliation. No implicit writes to the other firmware side; no routine fwupdate or whole-device reboot. At any pre-activation interruption the installed version remains usable; after activation recovery is local and independent of browser, VPN, network, GitHub or MQTT. Explicitly test process kill and power loss at each durable transition.

Health means local daemon readiness, configuration validity, event-loop progress and absence of unexpected exit/hang during a bounded probation interval. It does not require broker availability or a physically attached heat pump. Report those separately. Rollback must preserve compatible configuration, identity, network, credentials and recovery policy. Record final outcome and redacted reason, accessible after reconnect. Do not persist high-rate progress events to flash: the readiness record is a runtime file on a volatile filesystem, verified from the kernel rather than from the path, and a location that is not volatile is refused outright instead of being written slowly (see `p4-daemon-progress.md`).

### Flash strategy

Measure actual /proc/mtd, erase size, SquashFS and writable JFFS2 free space on CZ-TAW1 and CZ-TAW1B. Historical 1.2.0 rootfs was 6,037,504 bytes and packed MIPS app 1,687,460 bytes; see migration plan. Nominal unused partition bytes are not writable capacity. Measure manager + TLS + assets + signing + recovery alongside the daemon, packed and unpacked.

Prefer current + previous app plus staging if capacity safely permits. Otherwise use an immutable verified factory app and one writable candidate slot with a power-safe transition; expose factory recovery rather than mislabeling it as previous-version rollback. If a safe transaction cannot fit, refuse the update without damaging live state and provide a documented offline alternative. Do not repartition or overwrite the stock firmware to gain space. Reserve room for config, identity, certificates, filesystem overhead and recovery metadata. Retain UPX when beneficial and tested.

## Physical recovery and ownership

Recovery must not depend on the heat-pump daemon, MQTT, the normal Wi-Fi connection, a cloud service, or functioning writable application code.

| Proposed gesture | Hold | Action |
| --- | --- | --- |
| Reset | Short press | Supervisor restarts daemon, not a second process |
| WPS | 5 seconds | Temporary authenticated recovery AP for network repair |
| WPS + Reset | 10 seconds | Enter administrative recovery / USB recovery mode |
| All three | 10 seconds | Return to verified original firmware side |

Preserve existing bootloader/stock installation behavior; these durations and GPIO polarities are provisional pending actual board validation. Debounce, recognize the entire gesture before acting, prioritize combinations, act once per release, and do not trigger a shorter destructive action during a longer hold. LED patterns distinguish waiting, active recovery, success and failure; document them for each model. Do not execute side switching unless physical intent and expected side are validated; refuse if unknown. Keep vendor recovery instructions even when custom recovery cannot run.

### Temporary recovery AP

Evaluate ath9k, hostapd, netifd/UCI, DHCP and AP-only behavior on actual hardware. Use an isolated WPA2-AES or stronger network with per-device recovery credential, no bridging, forwarding or internet route, and a fixed documented address (proposed 192.168.4.1). Bind recovery services only to the recovery interface; disable normal management access during sensitive recovery where practical. Timeout (proposed 10 minutes) and stop AP after successful reconfiguration or reboot. Never start automatically because MQTT/Wi-Fi failed. Authenticate the recovery portal using the provisioned recovery credential and trusted device HTTPS identity, or use offline USB if TLS trust is lost. No credentials in SSID. Keep serial operation independent.

Recovery portal allows network repair, replacement of web credentials and SSH public keys, and restore of a verified application. It must not grant an arbitrary root shell or bypass signed updates. Credential recovery invalidates old sessions; replacement keys/passwords are atomic and audited. If AP mode is unsupported or browser trust cannot be recovered, USB remains the required offline recovery route.

### All credentials lost

Buttons alone cannot communicate a fresh secret securely to the owner; an open AP or predictable password would let nearby attackers race enrollment. They do not have to: the owner types the secret into the login page and the button only confirms it. That is the first route, and it needs no preparation ([below](#web-password-confirmed-by-button)). For a device that no browser can reach, also support a deliberate physical re-enrollment procedure requiring the recovery gesture plus a physically inserted USB bundle containing a newly generated high-entropy setup/recovery secret and new owner credentials (or new SSH keys and trusted HTTPS provisioning material). Document how to create it with standard host tooling. No existing network or owner keys required after explicit physical confirmation. Treat physical possession as the recovery trust boundary; do not claim protection against an attacker with unrestricted physical access.

Use an explicit destructive reset/re-enroll confirmation, clear old owner credentials/sessions and network secrets as appropriate, and never enable a shared password. Preserve stock partition and verified base code. Preserve heat-pump configuration only where compatible with ownership reset; wipe old MQTT credentials and private keys when ownership changes. Provide a less destructive authenticated network repair path for owners with recovery credentials. If the device cannot safely create new secrets at boot, use securely provisioned USB material or fail closed.

### Web password confirmed by button

Whoever has physical access must be able to sign in. The login page takes a new password without a session, and it is installed only after a WPS hold of 2 to 4 s on the device. This covers first enrollment and a lost password. Status: implemented and tested on the host and in emulation, not yet on a board. Code: `manager/src/pwreset.zig` (root), `manager/src/pwreset_api.zig` (manager), `buttons/src/confirm.zig` (gesture). Protocol: [m2-manager.md](m2-manager.md#setting-a-password-with-the-button).

**What holds.**

- Without a press, nothing sent over the network changes the password. Root records the press in a file the manager cannot write. The helper has no operation that confirms.
- A press confirms one request: the one that was waiting when the hold began. Requests have a random id, wait at most 120 s on the monotonic clock, are used up by one press, and are gone after a reboot.
- A waiting request is never replaced. The next one is refused, and stays refused for 30 s after the first one ends.
- Password and SSH key requests exclude each other and blink in different colours (purple, blue).
- Only the browser that asked is told to press and told the outcome. It holds a random 256-bit cookie; the manager keeps its hash.
- The password is never stored. Its verifier stays in the manager's memory until the request ends.

**The race on the LAN.**

| Attacker | What happens |
| --- | --- |
| Asks first, before the owner | The owner's page says somebody else is asking and not to press. The owner's own request is refused, so no page tells them to press. Nobody presses, and the request ends. |
| Asks between the owner opening the page and pressing | If the owner has already clicked Continue, the slot is taken and the attacker is refused. If not, this is the row above. |
| Asks just after the owner's request ends, hoping for a late press | Refused for 30 s. The person's press comes too late for the first request and finds no second one. |
| Keeps the slot busy | The owner cannot ask. This denial of service remains: the device cannot tell two strangers apart. It gives the attacker nothing. The owner isolates the network or power-cycles the device and asks first, or uses SSH. |
| Talks the owner into pressing | The attacker's password is set. The purple blink, the page's warning and the documentation say when not to press. |
| Intercepts the owner's first, untrusted HTTPS connection | Can send its own password under the owner's press. Only checking the certificate fingerprint prevents this, as for any login. The owner notices because their password does not work, and can repeat it on a trusted network. |
| Runs a script in the owner's browser from another site | Refused: a custom header, the Origin check and a SameSite cookie. |
| Uses the request to exhaust the CPU | Root opens at most one request per window, and only then is a password hashed. |
| Uses it to unlock or lock the login | It never touches the login counter. Only an accepted press clears a lockout. |

**A compromised manager process.** The manager owns the file with its verifier, so it can replace the web password without a press, with or without this feature. It can also lie on its own pages. It cannot forge root's record of a press, and it gains no root access: a root SSH key still needs its own press, under its own colour.

**With the first-hour trial.** A confirmed password does not keep a new USB install on v2; only a console sign-in does ([trial gate](cz-taw1b-trial-gate.md#the-trial-of-a-factory-install)). So a password that a stranger got confirmed does not commit the firmware until they also sign in. The three-button side switch never confirms a request, and a confirm never switches sides.

**What the press does not prove** is who asked. Physical possession is the trust boundary here, as everywhere in this document: a person at the device can take over its web console.

### USB fallback

Mount only the selected removable device read-only with noexec,nodev,nosuid where supported; validate expected file types, names, bounded sizes and schema. No script execution, symlink traversal or recursive deletion of mounted filesystems. Serialize mount ownership, check mount/unmount errors, require a physical gesture for recovery import. Signed update bundles use the same verifier as OTA. Import validates all settings before commit, preserves last-known-good state on error, and provides clear LED/result feedback. Any deliberate trust export to USB uses a separate explicit write operation, bounded and never exports private keys. First-install legacy file formats may be accepted through a validated migration path, not through arbitrary boot scripts.

## Testing and acceptance

| Test | Required outcome |
| --- | --- |
| Native and Linux 3.14 MIPS system QEMU | Manager, TLS, updates, configuration transactions and privilege boundary work on actual legacy kernel |
| Real CZ-TAW1 / CZ-TAW1B | Verified GPIO/LED gestures, AP/DHCP, USB, identity, flash, boot and physical recovery; only advertise tested models |
| LAN and VPN browser | Mobile and desktop trusted HTTPS, login, config, logs, update, reconnect without companion server |
| Authentication/HTTP | Wrong CA/host, brute force, CSRF, DNS rebinding, session fixation, expired session, malicious/oversized requests rejected; no secret leakage |
| Privilege separation | Daemon cannot change admin keys or firmware; manager cannot invoke arbitrary commands; helper rejects unauthorized requests |
| Update verification | Bad signature/digest, replay/downgrade, wrong architecture, truncated/oversized asset, bad TLS redirect, insufficient flash rejected before activation |
| Upgrade reliability | Kill processes, disconnect browser/VPN/network, reboot and power cut at every update transition; old or verified fallback app and management remain reachable |
| Configuration rollback | Invalid SSID, static IP, removed keys, wrong firewall/credentials, confirmation timeout and reboot restore access |
| Recovery | Lost Wi-Fi only, lost web/SSH keys, lost all credentials, corrupted application, full/corrupt overlay; recovery without shared password; AP expires and remains isolated |
| Resource/stability | Measure peak RSS/CPU/flash during concurrent polling and update/TLS, no serial starvation, no leaks; 168-hour hardware soak as migration gate |
| Release integrity | Signed artifacts, reproducible build metadata, SBOM, protected signing workflow, verified installer and published supported targets |

Use unit tests for state machines and manifests, integration tests with mock GitHub responses and a real TLS server, browser end-to-end tests, full-system QEMU for legacy behavior, and hardware-in-loop for physical and power-cut tests. Use only a dedicated test device or simulator for destructive operations. Never allow untrusted PR code to access physical devices or signing keys. Record measurements and failures; build-only success is not a release gate.

## Implementation sequence

- [ ] M0: hardware feasibility and threat model — inspect actual flash, AP support, GPIO, USB, entropy, HTTPS libraries, procd/permissions and original firmware side; measure raw and packed size/RSS for manager + TLS + frontend. Establish go/no-go for embedded HTTPS and OTA; keep USB recovery mandatory.
- [ ] M1: immutable supervised recovery foundation — replace fragile button process handling, remove shared password restore, implement bounded USB recovery and verified device identity; test recovery even with Go daemon stopped.
- [ ] M2: minimal embedded manager — trusted HTTPS enrollment, authentication, optional key-only SSH, status and redacted logs, local restricted helper; responsive five-page UI skeleton. Initially support current Go daemon where practical.
- [ ] M3: configuration and physical recovery — transactional network/access/MQTT settings, recovery AP, physical USB re-enrollment, secure factory reset and model-specific LED/gesture documentation.
- [ ] M4: release pipeline and OTA — signed manifests and binaries on GitHub, manual upload, download verification, durable activation/rollback, measured storage gates; manual approval only.
- [ ] M5: release qualification — browser/VPN, security review, legacy kernel, hardware, power cut and soak tests; document installation, update and recovery in README. Disable any unsupported mode instead of shipping insecure fallback.

Keep each phase reviewable and independently testable. Do not delay urgent fixes to current Go/firmware management for the Zig migration.

## Open decisions and limits

AP availability, exact button mapping, partition selection, embedded HTTPS onboarding/trust UX, selected libraries, physical entropy, flash budgets and rollback mechanism must be verified on actual hardware. Svelte, gesture durations, recovery IP and timings are proposals, not committed ABI. If direct GitHub downloads prove too expensive, signed browser upload is the minimal safe fallback. If AP mode fails, offline USB is the mandatory fallback. If neither trusted embedded HTTPS nor safe OTA fit, stop and revisit the design rather than removing security checks. Management/base upgrades cannot guarantee remote recovery from total network or hardware failure; physical recovery remains essential.

This document changes no runtime behavior and does not claim successful hardware validation.
