# CZ-TAW1B Zig cutover: qualification and go/no-go

**Status: NO-GO.** This is a qualification checklist, not a deployment authorization.
The offline factory build, OTA tests, and daemon progress tests are component evidence;
they do not prove that the packaged system can boot, recover, or update safely. Use an
isolated spare CZ-TAW1B for all destructive tests. The production unit is read-only
for testing. Do not change `EnableCommand` on it as an interim step.

The 1.2.0 migration is forward-only. Preserve the running side while proving
v2, then select 2.0.0 as the normal boot side. Independent recovery is for a
failed trial or an unusable device, not a supported downgrade after acceptance.
Recovery from a failed collector or settings update stays within v2.

To update the base image of a device that already runs v2 (a release whose notes say it
needs a reflash), follow the [base-update runbook](cz-taw1b-base-update.md).

## 1. Freeze the candidate

Record the source commit, toolchain/dependency digests, kernel and SquashFS hashes and
sizes, release public-key fingerprint, and the known-good recovery artifact hashes.
Record whether the application is packed and record both raw and shipped digests. Two
clean builds must agree byte-for-byte; verify the extracted image, not just the staging
tree. The shipped executable, release bundle, and probation test must use the same
build profile. Record the runtime-safety settings and the reasons for any exception.
Do not put operator credentials, exported broker keys, or device-specific secrets in a
reusable image or in the evidence log.

Use a separate test key for synthetic OTA tests. Record which tests used a test-key
image. Those results do not prove the production trust anchor; confirm that anchor
against the owner's public key separately and repeat the final acceptance checks on the
exact production image bytes. Do not publish a release as part of qualification.

## 2. Qualify on the spare

Keep raw logs and sensitive backups private. Record a pass/fail and an evidence reference
for every row. A missing result is not a pass.

| Gate | Required evidence |
| --- | --- |
| Partition and recovery | Identify both boot sides and the stock side on the spare. Prove the flash procedure preserves the Panasonic side, vendor data, and radio calibration. Demonstrate the independent fallback from an unusable modified side, without relying on an unvalidated button-side switch. |
| Boot and privileges | Cold boot with the writable app absent, then with it unusable. The immutable manager, helper, and recovery watcher remain available under supervision. Verify runtime UIDs, groups and file/socket permissions; the daemon cannot reach the privileged helper; the manager is not root. Verify vendor HTTP and password-based SSH are unavailable. |
| Browser and physical recovery | Follow the [management access and browser trust procedure](cz-taw1b-management-access.md). Confirm the live firewall permits only the intended management ingress, then enroll through a trusted browser connection on LAN and over the intended VPN, without ignoring TLS warnings. Recover locally by the documented USB gesture with all prior credentials unavailable. Verify identity persists across reboot, old credentials/sessions are rejected after re-enrollment, and LEDs distinguish applied recovery from validation-only or failure. If AP mode is not qualified, ship it disabled and explicitly document the verified USB-only fallback. |
| Settings rollback | Start with working settings already present. Apply an invalid network candidate and separately interrupt the service or reboot before confirmation. In both cases the actual working settings come back without a browser session. A transaction with no verified rollback baseline must refuse or return to physically gated setup, never report a successful rollback or open enrollment. |
| First boot entropy and time | Start from power loss with no usable wall clock. Show that credentials/keys are generated only with validated entropy or securely provisioned material. Outbound TLS must not proceed without trusted time; an epoch floor or public NTP alone is not proof. Verify bad/expired/future certificates and insufficient entropy fail closed without plaintext downgrade. Keep GitHub downloads off if their time prerequisite is unproven. |
| App health and serial | Verify supported PL2303 permissions and recovery under the actual process UID. With broker and pump absent, verify that the signed candidate can pass probation only when that exact supervised executable reports fresh advancing progress. Stale, frozen, wrong-instance, or wrong-digest evidence must not commit an update. |
| Usable flash and OTA | Measure actual writable JFFS2 space with realistic config, identity and metadata, not nominal spare erase blocks. Install a signed Zig bundle by manual upload. Demonstrate refusal before activation when space, signatures or digests fail, and record which rollback target the device actually restores. Interrupt at each durable transition (including real power loss on the spare); valid old/factory app and management must return without network. Preserve anti-rollback state and verify owner-approved trust-key rotation/recovery. |
| Reliability | On representative spare hardware, run at least 168 hours with the planned serial/network disturbances. Record telemetry/availability, peak and steady RSS/CPU, restart counts, and any queue growth. Require zero unexpected restarts and no sustained memory growth. |

Do not treat QEMU user-mode as proof of the CZ-TAW1B kernel, procd, GPIO, USB,
flash durability, or cold-boot behavior.

The combined offline baseline at `d654198` passed all eight factory checks in a
clean checkout, including byte-for-byte reproduction. Its SquashFS was 4,886,528
bytes (75 of 101 nominal rootfs erase blocks); the kernel remained 1,245,184 bytes.
This image does not include enabled recovery boot or candidate verification.

The recovery-boot branch at `1740b27` passed all ten offline checks, including
byte-for-byte reproduction and the boot launcher under the shipped BusyBox
shell with no collector present. Its SquashFS was 4,890,624 bytes (75 nominal
blocks). The manager socket has its own private runtime directory, separate
from collector progress. At `48daf72` the recovery script suite passed 686
checks, including refusal of a USB import before remount, witness, or importer
invocation. This is not a boot on the board: the launcher checks do not prove
actual procd behavior, working USB recovery, or JFFS2 capacity.

The settings rollback branch at `eca9eaa` passed an independent run of 195 unit
and 571 black-box checks. It refuses to dispatch a network change without a
validated rollback file and retries a failed restore rather than closing the
transaction. It does not yet produce a baseline or prove that a saved baseline
matches live settings. First provisioning remains a separate cutover gate.

The local integration at `bc7804a` passed all ten factory checks in a clean
checkout, including byte-for-byte reproduction, and all 686 recovery script
checks. Its SquashFS was 4,894,720 bytes (75 nominal blocks), SHA-256
`2603d10b83719eff4d09a5d0cf9094c29e70e417d940e7a3c987675bd9cf2a80`.
This baseline does not include exact-candidate OTA probation and is not an
image to flash.

The probation branch is not integrated. At `ced058b`, independent testing
passed 189 manager unit tests but failed 4 of 740 script checks. The collector
runtime-directory follow-up at `0603112` passed all 742 script checks and a
focused probe with the packaged MIPS BusyBox ash, ls, and awk under QEMU.
It checks the exact mode, UID, and GID and never repairs existing paths.
Update activation still uses `stat`, which the packaged BusyBox lacks.
Before integration, the privileged helper must also verify the signed manifest
and install only the verified bytes, bind health samples to the supervisor's
process identity, and safely read a bounded progress record. Host inode-hash
checks on a packed binary are useful component evidence, not proof of those
properties.

## 3. Authorization and production window

Before requesting approval, prepare an owner-controlled encrypted backup and verify that
it can be restored. Inventory Wi-Fi, MQTT/TLS, Home Assistant identifiers, and any
operator keys needed for migration. Translate only supported settings. Do not restore a
legacy root hash, OSCommand, insecure MQTT TLS settings, or USB polling. Confirm local
physical access, the identified production boot side, and the independently tested
rollback route. Record the exact candidate hashes, target, time window, rollback owner,
and acceptance results in the approval request. If one of these is unknown, stop.

Only after explicit approval and all gates pass: perform the one approved factory flash
using the procedure qualified on the spare. Do not reuse the unattended legacy install
target. Verify the boot side, build identity, management reachability, config/credential
state, and read-only telemetry. If the device does not boot or any mandatory access path
fails within the time bound agreed in the approval request, abort the migration and use
the qualified fallback; do not improvise partition writes.

After cutover, observe the production unit read-only for 168 hours. Do not send control
commands, exercise update failure or physical recovery, or disconnect equipment on the
production unit to simulate a fault. Keep the known-good rollback artifacts available.
