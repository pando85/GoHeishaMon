# M4 — signed releases, two ways to deliver them, durable activation and rollback

Implementation: `manager/` (Zig 0.16) plus `scripts/` (release tooling) plus
`OS/RootFS/usr/bin/gh_update.sh` (the root half of activation). Design source:
[device-management.md](device-management.md) milestone M4. Prior evidence reused:
[m1-recovery-foundation.md](m1-recovery-foundation.md) (flash layout, root script
conventions), [m2-manager.md](m2-manager.md) (TLS posture, sessions, CSRF, helper,
pinned Mbed TLS), [m3-config-recovery.md](m3-config-recovery.md) (durable
transaction records, boot reconciliation, `ghm-report`).

What M4 delivers: a release is a **manifest** — fifteen fields, signed with an
Ed25519 key whose public half is compiled into the manager — and a device accepts a
release only after it has verified that signature over the exact bytes, checked the
release against what it is running, and measured whether it can afford the bytes.
Delivery works two ways: an operator uploads the artifact chunk by chunk over the
device's own HTTPS console, which works on a board with no clock and no route to
GitHub, or the device fetches it from the GitHub release over TLS. Activation is an
atomic same-filesystem rename performed by a fixed-argv root helper, followed by a
health observation window that either commits the release as known-good or puts the
factory binary back. Every step survives `kill -9`, and boot works out from the
filesystem which of those happened.

What M4 deliberately does not deliver: no automatic update installation and no
automatic publishing — a human approves each release, both in the pipeline and on the
device; no A/B flash writes and no `fwupdate`/`reboot` (the manager never touches the
other firmware side); no update of the manager or the base image itself (the recovery
for those is not proven yet, so the manifest policy refuses them); no key ceremony
tooling beyond what the owner needs to sign locally; and `/api/config` (the vendor
TOML) is still not implemented.

## rc4: current OTA behavior (R03, R07, R12)

The description below records the original M4 design and evidence. Where it
mentions split activation/commit, CPU-jiffies probation, or direct GitHub
fetch, use this section for the current factory image:

- **Delivery:** upload a signed app bundle through the management console.
  Direct GitHub download stays disabled in the factory configuration until
  trusted time and a CA bundle are qualified on the device.
- **Activation:** the manager submits one fixed `update-trial` helper request.
  The detached root runner acknowledges a durable journal, independently
  verifies the signed candidate and storage budget, installs a verified
  snapshot, then owns restart, probation, commit and fallback. The console
  observes status; approval does not mean the candidate is committed. A
  manager restart resumes observation, not the root trial's deadline.
- **Probation:** only fresh, advancing progress from the exact supervised
  candidate qualifies. Root checks the sender's kernel credentials, process
  identity, executable identity and boot ID. CPU use, MQTT connectivity and
  the presence of a heat pump are not pass conditions.
- **Rollback:** root restores the immutable factory collector and restarts it.
  A restored file without a successful restart remains recovery-required.
  Rollback does not lower the committed security counter. At boot, the
  collector is withheld until root checks the durable records and installed
  bytes. Native and QEMU checks do not qualify power-cut durability on JFFS2
  or supervision on the actual board; those hardware gates remain open.
- **Space:** signed upload is the supported delivery path, not a promise that
  the stock rc4 overlay can install an app update. After staging, root still
  reserves space for the verified snapshot, a full factory restore and the
  erase-block margin. The raw factory collector and margin alone exceed the
  previously measured 18-block overlay tail. Keep the refusal in place; do not
  treat a passing host upload test as evidence of on-device update capacity.
- **Scope:** this updates the collector only. It never flips firmware slots,
  changes U-Boot state, or re-arms the [1.2.0 cutover gate](cz-taw1b-trial-gate.md).
  Any future firmware-slot update needs a separate boot-trial design.

---

## 1. Build

Two new things in the build itself.

**`release-info`**, a read-only subcommand of the manager:

```sh
$ ./zig-out-mips/bin/goheishamon-manager release-info
schema=ghm-release-info-v1
target=mips-linux-musleabi-mips32r2
component_allowed=app
channel_allowed=stable
release_prefix=/pando85/GoHeishaMon/releases/
latest_manifest=manifest-stable.json
latest_signature=manifest-stable.json.sig
asset_app=goheishamon-mips-linux-softfloat
asset_unproven=goheishamon-manager-mips-linux-softfloat
hosts=github.com,objects.githubusercontent.com,release-assets.githubusercontent.com,raw.githubusercontent.com
port=443
max_manifest_bytes=4096
signature_bytes=64
chunk_bytes=40960
anchor=ghm-release-2026-a
anchor_extra=0
```

Every value is the constant the update policy actually compares against, not a copy of
it. The release tooling asks the cross-built binary (under `qemu-mips-static`) instead
of repeating these strings in a shell script, because a manifest that names an asset or
a target the firmware did not compile in is refused by every device and reads like a bad
release rather than like a drifted variable. The output shape is pinned by a unit test
(`src/main.zig`), and `manager/tests/run_release_tooling.sh` builds a real bundle and reads
it back the way a device would — but see §14: it cannot prove that a device accepts a
manifest signed with the production key, because this repository's agents never hold it.

**Mbed TLS now receives 16 KiB records.** `config/mbedtls_manager_config.h` had
`MBEDTLS_SSL_IN_CONTENT_LEN 4096`, which is illegal to rely on: RFC 5246 §6.2.1 lets a
peer send a plaintext fragment of up to 2^14 bytes, so a 4 KiB receive buffer cannot
hold a legal TLS 1.2 record. It appeared to work everywhere it was tested because both
ends of every earlier test were this same library, which never writes more than its own
limit. The M4 release fetch is the first place this manager talks to software it does
not control, and OpenSSL (GitHub, and the suite's mock host) sends full-size records:
the download failed with `response-invalid` until this line was raised to 16384. The
sending limit stays at 4096 — Mbed TLS splits larger writes itself and nothing about a
peer's record size depends on it.

The change is now guarded rather than remembered. `manager/scripts/build_mbedtls.sh`
names each build tree after the SHA-256 of the config header it was built from and
records that digest in `config.sha256` beside the libraries; `manager/build.zig`
computes the digest of the header in the source tree and refuses a library set that
does not carry the same record, because a mismatch between compiled-in limits and Zig's
view of `mbedtls_ssl_context` is silent memory corruption in every TLS call, not a link
error. The same script now builds only the three libraries the manager links — the
upstream demo programs faulted while being linked for MIPS on this host, which fails the
build for a reason that has nothing to do with the manager.

### Size budget

| Artifact | M3 | M4 |
| --- | --- | --- |
| MIPS static ReleaseSmall `goheishamon-manager` | 1 126 596 B | **1 525 652 B** |
| same, `upx -q` | 247 316 B | **341 728 B** |
| same, `upx -f --brute` (what `--upx` produces) | — | 278 408 B |
| host build (x86-64) | ~20.1 MB | 20 921 357 B |
| MIPS `.text` / `.rodata` | 600 624 B / 808 000 B | 602 564 B / 808 016 B |
| MIPS `.bss` + `.tbss` (static buffers, measured) | — | 757 640 + 262 148 = 1 019 788 B |

Of the 399 056 B (+390 KiB), the 16 KiB receive buffer accounts for 48 bytes of `.text` and nothing
in `.bss`: the two configurations of the same source differ by 48 bytes of code, because the buffer
itself lives on the heap. Certificate date validation (§5.2) is +1 940 B of `.text`, +16 B of
`.rodata` and +120 B of unwind tables (`.eh_frame` plus `.eh_frame_hdr`), or +2 688 B of file (`1
522 964 → 1 525 652 B`), the remainder being section alignment. That comparison is between two real
binaries, not a remembered number: the previous configuration was rebuilt from `HEAD` in a scratch
tree with its own library directory and linked to exactly 1 522 964 B, which is also the proof that
a header edit changes the library tree the build selects. The rest of the growth is the TLS
**client** path — handshake, CA parsing, DNS — which the linker could
discard while only a server existed. The runtime cost of the larger buffer is heap, not
flash: `mbedtls_ssl_setup` allocates the record buffers per context, and
`app.max_connections` is 1, so this is 12 KiB more on one server context plus whatever one
client context is alive.

`testdata/`, `zig/`, `spike/` and the `Makefile` are untouched.

---

## 2. Files this milestone owns

| Path | What it is |
| --- | --- |
| `manager/src/manifest.zig` | schema, canonical form, policy, refusal tokens |
| `manager/src/trust.zig` | pinned anchor set, Ed25519 verification, extra anchors |
| `manager/src/update.zig` | the state machine: preflight, staging, activation, probation, commit, rollback, reconcile |
| `manager/src/https.zig` | the bounded TLS/HTTP/1.1 GET client for the release hosts |
| `manager/trust/release-signing.pub` | the anchor, in the OpenSSH format `sign-release.sh` checks against |
| `manager/web/index.html`, `manager/web/app.js` | the console shell (Update view included) and its script |
| `OS/RootFS/usr/bin/gh_update.sh` | the root half: activate, restore |
| `scripts/build-release-bundle.sh` | unsigned bundle: artifact, metadata, SBOM, checksums, manifest |
| `scripts/sign-release.sh` | owner-local signing, self-verified against the pinned anchor |
| `scripts/README.md` | the same, in prose, including what agents are not allowed to do |
| `.github/workflows/release.yml` | `workflow_dispatch`: build, prove reproducibility, hand the unsigned bundle to the owner |
| `manager/tests/run_update.sh` | the black-box suite (§13.1) |
| `manager/tests/mkrelease.py`, `manager/tests/m4server.py` | release fixtures and the mock GitHub host |
| `manager/tests/run_release_tooling.sh` | the tooling, end to end with an ephemeral key |

### 2.1 Everything outside the owned scope, and why each one was unavoidable

M4's owned scope was `manager/`, the release tooling in `scripts/`, the CI workflow and the
documents. The diff contains more than that, and it is listed here rather than mentioned in a
commit message, because "why is the crypto configuration in an OTA PR" is the first question a
reviewer should ask.

| Path | Change | Why it could not be avoided |
| --- | --- | --- |
| `OS/RootFS/usr/bin/gh_update.sh` (new, outside `manager/`) | the root half of activation and rollback: `activate`, `restore`, a `ghm-report` line each, a lock directory, and no partition or reboot calls | Activation replaces the file the manager runs beside, so it has to be performed by a different process running as root. The manager's own privilege model (M2's helper) is a fixed-argv allowlist, and the image tree is where those scripts live. It belongs to the milestone even though it is not in `manager/`, and it is why an unsigned manager can never move the application binary by itself. |
| `manager/config/mbedtls_manager_config.h` | `MBEDTLS_SSL_IN_CONTENT_LEN` 4096 → 16384, and `MBEDTLS_HAVE_TIME_DATE` added next to the `MBEDTLS_HAVE_TIME` that was already there | The release fetch is the first time this manager talks to TLS software it does not write. RFC 5246 permits a 2^14-byte plaintext fragment; a 4 KiB receive buffer cannot hold one, so every fetch from OpenSSL answered `response-invalid`. `MBEDTLS_SSL_OUT_CONTENT_LEN` is unchanged: the sending limit never affected a peer's records. The
second define is not about size at all: without it Mbed TLS never compares a certificate's validity
window to the clock, so an expired release host verified successfully (§5.2, §13.7). |
| `manager/scripts/build_mbedtls.sh` | build trees named by the SHA-256 of the config header, `config.sha256` recorded beside the libraries, only the three linked targets built, and `mbedtls_x509_time_gmtime` added to the required-symbol list | Changing a config macro while a stale build tree exists is silent ABI corruption. The digest in the directory name and in a record file makes the mismatch a hard error instead. The extra symbol is a different kind of guard: it exists only when `MBEDTLS_HAVE_TIME_DATE` is defined, so removing that line fails the build rather than removing expiry checking from every HTTPS fetch (§13.7). The upstream demo programs failed to link for MIPS on this host, which has nothing to do with the manager. |
| `manager/build.zig` | computes the header digest, refuses a library set whose record disagrees, links only `mbedtls/mbedx509/mbedcrypto` | Same reason, enforced at the place the link happens. |
| `manager/src/api.zig`, `status.zig`, `app.zig`, `config.zig`, `runtime.zig`, `server.zig`, `sys.zig`, `helper.zig`, `http.zig`, `main.zig` | the update routes, the update view, the new startup seams, the helper operations, the client-side response-head reader in `http.zig` (see below), and `main.zig`'s argument handling for those seams plus the `release-info` subcommand | In scope: the milestone is the manager's update path. |
| `manager/src/tests.zig` | unit tests for schema, anchors, state machine, URL policy, response-head reading, and the `release-info` output shape | The output shape of `release-info` is what the shell tooling parses, so it is pinned by a test rather than by prose. |
| `manager/tests/run.sh`, `test_scripts.sh`, `run_qemu_mips.sh` | M1–M3 suites: new checks for the update view and the root script, and the syscall audit added as §5 of the qemu suite | In scope: the suites. |
| `manager/src/tlsprobe.zig` | reads the response head through `http.zig` instead of its own loop | See below: the bug it hid was worse in the test client than on the device. |
| `manager/web/app.js`, `manager/web/index.html` | the Update panel and page | In scope. |

Three of those diffs are not M4 features and are called out so they are not mistaken for scope
creep smuggled in:

* **A pre-existing JSON key bug.** Two member names were emitted with literal quote characters
  *inside* the name — `j.key("\"csrf\"")` in `/api/session`, and `j.key("\"retry_after_sec\"")` in
  the 429 lockout response, whose value was written with `j.raw` instead of as a number. A parser
  therefore saw members named `"csrf"` and `"retry_after_sec"`, quotes included, and neither the
  console nor a test could read them. Both are now `j.key`/`j.keyNum`, and pinned by unit tests,
  because the Update page reads those fields. `/api/config` still answers `not-implemented`,
  unchanged from M2.
* **`sys.runFixed` could not fork.** It tested `if (pid <= 0) return null;` before the
  `pid == 0` child branch. In the child, `pid` is 0, so the function returned to its caller and
  the child carried on living as a second copy of the manager instead of exec'ing the root
  script. The test is now `pid < 0`, so a fork failure returns null and the child reaches the
  branch that `execve`s (or exits 127 when the path cannot be executed). Found because M4 is the
  first milestone whose helper operations run often enough to notice.
* **A response head was read one line short.** `manager/src/tlsprobe.zig` (test client, written
  before M4) and the new `manager/src/https.zig` both sliced a response at `\r\n\r\n` and then
  walked the head looking for newlines, which discards the final header — the one with no newline
  after it. On the probe that meant any page larger than one TLS record was reported as the first
  4 KiB of itself, with exit status 0; on the device path it would have meant `content-length-mismatch`
  for every release whose host happened to write `Content-Length` last. Fixed in `http.zig` and
  tested there, in `https.zig`, and end to end by making the mock host put `Content-Length` last
  (§5.2). Nothing about the bug was M4's, but nothing but M4 would have found it.

The `Makefile`, `zig/`, `spike/`, `testdata/` and the Go application are untouched. `make upx`
works as committed (`8 061 119 → 1 981 408 B` with UPX 4.2.4). `build-release-bundle.sh` runs
the same `upx -f --brute` itself, with its own `upx -V` 4.x gate, so the packer version is
checked at the point of use and the artifact lands in the bundle directory rather than in
`dist/`.

---

## 3. Trust model

### 3.1 What is trusted

One Ed25519 public key, compiled in:

- id `ghm-release-2026-a`
- raw key `7b6ed79f5d5e84a9995643c6e077dcb692ab3ea430cf40799ea0eba75cc51163`
- pinned in `manager/trust/pin.zig` (generation counter) and
  `manager/trust/release-signing.pub` (OpenSSH authorized_keys line); `manager/src/trust.zig`
  derives the compiled anchor from those two files at build time

The mirror exists so a human and a script can check the same thing the binary does.
It is a 51-byte blob — `4+11` for the string `ssh-ed25519`, then `4+32` for the key — so the
base64 field is 68 characters, and decoding it must reproduce the raw key above:

```sh
$ python3 -c 'import base64,sys; b=base64.b64decode(open(sys.argv[1]).read().split()[1]); print(b[19:].hex())' \
    manager/trust/release-signing.pub
7b6ed79f5d5e84a9995643c6e077dcb692ab3ea430cf40799ea0eba75cc51163
```

`sign-release.sh` refuses to produce a signature that does not verify against that file,
so a manifest signed with the wrong key never reaches a device in the first place, and
`manager/tests/run_release_tooling.sh` asserts both the anchor grammar and that the tooling's
throwaway key is *not* accepted by it.

### 3.2 What is signed

The signature covers **the exact bytes of the manifest document** — not a canonical
re-encoding of its fields, not a hash chain. 64 raw bytes, published as a detached
asset named `<manifest>.sig`, and for uploads also accepted as 128 lowercase hex
characters in the `x-ghm-signature` header. Verification is strict: raw 64, or 64 after
base64, or exactly 128 lowercase hex; uppercase, `+`, `/`, `=` or padding are refused as
`manifest-framing`. Nothing is trimmed before the signature is checked, because
trailing whitespace changes what was signed.

### 3.3 The two refusals, and why they are different

| Situation | Token |
| --- | --- |
| The `key` field names a key this build does not know | `signature-invalid` |
| The `key` field names a known key and the bytes do not verify against it | `signing-key-mismatch` |

An unknown key id is answered as a bad signature rather than as an unknown key on
purpose. `manifest.zig` verifies the signature before it parses the document, so the
key id it is told is attacker-selected input; reporting "I do not know key X" would let
a page of release documents enumerate which signing ids a fleet accepts. Both refusals
are terminal and both leave nothing staged.

### 3.4 Rotation and revocation

There is no in-band rotation: a manager can only ever verify with the keys it was built
with, because a device that accepts a new key because a document told it to has no
anchor left. So:

- **Adding** a key to devices that already exist is possible at startup only —
  `--release-anchor <file>`, up to four extras, reported as `release_extra_anchors` in
  the console. That seam exists for tests and for an owner who deliberately runs a
  manager against a staging key; it is not a silent path, it is a command-line flag on a
  process the owner starts.
- **Retiring** a key requires a manager build that no longer pins it, which means a base
  image update. Until that ships, `ghm-release-2026-a` is the root of trust and its
  private half lives only in the owner's pass store. A rotation increments the generation
  in `manager/trust/pin.zig` and replaces `manager/trust/release-signing.pub`; the
  superseded public key survives only in `manager/tests/fixtures/rc2-pin.zig`, a
  non-shipped module the transaction test fixture imports for historical verification.
- **Revoking** a release is done with the counter, not the key: a manifest's `counter`
  must exceed what the device has committed, so withdrawing a release means publishing a
  later one. There is no negative list.

### 3.5 Who is allowed to sign

Nobody but the owner, by policy and by tooling. `scripts/sign-release.sh` refuses unless
`GHM_OWNER_LOCAL_SIGNING=yes`, refuses if `CI` or `GITHUB_ACTIONS` is set, and in the
pass-store path refuses when stdin is not a terminal. The private key is never written to
disk, never placed in an argument vector and never logged: `pass show` runs inside the
signing process with captured stdout. Tests use freshly generated throwaway keys.

---

## 4. The manifest

One flat JSON object, at most 4096 bytes, single line, no trailing newline (the device
tolerates surrounding whitespace on the *document* — the suite's `padded` fixture proves
a published asset with a trailing newline still verifies — and refuses it inside any
value).

| Field | Rule | Refusal |
| --- | --- | --- |
| `ghm_release` | must be exactly `1` | `schema-unsupported` |
| `channel` | `stable`, or `testing` only if the build reads that name | `channel-mismatch` |
| `component` | `app` unless recovery is proven for another (§7.4) | `component-unproven-recovery`, `component-invalid` |
| `version` | `X.Y.Z` with 1–4 digits per part, no leading zeros, core 5–14 chars, whole field 5–24, optional `-tag` of ≤12 `[0-9A-Za-z.-]`. The tag is validated and deliberately never ordered | `version-invalid`, `manifest-string-expected` |
| `counter` | decimal, non-zero, must exceed the committed counter | `counter-invalid`, `manifest-number-invalid`, `replay-rejected`, `downgrade-rejected` |
| `target` | must equal the compiled-in `app.target_id` | `target-mismatch`, `target-invalid` |
| `models` | ≤8 comma-separated tokens, ≤200 bytes, one must match the board | `models-invalid`, `model-mismatch`, `model-unknown` |
| `min_base`, `min_manager` | `none` or a version, compared against what is installed | `base-version-too-old`, `manager-version-too-old`, `version-invalid` |
| `artifact` | 1–64 token characters, no `..`, and it must be the name this component publishes | `artifact-name-invalid`, `artifact-unexpected` |
| `size` | 512 … 4 194 304 | `artifact-size-invalid` |
| `sha256` | 64 lowercase hex | `digest-invalid` |
| `notes` | ≤200 printable, no quotes or backslashes | `notes-invalid` |
| `issued` | `YYYY-MM-DDThh:mm:ssZ` | `issued-invalid` |
| `key` | token chars, names the anchor | see §3.3 |

Anything else is refused before it is interpreted: a document that is not an object
(`manifest-object-expected`), a member that is not a string where one is required
(`manifest-string-expected`), a repeated key (`manifest-duplicate-field`), a key from the
outside (`manifest-unknown-field`), or a document with nothing in it
(`manifest-empty`). The parser is a validator, not a reader: it accepts no field it has
no policy for, so a manifest cannot quietly grow a directive that the device obeys.

---

## 5. Getting a release onto the device

### 5.1 Manual upload — always available

`POST /api/update/manifest` (manifest bytes in the body, signature in
`x-ghm-signature`), then `POST /api/update/upload` with the artifact in chunks of at
most `upload_chunk_bytes` = 40 960, each carrying `x-ghm-offset`, then
`POST /api/update/upload/finish`.

Chunked because the manager's request-body cap is 64 KiB and a release artifact is
megabytes; `begin`/`chunk`/`finish` keeps every request inside the same framing the rest
of the console uses, with no second listener. The offset must be exactly the number of
bytes the stage file already holds (`chunk-sequence` otherwise), a duplicate chunk is
refused rather than rewritten, and a chunk that would pass the manifest's declared size
is refused before it is written. `finish` does **not** trust the digest it computed as
bytes arrived: it re-reads the staged file and hashes what is on the flash, because the
claim being checked is "these bytes are here", not "these bytes passed through".

### 5.2 GitHub download — needs a usable clock

`POST /api/update/check` arms a fetch and returns immediately; the server's own tick loop
then walks it. The order is fixed:

1. `GET {prefix}latest/download/manifest-stable.json`
2. `GET {prefix}latest/download/manifest-stable.json.sig` — verify before parsing, then
   apply the policy of §4
3. `GET {prefix}download/v{version}/{artifact}` in `Range` chunks of at most 65 536
   bytes, each over its own short-lived TLS connection, hashing as it goes

Nothing is requested from GitHub until an operator asks: `github_available` is false and
a check answers `clock-unavailable` unless the build has a real-time source, because a
device whose clock is wrong cannot tell a current release from a captured one and the
`issued` field means nothing. That is why the console shows two delivery paths and the
upload path is the one that works on the board as it ships today.

Transport rules, enforced in `manager/src/https.zig`:

- Host must be one of the four pinned names (`release-host-not-allowed`), and the port
  must be 443 (`release-port-not-https`). `--release-port` and `--resolve host=ip` are
  startup seams for the tests; neither relaxes the host allowlist.
- No cookies, no `Authorization`, no `Referer`, and the request is rebuilt from scratch
  after a redirect rather than resent, so there is nothing to leak to the CDN. The suite
  asserts this by counting the request records the mock host logged.
- `https://` only, no userinfo, no numeric-host surprises; a `Location` with an explicit
  port that is not ours is refused, and a hop chain longer than
  `app.max_redirect_hops` = 4 is refused (`redirect-limit`).
- `Content-Length` must be present and must agree with the advertised `Content-Range`
  span (`content-length-mismatch`); a 200 where a 206 was asked for is
  `range-not-respected`; a body larger than the budget is `body-too-large`; chunked
  transfer encoding is refused outright; a connection that ends early is
  `connection-closed`; an answer that does not arrive is `timed-out`. A `Content-Length`
  that is unparseable — signed, plus-padded, non-numeric, or over the budget — is read as
  absent, so it becomes `content-length-mismatch` rather than a zero that admits an empty
  body.

Each fetch step is bounded by `app.release_download_timeout_ms` = 10 000, not by the
25 s general transfer budget, for one reason: the manager is single-threaded and a step
in flight holds the console open. 10 s is the documented worst-case stall for one
misbehaving read, and three consecutive step failures abandon the download
(`download_max_fails` = 3) with doubling backoff up to `release_check_backoff_max_ms`.

**The certificate's dates were not checked at all, and the missing config line is not obvious.**
`manager/src/https.zig` asks Mbed TLS for `MBEDTLS_SSL_VERIFY_REQUIRED`, supplies the pinned CA and
sets the hostname, which *looks* like verification. It was not complete: `library/x509_crt.c` sets
`MBEDTLS_X509_BADCERT_EXPIRED` and `MBEDTLS_X509_BADCERT_FUTURE` only inside
`#if defined(MBEDTLS_HAVE_TIME_DATE)` (in 3.6.2, `x509_crt.c:2565-2573`), and
`mbedtls_x509_time_gmtime()` — the function that reads the clock for those comparisons — is compiled
out of `x509.c` without it either. This milestone's config defined `MBEDTLS_HAVE_TIME` (the SSL
timers need it) and not `MBEDTLS_HAVE_TIME_DATE`, so a release host presenting a certificate that
expired a year ago completed the handshake, and every TLS assertion in this document still passed.
`docs/device-management.md` asks for "HTTPS with valid chain/hostname **and time**": chain and
hostname were enforced, time was silently absent.

Nothing about that failure is visible to a caller, which is why it survived: `mbedtls_x509_time_is_past()`
and `mbedtls_x509_time_is_future()` are declared either way, and in the `#else` branch (x509.c:1097-1110)
they discard their argument and `return 0` — "not expired, not future" — unconditionally. The API is
identical; only the answer differs. The only thing that changes when the define goes missing is whether a
certificate's dates mean anything.

`MBEDTLS_HAVE_TIME_DATE` is defined now, in the one header both trees are configured from, so the
host build the unit tests use and the MIPS build that ships cannot drift apart. The refusal token is
`tls-certificate-invalid`, the same one a bad chain produces, because from the caller's side it is
the same event: the peer is not the peer it claims to be. The refusal lands before anything is
durable: no manifest has been verified at handshake time, so there is no transaction record to mark
failed, and the machine returns to `none` with nothing staged and nothing offered for approval.
§13.7 records the three fixtures that prove all of this, and the build-time guard that keeps the
config line from quietly regressing again.

**What this does not do is make the clock trustworthy.** Date validation reads `CLOCK_REALTIME`
through `time()`, and on this board that is whatever the kernel came up with. An unsynced clock will
now refuse *valid* certificates — the correct direction to fail, and still not the same thing as a
verified chain. Nothing here substitutes a heuristic for a bootstrap: no "assume the build date", no
acceptance window invented inside the manager, no clamping a wild clock into plausibility. The
GitHub path consequently has two independent requirements, and they are deliberately not merged
into one: the operator's `--release-clock` assertion, which is what makes the manifest's `issued`
field meaningful, and a certificate that is in date according to that same clock. Trustworthy time on
the target — an RTC, or a signed time source bound to the pinned anchor — remains a **release gate**
owned outside this milestone (§12).

**How a head is read was wrong until this milestone tested it.** The response parser slices
the buffer at `\r\n\r\n` and hands the remainder to the header lookups, so the head it passes
in ends *without* a newline — and the loop that walks it stopped at the first missing newline.
Every header before the last was seen; the last one was not. `Content-Length` and
`Content-Range` are both candidates for that position on a real CDN, and losing either turns a
download into `content-length-mismatch`, so the device would have refused every release from a
host whose header order it did not control. The same shape existed in `manager/src/tlsprobe.zig`,
the client every integration suite reads pages with: a page larger than one TLS record came back
truncated and the probe reported it as a complete response, with no error and no warning. Neither
showed up until this milestone, because both ends of every earlier test were written by the same
hand — the manager's own server writes `Content-Length` second-to-last, and the mock release host
did the same.

Fixed in one place rather than two: `manager/src/http.zig` now owns the client-side head reader
(`HeadLines`, `headerValue`, `headerOnce`, `contentLength`, plus `headText`/`bodyStart` so the
offset of the terminator is one named constant — `head_terminator` — instead of a literal `4` in
three files), a line with no terminating newline counts as a header, a blank line ends the head so
the body can never be read as a field, an obs-fold continuation is not a field, and duplicates still
have no answer. `https.zig` deleted its private copies and `tlsprobe.zig` calls the same code as the
unit tests. The mock host was then changed to put `Content-Length` **last** on every response, so the
integration suite exercises the ordering that broke it rather than the ordering that hid it.

### 5.3 Checks are manual, and rate limited

`release_check_min_interval_ms` = 60 000 per process. `release_check_interval_ms`
(24 h) is compiled in for a background poller that **this build does not run**: no
request to GitHub leaves the device unless someone asked for it. That is a deliberate
limitation rather than an oversight, and it is listed in §14.

---

## 6. The state machine

Phases, as the console reports them: `none`, `staging`, `staged`, `pending`,
`activating`, `probation`, `committed`, `failed`, `restored`.

```
none ──check/upload──▶ staging ──bytes complete + verified──▶ staged ──▶ pending
                                                                    │
                          operator approves ────────────────────────┘
                                          │
                                     activating ──helper ok + live==candidate──▶ probation
                                          │                                          │
                                    failure│                            healthy samples
                                          ▼                                          ▼
                                        restore ◀──── timeout / unhealthy ───   committed
                                                                                   │
                                                                        known-good written first
```

Two durable files, both written atomically (`sys.writePrivateFileAtomic`: temp file in
the same directory, write, fsync, rename, fsync the directory, mode 600) under the state
directory:

- `update-txn` — `phase`, `source`, `version`, `counter`, `digest`, `size`, `received`,
  `id`, `created_ms`, `staged_ms`, `approved_ms`, `activated_ms`, `deadline_ms`,
  `next_ms`, `boot`, `samples`, `healthy`, `attempts`, `reason`, `writes`. The `writes`
  counter is raised before rendering, so the file on disk says how many writes produced
  it, and a torn or replayed record is detectable.
- `known-app` — the last release proven good: version, counter, digest, boot identifier,
  `factory=yes|no`, `committed_ms`, `restores`.

`boot` is the M3 boot identifier, and it is what makes reconciliation possible: the
record says what was intended during *that* boot, the filesystem says what happened.

### 6.1 What boot does with a leftover record

| Record said | Filesystem says | Result |
| --- | --- | --- |
| nothing (no record) | — | `idle`; bytes an old attempt left behind are not trusted, and the next attempt truncates the stage file before writing (`begin()` cannot inherit a candidate) |
| `committed` | known-good already names it | record and staged bytes dropped, phase `none` |
| `staging` / `staged` | partial bytes | discarded, `discarded` + partial bytes deleted |
| `pending` | staged file hashes to the promised digest | `pending` kept: the operator's decision survives a reboot |
| `pending` | staged file is gone or hashes differently | discarded |
| `activating` | live file **is** the candidate | the switch happened: back into `probation`, and restore if it fails |
| `activating` | live file is **not** the candidate | nothing changed: `failed`, `aborted` |
| `probation` | live file is the candidate | observation window reopened |
| `probation` | live file is not the candidate | restored |
| `failed` | — | kept and reported (`discarded`): an attempt that broke is the fact an operator is most likely reading the console for, days later |
| `restored` | — | forgotten: record deleted, phase `none`, count preserved in known-good |

`reconcile` and `reconcile_reason` in the API view report which of these rows ran, so a
device that came up wrong says so instead of hiding it.

### 6.2 `kill -9` evidence

The suite kills the process with `SIGKILL` at each durable boundary — mid-download, after
the pending record, before the rename inside the helper, after the rename — and asserts
the outcome, not just survival. The properties it checks: a killed download leaves no
record and no partial candidate; a killed pending transaction survives and can still be
approved; an activation that never happened is reported `aborted` and does not claim
success; an activation that did happen reopens probation rather than reporting a
committed update. Those cases are `crash`, `crash2`, `crash3` and `crash4` in
`manager/tests/run_update.sh` (§13.2).

---

## 7. Activation and rollback

**Factory gate:** The design and simulated activation below are not shipped behavior. `gh_update.sh activate` refuses with `verify-unqualified` without reading the manager's journal or staged binary. The restore operation can still use the immutable factory copy. See the [migration plan](cz-taw1b-migration-plan.md) for what must be qualified before activation can be enabled.

### 7.1 What actually happens

`POST /api/update/approve` runs, in one synchronous transaction, the helper operations
`update-activate` then `restart_app`. The record moves to `activating`, then to
`probation` with `deadline_ms = now + probe_timeout_ms`. The engine drives
`update_activate, restart_app, update_restore, restart_app` in that order — a restore is
followed by a restart for the same reason an activation is: until the process is
restarted, the bytes on the flash are not the bytes running.

### 7.2 The helper, and what root is allowed to do

`goheishamon-manager helper --update-script /usr/bin/gh_update.sh …` is the long-running
root process M2 introduced. It accepts a fixed vocabulary of operations over a unix
socket, with a fixed argv per operation — the script path plus one verb — so nothing from
a manifest, a filename or a note can reach a command line. `update-activate` and
`update-restore` run `gh_update.sh activate|restore`; the manager waits at most
`helper_max_runtime_ms` = 20 000 and then treats the operation as failed.

`OS/RootFS/usr/bin/gh_update.sh` is packaged where the other root scripts live
(`gh_settings.sh`, `gh_factory_reset.sh`) and follows the same rules: constants only, no
input from the environment, a `mkdir` lock so two activations cannot interleave, a
`ghm-report v=1` result file the manager parses against an allowlist of tokens.
Activation is: parse `update-txn`, require the staged file to exist with the promised
size and digest, require stage and live to be on the **same filesystem** (`not-same-fs`
rather than a copy that can half-fail), save the current live file to `app-previous`,
`mv` the candidate onto `/usr/bin/goheishamon`, `sync`, re-verify size and digest of the
live path, and on any mismatch put `app-previous` back. Rollback copies
`/rom/usr/bin/goheishamon` — the factory binary, which is on the read-only squashfs — to
a temporary file in the live directory, renames it over the live path and drops the
candidate and the previous copy.

`/usr/bin/goheishamon` is a file in the JFFS2 overlay. **Nothing here writes a firmware
partition, and nothing reboots the module.** The verified base is never modified, which
is what makes "put the factory binary back" a promise that can be kept.

There is no `fsync` in the shell path: busybox has no fsync applet, and the usual
`dd`-open-close trick syncs nothing while looking like it does. `sync` is called after
each write that matters, and the rename is atomic by construction. What survives a power
cut between those points is a JFFS2 property, and it is listed as hardware-gated in §12
rather than assumed.

### 7.3 Rollback semantics, precisely

`restore()` begins by looking for `/rom/usr/bin/goheishamon`. If that file is absent or empty
the answer is `factory-app-missing`, immediately, and **nothing is written**: no `restoring`
record, no helper call, no restart. A device that has nowhere to roll back to must not create a
durable claim that it rolled back, and the operator's console then says the truth — the candidate
is still what is running. The refusal travels in the response's own `reason`; `update_reason`
remains the machine's last recorded cause, which after an earlier rollback legitimately says
something else. This is checked per call rather than once at startup, because the file can
disappear between boot and the moment it is needed.

`restore()` ends in phase `restored` and deliberately does **not** rewrite the known-good
record, because the record is what proves the device was on something good. The
consequence depends on how the device got there:

- a release that was **committed** and is then rolled back: the committed counter already
  names it, so the same release is refused as a replay and cannot come back on its own;
- a release that **failed before committing**: the counter still names the release before
  it, so an operator may offer the same build again — which is the right answer for a
  service that was wedged rather than a binary that was bad, and the wrong answer nobody
  can take silently.

`POST /api/update/restore` answers 200 when **that request** put the factory application back.
The verdict comes from the call, not from the record: a device that rolled back once keeps a
`restored` record until the next boot forgets it (§6), so within one uptime an operator asking
again would be answered from the old record — success for an operation the device refused.
`Engine.restore_ran` is a per-call, never-durable flag for exactly this — set false on entry, true
only on the path that restarted the application onto the factory bytes — and a unit test drives the
two rollbacks in order to pin it. Never-durable is the point: a flag written into the record would
be a second copy of a fact the record already states, and the two would eventually disagree. A completed rollback still reports its cause in `update_reason`
(`operator-requested`, `health-check-failed`, `activation-timeout`), because the console has to say
*why* the device moved even when it succeeded; an earlier version of this handler answered 503 with
`restore_failed` for the same success, which made a working way back look like a broken one.

### 7.4 Why `component` is `app` and nothing else

The manager binary lives on the same overlay as the candidate it would have to restore,
so an interrupted write of the manager has no copy to fall back to: overlay free space is
the manager's own working space. The base image is worse — it is what the bootloader
reads, and rewriting it is exactly the operation a broken update must not be trusted
with. So `manifest.zig` refuses `component=manager` and `component=base` with
`component-unproven-recovery` unless the build declares recovery proven for them. The
release script enforces the same rule from the other side: it asks the binary which
component it accepts and refuses to build anything else without
`--allow-unproven-component`, printing the token devices will answer with.

**The base image now has an A/B path, beside this updater.** `gh_base_slot.sh` (root, 0700)
writes the *inactive* rootfs slot and never the running one, carries the live state with the
root-only `goheishamon-manager base-preseed`, and leaves the trial gate to revert to the
previous slot ([cz-taw1b-ab-base-update.md](cz-taw1b-ab-base-update.md)). The owner drives it
over SSH or from the console. This updater still refuses `component=base` with
`component-unproven-recovery`: only a policy with `accept_base` (the base engine in
`base_api.zig` and root's `base_install.zig`) accepts one, with its own asset name
(`goheishamon-base-cz-taw1b-rootfs.squashfs`), size bounds (1 MiB to 6,422,528 bytes) and
**base counter**, a sequence of its own that the app counter does not order and that has no
older-release exception. So one surface cannot deliver the other's payload.

**A compromised manager process (uid 423) against the base path.** What it can do: write any
file under `/etc/gh/manager` and `/etc/gh/identity`, which it owns. The next owner-run
`base-preseed` copies those files into the new slot. What stops that from going further: the
builder opens each path with `O_NOFOLLOW` one component at a time, needs a regular file with
one link and the owner from its table, and caps each file at 16 KiB. A symlink or a hard link
to a root file is refused. A planted file lands under the manager's own name, owner and mode,
which it could already write; the new slot gains nothing the old one did not have. What it
cannot do: run `gh_base_slot.sh`, `mtd` or `fw_setenv` (root only); build a tail as root
(`base-preseed` refuses unless euid is 0, except with the test-only `--root`, which reads its
own files and writes nothing to flash); select a slot; skip the trial. The console base update
adds the manager to that path, held to the same rule as `app`: the manager verifies signature,
model, component and a strictly increasing base counter and stages the files; one fixed helper
verb (`base-install`, or `base-install-legacy` with the owner's consent) makes root verify them
again against the compile-time key, re-hash its own copy and run `gh_base_slot.sh`, which
re-does every partition check, then raise the counter, select and reboot. A compromised manager
can at most have a **signed, newer** base written, selected and booted on trial, and it can
**commit** a trial (`base-commit`); it cannot install an unsigned or older image, pass a path or
an argument, or skip the readback or the gate.

---

## 8. Health probation

Activation is not believed because the helper said so. After the restart, the engine
samples local health for up to `probe_timeout_ms` = 60 000 ms:

| Parameter | Value |
| --- | --- |
| delay before the first sample | `probe_ready_delay_ms` = 3 000 ms |
| interval | `probe_interval_ms` = 2 000 ms |
| samples required | `probe_required_samples` = 3 |
| restarts allowed during probation | `probe_max_restarts` = 0 |

Two things must be true, and they are different questions: a process whose `comm` is the
collector's name exists, and its CPU time has advanced since the previous sample. A
daemon that starts and then wedges in a serial read is exactly the failure this catches —
running, and making no progress. Configuration drift is checked too: the collector must be
running the settings the manager committed. Network reachability and a heat pump on the
wire are deliberately **not** health, per
[device-management.md](device-management.md); a device that cannot reach the internet is
healthy, and probation must not roll back a good release because of a dead broker.

Three good samples → `commit()`: known-good is written **first**, then the transaction
record and the staged bytes are dropped, and the console keeps `committed` in memory until
the next load, because forgetting an update it just applied is worse than showing it.
Unhealthy, or the window expires → `restore()`, and the phase is `failed` with
`health-check-failed`, or `restored` if the factory binary went back.

---

## 9. The flash gate, measured

The manager does not guess whether a release fits. Before accepting bytes it computes:

```
required = artifact_bytes            (the candidate being staged)
         + artifact_bytes           (a second copy of the live app, so rollback needs no redownload)
         + 128 KiB                  (update_flash_reserve_bytes: records, the manifest, slack)
         + 2 × 64 KiB               (update_erase_reserve_blocks × erase block)
         + 1 × 64 KiB               (records rounded up to the unit JFFS2 actually spends)
```

and compares it against `statfs` on the **staging directory itself**, measured at request
time and reported as `stage_free_bytes` alongside `stage_limit_bytes`. If the operator
capped the stage (`--stage-limit`), a candidate larger than the cap is refused as
`stage-full` before a byte is written, independently of free space. `insufficient-flash`
is the answer when free space is unknown as well as when it is too small: unknown is not
"assume room".

The measured numbers, from [m3-config-recovery.md](m3-config-recovery.md) and this
milestone's builds:

| Fact | Value |
| --- | --- |
| SPI NOR | 16 MiB, 64 KiB erase blocks |
| per-side rootfs / kernel | 6 464 KiB / 1 472 KiB (rootfs image 6 037 504 B) |
| overlay free on the current image | 244 KiB of 512 KiB |
| Go app, MIPS softfloat, `-ldflags "-s -w"` | 8 061 119 B |
| same, `upx -f --brute` (UPX 4.2.4) | 1 981 408 B |
| required for the packed app | 2 × 1 981 408 + 327 680 = **4 290 496 B** |
| post-cutover overlay (planned ~4 MiB squashfs) | ~2.4 MiB |

So: **the application as it exists today cannot be delivered over the air to the image as
it exists today, and cannot be delivered to the planned post-cutover image either.** The
gate refuses it, which is the correct behaviour: the alternative is an update that fails
partway because the filesystem ran out while a binary was being renamed. What would change
that is a smaller application, or dropping `keep_previous` so a rollback needs a redownload
rather than a second copy — `1 981 408 + 327 680 = 2 309 088 B` fits the post-cutover overlay,
`4 290 496 B` does not. Until one of those is true, M4's value on the current image is the verification,
state machine and rollback logic, exercised against artifacts the suite builds at test
sizes, and the delivery path that works is the one a technician uses with a bundle file.

The suite proves the gate is measurement rather than a constant: it runs an instance with
`--stage-limit 1000` against a copy of the state directory and asserts that the
`stage_limit_bytes` in the console equals what the operator set, that the value the device
reports for free space equals what `df -B1 --output=avail` says about the same directory,
and that the candidate is refused with `insufficient-flash` before anything is written.

---

## 10. Console and API

| Endpoint | Method | Purpose |
| --- | --- | --- |
| `/api/update` | GET | the machine: phase, promise, progress, known-good |
| `/api/update/check` | POST | arm a GitHub fetch (manual, ≥60 s apart) |
| `/api/update/manifest` | POST | offer a manifest, signature in `x-ghm-signature` |
| `/api/update/upload` | POST | one artifact chunk, `x-ghm-offset` |
| `/api/update/upload/finish` | POST | re-hash the staged file and stand ready |
| `/api/update/approve` | POST | activate, restart, open probation |
| `/api/update/discard` | POST | decline the offer, delete the bytes |
| `/api/update/restore` | POST | put the factory binary back |
| `/update` | GET | the page |

The base image has its own routes (`manager/src/base_api.zig`; design in
[cz-taw1b-ab-base-update.md](cz-taw1b-ab-base-update.md#35-console-a-signed-base-image)):
`GET /api/base` (stage, root's install report, slot view with the trial countdown),
`POST /api/base/manifest`, `/upload`, `/upload/finish`, `/discard`, `/install` (`202`;
`replace_legacy_slot=true` when the other slot is not a recorded v2), `/commit` and `/status`.
The page picks the route from the manifest's `component`.

`slots` is root's slot view only when it is complete; otherwise it is `null`, and
`slots_pending` says which kind of null. `true`: asking root again (`POST /api/base/status`,
which runs the slot script and hashes the other slot, so it is slow just after boot) can bring
the view, because root has published no report since boot (it lives on tmpfs) or its last
report has no booted slot (the slot script failed or timed out). `false`: the report is
unreadable, malformed or not root's, or `slots` is a view. `POST /api/base/status` answers with
the same body, so its answer carries the view when root produced one; when root could not, it
is a `503` whose `error` names the helper's failure. The console asks at once when the Update
page shows a pending view and at most twice more, 30 s after each failed answer and not while
its tab is hidden, then shows that code with a hint to reload. Only asks it sends count, and
the count starts again each time the page is entered (signing in again included) or a view
arrives, so a trial boot after an install in the same tab gets all three.

A report with no booted slot can still carry the trial gate's deadline. While that deadline is
ahead, the body with `slots: null` also has a top-level `trial_remaining_s`, and the page shows
"Reverts in". It names no slot, and Commit stays hidden until the view is complete.

There is deliberately no `/api/update/commit`: committing is what probation passing does,
and an endpoint that lets a console declare an unobserved release good would undo the
point of the observation window. There is also no `restore_available` field: the answer is
`known_good_factory` plus the phase, and a second field claiming the same fact is a second
thing to get wrong.

Status codes are by reason, because an operator needs to tell "not now" from "never". The names
below are the tokens the device actually emits (`update.Reason.name()` in `manager/src/update.zig`),
not the enum members in `api.zig`'s mapping:

| Status | Tokens | Meaning to the operator |
| --- | --- | --- |
| `200` | `ok` | the call did the thing |
| `400` | `manifest-refused`, `model-unknown`, `bad-request` | the document or the call is wrong; it will be wrong again |
| `409` | `update-already-running`, `no-pending-update`, `already-live`, `check-too-soon`, `clock-unavailable`, `release-ca-missing`, `digest-mismatch`, `size-mismatch`, `chunk-sequence`, `no-manifest`, `staging-missing` | the device is fine, the moment is not; retry after the thing it names |
| `507` | `insufficient-flash`, `staging-full` | the device cannot hold what you are offering |
| `503` | `helper-failed`, `restore-failed`, `record-corrupt`, `factory-app-missing`, `download-failed` | the device agreed to act and could not |

Everything else the reason field can carry — the recorded causes of a past attempt, such as
`activation-timeout`, `health-check-failed` and `rebooted-during-probation` — falls through to
`503`, because a refusal that names a cause the device could not act on is not a success.

The view reports `update_phase`, `update_reason`, `update_source`, `update_id`,
`pending_version`, `pending_counter`, `pending_bytes`, `received_bytes`, `staged_digest`,
`probation_remaining_ms`, `probation_samples`, `known_good_version`, `known_good_counter`,
`known_good_factory`, `restore_count`, `reconcile`, `reconcile_reason`, `target`, `model`,
`channel`, `base_version`, `github_available`, `github_refusal`, `manifest_refusal`,
`download_stage`, `download_next_byte`, `download_reason`, `stage_free_bytes`,
`stage_limit_bytes`, `upload_chunk_bytes`, `release_extra_anchors` — 31 in all. These are not a
fixed object
shape: a key appears when it has a meaning, and a device at rest answers with the phase, the
known-good pair and the budgets, nothing else. `download_reason`
stays visible after the attempt is abandoned: the phase says a download failed, and only
the transport token says whether that was a dead route, a hung host or a truncated answer.

The number is a fact about the code, not about this document: §10 of the OTA suite reads the key
literals `updateJson` can emit out of `manager/src/api.zig` and compares them with the fields the
page actually reads, so a status key the console ignores fails a check instead of sitting unseen in
every device answer. That is how the count got corrected here twice while it was being written.

---

## 11. How a release actually gets published

The pipeline ends where a human begins. `Release Bundle` is `workflow_dispatch`-only: it
never runs on a push, never creates a GitHub release, never signs anything and never has a
key. What it does is produce a bundle whose contents can be checked, twice, and prove the
two builds are the same bytes.

```
owner: gh workflow run release.yml -f version=2.0.4 -f counter=909004 -f channel=stable \
                             -f notes="..." -f pack=true
  ├─ pinned Zig 0.16.0, shellcheck over all four shell entry points
  ├─ SOURCE_DATE_EPOCH := the committed date of HEAD        (git log -1 --format=%ct)
  ├─ scripts/build-release-bundle.sh → /tmp/bundle-a
  ├─ scripts/build-release-bundle.sh → /tmp/bundle-b        (same inputs)
  ├─ diff -r bundle-a bundle-b                              (whole directory, no list)
  ├─ sha256sum -c SHA256SUMS
  ├─ sbom.json parses, and the manifest describes the artifact it ships beside
  └─ upload release-bundle-<version>-unsigned               (a workflow artifact)
```

### 11.1 Which bytes a CI bundle actually contains

The workflow builds the Zig daemon from `zig/build.zig` with pinned Zig 0.16.0, coreMQTT 2.1.1
and Mbed TLS 3.6.2 (both digest-checked), and passes the result to the bundle builder via
`--app-binary zig/zig-out/bin/goheishamon-zig`. The bundle script no longer builds anything for
`component=app`; a missing `--app-binary` is a configuration error that fails closed with a
message naming `zig/build.zig` as the source of the application artifact.

The bundle script validates the artifact's ABI by reading the ELF header and `.MIPS.abiflags`
section: ELF32, big-endian, EM_MIPS, MIPS32r2, O32, soft-float. A UPX-packed artifact (which
lacks `.MIPS.abiflags`) is detected before the check and skips the section comparison. The
manifest's `app_source` records the path supplied, not a claim about provenance the ELF header
cannot make.

Two consequences, written down because they bound everything else in this document:

* Every rule in the release path is exercised against the artifact's real *shape* — the asset name
  the device asks for, the size caps, the packing step, the manifest's `size` and `sha256`, the
  staging gate — against Zig bytes. Nothing here shows that a Zig-built application installs,
  boots, or rolls back on a real device; the OTA suite exercises the update path with synthetic
  artifacts.
* A bundle produced by this pipeline is a **verification prototype, not a 2.0 release
  candidate**. The Zig binary has not travelled the bundle path end to end on a runner, and no
  device has received one. What this branch shows is that the release tooling, the manifest
  format, the signature scheme, the ABI validation and the reproducibility check all work against
  the real artifact's shape.

The verification step re-derives every promise from the built files rather than trusting the
manifest: artifact size, artifact digest, the asset name and target and component and channel
from the **MIPS binary's own** `release-info` (which the script captures into the bundle as
`release-info`), the 4096-byte read limit, and the rule that the manifest must not end with a
newline the signature would have to cover. A bundle whose manifest drifted from the firmware
it claims to describe fails there, not on a device.

Packing is part of the bundle build, not a separate one. `--upx` runs `upx -f --brute` (the same
flags the `Makefile` uses) and writes straight into the bundle directory, behind a version gate on
the binary it is about to run: `upx -V` must report 4.x, because the device kernel decompresses
4.x output and nothing newer. It then runs `upx -t` on the bytes it produced, and an artifact that
does not pass its own self-test is not a release. Two properties the first version of this step got
wrong are now stated here because they were wrong:

* Packing used to happen only on the `make build-mips` path, so `--upx --app-binary X` copied X
  unpacked and wrote `packed_with_upx` anyway. The flag now means the same thing whichever way the
  bytes arrived, which is also what makes the step testable without a Go toolchain: the tooling
  suite packs the cross-built manager as a stand-in application and checks that the manifest's
  `size` and `sha256`, `SHA256SUMS`, and `upx -t` all describe the *packed* file.
* An artifact that is already packed is refused. The builder requires raw input so it can validate
  the ABI (including soft-float from `.MIPS.abiflags`) before packing. A packed artifact has no
  `.MIPS.abiflags` section (UPX removes it), so the builder cannot verify the ABI and must refuse
  rather than skip the check.

`buildinfo` records `packed_with_upx=yes|no` and `app_source=supplied: <path>`. Provenance belongs
in the bundle because the alternative is an owner guessing, a release of the month later, whether
the published bytes were built or fetched.

`sbom.json` describes the Zig daemon and its pinned dependencies (Zig 0.16.0, coreMQTT 2.1.1,
Mbed TLS 3.6.2, musl libc). It does not claim Go was used to compile the application; the workflow
builds Zig, not Go.

A CI bundle is unsigned *structurally*: it contains `manifest-stable.json.sig.REQUIRED`, a
note saying what the missing file has to be, and no `manifest-stable.json.sig`. Naming the
reminder something a device would never read as a signature is deliberate — a placeholder with
the real asset name is how an unsigned release gets promoted to `latest` by an upload step that
only checks that the file exists.

Then, on the owner's machine and nowhere else:

```
GHM_OWNER_LOCAL_SIGNING=yes ./scripts/sign-release.sh \
    --manifest bundle/manifest-stable.json --pass-entry <pass entry>
```

which reads the key from `pass` inside its own process (never through argv, never through a
pipe, never written to disk), signs the exact bytes, verifies the result against the signing
key *and* against `manager/trust/release-signing.pub`, and refuses to finish if the pinned
anchor does not accept the signature. It will not run under `CI=true` or `GITHUB_ACTIONS=true`,
and it will not run at all on the pass path unless stdin is a terminal — so the answer to "can
an agent publish a release" is no, by construction, not by instruction.

The asset list a release must have comes out of the bundle (`publish-map.txt`), not out of the
workflow file, because the names are the ones the firmware asks for. Uploading them is the
owner's act, and the fixed `latest` names have to be replaced on every release: they are
separate assets on GitHub, not aliases, and a release that updates only the versioned tag
leaves devices pointed at the old document.

## 12. What this milestone does not prove, because the board is not here

Everything below was measured or exercised on a host with a Linux filesystem, a Python mock
release host and `qemu-mips-static`. Each item says what would close it. Until then, the
claim in the previous sections is "correct on the abstraction", not "verified on the device".

| Unknown | Why the suite cannot settle it | What would close it |
| --- | --- | --- |
| JFFS2 rename durability | The candidate is switched with a same-directory `rename(2)`, which is atomic on JFFS2, and the directory is synced. What is not exercised here is a board losing power in the middle of the erase/program cycle that a rename may trigger, or `ENOSPC` arriving between writing one inode and the other. | A power-cut rig on real hardware, several hundred activations, checking the live binary's digest afterwards. |
| The flash gate against real free space | The gate is `statfs` on the staging directory and it is proven to refuse what does not fit — but the suite stages into a host filesystem, and the device's overlay has 244 KiB free today. | Run one real `check` against a release on a device and read `stage_free_bytes`. |
| Whether the kernel can decompress the packed app | UPX 4.2.4 packs 8 061 119 B to 1 981 408 B and `build-release-bundle.sh` refuses an unpacked artifact; nothing here proves the board's kernel executes a packed MIPS softfloat binary. The suite's activations use unpacked files. | Boot the packed artifact once on hardware. |
| The 16 KiB record buffer on the device | The buffer is heap — `mbedtls_ssl_setup` does `mbedtls_calloc(1, in_buf_len)` per context — so the change costs 48 bytes of `.text` and no `.bss` (§1). What is unmeasured is the runtime cost on a 16 MiB board: one server context plus at most one client context alive during a fetch, against whatever the rest of the system has left. | `ps -o rss` on a device mid-download, or a build with the counter wired to `/proc`. |
| Real GitHub TLS and redirects | The mock host presents the fixed alias path, the CDN hop, bounded ranges, wrong lengths, truncation and silence, with a certificate chain the manager validates through `--release-ca`. It is not GitHub's certificate, its chain depth, its intermediates, or its HTTP/2 (the manager speaks HTTP/1.1 and would be downgraded by a server that insists otherwise). | One fetch from a real pre-release asset, once, with a throwaway manifest. |
| Clock reality | The board has no RTC, so `issued` cannot be freshness-checked and the GitHub path stays closed unless `--release-clock` asserts otherwise. Since §5.2 the clock is load-bearing twice: certificate expiry is compared against `CLOCK_REALTIME`, so a device whose clock is behind will reject a *valid* release host as not-yet-valid. Refusing is the safe direction, but it is a refusal, not a verification, and no heuristic was substituted for the missing trust. | Observe a real device's `date` after boot on the target base image, and land a trustworthy bootstrap (RTC, or a signed time source bound to the pinned anchor). Until then the clock is a **release gate** for OTA-over-HTTPS, not a detail. |
| Root-helper crash semantics | `kill -9` in the suite lands on the manager, and the wrapper scripts make the kill happen either side of the rename. The helper's own death mid-operation, and what its `waitpid` leaves in the child, is tested by the M2/M3 helper suite rather than against a flash write. | Same power-cut rig. |

Two things that look like gaps and are not:

* **`insufficient-flash` on the current image is the expected result, not a failure.** The
  packed application needs 4 290 496 B of staging room (§9) and the overlay has 244 KiB. The
  gate says no, in numbers, before writing anything. OTA for this artifact becomes possible
  when the application shrinks or the overlay grows; both are outside M4.
* **No key ceremony tooling.** Generating the release signing key, storing it, and rotating it
  are owner acts; the repository carries only the public half. `sign-release.sh` refuses to
  invent a key, and the suite uses throwaway keys that are deleted with the work directory.

---

## 13. Evidence

Every number below is from a command that fails when a check fails; nothing is estimated
from what the author believes a suite would print. All eleven steps are from one run of one
driver, in the order given, each recorded with its own exit status: **driver steps that
failed: 0**. A suite that reports a tally and still exits 0 on a failure is not evidence, so
the exit status is quoted beside the count rather than assumed.

The certificate work took four passes over this suite and that is worth saying plainly, because every
failure was in the tests or the harness and none in the device. The first run died on a setup error:
§6b guessed which tag owned the release host, so a stale server kept `$GPORT` and the next case could
not start. The second printed six failures from assertions copied from neighbouring sections or
reading files that did not exist. The third was green (477 checks) but predated a wording change to
the Mbed TLS config header, which the digest guard caught when a later step rebuilt the libraries —
see the last bullet of §13.7. The table below is the fourth pass: **all eleven steps, one driver run,
steps that failed: 0**, after both library trees were rebuilt from the header this branch carries. A
suite that goes red because the code is wrong is doing its job; one that goes red because a test was
written from an assumption is how assumptions get caught. Both kinds are recorded here rather than
only the passing one.

| Suite | Command | Result |
| --- | --- | --- |
| unit | `cd manager && zig build test --summary all` | **178/178 tests passed**, 4/4 steps succeeded, exit 0 |
| build | `cd manager && zig build` | exit 0 |
| cross build | `cd manager && zig build -p zig-out-mips -Dtarget=mips-linux-musleabi -Dcpu=mips32r2 -Doptimize=ReleaseSmall` | exit 0, `1 525 652 B` |
| M1–M3 integration | `sh manager/tests/run.sh` | **531 checks, 0 failed**, exit 0 |
| scripts | `sh manager/tests/test_scripts.sh` | **415 checks, 0 failed** in 51 cases, exit 0 |
| gestures | `sh tests/gesture_state_machine_test.sh` | **12 tests, 12 passed, 0 failed**, exit 0 |
| MIPS under qemu | `QEMU_MIPS=/usr/bin/qemu-mips-static sh manager/tests/run_qemu_mips.sh` | **57 checks, 0 failed, 0 skipped**, exit 0 |
| OTA / release | `KEEP=1 TEST_PORT=29600 sh manager/tests/run_update.sh` | **477 checks, 0 failed, 0 skipped**, exit 0 |
| release tooling | `sh manager/tests/run_release_tooling.sh` | **157 checks, 0 failures**, exit 0 |
| lint | `shellcheck` over `scripts/build-release-bundle.sh`, `scripts/sign-release.sh`, `manager/scripts/build_mbedtls.sh`, `OS/RootFS/usr/bin/gh_update.sh` | 0 diagnostics, exit 0 |
| syscall audit | same qemu run, §5: a served session and a real login under `qemu-mips-static -strace` | 6 forbidden calls absent, `/dev/urandom` and plain `socket`/`bind`/`listen` present, within the 57 above |

### 13.1 What the OTA suite is

`manager/tests/run_update.sh` is not a unit test with the internals replaced. It starts the
real manager, the real helper and a real Python TLS server that speaks the shapes GitHub
speaks — fixed `latest` asset names, a one-hop redirect to the CDN host, `Range` requests,
short bodies, wrong lengths, silence — and drives the device through the console API the way
an operator would. Every durable transition is then interrupted with `kill -9`, and the
restarted process is asked what it thinks happened.

The sections: the device and its application; the update view before anything happens; the
release host and every way a signed document can still be wrong; the manual upload end to end;
the GitHub path and what the host sees; the host misbehaving; the certificate's dates (§6b,
`manager/tests/mkrelease.py` writes `certs/{valid,expired,future}`); durability; the way back; the
storage gate; the console page.

It ends with its own tally — `N checks passed, M failed, K skipped` — and exits non-zero when
`M` is not zero. Before that line existed the suite printed failures and still reported success,
which is how twenty-nine cascading failures from one wrong argument survived three runs
unnoticed; the exit status is now part of the test.

### 13.2 Durability, precisely

`kill -9` is applied at four points where a write has been issued and may not have completed:
bytes arriving, a candidate nobody has approved yet, the activation call before the rename, and
immediately after the rename. For each, the suite asserts the state a boot may legitimately find,
that the manager reaches it without touching the live application, and that the answer came from
the filesystem rather than from memory:

| Killed during | After boot | Live application |
| --- | --- | --- |
| download | partial candidate and its record gone, staging empty | unchanged |
| pending, before approval | offer kept, bytes re-verified against the signed digest, still approvable and then committed | unchanged |
| activation, before the rename | attempt closed as `failed`, reason `helper-failed`, reported as reconcile `aborted`, staging emptied | unchanged |
| activation, after the rename | observation window reopened, probation re-run, then committed with the counter that blocks a replay | the candidate |

### 13.3 Transport refusals are named, not just counted

A fetch that fails reports which rule it broke, because "update failed" is not actionable on a
device fifteen metres from a laptop. The suite asserts the token, not merely the status:
`release-host-not-allowed`, `release-port-not-https`, `http-status-refused`,
`range-not-respected`, `range-mismatch`, `content-length-mismatch`, `body-too-large`,
`staging-refused`, `connection-closed`, `timed-out`, `redirect-location-invalid`,
`redirect-off-allowlist`, `redirect-limit`, `dns-failed`, `tls-handshake-failed`,
`tls-certificate-invalid`.

### 13.4 The tooling suite is not the device suite

`run_release_tooling.sh` covers the release end: that the scripts read the firmware's identity
rather than restating it, that signing is impossible from a pipeline and refuses every shortcut,
that a signature is 64 raw bytes that the pinned anchor does not accept when a throwaway key was
used and says so loudly, that the same cross-check *does* accept when the anchor and the key
correspond (the throwaway public half put in the anchor file's role, §14), that a bundle is
self-consistent, that `--upx` really packed the bytes the manifest describes, that two builds of one
commit are the same bytes, and that the CI workflow's own verifier — extracted from the workflow file
and run here against both a plain and a packed bundle, with only its bundle path rewritten — rejects
a manifest whose artifact size was changed by one.

It is not the device suite, and the difference is worth naming: everything here is checked by
reading files the build produced and by cryptographic verification in Python. No device is involved,
no `update-txn` is written, and the "would a device accept this" question is answered by the same
reasoning the CI verifier uses rather than by asking a device. The refusals the bundle script
performs are asserted by running it and reading its message, which is why each case names the token
a device would have answered with (`version`, `counter`, `channel`, `notes`, `model`, `4194304`,
`component-unproven-recovery`) — a refusal that does not say which rule it enforced is not evidence
of anything an operator can act on.

### 13.5 The syscall audit, and its limits

`manager/tests/run_qemu_mips.sh` §5 runs the cross-built MIPS binary under
`qemu-mips-static -strace`, serves `/api/session` and a real login, and greps the trace for
syscalls a Linux 3.14 kernel may not have: `getrandom`, `statx`, `openat2`, `copy_file_range`,
`memfd_create`, `renameat2`. It also requires that entropy came from `/dev/urandom` and that the
listener used plain `socket`/`bind`/`listen`. All six absences and both presences are asserted as
checks, so the audit fails if the compiler ever decides to reach for a newer call.

What it does **not** cover: the download path and the activation helper. The fetch uses the same
Mbed TLS transport as the console (already traced through the handshake) plus plain `open`,
`write`, `read`, `fsync` and `close`, and the rename happens inside `/bin/sh` in the root script,
outside the traced process. Both are asserted behaviourally, not by trace.

### 13.6 The response head, and what the suite's own scaffolding had to learn

**The head is a tested thing now.** Reading it one line short was invisible on both sides of the
wire until this milestone (see §2.1), so three layers hold it in place:

* `manager/src/tests.zig` — the shared reader in `manager/src/http.zig` against a head with no
  trailing newline, a head that is only a status line, a body that begins with something that looks
  like a header, an obs-fold continuation, a duplicated `Content-Length`, and a head over the line
  budget. Absent and unusable both answer `null`; never `0`. The folding case was tightened while
  this was being written up: the original assertion held for the wrong reason, because an earlier
  field answered first, so it now also asserts a head where the *only* copy of the name is the
  folded line — an implementation that trimmed leading whitespace would report a `Content-Length`
  its sender never declared, and fail.
* `manager/src/https.zig` — the same head sliced the way `readReply` slices it, including a 206
  whose last header is `Content-Length`, which is exactly the shape that used to be lost.
* `manager/tests/m4server.py` — writes `Content-Length` **last** on every response, so the suite's
  manifest fetch, signature fetch and ranged artifact download all depend on reading a header that
  has nothing after it. If the parser regresses, the download section fails loudly instead of
  handing back a truncated page.

**The page probe is derived from the source, not from one captured response.** §10 of the suite
compares the fields `loadUpdate()` reads off the state object with the keys `updateJson` can emit,
and the element ids it writes with the ids in `index.html` (the one shell every page is served from). Most of those keys are conditional —
`download_stage` exists only during a fetch, `manifest_refusal` only after a refusal,
`github_refusal` only while the path is blocked, `download_reason` only when a step failed — so a
single snapshot could neither prove nor disprove them, and an idle one "found" seven fields missing
that the device does send, at the moment they matter.

**Five lessons from the tooling suite, recorded because each one was a false green.**

* Refusal cases originally passed their whole flag list through `build_bundle`'s positional slots, so
  `--version 1.0` arrived as a version of `--version` and a counter of `1.0`, and the cases tested a
  different bug than the one they named. `refuse_build` now supplies a known-good version and counter
  and each case overrides only what it is about.
* The oversized-artifact case originally passed the host binary, which the script refuses as "not a
  32-bit MIPS executable" long before the size gate. It now pads the MIPS artifact just over
  4 MiB, which is what the gate exists for.
* The CI verifier was run against a rewritten copy of itself: the `sed` that repointed its bundle
  path also replaced the manifest expression it was supposed to be checking. It is now copied with
  the path changed and nothing else, and the suite asserts the line count is unchanged and that the
  channel lookup is still in there — a test that mutates the code under test proves nothing.
* An override that succeeds silently is indistinguishable from a build that is fine, so
  `--allow-unproven-component` now prints the refusal token it is knowingly producing.
* `--upx` had no test because nothing here packed anything, and the reason it needed one is the
  same reason the other three do: the flag was accepted and ignored on the `--app-binary` path, so
  the bundle's own `buildinfo` claimed a packed artifact that was not packed. The suite now packs,
  and reads back the manifest, `SHA256SUMS` and `upx -t` against the packed bytes.

### 13.7 Certificate dates: the fixture, and a guard that has teeth

The defect in §5.2 was invisible to every test that existed, because nothing ever presented a
certificate that was wrong *only* about its dates. §6b of `manager/tests/run_update.sh` now does,
against three fixtures written by `manager/tests/mkrelease.py`:

| Fixture | `notBefore` | `notAfter` | Expected |
| --- | --- | --- | --- |
| `valid` | now − 30 d | now + 335 d | accepted; the offer arrives and can be declined |
| `expired` | now − 400 d | now − 30 d | `tls-certificate-invalid` |
| `future` | now + 30 d | now + 365 d | `tls-certificate-invalid` |

Each is a separate RSA-2048 key and a separate self-signed certificate with the *same* subject, the
same four SANs, the same `BasicConstraints` and the same signature algorithm — the validity window is
the only variable, which is what makes the token mean "dates". The host presents that certificate and
the manager pins that same PEM as its CA, so a refusal cannot be a trust failure in date clothing.
The suite also runs `nm` on the host `tls-probe` first, and requires `mbedtls_x509_time_gmtime`
exactly once: the shipped MIPS artifact is stripped, so the library-level witness for it lives in
`build_mbedtls.sh` (last bullet below), while this one says which half regressed if a behaviour and
a symbol ever disagree. Four things are asserted per refusal case, and the order is the point:

* the transport token is `tls-certificate-invalid` while the attempt is alive, `pending_version`
  stays empty, and `download_stage` disappears once the fetch's three-step failure budget is spent
  (`download_max_fails`), so the refusal cannot leave a permanently retrying fetch behind;
* the machine ends in phase `none` rather than `failed`, and nothing is written to the state
  directory. That is the stronger of the two claims — the reason is below, and why it was written
  wrongly on the first pass is in the lessons at the end of this section;
* **the release host answered no HTTP request at all** (`0` request records in the access log). A
  handshake that fails before the first `GET` is the observable form of "refused before staging";
* no candidate exists in the staging directory, the activation helper's report file was never
  written (so no `update-activate` ran), and the live application hashes to what it hashed before.

The `valid` row is not a formality. Every other TLS property in this suite was asserted against a
single certificate; if the harness were misconfiguring TLS wholesale, the two refusals would have
"passed" while proving nothing. The control is what makes them evidence.

What else came out of writing it — including two fixture problems and two guard problems:

* **Three assertions were wrong on the first pass, and each one was plausible.** *"The update ends
  failed"* was copied from the neighbouring transport cases, which do end `failed` — because they fail
  *after* a transaction record exists. `abortFetch()` transitions a record already in `staging`, and a
  handshake refusal happens before any manifest has been verified, so there is no record to fail: the
  machine returns to `none`, which §5 already asserts is the state after arming a fetch. *"The helper
  was never invoked"* tested whether the helper's report file existed — and it did, written by the
  activations in §4 and §5, so the case measured the suite's history instead of this request; §3's
  `refuse()` already clears that file before every variant, and §6b now does the same. The third is
  the one worth remembering: a
  final check read a poll file that the loop does not always write, `jf` raised `FileNotFoundError`,
  the traceback went to stderr, the command substitution came back empty, and **the check passed
  having tested nothing**. State is now read into variables inside the loop from responses that exist,
  and `jf()` prints `<no-response-file>` when there is no response — "the manager said nothing" and
  "nobody asked" are different claims, and any assertion that compares against an empty string was
  depending on the difference. A red test that measures the wrong thing is worse than no test; a green
  test that measured nothing is worse than that.

* **The fixture was a date bomb.** `write_server_cert` hardcoded `2026-01-01 + 365 days`. A suite
  whose trust material expires on a calendar date fails one day as a mysterious TLS error, so the
  window is now relative to the moment the fixtures are written, and §6b asserts from the PEM
  (`cert_state`) that each certificate's window matches its name — including the default host
  certificate, because a fixture that is wrong turns the refusal below it into an unexplained event.
* **A config assertion belongs in the build, not only in a test.** `manager/scripts/build_mbedtls.sh`
  already fails when a library tree does not export the symbols the manager links. It now also
  requires `mbedtls_x509_time_gmtime` from `libmbedx509.a`. That symbol exists *only* when
  `MBEDTLS_HAVE_TIME_DATE` is defined, so trimming it from the header stops the build instead of
  quietly removing expiry checking from every HTTPS fetch. The two trees this leaves side by side —
  keyed by config digest — are the proof the guard is not vacuous:

  ```
  $ nm -g build-native-manager-305aff92…/library/libmbedx509.a | grep -c mbedtls_x509_time_gmtime
  0        # the config this milestone started with: HAVE_TIME only
  $ nm -g build-native-manager-c7f6c933…/library/libmbedx509.a | grep -c mbedtls_x509_time_gmtime
  2        # with HAVE_TIME_DATE
  ```

  Both trees were rebuilt for both targets, and the same holds for the MIPS one. The cost is
  measurable and small: `1 522 964 → 1 525 652 B` on MIPS (+1 940 B `.text`, +16 B `.rodata`, +120 B
  unwind tables, §1), and the TLS probe `12 379 064 → 12 384 098 B`.
* **The digest guard earned its keep during this very change.** Rewording a comment in the config
  header changes its SHA-256, and the next `zig build` refused instead of linking the libraries that
  were built from the previous text: `Mbed TLS libraries under … were not built from this tree's
  config/mbedtls_manager_config.h (c7f6c933). Rebuild them with: manager/scripts/build_mbedtls.sh
  native` (`build.zig:69`). It surfaced as a failure in the release-tooling suite, whose bundle build
  runs `zig build` — a confusing place to find it, which is the point: the alternative is a stale tree
  that links and behaves differently from the header in review.

## 14. Not proven, and not implemented

Stated as a list rather than as a disclaimer, because the difference between "not finished" and
"not wanted" is what an owner needs to know before planning the next milestone.

**Not proven here, and it would need the hardware or the real key:**

* Acceptance of a bundle whose manifest was signed with **the production anchor**. The key is in
  the owner's `pass` store; no agent and no CI run holds it, so no test in this repository has
  ever produced a signature that `ghm-release-2026-a` verifies. What *is* proven is both halves in
  their success branch, not merely their failure branch: a device accepts a manifest signed by an
  anchor it has adopted (the OTA suite adopts a throwaway anchor with `--release-anchor` and
  installs against it), and `sign-release.sh` accepts its own signature against the pinned anchor
  file when the two correspond — proven by substituting the throwaway key's public half into the
  anchor file's role, which exercises the same blob parser, the same 32-byte decode and the same
  Ed25519 verify, and by asserting the script prints acceptance rather than the mismatch warning it
  emits for an unrelated key. What that leaves unproven is the input the owner controls: that the
  key in `pass` is the private half of the anchor in `manager/trust/`. The substitution proves the
  machine works; only the owner can prove the pairing.
* JFFS2 rename durability under a real power cut, the flash budget on the shipping image, and the
  kernel executing a UPX-packed application (§12).
* **No Zig application has ever travelled this path.** `release.yml` passes no `--app-binary`, so
  the bundler's default `component=app` branch builds the artifact with `make build-mips` (§11.1)
  and a CI bundle ships Go bytes. The `--upx` checks pack the cross-built *manager* as a stand-in
  because that is the MIPS executable this milestone builds, and the Go application's packed size
  was measured with the same tool and the same flags; neither is evidence about a Zig-built
  application. Zig artifact selection is a P4 decision, made after P3 lands, not an omission here.
* The packing checks in the tooling suite pack the cross-built **manager** as a stand-in for the
  application, because that is the MIPS executable this milestone builds. The real artifact — the
  Go application at `8 061 119 B` packed to `1 981 408 B` (§9) — was measured with the same UPX
  4.2.4 and the same flags, but never through `build-release-bundle.sh` end to end here, because
  building it means running the Go toolchain that this milestone does not own.
* **The Release Bundle workflow has never run.** It is `workflow_dispatch`-only and lives on an
  unmerged branch, so no runner has executed it. The tooling suite proves the *logic* of its
  verification step by extracting that step's code from the workflow file and running it here, and
  its build steps are the commands the suite itself runs; what that leaves unobserved is the runner
  environment — the pinned mbedTLS source fetch and digest check in `build_mbedtls.sh`, two clean
  checkouts, the whole-directory diff between passes, the artifact upload.
* What the device does when the release host is GitHub rather than the mock: the TLS posture,
  redirect shape and range semantics are reproduced, not observed. The mock now writes its headers
  in the order that broke the parser (`Content-Length` last) because that is what a CDN can do, but
  which order `objects.githubusercontent.com` actually uses was never captured from the real host.
* **Whether probation measures the thing it is meant to measure.** `update.procHealth` establishes
  that a process named `goheishamon` exists and that its utime+stime is advancing; the suite's own
  fixture is `yes` renamed to that name, a busy loop, because that is precisely what the probe reads.
  Candidate identity and event-loop readiness are therefore unproven by construction, and on a bench
  with no broker and no heat pump the probe is more likely to roll back a good, idle release than to
  promote a broken one. That is a usability failure rather than a security one, and the wiring P4
  should replace it with is §15 — not work this milestone improvised on a branch that has to agree
  with PR #26 first.

**Implemented but deliberately not automatic:**

* Nothing polls GitHub. A check happens when an operator asks, at most once per
  `app.release_check_min_interval_ms`, and the throttle and the failure budget are per process —
  a restart resets both. A background poller was not built because an unattended write to the
  application binary on a router that may be the only route to its owner is a different product
  decision, not a missing feature.
* Publishing is manual: CI builds and verifies, a human signs, a human uploads.
* Rollback is manual (`/api/update/restore`) except for the one case boot can judge for itself:
  an activation whose observation window never closed.

**Not implemented, by scope:**

* No update of the manager or the base image (`component` is `app` only, and `manifest.zig`
  refuses the others as `component-unproven-recovery`).
* No resumable download: an interrupted fetch is discarded and restarted, not continued. A
  half-written candidate is never treated as usable.
* No delta or compressed transport (UPX at build time is the only size reduction), no parallel
  range fetches, no keep-alive reuse across chunks — one short-lived HTTPS connection per
  bounded range, so a stalled read costs at most `app.release_download_timeout_ms` and cannot
  hold the single-threaded loop longer than that.
* No key ceremony tooling: generation, custody and rotation of the signing key are owner acts.
  Rotation is supported by the format (`key` names the anchor, extra anchors can be adopted at
  startup), not automated.
* No revocation list. A revoked anchor means a manager build that no longer pins it.
* No fleet view, no telemetry, no report back to the release host: the device never tells
  GitHub that it installed something.
* `/api/config` (the vendor TOML) remains a placeholder from M2; this milestone did not touch it.

---

## 15. The handoff to P4, written as a contract

This section is documentation, not work. Nothing here changes `zig/`, PR #26's files, or the shape of
the health probe: P3 (#26) is still open and the decisions below are P4's to make with P3 landed. They
are written down because each one is a fact about *this* branch that P4 would otherwise have to
rediscover by reading `app.zig`, `gh_update.sh` and `update.zig` and noticing the mismatch.

### 15.1 The names do not refer to the same program

| What | Where it is stated | Value |
| --- | --- | --- |
| the file OTA replaces | `app.default_app_live_path`, mirrored in `OS/RootFS/usr/bin/gh_update.sh` (`LIVE_PATH`) | `/usr/bin/goheishamon` |
| the file OTA rolls back to | `app.default_app_factory_path`, `gh_update.sh` (`FACTORY_PATH`) | `/rom/usr/bin/goheishamon` |
| the process probation looks for | `app.collector_daemon`, used by `status.findDaemon` | `goheishamon` |
| the Zig daemon P3 installs | PR #26: `/usr/bin/goheishamon-zig`, `/etc/init.d/goheishamon-zig` | a *different* program, alongside the Go one |

So on a device that has both: activating a release writes `/usr/bin/goheishamon`, and the observation
window then measures whatever process is called `goheishamon` — which after a switch to the Zig daemon
is not the thing the release replaced. The artifact path and the health subject are one decision, not
two: whichever binary P4 declares to be "the app component" must be the one `gh_update.sh` renames
**and** the one probation measures, or the rollback logic will faithfully undo updates it was never
asked to judge.

### 15.2 What `procHealth` actually measures today

`update.procHealth` (wired at `runtime.zig`, `Health` callback) does two things:

```zig
const pid = status.findDaemon(&.{app.collector_daemon}) orelse return .{ .running = false };
// /proc/<pid>/stat fields 14 and 15 (utime + stime), parsed after the ')' so that a comm
// containing spaces is harmless
const cpu = procCpuTime(text) orelse return .{ .running = true };
return .{ .running = true, .progressing = was == 0 or cpu > was };
```

That is *presence* plus *CPU ticks consumed*. It is deliberately conservative — it needs nothing from
the daemon, so it cannot be fooled by a daemon that lies — and it has three known blind spots, which
is why the milestone's own test fixture is `yes` copied to `$WORK/bin/goheishamon`: a busy loop,
because that is what "healthy" means to this function.

* **No candidate identity.** Any process named `goheishamon` satisfies it: an old Go daemon that
  survived the restart, a shell, or a leftover from before activation. The probe cannot tell the
  renamed candidate from an impostor, so a release that never ran can pass probation and become
  known-good.
* **No event-loop readiness.** A binary that execs and then wedges — before opening its socket,
  before reading config, in a tight retry loop against an absent broker — is *progressing* by this
  measure. Conversely, a fully working daemon that is merely idle is not.
* **A false-rollback risk in exactly the environment that has no heat pump and no broker.** If the
  collector has nothing to do, its utime+stime stops advancing, three samples report no progress, and
  the device restores the factory application after a release that was fine. In the lab, with a
  captive network and no pump on the bench, that is the normal case, not the exotic one.

### 15.3 What P4 should wire

Requirements, in the order they matter. No code for them is in this branch.

1. A **positive readiness signal the candidate emits itself**, monotonic over the observation window:
   a counter the daemon increments per completed loop iteration (a state file the manager can read
   unprivileged, or a management socket that answers with an increasing sequence). Presence and CPU
   become the fallback, not the criterion.
2. **Attribution to the activated bytes.** The helper knows which inode it renamed and which pid it
   started; probation should measure that pid — or a pid whose `/proc/<pid>/exe` resolves to the
   activated path — so a same-named process cannot stand in for the candidate. If the kernel's 3.14
   `exe` symlink cannot be relied on, carry the identity in the signal of (1).
3. **It must hold with the broker and the pump offline.** Readiness cannot depend on MQTT being
   reachable or on the serial device answering, or every bench run rolls back a good release (§15.2).
   A daemon that is up, configured, and unable to reach its broker is healthy *as software*; the
   console already reports connectivity separately.
4. **Keep the transaction semantics untouched.** P4 changes what a sample *means*; it must not change
   the three-sample window (§8), the per-call `restore_ran` rule (§7.3), the durable-record shape, or
   the `kill -9` boundaries §6.2 proves. Those are the parts of M4 that a new health signal could
   silently break, and `manager/tests/run_update.sh` is where the breakage would show up.
5. **Decide whether the Zig daemon is a new component.** `manifest.zig` accepts `component=app` and
   refuses every other value as `component-unproven-recovery` (§7.4). If P4 wants manager or
   daemon-binary updates, that is a schema decision with its own activation path and its own rollback
   story — not a value to relax because a fixture happens to send it.

Until item (1) exists, OTA on a real device is safe in the narrow sense that matters most — an
unhealthy candidate is rolled back — and wrong in the direction of rolling back good releases, which
is a usability failure rather than a security one. That asymmetry is why this milestone shipped the
transaction and left the readiness contract here.
