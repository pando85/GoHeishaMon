# M2 — minimal embedded manager

Implementation: `manager/` (Zig 0.16, no Node or framework build chain).
Design source: [device-management.md](device-management.md) milestones M1/M2,
[recovery-access.md](recovery-access.md). Prior evidence reused:
[m1-recovery-foundation.md](m1-recovery-foundation.md),
[../spike/REPORT.md](../spike/REPORT.md), [zig-migration.md](zig-migration.md).

What M2 delivers: an HTTPS manager on the module that a trusted operator can
enrol against a known device identity, sign into with a per-device password or
key-only, see device status and redacted logs, manage the SSH key list, and ask
a narrow privileged helper for five fixed operations. It also delivers the UI
skeleton for the remaining pages, which answer `501` rather than pretending.

**R04 took the key list and three of those five operations out again**
([r04-root-side-audit.md](r04-root-side-audit.md)): the process that listens on
the network must not be the thing that decides who may log in as root. Sections
below that describe the removed surface say so where they describe it.

What M2 deliberately does not deliver: network/MQTT configuration (M3), updates
and bundle upload over the LAN (M4), persistence of anything beyond the one
state file, or any non-HTTPS listener.

## 1. Build

```sh
manager/scripts/build_mbedtls.sh native            # host lib for tests
manager/scripts/build_mbedtls.sh mips              # target lib (musl, mips32r2)
cd manager && zig build                            # host:   zig-out/bin
cd manager && zig build -p zig-out-mips \
    -Dtarget=mips-linux-musleabi -Dcpu=mips32r2 -Doptimize=ReleaseSmall
```

* Zig `0.16.0` (`/usr/bin/zig`), Mbed TLS `3.6.8` pinned by source digest
  `bc54b818…9595b` in `factory/factory.env` (the single source of truth read
  by `scripts/build_mbedtls.sh`), which also fails if the
  expected symbols are missing from the produced archives.
* `build.zig` selects the Mbed TLS tree by target architecture and passes the
  header directory with `addIncludePath`. This matters: a host
  `/usr/include/mbedtls` exists on the build machine and silently wins if the
  include path is appended instead of asserted first.
* The target build is a static musl ELF (`ELF 32-bit MSB executable, MIPS,
  MIPS32 rel2, statically linked`), so nothing on the module has to be
  installed alongside it.
* MIPS needs `-DMBEDTLS_FATAL_WARNINGS=Off`: clang flags a false positive in
  `library/x509crt.c:2626` when cross-compiling 3.6.2. The warning is not
  enabled for the host build, so the flag is scoped to the target only.

### TLS configuration delta

`manager/config/mbedtls_manager_config.h` starts from
`spike/lib-config/mbedtls_minimal_config.h` — the configuration already proven
for `mips-linux-musleabi`/`mips32r2`/static musl in `spike/REPORT.md` §2 — and
adds the smallest set of symbols the manager needs. The header documents every
addition and every deliberate absence, and `scripts/build_mbedtls.sh` fails if
the resulting archives do not contain the expected symbols.

| Setting | Why |
| --- | --- |
| `MBEDTLS_NO_PLATFORM_ENTROPY` | Kernel 3.14 has no `getrandom`; entropy comes from a callback (M1 spike finding) |
| `mbedtls_entropy_add_source(ghm_entropy_source, …, STRONG)` reading `/dev/urandom`, then `mbedtls_ctr_drbg_seed` | one audited source, gated on pool bits, fails closed (`src/entropy.zig`) |
| `MBEDTLS_SSL_SRV_C`, TLS 1.2 only, AES-128/256-GCM + ECDSA only | no CBC padding oracle, no 3DES, no TLS 1.0/1.1 (the library cannot express them) |
| `MBEDTLS_SSL_IN/OUT_CONTENT_LEN = 4096` | 8 KiB of record buffers per session instead of 34 KiB; fits the module's RAM budget |
| dropped `MBEDTLS_NET_C` | sockets are made by `server.zig` directly, so no `getaddrinfo`/DNS on the request path |
| no `MBEDTLS_FS_IO`, `MBEDTLS_DEBUG_C`, `MBEDTLS_THREADING_C`, `MBEDTLS_TIMING_C` | no file I/O inside crypto, no debug output of key material, single-threaded by design |
| added `MBEDTLS_PKCS5_C`, `MBEDTLS_PK_WRITE_C`, `MBEDTLS_X509_CREATE_C`, `MBEDTLS_X509_CRT_WRITE_C`, `MBEDTLS_PEM_WRITE_C`, `MBEDTLS_PKCS1_V21`, `MBEDTLS_ERROR_C` | PBKDF2 for the password verifier, self-signed certificate creation, readable handshake failures |

`src/mbedtls.zig` is the only `@cImport` of the Mbed TLS headers in the program;
every module imports it as `.c`. Separate `@cImport` blocks produce distinct Zig
types for the same C struct, which the linker will not reconcile. In 3.6 there
is no `x509write_crt.h`: the certificate-writing declarations live in
`x509_crt.h`.

### Size budget

Measured today (`ReleaseSmall` for the target, default Debug for the host):

| Artifact | bytes |
| --- | --- |
| `goheishamon-manager`, mips32r2 musl static | 961 044 |
| same, `upx -q` | **207 764** |
| `tls-probe`, mips32r2 | 405 812 |
| same, `upx -q` | 155 680 |
| `goheishamon-manager`, host x86-64 Debug | 15 392 696 |

The UPX-compressed MIPS binary was executed under qemu and behaves identically
(`usage` exit code, `entropy-probe: ok`), so ~208 KiB is the realistic
installation footprint, plus ~700 lines of static HTML/CSS/JS embedded in the
same binary. The spike's rootfs budget is 6 464 KiB (target squashfs ~4 MiB),
so the manager is a few percent of it even uncompressed; the real partition
sizes are read at runtime from `/proc/mtd` and `statfs("/")` and reported by
the status page, and only on hardware can we say what is actually free — see
§11.

## 2. Files the manager owns

| Path (default) | Mode | Written by |
| --- | --- | --- |
| `/etc/gh/identity/device-id` | 0600 (dir 0700) | M1 `device_identity.sh`; read-only here |
| `/etc/gh/identity/https-key.pem` | 0600 | `identity` (created once, never regenerated) |
| `/etc/gh/identity/https-cert.pem` | 0600 | `identity` |
| `/etc/gh/manager/state` | 0600 | enrolment, password change, lockout counters |
| `/etc/gh/manager/authorized_keys` | 0600 | the enrolment bundle, and nothing else since R04 |
| `/etc/gh/manager/entropy-seed` | 0600 | every successful start: 64 fresh DRBG bytes for the next warm start (§7) |
| `/var/run/ghm-log-tail` | 0640 `root:ghmmanager` | helper `log-tail`: the redacted tail of a log the manager cannot read (§9) |
| `/var/run/ghm-clock-synced` | 0644 `root:root` | `ghm-ntp-hook`, never the manager: a time server has set the clock (§9) |
| `/etc/dropbear/authorized_keys` | 0600 | no manager path to it (R04): staged by the factory build, or written by a root the manager does not have |
| `/var/run/goheishamon-manager/helper.sock` | 0660 (`root:ghmsock` on the appliance) | helper |

Directories are created with `mkdirPrivate` (0700) and files with 0600; both
test suites list the identity directory and assert that no `.pem` in it is
group- or world-readable.

Nothing secret is ever written to the log or returned in a response body: the
state file stores only `kdf=pbkdf2-sha256$v=1$i=<iters>$<salt>$<hash>`, and both suites
grep the state file and the whole transcript for the test password
(`enroll: the password is not in the state file`).

## 3. Identity and TLS posture

Per-device ECDSA P-256 self-signed certificate, minted once:

* `subject == issuer == CN=<hostname>, SAN:DNS=<hostname>, SAN:DNS=goheishamon.local`
* `basicConstraints = critical, CA:TRUE, pathlen:0` and
  `keyUsage = digitalSignature | keyCertSign`. The CA bit is required so that a
  standard verifier can chain the presented leaf to the exported pin — the
  device certificate *is* the trust anchor and the leaf. `pathlen:0` says it may
  never issue a further CA. `0x20` is `keyEncipherment`, not `keyCertSign`;
  using `0x04` is what makes `openssl verify -CAfile` accept the pin.
* Validity is anchored in the past (`notBefore` 2020-09-13, `notAfter` +3650
  days) and encoded with `GeneralizedTime` digits only, because the module has
  no RTC: a `notBefore` of "now" at mint time would be in the future for any
  client whose clock is wrong, which is every client after every power cut.
* `identity.fingerprint` is the full SHA-256 of the DER; `cert-export` writes
  `goheishamon-device-cert.pem` (certificate only — the private key is never
  copied by any code path, and the export subcommand does not open it).

Verified behaviour, both in `tests/run.sh` and against the MIPS build in
`tests/run_qemu_mips.sh`:

* `tls-probe --verify --ca <exported cert> --sni goheishamon.local` → exit 0.
* the same with `--sni wrong.example` → exit 5 (hostname mismatch).
* TLS 1.2 → handshake succeeds; TLS 1.3-only client → probe exit 4
  (no shared version). 3.6.2 has no TLS 1.3 server support compiled in, and it
  cannot express TLS 1.0/1.1 at all, so those are absent by construction rather
  than disabled by configuration.

This last point is the fix for a real bug found while writing the test: the
trust anchor had been parsed inside the option-parsing block with a `defer`
scoped to that block, so `conf.ca_chain` dangled for the whole handshake and
*every* certificate verified as `not-trusted` (flags `0x8`). The assertion
looked like it passed on the way in; it was vacuous. The anchor now outlives
the handshake and the negative case (wrong hostname) is asserted alongside the
positive one.

## 4. Enrolment bundle format

USB enrolment (the only enrolment path in M2) reads a text file, `--bundle
PATH`, with a fixed 32 KiB limit and 64-line limit:

```
ghm-bundle v=1
device=<32 hex chars>          optional; refused if it does not match the local id
hostname=<label>               optional
admin_password=<secret>        at least one of admin_password / ssh_key required
ssh_key=<algo> <base64> [comment]   repeatable, <= 16 keys, <= 1024 chars each
```

Rules enforced by `src/bundle.zig` (fixture generator:
`manager/tests/mkbundle.py`, an independent implementation so the tests do not
share a parser bug with the product):

* the header line must be exactly `ghm-bundle v=1`; `v=2` is refused with a
  schema error rather than parsed optimistically, and a missing header is
  refused (`parse(&store, "admin_password=…")` → `BadSchema`).
* a value containing a CR is refused outright (`BadLine`) — the manager never
  silently strips a character that could be part of the secret. Because the
  integration suite treats a CRLF bundle as accepted-by-policy, it asserts the
  weaker invariant instead: the stored verifier must not contain a CR.
* unknown keys are ignored, not an error, so a newer bundle can still enrol an
  older manager; oversized values, too many keys, too many lines, a `device=`
  value that is not exactly 32 hex characters, and an unsupported key algorithm
  are all errors.
* `admin_password` shorter than 12 or longer than 128 bytes is refused, as is
  any password on the denylist (`changeme`, `password`, `goheishamon`, `admin`,
  `administrator`). **There is no default password anywhere in the product**: an
  unenrolled manager has no credential at all and answers only
  `GET /api/session` with `enrolled: false` and the password request below.

Enrolment parses and serialises the whole state before touching the filesystem,
then writes atomically (`state` then the key file for a first enrolment; keys
first when replacing, so a power cut in the middle cannot leave the device with
no credential at all), then clears the session table. The only other thing that
creates a password verifier is the password request confirmed by button (below).

Since R04 the `ssh_key=` lines are kept as that record and nothing more: they
describe the bundle the device was enrolled with, and no operation left on the
manager carries them to `/etc/dropbear/authorized_keys`.

### Setting a password with the button

`POST /api/password-request` lets a browser without a session propose a password. It is
installed only after a person holds WPS on the device. The reasons and the threat analysis
are in [device-management.md](device-management.md#web-password-confirmed-by-button). Not yet
tested on a board.

1. **Manager** (`src/pwreset_api.zig`). Checks Host, Origin and the `X-GHM-Password-Request`
   header, then the password rules. If root's last report says the slot is free, it asks the
   helper for `password-request`. It sends nothing: no operation takes an argument.
2. **Root** (`goheishamon-manager password-request`, `src/pwreset.zig`). Under the lock it
   shares with SSH key requests, it refuses if either kind is waiting or ended less than 30 s
   ago. Otherwise it writes `/var/run/goheishamon-manager/password-request` (root `0600`):
   a random id, the state and monotonic times. The copy the manager reads is
   `password-report` (`root:ghmmanager 0640`). Neither holds a secret.
3. **Manager.** Now derives the verifier (one KDF run) and keeps it in RAM with root's id. The
   browser gets a random token in a `Secure; HttpOnly; SameSite=Strict` cookie.
4. **Button daemon.** Blinks purple while the request is waiting. After WPS alone is held 2 to 4
   ticks and released it runs `password-confirm --press-ms <start of the press>`. That verb
   accepts only a press that began inside the window, and closes the request either way.
5. **Manager.** Looks at the report once a second. If its own id is `confirmed`, it installs the
   verifier through the enrollment journal (`Runtime.setConfirmedPassword`, intent `enrol`).
   A power cut leaves the old password or the new one, never neither. `generation` goes up,
   all sessions end, the login lockout is cleared. On a device without an owner the result is
   the same as an `intent=enrol` bundle that holds only a password. It does not keep a USB
   install on trial: that is `Runtime.signedIn()`, called by a successful login only.

If the manager restarts while a request waits, it has forgotten the verifier. Root still
records the press and the LED still blinks green, but nothing changes; the page says so.
An unreadable journal or an undelivered USB handout stops step 5 with
`enrollment-outstanding`.

### Replacing a credential locally

An enrolled device refuses a second bundle: `enroll: refused (already-enrolled)`,
plus a line naming the way to proceed. Recovery for someone who still has an SSH
key (or the console) is explicit:

```sh
goheishamon-manager enroll --bundle /mnt/usb/ghm-bundle.txt --confirm-replace
```

On the appliance the usual case, a forgotten web password, is one command over
the owner's SSH login:

```sh
ssh -t root@<device> ghm-enroll --confirm-replace   # omit the flag for a first enrolment
```

`/usr/bin/ghm-enroll` (factory overlay) asks twice with echo off (ash `read -s`:
the image has no `stty`), or takes the first line of stdin when there is no
terminal — `-t` is what gives it one, and without it the password is echoed by
the local terminal. It checks 12–128 bytes and no control characters, writes a
`ghm-bundle v=3` / `admin_password=` bundle to a 0600 tmpfs file owned by uid
423, runs the `enroll` verb as `ghmmanager` through `start-stop-daemon -c` (the
init script's privilege drop), and removes the file on every exit path. The
password never reaches a command line or the log. The hostname is kept; the
manager's key record is emptied, which changes nothing about root's SSH login
(below).

R04 removed the second line that used to follow it (`helper-call --op
install-ssh-keys`). Enrolment refreshes the bundle's key record, which is inert:
what authorises a root login is `/etc/dropbear/authorized_keys`, and the only two
ways onto that path are `FACTORY_SSH_KEYS_FILE` at build time and a console or
SSH session somebody already had.

`--confirm-replace` only ever exists on the command line. A browser can overwrite
a credential it does not know only with a press on the device (above). It replaces the key file rather than merging into it, bumps
`generation`, and drops every session. A running `serve` picks the change up on
its next request (§5), so the destroyed password stops working without a
restart; the suites assert exactly that (old password `401`, new password `200`,
old cookie `401`, `generation` 1 → 2, neither password present in the state
file). Making physical USB re-enrolment (recovery gesture, LED confirmation) the
remote flow remains M3 work.

## 5. State file format

`src/state.zig`, not JSON — the format is a flat `key=value` list, 8 KiB max:

```
ghm-state v=1
enrolled=1
hostname=goheishamon
kdf=pbkdf2-sha256$v=1$i=20000$<32-hex-salt>$<64-hex-hash>
auth=password          (or: auth=keys, when no password was enrolled)
generation=3
failed=0
locked=0
writes=12
```

`generation` is the session-invalidation counter: every password change bumps
it, and a session whose captured generation differs is dead. `writes` exists so
a reader can tell a rewritten file from a corrupt one. Any unrecognised line is
kept verbatim and rewritten on the next save (`unknown[]`), so a future manager
can add a field without a migration and an older manager will not destroy it —
asserted by `state.zig`'s own tests. A file without the header line is corrupt
and is never overwritten in place; the manager refuses to start instead.

`serve` re-reads this file at the start of every request (`Runtime.refresh`: one
`openat` of the state file per request, bounded at 8 KiB). Only
the credential-bearing fields are adopted — `enrolled`, `kdf`, `auth`,
`generation`, `writes` — while the live counters the server owns (failed
attempts, lockout, the session table) stay in RAM, because a second process
cannot know what this one has seen. A vanished file makes a running server
unenrolled again rather than keep authenticating against a verifier that no
longer exists. Without the refresh, replacing a credential over SSH would leave
the web interface accepting the password the operator just destroyed, which is
the failure this exists to prevent; two writers to one small file is an accepted
trade, and a concurrent `save` means last-writer-wins (`writes` makes that
visible in the file, and the CLI and the server are never expected to write in
the same second).

## 6. HTTP surface

Up to `app.max_connections` (8) connections multiplexed with `poll()` on one
thread, listen backlog 16. The TLS handshake and the wait for a request head are
nonblocking, so an idle, preconnected or deliberately slow client holds one slot,
not the server; once a head is complete the body, handler and response run to
completion, so handlers stay single-threaded. When every slot is taken, the
connection idle the longest is closed to make room. HTTP/1.1 keep-alive (idle
limit `keepalive_idle_ms`, 15 s), TLS 1.2 session-ID resumption from a small
bounded cache (no session tickets), `TCP_NODELAY`. No pipelining (a pipelined
request is answered and the connection closed), no chunked request bodies,
`Content-Length` required for methods with a body. HEAD responses and `400`s
close the connection. `--max-connections N` is a test aid: `serve` exits after N
answered connections have ended.

Why: with one connection at a time and `Connection: close`, every asset and API
call paid a full ECDHE-ECDSA handshake in series, and any browser socket that was
opened but not yet used (preconnect, a parallel asset fetch) stalled every other
request for up to the 15-20 s read/handshake timeouts; with a backlog of 4, SYN
retransmits added seconds more. On the device that compounded to minutes per page.

| Method | Path | Auth | Notes |
| --- | --- | --- | --- |
| GET | `/`, `/status`, `/access`, `/network`, `/mqtt`, `/update` | optional | five static pages; the last three are honest placeholders |
| GET | `/api/session` | no | `enrolled`, `authenticated`, `password_login`, `csrf`, `csrf_header` |
| POST | `/api/login` | no | 200 rotates the cookie and CSRF token, 401 wrong password, 403 `password-login-disabled`, 409 already signed in, 429 locked |
| GET | `/api/password-request` | no | to the browser that asked: `state` = `pending`, `confirmed`, `expired`, `refused` or `failed`, with `reason` and `remaining_ms`; `lost` after a manager restart. To anybody else: `other` or `none`, with `wait_ms` |
| POST | `/api/password-request` | `X-GHM-Password-Request` header, then a WPS press | `new_password`, `confirm_password`. 202 and the token cookie; 400 for a password the rules refuse; 409 `request-pending` / `ssh-key-request-pending`; 429 `quiet-period` / `slow-down`; 503 when root cannot be asked |
| POST | `/api/logout` | session + CSRF | gated like any mutation |
| GET | `/api/status` | session | device id, versions, uptime, daemon liveness, memory, flash, log tail, `collector` (§9) |
| GET | `/api/config` | session | the collector's settings as it loaded them, read only, credentials masked (§9) |
| GET | `/api/cert` | session | PEM of the certificate (public only) |
| GET | `/api/led` | session | the bottom-LED mode in effect, from root's report: `mode` (`link`/`network`/`off`, or `null` when root could not read the config safely), `source` (`set`, `default`, `invalid`, `unsupported` for a file where a string may span lines (a `"""` or `'''` anywhere, or a quote left open on any line), `missing`, `unreadable`), `why` (the source in words), `modes`, `applies_within_s` |
| POST | `/api/led/apply` | session + CSRF | `mode` = exactly `link`, `network` or `off` (else `400 bad-mode`); runs the helper operation of that name, `200 {"ok":true,…}` once root's report agrees (`503 led-mode-unconfirmed` if it does not); `409 config-missing`/`config-unsafe`/`config-unsupported`/`config-too-large` when root ran and refused (nothing changed, retrying will not help); `500 config-write-failed` when root could not write the new file (nothing changed, a retry may work); `500 led-mode-unavailable` when root could not be asked for the status read before the change (nothing attempted); `429 slow-down` within 2 s; `503 <helper code>` when root did not answer the change, in which case the outcome is unknown. Only a `503` means the outcome is unknown |
| GET/POST | ~~`/api/keys`, `/api/keys/add`, `/api/keys/remove`~~ | — | removed by R04; they answer `404 no-such-endpoint`, signed in or not |
| POST | `/api/password` | session + CSRF | `current_password`, `new_password`, `confirm_password` |
| POST | `/api/restart-app`, `/api/reboot` | session + CSRF | helper operations (`/api/keys/apply`, `/api/ssh/start`, `/api/ssh/stop` removed by R04) |
| any | `/api/network`, `/api/mqtt`, `/api/update` | — | M2 answered `501`; M3 and M4 replaced them (docs/m3-config-recovery.md, docs/m4-ota.md). `/api/config` was `501` until the collector view below |
| any | anything else | — | `404 no-such-endpoint` / `no-such-page` |

Every response carries:

```
Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self';
  img-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none';
  base-uri 'none'; object-src 'none'; frame-src 'none'
X-Content-Type-Options: nosniff
X-Frame-Options: DENY
Referrer-Policy: no-referrer
Cache-Control: no-store
```

except `/static/*`, which carries `Cache-Control: no-cache` and an `ETag` (a
SHA-256 prefix of the embedded bytes) and answers `If-None-Match` with an empty
`304`. Cache-busting is automatic: changed asset bytes mean a changed tag, so no
versioned URL is needed (a `?v=` suffix is harmless: the query is not part of the
route).

No external asset, no inline script, no CDN: `web/assets.zig` embeds the seven
files at build time, so the device needs no network access to serve its own UI.

`HSTS` is **not** sent, on purpose. The device is reachable at a `.local` name
and at raw addresses on a link-local network; a `max-age` sticky directive from
a self-signed certificate on `192.168.1.x` can lock a browser out of a future
legitimate plaintext endpoint (captive portal, factory recovery) with no way for
the owner to undo it. The manager does not serve plaintext at all, so it does
not need to protect a downgrade it does not offer. If M5 decides to add it,
`src/api.zig` is the single place to change.

### Request limits

| Bound | Value |
| --- | --- |
| request line + headers | 16 KiB → `431` |
| body | 64 KiB → `413`, refused on `Content-Length` before reading |
| header lines / header value | 48 / 4 KiB |
| cookies | 8, header ≤ 4 KiB |
| form fields / name / value | 16 / 64 / 4 KiB |
| request target | 2 KiB |
| head read rounds / body rounds | 64 / 256 |
| total service time for one request | 30 s hard deadline (`CLOCK_MONOTONIC`) |
| files parsed | state 8 KiB, identity 4 KiB, bundle 32 KiB, log tail scan 64 KiB |

A request that exceeds a parse bound is answered with a code that matches the
reason: `431` for an oversized head, `413` for a declared body over the limit,
`400 malformed-request` for everything the parser rejects (bad target length,
`Transfer-Encoding: chunked` — deliberately unsupported, non-digit lengths).
Once the head/body round caps or the 30 s deadline are hit the connection is
closed without a reply rather than kept open: a bound that requires the client
to cooperate is not a bound. The deadline clamps the handshake, read and write
timeouts together (`Server.deadline_ms`), so a client that trickles one byte
per second cannot hold a slot for longer than 30 s no matter which phase it
stalls in.

`Content-Length` parsing distinguishes four cases deliberately: absent (`.absent`
— allowed on GET, `400` on POST), non-digit or empty (`.invalid` → `400`, e.g.
`-1`), more digits than the limit (`.too_large` → `413`), otherwise the value.
A leading zero is `invalid` rather than `ok`, because `parseU64Strict` rejects it
elsewhere and the two parsers must agree on the same header. The bound is
compared against `max_body_bytes`, not `maxInt(u64)`: `usize` is 32 bits on the
target, and an expression that cannot represent the comparison silently
mis-accepted values on the MIPS build until it was caught at compile time.

### Host, Origin, CSRF

A request that carries a session cookie must pass three gates before any state
changes (`src/api.zig`, `src/hostcheck.zig`):

1. **Host** must be present and well-formed (bounded, no userinfo, path, escape
   or control characters, valid port); a malformed one → `421`. Any name is
   accepted: hostname pinning was removed so the console works under whatever
   name or address the LAN, a VPN or a router's DNS gives the device. The DNS
   rebinding defence it provided is traded away; what remains is the
   SameSite=Strict HttpOnly cookie (bound to the name the operator logged in
   on), the CSRF token, the Origin check below and the self-signed certificate
   warning.
2. **Origin**, when present, must match the Host *including the port*.
   `https://goheishamon.local` against `Host: goheishamon.local:18667` is a
   mismatch — this is what caught the integration suite's own tests when they
   used the wrong port, and it is the correct behaviour, not a bug.
3. **CSRF token** must equal the one bound to the session and arrive in
   `X-GHM-CSRF`. Missing or wrong → `403 csrf-missing` / `csrf-wrong`.

`POST /api/password-request` has no session either. It needs the custom header
`X-GHM-Password-Request` instead, which another site can only send after a preflight that
this server refuses, and it changes nothing without a press on the device.

`POST /api/login` is the one other mutation with no CSRF token requirement, and that
is deliberate: at login time there is no session and therefore nothing to
protect — the attacker's request would gain them nothing they do not already
have to type, and the same-origin Host check plus the lockout counter is what
matters there. The token is issued *with* the new session. Documented in
`src/api.zig` so nobody "fixes" it later.

Sessions live only in RAM (`src/sessions.zig`): 8 slots, 30 min idle, 12 h
absolute, timed with `CLOCK_MONOTONIC` because the board has no RTC and a wall
clock that resets to 1970 must never be able to extend a session. The store
keeps SHA-256 of the token text, never the token itself: a state dump cannot be
turned into a cookie. Token and CSRF rotate together on login; a full table
evicts only anonymous slots, so an attacker cannot log out the operator by
opening sessions.

## 7. Password verification and calibration

PBKDF2-HMAC-SHA256 (Mbed TLS `MBEDTLS_PKCS5_C`), 16-byte salt from the audited
entropy source, 32-byte output, compared with a constant-time function
(`src/ct.zig`). A request never reaches the KDF unless a password can exist at
all: an unenrolled device and a key-only enrolment are refused before any
hashing (`not-enrolled`, `password-login-disabled`), so the expensive path
cannot be provoked on a device that has no password to check, and the throttle
runs before evaluation so a locked device costs nothing to poke. On top of that,
`login_min_interval_ms` (250 ms) spaces consecutive evaluations, which is what
keeps one client from burning the CPU the serial loop needs. `src/kdf.zig` refuses to use
`std.Random`; every byte comes from the CTR_DRBG seeded below, and
`entropy.init` fails closed (exit 3) when it cannot be seeded.

### Startup entropy and the seed file

The board has no RTC and no hwrng, and kernel 3.14 has no `getrandom`. The DRBG
is seeded one of two ways (`src/entropy.zig`):

* **Warm start** — `entropy-seed` in the state directory (64 bytes, 0600, this
  uid, in this uid's own 0700 directory, opened without following a link) is mixed
  with whatever `/dev/random` returns without waiting (up to 32 bytes) and 32
  bytes of `/dev/urandom`. No wait: milliseconds.
* **Cold start** — no usable seed file (first boot, factory reset, a failed
  rewrite). The manager collects 32 bytes of kernel-credited entropy from
  `/dev/random`, non-blocking, polling every 200 ms within a 240 s budget, and
  mixes them with `/dev/urandom`. On the board's measured refill of a few bits/s
  that is about half the 64 bytes earlier releases waited for after a power cut.

After every successful seed a fresh 64-byte file is drawn from the DRBG and
renamed into place, so no seed is the warm start of two boots; if the rewrite
fails the old file is removed and the next start is cold. A verb run as another
account (root) neither reads nor writes the manager's seed. Seed bytes are never
logged — only which path was taken and how long it took
(`entropy: seeded from the seed file plus N kernel and 32 urandom bytes in T ms`).

Read-only verbs do not seed at all (v2.1.2): `cert-export`, and `identity` when the key
pair and certificate already exist, read the files and print without touching the DRBG or
the seed file. Run as root, `identity` used to take the cold-start path (root cannot read
the manager's seed) and waited about 76 s on the board for a fingerprint it only had to
read. `identity` on a device with no key pair yet still takes the gate, because it mints
one. The pair-matches-certificate check stays with `serve`.

The trade-off: someone who can read `/etc/gh/manager` offline (the flash, or root
on the box) learns most of the next boot's seed input. That attacker already holds
the HTTPS key and the state file in the same directory tree, so the seed file adds
no new secret to steal. The `/dev/random` and `/dev/urandom` bytes mixed in at every
start still differ per boot. With neither a seed file nor any kernel entropy within
the budget, the manager still refuses to start (exit 3), and procd retries.

`entropy_avail` is a diagnostic (`entropy_bits` in status, `entropy-probe`) and
gates nothing. Earlier releases logged `entropy: pool below minimum` on every cold
start: the estimate was read straight after the seed collection, which is the read
that empties it. That line was a false alarm that gated nothing, and it is gone.

Calibration with `kdf-bench --target-ms N`, on the MIPS `ReleaseSmall` binary
under qemu-user TCG (host: AMD, 16 threads — the numbers below are the emulated
ones that matter for the module):

| target | iters (qemu mips32r2) | iters (host x86-64) |
| --- | --- | --- |
| 100 ms | 16 000 | — |
| 250 ms | 41 000 | 250 000 |
| 500 ms | 71 000 / 90 000 (two runs) | 500 000 |
| 1000 ms | 166 000 | — |

`app.kdf_default_iters = 20000`, i.e. the ~120 ms point of the emulated curve.
It is a deliberate floor, not a target: qemu TCG is roughly 10× slower than the
module's single core for this workload, so a count calibrated under emulation
overestimates what the device can afford per login. The real number has to be
measured on hardware at first boot (`kdf-bench --target-ms 250`, written into
the state file by `enroll`), which is a hardware-gated item (§11). `--kdf-iters`
exists for the tests, which use 2000 so that 215 assertions about lockout and
throttling finish in reasonable time; that is a test seam, and the shipped
default ignores it.

## 8. The privileged helper

The manager process is unprivileged. Privileged work goes through the same
binary running as a second subcommand, reached over a unix socket:

```
goheishamon-manager helper --socket PATH --allow-uid UID [--allow-uid UID …] [--dry-run]
goheishamon-manager helper-call --socket PATH --op NAME
```

* `SO_PEERCRED` on the accepted socket gives the peer's uid; the allowlist must
  be non-empty or the helper refuses to start. Unknown uid → exit 5 with
  `uid-not-allowed`, which `tests/run.sh` asserts with a deliberate foreign uid.
* The argv for each operation is a compile-time constant table (`src/helper.zig`);
  no request data ever reaches a program path, an argument, or a shell. M2 shipped
  five operations: `restart-app`, `reboot-module`, `install-ssh-keys`, `start-ssh`,
  `stop-ssh`. R04 deleted the last three from the `Op` enum rather than disabling
  them behind a flag, so `helper-call` refuses them where it refuses a made-up
  word — before it opens the socket. `tests/run.sh` asserts that identity, and
  that every operation still reachable over a fully trusted connection runs one of
  six packaged programs, none of which is the SSH server.
* `install-ssh-keys` used to be one copy between two constant paths —
  `/etc/gh/manager/authorized_keys` → `/etc/dropbear/authorized_keys`. Under
  `--dry-run` the planned command is logged (`helper: exec …`) and nothing is
  executed, which is what lets the suite assert the exact argv. The copy was the
  whole of M2's privilege escalation and R04 removed it: a fixed argv and a peer
  check make a call *narrow*, they do not make the authority *separate*.
* Framing: one newline-terminated line (`helper.framedRequest`), then
  `shutdown(SHUT_WR)`. Oversized request → `413`-equivalent refusal, unknown op
  → exit 2, denial → exit 5. No TLS, no secrets on the socket: the socket's
  filesystem permissions and the peer-uid check are the whole boundary, and the
  manager's own process is the only permitted peer in the intended deployment.
* `log-tail` is the one operation that runs no program (`Exec.native`): the
  helper itself reads the tail of `/tmp/log/messages` (plus `messages.old` when
  the current file is short, i.e. just after logd rotated it), opened without
  following a link and believed only as a root-owned, single-link regular file
  that is not group- or world-writable. It redacts it with the status page's own
  `src/redact.zig`, then writes `/var/run/ghm-log-tail` atomically as `root:ghmmanager`
  0640. The request carries no path, line count or other parameter, and the reply is the usual
  fixed token. Paths come from `--log-path` / `--log-tail` at helper start, for
  tests. Under `--dry-run` it logs `helper: native log-tail` and touches nothing.
* There is no `sudo`/setuid helper and nothing that takes a password: the
  manager cannot become root, only ask for one of a fixed list of things.

## 9. Status page and log redaction

`GET /api/status` returns `device_id` (read from M1's `/etc/gh/identity/device-id`,
never recomputed), `manager_version` (the release version passed as `-Dversion`),
`base_version` (`/rom/etc/gh/base-version`, written by the factory build and read
by root's activation policy from the same path), `model` (the compiled-in model id
`cz-taw1b`, which is what release manifests name) and `board` (the raw
`/tmp/sysinfo/model` string, informational only), `app_version` (the version of
a committed update, else `/etc/gh/app-version` from the image, else `null`),
`clock_synced` (true when a time server has set the clock — the root-owned
`/var/run/ghm-clock-synced` marker that `ghm-ntp-hook`, BusyBox ntpd's `-S`
program, writes on a step or a stratum below 16 — or when `--release-clock`
asserts it; the GitHub update path is gated on it),
`uptime_sec`, `entropy_bits`, `mem_total_kb` / `mem_available_kb`,
`overlay_free_bytes` / `overlay_total_bytes` (`statfs` on the overlay mount),
`flash_total_bytes` (the sum of the top-level `/proc/mtd` partitions; the nested
`rootfs_data` is not counted twice), `log_source` (`ok`, `missing` or `unreadable`),
`daemon_running` / `daemon_pid` (a bounded `/proc/*/comm`
scan for `taw2mqtt`), `sshd_running` / `sshd_listening`, `log` (tail) and
`log_lines_dropped`. `ssh_key_count` and `ssh_key_file_present` were removed by
R04: the manager no longer reads the SSH server's key file, and `sshd_running`
stays because observing whether the owner's own SSH is up is not authority over
it.

Missing data is reported as `unknown` / `unavailable` rather than as zero — the
difference between "no daemon running" and "we could not look" is the whole
point of a status page. The log tail reads at most 64 KiB backwards, keeps 200
lines of at most 512 bytes, caps the response at 32 KiB, and counts what it
dropped so the UI can say so.

The tail is rotation-aware: when the current file holds less than the window,
the rest comes from the end of `messages.old`, never across a symlink and never
from the same file twice. On the appliance logd recreates `/tmp/log/messages` as
`root:root 0600` at every rotation, so after the first one the manager (uid 423)
can no longer open it. When the direct read is `unreadable`, `GET /api/status` asks
the helper for `log-tail` (at most once every 2 s; the manager is a single
thread and the op is bounded at 64 KiB) and reads the mirror
`/var/run/ghm-log-tail` instead. It believes the mirror only as `root:ghmmanager`
0640, single-link, regular, with an exact `#ghm-log-tail v=1 state=… dropped=N`
header, and it redacts the mirror again. If the helper is down or the mirror fails
a check, `log_source` stays `unreadable`; a mirror that says `missing` is reported
as `missing`.

Every line passes `src/redact.zig` before it leaves the process:

* `key=value` / `key: value` for any of 20 secret key names (`password`,
  `passwd`, `pass`, `psk`, `secret`, `token`, `apikey`, `api_key`,
  `authorization`, `cookie`, `session`, `private_key`, `client_key`,
  `clientkey`, `certificate_key`, `user`, `username`, `mqtt_password`) →
  `key=[redacted]`. The key match is word-bounded, so `serial=` inside a longer
  token cannot hide a secret behind a prefix.
* standalone blobs that are ≥80% hex, or ≥24 chars ending in `=` (base64
  padding), or ≥32 chars that are ≥60% digits → `[redacted]`. That catches a
  salt or digest printed by a third-party daemon with no key name at all, while
  leaving ordinary words and MAC addresses alone.
* the redactor is applied to the manager's *own* log writes as well, so a
  future accidental `logMsg("password=…")` cannot leak.

Both suites assert the negative: after a login with the wrong password, a
password change, and a full status read, the transcript and the server log
contain neither the enrolled password nor the new one nor the session cookie
value.

The syscall audit in §11 is what found a real inconsistency here: the status page
was reading the compile-time default `/etc/gh/manager/authorized_keys` for
`ssh_key_file_present` while the key list itself came from `--state-dir`, so with
any other state directory the field described a different file from the count
next to it. `apiStatus` now derives the path from the runtime configuration
(`rt.keysPath`), and the re-run trace shows zero opens of the default path and
two of the configured one. R04 then removed both fields and the read with them,
which retires the inconsistency by removing the thing it was inconsistent about:
the status page now observes the daemon and nothing about the keys.

### The collector's health and settings

`collector` is the collector's own record, read from
`/var/run/goheishamon-status/health.json` (`--collector-status-dir` overrides the
directory; tests only). How that directory comes to be readable by this uid and
nobody else is in docs/p4-daemon-progress.md, "Group-read mode". The manager only
reads it (`src/collector.zig`):

* opened `O_NOFOLLOW | O_NONBLOCK`, then believed only if it is a regular file
  owned by the collector uid (422) and the manager gid (423), mode exactly 0640,
  one link, at most 1024 bytes;
* the writer's `pid` and `start_ticks` are checked against `/proc/<pid>/stat`
  and `boot_id` against the kernel's;
* age is `CLOCK_MONOTONIC` now minus the record's `mono_ms`, against its own
  `stale_ms` (default 5000);
* the broker stage and the operating mode are mapped to the manager's own
  strings; nothing from the file is echoed as text.

| `collector` | when |
| --- | --- |
| `null` | no status directory: this image has no collector view |
| `state: "missing"`, every other field `null` | directory unreadable, no record, a record that fails any check above, garbage, another boot |
| `state: "stale"`, values as last written | older than `stale_ms`, or its writer is no longer that process |
| `state: "ok"` | otherwise |

```json
"collector":{"state":"ok","age_ms":10,"up_ms":360000,"polls":720,"frames":700,"sent":15000,
  "pump_online":true,"mqtt_online":true,"broker_state":"online","last_frame_age_ms":310,
  "last_publish_age_ms":110,"readings":{"outdoor_temp":-7,"inlet_temp":30,"outlet_temp":35,
  "outlet_target_temp":36,"dhw_temp":48,"dhw_target_temp":50,"compressor_hz":42,
  "operating_mode":"Heat+DHW","heatpump_on":true,"defrosting":false}}
```

`readings` is `null` until the collector has seen a frame; each value inside it is
`null` when the decoder had none. `sent`, the ages, `mqtt_online` and
`broker_state` are `null` from a collector too old to write them.

`GET /api/config` is the collector's `settings.json` from the same directory, under
the same checks, shaped for the console:

```json
{"source":"ok","path":"/etc/config/goheishamon.toml","items":[
  {"section":"serial","key":"Device","value":"/dev/ttyS0","secret":false},
  {"section":"mqtt","key":"MqttServer","value":"broker.lan","secret":false},
  {"section":"mqtt","key":"MqttLogin","value":"********","secret":true},
  {"section":"mqtt","key":"MqttPass","value":"********","secret":true},
  {"section":"tls","key":"MqttUseTLS","value":"false","secret":false}]}
```

* `source` is `ok`, `missing` (no view, or one left by a collector that is no
  longer running or from another boot) or `unreadable` (present but failing a
  check or not parseable); `items` is empty unless `ok`, and `path` then falls
  back to `/etc/config/goheishamon.toml`.
* Redaction is an allowlist in the manager: a value is shown only for an option
  `src/collector.zig` lists as safe (serial, log level, broker host/port/client
  id/keepalive/topics, TLS switches and certificate *file names*, integration
  switches). `MqttLogin`, `MqttPass`, and any key the manager does not know (shown
  under section `other`) come back as `"********"` with `secret: true`, whatever
  the file says. The collector already writes those two as `null`, so a bug on
  either side alone does not leak the password; unit and api tests plant
  sentinel values in the file and assert they never reach the reply.
* `GET` only; there is no write path. The TOML itself (`root:goheishamon 0640`)
  is never opened by the manager.

`GET /api/mqtt` carries the same view as `collector`, shaped for the MQTT page:
what the collector actually connected with, next to what this console manages
(which, until the first save from the console, is nothing: the collector keeps
its own settings file).

```json
"collector":{"source":"ok","host":"broker.lan","port":1883,"topic_base":"panasonic_heat_pump",
  "set_base":"panasonic_heat_pump/commands","client_id":"heishamon","keepalive":60,"tls":false,
  "readonly":false,"username_set":true,"password_set":true}
```

Every value is from the allowlist above, or `null`; credentials come back only as
`username_set` / `password_set`, from the collector's `"set"` flag
(docs/p4-daemon-progress.md), never as text. The page labels the two cards "What
the collector uses" and "Managed by this console". The Network page already
separates the live network from the settings it manages, and is unchanged.

## 10. Test evidence

| Suite | Result | What it proves |
| --- | --- | --- |
| `zig build test --summary all` | **70 pass / 0 fail** (28 ms, 8 MiB) | parsers, redaction, constant-time compare, cert profile, session eviction, state round-trip, bundle rules, host/origin matching, helper argv |
| `manager/tests/run.sh` | **232 checks: 232 passed, 0 failed, 0 skipped** | live TLS client against a real server: enrolment, login, wrong password ×5 → lockout that survives a restart, key-only enrolment refuses every password, CSRF rejection, oversized head 431 / oversized body 413, missing and malformed `Content-Length`, Host/DNS-rebinding refusal, cookie attributes, password change invalidates all sessions, redaction, log tail, helper allow/deny, `501` placeholders, credential replacement against a running server |
| `manager/tests/run_qemu_mips.sh` | **56 checks: 56 passed, 0 failed, 0 skipped** | the shipping MIPS binary under qemu-user: entropy probe ok and fails closed with `--urandom /dev/null`, identity files 0600, `cert-export` parses in openssl with `CA:TRUE, pathlen:0` + `Certificate Sign`, `kdf-bench` usable, enrolment, re-enrolment guard and TLS pin verify + wrong-hostname refusal, TLS 1.2 accepted / 1.3 refused, session rotation, oversized limits, `501`s, helper allow/deny, syscall audit |
| `shellcheck -s sh -S warning` | clean | both suites and `build_mbedtls.sh`; the remaining `info`/`style` notes are intentional (exit codes are checked through `$?` immediately after the command, and `ls` is used on generated filenames) |

Negative entropy path: `manager --urandom /dev/null entropy-probe` exits **3**
with a named reason; the same seam is used by the unit tests
(`setUrandomPath`) so the fail-closed behaviour is asserted, not assumed.

Two harness lessons are recorded in the scripts because they changed results:

* background instances must be started as `( exec "$@" ) &`, otherwise `$!` is a
  shell, not the manager, and `kill` leaves the server listening — which then
  answers the *next* test's port and produced a run full of `handshake failed
  (-0x6800)` noise. Instances are stopped from `$WORK/pid.<tag>` files;
  `pkill -f` matches the suite's own command line and kills the suite.
* tests stay sequential and leave ≥0.4 s between logins
  (`login_min_interval_ms = 250`).

## 11. Syscall audit for Linux 3.14

`qemu-mips-static -strace` on the running server (identity + login + status
requests, 6 385 recorded lines, and the automated run repeats the same shape):

```
read close openat clock_gettime64 munmap mmap2 poll recvfrom sendto
getdents64 write rt_sigaction open fsync accept prlimit64 fcntl64
statfs64 socket sigaltstack set_tid_address set_thread_area setsockopt
sched_getaffinity rt_sigprocmask
```

Absent, as required: `getrandom` (0 hits), `statx` (0), `openat2` (0),
`copy_file_range` (0), `memfd_create` (0), `renameat2` (0), `rseq` (0),
`futex`/`futex_time64` (0 — the program is genuinely single-threaded).
`/dev/urandom` is opened exactly once per process, and the only sockets are
plain `socket`/`bind`/`listen`/`accept`. Everything else in the list is older
than 3.14 (`prlimit64` is 2.6.36, `openat` 2.6.16, `statfs64` 2.6.x).

`run_qemu_mips.sh` asserts the absence of each post-3.14 name and the presence
of the `/dev/urandom` open, so this is a checked property, not a one-off note.

**One caveat that only hardware can close.** Zig 0.16's musl for
`mips-linux-musleabi` is a 64-bit-`time_t` build (`_Static_assert(sizeof(time_t)==8)`
compiles for this target). Its `clock_gettime` therefore tries the
`*_time64` syscall *first* — the trace's 84 `clock_gettime64` lines are that
path, and qemu answers it. On 3.14 the call returns `-ENOSYS`, and
`musl/src/time/clock_gettime.c` falls back to the legacy 32-bit
`SYS_clock_gettime`, so the manager still works; but the fallback itself is
never exercised under qemu (the trace shows no legacy call at all, which is
exactly what a working time64 path looks like). The same reasoning applies to
any future `poll`/`ppoll`/`futex` time64 use; today none of those paths is
reached. This needs confirming on the real kernel or on system QEMU with a
3.14 kernel — the plan already lists that pair (§ "Test matrix",
device-management.md line 154).

## 12. Hardware-gated items

These are stated as unverified rather than assumed, because they cannot be
checked on a development host:

1. **Entropy at cold boot.** Measured on the module: the 64-byte `/dev/random`
   seed earlier releases collected took ~127–160 s after a power cut. A warm start
   from the seed file (§7) does not wait; a cold start (first boot, factory reset)
   still collects 32 bytes, about half that wait. The start-up wrapper retries a
   failed attempt and procd respawns it; `entropy-probe`'s exit 3 is the hook.
2. **KDF cost on the real CPU** (§7) and the resulting `kdf-iters` written to
   the state file.
3. **mDNS and browser trust.** `goheishamon.local` is only resolvable if a
   responder runs on the LAN; nothing here verifies that. Certificate trust
   always requires the owner to import the exported pin — the UI says so instead
   of implying a CA.
4. **dropbear key-only enablement.** R04 removed the helper's ability to install
   the key file or start and stop the service; `/etc/init.d/dropbear` now starts a
   daemon only when a root-owned, bounded, public-key-only
   `/etc/dropbear/authorized_keys` is already in place, and the packaged config
   states the password and forwarding posture. What remains untested on hardware
   is that the vendor binary honours those options — see the Dropbear section of
   [dependency-audit.md](dependency-audit.md).
5. **procd / privilege model.** The intended supervisor, uid allowlist value,
   socket path, and restart semantics are all defaults that must be set by the
   init script; `--allow-uid` refusing to start empty is the only guarantee.
6. **Real flash and RAM numbers and `/proc/mtd`.** The log path is confirmed on
   the device: `/tmp/log/messages`, written by `logread -F … -S` and rotated to
   `messages.old` as a new `root:root 0600` file, which is why the status page
   falls back to the helper's `log-tail` mirror (§9).
7. **Watchdog behaviour during long KDF evaluations** — 20 000 iterations is
   ~0.1 s under emulation but must be measured against the boot watchdog.
8. **The 3.14 `*_time64` → legacy fallback** (§11).

## 13. Known limitations, by design

* `serve` multiplexes up to 8 connections but runs one request at a time: a
  slow handler (an apply, a KDF) delays the others, a waiting socket does not.
* No TLS session tickets, no renegotiation, no client certificates. Management
  authentication is at the HTTP layer. Session-ID resumption only.
* No HTTP body for `GET`, no compression, no pipelining: the UI is 7 files and
  the payloads are small. Request buffers are fixed and static (16 KiB of head
  per slot, one shared 64 KiB body buffer); Mbed TLS allocates its per-connection
  record buffers (about 20 KiB each) from the libc heap.
* Password change returns `reauth_required` and clears the cookie rather than
  keeping the operator signed in.
* `overlay`/`flash` numbers are best-effort; if they cannot be read the page
  says `unavailable`.
* The manager cannot wipe itself back to an unenrolled state; that is the
  factory-reset work in M3. What it does support is a local, explicitly confirmed
  replacement of the credential and key list (§4), which is the case an owner
  with an SSH key actually needs, and a new password confirmed on the device.
* Re-enrolment changes only `/etc/gh/manager/authorized_keys`, and since R04 that
  file changes nothing else: it is the bundle's record, not an input to root
  access. Who may log in as root is decided by `/etc/dropbear/authorized_keys`,
  which the manager cannot write and `/etc/init.d/dropbear` requires before it
  will start a daemon at all. Key-only SSH is base-image configuration, not the
  manager's (§12.4).
