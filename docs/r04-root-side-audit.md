# R04: root-side inputs, audited under a compromised manager

R04 (`docs/v2-production-review.md`) is the boundary between the network-facing manager
(uid 423) and root. The manager-side half of that work is the removal of an authority chain:
six endpoints, three helper verbs and their `plan()` arms are gone, so no request that arrives
on port 8443 can authorise a root login, place the key that authorises it, or start and stop the
daemon that reads it. The commit is `R04: remove the web-to-root SSH authority chain from the
manager`; `manager/src/helper.zig`, `manager/src/api.zig` and `manager/web/access.html` carry
the surviving surface and the comments that say why.

This document is the other half: **what root still reads, writes and executes on the manager's
behalf**, and which of those surviving paths could be aimed at something the manager should not
be able to reach. The exercise is the one the review asks for — assume the manager process is
fully compromised, with its uid, its sockets and its writable state tree — and then ask what
root does about it.

Every file root touches on the manager's behalf is one of these:

| Root script | Reached by | Files it reads | Files it writes |
|---|---|---|---|
| `gh_settings.sh` | `apply-network`, `restore-network`, `snapshot-network`, `apply-mqtt`, `restore-mqtt` | `$STATE_DIR/candidate`, `$STATE_DIR/network-rollback`, `$STATE_DIR/mqtt-rollback` | `/tmp/gh-op-report`, `/tmp/gh-op-report.seq`, `/tmp/gh-effective-network`, `/etc/config/*`, `/etc/gh/mqtt-tls/{a,b}/*`, `/etc/config/goheishamon.toml` |
| `gh_recovery_ap.sh` | `ap-start`, `ap-stop` | `/tmp/gh-recovery-witness`, its own `/tmp/gh-recovery-ap/*` | `/tmp/gh-recovery-ap/{seq,leases,*.pid}`, `/tmp/gh-recovery-hostapd.conf`, `/tmp/gh-recovery-udhcpd.conf`, `/tmp/gh-recovery-ap.state`, `/tmp/gh-op-report` |
| `gh_update.sh` | `update-activate`, `update-restore`, `update-commit`, `update-status` | its report counter | `/tmp/gh-op-report`, `/tmp/gh-op-report.seq`, the live binary path |
| `check_buttons.sh` | (root daemon, not the helper) | input events | `/tmp/gh-recovery-witness`, `/tmp/gh-recovery-witness.seq` |
| `usb_recovery.sh` | (root, USB gesture) | the stick | `/tmp/gh-recovery-witness`, `/tmp/gh-recovery-witness.seq`, `/tmp/gh-usb-enroll.out` |
| `gh_factory_reset.sh` | `factory-reset` | the witness, state files | truncates `/etc/dropbear/authorized_keys`, removes `/tmp/gh-*` |
| `/etc/init.d/dropbear` | no helper verb names it; `sshkey-confirm` runs `start` after a confirmed first key | `/etc/dropbear/authorized_keys` | its pid files |
| `goheishamon-manager sshkey-request`, `sshkey-report` (v2.1.1) | `ssh-key-request`, `ssh-key-report` | `$STATE_DIR/sshkey-candidate` (no-follow, uid 423, single link, bounded), its own request | `/var/run/goheishamon-manager/sshkey-request` (root `0600`), `sshkey-report` (root:ghmmanager `0640`) |
| `goheishamon-manager sshkey-confirm` (v2.1.1) | the root button daemon only, on the WPS confirm gesture; no helper verb | the request | `/etc/dropbear/authorized_keys` (temp + fsync + rename), the request, the report |
| `goheishamon-manager password-request`, `password-report` (#99) | `password-request`, `password-report` | its own record; nothing the manager wrote | `/var/run/goheishamon-manager/password-request` (root `0600`), `password-report` (root:ghmmanager `0640`): an id, a state and times, no secret |
| `goheishamon-manager password-confirm` (#99) | the root button daemon only, on the WPS confirm gesture; no helper verb | the record | the record, the report. The manager installs the password itself, in its own state file |
| `goheishamon-manager led-mode-{link,network,off,status}` (#89) | `led-mode-link`, `led-mode-network`, `led-mode-off`, `led-mode-status` | `/etc/config/goheishamon.toml` (no-follow, regular, single link, root-owned, under 16 KiB, no NUL, no string spanning lines: no `"""`/`'''`, no quote left open on a line); nothing the manager wrote | `/etc/config/goheishamon.toml` (only the `LedMode` line, temp + fsync + rename, mode and owner kept; never created), `/var/run/goheishamon-manager/gh-led-mode` (root:ghmmanager `0640`) |

`/tmp` is tmpfs and is world-writable: **uid 423 may create any name in it**, which is the whole
problem. `/etc/gh/manager` is `0700` owned by uid 423: **the manager chooses every name inside
it, and whether that name is a file or a link.**

## Audited clean, with the reason

- **The helper spawns root scripts with an empty environment.**
  `manager/src/sys.zig:runFixed` calls `execve(path, argv, &envp)` with `envp` a one-element
  array holding only the terminating null. Nothing is inherited. Every root script therefore
  sees the `${VAR:-default}` path constants at their packaged values: a compromised manager
  cannot set `REPORT_FILE=/etc/shadow` and wait for root to honour it. Each script also assigns
  `PATH` itself before doing any work (`main()` in `gh_recovery_ap.sh`, `gh_settings.sh`,
  `usb_recovery.sh`), so even the command lookup does not depend on the caller.
- **argv is fixed.** `plan()` returns a program plus one subcommand for every surviving
  operation; no operation takes a request-derived argument. Asserted by the unit test that walks
  `std.enums.values(Op)` and inspects every plan (`manager/src/helper.zig`).
- **The peer is checked twice, in a fixed order.** `decide()` checks size, then `SO_PEERCRED`
  uid against the allowlist, then `/proc/<pid>/exe` against the packaged binary, then the
  operation name. The packaged init script passes exactly one `--allow-uid` (the manager's) and
  `--require-exe`; `manager/tests/test_scripts.sh` fails if either of those drifts.
- **The MQTT certificate path is inverted the right way.** `copy_mqtt_pem` in `gh_settings.sh`
  asks the *manager* (`goheishamon-manager mqtt-material <kind>`) for the bytes and writes the
  result into a root-owned slot; root never opens a manager-named path to read a certificate. The
  slot layout, the parent-directory shape check (`prepare_mqtt_tls_dir`, via `ls -ldn`) and the
  alternating `a`/`b` generation are unchanged.
- **The update restore already published by rename.** `gh_update.sh` writes a `mktemp` file and
  `mv -f`s it over the live binary, which is the pattern this audit extends to the witnesses.
- **The candidate vocabulary is an allowlist on both sides.** An unknown key in a candidate aborts
  the operation rather than being ignored, so a file root is made to read cannot smuggle a
  setting; the report and state files are re-parsed by the manager against `config.zig` and
  `recovery.zig` allowlists, which is why `manager/tests/test_scripts.sh` reads those allowlists
  out of the Zig source and checks every token the scripts can emit.
- **`/etc/dropbear` is not manager-writable.** The directory and the key file are root-owned
  (`0700`/`0600`) and are created by the factory build from `FACTORY_SSH_KEYS_FILE`, or by an
  owner who already had root. The manager cannot write, replace, or symlink over that name;
  `/etc/init.d/dropbear` refuses to start a daemon unless the file is already in that shape.
  Since v2.1.1 the manager can *propose* one key change. Root re-validates it, and only
  `sshkey-confirm`, run by the root button daemon after a WPS press inside the request's
  120 s window, writes the file. No helper operation reaches that verb. The threat model is
  in `docs/m3-config-recovery.md` §15.

## Fixed in this branch

Each of these is a root-side primitive that a manager-planted name in `/tmp` could aim, and each
one survives R04 as an operation the manager is still allowed to ask for. They are the reason the
audit was worth doing: removing the SSH verbs alone left all of them in place.

1. **Witnesses were opened, not published.** `report()` in `gh_settings.sh` and `gh_update.sh`,
   `write_state()`/`report()` in `gh_recovery_ap.sh`, `write_witness()` in `check_buttons.sh`,
   `write_usb_witness()` in `usb_recovery.sh` all wrote with `>"$PATH"`. A symlink at the name
   gave root a truncate-and-write on a path the manager chose. They now publish through
   `write_atomic`: content goes to a `mktemp` name (0600, unguessable, so it cannot be
   pre-staged) and `mv -f` renames it into place. `rename()` replaces the destination inode
   instead of opening it, so a leaf link cannot aim the write.
2. **The sequence counters had a read half too.** `/tmp/gh-op-report.seq` was read with
   `[ -f ]` plus `head -n 1`, and `-f` is true for a link to anything regular. Whatever digits
   came out were then written back to the link's target — a read-modify-write of a manager-chosen
   file. `read_one_line_guarded` refuses a link and a non-regular file.
3. **`do_start` could change the mode of an arbitrary directory.** The recovery AP began with
   `mkdir -p "$AP_DIR"; chmod 700 "$AP_DIR"`. On a symlink, `mkdir -p` succeeds — the target is
   already a directory — and `chmod` follows it. One link at `/tmp/gh-recovery-ap` meant the next
   WPS gesture had root `chmod 700` whatever that name pointed at: `/etc`, `/root`, the collector's
   config directory. `ensure_ap_dir` now refuses a link, removes it, requires a real directory
   owned by the uid running the script, and tightens its mode rather than relaxing it.
4. **The recovery-AP witness could be written by the manager.** The gesture is the physical gate,
   and every value inside the witness file is guessable or public: this boot's id is world-readable
   at `/proc/sys/kernel/random/boot_id`, the gesture string is a documented literal, the uptime is
   monotonic. A manager that simply created `/tmp/gh-recovery-witness` before the operator pressed
   anything satisfied the whole check — and `ap-start` is still an operation the helper serves to
   uid 423. `witness_is_ours` now requires the file to be a regular, non-link, non-group-writable
   file **owned by the uid running the script**, which on a device is root and is the one property
   uid 423 cannot fake. The comparison is against `id -u` rather than a literal `0` precisely so
   that the host suite, which refuses to run as root, can exercise it.
5. **`ENROLL_OUT` captured a transcript at a fixed name.** `run_manager` in `usb_recovery.sh`
   did `rm -f "$ENROLL_OUT"; "$@" >"$ENROLL_OUT" 2>&1`: between the two, the manager could create
   the name, and the root-side transcript of an enrolment run would then be written to a file the
   manager chose. It is a `mktemp` file now.
6. **`read_candidate` followed links and read without a bound.** The candidate and rollback files
   live in the manager's own `0700` state directory, so the manager owns the name — and `-f` is
   true for a link to any regular file, including `/proc/kcore`, which is a regular file that
   never ends. `guard_candidate_file` requires a non-link regular file, reads it with
   `head -c $((STATE_MAX_BYTES + 1))` into a root-owned temporary, and refuses anything at or over
   the bound before the parser sees a byte of it.
7. **The SSH server now has a start condition.** `/etc/init.d/dropbear` refuses to start unless
   `/etc/dropbear/authorized_keys` is a regular non-symlink root-owned file of mode `0600` or
   stricter, in a directory nobody but its owner can write, non-empty, within 8192 bytes and 16
   lines, and composed only of lines beginning with an allowed public-key algorithm. Both
   packaged configs state the forwarding posture, and the daemon is started with `-j -k` in
   addition to `-s -g`. The bounds are the ones `factory/build.sh` applies to
   `FACTORY_SSH_KEYS_FILE`; `manager/tests/test_scripts.sh`
   (`case_dropbear_bounds_match_the_build`) reads the line pattern and both numbers out of each
   file and fails unless they are identical.

## Follow-ups this branch deliberately does not do

1. **The candidate read is still raceable.** `guard_candidate_file` tests the name and then opens
   it; the manager owns the directory, so it can replace a file with a link between the two. The
   durable fix is structural and belongs to the state-layout work: root should not read candidates
   out of a tree a uid-423 process owns. Everything else the guard stops — a link that is simply
   left there, an endless file, an oversized file — is the shape a compromised manager can arrange
   without winning a race, which is why the guard is worth having anyway.
2. **`sys.openRead` has no `O_NOFOLLOW`.** Its inputs are the manager's own state files in a
   directory only it can write, so following a link there means the manager deceives itself about
   its own storage. It is not a path to anything root owns, and R04 is about paths to root.
3. **`gh_factory_reset.sh` truncates with a plain redirect** (`: >"$DROPBEAR_KEYS"`, and the same
   for its removals). Every name there is inside a root-owned directory, so no manager-created
   link can exist at those paths, and the file was out of this branch's edit scope. Worth folding
   into the next change that touches it.
4. **The update lock lives under the manager's state directory.** `gh_update.sh` uses
   `/var/run/goheishamon-manager/gh-update.lock`. `mkdir` cannot be aimed through a link — it
   fails if the name exists at all, so a successful acquisition is always a fresh directory this
   process created — but a manager that pre-creates that name **blocks every update activation**
   for as long as it likes. That is an availability problem in the update path, not an escalation,
   and it belongs with the transaction work.
5. **The Dropbear binary is 2014.63.** Its own advisory analysis, including the format-string
   class that predates 2016.74 and the fact that it cannot verify an `ssh-ed25519` key, is in
   `docs/dependency-audit.md`. Replacing it with a current MIPS build is the preferred fix for
   that document's residual risks and was not attempted here.

## Where the behaviour is pinned

- `manager/src/helper.zig` — the removed verbs are refused by `parseOp` and therefore by
  `decide()` at an allowed uid; no surviving operation names the SSH server or a key file; every
  plan is a fixed absolute program plus one subcommand. Unit tests: 210.
- `manager/src/api.zig` — each removed endpoint answers like an unknown path, signed in or not.
- `manager/src/status.zig` — the status struct carries no key material, checked by reflection
  over its own field names.
- `manager/tests/run.sh` — 649 checks, of which the last 57 are the R04 boundary section. The six
  removed routes are 404 for both an anonymous and an authenticated caller; `/api/status` reports
  no key file; the bundle's inert key record survives untouched; and a real helper process, driven
  over a real socket, is shown to refuse this caller when it is configured for uid 423, 422 or 0,
  to refuse a process that is uid 423 inside its own user namespace, to refuse the same binary
  copied to another path under `--require-exe`, to answer a doubly-untrusted caller with the uid
  reason because that gate comes first, and to reject `install-ssh-keys`, `start-ssh` and
  `stop-ssh` byte-for-byte like an invented word without the helper ever being told the name. The
  section closes by asking for all fourteen surviving operations as a fully trusted caller and
  reading back the audit trail: the programs are exactly the six packaged ones, no approved
  command line contains `dropbear`, `authorized_keys`, `/etc/ssh`, `sshd`, `ssh-keygen` or
  `sshd_config`, and each command's single argument is a subcommand rather than a path.
- `manager/tests/test_scripts.sh` — 821 checks in 86 cases: the dropbear gate (absent file, symlink at the
  file *and* at the directory, mode, owner, content, byte and line bounds — each asserted as the
  gate’s exit status, because that is what `start_service` acts on — and the resulting
  `-s -g -j -k` command line), the gate's
  bounds being identical to the build's, `write_atomic` bodies identical across the five root
  scripts, no plain redirect onto a witness
  name, the AP directory refusal, the witness-ownership gate, the candidate bounds, and the
  packaged posture (one `--allow-uid`, `--require-exe`, no committed key file, the gate first in
  `start_service`).
- `manager/tests/run_qemu_mips.sh` — the cross-compiled MIPS binary contains none of the removed
  verbs, and the emulated `/api/status` reports no key count.

