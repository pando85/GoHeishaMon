#!/usr/bin/env python3
"""Write one ghm-txn transaction record, byte for byte as the manager writes it.

The black-box suite never calls internal functions, but it does have to be able to
place the manager in front of state it could realistically find on flash: a change
that was dispatched to the helper and never reported, left behind by a crash between
the two record writes. The only honest way to build that is to write what the manager
itself would have written.

This is deliberately not a shortcut around the engine. Every assertion the record
supports is still made by starting the real server and reading what it does to the
device and to its own files.

usage: mkrecord.py --out FILE --kind network --phase staged --previous none \
                   --boot ID [--id HEX] [--candidate HEX] [--created MS] \
                   [--applied MS] [--deadline MS] [--attempts N] [--writes N] \
                   [--outcome NAME] [--access-ip A.B.C.D]
"""

import argparse
import hashlib
import os
import sys
import tempfile

SCHEMA = 1
ID_HEX_LEN = 32  # app.txn_id_bytes * 2

# The names below are the ones txn.zig emits. tests/run.sh checks this script's
# output against a record the manager wrote itself — same keys, same order — so a
# drifted table fails the suite instead of quietly producing a record that means
# something other than what the test claims. A record the manager cannot read back
# is worse than no record, because reconciliation depends on it.
KINDS = ("network", "mqtt")
PHASES = ("staged", "applied", "committed", "restored", "failed", "aborted", "reverted")
OUTCOMES = (
    "none",
    "confirmed",
    "timeout",
    "reboot-detected",
    "validation-failed",
    "apply-failed",
    "operator-reverted",
    "reverted-to-physical-setup",
)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    ap.add_argument("--kind", required=True, choices=KINDS)
    ap.add_argument("--phase", required=True, choices=PHASES)
    ap.add_argument("--id", default=None)
    ap.add_argument("--candidate", default="none")
    ap.add_argument("--previous", default="none")
    ap.add_argument("--outcome", default="none", choices=OUTCOMES)
    ap.add_argument("--boot", default="")
    ap.add_argument("--created", type=int, default=1000)
    ap.add_argument("--applied", type=int, default=0)
    ap.add_argument("--deadline", type=int, default=0)
    ap.add_argument("--confirmed", type=int, default=0)
    ap.add_argument("--attempts", type=int, default=0)
    ap.add_argument("--writes", type=int, default=1)
    ap.add_argument("--access-ip", default=None)
    ap.add_argument("--digest-of", default=None,
                    help="file whose SHA-256 becomes the candidate digest")
    a = ap.parse_args()

    ident = a.id or hashlib.sha256(
        ("%s/%s/%d" % (a.kind, a.phase, a.created)).encode()).hexdigest()[:ID_HEX_LEN]
    if len(ident) != ID_HEX_LEN or any(c not in "0123456789abcdef" for c in ident):
        sys.stderr.write("transaction id must be %d hex characters\n" % ID_HEX_LEN)
        return 2

    candidate = a.candidate
    if a.digest_of:
        with open(a.digest_of, "rb") as f:
            candidate = hashlib.sha256(f.read()).hexdigest()
    if candidate != "none" and len(candidate) != 64:
        sys.stderr.write("candidate digest must be 64 hex characters or 'none'\n")
        return 2
    if a.previous != "none" and len(a.previous) != 64:
        sys.stderr.write("previous digest must be 64 hex characters or 'none'\n")
        return 2

    lines = [
        "ghm-txn v=%d" % SCHEMA,
        "kind=%s" % a.kind,
        "phase=%s" % a.phase,
        "outcome=%s" % a.outcome,
        "id=%s" % ident,
        "created_ms=%d" % a.created,
        "applied_ms=%d" % a.applied,
        "deadline_ms=%d" % a.deadline,
        "boot=%s" % a.boot,
        "candidate=%s" % candidate,
        "previous=%s" % a.previous,
        "access_ip=%s" % (a.access_ip or "none"),
        "confirmed_ms=%d" % a.confirmed,
        "attempts=%d" % a.attempts,
        "writes=%d" % a.writes,
    ]
    text = "".join(l + "\n" for l in lines)

    # Same shape as the manager's own write: sibling, fsync, rename, so a record
    # left by a failure here is either complete or absent.
    d = os.path.dirname(os.path.abspath(a.out)) or "."
    fd, tmp = tempfile.mkstemp(dir=d, prefix=".mkrecord.")
    try:
        with os.fdopen(fd, "w") as f:
            f.write(text)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, 0o600)
        os.replace(tmp, a.out)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise
    return 0


if __name__ == "__main__":
    sys.exit(main())
