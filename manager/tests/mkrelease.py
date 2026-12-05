#!/usr/bin/env python3
"""Release fixture generator for the M4 integration suites.

Writes a throwaway signing key, a certificate for the pinned release host, and a signed release
tree laid out exactly where the manager expects to fetch it:

    anchor.pub                  OpenSSH public key, comment "ghm-test-anchor" (the anchor id)
    anchor-key.pem              PKCS#8 private key, passphrase "x"; never given to the manager
    artifact.bin                the candidate bytes the good manifest describes
    ca-bundle.pem               what --release-ca points at
    server-cert.pem/server-key.pem  the mock release host's TLS material
    webroot<prefix>manifest-stable.json(+.sig)   the published "latest" release
    webroot<prefix>download/v<ver>/<asset>       the artifact it names
    releases/<name>/...                          other releases, for swap-in publishing
    variants/<name>.json(+.json.hex)             documents that must be refused

The project's real release key lives in the owner's pass store and is never present here; see
scripts/README.md. The key generated here signs only these fixtures, and it is deleted with the
test's work directory.

usage: mkrelease.py OUTDIR --target T [--prefix P] [--size N]

The key is reused when anchor-key.pem already exists. The suite therefore generates once before
the manager starts (to have an anchor file and a CA) and again after reading the build's target id
from the running manager: the second pass re-signs everything with the same key, which is what
keeps both halves honest.
"""

import argparse
import datetime
import hashlib
import json
import os
import sys

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.rsa import generate_private_key
from cryptography.hazmat.primitives.serialization import (
    BestAvailableEncryption,
    load_pem_private_key,
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)

ANCHOR_ID = "ghm-test-anchor"
ASSET = "goheishamon-mips-linux-softfloat"
MODELS = "cz-taw1,cz-taw1b"


def artifact_bytes(size, salt=0):
    """Deterministic bytes, so a re-run produces the same digest and the shell can assert on it."""
    return bytes(((i + salt) * 37 + 11) % 251 for i in range(size))


def document(**over):
    """The published shape, in the field order scripts/build-release-bundle.sh writes."""
    doc = {
        "ghm_release": 1,
        "channel": "stable",
        "component": "app",
        "version": "9.9.1",
        "counter": 909001,
        "target": "unknown-target",
        "models": MODELS,
        "min_base": "1.0.0",
        "min_manager": "0.0.0",
        "artifact": ASSET,
        "size": 4096,
        "sha256": "0" * 64,
        "notes": "integration fixture, no device should ever install this",
        "issued": "2026-12-01T09:30:00Z",
        "key": ANCHOR_ID,
    }
    doc.update(over)
    return doc


def canonical(doc):
    # "_sig" is a handle for this generator, never a field of the document: the signed bytes are
    # exactly the schema's fifteen fields, so anything else in here would be a manifest the device
    # refuses as unknown.
    return json.dumps(
        {k: v for k, v in doc.items() if not k.startswith("_")}, separators=(",", ":")
    ).encode()


def load_or_create_key(out):
    path = os.path.join(out, "anchor-key.pem")
    pub = os.path.join(out, "anchor.pub")
    if os.path.exists(path) and os.path.exists(pub):
        return load_pem_private_key(open(path, "rb").read(), password=b"x")
    key = Ed25519PrivateKey.generate()
    os.makedirs(out, exist_ok=True)
    open(path, "wb").write(
        key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, BestAvailableEncryption(b"x"))
    )
    os.chmod(path, 0o600)
    # The comment is the anchor id: trust.zig takes the name of an adopted key from the
    # authorized_keys-style comment, and a manifest's "key" field has to match it.
    line = key.public_key().public_bytes(Encoding.OpenSSH, PublicFormat.OpenSSH)
    open(pub, "wb").write(line + b" " + ANCHOR_ID.encode() + b"\n")
    return key


def utcnow():
    """Naive UTC, which is the clock `not_valid_before`/`not_valid_after` are read against."""
    return datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)


def tls_material(where, start, end):
    """Writes one key and one self-signed certificate, valid for [start, end), into `where`.

    Every certificate this file writes has the same subject, the same SAN set, the same key type
    and the same extensions. The only thing the variants below vary is the validity window, so a
    refusal can be attributed to the dates and to nothing else. Returns the window it wrote.
    """
    host = "github.com"
    # The other names the manager will talk to at all. A release download is a redirect from the
    # first to the second, so a certificate that only names github.com would make the legal hop
    # indistinguishable from an attack; the suite has to be able to tell those two apart.
    sans = [
        host,
        "objects.githubusercontent.com",
        "release-assets.githubusercontent.com",
        "raw.githubusercontent.com",
    ]
    k = generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, host)])
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(k.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(start)
        .not_valid_after(end)
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(h) for h in sans]), critical=False)
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(k, hashes.SHA256())
    )
    os.makedirs(where, exist_ok=True)
    open(os.path.join(where, "server-key.pem"), "wb").write(
        k.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption())
    )
    pem = cert.public_bytes(Encoding.PEM)
    open(os.path.join(where, "server-cert.pem"), "wb").write(pem)
    # The certificate is its own trust anchor here, which is the shape of a pinned bundle: the
    # manager is configured with this PEM as its CA, exactly as it is with a real release host.
    open(os.path.join(where, "ca-bundle.pem"), "wb").write(pem)
    return {"not_before": start.isoformat(timespec="seconds"),
            "not_after": end.isoformat(timespec="seconds")}


def write_server_cert(out):
    """A self-signed certificate for the host the manager is willing to talk to. The suite pins it
    as its CA, which is what a device does with the real bundle, and it is how certificate
    verification, SNI and the hostname check get exercised without the internet. The window is
    relative to the moment the fixtures are written: a hardcoded window turns this suite into a
    date bomb, and a suite that fails because the calendar moved says nothing about the device."""
    path = os.path.join(out, "server-cert.pem")
    if os.path.exists(path):
        return
    now = utcnow()
    tls_material(out, now - datetime.timedelta(days=30), now + datetime.timedelta(days=335))


# Certificate validity variants, in days relative to "now" (start, end). Each one is a separate
# key and a separate self-signed certificate, so each is pinnable as its own CA and the manager's
# answer for one says nothing about the others.
CERT_VARIANTS = {
    # Spans the present: the shape a correct release host has. This is the control -- if the
    # harness refused this one too, the two below would prove nothing about dates.
    "valid": (-30, 335),
    # notAfter in the past. MBEDTLS_X509_BADCERT_EXPIRED, and -- this is the regression -- the
    # handshake used to succeed on it, because Mbed TLS sets that flag only when
    # MBEDTLS_HAVE_TIME_DATE is defined (see config/mbedtls_manager_config.h).
    "expired": (-400, -30),
    # notBefore in the future: MBEDTLS_X509_BADCERT_FUTURE. This is what a device whose clock is
    # behind sees from a perfectly valid host, which is why the refusal and the clock problem are
    # documented as separate facts (docs/m4-ota.md §5, §12).
    "future": (30, 365),
}


def write_cert_variants(out):
    """Writes CERT_VARIANTS under out/certs/<name>/ and returns their windows."""
    root = os.path.join(out, "certs")
    now = utcnow()
    windows = {}
    for name, (first, last) in sorted(CERT_VARIANTS.items()):
        windows[name] = tls_material(
            os.path.join(root, name),
            now + datetime.timedelta(days=first),
            now + datetime.timedelta(days=last),
        )
    return {"root": root, "windows": windows}


def publish(out, prefix, name, doc, blob):
    """Writes one release into the web root exactly where the derived paths point, and also in a
    per-name directory so the suite can swap which release `latest` is."""
    root = os.path.join(out, "webroot", prefix.strip("/"))
    data = canonical(doc)
    os.makedirs(root, exist_ok=True)
    if name == "good":
        # The alias, not a copy of the file the suite already has: `latest/download/ASSET` is the
        # one URL that means "whatever the maintainer says is current", so it is the only thing
        # on the release host the device trusts to name a release. The bytes themselves are then
        # fetched by tag, where the name cannot change underneath the digest.
        latest = os.path.join(root, "latest", "download")
        os.makedirs(latest, exist_ok=True)
        open(os.path.join(latest, "manifest-stable.json"), "wb").write(data)
        open(os.path.join(latest, "manifest-stable.json.sig"), "wb").write(doc["_sig"])
    down = os.path.join(root, "download", "v" + doc["version"])
    os.makedirs(down, exist_ok=True)
    open(os.path.join(down, doc["artifact"]), "wb").write(blob)
    keep = os.path.join(out, "releases", name)
    os.makedirs(keep, exist_ok=True)
    open(os.path.join(keep, "manifest-stable.json"), "wb").write(data)
    open(os.path.join(keep, "manifest-stable.json.sig"), "wb").write(doc["_sig"])
    open(os.path.join(keep, "manifest.json"), "wb").write(data)
    open(os.path.join(keep, "manifest.json.hex"), "w").write(doc["_sig"].hex())
    open(os.path.join(keep, "artifact.bin"), "wb").write(blob)
    return data


def main():
    ap = argparse.ArgumentParser(add_help=False)
    ap.add_argument("out")
    ap.add_argument("--target", required=True)
    ap.add_argument("--prefix", default="/pando85/GoHeishaMon/releases/")
    ap.add_argument("--size", type=int, default=4096)
    ap.add_argument("--min-base", default="1.0.0")
    ap.add_argument("--min-manager", default="0.0.0")
    ap.add_argument("--models", default=MODELS)
    ap.add_argument("--help", action="store_true")
    try:
        a = ap.parse_args()
    except SystemExit:
        print(__doc__, file=sys.stderr)
        return 2
    if a.help:
        print(__doc__)
        return 0

    out, prefix = a.out, a.prefix
    os.makedirs(out, exist_ok=True)
    key = load_or_create_key(out)
    write_server_cert(out)
    certs = write_cert_variants(out)

    blob = artifact_bytes(a.size)
    digest = hashlib.sha256(blob).hexdigest()
    base = dict(target=a.target, size=len(blob), sha256=digest, models=a.models,
                min_base=a.min_base, min_manager=a.min_manager)

    def sign(doc):
        doc["_sig"] = key.sign(canonical(doc))
        return doc

    def signed(**over):
        return sign(document(**dict(base, **over)))

    good = sign(document(**base))
    newer = sign(document(**dict(base, version="9.9.2", counter=909002)))
    # A second release with different bytes: this is what an upgrade looks like, and the only way
    # to tell "the device installed what the manifest said" from "the device installed something".
    newer_blob = artifact_bytes(a.size, salt=1)
    newer["sha256"] = hashlib.sha256(newer_blob).hexdigest()
    newer = sign(document(**dict(base, version="9.9.2", counter=909002,
                                 sha256=newer["sha256"])))
    old = sign(document(**dict(base, version="9.8.0", counter=909000)))
    same = sign(document(**dict(base, version="9.9.1", counter=909001,
                                notes="same counter, different document")))

    # A third release, newer than `newer`, with its own bytes. The suite needs it because a
    # device that has committed 9.9.2 cannot accept 9.9.2 again, and the failure-mode and
    # crash cases each want a release that is legitimately installable.
    nxt = sign(document(**dict(base, version="9.9.3", counter=909003,
                               sha256=hashlib.sha256(artifact_bytes(a.size, salt=2)).hexdigest())))
    next_blob = artifact_bytes(a.size, salt=2)
    nxt["sha256"] = hashlib.sha256(next_blob).hexdigest()
    nxt = sign(document(**dict(base, version="9.9.3", counter=909003, sha256=nxt["sha256"])))

    # And one newer still: a device that has committed `next` cannot accept it again, so the
    # rollback and mid-activation crash cases need a release that is legitimately installable.
    last_blob = artifact_bytes(a.size, salt=3)
    last = sign(document(**dict(base, version="9.9.4", counter=909004,
                               sha256=hashlib.sha256(last_blob).hexdigest())))

    publish(out, prefix, "good", good, blob)
    publish(out, prefix, "newer", newer, newer_blob)
    publish(out, prefix, "next", nxt, next_blob)
    publish(out, prefix, "last", last, last_blob)
    # A release the device installs and then rolls back: same shape, its own bytes, newer than
    # `last`, so the rollback cases have something legitimate to install and undo.
    bad_blob = artifact_bytes(a.size, salt=4)
    bad = sign(document(**dict(base, version="9.9.5", counter=909005,
                              sha256=hashlib.sha256(bad_blob).hexdigest())))
    publish(out, prefix, "rolled", bad, bad_blob)
    publish(out, prefix, "old", old, blob)
    publish(out, prefix, "same", same, blob)

    # --- the refusals -------------------------------------------------------
    # Each is written as the exact bytes plus the hex signature the manager expects in
    # x-ghm-signature, so the shell can POST them without re-encoding anything and without being
    # able to "fix" a document by accident.
    vdir = os.path.join(out, "variants")
    os.makedirs(vdir, exist_ok=True)
    variants = {}

    def add(name, doc_, sig=None):
        b = canonical(doc_) if isinstance(doc_, dict) else doc_
        variants[name] = (b, sig if sig is not None else key.sign(b))

    def unsigned_copy(change):
        """The good document with one field changed and the good signature kept: authenticity is
        what breaks here, which is the whole point of signing the bytes rather than a summary."""
        d = dict(good)
        d.pop("_sig", None)
        d.update(change)
        return d

    add("tampered_counter", unsigned_copy({"counter": 909002}), good["_sig"])
    add("tampered_digest", unsigned_copy({"sha256": "0" * 64}), good["_sig"])

    stranger = Ed25519PrivateKey.generate()
    wk = document(**dict(base, key="ghm-someone-elses-key"))
    add("wrong_key", wk, stranger.sign(canonical(wk)))
    # Names our anchor, signed by someone else: the key field matches, the signature does not.
    fs = document(**base)
    add("foreign_signature", fs, stranger.sign(canonical(fs)))

    # Correctly signed, and wrong for this device: policy is what has to refuse these.
    add("off_target", document(**dict(base, target="riscv64-linux-gnu-illegal")))
    add("off_model", document(**dict(base, models="cz-not-this-board")))
    add("other_channel", document(**dict(base, channel="testing")))
    add("manager_component", document(**dict(base, component="manager")))
    # A base image has its own size bounds (1 MiB and up), checked at parse: give it a base-sized
    # artifact so the refusal comes from /api/update's policy and not from the size.
    add("base_component", document(**dict(base, component="base", size=1024 * 1024)))
    add("unknown_component", document(**dict(base, component="kernel")))
    add("old_counter", old)
    add("too_big", document(**dict(base, size=999_999_999)))
    add("schema_v2", document(**dict(base, ghm_release=2)))
    add("bad_version", document(**dict(base, version="9.9")))
    add("bad_counter", document(**dict(base, counter=-5)))
    add("bad_artifact", document(**dict(base, artifact="../../etc/shadow")))
    add("bad_models", document(**dict(base, models="")))
    add("bad_notes", document(**dict(base, notes="line\nbreak")))
    add("long_notes", document(**dict(base, notes="n" * 600)))
    add("bad_issued", document(**dict(base, issued="yesterday")))
    add("lowercase_digest", document(**dict(base, sha256=digest.upper())))

    # Documents that pass verification and are rejected by arithmetic later: a manifest may lie
    # about the bytes and still be authentic, which is exactly why the staged file is hashed
    # again from disk.
    add("size_lie", document(**dict(base, size=len(blob) + 1)))
    add("digest_lie", document(**dict(base, sha256="a" * 64)))

    # Structural refusals, built as raw text because a dict cannot express them.
    dup = canonical(document(**base))
    dup = dup.replace(b'"version":"9.9.1"', b'"version":"9.9.1","version":"1.2.3"', 1)
    add("duplicate_field", dup)
    extra = canonical(document(**base))[:-1] + b',"surprise":"x"}'
    add("unknown_field", extra)
    add("double_object", canonical(document(**base)) + b" " + canonical(document(**base)))
    # Whitespace around the document, signed over those exact bytes. This one is supposed to work:
    # the signature binds what arrived, so a trailing newline from an editor or a `cat` cannot
    # change the answer, and a release published with one must still install.
    padded = b"\n  " + canonical(document(**base)) + b"\r\n"
    add("padded", padded)
    add("not_json", b'{"ghm_release":1,garbage')
    add("empty", b"")
    add("array", b"[]")

    for name, (b, s) in sorted(variants.items()):
        if len(b) == 0:
            open(os.path.join(vdir, name + ".json"), "wb").write(b)
            continue
        open(os.path.join(vdir, name + ".json"), "wb").write(b)
        open(os.path.join(vdir, name + ".json.hex"), "w").write(s.hex())

    summary = {
        "digest": digest,
        "size": len(blob),
        "version": good["version"],
        "counter": good["counter"],
        "prefix": prefix,
        "asset": ASSET,
        "webroot": os.path.join(out, "webroot"),
        "anchor": os.path.join(out, "anchor.pub"),
        "ca": os.path.join(out, "ca-bundle.pem"),
        "cert": os.path.join(out, "server-cert.pem"),
        "cert_variants": certs,
        "now": utcnow().isoformat(timespec="seconds"),
        "key": os.path.join(out, "server-key.pem"),
        "newer_digest": newer["sha256"],
        "newer_version": newer["version"],
        "newer_size": len(newer_blob),
        "variants": sorted(list(variants)),
    }
    open(os.path.join(out, "release.json"), "w").write(json.dumps(summary, indent=1, sort_keys=True))
    print(digest)
    return 0


if __name__ == "__main__":
    sys.exit(main())
