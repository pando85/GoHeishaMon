#!/usr/bin/env python3
"""Exercise the actual transaction engine with a test-only pinned key."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import uuid
from contextlib import contextmanager
import shutil

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

@contextmanager
def scratch():
    path = Path("/tmp/opencode") / ("ghm-txn-" + uuid.uuid4().hex)
    path.mkdir(mode=0o700)
    try:
        yield str(path)
    finally:
        shutil.rmtree(path)

def main():
    if os.getuid() == 0:
        raise SystemExit("fixture must not run as root")
    fixture = str(Path(sys.argv[1]).resolve())
    cmd = [*sys.argv[2:], fixture]
    key = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
    Path("/tmp/opencode").mkdir(exist_ok=True)
    with scratch() as tmp:
        d = Path(tmp)
        for name in ("root", "manager-root", "stage", "live"):
            (d / name).mkdir(mode=0o700)
        def put(name, data, mode=0o600):
            p = d / name
            p.write_bytes(data)
            p.chmod(mode)
        def run(op, expected=None):
            p = subprocess.run([*cmd, tmp, op], capture_output=True, timeout=30)
            if expected is None:
                assert p.returncode == 0, (op, p.returncode, p.stdout, p.stderr)
            else:
                assert p.returncode == 1 and p.stdout.strip().decode() == expected, (op, p.returncode, p.stdout, p.stderr)
        def stage(component, counter, data, slot=None):
            slot = slot or component
            filename = "goheishamon" if component == "app" else "goheishamon-manager"
            manifest = dict(ghm_release=1, channel="stable", component=component,
                            version="2.1.0", counter=counter, target="mips-linux-musleabi-mips32r2",
                            models="cz-taw1b", min_base="none", min_manager="0.0.0",
                            artifact=filename+"-mips-linux-softfloat", size=len(data),
                            sha256=hashlib.sha256(data).hexdigest(),
                            notes="test fixture", issued="2026-12-01T00:00:00Z", key="ghm-ota-fixture")
            raw = json.dumps(manifest, separators=(",", ":")).encode()
            suffix = "evidence" if slot == "app" else "manager-evidence"
            put("stage/stage-"+suffix, key.sign(raw)+raw)
            put("stage/stage-"+slot, data)
        app_factory, manager_factory = b"factory app", b"factory manager"
        app_new, manager_new = b"signed app" * 4096, b"signed manager" * 4096
        put("factory", app_factory)
        put("manager-factory", manager_factory, 0o755)
        put("live/goheishamon", app_factory, 0o755)
        put("live/goheishamon-manager", manager_factory, 0o755)
        stage("app", 50, app_new)
        run("trial-healthy")
        stage("app", 51, app_new, "manager")
        run("manager-activate", "SignatureOrPolicy")
        stage("manager", 1, manager_new, "app")
        run("activate", "SignatureOrPolicy")
        stage("manager", 1, manager_new)
        run("manager-trial-unhealthy", "NotHealthy")
        assert (d/"live/goheishamon-manager").is_symlink()
        assert (d/"live/goheishamon-manager").readlink() == d/"manager-factory"
        assert (d/"live/goheishamon-manager").read_bytes() == manager_factory
        assert not (d/"manager-root/committed").exists()
        run("manager-activate")
        assert (d/"live/goheishamon-manager").read_bytes() == manager_new
        run("manager-recover")
        assert (d/"live/goheishamon-manager").read_bytes() == manager_factory
        run("manager-trial-healthy")
        assert (d/"live/goheishamon-manager").read_bytes() == manager_new
        assert (d/"manager-root/committed").exists()
        run("manager-recover")
        run("manager-trial-healthy", "SignatureOrPolicy")
        run("manager-restore")
        assert (d/"live/goheishamon-manager").read_bytes() == manager_factory
        assert (d/"live/goheishamon-manager").is_symlink()
        # An arbitrary symlink is not accepted as a committed or factory manager.
        (d/"live/goheishamon-manager").unlink()
        (d/"live/goheishamon-manager").symlink_to(d/"factory")
        run("manager-recover")
        assert (d/"live/goheishamon-manager").readlink() == d/"manager-factory"
        run("manager-activate", "SignatureOrPolicy")
        assert (d/"live/goheishamon").read_bytes() == app_new
        assert (d/"root/committed").exists()
        assert (d/"counter").read_bytes() != (d/"manager-counter").read_bytes()
    print("manager transaction: signature, component isolation, counter isolation, rollback and boot recovery passed")

if __name__ == "__main__":
    main()
