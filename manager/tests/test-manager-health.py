#!/usr/bin/env python3
"""Exercise real HTTPS -> SO_PEERCRED helper health using disposable paths.

Only CI, as root to create the device's uid/gid boundary; no real /etc,
factory updater, GPIO or privileged command is invoked. Helper is dry-run.
"""
import http.client
import os
from pathlib import Path
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import time

UID, GID, SOCK_GID = 423, 423, 421

def main():
    if os.getuid() != 0:
        raise SystemExit("run only in an isolated CI runner as root")
    source = Path(sys.argv[1]).resolve()
    with tempfile.TemporaryDirectory(prefix="ghm-health-") as work:
        d = Path(work)
        d.chmod(0o755)
        manager = d / "goheishamon-manager"
        shutil.copyfile(source, manager)
        manager.chmod(0o755)
        for name in ("id", "state"):
            p = d / name
            p.mkdir(mode=0o700)
            os.chown(p, UID, GID)
        device_id = d / "id/device-id"
        device_id.write_text("a1b2c3d4e5f60718293a4b5c6d7e8f90\n")
        os.chown(device_id, UID, GID)
        device_id.chmod(0o600)
        leaf = d / "run"
        leaf.mkdir(mode=0o750)
        os.chown(leaf, 0, SOCK_GID)
        sock = leaf / "helper.sock"
        manager_user = dict(user=UID, group=GID, extra_groups=[SOCK_GID])
        common = ["--identity-dir", str(d/"id"), "--state-dir", str(d/"state"),
                  "--hostname", "goheishamon"]
        subprocess.run([manager, "identity", *common], **manager_user, check=True, timeout=30)
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        ctx = ssl.create_default_context(cafile=str(d/"id/https-cert.pem"))
        ctx.check_hostname = False  # exact device-local trust anchor, no DNS lookup
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.maximum_version = ssl.TLSVersion.TLSv1_2
        def request(path):
            conn = http.client.HTTPSConnection("127.0.0.1", port, context=ctx, timeout=4)
            try:
                conn.request("GET", path)
                rsp = conn.getresponse()
                return rsp.status, rsp.read(), rsp.getheader("Set-Cookie")
            finally:
                conn.close()
        def await_condition(fn, desc):
            end = time.monotonic() + 15
            while time.monotonic() < end:
                try:
                    if fn():
                        return
                except (OSError, http.client.HTTPException):
                    pass
                time.sleep(.1)
            raise AssertionError(desc)
        processes = []
        def start_helper(exe):
            sock.unlink(missing_ok=True)
            p = subprocess.Popen([manager, "helper", "--socket", str(sock),
                                  "--allow-uid", str(UID), "--require-exe", str(exe), "--dry-run"],
                                 user=0, group=SOCK_GID, extra_groups=[])
            processes.append(p)
            await_condition(lambda: sock.is_socket(), "helper never created socket")
            return p
        def stop(p):
            if p.poll() is None:
                p.terminate()
                try:
                    p.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    p.kill()
                    p.wait()
        try:
            helper = start_helper(manager)
            server = subprocess.Popen([manager, "serve", *common, "--bind", "127.0.0.1",
                                       "--port", str(port), "--socket", str(sock),
                                       "--log-path", str(d/"unused.log"), "--kdf-iters", "2000"],
                                      **manager_user)
            processes.append(server)
            await_condition(lambda: request("/api/ota-health")[0] == 200, "health did not become ready")
            assert request("/api/ota-health") == (200, b'{"health":"ok"}', None)
            stop(helper)
            assert request("/api/ota-health")[0] == 503
            wrong = d / "different-manager"
            shutil.copyfile(manager, wrong)
            wrong.chmod(0o755)
            wrong_helper = start_helper(wrong)
            assert request("/api/ota-health")[0] == 503
            stop(wrong_helper)
            start_helper(manager)
            assert request("/api/ota-health") == (200, b'{"health":"ok"}', None)
            print("manager health: real TLS, helper peer identity, unavailable and wrong executable refusal passed")
        finally:
            for p in reversed(processes):
                stop(p)

if __name__ == "__main__":
    main()
