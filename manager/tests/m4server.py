#!/usr/bin/env python3
"""The pinned release host, for the M4 integration suites.

Serves a directory over HTTPS on 127.0.0.1 with a certificate whose hostname is `github.com`, so
the manager's host allowlist, its SNI, its certificate verification and its hostname check all run
for real against a peer the suite controls. The test passes `--resolve github.com=127.0.0.1`,
`--release-port` and `--release-ca`, and the manager cannot tell the difference.

What it implements is what a release download needs and nothing else:

  * GET and HEAD only; any other method is 405
  * Content-Length on every response, no chunked encoding, `Connection: close` (a real release
    fetch here is one short-lived connection per bounded range)
  * `Range: bytes=first-last` -> 206 with Content-Range, 416 when unsatisfiable
  * every request line and the headers the client actually sent, appended to an access log, so the
    suite can assert that no cookie and no authorization header ever left the device, and that the
    paths asked for are the derived ones rather than anything a document chose

Behaviour is switched by a mode file the suite rewrites between phases; that is how one server
instance can be a healthy CDN, then a dead one, then a hostile one, without a restart that would
lose the connection counts the assertions depend on.

    normal      200/206 with correct framing
    missing     404 for everything
    no-range    ignores Range and answers 200 with the whole file
    truncate    sends part of the body and closes
    hang        accepts the connection and never answers
    redirect    302 to a host outside the pinned allowlist, then to one inside it
    badsig      serves a manifest whose signature is not this release's

usage: m4server.py WEBROOT PORT CERT KEY ACCESSLOG MODEFILE [--hold SECONDS]
"""

import os
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HOLD = 0.0


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    root = "."
    access = sys.stderr
    modefile = "mode"
    server_version = "ghm-test-release"

    def log_message(self, fmt, *args):  # routed to the access log, not stderr
        self.access.write("%s %s\n" % (self.log_date_time_string(), fmt % args))
        self.access.flush()

    def mode(self):
        try:
            with open(self.modefile, "r") as fh:
                return fh.read().strip()
        except OSError:
            return "normal"

    def _record(self):
        # Exactly the headers a leak would show up in. The manager has no reason to send either:
        # the session cookie belongs to the device's own server, and there is no credential that
        # a public release needs.
        self.access.write(
            "%s %s host=%s range=%s cookie=%s auth=%s accept=%s ua=%s\n"
            % (
                self.command,
                self.path,
                self.headers.get("host", "-"),
                self.headers.get("range", "-"),
                self.headers.get("cookie", "-"),
                self.headers.get("authorization", "-"),
                self.headers.get("accept", "-"),
                self.headers.get("user-agent", "-"),
            )
        )
        self.access.flush()

    def _file(self):
        rel = self.path.split("?", 1)[0].split("#", 1)[0].lstrip("/")
        full = os.path.normpath(os.path.join(self.root, rel))
        if not full.startswith(self.root):
            return None
        return full if os.path.isfile(full) else None

    def _reply(self, status, body, extra=None):
        self.send_response(status)
        # Connection first, Content-Length last. Not decoration: the client slices the head at the
        # blank line, so the final header is the one without a terminating newline, and a reader
        # that stops at the last newline it can find loses exactly that field. GitHub and the CDNs
        # in front of it put Content-Length last often enough; a test server that always wrote it
        # second-to-last would never show the difference.
        self.send_header("Connection", "close")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if body and self.command != "HEAD":
            # GHM_M4_FRAGMENT_BYTES writes the body as several TLS records instead of one OpenSSL
            # 16 KiB record. It exists to prove which limit a client is hitting: a fetch that
            # works when the server writes 4 KiB records and fails when it writes 16 KiB ones is
            # a receive-buffer limit, not a size limit. Unset (the default) is what GitHub does.
            frag = int(os.environ.get("GHM_M4_FRAGMENT_BYTES", "0") or "0")
            if frag > 0:
                try:
                    for i in range(0, len(body), frag):
                        self.wfile.write(body[i:i + frag])
                        self.wfile.flush()
                except OSError:
                    pass
            else:
                try:
                    self.wfile.write(body)
                except OSError:
                    pass
        self.close_connection = True

    def do_POST(self):
        self._record()
        self._reply(405, b"method not allowed\n")

    def do_GET(self):
        self.respond(True)

    def do_HEAD(self):
        self.respond(False)

    def respond(self, want_body):
        self._record()
        mode = self.mode()
        # Which of the two things the device asked for this is. The manifest and its signature are
        # named `.json` and `.sig`; the artifact has no extension, so a mode that should only
        # break the bytes being downloaded does not silently break the document that describes
        # them -- and the suite gets to tell "the release list was wrong" apart from "the download
        # went wrong", which are different failures with different operator answers.
        path = self.path.split("?", 1)[0].split("#", 1)[0]
        artifact = not (path.endswith(".json") or path.endswith(".sig"))
        if HOLD:
            time.sleep(HOLD)
        if mode == "hang":
            # Accepted, asked for nothing answered: the manager's own deadline is what ends this,
            # not the peer, and the suite asserts the download is abandoned rather than retried
            # forever.
            try:
                time.sleep(min(HOLD or 30, 30))
            except Exception:
                pass
            self.close_connection = True
            return
        if mode == "missing":
            self._reply(404, b"no such release asset\n")
            return
        if mode == "missing-artifact" and artifact:
            # The release page exists and the manifest is current, but the asset it names is not
            # in the release -- a deleted upload, or a name that does not match the build.
            self._reply(404, b"no such release asset\n")
            return
        if mode == "drop" and artifact:
            # The connection is closed without any response at all. This is what a dropped
            # route or a CDN edge failure looks like from the client side, and the only safe
            # answer is to stop and leave the byte count where it was.
            self.close_connection = True
            try:
                self.wfile.close()
            except Exception:
                pass
            return
        if mode == "redirect-artifact" and artifact:
            # A release host that hands the bytes off to a host the device will not talk to. The
            # manager must refuse the hop rather than follow it, because the fetch is of an
            # executable it is about to run.
            self._reply(302, b"", {"Location": "https://evil.example%s" % self.path})
            return
        if mode == "redirect":
            # First a host this manager will not talk to at all, which is the case a redirect
            # must refuse. The suite switches the mode to "redirect-allowed" to get the legal hop.
            host = "evil.example" if mode == "redirect" else "objects.githubusercontent.com"
            self._reply(302, b"", {"Location": "https://%s%s" % (host, self.path)})
            return
        if mode == "redirect-allowed" and not self.headers.get("host", "").startswith(
                "objects.githubusercontent.com"):
            # GitHub's real shape: the release host hands off once and the CDN answers. Serving
            # the redirect for every request would make this a redirect loop, and a client that
            # stopped after a bounded number of hops would look broken here while being correct.
            self._reply(302, b"", {
                "Location": "https://objects.githubusercontent.com%s" % self.path,
            })
            return

        full = self._file()
        if full is None:
            self._reply(404, b"no such release asset\n")
            return
        with open(full, "rb") as fh:
            data = fh.read()
        size = len(data)
        rng = self.headers.get("range")
        start, end = 0, size - 1
        status = 200
        if rng and not (mode == "no-range" and artifact):
            try:
                unit, _, spec = rng.partition("=")
                first, _, last = spec.partition("-")
                if unit.strip().lower() != "bytes":
                    raise ValueError
                start = int(first)
                end = int(last) if last else size - 1
            except ValueError:
                self._reply(400, b"bad range\n")
                return
            if start >= size or end >= size or start > end:
                self._reply(416, b"unsatisfiable\n", {"Content-Range": "bytes */%d" % size})
                return
            status = 206
        body = data[start:end + 1]
        if mode == "truncate" and artifact and len(body) > 8:
            # The header keeps promising the whole requested range while the body and
            # Content-Length are cut short: that is a host whose head and body disagree,
            # which is what content-length-mismatch is for. Dropping Content-Range here
            # would test a different lie (range-mismatch) instead.
            body = body[: max(1, len(body) // 3)]
            self._reply(status, body, {
                "Content-Type": "application/octet-stream",
                "Accept-Ranges": "bytes",
                "Content-Range": "bytes %d-%d/%d" % (start, end, size),
            })
            return
        extra = {"Content-Type": "application/octet-stream", "Accept-Ranges": "bytes"}
        if status == 206:
            extra["Content-Range"] = "bytes %d-%d/%d" % (start, end, size)
        self._reply(status, body if want_body else b"", extra)


def main():
    if len(sys.argv) < 7:
        print(__doc__, file=sys.stderr)
        return 2
    root, port, cert, key, access, modefile = sys.argv[1:7]
    global HOLD
    if len(sys.argv) > 7 and sys.argv[7] == "--hold":
        HOLD = float(sys.argv[8])
    Handler.root = os.path.abspath(root)
    Handler.modefile = os.path.abspath(modefile)
    Handler.access = open(access, "a", buffering=1)
    import ssl

    srv = ThreadingHTTPServer(("127.0.0.1", int(port)), Handler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert, key)
    # 1.2 and no higher: this manager's client is an Mbed TLS 1.2 client, and pinning the server to
    # the same range is what makes a failed handshake in a test mean something.
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.maximum_version = ssl.TLSVersion.TLSv1_2
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    print("ready", flush=True)
    srv.serve_forever()
    return 0


if __name__ == "__main__":
    sys.exit(main())
