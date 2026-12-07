"""Minimal Lookyloo CapturePrivate fixture for the CVE-2026-146430 detector.

The fixture reproduces only the routes the detector uses:

* ``GET /`` returns a Lookyloo landing with the versioned footer markers.
* ``POST /submit_capture`` stores a synthetic capture and redirects to
  ``/tree/<uuid>``; the HAR body is discarded because the real application
  parses it later and the detector's HAR is validated separately with
  ``har2tree``.
* ``POST /admin/<uuid>/private`` implements the pre-fix and post-fix handler
  behaviour.  In ``vulnerable`` mode an already-private capture receives a new
  seed; in ``fixed`` mode it is redirected to the landing page, matching the
  application's ``LookylooPrivateCapture`` error handler.

Run it with ``python server.py --mode vulnerable --port 0``.  The process
prints ``READY <port>`` on stdout.
"""

from __future__ import annotations

import argparse
import json
import re
import secrets
import threading
import uuid
from http import server
from urllib.parse import urlparse

TITLE_ONLY = """<!doctype html>
<html><head><title>Lookyloo</title></head>
<body>Lookyloo documentation and a mention of the product name.</body></html>
"""

LANDING = """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Lookyloo</title></head>
<body>
<footer class="lk-footer">
  <p class="lk-footer-about">
    <strong>Lookyloo</strong> <span class="lk-footer-version">v1.43.1</span>
  </p>
  <ul class="lk-footer-links">
    <li><a href="https://www.lookyloo.eu/docs/main/index.html">Documentation</a></li>
    <li><a href="https://github.com/Lookyloo/lookyloo/releases/tag/v1.43.1">Changelog</a></li>
    <li><a href="https://github.com/Lookyloo/lookyloo">Source code</a></li>
  </ul>
</footer>
</body></html>
"""

_PRIVATE_PATH = re.compile(
    r"^/admin/([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
    r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12})/private$"
)
_TREE_PATH = re.compile(r"^/tree/[0-9a-fA-F-]{36}$")


class _State:
    def __init__(self) -> None:
        self.mode = "vulnerable"
        self.captures: dict[str, dict[str, object]] = {}
        self.lock = threading.Lock()


_STATE = _State()


class Handler(server.BaseHTTPRequestHandler):
    """Serve the Lookyloo routes used by the detector."""

    server_version = "LookylooFixture/1.0"

    def log_message(self, format: str, *args: object) -> None:
        """Keep the fixture output clean."""

    def _send(
        self, status: int, body: bytes, content_type: str = "text/html", **headers: str
    ) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        for name, value in headers.items():
            self.send_header(name.replace("_", "-"), value)
        self.end_headers()
        if body:
            self.wfile.write(body)

    def _json(self, status: int, payload: dict[str, object]) -> None:
        self._send(status, json.dumps(payload).encode(), "application/json")

    def do_GET(self) -> None:
        path = urlparse(self.path).path
        if path == "/":
            body = TITLE_ONLY if _STATE.mode == "lookalike" else LANDING
            self._send(200, body.encode())
            return
        if _TREE_PATH.match(path):
            self._send(200, b"<html><body>synthetic capture</body></html>")
            return
        self._send(404, b"not found")

    def do_POST(self) -> None:
        path = urlparse(self.path).path
        length = int(self.headers.get("Content-Length", "0"))
        if length:
            self.rfile.read(length)

        if path == "/submit_capture":
            capture_uuid = str(uuid.uuid4())
            with _STATE.lock:
                _STATE.captures[capture_uuid] = {"private": False, "seeds": []}
            self.send_response(302)
            self.send_header("Location", f"/tree/{capture_uuid}")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return

        match = _PRIVATE_PATH.match(path)
        if match is None:
            self._send(404, b"not found")
            return
        capture_uuid = match.group(1).lower()
        with _STATE.lock:
            capture = _STATE.captures.get(capture_uuid)
            if capture is None:
                if _STATE.mode == "fixed":
                    # The fixed handler raises UUIDMissingInCache outside its
                    # error path; the application returns a generic 500.
                    self._send(500, b"Internal Server Error")
                    return
                self._json(
                    400,
                    {
                        "error": (
                            "Unable to make capture private: UUID "
                            f"{capture_uuid} does not exists in the cache."
                        )
                    },
                )
                return
            if capture["private"] and _STATE.mode == "fixed":
                # Lookyloo's LookylooPrivateCapture error handler redirects.
                self.send_response(302)
                self.send_header("Location", "/")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            capture["private"] = True
            seed = secrets.token_urlsafe(32)
            cast_seeds = capture["seeds"]
            assert isinstance(cast_seeds, list)
            cast_seeds.append(seed)
        self._json(
            200,
            {
                "info": f"Capture {capture_uuid} successfully made private.",
                "seed": seed,
            },
        )


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--mode", choices=("vulnerable", "fixed", "lookalike"), default="vulnerable"
    )
    parser.add_argument("--port", type=int, default=0)
    args = parser.parse_args()
    _STATE.mode = args.mode
    httpd = server.ThreadingHTTPServer(("127.0.0.1", args.port), Handler)
    print(f"READY {httpd.server_address[1]}", flush=True)
    httpd.serve_forever()


if __name__ == "__main__":
    main()
