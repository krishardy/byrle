#!/usr/bin/env python3
"""GuardDog as a detector service, for BYRLE_DETECTORS='guarddog=http://<host>:8000'.

Each request carries `Authorization: Bearer <key>`, the key in BYRLE_DETECTOR_KEY:

  GET  /version  {"version": <the last line `guarddog --version` prints>, "ecosystems": [...]}
  POST /scan     {"ecosystem": "npm", "name": "express", "version": "5.3.0"}
                 answered with the JSON `guarddog <ecosystem> scan` prints
  GET  /health   "ok", with no key, for the container's health check

GuardDog runs with an environment of its own, which holds no key. Only the standard library
is used: the image has no pip. See docs/engineering_decisions/0150-detector-services.md.
"""

import hmac
import http.server
import json
import os
import re
import subprocess
import sys
import tempfile
import threading

PROGRAM = os.environ.get("GUARDDOG_PROGRAM", "guarddog")
PORT = int(os.environ.get("GUARDDOG_SERVICE_PORT", "8000"))
SCANS = threading.BoundedSemaphore(int(os.environ.get("GUARDDOG_SERVICE_SCANS", "2")))
MIN_KEY_CHARS = 32
MAX_REQUEST_BYTES = 4096
SCAN_SECONDS = 280

# byrle's name for an ecosystem, and GuardDog's command for it. GuardDog 3.2.0 has none for
# Maven.
ECOSYSTEMS = {"npm": "npm", "pypi": "pypi", "go": "go", "cargo": "crates"}

# Names and versions in the characters npm, PyPI, crates.io and Go module paths use. Neither
# may start with `-`, which GuardDog would read as an option.
NAME = re.compile(r"[A-Za-z0-9@_.~+][A-Za-z0-9@/_.~+-]{0,213}")
VERSION = re.compile(r"[A-Za-z0-9_.~+!][A-Za-z0-9_.~+!-]{0,127}")

# What GuardDog is given of this environment: the paths it reads, and the forward proxies.
PASSED = (
    "PATH",
    "HOME",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "GUARDDOG_TOP_PACKAGES_CACHE_LOCATION",
    "PYTHONDONTWRITEBYTECODE",
    "HTTPS_PROXY",
    "https_proxy",
    "HTTP_PROXY",
    "http_proxy",
    "NO_PROXY",
    "no_proxy",
)


def scan_environment():
    """The variables GuardDog is run with: those in PASSED that are set."""
    return {name: os.environ[name] for name in PASSED if name in os.environ}


def guarddog_version():
    """The last line `guarddog --version` prints that is not blank."""
    printed = subprocess.run(
        [PROGRAM, "--version"],
        capture_output=True,
        text=True,
        env=scan_environment(),
        timeout=60,
        check=True,
    )
    lines = [line.strip() for line in printed.stdout.splitlines() if line.strip()]
    if not lines:
        raise SystemExit(f"{PROGRAM} --version printed no version")
    return lines[-1]


def last_line(text):
    """The last line of `text` that is not blank, cut to 500 characters."""
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    return (lines[-1] if lines else "nothing")[:500]


def scan(ecosystem, name, version):
    """GuardDog's JSON for the version, as (status, body)."""
    with SCANS, tempfile.TemporaryDirectory(prefix="scan-") as directory:
        try:
            ran = subprocess.run(
                [
                    PROGRAM,
                    ECOSYSTEMS[ecosystem],
                    "scan",
                    name,
                    f"--version={version}",
                    "--output-format=json",
                ],
                capture_output=True,
                text=True,
                cwd=directory,
                env=scan_environment(),
                timeout=SCAN_SECONDS,
                check=False,
            )
        except subprocess.TimeoutExpired:
            return 504, {"error": f"guarddog ran past {SCAN_SECONDS} seconds"}
    if ran.returncode != 0:
        return 502, {"error": f"guarddog exited {ran.returncode}: {last_line(ran.stderr)}"}
    try:
        return 200, json.loads(ran.stdout)
    except ValueError:
        return 502, {"error": f"guarddog printed no JSON: {last_line(ran.stderr)}"}


class Handler(http.server.BaseHTTPRequestHandler):
    """The three paths the module docstring lists."""

    server_version = "byrle-guarddog"
    sys_version = ""
    key = b""
    about = {}

    def answer(self, status, body):
        data = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def authorised(self):
        given = self.headers.get("Authorization", "").encode()
        if hmac.compare_digest(given, b"Bearer " + self.key):
            return True
        self.answer(401, {"error": "the key is missing or wrong"})
        return False

    def do_GET(self):
        if self.path == "/health":
            self.answer(200, "ok")
        elif not self.authorised():
            return
        elif self.path == "/version":
            self.answer(200, self.about)
        else:
            self.answer(404, {"error": f"no {self.path}"})

    def do_POST(self):
        if not self.authorised():
            return
        if self.path != "/scan":
            self.answer(404, {"error": f"no {self.path}"})
            return
        try:
            length = int(self.headers.get("Content-Length", ""))
        except ValueError:
            self.answer(411, {"error": "no Content-Length"})
            return
        if not 0 < length <= MAX_REQUEST_BYTES:
            self.answer(413, {"error": f"a scan is 1 to {MAX_REQUEST_BYTES} bytes"})
            return
        try:
            asked = json.loads(self.rfile.read(length))
            ecosystem, name, version = asked["ecosystem"], asked["name"], asked["version"]
        except (ValueError, TypeError, KeyError):
            self.answer(400, {"error": "not {ecosystem, name, version} as JSON"})
            return
        if ecosystem not in ECOSYSTEMS:
            self.answer(400, {"error": f"GuardDog does not scan {ecosystem!r}"})
            return
        if not (
            isinstance(name, str)
            and isinstance(version, str)
            and NAME.fullmatch(name)
            and VERSION.fullmatch(version)
        ):
            self.answer(400, {"error": "the name or version has characters no registry uses"})
            return
        self.answer(*scan(ecosystem, name, version))

    def log_message(self, format, *args):
        sys.stderr.write(f"{self.address_string()} {format % args}\n")


def main():
    key = os.environ.pop("BYRLE_DETECTOR_KEY", "")
    if len(key) < MIN_KEY_CHARS:
        raise SystemExit(f"BYRLE_DETECTOR_KEY has fewer than {MIN_KEY_CHARS} characters")
    Handler.key = key.encode()
    Handler.about = {"version": guarddog_version(), "ecosystems": sorted(ECOSYSTEMS)}
    server = http.server.ThreadingHTTPServer(("0.0.0.0", PORT), Handler)
    sys.stderr.write(f"guarddog {Handler.about['version']} on port {PORT}\n")
    server.serve_forever()


if __name__ == "__main__":
    main()
