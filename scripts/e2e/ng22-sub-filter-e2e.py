#!/usr/bin/env python3
"""NG-22 evidence: the documented SSI alternative works without an SSI engine.

Real components: a real HTTP origin serving HTML and plain text, the `exyonq`
binary from this tree as reverse proxy, and the runtime `sub_filter` response
transform (ADR-064) that replaces build-time include markers at the edge.

Journey:
  1. `GET /page.html` with `text/html` gets the marker replaced by `sub_filter`
     (build-time include equivalent, runtime substitution);
  2. `GET /plain.txt` with `text/plain` is untouched (MIME-scoped, default
     `sub_filter_types = ["text/html"]`), so the alternative does not rewrite
     arbitrary response bodies.

Prints `NG22_SUB_FILTER_E2E=PASS` only when every assertion held.
"""
import http.client
import os
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROOT = subprocess.run(
    ["git", "rev-parse", "--show-toplevel"], capture_output=True, text=True, check=True
).stdout.strip()
BIN = os.environ.get("EXYONQ_BIN", os.path.join(ROOT, "target/debug/exyonq"))
WORK = tempfile.mkdtemp(prefix="exyonq-ng22-")
MARKER = "BUILD_STAMP_PLACEHOLDER"
REPLACEMENT = "BUILT_AT_THE_EDGE"


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


PORT = free_port()
UPSTREAM = free_port()


class Origin(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        if self.path.startswith("/plain.txt"):
            body = f"{MARKER}\n".encode()
            content_type = "text/plain"
        else:
            body = f"<html><body>{MARKER}</body></html>\n".encode()
            content_type = "text/html"
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_args):
        pass


def wait_port(port, timeout=10.0):
    end = time.time() + timeout
    while time.time() < end:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return True
        except OSError:
            time.sleep(0.05)
    return False


def request(path, timeout=8.0):
    conn = http.client.HTTPConnection("127.0.0.1", PORT, timeout=timeout)
    conn.request("GET", path, headers={"Host": "localhost", "User-Agent": "ng22-e2e"})
    resp = conn.getresponse()
    body = resp.read()
    conn.close()
    return resp.status, resp.getheader("Content-Type"), body


def main():
    if not os.access(BIN, os.X_OK):
        print(f"NG22_SUB_FILTER_E2E=NOT_EXECUTED reason=missing_binary path={BIN}")
        return 3

    origin = ThreadingHTTPServer(("127.0.0.1", UPSTREAM), Origin)
    threading.Thread(target=origin.serve_forever, daemon=True).start()

    cfg = os.path.join(WORK, "exyonq.toml")
    with open(cfg, "w", encoding="utf-8") as handle:
        handle.write(
            "config_version = 2\n\n"
            '[logging.console]\nenabled = true\nstream = "stdout"\n\n'
            "[[server]]\n"
            f'listen = "127.0.0.1:{PORT}"\n'
            'routes = ["app"]\n\n'
            "[[route]]\n"
            'name = "app"\n'
            'match = { path = "/" }\n'
            'upstream = "app"\n\n'
            "[[upstream]]\n"
            'name = "app"\n'
            f'target = "http://127.0.0.1:{UPSTREAM}"\n'
            "timeout_ms = 10000\n\n"
            "[modules.sub_filter.routes.app]\n"
            f'rules = [{{ pattern = "{MARKER}", replacement = "{REPLACEMENT}" }}]\n'
        )
    val = subprocess.run([BIN, "validate", "--config", cfg], capture_output=True, text=True)
    print(f"VALIDATE rc={val.returncode} {val.stdout.strip()}")
    if val.returncode != 0:
        raise AssertionError("config did not validate")

    log = open(os.path.join(WORK, "exyonq.log"), "w", encoding="utf-8")
    env = dict(os.environ)
    env["EXYONQ_CONTROL_SOCKET"] = os.path.join(WORK, "ctl.sock")
    proc = subprocess.Popen(
        [BIN, "serve", "--config", cfg],
        stdout=log,
        stderr=subprocess.STDOUT,
        env=env,
        cwd=ROOT,
    )
    try:
        assert wait_port(PORT), "ExyonQ did not listen"
        status, content_type, body = request("/page.html")
        text = body.decode("utf-8", "replace")
        print(f"HTML status={status} content_type={content_type} body={text.strip()!r}")
        assert status == 200, status
        assert REPLACEMENT in text and MARKER not in text, text

        status, content_type, body = request("/plain.txt")
        text = body.decode("utf-8", "replace")
        print(f"PLAIN status={status} content_type={content_type} body={text.strip()!r}")
        assert status == 200, status
        assert MARKER in text and REPLACEMENT not in text, text

        origin_body = None
        conn = http.client.HTTPConnection("127.0.0.1", UPSTREAM, timeout=5)
        conn.request("GET", "/page.html")
        origin_body = conn.getresponse().read().decode()
        conn.close()
        assert MARKER in origin_body, "origin must still serve the raw marker"

        print("NG22_SUB_FILTER_E2E=PASS")
        return 0
    finally:
        if proc.poll() is None:
            proc.send_signal(signal.SIGTERM)
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
        log.close()
        origin.shutdown()
        shutil.rmtree(WORK, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
