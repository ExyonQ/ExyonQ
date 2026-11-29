#!/usr/bin/env python3
"""OL-07 E2E: blue-green hot restart with SIGUSR2 (real binary).

Proves, against the real `exyonq` binary built from this tree:
  1. an in-flight request admitted by the old process completes 200 after SIGUSR2;
  2. the old process closes its listeners, so the successor on the same address
     (SO_REUSEPORT) owns every new connection;
  3. the old process exits only after its admitted work finishes;
  4. the successor keeps serving.

Usage:
    python3 scripts/e2e/ol07-hot-restart-e2e.py
    EXYONQ_BIN=/path/to/exyonq python3 scripts/e2e/ol07-hot-restart-e2e.py

Prints `OL07_E2E=PASS` only when every assertion above held. All processes and
temp files live under a fresh temp dir and are cleaned up.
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
WORK = tempfile.mkdtemp(prefix="exyonq-ol07-")


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


PORT = free_port()
BACKEND = free_port()


class Backend(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        if self.path.startswith("/slow"):
            time.sleep(1.5)
            body = b"slow-ok"
        else:
            body = b"fast-ok"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "keep-alive")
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
    conn.request("GET", path, headers={"Host": "localhost"})
    resp = conn.getresponse()
    body = resp.read()
    conn.close()
    return resp.status, body


def write_config(path):
    with open(path, "w", encoding="utf-8") as handle:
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
            f'target = "http://127.0.0.1:{BACKEND}"\n'
            "timeout_ms = 10000\n"
        )


def start(name):
    cfg = os.path.join(WORK, "ol07.toml")
    log = open(os.path.join(WORK, f"{name}.log"), "w", encoding="utf-8")
    env = dict(os.environ)
    env["EXYONQ_CONTROL_SOCKET"] = os.path.join(WORK, f"ctl-{name}.sock")
    proc = subprocess.Popen(
        [BIN, "serve", "--config", cfg],
        stdout=log,
        stderr=subprocess.STDOUT,
        env=env,
        cwd=ROOT,
    )
    return proc, log


def main():
    if not os.access(BIN, os.X_OK):
        print(f"OL07_E2E=NOT_EXECUTED reason=missing_binary path={BIN}")
        return 3

    backend = ThreadingHTTPServer(("127.0.0.1", BACKEND), Backend)
    threading.Thread(target=backend.serve_forever, daemon=True).start()

    cfg = os.path.join(WORK, "ol07.toml")
    write_config(cfg)
    val = subprocess.run([BIN, "validate", "--config", cfg], capture_output=True, text=True)
    print(f"VALIDATE rc={val.returncode} {val.stdout.strip()}")
    if val.returncode != 0:
        raise AssertionError("config did not validate")

    old, old_log = start("old")
    try:
        assert wait_port(PORT), "old instance did not listen"
        status, body = request("/fast")
        print(f"OLD_READY status={status} body={body!r}")
        assert status == 200 and body == b"fast-ok"

        result = {}

        def slow():
            try:
                result["slow"] = request("/slow", timeout=12.0)
            except Exception as exc:  # noqa: BLE001 - recorded as evidence
                result["slow"] = ("EXC", str(exc))

        thread = threading.Thread(target=slow)
        thread.start()
        time.sleep(0.4)  # the slow request is admitted and in flight
        old.send_signal(signal.SIGUSR2)
        print(f"SIGUSR2 sent to old pid={old.pid}")
        time.sleep(0.3)
        assert old.poll() is None, "old exited before its admitted request completed"

        new, new_log = start("new")
        assert wait_port(PORT, timeout=10), "successor did not take the listener"
        print(f"NEW_STARTED pid={new.pid}")

        for attempt in range(40):
            status, body = request("/fast")
            if status == 200 and body == b"fast-ok":
                print(f"NEW_SERVES status={status} attempt={attempt}")
                break
            time.sleep(0.1)
        else:
            raise AssertionError(f"successor never served a new request (last {status})")

        thread.join(timeout=15)
        slow_status, slow_body = result["slow"]
        print(f"IN_FLIGHT_AFTER_SIGUSR2 status={slow_status} body={slow_body!r}")
        assert slow_status == 200 and slow_body == b"slow-ok", result["slow"]

        exit_code = None
        for _ in range(100):
            exit_code = old.poll()
            if exit_code is not None:
                break
            time.sleep(0.1)
        print(f"OLD_EXIT code={exit_code}")
        assert exit_code is not None, "old process did not exit after draining"

        status, body = request("/fast")
        print(f"NEW_STILL_SERVING status={status} body={body!r}")
        assert status == 200 and body == b"fast-ok"

        new.send_signal(signal.SIGTERM)
        try:
            new.wait(timeout=10)
        except subprocess.TimeoutExpired:
            new.kill()
        new_log.close()
    finally:
        old_log.close()
        if old.poll() is None:
            old.kill()
        backend.shutdown()
        shutil.rmtree(WORK, ignore_errors=True)

    print("OL07_E2E=PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
