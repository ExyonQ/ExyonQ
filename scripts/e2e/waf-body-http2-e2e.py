#!/usr/bin/env python3
"""HTTP/2 request-body WAF inspection evidence.

POSTs a body over h2c to the real `exyonq` proxy path, with and without a
Content-Length header, while a native body rule matches. The observable WAF
decision must be the same 403 on both framing shapes.

Prints WAF_BODY_HTTP2_E2E=PASS checks=N.
"""
import os
import shutil
import socket
import socketserver
import subprocess
import sys
import tempfile
import threading
import time
import traceback

import h2.config
import h2.connection
import h2.events

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
BIN = os.environ.get("EXYONQ_BIN", os.path.join(ROOT, "target/debug/exyonq"))
WORK = tempfile.mkdtemp(prefix="exyonq-body-h2-")
WWW = os.path.join(WORK, "www")
CHECKS = []
UPSTREAM = None
UPSTREAM_PORT = None


def check(name, condition, detail=""):
    CHECKS.append((name, bool(condition)))
    print(f"{'PASS' if condition else 'FAIL'} {name} {detail}".rstrip())


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        data = b""
        while b"\r\n\r\n" not in data:
            chunk = self.request.recv(65536)
            if not chunk:
                return
            data += chunk
        head, rest = data.split(b"\r\n\r\n", 1)
        length = 0
        for line in head.split(b"\r\n")[1:]:
            if line.lower().startswith(b"content-length:"):
                length = int(line.split(b":", 1)[1])
        while len(rest) < length:
            rest += self.request.recv(65536)
        self.request.sendall(
            b"HTTP/1.1 200 OK\r\ncontent-length: 3\r\nconnection: close\r\n\r\nok\n"
        )


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


def start_upstream():
    global UPSTREAM, UPSTREAM_PORT
    UPSTREAM_PORT = free_port()
    UPSTREAM = Server(("127.0.0.1", UPSTREAM_PORT), Handler)
    threading.Thread(target=UPSTREAM.serve_forever, daemon=True).start()


def config(port):
    return f"""
config_version = 2

[logging.console]
enabled = true
stream = "stdout"

[waf]
enabled = true
mode = "block"
engine = "native"

[[waf.ruleset]]
id = "h2-body"

[[waf.ruleset.rule]]
id = "H2-BODY"
enabled = true
pattern = "H2-SECRET"
target = "body"
operator = "contains"
action = "block"
phases = ["request_body_chunk"]

[[server]]
listen = "127.0.0.1:{port}"
routes = ["site"]

[[route]]
name = "site"
match = {{ path = "/" }}
upstream = "backend"

[[upstream]]
name = "backend"
target = "http://127.0.0.1:{UPSTREAM_PORT}"
"""


def wait_tcp(port, timeout=15.0):
    end = time.time() + timeout
    while time.time() < end:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return True
        except OSError:
            time.sleep(0.05)
    return False


def h2_post(port, body, with_content_length):
    sock = socket.create_connection(("127.0.0.1", port), timeout=10)
    conn = h2.connection.H2Connection(
        config=h2.config.H2Configuration(client_side=True, header_encoding=None)
    )
    conn.initiate_connection()
    sock.sendall(conn.data_to_send())
    stream_id = conn.get_next_available_stream_id()
    headers = [
        (b":method", b"POST"),
        (b":scheme", b"http"),
        (b":authority", b"localhost"),
        (b":path", b"/"),
        (b"content-type", b"application/octet-stream"),
    ]
    if with_content_length:
        headers.append((b"content-length", str(len(body)).encode()))
    conn.send_headers(stream_id, headers, end_stream=False)
    conn.send_data(stream_id, body, end_stream=True)
    sock.sendall(conn.data_to_send())
    sock.settimeout(10)
    status = None
    ended = False
    while not ended:
        data = sock.recv(65536)
        if not data:
            break
        for event in conn.receive_data(data):
            if isinstance(event, h2.events.ResponseReceived):
                for key, value in event.headers:
                    if key == b":status":
                        status = int(value)
            if isinstance(event, h2.events.StreamEnded):
                ended = True
    conn.close_connection()
    sock.close()
    return status


def main():
    if not os.access(BIN, os.X_OK):
        print("WAF_BODY_HTTP2_E2E=NOT_EXECUTED reason=missing_binary")
        return 3
    os.makedirs(WWW, exist_ok=True)
    start_upstream()
    port = free_port()
    config_path = os.path.join(WORK, "h2-body.toml")
    with open(config_path, "w", encoding="utf-8") as handle:
        handle.write(config(port))
    env = dict(os.environ)
    env["EXYONQ_CONTROL_SOCKET"] = os.path.join(WORK, "ctl.sock")
    proc = subprocess.Popen(
        [BIN, "serve", "--config", config_path],
        cwd=ROOT,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        env=env,
    )
    try:
        check("h2_listening", wait_tcp(port), f"port={port}")
        if wait_tcp(port):
            with_length = h2_post(port, b"xx H2-SECRET yy", True)
            check(
                "h2_with_content_length_blocked",
                with_length == 403,
                f"status={with_length}",
            )
            without_length = h2_post(port, b"xx H2-SECRET yy", False)
            check(
                "h2_without_content_length_blocked",
                without_length == 403,
                f"status={without_length}",
            )
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
        if UPSTREAM is not None:
            UPSTREAM.shutdown()
            UPSTREAM.server_close()
    failed = [name for name, ok in CHECKS if not ok]
    if failed:
        print(f"WAF_BODY_HTTP2_E2E=FAIL failed={','.join(failed)}")
        return 1
    print(f"WAF_BODY_HTTP2_E2E=PASS checks={len(CHECKS)}")
    return 0


if __name__ == "__main__":
    try:
        code = main()
    except Exception:
        traceback.print_exc()
        print("WAF_BODY_HTTP2_E2E=FAIL reason=unexpected_exception")
        code = 1
    finally:
        shutil.rmtree(WORK, ignore_errors=True)
    sys.exit(code)
