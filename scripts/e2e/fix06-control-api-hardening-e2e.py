#!/usr/bin/env python3
"""FIX-06 (BUG-06/07) evidence: hardened HTTP control API.

Drives the real `exyonq` binary with `EXYONQ_API_TCP` and asserts:
  - `/api/v1/live` is unauthenticated and HEAD-safe;
  - authenticated unknown route -> 404, wrong method -> 405 + `Allow`;
  - missing token on a protected route -> 401;
  - the connection ceiling returns 503 + `Retry-After` instead of queueing.

Prints `FIX06_CONTROL_API_E2E=PASS checks=N`.
"""
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import traceback

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
BIN = os.environ.get("EXYONQ_BIN", os.path.join(ROOT, "target/debug/exyonq"))
TOKEN = "exq_sk_v1_fix06_control_test"
WORK = tempfile.mkdtemp(prefix="exyonq-fix06-")
WWW = os.path.join(WORK, "www")
CHECKS = []


def check(name, condition, detail=""):
    CHECKS.append((name, bool(condition)))
    print(f"{'PASS' if condition else 'FAIL'} {name} {detail}".rstrip())


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def wait_tcp(port, timeout=15.0):
    end = time.time() + timeout
    while time.time() < end:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return True
        except OSError:
            time.sleep(0.05)
    return False


def raw(port, request, timeout=5.0):
    with socket.create_connection(("127.0.0.1", port), timeout=timeout) as sock:
        sock.sendall(request.encode())
        chunks = []
        while True:
            data = sock.recv(65536)
            if not data:
                break
            chunks.append(data)
            merged = b"".join(chunks)
            if b"\r\n\r\n" in merged:
                head, _, body = merged.partition(b"\r\n\r\n")
                length = 0
                for line in head.split(b"\r\n"):
                    if line.lower().startswith(b"content-length:"):
                        length = int(line.split(b":", 1)[1].strip())
                if len(body) >= length:
                    break
        return b"".join(chunks).decode("utf-8", "replace")


def request(port, method, path, token=None):
    auth = f"X-ExyonQ-Server-Token: {token}\r\n" if token else ""
    return raw(
        port,
        f"{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n{auth}\r\n",
    )


def split(response):
    head, _, body = response.partition("\r\n\r\n")
    return head, body


def main():
    if not os.access(BIN, os.X_OK):
        print("FIX06_CONTROL_API_E2E=NOT_EXECUTED reason=missing_binary")
        return 3
    os.makedirs(WWW, exist_ok=True)
    with open(os.path.join(WWW, "index.html"), "w", encoding="utf-8") as handle:
        handle.write("fix06\n")
    http_port = free_port()
    api_port = free_port()
    config = os.path.join(WORK, "config.toml")
    with open(config, "w", encoding="utf-8") as handle:
        handle.write(
            f'''config_version = 2

[logging.console]
enabled = true
stream = "stdout"

[[server]]
listen = "127.0.0.1:{http_port}"
routes = ["site"]

[[route]]
name = "site"
match = {{ path = "/" }}
root = "{WWW}"
'''
        )
    env = dict(os.environ)
    env["EXYONQ_CONFIG"] = config
    env["EXYONQ_SERVER_TOKEN"] = TOKEN
    env["EXYONQ_API_TCP"] = f"127.0.0.1:{api_port}"
    proc = subprocess.Popen(
        [BIN, "serve", "--config", config],
        cwd=ROOT,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        env=env,
    )
    try:
        check("api_listening", wait_tcp(api_port), f"port={api_port}")
        if not wait_tcp(api_port):
            print("FIX06_CONTROL_API_E2E=FAIL failed=api_listening")
            return 1

        response = request(api_port, "GET", "/api/v1/live")
        head, body = split(response)
        check("live_unauthenticated_200", head.startswith("HTTP/1.1 200"), head)
        check("live_body", "live" in body, body[:80])

        response = request(api_port, "HEAD", "/api/v1/live")
        head, body = split(response)
        check("live_head_200", head.startswith("HTTP/1.1 200"), head)
        check("live_head_no_body", body == "", repr(body[:60]))

        response = request(api_port, "GET", "/api/v1/health")
        head, _ = split(response)
        check("health_requires_token", head.startswith("HTTP/1.1 401"), head)

        response = request(api_port, "GET", "/api/v1/unknown", TOKEN)
        head, _ = split(response)
        check("unknown_route_404", head.startswith("HTTP/1.1 404"), head)

        response = request(api_port, "POST", "/api/v1/health", TOKEN)
        head, _ = split(response)
        check("wrong_method_405", head.startswith("HTTP/1.1 405"), head)
        check("wrong_method_allow", "allow: get, head" in head.lower(), head)

        response = request(api_port, "HEAD", "/api/v1/health", TOKEN)
        head, body = split(response)
        check("health_head_200", head.startswith("HTTP/1.1 200"), head)
        check("health_head_no_body", body == "", repr(body[:60]))

        # Exhaustion: hold opens until the ceiling (64) is reached, then the
        # next connection must be rejected with 503 + Retry-After.
        idle = []
        try:
            for _ in range(64):
                sock = socket.create_connection(("127.0.0.1", api_port), timeout=2)
                idle.append(sock)
            time.sleep(0.3)
            response = request(api_port, "GET", "/api/v1/live")
            head, _ = split(response)
            check("exhaustion_503", head.startswith("HTTP/1.1 503"), head)
            check("exhaustion_retry_after", "retry-after: 1" in head.lower(), head)
        finally:
            for sock in idle:
                sock.close()
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=8)
            except subprocess.TimeoutExpired:
                proc.kill()
    failed = [name for name, ok in CHECKS if not ok]
    if failed:
        print(f"FIX06_CONTROL_API_E2E=FAIL failed={','.join(failed)}")
        return 1
    print(f"FIX06_CONTROL_API_E2E=PASS checks={len(CHECKS)}")
    return 0


if __name__ == "__main__":
    try:
        code = main()
    except Exception:
        traceback.print_exc()
        print("FIX06_CONTROL_API_E2E=FAIL reason=unexpected_exception")
        code = 1
    finally:
        shutil.rmtree(WORK, ignore_errors=True)
    sys.exit(code)
