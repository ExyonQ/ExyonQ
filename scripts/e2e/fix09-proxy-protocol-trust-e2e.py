#!/usr/bin/env python3
"""FIX-09 — PROXY protocol trust boundary on the real binary.

- `proxy_protocol.enabled = true` with an empty `trusted` list is rejected at
  config load; the explicit `allow_any = true` opt-in is accepted.
- Invalid trusted CIDRs are rejected.
- A trusted loopback peer can send PROXY v1/v2 and reaches the static route.
- An untrusted peer (listener trusts 10.9.9.0/24, client is 127.0.0.1) is
  dropped before any HTTP request is served even with a well-formed header.

Prints `FIX09_PROXY_TRUST_E2E=PASS` only when every assertion held.
"""
import os
import socket
import subprocess
import sys
import tempfile
import time

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
BIN = os.environ.get("EXYONQ_BIN", os.path.join(ROOT, "target/debug/exyonq"))
WORK = tempfile.mkdtemp(prefix="exyonq-fix09-")
WWW = os.path.join(WORK, "www")
CHECKS = []


def check(name, condition, detail=""):
    CHECKS.append((name, bool(condition)))
    print(f"{'PASS' if condition else 'FAIL'} {name} {detail}".rstrip())


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def wait_tcp(port, timeout=8.0):
    end = time.time() + timeout
    while time.time() < end:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return True
        except OSError:
            time.sleep(0.05)
    return False


def config(port, trusted, allow_any=False):
    trusted_toml = "[" + ", ".join(f'"{value}"' for value in trusted) + "]"
    return f"""
config_version = 2

[logging.console]
enabled = true
stream = "stdout"

[[server]]
listen = "127.0.0.1:{port}"
routes = ["site"]
proxy_protocol = {{ enabled = true, trusted = {trusted_toml}, allow_any = {str(allow_any).lower()} }}

[[route]]
name = "site"
match = {{ path = "/" }}
root = "{WWW}"
"""


def validate(port, trusted, allow_any=False):
    path = os.path.join(WORK, f"v-{time.time_ns()}.toml")
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(config(port, trusted, allow_any))
    return subprocess.run(
        [BIN, "validate", "--config", path], cwd=ROOT, capture_output=True, text=True
    )


def raw_request(port, header, timeout=3.0):
    """Return the HTTP response, or b"" when the peer closes without one."""
    sock = socket.create_connection(("127.0.0.1", port), timeout=timeout)
    sock.settimeout(timeout)
    sock.sendall(header + f"GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n".encode())
    data = b""
    try:
        while True:
            chunk = sock.recv(8192)
            if not chunk:
                break
            data += chunk
    except (socket.timeout, ConnectionResetError):
        pass
    finally:
        sock.close()
    return data


def serve(port, trusted, allow_any=False):
    path = os.path.join(WORK, f"server-{port}.toml")
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(config(port, trusted, allow_any))
    env = dict(os.environ)
    env["EXYONQ_CONTROL_SOCKET"] = os.path.join(WORK, f"ctl-{port}.sock")
    proc = subprocess.Popen(
        [BIN, "serve", "--config", path],
        cwd=ROOT,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        env=env,
    )
    return proc, wait_tcp(port)


def main():
    if not os.access(BIN, os.X_OK):
        print(f"FIX09_PROXY_TRUST_E2E=NOT_EXECUTED reason=missing_binary path={BIN}")
        return 3
    os.makedirs(WWW, exist_ok=True)
    with open(os.path.join(WWW, "index.html"), "w", encoding="utf-8") as handle:
        handle.write("fix09\n")

    port = free_port()
    empty = validate(port, [])
    check("empty_trusted_rejected", empty.returncode != 0, empty.stderr.strip()[:300])
    check(
        "empty_trusted_names_allow_any",
        "trusted CIDRs" in empty.stderr and "allow_any" in empty.stderr,
        empty.stderr.strip()[:300],
    )
    explicit = validate(port, [], allow_any=True)
    check("allow_any_accepted", explicit.returncode == 0, explicit.stderr.strip()[:300])
    invalid = validate(port, ["10.0.0.0/33"])
    check("invalid_cidr_rejected", invalid.returncode != 0, invalid.stderr.strip()[:300])

    trusted_proc, listening = serve(port, ["127.0.0.1/32"])
    try:
        check("trusted_listener_started", listening, f"port={port}")
        if listening:
            v1 = raw_request(port, b"PROXY TCP4 203.0.113.7 10.0.0.1 56324 443\r\n")
            check("trusted_v1_200", b" 200 " in v1, repr(v1[:120]))
            v2 = (
                b"\x0d\x0a\x0d\x0a\x00\x0d\x0a\x51\x55\x49\x54\x0a"
                b"\x21\x11\x00\x0c"
                b"\xcb\x00\x71\x09\x0a\x00\x00\x01\xc0\x38\x01\xbb"
            )
            v2_resp = raw_request(port, v2)
            check("trusted_v2_200", b" 200 " in v2_resp, repr(v2_resp[:120]))
    finally:
        trusted_proc.terminate()
        trusted_proc.wait(timeout=5)

    untrusted_port = free_port()
    untrusted_proc, untrusted_listening = serve(untrusted_port, ["10.9.9.0/24"])
    try:
        check("untrusted_listener_started", untrusted_listening, f"port={untrusted_port}")
        if untrusted_listening:
            response = raw_request(
                untrusted_port, b"PROXY TCP4 203.0.113.7 10.0.0.1 56324 443\r\n", timeout=1.5
            )
            check(
                "untrusted_peer_dropped",
                response == b"",
                f"bytes={len(response)} first={response[:80]!r}",
            )
    finally:
        untrusted_proc.terminate()
        untrusted_proc.wait(timeout=5)

    failed = [name for name, ok in CHECKS if not ok]
    if failed:
        print(f"FIX09_PROXY_TRUST_E2E=FAIL failed={','.join(failed)}")
        return 1
    print("FIX09_PROXY_TRUST_E2E=PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
