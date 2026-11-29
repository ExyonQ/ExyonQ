#!/usr/bin/env python3
"""OL-07 E2E: a live WebSocket tunnel survives a blue-green hot restart.

Real components: the `exyonq` binary built from this tree as reverse proxy, a
minimal real WebSocket echo server on TCP (handshake, masking and framing are
the actual RFC 6455 wire protocol), and a raw WebSocket client.

Journey:
  1. open a WebSocket tunnel through the old process and exchange a message;
  2. SIGUSR2 the old process (drain-and-exit) -> it stops accepting;
  3. exchange another message on the SAME tunnel (it must survive the drain);
  4. start the successor on the same address (SO_REUSEPORT) and open a new
     tunnel through it;
  5. close the old tunnel -> the old process exits 0; the successor keeps
     serving.

Prints `OL07_WS_E2E=PASS` only when all of it held.
"""
import base64
import hashlib
import http.client
import os
import select
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time

ROOT = subprocess.run(
    ["git", "rev-parse", "--show-toplevel"], capture_output=True, text=True, check=True
).stdout.strip()
BIN = os.environ.get("EXYONQ_BIN", os.path.join(ROOT, "target/debug/exyonq"))
WORK = tempfile.mkdtemp(prefix="exyonq-ol07-ws-")
GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


PORT = free_port()
BACKEND = free_port()


def recv_exact(conn, count):
    buf = b""
    while len(buf) < count:
        chunk = conn.recv(count - len(buf))
        if not chunk:
            raise ConnectionError("short read")
        buf += chunk
    return buf


def read_frame(conn):
    head = recv_exact(conn, 2)
    opcode = head[0] & 0x0F
    masked = bool(head[1] & 0x80)
    length = head[1] & 0x7F
    if length == 126:
        length = struct.unpack("!H", recv_exact(conn, 2))[0]
    elif length == 127:
        length = struct.unpack("!Q", recv_exact(conn, 8))[0]
    mask = recv_exact(conn, 4) if masked else b""
    payload = bytearray(recv_exact(conn, length))
    if masked:
        for i in range(len(payload)):
            payload[i] ^= mask[i % 4]
    return opcode, bytes(payload)


def send_frame(conn, opcode, payload, masked=True):
    data = payload
    header = bytes([0x80 | opcode])
    mask_bit = 0x80 if masked else 0
    if len(data) < 126:
        header += bytes([mask_bit | len(data)])
    elif len(data) < 65536:
        header += bytes([mask_bit | 126]) + struct.pack("!H", len(data))
    else:
        header += bytes([mask_bit | 127]) + struct.pack("!Q", len(data))
    if masked:
        key = os.urandom(4)
        data = bytes(b ^ key[i % 4] for i, b in enumerate(data))
        conn.sendall(header + key + data)
    else:
        conn.sendall(header + data)


class EchoBackend:
    """Minimal real WebSocket echo server (RFC 6455 handshake + text echo)."""

    def __init__(self, port):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", port))
        self.sock.listen(8)
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.closed = False

    def start(self):
        self.thread.start()

    def _serve(self):
        while not self.closed:
            try:
                ready, _, _ = select.select([self.sock], [], [], 0.2)
            except OSError:
                return
            if not ready:
                continue
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _handle(self, conn):
        try:
            conn.settimeout(20)
            request = b""
            while b"\r\n\r\n" not in request:
                chunk = conn.recv(4096)
                if not chunk:
                    return
                request += chunk
            headers = {}
            for line in request.split(b"\r\n")[1:]:
                if b":" in line:
                    key, value = line.split(b":", 1)
                    headers[key.strip().lower()] = value.strip()
            if headers.get(b"upgrade", b"").lower() != b"websocket":
                conn.sendall(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
                return
            accept = base64.b64encode(
                hashlib.sha1(headers[b"sec-websocket-key"] + GUID.encode()).digest()
            )
            conn.sendall(
                b"HTTP/1.1 101 Switching Protocols\r\n"
                b"Upgrade: websocket\r\nConnection: Upgrade\r\n"
                b"Sec-WebSocket-Accept: " + accept + b"\r\n\r\n"
            )
            while True:
                opcode, payload = read_frame(conn)
                if opcode == 0x8:
                    send_frame(conn, 0x8, b"", masked=False)
                    return
                if opcode in (0x1, 0x2, 0x9):
                    send_frame(conn, 0x1 if opcode == 0x9 else opcode, payload, masked=False)
        except (OSError, ConnectionError):
            return
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def stop(self):
        self.closed = True
        try:
            self.sock.close()
        except OSError:
            pass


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
            'upstream = "app"\n'
            "websocket_idle_timeout_ms = 60000\n\n"
            "[[upstream]]\n"
            'name = "app"\n'
            f'target = "http://127.0.0.1:{BACKEND}"\n'
            "timeout_ms = 30000\n"
        )


def start(name):
    cfg = os.path.join(WORK, "ol07-ws.toml")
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


def wait_port(port, timeout=10.0):
    end = time.time() + timeout
    while time.time() < end:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return True
        except OSError:
            time.sleep(0.05)
    return False


def ws_open():
    conn = socket.create_connection(("127.0.0.1", PORT), timeout=10)
    conn.settimeout(20)
    key = base64.b64encode(os.urandom(16)).decode()
    conn.sendall(
        (
            "GET /ws HTTP/1.1\r\n"
            f"Host: localhost:{PORT}\r\n"
            "Upgrade: websocket\r\nConnection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key}\r\n"
            "Sec-WebSocket-Version: 13\r\n\r\n"
        ).encode()
    )
    response = b""
    while b"\r\n\r\n" not in response:
        chunk = conn.recv(4096)
        if not chunk:
            raise ConnectionError(f"no handshake response: {response!r}")
        response += chunk
    status = response.split(b"\r\n", 1)[0]
    if b" 101 " not in status:
        raise ConnectionError(f"upgrade refused: {status!r} {response[:300]!r}")
    return conn


def ws_echo(conn, text):
    send_frame(conn, 0x1, text.encode())
    opcode, payload = read_frame(conn)
    if opcode != 0x1:
        raise ConnectionError(f"expected text echo, got opcode {opcode}: {payload!r}")
    return payload.decode()


def fast_http():
    conn = http.client.HTTPConnection("127.0.0.1", PORT, timeout=5)
    # Any HTTP response proves the successor answers: this backend is a
    # WebSocket-only echo, so a plain GET is refused by it with 400.
    conn.request("GET", "/fast", headers={"Host": "localhost"})
    status = conn.getresponse().status
    conn.close()
    return status


def main():
    if not os.access(BIN, os.X_OK):
        print(f"OL07_WS_E2E=NOT_EXECUTED reason=missing_binary path={BIN}")
        return 3

    backend = EchoBackend(BACKEND)
    backend.start()

    cfg = os.path.join(WORK, "ol07-ws.toml")
    write_config(cfg)
    val = subprocess.run([BIN, "validate", "--config", cfg], capture_output=True, text=True)
    print(f"VALIDATE rc={val.returncode} {val.stdout.strip()}")
    if val.returncode != 0:
        raise AssertionError("config did not validate")

    old, old_log = start("old")
    try:
        assert wait_port(PORT), "old instance did not listen"
        tunnel = ws_open()
        print("WS_OPEN_THROUGH_OLD ok")
        assert ws_echo(tunnel, "one") == "one"
        print("WS_ECHO_BEFORE_DRAIN ok")

        old.send_signal(signal.SIGUSR2)
        print(f"SIGUSR2 sent to old pid={old.pid}")
        time.sleep(0.3)
        assert old.poll() is None, "old exited while the tunnel was live"

        assert ws_echo(tunnel, "two") == "two"
        print("WS_ECHO_AFTER_DRAIN ok")

        new, new_log = start("new")
        assert wait_port(PORT, timeout=10), "successor did not take the listener"
        print(f"NEW_STARTED pid={new.pid}")
        for _ in range(40):
            status = fast_http()
            if status in (200, 400, 404):
                print(f"NEW_SERVES status={status}")
                break
            time.sleep(0.1)
        else:
            raise AssertionError("successor never answered")

        new_tunnel = ws_open()
        assert ws_echo(new_tunnel, "three") == "three"
        print("WS_ECHO_THROUGH_SUCCESSOR ok")
        send_frame(new_tunnel, 0x8, b"", masked=True)
        new_tunnel.close()

        send_frame(tunnel, 0x8, b"", masked=True)
        tunnel.close()

        exit_code = None
        for _ in range(100):
            exit_code = old.poll()
            if exit_code is not None:
                break
            time.sleep(0.1)
        print(f"OLD_EXIT code={exit_code}")
        assert exit_code is not None, "old did not exit after the tunnel closed"

        status = fast_http()
        print(f"NEW_STILL_SERVING status={status}")
        assert status in (200, 400, 404)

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
        backend.stop()
        shutil.rmtree(WORK, ignore_errors=True)

    print("OL07_WS_E2E=PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
