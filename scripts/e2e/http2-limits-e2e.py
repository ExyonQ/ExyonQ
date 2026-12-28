#!/usr/bin/env python3
"""HTTP/2 limits evidence: `[tuning] http2_max_concurrent_streams` and
`max_header_bytes` on the real h2c path.

Uses a real Python `h2` client against the built `exyonq` binary. The proxy
upstream delays responses so two streams remain active long enough to observe
the advertised concurrency cap and its recovery.

Prints HTTP2_LIMITS_E2E=PASS checks=N.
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
import h2.settings
import h2.exceptions

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
BIN = os.environ.get("EXYONQ_BIN", os.path.join(ROOT, "target/debug/exyonq"))
WORK = tempfile.mkdtemp(prefix="exyonq-http2-")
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


class SlowHandler(socketserver.BaseRequestHandler):
    def handle(self):
        sock = self.request
        sock.settimeout(10)
        data = b""
        while b"\r\n\r\n" not in data:
            chunk = sock.recv(65536)
            if not chunk:
                return
            data += chunk
        head, rest = data.split(b"\r\n\r\n", 1)
        headers = {}
        for line in head.split(b"\r\n")[1:]:
            if b":" in line:
                key, value = line.split(b":", 1)
                headers[key.strip().lower()] = value.strip()
        length = int(headers.get(b"content-length", b"0"))
        while len(rest) < length:
            chunk = sock.recv(65536)
            if not chunk:
                break
            rest += chunk
        time.sleep(1.2)
        payload = b"ok\n"
        sock.sendall(
            b"HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\ncontent-length: "
            + str(len(payload)).encode()
            + b"\r\nconnection: close\r\n\r\n"
            + payload
        )


class ThreadedServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


def start_upstream():
    global UPSTREAM, UPSTREAM_PORT
    UPSTREAM_PORT = free_port()
    UPSTREAM = ThreadedServer(("127.0.0.1", UPSTREAM_PORT), SlowHandler)
    threading.Thread(target=UPSTREAM.serve_forever, daemon=True).start()


def stop_upstream():
    if UPSTREAM is not None:
        UPSTREAM.shutdown()
        UPSTREAM.server_close()


def wait_tcp(port, timeout=15.0):
    end = time.time() + timeout
    while time.time() < end:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return True
        except OSError:
            time.sleep(0.05)
    return False


def config(port, streams=2, header_bytes=8192):
    return f"""
config_version = 2

[logging.console]
enabled = true
stream = "stdout"

[tuning]
http2_max_concurrent_streams = {streams}
max_header_bytes = {header_bytes}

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


def write_config(name, text):
    path = os.path.join(WORK, name + ".toml")
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(text)
    return path


def start(config_path):
    env = dict(os.environ)
    env["EXYONQ_CONTROL_SOCKET"] = os.path.join(WORK, "ctl.sock")
    return subprocess.Popen(
        [BIN, "serve", "--config", config_path],
        cwd=ROOT,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        env=env,
    )


def stop(proc):
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()


class Client:
    def __init__(self, port):
        self.sock = socket.create_connection(("127.0.0.1", port), timeout=10)
        self.conn = h2.connection.H2Connection(
            config=h2.config.H2Configuration(client_side=True, header_encoding=None)
        )
        self.conn.initiate_connection()
        self.sock.sendall(self.conn.data_to_send())
        self.remote = None
        self.events = []
        self._pump_until_settings()

    def _send(self, stream_id, headers, end_stream):
        self.conn.send_headers(stream_id, headers, end_stream=end_stream)
        self.sock.sendall(self.conn.data_to_send())

    def _pump_until_settings(self, timeout=5):
        self.sock.settimeout(timeout)
        deadline = time.time() + timeout
        while self.remote is None and time.time() < deadline:
            data = self.sock.recv(65536)
            if not data:
                break
            for event in self.conn.receive_data(data):
                if isinstance(event, h2.events.RemoteSettingsChanged):
                    self.remote = event
                self.events.append(event)
        if self.remote is None:
            raise RuntimeError("server did not send SETTINGS")

    def pump(self, timeout=5):
        self.sock.settimeout(timeout)
        deadline = time.time() + timeout
        while time.time() < deadline:
            try:
                data = self.sock.recv(65536)
            except socket.timeout:
                break
            if not data:
                break
            for event in self.conn.receive_data(data):
                self.events.append(event)
        self.sock.sendall(self.conn.data_to_send())

    def get_stream(self, method, path, body=b"", headers=None, end_stream=True):
        stream_id = self.conn.get_next_available_stream_id()
        request_headers = [
            (b":method", method.encode()),
            (b":scheme", b"http"),
            (b":authority", b"localhost"),
            (b":path", path.encode()),
        ]
        for key, value in (headers or []):
            request_headers.append((key, value))
        if body:
            request_headers.append((b"content-length", str(len(body)).encode()))
        self.conn.send_headers(stream_id, request_headers, end_stream=not body and end_stream)
        if body:
            self.conn.send_data(stream_id, body, end_stream=end_stream)
        self.sock.sendall(self.conn.data_to_send())
        return stream_id

    def statuses(self):
        out = {}
        for event in self.events:
            if isinstance(event, h2.events.ResponseReceived) and event.stream_id not in out:
                for key, value in event.headers:
                    if key == b":status":
                        out[event.stream_id] = int(value)
        return out

    def resets(self):
        return [
            event
            for event in self.events
            if isinstance(event, h2.events.StreamReset)
        ]

    def close(self):
        try:
            self.conn.close_connection()
            self.sock.sendall(self.conn.data_to_send())
        except Exception:
            pass
        self.sock.close()


def main():
    if not os.access(BIN, os.X_OK):
        print("HTTP2_LIMITS_E2E=NOT_EXECUTED reason=missing_binary")
        return 3
    os.makedirs(WWW, exist_ok=True)
    start_upstream()
    port = free_port()
    config_path = write_config("h2-limits", config(port))
    proc = start(config_path)
    client = None
    try:
        ready = wait_tcp(port)
        check("h2_listening", ready, f"port={port}")
        if not ready:
            print("HTTP2_LIMITS_E2E=FAIL failed=h2_listening")
            return 1

        client = Client(port)
        changed = client.remote.changed_settings
        streams_setting = changed.get(h2.settings.SettingCodes.MAX_CONCURRENT_STREAMS)
        headers_setting = changed.get(h2.settings.SettingCodes.MAX_HEADER_LIST_SIZE)
        max_streams = streams_setting.new_value if streams_setting else None
        max_headers = headers_setting.new_value if headers_setting else None
        check("settings_max_concurrent_streams", max_streams == 2, f"value={max_streams}")
        check("settings_max_header_list_size", max_headers == 8192, f"value={max_headers}")

        # Invalid tuning values are rejected before startup.
        for value in (0, 1025):
            bad = write_config(
                f"bad-streams-{value}",
                config(free_port(), streams=value),
            )
            result = subprocess.run(
                [BIN, "validate", bad],
                cwd=ROOT,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                timeout=20,
            )
            text = ((result.stdout or "") + (result.stderr or "")).lower()
            check(
                f"invalid_streams_{value}_rejected",
                result.returncode != 0
                and "http2_max_concurrent_streams" in text,
                f"exit={result.returncode} text={text.strip()[-100:]}",
            )

        # Oversized header block is refused, never served.
        big = client.get_stream(
            "GET", "/", headers=[(b"x-pad", b"a" * 12000)]
        )
        client.pump(timeout=5)
        status = client.statuses().get(big)
        reset = any(event.stream_id == big for event in client.resets())
        check(
            "oversized_headers_refused",
            reset or status != 200,
            f"status={status} reset={reset}",
        )

        # Two concurrent delayed proxy streams.
        first = client.get_stream("POST", "/", body=b"one")
        second = client.get_stream("POST", "/", body=b"two")
        # Third must be held back by the advertised cap; h2 enforces its view
        # of the server SETTINGS locally, so observe either a local
        # TooManyStreamsError or a wire REFUSED_STREAM.
        third = None
        try:
            third = client.get_stream("POST", "/", body=b"three")
            client.pump(timeout=6)
            reset = any(event.stream_id == third for event in client.resets())
            check("third_stream_blocked", reset, f"reset={reset}")
        except h2.exceptions.TooManyStreamsError as err:
            check("third_stream_blocked", True, f"client enforced cap: {err}")
        except h2.exceptions.ProtocolError as err:
            check("third_stream_blocked", True, f"protocol error: {err}")

        # Release one active stream and let the delayed responses complete.
        client.pump(timeout=6)
        time.sleep(1.5)
        client.pump(timeout=6)
        statuses = client.statuses()
        check(
            "first_two_streams_served",
            statuses.get(first) == 200 and statuses.get(second) == 200,
            f"statuses={statuses}",
        )

        # Recovery: a new stream is admitted after one permit is free.
        recovered = client.get_stream("POST", "/", body=b"four")
        client.pump(timeout=6)
        statuses = client.statuses()
        check("stream_after_release", statuses.get(recovered) == 200, f"statuses={statuses}")
    finally:
        if client is not None:
            client.close()
        stop(proc)
        stop_upstream()

    failed = [name for name, ok in CHECKS if not ok]
    if failed:
        print(f"HTTP2_LIMITS_E2E=FAIL failed={','.join(failed)}")
        return 1
    print(f"HTTP2_LIMITS_E2E=PASS checks={len(CHECKS)}")
    return 0


if __name__ == "__main__":
    try:
        code = main()
    except Exception:
        traceback.print_exc()
        print("HTTP2_LIMITS_E2E=FAIL reason=unexpected_exception")
        code = 1
    finally:
        shutil.rmtree(WORK, ignore_errors=True)
    sys.exit(code)
