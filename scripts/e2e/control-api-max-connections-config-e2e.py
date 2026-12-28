#!/usr/bin/env python3
"""`[control_api] max_connections` product-config evidence.

Drives the real `exyonq` binary with the HTTP control API on loopback TCP.
The TOML limit must be the same semaphore used by the Rust API: N idle
connections are admitted, the next is rejected with 503 + Retry-After, one
connection is released, and a new one is admitted. A reload that changes the
limit must be rejected as restart-only.

Prints CONTROL_API_MAX_CONNECTIONS_E2E=PASS checks=N.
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
CTL = os.environ.get("EXYONQCTL_BIN", os.path.join(ROOT, "target/debug/exyonqctl"))
TOKEN = "exq_sk_v1_control_limit_test"
WORK = tempfile.mkdtemp(prefix="exyonq-control-limit-")
WWW = os.path.join(WORK, "www")
CHECKS = []


def check(name, condition, detail=""):
    CHECKS.append((name, bool(condition)))
    print(f"{'PASS' if condition else 'FAIL'} {name} {detail}".rstrip())


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def wait_tcp(port, timeout=25.0):
    end = time.time() + timeout
    while time.time() < end:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return True
        except OSError:
            time.sleep(0.05)
    return False


def config(http_port, limit=None, h2_streams=None, h2_headers=None):
    section = ""
    if limit is not None or h2_streams is not None or h2_headers is not None:
        section = "\n[control_api]\n"
        if limit is not None:
            section += f"max_connections = {limit}\n"
        if h2_streams is not None:
            section += f"http2_max_concurrent_streams = {h2_streams}\n"
        if h2_headers is not None:
            section += f"http2_max_header_list_size = {h2_headers}\n"
    return f"""
config_version = 2

[logging.console]
enabled = true
stream = "stdout"
{section}
[[server]]
listen = "127.0.0.1:{http_port}"
routes = ["site"]

[[route]]
name = "site"
match = {{ path = "/" }}
root = "{WWW}"
"""


def write_config(name, text):
    path = os.path.join(WORK, name + ".toml")
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(text)
    return path


def start(config_path, http_port, api_port):
    env = dict(os.environ)
    env["EXYONQ_CONFIG"] = config_path
    env["EXYONQ_SERVER_TOKEN"] = TOKEN
    env["EXYONQ_API_TCP"] = f"127.0.0.1:{api_port}"
    env["EXYONQ_CONTROL_SOCKET"] = os.path.join(WORK, "ctl.sock")
    return subprocess.Popen(
        [BIN, "serve", "--config", config_path],
        cwd=ROOT,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        env=env,
        text=True,
    )


def stop(proc):
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()


def request(api_port, path="/api/v1/live", method="GET", headers=None, timeout=3):
    with socket.create_connection(("127.0.0.1", api_port), timeout=timeout) as sock:
        sock.settimeout(timeout)
        head = f"{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n"
        for key, value in (headers or {}).items():
            head += f"{key}: {value}\r\n"
        sock.sendall((head + "\r\n").encode())
        data = b""
        while True:
            chunk = sock.recv(65536)
            if not chunk:
                break
            data += chunk
            if b"\r\n\r\n" in data:
                head_bytes, _, body = data.partition(b"\r\n\r\n")
                length = 0
                for line in head_bytes.split(b"\r\n"):
                    if line.lower().startswith(b"content-length:"):
                        length = int(line.split(b":", 1)[1].strip())
                if len(body) >= length:
                    break
        return data.decode("utf-8", "replace")


def wait_status(api_port, path="/api/v1/live", expect=None, timeout=10.0):
    end = time.time() + timeout
    last = ""
    while time.time() < end:
        try:
            last = request(api_port, path)
            status = int(last.split(" ", 2)[1]) if last.startswith("HTTP/") else 0
            if expect is None or status == expect:
                return last
        except OSError:
            pass
        time.sleep(0.05)
    return last


def validate(config_path):
    result = subprocess.run(
        [BIN, "validate", config_path],
        cwd=ROOT,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        timeout=30,
    )
    return result.returncode, ((result.stdout or "") + (result.stderr or "")).lower()


def main():
    if not os.access(BIN, os.X_OK) or not os.access(CTL, os.X_OK):
        print("CONTROL_API_MAX_CONNECTIONS_E2E=NOT_EXECUTED reason=missing_binary")
        return 3
    os.makedirs(WWW, exist_ok=True)
    with open(os.path.join(WWW, "index.html"), "w", encoding="utf-8") as handle:
        handle.write("ok\n")

    # Invalid values are rejected before startup.
    for value in (0, 1025):
        path = write_config(f"invalid-{value}", config(free_port(), value))
        code, text = validate(path)
        check(
            f"invalid_{value}_rejected",
            code != 0 and "control_api.max_connections" in text,
            f"exit={code} text={text.strip()[-120:]}",
        )

    # A configured limit without an API transport would have no effect.
    no_api_path = write_config("no-api", config(free_port(), 2))
    env = dict(os.environ)
    env["EXYONQ_CONFIG"] = no_api_path
    env.pop("EXYONQ_API_TCP", None)
    env.pop("EXYONQ_API_SOCKET", None)
    result = subprocess.run(
        [BIN, "serve", "--config", no_api_path],
        cwd=ROOT,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=env,
        timeout=15,
    )
    text = ((result.stdout or "") + (result.stderr or "")).lower()
    # The explicit-enabled contract (ADM-01) rejects control_api settings
    # without `enabled` before transport selection; older builds phrased this
    # as "would have no effect". Both are fail-closed, so accept either clear
    # control_api message and require the process not to start.
    rejected_with_reason = (
        "would have no effect" in text
        or "control_api settings are present" in text
        or "control_api.enabled is absent" in text
    )
    check(
        "limit_without_api_is_rejected",
        result.returncode != 0 and rejected_with_reason,
        f"exit={result.returncode} text={text.strip()[-180:]}",
    )

    # Real limit N=2.
    http_port = free_port()
    api_port = free_port()
    path = write_config("limit-2", config(http_port, 2, 1, 8192))
    proc = start(path, http_port, api_port)
    idle = []
    try:
        ready = wait_tcp(api_port)
        check("api_listening", ready, f"port={api_port}")
        if ready:
            try:
                import h2.config
                import h2.connection
                import h2.events
                import h2.settings

                h2_sock = socket.create_connection(("127.0.0.1", api_port), timeout=3)
                h2_conn = h2.connection.H2Connection(
                    config=h2.config.H2Configuration(
                        client_side=True, header_encoding=None
                    )
                )
                h2_conn.initiate_connection()
                h2_sock.sendall(h2_conn.data_to_send())
                remote = None
                for _ in range(20):
                    event_data = h2_sock.recv(65536)
                    for event in h2_conn.receive_data(event_data):
                        if isinstance(event, h2.events.RemoteSettingsChanged):
                            remote = event.changed_settings
                    if remote is not None:
                        break
                h2_sock.close()
                streams_setting = (remote or {}).get(
                    h2.settings.SettingCodes.MAX_CONCURRENT_STREAMS
                )
                headers_setting = (remote or {}).get(
                    h2.settings.SettingCodes.MAX_HEADER_LIST_SIZE
                )
                check(
                    "api_h2_max_streams",
                    streams_setting is not None and streams_setting.new_value == 1,
                    f"value={getattr(streams_setting, 'new_value', None)}",
                )
                check(
                    "api_h2_max_header_list",
                    headers_setting is not None and headers_setting.new_value == 8192,
                    f"value={getattr(headers_setting, 'new_value', None)}",
                )
            except ImportError:
                check("api_h2_max_streams", False, "h2 client unavailable")
                check("api_h2_max_header_list", False, "h2 client unavailable")

            check(
                "live_before_limit",
                request(api_port).startswith("HTTP/1.1 200"),
                "liveness before exhausting the limit",
            )
            idle = [
                socket.create_connection(("127.0.0.1", api_port), timeout=3)
                for _ in range(2)
            ]
            time.sleep(0.4)
            response = request(api_port)
            check(
                "third_connection_503",
                response.startswith("HTTP/1.1 503"),
                response.split("\r\n", 1)[0],
            )
            check(
                "third_connection_retry_after",
                "retry-after: 1" in response.lower(),
                "Retry-After header",
            )

            # Release one permit by closing an idle socket.
            idle.pop().close()
            time.sleep(0.4)
            recovered = request(api_port)
            check(
                "released_permit_readmits",
                recovered.startswith("HTTP/1.1 200"),
                recovered.split("\r\n", 1)[0],
            )

            # A reset (RST) close must release its permit like a clean close.
            import struct
            rst = socket.create_connection(("127.0.0.1", api_port), timeout=3)
            rst.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            rst.close()
            time.sleep(0.4)
            after_reset = request(api_port)
            check(
                "reset_releases_permit",
                after_reset.startswith("HTTP/1.1 200"),
                after_reset.split("\r\n", 1)[0],
            )

            # Reload that changes the restart-only value must be rejected.
            write_config("limit-2", config(http_port, 3))
            reload = subprocess.run(
                [CTL, "reload", "--socket", os.path.join(WORK, "ctl.sock"), "--config", path],
                cwd=ROOT,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                timeout=30,
            )
            reload_text = ((reload.stdout or "")).lower()
            check(
                "reload_change_rejected",
                reload.returncode != 0 and "requires a process restart" in reload_text,
                f"exit={reload.returncode} text={reload_text.strip()[-160:]}",
            )
    finally:
        for sock in idle:
            sock.close()
        stop(proc)

    # Absent setting keeps the historical default: startup and traffic work.
    http_port = free_port()
    api_port = free_port()
    path = write_config("default", config(http_port))
    proc = start(path, http_port, api_port)
    try:
        ready = wait_tcp(api_port)
        check("default_absent_listening", ready, f"port={api_port}")
        if ready:
            check(
                "default_absent_serves",
                request(api_port).startswith("HTTP/1.1 200"),
                "liveness",
            )
    finally:
        stop(proc)

    failed = [name for name, ok in CHECKS if not ok]
    if failed:
        print(f"CONTROL_API_MAX_CONNECTIONS_E2E=FAIL failed={','.join(failed)}")
        return 1
    print(f"CONTROL_API_MAX_CONNECTIONS_E2E=PASS checks={len(CHECKS)}")
    return 0


if __name__ == "__main__":
    try:
        code = main()
    except Exception:
        traceback.print_exc()
        print("CONTROL_API_MAX_CONNECTIONS_E2E=FAIL reason=unexpected_exception")
        code = 1
    finally:
        shutil.rmtree(WORK, ignore_errors=True)
    sys.exit(code)
