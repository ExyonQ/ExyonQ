#!/usr/bin/env python3
"""FIX-01 (BUG-01) evidence: an L4 `[[stream]]` with `access.country` starts.

Real journey: the built `exyonq` binary binds an HTTP listener and a TCP stream
listener whose access policy uses `country:GB`, with `[geoip]` pointing at the
tracked MaxMind test MMDB. Before the fix the server passed no resolver to the
L4 binder and exited with "country rules require geoip" even though the database
was loaded. The negative case removes `[geoip]` and asserts the same fail-closed
error with a clear message.

Prints `FIX01_L4_COUNTRY_E2E=PASS` only when every assertion held.
"""
import http.client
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

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
BIN = os.environ.get("EXYONQ_BIN", os.path.join(ROOT, "target/debug/exyonq"))
MMDB = os.path.join(ROOT, "crates/exyonq-geoip/tests/fixtures/GeoIP2-Country-Test.mmdb")
WORK = tempfile.mkdtemp(prefix="exyonq-fix01-")
WWW = os.path.join(WORK, "www")
CHECKS = []
SKIPPED = []
# Values from the tracked MaxMind GeoIP2-Country-Test.mmdb fixture.
TEST_SOURCE_IPS = {"GB": "81.2.69.160", "US": "216.160.83.56"}


def check(name, condition, detail=""):
    CHECKS.append((name, bool(condition)))
    print(f"{'PASS' if condition else 'FAIL'} {name} {detail}".rstrip())


def skip(name, reason):
    SKIPPED.append((name, reason))
    print(f"SKIP {name} reason={reason}")


class _EchoHandler(socketserver.BaseRequestHandler):
    def handle(self):
        self.server.accept_count += 1
        try:
            data = self.request.recv(4096)
            if data:
                self.request.sendall(data)
        except OSError:
            pass


class _EchoServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


def _add_loopback_aliases():
    """Make the MMDB test source addresses locally bindable (Linux root only)."""
    if not shutil.which("ip"):
        return False, "ip_missing"
    if os.geteuid() != 0:
        return False, "not_root"
    for addr in TEST_SOURCE_IPS.values():
        result = subprocess.run(
            ["ip", "addr", "replace", f"{addr}/32", "dev", "lo"],
            capture_output=True,
            text=True,
        )
        if result.returncode != 0:
            return False, f"ip_addr_failed:{addr}:{result.stderr.strip()[:80]}"
    return True, ""


def _remove_loopback_aliases():
    for addr in TEST_SOURCE_IPS.values():
        subprocess.run(
            ["ip", "addr", "del", f"{addr}/32", "dev", "lo"],
            capture_output=True,
            text=True,
        )


def _send_l4(source_ip, port, payload, timeout=4.0):
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.bind((source_ip, 0))
        sock.connect(("127.0.0.1", port))
        sock.sendall(payload)
        data = sock.recv(128)
        return data, ""
    except OSError as exc:
        return b"", f"{type(exc).__name__}: {exc}"
    finally:
        sock.close()


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def wait_tcp(port, timeout=10.0):
    end = time.time() + timeout
    while time.time() < end:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return True
        except OSError:
            time.sleep(0.05)
    return False


def config(http_port, stream_port, geoip, upstream_port=9):
    geoip_block = ""
    if geoip:
        geoip_block = f'[geoip]\nenabled = true\ndatabase = "{MMDB}"\n'
    return f"""
config_version = 2

[logging.console]
enabled = true
stream = "stdout"

{geoip_block}

[[server]]
listen = "127.0.0.1:{http_port}"
routes = ["site"]

[[route]]
name = "site"
match = {{ path = "/" }}
root = "{WWW}"

[[upstream]]
name = "sink"
timeout_ms = 2000

[[upstream.endpoints]]
id = "a"
address = "127.0.0.1"
port = {upstream_port}

[[stream]]
name = "l4-country"
listen = "127.0.0.1:{stream_port}"
upstream = "sink"

[stream.access]
rules = [
  {{ effect = "allow", source = "country:GB" }},
  {{ effect = "deny", source = "all" }},
]
"""


def write(path, text):
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(text)


def run_server(cfg_path, http_port, env_socket):
    env = dict(os.environ)
    env["EXYONQ_CONTROL_SOCKET"] = env_socket
    return subprocess.Popen(
        [BIN, "serve", "--config", cfg_path],
        cwd=ROOT,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        env=env,
    )


def stop(proc):
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()


def main():
    if not os.access(BIN, os.X_OK):
        print(f"FIX01_L4_COUNTRY_E2E=NOT_EXECUTED reason=missing_binary path={BIN}")
        return 3
    if not os.path.isfile(MMDB):
        print("FIX01_L4_COUNTRY_E2E=NOT_EXECUTED reason=missing_mmdb_fixture")
        return 3
    os.makedirs(WWW, exist_ok=True)
    write(os.path.join(WWW, "index.html"), "l4-country-startup\n")

    # Positive: country-scoped L4 starts with a loaded MMDB and applies the
    # country ACL to real TCP connections from sources present in the fixture.
    echo = _EchoServer(("127.0.0.1", 0), _EchoHandler)
    echo.accept_count = 0
    threading.Thread(target=echo.serve_forever, daemon=True).start()
    http_port = free_port()
    stream_port = free_port()
    cfg = os.path.join(WORK, "positive.toml")
    write(cfg, config(http_port, stream_port, geoip=True, upstream_port=echo.server_address[1]))
    env_socket = os.path.join(WORK, "ctl-positive.sock")
    proc = run_server(cfg, http_port, env_socket)
    live_acl_ready = False
    try:
        check("positive_http_listening", wait_tcp(http_port), f"port={http_port}")
        check("positive_process_alive", proc.poll() is None, f"exit={proc.poll()}")
        check("positive_stream_listening", wait_tcp(stream_port), f"port={stream_port}")
        conn = http.client.HTTPConnection("127.0.0.1", http_port, timeout=5)
        conn.request("GET", "/", headers={"Host": "l4.test", "User-Agent": "fix01-e2e"})
        response = conn.getresponse()
        body = response.read()
        conn.close()
        check("positive_http_200", response.status == 200, f"status={response.status}")
        check("positive_body", body == b"l4-country-startup\n", repr(body[:80]))
        ok_alias, alias_reason = _add_loopback_aliases()
        if ok_alias:
            live_acl_ready = True
            payload = b"fix01-l4-acl\n"
            before = echo.accept_count
            data, err = _send_l4(TEST_SOURCE_IPS["GB"], stream_port, payload)
            time.sleep(0.2)
            check(
                "acl_l4_gb_source_allowed",
                data == payload and echo.accept_count == before + 1,
                f"echoed={data == payload} upstream_delta={echo.accept_count - before} err={err}",
            )
            before = echo.accept_count
            data, err = _send_l4(TEST_SOURCE_IPS["US"], stream_port, payload)
            time.sleep(0.2)
            check(
                "acl_l4_us_source_denied",
                payload not in data and echo.accept_count == before,
                f"echoed={data == payload} upstream_delta={echo.accept_count - before} err={err}",
            )
            before = echo.accept_count
            data, err = _send_l4("127.0.0.1", stream_port, payload)
            time.sleep(0.2)
            check(
                "acl_l4_unknown_country_denied",
                payload not in data and echo.accept_count == before,
                f"echoed={data == payload} upstream_delta={echo.accept_count - before} err={err}",
            )
        else:
            skip("acl_l4_live_country", alias_reason)
    finally:
        if live_acl_ready:
            _remove_loopback_aliases()
        stop(proc)
        output = proc.stdout.read() if proc.stdout else ""
        echo.shutdown()
        echo.server_close()
    check(
        "positive_no_country_error",
        "country rules require geoip" not in output,
        output.strip()[-200:],
    )

    # Negative: same L4 country ACL without [geoip] must fail closed at startup.
    http_port = free_port()
    stream_port = free_port()
    cfg = os.path.join(WORK, "negative.toml")
    write(cfg, config(http_port, stream_port, geoip=False))
    env_socket = os.path.join(WORK, "ctl-negative.sock")
    proc = run_server(cfg, http_port, env_socket)
    try:
        try:
            output = proc.communicate(timeout=15)[0]
        except subprocess.TimeoutExpired:
            output = ""
            check("negative_exits", False, "server kept running without geoip")
    finally:
        stop(proc)
    check("negative_exits_nonzero", proc.returncode != 0, f"exit={proc.returncode}")
    check(
        "negative_clear_error",
        "country rules require geoip.enabled = true" in output,
        output.strip()[-300:],
    )

    failed = [name for name, ok in CHECKS if not ok]
    if failed:
        print(f"FIX01_L4_COUNTRY_E2E=FAIL failed={','.join(failed)}")
        return 1
    summary = f"FIX01_L4_COUNTRY_E2E=PASS checks={len(CHECKS)}"
    if SKIPPED:
        summary += " skipped=" + ",".join(f"{name}:{reason}" for name, reason in SKIPPED)
    print(summary)
    return 0


if __name__ == "__main__":
    try:
        code = main()
    except Exception:
        traceback.print_exc()
        print("FIX01_L4_COUNTRY_E2E=FAIL reason=unexpected_exception")
        code = 1
    finally:
        shutil.rmtree(WORK, ignore_errors=True)
    sys.exit(code)
