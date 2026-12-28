#!/usr/bin/env python3
"""FIX-11 — real cache purge, global limits and bounded retry/failover E2E.

Everything here is real: the tracked `exyonq` binary, real TCP upstream servers,
a real FastCGI responder speaking the FastCGI wire protocol, the real purge Unix
socket, and real HTTP/1.1 clients. No mocks, stubs or simulated endpoints.

Journeys:
  A. cache purge (full_page_cache disabled): URL and tag purge for the static,
     proxy and FastCGI response caches; concurrent reload + purge.
  B. global limits: `tuning.max_connections` and
     `tuning.max_concurrent_streams`, observable 503 refusal, release on success
     and after an upstream error.
  C. retry/failover: 502 failover, timeout failover, retry budget exhaustion and
     a POST that is never replayed.
  D. cache GET retry/failover: a cache route configured with `[upstream.retry]`
     fails over from a 502 endpoint to a healthy one, fails over on timeout
     within the retry budget, bounds budget exhaustion at 504, and serves the
     second GET from cache without touching the upstream.

Prints `FIX11_E2E=PASS` only when every assertion held. Exit codes:
0 PASS, 1 FAIL, 2 NOT_EXECUTED (missing binary/toolchain).
"""
import json
import os
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import traceback
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
EXYONQ_BIN = os.environ.get("EXYONQ_BIN", os.path.join(ROOT, "target/debug/exyonq"))
WORK = tempfile.mkdtemp(prefix="exyonq-fix11-")
CHECKS = []
SERVERS = []
PROCS = []
STOP = threading.Event()


def check(name, condition, detail=""):
    CHECKS.append((name, bool(condition)))
    print(f"{'PASS' if condition else 'FAIL'} {name} {detail}".rstrip())
    return bool(condition)


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def wait_tcp(port, timeout=10.0):
    end = time.time() + timeout
    while time.time() < end:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return True
        except OSError:
            time.sleep(0.03)
    return False


def wait_path(path, timeout=10.0):
    end = time.time() + timeout
    while time.time() < end:
        if os.path.exists(path):
            return True
        time.sleep(0.03)
    return False


def request(port, path, method="GET", body=None, headers=None, timeout=8.0, keep=None):
    """One real HTTP/1.1 exchange; returns (status, body, headers)."""
    sock = keep or socket.create_connection(("127.0.0.1", port), timeout=timeout)
    try:
        hdrs = {"Host": "fix11.test", "Connection": "keep-alive" if keep else "close"}
        if headers:
            hdrs.update(headers)
        payload = body or b""
        if body is not None:
            hdrs["Content-Length"] = str(len(payload))
        head = f"{method} {path} HTTP/1.1\r\n" + "".join(
            f"{k}: {v}\r\n" for k, v in hdrs.items()
        ) + "\r\n"
        sock.sendall(head.encode() + payload)
        raw = b""
        while b"\r\n\r\n" not in raw:
            chunk = sock.recv(65536)
            if not chunk:
                raise ConnectionError("connection closed before headers")
            raw += chunk
        head_raw, raw = raw.split(b"\r\n\r\n", 1)
        lines = head_raw.decode("latin1").split("\r\n")
        status = int(lines[0].split()[1])
        resp_headers = {}
        for line in lines[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                resp_headers[k.strip().lower()] = v.strip()
        length = int(resp_headers.get("content-length", "0"))
        while len(raw) < length:
            chunk = sock.recv(65536)
            if not chunk:
                break
            raw += chunk
        return status, raw[:length], resp_headers
    finally:
        if keep is None:
            sock.close()


class Upstream:
    """Real TCP HTTP upstream with per-path behaviour and request accounting."""

    def __init__(self, name, slow=0.0, status_paths=None, post_status=None):
        self.name = name
        self.slow = slow
        self.status_paths = status_paths or {}
        self.post_status = post_status
        self.counts = {}
        self.posts = 0
        self.lock = threading.Lock()
        upstream = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *_args):
                pass

            def handle_one_request(self):
                try:
                    super().handle_one_request()
                except (BrokenPipeError, ConnectionResetError):
                    self.close_connection = True

            def _track(self):
                with upstream.lock:
                    upstream.counts[self.path] = upstream.counts.get(self.path, 0) + 1

            def _finish(self, status, body):
                self.send_response(status)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "public, max-age=60")
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self):
                self._track()
                if self.path in upstream.status_paths:
                    self._finish(upstream.status_paths[self.path], b"upstream-status")
                    return
                if upstream.slow:
                    time.sleep(upstream.slow)
                self._finish(200, f"{upstream.name}:{self.path}".encode())

            def do_POST(self):
                length = int(self.headers.get("content-length", "0"))
                self.rfile.read(length)
                with upstream.lock:
                    upstream.posts += 1
                    upstream.counts[self.path] = upstream.counts.get(self.path, 0) + 1
                self._finish(upstream.post_status or 200, b"posted")

        self.port = free_port()
        httpd = ThreadingHTTPServer(("127.0.0.1", self.port), Handler)
        httpd.daemon_threads = True
        self.httpd = httpd
        SERVERS.append(httpd)

    def start(self):
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()
        assert wait_tcp(self.port), f"upstream {self.name} did not listen"
        return self

    def count(self, path):
        with self.lock:
            return self.counts.get(path, 0)


class FastcgiUpstream:
    """Real FastCGI responder (BEGIN_REQUEST/PARAMS/STDIN → STDOUT/END_REQUEST)."""

    def __init__(self):
        self.port = free_port()
        self.counts = {}
        self.lock = threading.Lock()
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", self.port))
        self.sock.listen(16)

    def start(self):
        threading.Thread(target=self._accept, daemon=True).start()
        assert wait_tcp(self.port), "fastcgi responder did not listen"
        return self

    def count(self, path):
        with self.lock:
            return self.counts.get(path, 0)

    def _accept(self):
        while not STOP.is_set():
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self._serve, args=(conn,), daemon=True).start()

    @staticmethod
    def _read_exact(conn, n):
        buf = b""
        while len(buf) < n:
            chunk = conn.recv(n - len(buf))
            if not chunk:
                return None
            buf += chunk
        return buf

    def _record(self, conn):
        header = self._read_exact(conn, 8)
        if header is None:
            return None
        version, rtype, request_id, clen, _plen, _pad = struct.unpack("!BBHHBB", header)
        if version != 1:
            return None
        body = self._read_exact(conn, clen) or b""
        return rtype, request_id, body

    def _serve(self, conn):
        params = {}
        request_id = 0
        try:
            while True:
                rec = self._record(conn)
                if rec is None:
                    return
                rtype, request_id, body = rec
                if rtype == 1:  # BEGIN_REQUEST
                    params = {}
                elif rtype == 4:  # PARAMS
                    off = 0
                    while off + 1 < len(body):
                        nlen = body[off]
                        vlen = body[off + 1]
                        if nlen & 0x80 == 0:
                            off += 2
                            name = body[off:off + nlen]; off += nlen
                            value = body[off:off + vlen]; off += vlen
                        else:
                            (nlen,) = struct.unpack("!I", body[off:off + 4]); off += 4
                            (vlen,) = struct.unpack("!I", body[off:off + 4]); off += 4
                            name = body[off:off + nlen]; off += nlen
                            value = body[off:off + vlen]; off += vlen
                        params[name.decode("latin1")] = value.decode("latin1")
                elif rtype == 5:  # STDIN
                    if not body:
                        uri = params.get("REQUEST_URI", "/")
                        with self.lock:
                            self.counts[uri] = self.counts.get(uri, 0) + 1
                        payload = f"fcgi:{uri}".encode()
                        out = (
                            b"Content-Type: text/plain\r\n"
                            + f"Content-Length: {len(payload)}\r\n\r\n".encode()
                            + payload
                        )
                        conn.sendall(struct.pack("!BBHHBB", 1, 6, request_id, len(out), 0, 0) + out)
                        conn.sendall(
                            struct.pack("!BBHHBB", 1, 3, request_id, 8, 0, 0)
                            + struct.pack("!IB3x", 0, 0)
                        )
        except OSError:
            return
        finally:
            conn.close()


def start_exyonq(name, make_config, extra_env=None):
    port = free_port()
    cfg_path = os.path.join(WORK, f"{name}.toml")
    with open(cfg_path, "w") as handle:
        handle.write(make_config(port))
    log_path = os.path.join(WORK, f"{name}.log")
    log = open(log_path, "w")
    env = dict(os.environ)
    env.setdefault("EXYONQ_CONTROL_SOCKET", os.path.join(WORK, f"{name}.ctl.sock"))
    env.setdefault("EXYONQ_CACHE_PURGE_SOCKET", os.path.join(WORK, f"{name}.purge.sock"))
    env.update(extra_env or {})
    proc = subprocess.Popen(
        [EXYONQ_BIN, "serve", "--config", cfg_path],
        stdout=log,
        stderr=subprocess.STDOUT,
        env=env,
    )
    PROCS.append((proc, log))
    if not wait_tcp(port):
        raise RuntimeError(f"{name}: exyonq did not listen on {port}; see {log_path}")
    return port, log_path


def stop_exyonq(proc):
    proc.terminate()
    try:
        proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        proc.kill()


def purge_socket_call(socket_path, line, token):
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.settimeout(10)
    sock.connect(socket_path)
    sock.sendall(f"{line} {token}\n".encode())
    data = b""
    while not data.endswith(b"\n"):
        chunk = sock.recv(4096)
        if not chunk:
            break
        data += chunk
    sock.close()
    return json.loads(data.decode())


def control_reload(socket_path):
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.settimeout(15)
    sock.connect(socket_path)
    sock.sendall(b"reload\n")
    data = b""
    while not data.endswith(b"\n"):
        chunk = sock.recv(4096)
        if not chunk:
            break
        data += chunk
    sock.close()
    return json.loads(data.decode())


def metrics_entries(port):
    status, body, _ = request(port, "/metrics")
    if status != 200:
        return None
    for line in body.decode().splitlines():
        if line.startswith("exyonq_cache_entries_current "):
            return int(line.split()[1])
    return None


def site_id_from_index(index_path, route):
    with open(index_path) as handle:
        for line in handle:
            name, sid = line.rstrip("\n").split("\t")
            if name == route:
                return int(sid)
    raise RuntimeError(f"route {route} missing from {index_path}")


CACHE_CONFIG = r"""
config_version = 1

[logging.console]
enabled = true
stream = "stdout"

[[server]]
listen = "127.0.0.1:{port}"
routes = ["static_site", "proxy_api", "fcgi_app"]

[[route]]
name = "static_site"
match = {{ path = "/s/" }}
root = "{work}/docroot"
cache = "c1"
cache_tags = ["files"]

[[route]]
name = "proxy_api"
match = {{ path = "/p/" }}
upstream = "pool"
cache = "c2"
cache_tags = ["blog"]

[[route]]
name = "fcgi_app"
match = {{ path = "/f/" }}
fastcgi = "php"
cache = "c3"
cache_tags = ["posts"]

[[upstream]]
name = "pool"
target = "http://127.0.0.1:{up_port}"
timeout_ms = 5000

[[fcgi_pool]]
name = "php"
address = "127.0.0.1:{fcgi_port}"
transport = "tcp"
document_root = "{work}/docroot"
max_concurrency = 4
script_extensions = [".php"]

[[cache_policy]]
name = "c1"
ttl_seconds = 120
[[cache_policy]]
name = "c2"
ttl_seconds = 120
[[cache_policy]]
name = "c3"
ttl_seconds = 120

[modules.metrics]
enabled = true
path = "/metrics"
health_path = "/exyonq-metrics-health"

# FIX-11: backend cache purge must work even with FPC disabled.
[full_page_cache]
enabled = false
"""

LIMITS_CONFIG = r"""
config_version = 1

[logging.console]
enabled = true
stream = "stdout"

[[server]]
listen = "127.0.0.1:{port}"
routes = ["slow"]

[[route]]
name = "slow"
match = {{ path = "/" }}
upstream = "pool"

[[upstream]]
name = "pool"
target = "http://127.0.0.1:{up_port}"
timeout_ms = 5000

[modules.gunzip]
enabled = true

[tuning]
max_connections = {max_conn}
max_concurrent_streams = {max_streams}
"""

RETRY_CONFIG = r"""
config_version = 1

[logging.console]
enabled = true
stream = "stdout"

[[server]]
listen = "127.0.0.1:{port}"
routes = ["api"]

[[route]]
name = "api"
match = {{ path = "/" }}
upstream = "pool"

[[upstream]]
name = "pool"
endpoints = [
  {{ address = "127.0.0.1", port = {a_port}, weight = {a_weight}, priority = 0 }},
  {{ address = "127.0.0.1", port = {b_port}, weight = {b_weight}, priority = 0 }},
]
timeout_ms = {timeout_ms}

[upstream.retry]
max_attempts = {max_attempts}
on_connect = true
on_timeout = true
on_status = [502, 504]
backoff_ms = 5
budget_ms = {budget_ms}
attempt_timeout_ms = {attempt_timeout_ms}
"""

CACHE_RETRY_CONFIG = r"""
config_version = 1

[logging.console]
enabled = true
stream = "stdout"

[[server]]
listen = "127.0.0.1:{port}"
routes = ["api_cache"]

[[route]]
name = "api_cache"
match = {{ path = "/c/" }}
upstream = "pool"
cache = "c_retry"
cache_tags = ["cache_retry"]

[[upstream]]
name = "pool"
endpoints = [
  {{ address = "127.0.0.1", port = {a_port}, weight = {a_weight}, priority = 0 }},
  {{ address = "127.0.0.1", port = {b_port}, weight = {b_weight}, priority = 0 }},
]
timeout_ms = {timeout_ms}

[upstream.retry]
max_attempts = {max_attempts}
on_connect = true
on_timeout = true
on_status = [502, 504]
backoff_ms = 5
budget_ms = {budget_ms}
attempt_timeout_ms = {attempt_timeout_ms}

[[cache_policy]]
name = "c_retry"
ttl_seconds = 120

[modules.metrics]
enabled = true
path = "/metrics"
health_path = "/exyonq-metrics-health"

[full_page_cache]
enabled = false
"""


def run_cache_journey(proxy, fcgi):
    docroot = os.path.join(WORK, "docroot")
    os.makedirs(docroot, exist_ok=True)
    with open(os.path.join(docroot, "a.txt"), "w") as handle:
        handle.write("static-body")
    fcgi_root = os.path.join(docroot, "f")
    os.makedirs(fcgi_root, exist_ok=True)
    for php in ("index.php", "tagged.php"):
        with open(os.path.join(fcgi_root, php), "w") as handle:
            handle.write("<?php echo 'x';")

    purge_sock = os.path.join(WORK, "cache-purge.sock")
    ctl_sock = os.path.join(WORK, "control.sock")
    token = "fix11-e2e-token"
    port, log_path = start_exyonq(
        "cache",
        lambda p: CACHE_CONFIG.format(
            port=p, work=WORK, up_port=proxy.port, fcgi_port=fcgi.port
        ),
        {
            "EXYONQ_CACHE_PURGE_SOCKET": purge_sock,
            "EXYONQ_CACHE_PURGE_TOKEN": token,
            "EXYONQ_CONTROL_SOCKET": ctl_sock,
        },
    )
    assert wait_path(purge_sock), f"purge socket missing ({log_path})"
    sites = purge_sock + ".sites"
    assert wait_path(sites), "purge site index missing"
    static_site = site_id_from_index(sites, "static_site")
    proxy_site = site_id_from_index(sites, "proxy_api")
    fcgi_site = site_id_from_index(sites, "fcgi_app")

    # --- static: URL purge drops the cached entry
    check("static_origin_200", request(port, "/s/a.txt")[0] == 200)
    entries_before = metrics_entries(port)
    check("static_cached_entry_present", entries_before is not None and entries_before >= 1,
          f"entries={entries_before}")
    purged = purge_socket_call(purge_sock, f"purge url {static_site} http fix11.test /s/a.txt", token)
    check("static_url_purge_ok", purged.get("ok") is True and purged.get("purged_entries", 0) >= 1,
          json.dumps(purged))
    entries_after = metrics_entries(port)
    check("static_url_purge_evicted", entries_after is not None and entries_after < entries_before,
          f"{entries_before} -> {entries_after}")

    # --- proxy: URL purge, then tag purge
    check("proxy_first_get", request(port, "/p/url")[0] == 200)
    check("proxy_second_get", request(port, "/p/url")[0] == 200)
    check("proxy_cache_hit_spares_upstream", proxy.count("/p/url") == 1,
          f"upstream={proxy.count('/p/url')}")
    purged = purge_socket_call(purge_sock, f"purge url {proxy_site} http fix11.test /p/url", token)
    check("proxy_url_purge_ok", purged.get("ok") is True and purged.get("purged_entries", 0) >= 1,
          json.dumps(purged))
    check("proxy_url_purge_reaches_origin", request(port, "/p/url")[0] == 200)
    check("proxy_url_purge_refetch", proxy.count("/p/url") == 2,
          f"upstream={proxy.count('/p/url')}")

    check("proxy_tag_first", request(port, "/p/tag")[0] == 200)
    check("proxy_tag_hit", request(port, "/p/tag")[0] == 200 and proxy.count("/p/tag") == 1,
          f"upstream={proxy.count('/p/tag')}")
    purged = purge_socket_call(purge_sock, f"purge tag {proxy_site} blog", token)
    check("proxy_tag_purge_ok", purged.get("ok") is True and purged.get("purged_entries", 0) >= 1,
          json.dumps(purged))
    check("proxy_tag_refetch", request(port, "/p/tag")[0] == 200 and proxy.count("/p/tag") == 2,
          f"upstream={proxy.count('/p/tag')}")

    # --- FastCGI: URL purge and tag purge through the real FCGI wire
    status, body, _ = request(port, "/f/index.php")
    check("fcgi_first_get", status == 200 and body.startswith(b"fcgi:"), f"{status} {body[:40]}")
    check("fcgi_second_get", request(port, "/f/index.php")[0] == 200)
    check("fcgi_cache_hit_spares_upstream", fcgi.count("/f/index.php") == 1,
          f"upstream={fcgi.count('/f/index.php')}")
    purged = purge_socket_call(
        purge_sock, f"purge url {fcgi_site} http fix11.test /f/index.php", token
    )
    check("fcgi_url_purge_ok", purged.get("ok") is True and purged.get("purged_entries", 0) >= 1,
          json.dumps(purged))
    check("fcgi_url_purge_refetch", request(port, "/f/index.php")[0] == 200
          and fcgi.count("/f/index.php") == 2, f"upstream={fcgi.count('/f/index.php')}")
    check("fcgi_tag_first", request(port, "/f/tagged.php")[0] == 200)
    check("fcgi_tag_hit", request(port, "/f/tagged.php")[0] == 200
          and fcgi.count("/f/tagged.php") == 1)
    purged = purge_socket_call(purge_sock, f"purge tag {fcgi_site} posts", token)
    check("fcgi_tag_purge_ok", purged.get("ok") is True and purged.get("purged_entries", 0) >= 1,
          json.dumps(purged))
    check("fcgi_tag_refetch", request(port, "/f/tagged.php")[0] == 200
          and fcgi.count("/f/tagged.php") == 2, f"upstream={fcgi.count('/f/tagged.php')}")

    # --- concurrent reload + purge: no 500s, purge keeps answering, traffic continues
    errors = []
    successful = [0]
    lock = threading.Lock()

    def purger():
        for _ in range(12):
            try:
                out = purge_socket_call(
                    purge_sock, f"purge url {proxy_site} http fix11.test /p/url", token
                )
                with lock:
                    if not isinstance(out, dict) or "ok" not in out:
                        errors.append(f"bad purge answer: {out!r}")
                    else:
                        successful[0] += 1
            except Exception as exc:  # noqa: BLE001 - recorded as failure
                with lock:
                    errors.append(f"purge: {exc}")

    def reloader():
        for _ in range(4):
            try:
                control_reload(ctl_sock)
            except Exception as exc:  # noqa: BLE001 - recorded as failure
                with lock:
                    errors.append(f"reload: {exc}")
            time.sleep(0.05)

    def traffic():
        for _ in range(12):
            try:
                status, _, _ = request(port, "/p/url")
                with lock:
                    if status not in (200, 404):
                        errors.append(f"traffic status {status}")
            except Exception as exc:  # noqa: BLE001 - recorded as failure
                with lock:
                    errors.append(f"traffic: {exc}")

    threads = [threading.Thread(target=purger), threading.Thread(target=reloader), threading.Thread(target=traffic)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=60)
    check("reload_purge_concurrency", not errors and successful[0] == 12,
          f"errors={errors[:3]} purges={successful[0]}")
    check("post_concurrency_serving", request(port, "/p/url")[0] == 200)
    return port, log_path


def run_limits_journey(upstream):
    # Stream budget: 8 connections but one in-flight request.
    stream_port, stream_log = start_exyonq(
        "limits-streams",
        lambda p: LIMITS_CONFIG.format(
            port=p, work=WORK, up_port=upstream.port, max_conn=8, max_streams=1
        ),
    )
    slow_sock = socket.create_connection(("127.0.0.1", stream_port), timeout=10)
    slow_sock.sendall(b"GET /slow HTTP/1.1\r\nHost: fix11.test\r\nConnection: close\r\n\r\n")
    time.sleep(0.3)  # request admitted and waiting on the slow upstream
    status, _, headers = request(stream_port, "/fast")
    check("stream_limit_refuses_concurrent", status == 503, f"status={status}")
    time.sleep(0.1)
    with open(stream_log) as handle:
        check(
            "stream_limit_refusal_logged",
            "global stream limit reached" in handle.read(),
            f"log={stream_log}",
        )
    check("stream_limit_retry_after", headers.get("retry-after") == "1",
          f"retry-after={headers.get('retry-after')}")
    slow_data = slow_sock.recv(65536)
    slow_sock.close()
    check("slow_request_completed", slow_data.startswith(b"HTTP/1.1 200"), slow_data[:30])
    check("stream_limit_released_after_success", request(stream_port, "/after")[0] == 200)
    err_status, _, _ = request(stream_port, "/502")
    check("upstream_502_passthrough", err_status == 502, f"status={err_status}")
    check("stream_limit_released_after_error", request(stream_port, "/after-error")[0] == 200)

    # Connection budget: one TCP transport, generous stream budget.
    conn_port, conn_log = start_exyonq(
        "limits-connections",
        lambda p: LIMITS_CONFIG.format(
            port=p, work=WORK, up_port=upstream.port, max_conn=1, max_streams=8
        ),
    )
    held = socket.create_connection(("127.0.0.1", conn_port), timeout=10)
    status, _, _ = request(conn_port, "/held", keep=held)
    check("connection_limit_first_served", status == 200, f"status={status}")
    second = socket.create_connection(("127.0.0.1", conn_port), timeout=5)
    second.settimeout(5)
    second.sendall(b"GET /refused HTTP/1.1\r\nHost: fix11.test\r\nConnection: close\r\n\r\n")
    try:
        data = second.recv(4096)
    except (socket.timeout, ConnectionResetError):
        data = b""
    second.close()
    check("connection_limit_refused_observable",
          data.startswith(b"HTTP/1.1 503") or data == b"", data[:40])
    time.sleep(0.1)
    with open(conn_log) as handle:
        check(
            "connection_limit_refusal_logged",
            "global connection limit reached" in handle.read(),
            f"log={conn_log}",
        )
    held.close()
    time.sleep(0.3)
    check("connection_limit_released", request(conn_port, "/after-release")[0] == 200)
    return [(stream_port, stream_log), (conn_port, conn_log)]


def run_retry_journey(healthy, bad, slow, fast):
    port, log_path = start_exyonq(
        "retry",
        lambda p: RETRY_CONFIG.format(
            port=p,
            work=WORK,
            a_port=bad.port,
            b_port=healthy.port,
            a_weight=25,
            b_weight=1,
            timeout_ms=400,
            max_attempts=3,
            budget_ms=350,
            attempt_timeout_ms=350,
        ),
    )
    # 502 failover: one endpoint answers 502, the retry reaches the healthy peer.
    status, body, _ = request(port, "/failover")
    check("retry_502_failover_200", status == 200, f"status={status} body={body[:40]}")
    check("retry_502_reached_healthy_peer", healthy.count("/failover") == 1,
          f"healthy={healthy.count('/failover')}")

    port_to, log_to = start_exyonq(
        "timeout",
        lambda p: RETRY_CONFIG.format(
            port=p,
            work=WORK,
            a_port=slow.port,
            b_port=fast.port,
            a_weight=25,
            b_weight=1,
            timeout_ms=250,
            max_attempts=3,
            budget_ms=220,
            attempt_timeout_ms=100,
        ),
    )
    started = time.time()
    status, body, _ = request(port_to, "/timeout")
    elapsed = time.time() - started
    check("retry_timeout_failover_200", status == 200, f"status={status} body={body[:40]}")
    check("retry_timeout_bounded", elapsed < 3.0, f"elapsed={elapsed:.2f}s")
    check("retry_timeout_slow_attempted", slow.count("/timeout") >= 1,
          f"slow={slow.count('/timeout')}")
    check("retry_timeout_fast_served", fast.count("/timeout") == 1,
          f"fast={fast.count('/timeout')}")

    # Budget exhaustion: both peers slow, tight budget and max_attempts.
    port_budget, log_budget = start_exyonq(
        "budget",
        lambda p: RETRY_CONFIG.format(
            port=p,
            work=WORK,
            a_port=slow.port,
            b_port=fast_slow_port(slow),
            a_weight=25,
            b_weight=1,
            timeout_ms=250,
            max_attempts=3,
            budget_ms=120,
            attempt_timeout_ms=50,
        ),
    )
    started = time.time()
    status, _, _ = request(port_budget, "/exhaust")
    elapsed = time.time() - started
    check("retry_budget_exhausted_504", status == 504, f"status={status}")
    check("retry_budget_time_bounded", elapsed < 3.0, f"elapsed={elapsed:.2f}s")
    total_attempts = slow.count("/exhaust") + fast_slow_count()
    check("retry_budget_attempts_bounded", 1 <= total_attempts <= 3,
          f"attempts={total_attempts}")

    # POST is never replayed on a 5xx, even with on_status=502 configured.
    before = bad.posts + healthy.posts
    status, _, _ = request(port, "/post", method="POST", body=b"payload")
    check("post_502_not_retried", status == 502, f"status={status}")
    check("post_no_duplicate_effect", (bad.posts + healthy.posts) == before + 1,
          f"posts={bad.posts + healthy.posts - before}")
    return [(port, log_path), (port_to, log_to), (port_budget, log_budget)]


def run_cache_retry_journey():
    bad = Upstream("cache-bad", status_paths={"/c/failover": 502}).start()
    healthy = Upstream("cache-healthy").start()
    port, log_path = start_exyonq(
        "cache-retry",
        lambda p: CACHE_RETRY_CONFIG.format(
            port=p,
            work=WORK,
            a_port=bad.port,
            b_port=healthy.port,
            a_weight=25,
            b_weight=1,
            timeout_ms=400,
            max_attempts=3,
            budget_ms=350,
            attempt_timeout_ms=350,
        ),
    )
    # FIX-11 residual: cache GET must fail over from a 502 endpoint to the
    # healthy one, then serve the second GET from the cache.
    status, body, _ = request(port, "/c/failover")
    check("cache_retry_502_failover_200",
          status == 200 and body == b"cache-healthy:/c/failover",
          f"status={status} body={body[:40]}")
    check("cache_retry_502_bad_attempted_once", bad.count("/c/failover") == 1,
          f"bad={bad.count('/c/failover')}")
    check("cache_retry_502_healthy_served_once", healthy.count("/c/failover") == 1,
          f"healthy={healthy.count('/c/failover')}")
    status, body, _ = request(port, "/c/failover")
    check("cache_retry_second_get_200_and_same_body",
          status == 200 and body == b"cache-healthy:/c/failover",
          f"status={status} body={body[:40]}")
    check("cache_retry_second_get_served_from_cache",
          bad.count("/c/failover") == 1 and healthy.count("/c/failover") == 1,
          f"bad={bad.count('/c/failover')} healthy={healthy.count('/c/failover')}")

    slow = Upstream("cache-slow", slow=0.6).start()
    fast = Upstream("cache-fast").start()
    port_to, log_to = start_exyonq(
        "cache-retry-timeout",
        lambda p: CACHE_RETRY_CONFIG.format(
            port=p,
            work=WORK,
            a_port=slow.port,
            b_port=fast.port,
            a_weight=25,
            b_weight=1,
            timeout_ms=250,
            max_attempts=3,
            budget_ms=220,
            attempt_timeout_ms=100,
        ),
    )
    started = time.time()
    status, body, _ = request(port_to, "/c/timeout")
    elapsed = time.time() - started
    check("cache_retry_timeout_failover_200",
          status == 200 and body == b"cache-fast:/c/timeout",
          f"status={status} body={body[:40]}")
    check("cache_retry_timeout_bounded", elapsed < 3.0, f"elapsed={elapsed:.2f}s")
    check("cache_retry_timeout_slow_attempted", slow.count("/c/timeout") >= 1,
          f"slow={slow.count('/c/timeout')}")
    check("cache_retry_timeout_fast_served", fast.count("/c/timeout") == 1,
          f"fast={fast.count('/c/timeout')}")
    status, _, _ = request(port_to, "/c/timeout")
    check("cache_retry_timeout_second_get_cached",
          status == 200 and fast.count("/c/timeout") == 1,
          f"status={status} fast={fast.count('/c/timeout')}")

    slow2 = Upstream("cache-slow2", slow=0.6).start()
    port_budget, log_budget = start_exyonq(
        "cache-retry-budget",
        lambda p: CACHE_RETRY_CONFIG.format(
            port=p,
            work=WORK,
            a_port=slow.port,
            b_port=slow2.port,
            a_weight=25,
            b_weight=1,
            timeout_ms=250,
            max_attempts=3,
            budget_ms=120,
            attempt_timeout_ms=50,
        ),
    )
    before = slow.count("/c/exhaust") + slow2.count("/c/exhaust")
    started = time.time()
    status, _, _ = request(port_budget, "/c/exhaust")
    elapsed = time.time() - started
    attempts = slow.count("/c/exhaust") + slow2.count("/c/exhaust") - before
    check("cache_retry_budget_exhausted_504", status == 504, f"status={status}")
    check("cache_retry_budget_time_bounded", elapsed < 3.0, f"elapsed={elapsed:.2f}s")
    check("cache_retry_budget_attempts_bounded", 1 <= attempts <= 3,
          f"attempts={attempts}")
    return [(port, log_path), (port_to, log_to), (port_budget, log_budget)]


_SECOND_SLOW = {"port": None}


def fast_slow_port(slow):
    if _SECOND_SLOW["port"] is None:
        second = Upstream("slow2", slow=0.6).start()
        _SECOND_SLOW["port"] = second.port
        _SECOND_SLOW["obj"] = second
    return _SECOND_SLOW["port"]


def fast_slow_count():
    obj = _SECOND_SLOW.get("obj")
    return obj.count("/exhaust") if obj else 0


def main():
    if not os.path.isfile(EXYONQ_BIN) or not os.access(EXYONQ_BIN, os.X_OK):
        print(f"RESULT=NOT_EXECUTED missing={EXYONQ_BIN} (build with cargo build -p exyonq --bin exyonq)")
        return 2
    proxy = Upstream("proxy", status_paths={"/502": 502}).start()
    fcgi = FastcgiUpstream().start()
    try:
        run_cache_journey(proxy, fcgi)
        limits_upstream = Upstream("limits", slow=0.6, status_paths={"/502": 502}).start()
        run_limits_journey(limits_upstream)
        healthy = Upstream("healthy", post_status=502).start()
        bad = Upstream("bad", status_paths={"/failover": 502}, post_status=502).start()
        slow = Upstream("slow", slow=0.6).start()
        fast = Upstream("fast").start()
        run_retry_journey(healthy, bad, slow, fast)
        run_cache_retry_journey()
    except Exception:  # noqa: BLE001 - a harness failure is a real failure
        traceback.print_exc()
        check("harness_completed", False)
    finally:
        STOP.set()
        for proc, log in PROCS:
            stop_exyonq(proc)
            log.close()
        for server in SERVERS:
            server.shutdown()

    failed = [name for name, ok in CHECKS if not ok]
    print(f"FIX11_E2E_CHECKS={len(CHECKS)} FAILED={len(failed)}")
    if failed:
        print("FIX11_E2E=FAIL failed=" + ",".join(failed[:8]))
        return 1
    print("FIX11_E2E=PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
