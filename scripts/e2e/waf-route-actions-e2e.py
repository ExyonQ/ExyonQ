#!/usr/bin/env python3
"""WAF-08(i): native WAF route/vhost scope and redirect/status/444 actions.

Real ExyonQ binary, real TCP/HTTP upstream, real HTTP/1.1 wire + Hyper, h2c and
HTTP/3 (s2n + aioquic). Exercises:
  * route-scoped rules on two routes of one vhost; host-scoped rules;
    global rules; same-ruleset allow versus another ruleset's block;
  * redirect (302 + Location), status (418/451), 444 close without any HTTP
    response bytes; upstream not called before dispatch;
  * response-header override after upstream (451);
  * H2/H3 stream reset for 444 with sibling streams still served;
  * config validation diagnostics and invalid reload retaining the active plan.

Prints WAF_ROUTE_ACTIONS_E2E=PASS checks=N only if every executed check held.
"""
from __future__ import annotations

import asyncio
import http.client
import json
import os
import shutil
import socket
import socketserver
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import traceback
from pathlib import Path

import h2.config
import h2.connection
import h2.events

ROOT = Path(__file__).resolve().parents[2]
BIN = os.environ.get("EXYONQ_BIN", str(ROOT / "target/debug/exyonq"))
CTL = os.environ.get("EXYONQCTL_BIN", str(Path(BIN).with_name("exyonqctl")))
OPENSSL = os.environ.get("EXYONQ_OPENSSL_BIN", "openssl")
# Local runs may skip H3 when aioquic is absent; CI sets this to 1 so a missing
# aioquic is a failure instead of silently dropping the H3 route-action checks.
REQUIRE_H3 = os.environ.get("WAF_ROUTE_REQUIRE_H3") == "1"
CHECKS: list[tuple[str, bool]] = []
SKIPPED: list[tuple[str, str]] = []
UPSTREAM = None
UPSTREAM_PORT = 0
UPSTREAM_HITS: dict[str, int] = {}
UPSTREAM_LOCK = threading.Lock()
WORK = Path(tempfile.mkdtemp(prefix="exyonq-waf-scope-actions-"))
SERVER_LOGS: list[Path] = []


def check(name: str, ok: bool, detail: str = "") -> None:
    CHECKS.append((name, bool(ok)))
    print(f"{'PASS' if ok else 'FAIL'} {name} {detail}".rstrip())


def skip(name: str, reason: str) -> None:
    SKIPPED.append((name, reason))
    print(f"SKIP {name} reason={reason}")


def free_port(kind: int = socket.SOCK_STREAM) -> int:
    with socket.socket(socket.AF_INET, kind) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_tcp(port: int, timeout: float = 12.0) -> bool:
    end = time.time() + timeout
    while time.time() < end:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return True
        except OSError:
            time.sleep(0.05)
    return False


def hits(path: str) -> int:
    with UPSTREAM_LOCK:
        return UPSTREAM_HITS.get(path, 0)


def total_hits() -> int:
    with UPSTREAM_LOCK:
        return sum(UPSTREAM_HITS.values())


class UpstreamHandler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        data = b""
        while b"\r\n\r\n" not in data:
            chunk = self.request.recv(65536)
            if not chunk:
                return
            data += chunk
        head = data.split(b"\r\n\r\n", 1)[0].decode("latin1", "replace")
        parts = head.split("\r\n")[0].split(" ")
        path = parts[1] if len(parts) > 1 else "/"
        with UPSTREAM_LOCK:
            UPSTREAM_HITS[path] = UPSTREAM_HITS.get(path, 0) + 1
        if "/slow" in path:
            time.sleep(0.6)
        body = f"upstream:{path}".encode()
        self.request.sendall(
            b"HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\ncontent-length: "
            + str(len(body)).encode()
            + b"\r\nconnection: close\r\n\r\n"
            + body
        )


class UpstreamServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


def start_upstream() -> None:
    global UPSTREAM, UPSTREAM_PORT
    UPSTREAM_PORT = free_port()
    UPSTREAM = UpstreamServer(("127.0.0.1", UPSTREAM_PORT), UpstreamHandler)
    threading.Thread(target=UPSTREAM.serve_forever, daemon=True).start()


def waf_rules() -> str:
    return '''
[waf]
enabled = true
mode = "block"
engine = "native"

[[waf.ruleset]]
id = "global"

[[waf.ruleset.rule]]
id = "GLOBAL-BLOCK"
pattern = "globalsecret"
target = "path"
action = "block"
phases = ["request_headers"]

[[waf.ruleset]]
id = "route-actions"

[[waf.ruleset.rule]]
id = "A-ALLOW"
pattern = "/a/allow"
target = "path"
action = "allow"
phases = ["request_headers"]
routes = ["a"]

[[waf.ruleset.rule]]
id = "A-ALLOW-THEN-BLOCK"
pattern = "/allow/secret"
target = "path"
action = "block"
phases = ["request_headers"]
routes = ["a"]

[[waf.ruleset.rule]]
id = "A-REDIRECT"
pattern = "/a/go"
target = "path"
action = "redirect"
status = 302
location = "https://example.test/moved"
phases = ["request_headers"]
routes = ["a"]

[[waf.ruleset.rule]]
id = "A-STATUS"
pattern = "/a/teapot"
target = "path"
action = "status"
status = 418
phases = ["request_headers"]
routes = ["a"]

[[waf.ruleset.rule]]
id = "A-444"
pattern = "/a/close"
target = "path"
action = "444"
phases = ["request_headers"]
routes = ["a"]

[[waf.ruleset.rule]]
id = "A-MULTI-STATUS"
pattern = "/a/multi"
target = "path"
action = "status"
status = 418
phases = ["request_headers"]
routes = ["a"]

[[waf.ruleset.rule]]
id = "A-MULTI-REDIRECT"
pattern = "/a/multi"
target = "path"
action = "redirect"
status = 303
location = "/multi"
phases = ["request_headers"]
routes = ["a"]

[[waf.ruleset.rule]]
id = "A-MULTI-CLOSE"
pattern = "/a/multi"
target = "path"
action = "444"
phases = ["request_headers"]
routes = ["a"]

[[waf.ruleset.rule]]
id = "A-MULTI2-STATUS"
pattern = "/a/other-override"
target = "path"
action = "status"
status = 418
phases = ["request_headers"]
routes = ["a"]

[[waf.ruleset.rule]]
id = "A-MULTI2-REDIRECT"
pattern = "/a/other-override"
target = "path"
action = "redirect"
status = 303
location = "/other-override"
phases = ["request_headers"]
routes = ["a"]

[[waf.ruleset.rule]]
id = "A-BODY-444"
pattern = "CLOSEME"
target = "body"
operator = "contains"
action = "444"
phases = ["request_body_chunk"]
routes = ["a"]

[[waf.ruleset.rule]]
id = "A-RESP-STATUS"
pattern = "200"
target = "status"
operator = "equals"
action = "status"
status = 451
phases = ["response_headers"]
routes = ["a"]

[[waf.ruleset.rule]]
id = "B-HOST-BLOCK"
pattern = "/b/hostonly"
target = "path"
action = "block"
phases = ["request_headers"]
hosts = ["b.test"]

[[waf.ruleset.rule]]
id = "B-STATUS"
pattern = "/b/teapot"
target = "path"
action = "status"
status = 419
phases = ["request_headers"]
routes = ["b"]
'''

def config(port: int, *, tls: tuple[Path, Path] | None = None, udp: int | None = None) -> str:
    server = f'''[[server]]
listen = "127.0.0.1:{port}"
routes = ["a", "b"]
'''
    if udp is not None:
        server = server.replace('routes = ["a", "b"]', f'http3_listen = "127.0.0.1:{udp}"\nroutes = ["a", "b"]')
    if tls is not None:
        server += f'''\n[server.tls]
cert = "{tls[0]}"
key = "{tls[1]}"
'''
    return f'''config_version = 2

[logging.console]
enabled = true
stream = "stdout"

{waf_rules()}
{server}
[[route]]
name = "a"
match = {{ path = "/a" }}
upstream = "backend"

[[route]]
name = "b"
match = {{ path = "/b" }}
upstream = "backend"

[[upstream]]
name = "backend"
target = "http://127.0.0.1:{UPSTREAM_PORT}"
timeout_ms = 5000
'''


def start_server(cfg: Path, port: int, tag: str):
    env = dict(os.environ)
    env["EXYONQ_CONTROL_SOCKET"] = str(WORK / f"{tag}.sock")
    env["RUST_LOG"] = "info"
    log = WORK / f"{tag}.log"
    SERVER_LOGS.append(log)
    out = open(log, "wb")
    proc = subprocess.Popen([BIN, "serve", "-c", str(cfg)], cwd=ROOT, stdout=out, stderr=subprocess.STDOUT, env=env)
    if not wait_tcp(port):
        proc.terminate()
        out.close()
        raise RuntimeError(f"server {tag} did not listen; log tail: {log.read_text(errors='replace')[-1500:]}")
    return proc, out


def stop_server(proc, out) -> None:
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=6)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=3)
    out.close()


def raw_h1(port: int, method: str, path: str, host: str, body: bytes = b"") -> bytes:
    req = (
        f"{method} {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: e2e-scope-actions\r\n"
        "Connection: close\r\n"
    )
    if body:
        req += f"Content-Type: application/octet-stream\r\nContent-Length: {len(body)}\r\n"
    req_bytes = req.encode() + b"\r\n" + body
    sock = socket.create_connection(("127.0.0.1", port), timeout=5)
    try:
        sock.sendall(req_bytes)
        sock.settimeout(4)
        chunks = []
        while True:
            try:
                data = sock.recv(65536)
            except (ConnectionResetError, socket.timeout):
                break
            if not data:
                break
            chunks.append(data)
        return b"".join(chunks)
    finally:
        sock.close()


def status_of(raw: bytes) -> int | None:
    line = raw.split(b"\r\n", 1)[0]
    parts = line.split(b" ")
    if len(parts) >= 2 and parts[0].startswith(b"HTTP/"):
        try:
            return int(parts[1])
        except ValueError:
            return None
    return None


def headers_of(raw: bytes) -> dict[str, str]:
    head = raw.split(b"\r\n\r\n", 1)[0].decode("latin1", "replace")
    out = {}
    for line in head.split("\r\n")[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            out[k.strip().lower()] = v.strip()
    return out


def h2_exchange(port: int, paths: list[str]) -> dict[str, dict]:
    sock = socket.create_connection(("127.0.0.1", port), timeout=8)
    conn = h2.connection.H2Connection(
        config=h2.config.H2Configuration(client_side=True, header_encoding=None)
    )
    conn.initiate_connection()
    sock.sendall(conn.data_to_send())
    streams: dict[int, dict] = {}
    for path in paths:
        sid = conn.get_next_available_stream_id()
        streams[sid] = {"path": path, "status": None, "location": None, "body": b"", "reset": False, "ended": False}
        conn.send_headers(
            sid,
            [
                (b":method", b"GET"),
                (b":scheme", b"http"),
                (b":authority", b"e2e.test"),
                (b":path", path.encode()),
                (b"user-agent", b"e2e-scope-actions"),
            ],
            end_stream=True,
        )
    sock.sendall(conn.data_to_send())
    sock.settimeout(8)
    while any(not (s["ended"] or s["reset"]) for s in streams.values()):
        try:
            data = sock.recv(65536)
        except socket.timeout:
            break
        if not data:
            break
        try:
            events = conn.receive_data(data)
        except Exception:
            break
        for ev in events:
            sid = getattr(ev, "stream_id", None)
            if isinstance(ev, h2.events.ResponseReceived) and sid in streams:
                for k, v in ev.headers:
                    if k == b":status":
                        streams[sid]["status"] = int(v)
                    elif k == b"location":
                        streams[sid]["location"] = v.decode()
            elif isinstance(ev, h2.events.DataReceived) and sid in streams:
                streams[sid]["body"] += ev.data
                try:
                    conn.acknowledge_received_data(ev.flow_controlled_length, sid)
                except Exception:
                    pass
            elif isinstance(ev, h2.events.StreamEnded) and sid in streams:
                streams[sid]["ended"] = True
            elif isinstance(ev, h2.events.StreamReset) and sid in streams:
                streams[sid]["reset"] = True
            elif isinstance(ev, h2.events.ConnectionTerminated):
                break
        try:
            sock.sendall(conn.data_to_send())
        except OSError:
            break
    try:
        conn.close_connection()
        sock.sendall(conn.data_to_send())
    except Exception:
        pass
    sock.close()
    return {s["path"]: s for s in streams.values()}


def gen_pki() -> tuple[Path, Path]:
    key, cert = WORK / "server.key", WORK / "server.pem"
    cfg = WORK / "san.cnf"
    cfg.write_text(
        "[req]\ndistinguished_name=dn\nx509_extensions=v3\nprompt=no\n"
        "[dn]\nCN=localhost\n"
        "[v3]\nsubjectAltName=DNS:localhost,IP:127.0.0.1\n"
        "basicConstraints=CA:TRUE\nkeyUsage=digitalSignature,keyEncipherment,keyCertSign\n"
        "extendedKeyUsage=serverAuth\n"
    )
    r = subprocess.run(
        [OPENSSL, "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
         "-nodes", "-keyout", str(key), "-out", str(cert), "-days", "2", "-config", str(cfg)],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
    )
    if r.returncode != 0:
        raise RuntimeError(f"openssl failed: {r.stdout[-500:]}")
    return cert, key


def validate_config(cfg_text: str, name: str) -> tuple[int, str]:
    path = WORK / name
    path.write_text(cfg_text)
    r = subprocess.run([CTL, "config", "test", str(path)], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    return r.returncode, r.stdout


def h3_available() -> bool:
    try:
        import aioquic  # noqa: F401
        return True
    except Exception:
        return False


def make_h3_helpers():
    from aioquic.asyncio.client import connect
    from aioquic.asyncio.protocol import QuicConnectionProtocol
    from aioquic.h3.connection import H3_ALPN, H3Connection
    from aioquic.h3.events import DataReceived, HeadersReceived
    from aioquic.quic.configuration import QuicConfiguration
    from aioquic.quic.events import StreamReset

    class H3Client(QuicConnectionProtocol):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            self._http = H3Connection(self._quic)
            self._headers: dict[int, dict[bytes, bytes]] = {}
            self._data: dict[int, bytes] = {}
            self._waiters: dict[int, asyncio.Future] = {}

        async def request(self, path: str, authority: str = "localhost", timeout: float = 5.0):
            loop = asyncio.get_running_loop()
            sid = self._quic.get_next_available_stream_id()
            fut: asyncio.Future = loop.create_future()
            self._headers[sid] = {}
            self._data[sid] = b""
            self._waiters[sid] = fut
            self._http.send_headers(
                stream_id=sid,
                headers=[
                    (b":method", b"GET"), (b":scheme", b"https"),
                    (b":authority", authority.encode()), (b":path", path.encode()),
                    (b"user-agent", b"e2e-scope-actions"),
                ],
                end_stream=True,
            )
            self.transmit()
            try:
                return await asyncio.wait_for(fut, timeout=timeout)
            finally:
                self._waiters.pop(sid, None)

        def quic_event_received(self, event) -> None:
            if isinstance(event, StreamReset):
                fut = self._waiters.get(event.stream_id)
                if fut and not fut.done():
                    fut.set_result(("reset", event.error_code, b""))
                return
            for h3_event in self._http.handle_event(event):
                sid = getattr(h3_event, "stream_id", None)
                if isinstance(h3_event, HeadersReceived) and sid in self._headers:
                    self._headers[sid].update(dict(h3_event.headers))
                    if h3_event.stream_ended:
                        fut = self._waiters.get(sid)
                        if fut and not fut.done():
                            fut.set_result(("response", self._headers[sid], self._data.get(sid, b"")))
                elif isinstance(h3_event, DataReceived) and sid in self._data:
                    self._data[sid] += h3_event.data
                    if h3_event.stream_ended:
                        fut = self._waiters.get(sid)
                        if fut and not fut.done():
                            fut.set_result(("response", self._headers.get(sid, {}), self._data.get(sid, b"")))

        def connection_lost(self, exc) -> None:  # type: ignore[override]
            for fut in list(self._waiters.values()):
                if not fut.done():
                    fut.set_exception(ConnectionError(f"connection lost: {exc}"))
            super().connection_lost(exc)

    async def open_h3(port: int, ca: Path):
        qcfg = QuicConfiguration(is_client=True, alpn_protocols=H3_ALPN)
        qcfg.load_verify_locations(cafile=str(ca))
        qcfg.server_name = "localhost"
        qcfg.verify_mode = ssl.CERT_REQUIRED
        cm = connect("127.0.0.1", port, configuration=qcfg, create_protocol=H3Client, wait_connected=True)
        client = await asyncio.wait_for(cm.__aenter__(), timeout=6)
        return cm, client

    return open_h3


def h3_checks(cert: Path, key: Path) -> None:
    if not h3_available():
        if REQUIRE_H3:
            check("h3_route_actions", False, "required_but_missing:aioquic_not_installed")
        else:
            skip("h3_route_actions", "aioquic_not_installed")
        return
    open_h3 = make_h3_helpers()
    tcp, udp = free_port(), free_port(socket.SOCK_DGRAM)
    cfg = WORK / "h3.toml"
    cfg.write_text(config(tcp, tls=(cert, key), udp=udp))
    rc, out = validate_config(cfg.read_text(), "h3-validate.toml")
    check("h3_config_valid", rc == 0, out.strip()[-160:])
    proc, handle = start_server(cfg, tcp, "h3")

    async def scenario() -> None:
        # Fresh connection per group so a connection-level problem cannot hide.
        cm, client = await open_h3(udp, cert)
        try:
            async def one(path: str):
                return await client.request(path)

            kind, hdrs, _ = await one("/a/go")
            check("h3_redirect_302_location", kind == "response" and hdrs.get(b":status") == b"302" and hdrs.get(b"location") == b"https://example.test/moved", f"{kind} {hdrs.get(b':status')} {hdrs.get(b'location')}")
            kind, hdrs, _ = await one("/a/teapot")
            check("h3_status_418", kind == "response" and hdrs.get(b":status") == b"418", f"{kind} {hdrs.get(b':status')}")
            kind, hdrs, _ = await one("/b/teapot")
            check("h3_route_neighbour_419", kind == "response" and hdrs.get(b":status") == b"419", f"{kind} {hdrs.get(b':status')}")
            # 444: stream reset, then sibling request on the same connection.
            kind, hdrs, _ = await one("/a/close")
            check("h3_close_stream_reset", kind == "reset", f"{kind} {hdrs}")
            kind2, hdrs2, body2 = await one("/a/allow")
            check("h3_sibling_after_close_200", kind2 == "response" and hdrs2.get(b":status") == b"200" and b"upstream:/a/allow" in body2, f"{kind2} {hdrs2.get(b':status')} {body2[:40]}")
            # Multiplex: slow upstream stream survives the reset of its sibling.
            slow, closed = await asyncio.gather(one("/b/slow"), one("/a/close"))
            check("h3_multiplex_slow_stream_200", slow[0] == "response" and slow[1].get(b":status") == b"200", f"{slow[0]} {slow[1].get(b':status')}")
            check("h3_multiplex_close_stream_reset", closed[0] == "reset", f"{closed[0]}")
            kind3, hdrs3, _ = await one("/a/allow")
            check("h3_connection_alive_after_reset", kind3 == "response" and hdrs3.get(b":status") == b"200", f"{kind3} {hdrs3.get(b':status')}")
        finally:
            await cm.__aexit__(None, None, None)

    asyncio.run(scenario())
    stop_server(proc, handle)


def main() -> int:
    if not os.access(BIN, os.X_OK) or not os.access(CTL, os.X_OK):
        print("WAF_ROUTE_ACTIONS_E2E=NOT_EXECUTED reason=missing_binary")
        return 3
    start_upstream()
    port = free_port()
    cfg = WORK / "plain.toml"
    cfg.write_text(config(port))
    rc, out = validate_config(cfg.read_text(), "plain-validate.toml")
    check("valid_config_accepted", rc == 0, out.strip()[-160:])

    # Invalid configs: diagnostic names the rule/field, exit nonzero.
    invalid_cases = {
        "unknown_route": cfg.read_text().replace('routes = ["a"]\n\n[[waf.ruleset.rule]]\nid = "A-ALLOW-THEN-BLOCK"', 'routes = ["missing"]\n\n[[waf.ruleset.rule]]\nid = "A-ALLOW-THEN-BLOCK"'),
        "bad_redirect_location": cfg.read_text().replace('location = "https://example.test/moved"', 'location = "//evil.test"'),
        "status_444_forbidden": cfg.read_text().replace('id = "A-STATUS"\npattern = "/a/teapot"\ntarget = "path"\naction = "status"\nstatus = 418', 'id = "A-STATUS"\npattern = "/a/teapot"\ntarget = "path"\naction = "status"\nstatus = 444'),
        "close_in_response": cfg.read_text().replace('id = "A-444"\npattern = "/a/close"\ntarget = "path"\naction = "444"\nphases = ["request_headers"]', 'id = "A-444"\npattern = "/a/close"\ntarget = "path"\naction = "444"\nphases = ["response_headers"]'),
    }
    for name, text in invalid_cases.items():
        assert text != cfg.read_text(), f"invalid fixture replacement failed: {name}"
        rc, out = validate_config(text, f"invalid-{name}.toml")
        check(f"config_rejects_{name}", rc != 0 and ("waf rule" in out or "waf.ruleset" in out), f"rc={rc} {out.strip()[-180:]}")

    proc, handle = start_server(cfg, port, "plain")
    try:
        check("plain_listening", wait_tcp(port), f"port={port}")
        # --- H1 wire fast path (GET) ---
        raw = raw_h1(port, "GET", "/a/go", "e2e.test")
        hdr = headers_of(raw)
        check("h1_redirect_status_302", status_of(raw) == 302, f"status={status_of(raw)}")
        check("h1_redirect_location", hdr.get("location") == "https://example.test/moved", f"location={hdr.get('location')}")
        check("h1_redirect_rule_header", hdr.get("x-waf-rule") == "A-REDIRECT", f"x-waf-rule={hdr.get('x-waf-rule')}")
        check("h1_redirect_no_upstream", total_hits() == 0, f"hits={total_hits()}")

        raw = raw_h1(port, "GET", "/a/teapot", "e2e.test")
        check("h1_status_418", status_of(raw) == 418, f"status={status_of(raw)}")
        check("h1_status_418_rule_header", headers_of(raw).get("x-waf-rule") == "A-STATUS", f"x-waf-rule={headers_of(raw).get('x-waf-rule')}")
        check("h1_status_418_no_upstream", total_hits() == 0, f"hits={total_hits()}")

        raw = raw_h1(port, "GET", "/b/go", "e2e.test")
        check("h1_neighbour_route_not_affected", status_of(raw) == 200, f"status={status_of(raw)}")
        check("h1_neighbour_upstream_hit", hits("/b/go") == 1, f"hits={hits('/b/go')}")
        raw = raw_h1(port, "GET", "/b/teapot", "e2e.test")
        check("h1_b_route_status_419", status_of(raw) == 419, f"status={status_of(raw)}")

        raw = raw_h1(port, "GET", "/a/close", "e2e.test")
        check("h1_444_no_response_bytes", raw == b"", f"bytes={len(raw)} first={raw[:40]!r}")
        check("h1_444_no_upstream", hits("/a/close") == 0, f"hits={hits('/a/close')}")
        raw = raw_h1(port, "GET", "/a/multi", "e2e.test")
        check("h1_multi_override_close_wins", raw == b"", f"bytes={len(raw)} first={raw[:40]!r}")
        check("h1_multi_override_close_no_upstream", hits("/a/multi") == 0, f"hits={hits('/a/multi')}")
        raw = raw_h1(port, "GET", "/a/other-override", "e2e.test")
        check("h1_multi_override_redirect_wins", status_of(raw) == 303 and headers_of(raw).get("location") == "/other-override" and headers_of(raw).get("x-waf-rule") == "A-MULTI2-REDIRECT", f"status={status_of(raw)} h={headers_of(raw)}")

        # Host scope (same route b): b.test blocked, other host allowed.
        raw = raw_h1(port, "GET", "/b/hostonly", "b.test")
        check("h1_host_scope_blocks_b_test", status_of(raw) == 403, f"status={status_of(raw)}")
        raw = raw_h1(port, "GET", "/b/hostonly", "B.TEST")
        check("h1_host_scope_case_insensitive", status_of(raw) == 403, f"status={status_of(raw)}")
        raw = raw_h1(port, "GET", "/b/hostonly", "a.test")
        check("h1_host_scope_other_host_allowed", status_of(raw) == 200, f"status={status_of(raw)}")

        # Global block applies on both routes; same-ruleset allow exempts only its ruleset.
        for route_path in ("/a/globalsecret", "/b/globalsecret"):
            raw = raw_h1(port, "GET", route_path, "e2e.test")
            check(f"h1_global_block{route_path.replace('/', '_')}", status_of(raw) == 403, f"status={status_of(raw)}")
        raw = raw_h1(port, "GET", "/a/allow/secret", "e2e.test")
        check("h1_allow_exempts_same_ruleset_block", status_of(raw) == 200, f"status={status_of(raw)}")
        raw = raw_h1(port, "GET", "/a/allow/globalsecret", "e2e.test")
        check("h1_allow_does_not_exempt_other_ruleset", status_of(raw) == 403, f"status={status_of(raw)}")

        # --- H1 Hyper path (POST with body): body-phase 444, response-phase 451 ---
        raw = raw_h1(port, "POST", "/a/bodyclose", "e2e.test", body=b"xx CLOSEME yy")
        check("h1_hyper_body_444_no_response", raw == b"", f"bytes={len(raw)} first={raw[:40]!r}")
        check("h1_hyper_body_444_no_upstream", hits("/a/bodyclose") == 0, f"hits={hits('/a/bodyclose')}")

        raw = raw_h1(port, "POST", "/a/resp", "e2e.test", body=b"hello")
        check("h1_response_headers_status_451", status_of(raw) == 451, f"status={status_of(raw)}")
        check("h1_response_headers_rule_header", headers_of(raw).get("x-waf-rule") == "A-RESP-STATUS", f"x-waf-rule={headers_of(raw).get('x-waf-rule')}")
        check("h1_response_override_after_upstream", hits("/a/resp") == 1, f"hits={hits('/a/resp')}")

        raw = raw_h1(port, "POST", "/a/close", "e2e.test", body=b"hello")
        check("h1_hyper_header_444_no_response", raw == b"", f"bytes={len(raw)} first={raw[:40]!r}")
        check("h1_hyper_header_444_no_upstream", hits("/a/close") == 0, f"hits={hits('/a/close')}")

        # --- H2 h2c: redirect/status, 444 resets only its stream ---
        res = h2_exchange(port, ["/a/go", "/a/teapot", "/b/go", "/b/teapot"])
        check("h2_redirect_302_location", res["/a/go"]["status"] == 302 and res["/a/go"]["location"] == "https://example.test/moved", f"{res['/a/go']}")
        check("h2_status_418", res["/a/teapot"]["status"] == 418, f"{res['/a/teapot']}")
        check("h2_neighbour_route_200", res["/b/go"]["status"] == 200, f"{res['/b/go']}")
        check("h2_b_route_status_419", res["/b/teapot"]["status"] == 419, f"{res['/b/teapot']}")
        res = h2_exchange(port, ["/b/slow", "/a/close", "/a/allow"])
        check("h2_multiplex_slow_stream_200", res["/b/slow"]["status"] == 200 and not res["/b/slow"]["reset"], f"{res['/b/slow']}")
        check("h2_close_stream_reset_no_status", res["/a/close"]["reset"] and res["/a/close"]["status"] is None, f"{res['/a/close']}")
        check("h2_sibling_stream_200", res["/a/allow"]["status"] == 200 and not res["/a/allow"]["reset"], f"{res['/a/allow']}")

        # --- Invalid reload keeps the active plan ---
        good = cfg.read_text()
        cfg.write_text(invalid_cases["unknown_route"])
        ctl_sock = str(WORK / "plain.sock")
        env = dict(os.environ)
        env["EXYONQ_CONFIG"] = str(cfg)
        r = subprocess.run([CTL, "reload", "--config", str(cfg), "--socket", ctl_sock], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, env=env, timeout=20)
        check("reload_invalid_rejected", r.returncode != 0, f"rc={r.returncode} out={r.stdout.strip()[-180:]}")
        raw = raw_h1(port, "GET", "/a/go", "e2e.test")
        check("reload_invalid_keeps_old_plan", status_of(raw) == 302, f"status={status_of(raw)}")
        # A valid reload with a different status is accepted, then restore.
        cfg.write_text(good.replace('status = 418', 'status = 417'))
        r = subprocess.run([CTL, "reload", "--config", str(cfg), "--socket", ctl_sock], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, env=env, timeout=20)
        check("reload_valid_accepted", r.returncode == 0, f"rc={r.returncode} out={r.stdout.strip()[-180:]}")
        raw = raw_h1(port, "GET", "/a/teapot", "e2e.test")
        check("reload_valid_publishes_new_status", status_of(raw) == 417, f"status={status_of(raw)}")
        cfg.write_text(good)
        subprocess.run([CTL, "reload", "--config", str(cfg), "--socket", ctl_sock], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=20)
    finally:
        stop_server(proc, handle)

    # Logs must attribute phase/rule/action; no literal 444 status was emitted.
    logs = "\n".join(p.read_text(errors="replace") for p in SERVER_LOGS if p.exists())
    for needle in ("rule_id=A-REDIRECT action=Block", "rule_id=A-STATUS action=Block", "rule_id=A-444 action=Block", "rule_id=A-RESP-STATUS action=Block"):
        check(f"log_attributes_{needle.split('=')[1].split(' ')[0]}", needle in logs, needle)
    check("log_has_response_phase", "phase=ResponseHeaders" in logs and "A-RESP-STATUS" in logs, "")
    check("no_http_444_emitted", not any(line.startswith(b"HTTP/1.1 444") for line in (p.read_bytes() for p in SERVER_LOGS)))

    cert, key = gen_pki()
    h3_checks(cert, key)

    failed = [name for name, ok in CHECKS if not ok]
    summary = f"WAF_ROUTE_ACTIONS_E2E={'PASS' if not failed else 'FAIL'} checks={len(CHECKS)}"
    if SKIPPED:
        summary += " skipped=" + ",".join(f"{n}:{r}" for n, r in SKIPPED)
    print(summary)
    return 0 if not failed else 1


if __name__ == "__main__":
    try:
        code = main()
    except Exception:
        traceback.print_exc()
        print("WAF_ROUTE_ACTIONS_E2E=FAIL reason=unexpected_exception")
        code = 1
    finally:
        if UPSTREAM is not None:
            UPSTREAM.shutdown()
            UPSTREAM.server_close()
        shutil.rmtree(WORK, ignore_errors=True)
    sys.exit(code)
