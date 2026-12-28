#!/usr/bin/env python3
"""FIX-04 / FIX-11 real HTTP/3 admission E2E.

Exercises the real s2n binary over QUIC/HTTP3 with aioquic:
  * connection-phase WAF rule is accepted with an active H3 listener and rejects
    the matching H3 peer before request dispatch;
  * process-wide max_connections rejects a second H3 connection while the first
    lease is live, and releases it when the first connection closes;
  * process-wide max_concurrent_streams answers 503 + Retry-After: 1 to a
    concurrent H3 stream while a slow handler holds the only permit, then admits
    again once it is released.

Python needs aioquic (e.g. the dedicated /tmp/venv132 on Netcup or system
python3 on Oracle). Certificates are generated per run with OpenSSL. This is a
real QUIC/HTTP3 client/server run, not a unit double. Exit 0 only on PASS.
"""
from __future__ import annotations

import asyncio
import os
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

try:
    from aioquic.asyncio.client import connect
    from aioquic.asyncio.protocol import QuicConnectionProtocol
    from aioquic.h3.connection import H3_ALPN, H3Connection
    from aioquic.h3.events import DataReceived, HeadersReceived
    from aioquic.quic.configuration import QuicConfiguration
except Exception as exc:  # pragma: no cover - reported as NOT EXECUTED
    print(f"UNEXECUTED missing aioquic: {exc}")
    sys.exit(2)

ROOT = Path(__file__).resolve().parents[2]
BIN = os.environ.get("EXYONQ_BIN") or str(ROOT / "target/debug/exyonq")
CTL = os.environ.get("EXYONQCTL_BIN") or str(Path(BIN).with_name("exyonqctl"))
RESULTS: list[tuple[str, str, str]] = []


def record(status: str, name: str, detail: str = "") -> None:
    RESULTS.append((status, name, detail))
    print(f"[{status}] {name}" + (f" — {detail}" if detail else ""))


def free_port(kind: int) -> int:
    with socket.socket(socket.AF_INET, kind) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_tcp(port: int, timeout: float = 8.0) -> bool:
    end = time.time() + timeout
    while time.time() < end:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return True
        except OSError:
            time.sleep(0.05)
    return False


def gen_pki(lab: Path) -> tuple[Path, Path]:
    openssl = os.environ.get("EXYONQ_OPENSSL_BIN") or "openssl"
    key, cert = lab / "server.key", lab / "server.pem"
    cfg = lab / "san.cnf"
    cfg.write_text(
        "[req]\ndistinguished_name=dn\nx509_extensions=v3\nprompt=no\n"
        "[dn]\nCN=localhost\n"
        "[v3]\nsubjectAltName=DNS:localhost,IP:127.0.0.1\n"
        "basicConstraints=CA:TRUE\nkeyUsage=digitalSignature,keyEncipherment,keyCertSign\n"
        "extendedKeyUsage=serverAuth\n"
    )
    r = subprocess.run(
        [openssl, "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
         "-nodes", "-keyout", str(key), "-out", str(cert), "-days", "2", "-config", str(cfg)],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
    )
    if r.returncode != 0:
        raise RuntimeError(f"openssl failed: {r.stdout}")
    return cert, key


class SlowUpstream:
    """Real TCP HTTP/1.1 upstream that delays its response by 1.2s."""

    def __init__(self) -> None:
        self.port = free_port(socket.SOCK_STREAM)
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", self.port))
        self.sock.listen(8)
        self.stop = False
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self) -> None:
        while not self.stop:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                break
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    @staticmethod
    def _handle(conn: socket.socket) -> None:
        try:
            conn.settimeout(2)
            data = b""
            while b"\r\n\r\n" not in data:
                chunk = conn.recv(4096)
                if not chunk:
                    break
                data += chunk
            time.sleep(1.2)
            conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello")
        except OSError:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def close(self) -> None:
        self.stop = True
        try:
            self.sock.close()
        except OSError:
            pass


class H3Client(QuicConnectionProtocol):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._http = H3Connection(self._quic)
        self._headers: dict[int, dict[bytes, bytes]] = {}
        self._data: dict[int, bytes] = {}
        self._waiters: dict[int, asyncio.Future] = {}

    async def request(self, authority: str, path: str, timeout: float = 4.0):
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
            ],
            end_stream=True,
        )
        self.transmit()
        try:
            return await asyncio.wait_for(fut, timeout=timeout)
        finally:
            self._waiters.pop(sid, None)

    def quic_event_received(self, event) -> None:
        for h3_event in self._http.handle_event(event):
            if isinstance(h3_event, HeadersReceived):
                self._headers[h3_event.stream_id].update(dict(h3_event.headers))
            elif isinstance(h3_event, DataReceived):
                sid = h3_event.stream_id
                self._data[sid] = self._data.get(sid, b"") + h3_event.data
                if h3_event.stream_ended:
                    fut = self._waiters.get(sid)
                    if fut and not fut.done():
                        fut.set_result((self._headers.get(sid, {}), self._data.get(sid, b"")))
            if isinstance(h3_event, HeadersReceived) and h3_event.stream_ended:
                sid = h3_event.stream_id
                fut = self._waiters.get(sid)
                if fut and not fut.done():
                    fut.set_result((self._headers.get(sid, {}), self._data.get(sid, b"")))

    def connection_lost(self, exc) -> None:  # type: ignore[override]
        for fut in list(self._waiters.values()):
            if not fut.done():
                fut.set_exception(ConnectionError(f"connection lost: {exc}"))
        super().connection_lost(exc)


def make_config(lab: Path, cert: Path, key: Path, docroot: Path, tcp: int, udp: int,
                *, waf_block: bool = False, max_conn: int = 64,
                max_streams: int = 64, slow_port: int | None = None) -> Path:
    waf_rule = ""
    if waf_block:
        waf_rule = '''[waf]
enabled = true
mode = "block"
engine = "native"

[[waf.ruleset]]
id = "h3-admission"

[[waf.ruleset.rule]]
id = "EXY-H3-CONN-BLOCK-LOOPBACK"
pattern = "127.0.0.1/32"
target = "client_ip"
operator = "ipmatch"
action = "block"
phases = ["connection"]
'''
    routes = '''[[server]]
listen = "127.0.0.1:%d"
http3_listen = "127.0.0.1:%d"
routes = ["site"]

[server.tls]
cert = "%s"
key = "%s"

[[route]]
name = "site"
match = { path = "/static/" }
root = "%s"
index = "index.html"
''' % (tcp, udp, cert, key, docroot)
    if slow_port is not None:
        routes += '''
[[upstream]]
name = "slow"
target = "http://127.0.0.1:%d"
timeout_ms = 5000

[[route]]
name = "slow"
match = { path = "/slow" }
upstream = "slow"
''' % slow_port
    cfg = f'''config_version = 2

[logging.console]
enabled = true
stream = "stdout"

[modules.metrics]
enabled = true
path = "/metrics"

[tuning]
max_connections = {max_conn}
max_concurrent_streams = {max_streams}

{waf_rule}
{routes}
'''
    path = lab / "exyonq.toml"
    path.write_text(cfg)
    return path


def start_server(cfg: Path, tcp: int, log: Path, ctl: Path):
    env = dict(os.environ)
    env["EXYONQ_CONTROL_SOCKET"] = str(ctl)
    env["RUST_LOG"] = "info"
    out = open(log, "wb")
    proc = subprocess.Popen([BIN, "serve", "-c", str(cfg)], stdout=out, stderr=subprocess.STDOUT, env=env)
    if not wait_tcp(tcp):
        proc.terminate()
        raise RuntimeError(f"server did not listen; log={log.read_text(errors='replace')[-1500:]}")
    return proc, out


async def open_client(port: int, ca: Path, timeout: float = 5.0):
    qcfg = QuicConfiguration(is_client=True, alpn_protocols=H3_ALPN)
    qcfg.load_verify_locations(cafile=str(ca))
    qcfg.server_name = "localhost"
    qcfg.verify_mode = ssl.CERT_REQUIRED
    cm = connect("127.0.0.1", port, configuration=qcfg, create_protocol=H3Client, wait_connected=True)
    client = await asyncio.wait_for(cm.__aenter__(), timeout=timeout)
    return cm, client


async def case_waf_block(lab: Path, cert: Path, key: Path, docroot: Path) -> None:
    tcp, udp = free_port(socket.SOCK_STREAM), free_port(socket.SOCK_DGRAM)
    cfg = make_config(lab, cert, key, docroot, tcp, udp, waf_block=True)
    if not Path(CTL).is_file():
        record("FAIL", "waf_connection_config_with_h3_accepted", f"missing exyonqctl: {CTL}")
        return
    r = subprocess.run([CTL, "config", "test", str(cfg)], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    record("PASS" if r.returncode == 0 else "FAIL", "waf_connection_config_with_h3_accepted", f"exit={r.returncode} {r.stdout.strip()[:160]}")
    proc, out = start_server(cfg, tcp, lab / "waf.log", lab / "waf.sock")
    try:
        ok = False
        detail = ""
        try:
            cm, client = await open_client(udp, cert, timeout=3.0)
            try:
                headers, body = await client.request("localhost", "/static/index.html", timeout=2.0)
                detail = f"unexpected status={headers.get(b':status', b'?')!r} body={body[:40]!r}"
            finally:
                await cm.__aexit__(None, None, None)
        except Exception as exc:  # noqa: BLE001 - rejection is the expected outcome
            ok = True
            detail = f"{type(exc).__name__}: {str(exc)[:120]}"
        record("PASS" if ok else "FAIL", "waf_connection_phase_rejects_h3_peer", detail)
        # FIX-04 ordering evidence: the server log must show the WAF decision at
        # the connection phase and no access event for the blocked request. A
        # request-phase block would have logged access/response instead; a
        # dispatched request would have produced an access line and a status.
        await asyncio.sleep(0.2)
        server_log = (lab / "waf.log").read_text(errors="replace")
        connection_decision = "waf violation phase=Connection" in server_log and "action=Block" in server_log
        no_dispatch = "access event=" not in server_log and "outcome=" not in server_log
        record(
            "PASS" if (connection_decision and no_dispatch and ok) else "FAIL",
            "waf_connection_decision_before_dispatch_logged",
            f"connection_decision={connection_decision} no_dispatch_access={no_dispatch}",
        )
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
        out.close()
        log = (lab / "waf.log").read_text(errors="replace")
        if "waf" not in log.lower():
            print(f"[INFO] waf.log has no WAF marker (bytes={len(log)})")


async def case_max_connections(lab: Path, cert: Path, key: Path, docroot: Path) -> None:
    tcp, udp = free_port(socket.SOCK_STREAM), free_port(socket.SOCK_DGRAM)
    cfg = make_config(lab, cert, key, docroot, tcp, udp, max_conn=1)
    proc, out = start_server(cfg, tcp, lab / "maxconn.log", lab / "maxconn.sock")
    try:
        cm1, c1 = await open_client(udp, cert, timeout=4.0)
        h1, _ = await c1.request("localhost", "/static/index.html", timeout=3.0)
        record("PASS" if h1.get(b":status") == b"200" else "FAIL", "max_connections_first_h3_200", f"status={h1.get(b':status')!r}")
        rejected = False
        detail = ""
        try:
            cm2, c2 = await open_client(udp, cert, timeout=2.5)
            try:
                h2, _ = await c2.request("localhost", "/static/index.html", timeout=2.0)
                detail = f"unexpected second status={h2.get(b':status')!r}"
            finally:
                await cm2.__aexit__(None, None, None)
        except Exception as exc:  # noqa: BLE001
            rejected = True
            detail = f"{type(exc).__name__}: {str(exc)[:100]}"
        record("PASS" if rejected else "FAIL", "max_connections_second_h3_rejected", detail)
        await cm1.__aexit__(None, None, None)
        await asyncio.sleep(0.5)
        try:
            cm3, c3 = await open_client(udp, cert, timeout=3.0)
            h3, _ = await c3.request("localhost", "/static/index.html", timeout=3.0)
            await cm3.__aexit__(None, None, None)
            record("PASS" if h3.get(b":status") == b"200" else "FAIL", "max_connections_released_after_close", f"status={h3.get(b':status')!r}")
        except Exception as exc:  # noqa: BLE001
            record("FAIL", "max_connections_released_after_close", f"{type(exc).__name__}: {str(exc)[:120]}")
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
        out.close()


async def case_max_streams(lab: Path, cert: Path, key: Path, docroot: Path, upstream: SlowUpstream) -> None:
    # The s2n provider dispatches streams of one QUIC connection sequentially;
    # the process-wide stream budget is therefore exercised with two real H3
    # connections (each holding its own connection permit) whose dispatches
    # overlap. The direct CoreHttp3Dispatcher unit test covers same-connection
    # concurrent dispatch returning 503.
    tcp, udp = free_port(socket.SOCK_STREAM), free_port(socket.SOCK_DGRAM)
    cfg = make_config(lab, cert, key, docroot, tcp, udp, max_conn=8, max_streams=1, slow_port=upstream.port)
    proc, out = start_server(cfg, tcp, lab / "maxstream.log", lab / "maxstream.sock")
    cm1 = cm2 = None
    try:
        cm1, client1 = await open_client(udp, cert, timeout=4.0)
        slow_fut = asyncio.create_task(client1.request("localhost", "/slow", timeout=5.0))
        await asyncio.sleep(0.25)
        cm2, client2 = await open_client(udp, cert, timeout=4.0)
        fast_headers, fast_body = await client2.request("localhost", "/static/index.html", timeout=3.0)
        status = fast_headers.get(b":status", b"?").decode()
        retry = fast_headers.get(b"retry-after", b"").decode()
        record("PASS" if status == "503" and retry == "1" and b"overloaded" in fast_body else "FAIL",
               "max_streams_concurrent_h3_503_retry_after", f"status={status} retry={retry!r} body={fast_body[:40]!r}")
        slow_headers, slow_body = await slow_fut
        record("PASS" if slow_headers.get(b":status") == b"200" and slow_body == b"hello" else "FAIL",
               "max_streams_slow_stream_still_200", f"status={slow_headers.get(b':status')!r} body={slow_body[:20]!r}")
        await asyncio.sleep(0.2)
        h3, b3 = await client1.request("localhost", "/static/index.html", timeout=3.0)
        record("PASS" if h3.get(b":status") == b"200" else "FAIL", "max_streams_released_after_completion", f"status={h3.get(b':status')!r}")
    finally:
        for cm in (cm1, cm2):
            if cm is not None:
                await cm.__aexit__(None, None, None)
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
        out.close()

async def main() -> int:
    if not Path(BIN).is_file():
        print(f"UNEXECUTED missing binary: {BIN}")
        return 2
    with tempfile.TemporaryDirectory(prefix="exy-h3-admission-") as td:
        lab = Path(td)
        cert, key = gen_pki(lab)
        docroot = lab / "www"
        docroot.mkdir()
        (docroot / "index.html").write_text("h3-admission-ok\n")
        upstream = SlowUpstream()
        try:
            await case_waf_block(lab, cert, key, docroot)
            await case_max_connections(lab, cert, key, docroot)
            await case_max_streams(lab, cert, key, docroot, upstream)
        finally:
            upstream.close()
    failed = [r for r in RESULTS if r[0] == "FAIL"]
    print(f"H3_ADMISSION_E2E={'PASS' if not failed else 'FAIL'} checks={len(RESULTS)} failed={len(failed)}")
    return 0 if not failed else 1


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
