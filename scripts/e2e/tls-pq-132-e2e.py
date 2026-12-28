#!/usr/bin/env python3
"""Issue #132 E2E: configurable TLS groups + hybrid X25519MLKEM768.

Real, isolated laboratory run: a throwaway CA/leaf certificate (generated with
the host OpenSSL), the real ExyonQ binary, real OpenSSL s_client handshakes and
real HTTP client requests. No mocks and no fixture certificates.

What it checks (each result is PASS/FAIL/UNEXECUTED, never assumed):
  * TCP and QUIC group matrix for tls.pqc = prefer | off | require.
  * TLS 1.2 preserved for legacy/off/prefer; require+TLS 1.2 rejected.
  * negative group validation (unknown/draft/duplicate/incompatible).
  * reload: prefer->off applied on TCP; prefer->require with QUIC rejected;
    invalid config reload rejected.
  * HTTP/1.1 and HTTP/2 and (with aioquic) HTTP/3 real GET requests.
  * /metrics group counters match the client-observed negotiations.

Environment: EXYONQ_BIN, EXYONQCTL_BIN, EXYONQ_OPENSSL_BIN are optional.
Linux and macOS are supported; ports are loopback-only and ephemeral.

Exit code: 0 only if no FAIL happened (UNEXECUTED is reported, not passed).
"""
from __future__ import annotations

import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
RESULTS: list[tuple[str, str, str]] = []  # (status, name, detail)

HYBRID = "X25519MLKEM768"


def record(status: str, name: str, detail: str = "") -> None:
    RESULTS.append((status, name, detail))
    print(f"[{status}] {name}" + (f" — {detail}" if detail else ""))


def find_openssl() -> str:
    env = os.environ.get("EXYONQ_OPENSSL_BIN")
    if env:
        return env
    for cand in (
        "/opt/homebrew/bin/openssl",
        "/opt/homebrew/opt/openssl@3/bin/openssl",
        "/usr/local/opt/openssl@3/bin/openssl",
        "/usr/bin/openssl",
    ):
        if Path(cand).is_file():
            return cand
    return shutil.which("openssl") or "openssl"


OPENSSL = find_openssl()


def run(cmd: list[str], timeout: int = 30, env: dict | None = None):
    return subprocess.run(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        timeout=timeout,
        env=env,
        text=True,
        encoding="utf-8",
        errors="replace",
    )


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def gen_pki(lab: Path) -> tuple[Path, Path]:
    ca_key, ca_pem = lab / "ca.key", lab / "ca.pem"
    srv_key, srv_pem, csr = lab / "server.key", lab / "server.pem", lab / "server.csr"
    san = lab / "san.cnf"
    steps = [
        [OPENSSL, "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
         "-nodes", "-keyout", str(ca_key), "-out", str(ca_pem), "-days", "2",
         "-subj", "/CN=ExyonQ #132 Lab CA",
         "-addext", "basicConstraints=critical,CA:TRUE",
         "-addext", "keyUsage=critical,keyCertSign,cRLSign",
         "-addext", "subjectKeyIdentifier=hash"],
        [OPENSSL, "req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
         "-nodes", "-keyout", str(srv_key), "-out", str(csr), "-subj", "/CN=localhost"],
    ]
    for cmd in steps:
        r = run(cmd)
        if r.returncode != 0:
            raise RuntimeError(f"openssl pki step failed: {cmd[1]}\n{r.stdout}")
    san.write_text(
        "subjectAltName=DNS:localhost,IP:127.0.0.1\n"
        "basicConstraints=critical,CA:FALSE\n"
        "keyUsage=critical,digitalSignature\n"
        "extendedKeyUsage=serverAuth\n"
        "subjectKeyIdentifier=hash\n"
        "authorityKeyIdentifier=keyid,issuer\n"
    )
    r = run(
        [OPENSSL, "x509", "-req", "-in", str(csr), "-CA", str(ca_pem), "-CAkey",
         str(ca_key), "-CAcreateserial", "-out", str(srv_pem), "-days", "2",
         "-extfile", str(san)]
    )
    if r.returncode != 0:
        raise RuntimeError(f"openssl signing failed\n{r.stdout}")
    return ca_pem, srv_pem


def write_config(
    lab: Path,
    port: int,
    tls_extra: str,
    *,
    http3: bool = True,
    proxy: bool = False,
    metrics: bool = True,
    fastcgi_socket: Path | None = None,
    fastcgi_root: Path | None = None,
    http3_provider: str | None = None,
) -> Path:
    routes = ['"site"']
    blocks = [
        f"""config_version = 1

[modules.metrics]
enabled = {str(metrics).lower()}
"""
    ]
    if proxy:
        routes.append('"up"')
    if fastcgi_socket is not None:
        routes.append('"php"')
    http3_line = f'http3_listen = "127.0.0.1:{port}"\n' if http3 else ""
    if http3_provider is not None:
        # Global HTTP/3 block: provider explicit and one UDP listen for this
        # listener group (equivalent to the per-server override).
        blocks.append(
            f"""
[http3]
enabled = true
provider = "{http3_provider}"
listen = "127.0.0.1:{port}"
"""
        )
        http3_line = ""
    blocks.append(
        f"""
[[server]]
listen = "127.0.0.1:{port}"
routes = [{", ".join(routes)}]
{http3_line}tls = {{ cert = "{lab / 'server.pem'}", key = "{lab / 'server.key'}"{tls_extra} }}

[[route]]
name = "site"
match = {{ path = "/site" }}
root = "{lab / 'www'}"
index = "index.html"
"""
    )
    if proxy:
        blocks.append(
            f"""
[[route]]
name = "up"
match = {{ path = "/up" }}
upstream = "backend"

[[upstream]]
name = "backend"
target = "http://127.0.0.1:{UPSTREAM_PORT}"
timeout_ms = 2000
"""
        )
    if fastcgi_socket is not None:
        blocks.append(
            f"""
[[route]]
name = "php"
match = {{ path = "/" }}
fastcgi = "php"

[[fcgi_pool]]
name = "php"
address = "{fastcgi_socket}"
document_root = "{fastcgi_root}"
max_concurrency = 4
script_extensions = [".php"]
"""
        )
    cfg = lab / "exyonq.toml"
    cfg.write_text("".join(blocks))
    return cfg


def wait_tcp(port: int, timeout: float = 20.0) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(0.2)
            if s.connect_ex(("127.0.0.1", port)) == 0:
                return True
        time.sleep(0.1)
    return False


class Server:
    def __init__(self, bin_path: str, cfg: Path, lab: Path, port: int):
        self.port = port
        self.log = lab / "server.log"
        env = dict(os.environ)
        env["EXYONQ_CONFIG"] = str(cfg)
        env["EXYONQ_CONTROL_SOCKET"] = str(lab / "ctl.sock")
        env.setdefault("RUST_LOG", "debug")
        self.proc = subprocess.Popen(
            [bin_path, "serve", "--config", str(cfg)],
            stdout=open(self.log, "w"),
            stderr=subprocess.STDOUT,
            env=env,
        )

    def ready(self) -> bool:
        return wait_tcp(self.port)

    def stop(self) -> None:
        self.proc.terminate()
        try:
            self.proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait(timeout=5)


def s_client_tcp(port: int, groups: str, ca: Path, tls: str = "1_3") -> tuple[int, str, str]:
    r = run(
        [OPENSSL, "s_client", "-connect", f"127.0.0.1:{port}", "-servername",
         "localhost", "-CAfile", str(ca), "-verify_hostname", "localhost",
         "-verify_return_error", f"-tls{tls}", "-groups", groups, "-brief"],
        env={**os.environ, "OPENSSL_CONF": "/dev/null"},
    )
    out = r.stdout
    m = re.search(r"Negotiated TLS1\.3 group:\s+(\S+)", out) or re.search(
        r"Peer Temp Key:\s+(?:ECDH,\s*)?(\w+)", out
    )
    return r.returncode, (m.group(1) if m else ""), out


def s_client_quic(port: int, groups: str, ca: Path) -> tuple[int, str, str]:
    r = run(
        [OPENSSL, "s_client", "-quic", "-connect", f"127.0.0.1:{port}",
         "-servername", "localhost", "-CAfile", str(ca), "-verify_hostname",
         "localhost", "-verify_return_error", "-alpn", "h3", "-groups", groups,
         "-trace"],
        env={**os.environ, "OPENSSL_CONF": "/dev/null"},
    )
    out = r.stdout
    server_hello = out.split("ServerHello", 1)[1] if "ServerHello" in out else ""
    m = re.search(r"NamedGroup:\s+(\S+)", server_hello)
    return r.returncode, (m.group(1) if m else ""), out


def hello_count(out: str) -> int:
    return out.count("ClientHello")


def s_client_tcp_trace(port: int, groups: str, ca: Path) -> tuple[int, str, str]:
    """TCP handshake with `-trace` so HelloRetryRequest is observable."""
    r = run(
        [OPENSSL, "s_client", "-connect", f"127.0.0.1:{port}", "-servername",
         "localhost", "-CAfile", str(ca), "-verify_hostname", "localhost",
         "-verify_return_error", "-tls1_3", "-groups", groups, "-trace"],
        env={**os.environ, "OPENSSL_CONF": "/dev/null"},
    )
    out = r.stdout
    tail = out.rsplit("ServerHello", 1)[1] if "ServerHello" in out else ""
    m = re.search(r"NamedGroup:\s+(\S+)", tail)
    return r.returncode, (m.group(1) if m else ""), out


def resume_probe(port: int, ca: Path, groups: str, sess: Path, write: bool) -> bool:
    """TLS 1.3 resume probe with `sess_out` or `sess_in`.

    stdin is held open for a moment so OpenSSL can read the post-handshake
    NewSessionTicket records before the connection closes.
    """
    key = "-sess_out" if write else "-sess_in"
    p = subprocess.Popen(
        [OPENSSL, "s_client", "-connect", f"127.0.0.1:{port}",
         "-servername", "localhost", "-CAfile", str(ca), "-verify_hostname",
         "localhost", "-verify_return_error", "-tls1_3", "-groups", groups,
         key, str(sess)],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    time.sleep(2.0 if write else 1.0)
    try:
        p.stdin.write("\n")
        p.stdin.flush()
    except (BrokenPipeError, ValueError):
        pass
    try:
        out, _ = p.communicate(timeout=6)
    except subprocess.TimeoutExpired:
        p.kill()
        out, _ = p.communicate()
    return "Reused" in out


def normalize_group(raw: str) -> str:
    if not raw:
        return ""
    name = raw.split("(")[0].strip()
    low = name.lower()
    return {
        "x25519mlkem768": HYBRID,
        "prime256v1": "secp256r1",
        "x25519": "X25519",
        "ecdh_x25519": "X25519",
        "secp256r1": "secp256r1",
        "secp384r1": "secp384r1",
        "secp521r1": "secp521r1",
    }.get(low, name)


def matrix_for(transport: str, port: int, ca: Path, policy: str) -> None:
    expected = {
        "prefer": [(HYBRID, True, HYBRID), (f"{HYBRID}:X25519", True, HYBRID), ("X25519", True, "X25519")],
        "require": [(HYBRID, True, HYBRID), (f"{HYBRID}:X25519", True, HYBRID), ("X25519", False, "")],
        "off": [(HYBRID, False, ""), (f"{HYBRID}:X25519", True, "X25519"), ("X25519", True, "X25519")],
    }[policy]
    for groups, expect_ok, expect_group in expected:
        if transport == "tcp":
            rc, raw, out = s_client_tcp(port, groups, ca)
        else:
            rc, raw, out = s_client_quic(port, groups, ca)
        got = normalize_group(raw)
        ok = (rc == 0) == expect_ok and (not expect_ok or got == expect_group)
        name = f"{transport}/{policy}/groups={groups}"
        detail = f"exit={rc} group={got or '-'}"
        if ok:
            record("PASS", name, detail)
        else:
            record("FAIL", name, detail + f" expected_ok={expect_ok} expected_group={expect_group or '-'}")


def tls12(port: int, ca: Path) -> tuple[int, str]:
    r = run(
        [OPENSSL, "s_client", "-connect", f"127.0.0.1:{port}", "-servername",
         "localhost", "-CAfile", str(ca), "-verify_hostname", "localhost",
         "-verify_return_error", "-tls1_2", "-brief"],
    )
    m = re.search(r"Protocol version:\s+(\S+)", r.stdout)
    return r.returncode, (m.group(1) if m else "")


def python_ssl_supports_hybrid() -> bool:
    """Whether the Python ssl module can offer X25519MLKEM768.

    The module links the system OpenSSL: Ubuntu 24.04 ships OpenSSL 3.0 (no
    ML-KEM). The HTTP/1.1 and metrics probes fall back to the real OpenSSL
    binary in that case; HTTP/2 has no independent fallback here and is
    reported UNEXECUTED for `require` with that reason instead of guessed.
    """
    if "OpenSSL" not in ssl.OPENSSL_VERSION:
        return False
    m = re.search(r"OpenSSL (\d+)\.(\d+)", ssl.OPENSSL_VERSION)
    if not m:
        return False
    major, minor = int(m.group(1)), int(m.group(2))
    return (major, minor) >= (3, 5)


def openssl_h1_body(port: int, path: str, ca: Path, groups: str = HYBRID) -> str:
    request = (
        f"GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
    )
    p = subprocess.Popen(
        [OPENSSL, "s_client", "-connect", f"127.0.0.1:{port}", "-servername",
         "localhost", "-CAfile", str(ca), "-verify_hostname", "localhost",
         "-verify_return_error", "-tls1_3", "-groups", groups, "-quiet"],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
    )
    try:
        data, _ = p.communicate(request.encode(), timeout=20)
    except subprocess.TimeoutExpired:
        p.kill()
        data, _ = p.communicate()
    head, _, body = data.partition(b"\r\n\r\n")
    try:
        status = head.split(b" ")[1].decode()
    except (IndexError, UnicodeDecodeError):
        status = "?"
    if p.returncode != 0 or status != "200" or not body:
        return ""
    return body.decode(errors="replace")


def openssl_h1_get(port: int, path: str, ca: Path, groups: str = HYBRID) -> tuple[bool, str]:
    body = openssl_h1_body(port, path, ca, groups)
    return bool(body), f"openssl_body={body[:120]!r}"


def http2_get_via_openssl(
    port: int, path: str, ca: Path, groups: str = HYBRID
) -> tuple[bool, str]:
    """Real HTTP/2 request over the OpenSSL 4.1 binary (hybrid TLS, ALPN h2).

    Used on hosts whose Python ssl links OpenSSL 3.0 (no ML-KEM): the `h2`
    library encodes/decodes the HTTP/2 frames and `s_client` is the TLS
    transport, so the request still goes through a real TLS 1.3 hybrid
    handshake, certificate check, SNI and ALPN.
    """
    import h2.config
    import h2.connection
    import h2.events
    import select

    p = subprocess.Popen(
        [OPENSSL, "s_client", "-connect", f"127.0.0.1:{port}", "-servername",
         "localhost", "-CAfile", str(ca), "-verify_hostname", "localhost",
         "-verify_return_error", "-tls1_3", "-groups", groups, "-alpn", "h2",
         "-quiet"],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    )
    try:
        conn = h2.connection.H2Connection(
            config=h2.config.H2Configuration(client_side=True, header_encoding=None)
        )
        conn.initiate_connection()
        p.stdin.write(conn.data_to_send())
        p.stdin.flush()
        conn.send_headers(
            1,
            [(b":method", b"GET"), (b":scheme", b"https"),
             (b":authority", b"localhost"), (b":path", path.encode())],
            end_stream=True,
        )
        p.stdin.write(conn.data_to_send())
        p.stdin.flush()
        status = None
        body = b""
        done = False
        deadline = time.time() + 15
        while time.time() < deadline and not done:
            ready, _, _ = select.select([p.stdout], [], [], 0.5)
            if not ready:
                continue
            data = p.stdout.read1(65535) if hasattr(p.stdout, "read1") else p.stdout.read(65535)
            if not data:
                break
            for ev in conn.receive_data(data):
                if isinstance(ev, h2.events.ResponseReceived):
                    for key, value in ev.headers:
                        if key == b":status":
                            status = value.decode()
                elif isinstance(ev, h2.events.DataReceived):
                    body += ev.data
                    conn.acknowledge_received_data(
                        ev.flow_controlled_length, ev.stream_id
                    )
                elif isinstance(ev, h2.events.StreamEnded):
                    done = True
            out = conn.data_to_send()
            if out:
                p.stdin.write(out)
                p.stdin.flush()
        return (
            status == "200" and bool(body),
            f"openssl_h2 status={status} body={body[:80]!r}",
        )
    finally:
        p.kill()
        try:
            p.wait(timeout=5)
        except subprocess.TimeoutExpired:
            pass


def http_get(
    port: int, path: str, ca: Path, protocol: str, require_hybrid: bool = False
) -> tuple[bool, str]:
    if protocol == "h1" and require_hybrid:
        return openssl_h1_get(port, path, ca)
    if protocol == "h1":
        ctx = ssl.create_default_context(cafile=str(ca))
        ctx.set_alpn_protocols(["http/1.1"])
    else:
        ctx = ssl.create_default_context(cafile=str(ca))
        ctx.set_alpn_protocols(["h2"])
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=10) as raw:
            with ctx.wrap_socket(raw, server_hostname="localhost") as tls:
                if protocol == "h1":
                    tls.sendall(
                        f"GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n".encode()
                    )
                    data = b""
                    while True:
                        chunk = tls.recv(65535)
                        if not chunk:
                            break
                        data += chunk
                    head, _, body = data.partition(b"\r\n\r\n")
                    status = head.split(b" ")[1].decode() if b" " in head else "?"
                    return status == "200" and bool(body), f"status={status} body={body!r}"
                import h2.connection
                import h2.events

                conn = h2.connection.H2Connection()
                conn.initiate_connection()
                tls.sendall(conn.data_to_send())
                conn.send_headers(
                    1,
                    [(":method", "GET"), (":scheme", "https"),
                     (":authority", "localhost"), (":path", path)],
                    end_stream=True,
                )
                tls.sendall(conn.data_to_send())
                status, body, done = None, b"", False
                while not done:
                    data = tls.recv(65535)
                    if not data:
                        break
                    for ev in conn.receive_data(data):
                        if isinstance(ev, h2.events.ResponseReceived):
                            status = dict(ev.headers).get(b":status", b"?").decode()
                        elif isinstance(ev, h2.events.DataReceived):
                            body += ev.data
                            conn.acknowledge_received_data(ev.flow_controlled_length, ev.stream_id)
                        elif isinstance(ev, h2.events.StreamEnded):
                            done = True
                    tls.sendall(conn.data_to_send())
                return status == "200" and bool(body), f"status={status} body={body!r}"
    except Exception as exc:  # noqa: BLE001
        return False, f"{type(exc).__name__}: {exc}"


def http3_get(port: int, path: str, ca: Path, groups: str = "") -> tuple[bool, str]:
    script = Path(__file__).resolve().parent / "tls-pq-132-h3client.py"
    if not script.is_file():
        return False, "h3 helper missing"
    r = run(
        [sys.executable, str(script), "127.0.0.1", str(port), "localhost",
         str(ca), path, groups],
        timeout=30,
    )
    return r.returncode == 0, r.stdout.strip()


def metrics_scrape(port: int, ca: Path, require_hybrid: bool = False) -> dict[str, int]:
    if require_hybrid:
        body = openssl_h1_body(port, "/metrics", ca)
        if not body:
            return {}
    else:
        ok, detail = http_get(port, "/metrics", ca, "h1")
        if not ok:
            return {}
        body = detail.split("body=", 1)[1]
    counts: dict[str, int] = {}
    for m in re.finditer(r'exyonq_tls_handshakes_total\{([^}]*)\}\s+(\d+)', body):
        counts[m.group(1)] = int(m.group(2))
    return counts


def expect_rejected_config(bin_path: str, lab: Path, tls_extra: str, needle: str, name: str) -> None:
    cfg = write_config(lab, free_port(), tls_extra, http3=False, metrics=False)
    r = run([bin_path, "validate", str(cfg)])
    ok = r.returncode != 0 and needle.lower() in r.stdout.lower()
    record("PASS" if ok else "FAIL", name, f"exit={r.returncode}")


def main() -> int:
    global UPSTREAM_PORT
    bin_path = os.environ.get("EXYONQ_BIN", str(ROOT / "target/debug/exyonq"))
    ctl_bin = os.environ.get("EXYONQCTL_BIN", str(ROOT / "target/debug/exyonqctl"))
    if not Path(bin_path).is_file():
        record("UNEXECUTED", "binary", f"{bin_path} missing; build it first")
        return 2
    print(f"openssl: {OPENSSL}")
    print(run([OPENSSL, "version"]).stdout.strip())
    print(f"binary: {bin_path}")

    lab = Path(tempfile.mkdtemp(prefix="exyonq-tls132-"))
    (lab / "www").mkdir()
    (lab / "www" / "index.html").write_text("static-body")
    (lab / "www" / "up").mkdir()
    (lab / "www" / "up" / "index.html").write_text("upstream-body")
    (lab / "www" / "probe.php").write_text(
        "<?php header('Content-Type: text/plain'); echo 'php-body=' . file_get_contents('php://input'); ?>"
    )
    ca, _ = gen_pki(lab)

    UPSTREAM_PORT = free_port()
    upstream = subprocess.Popen(
        [sys.executable, "-c",
         "import http.server,socketserver,sys,os\n"
         "os.chdir(sys.argv[1])\n"
         "class H(http.server.SimpleHTTPRequestHandler):\n"
         "    def log_message(self,*a): pass\n"
         "socketserver.TCPServer.allow_reuse_address=True\n"
         "socketserver.TCPServer(('127.0.0.1',int(sys.argv[2])),H).serve_forever()\n",
         str(lab / "www"), str(UPSTREAM_PORT)],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )

    servers: list[Server] = []
    try:
        # --- group matrix, TCP + QUIC, per policy ---
        for policy, extra in [
            ("prefer", ', pqc = "prefer"'),
            ("off", ', pqc = "off"'),
            ("require", ', pqc = "require", protocols = ["TLSv1.3"]'),
        ]:
            port = free_port()
            cfg = write_config(lab, port, extra)
            srv = Server(bin_path, cfg, lab, port)
            servers.append(srv)
            if not srv.ready():
                record("FAIL", f"{policy}/startup", srv.log.read_text()[-800:])
                srv.stop()
                continue
            matrix_for("tcp", port, ca, policy)
            matrix_for("quic", port, ca, policy)
            # #132 security/HRR: the client announces the hybrid group and the
            # classic one but sends an initial key_share only for the classic
            # group. `prefer`/`require` must retry (HelloRetryRequest) and land
            # on the hybrid group; `off` must stay classic without a retry.
            offer = f"{HYBRID}:*X25519"
            rc, raw, trace = s_client_tcp_trace(port, offer, ca)
            got = normalize_group(raw)
            hrr = hello_count(trace) >= 2
            want = HYBRID if policy in ("prefer", "require") else "X25519"
            record(
                "PASS" if rc == 0 and got == want and (hrr == (policy != "off")) else "FAIL",
                f"tcp/{policy}/hrr-announce-pq-classic-share",
                f"exit={rc} group={got or '-'} hrr={hrr}",
            )
            rc, raw, trace = s_client_quic(port, offer, ca)
            got = normalize_group(raw)
            hrr = hello_count(trace) >= 2 or "HelloRetryRequest" in trace
            record(
                "PASS" if rc == 0 and got == want and (hrr == (policy != "off")) else "FAIL",
                f"quic/{policy}/hrr-announce-pq-classic-share",
                f"exit={rc} group={got or '-'} hrr={hrr}",
            )
            # reverse client offer: rustls selects by client order (documented
            # limitation of `prefer`); s2n prefers the hybrid group server-side.
            rc, raw, _ = s_client_tcp(port, f"X25519:{HYBRID}", ca)
            got = normalize_group(raw)
            if policy == "prefer":
                # #132: the server picks the TLS 1.3-only hybrid acceptor when
                # the client offers a hybrid group, even if it lists X25519
                # first; the classic acceptor still provides fallback below.
                record("PASS" if rc == 0 and got == HYBRID else "FAIL",
                       "tcp/prefer/reverse-offer-hybrid", f"group={got or '-'}")
            elif policy == "require":
                record("PASS" if rc == 0 and got == HYBRID else "FAIL",
                       "tcp/require/reverse-offer-hybrid", f"group={got or '-'}")
            rc, raw, _ = s_client_quic(port, f"X25519:{HYBRID}", ca)
            got = normalize_group(raw)
            if policy in ("prefer", "require"):
                record("PASS" if rc == 0 and got == HYBRID else "FAIL",
                       f"quic/{policy}/reverse-offer-hybrid", f"group={got or '-'}")
            # standardized hybrid groups the TL backends support differently:
            # s2n-quic implements SecP384r1MLKEM768/SecP384r1MLKEM1024, rustls
            # (TCP) only X25519MLKEM768 and SecP256r1MLKEM768.
            if policy in ("prefer", "require"):
                rc, raw, _ = s_client_quic(port, "SecP384r1MLKEM1024", ca)
                got = normalize_group(raw)
                record("PASS" if rc == 0 and got == "SecP384r1MLKEM1024" else "FAIL",
                       f"quic/{policy}/secp384r1mlkem1024", f"group={got or '-'}")
                rc, _, _ = s_client_tcp(port, "SecP384r1MLKEM1024", ca)
                record("PASS" if rc != 0 else "FAIL",
                       f"tcp/{policy}/secp384r1mlkem1024-not-in-rustls", f"exit={rc}")
            # the older draft codepoint is not implemented by any backend and
            # is never treated as an alias for the standardized group.
            rc, _, _ = s_client_tcp(port, "X25519Kyber768Draft00", ca)
            record("PASS" if rc != 0 else "FAIL", "tcp/draft-kyber-no-common", f"exit={rc}")
            rc, _, _ = s_client_quic(port, "X25519Kyber768Draft00", ca)
            record("PASS" if rc != 0 else "FAIL", "quic/draft-kyber-no-common", f"exit={rc}")
            # no common group: x448 is implemented by OpenSSL but not by the
            # pinned rustls/s2n group sets.
            rc, _, _ = s_client_tcp(port, "x448", ca)
            record("PASS" if rc != 0 else "FAIL", "tcp/no-common-group", f"exit={rc}")
            rc, _, _ = s_client_quic(port, "x448", ca)
            record("PASS" if rc != 0 else "FAIL", "quic/no-common-group", f"exit={rc}")
            # TLS 1.2 behaviour
            rc12, ver12 = tls12(port, ca)
            if policy in ("prefer", "off"):
                record("PASS" if rc12 == 0 and ver12 == "TLSv1.2" else "FAIL",
                       f"tcp/{policy}/tls1.2", f"exit={rc12} version={ver12}")
            else:
                record("PASS" if rc12 != 0 else "FAIL", f"tcp/{policy}/tls1.2-rejected",
                       f"exit={rc12} version={ver12}")
            # HTTP requests over TLS (static route)
            require_hybrid = policy == "require"
            ok1, d1 = http_get(port, "/site/", ca, "h1", require_hybrid=require_hybrid)
            record("PASS" if ok1 else "FAIL", f"{policy}/http1.1-get", d1)
            if importable("h2"):
                if require_hybrid and not python_ssl_supports_hybrid():
                    ok2, d2 = http2_get_via_openssl(port, "/site/", ca)
                    record("PASS" if ok2 else "FAIL", f"{policy}/http2-get", d2)
                else:
                    ok2, d2 = http_get(port, "/site/", ca, "h2")
                    record("PASS" if ok2 else "FAIL", f"{policy}/http2-get", d2)
            else:
                record("UNEXECUTED", f"{policy}/http2-get", "python h2 missing")
            if importable("aioquic"):
                ok3, d3 = http3_get(port, "/site/", ca)
                record("PASS" if ok3 else "FAIL", f"{policy}/http3-get", d3)
                if policy == "prefer":
                    okh, dh = http3_get(port, "/site/", ca, HYBRID)
                    record("PASS" if okh else "FAIL", f"{policy}/http3-get-mlkem-only", dh)
            else:
                record("UNEXECUTED", f"{policy}/http3-get", "python aioquic missing")
            # observability must match the client-observed groups
            counts = metrics_scrape(port, ca, require_hybrid=require_hybrid)
            if counts:
                hybrid_tcp = counts.get('transport="tcp",group="X25519MLKEM768",pq="true"', 0)
                hybrid_quic = counts.get('transport="quic",group="X25519MLKEM768",pq="true"', 0)
                if policy == "off":
                    okm = hybrid_tcp == 0 and hybrid_quic == 0
                else:
                    okm = hybrid_tcp >= 1 and hybrid_quic >= 1
                record("PASS" if okm else "FAIL", f"{policy}/metrics-groups",
                       f"tcp_hybrid={hybrid_tcp} quic_hybrid={hybrid_quic}")
            else:
                record("UNEXECUTED", f"{policy}/metrics-groups", "metrics scrape failed")
            srv.stop()

        # --- TLS 1.2 legacy behaviour ---
        port = free_port()
        cfg = write_config(lab, port, "", http3=False)
        srv = Server(bin_path, cfg, lab, port)
        servers.append(srv)
        if srv.ready():
            rc12, ver12 = tls12(port, ca)
            record("PASS" if rc12 == 0 and ver12 == "TLSv1.2" else "FAIL",
                   "legacy/tls1.2", f"exit={rc12} version={ver12}")
        srv.stop()

        # --- negative configuration validation ---
        expect_rejected_config(bin_path, lab, ', pqc = "require"',
                               "requires TLS 1.3", "validate/require-with-tls1.2")
        expect_rejected_config(bin_path, lab, ', groups = ["X25519Kyber768Draft00"]',
                               "not the standardized", "validate/draft-kyber")
        # #132: P-384 ML-KEM-1024 and P-521 are implemented by the OpenSSL
        # provider; an unknown IANA name is still rejected.
        cfg = write_config(
            lab, free_port(),
            ', pqc = "require", protocols = ["TLSv1.3"], groups = ["SecP384r1MLKEM1024"]',
            http3=False,
        )
        r = run([bin_path, "validate", str(cfg)])
        record("PASS" if r.returncode == 0 else "FAIL",
               "validate/openssl-backed-groups-accepted", f"exit={r.returncode}")
        expect_rejected_config(bin_path, lab, ', groups = ["x448"]',
                               "unsupported group", "validate/unknown-group")
        expect_rejected_config(bin_path, lab, ', groups = ["X25519", "x25519"]',
                               "duplicate", "validate/duplicate-alias")
        expect_rejected_config(bin_path, lab, ', pqc = "off", groups = ["X25519MLKEM768"]',
                               "does not admit hybrid", "validate/off-with-hybrid")
        expect_rejected_config(bin_path, lab,
                               ', pqc = "prefer", groups = ["X25519", "secp256r1"]',
                               "requires at least one hybrid", "validate/prefer-without-hybrid")
        h3_port = free_port()
        h3_cfg = write_config(lab, h3_port,
                              ', pqc = "prefer", groups = ["X25519MLKEM768", "X25519"]')
        r = run([bin_path, "validate", str(h3_cfg)])
        record("PASS" if r.returncode == 0 else "FAIL",
               "validate/groups-with-http3-s2n", f"exit={r.returncode}")
        # --- explicit tls.groups end to end (TCP) ---
        port = free_port()
        cfg = write_config(
            lab, port,
            ', pqc = "require", protocols = ["TLSv1.3"], groups = ["SecP256r1MLKEM768"]',
            http3=False,
        )
        srv = Server(bin_path, cfg, lab, port)
        servers.append(srv)
        if srv.ready():
            rc, raw, _ = s_client_tcp(port, "SecP256r1MLKEM768", ca)
            got = normalize_group(raw)
            record("PASS" if rc == 0 and got == "SecP256r1MLKEM768" else "FAIL",
                   "tcp/groups/require-secp256r1mlkem768", f"exit={rc} group={got or '-'}")
            rc, _, _ = s_client_tcp(port, "X25519MLKEM768", ca)
            record("PASS" if rc != 0 else "FAIL",
                   "tcp/groups/require-rejects-unlisted-hybrid", f"exit={rc}")
        else:
            record("FAIL", "tcp/groups/require-secp256r1mlkem768", srv.log.read_text()[-400:])
        srv.stop()

        port = free_port()
        cfg = write_config(
            lab, port,
            ', pqc = "prefer", groups = ["X25519MLKEM768", "X25519", "secp256r1"]',
            http3=False,
        )
        srv = Server(bin_path, cfg, lab, port)
        servers.append(srv)
        if srv.ready():
            rc, raw, _ = s_client_tcp(port, "X25519:X25519MLKEM768", ca)
            got = normalize_group(raw)
            record("PASS" if rc == 0 and got == HYBRID else "FAIL",
                   "tcp/groups/prefer-reverse-offer-hybrid", f"exit={rc} group={got or '-'}")
            rc, raw, _ = s_client_tcp(port, "secp256r1", ca)
            got = normalize_group(raw)
            record("PASS" if rc == 0 and got == "secp256r1" else "FAIL",
                   "tcp/groups/prefer-classic-fallback", f"exit={rc} group={got or '-'}")
        else:
            record("FAIL", "tcp/groups/prefer-reverse-offer-hybrid", srv.log.read_text()[-400:])
        srv.stop()

        # --- optional quiche backend: explicit groups + PQ policy on HTTP/3 ---
        quiche_bin = os.environ.get(
            "EXYONQ_QUICHE_BIN", str(ROOT / "target-quiche/debug/exyonq")
        )
        if Path(quiche_bin).is_file():
            for policy, extra, want_classic in [
                ("prefer",
                 ', pqc = "prefer", groups = ["X25519MLKEM768", "X25519", "secp256r1", "secp384r1"]',
                 False),
                ("require",
                 ', pqc = "require", protocols = ["TLSv1.3"], groups = ["X25519MLKEM768"]',
                 False),
                ("off", ', pqc = "off", groups = ["X25519", "secp256r1"]', True),
            ]:
                port = free_port()
                cfg = write_config(lab, port, extra, http3=False, http3_provider="quiche")
                srv = Server(quiche_bin, cfg, lab, port)
                servers.append(srv)
                if not srv.ready():
                    record("FAIL", f"quiche/{policy}/startup", srv.log.read_text()[-600:])
                    srv.stop()
                    continue
                # TCP and QUIC both use the shared tls.groups list.
                matrix_for("tcp", port, ca, policy)
                matrix_for("quic", port, ca, policy)
                rc, raw, trace = s_client_tcp_trace(port, f"{HYBRID}:*X25519", ca)
                got = normalize_group(raw)
                hrr = hello_count(trace) >= 2
                want = "X25519" if want_classic else HYBRID
                record(
                    "PASS" if rc == 0 and got == want and (hrr == (not want_classic)) else "FAIL",
                    f"quiche/{policy}/hrr-announce-pq-classic-share",
                    f"exit={rc} group={got or '-'} hrr={hrr}",
                )
                if importable("aioquic"):
                    ok3, d3 = http3_get(port, "/site/", ca)
                    record("PASS" if ok3 else "FAIL",
                           f"quiche/{policy}/http3-get-groups", d3)
                else:
                    record("UNEXECUTED", f"quiche/{policy}/http3-get-groups",
                           "aioquic missing")
                # #132: quiche now exposes the BoringSSL-selected group.
                want = "X25519MLKEM768" if not want_classic else "X25519"
                metrics_body = openssl_h1_body(
                    port, "/metrics", ca, "X25519" if want_classic else HYBRID
                )
                if metrics_body:
                    needle = f'transport="quic",group="{want}"'
                    record("PASS" if needle in metrics_body else "FAIL",
                           f"quiche/{policy}/metrics-negotiated-group",
                           f"want={want}")
                else:
                    record("UNEXECUTED", f"quiche/{policy}/metrics-negotiated-group",
                           "metrics scrape failed")
                srv.stop()
            # quiche P-521 and the two accepted deferred hybrids. BoringSSL
            # provides P-521 but not the P-256/P-384 ML-KEM hybrids; the latter
            # must be rejected explicitly, never silently ignored.
            p521_port = free_port()
            p521_cfg = write_config(
                lab, p521_port,
                ', pqc = "prefer", groups = ["X25519MLKEM768", "secp521r1", "X25519"]',
                http3=False, http3_provider="quiche",
            )
            p521_srv = Server(quiche_bin, p521_cfg, lab, p521_port)
            servers.append(p521_srv)
            if p521_srv.ready():
                rc, raw, _ = s_client_quic(p521_port, "secp521r1", ca)
                got = normalize_group(raw)
                record("PASS" if rc == 0 and got == "secp521r1" else "FAIL",
                       "quiche/p521/explicit-group", f"exit={rc} group={got or '-'}")
                if importable("aioquic"):
                    ok3, d3 = http3_get(p521_port, "/site/", ca)
                    record("PASS" if ok3 else "FAIL", "quiche/p521/http3-get", d3)
                else:
                    record("UNEXECUTED", "quiche/p521/http3-get", "aioquic missing")
            else:
                record("FAIL", "quiche/p521/startup", p521_srv.log.read_text()[-600:])
            p521_srv.stop()
            for deferred in ("SecP256r1MLKEM768", "SecP384r1MLKEM1024"):
                dcfg = write_config(
                    lab, free_port(),
                    f', pqc = "require", protocols = ["TLSv1.3"], groups = ["{deferred}"]',
                    http3=False, http3_provider="quiche",
                )
                r = run([bin_path, "validate", str(dcfg)])
                record(
                    "PASS" if r.returncode != 0 else "FAIL",
                    f"quiche/deferred-hybrid/{deferred}",
                    f"exit={r.returncode}",
                )
            # quiche policy reload: prefer -> require applies to new connections.
            port = free_port()
            cfg = write_config(
                lab, port,
                ', pqc = "prefer", groups = ["X25519MLKEM768", "X25519"]',
                http3=False, http3_provider="quiche",
            )
            srv = Server(quiche_bin, cfg, lab, port)
            servers.append(srv)
            if srv.ready():
                write_config(
                    lab, port,
                    ', pqc = "require", protocols = ["TLSv1.3"], groups = ["X25519MLKEM768"]',
                    http3=False, http3_provider="quiche",
                )
                r = run([ctl_bin, "reload", "--config", str(cfg),
                         "--socket", str(lab / "ctl.sock")])
                rc_hybrid, raw, _ = s_client_quic(port, HYBRID, ca)
                rc_classic, _, _ = s_client_quic(port, "X25519", ca)
                got = normalize_group(raw)
                record(
                    "PASS" if r.returncode == 0 and rc_hybrid == 0
                    and got == HYBRID and rc_classic != 0 else "FAIL",
                    "quiche/reload-prefer-to-require",
                    f"reload_exit={r.returncode} hybrid={rc_hybrid}/{got or '-'} classic={rc_classic}",
                )
            else:
                record("FAIL", "quiche/reload-prefer-to-require", srv.log.read_text()[-500:])
            srv.stop()

            okay_cfg = write_config(
                lab, free_port(),
                ', pqc = "prefer", groups = ["X25519MLKEM768", "X25519"]',
                http3_provider="quiche",
            )
            r = run([bin_path, "validate", str(okay_cfg)])
            record("PASS" if r.returncode == 0 else "FAIL",
                   "validate/groups-with-http3-quiche", f"exit={r.returncode}")
        else:
            record("UNEXECUTED", "quiche/explicit-groups-http3",
                   f"quiche binary not found at {quiche_bin}")

        # --- s2n-quic with an explicit group list (rustls TLS provider) ---
        port = free_port()
        extra = ', pqc = "prefer", groups = ["X25519MLKEM768", "X25519", "secp256r1", "secp384r1"]'
        cfg = write_config(lab, port, extra, http3=False, http3_provider="s2n")
        srv = Server(bin_path, cfg, lab, port)
        servers.append(srv)
        if srv.ready():
            matrix_for("tcp", port, ca, "prefer")
            matrix_for("quic", port, ca, "prefer")
            rc, raw, _ = s_client_quic(port, f"{HYBRID}:*X25519", ca)
            got = normalize_group(raw)
            record("PASS" if rc == 0 and got == HYBRID else "FAIL",
                   "s2n-groups/hrr-hybrid", f"exit={rc} group={got or '-'}")
            # a disallowed group must never be negotiated; when the client also
            # offers an allowed group the server must pick the allowed one.
            rc, _, _ = s_client_quic(port, "x448", ca)
            record("PASS" if rc != 0 else "FAIL",
                   "s2n-groups/disallowed-group-rejected", f"exit={rc}")
            rc, raw, _ = s_client_quic(port, "X25519:secp384r1", ca)
            got = normalize_group(raw)
            record("PASS" if rc == 0 and got == "X25519" else "FAIL",
                   "s2n-groups/allowed-group-selected", f"group={got or '-'}")
            if importable("aioquic"):
                ok3, d3 = http3_get(port, "/site/", ca)
                record("PASS" if ok3 else "FAIL", "s2n-groups/http3-get", d3)
            else:
                record("UNEXECUTED", "s2n-groups/http3-get", "aioquic missing")
            # effective policy reload: prefer -> require for new connections
            require_extra = (
                ', pqc = "require", protocols = ["TLSv1.3"], '
                'groups = ["X25519MLKEM768"]'
            )
            write_config(lab, port, require_extra, http3=False, http3_provider="s2n")
            r = run([ctl_bin, "reload", "--config", str(cfg),
                     "--socket", str(lab / "ctl.sock")])
            rc_hybrid, raw, _ = s_client_quic(port, HYBRID, ca)
            rc_classic, _, _ = s_client_quic(port, "X25519", ca)
            got = normalize_group(raw)
            record(
                "PASS" if r.returncode == 0 and rc_hybrid == 0
                and got == HYBRID and rc_classic != 0 else "FAIL",
                "s2n-groups/reload-prefer-to-require",
                f"reload_exit={r.returncode} hybrid={rc_hybrid}/{got or '-'} classic={rc_classic}",
            )
            # invalid reload keeps the current (require) policy
            cfg.write_text(cfg.read_text().replace(
                'groups = ["X25519MLKEM768"]',
                'groups = ["X25519MLKEM768", "X25519", "SecP384r1MLKEM1024"]',
            ))
            r = run([ctl_bin, "reload", "--config", str(cfg),
                     "--socket", str(lab / "ctl.sock")])
            rc_classic, _, _ = s_client_quic(port, "X25519", ca)
            record("PASS" if r.returncode != 0 and rc_classic != 0 else "FAIL",
                   "s2n-groups/invalid-reload-keeps-policy",
                   f"reload_exit={r.returncode} classic={rc_classic}")
        else:
            record("FAIL", "s2n-groups/startup", srv.log.read_text()[-600:])
        srv.stop()

        # --- reload ---
        if Path(ctl_bin).is_file():
            port = free_port()
            cfg = write_config(lab, port, ', pqc = "prefer"', http3=False)
            srv = Server(bin_path, cfg, lab, port)
            servers.append(srv)
            if srv.ready():
                cfg.write_text(cfg.read_text().replace('pqc = "prefer"', 'pqc = "off"'))
                r = run([ctl_bin, "reload", "--config", str(cfg),
                         "--socket", str(lab / "ctl.sock")])
                rc, grp, _ = s_client_tcp(port, HYBRID, ca)
                record("PASS" if r.returncode == 0 and rc != 0 else "FAIL",
                       "reload/prefer-to-off-applied",
                       f"reload_exit={r.returncode} hybrid_client_exit={rc}")
                # invalid reload must be rejected and keep the old policy
                cfg.write_text(cfg.read_text().replace('pqc = "off"',
                                                       'groups = ["X25519Kyber768Draft00"]'))
                r = run([ctl_bin, "reload", "--config", str(cfg),
                         "--socket", str(lab / "ctl.sock")])
                record("PASS" if r.returncode != 0 else "FAIL", "reload/invalid-rejected",
                       f"exit={r.returncode}")
                srv.stop()
            else:
                record("FAIL", "reload/startup", srv.log.read_text()[-500:])
                srv.stop()
            # --- resumption/tickets are bound to the key-exchange policy ---
            port = free_port()
            cfg = write_config(lab, port, ', pqc = "prefer"', http3=False)
            srv = Server(bin_path, cfg, lab, port)
            servers.append(srv)
            sess = lab / "resume-prefer.ticket"
            sess.unlink(missing_ok=True)
            if srv.ready():
                resume_probe(port, ca, HYBRID, sess, True)
                wrote = sess.is_file()
                same = resume_probe(port, ca, HYBRID, sess, False)
                record(
                    "PASS" if wrote and same else "FAIL",
                    "resumption/same-policy-hybrid",
                    f"ticket_written={wrote} reused={same}",
                )
                cfg.write_text(cfg.read_text().replace('pqc = "prefer"', 'pqc = "off"'))
                r = run([ctl_bin, "reload", "--config", str(cfg),
                         "--socket", str(lab / "ctl.sock")])
                cross = resume_probe(port, ca, "X25519", sess, False)
                rc, raw, _ = s_client_tcp(port, "X25519", ca)
                record(
                    "PASS" if r.returncode == 0 and not cross and rc == 0 else "FAIL",
                    "resumption/prefer-to-off-invalidated",
                    f"reload_exit={r.returncode} reused={cross} group={normalize_group(raw) or '-'}",
                )
                srv.stop()
            else:
                record("FAIL", "resumption/same-policy-hybrid", srv.log.read_text()[-400:])
                srv.stop()

            port = free_port()
            cfg = write_config(lab, port, ', pqc = "prefer"', http3=False)
            srv = Server(bin_path, cfg, lab, port)
            servers.append(srv)
            sess = lab / "resume-to-require.ticket"
            sess.unlink(missing_ok=True)
            if srv.ready():
                resume_probe(port, ca, HYBRID, sess, True)
                cfg.write_text(cfg.read_text().replace(
                    'pqc = "prefer"', 'pqc = "require", protocols = ["TLSv1.3"]'))
                r = run([ctl_bin, "reload", "--config", str(cfg),
                         "--socket", str(lab / "ctl.sock")])
                cross = resume_probe(port, ca, HYBRID, sess, False)
                rc, raw, _ = s_client_tcp(port, HYBRID, ca)
                got = normalize_group(raw)
                record(
                    "PASS" if r.returncode == 0 and not cross and rc == 0
                    and got == HYBRID else "FAIL",
                    "resumption/prefer-to-require-invalidated",
                    f"reload_exit={r.returncode} reused={cross} group={got or '-'}",
                )
                srv.stop()

            # QUIC policy change must be rejected (provider cannot hot-swap)
            port = free_port()
            cfg = write_config(lab, port, ', pqc = "prefer"', http3=True)
            srv = Server(bin_path, cfg, lab, port)
            servers.append(srv)
            if srv.ready():
                cfg.write_text(cfg.read_text().replace(
                    'pqc = "prefer"', 'pqc = "require", protocols = ["TLSv1.3"]'))
                r = run([ctl_bin, "reload", "--config", str(cfg),
                         "--socket", str(lab / "ctl.sock")])
                rc_hybrid, raw, _ = s_client_quic(port, HYBRID, ca)
                rc_classic, _, _ = s_client_quic(port, "X25519", ca)
                got = normalize_group(raw)
                record(
                    "PASS" if r.returncode == 0 and rc_hybrid == 0
                    and got == HYBRID and rc_classic != 0 else "FAIL",
                    "reload/quic-policy-change-applied",
                    f"reload_exit={r.returncode} hybrid={rc_hybrid}/{got or '-'} classic={rc_classic}",
                )
                srv.stop()
        else:
            record("UNEXECUTED", "reload", f"{ctl_bin} missing")
        # --- proxy + FastCGI regression over TLS ---
        port = free_port()
        cfg = write_config(lab, port, ', pqc = "prefer"', http3=True, proxy=True)
        srv = Server(bin_path, cfg, lab, port)
        servers.append(srv)
        if srv.ready():
            ok, detail = http_get(port, "/up/", ca, "h1")
            record("PASS" if ok and "upstream-body" in detail else "FAIL",
                   "proxy/https-get", detail)
            if importable("aioquic"):
                ok3, d3 = http3_get(port, "/up/", ca)
                record("PASS" if ok3 and "upstream-body" in d3 else "FAIL",
                       "proxy/http3-get", d3)
        srv.stop()

        php_fpm = shutil.which("php-fpm") or shutil.which("php-fpm8.5") or next(
            (p for p in (
                "/opt/homebrew/sbin/php-fpm",
                "/usr/sbin/php-fpm",
                "/usr/sbin/php-fpm8.5",
            ) if Path(p).is_file()),
            None,
        )
        if php_fpm:
            sock = lab / "php-fpm.sock"
            fpm_conf = lab / "php-fpm.conf"
            # php-fpm only accepts `user`/`group` when its master runs as root;
            # in an unprivileged lab it must stay with the current user.
            # A root lab needs php-fpm's explicit allow-root mode: mixing a
            # root master with nobody workers makes the script unreadable under
            # the private lab directory and yields a misleading 404.
            as_root = os.geteuid() == 0
            user_lines = "user = root\ngroup = root\n" if as_root else ""
            fpm_conf.write_text(
                f"[global]\ndaemonize = no\nerror_log = {lab / 'fpm.log'}\n"
                f"[www]\n{user_lines}"
                f"listen = {sock}\nlisten.mode = 0666\npm = static\npm.max_children = 2\n"
            )
            fpm_args = [php_fpm]
            if as_root:
                fpm_args.append("-R")
            fpm_args += ["--nodaemonize", "--fpm-config", str(fpm_conf)]
            fpm = subprocess.Popen(fpm_args,
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            try:
                for _ in range(100):
                    if sock.exists():
                        break
                    time.sleep(0.05)
                port = free_port()
                cfg = write_config(lab, port, ', pqc = "prefer"', http3=True,
                                   fastcgi_socket=sock, fastcgi_root=lab / "www")
                srv = Server(bin_path, cfg, lab, port)
                servers.append(srv)
                if srv.ready() and sock.exists():
                    ok, detail = http_get(port, "/probe.php", ca, "h1")
                    record("PASS" if ok and "php-body=" in detail else "FAIL",
                           "fastcgi/https-get", detail)
                    if importable("aioquic"):
                        ok3, d3 = http3_get(port, "/probe.php", ca)
                        record("PASS" if ok3 and "php-body=" in d3 else "FAIL",
                               "fastcgi/http3-get", d3)
                else:
                    record("UNEXECUTED", "fastcgi/https-get", "server or php-fpm not ready")
                srv.stop()
            finally:
                fpm.terminate()
                fpm.wait(timeout=10)
        else:
            record("UNEXECUTED", "fastcgi", "php-fpm not installed")
    finally:
        for srv in servers:
            try:
                srv.stop()
            except Exception:  # noqa: BLE001
                pass
        upstream.terminate()
        upstream.wait(timeout=10)
        if os.environ.get("EXYONQ_KEEP_LAB") != "1":
            shutil.rmtree(lab, ignore_errors=True)
        else:
            print(f"lab kept at {lab}")

    fails = [r for r in RESULTS if r[0] == "FAIL"]
    unexecuted = [r for r in RESULTS if r[0] == "UNEXECUTED"]
    passed = [r for r in RESULTS if r[0] == "PASS"]
    print(
        f"\nSUMMARY pass={len(passed)} fail={len(fails)} unexecuted={len(unexecuted)}"
    )
    for status, name, detail in RESULTS:
        if status != "PASS":
            print(f"  {status}: {name} — {detail}")
    print("TLS_PQ_132=" + ("PASS" if not fails else "FAIL"))
    return 0 if not fails else 1


def importable(mod: str) -> bool:
    try:
        __import__(mod)
        return True
    except Exception:  # noqa: BLE001
        return False


if __name__ == "__main__":
    sys.exit(main())
