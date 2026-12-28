#!/usr/bin/env python3
"""W2-04 E2E: safe live reload of eq-agent client identity through
`identity install --replace`, runtime validation, in-flight requests, timeouts,
clean stop and lab CRL revocation.

Real components: native eq-agent, OpenSSL lab CAs/CRL, independent nginx with
HTTP/2 mTLS and a separate HTTP/1.1 mTLS listener for established-session
observation. No EQpanel, mock or simulated server. Server trust CA and
client-identity CA are deliberately distinct.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import shutil
import signal
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
AGENT = Path(os.environ.get("EQ_AGENT_BIN", str(ROOT / "target/debug/eq-agent")))
NGINX = Path(os.environ.get("EQ_AGENT_NGINX_BIN", shutil.which("nginx") or "/usr/sbin/nginx"))
TOKEN = "local-admin-token-reload-must-not-leak"
SLOW_SIZE = 12288  # 12 KiB at limit_rate 8k = ~1.5 s
CHECKS: list[tuple[str, bool]] = []


def check(name: str, ok: bool, detail: str = "") -> None:
    CHECKS.append((name, ok))
    print(f"{'PASS' if ok else 'FAIL'} {name}" + (f" ({detail})" if detail else ""), flush=True)


def run(args: list[str], cwd: Path | None = None, timeout: int = 40) -> tuple[int, str, str]:
    proc = subprocess.run(args, cwd=str(cwd) if cwd else None, capture_output=True, text=True, timeout=timeout)
    return proc.returncode, proc.stdout, proc.stderr


def openssl(args: list[str], cwd: Path) -> str:
    rc, out, err = run(["openssl", *args], cwd=cwd, timeout=30)
    if rc != 0:
        raise RuntimeError(f"openssl {args[0]} failed rc={rc}: {err[-300:]}")
    return out


def mode(path: Path) -> int:
    return stat.S_IMODE(os.stat(path).st_mode)


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def pem_der_sha256(path: Path) -> str:
    lines = [line.strip() for line in path.read_text().splitlines() if not line.startswith("-----")]
    return hashlib.sha256(base64.b64decode("".join(lines))).hexdigest()


def openssl_verify(ca: Path, cert: Path, purpose: str = "sslclient") -> bool:
    rc, _, _ = run(["openssl", "verify", "-CAfile", str(ca), "-purpose", purpose, str(cert)], timeout=20)
    return rc == 0


def free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def serial_of(cert: Path) -> str:
    out = run(["openssl", "x509", "-in", str(cert), "-noout", "-serial"])[1]
    match = re.search(r"serial=([0-9A-Fa-f]+)", out)
    if not match:
        raise RuntimeError("cannot read certificate serial")
    return match.group(1).upper()


def serial_norm(value: str) -> int:
    cleaned = value.strip().strip('"').upper()
    if not cleaned or not re.fullmatch(r"[0-9A-F]+", cleaned):
        return -1
    return int(cleaned, 16)


def nginx_version() -> tuple[int, int, int]:
    rc, out, err = run([str(NGINX), "-v"])
    match = re.search(r"nginx/(\d+)\.(\d+)\.(\d+)", out + err)
    if rc != 0 or match is None:
        raise RuntimeError("cannot determine nginx version")
    return int(match.group(1)), int(match.group(2)), int(match.group(3))


class Lab:
    def __init__(self, root: Path):
        self.root = root
        self.pki = root / "pki"
        self.server_ca = self.pki / "server-ca"
        self.client_ca = self.pki / "client-ca"
        self.identity = root / "identity"
        self.token = root / "local-admin.token"
        self.www = root / "www"
        self.nginx_root = root / "nginx"
        self.h2_port = free_port()
        self.h1_port = free_port()
        self.proc: subprocess.Popen | None = None
        self.access_log = self.nginx_root / "access.log"
        self.error_log = self.nginx_root / "error.log"
        self.server_ca_crt = self.pki / "server-ca.crt"
        self.client_ca_crt = self.pki / "client-ca.crt"
        self.agent_key = self.identity / "agent.key"
        self.agent_csr = self.identity / "agent.csr"

    def setup(self) -> None:
        for path in (self.pki, self.server_ca, self.client_ca, self.client_ca / "newcerts", self.identity, self.www, self.nginx_root):
            path.mkdir(mode=0o700, parents=True, exist_ok=True)
        for sub in ("client_body", "proxy", "fastcgi", "uwsgi", "scgi"):
            (self.nginx_root / sub).mkdir()
        (self.client_ca / "index.txt").write_text("")
        (self.client_ca / "serial").write_text("1000\n")
        (self.client_ca / "crlnumber").write_text("1000\n")
        (self.client_ca / "ca.cnf").write_text(
            "[ ca ]\ndefault_ca = CA_default\n"
            "[ CA_default ]\n"
            f"dir = {self.client_ca}\n"
            "database = $dir/index.txt\nnew_certs_dir = $dir/newcerts\n"
            "certificate = $dir/ca.crt\nprivate_key = $dir/ca.key\n"
            "serial = $dir/serial\ncrlnumber = $dir/crlnumber\n"
            "default_md = sha256\ndefault_days = 2\ndefault_crl_days = 2\n"
            "policy = policy_any\nunique_subject = no\ncopy_extensions = none\n"
            "[ policy_any ]\ncommonName = supplied\n"
            "[ client_ext ]\nbasicConstraints = CA:FALSE\nkeyUsage = critical,digitalSignature\n"
            "extendedKeyUsage = clientAuth\n"
            "[ serverauth_ext ]\nbasicConstraints = CA:FALSE\nkeyUsage = critical,digitalSignature\n"
            "extendedKeyUsage = serverAuth\n"
            "[ crl_ext ]\nauthorityKeyIdentifier=keyid:always\n"
        )
        # Server CA (only for remote server identity).
        (self.pki / "server.ext").write_text(
            "subjectAltName=DNS:localhost\nbasicConstraints=CA:FALSE\n"
            "keyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n"
        )
        (self.pki / "client.ext").write_text(
            "basicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=clientAuth\n"
        )
        openssl([
            "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
            "-keyout", "server-ca.key", "-out", "server-ca.crt", "-subj", "/CN=reload-server-ca",
            "-days", "3", "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign", "-addext", "subjectKeyIdentifier=hash",
        ], self.pki)
        openssl(["req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout", "server.key", "-out", "server.csr", "-subj", "/CN=localhost"], self.pki)
        openssl([
            "x509", "-req", "-in", "server.csr", "-CA", "server-ca.crt", "-CAkey", "server-ca.key",
            "-CAcreateserial", "-out", "server.crt", "-days", "2", "-sha256", "-extfile", "server.ext",
        ], self.pki)
        # Client-identity CA with CRL database; distinct from server CA.
        openssl([
            "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
            "-keyout", str(self.client_ca / "ca.key"), "-out", str(self.client_ca / "ca.crt"),
            "-subj", "/CN=reload-client-ca", "-days", "3",
            "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign",
            "-addext", "subjectKeyIdentifier=hash",
        ], self.root)
        shutil.copy2(self.client_ca / "ca.crt", self.pki / "client-ca.crt")
        for key in list(self.pki.glob("*.key")) + list(self.client_ca.glob("*.key")):
            os.chmod(key, 0o600)
        for crt in list(self.pki.glob("*.crt")) + list(self.client_ca.glob("*.crt")):
            os.chmod(crt, 0o644)
        self.gencrl()
        (self.www / "slow").write_bytes(b"S" * SLOW_SIZE)
        self.token.write_text(TOKEN + "\n")
        os.chmod(self.token, 0o600)
        rc, data, out, err = agent_cli(self.identity, ["--identity-dir", str(self.identity), "identity", "init", "--common-name", "w2-reload-agent"])
        if rc != 0:
            raise RuntimeError(f"identity init failed rc={rc}")

    def sign_client(self, csr: Path, out: Path, ext: str = "client_ext", extra: list[str] | None = None) -> Path:
        args = [
            "ca", "-batch", "-config", str(self.client_ca / "ca.cnf"), "-in", str(csr),
            "-out", str(out), "-extensions", ext, "-notext",
        ] + (extra or ["-days", "2"])
        openssl(args, self.root)
        return out

    def gencrl(self) -> None:
        tmp = self.client_ca / "crl.new.pem"
        openssl(["ca", "-batch", "-config", str(self.client_ca / "ca.cnf"), "-gencrl", "-out", str(tmp)], self.root)
        os.replace(tmp, self.client_ca / "crl.pem")
        os.chmod(self.client_ca / "crl.pem", 0o644)

    def revoke(self, cert: Path) -> None:
        openssl(["ca", "-batch", "-config", str(self.client_ca / "ca.cnf"), "-revoke", str(cert)], self.root)

    def write_nginx_config(self) -> None:
        version = nginx_version()
        modern = version >= (1, 25, 1)
        h2_listen = f"listen 127.0.0.1:{self.h2_port} ssl;" if modern else f"listen 127.0.0.1:{self.h2_port} ssl http2;"
        h2_directive = "        http2 on;\n" if modern else ""
        self.conf = self.nginx_root / "nginx.conf"
        self.conf.write_text(
            "daemon off;\nmaster_process on;\n"
            f"pid {self.nginx_root / 'nginx.pid'};\nerror_log {self.error_log} warn;\n"
            "events { worker_connections 128; }\n"
            "http {\n"
            "    log_format reload 'remote=$remote_addr uri=$request_uri status=$status proto=$server_protocol "
            "token=\"$http_x_exyonq_server_token\" auth=\"$http_authorization\" verify=$ssl_client_verify serial=$ssl_client_serial';\n"
            f"    access_log {self.access_log} reload;\n"
            f"    client_body_temp_path {self.nginx_root / 'client_body'};\n"
            f"    proxy_temp_path {self.nginx_root / 'proxy'};\n"
            f"    fastcgi_temp_path {self.nginx_root / 'fastcgi'};\n"
            f"    uwsgi_temp_path {self.nginx_root / 'uwsgi'};\n"
            f"    scgi_temp_path {self.nginx_root / 'scgi'};\n"
            "    server {\n"
            f"        {h2_listen}\n{h2_directive}"
            "        server_name localhost;\n"
            f"        ssl_certificate {self.pki / 'server.crt'};\n"
            f"        ssl_certificate_key {self.pki / 'server.key'};\n"
            "        ssl_protocols TLSv1.2 TLSv1.3;\n"
            f"        ssl_client_certificate {self.client_ca_crt};\n"
            "        ssl_verify_client on;\n        ssl_verify_depth 2;\n"
            f"        ssl_crl {self.client_ca / 'crl.pem'};\n"
            "        location = / { default_type text/plain; return 200 \"reload-ok\"; }\n"
            f"        location = /slow {{ root {self.www}; try_files /slow =404; limit_rate 8k; default_type application/octet-stream; }}\n"
            "    }\n"
            "    server {\n"
            f"        listen 127.0.0.1:{self.h1_port} ssl;\n"
            "        server_name localhost;\n"
            f"        ssl_certificate {self.pki / 'server.crt'};\n"
            f"        ssl_certificate_key {self.pki / 'server.key'};\n"
            "        ssl_protocols TLSv1.2 TLSv1.3;\n"
            f"        ssl_client_certificate {self.client_ca_crt};\n"
            "        ssl_verify_client on;\n        ssl_verify_depth 2;\n"
            f"        ssl_crl {self.client_ca / 'crl.pem'};\n"
            "        location = /slow { root " + str(self.www) + "; try_files /slow =404; limit_rate 8k; default_type application/octet-stream; }\n"
            "        location / { default_type text/plain; return 200 \"reload-h1-ok\"; }\n"
            "    }\n}\n"
        )

    def start_nginx(self, fresh: bool = False) -> None:
        if fresh:
            self.write_nginx_config()
        probe = run([str(NGINX), "-t", "-p", str(self.nginx_root), "-c", str(self.conf)])
        if probe[0] != 0:
            raise RuntimeError("nginx config test failed: " + probe[2][-400:])
        self.proc = subprocess.Popen(
            [str(NGINX), "-p", str(self.nginx_root), "-c", str(self.conf)],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, start_new_session=True,
        )
        deadline = time.time() + 10
        while time.time() < deadline:
            if self.proc.poll() is not None:
                raise RuntimeError("nginx exited early: " + (self.error_log.read_text()[-300:] if self.error_log.exists() else ""))
            if tcp_open(self.h2_port) and tcp_open(self.h1_port):
                time.sleep(0.2)
                return
            time.sleep(0.05)
        raise RuntimeError("nginx did not listen")

    def stop_nginx(self) -> None:
        if self.proc is None:
            return
        if self.proc.poll() is None:
            try:
                os.killpg(os.getpgid(self.proc.pid), signal.SIGTERM)
            except ProcessLookupError:
                pass
            try:
                self.proc.wait(8)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(os.getpgid(self.proc.pid), signal.SIGKILL)
                except ProcessLookupError:
                    pass
                self.proc.wait(5)
        self.proc = None

    def reload_nginx(self) -> None:
        if self.proc is None or self.proc.poll() is not None:
            raise RuntimeError("nginx not running for reload")
        os.kill(self.proc.pid, signal.SIGHUP)
        time.sleep(0.7)

    def log_lines(self) -> list[str]:
        return self.access_log.read_text().splitlines() if self.access_log.exists() else []

    def parse_line(self, line: str) -> dict:
        fields = dict(re.findall(r'(\w+)=(".*?"|\S+)', line))
        return fields

    def wait_request(self, serial: str, uri: str = "/", timeout: float = 6, after: int = 0) -> dict | None:
        want = serial_norm(serial)
        deadline = time.time() + timeout
        while time.time() < deadline:
            lines = self.log_lines()[after:]
            for line in lines:
                fields = self.parse_line(line)
                if fields.get("uri") == uri and serial_norm(fields.get("serial", "")) == want:
                    return fields
            time.sleep(0.1)
        return None


def tcp_open(port: int) -> bool:
    with socket.socket() as probe:
        probe.settimeout(0.3)
        return probe.connect_ex(("127.0.0.1", port)) == 0


def agent_cli(identity: Path | None, args: list[str], timeout: int = 40) -> tuple[int, dict, str, str]:
    proc = subprocess.run([str(AGENT), "--format", "json", *args], capture_output=True, text=True, timeout=timeout)
    data: dict = {}
    for line in reversed(proc.stdout.strip().splitlines()):
        try:
            parsed = json.loads(line)
            if isinstance(parsed, dict):
                data = parsed
                break
        except json.JSONDecodeError:
            continue
    return proc.returncode, data, proc.stdout, proc.stderr


def agent_install(identity: Path, cert: Path, ca: Path, replace: bool = True) -> tuple[int, dict, str, str]:
    args = ["--identity-dir", str(identity), "identity", "install", "--cert-file", str(cert), "--ca-file", str(ca)]
    if replace:
        args.append("--replace")
    return agent_cli(identity, args)


def install_path(identity: Path, name: str) -> Path:
    return identity / name


class Watch:
    def __init__(self, lab: Lab, path: str = "/", timeout_ms: int = 5000, interval_ms: int = 150, label: str = "watch"):
        args = [
            str(AGENT), "--format", "json",
            "--remote-url", f"https://localhost:{lab.h2_port}{path}",
            "--remote-ca-file", str(lab.server_ca_crt),
            "--remote-client-ca-file", str(lab.client_ca_crt),
            "--remote-identity-dir", str(lab.identity),
            "--token-file", str(lab.token),
            "--socket", str(lab.root / "unused-local.sock"),
            "--remote-timeout-ms", str(timeout_ms),
            "--remote-connect-timeout-ms", "1000",
            "remote-watch", "--interval-ms", str(interval_ms),
            "--backoff-base-ms", "100", "--backoff-max-ms", "400",
        ]
        self.label = label
        self.raw = ""
        self.events: list[dict] = []
        self.stderr = ""
        self.lock = threading.Lock()
        self.cond = threading.Condition(self.lock)
        self.proc = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, bufsize=1, start_new_session=True)
        self._t_out = threading.Thread(target=self._read_stdout, daemon=True)
        self._t_err = threading.Thread(target=self._read_stderr, daemon=True)
        self._t_out.start()
        self._t_err.start()

    def _read_stdout(self) -> None:
        assert self.proc.stdout is not None
        for line in self.proc.stdout:
            line = line.rstrip("\n")
            self.raw += line + "\n"
            try:
                data = json.loads(line)
            except json.JSONDecodeError:
                data = {"_non_json": line}
            if isinstance(data, dict):
                with self.cond:
                    self.events.append(data)
                    self.cond.notify_all()

    def _read_stderr(self) -> None:
        assert self.proc.stderr is not None
        self.stderr = self.proc.stderr.read()

    def _summary(self) -> str:
        out = []
        for e in self.events:
            out.append({
                "event": e.get("event"), "state": e.get("state"), "ok": e.get("ok"),
                "cert": (e.get("client_certificate_sha256") or "")[:12], "prev": (e.get("previous_client_certificate_sha256") or "")[:12],
                "pstate": e.get("previous_connection_state"), "cstate": e.get("connection_state"),
                "err": (e.get("error") or {}).get("kind"),
            })
        return str(out)

    def wait_event(self, predicate, timeout: float, label: str, start: int = 0) -> dict | None:
        deadline = time.time() + timeout
        with self.cond:
            while True:
                for event in self.events[start:]:
                    if predicate(event):
                        return event
                remaining = deadline - time.time()
                if remaining <= 0:
                    return None
                self.cond.wait(min(remaining, 0.5))

    def count(self, predicate) -> int:
        with self.lock:
            return sum(1 for e in self.events if predicate(e))

    def stop(self, timeout: float = 8) -> int:
        if self.proc.poll() is None:
            try:
                os.killpg(os.getpgid(self.proc.pid), signal.SIGTERM)
            except ProcessLookupError:
                pass
            try:
                self.proc.wait(timeout)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(os.getpgid(self.proc.pid), signal.SIGKILL)
                except ProcessLookupError:
                    pass
                self.proc.wait(5)
        self._t_out.join(2)
        self._t_err.join(2)
        return self.proc.returncode

    def doc(self) -> str:
        return self.raw + "\n" + self.stderr


def make_h1_handshake(lab: Lab, cert: Path, key: Path) -> tuple[bool, str, ssl.SSLSocket | None]:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.load_verify_locations(cafile=str(lab.server_ca_crt))
    ctx.load_cert_chain(certfile=str(cert), keyfile=str(key))
    sock = socket.create_connection(("127.0.0.1", lab.h1_port), timeout=5)
    try:
        tls = ctx.wrap_socket(sock, server_hostname="localhost")
        return True, "ok", tls
    except ssl.SSLError as exc:
        sock.close()
        return False, type(exc).__name__, None


def wait_server_rejects_cert(lab: Lab, cert: Path, key: Path, timeout: float = 6) -> bool:
    """Nginx TLS 1.3 may report a client-cert failure as HTTP 400 after the TLS
    handshake (verify=FAILED:certificate) instead of a TLS alert. Treat a server
    response other than the authenticated 200 as rejection, and also accept a
    TLS handshake alert as rejection."""
    deadline = time.time() + timeout
    while time.time() < deadline:
        ok, _detail, tls = make_h1_handshake(lab, cert, key)
        if tls is None:
            return True
        try:
            status, _body = request_on_established(tls, close=True)
            if status != 200:
                return True
        except (ssl.SSLError, OSError):
            return True
        finally:
            try:
                tls.close()
            except OSError:
                pass
        time.sleep(0.2)
    return False


def server_accepts_cert(lab: Lab, cert: Path, key: Path) -> bool:
    ok, _detail, tls = make_h1_handshake(lab, cert, key)
    if tls is None:
        return False
    try:
        status, body = request_on_established(tls, close=True)
        return status == 200 and body == b"reload-h1-ok"
    except (ssl.SSLError, OSError):
        return False
    finally:
        try:
            tls.close()
        except OSError:
            pass


def read_http_response(tls: ssl.SSLSocket, timeout: float = 4) -> tuple[int, bytes]:
    tls.settimeout(timeout)
    data = b""
    while b"\r\n\r\n" not in data:
        chunk = tls.recv(4096)
        if not chunk:
            return 0, data
        data += chunk
    head, rest = data.split(b"\r\n\r\n", 1)
    match = re.search(rb"HTTP/1\.[01] (\d{3})", head)
    status = int(match.group(1)) if match else 0
    length = 0
    for line in head.split(b"\r\n")[1:]:
        if line.lower().startswith(b"content-length:"):
            length = int(line.split(b":", 1)[1].strip())
    body = rest
    while len(body) < length:
        chunk = tls.recv(4096)
        if not chunk:
            break
        body += chunk
    return status, body[:length]


def request_on_established(tls: ssl.SSLSocket, close: bool = False) -> tuple[int, bytes]:
    tls.sendall(
        b"GET / HTTP/1.1\r\nHost: localhost\r\n" + (b"Connection: close\r\n" if close else b"Connection: keep-alive\r\n") + b"\r\n"
    )
    return read_http_response(tls, timeout=4)


def main() -> int:
    if not (AGENT.exists() and Path(NGINX).exists()):
        print("W2_RELOAD_E2E=BLOCKED missing eq-agent/nginx")
        return 2
    root = Path(tempfile.mkdtemp(prefix="w2-reload-", dir="/tmp"))
    lab = Lab(root)
    watches: list[Watch] = []
    established: ssl.SSLSocket | None = None
    try:
        lab.setup()
        certs: dict[str, Path] = {}
        for name in ("A", "B", "C", "D"):
            certs[name] = lab.sign_client(lab.agent_csr, root / f"{name}.crt")
        certs["expired"] = lab.sign_client(lab.agent_csr, root / "expired.crt", extra=["-startdate", "20200101000000Z", "-enddate", "20200102000000Z"])
        certs["serveronly"] = lab.sign_client(lab.agent_csr, root / "serveronly.crt", ext="serverauth_ext")
        # Rogue CA signs the same CSR (untrusted client CA).
        openssl(["x509", "-req", "-in", str(lab.agent_csr), "-CA", str(lab.pki / "server-ca.crt"),
                 "-CAkey", str(lab.pki / "server-ca.key"), "-CAcreateserial", "-out", str(root / "untrusted.crt"),
                 "-days", "2", "-sha256", "-extfile", str(lab.pki / "client.ext")], root)
        certs["untrusted"] = root / "untrusted.crt"
        # CA marked CA=true but without keyCertSign; consolidated verifier rejects.
        bad_ca_key = root / "bad-ca.key"
        openssl(["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
                 "-keyout", str(bad_ca_key), "-out", str(root / "bad-ca.crt"), "-subj", "/CN=bad-ca-no-keycertsign",
                 "-days", "2", "-addext", "basicConstraints=critical,CA:TRUE",
                 "-addext", "keyUsage=critical,digitalSignature"], root)
        os.chmod(bad_ca_key, 0o600)
        certs["badca"] = root / "badca.crt"
        openssl(["x509", "-req", "-in", str(lab.agent_csr), "-CA", str(root / "bad-ca.crt"), "-CAkey", str(bad_ca_key),
                 "-CAcreateserial", "-out", str(certs["badca"]), "-days", "2", "-sha256",
                 "-extfile", str(lab.pki / "client.ext")], root)
        # Different local key signed by the valid client CA (cert does not match agent key).
        openssl(["req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout", str(root / "other.key"),
                 "-out", str(root / "other.csr"), "-subj", "/CN=other-agent"], root)
        certs["mismatch"] = lab.sign_client(root / "other.csr", root / "mismatch.crt")
        os.chmod(root / "other.key", 0o600)
        old_serial = {name: serial_of(certs[name]) for name in ("A", "B", "C", "D", "expired", "serveronly", "untrusted", "badca", "mismatch")}
        sha = {name: pem_der_sha256(certs[name]) for name in certs}

        rc, data, out, err = agent_install(lab.identity, certs["A"], lab.client_ca_crt, replace=False)
        check("install A succeeds", rc == 0 and data.get("ok") is True, f"rc={rc}")
        sha_key = sha256_file(lab.agent_key)
        key_bytes = lab.agent_key.read_bytes()
        check("identity key mode 0600 and cert A mode 0644", mode(lab.agent_key) == 0o600 and mode(lab.identity / "agent.crt") == 0o644)

        # Consolidated verifier contrast on candidate profile.
        expected_ossl = {"A": True, "B": True, "C": True, "D": True, "expired": False, "untrusted": False, "serveronly": False, "badca": False}
        for name, expected in expected_ossl.items():
            verify_ca = (root / "bad-ca.crt") if name == "badca" else lab.client_ca_crt
            got = openssl_verify(verify_ca, certs[name], "sslclient")
            check(f"openssl verify sslclient {name} matches profile ({'accept' if expected else 'reject'})", got == expected, f"openssl={got}")
        check("openssl verify accepts mismatch cert (key match is agent-specific)", openssl_verify(lab.client_ca_crt, certs["mismatch"], "sslclient"))

        lab.start_nginx(fresh=True)
        base_url = f"https://localhost:{lab.h2_port}/"
        common = ["--remote-url", base_url, "--remote-ca-file", str(lab.server_ca_crt)]
        # Distinct CA checks: server CA is for server trust only; client CA only for local identity.
        rc, data, out, err = agent_cli(lab.identity, [*common, "--remote-client-ca-file", str(lab.client_ca_crt), "--remote-identity-dir", str(lab.identity), "--token-file", str(lab.token), "--socket", str(root / "unused.sock"), "remote"])
        check("one-shot mTLS with distinct server/client CAs succeeds", rc == 0 and data.get("ok") is True and data.get("remote", {}).get("http_version") == "HTTP/2.0", f"rc={rc}")
        rc, data, out, err = agent_cli(lab.identity, ["--remote-url", base_url, "--remote-ca-file", str(lab.client_ca_crt), "--remote-client-ca-file", str(lab.client_ca_crt), "--remote-identity-dir", str(lab.identity), "--token-file", str(lab.token), "--socket", str(root / "unused.sock"), "remote"])
        check("client CA is not accepted as server trust CA", rc == 5 and data.get("error", {}).get("kind") == "tls", f"rc={rc} kind={data.get('error', {}).get('kind')}")
        rc, data, out, err = agent_cli(lab.identity, ["--remote-url", base_url, "--remote-ca-file", str(lab.server_ca_crt), "--remote-client-ca-file", str(lab.server_ca_crt), "--remote-identity-dir", str(lab.identity), "--token-file", str(lab.token), "--socket", str(root / "unused.sock"), "remote"])
        check("server trust CA is not accepted to validate client identity", rc == 2 and data.get("error", {}).get("kind") == "identity" and "not signed by the provided CA" in data.get("error", {}).get("message", ""), f"rc={rc} kind={data.get('error', {}).get('kind')}")
        rc, data, out, err = agent_cli(lab.identity, [*common, "--remote-identity-dir", str(lab.identity), "--token-file", str(lab.token), "--socket", str(root / "unused.sock"), "remote"])
        check("identity-dir without client CA rejected as incomplete", rc == 2 and data.get("error", {}).get("kind") == "config" and "remote-client-ca-file" in data.get("error", {}).get("message", ""), f"rc={rc}")

        # Main watch: A online -> install B -> new connection uses B (server-observed serial).
        main_watch = Watch(lab, "/", 5000, 150, "main")
        watches.append(main_watch)
        ev = main_watch.wait_event(lambda e: e.get("state") == "online", 10, "initial online")
        check("watch online with certificate A", ev is not None and ev.get("client_certificate_sha256") == sha["A"], main_watch._summary()[:160] if ev is None else "")
        line_a = lab.wait_request(old_serial["A"], "/", 5, after=0)
        check("nginx observes client certificate A on HTTP/2", line_a is not None and line_a.get("proto") == "HTTP/2.0" and line_a.get("status") == "200" and line_a.get("verify") == "SUCCESS", str(line_a))
        log_after_a = len(lab.log_lines())
        pid_main = main_watch.proc.pid
        rc, data, out, err = agent_install(lab.identity, certs["B"], lab.client_ca_crt, replace=True)
        check("install B for same local key succeeds", rc == 0 and data.get("ok") is True and data.get("replaced") is True and pem_der_sha256(lab.identity / "agent.crt") == sha["B"], f"rc={rc}")
        check("install B leaves private key unchanged", sha256_file(lab.agent_key) == sha_key)
        ev = main_watch.wait_event(lambda e: e.get("event") == "identity_reloaded" and e.get("client_certificate_sha256") == sha["B"], 8, "reload B")
        check("watch emits identity_reloaded with new cert B", ev is not None, main_watch._summary()[:200] if ev is None else "")
        if ev is not None:
            check("reload event records previous cert A and online states", ev.get("previous_client_certificate_sha256") == sha["A"] and ev.get("previous_connection_state") == "online" and ev.get("connection_state") == "online", f"prev={ev.get('previous_connection_state')} new={ev.get('connection_state')}")
            check("reload event includes authenticated HTTP/2 response", ev.get("remote", {}).get("http_version") == "HTTP/2.0" and ev.get("remote", {}).get("status") == 200 and ev.get("remote", {}).get("alpn") == "h2")
        line_b = lab.wait_request(old_serial["B"], "/", 5, after=log_after_a)
        check("nginx observes certificate B on a new connection without agent restart", line_b is not None and line_b.get("proto") == "HTTP/2.0" and line_b.get("verify") == "SUCCESS", str(line_b))
        check("agent process stayed alive (same pid) across B install", main_watch.proc.poll() is None and main_watch.proc.pid == pid_main)

        # Invalid install --replace attempts: rejected locally; B remains installed and active.
        b_cert_bytes = (lab.identity / "agent.crt").read_bytes()
        rejects = [
            ("expired", "expired"),
            ("mismatch", "does not match"),
            ("untrusted", "not signed by the provided CA"),
            ("serveronly", "client authentication"),
            ("badca", "key usage does not permit certificate signing"),
        ]
        for name, needle in rejects:
            ca_for = (root / "bad-ca.crt") if name == "badca" else lab.client_ca_crt
            rc, data, out, err = agent_install(lab.identity, certs[name], ca_for, replace=True)
            msg = data.get("error", {}).get("message", "")
            check(f"install --replace rejects {name} without overwriting valid B", rc == 2 and data.get("error", {}).get("kind") == "identity" and needle in msg, f"rc={rc} msg={msg[:80]}")
            check(f"valid B certificate file unchanged after {name}", (lab.identity / "agent.crt").read_bytes() == b_cert_bytes)
        time.sleep(0.5)
        check("watch remains running and does not claim invalid replacement", main_watch.proc.poll() is None and main_watch.count(lambda e: e.get("event") == "identity_reloaded") == 1, main_watch._summary()[:200])
        line_b2 = lab.wait_request(old_serial["B"], "/", 4, after=log_after_a)
        check("watch still connects with B after invalid installs", line_b2 is not None)

        # Runtime candidate validation: an externally replaced invalid file must be rejected,
        # old valid B kept, error reported, and no valid cert silently replaced.
        tamper = lab.identity / ".tamper.tmp"
        shutil.copy2(certs["mismatch"], tamper)
        os.chmod(tamper, 0o644)
        os.replace(tamper, lab.identity / "agent.crt")
        ev = main_watch.wait_event(lambda e: e.get("event") == "identity_rejected", 6, "runtime reject")
        check("runtime invalid candidate emits identity_rejected", ev is not None, main_watch._summary()[:220] if ev is None else "")
        if ev is not None:
            check("runtime rejection reports key mismatch error without secrets", ev.get("error", {}).get("kind") == "identity" and "does not match" in ev.get("error", {}).get("message", ""))
            check("runtime rejection documents active cert B and online state", ev.get("client_certificate_sha256") == sha["B"] and ev.get("previous_connection_state") == "online" and ev.get("connection_state") == "online", f"cert={ev.get('client_certificate_sha256', '')[:8]} pstate={ev.get('previous_connection_state')} cstate={ev.get('connection_state')}")
        time.sleep(0.7)
        check("runtime rejection emitted once per candidate revision", main_watch.count(lambda e: e.get("event") == "identity_rejected") == 1, str(main_watch.count(lambda e: e.get("event") == "identity_rejected")))
        check("watch still alive after rejecting runtime candidate", main_watch.proc.poll() is None)
        line_b3 = lab.wait_request(old_serial["B"], "/", 4, after=log_after_a)
        check("active B continues to be used after invalid candidate (no silent switch)", line_b3 is not None)
        # Restore B through the supported install flow; watch observes the candidate revision.
        rc, data, out, err = agent_install(lab.identity, certs["B"], lab.client_ca_crt, replace=True)
        check("restore B via identity install --replace", rc == 0 and (lab.identity / "agent.crt").read_bytes() == b_cert_bytes)
        ev = main_watch.wait_event(lambda e: e.get("event") == "identity_reloaded" and e.get("client_certificate_sha256") == sha["B"], 8, "reload restored B")
        check("watch adopts restored valid B identity", ev is not None, main_watch._summary()[:220] if ev is None else "")
        check("restored B reload keeps previous state online", ev is not None and ev.get("previous_connection_state") == "online" and ev.get("connection_state") == "online")

        # Reconnection: stop/restart nginx; watch goes offline/online using B, same agent process.
        lab.stop_nginx()
        ev = main_watch.wait_event(lambda e: e.get("state") == "offline" and e.get("client_certificate_sha256") == sha["B"], 8, "offline")
        check("watch reports offline with retryable error when server stops", ev is not None and ev.get("error", {}).get("kind") in ("unavailable", "timeout"), main_watch._summary()[:220] if ev is None else "")
        log_before_restart = len(lab.log_lines())
        lab.start_nginx(fresh=False)
        ev = main_watch.wait_event(lambda e: e.get("state") == "online" and e.get("client_certificate_sha256") == sha["B"], 10, "reconnect online")
        check("watch reconnects online with B after server restart", ev is not None, main_watch._summary()[:220] if ev is None else "")
        line_b4 = lab.wait_request(old_serial["B"], "/", 5, after=log_before_restart)
        check("reconnected request uses B over HTTP/2", line_b4 is not None and line_b4.get("proto") == "HTTP/2.0")
        rc_stop = main_watch.stop()
        check("main remote-watch exits 0 and emits stopped on SIGTERM", rc_stop == 0 and main_watch.count(lambda e: e.get("state") == "stopped") >= 1, f"rc={rc_stop}")
        check("main watch logs contain no token/private-key markers", TOKEN not in main_watch.doc() and "PRIVATE KEY" not in main_watch.doc())

        # In-flight request: slow body under B; D installed during the request. B request completes;
        # D is adopted only for the next connection (server sees serials B then D).
        slow_before = len(lab.log_lines())
        in_flight = Watch(lab, "/slow", 5000, 100, "in-flight")
        watches.append(in_flight)
        time.sleep(0.6)
        rc, data, out, err = agent_install(lab.identity, certs["D"], lab.client_ca_crt, replace=True)
        check("install valid D while a slow request is in flight", rc == 0 and pem_der_sha256(lab.identity / "agent.crt") == sha["D"], f"rc={rc}")
        ev_on = in_flight.wait_event(lambda e: e.get("state") == "online" and e.get("client_certificate_sha256") == sha["B"], 10, "in-flight online B")
        check("in-flight slow request completes under old certificate B", ev_on is not None and ev_on.get("remote", {}).get("body_bytes") == SLOW_SIZE, in_flight._summary()[:220] if ev_on is None else "")
        ev_rel = in_flight.wait_event(lambda e: e.get("event") == "identity_reloaded" and e.get("client_certificate_sha256") == sha["D"], 10, "in-flight reload D")
        check("next connection after in-flight request adopts D", ev_rel is not None and ev_rel.get("previous_client_certificate_sha256") == sha["B"] and ev_rel.get("connection_state") == "online", in_flight._summary()[:220] if ev_rel is None else "")
        time.sleep(0.4)
        slow_lines = [lab.parse_line(line) for line in lab.log_lines()[slow_before:] if lab.parse_line(line).get("uri") == "/slow"]
        slow_serials = [serial_norm(fields.get("serial", "")) for fields in slow_lines]
        check("server observes in-flight B then new D connections", len(slow_serials) >= 2 and slow_serials[0] == serial_norm(old_serial["B"]) and slow_serials[1] == serial_norm(old_serial["D"]), str(slow_serials[:3]))
        rc_in = in_flight.stop()
        check("in-flight watch clean stop on SIGTERM", rc_in == 0 and in_flight.count(lambda e: e.get("state") == "stopped") >= 1, f"rc={rc_in}")

        # Timeout bounded: slow body with short request timeout -> offline timeout, no crash; clean stop.
        t_watch = Watch(lab, "/slow", 300, 100, "timeout")
        watches.append(t_watch)
        ev = t_watch.wait_event(lambda e: e.get("state") == "offline" and (e.get("error") or {}).get("kind") == "timeout", 6, "timeout offline")
        check("short remote timeout reports offline timeout while identity D remains active", ev is not None and ev.get("client_certificate_sha256") == sha["D"], t_watch._summary()[:220] if ev is None else "")
        rc_t = t_watch.stop()
        check("timeout watch clean stop on SIGTERM", rc_t == 0 and t_watch.count(lambda e: e.get("state") == "stopped") >= 1, f"rc={rc_t}")
        check("timeout watch logs contain no token/private-key markers", TOKEN not in t_watch.doc() and "PRIVATE KEY" not in t_watch.doc())

        # Revoked certificate C: locally valid (CA/key/validity) but server CRL rejects new handshake.
        # Watch adopts C as structurally valid, then fails closed with identity_reload_failed (no silent fallback).
        rc, data, out, err = agent_install(lab.identity, certs["B"], lab.client_ca_crt, replace=True)
        check("reinstall B before revoked-C test", rc == 0 and (lab.identity / "agent.crt").read_bytes() == b_cert_bytes)
        lab.revoke(certs["C"])
        lab.gencrl()
        lab.reload_nginx()
        check("server still accepts valid B after CRL reload", server_accepts_cert(lab, certs["B"], lab.agent_key))
        check("new connection with revoked C is rejected by lab server", wait_server_rejects_cert(lab, certs["C"], lab.agent_key))
        rev_watch = Watch(lab, "/", 5000, 150, "revoked-c")
        watches.append(rev_watch)
        ev = rev_watch.wait_event(lambda e: e.get("state") == "online" and e.get("client_certificate_sha256") == sha["B"], 10, "revoked-C baseline online B")
        check("baseline watch online with B before installing revoked C", ev is not None, rev_watch._summary()[:220] if ev is None else "")
        serial_b = serial_of(certs["B"])
        line_bc = lab.wait_request(serial_b, "/", 5, after=0)
        check("server observes B before revoked-C install", line_bc is not None)
        marker_c = len(lab.log_lines())
        rc, data, out, err = agent_install(lab.identity, certs["C"], lab.client_ca_crt, replace=True)
        check("install of locally valid but server-revoked C succeeds locally", rc == 0 and data.get("ok") is True and data.get("replaced") is True, f"rc={rc}")
        ev = rev_watch.wait_event(lambda e: e.get("event") == "identity_reload_failed", 10, "reload failed C")
        check("revoked C adoption fails closed with identity_reload_failed", ev is not None, rev_watch._summary()[:260] if ev is None else "")
        if ev is not None:
            check("reload-failed event carries C/B fingerprints, prior online state and failed state", ev.get("client_certificate_sha256") == sha["C"] and ev.get("previous_client_certificate_sha256") == sha["B"] and ev.get("previous_connection_state") == "online" and ev.get("connection_state") == "failed", f"new={(ev.get('client_certificate_sha256') or '')[:8]} prev={(ev.get('previous_client_certificate_sha256') or '')[:8]} pstate={ev.get('previous_connection_state')} cstate={ev.get('connection_state')}")
            check("reload-failed error is non-retryable protocol/TLS classification without secrets", ev.get("error", {}).get("kind") in ("tls", "protocol") and ev.get("error", {}).get("exit_code") == 5 and "PRIVATE KEY" not in json.dumps(ev) and TOKEN not in json.dumps(ev), f"kind={ev.get('error', {}).get('kind')}")
        rc_rev = rev_watch.stop()
        errs_c = [e for e in rev_watch.events if e.get("ok") is False]
        check("revoked-C watch exits 5 with non-retryable protocol/tls error envelope", rc_rev == 5 and any(e.get("error", {}).get("kind") in ("tls", "protocol") for e in errs_c), f"rc={rc_rev} errs={[(e.get('state'), (e.get('error') or {}).get('kind')) for e in errs_c]}")
        check("no silent fallback success with B after revoked C handshake failure", all(lab.parse_line(line).get("status") != "200" for line in lab.log_lines()[marker_c:]), str([lab.parse_line(l) for l in lab.log_lines()[marker_c:]][:2]))
        check("revoked-C watch output has no token/key material", TOKEN not in rev_watch.doc() and "PRIVATE KEY" not in rev_watch.doc())

        # Revoke current B: new handshakes fail; established HTTP/1.1 TLS connection is observed separately.
        rc, data, out, err = agent_install(lab.identity, certs["B"], lab.client_ca_crt, replace=True)
        check("reinstall B before revocation/established test", rc == 0 and (lab.identity / "agent.crt").read_bytes() == b_cert_bytes)
        ok_b, detail_b, established = make_h1_handshake(lab, certs["B"], lab.agent_key)
        check("established TLS connection with B opens before revocation", ok_b and established is not None, detail_b)
        status1, body1 = request_on_established(established) if established is not None else (0, b"")
        check("request on established B TLS connection succeeds before revocation", status1 == 200 and body1 == b"reload-h1-ok", f"status={status1}")
        rev_b_watch = Watch(lab, "/", 5000, 150, "revoked-b")
        watches.append(rev_b_watch)
        ev = rev_b_watch.wait_event(lambda e: e.get("state") == "online" and e.get("client_certificate_sha256") == sha["B"], 10, "revoked-B baseline")
        check("watch online with B before revoking B", ev is not None, rev_b_watch._summary()[:220] if ev is None else "")
        # Start an active slow request on the already-established TLS connection, then revoke B
        # and reload nginx while that request is in flight. Measure what happens to it and
        # separately confirm that a new connection is rejected.
        slow_established = False
        if established is not None:
            established.sendall(b"GET /slow HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\n\r\n")
            time.sleep(0.25)
            slow_established = True
        lab.revoke(certs["B"])
        lab.gencrl()
        lab.reload_nginx()
        check("new connection with revoked B is rejected by lab server", wait_server_rejects_cert(lab, certs["B"], lab.agent_key))
        status2 = 0
        est_detail = "not_established"
        if established is not None and slow_established:
            try:
                status2, body2 = read_http_response(established, timeout=6)
                est_detail = f"active_request_http_status={status2}" if status2 else "established_connection_closed_without_response"
            except (ssl.SSLError, OSError) as exc:
                est_detail = f"established_connection_error:{type(exc).__name__}"
        check("established active TLS request after revocation measured separately", established is not None and slow_established and est_detail != "not_established", est_detail)
        print(f"ESTABLISHED_AFTER_REVOKE={est_detail}", flush=True)
        rc_rb = rev_b_watch.stop()
        errs_b = [e for e in rev_b_watch.events if e.get("ok") is False]
        check("watch exits 5 non-retryable (protocol/tls) on next new connection with revoked B", rc_rb == 5 and any(e.get("error", {}).get("kind") in ("tls", "protocol") for e in errs_b), f"rc={rc_rb} errs={[(e.get('state'), (e.get('error') or {}).get('kind')) for e in errs_b]}")
        check("revocation did not emit a false identity_reloaded", rev_b_watch.count(lambda e: e.get("event") == "identity_reloaded") == 0)
        check("revoked-B watch/output has no token/key material", TOKEN not in rev_b_watch.doc() and "PRIVATE KEY" not in rev_b_watch.doc())

        # Log hygiene across all access-log lines; every successful line lists verify=SUCCESS and serial.
        access = "\n".join(lab.log_lines())
        check("nginx access log has no Admin token or Authorization", TOKEN not in access and 'token="-" ' in access and 'auth="-"' in access)
        check("nginx access log has no private key markers", "PRIVATE KEY" not in access)
        key_materials = [key_bytes.decode().strip(), (lab.pki / "server-ca.key").read_text().strip(), (lab.client_ca / "ca.key").read_text().strip(), (root / "bad-ca.key").read_text().strip(), (root / "other.key").read_text().strip()]
        watch_docs = [w.doc() for w in watches]
        check("no private key material in any watch output", all(material not in doc for material in key_materials for doc in watch_docs))
        check("all watches clean-stopped or expected failure (no leftover agent)", all(w.proc.poll() is not None for w in watches), str([(w.label, w.proc.poll()) for w in watches]))
    finally:
        for w in watches:
            try:
                if w.proc.poll() is None:
                    os.killpg(os.getpgid(w.proc.pid), signal.SIGKILL)
                    w.proc.wait(3)
            except (ProcessLookupError, OSError):
                pass
        if established is not None:
            try:
                established.close()
            except OSError:
                pass
        lab.stop_nginx()
        shutil.rmtree(root, ignore_errors=True)
    failed = sum(1 for _, ok in CHECKS if not ok)
    print(f"W2_RELOAD_E2E={'PASS' if failed == 0 else 'FAIL'} checks={len(CHECKS)} failed={failed}")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
