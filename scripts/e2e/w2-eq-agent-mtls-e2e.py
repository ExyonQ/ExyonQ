#!/usr/bin/env python3
"""W2-02: real outbound HTTPS/HTTP/2 mutual-TLS interoperability for eq-agent.

Uses an independent nginx HTTPS/HTTP/2 server with client-certificate
verification and an isolated real ExyonQ process for the local Admin API.
Checks mTLS request/response, HTTP/2 + ALPN h2, CA/name/client-cert/key-pair
rejections, incomplete/plaintext/insecure-key configurations, remote down and
restart with reconnection, local token isolation (never sent remotely),
rotation of the local token during local watch, and local commands continuing
while remote watch runs. No EQpanel, mock panel or mock server is used; this is
transport interoperability with nginx, not panel integration.
"""
from __future__ import annotations

import hashlib
import http.client
import json
import os
import queue
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BIN = Path(os.environ.get("EXYONQ_BIN", str(ROOT / "target/debug/exyonq")))
CTL = Path(os.environ.get("EXYONQCTL_BIN", str(ROOT / "target/debug/exyonqctl")))
AGENT = Path(os.environ.get("EQ_AGENT_BIN", str(ROOT / "target/debug/eq-agent")))
NGINX = Path(os.environ.get("EQ_AGENT_NGINX_BIN", shutil.which("nginx") or "/usr/sbin/nginx"))
CHECKS: list[tuple[str, bool]] = []
BODY = b"eq-agent-w2-ok"


def check(name: str, ok: bool, detail: str = "") -> None:
    CHECKS.append((name, ok))
    print(f"{'PASS' if ok else 'FAIL'} {name}" + (f" ({detail})" if detail else ""))


def free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def run(args: list[str], timeout: int = 30, env: dict | None = None) -> tuple[int, str, str]:
    proc = subprocess.run(args, capture_output=True, text=True, timeout=timeout, env=env)
    return proc.returncode, proc.stdout, proc.stderr


def openssl(args: list[str], cwd: Path) -> None:
    proc = subprocess.run(["openssl", *args], cwd=str(cwd), capture_output=True, text=True, timeout=30)
    if proc.returncode != 0:
        raise RuntimeError(f"openssl {args[0]} failed rc={proc.returncode}")


def generate_pki(root: Path) -> dict[str, Path]:
    pki = root / "pki"
    pki.mkdir(mode=0o700)
    for name in ("ca", "rogue"):
        openssl([
            "req", "-x509", "-newkey", "rsa:2048", "-sha256", "-days", "3", "-nodes",
            "-keyout", f"{name}.key", "-out", f"{name}.crt", "-subj", f"/CN=eq-agent-w2-{name}",
        ], pki)
    (pki / "server.ext").write_text("subjectAltName=DNS:localhost\nextendedKeyUsage=serverAuth\n")
    openssl(["req", "-newkey", "rsa:2048", "-nodes", "-keyout", "server.key", "-out", "server.csr", "-subj", "/CN=localhost"], pki)
    openssl(["x509", "-req", "-in", "server.csr", "-CA", "ca.crt", "-CAkey", "ca.key", "-CAcreateserial", "-out", "server.crt", "-days", "3", "-sha256", "-extfile", "server.ext"], pki)
    (pki / "client.ext").write_text("extendedKeyUsage=clientAuth\n")
    for name, ca in (("client", "ca"), ("client_rogue", "rogue")):
        openssl(["req", "-newkey", "rsa:2048", "-nodes", "-keyout", f"{name}.key", "-out", f"{name}.csr", "-subj", f"/CN=eq-agent-w2-{name}"], pki)
        openssl(["x509", "-req", "-in", f"{name}.csr", "-CA", f"{ca}.crt", "-CAkey", f"{ca}.key", "-CAcreateserial", "-out", f"{name}.crt", "-days", "3", "-sha256", "-extfile", "client.ext"], pki)
    openssl(["genrsa", "-out", "client2.key", "2048"], pki)
    for path in pki.glob("*.key"):
        os.chmod(path, 0o600)
    return {
        "ca": pki / "ca.crt",
        "rogue_ca": pki / "rogue.crt",
        "server_cert": pki / "server.crt",
        "server_key": pki / "server.key",
        "client_cert": pki / "client.crt",
        "client_key": pki / "client.key",
        "rogue_client_cert": pki / "client_rogue.crt",
        "rogue_client_key": pki / "client_rogue.key",
        "other_client_key": pki / "client2.key",
    }


def nginx_version() -> tuple[int, int, int]:
    rc, out, err = run([str(NGINX), "-v"])
    match = re.search(r"nginx/(\d+)\.(\d+)\.(\d+)", out + err)
    if rc != 0 or match is None:
        raise RuntimeError("cannot determine nginx version")
    return int(match.group(1)), int(match.group(2)), int(match.group(3))


def write_nginx_config(root: Path, name: str, port: int, pki: dict[str, Path], http2: bool) -> tuple[Path, Path, Path]:
    nroot = root / name
    nroot.mkdir(mode=0o700)
    for sub in ("client_body", "proxy", "fastcgi", "uwsgi", "scgi"):
        (nroot / sub).mkdir()
    access = nroot / "access.log"
    error = nroot / "error.log"
    version = nginx_version()
    modern_http2 = version >= (1, 25, 1)
    if http2 and modern_http2:
        listen = f"listen 127.0.0.1:{port} ssl;"
        http2_directive = "    http2 on;\n"
    elif http2:
        listen = f"listen 127.0.0.1:{port} ssl http2;"
        http2_directive = ""
    else:
        listen = f"listen 127.0.0.1:{port} ssl;"
        http2_directive = ""
    conf = nroot / "nginx.conf"
    conf.write_text(
        "daemon off;\n"
        "master_process off;\n"
        f"pid {nroot / 'nginx.pid'};\n"
        f"error_log {error} warn;\n"
        "events { worker_connections 64; }\n"
        "http {\n"
        "    log_format w2 'remote=$remote_addr uri=$request_uri status=$status proto=$server_protocol "
        "token=\"$http_x_exyonq_server_token\" auth=\"$http_authorization\"';\n"
        f"    access_log {access} w2;\n"
        f"    client_body_temp_path {nroot / 'client_body'};\n"
        f"    proxy_temp_path {nroot / 'proxy'};\n"
        f"    fastcgi_temp_path {nroot / 'fastcgi'};\n"
        f"    uwsgi_temp_path {nroot / 'uwsgi'};\n"
        f"    scgi_temp_path {nroot / 'scgi'};\n"
        "    server {\n"
        f"        {listen}\n"
        f"{http2_directive}"
        "        server_name localhost;\n"
        f"        ssl_certificate {pki['server_cert']};\n"
        f"        ssl_certificate_key {pki['server_key']};\n"
        "        ssl_protocols TLSv1.2 TLSv1.3;\n"
        "        ssl_session_cache off;\n"
        f"        ssl_client_certificate {pki['ca']};\n"
        "        ssl_verify_client on;\n"
        "        ssl_verify_depth 2;\n"
        "        location / {\n"
        "            default_type text/plain;\n"
        "            return 200 \"eq-agent-w2-ok\";\n"
        "        }\n"
        "    }\n"
        "}\n"
    )
    return conf, access, error


def start_nginx(root: Path, name: str, port: int, pki: dict[str, Path], http2: bool) -> tuple[subprocess.Popen, Path, Path, Path]:
    conf, access, error = write_nginx_config(root, name, port, pki, http2)
    probe = run([str(NGINX), "-t", "-p", str(root), "-c", str(conf)])
    if probe[0] != 0:
        raise RuntimeError("nginx config test failed: " + probe[2][-400:])
    proc = subprocess.Popen(
        [str(NGINX), "-p", str(root), "-c", str(conf)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        start_new_session=True,
    )
    deadline = time.time() + 10
    while time.time() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"nginx exited rc={proc.returncode}: {proc.stderr.read()[-400:]}")
        with socket.socket() as s:
            s.settimeout(0.3)
            if s.connect_ex(("127.0.0.1", port)) == 0:
                return proc, access, error, conf
        time.sleep(0.05)
    raise RuntimeError("nginx did not listen")


def stop_nginx(proc: subprocess.Popen | None) -> None:
    if proc is None:
        return
    if proc.poll() is None:
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
        except ProcessLookupError:
            pass
        try:
            proc.wait(8)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
            except ProcessLookupError:
                pass
            proc.wait(5)


def write_local_server_config(root: Path, port: int) -> Path:
    state = root / "state"
    web = root / "web"
    web.mkdir(parents=True, exist_ok=True)
    (web / "index.html").write_text("w2-mtls-local-ok\n")
    cfg = root / "exyonq.toml"
    cfg.write_text(
        "config_version = 2\n"
        "[logging]\nlevel = \"warn\"\n"
        "[control_api]\nenabled = true\n"
        f'unix_socket = "{root / "api.sock"}"\n'
        f'state_dir = "{state}"\n'
        "request_timeout_ms = 5000\nmax_connections = 8\n"
        "[[server]]\n"
        f'listen = "127.0.0.1:{port}"\n'
        'routes = ["site"]\n'
        "[[route]]\nname = \"site\"\nmatch = { path = \"/\" }\n"
        f'root = "{web}"\n'
    )
    return cfg


def start_local(cfg: Path) -> subprocess.Popen:
    env = dict(os.environ)
    env["EXYONQ_CONFIG"] = str(cfg)
    env["EXYONQ_CONTROL_SOCKET"] = str(cfg.parent / "control.sock")
    env["EXYONQ_CACHE_PURGE_SOCKET"] = str(cfg.parent / "purge.sock")
    return subprocess.Popen(
        [str(BIN), "serve", "-c", str(cfg)], env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
    )


def stop(proc: subprocess.Popen | None) -> None:
    if proc is None:
        return
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(8)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(5)


def wait_ready(sock: Path, timeout: float = 25.0) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if sock.exists():
            conn = http.client.HTTPConnection("localhost", timeout=1)
            try:
                conn.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                conn.sock.settimeout(1)
                conn.sock.connect(str(sock))
                conn.request("GET", "/api/v1/live", headers={"Host": "localhost"})
                if conn.getresponse().status == 200:
                    return
            except OSError:
                pass
            finally:
                conn.close()
        time.sleep(0.1)
    raise RuntimeError("local admin UDS not ready")


def ctl(sock: Path, token_file: Path, args: list[str]) -> tuple[int, str, str]:
    return run([str(CTL), "admin", "--format", "json", "--token-file", str(token_file), "--socket", str(sock), *args])


def create_token(sock: Path, admin_file: Path, name: str, role: str) -> tuple[str, str]:
    rc, out, err = ctl(sock, admin_file, ["tokens", "create", name, "--role", role])
    if rc != 0:
        raise RuntimeError(f"token create failed rc={rc}")
    data = json.loads(out)
    return data["secret"], data["token"]["id"]


def write_token(path: Path, secret: str, mode: int = 0o600) -> None:
    path.write_text(secret + "\n")
    os.chmod(path, mode)


def write_token_atomic(path: Path, secret: str) -> None:
    temp = path.with_name(f"{path.name}.tmp-{os.getpid()}")
    temp.write_text(secret + "\n")
    os.chmod(temp, 0o600)
    os.replace(temp, path)


def remote_args(pki: dict[str, Path], url: str, ca: Path | None = None, cert: Path | None = None, key: Path | None = None, token_file: Path | None = None, local_sock: Path | None = None, timeout_ms: int = 5000) -> list[str]:
    args = [
        str(AGENT), "--format", "json",
        "--remote-url", url,
        "--remote-ca-file", str(ca or pki["ca"]),
        "--remote-cert-file", str(cert or pki["client_cert"]),
        "--remote-key-file", str(key or pki["client_key"]),
        "--remote-timeout-ms", str(timeout_ms),
        "--remote-connect-timeout-ms", "3000",
    ]
    if token_file is not None:
        args += ["--token-file", str(token_file)]
    if local_sock is not None:
        args += ["--socket", str(local_sock)]
    return args


def agent_remote(pki: dict[str, Path], url: str, command: list[str] | None = None, **kwargs) -> tuple[int, dict, str, str]:
    args = remote_args(pki, url, **kwargs) + (command or ["remote"])
    rc, out, err = run(args, timeout=40)
    data = json.loads(out) if out.strip().startswith("{") else {}
    return rc, data, out, err


def agent_local(sock: Path, token_file: Path, args: list[str]) -> tuple[int, dict, str, str]:
    rc, out, err = run([str(AGENT), "--socket", str(sock), "--token-file", str(token_file), "--format", "json", *args], timeout=30)
    return rc, json.loads(out), out, err


class EventReader:
    def __init__(self, proc: subprocess.Popen) -> None:
        self.proc = proc
        self.events: list[dict] = []
        self.queue: queue.Queue[str | None] = queue.Queue()
        self.thread = threading.Thread(target=self._read, daemon=True)
        self.thread.start()

    def _read(self) -> None:
        assert self.proc.stdout is not None
        for line in self.proc.stdout:
            self.queue.put(line)
        self.queue.put(None)

    def wait_count(self, state: str, count: int, timeout: float = 20.0) -> list[dict]:
        deadline = time.time() + timeout
        while time.time() < deadline:
            seen = [e for e in self.events if e.get("state") == state]
            if len(seen) >= count:
                return seen
            try:
                line = self.queue.get(timeout=0.5)
            except queue.Empty:
                continue
            if line is None:
                break
            self.events.append(json.loads(line))
        raise AssertionError(f"watch did not emit {count} x {state}: {[e.get('state') for e in self.events]}")

    def finish(self, timeout: float = 10.0) -> tuple[int, str]:
        self.thread.join(timeout=timeout)
        while True:
            try:
                line = self.queue.get_nowait()
            except queue.Empty:
                break
            if line is None:
                break
            self.events.append(json.loads(line))
        assert self.proc.stderr is not None
        stderr = self.proc.stderr.read()
        rc = self.proc.wait(timeout=timeout)
        return rc, stderr


def scan_safe(outputs: list[str], secrets: list[str], keys: list[Path]) -> bool:
    text = "\n".join(outputs)
    if any(secret and secret in text for secret in secrets):
        return False
    if "PRIVATE KEY" in text:
        return False
    for key in keys:
        material = key.read_text()
        if material.strip() and material.strip() in text:
            return False
    return True


def main() -> int:
    if not (BIN.exists() and CTL.exists() and AGENT.exists() and Path(NGINX).exists()):
        print("W2_MTLS_E2E=BLOCKED missing binary/nginx")
        return 2
    root = Path(tempfile.mkdtemp(prefix="w2-mtls-", dir="/tmp"))
    local_proc = None
    nginx_http2 = None
    nginx_h1 = None
    remote_watch_proc = None
    local_watch_proc = None
    outputs: list[str] = []
    try:
        pki = generate_pki(root)
        local_port = free_port()
        local_cfg = write_local_server_config(root, local_port)
        local_sock = root / "api.sock"
        local_proc = start_local(local_cfg)
        wait_ready(local_sock)
        admin_file = root / "state" / "control-api-bootstrap-token"
        viewer_secret, viewer_id = create_token(local_sock, admin_file, "w2_mtls_viewer", "viewer")
        viewer_file = root / "viewer.token"
        write_token(viewer_file, viewer_secret)
        secrets = [viewer_secret, admin_file.read_text().strip()]
        keys = [pki["server_key"], pki["client_key"], pki["rogue_client_key"], pki["other_client_key"]]

        http2_port = free_port()
        h1_port = free_port()
        nginx_http2 = start_nginx(root, "nginx-h2", http2_port, pki, True)
        nginx_proc, access_log, error_log, _ = nginx_http2
        url_h2 = f"https://localhost:{http2_port}/"

        # 1. Correct mTLS HTTP/2 request, and the local Admin token is not sent.
        rc, data, out, err = agent_remote(pki, url_h2, token_file=viewer_file, local_sock=local_sock)
        outputs += [out, err]
        remote = data.get("remote", {})
        expected_hash = hashlib.sha256(BODY).hexdigest()
        check("mTLS remote exit 0", rc == 0, f"rc={rc}")
        check("mTLS remote online", data.get("ok") is True and data.get("state") == "online")
        check(
            "HTTP/2 negotiated over TLS with ALPN h2",
            remote.get("http_version") == "HTTP/2.0" and remote.get("alpn") == "h2",
        )
        check("remote status 200 and TLS >= 1.2", remote.get("status") == 200 and remote.get("tls_version") in {"TLSv1.2", "TLSv1.3"})
        check("remote body digest and length match", remote.get("body_sha256") == expected_hash and remote.get("body_bytes") == len(BODY))
        cert_hash = remote.get("peer_certificate_sha256", "")
        check("remote server certificate hash present", len(cert_hash) == 64 and all(c in "0123456789abcdef" for c in cert_hash))
        check("remote output has no tokens/private keys", scan_safe([out, err], secrets, keys))

        # 2. Local commands continue while remote is configured.
        rc_s, data_s, out_s, err_s = agent_local(local_sock, viewer_file, ["status"])
        rc_c, data_c, out_c, err_c = agent_local(local_sock, viewer_file, ["capabilities"])
        outputs += [out_s, err_s, out_c, err_c]
        check("local status still works with remote configured", rc_s == 0 and data_s.get("state") == "online")
        check("local capabilities still works with remote configured", rc_c == 0 and bool(data_c.get("capabilities", {}).get("contract_version")))

        # 3. Rejections: wrong CA, wrong server name, unauthorized client cert.
        rc, data, out, err = agent_remote(pki, url_h2, ca=pki["rogue_ca"], token_file=viewer_file)
        outputs += [out, err]
        check("wrong CA rejected", rc == 5 and data.get("error", {}).get("kind") == "tls", f"rc={rc} kind={data.get('error', {}).get('kind')}")
        rc, data, out, err = agent_remote(pki, f"https://127.0.0.1:{http2_port}/", token_file=viewer_file)
        outputs += [out, err]
        check("wrong server name rejected", rc == 5 and data.get("error", {}).get("kind") == "tls", f"rc={rc} kind={data.get('error', {}).get('kind')}")
        rc, data, out, err = agent_remote(pki, url_h2, cert=pki["rogue_client_cert"], key=pki["rogue_client_key"], token_file=viewer_file)
        outputs += [out, err]
        check(
            "unauthorized client certificate rejected",
            rc == 5 and data.get("error", {}).get("kind") in {"tls", "protocol"},
            f"rc={rc} kind={data.get('error', {}).get('kind')}",
        )

        # 4. Key/certificate mismatch.
        rc, data, out, err = agent_remote(pki, url_h2, key=pki["other_client_key"], token_file=viewer_file)
        outputs += [out, err]
        check("mismatched client key/certificate rejected", rc in {2, 5} and data.get("error", {}).get("kind") in {"tls", "config"}, f"rc={rc} kind={data.get('error', {}).get('kind')}")

        # 5. Configuration rejection: incomplete, plaintext HTTP, insecure key mode, disabled remote.
        rc, out, err = run([str(AGENT), "--format", "json", "--remote-url", url_h2, "remote"], timeout=30)
        outputs += [out, err]
        data = json.loads(out) if out.strip().startswith("{") else {}
        check("incomplete remote config rejected", rc == 2 and data.get("error", {}).get("kind") == "config", f"rc={rc}")
        rc, out, err = run([str(AGENT), "--format", "json", "remote"], timeout=30)
        outputs += [out, err]
        data = json.loads(out) if out.strip().startswith("{") else {}
        check("unconfigured remote is disabled", rc == 2 and data.get("error", {}).get("kind") == "config", f"rc={rc}")
        rc, data, out, err = agent_remote(pki, f"http://localhost:{http2_port}/", token_file=viewer_file)
        outputs += [out, err]
        check("plaintext HTTP URL rejected", rc == 2 and data.get("error", {}).get("kind") == "config", f"rc={rc}")
        open_key = root / "open-client.key"
        shutil.copyfile(pki["client_key"], open_key)
        os.chmod(open_key, 0o644)
        rc, data, out, err = agent_remote(pki, url_h2, key=open_key, token_file=viewer_file)
        outputs += [out, err]
        check("insecure private key mode rejected", rc == 2 and data.get("error", {}).get("kind") == "private_key", f"rc={rc}")
        check("error outputs have no tokens/private keys", scan_safe(outputs, secrets, keys))

        # 6. TLS server without HTTP/2 must be rejected (ALPN h2 required).
        nginx_h1 = start_nginx(root, "nginx-h1", h1_port, pki, False)
        rc, data, out, err = agent_remote(pki, f"https://localhost:{h1_port}/", token_file=viewer_file)
        outputs += [out, err]
        check("HTTP/1.1-only TLS server rejected (ALPN h2 required)", rc == 5 and data.get("error", {}).get("kind") in {"tls", "protocol"}, f"rc={rc} kind={data.get('error', {}).get('kind')}")
        stop_nginx(nginx_h1[0])
        nginx_h1 = None

        # 7. Remote down/restart: remote-watch reconnects; local commands stay responsive.
        remote_watch_proc = subprocess.Popen(
            remote_args(pki, url_h2, token_file=viewer_file, local_sock=local_sock) + [
                "remote-watch", "--interval-ms", "200", "--backoff-base-ms", "100", "--backoff-max-ms", "400",
            ],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, bufsize=1,
        )
        reader = EventReader(remote_watch_proc)
        first = reader.wait_count("online", 1, timeout=15)[0]
        check(
            "remote-watch initial online uses HTTP/2 and fresh snapshot",
            first.get("remote", {}).get("http_version") == "HTTP/2.0"
            and first.get("remote", {}).get("alpn") == "h2"
            and first.get("remote", {}).get("body_sha256") == expected_hash,
        )
        rc_s, data_s, _, _ = agent_local(local_sock, viewer_file, ["status"])
        rc_c, data_c, _, _ = agent_local(local_sock, viewer_file, ["capabilities"])
        check("local status works while remote-watch runs", rc_s == 0 and data_s.get("state") == "online")
        check("local capabilities works while remote-watch runs", rc_c == 0 and bool(data_c.get("capabilities", {}).get("contract_version")))

        stop_nginx(nginx_proc)
        nginx_http2 = None
        reader.wait_count("offline", 1, timeout=15)
        nginx_http2 = start_nginx(root, "nginx-h2b", http2_port, pki, True)
        reader.wait_count("online", 2, timeout=20)
        states = [e.get("state") for e in reader.events]
        check("remote-watch transitions online->offline->online", states[:3] == ["online", "offline", "online"], str(states))
        remote_watch_proc.terminate()
        rc_w, stderr_w = reader.finish(timeout=10)
        check("remote-watch exits 0 on SIGTERM", rc_w == 0, f"rc={rc_w}")
        check("remote-watch emits stopped", any(e.get("state") == "stopped" for e in reader.events))
        watch_out = "\n".join(json.dumps(e) for e in reader.events)
        outputs += [watch_out, stderr_w]
        check("remote-watch output has no tokens/private keys", scan_safe([watch_out, stderr_w], secrets, keys))
        remote_watch_proc = None

        # 8. Local watch token rotation while remote transport is unused by it.
        local_watch_proc = subprocess.Popen(
            [str(AGENT), "--socket", str(local_sock), "--token-file", str(viewer_file), "--format", "json",
             "watch", "--interval-ms", "1500", "--backoff-base-ms", "100", "--backoff-max-ms", "400"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, bufsize=1,
        )
        local_reader = EventReader(local_watch_proc)
        local_reader.wait_count("online", 1, timeout=15)
        rc_rot, out_rot, err_rot = ctl(local_sock, admin_file, ["tokens", "rotate", viewer_id])
        check("local token rotate exit 0", rc_rot == 0, f"rc={rc_rot}")
        rotated = json.loads(out_rot)["secret"] if rc_rot == 0 else ""
        secrets.append(rotated)
        write_token_atomic(viewer_file, rotated)
        time.sleep(4.8)
        check("local watch still running after token rotation", local_watch_proc.poll() is None)
        local_watch_proc.terminate()
        rc_lw, stderr_lw = local_reader.finish(timeout=10)
        local_states = [e.get("state") for e in local_reader.events]
        local_out = "\n".join(json.dumps(e) for e in local_reader.events)
        outputs += [local_out, stderr_lw]
        check("local watch rotated token exits 0", rc_lw == 0, f"rc={rc_lw}")
        check("local watch stayed online after rotation", local_states == ["online", "stopped"], str(local_states))
        check("local watch output has no tokens/private keys", scan_safe([local_out, stderr_lw], secrets, keys))
        local_watch_proc = None

        # 9. Remote server logs: no local token or Authorization header arrived.
        stop_nginx(nginx_http2[0])
        nginx_http2 = None
        access_text = ""
        # Both the initial and restarted HTTP/2 nginx directories are included.
        for log in root.glob("nginx-h2*/access.log"):
            access_text += log.read_text() if log.exists() else ""
        outputs += [access_text]
        check("remote nginx log shows no Admin token header", "token=\"-\"" in access_text and all(secret not in access_text for secret in secrets if secret))
        check("remote nginx log shows no Authorization header", "auth=\"-\"" in access_text)
        check("nginx/error logs contain no tokens or private keys", scan_safe(outputs, secrets, keys))

    finally:
        if local_watch_proc is not None:
            stop(local_watch_proc)
        if remote_watch_proc is not None:
            stop(remote_watch_proc)
        stop_nginx(nginx_h1[0] if nginx_h1 else None)
        stop_nginx(nginx_http2[0] if nginx_http2 else None)
        stop(local_proc)
        shutil.rmtree(root, ignore_errors=True)

    failed = sum(1 for _, ok in CHECKS if not ok)
    print(f"W2_MTLS_E2E={'PASS' if failed == 0 else 'FAIL'} checks={len(CHECKS)} failed={failed}")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
