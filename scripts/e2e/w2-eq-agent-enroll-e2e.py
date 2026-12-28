#!/usr/bin/env python3
"""W2 AGT-02 E2E: internal CA + one-time-token enrollment + mTLS endpoint.

Real components only: `eq-agent-ca` internal lab CA/enrollment service (TLS
HTTP/2 listeners) and real `eq-agent` binary. No EQpanel, UI, mock or
simulated server. The CA key stays in the CA state dir; agent keys stay in
each agent identity dir; enrollment tokens are never placed in URLs, process
arguments, logs or evidence.
"""
from __future__ import annotations

import base64
import hashlib
import http.client
import json
import os
import re
import select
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
CA = Path(os.environ.get("EQ_AGENT_CA_BIN", str(ROOT / "target/debug/eq-agent-ca")))
TOKEN_PREFIX = "eqt1."
CHECKS: list[tuple[str, bool]] = []
SECRET_TEXTS: list[str] = []


def check(name: str, ok: bool, detail: str = "") -> None:
    CHECKS.append((name, ok))
    print(f"{'PASS' if ok else 'FAIL'} {name}" + (f" ({detail})" if detail else ""), flush=True)


def run(args: list[str], timeout: int = 40) -> tuple[int, str, str]:
    proc = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
    return proc.returncode, proc.stdout, proc.stderr


def run_json(args: list[str], timeout: int = 40) -> tuple[int, dict, str, str]:
    rc, out, err = run(args, timeout)
    data: dict = {}
    for line in reversed(out.strip().splitlines()):
        try:
            parsed = json.loads(line)
            if isinstance(parsed, dict):
                data = parsed
                break
        except json.JSONDecodeError:
            continue
    return rc, data, out, err


def mode(path: Path) -> int:
    return stat.S_IMODE(os.stat(path).st_mode)


def port_open(port: int) -> bool:
    with socket.socket() as probe:
        probe.settimeout(0.2)
        return probe.connect_ex(("127.0.0.1", port)) == 0


def free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def pem_der_sha256(path: Path) -> str:
    lines = [line.strip() for line in path.read_text().splitlines() if not line.startswith("-----")]
    return hashlib.sha256(base64.b64decode("".join(lines))).hexdigest()


def cert_info(path: Path) -> dict:
    rc, out, _ = run(["openssl", "x509", "-in", str(path), "-noout", "-serial", "-dates", "-subject", "-issuer"])
    if rc != 0:
        return {}
    info: dict = {"raw": out}
    match = re.search(r"serial=([0-9A-Fa-f]+)", out)
    info["serial"] = match.group(1).upper() if match else ""
    nb = re.search(r"notBefore=(.*)", out)
    na = re.search(r"notAfter=(.*)", out)
    info["not_before"] = nb.group(1).strip() if nb else ""
    info["not_after"] = na.group(1).strip() if na else ""
    subject = (re.search(r"subject=(.*)", out) or [None, ""])[1]
    issuer = (re.search(r"issuer=(.*)", out) or [None, ""])[1]
    # OpenSSL 3 prints "CN = value" while macOS LibreSSL prints "CN=value".
    info["subject"] = re.sub(r"\s*=\s*", "=", subject)
    info["issuer"] = re.sub(r"\s*=\s*", "=", issuer)
    _, san, _ = run(["openssl", "x509", "-in", str(path), "-noout", "-ext", "subjectAltName"])
    _, eku, _ = run(["openssl", "x509", "-in", str(path), "-noout", "-ext", "extendedKeyUsage"])
    info["san_out"] = san
    info["san"] = "agent:" in san
    info["eku_out"] = eku
    info["client_auth"] = "Client Authentication" in eku
    return info


def raw_https(port: int, ca_file: Path, method: str, path: str, body: dict | None = None, cert: Path | None = None, key: Path | None = None, timeout: float = 6) -> tuple[int, dict, str]:
    context = ssl.create_default_context(cafile=str(ca_file))
    if cert is not None and key is not None:
        context.load_cert_chain(certfile=str(cert), keyfile=str(key))
    conn = http.client.HTTPSConnection("localhost", port, context=context, timeout=timeout)
    try:
        headers = {"Content-Type": "application/json"} if body is not None else {}
        payload = json.dumps(body) if body is not None else None
        conn.request(method, path, body=payload, headers=headers)
        response = conn.getresponse()
        raw = response.read().decode("utf-8", "replace")
        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError:
            parsed = {}
        return response.status, parsed, raw
    finally:
        conn.close()


class Server:
    def __init__(self, state: Path, enroll_port: int, mtls_port: int, root: Path):
        self.log_path = root / "ca-server.log"
        self.err_path = root / "ca-server.err"
        self.log_file = open(self.log_path, "w")
        self.err_file = open(self.err_path, "w")
        self.proc = subprocess.Popen(
            [str(CA), "serve", "--state-dir", str(state), "--enroll-listen", f"127.0.0.1:{enroll_port}", "--mtls-listen", f"127.0.0.1:{mtls_port}"],
            stdout=self.log_file, stderr=self.err_file, start_new_session=True,
        )

    def wait_ready(self, enroll_port: int, mtls_port: int) -> bool:
        deadline = time.time() + 10
        while time.time() < deadline:
            if self.proc.poll() is not None:
                return False
            if port_open(enroll_port) and port_open(mtls_port):
                return True
            time.sleep(0.05)
        return False

    def log(self) -> str:
        self.log_file.flush()
        return self.log_path.read_text() if self.log_path.exists() else ""

    def err(self) -> str:
        self.err_file.flush()
        return self.err_path.read_text() if self.err_path.exists() else ""

    def events(self, event: str) -> list[dict]:
        found = []
        for line in self.log().splitlines():
            try:
                value = json.loads(line)
            except json.JSONDecodeError:
                continue
            if value.get("event") == event:
                found.append(value)
        return found

    def stop(self) -> None:
        if self.proc.poll() is None:
            try:
                os.killpg(os.getpgid(self.proc.pid), signal.SIGTERM)
            except ProcessLookupError:
                pass
            try:
                self.proc.wait(6)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(os.getpgid(self.proc.pid), signal.SIGKILL)
                except ProcessLookupError:
                    pass
                self.proc.wait(4)
        self.log_file.close()
        self.err_file.close()


class FaultProxy(threading.Thread):
    """Real TCP relay that forwards the request and drops the response once the
    TLS client has sent application data after the server handshake."""

    def __init__(self, listen_port: int, target_port: int):
        super().__init__(daemon=True)
        self.listen_port = listen_port
        self.target_port = target_port
        self.stop_flag = False
        self.forwarded_request = False
        self.saw_server_response = False
        self.ready = threading.Event()
        self.lock = threading.Lock()
        self.listener: socket.socket | None = None
        self.client: socket.socket | None = None

    def run(self) -> None:
        listener = socket.socket()
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(("127.0.0.1", self.listen_port))
        listener.listen(1)
        listener.settimeout(10)
        self.listener = listener
        self.ready.set()
        try:
            client, _ = listener.accept()
            self.client = client
            server = socket.create_connection(("127.0.0.1", self.target_port), timeout=5)
            client.setblocking(False)
            server.setblocking(False)
            server_sent = False
            request_seen = False
            drop_deadline: float | None = None
            deadline = time.time() + 12
            while time.time() < deadline and not self.stop_flag:
                readable, _, _ = select.select([client, server], [], [], 0.05)
                if client in readable:
                    try:
                        data = client.recv(65536)
                    except (BlockingIOError, OSError):
                        data = b""
                    if not data:
                        break
                    try:
                        server.sendall(data)
                    except OSError:
                        break
                    with self.lock:
                        if server_sent and not request_seen:
                            request_seen = True
                            self.forwarded_request = True
                            drop_deadline = time.time() + 0.4
                if server in readable:
                    try:
                        data = server.recv(65536)
                    except (BlockingIOError, OSError):
                        data = b""
                    if not data:
                        break
                    if request_seen:
                        # Response path: swallow it. The server has already received the request.
                        with self.lock:
                            self.saw_server_response = True
                        continue
                    try:
                        client.sendall(data)
                    except OSError:
                        break
                    server_sent = True
                if drop_deadline is not None and time.time() >= drop_deadline:
                    break
            try:
                client.close()
            except OSError:
                pass
            try:
                server.close()
            except OSError:
                pass
        except OSError:
            pass
        finally:
            try:
                listener.close()
            except OSError:
                pass

    def close(self) -> None:
        self.stop_flag = True
        try:
            if self.listener is not None:
                self.listener.close()
        except OSError:
            pass


def main() -> int:
    if not (AGENT.exists() and CA.exists()):
        print("W2_ENROLL_E2E=BLOCKED missing eq-agent or eq-agent-ca")
        return 2
    root = Path(tempfile.mkdtemp(prefix="w2-enroll-", dir="/tmp"))
    state = root / "state"
    server: Server | None = None
    proxy: FaultProxy | None = None
    try:
        # 1. Initialize internal CA + separate TLS CA/server identity.
        rc, init, out, err = run_json([str(CA), "init", "--state-dir", str(state)])
        check("CA init succeeds via real component", rc == 0 and init.get("ok") is True, f"rc={rc}")
        SECRET_TEXTS.extend([out, err])
        ca_key = state / "ca.key"
        ca_crt = state / "ca.crt"
        tls_ca_key = state / "tls-ca.key"
        tls_ca_crt = state / "tls-ca.crt"
        server_key = state / "server.key"
        server_crt = state / "server.crt"
        check("state dir 0700 and private keys 0600 distinct", mode(state) == 0o700 and all(mode(p) == 0o600 for p in (ca_key, tls_ca_key, server_key)) and all(mode(p) == 0o644 for p in (ca_crt, tls_ca_crt, server_crt)))
        key_hashes = {sha256_file(p) for p in (ca_key, tls_ca_key, server_key)}
        check("signing CA, TLS CA and server TLS keys are distinct", len(key_hashes) == 3)
        check("init output never contains private keys", "PRIVATE KEY" not in out + err)
        check("tokens/enrollments dirs are 0700", mode(state / "tokens") == 0o700 and mode(state / "enrollments") == 0o700)
        rc, init2, out2, err2 = run_json([str(CA), "init", "--state-dir", str(state)])
        check("second CA init refused without overwrite", rc != 0 and "already_initialized" in (out2 + err2) and sha256_file(ca_key) in key_hashes)
        rc, show, out, err = run_json([str(CA), "show", "--state-dir", str(state)])
        check("CA show works and has no private material", rc == 0 and show.get("ok") is True and show.get("ca_certificate_sha256") == pem_der_sha256(ca_crt) and "PRIVATE KEY" not in out + err)

        # 2. Start the real enrollment + mTLS control service.
        enroll_port = free_port()
        mtls_port = free_port()
        server = Server(state, enroll_port, mtls_port, root)
        check("enrollment and mTLS control listeners start", server.wait_ready(enroll_port, mtls_port), f"enroll_port={enroll_port} mtls_port={mtls_port}")
        check("server startup log contains no private material", "PRIVATE KEY" not in server.log() + server.err())

        # Unauthenticated route limits.
        try:
            status, _, _ = raw_https(enroll_port, tls_ca_crt, "GET", "/v1/control/ping")
            route_limited = status == 404
        except (ssl.SSLError, OSError):
            route_limited = False
        check("enrollment listener exposes only enroll endpoint (control path 404)", route_limited)
        try:
            status, _, _ = raw_https(enroll_port, tls_ca_crt, "GET", "/v1/agent/enroll")
            method_limited = status == 405
        except (ssl.SSLError, OSError):
            method_limited = False
        check("enrollment endpoint rejects non-POST", method_limited)
        try:
            raw_https(mtls_port, tls_ca_crt, "GET", "/v1/control/ping")
            no_cert_rejected = False
        except (ssl.SSLError, OSError, http.client.HTTPException):
            no_cert_rejected = True
        check("control listener requires a verified client certificate (mTLS)", no_cert_rejected)

        host_id = root / "host-id"
        host_id.write_text("w2-enroll-host-0001\n")
        os.chmod(host_id, 0o600)
        SECRET_TEXTS.append(host_id.read_text().strip())
        rc, fp_data, out, err = run_json([str(AGENT), "--format", "json", "host-fingerprint", "--host-id-file", str(host_id)])
        fingerprint = fp_data.get("host_fingerprint", "")
        check("agent computes public host fingerprint without printing host id", rc == 0 and len(fingerprint) == 64 and all(c in "0123456789abcdef" for c in fingerprint) and "w2-enroll-host-0001" not in out + err)

        def new_identity(name: str, common: str) -> tuple[Path, Path, str]:
            identity = root / f"id-{name}"
            rc, data, out2, err2 = run_json([str(AGENT), "--format", "json", "--identity-dir", str(identity), "identity", "init", "--common-name", common])
            if rc != 0:
                raise RuntimeError(f"identity init {name} failed: {err2[:100]}")
            key_hash = sha256_file(identity / "agent.key")
            return identity, identity / "agent.csr", key_hash

        def create_token(name: str, context: str, agent_id: str, csr: Path | None = None, ttl: int = 600, fp: str = fingerprint) -> tuple[Path, dict]:
            token_file = root / f"token-{name}"
            args = [str(CA), "token", "create", "--state-dir", str(state), "--context-id", context, "--host-fingerprint", fp, "--agent-id", agent_id, "--out", str(token_file)]
            if csr is not None:
                args += ["--csr-file", str(csr)]
            if ttl != 600:
                args += ["--ttl-seconds", str(ttl)]
            rc2, data2, out2, err2 = run_json(args)
            if rc2 != 0:
                raise RuntimeError(f"token create {name} failed: {out2[:100]} {err2[:100]}")
            secret = token_file.read_text().strip() if token_file.exists() else ""
            SECRET_TEXTS.append(secret)
            SECRET_TEXTS.extend([out2, err2])
            return token_file, data2

        def enroll(identity: Path, token_file: Path, context: str = "ctx-w2", ca_file: Path | None = None, host_file: Path | None = None, url: str | None = None, timeout_ms: int = 4000) -> tuple[int, dict, str, str]:
            args = [
                str(AGENT), "--format", "json", "--identity-dir", str(identity), "enroll",
                "--enroll-url", url or f"https://localhost:{enroll_port}/v1/agent/enroll",
                "--enroll-ca-file", str(ca_file or tls_ca_crt),
                "--enroll-token-file", str(token_file),
                "--context-id", context,
                "--host-id-file", str(host_file or host_id),
                "--timeout-ms", str(timeout_ms), "--connect-timeout-ms", "1500",
            ]
            rc2, data2, out2, err2 = run_json(args, timeout=30)
            SECRET_TEXTS.extend([out2, err2])
            return rc2, data2, out2, err2

        def auth_errors(data: dict) -> tuple[str, str, int | None]:
            error = data.get("error", {}) if isinstance(data, dict) else {}
            return str(error.get("kind", "")), str(error.get("code", "")), error.get("http_status")

        def mTLS_remote(identity: Path) -> tuple[int, dict, str, str]:
            dummy = root / "local-admin.token"
            if not dummy.exists():
                dummy.write_text("local-admin-token-enroll-must-not-leak\n")
                os.chmod(dummy, 0o600)
                SECRET_TEXTS.append("local-admin-token-enroll-must-not-leak")
            rc2, data2, out2, err2 = run_json([
                str(AGENT), "--format", "json",
                "--remote-url", f"https://localhost:{mtls_port}/v1/control/ping",
                "--remote-ca-file", str(tls_ca_crt),
                "--remote-client-ca-file", str(ca_crt),
                "--remote-identity-dir", str(identity),
                "--token-file", str(dummy),
                "--socket", str(root / "unused-local.sock"),
                "remote",
            ])
            SECRET_TEXTS.extend([out2, err2])
            return rc2, data2, out2, err2

        # 3. Main flow: token bound to CSR A, CSR mismatch B rejected without consuming, A issued/installed/mTLS.
        id_a, csr_a, key_a_hash = new_identity("main", "w2-enroll-agent")
        id_b, csr_b, _ = new_identity("csr-other", "w2-enroll-agent")
        token_a, tok_a = create_token("main", "ctx-w2", "w2-enroll-agent", csr=csr_a)
        secret_a = token_a.read_text().strip()
        tok_a_record = state / "tokens" / f"{tok_a['token_id']}.json"
        record_text = tok_a_record.read_text()
        check("token file is 0600 and state record 0600", mode(token_a) == 0o600 and mode(tok_a_record) == 0o600)
        check("token create output does not contain token secret", secret_a.startswith(TOKEN_PREFIX) and secret_a not in json.dumps(tok_a) and secret_a not in out)
        check("state stores a hash, never the plaintext token", secret_a not in record_text and '"token_hash"' in record_text and tok_a.get("max_ttl_seconds") == 600)

        rc_b, data_b, _, _ = enroll(id_b, token_a)
        kind_b, code_b, _ = auth_errors(data_b)
        check("token bound to CSR A rejects different CSR B (csr_mismatch)", rc_b == 4 and kind_b == "enroll_rejected" and code_b == "csr_mismatch", f"rc={rc_b} code={code_b}")
        claim_a = state / "tokens" / f"{tok_a['token_id']}.claim"
        check("CSR mismatch does not consume token or install a certificate", not claim_a.exists() and not (id_b / "agent.crt").exists())

        rc_a, enrolled_a, out_a, err_a = enroll(id_a, token_a)
        check("real agent enrolls with token + CSR and installs issued certificate", rc_a == 0 and enrolled_a.get("ok") is True and enrolled_a.get("state") == "enrolled" and (id_a / "agent.crt").is_file(), f"rc={rc_a}")
        check("agent private key unchanged and still 0600", sha256_file(id_a / "agent.key") == key_a_hash and mode(id_a / "agent.key") == 0o600)
        check("CA private keys are not present in agent identity dir", not any(p.name in ("ca.key", "tls-ca.key", "server.key") for p in id_a.iterdir()))
        check("CA/client/server keys remain distinct after enrollment", len({sha256_file(ca_key), sha256_file(tls_ca_key), sha256_file(server_key), sha256_file(id_a / "agent.key")}) == 4)
        check("CA anchors and issued cert installed with public permissions", mode(id_a / "agent.crt") == 0o644 and mode(id_a / "agent-ca.crt") == 0o644 and mode(id_a / "server-ca.crt") == 0o644 and (id_a / "agent-ca.crt").read_bytes() == ca_crt.read_bytes() and (id_a / "server-ca.crt").read_bytes() == tls_ca_crt.read_bytes())
        info_a = cert_info(id_a / "agent.crt")
        check("issued certificate has agent CN, SAN agent:<id>, clientAuth EKU", "CN=w2-enroll-agent" in info_a.get("subject", "") and info_a.get("san") is True and info_a.get("client_auth") is True and "ExyonQ Internal Agent CA" in info_a.get("issuer", ""), info_a.get("subject", ""))
        check("issued certificate fingerprint/serial match enrollment report", pem_der_sha256(id_a / "agent.crt") == enrolled_a.get("certificate_sha256") and info_a.get("serial") == enrolled_a.get("serial_hex", "").upper())
        rc_verify, vout, verr = run(["openssl", "verify", "-CAfile", str(ca_crt), "-purpose", "sslclient", str(id_a / "agent.crt")])
        check("openssl verify accepts issued certificate for sslclient", rc_verify == 0)
        val_days = (int(enrolled_a.get("not_after_unix", 0)) - int(enrolled_a.get("not_before_unix", 0))) / 86400.0
        check("issued certificate validity <= 90 days (+ small skew)", 89.9 <= val_days <= 90.1, f"days={val_days:.2f}")
        check("enrollment output has no token, private key or CA key", secret_a not in out_a + err_a and "PRIVATE KEY" not in out_a + err_a and sha256_file(ca_key) not in out_a)
        check("one claim and one stored issued enrollment exist", claim_a.is_file() and mode(claim_a) == 0o600 and (state / "enrollments" / f"{tok_a['token_id']}.json").is_file())

        # Reuse same token with different CSR after issuance -> token_consumed; no second cert.
        rc_used, data_used, _, _ = enroll(id_b, token_a)
        kind_u, code_u, _ = auth_errors(data_used)
        check("used token with another CSR is rejected as token_consumed", rc_used == 4 and kind_u == "enroll_rejected" and code_u == "token_consumed", f"rc={rc_used} code={code_u}")
        check("second CSR receives no certificate and existing enrollment remains the only issued one", not (id_b / "agent.crt").exists() and len(list((state / "enrollments").glob("*.json"))) == 1)

        # Subsequent real HTTP/2 mTLS with issued identity.
        rc_remote, remote_a, out_r, err_r = mTLS_remote(id_a)
        check("post-enrollment mTLS HTTP/2 request succeeds", rc_remote == 0 and remote_a.get("ok") is True and remote_a.get("remote", {}).get("http_version") == "HTTP/2.0" and remote_a.get("remote", {}).get("alpn") == "h2" and remote_a.get("remote", {}).get("status") == 200 and remote_a.get("remote", {}).get("tls_version") == "TLSv1.3", f"rc={rc_remote} remote={remote_a.get('remote', {}).get('http_version')}")
        time.sleep(0.2)
        control_events = server.events("control_request")
        check("server authenticated the issued client certificate on mTLS", any(e.get("status") == 200 and e.get("client_certificate_sha256") == enrolled_a.get("certificate_sha256") and e.get("client_common_name") == "w2-enroll-agent" for e in control_events), str(control_events[-1:] if control_events else []))
        check("mTLS output has no token or private key", secret_a not in out_r + err_r and TOKEN_PREFIX not in out_r and "PRIVATE KEY" not in out_r + err_r)

        # Raw mTLS client cert reachability (HTTP/1.1) verifies endpoint auth independent of agent.
        try:
            status_raw, data_raw, _ = raw_https(mtls_port, tls_ca_crt, "GET", "/v1/control/ping", cert=id_a / "agent.crt", key=id_a / "agent.key")
            check("raw mTLS request with issued cert returns authenticated ping", status_raw == 200 and data_raw.get("authenticated") is True and data_raw.get("client_certificate_sha256") == enrolled_a.get("certificate_sha256"))
        except (ssl.SSLError, OSError, http.client.HTTPException) as exc:
            check("raw mTLS request with issued cert returns authenticated ping", False, type(exc).__name__)
        try:
            status_ctrl, _, _ = raw_https(mtls_port, tls_ca_crt, "POST", "/v1/agent/enroll", body={}, cert=id_a / "agent.crt", key=id_a / "agent.key")
            check("mTLS control listener does not expose enrollment endpoint", status_ctrl == 404)
        except (ssl.SSLError, OSError, http.client.HTTPException):
            check("mTLS control listener does not expose enrollment endpoint", False)

        # Wrong CA role checks: server trust uses tls-ca only; client validation uses agent CA only.
        dummy = root / "local-admin.token"
        dummy.write_text("local-admin-token-enroll-must-not-leak\n")
        os.chmod(dummy, 0o600)
        rc_wrong_server, data_wrong_server, _, _ = run_json([str(AGENT), "--format", "json", "--remote-url", f"https://localhost:{mtls_port}/v1/control/ping", "--remote-ca-file", str(ca_crt), "--remote-client-ca-file", str(ca_crt), "--remote-identity-dir", str(id_a), "--token-file", str(dummy), "--socket", str(root / "unused.sock"), "remote"])
        check("agent CA is not accepted as remote server trust CA", rc_wrong_server == 5 and data_wrong_server.get("error", {}).get("kind") == "tls", f"rc={rc_wrong_server} kind={data_wrong_server.get('error', {}).get('kind')}")
        rc_wrong_client, data_wrong_client, _, _ = run_json([str(AGENT), "--format", "json", "--remote-url", f"https://localhost:{mtls_port}/v1/control/ping", "--remote-ca-file", str(tls_ca_crt), "--remote-client-ca-file", str(tls_ca_crt), "--remote-identity-dir", str(id_a), "--token-file", str(dummy), "--socket", str(root / "unused.sock"), "remote"])
        check("TLS CA is not accepted to validate the agent identity", rc_wrong_client == 2 and data_wrong_client.get("error", {}).get("kind") == "identity", f"rc={rc_wrong_client} kind={data_wrong_client.get('error', {}).get('kind')}")

        # 4. Context and host fingerprint binding.
        id_ctx, csr_ctx, _ = new_identity("ctx", "ctx-agent")
        token_ctx, tok_ctx = create_token("ctx", "ctx-A", "ctx-agent", csr=csr_ctx)
        rc_badctx, data_badctx, _, _ = enroll(id_ctx, token_ctx, context="ctx-B")
        k, c, _ = auth_errors(data_badctx)
        check("token bound to context A rejects context B", rc_badctx == 4 and c == "context_mismatch", f"rc={rc_badctx} code={c}")
        check("context mismatch does not consume token", not (state / "tokens" / f"{tok_ctx['token_id']}.claim").exists() and not (id_ctx / "agent.crt").exists())
        rc_goodctx, data_goodctx, _, _ = enroll(id_ctx, token_ctx, context="ctx-A")
        check("same token still enrolls under bound context A", rc_goodctx == 0 and (id_ctx / "agent.crt").is_file())

        host_other = root / "host-id-other"
        host_other.write_text("w2-enroll-host-other\n")
        os.chmod(host_other, 0o600)
        SECRET_TEXTS.append("w2-enroll-host-other")
        id_host, csr_host, _ = new_identity("host", "host-agent")
        token_host, tok_host = create_token("host", "ctx-w2", "host-agent", csr=csr_host)
        rc_badhost, data_badhost, _, _ = enroll(id_host, token_host, host_file=host_other)
        k, c, _ = auth_errors(data_badhost)
        check("token bound to host fingerprint rejects another host id", rc_badhost == 4 and c == "host_fingerprint_mismatch", f"rc={rc_badhost} code={c}")
        check("host mismatch does not consume token", not (state / "tokens" / f"{tok_host['token_id']}.claim").exists())
        rc_goodhost, data_goodhost, _, _ = enroll(id_host, token_host)
        check("same token still enrolls from bound host fingerprint", rc_goodhost == 0 and (id_host / "agent.crt").is_file())

        # 5. Agent identity mismatch.
        id_m, csr_m, _ = new_identity("agent-mismatch", "wrong-agent")
        token_m, tok_m = create_token("agent-mismatch", "ctx-w2", "expected-agent")
        rc_m, data_m, _, _ = enroll(id_m, token_m)
        k, c, _ = auth_errors(data_m)
        check("CSR common name not matching token agent identity is rejected", rc_m == 4 and c == "agent_mismatch", f"rc={rc_m} code={c}")
        check("agent mismatch does not consume token or install cert", not (state / "tokens" / f"{tok_m['token_id']}.claim").exists() and not (id_m / "agent.crt").exists())
        id_m2, csr_m2, _ = new_identity("agent-expected", "expected-agent")
        # token_m was bound to no CSR; a CSR with the expected agent identity can use it.
        rc_m2, data_m2, _, _ = enroll(id_m2, token_m)
        check("unused token remains usable for the expected agent identity", rc_m2 == 0 and (id_m2 / "agent.crt").is_file())

        # 6. Expired token, invalid token, TTL limit.
        id_exp, csr_exp, _ = new_identity("expired", "expired-agent")
        token_exp, tok_exp = create_token("expired", "ctx-w2", "expired-agent", csr=csr_exp, ttl=1)
        check("token TTL is stored as at most 10 minutes", tok_exp.get("ttl_seconds") == 1 and tok_exp.get("expires_at_unix", 0) - tok_exp.get("created_at_unix", 0) == 1)
        time.sleep(1.4)
        rc_exp, data_exp, _, _ = enroll(id_exp, token_exp)
        k, c, _ = auth_errors(data_exp)
        check("expired token is rejected", rc_exp == 4 and c == "token_expired", f"rc={rc_exp} code={c}")
        check("expired token leaves no claim/cert", not (state / "tokens" / f"{tok_exp['token_id']}.claim").exists() and not (id_exp / "agent.crt").exists())
        rc_ttl, _, out_ttl, err_ttl = run_json([str(CA), "token", "create", "--state-dir", str(state), "--context-id", "ctx-w2", "--host-fingerprint", fingerprint, "--agent-id", "ttl-agent", "--ttl-seconds", "601", "--out", str(root / "token-too-long")])
        check("token TTL above 600 seconds is rejected", rc_ttl != 0 and not (root / "token-too-long").exists())
        bad_token = root / "token-invalid"
        bad_token.write_text("eqt1.00000000000000000000000000000000.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n")
        os.chmod(bad_token, 0o600)
        SECRET_TEXTS.append(bad_token.read_text().strip())
        id_inv, _, _ = new_identity("invalid-token", "invalid-agent")
        rc_inv, data_inv, _, _ = enroll(id_inv, bad_token)
        k, c, _ = auth_errors(data_inv)
        check("unknown token is rejected as token_invalid", rc_inv == 4 and c == "token_invalid", f"rc={rc_inv} code={c}")
        check("invalid token installs nothing", not (id_inv / "agent.crt").exists())

        # 7. Invalid CSR at the server (malformed and corrupted signature); token not consumed.
        id_raw, csr_raw, key_raw_hash = new_identity("raw-csr", "raw-agent")
        token_raw, tok_raw = create_token("raw-csr", "ctx-w2", "raw-agent")
        rc_raw, raw_resp, _ = raw_https(enroll_port, tls_ca_crt, "POST", "/v1/agent/enroll", body={"token": token_raw.read_text().strip(), "context_id": "ctx-w2", "host_fingerprint": fingerprint, "csr_pem": "not a csr"})
        check("malformed CSR is rejected by server as invalid_csr", rc_raw == 400 and raw_resp.get("code") == "invalid_csr", f"status={rc_raw} code={raw_resp.get('code')}")
        pem_lines = csr_raw.read_text().splitlines()
        der = base64.b64decode("".join(line for line in pem_lines if not line.startswith("-----")))
        corrupted = bytearray(der)
        corrupted[-1] ^= 0x5A
        corrupt_b64 = base64.b64encode(bytes(corrupted)).decode()
        corrupt_pem = "-----BEGIN CERTIFICATE REQUEST-----\n" + "\n".join(corrupt_b64[i:i+64] for i in range(0, len(corrupt_b64), 64)) + "\n-----END CERTIFICATE REQUEST-----\n"
        rc_sig, raw_sig, _ = raw_https(enroll_port, tls_ca_crt, "POST", "/v1/agent/enroll", body={"token": token_raw.read_text().strip(), "context_id": "ctx-w2", "host_fingerprint": fingerprint, "csr_pem": corrupt_pem})
        check("CSR with corrupted signature is rejected as invalid_csr", rc_sig == 400 and raw_sig.get("code") == "invalid_csr", f"status={rc_sig} code={raw_sig.get('code')}")
        check("invalid CSR attempts do not consume token", not (state / "tokens" / f"{tok_raw['token_id']}.claim").exists())
        rc_raw_ok, data_raw_ok, _, _ = enroll(id_raw, token_raw)
        check("same token still enrolls with valid signature CSR", rc_raw_ok == 0 and (id_raw / "agent.crt").is_file())

        # 8. Concurrent enrollments with same token and different CSRs: exactly one identity issued.
        id_r1, csr_r1, key_r1 = new_identity("race1", "race-agent")
        id_r2, csr_r2, key_r2 = new_identity("race2", "race-agent")
        token_race, tok_race = create_token("race", "ctx-w2", "race-agent")
        race_secret = token_race.read_text().strip()
        def race_args(identity: Path) -> list[str]:
            return [
                str(AGENT), "--format", "json", "--identity-dir", str(identity), "enroll",
                "--enroll-url", f"https://localhost:{enroll_port}/v1/agent/enroll",
                "--enroll-ca-file", str(tls_ca_crt), "--enroll-token-file", str(token_race),
                "--context-id", "ctx-w2", "--host-id-file", str(host_id),
                "--timeout-ms", "5000", "--connect-timeout-ms", "1500",
            ]
        p1 = subprocess.Popen(race_args(id_r1), stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        p2 = subprocess.Popen(race_args(id_r2), stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        out1, err1 = p1.communicate(timeout=20)
        out2, err2 = p2.communicate(timeout=20)
        SECRET_TEXTS.extend([out1, err1, out2, err2])
        results = [(p1.returncode, out1, err1), (p2.returncode, out2, err2)]
        ok_count = sum(1 for code, _, _ in results if code == 0)
        fail_count = sum(1 for code, _, _ in results if code == 4)
        failed_data = [json.loads(o.strip().splitlines()[-1]) for code, o, _ in results if code == 4 and o.strip()]
        failed_codes = [d.get("error", {}).get("code") for d in failed_data]
        check("concurrent same-token enrollments: exactly one succeeds", ok_count == 1 and fail_count == 1, f"rcs={[c for c, _, _ in results]}")
        check("concurrent loser is rejected as token_consumed", failed_codes == ["token_consumed"], str(failed_codes))
        issued_dirs = [d for d in (id_r1, id_r2) if (d / "agent.crt").is_file()]
        check("concurrent enrollment installs exactly one certificate", len(issued_dirs) == 1 and len(list((state / "enrollments").glob(f"{tok_race['token_id']}.json"))) == 1)
        enroll_records_race = list((state / "enrollments").glob(f"{tok_race['token_id']}.json"))
        check("concurrent winner private key unchanged", (sha256_file(id_r1 / "agent.key") == key_r1 and sha256_file(id_r2 / "agent.key") == key_r2))
        check("concurrent output has no token or private key", all(race_secret not in (o + e) and "PRIVATE KEY" not in (o + e) for _, o, e in results))

        # 9. TLS trust failure: explicit CA required; no insecure fallback; token not consumed.
        id_tls, csr_tls, _ = new_identity("tlsfail", "tlsfail-agent")
        token_tls, tok_tls = create_token("tlsfail", "ctx-w2", "tlsfail-agent", csr=csr_tls)
        before_fail_requests = len(server.events("enroll_request"))
        rc_tls, data_tls, _, _ = enroll(id_tls, token_tls, ca_file=ca_crt)
        k, _, _ = auth_errors(data_tls)
        check("wrong TLS trust anchor fails closed without request", rc_tls == 5 and k == "tls" and not (id_tls / "agent.crt").exists() and len(server.events("enroll_request")) == before_fail_requests, f"rc={rc_tls} kind={k}")
        check("TLS trust failure does not consume token", not (state / "tokens" / f"{tok_tls['token_id']}.claim").exists())
        rc_tls_ok, data_tls_ok, _, _ = enroll(id_tls, token_tls)
        check("same token succeeds after configuring the correct server CA", rc_tls_ok == 0 and (id_tls / "agent.crt").is_file())

        # 10. Token file permissions and URL safety checks.
        open_token = root / "token-open"
        open_token.write_text(token_tls.read_text() if token_tls.exists() else "eqt1.00000000000000000000000000000000.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n")
        os.chmod(open_token, 0o644)
        id_perm, _, _ = new_identity("token-perm", "token-perm-agent")
        rc_perm, data_perm, _, _ = run_json([str(AGENT), "--format", "json", "--identity-dir", str(id_perm), "enroll", "--enroll-url", f"https://localhost:{enroll_port}/v1/agent/enroll", "--enroll-ca-file", str(tls_ca_crt), "--enroll-token-file", str(open_token), "--context-id", "ctx-w2", "--host-id-file", str(host_id)])
        check("token file 0644 is rejected before sending", rc_perm == 2 and data_perm.get("error", {}).get("kind") == "token_file" and not (id_perm / "agent.crt").exists())
        rc_http, data_http, _, _ = run_json([str(AGENT), "--format", "json", "--identity-dir", str(id_perm), "enroll", "--enroll-url", f"http://localhost:{enroll_port}/v1/agent/enroll", "--enroll-ca-file", str(tls_ca_crt), "--enroll-token-file", str(host_id), "--context-id", "ctx-w2", "--host-id-file", str(host_id)])
        check("plaintext HTTP enrollment URL is rejected", rc_http == 2 and data_http.get("error", {}).get("kind") == "config")
        rc_query, data_query, _, _ = run_json([str(AGENT), "--format", "json", "--identity-dir", str(id_perm), "enroll", "--enroll-url", f"https://localhost:{enroll_port}/v1/agent/enroll?token=not-allowed", "--enroll-ca-file", str(tls_ca_crt), "--enroll-token-file", str(host_id), "--context-id", "ctx-w2", "--host-id-file", str(host_id)])
        check("enrollment URL with query/token is rejected", rc_query == 2 and data_query.get("error", {}).get("kind") == "config")

        # 11. Lost response after issuance: real fault proxy drops the response, token consumed, no retry, safe recovery.
        id_lost, csr_lost, key_lost_hash = new_identity("lost", "lost-agent")
        token_lost, tok_lost = create_token("lost", "ctx-w2", "lost-agent", csr=csr_lost)
        proxy_port = free_port()
        proxy = FaultProxy(proxy_port, enroll_port)
        proxy.ready.wait(2)
        proxy.start()
        time.sleep(0.2)
        rc_lost, data_lost, out_lost, err_lost = enroll(id_lost, token_lost, url=f"https://localhost:{proxy_port}/v1/agent/enroll", timeout_ms=3000)
        proxy.join(timeout=5)
        k, c, _ = auth_errors(data_lost)
        check("lost response reports enrollment_unknown (not success)", rc_lost == 3 and k == "enroll_unknown" and data_lost.get("state") == "enrollment_unknown" and not (id_lost / "agent.crt").exists(), f"rc={rc_lost} kind={k} state={data_lost.get('state')}")
        check("lost response output has no token or private key", "PRIVATE KEY" not in out_lost + err_lost and token_lost.read_text().strip() not in out_lost + err_lost)
        time.sleep(0.3)
        rc_retry, data_retry, _, _ = enroll(id_lost, token_lost)
        k, c, _ = auth_errors(data_retry)
        check("retry after lost response is rejected as token_consumed (no duplicate issuance)", rc_retry == 4 and c == "token_consumed" and not (id_lost / "agent.crt").exists(), f"rc={rc_retry} code={c}")
        rc_show, show_lost, out_show, err_show = run_json([str(CA), "enrollment", "show", "--state-dir", str(state), "--token-id", tok_lost["token_id"], "--cert-out", str(root / "recovered-lost.crt")])
        SECRET_TEXTS.extend([out_show, err_show])
        recovered = root / "recovered-lost.crt"
        check("management recovery reports issued certificate after lost response", rc_show == 0 and show_lost.get("ok") is True and show_lost.get("status") == "issued" and show_lost.get("certificate_file") == str(recovered) and recovered.is_file() and pem_der_sha256(recovered) == show_lost.get("certificate_sha256"))
        check("management recovery output contains no token or private key", token_lost.read_text().strip() not in out_show + err_show and "PRIVATE KEY" not in out_show + err_show)
        rc_vrec, _, _ = run(["openssl", "verify", "-CAfile", str(ca_crt), "-purpose", "sslclient", str(recovered)])
        check("recovered certificate verifies against client CA", rc_vrec == 0)
        rc_inst, data_inst, _, _ = run_json([str(AGENT), "--format", "json", "--identity-dir", str(id_lost), "identity", "install", "--cert-file", str(recovered), "--ca-file", str(ca_crt)])
        check("recovered certificate installs over the unchanged local key", rc_inst == 0 and data_inst.get("ok") is True and sha256_file(id_lost / "agent.key") == key_lost_hash and (id_lost / "agent.crt").is_file())
        time.sleep(0.1)
        rc_rec_remote, remote_rec, _, _ = mTLS_remote(id_lost)
        check("recovered identity connects over HTTP/2 mTLS", rc_rec_remote == 0 and remote_rec.get("remote", {}).get("http_version") == "HTTP/2.0" and remote_rec.get("remote", {}).get("status") == 200)

        # 12. Log / secret hygiene across server, management and agent outputs.
        server_log = server.log()
        server_err = server.err()
        check("server logs contain no enrollment token or private key", all(secret not in server_log + server_err for secret in SECRET_TEXTS if secret) and "PRIVATE KEY" not in server_log + server_err)
        check("CA state dir contains no plaintext token secret", all(secret not in (p.read_text(errors="ignore") if p.is_file() else "") for p in state.rglob("*") for secret in SECRET_TEXTS if secret and secret.startswith(TOKEN_PREFIX)))
        check("no agent identity dir contains a CA private key file", all(not any((p.name in ("ca.key", "tls-ca.key", "server.key")) for p in identity.iterdir()) for identity in root.glob("id-*") if identity.is_dir()))
        check("no private key material in any captured output", all("PRIVATE KEY" not in text for text in SECRET_TEXTS if isinstance(text, str)))
        check("server exposes only loopback listeners (observed by loopback-only client)", all(e.get("enroll_listen", "").startswith("127.0.0.1:") and e.get("mtls_listen", "").startswith("127.0.0.1:") for e in server.events("listening")))
        rc_603, data_603, _, _ = run_json([str(CA), "token", "create", "--state-dir", str(state), "--context-id", "ctx-w2", "--host-fingerprint", fingerprint, "--agent-id", "t", "--ttl-seconds", "601", "--out", str(root / "no")])
        check("invalid TTL request rejected without creating token", rc_603 != 0 and not (root / "no").exists())
    finally:
        if proxy is not None:
            proxy.close()
        if server is not None:
            server.stop()
        shutil.rmtree(root, ignore_errors=True)
    failed = sum(1 for _, ok in CHECKS if not ok)
    print(f"W2_ENROLL_E2E={'PASS' if failed == 0 else 'FAIL'} checks={len(CHECKS)} failed={failed}")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
