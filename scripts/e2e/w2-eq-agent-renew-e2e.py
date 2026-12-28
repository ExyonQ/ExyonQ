#!/usr/bin/env python3
"""W2-09 E2E: automatic leaf renewal with real eq-agent/eq-agent-ca.

Real component `eq-agent-ca` (state, enrollment/control listeners), real
`eq-agent` enroll/renew/remote-watch, mTLS control requests and OpenSSL.
Covers valid renewal before expiry, overlap and replacement, hot reload and
reconnection, bounded retry with a real TCP fault proxy, invalid/foreign/revoked
rejections, CRL with active+previous serials and backup/restore of renewal
state. No mocks, EQpanel, production material or private CA keys are committed.
"""
from __future__ import annotations

import base64
import hashlib
import http.client
import json
import os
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
CHECKS: list[tuple[str, bool]] = []
SECRET_TEXTS: list[str] = []
SECRET_VALUES: list[str] = []
READY: threading.Condition = threading.Condition()


def check(name: str, ok: bool, detail: str = "") -> None:
    CHECKS.append((name, ok))
    print(f"{'PASS' if ok else 'FAIL'} {name}" + (f" ({detail})" if detail else ""), flush=True)


def run(args: list[str], timeout: int = 45) -> tuple[int, str, str]:
    proc = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
    return proc.returncode, proc.stdout, proc.stderr


def run_json(args: list[str], timeout: int = 45) -> tuple[int, dict, str, str]:
    rc, out, err = run(args, timeout)
    data: dict = {}
    for text in (out, err):
        for line in reversed(text.strip().splitlines()):
            try:
                parsed = json.loads(line)
                if isinstance(parsed, dict):
                    data = parsed
                    break
            except json.JSONDecodeError:
                continue
        if data:
            break
    return rc, data, out, err


def mode(path: Path) -> int:
    return stat.S_IMODE(os.stat(path).st_mode)


def free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def pem_der_sha256(path: Path) -> str:
    lines = [line.strip() for line in path.read_text().splitlines() if not line.startswith("-----")]
    return hashlib.sha256(base64.b64decode("".join(lines))).hexdigest()


def raw_https(port: int, ca_file: Path, cert: Path | None, key: Path | None, path: str = "/v1/control/ping", timeout: float = 6) -> tuple[int, dict, str]:
    context = ssl.create_default_context(cafile=str(ca_file))
    if cert is not None and key is not None:
        context.load_cert_chain(certfile=str(cert), keyfile=str(key))
    conn = http.client.HTTPSConnection("localhost", port, context=context, timeout=timeout)
    try:
        conn.request("GET", path)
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
    def __init__(self, state: Path, enroll_port: int, mtls_port: int, root: Path, log_name: str):
        self.log_path = root / log_name
        self.err_path = root / (log_name + ".err")
        self.log_file = open(self.log_path, "w")
        self.err_file = open(self.err_path, "w")
        self.proc = subprocess.Popen(
            [str(CA), "serve", "--state-dir", str(state), "--enroll-listen", f"127.0.0.1:{enroll_port}", "--mtls-listen", f"127.0.0.1:{mtls_port}"],
            stdout=self.log_file, stderr=self.err_file, start_new_session=True,
        )

    def wait_ready(self, enroll_port: int, mtls_port: int) -> bool:
        deadline = time.time() + 10
        wanted = f"127.0.0.1:{enroll_port}"
        wanted_mtls = f"127.0.0.1:{mtls_port}"
        while time.time() < deadline:
            if self.proc.poll() is not None:
                return False
            for event in self.events("listening"):
                if event.get("enroll_listen") == wanted and event.get("mtls_listen") == wanted_mtls:
                    return True
            time.sleep(0.03)
        return False

    def text(self) -> str:
        if not self.log_file.closed:
            self.log_file.flush()
        return self.log_path.read_text() if self.log_path.exists() else ""

    def err(self) -> str:
        if not self.err_file.closed:
            self.err_file.flush()
        return self.err_path.read_text() if self.err_path.exists() else ""

    def events(self, event: str | None = None) -> list[dict]:
        found = []
        for line in self.text().splitlines():
            try:
                value = json.loads(line)
            except json.JSONDecodeError:
                continue
            if event is None or value.get("event") == event:
                found.append(value)
        return found

    def wait_event(self, predicate, timeout: float = 6.0) -> dict | None:
        deadline = time.time() + timeout
        while time.time() < deadline:
            for event in self.events():
                if predicate(event):
                    return event
            time.sleep(0.03)
        return None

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


class Watcher:
    def __init__(self, identity: Path, port: int, ca_file: Path, client_ca: Path, root: Path):
        self.events: list[dict] = []
        self.stderr = ""
        self.proc = subprocess.Popen(
            [
                str(AGENT), "--format", "json",
                "--remote-url", f"https://localhost:{port}/v1/control/ping",
                "--remote-ca-file", str(ca_file),
                "--remote-client-ca-file", str(client_ca),
                "--remote-identity-dir", str(identity),
                "--remote-timeout-ms", "3000",
                "--remote-connect-timeout-ms", "1000",
                "remote-watch", "--interval-ms", "250", "--backoff-base-ms", "100", "--backoff-max-ms", "400",
            ],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, bufsize=1, start_new_session=True,
        )
        self.root = root
        self._out = threading.Thread(target=self._read_out, daemon=True)
        self._err = threading.Thread(target=self._read_err, daemon=True)
        self._out.start()
        self._err.start()

    def _read_out(self) -> None:
        assert self.proc.stdout is not None
        for line in self.proc.stdout:
            line = line.rstrip("\n")
            try:
                value = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(value, dict):
                with READY:
                    self.events.append(value)
                    READY.notify_all()

    def _read_err(self) -> None:
        assert self.proc.stderr is not None
        self.stderr = self.proc.stderr.read()

    def wait_event(self, predicate, timeout: float = 10.0) -> dict | None:
        deadline = time.time() + timeout
        with READY:
            while True:
                for event in self.events:
                    if predicate(event):
                        return event
                remaining = deadline - time.time()
                if remaining <= 0:
                    return None
                READY.wait(min(remaining, 0.2))

    def count(self, event: str) -> int:
        return sum(1 for value in self.events if value.get("event") == event)

    def stop(self) -> int:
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
        self._out.join(timeout=2)
        self._err.join(timeout=2)
        return self.proc.returncode


class DropProxy:
    """Real TCP passthrough proxy; drops the first N connections then forwards."""

    def __init__(self, target_port: int, drop_connections: int):
        self.target_port = target_port
        self.drop_connections = drop_connections
        self.connections = 0
        self.lock = threading.Lock()
        self.closed = False
        self.listener = socket.socket()
        self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(16)
        self.listener.settimeout(0.2)
        self.port = self.listener.getsockname()[1]
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self) -> None:
        while not self.closed:
            try:
                client, _ = self.listener.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            with self.lock:
                self.connections += 1
                number = self.connections
            if number <= self.drop_connections:
                client.close()
                continue
            try:
                upstream = socket.create_connection(("127.0.0.1", self.target_port), timeout=4)
            except OSError:
                client.close()
                continue
            self._forward(client, upstream)

    def _forward(self, client: socket.socket, upstream: socket.socket) -> None:
        try:
            sockets = [client, upstream]
            while True:
                readable, _, _ = select.select(sockets, [], [], 5)
                if not readable:
                    continue
                for sock in readable:
                    data = sock.recv(65536)
                    if not data:
                        return
                    (upstream if sock is client else client).sendall(data)
        except OSError:
            return
        finally:
            try:
                client.close()
            except OSError:
                pass
            try:
                upstream.close()
            except OSError:
                pass

    def stop(self) -> None:
        self.closed = True
        try:
            self.listener.close()
        except OSError:
            pass
        self.thread.join(timeout=2)


def agent_json(base: list[str], args: list[str], timeout: int = 45) -> tuple[int, dict, str, str]:
    return run_json([str(AGENT), "--format", "json", *base, *args], timeout)


def main() -> int:
    if not (AGENT.exists() and CA.exists()):
        print("W2_RENEW_E2E=BLOCKED missing eq-agent or eq-agent-ca")
        return 2
    if run(["openssl", "version"])[0] != 0:
        print("W2_RENEW_E2E=BLOCKED missing openssl")
        return 2
    root = Path(tempfile.mkdtemp(prefix="w2-renew-", dir="/tmp"))
    state = root / "state"
    server: Server | None = None
    server2: Server | None = None
    watcher: Watcher | None = None
    proxies: list[DropProxy] = []
    try:
        # 1. CA with short-lived leaves so renewal is due immediately.
        rc, init, out, err = run_json([str(CA), "init", "--state-dir", str(state), "--agent-validity-days", "1"])
        SECRET_TEXTS.extend([out, err])
        check("CA init accepts 1-day agent validity without printing keys", rc == 0 and init.get("ok") is True and init.get("agent_validity_days") == 1 and "PRIVATE KEY" not in out + err)
        ca_crt = state / "ca.crt"
        ca_key = state / "ca.key"
        tls_ca_crt = state / "tls-ca.crt"
        enroll_port = free_port()
        mtls_port = free_port()
        server = Server(state, enroll_port, mtls_port, root, "ca-server.log")
        check("enrollment/control listeners start", server.wait_ready(enroll_port, mtls_port))

        host_id = root / "host-id"
        host_id.write_text("w2-renew-host-0001\n")
        os.chmod(host_id, 0o600)
        SECRET_VALUES.append(host_id.read_text().strip())
        rc, fp_data, out, err = run_json([str(AGENT), "--format", "json", "host-fingerprint", "--host-id-file", str(host_id)])
        fingerprint = fp_data["host_fingerprint"]
        check("host fingerprint computed", rc == 0 and len(fingerprint) == 64)

        identity = root / "id-agent"
        rc, id_data, out, err = agent_json(["--identity-dir", str(identity)], ["identity", "init", "--common-name", "renew-agent"])
        SECRET_TEXTS.extend([out, err])
        check("agent identity initialized", rc == 0 and id_data.get("ok") is True and mode(identity) == 0o700 and mode(identity / "agent.key") == 0o600)
        SECRET_VALUES.append((identity / "agent.key").read_text())

        token_file = root / "token-agent"
        rc, tok, out, err = run_json([
            str(CA), "token", "create", "--state-dir", str(state), "--context-id", "ctx-renew",
            "--host-fingerprint", fingerprint, "--agent-id", "renew-agent",
            "--csr-file", str(identity / "agent.csr"), "--out", str(token_file),
        ])
        SECRET_TEXTS.extend([out, err])
        check("one-time enrollment token created", rc == 0 and tok.get("ok") is True and mode(token_file) == 0o600)
        SECRET_VALUES.append(token_file.read_text().strip())

        rc, enrolled, out, err = agent_json(["--identity-dir", str(identity)], [
            "enroll", "--enroll-url", f"https://localhost:{enroll_port}/v1/agent/enroll",
            "--enroll-ca-file", str(tls_ca_crt), "--enroll-token-file", str(token_file),
            "--context-id", "ctx-renew", "--host-id-file", str(host_id), "--timeout-ms", "5000",
        ])
        SECRET_TEXTS.extend([out, err])
        check("agent enrolls with one-day certificate", rc == 0 and enrolled.get("ok") is True and (identity / "agent.crt").is_file())
        enrollment_id = enrolled["enrollment_id"]
        token_id = token_file.read_text().strip().split(".")[1]
        cert0 = root / "cert0.pem"
        shutil.copy2(identity / "agent.crt", cert0)
        sha0 = pem_der_sha256(cert0)
        key_sha = sha256_file(identity / "agent.key")
        csr_sha = sha256_file(identity / "agent.csr")
        check("initial leaf hash matches enrollment response", sha0 == enrolled["certificate_sha256"], f"{sha0[:12]}")

        status, body, _ = raw_https(mtls_port, tls_ca_crt, cert0, identity / "agent.key")
        check("initial control mTLS request authorized", status == 200 and body.get("client_certificate_sha256") == sha0)

        watcher = Watcher(identity, mtls_port, tls_ca_crt, ca_crt, root)
        online0 = watcher.wait_event(lambda e: e.get("event") == "remote_state" and e.get("state") == "online" and e.get("client_certificate_sha256") == sha0)
        check("remote-watch starts online with initial one-day leaf", online0 is not None and online0.get("remote", {}).get("status") == 200, json.dumps(online0)[:160])

        # 2. Renewal #1 before expiry: active -> new, previous -> old.
        time.sleep(1.2)
        rc, ren1, out, err = agent_json(["--identity-dir", str(identity)], [
            "renew", "--renew-url", f"https://localhost:{mtls_port}/v1/control/renew",
            "--renew-ca-file", str(tls_ca_crt), "--renew-before-seconds", "2592000",
            "--max-attempts", "3", "--retry-backoff-ms", "100", "--timeout-ms", "5000", "--connect-timeout-ms", "1000",
        ])
        SECRET_TEXTS.extend([out, err, json.dumps(ren1)])
        sha1 = ren1.get("certificate_sha256", "")
        check("valid renewal before expiry succeeds in one attempt", rc == 0 and ren1.get("ok") is True and ren1.get("state") == "renewed" and ren1.get("attempts") == 1 and ren1.get("previous_certificate_sha256") == sha0 and sha1 != sha0, json.dumps(ren1)[:200])
        cert1 = root / "cert1.pem"
        shutil.copy2(identity / "agent.crt", cert1)
        check("new leaf installed atomically; key and CSR unchanged", pem_der_sha256(identity / "agent.crt") == sha1 and sha256_file(identity / "agent.key") == key_sha and sha256_file(identity / "agent.csr") == csr_sha and mode(identity / "agent.crt") == 0o644 and mode(identity / "agent.key") == 0o600)
        check("renewal extends lifetime and changes serial", ren1.get("not_after_unix", 0) > enrolled.get("not_after_unix", 0) and ren1.get("serial_hex") != enrolled.get("serial_hex"), f"old={enrolled.get('not_after_unix')} new={ren1.get('not_after_unix')}")

        renewed_event = server.wait_event(lambda e: e.get("event") == "control_renewed" and e.get("enrollment_id") == enrollment_id)
        check("CA logs renewal with public hashes only", renewed_event is not None and renewed_event.get("previous_certificate_sha256") == sha0 and renewed_event.get("certificate_sha256") == sha1 and "PRIVATE KEY" not in server.text() and "PRIVATE KEY" not in server.err(), str(renewed_event)[:200])

        verify1 = run(["openssl", "verify", "-CAfile", str(ca_crt), "-purpose", "sslclient", str(cert1)])
        check("OpenSSL verifies renewed leaf against internal CA", verify1[0] == 0 and "OK" in verify1[1] + verify1[2], (verify1[1] + verify1[2]).strip()[-120:])

        reload1 = watcher.wait_event(lambda e: e.get("event") == "identity_reloaded" and e.get("client_certificate_sha256") == sha1)
        check("remote-watch hot-reloads and reconnects with renewed leaf", reload1 is not None and reload1.get("previous_client_certificate_sha256") == sha0 and reload1.get("connection_state") == "online" and reload1.get("remote", {}).get("status") == 200 and reload1.get("remote", {}).get("http_version") == "HTTP/2.0", json.dumps(reload1)[:220])
        check("remote-watch process stays alive across renewal", watcher.proc.poll() is None and watcher.count("identity_rejected") == 0)

        status_new, body_new, _ = raw_https(mtls_port, tls_ca_crt, cert1, identity / "agent.key")
        check("new leaf authenticates control mTLS", status_new == 200 and body_new.get("client_certificate_sha256") == sha1 and body_new.get("enrollment_id") == enrollment_id)

        status_old, body_old, _ = raw_https(mtls_port, tls_ca_crt, cert0, identity / "agent.key")
        check("previous leaf remains authorized during overlap", status_old == 200 and body_old.get("client_certificate_sha256") == sha0)

        rc, remote, out, err = agent_json([
            "--remote-url", f"https://localhost:{mtls_port}/v1/control/ping",
            "--remote-ca-file", str(tls_ca_crt), "--remote-identity-dir", str(identity),
            "--remote-client-ca-file", str(ca_crt),
        ], ["remote"])
        SECRET_TEXTS.extend([out, err])
        check("eq-agent remote one-shot succeeds with newly installed leaf", rc == 0 and remote.get("ok") is True and remote.get("remote", {}).get("status") == 200 and remote.get("remote", {}).get("http_version") == "HTTP/2.0")

        # 3. Renewal #2: active becomes previous, the older overlap leaf is dropped.
        rc, ren2, out, err = agent_json(["--identity-dir", str(identity)], [
            "renew", "--renew-url", f"https://localhost:{mtls_port}/v1/control/renew",
            "--renew-ca-file", str(tls_ca_crt), "--max-attempts", "3", "--retry-backoff-ms", "50",
        ])
        SECRET_TEXTS.extend([out, err])
        sha2 = ren2.get("certificate_sha256", "")
        check("second renewal rotates active leaf and keeps previous one", rc == 0 and ren2.get("state") == "renewed" and ren2.get("previous_certificate_sha256") == sha1 and sha2 != sha1, json.dumps(ren2)[:180])
        cert2 = root / "cert2.pem"
        shutil.copy2(identity / "agent.crt", cert2)
        reload2 = watcher.wait_event(lambda e: e.get("event") == "identity_reloaded" and e.get("client_certificate_sha256") == sha2)
        check("remote-watch adopts second renewal", reload2 is not None and reload2.get("previous_client_certificate_sha256") == sha1 and reload2.get("remote", {}).get("status") == 200)
        status_dropped, body_dropped, _ = raw_https(mtls_port, tls_ca_crt, cert0, identity / "agent.key")
        check("older overlap leaf is rejected after next renewal", status_dropped == 403 and body_dropped.get("code") == "identity_not_enrolled", f"{status_dropped} {body_dropped.get('code')}")
        status_prev, _, _ = raw_https(mtls_port, tls_ca_crt, cert1, identity / "agent.key")
        check("immediately previous leaf remains valid during new overlap", status_prev == 200)

        # 4. Outside the local renewal window: success no-op, no network/no replacement.
        rc, notdue, out, err = agent_json(["--identity-dir", str(identity)], [
            "renew", "--renew-url", "https://localhost:1/v1/control/renew",
            "--renew-ca-file", str(tls_ca_crt), "--renew-before-seconds", "60",
        ])
        SECRET_TEXTS.extend([out, err])
        check("outside renewal window is a successful not_due no-op without network", rc == 0 and notdue.get("ok") is True and notdue.get("state") == "not_due" and notdue.get("attempts") == 0 and notdue.get("certificate_sha256") == sha2 and pem_der_sha256(identity / "agent.crt") == sha2, json.dumps(notdue)[:180])

        # 5. Transient failure: real proxy drops the first TCP connection, then forwards.
        proxy = DropProxy(mtls_port, 1)
        proxies.append(proxy)
        rc, retry, out, err = agent_json(["--identity-dir", str(identity)], [
            "renew", "--renew-url", f"https://localhost:{proxy.port}/v1/control/renew",
            "--renew-ca-file", str(tls_ca_crt), "--max-attempts", "3", "--retry-backoff-ms", "100",
        ])
        SECRET_TEXTS.extend([out, err])
        sha3 = retry.get("certificate_sha256", "")
        check("transient TCP failure is retried within the bound and succeeds", rc == 0 and retry.get("state") == "renewed" and retry.get("attempts") == 2 and retry.get("previous_certificate_sha256") == sha2 and sha3 != sha2, json.dumps(retry)[:220] + f" proxy_connections={proxy.connections}")
        cert3 = root / "cert3.pem"
        shutil.copy2(identity / "agent.crt", cert3)
        check("retry installs a valid new leaf and preserves the key", pem_der_sha256(identity / "agent.crt") == sha3 and sha256_file(identity / "agent.key") == key_sha)
        reload3 = watcher.wait_event(lambda e: e.get("event") == "identity_reloaded" and e.get("client_certificate_sha256") == sha3)
        check("remote-watch adopts leaf obtained after retry", reload3 is not None and reload3.get("previous_client_certificate_sha256") == sha2)
        proxy.stop()
        proxies.remove(proxy)

        # 6. Exhausted retries: real proxy drops all connections; active leaf untouched.
        exhausted = DropProxy(mtls_port, 1000)
        proxies.append(exhausted)
        rc, fail, out, err = agent_json(["--identity-dir", str(identity)], [
            "renew", "--renew-url", f"https://localhost:{exhausted.port}/v1/control/renew",
            "--renew-ca-file", str(tls_ca_crt), "--max-attempts", "2", "--retry-backoff-ms", "20",
        ], timeout=30)
        SECRET_TEXTS.extend([out, err, json.dumps(fail)])
        emsg = fail.get("error", {}).get("message", "")
        check("exhausted transient retries fail exit 3 after exactly two attempts", rc == 3 and fail.get("error", {}).get("kind") in ("unavailable", "timeout") and "after 2 attempt(s)" in emsg and exhausted.connections >= 2, f"rc={rc} conns={exhausted.connections} msg={emsg[:120]}")
        check("failed renewal leaves active valid leaf byte-identical", pem_der_sha256(identity / "agent.crt") == sha3 and sha256_file(identity / "agent.key") == key_sha)
        exhausted.stop()
        proxies.remove(exhausted)
        status_still, _, _ = raw_https(mtls_port, tls_ca_crt, cert3, identity / "agent.key")
        check("active identity still works after exhausted renewal", status_still == 200)

        # 7. Foreign CA-signed identity: TLS succeeds, HTTP renewal denied, file untouched.
        rogue = root / "id-rogue"
        rogue.mkdir(mode=0o700)
        rogue_key = rogue / "agent.key"
        rogue_csr = rogue / "agent.csr"
        rogue_crt = rogue / "agent.crt"
        rc1, _, e1 = run(["openssl", "genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out", str(rogue_key)])
        if rogue_key.exists():
            SECRET_VALUES.append(rogue_key.read_text())
        rc2, _, e2 = run(["openssl", "req", "-new", "-key", str(rogue_key), "-subj", "/CN=rogue-agent", "-out", str(rogue_csr)])
        ext = root / "rogue.ext"
        ext.write_text("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=clientAuth\nsubjectAltName=URI:agent:rogue-agent\n")
        rc3, _, e3 = run(["openssl", "x509", "-req", "-in", str(rogue_csr), "-CA", str(ca_crt), "-CAkey", str(ca_key), "-set_serial", "0x7a7b02", "-out", str(rogue_crt), "-days", "1", "-sha256", "-extfile", str(ext)])
        os.chmod(rogue_key, 0o600)
        os.chmod(rogue_csr, 0o644)
        os.chmod(rogue_crt, 0o644)
        shutil.copy2(ca_crt, rogue / "agent-ca.crt")
        shutil.copy2(tls_ca_crt, rogue / "server-ca.crt")
        rogue_before = rogue_crt.read_bytes()
        rc, forged, out, err = agent_json(["--identity-dir", str(rogue)], [
            "renew", "--renew-url", f"https://localhost:{mtls_port}/v1/control/renew",
            "--renew-ca-file", str(tls_ca_crt), "--max-attempts", "1", "--retry-backoff-ms", "10",
        ])
        SECRET_TEXTS.extend([out, err, json.dumps(forged)])
        check("CA-signed foreign identity is rejected (403 identity_not_enrolled, exit 4)", rc1 == 0 and rc2 == 0 and rc3 == 0 and rc == 4 and forged.get("error", {}).get("kind") == "renew_rejected" and forged.get("error", {}).get("code") == "identity_not_enrolled" and rogue_crt.read_bytes() == rogue_before, f"rc={rc} err={json.dumps(forged.get('error', {}))[:160]}")

        # 8. Backup/restore while renewed state has active+previous leaves.
        backup_file = root / "ca-backup-renew.json"
        rc, bak, out_bak, err_bak = run_json([str(CA), "backup", "create", "--state-dir", str(state), "--out", str(backup_file)])
        SECRET_TEXTS.extend([out_bak, err_bak])
        restored = root / "restored-state"
        rc_res, res, out_res, err_res = run_json([str(CA), "backup", "restore", "--backup-file", str(backup_file), "--state-dir", str(restored)])
        SECRET_TEXTS.extend([out_res, err_res])
        check("backup/restore of renewed state succeeds", rc == 0 and bak.get("ok") is True and bak.get("enrollments") == 1 and bak.get("crl_number") is None and rc_res == 0 and res.get("ok") is True and res.get("enrollments") == 1 and mode(backup_file) == 0o600, f"backup_rc={rc} res_rc={rc_res} bak_err={err_bak[:120]} res_err={err_res[:160]} bak={str(bak)[:120]}")
        enroll_port2 = free_port()
        mtls_port2 = free_port()
        server2 = Server(restored, enroll_port2, mtls_port2, root, "ca-restored.log")
        ready2 = server2.wait_ready(enroll_port2, mtls_port2)
        st2_new, body2_new, _ = raw_https(mtls_port2, tls_ca_crt, cert3, identity / "agent.key")
        st2_prev, body2_prev, _ = raw_https(mtls_port2, tls_ca_crt, cert2, identity / "agent.key")
        st2_old, body2_old, _ = raw_https(mtls_port2, tls_ca_crt, cert0, identity / "agent.key")
        check("restored CA accepts active and previous leaves, rejects older overlap", ready2 and st2_new == 200 and body2_new.get("enrollment_id") == enrollment_id and st2_prev == 200 and st2_old == 403 and body2_old.get("code") == "identity_not_enrolled", f"new={st2_new} prev={st2_prev} old={st2_old}")

        rc_watch = watcher.stop()
        check("remote-watch exits 0 and emits stopped on SIGTERM while active", rc_watch == 0 and watcher.count("remote_state") >= 1 and any(e.get("state") == "stopped" for e in watcher.events), f"rc={rc_watch} stderr={watcher.stderr[:120]}")

        # 9. Revocation, CRL with both serials, renewal denied, status shows renewal fields.
        rc, rev, out_rev, err_rev = run_json([str(CA), "revoke", "--state-dir", str(state), "--enrollment-id", enrollment_id, "--reason", "lab-renew-revoke"])
        SECRET_TEXTS.extend([out_rev, err_rev])
        check("revocation of renewed enrollment succeeds", rc == 0 and rev.get("ok") is True and rev.get("enrollment_id") == enrollment_id and rev.get("certificate_sha256") == sha3)
        rc, show, out_show, err_show = run_json([str(CA), "enrollment", "show", "--state-dir", str(state), "--token-id", token_id])
        SECRET_TEXTS.extend([out_show, err_show])
        check("enrollment show exposes renewed/previous metadata", rc == 0 and show.get("status") == "revoked" and show.get("certificate_sha256") == sha3 and show.get("previous_certificate_sha256") == sha2 and show.get("previous_serial_hex") == ren2.get("serial_hex") and isinstance(show.get("renewed_at_unix"), int) and show.get("renewed_at_unix", 0) > 0, f"prev={str(show.get('previous_certificate_sha256'))[:10]}")

        rc, crl, out_crl, err_crl = run_json([str(CA), "crl", "generate", "--state-dir", str(state)])
        SECRET_TEXTS.extend([out_crl, err_crl])
        crl_pem = state / "crl.pem"
        rc_v3, v3out, v3err = run(["openssl", "verify", "-CAfile", str(ca_crt), "-CRLfile", str(crl_pem), "-crl_check", str(cert3)])
        rc_v2, v2out, v2err = run(["openssl", "verify", "-CAfile", str(ca_crt), "-CRLfile", str(crl_pem), "-crl_check", str(cert2)])
        v3all = (v3out + "\n" + v3err).lower()
        v2all = (v2out + "\n" + v2err).lower()
        check("CRL includes active and previous serials and OpenSSL rejects both", rc == 0 and crl.get("ok") is True and crl.get("crl_number") == 1 and rc_v3 != 0 and "revoked" in v3all and rc_v2 != 0 and "revoked" in v2all, f"crl_rc={rc} v3={rc_v3} v2={rc_v2}")

        for label, cert in [("active", cert3), ("previous", cert2)]:
            st, body, _ = raw_https(mtls_port, tls_ca_crt, cert, identity / "agent.key")
            check(f"revoked {label} leaf is denied by control authorization (403 identity_revoked)", st == 403 and body.get("code") == "identity_revoked", f"{st} {body.get('code')}")

        cert_before_reject = (identity / "agent.crt").read_bytes()
        rc, rej, out_out, err_out = agent_json(["--identity-dir", str(identity)], [
            "renew", "--renew-url", f"https://localhost:{mtls_port}/v1/control/renew",
            "--renew-ca-file", str(tls_ca_crt), "--max-attempts", "1", "--retry-backoff-ms", "10",
        ])
        SECRET_TEXTS.extend([out_out, err_out, json.dumps(rej)])
        check("revoked identity cannot renew (exit 4 identity_revoked) and active file is untouched", rc == 4 and rej.get("error", {}).get("kind") == "renew_rejected" and rej.get("error", {}).get("code") == "identity_revoked" and (identity / "agent.crt").read_bytes() == cert_before_reject, f"rc={rc} err={json.dumps(rej.get('error', {}))[:160]}")

        # 10. Server logs and outputs remain free of secrets.
        all_text = "\n".join(SECRET_TEXTS) + server.text() + server.err()
        check("outputs and CA logs contain no private key or token", "PRIVATE KEY" not in all_text and token_file.read_text().strip() not in all_text and not any(v and v in all_text for v in SECRET_VALUES))
    finally:
        if watcher is not None:
            watcher.stop()
        for proxy in proxies:
            proxy.stop()
        if server2 is not None:
            server2.stop()
        if server is not None:
            server.stop()
        shutil.rmtree(root, ignore_errors=True)
    failed = sum(1 for _, ok in CHECKS if not ok)
    print(f"W2_RENEW_E2E={'PASS' if failed == 0 else 'FAIL'} checks={len(CHECKS)} failed={failed}")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
