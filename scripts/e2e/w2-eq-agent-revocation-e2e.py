#!/usr/bin/env python3
"""W2 AGT-02 E2E: effective revocation and enrollment-bound authorization.

Real component `eq-agent-ca` (state, TLS enrollment listener, mTLS control
listener), real `eq-agent` enrollment, real `curl --http2` (nghttp2) and
Python/OpenSSL TLS clients. No mocks, EQpanel, UI or production material.
Revocation is enforced by HTTP authorization after the standard TLS
handshake. This increment adds a signed X.509 CRL generated from durable
revocation state and served over the mTLS control listener; OCSP and leaf
renewal are covered separately (renewal: `w2-eq-agent-renew-e2e.py`) and are
not part of this script.
"""
from __future__ import annotations

import base64
import hashlib
import http.client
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
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
AGENT = Path(os.environ.get("EQ_AGENT_BIN", str(ROOT / "target/debug/eq-agent")))
CA = Path(os.environ.get("EQ_AGENT_CA_BIN", str(ROOT / "target/debug/eq-agent-ca")))
CHECKS: list[tuple[str, bool]] = []
SECRET_TEXTS: list[str] = []  # captured outputs scanned for secrets
SECRET_VALUES: list[str] = []  # values that must never appear in outputs/logs/state


def check(name: str, ok: bool, detail: str = "") -> None:
    CHECKS.append((name, ok))
    print(f"{'PASS' if ok else 'FAIL'} {name}" + (f" ({detail})" if detail else ""), flush=True)


def run(args: list[str], timeout: int = 40) -> tuple[int, str, str]:
    proc = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
    return proc.returncode, proc.stdout, proc.stderr


def run_json(args: list[str], timeout: int = 40) -> tuple[int, dict, str, str]:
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


def err_of(data: dict) -> tuple[str, str, int | None]:
    error = data.get("error", {}) if isinstance(data, dict) else {}
    return str(error.get("kind", "")), str(error.get("code", "")), error.get("http_status")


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


def raw_https_bytes(port: int, ca_file: Path, cert: Path, key: Path, path: str, timeout: float = 8) -> tuple[int, dict[str, str], bytes]:
    context = ssl.create_default_context(cafile=str(ca_file))
    context.load_cert_chain(certfile=str(cert), keyfile=str(key))
    conn = http.client.HTTPSConnection("localhost", port, context=context, timeout=timeout)
    try:
        conn.request("GET", path)
        response = conn.getresponse()
        data = response.read()
        headers = {name.lower(): value for name, value in response.getheaders()}
        return response.status, headers, data
    finally:
        conn.close()


class Server:
    def __init__(self, state: Path, enroll_port: int, mtls_port: int, root: Path, log_name: str = "ca-server.log"):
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


def main() -> int:
    if not (AGENT.exists() and CA.exists()):
        print("W2_REVOKE_E2E=BLOCKED missing eq-agent or eq-agent-ca")
        return 2
    curl_version = run(["curl", "--version"])[1]
    if "HTTP2" not in curl_version:
        print("W2_REVOKE_E2E=BLOCKED curl without HTTP2")
        return 2
    if run(["openssl", "version"])[0] != 0:
        print("W2_REVOKE_E2E=BLOCKED missing openssl")
        return 2
    non_root = os.geteuid() != 0
    root = Path(tempfile.mkdtemp(prefix="w2-revoke-", dir="/tmp"))
    state = root / "state"
    server: Server | None = None
    server2: Server | None = None
    try:
        # 1. Fresh state with revocation/audit storage.
        rc, init, out, err = run_json([str(CA), "init", "--state-dir", str(state)])
        SECRET_TEXTS.extend([out, err])
        check("CA init creates revocation/audit state without keys in output", rc == 0 and init.get("ok") is True and mode(state / "revocations") == 0o700 and mode(state / "audit.log") == 0o600 and mode(state / "ca.key") == 0o600 and "PRIVATE KEY" not in out + err)
        ca_crt = state / "ca.crt"
        ca_key = state / "ca.key"
        tls_ca_crt = state / "tls-ca.crt"
        ca_key_hash_before = sha256_file(ca_key)
        ca_key_mode_before = mode(ca_key)

        enroll_port = free_port()
        mtls_port = free_port()
        server = Server(state, enroll_port, mtls_port, root)
        check("enrollment/control listeners start", server.wait_ready(enroll_port, mtls_port))

        host_id = root / "host-id"
        host_id.write_text("w2-revoke-host-0001\n")
        os.chmod(host_id, 0o600)
        SECRET_VALUES.append(host_id.read_text().strip())
        rc, fp_data, out, err = run_json([str(AGENT), "--format", "json", "host-fingerprint", "--host-id-file", str(host_id)])
        fingerprint = fp_data["host_fingerprint"]
        check("host fingerprint computed without printing host id", rc == 0 and len(fingerprint) == 64 and host_id.read_text().strip() not in out + err)

        def new_identity(name: str, common: str) -> tuple[Path, dict]:
            identity = root / f"id-{name}"
            rc2, data2, out2, err2 = run_json([str(AGENT), "--format", "json", "--identity-dir", str(identity), "identity", "init", "--common-name", common])
            SECRET_TEXTS.extend([out2, err2])
            if rc2 != 0:
                raise RuntimeError(f"identity init {name} failed: {err2[:100]}")
            SECRET_VALUES.append((identity / "agent.key").read_text())
            return identity, data2

        def enroll(identity: Path, name: str, agent_id: str) -> tuple[Path, dict]:
            token_file = root / f"token-{name}"
            rc2, tok, out2, err2 = run_json([
                str(CA), "token", "create", "--state-dir", str(state), "--context-id", "ctx-rev",
                "--host-fingerprint", fingerprint, "--agent-id", agent_id,
                "--csr-file", str(identity / "agent.csr"), "--out", str(token_file),
            ])
            SECRET_TEXTS.extend([out2, err2])
            if rc2 != 0:
                raise RuntimeError("token create failed")
            rc3, data3, out3, err3 = run_json([
                str(AGENT), "--format", "json", "--identity-dir", str(identity), "enroll",
                "--enroll-url", f"https://localhost:{enroll_port}/v1/agent/enroll",
                "--enroll-ca-file", str(tls_ca_crt), "--enroll-token-file", str(token_file),
                "--context-id", "ctx-rev", "--host-id-file", str(host_id), "--timeout-ms", "5000",
            ])
            SECRET_TEXTS.extend([out3, err3])
            return token_file, data3

        # 2. Enroll A and B; both authorized.
        id_a, _ = new_identity("a", "revoke-agent-a")
        id_b, _ = new_identity("b", "revoke-agent-b")
        token_a_file, resp_a = enroll(id_a, "a", "revoke-agent-a")
        token_b_file, resp_b = enroll(id_b, "b", "revoke-agent-b")
        check("agents A and B enroll and install certificates", resp_a.get("ok") is True and resp_b.get("ok") is True and (id_a / "agent.crt").is_file() and (id_b / "agent.crt").is_file())
        secret_a = token_a_file.read_text().strip()
        secret_b = token_b_file.read_text().strip()
        SECRET_VALUES.extend([secret_a, secret_b])
        enroll_a = resp_a["enrollment_id"]
        enroll_b = resp_b["enrollment_id"]
        token_a_id = secret_a.split(".")[1]
        token_b_id = secret_b.split(".")[1]
        cert_a_sha = pem_der_sha256(id_a / "agent.crt")
        cert_b_sha = pem_der_sha256(id_b / "agent.crt")

        status_a, body_a, _ = raw_https(mtls_port, tls_ca_crt, id_a / "agent.crt", id_a / "agent.key")
        status_b, body_b, _ = raw_https(mtls_port, tls_ca_crt, id_b / "agent.crt", id_b / "agent.key")
        check("before revocation A and B are both authorized over mTLS", status_a == 200 and status_b == 200 and body_a.get("enrollment_id") == enroll_a and body_b.get("enrollment_id") == enroll_b and body_a.get("authenticated") is True and body_b.get("authenticated") is True)
        check("authorized control response binds enrollment, agent and certificate", body_a.get("agent_id") == "revoke-agent-a" and body_a.get("client_certificate_sha256") == cert_a_sha)

        # 3. CA-signed certificate without issued enrollment must not get access.
        rogue_key = root / "rogue.key"
        rogue_csr = root / "rogue.csr"
        rogue_crt = root / "rogue.crt"
        rogue_ext = root / "rogue.ext"
        rc_gen, _, err_gen = run(["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(rogue_key)])
        if rogue_key.exists():
            SECRET_VALUES.append(rogue_key.read_text())
        rc_req, _, err_req = run(["openssl", "req", "-new", "-key", str(rogue_key), "-subj", "/CN=rogue-agent", "-out", str(rogue_csr)])
        rogue_ext.write_text("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=clientAuth\nsubjectAltName=URI:agent:rogue-agent\n")
        rc_sign, _, err_sign = run(["openssl", "x509", "-req", "-in", str(rogue_csr), "-CA", str(ca_crt), "-CAkey", str(ca_key), "-set_serial", "0x7a7a01", "-out", str(rogue_crt), "-days", "30", "-sha256", "-extfile", str(rogue_ext)])
        rc_verify, vout, _ = run(["openssl", "verify", "-CAfile", str(ca_crt), "-purpose", "sslclient", str(rogue_crt)])
        check("rogue certificate is genuinely signed by the internal CA", rc_gen == 0 and rc_req == 0 and rc_sign == 0 and rc_verify == 0, f"gen={rc_gen} sign={rc_sign} verify={rc_verify}")
        status_rogue, body_rogue, _ = raw_https(mtls_port, tls_ca_crt, rogue_crt, rogue_key)
        check("CA-signed cert without enrollment completes TLS then is denied at HTTP authorization", status_rogue == 403 and body_rogue.get("code") == "identity_not_enrolled", f"status={status_rogue} code={body_rogue.get('code')}")
        check("rogue denial is logged as control_request 403, not a TLS handshake failure", any(e.get("event") == "control_request" and e.get("status") == 403 and e.get("code") == "identity_not_enrolled" for e in server.events()) and not any(e.get("event") == "tls_handshake_failed" for e in server.events()), f"tls_failed={[e for e in server.events() if e.get('event')=='tls_handshake_failed'][:2]} types={sorted(set(e.get('event') for e in server.events()))}")

        # 4. New request on an existing HTTP/2 connection, with an in-flight
        # request authorized before revocation and completing after it.
        out1 = root / "curl-hold.json"
        out2 = root / "curl-after.json"
        curl_args = [
            "curl", "--silent", "--show-error", "--http2",
            "--cacert", str(tls_ca_crt), "--cert", str(id_a / "agent.crt"), "--key", str(id_a / "agent.key"),
            "-o", str(out1), "-w", "%{http_code} %{http_version} %{num_connects}\n",
            f"https://localhost:{mtls_port}/v1/control/ping?hold_ms=2000",
            "-o", str(out2), "-w", "%{http_code} %{http_version} %{num_connects}\n",
            f"https://localhost:{mtls_port}/v1/control/ping",
        ]
        curl_proc = subprocess.Popen(curl_args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        started = server.wait_event(lambda e: e.get("event") == "control_authorized" and e.get("hold_ms") == 2000 and e.get("agent_id") == "revoke-agent-a", 6.0)
        in_flight = curl_proc.poll() is None
        started_info = (started or {}).get("connection_id")
        check("in-flight request on existing HTTP/2 connection is authorized before revocation", started is not None and in_flight and isinstance(started_info, int), f"started={started is not None} poll={curl_proc.poll()} cid={started_info}")

        rc_rev, rev_a, out_rev, err_rev = run_json([
            str(CA), "revoke", "--state-dir", str(state), "--enrollment-id", enroll_a, "--reason", "lab-compromise",
        ])
        SECRET_TEXTS.extend([out_rev, err_rev, json.dumps(rev_a)])
        revoked_while_inflight = curl_proc.poll() is None
        check("revocation by enrollment-id is confirmed while the request is still in flight", rc_rev == 0 and rev_a.get("ok") is True and rev_a.get("revoked") is True and rev_a.get("already_revoked") is False and rev_a.get("enrollment_id") == enroll_a and revoked_while_inflight, f"rc={rc_rev} poll={curl_proc.poll()}")
        curl_out, curl_err = curl_proc.communicate(timeout=12)
        SECRET_TEXTS.extend([curl_out, curl_err])
        statuses = [line.split() for line in curl_out.strip().splitlines()]
        first_status = statuses[0] if len(statuses) >= 1 else ["", "", "", ""]
        second_status = statuses[1] if len(statuses) >= 2 else ["", "", "", ""]
        check("in-flight request authorized before revocation still completes successfully (HTTP/2 200)", len(statuses) >= 1 and first_status[0] == "200" and first_status[1] in ("2", "2.0") and json.loads(out1.read_text()).get("enrollment_id") == enroll_a, f"curl={statuses}")
        check("new request after revocation on the SAME HTTP/2 connection is denied (HTTP/2 403 identity_revoked)", len(statuses) >= 2 and second_status[0] == "403" and second_status[1] in ("2", "2.0") and json.loads(out2.read_text()).get("code") == "identity_revoked", f"curl={statuses}")
        time.sleep(0.15)
        control_events = server.events("control_request")
        hold_events = [e for e in control_events if e.get("connection_id") == started_info and e.get("path") == "/v1/control/ping"]
        hsl = json.loads(out1.read_text())
        check("both requests reused the same server connection; first 200 then 403", len([e for e in hold_events if e.get("status") == 200]) >= 1 and any(e.get("status") == 403 and e.get("code") == "identity_revoked" for e in hold_events), f"hold_events={hold_events[-3:]}")
        # New HTTP/2 connections via curl.
        def curl_get(identity: Path, port: int) -> tuple[int, int, dict]:
            out_f = root / f"curl-{identity.name}-new.json"
            rc2, out2c, err2c = run([
                "curl", "--silent", "--show-error", "--http2", "--cacert", str(tls_ca_crt),
                "--cert", str(identity / "agent.crt"), "--key", str(identity / "agent.key"),
                "-o", str(out_f), "-w", "%{http_code} %{http_version}\n",
                f"https://localhost:{port}/v1/control/ping",
            ])
            SECRET_TEXTS.extend([out2c, err2c])
            parts = out2c.strip().split()
            try:
                data = json.loads(out_f.read_text()) if out_f.exists() else {}
            except (json.JSONDecodeError, OSError):
                data = {}
            return int(parts[0]) if parts and parts[0].isdigit() else -1, int(float(parts[1])) if len(parts) > 1 else -1, data

        h2_a_status, h2_a_ver, h2_a_body = curl_get(id_a, mtls_port)
        h2_b_status, h2_b_ver, h2_b_body = curl_get(id_b, mtls_port)
        check("new HTTP/2 connection with revoked A is rejected at authorization (403 identity_revoked)", h2_a_status == 403 and h2_a_ver == 2 and h2_a_body.get("code") == "identity_revoked", f"status={h2_a_status} ver={h2_a_ver} code={h2_a_body.get('code')}")
        check("other valid agent B keeps working over HTTP/2 after A is revoked", h2_b_status == 200 and h2_b_ver == 2 and h2_b_body.get("enrollment_id") == enroll_b and h2_b_body.get("agent_id") == "revoke-agent-b", f"status={h2_b_status} ver={h2_b_ver}")
        status_a2, body_a2, _ = raw_https(mtls_port, tls_ca_crt, id_a / "agent.crt", id_a / "agent.key")
        status_b2, body_b2, _ = raw_https(mtls_port, tls_ca_crt, id_b / "agent.crt", id_b / "agent.key")
        check("revoked A TLS handshake still completes but HTTP authorization denies; B still allowed", status_a2 == 403 and body_a2.get("code") == "identity_revoked" and status_b2 == 200 and body_b2.get("enrollment_id") == enroll_b)
        check("in-flight completed response body includes enrollment id; post-revoke body is denial JSON", hsl.get("ok") is True and hsl.get("enrollment_id") == enroll_a and json.loads(out2.read_text()).get("ok") is False)

        # 5. Revocation status, repeat/idempotence, identifier forms, missing identities.
        rc_show_a, show_a, out_sa, err_sa = run_json([str(CA), "enrollment", "show", "--state-dir", str(state), "--token-id", token_a_id])
        rc_show_b, show_b, out_sb, err_sb = run_json([str(CA), "enrollment", "show", "--state-dir", str(state), "--token-id", token_b_id])
        SECRET_TEXTS.extend([out_sa, err_sa, out_sb, err_sb])
        check("enrollment show reports A revoked and B still issued", rc_show_a == 0 and show_a.get("status") == "revoked" and show_a.get("revoked") is True and show_a.get("revoked_at_unix") == rev_a.get("revoked_at_unix") and rc_show_b == 0 and show_b.get("status") == "issued" and show_b.get("revoked") is False)
        rc_rep1, rep1, out_r1, err_r1 = run_json([str(CA), "revoke", "--state-dir", str(state), "--enrollment-id", enroll_a])
        rc_rep2, rep2, out_r2, err_r2 = run_json([str(CA), "revoke", "--state-dir", str(state), "--token-id", token_a_id])
        rc_rep3, rep3, out_r3, err_r3 = run_json([str(CA), "revoke", "--state-dir", str(state), "--cert-sha256", cert_a_sha])
        rc_rep4, rep4, out_r4, err_r4 = run_json([str(CA), "revoke", "--state-dir", str(state), "--cert-file", str(id_a / "agent.crt")])
        SECRET_TEXTS.extend([out_r1, err_r1, out_r2, err_r2, out_r3, err_r3, out_r4, err_r4])
        check("repeated revocation is idempotent by enrollment-id/token-id/cert-sha256/cert-file", all(r == 0 for r in (rc_rep1, rc_rep2, rc_rep3, rc_rep4)) and all(d.get("ok") is True and d.get("already_revoked") is True and d.get("revoked_at_unix") == rev_a.get("revoked_at_unix") and d.get("certificate_sha256") == cert_a_sha for d in (rep1, rep2, rep3, rep4)))
        rc_miss, miss, out_m, err_m = run_json([str(CA), "revoke", "--state-dir", str(state), "--enrollment-id", "0" * 32])
        rc_miss2, miss2, out_m2, err_m2 = run_json([str(CA), "revoke", "--state-dir", str(state), "--token-id", "1" * 32])
        rc_miss3, miss3, out_m3, err_m3 = run_json([str(CA), "revoke", "--state-dir", str(state), "--cert-sha256", pem_der_sha256(rogue_crt)])
        SECRET_TEXTS.extend([out_m, err_m, out_m2, err_m2, out_m3, err_m3])
        check("nonexistent enrollment/token or CA-signed unenrolled cert returns clear error", rc_miss != 0 and miss.get("error", {}).get("code") == "enrollment_not_found" and rc_miss2 != 0 and miss2.get("error", {}).get("code") == "enrollment_not_found" and rc_miss3 != 0 and miss3.get("error", {}).get("code") == "enrollment_not_found")
        rc_multi, multi, out_mu, err_mu = run_json([str(CA), "revoke", "--state-dir", str(state), "--enrollment-id", enroll_a, "--token-id", token_a_id])
        SECRET_TEXTS.extend([out_mu, err_mu])
        check("ambiguous revocation target is rejected", rc_multi != 0 and multi.get("error", {}).get("code") == "invalid_request")

        # 6. Durable audit/revocation state and permissions.
        rev_path = state / "revocations" / f"{enroll_a}.json"
        audit_path = state / "audit.log"
        rev_text = rev_path.read_text() if rev_path.exists() else ""
        audit_text = audit_path.read_text() if audit_path.exists() else ""
        audit_lines = []
        for line in audit_text.splitlines():
            try:
                audit_lines.append(json.loads(line))
            except json.JSONDecodeError:
                pass
        check("revocation record and audit log are durable 0600 files under 0700 state", rev_path.is_file() and mode(rev_path) == 0o600 and audit_path.is_file() and mode(audit_path) == 0o600 and mode(state / "revocations") == 0o700 and len(audit_lines) >= 5)
        check("audit records first revocation and repeats without secrets", any(a.get("action") == "revoke" and a.get("already_revoked") is False and a.get("enrollment_id") == enroll_a and a.get("certificate_sha256") == cert_a_sha and a.get("reason") == "lab-compromise" for a in audit_lines) and sum(1 for a in audit_lines if a.get("action") == "revoke_already_effective" and a.get("enrollment_id") == enroll_a) >= 4)
        check("revocation record binds enrollment, agent and certificate", json.loads(rev_text).get("enrollment_id") == enroll_a and json.loads(rev_text).get("agent_id") == "revoke-agent-a" and json.loads(rev_text).get("certificate_sha256") == cert_a_sha and json.loads(rev_text).get("format") == 1)
        check("CA key modes and hashes are unchanged; no key/token/CSR body in audit or revocation state", mode(ca_key) == ca_key_mode_before and sha256_file(ca_key) == ca_key_hash_before and all(secret not in rev_text + audit_text for secret in (secret_a, secret_b)) and "PRIVATE KEY" not in rev_text + audit_text and (id_a / "agent.csr").read_text().splitlines()[1] not in audit_text)

        # 7. Restart: revocation persists; B remains authorized.
        server.stop()
        time.sleep(0.25)
        server2 = Server(state, enroll_port, mtls_port, root, "ca-server-restart.log")
        check("service restarts with the same state", server2.wait_ready(enroll_port, mtls_port))
        status_ar, body_ar, _ = raw_https(mtls_port, tls_ca_crt, id_a / "agent.crt", id_a / "agent.key")
        status_br, body_br, _ = raw_https(mtls_port, tls_ca_crt, id_b / "agent.crt", id_b / "agent.key")
        h2_ar, h2_ar_ver, h2_ar_body = curl_get(id_a, mtls_port)
        h2_br, h2_br_ver, h2_br_body = curl_get(id_b, mtls_port)
        check("after restart A stays revoked (HTTP authorization 403) and B remains authorized", status_ar == 403 and body_ar.get("code") == "identity_revoked" and status_br == 200 and body_br.get("enrollment_id") == enroll_b and h2_ar == 403 and h2_ar_body.get("code") == "identity_revoked" and h2_br == 200 and h2_br_body.get("enrollment_id") == enroll_b)

        # 7b. CRL: generate, verify offline, serve over mTLS, fail closed on tamper.
        rc_crl, crl_rep, out_crl, err_crl = run_json([
            str(CA), "crl", "generate", "--state-dir", str(state), "--next-update-days", "7",
        ])
        SECRET_TEXTS.extend([out_crl, err_crl, json.dumps(crl_rep)])
        crl_der = state / "crl.der"
        crl_pem = state / "crl.pem"
        crl_meta = state / "crl.json"
        check("crl generate publishes signed DER/PEM/metadata with monotonic number 1 and one revoked serial", rc_crl == 0 and crl_rep.get("ok") is True and crl_rep.get("crl_number") == 1 and crl_rep.get("revoked_count") == 1 and crl_der.is_file() and crl_pem.is_file() and crl_meta.is_file() and mode(crl_der) == 0o644 and mode(crl_pem) == 0o644 and mode(crl_meta) == 0o600 and crl_rep.get("sha256_der") == sha256_file(crl_der) and mode(ca_key) == ca_key_mode_before and sha256_file(ca_key) == ca_key_hash_before and "PRIVATE KEY" not in out_crl + err_crl)
        rc_crl_text, crl_text, _ = run(["openssl", "crl", "-inform", "DER", "-in", str(crl_der), "-noout", "-text"])
        check("CRL DER parses with OpenSSL and lists a revoked certificate", rc_crl_text == 0 and "Revoked Certificates" in crl_text and "Serial Number" in crl_text)
        rc_verify_a, verify_a, err_verify_a = run(["openssl", "verify", "-purpose", "sslclient", "-CAfile", str(ca_crt), "-CRLfile", str(crl_pem), "-crl_check", str(id_a / "agent.crt")])
        rc_verify_b, verify_b, err_verify_b = run(["openssl", "verify", "-purpose", "sslclient", "-CAfile", str(ca_crt), "-CRLfile", str(crl_pem), "-crl_check", str(id_b / "agent.crt")])
        verify_a_all = (verify_a + "\n" + err_verify_a).lower()
        verify_b_all = (verify_b + "\n" + err_verify_b).lower()
        check("OpenSSL CRL check rejects revoked A and accepts non-revoked B", rc_verify_a != 0 and "revoked" in verify_a_all and rc_verify_b == 0 and "ok" in verify_b_all, f"A=({rc_verify_a}) {verify_a_all.strip()[-140:]} B=({rc_verify_b}) {verify_b_all.strip()[-80:]}")

        rc_crl2, crl_rep2, out_crl2, err_crl2 = run_json([
            str(CA), "crl", "generate", "--state-dir", str(state), "--next-update-days", "7",
        ])
        SECRET_TEXTS.extend([out_crl2, err_crl2])
        check("CRL number is monotonic across regeneration (number 2)", rc_crl2 == 0 and crl_rep2.get("crl_number") == 2 and crl_rep2.get("revoked_count") == 1 and crl_rep2.get("sha256_der") == sha256_file(crl_der))
        der_bytes = crl_der.read_bytes()
        st_crl_b, hdr_crl_b, body_crl_b = raw_https_bytes(mtls_port, tls_ca_crt, id_b / "agent.crt", id_b / "agent.key", "/v1/control/crl")
        check("authorized agent B gets exact CRL DER over mTLS control listener", st_crl_b == 200 and body_crl_b == der_bytes and hdr_crl_b.get("content-type") == "application/pkix-crl" and hdr_crl_b.get("x-crl-number") == "2" and hdr_crl_b.get("cache-control") == "no-store", f"status={st_crl_b} type={hdr_crl_b.get('content-type')} num={hdr_crl_b.get('x-crl-number')} len={len(body_crl_b)}")
        st_crl_a, body_crl_a, _ = raw_https(mtls_port, tls_ca_crt, id_a / "agent.crt", id_a / "agent.key", "/v1/control/crl")
        check("revoked A is denied the CRL endpoint by per-request authorization (403 identity_revoked)", st_crl_a == 403 and body_crl_a.get("code") == "identity_revoked", f"{st_crl_a} {body_crl_a.get('code')}")
        check("CRL serve event is logged with number and digest but no key material", any(e.get("event") == "control_crl_served" and e.get("crl_number") == 2 and e.get("sha256_der") == crl_rep2.get("sha256_der") for e in server2.events()), "")

        # Endpoint fails closed on missing/corrupt/tampered CRL artifacts; ping still works.
        saved_der = crl_der.read_bytes()
        crl_der.write_bytes(b"tampered")
        st_tamper, body_tamper, _ = raw_https(mtls_port, tls_ca_crt, id_b / "agent.crt", id_b / "agent.key", "/v1/control/crl")
        st_ping_tamper, _, _ = raw_https(mtls_port, tls_ca_crt, id_b / "agent.crt", id_b / "agent.key")
        crl_der.write_bytes(saved_der)
        os.chmod(crl_der, 0o644)
        check("tampered CRL DER returns 503 crl_unavailable while ping/authorization still works", st_tamper == 503 and body_tamper.get("code") == "crl_unavailable" and st_ping_tamper == 200, f"tamper={st_tamper}/{body_tamper.get('code')} ping={st_ping_tamper}")
        saved_meta = crl_meta.read_bytes()
        crl_meta.write_bytes(b'{"format":1,"corrupt":')
        os.chmod(crl_meta, 0o600)
        st_meta, body_meta, _ = raw_https(mtls_port, tls_ca_crt, id_b / "agent.crt", id_b / "agent.key", "/v1/control/crl")
        crl_meta.write_bytes(saved_meta)
        os.chmod(crl_meta, 0o600)
        rc_bad, bad_crl, out_bad, err_bad = run_json([str(CA), "crl", "generate", "--state-dir", str(state), "--next-update-days", "0"])
        SECRET_TEXTS.extend([out_bad, err_bad])
        check("corrupt CRL metadata returns 503 and invalid next-update range is rejected", st_meta == 503 and body_meta.get("code") == "crl_unavailable" and rc_bad != 0 and bad_crl.get("error", {}).get("code") == "invalid_request", f"meta={st_meta}/{body_meta.get('code')} bad={rc_bad}/{bad_crl.get('error', {}).get('code')}")
        check("restored CRL artifact is served again as exact DER after fail-closed checks", raw_https_bytes(mtls_port, tls_ca_crt, id_b / "agent.crt", id_b / "agent.key", "/v1/control/crl")[2] == der_bytes)

        # 7c. CA backup/restore: bundle integrity, restored CA/identity/revocation/CRL state.
        backup_file = root / "ca-backup.json"
        rc_bak, bak, out_bak, err_bak = run_json([
            str(CA), "backup", "create", "--state-dir", str(state), "--out", str(backup_file),
        ])
        SECRET_TEXTS.extend([out_bak, err_bak, json.dumps(bak)])
        check("backup create produces a 0600 integrity-checked bundle with keys/records/CRL metadata and no key output", rc_bak == 0 and bak.get("ok") is True and backup_file.is_file() and mode(backup_file) == 0o600 and bak.get("files", 0) >= 10 and bak.get("enrollments") == 2 and bak.get("revocations") == 1 and bak.get("crl_number") == 2 and len(bak.get("sha256", "")) == 64 and "PRIVATE KEY" not in out_bak + err_bak and len(bak.get("sha256", "")) == 64)
        restored_state = root / "restored-state"
        rc_res, res, out_res, err_res = run_json([
            str(CA), "backup", "restore", "--backup-file", str(backup_file), "--state-dir", str(restored_state),
        ])
        SECRET_TEXTS.extend([out_res, err_res])
        check("backup restore validates bundle and recreates CA, enrollment, revocation, CRL state", rc_res == 0 and res.get("ok") is True and res.get("files") == bak.get("files") and res.get("enrollments") == 2 and res.get("revocations") == 1 and res.get("crl_number") == 2 and res.get("ca_certificate_sha256") == bak.get("ca_certificate_sha256") and mode(restored_state) == 0o700 and mode(restored_state / "ca.key") == 0o600 and mode(restored_state / "crl.der") == 0o644 and mode(restored_state / "tokens") == 0o700 and mode(restored_state / "enrollments") == 0o700 and mode(restored_state / "revocations") == 0o700)
        rc_exists, exists, out_ex, err_ex = run_json([
            str(CA), "backup", "restore", "--backup-file", str(backup_file), "--state-dir", str(restored_state),
        ])
        SECRET_TEXTS.extend([out_ex, err_ex])
        check("backup restore refuses to overwrite an existing state directory", rc_exists != 0 and exists.get("error", {}).get("code") == "state_directory_exists", f"rc={rc_exists}")
        # Tampered bundle fails closed and leaves no partial target.
        tampered_bundle = root / "ca-backup-tampered.json"
        tampered = json.loads(backup_file.read_text())
        tampered["files"][0]["sha256"] = "0" * 64
        tampered_bundle.write_text(json.dumps(tampered))
        os.chmod(tampered_bundle, 0o600)
        bad_restore_dir = root / "bad-restore-state"
        rc_tamper_restore, tamper_restore, out_tr, err_tr = run_json([
            str(CA), "backup", "restore", "--backup-file", str(tampered_bundle), "--state-dir", str(bad_restore_dir),
        ])
        SECRET_TEXTS.extend([out_tr, err_tr])
        check("tampered backup bundle is rejected and no partial target remains", rc_tamper_restore != 0 and tamper_restore.get("error", {}).get("code") == "invalid_backup" and not bad_restore_dir.exists())

        # Restored state is usable by the real service: B authorized, A revoked, CRL served.
        enroll_port2, mtls_port2 = free_port(), free_port()
        server3 = Server(restored_state, enroll_port2, mtls_port2, root, "ca-server-restored.log")
        try:
            check("service starts from restored state", server3.wait_ready(enroll_port2, mtls_port2))
            st_res_b, body_res_b, _ = raw_https(mtls_port2, tls_ca_crt, id_b / "agent.crt", id_b / "agent.key")
            st_res_a, body_res_a, _ = raw_https(mtls_port2, tls_ca_crt, id_a / "agent.crt", id_a / "agent.key")
            check("restored CA/records still authorize B and deny revoked A over real mTLS", st_res_b == 200 and body_res_b.get("enrollment_id") == enroll_b and st_res_a == 403 and body_res_a.get("code") == "identity_revoked", f"B={st_res_b} A={st_res_a}/{body_res_a.get('code')}")
            st_res_crl, hdr_res_crl, body_res_crl = raw_https_bytes(mtls_port2, tls_ca_crt, id_b / "agent.crt", id_b / "agent.key", "/v1/control/crl")
            check("restored service serves the restored CRL with the same digest/number", st_res_crl == 200 and body_res_crl == der_bytes and hdr_res_crl.get("x-crl-number") == "2", f"status={st_res_crl} num={hdr_res_crl.get('x-crl-number')}")
        finally:
            server3.stop()
        rc_crl3, crl3, out_c3, err_c3 = run_json([str(CA), "crl", "generate", "--state-dir", str(restored_state), "--next-update-days", "7"])
        SECRET_TEXTS.extend([out_c3, err_c3])
        check("CRL number continues monotonically from restored metadata (number 3)", rc_crl3 == 0 and crl3.get("crl_number") == 3 and crl3.get("revoked_count") == 1)

        # 8. Fail-closed state: missing/corrupt/unreadable revocation or enrollment state.
        rev_dir = state / "revocations"
        enroll_dir = state / "enrollments"
        enroll_b_path = enroll_dir / f"{token_b_id}.json"
        saved_rev = rev_path.read_bytes()
        saved_enroll_b = enroll_b_path.read_bytes()

        def b_status() -> tuple[int, str]:
            st, body, _ = raw_https(mtls_port, tls_ca_crt, id_b / "agent.crt", id_b / "agent.key")
            return st, str(body.get("code", ""))

        # Missing revocation directory.
        rev_off = root / "revocations-off"
        os.rename(rev_dir, rev_off)
        st_missing_rev, code_missing_rev = b_status()
        os.rename(rev_off, rev_dir)
        check("missing revocation state fails closed (503 authorization_state_unavailable)", st_missing_rev == 503 and code_missing_rev == "authorization_state_unavailable", f"{st_missing_rev} {code_missing_rev}")
        check("restored revocation state still denies A and authorizes B", b_status()[0] == 200 and raw_https(mtls_port, tls_ca_crt, id_a / "agent.crt", id_a / "agent.key")[0] == 403)

        # Corrupt revocation record.
        rev_path.write_bytes(b'{"format":1,"corrupt":')
        os.chmod(rev_path, 0o600)
        # Overwriting via write_bytes preserves 0600; enforce defensively.
        st_corrupt_rev, code_corrupt_rev = b_status()
        rev_path.write_bytes(saved_rev)
        os.chmod(rev_path, 0o600)
        check("corrupt revocation state fails closed for a valid agent (503)", st_corrupt_rev == 503 and code_corrupt_rev == "authorization_state_unavailable", f"{st_corrupt_rev} {code_corrupt_rev}")

        # Unreadable revocation record (non-root E2E).
        if non_root:
            os.chmod(rev_path, 0o000)
            st_unreadable_rev, code_unreadable_rev = b_status()
            os.chmod(rev_path, 0o600)
            check("unreadable revocation record fails closed (503)", st_unreadable_rev == 503 and code_unreadable_rev == "authorization_state_unavailable", f"{st_unreadable_rev} {code_unreadable_rev}")

        # Missing/corrupt state metadata also fails closed.
        state_meta = state / "state.json"
        state_meta_off = root / "state-meta-off.json"
        os.rename(state_meta, state_meta_off)
        st_missing_meta, code_missing_meta = b_status()
        os.rename(state_meta_off, state_meta)
        saved_state_meta = state_meta.read_bytes()
        state_meta.write_bytes(b'{"format":999}')
        os.chmod(state_meta, 0o644)
        st_corrupt_meta, code_corrupt_meta = b_status()
        state_meta.write_bytes(saved_state_meta)
        os.chmod(state_meta, 0o644)
        check("missing/corrupt state metadata fails closed (503)", st_missing_meta == 503 and code_missing_meta == "authorization_state_unavailable" and st_corrupt_meta == 503 and code_corrupt_meta == "authorization_state_unavailable", f"missing={st_missing_meta}/{code_missing_meta} corrupt={st_corrupt_meta}/{code_corrupt_meta}")

        # Missing enrollments directory.
        enroll_off = root / "enrollments-off"
        os.rename(enroll_dir, enroll_off)
        st_missing_enroll, code_missing_enroll = b_status()
        os.rename(enroll_off, enroll_dir)
        check("missing enrollment state fails closed (503)", st_missing_enroll == 503 and code_missing_enroll == "authorization_state_unavailable", f"{st_missing_enroll} {code_missing_enroll}")

        # Corrupt enrollment record.
        enroll_b_path.write_bytes(b'{"broken":true')
        os.chmod(enroll_b_path, 0o600)
        st_corrupt_enroll, code_corrupt_enroll = b_status()
        enroll_b_path.write_bytes(saved_enroll_b)
        os.chmod(enroll_b_path, 0o600)
        check("corrupt enrollment state fails closed for B (503)", st_corrupt_enroll == 503 and code_corrupt_enroll == "authorization_state_unavailable", f"{st_corrupt_enroll} {code_corrupt_enroll}")

        # Unreadable enrollment record (non-root E2E).
        if non_root:
            os.chmod(enroll_b_path, 0o000)
            st_unreadable_enroll, code_unreadable_enroll = b_status()
            os.chmod(enroll_b_path, 0o600)
            check("unreadable enrollment record fails closed (503)", st_unreadable_enroll == 503 and code_unreadable_enroll == "authorization_state_unavailable", f"{st_unreadable_enroll} {code_unreadable_enroll}")

        # Missing enrollment record: CA-signed leaf alone is not authorization.
        enroll_b_off = root / "enroll-b-missing.json"
        os.rename(enroll_b_path, enroll_b_off)
        st_no_enroll, code_no_enroll = b_status()
        os.rename(enroll_b_off, enroll_b_path)
        check("CA-signed certificate loses authorization when its issued enrollment is absent", st_no_enroll == 403 and code_no_enroll == "identity_not_enrolled", f"{st_no_enroll} {code_no_enroll}")
        check("state restored: B 200 and A still revoked 403", b_status() == (200, "") and raw_https(mtls_port, tls_ca_crt, id_a / "agent.crt", id_a / "agent.key")[0] == 403)
        check("revocation record/audit unchanged by failed state probes", rev_path.read_bytes() == saved_rev and enroll_b_path.read_bytes() == saved_enroll_b and mode(rev_path) == 0o600)

        # 9. Final log/secret hygiene across both service runs and management outputs.
        all_logs = server.text() + server.err() + server2.text() + server2.err()
        state_texts = []
        for p in state.rglob("*"):
            if p.is_file() and p.name not in ("ca.key", "tls-ca.key", "server.key"):
                try:
                    state_texts.append(p.read_text())
                except (UnicodeDecodeError, OSError):
                    pass
        joined = all_logs + "\n" + "\n".join(state_texts) + "\n" + "\n".join(t for t in SECRET_TEXTS if isinstance(t, str))
        check("logs, state and captured outputs contain no token secrets, private keys or CA key material", all(secret not in joined for secret in SECRET_VALUES if secret) and "PRIVATE KEY" not in joined)
        check("control authorization/revocation events are logged without request bodies or tokens", any(e.get("event") == "control_authorized" and e.get("enrollment_id") == enroll_a for e in server.events()) and any(e.get("event") == "control_request" and e.get("status") == 403 and e.get("code") == "identity_revoked" for e in server.events()) and all("token" not in e and "authorization" not in e for e in server.events()) and not any(e.get("event") == "tls_handshake_failed" for e in server.events()), f"unexpected={[ (e.get('event'),e.get('hold_ms')) for e in server.events() if e.get('event') not in ('control_request','control_authorized','enroll_request','listening')][:5]}")
        check("only loopback listeners were started", all(e.get("enroll_listen", "").startswith("127.0.0.1:") and e.get("mtls_listen", "").startswith("127.0.0.1:") for e in server.events("listening")))
        rc_show_final, show_final, _, _ = run_json([str(CA), "show", "--state-dir", str(state)])
        check("management show reports one durable revocation and valid state", rc_show_final == 0 and show_final.get("revocations") == 1 and show_final.get("enrollments") == 2 and mode(ca_key) == 0o600 and sha256_file(ca_key) == ca_key_hash_before)
        rc_badreason, badreason, out_br, err_br = run_json([str(CA), "revoke", "--state-dir", str(state), "--enrollment-id", enroll_b, "--reason", "bad\nline"])
        SECRET_TEXTS.extend([out_br, err_br])
        check("control characters in audit reason are rejected without changing B", rc_badreason != 0 and b_status()[0] == 200)
    finally:
        if server2 is not None:
            server2.stop()
        if server is not None:
            server.stop()
        shutil.rmtree(root, ignore_errors=True)
    failed = sum(1 for _, ok in CHECKS if not ok)
    print(f"W2_REVOKE_E2E={'PASS' if failed == 0 else 'FAIL'} checks={len(CHECKS)} failed={failed}")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
