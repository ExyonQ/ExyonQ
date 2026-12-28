#!/usr/bin/env python3
"""ADM-04 certificate import/activation E2E against the real binary."""
from __future__ import annotations

import hashlib
import http.client
import json
import os
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import time
from pathlib import Path

BIN = sys.argv[1] if len(sys.argv) > 1 else os.environ.get("EXYONQ_BIN", "target/debug/exyonq")
OPENSSL = os.environ.get("EXYONQ_OPENSSL_BIN", "openssl")
CHECKS: list[tuple[str, bool]] = []


def check(name: str, ok: bool, detail: str = "") -> None:
    CHECKS.append((name, ok))
    print(f"{'PASS' if ok else 'FAIL'} {name}" + (f" ({detail})" if detail else ""))


class UnixHTTP(http.client.HTTPConnection):
    def __init__(self, path: str, timeout: float = 8) -> None:
        super().__init__("localhost", timeout=timeout)
        self.path = path

    def connect(self) -> None:
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self.path)


def request(conn, method: str, path: str, token: str | None = None, body=None, headers=None):
    h = {"Host": "localhost"}
    if token:
        h["X-ExyonQ-Server-Token"] = token
    if body is not None:
        h["Content-Type"] = "application/json"
        body = json.dumps(body).encode()
    if headers:
        h.update(headers)
    conn.request(method, path, body=body, headers=h)
    r = conn.getresponse()
    data = r.read()
    out = {k.lower(): v for k, v in r.getheaders()}
    conn.close()
    return r.status, out, data


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def run(cmd: list[str], **kw):
    return subprocess.run(cmd, capture_output=True, text=True, **kw)


def make_ca(root: Path) -> None:
    r = run([OPENSSL, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", str(root / "ca.key"),
             "-out", str(root / "ca.pem"), "-days", "2", "-subj", "/CN=ADM04 Test CA",
             "-addext", "basicConstraints=critical,CA:TRUE",
             "-addext", "keyUsage=critical,keyCertSign,cRLSign",
             "-addext", "subjectKeyIdentifier=hash"])
    if r.returncode != 0:
        raise RuntimeError(r.stderr)


def make_leaf(root: Path, name: str, serial: int) -> tuple[Path, Path]:
    cfg = root / f"{name}.cnf"
    cfg.write_text(
        "[req]\ndistinguished_name=dn\nprompt=no\n[dn]\nCN=localhost\n"
        "[ext]\nsubjectAltName=DNS:localhost,IP:127.0.0.1\nbasicConstraints=CA:FALSE\n"
        "keyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n"
        "subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid,issuer\n"
    )
    key = root / f"{name}.key"
    csr = root / f"{name}.csr"
    cert = root / f"{name}.pem"
    for cmd in (
        [OPENSSL, "req", "-newkey", "rsa:2048", "-nodes", "-keyout", str(key), "-out", str(csr), "-config", str(cfg)],
        [OPENSSL, "x509", "-req", "-in", str(csr), "-CA", str(root / "ca.pem"), "-CAkey", str(root / "ca.key"),
         "-set_serial", str(serial), "-out", str(cert), "-days", "2", "-extfile", str(cfg), "-extensions", "ext"],
    ):
        r = run(cmd)
        if r.returncode != 0:
            raise RuntimeError(r.stderr)
    return cert, key


def make_expired_leaf(root: Path) -> tuple[Path, Path]:
    """Issue a leaf whose notAfter is in the past via `openssl ca`."""
    ca = root / "ca.pem"
    ca_key = root / "ca.key"
    demo = root / "demoCA"
    (demo / "newcerts").mkdir(parents=True)
    (demo / "index.txt").write_text("")
    (demo / "serial").write_text("2000\n")
    cfg = root / "ca.cnf"
    cfg.write_text(
        "[ca]\ndefault_ca=CA_default\n[CA_default]\n"
        f"dir={demo}\ndatabase={demo / 'index.txt'}\nnew_certs_dir={demo / 'newcerts'}\n"
        f"certificate={ca}\nprivate_key={ca_key}\nserial={demo / 'serial'}\n"
        "default_md=sha256\npolicy=policy_any\nunique_subject=no\n"
        "x509_extensions=ext\n[policy_any]\ncommonName=supplied\n"
    )
    leaf_cfg = root / "expired.cnf"
    leaf_cfg.write_text(
        "[req]\ndistinguished_name=dn\nprompt=no\n[dn]\nCN=localhost\n"
        "[ext]\nsubjectAltName=DNS:localhost\nbasicConstraints=CA:FALSE\n"
        "keyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n"
        "subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid,issuer\n"
    )
    key = root / "expired.key"
    csr = root / "expired.csr"
    cert = root / "expired.pem"
    for cmd in (
        [OPENSSL, "req", "-newkey", "rsa:2048", "-nodes", "-keyout", str(key), "-out", str(csr), "-config", str(leaf_cfg)],
        [OPENSSL, "ca", "-batch", "-config", str(cfg), "-in", str(csr), "-out", str(cert),
         "-startdate", "20200101000000Z", "-enddate", "20200102000000Z",
         "-extfile", str(leaf_cfg), "-extensions", "ext"],
    ):
        r = run(cmd)
        if r.returncode != 0:
            raise RuntimeError(r.stderr)
    return cert, key


def pem_fingerprint(cert: Path) -> str:
    r = run([OPENSSL, "x509", "-in", str(cert), "-noout", "-fingerprint", "-sha256"])
    return r.stdout.strip().split("=", 1)[1].replace(":", "").lower()


def served_fingerprint(port: int, ca: Path) -> str | None:
    ctx = ssl.create_default_context(cafile=str(ca))
    ctx.check_hostname = True
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=5) as raw:
            with ctx.wrap_socket(raw, server_hostname="localhost") as tls:
                der = tls.getpeercert(binary_form=True)
                return hashlib.sha256(der).hexdigest()
    except Exception as exc:  # noqa: BLE001 - report the real failure
        print(f"TLS probe failed: {exc}")
        return None


def write_config(root: Path, port: int, cert: Path, key: Path) -> Path:
    cfg = root / "config.toml"
    cfg.write_text(
        "config_version = 2\n[logging]\nlevel = \"warn\"\n"
        "[control_api]\nenabled = true\n"
        f'unix_socket = "{root / "api.sock"}"\nstate_dir = "{root / "state"}"\n'
        "[[server]]\n"
        f'listen = "127.0.0.1:{port}"\nserver_name = ["localhost"]\nroutes = ["site"]\n'
        "[server.tls]\n"
        f'cert = "{cert}"\nkey = "{key}"\n'
        "[[route]]\nname = \"site\"\nmatch = { path = \"/\" }\nrespond = { status = 200, body = \"ok\" }\n"
    )
    return cfg


def main() -> int:
    root = Path(tempfile.mkdtemp(prefix="adm04-cert-"))
    make_ca(root)
    cert1, key1 = make_leaf(root, "leaf1", 1001)
    cert2, key2 = make_leaf(root, "leaf2", 1002)
    port = free_port()
    cfg = write_config(root, port, cert1, key1)
    env = dict(os.environ)
    env["EXYONQ_CONFIG"] = str(cfg)
    env["EXYONQ_CONTROL_SOCKET"] = str(root / "control.sock")
    env["EXYONQ_CACHE_PURGE_SOCKET"] = str(root / "purge.sock")
    proc = subprocess.Popen([BIN, "serve", "-c", str(cfg)], env=env,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    sock = root / "api.sock"
    try:
        deadline = time.time() + 20
        while time.time() < deadline and not sock.exists():
            if proc.poll() is not None:
                raise RuntimeError(proc.stderr.read())
            time.sleep(0.1)
        admin = (root / "state" / "control-api-bootstrap-token").read_text().strip()
        conn = UnixHTTP(str(sock))
        status, _, body = request(conn, "GET", "/api/v1/tls/certificates", admin)
        certs = json.loads(body) if status == 200 else []
        check("inventory lists configured certificate", status == 200 and certs and certs[0]["id"] == pem_fingerprint(cert1), str(certs[:1]))

        status, headers, body = request(conn, "GET", "/api/v1/config/revision", admin)
        etag = headers.get("etag")
        material = {
            "cert_pem": cert2.read_text(),
            "key_pem": key2.read_text(),
            "domains": ["localhost"],
            "activate_server": 0,
            "health_gate": True,
        }
        status, _, body = request(conn, "POST", "/api/v1/tls/certificates", admin, material,
                                  {"If-Match": etag})
        check("import+activate accepted", status == 200, f"{status} {body[:160]!r}")
        op = json.loads(body) if status == 200 else {}
        check("import returns new fingerprint", op.get("id") == pem_fingerprint(cert2), str(op))
        check("private key is not returned", "PRIVATE KEY" not in body.decode())
        served = served_fingerprint(port, root / "ca.pem")
        check("real TLS handshake serves imported certificate", served == pem_fingerprint(cert2), f"served={served}")

        # The new key material is owner-only.
        key_files = list((root / "state" / "certificates").glob("*.key"))
        check("imported key file mode 0600", bool(key_files) and all((p.stat().st_mode & 0o777) == 0o600 for p in key_files))

        # Negative cases: wrong key, wrong domain, malformed, RBAC, stale.
        status, _, token_body = request(conn, "POST", "/api/v2/tokens", admin,
                                        {"name": "viewer", "role": "viewer", "scopes": ["read"], "resources": ["*"]})
        viewer = json.loads(token_body)["secret"] if status in (200, 201) else None
        check("viewer token created for RBAC test", viewer is not None, f"{status} {token_body[:120]!r}")
        status, _, _ = request(conn, "POST", "/api/v1/tls/certificates", viewer,
                               {"cert_pem": cert1.read_text(), "key_pem": key1.read_text()})
        check("viewer cannot import certificate", status == 403, str(status))
        status, _, _ = request(conn, "POST", "/api/v1/tls/certificates", admin,
                               {"cert_pem": "not a pem", "key_pem": key1.read_text()})
        check("malformed PEM rejected", status == 400, str(status))
        # A chain whose issuer does not match the leaf must not be stored.
        ca2_cert, ca2_key = make_leaf(root, "ca2", 3001)
        status, _, _ = request(conn, "POST", "/api/v1/tls/certificates", admin,
                               {"cert_pem": cert1.read_text(), "key_pem": key1.read_text(),
                                "chain_pem": ca2_cert.read_text()})
        check("invalid chain order rejected", status == 400, str(status))
        expired_cert, expired_key = make_expired_leaf(root)
        status, _, _ = request(conn, "POST", "/api/v1/tls/certificates", admin,
                               {"cert_pem": expired_cert.read_text(), "key_pem": expired_key.read_text()})
        check("expired certificate rejected", status == 400, str(status))
        status, _, _ = request(conn, "POST", "/api/v1/tls/certificates", admin,
                               {"cert_pem": cert2.read_text(), "key_pem": key2.read_text(), "activate_server": 0})
        check("activation requires If-Match", status == 412, str(status))
        status, _, _ = request(conn, "POST", "/api/v1/tls/certificates", admin,
                               {"cert_pem": cert1.read_text(), "key_pem": key2.read_text(), "domains": ["localhost"]},
                               {"If-Match": etag})
        check("mismatched key rejected", status == 400, str(status))
        status, _, _ = request(conn, "POST", "/api/v1/tls/certificates", admin,
                               {"cert_pem": cert2.read_text(), "key_pem": key2.read_text(), "domains": ["other.test"]},
                               {"If-Match": etag})
        check("wrong domain rejected", status == 400, str(status))
        status, _, _ = request(conn, "POST", "/api/v1/tls/certificates", admin,
                               {"cert_pem": cert2.read_text(), "key_pem": key2.read_text(), "activate_server": 0},
                               {"If-Match": '"rev-999"'})
        check("stale activation If-Match rejected", status == 412, str(status))
        status, _, _ = request(conn, "GET", "/api/v1/tls/certificates", admin)
        check("inventory remains readable after failures", status == 200)
        status, _, scoped_body = request(conn, "POST", "/api/v2/tokens", admin,
                                        {"name": "scoped", "role": "viewer", "scopes": ["read"],
                                         "resources": ["vhost:other.test"]})
        scoped = json.loads(scoped_body)["secret"] if status in (200, 201) else None
        status, _, list_body = request(conn, "GET", "/api/v1/tls/certificates", scoped)
        check("resource-scoped inventory hides other vhost certificates",
              status == 200 and json.loads(list_body) == [], list_body[:120].decode("utf-8", "replace"))
        status, _, _ = request(conn, "POST", "/api/v1/tls/acme/issue", admin, {"server": 0, "force": True})
        check("ACME issue on non-ACME server rejected", status == 400, str(status))
        status, _, _ = request(conn, "POST", "/api/v1/tls/certificates/missing/renew", admin)
        check("unknown certificate renew 404", status == 404, str(status))
        check("failed activation kept imported cert live", served_fingerprint(port, root / "ca.pem") == pem_fingerprint(cert2))
    finally:
        proc.terminate()
        try:
            proc.wait(5)
        except subprocess.TimeoutExpired:
            proc.kill()
        shutil.rmtree(root, ignore_errors=True)

    failed = [name for name, ok in CHECKS if not ok]
    print(f"ADM04_CERT_E2E={'PASS' if not failed else 'FAIL'} checks={len(CHECKS)} failed={len(failed)}")
    return 0 if not failed else 1


if __name__ == "__main__":
    raise SystemExit(main())
