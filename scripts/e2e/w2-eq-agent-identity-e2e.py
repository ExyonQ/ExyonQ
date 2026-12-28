#!/usr/bin/env python3
"""W2 local identity E2E: generate key/CSR, sign with a real lab CA, install,
and use the installed identity with the existing HTTP/2 mTLS transport.

Uses real `eq-agent`, OpenSSL lab certificates and an independent nginx mTLS
server. The private key is generated locally, never printed or copied to the
CA; failures must reject and must preserve an already installed certificate.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
AGENT = Path(os.environ.get("EQ_AGENT_BIN", str(ROOT / "target/debug/eq-agent")))
NGINX = Path(os.environ.get("EQ_AGENT_NGINX_BIN", shutil.which("nginx") or "/usr/sbin/nginx"))
CHECKS: list[tuple[str, bool]] = []
BODY = b"eq-agent-identity-ok"
TOKEN = "local-admin-token-identity-must-stay-local"


def check(name: str, ok: bool, detail: str = "") -> None:
    CHECKS.append((name, ok))
    print(f"{'PASS' if ok else 'FAIL'} {name}" + (f" ({detail})" if detail else ""))


def run(args: list[str], cwd: Path | None = None, timeout: int = 40) -> tuple[int, str, str]:
    proc = subprocess.run(args, cwd=str(cwd) if cwd else None, capture_output=True, text=True, timeout=timeout)
    return proc.returncode, proc.stdout, proc.stderr


def openssl(args: list[str], cwd: Path) -> None:
    proc = subprocess.run(["openssl", *args], cwd=str(cwd), capture_output=True, text=True, timeout=30)
    if proc.returncode != 0:
        raise RuntimeError(f"openssl {args[0]} failed rc={proc.returncode}")


def mode(path: Path) -> int:
    return stat.S_IMODE(os.stat(path).st_mode)


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def pem_der_sha256(path: Path) -> str:
    lines = [line.strip() for line in path.read_text().splitlines() if not line.startswith("-----")]
    return hashlib.sha256(base64.b64decode("".join(lines))).hexdigest()


def sign_csr(csr: Path, ca: Path, ca_key: Path, out: Path, ext: Path, expired: bool = False) -> None:
    help_rc, help_out, help_err = run(["openssl", "x509", "-help"])
    args = [
        "x509", "-req", "-in", str(csr), "-CA", str(ca), "-CAkey", str(ca_key),
        "-CAcreateserial", "-out", str(out), "-sha256", "-extfile", str(ext),
    ]
    if expired:
        if "-not_before" in help_out + help_err:
            args += ["-not_before", "20200101000000Z", "-not_after", "20200102000000Z"]
        else:
            args += ["-days", "0"]
    else:
        args += ["-days", "3"]
    openssl(args, out.parent)
    if expired and "-not_before" not in help_out + help_err:
        time.sleep(1.2)
    if "-not_before" in help_out + help_err:
        # Older OpenSSL ignores the option if unsupported; verify the result.
        pass


def generate_lab_pki(root: Path) -> dict[str, Path]:
    pki = root / "pki"
    pki.mkdir(mode=0o700)
    for name in ("ca", "ca2"):
        openssl([
            "req", "-x509", "-newkey", "rsa:2048", "-sha256", "-days", "5", "-nodes",
            "-keyout", f"{name}.key", "-out", f"{name}.crt", "-subj", f"/CN=eq-agent-{name}",
            "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign",
        ], pki)
    (pki / "server.ext").write_text(
        "subjectAltName=DNS:localhost\nbasicConstraints=CA:FALSE\n"
        "keyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n"
    )
    (pki / "client.ext").write_text(
        "basicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=clientAuth\n"
    )
    (pki / "serverauth.ext").write_text(
        "basicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\n"
    )
    openssl(["req", "-newkey", "rsa:2048", "-nodes", "-keyout", "server.key", "-out", "server.csr", "-subj", "/CN=localhost"], pki)
    openssl([
        "x509", "-req", "-in", "server.csr", "-CA", "ca.crt", "-CAkey", "ca.key", "-CAcreateserial",
        "-out", "server.crt", "-days", "3", "-sha256", "-extfile", "server.ext",
    ], pki)
    openssl(["req", "-newkey", "rsa:2048", "-nodes", "-keyout", "other.key", "-out", "other.csr", "-subj", "/CN=other-client"], pki)
    for key in pki.glob("*.key"):
        os.chmod(key, 0o600)
    return {
        "ca": pki / "ca.crt", "ca_key": pki / "ca.key",
        "ca2": pki / "ca2.crt", "ca2_key": pki / "ca2.key",
        "server_cert": pki / "server.crt", "server_key": pki / "server.key",
        "client_ext": pki / "client.ext", "serverauth_ext": pki / "serverauth.ext",
        "other_csr": pki / "other.csr",
    }


def nginx_version() -> tuple[int, int, int]:
    rc, out, err = run([str(NGINX), "-v"])
    import re
    match = re.search(r"nginx/(\d+)\.(\d+)\.(\d+)", out + err)
    if rc != 0 or match is None:
        raise RuntimeError("cannot determine nginx version")
    return int(match.group(1)), int(match.group(2)), int(match.group(3))


def start_nginx(root: Path, port: int, pki: dict[str, Path]) -> tuple[subprocess.Popen, Path]:
    nroot = root / "nginx"
    nroot.mkdir(mode=0o700)
    for sub in ("client_body", "proxy", "fastcgi", "uwsgi", "scgi"):
        (nroot / sub).mkdir()
    access = nroot / "access.log"
    error = nroot / "error.log"
    modern = nginx_version() >= (1, 25, 1)
    listen = f"listen 127.0.0.1:{port} ssl;" if modern else f"listen 127.0.0.1:{port} ssl http2;"
    http2 = "        http2 on;\n" if modern else ""
    conf = nroot / "nginx.conf"
    conf.write_text(
        "daemon off;\nmaster_process off;\n"
        f"pid {nroot / 'nginx.pid'};\nerror_log {error} warn;\n"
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
        f"        {listen}\n{http2}"
        "        server_name localhost;\n"
        f"        ssl_certificate {pki['server_cert']};\n"
        f"        ssl_certificate_key {pki['server_key']};\n"
        "        ssl_protocols TLSv1.2 TLSv1.3;\n"
        f"        ssl_client_certificate {pki['ca']};\n"
        "        ssl_verify_client on;\n        ssl_verify_depth 2;\n"
        "        location / { default_type text/plain; return 200 \"eq-agent-identity-ok\"; }\n"
        "    }\n}\n"
    )
    probe = run([str(NGINX), "-t", "-p", str(nroot), "-c", str(conf)])
    if probe[0] != 0:
        raise RuntimeError("nginx config test failed: " + probe[2][-300:])
    proc = subprocess.Popen(
        [str(NGINX), "-p", str(nroot), "-c", str(conf)],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, start_new_session=True,
    )
    deadline = time.time() + 10
    while time.time() < deadline:
        if proc.poll() is not None:
            raise RuntimeError("nginx exited early")
        with socket.socket() as probe_sock:
            probe_sock.settimeout(0.3)
            if probe_sock.connect_ex(("127.0.0.1", port)) == 0:
                return proc, access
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


def free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def agent(args: list[str]) -> tuple[int, dict, str, str]:
    rc, out, err = run([str(AGENT), "--format", "json", *args], timeout=40)
    try:
        data = json.loads(out) if out.strip().startswith("{") else {}
    except json.JSONDecodeError:
        data = {}
    return rc, data, out, err


def main() -> int:
    if not (AGENT.exists() and Path(NGINX).exists()):
        print("W2_IDENTITY_E2E=BLOCKED missing eq-agent/nginx")
        return 2
    root = Path(tempfile.mkdtemp(prefix="w2-identity-", dir="/tmp"))
    nginx_proc = None
    outputs: list[str] = []
    try:
        pki = generate_lab_pki(root)
        identity = root / "identity"
        common = "w2-agent-identity-lab"
        rc, data, out, err = agent(["--identity-dir", str(identity), "identity", "init", "--common-name", common])
        outputs += [out, err]
        key_file = identity / "agent.key"
        csr_file = identity / "agent.csr"
        cert_file = identity / "agent.crt"
        check("identity init exit 0", rc == 0, f"rc={rc}")
        check("identity init report ok", data.get("ok") is True and data.get("common_name") == common)
        check("key generated locally in identity dir", key_file.is_file() and csr_file.is_file())
        check("key/csr/dir modes are 0600/0644/0700", mode(key_file) == 0o600 and mode(csr_file) == 0o644 and mode(identity) == 0o700)
        key_bytes = key_file.read_bytes()
        csr_bytes = csr_file.read_bytes()
        check("private key stays out of CSR/report/stdout/stderr", b"PRIVATE KEY" in key_bytes and b"PRIVATE KEY" not in csr_bytes and "PRIVATE KEY" not in out + err)
        check("init report has CSR digest and no key", data.get("csr_sha256") == hashlib.sha256(csr_bytes).hexdigest() and key_bytes.decode() not in out)
        check("init output has no token/key material", TOKEN not in out + err and key_bytes.decode().strip() not in out + err)
        # Refuse overwrite.
        rc, data, out, err = agent(["--identity-dir", str(identity), "identity", "init", "--common-name", common])
        outputs += [out, err]
        check("second init refused without overwrite", rc == 2 and data.get("error", {}).get("kind") == "identity")
        check("existing key/csr unchanged", key_file.read_bytes() == key_bytes and csr_file.read_bytes() == csr_bytes)
        check("init refusal no key/token leak", key_bytes.decode().strip() not in out + err and TOKEN not in out + err)

        # Sign the agent CSR with the lab CA (and malformed variants).
        valid = root / "valid.crt"
        expired = root / "expired.crt"
        untrusted = root / "untrusted.crt"
        mismatch = root / "mismatch.crt"
        server_only = root / "server-only.crt"
        sign_csr(csr_file, pki["ca"], pki["ca_key"], valid, pki["client_ext"])
        sign_csr(csr_file, pki["ca"], pki["ca_key"], expired, pki["client_ext"], expired=True)
        sign_csr(csr_file, pki["ca2"], pki["ca2_key"], untrusted, pki["client_ext"])
        sign_csr(pki["other_csr"], pki["ca"], pki["ca_key"], mismatch, pki["client_ext"])
        sign_csr(csr_file, pki["ca"], pki["ca_key"], server_only, pki["serverauth_ext"])

        def install(cert: Path, ca: Path, replace: bool = False) -> tuple[int, dict, str, str]:
            args = ["--identity-dir", str(identity), "identity", "install", "--cert-file", str(cert), "--ca-file", str(ca)]
            if replace:
                args.append("--replace")
            return agent(args)

        rc, data, out, err = install(untrusted, pki["ca"])
        outputs += [out, err]
        check("untrusted CA certificate rejected", rc == 2 and data.get("error", {}).get("kind") == "identity", f"rc={rc}")
        check("rejected install leaves no cert", not cert_file.exists())
        rc, data, out, err = install(mismatch, pki["ca"])
        outputs += [out, err]
        check("certificate for another key rejected", rc == 2 and data.get("error", {}).get("kind") == "identity" and "does not match" in data.get("error", {}).get("message", ""), data.get("error", {}).get("message", "")[:90])
        rc, data, out, err = install(expired, pki["ca"])
        outputs += [out, err]
        check("expired certificate rejected", rc == 2 and data.get("error", {}).get("kind") == "identity" and "expired" in data.get("error", {}).get("message", ""), data.get("error", {}).get("message", "")[:90])
        rc, data, out, err = install(server_only, pki["ca"])
        outputs += [out, err]
        check("server-auth-only certificate rejected for client auth", rc == 2 and data.get("error", {}).get("kind") == "identity" and "client authentication" in data.get("error", {}).get("message", ""), data.get("error", {}).get("message", "")[:90])
        bad_cert = root / "bad.crt"
        bad_cert.write_text("not a certificate\n")
        rc, data, out, err = install(bad_cert, pki["ca"])
        outputs += [out, err]
        check("invalid certificate PEM rejected", rc == 2 and data.get("error", {}).get("kind") == "identity")
        bad_ca = root / "bad-ca.crt"
        bad_ca.write_text("not a CA\n")
        rc, data, out, err = install(valid, bad_ca)
        outputs += [out, err]
        check("invalid CA PEM rejected", rc == 2 and data.get("error", {}).get("kind") == "identity")

        # Valid install, then failed replaces must preserve it.
        rc, data, out, err = install(valid, pki["ca"])
        outputs += [out, err]
        check("valid certificate install exit 0", rc == 0, f"rc={rc}")
        check("valid install report ok", data.get("ok") is True and data.get("replaced") is False)
        check("installed cert mode 0644 and key unchanged", cert_file.is_file() and mode(cert_file) == 0o644 and key_file.read_bytes() == key_bytes)
        check("install report subject/issuer/digests", common in data.get("subject", "") and "eq-agent-ca" in data.get("issuer", "") and data.get("cert_sha256") == pem_der_sha256(cert_file))
        check("install output has no key/token", "PRIVATE KEY" not in out + err and key_bytes.decode().strip() not in out + err and TOKEN not in out + err)
        installed_cert = cert_file.read_bytes()
        rc, data, out, err = install(valid, pki["ca"])
        outputs += [out, err]
        check("install without --replace refused", rc == 2 and data.get("error", {}).get("kind") == "identity")
        for bad, label in ((expired, "expired"), (mismatch, "mismatched"), (untrusted, "untrusted")):
            rc, data, out, err = install(bad, pki["ca"], replace=True)
            outputs += [out, err]
            check(f"failed --replace ({label}) preserves installed cert", rc == 2 and cert_file.read_bytes() == installed_cert and key_file.read_bytes() == key_bytes)
        check("no temp certificate files left", not list(identity.glob(".agent.crt.tmp-*")))

        # Unsafe directory, key mode and symlink.
        unsafe_dir = root / "open-dir"
        unsafe_dir.mkdir()
        os.chmod(unsafe_dir, 0o755)
        rc, data, out, err = agent(["--identity-dir", str(unsafe_dir), "identity", "init"])
        outputs += [out, err]
        check("directory mode 0755 rejected", rc == 2 and data.get("error", {}).get("kind") == "identity" and not (unsafe_dir / "agent.key").exists())
        link_dir = root / "link-dir"
        os.symlink(identity, link_dir)
        rc, data, out, err = agent(["--identity-dir", str(link_dir), "identity", "init"])
        outputs += [out, err]
        check("symlink identity directory rejected", rc == 2 and data.get("error", {}).get("kind") == "identity")
        os.chmod(key_file, 0o644)
        rc, data, out, err = install(valid, pki["ca"], replace=True)
        outputs += [out, err]
        check("insecure key mode 0644 rejected", rc == 2 and data.get("error", {}).get("kind") == "private_key")
        os.chmod(key_file, 0o600)
        real_key = identity / "real.key"
        os.rename(key_file, real_key)
        os.symlink(real_key, key_file)
        rc, data, out, err = install(valid, pki["ca"], replace=True)
        outputs += [out, err]
        check("symlink private key rejected", rc == 2 and data.get("error", {}).get("kind") == "private_key")
        key_file.unlink()
        os.rename(real_key, key_file)
        check("identity cert remains after unsafe attempts", cert_file.read_bytes() == installed_cert and key_file.read_bytes() == key_bytes)

        # Configuration guards for the new identity-dir transport option.
        rc, data, out, err = agent([
            "--remote-url", "https://localhost:9/", "--remote-ca-file", str(pki["ca"]),
            "--remote-identity-dir", str(identity), "--remote-cert-file", str(valid), "remote",
        ])
        outputs += [out, err]
        check("identity-dir and explicit cert/key conflict rejected", rc == 2 and data.get("error", {}).get("kind") == "config" and "not both" in data.get("error", {}).get("message", ""))
        rc, data, out, err = agent(["--remote-identity-dir", str(identity), "remote"])
        outputs += [out, err]
        check("identity-dir with incomplete remote config rejected", rc == 2 and data.get("error", {}).get("kind") == "config" and "incomplete remote configuration" in data.get("error", {}).get("message", ""))
        check("config guard output has no key/token", "PRIVATE KEY" not in out + err and TOKEN not in out + err)

        # Use the installed identity with the existing HTTP/2 mTLS transport.
        token_file = root / "local-admin.token"
        token_file.write_text(TOKEN + "\n")
        os.chmod(token_file, 0o600)
        port = free_port()
        nginx_proc, access_log = start_nginx(root, port, pki)
        rc, out, err = run([
            str(AGENT), "--format", "json",
            "--remote-url", f"https://localhost:{port}/",
            "--remote-ca-file", str(pki["ca"]),
            "--remote-client-ca-file", str(pki["ca"]),
            "--remote-identity-dir", str(identity),
            "--token-file", str(token_file),
            "--socket", str(root / "unused-local.sock"),
            "remote",
        ], timeout=40)
        outputs += [out, err]
        data = json.loads(out) if out.strip().startswith("{") else {}
        remote = data.get("remote", {})
        check("installed identity mTLS remote exit 0", rc == 0, f"rc={rc} error={data.get('error')}")
        check("installed identity HTTP/2 + ALPN h2 + 200", remote.get("http_version") == "HTTP/2.0" and remote.get("alpn") == "h2" and remote.get("status") == 200)
        check("installed identity body digest", remote.get("body_sha256") == hashlib.sha256(BODY).hexdigest() and remote.get("body_bytes") == len(BODY))
        check("remote output has no key/token", "PRIVATE KEY" not in out + err and key_bytes.decode().strip() not in out + err and TOKEN not in out + err)
        stop_nginx(nginx_proc)
        nginx_proc = None
        access = access_log.read_text() if access_log.exists() else ""
        outputs.append(access)
        check("nginx log has no Admin token or Authorization", 'token="-" ' in access and 'auth="-"' in access and TOKEN not in access)
        check("logs/evidence have no key/token/PEM private markers", all("PRIVATE KEY" not in text and TOKEN not in text and key_bytes.decode().strip() not in text for text in outputs))

        # Verify all generated keys stayed out of stdout/stderr/report.
        key_materials = [key_bytes.decode().strip(), pki["ca_key"].read_text().strip(), pki["ca2_key"].read_text().strip()]
        check("no private key material in any agent output", all(material not in "\n".join(outputs) for material in key_materials))
    finally:
        stop_nginx(nginx_proc)
        shutil.rmtree(root, ignore_errors=True)
    failed = sum(1 for _, ok in CHECKS if not ok)
    print(f"W2_IDENTITY_E2E={'PASS' if failed == 0 else 'FAIL'} checks={len(CHECKS)} failed={failed}")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
