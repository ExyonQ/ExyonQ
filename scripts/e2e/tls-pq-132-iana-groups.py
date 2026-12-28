#!/usr/bin/env python3
"""#132 directed E2E: P-521 and the P-256/P-384 ML-KEM hybrids.

Uses the real binaries, the lab CA/leaf, OpenSSL s_client for HTTP/1.1 and the
ngtcp2 osslclient (OpenSSL + nghttp3) for HTTP/3. The client is external test
tooling, not part of the product.

Environment:
  EXYONQ_BIN             s2n/default binary with the tls-openssl feature
  EXYONQ_QUICHE_BIN      quiche binary for rejection cases
  EXYONQ_QUICHE_OSSL_BIN optional quiche+OpenSSL binary; when absent the
                         quiche P-521 cell is reported UNEXECUTED
  NGTCP2_CLIENT          path to ngtcp2's osslclient
  OPENSSL_BIN            OpenSSL >= 4.0 s_client
  LAB                    ca.pem/server.pem/server.key/www/index.html
"""
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

BIN = os.environ["EXYONQ_BIN"]
QUICHE = os.environ.get("EXYONQ_QUICHE_BIN", "")
QUICHE_OSSL = os.environ.get("EXYONQ_QUICHE_OSSL_BIN", "")
CLIENT = os.environ["NGTCP2_CLIENT"]
OPENSSL = os.environ["OPENSSL_BIN"]
LAB = Path(os.environ["LAB"])
PORT = 28433
H3_PORT = 28434
results: list[tuple[str, str, str]] = []


def record(status: str, name: str, detail: str) -> None:
    results.append((status, name, detail))
    print(f"[{status}] {name} - {detail}", flush=True)


def run(cmd, timeout=40, env=None):
    return subprocess.run(
        cmd, capture_output=True, text=True, timeout=timeout,
        stdin=subprocess.DEVNULL, env=env,
    )


def write_config(path: Path, extras: str, provider: str = "") -> None:
    h3 = ""
    if provider:
        h3 = (
            f"\n[http3]\nenabled = true\nprovider = \"{provider}\"\n"
            f"listen = \"127.0.0.1:{H3_PORT}\"\n"
        )
    path.write_text(
        f"config_version = 1\n{h3}\n[[server]]\nlisten = \"127.0.0.1:{PORT}\"\n"
        f"routes = [\"site\"]\ntls = {{ cert = \"{LAB}/server.pem\", "
        f"key = \"{LAB}/server.key\"{extras} }}\n"
        f"[[route]]\nname = \"site\"\nmatch = {{ path = \"/site\" }}\n"
        f"root = \"{LAB}/www\"\nindex = \"index.html\"\n"
    )


class Server:
    def __init__(self, binary: str, cfg: Path):
        self.log = tempfile.NamedTemporaryFile(delete=False, suffix=".log")
        self.proc = subprocess.Popen(
            [binary, "serve", "--config", str(cfg)],
            stdout=self.log, stderr=subprocess.STDOUT,
            env={**os.environ, "EXYONQ_CONFIG": str(cfg),
                 "EXYONQ_CONTROL_SOCKET": str(LAB / "ctl.sock")},
        )
        for _ in range(80):
            if self.proc.poll() is not None:
                return
            time.sleep(0.1)

    def ready(self):
        return self.proc.poll() is None

    def stop(self):
        self.proc.kill()
        self.proc.wait(timeout=10)


def tcp_get(group: str) -> tuple[int, bool]:
    req = "GET /site/ HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
    r = subprocess.run(
        [OPENSSL, "s_client", "-connect", f"127.0.0.1:{PORT}",
         "-servername", "localhost", "-CAfile", str(LAB / "ca.pem"),
         "-verify_hostname", "localhost", "-verify_return_error",
         "-tls1_3", "-groups", group, "-quiet"],
        input=req.encode(), capture_output=True, timeout=30,
    )
    out = (r.stdout + r.stderr).decode(errors="replace")
    return r.returncode, "HTTP/1.1 200" in out and "baseline-body" in out


def h3_get(group: str) -> tuple[int, str, str]:
    dl = Path(tempfile.mkdtemp())
    env = {**os.environ, "SSL_CERT_FILE": str(LAB / "ca.pem")}
    r = run(
        [CLIENT, f"--groups={group}", "--sni=localhost", f"--download={dl}",
         "127.0.0.1", str(H3_PORT), f"https://localhost:{H3_PORT}/site/"],
        timeout=40, env=env,
    )
    body = ""
    for f in dl.rglob("*"):
        if f.is_file():
            body = f.read_text(errors="replace")
            break
    shutil.rmtree(dl, ignore_errors=True)
    lines = [line for line in r.stderr.splitlines() if "Negotiated group is" in line]
    return r.returncode, body, lines[0] if lines else ""


def main() -> int:
    if not LAB.is_dir():
        print(f"LAB missing: {LAB}", file=sys.stderr)
        return 2

    cases = [
        ("P-521", "secp521r1", ', pqc = "off", groups = ["secp521r1", "X25519"]'),
        ("SecP256r1MLKEM768", "SecP256r1MLKEM768",
         ', pqc = "require", protocols = ["TLSv1.3"], groups = ["SecP256r1MLKEM768"]'),
        ("SecP384r1MLKEM1024", "SecP384r1MLKEM1024",
         ', pqc = "require", protocols = ["TLSv1.3"], groups = ["SecP384r1MLKEM1024"]'),
    ]
    for name, group, extra in cases:
        cfg = LAB / f"iana-tcp-{group}.toml"
        write_config(cfg, extra)
        srv = Server(BIN, cfg)
        if not srv.ready():
            record("FAIL", f"tcp/{name}",
                   "server did not start: " + Path(srv.log.name).read_text()[-400:])
        else:
            rc, ok = tcp_get(group)
            record("PASS" if rc == 0 and ok else "FAIL", f"tcp/{name}",
                   f"exit={rc} body200={ok}")
        srv.stop()

    for name, group in [
        ("P-521", "secp521r1"),
        ("SecP256r1MLKEM768", "SecP256r1MLKEM768"),
        ("SecP384r1MLKEM1024", "SecP384r1MLKEM1024"),
    ]:
        cfg = LAB / f"iana-h3-{group}.toml"
        if group == "secp521r1":
            extra = ', pqc = "off", groups = ["secp521r1", "X25519"]'
        else:
            extra = f', pqc = "require", protocols = ["TLSv1.3"], groups = ["{group}"]'
        write_config(cfg, extra, provider="s2n")
        srv = Server(BIN, cfg)
        if not srv.ready():
            record("FAIL", f"s2n-h3/{name}",
                   "server did not start: " + Path(srv.log.name).read_text()[-400:])
        else:
            rc, body, grp = h3_get(group)
            ok = rc == 0 and body == "baseline-body" and group in grp
            record("PASS" if ok else "FAIL", f"s2n-h3/{name}",
                   f"exit={rc} body={body!r} {grp or 'no group log'}")
        srv.stop()

    cfg = LAB / "iana-quiche-p521.toml"
    write_config(cfg, ', pqc = "off", groups = ["secp521r1", "X25519"]', provider="quiche")
    if QUICHE_OSSL:
        srv = Server(QUICHE_OSSL, cfg)
        if not srv.ready():
            record("UNEXECUTED", "quiche-h3/secp521r1",
                   "quiche+OpenSSL binary did not start (BoringSSL/OpenSSL collision)")
        else:
            rc, body, grp = h3_get("secp521r1")
            ok = rc == 0 and body == "baseline-body" and "secp521r1" in grp
            record("PASS" if ok else "FAIL", "quiche-h3/secp521r1",
                   f"exit={rc} body={body!r} {grp or 'no group log'}")
        srv.stop()
    else:
        record("UNEXECUTED", "quiche-h3/secp521r1",
               "no quiche+OpenSSL binary: BoringSSL+OpenSSL in one process crashed (SIGBUS)")

    for group in ("SecP256r1MLKEM768", "SecP384r1MLKEM1024"):
        cfg = LAB / f"iana-quiche-{group}.toml"
        write_config(
            cfg,
            f', pqc = "require", protocols = ["TLSv1.3"], groups = ["{group}"]',
            provider="quiche",
        )
        binary = QUICHE or BIN
        r = run([binary, "validate", str(cfg)])
        out = r.stdout + r.stderr
        ok = r.returncode != 0 and group in out and "BoringSSL" in out
        record("PASS" if ok else "FAIL", f"quiche/reject/{group}",
               f"exit={r.returncode}")

    failed = [r for r in results if r[0] == "FAIL"]
    print(f"SUMMARY pass={sum(1 for r in results if r[0]=='PASS')} "
          f"fail={len(failed)} unexecuted={sum(1 for r in results if r[0]=='UNEXECUTED')}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
