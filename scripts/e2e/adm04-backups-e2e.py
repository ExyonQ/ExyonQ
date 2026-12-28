#!/usr/bin/env python3
"""ADM-04 backup create/verify/restore/delete E2E against the real binary."""
from __future__ import annotations

import http.client
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

BIN = sys.argv[1] if len(sys.argv) > 1 else os.environ.get("EXYONQ_BIN", "target/debug/exyonq")
CHECKS: list[tuple[str, bool]] = []


def check(name: str, ok: bool, detail: str = "") -> None:
    CHECKS.append((name, ok))
    print(f"{'PASS' if ok else 'FAIL'} {name}" + (f" ({detail})" if detail else ""))


class U(http.client.HTTPConnection):
    def __init__(self, path: str) -> None:
        super().__init__("localhost", timeout=10)
        self.path = path

    def connect(self) -> None:
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self.path)


def request(conn, method, path, token=None, body=None, headers=None):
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


def poll_job(conn, job_id: str, token: str, timeout: float = 30.0) -> dict:
    deadline = time.time() + timeout
    while time.time() < deadline:
        status, _, body = request(conn, "GET", f"/api/v2/jobs/{job_id}", token)
        if status != 200:
            raise RuntimeError(f"job status {status}: {body!r}")
        view = json.loads(body)
        if view["state"] not in ("pending", "running"):
            return view
        time.sleep(0.2)
    raise RuntimeError("job timeout")


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def main() -> int:
    root = Path(tempfile.mkdtemp(prefix="adm04-backup-"))
    port = free_port()
    site = root / "site"
    site.mkdir()
    (site / "index.html").write_text("ok\n")
    cfg = root / "config.toml"
    cfg.write_text(
        "config_version = 2\n[logging]\nlevel = \"warn\"\n"
        "[control_api]\nenabled = true\n"
        f'unix_socket = "{root / "api.sock"}"\nstate_dir = "{root / "state"}"\n'
        "[[server]]\n"
        f'listen = "127.0.0.1:{port}"\nserver_name = ["backup.test"]\nroutes = ["site"]\n'
        "[[route]]\nname = \"site\"\nmatch = { path = \"/\" }\n"
        f'root = "{site}"\n'
    )
    env = dict(os.environ)
    env.update({
        "EXYONQ_CONFIG": str(cfg),
        "EXYONQ_CONTROL_SOCKET": str(root / "control.sock"),
        "EXYONQ_CACHE_PURGE_SOCKET": str(root / "purge.sock"),
    })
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
        conn = U(str(sock))
        status, _, body = request(conn, "POST", "/api/v2/tokens", admin,
                                  {"name": "viewer", "role": "viewer", "scopes": ["read"], "resources": ["*"]})
        viewer = json.loads(body)["secret"] if status in (200, 201) else None
        status, _, body = request(conn, "POST", "/api/v1/config/vhosts", admin,
                                  {"domain": "extra.backup.test", "listen": f"127.0.0.1:{port}",
                                   "path": "/", "root": str(site)})
        check("baseline vhost created", status == 201, str(status))
        check("backup list starts empty", request(conn, "GET", "/api/v1/backups", admin)[0] == 200
              and json.loads(request(conn, "GET", "/api/v1/backups", admin)[2]) == [])
        status, _, body = request(conn, "POST", "/api/v1/backups", admin)
        check("backup create accepted", status == 201, str(status))
        backup = json.loads(body) if status == 201 else {}
        bid = backup.get("id")
        check("backup has id and two entries", bool(bid) and len(backup.get("entries", [])) == 2, str(backup)[:180])
        check("backup excludes token/private key text",
              "PRIVATE KEY" not in body.decode() and "secret" not in body.decode())
        # The backup file is owner-only.
        bfile = root / "state" / "backups" / f"{bid}.json"
        check("backup file mode 0600", bfile.exists() and (bfile.stat().st_mode & 0o777) == 0o600)
        status, _, detail = request(conn, "GET", f"/api/v1/backups/{bid}", admin)
        check("backup detail", status == 200 and json.loads(detail)["id"] == bid)
        status, _, verify = request(conn, "POST", f"/api/v1/backups/{bid}/verify", admin)
        check("backup verify valid", status == 200 and json.loads(verify)["valid"] is True)

        # Mutate the managed config, then restore the backup.
        status, headers, _ = request(conn, "GET", "/api/v1/config/revision", admin)
        patch_etag = headers["etag"]
        status, _, _ = request(conn, "PATCH", "/api/v1/config/vhosts/extra.backup.test", admin,
                               {"root": str(root / "missing")}, {"If-Match": patch_etag})
        check("vhost mutation before restore", status == 200, str(status))
        status, headers, _ = request(conn, "GET", "/api/v1/config/revision", admin)
        etag = headers["etag"]
        status, _, restore = request(conn, "POST", f"/api/v1/backups/{bid}/restore", admin,
                                     {"health_gate": False}, {"If-Match": etag})
        check("backup restore accepted", status == 202, f"{status} {restore[:120]!r}")
        job = poll_job(conn, json.loads(restore)["job_id"], admin) if status == 202 else {}
        check("backup restore job succeeded", job.get("state") == "succeeded", str(job))
        status, _, cfg_body = request(conn, "GET", "/api/v1/config", admin)
        vhosts = json.loads(cfg_body).get("vhosts", []) if status == 200 else []
        check("restore reinstated backed-up vhost", any(v["domain"] == "extra.backup.test" for v in vhosts))
        status, _, _ = request(conn, "POST", f"/api/v1/backups/{bid}/restore", admin,
                               {"health_gate": False}, {"If-Match": '"rev-999"'})
        check("stale restore If-Match rejected", status == 412, str(status))

        # RBAC: viewer cannot create/list/verify/restore/delete.
        if viewer:
            for method, path in (("GET", "/api/v1/backups"), ("POST", "/api/v1/backups"),
                                 ("POST", f"/api/v1/backups/{bid}/verify"),
                                 ("DELETE", f"/api/v1/backups/{bid}")):
                status, _, _ = request(conn, method, path, viewer)
                check(f"viewer denied {method} {path}", status == 403, str(status))

        # Corrupt the stored document: hash mismatch must fail without a change.
        status, _, before_rev = request(conn, "GET", "/api/v1/config/revision", admin)
        rev_before = json.loads(before_rev)["revision"] if status == 200 else -1
        raw = json.loads(bfile.read_text())
        raw["effective"]["sha256"] = "00" * 32
        bfile.write_text(json.dumps(raw))
        status, _, _ = request(conn, "POST", f"/api/v1/backups/{bid}/verify", admin)
        check("corrupt backup verify rejected", status == 400, str(status))
        status, _, _ = request(conn, "POST", f"/api/v1/backups/{bid}/restore", admin,
                               {"health_gate": False}, {"If-Match": etag})
        check("corrupt backup restore rejected", status == 400, str(status))
        status, _, after_rev = request(conn, "GET", "/api/v1/config/revision", admin)
        check("corrupt restore made no revision change", status == 200 and json.loads(after_rev)["revision"] == rev_before)
        # A syntactically valid JSON document with a matching hash but invalid
        # embedded TOML must also fail before any transaction.
        raw = json.loads(bfile.read_text())
        raw["effective"]["contents"] = "not valid toml = ["
        import hashlib
        raw["effective"]["sha256"] = hashlib.sha256(raw["effective"]["contents"].encode()).hexdigest()
        bfile.write_text(json.dumps(raw))
        status, _, _ = request(conn, "POST", f"/api/v1/backups/{bid}/verify", admin)
        check("malicious embedded config rejected", status == 400, str(status))
        status, _, _ = request(conn, "POST", f"/api/v1/backups/{bid}/restore", admin,
                               {"health_gate": False}, {"If-Match": etag})
        check("malicious embedded config restore rejected", status == 400, str(status))
        # Malformed JSON and a traversal id are rejected without a write.
        bfile.write_text("{\"format\":\"evil\"}")
        status, _, _ = request(conn, "POST", f"/api/v1/backups/{bid}/verify", admin)
        check("malformed backup verify rejected", status == 400, str(status))
        status, _, _ = request(conn, "GET", "/api/v1/backups/..%2f..%2fetc", admin)
        check("traversal backup id rejected", status in (400, 404), str(status))

        # Delete and prove absence.
        status, _, _ = request(conn, "DELETE", f"/api/v1/backups/{bid}", admin)
        check("backup delete accepted", status == 200, str(status))
        status, _, _ = request(conn, "GET", f"/api/v1/backups/{bid}", admin)
        check("deleted backup is gone", status == 404, str(status))
    finally:
        proc.terminate()
        try:
            proc.wait(5)
        except subprocess.TimeoutExpired:
            proc.kill()
        shutil.rmtree(root, ignore_errors=True)
    failed = [n for n, ok in CHECKS if not ok]
    print(f"ADM04_BACKUP_E2E={'PASS' if not failed else 'FAIL'} checks={len(CHECKS)} failed={len(failed)}")
    return 0 if not failed else 1


if __name__ == "__main__":
    raise SystemExit(main())
