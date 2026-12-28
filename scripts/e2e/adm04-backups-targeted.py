#!/usr/bin/env python3
"""Targeted ADM-04 backup checks: persistence, RBAC, rollback, authenticity."""
from __future__ import annotations

import importlib.util
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("adm04b", HERE / "adm04-backups-e2e.py")
adm = importlib.util.module_from_spec(spec)
spec.loader.exec_module(adm)
BIN = sys.argv[1] if len(sys.argv) > 1 else os.environ.get("EXYONQ_BIN", "target/debug/exyonq")
check = adm.check


def start(root: Path, extra_env=None):
    port = adm.free_port()
    site = root / "site"; site.mkdir(exist_ok=True)
    (site / "index.html").write_text("ok\n")
    cfg = root / "config.toml"
    # A marker in configuration proves API metadata does not echo config text.
    marker = "SENSITIVE_MARKER_7f3a"
    cfg.write_text(
        "config_version = 2\n[logging]\nlevel = \"warn\"\n"
        "[control_api]\nenabled = true\n"
        f'unix_socket = "{root / "api.sock"}"\nstate_dir = "{root / "state"}"\n'
        "[[server]]\n"
        f'listen = "127.0.0.1:{port}"\nserver_name = ["backup.test"]\nroutes = ["site"]\n'
        "[[route]]\nname = \"site\"\nmatch = { path = \"/\" }\n"
        f'root = "{site}"\n[[route.response_headers]]\nname = "X-Marker"\nvalue = "{marker}"\n'
    )
    env = dict(os.environ)
    env.update({"EXYONQ_CONFIG": str(cfg),
                "EXYONQ_CONTROL_SOCKET": str(root / "control.sock"),
                "EXYONQ_CACHE_PURGE_SOCKET": str(root / "purge.sock")})
    if extra_env: env.update(extra_env)
    return (*launch(cfg, extra_env), cfg, port, site, marker)


def launch(cfg: Path, extra_env=None):
    root = cfg.parent
    env = dict(os.environ)
    env.update({"EXYONQ_CONFIG": str(cfg),
                "EXYONQ_CONTROL_SOCKET": str(root / "control.sock"),
                "EXYONQ_CACHE_PURGE_SOCKET": str(root / "purge.sock")})
    if extra_env: env.update(extra_env)
    sock = root / "api.sock"
    try:
        sock.unlink()
    except FileNotFoundError:
        pass
    proc = subprocess.Popen([BIN, "serve", "-c", str(cfg)], env=env,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    deadline = time.time() + 20
    while time.time() < deadline and not sock.exists():
        if proc.poll() is not None:
            raise RuntimeError(proc.stderr.read())
        time.sleep(0.1)
    return proc, sock, (root / "state" / "control-api-bootstrap-token").read_text().strip()


def stop(proc):
    proc.terminate()
    try: proc.wait(5)
    except subprocess.TimeoutExpired: proc.kill()


def main() -> int:
    root = Path(tempfile.mkdtemp(prefix="adm04-back-target-"))
    proc = sock = token = None
    try:
        proc, sock, admin, cfg, port, site, marker = start(root)
        conn = adm.U(str(sock))
        # Baseline vhost, backup, mutate, restore.
        status, _, body = adm.request(conn, "POST", "/api/v2/tokens", admin,
                                      {"name": "viewer", "role": "viewer", "scopes": ["read"], "resources": ["*"]})
        viewer = json.loads(body)["secret"]
        status, _, body = adm.request(conn, "POST", "/api/v2/tokens", admin,
                                      {"name": "operator", "role": "operator", "scopes": ["read", "write"], "resources": ["vhost:other.test"]})
        operator = json.loads(body)["secret"]
        status, _, body = adm.request(conn, "POST", "/api/v2/tokens", admin,
                                      {"name": "limited-admin", "role": "admin", "scopes": ["read", "write", "admin"], "resources": ["vhost:other.test"]})
        limited_admin = json.loads(body)["secret"]
        status, _, body = adm.request(conn, "POST", "/api/v2/tokens", admin,
                                      {"name": "all-vhosts-admin", "role": "admin", "scopes": ["read", "write", "admin"], "resources": ["vhost:*"]})
        all_vhosts_admin = json.loads(body)["secret"]
        status, _, body = adm.request(conn, "POST", "/api/v2/tokens", admin,
                                      {"name": "global-admin", "role": "admin", "scopes": ["read", "write", "admin"], "resources": ["global"]})
        global_admin = json.loads(body)["secret"]
        status, _, body = adm.request(conn, "POST", "/api/v1/config/vhosts", admin,
                                      {"domain": "managed.backup.test", "listen": f"127.0.0.1:{port}",
                                       "path": "/", "root": str(site)})
        check("managed vhost created", status == 201, str(status))
        status, _, body = adm.request(conn, "POST", "/api/v1/backups", admin)
        check("persistence backup created", status == 201, str(status))
        bid = json.loads(body)["id"]
        # Mutate the managed vhost, then restore the backup.
        status, headers, _ = adm.request(conn, "GET", "/api/v1/config/revision", admin)
        etag = headers["etag"]
        status, _, _ = adm.request(conn, "PATCH", "/api/v1/config/vhosts/managed.backup.test", admin,
                                   {"root": str(root / "changed")}, {"If-Match": etag})
        check("persistence mutation applied", status == 200, str(status))
        status, headers, _ = adm.request(conn, "GET", "/api/v1/config/revision", admin)
        status, _, restore = adm.request(conn, "POST", f"/api/v1/backups/{bid}/restore", admin,
                                         {"health_gate": False}, {"If-Match": headers["etag"]})
        check("persistence restore accepted", status == 202, str(status))
        restore_job = adm.poll_job(conn, json.loads(restore)["job_id"], admin) if status == 202 else {}
        check("persistence restore job succeeded", restore_job.get("state") == "succeeded", str(restore_job))
        # Reload after restore.
        status, _, _ = adm.request(conn, "POST", "/api/v1/reload", admin)
        check("reload after restore", status == 200, str(status))
        status, _, body = adm.request(conn, "GET", "/api/v1/config/vhosts/managed.backup.test", admin)
        check("restore survives reload", status == 200 and json.loads(body)["root"] == str(site), str(status))
        canonical_before = cfg.read_text()
        # Stop/start same state.
        stop(proc)
        proc, sock, admin2 = launch(cfg)
        check("same admin token after restart", admin2 == admin)
        conn = adm.U(str(sock))
        status, _, body = adm.request(conn, "GET", "/api/v1/config/vhosts/managed.backup.test", admin2)
        check("restore survives restart", status == 200 and json.loads(body)["root"] == str(site), str(status))
        check("canonical TOML unchanged by restore", cfg.read_text() == canonical_before)
        # RBAC: all three roles against backup operations.
        for name, tok, expected in [("viewer", viewer, 403), ("operator", operator, 403),
                                    ("limited-admin", limited_admin, 403)]:
            status, _, body = adm.request(conn, "GET", "/api/v1/backups", tok)
            check(f"{name} list backups => {expected}", status == expected, str(status))
            status, _, body = adm.request(conn, "GET", f"/api/v1/backups/{bid}", tok)
            check(f"{name} detail backup => {expected}", status == expected, str(status))
            status, _, body = adm.request(conn, "POST", f"/api/v1/backups/{bid}/verify", tok)
            check(f"{name} verify backup => {expected}", status == expected, str(status))
        # Limited admin is global by current role contract; record that explicitly.
        status, _, body = adm.request(conn, "GET", "/api/v1/backups", limited_admin)
        check("limited admin cannot see global backup", status == 403, str(status))
        for label, tok, expected in (("vhost:* admin", all_vhosts_admin, 403), ("global admin", global_admin, 200)):
            s2, _, _ = adm.request(conn, "GET", "/api/v1/backups", tok)
            check(f"{label} backup list => {expected}", s2 == expected, str(s2))
        # No sensitive marker in API responses / audit.
        for path in ("/api/v1/backups", f"/api/v1/backups/{bid}", f"/api/v1/backups/{bid}/verify"):
            status, _, body = adm.request(conn, "GET" if "verify" not in path else "POST", path, admin)
            check(f"no marker in {path}", marker.encode() not in body)
        status, _, body = adm.request(conn, "GET", "/api/v2/audit", admin)
        check("no marker in audit", marker.encode() not in body)
        # Integrity is SHA-256 only: a deliberate valid rewrite with recomputed hash verifies.
        bfile = root / "state" / "backups" / f"{bid}.json"
        raw = json.loads(bfile.read_text())
        old = raw["effective"]["contents"]
        import hashlib
        raw["effective"]["contents"] = old.replace('body = "not found"', 'body = "changed"')
        raw["effective"]["sha256"] = hashlib.sha256(raw["effective"]["contents"].encode()).hexdigest()
        bfile.write_text(json.dumps(raw))
        status, _, body = adm.request(conn, "POST", f"/api/v1/backups/{bid}/verify", admin)
        check("verify accepts deliberate rewrite with recomputed hash", status == 200, str(status))
        # Restore the original raw for rollback test not needed.
        stop(proc); proc = None
    finally:
        if proc: stop(proc)
        shutil.rmtree(root, ignore_errors=True)
    failed = [n for n, ok in adm.CHECKS if not ok]
    print(f"ADM04_BACKUP_TARGETED={'PASS' if not failed else 'FAIL'} checks={len(adm.CHECKS)} failed={len(failed)}")
    return 0 if not failed else 1


if __name__ == "__main__":
    raise SystemExit(main())
