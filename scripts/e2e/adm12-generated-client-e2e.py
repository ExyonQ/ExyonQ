#!/usr/bin/env python3
"""ADM-12: generated production client coverage beyond the ADM-07 journey.

Exercises the generated-operation facade for live/stats, literal and templated
HEAD operations, backup restore, webhook create/list/deliveries/delete and
certificate 404 paths. Real ExyonQ process, real UDS, real ctl/probe binaries.
"""
from __future__ import annotations

import http.client
import json
import os
import shutil
import socket
import subprocess
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BIN = Path(os.environ.get("EXYONQ_BIN", str(ROOT / "target/debug/exyonq")))
CTL = Path(os.environ.get("EXYONQCTL_BIN", str(ROOT / "target/debug/exyonqctl")))
PROBE = Path(os.environ.get("ADMIN_PROBE_BIN", str(ROOT / "target/debug/examples/admin_probe")))
CHECKS: list[tuple[str, bool]] = []


def check(name: str, ok: bool, detail: str = "") -> None:
    CHECKS.append((name, ok))
    print(f"{'PASS' if ok else 'FAIL'} {name}" + (f" ({detail})" if detail else ""))


def free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def write_config(root: Path, port: int) -> Path:
    state = root / "state"
    web = root / "web"
    web.mkdir(parents=True, exist_ok=True)
    (web / "index.html").write_text("gen-ok\n")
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


def start(cfg: Path) -> subprocess.Popen:
    env = dict(os.environ)
    env["EXYONQ_CONFIG"] = str(cfg)
    env["EXYONQ_CONTROL_SOCKET"] = str(cfg.parent / "control.sock")
    env["EXYONQ_CACHE_PURGE_SOCKET"] = str(cfg.parent / "purge.sock")
    return subprocess.Popen(
        [str(BIN), "serve", "-c", str(cfg)],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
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
            try:
                conn = http.client.HTTPConnection("localhost", timeout=1)
                conn.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                conn.sock.settimeout(1)
                conn.sock.connect(str(sock))
                conn.request("GET", "/api/v1/live", headers={"Host": "localhost"})
                if conn.getresponse().status == 200:
                    conn.close()
                    return
            except OSError:
                pass
        time.sleep(0.1)
    raise RuntimeError("admin UDS did not become ready")


def json_last(stdout: str):
    text = stdout.strip()
    if text:
        try:
            return json.loads(text)
        except json.JSONDecodeError:
            pass
    for line in reversed(stdout.splitlines()):
        try:
            return json.loads(line)
        except json.JSONDecodeError:
            continue
    raise ValueError(f"no JSON in output: {stdout[:200]!r}")


def run(args: list[str], timeout: int = 30) -> tuple[int, str, str]:
    proc = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
    return proc.returncode, proc.stdout, proc.stderr


def ctl(sock: Path, token_file: Path, args: list[str]) -> tuple[int, str, str]:
    return run(
        [str(CTL), "admin", "--format", "json", "--token-file", str(token_file),
         "--socket", str(sock), *args]
    )


def probe(sock: Path, token_file: Path, args: list[str]) -> tuple[int, str, str]:
    return run(
        [str(PROBE), "--socket", str(sock), "--token-file", str(token_file), *args]
    )


def main() -> int:
    if not (BIN.exists() and CTL.exists() and PROBE.exists()):
        print("ADM12_GENERATED_CLIENT_E2E=BLOCKED missing binary")
        return 2
    root = Path(tempfile.mkdtemp(prefix="adm12-generated-"))
    port = free_port()
    cfg = write_config(root, port)
    state = root / "state"
    sock = root / "api.sock"
    token_file = state / "control-api-bootstrap-token"
    proc = None
    try:
        proc = start(cfg)
        wait_ready(sock)
        admin = token_file.read_text().strip()

        rc, out, err = probe(sock, token_file, ["live"])
        data = json_last(out).get("data", {}) if rc == 0 else {}
        check("generated get_live decodes LiveResponse", rc == 0 and data.get("status") == "live", f"rc={rc} err={err[:80]}")
        rc, out, err = probe(sock, token_file, ["stats"])
        data = json_last(out).get("data", {}) if rc == 0 else {}
        check("generated get_stats decodes Stats", rc == 0 and isinstance(data.get("revision"), int) and isinstance(data.get("generation"), int), f"rc={rc} err={err[:80]}")

        literal_heads = [
            "/api/v1/live", "/api/v1/health", "/api/v1/stats", "/api/v1/capabilities",
            "/api/v1/version", "/api/v1/openapi.json", "/api/v1/config/revision",
            "/api/v1/config", "/api/v1/config/vhosts", "/api/v1/tls/certificates",
            "/api/v1/metrics", "/api/v1/upstreams", "/api/v1/logs", "/api/v2/webhooks",
            "/api/v1/backups", "/api/v2/tokens", "/api/v2/audit", "/api/v2/audit/export",
        ]
        bad_heads = []
        for path in literal_heads:
            rc, out, err = probe(sock, token_file, ["head", path])
            # metrics/logs are legitimately 503 in a server without metrics or
            # an access-log source; the generated HEAD call still executed and
            # the 503 was mapped to the server-error exit code.
            if path in ("/api/v1/metrics", "/api/v1/logs"):
                if rc == 11 and "HTTP 503" in err:
                    continue
                if rc == 0 and json_last(out).get("status") == 200:
                    continue
                bad_heads.append(f"{path}:rc={rc}:{err[:50]}")
                continue
            status = json_last(out).get("status") if rc == 0 else None
            if status != 200:
                bad_heads.append(f"{path}:rc={rc}:status={status}:{err[:50]}")
        check("all literal HEAD operations run through generated methods", not bad_heads, "; ".join(bad_heads[:4]))

        vhost_file = root / "vhost.json"
        vhost_file.write_text(json.dumps({"domain": "gen.test", "path": "/", "root": str(root / "web")}))
        rc, out, err = ctl(sock, token_file, ["vhosts", "create", "--file", str(vhost_file)])
        vhost = json_last(out) if rc == 0 else {}
        check("generated create_vhost returns Vhost and ETag", rc == 0 and vhost.get("vhost", {}).get("domain") == "gen.test" and str(vhost.get("etag", "")).startswith('"'), f"rc={rc} err={err[:80]}")
        rc, out, err = probe(sock, token_file, ["head", "/api/v1/config/vhosts/gen.test"])
        check("templated vhost HEAD uses generated operation", rc == 0 and json_last(out).get("status") == 200, f"rc={rc} err={err[:80]}")
        rc, out, err = ctl(sock, token_file, ["vhosts", "delete", "gen.test"])
        check("omitted If-Match still reaches server and maps 412 (exit 8)", rc == 8 and "precondition" in err.lower(), f"rc={rc} err={err[:100]}")
        rc, out, err = ctl(sock, token_file, ["vhosts", "get", "gen.test"])
        check("omitted If-Match delete did not remove the vhost", rc == 0, f"rc={rc} err={err[:80]}")

        rc, out, err = ctl(sock, token_file, ["backups", "create"])
        backup = json_last(out) if rc == 0 else {}
        bid = backup.get("id", "")
        check("generated create_backup returns BackupView", rc == 0 and bool(bid), f"rc={rc} err={err[:80]}")
        rc, out, err = probe(sock, token_file, ["head", f"/api/v1/backups/{bid}"])
        check("templated backup HEAD uses generated operation", rc == 0 and json_last(out).get("status") == 200, f"rc={rc} err={err[:80]}")

        rc, out, _ = ctl(sock, token_file, ["config", "revision"])
        etag = json_last(out).get("etag", "") if rc == 0 else ""
        rc, out, err = ctl(sock, token_file, ["backups", "restore", bid, "--if-match", etag, "--wait", "--timeout-s", "20"])
        check("generated restore_backup runs real job to success", rc == 0, f"rc={rc} out={out[:120]} err={err[:100]}")

        webhook_file = root / "webhook.json"
        webhook_file.write_text(json.dumps({"name": "gen-hook", "url": "https://example.test/hook"}))
        rc, out, err = ctl(sock, token_file, ["webhooks", "create", "--file", str(webhook_file)])
        hook = json_last(out) if rc == 0 else {}
        hook_id = hook.get("id", "")
        check("generated create_webhook decodes WebhookCreated", rc == 0 and bool(hook_id) and bool(hook.get("secret")), f"rc={rc} err={err[:80]}")
        rc, out, err = ctl(sock, token_file, ["webhooks", "deliveries", hook_id])
        check("generated webhook_deliveries returns list", rc == 0 and isinstance(json_last(out), list), f"rc={rc} err={err[:80]}")
        rc, out, err = probe(sock, token_file, ["head", f"/api/v2/webhooks/{hook_id}/deliveries"])
        check("templated webhook deliveries HEAD uses generated operation", rc == 0 and json_last(out).get("status") == 200, f"rc={rc} err={err[:80]}")
        rc, out, err = ctl(sock, token_file, ["webhooks", "retry", hook_id, "missing-delivery"])
        check("generated retry error maps server 400 (exit 10)", rc == 10 and "delivery" in err, f"rc={rc} err={err[:100]}")
        rc, out, err = ctl(sock, token_file, ["webhooks", "delete", hook_id])
        check("generated delete_webhook succeeds", rc == 0, f"rc={rc} err={err[:80]}")

        rc, out, err = ctl(sock, token_file, ["certificates", "renew", "missing-cert"])
        check("generated renew 404 maps to exit 6", rc == 6, f"rc={rc} err={err[:100]}")
        rc, out, err = ctl(sock, token_file, ["certificates", "revoke", "missing-cert"])
        check("generated revoke 404 maps to exit 6", rc == 6, f"rc={rc} err={err[:100]}")
    finally:
        stop(proc)
        shutil.rmtree(root, ignore_errors=True)
    failed = [name for name, ok in CHECKS if not ok]
    print(f"ADM12_GENERATED_CLIENT_E2E={'PASS' if not failed else 'FAIL'} checks={len(CHECKS)} failed={len(failed)}")
    return 0 if not failed else 1


if __name__ == "__main__":
    raise SystemExit(main())
