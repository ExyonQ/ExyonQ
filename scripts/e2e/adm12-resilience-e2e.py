#!/usr/bin/env python3
"""ADM-12: rollback crash recovery and CLI failed-job evidence.

Real isolated ExyonQ processes; no mocks. This complements
`adm-admin-api-v2-e2e.py` (apply crash points) with:
  * a SIGKILL during a rollback transaction before commit, followed by
    recovery, lock release and a normal retry;
  * a real failed config job observed through `exyonqctl admin`, proving the
    CLI exits nonzero and never presents a failed job as success.
"""
from __future__ import annotations

import http.client
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BIN = Path(os.environ.get("EXYONQ_BIN", str(ROOT / "target/debug/exyonq")))
CTL = Path(os.environ.get("EXYONQCTL_BIN", str(ROOT / "target/debug/exyonqctl")))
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


def free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def write_config(root: Path) -> tuple[Path, int]:
    state = root / "state"
    web = root / "web"
    web.mkdir(parents=True, exist_ok=True)
    (web / "index.html").write_text("adm12-ok\n")
    port = free_port()
    cfg = root / "exyonq.toml"
    cfg.write_text(
        "config_version = 2\n"
        "[logging]\nlevel = \"warn\"\n"
        "[control_api]\n"
        "enabled = true\n"
        f'unix_socket = "{root / "api.sock"}"\n'
        f'state_dir = "{state}"\n'
        "request_timeout_ms = 5000\n"
        "max_connections = 8\n"
        "[[server]]\n"
        f'listen = "127.0.0.1:{port}"\n'
        'routes = ["site"]\n'
        "[[route]]\n"
        'name = "site"\n'
        'match = { path = "/" }\n'
        f'root = "{web}"\n'
    )
    return cfg, port


def start(cfg: Path, extra: dict[str, str] | None = None) -> subprocess.Popen:
    env = dict(os.environ)
    env["EXYONQ_CONFIG"] = str(cfg)
    env["EXYONQ_CONTROL_SOCKET"] = str(cfg.parent / "control.sock")
    env["EXYONQ_CACHE_PURGE_SOCKET"] = str(cfg.parent / "purge.sock")
    if extra:
        env.update(extra)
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


def wait_uds(sock: Path, timeout: float = 25.0) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if sock.exists():
            try:
                if raw(sock, "GET", "/api/v1/live")[0] == 200:
                    return
            except OSError:
                pass
        time.sleep(0.1)
    raise RuntimeError("admin UDS did not become ready")


def wait_path(path: Path, timeout: float = 15.0) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if path.exists():
            return
        time.sleep(0.05)
    raise RuntimeError(f"did not observe {path.name}")


def raw(sock: Path, method: str, path: str, token: str | None = None, body=None, headers=None):
    conn = UnixHTTP(str(sock))
    h = {"Host": "localhost"}
    if token:
        h["X-ExyonQ-Server-Token"] = token
    if body is not None:
        h["Content-Type"] = "application/json"
        body = json.dumps(body).encode()
    if headers:
        h.update(headers)
    conn.request(method, path, body=body, headers=h)
    response = conn.getresponse()
    data = response.read()
    out = {k.lower(): v for k, v in response.getheaders()}
    conn.close()
    return response.status, out, data


def http_get(port: int, path: str) -> int:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    conn.request("GET", path)
    response = conn.getresponse()
    response.read()
    conn.close()
    return response.status


def poll_job(sock: Path, job_id: str, token: str, timeout: float = 25.0) -> dict:
    deadline = time.time() + timeout
    while time.time() < deadline:
        status, _, body = raw(sock, "GET", f"/api/v2/jobs/{job_id}", token)
        if status == 200:
            view = json.loads(body)
            if view["state"] not in ("pending", "running"):
                return view
        time.sleep(0.1)
    raise RuntimeError(f"job {job_id} did not finish")


def cli(sock: Path, token_file: Path, args: list[str], format: str = "json") -> tuple[int, str, str]:
    proc = subprocess.run(
        [str(CTL), "admin", "--format", format, "--token-file", str(token_file), "--socket", str(sock), *args],
        capture_output=True,
        text=True,
        timeout=30,
    )
    return proc.returncode, proc.stdout, proc.stderr


def json_last(stdout: str):
    stripped = stdout.strip()
    if stripped:
        try:
            return json.loads(stripped)
        except json.JSONDecodeError:
            pass
    for line in reversed(stdout.splitlines()):
        try:
            return json.loads(line)
        except json.JSONDecodeError:
            continue
    raise ValueError(f"no JSON in output: {stdout[:200]!r}")


def candidate_with_route(state: Path, route: str, body: str) -> tuple[str, int]:
    effective = sorted(state.glob("*.effective.toml"))[0]
    candidate = effective.read_text()
    candidate = candidate.replace('routes = ["site"]', f'routes = ["site", "{route}"]', 1)
    candidate += (
        f'\n[[route]]\nname = "{route}"\nmatch = {{ path = "/{route}" }}\n'
        f'respond = {{ status = 200, body = "{body}" }}\n'
    )
    port = int(re.search(r'listen = "127\.0\.0\.1:(\d+)"', candidate).group(1))
    return candidate, port


def main() -> int:
    if not (BIN.exists() and CTL.exists()):
        print("ADM12_RESILIENCE_E2E=BLOCKED missing exyonq/exyonqctl")
        return 2

    # ---- 1. rollback crash before commit, recovery and retry -------------
    root = Path(tempfile.mkdtemp(prefix="adm12-rollback-crash-"))
    cfg, port = write_config(root)
    state = root / "state"
    sock = root / "api.sock"
    token_file = state / "control-api-bootstrap-token"
    proc = None
    proc_b = None
    proc_c = None
    try:
        proc = start(cfg)
        wait_uds(sock)
        admin = token_file.read_text().strip()
        candidate, _ = candidate_with_route(state, "v2-rollback", "v2-ok")
        _, headers, _ = raw(sock, "GET", "/api/v1/config/revision", admin)
        etag = headers["etag"]
        status, _, body = raw(
            sock, "POST", "/api/v1/config/apply", admin,
            {"config": candidate, "health_gate": False}, {"If-Match": etag},
        )
        check("rollback-crash setup apply accepted", status == 202, str(status))
        job = poll_job(sock, json.loads(body)["job_id"], admin)
        check("rollback-crash setup reached v2", job["state"] == "succeeded" and http_get(port, "/v2-rollback") == 200, str(job))
        status, _, rev_body = raw(sock, "GET", "/api/v1/config/revision", admin)
        v2_revision = json.loads(rev_body)["revision"]
        stop(proc)
        proc = None
        time.sleep(0.2)

        # Restart with a hold exactly before commit, then request a rollback.
        proc_b = start(cfg, {
            "EXYONQ_CONTROL_API_TEST_HOLD": "before_commit",
            "EXYONQ_CONTROL_API_TEST_HOLD_DIR": str(root),
            "EXYONQ_CONTROL_API_TEST_HOLD_MS": "20000",
        })
        wait_uds(sock)
        admin = token_file.read_text().strip()
        _, headers, _ = raw(sock, "GET", "/api/v1/config/revision", admin)
        current_etag = headers["etag"]
        status, _, body = raw(
            sock, "POST", "/api/v1/config/rollback", admin,
            {"health_gate": False}, {"If-Match": current_etag},
        )
        check("rollback job accepted before crash", status == 202, str(status))
        rollback_job = json.loads(body)["job_id"]
        wait_path(root / "hold-before_commit")
        check("rollback reached identifiable before-commit hold", (root / "hold-before_commit").exists())
        proc_b.kill()
        proc_b.wait(10)
        proc_b = None
        # Remove a stale marker so it cannot be mistaken for a later hold.
        hold = root / "hold-before_commit"
        if hold.exists():
            hold.unlink()

        proc_c = start(cfg)
        wait_uds(sock)
        admin = token_file.read_text().strip()
        status, _, body = raw(sock, "GET", f"/api/v2/jobs/{rollback_job}", admin)
        view = json.loads(body) if status == 200 else {}
        check("killed rollback job reconciles to failed", status == 200 and view.get("state") == "failed", str(view))
        check("rollback crash did not remove live v2 route", http_get(port, "/v2-rollback") == 200)
        status, _, rev_body = raw(sock, "GET", "/api/v1/config/revision", admin)
        check("rollback crash preserved v2 revision", status == 200 and json.loads(rev_body)["revision"] == v2_revision, rev_body[:80].decode())
        state_file = sorted(state.glob("control-api-*.json"))[0]
        check("rollback crash recovery cleared journal", "journal" not in state_file.read_text())
        # A normal rollback now succeeds and removes the v2 route.
        _, headers, _ = raw(sock, "GET", "/api/v1/config/revision", admin)
        status, _, body = raw(
            sock, "POST", "/api/v1/config/rollback", admin,
            {"health_gate": False}, {"If-Match": headers["etag"]},
        )
        check("normal rollback accepted after recovery", status == 202, str(status))
        normal = poll_job(sock, json.loads(body)["job_id"], admin)
        check("normal rollback succeeds after recovery", normal["state"] == "succeeded" and http_get(port, "/v2-rollback") == 404, str(normal))
        # The transaction lock must be free: a new real mutation succeeds.
        status, _, _ = raw(sock, "POST", "/api/v1/config/vhosts", admin, {
            "domain": "after-crash.test", "path": "/after", "root": str(root / "web")
        })
        check("lock released after rollback crash recovery", status == 201, str(status))
    finally:
        stop(proc)
        stop(proc_b)
        stop(proc_c)
        shutil.rmtree(root, ignore_errors=True)

    # ---- 2. CLI failed job: exit code and no false success ----------------
    root2 = Path(tempfile.mkdtemp(prefix="adm12-cli-failed-job-"))
    cfg2, port2 = write_config(root2)
    state2 = root2 / "state"
    sock2 = root2 / "api.sock"
    token_file2 = state2 / "control-api-bootstrap-token"
    proc2 = None
    try:
        proc2 = start(cfg2, {
            "EXYONQ_CONTROL_API_TEST_HOLD": "before_lock_job",
            "EXYONQ_CONTROL_API_TEST_HOLD_DIR": str(root2),
            "EXYONQ_CONTROL_API_TEST_HOLD_MS": "4000",
        })
        wait_uds(sock2)
        admin2 = token_file2.read_text().strip()
        candidate2, _ = candidate_with_route(state2, "cli-fail", "cli-fail-ok")
        candidate2_path = root2 / "candidate.toml"
        candidate2_path.write_text(candidate2)
        rc, out, err = cli(sock2, token_file2, ["config", "revision"])
        etag2 = json_last(out)["etag"]
        check("CLI failed-job setup revision has quoted ETag", rc == 0 and etag2.startswith('"'), f"rc={rc} err={err[:80]}")
        rc, out, err = cli(sock2, token_file2, ["config", "apply", "--file", str(candidate2_path), "--if-match", etag2])
        accepted = json_last(out)
        job2 = accepted["job"]["job_id"]
        check("CLI failed-job apply accepted 202", rc == 0 and accepted.get("accepted") is True and accepted.get("terminal") is False, f"rc={rc} err={err[:80]}")
        wait_path(root2 / "hold-before_lock_job")
        # A real vhost mutation advances the revision while the job is held.
        vhost_file = root2 / "vhost.json"
        vhost_file.write_text(json.dumps({"domain": "race-cli.test", "path": "/", "root": str(root2 / "web")}))
        rc, out, err = cli(sock2, token_file2, ["vhosts", "create", "--file", str(vhost_file)])
        check("CLI advanced revision while job held", rc == 0, f"rc={rc} err={err[:100]}")
        rc, out, err = cli(sock2, token_file2, ["jobs", "wait", job2, "--timeout-s", "20"])
        view2 = json_last(out) if out.strip() else {}
        check("CLI failed job is terminal failed", view2.get("terminal") is True and view2.get("job", {}).get("state") == "failed", f"rc={rc} out={out[:160]}")
        check("CLI failed job exits nonzero, never as success", rc != 0, f"rc={rc} err={err[:100]}")
        check("CLI failed job did not publish candidate", http_get(port2, "/cli-fail") == 404)
        status, _, body = raw(sock2, "GET", "/api/v1/config/vhosts", admin2)
        check("race vhost survived failed CLI job", status == 200 and "race-cli.test" in body.decode(), str(status))
        status, _, _ = raw(sock2, "GET", "/api/v1/health", admin2)
        check("API healthy after failed CLI job", status == 200, str(status))
    finally:
        stop(proc2)
        shutil.rmtree(root2, ignore_errors=True)

    failed = [name for name, ok in CHECKS if not ok]
    print(f"ADM12_RESILIENCE_E2E={'PASS' if not failed else 'FAIL'} checks={len(CHECKS)} failed={len(failed)}")
    return 0 if not failed else 1


if __name__ == "__main__":
    raise SystemExit(main())
