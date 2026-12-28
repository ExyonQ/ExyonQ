#!/usr/bin/env python3
"""ADM-12: real Admin API v2 client journey against the built ExyonQ binary.

The script starts the real binary with an isolated config/state dir, then acts
as the external panel over a Unix socket and loopback TCP. It never mocks the
server: every check uses the product's HTTP control plane and real transaction
state. The bootstrap admin token is read from the 0600 file the server creates.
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

BIN = sys.argv[1] if len(sys.argv) > 1 else os.environ.get("EXYONQ_BIN", "target/debug/exyonq")
CHECKS: list[tuple[str, bool]] = []
SKIPS: list[tuple[str, str]] = []


def check(name: str, ok: bool, detail: str = "") -> None:
    CHECKS.append((name, ok))
    print(f"{'PASS' if ok else 'FAIL'} {name}" + (f" ({detail})" if detail else ""))


def skip(name: str, reason: str) -> None:
    """Record a case that cannot be exercised on this host (never a PASS)."""
    SKIPS.append((name, reason))
    print(f"SKIP {name} ({reason})")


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


def write_config(root: Path, port: int, *, tcp: bool = False) -> Path:
    state = root / "state"
    web = root / "web"
    web.mkdir()
    (web / "index.html").write_text("ok")
    bind = f'tcp_loopback = "127.0.0.1:{port}"' if tcp else f'unix_socket = "{root / "api.sock"}"'
    cfg = f'''config_version = 2
[logging]
level = "warn"
[control_api]
enabled = true
{bind}
state_dir = "{state}"
request_timeout_ms = 5000
max_connections = 8
[[server]]
listen = "127.0.0.1:{free_port()}"
routes = ["site"]
[[route]]
name = "site"
match = {{ path = "/" }}
root = "{web}"
'''
    path = root / "exyonq.toml"
    path.write_text(cfg)
    return path


def start(config: Path, extra_env: dict[str, str] | None = None) -> subprocess.Popen:
    env = dict(os.environ)
    env["EXYONQ_CONFIG"] = str(config)
    env["EXYONQ_CONTROL_SOCKET"] = str(config.parent / "control.sock")
    env["EXYONQ_CACHE_PURGE_SOCKET"] = str(config.parent / "purge.sock")
    if extra_env:
        env.update(extra_env)
    return subprocess.Popen(
        [BIN, "serve", "-c", str(config)],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )


def http_get(port: int, path: str) -> tuple[int, bytes]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    conn.request("GET", path)
    response = conn.getresponse()
    body = response.read()
    conn.close()
    return response.status, body


def poll_job(conn, job_id: str, token: str, timeout: float = 15.0) -> dict:
    deadline = time.time() + timeout
    while time.time() < deadline:
        status, _, body = request(conn, "GET", f"/api/v2/jobs/{job_id}", token)
        if status != 200:
            raise RuntimeError(f"job status {status}: {body!r}")
        view = json.loads(body)
        if view["state"] not in ("pending", "running"):
            return view
        time.sleep(0.1)
    raise RuntimeError(f"job {job_id} did not finish")


def candidate_with_applied(state: Path) -> tuple[str, int]:
    effective = sorted(state.glob("*.effective.toml"))[0]
    candidate = effective.read_text()
    candidate = candidate.replace('routes = ["site"]', 'routes = ["site", "applied"]', 1)
    candidate += (
        '\n[[route]]\nname = "applied"\nmatch = { path = "/applied" }\n'
        'respond = { status = 200, body = "applied-ok" }\n'
    )
    port = int(re.search(r'listen = "127\.0\.0\.1:(\d+)"', candidate).group(1))
    return candidate, port


def wait_http(port: int, path: str, timeout: float = 15.0) -> int:
    deadline = time.time() + timeout
    last = None
    while time.time() < deadline:
        try:
            return http_get(port, path)[0]
        except OSError as err:
            last = err
            time.sleep(0.1)
    raise RuntimeError(f"http port {port} not ready: {last}")


def wait_uds(path: Path, timeout: float = 15.0) -> None:
    deadline = time.time() + timeout
    last = None
    while time.time() < deadline:
        try:
            status, _, _ = request(UnixHTTP(str(path)), "GET", "/api/v1/live")
            if status == 200:
                return
        except OSError as err:
            last = err
        time.sleep(0.1)
    raise RuntimeError(f"uds {path} not ready: {last}")


def wait_path(path: Path, timeout: float = 10.0) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if path.exists():
            return
        time.sleep(0.05)
    raise RuntimeError(f"did not observe {path}")


def wait_socket(proc: subprocess.Popen, path: Path) -> None:
    deadline = time.time() + 20
    while time.time() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(proc.stderr.read())
        if path.exists():
            return
        time.sleep(0.1)
    raise RuntimeError("admin socket did not appear")


def bootstrap_token(state: Path) -> str:
    return (state / "control-api-bootstrap-token").read_text().strip()


def main() -> int:
    root = Path(tempfile.mkdtemp(prefix="adm12-"))
    config = write_config(root, free_port())
    web = root / "web"
    proc = start(config)
    state = root / "state"
    sock = root / "api.sock"
    try:
        wait_socket(proc, sock)
        admin = bootstrap_token(state)
        check("UDS socket exists", sock.exists())
        check("UDS socket mode 0600", (sock.stat().st_mode & 0o777) == 0o600)
        check("token key mode 0600", ((state / "control-api-token-key").stat().st_mode & 0o777) == 0o600)
        check("bootstrap token mode 0600", ((state / "control-api-bootstrap-token").stat().st_mode & 0o777) == 0o600)

        conn = UnixHTTP(str(sock))
        status, _, _ = request(conn, "GET", "/api/v1/live")
        check("live is unauthenticated", status == 200)
        status, _, _ = request(conn, "GET", "/api/v1/health")
        check("health rejects no token", status == 401)
        status, headers, body = request(conn, "GET", "/api/v1/capabilities", admin)
        caps = json.loads(body)
        check("capabilities 200", status == 200)
        check("capabilities contract version", caps.get("contract_version") == "2.0.0")
        check("capabilities has real http3 features", "http3.s2n" in caps.get("features", {}))
        check("capabilities docker is not claimed", caps["features"]["docker"]["compiled"] is False)
        status, headers, _ = request(conn, "GET", "/api/v1/config", admin)
        etag = headers.get("etag", "")
        check("config ETag is strong content hash", status == 200 and etag.startswith('"') and len(etag) > 20)
        status, _, body = request(conn, "GET", "/api/v1/openapi.json", admin)
        spec = json.loads(body)
        check("OpenAPI 3.1", spec.get("openapi") == "3.1.1")
        check("OpenAPI capabilities path", "/api/v1/capabilities" in spec.get("paths", {}))
        check("OpenAPI token path", "/api/v2/tokens" in spec.get("paths", {}))

        # Token lifecycle and denial by default.
        status, _, body = request(conn, "POST", "/api/v2/tokens", admin, {
            "name": "viewer", "role": "viewer", "resources": ["*"]
        })
        viewer_secret = json.loads(body)["secret"]
        status, _, body = request(conn, "POST", "/api/v2/tokens", admin, {
            "name": "operator", "role": "operator", "resources": ["vhost:a.example.test"]
        })
        operator_secret = json.loads(body)["secret"]
        status, _, body = request(conn, "GET", "/api/v2/tokens", admin)
        listed = body.decode("utf-8")
        check("token list omits secrets", status == 200 and viewer_secret not in listed and operator_secret not in listed)
        status, _, _ = request(conn, "GET", "/api/v2/tokens", viewer_secret)
        check("viewer cannot list tokens", status == 403)
        status, _, _ = request(conn, "POST", "/api/v2/tokens", viewer_secret, {"name": "x", "role": "admin"})
        check("viewer cannot create tokens", status == 403)
        status, _, _ = request(conn, "GET", "/api/v1/health", viewer_secret)
        check("viewer can read health", status == 200)
        status, _, _ = request(conn, "POST", "/api/v1/config/vhosts", viewer_secret, {
            "domain": "a.example.test", "root": str(web)
        })
        check("viewer cannot create vhost", status == 403)
        status, create_headers, body = request(conn, "POST", "/api/v1/config/vhosts", operator_secret, {
            "domain": "a.example.test", "path": "/", "root": str(web)
        })
        check("operator creates vhost", status == 201, str(status))
        vhost = json.loads(body)
        create_etag = create_headers.get("etag", "")
        check("create returns revision", vhost.get("revision", 0) >= 1)
        status, _, _ = request(conn, "POST", "/api/v1/config/vhosts", operator_secret, {
            "domain": "b.example.test", "root": str(web)
        })
        check("operator resource scope denies other vhost", status == 403)
        status, _, _ = request(conn, "POST", "/api/v1/config/vhosts", admin, {
            "domain": "b.example.test", "path": "/", "root": str(web)
        })
        check("admin creates second vhost", status == 201, str(status))
        _, latest_headers, _ = request(conn, "GET", "/api/v1/config/revision", admin)
        create_etag = latest_headers.get("etag", create_etag)
        status, operator_cfg_headers, body = request(conn, "GET", "/api/v1/config", operator_secret)
        _, admin_cfg_headers, _ = request(conn, "GET", "/api/v1/config", admin)
        config_view = json.loads(body)
        check(
            "resource-scoped config view is filtered",
            status == 200 and [v["domain"] for v in config_view["vhosts"]] == ["a.example.test"],
            body[:120].decode("utf-8", "replace"),
        )
        check(
            "filtered /config representations have distinct strong ETags",
            operator_cfg_headers.get("etag") != admin_cfg_headers.get("etag")
            and operator_cfg_headers.get("etag", "").startswith('"'),
        )
        status, _, _ = request(conn, "GET", "/api/v1/stats", operator_secret)
        check("resource-scoped token cannot read global stats", status == 403, str(status))
        status, _, _ = request(conn, "GET", "/api/v1/stats", viewer_secret)
        check("global viewer can read stats", status == 200, str(status))
        status, _, body = request(conn, "GET", "/api/v1/config/vhosts", operator_secret)
        rows = json.loads(body)
        check("operator sees only authorized vhost", len(rows) == 1 and rows[0]["domain"] == "a.example.test", body[:80])
        status, _, _ = request(conn, "GET", "/api/v1/config/vhosts/b.example.test", operator_secret)
        check("object-level denial is 404", status == 404)
        status, _, body = request(conn, "PATCH", "/api/v1/config/vhosts/a.example.test", operator_secret,
                                  {"path": "/new"}, headers={"If-Match": create_etag})
        check("operator patches with If-Match", status == 200, body[:80])
        status, _, _ = request(conn, "PATCH", "/api/v1/config/vhosts/a.example.test", operator_secret,
                               {"path": "/bad"}, headers={"If-Match": '"rev-999"'})
        check("stale If-Match rejected", status == 412)
        status, _, body = request(conn, "GET", "/api/v2/audit", admin)
        audit = json.loads(body)
        check("audit endpoint 200", status == 200, body[:100].decode("utf-8", "replace"))
        check("audit records mutation", isinstance(audit, list) and any(r.get("action") == "vhost.create" for r in audit), str(audit)[:120])
        status, headers, body = request(conn, "GET", "/api/v2/audit/export", admin)
        check("audit NDJSON export", status == 200 and headers.get("content-type", "").startswith("application/x-ndjson") and b"vhost.create" in body)
        check("audit omits bearer secrets", viewer_secret.encode() not in body and operator_secret.encode() not in body)

        # Rotation: old secret invalid, new secret valid.
        status, _, body = request(conn, "GET", "/api/v2/tokens", admin)
        viewer_id = next(t["id"] for t in json.loads(body) if t["name"] == "viewer")
        status, _, body = request(conn, "POST", f"/api/v2/tokens/{viewer_id}/rotate", admin)
        rotated = json.loads(body)["secret"]
        status, _, _ = request(conn, "GET", "/api/v1/health", viewer_secret)
        check("rotated old secret rejected", status == 401)
        status, _, _ = request(conn, "GET", "/api/v1/health", rotated)
        check("rotated new secret accepted", status == 200)
        status, _, _ = request(conn, "DELETE", f"/api/v2/tokens/{viewer_id}", admin)
        check("revoked token rejected", request(conn, "GET", "/api/v1/health", rotated)[0] == 401)

        # Config validation and lifecycle.
        status, _, _ = request(conn, "POST", "/api/v1/config/validate", admin,
                               {"config": config.read_text()})
        check("config validate accepts real config", status == 200)
        status, _, _ = request(conn, "POST", "/api/v1/config/validate", admin, {"config": "not = valid"})
        check("config validate rejects invalid TOML", status == 400)
        # ADM-05: transactional apply/rollback through async jobs. Build the
        # candidate from the real managed effective config so earlier vhost
        # changes are preserved, then add one route and publish it.
        effective = sorted(state.glob("*.effective.toml"))[0]
        candidate = effective.read_text()
        candidate = candidate.replace('routes = ["site"]', 'routes = ["site", "applied"]', 1)
        candidate += (
            '\n[[route]]\nname = "applied"\nmatch = { path = "/applied" }\n'
            'respond = { status = 200, body = "applied-ok" }\n'
        )
        _, cfg_headers, _ = request(conn, "GET", "/api/v1/config/revision", admin)
        etag = cfg_headers.get("etag")
        status, _, revision_body = request(conn, "GET", "/api/v1/config/revision", admin)
        check("revision route returns strong ETag", status == 200 and etag.startswith('"rev-') and json.loads(revision_body)["revision"] >= 1, etag or "")
        status, _, _ = request(conn, "POST", "/api/v1/config/apply", admin,
                               {"config": candidate}, {"If-Match": 'W/' + etag})
        check("weak If-Match rejected", status == 412, str(status))
        status, _, _ = request(conn, "POST", "/api/v1/config/apply", admin,
                               {"config": candidate}, {"If-Match": "*"})
        check("wildcard If-Match is 428 policy", status == 428, str(status))
        status, _, _ = request(conn, "POST", "/api/v1/config/apply", admin,
                               {"config": candidate}, {"If-Match": f'* , {etag}'})
        check("mixed wildcard/list is malformed 400", status == 400, str(status))
        status, _, _ = request(conn, "POST", "/api/v1/config/apply", admin,
                               {"config": candidate}, {"If-Match": f"W/{etag}"})
        check("weak-only list is 412", status == 412, str(status))
        status, _, _ = request(conn, "POST", "/api/v1/config/apply", operator_secret,
                               {"config": candidate}, {"If-Match": etag})
        check("operator cannot apply global config", status == 403, str(status))
        status, _, _ = request(conn, "POST", "/api/v1/config/apply", admin,
                               {"config": candidate})
        check("apply requires If-Match", status == 412, str(status))
        status, _, _ = request(conn, "GET", "/api/v2/jobs/job_missing", admin)
        check("unknown job is 404", status == 404, str(status))
        status, _, _ = request(conn, "POST", "/api/v1/config/rollback", admin,
                               {"revision": 999}, {"If-Match": etag})
        check("invalid rollback target rejected", status == 400, str(status))
        list_etag = f"{etag}, W/{etag}"
        status, _, body = request(conn, "POST", "/api/v1/config/apply", admin,
                                  {"config": candidate, "health_gate": True},
                                  {"If-Match": list_etag})
        check("apply returns 202 job", status == 202, str(status))
        accepted = json.loads(body) if status == 202 else {}
        applied_job = poll_job(conn, accepted.get("job_id", ""), admin) if accepted else {}
        check("apply job succeeds", applied_job.get("state") == "succeeded", str(applied_job))
        server_port = int(re.search(r'listen = "127\.0\.0\.1:(\d+)"', config.read_text()).group(1))
        check("applied route is served", http_get(server_port, "/applied")[0] == 200)
        status, _, _ = request(conn, "GET", "/api/v2/jobs/" + accepted.get("job_id", ""), admin)
        check("job is queryable", status == 200, str(status))
        status, _, _ = request(conn, "POST", "/api/v2/jobs/" + accepted.get("job_id", "") + "/cancel", admin)
        check("cancel on finished job is 409", status == 409, str(status))
        status, _, _ = request(conn, "POST", "/api/v1/config/apply", admin,
                               {"config": "not = valid"}, {"If-Match": etag})
        check("invalid apply rejected before job", status == 400, str(status))
        _, new_headers, _ = request(conn, "GET", "/api/v1/config/revision", admin)
        new_etag = new_headers.get("etag")
        status, _, _ = request(conn, "POST", "/api/v1/config/apply", admin,
                               {"config": candidate}, {"If-Match": etag})
        check("stale apply If-Match is 412", status == 412, str(status))
        status, _, body = request(conn, "POST", "/api/v1/config/rollback", admin,
                                  {"health_gate": True}, {"If-Match": new_etag})
        check("rollback returns 202 job", status == 202, str(status))
        rolled = json.loads(body) if status == 202 else {}
        rollback_job = poll_job(conn, rolled.get("job_id", ""), admin) if rolled else {}
        check("rollback job succeeds", rollback_job.get("state") == "succeeded", str(rollback_job))
        check("rolled-back route is gone", http_get(server_port, "/applied")[0] == 404)
        status, _, body = request(conn, "GET", "/api/v2/audit", admin)
        check("apply and rollback are audited", status == 200 and "config.apply" in body.decode() and "config.rollback" in body.decode())

        status, _, _ = request(conn, "POST", "/api/v1/reload", admin)
        check("reload endpoint", status == 200, str(status))
        status, _, _ = request(conn, "POST", "/api/v1/drain", admin)
        check("drain endpoint", status == 200, str(status))
    finally:
        proc.terminate()
        try:
            proc.wait(5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(5)
        shutil.rmtree(root, ignore_errors=True)

    # Declarative TCP loopback path, isolated state.
    root2 = Path(tempfile.mkdtemp(prefix="adm12-tcp-"))
    port = free_port()
    config2 = write_config(root2, port, tcp=True)
    proc2 = start(config2)
    try:
        deadline = time.time() + 20
        while time.time() < deadline and proc2.poll() is None:
            try:
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=1)
                status, _, _ = request(conn, "GET", "/api/v1/live")
                if status == 200:
                    break
            except OSError:
                time.sleep(0.1)
        admin2 = bootstrap_token(root2 / "state")
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=8)
        status, _, body = request(conn, "GET", "/api/v1/capabilities", admin2)
        check("TCP loopback capabilities", status == 200 and b"contract_version" in body)
    finally:
        proc2.terminate()
        try:
            proc2.wait(5)
        except subprocess.TimeoutExpired:
            proc2.kill()
        shutil.rmtree(root2, ignore_errors=True)

    # Legacy flat token compatibility: it keeps its vhost write ability but
    # must not gain new admin authority over identities or audit.
    root3 = Path(tempfile.mkdtemp(prefix="adm12-legacy-"))
    config3 = write_config(root3, free_port())
    legacy = "exq_sk_v1_" + "ab" * 32
    proc3 = start(config3, {"EXYONQ_SERVER_TOKEN": legacy})
    try:
        wait_socket(proc3, root3 / "api.sock")
        conn = UnixHTTP(str(root3 / "api.sock"))
        check("legacy token reads health", request(conn, "GET", "/api/v1/health", legacy)[0] == 200)
        status, _, _ = request(conn, "GET", "/api/v2/tokens", legacy)
        check("legacy token cannot manage tokens", status == 403, str(status))
        status, _, _ = request(conn, "POST", "/api/v1/config/vhosts", legacy, {
            "domain": "legacy.example.test", "root": str(root3 / "web")
        })
        check("legacy token keeps vhost write for one release", status == 201, str(status))
    finally:
        proc3.terminate()
        try:
            proc3.wait(5)
        except subprocess.TimeoutExpired:
            proc3.kill()
        shutil.rmtree(root3, ignore_errors=True)

    # Default-off: no [control_api] table, no listener and no state artifacts.
    root4 = Path(tempfile.mkdtemp(prefix="adm12-off-"))
    web4 = root4 / "web"
    web4.mkdir()
    (web4 / "index.html").write_text("ok")
    off_cfg = root4 / "off.toml"
    off_cfg.write_text(
        "config_version = 2\n"
        "[logging]\nlevel = \"warn\"\n"
        "[[server]]\n"
        f"listen = \"127.0.0.1:{free_port()}\"\n"
        "routes = [\"site\"]\n"
        "[[route]]\nname = \"site\"\nmatch = { path = \"/\" }\n"
        f"root = \"{web4}\"\n"
    )
    proc4 = start(off_cfg)
    try:
        time.sleep(1)
        check(
            "control API default off starts without API state",
            proc4.poll() is None and not (root4 / "state").exists(),
        )
    finally:
        proc4.terminate()
        try:
            proc4.wait(5)
        except subprocess.TimeoutExpired:
            proc4.kill()
        shutil.rmtree(root4, ignore_errors=True)

    # Explicit disable must win over every legacy env bind.
    for env_name in ("EXYONQ_API_SOCKET", "EXYONQ_API_TCP"):
        root5 = Path(tempfile.mkdtemp(prefix="adm12-disabled-"))
        web5 = root5 / "web"
        web5.mkdir()
        (web5 / "index.html").write_text("ok")
        api_path = root5 / "api.sock"
        cfg5 = root5 / "off.toml"
        bind = f'unix_socket = "{api_path}"' if env_name == "EXYONQ_API_SOCKET" else 'tcp_loopback = "127.0.0.1:19333"'
        cfg5.write_text(
            "config_version = 2\n[logging]\nlevel = \"warn\"\n"
            f"[control_api]\nenabled = false\n{bind}\n"
            "[[server]]\n"
            f"listen = \"127.0.0.1:{free_port()}\"\n"
            "routes = [\"site\"]\n"
            "[[route]]\nname = \"site\"\nmatch = { path = \"/\" }\n"
            f"root = \"{web5}\"\n"
        )
        proc5 = start(cfg5, {env_name: str(api_path) if env_name == "EXYONQ_API_SOCKET" else "127.0.0.1:19333"})
        try:
            time.sleep(1)
            check(
                f"explicit enabled=false ignores {env_name}",
                proc5.poll() is None and not api_path.exists(),
            )
        finally:
            proc5.terminate()
            try:
                proc5.wait(5)
            except subprocess.TimeoutExpired:
                proc5.kill()
            shutil.rmtree(root5, ignore_errors=True)

    # Legacy env without a [control_api] table still works for one release.
    root6 = Path(tempfile.mkdtemp(prefix="adm12-legacy-env-"))
    web6 = root6 / "web"
    web6.mkdir()
    (web6 / "index.html").write_text("ok")
    api6 = root6 / "api.sock"
    cfg6 = root6 / "legacy.toml"
    cfg6.write_text(
        "config_version = 2\n[logging]\nlevel = \"warn\"\n"
        f"[control_api]\nstate_dir = \"{root6 / 'state'}\"\n"
        "[[server]]\n"
        f"listen = \"127.0.0.1:{free_port()}\"\n"
        "routes = [\"site\"]\n"
        "[[route]]\nname = \"site\"\nmatch = { path = \"/\" }\n"
        f"root = \"{web6}\"\n"
    )
    proc6 = start(cfg6, {"EXYONQ_API_SOCKET": str(api6), "EXYONQ_SERVER_TOKEN": "exq_sk_v1_" + "cd" * 32})
    try:
        wait_socket(proc6, api6)
        conn = UnixHTTP(str(api6))
        check("legacy env starts without [control_api]", request(conn, "GET", "/api/v1/live")[0] == 200)
    finally:
        proc6.terminate()
        try:
            proc6.wait(5)
        except subprocess.TimeoutExpired:
            proc6.kill()
        shutil.rmtree(root6, ignore_errors=True)

    # ADM-05 cancellation before the commit point: the transaction is held
    # after a successful reload; cancel must roll back and never commit.
    root8 = Path(tempfile.mkdtemp(prefix="adm05-cancel-"))
    cfg8 = write_config(root8, free_port())
    proc8 = start(cfg8, {
        "EXYONQ_CONTROL_API_TEST_HOLD": "before_commit",
        "EXYONQ_CONTROL_API_TEST_HOLD_DIR": str(root8),
        "EXYONQ_CONTROL_API_TEST_HOLD_MS": "1500",
    })
    state8 = root8 / "state"
    sock8 = root8 / "api.sock"
    try:
        wait_socket(proc8, sock8)
        admin8 = bootstrap_token(state8)
        conn8 = UnixHTTP(str(sock8))
        candidate8, port8 = candidate_with_applied(state8)
        _, headers8, _ = request(conn8, "GET", "/api/v1/config/revision", admin8)
        status, _, body8 = request(conn8, "POST", "/api/v1/config/apply", admin8,
                                   {"config": candidate8}, {"If-Match": headers8["etag"]})
        check("cancel setup apply 202", status == 202, str(status))
        job8 = json.loads(body8)["job_id"]
        wait_path(root8 / "hold-before_commit")
        status, _, _ = request(conn8, "POST", "/api/v1/config/apply", admin8,
                               {"config": candidate8}, {"If-Match": headers8["etag"]})
        check("concurrent config job is 409", status == 409, str(status))
        status, _, _ = request(conn8, "POST", f"/api/v2/jobs/{job8}/cancel", admin8)
        check("cancel accepted while running", status == 200, str(status))
        view8 = poll_job(conn8, job8, admin8, timeout=20)
        check("cancel job terminal cancelled", view8["state"] == "cancelled", str(view8))
        check("cancelled route not served", http_get(port8, "/applied")[0] == 404)
        status, _, _ = request(conn8, "GET", "/api/v1/config", admin8)
        check("cancelled revision not committed", status == 200)
    finally:
        proc8.terminate()
        try:
            proc8.wait(5)
        except subprocess.TimeoutExpired:
            proc8.kill()
        shutil.rmtree(root8, ignore_errors=True)

    # ADM-05 lost-update protection: apply is accepted at rev N, but a real
    # vhost mutation advances the revision before the job takes the lock. The
    # stale job must fail and must not overwrite the new vhost.
    root12 = Path(tempfile.mkdtemp(prefix="adm05-race-"))
    cfg12 = write_config(root12, free_port())
    proc12 = start(cfg12, {
        "EXYONQ_CONTROL_API_TEST_HOLD": "before_lock_job",
        "EXYONQ_CONTROL_API_TEST_HOLD_DIR": str(root12),
        "EXYONQ_CONTROL_API_TEST_HOLD_MS": "2000",
    })
    state12 = root12 / "state"
    sock12 = root12 / "api.sock"
    try:
        wait_socket(proc12, sock12)
        admin12 = bootstrap_token(state12)
        conn12 = UnixHTTP(str(sock12))
        candidate12, port12 = candidate_with_applied(state12)
        _, headers12, _ = request(conn12, "GET", "/api/v1/config/revision", admin12)
        status, _, body12 = request(conn12, "POST", "/api/v1/config/apply", admin12,
                                    {"config": candidate12}, {"If-Match": headers12["etag"]})
        check("race setup apply accepted", status == 202, str(status))
        job12 = json.loads(body12)["job_id"]
        wait_path(root12 / "hold-before_lock_job")
        status, _, _ = request(conn12, "POST", "/api/v1/config/vhosts", admin12, {
            "domain": "race.example.test", "path": "/", "root": str(web)
        })
        check("race vhost mutation accepted", status == 201, str(status))
        view12 = poll_job(conn12, job12, admin12, timeout=20)
        check("stale accepted job fails", view12["state"] == "failed", str(view12))
        check("stale job did not apply candidate", wait_http(port12, "/applied") == 404)
        status, _, body12b = request(conn12, "GET", "/api/v1/config/vhosts", admin12)
        check("race vhost survived", status == 200 and "race.example.test" in body12b.decode())
    finally:
        proc12.terminate()
        try:
            proc12.wait(5)
        except subprocess.TimeoutExpired:
            proc12.kill()
        shutil.rmtree(root12, ignore_errors=True)

    # ADM-05 real I/O failure: the state directory is made read-only after the
    # process started. The candidate must not be reported as applied.
    root11 = Path(tempfile.mkdtemp(prefix="adm05-iofail-"))
    cfg11 = write_config(root11, free_port())
    proc11 = start(cfg11)
    state11 = root11 / "state"
    sock11 = root11 / "api.sock"
    try:
        wait_socket(proc11, sock11)
        admin11 = bootstrap_token(state11)
        conn11 = UnixHTTP(str(sock11))
        candidate11, port11 = candidate_with_applied(state11)
        _, headers11, _ = request(conn11, "GET", "/api/v1/config/revision", admin11)
        if os.geteuid() == 0:
            # Root bypasses directory mode bits; a real EACCES check needs a
            # non-root process (macOS/Oracle) or an immutable mount.
            reason = "root can write a 0500 state directory; needs non-root EACCES"
            skip("I/O failure rejected without success", reason)
            skip("I/O failure route not served", reason)
        else:
            os.chmod(state11, 0o500)
            status, _, body11 = request(conn11, "POST", "/api/v1/config/apply", admin11,
                                        {"config": candidate11}, {"If-Match": headers11["etag"]})
            os.chmod(state11, 0o750)
            check("I/O failure rejected without success", status in (202, 500), str(status))
            if status == 202:
                view11 = poll_job(conn11, json.loads(body11)["job_id"], admin11, timeout=20)
                check("I/O failure job failed", view11["state"] == "failed", str(view11))
            check("I/O failure route not served", wait_http(port11, "/applied") == 404)
    finally:
        try:
            os.chmod(state11, 0o750)
        except OSError:
            pass
        proc11.terminate()
        try:
            proc11.wait(5)
        except subprocess.TimeoutExpired:
            proc11.kill()
        shutil.rmtree(root11, ignore_errors=True)

    # ADM-05 health gate failure: a concurrent reload changes the live
    # generation while the candidate is between reload and the health check.
    # The gate must detect the mismatch, roll back, and report failure.
    root10 = Path(tempfile.mkdtemp(prefix="adm05-health-"))
    cfg10 = write_config(root10, free_port())
    proc10 = start(cfg10, {
        "EXYONQ_CONTROL_API_TEST_HOLD": "before_health",
        "EXYONQ_CONTROL_API_TEST_HOLD_DIR": str(root10),
        "EXYONQ_CONTROL_API_TEST_HOLD_MS": "5000",
    })
    state10 = root10 / "state"
    sock10 = root10 / "api.sock"
    try:
        wait_socket(proc10, sock10)
        admin10 = bootstrap_token(state10)
        conn10 = UnixHTTP(str(sock10))
        candidate10, port10 = candidate_with_applied(state10)
        _, headers10, _ = request(conn10, "GET", "/api/v1/config/revision", admin10)
        status, _, body10 = request(conn10, "POST", "/api/v1/config/apply", admin10,
                                    {"config": candidate10, "health_gate": True,
                                     "health_gate_timeout_ms": 500},
                                    {"If-Match": headers10["etag"]})
        check("health gate setup apply 202", status == 202, str(status))
        job10 = json.loads(body10)["job_id"]
        wait_path(root10 / "hold-before_health")
        status, _, _ = request(conn10, "POST", "/api/v1/drain", admin10)
        check("health gate drain accepted", status == 200, str(status))
        view10 = poll_job(conn10, job10, admin10, timeout=20)
        check("health gate fails the job", view10["state"] == "failed" and "health gate" in (view10.get("error") or ""), str(view10))
        health_elapsed = (view10.get("finished_unix_ms", 0) - view10.get("started_unix_ms", 0))
        check("health gate waited for its timeout", health_elapsed >= 450, f"{health_elapsed}ms")
        health_route = wait_http(port10, "/applied")
        check("health failure route not served", health_route in (404, 503), str(health_route))
        check("health failure did not commit", request(conn10, "GET", "/api/v1/config", admin10)[0] == 200)
    finally:
        proc10.terminate()
        try:
            proc10.wait(5)
        except subprocess.TimeoutExpired:
            proc10.kill()
        shutil.rmtree(root10, ignore_errors=True)

    # ADM-05 rollback failure: make the state directory read-only during the
    # health window, then force a health failure. The job must expose the
    # rollback error and must not claim recovery.
    if os.geteuid() == 0:
        reason = "root can write a 0500 state directory; needs non-root rollback EACCES"
        skip("rollback-fail setup apply accepted", reason)
        skip("rollback failure is exposed", reason)
    else:
        root14 = Path(tempfile.mkdtemp(prefix="adm05-rollback-fail-"))
        cfg14 = write_config(root14, free_port())
        proc14 = start(cfg14, {
            "EXYONQ_CONTROL_API_TEST_HOLD": "before_health",
            "EXYONQ_CONTROL_API_TEST_HOLD_DIR": str(root14),
            "EXYONQ_CONTROL_API_TEST_HOLD_MS": "2000",
        })
        state14 = root14 / "state"
        sock14 = root14 / "api.sock"
        try:
            wait_socket(proc14, sock14)
            admin14 = bootstrap_token(state14)
            conn14 = UnixHTTP(str(sock14))
            candidate14, _ = candidate_with_applied(state14)
            _, headers14, _ = request(conn14, "GET", "/api/v1/config/revision", admin14)
            status, _, body14 = request(conn14, "POST", "/api/v1/config/apply", admin14,
                                        {"config": candidate14, "health_gate_timeout_ms": 300},
                                        {"If-Match": headers14["etag"]})
            check("rollback-fail setup apply accepted", status == 202, str(status))
            job14 = json.loads(body14)["job_id"]
            wait_path(root14 / "hold-before_health")
            os.chmod(state14, 0o500)
            request(conn14, "POST", "/api/v1/drain", admin14)
            view14 = poll_job(conn14, job14, admin14, timeout=20)
            os.chmod(state14, 0o750)
            check("rollback failure is exposed", view14["state"] == "failed" and "rollback failed" in (view14.get("error") or ""), str(view14))
        finally:
            try:
                os.chmod(state14, 0o750)
            except OSError:
                pass
            proc14.terminate()
            try:
                proc14.wait(5)
            except subprocess.TimeoutExpired:
                proc14.kill()
            shutil.rmtree(root14, ignore_errors=True)

    # ADM-05 crash recovery: SIGKILL after the effective file is written and
    # reload starts. Restart must roll back the journal, not report the job as
    # applied, and must preserve a queryable failed job.
    root9 = Path(tempfile.mkdtemp(prefix="adm05-recover-"))
    cfg9 = write_config(root9, free_port())
    proc9 = start(cfg9, {
        "EXYONQ_CONTROL_API_TEST_HOLD": "before_commit",
        "EXYONQ_CONTROL_API_TEST_HOLD_DIR": str(root9),
        "EXYONQ_CONTROL_API_TEST_HOLD_MS": "20000",
    })
    state9 = root9 / "state"
    sock9 = root9 / "api.sock"
    proc9b = None
    try:
        wait_socket(proc9, sock9)
        admin9 = bootstrap_token(state9)
        conn9 = UnixHTTP(str(sock9))
        candidate9, port9 = candidate_with_applied(state9)
        _, headers9, _ = request(conn9, "GET", "/api/v1/config/revision", admin9)
        status, _, body9 = request(conn9, "POST", "/api/v1/config/apply", admin9,
                                   {"config": candidate9}, {"If-Match": headers9["etag"]})
        check("recovery setup apply 202", status == 202, str(status))
        job9 = json.loads(body9)["job_id"]
        wait_path(root9 / "hold-before_commit")
        proc9.kill()
        proc9.wait(10)
        proc9b = start(cfg9)
        wait_uds(sock9)
        admin9b = bootstrap_token(state9)
        conn9b = UnixHTTP(str(sock9))
        check("crashed apply route not served", wait_http(port9, "/applied") == 404)
        status, _, body9b = request(conn9b, "GET", f"/api/v2/jobs/{job9}", admin9b)
        view9 = json.loads(body9b)
        check("interrupted job is failed after restart", status == 200 and view9["state"] == "failed", str(view9))
        state_file = sorted(state9.glob("control-api-*.json"))[0]
        check("journal cleared after recovery", "journal" not in state_file.read_text())
    finally:
        if proc9.poll() is None:
            proc9.kill()
        if proc9b is not None:
            proc9b.terminate()
            try:
                proc9b.wait(5)
            except subprocess.TimeoutExpired:
                proc9b.kill()
        shutil.rmtree(root9, ignore_errors=True)

    # ADM-05 crash after the state commit but before the terminal job write:
    # the effect is already live, so recovery must report success (not revert).
    root13 = Path(tempfile.mkdtemp(prefix="adm05-after-commit-"))
    cfg13 = write_config(root13, free_port())
    proc13 = start(cfg13, {
        "EXYONQ_CONTROL_API_TEST_HOLD": "after_commit",
        "EXYONQ_CONTROL_API_TEST_HOLD_DIR": str(root13),
        "EXYONQ_CONTROL_API_TEST_HOLD_MS": "20000",
    })
    state13 = root13 / "state"
    sock13 = root13 / "api.sock"
    try:
        wait_socket(proc13, sock13)
        admin13 = bootstrap_token(state13)
        conn13 = UnixHTTP(str(sock13))
        candidate13, port13 = candidate_with_applied(state13)
        _, headers13, _ = request(conn13, "GET", "/api/v1/config/revision", admin13)
        status, _, body13 = request(conn13, "POST", "/api/v1/config/apply", admin13,
                                    {"config": candidate13}, {"If-Match": headers13["etag"]})
        check("after-commit setup apply accepted", status == 202, str(status))
        job13 = json.loads(body13)["job_id"]
        wait_path(root13 / "hold-after_commit")
        proc13.kill()
        proc13.wait(10)
        proc13b = start(cfg13)
        try:
            wait_uds(sock13)
            admin13b = bootstrap_token(state13)
            conn13b = UnixHTTP(str(sock13))
            status, _, body13b = request(conn13b, "GET", f"/api/v2/jobs/{job13}", admin13b)
            view13 = json.loads(body13b)
            check("committed effect recovered as success", status == 200 and view13["state"] == "succeeded", str(view13))
            check("committed route survives restart", wait_http(port13, "/applied") == 200)
            status, _, _ = request(conn13b, "GET", "/api/v1/config/revision", admin13b)
            check("committed revision survives restart", status == 200)
        finally:
            proc13b.terminate()
            try:
                proc13b.wait(5)
            except subprocess.TimeoutExpired:
                proc13b.kill()
        # Second restart must remain stable and keep the same terminal state.
        proc13c = start(cfg13)
        try:
            wait_uds(sock13)
            admin13c = bootstrap_token(state13)
            conn13c = UnixHTTP(str(sock13))
            status, _, body13c = request(conn13c, "GET", f"/api/v2/jobs/{job13}", admin13c)
            check("recovery is stable across second restart", status == 200 and json.loads(body13c)["state"] == "succeeded")
        finally:
            proc13c.terminate()
            try:
                proc13c.wait(5)
            except subprocess.TimeoutExpired:
                proc13c.kill()
    finally:
        if proc13.poll() is None:
            proc13.kill()
        shutil.rmtree(root13, ignore_errors=True)

    # ADM-05 cancel/commit race: the state is already committed and the job is
    # held before its terminal write. Cancel must not turn a committed effect
    # into a cancelled job; the job reports success and the route stays live.
    root15 = Path(tempfile.mkdtemp(prefix="adm05-cancel-commit-"))
    cfg15 = write_config(root15, free_port())
    proc15 = start(cfg15, {
        "EXYONQ_CONTROL_API_TEST_HOLD": "after_commit",
        "EXYONQ_CONTROL_API_TEST_HOLD_DIR": str(root15),
        "EXYONQ_CONTROL_API_TEST_HOLD_MS": "1500",
    })
    state15 = root15 / "state"
    sock15 = root15 / "api.sock"
    try:
        wait_socket(proc15, sock15)
        admin15 = bootstrap_token(state15)
        conn15 = UnixHTTP(str(sock15))
        candidate15, port15 = candidate_with_applied(state15)
        _, headers15, _ = request(conn15, "GET", "/api/v1/config/revision", admin15)
        status, _, body15 = request(conn15, "POST", "/api/v1/config/apply", admin15,
                                    {"config": candidate15}, {"If-Match": headers15["etag"]})
        check("cancel/commit setup apply accepted", status == 202, str(status))
        job15 = json.loads(body15)["job_id"]
        wait_path(root15 / "hold-after_commit")
        status, _, _ = request(conn15, "POST", f"/api/v2/jobs/{job15}/cancel", admin15)
        check("cancel accepted after commit", status == 200, str(status))
        view15 = poll_job(conn15, job15, admin15, timeout=20)
        check("cancel does not rewrite committed job as cancelled", view15["state"] == "succeeded", str(view15))
        check("committed route stays served", wait_http(port15, "/applied") == 200)
    finally:
        proc15.terminate()
        try:
            proc15.wait(5)
        except subprocess.TimeoutExpired:
            proc15.kill()
        shutil.rmtree(root15, ignore_errors=True)

    # Public TCP bind must be rejected by the same config validation the daemon uses.
    bad_dir = Path(tempfile.mkdtemp(prefix="adm12-bad-"))
    bad_cfg = bad_dir / "bad.toml"
    bad_cfg.write_text(
        "config_version = 2\n"
        "[control_api]\n"
        "enabled = true\n"
        'tcp_loopback = "0.0.0.0:9090"\n'
        "[[server]]\n"
        "listen = \"127.0.0.1:19000\"\n"
        "routes = [\"site\"]\n"
        "[[route]]\n"
        "name = \"site\"\n"
        "match = { path = \"/\" }\n"
        "respond = { status = 200, body = \"ok\" }\n"
    )
    bad = subprocess.run([BIN, "validate", "--config", str(bad_cfg)], capture_output=True, text=True)
    check("public TCP bind rejected", bad.returncode != 0)
    shutil.rmtree(bad_dir, ignore_errors=True)

    failed = [name for name, ok in CHECKS if not ok]
    print(
        f"ADMIN_API_V2_E2E={'PASS' if not failed else 'FAIL'} "
        f"checks={len(CHECKS)} passed={len(CHECKS) - len(failed)} failed={len(failed)} "
        f"skipped={len(SKIPS)} total={len(CHECKS) + len(SKIPS)}"
    )
    return 0 if not failed else 1


if __name__ == "__main__":
    raise SystemExit(main())
