#!/usr/bin/env python3
"""ADM-07: real Admin API contract/client/CLI journey.

Starts isolated ExyonQ instances (Unix socket + loopback TCP, temporary
config/state), then exercises the typed Rust client directly (admin_probe
example), the product CLI (exyonqctl admin), and the real HTTP Admin API.
No mocks, no fabricated log lines, no production endpoints.

Prerequisites: target/debug/exyonq, target/debug/exyonqctl and
target/debug/examples/admin_probe built from the same tree.
"""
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

ROOT = Path(__file__).resolve().parents[2]
BIN = Path(os.environ.get("EXYONQ_BIN", str(ROOT / "target/debug/exyonq")))
CTL = Path(os.environ.get("EXYONQCTL_BIN", str(ROOT / "target/debug/exyonqctl")))
PROBE = Path(os.environ.get("ADMIN_PROBE_BIN", str(ROOT / "target/debug/examples/admin_probe")))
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


def write_config(root: Path, *, logging: bool = True, hold: bool = False) -> dict:
    state = root / "state"
    web = root / "web"
    web.mkdir(parents=True, exist_ok=True)
    (web / "index.html").write_text("adm07-ok\n")
    site_port = free_port()
    api_port = free_port()
    log_path = root / "access.log"
    lines = [
        "config_version = 2",
        "[logging]",
        'level = "info"',
        'format = "json"',
    ]
    if logging:
        lines += ["[logging.file]", "enabled = true", f'path = "{log_path}"']
    lines += [
        "[modules.metrics]",
        "enabled = true",
        'path = "/metrics"',
        'health_path = "/exyonq-metrics-health"',
        "[control_api]",
        "enabled = true",
        f'unix_socket = "{root / "api.sock"}"',
        f'tcp_loopback = "127.0.0.1:{api_port}"',
        f'state_dir = "{state}"',
        "request_timeout_ms = 5000",
        "max_connections = 16",
        "[[server]]",
        f'listen = "127.0.0.1:{site_port}"',
        'server_name = ["a.test", "b.test"]',
        'routes = ["site"]',
        "[[route]]",
        'name = "site"',
        'match = { path = "/" }',
        f'root = "{web}"',
    ]
    cfg = root / "exyonq.toml"
    cfg.write_text("\n".join(lines) + "\n")
    return {"config": cfg, "state": state, "web": web, "log": log_path, "site_port": site_port, "api_port": api_port}


def start(ctx: dict, extra_env: dict[str, str] | None = None) -> subprocess.Popen:
    env = dict(os.environ)
    env.update({
        "EXYONQ_CONFIG": str(ctx["config"]),
        "EXYONQ_CONTROL_SOCKET": str(ctx["config"].parent / "control.sock"),
        "EXYONQ_CACHE_PURGE_SOCKET": str(ctx["config"].parent / "purge.sock"),
    })
    if extra_env:
        env.update(extra_env)
    return subprocess.Popen(
        [str(BIN), "serve", "-c", str(ctx["config"])],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )


def wait_ready(ctx: dict, proc: subprocess.Popen, timeout: float = 25.0) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"server exited: {proc.stderr.read()}")
        if (ctx["config"].parent / "api.sock").exists():
            try:
                if raw_request(ctx, "GET", "/api/v1/live")[0] == 200:
                    return
            except OSError:
                pass
        time.sleep(0.1)
    raise RuntimeError("admin API did not become ready")


def stop(proc: subprocess.Popen | None, cfg: dict | None = None) -> None:
    if proc is None:
        return
    if cfg is not None:
        try:
            cli(ctx=cfg, args=["shutdown"], timeout=8)
        except Exception:
            pass
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(8)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(5)


def raw_request(ctx: dict, method: str, path: str, token: str | None = None, body=None, headers=None, via: str = "uds"):
    if via == "uds":
        conn = UnixHTTP(str(ctx["config"].parent / "api.sock"))
    else:
        conn = http.client.HTTPConnection("127.0.0.1", ctx["api_port"], timeout=8)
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


def cli(ctx: dict, args: list[str], *, token: str | None = None, token_file: Path | None = None,
        endpoint: str = "uds", fmt: str = "json", extra_global: list[str] | None = None,
        timeout: float = 25, use_probe: bool = False) -> tuple[int, str, str]:
    base = [str(PROBE)] if use_probe else [str(CTL), "admin"]
    if not use_probe:
        base += ["--format", fmt]
    if token_file is not None:
        base += ["--token-file", str(token_file)]
    elif token is not None:
        base += ["--token", token]
    if endpoint == "uds":
        base += ["--socket", str(ctx["config"].parent / "api.sock")]
    else:
        base += ["--url", f"http://127.0.0.1:{ctx['api_port']}"]
    if extra_global:
        base += extra_global
    proc = subprocess.run(base + args, capture_output=True, text=True, timeout=timeout)
    return proc.returncode, proc.stdout, proc.stderr


def json_last(stdout: str):
    stripped = stdout.strip()
    if stripped:
        try:
            return json.loads(stripped)
        except json.JSONDecodeError:
            pass
    lines = [line for line in stdout.splitlines() if line.strip()]
    for line in reversed(lines):
        try:
            return json.loads(line)
        except json.JSONDecodeError:
            continue
    raise ValueError(f"no JSON in output: {stdout[:200]!r}")


def read_token_file(ctx: dict) -> str:
    return (ctx["state"] / "control-api-bootstrap-token").read_text().strip()


def write_json(path: Path, value) -> Path:
    path.write_text(json.dumps(value))
    return path


def main() -> int:
    if not (BIN.exists() and CTL.exists() and PROBE.exists()):
        print("ADM07_CLIENT_CTL_E2E=BLOCKED missing built exyonq/exyonqctl/admin_probe")
        return 2
    root = Path(tempfile.mkdtemp(prefix="adm07-client-ctl-"))
    ctx = write_config(root)
    proc = start(ctx)
    try:
        wait_ready(ctx, proc)
        admin = read_token_file(ctx)
        token_file = ctx["state"] / "control-api-bootstrap-token"
        check("bootstrap token file mode 0600", (token_file.stat().st_mode & 0o777) == 0o600)

        # ---- 1. transport and reads (server, typed client, CLI) ----------
        s, _, raw_health = raw_request(ctx, "GET", "/api/v1/health", admin)
        server_health = json.loads(raw_health)
        rc, out, err = cli(ctx, ["health"], token_file=token_file)
        cli_health = json_last(out)
        rc2, out2, _ = cli(ctx, ["health"], token_file=token_file, use_probe=True)
        probe_health = json_last(out2)
        check("server health 200", s == 200 and server_health.get("status") == "ok", str(s))
        check("CLI UDS health matches server", rc == 0 and cli_health == server_health, f"rc={rc} err={err[:80]}")
        check("typed client UDS health matches server", rc2 == 0 and probe_health.get("data") == server_health, f"rc={rc2} err={err[:80]}")

        rc, out, err = cli(ctx, ["health"], token_file=token_file, endpoint="tcp")
        tcp_health = json_last(out)
        rc2, out2, _ = cli(ctx, ["health"], token_file=token_file, endpoint="tcp", use_probe=True)
        probe_tcp = json_last(out2)
        check("CLI TCP loopback health matches server", rc == 0 and tcp_health == server_health, f"rc={rc}")
        check("typed client TCP loopback health matches server", rc2 == 0 and probe_tcp.get("data") == server_health, f"rc={rc2}")

        raw_version = json.loads(raw_request(ctx, "GET", "/api/v1/version", admin)[2])
        rc, out, _ = cli(ctx, ["version"], token_file=token_file)
        cli_version = json_last(out)
        rc2, out2, _ = cli(ctx, ["version"], token_file=token_file, use_probe=True)
        probe_version = json_last(out2).get("data", {})
        check("server/CLI/client version agree", rc == rc2 == 0 and cli_version == raw_version == probe_version,
              f"{raw_version} / {cli_version}")

        raw_caps = json.loads(raw_request(ctx, "GET", "/api/v1/capabilities", admin)[2])
        rc, out, _ = cli(ctx, ["capabilities"], token_file=token_file)
        cli_caps = json_last(out)
        rc2, out2, _ = cli(ctx, ["capabilities"], token_file=token_file, use_probe=True)
        probe_caps = json_last(out2).get("data", {})
        check("server/CLI/client capabilities agree",
              rc == rc2 == 0 and cli_caps == raw_caps == probe_caps and raw_caps.get("contract_version") == "2.0.0")

        rc, out, _ = cli(ctx, ["openapi"], token_file=token_file)
        openapi = json_last(out)
        ops = sum(1 for item in openapi.get("paths", {}).values() for m in item if m in {"get", "post", "put", "patch", "delete", "head"})
        check("runtime OpenAPI has 43 paths / 74 operations", len(openapi.get("paths", {})) == 43 and ops == 74, f"{len(openapi.get('paths', {}))}/{ops}")
        head_status, _, head_body = raw_request(ctx, "HEAD", "/api/v1/health", admin)
        rc_head, out_head, err_head = cli(ctx, ["head-health"], token_file=token_file, use_probe=True)
        check("server HEAD returns 200 with empty body", head_status == 200 and head_body == b"", f"status={head_status} body={head_body!r}")
        check("typed client HEAD mirror returns 200", rc_head == 0 and json_last(out_head).get("status") == 200, f"rc={rc_head} err={err_head[:100]}")

        # ---- 2. auth, RBAC, token lifecycle -------------------------------
        rc, out, err = cli(ctx, ["health"], token="LAB_INVALID_TOKEN_9f")
        check("CLI invalid token is distinguishable 401", rc == 4 and "unauthorized" in err.lower(), f"rc={rc} err={err[:120]}")
        check("invalid token marker is not echoed", "LAB_INVALID_TOKEN_9f" not in out + err)
        rc, out, err = cli(ctx, ["tokens", "create", "lab_viewer", "--role", "viewer", "--resources", "vhost:created.test"], token_file=token_file)
        viewer = json_last(out)
        viewer_secret = viewer["secret"]
        viewer_id = viewer["token"]["id"]
        check("CLI creates viewer token with one-time secret", rc == 0 and viewer["token"]["role"] == "viewer" and len(viewer_secret) > 20)
        rc, out, err = cli(ctx, ["tokens", "list"], token=viewer_secret)
        check("viewer token list denied 403", rc == 5 and "forbidden" in err.lower(), f"rc={rc} err={err[:100]}")
        rc, out, err = cli(ctx, ["vhosts", "create", "--file", str(write_json(root / "vhost-b.json", {"domain": "other.test", "root": str(ctx["web"])}))], token=viewer_secret)
        check("viewer vhost write denied 403", rc == 5 and "forbidden" in err.lower(), f"rc={rc}")

        rc, out, err = cli(ctx, ["tokens", "create", "lab_operator", "--role", "operator", "--resources", "vhost:created.test"], token_file=token_file)
        operator = json_last(out)
        operator_secret = operator["secret"]
        # Operator role is the write-capable resource-scoped identity.
        vhost_a_file = write_json(root / "vhost-a.json", {"domain": "created.test", "root": str(ctx["web"])})
        rc, out, err = cli(ctx, ["vhosts", "create", "--file", str(vhost_a_file)], token=operator_secret)
        created_a = json_last(out)
        check("operator creates authorized vhost created.test", rc == 0 and created_a["vhost"]["domain"] == "created.test" and created_a["etag"].startswith('"'), f"rc={rc} err={err[:120]}")
        a_etag = created_a["etag"]
        rc, out, err = cli(ctx, ["vhosts", "create", "--file", str(write_json(root / "vhost-b2.json", {"domain": "other.test", "root": str(ctx["web"])}))], token=operator_secret)
        check("operator cannot create other vhost other.test", rc == 5, f"rc={rc} err={err[:100]}")
        rc, out, err = cli(ctx, ["vhosts", "list"], token=operator_secret)
        rows = json_last(out)
        check("operator list is filtered to created.test only", rc == 0 and [row["domain"] for row in rows] == ["created.test"], str(rows)[:120])
        rc, out, err = cli(ctx, ["vhosts", "get", "other.test"], token=operator_secret)
        check("operator get other.test is hidden 404", rc == 6, f"rc={rc} err={err[:100]}")

        rc, out, err = cli(ctx, ["vhosts", "create", "--file", str(write_json(root / "vhost-b-admin.json", {"domain": "other.test", "root": str(ctx["web"])}))], token_file=token_file)
        check("admin creates other.test", rc == 0, f"rc={rc} err={err[:100]}")
        rc, out, err = cli(ctx, ["vhosts", "create", "--file", str(vhost_a_file)], token_file=token_file)
        check("duplicate vhost is 409 conflict", rc == 7 and "conflict" in err.lower(), f"rc={rc} err={err[:100]}")

        rc, out, err = cli(ctx, ["tokens", "list"], token_file=token_file)
        listed = out
        check("token list omits generated secrets", rc == 0 and viewer_secret not in listed and operator_secret not in listed)
        rc, out, err = cli(ctx, ["audit", "--export"], token_file=token_file)
        export = out
        check("audit export omits generated secrets", rc == 0 and viewer_secret not in export and operator_secret not in export)
        server_log = ctx["log"].read_text(errors="replace") if ctx["log"].exists() else ""
        check("server access log omits generated secrets", viewer_secret not in server_log and operator_secret not in server_log and admin not in server_log)

        # ---- 3. ETag / stale write / actual state -------------------------
        rc, out, err = cli(ctx, ["config", "revision"], token_file=token_file)
        rev = json_last(out)
        check("config revision returns quoted strong ETag", rc == 0 and rev["etag"].startswith('"') and rev["etag"].endswith('"'), str(rev))
        current_etag = rev["etag"]
        # a_etag predates the later admin mutation and must be rejected.
        rc, out, err = cli(ctx, ["vhosts", "patch", "created.test", "--file", str(write_json(root / "patch-stale0.json", {"path": "/stale0"})), "--if-match", a_etag], token=operator_secret)
        check("stale If-Match rejected 412", rc == 8 and "precondition failed" in err.lower(), f"rc={rc} err={err[:120]}")
        rc, out, err = cli(ctx, ["vhosts", "get", "created.test"], token=operator_secret)
        state_after = json_last(out)
        check("stale write did not change state", state_after["vhost"]["path"] == "/", str(state_after)[:100])
        rc, out, err = cli(ctx, ["vhosts", "patch", "created.test", "--file", str(write_json(root / "patch-a.json", {"path": "/new"})), "--if-match", current_etag], token=operator_secret)
        patched = json_last(out)
        check("patch with exact quoted If-Match succeeds", rc == 0 and patched["vhost"]["path"] == "/new" and patched["etag"] != current_etag, f"rc={rc} err={err[:120]}")
        new_etag = patched["etag"]
        rc, out, err = cli(ctx, ["vhosts", "patch", "created.test", "--file", str(write_json(root / "patch-stale.json", {"path": "/stale"})), "--if-match", current_etag], token=operator_secret)
        check("second stale If-Match rejected 412", rc == 8 and "precondition failed" in err.lower(), f"rc={rc} err={err[:120]}")
        rc, out, err = cli(ctx, ["vhosts", "get", "created.test"], token=operator_secret)
        state_after = json_last(out)
        check("second stale write did not change state", state_after["vhost"]["path"] == "/new", str(state_after)[:100])
        rc, out, err = cli(ctx, ["config", "validate", "--file", str(ctx["config"])], token_file=token_file)
        check("config validate accepts real config", rc == 0 and json_last(out).get("valid") is True)
        rc, out, err = cli(ctx, ["config", "validate", "--file", str(write_json(root / "bad.toml", {"x": 1}))], token_file=token_file)
        check("config validate rejects invalid input", rc != 0)

        # Build real candidate from the effective config + one route.
        effective = sorted(ctx["state"].glob("*.effective.toml"))[0]
        candidate_text = effective.read_text()
        candidate_text = candidate_text.replace('routes = ["site"]', 'routes = ["site", "applied"]', 1)
        candidate_text += '\n[[route]]\nname = "applied"\nmatch = { path = "/applied" }\nrespond = { status = 200, body = "applied-ok" }\n'
        candidate = root / "candidate.toml"
        candidate.write_text(candidate_text)

        rc, out, err = cli(ctx, ["config", "revision"], token_file=token_file)
        apply_etag = json_last(out)["etag"]
        rc, out, err = cli(ctx, ["config", "apply", "--file", str(candidate), "--if-match", apply_etag], token_file=token_file)
        accepted = json_last(out)
        check("apply returns 202 accepted with pending state", rc == 0 and accepted.get("accepted") is True and accepted.get("terminal") is False and accepted["job"]["state"] in ("pending", "running"), f"rc={rc} out={out[:120]}")
        job_id = accepted["job"]["job_id"]
        rc, out, err = cli(ctx, ["jobs", "wait", job_id, "--timeout-s", "30"], token_file=token_file)
        waited = json_last(out)
        check("apply job reaches succeeded", rc == 0 and waited["terminal"] is True and waited["job"]["state"] == "succeeded", f"rc={rc} err={err[:120]}")
        check("applied route is served by real server", http_get(ctx["site_port"], "/applied")[0] == 200)
        rc, out, err = cli(ctx, ["config", "apply", "--file", str(candidate), "--if-match", apply_etag], token_file=token_file)
        check("stale apply rejected 412", rc == 8, f"rc={rc} err={err[:100]}")
        rc, out, err = cli(ctx, ["config", "revision"], token_file=token_file)
        after_apply_etag = json_last(out)["etag"]
        rc, out, err = cli(ctx, ["config", "rollback", "--if-match", after_apply_etag], token_file=token_file)
        rollback_accepted = json_last(out)
        check("rollback returns accepted job", rc == 0 and rollback_accepted.get("accepted") is True and rollback_accepted.get("terminal") is False, f"rc={rc} out={out[:120]}")
        rb_job = rollback_accepted["job"]["job_id"]
        rc, out, err = cli(ctx, ["jobs", "wait", rb_job, "--timeout-s", "30"], token_file=token_file)
        rb_waited = json_last(out)
        check("rollback job succeeded and route is gone", rc == 0 and rb_waited["job"]["state"] == "succeeded" and http_get(ctx["site_port"], "/applied")[0] == 404, f"rc={rc}")

        # Direct typed-client write/read path (not just CLI).
        probe_domain = "probe.test"
        rc, out, err = cli(ctx, ["vhost-create", probe_domain, str(ctx["web"]), "/probe"], token_file=token_file, use_probe=True)
        probe_created = json_last(out)
        check("typed client creates vhost", rc == 0 and probe_created["status"] == 201 and probe_created["data"]["domain"] == probe_domain, f"rc={rc} err={err[:100]}")
        probe_etag = probe_created["etag"]
        rc, out, err = cli(ctx, ["vhost-patch", probe_domain, "/probe2", probe_etag], token_file=token_file, use_probe=True)
        check("typed client patches with quoted ETag", rc == 0 and json_last(out)["data"]["path"] == "/probe2", f"rc={rc}")
        rc, out, err = cli(ctx, ["vhost-patch", probe_domain, "/stale", probe_etag], token_file=token_file, use_probe=True)
        check("typed client surfaces 412 distinguishably", rc == 8 and "precondition failed" in err.lower(), f"rc={rc} err={err[:100]}")

        # ---- 4. failed/cancelled job via real hold + cancel ----------------
        root2 = Path(tempfile.mkdtemp(prefix="adm07-cancel-"))
        ctx2 = write_config(root2, logging=False)
        proc2 = start(ctx2, extra_env={
            "EXYONQ_CONTROL_API_TEST_HOLD": "after_config_write",
            "EXYONQ_CONTROL_API_TEST_HOLD_DIR": str(root2),
            "EXYONQ_CONTROL_API_TEST_HOLD_MS": "6000",
        })
        try:
            wait_ready(ctx2, proc2)
            admin2 = read_token_file(ctx2)
            tf2 = ctx2["state"] / "control-api-bootstrap-token"
            effective2 = sorted(ctx2["state"].glob("*.effective.toml"))[0]
            cand2 = effective2.read_text().replace('routes = ["site"]', 'routes = ["site", "cancel"]', 1)
            cand2 += '\n[[route]]\nname = "cancel"\nmatch = { path = "/cancel" }\nrespond = { status = 200, body = "cancel-ok" }\n'
            cand2_path = root2 / "cancel.toml"
            cand2_path.write_text(cand2)
            rc, out, err = cli(ctx2, ["config", "revision"], token_file=tf2)
            etag2 = json_last(out)["etag"]
            rc, out, err = cli(ctx2, ["config", "apply", "--file", str(cand2_path), "--if-match", etag2], token_file=tf2)
            accepted2 = json_last(out)
            job2 = accepted2["job"]["job_id"]
            check("hold instance accepts apply job", rc == 0 and accepted2.get("accepted") is True, f"rc={rc} err={err[:100]}")
            hold = root2 / "hold-after_config_write"
            deadline = time.time() + 10
            while time.time() < deadline and not hold.exists():
                time.sleep(0.05)
            check("real transaction reached hold phase", hold.exists())
            rc, out, err = cli(ctx2, ["jobs", "cancel", job2], token_file=tf2)
            check("cancel request accepted", rc == 0, f"rc={rc} err={err[:100]}")
            rc, out, err = cli(ctx2, ["jobs", "wait", job2, "--timeout-s", "20"], token_file=tf2)
            cancelled = json_last(out)
            check("cancelled job is terminal and not reported as success", rc != 0 and cancelled["terminal"] is True and cancelled["job"]["state"] == "cancelled", f"rc={rc} out={out[:160]}")
            check("cancelled job did not publish route", http_get(ctx2["site_port"], "/cancel")[0] == 404)
        finally:
            stop(proc2, ctx2)
            shutil.rmtree(root2, ignore_errors=True)

        # ---- 5. SSE: real events, replay, gap, revoke/close ----------------
        time.sleep(0.3)
        # Logs SSE tails from the current end when no Last-Event-ID is given, so
        # open the consumer first, then make the real request it must observe.
        live_proc = subprocess.Popen(
            [str(CTL), "admin", "--token-file", str(token_file), "--socket", str(ctx["config"].parent / "api.sock"),
             "stream", "logs", "--max-events", "1", "--timeout-s", "15"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        time.sleep(1.0)
        http_get(ctx["site_port"], "/sse-live-adm07")
        try:
            live_out, live_err = live_proc.communicate(timeout=15)
        except subprocess.TimeoutExpired:
            live_proc.kill()
            live_out, live_err = live_proc.communicate()
        log_event = json_last(live_out)
        check("CLI receives real access-log SSE event", live_proc.returncode == 0 and log_event["event"] in ("log", "waf.blocked") and log_event.get("id"), f"rc={live_proc.returncode} out={live_out[:120]} err={live_err[:80]}")
        log_id = log_event.get("id")
        check("access-log SSE event has no bootstrap token", admin not in live_out)

        # Reconnect with Last-Event-ID: generate a new request and ask for the next event.
        http_get(ctx["site_port"], "/sse-reconnect")
        time.sleep(0.5)
        rc, out, err = cli(ctx, ["stream", "logs", "--last-event-id", str(log_id), "--max-events", "1", "--timeout-s", "15"], token_file=token_file)
        reconn = json_last(out)
        check("logs reconnect with Last-Event-ID delivers a newer event", rc == 0 and reconn.get("id") != log_id and "/sse-reconnect" in reconn.get("data", ""), f"rc={rc} out={out[:160]}")

        # Real rotation gap: rotate the real access log while the CLI consumes SSE.
        stream_proc = subprocess.Popen(
            [str(CTL), "admin", "--token-file", str(token_file), "--socket", str(ctx["config"].parent / "api.sock"),
             "stream", "logs", "--max-events", "5", "--timeout-s", "15"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        time.sleep(1.0)
        old_log = ctx["log"]
        rotated = root / "access.log.old-adm07"
        if rotated.exists():
            rotated.unlink()
        old_log.rename(rotated)
        old_log.write_text("")
        time.sleep(0.2)
        http_get(ctx["site_port"], "/after-rotation-adm07")
        try:
            s_out, s_err = stream_proc.communicate(timeout=15)
        except subprocess.TimeoutExpired:
            stream_proc.kill()
            s_out, s_err = stream_proc.communicate()
        gap_seen = any(json.loads(line).get("gap") is True for line in s_out.splitlines() if line.strip())
        check("real log rotation propagates gap in SSE client", stream_proc.returncode == 0 and gap_seen, f"rc={stream_proc.returncode} out={s_out[:200]} err={s_err[:100]}")

        # Audit SSE replay: use the real audit seq and reconnect from it.
        rc, out, err = cli(ctx, ["audit"], token_file=token_file)
        audit_rows = json_last(out)
        last_seq = audit_rows[-1]["seq"]
        rc, out, err = cli(ctx, ["stream", "events", "--last-event-id", str(last_seq - 1), "--max-events", "1", "--timeout-s", "15"], token_file=token_file)
        audit_event = json_last(out)
        check("audit SSE replay from Last-Event-ID delivers expected seq", rc == 0 and str(audit_event.get("id")) == str(last_seq) and audit_event.get("event") not in ("gap", "auth"), f"rc={rc} out={out[:160]}")
        # Generate a new audit event and reconnect from the previous one.
        rc, out, err = cli(ctx, ["tokens", "create", "audit_reconnect_marker", "--role", "viewer"], token_file=token_file)
        marker_secret = json_last(out)["secret"]
        rc, out, err = cli(ctx, ["audit"], token_file=token_file)
        new_last = json_last(out)[-1]["seq"]
        rc, out, err = cli(ctx, ["stream", "events", "--last-event-id", str(last_seq), "--max-events", "1", "--timeout-s", "15"], token_file=token_file)
        audit_reconn = json_last(out)
        check("audit SSE reconnect with saved seq delivers newer event", rc == 0 and int(audit_reconn.get("id", "0")) >= new_last and audit_reconn.get("event") != "gap", f"rc={rc} out={out[:160]}")

        # Revoke the token of a live SSE consumer: server emits an auth event.
        rc, out, err = cli(ctx, ["tokens", "create", "sse_victim", "--role", "admin", "--scopes", "read,write,admin", "--resources", "*"], token_file=token_file)
        victim = json_last(out)
        victim_secret, victim_id = victim["secret"], victim["token"]["id"]
        victim_proc = subprocess.Popen(
            [str(CTL), "admin", "--token", victim_secret, "--socket", str(ctx["config"].parent / "api.sock"),
             "stream", "events", "--max-events", "5", "--timeout-s", "15"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        time.sleep(1.0)
        cli(ctx, ["tokens", "revoke", victim_id], token_file=token_file)
        try:
            v_out, v_err = victim_proc.communicate(timeout=15)
        except subprocess.TimeoutExpired:
            victim_proc.kill()
            v_out, v_err = victim_proc.communicate()
        auth_seen = any(json.loads(line).get("auth") is True for line in v_out.splitlines() if line.strip())
        check("revoking token propagates auth event to SSE consumer", auth_seen, f"rc={victim_proc.returncode} out={v_out[:200]} err={v_err[:100]}")

        # Consumer close: killing a stream must not wedge the API or later consumers.
        closing = subprocess.Popen(
            [str(CTL), "admin", "--token-file", str(token_file), "--socket", str(ctx["config"].parent / "api.sock"),
             "stream", "events", "--max-events", "5", "--timeout-s", "20"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        time.sleep(0.6)
        closing.kill()
        closing.communicate()
        rc, out, err = cli(ctx, ["health"], token_file=token_file)
        check("API remains healthy after SSE consumer close", rc == 0 and json_last(out).get("status") == "ok", f"rc={rc} err={err[:80]}")

        # ---- 6. transport errors, timeout/no-duplicate, secrets -------------
        # closed loopback port -> real transport error; use a fresh unused port
        dead_port = free_port()
        dead = subprocess.run(
            [str(CTL), "admin", "--format", "json", "--token-file", str(token_file), "--url", f"http://127.0.0.1:{dead_port}", "health"],
            capture_output=True, text=True, timeout=20,
        )
        check("connection refused is a transport error (exit 9)", dead.returncode == 9 and "transport" in dead.stderr.lower(), f"rc={dead.returncode} err={dead.stderr[:120]}")

        # Real request timeout: 1 ms total against the real server. If the write
        # reaches the server it may create one token; it must never be retried
        # into duplicates. Accept either a timeout error or a single success.
        rc, out, err = cli(ctx, ["tokens", "create", "timeout_marker_adm07", "--role", "viewer"], token_file=token_file, extra_global=["--timeout-ms", "1"])
        time.sleep(0.5)
        rc_list, out_list, _ = cli(ctx, ["tokens", "list"], token_file=token_file)
        tokens = json_last(out_list)
        created_count = sum(1 for t in tokens if t["name"] == "timeout_marker_adm07")
        check("timeout on write does not duplicate a non-idempotent operation", rc in (0, 9) and created_count <= 1, f"rc={rc} count={created_count} err={err[:100]}")
        if rc == 9:
            check("timeout is reported as a transport error, not success", "timeout" in err.lower())
        else:
            check("1 ms request completed once (not retried)", created_count == 1)

        # Secrets in URL/logs/errors: check generated secrets and invalid markers
        # are absent from the CLI error stream and the server log.
        rc, out, err = cli(ctx, ["vhosts", "get", "does-not-exist.test"], token_file=token_file)
        check("unknown resource is 404", rc == 6, f"rc={rc}")
        check("token material never appears in CLI errors", viewer_secret not in err and operator_secret not in err and admin not in err)
        server_log = ctx["log"].read_text(errors="replace") if ctx["log"].exists() else ""
        check("secrets absent from server access log after SSE/errors", viewer_secret not in server_log and admin not in server_log and marker_secret not in server_log)
        rc, out, err = cli(ctx, ["webhooks", "list"], token_file=token_file)
        check("webhooks list works through typed client", rc == 0 and isinstance(json_last(out), list), f"rc={rc} err={err[:100]}")
        rc, out, err = cli(ctx, ["metrics"], token_file=token_file)
        check("metrics endpoint works through typed client", rc == 0 and "exyonq_" in out, f"rc={rc}")

        # Additional typed-client surfaces: backups lifecycle, certificate
        # inventory, upstream list, logs page, config get, token rotation and
        # vhost deletion.
        rc, out, err = cli(ctx, ["config", "get"], token_file=token_file)
        cfg_view = json_last(out)
        check("config get returns filtered runtime config with ETag", rc == 0 and cfg_view.get("config", {}).get("vhosts") and cfg_view.get("etag"), f"rc={rc} err={err[:100]}")
        rc, out, err = cli(ctx, ["backups", "list"], token_file=token_file)
        check("backups list through typed client", rc == 0 and isinstance(json_last(out), list), f"rc={rc} err={err[:100]}")
        rc, out, err = cli(ctx, ["backups", "create"], token_file=token_file)
        backup = json_last(out)
        backup_id = backup.get("id", "")
        check("backup create through typed client", rc == 0 and bool(backup_id), f"rc={rc} err={err[:100]}")
        rc, out, err = cli(ctx, ["backups", "verify", backup_id], token_file=token_file)
        check("backup verify through typed client", rc == 0 and json_last(out).get("valid") is True, f"rc={rc} err={err[:100]}")
        rc, out, err = cli(ctx, ["backups", "get", backup_id], token_file=token_file)
        check("backup get through typed client", rc == 0 and json_last(out).get("id") == backup_id, f"rc={rc} err={err[:100]}")
        rc, out, err = cli(ctx, ["backups", "delete", backup_id], token_file=token_file)
        check("backup delete through typed client", rc == 0 and json_last(out).get("deleted") is True, f"rc={rc} err={err[:100]}")
        rc, out, err = cli(ctx, ["certificates", "list"], token_file=token_file)
        check("certificates list through typed client", rc == 0 and isinstance(json_last(out), list), f"rc={rc} err={err[:100]}")
        rc, out, err = cli(ctx, ["upstreams", "list"], token_file=token_file)
        check("upstreams list through typed client", rc == 0 and isinstance(json_last(out), list), f"rc={rc} err={err[:100]}")
        rc, out, err = cli(ctx, ["logs", "--limit", "2"], token_file=token_file)
        page = json_last(out)
        check("access logs page through typed client", rc == 0 and "entries" in page and page.get("limit") == 2, f"rc={rc} err={err[:100]}")
        rc, out, err = cli(ctx, ["tokens", "rotate", viewer_id], token_file=token_file)
        rotated_secret = json_last(out).get("secret", "")
        rc_old, _, _ = cli(ctx, ["health"], token=viewer_secret)
        rc_new, _, _ = cli(ctx, ["health"], token=rotated_secret)
        check("token rotate returns new secret and invalidates old", rc == 0 and rc_old == 4 and rc_new == 0, f"rc={rc} old={rc_old} new={rc_new}")
        rc, out, err = cli(ctx, ["config", "revision"], token_file=token_file)
        delete_etag = json_last(out)["etag"]
        rc, out, err = cli(ctx, ["vhosts", "delete", probe_domain, "--if-match", delete_etag], token_file=token_file)
        check("vhost delete through typed client", rc == 0 and json_last(out).get("revision", 0) >= 1, f"rc={rc} err={err[:100]}")

        # ---- 7. reload/drain/shutdown through client ------------------------
        rc, out, err = cli(ctx, ["reload"], token_file=token_file)
        check("reload through Admin API succeeds", rc == 0 and json_last(out).get("action") == "reload", f"rc={rc} err={err[:100]}")
        rc, out, err = cli(ctx, ["drain"], token_file=token_file)
        check("drain through Admin API succeeds", rc == 0 and json_last(out).get("action") == "drain", f"rc={rc} err={err[:100]}")
        rc, out, err = cli(ctx, ["shutdown"], token_file=token_file)
        check("shutdown through Admin API succeeds", rc == 0 and json_last(out).get("action") == "shutdown", f"rc={rc} err={err[:100]}")
        try:
            proc.wait(15)
        except subprocess.TimeoutExpired:
            pass
        check("shutdown terminated the real server", proc.poll() is not None)
    finally:
        stop(proc, ctx)
        shutil.rmtree(root, ignore_errors=True)

    failed = [name for name, ok in CHECKS if not ok]
    print(f"ADM07_CLIENT_CTL_E2E={'PASS' if not failed else 'FAIL'} checks={len(CHECKS)} failed={len(failed)}")
    return 0 if not failed else 1


def http_get(port: int, path: str) -> tuple[int, bytes]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    conn.request("GET", path)
    response = conn.getresponse()
    body = response.read()
    conn.close()
    return response.status, body


if __name__ == "__main__":
    raise SystemExit(main())
