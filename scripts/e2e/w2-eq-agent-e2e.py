#!/usr/bin/env python3
"""W2-01: real eq-agent local base against an isolated ExyonQ process.

Starts the real `exyonq` binary with a private UDS Admin API, creates real
RBAC tokens through `exyonqctl`, and drives the real `eq-agent` binary over
that socket. No panel, mock, fake server or injectable transport is used.

Checks: authenticated read-only status/capabilities, rejected token (401),
authenticated token without read scope (403), missing socket, unsafe token
file permissions, server down and recovery, and watch state transitions
online -> offline -> online across a real server restart.
"""
from __future__ import annotations

import http.client
import json
import os
import queue
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BIN = Path(os.environ.get("EXYONQ_BIN", str(ROOT / "target/debug/exyonq")))
CTL = Path(os.environ.get("EXYONQCTL_BIN", str(ROOT / "target/debug/exyonqctl")))
AGENT = Path(os.environ.get("EQ_AGENT_BIN", str(ROOT / "target/debug/eq-agent")))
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
    (web / "index.html").write_text("w2-agent-ok\n")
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
            conn = http.client.HTTPConnection("localhost", timeout=1)
            try:
                conn.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                conn.sock.settimeout(1)
                conn.sock.connect(str(sock))
                conn.request("GET", "/api/v1/live", headers={"Host": "localhost"})
                if conn.getresponse().status == 200:
                    conn.close()
                    return
            except OSError:
                pass
            finally:
                conn.close()
        time.sleep(0.1)
    raise RuntimeError("admin UDS did not become ready")


def run(args: list[str], timeout: int = 30) -> tuple[int, str, str]:
    proc = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
    return proc.returncode, proc.stdout, proc.stderr


def ctl(sock: Path, token_file: Path, args: list[str]) -> tuple[int, str, str]:
    return run(
        [str(CTL), "admin", "--format", "json", "--token-file", str(token_file),
         "--socket", str(sock), *args]
    )


def write_token(path: Path, secret: str, mode: int = 0o600) -> None:
    path.write_text(secret + "\n")
    os.chmod(path, mode)


def write_token_atomic(path: Path, secret: str, mode: int = 0o600) -> None:
    temp = path.with_name(f"{path.name}.tmp-{os.getpid()}")
    temp.write_text(secret + "\n")
    os.chmod(temp, mode)
    os.replace(temp, path)


def create_token(sock: Path, admin_file: Path, name: str, role: str, scopes: str | None = None) -> tuple[str, str]:
    args = ["tokens", "create", name, "--role", role]
    if scopes:
        args += ["--scopes", scopes]
    rc, out, err = ctl(sock, admin_file, args)
    if rc != 0:
        raise RuntimeError(f"token create failed rc={rc}")
    data = json.loads(out)
    return data["secret"], data["token"]["id"]


def agent_json(sock: Path, token_file: Path, args: list[str], timeout: int = 30) -> tuple[int, dict, str, str]:
    rc, out, err = run(
        [str(AGENT), "--socket", str(sock), "--token-file", str(token_file),
         "--format", "json", *args],
        timeout=timeout,
    )
    try:
        data = json.loads(out)
    except json.JSONDecodeError as exc:
        raise ValueError(f"agent output is not JSON: {out[:200]!r}") from exc
    return rc, data, out, err


class EventReader:
    def __init__(self, proc: subprocess.Popen) -> None:
        self.proc = proc
        self.events: list[dict] = []
        self.queue: queue.Queue[str | None] = queue.Queue()
        self.thread = threading.Thread(target=self._read, daemon=True)
        self.thread.start()

    def _read(self) -> None:
        assert self.proc.stdout is not None
        for line in self.proc.stdout:
            self.queue.put(line)
        self.queue.put(None)

    def wait_state(self, state: str, timeout: float = 20.0) -> dict:
        deadline = time.time() + timeout
        while time.time() < deadline:
            for event in self.events:
                if event.get("state") == state:
                    return event
            remaining = deadline - time.time()
            if remaining <= 0:
                break
            try:
                line = self.queue.get(timeout=min(remaining, 0.5))
            except queue.Empty:
                continue
            if line is None:
                break
            parsed = json.loads(line)
            self.events.append(parsed)
        raise AssertionError(f"watch did not emit state={state}; saw {[e.get('state') for e in self.events]}")

    def wait_count(self, state: str, count: int, timeout: float = 20.0) -> list[dict]:
        deadline = time.time() + timeout
        while time.time() < deadline:
            seen = [event for event in self.events if event.get("state") == state]
            if len(seen) >= count:
                return seen
            remaining = deadline - time.time()
            try:
                line = self.queue.get(timeout=min(max(remaining, 0.01), 0.5))
            except queue.Empty:
                continue
            if line is None:
                break
            self.events.append(json.loads(line))
        raise AssertionError(
            f"watch did not emit {count} x state={state}; saw {[e.get('state') for e in self.events]}"
        )

    def finish(self, timeout: float = 10.0) -> tuple[int, str]:
        self.thread.join(timeout=timeout)
        while True:
            try:
                line = self.queue.get_nowait()
            except queue.Empty:
                break
            if line is None:
                break
            self.events.append(json.loads(line))
        assert self.proc.stderr is not None
        stderr = self.proc.stderr.read()
        rc = self.proc.wait(timeout=timeout)
        return rc, stderr


def main() -> int:
    if not (BIN.exists() and CTL.exists() and AGENT.exists()):
        print("W2_AGENT_E2E=BLOCKED missing binary")
        return 2
    root = Path(tempfile.mkdtemp(prefix="w2-agent-", dir="/tmp"))
    port = free_port()
    cfg = write_config(root, port)
    state = root / "state"
    sock = root / "api.sock"
    admin_file = state / "control-api-bootstrap-token"
    proc: subprocess.Popen | None = None
    watch_proc: subprocess.Popen | None = None
    try:
        proc = start(cfg)
        wait_ready(sock)
        admin = admin_file.read_text().strip() if admin_file.exists() else ""

        viewer_secret, viewer_id = create_token(sock, admin_file, "w2_viewer", "viewer")
        no_read_secret, _no_read_id = create_token(sock, admin_file, "w2_no_read", "viewer", "write")
        invalid_secret = "invalid-agent-token-not-issued"
        viewer_file = root / "viewer.token"
        no_read_file = root / "no-read.token"
        invalid_file = root / "invalid.token"
        open_file = root / "open.token"
        write_token(viewer_file, viewer_secret)
        write_token(no_read_file, no_read_secret)
        write_token(invalid_file, invalid_secret)
        write_token(open_file, viewer_secret, 0o644)
        secrets = [viewer_secret, no_read_secret, invalid_secret, admin]
        secrets = [secret for secret in secrets if secret]
        check("tokens created with RBAC roles", bool(viewer_secret) and bool(no_read_secret))

        # 1. Authenticated read-only status.
        rc, data, out, err = agent_json(sock, viewer_file, ["status"])
        server = data.get("server", {})
        caps = server.get("capabilities", {})
        check("status exit 0", rc == 0, f"rc={rc}")
        check("status authenticated online", data.get("ok") is True and data.get("state") == "online")
        check("status health decodes", server.get("health", {}).get("status") == "ok")
        check("status version decodes", bool(server.get("version", {}).get("build", {}).get("package_version")))
        check(
            "status capabilities decode",
            bool(caps.get("contract_version")) and bool(caps.get("features")),
        )
        check(
            "status reports agent identity",
            data.get("agent", {}).get("name") == "eq-agent"
            and bool(data.get("agent", {}).get("version")),
        )
        check("status token absent from output", all(secret not in out + err for secret in secrets))

        # 2. Capabilities-only read.
        rc, data, out, err = agent_json(sock, viewer_file, ["capabilities"])
        cap = data.get("capabilities", {})
        check("capabilities exit 0", rc == 0, f"rc={rc}")
        check(
            "capabilities reflect real build",
            data.get("ok") is True
            and bool(cap.get("contract_version"))
            and bool(cap.get("api_versions"))
            and bool(cap.get("features"))
            and bool(cap.get("build", {}).get("target")),
        )
        check("capabilities token absent from output", all(secret not in out + err for secret in secrets))

        # 3. Rejected token and valid token without read scope.
        rc, data, out, err = agent_json(sock, invalid_file, ["status"])
        check("invalid token exit 4", rc == 4, f"rc={rc}")
        check(
            "invalid token maps to 401 auth_rejected",
            data.get("ok") is False
            and data.get("state") == "auth_rejected"
            and data.get("error", {}).get("kind") == "unauthorized"
            and data.get("error", {}).get("http_status") == 401,
        )
        check("invalid token absent from output", all(secret not in out + err for secret in secrets))

        rc, data, out, err = agent_json(sock, no_read_file, ["status"])
        check("no-read token exit 4", rc == 4, f"rc={rc}")
        check(
            "no-read token maps to 403 auth_rejected",
            data.get("ok") is False
            and data.get("state") == "auth_rejected"
            and data.get("error", {}).get("kind") == "forbidden"
            and data.get("error", {}).get("http_status") == 403,
        )
        check("no-read token absent from output", all(secret not in out + err for secret in secrets))

        # 4. Missing socket and insecure token file.
        missing_sock = root / "missing.sock"
        rc, data, out, err = agent_json(missing_sock, viewer_file, ["status"])
        check("missing socket exit 3", rc == 3, f"rc={rc}")
        check(
            "missing socket maps to unavailable",
            data.get("ok") is False
            and data.get("state") == "unavailable"
            and data.get("error", {}).get("kind") in {"unavailable", "timeout"},
        )
        check("missing socket token absent", all(secret not in out + err for secret in secrets))

        rc, data, out, err = agent_json(sock, open_file, ["status"])
        check("insecure token mode exit 2", rc == 2, f"rc={rc}")
        check(
            "insecure token mode rejected before connect",
            data.get("ok") is False
            and data.get("state") == "error"
            and data.get("error", {}).get("kind") == "token_file",
        )
        check("insecure token absent from output", all(secret not in out + err for secret in secrets))

        # 5. Server down, then recovery with the same persisted state/token.
        stop(proc)
        proc = None
        rc, data, out, err = agent_json(sock, viewer_file, ["status"])
        check("server down exit 3", rc == 3, f"rc={rc}")
        check(
            "server down maps to unavailable",
            data.get("ok") is False
            and data.get("state") == "unavailable"
            and data.get("error", {}).get("kind") in {"unavailable", "timeout"},
        )
        check("server down token absent", all(secret not in out + err for secret in secrets))

        proc = start(cfg)
        wait_ready(sock)
        rc, data, out, err = agent_json(sock, viewer_file, ["status"])
        check("recovery status exit 0", rc == 0, f"rc={rc}")
        check("recovery authenticated online", data.get("ok") is True and data.get("state") == "online")
        check("recovery token absent", all(secret not in out + err for secret in secrets))

        # 6. Watch: real server stop/restart; online -> offline -> online.
        watch_proc = subprocess.Popen(
            [
                str(AGENT), "--socket", str(sock), "--token-file", str(viewer_file),
                "--format", "json", "watch",
                "--interval-ms", "100", "--backoff-base-ms", "100", "--backoff-max-ms", "400",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
        )
        reader = EventReader(watch_proc)
        first_online = reader.wait_state("online", timeout=15)
        check(
            "watch initial online has server snapshot",
            bool(first_online.get("server", {}).get("health", {}).get("status"))
            and bool(first_online.get("server", {}).get("capabilities", {}).get("contract_version")),
        )
        stop(proc)
        proc = None
        reader.wait_state("offline", timeout=15)
        check("watch sees server down as offline", True)
        proc = start(cfg)
        wait_ready(sock)
        reader.wait_count("online", 2, timeout=20)
        states = [event.get("state") for event in reader.events]
        second_online = [event for event in reader.events if event.get("state") == "online"][1]
        check("watch transitions online->offline->online", states[:3] == ["online", "offline", "online"], str(states))
        check(
            "watch recovered online includes fresh server snapshot",
            bool(second_online.get("server", {}).get("health", {}).get("status"))
            and bool(second_online.get("server", {}).get("capabilities", {}).get("contract_version")),
        )
        watch_proc.terminate()
        rc_watch, stderr_watch = reader.finish(timeout=10)
        check("watch exits 0 on SIGTERM", rc_watch == 0, f"rc={rc_watch}")
        watch_out = "\n".join(json.dumps(event) for event in reader.events)
        check("watch emits stopped on SIGTERM", any(e.get("state") == "stopped" for e in reader.events))
        check("watch token absent from output", all(secret not in watch_out + stderr_watch for secret in secrets))
        watch_proc = None

        # 7. Local watch continues after rotating the viewer token and replacing
        #    the token file atomically: the agent must re-read it each attempt.
        watch_proc = subprocess.Popen(
            [
                str(AGENT), "--socket", str(sock), "--token-file", str(viewer_file),
                "--format", "json", "watch", "--interval-ms", "1500",
                "--backoff-base-ms", "100", "--backoff-max-ms", "400",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
        )
        reader = EventReader(watch_proc)
        reader.wait_state("online", timeout=15)
        rc, out, err = ctl(sock, admin_file, ["tokens", "rotate", viewer_id])
        check("token rotate exit 0", rc == 0, f"rc={rc}")
        rotated = json.loads(out)["secret"] if rc == 0 else ""
        secrets.append(rotated)
        write_token_atomic(viewer_file, rotated)
        time.sleep(4.8)
        check("watch still running after token rotation", watch_proc.poll() is None)
        watch_proc.terminate()
        rc_rot, stderr_rot = reader.finish(timeout=10)
        states_rot = [event.get("state") for event in reader.events]
        check("rotated-token watch exits 0", rc_rot == 0, f"rc={rc_rot}")
        check(
            "rotated-token watch stayed online (no offline/auth exit)",
            states_rot == ["online", "stopped"],
            str(states_rot),
        )
        rot_out = "\n".join(json.dumps(event) for event in reader.events)
        check(
            "rotated token absent from output",
            all(secret not in rot_out + stderr_rot for secret in secrets),
        )
        watch_proc = None

    finally:
        if watch_proc is not None:
            stop(watch_proc)
        stop(proc)
        shutil.rmtree(root, ignore_errors=True)

    failed = sum(1 for _, ok in CHECKS if not ok)
    print(f"W2_AGENT_E2E={'PASS' if failed == 0 else 'FAIL'} checks={len(CHECKS)} failed={failed}")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
