#!/usr/bin/env python3
"""Real-binary regression for WAF defaults, scoped body exclusions and route quotas.

No mocks: every check starts the built ``exyonq`` binary with a temporary
configuration and talks HTTP/1.1 to its real listener.

Checks:
1. With no ``[waf]`` table the product defaults must be fail-closed: a
   SQLi/XSS query is 403. (The historical feed claimed monitor/log_and_allow.)
2. A body-only, phase-scoped exclusion on /wp-admin POST lets authored HTML
   through, while query XSS, body SQLi and unexcluded public bodies stay 403.
3. A [modules.ratelimit] login route returns 429 after its burst while the
   asset route is unaffected (nginx limit_req per-location equivalent).

Usage: python3 scripts/e2e/waf-defaults-route-quota-e2e.py [path-to-exyonq]
"""
from __future__ import annotations

import http.client
import os
import socket
import subprocess
import sys
import tempfile
import time
import urllib.parse

BIN = sys.argv[1] if len(sys.argv) > 1 else os.environ.get("EXYONQ_BIN", "target/debug/exyonq")
CHECKS: list[tuple[str, bool]] = []


def check(name: str, condition: bool, detail: str = "") -> None:
    CHECKS.append((name, condition))
    print(f"{'PASS' if condition else 'FAIL'} {name}" + (f" ({detail})" if detail else ""))


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Server:
    def __init__(self, config: str, port: int) -> None:
        fd, self.path = tempfile.mkstemp(suffix=".toml")
        os.write(fd, config.encode())
        os.close(fd)
        self.port = port
        self.proc = subprocess.Popen(
            [BIN, "serve", "-c", self.path],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )

    def wait(self) -> None:
        deadline = time.time() + 20
        while time.time() < deadline:
            try:
                self.request("/")
                return
            except OSError:
                if self.proc.poll() is not None:
                    raise RuntimeError(self.proc.stderr.read())
                time.sleep(0.1)
        raise RuntimeError("server did not become ready")

    def request(
        self,
        path: str,
        method: str = "GET",
        body: bytes | None = None,
        content_type: str = "application/x-www-form-urlencoded",
    ) -> int:
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        headers = {"Host": "waf.test", "User-Agent": "exyonq-e2e"}
        if content_type:
            headers["Content-Type"] = content_type
        conn.request(method, path, body=body, headers=headers)
        response = conn.getresponse()
        response.read()
        status = response.status
        conn.close()
        return status

    def stop(self) -> None:
        self.proc.terminate()
        try:
            self.proc.wait(5)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait(5)
        os.unlink(self.path)


def base_config(port: int, routes: str, server_routes: str) -> str:
    return f"""config_version = 2
[logging]
level = "warn"
[[server]]
listen = "127.0.0.1:{port}"
routes = [{server_routes}]
{routes}
"""


def check_defaults() -> None:
    port = free_port()
    config = base_config(
        port,
        """[[route]]
name = "site"
match = { path = "/" }
respond = { status = 200, body = "ok" }
""",
        '"site"',
    )
    server = Server(config, port)
    try:
        server.wait()
        check("default GET / is 200", server.request("/") == 200)
        check(
            "default query SQLi is blocked without [waf]",
            server.request("/?q=" + urllib.parse.quote("1' OR 1=1 UNION SELECT 1")) == 403,
        )
        check(
            "default query XSS is blocked without [waf]",
            server.request("/?q=" + urllib.parse.quote("<script>alert(1)</script>")) == 403,
        )
    finally:
        server.stop()


def check_scoped_exclusion() -> None:
    port = free_port()
    config = base_config(
        port,
        """[[route]]
name = "site"
match = { path = "/" }
respond = { status = 200, body = "ok" }
""",
        '"site"',
    ) + """[waf]
mode = "block"
on_inspection_limit = "block"
[[waf.exclusion]]
path_prefix = "/wp-admin"
method = "POST"
phases = ["request_body_chunk", "request_body_complete"]
fields = ["body"]
rule_ids = ["EXY-XSS-1001", "EXY-XSS-1002", "EXY-XSS-1003", "EXY-XSS-1004"]
"""
    server = Server(config, port)
    try:
        server.wait()
        body = urllib.parse.urlencode({"content": "<script>alert(1)</script>"}).encode()
        check(
            "body-only exclusion lets authored admin HTML through",
            server.request("/wp-admin/post.php", "POST", body) == 200,
        )
        check(
            "query XSS stays blocked on the excluded path",
            server.request(
                "/wp-admin/post.php?q=" + urllib.parse.quote("<script>alert(1)</script>")
            )
            == 403,
        )
        sqli = urllib.parse.urlencode({"content": "x' OR '1'='1"}).encode()
        check(
            "body SQLi stays blocked on the excluded path",
            server.request("/wp-admin/post.php", "POST", sqli) == 403,
        )
        check(
            "public comment body XSS is not excluded",
            server.request("/comments.php", "POST", body) == 403,
        )
    finally:
        server.stop()


def check_route_quota() -> None:
    port = free_port()
    config = base_config(
        port,
        """[modules.ratelimit]
enabled = true
zones = { login = { key = "ip", requests_per_second = 1, burst = 2 } }
routes = { login = "login" }
[[route]]
name = "login"
match = { path = "/wp-login.php", exact = true }
respond = { status = 200, body = "login" }
[[route]]
name = "assets"
match = { path = "/assets" }
respond = { status = 200, body = "asset" }
""",
        '"login", "assets"',
    )
    server = Server(config, port)
    try:
        server.wait()
        login = [server.request("/wp-login.php") for _ in range(10)]
        assets = [server.request("/assets/app.js") for _ in range(10)]
        check("login route eventually returns 429", login[-1] == 429, str(login))
        check("asset route is not charged to the login bucket", assets == [200] * 10)
    finally:
        server.stop()


def main() -> int:
    check_defaults()
    check_scoped_exclusion()
    check_route_quota()
    failed = [name for name, ok in CHECKS if not ok]
    print(
        f"WAF_DEFAULTS_ROUTE_QUOTA_E2E="
        f"{'PASS' if not failed else 'FAIL'} checks={len(CHECKS)} failed={len(failed)}"
    )
    return 0 if not failed else 1


if __name__ == "__main__":
    raise SystemExit(main())
