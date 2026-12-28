#!/usr/bin/env python3
"""FIX-02 (BUG-02) + FIX-05 evidence: per-ruleset `allow` exemptions and
per-request GeoIP context.

Real journey: the built `exyonq` binary serves real static files, a real
loopback HTTP upstream and a real PHP FastCGI runtime from this tree, with WAF
in block mode.

Scenario 1 — US+Windows block / US+Linux allow (tracked MMDB record
216.160.83.56): an `allow` before a `country:US` block in the same ruleset
lets US+Linux continue and blocks US+Windows.

Scenario 2 — cross-phase exemption: an `allow` in `request_headers` exempts the
same ruleset's later `request_body_chunk` block; another ruleset is not
exempted. A POST with body `EVILBODY` is 200 when the header allow matches and
403 when it does not.

Scenario 3 — per-request isolation: on one keepalive HTTP/1.1 connection and on
one multiplexed HTTP/2 connection, an `allow` matched on `/allowed` must not
exempt `/blocked` from the same ruleset for the next request/stream.

Scenario 4 — FIX-05: response-phase `country` rules see the country resolved at
the request phase, on the static, proxy and FastCGI paths. US → 403 (real
response committed as a block), GB → 200 (country miss), no GeoIP record →
200 with an explicit `EXY-GEOIP-CONTEXT-001` evidence log (never silent).

Prints `FIX02_WAF_ALLOW_E2E=PASS` only when every executed assertion held.
"""
import http.client
import h2.config
import h2.connection
import h2.events
import os
import shutil
import socket
import socketserver
import subprocess
import sys
import tempfile
import threading
import time
import traceback

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
BIN = os.environ.get("EXYONQ_BIN", os.path.join(ROOT, "target/debug/exyonq"))
PHP_CGI = os.environ.get("PHP_CGI", shutil.which("php-cgi") or "")
MMDB = os.path.join(ROOT, "crates/exyonq-geoip/tests/fixtures/GeoIP2-Country-Test.mmdb")
US_IP = "216.160.83.56"
GB_IP = "81.2.69.160"
WORK = tempfile.mkdtemp(prefix="exyonq-fix02-")
WWW = os.path.join(WORK, "www")
CHECKS = []
SKIPPED = []


def check(name, condition, detail=""):
    CHECKS.append((name, bool(condition)))
    print(f"{'PASS' if condition else 'FAIL'} {name} {detail}".rstrip())


def skip(name, reason):
    SKIPPED.append((name, reason))
    print(f"SKIP {name} reason={reason}")


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def wait_tcp(port, timeout=10.0):
    end = time.time() + timeout
    while time.time() < end:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return True
        except OSError:
            time.sleep(0.05)
    return False


class UpstreamHandler(socketserver.BaseRequestHandler):
    def handle(self):
        data = b""
        while b"\r\n\r\n" not in data:
            chunk = self.request.recv(65536)
            if not chunk:
                return
            data += chunk
        head, rest = data.split(b"\r\n\r\n", 1)
        length = 0
        for line in head.split(b"\r\n")[1:]:
            if line.lower().startswith(b"content-length:"):
                try:
                    length = int(line.split(b":", 1)[1])
                except ValueError:
                    length = 0
        while len(rest) < length:
            rest += self.request.recv(65536)
        body = b"upstream-ok\n"
        self.request.sendall(
            b"HTTP/1.1 200 OK\r\ncontent-length: "
            + str(len(body)).encode()
            + b"\r\nx-e2e-header: block-me\r\nconnection: close\r\n\r\n"
            + body
        )


class UpstreamServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


def start_upstream():
    port = free_port()
    server = UpstreamServer(("127.0.0.1", port), UpstreamHandler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, port


def request(port, path, method="GET", headers=None, body=None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=8)
    conn.request(method, path, body=body, headers=headers or {"Host": "waf.test"})
    response = conn.getresponse()
    data = response.read()
    result = (response.status, {k.lower(): v for k, v in response.getheaders()}, data)
    conn.close()
    return result


def keepalive_requests(port, paths):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=8)
    out = []
    try:
        for path in paths:
            conn.request("GET", path, headers={"Host": "waf.test"})
            response = conn.getresponse()
            out.append((response.status, response.read()))
    finally:
        conn.close()
    return out


def h2_requests(port, paths):
    """Sequential requests on ONE h2c connection (multiplexed transport)."""
    sock = socket.create_connection(("127.0.0.1", port), timeout=8)
    conn = h2.connection.H2Connection(config=h2.config.H2Configuration(client_side=True))
    conn.initiate_connection()
    sock.sendall(conn.data_to_send())
    statuses = []
    try:
        for index, path in enumerate(paths):
            stream_id = 2 * index + 1
            conn.send_headers(
                stream_id,
                [
                    (":method", "GET"),
                    (":scheme", "http"),
                    (":authority", "waf.test"),
                    (":path", path),
                ],
                end_stream=True,
            )
            sock.sendall(conn.data_to_send())
            status = None
            ended = False
            deadline = time.time() + 8
            while not ended and time.time() < deadline:
                data = sock.recv(65536)
                if not data:
                    break
                for event in conn.receive_data(data):
                    if isinstance(event, h2.events.ResponseReceived):
                        for name, value in event.headers:
                            if name == b":status":
                                status = int(value)
                    if (
                        isinstance(event, h2.events.StreamEnded)
                        and event.stream_id == stream_id
                    ):
                        ended = True
                sock.sendall(conn.data_to_send())
            statuses.append(status)
    finally:
        sock.close()
    return statuses


def base_config(waf_rules, routes_extra="", routes_list='"site"'):
    return f"""
config_version = 2

[logging.console]
enabled = true
stream = "stdout"

[geoip]
enabled = true
database = "{MMDB}"

[modules.real_ip]
enabled = true
trusted = ["127.0.0.1/32"]
header = "x-forwarded-for"

[waf]
enabled = true
mode = "block"
engine = "native"

[[waf.ruleset]]
id = "geo-policy"

{waf_rules}

[[server]]
listen = "127.0.0.1:__PORT__"
routes = [{routes_list}]

[[route]]
name = "site"
match = {{ path = "/" }}
root = "{WWW}"

[[route]]
name = "api"
match = {{ path = "/api" }}
upstream = "origin"

[[upstream]]
name = "origin"
target = "http://127.0.0.1:__UPSTREAM__"

{routes_extra}
"""


class ServerProcess:
    counter = 0

    def __init__(self, cfg, log_path):
        self.cfg = cfg
        self.log_path = log_path
        self.proc = None

    def __enter__(self):
        env = dict(os.environ)
        ServerProcess.counter += 1
        env["EXYONQ_CONTROL_SOCKET"] = os.path.join(
            WORK, f"ctl-{ServerProcess.counter}.sock"
        )
        self.log = open(self.log_path, "w", encoding="utf-8")
        self.proc = subprocess.Popen(
            [BIN, "serve", "--config", self.cfg],
            cwd=ROOT,
            stdout=self.log,
            stderr=subprocess.STDOUT,
            env=env,
        )
        return self

    def __exit__(self, *exc):
        if self.proc is not None and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
        if self.proc is not None and self.proc.returncode not in (0, -15, None):
            print(f"server exit={self.proc.returncode} cfg={self.cfg}")
        self.log.close()
        return False


def write_json(path, text):
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(text)


def run_scenario(name, cfg_text, body):
    port = free_port()
    cfg = os.path.join(WORK, f"{name}.toml")
    write_json(
        cfg,
        cfg_text.replace("__PORT__", str(port)).replace("__UPSTREAM__", str(UPSTREAM_PORT)),
    )
    validation = subprocess.run(
        [BIN, "validate", "--config", cfg], cwd=ROOT, capture_output=True, text=True
    )
    check(f"{name}_config_valid", validation.returncode == 0, validation.stderr.strip()[:200])
    if validation.returncode != 0:
        return
    log_path = os.path.join(WORK, f"{name}.log")
    with ServerProcess(cfg, log_path) as server:
        listening = wait_tcp(port)
        if not listening:
            time.sleep(0.2)
            tail = open(log_path, "r", encoding="utf-8", errors="replace").read()[-1500:]
            print(f"--- {name} server log tail ---\n{tail}")
        check(f"{name}_listening", listening, f"port={port}")
        if not listening:
            return
        body(port, log_path)


UPSTREAM = None
UPSTREAM_PORT = 0


def main():
    global UPSTREAM, UPSTREAM_PORT
    if not os.access(BIN, os.X_OK):
        print(f"FIX02_WAF_ALLOW_E2E=NOT_EXECUTED reason=missing_binary path={BIN}")
        return 3
    if not os.path.isfile(MMDB):
        print("FIX02_WAF_ALLOW_E2E=NOT_EXECUTED reason=missing_mmdb_fixture")
        return 3
    os.makedirs(WWW, exist_ok=True)
    write_json(os.path.join(WWW, "index.html"), "fix02-allow\n")
    write_json(os.path.join(WWW, "allowed.html"), "allowed\n")
    write_json(os.path.join(WWW, "blocked.html"), "blocked\n")
    os.makedirs(os.path.join(WWW, "cgi"), exist_ok=True)
    write_json(
        os.path.join(WWW, "cgi", "hello.php"),
        '<?php header("Content-Type: text/plain"); echo "fcgi-ok\\n"; ?>',
    )
    UPSTREAM = start_upstream()[0]
    UPSTREAM_PORT = UPSTREAM.server_address[1]
    UPSTREAM_SERVER = UPSTREAM

    # ---- Scenario 1: US+Windows / US+Linux (the original acceptance case) ----
    scenario1_rules = '''
[[waf.ruleset.rule]]
id = "EXY-ALLOW-US-LINUX"
enabled = true
pattern = "Linux"
target = "header:user-agent"
action = "allow"
phases = ["request_headers"]

[[waf.ruleset.rule]]
id = "EXY-BLOCK-US"
enabled = true
pattern = "US"
target = "country"
action = "block"
phases = ["request_headers"]
'''

    def scenario1(port, log_path):
        linux = {"Host": "waf.test", "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) fix02"}
        linux["X-Forwarded-For"] = US_IP
        status, _headers, body = request(port, "/", headers=linux)
        check("us_linux_200", status == 200, f"status={status}")
        check("us_linux_body", body == b"fix02-allow\n", repr(body[:80]))

        windows = {
            "Host": "waf.test",
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) fix02",
            "X-Forwarded-For": US_IP,
        }
        status, _headers, body = request(port, "/", headers=windows)
        check("us_windows_403", status == 403, f"status={status}")
        check(
            "us_windows_blocked_body",
            status == 403 and body == b"blocked by waf\n",
            f"status={status} body={body[:80]!r}",
        )

        no_country = {
            "Host": "waf.test",
            "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) fix02",
        }
        status, _headers, _body = request(port, "/", headers=no_country)
        check("loopback_linux_200", status == 200, f"status={status}")

    run_scenario("fix02-geo", base_config(scenario1_rules), scenario1)

    # ---- Scenario 2: cross-phase exemption (header allow -> body block) ----
    scenario2_rules = '''
[[waf.ruleset.rule]]
id = "EXY-ALLOW-CROSSPHASE"
enabled = true
pattern = "CrossPhaseUA"
target = "header:user-agent"
action = "allow"
phases = ["request_headers"]

[[waf.ruleset.rule]]
id = "EXY-BLOCK-BODY"
enabled = true
pattern = "EVILBODY"
target = "body"
action = "block"
phases = ["request_body_chunk"]
'''

    def scenario2(port, log_path):
        allowed = {
            "Host": "waf.test",
            "User-Agent": "CrossPhaseUA/1.0",
            "Content-Type": "application/octet-stream",
        }
        status, _headers, body = request(
            port, "/api/upload", method="POST", headers=allowed, body=b"xxEVILBODYyy"
        )
        check(
            "crossphase_header_allow_exempts_body_block",
            status == 200 and body == b"upstream-ok\n",
            f"status={status} body={body[:60]!r}",
        )

        blocked = {
            "Host": "waf.test",
            "User-Agent": "OtherUA/1.0",
            "Content-Type": "application/octet-stream",
        }
        status, _headers, _body = request(
            port, "/api/upload", method="POST", headers=blocked, body=b"xxEVILBODYyy"
        )
        check(
            "no_allow_body_block_403",
            status == 403,
            f"status={status}",
        )

        allowed_clean = dict(allowed)
        status, _headers, _body = request(
            port, "/api/upload", method="POST", headers=allowed_clean, body=b"clean-body"
        )
        check("allow_clean_body_200", status == 200, f"status={status}")

    run_scenario("fix02-crossphase", base_config(scenario2_rules), scenario2)

    # ---- Scenario 3: per-request isolation on keepalive and HTTP/2 ----
    scenario3_rules = '''
[[waf.ruleset.rule]]
id = "EXY-ALLOW-ALLOWED-PATH"
enabled = true
pattern = "/allowed"
target = "path"
action = "allow"
phases = ["request_headers"]

[[waf.ruleset.rule]]
id = "EXY-BLOCK-BLOCKED-PATH"
enabled = true
pattern = "/blocked"
target = "path"
action = "block"
phases = ["request_headers"]
'''

    def scenario3(port, log_path):
        results = keepalive_requests(port, ["/allowed.html", "/blocked.html"])
        check(
            "keepalive_first_allowed_200",
            results[0][0] == 200 and results[0][1] == b"allowed\n",
            repr(results[0]),
        )
        check(
            "keepalive_second_blocked_403",
            results[1][0] == 403,
            f"second status={results[1][0]} (a leaked exemption would answer 200)",
        )

        h2 = h2_requests(port, ["/allowed.html", "/blocked.html"])
        check("http2_first_allowed_200", h2[0] == 200, f"statuses={h2}")
        check(
            "http2_second_blocked_403",
            h2[1] == 403,
            f"statuses={h2} (a leaked exemption would answer 200)",
        )

    run_scenario("fix02-isolation", base_config(scenario3_rules), scenario3)

    # ---- Scenario 5: response_headers and response_body phases both run on a
    # buffered small response; the header phase is evaluated before the body.
    scenario5_rules = '''
[[waf.ruleset.rule]]
id = "EXY-RESP-HEADER"
enabled = true
pattern = "block-me"
target = "response_header:x-e2e-header"
action = "block"
phases = ["response_headers"]

[[waf.ruleset.rule]]
id = "EXY-RESP-BODY"
enabled = true
pattern = "upstream-ok"
target = "response_body"
action = "block"
phases = ["response_body_chunk"]
'''
    scenario5b_rules = '''
[[waf.ruleset.rule]]
id = "EXY-RESP-BODY"
enabled = true
pattern = "upstream-ok"
target = "response_body"
action = "block"
phases = ["response_body_chunk"]
'''

    def scenario5(port, log_path):
        status, headers, _body = request(port, "/api/ok")
        check("response_body_buffered_block_403", status == 403, f"status={status}")
        check(
            "response_header_phase_runs_before_body",
            headers.get("x-waf-rule") == "EXY-RESP-HEADER",
            f"x-waf-rule={headers.get('x-waf-rule')!r} (body phase must not mask the header phase)",
        )
        status, _h, body = request(port, "/")
        check(
            "response_body_non_match_200",
            status == 200 and body == b"fix02-allow\n",
            f"status={status} body={body[:50]!r}",
        )

    run_scenario(
        "fix02-response-body", base_config(scenario5_rules), scenario5
    )

    def scenario5b(port, log_path):
        status, headers, _body = request(port, "/api/ok")
        check("response_body_only_block_403", status == 403, f"status={status}")
        check(
            "response_body_only_rule_evidence",
            headers.get("x-waf-rule") == "EXY-RESP-BODY",
            f"x-waf-rule={headers.get('x-waf-rule')!r}",
        )

    run_scenario(
        "fix02-response-body-only", base_config(scenario5b_rules), scenario5b
    )

    # ---- Scenario 4: FIX-05 response-phase country on static/proxy/FastCGI ----
    scenario4_rules = '''
[[waf.ruleset.rule]]
id = "EXY-BLOCK-US-RESPONSE"
enabled = true
pattern = "US"
target = "country"
action = "block"
phases = ["response_headers"]
'''
    fcgi_extra = ""
    fcgi_route = ""
    php = None
    if PHP_CGI and os.access(PHP_CGI, os.X_OK):
        fcgi_port = free_port()
        fcgi_extra = f'''
[[fcgi_pool]]
name = "php"
address = "127.0.0.1:{fcgi_port}"
transport = "tcp"
document_root = "{WWW}"
max_concurrency = 4
script_extensions = [".php"]
'''
        fcgi_route = '''
[[route]]
name = "cgi"
match = { path = "/cgi" }
fastcgi = "php"
'''
        php = subprocess.Popen(
            [PHP_CGI, "-b", f"127.0.0.1:{fcgi_port}"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            env={**os.environ, "PHP_FCGI_CHILDREN": "1", "PHP_FCGI_MAX_REQUESTS": "0"},
        )

    def scenario4(port, log_path):
        us = {"Host": "waf.test", "X-Forwarded-For": US_IP}
        gb = {"Host": "waf.test", "X-Forwarded-For": GB_IP}
        plain = {"Host": "waf.test"}

        status, _h, _b = request(port, "/", headers=us)
        check("response_country_static_us_403", status == 403, f"status={status}")
        status, _h, _b = request(port, "/api/ok", headers=us)
        check("response_country_proxy_us_403", status == 403, f"status={status}")
        if php is not None:
            status, _h, _b = request(port, "/cgi/hello.php", headers=us)
            check("response_country_fcgi_us_403", status == 403, f"status={status}")
        else:
            skip("response_country_fcgi_us_403", "php-cgi_not_installed")

        status, _h, body = request(port, "/", headers=gb)
        check(
            "response_country_static_gb_200",
            status == 200 and body == b"fix02-allow\n",
            f"status={status} body={body[:40]!r}",
        )

        status, _h, _b = request(port, "/", headers=plain)
        check(
            "response_country_absent_context_200",
            status == 200,
            f"status={status} (no record must be an explicit Log, not a block)",
        )
        time.sleep(0.3)
        log_text = open(log_path, "r", encoding="utf-8", errors="replace").read()
        check(
            "response_country_absent_context_evidence",
            "EXY-GEOIP-CONTEXT-001" in log_text,
            "absent GeoIP context must be visible in the WAF log",
        )

    try:
        run_scenario(
            "fix02-response-country",
            base_config(
                scenario4_rules,
                routes_extra=fcgi_extra + fcgi_route,
                routes_list=(
                    '"site", "api", "cgi"' if php is not None else '"site", "api"'
                ),
            ),
            scenario4,
        )
    finally:
        if php is not None:
            php.terminate()
            try:
                php.wait(timeout=5)
            except subprocess.TimeoutExpired:
                php.kill()
        UPSTREAM_SERVER.shutdown()

    failed = [name for name, ok in CHECKS if not ok]
    if failed:
        print(f"FIX02_WAF_ALLOW_E2E=FAIL failed={','.join(failed)}")
        return 1
    summary = f"checks={len(CHECKS)}"
    if SKIPPED:
        summary += " skipped=" + ",".join(f"{name}:{reason}" for name, reason in SKIPPED)
    print(f"FIX02_WAF_ALLOW_E2E=PASS {summary}")
    return 0


if __name__ == "__main__":
    try:
        code = main()
    except Exception:
        traceback.print_exc()
        print("FIX02_WAF_ALLOW_E2E=FAIL reason=unexpected_exception")
        code = 1
    finally:
        shutil.rmtree(WORK, ignore_errors=True)
    sys.exit(code)
