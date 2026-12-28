#!/usr/bin/env python3
"""FIX-03/FIX-04/FIX-05 evidence: WAF custom-rule honesty and real phases.

FIX-03 (BUG-03): custom `pattern` is a literal substring, not a regex. The
documentation says so and the real server proves it: a `block` rule with
pattern `a.c` blocks `/a.c` and does not block `/abc`. The `regex` operator is
real too.

FIX-04 (BUG-04): `connection` and the response phases are no longer dead
configuration. A `response_headers`/`status` rule is enforced on the real
response (missing static file: 404 -> WAF 403). A `connection` rule is enforced
at TCP admission (a matching loopback block drops the request). Phase/target
combinations that cannot be enforced are rejected by `exyonqctl config test`.

FIX-05 (BUG-05): `target = "country"` in a response phase is accepted when
GeoIP is configured and rejected with a clear error when it is not (there is no
country context then).

Prints `FIX03_FIX04_FIX05_WAF_CONFIG_E2E=PASS` only when every assertion held.
"""
import http.client
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import traceback

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
BIN = os.environ.get("EXYONQ_BIN", os.path.join(ROOT, "target/debug/exyonq"))
CTL = os.environ.get("EXYONQCTL_BIN", os.path.join(ROOT, "target/debug/exyonqctl"))
WORK = tempfile.mkdtemp(prefix="exyonq-fix03-")
WWW = os.path.join(WORK, "www")
CHECKS = []


def check(name, condition, detail=""):
    CHECKS.append((name, bool(condition)))
    print(f"{'PASS' if condition else 'FAIL'} {name} {detail}".rstrip())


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


def config_test(path):
    return subprocess.run(
        [CTL, "config", "test", path], capture_output=True, text=True, timeout=60
    )


def request(port, path):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    conn.request("GET", path, headers={"Host": "waf.test", "User-Agent": "fix03-e2e"})
    response = conn.getresponse()
    body = response.read()
    conn.close()
    return response.status, body


def write(path, text):
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(text)


def base(waf_body, extra=""):
    return f"""
config_version = 2

[logging.console]
enabled = true
stream = "stdout"

{waf_body}

{extra}

[[server]]
listen = "127.0.0.1:__PORT__"
routes = ["site"]

[[route]]
name = "site"
match = {{ path = "/" }}
root = "{WWW}"
"""


def minimal_waf(rules="", geoip=False):
    geoip_block = ""
    if geoip:
        geoip_block = f"""
[geoip]
enabled = true
database = "{os.path.join(ROOT, 'crates/exyonq-geoip/tests/fixtures/GeoIP2-Country-Test.mmdb')}"
"""
    return (
        geoip_block
        + """
[waf]
enabled = true
mode = "block"
engine = "native"

[[waf.ruleset]]
id = "fix03"
"""
        + rules
    )


def run_server(cfg, port, journey):
    env = dict(os.environ)
    env["EXYONQ_CONTROL_SOCKET"] = os.path.join(WORK, "ctl.sock")
    proc = subprocess.Popen(
        [BIN, "serve", "--config", cfg],
        cwd=ROOT,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        env=env,
    )
    try:
        check("listening", wait_tcp(port), f"port={port}")
        if wait_tcp(port):
            journey()
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()


def main():
    if not os.access(BIN, os.X_OK):
        print(f"FIX03_FIX04_FIX05_WAF_CONFIG_E2E=NOT_EXECUTED reason=missing_binary path={BIN}")
        return 3
    if not os.access(CTL, os.X_OK):
        print("FIX03_FIX04_FIX05_WAF_CONFIG_E2E=NOT_EXECUTED reason=missing_ctl")
        return 3
    os.makedirs(WWW, exist_ok=True)
    write(os.path.join(WWW, "abc"), "abc\n")
    write(os.path.join(WWW, "a.c"), "literal-a.c\n")
    write(os.path.join(WWW, "index.html"), "index\n")
    os.makedirs(os.path.join(WWW, "admin"), exist_ok=True)
    write(os.path.join(WWW, "admin", "x"), "admin-x\n")

    # ---- FIX-03: literal pattern is not a regex ----
    port = free_port()
    valid = os.path.join(WORK, "valid-literal.toml")
    write(
        valid,
        base(
            minimal_waf(
                """
[[waf.ruleset.rule]]
id = "EXY-CUSTOM"
pattern = "a.c"
target = "path"
action = "block"
phases = ["request_headers"]
"""
            )
        ).replace("__PORT__", str(port)),
    )
    result = config_test(valid)
    check(
        "literal_pattern_config_accepted",
        result.returncode == 0,
        (result.stderr or result.stdout).strip()[:200],
    )

    def literal_journey():
        status, _ = request(port, "/a.c")
        check("literal_dot_matches", status == 403, f"status={status}")
        status, body = request(port, "/abc")
        check(
            "literal_not_regex",
            status == 200 and body == b"abc\n",
            f"status={status} body={body[:60]!r}",
        )
        status, _ = request(port, "/admin/x")
        check("literal_other_path_200", status == 200, f"status={status}")

    run_server(valid, port, literal_journey)

    # ---- FIX-03: regex operator is real ----
    regex_port = free_port()
    regex_cfg = os.path.join(WORK, "regex.toml")
    write(
        regex_cfg,
        base(
            minimal_waf(
                """
[[waf.ruleset.rule]]
id = "EXY-REGEX"
pattern = "^/admin/[0-9]+$"
operator = "regex"
target = "path"
action = "block"
phases = ["request_headers"]
"""
            )
        ).replace("__PORT__", str(regex_port)),
    )

    def regex_journey():
        status, _ = request(regex_port, "/admin/42")
        check("regex_blocks_match", status == 403, f"status={status}")
        status, body = request(regex_port, "/admin/x")
        check(
            "regex_allows_non_match",
            status == 200 and body == b"admin-x\n",
            f"status={status} body={body[:60]!r}",
        )

    run_server(regex_cfg, regex_port, regex_journey)

    # ---- FIX-04: a response_headers/status rule is enforced on the real
    # response, before it is committed.
    resp_port = free_port()
    resp_cfg = os.path.join(WORK, "response-status.toml")
    write(
        resp_cfg,
        base(
            minimal_waf(
                """
[[waf.ruleset.rule]]
id = "EXY-RESPONSE-404"
pattern = "404"
target = "status"
action = "block"
phases = ["response_headers"]
"""
            )
        ).replace("__PORT__", str(resp_port)),
    )
    check(
        "response_phase_config_accepted",
        config_test(resp_cfg).returncode == 0,
        config_test(resp_cfg).stderr.strip()[:200],
    )

    def response_journey():
        status, body = request(resp_port, "/missing-file")
        check(
            "response_status_block_replaces_404",
            status == 403 and body == b"blocked by waf\n",
            f"status={status} body={body[:60]!r}",
        )
        status, body = request(resp_port, "/abc")
        check(
            "response_status_non_match_200",
            status == 200 and body == b"abc\n",
            f"status={status} body={body[:60]!r}",
        )

    run_server(resp_cfg, resp_port, response_journey)

    # ---- FIX-04: a connection rule is enforced at TCP admission. The rule only
    # matches 127.0.0.1/32, so the loopback client connection is dropped before
    # any HTTP request can be served.
    conn_port = free_port()
    conn_cfg = os.path.join(WORK, "connection-block.toml")
    write(
        conn_cfg,
        base(
            minimal_waf(
                """
[[waf.ruleset.rule]]
id = "EXY-CONN-BLOCK-LOOPBACK"
pattern = "127.0.0.1/32"
target = "client_ip"
operator = "ipmatch"
action = "block"
phases = ["connection"]
"""
            )
        ).replace("__PORT__", str(conn_port)),
    )
    check(
        "connection_phase_config_accepted",
        config_test(conn_cfg).returncode == 0,
        config_test(conn_cfg).stderr.strip()[:200],
    )
    env = dict(os.environ)
    env["EXYONQ_CONTROL_SOCKET"] = os.path.join(WORK, "ctl-conn.sock")
    proc = subprocess.Popen(
        [BIN, "serve", "--config", conn_cfg],
        cwd=ROOT,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        env=env,
    )
    try:
        check("connection_listening", wait_tcp(conn_port), f"port={conn_port}")
        if wait_tcp(conn_port):
            dropped = False
            detail = ""
            try:
                conn = http.client.HTTPConnection("127.0.0.1", conn_port, timeout=5)
                conn.request("GET", "/", headers={"Host": "waf.test"})
                response = conn.getresponse()
                detail = f"unexpected status={response.status}"
                conn.close()
            except (ConnectionError, OSError, http.client.HTTPException) as err:
                dropped = True
                detail = f"{type(err).__name__}: {err}"
            check("connection_block_drops_tcp", dropped, detail)
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()

    # ---- FIX-04/FIX-05: unenforceable combinations are rejected explicitly ----
    rejections = [
        (
            "response_body_in_headers_rejected",
            """
[[waf.ruleset.rule]]
id = "BODY-IN-HEADERS"
pattern = "secret"
target = "response_body"
action = "block"
phases = ["response_headers"]
""",
            ("cannot be enforced", "response_body"),
        ),
        (
            "connection_request_target_rejected",
            """
[[waf.ruleset.rule]]
id = "CONN-PATH"
pattern = "/x"
target = "path"
action = "block"
phases = ["connection"]
""",
            ("connection", "supports only"),
        ),
        (
            "connection_mixed_phases_rejected",
            """
[[waf.ruleset.rule]]
id = "CONN-MIXED"
pattern = "127.0.0.1/32"
target = "client_ip"
operator = "ipmatch"
action = "block"
phases = ["connection", "request_headers"]
""",
            ("cannot be combined",),
        ),
        (
            "country_response_without_geoip_rejected",
            """
[[waf.ruleset.rule]]
id = "COUNTRY-RESPONSE"
pattern = "US"
target = "country"
action = "block"
phases = ["response_headers"]
""",
            ("country", "geoip"),
        ),
    ]
    for label, rules, needles in rejections:
        path = os.path.join(WORK, f"{label}.toml")
        write(path, base(minimal_waf(rules)).replace("__PORT__", str(free_port())))
        result = config_test(path)
        text = (result.stdout + result.stderr).lower()
        check(
            label,
            result.returncode != 0 and all(needle in text for needle in needles),
            f"exit={result.returncode} text={text.strip()[-240:]}",
        )

    # ---- FIX-05: country in a response phase is accepted with GeoIP ----
    country_ok = os.path.join(WORK, "country-response-geoip.toml")
    write(
        country_ok,
        base(
            minimal_waf(
                """
[[waf.ruleset.rule]]
id = "COUNTRY-RESPONSE"
pattern = "US"
target = "country"
action = "block"
phases = ["response_headers"]
""",
                geoip=True,
            )
        ).replace("__PORT__", str(free_port())),
    )
    result = config_test(country_ok)
    check(
        "country_response_with_geoip_accepted",
        result.returncode == 0,
        (result.stderr or result.stdout).strip()[:200],
    )

    failed = [name for name, ok in CHECKS if not ok]
    if failed:
        print(f"FIX03_FIX04_FIX05_WAF_CONFIG_E2E=FAIL failed={','.join(failed)}")
        return 1
    print(f"FIX03_FIX04_FIX05_WAF_CONFIG_E2E=PASS checks={len(CHECKS)}")
    return 0


if __name__ == "__main__":
    try:
        code = main()
    except Exception:
        traceback.print_exc()
        print("FIX03_FIX04_FIX05_WAF_CONFIG_E2E=FAIL reason=unexpected_exception")
        code = 1
    finally:
        shutil.rmtree(WORK, ignore_errors=True)
    sys.exit(code)
