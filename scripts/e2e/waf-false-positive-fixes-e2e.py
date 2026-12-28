#!/usr/bin/env python3
"""WAF false-positive fixes: IP/CIDR exclusions and body path signatures.

WAF-10 (Googlebot geo-block exception): a country rule (id 9100) blocks GB and
SE, but a scoped `[[waf.exclusion]] client_ips=["81.2.69.160/32"]` exemption
must allow only that verified-crawler address; another blocked country and a
non-matching CIDR stay blocked.

WAF-11 (Rybbit `.htaccess` body false positive): a POST body containing
`.htaccess`, `.env` or `id_rsa` text (analytics `page_title` or article body)
must reach the upstream; `GET /.env`, query `/etc/passwd`, body traversal,
command injection and SQL injection stay blocked.

Real binary + real local HTTP upstream + the public GeoIP test MMDB. Prints
WAF_FALSE_POSITIVE_FIXES_E2E=PASS checks=N only when every assertion held.
"""
import hashlib
import http.client
import http.server
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
import traceback

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
BIN = os.environ.get("EXYONQ_BIN", os.path.join(ROOT, "target/debug/exyonq"))
GEOIP_DB = os.path.join(
    ROOT, "crates/exyonq-geoip/tests/fixtures/GeoIP2-Country-Test.mmdb"
)
WORK = tempfile.mkdtemp(prefix="exyonq-waf-fp-")
WWW = os.path.join(WORK, "www")
CHECKS = []


def check(name, condition, detail=""):
    CHECKS.append((name, bool(condition)))
    print(f"{'PASS' if condition else 'FAIL'} {name} {detail}".rstrip())


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def free_port6():
    with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as sock:
        sock.bind(("::1", 0))
        return sock.getsockname()[1]


def wait_tcp(port, timeout=20.0, host="127.0.0.1"):
    end = time.time() + timeout
    while time.time() < end:
        try:
            with socket.create_connection((host, port), timeout=0.2):
                return True
        except OSError:
            time.sleep(0.05)
    return False


def write_config(name, text):
    path = os.path.join(WORK, name + ".toml")
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(text)
    return path


def validate(config_path):
    return subprocess.run(
        [BIN, "validate", "--config", config_path],
        cwd=ROOT,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        timeout=20,
    )


def start(config_path):
    env = dict(os.environ)
    env["EXYONQ_CONTROL_SOCKET"] = os.path.join(WORK, f"ctl-{time.time_ns()}.sock")
    return subprocess.Popen(
        [BIN, "serve", "--config", config_path],
        cwd=ROOT,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        env=env,
    )


def stop(proc):
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()


def request(port, method, path, body=None, content_type=None, forwarded=None, host="127.0.0.1"):
    conn = http.client.HTTPConnection(host, port, timeout=8)
    headers = {"Host": "fp.test"}
    if forwarded:
        headers["X-Forwarded-For"] = forwarded
    if content_type:
        headers["Content-Type"] = content_type
    if isinstance(body, str):
        body = body.encode("utf-8")
    conn.request(method, path, body=body, headers=headers)
    response = conn.getresponse()
    payload = response.read()
    status = response.status
    conn.close()
    return status, payload


class Upstream(http.server.BaseHTTPRequestHandler):
    def _reply(self):
        length = int(self.headers.get("content-length", "0"))
        received = self.rfile.read(length) if length else b""
        body = json.dumps(
            {"sha256": hashlib.sha256(received).hexdigest(), "length": len(received)}
        ).encode()
        self.send_response(200)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):  # noqa: N802 (stdlib handler API)
        self._reply()

    def do_POST(self):  # noqa: N802
        self._reply()

    def log_message(self, *_args):
        pass


def geo_config(port, exclusion, extra_rules="", waf_ip=""):
    return f"""
config_version = 2

[logging.console]
enabled = true
stream = "stdout"

[geoip]
enabled = true
database = "{GEOIP_DB}"
reload_interval = "30s"
on_missing_db = "fail_closed"

[modules.real_ip]
enabled = true
trusted = ["127.0.0.1/32"]
header = "x-forwarded-for"

[waf]
enabled = true
mode = "block"
engine = "native"

{waf_ip}

[[waf.ruleset]]
id = "geo"

[[waf.ruleset.rule]]
id = "9100"
enabled = true
pattern = "GB|SE"
target = "country"
operator = "contains"
action = "block"
phases = ["request_headers"]

{extra_rules}

{exclusion}

[[server]]
listen = "127.0.0.1:{port}"
routes = ["site"]

[[route]]
name = "site"
match = {{ path = "/" }}
root = "{WWW}"
"""


def run_geo_case(name, exclusion, cases, expect_valid=True, extra_rules="", waf_ip=""):
    port = free_port()
    path = write_config(name, geo_config(port, exclusion, extra_rules=extra_rules, waf_ip=waf_ip))
    result = validate(path)
    if not expect_valid:
        check(name + "_invalid_config_rejected", result.returncode != 0 and "client_ips" in result.stdout,
              f"rc={result.returncode} out={result.stdout[-160:]!r}")
        return
    check(name + "_config_valid", result.returncode == 0, result.stdout[-200:])
    if result.returncode != 0:
        return
    proc = start(path)
    try:
        ready = wait_tcp(port)
        check(name + "_listening", ready, f"port={port}")
        if not ready:
            return
        for case in cases:
            if len(case) == 3:
                label, forwarded, expected = case
                method, req_path = "GET", "/"
            else:
                label, method, req_path, forwarded, expected = case
            status, body = request(port, method, req_path, forwarded=forwarded)
            check(
                f"{name}_{label}",
                status == expected,
                f"status={status} expected={expected} body={body[:60]!r}",
            )
    finally:
        stop(proc)


def body_config(port, upstream_port):
    return f"""
config_version = 2

[logging.console]
enabled = true
stream = "stdout"

[waf]
enabled = true
mode = "block"
engine = "native"

[[server]]
listen = "127.0.0.1:{port}"
routes = ["site"]

[[route]]
name = "site"
match = {{ path = "/" }}
upstream = "backend"

[[upstream]]
name = "backend"
target = "http://127.0.0.1:{upstream_port}"
timeout_ms = 5000
"""


def client_ip_config(port, listen, rule_pattern, exclusion, extra_rules="", waf_ip=""):
    listen_addr = f"[{listen}]:{port}" if ":" in listen else f"{listen}:{port}"
    return f"""
config_version = 2

[logging.console]
enabled = true
stream = "stdout"

[waf]
enabled = true
mode = "block"
engine = "native"

{waf_ip}

[[waf.ruleset]]
id = "client"

[[waf.ruleset.rule]]
id = "9200"
enabled = true
pattern = "{rule_pattern}"
target = "client_ip"
operator = "ipmatch"
action = "block"
phases = ["request_headers"]

{extra_rules}

{exclusion}

[[server]]
listen = "{listen_addr}"
routes = ["site"]

[[route]]
name = "site"
match = {{ path = "/" }}
root = "{WWW}"
"""


def run_client_case(name, listen_host, rule_pattern, exclusion, cases, expect_valid=True, extra_rules="", waf_ip="", connect_host=None):
    connect_host = connect_host or listen_host
    port = free_port6() if ":" in listen_host else free_port()
    path = write_config(name, client_ip_config(port, listen_host, rule_pattern, exclusion, extra_rules=extra_rules, waf_ip=waf_ip))
    result = validate(path)
    if not expect_valid:
        check(name + "_invalid_config_rejected", result.returncode != 0 and "client_ips" in result.stdout,
              f"rc={result.returncode} out={result.stdout[-160:]!r}")
        return
    check(name + "_config_valid", result.returncode == 0, result.stdout[-200:])
    if result.returncode != 0:
        return
    proc = start(path)
    try:
        ready = wait_tcp(port, host=connect_host)
        check(name + "_listening", ready, f"listen={listen_host}:{port} connect={connect_host}")
        if not ready:
            return
        for label, expected in cases:
            status, body = request(port, "GET", "/", host=connect_host)
            check(
                f"{name}_{label}",
                status == expected,
                f"status={status} expected={expected} body={body[:60]!r}",
            )
    finally:
        stop(proc)


def find_nginx():
    for candidate in ("/opt/homebrew/bin/nginx", "/usr/local/bin/nginx", "/usr/sbin/nginx", "/usr/local/sbin/nginx"):
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
    found = shutil.which("nginx")
    return found


def run_nginx_proxy_case(name, exclusion, expected):
    nginx = find_nginx()
    if not nginx:
        check(name + "_nginx_available", False, "nginx not found; proxy topology NOT EXECUTED")
        return
    check(name + "_nginx_available", True, nginx)
    port = free_port()
    proxy_port = free_port()
    cfg = geo_config(port, exclusion)
    cfg_path = write_config(name, cfg)
    result = validate(cfg_path)
    check(name + "_config_valid", result.returncode == 0, result.stdout[-200:])
    if result.returncode != 0:
        return
    nginx_dir = os.path.join(WORK, name + "-nginx")
    os.makedirs(os.path.join(nginx_dir, "tmp"), exist_ok=True)
    nginx_conf = os.path.join(nginx_dir, "nginx.conf")
    with open(nginx_conf, "w", encoding="utf-8") as handle:
        handle.write(f"""
daemon off;
pid {nginx_dir}/nginx.pid;
error_log {nginx_dir}/nginx.err notice;
events {{}}
http {{
    access_log off;
    client_body_temp_path {nginx_dir}/tmp/body;
    proxy_temp_path {nginx_dir}/tmp/proxy;
    fastcgi_temp_path {nginx_dir}/tmp/fcgi;
    uwsgi_temp_path {nginx_dir}/tmp/uwsgi;
    scgi_temp_path {nginx_dir}/tmp/scgi;
    server {{
        listen 127.0.0.1:{proxy_port};
        location / {{
            proxy_http_version 1.1;
            proxy_set_header Host "fp.test";
            proxy_set_header X-Forwarded-For "81.2.69.160";
            proxy_pass http://127.0.0.1:{port};
        }}
    }}
}}
""")
    proc = start(cfg_path)
    nginx_proc = None
    try:
        ready = wait_tcp(port)
        check(name + "_exyonq_listening", ready, f"port={port}")
        if not ready:
            return
        nginx_proc = subprocess.Popen([nginx, "-p", nginx_dir, "-c", nginx_conf], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        proxy_ready = wait_tcp(proxy_port)
        check(name + "_nginx_proxy_listening", proxy_ready, f"port={proxy_port}")
        if not proxy_ready:
            return
        status, body = request(proxy_port, "GET", "/")
        check(name + "_via_real_proxy", status == expected, f"status={status} expected={expected} body={body[:60]!r}")
    finally:
        if nginx_proc is not None and nginx_proc.poll() is None:
            nginx_proc.terminate()
            try:
                nginx_proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                nginx_proc.kill()
        stop(proc)


def main():
    if not os.access(BIN, os.X_OK):
        print(f"WAF_FALSE_POSITIVE_FIXES_E2E=NOT_EXECUTED reason=missing_binary path={BIN}")
        return 3
    if not os.path.isfile(GEOIP_DB):
        print(f"WAF_FALSE_POSITIVE_FIXES_E2E=NOT_EXECUTED reason=missing_geoip_fixture path={GEOIP_DB}")
        return 3
    os.makedirs(WWW, exist_ok=True)
    with open(os.path.join(WWW, "index.html"), "w", encoding="utf-8") as handle:
        handle.write("ok\n")

    # WAF-10: a verified-crawler CIDR is exempt from the geo rule only.
    run_geo_case(
        "geo_cidr_exception",
        "[[waf.exclusion]]\nclient_ips = [\"81.2.69.160/32\"]\nrule_ids = [\"9100\"]",
        [
            ("googlebot_cidr_allowed", "81.2.69.160", 200),
            ("other_blocked_country_stays_blocked", "89.160.20.128", 403),
        ],
    )
    run_geo_case(
        "geo_nonmatching_cidr",
        "[[waf.exclusion]]\nclient_ips = [\"203.0.113.0/24\"]\nrule_ids = [\"9100\"]",
        [
            ("gb_stays_blocked", "81.2.69.160", 403),
            ("se_stays_blocked", "89.160.20.128", 403),
        ],
    )
    run_geo_case(
        "geo_invalid_cidr",
        "[[waf.exclusion]]\nclient_ips = [\"not-an-ip\"]\nrule_ids = [\"9100\"]",
        [],
        expect_valid=False,
    )
    # Direct client IP (no proxy) and a matching CIDR exception.
    run_client_case(
        "direct_peer_excluded",
        "127.0.0.1",
        "127.0.0.0/8",
        "[[waf.exclusion]]\nclient_ips = [\"127.0.0.1/32\"]\nrule_ids = [\"9200\"]",
        [("direct_peer_allowed", 200)],
    )
    run_client_case(
        "direct_peer_nonmatching_cidr",
        "127.0.0.1",
        "127.0.0.0/8",
        "[[waf.exclusion]]\nclient_ips = [\"203.0.113.0/24\"]\nrule_ids = [\"9200\"]",
        [("direct_peer_still_blocked", 403)],
    )
    # IPv6 direct client + IPv6 CIDR exception.
    run_client_case(
        "ipv6_cidr_exception",
        "::1",
        "::1/128",
        "[[waf.exclusion]]\nclient_ips = [\"::1/128\"]\nrule_ids = [\"9200\"]",
        [("ipv6_loopback_allowed", 200)],
    )
    run_client_case(
        "ipv6_nonmatching_cidr",
        "::1",
        "::1/128",
        "[[waf.exclusion]]\nclient_ips = [\"2001:db8::/32\"]\nrule_ids = [\"9200\"]",
        [("ipv6_loopback_still_blocked", 403)],
    )
    # IPv4-mapped IPv6 peer on a dual-stack listener must normalize to IPv4
    # before the IPv4 CIDR exception is evaluated.
    run_client_case(
        "dual_stack_mapped_ipv4_excluded",
        "::",
        "127.0.0.0/8",
        "[[waf.exclusion]]\nclient_ips = [\"127.0.0.1/32\"]\nrule_ids = [\"9200\"]",
        [("mapped_ipv4_matches_ipv4_exception", 200)],
        connect_host="127.0.0.1",
    )
    run_client_case(
        "dual_stack_mapped_ipv4_blocked",
        "::",
        "127.0.0.0/8",
        "[[waf.exclusion]]\nclient_ips = [\"203.0.113.0/24\"]\nrule_ids = [\"9200\"]",
        [("mapped_ipv4_outside_cidr_blocked", 403)],
        connect_host="127.0.0.1",
    )
    # Rule scope: excluding 9100 must not exempt a second matching rule 9200.
    run_geo_case(
        "geo_rule_scope_9100_only",
        "[[waf.exclusion]]\nclient_ips = [\"81.2.69.160/32\"]\nrule_ids = [\"9100\"]",
        [("other_rule_9200_still_blocks", "81.2.69.160", 403)],
        extra_rules="[[waf.ruleset.rule]]\nid = \"9200\"\nenabled = true\npattern = \"81.2.69.160/32\"\ntarget = \"client_ip\"\noperator = \"ipmatch\"\naction = \"block\"\nphases = [\"request_headers\"]",
    )
    run_geo_case(
        "geo_rule_scope_both",
        "[[waf.exclusion]]\nclient_ips = [\"81.2.69.160/32\"]\nrule_ids = [\"9100\", \"9200\"]",
        [("both_rules_exempt", "81.2.69.160", 200)],
        extra_rules="[[waf.ruleset.rule]]\nid = \"9200\"\nenabled = true\npattern = \"81.2.69.160/32\"\ntarget = \"client_ip\"\noperator = \"ipmatch\"\naction = \"block\"\nphases = [\"request_headers\"]",
    )
    # Host/path/method scope: only POST /allowed on fp.test is exempt.
    scoped_excl = (
        "[[waf.exclusion]]\nhost = \"fp.test\"\npath_prefix = \"/allowed\"\n"
        "method = \"POST\"\nclient_ips = [\"81.2.69.160/32\"]\nrule_ids = [\"9100\"]"
    )
    run_geo_case(
        "geo_scoped_exclusion",
        scoped_excl,
        [
            ("wrong_method_blocks", "GET", "/allowed", "81.2.69.160", 403),
            ("wrong_path_blocks", "POST", "/other", "81.2.69.160", 403),
            ("scoped_request_passes_waf", "POST", "/allowed", "81.2.69.160", 405),
        ],
    )
    # Phase scope: an exclusion bound to response_headers cannot hide request_headers.
    run_geo_case(
        "geo_phase_mismatch",
        "[[waf.exclusion]]\nphases = [\"response_headers\"]\nclient_ips = [\"81.2.69.160/32\"]\nrule_ids = [\"9100\"]",
        [("phase_mismatch_still_blocks", "81.2.69.160", 403)],
    )
    # [waf.ip].whitelist is a detector, not a rule exception.
    run_geo_case(
        "whitelist_is_not_exception",
        "",
        [("whitelisted_ip_geo_rule_still_blocks", "81.2.69.160", 403)],
        waf_ip='[waf.ip]\nwhitelist = [\"81.2.69.160/32\"]',
    )
    run_geo_case(
        "whitelist_plus_exclusion",
        "[[waf.exclusion]]\nclient_ips = [\"81.2.69.160/32\"]\nrule_ids = [\"9100\"]",
        [
            ("whitelisted_and_exempt_allowed", "81.2.69.160", 200),
            ("non_whitelisted_blocked_by_ip_filter", "89.160.20.128", 403),
        ],
        waf_ip='[waf.ip]\nwhitelist = [\"81.2.69.160/32\"]',
    )

    # Real separate nginx reverse-proxy hop: peer is 127.0.0.1 (trusted real_ip),
    # nginx sets X-Forwarded-For: 81.2.69.160; exclusion must use the effective IP.
    run_nginx_proxy_case(
        "nginx_trusted_proxy_exempt",
        "[[waf.exclusion]]\nclient_ips = [\"81.2.69.160/32\"]\nrule_ids = [\"9100\"]",
        200,
    )
    run_nginx_proxy_case(
        "nginx_trusted_proxy_nonexempt",
        "[[waf.exclusion]]\nclient_ips = [\"203.0.113.0/24\"]\nrule_ids = [\"9100\"]",
        403,
    )

    # WAF-11: benign `.htaccess`/`.env` text in bodies reaches upstream.
    upstream_port = free_port()
    upstream = http.server.ThreadingHTTPServer(("127.0.0.1", upstream_port), Upstream)
    threading.Thread(target=upstream.serve_forever, daemon=True).start()
    port = free_port()
    config_path = write_config("body_fp", body_config(port, upstream_port))
    validation = validate(config_path)
    check("body_config_valid", validation.returncode == 0, validation.stdout[-200:])
    proc = start(config_path) if validation.returncode == 0 else None
    try:
        if proc is not None:
            ready = wait_tcp(port)
            check("body_listening", ready, f"port={port}")
            if ready:
                allowed = [
                    ("json_htaccess_title", "/api/track", '{"page_title":"The .htaccess line that removed every ACL — ExyonQ"}', "application/json"),
                    ("json_dotenv_title", "/api/track", '{"page_title":"Migration notes for .env files"}', "application/json"),
                    ("form_htaccess_title", "/api/track", "page_title=The+.htaccess+line", "application/x-www-form-urlencoded"),
                    ("json_id_rsa_title", "/api/track", '{"page_title":"id_rsa rotation checklist"}', "application/json"),
                ]
                for label, path, body, ctype in allowed:
                    status, response = request(port, "POST", path, body=body, content_type=ctype)
                    try:
                        echoed = json.loads(response.decode())
                    except Exception:
                        echoed = {}
                    expected_hash = hashlib.sha256(body.encode()).hexdigest()
                    check(
                        f"body_{label}_allowed_with_integrity",
                        status == 200 and echoed.get("sha256") == expected_hash and echoed.get("length") == len(body.encode()),
                        f"status={status} body={response[:80]!r}",
                    )
                blocked = [
                    ("path_dotenv", "GET", "/.env", None, None),
                    ("path_htaccess", "GET", "/api/.htaccess", None, None),
                    ("query_etc_passwd", "GET", "/api/track?x=/etc/passwd", None, None),
                    ("query_htaccess", "GET", "/api/track?x=.htaccess", None, None),
                    ("body_traversal", "POST", "/api/track", "../../etc/shadow", "text/plain"),
                    ("body_etc_passwd", "POST", "/api/track", "/etc/passwd", "text/plain"),
                    ("body_command", "POST", "/api/track", "; cat /etc/passwd", "text/plain"),
                    ("body_sqli", "POST", "/api/track", "' OR '1'='1", "text/plain"),
                    ("body_xss", "POST", "/api/track", "<script>alert(1)</script>", "text/plain"),
                ]
                for label, method, path, body, ctype in blocked:
                    status, response = request(port, method, path, body=body, content_type=ctype)
                    check(
                        f"body_{label}_blocked",
                        status == 403 and response == b"blocked by waf\n",
                        f"status={status} body={response[:60]!r}",
                    )
                # Full sensitive-path signatures remain active in headers.
                hconn = http.client.HTTPConnection("127.0.0.1", port, timeout=8)
                hconn.request("GET", "/", headers={"Host": "fp.test", "X-Probe": ".env"})
                hresp = hconn.getresponse()
                hbody = hresp.read()
                hstatus = hresp.status
                hconn.close()
                check(
                    "body_header_dotenv_blocked",
                    hstatus == 403 and hbody == b"blocked by waf\n",
                    f"status={hstatus} body={hbody[:60]!r}",
                )
    finally:
        if proc is not None:
            stop(proc)
        upstream.shutdown()
        upstream.server_close()

    failed = [name for name, ok in CHECKS if not ok]
    if failed:
        print(f"WAF_FALSE_POSITIVE_FIXES_E2E=FAIL failed={','.join(failed)} checks={len(CHECKS)}")
        return 1
    print(f"WAF_FALSE_POSITIVE_FIXES_E2E=PASS checks={len(CHECKS)}")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception:  # noqa: BLE001 - report the real failure
        traceback.print_exc()
        print("WAF_FALSE_POSITIVE_FIXES_E2E=FAIL reason=exception")
        sys.exit(1)
