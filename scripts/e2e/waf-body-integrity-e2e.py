#!/usr/bin/env python3
"""WAF body integrity evidence: bytes, UTF-8, split reads and limits.

Real proxy journey through the built `exyonq` binary. A local TCP upstream
accepts the forwarded body so the WAF gate and the proxy path are both real.
No lossy UTF-8 conversion is allowed to decide a body rule.

Prints WAF_BODY_INTEGRITY_E2E=PASS checks=N.
"""
import http.client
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
WORK = tempfile.mkdtemp(prefix="exyonq-body-")
WWW = os.path.join(WORK, "www")
CHECKS = []
UPSTREAM = None
UPSTREAM_PORT = None


def check(name, condition, detail=""):
    CHECKS.append((name, bool(condition)))
    print(f"{'PASS' if condition else 'FAIL'} {name} {detail}".rstrip())


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


class UpstreamHandler(socketserver.BaseRequestHandler):
    def handle(self):
        sock = self.request
        sock.settimeout(10)
        data = b""
        while b"\r\n\r\n" not in data:
            chunk = sock.recv(65536)
            if not chunk:
                return
            data += chunk
        head, rest = data.split(b"\r\n\r\n", 1)
        headers = {}
        for line in head.split(b"\r\n")[1:]:
            if b":" in line:
                key, value = line.split(b":", 1)
                headers[key.strip().lower()] = value.strip()
        body = rest
        if headers.get(b"transfer-encoding", b"").lower() == b"chunked":
            while True:
                while b"\r\n" not in body:
                    body += sock.recv(65536)
                size_line, body = body.split(b"\r\n", 1)
                size = int(size_line.split(b";", 1)[0], 16)
                if size == 0:
                    break
                while len(body) < size + 2:
                    body += sock.recv(65536)
                body = body[size + 2 :]
        else:
            length = int(headers.get(b"content-length", b"0"))
            while len(body) < length:
                chunk = sock.recv(65536)
                if not chunk:
                    break
                body += chunk
        payload = b"upstream-ok\n"
        sock.sendall(
            b"HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\n"
            + b"content-length: "
            + str(len(payload)).encode()
            + b"\r\nconnection: close\r\n\r\n"
            + payload
        )


class ThreadedServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


def start_upstream():
    global UPSTREAM, UPSTREAM_PORT
    UPSTREAM_PORT = free_port()
    UPSTREAM = ThreadedServer(("127.0.0.1", UPSTREAM_PORT), UpstreamHandler)
    thread = threading.Thread(target=UPSTREAM.serve_forever, daemon=True)
    thread.start()


def stop_upstream():
    if UPSTREAM is not None:
        UPSTREAM.shutdown()
        UPSTREAM.server_close()


def wait_tcp(port, timeout=12.0):
    end = time.time() + timeout
    while time.time() < end:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return True
        except OSError:
            time.sleep(0.05)
    return False


def config(port, rule_toml, max_body=None):
    limit = ""
    if max_body is not None:
        limit = f"max_inspection_body_bytes = {max_body}\non_inspection_limit = \"block\"\n"
    return f"""
config_version = 2

[logging.console]
enabled = true
stream = "stdout"

[waf]
enabled = true
mode = "block"
engine = "native"
{limit}
[[waf.ruleset]]
id = "body-integrity"

{rule_toml}

[[server]]
listen = "127.0.0.1:{port}"
routes = ["site"]

[[route]]
name = "site"
match = {{ path = "/" }}
upstream = "backend"

[[upstream]]
name = "backend"
target = "http://127.0.0.1:{UPSTREAM_PORT}"
"""


def rule(pattern, operator="regex", phase="request_body_chunk"):
    return (
        '[[waf.ruleset.rule]]\nid = "BODY-RULE"\nenabled = true\n'
        f'pattern = "{pattern}"\ntarget = "body"\noperator = "{operator}"\n'
        f'action = "block"\nphases = ["{phase}"]\n'
    )


def write_config(name, text):
    path = os.path.join(WORK, name + ".toml")
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(text)
    return path


def start(config_path):
    env = dict(os.environ)
    env["EXYONQ_CONTROL_SOCKET"] = os.path.join(WORK, "ctl.sock")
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


def post(port, body, chunked=False, path="/"):
    if chunked:
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
        conn.request(
            "POST",
            path,
            body=iter([body]),
            headers={"Host": "body.test", "Content-Type": "application/octet-stream"},
            encode_chunked=True,
        )
        response = conn.getresponse()
        payload = response.read()
        status = response.status
        conn.close()
        return status, payload
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
    conn.request(
        "POST",
        path,
        body=body,
        headers={"Host": "body.test", "Content-Type": "application/octet-stream"},
    )
    response = conn.getresponse()
    payload = response.read()
    status = response.status
    conn.close()
    return status, payload


def validate(path):
    result = subprocess.run(
        [BIN, "validate", path],
        cwd=ROOT,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        timeout=30,
    )
    return result.returncode, (result.stdout or "").lower()


def run(label, rule_toml, body, expected, max_body=None, chunked=False):
    port = free_port()
    config_path = write_config(label, config(port, rule_toml, max_body))
    proc = start(config_path)
    try:
        if not wait_tcp(port):
            check(label + "_listening", False, f"port={port}")
            return
        status, payload = post(port, body, chunked=chunked)
        check(label, status == expected, f"status={status} expected={expected} body={payload[:40]!r}")
    finally:
        stop(proc)


def main():
    global UPSTREAM_PORT
    if not os.access(BIN, os.X_OK):
        print("WAF_BODY_INTEGRITY_E2E=NOT_EXECUTED reason=missing_binary")
        return 3
    os.makedirs(WWW, exist_ok=True)
    start_upstream()
    try:
        # UTF-8 valid: text semantics preserved for a plain literal.
        run(
            "utf8_valid_contains",
            '[[waf.ruleset.rule]]\nid = "UTF8"\nenabled = true\npattern = "café"\n'
            'target = "body"\noperator = "contains"\naction = "block"\n'
            'phases = ["request_body_chunk"]\n',
            "hola café\n".encode(),
            403,
        )

        # Invalid UTF-8 must not be rewritten into U+FFFD.
        run(
            "invalid_utf8_not_replacement",
            rule("\\\\x{FFFD}"),
            b"invalid-\xff-byte",
            200,
        )

        # Binary NUL and raw 0xFF are matched as bytes, not code points.
        run("binary_nul_regex", rule("\\\\x00"), b"a\x00b", 403)
        run("binary_ff_regex", rule("(?-u)\\\\xFF"), b"\xff", 403)

        # equals / begins_with / ends_with on bytes.
        run(
            "equals_match",
            '[[waf.ruleset.rule]]\nid = "EQ"\nenabled = true\npattern = "abc"\n'
            'target = "body"\noperator = "equals"\naction = "block"\n'
            'phases = ["request_body_chunk"]\n',
            b"abc",
            403,
        )
        run(
            "equals_no_match",
            '[[waf.ruleset.rule]]\nid = "EQ"\nenabled = true\npattern = "abc"\n'
            'target = "body"\noperator = "equals"\naction = "block"\n'
            'phases = ["request_body_chunk"]\n',
            b"abcd",
            200,
        )
        run(
            "begins_match",
            '[[waf.ruleset.rule]]\nid = "BEG"\nenabled = true\npattern = "abc"\n'
            'target = "body"\noperator = "begins_with"\naction = "block"\n'
            'phases = ["request_body_chunk"]\n',
            b"abcdef",
            403,
        )
        run(
            "begins_no_match",
            '[[waf.ruleset.rule]]\nid = "BEG"\nenabled = true\npattern = "abc"\n'
            'target = "body"\noperator = "begins_with"\naction = "block"\n'
            'phases = ["request_body_chunk"]\n',
            b"xabc",
            200,
        )
        run(
            "ends_match",
            '[[waf.ruleset.rule]]\nid = "END"\nenabled = true\npattern = "xyz"\n'
            'target = "body"\noperator = "ends_with"\naction = "block"\n'
            'phases = ["request_body_chunk"]\n',
            b"abcxyz",
            403,
        )
        run(
            "ends_no_match",
            '[[waf.ruleset.rule]]\nid = "END"\nenabled = true\npattern = "xyz"\n'
            'target = "body"\noperator = "ends_with"\naction = "block"\n'
            'phases = ["request_body_chunk"]\n',
            b"xyzabc",
            200,
        )

        # Split across two spool-read windows (256 KiB) with a >4 MiB body.
        split_at = 256 * 1024
        filler = b"a" * (split_at - 6)
        body = filler + b"/admin/secret" + b"b" * (4 * 1024 * 1024)
        run(
            "split_read_contains",
            '[[waf.ruleset.rule]]\nid = "SPLIT"\nenabled = true\npattern = "/admin/secret"\n'
            'target = "body"\noperator = "contains"\naction = "block"\n'
            'phases = ["request_body_chunk"]\n',
            body,
            403,
        )

        # Limit boundaries under `on_inspection_limit = "block"`.
        limit_rule = '[[waf.ruleset.rule]]\nid = "LIMIT"\nenabled = true\npattern = "NEVER"\n'
        limit_rule += 'target = "body"\noperator = "contains"\naction = "block"\n'
        limit_rule += 'phases = ["request_body_chunk"]\n'
        run("limit_minus_one_allows", limit_rule, b"a" * 15, 200, max_body=16)
        run("limit_exact_allows", limit_rule, b"a" * 16, 200, max_body=16)
        run("limit_plus_one_blocks", limit_rule, b"a" * 17, 403, max_body=16)
        late_rule = '[[waf.ruleset.rule]]\nid = "LATE"\nenabled = true\npattern = "MATCH-AFTER"\n'
        late_rule += 'target = "body"\noperator = "contains"\naction = "block"\n'
        late_rule += 'phases = ["request_body_chunk"]\n'
        late_body = b"a" * 16 + b"MATCH-AFTER"
        run("limit_plus_one_late_match_blocks", late_rule, late_body, 403, max_body=16)

        # Chunked request (no Content-Length) still inspected.
        run(
            "chunked_body_match",
            '[[waf.ruleset.rule]]\nid = "CHUNKED"\nenabled = true\npattern = "CHUNKED-SECRET"\n'
            'target = "body"\noperator = "contains"\naction = "block"\n'
            'phases = ["request_body_chunk"]\n',
            b"x" * 100 + b"CHUNKED-SECRET",
            403,
            chunked=True,
        )

        # Unsupported regex is rejected before startup, with a useful message.
        code, text = validate(write_config("invalid-regex", config(free_port(), rule("[unclosed"))))
        check(
            "invalid_body_regex_rejected",
            code != 0 and "invalid regex pattern" in text,
            f"exit={code} text={text.strip()[-140:]}",
        )
        oversized = "a" * 1025
        code, text = validate(write_config("oversized-regex", config(free_port(), rule(oversized))))
        check(
            "oversized_body_regex_rejected",
            code != 0 and "maximum is 1024" in text,
            f"exit={code} text={text.strip()[-140:]}",
        )
    finally:
        stop_upstream()

    failed = [name for name, ok in CHECKS if not ok]
    if failed:
        print(f"WAF_BODY_INTEGRITY_E2E=FAIL failed={','.join(failed)}")
        return 1
    print(f"WAF_BODY_INTEGRITY_E2E=PASS checks={len(CHECKS)}")
    return 0


if __name__ == "__main__":
    try:
        code = main()
    except Exception:
        traceback.print_exc()
        print("WAF_BODY_INTEGRITY_E2E=FAIL reason=unexpected_exception")
        code = 1
    finally:
        shutil.rmtree(WORK, ignore_errors=True)
    sys.exit(code)
