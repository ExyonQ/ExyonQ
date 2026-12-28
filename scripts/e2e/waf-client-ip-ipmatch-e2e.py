#!/usr/bin/env python3
"""WAF `client_ip` + `ipmatch` real-server evidence.

The rule reads the effective client IP already resolved by ExyonQ (peer by
default; trusted real_ip header only when the immediate peer is trusted). It
must never trust client-supplied forwarding headers by default.

Prints WAF_CLIENT_IP_E2E=PASS checks=N.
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
WORK = tempfile.mkdtemp(prefix="exyonq-client-ip-")
WWW = os.path.join(WORK, "www")
CHECKS = []


def check(name, condition, detail=""):
    CHECKS.append((name, bool(condition)))
    print(f"{'PASS' if condition else 'FAIL'} {name} {detail}".rstrip())


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def wait_tcp(host, port, timeout=25.0):
    end = time.time() + timeout
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    while time.time() < end:
        try:
            with socket.socket(family, socket.SOCK_STREAM) as sock:
                sock.settimeout(0.2)
                sock.connect((host, port))
                return True
        except OSError:
            time.sleep(0.05)
    return False


def route(port, extra_waf="", real_ip="", listen=None):
    listen = listen or f"127.0.0.1:{port}"
    return f"""
config_version = 2

[logging.console]
enabled = true
stream = "stdout"

{real_ip}

[waf]
enabled = true
mode = "block"
engine = "native"

[[waf.ruleset]]
id = "client-ip"

{extra_waf}

[[server]]
listen = "{listen}"
routes = ["site"]

[[route]]
name = "site"
match = {{ path = "/" }}
root = "{WWW}"
"""


def rule(rule_id, pattern, path=None):
    path_line = f'path = "{path}"\n' if path else ""
    return (
        f'[[waf.ruleset.rule]]\nid = "{rule_id}"\nenabled = true\n{path_line}'
        f'pattern = "{pattern}"\ntarget = "client_ip"\noperator = "ipmatch"\n'
        'action = "block"\nphases = ["request_headers"]\n'
    )


def start(config_path):
    env = dict(os.environ)
    env["EXYONQ_CONTROL_SOCKET"] = os.path.join(WORK, f"ctl-{time.time_ns()}.sock")
    proc = subprocess.Popen(
        [BIN, "serve", "--config", config_path],
        cwd=ROOT,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        env=env,
    )
    return proc


def stop(proc):
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()


def request(host, port, path, forwarded=None):
    conn = http.client.HTTPConnection(host, port, timeout=5)
    headers = {"Host": "client-ip.test"}
    if forwarded:
        headers["X-Forwarded-For"] = forwarded
    conn.request("GET", path, headers=headers)
    response = conn.getresponse()
    body = response.read()
    status = response.status
    conn.close()
    return status, body


def validate(config_path):
    return subprocess.run(
        [BIN, "validate", config_path],
        cwd=ROOT,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        timeout=20,
    )


def write_config(name, text):
    path = os.path.join(WORK, name)
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(text)
    return path


def run_case(name, text, host, port, checks):
    config_path = write_config(name + ".toml", text)
    proc = start(config_path)
    try:
        ready = wait_tcp(host, port)
        check(name + "_listening", ready, f"{host}:{port}")
        if not ready:
            return
        for label, path, forwarded, expected in checks:
            status, body = request(host, port, path, forwarded)
            check(
                f"{name}_{label}",
                status == expected,
                f"status={status} expected={expected} body={body[:40]!r}",
            )
    finally:
        stop(proc)


def main():
    if not os.access(BIN, os.X_OK):
        print("WAF_CLIENT_IP_E2E=NOT_EXECUTED reason=missing_binary")
        return 3
    os.makedirs(WWW, exist_ok=True)
    with open(os.path.join(WWW, "index.html"), "w", encoding="utf-8") as handle:
        handle.write("client-ip\n")

    # 1. Default: peer address is the client IP.
    port = free_port()
    run_case(
        "peer_block",
        route(port, rule("PEER-BLOCK", "127.0.0.0/8")),
        "127.0.0.1",
        port,
        [("blocked", "/", None, 403)],
    )

    port = free_port()
    run_case(
        "peer_negative",
        route(port, rule("PEER-OTHER", "203.0.113.0/24")),
        "127.0.0.1",
        port,
        [("allowed", "/", None, 200)],
    )

    # 2. Trusted proxy: the configured forwarded header is honoured.
    trusted = f"""
[modules.real_ip]
enabled = true
trusted = ["127.0.0.1/32"]
header = "x-forwarded-for"
"""
    port = free_port()
    run_case(
        "trusted_proxy",
        route(port, rule("TRUSTED-BLOCK", "203.0.113.0/24"), trusted),
        "127.0.0.1",
        port,
        [
            ("forwarded_blocks", "/", "203.0.113.9", 403),
            ("forwarded_other_allows", "/", "198.51.100.9", 200),
        ],
    )

    # 3. Untrusted peer: XFF is ignored even though it names a blocked range.
    untrusted = f"""
[modules.real_ip]
enabled = true
trusted = ["10.0.0.0/8"]
header = "x-forwarded-for"
"""
    port = free_port()
    port = free_port()
    run_case(
        "untrusted_peer",
        route(port, rule("PEER-CHECK", "127.0.0.0/8"), untrusted),
        "127.0.0.1",
        port,
        [("xff_ignored_for_peer", "/", "203.0.113.9", 403)],
    )

    port = free_port()
    run_case(
        "untrusted_spoof",
        route(port, rule("SPOOF-CHECK", "203.0.113.0/24"), untrusted),
        "127.0.0.1",
        port,
        [("xff_cannot_spoof_match", "/", "203.0.113.9", 200)],
    )

    # 3b. Malformed forwarded header fails closed to the peer, never invents.
    port = free_port()
    run_case(
        "trusted_malformed_xff",
        route(port, rule("PEER-BLOCK", "127.0.0.0/8"), trusted),
        "127.0.0.1",
        port,
        [("malformed_falls_back_to_peer", "/", "not-an-ip", 403)],
    )

    # 4. IPv6 peer.
    port6 = free_port()
    config6 = route(
        port6,
        rule("V6-BLOCK", "::1/128"),
        listen=f"[::1]:{port6}",
    )
    config_path = write_config("ipv6.toml", config6)
    proc = start(config_path)
    try:
        ready = wait_tcp("::1", port6)
        check("ipv6_listening", ready, f"[::1]:{port6}")
        if ready:
            status, body = request("::1", port6, "/")
            check("ipv6_loopback_blocks", status == 403, f"status={status} body={body[:40]!r}")
    finally:
        stop(proc)

    # 5. Incompatible config is rejected before startup.
    bad = write_config(
        "bad-operator.toml",
        route(
            free_port(),
            '[[waf.ruleset.rule]]\nid = "BAD"\npattern = "127.0.0.1"\n'
            'target = "client_ip"\noperator = "equals"\naction = "block"\n'
            'phases = ["request_headers"]\n',
        ),
    )
    result = validate(bad)
    text = ((result.stdout or "") + (result.stderr or "")).lower()
    check(
        "client_ip_requires_ipmatch",
        result.returncode != 0 and "requires operator `ipmatch`" in text,
        f"exit={result.returncode} text={text.strip()[-160:]}",
    )

    bad_cidr = write_config(
        "bad-cidr.toml",
        route(free_port(), rule("BAD-CIDR", "not-a-network")),
    )
    result = validate(bad_cidr)
    text = ((result.stdout or "") + (result.stderr or "")).lower()
    check(
        "invalid_ipmatch_rejected",
        result.returncode != 0 and "invalid ipmatch pattern" in text,
        f"exit={result.returncode} text={text.strip()[-160:]}",
    )

    failed = [name for name, ok in CHECKS if not ok]
    if failed:
        print(f"WAF_CLIENT_IP_E2E=FAIL failed={','.join(failed)}")
        return 1
    print(f"WAF_CLIENT_IP_E2E=PASS checks={len(CHECKS)}")
    return 0


if __name__ == "__main__":
    try:
        code = main()
    except Exception:
        traceback.print_exc()
        print("WAF_CLIENT_IP_E2E=FAIL reason=unexpected_exception")
        code = 1
    finally:
        shutil.rmtree(WORK, ignore_errors=True)
    sys.exit(code)
