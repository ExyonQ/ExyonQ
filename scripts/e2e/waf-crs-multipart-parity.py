#!/usr/bin/env python3
"""CRS multipart parity: one real multipart request set through ExyonQ and
ModSecurity v3 + the same OWASP CRS v4.25.0 checkout.

Isolated lab; no production. ExyonQ runs with CRS enabled and native builtins
off (the state of the original multipart probe), inbound_threshold=5, CRS
default paranoia levels (blocking/detection=1), body limit 16 MiB. The
ModSecurity reference image is pinned by digest and loads the same
crs-setup.conf.example then rules/*.conf through the same include order.

Each case is a real HTTP POST to an isolated origin (201/ok). The script
records ExyQ status + matched rules + parser diagnostic and ModSecurity status
+ blocking anomaly score, then compares statuses. It prints
WAF_CRS_MULTIPART_PARITY=PASS|FAIL and saves evidence with --out-dir.
"""
import argparse
import base64
import hashlib
import http.client
import http.server
import json
import os
import random
import re
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import traceback

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
BIN = os.environ.get("EXYONQ_BIN", os.path.join(ROOT, "target/debug/exyonq"))
CRS_DIR = os.environ.get("EXYONQ_CRS_DIR", os.path.join(ROOT, "target/crs-v4.25.0"))
REF_IMAGE = "owasp/modsecurity-crs@sha256:873ce68a658d2e3b61484a8a24d215f7d15456e7ce5aec5e7114bf000d743365"
PNG = base64.b64decode("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=")
CHECKS = []


def check(name, ok, detail=""):
    CHECKS.append((name, bool(ok)))
    print(f"{'PASS' if ok else 'FAIL'} {name} {detail}".rstrip(), flush=True)


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def wait_port(port, timeout=30.0):
    end = time.time() + timeout
    while time.time() < end:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return True
        except OSError:
            time.sleep(0.1)
    return False


def run(cmd, timeout=120):
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)


def multipart_body(parts, boundary):
    out = bytearray()
    for name, filename, ctype, payload in parts:
        out += f"--{boundary}\r\nContent-Disposition: form-data; name=\"{name}\"".encode()
        if filename:
            out += f"; filename=\"{filename}\"".encode()
        out += b"\r\n"
        if ctype:
            out += f"Content-Type: {ctype}\r\n".encode()
        out += b"\r\n" + payload + b"\r\n"
    out += f"--{boundary}--\r\n".encode()
    return bytes(out)


def send(port, body, boundary, host="wp.test"):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
    conn.request(
        "POST", "/upload", body=body,
        headers={
            "Host": host,
            "User-Agent": "Mozilla/5.0 ExyonQ-CRS-Probe/1.0",
            "Content-Type": f"multipart/form-data; boundary={boundary}",
        },
    )
    response = conn.getresponse()
    data = response.read()
    headers = {k.lower(): v for k, v in response.getheaders()}
    conn.close()
    return response.status, data, headers


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--exyonq-bin", default=BIN)
    parser.add_argument("--crs-dir", default=CRS_DIR)
    parser.add_argument("--out-dir", default=None)
    parser.add_argument("--keep", action="store_true")
    args = parser.parse_args()
    crs_dir = os.path.abspath(args.crs_dir)
    if not os.path.isfile(os.path.join(crs_dir, "crs-setup.conf.example")):
        print(f"WAF_CRS_MULTIPART_PARITY=NOT_EXECUTED reason=missing_crs_dir path={crs_dir}")
        return 3
    if not os.access(args.exyonq_bin, os.X_OK):
        print(f"WAF_CRS_MULTIPART_PARITY=NOT_EXECUTED reason=missing_binary path={args.exyonq_bin}")
        return 3
    if run(["docker", "info"], timeout=30).returncode != 0:
        print("WAF_CRS_MULTIPART_PARITY=NOT_EXECUTED reason=docker_unavailable")
        return 3
    parent = os.path.expanduser("~") if sys.platform == "darwin" else None
    work = tempfile.mkdtemp(prefix="exy-crs-parity-", dir=parent)
    origin_port, exy_port, ref_port = free_port(), free_port(), free_port()
    origin_status = {"code": 201, "sha256": None}

    class Origin(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            length = int(self.headers.get("content-length", "0"))
            body = self.rfile.read(length)
            origin_status["sha256"] = hashlib.sha256(body).hexdigest()
            out = b"ok\n"
            self.send_response(201)
            self.send_header("content-length", str(len(out)))
            self.end_headers()
            self.wfile.write(out)

        def log_message(self, *a):
            pass

    origin = http.server.ThreadingHTTPServer(("127.0.0.1", origin_port), Origin)
    threading.Thread(target=origin.serve_forever, daemon=True).start()
    container = "exy-crs-parity-ref-" + secrets.token_hex(4)
    exy = None
    ref_started = False
    try:
        exy_main = os.path.join(work, "exy-main.conf")
        with open(exy_main, "w", encoding="utf-8") as handle:
            handle.write(
                f"Include {crs_dir}/crs-setup.conf.example\nInclude {crs_dir}/rules/*.conf\n"
            )
        exy_config = f"""
config_version = 2
[logging.console]
enabled = true
stream = "stdout"
[waf]
enabled = true
mode = "block"
engine = "native"
fail_policy = "closed_for_invalid_rules"
max_inspection_body_bytes = 16777216
[[waf.ruleset]]
id = "crs"
rules_file = {json.dumps(exy_main)}
inbound_threshold = 5
[waf.ruleset.builtins]
sql_injection = "off"
xss = "off"
path_traversal = "off"
command_injection = "off"
header_anomaly = "off"
bot_ua = "off"
ip_filter = {{ enabled = false }}
[[server]]
listen = "127.0.0.1:{exy_port}"
routes = ["site"]
[[route]]
name = "site"
match = {{ path = "/" }}
upstream = "backend"
[[upstream]]
name = "backend"
target = "http://127.0.0.1:{origin_port}"
timeout_ms = 5000
"""
        exy_toml = os.path.join(work, "exyonq.toml")
        with open(exy_toml, "w", encoding="utf-8") as handle:
            handle.write(exy_config)
        validation = run([args.exyonq_bin, "validate", "--config", exy_toml], timeout=60)
        check("exyonq_config_valid", validation.returncode == 0, validation.stdout.strip()[-160:])
        if validation.returncode != 0:
            raise RuntimeError(validation.stdout[-400:])
        env = dict(os.environ)
        env["EXYONQ_CONTROL_SOCKET"] = os.path.join(work, "exy.sock")
        exy_log_path = os.path.join(work, "exyonq.log")
        exy_log = open(exy_log_path, "w", encoding="utf-8")
        exy = subprocess.Popen(
            [args.exyonq_bin, "serve", "--config", exy_toml], cwd=ROOT,
            stdout=exy_log, stderr=subprocess.STDOUT, env=env,
        )
        check("exyonq_listening", wait_port(exy_port), f"port={exy_port}")

        # ModSecurity reference: same setup + rules include order; audit all to
        # extract the blocking score; custom probe rule only logs a number.
        ref_main = os.path.join(work, "ref-main.conf")
        with open(ref_main, "w", encoding="utf-8") as handle:
            handle.write("Include /crs/crs-setup.conf.example\nInclude /crs/rules/*.conf\nInclude /probe.conf\n")
        probe_conf = os.path.join(work, "probe.conf")
        with open(probe_conf, "w", encoding="utf-8") as handle:
            handle.write(
                "SecRule TX:BLOCKING_INBOUND_ANOMALY_SCORE \"@ge 0\" "
                "\"id:999100,phase:2,pass,log,msg:'PARITY_SCORE=%{TX.BLOCKING_INBOUND_ANOMALY_SCORE}'\"\n"
            )
        setup_template = os.path.join(work, "setup.conf.template")
        with open(setup_template, "w", encoding="utf-8") as handle:
            handle.write(
                "Include /etc/modsecurity.d/modsecurity.conf\nSecAuditEngine On\n"
                "SecAuditLogRelevantStatus \".*\"\nInclude /ref-main.conf\n"
            )
        if sys.platform == "darwin":
            net_args = [
                "--add-host=host.docker.internal:host-gateway",
                "-p", f"127.0.0.1:{ref_port}:8080",
                "-e", f"BACKEND=http://host.docker.internal:{origin_port}",
            ]
        else:
            net_args = ["--network", "host", "-e", f"PORT={ref_port}", "-e", f"BACKEND=http://127.0.0.1:{origin_port}"]
        run(["docker", "rm", "-f", container], timeout=30)
        launch = run(
            ["docker", "run", "-d", "--rm", "--name", container, *net_args,
             "-e", "MODSEC_RULE_ENGINE=On", "-e", "MODSEC_REQ_BODY_LIMIT=16777216",
             "-e", "PROXY_HOST_HEADER=wp.test",
             "-v", f"{crs_dir}:/crs:ro", "-v", f"{ref_main}:/ref-main.conf:ro",
             "-v", f"{probe_conf}:/probe.conf:ro",
             "-v", f"{setup_template}:/etc/nginx/templates/modsecurity.d/setup.conf.template:ro",
             REF_IMAGE],
            timeout=180,
        )
        check("modsecurity_reference_started", launch.returncode == 0, launch.stderr.strip()[-200:])
        if launch.returncode != 0:
            raise RuntimeError("reference container failed to start")
        ref_started = True
        sleep_end = time.time() + 60
        ref_ready = False
        while time.time() < sleep_end:
            try:
                conn = http.client.HTTPConnection("127.0.0.1", ref_port, timeout=2)
                conn.request("GET", "/")
                conn.getresponse().read()
                conn.close()
                ref_ready = True
                break
            except OSError:
                time.sleep(0.2)
        # GET / is 501 from our POST-only origin, which still proves nginx is up.
        check("modsecurity_reference_listening", ref_ready, f"port={ref_port}")

        boundary = "----Crs" + "a" * 8
        cases = [
            ("benign_png", "benign", 201, [("title", None, None, b"hello"), ("file", "photo.png", "image/png", PNG)]),
            ("text_attack", "attack", 403, [("title", None, None, b";cat /etc/passwd"), ("file", "photo3.png", "image/png", PNG)]),
            ("binary_attack_text", "parity", 201, [("title", None, None, b"hello"), ("file", "photo2.png", "image/png", PNG + b";cat /etc/passwd\n$(id)\n")]),
            ("filename_php", "attack", 403, [("title", None, None, b"hello"), ("file", "shell.php", "image/png", PNG)]),
            ("filename_semicolon", "attack", 403, [("title", None, None, b"hello"), ("file", "evil;cat /etc/passwd.png", "image/png", PNG)]),
            ("charset_part", "attack", 403, [("_charset_", None, None, b"utf-7"), ("file", "photo4.png", "image/png", PNG)]),
        ]
        results = []
        for name, kind, expected, parts in cases:
            body = multipart_body(parts, boundary)
            before = os.path.getsize(exy_log_path)
            status, payload, hdr = send(exy_port, body, boundary)
            rid = hdr.get("x-request-id", "")
            time.sleep(0.15)
            with open(exy_log_path, "r", encoding="utf-8", errors="replace") as handle:
                handle.seek(before)
                chunk = handle.read()
            exy_violations = sorted(set(re.findall(r"rule_id=([^ ]+)", chunk)))
            exy_block = "outcome=\"waf_block\"" in chunk
            ref_status, ref_payload, _ = send(ref_port, body, boundary)
            ref_all = b""
            ref_chunk = b""
            deadline = time.time() + 5.0
            while time.time() < deadline:
                time.sleep(0.1)
                ref_logs = subprocess.run(["docker", "logs", container], capture_output=True, timeout=30)
                ref_all = ref_logs.stdout + ref_logs.stderr
                audit_lines = [line for line in ref_all.splitlines() if line.strip().startswith(b"{")]
                ref_chunk = audit_lines[-1] if audit_lines else b""
                if b'"ruleId":"949110"' in ref_chunk or b'"ruleId":"999100"' in ref_chunk:
                    break
            ref_text = ref_chunk.decode("utf-8", "replace")
            scores = re.findall(r"PARITY_SCORE=(\d+)", ref_text)
            ref_score = int(scores[-1]) if scores else None
            ref_rules = sorted(set(r.decode() for r in re.findall(rb'"ruleId":"([0-9]+)"', ref_chunk) if r != b"999100"))
            results.append({
                "case": name, "kind": kind, "expected": expected,
                "bytes": len(body), "sha256": hashlib.sha256(body).hexdigest(),
                "exyonq_status": status, "exyonq_blocked": exy_block,
                "exyonq_rules": exy_violations, "exyonq_request_id": rid,
                "modsecurity_status": ref_status, "modsecurity_score": ref_score,
                "modsecurity_rules": ref_rules,
            })
            check(f"{name}_exyonq_status_{expected}", status == expected, f"status={status}")
            check(f"{name}_modsecurity_status_{expected}", ref_status == expected, f"status={ref_status}")
            check(f"{name}_parity", status == ref_status, f"exy={status} ref={ref_status}")
        # Semantic assertions for the specific regression.
        by_name = {r["case"]: r for r in results}
        benign = by_name["benign_png"]
        check("benign_no_922100", "922100" not in benign["exyonq_rules"] and "949110" not in benign["modsecurity_rules"],
              f"exy_has_922100={'922100' in benign['exyonq_rules']} ref_rules={benign['modsecurity_rules']} ref_score={benign['modsecurity_score']}")
        check("benign_no_block", benign["exyonq_status"] == 201 and not benign["exyonq_blocked"], "")
        text = by_name["text_attack"]
        check("text_attack_exy_949110", "949110" in text["exyonq_rules"], f"rules={text['exyonq_rules'][-6:]}")
        check("text_attack_exy_attack_family", any(r[:3] in {"930", "931", "932", "933", "934"} and not r.endswith(("013", "014", "015", "016", "017", "018")) for r in text["exyonq_rules"]), f"rules={text['exyonq_rules'][-6:]}")
        check("text_attack_ref_matches", "949110" in text["modsecurity_rules"] and any(r[:3] in {"930", "931", "932", "933", "934"} and not r.endswith(("013", "014", "015", "016", "017", "018")) for r in text["modsecurity_rules"]), f"ref_rules={text['modsecurity_rules']}")
        charset = by_name["charset_part"]
        check("charset_exy_922100", "922100" in charset["exyonq_rules"], f"rules={charset['exyonq_rules'][-5:]}")
        check("charset_ref_922100", "922100" in charset["modsecurity_rules"], f"ref_rules={charset['modsecurity_rules']}")
        php = by_name["filename_php"]
        check("filename_php_exy_attack_rule", "933110" in php["exyonq_rules"], f"rules={php['exyonq_rules'][-6:]}")
        check("filename_php_ref_933110", "933110" in php["modsecurity_rules"], f"ref_rules={php['modsecurity_rules']}")
        semicolon = by_name["filename_semicolon"]
        check("filename_semicolon_exy_920120", "920120" in semicolon["exyonq_rules"], f"rules={semicolon['exyonq_rules'][-6:]}")
        check("filename_semicolon_ref_920120", "920120" in semicolon["modsecurity_rules"], f"ref_rules={semicolon['modsecurity_rules']}")
        # Parser diagnostic + reference image identity.
        with open(exy_log_path, "r", encoding="utf-8", errors="replace") as handle:
            full_log = handle.read()
        parsed = re.search(r"WAF rules compiled parsed=(\d+) discarded=(\d+)", full_log)
        check("crs_parsed_zero_discarded", bool(parsed) and int(parsed.group(1)) > 0 and int(parsed.group(2)) == 0, parsed.group(0) if parsed else "missing")
        inspect = run(["docker", "image", "inspect", REF_IMAGE, "--format", "{{.Id}}"], timeout=30)
        ref_image_id = inspect.stdout.strip()
        summary = {
            "cases": results, "crs_dir": crs_dir, "reference_image": REF_IMAGE,
            "reference_image_id": ref_image_id, "exyonq_binary_sha256": hashlib.sha256(open(args.exyonq_bin, "rb").read()).hexdigest(),
            "parser": parsed.group(0) if parsed else None,
            "checks": [{"name": n, "ok": ok} for n, ok in CHECKS],
        }
        if args.out_dir:
            os.makedirs(args.out_dir, exist_ok=True)
            shutil.copyfile(exy_log_path, os.path.join(args.out_dir, "exyonq.log"))
            shutil.copyfile(exy_toml, os.path.join(args.out_dir, "exyonq.toml"))
            with open(os.path.join(args.out_dir, "modsecurity.log"), "wb") as handle:
                handle.write(ref_logs.stdout + ref_logs.stderr)
            with open(os.path.join(args.out_dir, "summary.json"), "w", encoding="utf-8") as handle:
                json.dump(summary, handle, indent=2)
            with open(os.path.join(args.out_dir, "checks.txt"), "w", encoding="utf-8") as handle:
                for n, ok in CHECKS:
                    handle.write(f"{'PASS' if ok else 'FAIL'} {n}\n")
        failed = [n for n, ok in CHECKS if not ok]
        print(f"WAF_CRS_MULTIPART_PARITY={'PASS' if not failed else 'FAIL'} checks={len(CHECKS)} failed={len(failed)}")
        return 0 if not failed else 1
    except Exception:
        traceback.print_exc()
        print("WAF_CRS_MULTIPART_PARITY=FAIL reason=exception")
        return 1
    finally:
        if exy is not None and exy.poll() is None:
            exy.terminate()
            try:
                exy.wait(timeout=5)
            except subprocess.TimeoutExpired:
                exy.kill()
        if ref_started:
            run(["docker", "rm", "-f", container], timeout=30)
        origin.shutdown()
        origin.server_close()
        if not args.keep:
            shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
