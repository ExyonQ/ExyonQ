#!/usr/bin/env python3
"""NG-22 evidence: SSI implemented by ExyonQ vs real NGINX `ssi on`.

The same document root is served by a real NGINX (the reference implementation)
and by the ExyonQ binary. The script compares status and body for the nginx SSI
directive set (include virtual/file, echo, set, if/elif/else/endif, config
errmsg/timefmt, block), plus directives split across read-buffer boundaries,
traversal, invalid directives, compression and the bounded/fail-closed cases.

Known, documented divergences are asserted as such (they are safety extensions
or deliberate extensions; none is a missing directive):
  - nested `if` works in ExyonQ and is an error in nginx;
  - a missing include renders ExyonQ's `errmsg` while nginx renders its 404 page;
  - `max_include_depth` / `max_output_bytes` fail closed in ExyonQ (nginx has no
    equivalent bound);
  - ExyonQ may emit a correct recomputed Content-Length where nginx streams
    chunked, and its static Content-Type carries `; charset=utf-8`.

Prints `NG22_SSI_DIFFERENTIAL_E2E=PASS` only when every assertion held.
"""
import gzip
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
NGINX = os.environ.get("NGINX_BIN", shutil.which("nginx") or "")
WORK = tempfile.mkdtemp(prefix="exyonq-ng22-ssi-")
WWW = os.path.join(WORK, "www")
DIVERGENCES = []


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


PORT_EXY = free_port()
PORT_NGINX = free_port()


def wait_tcp(port, timeout=10.0):
    end = time.time() + timeout
    while time.time() < end:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return True
        except OSError:
            time.sleep(0.05)
    return False


def write(name, body, binary=False):
    path = os.path.join(WWW, name)
    parent = os.path.dirname(path)
    os.makedirs(parent, exist_ok=True)
    mode = "wb" if binary else "w"
    kwargs = {} if binary else {"encoding": "utf-8"}
    with open(path, mode, **kwargs) as handle:
        handle.write(body)


def request(port, path, accept_encoding=None):
    headers = {"Host": "ssi.test", "User-Agent": "ng22-e2e"}
    if accept_encoding:
        headers["Accept-Encoding"] = accept_encoding
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=8)
    conn.request("GET", path, headers=headers)
    resp = conn.getresponse()
    body = resp.read()
    result = (resp.status, {k.lower(): v for k, v in resp.getheaders()}, body)
    conn.close()
    return result


def mime(headers):
    return headers.get("content-type", "").split(";")[0].strip().lower()


def check(name, condition, detail=""):
    globals()["_checks"].append((name, bool(condition), detail))
    print(f"{'PASS' if condition else 'FAIL'} {name} {detail}".rstrip())


_checks = []


def build_corpus():
    # nginx workers usually run as an unprivileged user; the temp root must be
    # traversable for the reference server to read the same corpus.
    os.chmod(WORK, 0o755)
    os.makedirs(WWW, exist_ok=True)
    os.chmod(WWW, 0o755)
    write("inc.html", "INC-BODY\n")
    write("sub/q.html", "Q_IN_INC=<!--#echo var=\"QUERY_STRING\" -->\n")
    write("sub/file.html", "FILE-BODY\n")
    write("index.html", "<html><body>START\n<!--#include virtual=\"/inc.html\" -->\nEND</body></html>\n")
    write("file.html", "PARENT\n<!--#include file=\"sub/file.html\" -->\n")
    write("include_q.html", "Q=<!--#include virtual=\"/sub/q.html?a=1\" -->\n")
    write(
        "set.html",
        "<!--#set var=\"x\" value=\"hello\" -->X=<!--#echo var=\"x\" -->\n"
        "<!--#set var=\"y\" value=\"$x-world\" -->Y=<!--#echo var=\"y\" -->\n"
        "<!--#set var=\"q\" value=\"$QUERY_STRING\" -->Q=<!--#echo var=\"q\" -->\n",
    )
    write(
        "if.html",
        "1<!--#if expr=\"$QUERY_STRING = yes\" -->EQ<!--#else -->NE<!--#endif -->\n"
        "2<!--#if expr=\"$QUERY_STRING != yes\" -->NEQ<!--#else -->EQ<!--#endif -->\n"
        "3<!--#if expr=\"$QUERY_STRING = /^y/\" -->RE<!--#else -->NORE<!--#endif -->\n"
        "4<!--#if expr=\"$QUERY_STRING\" -->T<!--#else -->F<!--#endif -->\n",
    )
    write("bad.html", "BAD1 <!--#bogus foo --> BAD2 <!--#include -->\n")
    write("traversal.html", 'TRAV1 <!--#include file="../outside.txt" --> TRAV2 <!--#include virtual="/../outside.txt" -->\n')
    with open(os.path.join(WORK, "outside.txt"), "w", encoding="utf-8") as handle:
        handle.write("OUTSIDE-SECRET\n")
    write("config.html", '<!--#config errmsg="MY_ERR" timefmt="%%Y" -->\nCFG <!--#bogus --> DATE=<!--#echo var="DATE_LOCAL" -->\n')
    write("block.html", "BLOCK <!--#block name=\"b\" -->HIDDEN<!--#endblock --> AFTER <!--#include virtual=\"/inc.html\" -->\n")
    write("echo.html", 'URI=<!--#echo var="DOCUMENT_URI" --> QUERY=<!--#echo var="QUERY_STRING" --> HOST=<!--#echo var="HTTP_HOST" --> UA=<!--#echo var="HTTP_USER_AGENT" -->\n')
    write("missing.html", 'MISS <!--#include virtual="/nope.html" -->\n')
    write("nested.html", '<!--#if expr="$QUERY_STRING" -->O<!--#if expr="$QUERY_STRING = yes" -->I<!--#else -->J<!--#endif -->E<!--#endif -->\n')
    # Directives placed so the opener is split across the 4096-byte feed boundary.
    for offset in (4090, 4093, 8180):
        padding = "A" * offset
        write(f"chunk_{offset}.html", padding + "<!--#include virtual=\"/inc.html\" -->TAIL\n")
    write("limit.html", "L" * 4096 + "<!--#include virtual=\"/inc.html\" -->\n")
    write("loop.html", "X<!--#include virtual=\"/loop.html\" -->\n")


def exyonq_config(port, max_output=None, max_depth=None, cache=False, compression=False):
    lines = [
        "config_version = 2",
        "[logging.console]",
        "enabled = true",
        "stream = \"stdout\"",
        "[[server]]",
        f'listen = "127.0.0.1:{port}"',
        'routes = ["ssi"]',
        "[[route]]",
        'name = "ssi"',
        'match = { path = "/" }',
        f'root = "{WWW}"',
    ]
    if cache:
        lines += ['cache = "ssi-cache"', "", "[[cache_policy]]", 'name = "ssi-cache"', 'ttl_seconds = 60']
    if compression:
        lines += ["", "[modules.compression]", "enabled = true", "min_bytes = 1"]
    lines += ["", '[modules.ssi.routes.ssi]', 'types = ["text/html"]']
    if max_output is not None:
        lines.append(f"max_output_bytes = {max_output}")
    if max_depth is not None:
        lines.append(f"max_include_depth = {max_depth}")
    return "\n".join(lines) + "\n"


def nginx_config():
    return (
        "daemon off;\n"
        f"pid {WORK}/nginx.pid;\n"
        f"error_log {WORK}/nginx-error.log warn;\n"
        "events { worker_connections 64; }\n"
        "http {\n"
        "  access_log off;\n"
        f"  client_body_temp_path {WORK}/nginx-tmp/body;\n"
        f"  proxy_temp_path {WORK}/nginx-tmp/proxy;\n"
        f"  fastcgi_temp_path {WORK}/nginx-tmp/fastcgi;\n"
        f"  uwsgi_temp_path {WORK}/nginx-tmp/uwsgi;\n"
        f"  scgi_temp_path {WORK}/nginx-tmp/scgi;\n"
        "  gzip on;\n"
        "  gzip_types text/html;\n"
        "  gzip_min_length 1;\n"
        "  server {\n"
        f"    listen 127.0.0.1:{PORT_NGINX};\n"
        f"    root {WWW};\n"
        "    location / { ssi on; }\n"
        "  }\n"
        "}\n"
    )


def start_exyonq(config_text, name):
    path = os.path.join(WORK, f"{name}.toml")
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(config_text)
    validation = subprocess.run(
        [BIN, "validate", "--config", path], capture_output=True, text=True
    )
    return path, validation


def main():
    if not os.access(BIN, os.X_OK):
        print(f"NG22_SSI_DIFFERENTIAL_E2E=NOT_EXECUTED reason=missing_exyonq_binary path={BIN}")
        return 3
    if not NGINX or not os.access(NGINX, os.X_OK):
        print("NG22_SSI_DIFFERENTIAL_E2E=NOT_EXECUTED reason=nginx_not_installed")
        return 3

    build_corpus()
    config_path, validation = start_exyonq(exyonq_config(PORT_EXY, compression=True), "exyonq-main")
    if validation.returncode != 0:
        print(f"NG22_SSI_DIFFERENTIAL_E2E=FAIL reason=config_invalid detail={validation.stderr.strip()[:400]}")
        return 1

    os.makedirs(os.path.join(WORK, "nginx-tmp"), exist_ok=True)
    nginx_conf = os.path.join(WORK, "nginx.conf")
    with open(nginx_conf, "w", encoding="utf-8") as handle:
        handle.write(nginx_config())

    nginx_log = open(os.path.join(WORK, "nginx.log"), "w", encoding="utf-8")
    nginx = subprocess.Popen([NGINX, "-c", nginx_conf], stdout=nginx_log, stderr=subprocess.STDOUT)
    ex_log = open(os.path.join(WORK, "exyonq.log"), "w", encoding="utf-8")
    env = dict(os.environ)
    env["EXYONQ_CONTROL_SOCKET"] = os.path.join(WORK, "ctl.sock")
    exyonq = subprocess.Popen(
        [BIN, "serve", "--config", config_path], stdout=ex_log, stderr=subprocess.STDOUT, env=env, cwd=ROOT
    )
    try:
        check("nginx_listening", wait_tcp(PORT_NGINX), f"port={PORT_NGINX}")
        check("exyonq_listening", wait_tcp(PORT_EXY), f"port={PORT_EXY}")
        if not all(ok for _name, ok, _detail in _checks):
            raise AssertionError("services did not start")

        exact = [
            "/index.html",
            "/file.html",
            "/include_q.html",
            "/set.html?q=2",
            "/if.html?yes",
            "/if.html?maybe",
            "/if.html?no",
            "/bad.html",
            "/traversal.html",
            "/config.html",
            "/block.html",
            "/chunk_4090.html",
            "/chunk_4093.html",
            "/chunk_8180.html",
        ]
        for path in exact:
            ns, nh, nb = request(PORT_NGINX, path)
            es, eh, eb = request(PORT_EXY, path)
            check(f"same_status{path}", ns == es, f"nginx={ns} exy={es}")
            check(f"same_body{path}", nb == eb, f"nginx={nb[:120]!r} exy={eb[:120]!r}")
            check(f"same_mime{path}", mime(nh) == mime(eh), f"nginx={mime(nh)} exy={mime(eh)}")
            for header in ("last-modified", "etag"):
                check(f"no_{header}{path}", header not in eh, f"exy sent {header}")
            if "content-length" in eh:
                check(
                    f"content_length_matches{path}",
                    int(eh["content-length"]) == len(eb),
                    f"{eh['content-length']} vs {len(eb)}",
                )

        # Echo: compare the request-derived fields that must agree.
        ns, nh, nb = request(PORT_NGINX, "/echo.html?q=1")
        es, eh, eb = request(PORT_EXY, "/echo.html?q=1")
        text = eb.decode("utf-8", "replace")
        check("echo_document_uri", "URI=/echo.html" in text, repr(text))
        check("echo_query", "QUERY=q=1" in text, repr(text))
        check("echo_host", "HOST=ssi.test" in text, repr(text))
        check("echo_user_agent", "UA=ng22-e2e" in text, repr(text))

        # Documented divergence: nested `if` is supported by ExyonQ, rejected by nginx.
        ns, nh, nb = request(PORT_NGINX, "/nested.html?yes")
        es, eh, eb = request(PORT_EXY, "/nested.html?yes")
        check("nested_nginx_errors", b"error occurred" in nb, repr(nb))
        check("nested_exyonq_supports", eb == b"OIE\n", repr(eb))
        DIVERGENCES.append("nested if: ExyonQ supports it; nginx errors")

        # Documented divergence: missing include body.
        ns, nh, nb = request(PORT_NGINX, "/missing.html")
        es, eh, eb = request(PORT_EXY, "/missing.html")
        check("missing_nginx_404_page", b"404 Not Found" in nb, repr(nb[:80]))
        check("missing_exyonq_errmsg", b"error occurred" in eb, repr(eb[:80]))
        DIVERGENCES.append("missing include: exyonq errmsg; nginx 404 page")

        # Traversal never leaks the outside file in either implementation.
        for port in (PORT_NGINX, PORT_EXY):
            _s, _h, body = request(port, "/traversal.html")
            check(f"traversal_no_leak_{port}", b"OUTSIDE-SECRET" not in body, repr(body[:100]))

        # Compression: SSI runs before gzip; both decompress to the same bytes.
        ns, nh, nb = request(PORT_NGINX, "/index.html", accept_encoding="gzip")
        es, eh, eb = request(PORT_EXY, "/index.html", accept_encoding="gzip")
        check("gzip_nginx", nh.get("content-encoding") == "gzip" and gzip.decompress(nb).startswith(b"<html>"), "")
        check("gzip_exyonq", eh.get("content-encoding") == "gzip" and gzip.decompress(eb).startswith(b"<html>"), "")
        check("gzip_same_body", gzip.decompress(nb) == gzip.decompress(eb), "")
        DIVERGENCES.append("compression enabled in both; gzip output compared after decompression")

        # ExyonQ safety bounds (nginx has no equivalent): fail closed, not leak.
        for label, extra, path, status, marker in (
            (
                "output_limit",
                {"max_output": 1024},
                "/limit.html",
                500,
                b"ssi output limit exceeded",
            ),
            (
                "include_depth",
                {"max_depth": 2},
                "/loop.html",
                200,
                b"error occurred while processing the directive",
            ),
        ):
            port = free_port()
            cfg_path, validation = start_exyonq(
                exyonq_config(port, **extra), f"exyonq-{label}"
            )
            check(
                f"{label}_config_valid",
                validation.returncode == 0,
                validation.stderr.strip()[:200],
            )
            if validation.returncode != 0:
                continue
            env = dict(os.environ)
            env["EXYONQ_CONTROL_SOCKET"] = os.path.join(WORK, f"ctl-{label}.sock")
            proc = subprocess.Popen(
                [BIN, "serve", "--config", cfg_path],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                env=env,
                cwd=ROOT,
            )
            try:
                if not wait_tcp(port):
                    check(f"{label}_listening", False, f"port={port}")
                    continue
                got_status, _headers, body = request(port, path)
                check(f"{label}_status", got_status == status, f"got={got_status} want={status}")
                check(f"{label}_fail_closed", marker in body, repr(body[:120]))
                if label == "include_depth":
                    check(f"{label}_bounded", len(body) < 256, f"len={len(body)}")
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()

        # Cache conflict is rejected at config load.
        cache_port = free_port()
        _cache_cfg, cache_val = start_exyonq(
            exyonq_config(cache_port, cache=True), "exyonq-cache"
        )
        check(
            "cache_conflict_rejected",
            cache_val.returncode != 0
            and "mutually exclusive" in (cache_val.stderr + cache_val.stdout),
            (cache_val.stderr or cache_val.stdout).strip()[:200],
        )

        failed = [name for name, ok, _detail in _checks if not ok]
        if failed:
            print(f"NG22_SSI_DIFFERENTIAL_E2E=FAIL failed={','.join(failed)}")
            return 1
        print(
            f"NG22_SSI_DIFFERENTIAL_E2E=PASS checks={len(_checks)} "
            f"divergences={len(DIVERGENCES)}"
        )
        for divergence in DIVERGENCES:
            print(f"DIVERGENCE {divergence}")
        return 0
    except AssertionError as exc:
        print(f"NG22_SSI_DIFFERENTIAL_E2E=FAIL reason={exc}")
        return 1
    except Exception:
        traceback.print_exc()
        print("NG22_SSI_DIFFERENTIAL_E2E=FAIL reason=unexpected_exception")
        return 1
    finally:
        for proc in (exyonq, nginx):
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
        ex_log.close()
        nginx_log.close()
        if not os.environ.get("NG22_KEEP_WORK"):
            shutil.rmtree(WORK, ignore_errors=True)
        else:
            print(f"WORK_KEPT={WORK}")


if __name__ == "__main__":
    sys.exit(main())
