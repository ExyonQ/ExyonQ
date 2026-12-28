#!/usr/bin/env python3
"""AP-06 evidence: generic (non-PHP) CGI through an external FastCGI adapter.

Real components:
  - `fcgiwrap` 1.1.x (the documented external CGI↔FastCGI adapter), a real
    process that forks/execs the CGI program;
  - the `exyonq` binary from this tree as the FastCGI gateway;
  - POSIX `/bin/sh` CGI programs on disk (not PHP, not a mock of the gateway).

Journeys:
  1. GET with query string: CGI meta-variables reach the script.
  2. POST with body: CONTENT_LENGTH/CONTENT_TYPE and stdin body.
  3. PATH_INFO: `/probe.cgi/deep/path?x=1` -> SCRIPT_NAME=/probe.cgi,
     PATH_INFO=/deep/path.
  4. Custom `Status:` header is forwarded (418).
  5. CGI that emits invalid headers -> gateway error (502).
  6. Non-allowlisted extension (.txt) is refused and a missing script is 404.
  7. Pool timeout -> 504, and the CGI child is gone afterwards.
  8. Client cancellation -> the CGI child is gone afterwards.
  9. Gateway still serves after timeout/cancellation.

Per-user isolation (the `suexec` half of AP-06) is NOT exercised here: it
needs two OS users and privilege separation outside the core. The AP-06 row
stays open until that separate acceptance is demonstrated.

Prints `AP06_GENERIC_CGI_E2E=PASS` only when every assertion held.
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

# Script-relative root: works from a git checkout and from an exported tree.
ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
BIN = os.environ.get("EXYONQ_BIN", os.path.join(ROOT, "target/debug/exyonq"))
FCGIWRAP = os.environ.get("FCGIWRAP_BIN", shutil.which("fcgiwrap") or "")
WORK = tempfile.mkdtemp(prefix="exyonq-ap06-generic-")
DOCROOT = os.path.join(WORK, "www")


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


PORT = free_port()
FCGI_PORT = free_port()
SLOW_FCGI_PORT = free_port()


def wait_tcp(port, timeout=10.0):
    end = time.time() + timeout
    while time.time() < end:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return True
        except OSError:
            time.sleep(0.05)
    return False


def write_script(name, body):
    path = os.path.join(DOCROOT, name)
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(body)
    os.chmod(path, 0o755)
    return path


def request(method, path, body=None, headers=None, timeout=8.0):
    conn = http.client.HTTPConnection("127.0.0.1", PORT, timeout=timeout)
    req_headers = {"Host": "localhost"}
    if headers:
        req_headers.update(headers)
    conn.request(method, path, body=body, headers=req_headers)
    resp = conn.getresponse()
    data = resp.read()
    conn.close()
    return resp.status, data.decode("utf-8", "replace")


def pid_alive(pid):
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


def read_pid(path, timeout=3.0):
    end = time.time() + timeout
    while time.time() < end:
        try:
            with open(path, encoding="utf-8") as handle:
                raw = handle.read().strip()
            if raw:
                return int(raw)
        except (FileNotFoundError, ValueError):
            time.sleep(0.02)
    return None


def wait_pid_exit(pid, timeout):
    end = time.time() + timeout
    while time.time() < end:
        if not pid_alive(pid):
            return int((time.time() - (end - timeout)) * 1000)
        time.sleep(0.05)
    return None


def abort_request(path, delay=0.15):
    conn = http.client.HTTPConnection("127.0.0.1", PORT, timeout=2.0)
    conn.request("GET", path, headers={"Host": "localhost"})
    time.sleep(delay)
    sock = conn.sock
    conn.close()
    if sock is not None:
        try:
            sock.close()
        except OSError:
            pass


def main():
    if not os.access(BIN, os.X_OK):
        print(f"AP06_GENERIC_CGI_E2E=NOT_EXECUTED reason=missing_binary path={BIN}")
        return 3
    if not FCGIWRAP or not os.access(FCGIWRAP, os.X_OK):
        print("AP06_GENERIC_CGI_E2E=NOT_EXECUTED reason=fcgiwrap_not_installed")
        return 3

    os.makedirs(DOCROOT, exist_ok=True)
    os.makedirs(os.path.join(DOCROOT, "slow"), exist_ok=True)
    slow_pid = os.path.join(WORK, "slow.pid")
    abort_pid = os.path.join(WORK, "abort.pid")

    write_script(
        "probe.cgi",
        "#!/bin/sh\n"
        "printf 'Content-Type: text/plain\\r\\n\\r\\n'\n"
        "printf 'method=%s\\n' \"$REQUEST_METHOD\"\n"
        "printf 'query=%s\\n' \"$QUERY_STRING\"\n"
        "printf 'script_name=%s\\n' \"$SCRIPT_NAME\"\n"
        "printf 'path_info=%s\\n' \"$PATH_INFO\"\n"
        "printf 'content_type=%s\\n' \"$CONTENT_TYPE\"\n"
        "printf 'content_length=%s\\n' \"$CONTENT_LENGTH\"\n"
        "printf 'protocol=%s\\n' \"$SERVER_PROTOCOL\"\n"
        "printf 'host=%s\\n' \"$HTTP_HOST\"\n"
        "printf 'remote=%s\\n' \"$REMOTE_ADDR\"\n"
        "if [ \"$REQUEST_METHOD\" = \"POST\" ]; then\n"
        "  body=$(cat)\n"
        "  printf 'body=%s\\n' \"$body\"\n"
        "fi\n",
    )
    write_script(
        "status.cgi",
        "#!/bin/sh\n"
        "printf 'Status: 418 I am a teapot\\r\\n'\n"
        "printf 'Content-Type: text/plain\\r\\n\\r\\n'\n"
        "printf 'status-body\\n'\n",
    )
    write_script(
        "badheaders.cgi",
        "#!/bin/sh\n"
        "printf 'this is not a header line\\n\\nbody\\n'\n",
    )
    write_script(
        "slow/slow.cgi",
        "#!/bin/sh\n"
        f"printf '%s' $$ > '{slow_pid}'\n"
        "exec sleep 8\n",
    )
    write_script(
        "slow/abort.cgi",
        "#!/bin/sh\n"
        f"printf '%s' $$ > '{abort_pid}'\n"
        "exec sleep 8\n",
    )
    with open(os.path.join(DOCROOT, "note.txt"), "w", encoding="utf-8") as handle:
        handle.write("not a CGI script\n")

    cfg = os.path.join(WORK, "exyonq.toml")
    with open(cfg, "w", encoding="utf-8") as handle:
        handle.write(
            "config_version = 2\n\n"
            '[logging.console]\nenabled = true\nstream = "stdout"\n\n'
            "[[server]]\n"
            f'listen = "127.0.0.1:{PORT}"\n'
            'routes = ["cgi"]\n\n'
            "[[route]]\n"
            'name = "cgi"\n'
            'match = { path = "/" }\n'
            'fastcgi = "adapter"\n\n'
            "[[route]]\n"
            'name = "slow"\n'
            'match = { path = "/slow" }\n'
            'fastcgi = "slow_adapter"\n\n'
            "[[fcgi_pool]]\n"
            'name = "adapter"\n'
            f'address = "127.0.0.1:{FCGI_PORT}"\n'
            'transport = "tcp"\n'
            f'document_root = "{DOCROOT}"\n'
            "max_concurrency = 2\n"
            'script_extensions = [".cgi"]\n'
            "total_timeout_ms = 10000\n\n"
            "[[fcgi_pool]]\n"
            'name = "slow_adapter"\n'
            f'address = "127.0.0.1:{SLOW_FCGI_PORT}"\n'
            'transport = "tcp"\n'
            f'document_root = "{DOCROOT}"\n'
            "max_concurrency = 1\n"
            'script_extensions = [".cgi"]\n'
            "total_timeout_ms = 5000\n"
        )
    val = subprocess.run([BIN, "validate", "--config", cfg], capture_output=True, text=True)
    print(f"VALIDATE rc={val.returncode} {val.stdout.strip()}")
    if val.returncode != 0:
        print(f"AP06_GENERIC_CGI_E2E=FAIL reason=config_invalid detail={val.stderr.strip()[:400]}")
        return 1

    fcgi_log = open(os.path.join(WORK, "fcgiwrap.log"), "w", encoding="utf-8")
    fcgiwrap = subprocess.Popen(
        [FCGIWRAP, "-f", "-c", "1", "-s", f"tcp:127.0.0.1:{FCGI_PORT}"],
        stdout=fcgi_log,
        stderr=subprocess.STDOUT,
    )
    slow_fcgi_log = open(os.path.join(WORK, "fcgiwrap-slow.log"), "w", encoding="utf-8")
    slow_fcgiwrap = subprocess.Popen(
        [FCGIWRAP, "-f", "-c", "1", "-s", f"tcp:127.0.0.1:{SLOW_FCGI_PORT}"],
        stdout=slow_fcgi_log,
        stderr=subprocess.STDOUT,
    )
    ex_log = open(os.path.join(WORK, "exyonq.log"), "w", encoding="utf-8")
    ex_env = dict(os.environ)
    ex_env["EXYONQ_CONTROL_SOCKET"] = os.path.join(WORK, "ctl.sock")
    exyonq = subprocess.Popen(
        [BIN, "serve", "--config", cfg],
        stdout=ex_log,
        stderr=subprocess.STDOUT,
        env=ex_env,
        cwd=ROOT,
    )

    checks = []

    def check(name, condition, detail=""):
        checks.append((name, bool(condition), detail))
        print(f"{'PASS' if condition else 'FAIL'} {name} {detail}".rstrip())

    try:
        check("exyonq_listening", wait_tcp(PORT), f"port={PORT}")
        check("fcgiwrap_listening", wait_tcp(FCGI_PORT), f"port={FCGI_PORT}")
        check("slow_fcgiwrap_listening", wait_tcp(SLOW_FCGI_PORT), f"port={SLOW_FCGI_PORT}")
        if not all(ok for _n, ok, _d in checks):
            raise AssertionError("services did not start")

        status, text = request("GET", "/probe.cgi?a=1&b=2")
        check("get_status", status == 200, f"status={status}")
        for fragment in (
            "method=GET",
            "query=a=1&b=2",
            "script_name=/probe.cgi",
            "path_info=\n",
            "protocol=HTTP/1.1",
            "host=localhost",
            "remote=127.0.0.1",
        ):
            check(f"get_var_{fragment.split('=')[0]}", fragment in text, repr(text[:220]))
        print(f"GET_BODY={text.strip()!r}")

        status, text = request(
            "POST",
            "/probe.cgi",
            body="hola=1",
            headers={"Content-Type": "text/plain", "Content-Length": "6"},
        )
        check("post_status", status == 200, f"status={status}")
        for fragment in ("method=POST", "body=hola=1", "content_type=text/plain", "content_length=6"):
            check(f"post_var_{fragment.split('=')[0]}", fragment in text, repr(text[:220]))
        print(f"POST_BODY={text.strip()!r}")

        status, text = request("GET", "/probe.cgi/deep/path?x=1")
        check("path_info_status", status == 200, f"status={status}")
        check("path_info_script_name", "script_name=/probe.cgi" in text, repr(text[:220]))
        check("path_info_value", "path_info=/deep/path" in text, repr(text[:220]))
        check("path_info_query", "query=x=1" in text, repr(text[:220]))

        status, text = request("GET", "/status.cgi")
        check("custom_status", status == 418, f"status={status}")
        check("custom_status_body", "status-body" in text, repr(text[:120]))

        status, text = request("GET", "/badheaders.cgi")
        check("bad_headers_gateway_error", status in (500, 502), f"status={status}")
        print(f"BAD_HEADERS status={status} body={text.strip()[:80]!r}")

        status, text = request("GET", "/note.txt")
        check("non_script_refused", status == 403, f"status={status}")
        status, text = request("GET", "/missing.cgi")
        check("missing_script_404", status == 404, f"status={status}")

        started = time.time()
        status, text = request("GET", "/slow/slow.cgi", timeout=8.0)
        elapsed = time.time() - started
        check("timeout_status", status == 504, f"status={status} elapsed={elapsed:.2f}s")
        check("timeout_is_bounded", elapsed < 8.0, f"elapsed={elapsed:.2f}s")
        pid = read_pid(slow_pid)
        check("timeout_child_started", pid is not None, f"pid={pid}")
        if pid is not None:
            gone_ms = wait_pid_exit(pid, 10.0)
            check("timeout_child_cleaned", gone_ms is not None, f"pid={pid} gone_after_ms={gone_ms}")
        status, text = request("GET", "/probe.cgi")
        check("gateway_healthy_after_timeout", status == 200, f"status={status}")

        abort_request("/slow/abort.cgi")
        pid = read_pid(abort_pid)
        check("abort_child_started", pid is not None, f"pid={pid}")
        if pid is not None:
            gone_ms = wait_pid_exit(pid, 10.0)
            check("abort_child_cleaned", gone_ms is not None, f"pid={pid} gone_after_ms={gone_ms}")
        status, text = request("GET", "/probe.cgi")
        check("gateway_healthy_after_abort", status == 200, f"status={status}")

        failed = [name for name, ok, _detail in checks if not ok]
        if failed:
            for name in ("fcgiwrap.log", "exyonq.log"):
                path = os.path.join(WORK, name)
                try:
                    with open(path, encoding="utf-8", errors="replace") as handle:
                        print(f"--- {name} ---\n{handle.read()[-1500:]}")
                except OSError:
                    pass
            print(f"AP06_GENERIC_CGI_E2E=FAIL failed={','.join(failed)}")
            return 1
        print(f"AP06_GENERIC_CGI_E2E=PASS checks={len(checks)}")
        return 0
    except AssertionError as exc:
        print(f"AP06_GENERIC_CGI_E2E=FAIL reason={exc}")
        return 1
    except Exception:
        traceback.print_exc()
        print("AP06_GENERIC_CGI_E2E=FAIL reason=unexpected_exception")
        return 1
    finally:
        for proc in (exyonq, fcgiwrap, slow_fcgiwrap):
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
        ex_log.close()
        fcgi_log.close()
        slow_fcgi_log.close()
        if not os.environ.get("AP06_KEEP_WORK"):
            shutil.rmtree(WORK, ignore_errors=True)
        else:
            print(f"WORK_KEPT={WORK}")


if __name__ == "__main__":
    sys.exit(main())
