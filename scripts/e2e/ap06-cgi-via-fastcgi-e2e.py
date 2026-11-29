#!/usr/bin/env python3
"""AP-06 evidence: CGI scripts run behind a FastCGI adapter (the documented
alternative to a forking CGI/`suexec` runner).

Real components: PHP's CGI/FastCGI binary (`php-cgi -b`, the reference CGI
runtime with a FastCGI listener), the `exyonq` binary from this tree as the
FastCGI gateway, and a real `.php` script on disk.

Journey:
  1. `GET /hello.php?x=1` reaches the script through `[[fcgi_pool]]` and the
     script sees the CGI meta-variables (method, URI);
  2. a non-executable file (`.txt`) is refused by the extension allowlist, so
     the gateway never executes arbitrary files.

Prints `AP06_CGI_FASTCGI_E2E=PASS` only when every assertion held.
"""
import http.client
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time

ROOT = subprocess.run(
    ["git", "rev-parse", "--show-toplevel"], capture_output=True, text=True, check=True
).stdout.strip()
BIN = os.environ.get("EXYONQ_BIN", os.path.join(ROOT, "target/debug/exyonq"))
PHP_CGI = os.environ.get("PHP_CGI", shutil.which("php-cgi") or "")
WORK = tempfile.mkdtemp(prefix="exyonq-ap06-")


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


PORT = free_port()
FCGI_PORT = free_port()
DOCROOT = os.path.join(WORK, "www")


def wait_tcp(port, timeout=10.0):
    end = time.time() + timeout
    while time.time() < end:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return True
        except OSError:
            time.sleep(0.05)
    return False


def request(path, timeout=8.0):
    conn = http.client.HTTPConnection("127.0.0.1", PORT, timeout=timeout)
    conn.request("GET", path, headers={"Host": "localhost"})
    resp = conn.getresponse()
    body = resp.read()
    conn.close()
    return resp.status, resp.getheader("Content-Type"), body


def main():
    if not os.access(BIN, os.X_OK):
        print(f"AP06_CGI_FASTCGI_E2E=NOT_EXECUTED reason=missing_binary path={BIN}")
        return 3
    if not PHP_CGI or not os.access(PHP_CGI, os.X_OK):
        print("AP06_CGI_FASTCGI_E2E=NOT_EXECUTED reason=php-cgi_not_installed")
        return 3

    os.makedirs(DOCROOT, exist_ok=True)
    with open(os.path.join(DOCROOT, "hello.php"), "w", encoding="utf-8") as handle:
        handle.write(
            "<?php\n"
            'header("Content-Type: text/plain");\n'
            'echo "cgi-via-fastcgi ok method=" . $_SERVER["REQUEST_METHOD"]'
            ' . " uri=" . $_SERVER["REQUEST_URI"] . "\\n";\n'
        )
    with open(os.path.join(DOCROOT, "readme.txt"), "w", encoding="utf-8") as handle:
        handle.write("not an executable script\n")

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
            'fastcgi = "php"\n\n'
            "[[fcgi_pool]]\n"
            'name = "php"\n'
            f'address = "127.0.0.1:{FCGI_PORT}"\n'
            'transport = "tcp"\n'
            f'document_root = "{DOCROOT}"\n'
            "max_concurrency = 4\n"
            'script_extensions = [".php"]\n'
        )
    val = subprocess.run([BIN, "validate", "--config", cfg], capture_output=True, text=True)
    print(f"VALIDATE rc={val.returncode} {val.stdout.strip()}")
    if val.returncode != 0:
        raise AssertionError("config did not validate")

    php_log = open(os.path.join(WORK, "php-cgi.log"), "w", encoding="utf-8")
    php = subprocess.Popen(
        [PHP_CGI, "-b", f"127.0.0.1:{FCGI_PORT}"],
        stdout=php_log,
        stderr=subprocess.STDOUT,
        env={**os.environ, "PHP_FCGI_CHILDREN": "1", "PHP_FCGI_MAX_REQUESTS": "0"},
    )
    ex_log = open(os.path.join(WORK, "exyonq.log"), "w", encoding="utf-8")
    ex_env = dict(os.environ)
    ex_env["EXYONQ_CONTROL_SOCKET"] = os.path.join(WORK, "ctl.sock")
    ex = subprocess.Popen(
        [BIN, "serve", "--config", cfg],
        stdout=ex_log,
        stderr=subprocess.STDOUT,
        env=ex_env,
        cwd=ROOT,
    )
    try:
        assert wait_tcp(PORT), "ExyonQ did not listen"
        assert wait_tcp(FCGI_PORT), "php-cgi FastCGI listener did not start"

        status, content_type, body = request("/hello.php?x=1")
        text = body.decode("utf-8", "replace")
        print(f"PHP_OK status={status} content_type={content_type} body={text.strip()!r}")
        assert status == 200, status
        assert "cgi-via-fastcgi ok" in text, text
        assert "method=GET" in text, text
        assert "uri=/hello.php?x=1" in text, text

        status, _ct, body = request("/readme.txt")
        print(f"NON_SCRIPT_REFUSED status={status} body={body[:80]!r}")
        assert status in (403, 404), f"non-.php file must not execute: {status}"

        print("AP06_CGI_FASTCGI_E2E=PASS")
        return 0
    finally:
        for proc in (ex, php):
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
        ex_log.close()
        php_log.close()
        shutil.rmtree(WORK, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
