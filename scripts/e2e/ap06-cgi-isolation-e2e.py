#!/usr/bin/env python3
"""AP-06 isolation evidence: per-pool CGI runs under two distinct OS users.

This is the supported external-adapter shape: ExyonQ stays unprivileged with
respect to CGI (it only speaks FastCGI), and the privileged supervisor starts
one adapter per pool as the intended user. The test proves that:

  - pool A's CGI runs as user A and pool B's as user B (different UIDs, neither
    of them ExyonQ's UID);
  - each CGI can read its own pool's secret file;
  - neither CGI can read the other pool's secret file (permission isolation).

Limits: this is **per-pool** isolation (one adapter instance per user, as in
the documented `fcgiwrap` deployment), not dynamic per-directory `suexec`
mapping. Requires root to start adapters as other users; otherwise it reports
NOT_EXECUTED.

Prints `AP06_CGI_ISOLATION_E2E=PASS` only when every assertion held.
"""
import http.client
import os
import pwd
import shutil
import socket
import subprocess
import sys
import tempfile
import time

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
BIN = os.environ.get("EXYONQ_BIN", os.path.join(ROOT, "target/debug/exyonq"))
FCGIWRAP = os.environ.get("FCGIWRAP_BIN", shutil.which("fcgiwrap") or "")
RUNUSER = shutil.which("runuser") or shutil.which("setpriv") or ""
USERS = [u.strip() for u in os.environ.get("AP06_ISOLATION_USERS", "www-data,nobody").split(",") if u.strip()]
WORK = tempfile.mkdtemp(prefix="exyonq-ap06-iso-")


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


def request(port, path, timeout=8.0):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    conn.request("GET", path, headers={"Host": "localhost"})
    resp = conn.getresponse()
    body = resp.read().decode("utf-8", "replace")
    conn.close()
    return resp.status, body


def start_adapter(user, port, log_path):
    log = open(log_path, "w", encoding="utf-8")
    argv = [RUNUSER, "-u", user, "--", FCGIWRAP, "-f", "-c", "1", "-s", f"tcp:127.0.0.1:{port}"]
    return subprocess.Popen(argv, stdout=log, stderr=subprocess.STDOUT), log


def main():
    if os.geteuid() != 0:
        print("AP06_CGI_ISOLATION_E2E=NOT_EXECUTED reason=not_root")
        return 3
    if not RUNUSER:
        print("AP06_CGI_ISOLATION_E2E=NOT_EXECUTED reason=runuser_not_installed")
        return 3
    if not FCGIWRAP or not os.access(FCGIWRAP, os.X_OK):
        print("AP06_CGI_ISOLATION_E2E=NOT_EXECUTED reason=fcgiwrap_not_installed")
        return 3
    if not os.access(BIN, os.X_OK):
        print(f"AP06_CGI_ISOLATION_E2E=NOT_EXECUTED reason=missing_binary path={BIN}")
        return 3
    if len(USERS) != 2:
        print(f"AP06_CGI_ISOLATION_E2E=NOT_EXECUTED reason=need_two_users got={USERS}")
        return 3
    try:
        uids = [pwd.getpwnam(u).pw_uid for u in USERS]
    except KeyError as exc:
        print(f"AP06_CGI_ISOLATION_E2E=NOT_EXECUTED reason=missing_user {exc}")
        return 3
    if uids[0] == uids[1]:
        print("AP06_CGI_ISOLATION_E2E=NOT_EXECUTED reason=users_share_uid")
        return 3

    os.chmod(WORK, 0o755)
    roots = [os.path.join(WORK, "a"), os.path.join(WORK, "b")]
    sides = ["a", "b"]
    secrets = [os.path.join(roots[i], sides[i], "secret.txt") for i in range(2)]
    for index, (root, secret, user) in enumerate(zip(roots, secrets, USERS)):
        os.makedirs(os.path.join(root, sides[index]), exist_ok=True)
        os.chmod(root, 0o755)
        os.chmod(os.path.join(root, sides[index]), 0o755)
        with open(secret, "w", encoding="utf-8") as handle:
            handle.write(f"{user}-secret\n")
        os.chown(secret, pwd.getpwnam(user).pw_uid, pwd.getpwnam(user).pw_gid)
        os.chmod(secret, 0o600)

    for index, (root, secret) in enumerate(zip(roots, secrets)):
        own, other = secret, secrets[1 - index]
        script = os.path.join(root, sides[index], f"whoami_{index}.cgi")
        with open(script, "w", encoding="utf-8") as handle:
            handle.write(
                "#!/bin/sh\n"
                "printf 'Content-Type: text/plain\\r\\n\\r\\n'\n"
                "printf 'uid=%s\\n' \"$(id -u)\"\n"
                "printf 'user=%s\\n' \"$(id -un)\"\n"
                f"if cat '{own}' >/dev/null 2>&1; then printf 'own_read=ok\\n'; else printf 'own_read=denied\\n'; fi\n"
                f"if cat '{other}' >/dev/null 2>&1; then printf 'cross_read=ok\\n'; else printf 'cross_read=denied\\n'; fi\n"
            )
        os.chmod(script, 0o755)

    ports = [free_port(), free_port()]
    ex_port = free_port()
    cfg = os.path.join(WORK, "exyonq.toml")
    with open(cfg, "w", encoding="utf-8") as handle:
        handle.write(
            "config_version = 2\n\n"
            '[logging.console]\nenabled = true\nstream = "stdout"\n\n'
            "[[server]]\n"
            f'listen = "127.0.0.1:{ex_port}"\n'
            'routes = ["r0", "r1"]\n\n'
        )
        for index in range(2):
            handle.write(
                "[[route]]\n"
                f'name = "r{index}"\n'
                f'match = {{ path = "/{sides[index]}" }}\n'
                f'fastcgi = "p{index}"\n\n'
                "[[fcgi_pool]]\n"
                f'name = "p{index}"\n'
                f'address = "127.0.0.1:{ports[index]}"\n'
                'transport = "tcp"\n'
                f'document_root = "{roots[index]}"\n'
                "max_concurrency = 2\n"
                'script_extensions = [".cgi"]\n'
                "total_timeout_ms = 5000\n\n"
            )
    val = subprocess.run([BIN, "validate", "--config", cfg], capture_output=True, text=True)
    print(f"VALIDATE rc={val.returncode} {val.stdout.strip()}")
    if val.returncode != 0:
        print(f"AP06_CGI_ISOLATION_E2E=FAIL reason=config_invalid detail={val.stderr.strip()[:400]}")
        return 1

    adapters = []
    logs = []
    ex = None
    ex_log = None
    checks = []

    def check(name, condition, detail=""):
        checks.append((name, bool(condition), detail))
        print(f"{'PASS' if condition else 'FAIL'} {name} {detail}".rstrip())

    try:
        for index, user in enumerate(USERS):
            proc, log = start_adapter(user, ports[index], os.path.join(WORK, f"fcgi{index}.log"))
            adapters.append(proc)
            logs.append(log)
        ex_log = open(os.path.join(WORK, "exyonq.log"), "w", encoding="utf-8")
        ex_env = dict(os.environ)
        ex_env["EXYONQ_CONTROL_SOCKET"] = os.path.join(WORK, "ctl.sock")
        ex = subprocess.Popen(
            [BIN, "serve", "--config", cfg], stdout=ex_log, stderr=subprocess.STDOUT, env=ex_env, cwd=ROOT
        )
        check("exyonq_listening", wait_tcp(ex_port), f"port={ex_port}")
        check("adapter_a_listening", wait_tcp(ports[0]), USERS[0])
        check("adapter_b_listening", wait_tcp(ports[1]), USERS[1])
        if not all(ok for _n, ok, _d in checks):
            for name in ("exyonq.log", "fcgi0.log", "fcgi1.log"):
                path = os.path.join(WORK, name)
                try:
                    with open(path, encoding="utf-8", errors="replace") as handle:
                        print(f"--- {name} ---\n{handle.read()[-2000:]}")
                except OSError:
                    pass
            raise AssertionError("services did not start")

        results = []
        for index in range(2):
            status, text = request(ex_port, f"/{sides[index]}/whoami_{index}.cgi")
            print(f"POOL_{index} status={status} body={text.strip()!r}")
            check(f"pool_{index}_status", status == 200, f"status={status}")
            fields = dict(line.split("=", 1) for line in text.strip().splitlines() if "=" in line)
            results.append(fields)
            check(
                f"pool_{index}_uid",
                fields.get("uid") == str(uids[index]),
                f"expected={uids[index]} got={fields.get('uid')}",
            )
            check(f"pool_{index}_user", fields.get("user") == USERS[index], f"got={fields.get('user')}")
            check(f"pool_{index}_not_exyonq_uid", fields.get("uid") != str(os.geteuid()), f"exyonq_uid={os.geteuid()}")
            check(f"pool_{index}_own_read", fields.get("own_read") == "ok", f"got={fields.get('own_read')}")
            check(f"pool_{index}_cross_read_denied", fields.get("cross_read") == "denied", f"got={fields.get('cross_read')}")

        check("users_are_distinct", results[0].get("uid") != results[1].get("uid"))

        failed = [name for name, ok, _detail in checks if not ok]
        if failed:
            print(f"AP06_CGI_ISOLATION_E2E=FAIL failed={','.join(failed)}")
            return 1
        print(f"AP06_CGI_ISOLATION_E2E=PASS checks={len(checks)} users={USERS}")
        return 0
    except AssertionError as exc:
        print(f"AP06_CGI_ISOLATION_E2E=FAIL reason={exc}")
        return 1
    finally:
        procs = [p for p in [ex, *adapters] if p is not None]
        for proc in procs:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
        if ex_log is not None:
            ex_log.close()
        for log in logs:
            log.close()
        if not os.environ.get("AP06_KEEP_WORK"):
            shutil.rmtree(WORK, ignore_errors=True)
        else:
            print(f"WORK_KEPT={WORK}")


if __name__ == "__main__":
    sys.exit(main())
