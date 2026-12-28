#!/usr/bin/env python3
"""AP-06 evidence: CGI via FastCGI with per-directory privilege separation.

Real components:
  - ``scripts/e2e/support/reference_cgi_adapter.py`` (this tree), a reference
    FastCGI responder that runs the CGI named by ``SCRIPT_FILENAME`` and, with
    ``--suexec``, runs it as the *owner* of the script file;
  - the real ``exyonq`` binary from this tree as the FastCGI gateway;
  - two unprivileged OS users and plain ``/bin/sh`` CGI programs on disk.

Journeys:
  1. ``/a/whoami.cgi`` and ``/b/whoami.cgi`` both answer 200, each one runs as
     the owner of its own script (distinct UIDs, neither is ExyonQ's UID);
  2. each CGI reads its own 0600 secret and is denied the other pool's secret;
  3. ``GET /slow.cgi`` -> 504 at the pool timeout (~2 s) and the adapter kills
     the CGI promptly after the gateway drops the socket;
  4. an HTTP client that aborts mid-request also gets its CGI killed promptly;
  5. the gateway keeps serving after both events.

The adapter itself does the setuid, so only ``euid == 0`` is required (no
``runuser``/``fcgiwrap``). Users come from ``AP06_ISOLATION_USERS`` (default
``www-data,nobody``); if they do not exist the run reports NOT_EXECUTED.

Exit codes: 0 PASS, 1 FAIL, 3 NOT_EXECUTED. Prints
``AP06_SUEXEC_REFERENCE_E2E=PASS|FAIL|NOT_EXECUTED``.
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
import traceback

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
BIN = os.environ.get("EXYONQ_BIN", os.path.join(ROOT, "target/debug/exyonq"))
ADAPTER = os.path.join(os.path.dirname(__file__), "support", "reference_cgi_adapter.py")
USERS = [u.strip() for u in os.environ.get("AP06_ISOLATION_USERS", "www-data,nobody").split(",") if u.strip()]
WORK = tempfile.mkdtemp(prefix="exyonq-ap06-suexec-")
DOCROOT = os.path.realpath(os.path.join(WORK, "www"))
PID_DIR = os.path.join(WORK, "pids")
SLOW_PID = os.path.join(PID_DIR, "slow.pid")
ABORT_PID = os.path.join(PID_DIR, "abort.pid")


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def wait_tcp(port, timeout=15.0):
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
    conn.request(
        "GET",
        path,
        headers={"Host": "localhost", "User-Agent": "exyonq-ap06-suexec-e2e/1"},
    )
    resp = conn.getresponse()
    body = resp.read().decode("utf-8", "replace")
    conn.close()
    return resp.status, body


def abort_request(port, path, delay=0.2):
    """Open a GET, then close the client socket mid-request. Returns the close time."""
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=2.0)
    conn.request(
        "GET",
        path,
        headers={"Host": "localhost", "User-Agent": "exyonq-ap06-suexec-e2e/1"},
    )
    time.sleep(delay)
    sock = conn.sock
    conn.close()
    closed_at = time.time()
    if sock is not None:
        try:
            sock.close()
        except OSError:
            pass
    return closed_at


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
    start = time.time()
    end = start + timeout
    while time.time() < end:
        if not pid_alive(pid):
            return int((time.time() - start) * 1000)
        time.sleep(0.02)
    return None


def write_script(path, body, user, mode=0o755):
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(body)
    uid = pwd.getpwnam(user).pw_uid
    gid = pwd.getpwnam(user).pw_gid
    os.chown(path, uid, gid)
    os.chmod(path, mode)


def quote(value):
    return '"' + str(value).replace("\\", "\\\\").replace('"', '\\"') + '"'


def not_executed(reason):
    print(f"AP06_SUEXEC_REFERENCE_E2E=NOT_EXECUTED reason={reason}")
    shutil.rmtree(WORK, ignore_errors=True)
    return 3


def main():
    if not os.access(BIN, os.X_OK):
        return not_executed(f"missing_binary path={BIN}")
    if not os.access(ADAPTER, os.R_OK):
        return not_executed(f"missing_adapter path={ADAPTER}")
    if os.geteuid() != 0:
        return not_executed(f"not_root euid={os.geteuid()}")
    if len(USERS) != 2 or USERS[0] == USERS[1]:
        return not_executed(f"need_two_users got={USERS}")
    try:
        users = [pwd.getpwnam(name) for name in USERS]
    except KeyError as exc:
        return not_executed(f"missing_user {exc}")
    if len({entry.pw_uid for entry in users}) != 2:
        return not_executed("users_share_uid")
    if any(entry.pw_uid == 0 for entry in users):
        return not_executed("user_is_root")

    os.chmod(WORK, 0o755)
    os.makedirs(DOCROOT, exist_ok=True)
    os.chmod(DOCROOT, 0o755)
    os.makedirs(PID_DIR, exist_ok=True)
    os.chown(PID_DIR, users[0].pw_uid, users[0].pw_gid)
    os.chmod(PID_DIR, 0o755)

    sides = ["a", "b"]
    secrets = []
    for index, side in enumerate(sides):
        side_dir = os.path.join(DOCROOT, side)
        os.makedirs(side_dir, exist_ok=True)
        os.chmod(side_dir, 0o755)
        own = os.path.join(side_dir, "secret.txt")
        with open(own, "w", encoding="utf-8") as handle:
            handle.write(f"{USERS[index]}-secret\n")
        os.chown(own, users[index].pw_uid, users[index].pw_gid)
        os.chmod(own, 0o600)
        secrets.append(own)

    for index, side in enumerate(sides):
        own, other = secrets[index], secrets[1 - index]
        whoami = (
            "#!/bin/sh\n"
            "printf 'Content-Type: text/plain\\r\\n\\r\\n'\n"
            "printf 'uid=%s\\n' \"$(id -u)\"\n"
            "printf 'user=%s\\n' \"$(id -un)\"\n"
            f"if cat {quote(own)} >/dev/null 2>&1; then printf 'own_read=ok\\n'; "
            "else printf 'own_read=denied\\n'; fi\n"
            f"if cat {quote(other)} >/dev/null 2>&1; then printf 'cross_read=ok\\n'; "
            "else printf 'cross_read=denied\\n'; fi\n"
        )
        write_script(os.path.join(DOCROOT, side, "whoami.cgi"), whoami, USERS[index])

    write_script(
        os.path.join(DOCROOT, "slow.cgi"),
        "#!/bin/sh\n" f"printf '%s' $$ > {quote(SLOW_PID)}\n" "exec sleep 30\n",
        USERS[0],
    )
    write_script(
        os.path.join(DOCROOT, "abort.cgi"),
        "#!/bin/sh\n" f"printf '%s' $$ > {quote(ABORT_PID)}\n" "exec sleep 30\n",
        USERS[0],
    )

    ex_port = free_port()
    fcgi_port = free_port()
    cfg = os.path.join(WORK, "exyonq.toml")
    with open(cfg, "w", encoding="utf-8") as handle:
        handle.write(
            "config_version = 2\n\n"
            '[logging.console]\nenabled = true\nstream = "stdout"\n\n'
            "[[server]]\n"
            f'listen = "127.0.0.1:{ex_port}"\n'
            'routes = ["cgi"]\n\n'
            "[[route]]\n"
            'name = "cgi"\n'
            'match = { path = "/" }\n'
            'fastcgi = "adapter"\n\n'
            "[[fcgi_pool]]\n"
            'name = "adapter"\n'
            f'address = "127.0.0.1:{fcgi_port}"\n'
            'transport = "tcp"\n'
            f'document_root = {quote(DOCROOT)}\n'
            "max_concurrency = 2\n"
            'script_extensions = [".cgi"]\n'
            "total_timeout_ms = 2000\n"
        )

    adapter_argv = [
        sys.executable,
        ADAPTER,
        "--host",
        "127.0.0.1",
        "--port",
        str(fcgi_port),
        "--suexec",
        "--log",
        os.path.join(WORK, "adapter.log"),
    ]
    exyonq_argv = [BIN, "serve", "--config", cfg]
    print(f"PLATFORM={sys.platform} euid={os.geteuid()} users={USERS} uids={[u.pw_uid for u in users]}")
    print(f"DOCROOT={DOCROOT}")
    print("ADAPTER_CMD=" + " ".join(adapter_argv))
    print("EXYONQ_CMD=" + " ".join(exyonq_argv))

    val = subprocess.run([BIN, "validate", "--config", cfg], capture_output=True, text=True)
    print(f"VALIDATE rc={val.returncode} {val.stdout.strip()}")
    if val.returncode != 0:
        print(f"AP06_SUEXEC_REFERENCE_E2E=FAIL reason=config_invalid detail={val.stderr.strip()[:400]}")
        shutil.rmtree(WORK, ignore_errors=True)
        return 1

    checks = []

    def check(name, condition, detail=""):
        checks.append((name, bool(condition), detail))
        print(f"{'PASS' if condition else 'FAIL'} {name} {detail}".rstrip())

    adapter = None
    exyonq = None
    adapter_log = None
    exyonq_log = None
    try:
        adapter_log = open(os.path.join(WORK, "adapter.stdout"), "w", encoding="utf-8")
        adapter = subprocess.Popen(
            adapter_argv,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
        ready_line = ""
        deadline = time.time() + 10.0
        while time.time() < deadline:
            ready_line = adapter.stdout.readline()
            if "REFERENCE_CGI_ADAPTER=LISTENING" in ready_line:
                break
            if adapter.poll() is not None or not ready_line:
                break
        adapter_log.write(ready_line)
        adapter_log.flush()
        print(f"ADAPTER_READY={ready_line.strip()!r}")
        check("adapter_ready", "REFERENCE_CGI_ADAPTER=LISTENING" in ready_line, ready_line.strip())
        check("adapter_suexec_enabled", "suexec=1" in ready_line, ready_line.strip())

        exyonq_log = open(os.path.join(WORK, "exyonq.log"), "w", encoding="utf-8")
        ex_env = dict(os.environ)
        ex_env["EXYONQ_CONTROL_SOCKET"] = os.path.join(WORK, "ctl.sock")
        exyonq = subprocess.Popen(
            exyonq_argv,
            stdout=exyonq_log,
            stderr=subprocess.STDOUT,
            env=ex_env,
            cwd=ROOT,
        )
        check("exyonq_listening", wait_tcp(ex_port), f"port={ex_port}")
        check("adapter_listening", wait_tcp(fcgi_port), f"port={fcgi_port}")
        if not all(ok for _n, ok, _d in checks):
            raise AssertionError("services did not start")

        results = []
        for index, side in enumerate(sides):
            status, text = request(ex_port, f"/{side}/whoami.cgi")
            print(f"POOL_{side.upper()} status={status} body={text.strip()!r}")
            check(f"pool_{side}_status", status == 200, f"status={status}")
            fields = dict(line.split("=", 1) for line in text.strip().splitlines() if "=" in line)
            results.append(fields)
            check(
                f"pool_{side}_uid",
                fields.get("uid") == str(users[index].pw_uid),
                f"expected={users[index].pw_uid} got={fields.get('uid')}",
            )
            check(f"pool_{side}_user", fields.get("user") == USERS[index], f"got={fields.get('user')}")
            check(f"pool_{side}_own_read", fields.get("own_read") == "ok", f"got={fields.get('own_read')}")
            check(
                f"pool_{side}_cross_read_denied",
                fields.get("cross_read") == "denied",
                f"got={fields.get('cross_read')}",
            )
        check("pool_uids_differ", results[0].get("uid") != results[1].get("uid"))
        check(
            "pool_uids_differ_from_exyonq",
            all(fields.get("uid") not in (None, str(os.geteuid())) for fields in results),
            f"exyonq_uid={os.geteuid()}",
        )

        # Timeout: the pool budget is 2000 ms, so the 504 arrives at ~2 s and the
        # adapter must kill the CGI promptly once the gateway drops its socket.
        started = time.time()
        status, text = request(ex_port, "/slow.cgi", timeout=8.0)
        elapsed = time.time() - started
        print(f"TIMEOUT status={status} elapsed={elapsed:.2f}s body={text.strip()[:80]!r}")
        check("slow_status_504", status == 504, f"status={status}")
        check("slow_timeout_about_2s", 1.5 <= elapsed <= 4.0, f"elapsed={elapsed:.2f}s")
        slow_pid = read_pid(SLOW_PID)
        check("slow_child_started", slow_pid is not None, f"pid={slow_pid}")
        if slow_pid is not None:
            gone_ms = wait_pid_exit(slow_pid, 2.5)
            check(
                "slow_child_killed_after_timeout",
                gone_ms is not None,
                f"pid={slow_pid} gone_after_ms={gone_ms} (limit=2500)",
            )

        # Client abort: close the HTTP socket at ~0.2 s and require the CGI to be
        # gone within 2.5 s from that close, not eventually.
        aborted_at = abort_request(ex_port, "/abort.cgi", delay=0.2)
        abort_pid = read_pid(ABORT_PID)
        check("abort_child_started", abort_pid is not None, f"pid={abort_pid}")
        if abort_pid is not None:
            gone_ms = wait_pid_exit(abort_pid, 2.5)
            since_abort = int((time.time() - aborted_at) * 1000)
            check(
                "abort_child_killed_after_disconnect",
                gone_ms is not None,
                f"pid={abort_pid} gone_after_ms={gone_ms} since_abort_ms={since_abort} (limit=2500)",
            )

        status, text = request(ex_port, "/a/whoami.cgi")
        check("gateway_healthy_after_cleanup", status == 200, f"status={status}")

        failed = [name for name, ok, _detail in checks if not ok]
        if failed:
            for name in ("adapter.log", "adapter.stdout", "exyonq.log"):
                path = os.path.join(WORK, name)
                try:
                    with open(path, encoding="utf-8", errors="replace") as handle:
                        print(f"--- {name} ---\n{handle.read()[-3000:]}")
                except OSError:
                    pass
            print(f"AP06_SUEXEC_REFERENCE_E2E=FAIL failed={','.join(failed)}")
            return 1
        print(f"AP06_SUEXEC_REFERENCE_E2E=PASS checks={len(checks)} users={USERS}")
        return 0
    except AssertionError as exc:
        for name in ("adapter.log", "adapter.stdout", "exyonq.log"):
            path = os.path.join(WORK, name)
            try:
                with open(path, encoding="utf-8", errors="replace") as handle:
                    print(f"--- {name} ---\n{handle.read()[-3000:]}")
            except OSError:
                pass
        print(f"AP06_SUEXEC_REFERENCE_E2E=FAIL reason={exc}")
        return 1
    except Exception:
        traceback.print_exc()
        print("AP06_SUEXEC_REFERENCE_E2E=FAIL reason=unexpected_exception")
        return 1
    finally:
        for proc in (exyonq, adapter):
            if proc is None:
                continue
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
        if adapter is not None and adapter.stdout is not None:
            try:
                adapter.stdout.close()
            except OSError:
                pass
        for handle in (adapter_log, exyonq_log):
            if handle is not None:
                try:
                    handle.close()
                except OSError:
                    pass
        if not os.environ.get("AP06_KEEP_WORK"):
            shutil.rmtree(WORK, ignore_errors=True)
        else:
            print(f"WORK_KEPT={WORK}")


if __name__ == "__main__":
    sys.exit(main())
