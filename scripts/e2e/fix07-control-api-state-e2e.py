#!/usr/bin/env python3
"""FIX-07 (BUG-08/09/10) evidence: transactional control-API state.

Drives the real `exyonq` binary and asserts:

  * effective state directory modes (0750 dir, 0600 state/effective/lock files);
  * apply succeeds while the canonical config is the read-only operator base;
  * committed API state survives a graceful restart and is reloaded;
  * SIGKILL at `after_config_write` and `before_commit` is rolled back at the
    next startup (journal recovery), with no partial route and no revision bump;
  * SIGKILL at `after_commit` keeps the change exactly once after restart;
  * a second process holding the cross-process flock makes an apply fail with
    `409 EXY-CTRL-0009`, never a false success;
  * write failures (lock path replaced by a directory) and symlinked state
    files return 5xx and leave the committed state untouched.

This is a real-process, real-filesystem test. It does NOT claim power-loss
durability: SIGKILL kills the process, not the page cache.

Optional phases, enabled by environment:
  EXYONQ_FIX07_SYSTEMD=1  run the apply under a real transient systemd unit with
                          ReadOnlyPaths on the config dir and StateDirectory; the
                          unit resolves the state dir through STATE_DIRECTORY.
  EXYONQ_FIX07_NETNS=1    run a competing `exyonq` in a new network namespace
                          (same config path, same state dir) and assert it fails
                          closed on the state lock.

Prints `FIX07_CONTROL_API_STATE_E2E=PASS checks=N`.
"""
import glob
import json
import os
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
BIN = os.environ.get("EXYONQ_BIN", os.path.join(ROOT, "target/debug/exyonq"))
TOKEN = "exq_sk_v1_fix07_state_test"
VHOST = "fix07.example.test"
VHOST_PATH = "/fix07"
CHECKS = []
SKIPPED = []


def check(name, condition, detail=""):
    CHECKS.append((name, bool(condition)))
    print(f"{'PASS' if condition else 'FAIL'} {name} {detail}".rstrip())
    return bool(condition)


def skip(name, reason):
    SKIPPED.append((name, reason))
    print(f"SKIP {name} reason={reason}")


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def wait_tcp(port, timeout=20.0):
    end = time.time() + timeout
    while time.time() < end:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.25):
                return True
        except OSError:
            time.sleep(0.05)
    return False


def http(port, method, path, token=None, body=None, if_match=None, host=None, timeout=15.0):
    headers = [f"{method} {path} HTTP/1.1", f"Host: {host or 'localhost'}", "Connection: close"]
    if token:
        headers.append(f"X-ExyonQ-Server-Token: {token}")
    if if_match:
        headers.append(f"If-Match: {if_match}")
    payload = b""
    if body is not None:
        payload = body.encode()
        headers.append("Content-Type: application/json")
        headers.append(f"Content-Length: {len(payload)}")
    request = ("\r\n".join(headers) + "\r\n\r\n").encode() + payload
    with socket.create_connection(("127.0.0.1", port), timeout=timeout) as sock:
        sock.sendall(request)
        chunks = []
        while True:
            data = sock.recv(65536)
            if not data:
                break
            chunks.append(data)
    raw = b"".join(chunks)
    head, _, response_body = raw.partition(b"\r\n\r\n")
    status = 0
    lines = head.split(b"\r\n")
    if lines and lines[0].startswith(b"HTTP/"):
        parts = lines[0].split(b" ")
        if len(parts) >= 2 and parts[1].isdigit():
            status = int(parts[1])
    headers_out = {}
    for line in lines[1:]:
        name, _, value = line.partition(b":")
        headers_out[name.strip().lower().decode("latin-1")] = value.strip().decode("latin-1")
    return status, headers_out, response_body.decode("utf-8", "replace")


class Instance:
    def __init__(self, name, root, canonical_dir, state_dir):
        self.name = name
        self.root = root
        self.canonical_dir = canonical_dir
        self.config = os.path.join(canonical_dir, "config.toml")
        self.state_dir = state_dir
        self.www = os.path.join(root, "www")
        self.hold_dir = os.path.join(root, "hold")
        self.http_port = free_port()
        self.api_port = free_port()
        self.proc = None
        self.log_path = os.path.join(root, f"{name}.log")
        os.makedirs(self.www, exist_ok=True)
        os.makedirs(self.hold_dir, exist_ok=True)
        with open(os.path.join(self.www, "index.html"), "w", encoding="utf-8") as handle:
            handle.write("fix07\n")
        self.write_config()

    def write_config(self):
        os.makedirs(self.canonical_dir, exist_ok=True)
        with open(self.config, "w", encoding="utf-8") as handle:
            handle.write(
                f'''config_version = 1

[[server]]
listen = "127.0.0.1:{self.http_port}"
routes = ["site"]

[[route]]
name = "site"
match = {{ path = "/" }}
root = "{self.www}"
'''
            )

    def env(self, hold=None):
        env = dict(os.environ)
        env["EXYONQ_CONFIG"] = self.config
        env["EXYONQ_SERVER_TOKEN"] = TOKEN
        env["EXYONQ_API_TCP"] = f"127.0.0.1:{self.api_port}"
        env["EXYONQ_STATE_DIR"] = self.state_dir
        # Per-instance control socket: the default path is shared on the host,
        # and the competing-process phase must fail on the state lock, not on
        # an unrelated control-socket collision.
        env["EXYONQ_CONTROL_SOCKET"] = os.path.join(self.root, "control.sock")
        env["RUST_LOG"] = "info"
        if hold:
            env["EXYONQ_CONTROL_API_TEST_HOLD"] = hold
            env["EXYONQ_CONTROL_API_TEST_HOLD_DIR"] = self.hold_dir
        return env

    def start(self, hold=None, timeout=25.0):
        log = open(self.log_path, "ab")
        self.proc = subprocess.Popen(
            [BIN, "serve", "-c", self.config],
            cwd=self.root,
            stdout=log,
            stderr=log,
            env=self.env(hold),
        )
        log.close()
        ok = wait_tcp(self.api_port, timeout)
        return ok

    def alive(self):
        return self.proc is not None and self.proc.poll() is None

    def stop(self, timeout=15.0):
        if self.proc is None or self.proc.poll() is not None:
            return
        self.proc.send_signal(signal.SIGTERM)
        try:
            self.proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait(timeout=5.0)

    def kill9(self):
        if self.proc is None:
            return
        self.proc.send_signal(signal.SIGKILL)
        self.proc.wait(timeout=10.0)

    def logs(self):
        try:
            with open(self.log_path, "r", encoding="utf-8", errors="replace") as handle:
                return handle.read()
        except OSError:
            return ""

    def api(self, method, path, body=None, if_match=None):
        return http(self.api_port, method, path, TOKEN, body, if_match)

    def active(self, path=f"{VHOST_PATH}/"):
        status, _, _ = http(
            self.http_port, "GET", path, host=VHOST, timeout=5.0
        )
        return status

    def wait_hold(self, phase, timeout=20.0):
        marker = os.path.join(self.hold_dir, f"hold-{phase}")
        end = time.time() + timeout
        while time.time() < end:
            if os.path.exists(marker):
                return True
            if not self.alive():
                return False
            time.sleep(0.05)
        return False

    def clear_hold(self, phase):
        try:
            os.remove(os.path.join(self.hold_dir, f"hold-{phase}"))
        except OSError:
            pass

    # -- state inspection -------------------------------------------------
    def state_files(self):
        return sorted(glob.glob(os.path.join(self.state_dir, "control-api-*.json")))

    def state_file(self):
        files = self.state_files()
        return files[0] if files else None

    def state_doc(self):
        path = self.state_file()
        if not path:
            return {}
        with open(path, "r", encoding="utf-8") as handle:
            return json.load(handle)

    def effective_file(self):
        files = sorted(glob.glob(os.path.join(self.state_dir, "control-api-*.effective.toml")))
        return files[0] if files else None

    def effective(self):
        path = self.effective_file()
        if not path:
            return ""
        with open(path, "r", encoding="utf-8") as handle:
            return handle.read()

    def lock_file(self):
        files = sorted(glob.glob(os.path.join(self.state_dir, "control-api-*.lock")))
        return files[0] if files else None

    def canonical(self):
        with open(self.config, "r", encoding="utf-8") as handle:
            return handle.read()


def mode_of(path):
    return stat.S_IMODE(os.stat(path).st_mode)


def create_body(root_dir, domain=VHOST):
    return json.dumps({"domain": domain, "path": VHOST_PATH, "root": root_dir})


def etag_from(headers):
    return headers.get("etag", "")


def make_instance(tmp, name, readonly_base=False):
    root = os.path.join(tmp, name)
    canonical_dir = os.path.join(root, "conf")
    state_dir = os.path.join(root, "state")
    if readonly_base:
        os.makedirs(canonical_dir, exist_ok=True)
    instance = Instance(name, root, canonical_dir, state_dir)
    return instance


def current_etag(instance):
    # /api/v1/config is the permission-filtered representation and carries a
    # content-hash ETag; the revision validator lives on /config/revision.
    status, headers, _ = instance.api("GET", "/api/v1/config/revision")
    return status, etag_from(headers)


def post_create(instance, if_match=None, threaded=False):
    body = create_body(instance.www)
    if threaded:
        result = {}

        def worker():
            try:
                result["value"] = instance.api("POST", "/api/v1/config/vhosts", body, if_match)
            except Exception as error:  # killed mid-request
                result["error"] = error

        thread = threading.Thread(target=worker, daemon=True)
        thread.start()
        return thread, result
    return instance.api("POST", "/api/v1/config/vhosts", body, if_match)


def crash_phase(instance, phase, expect_stage):
    """SIGKILL at `phase` and verify the on-disk journal is not committed."""
    instance.start(hold=phase)
    status, etag = current_etag(instance)
    check(f"{instance.name}_live_before_{phase}", status == 200, f"status={status}")
    thread, result = post_create(instance, etag, threaded=True)
    held = instance.wait_hold(phase)
    check(f"{instance.name}_reached_{phase}", held, phase)
    if not held:
        instance.stop()
        return False
    doc = instance.state_doc()
    journal = doc.get("journal")
    check(
        f"{instance.name}_{phase}_journal_present",
        isinstance(journal, dict),
        json.dumps(journal),
    )
    if isinstance(journal, dict):
        check(
            f"{instance.name}_{phase}_journal_stage",
            journal.get("stage") == expect_stage,
            f"stage={journal.get('stage')}",
        )
    check(
        f"{instance.name}_{phase}_revision_not_committed",
        doc.get("revision") == 0,
        f"revision={doc.get('revision')}",
    )
    check(
        f"{instance.name}_{phase}_effective_written",
        VHOST in instance.effective(),
        "",
    )
    instance.kill9()
    thread.join(timeout=5.0)
    return True


def failed_apply_keeps_state(
    instance, label, expect_status_prefix, allow_unreadable=False
):
    before_doc = instance.state_doc()
    before_effective = instance.effective()
    status, etag = current_etag(instance)
    if status != 200:
        if not allow_unreadable:
            check(f"{label}_config_readable", False, f"status={status}")
            return
        # A symlinked state document makes the committed state unreadable;
        # the read and the write must both fail closed.
        check(f"{label}_config_unreadable_5xx", 500 <= status < 600, f"status={status}")
        code, _, body = instance.api(
            "POST", "/api/v1/config/vhosts", create_body(instance.www)
        )
        check(f"{label}_status", 500 <= code < 600, f"status={code} body={body[:160]}")
        try:
            payload = json.loads(body)
        except ValueError:
            payload = {}
        check(f"{label}_error_code", payload.get("code") == "EXY-CTRL-0005", str(payload))
        check(
            f"{label}_live_still_ok",
            http(instance.api_port, "GET", "/api/v1/live")[0] == 200,
            "",
        )
        return
    code, headers, body = instance.api("POST", "/api/v1/config/vhosts", create_body(instance.www), etag)
    check(
        f"{label}_status",
        str(code).startswith(expect_status_prefix),
        f"status={code} body={body[:160]}",
    )
    if expect_status_prefix == "5":
        try:
            payload = json.loads(body)
        except ValueError:
            payload = {}
        check(f"{label}_error_code", payload.get("code") == "EXY-CTRL-0005", str(payload))
    if expect_status_prefix == "4":
        try:
            payload = json.loads(body)
        except ValueError:
            payload = {}
        check(f"{label}_conflict_code", payload.get("code") == "EXY-CTRL-0009", str(payload))
    check(
        f"{label}_state_unchanged",
        instance.state_doc() == before_doc and instance.effective() == before_effective,
        "",
    )
    check(
        f"{label}_live_still_ok",
        http(instance.api_port, "GET", "/api/v1/live")[0] == 200,
        "",
    )


def phases(modes_phase, crash_phase_2, crash_phase_3, crash_phase_4, lock_phase, error_phase, readonly_phase):
    if os.access(BIN, os.X_OK) is False:
        print("FIX07_CONTROL_API_STATE_E2E=NOT_EXECUTED reason=missing_binary")
        return 3
    tmp = tempfile.mkdtemp(prefix="exyonq-fix07-")
    try:
        if modes_phase:
            check_apply_and_modes(tmp)
        if crash_phase_2:
            crash_phase_write(tmp)
        if crash_phase_3:
            crash_phase_commit(tmp)
        if crash_phase_4:
            crash_phase_after_commit(tmp)
        if lock_phase:
            check_cross_process_lock(tmp)
        if error_phase:
            check_write_and_symlink_errors(tmp)
        if readonly_phase:
            check_readonly_base(tmp)
        if os.environ.get("EXYONQ_FIX07_SYSTEMD") == "1":
            check_systemd_hardened(tmp)
        if os.environ.get("EXYONQ_FIX07_NETNS") == "1":
            check_competing_process(tmp)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    failed = [name for name, ok in CHECKS if not ok]
    print(f"FIX07_CHECKS={len(CHECKS)} FAIL={len(failed)} SKIPPED={len(SKIPPED)}")
    if failed:
        for name in failed:
            print(f"FIX07_FAIL={name}")
        print("FIX07_CONTROL_API_STATE_E2E=FAIL")
        return 1
    print(f"FIX07_CONTROL_API_STATE_E2E=PASS checks={len(CHECKS)}")
    return 0


def check_apply_and_modes(tmp):
    instance = make_instance(tmp, "apply")
    ok = instance.start()
    check("apply_server_started", ok)
    if not ok:
        instance.stop()
        return
    try:
        status, headers, _ = instance.api("GET", "/api/v1/config")
        check("apply_config_get", status == 200, f"status={status}")
        _, rev_headers, _ = instance.api("GET", "/api/v1/config/revision")
        check("apply_initial_etag", etag_from(rev_headers) == '"rev-0"', etag_from(rev_headers))
        check("apply_state_dir_mode", mode_of(instance.state_dir) == 0o750, oct(mode_of(instance.state_dir)))
        state_file = instance.state_file()
        effective = instance.effective_file()
        lock = instance.lock_file()
        check("apply_state_file_exists", bool(state_file), str(state_file))
        check("apply_effective_exists", bool(effective), str(effective))
        check("apply_lock_exists", bool(lock), str(lock))
        if state_file:
            check("apply_state_file_mode", mode_of(state_file) == 0o600, oct(mode_of(state_file)))
        if effective:
            check("apply_effective_mode", mode_of(effective) == 0o600, oct(mode_of(effective)))
        if lock:
            check("apply_lock_mode", mode_of(lock) == 0o600, oct(mode_of(lock)))
        doc = instance.state_doc()
        check("apply_initial_revision", doc.get("revision") == 0, str(doc.get("revision")))
        check("apply_base_fingerprint", bool(doc.get("base_fingerprint")), str(doc.get("base_fingerprint")))
        check("apply_no_journal_initially", doc.get("journal") is None, "")

        status, headers, body = instance.api(
            "POST", "/api/v1/config/vhosts", create_body(instance.www), '"rev-0"'
        )
        check("apply_create_201", status == 201, f"status={status} body={body[:160]}")
        check("apply_create_etag", etag_from(headers) == '"rev-1"', etag_from(headers))
        doc = instance.state_doc()
        check("apply_committed_revision", doc.get("revision") == 1, str(doc.get("revision")))
        check("apply_journal_cleared", doc.get("journal") is None, "")
        check("apply_canonical_untouched", VHOST not in instance.canonical())
        check("apply_effective_has_vhost", VHOST in instance.effective())
        check("apply_active_route", instance.active() == 200, f"active={instance.active()}")

        # Graceful restart: committed API state is reloaded into the generation.
        instance.stop()
        ok = instance.start()
        check("restart_server_started", ok)
        if ok:
            status, _, body = instance.api("GET", "/api/v1/config")
            check("restart_config_has_vhost", status == 200 and VHOST in body, body[:160])
            check("restart_revision_kept", instance.state_doc().get("revision") == 1, "")
            check("restart_active_route", instance.active() == 200, f"active={instance.active()}")
            check("restart_effective_still_has_vhost", VHOST in instance.effective())
    finally:
        instance.stop()


def crash_phase_write(tmp):
    instance = make_instance(tmp, "crash-write")
    if not crash_phase(instance, "after_config_write", "reload_pending"):
        instance.stop()
        return
    ok = instance.start()
    check("crash_write_restart_started", ok)
    if not ok:
        instance.stop()
        return
    try:
        doc = instance.state_doc()
        check("crash_write_recovered_journal_cleared", doc.get("journal") is None, str(doc.get("journal")))
        check("crash_write_revision_zero", doc.get("revision") == 0, str(doc.get("revision")))
        check("crash_write_effective_rolled_back", VHOST not in instance.effective())
        check("crash_write_route_absent", instance.active() == 404, f"active={instance.active()}")
        check(
            "crash_write_log_reports_rollback",
            "rolled back an interrupted state transaction" in instance.logs(),
            "",
        )
    finally:
        instance.stop()


def crash_phase_commit(tmp):
    instance = make_instance(tmp, "crash-commit")
    if not crash_phase(instance, "before_commit", "reload_pending"):
        instance.stop()
        return
    ok = instance.start()
    check("crash_commit_restart_started", ok)
    if not ok:
        instance.stop()
        return
    try:
        doc = instance.state_doc()
        check("crash_commit_recovered_journal_cleared", doc.get("journal") is None, str(doc.get("journal")))
        check("crash_commit_revision_zero", doc.get("revision") == 0, str(doc.get("revision")))
        check("crash_commit_effective_rolled_back", VHOST not in instance.effective())
        check("crash_commit_route_absent", instance.active() == 404, f"active={instance.active()}")
    finally:
        instance.stop()


def crash_phase_after_commit(tmp):
    instance = make_instance(tmp, "crash-after-commit")
    instance.start(hold="after_commit")
    status, etag = current_etag(instance)
    check("after_commit_live", status == 200, f"status={status}")
    thread, _result = post_create(instance, etag, threaded=True)
    held = instance.wait_hold("after_commit")
    check("after_commit_reached", held, "")
    if not held:
        instance.stop()
        return
    doc = instance.state_doc()
    check("after_commit_revision_committed", doc.get("revision") == 1, str(doc.get("revision")))
    check("after_commit_journal_cleared", doc.get("journal") is None, "")
    check("after_commit_effective_has_vhost", VHOST in instance.effective())
    instance.kill9()
    thread.join(timeout=5.0)

    ok = instance.start()
    check("after_commit_restart_started", ok)
    if not ok:
        instance.stop()
        return
    try:
        doc = instance.state_doc()
        check("after_commit_restart_revision", doc.get("revision") == 1, str(doc.get("revision")))
        check("after_commit_restart_active_route", instance.active() == 200, f"active={instance.active()}")
        check(
            "after_commit_restart_log_reports_restore",
            "restored committed state after restart" in instance.logs(),
            "",
        )
    finally:
        instance.stop()


def check_cross_process_lock(tmp):
    instance = make_instance(tmp, "lock")
    if not instance.start():
        check("lock_server_started", False)
        instance.stop()
        return
    try:
        status, etag = current_etag(instance)
        status, headers, _ = instance.api(
            "POST",
            "/api/v1/config/vhosts",
            create_body(instance.www, "fix07-base.example.test"),
            etag,
        )
        check("lock_baseline_create", status == 201, f"status={status}")
        etag = etag_from(headers)
        lock_path = instance.lock_file()
        check("lock_file_exists", bool(lock_path), str(lock_path))
        if not lock_path:
            return
        # A separate real process holds the same flock.
        holder = subprocess.Popen(
            [
                sys.executable,
                "-c",
                (
                    "import fcntl,sys,time;"
                    "f=open(sys.argv[1],'a+');"
                    "fcntl.flock(f,fcntl.LOCK_EX);"
                    "print('READY',flush=True);"
                    "time.sleep(30)"
                ),
                lock_path,
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
        )
        try:
            ready = holder.stdout.readline().strip()
            check("lock_holder_ready", ready == "READY", ready)
            _, headers, _ = instance.api("GET", "/api/v1/config/revision")
            etag = etag_from(headers)
            result = instance.api("POST", "/api/v1/config/vhosts", create_body(instance.www), etag)
            code = result[0]
            try:
                payload = json.loads(result[2])
            except ValueError:
                payload = {}
            check("lock_apply_conflict", code == 409, f"status={code} body={result[2][:160]}")
            check("lock_conflict_code", payload.get("code") == "EXY-CTRL-0009", str(payload))
            check("lock_revision_unchanged", instance.state_doc().get("revision") == 1, "")
            check("lock_no_second_vhost", VHOST not in instance.effective(), "")
        finally:
            holder.kill()
            holder.wait(timeout=10.0)
        status, _, _ = instance.api("POST", "/api/v1/config/vhosts", create_body(instance.www), etag)
        check("lock_apply_after_release", status == 201, f"status={status}")
        check("lock_second_vhost_present", VHOST in instance.effective(), "")
    finally:
        instance.stop()


def check_write_and_symlink_errors(tmp):
    instance = make_instance(tmp, "errors")
    if not instance.start():
        check("errors_server_started", False)
        instance.stop()
        return
    try:
        status, etag = current_etag(instance)
        status, headers, _ = instance.api(
            "POST",
            "/api/v1/config/vhosts",
            create_body(instance.www, "fix07-base.example.test"),
            etag,
        )
        check("errors_baseline_create", status == 201, f"status={status}")
        etag = etag_from(headers)
        lock_path = instance.lock_file()
        state_path = instance.state_file()
        if not lock_path or not state_path:
            check("errors_state_paths", False)
            return
        # Write failure: the lock path is replaced by a directory, so opening it
        # fails even for root. The API must report failure and change nothing.
        os.remove(lock_path)
        os.makedirs(lock_path)
        try:
            failed_apply_keeps_state(instance, "write_error", "5")
        finally:
            os.rmdir(lock_path)
        status, _, _ = instance.api("POST", "/api/v1/config/vhosts", create_body(instance.www), etag)
        check("write_error_recovers", status == 201, f"status={status}")

        # Symlinked state document: fail closed, never follow the link.
        with open(state_path, "rb") as handle:
            state_bytes = handle.read()
        victim = os.path.join(instance.root, "victim.json")
        with open(victim, "w", encoding="utf-8") as handle:
            handle.write('{"revision": 99}')
        os.remove(state_path)
        os.symlink(victim, state_path)
        try:
            failed_apply_keeps_state(instance, "symlink_state", "5", allow_unreadable=True)
            check(
                "symlink_victim_untouched",
                open(victim, "r", encoding="utf-8").read() == '{"revision": 99}',
                "",
            )
        finally:
            os.remove(state_path)
            with open(state_path, "wb") as handle:
                handle.write(state_bytes)
        status, _, body = instance.api("GET", "/api/v1/config")
        check("symlink_state_recovers", status == 200 and VHOST in body, f"status={status}")
    finally:
        instance.stop()


def check_readonly_base(tmp):
    instance = make_instance(tmp, "readonly", readonly_base=True)
    if not instance.start():
        check("readonly_server_started", False)
        instance.stop()
        return
    original_mode = mode_of(instance.canonical_dir)
    try:
        os.chmod(instance.canonical_dir, 0o555)
        if os.access(instance.canonical_dir, os.W_OK):
            skip("readonly_base_apply", "process can still write the base dir (running as root)")
            return
        status, etag = current_etag(instance)
        status, headers, body = instance.api(
            "POST", "/api/v1/config/vhosts", create_body(instance.www), etag
        )
        check("readonly_base_create", status == 201, f"status={status} body={body[:160]}")
        check("readonly_base_canonical_untouched", VHOST not in instance.canonical())
        check("readonly_base_active_route", instance.active() == 200, f"active={instance.active()}")
        check("readonly_base_effective_written", VHOST in instance.effective())
    finally:
        os.chmod(instance.canonical_dir, original_mode)
        instance.stop()


def check_systemd_hardened(tmp):
    """Real transient systemd unit: read-only base + StateDirectory state."""
    if not shutil.which("systemd-run"):
        skip("systemd_hardened", "systemd-run missing")
        return
    if os.geteuid() != 0:
        skip("systemd_hardened", "requires root to start a system unit")
        return
    unit = f"exyonq-fix07-{os.getpid()}"
    state_name = f"exyonq-fix07-{os.getpid()}"
    # PrivateTmp=yes hides paths under /tmp from the unit; keep the read-only
    # base under /var/lib and require the binary outside /tmp.
    base = f"/var/lib/{state_name}-base"
    if BIN.startswith("/tmp/"):
        skip("systemd_hardened", "binary under /tmp is hidden by PrivateTmp=yes")
        return
    shutil.rmtree(base, ignore_errors=True)
    www = os.path.join(base, "www")
    os.makedirs(www, exist_ok=True)
    with open(os.path.join(www, "index.html"), "w", encoding="utf-8") as handle:
        handle.write("fix07-systemd\n")
    http_port = free_port()
    api_port = free_port()
    config = os.path.join(base, "config.toml")
    with open(config, "w", encoding="utf-8") as handle:
        handle.write(
            f'''config_version = 1

[[server]]
listen = "127.0.0.1:{http_port}"
routes = ["site"]

[[route]]
name = "site"
match = {{ path = "/" }}
root = "{www}"
'''
        )
    command = [
        "systemd-run",
        f"--unit={unit}",
        "--property=Type=simple",
        "--property=NoNewPrivileges=yes",
        "--property=ProtectSystem=strict",
        "--property=PrivateTmp=yes",
        "--property=ReadOnlyPaths=" + base,
        f"--property=StateDirectory={state_name}",
        "--property=StateDirectoryMode=0750",
        f"--property=ReadWritePaths=/var/lib/{state_name}",
        "--property=Environment=EXYONQ_CONFIG=" + config,
        "--property=Environment=EXYONQ_API_TCP=127.0.0.1:" + str(api_port),
        "--property=Environment=EXYONQ_SERVER_TOKEN=" + TOKEN,
        # STATE_DIRECTORY is set by systemd for StateDirectory=; the product
        # resolution prefers it over the config-adjacent fallback.
        f"--property=Environment=RUST_LOG=info",
        BIN,
        "serve",
        "-c",
        config,
    ]
    result = subprocess.run(command, capture_output=True, text=True)
    check("systemd_unit_started", result.returncode == 0, result.stderr[:200])
    if result.returncode != 0:
        return
    try:
        check("systemd_api_live", wait_tcp(api_port, 25.0), f"port={api_port}")
        status, headers, _ = http(api_port, "GET", "/api/v1/config", TOKEN)
        check("systemd_config_get", status == 200, f"status={status}")
        _, rev_headers, _ = http(api_port, "GET", "/api/v1/config/revision", TOKEN)
        status, headers, body = http(
            api_port, "POST", "/api/v1/config/vhosts", TOKEN, create_body(www), etag_from(rev_headers)
        )
        check("systemd_apply_201", status == 201, f"status={status} body={body[:160]}")
        status, _, _ = http(http_port, "GET", f"{VHOST_PATH}/", host=VHOST)
        check("systemd_active_route", status == 200, f"status={status}")
        with open(config, "r", encoding="utf-8") as handle:
            check("systemd_canonical_untouched", VHOST not in handle.read())
        state_dir = f"/var/lib/{state_name}"
        check("systemd_state_dir", os.path.isdir(state_dir), state_dir)
        # ADM-02: the state dir also holds control-api-tokens.json and the
        # owner-only token key/bootstrap files. The revision document is the
        # control-api-*.json entry that is not the token store.
        all_files = sorted(glob.glob(os.path.join(state_dir, "control-api-*"))) + sorted(
            glob.glob(os.path.join(state_dir, "control-api-token-key"))
        )
        state_files = [
            p for p in all_files if p.endswith(".json") and os.path.basename(p) != "control-api-tokens.json"
        ]
        check("systemd_state_file_present", len(state_files) == 1, str(state_files))
        if state_files:
            check("systemd_state_file_mode", mode_of(state_files[0]) == 0o600, oct(mode_of(state_files[0])))
        token_store = os.path.join(state_dir, "control-api-tokens.json")
        check("systemd_token_store_present", os.path.isfile(token_store), token_store)
        if os.path.isfile(token_store):
            check("systemd_token_store_mode", mode_of(token_store) == 0o600, oct(mode_of(token_store)))
        token_key = os.path.join(state_dir, "control-api-token-key")
        check("systemd_token_key_present", os.path.isfile(token_key), token_key)
        if os.path.isfile(token_key):
            check("systemd_token_key_mode", mode_of(token_key) == 0o600, oct(mode_of(token_key)))
        check(
            "systemd_state_dir_from_env",
            "durable state ready" in _unit_logs(unit),
            "",
        )
    finally:
        subprocess.run(["systemctl", "stop", unit], capture_output=True, text=True)
        shutil.rmtree(f"/var/lib/{state_name}", ignore_errors=True)
        shutil.rmtree(base, ignore_errors=True)


def _unit_logs(unit):
    result = subprocess.run(
        ["journalctl", "-u", unit, "--no-pager", "-o", "cat"],
        capture_output=True,
        text=True,
    )
    return result.stdout


def check_competing_process(tmp):
    """A second real exyonq in its own netns must fail closed on the state lock."""
    if os.geteuid() != 0:
        skip("competing_process", "requires root for unshare -n")
        return
    if not shutil.which("unshare") or not shutil.which("ip"):
        skip("competing_process", "unshare/ip missing")
        return
    instance = make_instance(tmp, "competing")
    instance.start(hold="before_commit")
    status, etag = current_etag(instance)
    thread, _result = post_create(instance, etag, threaded=True)
    held = instance.wait_hold("before_commit")
    check("competing_primary_holds_lock", held, "")
    if not held:
        instance.stop()
        return
    env = instance.env()
    env.pop("EXYONQ_CONTROL_API_TEST_HOLD", None)
    env.pop("EXYONQ_CONTROL_API_TEST_HOLD_DIR", None)
    env["EXYONQ_CONTROL_SOCKET"] = os.path.join(instance.root, "control-competing.sock")
    command = [
        "unshare",
        "-n",
        "--",
        "sh",
        "-c",
        "ip link set lo up; exec \"$0\" serve -c \"$1\"",
        BIN,
        instance.config,
    ]
    result = subprocess.run(
        command, capture_output=True, text=True, timeout=60, env=env
    )
    check("competing_process_exits", result.returncode != 0, f"rc={result.returncode}")
    combined = (result.stdout or "") + (result.stderr or "")
    check(
        "competing_process_lock_error",
        "state busy" in combined or "state lock" in combined or "state conflict" in combined,
        combined[-240:],
    )
    instance.kill9()
    thread.join(timeout=5.0)
    ok = instance.start()
    check("competing_restart_after_kill", ok)
    if ok:
        try:
            check("competing_recovered_revision", instance.state_doc().get("revision") == 0, "")
            check("competing_recovered_route_absent", instance.active() == 404, "")
        finally:
            instance.stop()


if __name__ == "__main__":
    sys.exit(
        phases(
            modes_phase=True,
            crash_phase_2=True,
            crash_phase_3=True,
            crash_phase_4=True,
            lock_phase=True,
            error_phase=True,
            readonly_phase=True,
        )
    )
