#!/usr/bin/env python3
"""Reference FastCGI<->CGI adapter for the AP-06 contract (test support code).

This file is support code for the E2E scripts, not product code. It exists so
the CGI-via-FastCGI journey can be proven without a third-party adapter:

  * it runs the CGI named by ``SCRIPT_FILENAME`` with cwd set to the script's
    directory;
  * with ``--suexec`` (root only) it runs the CGI as the *owner* of the script
    file, which is the per-directory privilege separation that ``fcgiwrap``
    cannot provide;
  * it streams the child's stdout/stderr as FCGI_STDOUT/FCGI_STDERR while the
    child runs, and terminates it promptly (SIGTERM to the process group, then
    SIGKILL) when the FastCGI peer closes the connection or a send fails.

Wire subset: BEGIN_REQUEST (1), PARAMS (4, 1- and 4-byte name/value lengths),
STDIN (5), STDOUT (6), STDERR (7), END_REQUEST (3), ABORT_REQUEST (2) and a
minimal GET_VALUES (9) result. ``FCGI_KEEP_CONN`` is honoured for several
sequential requests on one connection. Records are never multiplexed.

Limits (documented, not accidental):
  * one CGI per request; a second BEGIN_REQUEST while a request is in flight is
    refused by closing the connection;
  * params/stdin/output are capped by the ``--max-*`` flags;
  * ``preexec_fn`` is required for the setuid drop; Python documents it as
    unsafe in multi-threaded processes. This adapter is test support and does
    not process untrusted workloads.

Exit codes: 0 after a clean SIGTERM/SIGINT shutdown, 2 on usage or suexec error.
"""

import argparse
import os
import select
import signal
import socket
import struct
import subprocess
import sys
import threading
import time

FCGI_VERSION_1 = 1
FCGI_BEGIN_REQUEST = 1
FCGI_ABORT_REQUEST = 2
FCGI_END_REQUEST = 3
FCGI_PARAMS = 4
FCGI_STDIN = 5
FCGI_STDOUT = 6
FCGI_STDERR = 7
FCGI_GET_VALUES = 9
FCGI_GET_VALUES_RESULT = 10

FCGI_RESPONDER = 1
FCGI_REQUEST_COMPLETE = 0
FCGI_UNKNOWN_ROLE = 3
FCGI_KEEP_CONN = 1

FCGI_HEADER_LEN = 8
FCGI_BEGIN_REQUEST_BODY_LEN = 8
MAX_RECORD_CONTENT = 0xFFFF

SERVER_SOFTWARE = "exyonq-reference-adapter/1"
GATEWAY_INTERFACE = "CGI/1.1"

STOP = threading.Event()
LISTENER = None  # set in main(), closed by the signal handler
CHILDREN = set()
CHILDREN_LOCK = threading.Lock()


class Disconnected(Exception):
    """The FastCGI peer closed the connection."""


class ProtocolError(Exception):
    """The peer sent a record this adapter cannot handle."""


class BoundExceeded(Exception):
    """A params/stdin/output bound was exceeded."""


class Aborted(Exception):
    """The peer sent FCGI_ABORT_REQUEST."""


class AdapterLog:
    """Tiny line logger: --log file when given, stderr otherwise."""

    def __init__(self, path):
        self._lock = threading.Lock()
        self._handle = None
        if path:
            self._handle = open(path, "a", buffering=1, encoding="utf-8")

    def __call__(self, message):
        stamp = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        line = f"{stamp} {message}"
        with self._lock:
            if self._handle is not None:
                self._handle.write(line + "\n")
            elif STOP.is_set():
                return
            else:
                print(line, file=sys.stderr, flush=True)

    def close(self):
        with self._lock:
            if self._handle is not None:
                try:
                    self._handle.close()
                finally:
                    self._handle = None


def parse_args(argv):
    parser = argparse.ArgumentParser(
        description="Reference FastCGI responder that runs CGI programs."
    )
    parser.add_argument("port_pos", nargs="?", type=int, default=None, metavar="PORT")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=None)
    parser.add_argument("--suexec", action="store_true", help="run each CGI as the script owner (root only)")
    parser.add_argument("--max-connections", type=int, default=8)
    parser.add_argument("--max-params-bytes", type=int, default=1 << 20)
    parser.add_argument("--max-stdin-bytes", type=int, default=16 << 20)
    parser.add_argument("--max-output-bytes", type=int, default=16 << 20)
    parser.add_argument("--log", default=None)
    args = parser.parse_args(argv)

    if args.port is not None and args.port_pos is not None and args.port != args.port_pos:
        parser.error("positional port and --port disagree")
    args.port = args.port if args.port is not None else args.port_pos
    if args.port is None:
        parser.error("a port is required (--port PORT or positional PORT)")
    if not 1 <= args.port <= 65535:
        parser.error("port must be in 1..65535")
    if args.max_connections < 1:
        parser.error("--max-connections must be >= 1")
    for name in ("max_params_bytes", "max_stdin_bytes", "max_output_bytes"):
        if getattr(args, name) < 0:
            parser.error("--" + name.replace("_", "-") + " must be >= 0")
    return args


# ---------------------------------------------------------------------------
# FastCGI wire helpers
# ---------------------------------------------------------------------------


def make_header(record_type, request_id, content_length):
    return struct.pack(
        ">BBHHBB",
        FCGI_VERSION_1,
        record_type,
        request_id,
        content_length,
        0,
        0,
    )


def send_frame(sock, record_type, request_id, content):
    """Send content as one or more records of at most 65535 bytes."""
    view = memoryview(content)
    offset = 0
    while True:
        chunk = view[offset : offset + MAX_RECORD_CONTENT]
        sock.sendall(make_header(record_type, request_id, len(chunk)))
        sock.sendall(chunk)
        offset += len(chunk)
        if offset >= len(view):
            return


def send_end_request(sock, request_id, app_status, protocol_status=FCGI_REQUEST_COMPLETE):
    body = struct.pack(">IB3x", app_status & 0xFFFF_FFFF, protocol_status)
    send_frame(sock, FCGI_END_REQUEST, request_id, body)


def recv_exact(sock, count):
    data = bytearray()
    while len(data) < count:
        chunk = sock.recv(count - len(data))
        if not chunk:
            if not data:
                raise Disconnected("peer closed")
            raise ProtocolError("short read")
        data += chunk
    return bytes(data)


def read_record(sock):
    """Read one complete record; returns (type, request_id, content)."""
    header = recv_exact(sock, FCGI_HEADER_LEN)
    version, record_type, request_id, content_length, padding_length, _reserved = struct.unpack(
        ">BBHHBB", header
    )
    if version != FCGI_VERSION_1:
        raise ProtocolError(f"record version {version} != {FCGI_VERSION_1}")
    content = recv_exact(sock, content_length) if content_length else b""
    if padding_length:
        recv_exact(sock, padding_length)
    return record_type, request_id, content


def encode_name_value(name, value):
    name_bytes = name.encode("utf-8", "surrogateescape")
    value_bytes = value.encode("utf-8", "surrogateescape")
    out = bytearray()
    for length in (len(name_bytes), len(value_bytes)):
        if length < 128:
            out.append(length)
        else:
            out += struct.pack(">I", length | 0x8000_0000)
    out += name_bytes
    out += value_bytes
    return bytes(out)


def decode_name_values(raw):
    """Decode the PARAMS name/value body (1- or 4-byte lengths)."""
    pairs = []
    offset = 0
    size = len(raw)
    while offset < size:
        if raw[offset] & 0x80:
            if offset + 4 > size:
                raise ProtocolError("truncated 4-byte name length")
            name_length = struct.unpack(">I", raw[offset : offset + 4])[0] & 0x7FFF_FFFF
            offset += 4
        else:
            name_length = raw[offset]
            offset += 1
        if offset >= size:
            raise ProtocolError("truncated value length")
        if raw[offset] & 0x80:
            if offset + 4 > size:
                raise ProtocolError("truncated 4-byte value length")
            value_length = struct.unpack(">I", raw[offset : offset + 4])[0] & 0x7FFF_FFFF
            offset += 4
        else:
            value_length = raw[offset]
            offset += 1
        if name_length + value_length > size - offset:
            raise ProtocolError("name/value pair runs past the record body")
        name = raw[offset : offset + name_length].decode("utf-8", "surrogateescape")
        offset += name_length
        value = raw[offset : offset + value_length].decode("utf-8", "surrogateescape")
        offset += value_length
        pairs.append((name, value))
    return pairs


# ---------------------------------------------------------------------------
# CGI environment and child process management
# ---------------------------------------------------------------------------


def build_cgi_env(params):
    env = {"PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin")}
    for key in ("LANG", "LC_ALL", "TZ"):
        value = os.environ.get(key)
        if value:
            env[key] = value
    for name, value in params:
        if not name or "=" in name or "\x00" in name or "\x00" in value:
            continue
        env[name] = value
    env["GATEWAY_INTERFACE"] = GATEWAY_INTERFACE
    env["SERVER_SOFTWARE"] = SERVER_SOFTWARE
    return env


def register_child(proc):
    with CHILDREN_LOCK:
        CHILDREN.add(proc)


def unregister_child(proc):
    with CHILDREN_LOCK:
        CHILDREN.discard(proc)


def stop_child(proc, log):
    """SIGTERM the child's process group, wait ~1 s, then SIGKILL."""
    if proc is None:
        return
    if proc.poll() is not None:
        return
    try:
        os.killpg(proc.pid, signal.SIGTERM)
    except ProcessLookupError:
        return
    except OSError:
        try:
            proc.terminate()
        except OSError:
            return
    try:
        proc.wait(timeout=1.0)
        return
    except subprocess.TimeoutExpired:
        pass
    log(f"child pid={proc.pid} ignored SIGTERM; sending SIGKILL")
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    except OSError:
        try:
            proc.kill()
        except OSError:
            pass
    try:
        proc.wait(timeout=2.0)
    except subprocess.TimeoutExpired:
        log(f"child pid={proc.pid} did not exit after SIGKILL")


def kill_all_children(log):
    with CHILDREN_LOCK:
        procs = list(CHILDREN)
    for proc in procs:
        stop_child(proc, log)


def spawn_cgi(script_path, env, args, log):
    """Start the CGI directly, falling back to /bin/sh when exec fails."""
    cwd = os.path.dirname(script_path) or "."
    preexec = None
    if args.suexec:
        st = os.stat(script_path)
        owner_uid, owner_gid = st.st_uid, st.st_gid

        def preexec():
            os.setgroups([])
            os.setgid(owner_gid)
            os.setuid(owner_uid)

        log(f"spawn script={script_path} owner_uid={owner_uid} owner_gid={owner_gid} cwd={cwd}")

    def launch(argv):
        return subprocess.Popen(
            argv,
            cwd=cwd,
            env=env,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
            preexec_fn=preexec,
            close_fds=True,
        )

    try:
        return launch([script_path]), None
    except OSError as first_error:
        log(f"direct exec failed for {script_path}: {first_error}; trying /bin/sh")
        try:
            return launch(["/bin/sh", script_path]), None
        except (OSError, subprocess.SubprocessError) as fallback_error:
            return None, f"script not executable: {first_error}; /bin/sh fallback: {fallback_error}"
    except subprocess.SubprocessError as error:
        return None, f"child setup failed: {error}"


def feed_stdin(proc, payload):
    """Write the request body to the CGI on a helper thread, then close stdin."""
    stdin = proc.stdin
    if stdin is None:
        return
    try:
        if payload:
            stdin.write(payload)
            stdin.flush()
    except (BrokenPipeError, OSError):
        pass
    finally:
        try:
            stdin.close()
        except OSError:
            pass


# ---------------------------------------------------------------------------
# Request handling
# ---------------------------------------------------------------------------


def peer_closed(conn):
    """True when the peer half-closed and no buffered bytes remain."""
    try:
        conn.setblocking(False)
        try:
            return conn.recv(1, socket.MSG_PEEK) == b""
        finally:
            conn.setblocking(True)
    except (BlockingIOError, InterruptedError):
        return False
    except OSError:
        return True


def drain_peer(conn):
    """Non-blocking read of whatever the peer already queued."""
    try:
        conn.setblocking(False)
        try:
            return conn.recv(65536)
        finally:
            conn.setblocking(True)
    except (BlockingIOError, InterruptedError, OSError):
        return b""


def send_error_response(conn, request_id, message):
    """STDERR line + empty STDERR + END_REQUEST(appStatus=1)."""
    try:
        send_frame(conn, FCGI_STDERR, request_id, (message.rstrip() + "\n").encode("utf-8", "replace"))
        send_frame(conn, FCGI_STDERR, request_id, b"")
        send_end_request(conn, request_id, 1)
    except OSError:
        pass


def graceful_close(conn):
    """Half-close and drain so a queued error response is not lost to a RST."""
    try:
        conn.shutdown(socket.SHUT_WR)
    except OSError:
        return
    try:
        conn.settimeout(0.5)
        while conn.recv(65536):
            pass
    except (socket.timeout, OSError):
        pass


def reply_get_values(conn, request_id, content, args):
    try:
        requested = decode_name_values(content) if content else []
    except ProtocolError:
        requested = []
    known = {
        "FCGI_MAX_CONNS": str(args.max_connections),
        "FCGI_MAX_REQS": "1",
        "FCGI_MPXS_CONNS": "0",
    }
    body = bytearray()
    for name, _unused in requested:
        if name in known:
            body += encode_name_value(name, known[name])
    try:
        send_frame(conn, FCGI_GET_VALUES_RESULT, request_id, bytes(body))
    except OSError:
        pass


def pump_child(conn, request_id, proc, args, log):
    """Stream child output; kill it on peer disconnect. Returns keep-connection."""
    stdout = proc.stdout
    stderr = proc.stderr
    stdout_fd = stdout.fileno() if stdout is not None else None
    stderr_fd = stderr.fileno() if stderr is not None else None
    stdout_open = stdout_fd is not None
    stderr_open = stderr_fd is not None
    total_output = 0
    kill_reason = None
    peer_lost = False

    def emit(record_type, data):
        send_frame(conn, record_type, request_id, data)

    try:
        while stdout_open or stderr_open:
            if STOP.is_set():
                kill_reason = "shutdown"
                break
            ready_fds = [conn.fileno()]
            if stdout_open:
                ready_fds.append(stdout_fd)
            if stderr_open:
                ready_fds.append(stderr_fd)
            try:
                readable, _, _ = select.select(ready_fds, [], [], 0.1)
            except (OSError, ValueError):
                kill_reason = "client_disconnect"
                peer_lost = True
                break

            if conn.fileno() in readable:
                if peer_closed(conn):
                    kill_reason = "client_disconnect"
                    peer_lost = True
                    log(f"request_id={request_id} peer closed while CGI pid={proc.pid} was running")
                    break
                stray = drain_peer(conn)
                if len(stray) >= 2 and stray[1] == FCGI_ABORT_REQUEST:
                    kill_reason = "abort_request"
                else:
                    kill_reason = "unexpected_peer_data"
                log(f"request_id={request_id} {kill_reason} bytes={len(stray)}")
                break

            if stdout_open and stdout_fd in readable:
                chunk = os.read(stdout_fd, 65536)
                if not chunk:
                    stdout_open = False
                    emit(FCGI_STDOUT, b"")
                else:
                    total_output += len(chunk)
                    if total_output > args.max_output_bytes:
                        kill_reason = "output_limit"
                        break
                    emit(FCGI_STDOUT, chunk)

            if stderr_open and stderr_fd in readable:
                chunk = os.read(stderr_fd, 65536)
                if not chunk:
                    stderr_open = False
                    emit(FCGI_STDERR, b"")
                else:
                    total_output += len(chunk)
                    if total_output > args.max_output_bytes:
                        kill_reason = "output_limit"
                        break
                    emit(FCGI_STDERR, chunk)
    except OSError as error:
        kill_reason = "send_failed"
        peer_lost = True
        log(f"request_id={request_id} send failed: {error}")

    if kill_reason is not None:
        stop_child(proc, log)
        if kill_reason == "output_limit":
            send_error_response(conn, request_id, "output bound exceeded")
        return False

    # Child pipes reached EOF: flush anything still buffered, then end request.
    deadline = time.monotonic() + 2.0
    try:
        while (stdout_open or stderr_open) and time.monotonic() < deadline:
            pending = []
            if stdout_open:
                pending.append(stdout_fd)
            if stderr_open:
                pending.append(stderr_fd)
            if not pending:
                break
            readable, _, _ = select.select(pending, [], [], 0.1)
            for fd in readable:
                chunk = os.read(fd, 65536)
                if fd == stdout_fd:
                    if chunk:
                        emit(FCGI_STDOUT, chunk)
                    else:
                        stdout_open = False
                        emit(FCGI_STDOUT, b"")
                else:
                    if chunk:
                        emit(FCGI_STDERR, chunk)
                    else:
                        stderr_open = False
                        emit(FCGI_STDERR, b"")
        if stdout_open:
            emit(FCGI_STDOUT, b"")
        if stderr_open:
            emit(FCGI_STDERR, b"")
        # Pipes can close before the child exits; keep watching the peer so a
        # disconnect still kills the child promptly instead of waiting it out.
        exit_deadline = time.monotonic() + 5.0
        while proc.poll() is None:
            if STOP.is_set() or time.monotonic() > exit_deadline:
                stop_child(proc, log)
                return False
            try:
                readable, _, _ = select.select([conn.fileno()], [], [], 0.05)
            except (OSError, ValueError):
                stop_child(proc, log)
                return False
            if readable and peer_closed(conn):
                log(f"request_id={request_id} peer closed after child pipes reached EOF")
                stop_child(proc, log)
                return False
        return_code = proc.returncode
    except OSError as error:
        log(f"request_id={request_id} final flush failed: {error}")
        stop_child(proc, log)
        return False

    app_status = return_code if return_code and return_code > 0 else 0
    try:
        send_end_request(conn, request_id, app_status)
    except OSError:
        return False
    return True


def serve_request(conn, request_id, keep_conn, params, stdin_payload, args, log):
    script = ""
    for name, value in params:
        if name == "SCRIPT_FILENAME":
            script = value
            break
    if not script:
        send_error_response(conn, request_id, "missing SCRIPT_FILENAME")
        return keep_conn
    script_path = os.path.abspath(script)
    if not os.path.isfile(script_path):
        send_error_response(conn, request_id, f"script not found: {script_path}")
        return keep_conn
    env = build_cgi_env(params)
    proc, spawn_error = spawn_cgi(script_path, env, args, log)
    if proc is None:
        log(f"request_id={request_id} spawn failed: {spawn_error}")
        send_error_response(conn, request_id, spawn_error)
        return keep_conn
    register_child(proc)
    try:
        feeder = threading.Thread(target=feed_stdin, args=(proc, stdin_payload), daemon=True)
        feeder.start()
        return pump_child(conn, request_id, proc, args, log)
    finally:
        unregister_child(proc)
        stop_child(proc, log)


def read_request_payload(conn, request_id, args):
    params_raw = bytearray()
    stdin_payload = bytearray()
    params_done = False
    stdin_done = False
    while not (params_done and stdin_done):
        try:
            record_type, record_id, content = read_record(conn)
        except socket.timeout:
            raise ProtocolError("timed out reading the request body") from None
        if record_id != request_id:
            raise ProtocolError(f"record request_id {record_id} != {request_id}")
        if record_type == FCGI_PARAMS:
            if not content:
                params_done = True
                continue
            params_raw += content
            if len(params_raw) > args.max_params_bytes:
                raise BoundExceeded("params bound exceeded")
        elif record_type == FCGI_STDIN:
            if not content:
                stdin_done = True
                continue
            stdin_payload += content
            if len(stdin_payload) > args.max_stdin_bytes:
                raise BoundExceeded("stdin bound exceeded")
        elif record_type == FCGI_ABORT_REQUEST:
            raise Aborted()
        elif record_type == FCGI_GET_VALUES:
            continue
        else:
            raise ProtocolError(f"unexpected record type {record_type} in request stream")
    return bytes(params_raw), bytes(stdin_payload)


def wait_for_peer(conn):
    """Wait until the peer has bytes buffered or closes. False on close/stop."""
    while not STOP.is_set():
        try:
            conn.settimeout(0.5)
            data = conn.recv(1, socket.MSG_PEEK)
        except socket.timeout:
            continue
        except InterruptedError:
            continue
        except OSError:
            return False
        return data != b""
    return False


def handle_client(conn, peer, args, log):
    try:
        while not STOP.is_set():
            if not wait_for_peer(conn):
                return
            conn.settimeout(30.0)
            try:
                record_type, request_id, content = read_record(conn)
            except socket.timeout:
                log(f"peer={peer} timed out waiting for a record; closing")
                return
            except Disconnected:
                return
            except ProtocolError as error:
                log(f"peer={peer} protocol error: {error}")
                return

            if record_type == FCGI_GET_VALUES and request_id == 0:
                reply_get_values(conn, request_id, content, args)
                continue
            if record_type == FCGI_ABORT_REQUEST:
                continue
            if record_type != FCGI_BEGIN_REQUEST:
                log(f"peer={peer} expected BEGIN_REQUEST, got type {record_type}")
                return
            if len(content) < FCGI_BEGIN_REQUEST_BODY_LEN:
                log(f"peer={peer} short BEGIN_REQUEST body={len(content)}")
                return

            role = struct.unpack(">H", content[0:2])[0]
            flags = content[2]
            keep_conn = bool(flags & FCGI_KEEP_CONN)
            if request_id == 0 or role != FCGI_RESPONDER:
                log(f"peer={peer} unusable request request_id={request_id} role={role}")
                try:
                    send_end_request(conn, request_id, 0, FCGI_UNKNOWN_ROLE)
                except OSError:
                    pass
                return

            try:
                params_raw, stdin_payload = read_request_payload(conn, request_id, args)
            except BoundExceeded as error:
                log(f"peer={peer} request_id={request_id} {error}")
                send_error_response(conn, request_id, str(error))
                return
            except Aborted:
                log(f"peer={peer} request_id={request_id} aborted before spawn")
                return
            except ProtocolError as error:
                log(f"peer={peer} request_id={request_id} protocol error: {error}")
                return
            except Disconnected:
                return

            try:
                params = decode_name_values(params_raw)
            except ProtocolError as error:
                log(f"peer={peer} request_id={request_id} malformed params: {error}")
                send_error_response(conn, request_id, f"malformed params: {error}")
                return

            if not serve_request(conn, request_id, keep_conn, params, stdin_payload, args, log):
                return
    finally:
        graceful_close(conn)
        try:
            conn.close()
        except OSError:
            pass


def worker(conn, peer, args, log, slots):
    try:
        handle_client(conn, peer, args, log)
    except Exception as error:  # a malformed peer must never take the adapter down
        log(f"peer={peer} connection handler crashed: {type(error).__name__}: {error}")
        try:
            conn.close()
        except OSError:
            pass
    finally:
        slots.release()


def install_signal_handlers():
    def handler(_signum, _frame):
        STOP.set()
        listener = LISTENER
        if listener is not None:
            try:
                listener.close()
            except OSError:
                pass

    signal.signal(signal.SIGTERM, handler)
    signal.signal(signal.SIGINT, handler)


def main(argv=None):
    global LISTENER
    args = parse_args(argv)
    if args.suexec and os.geteuid() != 0:
        print(
            "REFERENCE_CGI_ADAPTER=ERROR reason=suexec_requires_euid_0 "
            f"euid={os.geteuid()}",
            file=sys.stderr,
            flush=True,
        )
        return 2

    log = AdapterLog(args.log)
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind((args.host, args.port))
        listener.listen(128)
        listener.settimeout(0.5)
    except OSError as error:
        print(f"REFERENCE_CGI_ADAPTER=ERROR reason=bind_failed detail={error}", file=sys.stderr, flush=True)
        log.close()
        listener.close()
        return 2

    LISTENER = listener
    install_signal_handlers()
    slots = threading.Semaphore(args.max_connections)
    ready = f"REFERENCE_CGI_ADAPTER=LISTENING host={args.host} port={args.port} suexec={int(args.suexec)}"
    print(ready, flush=True)
    log(ready)

    try:
        while not STOP.is_set():
            try:
                conn, peer = listener.accept()
            except socket.timeout:
                continue
            except OSError as error:
                if STOP.is_set():
                    break
                log(f"accept failed: {error}")
                break
            if not slots.acquire(blocking=False):
                log(f"peer={peer} refused: max_connections={args.max_connections} reached")
                try:
                    conn.close()
                except OSError:
                    pass
                continue
            thread = threading.Thread(target=worker, args=(conn, peer, args, log, slots), daemon=True)
            thread.start()
    finally:
        try:
            listener.close()
        except OSError:
            pass
        kill_all_children(log)
        log("REFERENCE_CGI_ADAPTER=STOPPED")
        log.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
