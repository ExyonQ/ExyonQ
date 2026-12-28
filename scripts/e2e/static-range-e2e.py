#!/usr/bin/env python3
# Copyright 2026 Antonio Cantallops Alba
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
"""FIX-12 static byte-range E2E — real exyonq binary + real HTTP/1.1 sockets.

Covers: GET/HEAD, exact binary bytes, single/open/suffix ranges,
multipart/byteranges, overlapping and mixed satisfiable/unsatisfiable sets,
416 (including a zero-length representation), If-Range ETag/date match and
mismatch, conditional precedence (304 wins over Range), malformed and multiple
Range header fields, and the range-count / multipart byte budgets.

The script is Linux-first (the epoll/sendfile path is Linux-only). On a
non-Linux host it reports NOT_APPLICABLE unless
``STATIC_RANGE_E2E_ALLOW_NONLINUX=1`` is set for local iteration; the Hyper
range path is the same code on both platforms, only the streaming path differs.

Exit codes: 0 all checks pass, 1 a check failed, 2 NOT_APPLICABLE platform.
"""

import hashlib
import os
import platform
import shutil
import socket
import subprocess
import sys
import tempfile
import time

MAX_RANGES_PER_REQUEST = 16
MAX_MULTIPART_BYTES = 4 * 1024 * 1024


class Failure(Exception):
    pass


passes = 0
failures = 0


def check(name, condition, detail=""):
    global passes, failures
    if condition:
        passes += 1
        print(f"PASS  {name}")
    else:
        failures += 1
        print(f"FAIL  {name}{': ' + detail if detail else ''}")


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def read_http_response(sock):
    """Read one response framed by Content-Length, then EOF (Connection: close)."""
    data = b""
    while b"\r\n\r\n" not in data:
        chunk = sock.recv(65536)
        if not chunk:
            raise Failure(f"connection closed before response head: {data!r}")
        data += chunk
    head, _, rest = data.partition(b"\r\n\r\n")
    lines = head.split(b"\r\n")
    status = int(lines[0].split(b" ")[1])
    headers = []
    for line in lines[1:]:
        if not line:
            continue
        name, _, value = line.partition(b":")
        headers.append((name.decode("ascii").strip().lower(), value.decode("latin-1").strip()))
    content_length = None
    for name, value in headers:
        if name == "content-length":
            content_length = int(value)
    body = rest
    while content_length is not None and len(body) < content_length:
        chunk = sock.recv(65536)
        if not chunk:
            break
        body += chunk
    # Connection: close — drain anything the server still sends.
    while True:
        chunk = sock.recv(65536)
        if not chunk:
            break
        body += chunk
    return status, headers, body


def http_request(port, method, path, headers=None, timeout=10.0):
    request = [f"{method} {path} HTTP/1.1", "Host: 127.0.0.1", "Connection: close"]
    for name, value in headers or []:
        request.append(f"{name}: {value}")
    raw = ("\r\n".join(request) + "\r\n\r\n").encode("latin-1")
    with socket.create_connection(("127.0.0.1", port), timeout=timeout) as sock:
        sock.settimeout(timeout)
        sock.sendall(raw)
        try:
            return read_http_response(sock)
        except socket.timeout as exc:
            raise Failure(f"timeout for {method} {path}") from exc


def header(headers, name):
    for key, value in headers:
        if key == name:
            return value
    return None


def header_all(headers, name):
    return [value for key, value in headers if key == name]


def parse_multipart(body, content_type):
    marker = "boundary="
    if not content_type.startswith("multipart/byteranges") or marker not in content_type:
        raise Failure(f"not multipart/byteranges: {content_type!r}")
    boundary = content_type.split(marker, 1)[1].strip().strip('"')
    if not boundary:
        raise Failure("empty multipart boundary")
    delimiter = b"--" + boundary.encode("ascii")
    parts = []
    if not body.startswith(delimiter + b"\r\n"):
        raise Failure("multipart body does not start with the boundary")
    cursor = len(delimiter) + 2
    while True:
        if body.startswith(b"--\r\n", cursor):
            cursor += len(b"--\r\n")
            break
        head_end = body.find(b"\r\n\r\n", cursor)
        if head_end < 0:
            raise Failure("multipart part header not terminated")
        part_head = body[cursor:head_end].decode("latin-1")
        cursor = head_end + 4
        next_delim = body.find(b"\r\n" + delimiter, cursor)
        if next_delim < 0:
            raise Failure("multipart closing boundary not found")
        payload = body[cursor:next_delim]
        cursor = next_delim + 2 + len(delimiter)
        part_headers = {}
        for line in part_head.split("\r\n"):
            name, _, value = line.partition(":")
            part_headers[name.strip().lower()] = value.strip()
        content_range = part_headers.get("content-range", "")
        if not content_range.startswith("bytes "):
            raise Failure(f"part without Content-Range: {part_headers}")
        spec = content_range[len("bytes "):].split("/")[0]
        start_s, _, end_s = spec.partition("-")
        parts.append((int(start_s), int(end_s), part_headers, payload))
    if cursor != len(body):
        raise Failure("trailing bytes after multipart closing boundary")
    return boundary, parts


def wait_ready(port, deadline=15.0):
    end = time.time() + deadline
    while time.time() < end:
        try:
            status, _, _ = http_request(port, "GET", "/assets/small.bin", timeout=1.0)
            if status == 200:
                return
        except (OSError, Failure):
            pass
        time.sleep(0.1)
    raise Failure("server did not become ready")


def run_checks(port, small, big):
    size = len(small)
    small_hash = sha256(small)

    # --- Full representation (streaming/sendfile path preserved) ---
    status, headers, body = http_request(port, "GET", "/assets/small.bin")
    check("GET full 200", status == 200, f"status={status}")
    check("GET full exact bytes/hash", body == small and sha256(body) == small_hash)
    check("GET full content-length", header(headers, "content-length") == str(size))
    check("GET full has no content-range", header(headers, "content-range") is None)
    etag = header(headers, "etag")
    last_modified = header(headers, "last-modified")
    check("GET full ETag present", bool(etag), f"etag={etag!r}")
    check("GET full Last-Modified present", bool(last_modified))

    # --- Single range, open range, suffix range ---
    status, headers, body = http_request(
        port, "GET", "/assets/small.bin", [("Range", "bytes=100-199")]
    )
    check("GET single range 206", status == 206, f"status={status}")
    check(
        "GET single range content-range",
        header(headers, "content-range") == f"bytes 100-199/{size}",
        f"content-range={header(headers, 'content-range')!r}",
    )
    check("GET single range exact bytes", body == small[100:200])
    check("GET single range content-length", header(headers, "content-length") == "100")
    check("GET single range ETag", bool(header(headers, "etag")))

    status, headers, body = http_request(
        port, "GET", "/assets/small.bin", [("Range", "bytes=1000-")]
    )
    check("GET open range 206", status == 206, f"status={status}")
    check(
        "GET open range content-range",
        header(headers, "content-range") == f"bytes 1000-{size - 1}/{size}",
        f"content-range={header(headers, 'content-range')!r}",
    )
    check("GET open range exact bytes", body == small[1000:])

    status, headers, body = http_request(
        port, "GET", "/assets/small.bin", [("Range", "bytes=-16")]
    )
    check("GET suffix range 206", status == 206, f"status={status}")
    check(
        "GET suffix range content-range",
        header(headers, "content-range") == f"bytes {size - 16}-{size - 1}/{size}",
        f"content-range={header(headers, 'content-range')!r}",
    )
    check("GET suffix range exact bytes", body == small[-16:])

    # --- HEAD: headers with no body ---
    status, headers, head_body = http_request(
        port, "HEAD", "/assets/small.bin", [("Range", "bytes=100-199")]
    )
    check("HEAD single range 206", status == 206, f"status={status}")
    check("HEAD single range content-range", header(headers, "content-range") == f"bytes 100-199/{size}")
    check("HEAD single range content-length", header(headers, "content-length") == "100")
    check("HEAD single range empty body", head_body == b"", f"body_len={len(head_body)}")

    # --- Multipart/byteranges, exact binary parts ---
    wanted = [(0, 15), (100, 119), (300, 399), (5000, 5100)]
    range_value = "bytes=" + ",".join(f"{a}-{b}" for a, b in wanted)
    status, headers, body = http_request(
        port, "GET", "/assets/small.bin", [("Range", range_value)]
    )
    check("GET multi-range 206", status == 206, f"status={status}")
    check("GET multi-range content-length matches body", header(headers, "content-length") == str(len(body)),
          f"cl={header(headers, 'content-length')} body={len(body)}")
    multipart_ok = False
    multipart_body_len = None
    try:
        boundary, parts = parse_multipart(body, header(headers, "content-type") or "")
        check("GET multi-range part count", len(parts) == len(wanted), f"parts={len(parts)}")
        ok = True
        for (start, end, part_headers, payload), (want_start, want_end) in zip(parts, wanted):
            expected = small[want_start:want_end + 1]
            ok = ok and start == want_start and end == want_end
            ok = ok and part_headers.get("content-type") == "application/octet-stream"
            ok = ok and payload == expected
        check("GET multi-range exact binary parts", ok)
        check("GET multi-range boundary present", bool(boundary))
        multipart_ok = True
        multipart_body_len = len(body)
    except Failure as exc:
        check("GET multi-range parses", False, str(exc))
    check("GET multi-range has no top-level content-range",
          header(headers, "content-range") is None)

    # Overlapping ranges are distinct parts, each with its own Content-Range.
    status, headers, body = http_request(
        port, "GET", "/assets/small.bin", [("Range", "bytes=0-63,32-95")]
    )
    check("GET overlapping multi-range 206", status == 206, f"status={status}")
    try:
        _, parts = parse_multipart(body, header(headers, "content-type") or "")
        check("GET overlapping parts exact",
              len(parts) == 2
              and parts[0][0:2] == (0, 63) and parts[0][3] == small[0:64]
              and parts[1][0:2] == (32, 95) and parts[1][3] == small[32:96])
    except Failure as exc:
        check("GET overlapping parts parse", False, str(exc))

    # Mixed satisfiable/unsatisfiable → one satisfiable range survives → plain 206.
    status, headers, body = http_request(
        port, "GET", "/assets/small.bin", [("Range", "bytes=0-9,999999-1000000")]
    )
    check("GET mixed satisfiability 206", status == 206, f"status={status}")
    check("GET mixed satisfiability content-range",
          header(headers, "content-range") == f"bytes 0-9/{size}",
          f"content-range={header(headers, 'content-range')!r}")
    check("GET mixed satisfiability exact bytes", body == small[0:10])

    # --- 416 (all unsatisfiable) ---
    status, headers, body = http_request(
        port, "GET", "/assets/small.bin", [("Range", f"bytes={size + 1000}-{size + 2000}")]
    )
    check("GET unsatisfiable 416", status == 416, f"status={status}")
    check("GET 416 content-range", header(headers, "content-range") == f"bytes */{size}",
          f"content-range={header(headers, 'content-range')!r}")
    check("GET 416 content-length 0", header(headers, "content-length") == "0")
    check("GET 416 empty body", body == b"")
    check("GET 416 accept-ranges", (header(headers, "accept-ranges") or "").lower() == "bytes")

    status, headers, body = http_request(port, "HEAD", "/assets/small.bin",
                                         [("Range", f"bytes={size + 1000}-")])
    check("HEAD unsatisfiable 416", status == 416 and body == b"", f"status={status}")

    # --- Zero-length representation ---
    status, headers, body = http_request(port, "GET", "/assets/empty.bin",
                                         [("Range", "bytes=0-0")])
    check("GET range on empty file 416", status == 416, f"status={status}")
    check("GET empty 416 content-range", header(headers, "content-range") == "bytes */0",
          f"content-range={header(headers, 'content-range')!r}")
    check("GET empty 416 empty body", body == b"")

    # --- If-Range (ETag) match / mismatch ---
    status, headers, body = http_request(
        port, "GET", "/assets/small.bin",
        [("If-Range", etag), ("Range", "bytes=0-31")],
    )
    check("If-Range ETag match 206", status == 206, f"status={status}")
    check("If-Range ETag match exact bytes", body == small[0:32])
    check("If-Range ETag match content-range",
          header(headers, "content-range") == f"bytes 0-31/{size}")

    status, headers, body = http_request(
        port, "GET", "/assets/small.bin",
        [("If-Range", '"stale-validator"'), ("Range", "bytes=0-31")],
    )
    check("If-Range ETag mismatch 200", status == 200, f"status={status}")
    check("If-Range ETag mismatch full body", body == small and header(headers, "content-range") is None)
    check("If-Range ETag mismatch full hash", sha256(body) == small_hash)

    # --- If-Range (HTTP-date) match / mismatch ---
    if last_modified:
        status, headers, body = http_request(
            port, "GET", "/assets/small.bin",
            [("If-Range", last_modified), ("Range", "bytes=0-31")],
        )
        check("If-Range date match 206", status == 206, f"status={status}")
        check("If-Range date match exact bytes", body == small[0:32])

        status, headers, body = http_request(
            port, "GET", "/assets/small.bin",
            [("If-Range", "Thu, 01 Jan 1970 00:00:00 GMT"), ("Range", "bytes=0-31")],
        )
        check("If-Range date mismatch 200", status == 200, f"status={status}")
        check("If-Range date mismatch full body", body == small)

        # --- Conditional precedence: 304 wins over Range ---
        status, headers, body = http_request(
            port, "GET", "/assets/small.bin",
            [("If-None-Match", etag), ("Range", "bytes=0-31")],
        )
        check("If-None-Match + Range 304", status == 304, f"status={status}")
        check("304 body empty", body == b"")
        check("304 no content-range", header(headers, "content-range") is None)

        status, headers, body = http_request(
            port, "GET", "/assets/small.bin",
            [("If-Modified-Since", last_modified), ("Range", "bytes=0-31")],
        )
        check("If-Modified-Since + Range 304", status == 304, f"status={status}")

    # --- HEAD multipart: exact Content-Length, no body ---
    status, headers, head_body = http_request(
        port, "HEAD", "/assets/small.bin", [("Range", range_value)]
    )
    check("HEAD multi-range 206", status == 206, f"status={status}")
    check("HEAD multi-range empty body", head_body == b"", f"body_len={len(head_body)}")
    if multipart_ok:
        check("HEAD multi-range content-length matches real multipart body",
              header(headers, "content-length") == str(multipart_body_len))
    check("HEAD multi-range content-type",
          (header(headers, "content-type") or "").startswith("multipart/byteranges"))

    # --- Malformed / multiple Range headers → ignore Range, full 200 ---
    for value in ["bytes=abc", "items=0-1", "bytes=10-5", "bytes="]:
        status, headers, body = http_request(
            port, "GET", "/assets/small.bin", [("Range", value)]
        )
        check(f"malformed Range {value!r} → full 200",
              status == 200 and body == small, f"status={status}")

    status, headers, body = http_request(
        port, "GET", "/assets/small.bin",
        [("Range", "bytes=0-1"), ("Range", "bytes=4-5")],
    )
    check("multiple Range header fields ignored → full 200",
          status == 200 and body == small, f"status={status}")

    # --- Range-count budget ---
    over_count = ",".join(f"{i}-{i}" for i in range(MAX_RANGES_PER_REQUEST + 1))
    status, headers, body = http_request(
        port, "GET", "/assets/small.bin", [("Range", f"bytes={over_count}")]
    )
    check(f"range count > {MAX_RANGES_PER_REQUEST} ignored → full 200",
          status == 200 and body == small, f"status={status}")

    at_count = ",".join(f"{i}-{i}" for i in range(MAX_RANGES_PER_REQUEST))
    status, headers, body = http_request(
        port, "GET", "/assets/small.bin", [("Range", f"bytes={at_count}")]
    )
    check(f"range count == {MAX_RANGES_PER_REQUEST} served as multipart",
          status == 206 and (header(headers, "content-type") or "").startswith("multipart/byteranges"),
          f"status={status}")

    # --- Multipart byte budget: 16 x 300 KiB = 4.5 MiB > 4 MiB ---
    big_range = "0-307199"
    over_bytes = ",".join([big_range] * MAX_RANGES_PER_REQUEST)
    status, headers, body = http_request(
        port, "GET", "/assets/big.bin", [("Range", f"bytes={over_bytes}")]
    )
    check("multipart byte budget exceeded → full 200",
          status == 200 and len(body) == len(big), f"status={status} body_len={len(body)}")
    check("multipart byte budget full hash", sha256(body) == sha256(big))

    # Under budget on the same big file is multipart.
    under = ",".join(["0-1023"] * 8)
    status, headers, body = http_request(
        port, "GET", "/assets/big.bin", [("Range", f"bytes={under}")]
    )
    check("multipart under byte budget 206",
          status == 206 and (header(headers, "content-type") or "").startswith("multipart/byteranges"),
          f"status={status}")

    # --- Large-file streaming/sendfile single range (>= SENDFILE_MIN_BYTES) ---
    big_size = len(big)
    start, end = 1024 * 1024, 1024 * 1024 + 4095
    status, headers, body = http_request(
        port, "GET", "/assets/big.bin", [("Range", f"bytes={start}-{end}")]
    )
    check("GET large single range 206", status == 206, f"status={status}")
    check("GET large single range content-range",
          header(headers, "content-range") == f"bytes {start}-{end}/{big_size}")
    check("GET large single range exact bytes/hash", body == big[start:end + 1],
          f"len={len(body)}")
    check("GET large single range content-length", header(headers, "content-length") == str(end - start + 1))
    status, headers, head_body = http_request(
        port, "HEAD", "/assets/big.bin", [("Range", f"bytes={start}-{end}")]
    )
    check("HEAD large single range 206, empty body",
          status == 206 and head_body == b"",
          f"status={status} body_len={len(head_body)}")

    # If-Range on a large file exercises the epoll/sendfile FSM gate too.
    _, big_headers, _ = http_request(port, "HEAD", "/assets/big.bin")
    big_etag = header(big_headers, "etag")
    big_last_modified = header(big_headers, "last-modified")
    status, headers, body = http_request(
        port, "GET", "/assets/big.bin",
        [("If-Range", big_etag or ""), ("Range", f"bytes={start}-{end}")],
    )
    check("large If-Range ETag match 206", status == 206, f"status={status}")
    check("large If-Range ETag match exact bytes", body == big[start:end + 1])
    status, headers, body = http_request(
        port, "GET", "/assets/big.bin",
        [("If-Range", '"stale-large-validator"'), ("Range", f"bytes={start}-{end}")],
    )
    check("large If-Range ETag mismatch 200", status == 200, f"status={status}")
    check("large If-Range mismatch full hash", sha256(body) == sha256(big))
    if big_last_modified:
        status, headers, body = http_request(
            port, "GET", "/assets/big.bin",
            [("If-Range", big_last_modified), ("Range", f"bytes={start}-{end}")],
        )
        check("large If-Range date match 206", status == 206, f"status={status}")
        check("large If-Range date match exact bytes", body == big[start:end + 1])

    # Server stays healthy after the abuse-shaped requests.
    status, headers, body = http_request(port, "GET", "/assets/small.bin")
    check("server healthy after range-limit requests", status == 200 and body == small)


def main():
    platform_name = platform.system()
    allow_nonlinux = os.environ.get("STATIC_RANGE_E2E_ALLOW_NONLINUX") == "1"
    if platform_name != "Linux" and not allow_nonlinux:
        print(f"RESULT=NOT_APPLICABLE LINUX_REQUIRED platform={platform_name} LOCAL_ITERATION_ONLY")
        return 2
    print(f"PLATFORM={platform_name} EPOLL_SENDFILE_PATH="
          f"{'EXERCISED' if platform_name == 'Linux' else 'NOT_EXERCISED'}")

    repo_root = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
    binary = os.environ.get("EXYONQ_BIN", os.path.join(repo_root, "target", "debug", "exyonq"))
    if not os.path.isfile(binary) or not os.access(binary, os.X_OK):
        print(f"FAIL: missing executable {binary} (set EXYONQ_BIN)")
        return 1

    tmp = tempfile.mkdtemp(prefix="exyonq-static-range-")
    process = None
    try:
        docroot = os.path.join(tmp, "public")
        os.makedirs(docroot)
        small = bytes((i * 37 + 11) & 0xFF for i in range(8192))
        big = bytes((i * 101 + 7) & 0xFF for i in range(2 * 1024 * 1024))
        with open(os.path.join(docroot, "small.bin"), "wb") as handle:
            handle.write(small)
        with open(os.path.join(docroot, "big.bin"), "wb") as handle:
            handle.write(big)
        with open(os.path.join(docroot, "empty.bin"), "wb") as handle:
            pass

        port = free_port()
        config = os.path.join(tmp, "exyonq.toml")
        with open(config, "w", encoding="utf-8") as handle:
            handle.write(
                f'config_version = 1\n'
                f'[[server]]\n'
                f'listen = "127.0.0.1:{port}"\n'
                f'routes = ["assets"]\n'
                f'[[route]]\n'
                f'name = "assets"\n'
                f'match = {{ path = "/assets" }}\n'
                f'root = "{docroot}"\n'
            )

        log_path = os.path.join(tmp, "exyonq.log")
        env = dict(os.environ, RUST_LOG="error")
        with open(log_path, "wb") as log:
            process = subprocess.Popen(
                [binary, "serve", "--config", config],
                stdout=log,
                stderr=subprocess.STDOUT,
                env=env,
            )
        try:
            wait_ready(port)
        except Failure:
            if process.poll() is not None:
                with open(log_path, "rb") as log:
                    sys.stderr.write(log.read().decode("utf-8", "replace"))
            raise

        run_checks(port, small, big)
    finally:
        if process is not None and process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)
        shutil.rmtree(tmp, ignore_errors=True)

    print(f"static-range-e2e: PASS={passes} FAIL={failures}")
    if failures:
        print("RESULT=FAIL")
        return 1
    print("RESULT=PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
