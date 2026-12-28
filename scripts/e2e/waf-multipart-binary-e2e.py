#!/usr/bin/env python3
"""WAF multipart binary-upload regression (EXY-CMD-1001 false positive).

A real WordPress media upload sends `multipart/form-data` with a PNG file part.
Compressed file bytes can contain ASCII that matches a command-injection
signature; built-in body detectors must inspect part headers and non-file text
fields, never the raw bytes of a file part.

Journey: `exyonq` serves a proxy route with WAF in block mode and a real
upstream HTTP server. POST /upload:
  - file part whose payload contains `;cat /etc/passwd` and `$(id)` -> 201;
  - text form field with the same command-injection text -> 403 blocked by WAF.
WordPress media journeys: authenticated-shaped multipart POSTs to
`/wp-admin/async-upload.php` (1x1 PNG) and `/wp-json/wp/v2/media` (~15 KiB
JPEG and 1.6 MiB chunked PNG) reach the upstream; malicious filename still 403.
The WAF does not authenticate WordPress; WordPress authorises the admin
session, while WAF only inspects headers, non-file fields and filenames.

Prints `WAF_MULTIPART_E2E=PASS` only when every assertion held.
"""
import base64
import http.client
import http.server
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
import traceback

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
BIN = os.environ.get("EXYONQ_BIN", os.path.join(ROOT, "target/debug/exyonq"))
# Real 1x1 PNG (68 bytes) and a real 1x1 JPEG (4989 bytes) generated with sips
# from that PNG; the JPEG gets trailing nuls only to exercise a ~15 KiB file
# body like the report's photo. Both are image payloads a WordPress admin may
# upload; the WAF must not scan file bytes as command injection.
PNG_1X1 = base64.b64decode("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=")
JPEG_1X1 = base64.b64decode("/9j/4AAQSkZJRgABAQAASABIAAD/4QBARXhpZgAATU0AKgAAAAgAAYdpAAQAAAABAAAAGgAAAAAAAqACAAQAAAABAAAAAaADAAQAAAABAAAAAQAAAAD/7QA4UGhvdG9zaG9wIDMuMAA4QklNBAQAAAAAAAA4QklNBCUAAAAAABDUHYzZjwCyBOmACZjs+EJ+/+IRrElDQ19QUk9GSUxFAAEBAAARnGFwcGwCAAAAbW50ckdSQVlYWVogB9wACAAXAA8ALgAPYWNzcEFQUEwAAAAAbm9uZQAAAAAAAAAAAAAAAAAAAAAAAPbWAAEAAAAA0y1hcHBsAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAFZGVzYwAAAMAAAAB5ZHNjbQAAATwAAAgaY3BydAAACVgAAAAjd3RwdAAACXwAAAAUa1RSQwAACZAAAAgMZGVzYwAAAAAAAAAfR2VuZXJpYyBHcmF5IEdhbW1hIDIuMiBQcm9maWxlAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAG1sdWMAAAAAAAAAHwAAAAxza1NLAAAALgAAAYRkYURLAAAAOgAAAbJjYUVTAAAAOAAAAex2aVZOAAAAQAAAAiRwdEJSAAAASgAAAmR1a1VBAAAALAAAAq5mckZVAAAAPgAAAtpodUhVAAAANAAAAxh6aFRXAAAAGgAAA0xrb0tSAAAAIgAAA2ZuYk5PAAAAOgAAA4hjc0NaAAAAKAAAA8JoZUlMAAAAJAAAA+pyb1JPAAAAKgAABA5kZURFAAAATgAABDhpdElUAAAATgAABIZzdlNFAAAAOAAABNR6aENOAAAAGgAABQxqYUpQAAAAJgAABSZlbEdSAAAAKgAABUxwdFBPAAAAUgAABXZubE5MAAAAQAAABchlc0VTAAAATAAABgh0aFRIAAAAMgAABlR0clRSAAAAJAAABoZmaUZJAAAARgAABqpockhSAAAAPgAABvBwbFBMAAAASgAABy5hckVHAAAALAAAB3hydVJVAAAAOgAAB6RlblVTAAAAPAAAB94AVgFhAGUAbwBiAGUAYwBuAOEAIABzAGkAdgDhACAAZwBhAG0AYQAgADIALAAyAEcAZQBuAGUAcgBpAHMAawAgAGcAcgDlACAAMgAsADIAIABnAGEAbQBtAGEALQBwAHIAbwBmAGkAbABHAGEAbQBtAGEAIABkAGUAIABnAHIAaQBzAG8AcwAgAGcAZQBuAOgAcgBpAGMAYQAgADIALgAyAEMepQB1ACAAaADsAG4AaAAgAE0A4AB1ACAAeADhAG0AIABDAGgAdQBuAGcAIABHAGEAbQBtAGEAIAAyAC4AMgBQAGUAcgBmAGkAbAAgAEcAZQBuAOkAcgBpAGMAbwAgAGQAYQAgAEcAYQBtAGEAIABkAGUAIABDAGkAbgB6AGEAcwAgADIALAAyBBcEMAQzBDAEOwRMBD0EMAAgAEcAcgBhAHkALQQzBDAEPAQwACAAMgAuADIAUAByAG8AZgBpAGwAIABnAOkAbgDpAHIAaQBxAHUAZQAgAGcAcgBpAHMAIABnAGEAbQBtAGEAIAAyACwAMgDBAGwAdABhAGwA4QBuAG8AcwAgAHMAegD8AHIAawBlACAAZwBhAG0AbQBhACAAMgAuADKQGnUocHCWjlFJXqYAMgAuADKCcl9pY8+P8Md8vBgAINaMwMkAIKwQucgAIAAyAC4AMgAg1QS4XNMMx3wARwBlAG4AZQByAGkAcwBrACAAZwByAOUAIABnAGEAbQBtAGEAIAAyACwAMgAtAHAAcgBvAGYAaQBsAE8AYgBlAGMAbgDhACABYQBlAGQA4QAgAGcAYQBtAGEAIAAyAC4AMgXSBdAF3gXUACAF0AXkBdUF6AAgBdsF3AXcBdkAIAAyAC4AMgBHAGEAbQBhACAAZwByAGkAIABnAGUAbgBlAHIAaQBjAQMAIAAyACwAMgBBAGwAbABnAGUAbQBlAGkAbgBlAHMAIABHAHIAYQB1AHMAdAB1AGYAZQBuAC0AUAByAG8AZgBpAGwAIABHAGEAbQBtAGEAIAAyACwAMgBQAHIAbwBmAGkAbABvACAAZwByAGkAZwBpAG8AIABnAGUAbgBlAHIAaQBjAG8AIABkAGUAbABsAGEAIABnAGEAbQBtAGEAIAAyACwAMgBHAGUAbgBlAHIAaQBzAGsAIABnAHIA5QAgADIALAAyACAAZwBhAG0AbQBhAHAAcgBvAGYAaQBsZm6QGnBwXqZ8+2VwADIALgAyY8+P8GWHTvZOAIIsMLAw7DCkMKww8zDeACAAMgAuADIAIDDXMO0w1TChMKQw6wOTA7UDvQO5A7oDzAAgA5MDugPBA7kAIAOTA6wDvAO8A7EAIAAyAC4AMgBQAGUAcgBmAGkAbAAgAGcAZQBuAOkAcgBpAGMAbwAgAGQAZQAgAGMAaQBuAHoAZQBuAHQAbwBzACAAZABhACAARwBhAG0AbQBhACAAMgAsADIAQQBsAGcAZQBtAGUAZQBuACAAZwByAGkAagBzACAAZwBhAG0AbQBhACAAMgAsADIALQBwAHIAbwBmAGkAZQBsAFAAZQByAGYAaQBsACAAZwBlAG4A6QByAGkAYwBvACAAZABlACAAZwBhAG0AbQBhACAAZABlACAAZwByAGkAcwBlAHMAIAAyACwAMg4jDjEOBw4qDjUOQQ4BDiEOIQ4yDkAOAQ4jDiIOTA4XDjEOSA4nDkQOGwAgADIALgAyAEcAZQBuAGUAbAAgAEcAcgBpACAARwBhAG0AYQAgADIALAAyAFkAbABlAGkAbgBlAG4AIABoAGEAcgBtAGEAYQBuACAAZwBhAG0AbQBhACAAMgAsADIAIAAtAHAAcgBvAGYAaQBpAGwAaQBHAGUAbgBlAHIAaQENAGsAaQAgAEcAcgBhAHkAIABHAGEAbQBtAGEAIAAyAC4AMgAgAHAAcgBvAGYAaQBsAFUAbgBpAHcAZQByAHMAYQBsAG4AeQAgAHAAcgBvAGYAaQBsACAAcwB6AGEAcgBvAVsAYwBpACAAZwBhAG0AbQBhACAAMgAsADIGOgYnBkUGJwAgADIALgAyACAGRAZIBkYAIAYxBkUGJwYvBkoAIAY5BicGRQQeBDEESQQwBE8AIARBBDUEQAQwBE8AIAQzBDAEPAQ8BDAAIAAyACwAMgAtBD8EQAQ+BEQEOAQ7BEwARwBlAG4AZQByAGkAYwAgAEcAcgBhAHkAIABHAGEAbQBtAGEAIAAyAC4AMgAgAFAAcgBvAGYAaQBsAGUAAHRleHQAAAAAQ29weXJpZ2h0IEFwcGxlIEluYy4sIDIwMTIAAFhZWiAAAAAAAADzUQABAAAAARbMY3VydgAAAAAAAAQAAAAABQAKAA8AFAAZAB4AIwAoAC0AMgA3ADsAQABFAEoATwBUAFkAXgBjAGgAbQByAHcAfACBAIYAiwCQAJUAmgCfAKQAqQCuALIAtwC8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")
JPEG_15K = JPEG_1X1 + b"\x00" * (15000 - len(JPEG_1X1))
WP_ASYNC_PATH = "/wp-admin/async-upload.php"
WP_MEDIA_PATH = "/wp-json/wp/v2/media"
WP_ADMIN_HEADERS = {
    "Cookie": "wordpress_logged_in_fixture=1; wordpress_sec_fixture=1",
    "X-WP-Nonce": "fixture-nonce",
}
WORK = tempfile.mkdtemp(prefix="exyonq-waf-multipart-")
BOUNDARY = "XyZ"
CHECKS = []


def check(name, condition, detail=""):
    CHECKS.append((name, bool(condition)))
    print(f"{'PASS' if condition else 'FAIL'} {name} {detail}".rstrip())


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


class Upstream(http.server.BaseHTTPRequestHandler):
    def do_POST(self):  # noqa: N802 (stdlib handler API)
        length = int(self.headers.get("content-length", "0"))
        self.rfile.read(length)
        body = b"uploaded\n"
        self.send_response(201)
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_args):
        pass


def multipart(field, filename, payload):
    disposition = f'--{BOUNDARY}\r\nContent-Disposition: form-data; name="{field}"'
    if filename:
        disposition += f'; filename="{filename}"\r\nContent-Type: image/png'
    return (
        disposition.encode()
        + b"\r\n\r\n"
        + payload
        + f"\r\n--{BOUNDARY}--\r\n".encode()
    )


def wp_multipart(file_field, filename, content_type, payload, extra_fields=()):
    parts = [f"--{BOUNDARY}\r\n".encode()]
    for name, value in extra_fields:
        parts.append(
            f'Content-Disposition: form-data; name="{name}"\r\n\r\n{value}\r\n'.encode()
        )
    parts.append(
        (
            f'--{BOUNDARY}\r\nContent-Disposition: form-data; name="{file_field}"; '
            f'filename="{filename}"\r\nContent-Type: {content_type}\r\n\r\n'
        ).encode()
        + payload
        + f"\r\n--{BOUNDARY}--\r\n".encode()
    )
    return b"".join(parts)


def post(port, body, chunked=False, path="/upload", extra_headers=None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=15)
    headers = {"Content-Type": f"multipart/form-data; boundary={BOUNDARY}"}
    if extra_headers:
        headers.update(extra_headers)
    encoded = False
    if chunked:
        midpoint = len(body) // 2
        body = [body[:midpoint], body[midpoint:]]
        headers["Transfer-Encoding"] = "chunked"
        encoded = True
    else:
        headers["Content-Length"] = str(len(body))
    conn.request(
        "POST",
        path,
        body=body,
        headers=headers,
        encode_chunked=encoded,
    )
    response = conn.getresponse()
    result = (response.status, response.read())
    conn.close()
    return result


def main():
    if not os.access(BIN, os.X_OK):
        print(f"WAF_MULTIPART_E2E=NOT_EXECUTED reason=missing_binary path={BIN}")
        return 3

    upstream_port = free_port()
    upstream = http.server.ThreadingHTTPServer(("127.0.0.1", upstream_port), Upstream)
    threading.Thread(target=upstream.serve_forever, daemon=True).start()
    port = free_port()
    config = os.path.join(WORK, "waf-multipart.toml")
    with open(config, "w", encoding="utf-8") as handle:
        handle.write(
            f"""
config_version = 2

[logging.console]
enabled = true
stream = "stdout"

[waf]
enabled = true
mode = "block"
engine = "native"

[[server]]
listen = "127.0.0.1:{port}"
routes = ["site"]

[[route]]
name = "site"
match = {{ path = "/" }}
upstream = "backend"

[[upstream]]
name = "backend"
target = "http://127.0.0.1:{upstream_port}"
timeout_ms = 5000
"""
        )

    validation = subprocess.run(
        [BIN, "validate", "--config", config], cwd=ROOT, capture_output=True, text=True
    )
    check("config_valid", validation.returncode == 0, validation.stderr.strip()[:300])
    if validation.returncode != 0:
        print("WAF_MULTIPART_E2E=FAIL failed=config_valid")
        return 1

    env = dict(os.environ)
    env["EXYONQ_CONTROL_SOCKET"] = os.path.join(WORK, "ctl.sock")
    proc = subprocess.Popen(
        [BIN, "serve", "--config", config],
        cwd=ROOT,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        env=env,
    )
    try:
        check("listening", wait_tcp(port), f"port={port}")
        if not wait_tcp(port):
            print("WAF_MULTIPART_E2E=FAIL failed=listening")
            return 1

        file_payload = b"\x89PNG\r\n\x1a\n;cat /etc/passwd\n$(id)\n"
        file_status, file_body = post(port, multipart("file", "photo.png", file_payload))
        check(
            "binary_file_allowed",
            file_status == 201,
            f"status={file_status} body={file_body[:80]!r}",
        )
        check("binary_file_reaches_upstream", file_body == b"uploaded\n", repr(file_body[:80]))

        text_status, text_body = post(port, multipart("cmd", None, b";cat /etc/passwd"))
        check(
            "text_field_blocked",
            text_status == 403,
            f"status={text_status} body={text_body[:80]!r}",
        )
        check("text_field_waf_body", text_body == b"blocked by waf\n", repr(text_body[:80]))

        chunked_file_status, chunked_file_body = post(
            port, multipart("file", "photo.png", file_payload), chunked=True
        )
        check(
            "binary_file_chunked_allowed",
            chunked_file_status == 201,
            f"status={chunked_file_status} body={chunked_file_body[:80]!r}",
        )
        chunked_text_status, chunked_text_body = post(
            port, multipart("cmd", None, b";cat /etc/passwd"), chunked=True
        )
        check(
            "text_field_chunked_blocked",
            chunked_text_status == 403,
            f"status={chunked_text_status} body={chunked_text_body[:80]!r}",
        )

        # Exact reported WordPress media journeys: authenticated admin headers
        # are forwarded; the WAF sees real PNG/JPEG file parts and must let
        # them reach the app. Text fields and filenames stay inspectable.
        png_body = wp_multipart(
            "async-upload",
            "pixel.png",
            "image/png",
            PNG_1X1,
            extra_fields=[("_wpnonce", "fixture-nonce"), ("action", "upload-attachment")],
        )
        wp_png_status, wp_png_body = post(
            port,
            png_body,
            path=WP_ASYNC_PATH,
            extra_headers=WP_ADMIN_HEADERS,
        )
        check(
            "wp_async_png_allowed",
            wp_png_status == 201 and wp_png_body == b"uploaded\n",
            f"status={wp_png_status} body={wp_png_body[:80]!r}",
        )

        jpeg_body = wp_multipart(
            "file",
            "photo-15k.jpg",
            "image/jpeg",
            JPEG_15K,
            extra_fields=[("title", "fixture"), ("alt_text", "fixture")],
        )
        wp_jpeg_status, wp_jpeg_body = post(
            port,
            jpeg_body,
            path=WP_MEDIA_PATH,
            extra_headers=WP_ADMIN_HEADERS,
        )
        check(
            "wp_rest_jpeg_allowed",
            wp_jpeg_status == 201 and wp_jpeg_body == b"uploaded\n",
            f"status={wp_jpeg_status} body={wp_jpeg_body[:80]!r}",
        )

        large_png = PNG_1X1 + b"\x00" * (1_600_000 - len(PNG_1X1))
        large_body = wp_multipart(
            "file",
            "large-1600x900.png",
            "image/png",
            large_png,
            extra_fields=[("title", "large fixture")],
        )
        large_status, large_resp = post(
            port,
            large_body,
            chunked=True,
            path=WP_MEDIA_PATH,
            extra_headers=WP_ADMIN_HEADERS,
        )
        check(
            "wp_rest_large_png_chunked_allowed",
            large_status == 201 and large_resp == b"uploaded\n",
            f"status={large_status} body={large_resp[:80]!r}",
        )

        evil_filename_body = wp_multipart(
            "file",
            "evil;cat /etc/passwd.png",
            "image/png",
            PNG_1X1,
            extra_fields=[("title", "fixture")],
        )
        evil_status, evil_resp = post(
            port,
            evil_filename_body,
            path=WP_MEDIA_PATH,
            extra_headers=WP_ADMIN_HEADERS,
        )
        check(
            "wp_filename_attack_blocked",
            evil_status == 403 and evil_resp == b"blocked by waf\n",
            f"status={evil_status} body={evil_resp[:80]!r}",
        )
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
        upstream.shutdown()
        upstream.server_close()

    failed = [name for name, ok in CHECKS if not ok]
    if failed:
        print(f"WAF_MULTIPART_E2E=FAIL failed={','.join(failed)}")
        return 1
    print(f"WAF_MULTIPART_E2E=PASS checks={len(CHECKS)}")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception:  # noqa: BLE001 - report the real failure
        traceback.print_exc()
        print("WAF_MULTIPART_E2E=FAIL reason=exception")
        sys.exit(1)
