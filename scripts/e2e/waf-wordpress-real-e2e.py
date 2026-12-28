#!/usr/bin/env python3
"""Real WordPress + PHP-FPM + MySQL + ExyonQ WAF E2E (WAF-12).

Topology (all real, isolated; no production access):
  HTTP client -> exyonq (current tree binary, WAF block mode) -> FastCGI TCP ->
  official WordPress PHP-FPM container -> MySQL 8.4 container.
The WordPress document root is bind-mounted at the same absolute path in the
container and on the host so ExyonQ's FastCGI resolver and PHP-FPM agree on
SCRIPT_FILENAME. WordPress is installed through the real install.php flow;
admin login is a real wp-login.php cookie session; REST media uses the real
X-WP-Nonce from admin-ajax.php; async-upload uses the nonce from media-new.php.

Checks: admin PNG upload via /wp-admin/async-upload.php; REST JPEG with a
`.htaccess`/`.env`/`id_rsa` title (WAF-11 context) and REST large PNG via
Transfer-Encoding: chunked; response/DB/storage existence and exact SHA-256 of
the stored original; malicious text field and filename blocked by the expected
native WAF rule; unauthenticated REST (401 JSON) and async (302 login) denied by
WordPress, not by the WAF. Prints WAF_WORDPRESS_REAL_E2E=PASS checks=N.
"""
import argparse
import base64
import hashlib
import http.client
import http.cookiejar
import json
import os
import random
import re
import secrets
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time
import traceback
import urllib.error
import urllib.parse
import urllib.request
import zlib

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
DEFAULT_BIN = os.environ.get("EXYONQ_BIN", os.path.join(ROOT, "target/debug/exyonq"))
WP_IMAGE = os.environ.get("EXY_WP_IMAGE", "wordpress:php8.5-fpm")
MYSQL_IMAGE = os.environ.get("EXY_MYSQL_IMAGE", "mysql:8.4")
PNG_1X1 = base64.b64decode(
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII="
)
UA = "Mozilla/5.0 (X11; Linux x86_64) ExyonQ-WAF-WordPress-Lab/1.0"
JPEG_GRADIENT = base64.b64decode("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")
CHECKS = []
ARGS = None
STATE = {"work": None, "suffix": None, "network": None, "mysql": None, "fpm": None, "exy": None, "keep": False}


def check(name, condition, detail=""):
    CHECKS.append((name, bool(condition)))
    print(f"{'PASS' if condition else 'FAIL'} {name} {detail}".rstrip(), flush=True)


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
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


def run(cmd, cwd=None, timeout=180, env=None):
    return subprocess.run(cmd, cwd=cwd, timeout=timeout, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)


def docker(*args, timeout=180):
    return run(["docker", *args], timeout=timeout)


def ensure_image(image):
    info = docker("image", "inspect", image, "--format", "{{.Id}}")
    if info.returncode != 0:
        pulled = docker("pull", image, timeout=900)
        if pulled.returncode != 0:
            raise RuntimeError(f"docker pull {image} failed: {pulled.stderr[-400:]}")
        info = docker("image", "inspect", image, "--format", "{{.Id}}")
    if info.returncode != 0:
        raise RuntimeError(f"docker image inspect {image} failed: {info.stderr[-400:]}")
    return info.stdout.strip()


def opener_with_cookies(cj):
    opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))
    opener.addheaders = [("User-Agent", UA)]
    return opener


def cookie_header(cj):
    return "; ".join(f"{cookie.name}={cookie.value}" for cookie in cj)


def multipart(parts, boundary=None):
    boundary = boundary or ("----ExyWp" + secrets.token_hex(8))
    out = bytearray()
    for name, filename, content_type, payload in parts:
        out += f"--{boundary}\r\n".encode()
        out += f'Content-Disposition: form-data; name="{name}"'.encode()
        if filename is not None:
            out += f'; filename="{filename}"'.encode()
        out += b"\r\n"
        if content_type:
            out += f"Content-Type: {content_type}\r\n".encode()
        out += b"\r\n"
        out += payload
        out += b"\r\n"
    out += f"--{boundary}--\r\n".encode()
    return boundary, bytes(out)


def raw_request(port, method, path, body=None, headers=None, chunked=False, timeout=180):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    hdrs = {"Host": f"lvh.me:{port}", "User-Agent": UA}
    if headers:
        hdrs.update(headers)
    if chunked:
        hdrs["Transfer-Encoding"] = "chunked"
        hdrs.pop("Content-Length", None)
        chunks = [body[i : i + 65536] for i in range(0, len(body), 65536)]
        conn.request(method, path, body=iter(chunks), headers=hdrs, encode_chunked=True)
    else:
        if body is not None:
            hdrs["Content-Length"] = str(len(body))
        conn.request(method, path, body=body, headers=hdrs)
    response = conn.getresponse()
    payload = response.read()
    result = (response.status, payload, {k.lower(): v for k, v in response.getheaders()})
    conn.close()
    return result


def make_noise_png(width=800, height=600, seed=20261223):
    rng = random.Random(seed)
    raw = bytearray()
    for _y in range(height):
        raw.append(0)
        raw.extend(rng.randbytes(width * 3) if hasattr(rng, "randbytes") else bytes(rng.randrange(256) for _ in range(width * 3)))

    def chunk(kind, data):
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data) & 0xFFFFFFFF)

    return (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0))
        + chunk(b"IDAT", zlib.compress(bytes(raw), 6))
        + chunk(b"IEND", b"")
    )


def read_log():
    path = os.path.join(STATE["work"], "exyonq.log")
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as handle:
            return handle.read()
    except OSError:
        return ""


def log_since(offset):
    return read_log()[offset:]


def find_rule_for_request(request_id, log_text):
    if not request_id:
        return []
    return [line for line in log_text.splitlines() if request_id in line and "waf violation" in line]


def has_waf_block(log_text):
    return "waf_block" in log_text or "action=Block" in log_text


def has_crs_attack_rule(log_text):
    """True when a non-skip CRS attack-family rule (930-934) matched."""
    for line in log_text.splitlines():
        if "waf violation" not in line or "action=Block" not in line:
            continue
        match = re.search(r"rule_id=([0-9]{4,})", line)
        if not match:
            continue
        rule_id = match.group(1)
        if rule_id[:3] in {"930", "931", "932", "933", "934"} and not rule_id.endswith(
            ("013", "014", "015", "016", "017", "018")
        ):
            return True
    return False


def install_wordpress(port, base):
    cj = http.cookiejar.CookieJar()
    op = opener_with_cookies(cj)
    for attempt in range(40):
        try:
            page = op.open(base + "/wp-admin/install.php", timeout=20).read().decode("utf-8", "replace")
            break
        except (urllib.error.URLError, OSError, http.client.HTTPException) as exc:
            if attempt == 39:
                raise RuntimeError(f"WordPress install page unavailable: {exc}")
            time.sleep(0.5)
    if "Success!" in page:
        return
    if "Already Installed" in page:
        return
    if 'name="language"' in page or 'name="weblog_title"' not in page:
        op.open(urllib.request.Request(base + "/wp-admin/install.php?step=1", data=urllib.parse.urlencode({"language": "en_US"}).encode(), method="POST"), timeout=30).read()
    admin_password = "WpTest!" + secrets.token_hex(8) + "#9aZ"
    data = urllib.parse.urlencode(
        {
            "weblog_title": "ExyonQ WAF WordPress Lab",
            "user_name": "admin",
            "admin_password": admin_password,
            "admin_password2": admin_password,
            "admin_email": "admin@example.test",
            "blog_public": "0",
            "Submit": "Install WordPress",
            "language": "en_US",
        }
    ).encode()
    try:
        page = op.open(urllib.request.Request(base + "/wp-admin/install.php?step=2", data=data, method="POST"), timeout=60).read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        page = exc.read().decode("utf-8", "replace")
    if "Success!" not in page and "Already Installed" not in page:
        raise RuntimeError("WordPress install failed: " + re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", page))[:400])
    return admin_password


def main():
    global ARGS
    parser = argparse.ArgumentParser()
    parser.add_argument("--exyonq-bin", default=DEFAULT_BIN)
    parser.add_argument("--work-dir", default=None)
    parser.add_argument("--out-dir", default=None)
    parser.add_argument("--wp-image", default=WP_IMAGE)
    parser.add_argument("--mysql-image", default=MYSQL_IMAGE)
    parser.add_argument("--keep", action="store_true", help="keep containers/workdir for debugging")
    parser.add_argument(
        "--crs-rules-file",
        default=os.environ.get("EXYONQ_CRS_RULES_FILE", ""),
        help="run with real CRS enabled (rules file including CRS setup+rules); builtins off to isolate CRS",
    )
    ARGS = parser.parse_args()
    crs_mode = bool(ARGS.crs_rules_file)
    if crs_mode and not os.path.isfile(ARGS.crs_rules_file):
        print(f"WAF_WORDPRESS_REAL_E2E=NOT_EXECUTED reason=missing_crs_rules_file path={ARGS.crs_rules_file}")
        return 3
    STATE["keep"] = ARGS.keep
    if not os.access(ARGS.exyonq_bin, os.X_OK):
        print(f"WAF_WORDPRESS_REAL_E2E=NOT_EXECUTED reason=missing_binary path={ARGS.exyonq_bin}")
        return 3
    if run(["docker", "info"], timeout=30).returncode != 0:
        print("WAF_WORDPRESS_REAL_E2E=NOT_EXECUTED reason=docker_unavailable")
        return 3
    parent = os.path.expanduser("~") if sys.platform == "darwin" else None
    work = ARGS.work_dir or tempfile.mkdtemp(prefix="exy-wp-e2e-", dir=parent)
    if not ARGS.work_dir:
        pass
    os.makedirs(work, exist_ok=True)
    if os.listdir(work) and not ARGS.work_dir:
        shutil.rmtree(work)
        os.makedirs(work)
    STATE["work"] = work
    suffix = secrets.token_hex(4)
    STATE["suffix"] = suffix
    STATE["network"] = f"exy-wp-net-{suffix}"
    STATE["mysql"] = f"exy-wp-mysql-{suffix}"
    STATE["fpm"] = f"exy-wp-fpm-{suffix}"
    html = os.path.join(work, "html")
    os.makedirs(html, exist_ok=True)
    mysql_pass = secrets.token_hex(16)
    root_pass = secrets.token_hex(16)
    admin_password = None
    http_port = free_port()
    fpm_port = free_port()
    db_image_id = None
    wp_image_id = None
    summary = {
        "work_dir": work,
        "http_port": http_port,
        "fpm_port": fpm_port,
        "waf_profile": "crs" if crs_mode else "native",
        "crs_rules_file": ARGS.crs_rules_file if crs_mode else None,
    }
    try:
        db_image_id = ensure_image(ARGS.mysql_image)
        wp_image_id = ensure_image(ARGS.wp_image)
        r = docker("network", "create", STATE["network"])
        if r.returncode != 0:
            raise RuntimeError(f"docker network create failed: {r.stderr[-300:]}")
        r = docker(
            "run", "-d", "--name", STATE["mysql"], "--network", STATE["network"],
            "-e", "MYSQL_DATABASE=wordpress", "-e", "MYSQL_USER=wpuser",
            "-e", f"MYSQL_PASSWORD={mysql_pass}", "-e", f"MYSQL_ROOT_PASSWORD={root_pass}",
            ARGS.mysql_image,
        )
        if r.returncode != 0:
            raise RuntimeError(f"docker run mysql failed: {r.stderr[-400:]}")
        mysql_ready = False
        for _ in range(90):
            ping = docker("exec", STATE["mysql"], "mysqladmin", "ping", "-h127.0.0.1", "-uroot", f"-p{root_pass}", "--silent")
            if ping.returncode == 0:
                mysql_ready = True
                break
            time.sleep(1)
        check("mysql_ready", mysql_ready, "MySQL 8.4 container")
        if not mysql_ready:
            raise RuntimeError("MySQL did not become ready")
        r = docker(
            "run", "-d", "--name", STATE["fpm"], "--network", STATE["network"],
            "-e", f"WORDPRESS_DB_HOST={STATE['mysql']}:3306", "-e", "WORDPRESS_DB_USER=wpuser",
            "-e", f"WORDPRESS_DB_PASSWORD={mysql_pass}", "-e", "WORDPRESS_DB_NAME=wordpress",
            "-e", "WORDPRESS_TABLE_PREFIX=wp_",
            "-p", f"127.0.0.1:{fpm_port}:9000",
            "-v", f"{html}:{html}", "-w", html,
            ARGS.wp_image,
        )
        if r.returncode != 0:
            raise RuntimeError(f"docker run wordpress failed: {r.stderr[-400:]}")
        fpm_ready = wait_port(fpm_port, timeout=60)
        check("php_fpm_listening", fpm_ready, f"127.0.0.1:{fpm_port}->9000")
        if not fpm_ready:
            raise RuntimeError("PHP-FPM port not listening")
        # Wait until the official entrypoint has populated the mounted docroot.
        wp_files_ready = False
        for _ in range(60):
            if os.path.isfile(os.path.join(html, "wp-includes", "version.php")):
                wp_files_ready = True
                break
            time.sleep(0.5)
        check("wordpress_files_copied", wp_files_ready, html)
        if not wp_files_ready:
            raise RuntimeError("WordPress files were not populated in mounted docroot")
        # The official image populates wp-includes/version.php before the
        # wp-content tree. The static route's root is <html>/wp-content; if the
        # server starts before that directory exists its initial static snapshot
        # is empty and the first uploaded files stay unreachable. Wait for the
        # tree without changing the observable check count.
        for _ in range(120):
            if os.path.isdir(os.path.join(html, "wp-content")):
                break
            time.sleep(0.25)
        if crs_mode:
            waf_block = f"""
[waf]
enabled = true
mode = "block"
engine = "native"
fail_policy = "closed_for_invalid_rules"
max_inspection_body_bytes = 16777216

[[waf.ruleset]]
id = "crs"
rules_file = {json.dumps(ARGS.crs_rules_file)}
inbound_threshold = 5

[waf.ruleset.builtins]
sql_injection = "off"
xss = "off"
path_traversal = "off"
command_injection = "off"
header_anomaly = "off"
bot_ua = "off"
ip_filter = {{ enabled = false }}
"""
        else:
            waf_block = """
[waf]
enabled = true
mode = "block"
engine = "native"
"""
        config = f"""
config_version = 2

[logging.console]
enabled = true
stream = "stdout"

[logging.access]
enabled = true

{waf_block}

[[server]]
listen = "127.0.0.1:{http_port}"
routes = ["wp-content", "wordpress"]

[[route]]
name = "wp-content"
match = {{ path = "/wp-content" }}
root = "{html}/wp-content"

[[route]]
name = "wordpress"
match = {{ path = "/" }}
fastcgi = "php"
front_controller = "index.php"

[[fcgi_pool]]
name = "php"
address = "127.0.0.1:{fpm_port}"
transport = "tcp"
document_root = "{html}"
max_concurrency = 8
total_timeout_ms = 120000
script_extensions = [".php"]
"""
        config_path = os.path.join(work, "exyonq.toml")
        with open(config_path, "w", encoding="utf-8") as handle:
            handle.write(config)
        validation = run([ARGS.exyonq_bin, "validate", "--config", config_path], cwd=ROOT, timeout=30)
        check("exyonq_config_valid", validation.returncode == 0, validation.stdout.strip()[-160:])
        if validation.returncode != 0:
            raise RuntimeError("ExyonQ config validation failed: " + validation.stdout[-500:])
        env = dict(os.environ)
        env["EXYONQ_CONTROL_SOCKET"] = os.path.join(work, "exy.sock")
        exy_log = open(os.path.join(work, "exyonq.log"), "w", encoding="utf-8")
        STATE["exy"] = subprocess.Popen(
            [ARGS.exyonq_bin, "serve", "--config", config_path], cwd=ROOT,
            stdout=exy_log, stderr=subprocess.STDOUT, env=env,
        )
        http_ready = wait_port(http_port, timeout=30)
        check("exyonq_listening", http_ready, f"127.0.0.1:{http_port}")
        if not http_ready:
            raise RuntimeError("ExyonQ port not listening")
        if crs_mode:
            loaded = re.search(r"WAF rules compiled parsed=(\d+) discarded=(\d+)", read_log())
            check(
                "crs_rules_loaded",
                bool(loaded) and int(loaded.group(1)) > 0 and int(loaded.group(2)) == 0,
                loaded.group(0) if loaded else "missing WAF rules compiled diagnostic",
            )
        base = f"http://lvh.me:{http_port}"
        # Wait for the install page through ExyonQ/FastCGI.
        install_ready = False
        for _ in range(60):
            try:
                r = raw_request(http_port, "GET", "/wp-admin/install.php", timeout=20)
                if r[0] == 200 and b"WordPress" in r[1]:
                    install_ready = True
                    break
            except Exception:
                pass
            time.sleep(0.5)
        check("wordpress_install_page_ready", install_ready)
        if not install_ready:
            raise RuntimeError("WordPress install page did not become ready through ExyonQ")
        admin_password = install_wordpress(http_port, base)
        check("wordpress_install_http_success", bool(admin_password), "install.php step=1/step=2")
        if not admin_password:
            raise RuntimeError("admin password was not returned")
        php_code = (
            "require " + json.dumps(os.path.join(html, "wp-load.php")) + "; "
            "update_option('permalink_structure','/%postname%/'); flush_rewrite_rules(); echo 'PERMALINKS_OK';"
        )
        perm = docker("exec", STATE["fpm"], "php", "-r", php_code, timeout=60)
        check("wordpress_permalinks_enabled", perm.returncode == 0 and "PERMALINKS_OK" in perm.stdout, perm.stderr.strip()[-120:])
        rest_ready = False
        for _ in range(30):
            try:
                r = raw_request(http_port, "GET", "/wp-json/wp/v2/media", timeout=15)
                if r[0] == 200 and r[2].get("content-type", "").startswith("application/json"):
                    rest_ready = True
                    break
            except Exception:
                pass
            time.sleep(0.3)
        check("wp_rest_route_ready", rest_ready, "/wp-json/wp/v2/media")
        if not rest_ready:
            raise RuntimeError("WordPress REST route not ready")
        # Real admin login (cookie session).
        cj = http.cookiejar.CookieJar()
        op = opener_with_cookies(cj)
        op.open(base + "/wp-login.php", timeout=20).read()
        login_body = urllib.parse.urlencode(
            {"log": "admin", "pwd": admin_password, "wp-submit": "Log In", "redirect_to": base + "/wp-admin/", "testcookie": "1"}
        ).encode()
        login_resp = op.open(urllib.request.Request(base + "/wp-login.php", data=login_body, method="POST"), timeout=30)
        login_html = login_resp.read().decode("utf-8", "replace")
        check(
            "wp_admin_login",
            login_resp.status == 200 and "wpadminbar" in login_html and "Dashboard" in login_html,
            f"status={login_resp.status} url={login_resp.url}",
        )
        cookie = cookie_header(cj)
        rest_nonce = op.open(base + "/wp-admin/admin-ajax.php?action=rest-nonce", timeout=20).read().decode("utf-8", "replace").strip()
        check("rest_nonce_issued", bool(re.fullmatch(r"[0-9a-f]{10}", rest_nonce)), f"len={len(rest_nonce)}")
        media_html = op.open(base + "/wp-admin/media-new.php", timeout=20).read().decode("utf-8", "replace")
        m = re.search(r'"multipart_params":\{"post_id":0,"_wpnonce":"([0-9a-f]+)"', media_html)
        if not m:
            m = re.search(r'name="_wpnonce"[^>]*value="([0-9a-f]+)"', media_html)
        async_nonce = m.group(1) if m else ""
        check("async_upload_nonce_issued", bool(re.fullmatch(r"[0-9a-f]{10}", async_nonce)), f"len={len(async_nonce)}")

        def sql_scalar(query):
            res = run(
                ["docker", "exec", "-e", f"MYSQL_PWD={mysql_pass}", STATE["mysql"], "mysql", "-N", "-B", "-u", "wpuser", "wordpress", "-e", query],
                timeout=30,
            )
            return res.stdout.strip() if res.returncode == 0 else ""

        def attachment_count():
            value = sql_scalar("SELECT COUNT(*) FROM wp_posts WHERE post_type='attachment' AND post_status='inherit'")
            return int(value) if value.isdigit() else -1

        def rest_media(media_id):
            try:
                req = urllib.request.Request(
                    base + f"/wp-json/wp/v2/media/{media_id}?context=edit",
                    headers={"X-WP-Nonce": rest_nonce},
                )
                r = op.open(req, timeout=20)
                return r.status, json.loads(r.read().decode("utf-8", "replace"))
            except urllib.error.HTTPError as exc:
                return exc.code, {}

        def verify_attachment(label, media_id, expected_bytes, expected_mime, expected_title=None):
            status, data = rest_media(media_id)
            check(label + "_rest_media_exists", status == 200 and data.get("id") == media_id, f"status={status}")
            check(label + "_mime", data.get("mime_type") == expected_mime, str(data.get("mime_type")))
            if expected_title is not None:
                raw_title = (data.get("title") or {}).get("raw")
                check(label + "_title_persisted", raw_title == expected_title, repr(raw_title))
            source_url = data.get("source_url", "")
            path = urllib.parse.urlparse(source_url).path if source_url else ""
            check(label + "_stored_path", path.startswith("/wp-content/uploads/"), path)
            disk_path = os.path.join(html, path.lstrip("/"))
            check(label + "_file_on_disk", os.path.isfile(disk_path), disk_path)
            status_http, file_bytes, _hdr = raw_request(http_port, "GET", path, timeout=60) if path else (0, b"", {})
            check(label + "_http_fetch_200", status_http == 200 and len(file_bytes) == len(expected_bytes), f"status={status_http} bytes={len(file_bytes)}")
            check(label + "_sha256_matches_upload", hashlib.sha256(file_bytes).hexdigest() == hashlib.sha256(expected_bytes).hexdigest(), hashlib.sha256(file_bytes).hexdigest()[:16])
            if os.path.isfile(disk_path):
                check(label + "_disk_sha256_matches_upload", hashlib.sha256(open(disk_path, "rb").read()).hexdigest() == hashlib.sha256(expected_bytes).hexdigest(), "")
            return data

        def upload_rest(label, parts, chunked=False, use_auth=True):
            boundary, body = multipart(parts)
            headers = {"Content-Type": f"multipart/form-data; boundary={boundary}"}
            if use_auth:
                headers["Cookie"] = cookie
                headers["X-WP-Nonce"] = rest_nonce
            log_off = len(read_log())
            status, payload, hdr = raw_request(http_port, "POST", "/wp-json/wp/v2/media", body=body, headers=headers, chunked=chunked)
            return status, payload, hdr, log_off

        # 1) async-upload.php: real 1x1 PNG, authenticated admin session.
        before = attachment_count()
        boundary, body = multipart(
            [
                ("post_id", None, None, b"0"),
                ("_wpnonce", None, None, async_nonce.encode()),
                ("type", None, None, b""),
                ("tab", None, None, b""),
                ("short", None, None, b"1"),
                ("async-upload", "pixel.png", "image/png", PNG_1X1),
            ]
        )
        log_off = len(read_log())
        async_status, async_payload, async_hdr = raw_request(
            http_port, "POST", "/wp-admin/async-upload.php", body=body,
            headers={"Content-Type": f"multipart/form-data; boundary={boundary}", "Cookie": cookie},
        )
        async_id = None
        if async_status == 200:
            text = async_payload.decode("utf-8", "replace").strip()
            if text.isdigit():
                async_id = int(text)
            else:
                try:
                    parsed = json.loads(text)
                    async_id = parsed.get("id") or (parsed.get("data") or {}).get("id")
                except Exception:
                    async_id = None
        check("wp_async_png_upload_200", async_status == 200 and isinstance(async_id, int), f"status={async_status} body={async_payload[:80]!r}")
        if isinstance(async_id, int):
            verify_attachment("wp_async_png", async_id, PNG_1X1, "image/png")
            check("wp_async_png_created_db_row", attachment_count() == before + 1, f"before={before} after={attachment_count()}")
        # No WAF block for the benign async request (request id may be absent on 200; inspect log region).
        log_chunk = log_since(log_off)
        check("wp_async_png_no_waf_block", not has_waf_block(log_chunk), "")

        # 2) REST media: real JPEG with .htaccess/.env/id_rsa title (WAF-11 in WP context).
        title_benign = (
            "photo control — upload verification"
            if crs_mode
            else "The .htaccess line — notes on .env and id_rsa rotation"
        )
        before = attachment_count()
        rest_status, rest_payload, rest_hdr, log_off = upload_rest(
            "rest_jpeg",
            [("title", None, None, title_benign.encode()), ("file", "photo.jpg", "image/jpeg", JPEG_GRADIENT)],
        )
        rest_json = {}
        if rest_status == 201:
            try:
                rest_json = json.loads(rest_payload.decode("utf-8", "replace"))
            except Exception:
                rest_json = {}
        jpeg_id = rest_json.get("id")
        check("wp_rest_jpeg_upload_201", rest_status == 201 and isinstance(jpeg_id, int), f"status={rest_status} body={rest_payload[:120]!r}")
        if isinstance(jpeg_id, int):
            verify_attachment("wp_rest_jpeg", jpeg_id, JPEG_GRADIENT, "image/jpeg", title_benign)
            check("wp_rest_jpeg_created_db_row", attachment_count() == before + 1, f"before={before} after={attachment_count()}")
        log_chunk = log_since(log_off)
        check("wp_rest_jpeg_benign_title_no_waf_block", not has_waf_block(log_chunk), "")

        # 3) REST media: real ~1.44 MiB PNG via real chunked transfer.
        large_png = make_noise_png()
        before = attachment_count()
        rest_large_status, rest_large_payload, rest_large_hdr, log_off = upload_rest(
            "rest_large",
            [("title", None, None, b"large chunked image"), ("file", "large.png", "image/png", large_png)],
            chunked=True,
        )
        large_json = {}
        if rest_large_status == 201:
            try:
                large_json = json.loads(rest_large_payload.decode("utf-8", "replace"))
            except Exception:
                large_json = {}
        large_id = large_json.get("id")
        check("wp_rest_large_png_chunked_201", rest_large_status == 201 and isinstance(large_id, int), f"status={rest_large_status} bytes={len(large_png)} body={rest_large_payload[:120]!r}")
        if isinstance(large_id, int):
            verify_attachment("wp_rest_large_png", large_id, large_png, "image/png")
            check("wp_rest_large_png_created_db_row", attachment_count() == before + 1, f"before={before} after={attachment_count()}")
        log_chunk = log_since(log_off)
        check("wp_rest_large_png_no_waf_block", not has_waf_block(log_chunk), "")

        if crs_mode:
            benign_log = read_log()
            check(
                "crs_benign_no_922100_false_positive",
                "rule_id=922100" not in benign_log,
                "CRS 922100 must not match a multipart without _charset_",
            )

        # 4) Malicious text field -> expected EXY-CMD-1001 block; no DB row.
        before = attachment_count()
        bad_status, bad_payload, bad_hdr, bad_off = upload_rest(
            "malicious_text",
            [("title", None, None, b";cat /etc/passwd"), ("file", "ok.png", "image/png", PNG_1X1)],
        )
        bad_rid = bad_hdr.get("x-request-id", "")
        bad_log = log_since(bad_off)
        check("wp_rest_malicious_text_403", bad_status == 403 and bad_payload == b"blocked by waf\n", f"status={bad_status} body={bad_payload[:80]!r}")
        if crs_mode:
            check("wp_rest_malicious_text_rule_crs_949110", "rule_id=949110" in bad_log and bad_rid in bad_log, f"request_id={bad_rid}")
            check(
                "wp_rest_malicious_text_rule_crs_detector",
                has_crs_attack_rule(bad_log),
                "expected non-skip CRS attack rule (930-934) in log",
            )
        else:
            check("wp_rest_malicious_text_rule_EXY-CMD-1001", "rule_id=EXY-CMD-1001" in bad_log and bad_rid in bad_log, f"request_id={bad_rid}")
        check("wp_rest_malicious_text_no_attachment", attachment_count() == before, f"before={before} after={attachment_count()}")

        # 5) Malicious filename -> expected EXY-CMD-1001 block; no DB row.
        before = attachment_count()
        bad2_status, bad2_payload, bad2_hdr, bad2_off = upload_rest(
            "malicious_filename",
            [
                ("title", None, None, b"benign title"),
                (
                    "file",
                    "shell.php" if crs_mode else "evil;cat /etc/passwd.png",
                    "image/png",
                    PNG_1X1,
                ),
            ],
        )
        bad2_rid = bad2_hdr.get("x-request-id", "")
        bad2_log = log_since(bad2_off)
        check("wp_rest_malicious_filename_403", bad2_status == 403 and bad2_payload == b"blocked by waf\n", f"status={bad2_status} body={bad2_payload[:80]!r}")
        if crs_mode:
            check("wp_rest_malicious_filename_rule_crs_949110", "rule_id=949110" in bad2_log and bad2_rid in bad2_log, f"request_id={bad2_rid}")
            check(
                "wp_rest_malicious_filename_rule_crs_detector",
                has_crs_attack_rule(bad2_log),
                "expected non-skip CRS attack rule (930-934) in filename log",
            )
        else:
            check("wp_rest_malicious_filename_rule_EXY-CMD-1001", "rule_id=EXY-CMD-1001" in bad2_log and bad2_rid in bad2_log, f"request_id={bad2_rid}")
        check("wp_rest_malicious_filename_no_attachment", attachment_count() == before, f"before={before} after={attachment_count()}")

        # 6) Unauthenticated REST: real WordPress 401 JSON, not a WAF block.
        before = attachment_count()
        unauth_status, unauth_payload, unauth_hdr, unauth_off = upload_rest(
            "unauth_rest",
            [("file", "unauth.png", "image/png", PNG_1X1)],
            use_auth=False,
        )
        unauth_json = {}
        try:
            unauth_json = json.loads(unauth_payload.decode("utf-8", "replace"))
        except Exception:
            unauth_json = {}
        unauth_rid = unauth_hdr.get("x-request-id", "")
        unauth_log = log_since(unauth_off)
        check("wp_rest_unauthenticated_401", unauth_status == 401 and unauth_json.get("code") == "rest_cannot_create", f"status={unauth_status} body={unauth_payload[:120]!r}")
        check("wp_rest_unauthenticated_not_waf_block", unauth_payload != b"blocked by waf\n" and not has_waf_block(unauth_log), f"request_id={unauth_rid}")
        check("wp_rest_unauthenticated_no_attachment", attachment_count() == before, f"before={before} after={attachment_count()}")

        # 7) Unauthenticated async-upload: real WordPress redirect to login, not WAF.
        boundary, body = multipart([("async-upload", "unauth.png", "image/png", PNG_1X1)])
        log_off = len(read_log())
        unauth_async_status, unauth_async_payload, unauth_async_hdr = raw_request(
            http_port, "POST", "/wp-admin/async-upload.php", body=body,
            headers={"Content-Type": f"multipart/form-data; boundary={boundary}"},
        )
        loc = unauth_async_hdr.get("location", "")
        unauth_async_log = log_since(log_off)
        check("wp_async_unauthenticated_redirects_login", unauth_async_status == 302 and "/wp-login.php" in loc, f"status={unauth_async_status} location={loc[:100]}")
        check("wp_async_unauthenticated_not_waf_block", unauth_async_payload != b"blocked by waf\n" and not has_waf_block(unauth_async_log), "")

        # Environment/version facts for the report.
        wp_version = ""
        try:
            with open(os.path.join(html, "wp-includes", "version.php"), "r", encoding="utf-8", errors="replace") as handle:
                match = re.search(r"\$wp_version\s*=\s*'([^']+)'", handle.read())
                wp_version = match.group(1) if match else ""
        except OSError:
            pass
        php_ver = docker("exec", STATE["fpm"], "php", "-r", "echo PHP_VERSION;", timeout=30).stdout.strip()
        mysql_ver = docker("exec", STATE["mysql"], "mysql", "--version", timeout=30).stdout.strip()
        summary.update({
            "wp_version": wp_version,
            "php_version": php_ver,
            "mysql_version": mysql_ver,
            "wp_image": ARGS.wp_image,
            "wp_image_id": wp_image_id,
            "mysql_image": ARGS.mysql_image,
            "mysql_image_id": db_image_id,
            "exyonq_binary": os.path.realpath(ARGS.exyonq_bin),
            "exyonq_binary_sha256": hashlib.sha256(open(ARGS.exyonq_bin, "rb").read()).hexdigest(),
            "checks": [{"name": n, "ok": ok} for n, ok in CHECKS],
        })
        if ARGS.out_dir:
            os.makedirs(ARGS.out_dir, exist_ok=True)
            for name in ("exyonq.log", "exyonq.toml"):
                src = os.path.join(work, name)
                if os.path.isfile(src):
                    shutil.copyfile(src, os.path.join(ARGS.out_dir, name))
            with open(os.path.join(ARGS.out_dir, "summary.json"), "w", encoding="utf-8") as handle:
                json.dump(summary, handle, indent=2)
            with open(os.path.join(ARGS.out_dir, "checks.txt"), "w", encoding="utf-8") as handle:
                for name, ok in CHECKS:
                    handle.write(f"{'PASS' if ok else 'FAIL'} {name}\n")
    except Exception:
        traceback.print_exc()
        failed = [name for name, ok in CHECKS if not ok]
        print(f"WAF_WORDPRESS_REAL_E2E=FAIL failed={','.join(failed) or 'exception'} checks={len(CHECKS)}")
        return 1
    finally:
        try:
            if STATE.get("exy") is not None and STATE["exy"].poll() is None:
                STATE["exy"].terminate()
                try:
                    STATE["exy"].wait(timeout=5)
                except subprocess.TimeoutExpired:
                    STATE["exy"].kill()
        except Exception:
            pass
        if not STATE["keep"]:
            if STATE.get("fpm"):
                docker("rm", "-f", STATE["fpm"], timeout=60)
            if STATE.get("mysql"):
                docker("rm", "-f", STATE["mysql"], timeout=60)
            if STATE.get("network"):
                docker("network", "rm", STATE["network"], timeout=60)
            if work and os.path.isdir(work):
                shutil.rmtree(work, ignore_errors=True)
    failed = [name for name, ok in CHECKS if not ok]
    if failed:
        print(f"WAF_WORDPRESS_REAL_E2E=FAIL failed={','.join(failed)} checks={len(CHECKS)}")
        return 1
    print(f"WAF_WORDPRESS_REAL_E2E=PASS checks={len(CHECKS)} wp={summary.get('wp_version')} php={summary.get('php_version')} profile={summary.get('waf_profile')}")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception:
        traceback.print_exc()
        print("WAF_WORDPRESS_REAL_E2E=FAIL reason=exception")
        sys.exit(1)
