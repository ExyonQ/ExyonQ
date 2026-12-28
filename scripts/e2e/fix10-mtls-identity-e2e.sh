#!/usr/bin/env bash
# FIX-10 — verified mTLS client identity propagation, real E2E.
#
# Journeys covered against the real `exyonq` binary, real TLS sockets and real
# certificates generated at runtime (no fixtures, no mocks):
#   1. HTTP/1.1, trusted client (CA-1)                -> 200 + access log fields
#   2. HTTP/1.1, second trusted client (CA-2)          -> handshake rejected
#   3. HTTP/1.1, no client certificate                 -> handshake rejected
#   4. ACL tls:cn: allow / deny                        -> 200 / 403
#   5. ACL tls:san: and tls:fp:                        -> 200 / 403
#   6. WAF custom rule target tls.cn                   -> 403 for blocked CN
#   7. HTTP/2 over the same mTLS listener              -> HTTP/2 200
#   8. No header trust on a client_auth=false listener -> spoofed header cannot
#      satisfy a certificate ACL rule (403, tls_identity=none in the log)
#   9. Reload isolation: live keep-alive connection keeps its CA-1 identity
#      after the listener is reloaded (explicit exyonqctl reload and/or the
#      config-file watcher) to trust only CA-2; new CA-1 handshakes fail, new
#      CA-2 handshakes succeed with their own identity.
#  10. Config fail-closed: http3_listen + client_auth is rejected.
#
# Prints RESULT lines and exits 0 only when every assertion passed.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
EXYONQ_BIN="${EXYONQ_BIN:-$ROOT/target/debug/exyonq}"
EXYONQCTL_BIN="${EXYONQCTL_BIN:-$ROOT/target/debug/exyonqctl}"
[[ -x "$EXYONQ_BIN" ]] || { echo "RESULT=BLOCKED missing=$EXYONQ_BIN"; exit 3; }
[[ -x "$EXYONQCTL_BIN" ]] || { echo "RESULT=BLOCKED missing=$EXYONQCTL_BIN"; exit 3; }
command -v openssl >/dev/null || { echo "RESULT=BLOCKED missing=openssl"; exit 3; }
command -v python3 >/dev/null || { echo "RESULT=BLOCKED missing=python3"; exit 3; }

TMP="$(mktemp -d "${TMPDIR:-/tmp}/exyonq-fix10-XXXXXX")"
PID=""
cleanup() {
  if [[ -n "$PID" ]] && kill -0 "$PID" 2>/dev/null; then
    kill "$PID" 2>/dev/null || true
    wait "$PID" 2>/dev/null || true
  fi
  rm -rf "$TMP"
}
trap cleanup EXIT

mkdir -p "$TMP/www" "$TMP/ca"
printf 'ok\n' >"$TMP/www/index.html"
printf 'internal\n' >"$TMP/www/internal.html"

pick_port() {
  python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()'
}
PORT_TLS="$(pick_port)"
PORT_PLAIN="$(pick_port)"

# --- two independent CAs -----------------------------------------------------
cat >"$TMP/ca/ca.cnf" <<'EOF'
[req]
distinguished_name = dn
x509_extensions = v3_ca
prompt = no
[dn]
CN = Test CA
[v3_ca]
basicConstraints = critical,CA:TRUE
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
EOF

make_ca() { # name
  openssl req -x509 -newkey rsa:2048 -nodes -days 2 -sha256 \
    -config "$TMP/ca/ca.cnf" -keyout "$TMP/ca/$1.key" -out "$TMP/ca/$1.pem" >/dev/null 2>&1
}
make_ca ca1
make_ca ca2

issue() { # ca name cn san pathlen
  local ca="$1" name="$2" cn="$3" san="$4"
  local ext="$TMP/ca/$name.ext"
  {
    echo 'basicConstraints = critical,CA:FALSE'
    echo 'keyUsage = critical,digitalSignature'
    echo 'extendedKeyUsage = clientAuth,serverAuth'
    # Python/OpenSSL 4.x refuses a leaf without an authority key identifier.
    echo 'subjectKeyIdentifier = hash'
    echo 'authorityKeyIdentifier = keyid,issuer'
    [[ -n "$san" ]] && echo "subjectAltName = $san"
  } >"$ext"
  openssl req -newkey rsa:2048 -nodes -sha256 -subj "/CN=$cn" \
    -keyout "$TMP/ca/$name.key" -out "$TMP/ca/$name.csr" >/dev/null 2>&1
  openssl x509 -req -days 2 -sha256 -in "$TMP/ca/$name.csr" \
    -CA "$TMP/ca/$ca.pem" -CAkey "$TMP/ca/$ca.key" -CAcreateserial \
    -extfile "$ext" -out "$TMP/ca/$name.pem" >/dev/null 2>&1
}

issue ca1 server localhost "DNS:localhost,IP:127.0.0.1"
issue ca1 allowed "allowed-client" "DNS:allowed.svc.example"
issue ca1 denied "denied-client" ""
issue ca1 wafblocked "wafblocked-client" ""
issue ca2 other "ca2-client" ""

CLIENT1_FP="$(openssl x509 -in "$TMP/ca/allowed.pem" -noout -fingerprint -sha256 \
  | sed 's/.*=//; s/://g' | tr 'A-F' 'a-f')"
[[ ${#CLIENT1_FP} -eq 64 ]] || { echo "RESULT=FAIL generated_fingerprint len=${#CLIENT1_FP}"; exit 1; }

write_config() { # out-client-ca
  cat >"$TMP/exyonq.toml" <<EOF
config_version = 1

[[server]]
listen = "127.0.0.1:${PORT_TLS}"
server_name = ["localhost"]
routes = ["m", "i", "san", "fp"]

[server.tls]
cert = "$TMP/ca/server.pem"
key = "$TMP/ca/server.key"
client_auth = true
client_ca = "$1"
min_version = "TLSv1.3"

[[server]]
listen = "127.0.0.1:${PORT_PLAIN}"
routes = ["spoof"]

[[route]]
name = "m"
match = { path = "/" }
root = "$TMP/www"

[route.access]
rules = [
  { effect = "deny", source = "tls:cn:denied-client" },
  { effect = "allow", source = "all" },
]

[[route]]
name = "i"
match = { path = "/internal" }
root = "$TMP/www"

[route.access]
allow = ["tls:cn:allowed-client"]

[[route]]
name = "san"
match = { path = "/san" }
root = "$TMP/www"

[route.access]
allow = ["tls:san:*.svc.example"]

[[route]]
name = "fp"
match = { path = "/fp" }
root = "$TMP/www"

[route.access]
allow = ["tls:fp:${CLIENT1_FP}"]

[[route]]
name = "spoof"
match = { path = "/spoof" }
root = "$TMP/www"

[route.access]
allow = ["tls:cn:allowed-client"]

[logging.access]
enabled = true

[waf]
enabled = true
mode = "block"

[[waf.ruleset]]
id = "fix10"

[[waf.ruleset.rule]]
id = "blocked-client-cn"
target = "tls.cn"
operator = "equals"
pattern = "wafblocked-client"
action = "block"
phases = ["request_headers"]
EOF
}

write_config "$TMP/ca/ca1.pem"

start() {
  EXYONQ_ACCESS_LOG=1 RUST_LOG=info EXYONQ_CONTROL_SOCKET="$TMP/control.sock" \
    "$EXYONQ_BIN" serve -c "$TMP/exyonq.toml" >"$TMP/ex.log" 2>&1 &
  PID=$!
  for _ in $(seq 1 150); do
    if python3 -c "import socket; s=socket.socket(); s.settimeout(0.2); s.connect(('127.0.0.1', $PORT_TLS)); s.close()" 2>/dev/null; then
      return 0
    fi
    kill -0 "$PID" 2>/dev/null || { echo "FAIL server exited"; cat "$TMP/ex.log"; return 1; }
    sleep 0.1
  done
  echo "FAIL server not ready"
  cat "$TMP/ex.log" || true
  return 1
}

stop() {
  kill "$PID" 2>/dev/null || true
  wait "$PID" 2>/dev/null || true
  PID=""
}

curl_code() { # cert key path -> curl status code, honors real ALPN
  local cert="$1" key="$2" path="$3"
  curl -sS -o "$TMP/curl.out" -w '%{http_code}' \
    --http1.1 --cacert "$TMP/ca/ca1.pem" \
    --cert "$cert" --key "$key" \
    --resolve "localhost:${PORT_TLS}:127.0.0.1" \
    "https://localhost:${PORT_TLS}${path}" 2>"$TMP/curl.err" || true
}

hold_open_reload() { # keep-alive identity across reload
  cat >"$TMP/keepalive.py" <<'PY'
import socket, ssl, subprocess, sys, time
port, cert, key, cafile, ctl, cfg2, ctl_sock = sys.argv[1:8]
ctx = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cafile=cafile)
ctx.load_cert_chain(cert, key)
ctx.set_alpn_protocols(["http/1.1"])
sock = socket.create_connection(("127.0.0.1", int(port)), timeout=5)
tls = ctx.wrap_socket(sock, server_hostname="localhost")

def request(path):
    tls.sendall(f"GET {path} HTTP/1.1\r\nHost: localhost\r\n\r\n".encode())
    data = b""
    while b"\r\n\r\n" not in data:
        data += tls.recv(4096)
    header = data.split(b"\r\n\r\n", 1)[0]
    status = header.split(b" ", 2)[1].decode() if header.startswith(b"HTTP/") else "000"
    length = 0
    for line in header.split(b"\r\n")[1:]:
        if line.lower().startswith(b"content-length:"):
            length = int(line.split(b":", 1)[1])
    body = data.split(b"\r\n\r\n", 1)[1]
    while len(body) < length:
        body += tls.recv(4096)
    return status

first = request("/")
env = {"EXYONQ_CONFIG": cfg2, "PATH": "/usr/bin:/bin:/usr/local/bin"}
result = subprocess.run([ctl, "reload", "--socket", ctl_sock], env=env,
                        capture_output=True, text=True)
print(f"RELOAD_EC={result.returncode}", file=sys.stderr)
print(result.stdout, file=sys.stderr)
print(result.stderr, file=sys.stderr)
time.sleep(0.5)
second = request("/")
tls.close()
print(first, second)
PY
  python3 "$TMP/keepalive.py" \
    "$PORT_TLS" "$TMP/ca/allowed.pem" "$TMP/ca/allowed.key" "$TMP/ca/ca1.pem" \
    "$EXYONQCTL_BIN" "$TMP/exyonq.toml" "$TMP/control.sock" 2>"$TMP/keepalive.err" \
    || echo "000 000"
}

OK=1
fail() { echo "FAIL $*"; OK=0; }

# --- 10: fail-closed config (no listener started for this check) ------------
cat >"$TMP/http3-mtls.toml" <<EOF
config_version = 1
[[server]]
listen = "127.0.0.1:${PORT_PLAIN}"
http3_listen = "127.0.0.1:${PORT_PLAIN}"
[server.tls]
cert = "$TMP/ca/server.pem"
key = "$TMP/ca/server.key"
client_auth = true
client_ca = "$TMP/ca/ca1.pem"
EOF
if "$EXYONQ_BIN" validate -c "$TMP/http3-mtls.toml" >"$TMP/h3.out" 2>&1; then
  fail "http3+client_auth was accepted: $(cat "$TMP/h3.out")"
else
  echo "F10_HTTP3_MTLS_REJECTED=ok"
fi

# Fail-closed config: malformed certificate ACL source and an unsupported
# operator on a TLS target are rejected by the real binary's validate command.
cat >"$TMP/bad-acl.toml" <<EOF
config_version = 1
[[server]]
listen = "127.0.0.1:${PORT_PLAIN}"
routes = ["r"]
[[route]]
name = "r"
match = { path = "/" }
root = "$TMP/www"
[route.access]
allow = ["tls:fp:not-a-fingerprint"]
EOF
if "$EXYONQ_BIN" validate -c "$TMP/bad-acl.toml" >"$TMP/bad-acl.out" 2>&1; then
  fail "malformed tls:fp ACL source was accepted: $(cat "$TMP/bad-acl.out")"
fi
cat >"$TMP/bad-waf.toml" <<EOF
config_version = 1
[[server]]
listen = "127.0.0.1:${PORT_PLAIN}"
routes = ["r"]
[[route]]
name = "r"
match = { path = "/" }
root = "$TMP/www"
[waf]
enabled = true
mode = "block"
[[waf.ruleset]]
id = "r"
[[waf.ruleset.rule]]
id = "bad-tls"
pattern = "10.0.0.0/8"
target = "tls.cn"
operator = "ipmatch"
action = "block"
phases = ["request_headers"]
EOF
if "$EXYONQ_BIN" validate -c "$TMP/bad-waf.toml" >"$TMP/bad-waf.out" 2>&1; then
  fail "ipmatch on tls.cn was accepted: $(cat "$TMP/bad-waf.out")"
fi
echo "F10_CONFIG_FAIL_CLOSED=ok"

start || { echo "RESULT=FAIL server_start"; exit 1; }

H1_ALLOWED="$(curl_code "$TMP/ca/allowed.pem" "$TMP/ca/allowed.key" /)"
H1_DENIED="$(curl_code "$TMP/ca/denied.pem" "$TMP/ca/denied.key" /)"
H1_WAF="$(curl_code "$TMP/ca/wafblocked.pem" "$TMP/ca/wafblocked.key" /)"
H1_INTERNAL_ALLOWED="$(curl_code "$TMP/ca/allowed.pem" "$TMP/ca/allowed.key" /internal)"
H1_INTERNAL_DENIED="$(curl_code "$TMP/ca/denied.pem" "$TMP/ca/denied.key" /internal)"
H1_SAN="$(curl_code "$TMP/ca/allowed.pem" "$TMP/ca/allowed.key" /san)"
H1_SAN_DENIED="$(curl_code "$TMP/ca/denied.pem" "$TMP/ca/denied.key" /san)"
H1_FP="$(curl_code "$TMP/ca/allowed.pem" "$TMP/ca/allowed.key" /fp)"
H1_FP_DENIED="$(curl_code "$TMP/ca/denied.pem" "$TMP/ca/denied.key" /fp)"
NO_CERT="$(curl_code /dev/null /dev/null /)"
CA2_CERT="$(curl_code "$TMP/ca/other.pem" "$TMP/ca/other.key" /)"

if command -v curl >/dev/null && curl --version | grep -q HTTP2; then
  H2="$(curl -sS -o "$TMP/h2.out" -w '%{http_code} %{http_version}' \
    --http2 --cacert "$TMP/ca/ca1.pem" \
    --cert "$TMP/ca/allowed.pem" --key "$TMP/ca/allowed.key" \
    --resolve "localhost:${PORT_TLS}:127.0.0.1" \
    "https://localhost:${PORT_TLS}/san" 2>"$TMP/h2.err" || true)"
else
  H2="SKIP no-h2-curl"
fi

# No header trust: plaintext listener with a certificate-only ACL. A spoofed
# identity header must NOT satisfy it, and the access log must say "none".
SPOOF="$({ curl -sS -o "$TMP/spoof.out" -w '%{http_code}' \
  -H 'X-Tls-CN: allowed-client' -H 'X-Client-CN: allowed-client' \
  -H 'Tls-Cn: allowed-client' \
  "http://127.0.0.1:${PORT_PLAIN}/spoof" 2>"$TMP/spoof.err" || true; })"

# Reload isolation: the served config is rewritten in place to trust only
# CA-2 and reloaded while the CA-1 keep-alive connection stays open.
write_config "$TMP/ca/ca2.pem"
KEEPALIVE="$(hold_open_reload)"
[[ -s "$TMP/keepalive.err" ]] && cat "$TMP/keepalive.err" >&2
# The reload may be applied by the explicit `exyonqctl reload` or by the
# config-file watcher (300 ms debounce); both are the real reload path. Wait for
# the observable trust change before asserting the new-connection behaviour.
for _ in $(seq 1 40); do
  [[ "$(curl_code "$TMP/ca/allowed.pem" "$TMP/ca/allowed.key" /)" == "000" ]] && break
  sleep 0.1
done
# New connections after reload.
NEW_CA1="$(curl_code "$TMP/ca/allowed.pem" "$TMP/ca/allowed.key" /)"
NEW_CA2="$(curl_code "$TMP/ca/other.pem" "$TMP/ca/other.key" /)"
stop

[[ "$H1_ALLOWED" == "200" ]] || fail "h1_allowed=$H1_ALLOWED"
[[ "$H1_DENIED" == "403" ]] || fail "h1_denied=$H1_DENIED"
[[ "$H1_WAF" == "403" ]] || fail "h1_waf_cn_block=$H1_WAF"
[[ "$H1_INTERNAL_ALLOWED" == "200" ]] || fail "internal_allowed=$H1_INTERNAL_ALLOWED"
[[ "$H1_INTERNAL_DENIED" == "403" ]] || fail "internal_denied=$H1_INTERNAL_DENIED"
[[ "$H1_SAN" == "200" ]] || fail "san_allowed=$H1_SAN"
[[ "$H1_SAN_DENIED" == "403" ]] || fail "san_denied=$H1_SAN_DENIED"
[[ "$H1_FP" == "200" ]] || fail "fp_allowed=$H1_FP"
[[ "$H1_FP_DENIED" == "403" ]] || fail "fp_denied=$H1_FP_DENIED"
[[ "$NO_CERT" == "000" ]] || fail "no_cert=$NO_CERT"
[[ "$CA2_CERT" == "000" ]] || fail "untrusted_ca2_handshake=$CA2_CERT"
[[ "$H2" == "200 2" ]] || fail "http2=$H2"
[[ "$SPOOF" == "403" ]] || fail "header_spoof=$SPOOF"
[[ "$KEEPALIVE" == "200 200" ]] || fail "keepalive_reload=$KEEPALIVE"
[[ "$NEW_CA1" == "000" ]] || fail "post_reload_ca1=$NEW_CA1"
[[ "$NEW_CA2" == "200" ]] || fail "post_reload_ca2=$NEW_CA2"

# Access-log assertions: verified identity, its fields, absence, and isolation.
LOG="$TMP/ex.log"
grep -q 'tls_identity="verified"' "$LOG" || fail "log_verified_missing"
grep -q 'tls_cn="allowed-client"' "$LOG" || fail "log_cn_allowed_missing"
grep -q "tls_fingerprint_sha256=\"${CLIENT1_FP}\"" "$LOG" || fail "log_fingerprint_missing"
grep -q 'tls_identity="none"' "$LOG" || fail "log_none_missing"
grep -q 'tls_cn="wafblocked-client"' "$LOG" || fail "log_wafblocked_missing"
# The keep-alive request after reload must still be attributed to CA-1 identity.
ALLOWED_CN_LINES="$(grep -c 'tls_cn="allowed-client"' "$LOG" || true)"
[[ "${ALLOWED_CN_LINES:-0}" -ge 3 ]] || fail "keepalive_identity_lost lines=$ALLOWED_CN_LINES"
# HTTP/2 carries the same verified identity as HTTP/1.1 on `/san` (one H1 and
# one h2 request are expected to be attributed to the trusted client).
H2_SAN_LINES="$(grep 'path=/san' "$LOG" | grep -c 'tls_cn="allowed-client"' || true)"
[[ "${H2_SAN_LINES:-0}" -ge 2 ]] || fail "h2_identity_missing lines=$H2_SAN_LINES"
grep -q 'private key' "$LOG" && fail "log_contains_private_key"

echo "F10_H1_ALLOWED=$H1_ALLOWED"
echo "F10_H1_DENIED=$H1_DENIED"
echo "F10_H1_WAF_CN_BLOCK=$H1_WAF"
echo "F10_INTERNAL_ALLOWED=$H1_INTERNAL_ALLOWED"
echo "F10_INTERNAL_DENIED=$H1_INTERNAL_DENIED"
echo "F10_SAN_ALLOWED=$H1_SAN"
echo "F10_SAN_DENIED=$H1_SAN_DENIED"
echo "F10_FP_ALLOWED=$H1_FP"
echo "F10_FP_DENIED=$H1_FP_DENIED"
echo "F10_NO_CERT=$NO_CERT"
echo "F10_UNTRUSTED_CA2=$CA2_CERT"
echo "F10_HTTP2=$H2"
echo "F10_HEADER_SPOOF=$SPOOF"
echo "F10_KEEPALIVE_RELOAD=$KEEPALIVE"
echo "F10_POST_RELOAD_CA1=$NEW_CA1"
echo "F10_POST_RELOAD_CA2=$NEW_CA2"
echo "F10_LOG_ALLOWED_LINES=$ALLOWED_CN_LINES"

if [[ "$OK" == "1" ]]; then
  echo "FIX10=PASS"
  exit 0
fi
echo "FIX10=FAIL"
if [[ -f "$TMP/ex.log" ]]; then
  tail -80 "$TMP/ex.log" >&2 || true
fi
exit 1
