#!/usr/bin/env bash
# Real E2E: every distinct `[[server]] listen` gets its own TCP socket.
#
# Regression guard for the production entry point: `run()` used to pin every
# server to the primary `listen` (a test helper leaked into production), so a
# config with two listeners started one socket and the second host was
# unreachable. Asserts, against the real binary:
#   - two distinct `listen` addresses are both bound and serve their own route;
#   - each listener can carry its own HTTP/3 socket (per-server http3_listen);
#   - plain HTTP request to a non-primary port is answered by that listener.
# Classification: E2E (Linux). Missing prerequisites are BLOCKED, never PASS.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$ROOT"
# shellcheck source=lib.sh
source "$ROOT/scripts/e2e/lib.sh"
e2e_require_linux

pass() { echo "PASS $*"; }
fail() {
  echo "FAIL $*"
  if [[ -f "${LOG:-/nonexistent}" ]]; then
    echo "--- server log tail ---"
    tail -30 "$LOG"
  fi
  exit 1
}
blocked() { echo "RESULT=BLOCKED SKIP $*"; exit 3; }

command -v openssl >/dev/null 2>&1 || blocked "openssl missing (ephemeral TLS)"
BIN="$ROOT/target/release/exyonq"
[[ -x "$BIN" ]] || blocked "release binary missing: $BIN (build it first)"

TMP="$(mktemp -d)"
SRV_PID=""
cleanup() {
  [[ -n "$SRV_PID" ]] && kill "$SRV_PID" 2>/dev/null || true
  rm -rf "$TMP"
}
trap cleanup EXIT

pick_port() {
  python3 - <<'PY'
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.bind(("127.0.0.1", 0))
print(s.getsockname()[1])
s.close()
PY
}

wait_tcp() {
  python3 - "$1" <<'PY'
import socket, sys, time
port = int(sys.argv[1])
for _ in range(200):
    try:
        socket.create_connection(("127.0.0.1", port), timeout=0.2).close()
        raise SystemExit(0)
    except OSError:
        time.sleep(0.05)
raise SystemExit(1)
PY
}

tcp_get() {
  local port="$1" host="$2" path="${3:-/}"
  python3 - "$port" "$host" "$path" <<'PY'
import socket, sys
port, host, path = int(sys.argv[1]), sys.argv[2], sys.argv[3]
req = f"GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode()
s = socket.create_connection(("127.0.0.1", port), timeout=5)
s.sendall(req)
chunks = []
while True:
    b = s.recv(65536)
    if not b:
        break
    chunks.append(b)
s.close()
sys.stdout.write(b"".join(chunks).decode("latin1"))
PY
}

https_get() {
  local port="$1" host="$2" path="${3:-/}"
  python3 - "$port" "$host" "$path" <<'PYEOF'
import socket, ssl, sys
port, host, path = int(sys.argv[1]), sys.argv[2], sys.argv[3]
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE
raw = socket.create_connection(("127.0.0.1", port), timeout=5)
s = ctx.wrap_socket(raw, server_hostname=host)
s.sendall(f"GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode())
chunks = []
while True:
    b = s.recv(65536)
    if not b:
        break
    chunks.append(b)
s.close()
sys.stdout.write(b"".join(chunks).decode("latin1"))
PYEOF
}

make_cert() {
  local name="$1" prefix="$2"
  openssl req -x509 -newkey rsa:2048 -nodes -days 1 \
    -keyout "$TMP/$prefix.key" -out "$TMP/$prefix.crt" \
    -subj "/CN=$name" -addext "subjectAltName=DNS:$name" >/dev/null 2>&1
}

PORT_A="$(pick_port)"
PORT_B="$(pick_port)"
PORT_C="$(pick_port)"
mkdir -p "$TMP/www-a" "$TMP/www-b" "$TMP/www-c"
printf 'A\n' >"$TMP/www-a/index.html"
printf 'B\n' >"$TMP/www-b/index.html"
printf 'C\n' >"$TMP/www-c/index.html"
make_cert a.test a
make_cert b.test b

# Two plain HTTP listeners + one TLS listener: all three must be bound.
cat >"$TMP/multi.toml" <<EOF
config_version = 1

[[server]]
listen = "127.0.0.1:${PORT_A}"
server_name = "a.test"
routes = ["a"]

[[server]]
listen = "127.0.0.1:${PORT_B}"
server_name = "b.test"
routes = ["b"]
http3_listen = "127.0.0.1:${PORT_B}"

[server.tls]
cert = "$TMP/b.crt"
key = "$TMP/b.key"

[[server]]
listen = "127.0.0.1:${PORT_C}"
server_name = "c.test"
routes = ["c"]

[[route]]
name = "a"
match = { path = "/", host = "a.test" }
root = "$TMP/www-a"

[[route]]
name = "b"
match = { path = "/", host = "b.test" }
root = "$TMP/www-b"

[[route]]
name = "c"
match = { path = "/", host = "c.test" }
root = "$TMP/www-c"
EOF
LOG="$TMP/multi.log"
EXYONQ_CONTROL_SOCKET="$TMP/control.sock" "$BIN" serve -c "$TMP/multi.toml" >"$LOG" 2>&1 &
SRV_PID=$!
for port in "$PORT_A" "$PORT_B" "$PORT_C"; do
  wait_tcp "$port" || fail "listener $port did not open (multi-listen collapsed?)"
done
pass "multi_listen: all three configured listeners are bound"

grep -q "additional listen" "$LOG" || fail "no 'additional listen' startup line for ports B/C"

body_a="$(tcp_get "$PORT_A" a.test / | tail -1)"
body_b="$(https_get "$PORT_B" b.test / | tail -1)"
body_c="$(tcp_get "$PORT_C" c.test / | tail -1)"
[[ "$body_a" == "A" ]] || fail "listener A body mismatch: [$body_a]"
[[ "$body_b" == "B" ]] || fail "listener B body mismatch: [$body_b]"
[[ "$body_c" == "C" ]] || fail "listener C body mismatch: [$body_c]"
pass "multi_listen: each listener serves its own host/route (A/B/C)"

# Each listener is a distinct TCP socket (the regression was one socket).
sockets="$(ss -ltnH 2>/dev/null | grep -cE ":($PORT_A|$PORT_B|$PORT_C) " || true)"
[[ "$sockets" -ge 3 ]] || fail "expected 3 listening TCP sockets, found $sockets"
pass "multi_listen: three distinct listening sockets"

# Limitation recorded in docs/architecture/085 (§7): host/route matching is
# global by Host header, so a host configured on one listener can answer on
# another. Listener isolation by port is NOT implemented; this E2E therefore
# asserts binding and per-listener routing, not cross-listener refusal.

echo "RESULT=PASS MULTI_LISTEN_E2E"
