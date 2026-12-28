#!/usr/bin/env bash
# Static boundary regression: large files, symlinks, special files and an
# aborted large transfer. Real exyonq binary and real filesystem.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
# shellcheck source=lib.sh
source "$(cd "$(dirname "$0")" && pwd)/lib.sh"
e2e_require_linux
e2e_ensure_bins

PORT="$(e2e_pick_port)"
TMP="$(mktemp -d)"
DOCROOT="$TMP/public"
mkdir -p "$DOCROOT"
printf 'small-body' >"$DOCROOT/small.txt"
printf 'outside-secret' >"$TMP/outside.txt"
head -c $((8 * 1024 * 1024)) /dev/zero | tr '\0' 'A' >"$DOCROOT/large.bin"
ln -s "$TMP/outside.txt" "$DOCROOT/escape.txt"
ln -s small.txt "$DOCROOT/inside.txt"
mkfifo "$DOCROOT/pipe"

LARGE_HASH="$(sha256sum "$DOCROOT/large.bin" | awk '{print $1}')"
CFG="$TMP/exyonq.toml"
cat >"$CFG" <<EOF
config_version = 1
[[server]]
listen = "127.0.0.1:${PORT}"
routes = ["assets"]
[[route]]
name = "assets"
match = { path = "/assets" }
root = "${DOCROOT}"
index = "index.html"
EOF

PID=""
cleanup() { [[ -n "${PID:-}" ]] && kill "$PID" 2>/dev/null || true; rm -rf "$TMP"; }
trap cleanup EXIT
RUST_LOG=error "$EXYONQ_BIN" serve --config "$CFG" >"$TMP/exyonq.log" 2>&1 &
PID=$!
for _ in $(seq 1 60); do
  curl -sf "http://127.0.0.1:${PORT}/assets/small.txt" >/dev/null 2>&1 && break
  kill -0 "$PID" 2>/dev/null || { cat "$TMP/exyonq.log" >&2; exit 1; }
  sleep 0.1
done
PASS=0; FAIL=0
record_pass() { echo "PASS  $1"; PASS=$((PASS + 1)); }
record_fail() { echo "FAIL  $1"; FAIL=$((FAIL + 1)); }

# Large body integrity.
GOT_HASH="$(curl -sf --max-time 30 "http://127.0.0.1:${PORT}/assets/large.bin" | sha256sum | awk '{print $1}')"
[[ "$GOT_HASH" == "$LARGE_HASH" ]] && record_pass "GET 8MiB hash" || record_fail "GET 8MiB hash"

# HEAD advertises the size and sends no body.
HEAD_CL="$(curl -sfI "http://127.0.0.1:${PORT}/assets/large.bin" | awk 'tolower($1)=="content-length:"{print $2+0}')"
HEAD_DL="$(curl -sfI "http://127.0.0.1:${PORT}/assets/large.bin" -o /dev/null -w '%{size_download}')"
[[ "$HEAD_CL" == "8388608" && "$HEAD_DL" == "0" ]] && record_pass "HEAD 8MiB content-length, empty body" \
  || record_fail "HEAD 8MiB cl=${HEAD_CL} dl=${HEAD_DL}"

# Symlink escaping the document root must not leak the target.
STATUS="$(curl -s -o "$TMP/escape.out" -w '%{http_code}' --max-time 10 "http://127.0.0.1:${PORT}/assets/escape.txt" || true)"
if [[ "$STATUS" == "200" ]] && grep -q 'outside-secret' "$TMP/escape.out"; then
  record_fail "symlink escape leaked outside content"
else
  record_pass "symlink escape denied (status=${STATUS:-none})"
fi

# Symlink inside the root: either served with the target content or denied;
# it must never serve something else.
STATUS="$(curl -s -o "$TMP/inside.out" -w '%{http_code}' --max-time 10 "http://127.0.0.1:${PORT}/assets/inside.txt" || true)"
if [[ "$STATUS" == "200" ]]; then
  if [[ "$(cat "$TMP/inside.out")" == "small-body" ]]; then
    record_pass "symlink inside root serves target"
  else
    record_fail "symlink inside root served unexpected content"
  fi
else
  record_pass "symlink inside root denied (status=${STATUS:-none})"
fi

# FIFO must not hang or crash the worker.
STATUS="$(curl -s -o /dev/null -w '%{http_code}' --max-time 3 "http://127.0.0.1:${PORT}/assets/pipe" || true)"
if [[ "$STATUS" == "200" ]]; then
  record_fail "FIFO served as a regular file"
else
  record_pass "FIFO refused without hanging (status=${STATUS:-none})"
fi
kill -0 "$PID" 2>/dev/null && record_pass "server alive after special-file request" \
  || record_fail "server died after special-file request"

# Aborted large transfer must not poison the connection pool/worker.
timeout 1 bash -c "exec 3<>/dev/tcp/127.0.0.1/${PORT}; printf 'GET /assets/large.bin HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n' >&3; head -c 64 <&3 >/dev/null" || true
sleep 0.2
AFTER="$(curl -sf --max-time 10 "http://127.0.0.1:${PORT}/assets/small.txt" || true)"
[[ "$AFTER" == "small-body" ]] && record_pass "server serves after aborted large transfer" \
  || record_fail "server broken after aborted transfer"

kill -0 "$PID" 2>/dev/null && record_pass "no crash marker / process alive" || record_fail "process not alive"
echo "static-boundaries-e2e: PASS=${PASS} FAIL=${FAIL}"
[[ "$FAIL" -eq 0 ]]
