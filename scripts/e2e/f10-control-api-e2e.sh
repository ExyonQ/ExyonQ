#!/usr/bin/env bash
# Real F-10 control-plane E2E. Runs the built exyonq binary with an isolated
# config/control/API socket, then exercises the HTTP control API over Unix.
set -euo pipefail

if [[ "$(uname -s)" != "Linux" ]]; then
  echo "RESULT=NOT_APPLICABLE LINUX_REQUIRED platform=$(uname -s)"
  exit 2
fi

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
EXYONQ_BIN="${EXYONQ_BIN:-$ROOT/target/debug/exyonq}"
[[ -x "$EXYONQ_BIN" ]] || { echo "RESULT=BLOCKED missing=$EXYONQ_BIN"; exit 3; }

TMP="$(mktemp -d)"
PID=""
cleanup() {
  if [[ -n "$PID" ]] && kill -0 "$PID" 2>/dev/null; then
    kill "$PID" 2>/dev/null || true
    wait "$PID" 2>/dev/null || true
  fi
  rm -rf "$TMP"
}
trap cleanup EXIT

PORT="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()')"
DOCROOT="$TMP/www"
API_DIR="$TMP/api"
API_SOCKET="$API_DIR/control.sock"
API_PORT="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()')"
# FIX-07: isolated durable state directory; never the production /var/lib/exyonq.
STATE_DIR="$TMP/state"
mkdir -p "$DOCROOT"
printf 'f10\n' >"$DOCROOT/index.html"
cat >"$TMP/exyonq.toml" <<EOF
config_version = 1
[[server]]
listen = "127.0.0.1:${PORT}"
routes = ["site"]
[[route]]
name = "site"
match = { path = "/" }
root = "$DOCROOT"
EOF

FULL="exq_sk_v1_full_$(date +%s)_a"
READ="exq_sk_v1_read_$(date +%s)_b"
WRITE="exq_sk_v1_write_$(date +%s)_c"
ROTATED="exq_sk_v1_rotated_$(date +%s)_d"
printf '%s\n' "$FULL" >"$TMP/token"
chmod 0600 "$TMP/token"

EXYONQ_CONFIG="$TMP/exyonq.toml" \
EXYONQ_CONTROL_SOCKET="$TMP/control.sock" \
EXYONQ_API_SOCKET="$API_SOCKET" \
EXYONQ_API_TCP="127.0.0.1:${API_PORT}" \
EXYONQ_SERVER_TOKEN_FILE="$TMP/token" \
EXYONQ_STATE_DIR="$STATE_DIR" \
EXYONQ_SERVER_READ_TOKEN="$READ" \
EXYONQ_SERVER_WRITE_TOKEN="$WRITE" \
RUST_LOG=info "$EXYONQ_BIN" serve -c "$TMP/exyonq.toml" >"$TMP/ex.log" 2>&1 &
PID=$!

for _ in $(seq 1 100); do
  [[ -S "$API_SOCKET" ]] && break
  if ! kill -0 "$PID" 2>/dev/null; then
    echo "FAIL server exited"
    cat "$TMP/ex.log"
    exit 1
  fi
  sleep 0.1
done
[[ -S "$API_SOCKET" ]] || { echo "FAIL api socket missing"; cat "$TMP/ex.log"; exit 1; }
for _ in $(seq 1 100); do
  (exec 3<>"/dev/tcp/127.0.0.1/${API_PORT}") 2>/dev/null && { exec 3>&-; break; }
  sleep 0.1
done

code() { # method path token header?
  local method="$1" path="$2" token="${3:-}" out="$TMP/out"
  local -a args=(-sS -o "$out" -w '%{http_code}' -X "$method" --unix-socket "$API_SOCKET" "http://localhost${path}")
  [[ -n "$token" ]] && args+=(-H "X-ExyonQ-Server-Token: $token")
  curl "${args[@]}"
}

api() { # method path token [data] [if-match]
  local method="$1" path="$2" token="${3:-}" data="${4:-}" if_match="${5:-}"
  local out="$TMP/out" headers="$TMP/headers"
  local -a args=(-sS -D "$headers" -o "$out" -w '%{http_code}')
  args+=(-X "$method" --unix-socket "$API_SOCKET" "http://localhost${path}")
  [[ -n "$token" ]] && args+=(-H "X-ExyonQ-Server-Token: $token")
  [[ -n "$data" ]] && args+=(-H "Content-Type: application/json" --data "$data")
  [[ -n "$if_match" ]] && args+=(-H "If-Match: $if_match")
  curl "${args[@]}"
}
etag_of() { awk 'BEGIN{IGNORECASE=1} /^etag:/{gsub("\r",""); print $2}' "$TMP/headers"; }

TCP_CODE="$(curl -sS -o /dev/null -w '%{http_code}' -H "X-ExyonQ-Server-Token: $READ" "http://127.0.0.1:${API_PORT}/api/v1/stats")"
DIR_MODE="$(stat -c '%a' "$API_DIR")"
SOCK_MODE="$(stat -c '%a' "$API_SOCKET")"
NO_TOKEN="$(code GET /api/v1/stats)"
READ_GET="$(code GET /api/v1/stats "$READ")"
READ_POST="$(code POST /api/v1/config/vhosts "$READ")"
WRITE_GET="$(code GET /api/v1/stats "$WRITE")"
WRITE_POST="$(code POST /api/v1/config/vhosts "$WRITE")"

printf '%s\n' "$ROTATED" >"$TMP/token.new"
chmod 0600 "$TMP/token.new"
mv "$TMP/token.new" "$TMP/token"
OLD_AFTER="$(code GET /api/v1/stats "$FULL")"
NEW_AFTER="$(code GET /api/v1/stats "$ROTATED")"
chmod 0644 "$TMP/token"
INSECURE_MODE="$(code GET /api/v1/stats "$ROTATED")"
chmod 0600 "$TMP/token"

CONFIG_CODE="$(api GET /api/v1/config "$ROTATED")"
REVISION_CODE="$(api GET /api/v1/config/revision "$ROTATED")"
BASE_ETAG="$(etag_of)"
CREATE_CODE="$(api POST /api/v1/config/vhosts "$WRITE" "{\"domain\":\"f10.example.test\",\"root\":\"$DOCROOT\"}" "$BASE_ETAG")"
CREATE_RESPONSE_ETAG="$(etag_of)"
CREATE_REVISION_CODE="$(api GET /api/v1/config/revision "$ROTATED")"
CREATE_ETAG="$(etag_of)"
STATE_FILE="$(find "$STATE_DIR" -maxdepth 1 -name 'control-api-*.json' -print -quit 2>/dev/null)"
EFFECTIVE_FILE="$(find "$STATE_DIR" -maxdepth 1 -name 'control-api-*.effective.toml' -print -quit 2>/dev/null)"
STATE_MODE="$(stat -c '%a' "$STATE_FILE" 2>/dev/null || echo missing)"
EFFECTIVE_MODE="$(stat -c '%a' "$EFFECTIVE_FILE" 2>/dev/null || echo missing)"
STATE_DIR_MODE="$(stat -c '%a' "$STATE_DIR" 2>/dev/null || echo missing)"
if grep -q 'f10.example.test' "$TMP/exyonq.toml"; then CANONICAL_MUTATED="yes"; else CANONICAL_MUTATED="no"; fi
if grep -q 'f10.example.test' "$EFFECTIVE_FILE" 2>/dev/null; then EFFECTIVE_HAS_VHOST="yes"; else EFFECTIVE_HAS_VHOST="no"; fi
STALE_DELETE="$(api DELETE /api/v1/config/vhosts/f10.example.test "$WRITE" "" "W/\"rev-0\"")"
BAD_CREATE="$(api POST /api/v1/config/vhosts "$WRITE" '{"domain":""}' "$CREATE_ETAG")"
BAD_ETAG="$(etag_of)"
AFTER_BAD="$(api GET /api/v1/config/revision "$ROTATED")"
BAD_STATE_ETAG="$(etag_of)"
ACTIVE_HOST="$("$(command -v curl)" -sS -o "$TMP/host.out" -w '%{http_code}' -H 'Host: f10.example.test' "http://127.0.0.1:${PORT}/")"
DELETE_CODE="$(api DELETE /api/v1/config/vhosts/f10.example.test "$WRITE" "" "$CREATE_ETAG")"
AFTER_DELETE="$(api GET /api/v1/config "$ROTATED")"
if grep -q "f10.example.test" "$TMP/out"; then GONE_CONFIG="present"; else GONE_CONFIG="absent"; fi

PEER_CODE="dropped"
PRIV=""
if [[ "$(id -u)" != "0" ]] && sudo -n true 2>/dev/null; then
  PRIV="sudo -n"
fi
if [[ "$(id -u)" == "0" || -n "$PRIV" ]] && command -v setpriv >/dev/null 2>&1; then
  # The live socket is owner-only; make it reachable so the SO_PEERCRED gate
  # (not the filesystem mode) is the thing that rejects the foreign uid.
  $PRIV chmod 0755 "$API_DIR"
  $PRIV chmod 0666 "$API_SOCKET"
  PEER_CODE="$($PRIV setpriv --reuid=nobody --regid=nogroup --clear-groups \
    curl -sS -o /dev/null -w '%{http_code}' --unix-socket "$API_SOCKET" \
    http://localhost/api/v1/stats -H "X-ExyonQ-Server-Token: $ROTATED" 2>/dev/null || echo blocked)"
fi

OK=1
[[ "$DIR_MODE" == "700" ]] || { echo "FAIL dir_mode=$DIR_MODE"; OK=0; }
[[ "$TCP_CODE" == "200" ]] || { echo "FAIL api_tcp=$TCP_CODE"; OK=0; }
[[ "$SOCK_MODE" == "600" ]] || { echo "FAIL sock_mode=$SOCK_MODE"; OK=0; }
[[ "$NO_TOKEN" == "401" ]] || { echo "FAIL no_token=$NO_TOKEN"; OK=0; }
[[ "$READ_GET" == "200" ]] || { echo "FAIL read_get=$READ_GET"; OK=0; }
[[ "$READ_POST" == "403" ]] || { echo "FAIL read_post=$READ_POST"; OK=0; }
[[ "$WRITE_GET" == "403" ]] || { echo "FAIL write_get=$WRITE_GET"; OK=0; }
[[ "$WRITE_POST" == "400" ]] || { echo "FAIL write_post=$WRITE_POST"; OK=0; }
[[ "$OLD_AFTER" == "401" ]] || { echo "FAIL old_after=$OLD_AFTER"; OK=0; }
[[ "$NEW_AFTER" == "200" ]] || { echo "FAIL new_after=$NEW_AFTER"; OK=0; }
[[ "$INSECURE_MODE" == "401" ]] || { echo "FAIL insecure_mode=$INSECURE_MODE"; OK=0; }
[[ "$CONFIG_CODE" == "200" ]] || { echo "FAIL config_get=$CONFIG_CODE"; OK=0; }
[[ "$REVISION_CODE" == "200" ]] || { echo "FAIL revision_get=$REVISION_CODE"; OK=0; }
[[ "$STATE_DIR_MODE" == "750" ]] || { echo "FAIL state_dir_mode=$STATE_DIR_MODE"; OK=0; }
[[ "$STATE_MODE" == "600" ]] || { echo "FAIL state_file_mode=$STATE_MODE"; OK=0; }
[[ "$EFFECTIVE_MODE" == "600" ]] || { echo "FAIL effective_mode=$EFFECTIVE_MODE"; OK=0; }
[[ "$CANONICAL_MUTATED" == "no" ]] || { echo "FAIL canonical_config_mutated"; OK=0; }
[[ "$EFFECTIVE_HAS_VHOST" == "yes" ]] || { echo "FAIL effective_missing_vhost"; OK=0; }
[[ "$BASE_ETAG" =~ ^\"rev-[0-9]+\"$ ]] || { echo "FAIL revision_etag_missing=$BASE_ETAG"; OK=0; }
[[ "$CREATE_CODE" == "201" ]] || { echo "FAIL create_vhost=$CREATE_CODE"; OK=0; }
[[ "$CREATE_REVISION_CODE" == "200" ]] || { echo "FAIL create_revision_get=$CREATE_REVISION_CODE"; OK=0; }
[[ "$CREATE_RESPONSE_ETAG" == "$CREATE_ETAG" ]] || { echo "FAIL create_etag_mismatch=$CREATE_RESPONSE_ETAG != $CREATE_ETAG"; OK=0; }
[[ "$CREATE_ETAG" =~ ^\"rev-[0-9]+\"$ ]] || { echo "FAIL create_etag_missing=$CREATE_ETAG"; OK=0; }
[[ "$STALE_DELETE" == "412" ]] || { echo "FAIL stale_if_match=$STALE_DELETE"; OK=0; }
[[ "$BAD_CREATE" == "400" ]] || { echo "FAIL bad_create=$BAD_CREATE"; OK=0; }
[[ "$AFTER_BAD" == "200" ]] || { echo "FAIL revision_after_bad=$AFTER_BAD"; OK=0; }
[[ "$BAD_STATE_ETAG" == "$CREATE_ETAG" ]] || { echo "FAIL rollback_etag=$BAD_STATE_ETAG != $CREATE_ETAG"; OK=0; }
[[ "$ACTIVE_HOST" == "200" ]] || { echo "FAIL active_vhost=$ACTIVE_HOST"; OK=0; }
[[ "$DELETE_CODE" == "200" ]] || { echo "FAIL delete_vhost=$DELETE_CODE"; OK=0; }
[[ "$GONE_CONFIG" == "absent" ]] || { echo "FAIL deleted_vhost_in_config=$GONE_CONFIG"; OK=0; }
if [[ "$PEER_CODE" == *000* || "$PEER_CODE" == *blocked* ]]; then
  PEER_CODE="rejected"
else
  echo "FAIL peercred_nobody=$PEER_CODE"
  OK=0
fi

echo "F10_API_TCP=$TCP_CODE"
echo "F10_DIR_MODE=$DIR_MODE"
echo "F10_SOCK_MODE=$SOCK_MODE"
echo "F10_NO_TOKEN=$NO_TOKEN"
echo "F10_READ_GET=$READ_GET"
echo "F10_READ_POST=$READ_POST"
echo "F10_WRITE_GET=$WRITE_GET"
echo "F10_WRITE_POST=$WRITE_POST"
echo "F10_OLD_AFTER_ROTATE=$OLD_AFTER"
echo "F10_NEW_AFTER_ROTATE=$NEW_AFTER"
echo "F10_CONFIG_GET=$CONFIG_CODE"
echo "F10_REVISION_GET=$REVISION_CODE"
echo "F10_STATE_DIR_MODE=$STATE_DIR_MODE"
echo "F10_STATE_FILE_MODE=$STATE_MODE"
echo "F10_EFFECTIVE_MODE=$EFFECTIVE_MODE"
echo "F10_CANONICAL_MUTATED=$CANONICAL_MUTATED"
echo "F10_EFFECTIVE_HAS_VHOST=$EFFECTIVE_HAS_VHOST"
echo "F10_CREATE_VHOST=$CREATE_CODE"
echo "F10_CREATE_RESPONSE_ETAG=$CREATE_RESPONSE_ETAG"
echo "F10_CREATE_REVISION=$CREATE_REVISION_CODE"
echo "F10_CREATE_ETAG=$CREATE_ETAG"
echo "F10_STALE_IF_MATCH=$STALE_DELETE"
echo "F10_BAD_CREATE=$BAD_CREATE"
echo "F10_REVISION_AFTER_BAD=$AFTER_BAD"
echo "F10_ROLLBACK_DISK_ETAG=$BAD_STATE_ETAG"
echo "F10_ACTIVE_VHOST=$ACTIVE_HOST"
echo "F10_DELETE_VHOST=$DELETE_CODE"
echo "F10_AFTER_DELETE_CONFIG=$AFTER_DELETE"
echo "F10_DELETED_VHOST_CONFIG=$GONE_CONFIG"
echo "F10_INSECURE_TOKEN_MODE=$INSECURE_MODE"
echo "F10_PEERCRED_NOBODY=$PEER_CODE"
if [[ "$OK" == "1" ]]; then
  echo "F10=PASS"
  exit 0
fi
echo "F10=FAIL"
exit 1
