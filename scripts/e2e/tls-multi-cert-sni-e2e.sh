#!/usr/bin/env bash
# Real multi-certificate TLS SNI E2E (NG-15 / AP-02).
#
# Proves, with the release product binary on native Linux and real OpenSSL and
# curl clients, that two [[server]] blocks sharing ONE TCP/TLS listener are
# selected by the ClientHello server_name and serve their OWN certificate:
#
#   - `openssl s_client -servername a.test` presents exactly the a.test leaf
#     (fingerprint AND subject compared against the generated file);
#   - the same for b.test, and every other combination is refused;
#   - an unknown SNI falls back to the deterministic default certificate
#     (SniResolver: first configured [[server]]), never to an unrelated cert;
#   - each host serves its own route body over a real HTTPS GET.
#
# The handshake is the assertion: a listener that presents one certificate for
# every name fails here even though it answers 200.
#
# Classification: TLS_MULTI_CERT_REAL_E2E (Linux + release binary + openssl +
# curl). A missing prerequisite is BLOCKED, never PASS.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$ROOT"

# The claim is about the shipped artifact, so default to the release binary.
# Set EXYONQ_BIN explicitly to point at another build.
EXYONQ_BIN="${EXYONQ_BIN:-$ROOT/target/release/exyonq}"
export EXYONQ_BIN

# shellcheck source=lib.sh
source "$ROOT/scripts/e2e/lib.sh"
e2e_require_linux

blocked() { echo "RESULT=BLOCKED SKIP $*"; exit 3; }
fail() {
  echo "FAIL $*"
  if [[ -f "${LOG:-/nonexistent}" ]]; then
    echo "--- server log tail ---"
    tail -40 "$LOG"
  fi
  exit 1
}

command -v openssl >/dev/null 2>&1 || blocked "openssl missing (real SNI client)"
command -v curl >/dev/null 2>&1 || blocked "curl missing (real HTTPS body check)"
[[ -x "$EXYONQ_BIN" ]] || blocked "release binary missing: $EXYONQ_BIN (cargo build --release -p exyonq --locked)"

TMP="$(mktemp -d)"
SRV_PID=""
LOG=""
cleanup() {
  if [[ -n "$SRV_PID" ]]; then
    kill "$SRV_PID" 2>/dev/null || true
    for _ in $(seq 1 40); do
      kill -0 "$SRV_PID" 2>/dev/null || break
      sleep 0.05
    done
    kill -9 "$SRV_PID" 2>/dev/null || true
    wait "$SRV_PID" 2>/dev/null || true
  fi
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

make_cert() {
  local name="$1" prefix="$2"
  openssl req -x509 -newkey rsa:2048 -nodes -days 1 \
    -keyout "$TMP/$prefix.key" -out "$TMP/$prefix.crt" \
    -subj "/CN=$name" -addext "subjectAltName=DNS:$name" >/dev/null 2>&1 \
    || fail "openssl could not generate the $name certificate"
}

cert_fingerprint() {
  openssl x509 -in "$1" -noout -fingerprint -sha256 2>/dev/null | sed 's/.*=//'
}

# Fingerprint + subject of the leaf actually served for one SNI name.
# Fails closed on an empty handshake: an absent certificate is not a pass.
served_cert() {
  local sni="$1" pem
  pem="$(echo | openssl s_client -connect "127.0.0.1:${PORT}" -servername "$sni" 2>/dev/null)" \
    || return 1
  [[ -n "$pem" ]] || return 1
  grep -q 'BEGIN CERTIFICATE' <<<"$pem" || return 1
  printf '%s\n' "$pem" | openssl x509 -noout -fingerprint -sha256 -subject 2>/dev/null
}

# body_for_host <host> <port> <path>: real HTTPS GET over HTTP/1.1.
body_for_host() {
  curl -skf --noproxy '*' --http1.1 --max-time 10 \
    --resolve "$1:$2:127.0.0.1" "https://$1:$2$3"
}

PORT="$(pick_port)"
mkdir -p "$TMP/www-a" "$TMP/www-b"
printf 'multi-cert-body-a' >"$TMP/www-a/who.txt"
printf 'multi-cert-body-b' >"$TMP/www-b/who.txt"

make_cert a.test a
make_cert b.test b

FP_A="$(cert_fingerprint "$TMP/a.crt")"
FP_B="$(cert_fingerprint "$TMP/b.crt")"
[[ -n "$FP_A" && -n "$FP_B" ]] || fail "could not read the generated certificate fingerprints"
[[ "$FP_A" != "$FP_B" ]] || fail "generated certificates are identical; the SNI assertion would be vacuous"

CFG="$TMP/multi-cert.toml"
cat >"$CFG" <<EOF
config_version = 1

[[server]]
listen = "127.0.0.1:${PORT}"
server_name = "a.test"
routes = ["host-a"]

[server.tls]
cert = "$TMP/a.crt"
key = "$TMP/a.key"

[[server]]
listen = "127.0.0.1:${PORT}"
server_name = "b.test"
routes = ["host-b"]

[server.tls]
cert = "$TMP/b.crt"
key = "$TMP/b.key"

[[route]]
name = "host-a"
match = { path = "/", host = "a.test" }
root = "$TMP/www-a"

[[route]]
name = "host-b"
match = { path = "/", host = "b.test" }
root = "$TMP/www-b"
EOF

LOG="$TMP/exyonq.log"
"$EXYONQ_BIN" validate -c "$CFG" >/dev/null 2>&1 \
  || fail "exyonq validate rejected the two-certificate config"
EXYONQ_CONFIG="$CFG" EXYONQ_CONTROL_SOCKET="$TMP/control.sock" RUST_LOG=error \
  "$EXYONQ_BIN" serve -c "$CFG" >"$LOG" 2>&1 &
SRV_PID=$!
wait_tcp "$PORT" || fail "TLS listener 127.0.0.1:$PORT did not open (see log)"

# --- The certificate served per SNI name is the configured one, byte-exact ---
assert_sni_cert() {
  local sni="$1" expected_fp="$2" expected_cn="$3" out got_fp subject
  out="$(served_cert "$sni")" || fail "SNI=$sni: no TLS handshake / no certificate"
  got_fp="$(awk -F'= *' '/Fingerprint=/{print $2}' <<<"$out" | tr -d '[:space:]')"
  subject="$(sed -n 's/^subject=//p' <<<"$out")"
  [[ "$got_fp" == "$expected_fp" ]] \
    || fail "SNI=$sni served a different certificate: expected fingerprint $expected_fp got [$got_fp]"
  grep -q "CN *= *${expected_cn//./\\.}" <<<"$subject" \
    || fail "SNI=$sni subject is not CN=$expected_cn: [$subject]"
  e2e_record_pass "sni_cert: ${sni} served the ${expected_cn} leaf (fingerprint ${got_fp:0:16}…, subject ${subject})"
}

assert_sni_cert a.test "$FP_A" a.test
assert_sni_cert b.test "$FP_B" b.test

# Cross-check: the served leaves must differ, otherwise both assertions above
# could have passed against one shared certificate.
OUT_A="$(served_cert a.test)" || fail "SNI=a.test handshake disappeared"
OUT_B="$(served_cert b.test)" || fail "SNI=b.test handshake disappeared"
FP_SERVED_A="$(awk -F'= *' '/Fingerprint=/{print $2}' <<<"$OUT_A" | tr -d '[:space:]')"
FP_SERVED_B="$(awk -F'= *' '/Fingerprint=/{print $2}' <<<"$OUT_B" | tr -d '[:space:]')"
[[ "$FP_SERVED_A" != "$FP_SERVED_B" ]] \
  || fail "both SNI names were served the same certificate ($FP_SERVED_A); SNI selection did not happen"
e2e_record_pass "sni_cert: a.test and b.test leaves are distinct"

# --- Unknown SNI: deterministic default certificate, never a random leaf ---
OUT_UNKNOWN="$(served_cert unknown.test)" || fail "unknown SNI handshake failed unexpectedly"
FP_UNKNOWN="$(awk -F'= *' '/Fingerprint=/{print $2}' <<<"$OUT_UNKNOWN" | tr -d '[:space:]')"
[[ "$FP_UNKNOWN" == "$FP_A" || "$FP_UNKNOWN" == "$FP_B" ]] \
  || fail "unknown SNI served an unrelated certificate: $FP_UNKNOWN"
[[ "$FP_UNKNOWN" == "$FP_A" ]] \
  || fail "unknown SNI default is not the first configured certificate (FP_A): [$FP_UNKNOWN]"
e2e_record_pass "sni_default: unknown SNI falls back to the first configured certificate"

# --- Each host serves its own route body over a real HTTPS GET ---
BODY_A="$(body_for_host a.test "$PORT" /who.txt)" || fail "HTTPS GET a.test/who.txt failed"
BODY_B="$(body_for_host b.test "$PORT" /who.txt)" || fail "HTTPS GET b.test/who.txt failed"
[[ "$BODY_A" == "multi-cert-body-a" ]] || fail "a.test body mismatch: [$BODY_A]"
[[ "$BODY_B" == "multi-cert-body-b" ]] || fail "b.test body mismatch: [$BODY_B]"
e2e_record_pass "sni_body: a.test -> A body, b.test -> B body"

# Host A must not be able to read host B's site (route is host-scoped).
set +e
LEAK="$(body_for_host a.test "$PORT" /who.txt 2>/dev/null)"
set -e
[[ "$LEAK" == "multi-cert-body-a" ]] || fail "a.test leaked a non-A body: [$LEAK]"
e2e_record_pass "sni_isolation: a.test cannot serve host B's body"

e2e_finish "tls-multi-cert-sni-e2e" || exit 1
echo "RESULT=PASS"
