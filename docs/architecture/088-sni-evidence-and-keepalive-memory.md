# 088 — SNI multi-certificate E2E and real keep-alive memory

Status: measurements and E2E produced 2026-11-28 on netcup (native Linux
amd64). This document closes two items that
`docs/architecture/085-nginx-feature-parity.md` flagged as unproven.

## 1. Multi-certificate TLS SNI: the E2E now exists

`docs/release/v0.9.3.md` cited `scripts/e2e/tls-multi-cert-e2e.sh`, which was
not in the tree; the feature was covered only by crate tests
(`crates/exyonq-mod-tls/src/lib.rs`). The committed replacement is
`scripts/e2e/tls-multi-cert-sni-e2e.sh` (real release binary, real openssl and
curl clients on Linux). It asserts:

- `openssl s_client -servername a.test` presents the **a.test leaf** (subject CN
  and SHA-256 fingerprint compared against the generated file), and the same for
  `b.test`, on one shared TLS listener;
- the two leaves are different (a listener presenting one cert for both fails);
- an unknown SNI falls back to the first configured certificate, deterministically;
- each host serves its own route body over HTTPS;
- a.test cannot serve B's body.

Result on netcup, 2026-11-28:

```
PASS  sni_cert: a.test served the a.test leaf (fingerprint C6:E5:C4:A6:79:F…, subject CN = a.test)
PASS  sni_cert: b.test served the b.test leaf (fingerprint AF:7D:42:D7:DE:8…, subject CN = b.test)
PASS  sni_cert: a.test and b.test leaves are distinct
PASS  sni_default: unknown SNI falls back to the first configured certificate
PASS  sni_body: a.test -> A body, b.test -> B body
PASS  sni_isolation: a.test cannot serve host B's body
RESULT=PASS
```

## 2. Keep-alive memory: measured, not estimated

The nginx list claims "10k inactive keep-alive connections ≈ 2.5 MB". That
figure was never measured for ExyonQ; the tuning doc said so explicitly. It has
now been measured with `scripts/e2e/keepalive-memory-probe.py`: a real Python
client opens N real TCP connections, sends one HTTP/1.1 keep-alive request per
connection, reads the response and holds every socket open; the probe reads the
server's `VmRSS` from `/proc/<pid>/status` and counts its file descriptors.

Environment: netcup, native Linux amd64, release binary built from this tree
(0.9.4 working set), 512-byte static probe file, `ulimit -n 1048576`.

```
SERVER_FDS_BASELINE=22
N_ESTABLISHED=10000
KEEPALIVE_REUSE_VERIFIED=3
SERVER_FDS_MEASURED=10022
SERVER_FDS_DELTA=10000
RSS_MEASURED_KIB=520840
RSS_DELTA_KIB=502604
RSS_DELTA_BYTES_PER_CONNECTION=51466.6
RESULT=PASS
```

**Measured: 10,000 idle keep-alive connections cost ~490.8 MiB of RSS total,
≈50.3 KiB per connection, with exactly 10,000 extra file descriptors.** The
`2.5 MB for 10k` figure (250 bytes/connection) is not achievable by this
process and must not be repeated. The dominant cost is per-connection buffering
and task/bookkeeping state; a future optimisation would need to be measured
against this baseline, not against nginx's.

Re-run with:

```bash
ulimit -n 1048576
python3 scripts/e2e/keepalive-memory-probe.py \
  --pid "$(pgrep -n -x exyonq)" --port 18080 \
  --connections 10000 --path /probe.txt
```

Exit code 0 means the requested N was measured; 3 means it measured the largest
N the environment really holds (never a pass for the requested number).

## Limits

- One host class (netcup amd64). The Oracle arm64 column is NOT EXECUTED.
- The measurement holds connections open and idle; it does not measure request
  throughput or TLS connections (TLS adds session/ticket state).
