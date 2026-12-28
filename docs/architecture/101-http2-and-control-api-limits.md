# 101 — HTTP/2 concurrency, header budget and control-API product limits

Status: **IMPLEMENTED (0.9.4 / W0)**.

## HTTP/2 on the main server

Hyper is 1.12.0 (hyper-util 0.1.21). The main server builds one
`hyper_util::server::conn::auto::Builder` per accepted connection in
`core/src/server/mod.rs`; HTTP/1.1 and HTTP/2 (including h2c prior knowledge)
share it.

| Limit | Source | Scope | Default |
| --- | --- | --- | --- |
| `SETTINGS_MAX_CONCURRENT_STREAMS` | `[tuning].http2_max_concurrent_streams` | per connection, main server | Hyper default (200) |
| `SETTINGS_MAX_HEADER_LIST_SIZE` | `[tuning].max_header_bytes` (existing) | per connection, main server | 8192 bytes |
| HTTP/1 header buffer | `[tuning].max_header_bytes` | per connection | 8192 bytes |

`http2_max_concurrent_streams` is validated to `1..=1024` before startup
(`exyonq validate`), is skipped when absent so existing fingerprints do not
change, and is read when a new connection is accepted. A reload applies it to
new connections; connections already accepted keep the SETTINGS they negotiated.
The header limit is the existing `max_header_bytes` value and is set both on
Hyper's H2 builder and the H1 wire pre-parser; a separate duplicate key was
rejected because two caps could disagree. The advertised
`SETTINGS_MAX_HEADER_LIST_SIZE` is therefore the same number the H1 path
enforces.

Other H2 limits (initial flow-control windows, frame size, send buffer) remain
Hyper defaults; ExyonQ does not expose them because no product requirement
needs a different value, and exposing no-op knobs was rejected.

## Control API

`[control_api]` is the product surface for the local HTTP control API:

```toml
[control_api]
max_connections = 16
```

| Key | Bound | Default |
| --- | --- | --- |
| `max_connections` | `1..=1024` | 64 (historical constant) |
| `http2_max_concurrent_streams` | `1..=1024` | Hyper's 200 |
| `http2_max_header_list_size` | `8192..=65536` | Hyper's 16384 |

The count is **per listener** (TCP and UDS each own a semaphore), counts
accepted, in-flight HTTP connections (an HTTP/2 connection is one connection
regardless of its streams), and the permit is released when the connection task
ends — normal close, error or cancellation. Exhaustion returns `503` +
`Retry-After: 1`; it never queues unbounded work. This is distinct from the
server's client connection limit and from FastCGI pool concurrency.

The setting has no effect unless `EXYONQ_API_TCP` or `EXYONQ_API_SOCKET` enables
the API, so startup refuses a config that sets it without a transport instead of
accepting a silent no-op. The control API is spawned once at process start; a
reload that changes this value is rejected with
`EXY-RELOAD-0005: control_api.max_connections change requires a process
restart`, while the live value remains the old one. Other control-API settings
(tokens, binds) stay environment-driven; only the connection ceiling is in TOML.

The control API's own builder receives the same two H2 fields from
`[control_api]`; it is loopback/owner-only and separate from the main builder.
Setting any control-API value without `EXYONQ_API_TCP`/`EXYONQ_API_SOCKET`
fails startup, and any change on reload is rejected as restart-only.

## Evidence

- Config: `[control_api]` and `[tuning].http2_max_concurrent_streams` parse,
  bounds and fingerprint tests in `config/ir/src/lib.rs`.
- Real control API: `scripts/e2e/control-api-max-connections-config-e2e.py`
  (N=2 admission, third 503 + Retry-After, release/RST re-admits, absent
  default, invalid values, no-op-without-transport, reload rejection, and the
  API's h2c SETTINGS for streams/header size).
- Real HTTP/2: `scripts/e2e/http2-limits-e2e.py` (SETTINGS values, oversized
  header refused with 431, two concurrent delayed streams, third held by the
  advertised cap, recovery after release).
- Header limits also remain covered by `tests/integration/ng21_h2_header_limits.rs`
  and `scripts/e2e/ng21-tuning-e2e.sh` (real H1/H2 geometry reload).
