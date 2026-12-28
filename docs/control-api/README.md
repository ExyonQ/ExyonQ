# ExyonQ HTTP Control API

```text
CAPABILITY_ID = 016
FEATURE_ID = control-http-api
CONTROL_API_OWNER = EXYONQ
NEXUS_ROLE = CLIENT_AND_ADAPTER
```

Canonical contracts:

- OpenAPI 3.1.2 v1: [`openapi-v1.yaml`](openapi-v1.yaml)
- Admin API v2 runtime/operations: [`ADMIN-API-V2.md`](ADMIN-API-V2.md)
- ADR: [`../adr/036-control-http-api.md`](../adr/036-control-http-api.md)

Runtime leaf: `crates/exyonq-control-api` (Hyper adapter + handwritten `ControlService`).

Transports:

- UDS `/run/exyonq/api.sock` (`EXYONQ_API_SOCKET`)
- loopback TCP `127.0.0.1:9090` (`EXYONQ_API_TCP`)
- auth token env `EXYONQ_SERVER_TOKEN` (`exq_sk_v1_…`)

Distinct from operational `control.sock` line protocol.

## Product configuration

ADM-01 adds declarative binds, token files, state directory and limits. The
API is **off by default**. `enabled=false` is explicit and wins over legacy env
binds; an absent `enabled` keeps the legacy env path for one release.

```toml
[control_api]
enabled = true
unix_socket = "/run/exyonq/api.sock"
# tcp_loopback = "127.0.0.1:9090"
state_dir = "/var/lib/exyonq"
max_connections = 16
request_timeout_ms = 10000
http2_max_concurrent_streams = 32
http2_max_header_list_size = 16384
```

`max_connections` is per listener (TCP and UDS count separately), counts
accepted HTTP connections (one HTTP/2 connection counts once), and is released
when the connection task ends. `1..=1024`, absent means 64. Declarative
`enabled=true` requires a bind; settings without `enabled` and without the
legacy env binds fail startup instead of being a no-op. Changing `[control_api]`
on reload is rejected as restart-only.

## FIX-06 hardening (0.9.4 / W0)

- `GET/HEAD /api/v1/live` is **unauthenticated** liveness (`{"status":"live"}`),
  for supervisors that probe before a token exists. `GET/HEAD
  /api/v1/health` stays authenticated.
- Unknown paths return **404**; a known path with the wrong method returns
  **405** with an `Allow` header (no more generic `400`).
- `HEAD` is routed like `GET` and returns the same headers with an empty body.
- Concurrent connections are capped (64 by default; `ControlApiBindConfig::
  max_connections` for tests/deployments). Exhaustion returns **503** with
  `Retry-After: 1`, never an unbounded accept queue.
- HTTP/1 header read timeout (10 s) and request-body deadline (10 s) are
  enforced; oversized bodies stay `413`.
- `ControlApiHandle::shutdown(grace)` stops accepting and drains in-flight
  connections up to the grace deadline.

Contract tests live in `crates/exyonq-control-api/src/http.rs`; the real-binary
journey is `scripts/e2e/fix06-control-api-hardening-e2e.py`.
