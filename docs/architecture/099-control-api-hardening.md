# 099 — HTTP control API hardening (FIX-06/BUG-06, BUG-07)

Status: **IMPLEMENTED (0.9.4 / W0)**.

See also ADR-104 for the FIX-07 durable state and transaction model that
accompanies this edge contract.

## Decision

The local HTTP control API (`crates/exyonq-control-api`, UDS/loopback only) now
has an explicit, tested edge contract:

| Concern | Before | Now |
| --- | --- | --- |
| unknown path | `400 Bad Request` | `404 Not Found` (`EXY-CTRL-0002`) |
| known path, wrong method | `400` | `405 Method Not Allowed` + `Allow` |
| `HEAD` | authorized but not routed | routed like `GET`, same headers, empty body |
| liveness | token required | `GET/HEAD /api/v1/live` unauthenticated |
| connection ceiling | none | 64 default (`max_connections` configurable for tests/deployments); rejection `503` + `Retry-After: 1` |
| header timeout | hyper default, no timer wired | HTTP/1 header read timeout 10 s with `TokioTimer` |
| body deadline | none | 10 s around the bounded body collector → `408` |
| shutdown | tasks detached | `ControlApiHandle::shutdown(grace)` stops accept and drains active connections up to the grace |

The control plane remains local-first (loopback TCP or owner-only UDS); this
change does not widen its address surface. The 64-connection ceiling is a
process-local safety bound, not an authentication boundary.

## Why these semantics

- A supervisor needs a token-free liveness endpoint; keeping `/api/v1/health`
  authenticated preserves its detailed status while `/api/v1/live` reveals only
  "process is live".
- `404` vs `405` lets panels and scripts distinguish "route not implemented"
  from "wrong verb"; `Allow` is the standard discovery mechanism.
- Bounded accept + explicit `503` is backpressure, not silent queueing. The
  rejection drains the queued request byte(s) before closing so the response is
  not lost to RST.
- Header/body deadlines bound slowloris-style clients. `HEAD` must not carry a
  body; the implementation preserves `Content-Length` metadata.

## Tests

- `crates/exyonq-control-api/src/http.rs` unit/contract tests over real TCP:
  liveness without token and HEAD safety; 404/405 + `Allow`; 401; exhaustion
  with `max_connections = 1` returning `503` + `Retry-After`; shutdown closes
  the listener.
- Real binary journey:
  `scripts/e2e/fix06-control-api-hardening-e2e.py` starts `exyonq` with
  `EXYONQ_API_TCP` and asserts the same contract plus a 64-connection
  exhaustion rejection.

## Limits

- The API still speaks HTTP/1.1 and HTTP/2 through hyper's auto builder; the
  header timeout applies to HTTP/1. HTTP/2 keep-alive/stream limits are hyper
  defaults, not a separate configuration surface.
- `max_connections` is exposed on `ControlApiBindConfig`; product startup uses
  the default 64. A future config section can surface it without changing this
  contract.
- The API remains an MVP surface (health/stats/config/vhost create/delete); this
  ADR hardens the edge, it does not add ADM-01…ADM-09 resources.
