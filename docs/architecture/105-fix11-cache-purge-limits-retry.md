# ADR-105 — FIX-11: backend cache purge, global admission limits and bounded retry/failover

Status: **IMPLEMENTED** (unit + integration + real E2E; no parity or release claim).
Scope: `module-api` cache purge contract, `exyonq-mod-proxy`,
`exyonq-mod-static`, `exyonq-mod-fastcgi`, `exyonq-cache` serve path,
`exyonq-core` kernel shell, `config/ir` proxy/upstream/tuning tables.

## 1. Cache purge for proxy/static/FastCGI (BUG-15)

The backend microcaches and full page cache share one process-wide
`exyonq_cache::ResponseCache` but are distinct **namespaces**
(`exyonq_module_api::CACHE_NAMESPACE_STATIC = 1`, `..._PROXY = 2`,
`..._FCGI = 3`; FPC keeps its configured namespace, default 4).

Before FIX-11:

* `serve_with_cache` stored every microcache entry with `site_id = 0` and an
  empty tag set, and the kernel cache key used `namespace = 0`;
* `CoreCachePurgePort` only knew the generation's FPC store and returned
  `internal_error` when FPC was disabled;
* therefore `exyonqctl purge url|tag|site|generation` could not reach the proxy,
  static or FastCGI caches.

Now:

* the serving path stores the **stable route site id**
  (`stable_fpc_site_id(route.name)`), the real namespace, and the concatenation
  of the configured `[[route]] cache_tags` and the load's own tags (the static
  snapshot path tag is preserved, so static revalidation still invalidates by
  file path);
* the purge port resolves the route from `site_id`, rejects unknown sites with
  `unauthorized` (unchanged FPC contract) and applies the op to **both** the
  generation FPC store and the shared backend store:
  * `purge url` rebuilds the exact compiled key identity per namespace: FPC uses
    its canonical path/query and backend id; backend caches use the literal
    request path/query, `policy_generation` from the bound policy, and all
    `Vary`/coding/range variants through the URL group;
  * `purge tag` uses the tag index filtered by site id;
  * `purge site` and `purge generation` remove every namespace of the site.
* counts are aggregated; `purge url` still fails closed with `not_found` when no
  namespace had a live entry. The authenticated purge socket, token
  constant-time comparison, rate limits and audit event are unchanged.

**Scope definition.** A "site" is the route name's stable id, so a purge is
route/tenant-scoped. Host spelling is normalized (lowercase, default port
stripped). URL variants (Vary, content coding, range) are swept as one group.
Slice (`[[modules.slice]]`) segment entries are a separate feature and are not
part of the backend cache namespace contract.

The dedicated purge socket now starts when FPC **or** any route with a
`cache = "<policy>"` binding exists, so a deployment that only uses backend
response caches can still purge.

## 2. Global connection/stream limits (BUG-16)

Two independent, process-wide budgets in `core/src/server/global_limits.rs`:

| Config | Unit | Refusal |
|---|---|---|
| `[tuning].max_connections` | accepted TCP transports (all accept workers) and admitted HTTP/3 QUIC connections | cleartext: minimal `503` + `Retry-After: 1`; TLS: closed before the handshake; HTTP/3: provider closes the connection after post-accept/pre-dispatch admission |
| `[tuning].max_concurrent_streams` | in-flight HTTP requests (H1, H2 streams and H3 streams share the budget) | `503` + `Retry-After: 1` (HTTP/3 materialized response carries the same headers/body) |

Both are optional; absent keeps historical unbounded behaviour, and explicit
`0`/out-of-range values fail config load. Reservations use a CAS loop so
concurrent workers never overshoot. Permits are RAII guards: the connection
permit lives in the accept task (or the H3 connection lease), the stream permit
rides on the response body, so success, upstream error, drain and client
cancellation all release exactly once. Gauges and rejection counters are
exposed on `/metrics` as
`exyonq_global_connections_active`, `exyonq_global_streams_active`,
`exyonq_global_connection_rejections_total`,
`exyonq_global_stream_rejections_total`.

**Known boundary (honest):** on Linux the specialized accept paths
(accept-pool / epoll / sync-accept) take their connection permit for the
synchronous `serve_accepted` scope; when a connection is handed off to Tokio for
Hyper the permit is released at handoff and the request-level stream budget
remains authoritative. The Tokio accept loop (default on non-Linux and when the
specialized paths are disabled) holds the connection permit for the full
transport lifetime. HTTP/3 connection admission is wired at
`CoreHttp3Lifecycle::try_enter_connection_for` after QUIC accept/TLS handshake
and before dispatch (post-accept/pre-dispatch, not pre-handshake): the permit
rides in `Http3ConnectionLease` until drop, and a refused connection leaves no
lifecycle token or permit behind. HTTP/3 stream admission acquires a permit in
`serve_http3_request`; it covers handler execution and response materialization
but **not** the post-dispatch QUIC write, because the H3 dispatch contract
returns a materialized response.

## 3. Retry/failover policy (BUG-17)

New `[upstream.retry]` table (all fields optional; absent = Cap021: one connect
retry, no timeout/5xx retry):

```toml
[[upstream]]
name = "api"
endpoints = [
  { address = "10.0.0.1", port = 8080, weight = 1, priority = 0 },
  { address = "10.0.0.2", port = 8080, weight = 1, priority = 0 },
]
timeout_ms = 2000

[upstream.retry]
max_attempts = 3          # total attempts incl. the first, 1..=4
on_connect = true         # proven no request bytes sent
on_timeout = true         # idempotent methods only
on_status = [502, 504]    # 502/503/504 only; idempotent methods only
backoff_ms = 25           # 0..=10000, exponential x2 per retry
budget_ms = 1500          # 1..=timeout_ms; total retry wall budget
attempt_timeout_ms = 700  # 1..=timeout_ms; per-attempt cap so a timeout can retry
```

Rules enforced in code (`exyonq-mod-proxy/src/retry.rs`):

* a **connect** class retries any method: the dial failed, so no request bytes
  were sent;
* **timeout** and **5xx** classes retry only idempotent methods
  (`GET/HEAD/PUT/DELETE/OPTIONS`); `POST`, `PATCH` and other bodies are never
  replayed;
* a retry is never issued after the response reached the client: a streaming
  outcome is discarded through its registry handle before a retry, and a
  materialized response is returned when the class is not retryable;
* each attempt is capped by `attempt_timeout_ms` (default `timeout_ms`); a
  timeout then leaves the rest of the budget for a retry — configuring only
  `on_timeout` with the full timeout as per-attempt cap cannot retry, which is
  documented rather than hidden;
* both call sites (`ProxyDispatchService::dispatch` and the wire GET path) share
  the same policy, exclusion of the failed peer and the remaining wall budget;
  `max_attempts` and the budget bound total attempts, and exponential backoff is
  clamped by the remaining budget;
* the 5xx retry reuses the existing 502/504 outcome mapping; the upstream status
  keeps its HTTP semantics when no retry happens.

## 4. Verification

* `core/tests/fix11_cache_purge_test.rs` — real `ResponseCache` + `ServerState` +
  `CoreCachePurgePort`: URL, host spelling, Vary variants, tag, site,
  generation, not-found and unauthorized across the three backend namespaces
  with FPC disabled.
* `crates/exyonq-mod-proxy/src/retry.rs` unit tests — class/method/budget/
  backoff matrix.
* `config/ir` tests — tuning range validation and fingerprint participation,
  `[upstream.retry]` parsing, bounds and diagnostics.
* `scripts/e2e/fix11-cache-purge-limits-retry-e2e.py` — real binary, real TCP
  upstreams, a real FastCGI responder and the real purge/control sockets:
  purge URL/tag per backend, concurrent reload + purge, 502 failover, timeout
  failover, budget exhaustion, POST non-replay, connection/stream limit
  exhaustion and release (success and upstream error).
