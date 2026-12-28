# ExyonQ Admin API v2 (ADM-01…ADM-12, 0.9.4 planning)

Status: **implemented in the worktree for ADM-01/02/03 and the ADM-04 core
operations listed below; ADM-05/06/07/11/12 are partial; ADM-08 is implemented
with the delivery limits documented below.** ADM-10 (MCP server) is
deferred to 0.9.5.

The API is local-only: Unix socket or literal loopback TCP. It is not a public
network service and there is no CORS allowance. A web panel must use a backend
on the same host (or a local sidecar) that reads the token from a protected
file; `EventSource` cannot attach arbitrary headers, so SSE consumers must use
`fetch`/streaming or their own backend.

## Configuration (ADM-01)

```toml
[control_api]
enabled = true
unix_socket = "/run/exyonq/api.sock"
# tcp_loopback = "127.0.0.1:9090"
state_dir = "/var/lib/exyonq"
token_file = "/run/exyonq/legacy-token"       # optional, legacy only
read_token_file = "/run/exyonq/read-token"    # optional, legacy only
write_token_file = "/run/exyonq/write-token"  # optional, legacy only
max_connections = 64
request_timeout_ms = 10000
```

- **Default off**: with no `[control_api]` table no listener or state is
  created. `enabled = true` requires a bind.
- `unix_socket` must be absolute; it is created mode `0600` under a `0700`
  parent. On Linux the peer UID must equal the socket owner.
- `tcp_loopback` accepts only a literal loopback IPv4/IPv6 address and a
  non-zero port; `0.0.0.0`, hostnames, `localhost` and public addresses are
  rejected at config validation.
- Token files are legacy compatibility files, not the verifier store. They are
  read per request for rotation and must be `0600`.
- `enabled` is tri-state. Absent means “no declarative decision”: the legacy
  `EXYONQ_API_SOCKET`/`EXYONQ_API_TCP` env still enables the API for one release.
  **`enabled=false` is an explicit operator disable and always wins**: legacy
  env binds and declarative binds are ignored, no listener is opened, and the
  startup logs the ignored inputs. `enabled=true` requires a bind.
- Environment binds override declarative binds only when the API is enabled;
  this precedence is tested with a real process for both env variables.
- `control_api` changes require a process restart (EXY-RELOAD-0005) and
  participate in the config generation fingerprint.

## Identities and tokens (ADM-02)

The server stores **HMAC-SHA-256 verifiers**, keyed by a separate random
32-byte file (`control-api-token-key`, `0600`); it never stores a plaintext
token. Timing-safe verification uses `hmac`'s `verify_slice`. The token secret
format is `exq_sk_v2_` + 32 random bytes hex. It is returned only in the create
and rotate responses.

On first startup with no active admin, the server creates a `bootstrap` admin
identity and writes the one-time secret to
`<state_dir>/control-api-bootstrap-token` (`0600`). An operator reads that local
file, creates named tokens, then removes it. If every admin is accidentally
revoked, the next start creates a fresh bootstrap admin and refreshes the file;
if the HMAC key is lost, verification fails closed (restore the key or
deliberately re-bootstrap by removing the store/key while the API is offline).

Endpoints (admin scope):

- `GET /api/v2/tokens` — metadata only, never verifier or secret.
- `POST /api/v2/tokens` — `{name, role, scopes, resources, expires_at}`; returns
  the secret once.
- `POST /api/v2/tokens/{id}/rotate` — returns the new secret once; old secret is
  invalid immediately.
- `DELETE /api/v2/tokens/{id}` — revoke; revoked/expired tokens are rejected.
- Last use is updated at most once per minute and persisted atomically.

The legacy flat token remains for one release and maps to `legacy-full` =
operator (read+write, never admin), `legacy-read` = viewer, `legacy-write` =
operator/write. A legacy token cannot create tokens or read audit. Supported
sources: `token_file` (read per request for atomic rotation), the startup-only
`read_token_file`/`write_token_file`, and the startup-only
`EXYONQ_SERVER_TOKEN`/`EXYONQ_SERVER_READ_TOKEN`/`EXYONQ_SERVER_WRITE_TOKEN`
environment values. Only the full `token_file` source is hot-rotatable; the
startup-only sources are retired by restart without the value.

## RBAC (ADM-03)

| Role | Scopes | Permissions |
| --- | --- | --- |
| viewer | read | health, stats, config read, capabilities, version, vhost list/get |
| operator | read, write | viewer + vhost create/patch/delete, config validate |
| admin | read, write, admin | operator + tokens, audit, reload, drain, shutdown |

Object-level checks use token `resources`. The grants mean:

| Grant | Meaning |
| --- | --- |
| `*` | Every vhost resource and global operations (process-wide status, backups, logs without a vhost filter). |
| `global` | Global/process-wide operations only; it does not grant a specific or all vhosts. |
| `vhost:*` | All vhost-scoped objects (all vhosts); it is **not** a global grant and does not authorize backups or other global configuration. |
| `vhost:<domain>` | Only that one vhost, by exact name. |

Out-of-context objects return **404**, not 403, to avoid enumeration. A viewer
cannot create a vhost even if it supplies a valid domain; an operator restricted
to `vhost:a.example.test` cannot create or read `b.example.test`. The admin role
does **not** bypass object resources: an admin limited to `vhost:a.test` can
only read/patch `a.test`, and its certificate inventory is filtered the same
way. Legacy tokens receive `resources=["*"]` but never the admin scope.

Every `admin`-scope route (tokens, audit, reload/drain/shutdown, jobs, config
apply/rollback, backups, metrics) additionally requires the explicit global
grant (`*` or `global`); `vhost:*` is not enough. Cache purge is a scoped
`write` operation and follows the vhost resource, not the admin-global rule.
Upstream member administration is admin-scoped but resource-checked by the
vhosts that reference the upstream. Certificate import, ACME issue, renew and
revoke likewise require a global grant, while certificate inventory is
resource-filtered. A limited admin cannot create a token with
broader role/scopes/resources because it cannot reach token administration at
all.

## Real operations (ADM-04, implemented subset)

- `GET /api/v1/capabilities`, `GET /api/v1/version`
- `GET /api/v1/config` (strong content-hash ETag) and
  `GET /api/v1/config/revision` (strong `"rev-N"` ETag for conditional writes),
  `GET/POST /api/v1/config/vhosts`,
  `GET/PATCH/DELETE /api/v1/config/vhosts/{domain}`
- `POST /api/v1/config/validate` (candidate TOML; no apply)
- `POST /api/v1/reload`, `POST /api/v1/drain`, `POST /api/v1/shutdown`
- `GET /api/v2/audit`, `GET /api/v2/audit/export` (NDJSON)

Optional socket activation remains unimplemented. ADM-08 webhooks now support
verified HTTPS and durable at-least-once delivery; their explicit limits are
listed in the webhook section below. `/api/v1/config/validate` validates but
does not apply.

## Transactions and recovery (ADM-05)

The existing FIX-07 journal/lock/commit path is used by vhost create/patch/delete:
`write tmp -> fsync -> rename -> fsync parent`, a single atomic state-document
commit after successful reload, rollback on reload failure, cross-process
`flock`, and restart recovery. `If-Match` is required on PATCH/DELETE; a
strong matching tag or list member succeeds, weak-only/stale values return
`412`, `*` returns `428` because an explicit revision is required, and
malformed/mixed wildcard values return `400`. A second process/worker
serializes through the lock. Whole-config apply/rollback and their `202 +
job_id` workers are described below.

## Audit (ADM-06)

`control-api-audit.jsonl` is append-only and owner-only (`0600`). Each record
contains actor id/name/role, action, resource, result, optional redacted diff,
`seq`, `prev_hash` and `hash = SHA-256(canonical record without hash)`. On open
the chain is verified across all retained segments; a broken chain fails
startup. `GET /api/v2/audit` and `/api/v2/audit/export` read the retained
segments in order and serve NDJSON for SIEM ingestion.

Rotation is bounded: the active segment rotates at 8 MiB and the five newest
rotated segments (`control-api-audit.jsonl.1` … `.5`) are kept. When retention
drops the oldest segment, the oldest remaining record's `prev_hash` is the
verification anchor; internal links and every hash are still checked. A failed
append is logged and does not roll back an already committed mutation. The
audit directory/file modes are `0600`; the API never writes tokens, keys or
request bodies into a record.

Threat model: a hash chain detects accidental or partial modification, but it
does **not** prove immutability against an actor who can rewrite the log and
the chain. There is no external anchor/signature in this increment. A future
append-only external sink or signed anchor is required for that claim. External
anchoring is a proposal, not an additional W1 requirement.

## TLS certificates and ACME (ADM-04)

`GET /api/v1/tls/certificates` lists configured public metadata only: stable
SHA-256 id, source (`configured`, `imported`, `acme`), DNS names, subject,
issuer, validity, status, server indices and redacted error detail. Private
keys, ACME account JSON and tokens never appear in the response, logs or
audit. Resource-scoped tokens only see certificate names they are allowed to
read; admin/global tokens see the full entry.

`POST /api/v1/tls/certificates` (admin) accepts PEM `cert_pem`, optional
`chain_pem`, `key_pem`, requested `domains`, optional `activate_server`,
`health_gate` and timeout. It validates X.509 structure, validity window,
certificate/key correspondence via the rustls signer, requested DNS coverage
and issuer-order chain, then writes certificate and key under
`<state>/certificates/` with `0600`. With `activate_server` it requires
`If-Match` and changes `tls.cert`/`tls.key` for that server through the
ADM-05 journal/lock/reload/health transaction, so a failed activation keeps
the previous material. Imported private CAs are reported as imported, not
publicly trusted.

`POST /api/v1/tls/acme/issue` `{"server":N,"force":bool}` and
`POST /api/v1/tls/certificates/{id}/renew` return `202 + job_id` and use the
registered real ACME integration (HTTP-01/DNS-01 as configured); the job
performs issuance and reload. `POST /api/v1/tls/certificates/{id}/revoke`
requests CA revocation; it is irreversible at the CA and the certificate is
not silently deleted while still bound. A job never claims success if the CA
issued but the local reload failed: the error states both facts. Cancellation
before the ACME operation starts is honored; once the CA has accepted an
issuance/revocation the job reports the external effect instead of pretending
to undo it. Issuance, renewal and revocation were exercised against a real
Let's Encrypt staging CA with HTTP-01: a temporary EQProxy rule forwarded only
the configured host and `/.well-known/acme-challenge/` prefix to a loopback
ExyonQ process that owned both the Admin API and the challenge store. The
staging certificate was issued, renewed and handed to an isolated TLS
handshake verified with the staging roots; revocation was accepted by the CA
API (CRL propagation was not independently confirmed); the temporary route was then withdrawn
and the original EQProxy configuration restored. Registering an ACME account
is not issuance: HTTP-01 still requires the public port-80 path to reach this
ExyonQ challenge store, and DNS-01 requires the configured hook and an
authorized DNS zone. Production write-token permission remains outside that
test.

```
GET  /api/v1/tls/certificates
POST /api/v1/tls/certificates
POST /api/v1/tls/acme/issue
POST /api/v1/tls/certificates/{id}/renew
POST /api/v1/tls/certificates/{id}/revoke
```

## Access logs: pagination and SSE (ADM-04)

The log API reads only the configured `[logging.file].path` with
`enabled=true`; a client never supplies a filesystem path. It exposes only
fixed access-event fields (`host`, `path`, `status`, `client_ip`, `request_id`,
`outcome`, `protocol`) and never raw log lines, headers, query strings or
tokens. Both entry points use the existing Admin API authentication header;
`GET` requires the `read` scope.

```
GET /api/v1/logs?offset=0&limit=100
GET /api/v1/logs/stream        (Accept: text/event-stream; auth header)
```

- Pagination reads at most the last **2 MiB** of the current file, processes
  bounded 64 KiB lines, returns newest-first, and caps `limit` at **200** and
  `offset` at **10000**. `next_offset` is present when more filtered entries
  remain in the scanned window; `truncated=true` means older history is outside
  the window. Responses contain only the current file: rotated files are not
  replayed by pagination.
- Filtering is based on the token's raw `resources`, not on the admin role:
  `vhost:<domain>` sees only that host; `vhost:*` sees every vhost entry but no
  global entry; `global` sees only global entries; `*` sees both. An admin with
  `vhost:a.test` therefore receives only `a.test` in pagination and SSE, and
  an admin with `global` receives no vhost entries. The role alone never widens
  a resource restriction here.
- SSE event names: ordinary access entries use `event: log`; an entry whose
  real `outcome` is `waf_block` uses `event: waf.blocked` with the same fixed
  data fields (`host`, `path`, `status`, `client_ip`, `request_id`, `outcome`,
  `protocol`). `waf_rate_limited`/`waf_reject` variants keep `event: log` and
  expose their outcome in the data. The WAF block event is therefore the
  access-log SSE stream, not the audit SSE stream or webhooks.
- SSE starts at the current end when no `Last-Event-ID` is supplied. IDs are
  `inode:offset`; a reconnect with an ID from the same file resumes at that
  byte offset. If the file was rotated/truncated/rewritten, or the ID is stale,
  the stream emits `event: gap` with `{"lost":true,...}` and replays the current
  file from its **start**; old unread entries are explicitly signalled as lost
  and are **not** reconstructed. A same-inode copytruncate followed by a fast
  refill is detected with a 64-byte anchor before the previous offset, so it
  does not silently skip the new content in the normal case. **Exact
  limitation:** if a rewrite deliberately preserves those same 64 bytes at the
  previous offset, the anchor cannot distinguish it; an entry inserted before
  the old offset can be missed without a `gap`. This is inherent to the anchor
  and is not promised as recoverable. `: keepalive` comments are sent every
  15 seconds. Closed clients are detected by the bounded body channel even
  without a new log line, releasing the consumer permit promptly.
- SSE revalidates the authenticated token **by opaque token id** before
  delivering new entries and at least every ~200 ms; the token secret is not
  retained. Revoking or expiring it sends `event: auth` with
  `{"reason":"token revoked or expired"}` and terminates the stream, releasing
  its consumer permit within a bounded interval (normally <= 200 ms plus
  scheduling). Entries already written to the network buffer before the
  revocation was confirmed may still be observed; no new entry generated after
  confirmation is delivered. New requests with the revoked/expired token get
  `401`. Legacy credentials are a documented exception: a `token_file`
  replacement is revalidated by a SHA-256 fingerprint of the current file and
  terminates the old stream (the plaintext is never retained); the legacy
  `read_token_file`/`write_token_file` are read once at startup, and the
  `EXYONQ_SERVER_TOKEN`/`EXYONQ_SERVER_READ_TOKEN`/`EXYONQ_SERVER_WRITE_TOKEN`
  environment values are immutable for the process lifetime. Those immutable
  sources can only be retired by restarting ExyonQ without the value; they are
  not hot-revocable.
- Pagination is a bounded read of the current file, not a transactional
  snapshot: entries appended during the read may or may not appear. Sensitive
  client-supplied values in the request path are exposed because the `path`
  field is part of the access event; query strings, `Authorization` and
  `Cookie` are not.
- Memory/backpressure: one stream per consumer with a bounded 16-event channel,
  at most **8** concurrent SSE consumers (503 beyond), and a slow client blocks
  only its own stream task, not the control-API worker or other requests. A
  disconnected client stops its task on the next failed send/keepalive.
- If no file source is configured the endpoints return `503`; they never
  fabricate an empty successful source.
- `Last-Event-ID` is a header, not a query parameter; tokens are never accepted
  in the URL.

## Process metrics (ADM-04)

```
GET /api/v1/metrics
```

Returns the **real** Prometheus/OpenMetrics text produced by the metrics
module and the registered core/module appenders. The endpoint is local Admin
API only, requires the `admin` scope and an explicit global grant (`*` or
`global`); a vhost-scoped admin/viewer receives `403`, because these counters
are process-global and cannot be safely attributed to one vhost. `vhost:*`
does not qualify.

- The source is the compiled/installed metrics module with
  `[modules.metrics] enabled=true`; the Admin API does not scrape a
  client-supplied URL.
- If the module is not enabled or no `exyonq_http_requests_total` appender is
  registered, the endpoint returns `503` rather than fabricated zeros.
- One data-plane HTTP request increments `exyonq_http_requests_total` and
  exactly one status-class counter once. The Admin API metrics scrape itself is
  a control-plane request and is not counted by the data-plane metrics module.
  There is no per-request doubling or redirect/health-check addition in the
  tested proxy path.
- Response is capped at **1 MiB** and `Cache-Control: no-store`. The
  exposition includes real process counters such as
  `exyonq_http_requests_total`, `exyonq_http_responses_2xx/4xx/5xx_total`,
  latency histograms, labeled route/status series and the registered
  proxy/FastCGI/WAF/TLS/FPC appenders. No request bodies, headers or tokens
  are included.
- `[modules.metrics]` remains the data-plane `/metrics` configuration; the
  Admin API is an additional authenticated view of the same process, not a
  second metrics implementation.

## Upstream member administration (ADM-04)

```
GET   /api/v1/upstreams
GET   /api/v1/upstreams/{name}
PATCH /api/v1/upstreams/{name}/members/{endpoint_id}
```

Lists the real proxy member table and hot-applies `enabled`/`weight` through
the existing proxy runtime. Requires `admin` scope. A global grant (`*`/
`global`) sees every upstream. A vhost-scoped admin sees and mutates an
upstream only when **every vhost referencing that upstream** is allowed by its
resources; a shared upstream referenced by an unallowed vhost is denied (403),
so a limited operator cannot affect another vhost's traffic. Unknown members
are 404; an empty/invalid patch or weight outside the bounded range is 400.
Disabling the only member makes real requests fail (5xx) until re-enabled; no
success is invented.

## Audit events and webhooks (ADM-08)

```
GET    /api/v2/events/stream        (SSE; Last-Event-ID = audit seq)
GET    /api/v2/webhooks
POST   /api/v2/webhooks             {"name":"audit","url":"https://..."}
GET    /api/v2/webhooks/{id}/deliveries
POST   /api/v2/webhooks/{id}/deliveries/{delivery_id}/retry
DELETE /api/v2/webhooks/{id}
```

### Event families and real producers

SSE `event:` is the roadmap family; the JSON data keeps the real `action` and
adds `event`. Webhooks send the same `event` in the body and in
`X-ExyonQ-Event`. Unknown audit actions remain `audit`.

| Event | Real producer | Transport | Evidence |
|---|---|---|---|
| `config.changed` | `config.reload`, `config.apply`, `config.rollback`, `vhost.create/patch/delete`, `upstream.member_set`, certificate import, webhook create/delete/retry | SSE + webhook | `ADM08_EVENTS_E2E` (`vhost.patch`), `ADM08_ROADMAP_EVENTS_E2E` (`config.apply`) |
| `health.changed` | health-gate result in `run_config_job` (real `health_gate` outcome, not a synthetic entry) | SSE + webhook | `ADM08_ROADMAP_EVENTS_E2E` |
| `cert.expiring` | startup/hourly active-certificate inventory scan and import/activation when `not_after` is within 30 days | SSE + webhook | `ADM08_CERT_EXPIRING_E2E` |
| `backup.finished` | completed `backup.create` and `backup.restore` job audit | SSE + webhook | `ADM08_ROADMAP_EVENTS_E2E` (`backup.create`) |
| `job.*` | `job.finished` for config apply/rollback/backup restore; `job.cancel` as `job.cancelled` | SSE + webhook | `ADM08_ROADMAP_EVENTS_E2E`; cancel path in `ADM05` job evidence |
| `waf.blocked` | data-plane access log `outcome=waf_block`, emitted as `event: waf.blocked` (variants `waf_rate_limited`/`waf_reject` stay `event: log` with their outcome) | **access-log SSE only** (`/api/v1/logs/stream`); not audit SSE/webhook | `ADM08_WAF_SSE_E2E` 7/7: real blocked requests, real fields, vhost isolation and no token/query leakage; audit stream intentionally does not carry per-request WAF traffic |

`health.changed` is a health-gate observation attached to a real config job;
there is no independent continuous upstream-health monitor in W1. `cert.expiring`
deduplication is per process; a restart may emit again for a still-expiring
certificate. `waf.blocked` is deliberately not mapped to webhooks to avoid
per-request audit amplification; this is the defined contract, not a silent gap.

### Event stream

Authenticated admin stream over the real hash-chained audit log. It exposes
only `seq`, `ts_unix`, `actor`, `role`, `action`, `resource`, `result`, `event`;
never `diff`, hashes, request bodies, headers or secrets. A global grant sees
all; a vhost admin sees only `vhost:` resources it owns. `Last-Event-ID` is an
audit `seq`; a retained value replays current-file events after it, a
stale/rotated value emits `gap`. It shares the 8-consumer SSE ceiling and token
revalidation policy.

### Webhook subscription, HTTPS and SSRF

- Admin+global only, at most 32 subscriptions. The secret is returned once,
  stored `0600` with the queue, never listed or logged.
- HTTPS is the default and uses the system native root store with chain and
  hostname verification. No bypass and no silent HTTP fallback. `ca_pem` may be
  supplied per subscription for a lab/private CA; stored `0600`, never returned
  and not written to the process trust store. HTTP requires explicit
  `allow_http: true` (authorized lab/private networks); a non-HTTP scheme or
  HTTPS with `allow_http` is rejected.
- SSRF: the destination is resolved on **every** attempt; every resolved
  address is checked. Private/loopback/link-local/unspecified require explicit
  `allow_private: true`. Cloud metadata addresses (`169.254.169.254`,
  `169.254.170.2`, `100.100.100.200`) are denied **even with**
  `allow_private: true`. The connection uses the validated address; TLS keeps
  the original hostname. Redirects are not followed (3xx permanent).
  Connect/TLS/response timeouts are 3/5/5 s; up to 32 deliveries run
  concurrently, so a slow destination does not block others.
- Delivery POST headers: `X-ExyonQ-Signature: sha256=<HMAC-SHA-256(secret,
  exact sent bytes)>`, `X-ExyonQ-Event: <event>`, `X-ExyonQ-Delivery: <id>`.
  The authenticated body contains `delivery_id`, `event_id`, `seq`, `event`,
  `action`, `resource`, `result` and public audit fields. The receiver must
  verify the HMAC over the received bytes first, then deduplicate using the
  `delivery_id` **inside the authenticated body**; `X-ExyonQ-Delivery` must
  equal that body field and is not itself signed.

### Durable admission and at-least-once semantics

- **Durable admission** happens only when: the audit event is observed, its
  fixed public payload is written to the pending delivery queue, the store file
  is written, `fsync`ed, atomically renamed and the directory is `fsync`ed, and
  the subscription cursor is persisted. Both queue and cursor live in
  `control-api-webhooks.json` (`0600`).
- If the queue cannot admit an event (limit 4096 deliveries / 8 MiB, or store
  write failure), the cursor is **not** advanced and the event is not reported
  as delivered. It remains in the audit log while retained. If rotation removes
  it before there is room, the detected sequence gap increments `dropped` and
  the event is explicitly not delivered. Deleting a subscription or racing a
  crash after audit append can also lose an unadmitted event; `dropped` and the
  audit log are the evidence, never a success claim.
- **At-least-once applies to admitted deliveries.** A pending delivery is
  retried across restarts. A crash after receipt and before acknowledgement may
  duplicate a POST; the stable `webhook_id:seq` id lets the receiver deduplicate.
  There is no exactly-once promise, and a duplicate is not a failed delivery.
- **Attempts/backoff**: up to 8 attempts; exponential backoff capped at 300 s.
  5xx, timeout, DNS, connection failures, HTTP 408 and HTTP 429 retry. For
  408/429 an integer `Retry-After` in seconds is honored up to 3600 s. A
  numeric value above 3600 (for example 7200) is **capped at 3600**, so the
  retry may happen **earlier than the peer requested**; this was measured as
  `next_unix - now ≈ 3599 s` for `Retry-After: 7200`. HTTP-date values are not
  parsed and fall back to normal backoff. TLS verification errors, 3xx and
  other 4xx are permanent.
- **Failed deliveries** retain their body, attempts, last error and stable id
  (`failed: true` in `GET .../deliveries`). A failed/exhausted delivery is
  **not** delivered until an admin requeues it with
  `POST .../deliveries/{delivery_id}/retry`; requeue keeps the same delivery id,
  resets attempts/backoff and is audited as `webhook.delivery.retry`. Failed
  data is not auto-purged; it counts toward the queue bound until requeued,
  successful, or the subscription is deleted.
- **Limits**: local per-process queue, 4096 deliveries / 8 MiB, 32
  subscriptions, 32 concurrent attempts. No broker or cross-node handoff.
  Audit retention (default 8 MiB × 5 segments) bounds how far a stopped process
  can recover; retention/queue-size overrides exist for lab tests
  (`EXYONQ_AUDIT_MAX_BYTES`, `EXYONQ_AUDIT_KEEP`, `EXYONQ_WEBHOOK_QUEUE_MAX`).
  The write/fsync/rename ordering is implemented and exercised by process
  restart/duplicate tests; physical power-loss durability beyond the OS/disk
  cache contract was not tested.

## Cache purge (ADM-04)

```
POST /api/v1/cache/purge
{"url":"http://a.test/path?x=1"}
```

Purges one exact cached URL identity through the real FPC/backend response
cache. The host and path are resolved by the kernel to the same route/site
identity used by serving; the client never supplies a site id or a filesystem
path. The operation requires `write` scope and a matching `vhost:<host>`
resource (or `*`); a `global`-only grant does not grant a vhost, and a viewer is
rejected. A limited identity can only purge its own vhost.

- Scope: scheme + normalized host + path + query. The query is included only
  when the route's `[full_page_cache.key].query` allows it; otherwise the API
  returns `400` rather than claiming a variant was purged. Different queries
  are different entries and are not swept together.
- Invalid URLs (missing absolute http(s), userinfo, port, fragment, control
  characters) are rejected with `400`; a URL that does not match a configured
  cached route is rejected with `400`.
- Cache not configured/disabled returns `503`, never an empty success. Purging
  an entry that is already absent returns `200` with `not_found=true`,
  `purged_entries=0` and does not emit failure noise.
- The purge removes entries present when it executes; it is not a barrier
  against an in-flight request. A response already in flight can fill the cache
  after the purge and be served by a later request. This is the tested
  guarantee; there is no generation-wide cancellation of in-flight fills.
- A successful purge is audited with counts/operation, not the query string.

## Configuration backups (ADM-04)

Backups are **admin-only and require an explicit global grant** (`resources` containing `*` or `global`; `vhost:*` is only all vhosts and does not grant global configuration); an admin token restricted to one vhost is rejected with `403`, because a backup contains the whole configuration. They capture the canonical configuration TOML,
the managed effective configuration TOML, revision/generation metadata and the
ExyonQ version. They deliberately exclude the token store, HMAC key, bootstrap
tokens, TLS private keys, ACME account credentials, audit records, certificates
on disk and caches. A backup can therefore be restored without reviving a
credential; private key material remains the operator's responsibility.

```
GET    /api/v1/backups
POST   /api/v1/backups
GET    /api/v1/backups/{id}
POST   /api/v1/backups/{id}/verify
POST   /api/v1/backups/{id}/restore     (If-Match required)
DELETE /api/v1/backups/{id}
```

- The JSON document is stored under `<state>/backups/` with directory `0700`
  and file `0600`; IDs are validated as `[A-Za-z0-9_-]{1,64}` and cannot contain
  path separators.
- `verify` checks the document format, both SHA-256 digests and that both
  embedded configurations parse as the product IR. A corrupt, truncated,
  hash-mismatched or malicious document is rejected with `400`; restore does
  not start a transaction in that case.
- `restore` returns `202 + job_id` and replays only the managed effective
  configuration through the ADM-05 journal/lock/reload/health path; it requires
  `If-Match`. The canonical operator file is not rewritten; the restored
  revision is a new revision. A reload or health failure makes the job
  `failed`, rolls back and leaves the prior configuration serving. The job is
  visible at `/api/v2/jobs/{job_id}` with `kind=backup.restore`.
- Restore persists across a later reload and a stop/start: startup recovery
  keeps the managed effective config while the canonical base fingerprint is
  unchanged. If the operator changes the canonical file, the base wins and
  the managed state is rebased, as documented in the FIX-07 contract.
- `delete` removes only the backup document; it never changes live config.
- Integrity is **not authenticity**: `verify` recomputes SHA-256 against the
  hashes stored in the same document. It detects accidental corruption and
  naive edits, but an actor who can write the backup directory can change the
  content, recompute the hash and pass `verify`. The 0600/0700 storage and
  admin/global RBAC are the boundary; if the contract requires authenticity,
  the minimum addition is an HMAC-SHA-256 signature over the document with a
  separate 32-byte backup key stored outside the backup directory, including
  key rotation and key backup/restore procedures.
- Backup JSON can contain whatever the configuration TOML contains (for
  example upstream credentials if the operator placed them inline). Treat the
  backup directory as a secret-bearing operator artifact: no token store or
  private key is included, but configuration values are.

## Apply, rollback, jobs and health gate (ADM-05)

`POST /api/v1/config/apply` and `POST /api/v1/config/rollback` are admin-only and
require a strong match against `GET /api/v1/config/revision`
(`"rev-<current>"`). RFC 9110 strong comparison applies: a valid list is
accepted when any **strong** member matches, and weak members do not invalidate
that matching strong member. A weak-only list, a stale/non-matching list or a
missing header is `412`; a malformed value or `*` mixed with entity-tags is
`400`. `If-Match: *` satisfies the HTTP condition because the target exists,
but this write policy additionally requires an explicit revision, so it is
`428 Precondition Required` (never a false `412`). `/api/v1/config` itself
carries a SHA-256 strong ETag of the exact permission-filtered body; it is not
accepted as a write precondition because different tokens can receive different
representations at the same revision. Conditional GET via `If-None-Match` is
not implemented; a GET always returns the representation. The body is
`{"config": "<full TOML>", "health_gate": true, "health_gate_timeout_ms": 5000}`
(rollback takes `revision` instead of `config`; it defaults to the previous
revision). The candidate is parsed and validated with the IR before `202`.

Both return `202 {"job_id", "state", "status_url", "cancel_url"}`. Poll
`GET /api/v2/jobs/{id}` and cancel with `POST /api/v2/jobs/{id}/cancel`.
States are `pending`, `running`, `succeeded`, `failed`, `cancelled`; a
finished job cannot be cancelled (`409`). A second configuration job while one
is pending/running is `409`. At most 64 job records are retained; terminal
records are pruned oldest-first and are persisted in
`control-api-jobs.json` (owner-only). On restart a pending/running job is reconciled against durable state: if the
committed revision is exactly `base_revision + 1` and the effective config
fingerprint matches the candidate, it is reported `succeeded` (the effect was
already committed even if the job file was not updated); otherwise it is
`failed` with “candidate was not committed” or an explicit “outcome not
determined” message. It is never silently resumed or re-applied.

The transaction order is: validate -> acquire in-process and cross-process
locks -> read committed state -> journal + last-good backup -> write effective
file -> runtime reload -> cancellation check -> health gate -> snapshot ->
atomic commit. The commit point is the atomic replace of the state document
after a successful reload/health; before it a crash or cancellation rolls back
from the journal backup. If rollback itself fails, the API returns the real
state/reload error and never claims recovery.

The health gate (enabled by default for apply/rollback, timeout
`100..=60000 ms`, default 5000) requires the live snapshot to be ready, not
draining, not reloading, and to match both the reload generation and config
fingerprint. It validates the ExyonQ process and the published configuration,
**not** the availability of every upstream or application behind it. On failure the candidate is rolled back and the job fails with
`health gate failed`; if rollback fails the job reports that too. Setting
`"health_gate": false` skips the check explicitly. Rollback uses owner-only
snapshots retained for the last 20 committed revisions; a missing/invalid
snapshot is rejected before enqueue.

## Contract and client (ADM-07)

- The runtime document is served at `GET /api/v1/openapi.json` (OpenAPI 3.1.1);
  `docs/control-api/openapi-v2.json` is generated by the real binary and
  `scripts/gates/control-api-openapi-drift.py` fails on semantic drift. The
  document is built by `crates/exyonq-control-api/src/openapi.rs` from the
  implemented operation table and declares **43 paths / 74 operations** (51 JSON/v1-v2 operations plus 23 HEAD mirrors) with
  path/query/header parameters, request bodies, success/error responses,
  `If-Match` requirements, SSE content types and model schemas. v1 paths remain
  compatible; v2 adds tokens, audit, jobs, webhooks and audit events. The
  artifact is never hand-edited: `--update` regenerates it from a running
  binary. The gate compares the complete semantic JSON, reports method/path
  differences explicitly, and `--selftest` proves it rejects missing/extra
  methods, changed parameters/responses and changed schemas and a dangling `$ref` in a temporary
  copy. CI runs `--selftest`; the worktree is dirty, so the gate never relies on
  a global `git diff`.
- `crates/exyonq-control-api-client` retains the generated v1 transport and
  adds `v2::AdminClient`, a complete typed client for all **74 operations** (51 business + 23 `HEAD` mirrors).
  The production wire layer is **generated from the committed OpenAPI artifact**
  with `openapi-to-rust 0.12.1` into `src/generated_v2/` (74 operation methods,
  23 `HEAD`, 51 business; generated request/response models). The small
  deterministic adapter in `scripts/control-api/patches/v2-client-transport.py`
  adds a caller-supplied transport hook, exposes the NDJSON audit-export body
  and preserves optional `If-Match` on patch/delete; it is applied on every
  generation, not edited by hand. `src/v2.rs` is the transport/ergonomics
  facade: Unix socket and loopback TCP, `X-ExyonQ-Server-Token` header only,
  bounded generated responses, exact `If-Match`/`ETag` strings (quotes
  preserved), per-call response-header capture, distinct
  transport/timeout/401/403/404/409/412/server errors, no automatic write retry,
  202 job envelopes and `wait_job`, incremental bounded SSE parsing over the
  generated byte stream for `/api/v1/logs/stream` (`log`/`waf.blocked`/`gap`/`auth`)
  and `/api/v2/events/stream` (audit events, `gap`/`auth`), and explicit
  `Last-Event-ID` reconnect. A contract test compares `CLIENT_OPERATIONS` with
  the OpenAPI method/path set (74/74; HEAD uses `AdminClient::head`) so coverage cannot silently shrink.
- Generation is reproducible and verified without requiring the generator in
  CI: `python3 scripts/control-api/generate-v2-client.py --update` regenerates
  the client and manifest; `--check` regenerates into a temporary directory and
  compares. `scripts/gates/control-api-generated-client-drift.py` checks the
  OpenAPI hash, generator config/adapter hashes, generated file hashes and the
  74/23/51 inventory; its `--selftest` proves detection of an added
  method/route, a changed field type and an out-of-band generated edit on a
  temporary copy. CI runs the gate with `--selftest`.
- `exyonqctl admin ...` is the typed-client CLI (`health`, `version`,
  `capabilities`, `openapi`, `config`, `vhosts`, `jobs`, `backups`, `tokens`,
  `audit`, `logs`, `metrics`, `stream`, `upstreams`, `cache`, `webhooks`,
  `certificates`, `reload`, `drain`, `shutdown`). Existing legacy commands
  (`status`, `reload`, `drain`, `shutdown`, `purge`, `server`, `cache`, `config`,
  ...) keep their kernel-control-socket/offline behaviour; the new `admin`
  group is additive. JSON output distinguishes accepted jobs (`accepted=true`,
  `terminal=false`) from terminal jobs; `jobs wait`/`--wait` exit nonzero for
  failed, cancelled or timed-out jobs. Exit codes for admin commands: 4=401,
  5=403, 6=404, 7=409, 8=412, 9=transport/timeout, 10=other 4xx, 11=5xx.
  One-time token/webhook secrets are printed only on the explicit stdout of
  create/rotate; they are absent from logs, audit, errors and `Debug`.
- Canonical matrix: [`ADM-07-COVERAGE.md`](ADM-07-COVERAGE.md), regenerated by
  `scripts/control-api/openapi-coverage-matrix.py`, which fails unless the
  matrix matches the OpenAPI method/path set.
- Evidence: `scripts/e2e/adm07-client-ctl-e2e.py` (78 checks: real UDS/TCP
  server/client/CLI parity, RBAC isolation, create/patch/delete, 409/412,
  202 + succeeded/cancelled jobs, log SSE with real rotation gap, audit SSE
  replay/auth revocation, timeout/no-duplicate, closed-loopback transport
  error, reload/drain/shutdown) and `ADM07_CLIENT_CTL_E2E=PASS`, now executed
  through the generated v2 operations and models. `tests/contract_fields.rs`
  adds schema-derived round-trip checks for 27 response models and 13 request
  models. The generated source inventory, `$ref` integrity and
  generated-client drift are separate gates; the server API was not changed to
  fit the generator. **Linux validation (2026-12-19):** the same content tree
  (`7b527382…`, 4,516 files) and generator output passed on Oracle ARM64 and
  Netcup AMD64: `ADM07_CLIENT_CTL_E2E` 78/78, `ADM12_GENERATED_CLIENT_E2E`
  17/17, `ADM12_RESILIENCE_E2E` 19/19, `ADMIN_API_V2_E2E` 105/105 as non-root
  (Netcup root 101+4 SKIP), Static 8/8, Proxy 12/12, FastCGI/PHP-FPM 4/4 and
  operations 5/5 on both hosts. See `report/adm12-linux-20261219.md` (local
  evidence).

## eq-agent: local base, outbound mTLS transport and internal-CA enrollment (W2-01..W2-05, 2026-12-19/20)

W2-01 adds `cli/eq-agent` (`eq-agent`): a local read-only base that connects to
this Admin API only through a Unix socket, using the existing typed
`AdminClient` (no parallel transport). It reads `health`, `version` and
`capabilities`, validates a `0600` token file, enforces request/connect
timeouts, maps 401/403/transport/timeout/5xx distinctly and offers `status`,
`capabilities` and a reconnecting `watch` loop with capped backoff and token
rotation. W2-02 adds an optional outbound HTTPS/HTTP/2 mutual-TLS transport
(`remote`, `remote-watch`) configured with an explicit CA bundle, client
certificate and `0600` private key; verification and ALPN `h2` are mandatory,
plaintext HTTP and insecure key modes are rejected, and the local Admin token
is never read or sent remotely. W2-03 adds local identity
management: `identity init` generates a local private key and CSR, and
`identity install` validates a CA-signed client certificate (CA chain/validity,
clientAuth, key match) and installs it atomically while preserving a previous
valid certificate on failure; `--remote-identity-dir` feeds it to the existing
transport. W2-04 adds a distinct client-identity CA (`--remote-client-ca-file`, never
used to trust the server; `--remote-ca-file` remains server-only) and safe
in-process reload: `remote-watch` validates changed certificate/key/client-CA
candidates with the shared identity profile before adopting them, reports
`identity_reloaded`/`identity_rejected`/`identity_reload_failed` with active
and previous fingerprints and connection states, keeps the active identity on
invalid candidates, fails closed on a structurally valid but server-rejected
replacement, and lets in-flight requests finish within their timeout. A real
lab CRL rejects new connections with revoked certificates while an established
active HTTP/1.1 TLS request completed; this is not a claim of instant
revocation of live sessions. W2-05 adds a separate reusable component, `cli/eq-agent-ca` (`eq-agent-ca`),
not an EQpanel backend or UI: it manages an internal control-plane agent CA
(with a distinct TLS CA/service certificate), one-time enrollment tokens
(32-byte random secret, only its SHA-256 stored, TTL 1..600 s, bound to
context, host fingerprint, agent id and optionally an exact CSR digest) and
an HTTPS enrollment endpoint (`POST /v1/agent/enroll`) that validates a
signed CSR, atomically claims the token with `create_new` and persists the
issued certificate before responding. `eq-agent enroll` uses its existing
local key/CSR, validates the enrollment server against an explicit CA,
verifies/installs the issued certificate and public CA anchors without
sending the private key, and reports `enrollment_unknown` without automatic
retry when a response is lost; `eq-agent-ca enrollment show` recovers the
public certificate. A separate loopback mTLS listener on the component
(`GET /v1/control/ping`, verified client certificate required) is used to
verify the post-enrollment HTTP/2 + mTLS path. The owner decision D-5 is
applied here: internal CA managed by EQpanel by default, external CA a future
option; it identifies control-plane components and does not replace ACME or
public TLS, and authorizes no production keys. The agent itself still opens
no listener; the `eq-agent-ca` component binds only loopback addresses and
has management CLI/local library only. W2-06 adds effective local revocation:
`eq-agent-ca revoke` identifies an issued enrollment by enrollment id, token
id, certificate SHA-256 or certificate file, persists a `0600` revocation
record under a `0700` directory (idempotent repeats preserve the original
timestamp; unknown/unissued identifiers return `enrollment_not_found`) and
appends public-only audit entries to a `0600` log. Every control request is
authorized against the current state: the leaf certificate SHA-256 must match
an issued enrollment and its CN/SAN must match the agent id; revoked identities
receive HTTP 403 `identity_revoked`, CA-signed certificates without a matching
issued enrollment receive 403 `identity_not_enrolled`, and missing, corrupt or
unreadable state fails closed with 503 `authorization_state_unavailable`. The
decision runs in HTTP authorization **after** the standard TLS handshake; no
CRL/OCSP is generated or served, an already authorized in-flight request may
complete, and new requests on new or reused HTTP/2 connections are denied.
Renovation, CRL/OCSP serving, key rotation and a network management
API/EQpanel integration remain pending. See [`EQ-AGENT-W2.md`](EQ-AGENT-W2.md);
**W2 is not complete**, AGT-02/AGT-03 are partial, ADM-12 remains partial and
D-6 remains open.

## Build matrix and mixed quiche + OpenSSL (ADM-09)

The runtime capability report is derived from the actual build features and the
effective config; it is not a static table. Verified builds:

- default `http3-provider-s2n` + `tls-openssl`: `s2n=true`, `quiche=false`,
  `quinn_legacy=false`;
- quinn legacy (`--no-default-features --features
  http3-provider-quinn-legacy,tls-openssl`): `quinn_legacy=true`, `s2n=false`;
- quiche-only (`--no-default-features --features http3-provider-quiche`):
  `quiche=true`, `s2n=false`;
- combined default + quiche (`--features http3-provider-quiche`): s2n and
  quiche in the same executable, built with a **static** OpenSSL;
- mixed quiche + OpenSSL (`--no-default-features --features
  http3-provider-quiche,tls-openssl`): builds with a **static** OpenSSL:

```bash
OPENSSL_STATIC=1 OPENSSL_DIR="$(brew --prefix openssl@3)" \
  cargo build -p exyonq --locked --no-default-features \
  --features http3-provider-quiche,tls-openssl
```

For the combined default+quiche binary use the same environment with
`--features http3-provider-quiche`. On Linux use the packaged static libs, for
example `OPENSSL_STATIC=1 OPENSSL_LIB_DIR=/usr/lib/x86_64-linux-gnu
OPENSSL_INCLUDE_DIR=/usr/include`. The mixed build combines quiche's pinned
BoringSSL archive with OpenSSL for the rustls provider; a **dynamic** OpenSSL
mixed link is not supported because the linker resolves the transitive
`openssl-sys` dynamic libraries before the Rust rlibs that reference them
(macOS arm64 reproduced `EC_GROUP_free`/`OPENSSL_init_ssl` unresolved). The
static recipe is the supported, tested path; it does not weaken link checks or
add a silent fallback.

Real evidence for the combined/mixed build: Linux amd64 and Linux arm64 Admin
E2E `checks=50 failed=0`; the directed TLS #132 suite passes 128/128 on macOS
arm64, Netcup amd64 and Oracle arm64 with the same combined executable per
host (TCP and s2n HTTP/3: X25519MLKEM768, SecP256r1MLKEM768,
SecP384r1MLKEM1024, secp521r1; quiche HTTP/3: X25519MLKEM768 and secp521r1;
off/prefer/require, HRR, reload and resumption). HTTP/3 lifecycle/security E2E
on Linux amd64 `H3_REAL_E2E` with Docker `ymuski/curl-http3` (GET/HEAD/POST,
concurrency, header limits). HTTP/3 client certificates remain rejected by the
config contract on every provider.

## systemd (ADM-11)

The unit already has `StateDirectory=exyonq`, `RuntimeDirectory=%p`,
`ReadWritePaths=/var/lib/exyonq /var/log/exyonq /run/%p`, `User/Group=exyonq`,
`NoNewPrivileges`, `ProtectSystem=strict`, `PrivateTmp`, and now
`UMask=0077`. Memory/Tasks ceilings are intentionally **not** imposed by the
example unit; operators set them with `systemctl edit` for their deployment.
Socket activation is **not implemented**; the unit does not claim it. A tmpfiles snippet is not required because
`StateDirectory`/`RuntimeDirectory` create the paths.

## Verification

`python3 scripts/e2e/adm-admin-api-v2-e2e.py target/debug/exyonq` starts the real
binary with isolated UDS and TCP loopback configurations and checks 105
observable behaviours on a non-root host: no-token rejection, live exception, bootstrap/token
permissions, role/resource authorization, object-level 404, token
create/list/rotate/revoke without secret leakage, audit and NDJSON export,
If-Match strong/list/weak/`412`/`428`/`400`, config validate, reload/drain,
resource-filtered `/config`,
global-stats denial, explicit `enabled=false` with each legacy env, legacy
operator-only mapping, default-off, public-bind rejection, apply/rollback jobs,
job status/cancel/409, cancellation before commit and cancel/commit race,
SIGKILL before/after commit, health-gate timeout and rollback failure, and a real EACCES failure on non-root hosts. `cargo test -p exyonq-control-api` covers token/audit units.
