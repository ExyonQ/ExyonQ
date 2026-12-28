# 097 — Native WAF custom-rule phase scope (FIX-04/FIX-05)

Status: **IMPLEMENTED (0.9.4 / W0)**. Fixes BUG-04 (dead `connection`/`response_*`
custom rules) and BUG-05 (country-target rules in response phases never matched).

## Decision

Native custom rules (`[[waf.ruleset.rule]]`) are evaluated in:

- `connection` — at TCP connection admission, before TLS and before any request
  is parsed;
- `request_headers`, `request_body_chunk`, `request_body_complete`;
- `response_headers` — with the real response status and headers, before the
  response is committed;
- `response_body_chunk` — with the real response body window, before the
  response body is committed when the host buffers it (small `Content-Length`
  responses) and as an abort-on-block streaming inspection otherwise.

Phase/target compatibility is validated at config load. A combination that
cannot be enforced is rejected fail-closed instead of being accepted as dead
configuration or silently degraded:

| Phase | Available targets |
| --- | --- |
| `connection` | `client_ip`, `country` (peer address + its GeoIP record only) |
| `request_headers` | `path`, `query`, `country`, `client_ip`, `header:<name>` |
| `request_body_chunk` / `request_body_complete` | the above + `body` |
| `response_headers` | `path`, `query`, `country`, `client_ip`, `header:<name>`, `status`, `response_header:<name>` |
| `response_body_chunk` | the above + `response_body` |

`status` matches the decimal status code. `response_header:<name>` matches a
response header (case-insensitive name); `header:<name>` keeps matching the
**request** header in every phase. `response_body` matches the inspected
response body window.

## Enforcement semantics

- **`connection`**: evaluated on the Tokio accept path (HTTP/1.1 and HTTP/2 over
  TCP) and on the kernel accept paths (accept pool / epoll / sync accept) after
  the PROXY protocol peer is resolved. A `block` in block mode **drops the TCP
  connection**; there is no HTTP response to send because no request exists. A
  `connection` rule cannot be combined with request/response phases, and only
  `client_ip`/`country` targets are accepted (no path/header/body exists yet).
- **`response_headers`**: the host inspects status and headers before writing
  them; a block becomes a `403` on every dispatch path (static, proxy, FastCGI,
  HTTP/3).
- **`response_body_chunk`**: a response with a known `Content-Length` inside
  `waf.max_inspection_body_bytes` is buffered, inspected and can be blocked with
  a `403` before commit. A larger/unknown-length body is inspected while it
  streams; a block aborts the response body (connection error) because the
  headers are already committed. Config rejects targets that cannot exist in a
  phase (for example `response_body` in `response_headers`) with a clear error.
  The documented `on_inspection_limit` policy still applies to the inspected
  window.

## FIX-05: GeoIP context in response phases

The host resolves the offline-MMDB record **once per request**, at the first
request-phase inspection, and stores `country` + `continent` in the per-request
`WafTransactionState`. Response phases read that context; they never re-query
GeoIP and never borrow another request's context (the state is per request, not
per connection).

- A response-phase `country` rule matches the carried country exactly as a
  request-phase rule does.
- `country` in `connection` or a response phase requires `[geoip] enabled = true`
  with a database; config load rejects it otherwise.
- If the configured database has **no record** for the address (or the host
  could not resolve context), the country match cannot run. That is never a
  silent allow: the decision records one explicit evidence hit
  `EXY-GEOIP-CONTEXT-001` with action `Log` per request, visible in the WAF
  log/metrics/audit path (log mode, never blocking on missing data).

## Config errors

```text
waf rule `x`: target `response_body` cannot be enforced in phase `response_headers`:
the response body is not available before the headers/response are committed

waf rule `x`: phase `connection` supports only `client_ip` and `country` targets;
`path` has no value at connection admission

waf rule `x`: phase `connection` cannot be combined with request or response phases;
connection admission has no request to inspect

waf rule `x`: target `country` in a response phase requires `[geoip] enabled = true`
with a database; without GeoIP the response phase has no country context
```

CRS `rules_file` rules keep their own phase support; this decision scopes the
native custom-rule surface only.

## Evidence

- Unit/config regressions in `config/ir/src/waf.rs`:
  `waf_custom_response_phases_are_accepted`,
  `waf_custom_connection_phase_is_accepted_for_connection_targets`,
  `waf_custom_connection_phase_with_request_target_is_rejected`,
  `waf_custom_connection_phase_cannot_be_combined_with_request_phases`,
  `waf_custom_response_body_target_in_headers_phase_is_rejected`,
  `waf_custom_request_body_target_only_in_body_phases`,
  `waf_custom_country_response_phase_requires_geoip`,
  `waf_custom_status_target_in_request_phase_is_rejected`.
- Engine unit tests (`crates/exyonq-waf/src/engine.rs`):
  `response_phases_match_status_headers_and_body`,
  `response_phase_country_uses_carried_context`,
  `connection_phase_rules_use_peer_and_country`,
  `snapshot_reports_connection_and_response_native_rules`;
  compile guard tests in `crates/exyonq-waf/src/compile.rs`
  (`f04_phase_target_combinations_fail_closed`,
  `f04_response_and_connection_targets_compile`).
- Real E2E `scripts/e2e/fix03-fix04-fix05-waf-config-e2e.py` runs the built
  `exyonqctl config test` and the built server: accepted/real response rule
  enforcement, accepted connection rule enforcement, rejected unenforceable
  combinations (response body in headers phase, HTTP-only target in connection
  phase, country without GeoIP), and the FIX-03 literal-vs-regex behaviour.
  `scripts/e2e/fix02-waf-allow-exemption-e2e.py` covers response-phase country
  match/miss/absent context on static, proxy and FastCGI paths.

## Limits

- HTTP/3 connections (QUIC) enforce `connection`-phase rules at
  `CoreHttp3Lifecycle::try_enter_connection_for`, called by every provider
  after QUIC accept/TLS handshake and before any stream dispatch. This is
  **post-accept/pre-dispatch, not pre-handshake**: a WAF block, exhausted
  global `max_connections`, per-client throttle or draining lifecycle rejects
  the connection and the provider closes it without serving a request. HTTP/3
  **requests** also run the header/body/response gates (including the
  response-phase gate in `serve_http3_request`); the stream permit covers
  handler execution and response materialization, not the post-dispatch QUIC
  write.
- Kernel accept paths are compiled and unit-tested but the connection-phase
  admission on them was not exercised by the E2E matrix (macOS arm64 + Linux
  hosts run the Tokio path); mark it as code-verified, runtime NOT EXECUTED.
- `response_body_chunk` on a streamed body enforces by aborting the response,
  not with a `403`; the status cannot be changed once headers are committed.
  Config rejects the combinations that can never be enforced, but the
  buffered-vs-streamed choice is a runtime property of each response.
- CRS response-phase rules and native response-phase rules share the same host
  gate; the CRS anomaly-score behavior is unchanged.
