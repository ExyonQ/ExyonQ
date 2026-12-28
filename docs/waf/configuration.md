# WAF configuration

Authority: `config/ir/src/waf.rs` (validated at parse; fingerprints with `AppConfig`).

```text
WAF_INVALID_CONFIG_BEHAVIOR = FAIL_CLOSED
WAF_CONFIG_CHANGE_FINGERPRINTS = YES
IDENTICAL_WAF_CONFIG_RELOAD_NO_OP = YES
```

Malformed WAF IR fails config load. Failed WAF compile at serve/reload **prepare**
aborts startup/reload; the previous generation remains active.

## `[waf]` root

| Field | Type | Default | Allowed | Runtime effect |
| --- | --- | --- | --- | --- |
| `enabled` | bool | `true` | bool | `false` forces detectors off / no-op compile path |
| `mode` | string | `"block"` | `monitor` \| `block` \| `disabled` | Signature enforcement mode (see PRODUCT.md) |
| `engine` | string | `"native"` | `native` only | Other values rejected |
| `max_inspection_body_bytes` | u64 | `67108864` | `>= 1` | Body inspection budget (aligned with the proxy body limit) |
| `on_inspection_limit` | string | `"block"` | `allow_uninspected` \| `block` \| `log_and_allow` | Behavior when budget exhausted |
| `fail_policy` | string | `"closed_for_invalid_rules"` | `closed_for_invalid_rules` \| `best_effort` | Closed rejects malformed rules; scope gaps are reported and never fatal; best-effort keeps valid rules after a malformed line and reports `CompileStats` |

**OWASP CRS 4.25 loads under the default `closed_for_invalid_rules`.** The
parser covers the constructs the pinned ruleset (`aabf675f`) uses: the
operators `@detectSQLi`, `@detectXSS`, `@pmFromFile`, `@unconditionalMatch`
and `@eq` on `&TX:`; the transforms `utf8toUnicode`, `normalizePathWin`,
`removeCommentsChar`, `sha1` and the rest of the CRS set; the nested chain
form of rules such as 901320; and negated collection targets
(`!REQUEST_COOKIES:/regex/`, `!ARGS_NAMES:/regex/`). `fail_policy` separates
two cases: a **malformed** `SecRule` line is a defect in the rules file and
refuses the snapshot under `closed_for_invalid_rules`; a syntactically valid
construct **outside the supported subset** is reported in `CompileStats`
(`unsupported`, one diagnostic per line), the rule is skipped, and the
snapshot still loads — a valid upstream ruleset must never be refused for a
documented scope gap. `best_effort` remains available when a malformed line
should not abort a native ruleset. `CompileStats` also lists the ignored CRS
actions (`initcol`, `multiMatch`, `ctl`, non-`tx` `setvar`, ...) and the
install path logs both diagnostics. See `scripts/gates/crs-diff.py`, which now
runs the differential under the closed default and fails if the parser reports
any discarded or unsupported line.

### `on_inspection_limit`

| Value | Effect |
| --- | --- |
| `allow_uninspected` | Continue without treating truncation as Block |
| `block` | Emit `EXY-LIMIT-BODY-001` as Block when enforce applies |
| `log_and_allow` | Emit limit evidence / Log; request may proceed |

## `[waf.abuse]` — singleton

```text
WAF_ABUSE_CARDINALITY = SINGLETON
```

Use a **table**, not an array:

```toml
[waf.abuse]
mode = "off"                 # off | rate_limit | challenge
requests_per_second = 10
burst = 20
violation_threshold = 0      # 0 = violation counting disabled (default)
violation_window_seconds = 60
ban_seconds = 300
```

| Field | Type | Default | Validation | Runtime effect |
| --- | --- | --- | --- | --- |
| `mode` | string | `"off"` | `off` \| `rate_limit` \| `challenge` | Abuse gate mode |
| `requests_per_second` | u32 | `10` | `>= 1` when mode ≠ `off` | Token bucket refill |
| `burst` | u32 | `20` | `>= 1` when mode ≠ `off` | Token bucket capacity |
| `violation_threshold` | u32 | `0` | `0` (off) or `1..=1000000`; requires mode ≠ `off` | Enforced WAF Blocks per client IP that trigger a temporary ban |
| `violation_window_seconds` | u64 | `60` | `1..=86400` when threshold > `0` | Counting window |
| `ban_seconds` | u64 | `300` | `1..=604800` when threshold > `0` | Ban duration (HTTP 429) |
| `provider` | string | `"native"` | `native` \| `recaptcha` \| `recaptcha_v3` \| `hcaptcha` | Challenge widget/provider |
| `site_key` | string? | none | Required for non-native provider | Public widget site key |
| `secret_env` | string? | none | Required for non-native provider | Env var holding the provider secret |
| `verify_url` | string? | provider default | Absolute `http(s)` URI | Provider siteverify endpoint |

Rationale: one process-global IP-keyed policy. Multiple overlapping abuse policies
would have undefined same-IP precedence.

Implementation: composition root `SyncTokenBucket` (`modules/ratelimit`).
Rate-limit response: HTTP **429** with **`Retry-After`** from
`SyncTokenBucket::retry_after_secs` (minimum 1 second).

Abuse is independent of the signature `mode`: `monitor` still enforces the
configured Challenge/429. It is evaluated **exactly once per request**.

That is enforced by the code, not by hope (2026-11-16): the wire fast-path
pre-checks exist so the raw request-target is inspected before Hyper drops a
`#fragment`, but a request they allow is handed to Hyper, which runs the same
header gate. The pre-checks therefore pass `skip_abuse = true`
(`wire_waf_reject_bytes`, and the two `connection_executor` branches that always
end in `spawn_hyper`); the wire paths that answer the request themselves — the
wire proxy fast path, wire static, the epoll keepalive gate — stay authoritative
and do charge the bucket. Liveness/readiness probes (`/health`, `/live`,
`/ready`) never reach the gate. Before this fix one request spent two tokens, so
`burst = 1` challenged every client's *first* request; `scripts/e2e/
ol04-challenge-e2e.sh` measured `pass=7 fail=6` (six phases failing
`first request reaches protected route expected=200 actual=403`) and now measures
`pass=13 fail=0` with all six phases at `failures=0`.

To keep that visible, set `EXYONQ_WAF_ABUSE_TRACE=1` on the server process: every
judgement then logs one WARN line under target `exyonq::waf_abuse_trace` from
`finish_abuse` (phase, `skip_abuse`, client IP, path, `gate_installed`) and one
from the gate itself (`abuse bucket charge`: key, `allowed`, `retry_after`, a
per-process `attempt` counter). The trace is diagnostic only — it never changes a
decision and costs one cached `OnceLock` load when the variable is unset. With
`burst = 1`, one request must show exactly one `abuse gate consulted
skip_abuse=false` followed by one `abuse bucket charge allowed=true`; two charges
before the client sees the response are the defect this section describes.

### Violation counting and bans (EXQ-032)

When `violation_threshold > 0`, every **enforced** signature Block (`403`) is
counted per client IP inside `violation_window_seconds`. Reaching the threshold
bans that IP for `ban_seconds`: subsequent requests receive **429** with
`Retry-After` **before** signature inspection, including requests that would
otherwise pass. The ban is not extended while active; after it expires the
counter starts clean. Monitor-mode hits, allow/log decisions and
Challenge/Rate-limit decisions are never counted as violations.

```toml
[waf.abuse]
mode = "rate_limit"
requests_per_second = 1000
burst = 1000
violation_threshold = 20
violation_window_seconds = 60
ban_seconds = 900
```

The counter keeps at most 10.000 client IPs. Rows without an active ban are
evicted least-recently-seen first; an active ban is never evicted. If every
tracked row is banned, new IPs are not counted but the token bucket still
applies. The counter lives in the abuse generation, so a reload that replaces
the gate resets it.

The ban emits `rule_id=EXY-ABUSE-BAN-1001` on the `exyonq_waf` warning
`waf violation`, the stable pattern for fail2ban/journald alerting.

### CAPTCHA providers

`provider = "native"` keeps the self-hosted HMAC-PoW page. `recaptcha` uses the
reCAPTCHA v2 checkbox widget; `recaptcha_v3` uses reCAPTCHA v3 score-based mode;
`hcaptcha` uses hCaptcha. All three external providers require `site_key` and
`secret_env`; the secret is read from that environment variable at verification
time and must never be put in TOML. `verify_url` defaults to the provider’s
siteverify endpoint and may be HTTP only for local tests.

A provider page still performs the native PoW and the server validates
HMAC/PoW/replay before calling the provider. reCAPTCHA v2 and hCaptcha wait for the
widget token; reCAPTCHA v3 loads `api.js?render=<site_key>` and calls
`grecaptcha.execute(site_key, {action: "challenge"})`. For v3 the server requires
`success`, action exactly `challenge`, and a score of at least `0.5`; a missing
score/action, score below the threshold or malformed response returns `403`
without a grant cookie. Provider failure, timeout or non-200 is also fail-closed.

```toml
[waf.abuse]
mode = "challenge"
provider = "recaptcha"
site_key = "public-site-key"
secret_env = "RECAPTCHA_SECRET"
```

No-JavaScript clients receive the explicit `<noscript>` 403 page; no alternate
access is granted. Details: [challenge.md](./challenge.md) and
[captcha-provider.md](./captcha-provider.md).

## `[[waf.ruleset]]`

Repeatable. Duplicate `id` → config reject.

| Field | Type | Default | Notes |
| --- | --- | --- | --- |
| `id` | string | required | Non-empty; unique across rulesets |
| `enabled` | bool | `true` | Disabled ruleset rules are skipped |
| `builtins` | table (optional) | — | Optional detector toggles (see rules.md) |
| `rule` / `[[waf.ruleset.rule]]` | array | empty | Custom signature rules |
| `rules_file` | string? | none | ModSecurity/CRS `SecRule` file to import (not full parity) |
| `inbound_threshold` | integer? | `5` | CRS inbound anomaly threshold |
| `detection_only` | bool | `false` | CRS `DetectionOnly` semantics for this ruleset |
| `disabled_rule_ids` | integer[] | empty | CRS rule IDs skipped by this ruleset |

When WAF is enabled and no ruleset supplies `builtins`, the engine uses the
**default built-in detector pack** (SQL/XSS/path/cmd Block; header/bot Log).

Custom rule fields:

| Field | Type | Validation |
| --- | --- | --- |
| `id` | string | Non-empty; unique across all rulesets |
| `enabled` | bool | default `true` |
| `pattern` | string | Non-empty, ≤8192 bytes (regex ≤1024); interpreted by `operator`; default `contains` is a case-sensitive literal substring |
| `target` | string | `path` \| `query` \| `body` \| `country` \| `client_ip` \| `header:<name>` \| `status` \| `response_header:<name>` \| `response_body` (response-phase targets: see phase scope) |
| `operator` | string | `contains` (default) \| `regex` \| `equals` \| `begins_with` \| `ends_with` \| `ipmatch` |
| `action` | string | `allow` \| `log` \| `block` \| `redirect` \| `status` \| `444` (alias `close`; challenge/rate_limit remain abuse-only) |
| `phases` | string[] | At least one of `connection`, `request_headers`, `request_body_chunk`, `request_body_complete`, `response_headers`, `response_body_chunk`. Phase/target compatibility is validated: `connection` accepts only `client_ip`/`country`; request phases accept request values; `response_headers` accepts status/response headers plus request context; `response_body_chunk` also accepts `response_body`. Unenforceable combinations are rejected at config load (FIX-04). CRS rules keep their own phase support. |
| `hosts` | string[] | Optional vhost scope for this native rule: bare host names matched ASCII case-insensitively (no scheme/path/port). Empty = all hosts. ANDed with `routes`. |
| `routes` | string[] | Optional route scope: exact `[[route]].name` values; unknown names fail config validation. Empty = all routes. Route/host scope is rejected in `connection` (no HTTP route exists). |
| `status` | integer? | Required for `redirect` (301/302/303/307/308) and `status` (200..=599, never 444); forbidden for allow/log/block/444. |
| `location` | string? | Required for `redirect`: static absolute `http(s)://…` or origin-form `/…` (no `//`, CTL, spaces, CRLF; ≤2048 bytes). Never interpolated from a request. Forbidden for other actions. |

**Native scope and terminal actions (2026-12-27, ADR-109).** Rules with
`hosts`/`routes` apply only when the effective route/host matches; rules with
neither stay global. A route without explicit rules inherits all global and
matching vhost rules. All applicable rulesets are evaluated in declaration
order; `allow` exempts only the rest of its own ruleset (FIX-02), never other
rulesets or built-ins. `redirect`/`status` replace the response in any request
phase or `response_headers` (in request phases the upstream is not called);
`444` closes the connection/stream with **no HTTP response** and is accepted
only in request phases. `redirect`/`status` are rejected in `connection` and
`response_body_chunk`; `444` is rejected in response phases. Multiple terminal
overrides use `444` > `redirect` > `status` > ordinary 403. `monitor` mode never
emits an override. Invalid combinations fail `config validate` with the rule id
and field in the diagnostic; a rejected reload keeps the previous generation.

### Pattern operators (FIX-03)

Custom rules support `operator`:

| Operator | Semantics |
| --- | --- |
| `contains` (default) | case-sensitive literal substring; `a.c` matches `a.c`, not `abc` |
| `regex` | Rust `regex` automaton (linear time, no backtracking) over the target text; pattern capped at 1024 bytes and a 256 KiB compiled size limit |
| `equals` | exact match |
| `begins_with` / `ends_with` | prefix / suffix |
| `ipmatch` | comma/space-separated IP or CIDR list compared with an IP-valued target (`client_ip`, or a header/path/query containing an IP); not valid for `body` |

`client_ip` is the effective client address ExyonQ already resolved: the
connection peer by default, or the trusted `[modules.real_ip]` chain when the
immediate peer is trusted. It accepts only `ipmatch`; a client cannot spoof it
with `X-Forwarded-For` unless its peer is a configured trusted proxy. IPv4-mapped
IPv6 is normalized before matching.

`country` supports only `contains` and `equals`; `path`, `query`, `body` and
headers support the string operators. Regexes on `body`/headers use
`regex::bytes` semantics and never replace invalid UTF-8; regexes on
`path`/`query` keep Unicode text semantics. Invalid regexes, oversized regexes
and incompatible operator/target pairs are rejected at config load with the
rule id.

Body rules keep the last 64 KiB of the inspected stream in a carry window, so a
pattern split across two reads is still found. Built-in detectors and CRS keep
their per-read semantics. When `max_inspection_body_bytes` is exhausted the
configured `on_inspection_limit` policy applies (`block` by default) and the
decision is marked truncated; partial data is never treated as a complete
inspection. Invalid regexes, oversized regexes and incompatible
operator/target pairs are rejected at config load with the rule id.

### Pattern and phase scope (FIX-03/FIX-04/FIX-05)

A custom `pattern` is always interpreted by its explicit `operator`; the
default `contains` preserves legacy literal-substring configs.

Native custom rules really run in every supported phase (FIX-04): `connection`
at TCP admission (peer + GeoIP context), the request phases, and
`response_headers` with the real status/response headers plus
`response_body_chunk` with the real response body window. Phase/target
combinations that cannot exist are rejected at config load with a clear error
(for example `response_body` in `response_headers`, `path` in `connection`).
`target = "country"` works in response phases: the host resolves GeoIP once per
request and carries `country`/`continent` into the response gate; it never
re-computes it there. A response-phase `country` rule requires
`[geoip] enabled = true`; when the database has no record for the address the
decision records `EXY-GEOIP-CONTEXT-001` (Log) instead of silently allowing.
Full decision: [`../architecture/097-waf-native-phase-scope.md`](../architecture/097-waf-native-phase-scope.md).

FIX-10 adds verified-mTLS targets `tls.cn`, `tls.san`, `tls.subject` and
`tls.fingerprint` (aliases `request.auth.tls.*`). They are request-context
values: available in every phase except `connection` (which has no request),
including the response phases through the carried request view. `ipmatch` is
rejected on all of them and `tls.fingerprint` accepts only `equals`. The value
comes from the rustls handshake, never from a header; a request without a
verified client certificate never matches. Mapping and limits:
[`../security/tls-hardening.md`](../security/tls-hardening.md).

### `allow` precedence (FIX-02)

Custom rules are evaluated **in source order, per phase, per ruleset**. A
matching `allow` rule exempts **the rest of that native ruleset** — in the
current phase and in every later phase of the same request — through a
per-request `WafTransactionState`. It never exempts another ruleset, the
ruleset's CRS rules, ACL/auth, or the built-in detectors, and it is dropped with
the request so keepalive/HTTP/2 requests never share state. Rules that already
matched before the `allow` keep their effect; a block from a previous phase is
already enforced and is not forgiven. Put exemption rules before the rules they
are meant to exempt. Full contract and security notes:
[`../architecture/096-waf-allow-precedence.md`](../architecture/096-waf-allow-precedence.md).

## `[[waf.exclusion]]`

Repeatable. Scoped signature suppression only.

| Field | Type | Default | Notes |
| --- | --- | --- | --- |
| `host` | string? | none | Exact host match when set |
| `path_prefix` | string? | none | Exact path or `prefix + "/" + …` (not `/api` vs `/api2`) |
| `method` | string? | none | Method match when set |
| `phases` | string[] | empty = all | Optional phase allowlist |
| `fields` | string[] | empty = all | Optional evidence-field allowlist (`body`, `query`, `path`, `header:<name>`) |
| `client_ips` | string[] | empty = all | Optional IP/CIDR allowlist (max 256, IP or CIDR); non-empty requires the trust-aware effective client IP to match. IPv4-mapped IPv6 normalizes to IPv4. |
| `rule_ids` | string[] | required non-empty | Allowlist of rule IDs; empty rejected at config |

Malformed exclusions (including invalid `client_ips`, empty entries or more
than 256 entries) fail config parse. Empty `rule_ids` never means “all rules”.
Use `phases`/`fields` instead of route-wide exclusions for authored HTML; see
`rules.md` §Exclusions. For a verified-crawler exception to a geo/block rule,
set `client_ips` plus the targeted `rule_ids`; `[waf.ip].whitelist` is a
fail-closed allowlist detector, not a rule exception. See ADR-108.

## Per-route quotas (`[modules.ratelimit]`)

`[waf.abuse]` is deliberately one process-global IP-keyed bucket. It is not the
per-location quota primitive. Use the existing nginx `limit_req_zone`
equivalent, which is evaluated per route before dispatch:

```toml
[modules.ratelimit]
enabled = true
zones = { wp_login = { key = "ip", requests_per_second = 3, burst = 10 } }
routes = { wp-login = "wp_login" }

[[route]]
name = "wp-login"
match = { path = "/wp-login.php", exact = true }
respond = { status = 200, body = "login" }
```

Key sources are `ip`, `host`, `route`, `user`, `header:<name>`,
`cookie:<name>` and `expr:<nginx expression>`. Static `/wp-content` and
`/wp-includes` routes are separate, so their asset burst is never charged to the
login bucket. `[waf.abuse]` remains the global abuse/challenge gate.

## Example

```toml
[waf]
enabled = true
mode = "block"
engine = "native"
max_inspection_body_bytes = 67108864
on_inspection_limit = "block"
fail_policy = "closed_for_invalid_rules"

[waf.abuse]
mode = "rate_limit"
requests_per_second = 10
burst = 20

[[waf.ruleset]]
id = "exyonq-core"
enabled = true

[[waf.exclusion]]
host = "example.com"
path_prefix = "/upload"
rule_ids = ["EXY-XSS-1001"]
```

## Environment overrides

When set (non-empty), env overrides IR at the composition root:

| Env | Effect |
| --- | --- |
| `EXYONQ_WAF_MODE` | `monitor` \| `block` \| `disabled` |
| `EXYONQ_WAF_ENFORCE` | Host reject on signature Block (`1`/`true`/…); ignored unless mode is `block` |
| `EXYONQ_WAF_ABUSE` | `off` \| `rate_limit` \| `challenge` (**unknown → fail closed**) |
| `EXYONQ_WAF_ABUSE_RPS` / `EXYONQ_WAF_ABUSE_BURST` | Numeric overrides |
| `EXYONQ_WAF_CHALLENGE_KEY_FILE` | Path to exactly 32 raw key bytes |
| `EXYONQ_WAF_ABUSE_TRACE` | Diagnostic only: logs every abuse judgement and bucket charge (see above); never changes a decision |

```text
PRECEDENCE = ENV overrides IR when set
CANONICAL_POLICY_OWNER = IR ([waf] / [waf.abuse]) when env unset
```

## Reload

WAF fields that affect runtime participate in the canonical config fingerprint.
Cap013 prepare compiles the candidate WAF+abuse configuration before commit.
