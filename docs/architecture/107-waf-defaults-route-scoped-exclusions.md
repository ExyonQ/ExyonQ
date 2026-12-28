# 107 — WAF defaults, per-route quotas and scoped exclusions

Status: **IMPLEMENTED locally (2026-12-06)**. No publication claimed.

## Defaults are already fail-closed

The customer report said an absent `[waf]` starts as `mode = "monitor"` and
`on_inspection_limit = "log_and_allow"`. That is **not** the 0.9.3 product
behaviour: `config/ir/src/waf.rs` has `default_waf_mode() = Block` and
`default_on_inspection_limit() = Block`, pinned by `config/ir` tests. The
published `exyonq/exyonq-wordpress:0.9.3` image was also checked with a real
request: `GET /?q=1' OR 1=1 UNION SELECT 1` returned **403**, not 200.

The misleading part was documentation: `docs/waf/INTEGRATION.md` opened with a
monitor example. It now states the fail-closed defaults and labels monitor as
diagnostic. No permissive default change was made; an old deployment or a
locally edited `[waf]` table can still be monitor, and that is an operator
choice, not the product default.

## Per-route quota

`[waf.abuse]` is intentionally one process-global IP-keyed bucket; it is not a
per-location quota. The product already ships the nginx `limit_req_zone`
equivalent in `[modules.ratelimit]` (`zones`, `routes`, `route_limits`), wired in
`core/src/zone_ratelimit.rs` and evaluated per route before dispatch. The gap was
discoverability: the WordPress example had no quota and no exact login route.

The WordPress profile now adds an exact `/wp-login.php` route and a
`wp_login` zone (`key = "ip"`, 3 rps, burst 10). `/wp-content` and
`/wp-includes` are separate static routes, so their asset burst never consumes
the login bucket. Real binary evidence: login sequence
`[200 × 11, 429 × 4]`, asset sequence `[200 × 15]`.

`[waf.abuse]` remains available for global rate-limit/challenge; a deployment
that needs both uses `[modules.ratelimit]` for route isolation and
`[waf.abuse]` for the global challenge policy.

## Scoped exclusions instead of whole-route bypass

Legacy `[[waf.exclusion]]` matched host/path/method/rule id, so accepting
authored HTML in WordPress required excluding XSS (and often more) on
`/wp-admin`, `/wp-json` and comments — the whole route, including the query and
header surfaces an authenticated attacker can reach.

`WafExclusionConfig` now has optional `phases` and `fields`. An empty list keeps
the legacy meaning (all); otherwise all listed values must match the violation.
The WordPress profile uses body-only, request-body-phase-only exclusions for the
XSS families on `/wp-admin` POST and `/wp-json` POST/PUT/PATCH. This is not a
route-wide bypass:

- query/header XSS on `/wp-admin` and `/wp-json` stays 403;
- body SQL injection on the excluded route stays 403;
- public `/wp-comments-post.php` body XSS stays 403;
- authored admin HTML body is accepted (302/200 depending on login), because
  WordPress' capability checks, nonce and KSES own that content decision.

Residual risk: a body-only XSS exclusion is still a content-inspection gap for
that route; it is narrower than the previous route-wide exclusion and does not
disable SQLi/path/command detection. A deployment that does not accept authored
HTML should remove the exclusions.

The `EXY-CMD-1001` backtick branch was tightened: bare Markdown/code backticks
are no longer command-injection hits; only backticks enclosing a command-shaped
word (`cat`, `id`, `bash`, ...) match. The command-keyword and `$(...)` branches
remain. Pattern regression tests cover both sides.

## systemd resource ceiling

`packaging/systemd/exyonq.service` already had `ProtectSystem=strict`,
`PrivateTmp=true`, `NoNewPrivileges` and filesystem restrictions. It now also
sets `MemoryHigh=1G`, `MemoryMax=2G` and `TasksMax=1024` as an example ceiling;
operators raise them for large WAF/GeoIP workloads. `systemd-analyze verify`
accepted the unit on the Linux evidence host (no unknown-directive errors; the
Oracle host reported only its missing `/usr/bin/exyonq` path).

## Verification

- `python3 scripts/e2e/waf-defaults-route-quota-e2e.py target/debug/exyonq`:
  `PASS checks=9 failed=0` (default 403 without `[waf]`, body-only exclusion
  semantics, login 429/assets 200).
- `cargo test -p exyonq-waf -p exyonq-config-ir`: all pass; new exclusion
  phase/field tests and backtick regression tests.
- WordPress image candidate: SQLi/XSS query 403, admin body HTML 302, comment
  body XSS 403, login `[200 × 11, 429 × 4]`, assets `[200 × 15]`.
