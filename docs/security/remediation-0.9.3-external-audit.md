# Remediation of the external 0.9.3 audit

Status record for the externally reported audit of **ExyonQ 0.9.3**
(`ENTREGA-INFORME-EXYONQ-0.9.3.md` / `INFORME-EXYONQ-0.9.3.md`, 2026-11-29,
25 findings EXQ-01…EXQ-25).

```text
SOURCE_REPORT = external audit of the published 0.9.3 artifacts (macOS arm64 + Docker arm64)
TREE = main at e0e0cef plus the uncommitted remediation described here
METHOD = re-execute every finding against the tree before/after the change
PLATFORM = macOS arm64 (no Linux host in this increment)
COMMIT/PUSH/RELEASE = NOT AUTHORIZED / NOT EXECUTED
```

The report tested the **published 0.9.3 binaries** (`source_revision=b0d25ed…`).
Some findings were already fixed on `main` between `v0.9.3` and `e0e0cef`; those
are recorded as *already fixed at HEAD* with the command that shows it, so the
0.9.3 release notes are not retroactively rewritten.

## Status

| ID | Sev | Status | Where / why |
| --- | --- | --- | --- |
| EXQ-01 | Alta | **Already fixed at HEAD** (#113) | CRS 4.25 `@detectSQLi` parsed; 942 ruleset loads 68 rules / 0 discarded and blocks SQLi |
| EXQ-02 | Alta | **Fixed** | Full-dispatch routes charged exactly one abuse judgement (`core/src/server/handler.rs`) |
| EXQ-22 | Alta | **Fixed** | Bracket flags + `<IfModule>`; startup fails closed when the overlay cannot compile (`crates/exyonq-mod-htaccess`) |
| EXQ-23 | Alta | **Fixed** | `fallback_rewrite`/`try_uri`/`try_uri_dir` execute after a static miss |
| EXQ-03 | Media | **Already fixed at HEAD** | `on_missing_db = "fail_open"` starts with a `WARN` for missing and corrupt DB |
| EXQ-04 | Media | Open | Claim lives in the public site guide (not in this repository) |
| EXQ-05 | Media | **Fixed (scope documented + hardened)** | Bounded collection (a body that crosses the ceiling aborts at the limit, no full `collect()`); the pipeline predicate now matches the dispatcher; the ceiling's scope over streaming transforms is documented in ADR-083 |
| EXQ-06 | Media | **Fixed** | Unsupported `htpasswd` schemes (`$apr1$`, `$6$`, `{MD5}`, …) log the user and scheme once per file load without leaking the hash; supported formats are `docs/architecture/085` (public config reference still lists none) |
| EXQ-07 | Media | **Fixed** | Identical violations from one decision log once; header/body lines carry the access `request_id` |
| EXQ-08 | Media | Open — owner/assets | `.sig` promise is on the public install page; publishing a signature is a release decision |
| EXQ-09 | Media | **Partial** | Every documented top-level section is in the JSON Schema; nested coverage is marked partial |
| EXQ-10 | Media | Already accurate in repo docs | `docs/waf/captcha-provider.md` says the `<noscript>` page is a failure, not a bypass; the public WAF page claim is out of tree |
| EXQ-11 | Baja | **Fixed** | HTTP/1.1 without exactly one non-empty `Host` → `400` (HTTP/1.0 unaffected) |
| EXQ-12 | Baja | **Fixed** | Over-cap single header → `431` on Hyper and on the wire path (was a silent reset) |
| EXQ-13 | Baja | Open | `include` restriction is a public config-reference wording issue; the repo makes no merge claim |
| EXQ-14 | Baja | **Fixed** | `exyonqctl config geoip check -c <config>` accepted |
| EXQ-15 | Baja | Open | Public Configuration page still recommends the deprecated `exyonq validate` |
| EXQ-16 | Baja | **Fixed (repo docs)** | `dir_redirect*` fields and the mTLS pointer are documented in `docs/compat/COMPAT_NGINX.md`; mTLS rules in `docs/security/tls-hardening.md`. The public configuration reference still lists neither. |
| EXQ-17 | Baja | **Fixed** | `PROJECT_STATUS.md` prose matches `PUBLISHED`; the release-status gate rejects contradictory prose |
| EXQ-18 | Info | **Fixed** | `routes = ["a","a"]` rejected with a named error |
| EXQ-19 | Info | **Fixed** | No logging sinks → `EXY-CONFIG-0017` with the sinks to enable |
| EXQ-20 | Info | **Documented (product decision)** | `docs/architecture/086` records that HTTP/3 `Alt-Svc` advertisement is a deliberate manual step and why an automatic header is a product (not primitive) decision |
| EXQ-21 | Info | **Fixed** | `README.md` WordPress image is PHP 8.5.13, matching the published image |
| EXQ-24 | Media | **Fixed (nginx + Apache)** | `proxy_pass`/`ProxyPass` URI part becomes a `break` rewrite that replaces the location prefix (trailing slash normalized, no `//`); `ReverseProxyMvp` and the Apache importer accept it |
| EXQ-25 | Info | Documented scope (report field name was off) | `docs/compat/COMPAT_APACHE.md` / `COMPAT_OPENLITESPEED.md` carry the per-importer matrices. The OLS refusal the report saw is for `dynamicReqPerSec`; the OLS field is `dynReqPerSec`, which the matrix lists as translated field-for-field (the compatible gate re-runs it) |

## Evidence (real binary, macOS arm64)

Built from this tree with `cargo build --release --locked --bin exyonq` and
driven over real sockets/HTTP. Each "after" result follows the corresponding
"before" result observed on the same configuration with the pre-change binary.

| Finding | Before (reproduced) | After |
| --- | --- | --- |
| EXQ-01 | 0.9.3 aborted on `@detectSQLi` | HEAD: `parsed=68 discarded=0`; `?q=1 UNION SELECT x` → `403` |
| EXQ-02 | `/probe` (`respond`) 6 × `200`, no quota consumed | `/probe` `200` then `429 429` |
| EXQ-03 | 0.9.3 aborted with RC 7 | missing DB → server up, `200`, `WARN … country policy disabled`; corrupt DB same |
| EXQ-07 | one POST → 3 WAF lines, `request_id="-"` | 2 lines (header + body), body logged once, both carry the access `request_id` |
| EXQ-11 | HTTP/1.1 without `Host` → `200` | `400`; empty/duplicate `Host` → `400`; HTTP/1.0 without `Host` → `200` |
| EXQ-12 | 9 KiB single header → connection reset | `431 Request Header Fields Too Large`; 200 small headers also `431` |
| EXQ-14 | `-c` → `error: unexpected argument '-c'` | resolves country/continent |
| EXQ-05 | 100 KiB close-delimited body, 1 KiB ceiling, `sub_filter`-only: `200` (no collecting module) | release binary, full dispatch + collecting module: close-delimited over the ceiling → `413` (`observed=8129`, names the knob); declared-length 100 KiB streams `200` with 98 304 bytes |
| EXQ-17 | gate `PASS` with contradictory prose | prose corrected; gate returns `PASS` on a consistent tree |
| EXQ-18 | `validate` → `OK` | `error[EXY-CONFIG-0011]: server …: route 'h' is listed more than once` |
| EXQ-19 | `Error: no logging sinks enabled`, RC 1 | `Error: EXY-CONFIG-0017: no logging sinks enabled — enable at least one of …` |
| EXQ-22 | `[L]` → overlay discarded → `/secret/x.txt` `200` | overlay published → `403`; `Header` directive → startup aborts with the fail-closed message |
| EXQ-23 | `/nope` → `404` | `/nope` → `200` (SPA entry); `/assets/` directory index wins; `/deep/link?page=2` → `200` |
| EXQ-24 | migrated `proxy_pass` forwarded `/api/x` to the backend | migrated IR carries `^/api/(.*)$ → /v1/$1` (`break`); backend receives `/v1/x?q=1` (nginx and Apache migrations, real backend) |

### Automated regressions added

| Test | Contract |
| --- | --- |
| `tests/integration/waf_abuse_burst.rs::respond_routes_consume_the_abuse_quota` | `respond` route judged exactly once and `rate_limit` applies |
| `tests/integration/fallback_rewrite.rs::try_files_fallback_serves_the_spa_entry` | `$uri` → `$uri/` → `fallback_rewrite`, query preserved |
| `crates/exyonq-mod-htaccess/tests/compiler.rs::standard_bracket_flags_compile_without_error` | `[L]` / `[R=301,L]` do not discard the overlay and nested ACLs survive |
| `crates/exyonq-mod-htaccess/tests/compiler.rs::stock_wordpress_htaccess_compiles` | stock WordPress `.htaccess` compiles to a front controller |
| `crates/exyonq-mod-htaccess/tests/watcher.rs::spawn_watcher_refuses_startup_without_overlay` | startup fails closed, nothing is published |
| `config/ir/src/lib.rs::rejects_duplicate_names_in_a_server_route_list` | duplicate route name rejected |
| `tests/integration/module_body_limit.rs::unknown_length_over_limit_returns_413_and_declared_streams` | collecting module: close-delimited over the ceiling → 413; declared length streams |
| `crates/exyonq-module-pipeline` bounded-collection tests | over-limit body returns the typed error at the first crossed frame |
| `compat/nginx/tests/proxy_mvp.rs::proxy_pass_uri_part_strips_the_location_prefix` | URI part becomes `^/api/(.*)$ → /v1/$1` with `break` |
| `compat/nginx/tests/proxy_mvp.rs::accept_uri_bearing_proxy_pass` | ReverseProxyMvp accepts a URI-bearing `proxy_pass` |
| `compat/apache/src/lib.rs::migrates_proxypass_with_upstream_path` | Apache `ProxyPass /api http://b/v1/` emits `^/api/(.*)$ → /v1/$1` (`break`) |
| `core/src/auth_basic.rs` unsupported-hash tests | `$apr1$`/`$6$`/`{MD5}` named, hash body never logged |

## Gates run on this tree (2026-11-29, macOS arm64)

| Gate | Result |
| --- | --- |
| `cargo fmt --all -- --check` | RC 0 |
| `cargo clippy --workspace --all-targets --locked -- -D warnings` | RC 0 |
| `cargo test -p exyonq-mod-htaccess` | 5 + 18 + 12 + 3 + 4 passed, 0 failed |
| `cargo test -p exyonq-compat-nginx` / `-p exyonq-compat-apache` | 26 + 15 + 3 + 10 + 12 / 26 passed, 0 failed |
| `cargo test -p exyonq-module-pipeline` | 11 passed, 0 failed |
| `cargo test -p exyonq-core --lib auth_basic` | 7 passed, 0 failed |
| `cargo nextest run --workspace --exclude exyonq-wasm-host --locked` | **2432 passed, 2 skipped, 0 failed** (exit 0) |
| `cargo test -p exyonq-wasm-host --locked` | 10 passed, 0 failed |
| `cargo test -p exyonq-config-ir` | 229 + 9 + 8 passed, 0 failed |
| `cargo test -p exyonq-integration-tests --test waf_abuse_burst --test fallback_rewrite` | 3 + 1 passed, 0 failed |
| `cargo test -p exyonq-core --lib waf` | 19 passed, 0 failed |
| `scripts/verify-no-private-paths.sh` | `OK: no private paths in git index` |
| `scripts/security/scan-private-material.sh --publication --repo .` | `PRIVATE_MATERIAL_FINDINGS=0`, `GATE=PASS` |
| `scripts/gates/readme-release-version-gate.sh --tree .` / `--selftest` | PASS / PASS |
| `scripts/gates/no-smoke-as-proof-gate.sh --tree .` / `--selftest` | PASS / RC 0 |
| `scripts/gates/zero-smoke-category-gate.sh --tree .` | PASS (`ZERO_SMOKE_CATEGORY_GATE`; the script name contains the gate's own NO_SMOKE token, this is not smoke evidence) |
| `scripts/gates/real-evidence-gate.sh --tree .` | **FAIL count=298 — pre-existing**; it walks the local-only `.exyonq-local/` snapshots (e.g. historical Veyra logs) and is not wired into CI. Not caused by this increment; recorded, not waived |

**NOT EXECUTED:** workspace-wide `cargo nextest`, `cargo run -p xtask -- ci`, native
Linux builds/E2E (including the wire-path changes for EXQ-11/EXQ-12), Docker
image/search, Veyra, Rust Audit and CodeMap legs for this increment.

### CRS differential recalibration (EXQ-11 side effect)

`EXQ-11` makes HTTP/1.1 with an empty `Host` answer `400` instead of reaching
the WAF. That removed the last parser difference for CRS case
`CRS-920290-t1` (empty `Host:`), so its exclusion became stale: the CRS
differential now runs with **32** evidence-backed exclusions instead of 33 and
`failures=0/4628` (no product defect added to the list; a now-unnecessary
reference-divergence entry was removed). `scripts/gates/crs-diff-gate.sh` and
its header record the new count.

## Limits

- **macOS arm64 only.** The Linux epoll wire path changes for EXQ-11/EXQ-12
  (Host check, `431` write) compile but were not executed on Linux; that gate is
  `NOT EXECUTED` here.
- **No container/package run** in this increment: the Docker images, `.deb`/`.rpm`
  and systemd journeys were not re-exercised.
- **No commit, push, tag or release.** The tree carries the remediation and the
  owner decides when it becomes a patch release.
- Findings marked *Open* in the table above are **not fixed** by this record;
  they must not be reported as closed.
