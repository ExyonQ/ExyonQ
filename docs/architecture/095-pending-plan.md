# 095 — 0.9.4 pending plan: owner gates, residual risks and next increment

Status: **PLANNING**. No parity, signoff, publication or scope closure is claimed
here. `PARITY_DECLARED=NO`, `OWNER_SIGNOFF=PENDING`. **Actualización 2026-12-28:**
D-2(a)/D-3(a) aceptadas; **NG-23 aplazado a 0.9.5 por opción (c)** del owner
(`docs/releases/0.9.4-decision-NG23-option-c.md`). §3 se conserva como plan para
0.9.5, no como incremento de 0.9.4.

This plan turns the open items from the AP-06 / NG-22 / NG-23 increments into
ordered, testable steps. Every engineering step names its acceptance evidence;
every owner-gated step names the decision the owner must make and explicitly
does **not** fabricate an acceptance.

## 1. Owner-gated decisions (cannot be executed by the agent)

### 1.1 AP-06 / NG-22 signoff

- **Ask:** accept the demonstrated scope (AP-06: external FastCGI adapter with
  generic CGI, per-pool isolation and per-directory `suexec`; NG-22: SSI
  implemented, ESI separate), or name the missing contract.
- **Evidence package:** ADR-091 § AP-06 / § NG-22, ADR-094, the E2E scripts and
  recorded logs:
  `scripts/e2e/ap06-generic-cgi-e2e.py` (33 checks),
  `scripts/e2e/ap06-cgi-isolation-e2e.py` (16),
  `scripts/e2e/ap06-suexec-reference-e2e.py` (23, Netcup root),
  `scripts/e2e/ng22-ssi-nginx-differential-e2e.py` (107 checks, three
  platforms, three documented divergences).
- **Output:** owner decision written in ADR-091/parity declaration; only then
  may a row change from `IN PROGRESS`.
- **Never:** mark a row accepted, set `PARITY_DECLARED=YES` or publish on the
  owner's behalf.

### 1.2 ESI disposition

- **Ask:** choose (A) keep ESI out and rely on the ADR-063 nonce-safe fragment
  strategy, recording that boundary, or (B) commission a separate ESI engine
  with its own nonce/caching/streaming contract.
- **Plan bias:** A. SSI is a static-response filter; ESI touches cache
  correctness and would be a separate ADR/increment, not a tweak to NG-22.
- **Output:** a written disposition in ADR-063/091; until then the NG-22 row
  stays `IN PROGRESS` even though SSI is done.

### 1.3 Publication authorization

- **Ask:** explicit authorization for commit / push / tag / release.
- **Current state:** working tree uncommitted at `df5c152`; nothing pushed.
- **Ready:** pre-push checklist (private-path and private-material scans, diff
  review, no AI attribution) is documented in AGENTS.md §9; it is not run as a
  substitute for owner authorization.

## 2. Engineering risks (agent-executable, ordered)

### R1 — SSI boundary: static-only and bounded body

- **Risk:** SSI silently does not cover proxy/FastCGI responses or bodies above
  the module materialization limit; without an explicit test the boundary could
  regress.
- **Steps:** (1) keep the config-time rejection for non-static routes as the
  contract; (2) add a negative E2E that a proxy route with
  `[modules.ssi.routes.<name>]` fails `exyonqctl config test`; (3) add an E2E/unit
  assertion for the documented bound (module limit / `max_output_bytes` →
  fail-closed `500`); (4) document the boundary in ADR-094.
- **Acceptance:** negative config E2E + bound assertion, no silent fallback.

### R2 — `timefmt` correctness and timezone contract

- **Risk:** hand-written strftime subset has no direct unit coverage of every
  specifier; `%Z` uses a numeric offset for local time and `DATE_LOCAL` falls
  back to UTC when the local offset cannot be resolved.
- **Steps:** (1) add table-driven unit tests with fixed `OffsetDateTime` values
  for `%A %a %B %b %C %d %e %H %I %j %m %M %p %S %s %U %W %w %Y %y %z %Z %%`,
  including week-number boundaries and a non-UTC offset; (2) assert the UTC
  fallback path via a seam instead of depending on the host TZ; (3) keep the
  numeric-offset deviation documented in ADR-094 §4.7.
- **Acceptance:** deterministic tests, no host-timezone dependence.

### R3 — AP-06 `suexec` on Oracle

- **Risk:** the per-directory `suexec` path is proven only on Netcup root; Oracle
  has no root and no user namespaces (`unshare -Ur` fails writing `uid_map`), so
  the end-to-end row stays `NOT EXECUTED` there.
- **Steps:** (1) record the attempted rootless route and exact error (done in
  this plan); (2) provide the retry command for any root Linux host:
  `EXYONQ_BIN=target/debug/exyonq python3 scripts/e2e/ap06-suexec-reference-e2e.py`;
  (3) when owner-controlled root access exists, rerun on Oracle and append the
  log; (4) otherwise keep the honest `NOT EXECUTED` in ADR-091.
- **Acceptance:** PASS log on Oracle root, or documented blocker; never inferred.

### R4 — Rust Audit red by historical debt

- **Risk:** a full-tree `--fail-on high` reports historical findings (and
  analyzer false positives such as `use time::` being mistaken for `std::time`),
  so a real regression could hide in the noise.
- **Steps:** (1) define a scan scope that excludes local-only trees
  (`.exyonq-local`, `.veyra`, `target*`, `report`, `.codemap`); (2) create a
  JSON baseline from the current known findings and gate on **new** findings;
  (3) reclassify each new-code finding as real or false positive with evidence;
  (4) run `--online` when the registry is reachable.
- **Acceptance:** baseline gate exits 0 for a clean new-code increment; every
  new finding is listed with its disposition `[REAL]` or `[FALSE POSITIVE]`.

### R5 — Hindsight unverified

- **Risk:** memory retention is `UNVERIFIED` (`sync_retain` returns but no memory
  carries the canonical tags), so the next session loses context.
- **Steps:** (1) query the control plane and MCP dataplane health; (2) inspect
  the stored documents/memory tags; (3) if the bank is down, keep the note in
  the increment report and mark leg 4 `NOT EXECUTED`; (4) do not write to
  another project bank.
- **Acceptance:** `HINDSIGHT_NOTE=STORED_AND_VERIFIED` with ids, or a documented
  blocker with the health evidence.

### R6 — AP-06 cleanup timing margin

- **Risk:** client-abort cleanup was measured at ~1.85 s against a 2.5 s
  assertion; a loaded host can flake.
- **Steps:** (1) tune the adapter's disconnect poll interval explicitly; (2)
  keep the assertion but run the journey three times on Netcup; (3) record the
  worst sample; (4) if it cannot stay under budget, lower the poll interval
  rather than widening the assertion.
- **Acceptance:** 3/3 PASS with recorded worst-case ms.

### R7 — Release-artifact coverage

- **Risk:** E2E evidence uses debug binaries; the release artifact differs
  (optimization, stripping).
- **Steps:** (1) build `exyonq`/`exyonqctl` `--release --locked`; (2) run the
  three E2E scripts with `EXYONQ_BIN`/`EXYONQCTL_BIN` pointed at release
  artifacts on macOS and one Linux host; (3) record binary size and checksum.
- **Acceptance:** PASS logs for release artifacts, not only debug.

## 3. Deferred to 0.9.5: NG-23 server trust-store wiring (NOT 0.9.4)

The pending integration named in ADR-092 §5 (the "ADR-009" label used earlier
was wrong: there is no `docs/adr/009*` for this; the authoritative text is
ADR-092 §5). Scope:

1. **Config IR:** add a top-level `[wasm]` section:
   `enabled`, `trust_store`, `[[wasm.plugin]] { dir, config_json, limits }`.
   Limits are mandatory (`fuel`, `epoch_ticks`, `max_memory_bytes`); missing
   limits is a parse/validation error, not a default.
2. **Validation:** enabled requires a trust store and at least one plugin;
   duplicate dirs/names, missing limits, out-of-range limits and non-existent
   paths fail at config load.
3. **Startup:** load every artifact through `WasmPluginManager::load_plugin`
   (manifest + digest + ABI + Ed25519) before serving; any failure aborts
   startup (fail-closed). No unverified path into the manager.
4. **Request hook:** run `run_http_filter_chain` in the shared dispatch, before
   WAF/static/proxy, with the real request view; map `Continue`, `Respond`
   (status/headers/body) and `CloseConnection` explicitly; validate plugin
   status/headers.
5. **Limits:** `PluginLimits` from config passed on every load; no host default.
6. **Threading:** keep the invoke off the async runtime or document and bound it
   (fuel/epoch); no lock held across `.await`.
7. **E2E:** real signed plugin (`respond 403`) loaded by the real binary:
   blocked path returns the plugin's response, allowed path continues, unsigned /
   tampered / unknown-key / revoked artifacts prevent startup, limits enforced,
   HTTP/1.1 and HTTP/2 (and HTTP/3 where available).
8. **Docs/parity:** ADR-092 status, config example, CHANGELOG; NG-23 stays
   `IN PROGRESS` until the SDK example set is published.

This increment is large and is **deferred to 0.9.5** by owner option (c)
(2026-12-28); it is not part of 0.9.4. The owner still needs to confirm the
request-filtering surface (versus L4-only) before implementation in 0.9.5.

## 4. Sequencing

| Order | Item | Owner | Gate |
| --- | --- | --- | --- |
| 1 | 1.1 / 1.2 decision memo and owner decision | owner | written decision |
| 2 | R2, R6, R1 (small, no product surface change) | agent | unit/E2E PASS |
| 3 | R4 baseline + R5 Hindsight diagnosis | agent | baseline green; Hindsight verified or blocker |
| 4 | NG-23 server wiring increment (§3) | agent + owner scope confirm | real E2E PASS |
| 5 | R3 Oracle root rerun | owner provides root host | PASS or NOT EXECUTED |
| 6 | R7 release-artifact E2E | agent | PASS logs |
| 7 | 1.3 publication | owner authorization | explicit approval |

## 5. Completed since this plan was written

- **FIX-01 (BUG-01) — L4 + country starts.** The startup path now passes the
  compiled `RuntimePlan` to `start_streams_with_country`; a `[[stream]]` with
  `country:XX` starts with `[geoip]` and still fails closed with a clear error
  without the database. Regression: `core/tests/fix01_l4_country_startup.rs`,
  `scripts/e2e/fix01-l4-country-startup-e2e.py` (8 checks on macOS arm64,
  Netcup amd64, Oracle aarch64; release binary also PASS on macOS and Netcup).
- **FIX-02 (BUG-02) — `allow` exemption.** Custom WAF rules are source-ordered
  and a matching `allow` stops later custom/CRS rules for that phase; a block
  before it stands and built-in detectors are never hidden. Contract:
  `docs/architecture/096-waf-allow-precedence.md`. Regression:
  `crates/exyonq-waf/src/engine.rs` tests (3 new) and
  `scripts/e2e/fix02-waf-allow-exemption-e2e.py` (9 checks on the same matrix;
  release PASS on macOS and Netcup). The US+Windows block / US+Linux allow case
  is asserted end to end with the tracked MMDB.
- **FIX-03/FIX-04/FIX-05 — WAF operators and phases.** `contains|regex|equals|
  begins_with|ends_with|ipmatch` are implemented with bounded regex;
  `connection` and `response_*` phases execute on the real paths, response
  country comes from the request's GeoIP context, and combinations that cannot
  be enforced are still rejected. H3 connection admission and streamed-body
  blocking remain documented limits. Contracts:
  `docs/architecture/096`, `097`, `098`; regression:
  `scripts/e2e/fix02-…`, `fix03-…`.
- **FIX-06 — control API hardening.** 404/405 + `Allow`, HEAD routing,
  unauthenticated `/api/v1/live`, 64-connection ceiling with `503` +
  `Retry-After`, header/body deadlines and graceful shutdown. Contract:
  `docs/architecture/099-control-api-hardening.md`. Regression: control-api
  unit/contract tests plus `scripts/e2e/fix06-control-api-hardening-e2e.py`.
- **FIX-03 operators.** The literal-only stopgap is gone: `contains` (default),
  `regex` (linear-time, 1 KiB pattern cap, 256 KiB automaton), `equals`,
  `begins_with`, `ends_with`, `ipmatch`. Contract:
  `docs/architecture/098-waf-pattern-operators.md`.
- **FIX-09/W0 product limits (owner review).** WAF `client_ip` + `ipmatch`
  uses the trust-aware effective peer; body/header regexes are byte-exact with a
  64 KiB split-read carry; `[control_api] max_connections` is product TOML;
  `[tuning].http2_max_concurrent_streams` feeds Hyper; control API exposes its
  own H2 stream/header limits. Contracts: ADR-100 and ADR-101.
- **NG-23 offline verification** (previous increment): `exyonqctl plugin verify`
  with 20 E2E checks on all three platforms; Veyra ACCEPTED.

## 6. Current evidence entering this plan

- AP-06: 33 checks × macOS/Netcup/Oracle; 16 isolation checks (Netcup); 23
  `suexec` checks (Netcup root, Oracle NOT EXECUTED).
- NG-22 SSI: 107 differential checks × macOS/Netcup/Oracle, 3 documented
  divergences; unit tests split at every byte.
- NG-23: 28 host tests; offline `exyonqctl plugin verify` E2E 20 checks ×
  macOS/Netcup/Oracle; Veyra **ACCEPTED**
  (`.veyra/evidence/20261203T225814Z`).
- Rust Audit: tree-wide historical findings remain; new code reviewed case by
  case; Hindsight: NOT EXECUTED (`UNVERIFIED`).
