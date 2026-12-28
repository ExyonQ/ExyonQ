# 091 — 0.9.4 (F8a) residual decisions: CGI, app servers, SSI, WASM plugins, hot restart

Status: **DRAFT — D-2(a) and D-3(a) accepted by owner 2026-12-27; NG-23 deferred to 0.9.5 by owner option (c) 2026-12-28**

Sign-off record: [`docs/releases/0.9.4-parity-declaration.md`](../releases/0.9.4-parity-declaration.md).
`scripts/gates/f8a-residual-gate.sh` (wired into CI) refuses a "declared
parity" claim until that record carries an accepted owner sign-off, and refuses
a sign-off while any residual row is still PROPOSED or IN PROGRESS.
Scope: `Roadmap 0.9.4.md` (F8a) — the strict-parity residuals that must end either
**implemented ✅** or **❌ decided by design, documented, accepted, with an
alternative**.

```text
RELEASE_STEP = 0.9.4 (parity series starts here; 0.9.3 was the security patch)
ROADMAP_ROWS = AP-06 · OL-06 · NG-22 · NG-23 · OL-07
PARITY_DECLARATION = OWNER_SIGN_OFF (this ADR does not declare parity)
```

## AP-06 — CGI / `suexec` — **IN PROGRESS** (generic CGI, per-pool and per-directory suexec demonstrated; owner scope pending)

**Status.** Open. The owner rejected closing AP-06 as a design refusal
(2026-11-30): generic CGI and per-user isolation must be demonstrated
separately, and no technical impossibility is accepted as the reason to close.
The async model is not contradicted: ExyonQ remains async and the CGI process
lives outside the core, behind the FastCGI gateway. The gap is implementation
cost plus a security/product decision about privilege separation.

**Generic CGI (demonstrated).** External adapter plus real non-PHP CGI
programs; see the E2E below. **Per-user isolation (demonstrated per pool).**
Each pool's adapter is started as a different OS user by the privileged
supervisor; the CGI runs as that user and a pool cannot read the other pool's
files (E2E below). **Dynamic per-directory `suexec` (demonstrated).** The
reference adapter derives the CGI identity from the script file's owner at
spawn time (`setgroups`/`setgid`/`setuid` in a `preexec_fn`), so two scripts
under one document root run as two different users without one pool per user
(E2E below). ExyonQ itself still does not fork or `setuid`; that remains the
adapter's job.

**Alternative (supported path).** Run CGI programs behind a FastCGI adapter
outside ExyonQ and reach them with the existing FastCGI surface:

```bash
# one supervisor unit, not one process per request
fcgiwrap -f -s unix:/run/exyonq/cgi.sock        # or spawn-fcgi + cgi script
```

```toml
[[fcgi_pool]]
name = "cgi"
address = "unix:/run/exyonq/cgi.sock"
script_extensions = [".cgi"]

[[route]]
name = "cgi"
match = { path = "/cgi-bin" }
fastcgi = "cgi"
```

For a **TCP** FastCGI listener (for example `php-cgi -b 127.0.0.1:9000`) the
pool must declare `transport = "tcp"`; the IR default is `unix` and a TCP
address under the default transport is dropped, which surfaces as `501 not
implemented`. This was found and pinned by the E2E below.

`fcgiwrap`/`php-cgi` keep the CGI semantics (environment, `SCRIPT_FILENAME`,
status headers) and ExyonQ keeps its own process model. The shim is documented
in the migration guide; no CGI directive is imported by `exyonq-compat`.

**Real verification — PHP reference.** `scripts/e2e/ap06-cgi-via-fastcgi-e2e.py`
starts `php-cgi -b` (PHP 8.5 CGI/FastCGI), serves a real `.php` script through
`[[fcgi_pool]]` with `transport = "tcp"` and asserts `200` with
`method=GET uri=/hello.php?x=1` from the CGI meta-variables; a `.txt` file in
the same document root is refused with `403`. Result in this increment:
`AP06_CGI_FASTCGI_E2E=PASS`.

**Real verification — generic (non-PHP) CGI.** `scripts/e2e/ap06-generic-cgi-e2e.py`
starts the external `fcgiwrap 1.1.0` adapter (`-s tcp:…`) and real `/bin/sh`
CGI programs (no PHP), then drives the built `exyonq` binary over HTTP:

| Requirement | Asserted result |
| --- | --- |
| real non-PHP CGI programs | `/bin/sh` scripts executed by the external adapter |
| GET + query | `200`, `method=GET query=a=1&b=2` |
| POST + body + CGI variables | `200`, `content_length=6`, `content_type=text/plain`, `body=hola=1` |
| PATH_INFO | `/probe.cgi/deep/path?x=1` → `SCRIPT_NAME=/probe.cgi`, `PATH_INFO=/deep/path` |
| custom `Status:` | `418` forwarded with body |
| CGI error | invalid headers → `502 bad gateway` |
| allowlist / missing | `.txt` → `403`; missing `.cgi` → `404` |
| timeout | `total_timeout_ms=5000` → `504` in 5.0 s |
| cancellation | client abort → gateway still serves |
| process cleanup | no orphan after completion (~3 s after the 5 s timeout / ~8 s after abort); the child runs to its natural end because fcgiwrap does not kill it on gateway disconnect |
| per-pool isolation | pool A CGI runs as `www-data` (33) and pool B as `nobody` (65534), both ≠ ExyonQ (0); each reads its own secret, cross-read denied (Netcup amd64) |

Result in this increment: `AP06_GENERIC_CGI_E2E=PASS` (33 checks) on macOS
arm64, native Netcup Linux x86_64 and native Oracle Linux aarch64.

**Per-pool isolation E2E.** `scripts/e2e/ap06-cgi-isolation-e2e.py` (root,
Netcup amd64) starts two `fcgiwrap` adapters under `www-data` and `nobody` and
two `[[fcgi_pool]]` entries in one ExyonQ config. Each CGI reports its real
`id -u`/`id -un`, reads its own `0600` secret and attempts the other pool's:
`uid=33 user=www-data own_read=ok cross_read=denied` and
`uid=65534 user=nobody own_read=ok cross_read=denied`, ExyonQ uid 0.
Result: `AP06_CGI_ISOLATION_E2E=PASS` (16 checks).

**Per-directory `suexec` + prompt child cleanup E2E.**
`scripts/e2e/ap06-suexec-reference-e2e.py` uses the tracked reference adapter
`scripts/e2e/support/reference_cgi_adapter.py` (real FastCGI responder, no
`fcgiwrap`), two OS users (`www-data` 33 and `nobody` 65534), and one ExyonQ
`[[fcgi_pool]]`. The adapter is root-only with `--suexec` and drops each child
to the owner of its own script:

| Requirement | Asserted result (Netcup amd64, root) |
| --- | --- |
| per-directory identity | `/a/whoami.cgi` → `uid=33 user=www-data`, `/b/whoami.cgi` → `uid=65534 user=nobody`, both ≠ ExyonQ (0) |
| file isolation | each script reads its own `0600` secret, cross-read denied |
| timeout cleanup | `504` at ~2.0 s; child pid gone **0 ms** after the response (limit 2.5 s) |
| client-abort cleanup | child pid gone **1855 ms** after the HTTP abort (limit 2.5 s) |
| gateway health | next request `200` after both cleanup events |

Result: `AP06_SUEXEC_REFERENCE_E2E=PASS` (23 checks). Oracle aarch64 reports
`NOT_EXECUTED reason=not_root euid=1001`; the setuid path needs root.

**Acceptance.** The row stays **IN PROGRESS**. Generic CGI, per-pool isolation
and dynamic per-directory `suexec` (via the external adapter) are demonstrated;
the owner's scope acceptance remains. The E2Es prove the adapter-backed CGI
path, not a design refusal.

## OL-06 — App servers (Rack/WSGI/Node/Java) via proxy — **✅ by documentation**

**Decision.** No protocol work: these runtimes expose HTTP or a socket, so the
supported contract is a reverse-proxy route with the standard forwarding
headers and WebSocket upgrades. Deliverable is documentation + validated
examples, not code.

Pattern (one per runtime, all same shape):

```toml
[[upstream]]
name = "app"
target = "http://127.0.0.1:3000"     # Puma, gunicorn/uwsgi, node, Tomcat/Jetty

[[route]]
name = "app"
match = { path = "/" }
upstream = "app"
# websocket_idle_timeout_ms for apps that upgrade; X-Forwarded-* are emitted by
# the proxy contract, never forwarded from the client.
```

Puma (`bundle exec puma -b tcp://127.0.0.1:9292`), gunicorn/uwsgi
(`127.0.0.1:8000`), Node (`server.listen(3000)`), Tomcat/Jetty
(`127.0.0.1:8080`). Verification: the example configs validate and the
existing proxy E2E covers the transport.

**Acceptance.** The four examples land under `packaging/config/` and are
validated by `config-examples-validate.sh`.

## NG-22 — SSI (`mod_include`) / ESI — **IN PROGRESS (SSI implemented; ESI separate)**

**SSI (implemented, 2026-12-03).** ExyonQ now has a nginx-compatible
server-side-includes filter for static routes: `include virtual|file`, `echo`
(`var`/`default`/`encoding`), `set`, `if`/`elif`/`else`/`endif` (`$var`,
`= value`, `!= value`, `= /regex/`), `config errmsg/timefmt` and
`block`/`endblock`. Includes are canonicalised and confined to the route root;
recursion and output are bounded and fail closed; SSI runs before compression
and the WAF response-body gate. Configuration is per route
(`[modules.ssi.routes.<name>]`) and rejects non-static routes, `cache` and
`sub_filter` on the same route at load time. Contract, variables, deviations and
evidence: [`094-ssi-ng22.md`](094-ssi-ng22.md).

**Real verification (differential).** `scripts/e2e/ng22-ssi-nginx-differential-e2e.py`
serves one document root from real **NGINX 1.31.8 (`ssi on`)** and from the
`exyonq` binary and compares status/body/MIME for the directive corpus,
directives split across 4096-byte boundaries, traversal, missing includes,
nested-if divergence, gzip on both sides, cache-conflict rejection and the
bounded fail-closed cases. Result: `NG22_SSI_DIFFERENTIAL_E2E=PASS` (107 checks,
3 documented divergences: nested `if` supported by ExyonQ and rejected by nginx,
missing-include error text, and the bounded limits that nginx does not have).
Unit tests in `core/src/ssi.rs` cover every chunk split position and the
security bounds.

**ESI — OUT (owner direction, 2026-12-04).** ADR-063 replaces ESI in the page
cache with a nonce-safe fragment strategy; no ESI engine is added. The ESI
disposition is therefore **out of scope**, not pending: the product does not
promise an ESI engine. NG-22 remains `IN PROGRESS` only until the owner signs
off the implemented SSI scope.

**Alternatives** (build-time includes, `sub_filter`, `mirror`) remain documented
but are **not** SSI equivalence; the `sub_filter` evidence is
`scripts/e2e/ng22-sub-filter-e2e.py`.

**Acceptance.** ESI is recorded as **OUT**; the row stays **IN PROGRESS** only
for the owner's written signoff of the SSI scope. It is not a ❌ refusal: SSI is
implemented and differentially verified, and a decision memo is ready in
[`../releases/0.9.4-parity-declaration.md`](../releases/0.9.4-parity-declaration.md).

## NG-23 — WASM plugin API: stable and versioned — **DEFERRED to 0.9.5 (owner option c, 2026-12-28)**

**Decision owner 2026-12-28 (option c):** NG-23 is deferred to 0.9.5 and moved
to `Roadmap 0.9.5.md` with its ID and acceptance criteria. It is **not**
implemented or accepted as parity in 0.9.4. Offline verification remains
available: versioned WIT with `scripts/gates/wit-contract-gate.sh` in CI,
mandatory `PluginLimits` (fuel/epoch/memory), artifact identity and Ed25519
signatures with `PluginTrust` revocation (`ring` 0.17), and `exyonqctl plugin
verify` (20/20 on three platforms, 2026-12-26). Server `[wasm]` config/trust-store
wiring, startup/reload loading, dispatch hook, SDK/WIT guest examples and real
server E2E remain pending in 0.9.5. The F8a gate counts the row as
`DEFERRED (0.9.5)` (`deferred=1`), not as open or implemented.
Record: [`../releases/0.9.4-decision-NG23-option-c.md`](../releases/0.9.4-decision-NG23-option-c.md).
Details: [`092-wasm-plugin-api-v1.md`](092-wasm-plugin-api-v1.md).

Contract to reach (the row closes only when all four exist):

1. **Versioned interface.** `wasm/wit/exyonq-plugin.wit` is the source of truth;
   its package version follows SemVer (`exyonq:plugin@MAJOR.MINOR.PATCH`).
   Breaking ABI change → major bump; the host refuses a guest whose `@major`
   does not match. A contract gate hashes the WIT and fails when it changes
   without a version bump.
2. **Artifact signatures.** A plugin artifact carries a manifest with a
   SHA-256 and an Ed25519 signature; the loader verifies it before
   instantiation (unknown key → refuse to load, never warn-and-run).
3. **Per-plugin limits.** Fuel, epoch deadline and a memory/table ceiling are
   mandatory: no plugin runs with host defaults. Limits are configuration, with
   deny-by-default for a plugin that does not declare them.
4. **Published docs.** `docs/architecture/092-wasm-plugin-api-v1.md` plus the
   SDK (`addon-sdk`) examples; the WIT comment names the compatibility policy.

## OL-07 — Hot restart / binary upgrade — **IMPLEMENTED (0.9.4)**

Implemented as a supervisor-driven blue-green upgrade: `SIGUSR2` closes the old
listeners (SO_REUSEPORT hands new connections to the successor), drains admitted
HTTP requests and live WebSocket tunnels without a fixed deadline, then exits
`0`. Details and the two real E2E journeys: [`093-hot-restart.md`](093-hot-restart.md).

Original contract: `exyonqctl upgrade` (or supervisor `SIGUSR2`) starts the new binary,
hands over the listening sockets (inherited descriptors or `SO_REUSEPORT` with
the same address set), drains the old generation (stop accepting, let in-flight
HTTP and live WebSocket tunnels finish within their deadline), then exits the
old process. Acceptance test: a live WebSocket tunnel survives the upgrade and
the new binary answers new requests; a failed handover leaves the old process
serving (fail-closed).

## Owner response (2026-11-30): AP-06 and NG-22 stay open

The owner **rejected closing AP-06 and NG-22 as definitive exclusions** with the
evidence available at that point. `PROPOSED` therefore means *open proposal,
not accepted refusal*, and neither row may be reported as implemented or
decided until its contract is met.

- **AP-06 — CGI.** Keep three scopes separate instead of folding them into one
  refusal: (1) generic CGI execution, (2) user isolation (`suexec` equivalent),
  (3) running either inside ExyonQ. The owner authorizes evaluating a FastCGI
  external adapter as a supported integration and accepts that privileged
  execution does not have to live in the core, but requires both generic CGI
  and per-user isolation to be demonstrated before the row closes. Acceptance:
  real non-PHP CGI programs; GET/POST; body and CGI variables; `PATH_INFO`;
  errors; timeout; cancellation; process cleanup; isolation between two users.
  No concrete impossibility is recorded: the product request path spawns no
  processes and has no `setuid`/`suexec` code in `core/`, `crates/`,
  `modules/` or `cli/`, so the gap is implementation cost plus a
  security/product decision, not an async-model contradiction.
- **NG-22 — SSI/ESI.** Separate SSI from ESI and start with a testable SSI
  contract comparable to NGINX: includes, variables, conditionals, directives
  split across chunks, errors, limits, traversal and cache/compression
  behaviour. A partial delivery must be reported as partial; build-time
  includes, `sub_filter` and `mirror` are alternatives, not equivalence
  evidence for SSI/ESI. There is no SSI/ESI parser in the tree today.

The rows stay `❌ PROPOSED` (open) until the owner accepts a scope; no parity
claim is added.

## What this ADR changes in the matrices

`docs/compat/compatibility-scope-v1.md` gets a **Residual rows (F8a)** section
that records the open AP-06 progress, the owner-rejected NG-22 refusal and the
OL-06 documented path.
`TOTAL_COMPAT_PROMISE` stays **FORBIDDEN** until the owner signs the parity
declaration; nothing here weakens the Gate A rule.
