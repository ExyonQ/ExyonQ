# 091 — 0.9.4 (F8a) residual decisions: CGI, app servers, SSI, WASM plugins, hot restart

Status: **DRAFT — decisions marked PROPOSED need owner acceptance**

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

## AP-06 — CGI / `suexec` — **PROPOSED ❌ decided by design**

**Decision.** ExyonQ does not implement a forking CGI runner or `suexec`
privilege separation. The async, bounded, single-binary server contract
(no per-request fork, no setuid transition, bounded body/write budget) is
incompatible with the CGI process model, and the niche is already covered by a
declarative shim.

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

**Real verification:** `scripts/e2e/ap06-cgi-via-fastcgi-e2e.py` starts
`php-cgi -b` (PHP 8.5 CGI/FastCGI), serves a real `.php` script through
`[[fcgi_pool]]` with `transport = "tcp"` and asserts `200` with
`method=GET uri=/hello.php?x=1` from the CGI meta-variables; a `.txt` file in
the same document root is refused with `403`. Result in this increment:
`AP06_CGI_FASTCGI_E2E=PASS`.

**Acceptance.** Owner accepts the ❌; then the COMPAT row becomes
`❌ decided — CGI via FastCGI shim` and the roadmap row closes. The E2E above
proves the alternative, not the refusal itself.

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

## NG-22 — SSI (`mod_include`) — **PROPOSED ❌ decided by design**

**Decision.** No SSI parser and no ESI fragment engine. ADR-063 already replaced
ESI in the page cache with a nonce-safe fragment strategy; adding an SSI/ESI
inclusion language inside the response path would break the streaming/bounded
response contract and duplicate the cache-correctness problem.

**Alternative.** Use build-time includes (static site generation) for template
composition, and `sub_filter`/`mirror` for the runtime cases that genuinely need
substitution. The validated OL-06 proxy examples live in
`packaging/config/appserver-{rack,wsgi,node,java}.example.toml` and are checked by
`scripts/gates/config-examples-validate.sh`. `exyonq-compat` never imports `ssi` directives today and reports
them as unsupported, which is the fail-closed behaviour we want to keep.

**Real verification:** `scripts/e2e/ng22-sub-filter-e2e.py` proxies a real
HTML origin and replaces a build marker at the edge
(`200`, `BUILT_AT_THE_EDGE`, marker gone) while `text/plain` from the same
origin is untouched (MIME-scoped). Result in this increment:
`NG22_SUB_FILTER_E2E=PASS`.

**Acceptance.** Owner accepts the ❌; COMPAT row becomes
`❌ decided — build-time includes or sub_filter/mirror`.

## NG-23 — WASM plugin API: stable and versioned — **IN PROGRESS (implementation)**

Progress in 0.9.4: items 1 and 3 are implemented and gated — versioned WIT with
`scripts/gates/wit-contract-gate.sh` in CI, and mandatory `PluginLimits`
(fuel/epoch/memory) enforced by the engine. Item 2 (artifact signatures) is
pending. Details: [`092-wasm-plugin-api-v1.md`](092-wasm-plugin-api-v1.md).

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

## What this ADR changes in the matrices

`docs/compat/compatibility-scope-v1.md` gets a **Residual rows (F8a)** section
that records the AP-06 / NG-22 ❌ decisions and the OL-06 documented path.
`TOTAL_COMPAT_PROMISE` stays **FORBIDDEN** until the owner signs the parity
declaration; nothing here weakens the Gate A rule.
