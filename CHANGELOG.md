# Changelog

All notable changes to ExyonQ are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

```text
P14CLEAN_GITHUB_INITIAL_VERSION = v0.4.0
P14CLEAN_GITHUB_PREVIOUS_LEGACY_VERSION = v0.3.3
P14CLEAN_GITHUB_REUSE_LEGACY_TAGS = NO
P14CLEAN_GITHUB_IMMUTABLE_RELEASE_WARNING_ACK = YES
P14CLEAN_GITHUB_INITIAL_PUBLICATION_STATUS = PRIVATE_ONLY
P14CLEAN_GITHUB_INITIAL_PUBLIC_OPENING = NOT_AUTHORIZED
LATEST_CHANGED = NO
# The two P14CLEAN_GITHUB_INITIAL_* keys are historical metadata for the clean-tree
# bootstrap (v0.4.0). The current release identity is RELEASE_STATUS, generated into
# README/SECURITY/PROJECT_STATUS: VERSION = 0.9.3, PUBLICATION_STATUS = PUBLISHED.
```

This repository is a **clean source tree**. Legacy tags from the previous GitHub repository
(`ExyonQ-Old`, last published lineage ending at `v0.3.3`) are **not** reused here because
GitHub immutable release history for the name `ExyonQ/ExyonQ` blocks recreating those tags.

---

## [Unreleased] — 0.9.4 (F8a residuales estrictos)

### Added
- **F8a alternative evidence:** real E2E for the AP-06 CGI alternative
  (`php-cgi -b` FastCGI through `[[fcgi_pool]]`, `transport = "tcp"`, CGI
  meta-variables observed, non-script file refused) and for the NG-22 SSI
  alternative (`sub_filter` replaces a build marker in `text/html` and leaves
  `text/plain` untouched). Scripts: `scripts/e2e/ap06-cgi-via-fastcgi-e2e.py`,
  `scripts/e2e/ng22-sub-filter-e2e.py`.
- **Docs example gate (Q-13):** the config-example audit now merges a docs
  fragment into a base that omits the `[[route]]`/`[[upstream]]` blocks the
  fragment itself defines, so the stricter duplicate-route-name validation
  (EXQ-14) no longer turns a valid example into a false failure; a
  `plugin.toml` manifest is allowlisted as a non-config example.
- **0.9.4 parity sign-off record:** `docs/releases/0.9.4-parity-declaration.md`
  is the owner sign-off record for the F8a rows (`PARITY_DECLARED = NO`,
  `OWNER_SIGNOFF = PENDING`). `scripts/gates/f8a-residual-gate.sh` (CI,
  integrity gates) fails when a residual row has an unknown status, when the
  declaration says YES without an accepted sign-off, when the owner signs with
  PROPOSED/IN PROGRESS rows, or when a tracked document claims declared parity
  before the sign-off exists.
- **NG-23 artifact identity:** plugins load through a `plugin.toml` manifest
  that pins the `.wasm` SHA-256 and ABI; `exyonq_wasm_host::verify_artifact` /
  `WasmPlugin::load_artifact` refuse a digest mismatch, path traversal, missing
  manifest or foreign ABI before Wasmtime compiles the module. The WIT contract
  gate also fails when the host ABI constant drifts from the WIT package
  version. Ed25519 artifact signatures remain pending.
- **OL-07 hot restart (blue-green binary upgrade):** `SIGUSR2` drains admitted
  work, closes the listening sockets (SO_REUSEPORT gives new connections to the
  successor), keeps live HTTP requests and WebSocket tunnels alive until they
  finish, then exits `0`. `SIGTERM`/`SIGINT` keep the bounded 30 s shutdown.
  New real E2E journeys: `scripts/e2e/ol07-hot-restart-e2e.py` and
  `scripts/e2e/ol07-websocket-drain-e2e.py`; ADR-093 documents the supervisor
  procedure and its limits.
- **NG-23 WASM plugin contract:** mandatory per-plugin limits in
  `exyonq-wasm-host` (`PluginLimits`: fuel, epoch deadline, linear-memory
  ceiling). A plugin is never loaded with host defaults; zero/incomplete limits
  are a load error and the memory ceiling is enforced by the engine's pooling
  allocator (a guest that grows past it traps). The WIT package is now a pinned
  contract: `scripts/gates/wit-contract-gate.sh` fails when
  `wasm/wit/exyonq-plugin.wit` changes without a SemVer bump (wired into the
  security workflow with its own selftest).
- **OL-06 app-server proxy patterns:** validated examples for Puma (Rack),
  gunicorn/uWSGI, Node.js and Tomcat/Jetty under `packaging/config/`.
- **ADR-091** records the F8a residual decisions: AP-06 (CGI) and NG-22 (SSI)
  are PROPOSED design-decided refusals with documented alternatives; NG-23 and
  OL-07 carry their implementation contracts.

## [Unreleased] — external 0.9.3 audit remediation

Fixes for the externally reported audit of 0.9.3. Per-finding status, evidence
and the items that stay open are in
[`docs/security/remediation-0.9.3-external-audit.md`](docs/security/remediation-0.9.3-external-audit.md).

### Fixed
- **WAF abuse on full-dispatch routes (EXQ-02):** `respond`/`redirect`/`rewrite`
  routes forced full dispatch past the only gate that charged the abuse quota,
  so `[waf.abuse]` never applied to them. The dispatcher now charges exactly
  one judgement per request on every path.
- **`.htaccess` fail-open (EXQ-22):** standard bracket flags (`[L]`,
  `[R=301,L]`) and the `<IfModule>` wrapper are accepted, and startup refuses
  to serve a site whose overlay cannot compile instead of publishing it without
  its ACLs.
- **nginx `try_files` at runtime (EXQ-23):** `fallback_rewrite`, `try_uri` and
  `try_uri_dir` were emitted by the migrator and never read; a static miss now
  rematches once to the fallback target with the query preserved.
- **WAF logging (EXQ-07):** identical violations from one decision are logged
  once, and header/body-phase lines carry the access event's `request_id`.
- **HTTP/1 head contract (EXQ-11, EXQ-12):** HTTP/1.1 without exactly one
  non-empty `Host` returns `400`; an over-cap single header returns `431` on
  Hyper and on the wire path instead of a silent connection reset. The Host
  rule also removed the now-stale `CRS-920290-t1` parser exclusion: the CRS
  differential keeps `failures=0/4628` with 32 evidence-backed exclusions.
- **CLI and validation (EXQ-14, EXQ-18, EXQ-19):** `exyonqctl config geoip
  check` accepts `-c`; a route listed twice in one `[[server]]` is rejected;
  a configuration with no logging sinks reports `EXY-CONFIG-0017` with the
  enabled sinks to choose from.
- **`export-schema` (EXQ-09, partial):** the JSON Schema lists every documented
  top-level section and marks its nested coverage as partial.

- **Module response ceiling (EXQ-05):** the body that crosses
  `[modules].response_body_limit_bytes` is aborted at the limit instead of being
  fully collected and then rejected, and the dispatcher now routes
  `sub_filter`/`mirror`/`slice` routes through the module pipeline exactly as the
  connection layer already declared. ADR-083 records that the ceiling applies to
  bodies the module chain collects, not to streaming transforms.
- **Unsupported `htpasswd` hashes (EXQ-06):** `$apr1$`, `$6$`, `{MD5}`, … log the
  user and scheme on file load (never the hash) instead of only failing the
  login.
- **`proxy_pass`/`ProxyPass` URI part (EXQ-24):** the nginx and Apache
  importers emit a `break` rewrite that replaces the location prefix, so
  `/api/x` with `proxy_pass http://b/v1/` reaches the backend as `/v1/x`
  (trailing slashes normalized, no `//`); the reverse-proxy profile accepts a
  URI-bearing `proxy_pass`.

### Changed
- `README.md` WordPress image PHP 8.5.13 (was 8.5.12) (EXQ-21).
- `PROJECT_STATUS.md` current-state prose matches the published `0.9.3` status,
  and `readme-release-version-gate.sh` rejects prose that contradicts the
  generated `PUBLICATION_STATUS` block (EXQ-17).
- `docs/compat/COMPAT_NGINX.md` records that `try_files` executes at runtime.

## [0.9.3] — FastCGI diagnostics, ACME/H3 SNI, GeoIP and the F-13 gate

```text
VERSION = 0.9.3
PUBLICATION_STATUS = PUBLISHED (signed tag v0.9.3 on S; C = patch commit c2a64f6, S = b0d25ed; GitHub Release, binaries, packages and multi-arch images verified by digest; record in docs/release/v0.9.3.md)
TAG = v0.9.3 on S (signed annotated tag; see docs/release/v0.9.3.md)
BASE_TAG = v0.9.2
DEPENDENCY = wasmtime =51.0.0 (0.9.2 shipped =49.0.5; includes the 49.0.6 fix for RUSTSEC-2026-0566..0572)
ADVISORIES = RUSTSEC-2026-0566 .. RUSTSEC-2026-0572, cleared by the bump; none waived
RELEASE_NOTES = docs/release/v0.9.3.md
PENDING_OWNER = cosign/attestation layer (not implemented in 0.9.3)
```

### Added

- Native offline GeoIP country support (issue #112): the new `exyonq-geoip`
  crate reads any GeoLite2-Country-shaped MMDB into memory, and the top-level
  `[geoip]` table (`enabled`, `database`, `reload_interval`, `on_missing_db`)
  feeds country lookups in the route/WAF plan. There is no `provider` field:
  MaxMind GeoLite2, IP2Location LITE DB1 and DB-IP Country files work as long
  as they expose the standard country fields. Country entries reuse the
  existing access precedence (`country:XX` in `access.allow`/`access.deny` or
  in ordered `access.rules`; deny wins, a non-empty allow list is an
  allowlist, and the 64/128 ceilings stay on IP/CIDR entries). Country policy
  fails config validation unless `geoip.enabled` is true and a database is
  configured; lookups never call a network service, a replaced file is re-read
  after `reload_interval`, and a failed reload keeps the previous database.
  Access logs gain `country`/`continent`, WAF rules accept a `country` target,
  and `exyonqctl config geoip check --ip` diagnoses a lookup.
- F-13 compile-time gate for the Competitive Frontier H1 dataplane: the `cfd`
  feature stays OFF in default builds, and `exyonq serve` now rejects
  `EXYONQ_COMPETITIVE_H1_DATAPLANE` with an explicit error before touching
  config or ports instead of silently ignoring the request. The opt-in path
  ships the F-13 dataplane E2E scripts and wire-parity tests.
- FastCGI pools are probed at startup and structural reload as the service
  user; failures log the pool, endpoint, `errno`, OS error and a PHP-FPM
  ownership hint instead of leaving only a generic `502`. Per-pool
  `connect_failures`/`waiters` metrics and `exyonqctl fastcgi check` expose the
  same diagnosis offline.
- `[modules].response_body_limit_bytes` configures the response ceiling for
  the cross-cutting module pipeline. Known-size bodies above it stream
  uncollected; unknown-size bodies above it return `413` with the limit in the
  body and log, instead of the historical generic `500 module error`.
- `tls.acme` is honored on every `[[server]]` block, not only the first: each
  block orders, renews and publishes its own certificate, and two ACME blocks
  sharing a `tls.cert` are rejected instead of racing on one file.
- HTTP/3 listens accept several TLS blocks on one `listen`; the `s2n` provider
  loads every pair and selects the certificate by client SNI (the first block
  stays the default). The `quiche` provider still serves only the first pair
  and logs a warning.

### Fixed

- `exact = true` routes now outrank regex and suffix matches, so a single-file
  exception is no longer shadowed by a generic `^/(.+)\.html$` redirect
  (issue #91). `dump-ir` re-emits every set arm of `match`, including `regex`,
  `exact`, `suffix`, header matchers and `listen_port`.
- A route defined in an include but not listed by any `[[server]].routes` now
  raises `EXY-CONFIG-0016` naming the fragment; `--strict` turns it into a
  failure (issue #90).
- Access events report the listener scheme, so a TLS request logs
  `protocol=https` instead of the hardcoded `http` (issue #89).
- `exyonqctl status`/`reload` explain a missing control socket and exit `4`;
  `reload` validates the config first, prints the TOML diagnostic and exits `3`
  without contacting the server (issue #92).
- `exyonq validate` names the exact replacement for the file it was given and
  the 0.11.0 removal release (issue #88).
- The package now ships the corrected healthcheck script, environment example,
  service and timer, and `packaging/config/ratelimit-waf.toml.example` validates
  with the real binary (issues #81 and #83).
- Logging/retention, CLI deprecation and route-order guides are published as
  `docs/architecture/080`–`082`, with the module body ceiling in `083`
  (issue #87).
- Access events now carry the request `host`, and WAF violation events carry
  `client_ip`, `host`, `method`, `path` and `user_agent`, so a violation can be
  attributed to a site and correlated with its access line without inferring it
  from the path (issue #84).
- The packaged healthcheck discovers the active `php*fpm*` unit instead of
  hardcoding a versioned unit name, accepts an exact unit override, optionally
  probes the PHP-FPM Unix socket, and lists the candidates it considered when it
  fails (issue #81).

### Security

- The native WAF now blocks Java expression-language / OGNL / Struts2-WebWork
  remote-execution shapes (`@java.lang.Runtime@`, commons-io reflection,
  `com.opensymphony.webwork.`/`xwork2`, `getRuntime().exec(`, OGNL
  `#name=@class` assignments, `#_memberAccess`, `X-Cmd-Response`, JNDI
  `jndi:ldap|rmi|dns` and reflective `Class.forName(`) through new
  `EXY-CMD-1003`–`1012` rules, including percent-encoded forms after
  normalization. A private report (2026-11-12) showed the probe falling through
  to the backend and returning 5xx with no `waf violation` line; the request is
  now rejected with `403` before the upstream and the violation names the rule
  and field. Every 5xx response also emits one correlated `server error
  response` line with the internal `request_id`, so a 5xx is no longer
  triageless.
- `wasmtime` 51.0.0 ships (0.9.2 had 49.0.5; the 49.0.6 patch cleared
  RUSTSEC-2026-0566 through
  -0572; no advisory is waived. This is the only dependency change in the patch,
  so the 0.9.2 artifacts that embed 49.0.5 are superseded rather than patched.
- The local verification of this patch (toolchain, wasm-host and workspace
  checks, `cargo deny`/`cargo audit`, gates) is recorded in
  `docs/release/v0.9.3.md`. Publishing, tagging and the stability declaration
  are **NOT EXECUTED**: they require the owner's authorization.

## [0.9.2] — binaries in the GitHub Release, images in GHCR and the Docker Hub mirror

```text
VERSION = 0.9.2
PUBLICATION_STATUS = BINARIES_IN_GITHUB_RELEASE_V0.9.2_AND_GHCR_AND_DOCKERHUB_IMAGES_VERIFIED_BY_DIGEST
TAG = PUSHED, ANNOTATED AND SSH-SIGNED (v0.9.2 -> tag object 648cf617 -> audit seal 4e3338a)
TAG_SIGNATURE = EXYONQ_RELEASE_TAG_SSH_V2, principal exyonq-release, verified
ARTIFACT_SIGNATURE = SHA256SUMS.txt.sig (SSH, namespace file), verified
DOCKERHUB_MIRROR = PRESENT (digest copy of both GHCR indexes, 2026-11-20)
GITHUB_RELEASE = v0.9.2 (10 artifacts incl. the COMPAT matrix + release-manifest.json + SHA256SUMS.txt + compliance files; SHA256SUMS covers every asset except the sums file)
COMPAT_MATRIX = COMPAT_MATRIX_v0.9.2.md (measured from the release binaries: macOS arm64, Linux arm64, Linux amd64; P1_OPEN=0 P2_OPEN=0)
STABILITY = NOT_DECLARED (cosign layer absent, CI on the tag pending, owner sign-off pending)
PREVIOUS_PUBLIC = 0.9.1
BASE_TAG = v0.9.1
RELEASE_NOTES = docs/release/v0.9.2.md
```

> **Published, Docker Hub mirror included.** Tag `v0.9.2` is on `origin`, both
> multi-arch images are live in GHCR (`exyonq` and `exyonq-wordpress`) and
> verified by immutable digest on native amd64 and arm64, and the GitHub
> Release `v0.9.2` carries the nine checksummed artifacts plus
> `SHA256SUMS.txt`, `release-manifest.json`, `THIRD_PARTY_NOTICES.md` and
> `sbom.cdx.json` (`INTEGRITY_VERIFIED=YES`). The workflow's `github-release`
> job never ran because it depends on `dockerhub-mirror`, which failed closed
> without the `DOCKERHUB_USERNAME`/`DOCKERHUB_TOKEN` repository secrets (run
> `44404288845`), so the Release was created from that run's artifacts with the
> job's layout. The mirror itself was completed out of band on 2026-11-20 with
> `scripts/release/mirror-to-dockerhub.sh`: a digest copy, not a rebuild, so
> each `docker.io/exyonq` index is byte-identical to its GHCR source.
>
> | Image | Index digest | `linux/amd64` | `linux/arm64` |
> | --- | --- | --- | --- |
> | `exyonq:0.9.2` (GHCR and Docker Hub) | `sha256:52ee58c28cab478633bcd098cebe22b82b8c536b7395223470992ae29e53713f` | `sha256:76c152a8c3895a43eba9565c20daeb3b6ccb907aac2173cec9b2af4c0de9fb9a` | `sha256:ae17cc15c4c41b382a92b6654be35f7cb663ebf982648b77d5d7ca47f6e46d61` |
> | `exyonq-wordpress:0.9.2` (GHCR and Docker Hub) | `sha256:a0b139c3e75aa1f69b918d6b41595e79b611873d8d0aa020f447fe5ecef4b7f8` | `sha256:2dbd6995178c71cb00186c7951e6ef7aa36a567866218edb3a367f393d24940b` | `sha256:61103d6a57df207b774c83b2d09833db1cdde95d79a09e51f8405e6d3d347edd` |

### Stability

0.9.2 is **not declared stable**. The stability declaration in
`docs/release/v0.9.2.md` promises the config compatibility V1 surface and the
three importer matrices measured from the published binaries on macOS arm64,
Linux arm64 and Linux amd64 (NGINX 79/13/5/21, Apache 0/1/0/17, OpenLiteSpeed 9
fields, `P1_OPEN=0 P2_OPEN=0`, `RESULT=PASS COMPAT_MATRICES_GATE`). It explicitly
does **not** promise total nginx/Apache substitution, runtime behaviour of an
imported config, or anything outside the declared corpora. The SSH signature
layer was added on 2026-11-19: tag `v0.9.2` (object `648cf617…`) and
`SHA256SUMS.txt.sig` verify against `security/signing/`, while
`verify-checksums.sh` keeps printing `AUTHENTICITY_VERIFIED=NO` because it
verifies integrity only. Stability stays undeclared: the cosign layer that the
trust policy requires for an official release is absent, the CI run on the tag is
pending and the sign-off belongs to the owner.

This is the first 0.9.x changelog entry; 0.9.0 and 0.9.1 are documented in
`docs/release/v0.9.0.md` and `docs/release/v0.9.1.md`.

### Added

- **L4 stream proxy (`[[stream]]`, NG-20).** Raw TCP/UDP forwarding to a
  named upstream with weighted round-robin and per-connection / per-source
  affinity, fail-closed validation and restart-only reload. MySQL 8.4, Redis
  and QUIC-UDP verified end to end on native Linux amd64 and arm64. See
  `docs/architecture/072-l4-stream.md`.
- **WordPress cache invalidation as a normal plugin.** The integration is
  loaded through the standard plugin lifecycle instead of as a must-use plugin.
  (`ab0e166`)
- **SSH v2 artifact signatures.** Release verification now supports the SSH
  signature format and the release signer trust policy. This is release
  tooling, not a change to the HTTP server. (`4956073`)
- **Artifact-bound OL-04/OL-03 E2E.** A dedicated workflow and negative control
  bind the tested binary hash to the evidence logs. (`731da56`, `524b0d3`)

### Fixed

- **OL-03 OpenLiteSpeed readiness.** The comparison waits for OLS to answer
  HTTP instead of treating an open TCP port as ready, and asserts only the
  documented `perClientConnLimit` contract. (`9550d7e`)

### Security

- **Security audit 2026-11-07 (H-01…H-10).** H-01: removed release notes that
  documented a `allow_sensitive` static option that does not exist. H-02: the
  H1/H2, bounded static-range and benchmark paths share a 64 MiB request-body
  budget and answer `413` before materializing more. H-03: `x-forwarded-host`,
  `x-forwarded-port`, `x-real-ip` and `forwarded` are no longer forwarded
  upstream, so a cached response cannot replay client-supplied forwarding
  metadata to the origin. H-04: the default WAF policy is `mode = "block"`,
  inspects up to 64 MiB and blocks when the inspection budget is exhausted
  (previously `monitor`/1 MiB/`log_and_allow`, which left a body tail
  uninspected). H-05: the quiche provider no longer enables HTTP/3 0-RTT.
  H-06: the security workflows pin `cargo-audit 0.22.2`, `cargo-deny 0.20.2`,
  `cargo-about 0.9.0` and `cargo-cyclonedx 0.5.9` and no longer mask failures
  with `|| true`. H-07: the wire parsers reject control characters and
  `raw_upstream` validates its target before writing. H-09: SNI wildcards match
  a single label and patterns are validated. H-10: static file cloning reports
  an error with `500` instead of panicking.
- H-06 tag/bundle signing is **not** implemented: it needs a release key and
  owner authorization.

### Changed

- **Per-route request-body limit.** `[[route]].max_request_body_bytes` answers
  `413` before WAF inspection and upstream dispatch, so it bounds both body
  materialization and WAF inspection CPU for that route; routes without it keep
  the shared 64 MiB proxy bound.
- WAF/OL-05 evidence records the final revalidation and reCAPTCHA v3 status;
  the positive v3 path still requires a real v3 key. (`38fdb74`)
-  Release evidence for the 0.9.1 image status and security audit was updated
  after the 0.9.1 release. (`4cdad85`)
- Workspace product version **0.9.1 → 0.9.2**; release-manifest and signing
  allowlists accept 0.9.2; packaging defaults use 0.9.2.
- The CI job invokes the OL-03 comparison against
  `litespeedtech/openlitespeed@sha256:91ca324386be3fe8cd91591112dbdd8e41af48cccbe4a48e3e8673a2921c8504`;
  the launcher and the comparison reject mutable tags.

### Verification

- E2E workflow run `42331859740` completed successfully on `731da56`; artifact
  `ol04-ol03-artifact-evidence` (30,759 bytes, 54 files) reported
  `RESULT=PASS OL04 OL03 ARTIFACT_BOUND`.
- H-03/H-04 real E2E on 2026-11-07: `scripts/e2e/sec-h03-cache-forwarded-e2e.sh`
  PASS (two clean requests after the poisoned one do not hit the origin again;
  no `evil.example` in the forwarded request) and
  `scripts/e2e/sec-h04-waf-body-tail-e2e.sh` PASS against real CRS v4.25.0
  (`aabf675f`): benign bodies reach the origin and a 942100 payload at the tail
  of a 64 KiB and 2 MiB body (debug build) and of 2 MiB, 8 MiB and 64 MiB
  bodies (release build) is blocked with no `EXY-LIMIT-BODY-001`.
- Observed cost of full-body inspection on the development arm64 host, release
  build: 2 MiB ≈ 1.4 s, 8 MiB ≈ 5.4 s, 64 MiB ≈ 66 s per request. Size
  `max_inspection_body_bytes` to the largest body the protected routes accept.
- Route-body-limit E2E (`scripts/e2e/sec-h04-route-body-limit-e2e.sh`): a 64 MiB
  body on a 2 MiB route answers `413` in well under a second with zero origin
  hits, while the same body on the unset route is still inspected and accepted;
  the 2 MiB boundary stays `200` and a 942100 tail stays `403`.
- Release workflow [`44404288845`](https://github.com/ExyonQ/ExyonQ/actions/runs/44404288845)
  on tag `v0.9.2` → audit seal `4e3338a`: `security-release`,
  `compliance-artifacts`, the three build targets, both `package deb/rpm` jobs,
  `checksums`, `docker` and `docker-wordpress` **success**;
  `dockerhub-mirror` **failure** (missing repository secrets) and
  `github-release` **skipped**.
- Docker Hub mirror executed on 2026-11-20 with
  `scripts/release/mirror-to-dockerhub.sh --version 0.9.2` (exit 0,
  `DOCKERHUB_MIRROR=VERIFIED`): both `docker.io/exyonq` indexes were copied
  from the GHCR index digests and re-read, and `docker buildx imagetools
  inspect` confirms identical index, `linux/amd64` and `linux/arm64` digests on
  both registries with no `:latest`.
- `bash scripts/verify-release-audit.sh 0.9.2` → `RELEASE_AUDIT_GATE=PASS`,
  `audit-v0.9.2.md @ 64b8388`, exit 0.
- `SHA256SUMS.txt` of the `checksums` artifact: 10/10 `OK`.
- Published binaries report `product_version=0.9.2`, `source_tag=v0.9.2`,
  `source_revision=4e3338a…` on both architectures; the published images pass a
  digest-pinned E2E (`--version`, `validate`, static `200`/`404`, `USER=nonroot`,
  clean stop) on native amd64 and arm64, and
  `scripts/gates/wordpress-container-e2e.sh` passes against the published
  WordPress digest on arm64.
- Tag signature: `v0.9.2` is annotated but unsigned; the audit gate binds the
  tag to the audited commit without asserting a signature.
- **glibc floor differs per architecture in the 0.9.2 artifacts.** The x86_64
  build job used `ubuntu-latest` (Ubuntu 26.04, glibc 2.42) while arm64 used
  `ubuntu-24.04-arm` (glibc 2.39); the amd64 tarball aborts on Ubuntu 24.04 with
  `GLIBC_2.42 not found`. The GHCR images are unaffected (Wolfi). The workflow
  now pins `ubuntu-24.04` for the x86_64 build.

### Limitations (honest)

- The WordPress **production-site** browser journey (owner's live site) remains
  open. The container-level journey was executed in a real headless Chromium
  (`scripts/gates/wordpress-browser-e2e.sh`) against the published WordPress
  digests on amd64 and arm64: installer, login, `wp-admin`, logout and anonymous
  cache miss/hit, `BROWSER_JOURNEY=PASS steps=10` on both.
- The positive reCAPTCHA v3 path remains **NOT EXECUTED** without a real v3 key;
  it needs `OL04_RECAPTCHA_V3_SITE_KEY`, `OL04_RECAPTCHA_V3_SECRET` and a fresh
  `OL04_RECAPTCHA_V3_TOKEN` for action `challenge` (score ≥ 0.5).
- No Windows build is produced, by policy.
- NGINX/Apache/OpenLiteSpeed compatibility remains the documented scope; this
  draft does not claim total parity.

---

## [Unreleased]

### Notes

- Public **v0.4.11** published on exyonq-github (see below). Do not create `v0.3.x`, `v0.2.x`, or `v0.1.x` tags in this repository.

### Added

- **L4 stream hardening:** `[[stream]]` gains `max_connections_per_ip` (per-remote-IP
  concurrency, enforced on accept before any relay) and `[stream.access]`, the AP-05
  policy from routes (`allow`/`deny` lists, ordered `rules`, `country:XX` with GeoIP,
  no `methods`). A rejected peer is closed before a backend connection exists. See
  `docs/architecture/087-l4-stream-hardening.md`.
- **Multiple TCP listeners:** every distinct `[[server]] listen` now gets its own
  socket in production (the test-only `pin_listen` helper had collapsed the config
  to the primary address), including its own TLS acceptor with that listener's
  certificates. See `docs/architecture/090-multi-listen.md`.
- **HTTP/3 per-listener sockets:** `http3_listen` is no longer limited to the first
  `[[server]]` block. A new global `[http3] listen` sets the QUIC endpoint for the
  TLS listeners, any block may override it per listener, and every host of one TCP
  listen shares a single UDP socket with SNI certificate selection (QUIC is UDP, so
  it may reuse the TCP port). See `docs/architecture/086-http3-shared-listeners.md`.
- **AP-05 route ACL:** `[[route]] access` supports `allow`/`deny` IP/CIDR entries, ordered first-match `rules`, an HTTP-method allowlist, and a UTC `schedule` (including overnight windows). For the list form, `deny` wins and a non-empty `allow` list is an allowlist. Denials return `403` before auth/content dispatch and are rechecked after internal rewrites. Common Apache `Require ip`/`method` and `Order`/`Allow`/`Deny` forms, nginx `allow`/`deny` with exact first-match order, and `.htaccess` `Require ip`/`method` now map to the same policy; unrepresentable forms fail closed.

### Fixed

- The benchmark regression gate now measures the PR candidate and its base commit
  on the **same runner** (baseline built from a `git worktree` in the same job)
  instead of comparing two ephemeral GitHub runners; the gate refuses a
  cross-host pair with `BENCH_REGRESSION_GATE=NOT_EXECUTED reason=different_host`.
  Tolerances gate only the product server (`--product-servers exyonq`); nginx and
  Apache are the normalization reference and are reported as `INFO`, and a
  product cell fails only when its 95% interval is separated from the baseline
  (otherwise `WARN`). `--selftest` replays pass, regression, reference-noise,
  overlapping-interval and cross-host cases. A docs-only PR had been failed by
  comparing an AMD EPYC host with an Intel Xeon host; the same-host A/B (0.9.3 vs
  main) shows no regression (`docs/benchmarks/q12-same-host-2026-11-29.md`).
- The generated release-status block now names the **published** version in
  `PUBLIC_RELEASE` when `PUBLICATION_STATUS = PUBLISHED` (it previously always
  printed `PREVIOUS_PUBLIC_VERSION`, so README said `PUBLIC_RELEASE = v0.9.2`
  next to 0.9.3 being published); `--selftest` covers the published and
  stale-public cases.
- The path named `io_uring` was renamed to the std accept-thread pool it always was
  (`accept_pool_start`/`accept_pool_worker`, `TransportKind::AcceptPool`, log field
  `accept_pool=`); `EXYONQ_ACCEPT_POOL` is the gate and `EXYONQ_IO_URING` remains a
  deprecated alias. No io_uring syscall was ever issued. See
  `docs/architecture/089-accept-pool-naming.md`.
- The static-native dataplane's framing guard now reports "request body exceeds
  content-length" instead of "pipelining unsupported"; the default Hyper path is
  covered by `scripts/e2e/http1-pipelining-e2e.sh` (two pipelined requests, two
  ordered 200 responses).
- `cache_headers.by_mime` now accepts `max_age = 0` and emits `Cache-Control: no-cache`; `immutable = true` with zero is rejected.
- Routes with `rewrite` or `redirect` now use the compiled rewrite engine in the full dispatcher, including pattern captures; external redirects preserve the original query unless the replacement declares its own `?`.
- systemd `RuntimeDirectory` and the control socket use `%p`, so the single-instance unit keeps `/run/exyonq` and the two production units get separate `/run/exyonq-http` and `/run/exyonq-sites` paths.

---

## [0.4.11] — published on exyonq-github

```text
RELEASE_AUTHORITY = exyonq-github
PUBLICATION_STATUS = PUBLISHED
PUBLIC_RELEASE = v0.4.11
RELEASE_COMMIT = 37364553677fd9283bebf9e36ea514e4e157ef9a
GITHUB_RELEASE = https://github.com/ExyonQ/ExyonQ/releases/tag/v0.4.11
GHCR = ghcr.io/exyonq/exyonq:0.4.11 @ sha256:d48d8af7f15b874ffaa14cee652e1e7da364b4d53dc234e45b42c9f9e043da4e
GHCR_WP = ghcr.io/exyonq/exyonq-wordpress:0.4.11 @ sha256:be578cb4e3eafd7032c904e0fa78195f8d469f23a3d2f4f0957d08cf011883e1
LATEST_CHANGED = NO
TOTAL_COMPAT_PROMISE = FORBIDDEN (Gate A not closed)
```

### Added

- **Apache → ExyonQ equivalent importer** (`exyonq-compat-apache` / `exyonq-compat migrate --from apache`): maps `VirtualHost` static sites plus `Alias`, `Redirect`, safe literal `RewriteRule … [R=…]`, `SSLEngine`+certs, authority-only `ProxyPass`, and PHP-FPM (`ProxyPassMatch` / `FilesMatch`+`SetHandler`) onto existing IR (`static` / `redirect` / `tls` / `upstream` / `fcgi_pool`).
- Phase 0 catalog + scope: `docs/compat/APACHE_DIRECTIVE_CATALOG_V1.md`, `docs/compat/compatibility-scope-v1.md`, `compat/apache/APACHE_STATIC_VHOST_MVP.md`.

### Changed

- Workspace product version **0.4.3 → 0.4.11** on this lab integration line (Cargo/CLI/`--version` identity for the 0.4.11 cut).
- Release tooling allowlists accept **0.4.11** (retaining 0.4.0–0.4.10).
- Proxy raw upstream: connect timeout / idle probe / checkout-within-budget (P4/P5 path; kit re-cell pending).
- HTTP/3 provider dependency: yanked `s2n-quic-h3` path replaced with `tachyon-quic` so the workspace resolves.

### Limitations (honest)

- Still **REJECTED_UNSUPPORTED**: `Require env/group/expr`, `Satisfy any`, `ErrorDocument`, `ProxyPassReverse`, regex `RewriteRule`/`RewriteCond`, `Include` expansion. Basic `AuthType`/`Require valid-user` and common IP/method ACLs are migrated.
- No “full Apache substitution” claim until Gate A corpus on Netcup AMD64 + Oracle ARM64.
- Official AMD64 P4/P5 confirm cells after campaign binary rebuild remain **pending**.

---

## [0.4.3] — private release (published on exyonq-github)

```text
RELEASE_AUTHORITY = exyonq-github (not this lab worktree)
PUBLICATION_STATUS = PRIVATE_V043_RELEASE_COMPLETE
PUBLIC_OPENING = NO
PUBLIC_RELEASE = v0.4.3
RELEASE_COMMIT = 3a8af75dd0939e5aae2f4d09b842573499e15a1c
EXYONQ_GITHUB_POST_RELEASE_HEAD = 22b20dfcce6718a0cad64938436af87e27ff383e
GITHUB_RELEASE = https://github.com/ExyonQ/ExyonQ/releases/tag/v0.4.3
GHCR = ghcr.io/exyonq/exyonq:0.4.3 @ sha256:ab02b5ffc3d54407a56b6edbb318d80a077da0f431970984408d82415217f2e5
LATEST_CHANGED = NO
PRODUCTION_SIGNING_EXECUTED = YES
SSH_TAG_SIGNATURE_STATUS = PASS
COSIGN_BLOB_SIGNATURE_STATUS = PASS
COSIGN_OCI_SIGNATURE_STATUS = PASS
```

### Changed

- Workspace product version **0.4.2 → 0.4.3** (Cargo/CLI/`--version`/packaging identity).
- Release tooling allowlists accept **0.4.3** while retaining supported 0.4.0–0.4.2 identities.
- Integrity corrections (Changeset A/B): remove implicit benchmark API response cache and retire `EXYONQ_BENCH_CACHE_HEADERS` response-header injection.
- HTTP/3 POST body collected before proxy dispatch (correctness).
- Productive endpoint-set IR + weighted endpoint selection (WRR); OPEN-002 eligible==1 Multi→Single collapse.
- Authoritative NO-SMOKE real E2E suite and Basic Product Completeness qualification path.
- R3 fixed-rate P4 dual-arch competitive result: **PARITY** (evidence-backed; not a superiority claim).
- Governance: security/governance SoT, integrity triad, PMZ scanner/hooks, release-audit infra, RUSTSEC-2026-0222 waiver register for Wasmtime **45.0.2** (`VULNERABILITY_FIXED=NO`, revisit v0.4.4).

### Security

- `docs/security/audit-v0.4.3.md` freeze-track audit executed (release evidence).
- RUSTSEC-2026-0222 remains **unfixed** (`VULNERABILITY_FIXED=NO`) and **waived for v0.4.3 only** (`WAIVED_FOR_V043=YES`; Wasmtime 45.0.2; expiry/review **v0.4.4**).

### Limitations (honest)

- No Kubernetes controller, Helm, or CRD support claimed.
- No full Apache htaccess compatibility claim.
- No open-loop benchmark superiority claim.
- `ghcr.io/exyonq/exyonq:latest` was **not** mutated by this release.

---

## [0.4.2] — private correctness and security maintenance (not published)

```text
P14V042_RELEASE_EXECUTED = NO
PUBLICATION_STATUS = FORBIDDEN
PUBLIC_OPENING = NO
LATEST_CHANGED = NO
BASE_HEAD = 25dcb4e9b323bbb2163c5f28f600175bfe725295
```

### Changed

- OCI/WS6 source revision injection + official fail-closed gate (`unknown` forbidden for official builds).
- Living docs honesty: `v0.4.1` privately published; `v0.4.2` this line.
- TLS PEM parsing via `rustls-pki-types`; remove direct `rustls-pemfile` / RUSTSEC-2025-0134 ignore.
- `serde_json` 1.0.150 → 1.0.151.
- `redis` 0.27.6 → 0.32.7; eliminate transitive `socket2` 0.5.x from the lock.

### Security

- `EXYONQ-SEC-PRIVATE-MATERIAL-ZERO` remains fail-closed.
- Official release builds require canonical 40-hex `EXYONQ_SOURCE_REVISION` (dev may still mark `unknown`).

### Limitations (honest)

- No tag, GitHub Release, GHCR push, `latest` change, or signing in this phase until separate owner close.
- Docker Desktop / Mac results are `LOCAL_ITERATION_ONLY` / `NOT_LINUX_EVIDENCE`.

## [0.4.1] — privately published

```text
P14V041_RELEASE_EXECUTED = YES
P14V041_PUBLICATION_STATUS = PRIVATE_V041_RELEASE_COMPLETE
PUBLIC_OPENING = NO
LATEST_CHANGED = NO
TAG = v0.4.1
FREEZE_HEAD = 43805eb04a79babfbe443e2db4ca0d5b6658c80c
BASE = d326b02b4ebc3b8dd7a8a3dbe7deeab5251d4910 (v0.4.0 freeze)
```

### Changed

- Dependency maturation under `P14V041` with mandatory completion (no convenience deferrals).
- `anyhow` 1.0.103 → 1.0.104.
- `serde` / `serde_derive` 1.0.228 → 1.0.229 (`serde_core` 1.0.229); `serde_json` left at 1.0.150 (no advisory/coupling).
- `bytes` 1.12.0 → 1.12.1 (hot path; dual-arch perf evidence required before release authorize).
- `notify` 7.0.0 → 8.2.0 (no `9.0.0-rc`); reload / htaccess watchers validated locally.
- `socket2` direct product usage unified on 0.6.x (`0.6.5`); `exyonq-platform-linux` migrated from 0.5.x (`set_nodelay` → `set_tcp_nodelay`). Transitive third-party `socket2` 0.5.10 may remain.
- GitHub Actions: `actions/cache` → v6.1.0 SHA-pinned; `actions/setup-go` → v7.0.0 SHA-pinned; remaining admitted active Actions SHA-pinned (including `dtolnay/rust-toolchain` master tip pin preserving toolchain inputs).

### Security

- `EXYONQ-SEC-PRIVATE-MATERIAL-ZERO` remains fail-closed; ephemeral TLS only.
- `cargo audit` / `cargo deny` advisories gates run per dependency commit; pre-existing `RUSTSEC-2025-0134` (rustls-pemfile unmaintained) unchanged at freeze.
- Notify 8 removes unmaintained `instant` from the lock graph.

### Limitations (honest)

- Private publication only — no public opening, no `latest` mutation.
- Known follow-up for `0.4.2`: OCI builds that omit an injected source revision embed `source_revision=unknown` (fixed under `P14V042`).
- Docker Desktop / Mac results are `LOCAL_ITERATION_ONLY` / `NOT_LINUX_EVIDENCE`.

---

## [0.4.0] — privately closed freeze

Freeze commit: `d326b02b4ebc3b8dd7a8a3dbe7deeab5251d4910`.

### Changed

- Clean repository restart: product workspace version set to `0.4.0`.
- Official addon `core_compat` window widened to `>=0.1.0, <0.5.0` so addons handshake with 0.4.x cores.
- Source publication excludes internal `docs/`, `benchmarks/`, and evidence packs.
- Default allocator remains system; optional jemalloc kept; mimalloc absent.
- Default HTTP/3 provider remains s2n; optional quiche; quinn-legacy rollback.

### Security

- Private keys, cosign private material, and registry credentials must never be committed.
- Artifact/container signing remains owner-gated (not opened by P14V041).
