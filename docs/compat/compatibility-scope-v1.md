# Compatibility scope V1

**Status:** active for the ExyonQ 0.9.x cut
**Rule:** offline importers only — ExyonQ never reads Apache/NGINX config at runtime.

## Declared sources

| Source | Crate / CLI | Maturity |
| --- | --- | --- |
| NGINX | `exyonq-compat-nginx` / `exyonq-compat migrate --from nginx` | Tier1/2 + static/proxy/fastcgi MVPs |
| Apache httpd | `exyonq-compat-apache` / `exyonq-compat migrate --from apache` | **Equivalent map** (static + redirect + TLS + proxy + PHP-FPM) |
| OpenLiteSpeed (throttle fragment) | `exyonq-compat-openlitespeed` / `exyonq-compat ols-throttle` | OL-03: one `perClientConnLimit` block → `[modules.ratelimit.client]`; unknown/multiple blocks fail closed; not a full OLS importer |

## Apache equivalent importer (Gate A precursor — not Gate A)

In scope for successful TOML emit when product IR already exists:

- Global `Listen` / `<VirtualHost …>`
- `ServerName`, optional `ServerAlias`
- `DocumentRoot` + optional `DirectoryIndex` → static route
- `Alias` → extra static routes
- `Redirect` / safe literal `RewriteRule … [R=…]` → redirect routes
- Patterned `RewriteRule` (`$1..$9`, `[L]`/`[R=…]`/`[NC]`) → `match.regex` + `rewrite` rule (ADR-048 / NG-02)
- Minimal `RewriteCond` (`%{REQUEST_URI|HTTP_HOST|QUERY_STRING|HTTP:Header}`, AND) → `rewrite.when`
- `SSLEngine` + cert/key → `[[server]].tls`
- Authority-only `ProxyPass` → `[[upstream]]` + proxy route
- `ProxyPassReverse <local-path> <remote-url>` → `[[route.location_rewrite]]` (F3-R20: `Location`/`Content-Location`/`URI`)
- PHP-FPM via `ProxyPassMatch` / `FilesMatch`+`SetHandler` → `[[fcgi_pool]]` + fastcgi route
- `Require ip` / `Require method` / `Require all granted|denied` / `Require not ip`, plus common `Order`/`Allow`/`Deny` forms → `[[route]] access`; exact order that cannot be represented is rejected

## NGINX access ACL

Server/location `allow` and `deny`, including `all`, map to ordered
`[[route]] access.rules`; nginx first-match ordering is preserved.
`satisfy any` is not representable and fails closed.

Still **REJECTED_UNSUPPORTED** (blocks clean migration until product grows):

- `ErrorDocument`; `Require env/group/expr`, `Require` beyond
  `valid-user`/`ip`/`method`/`all`/`not ip`, and `Satisfy any`
- Advanced rewrite: `RewriteCond [OR]` / `!` / unlisted vars / flags `QSA|PT|END|…`; `RedirectMatch`
- `satisfy any` and arbitrary cross-module directive ordering remain out of scope
- `ProxyPass` with upstream path, balancers, variables
- `Include` / `IncludeOptional`
- Unknown directives (never silent)

Product communication until Gate A closes: never claim “full Apache substitution”. See [APACHE_DIRECTIVE_CATALOG_V1.md](APACHE_DIRECTIVE_CATALOG_V1.md) and [compat/apache/APACHE_STATIC_VHOST_MVP.md](../../compat/apache/APACHE_STATIC_VHOST_MVP.md).

## Residual rows (F8a / 0.9.4)

Decision record: [`docs/architecture/091-f8a-residual-decisions.md`](../architecture/091-f8a-residual-decisions.md).
Statuses: `❌ PROPOSED` needs the owner's acceptance before the row closes;
`❌ ACCEPTED`, `✅ DOCUMENTED` and `✅ IMPLEMENTED` are terminal; `IN PROGRESS`
has open work. Enforced by `scripts/gates/f8a-residual-gate.sh`, and the sign-off
record is [`docs/releases/0.9.4-parity-declaration.md`](../releases/0.9.4-parity-declaration.md).

| Row | Residual | Status | Alternative / evidence |
| --- | --- | --- | --- |
| AP-06 | CGI / `suexec` | **❌ PROPOSED** | CGI runs behind a FastCGI adapter (`fcgiwrap`) reached with `[[fcgi_pool]]`; no per-request fork or setuid in ExyonQ |
| OL-06 | App servers (Rack/WSGI/Node/Java) | **✅ DOCUMENTED** | Reverse-proxy pattern + `X-Forwarded-*`; validated examples `packaging/config/appserver-{rack,wsgi,node,java}.example.toml` |
| NG-22 | SSI (`mod_include`) / ESI | **❌ PROPOSED** | Build-time includes, or `sub_filter`/`mirror`; ADR-063 already replaced ESI in the page cache |
| NG-23 | Stable WASM plugin API | **IN PROGRESS** | Versioned WIT (`exyonq:plugin`) + contract gate, mandatory per-plugin limits, artifact digest/ABI identity (ADR-092); Ed25519 signatures pending |
| OL-07 | Hot restart with live WebSockets | **✅ IMPLEMENTED** | `SIGUSR2` drain-and-exit with SO_REUSEPORT handover; real E2E keeps an HTTP request and a live WebSocket across the upgrade (ADR-093) |

`TOTAL_COMPAT_PROMISE` stays forbidden for Apache/NGINX until the parity
declaration is signed by the owner, even when every row above is closed.

## TOTAL_COMPAT_PROMISE

**FORBIDDEN** for Apache and NGINX until the corresponding gate corpus passes on Netcup AMD64 and Oracle ARM64.
