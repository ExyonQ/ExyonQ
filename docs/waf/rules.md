# WAF rulesets, detectors, and exclusions

Authority: `crates/exyonq-waf/src/detect/mod.rs`, `exclusion.rs`, `compile.rs`,
`config/ir/src/waf.rs`.

## Ruleset semantics

- `[[waf.ruleset]]` entries are named collections of optional custom rules.
- `id` must be unique; duplicates are rejected at config load.
- `enabled = false` skips that ruleset’s custom rules.
- Built-in detectors are compiled from the default pack (or from optional
  `[waf.ruleset.builtins]` toggles on a ruleset). Last ruleset that supplies
  `builtins` wins at composition time.
- Custom rule IDs must be unique across all rulesets (reject on duplicate).
- Custom `pattern` is interpreted by `operator` (`contains` default, `regex`,
  `equals`, `begins_with`, `ends_with`, `ipmatch`); `target = "client_ip"`
  supports only `ipmatch` and uses the trust-aware effective peer address.
  Native custom rules run in `connection`, the request phases and the
  response phases (`response_headers` / `response_body_chunk`); phase/target
  compatibility is validated at config load and unenforceable combinations are
  rejected (FIX-03/FIX-04). A matching `allow` exempts the rest of its own
  ruleset for the request, including later phases (FIX-02). Body/header/
  response-body regexes are byte-oriented and do not lossy-convert invalid
  UTF-8.
- Signature custom rules may not use `challenge` / `rate_limit` actions
  (abuse-only actions).
- **Vhost/route scope and terminal actions (ADR-109):** each native rule may
  set `hosts` and/or `routes`; a scoped rule applies only when all present
  scopes match the effective host/route (empty = global; a route with no
  explicit rules still inherits globals and its vhost rules). `connection`
  cannot use host/route scope. `action = "redirect"` (with validated `status`
  and static `location`), `action = "status"` (validated status, never 444)
  and `action = "444"` (close without a response) are terminal block actions;
  the first applies before dispatch for request phases and at
  `response_headers` for response overrides. Precedence with coincident
  terminal hits is `444` > `redirect` > `status` > ordinary block; `allow`
  still exempts only its own ruleset. On HTTP/2 and HTTP/3 `444` resets only
  the affected stream; HTTP/1.x closes the connection without response bytes.
- FIX-10 verified mTLS identity targets: `tls.cn`, `tls.san`, `tls.subject`,
  `tls.fingerprint` (aliases `request.auth.tls.*`). They read the verified peer
  certificate captured after the rustls handshake — never a header. Available
  in request phases and (through the carried request view) response phases;
  `connection` rejects them. `ipmatch` is rejected; `tls.fingerprint` accepts `equals` only
  (64 hex characters, `:` separators and uppercase normalized). A request
  without a verified client certificate never matches a TLS target, including
  for `action = "allow"`. Exact mapping, limits and absence semantics:
  `docs/security/tls-hardening.md` §"Client certificate identity — FIX-10".

Reload: rulesets are compiled into an immutable snapshot during Cap013 prepare
and swapped on commit.

### Multipart uploads

Built-in body detectors (`EXY-*` signature rules) inspect every multipart part
header (field name, filename, content type) and the payload of non-file text
fields, but **not** the payload of a file part. A `filename=` part is a file:
scanning compressed PNG/JPEG bytes as text produced a real false positive
(`EXY-CMD-1001` on a WordPress media upload whose PNG happened to contain a
command-looking byte sequence). The file name is still inspected, so a file
named `x;cat /etc/passwd.png` remains detectable. Custom rules and CRS keep
their existing raw-body semantics; the strict multipart parser still rejects a
malformed body with 400 when CRS is loaded.

### Body path signatures (WAF-11)

`EXY-PATH-1002` keeps `.htaccess`, `.env` and `id_rsa` for **path, query and
header** inspection, but not for body text: article titles and analytics
`page_title` values legitimately contain those words. In `body`, the path
family checks only traversal (`EXY-PATH-1001`) and critical system paths
(`/etc/passwd`, `/proc/self/{environ,cmdline,fd}`). SQLi, XSS, command
injection, custom rules and CRS rules keep their normal body coverage; use a
`fields = ["body"]` exclusion for authored HTML when needed.

## Built-in detector toggles

Optional under a ruleset:

```toml
[[waf.ruleset]]
id = "default"

[waf.ruleset.builtins]
sql_injection = "block"      # off | log | block
xss = "block"
path_traversal = "block"
command_injection = "block"
header_anomaly = "log"
bot_ua = "log"

[waf.ruleset.builtins.ip_filter]
enabled = true
whitelist = ["10.0.0.0/8"]
blacklist = ["203.0.113.0/24"]
```

### `[waf.ip]` — global client-IP allow/deny list

The same detector (`EXY-IP-1001` / `EXY-IP-1002`) is configurable at product
level, so an operator does not need a ruleset or an external firewall:

```toml
[waf.ip]
whitelist = ["198.51.100.0/24"]
blacklist = [
  "203.0.113.0/24",
  { ip = "192.0.2.10", until = "2026-11-21T08:30:00Z", reason = "repeated 404 scanning" },
]
```

| Field | Meaning |
| --- | --- |
| entry string | IP or CIDR, no expiry, no reason |
| `ip` | IP or CIDR of an expanded entry |
| `until` | RFC 3339 UTC instant after which the entry stops applying (`Z` or `±HH:MM`) |
| `reason` | Operator note recorded with the violation |

Semantics:

- A declared list is active policy: `[waf.ip]` with entries enables the filter
  even when no `[waf.ruleset.builtins.ip_filter]` is declared. `[waf.ip]`
  entries are unioned with the ruleset lists; blacklist still wins.
- `enabled = false` (whole `[waf]`) turns the filter off; there is no second
  switch on `[waf.ip]`.
- Expiry: an expired blacklist entry stops blocking. A non-empty whitelist is
  **fail-closed**: an expired allow entry stops allowing, and a client outside
  the list is still rejected (`EXY-IP-1002`).
- **This is not a rule-exemption mechanism.** A non-empty whitelist admits only
  the listed IPs and rejects every other client; it does not suppress a custom,
  geo or CRS rule that matches a whitelisted IP. To exempt verified crawler
  CIDRs from a specific rule (for example geo rule `9100`), use
  `[[waf.exclusion]] client_ips = [...] rule_ids = ["9100"]` below.
- The violation log line carries `ip_entry=Some(WafIpEntryEvidence { list: …, entry: …, reason: … })`,
  so the matched list entry and the operator reason are auditable.
- Invalid IP/CIDR, a non-RFC 3339 `until` or an empty `reason` fail
  `exyonq validate` (fail-closed).
- Metrics: `exyonq_waf_ip_filter_entries{list,state}` (gauge, `active`/
  `expired` at scrape) and `exyonq_waf_ip_entry_hits_total{list,entry}`
  (blacklist matches; capped like the rule series, overflow counted in
  `exyonq_waf_ip_entry_hits_labeled_dropped_total`).
- The CFD projection carries only the network text: TTL and reasons stay
  host-side.

Custom-rule `target = "client_ip"` is still **not** implemented; the issue's
list scope is covered by `[waf.ip]` and `builtins.ip_filter`.

### Defaults when enabled and no builtins table

| Detector | Default action |
| --- | --- |
| SQL injection | Block |
| XSS | Block |
| Path traversal | Block |
| Command injection | Block |
| Header anomaly | Log |
| Bot UA | Log |
| IP filter | Off (empty) |

## Built-in rule IDs (current implementation)

| Rule ID | Family | Phase / input |
| --- | --- | --- |
| `EXY-SQL-1001` | SQLi | path/query/body (normalized) |
| `EXY-SQL-1002` | SQLi | path/query/body |
| `EXY-SQL-1003` | SQLi | path/query/body |
| `EXY-XSS-1001` | XSS | path/query/body |
| `EXY-XSS-1002` | XSS | path/query/body |
| `EXY-XSS-1003` | XSS | path/query/body |
| `EXY-PATH-1001` | Path traversal | path/query/body |
| `EXY-PATH-1002` | Sensitive paths | path/query/header full; body only `/etc/passwd`, `/proc/self/{environ,cmdline,fd}` |
| `EXY-CMD-1001` | Command injection | path/query/body |
| `EXY-CMD-1002` | Shell binaries | path/query/body |
| `EXY-CMD-1003` | Java `@java.lang.Runtime@` / `@ProcessBuilder@` static access | path/query/body (normalized) |
| `EXY-CMD-1004` | `@org.apache.commons.io.` reflection | path/query/body (normalized) |
| `EXY-CMD-1005` | Struts2/WebWork `com.opensymphony.webwork|xwork2.` | path/query/body (normalized) |
| `EXY-CMD-1006` | `getRuntime().exec(` chain | path/query/body (normalized) |
| `EXY-CMD-1007` | OGNL `#name=@class` assignment | path/query/body (normalized) |
| `EXY-CMD-1008` | OGNL internals (`@ognl.`, `#_memberAccess`) | path/query/body (normalized) |
| `EXY-CMD-1009` | `X-Cmd-Response` exfiltration header | path/query/body (normalized) |
| `EXY-CMD-1010` | JNDI injection (`jndi:ldap|rmi|dns`, `javax.naming.`) | path/query/body (normalized) |
| `EXY-CMD-1011` | Reflective `Class.forName(` | path/query/body (normalized) |
| `EXY-CMD-1012` | `ProcessBuilder(` construction | path/query/body (normalized) |
| `EXY-HDR-1001` | Header anomaly | missing/empty User-Agent |
| `EXY-HDR-1002` | Header anomaly | header value > 8 KiB |
| `EXY-BOT-1001` | Bot UA | User-Agent patterns |
| `EXY-BOT-1002` | Bot UA | User-Agent patterns |
| `EXY-IP-1001` | IP filter | client IP blacklisted |
| `EXY-IP-1002` | IP filter | client IP not in whitelist (when whitelist non-empty) |
| `EXY-LIMIT-BODY-001` | Inspection limit | body budget exhausted under Block / LogAndAllow |

Known good-bot substrings (bot detector allow): `googlebot`, `bingbot`, `slurp`,
`duckduckbot`, `facebookexternalhit`, `twitterbot`.

Normalization: URL-decode within a bounded budget (including double-encoding)
before pattern match. Body scan uses lossy UTF-8 so binary bodies are not
silently skipped.

## Exclusions

```toml
[[waf.exclusion]]
host = "example.com"
path_prefix = "/upload"
method = "POST"
rule_ids = ["EXY-XSS-1001"]
```

| Selector | Behavior |
| --- | --- |
| `host` | When set, must match request host |
| `path_prefix` | Matches exact path or `prefix + "/" + remainder` only |
| `method` | When set, must match |
| `phases` | Optional phase allowlist; empty means all phases |
| `fields` | Optional evidence-field allowlist (`body`, `query`, `path`, `header:<name>`); empty means all fields |
| `client_ips` | Optional IP/CIDR allowlist (max 256 entries); empty means all clients; non-empty requires the trust-aware effective client IP to be inside at least one network. IPv4-mapped IPv6 normalizes to IPv4. |
| `rule_ids` | Required non-empty allowlist of rule IDs to suppress |

Verified-crawler exception for a geo rule (for example Googlebot prefixes when
`US` is added to geo rule `9100`; the operator maintains the official CIDR list):

```toml
[[waf.exclusion]]
host = "example.com"
client_ips = ["81.2.69.160/32", "2001:db8::/32"]
rule_ids = ["9100"]
```

`client_ips` scopes the suppression to the listed rule IDs; it does not exempt
other rules such as SQLi, XSS or command injection. A malformed entry, an
empty entry or more than 256 entries fails config validation.

Properties:

- Scoped: suppresses listed rules only; does **not** disable the WAF.
- Empty `rule_ids` rejected at config; at runtime empty lists match nothing.
- Generation-bound via compiled snapshot.
- Not a generic bypass switch.
- Prefer a body-only, phase-scoped exclusion for authored HTML:

```toml
[[waf.exclusion]]
path_prefix = "/wp-admin"
method = "POST"
phases = ["request_body_chunk", "request_body_complete"]
fields = ["body"]
rule_ids = ["EXY-XSS-1001", "EXY-XSS-1002", "EXY-XSS-1003", "EXY-XSS-1004"]
```

This leaves query/header XSS, SQL injection, path traversal, command injection
and every unexcluded route enforced on the same request. It is not a whole-route
bypass and does not exempt an authenticated attacker from those families.

## Multiple matching rules

Hits are aggregated; signature `Block` wins over weaker signature actions when
enforce applies. Exclusions remove individual rule hits before aggregation.
