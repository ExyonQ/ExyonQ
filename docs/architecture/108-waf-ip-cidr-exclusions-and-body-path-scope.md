# 108 — WAF IP/CIDR exclusions and body path signature scope

Status: **IMPLEMENTED locally (2026-12-20); WordPress/PHP-FPM/MySQL validation
2026-12-23**. No publication or production deployment is claimed by this record.

## Context

Three 2026-12 reports exposed false positives and one missing exception path in
the native WAF:

1. **WordPress media uploads** (`/wp-admin/async-upload.php`,
   `/wp-json/wp/v2/media`) were blocked with 403. Built-in detectors scanned
   compressed PNG/JPEG file parts as text; an earlier increment fixed this by
   inspecting multipart part headers and non-file text fields only
   (`crates/exyonq-waf/src/multipart.rs`). The 1×1 PNG and 15 KiB JPEG cases
   from the report lacked exact regression coverage.
2. **Geo-blocking `US` would also block Googlebot.** A geo rule (`9100`) blocks
   countries such as `GB`/`SE`; official Googlebot prefixes resolve partly to
   blocked countries. There was no way to exempt a verified crawler CIDR from
   a WAF rule: `[waf.ip].whitelist` is itself a detector (`EXY-IP-1002`, only
   these IPs may pass) and `allow` custom rules never exempt built-in/custom
   rules outside their own native ruleset.
3. **`.htaccess` in a body is not a request for the file.** The Rybbit tracker
   sends article titles in `page_title`; `The .htaccess line that removed every
   ACL — ExyonQ` triggered `EXY-PATH-1002` in the body. A host/path-scoped
   production exclusion mitigated it; the root cause was the full sensitive-path
   signature family running against body text.

## Decisions

### D1 — `[[waf.exclusion]] client_ips` (IP/CIDR-scoped rule exception)

`WafExclusionConfig` gains `client_ips: Vec<String>` (default empty). Each entry
is an IP or CIDR; `MAX_EXCLUSION_CLIENT_IPS = 256` bounds config and matching.
A non-empty list means the exclusion applies only when the **effective client
IP** (after trust-aware `real_ip`/PROXY resolution; never a raw spoofable
header) is inside at least one network. IPv4-mapped IPv6 addresses normalize to
IPv4 before matching, matching `client_ip`/`ipmatch` behavior.

An exclusion still requires a non-empty `rule_ids` allowlist and may combine
`host`, `path_prefix`, `method`, `phases` and `fields`. It is evaluated by
built-in detectors, native custom rules and CRS rules through the existing
`CompiledExclusion::matches` seam; it suppresses only the listed rule IDs, not
the WAF and not other rules. `[waf.ip].whitelist` semantics are unchanged and
documented as a non-empty fail-closed allowlist detector, not a rule exception.

Operational pattern for Googlebot geo-blocking (verified-crawler CIDRs come
from Google's official lists; the product does not bundle or auto-update them):

```toml
[[waf.exclusion]]
host = "example.com"
client_ips = ["81.2.69.160/32"]   # operator-maintained verified-crawler CIDRs
rule_ids = ["9100"]
```

The operator adds `US` to the geo rule only together with this exception (or
another explicit rule exception). Listing a rule ID other than `9100` leaves
the country block in place.

### D2 — body path signatures exclude low-signal file names

For `field == "body"` the built-in path detector uses a narrower signature set:
`EXY-PATH-1001` traversal (`../`, `%2e%2e%2f`, ...) and `EXY-PATH-1002` only for
`/etc/passwd` and `/proc/self/{environ,cmdline,fd}`. `.htaccess`, `.env` and
`id_rsa` remain in the full `EXY-PATH-1002` signature for path, query and header
inspection. SQL injection, XSS, command injection and custom/CRS rules keep
their existing body inspection; a body-only exclusion (`fields = ["body"]`) can
still be configured when authored content must be accepted.

### D3 — WordPress uploads: content-based multipart scope, no cookie auth heuristic

The WAF does not treat a WordPress login cookie as an authorization bypass:
cookies are client-controlled and must not disable inspection. The fix is
content-based — multipart file payloads are not scanned by built-in signature
detectors, while part headers (field name, filename, content type) and non-file
text fields remain inspected. Filenames carrying command injection are still
blocked. WordPress authentication and authorization remain the application's
responsibility; an unauthenticated upload is rejected by WordPress, not by a
WAF cookie rule.

## Evidence

- Unit/integration: `crates/exyonq-waf` (`exclusion`, `detect`, `engine` tests),
  `scripts/e2e/waf-false-positive-fixes-e2e.py`,
  `scripts/e2e/waf-multipart-binary-e2e.py`.
- Config IR: `waf.exclusion client_ips` validation tests in
  `config/ir/src/waf.rs` (valid IP/CIDR, invalid/empty rejected, >256 rejected).
- Reports: `report/waf-false-positive-fixes-20261220.md` and
  `report/waf-validation-20261223.md` (local-only).
- Real WordPress validation 2026-12-23: official `wordpress:php8.5-fpm`
  (WordPress 7.2, PHP 8.5.14) + MySQL 8.4.13, real install/login/nonces,
  async-upload + REST media with PNG/JPEG/chunked PNG, stored-file SHA-256 and
  malicious/unauth controls: 54/54 checks on local macOS, Netcup AMD64 and
  Oracle ARM64 (`scripts/e2e/waf-wordpress-real-e2e.py`).
- Docs: `docs/waf/rules.md`, `docs/waf/configuration.md`.

## Limits

- No production configuration, server, DNS or credentials were touched.
- WordPress validation is against an isolated WordPress 7.2 + PHP-FPM 8.5.14 +
  MySQL 8.4.13 stack (three platforms); no `blog.eqproxy.org`/production
  session was exercised. The tested WAF config has native builtins only and no
  `rules_file` CRS; CRS full coverage (WAF-04/WAF-08) is not claimed.
- Googlebot CIDRs are operator-maintained; the product does not fetch or bundle
  Google's lists.
- Fail2ban thresholds and production exclusion backups are outside this
  repository change.

## CRS multipart follow-up (2026-12-25)

The CRS-enabled WordPress path was validated separately (WAF-04/WAF-08
follow-up; see `report/waf-crs-multipart-fix-20261225.md`). Four multipart
parity defects were fixed in `crates/exyonq-waf`:
`&MULTIPART_PART_HEADERS:<name>` now counts only that part's headers;
non-file multipart fields are exposed in CRS `ARGS`/`ARGS_NAMES`; quoted
`filename` parameters containing `;` are preserved for `FILES`; and negated
operators are applied per collection value. The default native WAF behaviour
documented above is unchanged. This does not claim full CRS coverage or
parity: WAF-04 and WAF-08 remain open.
