# 100 — WAF `client_ip` target, byte-exact body matching and split reads

Status: **IMPLEMENTED (0.9.4 / W0)**.

## `client_ip` + `ipmatch`

`[[waf.ruleset.rule]] target = "client_ip"` evaluates the **effective client
IP already resolved by ExyonQ**, not a header supplied by the current client:

- default: the connection peer (`WafRequest::client_ip`);
- `[modules.real_ip]` enabled and the immediate peer inside `trusted`: the
  header configured by `modules.real_ip.header`, resolved right-to-left with the
  nginx trust walk; malformed chains fail closed to the peer;
- untrusted peer: forwarded headers are ignored, so a client cannot spoof the
  address used by `ipmatch`.

Only `operator = "ipmatch"` is accepted for this target; any other operator is
rejected at config load and at compile. The pattern is a comma/space-separated
IP/CIDR list (IPv4 and IPv6). `::ffff:a.b.c.d` is normalized to IPv4 before
matching, so an IPv4 CIDR and an IPv4-mapped peer agree. Missing peer data is
not represented in `WafRequest` (the peer is always known); a malformed trusted
forwarded header falls back to that peer, never to an invented address.

## Byte-exact body/header matching

Native matchers used to convert non-`contains` body/header reads with
`String::from_utf8_lossy`, which rewrites invalid UTF-8 to U+FFFD before a rule
decision. The matcher now keeps two explicit forms:

| Target | Regex form | Other operators |
| --- | --- | --- |
| `path`, `query` | `regex::Regex` (Unicode text; path/query are valid UTF-8) | UTF-8 byte comparisons |
| `body`, `header:<name>` | `regex::bytes::Regex` (linear time, byte semantics) | byte comparisons |
| `client_ip` | not allowed | IP/CIDR match |

Invalid UTF-8 is therefore data, not a replacement character: `\x{FFFD}` does
not match a raw `0xFF` byte, while `(?-u)\xFF` does. UTF-8 valid inputs keep
their previous contains/equals/prefix/suffix behaviour; body regexes are now
explicitly byte-oriented (documented compatibility boundary for the operators
introduced in the same unreleased increment).

All patterns are capped at **8192 bytes**; regex patterns are stricter
(**1024 bytes**) and both regex forms also get a 256 KiB compiled-automaton
limit. The IR uses the same builder as the engine for validation. Contains
remains a bounded window scan (`O(n·m)`, m ≤ 8192) rather than a claim of
linear-time text search; regex is the linear-time form.

## Split reads and inspection limits

`BodyInspectionState` carries the last **64 KiB** of inspected bytes. Native
custom body rules are evaluated on `carry + current read`, while built-in
detectors and CRS keep the exact read so their established per-chunk semantics
do not change. A pattern split across the 256 KiB spool-read boundary is
therefore found, as covered by the real 4 MiB E2E.

The carry is fixed and independent of `max_inspection_body_bytes`, so memory
stays bounded. When the inspection budget is exhausted the engine still applies
`on_inspection_limit` (`block` by default); the decision carries
`inspection_truncated = true` and the host surfaces the limited flag on the
access log. Partial data is never reported as a complete inspection.

### Residual

- A regex match longer than the 64 KiB carry that spans a read boundary is not
  guaranteed to be found. The byte regex itself is linear and bounded; this is
  a streaming-window limit, not a backtracking risk.
- `request_body_complete` custom rules see the final bounded window (carry +
  last read), not an unbounded body copy. Whole-body buffering was rejected to
  keep the memory bound.
- Native rules have no negation operator; unsupported syntax is rejected at
  compile rather than treated as a negative match.

## Evidence

- Unit/engine: `client_ip_ipmatch_uses_resolved_peer_and_normalizes_mapped_ipv4`,
  `body_regex_uses_bytes_without_lossy_utf8`, `body_rule_matches_pattern_split_across_reads`,
  `body_limit_reports_truncated_and_blocks_under_block_policy` (106 WAF lib tests).
- Real E2E: `scripts/e2e/waf-client-ip-ipmatch-e2e.py` (17 checks) and
  `scripts/e2e/waf-body-integrity-e2e.py` (18 checks), plus
  `scripts/e2e/waf-body-http2-e2e.py` for h2 request bodies.
