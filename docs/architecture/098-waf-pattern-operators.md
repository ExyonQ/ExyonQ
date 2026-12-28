# 098 — WAF custom-rule pattern operators (FIX-03/BUG-03)

Status: **IMPLEMENTED (0.9.4 / W0)**. Replaces the earlier literal-only stopgap
described in ADR-097 for FIX-03.

## Decision

`[[waf.ruleset.rule]]` gains `operator`:

| Operator | Matching | Targets |
| --- | --- | --- |
| `contains` (default) | case-sensitive literal substring | path, query, body, header |
| `regex` | Rust `regex` automaton, linear time, no backtracking | path, query, body, header |
| `equals` | exact text | path, query, body, header |
| `begins_with` / `ends_with` | prefix / suffix | path, query, body, header |
| `ipmatch` | IP/CIDR list vs. an IP-valued target | `client_ip`, path, query, header (not body/country) |
| `country` target | ISO alpha-2 code list; `contains`/`equals` only | country |

The default `contains` preserves the previous literal behaviour, so existing
configs do not change meaning; the documented contract now matches the engine.

### Regex bounds

- Pattern length ≤ **1024 bytes** (`MAX_WAF_REGEX_PATTERN_BYTES`).
- Compiled automaton ≤ **256 KiB** (`size_limit` and `dfa_size_limit`).
- `regex` (not `fancy-regex`) is used: it is linear-time and cannot backtrack,
  so a hostile pattern cannot cause catastrophic CPU. Invalid or oversized
  patterns are rejected at config load **and** at snapshot compile.
- Body/header matching uses bytes: regex targets compile `regex::bytes`, so
  invalid UTF-8 is never rewritten to U+FFFD; path/query regexes keep Unicode
  text semantics. Body rules use a 64 KiB carry window to catch patterns split
  across reads. See ADR-100.

### ipmatch

The pattern is a comma/space-separated list of `IpAddr` or `IpNetwork`
(`10.0.0.0/8, 192.0.2.10`). The target value is parsed as an IP; a non-IP value
does not match. It is rejected for `body` (binary, no IP meaning) and `country`
(the target is already a country code). A future `target = "client_ip"` can use
the same operator once that target exists.

## Validation and compatibility

- IR: `operator` is `#[serde(default)]` = `contains`; unknown values fail
  deserialization.
- Config load validates regex syntax/size, ipmatch syntax and operator/target
  compatibility, naming the rule id.
- Engine compile repeats the checks, so programmatic callers cannot bypass
  them.
- The CFD protobuf has no operator field yet; its projection keeps `contains`.
- Native custom rules remain request-phase only (ADR-097); response/connection
  phases are rejected independently.

## Evidence

- Engine tests in `crates/exyonq-waf/src/engine.rs`:
  `operator_regex_matches_bounded_pattern`,
  `operators_equals_begins_ends_and_ipmatch`,
  `invalid_regex_is_rejected_at_compile`, and the legacy
  `custom_pattern_is_literal_not_regex` (default `contains`).
- Config tests in `config/ir/src/waf.rs`:
  default/regex parse, invalid regex, oversized regex, ipmatch-on-country.
- Real E2E `scripts/e2e/fix03-fix04-fix05-waf-config-e2e.py`: literal default
  still blocks `/a.c` only, plus a regex rule that blocks `/admin/42` and not
  `/admin/x`.
