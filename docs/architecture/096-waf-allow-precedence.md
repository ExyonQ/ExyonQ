# 096 — WAF custom-rule precedence: `allow` as a per-ruleset exemption (FIX-02/BUG-02)

Status: **IMPLEMENTED (0.9.4 / W0)**. Fixes BUG-02: before this change every
`block` hit won over a matching `allow` hit, so a ruleset could not express
“block US+Windows, allow US+Linux”.

## Decision

Custom WAF rules are evaluated **in source order, per phase, per ruleset**:

1. Built-in detectors run first and are **never hidden** by a custom `allow`
   rule. They are the product's baseline protection; a user rule may not
   silently disable them.
2. A matching custom `allow` rule in a **native ruleset** records an exemption
   for **that ruleset** in the request's WAF transaction and stops evaluating
   the remaining native rules of that ruleset — in the current phase **and in
   every later phase of the same request**.
3. Rules evaluated **before** the allow rule keep their effect. Evaluation is
   source-ordered, so an `allow` placed after a matching `block` does not
   retroactively forgive it. Place exemption rules before the rules they are
   meant to exempt.
4. A block produced by a previous phase is already enforced by the host (the
   request is rejected at that phase); a later `allow` cannot clear it. In the
   same phase, the strongest action still wins (`block` before `allow`).
5. The exemption is scoped to **one ruleset**:
   - other native rulesets are **not** exempted;
   - the ruleset's CRS rules (`rules_file`) are **not** exempted — the CRS
     boundary is preserved;
   - ACL/auth, htaccess, per-route limits and every other host policy are
     untouched;
   - built-in detectors are untouched.
6. The exemption is **per request**, carried in
   [`exyonq_waf_api::WafTransactionState`]. It is created for the request and
   dropped with it, so keepalive requests and multiplexed HTTP/2 streams never
   observe each other's exemptions. A `connection`-phase `allow` is scoped to
   connection admission only (there is no request yet and nothing is carried
   into the requests served on that connection).

The allow rule is recorded as a violation with action `Allow`, so audit and
`x-waf-rule` evidence name it.

This mirrors ModSecurity's phase-1 `allow` intent without copying its immediate
interception implementation: the engine decides from the whole hit set, so the
rule is expressed as an ordered early stop plus per-ruleset transaction state.

## Config example (acceptance case)

```toml
[waf]
enabled = true
mode = "block"

[[waf.ruleset]]
id = "geo-policy"

# Allow first: it exempts US+Linux from the later country block.
[[waf.ruleset.rule]]
id = "EXY-ALLOW-US-LINUX"
pattern = "Linux"
target = "header:user-agent"
action = "allow"
phases = ["request_headers"]

[[waf.ruleset.rule]]
id = "EXY-BLOCK-US"
pattern = "US"
target = "country"
action = "block"
phases = ["request_headers"]
```

With `country:US` from the configured MMDB, a Linux User-Agent is allowed and a
Windows User-Agent is blocked by `EXY-BLOCK-US`. The example assumes the client
address reaches WAF with its real identity (trusted `[modules.real_ip]` when a
trusted proxy supplies `X-Forwarded-For`).

Cross-phase example: an `allow` in `request_headers` also exempts the same
ruleset's `request_body_chunk`, `response_headers` and `response_body_chunk`
rules for that request. It does not exempt a second `[[waf.ruleset]]`, even when
that ruleset declares an identical block rule.

## Security consequences

- `allow` is an explicit **trust boundary**: it can skip that ruleset's rules
  for the matching request (including the later phases). Rules must be reviewed
  like a WAF exclusion, scoped as narrowly as the matcher allows, and are always
  audited by rule id.
- Built-in detectors cannot be bypassed with a custom allow rule; operators who
  need to whitelist a known-safe client use the documented `[waf.exclusion]` or
  IP allowlist instead.
- CRS rules keep running for the same phase and for later phases: an `allow`
  never widens into “skip the whole WAF”.
- A broad allow rule (for example “all Linux”) intentionally exempts every
  later rule of its own ruleset for that request; this is why precedence is
  documented and tested.

## Evidence

- Unit (`crates/exyonq-waf/src/engine.rs`):
  - `allow_rule_exempts_later_block_rule`
  - `block_before_allow_is_not_forgiven`
  - `allow_rule_does_not_hide_builtin_detectors`
  - `allow_in_header_phase_exempts_same_ruleset_in_body_phase_only`
  - `allow_in_one_ruleset_does_not_stop_other_rulesets_in_same_phase`
  - `allow_exemption_does_not_leak_to_next_request`
  - `response_allow_exempts_same_ruleset_body_phase`
- E2E: `scripts/e2e/fix02-waf-allow-exemption-e2e.py` starts the real binary
  with the example policy and the tracked MMDB: US+Linux → `200`,
  US+Windows → `403`, no-allow control → `403`, and the same policy across a
  keepalive connection and an HTTP/2 multiplexed client proves the exemption is
  not shared between requests.

## Limits

- The exemption never overrides a block from a previous phase; the request was
  already rejected. It is a forward-looking exemption, not a retroactive one.
- CRS rules (including the same ruleset's `rules_file` rules) are deliberately
  not exempted by this contract.
- `x-waf-rule` is present on the Hyper reject path; the raw wire fast path has a
  separate pre-existing gap (its formatter does not emit the header). The rule
  id is still in the decision/audit path.
