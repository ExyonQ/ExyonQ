# Unsafe metrics: method and limits

This note defines how ExyonQ measures its memory-safety surface and how to
reproduce the numbers. It does not redefine the policy: ADR-045 is the
authority for where `unsafe` is allowed, and
`docs/governance/unsafe-baseline.txt` records the ratcheted debt.

## Command

```bash
bash scripts/security/unsafe-metrics.sh .
```

Read-only. It prints `key=value` lines plus a per-file table. The script uses
the same construct regex as `scripts/gates/unsafe-allowlist-gate.sh`, so the
totals and the gate agree.

## Current baseline (2026-11-28)

```text
files=635
lines=216392
unsafe_constructs=71
unsafe_blocks=70
unsafe_block_lines=381
unsafe_block_code_lines=306
unsafe_block_pct=0.1414
files_with_unsafe=19
allowlist_constructs=44
outside_allowlist_constructs=27
```

Five packages contain `unsafe`: `exyonq-core`, `exyonq-mod-static`,
`exyonq-linux-ffi`, `exyonq-platform-linux` and `exyonq-cfd-dataplane`.
The other 51 packages have none.

Re-run the command before quoting these numbers; the tree moves.

## Method

- **Files**: tracked `*.rs` (`git ls-files`), including tests, benches and the
  fuzz workspace. Untracked and ignored files are excluded.
- **Constructs**: occurrences of `unsafe` followed by `{`, `fn`, `impl`,
  `trait` or `extern`. Comments and strings are not stripped, so prose such as
  "unsafe" is excluded by the regex (no following keyword) but a string that
  literally contains `unsafe {` would count. The gate has the same property.
- **Blocks**: `unsafe { ... }` pairs matched by brace counting.
- **Block lines**: first line of `unsafe {` through its matching `}`,
  inclusive. Braces, blank lines and comments inside the block count.
- **Block code lines**: the same span minus blank lines and lines whose first
  non-space characters are `//`. It still includes the `unsafe {` and `}`
  delimiters and every statement. This is the stable figure: documenting a
  block with a `SAFETY` comment moves the raw span but not the code lines.
- **Percentage**: `unsafe_block_code_lines / lines`. This is why the headline
  is "~0.14% of lines sit inside an `unsafe` block", not "0.14% of the code is
  dangerous".

## Limits

- It is a **line proxy**, not a risk score. A 19-line `sendfile` block and a
  one-line `libc::close` weigh differently.
- Nested blocks would be counted twice; the tree has none today.
- It does **not** count `unsafe` inside dependencies (`tokio`, `hyper`,
  `rustls`, `std`), which is present and outside our control. ADR-045
  explicitly forbids claiming "zero unsafe in the binary".
- `cargo-geiger` is `INCONCLUSIVE` on this workspace (coverage warnings), so
  its counts are a lower bound; this script is the repeatable local metric.
- Zero published CVEs is not evidence of safety: ExyonQ is young and has not
  received external security research.

## What the number does not cover

Safe Rust removes data races, out-of-bounds access, use-after-free and
double-free from the code outside `unsafe`. It does not remove logic bugs:
path traversal, SSRF, request smuggling, authentication mistakes or XSS are
still possible in a fully safe Rust proxy. The 27 ratcheted constructs outside
the FFI capsule (`sendfile`, `openat2`, `write`, `setsockopt`, `flock`, static
serve) are exactly where a memory bug could still live, and they are the first
review target.
