# OWASP CRS subset profile declared for ExyonQ 0.9.4

**Status: declared subset for the 0.9.4 WAF-08 option (i), 2026-12-27.** This
profile is **not** OWASP CRS parity and does not promise full CRS coverage.
WAF-04 (CRS complete, PL>1, remaining families, CRS file management) remains
deferred to **0.9.5** by D-1. This document fixes the profile against which the
0.9.4 results are measured; it does not turn the scope gaps into passes.

## Pinned reference

| Item | Pinned value |
| --- | --- |
| OWASP CRS | `v4.25.0`, commit `aabf675fcfc5e489b424b844e6c9f1b39802df69` |
| Corpus | `scripts/gates/fixtures/crs-v4.25.0-corpus.json`, 4 628 cases, SHA-256 `1fb44865af1691e6f92bab41a2690d41c684c4ec9c38f6022edde7309ecb4c54` |
| Reference engine | `owasp/modsecurity-crs@sha256:873ce68a658d2e3b61484a8a24d215f7d15456e7ce5aec5e7114bf000d743365` (ModSecurity `libmodsecurity.so.3.0.17`, nginx `1.30.6`) |
| Exclusions | `scripts/gates/fixtures/ol05-exclusions.json`, **32** evidence-backed parser/reference differences; no product defect may be added |
| Differential gate | `scripts/gates/crs-diff-gate.sh` (block + `CRS_DRY_RUN=1`) |
| CI workflow | `.github/workflows/crs-diff.yml` (pinned fetch + block + dry-run) |

## Declared 0.9.4 profile

- **Paranoia level:** PL1 (the pinned reference image defaults to
  `BLOCKING_PARANOIA=1`); **PL2+ is not declared in 0.9.4**.
- **Inbound anomaly threshold:** 5 (`inbound_threshold = 5` in the
  differential; `0` is only the IR default when a ruleset omits it, so a
  deployment claiming this profile must set it explicitly).
- **Body inspection in the profile:** `waf.max_inspection_body_bytes = 16 MiB`
  (`16777216`) for the multipart/WordPress CRS E2Es. The differential harness
  sets **1 MiB** (`1048576`) on both ExyonQ and ModSecurity to match the
  reference request-body limit; the corpus maximum body is 66 505 bytes, so
  this does not change the observed decisions. The IR default is 64 MiB; that
  default is **not** the declared CRS profile.
- **Built-in native detectors:** off during the CRS differential (CRS rules
  alone decide); the native `EXY-*` detectors are tested separately and are not
  part of CRS parity.
- **Supported CRS constructs:** the loader subset documented in
  `crates/exyonq-waf/src/crs.rs` and `docs/waf/configuration.md` (operators,
  transforms, chained rules, anomaly scoring, `skip`/`skipAfter`, TX
  collections, multipart part headers and file-part semantics as covered by
  the parity tests). Unsupported constructs are reported in `CompileStats`,
  never silently treated as a match.
- **Actions in the CRS subset:** `redirect:` and `status:` in CRS `SecRule`
  text are reported as ignored CRS actions; they are not emulated by the CRS
  loader. Native-rule `redirect`, `status` and `444` actions are implemented
  separately for native rules (ADR-109) and are not part of this CRS profile.
- **Out of this profile (WAF-04/0.9.5):** PL>1, remaining CRS families,
  `SecAction` phases, CRS file management/versioning and full parity claims.
  `PARITY_DECLARED` stays `NO` until the owner signs the final declaration.

## Evidence recorded 2026-12-27

Local, final 0.9.4 release binaries (`--version` = `exyonq 0.9.4`):

| Platform | Binary SHA-256 | Mode | Result |
| --- | --- | --- | --- |
| Netcup AMD64 | `71e4258b…` | block | `failures=0/4628`, `excluded_with_evidence=32/4628`, `excluded_unsupported=0` |
| Netcup AMD64 | `71e4258b…` | dry-run | `failures=0/4628`, `would_block=3900`, `violations_949110=3900`, `decisions_log=20061` |
| Oracle ARM64 | `9014f9c6…` | block | `failures=0/4628`, `excluded_with_evidence=32/4628`, `excluded_unsupported=0` |
| Oracle ARM64 | `9014f9c6…` | dry-run | `failures=0/4628`, `would_block=3900`, `violations_949110=3900`, `decisions_log=20061` |

Logs: `report/evidence/dod04-f8a-20261227/{netcup,oracle}/crs-{block,dry-run}.log`.
The run used the CRS checkout at `aabf675f…`, the same corpus hash and the
digest-pinned ModSecurity image above.

**CI evidence:** GitHub Actions run
[46301214443](https://github.com/ExyonQ/ExyonQ/actions/runs/46301214443)
(workflow `CRS differential (OL-05)`, push to `main`, head `df5c152`,
conclusion `success`, 2026-11-29) ran block + dry-run with binary
`9e9561867579dfcaeb466266443cb7b0c12b179d4120384d45049fd99d203f2f`: block
`failures=0/4628` and `excluded_with_evidence=32/4628`; dry-run
`failures=0/4628`, `would_block=3900`. That run validates the committed base
`df5c152`; it does **not** cover the uncommitted 0.9.4 worktree, so the CI
clause for the worktree remains pending until a commit/push is authorized and a
new run is recorded. The stale comment in `scripts/gates/crs-diff-gate.sh`
saying the workflow never ran in CI is corrected by this record; the gate's
current status on this worktree is the local evidence above plus the pending
CI run.

## Falsification / non-claims

- `failures=0/4628` is evidence for this pinned corpus and profile only; it is
  not a statement that all OWASP CRS rules/families/paranoia levels work.
- 32 exclusions remain; each has evidence in `ol05-exclusions.json`. The gate
  fails if an exclusion stops matching, so they cannot silently hide drift.
- The older `docs/waf/operations.md` text citing 33 exclusions and the old
  `ol05-crs-verify.sh` threshold are historical; the current fixture has 32.
