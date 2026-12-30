# ExyonQ security audit — v0.9.4 (pre-release record)

> **Status: NOT RELEASED / NOT SEALED.** This file is the pre-release audit
> record for the 0.9.4 candidate on top of `df5c152` + the release increment
> worktree. It is **not** a release approval: there is no audited commit cell,
> no signed tag, no seal fingerprint and no `PUBLICATION_STATUS = PUBLISHED`.
> `scripts/verify-release-audit.sh 0.9.4` is **NOT EXECUTED/PENDING** until the
> owner authorizes a commit/tag and the formal seal is generated on the exact
> audited commit. Do not cite this draft as a completed release audit.

```text
VERSION = 0.9.4
PUBLICATION_STATUS = NOT_PUBLISHED
BASE_COMMIT = df5c152408c31f39e5f9e11f288b21cf046e264a
AUDIT_STATE = PRE_RELEASE_DRAFT
RELEASE_SEAL = NOT_SEALED
```

## Scope of this candidate increment

- Distribution variant **s2n-only**: optional quiche provider and its
  worktree-local vendor are outside the 0.9.4 workspace, Cargo.lock, Docker
  context and shipped artifacts; the static vendor patch set is limited to
  `s2n-quic-rustls 0.93.0` (hash-pinned crates.io source plus reviewed patch).
  `rustls-openssl 0.4.2` is an unmodified crates.io dependency for `secp521r1`;
  the P-384 hybrid comes from rustls 0.23.49 + aws-lc-rs. `third_party/quiche`
  and the provider source remain untouched in the original dirty worktree for
  owner review.
- **Prototype caveat:** this dependency change was validated in an isolated
  worktree; ADR-045 and the vendor-unsafe policy proposal were not applied.
  `THIRD_PARTY_NOTICES.md` and `sbom.cdx.json` were regenerated from the final
  lockfile (rustls 0.23.49, rustls-openssl 0.4.2, s2n-quic 1.93.0; no
  quiche/boring), and the Docker context now copies only the s2n vendor and
  supplies OpenSSL 4 headers/runtime libraries. Local release binaries and
  local `0.9.4-option-c` server/WordPress images were validated on native Linux
  amd64/arm64 (TLS/HTTP3, regressions, P-521 handshake; not published). The
  Veyra/snapshot and release-identity paragraphs below describe the earlier
  candidate, not this prototype; this draft remains unsealed and is not a
  release approval.
- Dependency remediation already validated on the candidate tree:
  `s2n-quic 1.93.0` (family 0.93.0), `serde_json 1.0.157`,
  `wasmtime 51.0.2` (cranelift 0.138.2), `rustls 0.23.49`.
- Release identity, legal notices, SBOM, packaging and image artifacts aligned
  to `0.9.4` pre-release (`NOT_PUBLISHED`).
- Veyra-tested source snapshot `83e983c50d6885145011782599d5da00465f70a4bb3417179a605e6ae32383e9`
  (1 685 files; quiche/boring/provider excluded); the final distribution
  snapshot adds only the post-Veyra documentation updates to this audit draft
  and the release note (final hash in the release report), and
  `Cargo.lock 7d0423e9…`; package versions are unchanged from `ab7bbd9f…`, only
  two unused direct deps of the non-shipped `eq-agent-ca` crate were removed
  after the first Veyra run. Release binaries rebuilt with that lock are
  byte-identical to the prior binaries; TPN unchanged, SBOM component set
  identical (335 components, 0 quiche; canonical artifact generation
  `6789a25a…`).

## Supply-chain and static checks

| Check | Result | Evidence / limit |
| --- | --- | --- |
| `cargo audit` | **PASS** (0 vulnerabilities; 4 yanked warnings allowed) | advisory DB `bc59f0e1…`; 7 real RUSTSEC IDs corrected; the 8th Veyra audit finding was an aggregate, not a lost advisory |
| `cargo deny check advisories bans sources` | **PASS** | `deny:yanked` warnings remain documented |
| `cargo deny check` (licenses included) | **PASS** | duplicate/yanked warnings non-blocking |
| `cargo audit bin` on release binaries | **PASS** for `exyonq`, `exyonqctl`, `exyonq-compat` | embedded SBOM; 4 yanked warnings |
| private-path / private-material gates | PASS | final tree; see release report |
| Docker local server/WordPress (Wolfi, no publicados) | PASS runtime local: `0.9.4`, rootfs sin third_party/quiche, HTTP 200 + journey HTTP install/login/dashboard/logout | imágenes locales por digest local; sin registro/Scout/firma; navegador real pendiente |
| Veyra standard (1.ª, snapshot 40454f47) | **REJECTED exit 1**, only `cargo-machete` unused-dependency warning on `eq-agent-ca`; no VT002 | `cargo machete` fixed by removing unused `http`/`rustls-pki-types`; no waiver |
| Veyra standard (2.ª, snapshot final 83e983c5) | **ACCEPTED, exit 0** (`report.md` SHA-256 `23303592…`; OK: rustfmt/check/clippy/test/audit/anti-theater/nextest/llvm-cov/deny/machete; Problems: ninguno; geiger INCONCLUSIVE y dylint/semver-checks/veyra-e2e SKIPPED, no absorben E2E) | geiger INCONCLUSIVE, `veyra-e2e` SKIPPED, dylint/semver-checks not installed; no waiver |

## Open security items before release

1. **VT002 / quiche:** the prior candidate's Veyra blocker came from the
   worktree-untracked `third_party/quiche`; that vendor is excluded from this
   s2n-only distribution, but the original worktree still contains it for
   owner review and must remain excluded from any published tree. The first
   final Veyra run reported no VT002; its only rejection reason was the
   `cargo-machete` warning, fixed in the final snapshot. Second-run result:
   **ACCEPTED, exit 0** (`report.md` SHA-256 `23303592…`; OK: rustfmt/check/clippy/test/audit/anti-theater/nextest/llvm-cov/deny/machete; Problems: ninguno; geiger INCONCLUSIVE y dylint/semver-checks/veyra-e2e SKIPPED, no absorben E2E); no waiver is approved.
2. **Agent threat model (eq-agent W2):** the agent privilege decision (D-4),
   rotation/CRL/OCSP, upgrade/rollback and multi-host security review remain
   open; DoD-06/DoD-09 cannot close without them.
3. **Formal release audit seal:** pending owner-authorized commit/tag; this
   draft does not substitute the seal.
4. **Signed release / provenance:** no tag, signature, GHCR image or release
   asset exists for 0.9.4.

## Disposition

The candidate dependency and supply-chain baseline is clean for the seven
known advisories, but **0.9.4 is not a release candidate**: this draft audit is
not signed, DoD-06/DoD-09 gates remain open, and publication, signing, tag and
release are expressly unauthorized in this increment.
