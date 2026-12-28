# ExyonQ — Project Status (canonical)

```text
DOCUMENT = PROJECT_STATUS.md
DOCUMENT_ROLE = CANONICAL_PROJECT_STATUS
AUTHORITY = SOLE for the current release identity and public-release state
```

<!-- BEGIN RELEASE_STATUS (generated from RELEASE_STATUS; do not edit) -->
VERSION = 0.9.4
PUBLICATION_STATUS = NOT_PUBLISHED
PREVIOUS_PUBLIC_VERSION = 0.9.3
PUBLIC_RELEASE = v0.9.3
RELEASE_NOTE = docs/release/v0.9.4.md
AUDIT_NOTE = docs/security/audit-v0.9.4.md
<!-- END RELEASE_STATUS -->

## Current state

- The workspace version is **0.9.3** and it **is published**: signed tag
  `v0.9.3`, GitHub Release with 13 assets, multi-arch GHCR and Docker Hub
  images. The publication record is `docs/release/v0.9.3.md`.
- The latest public release is **v0.9.3**; the previous one is **v0.9.2**,
  whose binaries, GHCR images and Docker Hub mirror were verified by digest.
- The 0.9.3 workspace carries post-release work; the stability declaration
  (release checklist row 16) and the cosign/attestation layer stay open and are
  owner decisions.
- Release identity is generated from `RELEASE_STATUS`; do not edit the block
  above. `scripts/gates/readme-release-version-gate.sh --tree .` fails closed on
  a stale block, a workspace-version mismatch or a contradictory public-release
  claim.

## Sources

| Subject | Document |
| --- | --- |
| Running history | [`CHANGELOG.md`](CHANGELOG.md) |
| Release notes | [`docs/release/`](docs/release/) |
| Security policy and audits | [`SECURITY.md`](SECURITY.md), [`docs/security/`](docs/security/) |
| Global roadmap | [`ROADMAP.md`](ROADMAP.md) |
| Documentation index | [`DOCUMENTATION_INDEX.md`](DOCUMENTATION_INDEX.md) |

Historical lab and pre-0.9 release material remains in `CHANGELOG.md` and the
tracked release/governance records; it is not evidence for the current release
identity.
