# 103 — PROXY protocol trust boundary (FIX-09/BUG-12)

Status: **IMPLEMENTED (0.9.4 / W0)**. Contract for accepting a PROXY v1/v2
header on a `[[server]]` listener.

## Rule

`proxy_protocol.enabled = true` requires one of:

1. a non-empty `trusted = ["<CIDR>", ...]` list; the header is accepted only
   when the **real TCP peer** is inside one of those networks; or
2. `allow_any = true`, an explicit, documented opt-in to accept a PROXY header
   from any peer.

`trusted = []` with `allow_any = false` is a **configuration error**. It is
never interpreted as universal trust. `allow_any = true` combined with a
non-empty `trusted` list is also rejected (ambiguous policy). A malformed CIDR
is a configuration error; it is not silently dropped.

The trust check happens before the PROXY header is parsed, against the socket
peer address. The declared source address is used only after that check. An
enabled listener still requires a header (missing/malformed → connection
dropped). The imported nginx `proxy_protocol on` form maps to
`allow_any = true` because nginx has no trusted-peer directive and relies on
the network boundary; the importer does not hide that difference.

## Validation and reload

- `AppConfig::parse_str` rejects empty trust, `allow_any` without `enabled`,
  `trusted` without `enabled`, mixed `allow_any` + CIDRs, and invalid CIDRs.
- A `proxy_protocol` change is listener admission state: reload rejects it
  with `EXY-RELOAD-0005` and keeps the previous listener/config live.
- Runtime re-checks the policy fail-closed even though validation already
  rejects the unsafe shape.

## Evidence

- Config tests: `config/ir/src/lib.rs`
  `fix09_proxy_protocol_requires_trusted_or_explicit_allow_any`.
- Real-socket tests: `core/src/server/wire_dispatch.rs`
  `proxy_protocol_e2e_tests` (v1/v2 trusted, untrusted dropped, missing header,
  v2 LOCAL keeps the peer).
- E2E: `scripts/e2e/fix09-proxy-protocol-trust-e2e.py` (validation rejections,
  trusted v1/v2 200, untrusted peer dropped on the real binary).
