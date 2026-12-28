# ADR-047 — Verified mTLS client identity propagation (FIX-10)

- **Status:** Accepted (0.9.4, FIX-10)
- **Date:** 2026-12-06
- **Supersedes:** none
- **Related:** ADR-037 (observability), `docs/security/tls-hardening.md`,
  `docs/waf/rules.md`, FIX-02/FIX-04 (WAF custom-rule phases)

## Context

The TLS listener already required a client certificate signed by a configured
private CA (`[server.tls] client_auth/client_ca/crl`, F-08). The certificate was
verified, but the verified identity was then discarded: WAF custom rules, route
ACL and access logs could not key on who the client was. Operators therefore
used a reverse-proxy header (`X-Client-CN`) set by some other hop, which is
header trust and breaks the moment a client reaches ExyonQ directly.

FIX-10 requires: extract **only** the verified peer certificate identity after
the rustls handshake, carry it per connection/request into WAF custom-rule
targets, ACL and access logs, never trust a header for it, never leak it across
connections, keep-alive requests, HTTP/2 streams or config generations, and make
absence explicit.

## Decision

1. **Extraction point.** `exyonq-mod-tls::peer_identity` reads
   `rustls::ServerConnection::peer_certificates()` after the handshake. That API
   is populated only for chains rustls validated against `client_ca`/`crl`, and
   rustls aborts an untrusted/expired/revoked client certificate before any
   request is dispatched. Resumed handshakes also report it (rustls stores the
   peer chain in the session).
2. **Only public fields, bounded.** The identity is a
   `module_api::tls_identity::TlsPeerIdentity`: RFC 4514 subject, common name,
   DNS/e-mail/URI/IP SANs and the lowercase SHA-256 of the DER leaf
   certificate. Limits: subject 1024 bytes, CN 255, at most 32 SAN entries,
   255 bytes per SAN, fingerprint exactly 64 hex. No key material, no chain
   beyond the leaf, no serial number or issuer beyond what the subject string
   already carries.
3. **No header trust.** The value is server-derived and travels in an
   `http::Extensions` entry / connection task scope, never in a request header.
   A client header with an identity-looking name is an ordinary header and is
   never consulted by WAF targets, ACL or the access log.
4. **Carrier surface.** WAF custom-rule targets `tls.cn`, `tls.san`,
   `tls.subject`, `tls.fingerprint` (aliases `request.auth.tls.*`); ACL sources
   `tls:cn:<cn>`, `tls:san:<san>`, `tls:fp:<sha256>`; access-log keys
   `tls_identity`, `tls_subject`, `tls_cn`, `tls_fingerprint_sha256`,
   `tls_san`. Exact mapping, operators and limits are normative in
   `docs/security/tls-hardening.md` §"Client certificate identity — FIX-10".
5. **Isolation.** One connection task scope; tokio task-locals are not
   inherited by spawned tasks. HTTP/2 streams of one connection share the
   connection's identity (that is the TLS semantic), connections never share
   it, keep-alive requests keep their handshake identity, and a reload swaps
   configuration only. Session resumption is bound to the *content hash* of
   `client_ca`/`crl`, so a reload that changes the trust material rotates the
   session/ticket bucket: a session accepted under an old CA cannot resume and
   bypass re-verification.
6. **Explicit absence.** `None` (no verified certificate) is distinguishable
   in every carrier: WAF TLS targets never match, certificate ACL entries never
   match (so a certificate allowlist denies), and the access log writes
   `tls_identity=none`.
7. **Fail-closed configuration.** Unknown TLS target spellings, `ipmatch` on
   certificate targets, non-`equals` fingerprints, malformed ACL sources and
   `client_auth` on `http3_listen` are rejected by `exyonq validate`/load.
   Response/connection custom-rule phases keep their existing fail-closed
   rejection for TLS targets (the identity is request-scoped).

## Consequences

- Operators no longer need a trusted header for client identity.
- WAF and ACL can express "CN `payments-client` may reach `/internal`".
- A certificate without `client_auth` never produces an identity; enabling
  mTLS is a listener-wide prerequisite for every certificate-based policy.
- Certificate attributes are attacker-controlled strings; log rendering escapes
  control characters and caps length so a CN/SAN cannot forge log lines.
- The wire fast path (byte-level static relay) is bypassed for connections with
  a verified identity so WAF/ACL/log evaluation always runs on the attributed
  Hyper request path. Plain HTTP is unaffected.
- HTTP/3 remains excluded (`client_auth` rejected for `http3_listen`): the
  proxy does not claim mTLS identity over QUIC. Internal mirror replicas are
  spawned tasks and therefore carry no client identity either; they are not a
  client-facing request lane and never inherit another connection's identity.

## Alternatives rejected

- **Trust a proxy-set header** (`X-Client-CN`): header trust, spoofable when the
  proxy is bypassed; rejected by the task.
- **Re-parse the certificate per request**: waste and risk of divergence; the
  handshake is the only point where rustls verification result is authoritative.
- **Per-request TLS state lookups in WAF/ACL**: would let a reload or a future
  transport change the value mid-connection; the identity is pinned to the
  connection.
- **Optional client auth (`client_auth = "optional"`)**: rustls 0.23 default
  verifier has no informational mode wired here; adding one needs a separate
  security review. Until then, absence means "no certificate presented on a
  listener that requested one" (the handshake fails) or "listener did not
  request one".
