# TLS hardening guide

```text
DOCUMENT = docs/security/tls-hardening.md
SCOPE = TLS listener configuration: versions, ciphers, curves, OCSP stapling,
        SNI, session resumption, ACME automation, status visibility
APPLIES_TO = ExyonQ 0.8+
ENGINE = rustls 0.23 (ring provider)
```

This guide documents the TLS surface ExyonQ actually implements. It does not
claim knobs that the engine does not have (see [Limits](#limits)).

## Baseline (SSL Labs A+ target)

```toml
[[server]]
listen = "0.0.0.0:443"
server_name = ["example.com", "www.example.com"]
routes = ["site"]

[server.tls]
cert = "/etc/exyonq/tls/example.com.pem"
key  = "/etc/exyonq/tls/example.com.key"

# TLS 1.2 + 1.3 only (rustls has no older versions at all).
protocols = ["TLSv1.2", "TLSv1.3"]

# AEAD-only suite allowlist. IANA or OpenSSL spellings; ':'-separated accepted.
ciphers = [
  "TLS13_AES_256_GCM_SHA384",
  "TLS13_CHACHA20_POLY1305_SHA256",
  "ECDHE-ECDSA-AES256-GCM-SHA384",
  "ECDHE-RSA-AES256-GCM-SHA384",
]

# ECDHE groups in preference order.
curves = ["X25519", "secp256r1"]

# #132: post-quantum policy and an ordered IANA group list. `groups` replaces
# `curves` when set (both at once is rejected). `require` needs TLS 1.3 only.
# pqc    = "prefer"   # off | prefer | require
# groups = ["X25519MLKEM768", "X25519", "secp256r1", "secp384r1"]

# Reject handshakes whose SNI matches no configured server_name.
strict_sni = true

# Optional: staple a DER OCSP response (see "OCSP" below).
# ocsp_stapling = "/etc/exyonq/tls/example.com.ocsp.der"
# must_staple = true
```

HSTS belongs to response headers, not TLS:

```toml
[[route.response_headers]]
name = "Strict-Transport-Security"
value = "max-age=31536000; includeSubDomains"
```

(Headers are route-scoped in the IR — ADR-062.)

## Protocol versions and cipher suites

`[server.tls] protocols`, `ciphers`, `curves`/`groups` and `pqc` apply to the
TLS listener that owns the socket (the first `[[server]]` on that `listen`). The values are
validated fail-closed:

`pqc = "prefer"` keeps the hybrid `X25519MLKEM768` group first and a classic
fallback; `require` admits only hybrid/PQ groups and is enforced on the group
the backend actually negotiated before request data. `groups` is an ordered
list of IANA names (aliases normalized); `curves` is the older classic-only
spelling and cannot be combined with it. HTTP/3 supports the explicit list on
both modern providers: with the default `s2n` provider, setting `tls.groups`
switches that listener to s2n-quic with its rustls TLS provider (reported as
`tls_provider="rustls"`), while `s2n-tls` remains the provider for named
policies without an explicit list; `quiche` uses BoringSSL and rejects the
P-256/P-384 ML-KEM groups it does not implement. See
`docs/architecture/102-tls-pq-groups.md` for effective lists per backend,
HelloRetryRequest, resumption/ticket binding and limitations.

- unknown protocol / suite / group → config rejected (`exyonq validate`)
- a cipher list that leaves no usable suite for the enabled versions → rejected
- the same fields on a non-primary `[[server]]` block → rejected (they would be
  silently ignored)

Supported suites are exactly the rustls `ring` AEAD set:

| TLS 1.3 | TLS 1.2 |
| --- | --- |
| `TLS13_AES_256_GCM_SHA384` | `TLS_ECDHE_{ECDSA,RSA}_WITH_AES_256_GCM_SHA384` |
| `TLS13_AES_128_GCM_SHA256` | `TLS_ECDHE_{ECDSA,RSA}_WITH_AES_128_GCM_SHA256` |
| `TLS13_CHACHA20_POLY1305_SHA256` | `TLS_ECDHE_{ECDSA,RSA}_WITH_CHACHA20_POLY1305_SHA256` |

Curves: `X25519`, `secp256r1` (`prime256v1`/`P-256`), `secp384r1` (`P-384`).

Empty lists mean "rustls default" (both versions, every suite and group).

## SNI: one listener, many certificates

Every `[[server]]` that shares a `listen` contributes its `cert`/`key` and its
`server_name` set to one TLS listener:

```toml
[[server]]
listen = "0.0.0.0:443"
server_name = ["example.com", "www.example.com"]
routes = ["site"]

[server.tls]
cert = "/etc/exyonq/tls/example.com.pem"
key  = "/etc/exyonq/tls/example.com.key"

[[server]]
listen = "0.0.0.0:443"
server_name = ["api.example.com"]
routes = ["api"]

[server.tls]
cert = "/etc/exyonq/tls/api.example.com.pem"
key  = "/etc/exyonq/tls/api.example.com.key"
```

Resolution is exact name → `*.suffix` wildcard → first block's certificate
(deterministic default). `strict_sni = true` turns "unknown name" into a
handshake abort instead of the default certificate, and requires at least one
`server_name`.

## Session resumption

Session IDs and stateless tickets are shared across acceptor rebuilds: a
reload does not break resumption, and ticket keys rotate on the rustls
schedule (6h issuance, 12h acceptance). No configuration is required.

## Client certificates (mTLS)

`[server.tls]` can require a client certificate signed by a private CA. The
policy is listener-wide and applies to the first `[[server]]` on the socket;
the fields are rejected on a shared non-primary block and on `http3_listen`.

```toml
[server.tls]
cert = "/etc/exyonq/tls/example.com.pem"
key  = "/etc/exyonq/tls/example.com.key"
client_auth = true
client_ca  = "/etc/exyonq/tls/client-ca.pem"
crl        = "/etc/exyonq/tls/client-ca.crl.pem"   # optional
min_version = "TLSv1.3"                            # TLSv1.2 | TLSv1.3
```

`client_ca` is a PEM bundle of trusted client CAs; `crl` is an optional PEM
bundle checked for every handshake. Missing, empty or unparsable files fail
closed at startup/reload. `client_auth` without `client_ca`, or `client_ca`/
`crl` without `client_auth`, is a configuration error. `min_version` is a
floor: `TLSv1.3` combined with an explicit `protocols` list containing
`TLSv1.2` is rejected.

## Client certificate identity — FIX-10

After the rustls handshake, ExyonQ extracts **only the verified peer
certificate** of the client and carries it per connection. The design and the
alternatives are in [ADR-047](../adr/047-mtls-client-identity.md); this section
is the normative mapping and limit table.

### What is extracted

The chain comes from `rustls::ServerConnection::peer_certificates()`, i.e. the
chain rustls validated against `client_ca`/`crl`; an untrusted, expired or
revoked certificate aborts the handshake, so no request exists for it. Only the
leaf certificate is parsed, and only public fields are kept:

| Field | Source | Limit | Notes |
| --- | --- | --- | --- |
| `subject` | RFC 4514 subject DN | 1024 bytes | `CN=client,O=Acme,...`; UTF-8-safe truncation |
| `common_name` | subject OID 2.5.4.3 (first) | 255 bytes | absence = `None` |
| `san_dns` | `dNSName` SANs, certificate order | 32 SAN entries total across all kinds, 255 bytes each | |
| `san_ip` | `iPAddress` SANs | same shared 32/255 caps | IPv4/IPv6 canonical text |
| `san_email` | `rfc822Name` SANs | same | |
| `san_uri` | `uniformResourceIdentifier` SANs | same | |
| `fingerprint_sha256` | SHA-256 of the DER leaf | exactly 64 hex chars, lowercase | never of the key |

No private key, no key material, no chain beyond the leaf and no raw DER bytes
are retained or logged. Parsing is `x509-parser` (already a TLS-crate
dependency), not a new parser.

### Absence semantics (explicit)

`None` means "no verified client certificate" and is the only absence value.
The concrete cases:

| Situation | Handshake | Identity | Observables |
| --- | --- | --- | --- |
| `client_auth = false` | no certificate requested | `None` | WAF TLS targets never match; certificate ACL entries never match; log `tls_identity=none` |
| `client_auth = true`, client sends no cert | rustls aborts | no request | handshake failure, no access log for an HTTP request |
| `client_auth = true`, cert not signed by `client_ca` or revoked/expired | rustls aborts | no request | same |
| `client_auth = true`, valid cert | completes | `Some(...)` | WAF/ACL/log see the fields above |
| resumed TLS session | completes | identity from the resumed session | see "Isolation guarantees" |
| HTTP/3 (`http3_listen`) | `client_auth` is rejected by config validation | `None` | no mTLS identity over QUIC |

There is no "untrusted-but-present" state: the request never reaches the HTTP
layer, so it cannot reach WAF, ACL or the access log.

### WAF custom-rule targets

`[[waf.ruleset.rule]]` accepts these `target` spellings (aliases in the second
column are identical):

| Primary | Alias | Compared value | Allowed operators |
| --- | --- | --- | --- |
| `tls.cn` | `request.auth.tls.cn` | `common_name` | `contains`, `equals`, `begins_with`, `ends_with`, `regex` |
| `tls.san` | `request.auth.tls.san` | any DNS/e-mail/URI/IP SAN (any hit matches) | same |
| `tls.subject` | `request.auth.tls.subject` | full RFC 4514 subject | same |
| `tls.fingerprint` | `request.auth.tls.fingerprint` | lowercase hex SHA-256 | `equals` only |

Rules with a TLS target are accepted in every phase that has a request view:
`request_headers`, `request_body_chunk`, `request_body_complete` and the
response phases (`response_headers`, `response_body_chunk`) through the
request view the host carries into response inspection. The `connection` phase
has no HTTP request and rejects TLS targets fail-closed. `ipmatch` is rejected
on every TLS target. A missing identity never matches, including for
`action = "allow"` rules: a certificate rule cannot become an allow-all when
the listener has no client auth. As with every custom rule, `action = "allow"`
exempts the rest of the ruleset from source order; put the certificate allow
rule before the rules it should exempt.

```toml
[[waf.ruleset]]
id = "mtls"

[[waf.ruleset.rule]]
id = "payments-cn"
target = "tls.cn"        # or "request.auth.tls.cn"
operator = "equals"
pattern = "payments-client"
action = "allow"
phases = ["request_headers"]

[[waf.ruleset.rule]]
id = "old-fingerprint"
target = "tls.fingerprint"
operator = "equals"
pattern = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
action = "block"
phases = ["request_headers"]
```

### Route ACL sources (CN/SAN/fingerprint rule)

`access.rules` (first match wins) and `access.allow`/`access.deny` accept:

```toml
[[route]]
name = "internal"
match = { path = "/internal" }
root = "/srv/internal"
access = { rules = [
  { effect = "deny",  source = "tls:cn:blocked-client" },
  { effect = "deny",  source = "tls:fp:00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff" },
  { effect = "allow", source = "tls:cn:payments-client" },
  { effect = "allow", source = "tls:san:*.svc.example" },
] }
```

- `tls:cn:<cn>` — exact, ASCII case-insensitive, surrounding whitespace
  ignored. No wildcard: `*` is a literal byte in a CN.
- `tls:san:<san>` — exact match against DNS/e-mail/URI/IP SANs, plus the single
  DNS form `*.suffix` (one or more leading labels, case-insensitive, trailing
  dot ignored). No other wildcard form.
- `tls:fp:<sha256>` / `tls:fingerprint:<sha256>` — 64 hex characters; `:`
  separators and uppercase accepted, canonicalized to lowercase.
- An empty value, an over-long value, an embedded NUL or a malformed
  fingerprint is a configuration error (`exyonq validate`), never an ignored
  entry.
- Certificate entries are fail-closed without an identity: a policy whose only
  allow entries are certificate sources denies every certificate-less request.

`access.allow` with any certificate entry remains an allowlist; `access.deny`
only fires on a real certificate match. Certificate entries do not participate
in the IP/CIDR count cap (that cap is 64 IP/CIDR entries) but are still bounded
per route by `MAX_ACCESS_RULES` (128 ordered rules).

### Access log fields

Terminal access events (`event="access"`) always carry an explicit identity
state and, when verified, the public fields:

| Key | Value |
| --- | --- |
| `tls_identity` | `verified` or `none` (always present) |
| `tls_subject` | RFC 4514 subject, control characters escaped, capped 512 |
| `tls_cn` | common name, control characters escaped, capped 255 |
| `tls_fingerprint_sha256` | lowercase hex leaf SHA-256 |
| `tls_san` | comma-joined SANs, control characters escaped, capped 512 |

Certificate attributes are attacker-chosen, so rendering escapes control
characters (a CN cannot forge a log line) and caps length. Wire-path access
events always carry `tls_identity=none`: a connection with a verified identity
is dispatched through Hyper so every mTLS request is attributed on one path.

### Isolation guarantees

- **Per connection.** The identity is captured once, after this connection's
  handshake, and scoped to the connection task. It is not global state and is
  not inherited by tasks spawned from the connection.
- **Keep-alive.** Every request on the connection sees the handshake identity;
  later requests cannot change it.
- **HTTP/2.** All streams of one connection share that connection's identity —
  the TLS semantic, not a leak between connections.
- **Reload.** A reload swaps configuration for **new** connections. Live
  connections keep the identity they were admitted with. New connections
  verify against the new `client_ca`/`crl`.
- **Resumption.** Rustls does not re-run the client-certificate verifier on a
  resumed handshake, so the session/ticket bucket is bound to a SHA-256 of the
  configured `client_ca` and `crl` file contents (plus the existing policy
  bucket). A reload that changes trust material rotates the bucket and ticket
  key: a session accepted under the old CA cannot resume and bypass the new
  verifier.
- **Headers.** No request header can add, replace or clear the identity. A
  header named like an identity field is an ordinary header.
- **Internal lanes.** HTTP/3 (`client_auth` is rejected for `http3_listen`) and
  internal mirror replicas (spawned tasks) carry no client identity. They never
  inherit another connection's identity.

## OCSP stapling

ExyonQ does not fetch from the responder. Point `ocsp_stapling` at a
DER-encoded response produced by your PKI tooling (nginx `ssl_stapling_file`
equivalent); the file is read when the acceptor is built, so replace it and
run `exyonqctl reload` — even with an unchanged TOML the TLS material is
re-read.

```toml
ocsp_stapling = "/etc/exyonq/tls/example.com.ocsp.der"
must_staple = true   # fail-closed: requires ocsp_stapling
```

`must_staple` requires the path to be set; a missing or empty file fails the
acceptor build (the previous acceptor stays live). It does not verify the
response's signature, status or validity window — that is the PKI's job.

## ACME: automatic certificates per `[[server]]`

Every `[[server]]` block may enable its own `[server.tls.acme]` and owns the
`cert`/`key` pair it writes — one order, one renewal job and one account file
per block. A two-domain listener therefore looks like this:

```toml
[[server]]
listen = "0.0.0.0:443"
server_name = ["example.com", "www.example.com"]
routes = ["site"]

[server.tls]
cert = "/etc/exyonq/tls/example.com.pem"
key  = "/etc/exyonq/tls/example.com.key"

[server.tls.acme]
email = "ops@example.com"
domains = ["example.com", "www.example.com"]

[[server]]
listen = "0.0.0.0:443"
server_name = ["api.example.com"]
routes = ["api"]

[server.tls]
cert = "/etc/exyonq/tls/api.example.com.pem"
key  = "/etc/exyonq/tls/api.example.com.key"

[server.tls.acme]
email = "ops@example.com"
domains = ["api.example.com"]
```

Two ACME blocks may not share a `cert` path (`exyonq validate` rejects it):
two issuance loops writing the same file would race. A single certificate with
several SANs is still one block and one order.

HTTP-01 (default):

```toml
[server.tls.acme]
email = "ops@example.com"
domains = ["example.com", "www.example.com"]
```

DNS-01 (required for wildcards):

```toml
[server.tls.acme]
email = "ops@example.com"
domains = ["example.com", "*.example.com"]
challenge = "dns-01"
dns_hook = "/usr/local/bin/exyonq-acme-dns"
dns_propagation_secs = 30
```

The hook is run with `sh -c` and these variables:

| Variable | Value |
| --- | --- |
| `EXYONQ_ACME_ACTION` | `present` or `cleanup` |
| `EXYONQ_ACME_DOMAIN` | bare domain (no `*.`); the record owner is `_acme-challenge.$EXYONQ_ACME_DOMAIN` |
| `EXYONQ_ACME_TOKEN` | challenge token |
| `EXYONQ_ACME_TXT_VALUE` | TXT value to publish |

`present` must **add** the TXT value to the RRset (not replace it): a wildcard
and its apex share the same `_acme-challenge` name. `cleanup` runs after the
order completes, best-effort.

TLS-ALPN-01 (RFC 8737, no port 80 listener required):

```toml
[server.tls.acme]
email = "ops@example.com"
domains = ["example.com"]
challenge = "tls-alpn-01"
```

The CA validates the identifier by connecting to the TLS listener with ALPN
`acme-tls/1`. ExyonQ generates an ephemeral self-signed certificate with the
critical `acmeIdentifier` extension, serves it only for that ALPN and exact
SNI, and never writes the challenge pair to disk. The listener can start with
no certificate at all (bootstrap from zero); normal HTTPS handshakes fail
closed until the first pair is issued and the acceptor is rebuilt. Wildcards
are rejected for this challenge and require DNS-01.

A private or test ACME server can be selected with an HTTPS directory and its
trust root:

```toml
[server.tls.acme]
email = "ops@example.com"
domains = ["example.com"]
challenge = "tls-alpn-01"
directory_url = "https://acme.internal.example/dir"
ca_cert = "/etc/exyonq/tls/acme-api-root.pem"
```

`directory_url` overrides `staging`; `ca_cert` verifies the ACME API's HTTPS
connection and is not the issuer of the issued certificate. Binding port 443
requires the usual `CAP_NET_BIND_SERVICE` or an equivalent deployment rule.

The ACME account is persisted (`account_path`, or `<cert>.acme-account.json`)
with mode `0600`, and reused across runs. Renewal uses ACME Renewal Information
(ARI) when the CA supports it, and otherwise renews 30 days before expiry.
Certificates are written atomically and the live TLS acceptor is rebuilt from
the current config after any block is issued. Issuance runs sequentially per
block; a failure on one block does not stop the others.

### Scope and limits

- **ACME is per `[[server]]`, not per `listen`.** Enabling it on two blocks on
the same socket issues two certificates. Each block must declare its own
`cert`/`key`.
- **A wildcard block is still one certificate.** `*.example.com` plus its apex
in `domains` is one order with several SANs, not one certificate per name.
- **HTTP/3 has no certificate hot-reload.** The QUIC listener starts only when
  every TLS block on the shared listen already has its pair on disk, so the
  first ACME issuance still requires a restart before HTTP/3 can serve. After
  that, renewal-on-disk works for TCP immediately and for QUIC on restart.
- **One crypto policy per socket.** `protocols`/`ciphers`/`curves`/`strict_sni`
  remain first-block settings for the shared listener; `acme` and `cert`/`key`
  are per block.

## HTTP/3 certificates

HTTP/3 uses the same per-`[[server]]` pairs as TCP. With the default `s2n`
provider every pair is loaded into the s2n certificate store and the
certificate is chosen from the client's SNI (matching the certificate SANs,
not the `server_name` list); the first block's pair is the default for an
unmatched name. `exyonq validate` therefore accepts `http3_listen` with
several TLS blocks on one listen, and since 0.9.4 a global `[http3] listen` (or a
per-listener `http3_listen` declared on any block) shares one UDP socket for every
host of that listen: see `docs/architecture/086-http3-shared-listeners.md`.

The `quiche` provider loads a single chain and logs a warning when more than
one pair is configured: it always serves the first block's certificate. Use
`s2n` (the product default) when HTTP/3 needs per-domain certificates.

## Verify

```bash
# Negotiated version + suite, TLS 1.3 pinned config
openssl s_client -connect example.com:443 -servername example.com -tls1_3 </dev/null 2>/dev/null \
  | grep -E "Protocol|Cipher"

# TLS 1.2 must be refused when protocols = ["TLSv1.3"]
openssl s_client -connect example.com:443 -servername example.com -tls1_2 </dev/null 2>&1 \
  | grep -i alert

# Per-name certificate on a shared listener
openssl s_client -connect example.com:443 -servername api.example.com </dev/null 2>/dev/null \
  | openssl x509 -noout -subject

# Per-name certificate over HTTP/3 (s2n provider)
curl --http3-only -skv --resolve api.example.com:443:127.0.0.1 \
  https://api.example.com/ 2>&1 | grep -i "subject:"

# Stapling
openssl s_client -connect example.com:443 -servername example.com -status </dev/null 2>/dev/null \
  | grep -A2 "OCSP response"

# Expiry as the server sees it
exyonqctl status | grep tls_cert
exyonqctl status --format json | grep -o '"tls_cert_not_after_epoch":[0-9]*'
```

## Limits

- **No renegotiation.** rustls does not implement TLS renegotiation; there is
  no `SSLRenegBufferSize` equivalent. `SSLStrictSNIVHostCheck` semantics are
  covered by `strict_sni`.
- **HTTP/3 TLS knobs differ by field.** QUIC providers consume the `cert`/`key`
  pairs and, when configured, `pqc`/`groups`; `exyonq validate` rejects
  `http3_listen` combined with `strict_sni`, `ciphers`, `curves`,
  `ocsp_stapling`, `must_staple`, `client_auth`, `client_ca` or `crl`.
  `protocols`/`min_version` only restrict TCP (QUIC is TLS 1.3 by construction).
- **No `ssl_ciphers` expression language.** Only the explicit suite names
  above; no `HIGH:!aNULL` style macros.
- **Stapling is file-based.** No automatic responder fetch, no
  `ssl_stapling_verify`.
- **Crypto policy is per shared socket.** `protocols`, `ciphers`, `curves` and
  `strict_sni` are read from the first `[[server]]` on a `listen`; a second
  block with different values is rejected. Certificates, ACME and OCSP
  stapling are per block. Other `listen` addresses are plain HTTP.
