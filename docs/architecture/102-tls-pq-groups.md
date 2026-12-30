# 102 — Configurable TLS groups and hybrid X25519MLKEM768 (issue #132)

Status: implemented for the TCP/TLS listener, the default QUIC provider
(s2n-quic) and the optional quiche provider, including explicit group lists,
server-side hybrid preference, HelloRetryRequest and enforcement of `require`
on the negotiated group. s2n-tls still has no public ordered-group API (a
fail-closed limitation, not a silent downgrade). Linux-native amd64/arm64
evidence is recorded in "Verified clients and environment".

## 1. What was reported and what was reproduced

Issue #132 reported that ExyonQ 0.9.3 rejected a client offering only
`X25519MLKEM768`, both on TCP and on QUIC, and negotiated `X25519` when the
client offered both groups. It also reported that the config schema exposed
neither groups nor a PQ policy.

Reproduced on `df5c152` (0.9.3, rustls 0.23.46 + ring, s2n-quic 1.92 /
s2n-tls 0.3.45) with OpenSSL 4.1.0 as an independent client:

- TCP `-groups X25519MLKEM768`: handshake failure (alert 40).
- TCP `-groups X25519MLKEM768:X25519`: `TLSv1.3`, `Peer Temp Key: X25519`.
- QUIC `-groups X25519MLKEM768`: handshake failure.
- QUIC `-groups X25519MLKEM768:X25519`: `X25519`.

Root causes (demonstrated, not hypotheses):

- **TCP**: the process installed the `ring` provider
  (`crates/exyonq-mod-tls/src/lib.rs::install_rustls_provider`). rustls with
  ring has no ML-KEM key-exchange group, and `crypto_builder` filtered
  `ring::ALL_KX_GROUPS` only. `tls.curves` knew three classic names and did not
  preserve the configured order.
- **QUIC**: the s2n provider never set a security policy, so s2n-quic's
  `default_tls13` (`kem_preferences_null`) was used, which offers no ML-KEM.
  The IR also rejected `tls.protocols`/`tls.curves` together with
  `http3_listen`, so no policy could be expressed for QUIC at all.

## 2. Configuration contract

```toml
[server.tls]
cert = "/etc/exyonq/tls/fullchain.pem"
key  = "/etc/exyonq/tls/privkey.pem"

pqc    = "prefer"   # "off" | "prefer" | "require"
groups = ["X25519MLKEM768", "X25519", "secp256r1", "secp384r1"]
```

Both keys are optional and first-`[[server]]`-block only, like the existing
listener-level TLS crypto settings. `tls.groups` and the legacy `tls.curves`
are mutually exclusive (rejected with a diagnostic).

Precedence:

| `pqc` | `groups` | Effective behaviour |
| --- | --- | --- |
| absent | absent | **Legacy**: exactly the previous behaviour (TCP ring defaults, QUIC `default_tls13`). |
| set | absent | The documented effective list of that mode (below). |
| absent | set | Custom list, exactly as written (order preserved); semantics derived from content: hybrid-only → `require`-like (TLS 1.3 only), hybrid + classic → `prefer`-like, classic-only → `off`-like. |
| set | set | The explicit list prevails only if coherent with the policy; otherwise the config is rejected. The list is never reordered or filtered. |

Coherence rules enforced at parse time (`exyonq validate`,
`exyonqctl config lint|test`):

- `off`: no hybrid/PQ group in `groups`.
- `prefer`: at least one hybrid and one classic group; every hybrid group must
  precede the first classic group.
- `require`: only hybrid/PQ groups.
- Empty `groups`, unknown names, duplicate names after alias normalization and
  groups a backend cannot implement are rejected.

Accepted names (aliases normalized; duplicates detected even with different
spelling):

`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, `X25519`,
`secp256r1` (`prime256v1`, `P-256`, `p256`), `secp384r1` (`P-384`, `p384`),
`secp521r1` (`P-521`, `p521`).

`X25519Kyber768Draft00` is **not** accepted or treated as an alias: it is a
different, older draft codepoint. The diagnostic says so explicitly.

Backend capability is part of validation. The TCP backend accepts all seven
groups: `X25519MLKEM768`, `SecP256r1MLKEM768` and `SecP384r1MLKEM1024` use
**rustls 0.23.49 + aws-lc-rs**; `secp521r1` uses **upstream rustls-openssl
0.4.2** (OpenSSL >= 4.0 EVP); classic-only policies keep ring. The OpenSSL
provider is behind the `tls-openssl` feature (enabled by the product default;
a `--no-default-features` build rejects only `secp521r1` with backend/reason,
never silently replacing it).

## 3. Effective lists per backend

### TCP / rustls (product default)

| Policy | Effective ordered list | Protocol versions |
| --- | --- | --- |
| legacy (no keys) | `X25519, secp256r1, secp384r1` (ring defaults) | TLS 1.2 + 1.3 |
| `off` | `X25519, secp256r1, secp384r1` | TLS 1.2 + 1.3 |
| `prefer` | `X25519MLKEM768, X25519, secp256r1, secp384r1` | TLS 1.2 + 1.3 (TLS 1.2 uses a classic group) |
| `require` | `X25519MLKEM768` | TLS 1.3 only |
| custom hybrid-only | exactly the list | TLS 1.3 only |

`X25519MLKEM768`, `SecP256r1MLKEM768` and `SecP384r1MLKEM1024` come from
**aws-lc-rs via rustls 0.23.49**; `secp521r1` comes from the unmodified
crates.io **rustls-openssl 0.4.2 / OpenSSL** dependency. Classic-only policies
keep `ring`. The providers are compiled together and the process default remains
`ring` for every unchanged code path.

Before 0.23.49, rustls selected the key-exchange group following the
**client's** offer order among the server's allowed groups. Rustls 0.23.49
introduces an internal group ranking (`secp384r1` and `secp521r1` rank above
`X25519`, hybrids rank first) that ignores both the configured list order and
the client's offer order; it still has no server-preference API (`KxSelector`
only exists in the 0.24 development line). To keep the 0.9.4 observable
behaviour without forking rustls, the listener's certificate resolver records
the first client-offered configured group for TLS 1.3 (and the first classic
one for TLS 1.2), and small `SupportedKxGroup` wrappers make only that group
usable for the handshake. Legacy mode with no `tls.pqc`, `tls.groups` or
`tls.curves` uses the stock rustls provider and therefore its rank-aware
selection.

The list alone still cannot make `prefer` choose the hybrid group when a
client lists a classic group first, even though it also offers the hybrid one;
the split acceptors below preserve that server-side hybrid preference.

To implement the contract without forking the TLS library, the listener
prepares **two acceptors** for `prefer`:

- a classic-fallback acceptor with the classic groups (the configured protocol
  versions, TLS 1.2 included), and
- a TLS 1.3-only hybrid acceptor restricted to the hybrid groups.

Before the handshake, the accept path peeks (does not consume) the ClientHello
and parses its `supported_groups` and `supported_versions` with a bounded,
checked parser (`module-api::tls_runtime`). If the client supports TLS 1.3 and
offers one of the configured hybrid groups, the hybrid acceptor runs; otherwise
the classic fallback runs. Consequences, all verified with OpenSSL clients:

- A client that offers the hybrid group and sends only a classic `key_share`
  receives a **HelloRetryRequest** and the final handshake is hybrid.
- Offer order no longer downgrades `prefer`: `X25519:X25519MLKEM768` still
  negotiates `X25519MLKEM768`.
- A classic-only client (no hybrid group in `supported_groups`) falls back to
  the classic acceptor, including TLS 1.2 clients.
- On an ambiguous ClientHello the code chooses the hybrid acceptor (fail
  closed): a classic-only client that mangles its hello fails the handshake
  instead of silently downgrading.
- The two acceptors use different session buckets, so a ticket minted by one
  mode is not resumed by the other.

`require` prepares only the hybrid-only acceptor and also verifies
`handshake_info().pq == Some(true)` after the handshake, before dispatching any
HTTP data. Both the configuration and the post-handshake check are fail-closed;
a classic group cannot be selected because it is absent from the only acceptor.

### QUIC / s2n-quic (product default)

s2n-quic is the default QUIC stack. Its TLS provider is selected by the
configuration:

| Case | TLS provider | Behaviour |
| --- | --- | --- |
| no `tls.pqc`/`tls.groups` (legacy) | s2n-tls | previous `default_tls13` behaviour, unchanged |
| `tls.pqc` without `tls.groups` | s2n-tls | named policies `20240503` (`off`) / `20250721` (`prefer`, `require`); `require` also verifies the negotiated `KeyExchangeGroup` before dispatch |
| `tls.groups` set | **s2n-quic + rustls** | the exact ordered list is imposed as rustls `kx_groups`; the resolver selects the first client-offered configured group and wrappers restrict rustls 0.23.49's rank-based choice to it. Under `prefer`, an offered configured hybrid still wins over classics (the resolver runs before key exchange and the decision is consumed synchronously) |

The rustls path reports `tls_provider="rustls"` in the startup log; the QUIC
transport remains s2n-quic. `X25519MLKEM768`, `SecP256r1MLKEM768`, `X25519`,
`secp384r1`, `secp521r1` and `SecP384r1MLKEM1024` are supported there
(`secp521r1` through upstream rustls-openssl; the hybrids through aws-lc-rs).
`require` on this path is
hybrid-only, and a classic-only client fails the handshake. Tickets are
disabled on the rustls path (`send_tls13_tickets = 0`), so every handshake is a
full key exchange under the current policy and no ticket can cross a reload.
There is no silent fallback: if `tls.groups` cannot be implemented by this
provider, startup fails.

An explicit `tls.groups` list on the s2n-tls provider is not possible (s2n-tls
0.3.x exposes named policies only). The provider therefore switches to rustls
when a list is configured; this is reported and does not remove the s2n-quic
backend.

### QUIC / quiche (optional provider)

quiche was upgraded to **0.30.0** (BoringSSL 5.6.1) because that revision
implements the standardized `X25519MLKEM768` group and quiche exposes
`Config::set_curves_list`. The provider builds its own `SSL_CTX` with
`SSL_OP_CIPHER_SERVER_PREFERENCE`, so the server's curve order is authoritative
(hybrid first under `prefer`) instead of following the client's order.

| Policy | Curve list sent to BoringSSL |
| --- | --- |
| legacy (no keys) | `X25519:P-256:P-384` (explicit; preserves the previous classic behaviour of the optional provider) |
| `off` | `X25519:P-256:P-384`, or exactly the configured classic list |
| `prefer` | `X25519MLKEM768:X25519:P-256:P-384`, or exactly the configured list (hybrid groups first) |
| `require` | `X25519MLKEM768`, or exactly the configured hybrid-only list |

Explicit `tls.groups` is implemented for quiche with the same coherence rules
as TCP. Groups BoringSSL 5.6.1 implements: `X25519MLKEM768`, `X25519`,
`secp256r1`, `secp384r1`, `secp521r1`. `SecP256r1MLKEM768` and
`SecP384r1MLKEM1024` are **not implemented by BoringSSL 5.6.1** and are
rejected with group/backend/reason when the quiche provider is selected. This
is an upstream BoringSSL limitation (verified in the vendored
`ssl_key_share.cc`: only `X25519MLKEM768` and pure `MLKEM1024` exist), not a
configuration choice. The owner accepted deferring those two quiche cells
temporarily; they remain rejected and are not claimed.

### Symbol isolation (OpenSSL + BoringSSL in one process)

quiche links BoringSSL statically while the TCP/P-384-hybrid provider links
OpenSSL. Both C libraries export the same symbols (`SSL_CTX_new`,
`SSL_set_quic_method`, `ERR_*`, …). Without isolation the mixed binary crashed
at startup on macOS and failed to link with duplicate symbols on Linux.

The fix is BoringSSL's documented **prefixed symbols** mechanism, applied
consistently to the C library, headers, bindings and the quiche consumer:

- `third_party/boring-sys` (vendored 5.6.1) builds BoringSSL with
  `-DBORINGSSL_PREFIX=exyqbssl` and `-U__PRAGMA_REDEFINE_EXTNAME` so the
  macro-rename path (not the pragma path) is used by both C and bindgen; it
  also emits `pub use` aliases so the safe `boring` crate keeps its API.
- `third_party/quiche` (vendored 0.30.0) has its own `extern "C"` declarations;
  those identifiers are mechanically prefixed to `exyqbssl_*`.
- OpenSSL is linked as `ssl4`/`crypto4` (renamed symlinks to the OpenSSL 4.1
  dylibs) so the linker cannot resolve OpenSSL's `-lssl`/`-lcrypto` to
  BoringSSL's static archives; BoringSSL keeps its own `-lssl`/`-lcrypto` with
  prefixed symbols.
- Verified in the final binary: 1471 `exyqbssl_*` local symbols, including
  `exyqbssl_SSL_CTX_new` and `exyqbssl_SSL_set_quic_method`, and **no**
  unprefixed `_SSL_CTX_new`/`_SSL_set_quic_method`; `otool -L` shows only the
  OpenSSL 4.1 dylibs. No `--allow-multiple-definition`, no ordering trick, no
  `LD_PRELOAD`/`DYLD_*`.
- FIPS: this build does not use BoringSSL's FIPS module and no FIPS
  certification is claimed. The prefix mechanism is experimental upstream; the
  build is pinned to the vendored 5.6.1 source and checked by the tests here.
- The vendored BoringSSL tree prunes its own test binaries (`BUILD_TESTING=OFF`)
  because those fixtures carry private-key test material that the repository
  privacy gate rejects; the product build never needs them.

The single mixed binary is the acceptance artifact: it serves TCP (P-521 and
both TCP ML-KEM hybrids) and HTTP/3 with **quiche** P-521 in the same process.
The quiche P-521 HTTP/3 cell is now PASS on macOS and Linux (see §9).

## 4. TLS 1.2 and the `require` guarantee

- Existing configurations and `off`/`prefer` keep the previous TLS 1.2
  behaviour (verified with OpenSSL `-tls1_2`).
- Hybrid ML-KEM groups are TLS 1.3 key exchange. In TCP, `require` (or a
  custom hybrid-only list) is therefore rejected unless TLS 1.2 is disabled:
  set `tls.protocols = ["TLSv1.3"]` or `tls.min_version = "TLSv1.3"`. The
  runtime re-checks this and fails closed too.
- QUIC is TLS 1.3 by construction, so `require` is meaningful there without
  protocol configuration.
- `prefer` and TLS 1.2 do **not** protect against future quantum attacks when a
  classic group is negotiated. `prefer` means "hybrid when the client supports
  it"; the negotiated group is what matters and is reported in observability.

## 5. Resumption, tickets and 0-RTT

The TLS session/ticket state is bucketed by the effective policy (PQ mode,
ordered groups, protocol versions, cipher suites):

- A reload that keeps the policy reuses the same bucket, so resumption survives
  acceptor rebuilds exactly as before (verified: same-policy reconnect reports
  `resumed=true`).
- A reload that changes the key-exchange family gets a new session store and a
  new ticket key. A ticket issued under a classic policy is not decryptable
  under `require` (verified: after `prefer → off`, an old ticket still results
  in a full handshake, `resumed=false`; the `require` bucket is different from
  both the classic fallback bucket and the legacy bucket), so it cannot bypass
  `require`.
- `prefer`'s hybrid acceptor and `require` share the same hybrid bucket: both
  have the same effective key-exchange policy (`pqc=require`, TLS 1.3 only,
  hybrid-only list). A ticket issued there is only usable in a resumed
  handshake whose fresh key exchange is hybrid, which is exactly the `require`
  guarantee; the policy does not become weaker through resumption.
- TLS 1.3 resumption in rustls still performs a fresh key exchange
  (`psk_dhe_ke`), so a resumed handshake is subject to the current group list.
- QUIC: the s2n provider leaves session tickets disabled and quiche's config is
  rebuilt only at startup with its own ticket keys; a policy change requires a
  restart (see §6), so a ticket cannot cross from one policy to another.
- 0-RTT: TCP has stateless tickets enabled and `max_early_data_size = 0`
  (rustls only permits early data with a stateful store), so it is not offered.
  QUIC: the s2n provider does not enable session tickets or early-data keys in
  this build, and s2n-quic 1.92 exposes no early-data API. No policy bypass via
  0-RTT is possible; no 0-RTT support is claimed.
- Established connections keep their completed handshake; the policy applies to
  new handshakes only.

## 6. Reload

- TCP: the new policy and certificates are prepared offline and published
  atomically; a failure keeps the previous acceptor and reports the error.
- QUIC: TLS policy and certificates are hot-swappable for both providers.
  s2n-quic publishes a new rustls `ServerConfig` (groups path) or a new
  `s2n_tls::config::Config` (named-policy path) through an `ArcSwap`/loader;
  quiche publishes a new `quiche::Config`. New connections use the new policy,
  established connections keep their handshake. The candidate is built and
  validated before publish: an invalid policy or certificate set leaves the
  previous one live (verified with an invalid reload that keeps `require`).
- Changing `[http3] provider`/`listen`/`enabled` still requires a restart.
- Invalid configs (unknown/incoherent groups, `require` + TLS 1.2) are rejected
  before the server is asked to reload.

## 7. Observability

TCP (seen by the listener after a successful handshake):

```
DEBUG exyonq_core::server: tls handshake complete transport="tcp" tls_version="TLSv1.3" group="X25519MLKEM768" pq=Some(true) resumed=false
```

Prometheus (`/metrics` when `[modules.metrics].enabled = true`):

```
exyonq_tls_handshakes_total{transport="tcp",group="X25519MLKEM768",pq="true"} N
exyonq_tls_handshakes_total{transport="quic",group="X25519MLKEM768",pq="true"} N
exyonq_tls_handshake_failures_total{transport="tcp"} N
```

- The group comes from the provider negotiation API: rustls
  `negotiated_key_exchange_group()` for TCP, the s2n-quic `KeyExchangeGroup`
  event (`chosen_group_name`, `contains_kem`) for QUIC, and the BoringSSL info
  callback (`SSL_CB_HANDSHAKE_DONE` + `SSL_get_curve_name`) for quiche.
- `pq` is derived from that group only: hybrid → `true`, classic → `false`,
  missing report → `unknown`. A failure, a resumption without a fresh key
  exchange or a provider without the API is never turned into a guessed group
  or `pq="true"`.
- Label cardinality is bounded to the normalized group names plus
  `other`/`unknown`; no client identity is used as a label.
- No key material, tickets, secrets or bodies are logged.

## 8. Compatibility notes and limitations

- **TCP**: all seven groups negotiate; `X25519MLKEM768`, `SecP256r1MLKEM768` and
  `SecP384r1MLKEM1024` use rustls 0.23.49 + aws-lc-rs, while `secp521r1` uses
  the unmodified crates.io `rustls-openssl 0.4.2` dependency behind
  `tls-openssl`. A build with `--no-default-features` rejects only
  `secp521r1` with backend/reason.
- **QUIC/s2n with an explicit list** switches from s2n-tls to the s2n-quic
  rustls provider and supports all seven groups; it is no longer rejected.
- **QUIC/quiche**: BoringSSL 5.6.1 does not implement `SecP256r1MLKEM768` or
  `SecP384r1MLKEM1024`; those two cells are rejected with backend/reason and
  were explicitly deferred by the owner (upstream dependency, not a silent
  downgrade). **Follow-up tracking:** retry these two cells when BoringSSL
  (via `boring-sys`) implements the groups; the rejection tests in
  `scripts/e2e/tls-pq-132-iana-groups.py` must flip from rejection to a real
  negotiation check at that point. `secp521r1` exists in BoringSSL but the shared `[server.tls]`
  block also drives TCP, and a quiche binary cannot also link the OpenSSL
  provider; after the BoringSSL symbol prefixing it works in one process.

- **quiche legacy/default semantics**: the provider now sets an explicit
  classic curve list (`X25519:P-256:P-384`) and server preference, preserving
  the previous classic behaviour of this optional provider instead of adopting
  BoringSSL 5.6's new hybrids-first default. Cipher-suite selection also
  follows server order now (same BoringSSL option); TLS 1.3 suites remain
  AEAD-only.
- **ACME TLS-ALPN-01 + `require` is rejected at config validation**: the ACME
  CA validates the challenge with a classic TLS client, which a hybrid-only
  listener refuses. Use `http-01`/`dns-01` or `prefer`. HTTP-01 is unaffected
  because it uses the cleartext listener.
- **Hybrid key exchange is not post-quantum authentication.** Enabling ML-KEM
  protects the key exchange; the certificate chain and its signature
  algorithms are unchanged (ECDSA/RSA as configured). A PQ certificate or
  ML-DSA signature scheme is a separate feature and is **not** implemented
  here.
- **FIPS**: no FIPS claim is made. AWS-LC is present as the ML-KEM provider in
  this build, but no FIPS-validated module/build/policy was verified. The
  presence of AWS-LC or ML-KEM code is not FIPS certification.

## 9. Verified clients and environment

Historical E2E evidence from the earlier candidate/team tree (`df5c152` plus
the #132 increment) on three native hosts, each with isolated loopback ports,
a laboratory CA/leaf with SKI/AKI, the real `exyonq` debug binary and
independent clients:

| Host | CPU/arch | OS | Result |
| --- | --- | --- | --- |
| local | Apple arm64 | macOS 26 | 124 PASS / 0 FAIL / 0 UNEXECUTED |
| Netcup | x86_64 (8 vCPU) | Ubuntu 24.04.4 LTS, kernel 6.8 | 124 PASS / 0 FAIL / 0 UNEXECUTED |
| Oracle | aarch64 (4 vCPU) | Ubuntu 24.04.4 LTS, kernel 7.0 | 124 PASS / 0 FAIL / 0 UNEXECUTED |

Directed IANA-group run (`scripts/e2e/tls-pq-132-iana-groups.py`, same three
hosts, real HTTP/1.1 and ngtcp2/OpenSSL HTTP/3):

| Host | TCP P-521 · P-256 · P-384 hybrids | s2n HTTP/3 same three | quiche P-521 | quiche hybrids |
| --- | --- | --- | --- | --- |
| macOS arm64 | 3/3 PASS | 3/3 PASS | PASS: HTTP/3 body + group | rejected (clear diagnostic) |
| Netcup x86_64 | 3/3 PASS | 3/3 PASS | PASS | rejected |
| Oracle aarch64 | 3/3 PASS | 3/3 PASS | PASS | rejected |

The directed script is run with the **same mixed binary** for s2n and quiche;
the quiche P-521 cell performs a real HTTP/3 GET with ngtcp2/OpenSSL and
checks the negotiated group, ALPN, certificate and body. The 124-case
regression suite is also run with that single binary (no feature split).

### ADR-045 option C — prototype and release validation (2026-12-30, isolated worktree)

The `rustls-openssl` vendor and local patch were removed in an isolated
worktree and `rustls` moved to 0.23.49. Initial s2n-only debug binaries were
built with OpenSSL 4.1.0 on native Linux hosts and exercised with the real lab:

- Regression (`scripts/e2e/tls-pq-132-e2e.py`): **95 PASS / 0 FAIL /
  1 UNEXECUTED** on Netcup x86_64 and Oracle aarch64. The UNEXECUTED cell is
  the optional quiche case (no quiche binary in this s2n-only prototype).
- Directed matrix (`scripts/e2e/tls-pq-132-iana-groups.py`): **8 PASS / 0 FAIL
  / 1 UNEXECUTED** on both hosts. TCP and s2n HTTP/3 negotiate `secp521r1`,
  `SecP256r1MLKEM768` and `SecP384r1MLKEM1024` with an HTTP 200 body; the
  UNEXECUTED cell is the quiche P-521 HTTP/3 case.
- Mixed explicit list (`SecP384r1MLKEM1024`, `secp521r1`): TCP and s2n HTTP/3
  both negotiate either group with a real HTTP 200 body on both hosts.
- TCP regression check for explicit `["X25519", "secp384r1"]`: the first
  client-offered allowed group is selected in both offer orders, matching the
  pre-0.23.49 behaviour.

Prototype binary SHA-256 (`exyonq`, debug, `tls-openssl` + s2n):

| Host | SHA-256 |
| --- | --- |
| Netcup x86_64 | `d59dfa8db6d2dae0c1b5962c89129b4983f277aca5dd46157d615f79cab8ff9d` |
| Oracle aarch64 | `5a434bf5f145e26d81c27ce2416ab791983589692c79eb07f6d1c20b26274125` |

Final release validation used clean source copies on the same native hosts
(pinned Rust 1.99.1, OpenSSL 4.1.0):

- Release binaries `exyonq` SHA-256: Netcup x86_64
  `edbc4681d17c126455d161476212401347f2a88cb95577ad859daa30dba6f027`,
  Oracle aarch64
  `9fbe718a5de185945cd90c848c7f75d0236bb4a6729d8721d8f8d53d84854554`
  (`profile=release`, `source_revision=unknown` because no commit is made).
- `tls-pq-132-e2e.py`: **95 PASS / 0 FAIL / 1 UNEXECUTED** on both hosts;
  `tls-pq-132-iana-groups.py`: **8 PASS / 0 FAIL / 1 UNEXECUTED** on both.
  The UNEXECUTED cells are the optional quiche cases in this s2n-only build.
- Mixed `SecP384r1MLKEM1024` + `secp521r1` over TCP and s2n HTTP/3: **4/4 PASS**
  on both hosts. Default config (no `pqc`/`groups`): TCP and s2n HTTP/3 return
  HTTP 200, and an unsupported `x448` offer is rejected. TCP explicit-group
  selection follows the client's offer order among configured groups.
- Release regressions on both hosts: Static 8/8, Proxy 12/12, real PHP-FPM
  FastCGI 4/4, operations 5/5; WAF allow 35/35, config 20/20, H3 admission 9/9
  and route-actions (including H3) 61/61.
- Docker images `0.9.4` (local tags `:0.9.4-option-c`, OCI version `0.9.4`,
  revision `unknown`): server image starts and returns HTTP 200, serves real
  TLS P-521 HTTP 200 and contains no `third_party`; the WordPress image passes
  the full install/login/cache/nonce container E2E on both architectures.

### Build and runtime linkage

- `rustls 0.23.49` provides the P-384 ML-KEM-1024 hybrid natively in its
  built-in aws-lc-rs provider; no OpenSSL provider or vendored patch is needed
  for that group. Upstream unmodified `rustls-openssl 0.4.2` (crates.io) is
  used only for `secp521r1`. Its upstream `unsafe` code remains a normal
  dependency in compiled/distributed binaries; ADR-045 does not claim zero
  unsafe in third-party dependencies.
- `s2n-quic-rustls 0.93.0` remains hash-pinned under `third_party/` with its
  small group-name compatibility patch; it contains no `unsafe`. With rustls
  0.23.49 the `NamedGroup` variants for `0x11EB`/`0x11ED` exist, so the
  fallback branches of that patch are no longer required for those names, but
  the reviewed vendor/patch is retained and verified.
- Default/product build: `tls-openssl` feature on, `OPENSSL_DIR` pointing at
  OpenSSL 4.1.0 (macOS Homebrew `openssl@4`; Linux `/opt/exyonq-lab/openssl41`
  on Netcup, whose libraries are in `lib64/`, and `/tmp/openssl41` on Oracle).
  The Linux builds used the **static** OpenSSL archives, so
  `readelf -d` lists no `libssl`/`libcrypto` dependency (`NEEDED` is only libc,
  libm, libgcc_s and ld-linux) and the binary has no `/tmp` runtime dependency;
  the rpath added at link time is therefore inert. The macOS binary links the
  Homebrew dylibs by absolute install name, so a redistributable macOS artifact
  would need to bundle or relocate them; that is not claimed here.
- Mixed build (acceptance artifact): `cargo build -p exyonq --features
  http3-provider-quiche` with the default `tls-openssl` feature. It links
  BoringSSL with the `exyqbssl_` prefix and OpenSSL 4.1; on macOS the OpenSSL
  libraries are linked under the renamed `ssl4`/`crypto4` symlinks so `-lssl`
  in quiche stays BoringSSL. No `LD_PRELOAD`/`DYLD_*`, no duplicate-definition
  flag and no link-order trick is used.

Every case is executed on all three hosts, including HTTP/2 under `require`:
on Linux the Python `ssl` module links OpenSSL 3.0 (no ML-KEM), so the E2E
drives a real HTTP/2 request with the `h2` frame engine over the OpenSSL 4.1
binary (`s_client`, hybrid TLS, certificate check, SNI, ALPN h2) and validates
status and body. A classic-only control still fails under `require`.

| Client | Version | Use |
| --- | --- | --- |
| OpenSSL `s_client` | 4.1.0 (macOS Homebrew; built from source on both Linux hosts) | TLS 1.2/1.3 group matrix, HelloRetryRequest (`-trace`), QUIC handshake, HTTP/1.1 and metrics requests |
| ngtcp2 `osslclient` + nghttp3 | ngtcp2 v1.26.0 / nghttp3 v1.19.0 on macOS; ngtcp2 v1.20.0 / nghttp3 v1.19.0 on Linux (GCC 13 needs the pre-`<print>` tag) | real HTTP/3 GET with `--groups`, negotiated-group log, body download and ALPN h3, against s2n and quiche |
| aioquic | 1.9.2 | real HTTP/3 GET (static, proxy, FastCGI) and hybrid-capable TLS |
| Python `h2` | 4.4.1 | real HTTP/2 GET |
| PHP-FPM | 8.5.10 (macOS), 8.5.12 (Linux) | real FastCGI backend |
| generic shell HTTP tools | not used | blocked by the local tool policy; no claim depends on them |

Historical binary identity for the earlier mixed-binary candidate (default
features plus `http3-provider-quiche`, i.e. `tls-openssl` + quiche; not the
s2n-only alternative above):

| Host | SHA-256 |
| --- | --- |
| macOS arm64 | `03737f0803b36608ef407b1cfd719fbe53c52a85e915af1edcc2538d5b86d123` |
| Netcup x86_64 | `3a099b53c4c480ef3e5a6e5fe5bd9630b8a4c1e015f0129919f2e6fb0396a7c3` |
| Oracle aarch64 | `4aeda5d1a2babd4e6bcf80456ac34d89f0c8e55bd2ebd12c293528809b30fc9e` |

The binaries embed `source_revision=df5c152...` and were built with the pinned
`1.99.1` toolchain; the quiche build adds `--features http3-provider-quiche`.
Docker Desktop on macOS was not used as Linux evidence.

Handshake latency classic vs hybrid: **NO MEDIDO** — no valid measurement was
taken; client process startup dominates any loop-based timing and no
server-side handshake timer exists. Do not extrapolate a number.

## 10. Gradual deployment

1. `off` (or no keys) — confirms the new code path changes nothing.
2. `prefer` — hybrid negotiated with modern clients, classic fallback for
   older ones; watch `exyonq_tls_handshakes_total{group=...}`.
3. `require` with TLS 1.3 only — only after every required client supports
   `X25519MLKEM768`; a classic-only client now fails.

For dual-stack TCP + HTTP/3 with the default s2n provider use `tls.pqc` only
(no `tls.groups`). With `[http3].provider = "quiche"` the same explicit
`tls.groups` list applies to both the TCP listener and the QUIC listener.
