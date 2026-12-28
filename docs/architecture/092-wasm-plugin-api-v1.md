# 092 — WASM plugin API v1: versioning, signatures and per-plugin limits

Status: **deferred to 0.9.5 (NG-23, owner option c, 2026-12-28)** — versioned
contract, limits, artifact identity (manifest + wasm digest + ABI), Ed25519
artifact signatures and the offline verification CLI are implemented and remain
available; the SDK example set, server `[wasm]` configuration/trust-store
wiring, dispatch and real server E2E are deferred to 0.9.5. Not a 0.9.4 WASM
plugin server claim. Record: `docs/releases/0.9.4-decision-NG23-option-c.md`.
Owner of the contract: `wasm/wit/exyonq-plugin.wit` (ABI) and
`wasm/exyonq-wasm-host` (host side).

```text
PACKAGE = exyonq:plugin
VERSIONING = SemVer on the WIT package version
CONTRACT_GATE = scripts/gates/wit-contract-gate.sh (CI: security / integrity-gates)
LIMITS = MANDATORY (fuel, epoch ticks, linear-memory ceiling)
ARTIFACT_IDENTITY = IMPLEMENTED (manifest + sha256 + ABI)
SIGNATURES = IMPLEMENTED (Ed25519 via ring; trust store; verified before compile)
```

## 1. Versioned interface

`wasm/wit/exyonq-plugin.wit` declares `package exyonq:plugin@MAJOR.MINOR.PATCH`.
The package version is the ABI version:

- **breaking** change (removed/renamed export, changed signature, changed
  record layout) → **MAJOR** bump;
- additive change → **MINOR**;
- comment/docs only → **PATCH**.

The host refuses a guest whose MAJOR does not match the host's supported ABI.
Right now there is a single ABI line (`0.x`, pre-stable). Landing signatures
does not by itself freeze the contract: declaring `1.0` remains a separate
owner decision with its own compatibility evidence.

**Contract gate.** `scripts/gates/wit-contract-gate.sh` pins
`scripts/gates/fixtures/wit-contract.json` (package, version, sha256). It fails
closed when:

| Situation | Result |
| --- | --- |
| hash changed, version unchanged | `FAIL contract_changed_without_version_bump` |
| version changed, fixture not updated | `FAIL version_changed` |
| fixture updated deliberately (`--update`) and hash matches | `PASS` |

The gate runs in `.github/workflows/security.yml` (`integrity-gates`) with its
own `--selftest`, so a breaking ABI change cannot slip through as "just a
comment edit".

## 2. Per-plugin limits (implemented)

`exyonq_wasm_host::PluginLimits` is passed to `WasmPlugin::load` — there is no
code path that loads a plugin without explicit limits:

```rust
PluginLimits {
    fuel: 10_000_000,          // instructions per invocation
    epoch_ticks: 5,            // epoch-interruption deadline
    max_memory_bytes: 64 << 20 // linear-memory ceiling
}
```

`PluginLimits::validate()` refuses `fuel == 0`, `epoch_ticks == 0`, a ceiling
below one wasm page (64 KiB) or above 1 GiB. The memory ceiling is enforced by
the plugin's engine through `PoolingAllocationConfig::max_memory_size`, so a
`memory.grow` past it is denied by Wasmtime; the guest sees `-1` and any
unhandled attempt traps. Fuel and epoch are armed on the store of every
invocation.

Which limits belong in configuration (per plugin name) and their production
defaults is part of the 0.9.4 loader work; the host contract above does not
depend on it.

## 3. Artifact identity and signatures (implemented)

A plugin directory carries `plugin.toml` next to its `.wasm`:

```toml
[plugin]
name = "example"
wasm = "example.wasm"          # relative, no `..`, no absolute paths
sha256 = "<64 lowercase hex chars>"
abi = "exyonq:plugin@0.1.0"    # optional, must equal the host ABI
key_id = "release-2026"        # id of the trusted key that signed this artifact
signature = "<128 hex chars>"  # 64-byte Ed25519 signature over the statement
```

`exyonq_wasm_host::verify_artifact(dir, &trust)` reads the manifest, resolves
the wasm path **inside** the artifact directory, reads the wasm **once**,
hashes those bytes with SHA-256 and compares them with the manifest, then
verifies the Ed25519 signature with `ring` over the canonical statement in
§4, using the public key registered under `key_id` in `PluginTrust`. Finally
it checks the optional ABI against `HOST_PLUGIN_ABI`. The returned
`VerifiedArtifact` carries the exact bytes that were hashed and verified, and
`WasmPlugin::load_artifact` passes those bytes to `Module::new` — the file is
not re-read, so what was verified is what Wasmtime compiles.
`WasmPluginManager::load_plugin` takes the artifact directory plus the trust
store and is the manager's only loader entry point; there is no unverified path
into the plugin map. `WasmPlugin::load` remains for direct in-process Wasmtime
tests and is documented as unverified.

A missing manifest, traversal/absolute path, digest mismatch, missing or
malformed signature, unknown or revoked key, tampered manifest field or
foreign ABI is refused before Wasmtime compiles anything. The WIT contract
gate also fails when `HOST_PLUGIN_ABI` drifts from the WIT package version, so
the loader cannot advertise an ABI it does not implement.

Tests: `wasm/exyonq-wasm-host/tests/artifact_verify.rs` (see §7).

## 4. The signed statement (implemented)

The Ed25519 signature covers exactly this byte string (UTF-8, `\n` is one
byte, `<len>` is the decimal byte length of the field that follows):

```text
exyonq-plugin-artifact/v1\n
name <len>:<name>\n
wasm <len>:<wasm>\n
sha256 <len>:<lowercase sha256 hex of the wasm bytes>\n
abi <len>:<declared abi, empty when the manifest omits it>\n
```

Decisions that are part of the contract:

- **Domain separation.** The `exyonq-plugin-artifact/v1` prefix keeps this
  signature out of any other protocol that signs with the same key. A change
  to the layout requires a new prefix version, never a silent edit.
- **Length prefixes** make the statement unambiguous for any field content
  (a name containing `\n` cannot forge another field).
- **The digest is the host-observed lowercase hex**, so an uppercase manifest
  digest does not change the signed bytes; the digest comparison already
  normalises case.
- **`abi` is signed as declared** and empty when omitted. A host ABI bump
  therefore does not invalidate old signatures; the separate ABI check decides
  compatibility.
- **`key_id` is the verification selector, not part of the statement.** The
  signature must verify under the selected key, so swapping `key_id` to
  another trusted key fails verification; including the selector in the
  payload would add no binding.

## 5. Trust store and key handling (implemented)

Trusted keys are registered explicitly in a TOML trust store, or
programmatically with `PluginTrust::add_key`:

```toml
revoked = ["old-key"]

[[key]]
id = "release-2026"
public_key = "<64 hex chars = raw 32-byte Ed25519 public key>"
```

Rules, all fail-closed:

- an empty trust store trusts nobody, so every signed artifact is refused;
- a `key_id` that is not registered → `unknown signing key`;
- a `key_id` in `revoked` → `signing key revoked`, even if its public key is
  still in the store (revocation wins);
- duplicate key ids, malformed hex, an empty id and unknown fields in the
  trust store are rejected;
- the host never derives a key from a release identity and never reuses
  release private material. Tests generate ephemeral keys with
  `ring`'s `SystemRandom`; no key material is committed.

Offline verification is implemented: `exyonqctl plugin verify <artifact-dir>
--trust <trust.toml> [--json]` calls the same `verify_artifact` and exits `0`
only when manifest, digest, ABI and Ed25519 signature verify; every rejection
exits `2` with the reason. Real E2E:
`scripts/e2e/ng23-plugin-verify-e2e.py` (20 checks: valid accept and JSON,
tampered wasm/manifest, missing signature, unknown/revoked key, foreign ABI,
traversal, missing manifest, malformed/empty trust store, wrong private key,
uppercase-digest normalisation and a second trusted key).

Pending integration (not part of this increment): wiring the trust-store path
into server configuration, and key distribution/rotation. They change no rule
above.

## 6. Dependency decision

`ring 0.17` (resolved 0.17.14) is a direct dependency of
`wasm/exyonq-wasm-host` only. It was already in the graph through
`rustls`, `quinn-proto`, `rcgen`, `instant-acme` and `exyonq-http3-provider-quiche`,
so the lockfile gains one dependency edge and no new package. No custom
cryptography, no `unsafe` in this crate (`#![forbid(unsafe_code)]`), and
`cargo deny` passing is a supply-chain check, not a cryptographic audit.

## 7. Tests that pin the contract

| Test | Contract |
| --- | --- |
| `wasm/exyonq-wasm-host/tests/plugin_load.rs::incomplete_limits_are_rejected_at_load` | zero fuel / sub-page memory are load errors |
| `wasm/exyonq-wasm-host/tests/plugin_load.rs::memory_ceiling_is_enforced_per_plugin` | 1 MiB ceiling traps a 4 MiB grow; 8 MiB allows the same guest |
| `wasm/exyonq-wasm-host` unit tests | fuel exhaustion, epoch deadline and pooling stay enabled |
| `artifact_verify.rs::signed_artifact_loads_and_invokes` | valid signature accepted; verified bytes load and invoke |
| `artifact_verify.rs::signing_statement_layout_is_pinned` | exact canonical bytes (including length prefixes) |
| `artifact_verify.rs::missing_signature_is_rejected_before_compiling` | absent signature fails closed |
| `artifact_verify.rs::invalid_signature_is_rejected` | altered signature bytes fail |
| `artifact_verify.rs::unknown_signing_key_is_rejected` / `revoked_key_is_rejected_even_when_its_public_key_is_present` | unknown and revoked keys fail |
| `artifact_verify.rs::signature_from_another_private_key_is_rejected` | manifest key id cannot redirect a signature |
| `artifact_verify.rs::manifest_tamper_is_rejected_by_the_signature` | altered manifest field fails |
| `artifact_verify.rs::wasm_tamper_is_rejected_by_digest` | altered wasm fails before signature |
| `artifact_verify.rs::signature_is_checked_before_compilation` | uncompilable bytes yield the signature error, not an engine error |
| `artifact_verify.rs::verified_bytes_are_the_bytes_the_loader_compiles` | post-verification file swap cannot change compiled content |
| `artifact_verify.rs::trust_store_parses_keys_and_revocations` / `malformed_trust_store_is_rejected` | trust-store parsing and revocation semantics |
| `artifact_verify.rs::manager_only_loads_verified_artifacts` | the manager refuses an unsigned artifact and loads a signed one |
| `artifact_verify.rs::foreign_abi_is_rejected` / `path_traversal_and_missing_manifest_are_rejected` | ABI and path identity |
| `scripts/gates/wit-contract-gate.sh --selftest` | hash drift, version change and host-ABI drift fail closed; `--update` is the only way to re-pin |
