# 092 — WASM plugin API v1: versioning, signatures and per-plugin limits

Status: **in progress (0.9.4 / NG-23)** — versioned contract and limits are
implemented; artifact signatures are the remaining piece.
Owner of the contract: `wasm/wit/exyonq-plugin.wit` (ABI) and
`wasm/exyonq-wasm-host` (host side).

```text
PACKAGE = exyonq:plugin
VERSIONING = SemVer on the WIT package version
CONTRACT_GATE = scripts/gates/wit-contract-gate.sh (CI: security / integrity-gates)
LIMITS = MANDATORY (fuel, epoch ticks, linear-memory ceiling)
SIGNATURES = NOT IMPLEMENTED YET
```

## 1. Versioned interface

`wasm/wit/exyonq-plugin.wit` declares `package exyonq:plugin@MAJOR.MINOR.PATCH`.
The package version is the ABI version:

- **breaking** change (removed/renamed export, changed signature, changed
  record layout) → **MAJOR** bump;
- additive change → **MINOR**;
- comment/docs only → **PATCH**.

The host refuses a guest whose MAJOR does not match the host's supported ABI.
Right now there is a single ABI line (`0.x`, pre-stable): the robot is stable
enough to be frozen when signatures land, and **0.9.4 must not call it 1.0**
before that.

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

## 3. Artifact signatures (pending)

The remaining NG-23 item is artifact identity: a plugin directory/manifest
carries the SHA-256 of the `.wasm` and an Ed25519 signature over the manifest.
The loader verifies both against a configured key set before instantiating and
refuses unknown keys — never warn-and-run. This reuses the release signing
material (`exyonq-release` SSH/Ed25519 identity) and adds `exyonqctl plugin
verify` for offline checks.

## 4. Tests that pin the contract

| Test | Contract |
| --- | --- |
| `wasm/exyonq-wasm-host/tests/plugin_load.rs::incomplete_limits_are_rejected_at_load` | zero fuel / sub-page memory are load errors |
| `wasm/exyonq-wasm-host/tests/plugin_load.rs::memory_ceiling_is_enforced_per_plugin` | 1 MiB ceiling traps a 4 MiB grow; 8 MiB allows the same guest |
| `wasm/exyonq-wasm-host` unit tests | fuel exhaustion, epoch deadline and pooling stay enabled |
| `scripts/gates/wit-contract-gate.sh --selftest` | hash drift and version change both fail closed; `--update` is the only way to re-pin |
