#![forbid(unsafe_code)]
/*
 * Copyright 2026 Antonio Cantallops Alba
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
//! Wasmtime host for ExyonQ L4 WASM plugins (v0.4 prep).
//!
//! Not wired into `exyonq-core` until the v0.4 gate — see ADR-009.

use std::{
    collections::HashMap,
    path::Path,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};

use dashmap::DashMap;
use ring::signature::{UnparsedPublicKey, ED25519};
use wasmtime::{
    Config, Engine, InstanceAllocationStrategy, Linker, Module, PoolingAllocationConfig, Store,
};

#[derive(Debug, thiserror::Error)]
pub enum WasmHostError {
    #[error("Wasmtime engine error: {0}")]
    Engine(#[from] wasmtime::Error),
    #[error("Plugin not found: {0}")]
    PluginNotFound(String),
    #[error("Plugin execution exceeded fuel budget")]
    FuelExhausted,
    #[error("Invalid plugin limits: {0}")]
    InvalidLimits(String),
    #[error("Plugin artifact rejected: {0}")]
    ArtifactRejected(String),
    #[error("Plugin artifact signature rejected: {0}")]
    ArtifactSignatureRejected(String),
    #[error("Invalid plugin trust store: {0}")]
    InvalidTrustStore(String),
    #[error("Plugin execution timeout: {0}ms")]
    Timeout(u64),
    #[error("Memory limit exceeded: {0} bytes")]
    MemoryLimit(u64),
    #[error("Invalid plugin ABI: {0}")]
    InvalidAbi(String),
}

pub type Result<T> = std::result::Result<T, WasmHostError>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FilterAction {
    Continue,
    Respond {
        status: u16,
        headers: Vec<(String, String)>,
        body: Option<Vec<u8>>,
    },
    CloseConnection,
}

pub struct RequestView<'a> {
    pub id: u64,
    pub conn_id: u64,
    pub method: &'a str,
    pub path: &'a str,
    pub host: &'a str,
    pub remote_addr: &'a str,
    pub remote_port: u16,
    pub headers: &'a [(String, String)],
    pub body: Option<&'a [u8]>,
}

struct PluginHostState {
    pending_metrics: Vec<MetricEvent>,
    response_headers: Vec<(String, String)>,
    kv_store: Arc<SharedKvStore>,
    #[allow(dead_code)]
    current_req_id: u64,
    invocation_start: Instant,
    bytes_written_to_guest: u64,
}

#[derive(Clone)]
#[allow(dead_code)]
struct MetricEvent {
    name: String,
    value: f64,
    labels: Vec<(String, String)>,
    kind: String,
}

pub struct SharedKvStore {
    inner: DashMap<String, KvEntry>,
}

struct KvEntry {
    value: Vec<u8>,
    expires_at: Instant,
}

impl SharedKvStore {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            inner: DashMap::new(),
        })
    }

    pub fn get(&self, key: &str) -> Option<Vec<u8>> {
        let entry = self.inner.get(key)?;
        if entry.expires_at > Instant::now() {
            Some(entry.value.clone())
        } else {
            drop(entry);
            self.inner.remove(key);
            None
        }
    }

    pub fn cas(&self, key: &str, expected: Option<&[u8]>, new_value: &[u8], ttl: Duration) -> bool {
        use dashmap::mapref::entry::Entry;

        match self.inner.entry(key.to_string()) {
            Entry::Occupied(mut entry) => {
                let current = &entry.get().value;
                let still_valid = entry.get().expires_at > Instant::now();

                if !still_valid {
                    if expected.is_none() {
                        entry.insert(KvEntry {
                            value: new_value.to_vec(),
                            expires_at: Instant::now() + ttl,
                        });
                        return true;
                    }
                    return false;
                }

                match expected {
                    Some(exp) if exp == current.as_slice() => {
                        entry.insert(KvEntry {
                            value: new_value.to_vec(),
                            expires_at: Instant::now() + ttl,
                        });
                        true
                    }
                    None => false,
                    _ => false,
                }
            }
            Entry::Vacant(entry) => {
                if expected.is_none() {
                    entry.insert(KvEntry {
                        value: new_value.to_vec(),
                        expires_at: Instant::now() + ttl,
                    });
                    true
                } else {
                    false
                }
            }
        }
    }
}

/// Per-plugin resource limits (NG-23).
///
/// The plugin contract makes these **mandatory**: a plugin is never loaded with
/// host defaults, and every field is validated before the engine exists. The
/// memory ceiling is enforced by the engine's pooling allocator
/// (`max_memory_size`), the fuel budget and epoch deadline by the store of every
/// invocation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PluginLimits {
    /// Instructions (fuel) available to one invocation.
    pub fuel: u64,
    /// Epoch-interruption deadline in ticks; the host increments the engine
    /// epoch to cancel a runaway invocation.
    pub epoch_ticks: u64,
    /// Maximum linear memory a plugin may grow to, in bytes.
    pub max_memory_bytes: usize,
}

impl PluginLimits {
    pub const DEFAULT_FUEL: u64 = 10_000_000;
    pub const DEFAULT_EPOCH_TICKS: u64 = 5;
    pub const DEFAULT_MAX_MEMORY_BYTES: usize = 64 * 1024 * 1024;

    pub fn new(fuel: u64, epoch_ticks: u64, max_memory_bytes: usize) -> Self {
        Self {
            fuel,
            epoch_ticks,
            max_memory_bytes,
        }
    }

    /// Reject incomplete or absurd limits instead of clamping silently.
    pub fn validate(&self) -> Result<()> {
        if self.fuel == 0 {
            return Err(WasmHostError::InvalidLimits(
                "fuel must be > 0 (no plugin runs on host defaults)".into(),
            ));
        }
        if self.epoch_ticks == 0 {
            return Err(WasmHostError::InvalidLimits(
                "epoch_ticks must be > 0".into(),
            ));
        }
        const WASM_PAGE: usize = 64 * 1024;
        if self.max_memory_bytes < WASM_PAGE {
            return Err(WasmHostError::InvalidLimits(format!(
                "max_memory_bytes must be >= one wasm page ({WASM_PAGE})"
            )));
        }
        if self.max_memory_bytes > 1024 * 1024 * 1024 {
            return Err(WasmHostError::InvalidLimits(
                "max_memory_bytes must be <= 1 GiB".into(),
            ));
        }
        Ok(())
    }
}

impl Default for PluginLimits {
    fn default() -> Self {
        Self {
            fuel: Self::DEFAULT_FUEL,
            epoch_ticks: Self::DEFAULT_EPOCH_TICKS,
            max_memory_bytes: Self::DEFAULT_MAX_MEMORY_BYTES,
        }
    }
}

/// ABI version this host implements. Kept in sync with the WIT package and the
/// pinned contract fixture by `scripts/gates/wit-contract-gate.sh`.
pub const HOST_PLUGIN_ABI: &str = "exyonq:plugin@0.1.0";
/// Artifact manifest file expected next to the plugin's `.wasm`.
pub const MANIFEST_FILE: &str = "plugin.toml";
/// Domain-separation prefix of the canonical statement an artifact signature
/// covers. Bump the `vN` suffix if the statement layout ever changes.
pub const ARTIFACT_SIGNING_DOMAIN: &str = "exyonq-plugin-artifact/v1";

/// Verified identity of a plugin artifact on disk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArtifactInfo {
    pub name: String,
    pub abi: String,
    pub sha256: String,
    pub wasm_path: std::path::PathBuf,
    /// Id of the trusted key whose Ed25519 signature accepted this artifact.
    pub key_id: String,
}

/// An artifact whose manifest, digest and Ed25519 signature verified, together
/// with the exact wasm bytes those checks covered.
///
/// [`WasmPlugin::load_artifact`] compiles [`Self::wasm_bytes`] rather than
/// reopening the path, so the bytes that were verified are the bytes Wasmtime
/// compiles.
#[derive(Debug, Clone)]
pub struct VerifiedArtifact {
    /// Verified manifest identity.
    pub info: ArtifactInfo,
    wasm_bytes: Vec<u8>,
}

impl VerifiedArtifact {
    /// Byte-for-byte content that the digest and signature covered.
    pub fn wasm_bytes(&self) -> &[u8] {
        &self.wasm_bytes
    }

    /// Consume the artifact, keeping the verified identity and wasm bytes.
    pub fn into_parts(self) -> (ArtifactInfo, Vec<u8>) {
        (self.info, self.wasm_bytes)
    }
}

/// Public half of a plugin signing key trusted by this host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustedPluginKey {
    /// Stable identifier written in `plugin.toml` as `key_id`.
    pub id: String,
    /// Raw Ed25519 public key (32 bytes).
    pub public_key: [u8; 32],
}

/// Trusted plugin signing keys and the ids that have been revoked.
///
/// Constructed from a TOML key file or programmatically. An empty store trusts
/// nobody, so every signed artifact is refused. The host never derives a key
/// from a release identity or a private key automatically: the operator
/// registers the public halves explicitly.
#[derive(Debug, Clone, Default)]
pub struct PluginTrust {
    keys: Vec<TrustedPluginKey>,
    revoked: Vec<String>,
}

impl PluginTrust {
    /// Empty trust store; every artifact is refused until a key is added.
    pub fn new() -> Self {
        Self::default()
    }

    /// Add a trusted key. Refuses an empty id or a duplicate id.
    pub fn add_key(&mut self, id: impl Into<String>, public_key: [u8; 32]) -> Result<()> {
        let id = id.into();
        let id = id.trim();
        if id.is_empty() {
            return Err(WasmHostError::InvalidTrustStore(
                "trusted key id must not be empty".into(),
            ));
        }
        if self.keys.iter().any(|key| key.id == id) {
            return Err(WasmHostError::InvalidTrustStore(format!(
                "duplicate trusted key id: {id}"
            )));
        }
        self.keys.push(TrustedPluginKey {
            id: id.to_string(),
            public_key,
        });
        Ok(())
    }

    /// Revoke a key id. Revocation wins over a present public key and does not
    /// require the key to be in the store.
    pub fn revoke(&mut self, id: impl Into<String>) {
        let id = id.into();
        let id = id.trim();
        if !id.is_empty() && !self.revoked.iter().any(|revoked| revoked == id) {
            self.revoked.push(id.to_string());
        }
    }

    /// Parse a trust store:
    ///
    /// ```toml
    /// revoked = ["old-key"]
    ///
    /// [[key]]
    /// id = "release-2026"
    /// public_key = "<64 hex chars>"
    /// ```
    pub fn from_toml(raw: &str) -> Result<Self> {
        let file: TrustFile = toml::from_str(raw)
            .map_err(|err| WasmHostError::InvalidTrustStore(format!("invalid TOML: {err}")))?;
        let mut trust = Self::new();
        for key in file.key {
            let public_key = decode_hex::<32>(key.public_key.trim()).ok_or_else(|| {
                WasmHostError::InvalidTrustStore(format!(
                    "public_key for {:?} must be 64 hex characters",
                    key.id
                ))
            })?;
            trust.add_key(key.id, public_key)?;
        }
        for id in file.revoked {
            trust.revoke(id);
        }
        Ok(trust)
    }

    /// Load and parse a trust store file.
    pub fn load(path: &Path) -> Result<Self> {
        let raw = std::fs::read_to_string(path).map_err(|err| {
            WasmHostError::InvalidTrustStore(format!("cannot read {}: {err}", path.display()))
        })?;
        Self::from_toml(&raw)
    }

    fn key(&self, id: &str) -> Option<&[u8; 32]> {
        self.keys
            .iter()
            .find(|key| key.id == id)
            .map(|key| &key.public_key)
    }

    fn is_revoked(&self, id: &str) -> bool {
        self.revoked.iter().any(|revoked| revoked == id)
    }
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct TrustFile {
    #[serde(default)]
    revoked: Vec<String>,
    #[serde(default)]
    key: Vec<TrustKeyFile>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct TrustKeyFile {
    id: String,
    public_key: String,
}

#[derive(serde::Deserialize)]
struct ManifestFile {
    plugin: ManifestTable,
}

#[derive(serde::Deserialize)]
struct ManifestTable {
    name: String,
    wasm: String,
    sha256: String,
    #[serde(default)]
    abi: Option<String>,
    #[serde(default)]
    key_id: Option<String>,
    #[serde(default)]
    signature: Option<String>,
}

fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn decode_hex<const N: usize>(value: &str) -> Option<[u8; N]> {
    let bytes = value.as_bytes();
    if bytes.len() != N * 2 {
        return None;
    }
    let mut out = [0u8; N];
    // The length is already checked to be exactly `N * 2`, so every chunk is
    // a full pair.
    for (index, pair) in bytes.chunks(2).enumerate() {
        out[index] = (hex_value(pair[0])? << 4) | hex_value(pair[1])?;
    }
    Some(out)
}

fn statement_field(out: &mut Vec<u8>, label: &str, value: &str) {
    out.extend_from_slice(label.as_bytes());
    out.push(b' ');
    out.extend_from_slice(value.len().to_string().as_bytes());
    out.push(b':');
    out.extend_from_slice(value.as_bytes());
    out.push(b'\n');
}

/// Canonical byte string covered by an artifact Ed25519 signature.
///
/// Layout (UTF-8, `\n` is one byte, `<len>` is decimal byte length):
///
/// ```text
/// exyonq-plugin-artifact/v1\n
/// name <len>:<name>\n
/// wasm <len>:<wasm>\n
/// sha256 <len>:<lowercase sha256 hex of the wasm bytes>\n
/// abi <len>:<declared abi, empty when the manifest omits it>\n
/// ```
///
/// Length prefixes make the statement unambiguous for any field content; the
/// digest binds the wasm bytes and the remaining fields bind the manifest.
fn signing_statement(name: &str, wasm: &str, sha256: &str, abi: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(96 + name.len() + wasm.len() + sha256.len() + abi.len());
    out.extend_from_slice(ARTIFACT_SIGNING_DOMAIN.as_bytes());
    out.push(b'\n');
    statement_field(&mut out, "name", name);
    statement_field(&mut out, "wasm", wasm);
    statement_field(&mut out, "sha256", sha256);
    statement_field(&mut out, "abi", abi);
    out
}

fn rejected_signature(reason: impl Into<String>) -> WasmHostError {
    WasmHostError::ArtifactSignatureRejected(reason.into())
}

/// Verify a plugin artifact directory end to end: manifest, wasm digest, ABI
/// and Ed25519 signature over the canonical statement.
///
/// NG-23 identity and signature half: the loader refuses a `.wasm` whose bytes
/// do not match the digest in `plugin.toml`, an absolute or `..`-escaping wasm
/// path, a missing manifest, an ABI that does not match [`HOST_PLUGIN_ABI`], a
/// missing or malformed signature, and a signature from an unknown or revoked
/// key. Every check runs before Wasmtime compiles anything, and the returned
/// [`VerifiedArtifact`] carries the exact bytes that were hashed and verified.
pub fn verify_artifact(dir: &Path, trust: &PluginTrust) -> Result<VerifiedArtifact> {
    let manifest_path = dir.join(MANIFEST_FILE);
    let raw = std::fs::read_to_string(&manifest_path).map_err(|err| {
        WasmHostError::ArtifactRejected(format!("cannot read {}: {err}", manifest_path.display()))
    })?;
    let manifest: ManifestFile = toml::from_str(&raw).map_err(|err| {
        WasmHostError::ArtifactRejected(format!("invalid {}: {err}", manifest_path.display()))
    })?;
    let table = manifest.plugin;
    if table.name.trim().is_empty() {
        return Err(WasmHostError::ArtifactRejected(
            "manifest name must not be empty".into(),
        ));
    }
    let relative = Path::new(&table.wasm);
    if relative.as_os_str().is_empty() || relative.is_absolute() {
        return Err(WasmHostError::ArtifactRejected(
            "manifest wasm must be a relative path inside the artifact directory".into(),
        ));
    }
    if relative
        .components()
        .any(|component| !matches!(component, std::path::Component::Normal(_)))
    {
        return Err(WasmHostError::ArtifactRejected(
            "manifest wasm must not contain path traversal components".into(),
        ));
    }
    let wasm_path = dir.join(relative);
    // Read the wasm exactly once. The digest and the signature cover these
    // bytes, and the loader compiles these same bytes (never the path again).
    let bytes = std::fs::read(&wasm_path).map_err(|err| {
        WasmHostError::ArtifactRejected(format!("cannot read {}: {err}", wasm_path.display()))
    })?;
    let observed = sha256_hex(&bytes);
    if observed != table.sha256.trim().to_ascii_lowercase() {
        return Err(WasmHostError::ArtifactRejected(format!(
            "sha256 mismatch for {}: manifest={} observed={observed}",
            wasm_path.display(),
            table.sha256
        )));
    }

    let signature_hex = table
        .signature
        .as_deref()
        .ok_or_else(|| rejected_signature("artifact has no signature"))?;
    let key_id = table
        .key_id
        .as_deref()
        .map(str::trim)
        .filter(|id| !id.is_empty())
        .ok_or_else(|| rejected_signature("manifest has no key_id"))?;
    if trust.is_revoked(key_id) {
        return Err(rejected_signature(format!("signing key revoked: {key_id}")));
    }
    let public_key = trust
        .key(key_id)
        .ok_or_else(|| rejected_signature(format!("unknown signing key: {key_id}")))?;
    let signature = decode_hex::<64>(signature_hex.trim())
        .ok_or_else(|| rejected_signature("signature must be 64 bytes of hex"))?;
    let statement = signing_statement(
        &table.name,
        &table.wasm,
        &observed,
        table.abi.as_deref().unwrap_or(""),
    );
    UnparsedPublicKey::new(&ED25519, public_key.as_slice())
        .verify(&statement, &signature)
        .map_err(|_| {
            rejected_signature(format!("signature verification failed for key {key_id}"))
        })?;

    let abi = match table.abi.as_deref() {
        Some(abi) if abi == HOST_PLUGIN_ABI => abi.to_string(),
        Some(abi) => {
            return Err(WasmHostError::ArtifactRejected(format!(
                "ABI mismatch: manifest={abi} host={HOST_PLUGIN_ABI}"
            )))
        }
        None => HOST_PLUGIN_ABI.to_string(),
    };

    Ok(VerifiedArtifact {
        info: ArtifactInfo {
            name: table.name,
            abi,
            sha256: observed,
            wasm_path,
            key_id: key_id.to_string(),
        },
        wasm_bytes: bytes,
    })
}

pub struct WasmPlugin {
    name: String,
    module: Module,
    #[allow(dead_code)]
    config_json: String,
    engine: Engine,
    limits: PluginLimits,
}

impl WasmPlugin {
    /// Load a plugin directly from a wasm path **without** artifact
    /// verification.
    ///
    /// Only for tests and embedding experiments that build the module bytes in
    /// process. Deployed artifacts must go through [`Self::load_artifact`],
    /// which verifies the manifest, digest and Ed25519 signature first.
    pub fn load(
        name: &str,
        wasm_path: &Path,
        config_json: &str,
        limits: PluginLimits,
    ) -> Result<Self> {
        limits.validate()?;
        let engine = create_engine_with_memory_limit(limits.max_memory_bytes)?;
        let module = Module::from_file(&engine, wasm_path)?;
        Ok(Self {
            name: name.to_string(),
            module,
            config_json: config_json.to_string(),
            engine,
            limits,
        })
    }

    /// Load a plugin only after its manifest, wasm digest and Ed25519 signature
    /// verify, then compile the exact bytes that were verified.
    pub fn load_artifact(
        dir: &Path,
        config_json: &str,
        limits: PluginLimits,
        trust: &PluginTrust,
    ) -> Result<Self> {
        let artifact = verify_artifact(dir, trust)?;
        limits.validate()?;
        let engine = create_engine_with_memory_limit(limits.max_memory_bytes)?;
        let module = Module::new(&engine, artifact.wasm_bytes())?;
        Ok(Self {
            name: artifact.info.name,
            module,
            config_json: config_json.to_string(),
            engine,
            limits,
        })
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn call_on_request_headers(
        &self,
        req: &RequestView<'_>,
        kv_store: Arc<SharedKvStore>,
    ) -> Result<FilterAction> {
        let host_state = PluginHostState {
            pending_metrics: Vec::new(),
            response_headers: Vec::new(),
            kv_store,
            current_req_id: req.id,
            invocation_start: Instant::now(),
            bytes_written_to_guest: 0,
        };

        let mut store = Store::new(&self.engine, host_state);
        store.set_fuel(self.limits.fuel)?;
        store.set_epoch_deadline(self.limits.epoch_ticks);

        let instance = create_instance_with_host_functions(&mut store, &self.module)?;

        let memory = instance
            .get_memory(&mut store, "memory")
            .ok_or_else(|| WasmHostError::InvalidAbi("no exported memory".into()))?;

        let remote_addr_bytes = req.remote_addr.as_bytes();
        let headers_buf = serialize_headers_null_separated(req.headers);
        let base_offset = 65536u32;
        let remote_addr_ptr = base_offset;
        let headers_ptr = base_offset + remote_addr_bytes.len() as u32 + 1;
        let write_start = base_offset as usize;
        let total_needed = remote_addr_bytes.len() + 1 + headers_buf.len();
        if write_start + total_needed > memory.data_size(&store) {
            return Err(WasmHostError::MemoryLimit(total_needed as u64));
        }

        let mem_data = memory.data_mut(&mut store);
        mem_data[write_start..write_start + remote_addr_bytes.len()]
            .copy_from_slice(remote_addr_bytes);
        mem_data[write_start + remote_addr_bytes.len()] = 0;

        let headers_start = write_start + remote_addr_bytes.len() + 1;
        mem_data[headers_start..headers_start + headers_buf.len()].copy_from_slice(&headers_buf);
        store.data_mut().bytes_written_to_guest = total_needed as u64;

        let func = instance
            .get_typed_func::<(u64, u32, u32, u32, u32), i32>(
                &mut store,
                "exyonq_on_request_headers",
            )
            .map_err(|e| WasmHostError::InvalidAbi(e.to_string()))?;

        let ret_value = match func.call(
            &mut store,
            (
                req.id,
                remote_addr_ptr,
                remote_addr_bytes.len() as u32,
                headers_ptr,
                headers_buf.len() as u32,
            ),
        ) {
            Err(e) if is_fuel_error(&e) => return Err(WasmHostError::FuelExhausted),
            Err(e) if is_trap_error(&e) => return Err(WasmHostError::Engine(e)),
            Err(e) => return Err(WasmHostError::Engine(e)),
            Ok(v) => v,
        };

        let host_state = store.data();
        let elapsed_us = host_state.invocation_start.elapsed().as_micros() as u64;
        let response_headers = host_state.response_headers.clone();

        Ok(match ret_value & 0xFFFF {
            0 => FilterAction::Continue,
            1 => {
                let status = (ret_value >> 16) as u16;
                FilterAction::Respond {
                    status,
                    headers: response_headers,
                    body: Some(
                        format!(
                            "{{\"error\":\"rate limit exceeded\",\"elapsed_us\":{elapsed_us}}}"
                        )
                        .into_bytes(),
                    ),
                }
            }
            2 => FilterAction::CloseConnection,
            _ => FilterAction::Continue,
        })
    }
}

/// Engine with InstancePooling, fuel metering, and epoch interruption enabled.
pub fn engine_for_tests() -> Result<Engine> {
    create_engine()
}

/// Compile WAT bytes and invoke an exported `(func (result i32))` with a fuel budget.
pub fn invoke_i32_with_fuel(wat: &str, export: &str, fuel: u64) -> Result<i32> {
    let wasm_bytes = wat::parse_str(wat).map_err(|e| WasmHostError::InvalidAbi(e.to_string()))?;
    let engine = create_engine()?;
    let module = Module::new(&engine, wasm_bytes)?;
    let mut store = Store::new(&engine, ());
    store.set_fuel(fuel)?;
    // `create_engine` enables epoch interruption. Wasmtime's default deadline is 0
    // (already elapsed), so every call traps immediately unless a future deadline is
    // set. Fuel-only helpers must arm a deadline so fuel remains the limiter; epoch
    // traps also match `is_fuel_interrupt_trap` ("interrupt") and would otherwise
    // report false `FuelExhausted` (see invoke_latency / const-answer with large fuel).
    store.set_epoch_deadline(u64::MAX / 4);
    let instance = Linker::new(&engine).instantiate(&mut store, &module)?;
    let func = instance.get_typed_func::<(), i32>(&mut store, export)?;
    match func.call(&mut store, ()) {
        Err(e) if is_fuel_error(&e) || is_fuel_interrupt_trap(&e) => {
            Err(WasmHostError::FuelExhausted)
        }
        Err(e) => Err(WasmHostError::Engine(e)),
        Ok(v) => Ok(v),
    }
}

/// Compile WAT and invoke with epoch deadline; caller must increment engine epoch to interrupt.
pub fn invoke_with_epoch_deadline(
    engine: &Engine,
    wat: &str,
    export: &str,
    fuel: u64,
    epoch_deadline: u64,
) -> Result<()> {
    let wasm_bytes = wat::parse_str(wat).map_err(|e| WasmHostError::InvalidAbi(e.to_string()))?;
    let module = Module::new(engine, wasm_bytes)?;
    let mut store = Store::new(engine, ());
    store.set_fuel(fuel)?;
    store.set_epoch_deadline(epoch_deadline);
    let instance = Linker::new(engine).instantiate(&mut store, &module)?;
    let func = instance.get_typed_func::<(), ()>(&mut store, export)?;
    match func.call(&mut store, ()) {
        Err(e) if is_epoch_error(&e) || is_fuel_interrupt_trap(&e) => {
            Err(WasmHostError::Timeout(0))
        }
        Err(e) if is_fuel_error(&e) => Err(WasmHostError::FuelExhausted),
        Err(e) => Err(WasmHostError::Engine(e)),
        Ok(()) => Ok(()),
    }
}

fn create_engine() -> Result<Engine> {
    create_engine_with_memory_limit(PluginLimits::DEFAULT_MAX_MEMORY_BYTES)
}

/// Engine whose pooling allocator refuses to grow any plugin memory beyond
/// `max_memory_bytes` (NG-23 per-plugin ceiling, enforced by Wasmtime).
fn create_engine_with_memory_limit(max_memory_bytes: usize) -> Result<Engine> {
    let mut config = Config::new();
    config.cranelift_opt_level(wasmtime::OptLevel::Speed);
    config.consume_fuel(true);
    config.epoch_interruption(true);

    let mut pool_config = PoolingAllocationConfig::default();
    pool_config.total_memories(256);
    pool_config.total_tables(256);
    pool_config.max_memory_size(max_memory_bytes);
    config.allocation_strategy(InstanceAllocationStrategy::Pooling(pool_config));

    Ok(Engine::new(&config)?)
}

fn create_instance_with_host_functions(
    store: &mut Store<PluginHostState>,
    module: &Module,
) -> Result<wasmtime::Instance> {
    let mut linker = Linker::<PluginHostState>::new(store.engine());

    linker.func_wrap(
        "env",
        "monotonic_now_ns",
        |_caller: wasmtime::Caller<'_, PluginHostState>| -> u64 {
            Instant::now().elapsed().as_nanos() as u64
        },
    )?;

    linker.func_wrap(
        "env",
        "kv_cas",
        |mut caller: wasmtime::Caller<'_, PluginHostState>,
         key_ptr: u32,
         key_len: u32,
         exp_ptr: u32,
         exp_len: u32,
         new_ptr: u32,
         new_len: u32,
         ttl_ms: u32|
         -> i32 {
            let memory = match caller.get_export("memory") {
                Some(wasmtime::Extern::Memory(m)) => m,
                _ => return -1,
            };
            let mem = memory.data(&caller);
            let key = match read_str_from_guest(mem, key_ptr, key_len) {
                Some(s) => s.to_string(),
                None => return -1,
            };
            let expected: Option<&[u8]> = if exp_len > 0 {
                let start = exp_ptr as usize;
                let end = start + exp_len as usize;
                if end > mem.len() {
                    return -1;
                }
                Some(&mem[start..end])
            } else {
                None
            };
            let new_start = new_ptr as usize;
            let new_end = new_start + new_len as usize;
            if new_end > mem.len() {
                return -1;
            }
            let new_value = &mem[new_start..new_end];
            let ttl = Duration::from_millis(ttl_ms as u64);
            let new_value_owned = new_value.to_vec();
            let expected_owned: Option<Vec<u8>> = expected.map(|e| e.to_vec());
            let swapped =
                caller
                    .data()
                    .kv_store
                    .cas(&key, expected_owned.as_deref(), &new_value_owned, ttl);
            if swapped {
                1
            } else {
                0
            }
        },
    )?;

    linker.func_wrap(
        "env",
        "kv_get",
        |mut caller: wasmtime::Caller<'_, PluginHostState>,
         key_ptr: u32,
         key_len: u32,
         out_ptr: u32,
         out_len: u32|
         -> i32 {
            let memory = match caller.get_export("memory") {
                Some(wasmtime::Extern::Memory(m)) => m,
                _ => return -1,
            };
            let key = {
                let mem = memory.data(&caller);
                match read_str_from_guest(mem, key_ptr, key_len) {
                    Some(s) => s.to_string(),
                    None => return -1,
                }
            };
            match caller.data().kv_store.get(&key) {
                None => 0,
                Some(value) => {
                    let copy_len = value.len().min(out_len as usize);
                    let mem_data = memory.data_mut(&mut caller);
                    let start = out_ptr as usize;
                    if start + copy_len > mem_data.len() {
                        return -1;
                    }
                    mem_data[start..start + copy_len].copy_from_slice(&value[..copy_len]);
                    copy_len as i32
                }
            }
        },
    )?;

    linker.func_wrap(
        "env",
        "emit_metric",
        |mut caller: wasmtime::Caller<'_, PluginHostState>,
         name_ptr: u32,
         name_len: u32,
         value: f64,
         _labels_ptr: u32,
         _labels_len: u32,
         kind_ptr: u32,
         kind_len: u32| {
            let memory = match caller.get_export("memory") {
                Some(wasmtime::Extern::Memory(m)) => m,
                _ => return,
            };
            let mem = memory.data(&caller);
            let name = read_str_from_guest(mem, name_ptr, name_len)
                .unwrap_or("unknown")
                .to_string();
            let kind = read_str_from_guest(mem, kind_ptr, kind_len)
                .unwrap_or("counter")
                .to_string();
            caller.data_mut().pending_metrics.push(MetricEvent {
                name,
                value,
                labels: Vec::new(),
                kind,
            });
        },
    )?;

    linker.func_wrap(
        "env",
        "set_response_header",
        |mut caller: wasmtime::Caller<'_, PluginHostState>,
         _req_id: u64,
         name_ptr: u32,
         name_len: u32,
         val_ptr: u32,
         val_len: u32|
         -> i32 {
            let memory = match caller.get_export("memory") {
                Some(wasmtime::Extern::Memory(m)) => m,
                _ => return -1,
            };
            let mem = memory.data(&caller);
            let name = read_str_from_guest(mem, name_ptr, name_len)
                .unwrap_or("x-plugin-header")
                .to_string();
            let value = read_str_from_guest(mem, val_ptr, val_len)
                .unwrap_or("")
                .to_string();
            caller.data_mut().response_headers.push((name, value));
            0
        },
    )?;

    linker.func_wrap(
        "env",
        "log",
        |mut caller: wasmtime::Caller<'_, PluginHostState>, msg_ptr: u32, msg_len: u32| {
            let memory = match caller.get_export("memory") {
                Some(wasmtime::Extern::Memory(m)) => m,
                _ => return,
            };
            let mem = memory.data(&caller);
            if let Some(msg) = read_str_from_guest(mem, msg_ptr, msg_len) {
                eprintln!("[wasm-plugin] {msg}");
            }
        },
    )?;

    Ok(linker.instantiate(store, module)?)
}

fn read_str_from_guest(mem: &[u8], ptr: u32, len: u32) -> Option<&str> {
    let start = ptr as usize;
    let end = start + len as usize;
    if end > mem.len() {
        return None;
    }
    std::str::from_utf8(&mem[start..end]).ok()
}

fn serialize_headers_null_separated(headers: &[(String, String)]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(headers.iter().map(|(k, v)| k.len() + v.len() + 2).sum());
    for (name, value) in headers {
        buf.extend_from_slice(name.as_bytes());
        buf.push(0);
        buf.extend_from_slice(value.as_bytes());
        buf.push(0);
    }
    buf
}

fn is_fuel_interrupt_trap(err: &wasmtime::Error) -> bool {
    format!("{err:#}")
        .to_ascii_lowercase()
        .contains("interrupt")
}

fn is_fuel_error(err: &wasmtime::Error) -> bool {
    // Prefer `{err:#}` so Wasmtime cause-chain text ("wasm trap: all fuel consumed…")
    // is visible; `to_string()` often only shows the outer backtrace header.
    let s = format!("{err:#}").to_ascii_lowercase();
    s.contains("fuel") || s.contains("out of fuel") || s.contains("all fuel")
}

fn is_epoch_error(err: &wasmtime::Error) -> bool {
    err.to_string().to_ascii_lowercase().contains("epoch")
}

fn is_trap_error(err: &wasmtime::Error) -> bool {
    err.to_string().to_ascii_lowercase().contains("trap")
}

pub struct WasmPluginManager {
    plugins: HashMap<String, WasmPlugin>,
    kv_store: Arc<SharedKvStore>,
    total_invocations: AtomicU64,
    total_rejected: AtomicU64,
    total_fuel_exhausted: AtomicU64,
}

impl Default for WasmPluginManager {
    fn default() -> Self {
        Self::new()
    }
}

impl WasmPluginManager {
    pub fn new() -> Self {
        Self {
            plugins: HashMap::new(),
            kv_store: SharedKvStore::new(),
            total_invocations: AtomicU64::new(0),
            total_rejected: AtomicU64::new(0),
            total_fuel_exhausted: AtomicU64::new(0),
        }
    }

    /// Load a plugin artifact after manifest, digest, ABI and signature
    /// verification. This is the manager's only loader entry point: there is no
    /// unverified path into the plugin map.
    pub fn load_plugin(
        &mut self,
        dir: &Path,
        config_json: &str,
        limits: PluginLimits,
        trust: &PluginTrust,
    ) -> Result<()> {
        let plugin = WasmPlugin::load_artifact(dir, config_json, limits, trust)?;
        self.plugins.insert(plugin.name().to_string(), plugin);
        Ok(())
    }

    pub fn run_http_filter_chain(&self, req: &RequestView<'_>) -> FilterAction {
        self.total_invocations.fetch_add(1, Ordering::Relaxed);

        for plugin in self.plugins.values() {
            match plugin.call_on_request_headers(req, Arc::clone(&self.kv_store)) {
                Ok(FilterAction::Continue) => continue,
                Ok(action @ FilterAction::Respond { .. }) => {
                    self.total_rejected.fetch_add(1, Ordering::Relaxed);
                    return action;
                }
                Ok(action @ FilterAction::CloseConnection) => {
                    self.total_rejected.fetch_add(1, Ordering::Relaxed);
                    return action;
                }
                Err(WasmHostError::FuelExhausted) => {
                    self.total_fuel_exhausted.fetch_add(1, Ordering::Relaxed);
                    eprintln!(
                        "[wasm-host] Plugin '{}' exhausted fuel budget — skipping",
                        plugin.name()
                    );
                    continue;
                }
                Err(e) => {
                    eprintln!(
                        "[wasm-host] Plugin '{}' error: {e} — skipping",
                        plugin.name()
                    );
                    continue;
                }
            }
        }

        FilterAction::Continue
    }

    pub fn stats(&self) -> PluginManagerStats {
        PluginManagerStats {
            loaded_plugins: self.plugins.len(),
            total_invocations: self.total_invocations.load(Ordering::Relaxed),
            total_rejected: self.total_rejected.load(Ordering::Relaxed),
            total_fuel_exhausted: self.total_fuel_exhausted.load(Ordering::Relaxed),
        }
    }
}

pub struct PluginManagerStats {
    pub loaded_plugins: usize,
    pub total_invocations: u64,
    pub total_rejected: u64,
    pub total_fuel_exhausted: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    const INFINITE_LOOP_WAT: &str = r#"
        (module
          (func (export "run") (result i32)
            (local $i i32)
            (local.set $i (i32.const 0))
            (loop $l
              (local.set $i (i32.add (local.get $i) (i32.const 1)))
              (br $l))
            (local.get $i))
        )
    "#;

    const CONST_ANSWER_WAT: &str = r#"
        (module
          (func (export "run") (result i32)
            i32.const 42)
        )
    "#;

    #[test]
    fn engine_enables_fuel_and_pooling() {
        let engine = engine_for_tests().expect("engine");
        let mut store = Store::new(&engine, ());
        store.set_fuel(1).expect("fuel");
        store.set_epoch_deadline(1);
    }

    #[test]
    fn fuel_trap_on_infinite_loop() {
        let err = invoke_i32_with_fuel(INFINITE_LOOP_WAT, "run", 10_000)
            .expect_err("fuel should exhaust");
        assert!(
            matches!(err, WasmHostError::FuelExhausted),
            "expected FuelExhausted, got {err:?}"
        );
    }

    #[test]
    fn const_answer_invoke_succeeds_with_fuel_budget() {
        let v =
            invoke_i32_with_fuel(CONST_ANSWER_WAT, "run", 1_000_000).expect("const answer invoke");
        assert_eq!(v, 42);
    }

    #[test]
    fn epoch_deadline_configured() {
        let engine = engine_for_tests().expect("engine");
        let mut store = Store::new(&engine, ());
        store.set_epoch_deadline(5);
    }

    #[test]
    fn test_kv_cas_first_insert() {
        let store = SharedKvStore::new();
        assert!(store.cas("key1", None, b"value1", Duration::from_secs(60)));
        assert!(!store.cas("key1", None, b"value2", Duration::from_secs(60)));
        assert!(store.cas("key1", Some(b"value1"), b"value2", Duration::from_secs(60)));
    }

    #[test]
    fn test_serialize_headers() {
        let headers = vec![
            ("Content-Type".to_string(), "application/json".to_string()),
            ("X-Request-ID".to_string(), "abc123".to_string()),
        ];
        let buf = serialize_headers_null_separated(&headers);
        let expected = b"Content-Type\0application/json\0X-Request-ID\0abc123\0";
        assert_eq!(buf, expected);
    }

    #[test]
    fn test_read_str_from_guest() {
        let mem = b"hello world\0extra data";
        assert_eq!(read_str_from_guest(mem, 0, 5), Some("hello"));
        assert_eq!(read_str_from_guest(mem, 6, 5), Some("world"));
        assert_eq!(read_str_from_guest(mem, 100, 5), None);
    }
}
