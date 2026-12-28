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
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Health {
    pub status: String,
    pub generation: u64,
    pub revision: u64,
    pub draining: bool,
    pub reload_in_progress: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Stats {
    pub generation: u64,
    pub revision: u64,
    pub uptime_s: u64,
    pub active_connections: u64,
    pub draining: bool,
    pub reload_in_progress: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fingerprint: Option<String>,
    pub version: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Revision {
    pub revision: u64,
    pub generation: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CapabilitySet {
    pub api_version: String,
    pub features: BTreeMap<String, bool>,
}

impl Default for CapabilitySet {
    fn default() -> Self {
        Self {
            api_version: "v1".to_owned(),
            features: BTreeMap::from([
                ("health".to_owned(), true),
                ("stats".to_owned(), true),
                ("config.read".to_owned(), true),
                ("vhosts.create".to_owned(), true),
                ("vhosts.delete".to_owned(), true),
            ]),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VhostUpstream {
    pub target: String,
    #[serde(default = "default_upstream_timeout_ms")]
    pub timeout_ms: u64,
}

fn default_upstream_timeout_ms() -> u64 {
    30_000
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VhostCreate {
    pub domain: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listen: Option<String>,
    #[serde(default = "default_path")]
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upstream: Option<VhostUpstream>,
}

fn default_path() -> String {
    "/".to_owned()
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Vhost {
    pub domain: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub listen: Option<String>,
    pub path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub root: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub upstream: Option<VhostUpstream>,
    pub revision: u64,
    pub generation: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RuntimeConfig {
    pub revision: u64,
    pub generation: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fingerprint: Option<String>,
    pub vhosts: Vec<Vhost>,
    pub capabilities: Capabilities,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ControlApiError {
    pub code: String,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub details: Option<serde_json::Value>,
}

/// ADM-09: one capability's compiled/configured/active state.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CapabilityStatus {
    pub compiled: bool,
    pub configured: bool,
    pub active: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BuildInfo {
    pub package_version: String,
    pub build_profile: String,
    pub target: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_revision: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ControlLimits {
    pub max_body_bytes: u64,
    pub max_connections: u64,
    pub request_timeout_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Capabilities {
    pub contract_version: String,
    pub api_versions: Vec<String>,
    pub build: BuildInfo,
    pub features: BTreeMap<String, CapabilityStatus>,
    pub limits: ControlLimits,
}

impl Default for Capabilities {
    fn default() -> Self {
        let mut features = BTreeMap::new();
        features.insert(
            "control_api".to_owned(),
            CapabilityStatus {
                compiled: true,
                configured: true,
                active: true,
                detail: None,
            },
        );
        Self {
            contract_version: "2.0.0".to_owned(),
            api_versions: vec!["v1".to_owned(), "v2".to_owned()],
            build: BuildInfo {
                package_version: env!("CARGO_PKG_VERSION").to_owned(),
                build_profile: if cfg!(debug_assertions) {
                    "debug"
                } else {
                    "release"
                }
                .to_owned(),
                target: std::env::consts::ARCH.to_owned(),
                source_revision: option_env!("EXYONQ_GIT_REVISION").map(ToOwned::to_owned),
            },
            features,
            limits: ControlLimits {
                max_body_bytes: 1024 * 1024,
                max_connections: 64,
                request_timeout_ms: 10_000,
            },
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TokenView {
    pub id: String,
    pub name: String,
    pub role: String,
    pub scopes: Vec<String>,
    pub resources: Vec<String>,
    pub created_at: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub revoked_at: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_used_at: Option<u64>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct TokenCreate {
    pub name: String,
    #[serde(default = "default_role")]
    pub role: String,
    #[serde(default)]
    pub scopes: Vec<String>,
    #[serde(default = "default_resources")]
    pub resources: Vec<String>,
    #[serde(default)]
    pub expires_at: Option<u64>,
}

fn default_role() -> String {
    "viewer".to_owned()
}
fn default_resources() -> Vec<String> {
    vec!["*".to_owned()]
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TokenSecret {
    pub token: TokenView,
    pub secret: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuditRecord {
    pub seq: u64,
    pub ts_unix: u64,
    pub actor: String,
    pub actor_id: String,
    pub role: String,
    pub action: String,
    pub resource: String,
    pub result: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub diff: Option<serde_json::Value>,
    pub prev_hash: String,
    pub hash: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct VhostPatch {
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub root: Option<String>,
    #[serde(default)]
    pub upstream: Option<VhostUpstream>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ConfigValidateRequest {
    pub config: String,
}

/// ADM-05: request to publish a complete candidate configuration.
#[derive(Debug, Clone, Deserialize)]
pub struct ConfigApplyRequest {
    pub config: String,
    /// Per-operation health gate; defaults to enabled for apply/rollback.
    #[serde(default = "default_health_gate")]
    pub health_gate: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub health_gate_timeout_ms: Option<u64>,
}

fn default_health_gate() -> bool {
    true
}

/// ADM-05: rollback to a previous committed revision. `revision` defaults to
/// the immediately previous revision.
#[derive(Debug, Clone, Deserialize)]
pub struct ConfigRollbackRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision: Option<u64>,
    #[serde(default = "default_health_gate")]
    pub health_gate: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub health_gate_timeout_ms: Option<u64>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum JobState {
    Pending,
    Running,
    Succeeded,
    Failed,
    Cancelled,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct JobView {
    pub job_id: String,
    pub kind: String,
    pub state: JobState,
    pub created_unix_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub started_unix_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub finished_unix_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub revision: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub generation: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub cancel_requested: bool,
    pub actor_id: String,
    pub resource: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_revision: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub candidate_fingerprint: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JobAccepted {
    pub job_id: String,
    pub state: JobState,
    pub status_url: String,
    pub cancel_url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CertificateView {
    pub id: String,
    pub source: String,
    pub domains: Vec<String>,
    pub issuer: String,
    pub subject: String,
    pub not_before_unix: i64,
    pub not_after_unix: i64,
    pub fingerprint_sha256: String,
    pub status: String,
    pub server_indices: Vec<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CertificateImportRequest {
    pub cert_pem: String,
    #[serde(default)]
    pub chain_pem: Option<String>,
    pub key_pem: String,
    #[serde(default)]
    pub domains: Vec<String>,
    /// Optional server index to activate after validation. Activation goes
    /// through the durable config transaction and reload.
    #[serde(default)]
    pub activate_server: Option<usize>,
    #[serde(default = "default_health_gate")]
    pub health_gate: bool,
    #[serde(default)]
    pub health_gate_timeout_ms: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CertificateOperation {
    pub action: String,
    pub id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub revision: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub generation: Option<u64>,
    pub detail: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct AcmeCertificateRequest {
    /// Server index whose TLS block has ACME enabled.
    pub server: usize,
    #[serde(default)]
    pub force: bool,
}

#[derive(Debug, Clone, Deserialize)]
pub struct BackupRestoreRequest {
    #[serde(default = "default_health_gate")]
    pub health_gate: bool,
    #[serde(default)]
    pub health_gate_timeout_ms: Option<u64>,
}

impl Default for BackupRestoreRequest {
    fn default() -> Self {
        Self {
            health_gate: true,
            health_gate_timeout_ms: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CachePurgeRequest {
    /// Absolute http(s) URL; no userinfo, fragment or port.
    pub url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CachePurgeView {
    pub operation: String,
    pub site_id: u64,
    pub purged_entries: u64,
    pub purged_bytes: u64,
    pub not_found: bool,
    pub generation: u64,
    pub query_included: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UpstreamMember {
    pub upstream: String,
    pub endpoint_id: String,
    pub enabled: bool,
    pub weight: u32,
    pub selectable: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UpstreamMemberPatch {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub weight: Option<u32>,
}
