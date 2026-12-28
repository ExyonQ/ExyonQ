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
//! KD3.0 — Proxy dispatch contract (core ↔ module seam).
//!
//! Core may depend only on types in this module — never on Hyper client, wire loop, or pool internals.
//! Proxy differs from Static/FastCGI: outcomes may be **materialized**, **streaming**, or **upgraded** (WebSocket).
//!
//! ## Handle ownership (KD3.1 — documented; FSM deferred to KD3.4+)
//!
//! ### `ProxyStreamHandle`
//! - **Owner:** `exyonq-mod-proxy` runtime (registry of live streaming sessions).
//! - **Send/Sync:** `Copy` id only; inner session is `Send` but **not** `Sync` — registry mutex serializes lookup.
//! - **Cancel safety:** dropping handle in core after attaching to response **does not** cancel; module task owns cancel.
//! - **Drop:** module decrements registry on pump completion or client disconnect.
//! - **Terminal errors:** surfaced as HTTP 502/504 **before** handle handoff; after commit, errors end the stream only.
//! - **Backpressure:** module pump applies Hyper/wire native flow control — core does not rechunk.
//! - **After headers committed:** core must not mutate status/headers; module continues body/tunnel pump.
//! - **Reload/drain:** module cancels upstream on generation change; core rejects new handles when draining.
//! - **Metrics:** module counts upstream errors; core counts cache hit/miss on materialized path only (no double count).
//!
//! ### `ProxyWebSocketHandle`
//! - **Owner:** `exyonq-mod-proxy` (post-101 bidirectional tunnel).
//! - **Half-close:** module preserves Hyper/tokio `copy` semantics (KD3.4 implementation).
//! - **Reload/drain:** module aborts tunnel tasks; core does not retain fd references.
//! - **Metrics:** upgrade failures before 101 → module `responses_502`; no cache metrics on upgraded paths.
//!
//! ## Outcome ownership (KD3.1 audit — behavior preserved, not redesigned)
//!
//! | Outcome | Status/headers producer | Downstream writer | Upstream cancel on client drop |
//! |---------|---------------------------|-------------------|--------------------------------|
//! | `Materialized` | module (or core legacy until KD3.2) | core generic HTTP response | N/A (body complete) |
//! | `Streaming` | module selects status/headers before handle handoff | core attaches handle; module pumps | module (KD3.4) |
//! | `Upgraded` | module after 101 | module tunnel (core relinquishes) | module (KD3.4) |

use async_trait::async_trait;
use std::sync::Arc;
use std::time::Duration;

/// Maximum request body bytes accepted for proxy forward (aligned with core security limits).
///
/// Kept equal to the FastCGI cap so the HTTP/3 defense-in-depth check does not
/// reject a body the FastCGI route would otherwise accept.
pub const PROXY_MAX_REQUEST_BODY_BYTES: usize = 64 * 1024 * 1024;

/// Compiled endpoint row carried on [`ProxyCompiledSlot`] for P2B selection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyCompiledEndpoint {
    pub endpoint_id: String,
    pub http_uri: String,
    pub weight: u32,
    pub priority: u32,
    /// Desired admin eligibility (`Enabled` only). Drain/Disabled ⇒ false.
    pub admin_enabled: bool,
    /// NG-08: passive health — failures inside `fail_timeout_ms` that ban the
    /// endpoint (`0` disables accounting).
    pub max_fails: u32,
    /// NG-08: passive health window/ban duration ms (nginx `fail_timeout`).
    pub fail_timeout_ms: u64,
    /// NG-08: post-ban weight ramp ms (`0` disables).
    pub slow_start_ms: u64,
}

/// Cap024 active HTTP health-check parameters compiled into the proxy slot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyHealthCheckCompiled {
    pub enabled: bool,
    pub interval: Duration,
    pub timeout: Duration,
    pub path: String,
    pub healthy_threshold: u32,
    pub unhealthy_threshold: u32,
    /// NG-10: accepted probe statuses; empty = any 2xx.
    pub expect_status: Vec<u16>,
    /// NG-10: substring required within the first 64 KiB of the probe body.
    pub expect_body: Option<String>,
    /// NG-10: `(name, None)` = header must be present; `(name, Some(v))` =
    /// exact value match (trimmed).
    pub expect_header: Option<(String, Option<String>)>,
}

impl Default for ProxyHealthCheckCompiled {
    fn default() -> Self {
        Self {
            enabled: false,
            interval: Duration::from_millis(5_000),
            timeout: Duration::from_millis(1_000),
            path: "/health".into(),
            healthy_threshold: 2,
            unhealthy_threshold: 3,
            expect_status: Vec::new(),
            expect_body: None,
            expect_header: None,
        }
    }
}

/// NG-07: compiled endpoint selection policy (mirrors config IR
/// `EndpointSelectionPolicy`; module-api cannot depend on config-ir).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum ProxySelectionPolicy {
    #[default]
    WeightedRoundRobin,
    LeastConn,
    PowerOfTwo,
    ConsistentHash,
    CookieAffinity,
    SourceAffinity,
    HeaderAffinity,
}

/// FIX-11: bounded upstream retry/failover policy (neutral; config IR compiles it).
///
/// Connect-class retries are safe for every method because a failed dial proves
/// no request bytes were sent. Timeout/5xx retries run only for idempotent
/// methods and only while the attempt/budget caps allow another peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProxyRetryPolicy {
    /// Total attempts including the first (1..=4).
    pub max_attempts: u8,
    pub retry_connect: bool,
    pub retry_timeout: bool,
    pub retry_status_502: bool,
    pub retry_status_503: bool,
    pub retry_status_504: bool,
    /// Fixed backoff before a retry (expanded exponentially per attempt).
    pub backoff: Duration,
    /// Retry wall budget; the caller also bounds it by the upstream `timeout`.
    pub budget: Duration,
    /// Per-attempt deadline (<= `budget`). A timeout must leave budget for a
    /// retry, so this is normally below the total wall timeout.
    pub attempt_timeout: Duration,
}

impl ProxyRetryPolicy {
    /// Cap021-compatible default: one connect retry, no timeout/5xx retry.
    pub fn cap021_default(timeout: Duration) -> Self {
        Self {
            max_attempts: 2,
            retry_connect: true,
            retry_timeout: false,
            retry_status_502: false,
            retry_status_503: false,
            retry_status_504: false,
            backoff: Duration::ZERO,
            budget: timeout,
            attempt_timeout: timeout,
        }
    }

    pub fn retries_status(&self, status: u16) -> bool {
        match status {
            502 => self.retry_status_502,
            503 => self.retry_status_503,
            504 => self.retry_status_504,
            _ => false,
        }
    }
}

/// Compiled proxy cluster metadata in snapshot (slot-only in core after KD3.6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyCompiledSlot {
    pub cluster_id: u32,
    /// Config upstream name (compile-time identity).
    pub upstream_name: String,
    /// Base target URI string from config (module resolves at runtime).
    /// Populated for single-endpoint executable clusters; multi uses `endpoints`.
    pub target: String,
    pub timeout: Duration,
    /// Cap021: max connect-only retries (0..=1 in v1). Bound per generation.
    /// Kept for compatibility; [`Self::retry`] is the effective policy.
    pub max_connect_retries: u8,
    /// FIX-11: effective retry/failover policy for this cluster.
    pub retry: ProxyRetryPolicy,
    /// True when exactly one eligible endpoint is productively executable.
    pub single_endpoint_executable: bool,
    /// True when N≥2 endpoints are retained and productive WRR selection is authorized (P2B).
    pub multi_endpoint_executable: bool,
    /// Full endpoint count retained in plan (no silent truncation).
    pub endpoint_count: u32,
    /// When true, use priority bands; when false, single WRR band over all eligible.
    pub failover_priority_bands: bool,
    /// Full desired endpoint set (may include ineligible rows for generation identity).
    pub endpoints: Box<[ProxyCompiledEndpoint]>,
    /// Cap024: active health check (default disabled).
    pub health_check: ProxyHealthCheckCompiled,
    /// NG-07: endpoint selection/affinity policy for this cluster.
    pub selection_policy: ProxySelectionPolicy,
    /// NG-07: sticky cookie name (`CookieAffinity`); normalized at compile time.
    pub sticky_cookie: Option<String>,
    /// NG-07: request header keying `HeaderAffinity`.
    pub sticky_header: Option<String>,
    /// NG-09: periodic DNS re-resolve interval for hostname endpoints
    /// (0 = disabled; nginx `resolver` parity is opt-in).
    pub dns_refresh_ms: u64,
    /// F3-R20: response `Location`/`Content-Location`/`URI` prefix rewrites
    /// (`from` upstream prefix → `to` public prefix).
    pub location_rewrites: Vec<(String, String)>,
}

impl ProxyCompiledSlot {
    /// Test/helper constructor for legacy single-target slots.
    pub fn legacy_single(
        cluster_id: u32,
        upstream_name: impl Into<String>,
        target: impl Into<String>,
        timeout: Duration,
    ) -> Self {
        let target = target.into();
        let upstream_name = upstream_name.into();
        Self {
            cluster_id,
            upstream_name,
            target: target.clone(),
            timeout,
            max_connect_retries: 1,
            retry: ProxyRetryPolicy::cap021_default(timeout),
            single_endpoint_executable: true,
            multi_endpoint_executable: false,
            endpoint_count: 1,
            failover_priority_bands: true,
            endpoints: Box::new([ProxyCompiledEndpoint {
                endpoint_id: "legacy".into(),
                http_uri: target,
                weight: 1,
                priority: 0,
                admin_enabled: true,
                max_fails: 1,
                fail_timeout_ms: 10_000,
                slow_start_ms: 0,
            }]),
            health_check: ProxyHealthCheckCompiled::default(),
            selection_policy: ProxySelectionPolicy::default(),
            sticky_cookie: None,
            sticky_header: None,
            dns_refresh_ms: 0,
            location_rewrites: Vec::new(),
        }
    }
}

/// Opaque module-owned streaming bridge id (Hyper `Incoming`, wire pump, or tunnel).
///
/// Core holds the handle only long enough to attach it to the generic response path —
/// no per-chunk trait objects, no mandatory rechunking layer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ProxyStreamHandle(pub u64);

/// Opaque WebSocket tunnel id after successful upgrade (bidirectional pump owned by module).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ProxyWebSocketHandle(pub u64);

/// HTTP method subset used by kernel shell for proxy dispatch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyMethod {
    Get,
    Head,
    Post,
    Put,
    Patch,
    Delete,
    Options,
    Other,
}

/// File-backed request body produced by the core spool (F-01).
///
/// The file is created with mode `0600` by the core and removed when the last
/// clone of this value is dropped. The proxy module only receives the path;
/// it never materializes the full body in memory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxySpooledBody {
    path: std::path::PathBuf,
    len: u64,
    prefix: Vec<u8>,
}

impl ProxySpooledBody {
    pub fn new(path: std::path::PathBuf, len: u64, prefix: Vec<u8>) -> Self {
        Self { path, len, prefix }
    }

    pub fn path(&self) -> &std::path::Path {
        &self.path
    }

    pub fn len(&self) -> u64 {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn prefix(&self) -> &[u8] {
        &self.prefix
    }
}

impl Drop for ProxySpooledBody {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

/// Request body accepted by the proxy contract.
///
/// Small bodies stay in memory; bodies above the spool threshold are streamed
/// from a private file by the module runtime.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProxyRequestBody {
    Memory(Vec<u8>),
    Spool(std::sync::Arc<ProxySpooledBody>),
}

impl ProxyRequestBody {
    pub fn memory(bytes: Vec<u8>) -> Self {
        Self::Memory(bytes)
    }

    pub fn len(&self) -> usize {
        match self {
            Self::Memory(bytes) => bytes.len(),
            Self::Spool(spool) => usize::try_from(spool.len).unwrap_or(usize::MAX),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn is_spooled(&self) -> bool {
        matches!(self, Self::Spool(_))
    }

    /// First bytes kept for host checks; the full body remains on disk.
    pub fn prefix(&self) -> &[u8] {
        match self {
            Self::Memory(bytes) => bytes,
            Self::Spool(spool) => spool.prefix(),
        }
    }
}

impl From<Vec<u8>> for ProxyRequestBody {
    fn from(bytes: Vec<u8>) -> Self {
        Self::Memory(bytes)
    }
}

/// Request context passed from core shell into registered proxy runtime.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyDispatchRequest {
    pub cluster_id: u32,
    pub method: ProxyMethod,
    /// Path and query (e.g. `/api/health?v=1`).
    pub path_and_query: String,
    pub host: Option<String>,
    pub headers: Vec<(String, String)>,
    /// Present for methods with body; bounded by [`PROXY_MAX_REQUEST_BODY_BYTES`].
    pub body: Option<ProxyRequestBody>,
    pub remote_addr: String,
    pub scheme: String,
}

/// Route-scoped WebSocket tunnel controls (F-05).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WebSocketLimits {
    /// Maximum time either direction may stay idle before a close frame is sent.
    pub idle_timeout: std::time::Duration,
    /// Maximum concurrent tunnels across the process (fail closed with 503).
    pub max_tunnels: usize,
}

impl Default for WebSocketLimits {
    fn default() -> Self {
        Self {
            idle_timeout: std::time::Duration::from_secs(300),
            max_tunnels: 2_000,
        }
    }
}

/// Materialized upstream success (cache-eligible GET/HEAD, small responses, error pages).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyMaterializedResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

/// Closed proxy outcome — core maps to live HTTP without seeing transport types.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProxyDispatchOutcome {
    /// No module registered for proxy contract routes.
    NotRegistered,
    /// Connect refused, protocol error, incomplete response, invalid headers.
    BadGateway,
    /// Connect/read/write/request timeout (including delegate timeout budget).
    GatewayTimeout,
    /// Immediate reject when pool capacity exhausted (future tranche; preserve 503 semantics).
    ServiceUnavailable,
    /// Fully materialized response (Plan 12 cache path, small bodies).
    Materialized(ProxyMaterializedResponse),
    /// Streaming body (SSE, large download) — module pumps via [`ProxyStreamHandle`].
    Streaming {
        status: u16,
        headers: Vec<(String, String)>,
        stream: ProxyStreamHandle,
    },
    /// HTTP 101 Switching Protocols — module owns bidirectional tunnel via [`ProxyWebSocketHandle`].
    Upgraded(ProxyWebSocketHandle),
}

/// Aggregate proxy counters (implementation lives in module after KD3.2+).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ProxyMetricsSnapshot {
    pub responses_502: u64,
    pub responses_503: u64,
    pub responses_504: u64,
    /// Cap021: connect-only retries that were actually issued.
    pub connect_retries: u64,
    pub cache_hits: u64,
    pub cache_misses: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyRegisterError {
    AlreadyRegistered,
    Poisoned,
}

/// Registration bundle — module-built runtime + compiled cluster table.
#[derive(Clone)]
pub struct ProxyRuntimeRegistration {
    pub service: Arc<dyn ProxyDispatchService>,
    pub clusters: Arc<[ProxyCompiledSlot]>,
}

/// Module-owned proxy runtime — upstream pools, timeouts, streaming, WebSocket, cache load policy.
#[async_trait]
pub trait ProxyDispatchService: Send + Sync {
    async fn dispatch(&self, request: ProxyDispatchRequest) -> ProxyDispatchOutcome;

    fn metrics(&self) -> ProxyMetricsSnapshot {
        ProxyMetricsSnapshot::default()
    }

    /// Bind compiled cluster table on reload (KD3.2+).
    fn bind_compiled_slots(&self, _generation: u64, _slots: &[ProxyCompiledSlot]) {}
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn materialized_outcome_carries_status_headers_body() {
        let outcome = ProxyDispatchOutcome::Materialized(ProxyMaterializedResponse {
            status: 200,
            headers: vec![("content-type".into(), "text/plain".into())],
            body: b"ok".to_vec(),
        });
        match outcome {
            ProxyDispatchOutcome::Materialized(r) => {
                assert_eq!(r.status, 200);
                assert_eq!(r.body, b"ok");
            }
            _ => panic!("expected materialized"),
        }
    }

    #[test]
    fn streaming_outcome_carries_opaque_handle() {
        let outcome = ProxyDispatchOutcome::Streaming {
            status: 200,
            headers: vec![("content-type".into(), "text/event-stream".into())],
            stream: ProxyStreamHandle(42),
        };
        match outcome {
            ProxyDispatchOutcome::Streaming { stream, .. } => assert_eq!(stream.0, 42),
            _ => panic!("expected streaming"),
        }
    }
}
