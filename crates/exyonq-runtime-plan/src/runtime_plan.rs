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
//! Compiled runtime plan (IR → lookup-oriented structures).

mod backend_plan;

pub use backend_plan::{compile_fcgi_pool_slots, CompiledFcgiPool};

use crate::backend::{Backend, BackendId, BackendTable};
use crate::router::RouteIndex;
use backend_plan::compile_backend_plan;
use exyonq_config_ir::{
    fingerprint as ir_fingerprint, AppConfig, CachePolicyConfig, HtaccessMode, IrFingerprint,
};
use exyonq_module_api::proxy_dispatch::ProxyCompiledSlot;
use exyonq_module_api::static_dispatch::StaticCompiledSlot;
use exyonq_module_api::CompiledAccessPolicy;
use exyonq_module_api::CompiledCachePolicy;
use exyonq_module_pipeline::CrossCuttingPipeline;
use std::collections::hash_map::DefaultHasher;
use std::collections::HashMap;
use std::hash::{Hash, Hasher};
use std::path::PathBuf;
use std::sync::Arc;

/// Deterministic fingerprint of compiled plan content.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SnapshotFingerprint(pub String);

impl SnapshotFingerprint {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Compiled listener binding (lookup-oriented, no editorial IR fields).
#[derive(Debug, Clone)]
pub struct CompiledListener {
    pub listen: String,
    pub route_table_id: usize,
}

/// ADR-062 `[[route.response_headers]]` triples: `(name, value, always)`.
pub type RouteResponseHeaderSet = Box<[(String, String, bool)]>;

/// Prebuilt route table for a listener.
#[derive(Clone)]
pub struct CompiledRouteTable {
    pub route_index: RouteIndex,
    /// Parallel to IR `routes` vec order (same as `RouteIndex` source routes).
    pub route_backend_ids: Box<[Option<BackendId>]>,
    /// ADR-062 `[[route.response_headers]]`, parallel to the route vec:
    /// `(name, value, always)` triples applied to the response.
    pub route_response_headers: Box<[RouteResponseHeaderSet]>,
}

/// Resolved upstream cluster metadata (compile-time only — no runtime client).
#[derive(Clone)]
pub struct CompiledCluster {
    /// Sole executable URI when `endpoint_execution` is SingleEndpointReady; else empty.
    pub target_uri: String,
    pub timeout_ms: u64,
    /// User backend id (= upstream name). Distinct from dense plan BackendId.
    pub user_backend_id: String,
    pub endpoints: Box<[CompiledEndpoint]>,
    pub selection_policy: exyonq_config_ir::EndpointSelectionPolicy,
    pub failover_policy: exyonq_config_ir::EndpointFailoverPolicy,
    pub endpoint_execution: EndpointExecutionStatus,
}

/// Compiled endpoint (desired config only).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompiledEndpoint {
    pub endpoint_id: String,
    pub address: String,
    pub port: u16,
    pub weight: u32,
    pub priority: u32,
    pub admin_enabled: bool,
    pub http_uri: String,
    /// NG-08: passive health threshold/window/ramp (nginx semantics).
    pub max_fails: u32,
    pub fail_timeout_ms: u64,
    pub slow_start_ms: u64,
}

/// Execution gate for proxy product path (P2A foundation + P2B productive multi).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EndpointExecutionStatus {
    SingleEndpointReady,
    EmptyUnavailable,
    /// Multi-endpoint retained; productive WRR+bands authorized (P2B).
    MultiEndpointReady,
}

/// Active filter hooks materialized from module IR.
#[derive(Debug, Clone)]
pub struct CompiledFilterChain {
    pub metrics: bool,
    pub compression: bool,
    pub ratelimit: bool,
}

/// Immutable runtime configuration snapshot consumed by the dataplane.
pub struct RuntimeSnapshot {
    pub generation: u64,
    pub fingerprint: SnapshotFingerprint,
    pub ir_fingerprint: IrFingerprint,
    pub config: AppConfig,
    pub listeners: Vec<CompiledListener>,
    pub route_tables: Vec<CompiledRouteTable>,
    pub clusters: HashMap<String, CompiledCluster>,
    /// Dense compiled static slots parallel to [`Backend::Static`] `root_slot` (IR route order).
    pub static_slots: Box<[StaticCompiledSlot]>,
    /// Fast-path alias: root_slot index of the first compiled static slot.
    /// The name is historical; ownership comes from `Backend::Static` (L-02).
    pub site_static_slot: Option<u32>,
    /// Dense compiled proxy slots parallel to [`Backend::Proxy`] `cluster_id` (sorted upstream names).
    pub proxy_compiled_slots: Box<[ProxyCompiledSlot]>,
    /// Dense FastCGI pool metadata parallel to [`Backend::Fastcgi`] `pool_id` (sorted pool names).
    pub fcgi_slots: Box<[CompiledFcgiPool]>,
    pub backend_table: BackendTable,
    pub filter_chain: CompiledFilterChain,
    pub module_state: CrossCuttingPipeline,
    /// Routes with `htaccess = overlay` (site_id = route name).
    pub htaccess_sites: Box<[HtaccessSiteBinding]>,
    /// Compiled cache policies (sorted by name).
    pub cache_policies: Box<[CompiledCachePolicy]>,
    /// Parallel to IR routes: policy slot id when `cache = "..."` on static routes.
    pub route_cache_policy_ids: Box<[Option<u16>]>,
    /// WC2B full-page cache compile result (lookup gate; default disabled).
    pub full_page_cache: CompiledFullPageCache,
    /// Parallel to IR routes: compiled Cap035/NG-02 rewrite engines (ADR-048).
    pub route_rewrites: Box<[Option<exyonq_module_api::CompiledRewrite>]>,
    /// AP-05: compiled access policy parallel to IR routes.
    pub route_access: Box<[Option<CompiledAccessPolicy>]>,
    /// `[geoip]` country database, or `None` when disabled or when a
    /// fail-open load failed.
    pub geoip: Option<Arc<exyonq_geoip::GeoIp>>,
    /// True when `on_missing_db = "fail_open"`: a missing database or an
    /// address without a record skips country constraints.
    pub geoip_fail_open: bool,
}

/// Compiled `[full_page_cache]` (WC2B).
#[derive(Debug, Clone)]
pub struct CompiledFullPageCache {
    pub enabled: bool,
    pub max_entries: usize,
    pub max_total_bytes: usize,
    pub max_object_bytes: usize,
    pub default_ttl_secs: u64,
    pub max_ttl_secs: u64,
    /// Non-zero when enabled.
    pub namespace: u16,
    /// Parallel to IR routes: stable non-zero site id derived from route name.
    pub route_site_ids: Box<[u64]>,
    /// NG-15: request material that shapes the cache key.
    pub key_query: Box<[String]>,
    pub key_cookies: Box<[String]>,
    pub key_headers: Box<[String]>,
    /// NG-15: request material that forces a bypass.
    pub bypass_cookies: Box<[String]>,
    pub bypass_headers: Box<[String]>,
    /// NG-16: stale retention window for `stale-if-error` (0 = off).
    pub stale_if_error_secs: u64,
    /// OL-01: cookies that mark a request as private (never cached).
    pub private_cookies: Box<[String]>,
    /// NG-16: invalidation tags per route (parallel to IR routes).
    pub route_cache_tags: Box<[Box<[String]>]>,
}

impl Default for CompiledFullPageCache {
    fn default() -> Self {
        Self {
            enabled: false,
            max_entries: 10_000,
            max_total_bytes: 64 * 1024 * 1024,
            max_object_bytes: 1024 * 1024,
            default_ttl_secs: 30,
            max_ttl_secs: 3600,
            namespace: 4,
            route_site_ids: Box::new([]),
            key_query: Box::new([]),
            key_cookies: Box::new([]),
            key_headers: Box::new([]),
            bypass_cookies: Box::new([]),
            bypass_headers: Box::new([]),
            stale_if_error_secs: 0,
            private_cookies: Box::new([]),
            route_cache_tags: Box::new([]),
        }
    }
}

/// Stable non-zero site id from route name (never Host; never silent 0).
pub fn stable_fpc_site_id(route_name: &str) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    "exyonq.fpc.site.v1".hash(&mut hasher);
    route_name.hash(&mut hasher);
    let v = hasher.finish();
    if v == 0 {
        1
    } else {
        v
    }
}

pub fn compile_full_page_cache(config: &AppConfig) -> CompiledFullPageCache {
    let cfg = &config.full_page_cache;
    let route_site_ids = config
        .routes
        .iter()
        .map(|r| stable_fpc_site_id(&r.name))
        .collect::<Vec<_>>()
        .into_boxed_slice();
    CompiledFullPageCache {
        enabled: cfg.enabled,
        max_entries: cfg.max_entries,
        max_total_bytes: cfg.max_total_bytes,
        max_object_bytes: cfg.max_object_bytes,
        default_ttl_secs: cfg.default_ttl_seconds,
        max_ttl_secs: cfg.max_ttl_seconds,
        namespace: cfg.namespace,
        route_site_ids,
        key_query: cfg.key.query.iter().cloned().collect(),
        key_cookies: cfg.key.cookies.iter().cloned().collect(),
        key_headers: cfg.key.headers.iter().cloned().collect(),
        bypass_cookies: cfg.bypass.cookies.iter().cloned().collect(),
        bypass_headers: cfg.bypass.headers.iter().cloned().collect(),
        stale_if_error_secs: cfg.stale_if_error_secs,
        private_cookies: cfg.private_cookies.iter().cloned().collect(),
        route_cache_tags: config
            .routes
            .iter()
            .map(|r| r.cache_tags.clone().into_boxed_slice())
            .collect::<Vec<_>>()
            .into_boxed_slice(),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HtaccessSiteBinding {
    pub route_idx: usize,
    pub site_id: String,
    pub document_root: PathBuf,
}

impl RuntimeSnapshot {
    pub fn route_index(&self) -> &RouteIndex {
        self.route_tables
            .first()
            .map(|t| &t.route_index)
            .expect("plan has route table")
    }

    pub fn backend_table(&self) -> &BackendTable {
        &self.backend_table
    }

    /// ADR-062: configured response headers for `route_idx` (`name`, `value`,
    /// `always`). Empty slice when the route configures none.
    #[inline]
    pub fn route_response_headers(&self, route_idx: usize) -> &[(String, String, bool)] {
        self.route_tables
            .first()
            .and_then(|t| t.route_response_headers.get(route_idx))
            .map(|boxed| boxed.as_ref())
            .unwrap_or(&[])
    }

    pub fn route_backend_id(&self, route_idx: usize) -> Option<BackendId> {
        self.route_tables
            .first()?
            .route_backend_ids
            .get(route_idx)
            .copied()
            .flatten()
    }

    /// Resolve a compiled backend for `route_idx`.
    #[inline]
    pub fn resolve_backend(&self, route_idx: usize) -> Option<&Backend> {
        let id = self.route_backend_id(route_idx)?;
        self.backend_table().get(id)
    }

    /// Compiled static slot metadata for a [`Backend::Static`] `root_slot` (O(1)).
    #[inline]
    pub fn static_slot_for_root(&self, root_slot: u32) -> Option<&StaticCompiledSlot> {
        self.static_slots.get(root_slot as usize)
    }

    /// Compiled static slot for a route's backend when it resolves to [`Backend::Static`].
    #[inline]
    pub fn static_slot_for_route_backend(&self, route_idx: usize) -> Option<&StaticCompiledSlot> {
        match self.resolve_backend(route_idx)? {
            Backend::Static { root_slot } => self.static_slot_for_root(*root_slot),
            _ => None,
        }
    }

    /// Compiled proxy cluster metadata for `cluster_id` (O(1)).
    #[inline]
    pub fn proxy_compiled_slot(&self, cluster_id: u32) -> Option<&ProxyCompiledSlot> {
        self.proxy_compiled_slots.get(cluster_id as usize)
    }

    /// Proxy `cluster_id` for a route's compiled backend when it resolves to [`Backend::Proxy`].
    #[inline]
    pub fn proxy_cluster_for_route(&self, route_idx: usize) -> Option<u32> {
        match self.resolve_backend(route_idx)? {
            Backend::Proxy { cluster_id } => Some(*cluster_id),
            _ => None,
        }
    }

    /// Compiled proxy cluster metadata (sorted upstream name order).
    #[inline]
    pub fn proxy_compiled_slots(&self) -> &[ProxyCompiledSlot] {
        &self.proxy_compiled_slots
    }

    /// Document root for a compiled [`Backend::Fastcgi`] `pool_id` (O(1)).
    #[inline]
    pub fn fcgi_pool_slot(&self, pool_id: u32) -> Option<&CompiledFcgiPool> {
        self.fcgi_slots.get(pool_id as usize)
    }

    /// Resolved structural document root for a FastCGI pool (config only — env applied at dispatch).
    #[inline]
    pub fn fcgi_pool_document_root(&self, pool_id: u32) -> Option<&PathBuf> {
        self.fcgi_pool_slot(pool_id)
            .and_then(|slot| slot.document_root.as_ref())
    }

    pub fn modules_enabled(&self) -> bool {
        !self.module_state.is_empty()
    }

    /// Modules that always require Hyper Service / CrossCuttingPipeline at connection
    /// pin time (no request headers yet). Compression is **not** included — it uses the
    /// Cap067 early AE gate (`compression_requires_hyper_for_request_head`).
    pub fn hyper_required_for_modules(&self) -> bool {
        false
    }

    /// `[modules.compression] enabled` in the compiled IR.
    pub fn compression_configured(&self) -> bool {
        self.filter_chain.compression
    }

    /// True when ratelimit and/or metrics counters are ON (wire-cheap hooks installable).
    /// Independent of compression configuration (AE-idle stays Cap067/wire).
    pub fn wire_cheap_modules_active(&self) -> bool {
        self.filter_chain.ratelimit || self.filter_chain.metrics
    }

    /// Per-request: compression configured ∧ AE prefers a content coding → Hyper.
    pub fn modules_require_hyper_for_request_head(&self, head: &[u8]) -> bool {
        exyonq_module_api::compression_requires_hyper_for_request_head(
            self.compression_configured(),
            head,
        )
    }

    pub fn htaccess_site_id_for_route(&self, route_idx: usize) -> Option<&str> {
        self.htaccess_binding_for_route(route_idx)
            .map(|b| b.site_id.as_str())
    }

    pub fn htaccess_binding_for_route(&self, route_idx: usize) -> Option<&HtaccessSiteBinding> {
        self.htaccess_sites
            .iter()
            .find(|b| b.route_idx == route_idx)
    }

    /// AP-05: compiled access policy for `route_idx`.
    #[inline]
    pub fn route_access_policy(&self, route_idx: usize) -> Option<&CompiledAccessPolicy> {
        self.route_access.get(route_idx)?.as_ref()
    }

    /// Resolve the client country from the loaded MMDB, if GeoIP is enabled.
    pub fn geoip_country(&self, ip: std::net::IpAddr) -> Option<exyonq_geoip::Country> {
        self.geoip.as_ref()?.country(ip)
    }

    /// True when the configured missing-database policy is fail-open.
    pub fn geoip_fail_open(&self) -> bool {
        self.geoip_fail_open
    }

    pub fn cache_policy_for_route(&self, route_idx: usize) -> Option<&CompiledCachePolicy> {
        let slot = *self.route_cache_policy_ids.get(route_idx)?;
        let slot = slot? as usize;
        self.cache_policies.get(slot)
    }

    /// ADR-048: compiled rewrite rule/literal for `route_idx`, if configured.
    #[inline]
    pub fn route_rewrite(&self, route_idx: usize) -> Option<&exyonq_module_api::CompiledRewrite> {
        self.route_rewrites.get(route_idx)?.as_ref()
    }
}

/// Phase 0 canonical name for [`RuntimeSnapshot`] (same type, zero layout change).
pub type RuntimePlan = RuntimeSnapshot;

/// Compile overlay site bindings from validated IR (no request-time config reads).
pub fn compile_htaccess_site_bindings(config: &AppConfig) -> Vec<HtaccessSiteBinding> {
    config
        .routes
        .iter()
        .enumerate()
        .filter_map(|(idx, route)| {
            if route.htaccess != HtaccessMode::Overlay {
                return None;
            }
            let document_root = route.htaccess_document_root(&config.pools_fcgi)?.clone();
            Some(HtaccessSiteBinding {
                route_idx: idx,
                site_id: route.name.clone(),
                document_root,
            })
        })
        .collect()
}

fn policy_generation_hash(policy: &CachePolicyConfig) -> u64 {
    let mut hasher = DefaultHasher::new();
    policy.name.hash(&mut hasher);
    policy.ttl_seconds.hash(&mut hasher);
    policy.max_object_bytes.hash(&mut hasher);
    hasher.finish()
}

pub fn compile_cache_policies(
    config: &AppConfig,
) -> (Box<[CompiledCachePolicy]>, Box<[Option<u16>]>) {
    let mut names: Vec<String> = config.cache_policies.keys().cloned().collect();
    names.sort();
    let mut name_to_slot = HashMap::new();
    let mut policies = Vec::with_capacity(names.len());
    for name in names {
        let cfg = &config.cache_policies[&name];
        let slot = policies.len() as u16;
        name_to_slot.insert(name.clone(), slot);
        policies.push(CompiledCachePolicy {
            name: cfg.name.clone(),
            ttl: std::time::Duration::from_secs(cfg.ttl_seconds),
            max_object_bytes: cfg.max_object_bytes,
            policy_generation: policy_generation_hash(cfg),
        });
    }
    let route_ids = config
        .routes
        .iter()
        .map(|route| {
            route
                .cache
                .as_ref()
                .and_then(|n| name_to_slot.get(n).copied())
        })
        .collect::<Vec<_>>()
        .into_boxed_slice();
    (policies.into_boxed_slice(), route_ids)
}

/// Compile validated IR into an immutable [`RuntimePlan`].
pub fn compile_runtime_plan_from_ir(
    generation: u64,
    config: AppConfig,
) -> anyhow::Result<Arc<RuntimePlan>> {
    let ir_fp = ir_fingerprint(&config);
    let modules = CrossCuttingPipeline::from_config(&config.modules, env!("CARGO_PKG_VERSION"))
        .map_err(|err| anyhow::anyhow!("addon handshake: {err}"))?;

    let backend_plan = compile_backend_plan(&config.routes, &config.upstreams, &config.pools_fcgi);
    let fcgi_slots = compile_fcgi_pool_slots(&config.pools_fcgi);
    for slot in fcgi_slots.iter() {
        if slot.document_root.is_none() {
            tracing::warn!(
                pool = %slot.name,
                "fcgi_pool.document_root missing; EXYONQ_FCGI_DOCUMENT_ROOT fallback or 502 at request time"
            );
        }
    }

    let mut static_slots = Vec::new();
    // Wire static gate: any compiled static slot is a candidate. Route selection
    // still happens per request in the static runtime; the name `site` is not a
    // product capability (L-02).
    let mut site_static_slot = None;
    for route in &config.routes {
        if let Some(root) = &route.root {
            let slot_idx = static_slots.len() as u32;
            if site_static_slot.is_none() {
                site_static_slot = Some(slot_idx);
            }
            static_slots.push(StaticCompiledSlot {
                filesystem_root: root.clone(),
                // Suffix/regex static: map full URI under document root (prefix "/").
                // ADR-048 break: rewritten URI is absolute under document root.
                route_prefix: if route.r#match.path.is_empty()
                    || matches!(
                        route.rewrite.as_ref().and_then(|r| r.as_rule()),
                        Some(rule)
                            if matches!(
                                rule.flag,
                                exyonq_config_ir::RewriteFlagConfig::Break
                            )
                    ) {
                    "/".to_string()
                } else {
                    route.r#match.path.clone()
                },
                index_file: route.index.clone(),
                route_name: route.name.clone(),
                route_host: route.r#match.host.clone(),
                join_uri: matches!(route.root_mode, exyonq_config_ir::RootMode::FullUri),
                literal: route.r#match.literal,
                dir_redirect: route.dir_redirect,
                exact: route.r#match.exact,
                dir_redirect_absolute: route.dir_redirect_absolute,
                dir_redirect_port: route.dir_redirect_port,
                dir_redirect_host: route.dir_redirect_host.clone(),
                listen_port: route.r#match.listen_port,
                preload_max_file_bytes: config.static_section.preload.max_file_bytes,
                preload_max_total_bytes: config.static_section.preload.max_total_bytes,
                preload_max_entries: config.static_section.preload.max_entries,
            });
        }
    }
    let static_slots = static_slots.into_boxed_slice();

    // Cap033 + ADR-047: duplicate (host_norm, kind, pattern_key) — fail closed.
    {
        use crate::router::normalize_route_host;
        use std::collections::HashMap;
        let mut seen: HashMap<(String, String, String, Option<u16>), String> = HashMap::new();
        for route in &config.routes {
            let host_key = route
                .r#match
                .host
                .as_deref()
                .map(normalize_route_host)
                .unwrap_or_default();
            let kind = route
                .r#match
                .kind()
                .map(|k| format!("{k:?}"))
                .unwrap_or_else(|| "invalid".into());
            let pattern = route.r#match.pattern_key().unwrap_or("").to_string();
            // EXY-03: listener scope is part of route identity — NGINX serves
            // per-server identical paths (e.g. `/` roots) on distinct ports.
            let key = (host_key, kind, pattern, route.r#match.listen_port);
            if let Some(prev) = seen.insert(key, route.name.clone()) {
                anyhow::bail!(
                    "duplicate route match identity host={:?} pattern={:?} (routes {prev} and {})",
                    route.r#match.host,
                    route.r#match.pattern_key(),
                    route.name
                );
            }
        }
    }

    let route_index = RouteIndex::try_new(config.routes.clone())
        .map_err(|e| anyhow::anyhow!("route index: {e}"))?;

    let mut clusters = HashMap::new();
    let proxy_compiled_slots = compile_proxy_compiled_slots(&config, &mut clusters)?;

    let filter_chain = CompiledFilterChain {
        metrics: config.modules.metrics.enabled,
        compression: config.modules.compression.enabled,
        ratelimit: config.modules.ratelimit.enabled,
    };

    let route_response_headers: Box<[RouteResponseHeaderSet]> = config
        .routes
        .iter()
        .map(|route| {
            route
                .response_headers
                .iter()
                .map(|h| (h.name.clone(), h.value.clone(), h.always))
                .collect::<Vec<_>>()
                .into_boxed_slice()
        })
        .collect::<Vec<_>>()
        .into_boxed_slice();
    let route_tables = vec![CompiledRouteTable {
        route_index,
        route_backend_ids: backend_plan.route_backend_ids,
        route_response_headers,
    }];
    let listeners = config
        .servers
        .iter()
        .enumerate()
        .map(|(id, server)| CompiledListener {
            listen: server.listen.clone(),
            route_table_id: id.min(route_tables.len().saturating_sub(1)),
        })
        .collect();

    let htaccess_sites = compile_htaccess_site_bindings(&config);
    let (cache_policies, route_cache_policy_ids) = compile_cache_policies(&config);
    let full_page_cache = compile_full_page_cache(&config);
    let route_rewrites = compile_route_rewrites(&config)?;
    let route_access = config
        .routes
        .iter()
        .map(|route| {
            route
                .access
                .as_ref()
                .map(CompiledAccessPolicy::compile)
                .transpose()
                .map_err(|err| anyhow::anyhow!("route `{}`: {err}", route.name))
        })
        .collect::<anyhow::Result<Vec<_>>>()?
        .into_boxed_slice();
    let (geoip, geoip_fail_open) = compile_geoip(&config.geoip)?;
    if full_page_cache.enabled {
        tracing::info!(
            enabled = true,
            max_entries = full_page_cache.max_entries,
            max_total_bytes = full_page_cache.max_total_bytes,
            ttl_secs = full_page_cache.default_ttl_secs,
            namespace = full_page_cache.namespace,
            "full_page_cache L1 lookup gate enabled (insert deferred to WC2C)"
        );
    }

    let plan = RuntimeSnapshot {
        generation,
        fingerprint: compute_snapshot_fingerprint(&config, &filter_chain),
        ir_fingerprint: ir_fp,
        config,
        listeners,
        route_tables,
        clusters,
        static_slots,
        site_static_slot,
        proxy_compiled_slots,
        fcgi_slots,
        backend_table: backend_plan.backend_table,
        filter_chain,
        module_state: modules,
        htaccess_sites: htaccess_sites.into_boxed_slice(),
        cache_policies,
        route_cache_policy_ids,
        full_page_cache,
        route_rewrites,
        route_access,
        geoip,
        geoip_fail_open,
    };

    Ok(Arc::new(plan))
}

fn compile_geoip(
    cfg: &exyonq_config_ir::GeoIpConfig,
) -> anyhow::Result<(Option<Arc<exyonq_geoip::GeoIp>>, bool)> {
    if !cfg.enabled {
        return Ok((None, false));
    }
    let database = cfg
        .database
        .clone()
        .ok_or_else(|| anyhow::anyhow!("geoip.database is required when geoip.enabled = true"))?;
    let seconds = cfg
        .reload_seconds()
        .ok_or_else(|| anyhow::anyhow!("geoip.reload_interval is invalid"))?;
    let fail_closed = cfg.on_missing_db == exyonq_config_ir::GeoIpMissingPolicy::FailClosed;
    match exyonq_geoip::GeoIp::open(
        database.clone(),
        std::time::Duration::from_secs(seconds),
        fail_closed,
    ) {
        Ok(geo) => Ok((Some(Arc::new(geo)), !fail_closed)),
        Err(err) if fail_closed => Err(anyhow::anyhow!("geoip: {err}")),
        Err(err) => {
            tracing::warn!(
                error = %err,
                path = %database.display(),
                "GeoIP database unavailable; on_missing_db = fail_open, country policy disabled"
            );
            Ok((None, true))
        }
    }
}

fn compile_route_rewrites(
    config: &AppConfig,
) -> anyhow::Result<Box<[Option<exyonq_module_api::CompiledRewrite>]>> {
    let mut out = Vec::with_capacity(config.routes.len());
    for route in &config.routes {
        match &route.rewrite {
            None => out.push(None),
            Some(rw) => {
                let compiled = exyonq_module_api::compile_rewrite(rw)
                    .map_err(|e| anyhow::anyhow!("route `{}`: {e}", route.name))?;
                out.push(Some(compiled));
            }
        }
    }
    Ok(out.into_boxed_slice())
}

/// Compile from config IR (public alias kept stable).
pub fn compile_runtime_plan(
    generation: u64,
    config: AppConfig,
) -> anyhow::Result<Arc<RuntimePlan>> {
    compile_runtime_plan_from_ir(generation, config)
}

fn compile_proxy_compiled_slots(
    config: &AppConfig,
    clusters: &mut HashMap<String, CompiledCluster>,
) -> anyhow::Result<Box<[ProxyCompiledSlot]>> {
    use std::time::Duration;

    let mut upstream_names: Vec<String> = config.upstreams.keys().cloned().collect();
    upstream_names.sort();
    let mut slots = Vec::with_capacity(upstream_names.len());
    for (cluster_id, name) in upstream_names.into_iter().enumerate() {
        let upstream = config
            .upstreams
            .get(&name)
            .ok_or_else(|| anyhow::anyhow!("upstream {name}: missing from config"))?;
        let compiled_endpoints: Box<[CompiledEndpoint]> = upstream
            .endpoint_set
            .endpoints()
            .iter()
            .map(|ep| CompiledEndpoint {
                endpoint_id: ep.endpoint_id.as_str().to_string(),
                address: ep.address.as_host_str(),
                port: ep.port,
                weight: ep.weight,
                priority: ep.priority,
                admin_enabled: matches!(
                    ep.admin_state,
                    exyonq_config_ir::AdminEndpointState::Enabled
                ),
                http_uri: ep.to_http_uri_string(),
                max_fails: ep.max_fails,
                fail_timeout_ms: ep.fail_timeout_ms,
                slow_start_ms: ep.slow_start_ms,
            })
            .collect();
        let eligible = compiled_endpoints
            .iter()
            .filter(|e| e.admin_enabled && e.weight > 0)
            .count();
        // OPEN-002: Single vs Multi is gated on *eligible* count, not configured
        // set size. configured>=2 with eligible==1 must be SingleEndpointReady
        // (full endpoints[] retained — SILENT_ENDPOINT_TRUNCATION=NO).
        // Preferred-band size 1 with eligible>=2 remains MultiEndpointReady
        // (PriorityBands failover must not collapse).
        let endpoint_execution = if compiled_endpoints.is_empty() || eligible == 0 {
            EndpointExecutionStatus::EmptyUnavailable
        } else if eligible == 1 {
            EndpointExecutionStatus::SingleEndpointReady
        } else {
            EndpointExecutionStatus::MultiEndpointReady
        };
        let target_uri = match endpoint_execution {
            EndpointExecutionStatus::SingleEndpointReady => compiled_endpoints
                .iter()
                .find(|e| e.admin_enabled && e.weight > 0)
                .map(|e| e.http_uri.clone())
                .unwrap_or_default(),
            _ => String::new(),
        };
        if matches!(
            endpoint_execution,
            EndpointExecutionStatus::SingleEndpointReady
        ) {
            target_uri
                .parse::<http::Uri>()
                .map_err(|err| anyhow::anyhow!("upstream {name}: {err}"))?;
        }
        // SILENT_ENDPOINT_TRUNCATION = NO: always retain full endpoint list in the plan.
        let slot_endpoints: Box<[exyonq_module_api::proxy_dispatch::ProxyCompiledEndpoint]> =
            compiled_endpoints
                .iter()
                .map(
                    |ep| exyonq_module_api::proxy_dispatch::ProxyCompiledEndpoint {
                        endpoint_id: ep.endpoint_id.clone(),
                        http_uri: ep.http_uri.clone(),
                        weight: ep.weight,
                        priority: ep.priority,
                        admin_enabled: ep.admin_enabled,
                        max_fails: ep.max_fails,
                        fail_timeout_ms: ep.fail_timeout_ms,
                        slow_start_ms: ep.slow_start_ms,
                    },
                )
                .collect();
        clusters.insert(
            name.clone(),
            CompiledCluster {
                target_uri: target_uri.clone(),
                timeout_ms: upstream.timeout_ms,
                user_backend_id: name.clone(),
                endpoints: compiled_endpoints,
                selection_policy: upstream.selection_policy,
                failover_policy: upstream.failover_policy,
                endpoint_execution,
            },
        );
        // F3-R20: route location_rewrite rules ride on the cluster slot so both
        // serving paths can apply them by cluster_id.
        let location_rewrites: Vec<(String, String)> = config
            .routes
            .iter()
            .filter(|r| r.upstream.as_deref() == Some(name.as_str()))
            .flat_map(|r| {
                r.location_rewrite
                    .iter()
                    .map(|lr| (lr.from.clone(), lr.to.clone()))
            })
            .collect();
        let hc = &upstream.health_check;
        slots.push(ProxyCompiledSlot {
            cluster_id: cluster_id as u32,
            upstream_name: name,
            target: target_uri,
            timeout: Duration::from_millis(upstream.timeout_ms),
            max_connect_retries: upstream.max_connect_retries,
            retry: compile_proxy_retry_policy(upstream),
            single_endpoint_executable: matches!(
                endpoint_execution,
                EndpointExecutionStatus::SingleEndpointReady
            ),
            multi_endpoint_executable: matches!(
                endpoint_execution,
                EndpointExecutionStatus::MultiEndpointReady
            ),
            endpoint_count: upstream.endpoint_set.len() as u32,
            failover_priority_bands: matches!(
                upstream.failover_policy,
                exyonq_config_ir::EndpointFailoverPolicy::PriorityBands
            ),
            endpoints: slot_endpoints,
            health_check: exyonq_module_api::proxy_dispatch::ProxyHealthCheckCompiled {
                enabled: hc.enabled,
                interval: Duration::from_millis(hc.interval_ms),
                timeout: Duration::from_millis(hc.timeout_ms),
                path: hc.path.clone(),
                healthy_threshold: hc.healthy_threshold,
                unhealthy_threshold: hc.unhealthy_threshold,
                expect_status: hc.expect_status.clone(),
                expect_body: hc.expect_body.clone(),
                expect_header: hc
                    .expect_header
                    .as_deref()
                    .map(|s| match s.split_once(':') {
                        Some((n, v)) => (n.trim().to_string(), Some(v.trim().to_string())),
                        None => (s.trim().to_string(), None),
                    }),
            },
            selection_policy: compile_selection_policy(upstream.selection_policy),
            sticky_cookie: upstream.sticky_cookie.clone(),
            sticky_header: upstream.sticky_header.clone(),
            dns_refresh_ms: upstream.dns_refresh_ms,
            location_rewrites,
        });
    }
    Ok(slots.into_boxed_slice())
}

/// FIX-11: validate/compile the IR retry table into the neutral slot policy.
///
/// The IR already rejected out-of-range values at load; this only materializes
/// the effective policy (Cap021 default when the table is absent) and clamps the
/// retry budget to the upstream wall timeout.
fn compile_proxy_retry_policy(
    upstream: &exyonq_config_ir::UpstreamConfig,
) -> exyonq_module_api::proxy_dispatch::ProxyRetryPolicy {
    use exyonq_module_api::proxy_dispatch::ProxyRetryPolicy;
    use std::time::Duration;
    let timeout = Duration::from_millis(upstream.timeout_ms);
    let retry = &upstream.retry;
    if retry.is_default() {
        let mut policy = ProxyRetryPolicy::cap021_default(timeout);
        policy.max_attempts = retry.effective_max_attempts(upstream.max_connect_retries);
        return policy;
    }
    let budget_ms = retry
        .budget_ms
        .unwrap_or(upstream.timeout_ms)
        .min(upstream.timeout_ms);
    ProxyRetryPolicy {
        max_attempts: retry.effective_max_attempts(upstream.max_connect_retries),
        retry_connect: retry.on_connect.unwrap_or(true),
        retry_timeout: retry.on_timeout.unwrap_or(false),
        retry_status_502: retry.on_status.contains(&502),
        retry_status_503: retry.on_status.contains(&503),
        retry_status_504: retry.on_status.contains(&504),
        backoff: Duration::from_millis(retry.backoff_ms.unwrap_or(0)),
        budget: Duration::from_millis(budget_ms),
        attempt_timeout: Duration::from_millis(
            retry
                .attempt_timeout_ms
                .unwrap_or(upstream.timeout_ms)
                .min(upstream.timeout_ms),
        ),
    }
}

/// NG-07: config-IR policy → module-api policy (crates cannot share the enum).
fn compile_selection_policy(
    policy: exyonq_config_ir::EndpointSelectionPolicy,
) -> exyonq_module_api::proxy_dispatch::ProxySelectionPolicy {
    use exyonq_config_ir::EndpointSelectionPolicy as Ir;
    use exyonq_module_api::proxy_dispatch::ProxySelectionPolicy as Slot;
    match policy {
        Ir::WeightedRoundRobin => Slot::WeightedRoundRobin,
        Ir::LeastConn => Slot::LeastConn,
        Ir::PowerOfTwo => Slot::PowerOfTwo,
        Ir::ConsistentHash => Slot::ConsistentHash,
        Ir::CookieAffinity => Slot::CookieAffinity,
        Ir::SourceAffinity => Slot::SourceAffinity,
        Ir::HeaderAffinity => Slot::HeaderAffinity,
    }
}

fn compute_snapshot_fingerprint(
    config: &AppConfig,
    filters: &CompiledFilterChain,
) -> SnapshotFingerprint {
    let ir = ir_fingerprint(config);
    let tag = format!(
        "{}:m{}c{}r{}",
        ir.as_str(),
        filters.metrics as u8,
        filters.compression as u8,
        filters.ratelimit as u8
    );
    SnapshotFingerprint(tag)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::Backend;
    use exyonq_config_ir::{
        RedirectConfig, RouteConfig, RouteMatch, ServerConfig, ServerNames, UpstreamConfig,
    };

    fn assert_no_contract_only_backends(table: &BackendTable) {
        for idx in 0..table.len() {
            let backend = table
                .get(BackendId::from_index(idx as u32))
                .expect("backend slot");
            assert!(
                !backend.is_contract_only(),
                "unexpected contract-only backend at {idx}: {backend:?}"
            );
        }
    }

    fn compile_config(config: AppConfig) -> Arc<RuntimeSnapshot> {
        compile_runtime_plan_from_ir(1, config).unwrap()
    }

    fn route(name: &str, path: &str) -> RouteConfig {
        RouteConfig {
            script_extensions: None,
            respond: None,
            max_request_body_bytes: None,
            request_body_timeout_ms: None,
            request_body_spool_bytes: None,
            websocket_idle_timeout_ms: None,
            websocket_max_tunnels: None,
            gunzip: None,
            cache_tags: Vec::new(),
            name: name.into(),
            r#match: RouteMatch {
                path: path.into(),
                host: None,

                ..Default::default()
            },
            upstream: None,
            root: None,
            index: None,
            redirect: None,
            rewrite: None,
            fastcgi: None,
            fastcgi_script_root: None,
            htaccess: Default::default(),
            access: None,
            cache: None,
            fallback_rewrite: None,
            try_uri: None,
            try_uri_dir: None,
            front_controller: None,
            proxy_set_headers: Vec::new(),
            cache_headers: None,
            response_headers: Vec::new(),
            location_rewrite: Vec::new(),
            root_mode: Default::default(),
            dir_redirect: false,
            dir_redirect_absolute: true,
            dir_redirect_port: true,
            dir_redirect_host: None,
        }
    }

    #[test]
    fn compile_is_deterministic() {
        let raw = include_str!("../../../tests/fixtures/minimal.toml");
        let config: AppConfig = raw.parse().unwrap();
        let a = compile_runtime_plan_from_ir(1, config.clone()).unwrap();
        let b = compile_runtime_plan_from_ir(1, config).unwrap();
        assert_eq!(a.fingerprint, b.fingerprint);
        assert_eq!(a.ir_fingerprint, b.ir_fingerprint);
        assert_eq!(a.backend_table, b.backend_table);
    }

    #[test]
    fn backend_table_populated_minimal_toml() {
        let raw = include_str!("../../../tests/fixtures/minimal.toml");
        let config: AppConfig = raw.parse().unwrap();
        let snap = compile_config(config);
        assert_eq!(snap.backend_table.len(), 1);
        let api_id = snap.route_backend_id(0).expect("api route backend id");
        assert!(matches!(
            snap.backend_table.get(api_id),
            Some(Backend::Proxy { cluster_id: 0 })
        ));
        assert_no_contract_only_backends(&snap.backend_table);
    }

    #[test]
    fn redirect_route_has_no_backend_id() {
        let mut redir = route("legacy", "/");
        redir.redirect = Some(RedirectConfig {
            status: 302,
            location: "/new".into(),
        });
        let config = AppConfig {
            config_version: 1,
            includes: Vec::new(),
            tuning: Default::default(),
            control_api: Default::default(),
            servers: vec![ServerConfig {
                listen: "127.0.0.1:8080".into(),
                server_name: ServerNames::None,
                routes: vec!["legacy".into()],
                tls: None,
                http3_listen: None,
                proxy_protocol: None,
                error_pages: Default::default(),
            }],
            routes: vec![redir],
            upstreams: HashMap::new(),
            pools_fcgi: HashMap::new(),
            cache_policies: HashMap::new(),
            maps: Default::default(),
            modules: Default::default(),
            static_section: Default::default(),
            full_page_cache: Default::default(),
            http3: Default::default(),
            waf: Default::default(),
            geoip: Default::default(),
            logging: Default::default(),
            streams: Vec::new(),
        };
        let snap = compile_config(config);
        assert!(snap.route_backend_id(0).is_none());
    }

    #[test]
    fn upstream_cluster_id_matches_sorted_order() {
        let mut upstreams = HashMap::new();
        upstreams.insert(
            "zebra".into(),
            UpstreamConfig::legacy("zebra", "http://127.0.0.1:1", 1000),
        );
        upstreams.insert(
            "alpha".into(),
            UpstreamConfig::legacy("alpha", "http://127.0.0.1:2", 1000),
        );
        let mut api = route("api", "/api");
        api.upstream = Some("alpha".into());
        let config = AppConfig {
            config_version: 1,
            includes: Vec::new(),
            tuning: Default::default(),
            control_api: Default::default(),
            servers: vec![ServerConfig {
                listen: "127.0.0.1:8080".into(),
                server_name: ServerNames::None,
                routes: vec!["api".into()],
                tls: None,
                http3_listen: None,
                proxy_protocol: None,
                error_pages: Default::default(),
            }],
            routes: vec![api],
            upstreams,
            pools_fcgi: HashMap::new(),
            cache_policies: HashMap::new(),
            maps: Default::default(),
            modules: Default::default(),
            static_section: Default::default(),
            full_page_cache: Default::default(),
            http3: Default::default(),
            waf: Default::default(),
            geoip: Default::default(),
            logging: Default::default(),
            streams: Vec::new(),
        };
        let snap = compile_config(config);
        let api_id = snap.route_backend_id(0).unwrap();
        assert!(matches!(
            snap.backend_table.get(api_id),
            Some(Backend::Proxy { cluster_id: 0 })
        ));
        assert!(matches!(
            snap.backend_table.get(BackendId::from_index(1)),
            Some(Backend::Proxy { cluster_id: 1 })
        ));
        assert_eq!(snap.proxy_compiled_slots.len(), 2);
        assert_eq!(snap.proxy_compiled_slot(0).unwrap().upstream_name, "alpha");
        assert_eq!(snap.proxy_compiled_slot(1).unwrap().upstream_name, "zebra");
        assert_eq!(snap.proxy_cluster_for_route(0), Some(0));
        assert_eq!(
            snap.proxy_compiled_slot(0).unwrap().target,
            snap.clusters.get("alpha").unwrap().target_uri
        );
    }

    #[test]
    fn dense_backend_id_is_snapshot_local_not_persistent_identity() {
        // USER_TO_DENSE_BACKEND_MAPPING = DETERMINISTIC_WITHIN_SNAPSHOT
        // DENSE_BACKEND_ID_STABILITY_ACROSS_GENERATIONS = NOT_GUARANTEED_UNLESS_EXPLICITLY_PROVEN
        let one = r#"
config_version = 1
[[server]]
listen = "127.0.0.1:8080"
routes = ["api"]
[[route]]
name = "api"
match = { path = "/api" }
upstream = "stable_name"
[[upstream]]
name = "stable_name"
target = "http://127.0.0.1:9000"
"#;
        let two = r#"
config_version = 1
[[server]]
listen = "127.0.0.1:8080"
routes = ["api"]
[[route]]
name = "api"
match = { path = "/api" }
upstream = "stable_name"
[[upstream]]
name = "aaa_first"
target = "http://127.0.0.1:9001"
[[upstream]]
name = "stable_name"
target = "http://127.0.0.1:9000"
"#;
        let snap1 = compile_config(one.parse().unwrap());
        let snap2 = compile_config(two.parse().unwrap());
        assert_eq!(
            snap1.proxy_compiled_slot(0).unwrap().upstream_name,
            "stable_name"
        );
        assert_eq!(
            snap2.proxy_compiled_slot(0).unwrap().upstream_name,
            "aaa_first"
        );
        assert_eq!(
            snap2.proxy_compiled_slot(1).unwrap().upstream_name,
            "stable_name"
        );
        let id1 = snap1
            .proxy_compiled_slots
            .iter()
            .find(|s| s.upstream_name == "stable_name")
            .unwrap()
            .cluster_id;
        let id2 = snap2
            .proxy_compiled_slots
            .iter()
            .find(|s| s.upstream_name == "stable_name")
            .unwrap()
            .cluster_id;
        assert_ne!(id1, id2);
    }

    #[test]
    fn multi_endpoint_retained_without_truncation_and_execution_ready() {
        let toml = r#"
config_version = 1
[[server]]
listen = "127.0.0.1:8080"
routes = ["api"]
[[route]]
name = "api"
match = { path = "/api" }
upstream = "backend"
[[upstream]]
name = "backend"
timeout_ms = 1000
[[upstream.endpoints]]
address = "10.0.0.1"
port = 8080
weight = 1
priority = 0
[[upstream.endpoints]]
address = "10.0.0.2"
port = 8080
weight = 2
priority = 0
"#;
        let config: AppConfig = toml.parse().expect("parse");
        assert_eq!(config.upstreams["backend"].endpoint_set.len(), 2);
        assert!(config.upstreams["backend"].multi_endpoint_ready());
        assert!(!config.upstreams["backend"].single_endpoint_executable());
        let snap = compile_config(config);
        let cluster = snap.clusters.get("backend").expect("cluster");
        assert_eq!(cluster.endpoints.len(), 2);
        assert_eq!(
            cluster.endpoint_execution,
            EndpointExecutionStatus::MultiEndpointReady
        );
        assert!(cluster.target_uri.is_empty());
        let slot = snap.proxy_compiled_slot(0).unwrap();
        assert!(!slot.single_endpoint_executable);
        assert!(slot.multi_endpoint_executable);
        assert_eq!(slot.endpoint_count, 2);
        assert!(slot.target.is_empty());
        assert_eq!(slot.endpoints.len(), 2);
    }

    #[test]
    fn open002_configured_multi_one_eligible_compiles_single() {
        // configured>=2, eligible==1 (weight=0) → SingleEndpointReady; full set retained.
        let toml = r#"
config_version = 1
[[server]]
listen = "127.0.0.1:8080"
routes = ["api"]
[[route]]
name = "api"
match = { path = "/api" }
upstream = "backend"
[[upstream]]
name = "backend"
timeout_ms = 1000
[[upstream.endpoints]]
address = "10.0.0.1"
port = 8080
weight = 1
priority = 0
[[upstream.endpoints]]
address = "10.0.0.2"
port = 8080
weight = 0
priority = 0
"#;
        let config: AppConfig = toml.parse().expect("parse");
        assert_eq!(config.upstreams["backend"].endpoint_set.len(), 2);
        assert!(config.upstreams["backend"].single_endpoint_executable());
        assert!(!config.upstreams["backend"].multi_endpoint_ready());
        let snap = compile_config(config);
        let cluster = snap.clusters.get("backend").expect("cluster");
        assert_eq!(cluster.endpoints.len(), 2);
        assert_eq!(
            cluster.endpoint_execution,
            EndpointExecutionStatus::SingleEndpointReady
        );
        assert_eq!(cluster.target_uri, "http://10.0.0.1:8080");
        let slot = snap.proxy_compiled_slot(0).unwrap();
        assert!(slot.single_endpoint_executable);
        assert!(!slot.multi_endpoint_executable);
        assert_eq!(slot.endpoint_count, 2);
        assert_eq!(slot.endpoints.len(), 2);
        assert_eq!(slot.target, "http://10.0.0.1:8080");
    }

    #[test]
    fn open002_preferred_band_size_one_with_eligible_gt1_stays_multi() {
        // Preferred band has one endpoint; lower-preference band still eligible → Multi.
        let toml = r#"
config_version = 1
[[server]]
listen = "127.0.0.1:8080"
routes = ["api"]
[[route]]
name = "api"
match = { path = "/api" }
upstream = "backend"
[[upstream]]
name = "backend"
timeout_ms = 1000
[[upstream.endpoints]]
address = "10.0.0.1"
port = 8080
weight = 1
priority = 0
[[upstream.endpoints]]
address = "10.0.0.2"
port = 8080
weight = 1
priority = 10
"#;
        let config: AppConfig = toml.parse().expect("parse");
        assert!(config.upstreams["backend"].multi_endpoint_ready());
        let snap = compile_config(config);
        let cluster = snap.clusters.get("backend").expect("cluster");
        assert_eq!(
            cluster.endpoint_execution,
            EndpointExecutionStatus::MultiEndpointReady
        );
        assert!(cluster.target_uri.is_empty());
    }

    #[test]
    fn empty_endpoint_set_compiles_as_unavailable() {
        let toml = r#"
config_version = 1
[[server]]
listen = "127.0.0.1:8080"
routes = ["api"]
[[route]]
name = "api"
match = { path = "/api" }
upstream = "backend"
[[upstream]]
name = "backend"
timeout_ms = 1000
"#;
        let config: AppConfig = toml.parse().expect("parse");
        assert!(config.upstreams["backend"].endpoint_set.is_empty());
        let snap = compile_config(config);
        let cluster = snap.clusters.get("backend").unwrap();
        assert_eq!(
            cluster.endpoint_execution,
            EndpointExecutionStatus::EmptyUnavailable
        );
        assert!(cluster.endpoints.is_empty());
    }

    #[test]
    fn route_to_empty_backend_is_unavailable_without_global_config_rejection() {
        let toml = r#"
config_version = 1
[[server]]
listen = "127.0.0.1:8080"
routes = ["api", "static"]
[[route]]
name = "api"
match = { path = "/api" }
upstream = "empty_backend"
[[route]]
name = "static"
match = { path = "/" }
root = "/var/www"
[[upstream]]
name = "empty_backend"
timeout_ms = 1000
"#;
        let config: AppConfig = toml.parse().expect("config remains valid with empty set");
        assert_eq!(config.routes.len(), 2);
        let snap = compile_config(config);
        assert!(snap.clusters.contains_key("empty_backend"));
        assert_eq!(
            snap.clusters["empty_backend"].endpoint_execution,
            EndpointExecutionStatus::EmptyUnavailable
        );
        // Snapshot compiles; empty backend is unavailable, not a global config reject.
        assert!(
            !snap
                .proxy_compiled_slot(0)
                .unwrap()
                .single_endpoint_executable
        );
        assert!(snap.proxy_compiled_slot(0).unwrap().target.is_empty());
    }

    #[test]
    fn hyper_required_only_when_ae_prefers_coding() {
        let with_comp = r#"
config_version = 1
[[server]]
listen = "127.0.0.1:8080"
routes = ["api"]
[[route]]
name = "api"
match = { path = "/api" }
upstream = "u1"
[[upstream]]
name = "u1"
target = "http://127.0.0.1:9000"
[modules.metrics]
enabled = true
[modules.ratelimit]
enabled = true
requests_per_second = 1000000
burst = 1000000
[modules.compression]
enabled = true
"#;
        let snap = compile_config(with_comp.parse().unwrap());
        assert!(snap.modules_enabled());
        assert!(snap.compression_configured());
        assert!(!snap.hyper_required_for_modules());
        assert!(snap.wire_cheap_modules_active());
        let idle = b"GET /api/ HTTP/1.1\r\nHost: x\r\n\r\n";
        assert!(snap.modules_require_hyper_for_request_head(idle));
        let gzip = b"GET /api/ HTTP/1.1\r\nHost: x\r\nAccept-Encoding: gzip\r\n\r\n";
        assert!(snap.modules_require_hyper_for_request_head(gzip));
    }

    fn config_with_geoip(
        database: std::path::PathBuf,
        policy: exyonq_config_ir::GeoIpMissingPolicy,
    ) -> AppConfig {
        let mut config: AppConfig = include_str!("../../../tests/fixtures/minimal.toml")
            .parse()
            .unwrap();
        config.geoip = exyonq_config_ir::GeoIpConfig {
            enabled: true,
            database: Some(database),
            on_missing_db: policy,
            ..Default::default()
        };
        config
    }

    #[test]
    fn geoip_fail_open_without_database_skips_country() {
        let config = config_with_geoip(
            "/nonexistent/exyonq-geoip-test.mmdb".into(),
            exyonq_config_ir::GeoIpMissingPolicy::FailOpen,
        );
        let snap = compile_config(config);
        assert!(snap.geoip.is_none());
        assert!(snap.geoip_fail_open());
        assert!(snap.geoip_country("192.0.2.1".parse().unwrap()).is_none());
    }

    #[test]
    fn geoip_fail_closed_without_database_rejects_the_plan() {
        let config = config_with_geoip(
            "/nonexistent/exyonq-geoip-test.mmdb".into(),
            exyonq_config_ir::GeoIpMissingPolicy::FailClosed,
        );
        let err = match compile_runtime_plan_from_ir(1, config) {
            Ok(_) => panic!("fail_closed must reject a missing GeoIP database"),
            Err(err) => err,
        };
        assert!(err.to_string().contains("geoip"));
    }

    #[test]
    fn geoip_fixture_loads_and_resolves_country_and_continent() {
        let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../exyonq-geoip/tests/fixtures/GeoIP2-Country-Test.mmdb");
        let config = config_with_geoip(fixture, exyonq_config_ir::GeoIpMissingPolicy::FailClosed);
        let snap = compile_config(config);
        assert!(!snap.geoip_fail_open());
        let country = snap
            .geoip_country("81.2.69.160".parse().unwrap())
            .expect("GB record");
        assert_eq!(country.iso_code, "GB");
        assert_eq!(country.continent_code.as_deref(), Some("EU"));
    }
}
