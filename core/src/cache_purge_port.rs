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
//! WC3/FIX-11 — CachePurgePort over the FPC store and the process-wide backend
//! response-cache namespaces (static/proxy/FastCGI); off the request hot path.

use crate::reload::{self, SharedServerState};
use exyonq_cache::{
    normalize_host, note_fpc_purge_rejected, note_fpc_purge_request, note_fpc_purge_success,
    url_group, CacheKeyParts, PurgeStats,
};
use exyonq_module_api::cache_purge::{CachePurgeOp, CachePurgeOutcome, CachePurgePort};
use exyonq_module_api::{fpc_canonicalize_path, fpc_query_decision};
use std::sync::Arc;
use std::time::Instant;

pub struct CoreCachePurgePort {
    pub shared: SharedServerState,
}

impl CoreCachePurgePort {
    /// FIX-11: every backend microcache namespace lives in the process-wide
    /// `ResponseCache` next to FPC. A purge op is applied to the generation's FPC
    /// store *and* to that shared store, so `purge url|tag|site|generation`
    /// covers FPC, proxy, static and FastCGI entries in one call.
    fn purge_committed(&self, op: CachePurgeOp) -> CachePurgeOutcome {
        note_fpc_purge_request();
        let started = Instant::now();
        let state = reload::read_state(&self.shared);
        let generation = state.generation;
        let sites = &state.snapshot.full_page_cache.route_site_ids;

        let op_site = match &op {
            CachePurgeOp::Url { site_id, .. }
            | CachePurgeOp::Site { site_id }
            | CachePurgeOp::Generation { site_id, .. }
            | CachePurgeOp::Tag { site_id, .. } => *site_id,
        };
        let Some(route_idx) = sites.iter().position(|&id| id == op_site) else {
            note_fpc_purge_rejected("unauthorized");
            return CachePurgeOutcome::fail(op_name(&op), op_site, generation, "unauthorized");
        };

        let outcome = match op {
            CachePurgeOp::Tag { site_id, tag } => {
                let stats = invalidate_tag_everywhere(&state, site_id, &tag);
                let us = started.elapsed().as_micros() as u64;
                note_fpc_purge_success(stats.purged_entries, stats.purged_bytes, us);
                CachePurgeOutcome::success(
                    "purge.tag",
                    site_id,
                    stats.purged_entries,
                    stats.purged_bytes,
                    generation,
                )
            }
            CachePurgeOp::Site { site_id } => {
                let stats = invalidate_site_everywhere(&state, site_id);
                let us = started.elapsed().as_micros() as u64;
                note_fpc_purge_success(stats.purged_entries, stats.purged_bytes, us);
                CachePurgeOutcome::success(
                    "purge.site",
                    site_id,
                    stats.purged_entries,
                    stats.purged_bytes,
                    generation,
                )
            }
            CachePurgeOp::Generation {
                site_id,
                generation: target_gen,
            } => {
                let stats = invalidate_generation_everywhere(&state, site_id, target_gen);
                let us = started.elapsed().as_micros() as u64;
                note_fpc_purge_success(stats.purged_entries, stats.purged_bytes, us);
                CachePurgeOutcome::success(
                    "purge.generation",
                    site_id,
                    stats.purged_entries,
                    stats.purged_bytes,
                    generation,
                )
            }
            CachePurgeOp::Url {
                site_id,
                scheme,
                host,
                path,
                query,
            } => {
                let Some(canon_path) = fpc_canonicalize_path(&path) else {
                    note_fpc_purge_rejected("invalid_key");
                    return CachePurgeOutcome::fail(
                        "purge.url",
                        site_id,
                        generation,
                        "invalid_key",
                    );
                };
                // AUDIT-D5: resolve the same compiled `key.query` allowlist
                // the lookup used — `&[]` made any functional-param URL
                // unpurgeable (`?p=1` → invalid_key while the entry existed).
                let key_query: Vec<&str> = state
                    .snapshot
                    .full_page_cache
                    .key_query
                    .iter()
                    .map(String::as_str)
                    .collect();
                let canon_query = match fpc_query_decision(&query, &key_query) {
                    exyonq_module_api::FpcQueryDecision::Eligible { canonical } => canonical,
                    exyonq_module_api::FpcQueryDecision::Bypass(_) => {
                        note_fpc_purge_rejected("invalid_key");
                        return CachePurgeOutcome::fail(
                            "purge.url",
                            site_id,
                            generation,
                            "invalid_key",
                        );
                    }
                };
                let normalized_host = normalize_host(Some(&host));
                let mut stats = PurgeStats::default();

                // FPC namespace (tenant + backend-scoped compiled key).
                if let Some(cache) = state.fpc_cache.as_ref() {
                    if let Some(backend_id) = state.snapshot.route_backend_id(route_idx) {
                        let parts = CacheKeyParts {
                            range: String::new(),
                            site_id,
                            namespace: state.snapshot.full_page_cache.namespace,
                            backend_id: backend_id.index(),
                            runtime_generation: generation,
                            policy_generation: 0,
                            route_idx,
                            method: "GET".into(),
                            scheme: scheme.clone(),
                            host: normalized_host.clone(),
                            path: canon_path.clone(),
                            query: canon_query.clone(),
                            content_encoding: "identity".into(),
                            vary: String::new(),
                        };
                        add_stats(&mut stats, cache.invalidate_url_group(url_group(&parts)));
                    }
                }

                // Backend microcache namespaces: static/proxy/FastCGI keys use
                // the literal request path and query (not the FPC canonical
                // form), so both spellings are swept when they differ.
                if let Some(policy) = state.snapshot.cache_policy_for_route(route_idx) {
                    if let Some(namespace) = route_cache_namespace(&state, route_idx) {
                        let mut paths = vec![path.clone()];
                        if canon_path != path {
                            paths.push(canon_path);
                        }
                        let global = exyonq_cache::global_response_cache();
                        for cache_path in paths {
                            let parts = CacheKeyParts {
                                range: String::new(),
                                site_id,
                                namespace,
                                backend_id: 0,
                                runtime_generation: generation,
                                policy_generation: policy.policy_generation,
                                route_idx,
                                method: "GET".into(),
                                scheme: scheme.clone(),
                                host: normalized_host.clone(),
                                path: cache_path,
                                query: query.clone(),
                                content_encoding: "identity".into(),
                                vary: String::new(),
                            };
                            add_stats(&mut stats, global.invalidate_url_group(url_group(&parts)));
                        }
                    }
                }

                let us = started.elapsed().as_micros() as u64;
                // Cap057 LA-CAP057-003: purge.url must not report operator
                // success when zero live entries were removed in every cache.
                if stats.purged_entries == 0 {
                    note_fpc_purge_success(0, 0, 0);
                    return CachePurgeOutcome::not_found("purge.url", site_id, generation);
                }
                note_fpc_purge_success(stats.purged_entries, stats.purged_bytes, us);
                CachePurgeOutcome::success(
                    "purge.url",
                    site_id,
                    stats.purged_entries,
                    stats.purged_bytes,
                    generation,
                )
            }
        };
        outcome
    }
}

/// FIX-11: compiled namespace for a route's backend cache (None = uncached route).
fn route_cache_namespace(
    state: &crate::server::state::ServerState,
    route_idx: usize,
) -> Option<u16> {
    let route = state.config.routes.get(route_idx)?;
    if route.root.is_some() {
        Some(exyonq_module_api::CACHE_NAMESPACE_STATIC)
    } else if route.fastcgi.is_some() {
        Some(exyonq_module_api::CACHE_NAMESPACE_FCGI)
    } else if route.upstream.is_some() {
        Some(exyonq_module_api::CACHE_NAMESPACE_PROXY)
    } else {
        None
    }
}

fn add_stats(total: &mut PurgeStats, stats: PurgeStats) {
    total.purged_entries = total.purged_entries.saturating_add(stats.purged_entries);
    total.purged_bytes = total.purged_bytes.saturating_add(stats.purged_bytes);
}

fn invalidate_site_everywhere(
    state: &crate::server::state::ServerState,
    site_id: u64,
) -> PurgeStats {
    let mut stats = PurgeStats::default();
    if let Some(cache) = state.fpc_cache.as_ref() {
        add_stats(&mut stats, cache.invalidate_site(site_id));
    }
    add_stats(
        &mut stats,
        exyonq_cache::global_response_cache().invalidate_site(site_id),
    );
    stats
}

fn invalidate_generation_everywhere(
    state: &crate::server::state::ServerState,
    site_id: u64,
    generation: u64,
) -> PurgeStats {
    let mut stats = PurgeStats::default();
    if let Some(cache) = state.fpc_cache.as_ref() {
        add_stats(
            &mut stats,
            cache.invalidate_site_runtime_generation(site_id, generation),
        );
    }
    add_stats(
        &mut stats,
        exyonq_cache::global_response_cache()
            .invalidate_site_runtime_generation(site_id, generation),
    );
    stats
}

fn invalidate_tag_everywhere(
    state: &crate::server::state::ServerState,
    site_id: u64,
    tag: &str,
) -> PurgeStats {
    let mut stats = PurgeStats::default();
    if let Some(cache) = state.fpc_cache.as_ref() {
        add_stats(&mut stats, cache.invalidate_tag_for_site(site_id, tag));
    }
    add_stats(
        &mut stats,
        exyonq_cache::global_response_cache().invalidate_tag_for_site(site_id, tag),
    );
    stats
}

impl CachePurgePort for CoreCachePurgePort {
    fn purge(&self, op: CachePurgeOp) -> CachePurgeOutcome {
        let outcome = self.purge_committed(op);
        // Cap061: AUDIT_SUCCESS only after invalidate_* returned (committed deletion stats).
        let detail = format!(
            "site_id={} purged_entries={} err={}",
            outcome.site_id,
            outcome.purged_entries,
            outcome.error.unwrap_or("")
        );
        crate::observability::emit_audit(crate::observability::AuditEvent {
            action: outcome.operation,
            result: if outcome.ok { "success" } else { "failure" },
            detail: Some(&detail),
            request_id: None,
        });
        outcome
    }
}

/// Token the WordPress plugin will read from `cache-purge.token`.
/// Empty, too long, or characters outside `[A-Za-z0-9._~+-]` are rejected.
pub fn purge_token_acceptable(token: &str) -> bool {
    !token.is_empty()
        && token.len() <= 256
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'~' | b'+' | b'-'))
}

/// 32 random bytes, hex-encoded. The value is not logged.
pub fn generate_purge_token() -> Result<String, String> {
    use std::io::Read;
    let mut bytes = [0u8; 32];
    let mut urandom =
        std::fs::File::open("/dev/urandom").map_err(|err| format!("open /dev/urandom: {err}"))?;
    urandom
        .read_exact(&mut bytes)
        .map_err(|err| format!("read /dev/urandom: {err}"))?;
    let mut token = String::with_capacity(64);
    for byte in bytes {
        token.push_str(&format!("{byte:02x}"));
    }
    Ok(token)
}

/// `route-name<TAB>site-id` lines. PHP reads this file and must not recompute the id.
pub fn render_purge_site_index(sites: &[(&str, u64)]) -> Result<String, String> {
    let mut out = String::new();
    for (name, id) in sites {
        if name.is_empty()
            || name
                .bytes()
                .any(|b| b.is_ascii_whitespace() || b == b'\\' || b == b'/')
        {
            return Err("purge site index refused a route name".into());
        }
        if *id == 0 {
            return Err("purge site id must be non-zero".into());
        }
        out.push_str(name);
        out.push('\t');
        out.push_str(&id.to_string());
        out.push('\n');
    }
    Ok(out)
}

/// Write `<socket-dir>/cache-purge.token` (mode 0640) and `<socket>.sites` (mode 0640).
///
/// Called when the purge socket is about to listen. The token is the same secret
/// the socket will compare. Neither path is logged with the token bytes.
pub fn publish_purge_sidecars(
    socket_path: &std::path::Path,
    token: &str,
    sites: &[(&str, u64)],
) -> Result<(), String> {
    if !purge_token_acceptable(token) {
        return Err(
            "purge token is empty or has characters the WordPress plugin will not read".into(),
        );
    }
    let parent = socket_path
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .ok_or_else(|| "purge socket path has no directory".to_string())?;
    let _parent_created = !parent.exists();
    std::fs::create_dir_all(parent)
        .map_err(|err| format!("create purge directory {}: {err}", parent.display()))?;
    #[cfg(unix)]
    if _parent_created {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o750))
            .map_err(|err| format!("chmod purge directory {}: {err}", parent.display()))?;
    }
    let index = render_purge_site_index(sites)?;
    let token_path = parent.join("cache-purge.token");
    let mut sites_name = socket_path.as_os_str().to_owned();
    sites_name.push(".sites");
    let sites_path = std::path::PathBuf::from(sites_name);
    write_private_file(&token_path, token.as_bytes(), 0o640)?;
    write_private_file(&sites_path, index.as_bytes(), 0o640)?;
    Ok(())
}

fn write_private_file(path: &std::path::Path, bytes: &[u8], mode: u32) -> Result<(), String> {
    let mut partial_name = path.as_os_str().to_owned();
    partial_name.push(".partial");
    let partial = std::path::PathBuf::from(partial_name);
    let result = write_private_file_inner(&partial, path, bytes, mode);
    if result.is_err() {
        if let Err(error) = std::fs::remove_file(&partial) {
            tracing::debug!(
                error = %error,
                path = %partial.display(),
                "purge sidecar partial cleanup failed"
            );
        }
    }
    result
}

fn write_private_file_inner(
    partial: &std::path::Path,
    path: &std::path::Path,
    bytes: &[u8],
    _mode: u32,
) -> Result<(), String> {
    use std::io::Write;
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(0o600)
            .open(partial)
            .map_err(|err| format!("open {}: {err}", partial.display()))?;
        file.write_all(bytes)
            .map_err(|err| format!("write {}: {err}", partial.display()))?;
        file.sync_all()
            .map_err(|err| format!("sync {}: {err}", partial.display()))?;
        std::fs::set_permissions(partial, std::fs::Permissions::from_mode(_mode))
            .map_err(|err| format!("chmod {}: {err}", partial.display()))?;
    }
    #[cfg(not(unix))]
    {
        let mut file = std::fs::File::create(partial)
            .map_err(|err| format!("open {}: {err}", partial.display()))?;
        file.write_all(bytes)
            .map_err(|err| format!("write {}: {err}", partial.display()))?;
        file.sync_all()
            .map_err(|err| format!("sync {}: {err}", partial.display()))?;
    }
    std::fs::rename(partial, path)
        .map_err(|err| format!("rename {} -> {}: {err}", partial.display(), path.display()))
}

fn op_name(op: &CachePurgeOp) -> &'static str {
    match op {
        CachePurgeOp::Url { .. } => "purge.url",
        CachePurgeOp::Site { .. } => "purge.site",
        CachePurgeOp::Generation { .. } => "purge.generation",
        CachePurgeOp::Tag { .. } => "purge.tag",
    }
}

/// Build a purge port handle for the live shared state (tests / composition).
pub fn purge_port(shared: SharedServerState) -> Arc<dyn CachePurgePort> {
    Arc::new(CoreCachePurgePort { shared })
}

/// WC7B1 — wrap local purge with best-effort invalidation publish (fail-open).
pub fn purge_port_with_coordination(
    shared: SharedServerState,
    publisher: Option<Arc<dyn exyonq_module_api::InvalidationPublisher>>,
    node_id: impl Into<String>,
    invalidation_enabled: bool,
) -> Arc<dyn CachePurgePort> {
    let inner = purge_port(shared);
    if !invalidation_enabled || publisher.is_none() {
        return inner;
    }
    Arc::new(
        crate::coordinating_purge_port::CoordinatingCachePurgePort::new(
            inner, publisher, node_id, true,
        ),
    )
}

/// Admin API URL-purge adapter: resolves the same route/site identity the
/// serving path would use, then delegates to the existing purge port.
pub struct CoreCacheAdminPort {
    pub shared: SharedServerState,
}

impl exyonq_module_api::cache_purge::CacheAdminPort for CoreCacheAdminPort {
    fn purge_url(&self, scheme: &str, host: &str, path: &str, query: &str) -> CachePurgeOutcome {
        let state = reload::read_state(&self.shared);
        let cache_configured = state.snapshot.full_page_cache.enabled
            || state
                .config
                .routes
                .iter()
                .any(|route| route.cache.is_some());
        if !cache_configured {
            return CachePurgeOutcome::fail(
                "purge.url",
                0,
                state.generation,
                "cache_not_configured",
            );
        }
        let host_key = exyonq_cache::normalize_host(Some(host));
        let Some((route_idx, _route)) = state
            .route_index
            .match_route_index_with_host(path, Some(host_key.as_str()))
        else {
            return CachePurgeOutcome::fail("purge.url", 0, state.generation, "route_not_found");
        };
        let Some(site_id) = state
            .snapshot
            .full_page_cache
            .route_site_ids
            .get(route_idx)
            .copied()
            .filter(|id| *id != 0)
        else {
            return CachePurgeOutcome::fail("purge.url", 0, state.generation, "no_site");
        };
        purge_port(self.shared.clone()).purge(CachePurgeOp::Url {
            site_id,
            scheme: scheme.to_owned(),
            host: host_key,
            path: path.to_owned(),
            query: query.to_owned(),
        })
    }
}

#[cfg(test)]
mod purge_sidecar_tests {
    use super::{publish_purge_sidecars, purge_token_acceptable, render_purge_site_index};
    use exyonq_runtime_plan::stable_fpc_site_id;

    #[test]
    fn site_index_uses_the_runtime_site_id() {
        let id = stable_fpc_site_id("wordpress");
        let text = render_purge_site_index(&[("wordpress", id), ("wp-content", 7)]).unwrap();
        assert_eq!(
            text,
            format!("wordpress\t{id}\nwp-content\t7\n"),
            "site index must use the runtime id"
        );
        assert!(
            id > i64::MAX as u64,
            "WordPress ids must exercise u64 handling"
        );
        assert!(
            render_purge_site_index(&[("wp includes", 1)]).is_err(),
            "route names with whitespace must be rejected"
        );
        assert!(
            render_purge_site_index(&[("wordpress", 0)]).is_err(),
            "zero site ids must be rejected"
        );
        assert!(!purge_token_acceptable(""), "empty tokens must be rejected");
        assert!(
            !purge_token_acceptable("has space"),
            "tokens with spaces must be rejected"
        );
        assert!(
            purge_token_acceptable("abcDEF0123._~+-"),
            "the documented token alphabet must be accepted"
        );
    }

    #[test]
    fn sidecars_are_owner_readable_and_name_the_wordpress_route() {
        let id = stable_fpc_site_id("wordpress");
        let temp_dir = tempfile::tempdir().expect("tempdir");
        let dir = temp_dir.path().to_path_buf();
        let socket = dir.join("cache-purge.sock");
        publish_purge_sidecars(socket.as_path(), "token-value", &[("wordpress", id)]).unwrap();

        let token = std::fs::read_to_string(dir.join("cache-purge.token")).unwrap();
        assert_eq!(token, "token-value");
        let sites = std::fs::read_to_string(socket.with_extension("sock.sites")).unwrap();
        assert_eq!(sites, format!("wordpress\t{id}\n"));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let token_mode = std::fs::metadata(dir.join("cache-purge.token"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(token_mode, 0o640);
            let sites_mode = std::fs::metadata(socket.with_extension("sock.sites"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(sites_mode, 0o640);
        }
    }
}
