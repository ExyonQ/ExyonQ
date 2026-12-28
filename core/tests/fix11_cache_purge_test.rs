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
//! FIX-11 — real multi-namespace purge contract.
//!
//! Proxy/static/FastCGI response caches share the process-wide `ResponseCache`
//! but each route has its own namespace and site id. These tests insert entries
//! with the exact key shape the serving path builds and prove that the purge port
//! removes them by URL (all `Vary` variants), tag, site and generation — with
//! FPC disabled, which was previously an `internal_error`.

use bytes::Bytes;
use exyonq_cache::{
    build_storage_cache_key, url_group, CacheKeyParts, CacheNamespace, NamespaceMetrics,
    PurgeStats, ResponseCache,
};
use exyonq_core::cache_purge_port::CoreCachePurgePort;
use exyonq_core::reload::{self, SharedServerState};
use exyonq_core::server::state::ServerState;
use exyonq_core::AppConfig;
use exyonq_module_api::cache_purge::{CachePurgeOp, CachePurgePort};
use exyonq_module_api::{CACHE_NAMESPACE_FCGI, CACHE_NAMESPACE_PROXY, CACHE_NAMESPACE_STATIC};
use exyonq_runtime_plan::stable_fpc_site_id;
use std::time::Duration;

const GEN: u64 = 3;
const HOST: &str = "example.test";

struct Harness {
    shared: SharedServerState,
    static_site: u64,
    proxy_site: u64,
    fcgi_site: u64,
}

async fn harness() -> Harness {
    let tmp = tempfile::tempdir().expect("tmp");
    std::fs::create_dir_all(tmp.path().join("public")).unwrap();
    std::fs::write(tmp.path().join("public/a.txt"), b"a").unwrap();
    let root = tmp.path().display().to_string();
    let raw = format!(
        r#"
config_version = 1

[[server]]
listen = "127.0.0.1:0"
routes = ["static_site", "proxy_api", "fcgi_app"]

[[route]]
name = "static_site"
match = {{ path = "/s/" }}
root = "{root}"
cache = "c1"
cache_tags = ["files"]

[[route]]
name = "proxy_api"
match = {{ path = "/p/" }}
upstream = "backend"
cache = "c2"
cache_tags = ["blog"]

[[route]]
name = "fcgi_app"
match = {{ path = "/f/" }}
fastcgi = "php"
cache = "c3"
cache_tags = ["posts"]

[[upstream]]
name = "backend"
target = "http://127.0.0.1:9001"

[[fcgi_pool]]
name = "php"
address = "/tmp/fix11-not-listening.sock"
document_root = "{root}"

[[cache_policy]]
name = "c1"
ttl_seconds = 60

[[cache_policy]]
name = "c2"
ttl_seconds = 60

[[cache_policy]]
name = "c3"
ttl_seconds = 60

[full_page_cache]
enabled = false
"#
    );
    let config: AppConfig = raw.parse().expect("config");
    let proxy = exyonq_mod_proxy::build_incoming_client();
    let state = ServerState::new_with_generation(GEN, config, proxy)
        .await
        .expect("state");
    let shared = reload::wrap_state(state);
    // Kept alive for the test duration (root path only needs to exist at parse).
    std::mem::forget(tmp);
    Harness {
        shared,
        static_site: stable_fpc_site_id("static_site"),
        proxy_site: stable_fpc_site_id("proxy_api"),
        fcgi_site: stable_fpc_site_id("fcgi_app"),
    }
}

#[allow(clippy::too_many_arguments)]
fn key_parts(
    site_id: u64,
    namespace: u16,
    route_idx: usize,
    policy_generation: u64,
    path: &str,
    query: &str,
    vary: &str,
) -> CacheKeyParts {
    CacheKeyParts {
        range: String::new(),
        site_id,
        namespace,
        backend_id: 0,
        runtime_generation: GEN,
        policy_generation,
        route_idx,
        method: "GET".into(),
        scheme: "http".into(),
        host: HOST.into(),
        path: path.into(),
        query: query.into(),
        content_encoding: "identity".into(),
        vary: vary.into(),
    }
}

fn insert_microcache_entry(
    cache: &ResponseCache,
    parts: CacheKeyParts,
    tags: &[&str],
    body: &'static [u8],
) {
    let group = url_group(&parts);
    let namespace = parts.namespace;
    let site_id = parts.site_id;
    let route_idx = parts.route_idx;
    let key = build_storage_cache_key(parts);
    cache.insert_entry(
        key,
        site_id,
        route_idx,
        GEN,
        Duration::from_secs(60),
        200,
        vec![("content-type".into(), "text/plain".into())],
        Bytes::from_static(body),
        None,
        CacheNamespace::new(namespace),
        std::sync::Arc::from(tags.iter().map(|t| t.to_string()).collect::<Vec<_>>()),
        Some(group),
        NamespaceMetrics::NONE,
    );
}

fn policy_generation(state: &ServerState, route_idx: usize) -> u64 {
    state
        .snapshot
        .cache_policy_for_route(route_idx)
        .expect("route cache policy")
        .policy_generation
}

fn stats_entries(shared: &SharedServerState, cache: &ResponseCache) -> PurgeStats {
    let _ = shared;
    let snapshot = cache.snapshot();
    PurgeStats {
        purged_entries: snapshot.entries as u64,
        purged_bytes: snapshot.bytes as u64,
    }
}

#[tokio::test]
async fn purge_url_tag_site_and_generation_cover_every_backend_namespace() {
    let h = harness().await;
    let state = reload::read_state(&h.shared);
    let static_gen = policy_generation(&state, 0);
    let proxy_gen = policy_generation(&state, 1);
    let fcgi_gen = policy_generation(&state, 2);
    let cache = exyonq_cache::global_response_cache();
    cache.clear();

    // Static, proxy and FastCGI entries share one URL; each hits its namespace.
    insert_microcache_entry(
        cache,
        key_parts(
            h.static_site,
            CACHE_NAMESPACE_STATIC,
            0,
            static_gen,
            "/s/a.txt",
            "",
            "",
        ),
        &["files"],
        b"static",
    );
    insert_microcache_entry(
        cache,
        key_parts(
            h.proxy_site,
            CACHE_NAMESPACE_PROXY,
            1,
            proxy_gen,
            "/p/url",
            "",
            "",
        ),
        &["blog"],
        b"proxy",
    );
    insert_microcache_entry(
        cache,
        key_parts(
            h.fcgi_site,
            CACHE_NAMESPACE_FCGI,
            2,
            fcgi_gen,
            "/f/index.php",
            "",
            "",
        ),
        &["posts"],
        b"fcgi",
    );
    assert_eq!(cache.snapshot().entries, 3);

    let port = CoreCachePurgePort {
        shared: SharedServerState::clone(&h.shared),
    };

    // URL purge for each backend route (works with full_page_cache disabled).
    for (site, path, expected) in [
        (h.static_site, "/s/a.txt", 1u64),
        (h.proxy_site, "/p/url", 1),
        (h.fcgi_site, "/f/index.php", 1),
    ] {
        let out = port.purge(CachePurgeOp::Url {
            site_id: site,
            scheme: "http".into(),
            host: HOST.into(),
            path: path.into(),
            query: String::new(),
        });
        assert!(out.ok, "url purge {path}: {:?}", out.error);
        assert_eq!(out.purged_entries, expected, "url purge {path}");
    }
    assert_eq!(cache.snapshot().entries, 0);

    // Host spelling variants normalize to the same key.
    insert_microcache_entry(
        cache,
        key_parts(
            h.proxy_site,
            CACHE_NAMESPACE_PROXY,
            1,
            proxy_gen,
            "/p/host",
            "",
            "",
        ),
        &["blog"],
        b"host",
    );
    let out = port.purge(CachePurgeOp::Url {
        site_id: h.proxy_site,
        scheme: "http".into(),
        host: "EXAMPLE.TEST:8080".into(),
        path: "/p/host".into(),
        query: String::new(),
    });
    assert!(out.ok, "normalized host purge: {:?}", out.error);
    assert_eq!(out.purged_entries, 1);

    // Vary variants of one URL are all swept (URL group, not exact key).
    insert_microcache_entry(
        cache,
        key_parts(
            h.proxy_site,
            CACHE_NAMESPACE_PROXY,
            1,
            proxy_gen,
            "/p/vary",
            "",
            "lang=es",
        ),
        &["blog"],
        b"es",
    );
    insert_microcache_entry(
        cache,
        key_parts(
            h.proxy_site,
            CACHE_NAMESPACE_PROXY,
            1,
            proxy_gen,
            "/p/vary",
            "",
            "lang=en",
        ),
        &["blog"],
        b"en",
    );
    let out = port.purge(CachePurgeOp::Url {
        site_id: h.proxy_site,
        scheme: "http".into(),
        host: HOST.into(),
        path: "/p/vary".into(),
        query: String::new(),
    });
    assert!(out.ok);
    assert_eq!(out.purged_entries, 2, "both Vary variants purged");
    assert_eq!(cache.snapshot().entries, 0);

    // Tag purge only removes tags of the addressed site.
    insert_microcache_entry(
        cache,
        key_parts(
            h.proxy_site,
            CACHE_NAMESPACE_PROXY,
            1,
            proxy_gen,
            "/p/tagged",
            "",
            "",
        ),
        &["blog"],
        b"tagged-proxy",
    );
    insert_microcache_entry(
        cache,
        key_parts(
            h.static_site,
            CACHE_NAMESPACE_STATIC,
            0,
            static_gen,
            "/s/tagged",
            "",
            "",
        ),
        &["files"],
        b"tagged-static",
    );
    let tag = port.purge(CachePurgeOp::Tag {
        site_id: h.proxy_site,
        tag: "blog".into(),
    });
    assert!(tag.ok, "tag purge: {:?}", tag.error);
    assert_eq!(tag.purged_entries, 1, "only the proxy tenant entry");
    assert_eq!(cache.snapshot().entries, 1, "static tag survives");

    // Site purge removes the remaining static entry.
    let site = port.purge(CachePurgeOp::Site {
        site_id: h.static_site,
    });
    assert!(site.ok);
    assert_eq!(site.purged_entries, 1);
    assert_eq!(cache.snapshot().entries, 0);

    // Generation purge covers backend entries stored by the target generation.
    insert_microcache_entry(
        cache,
        key_parts(
            h.fcgi_site,
            CACHE_NAMESPACE_FCGI,
            2,
            fcgi_gen,
            "/f/gen.php",
            "",
            "",
        ),
        &["posts"],
        b"gen",
    );
    let gen = port.purge(CachePurgeOp::Generation {
        site_id: h.fcgi_site,
        generation: GEN,
    });
    assert!(gen.ok);
    assert_eq!(gen.purged_entries, 1);
    assert_eq!(cache.snapshot().entries, 0);

    // Unknown URL is an idempotent success with zero entries (ADM/W0 contract),
    // unknown site remains unauthorized.
    let miss = port.purge(CachePurgeOp::Url {
        site_id: h.proxy_site,
        scheme: "http".into(),
        host: HOST.into(),
        path: "/p/never-cached".into(),
        query: String::new(),
    });
    assert!(miss.ok, "absent URL must not be a failure");
    assert!(miss.not_found);
    assert_eq!(miss.error, None);
    assert_eq!(miss.purged_entries, 0);
    let unauthorized = port.purge(CachePurgeOp::Site { site_id: 42 });
    assert!(!unauthorized.ok);
    assert_eq!(unauthorized.error, Some("unauthorized"));

    let _ = stats_entries(&h.shared, cache);
}
