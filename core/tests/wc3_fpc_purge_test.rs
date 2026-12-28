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
//! WC3 — authenticated FPC purge control (CachePurgePort + store).

use exyonq_cache::{
    build_storage_cache_key, fpc_purge_rejected_total, fpc_purge_success_total,
    reset_metrics_for_tests, CacheKeyParts, CacheNamespace, NamespaceMetrics, ResponseCache,
};
use exyonq_core::cache_purge_port::CoreCachePurgePort;
use exyonq_core::reload::{self, SharedServerState};
use exyonq_core::server::state::ServerState;
use exyonq_core::AppConfig;
use exyonq_module_api::cache_purge::{CachePurgeOp, CachePurgePort};
use exyonq_runtime_plan::stable_fpc_site_id;
use std::sync::Arc;
use std::time::Duration;

static WC3_PURGE_SUITE_GATE: std::sync::Mutex<()> = std::sync::Mutex::new(());

async fn fpc_state(gen: u64, route_a: &str, route_b: &str) -> (SharedServerState, u64, u64) {
    fpc_state_extra(gen, route_a, route_b, "").await
}

/// `extra` is appended verbatim inside the `[full_page_cache]` table region —
/// used by the D5 regression to enable `key.query` allowlists.
async fn fpc_state_extra(
    gen: u64,
    route_a: &str,
    route_b: &str,
    extra: &str,
) -> (SharedServerState, u64, u64) {
    let tmp = tempfile::tempdir().expect("tmp");
    std::fs::create_dir_all(tmp.path().join("public")).unwrap();
    std::fs::write(tmp.path().join("public/a.txt"), b"a").unwrap();
    std::fs::write(tmp.path().join("public/b.txt"), b"b").unwrap();
    let raw = format!(
        r#"
config_version = 1

[[server]]
listen = "127.0.0.1:8080"
routes = ["{route_a}", "{route_b}"]

[[route]]
name = "{route_a}"
match = {{ path = "/a/" }}
root = "{root}"

[[route]]
name = "{route_b}"
match = {{ path = "/b/" }}
root = "{root}"

[full_page_cache]
enabled = true
namespace = 4
max_entries = 64
max_total_bytes = 1048576
max_object_bytes = 1048576
default_ttl_seconds = 60
max_ttl_seconds = 300
{extra}
"#,
        root = tmp.path().display(),
        route_a = route_a,
        route_b = route_b,
        extra = extra,
    );
    let config: AppConfig = raw.parse().expect("config");
    let proxy = exyonq_mod_proxy::build_incoming_client();
    let state = ServerState::new_with_generation(gen, config, proxy)
        .await
        .expect("state");
    let site_a = stable_fpc_site_id(route_a);
    let site_b = stable_fpc_site_id(route_b);
    // Keep tempdir alive via leak — tests are short-lived.
    std::mem::forget(tmp);
    (reload::wrap_state(state), site_a, site_b)
}

#[allow(clippy::too_many_arguments)] // test helper
fn insert(
    cache: &ResponseCache,
    site_id: u64,
    route_idx: usize,
    backend_id: u32,
    gen: u64,
    host: &str,
    path: &str,
    body: &'static [u8],
) {
    insert_variant(
        cache, site_id, route_idx, backend_id, gen, host, path, "", "", body,
    );
}

/// D5: same-URL variants (`vary`/`query`) share the URL group — returns the
/// exact `CacheKey` so tests can assert per-variant presence/absence.
#[allow(clippy::too_many_arguments)] // test helper
fn insert_variant(
    cache: &ResponseCache,
    site_id: u64,
    route_idx: usize,
    backend_id: u32,
    gen: u64,
    host: &str,
    path: &str,
    query: &str,
    vary: &str,
    body: &'static [u8],
) -> exyonq_cache::CacheKey {
    let parts = CacheKeyParts {
        range: String::new(),
        site_id,
        namespace: 4,
        backend_id,
        runtime_generation: gen,
        policy_generation: 0,
        route_idx,
        method: "GET".into(),
        scheme: "http".into(),
        host: host.into(),
        path: path.into(),
        query: query.into(),
        content_encoding: "identity".into(),
        vary: vary.into(),
    };
    let group = exyonq_cache::url_group(&parts);
    let key = build_storage_cache_key(parts);
    cache.insert_entry(
        key.clone(),
        site_id,
        route_idx,
        gen,
        Duration::from_secs(60),
        200,
        vec![("content-type".into(), "text/plain".into())],
        bytes::Bytes::from_static(body),
        None,
        CacheNamespace::new(4),
        Arc::from([]),
        Some(group),
        NamespaceMetrics::NONE,
    );
    key
}

/// AUDIT-D5 regression: `purge.url` must (a) kill every `Vary` variant of the
/// URL — the old exact `vary:""`-key path left them cached — and (b) resolve
/// the compiled `key.query` allowlist, so a functional-param URL is purgeable
/// instead of failing `invalid_key`.
#[tokio::test]
#[allow(clippy::await_holding_lock)]
async fn purge_url_covers_vary_variants_and_key_query() {
    let _gate = WC3_PURGE_SUITE_GATE
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    reset_metrics_for_tests();
    let (shared, site_a, _site_b) = fpc_state_extra(
        7,
        "d5-a",
        "d5-b",
        "[full_page_cache.key]\nquery = [\"p\"]\n",
    )
    .await;
    let state = reload::read_state(&shared);
    let cache = state.fpc_cache.as_ref().unwrap();
    let be_a = state.snapshot.route_backend_id(0).unwrap().index();

    // Same URL, three Vary variants — one URL group, three distinct keys.
    let k0 = insert_variant(
        cache,
        site_a,
        0,
        be_a,
        7,
        "example.test",
        "/a/x",
        "",
        "",
        b"x0",
    );
    let k1 = insert_variant(
        cache,
        site_a,
        0,
        be_a,
        7,
        "example.test",
        "/a/x",
        "",
        "lang=es",
        b"x1",
    );
    let k2 = insert_variant(
        cache,
        site_a,
        0,
        be_a,
        7,
        "example.test",
        "/a/x",
        "",
        "lang=en",
        b"x2",
    );
    // Functional param inside the compiled allowlist — its own URL group.
    let kq = insert_variant(
        cache,
        site_a,
        0,
        be_a,
        7,
        "example.test",
        "/a/x",
        "p=1",
        "",
        b"xq",
    );
    assert_eq!(cache.snapshot().entries, 4);

    let port = CoreCachePurgePort {
        shared: SharedServerState::clone(&shared),
    };

    // (a) purge.url kills ALL Vary variants of /a/x.
    let url = port.purge(CachePurgeOp::Url {
        site_id: site_a,
        scheme: "http".into(),
        host: "example.test".into(),
        path: "/a/x".into(),
        query: String::new(),
    });
    assert!(url.ok, "purge.url failed: {:?}", url.error);
    assert_eq!(url.purged_entries, 3, "all Vary variants of /a/x purged");
    assert!(cache.lookup(&k0).is_none());
    assert!(cache.lookup(&k1).is_none());
    assert!(cache.lookup(&k2).is_none());
    assert!(
        cache.lookup(&kq).is_some(),
        "?p=1 is a different URL group and must survive"
    );

    // (b) purge.url resolves the compiled key.query allowlist — `?p=1` is a
    // real cacheable key, not `invalid_key` (the old `&[]` allowlist bug).
    let urlq = port.purge(CachePurgeOp::Url {
        site_id: site_a,
        scheme: "http".into(),
        host: "example.test".into(),
        path: "/a/x".into(),
        query: "p=1".into(),
    });
    assert!(urlq.ok, "allowlisted-query purge failed: {:?}", urlq.error);
    assert_eq!(urlq.purged_entries, 1);
    assert_eq!(cache.snapshot().entries, 0);
}

#[tokio::test]
#[allow(clippy::await_holding_lock)]
async fn purge_site_scoped_and_url() {
    let _gate = WC3_PURGE_SUITE_GATE
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    reset_metrics_for_tests();
    let (shared, site_a, site_b) = fpc_state(7, "site-a", "site-b").await;
    let state = reload::read_state(&shared);
    let cache = state.fpc_cache.as_ref().unwrap();
    let be_a = state.snapshot.route_backend_id(0).unwrap().index();
    let be_b = state.snapshot.route_backend_id(1).unwrap().index();

    insert(cache, site_a, 0, be_a, 7, "example.test", "/a/x", b"ax");
    insert(cache, site_a, 0, be_a, 7, "example.test", "/a/y", b"ay");
    insert(cache, site_b, 1, be_b, 7, "example.test", "/b/x", b"bx");
    assert_eq!(cache.snapshot().entries, 3);

    let port = CoreCachePurgePort {
        shared: SharedServerState::clone(&shared),
    };

    // Cross-tenant: unknown site rejected.
    let bad = port.purge(CachePurgeOp::Site { site_id: 999 });
    assert!(!bad.ok);
    assert_eq!(bad.error, Some("unauthorized"));
    assert!(fpc_purge_rejected_total("unauthorized") >= 1);

    // URL purge removes one entry only.
    let url = port.purge(CachePurgeOp::Url {
        site_id: site_a,
        scheme: "http".into(),
        host: "example.test".into(),
        path: "/a/x".into(),
        query: String::new(),
    });
    assert!(url.ok);
    assert_eq!(url.purged_entries, 1);
    assert_eq!(cache.snapshot().entries, 2);

    // Site purge removes remaining site_a; site_b untouched.
    let site = port.purge(CachePurgeOp::Site { site_id: site_a });
    assert!(site.ok);
    assert_eq!(site.purged_entries, 1);
    assert_eq!(cache.snapshot().entries, 1);

    let key_b = build_storage_cache_key(CacheKeyParts {
        range: String::new(),
        site_id: site_b,
        namespace: 4,
        backend_id: be_b,
        runtime_generation: 7,
        policy_generation: 0,
        route_idx: 1,
        method: "GET".into(),
        scheme: "http".into(),
        host: "example.test".into(),
        path: "/b/x".into(),
        query: String::new(),
        content_encoding: "identity".into(),
        vary: String::new(),
    });
    assert!(cache.lookup(&key_b).is_some());
    assert!(fpc_purge_success_total() >= 2);
}

#[tokio::test]
#[allow(clippy::await_holding_lock)]
async fn purge_generation_and_tag_deferred() {
    let _gate = WC3_PURGE_SUITE_GATE
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    reset_metrics_for_tests();
    let (shared, site_a, _) = fpc_state(10, "gen-a", "gen-b").await;
    let state = reload::read_state(&shared);
    let cache = state.fpc_cache.as_ref().unwrap();
    let be = state.snapshot.route_backend_id(0).unwrap().index();

    // Manually insert under gen 9 and 10 on the same store (simulates residual).
    insert(cache, site_a, 0, be, 9, "example.test", "/a/old", b"old");
    insert(cache, site_a, 0, be, 10, "example.test", "/a/new", b"new");
    assert_eq!(cache.snapshot().entries, 2);

    let port = CoreCachePurgePort {
        shared: SharedServerState::clone(&shared),
    };
    let out = port.purge(CachePurgeOp::Generation {
        site_id: site_a,
        generation: 9,
    });
    assert!(out.ok);
    assert_eq!(out.purged_entries, 1);
    assert_eq!(cache.snapshot().entries, 1);

    // NG-16: tag purge is supported; an unknown tag is a successful no-op.
    let miss = port.purge(CachePurgeOp::Tag {
        site_id: site_a,
        tag: "post:missing".into(),
    });
    assert!(miss.ok);
    assert_eq!(miss.purged_entries, 0);
    assert_eq!(cache.snapshot().entries, 1);

    // Tagged entry: purged by its tag.
    let key = build_storage_cache_key(CacheKeyParts {
        range: String::new(),
        site_id: site_a,
        namespace: 4,
        backend_id: be,
        runtime_generation: 10,
        policy_generation: 0,
        route_idx: 0,
        method: "GET".into(),
        scheme: "http".into(),
        host: "example.test".into(),
        path: "/a/tagged".into(),
        query: String::new(),
        content_encoding: "identity".into(),
        vary: String::new(),
    });
    cache.insert_entry(
        key,
        site_a,
        0,
        10,
        Duration::from_secs(60),
        200,
        vec![],
        bytes::Bytes::from_static(b"tagged"),
        None,
        CacheNamespace::new(4),
        Arc::from(vec!["post:1".to_string()]),
        None,
        NamespaceMetrics::NONE,
    );
    assert_eq!(cache.snapshot().entries, 2);
    let tag = port.purge(CachePurgeOp::Tag {
        site_id: site_a,
        tag: "post:1".into(),
    });
    assert!(tag.ok, "tag purge must be supported");
    assert_eq!(tag.purged_entries, 1);
    assert_eq!(cache.snapshot().entries, 1);
}

#[tokio::test]
#[allow(clippy::await_holding_lock)]
async fn purge_idempotent_and_invalid_path() {
    let _gate = WC3_PURGE_SUITE_GATE
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    reset_metrics_for_tests();
    let (shared, site_a, _) = fpc_state(3, "idem-a", "idem-b").await;
    let port = CoreCachePurgePort {
        shared: SharedServerState::clone(&shared),
    };
    let first = port.purge(CachePurgeOp::Site { site_id: site_a });
    assert!(first.ok);
    assert_eq!(first.purged_entries, 0);
    let second = port.purge(CachePurgeOp::Site { site_id: site_a });
    assert!(second.ok);

    let bad = port.purge(CachePurgeOp::Url {
        site_id: site_a,
        scheme: "http".into(),
        host: "example.test".into(),
        path: "/a/../secret".into(),
        query: String::new(),
    });
    assert!(!bad.ok);
    assert_eq!(bad.error, Some("invalid_key"));
}

#[tokio::test]
#[allow(clippy::await_holding_lock)]
async fn purge_url_zero_entries_is_not_found() {
    let _gate = WC3_PURGE_SUITE_GATE
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    reset_metrics_for_tests();
    let (shared, site_a, _) = fpc_state(3, "nf-a", "nf-b").await;
    let state = reload::read_state(&shared);
    let cache = state.fpc_cache.as_ref().unwrap();
    let be = state.snapshot.route_backend_id(0).unwrap().index();
    insert(cache, site_a, 0, be, 3, "example.test", "/a/x", b"ax");

    let port = CoreCachePurgePort {
        shared: SharedServerState::clone(&shared),
    };
    // Wrong host → key absent → idempotent success with zero entries (current
    // contract); it must not be reported as a failure.
    let miss = port.purge(CachePurgeOp::Url {
        site_id: site_a,
        scheme: "http".into(),
        host: "other.test".into(),
        path: "/a/x".into(),
        query: String::new(),
    });
    assert!(miss.ok, "absent key must be an idempotent success");
    assert!(miss.not_found);
    assert_eq!(miss.error, None);
    assert_eq!(miss.purged_entries, 0);
    assert_eq!(cache.snapshot().entries, 1);
}
