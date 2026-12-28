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
//! FIX-11 regression: cache GET load (`forward_get_streaming_for_cache` via
//! `load_get_for_cache_by_cluster`) must apply the configured upstream retry
//! policy like `dispatch` and the wire GET path.
//!
//! Real TCP upstream servers (Hyper client against tokio TcpListener) exercise
//! status failover, timeout failover, connect failover, bounded budget
//! exhaustion and final-response-only Location rewriting.

use exyonq_mod_proxy::wire_conn::pin_runtime;
use exyonq_mod_proxy::{load_get_for_cache_by_cluster, ProxyCacheLoad, ProxyRuntime};
use exyonq_module_api::proxy_dispatch::{
    ProxyCompiledEndpoint, ProxyCompiledSlot, ProxyRetryPolicy, ProxySelectionPolicy,
};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// `pin_runtime` is process-global — serialize each pinned-runtime window.
async fn runtime_lock() -> tokio::sync::MutexGuard<'static, ()> {
    static LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    LOCK.lock().await
}

struct Backend {
    port: u16,
    hits: Arc<AtomicU64>,
}

impl Backend {
    fn hits(&self) -> u64 {
        self.hits.load(Ordering::Relaxed)
    }
}

/// Real HTTP/1.1 TCP backend that counts every accepted GET.
async fn backend(
    status: u16,
    body: &'static str,
    delay: Duration,
    location_path: Option<&'static str>,
) -> Backend {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().unwrap().port();
    let hits = Arc::new(AtomicU64::new(0));
    let counter = Arc::clone(&hits);
    let location = location_path.map(|path| format!("http://127.0.0.1:{port}{path}"));
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            let hits = Arc::clone(&counter);
            let location = location.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                if stream.read(&mut buf).await.unwrap_or(0) == 0 {
                    return;
                }
                hits.fetch_add(1, Ordering::Relaxed);
                if !delay.is_zero() {
                    tokio::time::sleep(delay).await;
                }
                let body = body.as_bytes();
                let mut head = format!(
                    "HTTP/1.1 {status} Test\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nCache-Control: public, max-age=60\r\n",
                    body.len()
                );
                if let Some(location) = &location {
                    head.push_str(&format!("Location: {location}\r\n"));
                }
                head.push_str("\r\n");
                let _ = stream.write_all(head.as_bytes()).await;
                let _ = stream.write_all(body).await;
            });
        }
    });
    Backend { port, hits }
}

fn retry_policy(attempt_timeout: Duration, budget: Duration) -> ProxyRetryPolicy {
    ProxyRetryPolicy {
        max_attempts: 3,
        retry_connect: true,
        retry_timeout: true,
        retry_status_502: true,
        retry_status_503: false,
        retry_status_504: true,
        backoff: Duration::from_millis(5),
        budget,
        attempt_timeout,
    }
}

#[allow(clippy::too_many_arguments)]
fn slot(
    a: u16,
    b: u16,
    timeout: Duration,
    retry: ProxyRetryPolicy,
    rewrites: Vec<(String, String)>,
) -> ProxyCompiledSlot {
    ProxyCompiledSlot {
        cluster_id: 0,
        upstream_name: "backend".into(),
        target: String::new(),
        timeout,
        max_connect_retries: 1,
        single_endpoint_executable: false,
        multi_endpoint_executable: true,
        endpoint_count: 2,
        failover_priority_bands: false,
        endpoints: Box::new([
            ProxyCompiledEndpoint {
                endpoint_id: "ea".into(),
                http_uri: format!("http://127.0.0.1:{a}"),
                weight: 25,
                priority: 0,
                admin_enabled: true,
                max_fails: 0,
                fail_timeout_ms: 10_000,
                slow_start_ms: 0,
            },
            ProxyCompiledEndpoint {
                endpoint_id: "eb".into(),
                http_uri: format!("http://127.0.0.1:{b}"),
                weight: 1,
                priority: 0,
                admin_enabled: true,
                max_fails: 0,
                fail_timeout_ms: 10_000,
                slow_start_ms: 0,
            },
        ]),
        health_check: Default::default(),
        selection_policy: ProxySelectionPolicy::WeightedRoundRobin,
        sticky_cookie: None,
        sticky_header: None,
        dns_refresh_ms: 0,
        location_rewrites: rewrites,
        retry,
    }
}

fn bind(slot: ProxyCompiledSlot) -> Arc<ProxyRuntime> {
    let rt = Arc::new(ProxyRuntime::new());
    pin_runtime(Arc::clone(&rt));
    rt.bind_compiled_slots(1, &[slot]);
    rt
}

fn load_status(load: &ProxyCacheLoad) -> u16 {
    match load {
        ProxyCacheLoad::Materialized { status, .. } => status.as_u16(),
        ProxyCacheLoad::Passthrough { response, .. } => response.status().as_u16(),
    }
}

#[tokio::test]
async fn cache_get_retries_502_on_next_endpoint() {
    let _serial = runtime_lock().await;
    let bad = backend(502, "bad", Duration::ZERO, None).await;
    let healthy = backend(200, "healthy", Duration::ZERO, None).await;
    bind(slot(
        bad.port,
        healthy.port,
        Duration::from_millis(400),
        retry_policy(Duration::from_millis(200), Duration::from_secs(1)),
        Vec::new(),
    ));
    let started = Instant::now();
    let (load, route_cookie) = load_get_for_cache_by_cluster(0, "/failover", None, 4096, &[]).await;
    assert!(route_cookie.is_none());
    match load {
        ProxyCacheLoad::Materialized { status, body, .. } => {
            assert_eq!(status.as_u16(), 200);
            assert_eq!(&body[..], b"healthy");
        }
        ProxyCacheLoad::Passthrough { .. } => panic!("expected materialized healthy response"),
    }
    assert_eq!(
        bad.hits(),
        1,
        "preferred 502 endpoint must be attempted first"
    );
    assert_eq!(
        healthy.hits(),
        1,
        "retried GET must reach the healthy endpoint"
    );
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "status failover must not wait for the upstream timeout"
    );
}

#[tokio::test]
async fn cache_get_retries_connect_failure_on_next_endpoint() {
    let _serial = runtime_lock().await;
    // A bound-then-closed port refuses connections deterministically.
    let refused = {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        listener.local_addr().unwrap().port()
    };
    let healthy = backend(200, "healthy", Duration::ZERO, None).await;
    bind(slot(
        refused,
        healthy.port,
        Duration::from_millis(400),
        retry_policy(Duration::from_millis(200), Duration::from_secs(1)),
        Vec::new(),
    ));
    let (load, _) = load_get_for_cache_by_cluster(0, "/connect", None, 4096, &[]).await;
    assert_eq!(load_status(&load), 200);
    assert_eq!(healthy.hits(), 1);
}

#[tokio::test]
async fn cache_get_retries_timeout_within_budget() {
    let _serial = runtime_lock().await;
    let slow = backend(200, "slow", Duration::from_secs(5), None).await;
    let fast = backend(200, "fast", Duration::ZERO, None).await;
    // Upstream wall timeout is 2s, but a single attempt must be cut at
    // attempt_timeout (100ms) so the retry still fits the 1s budget.
    bind(slot(
        slow.port,
        fast.port,
        Duration::from_millis(2000),
        retry_policy(Duration::from_millis(100), Duration::from_millis(1000)),
        Vec::new(),
    ));
    let started = Instant::now();
    let (load, _) = load_get_for_cache_by_cluster(0, "/timeout", None, 4096, &[]).await;
    let elapsed = started.elapsed();
    match load {
        ProxyCacheLoad::Materialized { status, body, .. } => {
            assert_eq!(status.as_u16(), 200);
            assert_eq!(&body[..], b"fast");
        }
        ProxyCacheLoad::Passthrough { .. } => panic!("expected materialized retried response"),
    }
    assert!(slow.hits() >= 1, "slow endpoint must be attempted first");
    assert_eq!(fast.hits(), 1, "retried GET must reach the fast endpoint");
    assert!(
        elapsed < Duration::from_millis(1500),
        "attempt_timeout/budget must cut the slow upstream, elapsed={elapsed:?}"
    );
}

#[tokio::test]
async fn cache_get_retry_budget_is_bounded_and_returns_504() {
    let _serial = runtime_lock().await;
    let slow_a = backend(200, "slow-a", Duration::from_secs(5), None).await;
    let slow_b = backend(200, "slow-b", Duration::from_secs(5), None).await;
    bind(slot(
        slow_a.port,
        slow_b.port,
        Duration::from_millis(2000),
        retry_policy(Duration::from_millis(120), Duration::from_millis(300)),
        Vec::new(),
    ));
    let started = Instant::now();
    let (load, _) = load_get_for_cache_by_cluster(0, "/exhaust", None, 4096, &[]).await;
    let elapsed = started.elapsed();
    assert_eq!(load_status(&load), 504);
    let attempts = slow_a.hits() + slow_b.hits();
    assert!(
        (2..=3).contains(&attempts),
        "bounded by max_attempts with at least one retry, attempts={attempts}"
    );
    assert!(
        elapsed < Duration::from_millis(1500),
        "retry wall budget must bound total time, elapsed={elapsed:?}"
    );
}

#[tokio::test]
async fn cache_get_rewrites_location_on_final_response_only() {
    let _serial = runtime_lock().await;
    let redirect = backend(302, "", Duration::ZERO, Some("/old/target")).await;
    let unused = backend(200, "unused", Duration::ZERO, None).await;
    let rules = vec![(
        format!("http://127.0.0.1:{}/old/", redirect.port),
        "/public/".to_string(),
    )];
    bind(slot(
        redirect.port,
        unused.port,
        Duration::from_millis(400),
        retry_policy(Duration::from_millis(200), Duration::from_secs(1)),
        rules,
    ));
    let (load, _) = load_get_for_cache_by_cluster(0, "/redirect", None, 4096, &[]).await;
    match load {
        ProxyCacheLoad::Materialized {
            status, headers, ..
        } => {
            assert_eq!(status.as_u16(), 302);
            let location = headers
                .iter()
                .find(|(name, _)| name.eq_ignore_ascii_case("location"))
                .map(|(_, value)| value.as_str());
            assert_eq!(location, Some("/public/target"));
        }
        ProxyCacheLoad::Passthrough { .. } => panic!("expected materialized redirect"),
    }
    assert_eq!(redirect.hits(), 1);
    assert_eq!(unused.hits(), 0, "302 is not a retryable status");
}
