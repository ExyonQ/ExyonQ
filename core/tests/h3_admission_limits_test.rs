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
//! FIX-04/FIX-11 HTTP/3 connection and stream admission regressions.
//!
//! Dedicated test binary: the FIX-11 counters are process-wide and these tests
//! budget them, so they serialize on a local gate instead of sharing a process
//! with the unbounded accept-loop tests in the core library suite.
//!
//! The WAF engine below is a deterministic test double: this test binary cannot
//! use the real WAF compiler crate, so the assertion covers the core connection
//! admission hook (WAF call, GeoIP context, rejection and permit cleanup), not
//! WAF rule compilation semantics. It is unit/contract evidence only.

use bytes::Bytes;
use exyonq_core::http3_runtime_registry::{CoreHttp3Dispatcher, CoreHttp3Lifecycle};
use exyonq_core::lifecycle::LifecycleState;
use exyonq_core::reload::wrap_state;
use exyonq_core::server::global_limits::{active_connections, active_streams, try_acquire_stream};
use exyonq_core::server::state::ServerState;
use exyonq_core::{install_waf_runtime_binding, WafRuntimeBinding};
use exyonq_module_api::http3_runtime::{Http3ConnectionLifecycle, Http3DispatchService};
use exyonq_waf_api::{
    BodyInspectionState, WafAction, WafDecision, WafEngine, WafPhase, WafRequest,
};
use http::{Request, StatusCode};
use std::net::IpAddr;
use std::sync::Arc;

/// The counters are process-wide; serialize the tests that budget them.
static TEST_GATE: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

async fn gate() -> tokio::sync::MutexGuard<'static, ()> {
    TEST_GATE.lock().await
}

const MINIMAL: &str = r#"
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
target = "http://127.0.0.1:9000"
"#;

fn config(extra: &str) -> exyonq_core::AppConfig {
    format!("{MINIMAL}\n{extra}\n")
        .parse::<exyonq_core::AppConfig>()
        .expect("valid config")
}

/// Blocks connection-phase WAF decisions for exactly one peer address.
struct BlockPeerConnectionWaf {
    blocked: IpAddr,
}

impl WafEngine for BlockPeerConnectionWaf {
    fn inspect(&self, phase: WafPhase, req: &WafRequest<'_>) -> WafDecision {
        if phase == WafPhase::Connection && req.client_ip == self.blocked {
            WafDecision {
                action: WafAction::Block,
                violations: Vec::new(),
                inspection_truncated: false,
                retry_after_secs: None,
            }
        } else {
            WafDecision::allow()
        }
    }

    fn inspect_body_chunk(
        &self,
        _req: &WafRequest<'_>,
        _chunk: &[u8],
        _end_of_stream: bool,
        _state: &mut BodyInspectionState,
    ) -> WafDecision {
        WafDecision::allow()
    }

    fn inspects_connection(&self) -> bool {
        true
    }
}

async fn state_with_binding(
    extra: &str,
    binding: WafRuntimeBinding,
) -> exyonq_core::reload::SharedServerState {
    install_waf_runtime_binding(binding);
    let proxy = exyonq_mod_proxy::build_incoming_client();
    let state = ServerState::new(config(extra), proxy)
        .await
        .expect("server state");
    wrap_state(state)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h3_connection_phase_waf_drop_rejects_without_leaking() {
    let _gate = gate().await;
    let blocked: IpAddr = "203.0.113.7".parse().expect("blocked ip");
    let shared = state_with_binding(
        "",
        WafRuntimeBinding {
            engine: Arc::new(BlockPeerConnectionWaf { blocked }),
            abuse: None,
            enforce: true,
            wire_inspection_active: true,
        },
    )
    .await;
    let ops = LifecycleState::new();
    let lifecycle = CoreHttp3Lifecycle::with_shared(Arc::clone(&ops), shared);
    let baseline_connections = active_connections();

    // FIX-04: the connection-phase block must reject at the post-QUIC-accept
    // lifecycle hook, before any stream dispatch, without a lifecycle token or
    // global connection permit.
    assert!(
        lifecycle
            .try_enter_connection_for(&blocked.to_string())
            .is_err(),
        "connection-phase WAF block must drop the H3 connection"
    );
    assert_eq!(ops.active_connections(), 0);
    assert_eq!(active_connections(), baseline_connections);

    // A non-blocked peer is still admitted and releases on drop.
    let lease = lifecycle
        .try_enter_connection_for("198.51.100.1")
        .expect("allowed peer admitted");
    assert_eq!(ops.active_connections(), 1);
    assert_eq!(active_connections(), baseline_connections + 1);
    drop(lease);
    assert_eq!(ops.active_connections(), 0);
    assert_eq!(active_connections(), baseline_connections);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h3_global_connection_limit_is_enforced_by_lease() {
    let _gate = gate().await;
    let shared = state_with_binding(
        "[tuning]\nmax_connections = 1\n",
        WafRuntimeBinding::default(),
    )
    .await;
    let ops = LifecycleState::new();
    let lifecycle = CoreHttp3Lifecycle::with_shared(Arc::clone(&ops), shared);
    let baseline_connections = active_connections();

    let lease = lifecycle
        .try_enter_connection_for("127.0.0.1")
        .expect("first H3 connection admitted");
    assert_eq!(ops.active_connections(), 1);
    assert_eq!(active_connections(), baseline_connections + 1);

    // FIX-11: the permit is held for the QUIC connection lifetime, so the
    // second connection is refused and leaves no lifecycle token or permit.
    assert!(
        lifecycle.try_enter_connection_for("127.0.0.1").is_err(),
        "second H3 connection must be refused by max_connections"
    );
    assert_eq!(ops.active_connections(), 1);
    assert_eq!(active_connections(), baseline_connections + 1);

    drop(lease);
    assert_eq!(ops.active_connections(), 0);
    assert_eq!(active_connections(), baseline_connections);
    let again = lifecycle
        .try_enter_connection_for("127.0.0.1")
        .expect("connection slot released on drop");
    drop(again);
    assert_eq!(ops.active_connections(), 0);
    assert_eq!(active_connections(), baseline_connections);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h3_stream_limit_answers_overload_and_releases_permit() {
    let _gate = gate().await;
    let shared = state_with_binding(
        "[tuning]\nmax_concurrent_streams = 1\n",
        WafRuntimeBinding::default(),
    )
    .await;
    let ops = LifecycleState::new();
    let proxy = exyonq_mod_proxy::build_incoming_client();
    let dispatcher = CoreHttp3Dispatcher::new(shared, proxy, Arc::clone(&ops), None);
    let baseline_streams = active_streams();

    // Occupy the single process-wide stream slot.
    let held = try_acquire_stream(Some(1)).expect("hold the only stream slot");
    assert_eq!(active_streams(), baseline_streams + 1);

    let refused = dispatcher
        .dispatch(
            Request::get("/health").body(Bytes::new()).expect("request"),
            "127.0.0.1",
        )
        .await
        .expect("overload dispatch");
    assert_eq!(refused.status, StatusCode::SERVICE_UNAVAILABLE.as_u16());
    assert_eq!(
        refused
            .headers
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case("retry-after"))
            .map(|(_, value)| value.as_str()),
        Some("1"),
        "same Retry-After as the H1/H2 overload response"
    );
    assert_eq!(refused.body.as_ref(), b"overloaded");
    assert_eq!(
        active_streams(),
        baseline_streams + 1,
        "a refused H3 stream must not acquire or leak a permit"
    );

    drop(held);
    assert_eq!(active_streams(), baseline_streams);
    let admitted = dispatcher
        .dispatch(
            Request::get("/health").body(Bytes::new()).expect("request"),
            "127.0.0.1",
        )
        .await
        .expect("admitted dispatch");
    assert_eq!(admitted.status, StatusCode::OK.as_u16());
    assert_eq!(admitted.body.as_ref(), b"ok");
    assert_eq!(
        active_streams(),
        baseline_streams,
        "stream permit must be released after handler/materialization"
    );
}
