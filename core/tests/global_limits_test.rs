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
//! FIX-11 — process-wide connection/stream admission limits.
//!
//! This is a dedicated test binary: the counters are process-wide, and the
//! accept-loop tests in the `exyonq-core` lib suite open unbounded connections
//! concurrently, so budgeting tests must not share their process.

use exyonq_core::server::global_limits::{
    active_connections, active_streams, append_global_limits_prometheus, try_acquire_connection,
    try_acquire_stream,
};

/// The counters are process-wide gauges; serialize the tests that budget them.
static TEST_GATE: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn gate() -> std::sync::MutexGuard<'static, ()> {
    TEST_GATE
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

#[test]
fn connection_limit_refuses_and_releases() {
    let _gate = gate();
    let first = try_acquire_connection(Some(1)).expect("first connection admitted");
    assert!(try_acquire_connection(Some(1)).is_none(), "second refused");
    drop(first);
    assert_eq!(active_connections(), 0);
    let again = try_acquire_connection(Some(1)).expect("slot released on drop");
    drop(again);
    assert_eq!(active_connections(), 0);
}

#[test]
fn stream_limit_is_independent_from_connections() {
    let _gate = gate();
    let first = try_acquire_stream(Some(2)).expect("first stream");
    let second = try_acquire_stream(Some(2)).expect("second stream");
    assert!(try_acquire_stream(Some(2)).is_none(), "third refused");
    drop(second);
    let third = try_acquire_stream(Some(2)).expect("release admits again");
    drop(third);
    drop(first);
    assert_eq!(active_streams(), 0);
    // The stream budget never consumes a connection permit.
    assert_eq!(active_connections(), 0);
}

#[test]
fn unlimited_budget_still_tracks_concurrency() {
    let _gate = gate();
    let permit = try_acquire_connection(None).expect("unbounded admits");
    assert_eq!(active_connections(), 1);
    drop(permit);
    assert_eq!(active_connections(), 0);
}

#[test]
fn metrics_expose_gauges_and_rejection_counters() {
    let _gate = gate();
    let _permit = try_acquire_connection(Some(1)).expect("permit");
    assert!(try_acquire_connection(Some(1)).is_none());
    let _stream = try_acquire_stream(Some(1)).expect("stream permit");
    assert!(try_acquire_stream(Some(1)).is_none());
    let mut out = String::new();
    append_global_limits_prometheus(&mut out);
    assert!(out.contains("exyonq_global_connections_active 1"), "{out}");
    assert!(out.contains("exyonq_global_streams_active 1"), "{out}");
    let value = |name: &str| -> Option<u64> {
        out.lines()
            .find_map(|line| line.strip_prefix(&format!("{name} ")))
            .and_then(|raw| raw.trim().parse().ok())
    };
    assert!(
        value("exyonq_global_connection_rejections_total").is_some_and(|v| v >= 1),
        "{out}"
    );
    assert!(
        value("exyonq_global_stream_rejections_total").is_some_and(|v| v >= 1),
        "{out}"
    );
}
