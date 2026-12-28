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
//! FIX-11 — process-wide admission limits for TCP connections and HTTP streams.
//!
//! Two independent budgets, both shared by every accept worker in the process:
//!
//! * **connections** (`[tuning].max_connections`) — one permit per accepted TCP
//!   transport, held until the transport task ends. A refused accept is closed
//!   before TLS; on a cleartext listener it receives a minimal `503`.
//! * **streams** (`[tuning].max_concurrent_streams`) — one permit per in-flight
//!   HTTP request. HTTP/2 multiplexing means many streams ride one connection,
//!   so this budget is separate from the connection budget. The permit is held
//!   by the response body and released when the body is fully sent, errors, or
//!   the client cancels.
//!
//! Permits are RAII: every success, error and cancellation path drops the guard
//! exactly once. Refusals are observable on `/metrics`
//! (`exyonq_global_*_rejections_total`) and in the server log.

use bytes::Bytes;
use http_body::Body;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::task::{Context, Poll};

static ACTIVE_CONNECTIONS: AtomicUsize = AtomicUsize::new(0);
static ACTIVE_STREAMS: AtomicUsize = AtomicUsize::new(0);
static CONNECTION_REJECTIONS: AtomicU64 = AtomicU64::new(0);
static STREAM_REJECTIONS: AtomicU64 = AtomicU64::new(0);

/// RAII permit for one accepted TCP connection.
pub struct ConnectionPermit {
    _private: (),
}

impl Drop for ConnectionPermit {
    fn drop(&mut self) {
        ACTIVE_CONNECTIONS.fetch_sub(1, Ordering::AcqRel);
    }
}

/// RAII permit for one in-flight HTTP request/stream.
pub struct StreamPermit {
    _private: (),
}

impl Drop for StreamPermit {
    fn drop(&mut self) {
        ACTIVE_STREAMS.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Try to reserve one connection slot. `None` limit means unbounded (the active
/// gauge is still maintained so `/metrics` reflects real concurrency).
pub fn try_acquire_connection(limit: Option<usize>) -> Option<ConnectionPermit> {
    if reserve(&ACTIVE_CONNECTIONS, limit) {
        Some(ConnectionPermit { _private: () })
    } else {
        CONNECTION_REJECTIONS.fetch_add(1, Ordering::Relaxed);
        None
    }
}

/// Try to reserve one stream slot. `None` limit means unbounded.
pub fn try_acquire_stream(limit: Option<usize>) -> Option<StreamPermit> {
    if reserve(&ACTIVE_STREAMS, limit) {
        Some(StreamPermit { _private: () })
    } else {
        STREAM_REJECTIONS.fetch_add(1, Ordering::Relaxed);
        None
    }
}

/// CAS reservation: never overshoots the limit, even under concurrent workers.
fn reserve(counter: &AtomicUsize, limit: Option<usize>) -> bool {
    let Some(limit) = limit else {
        counter.fetch_add(1, Ordering::AcqRel);
        return true;
    };
    let mut current = counter.load(Ordering::Acquire);
    loop {
        if current >= limit {
            return false;
        }
        match counter.compare_exchange_weak(
            current,
            current + 1,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => return true,
            Err(actual) => current = actual,
        }
    }
}

pub fn active_connections() -> usize {
    ACTIVE_CONNECTIONS.load(Ordering::Relaxed)
}

pub fn active_streams() -> usize {
    ACTIVE_STREAMS.load(Ordering::Relaxed)
}

pub fn connection_rejections_total() -> u64 {
    CONNECTION_REJECTIONS.load(Ordering::Relaxed)
}

pub fn stream_rejections_total() -> u64 {
    STREAM_REJECTIONS.load(Ordering::Relaxed)
}

/// `/metrics` appender (registered by the composition root).
pub fn append_global_limits_prometheus(out: &mut String) {
    out.push_str("# HELP exyonq_global_connections_active Accepted TCP connections currently open across all workers.\n");
    out.push_str("# TYPE exyonq_global_connections_active gauge\n");
    out.push_str(&format!(
        "exyonq_global_connections_active {}\n",
        active_connections()
    ));
    out.push_str("# HELP exyonq_global_streams_active In-flight HTTP requests/streams currently being served.\n");
    out.push_str("# TYPE exyonq_global_streams_active gauge\n");
    out.push_str(&format!(
        "exyonq_global_streams_active {}\n",
        active_streams()
    ));
    out.push_str("# HELP exyonq_global_connection_rejections_total Accepts refused by tuning.max_connections.\n");
    out.push_str("# TYPE exyonq_global_connection_rejections_total counter\n");
    out.push_str(&format!(
        "exyonq_global_connection_rejections_total {}\n",
        connection_rejections_total()
    ));
    out.push_str("# HELP exyonq_global_stream_rejections_total Requests answered 503 by tuning.max_concurrent_streams.\n");
    out.push_str("# TYPE exyonq_global_stream_rejections_total counter\n");
    out.push_str(&format!(
        "exyonq_global_stream_rejections_total {}\n",
        stream_rejections_total()
    ));
}

/// Response body that owns a [`StreamPermit`] until the body is dropped.
pub struct PermitBody<B> {
    inner: B,
    _permit: StreamPermit,
}

impl<B> Body for PermitBody<B>
where
    B: Body<Data = Bytes> + Unpin,
    B::Error: Into<exyonq_module_api::BoxError>,
{
    type Data = Bytes;
    type Error = exyonq_module_api::BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
        Pin::new(&mut self.inner)
            .poll_frame(cx)
            .map(|frame| frame.map(|result| result.map_err(Into::into)))
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> http_body::SizeHint {
        self.inner.size_hint()
    }
}

/// Wrap a response body so the stream permit lives exactly as long as the body.
pub fn wrap_stream_body<B>(body: B, permit: StreamPermit) -> PermitBody<B>
where
    B: Body<Data = Bytes> + Unpin,
    B::Error: Into<exyonq_module_api::BoxError>,
{
    PermitBody {
        inner: body,
        _permit: permit,
    }
}
