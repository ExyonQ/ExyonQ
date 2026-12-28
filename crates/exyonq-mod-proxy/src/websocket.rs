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
//! WebSocket reverse proxy (HTTP/1.1 Upgrade tunnel).

use crate::hyper_client::{get_empty_body_client, ProxyClient};
use crate::hyper_forward::{bad_gateway, bad_request, gateway_timeout, ProxyHyperMetrics};
use crate::upstream_target::UpstreamTarget;
use crate::{merge_cookie_header_map, request_headers_safe_for_proxy};
use http_body_util::{combinators::BoxBody, BodyExt, Empty};
use hyper::body::Incoming;
use hyper::header::{
    HeaderValue, CONNECTION, HOST, SEC_WEBSOCKET_ACCEPT, SEC_WEBSOCKET_EXTENSIONS,
    SEC_WEBSOCKET_KEY, SEC_WEBSOCKET_PROTOCOL, SEC_WEBSOCKET_VERSION, UPGRADE,
};
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use std::sync::atomic::Ordering;
use std::sync::atomic::{AtomicUsize, Ordering as AtomicOrdering};
use std::sync::{Arc, LazyLock};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tracing::warn;

const WS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);
const WS_GUID: &[u8] = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
/// Close frame: opcode 0x8, length 2, status 1000 (normal closure).
const WS_CLOSE_NORMAL: &[u8] = &[0x88, 0x02, 0x03, 0xe8];

#[derive(Default)]
struct TunnelCounter {
    active: AtomicUsize,
}

static WS_TUNNELS: LazyLock<Arc<TunnelCounter>> =
    LazyLock::new(|| Arc::new(TunnelCounter::default()));

struct TunnelPermit {
    counter: Arc<TunnelCounter>,
}

impl Drop for TunnelPermit {
    fn drop(&mut self) {
        self.counter.active.fetch_sub(1, AtomicOrdering::AcqRel);
    }
}

fn reserve_tunnel(counter: &Arc<TunnelCounter>, max_tunnels: usize) -> Option<TunnelPermit> {
    let mut current = counter.active.load(AtomicOrdering::Acquire);
    loop {
        if current >= max_tunnels {
            return None;
        }
        match counter.active.compare_exchange_weak(
            current,
            current + 1,
            AtomicOrdering::AcqRel,
            AtomicOrdering::Acquire,
        ) {
            Ok(_) => {
                return Some(TunnelPermit {
                    counter: Arc::clone(counter),
                })
            }
            Err(next) => current = next,
        }
    }
}

fn sec_websocket_accept(key: &str) -> String {
    use base64::Engine;
    use sha1::{Digest, Sha1};
    let mut hasher = Sha1::new();
    hasher.update(key.as_bytes());
    hasher.update(WS_GUID);
    base64::engine::general_purpose::STANDARD.encode(hasher.finalize())
}

fn connection_has_token(headers: &hyper::HeaderMap, token: &str) -> bool {
    headers.get_all(CONNECTION).iter().any(|value| {
        value
            .to_str()
            .ok()
            .map(|s| {
                s.split(',')
                    .map(str::trim)
                    .any(|t| t.eq_ignore_ascii_case(token))
            })
            .unwrap_or(false)
    })
}

pub fn is_websocket_upgrade(headers: &hyper::HeaderMap) -> bool {
    let upgrade = headers
        .get(UPGRADE)
        .and_then(|value| value.to_str().ok())
        .unwrap_or("");
    connection_has_token(headers, "upgrade") && upgrade.eq_ignore_ascii_case("websocket")
}

/// Headers forwarded to the upstream during the WS handshake. Strips
/// hop-by-hop + the client-controlled forwarding chain (NG-11: the effective
/// XFF is re-injected by the caller — the same contract as runtime.rs).
fn ws_forward_headers(req_headers: &hyper::HeaderMap) -> hyper::HeaderMap {
    let mut out = req_headers.clone();
    crate::headers::strip_hop_by_hop_headers(&mut out);
    // The upstream Host is appended once by `forward_websocket` from the
    // selected target. Keeping the client Host here would append a second
    // value (Hyper's Builder::header appends) and break strict origins such as
    // Home Assistant with HTTP 400 duplicate Host.
    out.remove(HOST);
    for name in [
        "x-forwarded-for",
        "x-forwarded-proto",
        "x-forwarded-host",
        "forwarded",
        exyonq_module_api::CLIENT_IP_HEADER,
    ] {
        out.remove(name);
    }
    out.insert(UPGRADE, HeaderValue::from_static("websocket"));
    out.insert(CONNECTION, HeaderValue::from_static("Upgrade"));
    if let Some(key) = req_headers.get(SEC_WEBSOCKET_KEY) {
        out.insert(SEC_WEBSOCKET_KEY, key.clone());
    }
    if let Some(ver) = req_headers.get(SEC_WEBSOCKET_VERSION) {
        out.insert(SEC_WEBSOCKET_VERSION, ver.clone());
    }
    out
}

pub async fn forward_websocket(
    _client: &ProxyClient,
    upstream: &UpstreamTarget,
    req: Request<Incoming>,
    x_forwarded_for: Option<&HeaderValue>,
    metrics: &ProxyHyperMetrics,
) -> Response<BoxBody<bytes::Bytes, hyper::Error>> {
    forward_websocket_with_limits(
        _client,
        upstream,
        req,
        x_forwarded_for,
        metrics,
        exyonq_module_api::proxy_dispatch::WebSocketLimits::default(),
    )
    .await
}

pub async fn forward_websocket_with_limits(
    _client: &ProxyClient,
    upstream: &UpstreamTarget,
    mut req: Request<Incoming>,
    x_forwarded_for: Option<&HeaderValue>,
    metrics: &ProxyHyperMetrics,
    limits: exyonq_module_api::proxy_dispatch::WebSocketLimits,
) -> Response<BoxBody<bytes::Bytes, hyper::Error>> {
    if !request_headers_safe_for_proxy(req.headers()) {
        return bad_request("ambiguous request headers");
    }

    // Hyper requires registering the client upgrade before returning 101 from the service.
    let on_client_upgrade = hyper::upgrade::on(&mut req);

    let path_and_query = req
        .uri()
        .path_and_query()
        .map(|pq| pq.as_str())
        .unwrap_or("/")
        .to_string();

    let Some(client_key) = req
        .headers()
        .get(SEC_WEBSOCKET_KEY)
        .and_then(|value| value.to_str().ok())
        .map(str::to_string)
    else {
        return bad_gateway();
    };

    // F-05: refuse before contacting the upstream when the tunnel budget is
    // exhausted. The permit moves into the tunnel task and is released when
    // the task ends.
    let Some(tunnel_permit) = reserve_tunnel(&WS_TUNNELS, limits.max_tunnels) else {
        metrics.responses_503.fetch_add(1, Ordering::Relaxed);
        return crate::hyper_forward::service_unavailable();
    };

    let mut upstream_builder = Request::builder()
        .method(req.method())
        .uri(upstream.uri_for(&path_and_query));
    // EXY-11: fold repeated `Cookie` lines before forwarding (RFC 6265 §5.4).
    let mut client_headers = req.headers().clone();
    merge_cookie_header_map(&mut client_headers);
    let forward_headers = ws_forward_headers(&client_headers);
    for (name, value) in forward_headers.iter() {
        upstream_builder = upstream_builder.header(name, value);
    }
    if let Some(value) = x_forwarded_for {
        upstream_builder = upstream_builder.header("x-forwarded-for", value);
    }
    if let Some(host) = &upstream.host {
        upstream_builder = upstream_builder.header(HOST, host);
    }

    let upstream_request = get_empty_body_client().request(
        upstream_builder
            .body(Empty::<bytes::Bytes>::new())
            .expect("websocket upstream request"),
    );
    let upstream_response = match tokio::time::timeout(WS_HANDSHAKE_TIMEOUT, upstream_request).await
    {
        Ok(Ok(response)) => {
            // NG-08: upstream answered the handshake — passive success.
            upstream.passive.record(true);
            response
        }
        Ok(Err(err)) => {
            warn!(%err, "websocket upstream error");
            upstream.passive.record(false);
            metrics.responses_502.fetch_add(1, Ordering::Relaxed);
            return bad_gateway();
        }
        Err(_) => {
            warn!("websocket handshake timeout");
            upstream.passive.record(false);
            metrics.responses_504.fetch_add(1, Ordering::Relaxed);
            return gateway_timeout();
        }
    };

    if upstream_response.status() != StatusCode::SWITCHING_PROTOCOLS {
        let (mut parts, body) = upstream_response.into_parts();
        crate::headers::strip_hop_by_hop_headers(&mut parts.headers);
        return Response::from_parts(parts, body.boxed());
    }

    // Cap031: refuse tunnel unless upstream 101 looks like a WebSocket upgrade.
    if !upstream_websocket_101_ok(upstream_response.headers()) {
        warn!("websocket upstream 101 missing Upgrade/Connection websocket tokens");
        metrics.responses_502.fetch_add(1, Ordering::Relaxed);
        return bad_gateway();
    }

    let accept = sec_websocket_accept(&client_key);
    let upstream_accept = upstream_response
        .headers()
        .get(SEC_WEBSOCKET_ACCEPT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if upstream_accept != accept {
        warn!("websocket upstream Sec-WebSocket-Accept mismatch");
        metrics.responses_502.fetch_add(1, Ordering::Relaxed);
        return bad_gateway();
    }
    let Ok(accept_hv) = HeaderValue::from_str(&accept) else {
        metrics.responses_502.fetch_add(1, Ordering::Relaxed);
        return bad_gateway();
    };

    // The tunnel is transparent at frame level, so a negotiated extension
    // (for example permessage-deflate) remains end-to-end between the client
    // and the upstream. Copy the upstream's selection into the 101 we return;
    // dropping it would leave the client decoding compressed frames as plain
    // WebSocket payloads (HA 2026.11 is one concrete case).
    let upstream_extensions = upstream_response
        .headers()
        .get(SEC_WEBSOCKET_EXTENSIONS)
        .cloned();
    let upstream_protocol = upstream_response
        .headers()
        .get(SEC_WEBSOCKET_PROTOCOL)
        .cloned();

    let (upstream_parts, upstream_body) = upstream_response.into_parts();
    drop(upstream_body);
    let mut upstream_response = Response::from_parts(upstream_parts, Empty::<bytes::Bytes>::new());
    let on_upstream_upgrade = hyper::upgrade::on(&mut upstream_response);

    // Cap031 LA-001: Hyper fulfills OnUpgrade and ends the HTTP connection future while the
    // tunnel task still runs. Extend admission so active_connections covers the tunnel.
    let lifecycle_hold = exyonq_module_api::websocket_lifecycle::take_websocket_tunnel_hold();

    tokio::spawn(async move {
        let _lifecycle_hold = lifecycle_hold;
        let _tunnel_permit = tunnel_permit;
        let (client_res, upstream_res) = tokio::join!(on_client_upgrade, on_upstream_upgrade);
        match (client_res, upstream_res) {
            (Ok(client_io), Ok(upstream_io)) => {
                if let Err(err) = tunnel_with_idle(
                    TokioIo::new(client_io),
                    TokioIo::new(upstream_io),
                    limits.idle_timeout,
                )
                .await
                {
                    warn!(%err, "websocket tunnel closed");
                }
            }
            (client_res, upstream_res) => {
                warn!(
                    client_ok = client_res.is_ok(),
                    upstream_ok = upstream_res.is_ok(),
                    "websocket upgrade failed"
                );
            }
        }
    });

    let mut res = Response::new(
        Empty::<bytes::Bytes>::new()
            .map_err(|never| match never {})
            .boxed(),
    );
    *res.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
    res.headers_mut()
        .insert(UPGRADE, HeaderValue::from_static("websocket"));
    res.headers_mut()
        .insert(CONNECTION, HeaderValue::from_static("upgrade"));
    res.headers_mut().insert(SEC_WEBSOCKET_ACCEPT, accept_hv);
    if let Some(value) = upstream_extensions {
        res.headers_mut().insert(SEC_WEBSOCKET_EXTENSIONS, value);
    }
    if let Some(value) = upstream_protocol {
        res.headers_mut().insert(SEC_WEBSOCKET_PROTOCOL, value);
    }
    res
}

fn upstream_websocket_101_ok(headers: &hyper::HeaderMap) -> bool {
    let upgrade = headers
        .get(UPGRADE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    upgrade.eq_ignore_ascii_case("websocket") && connection_has_token(headers, "upgrade")
}

enum TunnelOutcome {
    Closed,
    Failed(std::io::Error),
    Idle,
}

/// Transparent frame relay with an inactivity deadline. On idle, both peers
/// receive a normal close (1000) and the sockets are shut down in order.
async fn tunnel_with_idle<C, U>(
    client: C,
    upstream: U,
    idle_timeout: Duration,
) -> std::io::Result<()>
where
    C: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    U: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut client_read, mut client_write) = tokio::io::split(client);
    let (mut upstream_read, mut upstream_write) = tokio::io::split(upstream);

    let outcome = {
        let client_to_upstream = tokio::io::copy(&mut client_read, &mut upstream_write);
        let upstream_to_client = tokio::io::copy(&mut upstream_read, &mut client_write);
        tokio::pin!(client_to_upstream);
        tokio::pin!(upstream_to_client);
        tokio::select! {
            result = tokio::time::timeout(idle_timeout, &mut client_to_upstream) => {
                match result {
                    Ok(Ok(_)) => TunnelOutcome::Closed,
                    Ok(Err(err)) => TunnelOutcome::Failed(err),
                    Err(_) => TunnelOutcome::Idle,
                }
            }
            result = tokio::time::timeout(idle_timeout, &mut upstream_to_client) => {
                match result {
                    Ok(Ok(_)) => TunnelOutcome::Closed,
                    Ok(Err(err)) => TunnelOutcome::Failed(err),
                    Err(_) => TunnelOutcome::Idle,
                }
            }
        }
    };

    match outcome {
        TunnelOutcome::Closed => Ok(()),
        TunnelOutcome::Failed(err) => Err(err),
        TunnelOutcome::Idle => {
            let _ = client_write.write_all(WS_CLOSE_NORMAL).await;
            let _ = upstream_write.write_all(WS_CLOSE_NORMAL).await;
            let _ = client_write.shutdown().await;
            let _ = upstream_write.shutdown().await;
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hyper_forward::ProxyHyperMetrics;
    use crate::upstream_target::UpstreamTarget;
    use crate::UpstreamDescriptor;
    use hyper::body::Incoming;
    use hyper::service::service_fn;
    use hyper_util::server::conn::auto::Builder;
    use std::convert::Infallible;
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    fn ws_accept(key: &str) -> String {
        sec_websocket_accept(key)
    }

    fn ws_frame_text(text: &str, mask: bool) -> Vec<u8> {
        let payload = text.as_bytes();
        let mut frame = Vec::new();
        frame.push(0x81);
        if payload.len() < 126 {
            frame.push(if mask {
                0x80 | payload.len() as u8
            } else {
                payload.len() as u8
            });
        } else {
            frame.push(if mask { 0x80 | 126 } else { 126 });
            frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        }
        if mask {
            let mask_key = [0x12, 0x34, 0x56, 0x78];
            frame.extend_from_slice(&mask_key);
            frame.extend(
                payload
                    .iter()
                    .enumerate()
                    .map(|(i, b)| b ^ mask_key[i % 4])
                    .collect::<Vec<_>>(),
            );
        } else {
            frame.extend_from_slice(payload);
        }
        frame
    }

    fn parse_ws_text(payload: &[u8]) -> Option<String> {
        if payload.len() < 2 {
            return None;
        }
        let masked = (payload[1] & 0x80) != 0;
        let mut idx = 2usize;
        let mut length = (payload[1] & 0x7f) as usize;
        if length == 126 {
            if payload.len() < 4 {
                return None;
            }
            length = u16::from_be_bytes([payload[2], payload[3]]) as usize;
            idx = 4;
        }
        let mask = if masked {
            if payload.len() < idx + 4 {
                return None;
            }
            let m = &payload[idx..idx + 4];
            idx += 4;
            Some(m)
        } else {
            None
        };
        if payload.len() < idx + length {
            return None;
        }
        let data = &payload[idx..idx + length];
        let unmasked = if let Some(m) = mask {
            data.iter()
                .enumerate()
                .map(|(i, b)| b ^ m[i % 4])
                .collect::<Vec<_>>()
        } else {
            data.to_vec()
        };
        String::from_utf8(unmasked).ok()
    }

    async fn spawn_ws_echo_upstream(coalesce_frame: bool) -> u16 {
        spawn_ws_echo_upstream_with_headers(coalesce_frame, "").await
    }

    async fn spawn_ws_echo_upstream_with_headers(
        coalesce_frame: bool,
        extra_headers: &'static str,
    ) -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    continue;
                };
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 8192];
                    let n = match stream.read(&mut buf).await {
                        Ok(n) if n > 0 => n,
                        _ => return,
                    };
                    let text = String::from_utf8_lossy(&buf[..n]);
                    if !text.to_ascii_lowercase().contains("upgrade: websocket") {
                        return;
                    }
                    let key = text
                        .lines()
                        .find_map(|line| {
                            let (k, v) = line.split_once(':')?;
                            k.trim()
                                .eq_ignore_ascii_case("sec-websocket-key")
                                .then_some(v.trim().to_string())
                        })
                        .unwrap_or_default();
                    let accept = ws_accept(&key);
                    let resp = format!(
                        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n{extra_headers}\r\n"
                    );
                    if coalesce_frame {
                        let mut out = resp.into_bytes();
                        out.extend(ws_frame_text("ignored", false));
                        let _ = stream.write_all(&out).await;
                    } else {
                        let _ = stream.write_all(resp.as_bytes()).await;
                    }
                    loop {
                        let n = match stream.read(&mut buf).await {
                            Ok(0) => break,
                            Ok(n) => n,
                            Err(_) => break,
                        };
                        if let Some(msg) = parse_ws_text(&buf[..n]) {
                            let _ = stream.write_all(&ws_frame_text(&msg, false)).await;
                        }
                    }
                });
            }
        });
        port
    }

    async fn spawn_ws_proxy(upstream_port: u16) -> u16 {
        let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_port = proxy_listener.local_addr().unwrap().port();
        let desc = UpstreamDescriptor {
            cluster_id: 0,
            upstream_name: "backend".into(),
            target: format!("http://127.0.0.1:{upstream_port}"),
            timeout: Duration::from_millis(5000),
            max_connect_retries: 1,
            retry: exyonq_module_api::proxy_dispatch::ProxyRetryPolicy::cap021_default(
                std::time::Duration::ZERO,
            ),
            host: Some("127.0.0.1".into()),
        };
        let upstream = UpstreamTarget::from_descriptor(&desc).unwrap();
        let metrics = Arc::new(ProxyHyperMetrics::default());
        let client = crate::hyper_client::build_incoming_client();

        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = proxy_listener.accept().await else {
                    continue;
                };
                let upstream = upstream.clone();
                let metrics = Arc::clone(&metrics);
                let client = client.clone();
                tokio::spawn(async move {
                    let io = TokioIo::new(stream);
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let upstream = upstream.clone();
                        let metrics = Arc::clone(&metrics);
                        let client = client.clone();
                        async move {
                            Ok::<_, Infallible>(
                                forward_websocket(&client, &upstream, req, None, &metrics).await,
                            )
                        }
                    });
                    let _ = Builder::new(hyper_util::rt::TokioExecutor::new())
                        .serve_connection_with_upgrades(io, svc)
                        .await;
                });
            }
        });
        proxy_port
    }

    #[tokio::test]
    async fn handshake_preserves_upstream_negotiation_headers() {
        let upstream_port = spawn_ws_echo_upstream_with_headers(
            false,
            "Sec-WebSocket-Extensions: permessage-deflate\r\nSec-WebSocket-Protocol: chat\r\n",
        )
        .await;
        let proxy_port = spawn_ws_proxy(upstream_port).await;
        let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", proxy_port))
            .await
            .unwrap();
        let key = "dGhlIHNhbXBsZSBub25jZQ==";
        let req = format!(
            "GET /api/ws-echo HTTP/1.1\r\nHost: 127.0.0.1:{proxy_port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Extensions: permessage-deflate\r\nSec-WebSocket-Protocol: chat\r\n\r\n"
        );
        stream.write_all(req.as_bytes()).await.unwrap();
        let mut buf = vec![0u8; 4096];
        let n = stream.read(&mut buf).await.unwrap();
        let response = String::from_utf8_lossy(&buf[..n]);
        assert!(response.contains("101"), "expected 101, got {response}");
        assert!(
            response
                .to_ascii_lowercase()
                .contains("sec-websocket-extensions: permessage-deflate"),
            "upstream extension negotiation was dropped: {response}"
        );
        assert!(
            response
                .to_ascii_lowercase()
                .contains("sec-websocket-protocol: chat"),
            "upstream subprotocol negotiation was dropped: {response}"
        );
    }

    async fn proxy_ws_echo(payload: &str, coalesce: bool) -> String {
        let upstream_port = spawn_ws_echo_upstream(coalesce).await;
        let proxy_port = spawn_ws_proxy(upstream_port).await;

        let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", proxy_port))
            .await
            .unwrap();
        let key = "dGhlIHNhbXBsZSBub25jZQ==";
        let req = format!(
            "GET /api/ws-echo HTTP/1.1\r\nHost: 127.0.0.1:{proxy_port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
        );
        stream.write_all(req.as_bytes()).await.unwrap();
        let mut buf = vec![0u8; 4096];
        let n = stream.read(&mut buf).await.unwrap();
        assert!(
            String::from_utf8_lossy(&buf[..n]).contains("101"),
            "expected 101, got {}",
            String::from_utf8_lossy(&buf[..n])
        );
        stream
            .write_all(&ws_frame_text(payload, true))
            .await
            .unwrap();
        let n = stream.read(&mut buf).await.unwrap();
        parse_ws_text(&buf[..n]).expect("ws echo frame")
    }

    #[test]
    fn ws_forward_headers_strip_client_forwarding_chain() {
        let mut req_headers = hyper::HeaderMap::new();
        req_headers.insert("x-forwarded-for", HeaderValue::from_static("6.6.6.6"));
        req_headers.append("x-forwarded-for", HeaderValue::from_static("7.7.7.7"));
        req_headers.insert("x-forwarded-proto", HeaderValue::from_static("https"));
        req_headers.insert("x-forwarded-host", HeaderValue::from_static("evil"));
        req_headers.insert("forwarded", HeaderValue::from_static("for=evil"));
        req_headers.insert(
            exyonq_module_api::CLIENT_IP_HEADER,
            HeaderValue::from_static("8.8.8.8"),
        );
        req_headers.insert(SEC_WEBSOCKET_KEY, HeaderValue::from_static("abc123"));
        req_headers.insert(SEC_WEBSOCKET_VERSION, HeaderValue::from_static("13"));
        req_headers.insert("x-custom", HeaderValue::from_static("keep"));
        req_headers.insert(HOST, HeaderValue::from_static("client.example:8080"));

        let out = super::ws_forward_headers(&req_headers);
        for name in [
            "x-forwarded-for",
            "x-forwarded-proto",
            "x-forwarded-host",
            "forwarded",
            exyonq_module_api::CLIENT_IP_HEADER,
        ] {
            assert!(!out.contains_key(name), "leaked {name}");
        }
        assert_eq!(out.get("x-custom").unwrap(), "keep");
        assert!(
            !out.contains_key(HOST),
            "client Host must be replaced by target"
        );
        assert_eq!(out.get(UPGRADE).unwrap(), "websocket");
        assert_eq!(out.get(CONNECTION).unwrap(), "Upgrade");
        assert_eq!(out.get(SEC_WEBSOCKET_KEY).unwrap(), "abc123");
        assert_eq!(out.get(SEC_WEBSOCKET_VERSION).unwrap(), "13");
    }

    #[test]
    fn sec_websocket_accept_rfc_example() {
        assert_eq!(
            sec_websocket_accept("dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
    }

    #[tokio::test]
    async fn echo_1_byte() {
        let echo = proxy_ws_echo("a", false).await;
        assert_eq!(echo, "a");
    }

    #[tokio::test]
    async fn echo_125_bytes() {
        let payload = "x".repeat(125);
        let echo = proxy_ws_echo(&payload, false).await;
        assert_eq!(echo, payload);
    }

    #[tokio::test]
    async fn echo_126_bytes() {
        let payload = "y".repeat(126);
        let echo = proxy_ws_echo(&payload, false).await;
        assert_eq!(echo, payload);
    }

    #[tokio::test]
    async fn echo_127_bytes() {
        let payload = "z".repeat(127);
        let echo = proxy_ws_echo(&payload, false).await;
        assert_eq!(echo, payload);
    }

    #[tokio::test]
    async fn echo_binary_null_and_ff() {
        let payload = String::from_utf8_lossy(&[0x00, 0xff, 0x00, 0xab]).into_owned();
        let echo = proxy_ws_echo(&payload, false).await;
        assert_eq!(echo, payload);
    }

    #[tokio::test]
    async fn echo_multiple_messages() {
        let upstream_port = spawn_ws_echo_upstream(false).await;

        let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_port = proxy_listener.local_addr().unwrap().port();
        let desc = UpstreamDescriptor {
            cluster_id: 0,
            upstream_name: "backend".into(),
            target: format!("http://127.0.0.1:{upstream_port}"),
            timeout: Duration::from_millis(5000),
            max_connect_retries: 1,
            retry: exyonq_module_api::proxy_dispatch::ProxyRetryPolicy::cap021_default(
                std::time::Duration::ZERO,
            ),
            host: Some("127.0.0.1".into()),
        };
        let upstream = UpstreamTarget::from_descriptor(&desc).unwrap();
        let metrics = Arc::new(ProxyHyperMetrics::default());
        let client = crate::hyper_client::build_incoming_client();

        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = proxy_listener.accept().await else {
                    continue;
                };
                let upstream = upstream.clone();
                let metrics = Arc::clone(&metrics);
                let client = client.clone();
                tokio::spawn(async move {
                    let io = TokioIo::new(stream);
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let upstream = upstream.clone();
                        let metrics = Arc::clone(&metrics);
                        let client = client.clone();
                        async move {
                            Ok::<_, Infallible>(
                                forward_websocket(&client, &upstream, req, None, &metrics).await,
                            )
                        }
                    });
                    let _ = Builder::new(hyper_util::rt::TokioExecutor::new())
                        .serve_connection_with_upgrades(io, svc)
                        .await;
                });
            }
        });

        let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", proxy_port))
            .await
            .unwrap();
        let key = "dGhlIHNhbXBsZSBub25jZQ==";
        let req = format!(
            "GET /api/ws-echo HTTP/1.1\r\nHost: 127.0.0.1:{proxy_port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
        );
        stream.write_all(req.as_bytes()).await.unwrap();
        let mut buf = vec![0u8; 4096];
        let _ = stream.read(&mut buf).await.unwrap();
        for msg in ["one", "two", "three"] {
            stream.write_all(&ws_frame_text(msg, true)).await.unwrap();
            let n = stream.read(&mut buf).await.unwrap();
            assert_eq!(parse_ws_text(&buf[..n]).as_deref(), Some(msg));
        }
    }

    #[tokio::test]
    async fn echo_client_frame_coalesced_with_request() {
        let upstream_port = spawn_ws_echo_upstream(false).await;

        let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_port = proxy_listener.local_addr().unwrap().port();
        let desc = UpstreamDescriptor {
            cluster_id: 0,
            upstream_name: "backend".into(),
            target: format!("http://127.0.0.1:{upstream_port}"),
            timeout: Duration::from_millis(5000),
            max_connect_retries: 1,
            retry: exyonq_module_api::proxy_dispatch::ProxyRetryPolicy::cap021_default(
                std::time::Duration::ZERO,
            ),
            host: Some("127.0.0.1".into()),
        };
        let upstream = UpstreamTarget::from_descriptor(&desc).unwrap();
        let metrics = Arc::new(ProxyHyperMetrics::default());
        let client = crate::hyper_client::build_incoming_client();

        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = proxy_listener.accept().await else {
                    continue;
                };
                let upstream = upstream.clone();
                let metrics = Arc::clone(&metrics);
                let client = client.clone();
                tokio::spawn(async move {
                    let io = TokioIo::new(stream);
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let upstream = upstream.clone();
                        let metrics = Arc::clone(&metrics);
                        let client = client.clone();
                        async move {
                            Ok::<_, Infallible>(
                                forward_websocket(&client, &upstream, req, None, &metrics).await,
                            )
                        }
                    });
                    let _ = Builder::new(hyper_util::rt::TokioExecutor::new())
                        .serve_connection_with_upgrades(io, svc)
                        .await;
                });
            }
        });

        let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", proxy_port))
            .await
            .unwrap();
        let key = "dGhlIHNhbXBsZSBub25jZQ==";
        let mut req = format!(
            "GET /api/ws-echo HTTP/1.1\r\nHost: 127.0.0.1:{proxy_port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
        )
        .into_bytes();
        req.extend(ws_frame_text("ping-kd34", true));
        stream.write_all(&req).await.unwrap();
        let mut buf = vec![0u8; 4096];
        let n = stream.read(&mut buf).await.unwrap();
        assert!(String::from_utf8_lossy(&buf[..n]).contains("101"));
        let n = stream.read(&mut buf).await.unwrap();
        assert_eq!(parse_ws_text(&buf[..n]).as_deref(), Some("ping-kd34"));
    }

    #[tokio::test]
    async fn echo_1_kib() {
        let payload = "k".repeat(1024);
        let echo = proxy_ws_echo(&payload, false).await;
        assert_eq!(echo, payload);
    }

    #[tokio::test]
    async fn f05_idle_timeout_sends_normal_close_to_both_peers() {
        let (client, mut client_peer) = tokio::io::duplex(256);
        let (upstream, mut upstream_peer) = tokio::io::duplex(256);
        let task = tokio::spawn(tunnel_with_idle(
            client,
            upstream,
            Duration::from_millis(25),
        ));

        let mut buf = [0u8; 16];
        let n = tokio::time::timeout(Duration::from_secs(1), client_peer.read(&mut buf))
            .await
            .expect("idle timeout must not hang")
            .expect("client close frame read");
        assert_eq!(&buf[..n], WS_CLOSE_NORMAL, "client receives close 1000");
        let n = tokio::time::timeout(Duration::from_secs(1), upstream_peer.read(&mut buf))
            .await
            .expect("idle timeout must not hang")
            .expect("upstream close frame read");
        assert_eq!(&buf[..n], WS_CLOSE_NORMAL, "upstream receives close 1000");
        task.await.expect("tunnel task").expect("clean close");
    }

    #[test]
    fn f05_tunnel_limit_is_fail_closed() {
        let counter = Arc::new(TunnelCounter::default());
        let mut permits = Vec::new();
        for _ in 0..2_000 {
            permits.push(reserve_tunnel(&counter, 2_000).expect("tunnel slot below the limit"));
        }
        assert!(
            reserve_tunnel(&counter, 2_000).is_none(),
            "the 2 001st idle tunnel is refused"
        );
        drop(permits.pop());
        assert!(
            reserve_tunnel(&counter, 2_000).is_some(),
            "a released slot is reusable"
        );
    }
}
