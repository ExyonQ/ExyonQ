#![forbid(unsafe_code)]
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
//! `[modules].response_body_limit_bytes` over a real proxy response (EXQ-05).
//!
//! The module pipeline only ran for routes it was told to handle; a
//! `sub_filter`/`mirror`/`slice` route was declared as needing it by one
//! predicate and silently skipped by the other, so the ceiling never applied to
//! those routes and an unknown-length response was fully buffered before any
//! check. These tests drive a close-delimited and a declared-length backend.

mod bootstrap;

use bytes::Bytes;
use exyonq_core::AppConfig;
use http_body_util::BodyExt;
use http_body_util::Full;
use hyper::{Request, StatusCode, Uri};
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;
use std::net::SocketAddr;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::timeout;

const BODY: usize = 100 * 1024;

/// Origin that answers `/known` with `Content-Length` and every other path
/// close-delimited (HTTP/1.1 without `Content-Length`, connection closed).
async fn spawn_origin() -> SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("origin bind");
    let addr = listener.local_addr().expect("origin addr");
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                let Ok(n) = stream.read(&mut buf).await else {
                    return;
                };
                let head = String::from_utf8_lossy(&buf[..n]);
                let known = head.starts_with("GET /api/known");
                let payload = vec![b'x'; BODY];
                let head_bytes = if known {
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {BODY}\r\nConnection: close\r\n\r\n"
                    )
                } else {
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nConnection: close\r\n\r\n"
                        .to_string()
                };
                let _ = stream.write_all(head_bytes.as_bytes()).await;
                let _ = stream.write_all(&payload).await;
                let _ = stream.shutdown().await;
            });
        }
    });
    addr
}

fn ephemeral_addr() -> SocketAddr {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap()
}

async fn spawn_server(mut config: AppConfig) -> SocketAddr {
    bootstrap::ensure_integration_modules();
    let listen = ephemeral_addr();
    config.servers[0].listen = listen.to_string();
    tokio::spawn(async move {
        exyonq_core::server::run_on(listen, config).await.unwrap();
    });
    tokio::time::sleep(Duration::from_millis(150)).await;
    listen
}

async fn get(
    client: &Client<HttpConnector, Full<Bytes>>,
    listen: SocketAddr,
    path: &str,
) -> (StatusCode, Bytes) {
    let uri: Uri = format!("http://{listen}{path}").parse().unwrap();
    let req = Request::get(uri).body(Full::new(Bytes::new())).unwrap();
    let response = timeout(Duration::from_secs(10), client.request(req))
        .await
        .expect("timed out")
        .expect("request failed");
    let status = response.status();
    let body = response.into_body().collect().await.unwrap().to_bytes();
    (status, body)
}

#[tokio::test]
async fn unknown_length_over_limit_returns_413_and_declared_streams() {
    let origin = spawn_origin().await;
    let toml = format!(
        r#"
config_version = 2

[modules]
response_body_limit_bytes = 4096

# A pipeline module makes the chain collect the body, which is where the
# ceiling applies (ADR-083). `sub_filter` alone is a core streaming transform
# and never collects.
[modules.metrics]
enabled = true

[modules.sub_filter.routes.api]
[[modules.sub_filter.routes.api.rules]]
pattern = "x"
replacement = "y"

[[server]]
listen = "127.0.0.1:0"
routes = ["api"]

[[route]]
name = "api"
match = {{ path = "/api" }}
upstream = "backend"

[[upstream]]
name = "backend"
target = "http://{origin}"
"#
    );
    let config = AppConfig::parse_str(&toml).expect("body-limit config parses");
    let listen = spawn_server(config).await;
    let client: Client<HttpConnector, Full<Bytes>> =
        Client::builder(TokioExecutor::new()).build_http();

    // Close-delimited over the ceiling: the documented `413`, not a buffered
    // 200 (and not the historical generic 500).
    let (status, body) = get(&client, listen, "/api/unknown").await;
    assert_eq!(
        status,
        StatusCode::PAYLOAD_TOO_LARGE,
        "unknown-length body over the module ceiling must be 413; body={:?}",
        String::from_utf8_lossy(&body)
    );
    assert!(
        String::from_utf8_lossy(&body).contains("response_body_limit_bytes"),
        "the 413 must be actionable: {:?}",
        String::from_utf8_lossy(&body)
    );

    // A declared length over the ceiling streams uncollected: the client keeps
    // the bytes instead of a 413.
    let (status, body) = get(&client, listen, "/api/known").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        body.len(),
        BODY,
        "declared-length bodies stream uncollected"
    );
}
