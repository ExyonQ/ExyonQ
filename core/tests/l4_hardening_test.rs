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
//! L4 hardening (rows 4.4-4.6 of the nginx parity matrix): per-IP connection
//! cap and AP-05 access policy on `[[stream]]`, over real TCP sockets.
//!
//! These are integration tests: a real listener from `start_streams`, a real
//! echo backend, real client sockets. The rejection contract is observable
//! (EOF/reset before any relay byte), not "the function returned".

use exyonq_config_ir::AppConfig;
use exyonq_core::lifecycle::LifecycleState;
use exyonq_core::stream_proxy::start_streams;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// Echo backend: every byte read is written back, so a relayed connection is
/// distinguishable from a dropped one.
async fn echo_backend() -> (SocketAddr, Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("tcp bind");
    let addr = listener.local_addr().expect("tcp addr");
    let accepted = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&accepted);
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            counter.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let mut buf = [0u8; 64];
                loop {
                    match stream.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if stream.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });
    (addr, accepted, task)
}

fn stream_config(backend: SocketAddr, hardening: &str) -> AppConfig {
    let text = format!(
        r#"
config_version = 1

[[server]]
listen = "127.0.0.1:18080"
routes = []

[[upstream]]
name = "pool"
timeout_ms = 2000

[[upstream.endpoints]]
id = "a"
address = "127.0.0.1"
port = {}

[[stream]]
name = "l4"
listen = "127.0.0.1:0"
protocol = "tcp"
upstream = "pool"
idle_timeout_ms = 5000
max_sessions = 8
{hardening}
"#,
        backend.port()
    );
    text.parse().expect("stream config")
}

async fn start(config: &AppConfig) -> (SocketAddr, Arc<LifecycleState>) {
    let ops = LifecycleState::new();
    let addresses = start_streams(&config.streams, &config.upstreams, ops.clone())
        .await
        .expect("stream listeners bind");
    assert_eq!(addresses.len(), 1);
    (addresses[0], ops)
}

async fn round_trip(addr: SocketAddr) -> std::io::Result<()> {
    let mut stream = TcpStream::connect(addr).await?;
    stream.write_all(b"ping").await?;
    let mut reply = [0u8; 4];
    stream.read_exact(&mut reply).await?;
    assert_eq!(
        &reply, b"ping",
        "echo backend must answer the relayed bytes"
    );
    Ok(())
}

/// A rejected connection must be closed before any relay: the client sees EOF
/// (or a reset) instead of the backend's echo.
async fn expect_closed(addr: SocketAddr) {
    let mut stream = TcpStream::connect(addr).await.expect("client connect");
    let _ = stream.write_all(b"ping").await;
    let mut buf = [0u8; 8];
    let outcome = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut buf)).await;
    match outcome {
        Ok(Ok(0)) => {}
        Ok(Err(_)) => {}
        Ok(Ok(n)) => panic!("rejected connection relayed {n} bytes: {:?}", &buf[..n]),
        Err(_) => panic!("rejected connection stayed open (no EOF within 2s)"),
    }
}

#[tokio::test]
async fn tcp_per_ip_cap_rejects_second_concurrent_connection() {
    let (backend, accepted, task) = echo_backend().await;
    let config = stream_config(backend, "max_connections_per_ip = 1");
    let (listen, ops) = start(&config).await;

    // First connection holds the only slot and works.
    let mut first = TcpStream::connect(listen).await.expect("first connect");
    first.write_all(b"ping").await.expect("first write");
    let mut reply = [0u8; 4];
    first.read_exact(&mut reply).await.expect("first read");
    assert_eq!(&reply, b"ping");

    // Second concurrent connection from the same IP is closed immediately.
    expect_closed(listen).await;
    assert_eq!(
        accepted.load(Ordering::SeqCst),
        1,
        "the rejected connection must never reach the backend"
    );

    // Closing the first connection releases its slot: a new one relays.
    drop(first);
    let mut attempts = 0;
    loop {
        attempts += 1;
        if round_trip(listen).await.is_ok() {
            break;
        }
        assert!(attempts < 40, "per-IP slot was not released after close");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    ops.request_shutdown();
    task.abort();
}

#[tokio::test]
async fn tcp_access_deny_closes_before_relay() {
    let (backend, accepted, task) = echo_backend().await;
    let config = stream_config(
        backend,
        r#"[stream.access]
deny = ["127.0.0.1/32"]
"#,
    );
    let (listen, ops) = start(&config).await;

    expect_closed(listen).await;
    assert_eq!(
        accepted.load(Ordering::SeqCst),
        0,
        "a denied peer must not open a backend connection"
    );

    ops.request_shutdown();
    task.abort();
}
