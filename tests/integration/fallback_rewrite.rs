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
//! NG-03 / ADR-049 `try_files` surface at runtime (EXQ-23).
//!
//! The nginx migrator emitted `fallback_rewrite`/`try_uri`/`try_uri_dir` and the
//! public compatibility matrix marked `try_files` as migrated, but nothing in
//! `core/` read those fields, so a migrated SPA answered `404` for every route
//! that was not a file. These tests drive the real server over HTTP.

mod bootstrap;

use bytes::Bytes;
use exyonq_core::AppConfig;
use http_body_util::BodyExt;
use http_body_util::Full;
use hyper::{Request, StatusCode, Uri};
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;
use std::net::{SocketAddr, TcpListener as StdTcpListener};
use std::time::Duration;
use tokio::time::timeout;

fn ephemeral_addr() -> SocketAddr {
    let listener = StdTcpListener::bind("127.0.0.1:0").unwrap();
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
    let response = timeout(Duration::from_secs(5), client.request(req))
        .await
        .expect("timed out")
        .expect("request failed");
    let status = response.status();
    let body = response.into_body().collect().await.unwrap().to_bytes();
    (status, body)
}

#[tokio::test]
async fn try_files_fallback_serves_the_spa_entry() {
    let root = tempfile::tempdir().expect("tempdir");
    std::fs::write(root.path().join("index.html"), "spa-index").expect("index");
    std::fs::create_dir(root.path().join("assets")).expect("mkdir");
    std::fs::write(root.path().join("assets/app.js"), "console.log(1)").expect("asset");
    std::fs::write(root.path().join("assets/index.html"), "assets-index").expect("dir index");

    let toml = format!(
        r#"
config_version = 2

[[server]]
listen = "127.0.0.1:0"
routes = ["spa"]

[[route]]
name = "spa"
match = {{ path = "/" }}
root = {root:?}
index = "index.html"
fallback_rewrite = "/index.html"
try_uri = true
try_uri_dir = true
"#,
        root = root.path().display().to_string()
    );
    let config = AppConfig::parse_str(&toml).expect("fallback config parses");
    let listen = spawn_server(config).await;
    let client: Client<HttpConnector, Full<Bytes>> =
        Client::builder(TokioExecutor::new()).build_http();

    // A real file is still served by `$uri` before the fallback.
    let (status, body) = get(&client, listen, "/assets/app.js").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body.as_ref(), b"console.log(1)");

    // `try_uri_dir`: the directory index wins over the SPA fallback.
    let (status, body) = get(&client, listen, "/assets/").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body.as_ref(), b"assets-index");

    // The request that used to be a hard 404 is the SPA entry point.
    let (status, body) = get(&client, listen, "/nope").await;
    assert_eq!(
        status,
        StatusCode::OK,
        "try_files fallback must rematch to /index.html"
    );
    assert_eq!(body.as_ref(), b"spa-index");

    // Query is preserved through the rematch (the server must not reject it).
    let (status, body) = get(&client, listen, "/deep/link?page=2").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body.as_ref(), b"spa-index");
}
