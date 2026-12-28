// FIX-01 (BUG-01): a `[[stream]]` with `access` country entries must start when
// `[geoip]` is configured, and must fail closed with a clear error when it is
// not. The regression is that the server passed no resolver to the L4 binder,
// so every country-scoped stream failed startup even with a loaded MMDB.
use std::sync::Arc;

use exyonq_config_ir::AppConfig;
use exyonq_core::compile_runtime_plan;
use exyonq_core::lifecycle::LifecycleState;
use exyonq_core::stream_proxy::{start_streams_with_country, StreamCountryResolver};

fn mmdb_path() -> String {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../crates/exyonq-geoip/tests/fixtures/GeoIP2-Country-Test.mmdb")
        .canonicalize()
        .expect("fixture mmdb")
        .display()
        .to_string()
}

fn free_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("probe port");
    listener.local_addr().expect("probe addr").port()
}

fn config(geoip: bool) -> String {
    let geoip_block = if geoip {
        format!("[geoip]\nenabled = true\ndatabase = \"{}\"\n", mmdb_path())
    } else {
        String::new()
    };
    let http_port = free_port();
    let stream_port = free_port();
    format!(
        r#"
config_version = 2

{geoip_block}

[[server]]
listen = "127.0.0.1:{http_port}"
routes = ["site"]

[[route]]
name = "site"
match = {{ path = "/" }}
root = "/tmp"

[[upstream]]
name = "sink"
timeout_ms = 2000

[[upstream.endpoints]]
id = "a"
address = "127.0.0.1"
port = 9

[[stream]]
name = "l4-county"
listen = "127.0.0.1:{stream_port}"
upstream = "sink"

[stream.access]
rules = [
  {{ effect = "allow", source = "country:GB" }},
  {{ effect = "deny", source = "all" }},
]
"#
    )
}

#[tokio::test]
async fn country_stream_starts_with_geoip_plan() {
    let config = AppConfig::parse_str(&config(true)).expect("valid config");
    let plan = compile_runtime_plan(1, config.clone()).expect("runtime plan with mmdb");
    assert!(plan.geoip.is_some(), "fixture MMDB must load");
    let resolver: Arc<dyn StreamCountryResolver> = plan;
    let addresses = start_streams_with_country(
        &config.streams,
        &config.upstreams,
        LifecycleState::new(),
        Some(resolver),
    )
    .await
    .expect("country-scoped L4 must start with the compiled plan");
    assert_eq!(addresses.len(), 1);
    assert_ne!(addresses[0].port(), 0, "listener must have bound a port");
}

#[tokio::test]
async fn country_stream_without_geoip_fails_closed() {
    let config = AppConfig::parse_str(&config(false)).expect("valid config");
    let plan = compile_runtime_plan(1, config.clone()).expect("runtime plan without mmdb");
    assert!(plan.geoip.is_none());
    let resolver: Arc<dyn StreamCountryResolver> = plan;
    let error = start_streams_with_country(
        &config.streams,
        &config.upstreams,
        LifecycleState::new(),
        Some(resolver),
    )
    .await
    .expect_err("country ACL without MMDB must not bind");
    let message = error.to_string();
    assert!(
        message.contains("country rules require geoip.enabled = true"),
        "clear fail-closed error, got: {message}"
    );
}
