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
use std::path::PathBuf;

use exyonq_wasm_host::{FilterAction, PluginLimits, RequestView, SharedKvStore, WasmPlugin};

fn compile_fixture(name: &str) -> PathBuf {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let wat = manifest_dir
        .join("tests/fixtures")
        .join(format!("{name}.wat"));
    let wasm = std::env::temp_dir().join(format!("exyonq-wasm-host-{name}.wasm"));
    let bytes = wat::parse_file(&wat).expect("parse fixture wat");
    std::fs::write(&wasm, bytes).expect("write wasm");
    wasm
}

#[test]
fn plugin_load_and_call_continue() {
    let wasm_path = compile_fixture("continue_ok");
    let plugin = WasmPlugin::load("continue_ok", &wasm_path, "{}", PluginLimits::default())
        .expect("load plugin");
    let kv = SharedKvStore::new();
    let headers: Vec<(String, String)> = vec![("Host".into(), "example.com".into())];
    let req = RequestView {
        id: 1,
        conn_id: 1,
        method: "GET",
        path: "/",
        host: "example.com",
        remote_addr: "127.0.0.1",
        remote_port: 1234,
        headers: &headers,
        body: None,
    };
    let action = plugin
        .call_on_request_headers(&req, kv)
        .expect("invoke plugin");
    assert_eq!(action, FilterAction::Continue);
}

/// NG-23: limits are mandatory — a zero budget is a load error, never a silent
/// fallback to host defaults.
#[test]
fn incomplete_limits_are_rejected_at_load() {
    let wasm_path = compile_fixture("continue_ok");
    let err = match WasmPlugin::load(
        "no_fuel",
        &wasm_path,
        "{}",
        PluginLimits::new(0, 5, 64 * 1024),
    ) {
        Ok(_) => panic!("zero fuel must be refused"),
        Err(err) => err,
    };
    assert!(
        err.to_string().contains("fuel must be > 0"),
        "unexpected error: {err}"
    );

    let err = match WasmPlugin::load(
        "no_memory",
        &wasm_path,
        "{}",
        PluginLimits::new(1_000_000, 5, 1024),
    ) {
        Ok(_) => panic!("sub-page memory ceiling must be refused"),
        Err(err) => err,
    };
    assert!(
        err.to_string().contains("max_memory_bytes"),
        "unexpected error: {err}"
    );
}

/// NG-23: the per-plugin memory ceiling is enforced by the engine, not just
/// recorded. The same guest traps under a 1 MiB ceiling and succeeds with 8 MiB.
#[test]
fn memory_ceiling_is_enforced_per_plugin() {
    let wasm_path = compile_fixture("grow_beyond_limit");
    let headers: Vec<(String, String)> = vec![("Host".into(), "example.com".into())];
    let req = RequestView {
        id: 7,
        conn_id: 7,
        method: "GET",
        path: "/",
        host: "example.com",
        remote_addr: "127.0.0.1",
        remote_port: 1234,
        headers: &headers,
        body: None,
    };

    let tight = WasmPlugin::load(
        "tight",
        &wasm_path,
        "{}",
        PluginLimits::new(1_000_000, 5, 1024 * 1024),
    )
    .expect("load with a 1 MiB ceiling");
    let err = match tight.call_on_request_headers(&req, SharedKvStore::new()) {
        Ok(_) => panic!("growing past the 1 MiB ceiling must fail"),
        Err(err) => err,
    };
    // The guest traps because `memory.grow` was denied by the host ceiling.
    assert!(
        matches!(err, exyonq_wasm_host::WasmHostError::Engine(_)),
        "grow denial must surface as a guest trap, got: {err}"
    );

    let roomy = WasmPlugin::load(
        "roomy",
        &wasm_path,
        "{}",
        PluginLimits::new(1_000_000, 5, 8 * 1024 * 1024),
    )
    .expect("load with an 8 MiB ceiling");
    let action = roomy
        .call_on_request_headers(&req, SharedKvStore::new())
        .expect("growth under the ceiling is allowed");
    assert_eq!(action, FilterAction::Continue);
}
