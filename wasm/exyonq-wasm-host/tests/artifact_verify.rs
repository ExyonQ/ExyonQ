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
//! NG-23 artifact identity: manifest + wasm digest + ABI verification.

use std::path::{Path, PathBuf};

use exyonq_wasm_host::{
    verify_artifact, FilterAction, PluginLimits, RequestView, SharedKvStore, WasmHostError,
    WasmPlugin, HOST_PLUGIN_ABI,
};
use sha2::{Digest, Sha256};

fn fixture_wasm_bytes() -> Vec<u8> {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let wat = manifest_dir.join("tests/fixtures/continue_ok.wat");
    wat::parse_file(&wat).expect("parse fixture wat")
}

fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// Build `<dir>/plugin.toml` + `<dir>/plugin.wasm`.
fn write_artifact(dir: &Path, abi: Option<&str>) -> PathBuf {
    let bytes = fixture_wasm_bytes();
    let wasm_path = dir.join("plugin.wasm");
    std::fs::write(&wasm_path, &bytes).expect("write wasm");
    let mut manifest = format!(
        "[plugin]\nname = \"continue_ok\"\nwasm = \"plugin.wasm\"\nsha256 = \"{}\"\n",
        sha256_hex(&bytes)
    );
    if let Some(abi) = abi {
        manifest.push_str(&format!("abi = \"{abi}\"\n"));
    }
    std::fs::write(dir.join("plugin.toml"), manifest).expect("write manifest");
    wasm_path
}

fn artifact_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "exyonq-wasm-artifact-{name}-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("mkdir artifact");
    dir
}

#[test]
fn verified_artifact_loads_and_invokes() {
    let dir = artifact_dir("ok");
    write_artifact(&dir, Some(HOST_PLUGIN_ABI));

    let info = verify_artifact(&dir).expect("artifact must verify");
    assert_eq!(info.name, "continue_ok");
    assert_eq!(info.abi, HOST_PLUGIN_ABI);
    assert_eq!(info.sha256.len(), 64);

    let plugin = WasmPlugin::load_artifact(&dir, "{}", PluginLimits::default())
        .expect("verified artifact must load");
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
    assert_eq!(
        plugin
            .call_on_request_headers(&req, SharedKvStore::new())
            .expect("invoke"),
        FilterAction::Continue
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn tampered_wasm_is_rejected_by_digest() {
    let dir = artifact_dir("tampered");
    let wasm_path = write_artifact(&dir, None);
    let mut bytes = std::fs::read(&wasm_path).expect("read wasm");
    let last = bytes.len() - 1;
    bytes[last] ^= 0xFF;
    std::fs::write(&wasm_path, &bytes).expect("rewrite wasm");

    let err = verify_artifact(&dir).expect_err("tampered artifact must be rejected");
    assert!(
        matches!(err, WasmHostError::ArtifactRejected(ref msg) if msg.contains("sha256 mismatch")),
        "unexpected error: {err}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn unsupported_abi_is_rejected() {
    let dir = artifact_dir("abi");
    write_artifact(&dir, Some("exyonq:plugin@2.0.0"));
    let err = verify_artifact(&dir).expect_err("foreign ABI must be rejected");
    assert!(
        matches!(err, WasmHostError::ArtifactRejected(ref msg) if msg.contains("ABI mismatch")),
        "unexpected error: {err}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn path_traversal_and_missing_manifest_are_rejected() {
    let dir = artifact_dir("traversal");
    let bytes = fixture_wasm_bytes();
    std::fs::write(dir.join("plugin.wasm"), &bytes).expect("write wasm");
    std::fs::write(
        dir.join("plugin.toml"),
        format!(
            "[plugin]\nname = \"x\"\nwasm = \"../plugin.wasm\"\nsha256 = \"{}\"\n",
            sha256_hex(&bytes)
        ),
    )
    .expect("write manifest");
    let err = verify_artifact(&dir).expect_err("traversal must be rejected");
    assert!(
        matches!(err, WasmHostError::ArtifactRejected(ref msg) if msg.contains("traversal")),
        "unexpected error: {err}"
    );

    let empty = artifact_dir("missing");
    let err = verify_artifact(&empty).expect_err("missing manifest must be rejected");
    assert!(matches!(err, WasmHostError::ArtifactRejected(_)));

    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&empty);
}
