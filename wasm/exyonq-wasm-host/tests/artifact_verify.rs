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
//! NG-23 signed artifact identity: manifest + wasm digest + ABI + Ed25519
//! signature, all verified before Wasmtime compiles anything.
//!
//! Test keys are generated per run with `ring`'s `SystemRandom`; no key
//! material is committed and no release identity is reused.

use std::path::{Path, PathBuf};

use exyonq_wasm_host::{
    verify_artifact, FilterAction, PluginLimits, PluginTrust, RequestView, SharedKvStore,
    WasmHostError, WasmPlugin, WasmPluginManager, HOST_PLUGIN_ABI,
};
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair};
use sha2::{Digest, Sha256};

struct TestKey {
    id: &'static str,
    key_pair: Ed25519KeyPair,
    public_key: [u8; 32],
}

impl TestKey {
    fn generate(id: &'static str) -> Self {
        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).expect("generate ed25519 key");
        let key_pair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).expect("parse ed25519 key");
        let mut public_key = [0u8; 32];
        public_key.copy_from_slice(key_pair.public_key().as_ref());
        Self {
            id,
            key_pair,
            public_key,
        }
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// Independent implementation of the documented canonical statement. If the
/// host changes the layout, a signature produced here stops verifying.
fn signing_statement(name: &str, wasm: &str, sha256: &str, abi: &str) -> Vec<u8> {
    let mut out = b"exyonq-plugin-artifact/v1\n".to_vec();
    for (label, value) in [
        ("name", name),
        ("wasm", wasm),
        ("sha256", sha256),
        ("abi", abi),
    ] {
        out.extend_from_slice(format!("{label} {}:", value.len()).as_bytes());
        out.extend_from_slice(value.as_bytes());
        out.push(b'\n');
    }
    out
}

fn fixture_wasm_bytes() -> Vec<u8> {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let wat = manifest_dir.join("tests/fixtures/continue_ok.wat");
    wat::parse_file(&wat).expect("parse fixture wat")
}

fn manifest(
    name: &str,
    wasm: &str,
    sha256: &str,
    abi: Option<&str>,
    key_id: Option<&str>,
    signature: Option<&str>,
) -> String {
    let mut text = format!("[plugin]\nname = {name:?}\nwasm = {wasm:?}\nsha256 = \"{sha256}\"\n");
    if let Some(abi) = abi {
        text.push_str(&format!("abi = {abi:?}\n"));
    }
    if let Some(key_id) = key_id {
        text.push_str(&format!("key_id = {key_id:?}\n"));
    }
    if let Some(signature) = signature {
        text.push_str(&format!("signature = {signature:?}\n"));
    }
    text
}

fn signed_manifest(
    key: &TestKey,
    name: &str,
    wasm: &str,
    sha256: &str,
    abi: Option<&str>,
) -> String {
    let statement = signing_statement(name, wasm, sha256, abi.unwrap_or(""));
    let signature = key.key_pair.sign(&statement);
    manifest(
        name,
        wasm,
        sha256,
        abi,
        Some(key.id),
        Some(hex(signature.as_ref()).as_str()),
    )
}

/// Write `<dir>/<wasm>` and `<dir>/plugin.toml`; returns the wasm path.
fn write_artifact(dir: &Path, bytes: &[u8], manifest_text: &str) -> PathBuf {
    let wasm_path = dir.join("plugin.wasm");
    std::fs::write(&wasm_path, bytes).expect("write wasm");
    std::fs::write(dir.join("plugin.toml"), manifest_text).expect("write manifest");
    wasm_path
}

fn write_signed_fixture(dir: &Path, key: &TestKey) -> PathBuf {
    let bytes = fixture_wasm_bytes();
    let digest = sha256_hex(&bytes);
    let text = signed_manifest(
        key,
        "continue_ok",
        "plugin.wasm",
        &digest,
        Some(HOST_PLUGIN_ABI),
    );
    write_artifact(dir, &bytes, &text)
}

fn trust_with(key: &TestKey) -> PluginTrust {
    let mut trust = PluginTrust::new();
    trust.add_key(key.id, key.public_key).expect("trust key");
    trust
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

fn request<'a>(headers: &'a [(String, String)]) -> RequestView<'a> {
    RequestView {
        id: 1,
        conn_id: 1,
        method: "GET",
        path: "/",
        host: "example.com",
        remote_addr: "127.0.0.1",
        remote_port: 1234,
        headers,
        body: None,
    }
}

fn assert_signature_rejected(err: WasmHostError, needle: &str) {
    match err {
        WasmHostError::ArtifactSignatureRejected(ref msg) => assert!(
            msg.contains(needle),
            "expected signature error containing {needle:?}, got {msg:?}"
        ),
        other => panic!("expected a signature rejection containing {needle:?}, got {other}"),
    }
}

#[test]
fn signing_statement_layout_is_pinned() {
    assert_eq!(
        signing_statement("a", "a.wasm", "00", ""),
        b"exyonq-plugin-artifact/v1\nname 1:a\nwasm 6:a.wasm\nsha256 2:00\nabi 0:\n".to_vec()
    );
    // Length prefixes keep fields unambiguous even when they contain the
    // delimiter or a newline.
    assert_eq!(
        signing_statement("x\nwasm y", "w", "00", "a\nb"),
        b"exyonq-plugin-artifact/v1\nname 8:x\nwasm y\nwasm 1:w\nsha256 2:00\nabi 3:a\nb\n"
            .to_vec()
    );
}

#[test]
fn signed_artifact_loads_and_invokes() {
    let dir = artifact_dir("ok");
    let key = TestKey::generate("test-key");
    let wasm_path = write_signed_fixture(&dir, &key);

    let artifact = verify_artifact(&dir, &trust_with(&key)).expect("artifact must verify");
    assert_eq!(artifact.info.name, "continue_ok");
    assert_eq!(artifact.info.abi, HOST_PLUGIN_ABI);
    assert_eq!(artifact.info.key_id, "test-key");
    assert_eq!(artifact.info.sha256.len(), 64);
    assert_eq!(
        artifact.wasm_bytes(),
        std::fs::read(&wasm_path).expect("read wasm").as_slice()
    );

    let plugin = WasmPlugin::load_artifact(&dir, "{}", PluginLimits::default(), &trust_with(&key))
        .expect("verified artifact must load");
    let headers: Vec<(String, String)> = vec![("Host".into(), "example.com".into())];
    assert_eq!(
        plugin
            .call_on_request_headers(&request(&headers), SharedKvStore::new())
            .expect("invoke"),
        FilterAction::Continue
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn verified_bytes_are_the_bytes_the_loader_compiles() {
    let dir = artifact_dir("bytes");
    let key = TestKey::generate("bytes-key");
    let wasm_path = write_signed_fixture(&dir, &key);
    let original = std::fs::read(&wasm_path).expect("read wasm");

    let artifact = verify_artifact(&dir, &trust_with(&key)).expect("verify");
    // Replace the on-disk wasm after verification: the verified artifact keeps
    // the bytes it hashed, so a loader that compiled the verified content
    // cannot be tricked by a post-verification replacement.
    std::fs::write(&wasm_path, b"not the verified bytes").expect("swap wasm");
    assert_eq!(artifact.wasm_bytes(), original.as_slice());
    assert_ne!(artifact.wasm_bytes(), b"not the verified bytes".as_slice());

    // A fresh load re-verifies and therefore refuses the swapped file.
    let err =
        match WasmPlugin::load_artifact(&dir, "{}", PluginLimits::default(), &trust_with(&key)) {
            Ok(_) => panic!("swapped wasm must be refused"),
            Err(err) => err,
        };
    assert!(
        matches!(err, WasmHostError::ArtifactRejected(ref msg) if msg.contains("sha256 mismatch")),
        "unexpected error: {err}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn manager_only_loads_verified_artifacts() {
    let manager_dir = artifact_dir("manager-signed");
    let key = TestKey::generate("manager-key");
    write_signed_fixture(&manager_dir, &key);
    let mut manager = WasmPluginManager::new();
    manager
        .load_plugin(
            &manager_dir,
            "{}",
            PluginLimits::default(),
            &trust_with(&key),
        )
        .expect("signed artifact must load through the manager");
    let headers: Vec<(String, String)> = vec![("Host".into(), "example.com".into())];
    assert_eq!(
        manager.run_http_filter_chain(&request(&headers)),
        FilterAction::Continue
    );

    let unsigned_dir = artifact_dir("manager-unsigned");
    let bytes = fixture_wasm_bytes();
    let text = manifest(
        "continue_ok",
        "plugin.wasm",
        &sha256_hex(&bytes),
        Some(HOST_PLUGIN_ABI),
        None,
        None,
    );
    write_artifact(&unsigned_dir, &bytes, &text);
    let err = manager
        .load_plugin(
            &unsigned_dir,
            "{}",
            PluginLimits::default(),
            &trust_with(&key),
        )
        .expect_err("unsigned artifact must be refused by the manager");
    assert_signature_rejected(err, "no signature");

    let _ = std::fs::remove_dir_all(&manager_dir);
    let _ = std::fs::remove_dir_all(&unsigned_dir);
}

#[test]
fn missing_signature_is_rejected_before_compiling() {
    let dir = artifact_dir("no-signature");
    let key = TestKey::generate("unused");
    let bytes = fixture_wasm_bytes();
    let text = manifest(
        "continue_ok",
        "plugin.wasm",
        &sha256_hex(&bytes),
        Some(HOST_PLUGIN_ABI),
        None,
        None,
    );
    write_artifact(&dir, &bytes, &text);

    let err = verify_artifact(&dir, &trust_with(&key)).expect_err("unsigned artifact must fail");
    assert_signature_rejected(err, "no signature");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn invalid_signature_is_rejected() {
    let dir = artifact_dir("bad-signature");
    let key = TestKey::generate("bad-signature-key");
    let bytes = fixture_wasm_bytes();
    let digest = sha256_hex(&bytes);
    let good = signed_manifest(
        &key,
        "continue_ok",
        "plugin.wasm",
        &digest,
        Some(HOST_PLUGIN_ABI),
    );
    let mut signature = good
        .lines()
        .find_map(|line| line.strip_prefix("signature = "))
        .expect("signature line")
        .trim_matches('"')
        .to_string();
    let first = if signature.starts_with('0') { '1' } else { '0' };
    signature.replace_range(..1, &first.to_string());
    let text = manifest(
        "continue_ok",
        "plugin.wasm",
        &digest,
        Some(HOST_PLUGIN_ABI),
        Some(key.id),
        Some(&signature),
    );
    write_artifact(&dir, &bytes, &text);

    let err = verify_artifact(&dir, &trust_with(&key)).expect_err("bad signature must fail");
    assert_signature_rejected(err, "signature verification failed");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn unknown_signing_key_is_rejected() {
    let dir = artifact_dir("unknown-key");
    let signer = TestKey::generate("signer");
    let other = TestKey::generate("other");
    write_signed_fixture(&dir, &signer);

    let err = verify_artifact(&dir, &trust_with(&other)).expect_err("unknown key must fail");
    assert_signature_rejected(err, "unknown signing key: signer");

    let err = verify_artifact(&dir, &PluginTrust::new()).expect_err("empty trust must fail");
    assert_signature_rejected(err, "unknown signing key: signer");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn revoked_key_is_rejected_even_when_its_public_key_is_present() {
    let dir = artifact_dir("revoked-key");
    let key = TestKey::generate("revoked-key");
    write_signed_fixture(&dir, &key);

    let mut trust = trust_with(&key);
    trust.revoke(key.id);
    let err = verify_artifact(&dir, &trust).expect_err("revoked key must fail");
    assert_signature_rejected(err, "signing key revoked: revoked-key");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn signature_from_another_private_key_is_rejected() {
    let dir = artifact_dir("wrong-private-key");
    let registered = TestKey::generate("registered");
    let attacker = TestKey::generate("attacker");
    let bytes = fixture_wasm_bytes();
    let digest = sha256_hex(&bytes);
    let text = signed_manifest(
        &attacker,
        "continue_ok",
        "plugin.wasm",
        &digest,
        Some(HOST_PLUGIN_ABI),
    );
    // The manifest names the registered key, but the signature was produced by
    // a different private key.
    let text = text.replace("key_id = \"attacker\"", "key_id = \"registered\"");
    write_artifact(&dir, &bytes, &text);

    let err = verify_artifact(&dir, &trust_with(&registered)).expect_err("wrong key must fail");
    assert_signature_rejected(err, "signature verification failed for key registered");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn manifest_tamper_is_rejected_by_the_signature() {
    let dir = artifact_dir("manifest-tamper");
    let key = TestKey::generate("manifest-key");
    let bytes = fixture_wasm_bytes();
    let digest = sha256_hex(&bytes);
    let text = signed_manifest(
        &key,
        "continue_ok",
        "plugin.wasm",
        &digest,
        Some(HOST_PLUGIN_ABI),
    )
    .replace("name = \"continue_ok\"", "name = \"eviltwin\"");
    write_artifact(&dir, &bytes, &text);

    let err = verify_artifact(&dir, &trust_with(&key)).expect_err("tampered manifest must fail");
    assert_signature_rejected(err, "signature verification failed for key manifest-key");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn wasm_tamper_is_rejected_by_digest() {
    let dir = artifact_dir("tampered");
    let key = TestKey::generate("tamper-key");
    let wasm_path = write_signed_fixture(&dir, &key);
    let mut bytes = std::fs::read(&wasm_path).expect("read wasm");
    let last = bytes.len() - 1;
    bytes[last] ^= 0xFF;
    std::fs::write(&wasm_path, &bytes).expect("rewrite wasm");

    let err = verify_artifact(&dir, &trust_with(&key)).expect_err("tampered artifact must fail");
    assert!(
        matches!(err, WasmHostError::ArtifactRejected(ref msg) if msg.contains("sha256 mismatch")),
        "unexpected error: {err}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn signature_is_checked_before_compilation() {
    // Bytes that cannot possibly compile: if the host compiled first, the error
    // would be an engine error instead of the signature rejection.
    let dir = artifact_dir("pre-compile");
    let key = TestKey::generate("pre-compile-key");
    let bytes = b"this is not a wasm module".to_vec();
    let text = manifest(
        "continue_ok",
        "plugin.wasm",
        &sha256_hex(&bytes),
        None,
        Some(key.id),
        Some(&"00".repeat(64)),
    );
    write_artifact(&dir, &bytes, &text);

    let err = verify_artifact(&dir, &trust_with(&key)).expect_err("must reject before compile");
    assert_signature_rejected(err, "signature verification failed");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn foreign_abi_is_rejected() {
    let dir = artifact_dir("abi");
    let key = TestKey::generate("abi-key");
    let bytes = fixture_wasm_bytes();
    let digest = sha256_hex(&bytes);
    let text = signed_manifest(
        &key,
        "continue_ok",
        "plugin.wasm",
        &digest,
        Some("exyonq:plugin@2.0.0"),
    );
    write_artifact(&dir, &bytes, &text);

    let err = verify_artifact(&dir, &trust_with(&key)).expect_err("foreign ABI must fail");
    assert!(
        matches!(err, WasmHostError::ArtifactRejected(ref msg) if msg.contains("ABI mismatch")),
        "unexpected error: {err}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn trust_store_parses_keys_and_revocations() {
    let dir = artifact_dir("trust-parse");
    let key = TestKey::generate("store-key");
    write_signed_fixture(&dir, &key);

    let toml = format!(
        "revoked = [\"old-key\"]\n\n[[key]]\nid = \"{}\"\npublic_key = \"{}\"\n",
        key.id,
        hex(&key.public_key)
    );
    let trust = PluginTrust::from_toml(&toml).expect("parse trust store");
    assert!(verify_artifact(&dir, &trust).is_ok());

    let revoked = format!(
        "revoked = [\"{}\"]\n\n[[key]]\nid = \"{}\"\npublic_key = \"{}\"\n",
        key.id,
        key.id,
        hex(&key.public_key)
    );
    let trust = PluginTrust::from_toml(&revoked).expect("parse revoked store");
    let err = verify_artifact(&dir, &trust).expect_err("revoked artifact must fail");
    assert_signature_rejected(err, "signing key revoked: store-key");

    let path = dir.join("trusted-keys.toml");
    std::fs::write(&path, &toml).expect("write trust file");
    let loaded = PluginTrust::load(&path).expect("load trust file");
    assert!(verify_artifact(&dir, &loaded).is_ok());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn malformed_trust_store_is_rejected() {
    let short_key = "[[key]]\nid = \"k\"\npublic_key = \"00\"\n";
    assert!(
        matches!(
            PluginTrust::from_toml(short_key),
            Err(WasmHostError::InvalidTrustStore(_))
        ),
        "a short public key must be rejected"
    );

    let duplicate = format!(
        "[[key]]\nid = \"k\"\npublic_key = \"{}\"\n[[key]]\nid = \"k\"\npublic_key = \"{}\"\n",
        "00".repeat(32),
        "11".repeat(32)
    );
    assert!(
        matches!(
            PluginTrust::from_toml(&duplicate),
            Err(WasmHostError::InvalidTrustStore(_))
        ),
        "duplicate key ids must be rejected"
    );

    let unknown_field = "[[key]]\nid = \"k\"\npublic_key = \"00\"\nsecret = \"x\"\n";
    assert!(
        matches!(
            PluginTrust::from_toml(unknown_field),
            Err(WasmHostError::InvalidTrustStore(_))
        ),
        "unknown trust-store fields must be rejected"
    );

    let missing_file = PluginTrust::load(Path::new("/nonexistent/exyonq-trust-store.toml"));
    assert!(
        matches!(missing_file, Err(WasmHostError::InvalidTrustStore(_))),
        "a missing trust store must be rejected"
    );
}

#[test]
fn path_traversal_and_missing_manifest_are_rejected() {
    let dir = artifact_dir("traversal");
    let bytes = fixture_wasm_bytes();
    let key = TestKey::generate("traversal-key");
    let digest = sha256_hex(&bytes);
    let text = signed_manifest(&key, "x", "../plugin.wasm", &digest, None);
    write_artifact(&dir, &bytes, &text);
    let err = verify_artifact(&dir, &trust_with(&key)).expect_err("traversal must fail");
    assert!(
        matches!(err, WasmHostError::ArtifactRejected(ref msg) if msg.contains("traversal")),
        "unexpected error: {err}"
    );

    let empty = artifact_dir("missing");
    let err = verify_artifact(&empty, &trust_with(&key)).expect_err("missing manifest must fail");
    assert!(matches!(err, WasmHostError::ArtifactRejected(_)));

    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&empty);
}
