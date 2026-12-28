/*
 * Copyright 2026 Antonio Cantallops Alba
 * Licensed under the Apache License, Version 2.0.
 */
//! W2 AGT-02 client side: one-time-token enrollment of an existing local
//! identity/CSR with the internal control-plane CA component.
//!
//! The token travels only in the HTTPS request body over a TLS connection
//! whose server identity is validated against an explicit CA (no `--insecure`,
//! no automatic trust). The private key stays local. After a lost response the
//! command never retries automatically and reports `enrollment_unknown`.

use super::identity::{
    load_identity_key_file, read_public_file, verify_client_certificate, IDENTITY_CERT_FILE,
    IDENTITY_CSR_FILE, IDENTITY_KEY_FILE,
};
use super::remote::{error_chain, is_tls_failure};
use super::{AgentError, AgentInfo};
use rcgen::{CertificateSigningRequestParams, KeyPair, PublicKeyData};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;
use x509_parser::certification_request::X509CertificationRequest;
use x509_parser::pem::parse_x509_pem;
use x509_parser::prelude::FromDer;

pub const ENROLL_PATH: &str = "/v1/agent/enroll";
pub const CLIENT_CA_FILE: &str = "agent-ca.crt";
pub const SERVER_CA_FILE: &str = "server-ca.crt";
const MAX_TOKEN_FILE_BYTES: u64 = 1024;
const MAX_RESPONSE_BYTES: usize = 128 * 1024;
const MAX_ERROR_BYTES: usize = 8 * 1024;
const MAX_HOST_ID_BYTES: u64 = 4096;

#[derive(Debug, Clone)]
pub struct EnrollConfig {
    pub enroll_url: String,
    pub enroll_ca_file: PathBuf,
    pub enroll_token_file: PathBuf,
    pub context_id: String,
    pub host_id_file: Option<PathBuf>,
    pub identity_dir: PathBuf,
    pub timeout: Duration,
    pub connect_timeout: Duration,
}

impl EnrollConfig {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        enroll_url: impl Into<String>,
        enroll_ca_file: impl Into<PathBuf>,
        enroll_token_file: impl Into<PathBuf>,
        context_id: impl Into<String>,
        host_id_file: Option<PathBuf>,
        identity_dir: impl Into<PathBuf>,
        timeout_ms: u64,
        connect_timeout_ms: u64,
    ) -> Result<Self, AgentError> {
        let raw_url = enroll_url.into();
        let parsed = reqwest::Url::parse(&raw_url)
            .map_err(|_| AgentError::config("enroll URL is not a valid URL"))?;
        if parsed.scheme() != "https" {
            return Err(AgentError::config(
                "enroll URL must use https://; plaintext HTTP is not allowed",
            ));
        }
        if parsed.host_str().is_none() {
            return Err(AgentError::config("enroll URL must include a host"));
        }
        if !parsed.username().is_empty() || parsed.password().is_some() {
            return Err(AgentError::config("enroll URL must not contain userinfo"));
        }
        if parsed.query().is_some() || parsed.fragment().is_some() {
            return Err(AgentError::config(
                "enroll URL must not contain a query string or fragment (no token in URL)",
            ));
        }
        if parsed.path() != ENROLL_PATH {
            return Err(AgentError::config(format!(
                "enroll URL path must be {ENROLL_PATH}"
            )));
        }
        let ca = enroll_ca_file.into();
        let token = enroll_token_file.into();
        let identity_dir = identity_dir.into();
        if ca.as_os_str().is_empty()
            || token.as_os_str().is_empty()
            || identity_dir.as_os_str().is_empty()
        {
            return Err(AgentError::config("enroll paths must not be empty"));
        }
        let context_id = context_id.into();
        validate_context_id(&context_id)?;
        if timeout_ms == 0 || timeout_ms > 120_000 {
            return Err(AgentError::config(
                "enroll timeout-ms must be between 1 and 120000",
            ));
        }
        if connect_timeout_ms == 0 || connect_timeout_ms > 30_000 {
            return Err(AgentError::config(
                "enroll connect-timeout-ms must be between 1 and 30000",
            ));
        }
        Ok(Self {
            enroll_url: parsed.to_string(),
            enroll_ca_file: ca,
            enroll_token_file: token,
            context_id,
            host_id_file,
            identity_dir,
            timeout: Duration::from_millis(timeout_ms),
            connect_timeout: Duration::from_millis(connect_timeout_ms),
        })
    }
}

#[derive(Debug, Serialize)]
pub struct HostFingerprintReport {
    pub ok: bool,
    pub agent: AgentInfo,
    pub host_fingerprint: String,
    pub source: &'static str,
}

#[derive(Debug, Serialize)]
pub struct EnrollReport {
    pub ok: bool,
    pub agent: AgentInfo,
    pub state: &'static str,
    pub enrollment_id: String,
    pub context_id: String,
    pub agent_id: String,
    pub host_fingerprint: String,
    pub certificate_sha256: String,
    pub serial_hex: String,
    pub not_before_unix: i64,
    pub not_after_unix: i64,
    pub identity_dir: String,
    pub cert_file: String,
    pub client_ca_file: String,
    pub server_ca_file: String,
}

#[derive(Serialize)]
struct EnrollRequestBody<'a> {
    token: &'a str,
    context_id: &'a str,
    host_fingerprint: &'a str,
    csr_pem: &'a str,
}

#[derive(Deserialize)]
struct EnrollResponseBody {
    ok: bool,
    enrollment_id: String,
    context_id: String,
    agent_id: String,
    host_fingerprint: String,
    certificate_pem: String,
    certificate_sha256: String,
    serial_hex: String,
    not_before_unix: i64,
    not_after_unix: i64,
    client_ca_certificate_pem: String,
    server_ca_certificate_pem: String,
}

#[derive(Deserialize)]
struct ErrorBody {
    #[serde(default)]
    code: Option<String>,
    #[serde(default)]
    message: Option<String>,
    #[serde(default)]
    retryable: Option<bool>,
}

fn validate_context_id(context_id: &str) -> Result<(), AgentError> {
    if context_id.is_empty() || context_id.len() > 128 {
        return Err(AgentError::config(
            "context-id must be between 1 and 128 characters",
        ));
    }
    if !context_id
        .chars()
        .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | ':' | '-'))
    {
        return Err(AgentError::config(
            "context-id contains unsupported characters",
        ));
    }
    Ok(())
}

fn validate_agent_label(agent_id: &str) -> Result<(), AgentError> {
    if agent_id.is_empty() || agent_id.len() > 128 {
        return Err(AgentError::identity(
            "agent common name must be between 1 and 128 characters",
        ));
    }
    if !agent_id
        .chars()
        .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | ':' | '-'))
    {
        return Err(AgentError::identity(
            "agent common name contains unsupported characters for enrollment",
        ));
    }
    Ok(())
}

fn read_host_id_file(path: &Path) -> Result<String, AgentError> {
    let metadata = fs::symlink_metadata(path).map_err(|error| {
        AgentError::config(format!("cannot stat host id file: {}", error.kind()))
    })?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(AgentError::config(
            "host id file must be a regular non-symlink file",
        ));
    }
    if metadata.len() == 0 || metadata.len() > MAX_HOST_ID_BYTES {
        return Err(AgentError::config("host id file is empty or too large"));
    }
    let raw = fs::read_to_string(path).map_err(|error| {
        AgentError::config(format!("cannot read host id file: {}", error.kind()))
    })?;
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().any(|ch| ch.is_control()) {
        return Err(AgentError::config("host id file content is not valid"));
    }
    Ok(trimmed.to_string())
}

fn fingerprint_from_host_id(host_id: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"exyonq-host-fingerprint-v1\0");
    hasher.update(host_id.as_bytes());
    hex_lower(&hasher.finalize())
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

fn resolve_host_id(host_id_file: Option<&Path>) -> Result<(String, &'static str), AgentError> {
    if let Some(path) = host_id_file {
        return Ok((read_host_id_file(path)?, "host-id-file"));
    }
    for candidate in ["/etc/machine-id", "/var/lib/dbus/machine-id"] {
        let path = Path::new(candidate);
        if fs::symlink_metadata(path)
            .map(|meta| meta.is_file())
            .unwrap_or(false)
        {
            return Ok((read_host_id_file(path)?, "machine-id"));
        }
    }
    Err(AgentError::config(
        "no host identity source: pass --host-id-file (or provide /etc/machine-id); host fingerprint is not guessed",
    ))
}

/// Compute the public host fingerprint from an explicit host-id file or the
/// local machine-id. The host id content is never printed.
pub fn host_fingerprint_report(
    host_id_file: Option<&Path>,
) -> Result<HostFingerprintReport, AgentError> {
    let (host_id, source) = resolve_host_id(host_id_file)?;
    Ok(HostFingerprintReport {
        ok: true,
        agent: AgentInfo::current(),
        host_fingerprint: fingerprint_from_host_id(&host_id),
        source,
    })
}

fn read_token_file(path: &Path) -> Result<String, AgentError> {
    let metadata = fs::symlink_metadata(path).map_err(|error| {
        AgentError::token_file(format!(
            "cannot stat enrollment token file: {}",
            error.kind()
        ))
    })?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(AgentError::token_file(
            "enrollment token file must be a regular non-symlink file",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = metadata.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            return Err(AgentError::token_file(format!(
                "enrollment token file permissions {mode:04o} are too open; require 0600 (no group/other access)"
            )));
        }
    }
    if metadata.len() == 0 || metadata.len() > MAX_TOKEN_FILE_BYTES {
        return Err(AgentError::token_file(
            "enrollment token file is empty or too large",
        ));
    }
    let raw = fs::read_to_string(path).map_err(|error| {
        AgentError::token_file(format!(
            "cannot read enrollment token file: {}",
            error.kind()
        ))
    })?;
    let token = raw.trim();
    if token.is_empty()
        || token
            .chars()
            .any(|ch| ch.is_whitespace() || ch.is_control())
    {
        return Err(AgentError::token_file("enrollment token file is malformed"));
    }
    let mut parts = token.split('.');
    let (Some(prefix), Some(id), Some(secret), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(AgentError::token_file("enrollment token file is malformed"));
    };
    if prefix != "eqt1"
        || id.len() != 32
        || !id.chars().all(|ch| ch.is_ascii_hexdigit())
        || secret.len() < 32
        || !secret
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_'))
    {
        return Err(AgentError::token_file("enrollment token file is malformed"));
    }
    Ok(token.to_string())
}

fn csr_parts(identity_dir: &Path) -> Result<(String, String, String), AgentError> {
    let key_path = identity_dir.join(IDENTITY_KEY_FILE);
    let csr_path = identity_dir.join(IDENTITY_CSR_FILE);
    let (_, key_pem) = load_identity_key_file(&key_path)?;
    let csr_pem = read_public_file(&csr_path, "agent CSR")?;
    if csr_pem.len() > 16 * 1024 {
        return Err(AgentError::identity("agent CSR is too large"));
    }
    let csr = CertificateSigningRequestParams::from_pem(&csr_pem)
        .map_err(|_| AgentError::identity("agent CSR is not a valid signed PKCS#10 request"))?;
    let key_pair = KeyPair::from_pem(&key_pem)
        .map_err(|_| AgentError::private_key("agent private key is not a valid PEM key"))?;
    if csr.public_key.subject_public_key_info() != key_pair.subject_public_key_info() {
        return Err(AgentError::identity(
            "agent CSR does not match the local private key",
        ));
    }
    let agent_id = csr_common_name(&csr_pem)?;
    validate_agent_label(&agent_id)?;
    Ok((key_pem, csr_pem, agent_id))
}

fn csr_common_name(csr_pem: &str) -> Result<String, AgentError> {
    let (_, block) = parse_x509_pem(csr_pem.as_bytes())
        .map_err(|_| AgentError::identity("agent CSR is not valid PEM"))?;
    if block.label != "CERTIFICATE REQUEST" {
        return Err(AgentError::identity(
            "agent CSR must contain a CERTIFICATE REQUEST block",
        ));
    }
    let (_, csr) = X509CertificationRequest::from_der(&block.contents)
        .map_err(|_| AgentError::identity("agent CSR is not a valid PKCS#10 request"))?;
    let cn = csr
        .certification_request_info
        .subject
        .iter_attributes()
        .find(|attr| attr.attr_type().to_id_string() == "2.5.4.3")
        .and_then(|attr| attr.as_str().ok())
        .ok_or_else(|| AgentError::identity("agent CSR has no common name"))?;
    Ok(cn.to_string())
}

fn existing_cert_absent(identity_dir: &Path) -> Result<(), AgentError> {
    match fs::symlink_metadata(identity_dir.join(IDENTITY_CERT_FILE)) {
        Ok(_) => Err(AgentError::identity(
            "agent certificate already installed; refusing to enroll over an existing identity",
        )),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(AgentError::identity(format!(
            "cannot inspect agent certificate: {}",
            error.kind()
        ))),
    }
}

pub(crate) fn validate_identity_dir(identity_dir: &Path) -> Result<(), AgentError> {
    let metadata = fs::symlink_metadata(identity_dir).map_err(|error| {
        AgentError::identity(format!("cannot stat identity directory: {}", error.kind()))
    })?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(AgentError::identity(
            "identity directory must be a real directory, not a symlink or file",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = metadata.permissions().mode() & 0o777;
        if mode != 0o700 {
            return Err(AgentError::identity(format!(
                "identity directory permissions {mode:04o} are unsafe; require 0700"
            )));
        }
    }
    Ok(())
}

fn write_public_file(dir: &Path, name: &str, contents: &str) -> Result<PathBuf, AgentError> {
    let path = dir.join(name);
    match fs::symlink_metadata(&path) {
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_file() => {
            return Err(AgentError::identity(format!(
                "{name} must be a regular non-symlink file"
            )))
        }
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(AgentError::identity(format!(
                "cannot inspect {name}: {}",
                error.kind()
            )))
        }
    }
    let tmp = dir.join(format!(
        ".{name}.tmp-{}-{}",
        std::process::id(),
        unique_counter()
    ));
    {
        use std::io::Write;
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o644);
        }
        let mut file = options.open(&tmp).map_err(|error| {
            AgentError::identity(format!("cannot write {name}: {}", error.kind()))
        })?;
        file.write_all(contents.as_bytes())
            .and_then(|_| file.sync_all())
            .map_err(|error| {
                AgentError::identity(format!("cannot write {name}: {}", error.kind()))
            })?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Err(error) = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o644)) {
            if fs::remove_file(&tmp).is_err() {
                // Best-effort cleanup.
            }
            return Err(AgentError::identity(format!(
                "cannot set {name} permissions: {}",
                error.kind()
            )));
        }
    }
    if let Err(error) = fs::rename(&tmp, &path) {
        if fs::remove_file(&tmp).is_err() {
            // Best-effort cleanup.
        }
        return Err(AgentError::identity(format!(
            "cannot install {name}: {}",
            error.kind()
        )));
    }
    Ok(path)
}

fn unique_counter() -> u64 {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    COUNTER.fetch_add(1, Ordering::Relaxed)
}

fn validate_response(
    response: &EnrollResponseBody,
    expected_context: &str,
    expected_host_fingerprint: &str,
    expected_agent_id: &str,
    key_pem: &str,
    enroll_ca_pem: &str,
) -> Result<super::identity::VerifiedClientIdentity, AgentError> {
    if !response.ok {
        return Err(AgentError::protocol(
            "enrollment response did not report success",
        ));
    }
    if response.context_id != expected_context {
        return Err(AgentError::identity(
            "enrollment response context does not match the request",
        ));
    }
    if response.host_fingerprint != expected_host_fingerprint {
        return Err(AgentError::identity(
            "enrollment response host fingerprint does not match",
        ));
    }
    if response.agent_id != expected_agent_id {
        return Err(AgentError::identity(
            "enrollment response agent id does not match the local CSR",
        ));
    }
    if response.enrollment_id.is_empty() || response.enrollment_id.len() > 128 {
        return Err(AgentError::identity(
            "enrollment response has an invalid enrollment id",
        ));
    }
    let server_ca_expected = first_cert_der(enroll_ca_pem)?;
    let server_ca_returned = first_cert_der(&response.server_ca_certificate_pem)?;
    if sha256_hex(&server_ca_expected) != sha256_hex(&server_ca_returned) {
        return Err(AgentError::identity(
            "enrollment server returned an unexpected server trust CA",
        ));
    }
    let verified = verify_client_certificate(
        &response.certificate_pem,
        key_pem,
        &response.client_ca_certificate_pem,
    )?;
    if verified.cert_sha256 != response.certificate_sha256.to_ascii_lowercase() {
        return Err(AgentError::identity(
            "enrollment response certificate fingerprint does not match the issued certificate",
        ));
    }
    if verified.not_before_unix != response.not_before_unix
        || verified.not_after_unix != response.not_after_unix
    {
        return Err(AgentError::identity(
            "enrollment response certificate validity does not match the issued certificate",
        ));
    }
    Ok(verified)
}

fn first_cert_der(pem: &str) -> Result<Vec<u8>, AgentError> {
    let (_, block) = parse_x509_pem(pem.as_bytes())
        .map_err(|_| AgentError::identity("certificate is not valid PEM"))?;
    if block.label != "CERTIFICATE" {
        return Err(AgentError::identity(
            "certificate PEM has an unexpected label",
        ));
    }
    Ok(block.contents)
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex_lower(&Sha256::digest(bytes))
}

fn classify_enroll_transport(error: &reqwest::Error) -> AgentError {
    let text = error_chain(error);
    if error.is_connect() {
        if is_tls_failure(&text) {
            return AgentError::tls(format!(
                "enrollment TLS verification failed: {}",
                truncate(&text)
            ));
        }
        return AgentError::unavailable(format!(
            "enrollment server unavailable before the request was sent: {}",
            truncate(&text)
        ));
    }
    // Any error after the connection/handshake began may have delivered the
    // request. Only explicit handshake/certificate markers are classified as
    // a pre-request TLS failure; resets, close_notify, timeouts and body errors
    // must be reported as an unknown enrollment outcome, never as failure.
    let lower = text.to_ascii_lowercase();
    const HANDSHAKE_MARKERS: &[&str] = &[
        "certificate",
        "handshake",
        "unknown issuer",
        "unknown ca",
        "not valid for",
        "hostname",
        "invalid peer",
        "bad cert",
        "application protocol",
        "alpn",
    ];
    if HANDSHAKE_MARKERS
        .iter()
        .any(|marker| lower.contains(marker))
    {
        return AgentError::tls(format!(
            "enrollment TLS verification failed: {}",
            truncate(&text)
        ));
    }
    AgentError::enroll_unknown(format!(
        "enrollment outcome unknown: the request may have reached the server and the token may be consumed; check `eq-agent-ca enrollment show --token-id <id>` before retrying; no automatic retry: {}",
        truncate(&text)
    ))
}

fn truncate(value: &str) -> String {
    let clean = value.replace(['\n', '\r'], " ");
    if clean.len() <= 384 {
        return clean;
    }
    let mut end = 384;
    while !clean.is_char_boundary(end) {
        end = end.saturating_sub(1);
    }
    format!("{}... [truncated]", &clean[..end])
}

async fn read_bounded_body(response: &mut reqwest::Response, limit: usize) -> Result<Vec<u8>, ()> {
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|_| ())? {
        if body.len().saturating_add(chunk.len()) > limit {
            return Err(());
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

/// Enroll the local identity using an existing private key and CSR. Never
/// retries automatically; validates the HTTPS server against the explicit CA,
/// validates the returned certificate against the local key and client CA,
/// then installs it atomically without touching the private key.
pub async fn enroll_agent(config: &EnrollConfig) -> Result<EnrollReport, AgentError> {
    validate_identity_dir(&config.identity_dir)?;
    existing_cert_absent(&config.identity_dir)?;
    let token = read_token_file(&config.enroll_token_file)?;
    let (host_id, _) = resolve_host_id(config.host_id_file.as_deref())?;
    let host_fingerprint = fingerprint_from_host_id(&host_id);
    let (key_pem, csr_pem, agent_id) = csr_parts(&config.identity_dir)?;
    let enroll_ca_pem = read_public_file(&config.enroll_ca_file, "enrollment server CA")?;
    let ca_certs = reqwest::Certificate::from_pem_bundle(enroll_ca_pem.as_bytes())
        .map_err(|_| AgentError::config("enrollment server CA is not valid PEM"))?;
    if ca_certs.is_empty() {
        return Err(AgentError::config(
            "enrollment server CA contains no certificates",
        ));
    }
    let url = reqwest::Url::parse(&config.enroll_url)
        .map_err(|_| AgentError::config("enroll URL is not a valid URL"))?;
    let client = reqwest::Client::builder()
        .tls_backend_rustls()
        .https_only(true)
        .http2_prior_knowledge()
        .tls_certs_only(ca_certs)
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .connect_timeout(config.connect_timeout)
        .timeout(config.timeout)
        .build()
        .map_err(|error| {
            AgentError::config(format!(
                "cannot build enrollment TLS client: {}",
                truncate(&error.to_string())
            ))
        })?;
    let request_body = EnrollRequestBody {
        token: &token,
        context_id: &config.context_id,
        host_fingerprint: &host_fingerprint,
        csr_pem: &csr_pem,
    };
    let body_bytes = serde_json::to_vec(&request_body)
        .map_err(|_| AgentError::config("cannot encode enrollment request"))?;
    let mut response = client
        .post(url)
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .header(reqwest::header::ACCEPT, "application/json")
        .body(body_bytes)
        .send()
        .await
        .map_err(|error| classify_enroll_transport(&error))?;
    let status = response.status().as_u16();
    if !(200..=299).contains(&status) {
        let body = read_bounded_body(&mut response, MAX_ERROR_BYTES)
            .await
            .unwrap_or_default();
        let parsed: Option<ErrorBody> = serde_json::from_slice(&body).ok();
        let code = parsed
            .as_ref()
            .and_then(|value| value.code.clone())
            .filter(|value| !value.is_empty() && value.len() <= 64);
        let message = parsed
            .as_ref()
            .and_then(|value| value.message.clone())
            .filter(|value| !value.is_empty())
            .map(|value| truncate(&value))
            .unwrap_or_else(|| "enrollment server rejected the request".to_string());
        if parsed.as_ref().and_then(|value| value.retryable) == Some(true) {
            return Err(AgentError::enroll_unknown(format!(
                "enrollment outcome unknown (HTTP {status}, retryable error reported); check enrollment status before retrying: {message}"
            )));
        }
        return Err(AgentError::enroll_rejected(
            status,
            code,
            format!("enrollment rejected (HTTP {status}): {message}"),
        ));
    }
    if response.version() != reqwest::Version::HTTP_2 {
        return Err(AgentError::enroll_unknown(
            "enrollment response was not HTTP/2; outcome may be uncertain; check enrollment status before retrying",
        ));
    }
    let body = read_bounded_body(&mut response, MAX_RESPONSE_BYTES)
        .await
        .map_err(|_| {
            AgentError::enroll_unknown(
                "enrollment outcome unknown: HTTP 2xx response body could not be read; enrollment may have been issued; check enrollment status before retrying",
            )
        })?;
    let response: EnrollResponseBody = serde_json::from_slice(&body).map_err(|_| {
        AgentError::enroll_unknown(
            "enrollment outcome unknown: HTTP 2xx response was not valid enrollment data; enrollment may have been issued; check enrollment status before retrying",
        )
    })?;
    let verified = validate_response(
        &response,
        &config.context_id,
        &host_fingerprint,
        &agent_id,
        &key_pem,
        &enroll_ca_pem,
    )?;
    if verified.cert_sha256 != response.certificate_sha256.to_ascii_lowercase() {
        return Err(AgentError::identity(
            "enrollment response certificate fingerprint mismatch",
        ));
    }
    // Validate the response's serial agrees with the certificate metadata.
    let (_, cert_block) = parse_x509_pem(response.certificate_pem.as_bytes())
        .map_err(|_| AgentError::identity("issued certificate is not valid PEM"))?;
    let (_, cert) = x509_parser::parse_x509_certificate(&cert_block.contents)
        .map_err(|_| AgentError::identity("issued certificate is not valid X.509"))?;
    let serial_hex = hex_lower(cert.raw_serial()).to_ascii_uppercase();
    if serial_hex != response.serial_hex.to_ascii_uppercase() {
        return Err(AgentError::identity(
            "enrollment response serial does not match the issued certificate",
        ));
    }
    // Write public CA anchors, then atomically install the issued certificate
    // through the existing validated identity installer.
    let client_ca_path = write_public_file(
        &config.identity_dir,
        CLIENT_CA_FILE,
        &format!("{}\n", response.client_ca_certificate_pem.trim()),
    )?;
    let server_ca_path = write_public_file(
        &config.identity_dir,
        SERVER_CA_FILE,
        &format!("{}\n", response.server_ca_certificate_pem.trim()),
    )?;
    let tmp_cert = config.identity_dir.join(format!(
        ".enroll-cert.tmp-{}-{}",
        std::process::id(),
        unique_counter()
    ));
    let tmp_cert_pem = format!("{}\n", response.certificate_pem.trim());
    {
        use std::io::Write;
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o644);
        }
        let mut file = options.open(&tmp_cert).map_err(|error| {
            AgentError::identity(format!(
                "cannot write enrollment certificate: {}",
                error.kind()
            ))
        })?;
        if let Err(error) = file
            .write_all(tmp_cert_pem.as_bytes())
            .and_then(|_| file.sync_all())
        {
            if fs::remove_file(&tmp_cert).is_err() {
                // Best-effort cleanup.
            }
            return Err(AgentError::identity(format!(
                "cannot write enrollment certificate: {}",
                error.kind()
            )));
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp_cert, fs::Permissions::from_mode(0o644));
    }
    if let Err(error) =
        super::identity_install(&config.identity_dir, &tmp_cert, &client_ca_path, false)
    {
        if fs::remove_file(&tmp_cert).is_err() {
            // Best-effort cleanup.
        }
        return Err(error);
    }
    if fs::remove_file(&tmp_cert).is_err() {
        // The certificate is installed; a public temporary file is harmless.
    }
    Ok(EnrollReport {
        ok: true,
        agent: AgentInfo::current(),
        state: "enrolled",
        enrollment_id: response.enrollment_id,
        context_id: response.context_id,
        agent_id: response.agent_id,
        host_fingerprint,
        certificate_sha256: verified.cert_sha256,
        serial_hex,
        not_before_unix: verified.not_before_unix,
        not_after_unix: verified.not_after_unix,
        identity_dir: config.identity_dir.display().to_string(),
        cert_file: config
            .identity_dir
            .join(IDENTITY_CERT_FILE)
            .display()
            .to_string(),
        client_ca_file: client_ca_path.display().to_string(),
        server_ca_file: server_ca_path.display().to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ErrorKind;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    fn test_root(name: &str) -> PathBuf {
        let root =
            std::env::temp_dir().join(format!("eq-agent-enroll-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir(&root).expect("test root");
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).expect("chmod root");
        root
    }

    fn write_mode(path: &Path, content: &str, mode: u32) {
        fs::write(path, content).expect("write test file");
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).expect("chmod test file");
    }

    #[test]
    fn host_fingerprint_is_deterministic_and_domain_separated() {
        let root = test_root("host");
        let a = root.join("a");
        let b = root.join("b");
        write_mode(&a, "host-a-id\n", 0o600);
        write_mode(&b, "host-b-id\n", 0o600);
        let fa1 = host_fingerprint_report(Some(&a))
            .expect("fingerprint a")
            .host_fingerprint;
        let fa2 = host_fingerprint_report(Some(&a))
            .expect("fingerprint a2")
            .host_fingerprint;
        let fb = host_fingerprint_report(Some(&b))
            .expect("fingerprint b")
            .host_fingerprint;
        assert_eq!(fa1, fa2);
        assert_ne!(fa1, fb);
        assert_eq!(fa1.len(), 64);
        assert!(fa1.chars().all(|ch| ch.is_ascii_hexdigit()));
        assert_ne!(fa1, hex_lower(&Sha256::digest(b"host-a-id")));
        write_mode(&a, "   \n", 0o600);
        assert!(host_fingerprint_report(Some(&a)).is_err());
        let symlink = root.join("link");
        #[cfg(unix)]
        std::os::unix::fs::symlink(&b, &symlink).expect("symlink");
        assert!(host_fingerprint_report(Some(&symlink)).is_err());
        fs::remove_dir_all(&root).expect("cleanup");
    }

    #[test]
    fn token_file_requires_private_permissions_and_shape() {
        let root = test_root("token");
        let path = root.join("token");
        let valid = format!("eqt1.{}.{}\n", "a".repeat(32), "B".repeat(43));
        write_mode(&path, &valid, 0o644);
        let error = read_token_file(&path).expect_err("0644 rejected");
        assert_eq!(error.kind, ErrorKind::TokenFile);
        assert!(!format!("{error:?}").contains(&valid));
        write_mode(&path, &valid, 0o600);
        assert_eq!(read_token_file(&path).expect("valid token"), valid.trim());
        write_mode(&path, "not-a-token\n", 0o600);
        let error = read_token_file(&path).expect_err("malformed rejected");
        assert_eq!(error.kind, ErrorKind::TokenFile);
        assert!(!error.to_string().contains("not-a-token"));
        write_mode(&path, "eqt1.xyz.AAA\n", 0o600);
        assert!(read_token_file(&path).is_err());
        fs::remove_dir_all(&root).expect("cleanup");
    }

    #[test]
    fn enroll_config_rejects_unsafe_urls_and_limits() {
        let root = test_root("config");
        let ca = root.join("ca.crt");
        let token = root.join("token");
        let identity = root.join("id");
        let ok = EnrollConfig::new(
            "https://localhost:8443/v1/agent/enroll",
            &ca,
            &token,
            "ctx-w2",
            None,
            &identity,
            5000,
            1500,
        )
        .expect("valid config");
        assert_eq!(ok.timeout, Duration::from_millis(5000));
        for url in [
            "http://localhost:8443/v1/agent/enroll",
            "https://localhost:8443/v1/agent/enroll?token=secret",
            "https://localhost:8443/v1/agent/enroll#frag",
            "https://user:pass@localhost:8443/v1/agent/enroll",
            "https://localhost:8443/v1/other",
        ] {
            assert!(
                EnrollConfig::new(url, &ca, &token, "ctx-w2", None, &identity, 5000, 1500).is_err(),
                "{url}"
            );
        }
        assert!(EnrollConfig::new(
            "https://localhost:8443/v1/agent/enroll",
            &ca,
            &token,
            "bad context",
            None,
            &identity,
            5000,
            1500
        )
        .is_err());
        assert!(EnrollConfig::new(
            "https://localhost:8443/v1/agent/enroll",
            &ca,
            &token,
            "ctx-w2",
            None,
            &identity,
            0,
            1500
        )
        .is_err());
        assert!(EnrollConfig::new(
            "https://localhost:8443/v1/agent/enroll",
            &ca,
            &token,
            "ctx-w2",
            None,
            &identity,
            5000,
            0
        )
        .is_err());
        assert!(EnrollConfig::new(
            "https://localhost:8443/v1/agent/enroll",
            &ca,
            &token,
            "ctx-w2",
            None,
            &identity,
            120_001,
            1500
        )
        .is_err());
        fs::remove_dir_all(&root).expect("cleanup");
    }

    #[test]
    fn csr_must_match_local_private_key_and_leaves_key_untouched() {
        let root = test_root("csr");
        let identity = root.join("identity");
        fs::create_dir(&identity).expect("identity");
        fs::set_permissions(&identity, fs::Permissions::from_mode(0o700)).expect("chmod identity");
        let key = KeyPair::generate().expect("key");
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).expect("params");
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "csr-agent");
        let csr = params.serialize_request(&key).expect("csr");
        let key_path = identity.join(IDENTITY_KEY_FILE);
        let csr_path = identity.join(IDENTITY_CSR_FILE);
        write_mode(&key_path, &key.serialize_pem(), 0o600);
        write_mode(&csr_path, &csr.pem().expect("pem"), 0o644);
        let before = fs::read_to_string(&key_path).expect("key before");
        let (key_out, _csr_out, agent_id) = csr_parts(&identity).expect("matching csr/key");
        assert_eq!(agent_id, "csr-agent");
        assert_eq!(key_out, before);
        assert_eq!(fs::read_to_string(&key_path).expect("key after"), before);
        // A different local key must not be accepted for the existing CSR.
        let other = KeyPair::generate().expect("other key");
        write_mode(&key_path, &other.serialize_pem(), 0o600);
        let error = csr_parts(&identity).expect_err("key mismatch");
        assert_eq!(error.kind, ErrorKind::Identity);
        assert!(!error.to_string().contains("PRIVATE KEY"));
        fs::remove_dir_all(&root).expect("cleanup");
    }

    #[test]
    fn new_enrollment_error_kinds_map_to_distinct_states_and_exits() {
        let rejected = AgentError::enroll_rejected(409, Some("token_consumed".into()), "used");
        assert_eq!(rejected.kind, ErrorKind::EnrollRejected);
        assert_eq!(rejected.exit_code, 4);
        assert_eq!(rejected.state(), "enrollment_rejected");
        assert!(!rejected.is_retryable());
        let unknown = AgentError::enroll_unknown("outcome unknown; no retry");
        assert_eq!(unknown.kind, ErrorKind::EnrollUnknown);
        assert_eq!(unknown.exit_code, 3);
        assert_eq!(unknown.state(), "enrollment_unknown");
        assert!(!unknown.is_retryable());
    }
}
