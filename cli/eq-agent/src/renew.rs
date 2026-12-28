/*
 * Copyright 2026 Antonio Cantallops Alba
 * Licensed under the Apache License, Version 2.0.
 */
//! W2-09 automatic leaf renewal (`AGT-02`): same key and CSR, authenticated
//! with the current client certificate over the mTLS control listener.
//!
//! The agent decides whether renewal is due from its local certificate
//! lifetime (`--renew-before-seconds`, default 30 days). The CA independently
//! enforces its renewal window. An invalid or unverified candidate never
//! replaces the active `agent.crt`: validation happens before the atomic
//! install, and the CA keeps the previous leaf authorized as an overlap so a
//! lost response can be retried with the old identity. Key rotation and CA
//! rotation are separate operations and are not performed here.

use super::enroll::validate_identity_dir;
use super::identity::{
    load_identity_key_file, read_public_file, verify_client_certificate, IDENTITY_CERT_FILE,
    IDENTITY_CSR_FILE, IDENTITY_KEY_FILE,
};
use super::remote::error_chain;
use super::{AgentError, AgentInfo, ErrorKind};
use rcgen::{CertificateSigningRequestParams, KeyPair, PublicKeyData};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use x509_parser::certification_request::X509CertificationRequest;
use x509_parser::extensions::GeneralName;
use x509_parser::parse_x509_certificate;
use x509_parser::pem::parse_x509_pem;
use x509_parser::prelude::FromDer;

pub const RENEW_PATH: &str = "/v1/control/renew";
/// Default local decision window: renew when the leaf expires within 30 days.
pub const DEFAULT_RENEW_BEFORE_SECONDS: i64 = 30 * 86_400;
/// The CA rejects renewals before this window. The agent default matches it.
pub const MAX_RENEW_BEFORE_SECONDS: i64 = 30 * 86_400;
/// Minimum configured local renewal lead.
pub const MIN_RENEW_BEFORE_SECONDS: i64 = 60;
/// Default bounded attempts for transient failures.
pub const DEFAULT_RENEW_MAX_ATTEMPTS: u32 = 3;
/// Upper bound for bounded attempts.
pub const MAX_RENEW_MAX_ATTEMPTS: u32 = 10;
/// Default wait before retrying a transient failure.
pub const DEFAULT_RENEW_RETRY_BACKOFF_MS: u64 = 250;
/// Upper bound for the per-attempt retry wait.
pub const MAX_RENEW_RETRY_BACKOFF_MS: u64 = 5_000;
const MAX_CERT_PEM_BYTES: usize = 128 * 1024;
const MAX_RESPONSE_BYTES: usize = 128 * 1024;
const MAX_ERROR_BYTES: usize = 8 * 1024;
static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Validated renewal configuration. It contains paths and timing only; key
/// bytes are read per request and never retained in this struct.
#[derive(Clone, Debug)]
pub struct RenewConfig {
    pub renew_url: String,
    pub renew_ca_file: PathBuf,
    pub identity_dir: PathBuf,
    pub renew_before_seconds: i64,
    pub max_attempts: u32,
    pub retry_backoff_ms: u64,
    pub request_timeout: Duration,
    pub connect_timeout: Duration,
}

impl RenewConfig {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        renew_url: impl Into<String>,
        renew_ca_file: impl Into<PathBuf>,
        identity_dir: impl Into<PathBuf>,
        renew_before_seconds: i64,
        max_attempts: u32,
        retry_backoff_ms: u64,
        timeout_ms: u64,
        connect_timeout_ms: u64,
    ) -> Result<Self, AgentError> {
        let raw_url = renew_url.into();
        let parsed = reqwest::Url::parse(&raw_url)
            .map_err(|_| AgentError::config("renew URL is not a valid URL"))?;
        if parsed.scheme() != "https" {
            return Err(AgentError::config(
                "renew URL must use https://; plaintext HTTP is not allowed",
            ));
        }
        if parsed.host_str().is_none() {
            return Err(AgentError::config("renew URL must include a host"));
        }
        if !parsed.username().is_empty() || parsed.password().is_some() {
            return Err(AgentError::config(
                "renew URL must not contain userinfo credentials",
            ));
        }
        if parsed.query().is_some() || parsed.fragment().is_some() {
            return Err(AgentError::config(
                "renew URL must not contain a query string or fragment",
            ));
        }
        if parsed.path() != RENEW_PATH {
            return Err(AgentError::config(format!(
                "renew URL path must be {RENEW_PATH}"
            )));
        }
        let ca = renew_ca_file.into();
        let identity_dir = identity_dir.into();
        if ca.as_os_str().is_empty() || identity_dir.as_os_str().is_empty() {
            return Err(AgentError::config(
                "renew CA and identity directory paths must not be empty",
            ));
        }
        if !(MIN_RENEW_BEFORE_SECONDS..=MAX_RENEW_BEFORE_SECONDS).contains(&renew_before_seconds) {
            return Err(AgentError::config(format!(
                "renew-before-seconds must be between {MIN_RENEW_BEFORE_SECONDS} and {MAX_RENEW_BEFORE_SECONDS}"
            )));
        }
        if max_attempts == 0 || max_attempts > MAX_RENEW_MAX_ATTEMPTS {
            return Err(AgentError::config(format!(
                "renew max-attempts must be between 1 and {MAX_RENEW_MAX_ATTEMPTS}"
            )));
        }
        if retry_backoff_ms > MAX_RENEW_RETRY_BACKOFF_MS {
            return Err(AgentError::config(format!(
                "renew retry-backoff-ms must be between 0 and {MAX_RENEW_RETRY_BACKOFF_MS}"
            )));
        }
        if timeout_ms == 0 || timeout_ms > 120_000 {
            return Err(AgentError::config(
                "renew timeout-ms must be between 1 and 120000",
            ));
        }
        if connect_timeout_ms == 0 || connect_timeout_ms > 30_000 {
            return Err(AgentError::config(
                "renew connect-timeout-ms must be between 1 and 30000",
            ));
        }
        Ok(Self {
            renew_url: parsed.to_string(),
            renew_ca_file: ca,
            identity_dir,
            renew_before_seconds,
            max_attempts,
            retry_backoff_ms,
            request_timeout: Duration::from_millis(timeout_ms),
            connect_timeout: Duration::from_millis(connect_timeout_ms),
        })
    }
}

#[derive(Debug, Serialize)]
pub struct RenewReport {
    pub ok: bool,
    pub agent: AgentInfo,
    /// `renewed` or `not_due` (periodic invocations are safe).
    pub state: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enrollment_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub context_id: Option<String>,
    pub agent_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub previous_certificate_sha256: Option<String>,
    pub certificate_sha256: String,
    pub serial_hex: String,
    pub not_before_unix: i64,
    pub not_after_unix: i64,
    pub remaining_seconds: i64,
    pub renew_before_seconds: i64,
    pub attempts: u32,
    pub identity_dir: String,
    pub cert_file: String,
}

#[derive(Serialize)]
struct RenewRequestBody<'a> {
    csr_pem: &'a str,
    current_certificate_sha256: &'a str,
}

#[derive(Deserialize)]
struct RenewResponseBody {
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
    previous_certificate_sha256: String,
    renewed_at_unix: i64,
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

struct CurrentIdentity {
    cert_pem: String,
    key_pem: String,
    csr_pem: String,
    ca_pem: String,
    server_ca_pem: Option<String>,
    cert_sha256: String,
    serial_hex: String,
    not_before_unix: i64,
    not_after_unix: i64,
    agent_id: String,
}

#[derive(Debug)]
struct ValidatedCandidate {
    cert_sha256: String,
    serial_hex: String,
    not_before_unix: i64,
    not_after_unix: i64,
}

fn now_unix() -> Result<i64, AgentError> {
    let seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| AgentError::identity("system clock is before the Unix epoch"))?
        .as_secs();
    i64::try_from(seconds).map_err(|_| AgentError::identity("system clock is outside range"))
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(digest.len() * 2);
    for byte in digest {
        out.push_str(&format!("{byte:02x}"));
    }
    out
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

fn certificate_identity(cert: &x509_parser::certificate::X509Certificate<'_>) -> Option<String> {
    cert.subject()
        .iter_attributes()
        .find(|attr| attr.attr_type().to_id_string() == "2.5.4.3")
        .and_then(|attr| attr.as_str().ok())
        .map(ToString::to_string)
}

fn certificate_has_agent_san(
    cert: &x509_parser::certificate::X509Certificate<'_>,
    agent_id: &str,
) -> bool {
    let expected = format!("agent:{agent_id}");
    if let Ok(Some(san)) = cert.subject_alternative_name() {
        for name in &san.value.general_names {
            if let GeneralName::URI(uri) = name {
                if *uri == expected {
                    return true;
                }
            }
        }
    }
    false
}

fn certificate_serial_hex(cert: &x509_parser::certificate::X509Certificate<'_>) -> String {
    let mut out = String::with_capacity(cert.raw_serial().len() * 2);
    for byte in cert.raw_serial() {
        out.push_str(&format!("{byte:02X}"));
    }
    out
}

fn read_config_pem(path: &Path, label: &str) -> Result<String, AgentError> {
    let metadata = fs::symlink_metadata(path)
        .map_err(|error| AgentError::config(format!("cannot stat {label}: {}", error.kind())))?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(AgentError::config(format!(
            "{label} must be a regular non-symlink file"
        )));
    }
    if metadata.len() == 0 || metadata.len() > 64 * 1024 {
        return Err(AgentError::config(format!("{label} is empty or too large")));
    }
    fs::read_to_string(path)
        .map_err(|error| AgentError::config(format!("cannot read {label}: {}", error.kind())))
}

fn load_current_identity(dir: &Path) -> Result<CurrentIdentity, AgentError> {
    validate_identity_dir(dir)?;
    let cert_path = dir.join(IDENTITY_CERT_FILE);
    let csr_path = dir.join(IDENTITY_CSR_FILE);
    let key_path = dir.join(IDENTITY_KEY_FILE);
    let ca_path = dir.join(super::enroll::CLIENT_CA_FILE);
    let cert_pem = read_public_file(&cert_path, "agent certificate")?;
    if cert_pem.len() > MAX_CERT_PEM_BYTES {
        return Err(AgentError::identity("agent certificate is too large"));
    }
    let csr_pem = read_public_file(&csr_path, "agent CSR")?;
    if csr_pem.len() > 16 * 1024 {
        return Err(AgentError::identity("agent CSR is too large"));
    }
    let (_, key_pem) = load_identity_key_file(&key_path)?;
    let ca_pem = read_public_file(&ca_path, "client identity CA")?;
    let verified = verify_client_certificate(&cert_pem, &key_pem, &ca_pem)?;
    let csr = CertificateSigningRequestParams::from_pem(&csr_pem)
        .map_err(|_| AgentError::identity("agent CSR is not a valid signed PKCS#10 request"))?;
    let key_pair = KeyPair::from_pem(&key_pem)
        .map_err(|_| AgentError::private_key("agent private key is not a valid PEM key"))?;
    if csr.public_key.subject_public_key_info() != key_pair.subject_public_key_info() {
        return Err(AgentError::identity(
            "agent CSR does not match the local private key",
        ));
    }
    let csr_cn = csr_common_name(&csr_pem)?;
    let (_, cert_block) = parse_x509_pem(cert_pem.as_bytes())
        .map_err(|_| AgentError::identity("agent certificate is not valid PEM"))?;
    let (_, cert) = parse_x509_certificate(&cert_block.contents)
        .map_err(|_| AgentError::identity("agent certificate is not a valid X.509 certificate"))?;
    if certificate_identity(&cert).as_deref() != Some(csr_cn.as_str())
        || !certificate_has_agent_san(&cert, &csr_cn)
    {
        return Err(AgentError::identity(
            "agent certificate identity does not match the local CSR",
        ));
    }
    let server_ca_path = dir.join(super::enroll::SERVER_CA_FILE);
    let server_ca_pem = match fs::symlink_metadata(&server_ca_path) {
        Ok(metadata) if metadata.is_file() && !metadata.file_type().is_symlink() => {
            Some(read_public_file(&server_ca_path, "server CA certificate")?)
        }
        Ok(_) => {
            return Err(AgentError::identity(
                "server CA certificate must be a regular non-symlink file",
            ))
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => {
            return Err(AgentError::identity(format!(
                "cannot inspect server CA certificate: {}",
                error.kind()
            )))
        }
    };
    Ok(CurrentIdentity {
        cert_pem,
        key_pem,
        csr_pem,
        ca_pem,
        server_ca_pem,
        cert_sha256: verified.cert_sha256,
        serial_hex: certificate_serial_hex(&cert),
        not_before_unix: verified.not_before_unix,
        not_after_unix: verified.not_after_unix,
        agent_id: csr_cn,
    })
}

/// Local decision: renewal is attempted when the leaf expires within the
/// configured lead. Periodic invocations outside the window are no-ops.
pub fn renewal_due(not_after_unix: i64, now_unix: i64, renew_before_seconds: i64) -> bool {
    let remaining = not_after_unix.saturating_sub(now_unix);
    remaining > 0 && remaining <= renew_before_seconds
}

fn renew_error(status: u16, code: Option<String>, message: impl Into<String>) -> AgentError {
    let message = message.into();
    let lower = message.to_ascii_lowercase();
    let _ = lower;
    match status {
        408 => AgentError::unavailable(format!("renew request timeout (HTTP {status}): {message}")),
        429 => AgentError::renew_rejected(
            status,
            code,
            format!("renewal rate limited (HTTP {status}): {message}"),
        ),
        500..=599 => {
            AgentError::unavailable(format!("renew server error (HTTP {status}): {message}"))
        }
        _ => AgentError::renew_rejected(
            status,
            code,
            format!("renewal rejected (HTTP {status}): {message}"),
        ),
    }
}

fn is_renew_tls_verification_failure(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    const MARKERS: &[&str] = &[
        "certificate",
        "unknown issuer",
        "unknown ca",
        "not valid for",
        "hostname",
        "invalid peer",
        "bad cert",
        "peer sent no",
        "handshake failure",
        "no suitable signature",
        "signature algorithm",
        "application protocol",
        "alpn",
    ];
    MARKERS.iter().any(|marker| lower.contains(marker))
}

fn classify_transport(error: &reqwest::Error) -> AgentError {
    let text = error_chain(error);
    if error.is_timeout() {
        return AgentError::renew_unknown(format!("renew request timeout: {text}"));
    }
    if is_renew_tls_verification_failure(&text) {
        return AgentError::tls(format!("renew TLS failure: {text}"));
    }
    if error.is_connect() || text.to_ascii_lowercase().contains("connection") {
        return AgentError::unavailable(format!("renew server unavailable: {text}"));
    }
    AgentError::protocol(format!("renew request failed: {text}"))
}

fn build_client(
    config: &RenewConfig,
    current: &CurrentIdentity,
    ca_pem: &str,
) -> Result<reqwest::Client, AgentError> {
    let ca_certs = reqwest::Certificate::from_pem_bundle(ca_pem.as_bytes())
        .map_err(|_| AgentError::config("renew CA file is not valid PEM"))?;
    if ca_certs.is_empty() {
        return Err(AgentError::config("renew CA file contains no certificates"));
    }
    let mut identity_pem =
        String::with_capacity(current.cert_pem.len() + current.key_pem.len() + 2);
    identity_pem.push_str(&current.cert_pem);
    identity_pem.push('\n');
    identity_pem.push_str(&current.key_pem);
    let identity = reqwest::Identity::from_pem(identity_pem.as_bytes())
        .map_err(|_| AgentError::identity("agent certificate/private key is not valid PEM"))?;
    reqwest::Client::builder()
        .tls_backend_rustls()
        .https_only(true)
        .http2_prior_knowledge()
        .tls_certs_only(ca_certs)
        .identity(identity)
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .connect_timeout(config.connect_timeout)
        .timeout(config.request_timeout)
        .build()
        .map_err(|error| {
            AgentError::config(format!(
                "cannot build renewal TLS client: {}",
                error_chain(&error)
            ))
        })
}

async fn read_bounded(
    response: &mut reqwest::Response,
    limit: usize,
) -> Result<Vec<u8>, AgentError> {
    if let Some(length) = response.content_length() {
        if length > limit as u64 {
            return Err(AgentError::protocol(format!(
                "renew response body exceeds {limit} bytes"
            )));
        }
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|error| {
        AgentError::renew_unknown(format!(
            "renew response body read failed: {}",
            error_chain(&error)
        ))
    })? {
        if body.len().saturating_add(chunk.len()) > limit {
            return Err(AgentError::protocol(format!(
                "renew response body exceeds {limit} bytes"
            )));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

fn validate_candidate(
    response: &RenewResponseBody,
    current: &CurrentIdentity,
    local_agent_ca_pem: &str,
    local_server_ca_pem: Option<&str>,
) -> Result<ValidatedCandidate, AgentError> {
    if !response.ok {
        return Err(AgentError::identity(
            "renewal response did not report success",
        ));
    }
    if response.enrollment_id.is_empty()
        || response.enrollment_id.len() > 128
        || response.context_id.is_empty()
        || response.host_fingerprint.is_empty()
        || response.renewed_at_unix <= 0
    {
        return Err(AgentError::identity(
            "renewal response has invalid enrollment metadata",
        ));
    }
    if response.agent_id != current.agent_id {
        return Err(AgentError::identity(
            "renewal response agent id does not match the current identity",
        ));
    }
    if !response
        .previous_certificate_sha256
        .eq_ignore_ascii_case(&current.cert_sha256)
    {
        return Err(AgentError::identity(
            "renewal response does not bind the previous certificate to the active identity",
        ));
    }
    let agent_ca_expected = first_cert_der(local_agent_ca_pem)?;
    let agent_ca_returned = first_cert_der(&response.client_ca_certificate_pem)?;
    if sha256_hex(&agent_ca_expected) != sha256_hex(&agent_ca_returned) {
        return Err(AgentError::identity(
            "renewal server returned an unexpected client identity CA",
        ));
    }
    if let Some(local_server_ca) = local_server_ca_pem {
        let expected = first_cert_der(local_server_ca)?;
        let returned = first_cert_der(&response.server_ca_certificate_pem)?;
        if sha256_hex(&expected) != sha256_hex(&returned) {
            return Err(AgentError::identity(
                "renewal server returned an unexpected server trust CA",
            ));
        }
    }
    let verified =
        verify_client_certificate(&response.certificate_pem, &current.key_pem, &current.ca_pem)?;
    if verified.cert_sha256 != response.certificate_sha256.to_ascii_lowercase() {
        return Err(AgentError::identity(
            "renewal response certificate fingerprint does not match the issued certificate",
        ));
    }
    let (_, cert_block) = parse_x509_pem(response.certificate_pem.as_bytes())
        .map_err(|_| AgentError::identity("renewed certificate is not valid PEM"))?;
    let (_, cert) = parse_x509_certificate(&cert_block.contents).map_err(|_| {
        AgentError::identity("renewed certificate is not a valid X.509 certificate")
    })?;
    if certificate_identity(&cert).as_deref() != Some(current.agent_id.as_str())
        || !certificate_has_agent_san(&cert, &current.agent_id)
    {
        return Err(AgentError::identity(
            "renewed certificate identity does not match the active agent identity",
        ));
    }
    let serial_hex = certificate_serial_hex(&cert);
    if !serial_hex.eq_ignore_ascii_case(&response.serial_hex)
        || verified.not_before_unix != response.not_before_unix
        || verified.not_after_unix != response.not_after_unix
    {
        return Err(AgentError::identity(
            "renewal response metadata does not match the issued certificate",
        ));
    }
    if serial_hex.eq_ignore_ascii_case(&current.serial_hex) {
        return Err(AgentError::identity(
            "renewal candidate does not have a new serial number",
        ));
    }
    if verified.not_after_unix < current.not_after_unix {
        return Err(AgentError::identity(
            "renewal candidate does not extend the certificate lifetime",
        ));
    }
    Ok(ValidatedCandidate {
        cert_sha256: verified.cert_sha256,
        serial_hex,
        not_before_unix: verified.not_before_unix,
        not_after_unix: verified.not_after_unix,
    })
}

fn install_candidate(dir: &Path, cert_pem: &str) -> Result<String, AgentError> {
    let ca_path = dir.join(super::enroll::CLIENT_CA_FILE);
    let tmp_path = dir.join(format!(
        ".renew-cert.tmp-{}-{}",
        std::process::id(),
        TEMP_COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    let normalized = format!("{}\n", cert_pem.trim());
    {
        use std::io::Write;
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o644);
        }
        let mut file = options.open(&tmp_path).map_err(|error| {
            AgentError::identity(format!("cannot write renewal candidate: {}", error.kind()))
        })?;
        file.write_all(normalized.as_bytes())
            .and_then(|_| file.sync_all())
            .map_err(|error| {
                AgentError::identity(format!("cannot write renewal candidate: {}", error.kind()))
            })?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Err(error) = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o644)) {
            let _ = fs::remove_file(&tmp_path);
            return Err(AgentError::identity(format!(
                "cannot set renewal candidate permissions: {}",
                error.kind()
            )));
        }
    }
    let result = super::identity::identity_install(dir, &tmp_path, &ca_path, true);
    if fs::remove_file(&tmp_path).is_err() {
        // Public temp file; harmless if already renamed/removed.
    }
    result.map(|report| report.cert_sha256)
}

fn is_retryable_renewal(error: &AgentError) -> bool {
    error.is_retryable() || error.kind == ErrorKind::RenewUnknown
}

async fn attempt_renewal(
    config: &RenewConfig,
    current: &CurrentIdentity,
    ca_pem: &str,
) -> Result<RenewResponseBody, AgentError> {
    let client = build_client(config, current, ca_pem)?;
    let body = RenewRequestBody {
        csr_pem: &current.csr_pem,
        current_certificate_sha256: &current.cert_sha256,
    };
    let body_bytes = serde_json::to_vec(&body)
        .map_err(|_| AgentError::config("cannot encode renewal request"))?;
    let mut response = client
        .post(&config.renew_url)
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .header(reqwest::header::ACCEPT, "application/json")
        .body(body_bytes)
        .send()
        .await
        .map_err(|error| classify_transport(&error))?;
    let status = response.status().as_u16();
    if !(200..=299).contains(&status) {
        let body = read_bounded(&mut response, MAX_ERROR_BYTES)
            .await
            .unwrap_or_default();
        let parsed: Option<ErrorBody> = serde_json::from_slice(&body).ok();
        let code = parsed
            .as_ref()
            .and_then(|value| value.code.clone())
            .filter(|value| !value.is_empty() && value.len() <= 64);
        let retryable = parsed
            .as_ref()
            .and_then(|value| value.retryable)
            .unwrap_or(false);
        let message = parsed
            .as_ref()
            .and_then(|value| value.message.clone())
            .filter(|value| !value.is_empty())
            .map(|value| {
                let clean = value.replace(['\n', '\r'], " ");
                if clean.len() > 512 {
                    format!("{}...", &clean[..512])
                } else {
                    clean
                }
            })
            .unwrap_or_else(|| "renewal server rejected the request".to_string());
        if retryable {
            return Err(AgentError::unavailable(format!(
                "renew server reported a retryable error (HTTP {status}): {message}"
            )));
        }
        return Err(renew_error(status, code, message));
    }
    if response.version() != reqwest::Version::HTTP_2 {
        return Err(AgentError::protocol(
            "renewal response was not HTTP/2 over ALPN h2",
        ));
    }
    let body = read_bounded(&mut response, MAX_RESPONSE_BYTES)
        .await
        .map_err(|error| match error.kind {
            ErrorKind::Protocol => error,
            _ => AgentError::renew_unknown(error.message),
        })?;
    let parsed: RenewResponseBody = serde_json::from_slice(&body)
        .map_err(|_| AgentError::protocol("renewal response was not valid renewal data"))?;
    Ok(parsed)
}

/// Perform a renewal attempt when due. Outside the local renewal window this is
/// a successful no-op (`state=not_due`, no network request). When due, POSTs to
/// the mTLS control endpoint, validates the candidate, and installs it
/// atomically. Transient failures are retried with bounded attempts; rejected
/// identities, invalid candidates and protocol errors are not retried and leave
/// the active identity untouched.
pub async fn renew_agent(config: &RenewConfig) -> Result<RenewReport, AgentError> {
    let current = load_current_identity(&config.identity_dir)?;
    let now = now_unix()?;
    let remaining = current.not_after_unix.saturating_sub(now);
    if remaining <= 0 {
        return Err(AgentError::identity(
            "agent certificate is already expired; enroll again",
        ));
    }
    let cert_file = config.identity_dir.join(IDENTITY_CERT_FILE);
    if !renewal_due(current.not_after_unix, now, config.renew_before_seconds) {
        return Ok(RenewReport {
            ok: true,
            agent: AgentInfo::current(),
            state: "not_due",
            enrollment_id: None,
            context_id: None,
            agent_id: current.agent_id,
            previous_certificate_sha256: None,
            certificate_sha256: current.cert_sha256,
            serial_hex: current.serial_hex,
            not_before_unix: current.not_before_unix,
            not_after_unix: current.not_after_unix,
            remaining_seconds: remaining,
            renew_before_seconds: config.renew_before_seconds,
            attempts: 0,
            identity_dir: config.identity_dir.display().to_string(),
            cert_file: cert_file.display().to_string(),
        });
    }
    let ca_pem = read_config_pem(&config.renew_ca_file, "renew CA file")?;
    let mut last_error: Option<AgentError> = None;
    for attempt in 1..=config.max_attempts {
        match attempt_renewal(config, &current, &ca_pem).await {
            Ok(response) => {
                let candidate = validate_candidate(
                    &response,
                    &current,
                    &current.ca_pem,
                    current.server_ca_pem.as_deref(),
                )?;
                let installed_sha =
                    install_candidate(&config.identity_dir, &response.certificate_pem)?;
                if !installed_sha.eq_ignore_ascii_case(&candidate.cert_sha256) {
                    return Err(AgentError::identity(
                        "installed certificate fingerprint does not match the validated candidate",
                    ));
                }
                let now_after = now_unix()?;
                let remaining_after = candidate.not_after_unix.saturating_sub(now_after);
                return Ok(RenewReport {
                    ok: true,
                    agent: AgentInfo::current(),
                    state: "renewed",
                    enrollment_id: Some(response.enrollment_id),
                    context_id: Some(response.context_id),
                    agent_id: response.agent_id,
                    previous_certificate_sha256: Some(response.previous_certificate_sha256),
                    certificate_sha256: candidate.cert_sha256,
                    serial_hex: candidate.serial_hex,
                    not_before_unix: candidate.not_before_unix,
                    not_after_unix: candidate.not_after_unix,
                    remaining_seconds: remaining_after,
                    renew_before_seconds: config.renew_before_seconds,
                    attempts: attempt,
                    identity_dir: config.identity_dir.display().to_string(),
                    cert_file: cert_file.display().to_string(),
                });
            }
            Err(error) if is_retryable_renewal(&error) => {
                if attempt >= config.max_attempts {
                    last_error = Some(error);
                    break;
                }
                last_error = Some(error);
                let backoff = config.retry_backoff_ms.saturating_mul(u64::from(attempt));
                if backoff > 0 {
                    tokio::time::sleep(Duration::from_millis(backoff)).await;
                }
            }
            Err(error) => return Err(error),
        }
    }
    let mut error = last_error
        .unwrap_or_else(|| AgentError::unavailable("renewal failed after the configured attempts"));
    error.message = format!(
        "renewal failed after {} attempt(s): {}",
        config.max_attempts, error.message
    );
    Err(error)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyUsagePurpose};

    #[test]
    fn config_rejects_unsafe_urls_and_bounds() {
        let ca = PathBuf::from("/tmp/ca.pem");
        let id = PathBuf::from("/tmp/id");
        assert!(RenewConfig::new(
            "https://localhost:9443/v1/control/renew",
            &ca,
            &id,
            30 * 86_400,
            3,
            250,
            5000,
            1500
        )
        .is_ok());
        for url in [
            "http://localhost:9443/v1/control/renew",
            "https://localhost:9443/v1/control/renew?token=x",
            "https://user:pass@localhost:9443/v1/control/renew",
            "https://localhost:9443/v1/control/ping",
        ] {
            assert!(RenewConfig::new(url, &ca, &id, 30 * 86_400, 3, 250, 5000, 1500).is_err());
        }
        assert!(RenewConfig::new(
            "https://localhost:9443/v1/control/renew",
            &ca,
            &id,
            59,
            3,
            250,
            5000,
            1500
        )
        .is_err());
        assert!(RenewConfig::new(
            "https://localhost:9443/v1/control/renew",
            &ca,
            &id,
            30 * 86_400,
            0,
            250,
            5000,
            1500
        )
        .is_err());
        assert!(RenewConfig::new(
            "https://localhost:9443/v1/control/renew",
            &ca,
            &id,
            30 * 86_400,
            3,
            5001,
            5000,
            1500
        )
        .is_err());
    }

    #[test]
    fn renewal_decision_uses_remaining_lifetime_and_lead() {
        let now = 1_000_000;
        assert!(renewal_due(now + 100, now, 600));
        assert!(renewal_due(now + 600, now, 600));
        assert!(!renewal_due(now + 601, now, 600));
        assert!(!renewal_due(now, now, 600));
        assert!(!renewal_due(now - 1, now, 600));
    }

    fn make_ca() -> (String, String) {
        let key = KeyPair::generate().expect("ca key");
        let mut params = CertificateParams::new(Vec::<String>::new()).expect("params");
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let cert = params.self_signed(&key).expect("ca cert");
        (key.serialize_pem(), cert.pem())
    }

    fn make_cert(
        ca_key_pem: &str,
        ca_cert_pem: &str,
        key: &KeyPair,
        cn: &str,
        days: i64,
    ) -> String {
        let mut params = CertificateParams::new(Vec::<String>::new()).expect("params");
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, cn.to_string());
        let key_ca = KeyPair::from_pem(ca_key_pem).expect("ca key parse");
        let issuer = rcgen::Issuer::from_ca_cert_pem(ca_cert_pem, &key_ca).expect("issuer");
        params.is_ca = IsCa::NoCa;
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ClientAuth];
        params.subject_alt_names = vec![rcgen::SanType::URI(
            rcgen::string::Ia5String::try_from(format!("agent:{cn}")).expect("san"),
        )];
        let _ = days;
        params.not_before = rcgen::date_time_ymd(2020, 1, 1);
        params.not_after = rcgen::date_time_ymd(2099, 1, 1);
        params.serialize_request(key).expect("csr");
        let cert = params.signed_by(key, &issuer).expect("cert");
        cert.pem()
    }

    #[test]
    fn invalid_candidate_is_rejected_before_any_install() {
        let (ca_key, ca_cert) = make_ca();
        let key = KeyPair::generate().expect("agent key");
        let cert_pem = make_cert(&ca_key, &ca_cert, &key, "renew-agent", 1);
        let (_, cert_block) = parse_x509_pem(cert_pem.as_bytes()).expect("cert pem");
        let (_, parsed_cert) = parse_x509_certificate(&cert_block.contents).expect("cert x509");
        let not_before = parsed_cert.validity().not_before.timestamp();
        let not_after = parsed_cert.validity().not_after.timestamp();
        let current = CurrentIdentity {
            cert_pem: cert_pem.clone(),
            key_pem: key.serialize_pem(),
            csr_pem: {
                let mut p = CertificateParams::new(Vec::<String>::new()).expect("params");
                p.distinguished_name
                    .push(rcgen::DnType::CommonName, "renew-agent");
                p.serialize_request(&key)
                    .expect("csr")
                    .pem()
                    .expect("csr pem")
            },
            ca_pem: ca_cert.clone(),
            server_ca_pem: None,
            cert_sha256: sha256_hex(&first_cert_der(&cert_pem).expect("der")),
            serial_hex: {
                let (_, b) = parse_x509_pem(cert_pem.as_bytes()).expect("pem");
                let (_, c) = parse_x509_certificate(&b.contents).expect("x509");
                certificate_serial_hex(&c)
            },
            not_before_unix: not_before,
            not_after_unix: not_after,
            agent_id: "renew-agent".to_string(),
        };
        let response = RenewResponseBody {
            ok: true,
            enrollment_id: "e".repeat(32),
            context_id: "ctx".to_string(),
            agent_id: "renew-agent".to_string(),
            host_fingerprint: "f".repeat(64),
            certificate_pem: cert_pem.clone(),
            certificate_sha256: current.cert_sha256.clone(),
            serial_hex: current.serial_hex.clone(),
            not_before_unix: not_before,
            not_after_unix: not_after,
            previous_certificate_sha256: current.cert_sha256.clone(),
            renewed_at_unix: 1,
            client_ca_certificate_pem: ca_cert.clone(),
            server_ca_certificate_pem: ca_cert.clone(),
        };
        // Same serial/not_after as the current leaf: must be rejected as a
        // candidate, and the unit path performs no install.
        let error = validate_candidate(&response, &current, &ca_cert, None)
            .expect_err("same serial must be rejected");
        assert_eq!(error.kind, ErrorKind::Identity);
        assert!(error.message.contains("new serial"));
    }
}
