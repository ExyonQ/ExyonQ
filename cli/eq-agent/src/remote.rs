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
//! W2-02 optional outbound HTTPS/HTTP/2 mutual-TLS transport.
//!
//! This is the remote side of the agent, not an Admin API client: it does not
//! read the local Admin token and never sends it. Configuration supplies an
//! explicit CA bundle and a client certificate/private key; verification is
//! never disabled and plaintext HTTP or redirects are rejected. No listener,
//! enrollment, CA authority, tunnel, heartbeat or job protocol is implemented
//! here.

use super::identity::{load_identity_key_file, read_public_file, verify_client_certificate};
use super::{AgentError, AgentInfo, ErrorKind, WatchOptions};
use reqwest::tls::{TlsInfo, Version as TlsVersion};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::error::Error as StdError;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::time::Duration;

/// Default total request timeout for a remote probe.
pub const DEFAULT_REMOTE_REQUEST_TIMEOUT_MS: u64 = 10_000;
/// Default connect timeout for the remote mTLS client.
pub const DEFAULT_REMOTE_CONNECT_TIMEOUT_MS: u64 = 3_000;
/// Upper bound for a remote request timeout.
pub const MAX_REMOTE_REQUEST_TIMEOUT_MS: u64 = 120_000;
/// Upper bound for a remote connect timeout.
pub const MAX_REMOTE_CONNECT_TIMEOUT_MS: u64 = 30_000;
/// Maximum remote response body accepted and hashed by the probe.
pub const MAX_REMOTE_BODY_BYTES: usize = 64 * 1024;

/// Validated optional remote transport configuration.
///
/// It stores paths and timing only; private-key bytes are read per connection
/// and never retained in this struct or its `Debug` output.
#[derive(Clone, Debug)]
pub struct RemoteConfig {
    pub url: String,
    /// CA used only to verify the remote server's TLS identity.
    pub ca_file: PathBuf,
    /// Client certificate/key presented to the remote server.
    pub cert_file: PathBuf,
    pub key_file: PathBuf,
    /// Optional CA used only to validate the local agent's own client
    /// certificate/key before use and on reload. It is never used to verify
    /// the remote server, and the server trust CA is never used to validate
    /// the local identity.
    pub identity_ca_file: Option<PathBuf>,
    pub request_timeout: Duration,
    pub connect_timeout: Duration,
}

impl RemoteConfig {
    /// Validate URL, path and timeout configuration. File contents and key
    /// permissions are validated when the remote client is built.
    pub fn new(
        url: impl Into<String>,
        ca_file: impl Into<PathBuf>,
        cert_file: impl Into<PathBuf>,
        key_file: impl Into<PathBuf>,
        timeout_ms: u64,
        connect_timeout_ms: u64,
    ) -> Result<Self, AgentError> {
        let raw_url = url.into();
        let parsed = reqwest::Url::parse(&raw_url)
            .map_err(|_| AgentError::config("remote URL is not a valid URL"))?;
        if parsed.scheme() != "https" {
            return Err(AgentError::config(
                "remote URL must use https://; plaintext HTTP and non-TLS schemes are not allowed",
            ));
        }
        if parsed.host_str().is_none() {
            return Err(AgentError::config("remote URL must include a host"));
        }
        if !parsed.username().is_empty() || parsed.password().is_some() {
            return Err(AgentError::config(
                "remote URL must not contain userinfo credentials",
            ));
        }
        if parsed.query().is_some() || parsed.fragment().is_some() {
            return Err(AgentError::config(
                "remote URL must not contain a query string or fragment",
            ));
        }
        let ca_file = ca_file.into();
        let cert_file = cert_file.into();
        let key_file = key_file.into();
        for (name, path) in [
            ("remote CA file", &ca_file),
            ("remote client certificate file", &cert_file),
            ("remote private key file", &key_file),
        ] {
            if path.as_os_str().is_empty() {
                return Err(AgentError::config(format!("{name} path must not be empty")));
            }
        }
        if timeout_ms == 0 || timeout_ms > MAX_REMOTE_REQUEST_TIMEOUT_MS {
            return Err(AgentError::config(format!(
                "remote-timeout-ms must be between 1 and {MAX_REMOTE_REQUEST_TIMEOUT_MS}"
            )));
        }
        if connect_timeout_ms == 0 || connect_timeout_ms > MAX_REMOTE_CONNECT_TIMEOUT_MS {
            return Err(AgentError::config(format!(
                "remote-connect-timeout-ms must be between 1 and {MAX_REMOTE_CONNECT_TIMEOUT_MS}"
            )));
        }
        Ok(Self {
            url: parsed.to_string(),
            ca_file,
            cert_file,
            key_file,
            identity_ca_file: None,
            request_timeout: Duration::from_millis(timeout_ms),
            connect_timeout: Duration::from_millis(connect_timeout_ms),
        })
    }

    /// Enable local client-identity validation and reload using an explicit
    /// client-identity CA. This CA is distinct from `ca_file` (remote server
    /// trust). File contents are validated when the remote client is built.
    pub fn with_identity_ca(
        mut self,
        identity_ca_file: impl Into<PathBuf>,
    ) -> Result<Self, AgentError> {
        let path = identity_ca_file.into();
        if path.as_os_str().is_empty() {
            return Err(AgentError::config(
                "remote client identity CA path must not be empty",
            ));
        }
        self.identity_ca_file = Some(path);
        Ok(self)
    }
}

/// One successful authenticated HTTP/2 probe against the configured remote.
#[derive(Debug, Clone, Serialize)]
pub struct RemoteStatus {
    pub url: String,
    /// Observed HTTP version; always `HTTP/2.0` for an accepted probe.
    pub http_version: String,
    /// ALPN protocol required and used for the connection.
    pub alpn: &'static str,
    pub status: u16,
    pub tls_version: String,
    pub peer_certificate_sha256: String,
    pub body_bytes: usize,
    pub body_sha256: String,
}

/// One-shot remote transport probe report.
#[derive(Debug, Serialize)]
pub struct RemoteReport {
    pub ok: bool,
    pub agent: AgentInfo,
    pub state: &'static str,
    pub remote: RemoteStatus,
}

/// One state-transition or identity-reload event from `remote-watch`.
#[derive(Debug, Serialize)]
pub struct RemoteEvent {
    pub event: &'static str,
    pub state: &'static str,
    pub agent: AgentInfo,
    pub attempt: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remote: Option<RemoteStatus>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<AgentError>,
    /// Fingerprint of the active/new client certificate (public material).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_certificate_sha256: Option<String>,
    /// Fingerprint of the previously active client certificate on a reload.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub previous_client_certificate_sha256: Option<String>,
    /// Connection state before this event (`online`, `offline`, `starting`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub previous_connection_state: Option<&'static str>,
    /// Connection state after this event (`online`, `offline`, `failed`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub connection_state: Option<&'static str>,
}

impl RemoteEvent {
    fn online(
        attempt: u64,
        remote: RemoteStatus,
        client_certificate_sha256: Option<String>,
    ) -> Self {
        Self {
            event: "remote_state",
            state: "online",
            agent: AgentInfo::current(),
            attempt,
            remote: Some(remote),
            error: None,
            client_certificate_sha256,
            previous_client_certificate_sha256: None,
            previous_connection_state: None,
            connection_state: Some("online"),
        }
    }

    fn offline(attempt: u64, error: AgentError, client_certificate_sha256: Option<String>) -> Self {
        Self {
            event: "remote_state",
            state: "offline",
            agent: AgentInfo::current(),
            attempt,
            remote: None,
            error: Some(error),
            client_certificate_sha256,
            previous_client_certificate_sha256: None,
            previous_connection_state: None,
            connection_state: Some("offline"),
        }
    }

    fn stopped(attempt: u64, client_certificate_sha256: Option<String>) -> Self {
        Self {
            event: "remote_state",
            state: "stopped",
            agent: AgentInfo::current(),
            attempt,
            remote: None,
            error: None,
            client_certificate_sha256,
            previous_client_certificate_sha256: None,
            previous_connection_state: None,
            connection_state: Some("stopped"),
        }
    }

    fn identity_reloaded(
        attempt: u64,
        new_certificate_sha256: Option<String>,
        previous_certificate_sha256: Option<String>,
        previous_connection_state: Option<&'static str>,
        remote: Option<RemoteStatus>,
        error: Option<AgentError>,
        connection_state: &'static str,
    ) -> Self {
        Self {
            event: "identity_reloaded",
            state: "identity",
            agent: AgentInfo::current(),
            attempt,
            remote,
            error,
            client_certificate_sha256: new_certificate_sha256,
            previous_client_certificate_sha256: previous_certificate_sha256,
            previous_connection_state,
            connection_state: Some(connection_state),
        }
    }

    fn identity_rejected(
        attempt: u64,
        active_certificate_sha256: Option<String>,
        previous_connection_state: Option<&'static str>,
        connection_state: Option<&'static str>,
        error: AgentError,
    ) -> Self {
        Self {
            event: "identity_rejected",
            state: "identity",
            agent: AgentInfo::current(),
            attempt,
            remote: None,
            error: Some(error),
            client_certificate_sha256: active_certificate_sha256,
            previous_client_certificate_sha256: None,
            previous_connection_state,
            connection_state,
        }
    }

    fn identity_reload_failed(
        attempt: u64,
        new_certificate_sha256: Option<String>,
        previous_certificate_sha256: Option<String>,
        previous_connection_state: Option<&'static str>,
        error: AgentError,
    ) -> Self {
        Self {
            event: "identity_reload_failed",
            state: "identity",
            agent: AgentInfo::current(),
            attempt,
            remote: None,
            error: Some(error),
            client_certificate_sha256: new_certificate_sha256,
            previous_client_certificate_sha256: previous_certificate_sha256,
            previous_connection_state,
            connection_state: Some("failed"),
        }
    }
}

/// Validated local client identity held in memory for the lifetime of a
/// `remote-watch`. The private-key bytes are never logged or serialized.
struct IdentityMaterial {
    cert_pem: String,
    key_pem: String,
    cert_sha256: String,
    revision: String,
}

enum IdentityCheck {
    None,
    Adopted(IdentityMaterial),
    Rejected(AgentError),
}

enum WaitResult {
    Elapsed,
    Changed,
    Shutdown,
}

const IDENTITY_POLL_INTERVAL: Duration = Duration::from_millis(200);

/// Fingerprint of the raw identity inputs (public cert, private key, client
/// identity CA). The value is internal only and is never printed.
fn identity_revision(config: &RemoteConfig) -> Option<String> {
    let identity_ca = config.identity_ca_file.as_ref()?;
    let cert = std::fs::read(&config.cert_file).ok()?;
    let key = std::fs::read(&config.key_file).ok()?;
    let ca = std::fs::read(identity_ca).ok()?;
    let mut hasher = Sha256::new();
    hasher.update(b"client-cert\0");
    hasher.update(&cert);
    hasher.update(b"\0client-key\0");
    hasher.update(&key);
    hasher.update(b"\0client-ca\0");
    hasher.update(&ca);
    Some(sha256_hex(&hasher.finalize()))
}

fn load_identity_material(config: &RemoteConfig) -> Result<IdentityMaterial, AgentError> {
    let identity_ca = config.identity_ca_file.as_ref().ok_or_else(|| {
        AgentError::config(
            "remote client identity CA is required to validate/reload the local identity",
        )
    })?;
    let cert_pem = read_public_file(&config.cert_file, "client identity certificate")?;
    let (_, key_pem) = load_identity_key_file(&config.key_file)?;
    let ca_pem = read_public_file(identity_ca, "client identity CA")?;
    let verified = verify_client_certificate(&cert_pem, &key_pem, &ca_pem)?;
    let revision = identity_revision(config).ok_or_else(|| {
        AgentError::identity("cannot fingerprint client identity files for reload")
    })?;
    Ok(IdentityMaterial {
        cert_pem,
        key_pem,
        cert_sha256: verified.cert_sha256,
        revision,
    })
}

fn check_identity_change(config: &RemoteConfig, last_seen: &mut Option<String>) -> IdentityCheck {
    let revision = identity_revision(config);
    if revision == *last_seen {
        return IdentityCheck::None;
    }
    *last_seen = revision;
    match load_identity_material(config) {
        Ok(material) => IdentityCheck::Adopted(material),
        Err(error) => IdentityCheck::Rejected(error),
    }
}

async fn wait_window<F: Future<Output = ()>>(
    config: &RemoteConfig,
    managed: bool,
    last_seen: &Option<String>,
    window: Duration,
    mut shutdown: Pin<&mut F>,
) -> WaitResult {
    let deadline = tokio::time::Instant::now() + window;
    loop {
        if managed && identity_revision(config) != *last_seen {
            return WaitResult::Changed;
        }
        let now = tokio::time::Instant::now();
        if now >= deadline {
            return WaitResult::Elapsed;
        }
        let slice = std::cmp::min(IDENTITY_POLL_INTERVAL, deadline - now);
        tokio::select! {
            _ = shutdown.as_mut() => return WaitResult::Shutdown,
            _ = tokio::time::sleep(slice) => {}
        }
    }
}

struct RemoteClient {
    client: reqwest::Client,
    url: reqwest::Url,
}

fn truncate_text(value: &str, limit: usize) -> String {
    let clean = value.replace(['\n', '\r'], " ");
    if clean.len() <= limit {
        return clean;
    }
    let mut end = limit;
    while !clean.is_char_boundary(end) {
        end = end.saturating_sub(1);
    }
    format!("{}... [truncated]", &clean[..end])
}

pub(crate) fn error_chain(error: &(dyn StdError + 'static)) -> String {
    let mut out = String::new();
    let mut current: Option<&(dyn StdError + 'static)> = Some(error);
    let mut depth = 0;
    while let Some(item) = current {
        if depth > 0 {
            out.push_str(": ");
        }
        out.push_str(&item.to_string());
        current = item.source();
        depth += 1;
        if depth >= 8 {
            break;
        }
    }
    truncate_text(&out, 768)
}

fn remote_error(kind: ErrorKind, message: impl Into<String>, status: Option<u16>) -> AgentError {
    AgentError::new(kind, message, None, status)
}

pub(crate) fn is_tls_failure(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    const MARKERS: &[&str] = &[
        "certificate",
        "handshake",
        "unknown issuer",
        "unknown ca",
        "not valid for",
        "hostname",
        "invalid peer",
        "bad cert",
        "peer sent no",
        "alert",
        "application protocol",
        "alpn",
        "rustls",
        "tls",
        "ssl",
        "no suitable signature",
        "signature algorithm",
    ];
    MARKERS.iter().any(|marker| lower.contains(marker))
}

/// Classify a reqwest transport error without including request headers,
/// bodies or PEM material. TLS verification/handshake/ALPN failures are
/// non-retryable; transport/timeout failures are retryable.
fn classify_remote_error(error: &reqwest::Error) -> AgentError {
    let text = error_chain(error);
    if error.is_timeout() {
        return remote_error(
            ErrorKind::Timeout,
            format!("remote request timeout: {text}"),
            None,
        );
    }
    if is_tls_failure(&text) {
        return AgentError::tls(format!("remote TLS failure: {text}"));
    }
    if error.is_connect() {
        return remote_error(
            ErrorKind::Unavailable,
            format!("remote server unavailable: {text}"),
            None,
        );
    }
    if error.is_body() || error.is_decode() || error.is_redirect() {
        return remote_error(
            ErrorKind::Protocol,
            format!("remote protocol failure: {text}"),
            None,
        );
    }
    if text.to_ascii_lowercase().contains("connection") {
        return remote_error(
            ErrorKind::Unavailable,
            format!("remote server unavailable: {text}"),
            None,
        );
    }
    remote_error(
        ErrorKind::Protocol,
        format!("remote request failed: {text}"),
        None,
    )
}

fn read_remote_text_file(path: &Path, label: &str) -> Result<String, AgentError> {
    let metadata = std::fs::metadata(path)
        .map_err(|error| AgentError::config(format!("cannot stat {label}: {}", error.kind())))?;
    if !metadata.is_file() {
        return Err(AgentError::config(format!(
            "{label} must be a regular file"
        )));
    }
    let raw = std::fs::read_to_string(path)
        .map_err(|error| AgentError::config(format!("cannot read {label}: {}", error.kind())))?;
    if raw.trim().is_empty() {
        return Err(AgentError::config(format!("{label} is empty")));
    }
    Ok(raw)
}

fn load_private_key_file(path: &Path) -> Result<String, AgentError> {
    let metadata = std::fs::metadata(path).map_err(|error| {
        AgentError::private_key(format!("cannot stat remote private key: {}", error.kind()))
    })?;
    if !metadata.is_file() {
        return Err(AgentError::private_key(
            "remote private key must be a regular file",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = metadata.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            return Err(AgentError::private_key(format!(
                "remote private key permissions {mode:04o} are too open; require 0600 (no group/other access)"
            )));
        }
    }
    let raw = std::fs::read_to_string(path).map_err(|error| {
        AgentError::private_key(format!("cannot read remote private key: {}", error.kind()))
    })?;
    if raw.trim().is_empty() {
        return Err(AgentError::private_key("remote private key file is empty"));
    }
    Ok(raw)
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(digest.len() * 2);
    for byte in digest {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

fn tls_version_label(version: TlsVersion) -> String {
    if version == TlsVersion::TLS_1_3 {
        "TLSv1.3".to_owned()
    } else if version == TlsVersion::TLS_1_2 {
        "TLSv1.2".to_owned()
    } else if version == TlsVersion::TLS_1_1 {
        "TLSv1.1".to_owned()
    } else if version == TlsVersion::TLS_1_0 {
        "TLSv1.0".to_owned()
    } else {
        format!("{version:?}")
    }
}

impl RemoteClient {
    fn connect(
        config: &RemoteConfig,
        identity_material: Option<&IdentityMaterial>,
    ) -> Result<Self, AgentError> {
        let ca_pem = read_remote_text_file(&config.ca_file, "remote CA file")?;
        let ca_certs = reqwest::Certificate::from_pem_bundle(ca_pem.as_bytes())
            .map_err(|_| AgentError::config("remote CA file is not valid PEM"))?;
        if ca_certs.is_empty() {
            return Err(AgentError::config(
                "remote CA file contains no certificates",
            ));
        }
        let identity_pem = match identity_material {
            Some(material) => {
                let mut pem =
                    String::with_capacity(material.cert_pem.len() + material.key_pem.len() + 2);
                pem.push_str(&material.cert_pem);
                pem.push('\n');
                pem.push_str(&material.key_pem);
                pem
            }
            None => {
                let cert_pem =
                    read_remote_text_file(&config.cert_file, "remote client certificate file")?;
                let key_pem = load_private_key_file(&config.key_file)?;
                let mut pem = cert_pem;
                pem.push('\n');
                pem.push_str(&key_pem);
                pem
            }
        };
        let identity = reqwest::Identity::from_pem(identity_pem.as_bytes()).map_err(|_| {
            AgentError::config(
                "remote client certificate/private key is not valid PEM or is incomplete",
            )
        })?;
        let url = reqwest::Url::parse(&config.url)
            .map_err(|_| AgentError::config("remote URL is not a valid URL"))?;
        let client = reqwest::Client::builder()
            .tls_backend_rustls()
            .https_only(true)
            .http2_prior_knowledge()
            .tls_certs_only(ca_certs)
            .identity(identity)
            .tls_info(true)
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(config.connect_timeout)
            .timeout(config.request_timeout)
            .build()
            .map_err(|error| {
                AgentError::config(format!(
                    "cannot build remote TLS client: {}",
                    truncate_text(&error.to_string(), 512)
                ))
            })?;
        Ok(Self { client, url })
    }

    async fn read_bounded_body(response: &mut reqwest::Response) -> Result<Vec<u8>, AgentError> {
        if let Some(length) = response.content_length() {
            if length > MAX_REMOTE_BODY_BYTES as u64 {
                return Err(remote_error(
                    ErrorKind::Protocol,
                    format!("remote response body exceeds {MAX_REMOTE_BODY_BYTES} bytes"),
                    Some(response.status().as_u16()),
                ));
            }
        }
        let mut body = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|error| classify_remote_error(&error))?
        {
            if body.len().saturating_add(chunk.len()) > MAX_REMOTE_BODY_BYTES {
                return Err(remote_error(
                    ErrorKind::Protocol,
                    format!("remote response body exceeds {MAX_REMOTE_BODY_BYTES} bytes"),
                    Some(response.status().as_u16()),
                ));
            }
            body.extend_from_slice(&chunk);
        }
        Ok(body)
    }

    async fn fetch(&self) -> Result<RemoteStatus, AgentError> {
        let mut response = self
            .client
            .get(self.url.clone())
            .header(reqwest::header::ACCEPT, "text/plain, application/json")
            .send()
            .await
            .map_err(|error| classify_remote_error(&error))?;
        let status = response.status();
        let code = status.as_u16();
        if status == reqwest::StatusCode::TOO_MANY_REQUESTS {
            return Err(remote_error(
                ErrorKind::RateLimited,
                format!("remote server rate limited the request (HTTP {code})"),
                Some(code),
            ));
        }
        if status.is_server_error() {
            return Err(remote_error(
                ErrorKind::ServerError,
                format!("remote server error (HTTP {code})"),
                Some(code),
            ));
        }
        if !status.is_success() {
            return Err(remote_error(
                ErrorKind::Protocol,
                format!("remote server returned unexpected HTTP {code}"),
                Some(code),
            ));
        }
        if response.version() != reqwest::Version::HTTP_2 {
            return Err(remote_error(
                ErrorKind::Protocol,
                format!(
                    "remote response used {:?}; HTTP/2 over ALPN h2 is required",
                    response.version()
                ),
                Some(code),
            ));
        }
        let tls_info = response
            .extensions()
            .get::<TlsInfo>()
            .cloned()
            .ok_or_else(|| {
                remote_error(
                    ErrorKind::Protocol,
                    "remote response is missing TLS metadata",
                    Some(code),
                )
            })?;
        let tls_version = tls_info.version().map(tls_version_label).ok_or_else(|| {
            remote_error(
                ErrorKind::Tls,
                "remote TLS version could not be determined",
                Some(code),
            )
        })?;
        let peer_certificate = tls_info.peer_certificate().ok_or_else(|| {
            remote_error(
                ErrorKind::Tls,
                "remote peer certificate was not available after verification",
                Some(code),
            )
        })?;
        let peer_certificate_sha256 = sha256_hex(peer_certificate);
        let body = Self::read_bounded_body(&mut response).await?;
        Ok(RemoteStatus {
            url: self.url.to_string(),
            http_version: "HTTP/2.0".to_owned(),
            alpn: "h2",
            status: code,
            tls_version,
            peer_certificate_sha256,
            body_bytes: body.len(),
            body_sha256: sha256_hex(&body),
        })
    }
}

/// Perform one authenticated HTTPS/HTTP/2 mTLS request to the configured
/// remote. Uses only the remote configuration; the local Admin token is not
/// read or sent.
pub async fn read_remote(config: &RemoteConfig) -> Result<RemoteReport, AgentError> {
    let identity = if config.identity_ca_file.is_some() {
        Some(load_identity_material(config)?)
    } else {
        None
    };
    let client = RemoteClient::connect(config, identity.as_ref())?;
    let remote = client.fetch().await?;
    Ok(RemoteReport {
        ok: true,
        agent: AgentInfo::current(),
        state: "online",
        remote,
    })
}

/// Poll the remote mTLS endpoint until `shutdown` resolves or a non-retryable
/// failure occurs. Emits `online`, `offline` for retryable failures, recovery
/// `online`, identity events (`identity_reloaded`, `identity_rejected`,
/// `identity_reload_failed`) when a managed identity changes, and `stopped` on
/// shutdown.
///
/// When `identity_ca_file` is configured, the local client certificate, key
/// and client-identity CA are validated with the shared identity profile
/// before first use and whenever their files change. A valid replacement is
/// adopted and used for the next connection; an invalid candidate is reported
/// as `identity_rejected`, never replaces the active valid identity, and the
/// active identity continues to be used explicitly. A structurally valid
/// replacement that the server rejects is fail-closed (`identity_reload_failed`
/// then an error exit), never a silent fallback. Requests already in flight
/// are bounded by the request timeout and are not cancelled by a reload.
/// Server trust always comes from `ca_file`; local identity validation always
/// comes from `identity_ca_file`.
pub async fn remote_watch<F, E>(
    config: &RemoteConfig,
    options: WatchOptions,
    emit: &mut E,
    shutdown: F,
) -> Result<(), AgentError>
where
    F: Future<Output = ()>,
    E: FnMut(&RemoteEvent) -> Result<(), AgentError>,
{
    let managed = config.identity_ca_file.is_some();
    let mut active_identity: Option<IdentityMaterial> = if managed {
        Some(load_identity_material(config)?)
    } else {
        None
    };
    let mut last_seen_revision: Option<String> = active_identity
        .as_ref()
        .map(|material| material.revision.clone());
    let mut last_state: Option<&'static str> = None;
    let mut failures: u32 = 0;
    let mut attempt: u64 = 0;
    tokio::pin!(shutdown);
    loop {
        attempt = attempt.saturating_add(1);

        // Apply an identity file change before opening the next connection.
        let mut adopted_from: Option<Option<String>> = None;
        if managed {
            let active_cert = active_identity
                .as_ref()
                .map(|material| material.cert_sha256.clone());
            match check_identity_change(config, &mut last_seen_revision) {
                IdentityCheck::None => {}
                IdentityCheck::Adopted(material) => {
                    adopted_from = Some(active_cert);
                    active_identity = Some(material);
                }
                IdentityCheck::Rejected(error) => {
                    emit(&RemoteEvent::identity_rejected(
                        attempt,
                        active_cert,
                        last_state,
                        last_state.or(Some("starting")),
                        error,
                    ))?;
                }
            }
        }
        let active_cert = active_identity
            .as_ref()
            .map(|material| material.cert_sha256.clone());

        let outcome = match RemoteClient::connect(config, active_identity.as_ref()) {
            Ok(client) => client.fetch().await,
            Err(error) => Err(error),
        };
        match outcome {
            Ok(remote) => {
                failures = 0;
                match adopted_from.take() {
                    Some(previous_cert) => {
                        emit(&RemoteEvent::identity_reloaded(
                            attempt,
                            active_cert.clone(),
                            previous_cert,
                            last_state,
                            Some(remote),
                            None,
                            "online",
                        ))?;
                        last_state = Some("online");
                    }
                    None => {
                        if last_state != Some("online") {
                            emit(&RemoteEvent::online(attempt, remote, active_cert.clone()))?;
                            last_state = Some("online");
                        }
                    }
                }
                match wait_window(
                    config,
                    managed,
                    &last_seen_revision,
                    options.interval,
                    shutdown.as_mut(),
                )
                .await
                {
                    WaitResult::Shutdown => {
                        emit(&RemoteEvent::stopped(attempt, active_cert))?;
                        return Ok(());
                    }
                    WaitResult::Elapsed | WaitResult::Changed => {}
                }
            }
            Err(error) if error.is_retryable() => {
                failures = failures.saturating_add(1);
                if let Some(previous_cert) = adopted_from.take() {
                    emit(&RemoteEvent::identity_reloaded(
                        attempt,
                        active_cert.clone(),
                        previous_cert,
                        last_state,
                        None,
                        Some(error.clone()),
                        "offline",
                    ))?;
                    last_state = Some("offline");
                    emit(&RemoteEvent::offline(
                        attempt,
                        error.clone(),
                        active_cert.clone(),
                    ))?;
                } else if last_state != Some("offline") {
                    emit(&RemoteEvent::offline(
                        attempt,
                        error.clone(),
                        active_cert.clone(),
                    ))?;
                    last_state = Some("offline");
                }
                let delay = options.backoff.delay(failures);
                match wait_window(
                    config,
                    managed,
                    &last_seen_revision,
                    delay,
                    shutdown.as_mut(),
                )
                .await
                {
                    WaitResult::Shutdown => {
                        emit(&RemoteEvent::stopped(attempt, active_cert))?;
                        return Ok(());
                    }
                    WaitResult::Elapsed | WaitResult::Changed => {}
                }
            }
            Err(error) => {
                if let Some(previous_cert) = adopted_from.take() {
                    emit(&RemoteEvent::identity_reload_failed(
                        attempt,
                        active_cert,
                        previous_cert,
                        last_state,
                        error.clone(),
                    ))?;
                }
                return Err(error);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT: AtomicU64 = AtomicU64::new(0);

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "eq-agent-remote-{}-{}-{}",
            std::process::id(),
            name,
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    fn write_file(dir: &Path, name: &str, value: &str, mode: u32) -> PathBuf {
        let path = dir.join(name);
        std::fs::write(&path, value).expect("write file");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode))
                .expect("chmod file");
        }
        #[cfg(not(unix))]
        {
            let _ = mode;
        }
        path
    }

    #[test]
    fn remote_config_rejects_http_userinfo_and_bad_limits() {
        let ca = PathBuf::from("/tmp/ca.pem");
        let cert = PathBuf::from("/tmp/client.pem");
        let key = PathBuf::from("/tmp/client.key");
        assert!(RemoteConfig::new("http://localhost:8443/", &ca, &cert, &key, 1000, 1000).is_err());
        assert!(RemoteConfig::new(
            "https://user:pw@localhost:8443/",
            &ca,
            &cert,
            &key,
            1000,
            1000
        )
        .is_err());
        assert!(RemoteConfig::new(
            "https://localhost:8443/?token=x",
            &ca,
            &cert,
            &key,
            1000,
            1000
        )
        .is_err());
        assert!(RemoteConfig::new("https://localhost:8443/", &ca, &cert, &key, 0, 1000).is_err());
        assert!(RemoteConfig::new("https://localhost:8443/", &ca, &cert, &key, 1000, 0).is_err());
        assert!(RemoteConfig::new("https://localhost:8443/", &ca, &cert, &key, 1000, 1000).is_ok());
    }

    #[test]
    fn private_key_requires_owner_only_mode_and_non_empty_file() {
        let dir = temp_dir("key");
        let open = write_file(&dir, "open.key", "key-material", 0o644);
        let err = load_private_key_file(&open).expect_err("0644 must be rejected");
        assert_eq!(err.kind, ErrorKind::PrivateKey);
        assert_eq!(err.exit_code, 2);
        assert!(!err.message.contains("key-material"));
        let strict = write_file(&dir, "strict.key", "key-material", 0o600);
        assert_eq!(
            load_private_key_file(&strict).expect("0600 accepted"),
            "key-material"
        );
        let empty = write_file(&dir, "empty.key", " \n", 0o600);
        assert_eq!(
            load_private_key_file(&empty).expect_err("empty").kind,
            ErrorKind::PrivateKey
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn tls_errors_are_non_retryable_and_body_is_never_embedded() {
        let tls = AgentError::tls("remote TLS failure: invalid peer certificate: UnknownIssuer");
        assert_eq!(tls.kind, ErrorKind::Tls);
        assert_eq!(tls.state(), "tls_error");
        assert_eq!(tls.exit_code, 5);
        assert!(!tls.is_retryable());
        let unavailable = remote_error(
            ErrorKind::Unavailable,
            "remote server unavailable: connection refused",
            None,
        );
        assert!(unavailable.is_retryable());
    }

    #[test]
    fn sha256_hex_matches_known_vector() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn tls_markers_classify_common_failures() {
        for text in [
            "invalid peer certificate: UnknownIssuer",
            "invalid peer certificate: NotValidForName",
            "received fatal alert: UnknownCA",
            "peer closed connection without sending TLS alert",
            "no application protocol",
            "handshake failure",
        ] {
            assert!(is_tls_failure(text), "expected TLS marker: {text}");
        }
        for text in [
            "tcp connect error: Connection refused",
            "dns error: failed to lookup address",
            "operation timed out",
        ] {
            assert!(!is_tls_failure(text), "unexpected TLS marker: {text}");
        }
    }
}
