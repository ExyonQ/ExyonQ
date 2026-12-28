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
//! W2-01 local base for `eq-agent`.
//!
//! This module deliberately stays small and local: it connects only to the
//! ExyonQ Admin API over a Unix domain socket, authenticates with a token read
//! from a permission-checked file, and performs read-only calls (`health`,
//! `version`, `capabilities`) through the existing
//! `exyonq-control-api-client` facade. It opens no listener, runs no commands
//! and does not touch host or Docker state.
//!
//! W2-02 adds an optional outbound remote transport (`remote` and
//! `remote-watch`): HTTPS/HTTP/2 with mutual TLS, an explicit CA bundle and
//! client certificate/key files supplied by configuration. It is disabled
//! unless configured; no enrollment, tunnel, heartbeat, job multiplexing or
//! panel integration is implemented, and the local Admin token is never sent
//! to the remote endpoint. The CA ownership decision (D-5) remains open; the
//! configured files are test/operator-provided inputs for this increment.

use exyonq_control_api_client::v2::{AdminClient, AdminError, Capabilities, Health, VersionView};
use serde::Serialize;
use std::fmt;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::time::Duration;

pub mod enroll;
pub mod identity;
pub mod remote;
pub mod renew;
pub use enroll::{
    enroll_agent, host_fingerprint_report, EnrollConfig, EnrollReport, HostFingerprintReport,
};
pub use identity::{identity_init, identity_install, IdentityInitReport, IdentityInstallReport};
pub use remote::{
    read_remote, remote_watch, RemoteConfig, RemoteEvent, RemoteReport, RemoteStatus,
};
pub use renew::{
    renew_agent, RenewConfig, RenewReport, DEFAULT_RENEW_BEFORE_SECONDS,
    DEFAULT_RENEW_MAX_ATTEMPTS, DEFAULT_RENEW_RETRY_BACKOFF_MS,
};

/// Canonical agent name reported by every command.
pub const AGENT_NAME: &str = "eq-agent";
/// Agent build version; this is the workspace package version.
pub const AGENT_VERSION: &str = env!("CARGO_PKG_VERSION");
/// Default Admin API Unix socket for the local base.
pub const DEFAULT_SOCKET: &str = "/run/exyonq/api.sock";
/// Default per-request timeout for non-streaming calls.
pub const DEFAULT_REQUEST_TIMEOUT_MS: u64 = 15_000;
/// Default connect timeout.
pub const DEFAULT_CONNECT_TIMEOUT_MS: u64 = 2_000;
/// Upper bound for a configured request timeout.
pub const MAX_REQUEST_TIMEOUT_MS: u64 = 300_000;
/// Upper bound for a configured connect timeout.
pub const MAX_CONNECT_TIMEOUT_MS: u64 = 60_000;
/// Default poll interval while the server is online.
pub const DEFAULT_INTERVAL_MS: u64 = 5_000;
/// Default first reconnect delay after a transport failure.
pub const DEFAULT_BACKOFF_BASE_MS: u64 = 1_000;
/// Default capped reconnect delay.
pub const DEFAULT_BACKOFF_MAX_MS: u64 = 30_000;

/// Error taxonomy intentionally kept stable and machine-readable. No variant
/// carries a token or a response body.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorKind {
    /// Invalid local agent configuration or CLI argument.
    Config,
    /// Token file missing, unreadable, empty, malformed, or too permissive.
    TokenFile,
    /// Private key file missing, unreadable, empty, or too permissive.
    PrivateKey,
    /// Local identity directory, CSR, certificate, CA or key-match failure.
    Identity,
    /// Enrollment server rejected the request (bounded HTTP error response).
    EnrollRejected,
    /// Enrollment request may have reached the server but no definitive
    /// response was received; issuance outcome is unknown.
    EnrollUnknown,
    /// Leaf renewal was rejected by the CA (revoked, not enrolled, not due,
    /// invalid CSR/certificate); the active identity was not replaced.
    RenewRejected,
    /// Leaf renewal request may have reached the CA but no definitive
    /// certificate was installed; the previous identity remains valid.
    RenewUnknown,
    /// The Admin API answered HTTP 401.
    Unauthorized,
    /// The Admin API answered HTTP 403.
    Forbidden,
    /// Connection or local socket failure before an inspectable response.
    Unavailable,
    /// Request timeout.
    Timeout,
    /// Admin API answered HTTP 5xx.
    ServerError,
    /// Admin API answered HTTP 429.
    RateLimited,
    /// TLS verification, client-certificate or ALPN failure on the remote path.
    Tls,
    /// Decode/protocol or unexpected non-auth HTTP error.
    Protocol,
    /// Writing agent output failed.
    Output,
}

impl ErrorKind {
    /// Coarse state reported alongside the error.
    pub fn state(self) -> &'static str {
        match self {
            Self::Unauthorized | Self::Forbidden => "auth_rejected",
            Self::Unavailable | Self::Timeout | Self::ServerError | Self::RateLimited => {
                "unavailable"
            }
            Self::Tls => "tls_error",
            Self::Config
            | Self::TokenFile
            | Self::PrivateKey
            | Self::Identity
            | Self::Protocol
            | Self::Output => "error",
            Self::EnrollRejected => "enrollment_rejected",
            Self::EnrollUnknown => "enrollment_unknown",
            Self::RenewRejected => "renewal_rejected",
            Self::RenewUnknown => "renewal_unknown",
        }
    }

    /// Process exit code for one-shot commands.
    pub fn exit_code(self) -> u8 {
        match self {
            Self::Config | Self::TokenFile | Self::PrivateKey | Self::Identity => 2,
            Self::Unavailable
            | Self::Timeout
            | Self::ServerError
            | Self::RateLimited
            | Self::EnrollUnknown => 3,
            Self::Unauthorized | Self::Forbidden | Self::EnrollRejected => 4,
            Self::RenewRejected => 4,
            Self::Tls | Self::Protocol | Self::Output => 5,
            Self::RenewUnknown => 3,
        }
    }
}

/// Safe, bounded agent error. `message` never includes a token or response
/// body; it is derived from `AdminError`'s token-free `Display` form.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AgentError {
    pub kind: ErrorKind,
    pub message: String,
    pub exit_code: u8,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub http_status: Option<u16>,
}

impl AgentError {
    fn new(
        kind: ErrorKind,
        message: impl Into<String>,
        code: Option<String>,
        http_status: Option<u16>,
    ) -> Self {
        Self {
            kind,
            message: message.into(),
            exit_code: kind.exit_code(),
            code,
            http_status,
        }
    }

    /// Local configuration error (exit 2).
    pub fn config(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::Config, message, None, None)
    }

    /// Token-file error (exit 2).
    pub fn token_file(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::TokenFile, message, None, None)
    }

    /// Private-key file error (exit 2); never carries key material.
    pub fn private_key(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::PrivateKey, message, None, None)
    }

    /// Local identity/CSR/certificate error (exit 2); never carries key material.
    pub fn identity(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::Identity, message, None, None)
    }

    /// Transport/server unavailable before the request was sent (retryable).
    pub fn unavailable(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::Unavailable, message, None, None)
    }

    /// Protocol/decode error (exit 5).
    pub fn protocol(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::Protocol, message, None, None)
    }

    /// Enrollment request rejected by the service (exit 4); safe server code/message.
    pub fn enroll_rejected(status: u16, code: Option<String>, message: impl Into<String>) -> Self {
        Self::new(ErrorKind::EnrollRejected, message, code, Some(status))
    }

    /// Enrollment outcome unknown after the request may have been delivered (exit 3).
    pub fn enroll_unknown(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::EnrollUnknown, message, None, None)
    }

    /// Leaf renewal rejected by the CA (exit 4); safe server code/message.
    pub fn renew_rejected(status: u16, code: Option<String>, message: impl Into<String>) -> Self {
        Self::new(ErrorKind::RenewRejected, message, code, Some(status))
    }

    /// Leaf renewal outcome unknown after the request may have been delivered
    /// (exit 3); the previous identity remains the active local one.
    pub fn renew_unknown(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::RenewUnknown, message, None, None)
    }

    /// Remote TLS error (exit 5); never carries key material or tokens.
    pub fn tls(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::Tls, message, None, None)
    }

    /// Output write error (exit 5).
    pub fn output(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::Output, message, None, None)
    }

    /// Map the typed client error into the agent taxonomy without copying a
    /// response body. `AdminError` already bounds and sanitizes its text.
    pub fn from_admin(error: &AdminError) -> Self {
        let message = error.to_string();
        match error {
            AdminError::Config(_) => Self::new(ErrorKind::Config, message, None, None),
            AdminError::Transport(_) => Self::new(ErrorKind::Unavailable, message, None, None),
            AdminError::Timeout(_) => Self::new(ErrorKind::Timeout, message, None, None),
            AdminError::ResponseTooLarge { .. } | AdminError::SseEventTooLarge { .. } => {
                Self::new(ErrorKind::Protocol, message, None, None)
            }
            AdminError::Decode { status, .. } => {
                Self::new(ErrorKind::Protocol, message, None, Some(*status))
            }
            AdminError::Api { status, code, .. } => {
                let code = code.clone().filter(|value| !value.is_empty());
                let kind = match *status {
                    401 => ErrorKind::Unauthorized,
                    403 => ErrorKind::Forbidden,
                    429 => ErrorKind::RateLimited,
                    500..=599 => ErrorKind::ServerError,
                    _ => ErrorKind::Protocol,
                };
                Self::new(kind, message, code, Some(*status))
            }
        }
    }

    /// Only transport, timeout, rate-limit and 5xx failures are worth retrying
    /// in `watch`; auth and contract failures end the loop immediately.
    pub fn is_retryable(&self) -> bool {
        matches!(
            self.kind,
            ErrorKind::Unavailable
                | ErrorKind::Timeout
                | ErrorKind::ServerError
                | ErrorKind::RateLimited
        )
    }

    /// Coarse state name for JSON envelopes.
    pub fn state(&self) -> &'static str {
        self.kind.state()
    }
}

impl fmt::Display for AgentError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for AgentError {}

/// Local-only agent configuration. It never stores a token.
#[derive(Debug, Clone)]
pub struct AgentConfig {
    /// Unix socket of the local ExyonQ Admin API.
    pub socket: PathBuf,
    /// File containing the bearer token. Must have no group/other access on Unix.
    pub token_file: PathBuf,
    /// Per-request timeout for read calls.
    pub request_timeout: Duration,
    /// Connect timeout for the Unix socket client.
    pub connect_timeout: Duration,
}

impl AgentConfig {
    /// Validate local-only configuration. TCP URLs are rejected by design.
    pub fn new(
        socket: impl Into<PathBuf>,
        token_file: impl Into<PathBuf>,
        timeout_ms: u64,
        connect_timeout_ms: u64,
    ) -> Result<Self, AgentError> {
        let socket = socket.into();
        let token_file = token_file.into();
        if socket.as_os_str().is_empty() {
            return Err(AgentError::config("admin socket path must not be empty"));
        }
        let socket_text = socket.to_string_lossy();
        if socket_text.contains("://") {
            return Err(AgentError::config(
                "eq-agent only supports a local Unix socket; TCP/URL endpoints are not supported",
            ));
        }
        if token_file.as_os_str().is_empty() {
            return Err(AgentError::config(
                "admin token file path must not be empty",
            ));
        }
        if timeout_ms == 0 || timeout_ms > MAX_REQUEST_TIMEOUT_MS {
            return Err(AgentError::config(format!(
                "timeout-ms must be between 1 and {MAX_REQUEST_TIMEOUT_MS}"
            )));
        }
        if connect_timeout_ms == 0 || connect_timeout_ms > MAX_CONNECT_TIMEOUT_MS {
            return Err(AgentError::config(format!(
                "connect-timeout-ms must be between 1 and {MAX_CONNECT_TIMEOUT_MS}"
            )));
        }
        Ok(Self {
            socket,
            token_file,
            request_timeout: Duration::from_millis(timeout_ms),
            connect_timeout: Duration::from_millis(connect_timeout_ms),
        })
    }
}

/// Read a token from a regular file, requiring no group/other access on Unix.
///
/// The returned value is intentionally not wrapped in `Debug`; callers pass
/// it straight to the client builder. Errors never include file contents.
pub fn load_token_file(path: &Path) -> Result<String, AgentError> {
    let metadata = std::fs::metadata(path)
        .map_err(|err| AgentError::token_file(format!("cannot stat token file: {}", err.kind())))?;
    if !metadata.is_file() {
        return Err(AgentError::token_file("token file must be a regular file"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = metadata.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            return Err(AgentError::token_file(format!(
                "token file permissions {mode:04o} are too open; require 0600 (no group/other access)"
            )));
        }
    }
    let raw = std::fs::read_to_string(path)
        .map_err(|err| AgentError::token_file(format!("cannot read token file: {}", err.kind())))?;
    let token = raw.trim();
    if token.is_empty() {
        return Err(AgentError::token_file("token file is empty"));
    }
    if token.chars().any(|ch| ch == '\n' || ch == '\r') {
        return Err(AgentError::token_file(
            "token file must contain a single token line",
        ));
    }
    Ok(token.to_owned())
}

/// Agent identity included in JSON reports and watch events.
#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
pub struct AgentInfo {
    pub name: &'static str,
    pub version: &'static str,
}

impl AgentInfo {
    #[must_use]
    pub fn current() -> Self {
        Self {
            name: AGENT_NAME,
            version: AGENT_VERSION,
        }
    }
}

/// Read-only server snapshot returned by `eq-agent status`.
#[derive(Debug, Serialize)]
pub struct ServerStatus {
    pub health: Health,
    pub version: VersionView,
    pub capabilities: Capabilities,
}

/// One-shot `status` report.
#[derive(Debug, Serialize)]
pub struct StatusReport {
    pub ok: bool,
    pub agent: AgentInfo,
    pub state: &'static str,
    pub socket: String,
    pub server: ServerStatus,
}

/// One-shot `capabilities` report.
#[derive(Debug, Serialize)]
pub struct CapabilitiesReport {
    pub ok: bool,
    pub agent: AgentInfo,
    pub state: &'static str,
    pub socket: String,
    pub capabilities: Capabilities,
}

/// Capped exponential reconnect delay.
#[derive(Debug, Clone, Copy)]
pub struct Backoff {
    base_ms: u64,
    max_ms: u64,
}

impl Backoff {
    /// Validate bounds and build a backoff policy.
    pub fn new(base_ms: u64, max_ms: u64) -> Result<Self, AgentError> {
        if base_ms == 0 || max_ms == 0 {
            return Err(AgentError::config(
                "backoff values must be greater than zero",
            ));
        }
        if base_ms > max_ms {
            return Err(AgentError::config(
                "backoff-base-ms must not exceed backoff-max-ms",
            ));
        }
        if max_ms > MAX_REQUEST_TIMEOUT_MS {
            return Err(AgentError::config(format!(
                "backoff-max-ms must not exceed {MAX_REQUEST_TIMEOUT_MS}"
            )));
        }
        Ok(Self { base_ms, max_ms })
    }

    /// Delay for the given number of consecutive transport failures. The
    /// first failure uses the base delay; the result is always capped at max.
    #[must_use]
    pub fn delay(&self, failures: u32) -> Duration {
        let exponent = failures.saturating_sub(1).min(16);
        let factor = 1u64 << exponent;
        let delay_ms = self.base_ms.saturating_mul(factor).min(self.max_ms);
        Duration::from_millis(delay_ms)
    }
}

/// Watch-loop timing configuration.
#[derive(Debug, Clone, Copy)]
pub struct WatchOptions {
    pub interval: Duration,
    pub backoff: Backoff,
}

impl WatchOptions {
    /// Validate watch timing values.
    pub fn new(
        interval_ms: u64,
        backoff_base_ms: u64,
        backoff_max_ms: u64,
    ) -> Result<Self, AgentError> {
        if interval_ms == 0 || interval_ms > MAX_REQUEST_TIMEOUT_MS {
            return Err(AgentError::config(format!(
                "interval-ms must be between 1 and {MAX_REQUEST_TIMEOUT_MS}"
            )));
        }
        Ok(Self {
            interval: Duration::from_millis(interval_ms),
            backoff: Backoff::new(backoff_base_ms, backoff_max_ms)?,
        })
    }
}

/// One state-transition event emitted by `watch`.
#[derive(Debug, Serialize)]
pub struct WatchEvent {
    pub event: &'static str,
    pub state: &'static str,
    pub agent: AgentInfo,
    pub socket: String,
    pub attempt: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub server: Option<ServerStatus>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<AgentError>,
}

impl WatchEvent {
    fn online(socket: &str, attempt: u64, server: ServerStatus) -> Self {
        Self {
            event: "state",
            state: "online",
            agent: AgentInfo::current(),
            socket: socket.to_owned(),
            attempt,
            server: Some(server),
            error: None,
        }
    }

    fn offline(socket: &str, attempt: u64, error: AgentError) -> Self {
        Self {
            event: "state",
            state: "offline",
            agent: AgentInfo::current(),
            socket: socket.to_owned(),
            attempt,
            server: None,
            error: Some(error),
        }
    }

    fn stopped(socket: &str, attempt: u64) -> Self {
        Self {
            event: "state",
            state: "stopped",
            agent: AgentInfo::current(),
            socket: socket.to_owned(),
            attempt,
            server: None,
            error: None,
        }
    }
}

/// Thin wrapper around the existing typed Admin client; UDS only.
struct AgentClient {
    client: AdminClient,
}

impl AgentClient {
    fn connect(config: &AgentConfig) -> Result<Self, AgentError> {
        let token = load_token_file(&config.token_file)?;
        let client = AdminClient::builder()
            .unix_socket(config.socket.clone())
            .token(token)
            .request_timeout(config.request_timeout)
            .connect_timeout(config.connect_timeout)
            .build()
            .map_err(|error| AgentError::from_admin(&error))?;
        Ok(Self { client })
    }

    async fn status(&self) -> Result<ServerStatus, AgentError> {
        let health = self
            .client
            .health()
            .await
            .map_err(|error| AgentError::from_admin(&error))?
            .data;
        let version = self
            .client
            .version()
            .await
            .map_err(|error| AgentError::from_admin(&error))?
            .data;
        let capabilities = self
            .client
            .capabilities()
            .await
            .map_err(|error| AgentError::from_admin(&error))?
            .data;
        Ok(ServerStatus {
            health,
            version,
            capabilities,
        })
    }
}

fn socket_text(config: &AgentConfig) -> String {
    config.socket.to_string_lossy().into_owned()
}

/// One-shot authenticated read of `health`, `version` and `capabilities`.
pub async fn read_status(config: &AgentConfig) -> Result<StatusReport, AgentError> {
    let client = AgentClient::connect(config)?;
    let server = client.status().await?;
    Ok(StatusReport {
        ok: true,
        agent: AgentInfo::current(),
        state: "online",
        socket: socket_text(config),
        server,
    })
}

/// One-shot authenticated read of `capabilities`.
pub async fn read_capabilities(config: &AgentConfig) -> Result<CapabilitiesReport, AgentError> {
    let client = AgentClient::connect(config)?;
    let capabilities = client
        .client
        .capabilities()
        .await
        .map_err(|error| AgentError::from_admin(&error))?
        .data;
    Ok(CapabilitiesReport {
        ok: true,
        agent: AgentInfo::current(),
        state: "online",
        socket: socket_text(config),
        capabilities,
    })
}

/// Poll the local server until `shutdown` resolves or a non-retryable error
/// occurs. Emits events only on state transitions: `online`, then `offline`
/// on retryable failures, then `online` after recovery, and `stopped` when the
/// shutdown future resolves.
///
/// The token file is re-read on every attempt so rotation of the file is
/// observed without restarting the agent. No listener or command execution
/// exists in this loop.
pub async fn watch<F, E>(
    config: &AgentConfig,
    options: WatchOptions,
    emit: &mut E,
    shutdown: F,
) -> Result<(), AgentError>
where
    F: Future<Output = ()>,
    E: FnMut(&WatchEvent) -> Result<(), AgentError>,
{
    let socket = socket_text(config);
    let mut last_state: Option<&'static str> = None;
    let mut failures: u32 = 0;
    let mut attempt: u64 = 0;
    tokio::pin!(shutdown);
    loop {
        attempt = attempt.saturating_add(1);
        let outcome = match AgentClient::connect(config) {
            Ok(client) => client.status().await,
            Err(error) => Err(error),
        };
        match outcome {
            Ok(server) => {
                failures = 0;
                if last_state != Some("online") {
                    emit(&WatchEvent::online(&socket, attempt, server))?;
                    last_state = Some("online");
                }
                tokio::select! {
                    _ = &mut shutdown => {
                        emit(&WatchEvent::stopped(&socket, attempt))?;
                        return Ok(());
                    }
                    _ = tokio::time::sleep(options.interval) => {}
                }
            }
            Err(error) if error.is_retryable() => {
                failures = failures.saturating_add(1);
                if last_state != Some("offline") {
                    emit(&WatchEvent::offline(&socket, attempt, error.clone()))?;
                    last_state = Some("offline");
                }
                let delay = options.backoff.delay(failures);
                tokio::select! {
                    _ = &mut shutdown => {
                        emit(&WatchEvent::stopped(&socket, attempt))?;
                        return Ok(());
                    }
                    _ = tokio::time::sleep(delay) => {}
                }
            }
            Err(error) => return Err(error),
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
            "eq-agent-{}-{}-{}",
            std::process::id(),
            name,
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    fn write_token(dir: &Path, name: &str, value: &str, mode: u32) -> PathBuf {
        let path = dir.join(name);
        std::fs::write(&path, value).expect("write token");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode))
                .expect("chmod token");
        }
        #[cfg(not(unix))]
        {
            let _ = mode;
        }
        path
    }

    #[test]
    fn token_file_requires_owner_only_mode() {
        let dir = temp_dir("token-mode");
        let open = write_token(&dir, "open.token", "token-a", 0o644);
        let err = load_token_file(&open).expect_err("0644 must be rejected");
        assert_eq!(err.kind, ErrorKind::TokenFile);
        assert_eq!(err.exit_code, 2);
        let strict = write_token(&dir, "strict.token", "token-b\n", 0o600);
        assert_eq!(load_token_file(&strict).expect("0600 accepted"), "token-b");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn missing_empty_and_multiline_tokens_are_rejected() {
        let dir = temp_dir("token-invalid");
        let missing = dir.join("missing.token");
        assert_eq!(
            load_token_file(&missing).expect_err("missing").kind,
            ErrorKind::TokenFile
        );
        let empty = write_token(&dir, "empty.token", " \n", 0o600);
        assert_eq!(
            load_token_file(&empty).expect_err("empty").kind,
            ErrorKind::TokenFile
        );
        let multiline = write_token(&dir, "multi.token", "one\ntwo\n", 0o600);
        assert_eq!(
            load_token_file(&multiline).expect_err("multiline").kind,
            ErrorKind::TokenFile
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn category_mapping_and_exit_codes_are_stable() {
        let unauthorized = AgentError::from_admin(&AdminError::Api {
            status: 401,
            code: Some("EXY-ADM-401".to_owned()),
            message: "bad token".to_owned(),
            body: "BODY-SECRET".to_owned(),
            retry_after: None,
        });
        assert_eq!(unauthorized.kind, ErrorKind::Unauthorized);
        assert_eq!(unauthorized.state(), "auth_rejected");
        assert_eq!(unauthorized.exit_code, 4);
        assert_eq!(unauthorized.http_status, Some(401));
        assert!(!unauthorized.message.contains("BODY-SECRET"));
        assert!(!unauthorized.is_retryable());

        let forbidden = AgentError::from_admin(&AdminError::Api {
            status: 403,
            code: None,
            message: "no read scope".to_owned(),
            body: String::new(),
            retry_after: None,
        });
        assert_eq!(forbidden.kind, ErrorKind::Forbidden);
        assert_eq!(forbidden.exit_code, 4);

        let down = AgentError::from_admin(&AdminError::Transport("connect failed".to_owned()));
        assert_eq!(down.kind, ErrorKind::Unavailable);
        assert_eq!(down.state(), "unavailable");
        assert_eq!(down.exit_code, 3);
        assert!(down.is_retryable());

        let timeout = AgentError::from_admin(&AdminError::Timeout("slow".to_owned()));
        assert_eq!(timeout.kind, ErrorKind::Timeout);
        assert!(timeout.is_retryable());

        let server_error = AgentError::from_admin(&AdminError::Api {
            status: 503,
            code: None,
            message: "busy".to_owned(),
            body: String::new(),
            retry_after: None,
        });
        assert_eq!(server_error.kind, ErrorKind::ServerError);
        assert!(server_error.is_retryable());

        let protocol = AgentError::from_admin(&AdminError::Api {
            status: 404,
            code: None,
            message: "missing".to_owned(),
            body: String::new(),
            retry_after: None,
        });
        assert_eq!(protocol.kind, ErrorKind::Protocol);
        assert_eq!(protocol.exit_code, 5);
        assert!(!protocol.is_retryable());
    }

    #[test]
    fn backoff_is_exponential_and_capped() {
        let backoff = Backoff::new(100, 1_000).expect("valid backoff");
        assert_eq!(backoff.delay(0), Duration::from_millis(100));
        assert_eq!(backoff.delay(1), Duration::from_millis(100));
        assert_eq!(backoff.delay(2), Duration::from_millis(200));
        assert_eq!(backoff.delay(3), Duration::from_millis(400));
        assert_eq!(backoff.delay(100), Duration::from_millis(1_000));
        assert!(Backoff::new(0, 1).is_err());
        assert!(Backoff::new(2_000, 1_000).is_err());
    }

    #[test]
    fn config_rejects_tcp_urls_and_invalid_bounds() {
        let token = PathBuf::from("/tmp/token");
        assert!(AgentConfig::new("http://127.0.0.1:9090", token.clone(), 1_000, 1_000).is_err());
        assert!(AgentConfig::new("/tmp/api.sock", token.clone(), 0, 1_000).is_err());
        assert!(AgentConfig::new("/tmp/api.sock", token.clone(), 1_000, 0).is_err());
        assert!(WatchOptions::new(0, 100, 1_000).is_err());
        assert!(WatchOptions::new(1_000, 2_000, 1_000).is_err());
        assert!(AgentConfig::new("/tmp/api.sock", token, 1_000, 1_000).is_ok());
    }

    #[test]
    fn agent_source_has_no_listener_or_shell() {
        let source = concat!(
            include_str!("lib.rs"),
            include_str!("main.rs"),
            include_str!("remote.rs"),
            include_str!("identity.rs"),
            include_str!("enroll.rs"),
            include_str!("renew.rs")
        );
        let forbidden = [
            concat!("Tcp", "Listener"),
            concat!("std::process::", "Command"),
            concat!("tokio::", "process"),
            concat!("Command::", "new"),
        ];
        for needle in forbidden {
            assert!(!source.contains(needle), "forbidden source token: {needle}");
        }
    }
}
