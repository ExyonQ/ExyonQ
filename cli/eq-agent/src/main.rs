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
//! `eq-agent` W2-01 local base plus W2-02 outbound mTLS HTTP/2 transport.
//!
//! Local commands (`status`, `capabilities`, `watch`) keep their W2-01
//! contract. Optional remote commands (`remote`, `remote-watch`) use an
//! explicit HTTPS/HTTP/2 mTLS configuration (`--remote-*`), are disabled when
//! not fully configured, and never read or send the local Admin token.
//!
//! There is no listener, no token CLI flag, no shell and no host/Docker
//! operation in this increment.

use clap::{Parser, Subcommand, ValueEnum};
use eq_agent::identity::DEFAULT_IDENTITY_DIR;
use eq_agent::remote::{DEFAULT_REMOTE_CONNECT_TIMEOUT_MS, DEFAULT_REMOTE_REQUEST_TIMEOUT_MS};
use eq_agent::{
    enroll_agent, host_fingerprint_report, identity_init, identity_install, read_capabilities,
    read_remote, read_status, remote_watch, renew_agent, AgentConfig, AgentError, AgentInfo,
    CapabilitiesReport, EnrollConfig, EnrollReport, HostFingerprintReport, IdentityInitReport,
    IdentityInstallReport, RemoteConfig, RemoteEvent, RemoteReport, RenewConfig, RenewReport,
    StatusReport, WatchEvent, WatchOptions, DEFAULT_BACKOFF_BASE_MS, DEFAULT_BACKOFF_MAX_MS,
    DEFAULT_CONNECT_TIMEOUT_MS, DEFAULT_INTERVAL_MS, DEFAULT_RENEW_BEFORE_SECONDS,
    DEFAULT_RENEW_MAX_ATTEMPTS, DEFAULT_RENEW_RETRY_BACKOFF_MS, DEFAULT_REQUEST_TIMEOUT_MS,
    DEFAULT_SOCKET,
};
use serde::Serialize;
use std::io::Write;
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Parser)]
#[command(
    name = "eq-agent",
    version = env!("CARGO_PKG_VERSION"),
    about = "ExyonQ host agent (local UDS reads + optional outbound mTLS HTTP/2; no listener)"
)]
struct Cli {
    /// Local Admin API Unix socket (default: EQ_AGENT_ADMIN_SOCKET or /run/exyonq/api.sock).
    #[arg(long, global = true)]
    socket: Option<PathBuf>,
    /// File containing the Admin API token. Must be 0600 on Unix; prefer this over any inline secret.
    #[arg(long, global = true)]
    token_file: Option<PathBuf>,
    /// Per-request timeout in milliseconds for read calls.
    #[arg(long, global = true, default_value_t = DEFAULT_REQUEST_TIMEOUT_MS)]
    timeout_ms: u64,
    /// Connect timeout in milliseconds for the Unix socket client.
    #[arg(long, global = true, default_value_t = DEFAULT_CONNECT_TIMEOUT_MS)]
    connect_timeout_ms: u64,
    /// Local identity directory for `identity init`/`identity install` (default: /var/lib/eq-agent).
    #[arg(long, global = true)]
    identity_dir: Option<PathBuf>,
    /// Remote panel endpoint (https:// only; optional, enables remote transport with all --remote-* files).
    #[arg(long, global = true)]
    remote_url: Option<String>,
    /// PEM CA bundle used to verify the remote server (required with remote transport).
    #[arg(long, global = true)]
    remote_ca_file: Option<PathBuf>,
    /// Installed local identity directory to use for the remote client certificate/key.
    #[arg(long, global = true)]
    remote_identity_dir: Option<PathBuf>,
    /// CA used only to validate the local client identity (distinct from --remote-ca-file for server trust).
    #[arg(long, global = true)]
    remote_client_ca_file: Option<PathBuf>,
    /// PEM client certificate presented to the remote server (required with remote transport unless --remote-identity-dir).
    #[arg(long, global = true)]
    remote_cert_file: Option<PathBuf>,
    /// PEM client private key for mTLS; must be 0600 on Unix (required with remote transport).
    #[arg(long, global = true)]
    remote_key_file: Option<PathBuf>,
    /// Total request timeout for remote probes in milliseconds.
    #[arg(long, global = true, default_value_t = DEFAULT_REMOTE_REQUEST_TIMEOUT_MS)]
    remote_timeout_ms: u64,
    /// Connect timeout for the remote mTLS client in milliseconds.
    #[arg(long, global = true, default_value_t = DEFAULT_REMOTE_CONNECT_TIMEOUT_MS)]
    remote_connect_timeout_ms: u64,
    /// Output format.
    #[arg(long, global = true, value_enum, default_value_t = OutputFormat::Human)]
    format: OutputFormat,
    #[command(subcommand)]
    command: Command,
}

#[derive(Clone, Copy, Debug, ValueEnum, Default)]
enum OutputFormat {
    #[default]
    Human,
    Json,
}

#[derive(Clone, Subcommand)]
enum Command {
    /// Read health, version and capabilities through the local Admin API (authenticated).
    Status,
    /// Read only the effective server capabilities through the local Admin API.
    Capabilities,
    /// Poll the local server, reconnect with capped backoff and emit state transitions.
    Watch {
        /// Poll interval while the server is online.
        #[arg(long, default_value_t = DEFAULT_INTERVAL_MS)]
        interval_ms: u64,
        /// First reconnect delay after a retryable failure.
        #[arg(long, default_value_t = DEFAULT_BACKOFF_BASE_MS)]
        backoff_base_ms: u64,
        /// Maximum reconnect delay.
        #[arg(long, default_value_t = DEFAULT_BACKOFF_MAX_MS)]
        backoff_max_ms: u64,
    },
    /// One authenticated HTTPS/HTTP/2 mTLS request to the configured remote (no local token).
    Remote,
    /// Poll the remote mTLS endpoint, reconnect with capped backoff and emit state transitions.
    RemoteWatch {
        /// Poll interval while the remote is online.
        #[arg(long, default_value_t = DEFAULT_INTERVAL_MS)]
        interval_ms: u64,
        /// First reconnect delay after a retryable failure.
        #[arg(long, default_value_t = DEFAULT_BACKOFF_BASE_MS)]
        backoff_base_ms: u64,
        /// Maximum reconnect delay.
        #[arg(long, default_value_t = DEFAULT_BACKOFF_MAX_MS)]
        backoff_max_ms: u64,
    },
    /// Local agent identity: generate key/CSR or install a CA-signed certificate.
    Identity {
        #[command(subcommand)]
        command: IdentityCommand,
    },
    /// Compute the public host fingerprint used to bind an enrollment token.
    HostFingerprint {
        /// Explicit host-id file (regular, non-empty); otherwise /etc/machine-id.
        #[arg(long)]
        host_id_file: Option<PathBuf>,
    },
    /// Enroll the existing local key/CSR using a one-time token over HTTPS.
    Enroll {
        /// Enrollment endpoint URL (https://.../v1/agent/enroll; no token in URL).
        #[arg(long)]
        enroll_url: String,
        /// Explicit CA used to verify the enrollment server TLS identity.
        #[arg(long)]
        enroll_ca_file: PathBuf,
        /// File containing the one-time token (mode 0600); never passed as an argument.
        #[arg(long)]
        enroll_token_file: PathBuf,
        /// Context id the token is bound to.
        #[arg(long)]
        context_id: String,
        /// Explicit host-id file used for the host fingerprint (otherwise /etc/machine-id).
        #[arg(long)]
        host_id_file: Option<PathBuf>,
        /// Total enrollment request timeout in milliseconds.
        #[arg(long, default_value_t = DEFAULT_REQUEST_TIMEOUT_MS)]
        timeout_ms: u64,
        /// Connect timeout in milliseconds.
        #[arg(long, default_value_t = DEFAULT_CONNECT_TIMEOUT_MS)]
        connect_timeout_ms: u64,
    },
    /// Renew the local leaf certificate with the current mTLS identity (same key/CSR; no key/CA rotation).
    Renew {
        /// Renewal endpoint URL (https://.../v1/control/renew).
        #[arg(long)]
        renew_url: String,
        /// Explicit CA used to verify the control listener TLS identity.
        #[arg(long)]
        renew_ca_file: PathBuf,
        /// Renew only when the active leaf expires within this many seconds.
        #[arg(long, default_value_t = DEFAULT_RENEW_BEFORE_SECONDS)]
        renew_before_seconds: i64,
        /// Maximum attempts for transient failures (bounded retry).
        #[arg(long, default_value_t = DEFAULT_RENEW_MAX_ATTEMPTS)]
        max_attempts: u32,
        /// Linear retry wait per attempt, in milliseconds.
        #[arg(long, default_value_t = DEFAULT_RENEW_RETRY_BACKOFF_MS)]
        retry_backoff_ms: u64,
        /// Total request timeout in milliseconds.
        #[arg(long, default_value_t = DEFAULT_REQUEST_TIMEOUT_MS)]
        timeout_ms: u64,
        /// Connect timeout in milliseconds.
        #[arg(long, default_value_t = DEFAULT_CONNECT_TIMEOUT_MS)]
        connect_timeout_ms: u64,
    },
}

#[derive(Clone, Subcommand)]
enum IdentityCommand {
    /// Generate a local private key and CSR (never overwrites an existing identity).
    Init {
        /// Subject common name for the CSR.
        #[arg(long, default_value = "eq-agent")]
        common_name: String,
    },
    /// Validate and install a CA-signed client certificate for the local key.
    Install {
        /// CA-signed client certificate in PEM.
        #[arg(long)]
        cert_file: PathBuf,
        /// CA certificate in PEM used to verify the client certificate.
        #[arg(long)]
        ca_file: PathBuf,
        /// Explicitly replace an existing installed certificate atomically.
        #[arg(long)]
        replace: bool,
    },
}

fn env_path(name: &str) -> Option<PathBuf> {
    match std::env::var_os(name) {
        Some(value) if !value.is_empty() => Some(PathBuf::from(value)),
        _ => None,
    }
}

fn env_string(name: &str) -> Option<String> {
    match std::env::var(name) {
        Ok(value) if !value.is_empty() => Some(value),
        _ => None,
    }
}

fn env_or_cli_string(cli_value: &Option<String>, env_name: &str) -> Option<String> {
    match cli_value {
        Some(value) if !value.is_empty() => Some(value.clone()),
        Some(_) => None,
        None => env_string(env_name),
    }
}

fn env_or_cli_path(cli_value: &Option<PathBuf>, env_name: &str) -> Option<PathBuf> {
    match cli_value {
        Some(path) if !path.as_os_str().is_empty() => Some(path.clone()),
        Some(_) => None,
        None => env_path(env_name),
    }
}

fn identity_dir(cli: &Cli) -> Result<PathBuf, AgentError> {
    match env_or_cli_path(&cli.identity_dir, "EQ_AGENT_IDENTITY_DIR") {
        Some(path) => Ok(path),
        None => Ok(PathBuf::from(DEFAULT_IDENTITY_DIR)),
    }
}

fn remote_config(cli: &Cli) -> Result<Option<RemoteConfig>, AgentError> {
    let url = env_or_cli_string(&cli.remote_url, "EQ_AGENT_REMOTE_URL");
    let ca = env_or_cli_path(&cli.remote_ca_file, "EQ_AGENT_REMOTE_CA_FILE");
    let identity_dir = env_or_cli_path(&cli.remote_identity_dir, "EQ_AGENT_REMOTE_IDENTITY_DIR");
    let client_ca = env_or_cli_path(&cli.remote_client_ca_file, "EQ_AGENT_REMOTE_CLIENT_CA_FILE");
    let cert = env_or_cli_path(&cli.remote_cert_file, "EQ_AGENT_REMOTE_CERT_FILE");
    let key = env_or_cli_path(&cli.remote_key_file, "EQ_AGENT_REMOTE_KEY_FILE");
    let any = url.is_some()
        || ca.is_some()
        || identity_dir.is_some()
        || client_ca.is_some()
        || cert.is_some()
        || key.is_some();
    if !any {
        return Ok(None);
    }
    if identity_dir.is_some() && (cert.is_some() || key.is_some()) {
        return Err(AgentError::config(
            "use either --remote-identity-dir or --remote-cert-file/--remote-key-file, not both",
        ));
    }
    let mut missing = Vec::new();
    if url.is_none() {
        missing.push("remote-url");
    }
    if ca.is_none() {
        missing.push("remote-ca-file");
    }
    if identity_dir.is_some() && client_ca.is_none() {
        missing.push("remote-client-ca-file");
    }
    if identity_dir.is_none() {
        if cert.is_none() {
            missing.push("remote-cert-file");
        }
        if key.is_none() {
            missing.push("remote-key-file");
        }
    }
    if !missing.is_empty() {
        return Err(AgentError::config(format!(
            "incomplete remote configuration: missing {}",
            missing.join(", ")
        )));
    }
    let url = match url {
        Some(value) => value,
        None => {
            return Err(AgentError::config(
                "incomplete remote configuration: missing remote-url",
            ))
        }
    };
    let ca = match ca {
        Some(value) => value,
        None => {
            return Err(AgentError::config(
                "incomplete remote configuration: missing remote-ca-file",
            ))
        }
    };
    let (cert, key) = match identity_dir {
        Some(dir) => (dir.join("agent.crt"), dir.join("agent.key")),
        None => {
            let cert = match cert {
                Some(value) => value,
                None => {
                    return Err(AgentError::config(
                        "incomplete remote configuration: missing remote-cert-file",
                    ))
                }
            };
            let key = match key {
                Some(value) => value,
                None => {
                    return Err(AgentError::config(
                        "incomplete remote configuration: missing remote-key-file",
                    ))
                }
            };
            (cert, key)
        }
    };
    let config = RemoteConfig::new(
        url,
        ca,
        cert,
        key,
        cli.remote_timeout_ms,
        cli.remote_connect_timeout_ms,
    )?;
    match client_ca {
        Some(path) => config.with_identity_ca(path).map(Some),
        None => Ok(Some(config)),
    }
}

fn agent_config(cli: &Cli) -> Result<AgentConfig, AgentError> {
    let socket = match &cli.socket {
        Some(path) => path.clone(),
        None => match env_path("EQ_AGENT_ADMIN_SOCKET") {
            Some(path) => path,
            None => PathBuf::from(DEFAULT_SOCKET),
        },
    };
    let token_file = match &cli.token_file {
        Some(path) => path.clone(),
        None => env_path("EQ_AGENT_ADMIN_TOKEN_FILE").ok_or_else(|| {
            AgentError::config(
                "no admin token file: pass --token-file or set EQ_AGENT_ADMIN_TOKEN_FILE",
            )
        })?,
    };
    AgentConfig::new(socket, token_file, cli.timeout_ms, cli.connect_timeout_ms)
}

async fn run(cli: Cli) -> Result<(), AgentError> {
    let format = cli.format;
    let remote = remote_config(&cli)?;
    let command = cli.command.clone();
    match command {
        Command::Status => {
            let config = agent_config(&cli)?;
            let report = read_status(&config).await?;
            match format {
                OutputFormat::Json => emit_json(&report),
                OutputFormat::Human => {
                    print_status(&report);
                    Ok(())
                }
            }
        }
        Command::Capabilities => {
            let config = agent_config(&cli)?;
            let report = read_capabilities(&config).await?;
            match format {
                OutputFormat::Json => emit_json(&report),
                OutputFormat::Human => {
                    print_capabilities(&report);
                    Ok(())
                }
            }
        }
        Command::Watch {
            interval_ms,
            backoff_base_ms,
            backoff_max_ms,
        } => {
            let config = agent_config(&cli)?;
            let options = WatchOptions::new(interval_ms, backoff_base_ms, backoff_max_ms)?;
            let mut emit = |event: &WatchEvent| -> Result<(), AgentError> {
                match format {
                    OutputFormat::Json => emit_json(event),
                    OutputFormat::Human => {
                        print_watch_event(event);
                        Ok(())
                    }
                }
            };
            eq_agent::watch(&config, options, &mut emit, shutdown_signal()).await
        }
        Command::Remote => {
            let remote = remote.ok_or_else(|| {
                AgentError::config(
                    "remote transport is disabled: configure --remote-url, --remote-ca-file, --remote-cert-file and --remote-key-file",
                )
            })?;
            let report = read_remote(&remote).await?;
            match format {
                OutputFormat::Json => emit_json(&report),
                OutputFormat::Human => {
                    print_remote(&report);
                    Ok(())
                }
            }
        }
        Command::RemoteWatch {
            interval_ms,
            backoff_base_ms,
            backoff_max_ms,
        } => {
            let remote = remote.ok_or_else(|| {
                AgentError::config(
                    "remote transport is disabled: configure --remote-url, --remote-ca-file, --remote-cert-file and --remote-key-file",
                )
            })?;
            let options = WatchOptions::new(interval_ms, backoff_base_ms, backoff_max_ms)?;
            let mut emit = |event: &RemoteEvent| -> Result<(), AgentError> {
                match format {
                    OutputFormat::Json => emit_json(event),
                    OutputFormat::Human => {
                        print_remote_event(event);
                        Ok(())
                    }
                }
            };
            remote_watch(&remote, options, &mut emit, shutdown_signal()).await
        }
        Command::Identity { command } => {
            let dir = identity_dir(&cli)?;
            match command {
                IdentityCommand::Init { common_name } => {
                    let report = identity_init(&dir, &common_name)?;
                    match format {
                        OutputFormat::Json => emit_json(&report),
                        OutputFormat::Human => {
                            print_identity_init(&report);
                            Ok(())
                        }
                    }
                }
                IdentityCommand::Install {
                    cert_file,
                    ca_file,
                    replace,
                } => {
                    let report = identity_install(&dir, &cert_file, &ca_file, replace)?;
                    match format {
                        OutputFormat::Json => emit_json(&report),
                        OutputFormat::Human => {
                            print_identity_install(&report);
                            Ok(())
                        }
                    }
                }
            }
        }
        Command::HostFingerprint { host_id_file } => {
            let report = host_fingerprint_report(host_id_file.as_deref())?;
            match format {
                OutputFormat::Json => emit_json(&report),
                OutputFormat::Human => {
                    print_host_fingerprint(&report);
                    Ok(())
                }
            }
        }
        Command::Enroll {
            enroll_url,
            enroll_ca_file,
            enroll_token_file,
            context_id,
            host_id_file,
            timeout_ms,
            connect_timeout_ms,
        } => {
            let config = EnrollConfig::new(
                enroll_url,
                enroll_ca_file,
                enroll_token_file,
                context_id,
                host_id_file,
                cli.identity_dir
                    .clone()
                    .filter(|path| !path.as_os_str().is_empty())
                    .or_else(|| env_path("EQ_AGENT_IDENTITY_DIR"))
                    .unwrap_or_else(|| std::path::PathBuf::from(DEFAULT_IDENTITY_DIR)),
                timeout_ms,
                connect_timeout_ms,
            )?;
            let report = enroll_agent(&config).await?;
            match format {
                OutputFormat::Json => emit_json(&report),
                OutputFormat::Human => {
                    print_enroll_report(&report);
                    Ok(())
                }
            }
        }
        Command::Renew {
            renew_url,
            renew_ca_file,
            renew_before_seconds,
            max_attempts,
            retry_backoff_ms,
            timeout_ms,
            connect_timeout_ms,
        } => {
            let dir = identity_dir(&cli)?;
            let config = RenewConfig::new(
                renew_url,
                renew_ca_file,
                dir,
                renew_before_seconds,
                max_attempts,
                retry_backoff_ms,
                timeout_ms,
                connect_timeout_ms,
            )?;
            let report = renew_agent(&config).await?;
            match format {
                OutputFormat::Json => emit_json(&report),
                OutputFormat::Human => {
                    print_renew_report(&report);
                    Ok(())
                }
            }
        }
    }
}

fn emit_json<T: Serialize>(value: &T) -> Result<(), AgentError> {
    let stdout = std::io::stdout();
    let mut handle = stdout.lock();
    serde_json::to_writer(&mut handle, value)
        .map_err(|error| AgentError::output(error.to_string()))?;
    handle
        .write_all(b"\n")
        .map_err(|error| AgentError::output(error.to_string()))?;
    handle
        .flush()
        .map_err(|error| AgentError::output(error.to_string()))
}

fn print_status(report: &StatusReport) {
    println!(
        "ok agent={}/{} state={} socket={}",
        report.agent.name, report.agent.version, report.state, report.socket
    );
    println!(
        "server.health.status={} generation={} revision={} draining={} reload_in_progress={}",
        report.server.health.status,
        report.server.health.generation,
        report.server.health.revision,
        report.server.health.draining,
        report.server.health.reload_in_progress
    );
    println!(
        "server.version.package_version={} target={} api_versions={}",
        report.server.version.build.package_version,
        report.server.version.build.target,
        report.server.version.api_versions.join(",")
    );
    println!(
        "capabilities.contract_version={} features={} limits.max_connections={} limits.max_body_bytes={}",
        report.server.capabilities.contract_version,
        report.server.capabilities.features.len(),
        report.server.capabilities.limits.max_connections,
        report.server.capabilities.limits.max_body_bytes
    );
}

fn print_capabilities(report: &CapabilitiesReport) {
    let active: Vec<&str> = report
        .capabilities
        .features
        .iter()
        .filter(|(_, status)| status.active)
        .map(|(name, _)| name.as_str())
        .collect();
    println!(
        "ok agent={}/{} state={} socket={}",
        report.agent.name, report.agent.version, report.state, report.socket
    );
    println!(
        "capabilities.contract_version={} api_versions={} package_version={} target={}",
        report.capabilities.contract_version,
        report.capabilities.api_versions.join(","),
        report.capabilities.build.package_version,
        report.capabilities.build.target
    );
    println!(
        "capabilities.features={} active={}",
        report.capabilities.features.len(),
        active.join(",")
    );
}

fn print_watch_event(event: &WatchEvent) {
    match event.state {
        "online" => {
            let health = event
                .server
                .as_ref()
                .map(|server| server.health.status.as_str())
                .unwrap_or("-");
            println!(
                "event=state state=online attempt={} health={}",
                event.attempt, health
            );
        }
        "offline" => {
            let kind = event
                .error
                .as_ref()
                .map(|error| format!("{:?}", error.kind))
                .unwrap_or_else(|| "-".to_owned());
            println!(
                "event=state state=offline attempt={} kind={}",
                event.attempt, kind
            );
        }
        other => println!("event=state state={} attempt={}", other, event.attempt),
    }
}

fn print_identity_init(report: &IdentityInitReport) {
    println!(
        "ok agent={}/{} identity_dir={} key_file={} key_permissions={} csr_file={} common_name={}",
        report.agent.name,
        report.agent.version,
        report.identity_dir,
        report.key_file,
        report.key_permissions,
        report.csr_file,
        report.common_name
    );
    println!("csr_sha256={}", report.csr_sha256);
}

fn print_identity_install(report: &IdentityInstallReport) {
    println!(
        "ok agent={}/{} identity_dir={} key_file={} cert_file={} replaced={}",
        report.agent.name,
        report.agent.version,
        report.identity_dir,
        report.key_file,
        report.cert_file,
        report.replaced
    );
    println!(
        "subject={:?} issuer={:?} not_before_unix={} not_after_unix={}",
        report.subject, report.issuer, report.not_before_unix, report.not_after_unix
    );
    println!(
        "cert_sha256={} ca_sha256={}",
        report.cert_sha256, report.ca_sha256
    );
}

fn print_host_fingerprint(report: &HostFingerprintReport) {
    println!(
        "ok agent={}/{} host_fingerprint={} source={}",
        report.agent.name, report.agent.version, report.host_fingerprint, report.source
    );
}

fn print_enroll_report(report: &EnrollReport) {
    println!(
        "ok state={} enrollment_id={} context_id={} agent_id={} host_fingerprint={}",
        report.state,
        report.enrollment_id,
        report.context_id,
        report.agent_id,
        report.host_fingerprint
    );
    println!(
        "certificate_sha256={} serial_hex={} not_before_unix={} not_after_unix={}",
        report.certificate_sha256, report.serial_hex, report.not_before_unix, report.not_after_unix
    );
    println!(
        "cert_file={} client_ca_file={} server_ca_file={}",
        report.cert_file, report.client_ca_file, report.server_ca_file
    );
}

fn print_renew_report(report: &RenewReport) {
    println!(
        "ok state={} agent_id={} certificate_sha256={} serial_hex={} not_before_unix={} not_after_unix={} remaining_seconds={} attempts={}",
        report.state,
        report.agent_id,
        report.certificate_sha256,
        report.serial_hex,
        report.not_before_unix,
        report.not_after_unix,
        report.remaining_seconds,
        report.attempts
    );
    if let Some(previous) = &report.previous_certificate_sha256 {
        println!("previous_certificate_sha256={previous}");
    }
    if let Some(enrollment_id) = &report.enrollment_id {
        println!("enrollment_id={enrollment_id}");
    }
    if let Some(context_id) = &report.context_id {
        println!("context_id={context_id}");
    }
    println!(
        "identity_dir={} cert_file={} renew_before_seconds={}",
        report.identity_dir, report.cert_file, report.renew_before_seconds
    );
}

fn print_remote(report: &RemoteReport) {
    println!(
        "ok agent={}/{} state={} http_version={} alpn={} status={} tls_version={}",
        report.agent.name,
        report.agent.version,
        report.state,
        report.remote.http_version,
        report.remote.alpn,
        report.remote.status,
        report.remote.tls_version
    );
    println!(
        "remote.url={} peer_certificate_sha256={} body_bytes={} body_sha256={}",
        report.remote.url,
        report.remote.peer_certificate_sha256,
        report.remote.body_bytes,
        report.remote.body_sha256
    );
}

fn print_remote_event(event: &RemoteEvent) {
    match event.state {
        "online" => {
            let remote = event.remote.as_ref();
            let http_version = remote.map(|item| item.http_version.as_str()).unwrap_or("-");
            let status = remote
                .map(|item| item.status.to_string())
                .unwrap_or_else(|| "-".to_owned());
            let tls_version = remote.map(|item| item.tls_version.as_str()).unwrap_or("-");
            println!(
                "event=remote_state state=online attempt={} http_version={} status={} tls_version={}",
                event.attempt, http_version, status, tls_version
            );
        }
        "offline" => {
            let kind = event
                .error
                .as_ref()
                .map(|error| format!("{:?}", error.kind))
                .unwrap_or_else(|| "-".to_owned());
            println!(
                "event=remote_state state=offline attempt={} kind={}",
                event.attempt, kind
            );
        }
        other => println!(
            "event=remote_state state={} attempt={}",
            other, event.attempt
        ),
    }
}

fn emit_error(format: OutputFormat, error: &AgentError) {
    match format {
        OutputFormat::Json => {
            #[derive(Serialize)]
            struct ErrorEnvelope<'a> {
                ok: bool,
                agent: AgentInfo,
                state: &'a str,
                error: &'a AgentError,
            }
            let envelope = ErrorEnvelope {
                ok: false,
                agent: AgentInfo::current(),
                state: error.state(),
                error,
            };
            if emit_json(&envelope).is_err() {
                eprintln!("eq-agent: {error}");
            }
        }
        OutputFormat::Human => eprintln!("eq-agent: {error}"),
    }
}

fn shutdown_signal() -> impl std::future::Future<Output = ()> {
    // Register OS signal handlers eagerly when the future is created, before
    // the watch loop opens a connection or emits an event. A later SIGTERM/
    // SIGINT is then queued and handled as a clean `stopped` shutdown instead
    // of hitting the default terminate disposition before the future is polled.
    #[cfg(unix)]
    let mut interrupt =
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt()).ok();
    #[cfg(unix)]
    let mut terminate =
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();
    async move {
        #[cfg(unix)]
        {
            let ctrl_c = async {
                match interrupt.as_mut() {
                    Some(signal) => {
                        signal.recv().await;
                    }
                    None => {
                        if tokio::signal::ctrl_c().await.is_err() {
                            std::future::pending::<()>().await;
                        }
                    }
                }
            };
            let terminate = async {
                match terminate.as_mut() {
                    Some(signal) => {
                        signal.recv().await;
                    }
                    None => std::future::pending::<()>().await,
                }
            };
            tokio::select! {
                _ = ctrl_c => {}
                _ = terminate => {}
            }
        }
        #[cfg(not(unix))]
        {
            let _ = tokio::signal::ctrl_c().await;
        }
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    let format = cli.format;
    match run(cli).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            emit_error(format, &error);
            ExitCode::from(error.exit_code)
        }
    }
}
