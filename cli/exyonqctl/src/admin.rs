//! ADM-07: `exyonqctl admin` — Admin API v1/v2 commands on the typed client.
//!
//! The legacy offline/control-socket commands in `main.rs` remain unchanged.
//! These commands talk to the real Admin API over a Unix socket or loopback
//! TCP and never print the server token. The only intentional secret output
//! is the one-time token/webhook secret returned by create/rotate, on the
//! explicit stdout channel of those commands.

use clap::{Args, Subcommand, ValueEnum};
use exyonq_control_api_client::v2::{
    self, AcmeIssueRequest, AdminClient, AdminError, BackupRestoreRequest, CachePurgeRequest,
    CertificateImportRequest, ConfigApplyRequest, ConfigRollbackRequest, JobAccepted, JobState,
    JobView, TokenCreate, UpstreamMemberPatch, VhostCreate, VhostPatch, WebhookCreate,
};
use serde::de::DeserializeOwned;
use std::io::Read;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

#[derive(Args)]
pub(crate) struct AdminArgs {
    #[command(subcommand)]
    pub(crate) command: AdminCommand,
    /// Admin API Unix socket (default: EXYONQ_ADMIN_SOCKET).
    #[arg(long, global = true)]
    pub(crate) socket: Option<PathBuf>,
    /// Admin API loopback URL, e.g. http://127.0.0.1:9090 (default:
    /// EXYONQ_ADMIN_URL).
    #[arg(long, global = true)]
    pub(crate) url: Option<String>,
    /// Server token. Prefer --token-file or EXYONQ_ADMIN_TOKEN to avoid shell
    /// history; the value is never printed or included in errors.
    #[arg(long, global = true)]
    pub(crate) token: Option<String>,
    /// File containing the server token (0600 recommended).
    #[arg(long, global = true)]
    pub(crate) token_file: Option<PathBuf>,
    /// Output format.
    #[arg(long, global = true, value_enum, default_value_t = AdminOutFormat::Human)]
    pub(crate) format: AdminOutFormat,
    /// Total per-request timeout in milliseconds for non-streaming calls
    /// (default 15000; SSE has no total timeout).
    #[arg(long, global = true)]
    pub(crate) timeout_ms: Option<u64>,
}

#[derive(Clone, Copy, Debug, ValueEnum, Default)]
pub(crate) enum AdminOutFormat {
    #[default]
    Human,
    Json,
}

#[derive(Subcommand)]
pub(crate) enum AdminCommand {
    /// Read live process health through /api/v1/health.
    Health,
    /// Read build and API versions through /api/v1/version.
    Version,
    /// Read effective build/config capabilities through /api/v1/capabilities.
    Capabilities,
    /// Print the runtime OpenAPI document (JSON).
    Openapi,
    /// Reload the bound configuration through /api/v1/reload.
    Reload,
    /// Stop accepting new connections through /api/v1/drain.
    Drain,
    /// Request graceful shutdown through /api/v1/shutdown.
    Shutdown,
    /// Configuration revision/validate/apply/rollback operations.
    Config {
        #[command(subcommand)]
        command: AdminConfigCommand,
    },
    /// Vhost CRUD through /api/v1/config/vhosts.
    Vhosts {
        #[command(subcommand)]
        command: AdminVhostCommand,
    },
    /// Async job inspection and cancellation through /api/v2/jobs.
    Jobs {
        #[command(subcommand)]
        command: AdminJobCommand,
    },
    /// Configuration backup operations through /api/v1/backups.
    Backups {
        #[command(subcommand)]
        command: AdminBackupCommand,
    },
    /// Admin token lifecycle through /api/v2/tokens.
    Tokens {
        #[command(subcommand)]
        command: AdminTokenCommand,
    },
    /// Read the audit log through /api/v2/audit.
    Audit {
        /// Export NDJSON through /api/v2/audit/export instead of JSON.
        #[arg(long)]
        export: bool,
    },
    /// Read a bounded page of access logs through /api/v1/logs.
    Logs {
        #[arg(long)]
        offset: Option<usize>,
        #[arg(long)]
        limit: Option<usize>,
    },
    /// Read Prometheus metrics through /api/v1/metrics.
    Metrics,
    /// Consume access-log SSE (/api/v1/logs/stream) or audit-event SSE
    /// (/api/v2/events/stream). Reconnect with --last-event-id; a gap event is
    /// reported as a gap, never as lossless recovery.
    Stream {
        #[arg(value_enum)]
        kind: AdminStreamKind,
        /// Last-Event-ID header: string for logs; numeric audit seq for events.
        #[arg(long)]
        last_event_id: Option<String>,
        /// Stop after this many events (0 = until timeout/EOF).
        #[arg(long, default_value_t = 1)]
        max_events: usize,
        /// Overall wall-clock timeout in seconds.
        #[arg(long, default_value_t = 30)]
        timeout_s: u64,
    },
    /// Read or update upstream members through /api/v1/upstreams.
    Upstreams {
        #[command(subcommand)]
        command: AdminUpstreamCommand,
    },
    /// Purge one cached URL identity through /api/v1/cache/purge.
    Cache {
        #[command(subcommand)]
        command: AdminCacheCommand,
    },
    /// Audit webhook subscription and delivery operations.
    Webhooks {
        #[command(subcommand)]
        command: AdminWebhookCommand,
    },
    /// Certificate inventory and operations (ACME issue/renew/revoke consume
    /// real jobs; inspect them with `admin jobs wait`).
    Certificates {
        #[command(subcommand)]
        command: AdminCertificateCommand,
    },
}

#[derive(Clone, Copy, Debug, ValueEnum)]
pub(crate) enum AdminStreamKind {
    Logs,
    Events,
}

#[derive(Subcommand)]
pub(crate) enum AdminConfigCommand {
    /// Read the strong configuration revision ETag.
    Revision,
    /// Read the effective redacted configuration.
    Get,
    /// Validate a candidate config file.
    Validate {
        #[arg(long)]
        file: PathBuf,
    },
    /// Submit a config apply job (requires --if-match).
    Apply {
        #[arg(long)]
        file: PathBuf,
        #[arg(long)]
        if_match: String,
        /// Wait for the job to finish; a failed job exits nonzero.
        #[arg(long)]
        wait: bool,
        #[arg(long, default_value_t = 60)]
        timeout_s: u64,
    },
    /// Submit a rollback job (requires --if-match).
    Rollback {
        #[arg(long)]
        if_match: String,
        #[arg(long)]
        revision: Option<u64>,
        #[arg(long)]
        wait: bool,
        #[arg(long, default_value_t = 60)]
        timeout_s: u64,
    },
}

#[derive(Subcommand)]
pub(crate) enum AdminVhostCommand {
    /// List vhosts visible to the token.
    List,
    /// Read one vhost by domain.
    Get { domain: String },
    /// Create a vhost from a JSON VhostCreate document.
    Create {
        #[arg(long)]
        file: PathBuf,
        #[arg(long)]
        if_match: Option<String>,
    },
    /// Patch a vhost from a JSON VhostPatch document.
    Patch {
        domain: String,
        #[arg(long)]
        file: PathBuf,
        #[arg(long)]
        if_match: Option<String>,
    },
    /// Delete a vhost.
    Delete {
        domain: String,
        #[arg(long)]
        if_match: Option<String>,
    },
}

#[derive(Subcommand)]
pub(crate) enum AdminJobCommand {
    /// Read one job.
    Get { id: String },
    /// Poll until terminal. Exits 0 only for a succeeded job; failed,
    /// cancelled and timeout are nonzero and explicitly labelled.
    Wait {
        id: String,
        #[arg(long, default_value_t = 60)]
        timeout_s: u64,
        #[arg(long, default_value_t = 250)]
        poll_ms: u64,
    },
    /// Request cancellation.
    Cancel { id: String },
}

#[derive(Subcommand)]
pub(crate) enum AdminBackupCommand {
    List,
    Create,
    Get {
        id: String,
    },
    Verify {
        id: String,
    },
    /// Submit a restore job (requires --if-match).
    Restore {
        id: String,
        #[arg(long)]
        if_match: String,
        #[arg(long)]
        wait: bool,
        #[arg(long, default_value_t = 60)]
        timeout_s: u64,
        /// Optional JSON BackupRestoreRequest; defaults to health_gate=true.
        #[arg(long)]
        file: Option<PathBuf>,
    },
    Delete {
        id: String,
    },
}

#[derive(Subcommand)]
pub(crate) enum AdminTokenCommand {
    List,
    /// Create a token. Prints the one-time secret on stdout; never logs it.
    Create {
        name: String,
        #[arg(long, default_value = "viewer")]
        role: String,
        /// Comma-separated scopes; empty means role defaults.
        #[arg(long)]
        scopes: Option<String>,
        /// Comma-separated resources; default "*".
        #[arg(long)]
        resources: Option<String>,
        #[arg(long)]
        expires_at: Option<u64>,
    },
    Revoke {
        id: String,
    },
    /// Rotate a token; prints the new one-time secret on stdout.
    Rotate {
        id: String,
    },
}

#[derive(Subcommand)]
pub(crate) enum AdminUpstreamCommand {
    List,
    Get {
        name: String,
    },
    Set {
        name: String,
        id: String,
        #[arg(long)]
        enabled: Option<bool>,
        #[arg(long)]
        weight: Option<u32>,
    },
}

#[derive(Subcommand)]
pub(crate) enum AdminCacheCommand {
    Purge { url: String },
}

#[derive(Subcommand)]
pub(crate) enum AdminWebhookCommand {
    List,
    /// Create from a JSON WebhookCreate document; prints the one-time secret.
    Create {
        #[arg(long)]
        file: PathBuf,
    },
    Delete {
        id: String,
    },
    Deliveries {
        id: String,
    },
    Retry {
        id: String,
        delivery_id: String,
    },
}

#[derive(Subcommand)]
pub(crate) enum AdminCertificateCommand {
    List,
    /// Import from a JSON CertificateImportRequest document.
    Import {
        #[arg(long)]
        file: PathBuf,
        #[arg(long)]
        if_match: Option<String>,
    },
    /// Submit an ACME issue job from a JSON AcmeIssueRequest document.
    AcmeIssue {
        #[arg(long)]
        file: PathBuf,
    },
    Renew {
        id: String,
    },
    Revoke {
        id: String,
    },
}

fn configured_client(args: &AdminArgs) -> Result<AdminClient, AdminError> {
    let token = resolve_token(args)?;
    let mut builder = AdminClient::builder();
    if let Some(ms) = args.timeout_ms {
        if ms == 0 {
            return Err(AdminError::Config(
                "--timeout-ms must be greater than zero".to_owned(),
            ));
        }
        builder = builder.request_timeout(Duration::from_millis(ms));
    }
    let socket = args.socket.clone().or_else(|| {
        std::env::var_os("EXYONQ_ADMIN_SOCKET")
            .filter(|value| !value.is_empty())
            .map(PathBuf::from)
    });
    let url = args.url.clone().or_else(|| {
        std::env::var("EXYONQ_ADMIN_URL")
            .ok()
            .filter(|value| !value.is_empty())
    });
    match (socket, url) {
        (Some(_), Some(_)) => Err(AdminError::Config(
            "use either --socket/EXYONQ_ADMIN_SOCKET or --url/EXYONQ_ADMIN_URL, not both"
                .to_owned(),
        )),
        (Some(socket), None) => builder.unix_socket(socket).token(token).build(),
        (None, Some(url)) => builder.loopback_url(url)?.token(token).build(),
        (None, None) => Err(AdminError::Config(
            "no admin endpoint: pass --socket or --url, or set EXYONQ_ADMIN_SOCKET / EXYONQ_ADMIN_URL"
                .to_owned(),
        )),
    }
}

fn resolve_token(args: &AdminArgs) -> Result<String, AdminError> {
    if let Some(token) = &args.token {
        return Ok(token.clone());
    }
    if let Some(path) = &args.token_file {
        let raw = std::fs::read_to_string(path)
            .map_err(|err| AdminError::Config(format!("cannot read token file: {}", err.kind())))?;
        let token = raw.trim().to_owned();
        if token.is_empty() {
            return Err(AdminError::Config("token file is empty".to_owned()));
        }
        return Ok(token);
    }
    if let Ok(token) = std::env::var("EXYONQ_ADMIN_TOKEN") {
        if !token.is_empty() {
            return Ok(token);
        }
    }
    if let Ok(path) = std::env::var("EXYONQ_ADMIN_TOKEN_FILE") {
        let raw = std::fs::read_to_string(&path)
            .map_err(|err| AdminError::Config(format!("cannot read token file: {}", err.kind())))?;
        let token = raw.trim().to_owned();
        if !token.is_empty() {
            return Ok(token);
        }
    }
    Err(AdminError::Config(
        "no admin token: pass --token or --token-file, or set EXYONQ_ADMIN_TOKEN / EXYONQ_ADMIN_TOKEN_FILE"
            .to_owned(),
    ))
}

fn read_json<T: DeserializeOwned>(path: &PathBuf) -> Result<T, AdminError> {
    let raw = if path.as_os_str() == "-" {
        let mut raw = String::new();
        std::io::stdin()
            .read_to_string(&mut raw)
            .map_err(|err| AdminError::Config(format!("cannot read stdin: {err}")))?;
        raw
    } else {
        std::fs::read_to_string(path)
            .map_err(|err| AdminError::Config(format!("cannot read JSON file: {}", err.kind())))?
    };
    serde_json::from_str(&raw)
        .map_err(|err| AdminError::Config(format!("invalid JSON input: {err}")))
}

fn print_json<T: serde::Serialize>(value: &T) -> Result<(), AdminError> {
    let rendered = serde_json::to_string_pretty(value)
        .map_err(|err| AdminError::Config(format!("cannot render JSON: {err}")))?;
    println!("{rendered}");
    Ok(())
}

fn print_job(
    job: &JobView,
    accepted: bool,
    timed_out: bool,
    format: AdminOutFormat,
) -> Result<(), AdminError> {
    match format {
        AdminOutFormat::Json => print_json(&serde_json::json!({
            "accepted": accepted,
            "terminal": job.state.is_terminal(),
            "timed_out": timed_out,
            "job": job,
        })),
        AdminOutFormat::Human => {
            println!(
                "job_id={} kind={} state={} accepted={} terminal={} timed_out={}{}",
                job.job_id,
                job.kind,
                state_name(job.state),
                accepted,
                job.state.is_terminal(),
                timed_out,
                job.error
                    .as_deref()
                    .map(|error| format!(" error={error}"))
                    .unwrap_or_default()
            );
            Ok(())
        }
    }
}

fn accepted_job(job: &JobAccepted, format: AdminOutFormat) -> Result<(), AdminError> {
    match format {
        AdminOutFormat::Json => print_json(&serde_json::json!({
            "accepted": true,
            "terminal": job.state.is_terminal(),
            "job": job,
        })),
        AdminOutFormat::Human => {
            println!(
                "job_id={} state={} accepted=true terminal={} status_url={} cancel_url={}",
                job.job_id,
                state_name(job.state),
                job.state.is_terminal(),
                job.status_url,
                job.cancel_url
            );
            Ok(())
        }
    }
}

fn state_name(state: JobState) -> &'static str {
    match state {
        JobState::Pending => "pending",
        JobState::Running => "running",
        JobState::Succeeded => "succeeded",
        JobState::Failed => "failed",
        JobState::Cancelled => "cancelled",
    }
}

async fn finish_job(
    client: &AdminClient,
    accepted: &JobAccepted,
    wait: bool,
    timeout_s: u64,
    format: AdminOutFormat,
) -> Result<ExitCode, AdminError> {
    if !wait {
        accepted_job(accepted, format)?;
        return Ok(ExitCode::SUCCESS);
    }
    let wait_result = client
        .wait_job(
            &accepted.job_id,
            Duration::from_secs(timeout_s),
            Duration::from_millis(250),
        )
        .await?;
    // One terminal record for --wait: accepted=true plus the final state.
    print_job(&wait_result.view, true, wait_result.timed_out, format)?;
    Ok(job_exit(&wait_result.view, wait_result.timed_out))
}

fn job_exit(job: &JobView, timed_out: bool) -> ExitCode {
    if timed_out || !job.state.is_success() {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    }
}

fn map_error(error: AdminError) -> ExitCode {
    // The Display implementation never includes the token or full response
    // body; keep the message on stderr so stdout stays machine-consumable.
    eprintln!("exyonqctl admin: {error}");
    let code = match error.status() {
        Some(401) => 4,
        Some(403) => 5,
        Some(404) => 6,
        Some(409) => 7,
        Some(412) => 8,
        _ if error.is_transport() => 9,
        Some(400) => 10,
        Some(status) if status >= 500 => 11,
        _ => 1,
    };
    ExitCode::from(code)
}

pub(crate) fn run_admin(args: AdminArgs) -> ExitCode {
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            eprintln!("exyonqctl admin: cannot start runtime: {error}");
            return ExitCode::from(1);
        }
    };
    match runtime.block_on(run_admin_inner(&args)) {
        Ok(code) => code,
        Err(error) => map_error(error),
    }
}

async fn run_admin_inner(args: &AdminArgs) -> Result<ExitCode, AdminError> {
    let client = configured_client(args)?;
    let format = args.format;
    match &args.command {
        AdminCommand::Health => {
            let response = client.health().await?;
            match format {
                AdminOutFormat::Json => print_json(&response.data)?,
                AdminOutFormat::Human => println!(
                    "status={} generation={} revision={} draining={} reload_in_progress={}",
                    response.data.status,
                    response.data.generation,
                    response.data.revision,
                    response.data.draining,
                    response.data.reload_in_progress
                ),
            }
            Ok(ExitCode::SUCCESS)
        }
        AdminCommand::Version => {
            let response = client.version().await?;
            match format {
                AdminOutFormat::Json => print_json(&response.data)?,
                AdminOutFormat::Human => println!(
                    "package_version={} build_profile={} target={} api_versions={}",
                    response.data.build.package_version,
                    response.data.build.build_profile,
                    response.data.build.target,
                    response.data.api_versions.join(",")
                ),
            }
            Ok(ExitCode::SUCCESS)
        }
        AdminCommand::Capabilities => {
            let response = client.capabilities().await?;
            print_json(&response.data)?;
            Ok(ExitCode::SUCCESS)
        }
        AdminCommand::Openapi => {
            let response = client.openapi().await?;
            print_json(&response.data)?;
            Ok(ExitCode::SUCCESS)
        }
        AdminCommand::Reload => {
            let response = client.reload().await?;
            print_revision(&response.data, "reload", format)?;
            Ok(ExitCode::SUCCESS)
        }
        AdminCommand::Drain => {
            let response = client.drain().await?;
            print_revision(&response.data, "drain", format)?;
            Ok(ExitCode::SUCCESS)
        }
        AdminCommand::Shutdown => {
            let response = client.shutdown().await?;
            print_revision(&response.data, "shutdown", format)?;
            Ok(ExitCode::SUCCESS)
        }
        AdminCommand::Config { command } => run_config(&client, command, format).await,
        AdminCommand::Vhosts { command } => run_vhosts(&client, command, format).await,
        AdminCommand::Jobs { command } => run_jobs(&client, command, format).await,
        AdminCommand::Backups { command } => run_backups(&client, command, format).await,
        AdminCommand::Tokens { command } => run_tokens(&client, command, format).await,
        AdminCommand::Audit { export } => {
            if *export {
                let response = client.audit_export().await?;
                print!("{}", response.data);
                if !response.data.ends_with('\n') {
                    println!();
                }
            } else {
                let response = client.audit().await?;
                if matches!(format, AdminOutFormat::Json) {
                    print_json(&response.data)?;
                } else {
                    for record in &response.data {
                        println!(
                            "seq={} action={} result={} actor={} resource={}",
                            record.seq, record.action, record.result, record.actor, record.resource
                        );
                    }
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        AdminCommand::Logs { offset, limit } => {
            let response = client.logs(*offset, *limit).await?;
            match format {
                AdminOutFormat::Json => print_json(&response.data)?,
                AdminOutFormat::Human => {
                    for entry in &response.data.entries {
                        println!(
                            "id={} host={} path={} status={} outcome={}",
                            entry.id,
                            entry.host.as_deref().unwrap_or("-"),
                            entry.path,
                            entry.status,
                            entry.outcome.as_deref().unwrap_or("-")
                        );
                    }
                    println!(
                        "offset={} limit={} next_offset={} truncated={}",
                        response.data.offset,
                        response.data.limit,
                        response
                            .data
                            .next_offset
                            .map(|value| value.to_string())
                            .unwrap_or_else(|| "none".to_owned()),
                        response.data.truncated
                    );
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        AdminCommand::Metrics => {
            let response = client.metrics().await?;
            print!("{}", response.data);
            Ok(ExitCode::SUCCESS)
        }
        AdminCommand::Stream {
            kind,
            last_event_id,
            max_events,
            timeout_s,
        } => {
            run_stream(
                &client,
                *kind,
                last_event_id.as_deref(),
                *max_events,
                *timeout_s,
            )
            .await
        }
        AdminCommand::Upstreams { command } => run_upstreams(&client, command, format).await,
        AdminCommand::Cache { command } => run_cache(&client, command, format).await,
        AdminCommand::Webhooks { command } => run_webhooks(&client, command, format).await,
        AdminCommand::Certificates { command } => run_certificates(&client, command, format).await,
    }
}

fn print_revision(
    revision: &v2::Revision,
    action: &str,
    format: AdminOutFormat,
) -> Result<(), AdminError> {
    match format {
        AdminOutFormat::Json => print_json(&serde_json::json!({
            "action": action,
            "revision": revision.revision,
            "generation": revision.generation,
        })),
        AdminOutFormat::Human => {
            println!(
                "action={} revision={} generation={}",
                action, revision.revision, revision.generation
            );
            Ok(())
        }
    }
}

async fn run_config(
    client: &AdminClient,
    command: &AdminConfigCommand,
    format: AdminOutFormat,
) -> Result<ExitCode, AdminError> {
    match command {
        AdminConfigCommand::Revision => {
            let response = client.config_revision().await?;
            match format {
                AdminOutFormat::Json => print_json(&serde_json::json!({
                    "revision": response.data.revision,
                    "etag": response.etag,
                }))?,
                AdminOutFormat::Human => println!(
                    "revision={} etag={}",
                    response.data.revision,
                    response.etag.as_deref().unwrap_or("-")
                ),
            }
            Ok(ExitCode::SUCCESS)
        }
        AdminConfigCommand::Get => {
            let response = client.config().await?;
            match format {
                AdminOutFormat::Json => print_json(&serde_json::json!({
                    "config": response.data,
                    "etag": response.etag,
                }))?,
                AdminOutFormat::Human => println!(
                    "revision={} generation={} vhosts={} etag={}",
                    response.data.revision,
                    response.data.generation,
                    response.data.vhosts.len(),
                    response.etag.as_deref().unwrap_or("-")
                ),
            }
            Ok(ExitCode::SUCCESS)
        }
        AdminConfigCommand::Validate { file } => {
            let config = std::fs::read_to_string(file).map_err(|err| {
                AdminError::Config(format!("cannot read candidate config: {}", err.kind()))
            })?;
            let response = client
                .validate_config(&v2::ConfigValidateRequest { config })
                .await?;
            match format {
                AdminOutFormat::Json => print_json(&response.data)?,
                AdminOutFormat::Human => {
                    println!("valid={} status={}", response.data.valid, response.status)
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        AdminConfigCommand::Apply {
            file,
            if_match,
            wait,
            timeout_s,
        } => {
            let config = std::fs::read_to_string(file).map_err(|err| {
                AdminError::Config(format!("cannot read candidate config: {}", err.kind()))
            })?;
            let response = client
                .apply_config(&ConfigApplyRequest::new(config), if_match)
                .await?;
            finish_job(client, &response.data, *wait, *timeout_s, format).await
        }
        AdminConfigCommand::Rollback {
            if_match,
            revision,
            wait,
            timeout_s,
        } => {
            let request = ConfigRollbackRequest {
                revision: *revision,
                ..ConfigRollbackRequest::default()
            };
            let response = client.rollback_config(&request, if_match).await?;
            finish_job(client, &response.data, *wait, *timeout_s, format).await
        }
    }
}

async fn run_vhosts(
    client: &AdminClient,
    command: &AdminVhostCommand,
    format: AdminOutFormat,
) -> Result<ExitCode, AdminError> {
    match command {
        AdminVhostCommand::List => {
            let response = client.list_vhosts().await?;
            match format {
                AdminOutFormat::Json => print_json(&response.data)?,
                AdminOutFormat::Human => {
                    for vhost in &response.data {
                        println!(
                            "domain={} path={} revision={} generation={}",
                            vhost.domain, vhost.path, vhost.revision, vhost.generation
                        );
                    }
                    println!("count={}", response.data.len());
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        AdminVhostCommand::Get { domain } => {
            let response = client.get_vhost(domain).await?;
            print_vhost(&response.data, response.etag.as_deref(), format)?;
            Ok(ExitCode::SUCCESS)
        }
        AdminVhostCommand::Create { file, if_match } => {
            let request: VhostCreate = read_json(file)?;
            let response = client.create_vhost(&request, if_match.as_deref()).await?;
            print_vhost(&response.data, response.etag.as_deref(), format)?;
            Ok(ExitCode::SUCCESS)
        }
        AdminVhostCommand::Patch {
            domain,
            file,
            if_match,
        } => {
            let request: VhostPatch = read_json(file)?;
            let response = client
                .patch_vhost(domain, &request, if_match.as_deref())
                .await?;
            print_vhost(&response.data, response.etag.as_deref(), format)?;
            Ok(ExitCode::SUCCESS)
        }
        AdminVhostCommand::Delete { domain, if_match } => {
            let response = client.delete_vhost(domain, if_match.as_deref()).await?;
            if matches!(format, AdminOutFormat::Json) {
                print_json(&response.data)?;
            } else {
                println!(
                    "deleted_domain={} revision={} generation={}",
                    domain, response.data.revision, response.data.generation
                );
            }
            Ok(ExitCode::SUCCESS)
        }
    }
}

fn print_vhost(
    vhost: &v2::Vhost,
    etag: Option<&str>,
    format: AdminOutFormat,
) -> Result<(), AdminError> {
    match format {
        AdminOutFormat::Json => print_json(&serde_json::json!({
            "vhost": vhost,
            "etag": etag,
        })),
        AdminOutFormat::Human => {
            println!(
                "domain={} path={} revision={} generation={} etag={}",
                vhost.domain,
                vhost.path,
                vhost.revision,
                vhost.generation,
                etag.unwrap_or("-")
            );
            Ok(())
        }
    }
}

async fn run_jobs(
    client: &AdminClient,
    command: &AdminJobCommand,
    format: AdminOutFormat,
) -> Result<ExitCode, AdminError> {
    match command {
        AdminJobCommand::Get { id } => {
            let response = client.job(id).await?;
            print_job(&response.data, false, false, format)?;
            Ok(ExitCode::SUCCESS)
        }
        AdminJobCommand::Wait {
            id,
            timeout_s,
            poll_ms,
        } => {
            let wait = client
                .wait_job(
                    id,
                    Duration::from_secs(*timeout_s),
                    Duration::from_millis(*poll_ms),
                )
                .await?;
            print_job(&wait.view, false, wait.timed_out, format)?;
            Ok(job_exit(&wait.view, wait.timed_out))
        }
        AdminJobCommand::Cancel { id } => {
            let response = client.cancel_job(id).await?;
            print_job(&response.data, false, false, format)?;
            Ok(ExitCode::SUCCESS)
        }
    }
}

async fn run_backups(
    client: &AdminClient,
    command: &AdminBackupCommand,
    format: AdminOutFormat,
) -> Result<ExitCode, AdminError> {
    match command {
        AdminBackupCommand::List => {
            let response = client.list_backups().await?;
            if matches!(format, AdminOutFormat::Json) {
                print_json(&response.data)?;
            } else {
                for backup in &response.data {
                    println!(
                        "id={} revision={} generation={} bytes={}",
                        backup.id, backup.revision, backup.generation, backup.bytes
                    );
                }
                println!("count={}", response.data.len());
            }
            Ok(ExitCode::SUCCESS)
        }
        AdminBackupCommand::Create => {
            let response = client.create_backup().await?;
            print_json(&response.data)?;
            Ok(ExitCode::SUCCESS)
        }
        AdminBackupCommand::Get { id } => {
            let response = client.get_backup(id).await?;
            print_json(&response.data)?;
            Ok(ExitCode::SUCCESS)
        }
        AdminBackupCommand::Verify { id } => {
            let response = client.verify_backup(id).await?;
            print_json(&response.data)?;
            Ok(ExitCode::SUCCESS)
        }
        AdminBackupCommand::Restore {
            id,
            if_match,
            wait,
            timeout_s,
            file,
        } => {
            let request = match file {
                Some(path) => read_json::<BackupRestoreRequest>(path)?,
                None => BackupRestoreRequest::default(),
            };
            let response = client.restore_backup(id, &request, if_match).await?;
            finish_job(client, &response.data, *wait, *timeout_s, format).await
        }
        AdminBackupCommand::Delete { id } => {
            let response = client.delete_backup(id).await?;
            print_json(&response.data)?;
            Ok(ExitCode::SUCCESS)
        }
    }
}

fn split_list(value: Option<&String>) -> Option<Vec<String>> {
    value.map(|raw| {
        raw.split(',')
            .map(str::trim)
            .filter(|item| !item.is_empty())
            .map(ToOwned::to_owned)
            .collect()
    })
}

async fn run_tokens(
    client: &AdminClient,
    command: &AdminTokenCommand,
    format: AdminOutFormat,
) -> Result<ExitCode, AdminError> {
    match command {
        AdminTokenCommand::List => {
            let response = client.list_tokens().await?;
            if matches!(format, AdminOutFormat::Json) {
                print_json(&response.data)?;
            } else {
                for token in &response.data {
                    println!(
                        "id={} name={} role={} scopes={} resources={}",
                        token.id,
                        token.name,
                        token.role,
                        token.scopes.join(","),
                        token.resources.join(",")
                    );
                }
                println!("count={}", response.data.len());
            }
            Ok(ExitCode::SUCCESS)
        }
        AdminTokenCommand::Create {
            name,
            role,
            scopes,
            resources,
            expires_at,
        } => {
            let mut request = TokenCreate::new(name.clone());
            request.role = role.clone();
            if let Some(scopes) = split_list(scopes.as_ref()) {
                request.scopes = scopes;
            }
            if let Some(resources) = split_list(resources.as_ref()) {
                request.resources = resources;
            }
            request.expires_at = *expires_at;
            let response = client.create_token(&request).await?;
            print_token_secret(&response.data, format)?;
            Ok(ExitCode::SUCCESS)
        }
        AdminTokenCommand::Revoke { id } => {
            let response = client.revoke_token(id).await?;
            print_json(&response.data)?;
            Ok(ExitCode::SUCCESS)
        }
        AdminTokenCommand::Rotate { id } => {
            let response = client.rotate_token(id).await?;
            print_token_secret(&response.data, format)?;
            Ok(ExitCode::SUCCESS)
        }
    }
}

fn print_token_secret(secret: &v2::TokenSecret, format: AdminOutFormat) -> Result<(), AdminError> {
    // Explicit one-time secret channel: stdout of create/rotate only. In
    // human mode print a machine-readable line; never log it elsewhere.
    match format {
        AdminOutFormat::Json => print_json(secret),
        AdminOutFormat::Human => {
            println!(
                "token_id={} name={} role={} secret={}",
                secret.token.id, secret.token.name, secret.token.role, secret.secret
            );
            Ok(())
        }
    }
}

async fn run_upstreams(
    client: &AdminClient,
    command: &AdminUpstreamCommand,
    format: AdminOutFormat,
) -> Result<ExitCode, AdminError> {
    match command {
        AdminUpstreamCommand::List => {
            let response = client.list_upstreams().await?;
            print_upstreams(&response.data, format)?;
            Ok(ExitCode::SUCCESS)
        }
        AdminUpstreamCommand::Get { name } => {
            let response = client.get_upstream(name).await?;
            print_upstreams(&response.data, format)?;
            Ok(ExitCode::SUCCESS)
        }
        AdminUpstreamCommand::Set {
            name,
            id,
            enabled,
            weight,
        } => {
            let request = UpstreamMemberPatch {
                enabled: *enabled,
                weight: *weight,
            };
            let response = client.patch_upstream_member(name, id, &request).await?;
            print_json(&response.data)?;
            Ok(ExitCode::SUCCESS)
        }
    }
}

fn print_upstreams(
    members: &[v2::UpstreamMember],
    format: AdminOutFormat,
) -> Result<(), AdminError> {
    match format {
        AdminOutFormat::Json => print_json(&members.to_vec()),
        AdminOutFormat::Human => {
            for member in members {
                println!(
                    "upstream={} endpoint={} enabled={} weight={} selectable={}",
                    member.upstream,
                    member.endpoint_id,
                    member.enabled,
                    member.weight,
                    member.selectable
                );
            }
            Ok(())
        }
    }
}

async fn run_cache(
    client: &AdminClient,
    command: &AdminCacheCommand,
    format: AdminOutFormat,
) -> Result<ExitCode, AdminError> {
    match command {
        AdminCacheCommand::Purge { url } => {
            let response = client
                .purge_cache(&CachePurgeRequest { url: url.clone() })
                .await?;
            match format {
                AdminOutFormat::Json => print_json(&response.data)?,
                AdminOutFormat::Human => println!(
                    "purged_entries={} purged_bytes={} not_found={} generation={}",
                    response.data.purged_entries,
                    response.data.purged_bytes,
                    response.data.not_found,
                    response.data.generation
                ),
            }
            Ok(ExitCode::SUCCESS)
        }
    }
}

async fn run_webhooks(
    client: &AdminClient,
    command: &AdminWebhookCommand,
    format: AdminOutFormat,
) -> Result<ExitCode, AdminError> {
    match command {
        AdminWebhookCommand::List => {
            let response = client.list_webhooks().await?;
            if matches!(format, AdminOutFormat::Json) {
                print_json(&response.data)?;
            } else {
                for hook in &response.data {
                    println!(
                        "id={} name={} url={} https={} enabled={}",
                        hook.id, hook.name, hook.url, hook.https, hook.enabled
                    );
                }
                println!("count={}", response.data.len());
            }
            Ok(ExitCode::SUCCESS)
        }
        AdminWebhookCommand::Create { file } => {
            let request: WebhookCreate = read_json(file)?;
            let response = client.create_webhook(&request).await?;
            match format {
                AdminOutFormat::Json => print_json(&response.data)?,
                AdminOutFormat::Human => {
                    println!(
                        "webhook_id={} name={} url={} https={} secret={}",
                        response.data.view.id,
                        response.data.view.name,
                        response.data.view.url,
                        response.data.view.https,
                        response.data.secret
                    );
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        AdminWebhookCommand::Delete { id } => {
            let response = client.delete_webhook(id).await?;
            print_json(&response.data)?;
            Ok(ExitCode::SUCCESS)
        }
        AdminWebhookCommand::Deliveries { id } => {
            let response = client.webhook_deliveries(id).await?;
            print_json(&response.data)?;
            Ok(ExitCode::SUCCESS)
        }
        AdminWebhookCommand::Retry { id, delivery_id } => {
            let response = client.retry_webhook_delivery(id, delivery_id).await?;
            print_json(&response.data)?;
            Ok(ExitCode::SUCCESS)
        }
    }
}

async fn run_certificates(
    client: &AdminClient,
    command: &AdminCertificateCommand,
    format: AdminOutFormat,
) -> Result<ExitCode, AdminError> {
    match command {
        AdminCertificateCommand::List => {
            let response = client.list_certificates().await?;
            print_json(&response.data)?;
            Ok(ExitCode::SUCCESS)
        }
        AdminCertificateCommand::Import { file, if_match } => {
            let request: CertificateImportRequest = read_json(file)?;
            let response = client
                .import_certificate(&request, if_match.as_deref())
                .await?;
            print_json(&response.data)?;
            Ok(ExitCode::SUCCESS)
        }
        AdminCertificateCommand::AcmeIssue { file } => {
            let request: AcmeIssueRequest = read_json(file)?;
            let response = client.issue_acme(&request).await?;
            finish_job(client, &response.data, false, 0, format).await
        }
        AdminCertificateCommand::Renew { id } => {
            let response = client.renew_certificate(id).await?;
            finish_job(client, &response.data, false, 0, format).await
        }
        AdminCertificateCommand::Revoke { id } => {
            let response = client.revoke_certificate(id).await?;
            finish_job(client, &response.data, false, 0, format).await
        }
    }
}

async fn run_stream(
    client: &AdminClient,
    kind: AdminStreamKind,
    last_event_id: Option<&str>,
    max_events: usize,
    timeout_s: u64,
) -> Result<ExitCode, AdminError> {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(timeout_s);
    let mut stream = match kind {
        AdminStreamKind::Logs => client.stream_logs(last_event_id).await?,
        AdminStreamKind::Events => {
            let last = match last_event_id {
                Some(raw) => Some(raw.parse::<u64>().map_err(|_| {
                    AdminError::Config("events --last-event-id must be a numeric seq".to_owned())
                })?),
                None => None,
            };
            client.stream_events(last).await?
        }
    };
    let mut count = 0_usize;
    loop {
        if max_events > 0 && count >= max_events {
            break;
        }
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            eprintln!("exyonqctl admin: SSE timeout after {timeout_s}s");
            return Ok(ExitCode::from(9));
        }
        match tokio::time::timeout(remaining, stream.next_event()).await {
            Ok(Ok(Some(event))) => {
                println!(
                    "{}",
                    serde_json::json!({
                        "event": event.event,
                        "id": event.id,
                        "data": event.data,
                        "gap": event.is_gap(),
                        "auth": event.is_auth(),
                    })
                );
                count += 1;
                if event.is_gap() {
                    // A gap is explicit loss; surface it and stop this
                    // connection. Callers may reconnect explicitly with
                    // the last received id.
                    break;
                }
            }
            Ok(Ok(None)) => break,
            Ok(Err(error)) => return Err(error),
            Err(_) => {
                eprintln!("exyonqctl admin: SSE timeout after {timeout_s}s");
                return Ok(ExitCode::from(9));
            }
        }
    }
    Ok(ExitCode::SUCCESS)
}
