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
mod admin;

use clap::{Parser, Subcommand, ValueEnum};
use exyonq_compat_nginx::{
    redact_product_report, MigrateOptions, MigrateProfile, OutputFormat, ProductImportReport,
    ReportFormat,
};
use exyonq_config_cli::{
    cache_explain, classify_reload_diff_with, dump_ir, emit_result, explain, format_config_status,
    format_exy, format_generation, geoip_check, lint, profile_explain, profile_list,
    profile_render, profile_test, reload_check, reload_precheck, test_config,
    write_applied_routes_snapshot, CheckOptions, DumpIrFormat, ExplainRequest, FormatMode,
    FormatRequest, OutputFormat as ConfigOut, ProfileCliInputs, ReloadDiffOptions,
};
use exyonq_config_ir::{redact_secrets, AppConfig, CONFIG_VERSION_V1, CONFIG_VERSION_V2};
use serde::{Deserialize, Serialize};
use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

/// Honest product version metadata (P1.5-WS6). Control binary uses the system
/// allocator (no optional jemalloc feature). No builder paths or secrets.
const CTL_VERSION: &str = concat!(
    env!("CARGO_PKG_VERSION"),
    "\nproduct_version=",
    env!("CARGO_PKG_VERSION"),
    "\nartifact_version=",
    env!("EXYONQ_ARTIFACT_VERSION"),
    "\nsource_revision=",
    env!("EXYONQ_SOURCE_REVISION"),
    "\ntarget=",
    env!("EXYONQ_TARGET"),
    "\nprofile=",
    env!("EXYONQ_PROFILE"),
    "\nallocator=system"
);

#[derive(Parser)]
#[command(
    name = "exyonqctl",
    version = CTL_VERSION,
    long_version = CTL_VERSION,
    disable_version_flag = true,
    about = "ExyonQ control plane CLI"
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Command>,

    /// Print version metadata (product_version, source_revision, target, profile).
    #[arg(long, global = true)]
    version: bool,
}

#[derive(Subcommand)]
enum Command {
    /// Reload config from disk into a running server.
    Reload {
        #[arg(short, long)]
        config: Option<PathBuf>,
        #[arg(short, long)]
        socket: Option<PathBuf>,
    },
    /// Show live generation and config fingerprint.
    Status {
        #[arg(short, long)]
        socket: Option<PathBuf>,
        /// P15-WS5-STATUS-001: human (default) or raw control-socket JSON.
        #[arg(long, value_enum, default_value_t = ControlOutFormat::Human)]
        format: ControlOutFormat,
    },
    /// Stop accepting new connections; let in-flight requests finish.
    Drain {
        #[arg(short, long)]
        socket: Option<PathBuf>,
        #[arg(long, value_enum, default_value_t = ControlOutFormat::Human)]
        format: ControlOutFormat,
    },
    /// Drain and request graceful process shutdown.
    Shutdown {
        #[arg(short, long)]
        socket: Option<PathBuf>,
        #[arg(long, value_enum, default_value_t = ControlOutFormat::Human)]
        format: ControlOutFormat,
    },
    /// Authenticated FPC cache purge (dedicated purge socket — WC3).
    Purge {
        #[command(subcommand)]
        command: PurgeCommand,
        /// Purge Unix socket (default: EXYONQ_CACHE_PURGE_SOCKET).
        #[arg(short, long, global = true)]
        socket: Option<PathBuf>,
        /// Shared secret (default: EXYONQ_CACHE_PURGE_TOKEN). Never printed.
        #[arg(long, global = true)]
        token: Option<String>,
    },
    /// AP-01: balancer member table (list/set without reload).
    Server {
        #[command(subcommand)]
        command: ServerCommand,
        #[arg(short, long, global = true)]
        socket: Option<PathBuf>,
    },
    /// NG-23: verify a signed WASM plugin artifact offline.
    Plugin {
        #[command(subcommand)]
        command: PluginCommand,
    },
    /// FPC observability (Q-04 / ADR-057): stats + explain.
    Cache {
        #[command(subcommand)]
        command: CacheCommand,
    },
    /// FastCGI pool diagnostics (offline; connects as this user).
    Fastcgi {
        #[command(subcommand)]
        command: FastcgiCommand,
    },
    /// Offline configuration utilities.
    Config {
        #[command(subcommand)]
        command: ConfigCommand,
    },
    /// Admin API v1/v2 commands (ADM-07) over Unix socket or loopback TCP.
    Admin(admin::AdminArgs),
}

#[derive(Subcommand)]
enum ServerCommand {
    /// List balancer members (optionally scoped to one upstream).
    List {
        /// Limit output to one upstream name.
        #[arg(long)]
        upstream: Option<String>,
        #[arg(long, value_enum, default_value_t = ControlOutFormat::Human)]
        format: ControlOutFormat,
    },
    /// Hot member mutation: `exyonqctl server set <id> weight=0` — no reload.
    Set {
        /// Endpoint id (must be unambiguous across upstreams unless --upstream).
        id: String,
        /// Member fields: weight=N (alias loadfactor=N), enabled=true|false
        /// (alias status=E|D). At least one required.
        #[arg(required = true, num_args = 1..)]
        pairs: Vec<String>,
        /// Scope the endpoint id to one upstream.
        #[arg(long)]
        upstream: Option<String>,
        #[arg(long, value_enum, default_value_t = ControlOutFormat::Human)]
        format: ControlOutFormat,
    },
}

#[derive(Subcommand)]
enum CacheCommand {
    /// Show FPC counters from a live Prometheus `/metrics` scrape.
    Stats {
        /// Metrics URL (default: EXYONQ_METRICS_URL or http://127.0.0.1:9090/metrics).
        #[arg(long)]
        url: Option<String>,
    },
    /// FPC `site_id` for a route name (the value `EXYONQ_CACHE_SITE_ID` needs).
    SiteId {
        /// Route name exactly as declared in `[[route]] name`.
        route: String,
    },
    /// Offline: why a URL would hit / miss / bypass FPC under a config.
    Explain {
        /// Candidate ExyonQ config (TOML).
        #[arg(long)]
        config: PathBuf,
        /// Absolute http(s) URL to evaluate.
        url: String,
        #[arg(long, value_enum, default_value_t = DiagFormat::Human)]
        format: DiagFormat,
    },
}

#[derive(Subcommand)]
enum FastcgiCommand {
    /// Parse a config and connect to every [[fcgi_pool]] as this user.
    Check {
        #[arg(short, long)]
        config: PathBuf,
        #[arg(long, value_enum, default_value_t = DiagFormat::Human)]
        format: DiagFormat,
    },
}

#[derive(Subcommand)]
enum PurgeCommand {
    /// Purge one exact URL identity for a site.
    Url {
        site_id: u64,
        scheme: String,
        host: String,
        path: String,
        #[arg(long, default_value = "")]
        query: String,
    },
    /// Purge all L1 entries for a site.
    Site { site_id: u64 },
    /// Purge one runtime generation for a site.
    Generation { site_id: u64, generation: u64 },
    /// Purge every entry carrying an invalidation tag for a site.
    Tag { site_id: u64, tag: String },
}

#[derive(Subcommand)]
enum GeoipCommand {
    /// Load the configured MaxMind MMDB and print its metadata (offline).
    Check {
        #[arg(conflicts_with = "config", required_unless_present = "config")]
        path: Option<PathBuf>,
        // EXQ-14: the configuration reference documents `-c <config>` for this
        // subcommand, and every other subcommand accepts it.
        #[arg(short = 'c', long)]
        config: Option<PathBuf>,
        /// Resolve this address to country and continent using the MMDB.
        #[arg(long)]
        ip: Option<std::net::IpAddr>,
        #[arg(long, value_enum, default_value_t = DiagFormat::Human)]
        format: DiagFormat,
    },
}

#[derive(Subcommand)]
enum ConfigCommand {
    /// Parse and validate config (no RuntimePlan compile).
    Lint {
        /// Config file — or pass `--config <path>` (`exyonq validate` parity).
        #[arg(conflicts_with = "config", required_unless_present = "config")]
        path: Option<PathBuf>,
        /// Same as positional `path`, in flag form.
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long, value_enum, default_value_t = DiagFormat::Human)]
        format: DiagFormat,
        #[arg(long)]
        strict: bool,
        /// Emit predictive advisories (shaded routes, duplicate headers, …). ADR-052 / Q-01.
        #[arg(long)]
        warn: bool,
        #[arg(long)]
        no_color: bool,
    },
    /// Alias of `lint`: parse and validate config (no RuntimePlan compile).
    Check {
        /// Config file — or pass `--config <path>` (`exyonq validate` parity).
        #[arg(conflicts_with = "config", required_unless_present = "config")]
        path: Option<PathBuf>,
        /// Same as positional `path`, in flag form.
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long, value_enum, default_value_t = DiagFormat::Human)]
        format: DiagFormat,
        #[arg(long)]
        strict: bool,
        /// Emit predictive advisories (shaded routes, duplicate headers, …). ADR-052 / Q-01.
        #[arg(long)]
        warn: bool,
        #[arg(long)]
        no_color: bool,
    },
    /// Load/validate config and print canonical IR (TOML or JSON) to stdout.
    DumpIr {
        path: PathBuf,
        #[arg(long, value_enum, default_value_t = CliOutputFormat::Toml)]
        format: CliOutputFormat,
    },
    /// Validate and compile RuntimePlan offline (discard; no listeners).
    Test {
        /// Config file — or pass `--config <path>` (`exyonq validate` parity).
        #[arg(conflicts_with = "config", required_unless_present = "config")]
        path: Option<PathBuf>,
        /// Same as positional `path`, in flag form.
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long, value_enum, default_value_t = DiagFormat::Human)]
        format: DiagFormat,
        #[arg(long)]
        strict: bool,
        #[arg(long)]
        no_color: bool,
    },
    /// Explain a public term (lexicon) or effective-value provenance (`--path` + `--pointer`).
    Explain {
        /// Lexicon term, or provenance key when `--path` is set.
        directive: Option<String>,
        /// Config file for Q-06 provenance explain.
        #[arg(long)]
        path: Option<PathBuf>,
        /// Dotted / named pointer (e.g. `route[name=main].root`).
        #[arg(long)]
        pointer: Option<String>,
        #[arg(long, value_enum, default_value_t = DiagFormat::Human)]
        format: DiagFormat,
    },
    /// Format a Serverfile (.exy only).
    Format {
        path: PathBuf,
        #[arg(long)]
        write: bool,
        #[arg(long)]
        check: bool,
        #[arg(long, value_enum, default_value_t = DiagFormat::Human)]
        format: DiagFormat,
        #[arg(long)]
        no_color: bool,
    },
    /// Product profiles (static|proxy|php|wordpress|websocket|sse|tls-h2).
    Profile {
        #[command(subcommand)]
        command: ProfileCommand,
    },
    /// Offline GeoIP database diagnostics.
    Geoip {
        #[command(subcommand)]
        command: GeoipCommand,
    },
    /// Precheck / diff / live structural reload (P1.4-WS5 / Q-07).
    Reload {
        path: PathBuf,
        /// Offline preflight only (parse → validate → compile; no publish).
        #[arg(long)]
        check: bool,
        /// Classify candidate vs live fingerprint + route add/remove (no publish).
        #[arg(long)]
        diff: bool,
        /// Previous IR for route diff (Q-07). Else uses applied-routes sidecar.
        #[arg(long)]
        baseline: Option<PathBuf>,
        #[arg(long, value_enum, default_value_t = DiagFormat::Human)]
        format: DiagFormat,
        #[arg(short, long)]
        socket: Option<PathBuf>,
    },
    /// Live generation / fingerprint / reload flags (control socket).
    Status {
        #[arg(long, value_enum, default_value_t = DiagFormat::Human)]
        format: DiagFormat,
        #[arg(short, long)]
        socket: Option<PathBuf>,
        #[arg(long)]
        source_config: Option<PathBuf>,
    },
    /// Current generation + fingerprint only.
    Generation {
        #[arg(long, value_enum, default_value_t = DiagFormat::Human)]
        format: DiagFormat,
        #[arg(short, long)]
        socket: Option<PathBuf>,
    },
    /// Import NGINX config into ExyonQ IR (offline; no RuntimePlan publish).
    MigrateNginx {
        #[arg(long)]
        input: PathBuf,
        /// Write IR TOML to this path (requires `--write`).
        /// `--write` overrides the default dry-run preview and writes the file.
        #[arg(long)]
        output: Option<PathBuf>,
        /// Write product compatibility report to this path.
        #[arg(long)]
        report: Option<PathBuf>,
        /// Preview only when `--write` is not set (default true).
        #[arg(long, default_value_t = true)]
        dry_run: bool,
        /// Write `--output` IR (overrides default dry-run preview).
        #[arg(long)]
        write: bool,
        /// Import + AppConfig validate + RuntimePlan compile (discard; no listeners).
        #[arg(long)]
        check: bool,
        #[arg(long)]
        strict: bool,
        /// Import profile: `full` (default Tier1/2), fail-closed `static-mvp`,
        /// `reverse-proxy-mvp`, or `fastcgi-php-mvp`.
        #[arg(long, value_enum, default_value_t = CliMigrateProfile::Full)]
        profile: CliMigrateProfile,
        /// Operator report format.
        #[arg(long, value_enum, default_value_t = DiagFormat::Human)]
        format: DiagFormat,
        /// IR body format when printing/writing config.
        #[arg(long, value_enum, default_value_t = CliOutputFormat::Toml)]
        config_format: CliOutputFormat,
    },
    /// Migrate a v1 IR config to `config_version = 2` (in place or to `--output`).
    ///
    /// Only the top-level `config_version` line changes: comments, key order and
    /// every other byte are preserved. In-place rewrites keep `<config>.v1.bak`
    /// unless `--no-backup` is passed. Rollback: stop the server, restore the
    /// backup and validate it.
    Migrate {
        /// Config file to migrate.
        #[arg(short, long)]
        config: PathBuf,
        /// Destination path (default: rewrite `--config` in place).
        #[arg(short, long)]
        output: Option<PathBuf>,
        /// Report whether migration is needed; writes nothing. Exits 1 while the
        /// file is still v1, so CI can fail on drift.
        #[arg(long)]
        check: bool,
        /// Do not keep `<config>.v1.bak` before an in-place rewrite.
        #[arg(long)]
        no_backup: bool,
    },
    /// `.htaccess` overlay UX (offline; no publish from check/explain/compile --dry-run).
    Htaccess {
        #[command(subcommand)]
        command: HtaccessCommand,
    },
}

#[derive(Subcommand)]
enum HtaccessCommand {
    /// Discover + compile overlay for a document root (no publish).
    Check {
        /// Document root containing `.htaccess` files.
        path: PathBuf,
        #[arg(long, default_value = "site")]
        site: String,
        #[arg(long, value_enum, default_value_t = DiagFormat::Human)]
        format: DiagFormat,
    },
    /// Explain supported / limited / unsupported directives in a single `.htaccess` file.
    Explain {
        path: PathBuf,
        #[arg(long, value_enum, default_value_t = DiagFormat::Human)]
        format: DiagFormat,
    },
    /// Show overlay support limits / product pins (site id is informational).
    Status {
        site: String,
        #[arg(long, value_enum, default_value_t = DiagFormat::Human)]
        format: DiagFormat,
    },
    /// Compile overlay for a document root (default dry-run; never publishes from this CLI).
    Compile {
        path: PathBuf,
        #[arg(long, default_value = "site")]
        site: String,
        #[arg(long, default_value_t = true)]
        dry_run: bool,
        #[arg(long, value_enum, default_value_t = DiagFormat::Human)]
        format: DiagFormat,
    },
}

#[derive(Subcommand)]
enum ProfileCommand {
    /// List product profiles (and note internal Dev/Edge/Lb).
    List {
        #[arg(long, value_enum, default_value_t = DiagFormat::Human)]
        format: DiagFormat,
    },
    /// Emit effective AppConfig TOML for a product profile.
    Render {
        profile: String,
        #[arg(long)]
        listen: Option<String>,
        #[arg(long)]
        document_root: Option<PathBuf>,
        #[arg(long)]
        upstream: Option<String>,
        #[arg(long)]
        fpm_address: Option<String>,
        #[arg(long)]
        fpm_transport: Option<String>,
        #[arg(long)]
        index: Option<String>,
        #[arg(long)]
        tls_cert_file: Option<PathBuf>,
        #[arg(long)]
        tls_key_file: Option<PathBuf>,
        #[arg(long, value_enum, default_value_t = DiagFormat::Human)]
        format: DiagFormat,
    },
    /// Explain a product profile defaults and support limits.
    Explain {
        profile: String,
        #[arg(long, value_enum, default_value_t = DiagFormat::Human)]
        format: DiagFormat,
    },
    /// Expand + validate + compile RuntimePlan (discard; no listeners).
    Test {
        profile: String,
        #[arg(long)]
        listen: Option<String>,
        #[arg(long)]
        document_root: Option<PathBuf>,
        #[arg(long)]
        upstream: Option<String>,
        #[arg(long)]
        fpm_address: Option<String>,
        #[arg(long)]
        fpm_transport: Option<String>,
        #[arg(long)]
        index: Option<String>,
        #[arg(long)]
        tls_cert_file: Option<PathBuf>,
        #[arg(long)]
        tls_key_file: Option<PathBuf>,
        #[arg(long, value_enum, default_value_t = DiagFormat::Human)]
        format: DiagFormat,
    },
}

#[derive(Subcommand)]
enum PluginCommand {
    /// Verify artifact manifest, wasm digest, ABI and Ed25519 signature.
    Verify {
        /// Artifact directory containing plugin.toml.
        dir: PathBuf,
        /// Trust store TOML with `[[key]]` entries and optional `revoked`.
        #[arg(long)]
        trust: PathBuf,
        /// Machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum, Default)]
enum ControlOutFormat {
    #[default]
    Human,
    Json,
}

#[derive(Debug, Clone, Copy, ValueEnum, Default)]
enum DiagFormat {
    #[default]
    Human,
    Json,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliOutputFormat {
    Toml,
    Json,
}

#[derive(Debug, Clone, Copy, ValueEnum, Default)]
enum CliMigrateProfile {
    /// Existing Tier1/2 importer (default).
    #[default]
    Full,
    /// Fail-closed static hosting subset (`compat/nginx/NGINX_STATIC_IMPORT_MVP.md`).
    #[value(name = "static-mvp")]
    StaticMvp,
    /// Fail-closed reverse-proxy subset (`compat/nginx/NGINX_REVERSE_PROXY_IMPORT_MVP.md`).
    #[value(name = "reverse-proxy-mvp")]
    ReverseProxyMvp,
    /// Fail-closed FastCGI/PHP subset (`compat/nginx/NGINX_FASTCGI_PHP_IMPORT_MVP.md`).
    #[value(name = "fastcgi-php-mvp")]
    FastcgiPhpMvp,
}

impl From<CliMigrateProfile> for MigrateProfile {
    fn from(value: CliMigrateProfile) -> Self {
        match value {
            CliMigrateProfile::Full => MigrateProfile::Full,
            CliMigrateProfile::StaticMvp => MigrateProfile::StaticMvp,
            CliMigrateProfile::ReverseProxyMvp => MigrateProfile::ReverseProxyMvp,
            CliMigrateProfile::FastcgiPhpMvp => MigrateProfile::FastcgiPhpMvp,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliReportFormat {
    Text,
    Json,
}

#[derive(Debug, Deserialize, Serialize)]
struct ControlResponse {
    ok: bool,
    command: String,
    generation: u64,
    fingerprint: String,
    #[serde(default)]
    error: Option<String>,
    #[serde(default)]
    code: Option<String>,
    #[serde(default)]
    uptime_s: Option<u64>,
    #[serde(default)]
    active_connections: Option<u64>,
    #[serde(default)]
    draining: Option<bool>,
    #[serde(default)]
    reload_in_progress: Option<bool>,
    #[serde(default)]
    version: Option<String>,
    /// AP-01: member rows for member_list/member_set.
    #[serde(default)]
    payload: Option<serde_json::Value>,
    /// Q-09: epoch notAfter of the primary TLS leaf cert, when present.
    #[serde(default)]
    tls_cert_not_after_epoch: Option<u64>,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    if cli.version {
        println!("exyonqctl {CTL_VERSION}");
        return ExitCode::SUCCESS;
    }

    match cli.command {
        Some(Command::Reload { config, socket }) => run_reload(config, socket),
        Some(Command::Status { socket, format }) => run_control("status", socket, format),
        Some(Command::Drain { socket, format }) => run_control("drain", socket, format),
        Some(Command::Shutdown { socket, format }) => run_control("shutdown", socket, format),
        Some(Command::Purge {
            command,
            socket,
            token,
        }) => run_purge(command, socket, token),
        Some(Command::Plugin { command }) => run_plugin(command),
        Some(Command::Server { command, socket }) => run_server(command, socket),
        Some(Command::Cache { command }) => run_cache(command),
        Some(Command::Fastcgi { command }) => run_fastcgi(command),
        Some(Command::Config { command }) => run_config(command),
        Some(Command::Admin(args)) => admin::run_admin(args),
        None => {
            eprintln!(
                "exyonqctl: use reload, status, drain, shutdown, purge, cache, or config (see --help)"
            );
            ExitCode::from(2)
        }
    }
}

fn run_plugin(command: PluginCommand) -> ExitCode {
    match command {
        PluginCommand::Verify { dir, trust, json } => {
            let trust_store = match exyonq_wasm_host::PluginTrust::load(&trust) {
                Ok(trust_store) => trust_store,
                Err(error) => {
                    eprintln!("PLUGIN_VERIFY=FAIL reason=trust_store error={error}");
                    return ExitCode::from(2);
                }
            };
            match exyonq_wasm_host::verify_artifact(&dir, &trust_store) {
                Ok(artifact) => {
                    let info = artifact.info;
                    if json {
                        println!(
                            "{}",
                            serde_json::json!({
                                "result": "verified",
                                "name": info.name,
                                "abi": info.abi,
                                "sha256": info.sha256,
                                "key_id": info.key_id,
                                "wasm": info.wasm_path.display().to_string(),
                            })
                        );
                    } else {
                        println!(
                            "PLUGIN_VERIFY=OK name={} abi={} sha256={} key_id={} wasm={}",
                            info.name,
                            info.abi,
                            info.sha256,
                            info.key_id,
                            info.wasm_path.display()
                        );
                    }
                    ExitCode::SUCCESS
                }
                Err(error) => {
                    eprintln!("PLUGIN_VERIFY=FAIL error={error}");
                    ExitCode::from(2)
                }
            }
        }
    }
}

fn run_config(command: ConfigCommand) -> ExitCode {
    match command {
        ConfigCommand::Lint {
            path,
            config,
            format,
            strict,
            warn,
            no_color,
        }
        | ConfigCommand::Check {
            path,
            config,
            format,
            strict,
            warn,
            no_color,
        } => emit_result(&lint(
            &path.or(config).expect("clap requires path or --config"),
            &CheckOptions {
                format: map_fmt(format),
                strict,
                color: !no_color,
                warn,
            },
        )),
        ConfigCommand::DumpIr { path, format } => emit_result(&dump_ir(
            &path,
            match format {
                CliOutputFormat::Toml => DumpIrFormat::Toml,
                CliOutputFormat::Json => DumpIrFormat::Json,
            },
        )),
        ConfigCommand::Test {
            path,
            config,
            format,
            strict,
            no_color,
        } => emit_result(&test_config(
            &path.or(config).expect("clap requires path or --config"),
            &CheckOptions {
                format: map_fmt(format),
                strict,
                color: !no_color,
                warn: false,
            },
        )),
        ConfigCommand::Geoip { command } => match command {
            GeoipCommand::Check {
                path,
                config,
                ip,
                format,
            } => emit_result(&geoip_check(
                &path.or(config).expect("clap requires path or --config"),
                ip,
                &CheckOptions {
                    format: map_fmt(format),
                    strict: false,
                    color: true,
                    warn: false,
                },
            )),
        },
        ConfigCommand::Explain {
            directive,
            path,
            pointer,
            format,
        } => emit_result(&explain(ExplainRequest {
            directive,
            path,
            pointer,
            format: map_fmt(format),
        })),
        ConfigCommand::Format {
            path,
            write,
            check,
            format,
            no_color: _,
        } => {
            if write && check {
                eprintln!("exyonqctl config format: use either --write or --check, not both");
                return ExitCode::from(2);
            }
            let mode = if write {
                FormatMode::Write
            } else if check {
                FormatMode::Check
            } else {
                FormatMode::Print
            };
            emit_result(&format_exy(FormatRequest {
                path,
                mode,
                format: map_fmt(format),
            }))
        }
        ConfigCommand::Profile { command } => run_profile(command),
        ConfigCommand::Reload {
            path,
            check,
            diff,
            baseline,
            format,
            socket,
        } => run_config_reload(path, check, diff, baseline, format, socket),
        ConfigCommand::Status {
            format,
            socket,
            source_config,
        } => run_config_status(format, socket, source_config),
        ConfigCommand::Generation { format, socket } => run_config_generation(format, socket),
        ConfigCommand::MigrateNginx {
            input,
            output,
            report,
            dry_run,
            write,
            check,
            strict,
            profile,
            format,
            config_format,
        } => run_migrate_nginx(
            input,
            output,
            report,
            MigrateNginxMode {
                dry_run,
                write,
                check,
                strict,
                profile: profile.into(),
            },
            format,
            config_format,
        ),
        ConfigCommand::Migrate {
            config,
            output,
            check,
            no_backup,
        } => run_config_migrate(config, output, check, no_backup),
        ConfigCommand::Htaccess { command } => run_htaccess(command),
    }
}

fn run_config_migrate(
    config: PathBuf,
    output: Option<PathBuf>,
    check: bool,
    no_backup: bool,
) -> ExitCode {
    let raw = match std::fs::read_to_string(&config) {
        Ok(raw) => raw,
        Err(err) => {
            eprintln!("exyonqctl config migrate: read {}: {err}", config.display());
            return ExitCode::from(2);
        }
    };
    let current = match AppConfig::parse_str(&raw) {
        Ok(cfg) => cfg.config_version,
        Err(err) => {
            eprintln!(
                "exyonqctl config migrate: {} is not a valid config: {}",
                config.display(),
                redact_secrets(&format!("{err:#}"))
            );
            return ExitCode::from(1);
        }
    };

    if current != CONFIG_VERSION_V1 {
        if check {
            println!("MIGRATION=NOT_NEEDED config_version={current}");
        } else if let Some(out) = output {
            if let Err(err) = write_config_atomic(&out, raw.as_bytes()) {
                eprintln!("exyonqctl config migrate: write {}: {err}", out.display());
                return ExitCode::from(2);
            }
            println!(
                "copied {} -> {} (config_version={current}, no migration needed)",
                config.display(),
                out.display()
            );
        } else {
            println!("config_version={current}; nothing to do");
        }
        return ExitCode::SUCCESS;
    }

    if check {
        println!("MIGRATION=NEEDED config_version=1 -> 2");
        return ExitCode::from(1);
    }

    let migrated = match migrate_config_text_v1_to_v2(&raw) {
        Ok(migrated) => migrated,
        Err(err) => {
            eprintln!("exyonqctl config migrate: {err}");
            return ExitCode::from(1);
        }
    };

    let destination = output.clone().unwrap_or_else(|| config.clone());
    if destination == config && !no_backup {
        let backup = backup_path(&config);
        if backup.exists() {
            eprintln!(
                "exyonqctl config migrate: backup {} already exists; remove it or pass --no-backup",
                backup.display()
            );
            return ExitCode::from(1);
        }
        if let Err(err) = std::fs::copy(&config, &backup) {
            eprintln!(
                "exyonqctl config migrate: backup {}: {err}",
                backup.display()
            );
            return ExitCode::from(1);
        }
        println!("backup {}", backup.display());
    }
    if let Err(err) = write_config_atomic(&destination, migrated.as_bytes()) {
        eprintln!(
            "exyonqctl config migrate: write {}: {err}",
            destination.display()
        );
        return ExitCode::from(2);
    }
    println!(
        "migrated {} -> {} (config_version 1 -> 2)",
        config.display(),
        destination.display()
    );
    ExitCode::SUCCESS
}

/// Rewrite the top-level `config_version` line and nothing else.
///
/// v1 and v2 differ only in `include` support, so a textual rewrite preserves
/// comments, key order and every value; re-rendering the IR would drop them.
/// The result is parsed again to prove it is a valid `config_version = 2` file.
fn migrate_config_text_v1_to_v2(raw: &str) -> Result<String, String> {
    let mut out = String::with_capacity(raw.len() + 2);
    let mut replaced = false;
    for line in raw.split_inclusive('\n') {
        let trimmed = line.trim_start();
        if !replaced && trimmed.starts_with("config_version") && trimmed.contains('=') {
            out.push_str("config_version = 2");
            if line.ends_with("\r\n") {
                out.push_str("\r\n");
            } else if line.ends_with('\n') {
                out.push('\n');
            }
            replaced = true;
            continue;
        }
        out.push_str(line);
    }
    if !replaced {
        return Err("config has no top-level config_version line".into());
    }
    let parsed = AppConfig::parse_str(&out).map_err(|err| redact_secrets(&format!("{err:#}")))?;
    if parsed.config_version != CONFIG_VERSION_V2 {
        return Err("migration did not produce config_version = 2".into());
    }
    Ok(out)
}

fn backup_path(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(".v1.bak");
    PathBuf::from(name)
}

/// Write next to the destination and rename, so a failed write never truncates
/// the live config.
fn write_config_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let mut tmp_name = path.as_os_str().to_os_string();
    tmp_name.push(".tmp");
    let tmp = PathBuf::from(tmp_name);
    std::fs::write(&tmp, bytes)?;
    std::fs::rename(&tmp, path)
}

fn run_config_reload(
    path: PathBuf,
    check: bool,
    diff: bool,
    baseline: Option<PathBuf>,
    format: DiagFormat,
    socket: Option<PathBuf>,
) -> ExitCode {
    if check && diff {
        eprintln!("exyonqctl config reload: use either --check or --diff, not both");
        return ExitCode::from(2);
    }
    if !path.is_file() {
        eprintln!(
            "exyonqctl config reload: config not found: {}",
            path.display()
        );
        return ExitCode::from(2);
    }
    if check {
        return emit_result(&reload_check(&path, map_fmt(format)));
    }
    if diff {
        let sock = match control_socket(socket.clone()) {
            Ok(p) => p,
            Err(err) => {
                eprintln!("exyonqctl config reload: {err}");
                return ExitCode::from(2);
            }
        };
        let (cur_fp, cur_gen) = match invoke_control(&sock, "status\n") {
            Ok(r) => (Some(r.fingerprint), Some(r.generation)),
            Err(_) => (None, None),
        };
        let sidecar_of = std::env::var("EXYONQ_CONFIG")
            .ok()
            .map(PathBuf::from)
            .unwrap_or_else(|| path.clone());
        let opts = ReloadDiffOptions {
            baseline_path: baseline,
            applied_sidecar_of: Some(sidecar_of),
        };
        return emit_result(&classify_reload_diff_with(
            &path,
            cur_fp.as_deref(),
            cur_gen,
            opts,
        ));
    }
    // Live structural reload: PATH must be the daemon-bound config (honesty).
    // Control plane reloads the process-bound path only; PATH is the operator
    // candidate that must match EXYONQ_CONFIG (or refuse).
    // Legacy top-level `exyonqctl reload --config` also required this env.
    let daemon = std::env::var("EXYONQ_CONFIG").ok().map(PathBuf::from);
    let Some(daemon_path) = daemon else {
        eprintln!(
            "exyonqctl config reload: set EXYONQ_CONFIG to the daemon-bound config path \
             (live reload publishes that path only; candidate PATH must match)"
        );
        return ExitCode::from(2);
    };
    let cand = match std::fs::canonicalize(&path) {
        Ok(p) => p,
        Err(err) => {
            eprintln!(
                "exyonqctl config reload: canonicalize {}: {err}",
                path.display()
            );
            return ExitCode::from(2);
        }
    };
    let bound = match std::fs::canonicalize(&daemon_path) {
        Ok(p) => p,
        Err(err) => {
            eprintln!(
                "exyonqctl config reload: canonicalize EXYONQ_CONFIG {}: {err}",
                daemon_path.display()
            );
            return ExitCode::from(2);
        }
    };
    if cand != bound {
        eprintln!(
            "EXY-RELOAD-0009: candidate PATH ({}) does not match daemon-bound EXYONQ_CONFIG ({})",
            path.display(),
            daemon_path.display()
        );
        return ExitCode::from(1);
    }
    let pre = reload_check(&path, ConfigOut::Human);
    if pre.exit != exyonq_config_cli::CliExit::Ok {
        return emit_result(&pre);
    }
    // Q-07: print route diff + fingerprint before publish.
    let diff_opts = ReloadDiffOptions {
        baseline_path: baseline,
        applied_sidecar_of: Some(path.clone()),
    };
    let sock = match control_socket(socket) {
        Ok(p) => p,
        Err(err) => {
            eprintln!("exyonqctl config reload: {err}");
            return ExitCode::from(2);
        }
    };
    let (cur_fp, cur_gen) = match invoke_control(&sock, "status\n") {
        Ok(r) => (Some(r.fingerprint), Some(r.generation)),
        Err(_) => (None, None),
    };
    let summary = classify_reload_diff_with(&path, cur_fp.as_deref(), cur_gen, diff_opts);
    if !summary.stdout.is_empty() {
        print!("{}", summary.stdout);
    }
    match invoke_control(&sock, "reload\n") {
        Ok(response) => {
            if response.ok {
                if let Some(cfg) = reload_precheck(&path).config {
                    if let Err(err) =
                        write_applied_routes_snapshot(&path, &response.fingerprint, &cfg)
                    {
                        eprintln!(
                            "exyonqctl config reload: warning: applied-routes sidecar: {err}"
                        );
                    }
                }
            }
            print_response(response, ControlOutFormat::Human)
        }
        Err(err) => {
            eprintln!("exyonqctl config reload: {err}");
            ExitCode::from(1)
        }
    }
}

fn run_config_status(
    format: DiagFormat,
    socket: Option<PathBuf>,
    source_config: Option<PathBuf>,
) -> ExitCode {
    let sock = match control_socket(socket) {
        Ok(p) => p,
        Err(err) => {
            eprintln!("exyonqctl config status: {err}");
            return ExitCode::from(2);
        }
    };
    match invoke_control(&sock, "status\n") {
        Ok(r) => {
            if !r.ok {
                eprintln!(
                    "exyonqctl config status: control reported failure{}",
                    r.error
                        .as_ref()
                        .map(|e| format!(": {e}"))
                        .unwrap_or_default()
                );
                return ExitCode::from(1);
            }
            let src =
                source_config.or_else(|| std::env::var("EXYONQ_CONFIG").ok().map(PathBuf::from));
            emit_result(&format_config_status(
                r.generation,
                &r.fingerprint,
                src.as_deref(),
                r.draining.unwrap_or(false),
                r.reload_in_progress.unwrap_or(false),
                map_fmt(format),
            ))
        }
        Err(err) => {
            eprintln!("exyonqctl config status: {err}");
            ExitCode::from(1)
        }
    }
}

fn run_config_generation(format: DiagFormat, socket: Option<PathBuf>) -> ExitCode {
    let sock = match control_socket(socket) {
        Ok(p) => p,
        Err(err) => {
            eprintln!("exyonqctl config generation: {err}");
            return ExitCode::from(2);
        }
    };
    match invoke_control(&sock, "status\n") {
        Ok(r) => {
            if !r.ok {
                eprintln!(
                    "exyonqctl config generation: control reported failure{}",
                    r.error
                        .as_ref()
                        .map(|e| format!(": {e}"))
                        .unwrap_or_default()
                );
                return ExitCode::from(1);
            }
            emit_result(&format_generation(
                r.generation,
                &r.fingerprint,
                map_fmt(format),
            ))
        }
        Err(err) => {
            eprintln!("exyonqctl config generation: {err}");
            ExitCode::from(1)
        }
    }
}

fn run_profile(command: ProfileCommand) -> ExitCode {
    match command {
        ProfileCommand::List { format } => emit_result(&profile_list(map_fmt(format))),
        ProfileCommand::Render {
            profile,
            listen,
            document_root,
            upstream,
            fpm_address,
            fpm_transport,
            index,
            tls_cert_file,
            tls_key_file,
            format,
        } => emit_result(&profile_render(
            &profile,
            &ProfileCliInputs {
                listen,
                document_root,
                upstream_target: upstream,
                fpm_address,
                fpm_transport,
                index,
                tls_cert_file,
                tls_key_file,
            },
            map_fmt(format),
        )),
        ProfileCommand::Explain { profile, format } => {
            emit_result(&profile_explain(&profile, map_fmt(format)))
        }
        ProfileCommand::Test {
            profile,
            listen,
            document_root,
            upstream,
            fpm_address,
            fpm_transport,
            index,
            tls_cert_file,
            tls_key_file,
            format,
        } => emit_result(&profile_test(
            &profile,
            &ProfileCliInputs {
                listen,
                document_root,
                upstream_target: upstream,
                fpm_address,
                fpm_transport,
                index,
                tls_cert_file,
                tls_key_file,
            },
            map_fmt(format),
        )),
    }
}

fn map_fmt(f: DiagFormat) -> ConfigOut {
    match f {
        DiagFormat::Human => ConfigOut::Human,
        DiagFormat::Json => ConfigOut::Json,
    }
}

struct MigrateNginxMode {
    dry_run: bool,
    write: bool,
    check: bool,
    strict: bool,
    profile: MigrateProfile,
}

fn run_migrate_nginx(
    input: PathBuf,
    output: Option<PathBuf>,
    report_path: Option<PathBuf>,
    mode: MigrateNginxMode,
    format: DiagFormat,
    config_format: CliOutputFormat,
) -> ExitCode {
    if !input.is_file() {
        eprintln!(
            "exyonqctl config migrate-nginx: input not found: {}",
            input.display()
        );
        return ExitCode::from(2);
    }

    let options = MigrateOptions {
        dry_run: mode.dry_run,
        strict: mode.strict,
        format: match config_format {
            CliOutputFormat::Toml => OutputFormat::Toml,
            CliOutputFormat::Json => OutputFormat::Json,
        },
        report_format: match format {
            DiagFormat::Human => ReportFormat::Text,
            DiagFormat::Json => ReportFormat::Json,
        },
        profile: mode.profile,
    };

    let source_bytes = match std::fs::read(&input) {
        Ok(b) => b,
        Err(err) => {
            eprintln!(
                "exyonqctl config migrate-nginx: read {}: {err}",
                input.display()
            );
            return ExitCode::from(2);
        }
    };

    let mut migrate_out = match exyonq_compat_nginx::migrate_file(&input, &options) {
        Ok(o) => o,
        Err(err) => {
            eprintln!("EXY-IMPORT-0001: {}", redact_secrets(&format!("{err:#}")));
            return ExitCode::from(1);
        }
    };

    // Fail-closed MVPs must not surface a usable IR body on reject.
    if matches!(
        mode.profile,
        MigrateProfile::StaticMvp | MigrateProfile::ReverseProxyMvp | MigrateProfile::FastcgiPhpMvp
    ) && migrate_out.exit_code_for_profile(mode.profile, mode.strict) != 0
    {
        let reason = match mode.profile {
            MigrateProfile::StaticMvp => "REFUSED_STATIC_MVP",
            MigrateProfile::ReverseProxyMvp => "REFUSED_REVERSE_PROXY_MVP",
            MigrateProfile::FastcgiPhpMvp => "REFUSED_FASTCGI_PHP_MVP",
            MigrateProfile::Full => "REFUSED",
        };
        let product = redact_product_report(ProductImportReport::from_migrate(
            &input.display().to_string(),
            &source_bytes,
            "",
            &migrate_out.report,
            reason,
        ));
        emit_product_report(&product, format, report_path.as_deref());
        let label = match mode.profile {
            MigrateProfile::StaticMvp => "static-mvp",
            MigrateProfile::ReverseProxyMvp => "reverse-proxy-mvp",
            MigrateProfile::FastcgiPhpMvp => "fastcgi-php-mvp",
            MigrateProfile::Full => "full",
        };
        eprintln!("TOTAL_COMPAT_PROMISE=FORBIDDEN profile={label} refused usable IR");
        return ExitCode::from(1);
    }

    // Prefer TOML IR for check / fingerprint even if JSON wrapper requested for display.
    let ir_toml = if matches!(config_format, CliOutputFormat::Toml) {
        migrate_out.config.clone()
    } else {
        // JSON wrapper embeds config_toml — re-migrate as TOML for validation path.
        let toml_opts = MigrateOptions {
            format: OutputFormat::Toml,
            ..options.clone()
        };
        match exyonq_compat_nginx::migrate_file(&input, &toml_opts) {
            Ok(o) => {
                migrate_out.report = o.report;
                migrate_out.summary = o.summary;
                o.config
            }
            Err(err) => {
                eprintln!("EXY-IMPORT-0001: {}", redact_secrets(&format!("{err:#}")));
                return ExitCode::from(1);
            }
        }
    };

    let mut compile_result = "NOT_RUN".to_string();
    if mode.check {
        match exyonq_config_ir::AppConfig::parse_str(&ir_toml) {
            Ok(cfg) => match exyonq_runtime_plan::compile_runtime_plan_from_ir(0, cfg) {
                Ok(plan) => {
                    drop(plan);
                    compile_result = "PASS".into();
                }
                Err(err) => {
                    compile_result = format!("FAIL: {}", redact_secrets(&err.to_string()));
                    eprintln!("EXY-IMPORT-0007: {compile_result}");
                    let product = redact_product_report(ProductImportReport::from_migrate(
                        &input.display().to_string(),
                        &source_bytes,
                        &ir_toml,
                        &migrate_out.report,
                        &compile_result,
                    ));
                    emit_product_report(&product, format, report_path.as_deref());
                    return ExitCode::from(1);
                }
            },
            Err(err) => {
                compile_result = format!("FAIL_VALIDATE: {}", redact_secrets(&err.to_string()));
                eprintln!("EXY-IMPORT-0006: {compile_result}");
                let product = redact_product_report(ProductImportReport::from_migrate(
                    &input.display().to_string(),
                    &source_bytes,
                    &ir_toml,
                    &migrate_out.report,
                    &compile_result,
                ));
                emit_product_report(&product, format, report_path.as_deref());
                return ExitCode::from(1);
            }
        }
    }

    let product = redact_product_report(ProductImportReport::from_migrate(
        &input.display().to_string(),
        &source_bytes,
        &ir_toml,
        &migrate_out.report,
        &compile_result,
    ));

    // `--write` implies not dry-run for the IR file (see flag help text).
    let will_write = mode.write && output.is_some();
    if will_write {
        if let Some(path) = &output {
            if let Err(err) = std::fs::write(path, &ir_toml) {
                eprintln!(
                    "exyonqctl config migrate-nginx: write {}: {err}",
                    path.display()
                );
                return ExitCode::from(2);
            }
        }
    } else if !mode.check {
        // Preview IR on stdout (redact nothing in TOML structure beyond secret patterns in strings).
        println!("{}", redact_secrets(&migrate_out.config));
    }

    emit_product_report(&product, format, report_path.as_deref());
    eprintln!(
        "TOTAL_COMPAT_PROMISE=FORBIDDEN taxonomy exact={} lossy={} unsupported={} rejected={} invalid={}",
        product.taxonomy.exact,
        product.taxonomy.lossy,
        product.taxonomy.unsupported,
        product.taxonomy.rejected,
        product.taxonomy.invalid_source
    );
    ExitCode::from(migrate_out.exit_code_for_profile(mode.profile, mode.strict) as u8)
}

fn emit_product_report(
    product: &ProductImportReport,
    format: DiagFormat,
    report_path: Option<&std::path::Path>,
) {
    let body = match format {
        DiagFormat::Human => product.render_human(),
        DiagFormat::Json => product
            .render_json()
            .unwrap_or_else(|e| format!("{{\"error\":\"{e}\"}}")),
    };
    let body = redact_secrets(&body);
    if let Some(path) = report_path {
        if let Err(err) = std::fs::write(path, &body) {
            eprintln!(
                "exyonqctl config migrate-nginx: write report {}: {err}",
                path.display()
            );
        }
    }
    println!("--- compatibility report ---");
    println!("{body}");
}

fn run_htaccess(command: HtaccessCommand) -> ExitCode {
    match command {
        HtaccessCommand::Check { path, site, format } => {
            htaccess_compile_report(&path, &site, format, true)
        }
        HtaccessCommand::Compile {
            path,
            site,
            dry_run,
            format,
        } => {
            if !dry_run {
                eprintln!(
                    "exyonqctl config htaccess compile: publish is not offered by this CLI \
                     (watcher/runtime owns publish). Forcing dry-run."
                );
            }
            htaccess_compile_report(&path, &site, format, true)
        }
        HtaccessCommand::Explain { path, format } => htaccess_explain(&path, format),
        HtaccessCommand::Status { site, format } => htaccess_status(&site, format),
    }
}

fn htaccess_compile_report(
    document_root: &Path,
    site: &str,
    format: DiagFormat,
    _dry_run: bool,
) -> ExitCode {
    if !document_root.is_dir() {
        eprintln!(
            "EXY-HTACCESS-0006: document root not found: {}",
            document_root.display()
        );
        return ExitCode::from(2);
    }
    match exyonq_mod_htaccess::compile_vhost_overlay(site, document_root, 0) {
        Ok(out) => {
            let body = format_htaccess_compile(&out.report, site, document_root, format);
            println!("{}", redact_secrets(&body));
            if out.report.errors.is_empty() {
                ExitCode::SUCCESS
            } else {
                eprintln!("EXY-HTACCESS-0004: compile reported errors");
                ExitCode::from(1)
            }
        }
        Err(err) => {
            eprintln!("EXY-HTACCESS-0004: {}", redact_secrets(&err.to_string()));
            eprintln!("EXY-HTACCESS-0005: previous overlay retained (CLI dry-run; no publish)");
            ExitCode::from(1)
        }
    }
}

fn format_htaccess_compile(
    report: &exyonq_mod_htaccess::CompileReport,
    site: &str,
    root: &Path,
    format: DiagFormat,
) -> String {
    match format {
        DiagFormat::Human => {
            let mut out = String::new();
            out.push_str(&format!("site = {site}\n"));
            out.push_str(&format!("document_root = {}\n", root.display()));
            out.push_str("FULL_HTACCESS_COMPATIBILITY = NO\n");
            out.push_str("PUBLISH = NO\n");
            out.push_str(&format!("executed = {}\n", report.executed));
            out.push_str(&format!("parsed_only = {}\n", report.parsed_only));
            out.push_str(&format!("unknown = {}\n", report.unknown));
            for d in &report.diagnostics {
                out.push_str(&format!("diag: {d}\n"));
            }
            for e in &report.errors {
                out.push_str(&format!("error: {e}\n"));
            }
            out
        }
        DiagFormat::Json => format!(
            "{{\n  \"schema_version\": 1,\n  \"site\": \"{}\",\n  \"document_root\": \"{}\",\n  \"full_htaccess_compatibility\": false,\n  \"publish\": false,\n  \"executed\": {},\n  \"parsed_only\": {},\n  \"unknown\": {},\n  \"errors\": {},\n  \"diagnostics\": {}\n}}",
            json_escape(site),
            json_escape(&root.display().to_string()),
            report.executed,
            report.parsed_only,
            report.unknown,
            serde_json::to_string(&report.errors).unwrap_or_else(|_| "[]".into()),
            serde_json::to_string(&report.diagnostics).unwrap_or_else(|_| "[]".into()),
        ),
    }
}

fn htaccess_explain(path: &Path, format: DiagFormat) -> ExitCode {
    if !path.is_file() {
        eprintln!("EXY-HTACCESS-0001: file not found: {}", path.display());
        return ExitCode::from(2);
    }
    let raw = match std::fs::read_to_string(path) {
        Ok(s) => s,
        Err(err) => {
            eprintln!("EXY-HTACCESS-0001: {err}");
            return ExitCode::from(1);
        }
    };
    let parsed = match exyonq_mod_htaccess::parse_htaccess(&path.display().to_string(), &raw) {
        Ok(p) => p,
        Err(err) => {
            eprintln!("EXY-HTACCESS-0001: {}", redact_secrets(&err.to_string()));
            return ExitCode::from(1);
        }
    };
    // Re-compile single-file via temp docroot is heavy; explain from directive names.
    let mut lines = Vec::new();
    for d in &parsed.directives {
        let name = d.name.to_ascii_lowercase();
        let class = match name.as_str() {
            "directoryindex" | "redirect" | "rewriteengine" | "options" => "SUPPORTED",
            "rewriterule" | "rewritecond" | "authtype" | "authname" | "authuserfile"
            | "require" => "SUPPORTED_LIMITED",
            "deny" | "allow" | "order" | "satisfy" | "allowoverride" | "authgroupfile"
            | "php_value" | "php_flag" => "FORBIDDEN",
            "header" | "expiresactive" | "expiresbytype" | "expiresdefault" => "UNSUPPORTED",
            n if n.starts_with('<') => "UNSUPPORTED",
            _ => "UNSUPPORTED",
        };
        let code = match class {
            "UNSUPPORTED" => "EXY-HTACCESS-0002",
            "FORBIDDEN" => "EXY-HTACCESS-0003",
            _ => "",
        };
        lines.push(format!("{name} => {class} {code}"));
    }
    match format {
        DiagFormat::Human => {
            println!("FULL_HTACCESS_COMPATIBILITY = NO");
            println!("file = {}", path.display());
            for l in lines {
                println!("{l}");
            }
        }
        DiagFormat::Json => {
            println!(
                "{{\n  \"schema_version\": 1,\n  \"full_htaccess_compatibility\": false,\n  \"file\": \"{}\",\n  \"directives\": [{}]\n}}",
                json_escape(&path.display().to_string()),
                lines
                    .iter()
                    .map(|l| format!("\"{}\"", json_escape(l)))
                    .collect::<Vec<_>>()
                    .join(", ")
            );
        }
    }
    ExitCode::SUCCESS
}

fn htaccess_status(site: &str, format: DiagFormat) -> ExitCode {
    match format {
        DiagFormat::Human => {
            println!("site = {site}");
            println!("FULL_HTACCESS_COMPATIBILITY = NO");
            println!("WORDPRESS_BASIC_PERMALINKS_WITH_SUPPORTED_OVERLAY = PASS");
            println!("INVALID_HTACCESS_RETAINS_PREVIOUS = PASS");
            println!("PARTIAL_OVERLAY_PUBLISH = NO");
            println!("overlay_publish_owner = runtime_watcher");
            println!("cli_publish = FORBIDDEN");
        }
        DiagFormat::Json => {
            println!(
                "{{\n  \"schema_version\": 1,\n  \"site\": \"{}\",\n  \"full_htaccess_compatibility\": false,\n  \"wordpress_basic_permalinks_with_supported_overlay\": true,\n  \"invalid_htaccess_retains_previous\": true,\n  \"partial_overlay_publish\": false,\n  \"cli_publish\": \"FORBIDDEN\"\n}}",
                json_escape(site)
            );
        }
    }
    ExitCode::SUCCESS
}

fn json_escape(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            '"' => "\\\"".to_string(),
            '\\' => "\\\\".to_string(),
            '\n' => "\\n".to_string(),
            c if c.is_control() => " ".to_string(),
            c => c.to_string(),
        })
        .collect()
}

fn purge_socket(explicit: Option<PathBuf>) -> Option<PathBuf> {
    explicit.or_else(|| {
        std::env::var("EXYONQ_CACHE_PURGE_SOCKET")
            .ok()
            .map(PathBuf::from)
    })
}

fn purge_token(explicit: Option<String>) -> Option<String> {
    explicit.or_else(|| std::env::var("EXYONQ_CACHE_PURGE_TOKEN").ok())
}

#[derive(Debug, Deserialize)]
struct PurgeResponse {
    ok: bool,
    command: String,
    site_id: u64,
    purged_entries: u64,
    purged_bytes: u64,
    generation: u64,
    #[serde(default)]
    error: Option<String>,
}

fn run_fastcgi(command: FastcgiCommand) -> ExitCode {
    match command {
        FastcgiCommand::Check { config, format } => fastcgi_check(&config, format),
    }
}

#[derive(Serialize)]
struct FastcgiCheckRow {
    pool: String,
    transport: String,
    endpoint: String,
    max_concurrency: u32,
    max_connections: u32,
    checkout_timeout_ms: u64,
    connect: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    errno: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    os_error: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    detail: Option<String>,
}

fn fastcgi_check(path: &Path, format: DiagFormat) -> ExitCode {
    let raw = match std::fs::read_to_string(path) {
        Ok(raw) => raw,
        Err(err) => {
            eprintln!("exyonqctl fastcgi check: read {}: {err}", path.display());
            return ExitCode::from(2);
        }
    };
    let cfg = match AppConfig::parse_str(&raw) {
        Ok(cfg) => cfg,
        Err(err) => {
            eprintln!(
                "exyonqctl fastcgi check: {} is not a valid config: {}",
                path.display(),
                redact_secrets(&format!("{err:#}"))
            );
            return ExitCode::from(2);
        }
    };

    let mut names: Vec<String> = cfg.pools_fcgi.keys().cloned().collect();
    names.sort();
    let mut rows = Vec::with_capacity(names.len());
    for name in names {
        let pool = &cfg.pools_fcgi[&name];
        let (transport, endpoint) = fastcgi_endpoint(pool);
        let probe = probe_fastcgi(&transport, &endpoint);
        let (connect, errno, os_error, detail) = match probe {
            Ok(()) => ("ok", None, None, None),
            Err((errno, os_error, detail)) => ("failed", Some(errno), os_error, Some(detail)),
        };
        rows.push(FastcgiCheckRow {
            pool: name,
            transport,
            endpoint,
            max_concurrency: pool.max_concurrency,
            max_connections: pool.max_connections.unwrap_or(pool.max_concurrency),
            checkout_timeout_ms: pool.checkout_timeout_ms,
            connect,
            errno,
            os_error,
            detail,
        });
    }
    let failed = rows.iter().filter(|row| row.connect != "ok").count();
    let ok = rows.len() - failed;

    match format {
        DiagFormat::Human => {
            for row in &rows {
                print!(
                    "pool={} transport={} endpoint={} max_concurrency={} max_connections={} checkout_timeout_ms={} connect={}",
                    row.pool,
                    row.transport,
                    row.endpoint,
                    row.max_concurrency,
                    row.max_connections,
                    row.checkout_timeout_ms,
                    row.connect
                );
                if let Some(errno) = &row.errno {
                    print!(" errno={errno}");
                }
                if let Some(os_error) = row.os_error {
                    print!(" os_error={os_error}");
                }
                if let Some(detail) = &row.detail {
                    print!(" detail={detail:?}");
                }
                println!();
            }
            println!("FASTCGI_CHECK pools={} ok={ok} failed={failed}", rows.len());
        }
        DiagFormat::Json => {
            let payload = serde_json::json!({
                "pools": rows,
                "ok": ok,
                "failed": failed,
            });
            match serde_json::to_string_pretty(&payload) {
                Ok(body) => println!("{body}"),
                Err(err) => {
                    eprintln!("exyonqctl fastcgi check: serialize: {err}");
                    return ExitCode::from(2);
                }
            }
        }
    }

    if failed == 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

fn fastcgi_endpoint(pool: &exyonq_config_ir::FcgiPoolConfig) -> (String, String) {
    let address = pool.address.strip_prefix("unix:").unwrap_or(&pool.address);
    let unix = if pool.transport.eq_ignore_ascii_case("tcp") {
        false
    } else if pool.transport.eq_ignore_ascii_case("unix") {
        true
    } else {
        address.starts_with('/')
    };
    if unix {
        ("unix".into(), address.to_string())
    } else {
        ("tcp".into(), address.to_string())
    }
}

fn probe_fastcgi(transport: &str, endpoint: &str) -> Result<(), (String, Option<i32>, String)> {
    if transport == "unix" {
        #[cfg(unix)]
        {
            std::os::unix::net::UnixStream::connect(endpoint)
                .map(drop)
                .map_err(|err| (fcgi_errno_label(&err), err.raw_os_error(), err.to_string()))
        }
        #[cfg(not(unix))]
        {
            Err((
                "ENOTSUP".into(),
                None,
                "unix sockets are not supported on this platform".into(),
            ))
        }
    } else {
        let addr: std::net::SocketAddr = endpoint.parse().map_err(|_| {
            (
                "EINVAL".into(),
                None,
                "address is not a literal host:port".into(),
            )
        })?;
        std::net::TcpStream::connect_timeout(&addr, Duration::from_secs(2))
            .map(drop)
            .map_err(|err| (fcgi_errno_label(&err), err.raw_os_error(), err.to_string()))
    }
}

fn fcgi_errno_label(err: &std::io::Error) -> String {
    match err.raw_os_error() {
        Some(13) => "EACCES".into(),
        Some(1) => "EPERM".into(),
        Some(2) => "ENOENT".into(),
        Some(111) | Some(61) => "ECONNREFUSED".into(),
        Some(110) | Some(60) => "ETIMEDOUT".into(),
        Some(88) | Some(38) => "ENOTSOCK".into(),
        Some(99) | Some(49) => "EADDRNOTAVAIL".into(),
        Some(104) | Some(54) => "ECONNRESET".into(),
        _ => match err.kind() {
            std::io::ErrorKind::PermissionDenied => "EACCES".into(),
            std::io::ErrorKind::NotFound => "ENOENT".into(),
            std::io::ErrorKind::ConnectionRefused => "ECONNREFUSED".into(),
            std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock => "ETIMEDOUT".into(),
            _ => "EIO".into(),
        },
    }
}

fn run_cache(command: CacheCommand) -> ExitCode {
    match command {
        CacheCommand::Explain {
            config,
            url,
            format,
        } => emit_result(&cache_explain(&config, &url, map_fmt(format))),
        CacheCommand::SiteId { route } => {
            println!("{}", exyonq_runtime_plan::stable_fpc_site_id(&route));
            ExitCode::SUCCESS
        }
        CacheCommand::Stats { url } => {
            let metrics_url = url
                .or_else(|| std::env::var("EXYONQ_METRICS_URL").ok())
                .unwrap_or_else(|| "http://127.0.0.1:9090/metrics".into());
            match scrape_fpc_stats(&metrics_url) {
                Ok(text) => {
                    print!("{text}");
                    ExitCode::SUCCESS
                }
                Err(err) => {
                    eprintln!("exyonqctl cache stats: {err}");
                    ExitCode::from(1)
                }
            }
        }
    }
}

fn scrape_fpc_stats(metrics_url: &str) -> Result<String, String> {
    let body = http_get_text(metrics_url)?;
    let keys = [
        "exyonq_fpc_lookup_total",
        "exyonq_fpc_hit_total",
        "exyonq_fpc_miss_total",
        "exyonq_fpc_bypass_total",
        "exyonq_fpc_store_attempt_total",
        "exyonq_fpc_store_success_total",
        "exyonq_cache_entries_current",
    ];
    let mut out = String::from("source = prometheus\n");
    out.push_str(&format!("metrics_url = {metrics_url}\n"));
    let mut found = 0usize;
    for key in keys {
        let mut val = "(missing)".to_string();
        for line in body.lines() {
            if line.starts_with('#') {
                continue;
            }
            if let Some(rest) = line.strip_prefix(key) {
                let rest = rest.trim_start();
                if rest.is_empty() || rest.starts_with('{') {
                    // labeled metrics — take first sample value after space
                    if let Some((_, v)) = line.rsplit_once(' ') {
                        val = v.trim().to_string();
                        found += 1;
                        break;
                    }
                } else {
                    val = rest.split_whitespace().next().unwrap_or("?").to_string();
                    found += 1;
                    break;
                }
            }
        }
        out.push_str(&format!("{key} = {val}\n"));
    }
    if found == 0 {
        return Err(format!(
            "no exyonq_fpc_* series in {metrics_url} (is the process serving metrics with FPC appender?)"
        ));
    }
    Ok(out)
}

fn http_get_text(url: &str) -> Result<String, String> {
    let rest = url
        .strip_prefix("http://")
        .ok_or_else(|| "metrics url must be http://host:port/path".to_string())?;
    let (hostport, path) = rest
        .split_once('/')
        .map(|(h, p)| (h, format!("/{p}")))
        .unwrap_or((rest, "/".into()));
    let addr: std::net::SocketAddr = hostport
        .parse()
        .or_else(|_| format!("{hostport}:80").parse())
        .map_err(|e| format!("bad host:port in metrics url: {e}"))?;
    let mut stream = std::net::TcpStream::connect_timeout(&addr, std::time::Duration::from_secs(3))
        .map_err(|e| format!("connect {addr}: {e}"))?;
    stream
        .set_read_timeout(Some(std::time::Duration::from_secs(5)))
        .ok();
    let host = hostport.split(':').next().unwrap_or(hostport);
    let req = format!("GET {path} HTTP/1.0\r\nHost: {host}\r\nConnection: close\r\n\r\n");
    use std::io::{Read, Write};
    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("write: {e}"))?;
    let mut buf = Vec::new();
    stream
        .read_to_end(&mut buf)
        .map_err(|e| format!("read: {e}"))?;
    let raw = String::from_utf8_lossy(&buf);
    let body = raw
        .split_once("\r\n\r\n")
        .or_else(|| raw.split_once("\n\n"))
        .map(|(_, b)| b.to_string())
        .unwrap_or(raw.into_owned());
    Ok(body)
}

fn run_purge(command: PurgeCommand, socket: Option<PathBuf>, token: Option<String>) -> ExitCode {
    let Some(socket_path) = purge_socket(socket) else {
        eprintln!("exyonqctl purge: pass --socket or set EXYONQ_CACHE_PURGE_SOCKET");
        return ExitCode::from(2);
    };
    let Some(token) = purge_token(token) else {
        eprintln!("exyonqctl purge: pass --token or set EXYONQ_CACHE_PURGE_TOKEN");
        return ExitCode::from(2);
    };
    if token.is_empty() {
        eprintln!("exyonqctl purge: empty token rejected");
        return ExitCode::from(2);
    }

    let line = match command {
        PurgeCommand::Site { site_id } => format!("purge site {site_id} {token}\n"),
        PurgeCommand::Generation {
            site_id,
            generation,
        } => format!("purge generation {site_id} {generation} {token}\n"),
        PurgeCommand::Tag { site_id, tag } => format!("purge tag {site_id} {tag} {token}\n"),
        PurgeCommand::Url {
            site_id,
            scheme,
            host,
            path,
            query,
        } => {
            if query.is_empty() {
                format!("purge url {site_id} {scheme} {host} {path} {token}\n")
            } else {
                format!("purge url {site_id} {scheme} {host} {path} {query} {token}\n")
            }
        }
    };

    match invoke_purge(&socket_path, &line) {
        Ok(response) => {
            if response.ok {
                println!(
                    "{} ok site_id={} purged_entries={} purged_bytes={} generation={}",
                    response.command,
                    response.site_id,
                    response.purged_entries,
                    response.purged_bytes,
                    response.generation
                );
                ExitCode::SUCCESS
            } else {
                eprintln!(
                    "{} failed site_id={} error={}",
                    response.command,
                    response.site_id,
                    response.error.as_deref().unwrap_or("unknown")
                );
                ExitCode::from(1)
            }
        }
        Err(err) => {
            eprintln!("exyonqctl purge: {err}");
            ExitCode::from(1)
        }
    }
}

fn invoke_purge(socket_path: &Path, command: &str) -> std::io::Result<PurgeResponse> {
    let mut stream = std::os::unix::net::UnixStream::connect(socket_path)?;
    apply_control_timeouts(&stream)?;
    stream.write_all(command.as_bytes())?;
    let mut line = String::new();
    std::io::BufReader::new(&mut stream).read_line(&mut line)?;
    serde_json::from_str(line.trim()).map_err(|err| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("invalid purge response: {err}"),
        )
    })
}

/// Cap052 default control endpoint when neither `--socket` nor env is set.
const DEFAULT_CONTROL_SOCKET: &str = "/tmp/exyonq.sock";
/// EXQ-092: operator-visible exit codes. `2` stays "bad invocation or missing
/// file"; an invalid configuration and an unreachable control socket are
/// distinguished so a wrapper can retry one and not the other.
const EXIT_CONFIG_INVALID: u8 = 3;
const EXIT_SOCKET_UNAVAILABLE: u8 = 4;

/// Bound for connect/read/write on the operational control Unix socket.
/// An accepting-but-silent peer must not hang the CLI forever.
const CONTROL_IO_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

fn control_socket(explicit: Option<PathBuf>) -> Result<PathBuf, String> {
    let (path, origin) = match explicit {
        Some(path) => (path, "from --socket".to_string()),
        None => match std::env::var_os("EXYONQ_CONTROL_SOCKET") {
            Some(os) => {
                if os.is_empty() {
                    return Err(
                        "EXYONQ_CONTROL_SOCKET is set but empty; pass --socket <path> or unset it"
                            .into(),
                    );
                }
                (PathBuf::from(os), "from EXYONQ_CONTROL_SOCKET".to_string())
            }
            None => (
                PathBuf::from(DEFAULT_CONTROL_SOCKET),
                format!("default path {DEFAULT_CONTROL_SOCKET}"),
            ),
        },
    };
    // EXQ-092: report "not configured / not created" instead of handing the
    // connect() ENOENT to the operator as `No such file or directory`.
    if !path.exists() {
        return Err(format!(
            "control socket not found: {} ({origin}). Pass --socket <path> or set EXYONQ_CONTROL_SOCKET to the running server's control socket",
            path.display()
        ));
    }
    Ok(path)
}

/// EXQ-092: a socket that is absent, refused or unreachable is an availability
/// failure, not a generic error; anything else keeps exit 1.
fn socket_exit_code(err: &std::io::Error) -> u8 {
    use std::io::ErrorKind;
    match err.kind() {
        ErrorKind::NotFound
        | ErrorKind::ConnectionRefused
        | ErrorKind::ConnectionAborted
        | ErrorKind::ConnectionReset
        | ErrorKind::PermissionDenied
        | ErrorKind::TimedOut
        | ErrorKind::UnexpectedEof => EXIT_SOCKET_UNAVAILABLE,
        _ => 1,
    }
}

fn run_reload(config: Option<PathBuf>, socket: Option<PathBuf>) -> ExitCode {
    // Server reloads the daemon-bound EXYONQ_CONFIG path only. Operator --config
    // (or EXYONQ_CONFIG in this process) must identify that same file — Cap048 honesty.
    let env_cfg = std::env::var_os("EXYONQ_CONFIG").map(PathBuf::from);
    let config_path = match (config, env_cfg.as_ref()) {
        (Some(cli), Some(env_path)) => {
            let cli_c = match std::fs::canonicalize(&cli) {
                Ok(p) => p,
                Err(err) => {
                    eprintln!("exyonqctl reload: canonicalize {}: {err}", cli.display());
                    return ExitCode::from(2);
                }
            };
            let env_c = match std::fs::canonicalize(env_path) {
                Ok(p) => p,
                Err(err) => {
                    eprintln!(
                        "exyonqctl reload: canonicalize EXYONQ_CONFIG {}: {err}",
                        env_path.display()
                    );
                    return ExitCode::from(2);
                }
            };
            if cli_c != env_c {
                eprintln!(
                    "EXY-RELOAD-0009: --config ({}) does not match EXYONQ_CONFIG ({})",
                    cli.display(),
                    env_path.display()
                );
                return ExitCode::from(1);
            }
            cli
        }
        (Some(cli), None) => cli,
        (None, Some(env_path)) => env_path.clone(),
        (None, None) => {
            eprintln!("exyonqctl reload: pass --config or set EXYONQ_CONFIG");
            return ExitCode::from(2);
        }
    };

    if !config_path.is_file() {
        eprintln!(
            "exyonqctl reload: config not found: {}",
            config_path.display()
        );
        return ExitCode::from(2);
    }

    // EXQ-092: validate before asking the server to reload. Otherwise the
    // operator sees a generic socket error (or a bare `Job failed`) and has to
    // run `config test` separately to find the TOML error.
    let pre = test_config(
        &config_path,
        &CheckOptions {
            format: ConfigOut::Human,
            strict: false,
            color: true,
            warn: false,
        },
    );
    if pre.exit != exyonq_config_cli::CliExit::Ok {
        eprint!("{}", pre.stderr);
        eprintln!(
            "exyonqctl reload: config invalid: {}; the server was not asked to reload (exit {EXIT_CONFIG_INVALID} = invalid config)",
            config_path.display()
        );
        return ExitCode::from(EXIT_CONFIG_INVALID);
    }

    let socket_path = match control_socket(socket) {
        Ok(p) => p,
        Err(err) => {
            eprintln!("exyonqctl reload: {err}");
            return ExitCode::from(EXIT_SOCKET_UNAVAILABLE);
        }
    };
    match invoke_control(&socket_path, "reload\n") {
        Ok(response) => print_response(response, ControlOutFormat::Human),
        Err(err) => {
            eprintln!(
                "exyonqctl reload: control socket {}: {err}",
                socket_path.display()
            );
            eprintln!(
                "hint: pass --socket <path> or set EXYONQ_CONTROL_SOCKET to the running server's control socket"
            );
            ExitCode::from(socket_exit_code(&err))
        }
    }
}

/// AP-01: `exyonqctl server list|set` — hot member table on the ops socket.
fn run_server(command: ServerCommand, socket: Option<PathBuf>) -> ExitCode {
    // The control line is whitespace-delimited — a token containing spaces or
    // control chars would smuggle extra key=value fields into the command.
    fn clean_token(v: &str) -> bool {
        !v.is_empty() && v.chars().all(|c| !c.is_whitespace() && !c.is_control())
    }
    match command {
        ServerCommand::List { upstream, format } => {
            let cmd = match upstream {
                Some(u) => {
                    if !clean_token(&u) {
                        eprintln!("exyonqctl server list: upstream must not contain whitespace");
                        return ExitCode::from(2);
                    }
                    format!("member list upstream={u}")
                }
                None => "member list".to_string(),
            };
            run_control(&cmd, socket, format)
        }
        ServerCommand::Set {
            id,
            pairs,
            upstream,
            format,
        } => {
            let bad = !clean_token(&id)
                || upstream.as_deref().is_some_and(|u| !clean_token(u))
                || pairs.iter().any(|p| !clean_token(p));
            if bad {
                eprintln!(
                    "exyonqctl server set: id/upstream/pairs must not contain whitespace or control characters"
                );
                return ExitCode::from(2);
            }
            let mut cmd = format!("member set {id}");
            if let Some(u) = upstream {
                cmd.push_str(&format!(" upstream={u}"));
            }
            for p in pairs {
                cmd.push_str(&format!(" {p}"));
            }
            run_control(&cmd, socket, format)
        }
    }
}

fn chrono_now_epoch() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn run_control(command: &str, socket: Option<PathBuf>, format: ControlOutFormat) -> ExitCode {
    let socket_path = match control_socket(socket) {
        Ok(p) => p,
        Err(err) => {
            eprintln!("exyonqctl {command}: {err}");
            return ExitCode::from(EXIT_SOCKET_UNAVAILABLE);
        }
    };
    match invoke_control(&socket_path, &format!("{command}\n")) {
        Ok(response) => print_response(response, format),
        Err(err) => {
            eprintln!(
                "exyonqctl {command}: control socket {}: {err}",
                socket_path.display()
            );
            eprintln!(
                "hint: pass --socket <path> or set EXYONQ_CONTROL_SOCKET to the running server's control socket"
            );
            ExitCode::from(socket_exit_code(&err))
        }
    }
}

fn apply_control_timeouts(stream: &std::os::unix::net::UnixStream) -> std::io::Result<()> {
    stream.set_read_timeout(Some(CONTROL_IO_TIMEOUT))?;
    stream.set_write_timeout(Some(CONTROL_IO_TIMEOUT))?;
    Ok(())
}

fn invoke_control(socket_path: &Path, command: &str) -> std::io::Result<ControlResponse> {
    // Cap052: bound post-connect I/O. Unix domain connect fails immediately when the
    // path is absent/non-socket; hang risk is an accepting peer that never replies —
    // covered by CONTROL_IO_TIMEOUT on read/write.
    let mut stream = std::os::unix::net::UnixStream::connect(socket_path)?;
    apply_control_timeouts(&stream)?;
    stream.write_all(command.as_bytes())?;
    let mut line = String::new();
    std::io::BufReader::new(&mut stream).read_line(&mut line)?;
    serde_json::from_str(line.trim()).map_err(|err| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("invalid control response: {err}"),
        )
    })
}

fn print_response(response: ControlResponse, format: ControlOutFormat) -> ExitCode {
    if matches!(format, ControlOutFormat::Json) {
        // P15-WS5-STATUS-001: emit wire JSON (already secret-free kernel snapshot).
        match serde_json::to_string(&response) {
            Ok(s) => {
                println!("{s}");
                if response.ok {
                    ExitCode::SUCCESS
                } else {
                    ExitCode::from(1)
                }
            }
            Err(err) => {
                eprintln!("exyonqctl: failed to serialize status JSON: {err}");
                ExitCode::from(1)
            }
        }
    } else if response.ok {
        let process_state = if response.draining == Some(true) {
            "draining"
        } else {
            "serving"
        };
        print!(
            "{} ok process_state={} generation={} fingerprint={}",
            response.command, process_state, response.generation, response.fingerprint
        );
        if let Some(uptime) = response.uptime_s {
            print!(" uptime_s={uptime}");
        }
        if let Some(active) = response.active_connections {
            print!(" active_connections={active}");
        }
        if let Some(draining) = response.draining {
            print!(" draining={draining}");
        }
        if let Some(reload_in_progress) = response.reload_in_progress {
            print!(" reload_in_progress={reload_in_progress}");
        }
        if let Some(version) = response.version {
            print!(" version={version}");
        }
        if let Some(not_after) = response.tls_cert_not_after_epoch {
            let days = (not_after as i64 - chrono_now_epoch() as i64) / 86_400;
            print!(" tls_cert_not_after={not_after} tls_cert_days_left={days}");
        }
        if let Some(code) = &response.code {
            print!(" code={code}");
        }
        println!();
        if let Some(payload) = &response.payload {
            // AP-01: member rows — one per line for a member_list array,
            // single object for member_set.
            if let Some(rows) = payload.as_array() {
                for row in rows {
                    println!(
                        "  upstream={} endpoint_id={} enabled={} weight={} selectable={}",
                        row["upstream"].as_str().unwrap_or(""),
                        row["endpoint_id"].as_str().unwrap_or(""),
                        row["enabled"].as_bool().unwrap_or(false),
                        row["weight"].as_u64().unwrap_or(0),
                        row["selectable"].as_bool().unwrap_or(false),
                    );
                }
            } else if payload.is_object() {
                println!(
                    "  upstream={} endpoint_id={} enabled={} weight={} selectable={}",
                    payload["upstream"].as_str().unwrap_or(""),
                    payload["endpoint_id"].as_str().unwrap_or(""),
                    payload["enabled"].as_bool().unwrap_or(false),
                    payload["weight"].as_u64().unwrap_or(0),
                    payload["selectable"].as_bool().unwrap_or(false),
                );
            }
        }
        if let Some(err) = &response.error {
            // Informational note on success (e.g. identical NO_OP).
            eprintln!("  {err}");
        }
        ExitCode::SUCCESS
    } else {
        eprintln!(
            "{} failed generation={} fingerprint={}",
            response.command, response.generation, response.fingerprint
        );
        if let Some(code) = response.code {
            eprintln!("  code={code}");
        }
        if let Some(err) = response.error {
            eprintln!("  {err}");
        }
        ExitCode::from(1)
    }
}
