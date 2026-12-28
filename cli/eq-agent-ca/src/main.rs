/*
 * Copyright 2026 Antonio Cantallops Alba
 * Licensed under the Apache License, Version 2.0.
 */
//! Management CLI and service entrypoint for the internal control-plane CA
//! and one-time-token enrollment component. Management is local state-dir
//! based in this increment; the service entrypoint exposes loopback TLS
//! listeners only. This is not EQpanel and does not integrate with it.

use clap::{Args, Parser, Subcommand};
use eq_agent_ca::{
    create_backup, create_token, csr_file_sha256, enrollment_show, generate_crl, init_state,
    restore_backup, revoke, serve, show_state, CaError, RevokeTarget, DEFAULT_CRL_NEXT_UPDATE_DAYS,
    MAX_AGENT_VALIDITY_DAYS, MAX_TOKEN_TTL_SECONDS,
};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Parser)]
#[command(
    name = "eq-agent-ca",
    version,
    about = "ExyonQ internal control-plane agent CA and enrollment service (W2/AGT-02)"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Initialize internal CA, separate TLS CA/server identity and empty state.
    Init(InitArgs),
    /// Show public CA material metadata and counts; never prints private keys.
    Show {
        #[arg(long)]
        state_dir: PathBuf,
    },
    /// One-time enrollment token management.
    Token {
        #[command(subcommand)]
        command: TokenCommand,
    },
    /// Enrollment status and recovery.
    Enrollment {
        #[command(subcommand)]
        command: EnrollmentCommand,
    },
    /// Revoke an issued enrollment/certificate (idempotent, durable, audited).
    Revoke(RevokeArgs),
    /// Generate and publish a signed X.509 CRL from the revocation state.
    Crl {
        #[command(subcommand)]
        command: CrlCommand,
    },
    /// Create or restore an integrity-checked backup of the CA state.
    Backup {
        #[command(subcommand)]
        command: BackupCommand,
    },
    /// Run the enrollment TLS listener and the mTLS control listener (loopback only).
    Serve(ServeArgs),
}

#[derive(Args)]
struct InitArgs {
    #[arg(long)]
    state_dir: PathBuf,
    #[arg(long, default_value = "ExyonQ Internal Agent CA")]
    ca_common_name: String,
    #[arg(long, default_value = "ExyonQ Agent Service TLS CA")]
    tls_ca_common_name: String,
    #[arg(long, default_value = "localhost")]
    server_name: String,
    #[arg(long, default_value_t = MAX_AGENT_VALIDITY_DAYS)]
    agent_validity_days: i64,
}

#[derive(Subcommand)]
enum TokenCommand {
    /// Create a one-time token bound to context, host fingerprint, agent id and optional CSR.
    Create(TokenCreateArgs),
}

#[derive(Args)]
struct TokenCreateArgs {
    #[arg(long)]
    state_dir: PathBuf,
    #[arg(long)]
    context_id: String,
    #[arg(long)]
    host_fingerprint: String,
    #[arg(long)]
    agent_id: String,
    #[arg(long)]
    csr_file: Option<PathBuf>,
    #[arg(long, default_value_t = MAX_TOKEN_TTL_SECONDS)]
    ttl_seconds: u64,
    #[arg(long)]
    out: PathBuf,
}

#[derive(Subcommand)]
enum EnrollmentCommand {
    /// Show a token's enrollment status; returns a stored issued certificate and optional recovery file.
    Show {
        #[arg(long)]
        state_dir: PathBuf,
        #[arg(long)]
        token_id: String,
        #[arg(long)]
        cert_out: Option<PathBuf>,
    },
}

#[derive(Args)]
struct RevokeArgs {
    #[arg(long)]
    state_dir: PathBuf,
    #[arg(long)]
    enrollment_id: Option<String>,
    #[arg(long)]
    token_id: Option<String>,
    #[arg(long)]
    cert_sha256: Option<String>,
    #[arg(long)]
    cert_file: Option<PathBuf>,
    /// Public audit reason (no secrets); at most 128 printable characters.
    #[arg(long)]
    reason: Option<String>,
}

#[derive(Subcommand)]
enum CrlCommand {
    /// Generate, sign, and atomically publish crl.der/crl.pem/crl.json (monotonic CRL number).
    Generate(CrlGenerateArgs),
}

#[derive(Args)]
struct CrlGenerateArgs {
    #[arg(long)]
    state_dir: PathBuf,
    /// Days until nextUpdate; 1..=30.
    #[arg(long, default_value_t = DEFAULT_CRL_NEXT_UPDATE_DAYS)]
    next_update_days: i64,
}

#[derive(Subcommand)]
enum BackupCommand {
    /// Write a self-contained 0600 backup bundle (contains private keys).
    Create {
        #[arg(long)]
        state_dir: PathBuf,
        #[arg(long)]
        out: PathBuf,
    },
    /// Verify and restore a bundle into a new state directory.
    Restore {
        #[arg(long)]
        backup_file: PathBuf,
        #[arg(long)]
        state_dir: PathBuf,
    },
}

#[derive(Args)]
struct ServeArgs {
    #[arg(long)]
    state_dir: PathBuf,
    #[arg(long)]
    enroll_listen: SocketAddr,
    #[arg(long)]
    mtls_listen: SocketAddr,
}

fn print_json<T: serde::Serialize>(value: &T) {
    match serde_json::to_string(value) {
        Ok(text) => println!("{text}"),
        Err(_) => eprintln!(
            "{{\"ok\":false,\"code\":\"internal_error\",\"message\":\"cannot encode output\"}}"
        ),
    }
}

fn print_error(error: &CaError) {
    let value = serde_json::json!({
        "ok": false,
        "error": {"code": error.code, "message": error.message, "status": error.status}
    });
    eprintln!("{value}");
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            print_error(&error);
            ExitCode::from(2)
        }
    }
}

async fn run(cli: Cli) -> Result<(), CaError> {
    match cli.command {
        Command::Init(args) => {
            let report = init_state(
                &args.state_dir,
                &args.ca_common_name,
                &args.tls_ca_common_name,
                &args.server_name,
                args.agent_validity_days,
            )?;
            print_json(&report);
            Ok(())
        }
        Command::Show { state_dir } => {
            let report = show_state(&state_dir)?;
            print_json(&report);
            Ok(())
        }
        Command::Token { command } => match command {
            TokenCommand::Create(args) => {
                let csr_hash = match &args.csr_file {
                    Some(path) => Some(csr_file_sha256(path)?),
                    None => None,
                };
                let report = create_token(
                    &args.state_dir,
                    &args.context_id,
                    &args.host_fingerprint,
                    &args.agent_id,
                    csr_hash.as_deref(),
                    args.ttl_seconds,
                    &args.out,
                )?;
                print_json(&report);
                Ok(())
            }
        },
        Command::Enrollment { command } => match command {
            EnrollmentCommand::Show {
                state_dir,
                token_id,
                cert_out,
            } => {
                let report = enrollment_show(&state_dir, &token_id, cert_out.as_deref())?;
                print_json(&report);
                Ok(())
            }
        },
        Command::Revoke(args) => {
            let mut targets = 0usize;
            if args.enrollment_id.is_some() {
                targets += 1;
            }
            if args.token_id.is_some() {
                targets += 1;
            }
            if args.cert_sha256.is_some() {
                targets += 1;
            }
            if args.cert_file.is_some() {
                targets += 1;
            }
            if targets != 1 {
                return Err(CaError::bad_request(
                    "invalid_request",
                    "provide exactly one of --enrollment-id, --token-id, --cert-sha256 or --cert-file",
                ));
            }
            let target = if let Some(value) = args.enrollment_id {
                RevokeTarget::EnrollmentId(value)
            } else if let Some(value) = args.token_id {
                RevokeTarget::TokenId(value)
            } else if let Some(value) = args.cert_sha256 {
                RevokeTarget::CertificateSha256(value)
            } else if let Some(path) = args.cert_file {
                RevokeTarget::CertificateFile(path)
            } else {
                return Err(CaError::bad_request(
                    "invalid_request",
                    "provide exactly one revocation identifier",
                ));
            };
            let report = revoke(&args.state_dir, target, args.reason.as_deref())?;
            print_json(&report);
            Ok(())
        }
        Command::Crl { command } => match command {
            CrlCommand::Generate(args) => {
                let report = generate_crl(&args.state_dir, args.next_update_days)?;
                print_json(&report);
                Ok(())
            }
        },
        Command::Backup { command } => match command {
            BackupCommand::Create { state_dir, out } => {
                let report = create_backup(&state_dir, &out)?;
                print_json(&report);
                Ok(())
            }
            BackupCommand::Restore {
                backup_file,
                state_dir,
            } => {
                let report = restore_backup(&backup_file, &state_dir)?;
                print_json(&report);
                Ok(())
            }
        },
        Command::Serve(args) => serve(args.state_dir, args.enroll_listen, args.mtls_listen).await,
    }
}
