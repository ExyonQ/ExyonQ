//! ADM-07 E2E probe: exercises the typed `exyonq-control-api-client` directly
//! against a real ExyonQ Admin API (Unix socket or loopback TCP). This is a
//! test harness, not a product command; `exyonqctl admin` is the user CLI.

use exyonq_control_api_client::v2::{
    AdminClient, AdminClientBuilder, AdminError, ConfigApplyRequest, ConfigRollbackRequest,
    VhostCreate, VhostPatch,
};
use serde_json::json;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

struct Probe {
    socket: Option<PathBuf>,
    url: Option<String>,
    token: Option<String>,
    token_file: Option<PathBuf>,
    timeout_ms: u64,
}

fn parse_args() -> Result<(Probe, Vec<String>), String> {
    let mut probe = Probe {
        socket: None,
        url: None,
        token: None,
        token_file: None,
        timeout_ms: 15_000,
    };
    let mut rest = Vec::new();
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--socket" => probe.socket = Some(PathBuf::from(next(&mut args, "--socket")?)),
            "--url" => probe.url = Some(next(&mut args, "--url")?),
            "--token" => probe.token = Some(next(&mut args, "--token")?),
            "--token-file" => {
                probe.token_file = Some(PathBuf::from(next(&mut args, "--token-file")?))
            }
            "--timeout-ms" => {
                probe.timeout_ms = next(&mut args, "--timeout-ms")?
                    .parse()
                    .map_err(|_| "--timeout-ms must be an integer".to_owned())?;
            }
            _ => rest.push(arg),
        }
    }
    Ok((probe, rest))
}

fn next(args: &mut impl Iterator<Item = String>, flag: &str) -> Result<String, String> {
    args.next()
        .ok_or_else(|| format!("missing value for {flag}"))
}

fn client(probe: &Probe) -> Result<AdminClient, AdminError> {
    let token = match (&probe.token, &probe.token_file) {
        (Some(token), _) => token.clone(),
        (None, Some(path)) => std::fs::read_to_string(path)
            .map_err(|err| AdminError::Config(format!("cannot read token file: {}", err.kind())))?
            .trim()
            .to_owned(),
        (None, None) => std::env::var("EXYONQ_ADMIN_TOKEN")
            .map_err(|_| AdminError::Config("probe token is required".to_owned()))?,
    };
    let mut builder = AdminClientBuilder::default()
        .token(token)
        .request_timeout(Duration::from_millis(probe.timeout_ms));
    match (&probe.socket, &probe.url) {
        (Some(socket), None) => builder = builder.unix_socket(socket),
        (None, Some(url)) => builder = builder.loopback_url(url.clone())?,
        _ => {
            return Err(AdminError::Config(
                "probe needs exactly one of --socket or --url".to_owned(),
            ))
        }
    }
    builder.build()
}

async fn run(probe: &Probe, args: &[String]) -> Result<(), AdminError> {
    let client = client(probe)?;
    let op = args
        .first()
        .map(String::as_str)
        .ok_or_else(|| AdminError::Config("missing probe operation".to_owned()))?;
    match op {
        "head" => {
            let path = args
                .get(1)
                .map(String::as_str)
                .ok_or_else(|| AdminError::Config("head requires a path".to_owned()))?;
            let response = client.head(path).await?;
            println!(
                "{}",
                json!({"status": response.status, "etag": response.etag, "data": response.data})
            );
        }
        "head-health" => {
            let response = client.head("/api/v1/health").await?;
            println!(
                "{}",
                json!({"status": response.status, "data": response.data})
            );
        }
        "live" => {
            let response = client.live().await?;
            println!(
                "{}",
                json!({"status": response.status, "data": response.data})
            );
        }
        "stats" => {
            let response = client.stats().await?;
            println!(
                "{}",
                json!({"status": response.status, "data": response.data})
            );
        }
        "health" => {
            let response = client.health().await?;
            println!(
                "{}",
                json!({"status": response.status, "data": response.data})
            );
        }
        "version" => {
            let response = client.version().await?;
            println!(
                "{}",
                json!({"status": response.status, "data": response.data})
            );
        }
        "capabilities" => {
            let response = client.capabilities().await?;
            println!(
                "{}",
                json!({"status": response.status, "data": response.data})
            );
        }
        "config-revision" => {
            let response = client.config_revision().await?;
            println!(
                "{}",
                json!({"status": response.status, "etag": response.etag, "data": response.data})
            );
        }
        "vhost-create" => {
            let domain = arg(args, 1)?;
            let root = arg(args, 2)?;
            let path = args.get(3).map(String::as_str).unwrap_or("/");
            let if_match = args.get(4).map(String::as_str);
            let response = client
                .create_vhost(
                    &VhostCreate {
                        domain: domain.to_owned(),
                        listen: None,
                        path: path.to_owned(),
                        root: Some(root.to_owned()),
                        upstream: None,
                    },
                    if_match,
                )
                .await?;
            println!(
                "{}",
                json!({"status": response.status, "etag": response.etag, "data": response.data})
            );
        }
        "vhost-get" => {
            let response = client.get_vhost(arg(args, 1)?).await?;
            println!(
                "{}",
                json!({"status": response.status, "etag": response.etag, "data": response.data})
            );
        }
        "vhost-patch" => {
            let domain = arg(args, 1)?;
            let path = arg(args, 2)?;
            let if_match = args.get(3).map(String::as_str);
            let response = client
                .patch_vhost(
                    domain,
                    &VhostPatch {
                        path: Some(path.to_owned()),
                        ..VhostPatch::default()
                    },
                    if_match,
                )
                .await?;
            println!(
                "{}",
                json!({"status": response.status, "etag": response.etag, "data": response.data})
            );
        }
        "vhost-delete" => {
            let domain = arg(args, 1)?;
            let if_match = args.get(2).map(String::as_str);
            let response = client.delete_vhost(domain, if_match).await?;
            println!(
                "{}",
                json!({"status": response.status, "etag": response.etag, "data": response.data})
            );
        }
        "apply" => {
            let file = arg(args, 1)?;
            let if_match = arg(args, 2)?;
            let config = std::fs::read_to_string(file)
                .map_err(|err| AdminError::Config(format!("cannot read config: {err}")))?;
            let response = client
                .apply_config(&ConfigApplyRequest::new(config), if_match)
                .await?;
            let job = client
                .wait_job(
                    &response.data.job_id,
                    Duration::from_secs(60),
                    Duration::from_millis(150),
                )
                .await?;
            println!(
                "{}",
                json!({"accepted": true, "status": response.status, "job_id": response.data.job_id, "job": job.view, "timed_out": job.timed_out})
            );
        }
        "rollback" => {
            let if_match = arg(args, 1)?;
            let response = client
                .rollback_config(&ConfigRollbackRequest::default(), if_match)
                .await?;
            let job = client
                .wait_job(
                    &response.data.job_id,
                    Duration::from_secs(60),
                    Duration::from_millis(150),
                )
                .await?;
            println!(
                "{}",
                json!({"accepted": true, "status": response.status, "job_id": response.data.job_id, "job": job.view, "timed_out": job.timed_out})
            );
        }
        "job-wait" => {
            let wait = client
                .wait_job(
                    arg(args, 1)?,
                    Duration::from_secs(60),
                    Duration::from_millis(150),
                )
                .await?;
            println!(
                "{}",
                json!({"job": wait.view, "timed_out": wait.timed_out, "terminal": wait.view.state.is_terminal()})
            );
        }
        "token-create" => {
            let name = arg(args, 1)?;
            let resources = args.get(2).cloned().unwrap_or_else(|| "*".to_owned());
            let mut request = exyonq_control_api_client::v2::TokenCreate::new(name);
            request.role = "admin".to_owned();
            request.scopes = vec!["read".to_owned(), "write".to_owned(), "admin".to_owned()];
            request.resources = resources.split(',').map(ToOwned::to_owned).collect();
            let response = client.create_token(&request).await?;
            // Explicit one-time secret channel of this probe.
            println!(
                "{}",
                json!({"status": response.status, "token": response.data.token, "secret": response.data.secret})
            );
        }
        "token-revoke" => {
            let response = client.revoke_token(arg(args, 1)?).await?;
            println!(
                "{}",
                json!({"status": response.status, "data": response.data})
            );
        }
        "stream-logs" => {
            let last = args
                .get(1)
                .filter(|value| value.as_str() != "-")
                .map(String::as_str);
            let max = args
                .get(2)
                .and_then(|value| value.parse::<usize>().ok())
                .unwrap_or(2);
            let mut stream = client.stream_logs(last).await?;
            for _ in 0..max {
                match stream.next_event().await? {
                    Some(event) => println!(
                        "{}",
                        json!({"event": event.event, "id": event.id, "data": event.data, "gap": event.is_gap()})
                    ),
                    None => break,
                }
            }
        }
        "stream-events" => {
            let last = args
                .get(1)
                .filter(|value| value.as_str() != "-")
                .and_then(|value| value.parse::<u64>().ok());
            let max = args
                .get(2)
                .and_then(|value| value.parse::<usize>().ok())
                .unwrap_or(2);
            let mut stream = client.stream_events(last).await?;
            for _ in 0..max {
                match stream.next_event().await? {
                    Some(event) => println!(
                        "{}",
                        json!({"event": event.event, "id": event.id, "data": event.data, "gap": event.is_gap()})
                    ),
                    None => break,
                }
            }
        }
        _ => return Err(AdminError::Config(format!("unknown probe operation: {op}"))),
    }
    Ok(())
}

fn arg(args: &[String], index: usize) -> Result<&str, AdminError> {
    args.get(index)
        .map(String::as_str)
        .ok_or_else(|| AdminError::Config(format!("missing argument {index}")))
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    let (probe, args) = match parse_args() {
        Ok(parsed) => parsed,
        Err(message) => {
            eprintln!("admin_probe: {message}");
            return ExitCode::from(2);
        }
    };
    match run(&probe, &args).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("admin_probe: {error}");
            let code = match error.status() {
                Some(401) => 4,
                Some(403) => 5,
                Some(404) => 6,
                Some(409) => 7,
                Some(412) => 8,
                _ if error.is_transport() => 9,
                Some(500..=599) => 11,
                _ => 1,
            };
            ExitCode::from(code)
        }
    }
}
