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
use crate::auth;
use crate::error::CtrlError;
use crate::revision;
use crate::service::ControlService;
use crate::tokens::{Identity, Role, Scope};
use crate::types::{
    AcmeCertificateRequest, BackupRestoreRequest, CertificateImportRequest, ConfigApplyRequest,
    ConfigRollbackRequest, TokenCreate, VhostCreate, VhostPatch,
};
use bytes::{Bytes, BytesMut};
use http_body_util::{combinators::BoxBody, BodyExt, Full, StreamBody};
use hyper::body::{Body, Incoming};
use hyper::service::service_fn;
use hyper::{Method, Request, Response};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto::Builder as ServerBuilder;
use sha2::{Digest, Sha256};
use std::convert::Infallible;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpListener;
#[cfg(unix)]
use tokio::net::UnixListener;
use tokio::sync::{watch, Semaphore};
use tracing::{info, warn};

const MAX_BODY_BYTES: usize = 1024 * 1024;
/// FIX-06 (BUG-07): bounded control-API surface. Exhaustion is rejected with
/// `503` + `Retry-After`, never by queueing unbounded work.
const MAX_CONNECTIONS: usize = 64;
const HEADER_TIMEOUT: Duration = Duration::from_secs(10);
const SHUTDOWN_GRACE: Duration = Duration::from_secs(5);

type RespBody = BoxBody<Bytes, Infallible>;

fn full_body(bytes: Bytes) -> RespBody {
    Full::new(bytes).boxed()
}

#[derive(Clone)]
pub struct ControlHttp {
    service: ControlService,
    auth: ControlAuth,
    request_timeout: Duration,
}

#[derive(Clone)]
pub struct ControlAuth {
    pub full: Arc<[u8]>,
    pub read_only: Option<Arc<[u8]>>,
    pub write_only: Option<Arc<[u8]>>,
    pub token_file: Option<PathBuf>,
}

impl std::fmt::Debug for ControlAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ControlAuth")
            .field("full", &"<redacted>")
            .field("read_only", &self.read_only.as_ref().map(|_| "<redacted>"))
            .field(
                "write_only",
                &self.write_only.as_ref().map(|_| "<redacted>"),
            )
            .field("token_file", &self.token_file)
            .finish()
    }
}

#[derive(Debug, Clone)]
pub struct ControlApiBindConfig {
    pub unix_socket: Option<PathBuf>,
    pub tcp_addr: Option<SocketAddr>,
    pub auth: ControlAuth,
    /// FIX-06: concurrent connection ceiling. `None` uses `MAX_CONNECTIONS`.
    pub max_connections: Option<usize>,
    /// HTTP/2 limit for control-API connections; `None` keeps Hyper's default.
    pub http2_max_concurrent_streams: Option<u32>,
    /// HTTP/2 header list limit; `None` keeps Hyper's default.
    pub http2_max_header_list_size: Option<u32>,
    /// ADM-01: per-request deadline; None keeps the historical 10 s.
    pub request_timeout_ms: Option<u64>,
}

#[derive(Debug)]
pub struct ControlApiHandle {
    shutdown: watch::Sender<bool>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl ControlApiHandle {
    pub fn task_count(&self) -> usize {
        self.tasks.len()
    }

    /// FIX-06: stop accepting and wait up to `grace` for the listener tasks to
    /// drain their in-flight connections.
    pub async fn shutdown(mut self, grace: Duration) {
        let _ = self.shutdown.send(true);
        for task in self.tasks.drain(..) {
            if tokio::time::timeout(grace, task).await.is_err() {
                warn!("control api listener did not stop within the shutdown grace");
            }
        }
    }
}

pub async fn spawn_http(
    service: ControlService,
    config: ControlApiBindConfig,
) -> Result<ControlApiHandle, CtrlError> {
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let max_connections = config.max_connections.unwrap_or(MAX_CONNECTIONS).max(1);
    let h2_max_streams = config.http2_max_concurrent_streams;
    let h2_max_headers = config.http2_max_header_list_size;
    let request_timeout =
        Duration::from_millis(config.request_timeout_ms.unwrap_or(10_000).max(100));
    let mut tasks = Vec::new();
    if let Some(addr) = config.tcp_addr {
        validate_loopback(addr)?;
        let listener = TcpListener::bind(addr).await?;
        let http = ControlHttp::new(service.clone(), config.auth.clone(), request_timeout);
        let shutdown = shutdown_rx.clone();
        tasks.push(tokio::spawn(async move {
            if let Err(err) = serve_tcp(
                listener,
                addr,
                http,
                shutdown,
                max_connections,
                h2_max_streams,
                h2_max_headers,
            )
            .await
            {
                warn!(%err, %addr, "control api tcp listener stopped");
            }
        }));
    }
    #[cfg(unix)]
    if let Some(path) = config.unix_socket {
        if path.exists() {
            std::fs::remove_file(&path)?;
        }
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() && !parent.exists() {
                use std::os::unix::fs::PermissionsExt;
                std::fs::create_dir_all(parent)?;
                std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))?;
            }
        }
        let listener = UnixListener::bind(&path)?;
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
        let owner_uid = {
            use std::os::unix::fs::MetadataExt;
            std::fs::metadata(&path)?.uid()
        };
        let http = ControlHttp::new(service, config.auth, request_timeout);
        let shutdown = shutdown_rx;
        tasks.push(tokio::spawn(async move {
            if let Err(err) = serve_unix(
                listener,
                path.clone(),
                http,
                owner_uid,
                shutdown,
                max_connections,
                h2_max_streams,
                h2_max_headers,
            )
            .await
            {
                warn!(%err, path = %path.display(), "control api unix listener stopped");
            }
        }));
    }
    Ok(ControlApiHandle {
        shutdown: shutdown_tx,
        tasks,
    })
}

impl ControlHttp {
    pub fn new(service: ControlService, auth: ControlAuth, request_timeout: Duration) -> Self {
        Self {
            service,
            auth,
            request_timeout,
        }
    }

    fn request_deadline(&self) -> Duration {
        self.request_timeout
    }

    async fn route(&self, req: Request<Incoming>) -> Result<Response<RespBody>, CtrlError> {
        let method = req.method().clone();
        let original_path = req.uri().path().to_owned();
        if original_path == "/api/v1/live" || original_path == "/api/v2/live" {
            return match method {
                Method::GET | Method::HEAD => self.live(),
                _ => Err(CtrlError::MethodNotAllowed("GET, HEAD")),
            };
        }
        let identity = self.authenticate(req.headers())?;
        let path = normalize_v2(&original_path);
        let required = required_scope(&method, &path)?;
        if !identity.allows(required) {
            return Err(CtrlError::Forbidden);
        }
        if required == Scope::Admin
            && !identity.allows_global_grant()
            && !path.starts_with("/api/v1/upstreams")
            && !path.starts_with("/api/v2/events")
        {
            return Err(CtrlError::Forbidden);
        }
        match (method, path.as_str()) {
            (Method::GET | Method::HEAD, "/api/v1/capabilities") => {
                self.json(self.service.capabilities().clone())
            }
            (Method::GET | Method::HEAD, "/api/v1/version") => {
                let caps = self.service.capabilities();
                self.json(
                    serde_json::json!({"build": caps.build, "api_versions": caps.api_versions}),
                )
            }
            (Method::GET | Method::HEAD, "/api/v1/openapi.json") => {
                self.json(crate::openapi::document())
            }
            (Method::GET | Method::HEAD, "/api/v1/health") => self.health(),
            (Method::GET | Method::HEAD, "/api/v1/stats") => {
                if !identity.allows_global_grant() {
                    return Err(CtrlError::Forbidden);
                }
                self.json(self.service.stats()?)
            }
            (Method::GET | Method::HEAD, "/api/v1/config/revision") => {
                let state = self.service.current_revision()?;
                self.json_with_etag(
                    serde_json::json!({"revision": state.revision}),
                    state.etag(),
                )
            }
            (Method::GET | Method::HEAD, "/api/v1/config") => {
                self.json_with_body_etag(self.service.runtime_config_for(&identity)?)
            }
            (Method::GET | Method::HEAD, "/api/v1/tls/certificates") => {
                self.json(self.service.certificates(&identity)?)
            }
            (Method::POST, "/api/v1/tls/certificates") => {
                if !identity.allows(Scope::Admin) || !identity.allows_global_grant() {
                    return Err(CtrlError::Forbidden);
                }
                self.import_certificate(req, &identity).await
            }
            (Method::POST, "/api/v1/tls/acme/issue") => {
                if !identity.allows(Scope::Admin) || !identity.allows_global_grant() {
                    return Err(CtrlError::Forbidden);
                }
                self.acme_issue(req, &identity).await
            }
            (Method::POST, path)
                if path.starts_with("/api/v1/tls/certificates/") && path.ends_with("/renew") =>
            {
                if !identity.allows(Scope::Admin) || !identity.allows_global_grant() {
                    return Err(CtrlError::Forbidden);
                }
                self.cert_renew(path, &identity)
            }
            (Method::POST, path)
                if path.starts_with("/api/v1/tls/certificates/") && path.ends_with("/revoke") =>
            {
                if !identity.allows(Scope::Admin) || !identity.allows_global_grant() {
                    return Err(CtrlError::Forbidden);
                }
                self.cert_revoke(path, &identity)
            }
            (Method::GET | Method::HEAD, "/api/v1/metrics") => {
                if !identity.allows_global_grant() {
                    return Err(CtrlError::Forbidden);
                }
                let text = self.service.metrics_text()?;
                Response::builder()
                    .status(::http::StatusCode::OK)
                    .header(
                        ::http::header::CONTENT_TYPE,
                        "text/plain; version=0.0.4; charset=utf-8",
                    )
                    .header(::http::header::CACHE_CONTROL, "no-store")
                    .body(full_body(Bytes::from(text)))
                    .map_err(|err| CtrlError::BadRequest(err.to_string()))
            }
            (Method::GET | Method::HEAD, "/api/v1/upstreams") => {
                self.json(self.service.upstream_members(&identity, None)?)
            }
            (Method::GET | Method::HEAD, path) if path.starts_with("/api/v1/upstreams/") => {
                let name = upstream_name(path)?;
                self.json(self.service.upstream_members(&identity, Some(&name))?)
            }
            (Method::PATCH, path)
                if path.starts_with("/api/v1/upstreams/") && path.contains("/members/") =>
            {
                self.upstream_member_patch(req, identity, path).await
            }
            (Method::POST, "/api/v1/cache/purge") => self.cache_purge(req, identity).await,
            (Method::GET | Method::HEAD, "/api/v1/logs") => {
                let offset = query_usize(req.uri().query(), "offset", 0)?;
                let limit = query_usize(req.uri().query(), "limit", 100)?;
                let page = self.service.logs_page(&identity, offset, limit).await?;
                self.json(page)
            }
            (Method::GET | Method::HEAD, "/api/v2/webhooks") => self.json(self.service.webhooks()),
            (Method::POST, "/api/v2/webhooks") => self.webhook_create(req, identity).await,
            (Method::POST, path)
                if path.starts_with("/api/v2/webhooks/")
                    && path.contains("/deliveries/")
                    && path.ends_with("/retry") =>
            {
                if !identity.allows(Scope::Admin) || !identity.allows_global_grant() {
                    return Err(CtrlError::Forbidden);
                }
                let rest = path.trim_start_matches("/api/v2/webhooks/");
                let (id, tail) = rest
                    .split_once("/deliveries/")
                    .ok_or_else(|| CtrlError::BadRequest("invalid delivery path".to_owned()))?;
                let delivery_id = tail
                    .strip_suffix("/retry")
                    .ok_or_else(|| CtrlError::BadRequest("invalid delivery path".to_owned()))?;
                if id.is_empty()
                    || delivery_id.is_empty()
                    || id.contains('/')
                    || delivery_id.contains('/')
                {
                    return Err(CtrlError::BadRequest("invalid delivery path".to_owned()));
                }
                let view = self.service.retry_webhook_delivery(id, delivery_id)?;
                self.audit(
                    &identity,
                    "webhook.delivery.retry",
                    &format!("webhook:{id}"),
                    "success",
                    Some(serde_json::json!({"delivery_id": delivery_id})),
                );
                self.json(view)
            }
            (Method::GET | Method::HEAD, path)
                if path.starts_with("/api/v2/webhooks/") && path.ends_with("/deliveries") =>
            {
                if !identity.allows(Scope::Admin) || !identity.allows_global_grant() {
                    return Err(CtrlError::Forbidden);
                }
                let id = path
                    .trim_start_matches("/api/v2/webhooks/")
                    .trim_end_matches("/deliveries")
                    .trim_end_matches('/');
                if id.is_empty() || id.contains('/') {
                    return Err(CtrlError::BadRequest("invalid webhook id".to_owned()));
                }
                self.json(self.service.webhook_deliveries(id))
            }
            (Method::DELETE, path) if path.starts_with("/api/v2/webhooks/") => {
                if !identity.allows(Scope::Admin) || !identity.allows_global_grant() {
                    return Err(CtrlError::Forbidden);
                }
                let id = path
                    .trim_start_matches("/api/v2/webhooks/")
                    .trim_end_matches('/');
                if id.is_empty() || id.contains('/') {
                    return Err(CtrlError::BadRequest("invalid webhook id".to_owned()));
                }
                self.service.delete_webhook(id)?;
                self.audit(
                    &identity,
                    "webhook.delete",
                    &format!("webhook:{id}"),
                    "success",
                    None,
                );
                json_response(
                    ::http::StatusCode::OK,
                    &serde_json::json!({"id": id, "deleted": true}),
                )
            }
            (Method::GET, "/api/v2/events/stream") => {
                if !identity.allows(Scope::Admin) {
                    return Err(CtrlError::Forbidden);
                }
                self.event_stream(&req, identity)
            }
            (Method::GET, "/api/v1/logs/stream") => self.log_stream(&req, identity),
            (_, "/api/v1/logs/stream") => Err(CtrlError::MethodNotAllowed("GET")),
            (Method::GET | Method::HEAD, "/api/v1/backups") => {
                if !identity.allows(Scope::Admin) || !identity.allows_global_grant() {
                    return Err(CtrlError::Forbidden);
                }
                self.json(self.service.list_backups()?)
            }
            (Method::POST, "/api/v1/backups") => {
                if !identity.allows(Scope::Admin) || !identity.allows_global_grant() {
                    return Err(CtrlError::Forbidden);
                }
                let view = self.service.create_backup().await?;
                self.audit(
                    &identity,
                    "backup.create",
                    &format!("backup:{}", view.id),
                    "success",
                    Some(serde_json::json!({"revision": view.revision, "bytes": view.bytes})),
                );
                json_response(::http::StatusCode::CREATED, &view)
            }
            (Method::GET | Method::HEAD, path)
                if path.starts_with("/api/v1/backups/")
                    && !path.ends_with("/verify")
                    && !path.ends_with("/restore") =>
            {
                if !identity.allows(Scope::Admin) || !identity.allows_global_grant() {
                    return Err(CtrlError::Forbidden);
                }
                let id = backup_id(path, "")?;
                self.json(self.service.backup_detail(&id)?)
            }
            (Method::POST, path)
                if path.starts_with("/api/v1/backups/") && path.ends_with("/verify") =>
            {
                if !identity.allows(Scope::Admin) || !identity.allows_global_grant() {
                    return Err(CtrlError::Forbidden);
                }
                let id = backup_id(path, "/verify")?;
                let view = self.service.verify_backup(&id)?;
                self.audit(
                    &identity,
                    "backup.verify",
                    &format!("backup:{id}"),
                    "success",
                    None,
                );
                self.json(view)
            }
            (Method::POST, path)
                if path.starts_with("/api/v1/backups/") && path.ends_with("/restore") =>
            {
                if !identity.allows(Scope::Admin) || !identity.allows_global_grant() {
                    return Err(CtrlError::Forbidden);
                }
                self.restore_backup(req, &identity, path).await
            }
            (Method::DELETE, path) if path.starts_with("/api/v1/backups/") => {
                if !identity.allows(Scope::Admin) || !identity.allows_global_grant() {
                    return Err(CtrlError::Forbidden);
                }
                let id = backup_id(path, "")?;
                self.service.delete_backup(&id)?;
                self.audit(
                    &identity,
                    "backup.delete",
                    &format!("backup:{id}"),
                    "success",
                    None,
                );
                json_response(
                    ::http::StatusCode::OK,
                    &serde_json::json!({"id": id, "deleted": true}),
                )
            }
            (Method::GET | Method::HEAD, "/api/v1/config/vhosts") => {
                self.json(self.service.list_vhosts(&identity)?)
            }
            (Method::POST, "/api/v1/config/vhosts") => self.create(req, &identity).await,
            (Method::GET | Method::HEAD, path) if path.starts_with("/api/v1/config/vhosts/") => {
                let domain = domain_from_path(path)?;
                if !identity.allows_resource(&format!("vhost:{domain}")) {
                    return Err(CtrlError::NotFound);
                }
                self.json(self.service.get_vhost(&identity, &domain)?)
            }
            (Method::PATCH, path) if path.starts_with("/api/v1/config/vhosts/") => {
                let domain = domain_from_path(path)?;
                if !identity.allows_resource(&format!("vhost:{domain}")) {
                    return Err(CtrlError::NotFound);
                }
                self.patch(req, &identity, &domain).await
            }
            (Method::DELETE, path) if path.starts_with("/api/v1/config/vhosts/") => {
                let domain = domain_from_path(path)?;
                if !identity.allows_resource(&format!("vhost:{domain}")) {
                    return Err(CtrlError::NotFound);
                }
                self.delete(req, &identity, &domain).await
            }
            (Method::GET | Method::HEAD, "/api/v2/tokens") => {
                if !identity.allows(Scope::Admin) {
                    return Err(CtrlError::Forbidden);
                }
                self.json(self.service.token_list())
            }
            (Method::POST, "/api/v2/tokens") => {
                if !identity.allows(Scope::Admin) {
                    return Err(CtrlError::Forbidden);
                }
                self.token_create(req, &identity).await
            }
            (Method::DELETE, path) if path.starts_with("/api/v2/tokens/") => {
                if !identity.allows(Scope::Admin) {
                    return Err(CtrlError::Forbidden);
                }
                let id = token_id(path, false)?;
                let view = self.service.token_revoke(&id)?;
                self.audit(
                    &identity,
                    "token.revoke",
                    &format!("token:{id}"),
                    "success",
                    None,
                );
                self.json(view)
            }
            (Method::POST, path)
                if path.starts_with("/api/v2/tokens/") && path.ends_with("/rotate") =>
            {
                if !identity.allows(Scope::Admin) {
                    return Err(CtrlError::Forbidden);
                }
                let id = token_id(path, true)?;
                let secret = self.service.token_rotate(&id)?;
                self.audit(
                    &identity,
                    "token.rotate",
                    &format!("token:{id}"),
                    "success",
                    None,
                );
                self.json(secret)
            }
            (Method::GET | Method::HEAD, "/api/v2/audit/export") => {
                if !identity.allows(Scope::Admin) {
                    return Err(CtrlError::Forbidden);
                }
                self.ndjson(self.service.audit_read(1000, 0)?)
            }
            (Method::GET | Method::HEAD, "/api/v2/audit") => {
                if !identity.allows(Scope::Admin) {
                    return Err(CtrlError::Forbidden);
                }
                self.json(self.service.audit_read(200, 0)?)
            }
            (Method::POST, "/api/v1/config/apply") => self.apply_config(req, &identity).await,
            (Method::POST, "/api/v1/config/rollback") => self.rollback_config(req, &identity).await,
            (Method::GET | Method::HEAD, path) if path.starts_with("/api/v2/jobs/") => {
                if !identity.allows(Scope::Admin) {
                    return Err(CtrlError::Forbidden);
                }
                self.job_get(path)
            }
            (Method::POST, path)
                if path.starts_with("/api/v2/jobs/") && path.ends_with("/cancel") =>
            {
                if !identity.allows(Scope::Admin) {
                    return Err(CtrlError::Forbidden);
                }
                self.job_cancel(path, &identity)
            }
            (Method::POST, "/api/v1/config/validate") => self.validate_config(req).await,
            (Method::POST, "/api/v1/reload") => {
                let rev = self.service.reload().await?;
                self.audit(&identity, "config.reload", "config", "success", None);
                self.json(rev)
            }
            (Method::POST, "/api/v1/drain") => {
                let rev = self.service.drain()?;
                self.audit(&identity, "server.drain", "server", "success", None);
                self.json(rev)
            }
            (Method::POST, "/api/v1/shutdown") => {
                let rev = self.service.shutdown()?;
                self.audit(&identity, "server.shutdown", "server", "success", None);
                self.json(rev)
            }
            (
                _,
                "/api/v1/health"
                | "/api/v1/stats"
                | "/api/v1/config"
                | "/api/v1/config/revision"
                | "/api/v1/capabilities"
                | "/api/v1/version"
                | "/api/v1/openapi.json",
            ) => Err(CtrlError::MethodNotAllowed("GET, HEAD")),
            (_, "/api/v1/config/vhosts") => Err(CtrlError::MethodNotAllowed("GET, POST")),
            (
                _,
                "/api/v1/config/validate"
                | "/api/v1/config/apply"
                | "/api/v1/tls/certificates"
                | "/api/v1/config/rollback"
                | "/api/v1/reload"
                | "/api/v1/drain"
                | "/api/v1/shutdown",
            ) => Err(CtrlError::MethodNotAllowed("POST")),
            (_, path) if path.starts_with("/api/v1/config/vhosts/") => {
                Err(CtrlError::MethodNotAllowed("GET, PATCH, DELETE"))
            }
            (_, "/api/v2/tokens") => Err(CtrlError::MethodNotAllowed("GET, POST")),
            (_, path) if path.starts_with("/api/v2/tokens/") => {
                Err(CtrlError::MethodNotAllowed("DELETE, POST"))
            }
            (_, "/api/v2/audit") => Err(CtrlError::MethodNotAllowed("GET, HEAD")),
            _ => Err(CtrlError::RouteNotFound),
        }
    }

    fn authenticate(&self, headers: &::http::HeaderMap) -> Result<Identity, CtrlError> {
        let Some(raw) = headers.get(auth::SERVER_TOKEN_HEADER) else {
            return Err(CtrlError::Unauthorized);
        };
        let presented = raw.to_str().map_err(|_| CtrlError::Unauthorized)?;
        if let Some(identity) = self.legacy_identity(presented)? {
            return Ok(identity);
        }
        self.service
            .authenticate_token(presented)
            .ok_or(CtrlError::Unauthorized)
    }

    /// ADM-02 compatibility: the legacy flat token is an operator credential,
    /// never `admin`, so it cannot manage verifier identities or audit.
    fn legacy_identity(&self, presented: &str) -> Result<Option<Identity>, CtrlError> {
        let (full, read, write) = if let Some(path) = &self.auth.token_file {
            let current = auth::read_token_file(path)?;
            (
                Some(current),
                self.auth.read_only.clone(),
                self.auth.write_only.clone(),
            )
        } else {
            (
                Some(self.auth.full.to_vec()),
                self.auth.read_only.clone(),
                self.auth.write_only.clone(),
            )
        };
        if let Some(full) = full.as_deref() {
            if auth::constant_time_token_eq(presented.as_bytes(), full) {
                return Ok(Some(legacy_identity(
                    "legacy-full",
                    Role::Operator,
                    vec!["read", "write"],
                )));
            }
        }
        if let Some(read) = read.as_deref() {
            if auth::constant_time_token_eq(presented.as_bytes(), read) {
                return Ok(Some(legacy_identity(
                    "legacy-read",
                    Role::Viewer,
                    vec!["read"],
                )));
            }
        }
        if let Some(write) = write.as_deref() {
            if auth::constant_time_token_eq(presented.as_bytes(), write) {
                return Ok(Some(legacy_identity(
                    "legacy-write",
                    Role::Operator,
                    vec!["write"],
                )));
            }
        }
        Ok(None)
    }

    fn audit(
        &self,
        identity: &Identity,
        action: &str,
        resource: &str,
        result: &str,
        diff: Option<serde_json::Value>,
    ) {
        if let Err(err) = self
            .service
            .audit_append(identity, action, resource, result, diff)
        {
            warn!(%err, %action, "control api audit append failed");
        }
    }

    fn live(&self) -> Result<Response<RespBody>, CtrlError> {
        json_response(
            ::http::StatusCode::OK,
            &serde_json::json!({"status": "live"}),
        )
    }

    fn health(&self) -> Result<Response<RespBody>, CtrlError> {
        let health = self.service.health()?;
        let status = if health.status == "ok" {
            ::http::StatusCode::OK
        } else {
            ::http::StatusCode::SERVICE_UNAVAILABLE
        };
        json_response(status, &health)
    }

    async fn create(
        &self,
        req: Request<Incoming>,
        identity: &Identity,
    ) -> Result<Response<RespBody>, CtrlError> {
        let if_match = header_str(req.headers(), ::http::header::IF_MATCH);
        let bytes = tokio::time::timeout(self.request_deadline(), collect_limited(req.into_body()))
            .await
            .map_err(|_| CtrlError::RequestTimeout)??;
        let input: VhostCreate = serde_json::from_slice(&bytes)?;
        if !identity.allows_resource(&format!("vhost:{}", input.domain)) {
            return Err(CtrlError::Forbidden);
        }
        let vhost = self
            .service
            .create_vhost(input, if_match.as_deref())
            .await?;
        let etag = revision::RevisionState {
            revision: vhost.revision,
        }
        .etag();
        self.audit(
            identity,
            "vhost.create",
            &format!("vhost:{}", vhost.domain),
            "success",
            Some(serde_json::json!({"path": vhost.path, "root": vhost.root, "upstream": vhost.upstream})),
        );
        let mut response = self.json_with_etag(vhost.clone(), etag)?;
        *response.status_mut() = ::http::StatusCode::CREATED;
        response.headers_mut().insert(
            ::http::header::LOCATION,
            ::http::HeaderValue::from_str(&format!("/api/v1/config/vhosts/{}", vhost.domain))
                .map_err(|_| CtrlError::BadRequest("invalid vhost location".to_owned()))?,
        );
        Ok(response)
    }

    async fn delete(
        &self,
        req: Request<Incoming>,
        identity: &Identity,
        domain: &str,
    ) -> Result<Response<RespBody>, CtrlError> {
        if domain.is_empty() {
            return Err(CtrlError::BadRequest("missing vhost domain".to_owned()));
        }
        let if_match = header_str(req.headers(), ::http::header::IF_MATCH);
        let revision = self
            .service
            .delete_vhost(domain, if_match.as_deref())
            .await?;
        self.audit(
            identity,
            "vhost.delete",
            &format!("vhost:{domain}"),
            "success",
            None,
        );
        let etag = revision::RevisionState {
            revision: revision.revision,
        }
        .etag();
        self.json_with_etag(revision, etag)
    }

    async fn patch(
        &self,
        req: Request<Incoming>,
        identity: &Identity,
        domain: &str,
    ) -> Result<Response<RespBody>, CtrlError> {
        let if_match = header_str(req.headers(), ::http::header::IF_MATCH);
        let bytes = tokio::time::timeout(self.request_deadline(), collect_limited(req.into_body()))
            .await
            .map_err(|_| CtrlError::RequestTimeout)??;
        let input: VhostPatch = serde_json::from_slice(&bytes)?;
        let vhost = self
            .service
            .patch_vhost(domain, input, if_match.as_deref())
            .await?;
        self.audit(
            identity,
            "vhost.patch",
            &format!("vhost:{domain}"),
            "success",
            Some(serde_json::json!({"path": vhost.path, "root": vhost.root, "upstream": vhost.upstream})),
        );
        let etag = revision::RevisionState {
            revision: vhost.revision,
        }
        .etag();
        self.json_with_etag(vhost, etag)
    }

    async fn token_create(
        &self,
        req: Request<Incoming>,
        identity: &Identity,
    ) -> Result<Response<RespBody>, CtrlError> {
        let bytes = tokio::time::timeout(self.request_deadline(), collect_limited(req.into_body()))
            .await
            .map_err(|_| CtrlError::RequestTimeout)??;
        let input: TokenCreate = serde_json::from_slice(&bytes)?;
        let secret = self.service.token_create(input)?;
        self.audit(
            identity,
            "token.create",
            &format!("token:{}", secret.token.id),
            "success",
            Some(serde_json::json!({
                "name": secret.token.name,
                "role": secret.token.role,
                "scopes": secret.token.scopes,
                "resources": secret.token.resources,
                "expires_at": secret.token.expires_at,
            })),
        );
        let mut response = self.json(secret)?;
        *response.status_mut() = ::http::StatusCode::CREATED;
        Ok(response)
    }

    async fn validate_config(
        &self,
        req: Request<Incoming>,
    ) -> Result<Response<RespBody>, CtrlError> {
        let bytes = tokio::time::timeout(self.request_deadline(), collect_limited(req.into_body()))
            .await
            .map_err(|_| CtrlError::RequestTimeout)??;
        let input: crate::types::ConfigValidateRequest = serde_json::from_slice(&bytes)?;
        self.service.validate_config(&input.config)?;
        self.json(serde_json::json!({"valid": true}))
    }

    async fn acme_issue(
        &self,
        req: Request<Incoming>,
        identity: &Identity,
    ) -> Result<Response<RespBody>, CtrlError> {
        let bytes = tokio::time::timeout(self.request_deadline(), collect_limited(req.into_body()))
            .await
            .map_err(|_| CtrlError::RequestTimeout)??;
        let input: AcmeCertificateRequest = serde_json::from_slice(&bytes)?;
        let accepted = self
            .service
            .start_acme_issue(identity, input.server, input.force)?;
        self.audit(
            identity,
            "tls.acme.issue.requested",
            &format!("cert:server:{}", input.server),
            "accepted",
            Some(serde_json::json!({"job_id": accepted.job_id})),
        );
        json_response(::http::StatusCode::ACCEPTED, &accepted)
    }

    fn cert_renew(&self, path: &str, identity: &Identity) -> Result<Response<RespBody>, CtrlError> {
        let id = certificate_action_id(path, "/renew")?;
        let server = self.service.certificate_server(&id)?;
        let _ = server;
        let accepted = self.service.start_acme_issue(identity, server, true)?;
        self.audit(
            identity,
            "tls.certificate.renew.requested",
            &format!("certificate:{id}"),
            "accepted",
            Some(serde_json::json!({"job_id": accepted.job_id})),
        );
        json_response(::http::StatusCode::ACCEPTED, &accepted)
    }

    fn cert_revoke(
        &self,
        path: &str,
        identity: &Identity,
    ) -> Result<Response<RespBody>, CtrlError> {
        let id = certificate_action_id(path, "/revoke")?;
        let accepted = self.service.start_acme_revoke(identity, &id)?;
        self.audit(
            identity,
            "tls.certificate.revoke.requested",
            &format!("certificate:{id}"),
            "accepted",
            Some(serde_json::json!({"job_id": accepted.job_id})),
        );
        json_response(::http::StatusCode::ACCEPTED, &accepted)
    }

    async fn upstream_member_patch(
        &self,
        req: Request<Incoming>,
        identity: Identity,
        path: &str,
    ) -> Result<Response<RespBody>, CtrlError> {
        let (upstream, endpoint) = upstream_member_path(path)?;
        if !identity.allows(Scope::Admin) {
            return Err(CtrlError::Forbidden);
        }
        let bytes = tokio::time::timeout(self.request_deadline(), collect_limited(req.into_body()))
            .await
            .map_err(|_| CtrlError::RequestTimeout)??;
        let patch: crate::types::UpstreamMemberPatch = serde_json::from_slice(&bytes)?;
        let view = self
            .service
            .upstream_set_member(&identity, &upstream, &endpoint, patch)?;
        self.audit(
            &identity,
            "upstream.member_set",
            &format!("upstream:{upstream}"),
            "success",
            Some(serde_json::json!({
                "endpoint_id": view.endpoint_id,
                "enabled": view.enabled,
                "weight": view.weight,
            })),
        );
        self.json(view)
    }

    async fn cache_purge(
        &self,
        req: Request<Incoming>,
        identity: Identity,
    ) -> Result<Response<RespBody>, CtrlError> {
        let bytes = tokio::time::timeout(self.request_deadline(), collect_limited(req.into_body()))
            .await
            .map_err(|_| CtrlError::RequestTimeout)??;
        let input: crate::types::CachePurgeRequest = serde_json::from_slice(&bytes)?;
        let view = self.service.purge_cache(&identity, input)?;
        self.audit(
            &identity,
            "cache.purge",
            "cache",
            "success",
            Some(serde_json::json!({
                "operation": view.operation,
                "site_id": view.site_id,
                "purged_entries": view.purged_entries,
                "not_found": view.not_found,
            })),
        );
        self.json(view)
    }

    async fn webhook_create(
        &self,
        req: Request<Incoming>,
        identity: Identity,
    ) -> Result<Response<RespBody>, CtrlError> {
        if !identity.allows(Scope::Admin) || !identity.allows_global_grant() {
            return Err(CtrlError::Forbidden);
        }
        let bytes = tokio::time::timeout(self.request_deadline(), collect_limited(req.into_body()))
            .await
            .map_err(|_| CtrlError::RequestTimeout)??;
        let input: crate::webhooks::WebhookCreate = serde_json::from_slice(&bytes)?;
        let created = self.service.create_webhook(input)?;
        self.audit(
            &identity,
            "webhook.create",
            &format!("webhook:{}", created.view.id),
            "success",
            Some(serde_json::json!({"url": created.view.url})),
        );
        json_response(::http::StatusCode::CREATED, &created)
    }

    fn event_stream(
        &self,
        req: &Request<Incoming>,
        identity: Identity,
    ) -> Result<Response<RespBody>, CtrlError> {
        let permit = crate::logs::try_sse_permit()?;
        let last = header_str(
            req.headers(),
            ::http::HeaderName::from_static("last-event-id"),
        )
        .and_then(|raw| raw.parse::<u64>().ok());
        let service = self.service.clone();
        let token_file = self.auth.token_file.clone();
        let legacy_fingerprint = if identity.legacy && token_file.is_some() {
            header_str(
                req.headers(),
                ::http::HeaderName::from_static("x-exyonq-server-token"),
            )
            .map(|raw| Sha256::digest(raw.as_bytes()).to_vec())
        } else {
            None
        };
        let revalidate = std::sync::Arc::new(move |identity: &crate::tokens::Identity| {
            if !identity.legacy {
                return service.identity_active(identity);
            }
            if let Some(path) = token_file.as_ref() {
                let Some(expected) = legacy_fingerprint.as_ref() else {
                    return false;
                };
                return crate::auth::read_token_file(path)
                    .map(|current| Sha256::digest(&current).as_slice() == expected.as_slice())
                    .unwrap_or(false);
            }
            true
        });
        let stream = crate::events::stream(
            self.service.audit_event_path(),
            identity,
            revalidate,
            last,
            permit,
        );
        let body = StreamBody::new(stream).boxed();
        Response::builder()
            .status(::http::StatusCode::OK)
            .header(::http::header::CONTENT_TYPE, "text/event-stream")
            .header(::http::header::CACHE_CONTROL, "no-store")
            .header("x-accel-buffering", "no")
            .body(body)
            .map_err(|err| CtrlError::BadRequest(err.to_string()))
    }

    fn log_stream(
        &self,
        req: &Request<Incoming>,
        identity: Identity,
    ) -> Result<Response<RespBody>, CtrlError> {
        let source = self.service.log_source()?;
        let permit = crate::logs::try_sse_permit()?;
        let last = header_str(
            req.headers(),
            ::http::HeaderName::from_static("last-event-id"),
        );
        let service = self.service.clone();
        let token_file = self.auth.token_file.clone();
        let legacy_fingerprint = if identity.legacy && token_file.is_some() {
            header_str(
                req.headers(),
                ::http::HeaderName::from_static("x-exyonq-server-token"),
            )
            .map(|raw| Sha256::digest(raw.as_bytes()).to_vec())
        } else {
            None
        };
        let revalidate = std::sync::Arc::new(move |identity: &crate::tokens::Identity| {
            if !identity.legacy {
                return service.identity_active(identity);
            }
            if let Some(path) = token_file.as_ref() {
                let Some(expected) = legacy_fingerprint.as_ref() else {
                    return false;
                };
                return crate::auth::read_token_file(path)
                    .map(|current| Sha256::digest(&current).as_slice() == expected.as_slice())
                    .unwrap_or(false);
            }
            // Legacy env/config credentials are immutable for the process life.
            true
        });
        let stream = crate::logs::stream(source, identity, revalidate, last, permit);
        let body = StreamBody::new(stream).boxed();
        Response::builder()
            .status(::http::StatusCode::OK)
            .header(::http::header::CONTENT_TYPE, "text/event-stream")
            .header(::http::header::CACHE_CONTROL, "no-store")
            .header("x-accel-buffering", "no")
            .body(body)
            .map_err(|err| CtrlError::BadRequest(err.to_string()))
    }

    async fn restore_backup(
        &self,
        req: Request<Incoming>,
        identity: &Identity,
        path: &str,
    ) -> Result<Response<RespBody>, CtrlError> {
        let if_match = header_str(req.headers(), ::http::header::IF_MATCH);
        let id = backup_id(path, "/restore")?;
        let bytes = tokio::time::timeout(self.request_deadline(), collect_limited(req.into_body()))
            .await
            .map_err(|_| CtrlError::RequestTimeout)??;
        let input: BackupRestoreRequest = if bytes.is_empty() {
            BackupRestoreRequest::default()
        } else {
            serde_json::from_slice(&bytes)?
        };
        let accepted =
            self.service
                .start_backup_restore_job(identity, &id, if_match.as_deref(), input)?;
        self.audit(
            identity,
            "backup.restore.requested",
            &format!("backup:{id}"),
            "accepted",
            Some(serde_json::json!({"job_id": accepted.job_id})),
        );
        json_response(::http::StatusCode::ACCEPTED, &accepted)
    }

    async fn import_certificate(
        &self,
        req: Request<Incoming>,
        identity: &Identity,
    ) -> Result<Response<RespBody>, CtrlError> {
        let if_match = header_str(req.headers(), ::http::header::IF_MATCH);
        let bytes = tokio::time::timeout(self.request_deadline(), collect_limited(req.into_body()))
            .await
            .map_err(|_| CtrlError::RequestTimeout)??;
        let input: CertificateImportRequest = serde_json::from_slice(&bytes)?;
        let operation = self
            .service
            .import_certificate(input, if_match.as_deref())
            .await?;
        self.audit(
            identity,
            "tls.certificate.import",
            &format!("certificate:{}", operation.id),
            "success",
            Some(serde_json::json!({"action": operation.action, "revision": operation.revision})),
        );
        self.service.scan_cert_expiring(identity);
        self.json(operation)
    }

    async fn apply_config(
        &self,
        req: Request<Incoming>,
        identity: &Identity,
    ) -> Result<Response<RespBody>, CtrlError> {
        if !identity.allows(Scope::Admin) {
            return Err(CtrlError::Forbidden);
        }
        let if_match = header_str(req.headers(), ::http::header::IF_MATCH);
        let bytes = tokio::time::timeout(self.request_deadline(), collect_limited(req.into_body()))
            .await
            .map_err(|_| CtrlError::RequestTimeout)??;
        let input: ConfigApplyRequest = serde_json::from_slice(&bytes)?;
        let accepted = self
            .service
            .start_apply_job(identity, input, if_match.as_deref())?;
        self.audit(
            identity,
            "config.apply.requested",
            "config",
            "accepted",
            Some(serde_json::json!({"job_id": accepted.job_id})),
        );
        json_response(::http::StatusCode::ACCEPTED, &accepted)
    }

    async fn rollback_config(
        &self,
        req: Request<Incoming>,
        identity: &Identity,
    ) -> Result<Response<RespBody>, CtrlError> {
        if !identity.allows(Scope::Admin) {
            return Err(CtrlError::Forbidden);
        }
        let if_match = header_str(req.headers(), ::http::header::IF_MATCH);
        let bytes = tokio::time::timeout(self.request_deadline(), collect_limited(req.into_body()))
            .await
            .map_err(|_| CtrlError::RequestTimeout)??;
        let input: ConfigRollbackRequest = serde_json::from_slice(&bytes)?;
        let accepted = self
            .service
            .start_rollback_job(identity, input, if_match.as_deref())?;
        self.audit(
            identity,
            "config.rollback.requested",
            "config",
            "accepted",
            Some(serde_json::json!({"job_id": accepted.job_id})),
        );
        json_response(::http::StatusCode::ACCEPTED, &accepted)
    }

    fn job_get(&self, path: &str) -> Result<Response<RespBody>, CtrlError> {
        let id = path
            .trim_start_matches("/api/v2/jobs/")
            .trim_end_matches('/');
        if id.is_empty() || id.contains('/') {
            return Err(CtrlError::BadRequest("invalid job id".to_owned()));
        }
        self.json(self.service.job_view(id)?)
    }

    fn job_cancel(&self, path: &str, identity: &Identity) -> Result<Response<RespBody>, CtrlError> {
        let id = path
            .trim_start_matches("/api/v2/jobs/")
            .trim_end_matches("/cancel")
            .trim_end_matches('/');
        if id.is_empty() || id.contains('/') {
            return Err(CtrlError::BadRequest("invalid job id".to_owned()));
        }
        let view = self.service.cancel_job(id)?;
        self.audit(
            identity,
            "job.cancel",
            &format!("job:{id}"),
            "success",
            Some(serde_json::json!({"state": view.state})),
        );
        self.json(view)
    }

    fn json<T: serde::Serialize>(&self, value: T) -> Result<Response<RespBody>, CtrlError> {
        json_response(::http::StatusCode::OK, &value)
    }

    fn ndjson<T: serde::Serialize>(&self, values: Vec<T>) -> Result<Response<RespBody>, CtrlError> {
        let mut body = String::new();
        for value in values {
            body.push_str(&serde_json::to_string(&value)?);
            body.push('\n');
        }
        Response::builder()
            .status(::http::StatusCode::OK)
            .header(::http::header::CONTENT_TYPE, "application/x-ndjson")
            .body(full_body(Bytes::from(body)))
            .map_err(|err| CtrlError::BadRequest(err.to_string()))
    }

    /// Strong ETag for a permission-filtered representation: SHA-256 of the
    /// exact response bytes, so two tokens with different `/config` bodies can
    /// never share a validator. Conditional writes use `/config/revision`.
    fn json_with_body_etag<T: serde::Serialize>(
        &self,
        value: T,
    ) -> Result<Response<RespBody>, CtrlError> {
        let bytes = serde_json::to_vec(&value)?;
        let digest = Sha256::digest(&bytes);
        let etag = format!(
            "\"{}\"",
            digest
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
        );
        Response::builder()
            .status(::http::StatusCode::OK)
            .header(::http::header::CONTENT_TYPE, "application/json")
            .header(::http::header::ETAG, etag)
            .body(full_body(Bytes::from(bytes)))
            .map_err(|err| CtrlError::BadRequest(err.to_string()))
    }

    fn json_with_etag<T: serde::Serialize>(
        &self,
        value: T,
        etag: String,
    ) -> Result<Response<RespBody>, CtrlError> {
        let mut response = self.json(value)?;
        response.headers_mut().insert(
            ::http::header::ETAG,
            ::http::HeaderValue::from_str(&etag)
                .map_err(|_| CtrlError::BadRequest("invalid revision etag".to_owned()))?,
        );
        Ok(response)
    }
}

async fn serve_tcp(
    listener: TcpListener,
    addr: SocketAddr,
    http: ControlHttp,
    mut shutdown: watch::Receiver<bool>,
    max_connections: usize,
    h2_max_streams: Option<u32>,
    h2_max_headers: Option<u32>,
) -> Result<(), CtrlError> {
    info!(%addr, max_connections, "control api tcp listener started");
    let permits = Arc::new(Semaphore::new(max_connections));
    let active = Arc::new(AtomicUsize::new(0));
    loop {
        tokio::select! {
            _ = shutdown.changed() => break,
            accepted = listener.accept() => {
                let (stream, peer) = accepted?;
                let Ok(permit) = Arc::clone(&permits).try_acquire_owned() else {
                    reject_busy(stream).await;
                    continue;
                };
                let http = http.clone();
                let active = Arc::clone(&active);
                active.fetch_add(1, Ordering::Relaxed);
                tokio::spawn(async move {
                    let _permit = permit;
                    serve_connection(
                        TokioIo::new(stream),
                        http,
                        Some(peer),
                        h2_max_streams,
                        h2_max_headers,
                    )
                    .await;
                    active.fetch_sub(1, Ordering::Relaxed);
                });
            }
        }
    }
    drain_active(&active).await;
    info!(%addr, "control api tcp listener stopped");
    Ok(())
}

#[cfg(unix)]
#[allow(clippy::too_many_arguments)]
async fn serve_unix(
    listener: UnixListener,
    path: PathBuf,
    http: ControlHttp,
    owner_uid: u32,
    mut shutdown: watch::Receiver<bool>,
    max_connections: usize,
    h2_max_streams: Option<u32>,
    h2_max_headers: Option<u32>,
) -> Result<(), CtrlError> {
    info!(path = %path.display(), max_connections, "control api unix listener started");
    let permits = Arc::new(Semaphore::new(max_connections));
    let active = Arc::new(AtomicUsize::new(0));
    loop {
        tokio::select! {
            _ = shutdown.changed() => break,
            accepted = listener.accept() => {
                let (stream, _) = accepted?;
                #[cfg(target_os = "linux")]
                if stream.peer_cred().map(|cred| cred.uid()).ok() != Some(owner_uid) {
                    continue;
                }
                #[cfg(not(target_os = "linux"))]
                let _ = owner_uid;
                let Ok(permit) = Arc::clone(&permits).try_acquire_owned() else {
                    reject_busy(stream).await;
                    continue;
                };
                let http = http.clone();
                let active = Arc::clone(&active);
                active.fetch_add(1, Ordering::Relaxed);
                tokio::spawn(async move {
                    let _permit = permit;
                    serve_connection(
                        TokioIo::new(stream),
                        http,
                        None,
                        h2_max_streams,
                        h2_max_headers,
                    )
                    .await;
                    active.fetch_sub(1, Ordering::Relaxed);
                });
            }
        }
    }
    drain_active(&active).await;
    info!(path = %path.display(), "control api unix listener stopped");
    Ok(())
}

async fn serve_connection<I>(
    io: TokioIo<I>,
    http: ControlHttp,
    peer: Option<SocketAddr>,
    h2_max_streams: Option<u32>,
    h2_max_headers: Option<u32>,
) where
    I: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let service = service_fn(move |req| {
        let http = http.clone();
        async move { Ok::<_, Infallible>(http.response(req).await) }
    });
    let mut builder = ServerBuilder::new(TokioExecutor::new());
    builder.http1().timer(TokioTimer::new());
    builder.http1().header_read_timeout(Some(HEADER_TIMEOUT));
    if let Some(streams) = h2_max_streams {
        builder.http2().max_concurrent_streams(Some(streams));
    }
    if let Some(bytes) = h2_max_headers {
        builder.http2().max_header_list_size(bytes);
    }
    if let Err(err) = builder.serve_connection_with_upgrades(io, service).await {
        warn!(%err, peer = ?peer, "control api connection error");
    }
}

/// FIX-06 exhaustion response: bounded work, explicit backpressure.
async fn reject_busy<S>(mut stream: S)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    // Drain the request that was already queued before writing the rejection;
    // closing with unread data sends RST and can discard the 503 response.
    let mut discard = [0u8; 1024];
    let _ = tokio::time::timeout(
        Duration::from_millis(100),
        tokio::io::AsyncReadExt::read(&mut stream, &mut discard),
    )
    .await;
    const BODY: &[u8] = br#"{"code":"EXY-CTRL-0005","message":"control api busy"}"#;
    let head = format!(
        "HTTP/1.1 503 Service Unavailable\r\ncontent-type: application/json\r\nretry-after: 1\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
        BODY.len()
    );
    let _ = stream.write_all(head.as_bytes()).await;
    let _ = stream.write_all(BODY).await;
    let _ = stream.shutdown().await;
}

async fn drain_active(active: &AtomicUsize) {
    let deadline = tokio::time::Instant::now() + SHUTDOWN_GRACE;
    while active.load(Ordering::Relaxed) > 0 && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

impl ControlHttp {
    async fn response(&self, req: Request<Incoming>) -> Response<RespBody> {
        let is_head = req.method() == Method::HEAD;
        let response = match self.route(req).await {
            Ok(response) => response,
            Err(err) => error_response(err),
        };
        if is_head {
            strip_head_body(response)
        } else {
            response
        }
    }
}

/// HEAD keeps the GET metadata (including `Content-Length`) but sends no body.
fn strip_head_body(response: Response<RespBody>) -> Response<RespBody> {
    let (mut parts, body) = response.into_parts();
    if let Some(length) = body.size_hint().exact() {
        parts.headers.insert(
            ::http::header::CONTENT_LENGTH,
            ::http::HeaderValue::from_str(&length.to_string())
                .unwrap_or_else(|_| ::http::HeaderValue::from_static("0")),
        );
    }
    Response::from_parts(parts, full_body(Bytes::new()))
}

async fn collect_limited(mut body: Incoming) -> Result<Bytes, CtrlError> {
    if body
        .size_hint()
        .upper()
        .is_some_and(|upper| upper > MAX_BODY_BYTES as u64)
    {
        return Err(CtrlError::BodyTooLarge);
    }
    let mut bytes = BytesMut::new();
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(|err| CtrlError::BadRequest(err.to_string()))?;
        if let Ok(data) = frame.into_data() {
            if bytes.len() + data.len() > MAX_BODY_BYTES {
                return Err(CtrlError::BodyTooLarge);
            }
            bytes.extend_from_slice(&data);
        }
    }
    Ok(bytes.freeze())
}

fn header_str(headers: &::http::HeaderMap, name: ::http::header::HeaderName) -> Option<String> {
    headers
        .get(name)
        .and_then(|value| value.to_str().ok())
        .map(ToOwned::to_owned)
}

fn json_response<T: serde::Serialize>(
    status: ::http::StatusCode,
    value: &T,
) -> Result<Response<RespBody>, CtrlError> {
    let bytes = serde_json::to_vec(value)?;
    Response::builder()
        .status(status)
        .header(::http::header::CONTENT_TYPE, "application/json")
        .body(full_body(Bytes::from(bytes)))
        .map_err(|err| CtrlError::BadRequest(err.to_string()))
}

fn error_response(err: CtrlError) -> Response<RespBody> {
    let status = err.status();
    let mut response = json_response(status, &err.api_error()).unwrap_or_else(|_| {
        Response::builder()
            .status(::http::StatusCode::INTERNAL_SERVER_ERROR)
            .header(::http::header::CONTENT_TYPE, "application/json")
            .body(full_body(Bytes::from_static(
                br#"{"code":"EXY-CTRL-0005","message":"control api internal error"}"#,
            )))
            .expect("static error response is valid")
    });
    if let CtrlError::MethodNotAllowed(allow) = &err {
        if let Ok(value) = ::http::HeaderValue::from_str(allow) {
            response.headers_mut().insert(::http::header::ALLOW, value);
        }
    }
    if status == ::http::StatusCode::SERVICE_UNAVAILABLE {
        response.headers_mut().insert(
            ::http::header::RETRY_AFTER,
            ::http::HeaderValue::from_static("1"),
        );
    }
    response
}

fn validate_loopback(addr: SocketAddr) -> Result<(), CtrlError> {
    match addr.ip() {
        IpAddr::V4(ip) if ip.is_loopback() => Ok(()),
        IpAddr::V6(ip) if ip.is_loopback() => Ok(()),
        _ => Err(CtrlError::BadRequest(
            "control api tcp bind must be loopback".to_owned(),
        )),
    }
}

fn upstream_name(path: &str) -> Result<String, CtrlError> {
    let raw = path
        .trim_start_matches("/api/v1/upstreams/")
        .trim_end_matches('/');
    if raw.is_empty() || raw.contains('/') {
        return Err(CtrlError::BadRequest("invalid upstream name".to_owned()));
    }
    percent_decode(raw)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| CtrlError::BadRequest("invalid upstream name".to_owned()))
}

fn upstream_member_path(path: &str) -> Result<(String, String), CtrlError> {
    let rest = path
        .trim_start_matches("/api/v1/upstreams/")
        .trim_end_matches('/');
    let (upstream, tail) = rest
        .split_once("/members/")
        .ok_or_else(|| CtrlError::BadRequest("invalid upstream member path".to_owned()))?;
    let upstream = percent_decode(upstream)
        .filter(|value| !value.is_empty() && !value.contains('/'))
        .ok_or_else(|| CtrlError::BadRequest("invalid upstream name".to_owned()))?;
    let endpoint = percent_decode(tail)
        .filter(|value| !value.is_empty() && !value.contains('/') && value.len() <= 256)
        .ok_or_else(|| CtrlError::BadRequest("invalid upstream member id".to_owned()))?;
    Ok((upstream, endpoint))
}

fn query_usize(query: Option<&str>, name: &str, default: usize) -> Result<usize, CtrlError> {
    let Some(query) = query else {
        return Ok(default);
    };
    for pair in query.split('&') {
        let Some((key, value)) = pair.split_once('=') else {
            continue;
        };
        if key != name {
            continue;
        }
        if value.is_empty() {
            return Err(CtrlError::BadRequest(format!(
                "{name} must be a positive integer"
            )));
        }
        return value
            .parse::<usize>()
            .map_err(|_| CtrlError::BadRequest(format!("{name} must be a positive integer")));
    }
    Ok(default)
}

fn backup_id(path: &str, suffix: &str) -> Result<String, CtrlError> {
    let raw = path
        .trim_start_matches("/api/v1/backups/")
        .strip_suffix(suffix)
        .ok_or_else(|| CtrlError::BadRequest("invalid backup action".to_owned()))?
        .trim_end_matches('/');
    crate::backup::validate_id(raw)?;
    Ok(raw.to_owned())
}

fn certificate_action_id(path: &str, suffix: &str) -> Result<String, CtrlError> {
    let raw = path
        .trim_start_matches("/api/v1/tls/certificates/")
        .strip_suffix(suffix)
        .ok_or_else(|| CtrlError::BadRequest("invalid certificate action".to_owned()))?
        .trim_end_matches('/');
    if raw.is_empty() || raw.contains('/') {
        return Err(CtrlError::BadRequest("invalid certificate id".to_owned()));
    }
    percent_decode(raw).ok_or_else(|| CtrlError::BadRequest("invalid certificate id".to_owned()))
}

fn normalize_v2(path: &str) -> String {
    let Some(rest) = path.strip_prefix("/api/v2/") else {
        return path.to_owned();
    };
    if rest.starts_with("tokens")
        || rest.starts_with("audit")
        || rest.starts_with("jobs")
        || rest.starts_with("webhooks")
        || rest.starts_with("events")
    {
        return path.to_owned();
    }
    format!("/api/v1/{rest}")
}

fn required_scope(method: &Method, path: &str) -> Result<Scope, CtrlError> {
    if path.starts_with("/api/v2/tokens") || path.starts_with("/api/v2/audit") {
        return Ok(Scope::Admin);
    }
    if path == "/api/v1/reload"
        || path == "/api/v1/drain"
        || path == "/api/v1/shutdown"
        || path == "/api/v1/config/apply"
        || path == "/api/v1/config/rollback"
        || path.starts_with("/api/v2/jobs")
        || path.starts_with("/api/v1/backups")
        || path == "/api/v1/metrics"
        || path.starts_with("/api/v1/upstreams")
        || path.starts_with("/api/v2/webhooks")
    {
        return Ok(Scope::Admin);
    }
    match *method {
        Method::GET | Method::HEAD => Ok(Scope::Read),
        Method::POST | Method::PATCH | Method::DELETE | Method::PUT => Ok(Scope::Write),
        _ => Err(CtrlError::MethodNotAllowed(
            "GET, HEAD, POST, PATCH, DELETE",
        )),
    }
}

fn domain_from_path(path: &str) -> Result<String, CtrlError> {
    let raw = path
        .trim_start_matches("/api/v1/config/vhosts/")
        .trim_end_matches('/');
    if raw.is_empty() || raw.contains('/') {
        return Err(CtrlError::BadRequest("invalid vhost domain".to_owned()));
    }
    percent_decode(raw)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| CtrlError::BadRequest("invalid vhost domain".to_owned()))
}

fn token_id(path: &str, rotate: bool) -> Result<String, CtrlError> {
    let raw = path
        .trim_start_matches("/api/v2/tokens/")
        .trim_end_matches('/');
    let raw = if rotate {
        raw.strip_suffix("/rotate").unwrap_or(raw)
    } else {
        raw
    };
    if raw.is_empty() || raw.contains('/') {
        return Err(CtrlError::BadRequest("invalid token id".to_owned()));
    }
    percent_decode(raw).ok_or_else(|| CtrlError::BadRequest("invalid token id".to_owned()))
}

fn percent_decode(raw: &str) -> Option<String> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' {
            let hi = *bytes.get(index + 1)?;
            let lo = *bytes.get(index + 2)?;
            let hi = (hi as char).to_digit(16)? as u8;
            let lo = (lo as char).to_digit(16)? as u8;
            out.push((hi << 4) | lo);
            index += 3;
        } else {
            out.push(bytes[index]);
            index += 1;
        }
    }
    String::from_utf8(out).ok()
}

fn legacy_identity(id: &str, role: Role, scopes: Vec<&str>) -> Identity {
    Identity {
        id: id.to_owned(),
        name: id.to_owned(),
        role,
        scopes: scopes.into_iter().map(ToOwned::to_owned).collect(),
        resources: vec!["*".to_owned()],
        legacy: true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::Capabilities;
    use async_trait::async_trait;
    use exyonq_module_api::kernel_control::{
        KernelControlPort, KernelStatusSnapshot, OpsCommand, OpsCommandOutcome,
    };
    use std::path::Path;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    const TOKEN: &[u8] = b"exq_sk_v1_control_test";

    struct MockPort;

    fn outcome(command: OpsCommand) -> OpsCommandOutcome {
        OpsCommandOutcome::from_parts(
            true,
            command,
            KernelStatusSnapshot {
                generation: 1,
                fingerprint: "test".to_owned(),
                uptime_s: 0,
                active_connections: 0,
                draining: false,
                version: Some("test".to_owned()),
                reload_in_progress: false,
                tls_cert_not_after_epoch: None,
            },
            None,
            None,
        )
    }

    #[async_trait]
    impl KernelControlPort for MockPort {
        async fn request_reload(&self, _config_path: &Path) -> OpsCommandOutcome {
            outcome(OpsCommand::Reload)
        }

        fn request_drain(&self) -> OpsCommandOutcome {
            outcome(OpsCommand::Drain)
        }

        fn request_shutdown(&self) -> OpsCommandOutcome {
            outcome(OpsCommand::Shutdown)
        }

        fn read_status(&self, _include_version: bool) -> OpsCommandOutcome {
            outcome(OpsCommand::Status)
        }
    }

    async fn spawn(max_connections: usize) -> (SocketAddr, ControlApiHandle) {
        spawn_with(max_connections, None).await
    }

    async fn spawn_with(
        max_connections: usize,
        request_timeout_ms: Option<u64>,
    ) -> (SocketAddr, ControlApiHandle) {
        let probe = std::net::TcpListener::bind("127.0.0.1:0").expect("probe");
        let addr = probe.local_addr().expect("addr");
        drop(probe);
        use std::sync::atomic::{AtomicU64, Ordering};
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let root = std::env::temp_dir().join(format!(
            "exyonq-control-api-http-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).expect("http test root");
        let config = root.join("config.toml");
        std::fs::write(
            &config,
            "config_version = 1\n[[server]]\nlisten = \"127.0.0.1:0\"\nroutes = [\"site\"]\n\
             [[route]]\nname = \"site\"\nmatch = { path = \"/\" }\nroot = \"/srv/site\"\n",
        )
        .expect("http test config");
        let service = ControlService::start(
            Arc::new(MockPort),
            config,
            Some(root.join("state")),
            Capabilities::default(),
            None,
        )
        .expect("start control service");
        let handle = spawn_http(
            service,
            ControlApiBindConfig {
                unix_socket: None,
                tcp_addr: Some(addr),
                auth: ControlAuth {
                    full: Arc::from(TOKEN),
                    read_only: None,
                    write_only: None,
                    token_file: None,
                },
                max_connections: Some(max_connections),
                request_timeout_ms,
                http2_max_concurrent_streams: None,
                http2_max_header_list_size: None,
            },
        )
        .await
        .expect("spawn control api");
        (addr, handle)
    }

    async fn read_response_within(stream: &mut TcpStream, limit: Duration) -> Vec<u8> {
        let mut bytes = Vec::new();
        tokio::time::timeout(limit, stream.read_to_end(&mut bytes))
            .await
            .expect("response read timed out")
            .expect("response read failed");
        bytes
    }

    async fn call(
        addr: SocketAddr,
        method: &str,
        path: &str,
        token: Option<&str>,
    ) -> (String, String) {
        let mut stream = TcpStream::connect(addr).await.expect("connect");
        let auth = token
            .map(|token| format!("X-ExyonQ-Server-Token: {token}\r\n"))
            .unwrap_or_default();
        let request = format!(
            "{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n{auth}\r\n"
        );
        stream.write_all(request.as_bytes()).await.expect("write");
        let mut bytes = Vec::new();
        stream.read_to_end(&mut bytes).await.expect("read");
        let text = String::from_utf8_lossy(&bytes).to_string();
        let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
        (head.to_owned(), body.to_owned())
    }

    fn token() -> Option<&'static str> {
        Some(std::str::from_utf8(TOKEN).expect("utf8 token"))
    }

    #[tokio::test]
    async fn liveness_is_unauthenticated_and_head_has_no_body() {
        let (addr, handle) = spawn(8).await;
        let (head, body) = call(addr, "GET", "/api/v1/live", None).await;
        assert!(head.starts_with("HTTP/1.1 200"), "{head}");
        assert!(body.contains("live"), "{body}");

        let (head, body) = call(addr, "HEAD", "/api/v1/live", None).await;
        assert!(head.starts_with("HTTP/1.1 200"), "{head}");
        assert!(
            head.to_ascii_lowercase().contains("content-length:"),
            "{head}"
        );
        assert!(body.is_empty(), "HEAD body must be empty: {body:?}");
        handle.shutdown(Duration::from_secs(2)).await;
    }

    #[tokio::test]
    async fn unknown_route_is_404_and_wrong_method_is_405_with_allow() {
        let (addr, handle) = spawn(8).await;
        let (head, _) = call(addr, "GET", "/api/v1/nope", token()).await;
        assert!(head.starts_with("HTTP/1.1 404"), "{head}");

        let (head, _) = call(addr, "POST", "/api/v1/health", token()).await;
        assert!(head.starts_with("HTTP/1.1 405"), "{head}");
        assert!(
            head.to_ascii_lowercase().contains("allow: get, head"),
            "{head}"
        );

        let (head, _) = call(addr, "GET", "/api/v1/health", None).await;
        assert!(head.starts_with("HTTP/1.1 401"), "{head}");

        let (head, body) = call(addr, "HEAD", "/api/v1/health", token()).await;
        assert!(head.starts_with("HTTP/1.1 200"), "{head}");
        assert!(body.is_empty(), "{body:?}");
        handle.shutdown(Duration::from_secs(2)).await;
    }

    #[tokio::test]
    async fn connection_limit_rejects_with_retry_after() {
        let (addr, handle) = spawn(1).await;
        let idle = TcpStream::connect(addr).await.expect("idle connect");
        tokio::time::sleep(Duration::from_millis(100)).await;

        let mut stream = TcpStream::connect(addr).await.expect("second connect");
        let request = "GET /api/v1/live HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
        stream.write_all(request.as_bytes()).await.expect("write");
        let mut bytes = Vec::new();
        stream.read_to_end(&mut bytes).await.expect("read");
        let text = String::from_utf8_lossy(&bytes);
        assert!(text.starts_with("HTTP/1.1 503"), "{text}");
        assert!(
            text.to_ascii_lowercase().contains("retry-after: 1"),
            "{text}"
        );
        drop(idle);
        handle.shutdown(Duration::from_secs(2)).await;
    }

    #[tokio::test]
    async fn shutdown_stops_accepting() {
        let (addr, handle) = spawn(8).await;
        handle.shutdown(Duration::from_secs(2)).await;
        assert!(
            TcpStream::connect(addr).await.is_err(),
            "listener must be closed after shutdown"
        );
    }

    #[tokio::test]
    async fn header_timeout_closes_stalled_connection() {
        let (addr, handle) = spawn(8).await;
        let mut stream = TcpStream::connect(addr).await.expect("connect");
        stream
            .write_all(b"GET /api/v1/live HTTP/1.1\r\nHost: localhost\r\n")
            .await
            .expect("write partial headers");
        let started = std::time::Instant::now();
        let bytes =
            read_response_within(&mut stream, HEADER_TIMEOUT + Duration::from_secs(2)).await;
        let elapsed = started.elapsed();
        assert!(
            bytes.is_empty(),
            "header timeout must close without a response: {:?}",
            String::from_utf8_lossy(&bytes)
        );
        assert!(
            elapsed >= HEADER_TIMEOUT - Duration::from_secs(1),
            "connection closed before the header timeout: {elapsed:?}"
        );
        assert!(
            elapsed < HEADER_TIMEOUT + Duration::from_secs(2),
            "header timeout was not enforced: {elapsed:?}"
        );

        let (head, body) = call(addr, "GET", "/api/v1/live", None).await;
        assert!(head.starts_with("HTTP/1.1 200"), "{head}");
        assert!(body.contains("live"), "{body}");
        handle.shutdown(Duration::from_secs(2)).await;
    }

    #[tokio::test]
    async fn body_deadline_returns_408_for_stalled_upload() {
        let (addr, handle) = spawn_with(8, Some(100)).await;
        let token = std::str::from_utf8(TOKEN).expect("utf8 token");
        let mut stream = TcpStream::connect(addr).await.expect("connect");
        let request = format!(
            "POST /api/v1/config/vhosts HTTP/1.1\r\nHost: localhost\r\n\
             X-ExyonQ-Server-Token: {token}\r\nContent-Type: application/json\r\n\
             Content-Length: 4096\r\nConnection: close\r\n\r\n{{\"domain\":\"slow.example"
        );
        let started = std::time::Instant::now();
        stream
            .write_all(request.as_bytes())
            .await
            .expect("write stalled body");
        let bytes = read_response_within(&mut stream, Duration::from_secs(2)).await;
        let elapsed = started.elapsed();
        let text = String::from_utf8_lossy(&bytes);
        assert!(text.starts_with("HTTP/1.1 408"), "{text}");
        let (head, body) = text.split_once("\r\n\r\n").expect("response separation");
        assert!(
            head.to_ascii_lowercase()
                .contains("content-type: application/json"),
            "{head}"
        );
        assert!(body.contains("\"code\":\"EXY-CTRL-0007\""), "{body}");
        assert!(
            elapsed >= Duration::from_millis(80),
            "body deadline fired too early: {elapsed:?}"
        );
        assert!(
            elapsed < Duration::from_secs(2),
            "body deadline was not enforced: {elapsed:?}"
        );

        let (head, _) = call(addr, "GET", "/api/v1/live", None).await;
        assert!(head.starts_with("HTTP/1.1 200"), "{head}");
        handle.shutdown(Duration::from_secs(2)).await;
    }

    #[tokio::test]
    async fn body_over_cap_with_declared_length_returns_413() {
        let (addr, handle) = spawn(8).await;
        let token = std::str::from_utf8(TOKEN).expect("utf8 token");
        let mut stream = TcpStream::connect(addr).await.expect("connect");
        let request = format!(
            "POST /api/v1/config/vhosts HTTP/1.1\r\nHost: localhost\r\n\
             X-ExyonQ-Server-Token: {token}\r\nContent-Type: application/json\r\n\
             Content-Length: {}\r\nConnection: close\r\n\r\n",
            MAX_BODY_BYTES + 1
        );
        stream
            .write_all(request.as_bytes())
            .await
            .expect("write oversize headers");
        let bytes = read_response_within(&mut stream, Duration::from_secs(2)).await;
        let text = String::from_utf8_lossy(&bytes);
        assert!(text.starts_with("HTTP/1.1 413"), "{text}");
        let (_, body) = text.split_once("\r\n\r\n").expect("response separation");
        assert!(body.contains("\"code\":\"EXY-CTRL-0005\""), "{body}");
        assert!(
            body.contains("request body exceeds 1048576 bytes"),
            "{body}"
        );
        handle.shutdown(Duration::from_secs(2)).await;
    }

    #[tokio::test]
    async fn streamed_body_over_cap_returns_413() {
        let (addr, handle) = spawn(8).await;
        let token = std::str::from_utf8(TOKEN).expect("utf8 token");
        let mut stream = TcpStream::connect(addr).await.expect("connect");
        let head = format!(
            "POST /api/v1/config/vhosts HTTP/1.1\r\nHost: localhost\r\n\
             X-ExyonQ-Server-Token: {token}\r\nContent-Type: application/json\r\n\
             Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
        );
        stream
            .write_all(head.as_bytes())
            .await
            .expect("write chunked head");
        let chunk = vec![b' '; 16 * 1024];
        let mut remaining = MAX_BODY_BYTES + 1;
        while remaining > 0 {
            let len = remaining.min(chunk.len());
            let mut framed = Vec::with_capacity(len + 16);
            framed.extend_from_slice(format!("{len:x}\r\n").as_bytes());
            framed.extend_from_slice(&chunk[..len]);
            framed.extend_from_slice(b"\r\n");
            stream
                .write_all(&framed)
                .await
                .expect("write chunked frame");
            remaining -= len;
        }
        let bytes = read_response_within(&mut stream, Duration::from_secs(3)).await;
        let text = String::from_utf8_lossy(&bytes);
        assert!(text.starts_with("HTTP/1.1 413"), "{text}");
        let (_, body) = text.split_once("\r\n\r\n").expect("response separation");
        assert!(body.contains("\"code\":\"EXY-CTRL-0005\""), "{body}");
        assert!(
            body.contains("request body exceeds 1048576 bytes"),
            "{body}"
        );
        handle.shutdown(Duration::from_secs(2)).await;
    }

    #[tokio::test]
    async fn body_at_exact_cap_reaches_the_handler() {
        let (addr, handle) = spawn(8).await;
        let token = std::str::from_utf8(TOKEN).expect("utf8 token");
        let mut stream = TcpStream::connect(addr).await.expect("connect");
        let mut request = format!(
            "POST /api/v1/config/vhosts HTTP/1.1\r\nHost: localhost\r\n\
             X-ExyonQ-Server-Token: {token}\r\nContent-Type: application/json\r\n\
             Content-Length: {MAX_BODY_BYTES}\r\nConnection: close\r\n\r\n"
        )
        .into_bytes();
        request.resize(request.len() + MAX_BODY_BYTES, b' ');
        stream
            .write_all(&request)
            .await
            .expect("write max-size body");
        let bytes = read_response_within(&mut stream, Duration::from_secs(5)).await;
        let text = String::from_utf8_lossy(&bytes);
        assert!(
            text.starts_with("HTTP/1.1 400"),
            "body at the cap must reach JSON parsing (400), not be rejected as 413: {text}"
        );
        let (_, body) = text.split_once("\r\n\r\n").expect("response separation");
        assert!(body.contains("\"code\":\"EXY-CTRL-0002\""), "{body}");
        handle.shutdown(Duration::from_secs(2)).await;
    }
}
