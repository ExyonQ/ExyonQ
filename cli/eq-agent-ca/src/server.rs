/*
 * Copyright 2026 Antonio Cantallops Alba
 * Licensed under the Apache License, Version 2.0.
 */
//! Enrollment TLS listener (one-way TLS, enroll-only) and control mTLS
//! listener for the internal CA component. No EQpanel protocol or UI.

use crate::{
    authorize_control, cert_der, enroll, hex_lower, read_public_string, renew_leaf, CaError,
    EnrollRequest, RenewRequest, MAX_ENROLL_BODY_BYTES, MAX_RENEW_BODY_BYTES,
};
use bytes::{Bytes, BytesMut};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto::Builder as ServerBuilder;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::{RootCertStore, ServerConfig};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::convert::Infallible;
use std::io::Write;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio_rustls::TlsAcceptor;
use x509_parser::parse_x509_certificate;

type RespBody = Full<Bytes>;
/// Bounded connection cap across both listeners; excess connections wait
/// for a permit instead of spawning unbounded tasks.
const MAX_CONNECTIONS: usize = 64;
/// Bound TLS handshake time so idle TCP peers cannot hold slots forever.
const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// Bounded diagnostic hold for observing in-flight request semantics during
/// revocation tests. Authorization happens before this wait; a request that
/// passed authorization before revocation may complete, while requests
/// authorized after revocation are denied.
const MAX_CONTROL_HOLD_MS: u64 = 2000;
static NEXT_CONNECTION_ID: AtomicU64 = AtomicU64::new(1);

#[derive(Clone, Copy)]
enum ListenerKind {
    Enroll,
    Control,
}

#[derive(Clone)]
struct ClientIdentity {
    certificate_sha256: String,
    common_name: Option<String>,
    leaf_der: Vec<u8>,
}

/// Start the enrollment TLS listener and the mTLS control listener. Both
/// listeners must bind loopback addresses in this increment; no public
/// listener or EQpanel protocol endpoint is started.
#[allow(deprecated)] // Keep the pre-0.23.49 process-default ring provider.
pub async fn serve(
    state_dir: PathBuf,
    enroll_listen: SocketAddr,
    mtls_listen: SocketAddr,
) -> Result<(), CaError> {
    if !enroll_listen.ip().is_loopback() || !mtls_listen.ip().is_loopback() {
        return Err(CaError::bad_request(
            "invalid_request",
            "enroll-listen and mtls-listen must bind loopback addresses in this increment",
        ));
    }
    let _ = rustls::crypto::ring::default_provider().install_default();
    let meta = crate::show_state(&state_dir)?;
    let _ = meta;
    let (server_cert_path, server_key_path, agent_ca_path, _tls_ca_path, _ca_key_path) =
        crate::tls_material_paths(&state_dir);
    let server_certs = load_certs(&server_cert_path, "server TLS certificate")?;
    let server_key = load_private_key(&server_key_path, "server TLS key")?;
    let mut enroll_config = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(server_certs.clone(), server_key.clone_key())
        .map_err(|_| {
            CaError::internal("server TLS certificate and key do not match or are invalid")
        })?;
    enroll_config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let control_config = build_control_config(&server_certs, &server_key, &agent_ca_path)?;
    let enroll_listener = TcpListener::bind(enroll_listen).await.map_err(|error| {
        CaError::internal(format!("cannot bind enrollment listener: {}", error.kind()))
    })?;
    let mtls_listener = TcpListener::bind(mtls_listen).await.map_err(|error| {
        CaError::internal(format!("cannot bind control listener: {}", error.kind()))
    })?;
    log_event(json!({
        "event": "listening",
        "enroll_listen": enroll_listen.to_string(),
        "mtls_listen": mtls_listen.to_string(),
        "ca_certificate_sha256": meta.ca_certificate_sha256,
        "tls_ca_certificate_sha256": meta.tls_ca_certificate_sha256,
        "server_certificate_sha256": meta.server_certificate_sha256,
    }));
    let enroll_acceptor = TlsAcceptor::from(Arc::new(enroll_config));
    let control_acceptor = TlsAcceptor::from(Arc::new(control_config));
    let enroll_state = Arc::new(state_dir.clone());
    let control_state = Arc::new(state_dir);
    let permits = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    let enroll_loop = accept_loop(
        enroll_listener,
        enroll_acceptor,
        enroll_state,
        ListenerKind::Enroll,
        permits.clone(),
    );
    let control_loop = accept_loop(
        mtls_listener,
        control_acceptor,
        control_state,
        ListenerKind::Control,
        permits,
    );
    tokio::select! {
        result = enroll_loop => result,
        result = control_loop => result,
    }
}

fn load_certs(path: &Path, label: &str) -> Result<Vec<CertificateDer<'static>>, CaError> {
    let metadata = std::fs::symlink_metadata(path)
        .map_err(|error| CaError::internal(format!("cannot stat {label}: {}", error.kind())))?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(CaError::internal(format!(
            "{label} must be a regular non-symlink file"
        )));
    }
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(path)
        .map_err(|_| CaError::internal(format!("{label} is not valid PEM")))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| CaError::internal(format!("{label} contains an invalid certificate")))?;
    if certs.is_empty() {
        return Err(CaError::internal(format!(
            "{label} contains no certificates"
        )));
    }
    Ok(certs)
}

fn load_private_key(path: &Path, label: &str) -> Result<PrivateKeyDer<'static>, CaError> {
    let metadata = std::fs::symlink_metadata(path)
        .map_err(|error| CaError::internal(format!("cannot stat {label}: {}", error.kind())))?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(CaError::internal(format!(
            "{label} must be a regular non-symlink file"
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = metadata.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            return Err(CaError::internal(format!(
                "{label} permissions {mode:04o} are too open; require 0600"
            )));
        }
    }
    PrivateKeyDer::from_pem_file(path)
        .map_err(|_| CaError::internal(format!("{label} is not a valid PEM private key")))
}

#[allow(deprecated)] // Keep the pre-0.23.49 process-default ring builders.
fn build_control_config(
    server_certs: &[CertificateDer<'static>],
    server_key: &PrivateKeyDer<'static>,
    agent_ca_path: &Path,
) -> Result<ServerConfig, CaError> {
    let agent_ca_pem = read_public_string(agent_ca_path, "agent CA certificate", false)?;
    let _ = cert_der(&agent_ca_pem)?;
    let mut roots = RootCertStore::empty();
    for cert in load_certs(agent_ca_path, "agent CA certificate")? {
        roots
            .add(cert)
            .map_err(|_| CaError::internal("agent CA certificate is not a usable trust anchor"))?;
    }
    let verifier = rustls::server::WebPkiClientVerifier::builder(Arc::new(roots))
        .build()
        .map_err(|_| CaError::internal("cannot build client certificate verifier"))?;
    let mut config = ServerConfig::builder()
        .with_client_cert_verifier(verifier)
        .with_single_cert(server_certs.to_vec(), server_key.clone_key())
        .map_err(|_| {
            CaError::internal("server TLS certificate and key do not match or are invalid")
        })?;
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(config)
}

fn log_event(value: Value) {
    let line = value.to_string();
    let mut out = std::io::stdout().lock();
    let _ = writeln!(out, "{line}");
    let _ = out.flush();
}

fn json_response(status: StatusCode, body: &Value) -> Response<RespBody> {
    let bytes = serde_json::to_vec(body)
        .unwrap_or_else(|_| b"{\"ok\":false,\"code\":\"internal_error\"}".to_vec());
    let mut response = Response::new(Full::new(Bytes::from(bytes)));
    *response.status_mut() = status;
    response.headers_mut().insert(
        hyper::header::CONTENT_TYPE,
        hyper::header::HeaderValue::from_static("application/json"),
    );
    response.headers_mut().insert(
        hyper::header::CACHE_CONTROL,
        hyper::header::HeaderValue::from_static("no-store"),
    );
    response.headers_mut().insert(
        hyper::header::X_CONTENT_TYPE_OPTIONS,
        hyper::header::HeaderValue::from_static("nosniff"),
    );
    response
}

async fn accept_loop(
    listener: TcpListener,
    acceptor: TlsAcceptor,
    state_dir: Arc<PathBuf>,
    kind: ListenerKind,
    permits: Arc<Semaphore>,
) -> Result<(), CaError> {
    loop {
        let permit = permits
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| CaError::internal("listener connection limiter closed"))?;
        let (tcp, _peer) = listener.accept().await.map_err(|error| {
            CaError::internal(format!("listener accept failed: {}", error.kind()))
        })?;
        let acceptor = acceptor.clone();
        let state_dir = state_dir.clone();
        let connection_id = NEXT_CONNECTION_ID.fetch_add(1, Ordering::Relaxed);
        tokio::spawn(async move {
            let _permit = permit;
            let stream = match tokio::time::timeout(TLS_HANDSHAKE_TIMEOUT, acceptor.accept(tcp))
                .await
            {
                Ok(Ok(stream)) => stream,
                _ => {
                    log_event(json!({
                        "event": "tls_handshake_failed",
                        "listener": match kind { ListenerKind::Enroll => "enroll", ListenerKind::Control => "control" },
                    }));
                    return;
                }
            };
            let identity = match kind {
                ListenerKind::Enroll => None,
                ListenerKind::Control => client_identity(&stream),
            };
            let io = TokioIo::new(stream);
            let service = service_fn(move |request: Request<Incoming>| {
                let state_dir = state_dir.clone();
                let identity = identity.clone();
                async move {
                    let response =
                        handle_request(request, &state_dir, kind, identity, connection_id).await;
                    Ok::<_, Infallible>(response)
                }
            });
            let mut builder = ServerBuilder::new(TokioExecutor::new());
            builder.http1().timer(TokioTimer::new());
            builder
                .http1()
                .header_read_timeout(Some(Duration::from_secs(10)));
            builder.http2().timer(TokioTimer::new());
            builder.http2().max_concurrent_streams(Some(32));
            let _ = builder.serve_connection_with_upgrades(io, service).await;
        });
    }
}

fn client_identity(stream: &tokio_rustls::server::TlsStream<TcpStream>) -> Option<ClientIdentity> {
    let certs = stream.get_ref().1.peer_certificates()?;
    let leaf = certs.first()?;
    let der = leaf.as_ref();
    let certificate_sha256 = hex_lower(&Sha256::digest(der));
    let common_name = parse_x509_certificate(der).ok().and_then(|(_, cert)| {
        cert.subject()
            .iter_attributes()
            .find(|attr| attr.attr_type().to_id_string() == "2.5.4.3")
            .and_then(|attr| attr.as_str().ok())
            .map(|value| value.to_string())
    });
    Some(ClientIdentity {
        certificate_sha256,
        common_name,
        leaf_der: der.to_vec(),
    })
}

fn http_version_label(version: hyper::Version) -> &'static str {
    match version {
        hyper::Version::HTTP_09 => "HTTP/0.9",
        hyper::Version::HTTP_10 => "HTTP/1.0",
        hyper::Version::HTTP_11 => "HTTP/1.1",
        hyper::Version::HTTP_2 => "HTTP/2.0",
        hyper::Version::HTTP_3 => "HTTP/3.0",
        _ => "unknown",
    }
}

async fn handle_request(
    request: Request<Incoming>,
    state_dir: &Path,
    kind: ListenerKind,
    identity: Option<ClientIdentity>,
    connection_id: u64,
) -> Response<RespBody> {
    let method = request.method().clone();
    let path = request.uri().path().to_string();
    let query = request.uri().query().map(str::to_owned);
    let version = http_version_label(request.version());
    if matches!(kind, ListenerKind::Control) && path == "/v1/control/crl" {
        let (status, response, code) =
            handle_control_crl(state_dir, &method, identity.as_ref()).await;
        let mut event = json!({
            "event": "control_request",
            "listener": "control",
            "connection_id": connection_id,
            "http_version": version,
            "method": method.as_str(),
            "path": path,
            "status": status.as_u16(),
        });
        if let Some(code) = code {
            event["code"] = json!(code);
        }
        if let Some(identity) = identity {
            event["client_certificate_sha256"] = json!(identity.certificate_sha256);
            if let Some(cn) = identity.common_name {
                event["client_common_name"] = json!(cn);
            }
        }
        log_event(event);
        return response;
    }
    if matches!(kind, ListenerKind::Control) && path == "/v1/control/renew" {
        let (status, body, code, enrollment_id) =
            handle_control_renew(request, state_dir, identity.as_ref()).await;
        let mut response = json_response(status, &body);
        if status.as_u16() == 405 {
            response.headers_mut().insert(
                hyper::header::ALLOW,
                hyper::header::HeaderValue::from_static("POST"),
            );
        }
        let mut event = json!({
            "event": "control_request",
            "listener": "control",
            "connection_id": connection_id,
            "http_version": version,
            "method": method.as_str(),
            "path": path,
            "status": status.as_u16(),
        });
        if let Some(code) = code {
            event["code"] = json!(code);
        }
        if let Some(enrollment_id) = enrollment_id {
            event["enrollment_id"] = json!(enrollment_id);
        }
        if let Some(identity) = identity {
            event["client_certificate_sha256"] = json!(identity.certificate_sha256);
            if let Some(cn) = identity.common_name {
                event["client_common_name"] = json!(cn);
            }
        }
        log_event(event);
        return response;
    }
    let (status, body, code, enrollment_id): (StatusCode, Value, Option<String>, Option<String>) =
        match kind {
            ListenerKind::Enroll => handle_enroll(request, state_dir).await,
            ListenerKind::Control => {
                handle_control(
                    state_dir,
                    &method,
                    &path,
                    query.as_deref(),
                    identity.clone(),
                    connection_id,
                )
                .await
            }
        };
    let mut event = json!({
        "event": match kind { ListenerKind::Enroll => "enroll_request", ListenerKind::Control => "control_request" },
        "listener": match kind { ListenerKind::Enroll => "enroll", ListenerKind::Control => "control" },
        "connection_id": connection_id,
        "http_version": version,
        "method": method.as_str(),
        "path": path,
        "status": status.as_u16(),
    });
    if let Some(code) = code {
        event["code"] = json!(code);
    }
    if let Some(enrollment_id) = enrollment_id {
        event["enrollment_id"] = json!(enrollment_id);
    }
    if let Some(identity) = identity {
        event["client_certificate_sha256"] = json!(identity.certificate_sha256);
        if let Some(cn) = identity.common_name {
            event["client_common_name"] = json!(cn);
        }
    }
    log_event(event);
    let mut response = json_response(status, &body);
    if status.as_u16() == 405 {
        response.headers_mut().insert(
            hyper::header::ALLOW,
            hyper::header::HeaderValue::from_static(match kind {
                ListenerKind::Enroll => "POST",
                ListenerKind::Control => "GET",
            }),
        );
    }
    response
}

async fn handle_enroll(
    request: Request<Incoming>,
    state_dir: &Path,
) -> (StatusCode, Value, Option<String>, Option<String>) {
    let method = request.method().clone();
    let path = request.uri().path();
    if path != "/v1/agent/enroll" {
        return (
            StatusCode::NOT_FOUND,
            json!({"ok": false, "code": "not_found", "message": "unknown endpoint", "retryable": false}),
            Some("not_found".to_string()),
            None,
        );
    }
    if method != Method::POST {
        return (
            StatusCode::METHOD_NOT_ALLOWED,
            json!({"ok": false, "code": "method_not_allowed", "message": "only POST is allowed", "retryable": false}),
            Some("method_not_allowed".to_string()),
            None,
        );
    }
    let content_type = request
        .headers()
        .get(hyper::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .unwrap_or("");
    if !content_type
        .to_ascii_lowercase()
        .starts_with("application/json")
    {
        return (
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            json!({"ok": false, "code": "unsupported_media_type", "message": "Content-Type application/json is required", "retryable": false}),
            Some("unsupported_media_type".to_string()),
            None,
        );
    }
    let mut body = request.into_body();
    let mut bytes = BytesMut::new();
    loop {
        match body.frame().await {
            Some(Ok(frame)) => {
                if let Some(data) = frame.data_ref() {
                    if bytes.len().saturating_add(data.len()) > MAX_ENROLL_BODY_BYTES {
                        return (
                            StatusCode::PAYLOAD_TOO_LARGE,
                            json!({"ok": false, "code": "payload_too_large", "message": "enrollment request is too large", "retryable": false}),
                            Some("payload_too_large".to_string()),
                            None,
                        );
                    }
                    bytes.extend_from_slice(data);
                }
            }
            Some(Err(_)) => {
                return (
                    StatusCode::BAD_REQUEST,
                    json!({"ok": false, "code": "invalid_request", "message": "cannot read request body", "retryable": false}),
                    Some("invalid_request".to_string()),
                    None,
                );
            }
            None => break,
        }
    }
    let request: EnrollRequest = match serde_json::from_slice(&bytes) {
        Ok(request) => request,
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                json!({"ok": false, "code": "invalid_request", "message": "request body is not valid JSON enrollment data", "retryable": false}),
                Some("invalid_request".to_string()),
                None,
            );
        }
    };
    match enroll(state_dir, &request) {
        Ok(response) => {
            let enrollment_id = response.enrollment_id.clone();
            let value = serde_json::to_value(&response).unwrap_or_else(|_| {
                json!({"ok": false, "code": "internal_error", "message": "cannot encode response", "retryable": false})
            });
            (StatusCode::CREATED, value, None, Some(enrollment_id))
        }
        Err(error) => {
            let status =
                StatusCode::from_u16(error.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
            let code = error.code.clone();
            (
                status,
                json!({"ok": false, "code": error.code, "message": error.message, "retryable": false}),
                Some(code),
                None,
            )
        }
    }
}

fn parse_hold_ms(query: Option<&str>) -> Result<u64, CaError> {
    let Some(query) = query else {
        return Ok(0);
    };
    let mut hold_ms: Option<u64> = None;
    for part in query.split('&') {
        let Some((key, value)) = part.split_once('=') else {
            return Err(CaError::bad_request(
                "invalid_request",
                format!("unsupported control query; only hold_ms (1..{MAX_CONTROL_HOLD_MS}) is accepted"),
            ));
        };
        if key != "hold_ms"
            || hold_ms.is_some()
            || value.is_empty()
            || !value.bytes().all(|b| b.is_ascii_digit())
        {
            return Err(CaError::bad_request(
                "invalid_request",
                format!("unsupported control query; only hold_ms (1..{MAX_CONTROL_HOLD_MS}) is accepted"),
            ));
        }
        let parsed = value.parse::<u64>().map_err(|_| {
            CaError::bad_request(
                "invalid_request",
                format!("hold_ms must be between 1 and {MAX_CONTROL_HOLD_MS}"),
            )
        })?;
        if parsed == 0 || parsed > MAX_CONTROL_HOLD_MS {
            return Err(CaError::bad_request(
                "invalid_request",
                format!("hold_ms must be between 1 and {MAX_CONTROL_HOLD_MS}"),
            ));
        }
        hold_ms = Some(parsed);
    }
    Ok(hold_ms.unwrap_or(0))
}

async fn handle_control_crl(
    state_dir: &Path,
    method: &Method,
    identity: Option<&ClientIdentity>,
) -> (StatusCode, Response<RespBody>, Option<String>) {
    if method != Method::GET {
        let mut response = json_response(
            StatusCode::METHOD_NOT_ALLOWED,
            &json!({"ok": false, "code": "method_not_allowed", "message": "only GET is allowed", "retryable": false}),
        );
        response.headers_mut().insert(
            hyper::header::ALLOW,
            hyper::header::HeaderValue::from_static("GET"),
        );
        return (
            StatusCode::METHOD_NOT_ALLOWED,
            response,
            Some("method_not_allowed".to_string()),
        );
    }
    let Some(identity) = identity else {
        return (
            StatusCode::UNAUTHORIZED,
            json_response(
                StatusCode::UNAUTHORIZED,
                &json!({"ok": false, "code": "client_certificate_required", "message": "verified client certificate is required", "retryable": false}),
            ),
            Some("client_certificate_required".to_string()),
        );
    };
    match authorize_control(
        state_dir,
        &identity.leaf_der,
        identity.common_name.as_deref(),
    ) {
        Ok(authorization) => match crate::current_crl_der(state_dir) {
            Ok((der, meta)) => {
                let mut response = Response::new(Full::new(Bytes::from(der)));
                *response.status_mut() = StatusCode::OK;
                let headers = response.headers_mut();
                headers.insert(
                    hyper::header::CONTENT_TYPE,
                    hyper::header::HeaderValue::from_static("application/pkix-crl"),
                );
                headers.insert(
                    hyper::header::CACHE_CONTROL,
                    hyper::header::HeaderValue::from_static("no-store"),
                );
                headers.insert(
                    hyper::header::X_CONTENT_TYPE_OPTIONS,
                    hyper::header::HeaderValue::from_static("nosniff"),
                );
                if let Ok(value) =
                    hyper::header::HeaderValue::from_str(&meta.crl_number.to_string())
                {
                    headers.insert(
                        hyper::header::HeaderName::from_static("x-crl-number"),
                        value,
                    );
                }
                if let Ok(value) =
                    hyper::header::HeaderValue::from_str(&meta.next_update_unix.to_string())
                {
                    headers.insert(
                        hyper::header::HeaderName::from_static("x-crl-next-update-unix"),
                        value,
                    );
                }
                log_event(json!({
                    "event": "control_crl_served",
                    "listener": "control",
                    "enrollment_id": authorization.enrollment_id,
                    "crl_number": meta.crl_number,
                    "sha256_der": meta.sha256_der,
                }));
                (StatusCode::OK, response, None)
            }
            Err(error) => {
                let code = error.code.clone();
                log_event(json!({
                    "event": "control_crl_unavailable",
                    "listener": "control",
                    "code": code,
                }));
                (
                    StatusCode::SERVICE_UNAVAILABLE,
                    json_response(
                        StatusCode::SERVICE_UNAVAILABLE,
                        &json!({"ok": false, "code": code, "message": "CRL is unavailable; access denied", "retryable": false}),
                    ),
                    Some("crl_unavailable".to_string()),
                )
            }
        },
        Err(error) => {
            let (status, code, message) = if error.status >= 500 {
                (
                    StatusCode::SERVICE_UNAVAILABLE,
                    "authorization_state_unavailable".to_string(),
                    "authorization state is unavailable or corrupt; access denied".to_string(),
                )
            } else {
                (
                    StatusCode::from_u16(error.status).unwrap_or(StatusCode::FORBIDDEN),
                    error.code.clone(),
                    error.message.clone(),
                )
            };
            (
                status,
                json_response(
                    status,
                    &json!({"ok": false, "code": code, "message": message, "retryable": false}),
                ),
                Some(code),
            )
        }
    }
}

async fn handle_control_renew(
    request: Request<Incoming>,
    state_dir: &Path,
    identity: Option<&ClientIdentity>,
) -> (StatusCode, Value, Option<String>, Option<String>) {
    let method = request.method().clone();
    let Some(identity) = identity else {
        return (
            StatusCode::UNAUTHORIZED,
            json!({"ok": false, "code": "client_certificate_required", "message": "verified client certificate is required", "retryable": false}),
            Some("client_certificate_required".to_string()),
            None,
        );
    };
    if method != Method::POST {
        return (
            StatusCode::METHOD_NOT_ALLOWED,
            json!({"ok": false, "code": "method_not_allowed", "message": "only POST is allowed", "retryable": false}),
            Some("method_not_allowed".to_string()),
            None,
        );
    }
    let content_type = request
        .headers()
        .get(hyper::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .unwrap_or("");
    if !content_type
        .to_ascii_lowercase()
        .starts_with("application/json")
    {
        return (
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            json!({"ok": false, "code": "unsupported_media_type", "message": "Content-Type application/json is required", "retryable": false}),
            Some("unsupported_media_type".to_string()),
            None,
        );
    }
    let mut body = request.into_body();
    let mut bytes = BytesMut::new();
    loop {
        match body.frame().await {
            Some(Ok(frame)) => {
                if let Some(data) = frame.data_ref() {
                    if bytes.len().saturating_add(data.len()) > MAX_RENEW_BODY_BYTES {
                        return (
                            StatusCode::PAYLOAD_TOO_LARGE,
                            json!({"ok": false, "code": "payload_too_large", "message": "renewal request is too large", "retryable": false}),
                            Some("payload_too_large".to_string()),
                            None,
                        );
                    }
                    bytes.extend_from_slice(data);
                }
            }
            Some(Err(_)) => {
                return (
                    StatusCode::BAD_REQUEST,
                    json!({"ok": false, "code": "invalid_request", "message": "cannot read request body", "retryable": false}),
                    Some("invalid_request".to_string()),
                    None,
                );
            }
            None => break,
        }
    }
    let renewal: RenewRequest = match serde_json::from_slice(&bytes) {
        Ok(request) => request,
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                json!({"ok": false, "code": "invalid_request", "message": "request body is not valid JSON renewal data", "retryable": false}),
                Some("invalid_request".to_string()),
                None,
            );
        }
    };
    match renew_leaf(
        state_dir,
        &renewal,
        &identity.leaf_der,
        identity.common_name.as_deref(),
    ) {
        Ok(response) => {
            let enrollment_id = response.enrollment_id.clone();
            log_event(json!({
                "event": "control_renewed",
                "listener": "control",
                "enrollment_id": enrollment_id,
                "agent_id": response.agent_id,
                "previous_certificate_sha256": response.previous_certificate_sha256,
                "certificate_sha256": response.certificate_sha256,
                "serial_hex": response.serial_hex,
                "renewed_at_unix": response.renewed_at_unix,
            }));
            let value = serde_json::to_value(&response).unwrap_or_else(|_| {
                json!({"ok": false, "code": "internal_error", "message": "cannot encode response", "retryable": false})
            });
            (StatusCode::OK, value, None, Some(enrollment_id))
        }
        Err(error) => {
            let (status, code, message) = if error.status >= 500 {
                (
                    StatusCode::SERVICE_UNAVAILABLE,
                    "renewal_unavailable".to_string(),
                    "leaf renewal is unavailable; the existing identity remains unchanged"
                        .to_string(),
                )
            } else {
                (
                    StatusCode::from_u16(error.status).unwrap_or(StatusCode::FORBIDDEN),
                    error.code.clone(),
                    error.message.clone(),
                )
            };
            (
                status,
                json!({"ok": false, "code": code, "message": message, "retryable": false}),
                Some(code),
                None,
            )
        }
    }
}

async fn handle_control(
    state_dir: &Path,
    method: &Method,
    path: &str,
    query: Option<&str>,
    identity: Option<ClientIdentity>,
    connection_id: u64,
) -> (StatusCode, Value, Option<String>, Option<String>) {
    if path != "/v1/control/ping" {
        return (
            StatusCode::NOT_FOUND,
            json!({"ok": false, "code": "not_found", "message": "unknown endpoint", "retryable": false}),
            Some("not_found".to_string()),
            None,
        );
    }
    if method != Method::GET {
        return (
            StatusCode::METHOD_NOT_ALLOWED,
            json!({"ok": false, "code": "method_not_allowed", "message": "only GET is allowed", "retryable": false}),
            Some("method_not_allowed".to_string()),
            None,
        );
    }
    let hold_ms = match parse_hold_ms(query) {
        Ok(ms) => ms,
        Err(error) => {
            let code = error.code.clone();
            return (
                StatusCode::BAD_REQUEST,
                json!({"ok": false, "code": error.code, "message": error.message, "retryable": false}),
                Some(code),
                None,
            );
        }
    };
    let Some(identity) = identity else {
        return (
            StatusCode::UNAUTHORIZED,
            json!({"ok": false, "code": "client_certificate_required", "message": "verified client certificate is required", "retryable": false}),
            Some("client_certificate_required".to_string()),
            None,
        );
    };
    match authorize_control(
        state_dir,
        &identity.leaf_der,
        identity.common_name.as_deref(),
    ) {
        Ok(authorization) => {
            log_event(json!({
                "event": "control_authorized",
                "listener": "control",
                "connection_id": connection_id,
                "enrollment_id": authorization.enrollment_id,
                "context_id": authorization.context_id,
                "agent_id": authorization.agent_id,
                "client_certificate_sha256": identity.certificate_sha256,
                "client_common_name": identity.common_name,
                "hold_ms": hold_ms,
            }));
            if hold_ms > 0 {
                tokio::time::sleep(Duration::from_millis(hold_ms)).await;
            }
            (
                StatusCode::OK,
                json!({
                    "ok": true,
                    "service": "eq-agent-ca-control",
                    "authenticated": true,
                    "enrollment_id": authorization.enrollment_id,
                    "agent_id": authorization.agent_id,
                    "context_id": authorization.context_id,
                    "client_certificate_sha256": identity.certificate_sha256,
                    "client_common_name": identity.common_name,
                }),
                None,
                Some(authorization.enrollment_id),
            )
        }
        Err(error) => {
            let (status, code, message) = if error.status >= 500 {
                (
                    StatusCode::SERVICE_UNAVAILABLE,
                    "authorization_state_unavailable".to_string(),
                    "authorization state is unavailable or corrupt; access denied".to_string(),
                )
            } else {
                (
                    StatusCode::from_u16(error.status).unwrap_or(StatusCode::FORBIDDEN),
                    error.code.clone(),
                    error.message.clone(),
                )
            };
            (
                status,
                json!({"ok": false, "code": code, "message": message, "retryable": false}),
                Some(code),
                None,
            )
        }
    }
}
