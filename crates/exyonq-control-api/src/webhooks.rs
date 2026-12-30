/*
 * Copyright 2026 Antonio Cantallops Alba
 * Licensed under the Apache License, Version 2.0.
 */
//! ADM-08: durable audit webhooks with HTTPS verification, explicit SSRF
//! policy and at-least-once delivery. Secrets are stored 0600 and never listed.

use crate::error::CtrlError;
use crate::service::ControlService;
use base64::Engine;
use bytes::Bytes;
use hmac::{Hmac, KeyInit, Mac};
use http_body_util::{BodyExt, Full};
use hyper::client::conn::http1;
use hyper::{Method, Request};
use hyper_util::rt::TokioIo;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

type HmacSha256 = Hmac<Sha256>;
const MAX_QUEUE: usize = 4096;
const MAX_QUEUE_BYTES: usize = 8 * 1024 * 1024;
const MAX_ATTEMPTS: u32 = 8;
const MAX_RETRY_AFTER_SECS: u64 = 3600;
/// Operator/test budget override; defaults to 4096 and is clamped to it.
const QUEUE_MAX_ENV: &str = "EXYONQ_WEBHOOK_QUEUE_MAX";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebhookRecord {
    pub id: String,
    pub name: String,
    pub url: String,
    pub secret: String,
    pub enabled: bool,
    pub created_unix: u64,
    #[serde(default)]
    pub allow_http: bool,
    #[serde(default)]
    pub allow_private: bool,
    #[serde(default)]
    pub ca_pem: Option<String>,
    #[serde(default)]
    pub last_seq: u64,
    #[serde(default)]
    pub dropped: u64,
    #[serde(default)]
    pub gap_next_seq: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct WebhookView {
    pub id: String,
    pub name: String,
    pub url: String,
    pub enabled: bool,
    pub created_unix: u64,
    pub allow_http: bool,
    pub allow_private: bool,
    pub last_seq: u64,
    pub dropped: u64,
    pub https: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct WebhookCreated {
    #[serde(flatten)]
    pub view: WebhookView,
    pub secret: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct WebhookCreate {
    pub name: String,
    pub url: String,
    #[serde(default)]
    pub allow_http: bool,
    #[serde(default)]
    pub allow_private: bool,
    #[serde(default)]
    pub ca_pem: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Delivery {
    pub delivery_id: String,
    pub webhook_id: String,
    pub seq: u64,
    pub body: String,
    pub attempts: u32,
    pub next_unix: u64,
    #[serde(default)]
    pub last_error: Option<String>,
    #[serde(default)]
    pub failed: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct DeliveryView {
    pub delivery_id: String,
    pub webhook_id: String,
    pub seq: u64,
    pub attempts: u32,
    pub next_unix: u64,
    pub failed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

#[derive(Serialize, Deserialize, Default)]
struct Stored {
    #[serde(default)]
    webhooks: Vec<WebhookRecord>,
    #[serde(default)]
    deliveries: Vec<Delivery>,
}

pub struct WebhookStore {
    path: PathBuf,
    stored: Mutex<Stored>,
    max_queue: usize,
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn random_hex(bytes: usize) -> Result<String, CtrlError> {
    let mut buf = vec![0u8; bytes];
    getrandom::fill(&mut buf)
        .map_err(|_| CtrlError::State("webhook entropy unavailable".to_owned()))?;
    Ok(buf.iter().map(|b| format!("{b:02x}")).collect())
}

#[derive(Debug, Clone)]
struct WebhookUrl {
    scheme: String,
    host: String,
    port: u16,
    path: String,
    authority: String,
}

fn parse_url(raw: &str) -> Result<WebhookUrl, CtrlError> {
    if raw.len() > 2048 || raw.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(CtrlError::BadRequest("invalid webhook URL".to_owned()));
    }
    let (scheme, rest) = if let Some(rest) = raw.strip_prefix("https://") {
        ("https", rest)
    } else if let Some(rest) = raw.strip_prefix("http://") {
        ("http", rest)
    } else {
        return Err(CtrlError::BadRequest(
            "webhook URL must be http or https".to_owned(),
        ));
    };
    if rest.contains('#') || rest.contains('@') {
        return Err(CtrlError::BadRequest(
            "webhook URL must not contain userinfo or fragment".to_owned(),
        ));
    }
    let split = rest.find('/').unwrap_or(rest.len());
    let authority = &rest[..split];
    if authority.is_empty() {
        return Err(CtrlError::BadRequest("webhook URL has no host".to_owned()));
    }
    let path = if split == rest.len() {
        "/".to_owned()
    } else {
        rest[split..].to_owned()
    };
    if path.contains('?') {
        return Err(CtrlError::BadRequest(
            "webhook URL must not contain a query".to_owned(),
        ));
    }
    let (host, port) = if let Some((h, p)) = authority.rsplit_once(':') {
        if h.is_empty() || p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
            return Err(CtrlError::BadRequest(
                "invalid webhook host/port".to_owned(),
            ));
        }
        (
            h.to_ascii_lowercase(),
            p.parse::<u16>()
                .map_err(|_| CtrlError::BadRequest("invalid webhook port".to_owned()))?,
        )
    } else {
        (
            authority.to_ascii_lowercase(),
            if scheme == "https" { 443 } else { 80 },
        )
    };
    if host.is_empty() || host.contains('/') {
        return Err(CtrlError::BadRequest("invalid webhook host".to_owned()));
    }
    Ok(WebhookUrl {
        scheme: scheme.to_owned(),
        host,
        port,
        path,
        authority: authority.to_owned(),
    })
}

fn forbidden_ip(ip: IpAddr, allow_private: bool) -> Result<(), String> {
    let v4 = match ip {
        IpAddr::V4(v4) => v4,
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                v4
            } else {
                if v6.is_unspecified() || v6.is_loopback() || v6.is_multicast() {
                    return Err("forbidden destination".into());
                }
                let seg = v6.segments();
                let unique_local = (seg[0] & 0xfe00) == 0xfc00;
                let link_local = (seg[0] & 0xffc0) == 0xfe80;
                if (unique_local || link_local) && !allow_private {
                    return Err("private destination requires allow_private".into());
                }
                return Ok(());
            }
        }
    };
    // Cloud metadata endpoints are never allowed, even with allow_private.
    if v4 == Ipv4Addr::new(169, 254, 169, 254)
        || v4 == Ipv4Addr::new(169, 254, 170, 2)
        || v4 == Ipv4Addr::new(100, 100, 100, 200)
    {
        return Err("metadata destination is forbidden".into());
    }
    let private = v4.is_private()
        || v4.is_loopback()
        || v4.is_link_local()
        || v4.is_unspecified()
        || v4.is_multicast()
        || v4.is_broadcast();
    if private && !allow_private {
        return Err("private/loopback destination requires allow_private".into());
    }
    Ok(())
}

async fn resolve_validated(
    url: &WebhookUrl,
    allow_private: bool,
) -> Result<std::net::SocketAddr, String> {
    let mut addrs = tokio::net::lookup_host((url.host.as_str(), url.port))
        .await
        .map_err(|e| format!("resolve: {e}"))?
        .collect::<Vec<_>>();
    if addrs.is_empty() {
        return Err("resolve: no address".into());
    }
    // Validate every resolved address, then connect to the first allowed.
    for addr in &addrs {
        forbidden_ip(addr.ip(), allow_private)?;
    }
    Ok(addrs.remove(0))
}

fn roots(record: &WebhookRecord) -> Result<RootCertStore, String> {
    let mut store = RootCertStore::empty();
    if let Some(pem) = record.ca_pem.as_deref() {
        let mut found = 0usize;
        for cert in pem_certs(pem) {
            store
                .add(cert)
                .map_err(|e| format!("invalid ca_pem: {e}"))?;
            found += 1;
        }
        if found == 0 {
            return Err("ca_pem contains no certificate".into());
        }
    } else {
        let native = rustls_native_certs::load_native_certs();
        for cert in native.certs {
            // A malformed native root is skipped; an empty result fails closed
            // below instead of silently disabling verification.
            let _ = store.add(cert);
        }
        if store.is_empty() {
            return Err("no system trust roots available".into());
        }
    }
    Ok(store)
}

fn pem_certs(pem: &str) -> Vec<CertificateDer<'static>> {
    let mut out = Vec::new();
    let mut body = String::new();
    let mut inside = false;
    for line in pem.lines() {
        let line = line.trim();
        if line == "-----BEGIN CERTIFICATE-----" {
            inside = true;
            body.clear();
        } else if line == "-----END CERTIFICATE-----" {
            if inside {
                if let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(body.as_bytes())
                {
                    out.push(CertificateDer::from(bytes));
                }
            }
            inside = false;
        } else if inside {
            body.push_str(line);
        }
    }
    out
}

fn signature(secret: &str, body: &[u8]) -> Result<String, CtrlError> {
    let mut mac = HmacSha256::new_from_slice(secret.as_bytes())
        .map_err(|_| CtrlError::State("webhook secret invalid".to_owned()))?;
    mac.update(body);
    Ok(format!(
        "sha256={}",
        mac.finalize()
            .into_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    ))
}

async fn response_result(response: hyper::Response<hyper::body::Incoming>) -> Result<u16, String> {
    let status = response.status().as_u16();
    let retry_after = response
        .headers()
        .get("retry-after")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.trim().parse::<u64>().ok())
        .map(|v| v.min(MAX_RETRY_AFTER_SECS));
    // The body is not part of the webhook contract; consume it so the
    // connection can close. Status/Retry-After are authoritative and already
    // captured above; the whole exchange is bounded by the caller's timeout.
    let _ = response.into_body().collect().await;
    if (200..300).contains(&status) {
        return Ok(status);
    }
    if status == 408 || status == 429 {
        return Err(match retry_after {
            Some(secs) => format!("http status {status};retry_after={secs}"),
            None => format!("http status {status}"),
        });
    }
    Err(format!("http status {status}"))
}

#[allow(deprecated)] // Keep the process-default rustls client builder used before 0.23.49.
async fn deliver(record: &WebhookRecord, delivery_id: &str, body: &[u8]) -> Result<u16, String> {
    let url = parse_url(&record.url).map_err(|e| e.to_string())?;
    if url.scheme == "http" && !record.allow_http {
        return Err("http destination requires allow_http=true".into());
    }
    if url.scheme == "https" && record.allow_http && !record.url.starts_with("https://") {
        return Err("invalid scheme policy".into());
    }
    let addr = tokio::time::timeout(
        Duration::from_secs(3),
        resolve_validated(&url, record.allow_private),
    )
    .await
    .map_err(|_| "resolve timeout".to_owned())??;
    let tcp = tokio::time::timeout(Duration::from_secs(3), TcpStream::connect(addr))
        .await
        .map_err(|_| "connect timeout".to_owned())?
        .map_err(|e| format!("connect: {e}"))?;
    let sig = signature(&record.secret, body).map_err(|e| e.to_string())?;
    let request = Request::builder()
        .method(Method::POST)
        .uri(url.path.clone())
        .header(hyper::header::HOST, &url.authority)
        .header(hyper::header::CONTENT_TYPE, "application/json")
        .header("x-exyonq-signature", sig)
        .header(
            "x-exyonq-event",
            serde_json::from_slice::<serde_json::Value>(body)
                .ok()
                .and_then(|v| v.get("event").and_then(|e| e.as_str()).map(str::to_owned))
                .unwrap_or_else(|| "audit".to_owned()),
        )
        .header("x-exyonq-delivery", delivery_id)
        .body(Full::new(Bytes::copy_from_slice(body)))
        .map_err(|e| e.to_string())?;
    if url.scheme == "https" {
        let roots = roots(record)?;
        let mut config = ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        let connector = TlsConnector::from(Arc::new(config));
        let server_name = ServerName::try_from(url.host.clone())
            .map_err(|_| "TLS: invalid server name".to_owned())?;
        let tls = tokio::time::timeout(Duration::from_secs(5), connector.connect(server_name, tcp))
            .await
            .map_err(|_| "TLS handshake timeout".to_owned())?
            .map_err(|e| format!("TLS: {e}"))?;
        let (mut sender, conn) = http1::handshake(TokioIo::new(tls))
            .await
            .map_err(|e| format!("TLS handshake: {e}"))?;
        tokio::spawn(async move {
            // Connection task cleanup only; send_request/response_result report
            // the actual delivery errors.
            let _ = conn.await;
        });
        let response = tokio::time::timeout(Duration::from_secs(5), sender.send_request(request))
            .await
            .map_err(|_| "response timeout".to_owned())?
            .map_err(|e| format!("request: {e}"))?;
        tokio::time::timeout(Duration::from_secs(5), response_result(response))
            .await
            .map_err(|_| "response body timeout".to_owned())?
    } else {
        let (mut sender, conn) = http1::handshake(TokioIo::new(tcp))
            .await
            .map_err(|e| format!("handshake: {e}"))?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let response = tokio::time::timeout(Duration::from_secs(5), sender.send_request(request))
            .await
            .map_err(|_| "response timeout".to_owned())?
            .map_err(|e| format!("request: {e}"))?;
        tokio::time::timeout(Duration::from_secs(5), response_result(response))
            .await
            .map_err(|_| "response body timeout".to_owned())?
    }
}

// fsync/commit is deliberately visible here: a pending delivery and its cursor
// are only acknowledged after the write, fsync and rename complete.
impl WebhookStore {
    pub fn open(dir: &Path) -> Result<Self, CtrlError> {
        let path = dir.join("control-api-webhooks.json");
        let stored = match std::fs::read(&path) {
            Ok(bytes) => match serde_json::from_slice::<Stored>(&bytes) {
                Ok(stored) => stored,
                Err(_) => {
                    let records: Vec<WebhookRecord> =
                        serde_json::from_slice(&bytes).map_err(|err| {
                            CtrlError::State(format!("webhook store is invalid: {err}"))
                        })?;
                    Stored {
                        webhooks: records,
                        deliveries: Vec::new(),
                    }
                }
            },
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Stored::default(),
            Err(err) => {
                return Err(CtrlError::State(format!(
                    "webhook store read failed: {err}"
                )))
            }
        };
        let max_queue = std::env::var(QUEUE_MAX_ENV)
            .ok()
            .and_then(|v| v.parse::<usize>().ok())
            .filter(|v| (1..=MAX_QUEUE).contains(v))
            .unwrap_or(MAX_QUEUE);
        Ok(Self {
            path,
            stored: Mutex::new(stored),
            max_queue,
        })
    }

    fn persist(&self, stored: &Stored) -> Result<(), CtrlError> {
        let bytes = serde_json::to_vec(stored)
            .map_err(|err| CtrlError::State(format!("webhook store encode: {err}")))?;
        let tmp = self.path.with_extension("json.tmp");
        {
            use std::io::Write;
            let mut file = std::fs::OpenOptions::new()
                .create(true)
                .truncate(true)
                .write(true)
                .open(&tmp)
                .map_err(|err| CtrlError::State(format!("webhook store open: {err}")))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))
                    .map_err(|err| CtrlError::State(format!("webhook store chmod: {err}")))?;
            }
            file.write_all(&bytes)
                .map_err(|err| CtrlError::State(format!("webhook store write: {err}")))?;
            file.sync_all()
                .map_err(|err| CtrlError::State(format!("webhook store fsync: {err}")))?;
        }
        std::fs::rename(&tmp, &self.path)
            .map_err(|err| CtrlError::State(format!("webhook store commit: {err}")))?;
        // Persist the rename itself before acknowledging admission.
        let dir = self
            .path
            .parent()
            .ok_or_else(|| CtrlError::State("webhook store has no parent directory".to_owned()))?;
        let handle = std::fs::File::open(dir)
            .map_err(|err| CtrlError::State(format!("webhook store dir open: {err}")))?;
        handle
            .sync_all()
            .map_err(|err| CtrlError::State(format!("webhook store dir fsync: {err}")))?;
        Ok(())
    }

    pub fn list(&self) -> Vec<WebhookView> {
        self.stored
            .lock()
            .expect("webhook store")
            .webhooks
            .iter()
            .map(view)
            .collect()
    }

    pub fn create(
        &self,
        input: WebhookCreate,
        start_seq: u64,
    ) -> Result<WebhookCreated, CtrlError> {
        let name = input.name.trim();
        if name.is_empty() || name.len() > 128 {
            return Err(CtrlError::BadRequest(
                "webhook name must be 1..=128 characters".to_owned(),
            ));
        }
        let url = parse_url(input.url.trim())?;
        if url.scheme == "http" && !input.allow_http {
            return Err(CtrlError::BadRequest(
                "http webhook requires allow_http=true".to_owned(),
            ));
        }
        if url.scheme == "https" && input.allow_http {
            // Explicit flag is harmless for https, but reject confusion about
            // whether an insecure fallback exists.
            return Err(CtrlError::BadRequest(
                "allow_http is only valid for an http URL".to_owned(),
            ));
        }
        if let Some(ca) = input.ca_pem.as_deref() {
            if ca.len() > 256 * 1024 {
                return Err(CtrlError::BadRequest("ca_pem is too large".to_owned()));
            }
            if url.scheme != "https" || pem_certs(ca).is_empty() {
                return Err(CtrlError::BadRequest(
                    "ca_pem requires an https URL with valid certificates".to_owned(),
                ));
            }
        }
        let mut stored = self.stored.lock().expect("webhook store");
        if stored.webhooks.len() >= 32 {
            return Err(CtrlError::BadRequest("webhook limit is 32".to_owned()));
        }
        let id = format!("wh_{}", random_hex(8)?);
        let secret = random_hex(32)?;
        let record = WebhookRecord {
            id: id.clone(),
            name: name.to_owned(),
            url: input.url.trim().to_owned(),
            secret: secret.clone(),
            enabled: true,
            created_unix: now(),
            allow_http: input.allow_http,
            allow_private: input.allow_private,
            ca_pem: input.ca_pem,
            last_seq: start_seq,
            dropped: 0,
            gap_next_seq: 0,
        };
        stored.webhooks.push(record.clone());
        let out = WebhookCreated {
            view: view(&record),
            secret,
        };
        self.persist(&stored)?;
        Ok(out)
    }

    pub fn delete(&self, id: &str) -> Result<(), CtrlError> {
        let mut stored = self.stored.lock().expect("webhook store");
        let before = stored.webhooks.len();
        stored.webhooks.retain(|record| record.id != id);
        if stored.webhooks.len() == before {
            return Err(CtrlError::NotFound);
        }
        stored
            .deliveries
            .retain(|delivery| delivery.webhook_id != id);
        self.persist(&stored)
    }

    pub fn records(&self) -> Vec<WebhookRecord> {
        self.stored.lock().expect("webhook store").webhooks.clone()
    }

    pub fn deliveries_for(&self, id: &str) -> Vec<DeliveryView> {
        self.stored
            .lock()
            .expect("webhook store")
            .deliveries
            .iter()
            .filter(|d| d.webhook_id == id)
            .map(|d| DeliveryView {
                delivery_id: d.delivery_id.clone(),
                webhook_id: d.webhook_id.clone(),
                seq: d.seq,
                attempts: d.attempts,
                next_unix: d.next_unix,
                failed: d.failed,
                last_error: d.last_error.clone(),
            })
            .collect()
    }

    pub fn enqueue(
        &self,
        webhook_id: &str,
        seq: u64,
        body: String,
        now: u64,
    ) -> Result<bool, CtrlError> {
        let mut stored = self.stored.lock().expect("webhook store");
        let delivery_id = format!("{webhook_id}:{seq}");
        if stored
            .deliveries
            .iter()
            .any(|d| d.delivery_id == delivery_id)
        {
            return Ok(true);
        }
        let bytes: usize = stored
            .deliveries
            .iter()
            .map(|d| d.body.len())
            .sum::<usize>()
            + body.len();
        if stored.deliveries.len() >= self.max_queue || bytes > MAX_QUEUE_BYTES {
            return Ok(false);
        }
        stored.deliveries.push(Delivery {
            delivery_id,
            webhook_id: webhook_id.to_owned(),
            seq,
            body,
            attempts: 0,
            next_unix: now,
            last_error: None,
            failed: false,
        });
        self.persist(&stored)?;
        Ok(true)
    }

    pub fn note_gap(
        &self,
        webhook_id: &str,
        first_retained_seq: u64,
        after_seq: u64,
    ) -> Result<(), CtrlError> {
        let mut stored = self.stored.lock().expect("webhook store");
        if let Some(record) = stored.webhooks.iter_mut().find(|r| r.id == webhook_id) {
            let baseline = after_seq.saturating_add(1).max(record.gap_next_seq.max(1));
            let lost = first_retained_seq.saturating_sub(baseline);
            if lost > 0 {
                record.dropped = record.dropped.saturating_add(lost);
                record.gap_next_seq = first_retained_seq;
            }
        }
        self.persist(&stored)
    }

    pub fn advance(&self, webhook_id: &str, seq: u64) -> Result<(), CtrlError> {
        let mut stored = self.stored.lock().expect("webhook store");
        if let Some(record) = stored.webhooks.iter_mut().find(|r| r.id == webhook_id) {
            if seq > record.last_seq {
                record.last_seq = seq;
            }
        }
        self.persist(&stored)
    }

    pub fn due(&self, now: u64, limit: usize) -> Vec<(WebhookRecord, Delivery)> {
        let stored = self.stored.lock().expect("webhook store");
        let mut out = Vec::new();
        for delivery in stored
            .deliveries
            .iter()
            .filter(|d| !d.failed && d.next_unix <= now)
        {
            if let Some(record) = stored
                .webhooks
                .iter()
                .find(|r| r.id == delivery.webhook_id && r.enabled)
            {
                out.push((record.clone(), delivery.clone()));
                if out.len() >= limit {
                    break;
                }
            }
        }
        out
    }

    /// Requeue an exhausted/permanent failed delivery with its original bytes
    /// and delivery id. Returns false when the id does not exist.
    pub fn requeue(&self, delivery_id: &str) -> Result<bool, CtrlError> {
        let mut stored = self.stored.lock().expect("webhook store");
        let Some(delivery) = stored
            .deliveries
            .iter_mut()
            .find(|d| d.delivery_id == delivery_id)
        else {
            return Ok(false);
        };
        if !delivery.failed {
            return Ok(false);
        }
        delivery.failed = false;
        delivery.attempts = 0;
        delivery.next_unix = now();
        delivery.last_error = None;
        self.persist(&stored)?;
        Ok(true)
    }

    pub fn finish(
        &self,
        delivery_id: &str,
        success: bool,
        permanent: bool,
        error: Option<String>,
        retry_after: Option<u64>,
    ) -> Result<(), CtrlError> {
        let mut stored = self.stored.lock().expect("webhook store");
        if success {
            stored.deliveries.retain(|d| d.delivery_id != delivery_id);
        } else if let Some(delivery) = stored
            .deliveries
            .iter_mut()
            .find(|d| d.delivery_id == delivery_id)
        {
            delivery.attempts = delivery.attempts.saturating_add(1);
            delivery.last_error = error;
            if permanent || delivery.attempts >= MAX_ATTEMPTS {
                delivery.failed = true;
            } else {
                let backoff = 1u64
                    .checked_shl(delivery.attempts.min(8))
                    .unwrap_or(300)
                    .min(300);
                // `now()` is whole seconds; add one second for an explicit
                // Retry-After so truncation cannot shorten the peer's window.
                // The sum stays within MAX_RETRY_AFTER_SECS.
                let ceil = if retry_after.is_some() { 1 } else { 0 };
                let delay = retry_after
                    .unwrap_or(backoff)
                    .clamp(1, MAX_RETRY_AFTER_SECS.saturating_sub(ceil).max(1));
                delivery.next_unix = now().saturating_add(delay).saturating_add(ceil);
            }
        }
        self.persist(&stored)
    }
}

fn view(record: &WebhookRecord) -> WebhookView {
    WebhookView {
        id: record.id.clone(),
        name: record.name.clone(),
        url: record.url.clone(),
        enabled: record.enabled,
        created_unix: record.created_unix,
        allow_http: record.allow_http,
        allow_private: record.allow_private,
        last_seq: record.last_seq,
        dropped: record.dropped,
        https: record.url.starts_with("https://"),
    }
}

fn event_body(record: &WebhookRecord, value: &serde_json::Value) -> Option<String> {
    let seq = value.get("seq")?.as_u64()?;
    let payload = serde_json::json!({
        "delivery_id": format!("{}:{seq}", record.id),
        "event_id": seq,
        "seq": seq,
        "ts_unix": value.get("ts_unix"),
        "actor": value.get("actor"),
        "role": value.get("role"),
        "action": value.get("action"),
        "resource": value.get("resource"),
        "result": value.get("result"),
        "event": crate::events::event_type(value.get("action").and_then(|v| v.as_str()).unwrap_or("")),
    });
    serde_json::to_string(&payload).ok()
}

fn classify_error(error: &str) -> (bool, Option<u64>) {
    let retry_after = error
        .split("retry_after=")
        .nth(1)
        .and_then(|v| v.split(';').next())
        .and_then(|v| v.trim().parse::<u64>().ok())
        .map(|v| v.min(MAX_RETRY_AFTER_SECS));
    let status = error
        .strip_prefix("http status ")
        .and_then(|v| v.split(';').next())
        .and_then(|v| v.parse::<u16>().ok());
    let permanent = if let Some(status) = status {
        (300..500).contains(&status) && status != 408 && status != 429
    } else {
        error.starts_with("TLS:")
            || error.starts_with("invalid ca_pem")
            || error.contains("requires allow")
            || error.contains("metadata")
            || error.contains("no system trust")
            || error.contains("invalid webhook")
            || error.contains("invalid scheme")
    };
    (permanent, retry_after)
}

/// At-least-once dispatcher. Pending deliveries are persisted before an attempt,
/// recovered on restart, retried with exponential backoff and identified by a
/// stable `webhook_id:seq` delivery id for receiver deduplication.
pub async fn dispatch(store: Arc<WebhookStore>, service: ControlService) {
    loop {
        for record in store.records().into_iter().filter(|r| r.enabled) {
            let mut after = record.last_seq;
            while let Ok(events) = service.audit_read(100, after) {
                if events.is_empty() {
                    break;
                }
                if let Some(first) = events.first() {
                    if first.seq > after.saturating_add(1) {
                        let _ = store.note_gap(&record.id, first.seq, after);
                    }
                }
                let count = events.len();
                let mut progressed = true;
                for event in events {
                    let value = match serde_json::to_value(&event) {
                        Ok(v) => v,
                        Err(_) => {
                            progressed = false;
                            break;
                        }
                    };
                    let Some(body) = event_body(&record, &value) else {
                        progressed = false;
                        break;
                    };
                    if !store
                        .enqueue(&record.id, event.seq, body, now())
                        .unwrap_or(false)
                    {
                        progressed = false;
                        break;
                    }
                    if store.advance(&record.id, event.seq).is_err() {
                        progressed = false;
                        break;
                    }
                    after = event.seq;
                }
                if !progressed || count < 100 {
                    break;
                }
            }
        }
        let due = store.due(now(), 32);
        if !due.is_empty() {
            let mut tasks = tokio::task::JoinSet::new();
            for (record, delivery) in due {
                let store = Arc::clone(&store);
                tasks.spawn(async move {
                    let outcome =
                        deliver(&record, &delivery.delivery_id, delivery.body.as_bytes()).await;
                    match outcome {
                        Ok(_) => {
                            let _ = store.finish(&delivery.delivery_id, true, false, None, None);
                        }
                        Err(error) => {
                            let (permanent, retry_after) = classify_error(&error);
                            let _ = store.finish(
                                &delivery.delivery_id,
                                false,
                                permanent,
                                Some(error),
                                retry_after,
                            );
                        }
                    }
                });
            }
            while tasks.join_next().await.is_some() {}
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}
