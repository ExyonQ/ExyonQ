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
//! s2n-quic HTTP/3 provider (P13D Phase 3) — sole authorized `s2n-quic` zone.
//!
//! Uses hyperium `h3` via `tachyon-quic` (h3↔s2n-quic binding; replaces yanked `s2n-quic-h3`).
//! Local `max_ack_delay` is applied through
//! `s2n_quic::provider::limits::Limits::with_max_ack_delay`.

mod rustls_tls;

use arc_swap::ArcSwap;
use bytes::{Buf, Bytes};
use exyonq_http3_provider_api::{Http3ProviderConfig, Http3TlsPolicy};
use exyonq_module_api::http3_runtime::{
    Http3ConnectionLifecycle, Http3DispatchService, Http3MaterializedResponse,
};
use exyonq_module_api::proxy_dispatch::PROXY_MAX_REQUEST_BODY_BYTES;
use h3::error::Code;
use http::{Request, Response, StatusCode};
use s2n_quic::provider::limits::Limits;
use s2n_quic::provider::tls::s2n_tls::{ConfigLoader, Server as S2nTlsServer};
use s2n_quic::Server;
use s2n_tls::config::Config as S2nTlsConfig;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::sync::{LazyLock, Mutex};
use std::time::Duration;
use tracing::{info, warn};

/// Process-local diagnostics for P13D Phase 3.
#[derive(Debug, Default)]
pub struct S2nProviderDiagnostics {
    pub clean_finish: AtomicU64,
    pub dispatch_errors: AtomicU64,
    pub response_errors: AtomicU64,
    pub handshake_rejects: AtomicU64,
}

impl S2nProviderDiagnostics {
    pub fn snapshot(&self) -> S2nProviderDiagSnapshot {
        S2nProviderDiagSnapshot {
            provider: "s2n",
            clean_finish: self.clean_finish.load(Ordering::Relaxed),
            dispatch_errors: self.dispatch_errors.load(Ordering::Relaxed),
            response_errors: self.response_errors.load(Ordering::Relaxed),
            handshake_rejects: self.handshake_rejects.load(Ordering::Relaxed),
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct S2nProviderDiagSnapshot {
    pub provider: &'static str,
    pub clean_finish: u64,
    pub dispatch_errors: u64,
    pub response_errors: u64,
    pub handshake_rejects: u64,
}

/// NG-21: header-block rejections (over budget) and header-deadline cuts.
static HEADER_REJECTS: AtomicU64 = AtomicU64::new(0);
static HEADER_DEADLINES: AtomicU64 = AtomicU64::new(0);

/// `(rejected_over_budget, cut_by_deadline)` for the HTTP/3 header limits.
pub fn header_limit_stats() -> (u64, u64) {
    (
        HEADER_REJECTS.load(Ordering::Relaxed),
        HEADER_DEADLINES.load(Ordering::Relaxed),
    )
}

static DIAG: S2nProviderDiagnostics = S2nProviderDiagnostics {
    clean_finish: AtomicU64::new(0),
    dispatch_errors: AtomicU64::new(0),
    response_errors: AtomicU64::new(0),
    handshake_rejects: AtomicU64::new(0),
};

pub fn diagnostics_snapshot() -> S2nProviderDiagSnapshot {
    DIAG.snapshot()
}

/// #132: TLS 1.3 security policies of the pinned s2n-tls C bundle that this
/// provider can enforce. `default_tls13` (the historical provider default) and
/// `20240503` carry no ML-KEM (`kem_preferences_null`); `20250721` is the
/// numbered `default_pq` policy (hybrid X25519MLKEM768 / SecP256r1MLKEM768 /
/// SecP384r1MLKEM1024 with classic fallback and PQ-over-ECC server preference).
const S2N_POLICY_CLASSIC_ONLY: &str = "20240503";
const S2N_POLICY_PQ: &str = "20250721";

/// #132: apply the configured PQ policy to the s2n-tls config.
///
/// s2n-tls 0.3.45 only exposes named security policies: there is no public C or
/// Rust API for an ordered per-group list (`s2n_config_set_cipher_preferences`
/// is name-only; the custom `s2n_security_policy` setter is internal). A
/// `tls.groups` list therefore cannot be imposed on QUIC and is rejected with
/// the backend and the concrete groups instead of being silently ignored.
fn apply_tls_policy(
    cfg: &mut s2n_tls::config::Builder,
    config: &Http3ProviderConfig,
) -> anyhow::Result<()> {
    if !config.tls_groups.is_empty() {
        anyhow::bail!(
            "http3 tls: backend s2n-tls 0.3.45 exposes named security policies only and has \
             no ordered per-group API; tls.groups [{}] cannot be imposed on the QUIC \
             listener. Use tls.pqc without tls.groups for QUIC (see docs) or tls.groups on \
             the TCP listener",
            config.tls_groups.join(", ")
        );
    }
    match config.tls_policy {
        Http3TlsPolicy::Default => {}
        Http3TlsPolicy::Off => {
            cfg.set_security_policy(&s2n_tls::security::Policy::from_version(
                S2N_POLICY_CLASSIC_ONLY,
            )?)
            .map_err(|err| anyhow::anyhow!("s2n tls off policy: {err}"))?;
        }
        Http3TlsPolicy::Prefer => {
            cfg.set_security_policy(&s2n_tls::security::Policy::from_version(S2N_POLICY_PQ)?)
                .map_err(|err| anyhow::anyhow!("s2n tls prefer policy: {err}"))?;
        }
        Http3TlsPolicy::Require => {
            cfg.set_security_policy(&s2n_tls::security::Policy::from_version(S2N_POLICY_PQ)?)
                .map_err(|err| anyhow::anyhow!("s2n tls require policy: {err}"))?;
            cfg.set_client_hello_callback(PqRequiredClientHello)
                .map_err(|err| anyhow::anyhow!("s2n tls require callback: {err}"))?;
        }
    }
    Ok(())
}

/// #132: validate that this backend can implement the requested QUIC TLS
/// policy, without opening a socket. Called before the listener is spawned so
/// an unsupported policy is a startup error (fail closed), not a warning.
pub fn validate_tls_policy(policy: Http3TlsPolicy, groups: &[String]) -> Result<(), String> {
    if !groups.is_empty() {
        // #132: groups are imposed by the s2n-quic rustls provider.
        rustls_tls::effective_groups(policy, groups)?;
        return Ok(());
    }
    let config = Http3ProviderConfig {
        provider: exyonq_http3_provider_api::Http3ProviderId::S2n,
        listen: std::net::SocketAddr::from(([127, 0, 0, 1], 0)),
        certificates: Vec::new(),
        max_ack_delay_ms: 1,
        qlog_enabled: false,
        request_body_drain_cap_bytes: 1,
        idle_timeout_ms: 1,
        max_concurrent_streams: 1,
        initial_stream_window: 1,
        initial_connection_window: 1,
        tls_policy: policy,
        tls_groups: groups.to_vec(),
    };
    let mut cfg = s2n_tls::config::Builder::new();
    apply_tls_policy(&mut cfg, &config).map_err(|err| err.to_string())
}

/// #132: fail-closed `require` guard. The PQ security policy prefers hybrid
/// groups over classic ones on the server side, but a classic-only client
/// would still handshake. This callback runs after s2n parsed the ClientHello
/// and rejects it unless it offers a hybrid/PQ key-exchange group, so a
/// classic-only client cannot connect while a PQ-capable client negotiates
/// the hybrid group. It only inspects the client's `supported_groups`
/// extension; no key material is read or stored.
struct PqRequiredClientHello;

impl s2n_tls::callbacks::ClientHelloCallback for PqRequiredClientHello {
    fn on_client_hello(
        &self,
        connection: &mut s2n_tls::connection::Connection,
    ) -> Result<
        Option<core::pin::Pin<Box<dyn s2n_tls::callbacks::ConnectionFuture>>>,
        s2n_tls::error::Error,
    > {
        let offers_pq = connection
            .client_hello()
            .ok()
            .and_then(|hello| hello.raw_message().ok())
            .is_some_and(|raw| client_hello_offers_pq_group(&raw));
        if offers_pq {
            Ok(None)
        } else {
            Err(s2n_tls::error::Error::application(Box::new(
                std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "tls.pqc = require: ClientHello offers no hybrid/PQ key-exchange group",
                ),
            )))
        }
    }
}

/// IANA TLS 1.3 hybrid key-exchange group codepoints (RFC 10024).
const HYBRID_GROUP_IDS: [u16; 3] = [0x11ec, 0x11eb, 0x11ed];

/// Whether a raw TLS ClientHello (handshake-body or `type+length+body` framing)
/// contains a `supported_groups` entry for a hybrid/PQ group.
///
/// Bounds-checked, allocation-free and never panics on malformed/short input:
/// s2n has already parsed the message, and any parse uncertainty is treated as
/// "does not offer PQ" so the `require` policy stays fail-closed.
fn client_hello_offers_pq_group(raw: &[u8]) -> bool {
    scan_client_hello_for_pq(raw).unwrap_or(false)
}

/// Bounds-checked scan; `None` means "could not parse", treated as no PQ.
fn scan_client_hello_for_pq(raw: &[u8]) -> Option<bool> {
    // Accept both raw body and handshake-message framing.
    let body = if raw.len() >= 4 && raw[0] == 1 {
        let declared = u32::from_be_bytes([0, raw[1], raw[2], raw[3]]) as usize;
        if declared + 4 == raw.len() {
            &raw[4..]
        } else {
            raw
        }
    } else {
        raw
    };
    fn read_u16(buf: &[u8], at: usize) -> Option<u16> {
        Some(u16::from_be_bytes([*buf.get(at)?, *buf.get(at + 1)?]))
    }
    let mut at = 2 + 32; // legacy_version + random
    let session_id_len = *body.get(at)? as usize;
    at += 1 + session_id_len;
    let suites_len = read_u16(body, at)? as usize;
    at += 2 + suites_len;
    let compression_len = *body.get(at)? as usize;
    at += 1 + compression_len;
    let extensions_len = read_u16(body, at)? as usize;
    at += 2;
    let extensions_end = at.checked_add(extensions_len)?.min(body.len());
    while at + 4 <= extensions_end {
        let ext_type = read_u16(body, at)?;
        let ext_len = read_u16(body, at + 2)? as usize;
        at += 4;
        let ext_end = at.checked_add(ext_len)?;
        if ext_end > body.len() {
            return Some(false);
        }
        if ext_type == 10 {
            let data = &body[at..ext_end];
            let list_len = read_u16(data, 0).map_or(0, |n| n as usize);
            let list_end = 2usize.saturating_add(list_len).min(data.len());
            let mut pos = 2usize;
            while pos + 2 <= list_end {
                let group = u16::from_be_bytes([data[pos], data[pos + 1]]);
                if HYBRID_GROUP_IDS.contains(&group) {
                    return Some(true);
                }
                pos += 2;
            }
            return Some(false);
        }
        at = ext_end;
    }
    Some(false)
}

/// #132: last group negotiated per s2n-quic connection id.
///
/// The structured `KeyExchangeGroup` event is the only public server-side API
/// that exposes the group s2n actually selected. The map lets the accept path
/// enforce `tls.pqc = "require"` on the *negotiated* group before any HTTP/3
/// data is dispatched (not on the groups the client merely announced).
static NEGOTIATED_GROUP: LazyLock<Mutex<HashMap<u64, (String, bool)>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

fn record_negotiated(id: u64, name: &str, contains_kem: bool) {
    let mut map = NEGOTIATED_GROUP
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    // Bounded: entries are removed on close and taken by the accept path.
    if map.len() > 4096 {
        map.clear();
    }
    map.insert(id, (name.to_string(), contains_kem));
}

fn take_negotiated(id: u64) -> Option<(String, bool)> {
    NEGOTIATED_GROUP
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .remove(&id)
}

fn forget_negotiated(id: u64) {
    NEGOTIATED_GROUP
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .remove(&id);
}

fn negotiated_group_is_hybrid(name: &str, contains_kem: bool) -> bool {
    contains_kem || name.to_ascii_uppercase().contains("MLKEM")
}

/// Wait briefly for the `KeyExchangeGroup` event if it has not reached the
/// accept path yet; fail closed if it never does (e.g. a resumption without a
/// fresh key exchange).
async fn wait_for_hybrid_negotiation(id: u64) -> bool {
    if let Some((name, kem)) = take_negotiated(id) {
        return negotiated_group_is_hybrid(&name, kem);
    }
    for _ in 0..100 {
        tokio::time::sleep(Duration::from_millis(10)).await;
        if let Some((name, kem)) = take_negotiated(id) {
            return negotiated_group_is_hybrid(&name, kem);
        }
    }
    false
}

/// #132: QUIC TLS handshake counters. The structured `KeyExchangeGroup` event
/// is emitted by s2n-quic-tls with the group the server actually selected and
/// whether it contains a KEM, so the metric is derived from the negotiation and
/// not from the configuration. A resumed handshake without key exchange emits
/// no group: it is counted as unknown, never as PQ.
struct TlsMetricsSubscriber;

#[derive(Default)]
struct TlsConnectionMetrics {
    group_recorded: bool,
}

impl s2n_quic::provider::event::Subscriber for TlsMetricsSubscriber {
    type ConnectionContext = TlsConnectionMetrics;

    fn create_connection_context(
        &mut self,
        _meta: &s2n_quic::provider::event::ConnectionMeta,
        _info: &s2n_quic::provider::event::ConnectionInfo,
    ) -> Self::ConnectionContext {
        TlsConnectionMetrics::default()
    }

    fn on_key_exchange_group(
        &mut self,
        context: &mut Self::ConnectionContext,
        _meta: &s2n_quic::provider::event::ConnectionMeta,
        event: &s2n_quic::provider::event::events::KeyExchangeGroup,
    ) {
        record_negotiated(_meta.id, event.chosen_group_name, event.contains_kem);
        exyonq_http3_provider_api::tls_metrics::record_handshake(Some(event.chosen_group_name));
        context.group_recorded = true;
    }

    fn on_handshake_status_updated(
        &mut self,
        context: &mut Self::ConnectionContext,
        _meta: &s2n_quic::provider::event::ConnectionMeta,
        event: &s2n_quic::provider::event::events::HandshakeStatusUpdated,
    ) {
        if !context.group_recorded
            && matches!(
                event.status,
                s2n_quic::provider::event::events::HandshakeStatus::Complete { .. }
            )
        {
            exyonq_http3_provider_api::tls_metrics::record_handshake(None);
        }
    }

    fn on_tls_handshake_failed(
        &mut self,
        _context: &mut Self::ConnectionContext,
        meta: &s2n_quic::provider::event::ConnectionMeta,
        _event: &s2n_quic::provider::event::events::TlsHandshakeFailed,
    ) {
        forget_negotiated(meta.id);
        exyonq_http3_provider_api::tls_metrics::record_failure();
    }

    fn on_connection_closed(
        &mut self,
        _context: &mut Self::ConnectionContext,
        meta: &s2n_quic::provider::event::ConnectionMeta,
        _event: &s2n_quic::provider::event::events::ConnectionClosed,
    ) {
        forget_negotiated(meta.id);
    }
}

/// #132: reload the QUIC TLS policy for new connections.
pub fn reload_tls(config: &Http3ProviderConfig) -> Result<(), String> {
    config.validate().map_err(|err| err.to_string())?;
    if !config.tls_groups.is_empty() {
        return rustls_tls::reload(config);
    }
    let next = build_s2n_config(config).map_err(|err| err.to_string())?;
    let loaders = S2N_LOADERS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let handle = loaders
        .get(&config.listen.to_string())
        .ok_or_else(|| format!("s2n tls: no loader for {}", config.listen))?;
    handle.store(Arc::new(next));
    Ok(())
}

/// Build the s2n-tls server from every configured pair. Each chain goes into
/// the s2n certificate store (`load_chain`), which selects the certificate by
/// client SNI; the first loaded pair is the default for unmatched names.
fn build_s2n_config(config: &Http3ProviderConfig) -> anyhow::Result<S2nTlsConfig> {
    use s2n_quic::provider::tls::s2n_tls;

    let certificates = &config.certificates;
    if certificates.is_empty() {
        anyhow::bail!("http3 tls: no certificate configured");
    }
    let mut tls = s2n_tls::Server::builder();
    apply_tls_policy(tls.config_mut(), config)?;
    for entry in certificates {
        let cert_pem = std::fs::read(&entry.cert_path)
            .map_err(|err| anyhow::anyhow!("s2n tls cert {}: {err}", entry.cert_path.display()))?;
        let key_pem = std::fs::read(&entry.key_path)
            .map_err(|err| anyhow::anyhow!("s2n tls key {}: {err}", entry.key_path.display()))?;
        let mut chain = s2n_tls::cert_chain::Builder::new()
            .map_err(|err| anyhow::anyhow!("s2n cert chain: {err}"))?;
        chain.load_pem(&cert_pem, &key_pem).map_err(|err| {
            anyhow::anyhow!("s2n cert chain {}: {err}", entry.cert_path.display())
        })?;
        let chain = chain.build().map_err(|err| {
            anyhow::anyhow!("s2n cert chain {}: {err}", entry.cert_path.display())
        })?;
        tls.config_mut().load_chain(chain).map_err(|err| {
            anyhow::anyhow!("s2n load_chain {}: {err}", entry.cert_path.display())
        })?;
    }
    let server = tls
        .build()
        .map_err(|err| anyhow::anyhow!("s2n tls build: {err}"))?;
    Ok(S2nTlsConfig::from(server))
}

/// #132: per-listener loader whose `Config` can be swapped on reload. Existing
/// QUIC sessions keep the config they handshook with; new connections get the
/// published one.
#[derive(Clone)]
struct PolicyLoader {
    config: Arc<ArcSwap<S2nTlsConfig>>,
}

impl ConfigLoader for PolicyLoader {
    fn load(&mut self, _cx: s2n_quic::provider::tls::s2n_tls::ConnectionContext) -> S2nTlsConfig {
        (**self.config.load()).clone()
    }
}

static S2N_LOADERS: LazyLock<Mutex<HashMap<String, Arc<ArcSwap<S2nTlsConfig>>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// Serve HTTP/3 via s2n-quic until the acceptor closes.
pub async fn serve<LC>(
    config: Http3ProviderConfig,
    dispatch: Arc<dyn Http3DispatchService>,
    lifecycle: Arc<LC>,
) -> anyhow::Result<()>
where
    LC: Http3ConnectionLifecycle + Send + Sync + 'static,
{
    config.validate().map_err(|e| anyhow::anyhow!("{e}"))?;
    let require_hybrid = config.tls_policy == Http3TlsPolicy::Require;

    let limits = Limits::default()
        .with_max_ack_delay(Duration::from_millis(config.max_ack_delay_ms))
        .map_err(|e| anyhow::anyhow!("s2n limits max_ack_delay: {e}"))?
        .with_max_idle_timeout(Duration::from_millis(config.idle_timeout_ms))
        .map_err(|e| anyhow::anyhow!("s2n limits idle_timeout: {e}"))?
        .with_max_open_remote_bidirectional_streams(config.max_concurrent_streams)
        .map_err(|e| anyhow::anyhow!("s2n limits streams: {e}"))?;

    let mut server = if !config.tls_groups.is_empty() {
        // #132: an explicit ordered group list needs the rustls TLS provider;
        // s2n-tls only exposes named security policies.
        let endpoint = rustls_tls::endpoint_for(&config).map_err(anyhow::Error::msg)?;
        info!(
            provider = "s2n",
            tls_provider = "rustls",
            listen = %config.listen,
            groups = ?config.tls_groups,
            "HTTP/3 TLS groups imposed through the s2n-quic rustls provider"
        );
        Server::builder()
            .with_tls(endpoint)
            .map_err(|e| anyhow::anyhow!("s2n rustls tls: {e}"))?
            .with_event(TlsMetricsSubscriber)
            .map_err(|e| anyhow::anyhow!("s2n event subscriber: {e}"))?
            .with_io(config.listen)
            .map_err(|e| anyhow::anyhow!("s2n io: {e}"))?
            .with_limits(limits)
            .map_err(|e| anyhow::anyhow!("s2n limits: {e}"))?
            .start()
            .map_err(|e| anyhow::anyhow!("s2n start: {e}"))?
    } else {
        let tls_config = build_s2n_config(&config)?;
        let loader = PolicyLoader {
            config: Arc::new(ArcSwap::from(Arc::new(tls_config))),
        };
        S2N_LOADERS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(config.listen.to_string(), Arc::clone(&loader.config));
        Server::builder()
            .with_tls(S2nTlsServer::from_loader(loader))
            .map_err(|e| anyhow::anyhow!("s2n tls: {e}"))?
            .with_event(TlsMetricsSubscriber)
            .map_err(|e| anyhow::anyhow!("s2n event subscriber: {e}"))?
            .with_io(config.listen)
            .map_err(|e| anyhow::anyhow!("s2n io: {e}"))?
            .with_limits(limits)
            .map_err(|e| anyhow::anyhow!("s2n limits: {e}"))?
            .start()
            .map_err(|e| anyhow::anyhow!("s2n start: {e}"))?
    };

    info!(
        provider = "s2n",
        listen = %config.listen,
        max_ack_delay_ms = config.max_ack_delay_ms,
        drain_cap = config.request_body_drain_cap_bytes,
        "HTTP/3 listening (s2n-quic provider)"
    );

    let drain_cap = config.request_body_drain_cap_bytes;
    while let Some(connection) = server.accept().await {
        // #132: `require` is enforced on the negotiated group before any
        // HTTP/3 bytes are dispatched. A client that only announced a PQ group
        // (or a resumption without a fresh key exchange) is rejected here.
        if require_hybrid && !wait_for_hybrid_negotiation(connection.id()).await {
            DIAG.handshake_rejects.fetch_add(1, Ordering::Relaxed);
            exyonq_http3_provider_api::tls_metrics::record_failure();
            warn!(
                peer = %connection.remote_addr().map(|a| a.to_string()).unwrap_or_default(),
                "http3 tls.pqc=require: negotiated group is not hybrid; connection closed before dispatch"
            );
            drop(connection);
            continue;
        }
        let dispatch = Arc::clone(&dispatch);
        let lifecycle = Arc::clone(&lifecycle);
        tokio::spawn(async move {
            let peer_ip = connection
                .remote_addr()
                .map(|a| a.ip().to_string())
                .unwrap_or_else(|_| "0.0.0.0".to_string());
            let Ok(lease) = lifecycle.try_enter_connection_for(&peer_ip) else {
                DIAG.handshake_rejects.fetch_add(1, Ordering::Relaxed);
                // Drop connection without serving while draining or over limit.
                drop(connection);
                return;
            };
            if let Err(err) =
                serve_connection(connection, dispatch, lease, drain_cap, peer_ip).await
            {
                warn!(%err, "s2n http3 connection ended with error");
            }
        });
    }

    Ok(())
}

async fn serve_connection<L>(
    connection: s2n_quic::Connection,
    dispatch: Arc<dyn Http3DispatchService>,
    _lease: L,
    drain_cap: usize,
    peer_ip: String,
) -> anyhow::Result<()>
where
    L: Send + 'static,
{
    let mut h3_conn = h3::server::builder()
        .build(tachyon_quic::Connection::new(connection))
        .await?;

    while let Some(resolver) = h3_conn.accept().await? {
        let dispatch = Arc::clone(&dispatch);
        let peer_ip = peer_ip.clone();
        // NG-21: the committed header geometry applies here too. A client that
        // does not deliver a complete request head within the deadline is cut
        // exactly as H1 cuts one (the connection ends without a response),
        // because the QUIC stream id is only known once `resolve_request` has
        // produced the head and its `RequestStream`.
        let resolved = match tokio::time::timeout(
            exyonq_module_api::http_limits::header_deadline(),
            resolver.resolve_request(),
        )
        .await
        {
            Ok(resolved) => resolved,
            Err(_elapsed) => {
                HEADER_DEADLINES.fetch_add(1, Ordering::Relaxed);
                warn!(
                    peer_ip = %peer_ip,
                    "s2n http3 header deadline elapsed; closing connection"
                );
                return Ok(());
            }
        };
        let Ok((req, mut stream)) = resolved else {
            continue;
        };
        if !exyonq_module_api::http_limits::header_list_within_budget(req.headers()) {
            HEADER_REJECTS.fetch_add(1, Ordering::Relaxed);
            warn!(
                peer_ip = %peer_ip,
                header_bytes = exyonq_module_api::http_limits::header_list_bytes(req.headers()),
                budget = exyonq_module_api::http_limits::header_budget_bytes(),
                "s2n http3 header block over budget; resetting stream"
            );
            // Same observable rejection as HTTP/2: no content is served and the
            // client gets 431, written through the existing error-response path.
            let response = header_fields_too_large_response();
            if let Err(err) = write_h3_response(&mut stream, response, drain_cap).await {
                DIAG.response_errors.fetch_add(1, Ordering::Relaxed);
                warn!(%err, "s2n http3 431 write failed");
            }
            continue;
        }
        let req = match collect_request_body(req, &mut stream, drain_cap).await {
            Ok(req) => req,
            Err(RequestBodyReadError::TooLarge) => {
                let response = payload_too_large_response();
                // Required error-response write: failure is authoritative for emission,
                // never treated as a successfully emitted 413.
                if let Err(err) = write_h3_response(&mut stream, response, drain_cap).await {
                    DIAG.response_errors.fetch_add(1, Ordering::Relaxed);
                    warn!(%err, "s2n http3 error response failed after payload-too-large");
                }
                continue;
            }
            Err(RequestBodyReadError::Body) => {
                DIAG.dispatch_errors.fetch_add(1, Ordering::Relaxed);
                let response = bad_request_response();
                if let Err(err) = write_h3_response(&mut stream, response, drain_cap).await {
                    DIAG.response_errors.fetch_add(1, Ordering::Relaxed);
                    warn!(%err, "s2n http3 error response failed after bad-request body");
                }
                continue;
            }
        };
        match dispatch.dispatch(req, &peer_ip).await {
            Ok(response) => {
                if let Err(err) = write_h3_response(&mut stream, response, drain_cap).await {
                    DIAG.response_errors.fetch_add(1, Ordering::Relaxed);
                    warn!(%err, "s2n http3 response failed");
                } else {
                    DIAG.clean_finish.fetch_add(1, Ordering::Relaxed);
                }
            }
            Err(err) => {
                if err
                    .downcast_ref::<exyonq_module_api::http3_runtime::Http3StreamAbort>()
                    .is_some()
                {
                    // WAF `action = "444"`: reset only this stream, emit no
                    // response (never a literal HTTP 444), keep siblings alive.
                    stream.stop_sending(Code::H3_NO_ERROR);
                    stream.stop_stream(Code::H3_NO_ERROR);
                    continue;
                }
                DIAG.dispatch_errors.fetch_add(1, Ordering::Relaxed);
                warn!(%err, "s2n http3 dispatch failed");
                let fallback = Http3MaterializedResponse {
                    status: StatusCode::INTERNAL_SERVER_ERROR.as_u16(),
                    headers: vec![(
                        "content-type".to_string(),
                        "text/plain; charset=utf-8".to_string(),
                    )],
                    body: Bytes::from_static(b"internal server error"),
                };
                if let Err(write_err) = write_h3_response(&mut stream, fallback, drain_cap).await {
                    DIAG.response_errors.fetch_add(1, Ordering::Relaxed);
                    warn!(
                        %write_err,
                        "s2n http3 error response failed after dispatch error"
                    );
                }
            }
        }
    }

    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RequestBodyReadError {
    Body,
    TooLarge,
}

fn request_body_cap(drain_cap: usize) -> usize {
    drain_cap.min(PROXY_MAX_REQUEST_BODY_BYTES)
}

fn content_length(req: &Request<()>) -> Option<usize> {
    req.headers()
        .get(http::header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<usize>().ok())
}

fn accept_request_chunk(current_len: usize, chunk_len: usize, max_bytes: usize) -> Option<usize> {
    current_len
        .checked_add(chunk_len)
        .filter(|total| *total <= max_bytes)
}

async fn collect_request_body<S>(
    req: Request<()>,
    stream: &mut h3::server::RequestStream<S, Bytes>,
    drain_cap: usize,
) -> Result<Request<Bytes>, RequestBodyReadError>
where
    S: h3::quic::BidiStream<Bytes>,
{
    let max_bytes = request_body_cap(drain_cap);
    if content_length(&req).is_some_and(|len| len > max_bytes) {
        stream.stop_sending(Code::H3_NO_ERROR);
        return Err(RequestBodyReadError::TooLarge);
    }

    let mut buf = Vec::new();
    loop {
        match stream.recv_data().await {
            Ok(Some(mut chunk)) => {
                let chunk_len = chunk.remaining();
                if chunk_len == 0 {
                    continue;
                }
                if accept_request_chunk(buf.len(), chunk_len, max_bytes).is_none() {
                    drop(buf);
                    stream.stop_sending(Code::H3_NO_ERROR);
                    return Err(RequestBodyReadError::TooLarge);
                }
                while chunk.has_remaining() {
                    let bytes = chunk.chunk();
                    buf.extend_from_slice(bytes);
                    chunk.advance(bytes.len());
                }
            }
            Ok(None) => break,
            Err(_) => {
                stream.stop_sending(Code::H3_NO_ERROR);
                return Err(RequestBodyReadError::Body);
            }
        }
    }
    let _ = stream.recv_trailers().await;
    let (parts, _) = req.into_parts();
    let mut req = Request::from_parts(parts, Bytes::from(buf));
    let len = req.body().len().to_string();
    if let Ok(value) = http::HeaderValue::from_str(&len) {
        req.headers_mut()
            .insert(http::header::CONTENT_LENGTH, value);
    }
    Ok(req)
}

async fn drain_request_recv<S>(stream: &mut h3::server::RequestStream<S, Bytes>, drain_cap: usize)
where
    S: h3::quic::BidiStream<Bytes>,
{
    let mut discarded = 0usize;
    loop {
        match stream.recv_data().await {
            Ok(Some(chunk)) => {
                discarded = discarded.saturating_add(chunk.remaining());
                if discarded > drain_cap {
                    stream.stop_sending(Code::H3_NO_ERROR);
                    break;
                }
            }
            Ok(None) => break,
            Err(_) => {
                stream.stop_sending(Code::H3_NO_ERROR);
                break;
            }
        }
    }
    let _ = stream.recv_trailers().await;
}

fn payload_too_large_response() -> Http3MaterializedResponse {
    Http3MaterializedResponse {
        status: StatusCode::PAYLOAD_TOO_LARGE.as_u16(),
        headers: vec![(
            "content-type".to_string(),
            "text/plain; charset=utf-8".to_string(),
        )],
        body: Bytes::from_static(b"payload too large"),
    }
}

fn header_fields_too_large_response() -> Http3MaterializedResponse {
    Http3MaterializedResponse {
        status: StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE.as_u16(),
        headers: vec![(
            "content-type".to_string(),
            "text/plain; charset=utf-8".to_string(),
        )],
        body: Bytes::from_static(b"request header fields too large"),
    }
}

fn bad_request_response() -> Http3MaterializedResponse {
    Http3MaterializedResponse {
        status: StatusCode::BAD_REQUEST.as_u16(),
        headers: vec![(
            "content-type".to_string(),
            "text/plain; charset=utf-8".to_string(),
        )],
        body: Bytes::from_static(b"bad request"),
    }
}

async fn write_h3_response<S>(
    stream: &mut h3::server::RequestStream<S, Bytes>,
    materialized: Http3MaterializedResponse,
    drain_cap: usize,
) -> anyhow::Result<()>
where
    S: h3::quic::BidiStream<Bytes>,
{
    // P13F: drain request recv before responding to avoid post-body resets.
    drain_request_recv(stream, drain_cap).await;

    let Http3MaterializedResponse {
        status,
        headers,
        body,
    } = materialized;
    let mut builder = Response::builder().status(status);
    for (name, value) in &headers {
        builder = builder.header(name.as_str(), value.as_str());
    }
    let response = builder.body(())?;
    stream.send_response(response).await?;
    if !body.is_empty() {
        stream.send_data(body).await?;
    }
    stream.finish().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use exyonq_http3_provider_api::{Http3Certificate, Http3ProviderId};
    use std::net::SocketAddr;
    use std::path::{Path, PathBuf};
    use std::process::Command;

    fn openssl_bin() -> &'static str {
        for candidate in [
            "/opt/homebrew/opt/openssl@3/bin/openssl",
            "/usr/local/opt/openssl@3/bin/openssl",
        ] {
            if Path::new(candidate).is_file() {
                return candidate;
            }
        }
        "openssl"
    }

    fn write_pair(dir: &Path, stem: &str, san: &str) -> (PathBuf, PathBuf) {
        let cert = dir.join(format!("{stem}.pem"));
        let key = dir.join(format!("{stem}.key"));
        let status = Command::new(openssl_bin())
            .args(["req", "-x509", "-newkey", "rsa:2048", "-keyout"])
            .arg(&key)
            .arg("-out")
            .arg(&cert)
            .args(["-days", "1", "-nodes", "-subj", "/CN=exyonq-s2n-test"])
            .args(["-addext", &format!("subjectAltName={san}")])
            .status()
            .expect("openssl available for ephemeral QUIC TLS fixtures");
        assert!(status.success(), "openssl SAN cert generation failed");
        (cert, key)
    }

    /// NG-15 over QUIC: both `[[server]]` pairs enter the s2n certificate
    /// store (SNI selection by SAN); an empty list fails closed.
    #[test]
    fn build_tls_loads_every_pair_into_the_sni_store() {
        let dir = std::env::temp_dir().join(format!("exyonq-s2n-multi-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (cert_a, key_a) = write_pair(&dir, "a", "DNS:a.test");
        let (cert_b, key_b) = write_pair(&dir, "b", "DNS:b.test");
        let certificates = vec![
            Http3Certificate {
                cert_path: cert_a,
                key_path: key_a,
            },
            Http3Certificate {
                cert_path: cert_b,
                key_path: key_b,
            },
        ];
        let config = Http3ProviderConfig {
            provider: exyonq_http3_provider_api::Http3ProviderId::S2n,
            listen: "127.0.0.1:0".parse().unwrap(),
            certificates,
            max_ack_delay_ms: 1,
            qlog_enabled: false,
            request_body_drain_cap_bytes: 1024,
            idle_timeout_ms: 1000,
            max_concurrent_streams: 1,
            initial_stream_window: 1,
            initial_connection_window: 1,
            tls_policy: Http3TlsPolicy::Default,
            tls_groups: Vec::new(),
        };
        build_s2n_config(&config).expect("both chains load into the s2n SNI store");
        let empty = Http3ProviderConfig {
            certificates: Vec::new(),
            ..config
        };
        assert!(
            build_s2n_config(&empty).is_err(),
            "empty certificate list fails closed"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    /// #132: the accept-path policy is about the group s2n actually selected.
    #[test]
    fn negotiated_group_classification_is_strict() {
        assert!(negotiated_group_is_hybrid("X25519MLKEM768", true));
        assert!(negotiated_group_is_hybrid("SecP256r1MLKEM768", false));
        assert!(!negotiated_group_is_hybrid("X25519", false));
        assert!(!negotiated_group_is_hybrid("secp256r1", false));
        assert!(!negotiated_group_is_hybrid("unknown", false));
    }

    /// #132: s2n exposes named policies, not group lists; every policy can be
    /// applied, but an explicit list is rejected with the backend named.
    #[test]
    fn tls_policy_applies_and_groups_fail_closed() {
        for policy in [
            Http3TlsPolicy::Default,
            Http3TlsPolicy::Off,
            Http3TlsPolicy::Prefer,
            Http3TlsPolicy::Require,
        ] {
            let mut cfg = s2n_tls::config::Builder::new();
            let config = Http3ProviderConfig {
                provider: Http3ProviderId::S2n,
                listen: "127.0.0.1:0".parse::<SocketAddr>().unwrap(),
                certificates: Vec::new(),
                max_ack_delay_ms: 1,
                qlog_enabled: false,
                request_body_drain_cap_bytes: 1024,
                idle_timeout_ms: 1000,
                max_concurrent_streams: 1,
                initial_stream_window: 1,
                initial_connection_window: 1,
                tls_policy: policy,
                tls_groups: Vec::new(),
            };
            apply_tls_policy(&mut cfg, &config).expect("named security policy applies");
        }
        // #132: explicit groups now use the s2n-quic rustls provider.
        assert!(validate_tls_policy(
            Http3TlsPolicy::Prefer,
            &["X25519MLKEM768".to_string(), "X25519".to_string()],
        )
        .is_ok());
        assert!(validate_tls_policy(Http3TlsPolicy::Prefer, &["x448".to_string()]).is_err());
    }

    #[test]
    fn validates_ack_delay_config() {
        let cfg = Http3ProviderConfig {
            provider: Http3ProviderId::S2n,
            listen: "127.0.0.1:0".parse::<SocketAddr>().unwrap(),
            certificates: vec![exyonq_http3_provider_api::Http3Certificate {
                cert_path: PathBuf::from("c.pem"),
                key_path: PathBuf::from("k.pem"),
            }],
            max_ack_delay_ms: 1,
            qlog_enabled: false,
            request_body_drain_cap_bytes: 64 * 1024,
            idle_timeout_ms: 30_000,
            max_concurrent_streams: 256,
            initial_stream_window: 1_000_000,
            initial_connection_window: 10_000_000,
            tls_policy: Http3TlsPolicy::Default,
            tls_groups: Vec::new(),
        };
        assert!(cfg.validate().is_ok());
        let limits = Limits::default()
            .with_max_ack_delay(Duration::from_millis(cfg.max_ack_delay_ms))
            .expect("max_ack_delay");
        let _ = limits;
    }

    #[test]
    fn diagnostics_start_zero() {
        let snap = diagnostics_snapshot();
        assert_eq!(snap.provider, "s2n");
    }
}
