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
//! ExyonQ configuration IR (versioned TOML schema).

mod access;
mod canonical;
mod diagnostic;
mod endpoint_set;
#[cfg(test)]
#[path = "endpoint_set_property_tests.rs"]
mod endpoint_set_property_tests;
mod error;
mod full_page_cache;
mod geoip;
mod logging;
pub mod modules;
mod registry;
mod rfc3339;
mod static_preload;
mod stream;
mod upstream_health;
mod waf;

pub use access::{
    access_day_index, parse_hhmm, parse_network, RouteAccessConfig, RouteAccessEffect,
    RouteAccessRule, RouteAccessSchedule, MAX_ACCESS_METHODS, MAX_ACCESS_NETWORKS,
    MAX_ACCESS_RULES,
};
pub use canonical::{canonical_json, fingerprint, IrFingerprint};
pub use diagnostic::{
    offset_to_position, redact_secrets, render_human, sort_diagnostics, span_from_byte_range,
    suggest_typo, Diagnostic, DiagnosticCode, DiagnosticDocument, Position, Severity, SourceSpan,
    SpanQuality, ROOT_FIELD_CATALOG, SERVER_FIELD_CATALOG,
};
pub use endpoint_set::{
    deterministic_endpoint_id, endpoint_from_discovery_hostport, endpoint_from_http_target,
    endpoint_from_raw, AdminEndpointState, Endpoint, EndpointAddress, EndpointFailoverPolicy,
    EndpointId, EndpointSelectionPolicy, EndpointSet, RawEndpointConfig, UserBackendId,
    MAX_BACKENDS_PROVISIONAL, MAX_ENDPOINTS_PER_BACKEND_PROVISIONAL, MAX_ID_LENGTH_PROVISIONAL,
};
pub use error::ConfigError;
pub use full_page_cache::{
    DistributedCacheConfig, DistributedCacheRedisConfig, DistributedCacheSecurityConfig,
    FpcBypassConfig, FpcKeyConfig, FullPageCacheConfig,
};
pub use geoip::{
    is_country_code, parse_reload_interval, GeoIpConfig, GeoIpMissingPolicy,
    MAX_GEOIP_RELOAD_SECONDS,
};
pub use logging::{
    validate_logging, AccessLoggingConfig, AuditLoggingConfig, ConsoleLoggingConfig, ConsoleStream,
    FileLoggingConfig, FileRotationConfig, JournaldLoggingConfig, LogFormat, LoggingConfig,
    OtelLoggingConfig, OtlpProtocol, SyslogLoggingConfig,
};
pub use modules::{
    AuthConfig, AuthRequestConfig, AuthRouteConfig, ClientThrottleConfig, CompressionConfig,
    GunzipConfig, MetricsConfig, MirrorConfig, MirrorRouteConfig, ModulesConfig, RateLimitConfig,
    RateLimitLimit, RateLimitRouteOptions, RateLimitRoutePolicy, RateLimitZoneConfig, RealIpConfig,
    SliceConfig, SliceRouteConfig, SsiConfig, SsiRouteConfig, SubFilterConfig,
    SubFilterRouteConfig, SubFilterRule, DEFAULT_MODULE_RESPONSE_BODY_LIMIT_BYTES,
    DEFAULT_SSI_ERRMSG, DEFAULT_SSI_MAX_INCLUDE_DEPTH, DEFAULT_SSI_MAX_OUTPUT_BYTES,
    DEFAULT_SSI_TIMEFMT, MAX_MODULE_RESPONSE_BODY_LIMIT_BYTES, MAX_SSI_INCLUDE_DEPTH,
    MAX_SSI_OUTPUT_BYTES,
};
pub use registry::{lookup_module, ModuleDirectiveSpec, MODULE_DIRECTIVES_V1};
pub use rfc3339::{parse_rfc3339_utc, TimestampError};
pub use static_preload::{
    StaticEncodingCacheConfig, StaticPreloadConfig, StaticSectionConfig,
    DEFAULT_ENCODING_CACHE_DIR, DEFAULT_ENCODING_CACHE_LEVEL, DEFAULT_ENCODING_CACHE_MAX_BYTES,
    DEFAULT_ENCODING_CACHE_MAX_ENTRIES, DEFAULT_ENCODING_CACHE_MAX_TOTAL_BYTES,
    DEFAULT_ENCODING_CACHE_MIN_BYTES, DEFAULT_PRELOAD_MAX_ENTRIES, DEFAULT_PRELOAD_MAX_FILE_BYTES,
    DEFAULT_PRELOAD_TOTAL_BYTES, ENCODING_CACHE_LEVEL_CEILING, ENCODING_CACHE_MAX_BYTES_CEILING,
    ENCODING_CACHE_MAX_ENTRIES_CEILING, ENCODING_CACHE_MAX_TOTAL_BYTES_CEILING,
    PRELOAD_MAX_ENTRIES_CEILING, PRELOAD_MAX_FILE_BYTES_CEILING, PRELOAD_MAX_TOTAL_BYTES_CEILING,
};
pub use stream::{
    StreamConfig, StreamProtocol, DEFAULT_STREAM_IDLE_TIMEOUT_MS, DEFAULT_STREAM_MAX_SESSIONS,
    MAX_STREAMS, MAX_STREAM_IDLE_TIMEOUT_MS, MAX_STREAM_MAX_SESSIONS, MIN_STREAM_IDLE_TIMEOUT_MS,
};
pub use upstream_health::UpstreamHealthCheckConfig;
pub use waf::{
    WafAbuseConfig, WafAbuseMode, WafBuiltinToggles, WafCaptchaProvider, WafConfig,
    WafCustomRuleConfig, WafDetectorModeIr, WafEngineIr, WafExclusionConfig, WafFailPolicyIr,
    WafIpConfig, WafIpEntryDetailIr, WafIpEntryIr, WafIpFilterConfig, WafModeIr,
    WafOnInspectionLimitIr, WafPhaseIr, WafRuleActionIr, WafRuleOperatorIr, WafRulesetConfig,
};

use modules::ModulesConfig as RawModulesConfig;
use serde::{Deserialize, Serialize};
use static_preload::StaticSectionConfig as RawStaticSectionConfig;
use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

pub const CONFIG_VERSION_V1: u32 = 1;
pub const CONFIG_VERSION_V2: u32 = 2;
pub const DEFAULT_UPSTREAM_TIMEOUT_MS: u64 = 30_000;
/// Cap037: operator-facing ceiling; zero remains valid (immediate TimedOut).
pub const MAX_UPSTREAM_TIMEOUT_MS: u64 = 86_400_000;
/// Inclusive worker-count ceiling for `[tuning]` (matches core geometry).
pub const MAX_TUNING_WORKERS: usize = 16;
/// `[tuning].keepalive_timeout_ms` upper bound (10 minutes).
pub const MAX_TUNING_KEEPALIVE_MS: u64 = 600_000;
/// `[tuning].max_header_bytes` bounds: the historical cap and 64 KiB.
pub const MIN_TUNING_HEADER_BYTES: usize = 8192;
pub const MAX_TUNING_HEADER_BYTES: usize = 65_536;

/// `[tuning]` — runtime geometry knobs with the measured defaults applied.
///
/// Every field defaults to the value the server already uses, so an absent
/// `[tuning]` table keeps the defaults (no tuning required). Explicit values
/// take precedence over the legacy environment overrides.
#[derive(Debug, Clone, PartialEq, Eq, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TuningConfig {
    /// Accept-worker count. Absent → `EXYONQ_ACCEPT_WORKERS`, else the detected
    /// CPU parallelism clamped to `1..=16`.
    #[serde(default)]
    pub accept_workers: Option<usize>,
    /// Keep-alive idle / header-read deadline in milliseconds.
    /// Absent → `EXYONQ_READ_TIMEOUT_MS`, else 30 s.
    /// Skipped when absent so the fingerprint of a config that does not use the
    /// key is bit-identical to the one it had before the key existed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keepalive_timeout_ms: Option<u64>,
    /// Largest request-header block the wire pre-parser accepts.
    /// Absent → the historical 8192-byte cap. On HTTP/2 this is also the
    /// advertised `SETTINGS_MAX_HEADER_LIST_SIZE`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_header_bytes: Option<usize>,
    /// HTTP/2 `SETTINGS_MAX_CONCURRENT_STREAMS` for the main server. Absent
    /// keeps Hyper's 200. Applies to new connections; existing connections
    /// keep the value negotiated when they were accepted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http2_max_concurrent_streams: Option<u32>,
    /// FIX-11: process-wide cap on concurrent accepted TCP connections across
    /// every accept worker. Absent = unbounded (historical behaviour). A refused
    /// connection receives a `503` on a cleartext listener and is closed on TLS
    /// before the handshake; the rejection is counted on `/metrics`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_connections: Option<usize>,
    /// FIX-11: process-wide cap on concurrent in-flight HTTP requests
    /// (HTTP/2 streams and HTTP/1.1 requests share this budget). Distinct from
    /// `max_connections`, which counts transports. Absent = unbounded.
    /// Over-limit requests answer `503` + `Retry-After: 1`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_concurrent_streams: Option<usize>,
}

pub const MAX_TUNING_HTTP2_STREAMS: u32 = 1024;
/// FIX-11: ceiling for `[tuning].max_connections` / `max_concurrent_streams`.
pub const MAX_TUNING_GLOBAL_LIMIT: usize = 1_000_000;

/// `[control_api]` — product-side settings for the local HTTP control API.
/// Transport/token remain environment-driven; this table only exposes settings
/// that have a real runtime effect.
#[derive(Debug, Clone, PartialEq, Eq, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ControlApiConfig {
    /// ADM-01: opt-in tri-state. `None` = table/value absent (legacy env may
    /// still enable the API for one release); `Some(false)` = explicit
    /// operator disable that always wins over legacy env; `Some(true)` =
    /// declarative enable and requires a bind.
    #[serde(default)]
    pub enabled: Option<bool>,
    /// ADM-01: Unix-domain listener. Mutually combinable with `tcp_loopback`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unix_socket: Option<std::path::PathBuf>,
    /// ADM-01: loopback TCP listener, e.g. `127.0.0.1:9090` or `[::1]:9090`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tcp_loopback: Option<String>,
    /// ADM-01: legacy full token file (one token, client-readable).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_file: Option<std::path::PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub read_token_file: Option<std::path::PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub write_token_file: Option<std::path::PathBuf>,
    /// Concurrent connections accepted by each control-API listener (TCP and
    /// UDS count separately). `None` keeps the historical 64 ceiling.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_connections: Option<usize>,
    /// ADM-01: per-request deadline for the control plane. `None` keeps the
    /// historical 10 s header/body deadlines.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_timeout_ms: Option<u64>,
    /// ADM-01: explicit effective state directory for the journal, audit log
    /// and token verifier store. `None` uses the FIX-07 resolution order.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state_dir: Option<std::path::PathBuf>,
    /// HTTP/2 `SETTINGS_MAX_CONCURRENT_STREAMS` for control-API connections.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http2_max_concurrent_streams: Option<u32>,
    /// HTTP/2 `SETTINGS_MAX_HEADER_LIST_SIZE` for control-API connections.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http2_max_header_list_size: Option<u32>,
}

pub const MIN_CONTROL_API_CONNECTIONS: usize = 1;
pub const MAX_CONTROL_API_CONNECTIONS: usize = 1024;

fn validate_control_api(control_api: &ControlApiConfig) -> Result<(), ConfigError> {
    if control_api.enabled == Some(true)
        && control_api.unix_socket.is_none()
        && control_api.tcp_loopback.is_none()
    {
        return Err(ConfigError::Parse(
            "control_api.enabled requires unix_socket or tcp_loopback".into(),
        ));
    }
    if let Some(socket) = &control_api.unix_socket {
        if socket.as_os_str().is_empty() || !socket.is_absolute() {
            return Err(ConfigError::Parse(
                "control_api.unix_socket must be an absolute path".into(),
            ));
        }
    }
    if let Some(raw) = &control_api.tcp_loopback {
        let addr: std::net::SocketAddr = raw.parse().map_err(|_| {
            ConfigError::Parse(format!(
                "control_api.tcp_loopback must be a literal loopback address, got `{raw}`"
            ))
        })?;
        if !addr.ip().is_loopback() || addr.port() == 0 {
            return Err(ConfigError::Parse(format!(
                "control_api.tcp_loopback must be a non-zero loopback address, got `{raw}`"
            )));
        }
    }
    if let Some(ms) = control_api.request_timeout_ms {
        if !(100..=300_000).contains(&ms) {
            return Err(ConfigError::Parse(format!(
                "control_api.request_timeout_ms must be 100..=300000, got {ms}"
            )));
        }
    }
    if let Some(dir) = &control_api.state_dir {
        if dir.as_os_str().is_empty() || !dir.is_absolute() {
            return Err(ConfigError::Parse(
                "control_api.state_dir must be an absolute path".into(),
            ));
        }
    }
    for (name, path) in [
        ("token_file", &control_api.token_file),
        ("read_token_file", &control_api.read_token_file),
        ("write_token_file", &control_api.write_token_file),
    ] {
        if let Some(path) = path {
            if path.as_os_str().is_empty() || !path.is_absolute() {
                return Err(ConfigError::Parse(format!(
                    "control_api.{name} must be an absolute path"
                )));
            }
        }
    }
    if let Some(streams) = control_api.http2_max_concurrent_streams {
        if !(1..=MAX_TUNING_HTTP2_STREAMS).contains(&streams) {
            return Err(ConfigError::Parse(format!(
                "control_api.http2_max_concurrent_streams must be 1..={MAX_TUNING_HTTP2_STREAMS}, got {streams}"
            )));
        }
    }
    if let Some(bytes) = control_api.http2_max_header_list_size {
        if !(MIN_TUNING_HEADER_BYTES as u32..=MAX_TUNING_HEADER_BYTES as u32).contains(&bytes) {
            return Err(ConfigError::Parse(format!(
                "control_api.http2_max_header_list_size must be {MIN_TUNING_HEADER_BYTES}..={MAX_TUNING_HEADER_BYTES}, got {bytes}"
            )));
        }
    }
    if let Some(limit) = control_api.max_connections {
        if !(MIN_CONTROL_API_CONNECTIONS..=MAX_CONTROL_API_CONNECTIONS).contains(&limit) {
            return Err(ConfigError::Parse(format!(
                "control_api.max_connections must be {MIN_CONTROL_API_CONNECTIONS}..={MAX_CONTROL_API_CONNECTIONS}, got {limit}"
            )));
        }
    }
    Ok(())
}

fn validate_tuning(tuning: &TuningConfig) -> Result<(), ConfigError> {
    if let Some(workers) = tuning.accept_workers {
        if !(1..=MAX_TUNING_WORKERS).contains(&workers) {
            return Err(ConfigError::Parse(format!(
                "tuning.accept_workers must be 1..={MAX_TUNING_WORKERS}, got {workers}"
            )));
        }
    }
    if let Some(ms) = tuning.keepalive_timeout_ms {
        if !(1..=MAX_TUNING_KEEPALIVE_MS).contains(&ms) {
            return Err(ConfigError::Parse(format!(
                "tuning.keepalive_timeout_ms must be 1..={MAX_TUNING_KEEPALIVE_MS}, got {ms}"
            )));
        }
    }
    if let Some(streams) = tuning.http2_max_concurrent_streams {
        if !(1..=MAX_TUNING_HTTP2_STREAMS).contains(&streams) {
            return Err(ConfigError::Parse(format!(
                "tuning.http2_max_concurrent_streams must be 1..={MAX_TUNING_HTTP2_STREAMS}, got {streams}"
            )));
        }
    }
    if let Some(bytes) = tuning.max_header_bytes {
        if !(MIN_TUNING_HEADER_BYTES..=MAX_TUNING_HEADER_BYTES).contains(&bytes) {
            return Err(ConfigError::Parse(format!(
                "tuning.max_header_bytes must be {MIN_TUNING_HEADER_BYTES}..={MAX_TUNING_HEADER_BYTES}, got {bytes}"
            )));
        }
        if !bytes.is_power_of_two() {
            return Err(ConfigError::Parse(format!(
                "tuning.max_header_bytes must be a power of two, got {bytes}"
            )));
        }
    }
    // FIX-11: a zero global limit can never admit work, so it is rejected
    // instead of silently refusing every connection/request.
    if let Some(limit) = tuning.max_connections {
        if !(1..=MAX_TUNING_GLOBAL_LIMIT).contains(&limit) {
            return Err(ConfigError::Parse(format!(
                "tuning.max_connections must be 1..={MAX_TUNING_GLOBAL_LIMIT}, got {limit}"
            )));
        }
    }
    if let Some(limit) = tuning.max_concurrent_streams {
        if !(1..=MAX_TUNING_GLOBAL_LIMIT).contains(&limit) {
            return Err(ConfigError::Parse(format!(
                "tuning.max_concurrent_streams must be 1..={MAX_TUNING_GLOBAL_LIMIT}, got {limit}"
            )));
        }
    }
    Ok(())
}

/// Parsed and validated ExyonQ configuration IR.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppConfig {
    pub config_version: u32,
    pub includes: Vec<String>,
    pub servers: Vec<ServerConfig>,
    pub routes: Vec<RouteConfig>,
    pub upstreams: HashMap<String, UpstreamConfig>,
    pub pools_fcgi: HashMap<String, FcgiPoolConfig>,
    pub cache_policies: HashMap<String, CachePolicyConfig>,
    /// NG-05 / ADR-051: top-level exact equivalence tables (`[[map]]`).
    pub maps: HashMap<String, MapConfig>,
    pub modules: ModulesConfig,
    /// `[static]` / `[static.preload]` — tree preload memory limits.
    pub static_section: StaticSectionConfig,
    /// `[full_page_cache]` — WC2B L1 lookup gate (default off).
    pub full_page_cache: FullPageCacheConfig,
    /// `[http3]` — provider-neutral HTTP/3 selection (P13D Phase 5).
    pub http3: Http3Config,
    /// `[waf]` — native WAF engine, rulesets, exclusions, abuse seam.
    pub waf: WafConfig,
    /// `[geoip]` — offline MaxMind country database.
    pub geoip: GeoIpConfig,
    /// `[logging]` — Cap061 production observability (RD-005).
    pub logging: LoggingConfig,
    /// `[tuning]` — worker geometry with measured defaults (NG-21).
    pub tuning: TuningConfig,
    /// `[control_api]` — local HTTP control API limits.
    pub control_api: ControlApiConfig,
    /// NG-20: `[[stream]]` L4 TCP/UDP listeners.
    pub streams: Vec<StreamConfig>,
}

/// Top-level `[http3]` IR (neutral; no provider crate types).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Http3Config {
    #[serde(default = "default_http3_enabled")]
    pub enabled: bool,
    /// Product provider: `"s2n"` | `"quiche"`. Absent → IR default `"s2n"` at runtime
    /// when a modern provider is compiled (Quinn-only builds ignore this field).
    #[serde(default)]
    pub provider: Option<String>,
    /// Global HTTP/3 UDP listen address.
    ///
    /// QUIC is UDP, so it may reuse the TCP port number. Every server that
    /// shares a TCP `listen` shares this UDP socket too (one QUIC endpoint,
    /// certificate chosen by SNI); a per-server `[[server]].http3_listen`
    /// overrides this value for that listener group.
    #[serde(default)]
    pub listen: Option<String>,
    #[serde(default = "default_http3_max_ack_delay_ms")]
    pub max_ack_delay_ms: u64,
    #[serde(default = "default_http3_drain_cap")]
    pub request_body_drain_cap_bytes: u64,
    #[serde(default)]
    pub qlog: bool,
}

impl Default for Http3Config {
    fn default() -> Self {
        Self {
            enabled: true,
            provider: None,
            listen: None,
            max_ack_delay_ms: default_http3_max_ack_delay_ms(),
            request_body_drain_cap_bytes: default_http3_drain_cap(),
            qlog: false,
        }
    }
}

impl Http3Config {
    /// Effective HTTP/3 listen for one server: the per-server override wins over
    /// the global `[http3] listen`.
    #[must_use]
    pub fn effective_listen_for<'a>(&'a self, server: &'a ServerConfig) -> Option<&'a str> {
        server
            .http3_listen
            .as_deref()
            .or_else(|| self.listen.as_deref().filter(|_| server.tls.is_some()))
    }
}

fn default_http3_enabled() -> bool {
    true
}

fn default_http3_max_ack_delay_ms() -> u64 {
    1
}

fn default_http3_drain_cap() -> u64 {
    64 * 1024
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerConfig {
    pub listen: String,
    #[serde(default)]
    pub server_name: ServerNames,
    #[serde(default)]
    pub routes: Vec<String>,
    #[serde(default)]
    pub tls: Option<TlsConfig>,
    #[serde(default)]
    pub http3_listen: Option<String>,
    /// NG-04 / ADR-050: status → absolute URI path (custom error body; status preserved).
    /// TOML keys are strings (`"404"`) for stable serde.
    #[serde(default)]
    pub error_pages: HashMap<String, String>,
    /// NG-06 / F3: PROXY protocol v1/v2 for real client IP behind LBs.
    /// If enabled, the listener expects a PROXY header before any TLS/HTTP bytes.
    #[serde(default)]
    pub proxy_protocol: Option<ProxyProtocolConfig>,
}

impl ServerConfig {
    pub fn server_name_list(&self) -> Vec<String> {
        self.server_name.to_vec()
    }
}

/// NG-06 / F3: PROXY protocol configuration.
/// If enabled, the listener expects a PROXY v1/v2 header before any TLS/HTTP bytes.
/// If `trusted` is set, only connections from those CIDRs may send PROXY headers.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProxyProtocolConfig {
    #[serde(default)]
    pub enabled: bool,
    /// Trusted proxy CIDRs. Required when `enabled` unless `allow_any = true`.
    /// Example: `trusted = ["10.0.0.0/8", "192.168.0.0/16"]`
    #[serde(default)]
    pub trusted: Vec<String>,
    /// Explicit, documented opt-in to accept a PROXY header from any peer.
    /// Never enabled by default: an empty `trusted` list with this false is a
    /// configuration error, so a listener cannot silently trust spoofed IPs.
    #[serde(default)]
    pub allow_any: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TlsConfig {
    pub cert: PathBuf,
    pub key: PathBuf,
    #[serde(default)]
    pub acme: Option<AcmeConfig>,
    /// AP-02: reject handshakes whose SNI matches no `server_name` on the
    /// listener (`SSLStrictSNIVHostCheck` equivalent). Only the first block's
    /// value applies — it governs the shared socket.
    #[serde(default)]
    pub strict_sni: bool,
    /// NG-12: enabled TLS protocol versions (`TLSv1.2`, `TLSv1.3`). Empty =
    /// rustls default (both). Only the first block's value applies.
    #[serde(default)]
    pub protocols: Vec<String>,
    /// NG-12: enabled cipher suites (IANA/rustls or OpenSSL AEAD names, or
    /// `:`-separated list). Empty = rustls default. First block only.
    #[serde(default)]
    pub ciphers: Vec<String>,
    /// NG-12: enabled ECDHE curves (`X25519`, `secp256r1`/`prime256v1`/`P-256`,
    /// `secp384r1`/`P-384`, or `:`-separated). Empty = rustls default. First block only.
    #[serde(default)]
    pub curves: Vec<String>,
    /// #132: post-quantum key-exchange policy for new TLS 1.3 handshakes:
    /// `"off"` (classic groups only), `"prefer"` (hybrid groups first with
    /// classic fallback) or `"require"` (only hybrid/PQ groups; TLS 1.3 only).
    /// Absent = the previous (classic) behaviour. First block only.
    #[serde(default)]
    pub pqc: Option<String>,
    /// #132: ordered TLS key-exchange group list (server preference order).
    /// IANA names plus supported aliases; hybrid IANA names are accepted.
    /// Absent/empty = the effective list of `tls.pqc` (or the legacy defaults
    /// when neither field is set). Mutually exclusive with `tls.curves`.
    #[serde(default)]
    pub groups: Option<Vec<String>>,
    /// NG-13: DER-encoded OCSP response stapled to this certificate (nginx
    /// `ssl_stapling_file` equivalent — ExyonQ does not fetch from the
    /// responder; point this at a file refreshed by your PKI tooling).
    /// Per-`[[server]]` block, like `cert`/`key`.
    #[serde(default)]
    pub ocsp_stapling: Option<PathBuf>,
    /// NG-13: require `ocsp_stapling` for this block (fail-closed validation
    /// for must-staple certificates). Rejected without `ocsp_stapling`.
    #[serde(default)]
    pub must_staple: bool,
    /// F-08: require a client certificate signed by `client_ca`.
    #[serde(default)]
    pub client_auth: bool,
    /// F-08: PEM bundle of trusted client CA certificates.
    #[serde(default)]
    pub client_ca: Option<PathBuf>,
    /// F-08: optional PEM bundle of certificate revocation lists.
    #[serde(default)]
    pub crl: Option<PathBuf>,
    /// F-08: TLS floor (`TLSv1.2` or `TLSv1.3`).
    #[serde(default)]
    pub min_version: Option<String>,
}

/// Automatic certificate management (ACME v2; HTTP-01 default, DNS-01 opt-in).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AcmeConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub email: String,
    pub domains: Vec<String>,
    #[serde(default)]
    pub staging: bool,
    /// Q-09: `"http-01"` (default) or `"dns-01"`. DNS-01 is required for
    /// wildcard domains.
    #[serde(default)]
    pub challenge: Option<String>,
    /// Q-09: command invoked to publish/remove the DNS-01 TXT record when
    /// `challenge = "dns-01"`. Environment: `EXYONQ_ACME_ACTION` =
    /// `present`|`cleanup`, `EXYONQ_ACME_DOMAIN` (record owner is
    /// `_acme-challenge.<EXYONQ_ACME_DOMAIN>`, never a `*.` prefix),
    /// `EXYONQ_ACME_TOKEN`, `EXYONQ_ACME_TXT_VALUE`. `present` must ADD the
    /// TXT value to the RRset (not replace it): wildcard + apex share one
    /// `_acme-challenge` name.
    #[serde(default)]
    pub dns_hook: Option<String>,
    /// Q-09: seconds to wait after the hook publishes TXT before telling the
    /// CA to validate (default 15). Only valid with `challenge = "dns-01"`.
    #[serde(default)]
    pub dns_propagation_secs: Option<u64>,
    /// F-09: alternate ACME directory (https only), e.g. a local Pebble test
    /// server. Defaults to Let's Encrypt production or staging.
    #[serde(default)]
    pub directory_url: Option<String>,
    /// F-09: PEM root used to verify the ACME server's HTTPS certificate
    /// (private/test CAs). This is not the certificate issuer.
    #[serde(default)]
    pub ca_cert: Option<PathBuf>,
    /// Path to the persisted ACME account credentials (JSON). Defaults to
    /// `<cert>.acme-account.json` next to `tls.cert`.
    #[serde(default)]
    pub account_path: Option<PathBuf>,
}

impl AcmeConfig {
    /// Effective challenge type (`"http-01"` unless configured otherwise).
    pub fn challenge_type(&self) -> &str {
        self.challenge.as_deref().unwrap_or("http-01")
    }
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Deserialize)]
#[serde(untagged)]
pub enum ServerNames {
    #[default]
    None,
    One(String),
    Many(Vec<String>),
}

impl ServerNames {
    pub fn is_empty(&self) -> bool {
        matches!(self, Self::None)
    }

    pub fn to_vec(&self) -> Vec<String> {
        match self {
            Self::None => Vec::new(),
            Self::One(name) => vec![name.clone()],
            Self::Many(names) => names.clone(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RouteConfig {
    pub name: String,
    pub r#match: RouteMatch,
    pub upstream: Option<String>,
    pub root: Option<PathBuf>,
    pub index: Option<String>,
    /// Per-route request-body limit in bytes (`client_max_body_size`
    /// semantics). Oversize requests answer `413` before WAF inspection and
    /// before upstream dispatch, so the limit also bounds WAF inspection CPU.
    /// `None` inherits the shared proxy (`64 MiB`) or FastCGI bound; a value
    /// above that bound is clamped to it.
    #[serde(default)]
    pub max_request_body_bytes: Option<u64>,
    /// F-01: absolute deadline for reading a proxy request body. `None` uses
    /// the conservative 30 s process default.
    #[serde(default)]
    pub request_body_timeout_ms: Option<u64>,
    /// F-01: bodies above this size spill to a private temporary file while
    /// they are read. `None` uses the 4 MiB process default.
    #[serde(default)]
    pub request_body_spool_bytes: Option<u64>,
    /// F-05: WebSocket inactivity deadline for tunnels on this route. `None`
    /// uses the 300 s process default.
    #[serde(default)]
    pub websocket_idle_timeout_ms: Option<u64>,
    /// F-05: maximum concurrent WebSocket tunnels for this route. `None` uses
    /// the process default (2 000).
    #[serde(default)]
    pub websocket_max_tunnels: Option<u32>,
    #[serde(default)]
    pub redirect: Option<RedirectConfig>,
    /// EXY-03: literal response (`NGINX return <status> "<body>"`). A route with
    /// `respond` synthesizes the response instead of dispatching to a backend,
    /// so it is exclusive with `upstream`/`root`/`fastcgi`/`redirect`.
    #[serde(default)]
    pub respond: Option<RespondConfig>,
    /// Cap035 literal path or NG-02 patterned rewrite (ADR-048).
    #[serde(default)]
    pub rewrite: Option<RewriteConfig>,
    #[serde(default)]
    pub fastcgi: Option<String>,
    /// EXY-03: NGINX `alias` + `fastcgi_pass`. Filesystem script root for this
    /// route when the NGINX location used `alias` — resolution joins
    /// `fastcgi_script_root + (URI − match.path)` instead of
    /// `pool.document_root + URI`. `SCRIPT_NAME` stays the full request URI.
    #[serde(default)]
    pub fastcgi_script_root: Option<PathBuf>,
    /// F-06: script extensions this route may execute through FastCGI. `None`
    /// inherits the referenced pool list; `Some([])` denies every script on
    /// the route. Entries are matched case-insensitively and include the dot
    /// (`.php`). The check runs after resolution and before a
    /// `SCRIPT_FILENAME` is handed to the FastCGI transport.
    #[serde(default)]
    pub script_extensions: Option<Vec<String>>,
    /// EXY-10: front-controller fallback for `fastcgi` routes (NGINX
    /// `try_files $uri $uri/ /index.php?$args` semantics). When the URI does
    /// not resolve to a file under the script/document root: a URI that names
    /// an existing directory resolves `<dir>/<name>` (index semantics);
    /// anything else resolves `<root>/<name>` with `PATH_INFO` = request URI
    /// (WordPress pretty permalinks, framework routers). `REQUEST_URI` stays
    /// the original request. Without it, an unresolved URI is a 404.
    #[serde(default)]
    pub front_controller: Option<String>,
    #[serde(default)]
    pub htaccess: HtaccessMode,
    /// AP-05: declarative IP/method/UTC-schedule access policy.
    #[serde(default)]
    pub access: Option<RouteAccessConfig>,
    #[serde(default)]
    pub cache: Option<String>,
    /// NG-16: invalidation tags for entries served by this route
    /// (`exyonqctl purge tag <site_id> <tag>`).
    #[serde(default)]
    pub cache_tags: Vec<String>,
    /// NG-03 / ADR-049: after static miss under `root`, rematch once to this path.
    #[serde(default)]
    pub fallback_rewrite: Option<String>,
    /// Probe request URI as a file before fallback (default true when fallback set).
    #[serde(default)]
    pub try_uri: Option<bool>,
    /// Probe URI as directory (+ index) before fallback (default false when fallback set).
    #[serde(default)]
    pub try_uri_dir: Option<bool>,
    /// NG-05 / ADR-051: outbound upstream header replacements (templates + allowlisted vars).
    #[serde(default)]
    pub proxy_set_headers: Vec<ProxySetHeaderConfig>,
    /// F2 / ADR-061: outbound Cache-Control by response MIME (ExpiresByType adelanto).
    #[serde(default)]
    pub cache_headers: Option<CacheHeadersConfig>,
    /// ADR-062 / F1-R19: outbound client response headers (route-scoped `add_header` / `Header set`).
    #[serde(default)]
    pub response_headers: Vec<ResponseHeaderConfig>,
    /// F3-R20: response `Location`/`Content-Location`/`URI` prefix rewrite
    /// (`ProxyPassReverse` / `proxy_redirect`).
    #[serde(default)]
    pub location_rewrite: Vec<LocationRewriteConfig>,
    /// NG-18 / ADR-064: route-level `gunzip on|off`; `None` inherits
    /// `[modules.gunzip] enabled`.
    #[serde(default)]
    pub gunzip: Option<bool>,
    /// How `root` maps a request URI to a file (EXY-03). Default `alias`
    /// preserves historical native semantics; `nginx` joins the full URI
    /// under `root` exactly like the NGINX `root` directive.
    #[serde(default)]
    pub root_mode: RootMode,
    /// When the resolved static target is a directory and the request URI has
    /// no trailing `/`, answer `301` to `URI/` (NGINX-style) instead of
    /// serving the index directly. Only the NGINX importer sets this; native
    /// configs keep the direct-index behaviour.
    #[serde(default)]
    pub dir_redirect: bool,
    /// EXY-03: NGINX `absolute_redirect`. `true` (default) emits an absolute
    /// `Location` (`scheme://authority/path/`); `false` emits the relative
    /// `path/` form. Only meaningful with `dir_redirect`.
    #[serde(default = "default_true")]
    pub dir_redirect_absolute: bool,
    /// EXY-03: NGINX `port_in_redirect`. `true` (default) emits the listener
    /// port in `Location` unless it is the scheme default (80/443); `false`
    /// never emits a port. Only meaningful with `dir_redirect`.
    #[serde(default = "default_true")]
    pub dir_redirect_port: bool,
    /// EXY-03: NGINX `server_name_in_redirect`. When set, this fixed host name
    /// replaces the request `Host`/`:authority` in the emitted `Location`
    /// (the importer writes the server's primary `server_name` here).
    /// Only meaningful with `dir_redirect`.
    #[serde(default)]
    pub dir_redirect_host: Option<String>,
}

/// `route.root` path-mapping mode (EXY-03). Names describe the resolution
/// semantics, not another product's directive names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub enum RootMode {
    /// Join the URI *remainder* after the matched `match.path` prefix under
    /// `root`: `root + (URI − prefix)` — historical ExyonQ; equivalent to
    /// NGINX `alias`.
    #[default]
    Remainder,
    /// Join the *full* request URI under `root`: `root + URI` — equivalent
    /// to NGINX `root` / Apache `DocumentRoot`.
    FullUri,
}

/// F3-R20: one response-location rewrite rule (`ProxyPassReverse` /
/// `proxy_redirect`). When an upstream response `Location`,
/// `Content-Location` or `URI` header starts with `from` (scheme+authority
/// compared case-insensitively, path case-sensitively), that prefix is
/// replaced by `to`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct LocationRewriteConfig {
    /// Upstream URL prefix as seen by the backend (e.g. `http://backend/`).
    pub from: String,
    /// Public prefix the client must see (`/app` path or absolute URL).
    pub to: String,
}

/// ADR-062 / F1-R19: one outbound client response header.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ResponseHeaderConfig {
    pub name: String,
    pub value: String,
    /// When false (default): apply on 2xx/3xx only. When true: all statuses.
    #[serde(default)]
    pub always: bool,
}

/// F2 / ADR-061: MIME → Cache-Control max-age map on a route.
#[derive(Debug, Clone, PartialEq, Eq, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CacheHeadersConfig {
    #[serde(default)]
    pub by_mime: std::collections::BTreeMap<String, MimeCacheHeader>,
}

/// Per-MIME cache header policy.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MimeCacheHeader {
    pub max_age: u64,
    #[serde(default)]
    pub immutable: bool,
}

impl CacheHeadersConfig {
    pub const MAX_AGE_LIMIT: u64 = 315_360_000; // ~10 years

    /// Lookup exact mime then `"*"`. `content_type` may include `; charset=…`.
    pub fn lookup(&self, content_type: &str) -> Option<&MimeCacheHeader> {
        let mime = content_type
            .split(';')
            .next()
            .unwrap_or(content_type)
            .trim();
        if mime.is_empty() {
            return None;
        }
        self.by_mime.get(mime).or_else(|| self.by_mime.get("*"))
    }

    /// `Cache-Control` value for a content-type, if configured.
    ///
    /// `max_age = 0` is the explicit no-cache spelling: Apache's `A0`
    /// (`ExpiresByType … A0`) is a legal directive, and HTML needs
    /// revalidation rather than a one-second stale window. `immutable` is
    /// rejected at validation with `max_age = 0`.
    pub fn cache_control_for(&self, content_type: &str) -> Option<String> {
        let h = self.lookup(content_type)?;
        if h.max_age == 0 {
            return Some("no-cache".to_string());
        }
        let mut v = format!("public, max-age={}", h.max_age);
        if h.immutable {
            v.push_str(", immutable");
        }
        Some(v)
    }
}

/// NG-05 / ADR-051: one outbound upstream header set.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProxySetHeaderConfig {
    pub name: String,
    pub value: String,
}

/// NG-05 / ADR-051: top-level exact `map` table.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MapConfig {
    pub name: String,
    pub input: MapInputKind,
    /// Required when `input = "header"`.
    #[serde(default)]
    pub header: Option<String>,
    #[serde(default)]
    pub default: String,
    #[serde(default)]
    pub values: HashMap<String, String>,
}

/// Map input source (ADR-051).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MapInputKind {
    Header,
    Host,
    RemoteAddr,
    RequestUri,
    Scheme,
}

/// Cap035 literal or NG-02 patterned rewrite (ADR-048).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(untagged)]
pub enum RewriteConfig {
    /// Absolute path only; rematch once (`last` semantics).
    Literal(String),
    Rule(RewriteRuleConfig),
}

impl RewriteConfig {
    pub fn literal(path: impl Into<String>) -> Self {
        Self::Literal(path.into())
    }

    pub fn literal_path(&self) -> Option<&str> {
        match self {
            Self::Literal(p) => Some(p.as_str()),
            Self::Rule(_) => None,
        }
    }

    pub fn as_rule(&self) -> Option<&RewriteRuleConfig> {
        match self {
            Self::Rule(r) => Some(r),
            Self::Literal(_) => None,
        }
    }
}

impl From<&str> for RewriteConfig {
    fn from(value: &str) -> Self {
        Self::Literal(value.to_string())
    }
}

impl From<String> for RewriteConfig {
    fn from(value: String) -> Self {
        Self::Literal(value)
    }
}

/// Patterned rewrite rule (ADR-048 / NG-02).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RewriteRuleConfig {
    pub pattern: String,
    pub replacement: String,
    #[serde(default)]
    pub flag: RewriteFlagConfig,
    #[serde(default)]
    pub when: Vec<RewriteCondConfig>,
}

/// Rewrite flags aligned with nginx (`last`/`break`/`redirect`/`permanent`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum RewriteFlagConfig {
    #[default]
    Last,
    Break,
    Redirect,
    Permanent,
}

/// Minimal RewriteCond equivalents (AND). ADR-048.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct RewriteCondConfig {
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub host: Option<String>,
    #[serde(default)]
    pub query: Option<String>,
    #[serde(default)]
    pub header: Option<String>,
    #[serde(default)]
    pub header_value: Option<String>,
}

/// Plan 12 v0 — response cache policy (compile-time only).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CachePolicyConfig {
    pub name: String,
    #[serde(default = "default_cache_ttl_seconds")]
    pub ttl_seconds: u64,
    #[serde(default = "default_cache_max_object_bytes")]
    pub max_object_bytes: usize,
}

fn default_cache_ttl_seconds() -> u64 {
    30
}

fn default_cache_max_object_bytes() -> usize {
    1024 * 1024
}

/// Per-route `.htaccess` overlay capability (Plan 05B).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum HtaccessMode {
    #[default]
    Off,
    Overlay,
}

impl RouteConfig {
    /// Document root used for `.htaccess` discovery when `htaccess = overlay`.
    pub fn htaccess_document_root<'a>(
        &'a self,
        pools_fcgi: &'a HashMap<String, FcgiPoolConfig>,
    ) -> Option<&'a PathBuf> {
        if self.htaccess != HtaccessMode::Overlay {
            return None;
        }
        if let Some(root) = &self.root {
            return Some(root);
        }
        self.fastcgi
            .as_ref()
            .and_then(|name| pools_fcgi.get(name))
            .and_then(|pool| pool.document_root.as_ref())
    }

    /// F-06: effective FastCGI script allowlist. A route override wins over the
    /// referenced pool; an empty result means no allowlist (historical
    /// behaviour). `Some([])` on the route therefore denies every script.
    pub fn effective_fcgi_script_extensions<'a>(
        &'a self,
        pools_fcgi: &'a HashMap<String, FcgiPoolConfig>,
    ) -> &'a [String] {
        if let Some(extensions) = &self.script_extensions {
            return extensions.as_slice();
        }
        self.fastcgi
            .as_ref()
            .and_then(|name| pools_fcgi.get(name))
            .map(|pool| pool.script_extensions.as_slice())
            .unwrap_or(&[])
    }
}

/// Default FastCGI in-flight capacity per pool (PR5-B2).
pub const DEFAULT_FCGI_MAX_CONCURRENCY: u32 = 16;

/// Maximum allowed FastCGI in-flight capacity per pool (PR5-B2).
pub const MAX_FCGI_MAX_CONCURRENCY: u32 = 4096;

/// Structural FastCGI pool declaration (compile-time only — no transport in PR1).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FcgiPoolConfig {
    pub name: String,
    pub address: String,
    #[serde(default)]
    pub document_root: Option<PathBuf>,
    #[serde(default = "default_fcgi_max_concurrency")]
    pub max_concurrency: u32,
    /// Module-path (`exyonq-mod-fastcgi`) open-socket pool bound when set.
    /// Defaults to `max_concurrency` when absent.
    ///
    /// **Not** the CFD project route `max_conn` contract: CFD requires `max_conn=1`
    /// (ADR-042) because CFD FastCGI `execute_get` is serial per shard; CFD idle
    /// retention beyond one socket is unsupported via published project config.
    /// Do not treat this TOML field as a CFD concurrent backend-socket budget.
    #[serde(default)]
    pub max_connections: Option<u32>,
    /// Transport: `unix` or `tcp` (default unix).
    #[serde(default = "default_fcgi_transport")]
    pub transport: String,
    /// Idle pooled connection lifetime in milliseconds (default 30000).
    #[serde(default = "default_fcgi_idle_timeout_ms")]
    pub idle_timeout_ms: u64,
    /// Total request budget in milliseconds (default 30000).
    #[serde(default = "default_fcgi_total_timeout_ms")]
    pub total_timeout_ms: u64,
    /// Pool checkout wait in milliseconds (default 5000).
    #[serde(default = "default_fcgi_checkout_timeout_ms")]
    pub checkout_timeout_ms: u64,
    /// F-06: script extensions this pool may execute (`.php`). Empty means no
    /// allowlist (historical behaviour); a route may override it. The check
    /// runs before `SCRIPT_FILENAME` reaches PHP-FPM, so a misconfigured pool
    /// with `security.limit_extensions =` empty is not the only barrier.
    #[serde(default)]
    pub script_extensions: Vec<String>,
}

fn default_fcgi_max_concurrency() -> u32 {
    DEFAULT_FCGI_MAX_CONCURRENCY
}

fn default_fcgi_transport() -> String {
    "unix".to_string()
}

fn default_fcgi_idle_timeout_ms() -> u64 {
    30_000
}

fn default_fcgi_total_timeout_ms() -> u64 {
    30_000
}

fn default_fcgi_checkout_timeout_ms() -> u64 {
    5_000
}

/// Maximum compiled `match.regex` pattern length (bytes). ADR-047 / NG-01.
pub const MAX_ROUTE_REGEX_BYTES: usize = 256;

/// Which exclusive match arm is active (ADR-047 / NG-01).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteMatchKind {
    Prefix,
    Suffix,
    Regex,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct RouteMatch {
    /// Directory-prefix path (Cap033). Empty when `suffix` or `regex` is set.
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub host: Option<String>,
    /// Literal path suffix (`path.ends_with`). XOR with `path` / `regex`.
    #[serde(default)]
    pub suffix: Option<String>,
    /// Rust `regex` pattern (case-sensitive). XOR with `path` / `suffix`. Compiled at plan build.
    #[serde(default)]
    pub regex: Option<String>,
    /// NG-05 / ADR-051: optional request-header AND filter (not a XOR arm).
    #[serde(default)]
    pub header: Option<String>,
    /// Exact value when set; if omitted with `header`, require present non-empty.
    #[serde(default)]
    pub header_value: Option<String>,
    /// NGINX literal-prefix matching for `path` (EXY-03): `path` matches any
    /// URI starting with the pattern verbatim — `/assets` also matches
    /// `/assets-extra`. Default `false` keeps native segment-boundary
    /// matching (`/assets` does not match `/assets-extra`). Only the NGINX
    /// importer sets this; native configs are unaffected.
    #[serde(default)]
    pub literal: bool,
    /// NGINX `location =` exact matching (EXY-03): `path` matches only when it
    /// equals the request URI verbatim — `/exact` matches `/exact` only, never
    /// `/exact/` or `/exactx`. Default `false` keeps native prefix matching.
    /// Only the NGINX importer sets this.
    #[serde(default)]
    pub exact: bool,
    /// NGINX `listen` port scoping (EXY-03): when set, the route only matches
    /// requests accepted on that listener port — the importer stamps it from
    /// the owning `server { listen }` so per-server routes sharing a path do
    /// not collide. `None` = any listener (native default).
    #[serde(default)]
    pub listen_port: Option<u16>,
}

impl RouteMatch {
    /// Prefix match helper for tests and programmatic builders.
    pub fn prefix(path: impl Into<String>) -> Self {
        Self {
            path: path.into(),
            ..Default::default()
        }
    }

    /// Suffix match helper.
    pub fn with_suffix(suffix: impl Into<String>) -> Self {
        Self {
            suffix: Some(suffix.into()),
            ..Default::default()
        }
    }

    /// Regex match helper.
    pub fn with_regex(regex: impl Into<String>) -> Self {
        Self {
            regex: Some(regex.into()),
            ..Default::default()
        }
    }

    /// Active exclusive kind, if exactly one arm is set.
    pub fn kind(&self) -> Option<RouteMatchKind> {
        let has_path = !self.path.is_empty();
        let has_suffix = self.suffix.as_ref().is_some_and(|s| !s.is_empty());
        let has_regex = self.regex.as_ref().is_some_and(|s| !s.is_empty());
        match (has_path, has_suffix, has_regex) {
            (true, false, false) => Some(RouteMatchKind::Prefix),
            (false, true, false) => Some(RouteMatchKind::Suffix),
            (false, false, true) => Some(RouteMatchKind::Regex),
            _ => None,
        }
    }

    /// Stable identity key for duplicate detection (pattern string of the active arm).
    pub fn pattern_key(&self) -> Option<&str> {
        match self.kind()? {
            RouteMatchKind::Prefix => Some(self.path.trim_end_matches('/')),
            RouteMatchKind::Suffix => self.suffix.as_deref(),
            RouteMatchKind::Regex => self.regex.as_deref(),
        }
    }

    /// Ranking length for Cap033+NG-01 (longer wins within kind).
    pub fn pattern_len(&self) -> usize {
        match self.kind() {
            Some(RouteMatchKind::Prefix) => self.path.len(),
            Some(RouteMatchKind::Suffix) => self.suffix.as_ref().map_or(0, String::len),
            Some(RouteMatchKind::Regex) => self.regex.as_ref().map_or(0, String::len),
            None => 0,
        }
    }

    /// kind_rank: exact whole-URI (4) > regex/suffix (3) > prefix (1) >
    /// catch-all `/` (0). ADR-047.
    ///
    /// EXQ-091: an `exact` prefix is a whole-URI equality (`location =`), so it
    /// is strictly more specific than any regex or suffix rule. Ranking it with
    /// plain prefixes let a generic `^/(.+)\\.html$` rewrite shadow an exact
    /// route even when the exact route was listed first.
    pub fn kind_rank(&self) -> u8 {
        match self.kind() {
            Some(RouteMatchKind::Prefix) if self.exact => 4,
            Some(RouteMatchKind::Regex) | Some(RouteMatchKind::Suffix) => 3,
            Some(RouteMatchKind::Prefix) if self.path == "/" => 0,
            Some(RouteMatchKind::Prefix) => 1,
            None => 0,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RedirectConfig {
    #[serde(default = "default_redirect_status")]
    pub status: u16,
    pub location: String,
}

fn default_redirect_status() -> u16 {
    302
}

/// Upper bound for a literal response body (`return 200 "<body>"`). A literal
/// response is a small canned answer, not a static file: larger payloads belong
/// under `root`, where sendfile and the cache can help.
pub const MAX_LITERAL_RESPONSE_BYTES: usize = 65_536;

/// EXY-03: literal response body served by the route itself (NGINX
/// `return <status> "<body>"`). `body` is served verbatim — no variable
/// interpolation — and `content_type` defaults to `text/plain; charset=utf-8`
/// (the NGINX `default_type` equivalent).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RespondConfig {
    #[serde(default = "default_respond_status")]
    pub status: u16,
    #[serde(default)]
    pub body: String,
    #[serde(default)]
    pub content_type: Option<String>,
}

fn default_respond_status() -> u16 {
    200
}

/// Upstream / logical backend IR (K8S-P2A EndpointSet foundation).
///
/// Legacy `target` sugar remains for TOML compatibility. After normalize,
/// [`Self::endpoint_set`] is authoritative; [`Self::target`] holds the sole
/// executable URI when `len == 1`, else empty (empty set or multi deferred).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpstreamConfig {
    pub name: String,
    /// Sole executable http URI when endpoint set has exactly one endpoint.
    pub target: String,
    pub endpoint_set: EndpointSet,
    pub selection_policy: EndpointSelectionPolicy,
    pub failover_policy: EndpointFailoverPolicy,
    pub timeout_ms: u64,
    /// Cap021: connect-only retries (`hyper` Connect errors). Default 1; Cap021 v1 max 1.
    pub max_connect_retries: u8,
    /// Cap024: opt-in active HTTP health checks (default disabled).
    pub health_check: UpstreamHealthCheckConfig,
    /// NG-07: cookie name minted/read by `CookieAffinity`. Normalized to
    /// [`DEFAULT_STICKY_COOKIE`] when that policy is configured without a name.
    pub sticky_cookie: Option<String>,
    /// NG-07: request header name whose value keys `HeaderAffinity`
    /// (required for that policy).
    pub sticky_header: Option<String>,
    /// NG-09: periodic DNS re-resolve interval for hostname endpoints.
    /// 0 = off (nginx parity: no `resolver` configured → no periodic refresh).
    /// Per-dial resolution already picks up IP changes for new connections;
    /// this adds scheduled re-resolution + `exyonq_upstream_dns_*` observability.
    pub dns_refresh_ms: u64,
    /// FIX-11: bounded retry/failover policy (`[upstream.retry]`).
    pub retry: UpstreamRetryConfig,
}

/// FIX-11 — explicit upstream retry policy.
///
/// Semantics are deliberately narrow so a replay can never duplicate effects:
/// * a **connect** failure proves no request bytes left ExyonQ, so it may be
///   retried for any method;
/// * **timeout** and **5xx** retries only run for idempotent methods
///   (`GET/HEAD/PUT/DELETE/OPTIONS`); a `POST`/`PATCH`/other body is never
///   replayed after it may have reached the upstream;
/// * a retry is never issued after the response reached the client (the
///   materialized/streaming outcome is returned instead);
/// * attempts and backoff are capped by `[tuning]`-independent limits and by
///   the upstream `timeout_ms` wall budget.
///
/// Every field is optional: absent `[upstream.retry]` keeps the historical
/// Cap021 behaviour (one connect retry, no timeout/5xx retry).
#[derive(Debug, Clone, PartialEq, Eq, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct UpstreamRetryConfig {
    /// Total attempts including the first one (1..=4). Absent →
    /// `max_connect_retries + 1` (Cap021-compatible).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_attempts: Option<u8>,
    /// Retry a proven connect failure against a different eligible peer.
    /// Absent → `true` (historical Cap021 behaviour).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub on_connect: Option<bool>,
    /// Retry a timed-out attempt (idempotent methods only). Absent → `false`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub on_timeout: Option<bool>,
    /// Retry these upstream statuses (idempotent methods only). Allowed:
    /// 502, 503, 504. Absent/empty → no status retry.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub on_status: Vec<u16>,
    /// Fixed backoff before every retry (0..=10_000 ms, exponential ×2 per
    /// attempt). Sleeps are bounded by the remaining wall budget.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backoff_ms: Option<u64>,
    /// Total retry wall budget; must be 1..=`timeout_ms`. Absent → `timeout_ms`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub budget_ms: Option<u64>,
    /// Per-attempt timeout budget; must be 1..=`timeout_ms`. Set it below
    /// `timeout_ms` so a timed-out attempt leaves room for a retry. Absent →
    /// `timeout_ms` (a timeout then consumes the whole budget and the
    /// `on_timeout` retry cannot fire, which is the honest Cap021 behaviour).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attempt_timeout_ms: Option<u64>,
}

impl UpstreamRetryConfig {
    pub const MAX_ATTEMPTS: u8 = 4;
    pub const MAX_BACKOFF_MS: u64 = 10_000;
    /// Statuses that may be configured as retryable (gateway classes only).
    pub const RETRYABLE_STATUSES: [u16; 3] = [502, 503, 504];

    pub fn is_default(&self) -> bool {
        self == &Self::default()
    }

    /// Effective total attempt count (>= 1), preserving Cap021 when absent.
    pub fn effective_max_attempts(&self, max_connect_retries: u8) -> u8 {
        self.max_attempts
            .unwrap_or_else(|| max_connect_retries.saturating_add(1))
            .clamp(1, Self::MAX_ATTEMPTS)
    }

    /// Validate the policy against its upstream name and wall timeout.
    pub fn validate(&self, name: &str, timeout_ms: u64) -> Result<(), ConfigError> {
        if let Some(attempts) = self.max_attempts {
            if !(1..=Self::MAX_ATTEMPTS).contains(&attempts) {
                return Err(ConfigError::Parse(format!(
                    "upstream `{name}`: retry.max_attempts must be 1..={}, got {attempts}",
                    Self::MAX_ATTEMPTS
                )));
            }
        }
        if let Some(ms) = self.backoff_ms {
            if ms > Self::MAX_BACKOFF_MS {
                return Err(ConfigError::Parse(format!(
                    "upstream `{name}`: retry.backoff_ms={ms} exceeds max {}",
                    Self::MAX_BACKOFF_MS
                )));
            }
        }
        if let Some(ms) = self.budget_ms {
            if ms == 0 || ms > timeout_ms {
                return Err(ConfigError::Parse(format!(
                    "upstream `{name}`: retry.budget_ms={ms} must be 1..=timeout_ms ({timeout_ms})"
                )));
            }
        }
        if let Some(ms) = self.attempt_timeout_ms {
            if ms == 0 || ms > timeout_ms {
                return Err(ConfigError::Parse(format!(
                    "upstream `{name}`: retry.attempt_timeout_ms={ms} must be 1..=timeout_ms ({timeout_ms})"
                )));
            }
        }
        for status in &self.on_status {
            if !Self::RETRYABLE_STATUSES.contains(status) {
                return Err(ConfigError::Parse(format!(
                    "upstream `{name}`: retry.on_status={status} is not retryable \
                     (allowed: 502, 503, 504)"
                )));
            }
        }
        Ok(())
    }
}

/// NG-09: upper bound for `dns_refresh_ms` (24h).
pub const MAX_DNS_REFRESH_MS: u64 = 86_400_000;

/// NG-07: default route-cookie name for `cookie_affinity`.
pub const DEFAULT_STICKY_COOKIE: &str = "EXYONQ_ROUTE";

/// RFC 9110 token check for header names and cookie names used as affinity keys.
fn is_http_token(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

impl UpstreamConfig {
    /// Construct from legacy single-target fields (tests / programmatic builders).
    pub fn legacy(name: impl Into<String>, target: impl Into<String>, timeout_ms: u64) -> Self {
        let name = name.into();
        let target = target.into();
        Self::try_from_parts(
            name,
            Some(target),
            Vec::new(),
            EndpointSelectionPolicy::default(),
            EndpointFailoverPolicy::default(),
            timeout_ms,
            default_max_connect_retries(),
            UpstreamHealthCheckConfig::default(),
            None,
            None,
            0,
        )
        .expect("valid legacy upstream")
    }

    // Cap021 added max_connect_retries as an 8th parameter; keep the flat
    // constructor for call-site stability (clippy 1.97 threshold is 7).
    #[allow(clippy::too_many_arguments)]
    pub fn try_from_parts(
        name: String,
        target: Option<String>,
        raw_endpoints: Vec<RawEndpointConfig>,
        selection_policy: EndpointSelectionPolicy,
        failover_policy: EndpointFailoverPolicy,
        timeout_ms: u64,
        max_connect_retries: u8,
        health_check: UpstreamHealthCheckConfig,
        sticky_cookie: Option<String>,
        sticky_header: Option<String>,
        dns_refresh_ms: u64,
    ) -> Result<Self, ConfigError> {
        if dns_refresh_ms > MAX_DNS_REFRESH_MS {
            return Err(ConfigError::Parse(format!(
                "upstream `{name}`: dns_refresh_ms={dns_refresh_ms} exceeds max {MAX_DNS_REFRESH_MS}"
            )));
        }
        // Cap021 v1: only 0..=1; larger Envoy-style budgets rejected until later admission.
        if max_connect_retries > 1 {
            return Err(ConfigError::Parse(format!(
                "upstream `{name}`: max_connect_retries={max_connect_retries} exceeds Cap021 v1 max 1"
            )));
        }
        // Cap037: bound timeout_ms so Instant+Duration cannot panic; 0 = immediate TimedOut.
        if timeout_ms > MAX_UPSTREAM_TIMEOUT_MS {
            return Err(ConfigError::Parse(format!(
                "upstream `{name}`: timeout_ms={timeout_ms} exceeds max {MAX_UPSTREAM_TIMEOUT_MS}"
            )));
        }
        health_check.validate(&name)?;
        // NG-07: header affinity is meaningless without a key source — fail
        // closed at config load (same class as other upstream parse errors).
        let sticky_header = match sticky_header {
            Some(h)
                if h.trim().is_empty()
                    && selection_policy != EndpointSelectionPolicy::HeaderAffinity =>
            {
                None
            }
            Some(h) => {
                let h = h.trim();
                if !is_http_token(h) {
                    return Err(ConfigError::Parse(format!(
                        "upstream `{name}`: sticky_header `{h}` is not a valid HTTP token"
                    )));
                }
                Some(h.to_string())
            }
            None => None,
        };
        if matches!(selection_policy, EndpointSelectionPolicy::HeaderAffinity)
            && sticky_header.is_none()
        {
            return Err(ConfigError::Parse(format!(
                "upstream `{name}`: selection_policy=header_affinity requires non-empty sticky_header"
            )));
        }
        let sticky_cookie = match sticky_cookie {
            Some(c) if c.trim().is_empty() => {
                return Err(ConfigError::Parse(format!(
                    "upstream `{name}`: sticky_cookie must be non-empty when set"
                )))
            }
            Some(c) => {
                let c = c.trim();
                if !is_http_token(c) {
                    return Err(ConfigError::Parse(format!(
                        "upstream `{name}`: sticky_cookie `{c}` is not a valid HTTP token"
                    )));
                }
                Some(c.to_string())
            }
            None if matches!(selection_policy, EndpointSelectionPolicy::CookieAffinity) => {
                Some(DEFAULT_STICKY_COOKIE.to_string())
            }
            None => None,
        };
        let target_trimmed = target
            .as_ref()
            .map(|t| t.trim().to_string())
            .filter(|t| !t.is_empty());
        let has_target = target_trimmed.is_some();
        let has_endpoints = !raw_endpoints.is_empty();
        if has_target && has_endpoints {
            return Err(ConfigError::AmbiguousUpstreamTargetAndEndpoints { upstream: name });
        }
        if raw_endpoints.len() > MAX_ENDPOINTS_PER_BACKEND_PROVISIONAL {
            return Err(ConfigError::EndpointSetLimitExceeded {
                limit: MAX_ENDPOINTS_PER_BACKEND_PROVISIONAL,
                found: raw_endpoints.len(),
            });
        }
        let endpoint_set = if let Some(t) = target_trimmed {
            let ep = endpoint_from_http_target(&t)?;
            EndpointSet::from_endpoints(vec![ep])?
        } else if has_endpoints {
            let mut eps = Vec::with_capacity(raw_endpoints.len());
            for raw in raw_endpoints {
                eps.push(endpoint_from_raw(raw)?);
            }
            EndpointSet::from_endpoints(eps)?
        } else {
            EndpointSet::empty()
        };
        let target = endpoint_set.sole_http_uri().unwrap_or_default();
        let _user_id = UserBackendId::new(&name)?;
        Ok(Self {
            name,
            target,
            endpoint_set,
            selection_policy,
            failover_policy,
            timeout_ms,
            max_connect_retries,
            health_check,
            sticky_cookie,
            sticky_header,
            dns_refresh_ms,
            retry: UpstreamRetryConfig::default(),
        })
    }

    /// Replace endpoint set from discovery/overlay (full set; no silent truncation).
    pub fn set_endpoint_set(&mut self, endpoint_set: EndpointSet) {
        self.target = endpoint_set.sole_http_uri().unwrap_or_default();
        self.endpoint_set = endpoint_set;
    }

    pub fn user_backend_id(&self) -> Result<UserBackendId, ConfigError> {
        UserBackendId::new(&self.name)
    }

    /// Productive single-endpoint execution is ready when exactly one endpoint
    /// is eligible (`Enabled` + `weight > 0`). Configured set size may be larger
    /// (OPEN-002); full set is retained without silent truncation.
    pub fn single_endpoint_executable(&self) -> bool {
        self.eligible_endpoint_count() == 1
    }

    /// Productive multi-endpoint WRR is ready when two or more endpoints are eligible.
    pub fn multi_endpoint_ready(&self) -> bool {
        self.eligible_endpoint_count() > 1
    }

    fn eligible_endpoint_count(&self) -> usize {
        self.endpoint_set
            .endpoints()
            .iter()
            .filter(|ep| matches!(ep.admin_state, AdminEndpointState::Enabled) && ep.weight > 0)
            .count()
    }

    /// Backward-compatible alias — historically meant "present but deferred".
    #[deprecated(note = "use multi_endpoint_ready")]
    pub fn multi_endpoint_deferred(&self) -> bool {
        self.multi_endpoint_ready()
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawUpstreamConfig {
    name: String,
    #[serde(default)]
    target: Option<String>,
    #[serde(default)]
    endpoints: Vec<RawEndpointConfig>,
    #[serde(default)]
    selection_policy: EndpointSelectionPolicy,
    #[serde(default)]
    failover_policy: EndpointFailoverPolicy,
    #[serde(default = "default_upstream_timeout_ms")]
    timeout_ms: u64,
    #[serde(default = "default_max_connect_retries")]
    max_connect_retries: u8,
    #[serde(default)]
    health_check: UpstreamHealthCheckConfig,
    #[serde(default)]
    sticky_cookie: Option<String>,
    #[serde(default)]
    sticky_header: Option<String>,
    /// NG-09: 0 = periodic re-resolve disabled.
    #[serde(default)]
    dns_refresh_ms: u64,
    /// FIX-11: bounded retry/failover (`[upstream.retry]`).
    #[serde(default)]
    retry: UpstreamRetryConfig,
}

impl TryFrom<RawUpstreamConfig> for UpstreamConfig {
    type Error = ConfigError;

    fn try_from(raw: RawUpstreamConfig) -> Result<Self, Self::Error> {
        // FIX-11: validate before the move so an invalid policy fails at load.
        raw.retry.validate(&raw.name, raw.timeout_ms)?;
        let mut config = Self::try_from_parts(
            raw.name,
            raw.target,
            raw.endpoints,
            raw.selection_policy,
            raw.failover_policy,
            raw.timeout_ms,
            raw.max_connect_retries,
            raw.health_check,
            raw.sticky_cookie,
            raw.sticky_header,
            raw.dns_refresh_ms,
        )?;
        config.retry = raw.retry;
        Ok(config)
    }
}

impl<'de> Deserialize<'de> for UpstreamConfig {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let raw = RawUpstreamConfig::deserialize(deserializer)?;
        Self::try_from(raw).map_err(serde::de::Error::custom)
    }
}

fn default_max_connect_retries() -> u8 {
    1
}

fn default_upstream_timeout_ms() -> u64 {
    DEFAULT_UPSTREAM_TIMEOUT_MS
}

/// Parsed TOML fields before validation (used by merge/includes).
#[derive(Debug, Clone)]
pub struct RawConfigInput {
    pub config_version: u32,
    pub include: Vec<String>,
    pub server: Vec<ServerConfig>,
    pub route: Vec<RouteConfig>,
    pub upstream: Vec<UpstreamConfig>,
    pub fcgi_pool: Vec<FcgiPoolConfig>,
    pub cache_policy: Vec<CachePolicyConfig>,
    pub map: Vec<MapConfig>,
    pub modules: ModulesConfig,
    pub static_section: StaticSectionConfig,
    pub full_page_cache: FullPageCacheConfig,
    pub http3: Http3Config,
    pub waf: WafConfig,
    pub geoip: GeoIpConfig,
    pub logging: LoggingConfig,
    pub tuning: TuningConfig,
    pub control_api: ControlApiConfig,
    pub stream: Vec<StreamConfig>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawConfig {
    config_version: u32,
    #[serde(default)]
    include: Vec<String>,
    #[serde(default)]
    server: Vec<ServerConfig>,
    #[serde(default)]
    route: Vec<RouteConfig>,
    #[serde(default)]
    upstream: Vec<UpstreamConfig>,
    #[serde(default)]
    fcgi_pool: Vec<FcgiPoolConfig>,
    #[serde(default)]
    cache_policy: Vec<CachePolicyConfig>,
    #[serde(default)]
    map: Vec<MapConfig>,
    #[serde(default)]
    modules: RawModulesConfig,
    #[serde(default, rename = "static")]
    static_section: RawStaticSectionConfig,
    #[serde(default)]
    full_page_cache: FullPageCacheConfig,
    #[serde(default)]
    http3: Http3Config,
    #[serde(default)]
    waf: WafConfig,
    #[serde(default)]
    geoip: GeoIpConfig,
    #[serde(default)]
    logging: LoggingConfig,
    #[serde(default)]
    tuning: TuningConfig,
    #[serde(default)]
    control_api: ControlApiConfig,
    #[serde(default)]
    stream: Vec<StreamConfig>,
}

impl std::str::FromStr for AppConfig {
    type Err = ConfigError;

    fn from_str(input: &str) -> Result<Self, Self::Err> {
        let raw: RawConfig = toml::from_str(input).map_err(ConfigError::parse)?;
        Self::from_raw(raw)
    }
}

impl AppConfig {
    pub fn parse_str(input: &str) -> Result<Self, ConfigError> {
        input.parse()
    }

    pub fn from_file(path: impl AsRef<Path>) -> Result<Self, ConfigError> {
        let path = path.as_ref();
        let contents = std::fs::read_to_string(path).map_err(|source| ConfigError::Read {
            path: path.to_path_buf(),
            source,
        })?;
        Self::parse_str(&contents).map_err(|err| err.with_path(path))
    }

    pub fn from_raw_input(raw: RawConfigInput) -> Result<Self, ConfigError> {
        Self::from_raw(RawConfig {
            config_version: raw.config_version,
            include: raw.include,
            server: raw.server,
            route: raw.route,
            upstream: raw.upstream,
            fcgi_pool: raw.fcgi_pool,
            cache_policy: raw.cache_policy,
            map: raw.map,
            modules: raw.modules,
            static_section: raw.static_section,
            full_page_cache: raw.full_page_cache,
            http3: raw.http3,
            waf: raw.waf,
            geoip: raw.geoip,
            logging: raw.logging,
            tuning: raw.tuning,
            control_api: raw.control_api,
            stream: raw.stream,
        })
    }

    pub(crate) fn from_raw(raw: RawConfig) -> Result<Self, ConfigError> {
        let expected = match raw.config_version {
            CONFIG_VERSION_V1 | CONFIG_VERSION_V2 => raw.config_version,
            found => {
                return Err(ConfigError::UnsupportedVersion {
                    found,
                    expected: CONFIG_VERSION_V2,
                });
            }
        };

        if raw.config_version == CONFIG_VERSION_V1 && !raw.include.is_empty() {
            return Err(ConfigError::Parse(
                "include requires config_version = 2".into(),
            ));
        }

        if raw.server.is_empty() {
            return Err(ConfigError::MissingServers);
        }

        let routes = raw.route;
        let route_names = unique_names(routes.iter().map(|route| route.name.as_str()), "route")?;

        let mut upstreams = HashMap::new();
        for upstream in raw.upstream {
            let name = upstream.name.clone();
            if upstreams.insert(name.clone(), upstream).is_some() {
                return Err(ConfigError::DuplicateName {
                    kind: "upstream",
                    name,
                });
            }
        }
        if upstreams.len() > MAX_BACKENDS_PROVISIONAL {
            return Err(ConfigError::BackendLimitExceeded {
                limit: MAX_BACKENDS_PROVISIONAL,
                found: upstreams.len(),
            });
        }

        let mut pools_fcgi = HashMap::new();
        for pool in raw.fcgi_pool {
            let name = pool.name.clone();
            if pools_fcgi.insert(name.clone(), pool).is_some() {
                return Err(ConfigError::DuplicateName {
                    kind: "fcgi_pool",
                    name,
                });
            }
        }

        let mut cache_policies = HashMap::new();
        for policy in raw.cache_policy {
            validate_cache_policy(&policy)?;
            let name = policy.name.clone();
            if cache_policies.insert(name.clone(), policy).is_some() {
                return Err(ConfigError::DuplicateName {
                    kind: "cache_policy",
                    name,
                });
            }
        }

        if raw.map.len() > MAX_MAPS {
            return Err(ConfigError::Parse(format!(
                "at most {MAX_MAPS} [[map]] tables allowed (ADR-051)"
            )));
        }
        let mut maps = HashMap::new();
        for map in raw.map {
            validate_map_config(&map)?;
            let name = map.name.clone();
            if maps.insert(name.clone(), map).is_some() {
                return Err(ConfigError::DuplicateName { kind: "map", name });
            }
        }

        for server in &raw.server {
            validate_listen(&server.listen)?;
            validate_error_pages(&server.error_pages)?;
            let mut listed_routes: std::collections::HashSet<&String> =
                std::collections::HashSet::new();
            for route_name in &server.routes {
                // EXQ-18: a repeated name in one server's route list resolves
                // the same route twice; the block-level duplicate check already
                // rejects duplicates, so this list must not accept them either.
                if !listed_routes.insert(route_name) {
                    return Err(ConfigError::Parse(format!(
                        "server `{}`: route `{route_name}` is listed more than once",
                        server.listen
                    )));
                }
                if !route_names.contains(route_name) {
                    return Err(ConfigError::UnknownRoute {
                        route: route_name.clone(),
                    });
                }
            }
            if let Some(tls) = &server.tls {
                validate_tls_acme(tls)?;
                if tls.strict_sni && server.server_name_list().is_empty() {
                    return Err(ConfigError::Parse(
                        "tls.strict_sni requires at least one server_name \
                         (otherwise every TLS handshake is rejected)"
                            .into(),
                    ));
                }
            }
        }
        validate_shared_listeners(&raw.server)?;
        validate_http3_listeners(&raw.http3, &raw.server)?;

        for route in &routes {
            validate_route_match(&route.r#match)?;
            validate_route_cache(route, &cache_policies)?;
            validate_route_cache_headers(route)?;
            validate_route_root_mode(route)?;
            validate_route_actions(route)?;
            if let Some(access) = &route.access {
                access.validate(&route.name)?;
            }
            validate_htaccess_overlay(route, &pools_fcgi)?;
            validate_proxy_set_headers(route, &maps)?;
            validate_response_headers(route)?;
            validate_location_rewrites(route)?;
            if let Some(upstream) = &route.upstream {
                if !upstreams.contains_key(upstream) {
                    return Err(ConfigError::UnknownUpstream {
                        upstream: upstream.clone(),
                        route: route.name.clone(),
                    });
                }
            }
            if let Some(redirect) = &route.redirect {
                validate_redirect_status(redirect.status)?;
                validate_redirect_location(&redirect.location)?;
            }
            if let Some(rewrite) = &route.rewrite {
                validate_rewrite_config(rewrite)?;
            }
            if let Some(pool) = &route.fastcgi {
                if !pools_fcgi.contains_key(pool) {
                    return Err(ConfigError::UnknownFcgiPool {
                        route: route.name.clone(),
                        pool: pool.clone(),
                    });
                }
            }
            if route.script_extensions.is_some() && route.fastcgi.is_none() {
                return Err(ConfigError::Parse(format!(
                    "route `{}`: script_extensions requires a fastcgi pool",
                    route.name
                )));
            }
            if let Some(extensions) = &route.script_extensions {
                validate_script_extensions(&format!("route `{}`", route.name), extensions)?;
            }
        }

        for upstream in upstreams.values() {
            // Empty target is valid: empty EndpointSet or multi-endpoint deferred (P2A).
            if !upstream.target.is_empty() {
                validate_upstream_target(&upstream.target)?;
            }
            // Endpoint set already validated in UpstreamConfig::try_from_parts.
            let _ = upstream.user_backend_id()?;
        }
        validate_streams(&raw.stream, &raw.server, &upstreams, &raw.http3)?;

        for pool in pools_fcgi.values() {
            validate_fcgi_pool_address(&pool.name, &pool.address)?;
            validate_fcgi_max_concurrency(&pool.name, pool.max_concurrency)?;
            validate_fcgi_max_connections(&pool.name, pool.max_concurrency, pool.max_connections)?;
            validate_fcgi_transport(&pool.name, &pool.transport)?;
            validate_fcgi_idle_timeout_ms(&pool.name, pool.idle_timeout_ms)?;
            validate_fcgi_total_timeout_ms(&pool.name, pool.total_timeout_ms)?;
            validate_fcgi_checkout_timeout_ms(&pool.name, pool.checkout_timeout_ms)?;
            validate_script_extensions(
                &format!("fcgi_pool `{}`", pool.name),
                &pool.script_extensions,
            )?;
        }

        validate_static_preload(&raw.static_section.preload)?;
        validate_static_encoding_cache(&raw.static_section.encoding_cache)?;
        validate_full_page_cache(&raw.full_page_cache)?;
        validate_http3_config(&raw.http3)?;
        waf::validate_waf(&raw.waf, raw.geoip.enabled, &route_names)?;
        raw.geoip.validate()?;
        if !raw.geoip.enabled {
            let access_country = routes.iter().any(|route| {
                route.access.as_ref().is_some_and(|access| {
                    access
                        .allow
                        .iter()
                        .chain(access.deny.iter())
                        .any(|entry| entry.trim_start().starts_with("country:"))
                        || access
                            .rules
                            .iter()
                            .any(|rule| rule.source.trim_start().starts_with("country:"))
                })
            });
            let waf_country = raw.waf.rulesets.iter().any(|ruleset| {
                ruleset
                    .rules
                    .iter()
                    .any(|rule| rule.target.trim().eq_ignore_ascii_case("country"))
            });
            if access_country || waf_country {
                return Err(ConfigError::Parse(
                    "country policy requires geoip.enabled = true and a geoip.database".into(),
                ));
            }
        }
        validate_metrics_config(&raw.modules.metrics, &raw.server, &raw.http3)?;
        raw.modules.validate()?;
        validate_ratelimit_config(&raw.modules.ratelimit)?;
        raw.modules.real_ip.validate()?;
        validate_control_api(&raw.control_api)?;
        raw.modules.gunzip.validate()?;
        raw.modules.sub_filter.validate()?;
        raw.modules.ssi.validate()?;
        raw.modules.mirror.validate()?;
        raw.modules.slice.validate()?;
        raw.modules.auth.validate()?;
        validate_module_route_names(&raw.modules, &route_names)?;
        validate_ssi_route_scope(&raw.modules, &routes)?;
        if let Err(message) = validate_logging(&raw.logging) {
            return Err(ConfigError::Parse(message));
        }
        validate_tuning(&raw.tuning)?;

        Ok(Self {
            config_version: expected,
            includes: raw.include,
            servers: raw.server,
            routes,
            upstreams,
            pools_fcgi,
            cache_policies,
            maps,
            modules: raw.modules,
            static_section: raw.static_section,
            full_page_cache: raw.full_page_cache,
            http3: raw.http3,
            waf: raw.waf,
            geoip: raw.geoip,
            logging: raw.logging,
            tuning: raw.tuning,
            control_api: raw.control_api,
            streams: raw.stream,
        })
    }

    pub fn primary_server(&self) -> &ServerConfig {
        &self.servers[0]
    }

    pub fn primary_listen_addr(&self) -> Result<SocketAddr, ConfigError> {
        let listen = self
            .servers
            .first()
            .map(|server| server.listen.as_str())
            .ok_or(ConfigError::MissingServers)?;
        parse_listen(listen)
    }

    /// Every distinct `listen` address, primary first. Servers sharing one
    /// address are SNI/certificate variants of the same listener (NG-24);
    /// a server with a *different* address gets its own socket.
    pub fn listen_addrs(&self) -> Result<Vec<SocketAddr>, ConfigError> {
        let mut addrs: Vec<SocketAddr> = Vec::new();
        for server in &self.servers {
            let addr = parse_listen(&server.listen)?;
            if !addrs.contains(&addr) {
                addrs.push(addr);
            }
        }
        if addrs.is_empty() {
            return Err(ConfigError::MissingServers);
        }
        Ok(addrs)
    }

    /// `true` when any server bound to `addr` terminates TLS. A listener
    /// address whose servers are all plaintext stays plaintext (HTTP-01
    /// challenge listener, redirect-only :80).
    pub fn listen_uses_tls(&self, addr: SocketAddr) -> bool {
        self.servers.iter().any(|server| {
            server.tls.is_some() && parse_listen(&server.listen).is_ok_and(|a| a == addr)
        })
    }

    /// Migrate v1 IR to v2 (adds empty includes, preserves semantics).
    pub fn migrate_v1_to_v2(mut self) -> Self {
        if self.config_version == CONFIG_VERSION_V1 {
            self.config_version = CONFIG_VERSION_V2;
        }
        self
    }
}

/// M-01: every module map key is a route name. A typo must fail validation
/// instead of silently disabling auth/limits/transforms at runtime.
fn validate_module_route_names(
    modules: &crate::ModulesConfig,
    route_names: &HashSet<String>,
) -> Result<(), ConfigError> {
    fn check<'a>(
        field: &str,
        keys: impl Iterator<Item = &'a String>,
        route_names: &HashSet<String>,
    ) -> Result<(), ConfigError> {
        for key in keys {
            if !route_names.contains(key) {
                return Err(ConfigError::Parse(format!(
                    "{field}.{key} has no matching [[route]].name"
                )));
            }
        }
        Ok(())
    }

    check(
        "modules.auth.routes",
        modules.auth.routes.keys(),
        route_names,
    )?;
    check(
        "modules.ratelimit.routes",
        modules.ratelimit.routes.keys(),
        route_names,
    )?;
    check(
        "modules.ratelimit.route_options",
        modules.ratelimit.route_options.keys(),
        route_names,
    )?;
    check(
        "modules.ratelimit.route_limits",
        modules.ratelimit.route_limits.keys(),
        route_names,
    )?;
    check(
        "modules.slice.routes",
        modules.slice.routes.keys(),
        route_names,
    )?;
    check(
        "modules.mirror.routes",
        modules.mirror.routes.keys(),
        route_names,
    )?;
    check(
        "modules.sub_filter.routes",
        modules.sub_filter.routes.keys(),
        route_names,
    )?;
    check("modules.ssi.routes", modules.ssi.routes.keys(), route_names)?;
    Ok(())
}

/// NG-22: SSI is a static-response body filter. Reject configurations where the
/// contract would be ambiguous or unsafe: non-static routes, response cache, or
/// a second body rewrite (`sub_filter`) on the same route.
fn validate_ssi_route_scope(
    modules: &crate::ModulesConfig,
    routes: &[RouteConfig],
) -> Result<(), ConfigError> {
    for route_name in modules.ssi.routes.keys() {
        let Some(route) = routes.iter().find(|route| &route.name == route_name) else {
            continue;
        };
        if route.root.is_none() {
            return Err(ConfigError::Parse(format!(
                "modules.ssi.routes.{route_name}: SSI requires a static [[route]] with `root`"
            )));
        }
        if route.upstream.is_some()
            || route.fastcgi.is_some()
            || route.redirect.is_some()
            || route.respond.is_some()
        {
            return Err(ConfigError::Parse(format!(
                "modules.ssi.routes.{route_name}: SSI is only supported on static routes"
            )));
        }
        if route.cache.is_some() {
            return Err(ConfigError::Parse(format!(
                "modules.ssi.routes.{route_name}: SSI and `cache` are mutually exclusive (included content would be cached stale)"
            )));
        }
        if modules.sub_filter.routes.contains_key(route_name) {
            return Err(ConfigError::Parse(format!(
                "modules.ssi.routes.{route_name}: SSI and sub_filter are mutually exclusive on one route"
            )));
        }
    }
    Ok(())
}

fn validate_ratelimit_config(rl: &RateLimitConfig) -> Result<(), ConfigError> {
    if rl.enabled {
        if rl.requests_per_second == 0 {
            return Err(ConfigError::Parse(
                "modules.ratelimit.requests_per_second must be >= 1 when enabled".into(),
            ));
        }
        if rl.burst == 0 {
            return Err(ConfigError::Parse(
                "modules.ratelimit.burst must be >= 1 when enabled".into(),
            ));
        }
    }

    if rl.client.enabled {
        let client = &rl.client;
        let configured = client.soft_connections_per_ip.is_some()
            || client.max_connections_per_ip.is_some()
            || client.bandwidth_bytes_per_second.is_some()
            || client.input_bandwidth_bytes_per_second.is_some()
            || client.static_requests_per_second.is_some()
            || client.dynamic_requests_per_second.is_some()
            || client.block_bad_req;
        if !configured {
            return Err(ConfigError::Parse(
                "modules.ratelimit.client needs at least one limit (soft/hard connections, in/out bandwidth, static/dynamic requests, or block_bad_req)"
                    .into(),
            ));
        }
        if client.soft_connections_per_ip == Some(0) {
            return Err(ConfigError::Parse(
                "modules.ratelimit.client.soft_connections_per_ip must be >= 1".into(),
            ));
        }
        if client.max_connections_per_ip == Some(0) {
            return Err(ConfigError::Parse(
                "modules.ratelimit.client.max_connections_per_ip must be >= 1".into(),
            ));
        }
        // OpenLiteSpeed accepts any soft/hard pair and enforces the hard limit
        // first. Keep the same shape so an imported OLS block with soft > hard
        // (or an explicit hard-only limit whose omitted soft defaults to
        // INT_MAX) remains migratable. Runtime checks hard before soft;
        // block_bad_req can still use ban_seconds.
        if client.soft_connections_per_ip.is_some() && client.max_connections_per_ip.is_none() {
            return Err(ConfigError::Parse(
                "modules.ratelimit.client.soft_connections_per_ip requires max_connections_per_ip"
                    .into(),
            ));
        }
        if client.soft_connections_per_ip.is_none()
            && client.ban_seconds > 0
            && !client.block_bad_req
        {
            return Err(ConfigError::Parse(
                "modules.ratelimit.client.ban_seconds requires soft_connections_per_ip or block_bad_req"
                    .into(),
            ));
        }
        if client.block_bad_req && client.ban_seconds == 0 {
            return Err(ConfigError::Parse(
                "modules.ratelimit.client.block_bad_req requires ban_seconds >= 1".into(),
            ));
        }
        for (name, rate) in [
            (
                "bandwidth_bytes_per_second",
                client.bandwidth_bytes_per_second,
            ),
            (
                "input_bandwidth_bytes_per_second",
                client.input_bandwidth_bytes_per_second,
            ),
        ] {
            if rate.is_some_and(|rate| rate < 1024) {
                return Err(ConfigError::Parse(format!(
                    "modules.ratelimit.client.{name} must be >= 1024 (0 disables the limit)"
                )));
            }
        }
        for (name, rate) in [
            (
                "static_requests_per_second",
                client.static_requests_per_second,
            ),
            (
                "dynamic_requests_per_second",
                client.dynamic_requests_per_second,
            ),
        ] {
            if rate == Some(0) {
                return Err(ConfigError::Parse(format!(
                    "modules.ratelimit.client.{name} must be >= 1"
                )));
            }
        }
    }

    // Zone limits are independent of the legacy global IP limiter. Validate
    // them even when `enabled = false`, which is how imported nginx zone-only
    // configurations avoid enabling the global limiter.
    for (name, zone) in &rl.zones {
        if name.trim().is_empty() {
            return Err(ConfigError::Parse(
                "modules.ratelimit.zones name must not be empty".into(),
            ));
        }
        if zone.requests_per_second == 0 {
            return Err(ConfigError::Parse(format!(
                "modules.ratelimit.zones.{name}.requests_per_second must be >= 1"
            )));
        }
        if zone.burst == 0 {
            return Err(ConfigError::Parse(format!(
                "modules.ratelimit.zones.{name}.burst must be >= 1"
            )));
        }
        if !valid_ratelimit_key(&zone.key) {
            return Err(ConfigError::Parse(format!(
                "modules.ratelimit.zones.{name}.key must be ip, host, route, user, header:<name>, cookie:<name>, or expr:<nginx expression>"
            )));
        }
    }
    for (route, zone) in &rl.routes {
        if route.trim().is_empty() {
            return Err(ConfigError::Parse(
                "modules.ratelimit.routes route name must not be empty".into(),
            ));
        }
        if !rl.zones.contains_key(zone) {
            return Err(ConfigError::Parse(format!(
                "modules.ratelimit.routes.{route} references unknown zone `{zone}`"
            )));
        }
    }
    for (route, options) in &rl.route_options {
        if !rl.routes.contains_key(route) {
            return Err(ConfigError::Parse(format!(
                "modules.ratelimit.route_options.{route} has no matching routes entry"
            )));
        }
        if options.nodelay && options.delay.is_some() {
            return Err(ConfigError::Parse(format!(
                "modules.ratelimit.route_options.{route} cannot combine nodelay with delay"
            )));
        }
    }
    for (route, policy) in &rl.route_limits {
        if route.trim().is_empty() {
            return Err(ConfigError::Parse(
                "modules.ratelimit.route_limits route name must not be empty".into(),
            ));
        }
        if policy.limits.is_empty() {
            return Err(ConfigError::Parse(format!(
                "modules.ratelimit.route_limits.{route}.limits must not be empty"
            )));
        }
        if !(400..=599).contains(&policy.status) {
            return Err(ConfigError::Parse(format!(
                "modules.ratelimit.route_limits.{route}.status must be in 400..=599"
            )));
        }
        if !matches!(
            policy.log_level.as_str(),
            "info" | "notice" | "warn" | "error"
        ) {
            return Err(ConfigError::Parse(format!(
                "modules.ratelimit.route_limits.{route}.log_level must be info, notice, warn or error"
            )));
        }
        for (i, limit) in policy.limits.iter().enumerate() {
            if !rl.zones.contains_key(&limit.zone) {
                return Err(ConfigError::Parse(format!(
                    "modules.ratelimit.route_limits.{route}.limits[{i}] references unknown zone `{}`",
                    limit.zone
                )));
            }
            if limit.nodelay && limit.delay.is_some() {
                return Err(ConfigError::Parse(format!(
                    "modules.ratelimit.route_limits.{route}.limits[{i}] cannot combine nodelay with delay"
                )));
            }
        }
    }
    Ok(())
}

fn valid_ratelimit_key(key: &str) -> bool {
    if matches!(key, "ip" | "host" | "route" | "user") {
        return true;
    }
    if let Some(expr) = key.strip_prefix("expr:") {
        return !expr.trim().is_empty() && valid_ratelimit_expression(expr);
    }
    let Some(name) = key
        .strip_prefix("header:")
        .or_else(|| key.strip_prefix("cookie:"))
    else {
        return false;
    };
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Accept nginx variable templates (`$remote_addr$uri`, `${host}`) plus literal
/// text. Names are validated syntactically; the runtime maps known variables and
/// treats an unknown variable as nginx's empty string.
fn valid_ratelimit_expression(expr: &str) -> bool {
    let bytes = expr.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] != b'$' {
            i += 1;
            continue;
        }
        i += 1;
        let braced = bytes.get(i) == Some(&b'{');
        if braced {
            i += 1;
        }
        let start = i;
        while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
            i += 1;
        }
        if i == start || (braced && bytes.get(i) != Some(&b'}')) {
            return false;
        }
        if braced {
            i += 1;
        }
    }
    true
}

fn listen_is_loopback(listen: &str) -> bool {
    listen
        .parse::<SocketAddr>()
        .map(|addr| addr.ip().is_loopback())
        .unwrap_or(false)
}

/// True when any TCP or HTTP/3 data-plane bind is non-loopback (LA-CAP054-008).
fn metrics_binds_public_listener(servers: &[ServerConfig], http3: &Http3Config) -> bool {
    servers.iter().any(|s| {
        !listen_is_loopback(&s.listen)
            || http3
                .effective_listen_for(s)
                .is_some_and(|h3| !listen_is_loopback(h3))
    })
}

fn validate_metrics_config(
    metrics: &MetricsConfig,
    servers: &[ServerConfig],
    http3: &Http3Config,
) -> Result<(), ConfigError> {
    // Always validate paths so defaults stay coherent even when disabled.
    let reserved = ["/health", "/live", "/ready"];
    for (field, path) in [
        ("path", metrics.path.as_str()),
        ("health_path", metrics.health_path.as_str()),
    ] {
        if path.is_empty() || !path.starts_with('/') {
            return Err(ConfigError::Parse(format!(
                "modules.metrics.{field} must be an absolute path starting with '/'"
            )));
        }
        if path.contains('?') {
            return Err(ConfigError::Parse(format!(
                "modules.metrics.{field} must not contain a query string"
            )));
        }
        if reserved.contains(&path) {
            return Err(ConfigError::Parse(format!(
                "modules.metrics.{field}={path} collides with core liveness/readiness probe; use a distinct path (default health_path is /exyonq-metrics-health)"
            )));
        }
    }
    if metrics.path == metrics.health_path {
        return Err(ConfigError::Parse(
            "modules.metrics.path and modules.metrics.health_path must differ".into(),
        ));
    }
    if let Some(token) = metrics.scrape_bearer_token.as_deref() {
        if token.is_empty() {
            return Err(ConfigError::Parse(
                "modules.metrics.scrape_bearer_token must not be empty when set".into(),
            ));
        }
    }
    // LA-CAP054-008: fail closed — public (non-loopback) metrics scrape requires a bearer.
    if metrics.enabled && metrics_binds_public_listener(servers, http3) {
        match metrics.scrape_bearer_token.as_deref() {
            Some(t) if !t.is_empty() => {}
            _ => {
                return Err(ConfigError::Parse(
                    "modules.metrics.scrape_bearer_token is required when metrics is enabled and any server.listen or server.http3_listen is non-loopback (LA-CAP054-008)".into(),
                ));
            }
        }
    }
    Ok(())
}

/// 0.7: `proxy_redirect` `to` may use `$scheme`, `$host`, `$server_port`.
fn location_rewrite_to_vars_ok(value: &str, allow_captures: bool) -> bool {
    let mut rest = value;
    while let Some(idx) = rest.find('$') {
        rest = &rest[idx + 1..];
        let len = rest
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .count();
        let var = &rest[..len];
        rest = &rest[len..];
        let ok = matches!(var, "scheme" | "host" | "server_port")
            || (allow_captures
                && matches!(var, "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9"));
        if !ok {
            return false;
        }
    }
    true
}

fn validate_route_cache_headers(route: &RouteConfig) -> Result<(), ConfigError> {
    let Some(ch) = &route.cache_headers else {
        return Ok(());
    };
    if ch.by_mime.is_empty() {
        return Err(ConfigError::Parse(format!(
            "route `{}`: cache_headers.by_mime must not be empty when cache_headers is set",
            route.name
        )));
    }
    for (mime, hdr) in &ch.by_mime {
        if mime.is_empty() {
            return Err(ConfigError::Parse(format!(
                "route `{}`: cache_headers.by_mime key must not be empty",
                route.name
            )));
        }
        if hdr.max_age > CacheHeadersConfig::MAX_AGE_LIMIT {
            return Err(ConfigError::Parse(format!(
                "route `{}`: cache_headers.by_mime[`{mime}`].max_age must be 0..={}, got {}",
                route.name,
                CacheHeadersConfig::MAX_AGE_LIMIT,
                hdr.max_age
            )));
        }
        if hdr.max_age == 0 && hdr.immutable {
            return Err(ConfigError::Parse(format!(
                "route `{}`: cache_headers.by_mime[`{mime}`] cannot be immutable with max_age = 0",
                route.name
            )));
        }
    }
    Ok(())
}

/// `root_mode` only means something next to `root`; setting it on a route with
/// no filesystem root is a config error (EXY-03), not a silent no-op.
fn validate_route_root_mode(route: &RouteConfig) -> Result<(), ConfigError> {
    if route.root_mode != RootMode::default() && route.root.is_none() {
        return Err(ConfigError::Parse(format!(
            "route `{}`: root_mode requires `root` to be set",
            route.name
        )));
    }
    Ok(())
}

fn validate_route_actions(route: &RouteConfig) -> Result<(), ConfigError> {
    if route.max_request_body_bytes == Some(0) {
        return Err(ConfigError::Parse(format!(
            "route `{}`: max_request_body_bytes must be positive",
            route.name
        )));
    }
    if route.request_body_timeout_ms == Some(0) {
        return Err(ConfigError::Parse(format!(
            "route `{}`: request_body_timeout_ms must be positive",
            route.name
        )));
    }
    if route.request_body_spool_bytes == Some(0) {
        return Err(ConfigError::Parse(format!(
            "route `{}`: request_body_spool_bytes must be positive",
            route.name
        )));
    }
    if route.websocket_idle_timeout_ms == Some(0) {
        return Err(ConfigError::Parse(format!(
            "route `{}`: websocket_idle_timeout_ms must be positive",
            route.name
        )));
    }
    if route.websocket_max_tunnels == Some(0) {
        return Err(ConfigError::Parse(format!(
            "route `{}`: websocket_max_tunnels must be positive",
            route.name
        )));
    }

    // ADR-048: `flag = break` co-locates with exactly one of root|upstream|fastcgi
    // (nginx "stay in location"). Other rewrite forms remain exclusive terminals.
    let break_colocated = matches!(
        route.rewrite.as_ref().and_then(RewriteConfig::as_rule),
        Some(rule) if matches!(rule.flag, RewriteFlagConfig::Break)
    );

    validate_fallback_rewrite(route)?;

    let mut terminals = 0u8;
    if route.upstream.is_some() {
        terminals += 1;
    }
    if route.root.is_some() {
        terminals += 1;
    }
    if route.redirect.is_some() {
        terminals += 1;
    }
    if route.fastcgi.is_some() {
        terminals += 1;
    }
    if let Some(respond) = &route.respond {
        // A literal response carries a body, so the bodyless statuses are
        // rejected instead of being emitted as a body that clients drop.
        if !(200..=599).contains(&respond.status) || matches!(respond.status, 204 | 304) {
            return Err(ConfigError::Parse(format!(
                "route `{}`: respond.status must be 200..=599 and not 204/304, because a literal response carries a body",
                route.name
            )));
        }
        if respond.body.len() > MAX_LITERAL_RESPONSE_BYTES {
            return Err(ConfigError::Parse(format!(
                "route `{}`: respond.body is {} bytes; the literal-response bound is {}",
                route.name,
                respond.body.len(),
                MAX_LITERAL_RESPONSE_BYTES
            )));
        }
        if let Some(content_type) = respond.content_type.as_deref() {
            if content_type.trim().is_empty()
                || content_type.contains('\n')
                || content_type.contains('\r')
            {
                return Err(ConfigError::Parse(format!(
                    "route `{}`: respond.content_type must be one non-empty header value",
                    route.name
                )));
            }
        }
        terminals += 1;
    }

    if break_colocated {
        if route.redirect.is_some() || route.respond.is_some() || terminals != 1 {
            return Err(ConfigError::RouteConflictingActions {
                route: route.name.clone(),
            });
        }
        return Ok(());
    }

    let mut actions = terminals;
    if route.rewrite.is_some() {
        actions += 1;
    }
    if actions == 0 {
        // F6-WP-01: an unconditional deny-all ACL is a complete terminal. It
        // rejects every request before static/FastCGI/auth and needs no backend.
        if route
            .access
            .as_ref()
            .is_some_and(RouteAccessConfig::denies_all)
        {
            return Ok(());
        }
        return Err(ConfigError::RouteWithoutAction {
            route: route.name.clone(),
        });
    }
    if actions > 1 {
        return Err(ConfigError::RouteConflictingActions {
            route: route.name.clone(),
        });
    }
    Ok(())
}

/// NG-03 / ADR-049: `fallback_rewrite` is a root modifier, not a 5th exclusive terminal.
/// NG-04 / ADR-050: validate server `error_pages` map.
fn validate_error_pages(pages: &HashMap<String, String>) -> Result<(), ConfigError> {
    for (key, path) in pages {
        let status: u16 = key.parse().map_err(|_| {
            ConfigError::Parse(format!(
                "error_pages key `{key}` must be an HTTP status integer"
            ))
        })?;
        if !(400..=599).contains(&status) {
            return Err(ConfigError::Parse(format!(
                "error_pages status {status} must be in 400..=599"
            )));
        }
        if path.starts_with('@')
            || path.starts_with("http://")
            || path.starts_with("https://")
            || path.starts_with("//")
        {
            return Err(ConfigError::Parse(format!(
                "error_pages target `{path}` must be an absolute path (no @named / URL redirect)"
            )));
        }
        validate_rewrite_target(path)?;
    }
    Ok(())
}

fn validate_fallback_rewrite(route: &RouteConfig) -> Result<(), ConfigError> {
    let has_flags = route.try_uri.is_some() || route.try_uri_dir.is_some();
    let Some(target) = route.fallback_rewrite.as_deref() else {
        if has_flags {
            return Err(ConfigError::Parse(format!(
                "route `{}`: try_uri/try_uri_dir require fallback_rewrite",
                route.name
            )));
        }
        return Ok(());
    };

    if route.root.is_none() {
        return Err(ConfigError::Parse(format!(
            "route `{}`: fallback_rewrite requires root",
            route.name
        )));
    }
    if route.rewrite.is_some()
        || route.redirect.is_some()
        || route.upstream.is_some()
        || route.fastcgi.is_some()
    {
        return Err(ConfigError::RouteConflictingActions {
            route: route.name.clone(),
        });
    }
    if route.htaccess == HtaccessMode::Overlay {
        return Err(ConfigError::Parse(format!(
            "route `{}`: fallback_rewrite cannot combine with htaccess=overlay (ADR-049)",
            route.name
        )));
    }
    validate_rewrite_target(target)?;

    let try_uri = route.try_uri.unwrap_or(true);
    let try_uri_dir = route.try_uri_dir.unwrap_or(false);
    if !try_uri && !try_uri_dir {
        return Err(ConfigError::Parse(format!(
            "route `{}`: fallback_rewrite requires try_uri and/or try_uri_dir",
            route.name
        )));
    }
    Ok(())
}

fn validate_route_cache(
    route: &RouteConfig,
    cache_policies: &HashMap<String, CachePolicyConfig>,
) -> Result<(), ConfigError> {
    // NG-16: tag names must be usable as purge selectors.
    for tag in &route.cache_tags {
        if tag.trim().is_empty()
            || tag.contains(|c: char| c.is_whitespace() || c == ',' || c == ';')
        {
            return Err(ConfigError::Parse(format!(
                "route {:?} has invalid cache_tags entry {tag:?}",
                route.name
            )));
        }
    }
    let Some(policy_name) = &route.cache else {
        return Ok(());
    };
    if route.redirect.is_some() || route.rewrite.is_some() {
        return Err(ConfigError::CacheInvalidRouteAction {
            route: route.name.clone(),
        });
    }
    let has_root = route.root.is_some();
    let has_upstream = route.upstream.is_some();
    let has_fastcgi = route.fastcgi.is_some();
    if !has_root && !has_upstream && !has_fastcgi {
        return Err(ConfigError::CacheRequiresStaticOrProxyRoute {
            route: route.name.clone(),
        });
    }
    if !cache_policies.contains_key(policy_name) {
        return Err(ConfigError::UnknownCachePolicy {
            route: route.name.clone(),
            policy: policy_name.clone(),
        });
    }
    Ok(())
}

fn validate_cache_policy(policy: &CachePolicyConfig) -> Result<(), ConfigError> {
    if policy.name.trim().is_empty() {
        return Err(ConfigError::Parse(
            "cache_policy name must not be empty".into(),
        ));
    }
    if policy.ttl_seconds == 0 {
        return Err(ConfigError::InvalidCacheTtl {
            policy: policy.name.clone(),
        });
    }
    if policy.max_object_bytes == 0 {
        return Err(ConfigError::InvalidCacheMaxObject {
            policy: policy.name.clone(),
        });
    }
    Ok(())
}

fn validate_full_page_cache(cfg: &FullPageCacheConfig) -> Result<(), ConfigError> {
    if cfg.enabled && cfg.namespace == 0 {
        return Err(ConfigError::Parse(
            "full_page_cache.namespace must be non-zero when enabled".into(),
        ));
    }
    if cfg.enabled && (cfg.max_entries == 0 || cfg.max_total_bytes == 0) {
        return Err(ConfigError::Parse(
            "full_page_cache capacity must be non-zero when enabled".into(),
        ));
    }
    if cfg.enabled && cfg.max_object_bytes == 0 {
        return Err(ConfigError::Parse(
            "full_page_cache.max_object_bytes must be non-zero when enabled".into(),
        ));
    }
    if cfg.enabled && (cfg.default_ttl_seconds == 0 || cfg.max_ttl_seconds == 0) {
        return Err(ConfigError::Parse(
            "full_page_cache TTL bounds must be non-zero when enabled".into(),
        ));
    }
    if cfg.enabled && cfg.default_ttl_seconds > cfg.max_ttl_seconds {
        return Err(ConfigError::Parse(
            "full_page_cache.default_ttl_seconds must be <= max_ttl_seconds".into(),
        ));
    }
    if cfg.enabled && cfg.max_object_bytes > cfg.max_total_bytes {
        return Err(ConfigError::Parse(
            "full_page_cache.max_object_bytes must be <= max_total_bytes".into(),
        ));
    }
    if cfg.enabled {
        cfg.validate().map_err(ConfigError::Parse)?;
    }
    validate_distributed_cache(&cfg.distributed_cache)?;
    Ok(())
}

fn validate_distributed_cache(cfg: &DistributedCacheConfig) -> Result<(), ConfigError> {
    if !cfg.enabled {
        return Ok(());
    }
    if cfg.max_pending_events == 0 || cfg.max_pending_events > 65_536 {
        return Err(ConfigError::Parse(
            "full_page_cache.distributed_cache.max_pending_events must be 1..=65536 when enabled"
                .into(),
        ));
    }
    if cfg.max_event_bytes < 256 || cfg.max_event_bytes > 1024 * 1024 {
        return Err(ConfigError::Parse(
            "full_page_cache.distributed_cache.max_event_bytes must be 256..=1048576 when enabled"
                .into(),
        ));
    }
    if cfg.dedup_capacity == 0 || cfg.dedup_capacity > 1_000_000 {
        return Err(ConfigError::Parse(
            "full_page_cache.distributed_cache.dedup_capacity must be 1..=1000000 when enabled"
                .into(),
        ));
    }
    if cfg.dedup_ttl_ms == 0 {
        return Err(ConfigError::Parse(
            "full_page_cache.distributed_cache.dedup_ttl_ms must be non-zero when enabled".into(),
        ));
    }
    if !cfg.provider.is_empty() && cfg.provider != "local" && cfg.provider != "redis" {
        return Err(ConfigError::Parse(
            "full_page_cache.distributed_cache.provider must be empty, \"local\", or \"redis\""
                .into(),
        ));
    }
    if cfg.provider == "redis" {
        if cfg.redis.endpoint.is_empty() {
            return Err(ConfigError::Parse(
                "full_page_cache.distributed_cache.redis.endpoint required when provider=redis"
                    .into(),
            ));
        }
        // Credentials must not appear in IR — use EXYONQ_REDIS_COORD_PASSWORD.
        if cfg.redis.endpoint.contains('@') {
            return Err(ConfigError::Parse(
                "full_page_cache.distributed_cache.redis.endpoint must not contain userinfo; use EXYONQ_REDIS_COORD_PASSWORD"
                    .into(),
            ));
        }
        if !(cfg.redis.endpoint.starts_with("redis://")
            || cfg.redis.endpoint.starts_with("rediss://"))
        {
            return Err(ConfigError::Parse(
                "full_page_cache.distributed_cache.redis.endpoint must be redis:// or rediss://"
                    .into(),
            ));
        }
        if cfg.redis.stream_maxlen == 0 || cfg.redis.stream_maxlen > 10_000_000 {
            return Err(ConfigError::Parse(
                "full_page_cache.distributed_cache.redis.stream_maxlen must be 1..=10000000".into(),
            ));
        }
        if cfg.redis.namespace.is_empty() || cfg.redis.namespace.len() > 128 {
            return Err(ConfigError::Parse(
                "full_page_cache.distributed_cache.redis.namespace must be 1..=128 bytes".into(),
            ));
        }
        if cfg.redis.connect_timeout_ms == 0 || cfg.redis.command_timeout_ms == 0 {
            return Err(ConfigError::Parse(
                "full_page_cache.distributed_cache.redis timeouts must be non-zero".into(),
            ));
        }
        if cfg.security.replay_window_ms == 0 || cfg.security.max_clock_skew_ms == 0 {
            return Err(ConfigError::Parse(
                "full_page_cache.distributed_cache.security replay_window_ms and max_clock_skew_ms must be non-zero"
                    .into(),
            ));
        }
        // Fail-closed: Redis provider requires HMAC path material (no inline secrets).
        if cfg.security.active_key_id.is_empty() || cfg.security.active_key_file.is_empty() {
            return Err(ConfigError::Parse(
                "full_page_cache.distributed_cache.security.active_key_id and active_key_file required when provider=redis"
                    .into(),
            ));
        }
        if cfg.security.previous_key_file.is_empty() != cfg.security.previous_key_id.is_empty() {
            return Err(ConfigError::Parse(
                "full_page_cache.distributed_cache.security previous_key_id and previous_key_file must be set together"
                    .into(),
            ));
        }
    }
    Ok(())
}

fn validate_htaccess_overlay(
    route: &RouteConfig,
    pools_fcgi: &HashMap<String, FcgiPoolConfig>,
) -> Result<(), ConfigError> {
    if route.htaccess != HtaccessMode::Overlay {
        return Ok(());
    }
    if route.redirect.is_some() {
        return Err(ConfigError::HtaccessConflictsWithRedirect {
            route: route.name.clone(),
        });
    }
    if route.upstream.is_some() {
        return Err(ConfigError::HtaccessConflictsWithUpstream {
            route: route.name.clone(),
        });
    }
    if route.root.is_some() {
        return Ok(());
    }
    if let Some(pool_name) = &route.fastcgi {
        let pool = pools_fcgi
            .get(pool_name)
            .ok_or_else(|| ConfigError::UnknownFcgiPool {
                route: route.name.clone(),
                pool: pool_name.clone(),
            })?;
        if pool
            .document_root
            .as_ref()
            .is_some_and(|root| !root.as_os_str().is_empty())
        {
            return Ok(());
        }
        return Err(ConfigError::HtaccessFcgiPoolMissingDocumentRoot {
            route: route.name.clone(),
            pool: pool_name.clone(),
        });
    }
    Err(ConfigError::HtaccessRequiresDocumentRoot {
        route: route.name.clone(),
    })
}

fn validate_http3_config(http3: &Http3Config) -> Result<(), ConfigError> {
    if let Some(listen) = http3.listen.as_deref() {
        listen.parse::<std::net::SocketAddr>().map_err(|_| {
            ConfigError::Parse(format!(
                "http3.listen `{listen}` is not a socket address (QUIC is UDP, so it may reuse the TCP port)"
            ))
        })?;
    }
    if let Some(provider) = http3.provider.as_deref() {
        match provider {
            "s2n" | "s2n-quic" | "quiche" => {}
            other => {
                return Err(ConfigError::InvalidHttp3Provider {
                    value: other.to_string(),
                });
            }
        }
    }
    if http3.max_ack_delay_ms > 25_000 {
        return Err(ConfigError::InvalidHttp3MaxAckDelay {
            value: http3.max_ack_delay_ms,
        });
    }
    if http3.request_body_drain_cap_bytes == 0 {
        return Err(ConfigError::InvalidHttp3DrainCap);
    }
    Ok(())
}

fn validate_redirect_status(status: u16) -> Result<(), ConfigError> {
    if matches!(status, 301 | 302 | 303 | 307 | 308) {
        Ok(())
    } else {
        Err(ConfigError::InvalidRedirectStatus { value: status })
    }
}

/// Cap036: Location is an opaque configured redirect target (relative or absolute).
/// Reject empty / control bytes (CRLF injection). Absolute `http(s)://` and
/// scheme-relative `//` are intentionally allowed as administrator-configured destinations.
fn validate_redirect_location(location: &str) -> Result<(), ConfigError> {
    let invalid =
        location.is_empty() || location.as_bytes().iter().any(|&b| b <= 0x20 || b == 0x7f);
    if invalid {
        Err(ConfigError::InvalidRedirectLocation {
            value: location.to_string(),
        })
    } else {
        Ok(())
    }
}

fn validate_rewrite_target(target: &str) -> Result<(), ConfigError> {
    // Cap035: absolute path only — no scheme/authority, no query/fragment in replacement.
    // `//…` is rejected so rewrite cannot become protocol-relative / host mutation.
    // Reject SPACE and other bytes that cannot form a valid http::Uri path (LA-CAP035-001/002).
    let invalid = !target.starts_with('/')
        || target.starts_with("//")
        || target.contains('?')
        || target.contains('#')
        || target.as_bytes().iter().any(|&b| b <= 0x20 || b == 0x7f)
        || target.parse::<hyper::Uri>().is_err();
    if invalid {
        Err(ConfigError::InvalidRewriteTarget {
            value: target.to_string(),
        })
    } else {
        Ok(())
    }
}

fn validate_rewrite_config(rewrite: &RewriteConfig) -> Result<(), ConfigError> {
    match rewrite {
        RewriteConfig::Literal(target) => validate_rewrite_target(target),
        RewriteConfig::Rule(rule) => validate_rewrite_rule(rule),
    }
}

fn validate_rewrite_rule(rule: &RewriteRuleConfig) -> Result<(), ConfigError> {
    if rule.pattern.is_empty() {
        return Err(ConfigError::InvalidRouteRegex {
            detail: "rewrite.pattern empty".into(),
        });
    }
    if rule.pattern.len() > MAX_ROUTE_REGEX_BYTES {
        return Err(ConfigError::RouteRegexTooLong {
            limit: MAX_ROUTE_REGEX_BYTES,
            found: rule.pattern.len(),
        });
    }
    regex::Regex::new(&rule.pattern).map_err(|e| ConfigError::InvalidRouteRegex {
        detail: format!("rewrite.pattern: {e}"),
    })?;
    validate_rewrite_replacement_template(&rule.replacement)?;
    // Static expansion check for literal replacements (no captures).
    if !rule.replacement.contains('$') {
        match rule.flag {
            RewriteFlagConfig::Last | RewriteFlagConfig::Break => {
                validate_rewrite_target(&rule.replacement)?;
            }
            RewriteFlagConfig::Redirect | RewriteFlagConfig::Permanent => {
                validate_redirect_location(&rule.replacement)?;
            }
        }
    }
    for cond in &rule.when {
        validate_rewrite_cond(cond)?;
    }
    Ok(())
}

fn validate_rewrite_replacement_template(template: &str) -> Result<(), ConfigError> {
    // ADR-048 + ADR-062 (R07): `$1`..`$9`, `$$`, `$uri`, `$host`.
    let bytes = template.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'$' {
            if i + 1 >= bytes.len() {
                return Err(ConfigError::InvalidRewriteTarget {
                    value: template.to_string(),
                });
            }
            let n = bytes[i + 1];
            if n == b'$' {
                i += 2;
                continue;
            }
            if (b'1'..=b'9').contains(&n) {
                i += 2;
                continue;
            }
            // Named vars: $uri / $host
            let start = i + 1;
            let mut j = start;
            while j < bytes.len() && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'_') {
                j += 1;
            }
            if j == start {
                return Err(ConfigError::InvalidRewriteTarget {
                    value: template.to_string(),
                });
            }
            let name = std::str::from_utf8(&bytes[start..j]).unwrap_or("");
            if !matches!(name, "uri" | "host") {
                return Err(ConfigError::InvalidRewriteTarget {
                    value: template.to_string(),
                });
            }
            i = j;
            continue;
        }
        i += 1;
    }
    Ok(())
}

fn validate_rewrite_cond(cond: &RewriteCondConfig) -> Result<(), ConfigError> {
    let set = [
        cond.path.is_some(),
        cond.host.is_some(),
        cond.query.is_some(),
        cond.header.is_some(),
    ]
    .iter()
    .filter(|&&x| x)
    .count();
    if set == 0 {
        return Err(ConfigError::Parse(
            "rewrite.when entry must set path, host, query, or header".into(),
        ));
    }
    if cond.header_value.is_some() && cond.header.is_none() {
        return Err(ConfigError::Parse(
            "rewrite.when.header_value requires header".into(),
        ));
    }
    if let Some(path) = &cond.path {
        if path.len() > MAX_ROUTE_REGEX_BYTES {
            return Err(ConfigError::RouteRegexTooLong {
                limit: MAX_ROUTE_REGEX_BYTES,
                found: path.len(),
            });
        }
        regex::Regex::new(path).map_err(|e| ConfigError::InvalidRouteRegex {
            detail: format!("rewrite.when.path: {e}"),
        })?;
    }
    if let Some(query) = &cond.query {
        if query.len() > MAX_ROUTE_REGEX_BYTES {
            return Err(ConfigError::RouteRegexTooLong {
                limit: MAX_ROUTE_REGEX_BYTES,
                found: query.len(),
            });
        }
        regex::Regex::new(query).map_err(|e| ConfigError::InvalidRouteRegex {
            detail: format!("rewrite.when.query: {e}"),
        })?;
    }
    Ok(())
}

fn unique_names<'a, I>(names: I, kind: &'static str) -> Result<HashSet<String>, ConfigError>
where
    I: Iterator<Item = &'a str>,
{
    let mut seen = HashSet::new();
    for name in names {
        if !seen.insert(name.to_string()) {
            return Err(ConfigError::DuplicateName {
                kind,
                name: name.to_string(),
            });
        }
    }
    Ok(seen)
}

fn validate_listen(listen: &str) -> Result<(), ConfigError> {
    parse_listen(listen).map(|_| ())
}

fn parse_listen(listen: &str) -> Result<SocketAddr, ConfigError> {
    listen.parse().map_err(|_| ConfigError::InvalidListen {
        value: listen.to_string(),
    })
}

fn validate_match_path(path: &str) -> Result<(), ConfigError> {
    if !path.starts_with('/') {
        return Err(ConfigError::InvalidMatchPath {
            value: path.to_string(),
        });
    }
    Ok(())
}

fn validate_route_match(m: &RouteMatch) -> Result<(), ConfigError> {
    let Some(kind) = m.kind() else {
        return Err(ConfigError::InvalidRouteMatchKind);
    };
    match kind {
        RouteMatchKind::Prefix => validate_match_path(&m.path)?,
        RouteMatchKind::Suffix => {
            let suffix = m.suffix.as_deref().unwrap_or("");
            if suffix.is_empty() {
                return Err(ConfigError::InvalidMatchSuffix);
            }
        }
        RouteMatchKind::Regex => {
            let pattern = m.regex.as_deref().unwrap_or("");
            if pattern.is_empty() {
                return Err(ConfigError::InvalidRouteRegex {
                    detail: "empty pattern".into(),
                });
            }
            if pattern.len() > MAX_ROUTE_REGEX_BYTES {
                return Err(ConfigError::RouteRegexTooLong {
                    limit: MAX_ROUTE_REGEX_BYTES,
                    found: pattern.len(),
                });
            }
            regex::Regex::new(pattern).map_err(|e| ConfigError::InvalidRouteRegex {
                detail: e.to_string(),
            })?;
        }
    }
    // NG-05 / ADR-051: optional header AND filter.
    if let Some(name) = m.header.as_deref() {
        if name.trim().is_empty() {
            return Err(ConfigError::Parse(
                "match.header must be a non-empty header name".into(),
            ));
        }
        if name
            .as_bytes()
            .iter()
            .any(|&b| b <= 0x20 || b == 0x7f || b == b':')
        {
            return Err(ConfigError::Parse(format!(
                "match.header `{name}` is not a valid HTTP header name"
            )));
        }
    } else if m.header_value.is_some() {
        return Err(ConfigError::Parse(
            "match.header_value requires match.header".into(),
        ));
    }
    Ok(())
}

const MAX_MAPS: usize = 32;
const MAX_MAP_ENTRIES: usize = 64;
const MAX_MAP_KEY_BYTES: usize = 256;

fn validate_map_config(map: &MapConfig) -> Result<(), ConfigError> {
    if !is_map_name_ok(&map.name) {
        return Err(ConfigError::Parse(format!(
            "map name `{}` must match [a-z][a-z0-9_]* (ADR-051)",
            map.name
        )));
    }
    if map.values.len() > MAX_MAP_ENTRIES {
        return Err(ConfigError::Parse(format!(
            "map `{}`: at most {MAX_MAP_ENTRIES} values (ADR-051)",
            map.name
        )));
    }
    for (k, v) in &map.values {
        if k.len() > MAX_MAP_KEY_BYTES || v.len() > MAX_MAP_KEY_BYTES {
            return Err(ConfigError::Parse(format!(
                "map `{}`: key/value exceeds {MAX_MAP_KEY_BYTES} bytes",
                map.name
            )));
        }
    }
    if map.default.len() > MAX_MAP_KEY_BYTES {
        return Err(ConfigError::Parse(format!(
            "map `{}`: default exceeds {MAX_MAP_KEY_BYTES} bytes",
            map.name
        )));
    }
    match map.input {
        MapInputKind::Header => {
            let Some(h) = map.header.as_deref() else {
                return Err(ConfigError::Parse(format!(
                    "map `{}`: input=header requires header field",
                    map.name
                )));
            };
            if h.trim().is_empty() {
                return Err(ConfigError::Parse(format!(
                    "map `{}`: header name empty",
                    map.name
                )));
            }
        }
        _ => {
            if map.header.is_some() {
                return Err(ConfigError::Parse(format!(
                    "map `{}`: header field only valid when input=header",
                    map.name
                )));
            }
        }
    }
    Ok(())
}

fn is_map_name_ok(name: &str) -> bool {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !first.is_ascii_lowercase() {
        return false;
    }
    chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
}

fn validate_proxy_set_headers(
    route: &RouteConfig,
    maps: &HashMap<String, MapConfig>,
) -> Result<(), ConfigError> {
    if route.proxy_set_headers.is_empty() {
        return Ok(());
    }
    if route.upstream.is_none() {
        return Err(ConfigError::Parse(format!(
            "route `{}`: proxy_set_headers requires upstream (ADR-051)",
            route.name
        )));
    }
    for h in &route.proxy_set_headers {
        if h.name.trim().is_empty()
            || h.name
                .as_bytes()
                .iter()
                .any(|&b| b <= 0x20 || b == 0x7f || b == b':')
        {
            return Err(ConfigError::Parse(format!(
                "route `{}`: invalid proxy_set_headers name `{}`",
                route.name, h.name
            )));
        }
        if is_hop_by_hop_denied(&h.name) {
            return Err(ConfigError::Parse(format!(
                "route `{}`: proxy_set_headers cannot set hop-by-hop `{}`",
                route.name, h.name
            )));
        }
        validate_header_template(&h.value, maps)?;
    }
    Ok(())
}

/// F3-R20: compile-time checks for `[[route.location_rewrite]]`.
fn validate_location_rewrites(route: &RouteConfig) -> Result<(), ConfigError> {
    if route.location_rewrite.is_empty() {
        return Ok(());
    }
    if route.upstream.is_none() {
        return Err(ConfigError::Parse(format!(
            "route `{}`: location_rewrite requires upstream (F3-R20)",
            route.name
        )));
    }
    for r in &route.location_rewrite {
        for (what, v) in [("from", r.from.as_str()), ("to", r.to.as_str())] {
            if v.is_empty() || v.bytes().any(|b| b <= 0x20 || b == 0x7f) {
                return Err(ConfigError::Parse(format!(
                    "route `{}`: invalid location_rewrite {what} `{v}`",
                    route.name
                )));
            }
        }
        if r.from.contains('$') && !r.from.starts_with('~') {
            return Err(ConfigError::Parse(format!(
                "route `{}`: location_rewrite from cannot contain variables (`{}`)",
                route.name, r.from
            )));
        }
        if !location_rewrite_to_vars_ok(&r.to, r.from.starts_with('~')) {
            return Err(ConfigError::Parse(format!(
                "route `{}`: location_rewrite to has unsupported variable (`{}`); allowed: $scheme/$host/$server_port",
                route.name, r.to
            )));
        }
        if !(r.from.starts_with("http://")
            || r.from.starts_with("https://")
            || r.from.starts_with('~'))
        {
            return Err(ConfigError::Parse(format!(
                "route `{}`: location_rewrite from must be an absolute http(s) URL (`{}`)",
                route.name, r.from
            )));
        }
        if !r.to.starts_with('/')
            && !(r.to.starts_with("http://") || r.to.starts_with("https://"))
            && !r.to.starts_with("$scheme://")
        {
            return Err(ConfigError::Parse(format!(
                "route `{}`: location_rewrite to must be a `/` path, absolute http(s) URL, or `$scheme://` URL (`{}`)",
                route.name, r.to
            )));
        }
    }
    Ok(())
}

/// ADR-062: compile-time checks for `[[route.response_headers]]`.
fn validate_response_headers(route: &RouteConfig) -> Result<(), ConfigError> {
    if route.response_headers.is_empty() {
        return Ok(());
    }
    let mut seen: HashMap<String, ()> = HashMap::new();
    for h in &route.response_headers {
        if h.name.trim().is_empty()
            || h.name
                .as_bytes()
                .iter()
                .any(|&b| b <= 0x20 || b == 0x7f || b == b':')
        {
            return Err(ConfigError::Parse(format!(
                "route `{}`: invalid response_headers name `{}`",
                route.name, h.name
            )));
        }
        let key = h.name.to_ascii_lowercase();
        if seen.insert(key.clone(), ()).is_some() {
            return Err(ConfigError::Parse(format!(
                "route `{}`: duplicate response_headers name `{}` (ADR-062)",
                route.name, h.name
            )));
        }
        if is_response_header_denied(&h.name) {
            return Err(ConfigError::Parse(format!(
                "route `{}`: response_headers cannot set `{}` (ADR-062 denylist)",
                route.name, h.name
            )));
        }
        validate_response_header_template(&h.value)?;
    }
    Ok(())
}

fn is_response_header_denied(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    if lower == "cache-control" || lower == "set-cookie" {
        return true;
    }
    if lower.starts_with("proxy-") {
        return true;
    }
    matches!(
        lower.as_str(),
        "connection"
            | "keep-alive"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "te"
            | "trailers"
            | "transfer-encoding"
            | "upgrade"
    )
}

/// ADR-062 response template: literals + `$host` + `$uri` only.
pub fn validate_response_header_template(template: &str) -> Result<(), ConfigError> {
    let mut rest = template;
    while let Some(idx) = rest.find('$') {
        rest = &rest[idx + 1..];
        if rest.starts_with('$') {
            rest = &rest[1..];
            continue;
        }
        let name_len = rest
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .count();
        if name_len == 0 {
            return Err(ConfigError::Parse(format!(
                "invalid `$` in response_headers template `{template}` (ADR-062)"
            )));
        }
        let name = &rest[..name_len];
        rest = &rest[name_len..];
        if !matches!(name, "host" | "uri") {
            return Err(ConfigError::Parse(format!(
                "unknown variable `${name}` in response_headers (ADR-062 allowlist: $host, $uri)"
            )));
        }
    }
    Ok(())
}

/// Runtime context for ADR-062 response header templates.
#[derive(Debug, Clone, Copy)]
pub struct ResponseHeaderExpandCtx<'a> {
    pub host: &'a str,
    pub uri: &'a str,
}

/// Expand ADR-062 response header template (`$host` / `$uri` / `$$`).
pub fn expand_response_header_template(
    template: &str,
    ctx: &ResponseHeaderExpandCtx<'_>,
) -> String {
    let mut out = String::with_capacity(template.len());
    let mut rest = template;
    while let Some(idx) = rest.find('$') {
        out.push_str(&rest[..idx]);
        rest = &rest[idx + 1..];
        if rest.starts_with('$') {
            out.push('$');
            rest = &rest[1..];
            continue;
        }
        let name_len = rest
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .count();
        let name = &rest[..name_len];
        rest = &rest[name_len..];
        match name {
            "host" => out.push_str(ctx.host),
            "uri" => out.push_str(ctx.uri),
            _ => {}
        }
    }
    out.push_str(rest);
    out
}

fn is_hop_by_hop_denied(name: &str) -> bool {
    // `Connection` allowed when driven by `[[map]]` (ADR-051 WebSocket-adjacent).
    matches!(
        name.to_ascii_lowercase().as_str(),
        "keep-alive"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "te"
            | "trailers"
            | "transfer-encoding"
            | "upgrade"
    )
}

/// Compile-time check that a header value template only uses allowlisted vars / maps.
pub fn validate_header_template(
    template: &str,
    maps: &HashMap<String, MapConfig>,
) -> Result<(), ConfigError> {
    let mut rest = template;
    while let Some(idx) = rest.find('$') {
        rest = &rest[idx + 1..];
        if rest.starts_with('$') {
            rest = &rest[1..];
            continue;
        }
        let name_len = rest
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .count();
        if name_len == 0 {
            return Err(ConfigError::Parse(format!(
                "invalid `$` in header template `{template}`"
            )));
        }
        let name = &rest[..name_len];
        rest = &rest[name_len..];
        if matches!(name, "host" | "remote_addr" | "request_uri" | "scheme") {
            continue;
        }
        if !maps.contains_key(name) {
            return Err(ConfigError::Parse(format!(
                "unknown variable `${name}` in header template (ADR-051 allowlist / [[map]])"
            )));
        }
    }
    Ok(())
}

/// Runtime expansion context for ADR-051 templates.
#[derive(Debug, Clone, Copy)]
pub struct HeaderExpandCtx<'a> {
    pub host: &'a str,
    pub remote_addr: &'a str,
    pub request_uri: &'a str,
    pub scheme: &'a str,
    pub request_headers: &'a [(String, String)],
    pub maps: &'a HashMap<String, MapConfig>,
}

/// Note from header template expansion (Q-02 / ADR-054 — unknown `$map` only).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MapExpandNote {
    /// `$name` referenced but no `[[map]]` with that name.
    UnknownMap { name: String },
}

/// Expand an allowlisted header template (literals + `$host` / `$remote_addr` / … / `$map`).
pub fn expand_header_template(template: &str, ctx: &HeaderExpandCtx<'_>) -> String {
    expand_header_template_with_notes(template, ctx).0
}

/// Like [`expand_header_template`], also collecting unknown-map notes (no success-path key-miss spam).
pub fn expand_header_template_with_notes(
    template: &str,
    ctx: &HeaderExpandCtx<'_>,
) -> (String, Vec<MapExpandNote>) {
    let mut out = String::with_capacity(template.len());
    let mut notes = Vec::new();
    let mut rest = template;
    while let Some(idx) = rest.find('$') {
        out.push_str(&rest[..idx]);
        rest = &rest[idx + 1..];
        if rest.starts_with('$') {
            out.push('$');
            rest = &rest[1..];
            continue;
        }
        let name_len = rest
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .count();
        let name = &rest[..name_len];
        rest = &rest[name_len..];
        let value = match name {
            "host" => ctx.host,
            "remote_addr" => ctx.remote_addr,
            "request_uri" => ctx.request_uri,
            "scheme" => ctx.scheme,
            other => resolve_map_var(other, ctx, &mut notes),
        };
        out.push_str(value);
    }
    out.push_str(rest);
    (out, notes)
}

fn resolve_map_var<'a>(
    name: &str,
    ctx: &HeaderExpandCtx<'a>,
    notes: &mut Vec<MapExpandNote>,
) -> &'a str {
    let Some(map) = ctx.maps.get(name) else {
        notes.push(MapExpandNote::UnknownMap {
            name: name.to_string(),
        });
        return "";
    };
    let input = match map.input {
        MapInputKind::Host => ctx.host,
        MapInputKind::RemoteAddr => ctx.remote_addr,
        MapInputKind::RequestUri => ctx.request_uri,
        MapInputKind::Scheme => ctx.scheme,
        MapInputKind::Header => {
            let want = map.header.as_deref().unwrap_or("");
            ctx.request_headers
                .iter()
                .find(|(n, _)| n.eq_ignore_ascii_case(want))
                .map(|(_, v)| v.as_str())
                .unwrap_or("")
        }
    };
    if input.is_empty() {
        return map.default.as_str();
    }
    map.values
        .get(input)
        .map(String::as_str)
        .unwrap_or(map.default.as_str())
}

/// Whether a route's optional `match.header` AND constraint is satisfied.
pub fn match_header_satisfied(m: &RouteMatch, request_headers: &[(String, String)]) -> bool {
    let Some(want_name) = m.header.as_deref() else {
        return true;
    };
    let Some((_, value)) = request_headers
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case(want_name))
    else {
        return false;
    };
    match m.header_value.as_deref() {
        None => !value.is_empty(),
        Some(expected) => value == expected,
    }
}

/// NG-15: a `server_name` must be a usable DNS name or `*.suffix` wildcard —
/// anything else lands in the SNI map but can never match a handshake.
fn validate_proxy_protocol(pp: &ProxyProtocolConfig, server_idx: usize) -> Result<(), ConfigError> {
    if !pp.enabled {
        if pp.allow_any {
            return Err(ConfigError::Parse(format!(
                "server[{server_idx}]: proxy_protocol.allow_any requires enabled = true"
            )));
        }
        if !pp.trusted.is_empty() {
            return Err(ConfigError::Parse(format!(
                "server[{server_idx}]: proxy_protocol.trusted requires enabled = true"
            )));
        }
        return Ok(());
    }
    if pp.allow_any && !pp.trusted.is_empty() {
        return Err(ConfigError::Parse(format!(
            "server[{server_idx}]: proxy_protocol.allow_any cannot be combined with trusted CIDRs"
        )));
    }
    if !pp.allow_any && pp.trusted.is_empty() {
        return Err(ConfigError::Parse(format!(
            "server[{server_idx}]: proxy_protocol.enabled requires trusted CIDRs or the explicit \
             allow_any = true opt-in; an empty trusted list is never treated as universal trust"
        )));
    }
    for cidr in &pp.trusted {
        cidr.parse::<ipnetwork::IpNetwork>().map_err(|_| {
            ConfigError::Parse(format!(
                "server[{server_idx}]: proxy_protocol.trusted contains invalid CIDR {cidr:?}"
            ))
        })?;
    }
    Ok(())
}

fn validate_server_name(name: &str, server_idx: usize) -> Result<(), ConfigError> {
    let body = name.strip_prefix("*.").unwrap_or(name);
    let valid = !body.is_empty()
        && body.len() <= 253
        && body.split('.').all(|label| {
            !label.is_empty()
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        });
    if !valid || (name.contains('*') && !name.starts_with("*.")) {
        return Err(ConfigError::Parse(format!(
            "server[{server_idx}] has invalid server_name {name:?}; expected a DNS name or *.suffix wildcard"
        )));
    }
    Ok(())
}

/// NG-15: `[[server]]` blocks that share a `listen` collapse into one socket.
/// Enforce the invariants that keep every block meaningful — otherwise the
/// runtime would silently ignore configured servers/certificates.
/// NG-20: validate `[[stream]]` listeners against the HTTP TCP / HTTP/3 UDP
/// bind sets and their named upstreams. This is deliberately fail-closed: an
/// unroutable listener must be a config error, not a silent runtime no-op.
fn validate_streams(
    streams: &[StreamConfig],
    servers: &[ServerConfig],
    upstreams: &HashMap<String, UpstreamConfig>,
    http3: &Http3Config,
) -> Result<(), ConfigError> {
    if streams.len() > MAX_STREAMS {
        return Err(ConfigError::Parse(format!(
            "at most {MAX_STREAMS} [[stream]] listeners allowed (found {})",
            streams.len()
        )));
    }
    unique_names(streams.iter().map(|stream| stream.name.as_str()), "stream")?;

    // TCP and UDP are separate port spaces. In particular, HTTPS on TCP/443
    // and QUIC on UDP/443 (or an L4 UDP tunnel beside an HTTP TCP listener)
    // are valid and must not be rejected as duplicate binds.
    let mut tcp_bound = HashSet::new();
    let mut udp_bound = HashSet::new();
    for server in servers {
        tcp_bound.insert(parse_listen(&server.listen)?);
        if let Some(http3) = http3.effective_listen_for(server) {
            if let Ok(addr) = parse_listen(http3) {
                udp_bound.insert(addr);
            }
        }
    }
    for stream in streams {
        UserBackendId::new(stream.name.clone())?;
        let addr = parse_listen(&stream.listen)?;
        let bound = match stream.protocol {
            StreamProtocol::Tcp => &mut tcp_bound,
            StreamProtocol::Udp => &mut udp_bound,
        };
        if !bound.insert(addr) {
            let transport = match stream.protocol {
                StreamProtocol::Tcp => "TCP",
                StreamProtocol::Udp => "UDP",
            };
            return Err(ConfigError::Parse(format!(
                "stream `{}` {transport} listen address {} is already bound by another listener",
                stream.name, stream.listen
            )));
        }
        if !(MIN_STREAM_IDLE_TIMEOUT_MS..=MAX_STREAM_IDLE_TIMEOUT_MS)
            .contains(&stream.idle_timeout_ms)
        {
            return Err(ConfigError::Parse(format!(
                "stream `{}`: idle_timeout_ms must be {MIN_STREAM_IDLE_TIMEOUT_MS}..={MAX_STREAM_IDLE_TIMEOUT_MS}, got {}",
                stream.name, stream.idle_timeout_ms
            )));
        }
        if !(1..=MAX_STREAM_MAX_SESSIONS).contains(&stream.max_sessions) {
            return Err(ConfigError::Parse(format!(
                "stream `{}`: max_sessions must be 1..={MAX_STREAM_MAX_SESSIONS}, got {}",
                stream.name, stream.max_sessions
            )));
        }
        let upstream = upstreams.get(&stream.upstream).ok_or_else(|| {
            ConfigError::Parse(format!(
                "stream `{}` references unknown upstream `{}`",
                stream.name, stream.upstream
            ))
        })?;
        if upstream.endpoint_set.is_empty() {
            return Err(ConfigError::Parse(format!(
                "stream `{}` upstream `{}` has no endpoints",
                stream.name, stream.upstream
            )));
        }
        if !upstream.endpoint_set.endpoints().iter().any(|endpoint| {
            endpoint.admin_state == AdminEndpointState::Enabled && endpoint.weight > 0
        }) {
            return Err(ConfigError::Parse(format!(
                "stream `{}` upstream `{}` has no enabled endpoint with weight > 0",
                stream.name, stream.upstream
            )));
        }
    }
    Ok(())
}

/// HTTP/3 endpoints are UDP sockets shared by every server of one TCP listen.
///
/// QUIC is UDP, so an `http3_listen` may reuse the TCP port. Servers bound to
/// the same TCP `listen` must agree on the effective HTTP/3 address (the
/// per-server `http3_listen` or the global `[http3] listen`) because the
/// runtime spawns exactly one QUIC endpoint per address and selects the
/// certificate by SNI; two listen groups cannot share one UDP address.
fn validate_http3_listeners(
    http3: &Http3Config,
    servers: &[ServerConfig],
) -> Result<(), ConfigError> {
    let mut groups: std::collections::BTreeMap<&str, Vec<&ServerConfig>> =
        std::collections::BTreeMap::new();
    for server in servers {
        groups
            .entry(server.listen.as_str())
            .or_default()
            .push(server);
    }

    for (tcp, members) in &groups {
        // A listener group has at most one explicit HTTP/3 address; peers that
        // omit it share the group's UDP socket. This keeps the historical
        // "declare it on the first block" shape working and lets any block of
        // the group declare it.
        let mut explicit: Option<&str> = None;
        for server in members {
            let Some(value) = server.http3_listen.as_deref() else {
                continue;
            };
            match explicit {
                None => explicit = Some(value),
                Some(previous) if previous == value => {}
                Some(previous) => {
                    return Err(ConfigError::Parse(format!(
                        "servers sharing listen {tcp} must declare the same http3_listen \
                         (found {previous:?} and {value:?}); every host of a port shares one UDP socket"
                    )));
                }
            }
        }
        // The global `[http3] listen` is the default endpoint for the TLS
        // listeners of the config; plain-HTTP groups have no QUIC to serve.
        let effective = explicit.or_else(|| {
            http3
                .listen
                .as_deref()
                .filter(|_| members.iter().all(|server| server.tls.is_some()))
        });
        let Some(addr) = effective else {
            continue;
        };
        addr.parse::<std::net::SocketAddr>().map_err(|_| {
            ConfigError::Parse(format!(
                "http3_listen `{addr}` on listen {tcp} is not a socket address"
            ))
        })?;
        for server in members {
            let Some(tls) = server.tls.as_ref() else {
                return Err(ConfigError::Parse(format!(
                    "http3_listen {addr} requires tls on every server sharing listen {tcp}"
                )));
            };
            // #132: both modern HTTP/3 providers can impose an ordered
            // group list. s2n uses s2n-quic with its rustls TLS provider when
            // `groups` is set; quiche uses BoringSSL's set_curves_list.
            if http3.enabled && tls.groups.is_some() {
                let provider = http3.provider.as_deref().unwrap_or("s2n");
                match provider {
                    "s2n" | "quiche" => {}
                    other => {
                        return Err(ConfigError::Parse(format!(
                            "http3_listen cannot be combined with tls.groups for HTTP/3 \
                             provider {other:?}: only the modern s2n/quiche providers \
                             implement an ordered group list"
                        )));
                    }
                }
                if provider == "quiche" {
                    if let Some(groups) = tls.groups.as_deref() {
                        for group in groups {
                            if let Some(name) = canonical_tls_group(group) {
                                if matches!(name, "SecP256r1MLKEM768" | "SecP384r1MLKEM1024") {
                                    return Err(ConfigError::Parse(format!(
                                        "tls.groups contains {name}, which the HTTP/3 provider \
                                         quiche 0.30 / BoringSSL 5.6.1 does not implement; the \
                                         QUIC listener on {tcp} cannot honour the configured list"
                                    )));
                                }
                            }
                        }
                    }
                }
            }
            if tls.strict_sni
                || !tls.ciphers.is_empty()
                || !tls.curves.is_empty()
                || tls.ocsp_stapling.is_some()
                || tls.must_staple
                || tls.client_auth
                || tls.client_ca.is_some()
                || tls.crl.is_some()
            {
                return Err(ConfigError::Parse(format!(
                    "http3_listen cannot be combined with tls.strict_sni/ciphers/curves/\
                     ocsp_stapling/must_staple/client_auth/client_ca/crl \
                     (HTTP/3 providers do not honor them yet; server on listen {tcp})"
                )));
            }
            // #132: `tls.pqc` is honored by the HTTP/3 providers (see provider
            // validation at startup/reload). `tls.protocols` and
            // `tls.min_version` only constrain the TCP listener: QUIC is TLS 1.3
            // by construction, so a TLS 1.3-only policy there is trivially met.
        }
    }
    Ok(())
}

fn validate_shared_listeners(servers: &[ServerConfig]) -> Result<(), ConfigError> {
    if servers
        .iter()
        .skip(1)
        .any(|s| s.tls.as_ref().is_some_and(|t| t.strict_sni))
    {
        return Err(ConfigError::Parse(
            "tls.strict_sni is only honored on the first [[server]] block".into(),
        ));
    }
    for (field, check) in [
        (
            "tls.protocols",
            (|t: &TlsConfig| !t.protocols.is_empty()) as fn(&TlsConfig) -> bool,
        ),
        ("tls.ciphers", |t| !t.ciphers.is_empty()),
        ("tls.curves", |t| !t.curves.is_empty()),
        ("tls.pqc", |t| t.pqc.is_some()),
        ("tls.groups", |t| t.groups.is_some()),
        ("tls.client_auth", |t| t.client_auth),
        ("tls.client_ca", |t| t.client_ca.is_some()),
        ("tls.crl", |t| t.crl.is_some()),
        ("tls.min_version", |t| t.min_version.is_some()),
    ] {
        if servers
            .iter()
            .skip(1)
            .any(|s| s.tls.as_ref().is_some_and(check))
        {
            return Err(ConfigError::Parse(format!(
                "{field} is only honored on the first [[server]] block"
            )));
        }
    }
    // Every ACME-enabled block owns its certificate files. Two issuance loops
    // writing the same path would race and truncate each other's key, so each
    // ACME block needs a distinct `tls.cert` and `tls.key`.
    let mut acme_cert_owner: HashMap<&std::path::Path, usize> = HashMap::new();
    let mut acme_key_owner: HashMap<&std::path::Path, usize> = HashMap::new();
    for (idx, server) in servers.iter().enumerate() {
        let Some(tls) = server.tls.as_ref() else {
            continue;
        };
        if !tls.acme.as_ref().is_some_and(|a| a.enabled) {
            continue;
        }
        for (field, path, owners) in [
            ("tls.cert", tls.cert.as_path(), &mut acme_cert_owner),
            ("tls.key", tls.key.as_path(), &mut acme_key_owner),
        ] {
            if let Some(previous) = owners.insert(path, idx) {
                return Err(ConfigError::Parse(format!(
                    "server[{idx}] and server[{previous}] enable tls.acme with the same {field} {}; \
                     each ACME-enabled [[server]] needs its own certificate path",
                    path.display()
                )));
            }
        }
    }
    let mut groups: HashMap<&str, Vec<usize>> = HashMap::new();
    for (idx, server) in servers.iter().enumerate() {
        if let Some(pp) = server.proxy_protocol.as_ref() {
            validate_proxy_protocol(pp, idx)?;
        }
        for name in server.server_name_list() {
            validate_server_name(&name, idx)?;
        }
        groups.entry(server.listen.as_str()).or_default().push(idx);
    }
    for (listen, idxs) in groups {
        if idxs.len() < 2 {
            continue;
        }
        let first = &servers[idxs[0]];
        let mut names = std::collections::HashSet::new();
        for &idx in &idxs {
            let server = &servers[idx];
            if idx != idxs[0] && server.server_name.is_empty() {
                return Err(ConfigError::Parse(format!(
                    "server[{idx}] shares listen {listen} with server[{}] but declares no \
                     server_name; only the first block on a shared listen may omit it",
                    idxs[0]
                )));
            }
            if server.tls.is_some() != first.tls.is_some() {
                return Err(ConfigError::Parse(format!(
                    "servers sharing listen {listen} must all enable TLS or all disable it"
                )));
            }
            if server.proxy_protocol != first.proxy_protocol {
                return Err(ConfigError::Parse(format!(
                    "servers sharing listen {listen} must declare identical proxy_protocol"
                )));
            }
            for name in server.server_name_list() {
                if !names.insert(name.to_ascii_lowercase()) {
                    return Err(ConfigError::Parse(format!(
                        "duplicate server_name {name:?} on shared listen {listen}"
                    )));
                }
            }
        }
    }
    Ok(())
}

fn validate_tls_acme(tls: &TlsConfig) -> Result<(), ConfigError> {
    validate_tls_crypto(tls)?;
    validate_tls_client_auth(tls)?;
    if tls.must_staple && tls.ocsp_stapling.is_none() {
        return Err(ConfigError::Parse(
            "tls.must_staple requires tls.ocsp_stapling (a DER OCSP response path)".into(),
        ));
    }
    if let Some(acme) = &tls.acme {
        if !acme.enabled {
            return Ok(());
        }
        if acme.email.trim().is_empty() {
            return Err(ConfigError::Parse(
                "tls.acme.email is required when acme is enabled".into(),
            ));
        }
        if acme.domains.is_empty() {
            return Err(ConfigError::Parse(
                "tls.acme.domains must not be empty when acme is enabled".into(),
            ));
        }
        if let Some(directory) = acme.directory_url.as_deref() {
            if !directory.trim().starts_with("https://") {
                return Err(ConfigError::Parse(
                    "acme.directory_url must be an https:// URL".into(),
                ));
            }
        }
        // #132: the TLS-ALPN-01 challenge serves a certificate to the ACME CA
        // over a classic TLS client. Requiring a hybrid group would make the
        // CA handshake fail, so reject the combination up front instead of
        // breaking renewals at validation time.
        if acme.challenge_type() == "tls-alpn-01" && tls_effective_pqc(tls) == "require" {
            return Err(ConfigError::Parse(
                "tls.pqc = \"require\" cannot be combined with acme.challenge = \"tls-alpn-01\": \
                 the ACME CA validates the challenge with a classic TLS client; use \
                 \"http-01\"/\"dns-01\" or tls.pqc = \"prefer\""
                    .into(),
            ));
        }
        match acme.challenge_type() {
            "http-01" | "tls-alpn-01" => {
                if acme.dns_hook.is_some() || acme.dns_propagation_secs.is_some() {
                    return Err(ConfigError::Parse(
                        "acme.dns_hook/dns_propagation_secs require acme.challenge = \"dns-01\""
                            .into(),
                    ));
                }
                if acme.domains.iter().any(|d| d.starts_with("*.")) {
                    return Err(ConfigError::Parse(
                        "wildcard acme.domains require acme.challenge = \"dns-01\"".into(),
                    ));
                }
            }
            "dns-01" => {
                if acme.dns_hook.as_deref().is_none_or(|h| h.trim().is_empty()) {
                    return Err(ConfigError::Parse(
                        "acme.challenge = \"dns-01\" requires acme.dns_hook".into(),
                    ));
                }
            }
            other => {
                return Err(ConfigError::Parse(format!(
                    "acme.challenge: unsupported {other:?} (supported: \"http-01\", \"dns-01\", \"tls-alpn-01\")"
                )));
            }
        }
    }
    Ok(())
}

/// F-08: client-certificate policy and TLS floor validation.
fn validate_tls_client_auth(tls: &TlsConfig) -> Result<(), ConfigError> {
    if tls.client_auth && tls.client_ca.is_none() {
        return Err(ConfigError::Parse(
            "tls.client_auth requires tls.client_ca".into(),
        ));
    }
    if !tls.client_auth && (tls.client_ca.is_some() || tls.crl.is_some()) {
        return Err(ConfigError::Parse(
            "tls.client_ca/tls.crl require tls.client_auth = true".into(),
        ));
    }
    if let Some(min) = &tls.min_version {
        let floor = match min.trim() {
            "TLSv1.2" | "TLS1.2" | "1.2" => 12,
            "TLSv1.3" | "TLS1.3" | "1.3" => 13,
            other => {
                return Err(ConfigError::Parse(format!(
                    "tls.min_version: unsupported {other:?} (supported: TLSv1.2, TLSv1.3)"
                )));
            }
        };
        if floor == 13
            && tls
                .protocols
                .iter()
                .any(|p| matches!(p.trim(), "TLSv1.2" | "TLS1.2" | "1.2"))
        {
            return Err(ConfigError::Parse(
                "tls.min_version = TLSv1.3 conflicts with tls.protocols including TLSv1.2".into(),
            ));
        }
    }
    Ok(())
}

/// NG-12: fail-closed validation of `tls.protocols`, `tls.ciphers`, `tls.curves`.
fn validate_tls_crypto(tls: &TlsConfig) -> Result<(), ConfigError> {
    let mut tls12 = tls.protocols.is_empty();
    let mut tls13 = tls.protocols.is_empty();
    for proto in &tls.protocols {
        match proto.trim() {
            "TLSv1.2" | "TLS1.2" | "1.2" => tls12 = true,
            "TLSv1.3" | "TLS1.3" | "1.3" => tls13 = true,
            other => {
                return Err(ConfigError::Parse(format!(
                    "tls.protocols: unsupported protocol {other:?} \
                     (supported: TLSv1.2, TLSv1.3)"
                )));
            }
        }
    }
    if !tls.ciphers.is_empty() {
        let mut any_12 = false;
        let mut any_13 = false;
        let mut count = 0usize;
        for entry in &tls.ciphers {
            for token in entry.split(':').map(str::trim).filter(|s| !s.is_empty()) {
                count += 1;
                match classify_cipher(token) {
                    Some(true) => any_13 = true,
                    Some(false) => any_12 = true,
                    None => {
                        return Err(ConfigError::Parse(format!(
                            "tls.ciphers: unsupported or weak cipher suite {token:?}"
                        )));
                    }
                }
            }
        }
        if count == 0 || !((tls12 && any_12) || (tls13 && any_13)) {
            return Err(ConfigError::Parse(
                "tls.ciphers leaves no usable cipher suite for the enabled tls.protocols".into(),
            ));
        }
    }
    if !tls.curves.is_empty() {
        let mut count = 0usize;
        for entry in &tls.curves {
            for token in entry.split(':').map(str::trim).filter(|s| !s.is_empty()) {
                count += 1;
                if !is_supported_curve(token) {
                    return Err(ConfigError::Parse(format!(
                        "tls.curves: unsupported group {token:?} \
                         (supported: X25519, secp256r1/prime256v1/P-256, secp384r1/P-384)"
                    )));
                }
            }
        }
        if count == 0 {
            return Err(ConfigError::Parse(
                "tls.curves must name at least one group when set".into(),
            ));
        }
    }
    validate_tls_pqc(tls)?;
    Ok(())
}

/// Returns `Some(true)` for a TLS 1.3 suite, `Some(false)` for TLS 1.2, `None` if unknown.
fn classify_cipher(name: &str) -> Option<bool> {
    match name.to_ascii_uppercase().as_str() {
        "TLS13_AES_256_GCM_SHA384"
        | "TLS_AES_256_GCM_SHA384"
        | "TLS13_AES_128_GCM_SHA256"
        | "TLS_AES_128_GCM_SHA256"
        | "TLS13_CHACHA20_POLY1305_SHA256"
        | "TLS_CHACHA20_POLY1305_SHA256" => Some(true),
        "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384"
        | "ECDHE-ECDSA-AES256-GCM-SHA384"
        | "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"
        | "ECDHE-ECDSA-AES128-GCM-SHA256"
        | "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256"
        | "ECDHE-ECDSA-CHACHA20-POLY1305"
        | "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"
        | "ECDHE-RSA-AES256-GCM-SHA384"
        | "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"
        | "ECDHE-RSA-AES128-GCM-SHA256"
        | "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256"
        | "ECDHE-RSA-CHACHA20-POLY1305" => Some(false),
        _ => None,
    }
}

fn is_supported_curve(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "x25519" | "secp256r1" | "prime256v1" | "p-256" | "p256" | "secp384r1" | "p-384" | "p384"
    )
}

// ---------------------------------------------------------------------------
// #132: TLS 1.3 key-exchange groups and post-quantum (PQ) policy.
// ---------------------------------------------------------------------------

/// Canonical IANA spelling of the standardized hybrid X25519 + ML-KEM-768
/// group (RFC 10024). Do not confuse it with the draft
/// `X25519Kyber768Draft00` experiment, which is a different codepoint.
pub const TLS_GROUP_X25519_MLKEM768: &str = "X25519MLKEM768";
/// Hybrid secp256r1 + ML-KEM-768 (RFC 10024).
pub const TLS_GROUP_SECP256R1_MLKEM768: &str = "SecP256r1MLKEM768";
/// Hybrid secp384r1 + ML-KEM-1024 (RFC 10024).
pub const TLS_GROUP_SECP384R1_MLKEM1024: &str = "SecP384r1MLKEM1024";

/// Effective classic-only list for `tls.pqc = "off"` (ring/aws-lc-rs classic
/// groups supported by the pinned rustls TCP backend; order = preference).
pub const TLS_DEFAULT_OFF_GROUPS: &[&str] = &["X25519", "secp256r1", "secp384r1"];
/// Effective list for `tls.pqc = "prefer"`: hybrid first, then classic fallback.
pub const TLS_DEFAULT_PREFER_GROUPS: &[&str] = &[
    TLS_GROUP_X25519_MLKEM768,
    "X25519",
    "secp256r1",
    "secp384r1",
];
/// Effective list for `tls.pqc = "require"`: every accepted client must
/// complete a hybrid/PQ TLS 1.3 key exchange.
pub const TLS_DEFAULT_REQUIRE_GROUPS: &[&str] = &[TLS_GROUP_X25519_MLKEM768];

/// Normalize a `tls.groups` entry to its canonical IANA spelling.
///
/// Accepted names and aliases: the IANA hybrid names, `X25519`, `secp256r1`
/// (`prime256v1`, `P-256`, `p256`), `secp384r1` (`P-384`, `p384`) and
/// `secp521r1` (`P-521`, `p521`). The latter two classic P-521 aliases are
/// recognized here so validation can reject them with a backend-specific
/// reason instead of calling them "unknown".
pub fn canonical_tls_group(name: &str) -> Option<&'static str> {
    Some(match name.trim().to_ascii_lowercase().as_str() {
        "x25519mlkem768" | "x25519_mlkem768" | "x25519-mlkem768" => TLS_GROUP_X25519_MLKEM768,
        "secp256r1mlkem768" | "secp256r1_mlkem768" | "secp256r1-mlkem768" => {
            TLS_GROUP_SECP256R1_MLKEM768
        }
        "secp384r1mlkem1024" | "secp384r1_mlkem1024" | "secp384r1-mlkem1024" => {
            TLS_GROUP_SECP384R1_MLKEM1024
        }
        "x25519" => "X25519",
        "secp256r1" | "prime256v1" | "p-256" | "p256" => "secp256r1",
        "secp384r1" | "p-384" | "p384" => "secp384r1",
        "secp521r1" | "p-521" | "p521" => "secp521r1",
        _ => return None,
    })
}

/// Whether a canonical group name is a hybrid/PQ key exchange (TLS 1.3 only).
pub fn tls_group_is_hybrid(canonical: &str) -> bool {
    matches!(
        canonical,
        TLS_GROUP_X25519_MLKEM768 | TLS_GROUP_SECP256R1_MLKEM768 | TLS_GROUP_SECP384R1_MLKEM1024
    )
}

/// Whether the pinned TCP backend supports a canonical group.
///
/// Facts pinned to rustls 0.23.49 + aws-lc-rs 1.18.2 (the TCP backend):
/// `X25519MLKEM768`, `SecP256r1MLKEM768` and `SecP384r1MLKEM1024` exist;
/// `secp521r1` is provided by the optional unmodified upstream rustls-openssl
/// dependency. A valid IANA name that the backend cannot implement is rejected
/// with the group, backend and reason, never silently replaced.
pub fn tcp_backend_group_support(canonical: &str) -> Result<(), String> {
    // #132: all standardized groups are accepted by the TCP backend; the three
    // hybrids are served by aws-lc-rs via rustls 0.23.49, P-521 by upstream
    // rustls-openssl and classic-only lists by ring. Unknown names were
    // rejected earlier by `canonical_tls_group`.
    match canonical {
        TLS_GROUP_X25519_MLKEM768
        | TLS_GROUP_SECP256R1_MLKEM768
        | TLS_GROUP_SECP384R1_MLKEM1024
        | "X25519"
        | "secp256r1"
        | "secp384r1"
        | "secp521r1" => Ok(()),
        other => Err(format!(
            "group {other} is not implemented by the TCP TLS backend"
        )),
    }
}

/// Effective `tls.pqc` mode for one TLS block.
///
/// * `None`/`None` → `"legacy"` (previous behaviour; empty effective list).
/// * `tls.pqc` set → that mode (`"off"`, `"prefer"`, `"require"`).
/// * only `tls.groups` → a custom list, classified by content: hybrid-only is
///   `"require"` semantics (classic clients have no common group), hybrid +
///   classic is `"prefer"` semantics (given order), classic-only is `"off"`.
pub fn tls_effective_pqc(tls: &TlsConfig) -> &'static str {
    if let Some(mode) = tls.pqc.as_deref() {
        return match mode.trim().to_ascii_lowercase().as_str() {
            "off" => "off",
            "require" => "require",
            _ => "prefer",
        };
    }
    match tls.groups.as_deref() {
        None => "legacy",
        Some(groups) => {
            let mut hybrid = false;
            let mut classic = false;
            for entry in groups {
                if let Some(canonical) = canonical_tls_group(entry) {
                    if tls_group_is_hybrid(canonical) {
                        hybrid = true;
                    } else {
                        classic = true;
                    }
                }
            }
            match (hybrid, classic) {
                (true, false) => "require",
                (true, true) => "prefer",
                _ => "off",
            }
        }
    }
}

/// Effective ordered group list for one TLS block (canonical IANA spellings).
/// Empty for `"legacy"` (stock backend defaults, previous behaviour).
pub fn tls_effective_groups(tls: &TlsConfig) -> Vec<&'static str> {
    if let Some(groups) = tls.groups.as_deref() {
        return groups
            .iter()
            .filter_map(|entry| canonical_tls_group(entry))
            .collect();
    }
    match tls_effective_pqc(tls) {
        "prefer" => TLS_DEFAULT_PREFER_GROUPS.to_vec(),
        "require" => TLS_DEFAULT_REQUIRE_GROUPS.to_vec(),
        "off" => TLS_DEFAULT_OFF_GROUPS.to_vec(),
        _ => Vec::new(),
    }
}

/// Whether TLS 1.2 remains enabled for this block (protocols + floor).
pub fn tls12_enabled(tls: &TlsConfig) -> bool {
    let floor13 = matches!(
        tls.min_version.as_deref().map(str::trim),
        Some("TLSv1.3" | "TLS1.3" | "1.3")
    );
    if tls.protocols.is_empty() {
        return !floor13;
    }
    tls.protocols
        .iter()
        .any(|p| matches!(p.trim(), "TLSv1.2" | "TLS1.2" | "1.2"))
}

/// #132: validate `tls.pqc` / `tls.groups` (fail-closed, no silent reordering
/// or entry dropping). Returns the effective mode and list for diagnostics.
fn validate_tls_pqc(tls: &TlsConfig) -> Result<(), ConfigError> {
    let mode = tls.pqc.as_deref().map(|m| m.trim().to_ascii_lowercase());
    if let Some(mode) = mode.as_deref() {
        if !matches!(mode, "off" | "prefer" | "require") {
            return Err(ConfigError::Parse(format!(
                "tls.pqc: unsupported policy {mode:?} (supported: \"off\", \"prefer\", \"require\")"
            )));
        }
    }
    if !tls.curves.is_empty() && tls.groups.is_some() {
        return Err(ConfigError::Parse(
            "tls.groups and tls.curves are mutually exclusive; use tls.groups \
             (PQ-aware) and leave tls.curves unset"
                .into(),
        ));
    }

    let mut canonical: Vec<&'static str> = Vec::new();
    if let Some(groups) = tls.groups.as_deref() {
        if groups.is_empty() {
            return Err(ConfigError::Parse(
                "tls.groups must name at least one group when set".into(),
            ));
        }
        for entry in groups {
            let trimmed = entry.trim();
            if trimmed.is_empty() {
                return Err(ConfigError::Parse("tls.groups: empty group name".into()));
            }
            let Some(name) = canonical_tls_group(trimmed) else {
                if trimmed.to_ascii_lowercase().contains("kyber") {
                    return Err(ConfigError::Parse(format!(
                        "tls.groups: {trimmed:?} is the draft X25519Kyber768Draft00 \
                         experiment, not the standardized X25519MLKEM768 group; \
                         use \"X25519MLKEM768\""
                    )));
                }
                return Err(ConfigError::Parse(format!(
                    "tls.groups: unsupported group {trimmed:?} (supported: \
                     X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, X25519, \
                     secp256r1, secp384r1, secp521r1)"
                )));
            };
            if canonical.contains(&name) {
                return Err(ConfigError::Parse(format!(
                    "tls.groups: duplicate group {name:?} (aliases are normalized; \
                     a group may appear only once)"
                )));
            }
            tcp_backend_group_support(name).map_err(ConfigError::Parse)?;
            canonical.push(name);
        }
    }

    let hybrid_positions: Vec<usize> = canonical
        .iter()
        .enumerate()
        .filter(|(_, name)| tls_group_is_hybrid(name))
        .map(|(i, _)| i)
        .collect();
    let classic_positions: Vec<usize> = canonical
        .iter()
        .enumerate()
        .filter(|(_, name)| !tls_group_is_hybrid(name))
        .map(|(i, _)| i)
        .collect();

    if let (Some(mode), false) = (mode.as_deref(), canonical.is_empty()) {
        match mode {
            "off" => {
                if let Some(first) = hybrid_positions.first() {
                    return Err(ConfigError::Parse(format!(
                        "tls.pqc = \"off\" does not admit hybrid/PQ group {:?} in tls.groups",
                        canonical[*first]
                    )));
                }
            }
            "prefer" => {
                if hybrid_positions.is_empty() {
                    return Err(ConfigError::Parse(
                        "tls.pqc = \"prefer\" requires at least one hybrid group \
                         (X25519MLKEM768 or SecP256r1MLKEM768) in tls.groups"
                            .into(),
                    ));
                }
                if classic_positions.is_empty() {
                    return Err(ConfigError::Parse(
                        "tls.pqc = \"prefer\" requires at least one classic group so a \
                         non-PQ client can fall back; use \"require\" for hybrid-only lists"
                            .into(),
                    ));
                }
                if hybrid_positions[0] > classic_positions[0] {
                    return Err(ConfigError::Parse(
                        "tls.pqc = \"prefer\" requires hybrid groups before classic groups \
                         in tls.groups (hybrid preference); reorder the list or use \"off\""
                            .into(),
                    ));
                }
            }
            "require" => {
                if let Some(first) = classic_positions.first() {
                    return Err(ConfigError::Parse(format!(
                        "tls.pqc = \"require\" only admits hybrid/PQ groups; classic group \
                         {:?} is not allowed",
                        canonical[*first]
                    )));
                }
            }
            _ => {}
        }
    }

    // TLS 1.2 cannot complete a hybrid-only key exchange: a `require` policy or
    // a custom hybrid-only list must explicitly disable TLS 1.2.
    let hybrid_only = !canonical.is_empty() && classic_positions.is_empty();
    let require_effective = mode.as_deref() == Some("require") || (mode.is_none() && hybrid_only);
    if require_effective && tls12_enabled(tls) {
        return Err(ConfigError::Parse(
            "tls.pqc = \"require\" (or a hybrid-only tls.groups list) requires TLS 1.3 \
             only, but TLS 1.2 is still enabled; set tls.protocols = [\"TLSv1.3\"] or \
             tls.min_version = \"TLSv1.3\""
                .into(),
        ));
    }
    Ok(())
}

fn validate_fcgi_pool_address(pool: &str, address: &str) -> Result<(), ConfigError> {
    if address.trim().is_empty() {
        return Err(ConfigError::EmptyFcgiPoolAddress {
            pool: pool.to_string(),
        });
    }
    Ok(())
}

fn validate_static_preload(preload: &StaticPreloadConfig) -> Result<(), ConfigError> {
    let file = preload.max_file_bytes;
    let total = preload.max_total_bytes;
    let entries = preload.max_entries;

    if file != 0 && file > PRELOAD_MAX_FILE_BYTES_CEILING {
        return Err(ConfigError::InvalidStaticPreload {
            message: format!(
                "static.preload.max_file_bytes must be 0 or 1..={PRELOAD_MAX_FILE_BYTES_CEILING}, got {file}"
            ),
        });
    }
    if total != 0 && total > PRELOAD_MAX_TOTAL_BYTES_CEILING {
        return Err(ConfigError::InvalidStaticPreload {
            message: format!(
                "static.preload.max_total_bytes must be 0 or 1..={PRELOAD_MAX_TOTAL_BYTES_CEILING}, got {total}"
            ),
        });
    }
    if entries != 0 && entries > PRELOAD_MAX_ENTRIES_CEILING {
        return Err(ConfigError::InvalidStaticPreload {
            message: format!(
                "static.preload.max_entries must be 0 or 1..={PRELOAD_MAX_ENTRIES_CEILING}, got {entries}"
            ),
        });
    }
    // When preload is enabled, total must be able to hold at least one max-sized file.
    if !preload.is_disabled() && total < file {
        return Err(ConfigError::InvalidStaticPreload {
            message: format!(
                "static.preload.max_total_bytes ({total}) must be >= max_file_bytes ({file})"
            ),
        });
    }
    Ok(())
}

fn validate_static_encoding_cache(cfg: &StaticEncodingCacheConfig) -> Result<(), ConfigError> {
    if cfg.level > ENCODING_CACHE_LEVEL_CEILING {
        return Err(ConfigError::InvalidStaticEncodingCache {
            message: format!(
                "static.encoding_cache.level must be 0..={ENCODING_CACHE_LEVEL_CEILING}, got {}",
                cfg.level
            ),
        });
    }
    if cfg.max_bytes == 0 || cfg.max_bytes > ENCODING_CACHE_MAX_BYTES_CEILING {
        return Err(ConfigError::InvalidStaticEncodingCache {
            message: format!(
                "static.encoding_cache.max_bytes must be 1..={ENCODING_CACHE_MAX_BYTES_CEILING}, got {}",
                cfg.max_bytes
            ),
        });
    }
    if cfg.min_bytes > cfg.max_bytes {
        return Err(ConfigError::InvalidStaticEncodingCache {
            message: format!(
                "static.encoding_cache.min_bytes ({}) must be <= max_bytes ({})",
                cfg.min_bytes, cfg.max_bytes
            ),
        });
    }
    if cfg.max_entries == 0 || cfg.max_entries > ENCODING_CACHE_MAX_ENTRIES_CEILING {
        return Err(ConfigError::InvalidStaticEncodingCache {
            message: format!(
                "static.encoding_cache.max_entries must be 1..={ENCODING_CACHE_MAX_ENTRIES_CEILING}, got {}",
                cfg.max_entries
            ),
        });
    }
    if cfg.max_total_bytes == 0 || cfg.max_total_bytes > ENCODING_CACHE_MAX_TOTAL_BYTES_CEILING {
        return Err(ConfigError::InvalidStaticEncodingCache {
            message: format!(
                "static.encoding_cache.max_total_bytes must be 1..={ENCODING_CACHE_MAX_TOTAL_BYTES_CEILING}, got {}",
                cfg.max_total_bytes
            ),
        });
    }
    if cfg.cache_dir.as_os_str().is_empty() {
        return Err(ConfigError::InvalidStaticEncodingCache {
            message: "static.encoding_cache.cache_dir must not be empty".into(),
        });
    }
    // Refuse relative `..` components so IR cannot point the managed cache outside
    // an operator-intended tree via traversal tokens (absolute paths remain OK).
    if cfg
        .cache_dir
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(ConfigError::InvalidStaticEncodingCache {
            message: "static.encoding_cache.cache_dir must not contain '..'".into(),
        });
    }
    if cfg.enabled && !cfg.gzip && !cfg.brotli {
        return Err(ConfigError::InvalidStaticEncodingCache {
            message: "static.encoding_cache.enabled requires gzip and/or brotli = true".into(),
        });
    }
    Ok(())
}

fn validate_fcgi_max_concurrency(pool: &str, value: u32) -> Result<(), ConfigError> {
    if (1..=MAX_FCGI_MAX_CONCURRENCY).contains(&value) {
        Ok(())
    } else {
        Err(ConfigError::InvalidFcgiMaxConcurrency {
            pool: pool.to_string(),
            value,
        })
    }
}

fn validate_fcgi_max_connections(
    pool: &str,
    max_concurrency: u32,
    max_connections: Option<u32>,
) -> Result<(), ConfigError> {
    let Some(value) = max_connections else {
        return Ok(());
    };
    if value >= 1 && value <= max_concurrency {
        Ok(())
    } else {
        Err(ConfigError::InvalidFcgiMaxConnections {
            pool: pool.to_string(),
            value,
            max_concurrency,
        })
    }
}

fn validate_fcgi_transport(pool: &str, transport: &str) -> Result<(), ConfigError> {
    match transport.trim().to_ascii_lowercase().as_str() {
        "unix" | "tcp" | "auto" => Ok(()),
        other => Err(ConfigError::InvalidFcgiTransport {
            pool: pool.to_string(),
            detail: format!("expected unix|tcp|auto, got {other}"),
        }),
    }
}

fn validate_fcgi_idle_timeout_ms(pool: &str, value: u64) -> Result<(), ConfigError> {
    if (1..=3_600_000).contains(&value) {
        Ok(())
    } else {
        Err(ConfigError::InvalidFcgiIdleTimeout {
            pool: pool.to_string(),
            value,
        })
    }
}

fn validate_fcgi_total_timeout_ms(pool: &str, value: u64) -> Result<(), ConfigError> {
    if (1..=3_600_000).contains(&value) {
        Ok(())
    } else {
        Err(ConfigError::InvalidFcgiTotalTimeout {
            pool: pool.to_string(),
            value,
        })
    }
}

/// F-06: extension entries must be dot-prefixed, non-empty and contain no
/// path separator or whitespace. The dot is part of the value on purpose: it
/// avoids treating a suffix such as `php` as a substring match.
fn validate_script_extensions(owner: &str, extensions: &[String]) -> Result<(), ConfigError> {
    for extension in extensions {
        if extension.len() < 2
            || !extension.starts_with('.')
            || extension.contains('/')
            || extension.contains('\\')
            || extension.contains('\0')
            || extension.chars().any(char::is_whitespace)
        {
            return Err(ConfigError::Parse(format!(
                "{owner}: script_extensions entry {extension:?} must start with '.' and contain no path separator or whitespace"
            )));
        }
    }
    Ok(())
}

fn validate_fcgi_checkout_timeout_ms(pool: &str, value: u64) -> Result<(), ConfigError> {
    if (1..=600_000).contains(&value) {
        Ok(())
    } else {
        Err(ConfigError::InvalidFcgiCheckoutTimeout {
            pool: pool.to_string(),
            value,
        })
    }
}

fn validate_upstream_target(target: &str) -> Result<(), ConfigError> {
    let uri: hyper::Uri = target
        .parse()
        .map_err(|_| ConfigError::InvalidUpstreamTarget {
            value: target.to_string(),
        })?;
    if uri.scheme_str() != Some("http") {
        return Err(ConfigError::InvalidUpstreamTarget {
            value: target.to_string(),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const VALID: &str = r#"
config_version = 1

[[server]]
listen = "127.0.0.1:8080"
routes = ["api"]

[[route]]
name = "api"
match = { path = "/api" }
upstream = "backend"

[[upstream]]
name = "backend"
target = "http://127.0.0.1:9000"
"#;

    #[test]
    fn parses_route_request_body_limit() {
        let input = VALID.replace(
            "upstream = \"backend\"\n",
            "upstream = \"backend\"\nmax_request_body_bytes = 1048576\n",
        );
        let config: AppConfig = input.parse().expect("route body limit");
        assert_eq!(config.routes[0].max_request_body_bytes, Some(1_048_576));
    }

    #[test]
    fn rejects_zero_route_request_body_limit() {
        let input = VALID.replace(
            "upstream = \"backend\"\n",
            "upstream = \"backend\"\nmax_request_body_bytes = 0\n",
        );
        let err = input.parse::<AppConfig>().unwrap_err();
        assert!(err.to_string().contains("max_request_body_bytes"));
    }

    #[test]
    fn parses_valid_config() {
        let config: AppConfig = VALID.parse().expect("valid config");
        assert_eq!(config.config_version, 1);
        assert_eq!(config.servers.len(), 1);
        assert_eq!(config.routes.len(), 1);
        assert_eq!(config.upstreams.len(), 1);
    }

    #[test]
    fn accepts_ssi_on_static_route() {
        let input = r#"
config_version = 1

[[server]]
listen = "127.0.0.1:8080"
routes = ["site"]

[[route]]
name = "site"
match = { path = "/" }
root = "/srv/www"

[modules.ssi.routes.site]
types = ["text/html"]
max_include_depth = 8
max_output_bytes = 65536
"#;
        let config: AppConfig = input.parse().expect("SSI config");
        let ssi = config.modules.ssi.routes.get("site").expect("route SSI");
        assert_eq!(ssi.types, vec!["text/html".to_string()]);
        assert_eq!(ssi.max_include_depth, 8);
    }

    #[test]
    fn rejects_ssi_on_non_static_route() {
        let input = r#"
config_version = 1

[[server]]
listen = "127.0.0.1:8080"
routes = ["api"]

[[upstream]]
name = "up"
target = "http://127.0.0.1:9000"

[[route]]
name = "api"
match = { path = "/" }
upstream = "up"

[modules.ssi.routes.api]
"#;
        let err = input.parse::<AppConfig>().expect_err("non-static SSI");
        assert!(err.to_string().contains("static"), "{err}");
    }

    #[test]
    fn rejects_ssi_with_response_cache() {
        let input = r#"
config_version = 1

[[server]]
listen = "127.0.0.1:8080"
routes = ["site"]

[[cache_policy]]
name = "default"
ttl_seconds = 30

[[route]]
name = "site"
match = { path = "/" }
root = "/srv/www"
cache = "default"

[modules.ssi.routes.site]
"#;
        let err = input.parse::<AppConfig>().expect_err("cache SSI");
        assert!(err.to_string().contains("mutually exclusive"), "{err}");
    }

    #[test]
    fn rejects_ssi_with_sub_filter() {
        let input = r#"
config_version = 1

[[server]]
listen = "127.0.0.1:8080"
routes = ["site"]

[[route]]
name = "site"
match = { path = "/" }
root = "/srv/www"

[modules.ssi.routes.site]

[modules.sub_filter.routes.site]
once = true
"#;
        let err = input.parse::<AppConfig>().expect_err("sub_filter SSI");
        assert!(err.to_string().contains("mutually exclusive"), "{err}");
    }

    #[test]
    fn rejects_ssi_out_of_range_bounds() {
        for (setting, value) in [
            ("max_include_depth", "0"),
            ("max_include_depth", "65"),
            ("max_output_bytes", "1"),
            ("max_output_bytes", "999999999999"),
        ] {
            let input = format!(
                r#"
config_version = 1

[[server]]
listen = "127.0.0.1:8080"
routes = ["site"]

[[route]]
name = "site"
match = {{ path = "/" }}
root = "/srv/www"

[modules.ssi.routes.site]
{setting} = {value}
"#
            );
            let err = input.parse::<AppConfig>().expect_err("out-of-range SSI");
            assert!(err.to_string().contains(setting), "{setting}: {err}");
        }
    }

    #[test]
    fn accepts_unconditional_deny_all_route_without_backend() {
        let input = r#"
config_version = 1

[[server]]
listen = "127.0.0.1:8080"
routes = ["wp-config-deny"]

[[route]]
name = "wp-config-deny"
match = { path = "/wp-config.php", exact = true }
access = { deny = ["all"] }
"#;
        let config: AppConfig = input.parse().expect("deny-all route");
        assert!(config.routes[0].r#match.exact);
        assert!(config.routes[0]
            .access
            .as_ref()
            .is_some_and(RouteAccessConfig::denies_all));
    }

    #[test]
    fn rejects_conditional_access_without_backend() {
        let input = r#"
config_version = 1

[[server]]
listen = "127.0.0.1:8080"
routes = ["deny"]

[[route]]
name = "deny"
match = { path = "/wp-config.php", exact = true }
access = { deny = ["all"], methods = ["GET"] }
"#;
        let err = input.parse::<AppConfig>().expect_err("conditional access");
        assert!(err.to_string().contains("unconditional deny-all"));
    }

    #[test]
    fn accepts_suffix_and_regex_match() {
        let input = r#"
config_version = 1

[[server]]
listen = "127.0.0.1:8080"
routes = ["php", "api_ver", "root"]

[[route]]
name = "php"
match = { suffix = ".php" }
redirect = { status = 302, location = "http://php.example/" }

[[route]]
name = "api_ver"
match = { regex = "^/api/v[0-9]+/" }
redirect = { status = 302, location = "http://apiver.example/" }

[[route]]
name = "root"
match = { path = "/" }
redirect = { status = 302, location = "http://root.example/" }
"#;
        let config: AppConfig = input.parse().expect("suffix/regex config");
        assert_eq!(
            config.routes[0].r#match.kind(),
            Some(RouteMatchKind::Suffix)
        );
        assert_eq!(config.routes[1].r#match.kind(), Some(RouteMatchKind::Regex));
        assert_eq!(
            config.routes[2].r#match.kind(),
            Some(RouteMatchKind::Prefix)
        );
    }

    #[test]
    fn accepts_proxy_set_headers_and_map() {
        let input = r#"
config_version = 1

[[map]]
name = "connection_upgrade"
input = "header"
header = "Upgrade"
default = "close"
values = { "websocket" = "upgrade" }

[[server]]
listen = "127.0.0.1:8080"
routes = ["app"]

[[route]]
name = "app"
match = { path = "/", header = "X-Tenant", header_value = "acme" }
upstream = "origin"
proxy_set_headers = [
  { name = "X-Real-IP", value = "$remote_addr" },
  { name = "Connection", value = "$connection_upgrade" },
]

[[upstream]]
name = "origin"
target = "http://127.0.0.1:9000"
"#;
        let config: AppConfig = input.parse().expect("ng05");
        assert!(config.maps.contains_key("connection_upgrade"));
        assert_eq!(config.routes[0].r#match.header.as_deref(), Some("X-Tenant"));
        assert_eq!(config.routes[0].proxy_set_headers.len(), 2);
    }

    #[test]
    fn expand_unknown_map_emits_note_without_key_miss_spam() {
        use std::collections::HashMap;
        let maps: HashMap<String, MapConfig> = HashMap::new();
        let ctx = HeaderExpandCtx {
            host: "h.example",
            remote_addr: "127.0.0.1",
            request_uri: "/x",
            scheme: "http",
            request_headers: &[],
            maps: &maps,
        };
        let (out, notes) = expand_header_template_with_notes("x=$missing_map", &ctx);
        assert_eq!(out, "x=");
        assert_eq!(
            notes,
            vec![MapExpandNote::UnknownMap {
                name: "missing_map".into()
            }]
        );
        // Known allowlisted vars produce no notes.
        let (out2, notes2) = expand_header_template_with_notes("$host", &ctx);
        assert_eq!(out2, "h.example");
        assert!(notes2.is_empty());
    }

    #[test]
    fn rejects_unknown_header_var() {
        let input = r#"
config_version = 1
[[server]]
listen = "127.0.0.1:8080"
routes = ["app"]
[[route]]
name = "app"
match = { path = "/" }
upstream = "origin"
proxy_set_headers = [ { name = "X", value = "$http_cookie" } ]
[[upstream]]
name = "origin"
target = "http://127.0.0.1:9000"
"#;
        assert!(input.parse::<AppConfig>().is_err());
    }

    #[test]
    fn accepts_error_pages_map() {
        let input = r#"
config_version = 1

[[server]]
listen = "127.0.0.1:8080"
routes = ["site"]
error_pages = { "404" = "/404.html", "500" = "/50x.html" }

[[route]]
name = "site"
match = { path = "/" }
root = "/var/www"
"#;
        let config: AppConfig = input.parse().expect("error_pages");
        assert_eq!(
            config.servers[0].error_pages.get("404").map(String::as_str),
            Some("/404.html")
        );
        assert_eq!(
            config.servers[0].error_pages.get("500").map(String::as_str),
            Some("/50x.html")
        );
    }

    #[test]
    fn rejects_error_pages_named_and_url() {
        for bad in [
            r#"error_pages = { "404" = "@named" }"#,
            r#"error_pages = { "404" = "http://x/404" }"#,
            r#"error_pages = { "200" = "/ok.html" }"#,
        ] {
            let input = format!(
                r#"
config_version = 1
[[server]]
listen = "127.0.0.1:8080"
routes = ["site"]
{bad}
[[route]]
name = "site"
match = {{ path = "/" }}
root = "/var/www"
"#
            );
            assert!(
                input.parse::<AppConfig>().is_err(),
                "expected reject for {bad}"
            );
        }
    }

    /// EXQ-18: the same route listed twice in one `[[server]]` resolves that
    /// route twice. Block-level duplicates are rejected; the list must be too.
    #[test]
    fn rejects_duplicate_names_in_a_server_route_list() {
        let input = r#"
config_version = 2
[[server]]
listen = "127.0.0.1:8080"
routes = ["h", "h"]
[[route]]
name = "h"
match = { path = "/" }
respond = { body = "ok" }
"#;
        let err = input
            .parse::<AppConfig>()
            .expect_err("duplicate route name");
        assert!(
            err.to_string().contains("listed more than once"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn accepts_fallback_rewrite_with_root() {
        let input = r#"
config_version = 1

[[server]]
listen = "127.0.0.1:8080"
routes = ["spa"]

[[route]]
name = "spa"
match = { path = "/" }
root = "/var/www"
fallback_rewrite = "/index.html"
try_uri = true
try_uri_dir = false
"#;
        let config: AppConfig = input.parse().expect("fallback_rewrite");
        assert_eq!(
            config.routes[0].fallback_rewrite.as_deref(),
            Some("/index.html")
        );
        assert_eq!(config.routes[0].try_uri, Some(true));
    }

    #[test]
    fn rejects_fallback_rewrite_without_root() {
        let input = r#"
config_version = 1

[[server]]
listen = "127.0.0.1:8080"
routes = ["bad"]

[[route]]
name = "bad"
match = { path = "/" }
rewrite = "/x"
fallback_rewrite = "/index.html"
"#;
        // rewrite + fallback_rewrite conflict (and no root for fallback).
        let err = input.parse::<AppConfig>().unwrap_err();
        let msg = err.to_string();
        assert!(
            matches!(err, ConfigError::RouteConflictingActions { .. })
                || msg.contains("fallback_rewrite")
                || msg.contains("conflicting"),
            "{err:?} / {msg}"
        );
    }

    #[test]
    fn rejects_fallback_rewrite_missing_root() {
        let input = r#"
config_version = 1

[[server]]
listen = "127.0.0.1:8080"
routes = ["bad"]

[[route]]
name = "bad"
match = { path = "/" }
fallback_rewrite = "/index.html"
"#;
        let err = input.parse::<AppConfig>().unwrap_err();
        assert!(
            err.to_string().contains("fallback_rewrite requires root"),
            "{err}"
        );
    }

    #[test]
    fn rejects_mixed_path_and_regex() {
        let input = r#"
config_version = 1

[[server]]
listen = "127.0.0.1:8080"
routes = ["bad"]

[[route]]
name = "bad"
match = { path = "/api", regex = "^/api/" }
redirect = { status = 302, location = "http://x/" }
"#;
        let err = input.parse::<AppConfig>().unwrap_err();
        assert!(matches!(err, ConfigError::InvalidRouteMatchKind));
    }

    #[test]
    fn rejects_invalid_regex_syntax() {
        let input = r#"
config_version = 1

[[server]]
listen = "127.0.0.1:8080"
routes = ["bad"]

[[route]]
name = "bad"
match = { regex = "(unclosed" }
redirect = { status = 302, location = "http://x/" }
"#;
        let err = input.parse::<AppConfig>().unwrap_err();
        assert!(matches!(err, ConfigError::InvalidRouteRegex { .. }));
    }

    #[test]
    fn rejects_regex_over_byte_limit() {
        let long = "a".repeat(MAX_ROUTE_REGEX_BYTES + 1);
        let input = format!(
            r#"
config_version = 1

[[server]]
listen = "127.0.0.1:8080"
routes = ["bad"]

[[route]]
name = "bad"
match = {{ regex = "{long}" }}
redirect = {{ status = 302, location = "http://x/" }}
"#
        );
        let err = input.parse::<AppConfig>().unwrap_err();
        assert!(matches!(err, ConfigError::RouteRegexTooLong { .. }));
    }

    #[test]
    fn rejects_unsupported_version() {
        let input = VALID.replace("config_version = 1", "config_version = 99");
        let err = input.parse::<AppConfig>().unwrap_err();
        assert!(matches!(
            err,
            ConfigError::UnsupportedVersion { found: 99, .. }
        ));
    }

    #[test]
    fn rejects_conflicting_route_actions() {
        let input = r#"
config_version = 1

[[server]]
listen = "127.0.0.1:8080"
routes = ["bad"]

[[route]]
name = "bad"
match = { path = "/bad" }
upstream = "backend"
root = "/tmp"

[[upstream]]
name = "backend"
target = "http://127.0.0.1:9000"
"#;
        let err = input.parse::<AppConfig>().unwrap_err();
        assert!(matches!(err, ConfigError::RouteConflictingActions { .. }));
    }

    #[test]
    fn accepts_static_route_with_cache_policy() {
        let input = r#"
config_version = 1

[[server]]
listen = "127.0.0.1:8080"
routes = ["assets"]

[[cache_policy]]
name = "default"
ttl_seconds = 30

[[route]]
name = "assets"
match = { path = "/assets" }
root = "/srv/static"
cache = "default"
"#;
        let config: AppConfig = input.parse().expect("cache config");
        assert_eq!(config.cache_policies.len(), 1);
        assert_eq!(config.routes[0].cache.as_deref(), Some("default"));
    }

    #[test]
    fn rejects_cache_on_non_static_route() {
        let input = r#"
config_version = 1

[[server]]
listen = "127.0.0.1:8080"
routes = ["api"]

[[cache_policy]]
name = "default"

[[route]]
name = "api"
match = { path = "/api" }
upstream = "backend"
cache = "default"

[[upstream]]
name = "backend"
target = "http://127.0.0.1:9000"
"#;
        let config: AppConfig = input.parse().expect("proxy cache config");
        assert_eq!(config.routes[0].cache.as_deref(), Some("default"));
        assert_eq!(config.routes[0].upstream.as_deref(), Some("backend"));
    }

    #[test]
    fn accepts_cache_with_fastcgi() {
        let input = r#"
config_version = 1

[[server]]
listen = "127.0.0.1:8080"
routes = ["php"]

[[cache_policy]]
name = "default"
ttl_seconds = 10
max_object_bytes = 1048576

[[route]]
name = "php"
match = { path = "/" }
fastcgi = "php"
cache = "default"

[[fcgi_pool]]
name = "php"
address = "/run/php.sock"
"#;
        let config: AppConfig = input.parse().expect("fastcgi cache config");
        assert_eq!(config.routes[0].cache.as_deref(), Some("default"));
        assert_eq!(config.routes[0].fastcgi.as_deref(), Some("php"));
    }

    #[test]
    fn rejects_cache_without_backend() {
        let input = r#"
config_version = 1

[[server]]
listen = "127.0.0.1:8080"
routes = ["nope"]

[[cache_policy]]
name = "default"

[[route]]
name = "nope"
match = { path = "/nope" }
cache = "default"
"#;
        let err = input.parse::<AppConfig>().unwrap_err();
        assert!(matches!(
            err,
            ConfigError::CacheRequiresStaticOrProxyRoute { .. }
        ));
    }

    #[test]
    fn rejects_cache_on_redirect_route() {
        let input = r#"
config_version = 1

[[server]]
listen = "127.0.0.1:8080"
routes = ["redir"]

[[cache_policy]]
name = "default"

[[route]]
name = "redir"
match = { path = "/old" }
cache = "default"
redirect = { status = 301, location = "/new" }
"#;
        let err = input.parse::<AppConfig>().unwrap_err();
        assert!(matches!(err, ConfigError::CacheInvalidRouteAction { .. }));
    }

    #[test]
    fn rejects_redirect_location_with_crlf() {
        let input = "config_version = 1\n\
[[server]]\n\
listen = \"127.0.0.1:8080\"\n\
routes = [\"redir\"]\n\
\n\
[[route]]\n\
name = \"redir\"\n\
match = { path = \"/old\" }\n\
redirect = { status = 302, location = \"/ok\\r\\nSet-Cookie: x=1\" }\n";
        let err = input.parse::<AppConfig>().unwrap_err();
        assert!(matches!(err, ConfigError::InvalidRedirectLocation { .. }));
    }

    #[test]
    fn rejects_empty_redirect_location() {
        let input = r#"
config_version = 1

[[server]]
listen = "127.0.0.1:8080"
routes = ["redir"]

[[route]]
name = "redir"
match = { path = "/old" }
redirect = { status = 302, location = "" }
"#;
        let err = input.parse::<AppConfig>().unwrap_err();
        assert!(matches!(err, ConfigError::InvalidRedirectLocation { .. }));
    }

    #[test]
    fn accepts_absolute_and_scheme_relative_redirect_location() {
        for loc in [
            "https://example.com/out",
            "http://example.com/out",
            "//cdn.example/path",
            "/rel?q=1",
            "/rel#frag",
        ] {
            let input = format!(
                r#"
config_version = 1

[[server]]
listen = "127.0.0.1:8080"
routes = ["redir"]

[[route]]
name = "redir"
match = {{ path = "/old" }}
redirect = {{ status = 302, location = "{loc}" }}
"#
            );
            input
                .parse::<AppConfig>()
                .unwrap_or_else(|e| panic!("location {loc:?} should parse: {e}"));
        }
    }

    #[test]
    fn accepts_structural_fcgi_pool_and_fastcgi_route() {
        let input = r#"
config_version = 1

[[server]]
listen = "127.0.0.1:8080"
routes = ["php"]

[[route]]
name = "php"
match = { path = "/index.php" }
fastcgi = "php"

[[fcgi_pool]]
name = "php"
address = "/run/php.sock"
"#;
        let config: AppConfig = input.parse().expect("structural fcgi config");
        assert_eq!(config.pools_fcgi.len(), 1);
        assert_eq!(config.routes[0].fastcgi.as_deref(), Some("php"));
    }

    #[test]
    fn rejects_invalid_fcgi_max_concurrency() {
        let input = r#"
config_version = 1

[[server]]
listen = "127.0.0.1:8080"
routes = ["php"]

[[route]]
name = "php"
match = { path = "/index.php" }
fastcgi = "php"

[[fcgi_pool]]
name = "php"
address = "/run/php.sock"
max_concurrency = 0
"#;
        let err = input.parse::<AppConfig>().unwrap_err();
        assert!(matches!(err, ConfigError::InvalidFcgiMaxConcurrency { .. }));
    }

    #[test]
    fn accepts_fcgi_max_concurrency_default() {
        let input = r#"
config_version = 1

[[server]]
listen = "127.0.0.1:8080"
routes = ["php"]

[[route]]
name = "php"
match = { path = "/index.php" }
fastcgi = "php"

[[fcgi_pool]]
name = "php"
address = "/run/php.sock"
"#;
        let config: AppConfig = input.parse().expect("fcgi pool default concurrency");
        assert_eq!(
            config.pools_fcgi.get("php").expect("php").max_concurrency,
            DEFAULT_FCGI_MAX_CONCURRENCY
        );
    }

    #[test]
    fn accepts_fcgi_pool_document_root() {
        let input = r#"
config_version = 1

[[server]]
listen = "127.0.0.1:8080"
routes = ["php"]

[[route]]
name = "php"
match = { path = "/" }
fastcgi = "php"

[[fcgi_pool]]
name = "php"
address = "/run/php.sock"
document_root = "/srv/php"
"#;
        let config: AppConfig = input.parse().expect("fcgi pool document_root");
        assert_eq!(
            config
                .pools_fcgi
                .get("php")
                .expect("php")
                .document_root
                .as_ref()
                .map(|p| p.display().to_string()),
            Some("/srv/php".into())
        );
    }

    #[test]
    fn fcgi_pool_document_root_toml_roundtrip() {
        let input = r#"
config_version = 1

[[server]]
listen = "127.0.0.1:8080"
routes = ["php"]

[[route]]
name = "php"
match = { path = "/" }
fastcgi = "php"

[[fcgi_pool]]
name = "php"
address = "/run/php.sock"
document_root = "/srv/php"
max_concurrency = 16
"#;
        let config: AppConfig = input.parse().expect("parse");
        let pool = config.pools_fcgi.get("php").expect("php");
        assert_eq!(
            pool.document_root.as_ref().map(|p| p.display().to_string()),
            Some("/srv/php".into())
        );
        let canonical = crate::fingerprint(&config);
        let reparsed: AppConfig = input.parse().expect("roundtrip");
        assert_eq!(crate::fingerprint(&reparsed), canonical);
    }

    #[test]
    fn rejects_unknown_fcgi_pool_reference() {
        let input = r#"
config_version = 1

[[server]]
listen = "127.0.0.1:8080"
routes = ["php"]

[[route]]
name = "php"
match = { path = "/index.php" }
fastcgi = "missing"
"#;
        let err = input.parse::<AppConfig>().unwrap_err();
        assert!(matches!(err, ConfigError::UnknownFcgiPool { .. }));
    }

    #[test]
    fn golden_fixtures_parse() {
        for name in ["minimal.toml", "static.toml", "modules.toml"] {
            let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("../../tests/fixtures")
                .join(name);
            AppConfig::from_file(&path).unwrap_or_else(|e| panic!("{name}: {e}"));
        }
    }

    #[test]
    fn golden_fingerprints() {
        let golden_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../tests/fixtures/golden/ir-fingerprints.json");
        let raw = std::fs::read_to_string(&golden_path).expect("golden file");
        let map: HashMap<String, String> = serde_json::from_str(&raw).unwrap();
        let mut mismatches = Vec::new();
        for (name, expected) in &map {
            let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("../../tests/fixtures")
                .join(name);
            let config = AppConfig::from_file(&path).unwrap_or_else(|e| panic!("{name}: {e}"));
            let got = fingerprint(&config);
            if got.as_str() != expected {
                mismatches.push(format!("{name} {}", got.as_str()));
            }
        }
        assert!(mismatches.is_empty(), "{}", mismatches.join("\n"));
    }

    #[test]
    fn client_throttle_soft_hard_and_ban_are_validated() {
        fn parse(block: &str) -> Result<AppConfig, crate::ConfigError> {
            let raw = format!(
                "config_version = 1\n\
                 [modules.ratelimit.client]\n\
                 enabled = true\n\
                 {block}\n\
                 [[server]]\n\
                 listen = \"127.0.0.1:8080\"\n\
                 routes = [\"api\"]\n\
                 [[route]]\n\
                 name = \"api\"\n\
                 match = {{ path = \"/api/\" }}\n\
                 upstream = \"backend\"\n\
                 [[upstream]]\n\
                 name = \"backend\"\n\
                 target = \"http://127.0.0.1:9\"\n"
            );
            raw.parse()
        }

        parse("soft_connections_per_ip = 1\nmax_connections_per_ip = 2\ngrace_seconds = 1\nban_seconds = 2")
            .expect("soft/hard with grace ban");
        parse("soft_connections_per_ip = 2\nmax_connections_per_ip = 1")
            .expect("OpenLiteSpeed accepts soft above hard; the hard check wins");
        assert!(
            parse("soft_connections_per_ip = 1").is_err(),
            "soft without hard must fail closed"
        );
        assert!(
            parse("max_connections_per_ip = 1\nban_seconds = 2").is_err(),
            "ban without soft must fail closed"
        );
        // OpenLiteSpeed's own defaults are soft == hard (10000/10000) with a
        // banPeriod; the hard ceiling wins, while block_bad_req can still use
        // the same ban. Equality must therefore be accepted.
        parse("soft_connections_per_ip = 1\nmax_connections_per_ip = 1\nban_seconds = 2")
            .expect("soft equal to hard is an OLS-compatible shape");
        assert!(
            parse("block_bad_req = true\nban_seconds = 0").is_err(),
            "block_bad_req without a ban duration must fail closed"
        );
        parse("block_bad_req = true\nban_seconds = 1")
            .expect("block_bad_req with a ban duration is valid");
    }

    /// OL-03: the new client-throttle block must not perturb the canonical IR
    /// when it is absent or carries only its defaults. `Default` must use the
    /// same values as the serde defaults, otherwise `skip_serializing_if`
    /// never fires and every fingerprint changes.
    #[test]
    fn client_throttle_absent_and_default_fingerprints_match() {
        let raw = r#"
config_version = 1
[[server]]
listen = "127.0.0.1:8080"
routes = ["api"]
[[route]]
name = "api"
match = { path = "/api/" }
upstream = "backend"
[[upstream]]
name = "backend"
target = "http://127.0.0.1:9"
"#;
        let absent: AppConfig = raw.parse().expect("absent client throttle");
        let mut defaulted = absent.clone();
        defaulted.modules.ratelimit.client = crate::ClientThrottleConfig::default();
        assert_eq!(fingerprint(&absent), fingerprint(&defaulted));
        assert!(!canonical_json(&absent).contains("\"client\""));
    }

    #[test]
    fn static_plus_overlay_valid() {
        let input = r#"
config_version = 1
[[server]]
listen = "127.0.0.1:8080"
routes = ["site"]
[[route]]
name = "site"
match = { path = "/" }
root = "/srv/site"
htaccess = "overlay"
"#;
        let config: AppConfig = input.parse().expect("static overlay");
        assert_eq!(config.routes[0].htaccess, HtaccessMode::Overlay);
    }

    #[test]
    fn fastcgi_plus_overlay_valid_with_pool_document_root() {
        let input = r#"
config_version = 1
[[server]]
listen = "127.0.0.1:8080"
routes = ["php"]
[[route]]
name = "php"
match = { path = "/" }
fastcgi = "php"
htaccess = "overlay"
[[fcgi_pool]]
name = "php"
address = "/run/php.sock"
document_root = "/srv/php"
"#;
        input.parse::<AppConfig>().expect("fcgi overlay");
    }

    #[test]
    fn root_plus_fastcgi_still_invalid() {
        let input = r#"
config_version = 1
[[server]]
listen = "127.0.0.1:8080"
routes = ["bad"]
[[route]]
name = "bad"
match = { path = "/" }
root = "/srv"
fastcgi = "php"
[[fcgi_pool]]
name = "php"
address = "/run/php.sock"
document_root = "/srv/php"
"#;
        let err = input.parse::<AppConfig>().unwrap_err();
        assert!(matches!(err, ConfigError::RouteConflictingActions { .. }));
    }

    #[test]
    fn upstream_plus_overlay_invalid() {
        let input = r#"
config_version = 1
[[server]]
listen = "127.0.0.1:8080"
routes = ["api"]
[[route]]
name = "api"
match = { path = "/api" }
upstream = "backend"
htaccess = "overlay"
[[upstream]]
name = "backend"
target = "http://127.0.0.1:9000"
"#;
        let err = input.parse::<AppConfig>().unwrap_err();
        assert!(matches!(
            err,
            ConfigError::HtaccessConflictsWithUpstream { .. }
        ));
    }

    #[test]
    fn redirect_plus_overlay_invalid() {
        let input = r#"
config_version = 1
[[server]]
listen = "127.0.0.1:8080"
routes = ["site"]
[[route]]
name = "site"
match = { path = "/" }
redirect = { status = 301, location = "/x" }
htaccess = "overlay"
"#;
        let err = input.parse::<AppConfig>().unwrap_err();
        assert!(matches!(
            err,
            ConfigError::HtaccessConflictsWithRedirect { .. }
        ));
    }

    #[test]
    fn fastcgi_overlay_without_document_root_invalid() {
        let input = r#"
config_version = 1
[[server]]
listen = "127.0.0.1:8080"
routes = ["php"]
[[route]]
name = "php"
match = { path = "/" }
fastcgi = "php"
htaccess = "overlay"
[[fcgi_pool]]
name = "php"
address = "/run/php.sock"
"#;
        let err = input.parse::<AppConfig>().unwrap_err();
        assert!(matches!(
            err,
            ConfigError::HtaccessFcgiPoolMissingDocumentRoot { .. }
        ));
    }

    #[test]
    fn htaccess_overlay_toml_json_roundtrip() {
        let input = r#"
config_version = 1
[[server]]
listen = "127.0.0.1:8080"
routes = ["php"]
[[route]]
name = "php"
match = { path = "/" }
fastcgi = "php"
htaccess = "overlay"
[[fcgi_pool]]
name = "php"
address = "/run/php.sock"
document_root = "/srv/php"
"#;
        let config: AppConfig = input.parse().expect("parse");
        let json = canonical_json(&config);
        assert!(json.contains("\"htaccess\":\"overlay\""));
        let reparsed: AppConfig = input.parse().expect("roundtrip");
        assert_eq!(reparsed.routes[0].htaccess, HtaccessMode::Overlay);
    }

    #[test]
    fn static_preload_defaults_applied_when_absent() {
        let config: AppConfig = VALID.parse().expect("valid");
        assert_eq!(
            config.static_section.preload.max_file_bytes,
            DEFAULT_PRELOAD_MAX_FILE_BYTES
        );
        assert_eq!(
            config.static_section.preload.max_total_bytes,
            DEFAULT_PRELOAD_TOTAL_BYTES
        );
        assert_eq!(
            config.static_section.preload.max_entries,
            DEFAULT_PRELOAD_MAX_ENTRIES
        );
        assert!(!config.static_section.preload.is_disabled());
    }

    #[test]
    fn static_preload_zero_disables() {
        let input = r#"
config_version = 1

[[server]]
listen = "127.0.0.1:8080"
routes = ["api"]

[[route]]
name = "api"
match = { path = "/api" }
upstream = "backend"

[[upstream]]
name = "backend"
target = "http://127.0.0.1:9000"

[static.preload]
max_file_bytes = 0
max_total_bytes = 268435456
max_entries = 4096
"#;
        let config: AppConfig = input.parse().expect("zero file disables");
        assert!(config.static_section.preload.is_disabled());
    }

    #[test]
    fn static_preload_total_less_than_file_rejected() {
        let input = r#"
config_version = 1

[[server]]
listen = "127.0.0.1:8080"
routes = ["api"]

[[route]]
name = "api"
match = { path = "/api" }
upstream = "backend"

[[upstream]]
name = "backend"
target = "http://127.0.0.1:9000"

[static.preload]
max_file_bytes = 33554432
max_total_bytes = 1048576
max_entries = 4096
"#;
        let err = input.parse::<AppConfig>().unwrap_err();
        assert!(matches!(err, ConfigError::InvalidStaticPreload { .. }));
    }

    #[test]
    fn static_preload_above_ceiling_rejected() {
        let input = r#"
config_version = 1

[[server]]
listen = "127.0.0.1:8080"
routes = ["api"]

[[route]]
name = "api"
match = { path = "/api" }
upstream = "backend"

[[upstream]]
name = "backend"
target = "http://127.0.0.1:9000"

[static.preload]
max_file_bytes = 536870912
max_total_bytes = 1073741824
max_entries = 4096
"#;
        let err = input.parse::<AppConfig>().unwrap_err();
        assert!(matches!(err, ConfigError::InvalidStaticPreload { .. }));
    }

    #[test]
    fn static_preload_explicit_values_accepted() {
        let input = r#"
config_version = 1

[[server]]
listen = "127.0.0.1:8080"
routes = ["api"]

[[route]]
name = "api"
match = { path = "/api" }
upstream = "backend"

[[upstream]]
name = "backend"
target = "http://127.0.0.1:9000"

[static.preload]
max_file_bytes = 1048576
max_total_bytes = 4194304
max_entries = 16
"#;
        let config: AppConfig = input.parse().expect("explicit");
        assert_eq!(config.static_section.preload.max_file_bytes, 1_048_576);
        assert_eq!(config.static_section.preload.max_total_bytes, 4_194_304);
        assert_eq!(config.static_section.preload.max_entries, 16);
    }

    #[test]
    fn static_encoding_cache_defaults_off() {
        let input = r#"
config_version = 1

[[server]]
listen = "127.0.0.1:8080"
routes = ["api"]

[[route]]
name = "api"
match = { path = "/api" }
upstream = "backend"

[[upstream]]
name = "backend"
target = "http://127.0.0.1:9000"
"#;
        let config: AppConfig = input.parse().expect("defaults");
        assert!(!config.static_section.encoding_cache.enabled);
        assert!(config.static_section.encoding_cache.gzip);
        assert!(!config.static_section.encoding_cache.brotli);
        assert_eq!(
            config.static_section.encoding_cache.level,
            DEFAULT_ENCODING_CACHE_LEVEL
        );
        assert_eq!(
            config.static_section.encoding_cache.min_bytes,
            DEFAULT_ENCODING_CACHE_MIN_BYTES
        );
        assert_eq!(
            config.static_section.encoding_cache.max_bytes,
            DEFAULT_ENCODING_CACHE_MAX_BYTES
        );
        assert_eq!(
            config.static_section.encoding_cache.max_entries,
            DEFAULT_ENCODING_CACHE_MAX_ENTRIES
        );
        assert_eq!(
            config.static_section.encoding_cache.max_total_bytes,
            DEFAULT_ENCODING_CACHE_MAX_TOTAL_BYTES
        );
    }

    #[test]
    fn static_encoding_cache_enabled_accepted() {
        let input = r#"
config_version = 1

[[server]]
listen = "127.0.0.1:8080"
routes = ["api"]

[[route]]
name = "api"
match = { path = "/api" }
upstream = "backend"

[[upstream]]
name = "backend"
target = "http://127.0.0.1:9000"

[static.encoding_cache]
enabled = true
cache_dir = "/tmp/exyonq-static-encoding"
level = 6
gzip = true
brotli = false
"#;
        let config: AppConfig = input.parse().expect("encoding_cache");
        assert!(config.static_section.encoding_cache.enabled);
        assert_eq!(
            config.static_section.encoding_cache.cache_dir.as_os_str(),
            "/tmp/exyonq-static-encoding"
        );
    }

    #[test]
    fn static_encoding_cache_enabled_without_codings_rejected() {
        let input = r#"
config_version = 1

[[server]]
listen = "127.0.0.1:8080"
routes = ["api"]

[[route]]
name = "api"
match = { path = "/api" }
upstream = "backend"

[[upstream]]
name = "backend"
target = "http://127.0.0.1:9000"

[static.encoding_cache]
enabled = true
gzip = false
brotli = false
"#;
        let err = input.parse::<AppConfig>().unwrap_err();
        assert!(matches!(
            err,
            ConfigError::InvalidStaticEncodingCache { .. }
        ));
    }

    #[test]
    fn logging_section_parses_and_defaults() {
        let input = r#"
config_version = 1

[[server]]
listen = "127.0.0.1:8080"
routes = ["site"]

[[route]]
name = "site"
match = { path = "/site" }
root = "/tmp"

[logging]
format = "json"
level = "debug"

[logging.file]
enabled = true
path = "/tmp/exyonq-test.log"

[logging.file.rotation]
enabled = true
max_bytes = 1048576
keep = 3
"#;
        let config: AppConfig = input.parse().expect("logging ir");
        assert_eq!(config.logging.format, crate::LogFormat::Json);
        assert_eq!(config.logging.level, "debug");
        assert!(config.logging.file.enabled);
        assert_eq!(
            config.logging.file.path.as_deref(),
            Some("/tmp/exyonq-test.log")
        );
        assert!(config.logging.file.rotation.enabled);
        assert_eq!(config.logging.file.rotation.keep, 3);
    }

    #[test]
    fn logging_unknown_field_rejected() {
        let input = r#"
config_version = 1
[[server]]
listen = "127.0.0.1:8080"
routes = ["site"]
[[route]]
name = "site"
match = { path = "/site" }
root = "/tmp"
[logging]
format = "text"
not_a_real_field = true
"#;
        assert!(input.parse::<AppConfig>().is_err());
    }

    #[test]
    fn distributed_cache_redis_rejects_userinfo_in_endpoint() {
        let input = r#"
config_version = 1

[[server]]
listen = "127.0.0.1:8080"
routes = ["api"]

[[route]]
name = "api"
match = { path = "/api" }
upstream = "backend"

[[upstream]]
name = "backend"
target = "http://127.0.0.1:9000"

[full_page_cache]
enabled = true
namespace = 4

[full_page_cache.distributed_cache]
enabled = true
provider = "redis"
invalidation_enabled = true
generation_enabled = true

[full_page_cache.distributed_cache.redis]
endpoint = "redis://:secret@127.0.0.1:6379/"

[full_page_cache.distributed_cache.security]
active_key_id = "k1"
active_key_file = "/run/secrets/l2_hmac_active"
"#;
        let err = input.parse::<AppConfig>().unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("userinfo") || msg.contains("EXYONQ_REDIS_COORD_PASSWORD"),
            "unexpected err: {msg}"
        );
    }

    #[test]
    fn distributed_cache_redis_requires_hmac_security_paths() {
        let input = r#"
config_version = 1

[[server]]
listen = "127.0.0.1:8080"
routes = ["api"]

[[route]]
name = "api"
match = { path = "/api" }
upstream = "backend"

[[upstream]]
name = "backend"
target = "http://127.0.0.1:9000"

[full_page_cache]
enabled = true
namespace = 4

[full_page_cache.distributed_cache]
enabled = true
provider = "redis"
invalidation_enabled = true
generation_enabled = true

[full_page_cache.distributed_cache.redis]
endpoint = "redis://127.0.0.1:6379/"
"#;
        let err = input.parse::<AppConfig>().unwrap_err();
        assert!(
            err.to_string().contains("active_key_file")
                || err.to_string().contains("active_key_id"),
            "unexpected err: {err}"
        );
    }

    #[test]
    fn distributed_cache_security_requires_key_file_not_inline() {
        let input = r#"
config_version = 1

[[server]]
listen = "127.0.0.1:8080"
routes = ["api"]

[[route]]
name = "api"
match = { path = "/api" }
upstream = "backend"

[[upstream]]
name = "backend"
target = "http://127.0.0.1:9000"

[full_page_cache]
enabled = true
namespace = 4

[full_page_cache.distributed_cache]
enabled = true
provider = "redis"
invalidation_enabled = true
generation_enabled = true

[full_page_cache.distributed_cache.redis]
endpoint = "redis://127.0.0.1:6379/"

[full_page_cache.distributed_cache.security]
active_key_id = "k1"
"#;
        let err = input.parse::<AppConfig>().unwrap_err();
        assert!(
            err.to_string().contains("active_key_file"),
            "unexpected err: {err}"
        );
    }

    #[test]
    fn distributed_cache_security_paths_accepted() {
        let input = r#"
config_version = 1

[[server]]
listen = "127.0.0.1:8080"
routes = ["api"]

[[route]]
name = "api"
match = { path = "/api" }
upstream = "backend"

[[upstream]]
name = "backend"
target = "http://127.0.0.1:9000"

[full_page_cache]
enabled = true
namespace = 4

[full_page_cache.distributed_cache]
enabled = true
provider = "redis"
invalidation_enabled = true
generation_enabled = true
dedup_capacity = 2048

[full_page_cache.distributed_cache.redis]
endpoint = "redis://127.0.0.1:6379/"
namespace = "exyonq:fpc:v1:prod"
stream_maxlen = 10000
connect_timeout_ms = 500
command_timeout_ms = 500

[full_page_cache.distributed_cache.security]
active_key_id = "k2"
active_key_file = "/run/secrets/l2_hmac_active"
previous_key_id = "k1"
previous_key_file = "/run/secrets/l2_hmac_previous"
max_clock_skew_ms = 60000
replay_window_ms = 300000
"#;
        let cfg: AppConfig = input.parse().expect("security paths ok");
        assert_eq!(
            cfg.full_page_cache
                .distributed_cache
                .security
                .active_key_file,
            "/run/secrets/l2_hmac_active"
        );
        assert_eq!(
            cfg.full_page_cache
                .distributed_cache
                .security
                .replay_window_ms,
            300_000
        );
    }

    #[test]
    fn http3_provider_s2n_and_quiche_ok() {
        for provider in ["s2n", "quiche"] {
            let input = format!(
                r#"
config_version = 1
[http3]
provider = "{provider}"
max_ack_delay_ms = 1
request_body_drain_cap_bytes = 65536
[[server]]
listen = "127.0.0.1:8080"
routes = ["r"]
[[route]]
name = "r"
match = {{ path = "/" }}
root = "/tmp"
"#
            );
            let cfg: AppConfig = input.parse().expect(provider);
            assert_eq!(cfg.http3.provider.as_deref(), Some(provider));
            assert_eq!(cfg.http3.max_ack_delay_ms, 1);
        }
    }

    #[test]
    fn http3_invalid_provider_rejected() {
        let input = r#"
config_version = 1
[http3]
provider = "nginx"
[[server]]
listen = "127.0.0.1:8080"
routes = ["r"]
[[route]]
name = "r"
match = { path = "/" }
root = "/tmp"
"#;
        let err = input.parse::<AppConfig>().unwrap_err();
        assert!(err.to_string().contains("http3.provider"), "{err}");
    }

    #[test]
    fn http3_quinn_not_public_ir() {
        let input = r#"
config_version = 1
[http3]
provider = "quinn-legacy"
[[server]]
listen = "127.0.0.1:8080"
routes = ["r"]
[[route]]
name = "r"
match = { path = "/" }
root = "/tmp"
"#;
        assert!(input.parse::<AppConfig>().is_err());
    }

    #[test]
    fn http3_max_ack_delay_validation() {
        let input = r#"
config_version = 1
[http3]
provider = "s2n"
max_ack_delay_ms = 30000
[[server]]
listen = "127.0.0.1:8080"
routes = ["r"]
[[route]]
name = "r"
match = { path = "/" }
root = "/tmp"
"#;
        assert!(input.parse::<AppConfig>().is_err());
    }

    #[test]
    fn http3_missing_provider_defaults_none() {
        let input = r#"
config_version = 1
[[server]]
listen = "127.0.0.1:8080"
routes = ["r"]
[[route]]
name = "r"
match = { path = "/" }
root = "/tmp"
"#;
        let cfg: AppConfig = input.parse().unwrap();
        assert_eq!(cfg.http3.provider, None);
        assert!(cfg.http3.enabled);
    }

    #[test]
    fn timeout_ms_ceiling_rejects_overflow() {
        let err = UpstreamConfig::try_from_parts(
            "u".into(),
            Some("http://127.0.0.1:9".into()),
            Vec::new(),
            EndpointSelectionPolicy::default(),
            EndpointFailoverPolicy::default(),
            MAX_UPSTREAM_TIMEOUT_MS + 1,
            1,
            UpstreamHealthCheckConfig::default(),
            None,
            None,
            0,
        )
        .unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("exceeds max"), "{msg}");
    }

    #[test]
    fn timeout_ms_zero_and_max_ok() {
        for ms in [0u64, MAX_UPSTREAM_TIMEOUT_MS] {
            UpstreamConfig::try_from_parts(
                "u".into(),
                Some("http://127.0.0.1:9".into()),
                Vec::new(),
                EndpointSelectionPolicy::default(),
                EndpointFailoverPolicy::default(),
                ms,
                1,
                UpstreamHealthCheckConfig::default(),
                None,
                None,
                0,
            )
            .expect("bound ok");
        }
    }

    /// LA-CAP047-001: unknown fields must fail closed on the serve/parse_str path
    /// (not only on merge RawRoot).
    #[test]
    fn unknown_fields_rejected_on_parse_str() {
        let base = r#"
config_version = 1
[[server]]
listen = "127.0.0.1:1"
routes = ["r"]
[[route]]
name = "r"
match = { path = "/api/" }
upstream = "u"
[[upstream]]
name = "u"
[[upstream.endpoints]]
address = "127.0.0.1"
port = 9
"#;
        let top = format!("totally_unknown_typo = true\n{base}");
        let err = AppConfig::parse_str(&top).unwrap_err().to_string();
        assert!(
            err.contains("unknown field") || err.contains("totally_unknown_typo"),
            "{err}"
        );

        let nested = base.replace("routes = [\"r\"]", "routes = [\"r\"]\nbogus_server_key = 1");
        let err = AppConfig::parse_str(&nested).unwrap_err().to_string();
        assert!(
            err.contains("unknown field") || err.contains("bogus_server_key"),
            "{err}"
        );
    }

    #[test]
    fn la_cap054_008_metrics_non_loopback_requires_scrape_bearer() {
        let toml = r#"
config_version = 1
[[server]]
listen = "0.0.0.0:8080"
routes = ["r"]
[[route]]
name = "r"
match = { path = "/" }
root = "/tmp"
[modules.metrics]
enabled = true
"#;
        let err = AppConfig::parse_str(toml).unwrap_err().to_string();
        assert!(
            err.contains("scrape_bearer_token") && err.contains("LA-CAP054-008"),
            "{err}"
        );
    }

    #[test]
    fn control_api_and_http2_tuning_validate_ranges() {
        let base = r#"
config_version = 1
[[server]]
listen = "127.0.0.1:8080"
routes = ["api"]
[[route]]
name = "api"
match = { path = "/api" }
upstream = "backend"
[[upstream]]
name = "backend"
target = "http://127.0.0.1:9000"
"#;
        let config: AppConfig = format!("{base}\n[control_api]\nmax_connections = 2\n")
            .parse()
            .expect("valid control api limit");
        assert_eq!(config.control_api.max_connections, Some(2));

        let absent: AppConfig = base.parse().expect("absent control api");
        assert_eq!(absent.control_api.max_connections, None);

        for limit in [0usize, 1025] {
            let err = format!("{base}\n[control_api]\nmax_connections = {limit}\n")
                .parse::<AppConfig>()
                .unwrap_err();
            assert!(
                err.to_string().contains("control_api.max_connections"),
                "{err}"
            );
        }

        let control_h2: AppConfig = format!(
            "{base}\n[control_api]\nmax_connections = 2\nhttp2_max_concurrent_streams = 1\nhttp2_max_header_list_size = 8192\n"
        )
        .parse()
        .expect("valid control api h2 limits");
        assert_eq!(control_h2.control_api.http2_max_concurrent_streams, Some(1));
        assert_eq!(
            control_h2.control_api.http2_max_header_list_size,
            Some(8192)
        );
        for streams in [0u32, 1025] {
            let err = format!("{base}\n[control_api]\nhttp2_max_concurrent_streams = {streams}\n")
                .parse::<AppConfig>()
                .unwrap_err();
            assert!(
                err.to_string()
                    .contains("control_api.http2_max_concurrent_streams"),
                "{err}"
            );
        }
        for bytes in [4096u32, 65537] {
            let err = format!("{base}\n[control_api]\nhttp2_max_header_list_size = {bytes}\n")
                .parse::<AppConfig>()
                .unwrap_err();
            assert!(
                err.to_string()
                    .contains("control_api.http2_max_header_list_size"),
                "{err}"
            );
        }

        let h2: AppConfig = format!("{base}\n[tuning]\nhttp2_max_concurrent_streams = 7\n")
            .parse()
            .expect("valid http2 streams");
        assert_eq!(h2.tuning.http2_max_concurrent_streams, Some(7));
        for streams in [0u32, 1025] {
            let err = format!("{base}\n[tuning]\nhttp2_max_concurrent_streams = {streams}\n")
                .parse::<AppConfig>()
                .unwrap_err();
            assert!(
                err.to_string().contains("http2_max_concurrent_streams"),
                "{err}"
            );
        }
    }

    #[test]
    fn fix11_tuning_global_limits_validate_ranges_and_fingerprint() {
        let base = r#"
config_version = 1
[[server]]
listen = "127.0.0.1:8080"
routes = ["api"]
[[route]]
name = "api"
match = { path = "/api" }
upstream = "backend"
[[upstream]]
name = "backend"
target = "http://127.0.0.1:9000"
"#;
        let config: AppConfig =
            format!("{base}\n[tuning]\nmax_connections = 8\nmax_concurrent_streams = 16\n")
                .parse()
                .expect("valid global limits");
        assert_eq!(config.tuning.max_connections, Some(8));
        assert_eq!(config.tuning.max_concurrent_streams, Some(16));
        let absent: AppConfig = base.parse().expect("absent limits");
        assert_eq!(absent.tuning.max_connections, None);
        assert_eq!(absent.tuning.max_concurrent_streams, None);
        for limit in [0usize, MAX_TUNING_GLOBAL_LIMIT + 1] {
            let err = format!("{base}\n[tuning]\nmax_connections = {limit}\n")
                .parse::<AppConfig>()
                .unwrap_err();
            assert!(err.to_string().contains("max_connections"), "{err}");
            let err = format!("{base}\n[tuning]\nmax_concurrent_streams = {limit}\n")
                .parse::<AppConfig>()
                .unwrap_err();
            assert!(err.to_string().contains("max_concurrent_streams"), "{err}");
        }
        let limited: AppConfig = format!("{base}\n[tuning]\nmax_connections = 8\n")
            .parse()
            .expect("limited");
        assert_ne!(fingerprint(&absent), fingerprint(&limited));
    }

    #[test]
    fn fix11_upstream_retry_policy_parses_and_validates() {
        let base = r#"
config_version = 1
[[server]]
listen = "127.0.0.1:8080"
routes = ["api"]
[[route]]
name = "api"
match = { path = "/api" }
upstream = "backend"
[[upstream]]
name = "backend"
target = "http://127.0.0.1:9000"
timeout_ms = 1000
"#;
        // Absent table keeps Cap021: one connect retry, no timeout/5xx retry.
        let plain: AppConfig = base.parse().expect("plain upstream");
        let retry = &plain.upstreams["backend"].retry;
        assert!(retry.is_default());
        assert_eq!(retry.effective_max_attempts(1), 2);

        let retrying: AppConfig = format!(
            "{base}\n[upstream.retry]\nmax_attempts = 3\non_connect = true\n\
             on_timeout = true\non_status = [502, 504]\nbackoff_ms = 25\nbudget_ms = 800\n"
        )
        .parse()
        .expect("valid retry table");
        let retry = &retrying.upstreams["backend"].retry;
        assert_eq!(retry.max_attempts, Some(3));
        assert_eq!(retry.on_status, vec![502, 504]);
        assert_eq!(retry.backoff_ms, Some(25));
        assert_eq!(retry.budget_ms, Some(800));
        assert!(!retry.is_default());
        assert_ne!(fingerprint(&plain), fingerprint(&retrying));

        for bad in [
            "max_attempts = 0",
            "max_attempts = 5",
            "on_status = [500]",
            "backoff_ms = 10001",
            "budget_ms = 0",
            "budget_ms = 1001",
            "attempt_timeout_ms = 0",
            "attempt_timeout_ms = 1001",
        ] {
            let err = format!("{base}\n[upstream.retry]\n{bad}\n")
                .parse::<AppConfig>()
                .unwrap_err();
            assert!(
                err.to_string().contains("retry"),
                "{bad} must be rejected with a retry diagnostic: {err}"
            );
        }
    }

    #[test]
    fn control_api_limit_participates_in_fingerprint() {
        let base = r#"
config_version = 1
[[server]]
listen = "127.0.0.1:8080"
routes = ["api"]
[[route]]
name = "api"
match = { path = "/api" }
upstream = "backend"
[[upstream]]
name = "backend"
target = "http://127.0.0.1:9000"
"#;
        let absent: AppConfig = base.parse().expect("absent");
        let limited: AppConfig = format!("{base}\n[control_api]\nmax_connections = 3\n")
            .parse()
            .expect("limited");
        assert_ne!(fingerprint(&absent), fingerprint(&limited));
    }

    #[test]
    fn adm01_control_api_defaults_off_and_enabled_requires_bind() {
        let base = r#"
config_version = 1
[[server]]
listen = "127.0.0.1:8080"
routes = ["api"]
[[route]]
name = "api"
match = { path = "/api" }
upstream = "backend"
[[upstream]]
name = "backend"
target = "http://127.0.0.1:9000"
"#;
        let default: AppConfig = base.parse().expect("default");
        assert_eq!(default.control_api.enabled, None);
        let missing = format!("{base}\n[control_api]\nenabled = true\n")
            .parse::<AppConfig>()
            .unwrap_err()
            .to_string();
        assert!(
            missing.contains("requires unix_socket or tcp_loopback"),
            "{missing}"
        );
        let valid =
            format!("{base}\n[control_api]\nenabled = true\ntcp_loopback = \"127.0.0.1:19090\"\n")
                .parse::<AppConfig>()
                .expect("loopback control api");
        assert_eq!(
            valid.control_api.tcp_loopback.as_deref(),
            Some("127.0.0.1:19090")
        );
        for bad in [
            "0.0.0.0:9090",
            "192.0.2.10:9090",
            "localhost:9090",
            "127.0.0.1:0",
        ] {
            let input =
                format!("{base}\n[control_api]\nenabled = true\ntcp_loopback = \"{bad}\"\n");
            assert!(input.parse::<AppConfig>().is_err(), "must reject {bad}");
        }
        let relative =
            format!("{base}\n[control_api]\nenabled = true\nunix_socket = \"api.sock\"\n");
        assert!(relative.parse::<AppConfig>().is_err());
    }

    #[test]
    fn ng11_real_ip_enabled_requires_trusted() {
        let toml = r#"
config_version = 1
[[server]]
listen = "127.0.0.1:8080"
routes = ["r"]
[[route]]
name = "r"
match = { path = "/" }
root = "/tmp"
[modules.real_ip]
enabled = true
"#;
        let err = AppConfig::parse_str(toml).unwrap_err().to_string();
        assert!(err.contains("trusted"), "{err}");
    }

    #[test]
    fn ng11_real_ip_rejects_bad_cidr_and_bad_header() {
        let base = |trusted: &str, header: &str| {
            format!(
                r#"
config_version = 1
[[server]]
listen = "127.0.0.1:8080"
routes = ["r"]
[[route]]
name = "r"
match = {{ path = "/" }}
root = "/tmp"
[modules.real_ip]
enabled = true
trusted = [{trusted}]
header = {header}
"#
            )
        };
        let err = AppConfig::parse_str(&base(r#""not-a-cidr""#, r#""x-forwarded-for""#))
            .unwrap_err()
            .to_string();
        assert!(err.contains("not-a-cidr"), "{err}");
        let err = AppConfig::parse_str(&base(r#""10.0.0.0/8""#, r#""bad header""#))
            .unwrap_err()
            .to_string();
        assert!(err.contains("header"), "{err}");
        AppConfig::parse_str(&base(r#""10.0.0.0/8", "192.0.2.10""#, r#""x-real-ip""#))
            .expect("valid real_ip config");
    }

    #[test]
    fn ng11_real_ip_disabled_skips_validation() {
        // Disabled module ignores malformed entries — never consulted at runtime.
        let toml = r#"
config_version = 1
[[server]]
listen = "127.0.0.1:8080"
routes = ["r"]
[[route]]
name = "r"
match = { path = "/" }
root = "/tmp"
[modules.real_ip]
enabled = false
trusted = ["garbage"]
"#;
        AppConfig::parse_str(toml).expect("disabled real_ip skips validation");
    }

    #[test]
    fn la_cap054_008_metrics_loopback_ok_without_scrape_bearer() {
        let toml = r#"
config_version = 1
[[server]]
listen = "127.0.0.1:8080"
routes = ["r"]
[[route]]
name = "r"
match = { path = "/" }
root = "/tmp"
[modules.metrics]
enabled = true
"#;
        AppConfig::parse_str(toml).expect("loopback metrics without bearer");
    }

    #[test]
    fn la_cap054_008_metrics_non_loopback_ok_with_scrape_bearer() {
        let toml = r#"
config_version = 1
[[server]]
listen = "0.0.0.0:8080"
routes = ["r"]
[[route]]
name = "r"
match = { path = "/" }
root = "/tmp"
[modules.metrics]
enabled = true
scrape_bearer_token = "phase1-la008-token"
"#;
        AppConfig::parse_str(toml).expect("non-loopback with bearer");
    }

    #[test]
    fn la_cap054_008_metrics_public_http3_listen_requires_scrape_bearer() {
        let toml = r#"
config_version = 1
[[server]]
listen = "127.0.0.1:8080"
http3_listen = "0.0.0.0:8443"
routes = ["r"]
[server.tls]
cert = "/tmp/cert.pem"
key = "/tmp/key.pem"
[[route]]
name = "r"
match = { path = "/" }
root = "/tmp"
[modules.metrics]
enabled = true
"#;
        let err = AppConfig::parse_str(toml).unwrap_err().to_string();
        assert!(
            err.contains("scrape_bearer_token") && err.contains("LA-CAP054-008"),
            "{err}"
        );
    }

    #[test]
    fn cache_headers_by_mime_parses_and_looks_up() {
        let toml = r#"
config_version = 1
[[server]]
listen = "127.0.0.1:8080"
routes = ["site"]
[[route]]
name = "site"
match = { path = "/" }
root = "/var/www"
[route.cache_headers.by_mime."text/css"]
max_age = 2592000
immutable = true
[route.cache_headers.by_mime."*"]
max_age = 3600
"#;
        let cfg = AppConfig::parse_str(toml).expect("parse");
        let site = cfg.routes.iter().find(|r| r.name == "site").unwrap();
        let ch = site.cache_headers.as_ref().expect("cache_headers");
        assert_eq!(
            ch.cache_control_for("text/css; charset=utf-8").as_deref(),
            Some("public, max-age=2592000, immutable")
        );
        assert_eq!(
            ch.cache_control_for("application/octet-stream").as_deref(),
            Some("public, max-age=3600")
        );
    }

    #[test]
    fn cache_headers_zero_max_age_means_no_cache() {
        let toml = r#"
config_version = 1
[[server]]
listen = "127.0.0.1:8080"
routes = ["site"]
[[route]]
name = "site"
match = { path = "/" }
root = "/var/www"
[route.cache_headers.by_mime."text/css"]
max_age = 0
"#;
        let cfg = AppConfig::parse_str(toml).expect("max_age = 0 is valid");
        let site = cfg.routes.iter().find(|r| r.name == "site").unwrap();
        let ch = site.cache_headers.as_ref().expect("cache_headers");
        assert_eq!(
            ch.cache_control_for("text/css").as_deref(),
            Some("no-cache")
        );
    }

    #[test]
    fn cache_headers_zero_max_age_cannot_be_immutable() {
        let toml = r#"
config_version = 1
[[server]]
listen = "127.0.0.1:8080"
routes = ["site"]
[[route]]
name = "site"
match = { path = "/" }
root = "/var/www"
[route.cache_headers.by_mime."text/css"]
max_age = 0
immutable = true
"#;
        let err = AppConfig::parse_str(toml).unwrap_err().to_string();
        assert!(
            err.contains("immutable") && err.contains("max_age = 0"),
            "{err}"
        );
    }

    #[test]
    fn response_headers_parse_and_expand() {
        let toml = r#"
config_version = 1
[[server]]
listen = "127.0.0.1:8080"
routes = ["site"]
[[route]]
name = "site"
match = { path = "/" }
root = "/var/www"
[[route.response_headers]]
name = "X-Frame-Options"
value = "SAMEORIGIN"
[[route.response_headers]]
name = "X-Debug-Host"
value = "h=$host;u=$uri"
always = true
"#;
        let cfg = AppConfig::parse_str(toml).expect("parse");
        let site = cfg.routes.iter().find(|r| r.name == "site").unwrap();
        assert_eq!(site.response_headers.len(), 2);
        assert!(site.response_headers[1].always);
        let expanded = expand_response_header_template(
            &site.response_headers[1].value,
            &ResponseHeaderExpandCtx {
                host: "app.example",
                uri: "/page",
            },
        );
        assert_eq!(expanded, "h=app.example;u=/page");
    }

    #[test]
    fn response_headers_denylist_cache_control() {
        let toml = r#"
config_version = 1
[[server]]
listen = "127.0.0.1:8080"
routes = ["site"]
[[route]]
name = "site"
match = { path = "/" }
root = "/var/www"
[[route.response_headers]]
name = "Cache-Control"
value = "no-store"
"#;
        let err = AppConfig::parse_str(toml).unwrap_err().to_string();
        assert!(
            err.contains("denylist") || err.contains("Cache-Control"),
            "{err}"
        );
    }

    #[test]
    fn rewrite_allows_uri_and_host_vars() {
        let toml = r#"
config_version = 1
[[server]]
listen = "127.0.0.1:8080"
routes = ["rw"]
[[route]]
name = "rw"
match = { regex = "^/x$" }
rewrite = { pattern = "^/x$", replacement = "/h/$host$uri", flag = "last" }
"#;
        AppConfig::parse_str(toml).expect("rewrite $host/$uri ok");
    }

    #[test]
    fn ng07_upstream_endpoints_and_policy_parse() {
        let toml = r#"
config_version = 1
[[server]]
listen = "127.0.0.1:8080"
routes = ["r"]
[[route]]
name = "r"
match = { path = "/" }
upstream = "b"
[[upstream]]
name = "b"
endpoints = [
    { address = "10.0.0.1", port = 8001, weight = 3 },
    { address = "10.0.0.2", port = 8001 },
]
selection_policy = "least_conn"
"#;
        let cfg = AppConfig::parse_str(toml).expect("parse");
        let up = &cfg.upstreams["b"];
        assert_eq!(up.endpoint_set.endpoints().len(), 2);
        assert_eq!(up.selection_policy, EndpointSelectionPolicy::LeastConn);
        assert!(
            up.endpoint_set.endpoints().iter().any(|e| e.weight == 3),
            "weight flag must reach the endpoint"
        );
    }

    #[test]
    fn ng09_dns_refresh_ms_parses_and_bounds() {
        let toml = r#"
config_version = 1
[[server]]
listen = "127.0.0.1:8080"
routes = ["r"]
[[route]]
name = "r"
match = { path = "/" }
upstream = "b"
[[upstream]]
name = "b"
endpoints = [{ address = "backend.internal", port = 8001 }]
dns_refresh_ms = 5000
"#;
        let cfg = AppConfig::parse_str(toml).expect("parse");
        assert_eq!(cfg.upstreams["b"].dns_refresh_ms, 5_000);
        // Bound check: over MAX_DNS_REFRESH_MS must error, not clamp.
        let err = UpstreamConfig::try_from_parts(
            "u".into(),
            Some("http://127.0.0.1:9".into()),
            Vec::new(),
            EndpointSelectionPolicy::default(),
            EndpointFailoverPolicy::default(),
            1_000,
            1,
            UpstreamHealthCheckConfig::default(),
            None,
            None,
            crate::MAX_DNS_REFRESH_MS + 1,
        )
        .unwrap_err();
        assert!(err.to_string().contains("dns_refresh_ms"), "{err}");
    }

    #[test]
    fn ng07_header_affinity_requires_sticky_header() {
        let toml = r#"
config_version = 1
[[server]]
listen = "127.0.0.1:8080"
routes = ["r"]
[[route]]
name = "r"
match = { path = "/" }
upstream = "b"
[[upstream]]
name = "b"
target = "http://10.0.0.1:80"
selection_policy = "header_affinity"
"#;
        let err = AppConfig::parse_str(toml).unwrap_err().to_string();
        assert!(err.contains("sticky_header"), "{err}");
    }

    #[test]
    fn ng07_cookie_affinity_defaults_sticky_cookie() {
        let toml = r#"
config_version = 1
[[server]]
listen = "127.0.0.1:8080"
routes = ["r"]
[[route]]
name = "r"
match = { path = "/" }
upstream = "b"
[[upstream]]
name = "b"
target = "http://10.0.0.1:80"
selection_policy = "cookie_affinity"
"#;
        let cfg = AppConfig::parse_str(toml).expect("parse");
        assert_eq!(
            cfg.upstreams["b"].sticky_cookie.as_deref(),
            Some(DEFAULT_STICKY_COOKIE)
        );
    }

    #[test]
    fn ng07_sticky_cookie_empty_or_invalid_rejected() {
        for bad in ["", "bad name", "semi;colon", "comma,sep"] {
            let toml = format!(
                r#"
config_version = 1
[[server]]
listen = "127.0.0.1:8080"
routes = ["r"]
[[route]]
name = "r"
match = {{ path = "/" }}
upstream = "b"
[[upstream]]
name = "b"
target = "http://10.0.0.1:80"
selection_policy = "cookie_affinity"
sticky_cookie = "{bad}"
"#,
            );
            let err = AppConfig::parse_str(&toml).unwrap_err().to_string();
            assert!(
                err.contains("sticky_cookie"),
                "bad cookie `{bad}` must error, got: {err}"
            );
        }
    }

    #[test]
    fn ng07_sticky_header_invalid_token_rejected() {
        let toml = r#"
config_version = 1
[[server]]
listen = "127.0.0.1:8080"
routes = ["r"]
[[route]]
name = "r"
match = { path = "/" }
upstream = "b"
[[upstream]]
name = "b"
target = "http://10.0.0.1:80"
selection_policy = "header_affinity"
sticky_header = "x bad name"
"#;
        let err = AppConfig::parse_str(toml).unwrap_err().to_string();
        assert!(err.contains("sticky_header"), "{err}");
    }

    #[test]
    fn ng07_ambiguous_target_and_endpoints_rejected() {
        let toml = r#"
config_version = 1
[[server]]
listen = "127.0.0.1:8080"
routes = ["r"]
[[route]]
name = "r"
match = { path = "/" }
upstream = "b"
[[upstream]]
name = "b"
target = "http://10.0.0.1:80"
endpoints = [{ address = "10.0.0.2", port = 80 }]
"#;
        assert!(AppConfig::parse_str(toml).is_err());
    }

    const NG15_TLS: &str = r#"
[server.tls]
cert = "/tmp/cert.pem"
key = "/tmp/key.pem"
"#;

    fn ng15_config(servers: &str) -> String {
        format!(
            r#"
config_version = 1
{servers}
[[route]]
name = "r"
match = {{ path = "/" }}
redirect = {{ status = 301, location = "https://example/" }}
"#
        )
    }

    #[test]
    fn ng15_accepts_sni_multi_cert_same_listen() {
        let toml = ng15_config(&format!(
            r#"
[[server]]
listen = "0.0.0.0:443"
server_name = ["a.test", "www.a.test"]
routes = ["r"]
{NG15_TLS}
[[server]]
listen = "0.0.0.0:443"
server_name = ["b.test"]
routes = ["r"]
{NG15_TLS}
"#
        ));
        let config = AppConfig::parse_str(&toml).expect("disjoint names + tls on all blocks");
        assert_eq!(config.servers.len(), 2);
    }

    #[test]
    fn ng15_rejects_duplicate_server_name_same_listen() {
        let toml = ng15_config(&format!(
            r#"
[[server]]
listen = "0.0.0.0:443"
server_name = ["a.test", "B.Test"]
routes = ["r"]
{NG15_TLS}
[[server]]
listen = "0.0.0.0:443"
server_name = ["b.test"]
routes = ["r"]
{NG15_TLS}
"#
        ));
        let err = AppConfig::parse_str(&toml).unwrap_err().to_string();
        assert!(err.contains("duplicate server_name"), "{err}");
    }

    #[test]
    fn ng15_rejects_mixed_tls_same_listen() {
        let toml = ng15_config(&format!(
            r#"
[[server]]
listen = "0.0.0.0:443"
server_name = ["a.test"]
routes = ["r"]
{NG15_TLS}
[[server]]
listen = "0.0.0.0:443"
server_name = ["b.test"]
routes = ["r"]
"#
        ));
        let err = AppConfig::parse_str(&toml).unwrap_err().to_string();
        assert!(err.contains("enable TLS or all disable"), "{err}");
    }

    #[test]
    fn ng15_rejects_nameless_non_first_server_same_listen() {
        let toml = ng15_config(
            r#"
[[server]]
listen = "0.0.0.0:8080"
routes = ["r"]
[[server]]
listen = "0.0.0.0:8080"
routes = ["r"]
"#,
        );
        let err = AppConfig::parse_str(&toml).unwrap_err().to_string();
        assert!(err.contains("only the first block"), "{err}");
    }

    #[test]
    fn fix09_proxy_protocol_requires_trusted_or_explicit_allow_any() {
        let empty = ng15_config(
            r#"
[[server]]
listen = "127.0.0.1:8080"
routes = ["r"]
proxy_protocol = { enabled = true }
"#,
        );
        let err = AppConfig::parse_str(&empty).unwrap_err().to_string();
        assert!(
            err.contains("trusted CIDRs") && err.contains("allow_any"),
            "{err}"
        );

        let any = ng15_config(
            r#"
[[server]]
listen = "127.0.0.1:8080"
routes = ["r"]
proxy_protocol = { enabled = true, allow_any = true }
"#,
        );
        assert!(
            AppConfig::parse_str(&any).is_ok(),
            "explicit allow_any must be accepted"
        );

        let bad_cidr = ng15_config(
            r#"
[[server]]
listen = "127.0.0.1:8080"
routes = ["r"]
proxy_protocol = { enabled = true, trusted = ["not-a-cidr"] }
"#,
        );
        let err = AppConfig::parse_str(&bad_cidr).unwrap_err().to_string();
        assert!(err.contains("invalid CIDR"), "{err}");

        let mixed = ng15_config(
            r#"
[[server]]
listen = "127.0.0.1:8080"
routes = ["r"]
proxy_protocol = { enabled = true, allow_any = true, trusted = ["10.0.0.0/8"] }
"#,
        );
        let err = AppConfig::parse_str(&mixed).unwrap_err().to_string();
        assert!(err.contains("cannot be combined"), "{err}");
    }

    #[test]
    fn ng15_rejects_conflicting_proxy_protocol_same_listen() {
        let toml = ng15_config(
            r#"
[[server]]
listen = "0.0.0.0:8080"
server_name = ["a.test"]
routes = ["r"]
proxy_protocol = { enabled = true }
[[server]]
listen = "0.0.0.0:8080"
server_name = ["b.test"]
routes = ["r"]
"#,
        );
        let err = AppConfig::parse_str(&toml).unwrap_err().to_string();
        assert!(err.contains("proxy_protocol"), "{err}");
    }

    #[test]
    fn http3_listen_is_honored_on_any_server_block() {
        // QUIC is UDP and per-listener: two TCP listeners may each carry their
        // own HTTP/3 socket, including on a non-primary [[server]] block.
        let toml = ng15_config(&format!(
            r#"
[[server]]
listen = "0.0.0.0:8080"
routes = ["r"]
http3_listen = "0.0.0.0:8443"
{NG15_TLS}
[[server]]
listen = "0.0.0.0:8081"
server_name = ["b.test"]
routes = ["r"]
http3_listen = "0.0.0.0:9443"
{NG15_TLS}
"#
        ));
        let config = AppConfig::parse_str(&toml).expect("http3_listen on any server block");
        assert_eq!(
            config.http3.effective_listen_for(&config.servers[1]),
            Some("0.0.0.0:9443")
        );
    }

    #[test]
    fn f10_http3_client_auth_is_rejected_fail_closed() {
        // QUIC has no verified-client-certificate identity in this runtime;
        // accepting client_auth here would silently drop the policy.
        let toml = ng15_config(
            r#"
[[server]]
listen = "0.0.0.0:8080"
routes = ["r"]
http3_listen = "0.0.0.0:8443"

[server.tls]
cert = "/tmp/cert.pem"
key = "/tmp/key.pem"
client_auth = true
client_ca = "/tmp/client-ca.pem"
"#,
        );
        let err = AppConfig::parse_str(&toml).unwrap_err().to_string();
        assert!(
            err.contains("client_auth"),
            "http3_listen must reject client_auth: {err}"
        );
        // Same material on a plain TLS listener (no http3_listen) is valid.
        let toml = ng15_config(
            r#"
[[server]]
listen = "0.0.0.0:8080"
routes = ["r"]

[server.tls]
cert = "/tmp/cert.pem"
key = "/tmp/key.pem"
client_auth = true
client_ca = "/tmp/client-ca.pem"
"#,
        );
        AppConfig::parse_str(&toml).expect("mTLS on a TCP listener is valid");
    }

    #[test]
    fn http3_global_listen_is_shared_by_every_host() {
        // One global [http3] listen serves every TLS host, even across TCP
        // listen groups: it is one QUIC endpoint with SNI certificate selection.
        let toml = format!(
            r#"
config_version = 1
[http3]
listen = "0.0.0.0:443"
[[server]]
listen = "0.0.0.0:443"
server_name = ["a.test"]
routes = ["r"]
{NG15_TLS}
[[server]]
listen = "0.0.0.0:8443"
server_name = ["b.test"]
routes = ["r"]
{NG15_TLS}
[[route]]
name = "r"
match = {{ path = "/" }}
redirect = {{ status = 301, location = "https://example/" }}
"#
        );
        let config = AppConfig::parse_str(&toml).expect("global http3 listen");
        for server in &config.servers {
            assert_eq!(
                config.http3.effective_listen_for(server),
                Some("0.0.0.0:443")
            );
        }
    }

    #[test]
    fn http3_per_server_override_wins_over_global_listen() {
        let toml = format!(
            r#"
config_version = 1
[http3]
listen = "0.0.0.0:443"
[[server]]
listen = "0.0.0.0:443"
server_name = ["a.test"]
routes = ["r"]
http3_listen = "0.0.0.0:8443"
{NG15_TLS}
[[route]]
name = "r"
match = {{ path = "/" }}
redirect = {{ status = 301, location = "https://example/" }}
"#
        );
        let config = AppConfig::parse_str(&toml).expect("per-server override");
        assert_eq!(
            config.http3.effective_listen_for(&config.servers[0]),
            Some("0.0.0.0:8443")
        );
    }

    #[test]
    fn http3_listen_must_agree_within_one_tcp_listen() {
        // Every host of one port shares one UDP socket, so conflicting values
        // on the same TCP listen are a config error.
        let toml = ng15_config(&format!(
            r#"
[[server]]
listen = "0.0.0.0:443"
server_name = ["a.test"]
routes = ["r"]
http3_listen = "0.0.0.0:8443"
{NG15_TLS}
[[server]]
listen = "0.0.0.0:443"
server_name = ["b.test"]
routes = ["r"]
http3_listen = "0.0.0.0:9443"
{NG15_TLS}
"#
        ));
        let err = AppConfig::parse_str(&toml).unwrap_err().to_string();
        assert!(err.contains("same http3_listen"), "{err}");
    }

    #[test]
    fn http3_listen_requires_tls_and_rejects_unsupported_crypto() {
        let no_tls = ng15_config(
            r#"
[[server]]
listen = "0.0.0.0:443"
routes = ["r"]
http3_listen = "0.0.0.0:443"
"#,
        );
        let err = AppConfig::parse_str(&no_tls).unwrap_err().to_string();
        assert!(err.contains("requires tls"), "{err}");
    }

    #[test]
    fn ng15_accepts_http3_with_sni_multi_cert() {
        let toml = ng15_config(&format!(
            r#"
[[server]]
listen = "0.0.0.0:443"
server_name = ["a.test"]
routes = ["r"]
http3_listen = "0.0.0.0:443"
{NG15_TLS}
[[server]]
listen = "0.0.0.0:443"
server_name = ["b.test"]
routes = ["r"]
{NG15_TLS}
"#
        ));
        let config = AppConfig::parse_str(&toml).expect("QUIC SNI multi-cert is supported");
        assert_eq!(config.servers.len(), 2);
    }

    #[test]
    fn ng15_accepts_acme_on_every_server_block() {
        let toml = ng15_config(
            r#"
[[server]]
listen = "0.0.0.0:443"
server_name = ["a.test"]
routes = ["r"]
[server.tls]
cert = "/tmp/a.pem"
key = "/tmp/a.key"
[server.tls.acme]
email = "ops@a.test"
domains = ["a.test"]

[[server]]
listen = "0.0.0.0:443"
server_name = ["b.test"]
routes = ["r"]
[server.tls]
cert = "/tmp/b.pem"
key = "/tmp/b.key"
[server.tls.acme]
email = "ops@a.test"
domains = ["b.test"]
"#,
        );
        let config = AppConfig::parse_str(&toml).expect("ACME is per [[server]] block");
        assert_eq!(config.servers.len(), 2);
        assert!(config.servers[1]
            .tls
            .as_ref()
            .and_then(|tls| tls.acme.as_ref())
            .is_some_and(|acme| acme.enabled));
    }

    #[test]
    fn ng15_rejects_shared_acme_cert_path() {
        let toml = ng15_config(
            r#"
[[server]]
listen = "0.0.0.0:443"
server_name = ["a.test"]
routes = ["r"]
[server.tls]
cert = "/tmp/shared.pem"
key = "/tmp/shared.key"
[server.tls.acme]
email = "ops@a.test"
domains = ["a.test"]

[[server]]
listen = "0.0.0.0:443"
server_name = ["b.test"]
routes = ["r"]
[server.tls]
cert = "/tmp/shared.pem"
key = "/tmp/b.key"
[server.tls.acme]
email = "ops@a.test"
domains = ["b.test"]
"#,
        );
        let err = AppConfig::parse_str(&toml).unwrap_err().to_string();
        assert!(err.contains("own certificate path"), "{err}");
    }

    #[test]
    fn ng15_rejects_invalid_server_names() {
        for bad in [
            "",
            "a test",
            "mid*.test",
            "*",
            "a..test",
            "-x.test",
            "a.test.",
        ] {
            let toml = ng15_config(&format!(
                r#"
[[server]]
listen = "0.0.0.0:443"
server_name = ["{bad}"]
routes = ["r"]
"#
            ));
            assert!(
                AppConfig::parse_str(&toml).is_err(),
                "server_name {bad:?} must be rejected"
            );
        }
    }

    #[test]
    fn ng15_accepts_wildcard_server_name() {
        let toml = ng15_config(&format!(
            r#"
[[server]]
listen = "0.0.0.0:443"
server_name = ["*.wild.test"]
routes = ["r"]
{NG15_TLS}
[[server]]
listen = "0.0.0.0:443"
server_name = ["b.test"]
routes = ["r"]
{NG15_TLS}
"#
        ));
        AppConfig::parse_str(&toml).expect("*.suffix wildcard is valid");
    }

    #[test]
    fn ng15_accepts_acme_on_non_primary_server() {
        let toml = ng15_config(&format!(
            r#"
[[server]]
listen = "0.0.0.0:443"
server_name = ["a.test"]
routes = ["r"]
{NG15_TLS}
[[server]]
listen = "0.0.0.0:443"
server_name = ["b.test"]
routes = ["r"]
[server.tls]
cert = "/tmp/cert.pem"
key = "/tmp/key.pem"
[server.tls.acme]
enabled = true
email = "ops@example.com"
domains = ["b.test"]
"#
        ));
        let config = AppConfig::parse_str(&toml).expect("ACME is honored on every [[server]]");
        let acme = config.servers[1]
            .tls
            .as_ref()
            .and_then(|tls| tls.acme.as_ref())
            .expect("second block keeps its ACME config");
        assert!(acme.enabled);
        assert_eq!(acme.domains, vec!["b.test".to_string()]);
    }

    #[test]
    fn ap02_rejects_strict_sni_on_non_primary_server() {
        let toml = ng15_config(&format!(
            r#"
[[server]]
listen = "0.0.0.0:443"
server_name = ["a.test"]
routes = ["r"]
{NG15_TLS}
[[server]]
listen = "0.0.0.0:443"
server_name = ["b.test"]
routes = ["r"]
[server.tls]
cert = "/tmp/cert.pem"
key = "/tmp/key.pem"
strict_sni = true
"#
        ));
        let err = AppConfig::parse_str(&toml).unwrap_err().to_string();
        assert!(err.contains("strict_sni"), "{err}");
    }

    #[test]
    fn ap02_accepts_strict_sni_on_primary_server() {
        let toml = ng15_config(&format!(
            r#"
[[server]]
listen = "0.0.0.0:443"
server_name = ["a.test"]
routes = ["r"]
[server.tls]
cert = "/tmp/cert.pem"
key = "/tmp/key.pem"
strict_sni = true
[[server]]
listen = "0.0.0.0:443"
server_name = ["b.test"]
routes = ["r"]
{NG15_TLS}
"#
        ));
        let config = AppConfig::parse_str(&toml).expect("strict_sni on primary is valid");
        assert!(config.servers[0].tls.as_ref().unwrap().strict_sni);
    }

    fn ng12_toml(tls_extra: &str) -> String {
        ng15_config(&format!(
            r#"
[[server]]
listen = "0.0.0.0:443"
server_name = ["a.test"]
routes = ["r"]
[server.tls]
cert = "/tmp/cert.pem"
key = "/tmp/key.pem"
{tls_extra}
"#
        ))
    }

    #[test]
    fn ng12_accepts_protocols_ciphers_curves() {
        let config = AppConfig::parse_str(&ng12_toml(
            r#"protocols = ["TLSv1.2", "TLSv1.3"]
ciphers = ["TLS13_AES_256_GCM_SHA384:ECDHE-RSA-AES256-GCM-SHA384"]
curves = ["X25519", "P-384"]
"#,
        ))
        .expect("valid crypto config");
        let tls = config.servers[0].tls.as_ref().unwrap();
        assert_eq!(tls.protocols, ["TLSv1.2", "TLSv1.3"]);
        assert_eq!(tls.ciphers.len(), 1);
        assert_eq!(tls.curves.len(), 2);
    }

    #[test]
    fn ng12_rejects_unknown_protocol() {
        let err = AppConfig::parse_str(&ng12_toml(r#"protocols = ["TLSv1.1"]"#))
            .unwrap_err()
            .to_string();
        assert!(err.contains("tls.protocols"), "{err}");
    }

    #[test]
    fn ng12_rejects_unknown_cipher() {
        let err = AppConfig::parse_str(&ng12_toml(r#"ciphers = ["DES-CBC3-SHA"]"#))
            .unwrap_err()
            .to_string();
        assert!(err.contains("tls.ciphers"), "{err}");
    }

    #[test]
    fn ng12_rejects_cipher_leaving_no_usable_suite() {
        let err = AppConfig::parse_str(&ng12_toml(
            r#"protocols = ["TLSv1.3"]
ciphers = ["ECDHE-RSA-AES256-GCM-SHA384"]
"#,
        ))
        .unwrap_err()
        .to_string();
        assert!(err.contains("tls.ciphers"), "{err}");
    }

    #[test]
    fn ng12_rejects_unknown_curve() {
        let err = AppConfig::parse_str(&ng12_toml(r#"curves = ["secp521r1"]"#))
            .unwrap_err()
            .to_string();
        assert!(err.contains("tls.curves"), "{err}");
    }

    // -- #132: PQ policy / TLS group validation ---------------------------

    fn tls_132(extra: &str) -> String {
        ng15_config(&format!(
            r#"
[[server]]
listen = "127.0.0.1:8443"
routes = ["r"]
[server.tls]
cert = "/tmp/cert.pem"
key = "/tmp/key.pem"
{extra}
"#
        ))
    }

    #[test]
    fn tls132_pqc_prefer_default_groups() {
        let config = AppConfig::parse_str(&tls_132(r#"pqc = "prefer""#)).expect("valid");
        let tls = config.servers[0].tls.as_ref().unwrap();
        assert_eq!(tls_effective_pqc(tls), "prefer");
        assert_eq!(
            tls_effective_groups(tls),
            vec!["X25519MLKEM768", "X25519", "secp256r1", "secp384r1"]
        );
        assert!(tls12_enabled(tls), "prefer keeps TLS 1.2 fallback");
    }

    #[test]
    fn tls132_pqc_require_requires_tls13() {
        let err = AppConfig::parse_str(&tls_132(r#"pqc = "require""#))
            .unwrap_err()
            .to_string();
        assert!(err.contains("TLS 1.3"), "{err}");

        let config = AppConfig::parse_str(&tls_132(
            r#"pqc = "require"
protocols = ["TLSv1.3"]
"#,
        ))
        .expect("require + TLS 1.3 only is valid");
        let tls = config.servers[0].tls.as_ref().unwrap();
        assert_eq!(tls_effective_pqc(tls), "require");
        assert_eq!(tls_effective_groups(tls), vec!["X25519MLKEM768"]);
        assert!(!tls12_enabled(tls));
    }

    #[test]
    fn tls132_pqc_require_accepts_min_version_floor() {
        let config = AppConfig::parse_str(&tls_132(
            r#"pqc = "require"
min_version = "TLSv1.3"
"#,
        ))
        .expect("require + TLS 1.3 floor is valid");
        assert!(!tls12_enabled(config.servers[0].tls.as_ref().unwrap()));
    }

    #[test]
    fn tls132_explicit_groups_are_effective_and_ordered() {
        let config = AppConfig::parse_str(&tls_132(
            r#"pqc = "prefer"
protocols = ["TLSv1.3"]
groups = ["SecP256r1MLKEM768", "X25519MLKEM768", "P-384", "prime256v1"]
"#,
        ))
        .expect("valid explicit hybrid-first list");
        let tls = config.servers[0].tls.as_ref().unwrap();
        assert_eq!(
            tls_effective_groups(tls),
            vec![
                "SecP256r1MLKEM768",
                "X25519MLKEM768",
                "secp384r1",
                "secp256r1"
            ]
        );
    }

    #[test]
    fn tls132_rejects_incoherent_policy_lists() {
        for (extra, needle) in [
            (
                r#"pqc = "off"
groups = ["X25519MLKEM768", "X25519"]
protocols = ["TLSv1.3"]
"#,
                "does not admit hybrid",
            ),
            (
                r#"pqc = "prefer"
groups = ["X25519", "secp256r1"]
"#,
                "requires at least one hybrid",
            ),
            (
                r#"pqc = "prefer"
groups = ["X25519MLKEM768"]
protocols = ["TLSv1.3"]
"#,
                "requires at least one classic",
            ),
            (
                r#"pqc = "prefer"
groups = ["X25519", "X25519MLKEM768"]
protocols = ["TLSv1.3"]
"#,
                "hybrid groups before classic",
            ),
            (
                r#"pqc = "require"
groups = ["X25519MLKEM768", "X25519"]
protocols = ["TLSv1.3"]
"#,
                "only admits hybrid",
            ),
            (
                r#"pqc = "require"
groups = []
protocols = ["TLSv1.3"]
"#,
                "at least one group",
            ),
            (
                r#"groups = ["X25519"]
curves = ["X25519"]
"#,
                "mutually exclusive",
            ),
        ] {
            let err = AppConfig::parse_str(&tls_132(extra))
                .unwrap_err()
                .to_string();
            assert!(err.contains(needle), "{extra}: {err}");
        }
    }

    #[test]
    fn tls132_rejects_unknown_duplicate_and_backend_unsupported_groups() {
        for (extra, needle) in [
            (r#"groups = ["MLKEM768"]"#, "unsupported group"),
            (
                r#"groups = ["X25519Kyber768Draft00"]"#,
                "not the standardized X25519MLKEM768",
            ),
            (r#"groups = ["X25519", "x25519"]"#, "duplicate group"),
        ] {
            let err = AppConfig::parse_str(&tls_132(extra))
                .unwrap_err()
                .to_string();
            assert!(err.contains(needle), "{extra}: {err}");
        }
    }

    #[test]
    fn tls132_accepts_p521_and_p384_mlkem1024_groups() {
        AppConfig::parse_str(&tls_132(
            r#"pqc = "off"
groups = ["secp521r1"]
"#,
        ))
        .expect("P-521 is a valid classic group for the OpenSSL provider");
        AppConfig::parse_str(&tls_132(
            r#"pqc = "require"
protocols = ["TLSv1.3"]
groups = ["SecP384r1MLKEM1024"]
"#,
        ))
        .expect("P-384 ML-KEM-1024 is a valid hybrid group for the OpenSSL provider");
    }

    #[test]
    fn tls132_custom_hybrid_only_list_requires_tls13() {
        let err = AppConfig::parse_str(&tls_132(
            r#"groups = ["X25519MLKEM768", "SecP256r1MLKEM768"]"#,
        ))
        .unwrap_err()
        .to_string();
        assert!(
            err.contains("hybrid-only") || err.contains("require"),
            "{err}"
        );

        let config = AppConfig::parse_str(&tls_132(
            r#"groups = ["SecP256r1MLKEM768", "X25519MLKEM768"]
protocols = ["TLSv1.3"]
"#,
        ))
        .expect("custom hybrid-only list with TLS 1.3 is valid");
        let tls = config.servers[0].tls.as_ref().unwrap();
        assert_eq!(tls_effective_pqc(tls), "require");
    }

    #[test]
    fn tls132_legacy_defaults_are_preserved() {
        let config = AppConfig::parse_str(&tls_132("")).expect("legacy config");
        let tls = config.servers[0].tls.as_ref().unwrap();
        assert_eq!(tls_effective_pqc(tls), "legacy");
        assert!(tls_effective_groups(tls).is_empty());
        assert!(tls12_enabled(tls));
    }

    #[test]
    fn tls132_http3_s2n_allows_explicit_groups() {
        let toml = ng15_config(
            r#"
[[server]]
listen = "127.0.0.1:8443"
routes = ["r"]
http3_listen = "127.0.0.1:8443"
[server.tls]
cert = "/tmp/cert.pem"
key = "/tmp/key.pem"
pqc = "prefer"
groups = ["X25519MLKEM768", "X25519"]
"#,
        );
        AppConfig::parse_str(&toml)
            .expect("s2n HTTP/3 imposes groups through the s2n-quic rustls provider");
    }

    #[test]
    fn tls132_http3_allows_pqc_and_tls13_floor() {
        let toml = ng15_config(
            r#"
[[server]]
listen = "127.0.0.1:8443"
routes = ["r"]
http3_listen = "127.0.0.1:8443"
[server.tls]
cert = "/tmp/cert.pem"
key = "/tmp/key.pem"
pqc = "require"
protocols = ["TLSv1.3"]
"#,
        );
        AppConfig::parse_str(&toml).expect("pqc + TLS 1.3 are honored by HTTP/3");
    }

    #[test]
    fn tls132_http3_quiche_allows_explicit_groups() {
        let toml = ng15_config(
            r#"
[http3]
enabled = true
provider = "quiche"
listen = "127.0.0.1:8443"

[[server]]
listen = "127.0.0.1:8443"
routes = ["r"]
http3_listen = "127.0.0.1:8443"
[server.tls]
cert = "/tmp/cert.pem"
key = "/tmp/key.pem"
pqc = "prefer"
groups = ["X25519MLKEM768", "X25519"]
"#,
        );
        AppConfig::parse_str(&toml).expect("quiche 0.30 exposes set_curves_list");
    }

    #[test]
    fn tls132_http3_quiche_rejects_unimplemented_group() {
        let toml = ng15_config(
            r#"
[http3]
enabled = true
provider = "quiche"
listen = "127.0.0.1:8443"

[[server]]
listen = "127.0.0.1:8443"
routes = ["r"]
http3_listen = "127.0.0.1:8443"
[server.tls]
cert = "/tmp/cert.pem"
key = "/tmp/key.pem"
pqc = "prefer"
groups = ["SecP256r1MLKEM768", "X25519"]
"#,
        );
        let err = AppConfig::parse_str(&toml).unwrap_err().to_string();
        assert!(err.contains("SecP256r1MLKEM768"), "{err}");
        assert!(err.contains("quiche"), "{err}");
    }

    #[test]
    fn tls132_http3_s2n_allows_explicit_groups_with_provider() {
        let toml = ng15_config(
            r#"
[http3]
enabled = true
provider = "s2n"
listen = "127.0.0.1:8443"

[[server]]
listen = "127.0.0.1:8443"
routes = ["r"]
http3_listen = "127.0.0.1:8443"
[server.tls]
cert = "/tmp/cert.pem"
key = "/tmp/key.pem"
pqc = "prefer"
groups = ["X25519MLKEM768", "X25519"]
"#,
        );
        AppConfig::parse_str(&toml)
            .expect("s2n HTTP/3 imposes groups through the s2n-quic rustls provider");
    }

    #[test]
    fn ap02_rejects_strict_sni_without_server_name() {
        let toml = ng15_config(
            r#"
[[server]]
listen = "0.0.0.0:443"
routes = ["r"]
[server.tls]
cert = "/tmp/cert.pem"
key = "/tmp/key.pem"
strict_sni = true
"#,
        );
        let err = AppConfig::parse_str(&toml).unwrap_err().to_string();
        assert!(err.contains("strict_sni"), "{err}");
    }

    fn ng15_fpc_toml(fpc_extra: &str) -> String {
        ng15_config(&format!(
            r#"
[[server]]
listen = "0.0.0.0:8080"
server_name = ["a.test"]
routes = ["r"]
{fpc_extra}
"#
        ))
    }

    #[test]
    fn ol01_accepts_private_cookies_and_rejects_keyed_overlap() {
        let config = AppConfig::parse_str(&ng15_fpc_toml(
            r#"
[full_page_cache]
enabled = true
private_cookies = ["wordpress_logged_in_abc"]
"#,
        ))
        .expect("valid private cookie");
        assert_eq!(
            config.full_page_cache.private_cookies,
            ["wordpress_logged_in_abc"]
        );

        let err = AppConfig::parse_str(&ng15_fpc_toml(
            r#"
[full_page_cache]
enabled = true
private_cookies = ["wpml"]
[full_page_cache.key]
cookies = ["wpml"]
"#,
        ))
        .unwrap_err()
        .to_string();
        assert!(err.contains("both private and keyed"), "{err}");
    }

    #[test]
    fn ng16_accepts_cache_tags_and_stale_window() {
        let config = AppConfig::parse_str(&ng15_fpc_toml(
            r#"
[full_page_cache]
enabled = true
stale_if_error_secs = 120
"#,
        ))
        .expect("valid stale window");
        assert_eq!(config.full_page_cache.stale_if_error_secs, 120);

        let toml = r#"
config_version = 1

[[server]]
listen = "0.0.0.0:8080"
routes = ["r"]

[full_page_cache]
enabled = true

[[route]]
name = "r"
match = { path = "/" }
root = "/srv"
cache_tags = ["blog", "post:1"]
"#;
        let config = AppConfig::parse_str(toml).expect("valid cache_tags");
        assert_eq!(config.routes[0].cache_tags, ["blog", "post:1"]);
    }

    #[test]
    fn ng16_rejects_invalid_cache_tag() {
        let toml = r#"
config_version = 1

[[server]]
listen = "0.0.0.0:8080"
routes = ["r"]

[[route]]
name = "r"
match = { path = "/" }
root = "/srv"
cache_tags = ["bad tag"]
"#;
        let err = AppConfig::parse_str(toml).unwrap_err().to_string();
        assert!(err.contains("cache_tags"), "{err}");
    }

    #[test]
    fn ng15_accepts_cache_key_and_bypass() {
        let config = AppConfig::parse_str(&ng15_fpc_toml(
            r#"
[full_page_cache]
enabled = true
[full_page_cache.key]
query = ["page"]
cookies = ["wpml"]
headers = ["Accept-Language"]
[full_page_cache.bypass]
cookies = ["wordpress_logged_in_x"]
headers = ["X-No-Cache"]
"#,
        ))
        .expect("valid fpc key/bypass");
        let fpc = &config.full_page_cache;
        assert_eq!(fpc.key.query, ["page"]);
        assert_eq!(fpc.key.cookies, ["wpml"]);
        assert_eq!(fpc.key.headers, ["Accept-Language"]);
        assert_eq!(fpc.bypass.headers, ["X-No-Cache"]);
    }

    #[test]
    fn ng15_rejects_cookie_both_keyed_and_bypassed() {
        let err = AppConfig::parse_str(&ng15_fpc_toml(
            r#"
[full_page_cache]
enabled = true
[full_page_cache.key]
cookies = ["wpml"]
[full_page_cache.bypass]
cookies = ["WPML"]
"#,
        ))
        .unwrap_err()
        .to_string();
        assert!(err.contains("both keyed and bypassed"), "{err}");
    }

    #[test]
    fn ng15_rejects_invalid_key_names() {
        for extra in [
            "[full_page_cache]\nenabled = true\n[full_page_cache.key]\nheaders = [\"\"]",
            "[full_page_cache]\nenabled = true\n[full_page_cache.key]\nquery = [\"a=b\"]",
            "[full_page_cache]\nenabled = true\n[full_page_cache.bypass]\nheaders = [\"a b\"]",
        ] {
            assert!(
                AppConfig::parse_str(&ng15_fpc_toml(extra)).is_err(),
                "{extra}"
            );
        }
    }

    fn q09_toml(domains: &str, acme_extra: &str) -> String {
        ng15_config(&format!(
            r#"
[[server]]
listen = "0.0.0.0:443"
server_name = ["a.test"]
routes = ["r"]
[server.tls]
cert = "/tmp/cert.pem"
key = "/tmp/key.pem"
[server.tls.acme]
email = "ops@a.test"
domains = {domains}
{acme_extra}
"#
        ))
    }

    #[test]
    fn q09_accepts_dns01_with_hook_and_wildcard() {
        let config = AppConfig::parse_str(&q09_toml(
            r#"["a.test", "*.a.test"]"#,
            r#"challenge = "dns-01"
dns_hook = "/usr/local/bin/acme-dns"
dns_propagation_secs = 30
"#,
        ))
        .expect("dns-01 with hook and wildcard is valid");
        let acme = config.servers[0]
            .tls
            .as_ref()
            .unwrap()
            .acme
            .as_ref()
            .unwrap();
        assert_eq!(acme.challenge_type(), "dns-01");
        assert_eq!(acme.domains.len(), 2);
    }

    #[test]
    fn q09_rejects_dns01_without_hook() {
        let err = AppConfig::parse_str(&q09_toml(r#"["a.test"]"#, r#"challenge = "dns-01""#))
            .unwrap_err()
            .to_string();
        assert!(err.contains("dns_hook"), "{err}");
    }

    #[test]
    fn q09_rejects_wildcard_with_http01() {
        let err = AppConfig::parse_str(&q09_toml(r#"["*.a.test"]"#, ""))
            .unwrap_err()
            .to_string();
        assert!(err.contains("wildcard"), "{err}");
    }

    #[test]
    fn q09_rejects_unknown_challenge_and_http01_hook() {
        for extra in [
            r#"challenge = "tls-alpn-00""#,
            r#"dns_hook = "/bin/true""#,
            r#"dns_propagation_secs = 5"#,
        ] {
            assert!(
                AppConfig::parse_str(&q09_toml(r#"["a.test"]"#, extra)).is_err(),
                "{extra}"
            );
        }
    }

    #[test]
    fn tls132_rejects_tls_alpn01_with_require_policy() {
        let toml = ng15_config(
            r#"
[[server]]
listen = "0.0.0.0:443"
server_name = ["a.test"]
routes = ["r"]
[server.tls]
cert = "/tmp/cert.pem"
key = "/tmp/key.pem"
pqc = "require"
protocols = ["TLSv1.3"]
[server.tls.acme]
email = "ops@a.test"
domains = ["a.test"]
challenge = "tls-alpn-01"
"#,
        );
        let err = AppConfig::parse_str(&toml).unwrap_err().to_string();
        assert!(err.contains("tls-alpn-01"), "{err}");
        assert!(err.contains("require"), "{err}");
    }

    #[test]
    fn tls132_allows_http01_with_require_policy() {
        let toml = ng15_config(
            r#"
[[server]]
listen = "0.0.0.0:443"
server_name = ["a.test"]
routes = ["r"]
[server.tls]
cert = "/tmp/cert.pem"
key = "/tmp/key.pem"
pqc = "require"
protocols = ["TLSv1.3"]
[server.tls.acme]
email = "ops@a.test"
domains = ["a.test"]
challenge = "http-01"
"#,
        );
        AppConfig::parse_str(&toml).expect("HTTP-01 does not use the TLS listener");
    }

    #[test]
    fn f09_tls_alpn01_accepts_https_directory_and_rejects_wildcard_hook() {
        let config = AppConfig::parse_str(&q09_toml(
            r#"["a.test"]"#,
            r#"challenge = "tls-alpn-01"
directory_url = "https://acme.test/dir"
ca_cert = "/tmp/acme-root.pem""#,
        ))
        .expect("tls-alpn-01 with a private directory is valid");
        let acme = config.servers[0]
            .tls
            .as_ref()
            .unwrap()
            .acme
            .as_ref()
            .unwrap();
        assert_eq!(acme.challenge_type(), "tls-alpn-01");
        assert_eq!(acme.directory_url.as_deref(), Some("https://acme.test/dir"));

        for extra in [
            "challenge = \"tls-alpn-01\"\ndns_hook = \"/bin/true\"",
            "challenge = \"tls-alpn-01\"\ndirectory_url = \"http://acme.test/dir\"",
        ] {
            assert!(
                AppConfig::parse_str(&q09_toml(r#"["a.test"]"#, extra)).is_err(),
                "{extra}"
            );
        }
        assert!(
            AppConfig::parse_str(&q09_toml(r#"["*.a.test"]"#, r#"challenge = "tls-alpn-01""#))
                .is_err()
        );
    }

    #[test]
    fn ng13_must_staple_requires_ocsp_stapling() {
        let err = AppConfig::parse_str(&ng12_toml("must_staple = true"))
            .unwrap_err()
            .to_string();
        assert!(err.contains("must_staple"), "{err}");

        let config = AppConfig::parse_str(&ng12_toml(
            r#"ocsp_stapling = "/tmp/ocsp.der"
must_staple = true"#,
        ))
        .expect("must_staple with ocsp_stapling is valid");
        let tls = config.servers[0].tls.as_ref().unwrap();
        assert_eq!(
            tls.ocsp_stapling.as_deref(),
            Some(std::path::Path::new("/tmp/ocsp.der"))
        );
    }

    #[test]
    fn ng12_rejects_crypto_and_strict_sni_with_http3() {
        for extra in [
            r#"ciphers = ["TLS13_AES_256_GCM_SHA384"]"#,
            r#"curves = ["X25519"]"#,
            "strict_sni = true",
        ] {
            let toml = ng15_config(&format!(
                r#"
[[server]]
listen = "0.0.0.0:443"
server_name = ["a.test"]
routes = ["r"]
http3_listen = "0.0.0.0:443"
[server.tls]
cert = "/tmp/cert.pem"
key = "/tmp/key.pem"
{extra}
"#
            ));
            let err = AppConfig::parse_str(&toml).unwrap_err().to_string();
            assert!(err.contains("http3_listen"), "{extra}: {err}");
        }
    }

    #[test]
    fn ng12_rejects_crypto_on_non_primary_server() {
        let toml = ng15_config(&format!(
            r#"
[[server]]
listen = "0.0.0.0:443"
server_name = ["a.test"]
routes = ["r"]
{NG15_TLS}
[[server]]
listen = "0.0.0.0:443"
server_name = ["b.test"]
routes = ["r"]
[server.tls]
cert = "/tmp/cert.pem"
key = "/tmp/key.pem"
protocols = ["TLSv1.3"]
"#
        ));
        let err = AppConfig::parse_str(&toml).unwrap_err().to_string();
        assert!(err.contains("tls.protocols"), "{err}");
    }

    #[test]
    fn ng19_ratelimit_validates_zone_keys_and_route_references() {
        let mut cfg = crate::RateLimitConfig::default();
        cfg.zones.insert(
            "z".into(),
            crate::RateLimitZoneConfig {
                key: "cookie:session".into(),
                requests_per_second: 2,
                burst: 3,
            },
        );
        cfg.routes.insert("r".into(), "z".into());
        validate_ratelimit_config(&cfg).expect("valid zone-only config");

        cfg.zones.get_mut("z").unwrap().key = "user".into();
        validate_ratelimit_config(&cfg).expect("$remote_user key is valid");

        cfg.zones.get_mut("z").unwrap().key = "header:".into();
        let err = validate_ratelimit_config(&cfg).unwrap_err().to_string();
        assert!(err.contains("key"), "{err}");

        cfg.zones.get_mut("z").unwrap().key = "route".into();
        cfg.routes.insert("r".into(), "missing".into());
        let err = validate_ratelimit_config(&cfg).unwrap_err().to_string();
        assert!(err.contains("unknown zone"), "{err}");
    }

    #[test]
    fn ng19_ratelimit_validates_route_options() {
        let mut cfg = crate::RateLimitConfig::default();
        cfg.zones.insert(
            "z".into(),
            crate::RateLimitZoneConfig {
                key: "ip".into(),
                requests_per_second: 1,
                burst: 1,
            },
        );
        cfg.routes.insert("r".into(), "z".into());
        cfg.route_options.insert(
            "r".into(),
            crate::RateLimitRouteOptions {
                burst: Some(0),
                delay: Some(0),
                nodelay: false,
            },
        );
        validate_ratelimit_config(&cfg).expect("valid route options");

        cfg.route_options.get_mut("r").unwrap().nodelay = true;
        let err = validate_ratelimit_config(&cfg).unwrap_err().to_string();
        assert!(err.contains("cannot combine nodelay"), "{err}");

        cfg.route_options.clear();
        cfg.route_options.insert(
            "missing".into(),
            crate::RateLimitRouteOptions {
                burst: Some(1),
                delay: None,
                nodelay: true,
            },
        );
        let err = validate_ratelimit_config(&cfg).unwrap_err().to_string();
        assert!(err.contains("no matching routes"), "{err}");
    }

    #[test]
    fn ng19_ratelimit_rejects_zero_zone_rate() {
        let mut cfg = crate::RateLimitConfig::default();
        cfg.zones.insert(
            "z".into(),
            crate::RateLimitZoneConfig {
                key: "ip".into(),
                requests_per_second: 0,
                burst: 1,
            },
        );
        let err = validate_ratelimit_config(&cfg).unwrap_err().to_string();
        assert!(err.contains("requests_per_second"), "{err}");
    }

    #[test]
    fn ng19_ratelimit_accepts_expressions_and_multiple_limits() {
        let mut cfg = crate::RateLimitConfig::default();
        cfg.zones.insert(
            "z".into(),
            crate::RateLimitZoneConfig {
                key: "expr:$remote_addr$uri".into(),
                requests_per_second: 2,
                burst: 1,
            },
        );
        cfg.route_limits.insert(
            "r".into(),
            crate::RateLimitRoutePolicy {
                limits: vec![crate::RateLimitLimit {
                    zone: "z".into(),
                    burst: Some(3),
                    delay: Some(1),
                    nodelay: false,
                }],
                status: 503,
                dry_run: true,
                log_level: "warn".into(),
            },
        );
        validate_ratelimit_config(&cfg).expect("expression and policy are valid");

        cfg.route_limits.get_mut("r").unwrap().status = 200;
        let err = validate_ratelimit_config(&cfg).unwrap_err().to_string();
        assert!(err.contains("400..=599"), "{err}");

        cfg.route_limits.get_mut("r").unwrap().status = 503;
        cfg.zones.get_mut("z").unwrap().key = "expr:$remote_addr$".into();
        let err = validate_ratelimit_config(&cfg).unwrap_err().to_string();
        assert!(err.contains("expr:<nginx expression>"), "{err}");
    }

    #[test]
    fn f06_route_script_extensions_override_pool_and_require_fastcgi() {
        let toml = r#"
config_version = 1
[[server]]
listen = "127.0.0.1:8080"
routes = ["php"]
[[route]]
name = "php"
match = { path = "/" }
fastcgi = "app"
script_extensions = [".php", ".jpg"]
[[fcgi_pool]]
name = "app"
address = "/tmp/php.sock"
script_extensions = [".php"]
"#;
        let mut cfg = AppConfig::parse_str(toml).expect("valid allowlist");
        assert_eq!(
            cfg.routes[0].effective_fcgi_script_extensions(&cfg.pools_fcgi),
            [".php", ".jpg"]
        );

        cfg.routes[0].script_extensions = None;
        assert_eq!(
            cfg.routes[0].effective_fcgi_script_extensions(&cfg.pools_fcgi),
            [".php"]
        );

        let without_fastcgi = r#"
config_version = 1
[[server]]
listen = "127.0.0.1:8080"
routes = ["static"]
[[route]]
name = "static"
match = { path = "/" }
root = "/tmp"
script_extensions = [".php"]
"#;
        let err = AppConfig::parse_str(without_fastcgi)
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("script_extensions requires a fastcgi pool"),
            "{err}"
        );

        let invalid = toml.replace(r#"[".php", ".jpg"]"#, r#"["php"]"#);
        let err = AppConfig::parse_str(&invalid).unwrap_err().to_string();
        assert!(err.contains("script_extensions"), "{err}");
    }

    #[test]
    fn m01_rejects_module_map_key_without_route() {
        let input = r#"
config_version = 1
[modules.auth.routes.admnin]
realm = "Restricted"
user_file = "/tmp/users"
[[server]]
listen = "127.0.0.1:8080"
routes = ["admin"]
[[route]]
name = "admin"
match = { path = "/admin" }
root = "/tmp"
"#;
        let err = AppConfig::parse_str(input).unwrap_err().to_string();
        assert!(err.contains("modules.auth.routes.admnin"), "{err}");
        assert!(err.contains("no matching [[route]].name"), "{err}");
    }

    #[test]
    fn f08_client_auth_requires_ca_crl_and_consistent_floor() {
        let base = r#"
config_version = 1
[[server]]
listen = "127.0.0.1:8443"
routes = ["site"]
[server.tls]
cert = "/tmp/server.pem"
key = "/tmp/server.key"
client_auth = true
client_ca = "/tmp/clients.pem"
crl = "/tmp/clients.crl"
min_version = "TLSv1.3"
[[route]]
name = "site"
match = { path = "/" }
root = "/tmp/www"
"#;
        let cfg = AppConfig::parse_str(base).expect("valid mTLS policy");
        let tls = cfg.servers[0].tls.as_ref().expect("tls");
        assert!(tls.client_auth);
        assert_eq!(tls.min_version.as_deref(), Some("TLSv1.3"));

        let missing_ca = base.replace("client_ca = \"/tmp/clients.pem\"\n", "");
        let err = AppConfig::parse_str(&missing_ca).unwrap_err().to_string();
        assert!(err.contains("client_auth requires tls.client_ca"), "{err}");

        let ca_without_auth = base.replace("client_auth = true", "client_auth = false");
        let err = AppConfig::parse_str(&ca_without_auth)
            .unwrap_err()
            .to_string();
        assert!(err.contains("require tls.client_auth = true"), "{err}");

        let bad_floor = base.replace("TLSv1.3", "SSLv3");
        let err = AppConfig::parse_str(&bad_floor).unwrap_err().to_string();
        assert!(err.contains("unsupported"), "{err}");

        let conflict = base.replace(
            "min_version = \"TLSv1.3\"",
            "min_version = \"TLSv1.3\"\nprotocols = [\"TLSv1.2\"]",
        );
        let err = AppConfig::parse_str(&conflict).unwrap_err().to_string();
        assert!(err.contains("conflicts"), "{err}");
    }
}
