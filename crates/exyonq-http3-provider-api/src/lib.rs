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
//! Provider-neutral HTTP/3 settings (P13D).
//!
//! No `s2n_quic` / `quiche` / `quinn` types cross this boundary.

use std::net::SocketAddr;
use std::path::PathBuf;

/// Compile-/config-time provider selection (neutral string ids).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Http3ProviderId {
    /// Intended product default after P13D PASS.
    S2n,
    /// Optional advanced provider (`Config::set_max_ack_delay`).
    Quiche,
    /// Interim / rollback path (Quinn).
    QuinnLegacy,
}

impl Http3ProviderId {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::S2n => "s2n",
            Self::Quiche => "quiche",
            Self::QuinnLegacy => "quinn-legacy",
        }
    }

    pub fn parse(s: &str) -> Result<Self, Http3ProviderError> {
        match s {
            "s2n" | "s2n-quic" => Ok(Self::S2n),
            "quiche" => Ok(Self::Quiche),
            "quinn" | "quinn-legacy" => Ok(Self::QuinnLegacy),
            other => Err(Http3ProviderError::InvalidProvider(other.to_string())),
        }
    }

    /// Public IR / product selection (`[http3].provider`). Quinn is not accepted.
    pub fn parse_product(s: &str) -> Result<Self, Http3ProviderError> {
        match s {
            "s2n" | "s2n-quic" => Ok(Self::S2n),
            "quiche" => Ok(Self::Quiche),
            other => Err(Http3ProviderError::InvalidProvider(other.to_string())),
        }
    }
}

/// One certificate/key pair served by a QUIC listener.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Http3Certificate {
    pub cert_path: PathBuf,
    pub key_path: PathBuf,
}

/// Neutral provider listen/TLS/ACK settings.
#[derive(Debug, Clone)]
pub struct Http3ProviderConfig {
    pub provider: Http3ProviderId,
    pub listen: SocketAddr,
    /// Certificate/key pairs in `[[server]]` order. The first pair is the
    /// listener default; providers with SNI support select the matching
    /// pair for the remaining names.
    pub certificates: Vec<Http3Certificate>,
    /// Local max_ack_delay transport parameter (milliseconds). Providers that
    /// cannot apply it must document NO-OP.
    pub max_ack_delay_ms: u64,
    pub qlog_enabled: bool,
    pub request_body_drain_cap_bytes: usize,
    pub idle_timeout_ms: u64,
    pub max_concurrent_streams: u64,
    pub initial_stream_window: u64,
    pub initial_connection_window: u64,
    /// #132: effective TLS key-exchange policy for this QUIC listener.
    pub tls_policy: Http3TlsPolicy,
    /// #132: ordered canonical group list. Empty = the backend policy defaults.
    /// Providers that cannot impose an explicit list must reject the config.
    pub tls_groups: Vec<String>,
}

/// #132: PQ key-exchange policy handed to a QUIC provider.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Http3TlsPolicy {
    /// No `tls.pqc`/`tls.groups`: keep the provider's previous defaults.
    Default,
    /// Classic groups only; hybrid/PQ must not be negotiated.
    Off,
    /// Hybrid preferred, classic fallback allowed.
    Prefer,
    /// Hybrid/PQ only: a classic-only client must fail the handshake.
    Require,
}

impl Http3TlsPolicy {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Default => "default",
            Self::Off => "off",
            Self::Prefer => "prefer",
            Self::Require => "require",
        }
    }
}

/// #132: neutral per-listener QUIC TLS handshake counters. Fixed group labels
/// keep cardinality bounded; `unknown` means the provider did not report a
/// group (failure, resumption without a fresh key exchange, or no API).
pub const TLS_METRIC_GROUPS: [&str; 8] = [
    "X25519MLKEM768",
    "SecP256r1MLKEM768",
    "SecP384r1MLKEM1024",
    "X25519",
    "secp256r1",
    "secp384r1",
    "other",
    "unknown",
];

/// Index into [`TLS_METRIC_GROUPS`] for a provider-reported group name.
pub fn tls_metric_group_index(name: &str) -> usize {
    match name.trim().to_ascii_lowercase().as_str() {
        "" => 7,
        "x25519mlkem768" | "x25519_mlkem768" => 0,
        "secp256r1mlkem768" | "secp256r1_mlkem768" => 1,
        "secp384r1mlkem1024" | "secp384r1_mlkem1024" => 2,
        "x25519" => 3,
        "secp256r1" | "prime256v1" | "p-256" | "p256" => 4,
        "secp384r1" | "p-384" | "p384" => 5,
        _ => 6,
    }
}

/// Snapshot of the process-lifetime QUIC TLS handshake counters.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Http3TlsMetrics {
    pub handshakes_by_group: [u64; 8],
    pub failures: u64,
}

impl Http3ProviderConfig {
    pub const DEFAULT_MAX_ACK_DELAY_MS: u64 = 1;
    pub const DEFAULT_DRAIN_CAP: usize = 64 * 1024;
    pub const ALPN_H3: &'static [u8] = b"h3";

    pub fn validate(&self) -> Result<(), Http3ProviderError> {
        // RFC 9000 max_ack_delay is encoded in ms; reject absurd values.
        if self.max_ack_delay_ms > 25_000 {
            return Err(Http3ProviderError::InvalidMaxAckDelay(
                self.max_ack_delay_ms,
            ));
        }
        if self.request_body_drain_cap_bytes == 0 {
            return Err(Http3ProviderError::InvalidDrainCap);
        }
        if self.certificates.is_empty() {
            return Err(Http3ProviderError::NoCertificates);
        }
        if self.idle_timeout_ms == 0 {
            return Err(Http3ProviderError::InvalidIdleTimeout);
        }
        Ok(())
    }
}

/// #132: process-lifetime QUIC TLS handshake counters shared by the providers.
/// Only the provider that actually terminates TLS records here; a missing
/// report stays `unknown` and is never turned into a guessed group.
pub mod tls_metrics {
    use super::{tls_metric_group_index, Http3TlsMetrics};
    use std::sync::atomic::{AtomicU64, Ordering};

    static HANDSHAKES_BY_GROUP: [AtomicU64; 8] = [
        AtomicU64::new(0),
        AtomicU64::new(0),
        AtomicU64::new(0),
        AtomicU64::new(0),
        AtomicU64::new(0),
        AtomicU64::new(0),
        AtomicU64::new(0),
        AtomicU64::new(0),
    ];
    static FAILURES: AtomicU64 = AtomicU64::new(0);

    /// Record one completed QUIC TLS handshake with the group reported by the
    /// provider (`None` when the provider has no group API for that handshake).
    pub fn record_handshake(group: Option<&str>) {
        HANDSHAKES_BY_GROUP[tls_metric_group_index(group.unwrap_or(""))]
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Record one QUIC TLS handshake failure.
    pub fn record_failure() {
        FAILURES.fetch_add(1, Ordering::Relaxed);
    }

    pub fn snapshot() -> Http3TlsMetrics {
        Http3TlsMetrics {
            handshakes_by_group: std::array::from_fn(|i| {
                HANDSHAKES_BY_GROUP[i].load(Ordering::Relaxed)
            }),
            failures: FAILURES.load(Ordering::Relaxed),
        }
    }

    /// Test-only reset so metric assertions do not depend on test ordering.
    #[doc(hidden)]
    pub fn reset_for_tests() {
        for c in &HANDSHAKES_BY_GROUP {
            c.store(0, Ordering::Relaxed);
        }
        FAILURES.store(0, Ordering::Relaxed);
    }
}

/// Provider-edge errors (no upstream provider types).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Http3ProviderError {
    InvalidProvider(String),
    InvalidMaxAckDelay(u64),
    InvalidDrainCap,
    NoCertificates,
    InvalidIdleTimeout,
    FeatureNotBuilt(&'static str),
    Internal(String),
}

impl std::fmt::Display for Http3ProviderError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidProvider(s) => write!(f, "invalid http3 provider: {s}"),
            Self::InvalidMaxAckDelay(v) => write!(f, "invalid max_ack_delay_ms: {v}"),
            Self::InvalidDrainCap => write!(f, "request_body_drain_cap_bytes must be > 0"),
            Self::NoCertificates => write!(f, "http3 requires at least one certificate"),
            Self::InvalidIdleTimeout => write!(f, "idle_timeout_ms must be > 0"),
            Self::FeatureNotBuilt(p) => write!(f, "http3 provider {p} not in this build"),
            Self::Internal(s) => write!(f, "http3 provider internal: {s}"),
        }
    }
}

impl std::error::Error for Http3ProviderError {}

/// Backward-compatible alias used by early P13P draft.
#[derive(Debug, Clone)]
pub struct Http3ProviderListen {
    pub listen: SocketAddr,
    pub cert_path: PathBuf,
    pub key_path: PathBuf,
    pub max_ack_delay_ms: u64,
}

impl From<Http3ProviderListen> for Http3ProviderConfig {
    fn from(v: Http3ProviderListen) -> Self {
        Self {
            provider: Http3ProviderId::Quiche,
            listen: v.listen,
            certificates: vec![Http3Certificate {
                cert_path: v.cert_path,
                key_path: v.key_path,
            }],
            max_ack_delay_ms: v.max_ack_delay_ms,
            qlog_enabled: false,
            request_body_drain_cap_bytes: Self::DEFAULT_DRAIN_CAP,
            idle_timeout_ms: 30_000,
            max_concurrent_streams: 256,
            initial_stream_window: 1_000_000,
            initial_connection_window: 10_000_000,
            tls_policy: Http3TlsPolicy::Default,
            tls_groups: Vec::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_provider_ids() {
        assert_eq!(Http3ProviderId::parse("s2n").unwrap(), Http3ProviderId::S2n);
        assert_eq!(
            Http3ProviderId::parse("quiche").unwrap(),
            Http3ProviderId::Quiche
        );
        assert!(Http3ProviderId::parse("nginx").is_err());
        assert_eq!(
            Http3ProviderId::parse_product("s2n").unwrap(),
            Http3ProviderId::S2n
        );
        assert!(Http3ProviderId::parse_product("quinn-legacy").is_err());
    }

    #[test]
    fn rejects_absurd_ack_delay() {
        let mut cfg = Http3ProviderConfig {
            provider: Http3ProviderId::S2n,
            listen: "127.0.0.1:0".parse().unwrap(),
            certificates: vec![Http3Certificate {
                cert_path: PathBuf::from("c"),
                key_path: PathBuf::from("k"),
            }],
            max_ack_delay_ms: 30_000,
            qlog_enabled: false,
            request_body_drain_cap_bytes: 1024,
            idle_timeout_ms: 1000,
            max_concurrent_streams: 1,
            initial_stream_window: 1,
            initial_connection_window: 1,
            tls_policy: Http3TlsPolicy::Default,
            tls_groups: Vec::new(),
        };
        assert!(cfg.validate().is_err());
        cfg.max_ack_delay_ms = 1;
        assert!(cfg.validate().is_ok());
    }

    #[test]
    fn rejects_empty_certificate_list() {
        let mut cfg = Http3ProviderConfig {
            provider: Http3ProviderId::S2n,
            listen: "127.0.0.1:0".parse().unwrap(),
            certificates: Vec::new(),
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
        assert_eq!(cfg.validate(), Err(Http3ProviderError::NoCertificates));
        cfg.certificates.push(Http3Certificate {
            cert_path: PathBuf::from("c"),
            key_path: PathBuf::from("k"),
        });
        assert!(cfg.validate().is_ok());
    }
}
