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
//! HTTP/3 / QUIC listener runtime (KD4.5) — P13D multi-provider facade.
//!
//! Product compile default (Phase 6R): s2n (`http3-provider-s2n`).
//! The 0.9.4 s2n-only distribution does not carry the optional quiche provider.
//! Quinn legacy (`http3-provider-quinn-legacy`) is rollback-only and exclusive
//! with modern providers. Under `cargo … --all-features`, modern providers win
//! and quinn-legacy code stays inactive (no hard `compile_error` on the combo —
//! required for workspace clippy `--all-features` while preserving exclusive
//! Quinn-only builds).
//! Selection is startup-only via neutral `[http3].provider` (product: s2n|quiche).

#[cfg(not(any(
    feature = "http3-provider-quinn-legacy",
    feature = "http3-provider-s2n",
)))]
compile_error!(
    "exyonq-mod-http3: enable http3-provider-s2n (product default) and/or http3-provider-quinn-legacy (rollback; exclusive)"
);

use exyonq_mod_tls::TlsSettings;
use exyonq_module_api::http3_runtime::{Http3ConnectionLifecycle, Http3DispatchService};
use std::net::SocketAddr;
use std::sync::Arc;

#[cfg(feature = "http3-provider-s2n")]
use exyonq_http3_provider_api::{
    Http3Certificate, Http3ProviderConfig, Http3ProviderError, Http3ProviderId,
};

/// #132: neutral PQ policy id used by `Http3Settings`. Modern providers share
/// the `provider-api` enum; a Quinn-legacy-only rollback build (exclusive,
/// no PQ support) keeps the same shape locally so the field always exists.
#[cfg(feature = "http3-provider-s2n")]
pub use exyonq_http3_provider_api::Http3TlsPolicy;

/// Quinn-legacy-only rollback builds: same policy id, no PQ implementation.
#[cfg(all(
    feature = "http3-provider-quinn-legacy",
    not(feature = "http3-provider-s2n")
))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Http3TlsPolicy {
    Default,
    Off,
    Prefer,
    Require,
}

#[cfg(all(
    feature = "http3-provider-quinn-legacy",
    not(feature = "http3-provider-s2n")
))]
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

#[derive(Debug, Clone)]
pub struct Http3Settings {
    pub listen: SocketAddr,
    /// Certificate/key pairs for this QUIC listener, in `[[server]]` order.
    /// The first pair is the default; the s2n provider selects per SNI.
    pub tls_certs: Vec<TlsSettings>,
    /// Product IR provider (`"s2n"` / `"quiche"`). Ignored for Quinn-only builds.
    /// `None` → resolve via [`resolve_provider`] (IR default s2n when compiled).
    pub provider: Option<String>,
    pub max_ack_delay_ms: u64,
    pub request_body_drain_cap_bytes: usize,
    pub qlog_enabled: bool,
    /// #132: effective TLS key-exchange policy for this QUIC listener.
    pub tls_policy: Http3TlsPolicy,
    /// #132: explicit ordered canonical group list (empty = policy defaults).
    pub tls_groups: Vec<String>,
}

impl Http3Settings {
    pub fn legacy(listen: SocketAddr, tls: TlsSettings) -> Self {
        Self {
            listen,
            tls_certs: vec![tls],
            provider: None,
            max_ack_delay_ms: 1,
            request_body_drain_cap_bytes: 64 * 1024,
            qlog_enabled: false,
            tls_policy: Http3TlsPolicy::Default,
            tls_groups: Vec::new(),
        }
    }
}

/// Compiled provider ids available in this binary (facade-local registry).
pub fn available_providers() -> Vec<&'static str> {
    [
        #[cfg(all(
            feature = "http3-provider-quinn-legacy",
            not(feature = "http3-provider-s2n")
        ))]
        "quinn-legacy",
        #[cfg(feature = "http3-provider-s2n")]
        "s2n",
    ]
    .into_iter()
    .collect()
}

#[cfg(not(all(
    feature = "http3-provider-quinn-legacy",
    not(feature = "http3-provider-s2n")
)))]
fn provider_compiled(id: &str) -> bool {
    available_providers().contains(&id)
}

/// Resolve product/legacy provider for this build + settings.
///
/// Missing provider behavior (Phase 5):
/// - Quinn-only build → `quinn-legacy` (public IR provider ignored).
/// - Modern build, provider absent → `"s2n"` if compiled, else the sole modern provider.
/// - Modern build, provider set → must be `s2n`|`quiche` and compiled.
#[cfg(all(
    feature = "http3-provider-quinn-legacy",
    not(feature = "http3-provider-s2n")
))]
pub fn resolve_provider(settings: &Http3Settings) -> Result<&'static str, String> {
    let _ = settings;
    Ok("quinn-legacy")
}

#[cfg(not(all(
    feature = "http3-provider-quinn-legacy",
    not(feature = "http3-provider-s2n")
)))]
pub fn resolve_provider(settings: &Http3Settings) -> Result<&'static str, String> {
    let requested = match settings.provider.as_deref() {
        None | Some("") => {
            if provider_compiled("s2n") {
                "s2n"
            } else {
                return Err("no http3 provider compiled".into());
            }
        }
        Some(raw) => match raw {
            "s2n" | "s2n-quic" => "s2n",
            "quiche" => "quiche",
            "quinn" | "quinn-legacy" => {
                return Err(
                    "invalid http3 provider: quinn-legacy is not a public IR option (compile feature only)"
                        .into(),
                );
            }
            other => return Err(format!("invalid http3 provider: {other}")),
        },
    };
    if !provider_compiled(requested) {
        return Err(format!("http3 provider {requested} not in this build"));
    }
    Ok(requested)
}

#[cfg(all(
    feature = "http3-provider-quinn-legacy",
    not(feature = "http3-provider-s2n")
))]
mod quinn_provider;

/// #132: process-lifetime QUIC TLS handshake counters as
/// `(handshakes_by_group, failures)` with the fixed neutral group labels.
/// Quinn-legacy builds (rollback-only) report zeros: that provider has no
/// group API and does not claim one.
pub fn http3_tls_metrics() -> ([u64; 8], u64) {
    #[cfg(feature = "http3-provider-s2n")]
    {
        let snap = exyonq_http3_provider_api::tls_metrics::snapshot();
        (snap.handshakes_by_group, snap.failures)
    }
    #[cfg(not(feature = "http3-provider-s2n"))]
    {
        ([0u64; 8], 0)
    }
}

/// Process-local s2n HTTP/3 provider diagnostics (error-response write observation).
#[cfg(feature = "http3-provider-s2n")]
pub use exyonq_http3_provider_s2n::{diagnostics_snapshot, S2nProviderDiagSnapshot};

/// Quinn-legacy failed response / error-response write count.
#[cfg(all(
    feature = "http3-provider-quinn-legacy",
    not(feature = "http3-provider-s2n")
))]
pub fn quinn_response_write_errors() -> u64 {
    quinn_provider::response_write_errors()
}

/// #132: validate that the compiled provider can implement the requested TLS
/// key-exchange policy. Called by the runtime *before* spawning the listener so
/// an unsupported policy is a startup error (fail closed), never a warning with
/// the process still serving.
pub fn validate_tls_policy(settings: &Http3Settings) -> Result<(), String> {
    let selected = resolve_provider(settings)?;
    match selected {
        "s2n" => {
            #[cfg(feature = "http3-provider-s2n")]
            {
                exyonq_http3_provider_s2n::validate_tls_policy(
                    settings.tls_policy,
                    &settings.tls_groups,
                )
            }
            #[cfg(not(feature = "http3-provider-s2n"))]
            {
                Err("http3 provider s2n not in this build".into())
            }
        }
        "quiche" => Err("http3 provider quiche not in this build".into()),
        "quinn-legacy" => {
            if settings.tls_policy == Http3TlsPolicy::Default && settings.tls_groups.is_empty() {
                Ok(())
            } else {
                Err(
                    "http3: the quinn-legacy rollback provider does not implement \
                     tls.pqc/tls.groups"
                        .into(),
                )
            }
        }
        other => Err(format!("http3 provider {other} not in this build")),
    }
}

/// #132: publish a new QUIC TLS policy/certificate set for the resolved
/// provider. Called by the reload path after the new generation was validated;
/// new connections use it while established connections keep theirs.
pub fn reload_tls(settings: &Http3Settings) -> Result<(), String> {
    let selected = resolve_provider(settings)?;
    #[cfg(feature = "http3-provider-s2n")]
    if selected == "s2n" {
        let config = provider_config(Http3ProviderId::S2n, settings)
            .map_err(|err| format!("http3 reload: {err}"))?;
        return exyonq_http3_provider_s2n::reload_tls(&config);
    }
    #[cfg(all(
        feature = "http3-provider-quinn-legacy",
        not(feature = "http3-provider-s2n")
    ))]
    {
        let _ = selected;
        return Err("http3 reload: quinn-legacy does not implement TLS policy reload".into());
    }
    #[allow(unreachable_code)]
    Err(format!("http3 provider {selected} not in this build"))
}

/// Serve HTTP/3 with the resolved provider (startup selection only).
pub async fn serve<LC>(
    settings: Http3Settings,
    dispatch: Arc<dyn Http3DispatchService>,
    lifecycle: Arc<LC>,
) -> anyhow::Result<()>
where
    LC: Http3ConnectionLifecycle + Send + Sync + 'static,
{
    let selected = resolve_provider(&settings).map_err(anyhow::Error::msg)?;
    tracing::info!(
        provider = selected,
        available = ?available_providers(),
        max_ack_delay_ms = settings.max_ack_delay_ms,
        "HTTP/3 provider selected"
    );

    match selected {
        "quinn-legacy" => {
            #[cfg(all(
                feature = "http3-provider-quinn-legacy",
                not(feature = "http3-provider-s2n")
            ))]
            {
                quinn_provider::serve(settings, dispatch, lifecycle).await
            }
            #[cfg(not(all(
                feature = "http3-provider-quinn-legacy",
                not(feature = "http3-provider-s2n")
            )))]
            {
                Err(anyhow::Error::msg(
                    "http3 provider quinn-legacy not in this build",
                ))
            }
        }
        "s2n" => {
            #[cfg(feature = "http3-provider-s2n")]
            {
                let config = provider_config(Http3ProviderId::S2n, &settings)?;
                exyonq_http3_provider_s2n::serve(config, dispatch, lifecycle).await
            }
            #[cfg(not(feature = "http3-provider-s2n"))]
            {
                Err(anyhow::Error::msg("http3 provider s2n not in this build"))
            }
        }
        "quiche" => Err(anyhow::Error::msg(
            "http3 provider quiche not in this build",
        )),
        other => Err(anyhow::Error::msg(format!(
            "http3 provider {other} not in this build"
        ))),
    }
}

#[cfg(feature = "http3-provider-s2n")]
fn provider_config(
    id: Http3ProviderId,
    settings: &Http3Settings,
) -> anyhow::Result<Http3ProviderConfig> {
    let config = Http3ProviderConfig {
        provider: id,
        listen: settings.listen,
        certificates: settings
            .tls_certs
            .iter()
            .map(|tls| Http3Certificate {
                cert_path: tls.cert_path.clone(),
                key_path: tls.key_path.clone(),
            })
            .collect(),
        max_ack_delay_ms: settings.max_ack_delay_ms,
        qlog_enabled: settings.qlog_enabled,
        request_body_drain_cap_bytes: settings.request_body_drain_cap_bytes,
        idle_timeout_ms: 30_000,
        max_concurrent_streams: 256,
        initial_stream_window: 1_000_000,
        initial_connection_window: 10_000_000,
        tls_policy: settings.tls_policy,
        tls_groups: settings.tls_groups.clone(),
    };
    config
        .validate()
        .map_err(|e: Http3ProviderError| anyhow::Error::msg(e.to_string()))?;
    Ok(config)
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use exyonq_module_api::http3_runtime::{
        Http3ConnectionLifecycle, Http3DrainRejected, Http3MaterializedResponse,
    };
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    struct CountingLifecycle(Arc<AtomicUsize>);
    struct CountingLease(Arc<AtomicUsize>);

    impl Drop for CountingLease {
        fn drop(&mut self) {
            self.0.fetch_sub(1, Ordering::Release);
        }
    }

    impl Http3ConnectionLifecycle for CountingLifecycle {
        type Lease = CountingLease;

        fn try_enter_connection(&self) -> Result<CountingLease, Http3DrainRejected> {
            self.0.fetch_add(1, Ordering::AcqRel);
            Ok(CountingLease(Arc::clone(&self.0)))
        }
    }

    #[test]
    fn materialized_response_roundtrip_fields() {
        let resp = Http3MaterializedResponse {
            status: 404,
            headers: vec![("x-test".to_string(), "1".to_string())],
            body: Bytes::from_static(b"missing"),
        };
        assert_eq!(resp.status, 404);
        assert_eq!(resp.body.len(), 7);
    }

    #[test]
    fn counting_lease_drop_decrements_once() {
        let active = Arc::new(AtomicUsize::new(0));
        let lifecycle = CountingLifecycle(Arc::clone(&active));
        let lease = lifecycle.try_enter_connection().unwrap();
        assert_eq!(active.load(Ordering::Acquire), 1);
        drop(lease);
        assert_eq!(active.load(Ordering::Acquire), 0);
    }

    #[test]
    fn registry_lists_compiled_providers() {
        let avail = available_providers();
        assert!(!avail.is_empty());
    }

    #[cfg(all(
        feature = "http3-provider-s2n",
        not(feature = "http3-provider-quinn-legacy")
    ))]
    #[test]
    fn s2n_only_rejects_quiche_selection() {
        let tls = TlsSettings {
            cert_path: "c".into(),
            key_path: "k".into(),
        };
        let mut s = Http3Settings::legacy("127.0.0.1:4433".parse().unwrap(), tls);
        s.provider = Some("quiche".into());
        assert!(resolve_provider(&s)
            .unwrap_err()
            .contains("not in this build"));
    }
}
