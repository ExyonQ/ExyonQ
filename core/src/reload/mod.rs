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
//! Hot reload: generation swap and config reload mechanism (watcher lives in reload-runtime).
//!
//! Cap013 contract:
//! - prepare (parse / TLS offline / ServerState) completes before any live publish
//! - process-wide async mutex serializes structural reload; `reload_in_progress` while held
//! - identical plan fingerprint → NO_OP (`EXY-RELOAD-0008`) without generation bump
//! - listen / http3_listen bind changes → reject (`EXY-RELOAD-0005`)

use crate::config::AppConfig;
use crate::discovery_overlay;
use crate::server::state::ServerState;
use crate::tls::{AcceptorSet, AcmeTlsAlpnStore, SharedTlsAcceptor, SniCert, TlsSessionCache};
use exyonq_mod_proxy::ProxyClient;
use exyonq_mod_tls::TlsAcceptor;
use exyonq_runtime_plan::{compile_runtime_plan, load_config_for_reload};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use tokio::sync::Mutex;

pub type SharedServerState = Arc<RwLock<Arc<ServerState>>>;

static RELOAD_GENERATION: AtomicU64 = AtomicU64::new(1);
static RELOAD_IN_PROGRESS: AtomicBool = AtomicBool::new(false);
/// Generation-scoped Cap067/ARCH-002: whether live state requires WAF wire materialization.
/// Published with [`publish_runtime_generation`] — Cap067 may skip `read_state` when false.
static WAF_WIRE_INSPECTION_ACTIVE: AtomicBool = AtomicBool::new(false);
static RELOAD_MUTEX: Mutex<()> = Mutex::const_new(());

/// When set, the next reload fails after offline prepare and before publish (test only).
static FAIL_AFTER_PREPARE_FOR_TESTS: AtomicBool = AtomicBool::new(false);

/// When set, reload spins inside the critical section until released (test only).
static RELOAD_TEST_HOLD_ARMED: AtomicBool = AtomicBool::new(false);

/// Process-visible runtime generation (advanced on successful reload publish).
pub fn active_runtime_generation() -> u64 {
    RELOAD_GENERATION.load(Ordering::SeqCst)
}

/// True while a structural reload holds the process-wide reload mutex (PREPARE/COMMIT).
pub fn reload_in_progress() -> bool {
    RELOAD_IN_PROGRESS.load(Ordering::Acquire)
}

/// Publish the live generation observed by in-flight FPC fill / reload consumers.
pub fn publish_runtime_generation(generation: u64) {
    RELOAD_GENERATION.store(generation, Ordering::SeqCst);
}

/// Publish whether Cap067 must materialize WAF wire work for the live generation.
pub fn publish_waf_wire_inspection_active(active: bool) {
    WAF_WIRE_INSPECTION_ACTIVE.store(active, Ordering::Release);
}

/// Process-visible ARCH-002 gate (Acquire). Prefer over `read_state` when only the flag is needed.
pub fn waf_wire_inspection_active_published() -> bool {
    WAF_WIRE_INSPECTION_ACTIVE.load(Ordering::Acquire)
}

/// Publish generation + Cap067 WAF wire-inspection flag from a newly live [`ServerState`].
pub fn publish_runtime_observe_authority(state: &ServerState) {
    publish_runtime_generation(state.generation);
    // NG-21: the cell every wire path resolves its header deadline and cap from
    // follows the generation that just committed, so a rejected reload keeps the
    // live geometry instead of leaking the candidate's.
    exyonq_module_api::runtime_tuning::publish(
        state.config.tuning.keepalive_timeout_ms,
        state.config.tuning.max_header_bytes,
    );
    publish_waf_wire_inspection_active(state.waf_wire_inspection_active);
    #[cfg(target_os = "linux")]
    crate::server::sdp_start::publish_projection(state);
}

/// Force the next reload to fail after prepare, before TLS/generation/shared publish.
pub fn set_reload_fail_after_prepare_for_tests(fail: bool) {
    FAIL_AFTER_PREPARE_FOR_TESTS.store(fail, Ordering::SeqCst);
}

/// Arm a hold inside the reload critical section (after `reload_in_progress=true`).
/// Call [`release_reload_hold_for_tests`] from another task to continue.
pub fn arm_reload_hold_for_tests() {
    RELOAD_TEST_HOLD_ARMED.store(true, Ordering::SeqCst);
}

/// Release a hold armed via [`arm_reload_hold_for_tests`].
pub fn release_reload_hold_for_tests() {
    RELOAD_TEST_HOLD_ARMED.store(false, Ordering::SeqCst);
}

pub fn wrap_state(state: Arc<ServerState>) -> SharedServerState {
    publish_runtime_observe_authority(&state);
    crate::waf::commit_waf_reload(state.generation);
    Arc::new(RwLock::new(state))
}

pub fn read_state(shared: &SharedServerState) -> Arc<ServerState> {
    Arc::clone(&*shared.read().expect("server state lock poisoned"))
}

/// Result of a live reload attempt.
#[derive(Clone)]
pub struct ReloadResult {
    pub state: Arc<ServerState>,
    /// True when candidate fingerprint matched live state — no generation bump / swap.
    pub identical_no_op: bool,
}

impl std::fmt::Debug for ReloadResult {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReloadResult")
            .field("generation", &self.state.generation)
            .field("identical_no_op", &self.identical_no_op)
            .finish()
    }
}

struct ReloadInProgressGuard;

impl Drop for ReloadInProgressGuard {
    fn drop(&mut self) {
        RELOAD_IN_PROGRESS.store(false, Ordering::Release);
    }
}

/// Apply config from disk and swap the live snapshot (control socket / KernelControlPort).
pub async fn reload_from_path(
    path: &Path,
    shared: &SharedServerState,
    proxy_client: &ProxyClient,
    tls_acceptor: &SharedTlsAcceptor,
    tls_session_cache: &TlsSessionCache,
) -> anyhow::Result<ReloadResult> {
    let _mutex = RELOAD_MUTEX.lock().await;
    RELOAD_IN_PROGRESS.store(true, Ordering::Release);
    let _in_progress = ReloadInProgressGuard;

    while RELOAD_TEST_HOLD_ARMED.load(Ordering::SeqCst) {
        tokio::task::yield_now().await;
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }

    let current = read_state(shared);
    let mut config = load_config_for_reload(path)?;
    config = discovery_overlay::apply_env_discovery_overlay(config);

    reject_listen_bind_changes(&current.config, &config)?;
    reject_restart_only_changes(&current.config, &config)?;

    // #132: QUIC TLS policies are hot-swappable: prepare the candidate
    // settings and the current ones (for rollback) before publishing.
    let old_http3 = crate::server::http3_settings_for_reload(&current.config)?;
    let new_http3 = crate::server::http3_settings_for_reload(&config)?;
    for settings in &new_http3 {
        exyonq_mod_http3::validate_tls_policy(settings)
            .map_err(|err| anyhow::anyhow!("http3 reload validate: {err}"))?;
    }

    // Fingerprint compare uses compiled plan content (generation-independent).
    let candidate_plan = compile_runtime_plan(current.generation, config.clone())?;
    if candidate_plan.fingerprint.as_str() == current.fingerprint() {
        // File-backed TLS material (cert/key/OCSP staple) is outside the
        // fingerprint: same-path replacement must still take effect on reload.
        let prepared_tls = prepare_tls_acceptor_set_with_acme(
            &config,
            tls_session_cache,
            &tls_acceptor.acme_alpn_store(),
        )?;
        tls_acceptor.install_set(prepared_tls);
        for settings in &new_http3 {
            exyonq_mod_http3::reload_tls(settings)
                .map_err(|err| anyhow::anyhow!("http3 reload: {err}"))?;
        }
        return Ok(ReloadResult {
            state: current,
            identical_no_op: true,
        });
    }

    // Offline TLS prepare — does not mutate the live acceptor.
    let prepared_tls = prepare_tls_acceptor_set_with_acme(
        &config,
        tls_session_cache,
        &tls_acceptor.acme_alpn_store(),
    )?;

    let next_generation = current.generation.saturating_add(1);

    // Cap013 / Cap015: stage WAF before ServerState construction so the new generation
    // freezes the candidate binding (not the previous generation's engine/enforce/abuse).
    if let Err(err) = crate::waf::prepare_waf_reload(&config) {
        crate::waf::discard_waf_reload();
        return Err(anyhow::anyhow!("waf reload prepare failed: {err}"));
    }

    let state = match ServerState::new_with_generation_unpublished(
        next_generation,
        config,
        proxy_client.clone(),
    )
    .await
    {
        Ok(state) => state,
        Err(err) => {
            crate::waf::discard_waf_reload();
            return Err(err);
        }
    };

    if FAIL_AFTER_PREPARE_FOR_TESTS.swap(false, Ordering::SeqCst) {
        crate::waf::discard_waf_reload();
        return Err(anyhow::anyhow!(
            "EXY-RELOAD-0004: prepare failed before publish"
        ));
    }

    // Cap061: commit observability against candidate config BEFORE runtime publish.
    // On failure KEEP_OLD sinks and do not publish the new generation.
    if let Err(err) = crate::observability::apply_logging_reload(&state.config.logging) {
        crate::waf::discard_waf_reload();
        crate::observability::emit_audit(crate::observability::AuditEvent {
            action: "reload.observability",
            result: "failure",
            detail: Some(&err),
            request_id: None,
        });
        return Err(anyhow::anyhow!(
            "EXY-RELOAD-OBSERVABILITY: observability prepare/commit failed (KEEP_OLD): {err}"
        ));
    }

    // #132: publish the new QUIC TLS policy for new connections before the
    // generation commit. A failure leaves the previous policy live.
    let mut applied = Vec::new();
    for settings in &new_http3 {
        if let Err(err) = exyonq_mod_http3::reload_tls(settings) {
            for rollback in applied.iter().rev() {
                let _ = exyonq_mod_http3::reload_tls(rollback);
            }
            crate::waf::discard_waf_reload();
            return Err(anyhow::anyhow!("http3 reload: {err}"));
        }
        applied.push(settings.clone());
    }

    // COMMIT — Cap048: bind module slots here (not during prepare). On bind failure,
    // restore the previous generation's slots and discard staged WAF.
    if let Err(err) = state.publish_compiled_module_slots() {
        for rollback in &old_http3 {
            let _ = exyonq_mod_http3::reload_tls(rollback);
        }
        let _ = current.publish_compiled_module_slots();
        crate::waf::discard_waf_reload();
        // LA-CAP061-002: never swallow observability rollback — KEEP_OLD must be honest.
        if let Err(o11y_err) = crate::observability::apply_logging_reload(&current.config.logging) {
            crate::observability::emit_audit(crate::observability::AuditEvent {
                action: "reload.observability_rollback",
                result: "failure",
                detail: Some(&o11y_err),
                request_id: None,
            });
            return Err(anyhow::anyhow!(
                "EXY-RELOAD-OBSERVABILITY-ROLLBACK: publish failed ({err}); \
                 observability restore also failed ({o11y_err})"
            ));
        }
        return Err(err);
    }
    tls_acceptor.install_set(prepared_tls);
    // Cap067 LA-CAP067-R3-001: advertise WAF-on before shared becomes WAF-capable so Cap067
    // keepalive cannot early-exit skip while live ServerState already requires inspect.
    if state.waf_wire_inspection_active && !current.waf_wire_inspection_active {
        publish_waf_wire_inspection_active(true);
    }
    // Shared snapshot before generation counters so status/request path agree first.
    *shared.write().expect("server state lock poisoned") = Arc::clone(&state);
    publish_runtime_observe_authority(&state);
    crate::waf::commit_waf_reload(state.generation);
    exyonq_cache::global_response_cache()
        .invalidate_runtime_generation(state.generation.saturating_sub(1));

    Ok(ReloadResult {
        state,
        identical_no_op: false,
    })
}

/// Standalone prepare+publish without a shared Arc swap (used by tests / callers that
/// only need the new state). Still serializes via the process-wide reload mutex.
pub async fn reload_from_path_standalone(
    path: &Path,
    proxy_client: &ProxyClient,
    tls_acceptor: &SharedTlsAcceptor,
    tls_session_cache: &TlsSessionCache,
) -> anyhow::Result<Arc<ServerState>> {
    // Build a throwaway shared wrapper from a minimal placeholder — callers that need
    // fingerprint / listen checks against live state must use `reload_from_path`.
    // Preserve prior standalone semantics for ACME-adjacent tooling: prepare+publish TLS
    // and generation when building a new state without an existing SharedServerState.
    let _mutex = RELOAD_MUTEX.lock().await;
    RELOAD_IN_PROGRESS.store(true, Ordering::Release);
    let _in_progress = ReloadInProgressGuard;

    let mut config = load_config_for_reload(path)?;
    config = discovery_overlay::apply_env_discovery_overlay(config);
    let prepared_tls = prepare_tls_acceptor_set_with_acme(
        &config,
        tls_session_cache,
        &tls_acceptor.acme_alpn_store(),
    )?;
    let next_generation = active_runtime_generation().saturating_add(1);

    if let Err(err) = crate::waf::prepare_waf_reload(&config) {
        crate::waf::discard_waf_reload();
        return Err(anyhow::anyhow!("waf reload prepare failed: {err}"));
    }

    let state = match ServerState::new_with_generation_unpublished(
        next_generation,
        config,
        proxy_client.clone(),
    )
    .await
    {
        Ok(state) => state,
        Err(err) => {
            crate::waf::discard_waf_reload();
            return Err(err);
        }
    };

    if FAIL_AFTER_PREPARE_FOR_TESTS.swap(false, Ordering::SeqCst) {
        crate::waf::discard_waf_reload();
        return Err(anyhow::anyhow!(
            "EXY-RELOAD-0004: prepare failed before publish"
        ));
    }

    if let Err(err) = state.publish_compiled_module_slots() {
        crate::waf::discard_waf_reload();
        return Err(err);
    }
    tls_acceptor.install_set(prepared_tls);
    publish_runtime_observe_authority(&state);
    crate::waf::commit_waf_reload(state.generation);
    exyonq_cache::global_response_cache()
        .invalidate_runtime_generation(state.generation.saturating_sub(1));
    Ok(state)
}

fn reject_restart_only_changes(current: &AppConfig, candidate: &AppConfig) -> anyhow::Result<()> {
    if current.control_api != candidate.control_api {
        return Err(anyhow::anyhow!(
            "EXY-RELOAD-0005: control_api change requires a process restart"
        ));
    }
    Ok(())
}

fn reject_listen_bind_changes(current: &AppConfig, candidate: &AppConfig) -> anyhow::Result<()> {
    if current.http3.provider != candidate.http3.provider {
        return Err(anyhow::anyhow!(
            "EXY-RELOAD-0005: http3 provider change requires a process restart"
        ));
    }
    if current.http3.listen != candidate.http3.listen {
        return Err(anyhow::anyhow!(
            "EXY-RELOAD-0005: http3.listen bind change requires restart ({} → {})",
            current.http3.listen.as_deref().unwrap_or("<none>"),
            candidate.http3.listen.as_deref().unwrap_or("<none>")
        ));
    }
    if current.servers.len() != candidate.servers.len() {
        return Err(anyhow::anyhow!(
            "EXY-RELOAD-0005: listen/http3 bind change requires restart (server count changed)"
        ));
    }
    for (idx, (cur, cand)) in current
        .servers
        .iter()
        .zip(candidate.servers.iter())
        .enumerate()
    {
        if cur.listen != cand.listen {
            return Err(anyhow::anyhow!(
                "EXY-RELOAD-0005: listen bind change requires restart (server[{idx}] listen {} → {})",
                cur.listen,
                cand.listen
            ));
        }
        if cur.http3_listen != cand.http3_listen {
            return Err(anyhow::anyhow!(
                "EXY-RELOAD-0005: http3_listen bind change requires restart (server[{idx}])"
            ));
        }
        // EXQ-029: proxy_protocol is consumed by the listener before any HTTP
        // parse; changing it without rebinding would leave the old admission
        // mode live.
        if cur.proxy_protocol != cand.proxy_protocol {
            return Err(anyhow::anyhow!(
                "EXY-RELOAD-0005: proxy_protocol change requires restart (server[{idx}])"
            ));
        }
    }
    // NG-20: L4 listeners own long-lived sockets and a compiled endpoint
    // selector. Changing their bind/upstream set without rebinding would keep
    // the old dataplane alive, so require a restart instead of a silent
    // generation NO_OP.
    if current.streams != candidate.streams {
        return Err(anyhow::anyhow!(
            "EXY-RELOAD-0005: stream listener change requires restart"
        ));
    }
    for stream in &current.streams {
        let cur = current.upstreams.get(&stream.upstream);
        let cand = candidate.upstreams.get(&stream.upstream);
        if cur != cand {
            return Err(anyhow::anyhow!(
                "EXY-RELOAD-0005: upstream `{}` is used by stream `{}`; changing it requires restart",
                stream.upstream,
                stream.name
            ));
        }
    }
    Ok(())
}

/// #132: effective QUIC TLS policy for one `[server.tls]` block.
pub fn http3_tls_policy(
    tls: &exyonq_config_ir::TlsConfig,
) -> (exyonq_mod_http3::Http3TlsPolicy, Vec<String>) {
    use exyonq_mod_http3::Http3TlsPolicy;
    let policy = match exyonq_config_ir::tls_effective_pqc(tls) {
        "off" => Http3TlsPolicy::Off,
        "prefer" => Http3TlsPolicy::Prefer,
        "require" => Http3TlsPolicy::Require,
        // No `tls.pqc`/`tls.groups`: keep the provider's previous defaults.
        _ => Http3TlsPolicy::Default,
    };
    let groups = if tls.groups.is_some() {
        exyonq_config_ir::tls_effective_groups(tls)
            .into_iter()
            .map(str::to_string)
            .collect()
    } else {
        Vec::new()
    };
    (policy, groups)
}

/// Prepare a TLS acceptor offline (or `None` to clear on commit).
/// NG-15: every `[[server]]` sharing the primary `listen` contributes its
/// certificate to the SNI resolver; `servers[0]` remains the default.
pub fn prepare_tls_acceptor(
    config: &AppConfig,
    tls_session_cache: &TlsSessionCache,
) -> anyhow::Result<Option<TlsAcceptor>> {
    prepare_tls_acceptor_with_acme(config, tls_session_cache, &AcmeTlsAlpnStore::default())
}

/// F-09: prepare with the persistent TLS-ALPN-01 challenge store. A
/// `tls-alpn-01` listener starts from zero certificates: it accepts only the
/// `acme-tls/1` ALPN until the order publishes the first challenge.
pub fn prepare_tls_acceptor_with_acme(
    config: &AppConfig,
    tls_session_cache: &TlsSessionCache,
    acme_alpn: &AcmeTlsAlpnStore,
) -> anyhow::Result<Option<TlsAcceptor>> {
    Ok(
        prepare_tls_acceptor_set_with_acme(config, tls_session_cache, acme_alpn)?
            .map(|set| set.primary),
    )
}

/// #132: prepare the primary + hybrid acceptors for the primary listen.
pub fn prepare_tls_acceptor_set_with_acme(
    config: &AppConfig,
    tls_session_cache: &TlsSessionCache,
    acme_alpn: &AcmeTlsAlpnStore,
) -> anyhow::Result<Option<AcceptorSet>> {
    prepare_tls_acceptor_set_for_listen(
        config,
        config.primary_server().listen.as_str(),
        tls_session_cache,
        acme_alpn,
    )
}

/// Prepare the TLS acceptor for ONE `listen` group (all servers sharing that
/// address). Every distinct listener gets its own acceptor: a certificate
/// configured on a non-primary listener must not be served on the primary
/// listener, and vice versa.
pub fn prepare_tls_acceptor_set_for_listen(
    config: &AppConfig,
    listen: &str,
    tls_session_cache: &TlsSessionCache,
    acme_alpn: &AcmeTlsAlpnStore,
) -> anyhow::Result<Option<AcceptorSet>> {
    let group: Vec<&exyonq_config_ir::ServerConfig> = config
        .servers
        .iter()
        .filter(|server| server.listen == listen)
        .collect();
    if group.iter().all(|server| server.tls.is_none()) {
        return Ok(None);
    }
    let mut certs = Vec::new();
    let mut tls_alpn01 = false;
    for (idx, server) in config.servers.iter().enumerate() {
        if server.listen != listen {
            continue;
        }
        let Some(tls) = &server.tls else {
            return Err(anyhow::anyhow!(
                "tls prepare: server[{idx}] shares listen {listen} but has no [server.tls]"
            ));
        };
        if let Some(acme) = tls.acme.as_ref().filter(|acme| acme.enabled) {
            tls_alpn01 |= acme.challenge_type() == "tls-alpn-01";
        }
        // ACME bootstrap-from-zero: with acme.enabled the pair may not exist
        // yet. HTTP-01 keeps the listener cleartext so the CA can fetch the
        // token; TLS-ALPN-01 instead installs an acceptor with only the
        // challenge ALPN, because validation happens on this TLS port.
        // Without ACME a missing pair stays fail-closed (load error below).
        // Every ACME-enabled block is provisioned, so the exemption is per
        // block instead of primary-only.
        let acme_pending = tls.acme.as_ref().is_some_and(|acme| acme.enabled)
            && !(tls.cert.exists() && tls.key.exists());
        if !acme_pending {
            certs.push(SniCert {
                names: server.server_name_list(),
                cert_path: tls.cert.clone(),
                key_path: tls.key.clone(),
                ocsp_path: tls.ocsp_stapling.clone(),
            });
        }
    }
    if certs.is_empty() && !tls_alpn01 {
        return Ok(None);
    }
    let (strict_sni, crypto) = group
        .iter()
        .find_map(|server| server.tls.as_ref())
        .map(|tls| {
            (
                tls.strict_sni,
                crate::tls::TlsCryptoPolicy {
                    protocols: if tls.protocols.is_empty() {
                        match tls.min_version.as_deref() {
                            Some("TLSv1.3") | Some("TLS1.3") | Some("1.3") => {
                                vec!["TLSv1.3".to_string()]
                            }
                            _ => Vec::new(),
                        }
                    } else {
                        tls.protocols.clone()
                    },
                    ciphers: tls.ciphers.clone(),
                    curves: tls.curves.clone(),
                    client_auth: tls.client_ca.clone().map(|ca_path| {
                        crate::tls::ClientAuthPolicy {
                            ca_path,
                            crl_path: tls.crl.clone(),
                        }
                    }),
                    // #132: effective PQ policy and ordered group list. Empty
                    // groups = legacy backend defaults (previous behaviour).
                    pqc: tls
                        .pqc
                        .as_deref()
                        .map(|p| p.trim().to_ascii_lowercase())
                        .unwrap_or_default(),
                    groups: exyonq_config_ir::tls_effective_groups(tls)
                        .into_iter()
                        .map(str::to_string)
                        .collect(),
                    session_policy: String::new(),
                },
            )
        })
        .unwrap_or_default();
    let alpn: &[&[u8]] = if tls_alpn01 {
        &[b"acme-tls/1", b"h2", b"http/1.1"]
    } else {
        &[b"h2", b"http/1.1"]
    };
    let acceptor = if tls_alpn01 {
        SharedTlsAcceptor::prepare_multi_set_with_acme(
            &certs,
            strict_sni,
            &crypto,
            tls_session_cache,
            alpn,
            acme_alpn.clone(),
        )
    } else {
        SharedTlsAcceptor::prepare_multi_set(&certs, strict_sni, &crypto, tls_session_cache, alpn)
    }
    .map_err(|err| anyhow::anyhow!("tls reload prepare: {err}"))?;
    Ok(Some(acceptor))
}

/// Per-listener acceptors for the additional `listen` addresses (NG-25).
///
/// The primary listener keeps its own [`SharedTlsAcceptor`] so the rest of the
/// process (ACME publication) can hold it directly; every other TLS listener
/// registers its acceptor here and the reload path refreshes all of them.
static LISTEN_ACCEPTORS: std::sync::OnceLock<
    std::sync::Mutex<std::collections::BTreeMap<String, SharedTlsAcceptor>>,
> = std::sync::OnceLock::new();

fn listen_acceptors(
) -> &'static std::sync::Mutex<std::collections::BTreeMap<String, SharedTlsAcceptor>> {
    LISTEN_ACCEPTORS.get_or_init(|| std::sync::Mutex::new(std::collections::BTreeMap::new()))
}

/// Register (or replace) the acceptor a listener group uses. Called once per
/// non-primary TLS listener at startup, before the accept loop starts.
pub fn register_listen_acceptor(listen: String, acceptor: SharedTlsAcceptor) {
    let mut map = listen_acceptors()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    map.insert(listen, acceptor);
}

/// Re-prepare every registered listener acceptor from `config`.
///
/// The set of listeners cannot change on reload (a bind change is rejected with
/// `EXY-RELOAD-0005`), so this only refreshes certificate material and SNI
/// names for the addresses that already exist.
pub fn prepare_registered_listen_acceptors(
    config: &AppConfig,
    tls_session_cache: &TlsSessionCache,
) -> anyhow::Result<()> {
    let acceptors: Vec<(String, SharedTlsAcceptor)> = {
        let map = listen_acceptors()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        map.iter()
            .map(|(listen, acceptor)| (listen.clone(), acceptor.clone()))
            .collect()
    };
    for (listen, acceptor) in acceptors {
        let prepared = prepare_tls_acceptor_set_for_listen(
            config,
            &listen,
            tls_session_cache,
            &acceptor.acme_alpn_store(),
        )?;
        acceptor.install_set(prepared);
    }
    Ok(())
}

/// Immediate TLS publish (ACME / certificate publication). Not used by Cap013 config reload.
pub fn reload_tls_acceptor(
    config: &AppConfig,
    tls_acceptor: &SharedTlsAcceptor,
    tls_session_cache: &TlsSessionCache,
) -> anyhow::Result<()> {
    let prepared = prepare_tls_acceptor_set_with_acme(
        config,
        tls_session_cache,
        &tls_acceptor.acme_alpn_store(),
    )?;
    tls_acceptor.install_set(prepared);
    prepare_registered_listen_acceptors(config, tls_session_cache)?;
    Ok(())
}

// Config load lives in `exyonq-runtime-plan` (KD4.6: compiler boundary).
