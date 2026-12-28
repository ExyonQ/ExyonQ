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
use crate::audit::AuditLog;
use crate::backup::{self, BackupDocument, BackupRestoreView, BackupView};
use crate::error::CtrlError;
use crate::mutate::{self, MutationSummary};
use crate::revision::{self, RevisionState};
use crate::state::{test_hooks, StateStore};
use crate::tls;
use crate::tokens::{Identity, TokenStore};
use crate::types::{
    Capabilities, CertificateImportRequest, CertificateOperation, CertificateView,
    ConfigApplyRequest, ConfigRollbackRequest, Health, JobAccepted, JobState, JobView, Revision,
    RuntimeConfig, Stats, TokenCreate, TokenSecret, TokenView, Vhost, VhostCreate, VhostPatch,
    VhostUpstream,
};
use std::collections::BTreeMap;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use exyonq_config_ir::AppConfig;
use exyonq_module_api::kernel_control::KernelControlPort;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use tokio::sync::Mutex;
use tracing::{info, warn};

#[derive(Clone)]
pub struct ControlService {
    inner: Arc<ControlServiceInner>,
}

struct ControlServiceInner {
    port: Arc<dyn KernelControlPort>,
    store: StateStore,
    mutation_lock: Mutex<()>,
    jobs: Arc<std::sync::Mutex<BTreeMap<String, JobRecord>>>,
    job_counter: AtomicU64,
    tokens: TokenStore,
    audit: AuditLog,
    capabilities: Capabilities,
    cache_admin: Option<Arc<dyn exyonq_module_api::CacheAdminPort>>,
    webhooks: Arc<crate::webhooks::WebhookStore>,
    expiry_reported: std::sync::Mutex<std::collections::HashSet<String>>,
    /// Committed API state differs from the canonical base and the live
    /// generation has not been reloaded onto it yet (FIX-07 restart recovery).
    needs_reload: AtomicBool,
}

/// In-memory job record; `cancel` is process-local and not serialized.
#[derive(Clone)]
struct JobRecord {
    view: JobView,
    cancel: Arc<AtomicBool>,
}

const MAX_JOBS: usize = 64;
const JOB_FILE: &str = "control-api-jobs.json";

static BACKUP_SEQ: AtomicU64 = AtomicU64::new(0);

fn parse_cache_url(raw: &str) -> Result<(String, String, String, String), CtrlError> {
    if raw.len() > 2048 || raw.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(CtrlError::BadRequest(
            "cache purge URL is invalid".to_owned(),
        ));
    }
    let (scheme, rest) = raw.split_once("://").ok_or_else(|| {
        CtrlError::BadRequest("cache purge URL must be absolute http(s)".to_owned())
    })?;
    let scheme = scheme.to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return Err(CtrlError::BadRequest(
            "cache purge URL scheme must be http or https".to_owned(),
        ));
    }
    if rest.contains('#') {
        return Err(CtrlError::BadRequest(
            "cache purge URL must not contain a fragment".to_owned(),
        ));
    }
    let authority_end = rest.find(['/', '?']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    if authority.is_empty() || authority.contains('@') || authority.contains(':') {
        return Err(CtrlError::BadRequest(
            "cache purge URL requires a host without userinfo or port".to_owned(),
        ));
    }
    let host = authority.trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty()
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
    {
        return Err(CtrlError::BadRequest(
            "cache purge URL host is invalid".to_owned(),
        ));
    }
    let rest = &rest[authority_end..];
    let (path, query) = match rest.split_once('?') {
        Some((path, query)) => (path, query),
        None => (rest, ""),
    };
    if !path.starts_with('/') || path.len() > 2048 || query.len() > 2048 {
        return Err(CtrlError::BadRequest(
            "cache purge URL path/query is invalid".to_owned(),
        ));
    }
    Ok((scheme, host, path.to_owned(), query.to_owned()))
}

fn unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis().min(u128::from(u64::MAX)) as u64)
        .unwrap_or(0)
}

impl ControlService {
    /// Open and recover durable state for the control API.
    ///
    /// FIX-07: the canonical config is read-only then; mutations are staged in
    /// the effective state directory. A crash-interrupted transaction is rolled
    /// back here, before any listener serves requests.
    pub fn start(
        port: Arc<dyn KernelControlPort>,
        config_path: PathBuf,
        state_dir: Option<PathBuf>,
        capabilities: Capabilities,
        request_timeout_ms: Option<u64>,
    ) -> Result<Self, CtrlError> {
        Self::start_with_cache(
            port,
            config_path,
            state_dir,
            capabilities,
            request_timeout_ms,
            None,
        )
    }

    pub fn start_with_cache(
        port: Arc<dyn KernelControlPort>,
        config_path: PathBuf,
        state_dir: Option<PathBuf>,
        capabilities: Capabilities,
        request_timeout_ms: Option<u64>,
        cache_admin: Option<Arc<dyn exyonq_module_api::CacheAdminPort>>,
    ) -> Result<Self, CtrlError> {
        let store = StateStore::open(&config_path, state_dir.as_deref())?;
        let (recovery, needs_reload) = {
            let _lock = store.lock()?;
            let recovery = store.recover_and_sync()?;
            let needs_reload = recovery.needs_reload;
            (recovery, needs_reload)
        };
        if let Some(tx) = recovery.recovered_tx {
            warn!(
                tx,
                "control api rolled back an interrupted state transaction at startup"
            );
        }
        if recovery.rebased {
            warn!("control api rebuilt its managed state from the canonical base");
        }
        info!(
            state_dir = %store.state_dir().display(),
            committed_revision = store.load_state()?.revision,
            needs_reload,
            "control api durable state ready"
        );
        let tokens = TokenStore::open(store.state_dir())?;
        let audit = AuditLog::open(store.state_dir())?;
        let webhooks = Arc::new(crate::webhooks::WebhookStore::open(store.state_dir())?);
        let mut capabilities = capabilities;
        capabilities.limits.request_timeout_ms = request_timeout_ms.unwrap_or(10_000);
        let service = Self {
            inner: Arc::new(ControlServiceInner {
                port,
                store,
                mutation_lock: Mutex::new(()),
                jobs: Arc::new(std::sync::Mutex::new(BTreeMap::new())),
                job_counter: AtomicU64::new(0),
                tokens,
                audit,
                capabilities,
                cache_admin,
                webhooks,
                expiry_reported: std::sync::Mutex::new(std::collections::HashSet::new()),
                needs_reload: AtomicBool::new(needs_reload),
            }),
        };
        let initial_revision = service.inner.store.load_state()?.revision;
        let initial_effective = service.inner.store.load_effective()?;
        service
            .inner
            .store
            .save_snapshot(initial_revision, &initial_effective)?;
        service.recover_jobs()?;
        let webhook_store = Arc::clone(&service.inner.webhooks);
        let webhook_service = service.clone();
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                crate::webhooks::dispatch(webhook_store, webhook_service).await;
            });
            let cert_service = service.clone();
            handle.spawn(async move {
                cert_expiry_loop(cert_service).await;
            });
        }
        Ok(service)
    }

    /// Managed effective config path (the control API mutation target).
    pub fn config_path(&self) -> PathBuf {
        self.inner.store.effective_path()
    }

    pub fn state_dir(&self) -> &Path {
        self.inner.store.state_dir()
    }

    /// Restore committed API state into the live generation after a restart.
    /// Returns whether a reload was issued.
    pub async fn restore_active(&self) -> Result<bool, CtrlError> {
        if !self.inner.needs_reload.swap(false, Ordering::SeqCst) {
            return Ok(false);
        }
        let _lock = self.inner.store.lock()?;
        let state = self.inner.store.load_state()?;
        if let Some(journal) = state.journal {
            // Should have been recovered in `start`; refuse to reload over an
            // unresolved transaction.
            self.inner.needs_reload.store(true, Ordering::SeqCst);
            return Err(CtrlError::StateConflict(format!(
                "control api transaction {} is still journaled",
                journal.tx
            )));
        }
        let outcome = self
            .inner
            .port
            .request_reload(&self.inner.store.effective_path())
            .await;
        if !outcome.ok {
            self.inner.needs_reload.store(true, Ordering::SeqCst);
            return Err(CtrlError::ServiceUnavailable(format!(
                "committed control api state could not be restored into the running config: {}",
                outcome
                    .error
                    .unwrap_or_else(|| "reload rejected".to_owned())
            )));
        }
        info!(
            generation = outcome.snapshot.generation,
            "control api restored committed state after restart"
        );
        Ok(true)
    }

    pub fn current_revision(&self) -> Result<RevisionState, CtrlError> {
        let state = self.inner.store.load_state()?;
        Ok(RevisionState {
            revision: state.revision,
        })
    }

    pub fn health(&self) -> Result<Health, CtrlError> {
        let rev = self.current_revision()?;
        let outcome = self.inner.port.read_status(false);
        Ok(Health {
            status: if outcome.ok && !outcome.snapshot.draining {
                "ok".to_owned()
            } else {
                "not_ready".to_owned()
            },
            generation: outcome.snapshot.generation,
            revision: rev.revision,
            draining: outcome.snapshot.draining,
            reload_in_progress: outcome.snapshot.reload_in_progress,
        })
    }

    pub fn stats(&self) -> Result<Stats, CtrlError> {
        let rev = self.current_revision()?;
        let outcome = self.inner.port.read_status(true);
        Ok(Stats {
            generation: outcome.snapshot.generation,
            revision: rev.revision,
            uptime_s: outcome.snapshot.uptime_s,
            active_connections: outcome.snapshot.active_connections,
            draining: outcome.snapshot.draining,
            reload_in_progress: outcome.snapshot.reload_in_progress,
            fingerprint: Some(outcome.snapshot.fingerprint),
            version: outcome.snapshot.version,
        })
    }

    /// Committed disk state, not the live generation. `generation` reports the
    /// running generation so a caller can tell a committed-but-not-yet-reloaded
    /// state apart; through the HTTP API the mutation path commits only after
    /// the reload succeeds, so the two agree by construction.
    pub fn runtime_config(&self) -> Result<RuntimeConfig, CtrlError> {
        let rev = self.current_revision()?;
        let outcome = self.inner.port.read_status(true);
        let config = exyonq_config_merge::load_with_includes(&self.inner.store.effective_path())
            .map_err(|err| CtrlError::State(format!("managed config is unreadable: {err}")))?;
        Ok(RuntimeConfig {
            revision: rev.revision,
            generation: outcome.snapshot.generation,
            fingerprint: Some(outcome.snapshot.fingerprint),
            vhosts: vhosts_from_config(&config, rev.revision, outcome.snapshot.generation),
            capabilities: self.inner.capabilities.clone(),
        })
    }

    pub async fn create_vhost(
        &self,
        input: VhostCreate,
        if_match: Option<&str>,
    ) -> Result<Vhost, CtrlError> {
        let service = self.clone();
        let if_match = if_match.map(ToOwned::to_owned);
        tokio::spawn(async move { service.create_vhost_inner(input, if_match.as_deref()).await })
            .await
            .map_err(|err| CtrlError::ServiceUnavailable(err.to_string()))?
    }

    async fn create_vhost_inner(
        &self,
        input: VhostCreate,
        if_match: Option<&str>,
    ) -> Result<Vhost, CtrlError> {
        let applied = self
            .run_transaction(if_match, false, None, false, 0, |current| {
                mutate::prepare_create(current, &input)
            })
            .await?;
        Ok(vhost_from_summary(
            applied.summary.ok_or_else(|| {
                CtrlError::State("vhost transaction returned no mutation summary".to_owned())
            })?,
            applied.revision,
            applied.generation,
        ))
    }

    pub async fn delete_vhost(
        &self,
        domain: &str,
        if_match: Option<&str>,
    ) -> Result<Revision, CtrlError> {
        let service = self.clone();
        let domain = domain.to_owned();
        let if_match = if_match.map(ToOwned::to_owned);
        tokio::spawn(async move {
            service
                .delete_vhost_inner(&domain, if_match.as_deref())
                .await
        })
        .await
        .map_err(|err| CtrlError::ServiceUnavailable(err.to_string()))?
    }

    async fn delete_vhost_inner(
        &self,
        domain: &str,
        if_match: Option<&str>,
    ) -> Result<Revision, CtrlError> {
        let applied = self
            .run_transaction(if_match, true, None, false, 0, |current| {
                mutate::prepare_delete(current, domain)
            })
            .await?;
        Ok(Revision {
            revision: applied.revision,
            generation: applied.generation,
        })
    }

    fn recover_jobs(&self) -> Result<(), CtrlError> {
        let Some(bytes) = self.inner.store.read_private_json(JOB_FILE)? else {
            return Ok(());
        };
        let views: Vec<JobView> = serde_json::from_slice(&bytes)
            .map_err(|err| CtrlError::State(format!("job registry is corrupt: {err}")))?;
        let state = self.inner.store.load_state()?;
        let effective_fp = self.inner.store.effective_fingerprint()?;
        let generation = self.inner.port.read_status(false).snapshot.generation;
        let mut map = self.inner.jobs.lock().expect("jobs lock");
        for mut view in views {
            if matches!(view.state, JobState::Pending | JobState::Running) {
                let committed = match (view.base_revision, view.candidate_fingerprint.as_deref()) {
                    (Some(base), Some(candidate)) => {
                        state.revision == base.saturating_add(1) && effective_fp == candidate
                    }
                    _ => false,
                };
                if committed {
                    // The state commit landed before the crash; the job
                    // registry write did not. The correct terminal state is
                    // success, not "reverted", and the effect is already live.
                    view.state = JobState::Succeeded;
                    view.revision = Some(state.revision);
                    view.generation = Some(generation);
                    view.error = None;
                } else {
                    view.state = JobState::Failed;
                    view.error = Some(match view.base_revision {
                        Some(base) if state.revision == base => {
                            "interrupted by process restart; candidate was not committed".to_owned()
                        }
                        _ => "interrupted by process restart; outcome not determined; inspect the effective config and journal".to_owned(),
                    });
                }
                view.finished_unix_ms = Some(unix_ms());
            }
            map.insert(
                view.job_id.clone(),
                JobRecord {
                    view,
                    cancel: Arc::new(AtomicBool::new(false)),
                },
            );
        }
        self.persist_jobs(&map)?;
        Ok(())
    }

    fn persist_jobs(&self, map: &BTreeMap<String, JobRecord>) -> Result<(), CtrlError> {
        let views: Vec<JobView> = map.values().map(|record| record.view.clone()).collect();
        let bytes = serde_json::to_vec_pretty(&views)?;
        self.inner.store.write_private_json(JOB_FILE, &bytes)
    }

    fn new_job_id(&self) -> String {
        let counter = self.inner.job_counter.fetch_add(1, Ordering::Relaxed);
        format!("job_{}_{counter}", unix_ms())
    }

    fn prune_jobs(&self, map: &mut BTreeMap<String, JobRecord>) -> Result<(), CtrlError> {
        while map.len() >= MAX_JOBS {
            let oldest = map
                .iter()
                .filter(|(_, record)| {
                    matches!(
                        record.view.state,
                        JobState::Succeeded | JobState::Failed | JobState::Cancelled
                    )
                })
                .min_by_key(|(_, record)| record.view.created_unix_ms)
                .map(|(id, _)| id.clone());
            match oldest {
                Some(id) => {
                    map.remove(&id);
                }
                None => {
                    return Err(CtrlError::Conflict(
                        "too many active control api jobs".to_owned(),
                    ))
                }
            }
        }
        Ok(())
    }

    fn active_config_job(&self, map: &BTreeMap<String, JobRecord>) -> bool {
        map.values().any(|record| {
            matches!(record.view.state, JobState::Pending | JobState::Running)
                && record.view.kind.starts_with("config.")
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn enqueue_config_job(
        &self,
        identity: &Identity,
        kind: &str,
        config: String,
        if_match: &str,
        health_gate: bool,
        health_timeout_ms: u64,
        base_revision: u64,
        candidate_fingerprint: String,
    ) -> Result<JobAccepted, CtrlError> {
        let mut map = self.inner.jobs.lock().expect("jobs lock");
        if self.active_config_job(&map) {
            return Err(CtrlError::Conflict(
                "another configuration job is active; retry after it finishes".to_owned(),
            ));
        }
        self.prune_jobs(&mut map)?;
        let job_id = self.new_job_id();
        let view = JobView {
            job_id: job_id.clone(),
            kind: kind.to_owned(),
            state: JobState::Pending,
            created_unix_ms: unix_ms(),
            started_unix_ms: None,
            finished_unix_ms: None,
            revision: None,
            generation: None,
            error: None,
            cancel_requested: false,
            actor_id: identity.id.clone(),
            resource: "config".to_owned(),
            base_revision: Some(base_revision),
            candidate_fingerprint: Some(candidate_fingerprint),
        };
        map.insert(
            job_id.clone(),
            JobRecord {
                view,
                cancel: Arc::new(AtomicBool::new(false)),
            },
        );
        self.persist_jobs(&map)?;
        drop(map);
        let service = self.clone();
        let id = job_id.clone();
        let if_match = if_match.to_owned();
        let kind = kind.to_owned();
        tokio::spawn(async move {
            service
                .run_config_job(id, kind, config, if_match, health_gate, health_timeout_ms)
                .await;
        });
        Ok(JobAccepted {
            job_id: job_id.clone(),
            state: JobState::Pending,
            status_url: format!("/api/v2/jobs/{job_id}"),
            cancel_url: format!("/api/v2/jobs/{job_id}/cancel"),
        })
    }

    pub fn start_apply_job(
        &self,
        identity: &Identity,
        request: ConfigApplyRequest,
        if_match: Option<&str>,
    ) -> Result<JobAccepted, CtrlError> {
        mutate::prepare_config(&request.config)?;
        let current = self.current_revision()?;
        revision::check_if_match(if_match, current, true)?;
        let candidate_fingerprint = crate::state::fingerprint(request.config.as_bytes());
        self.enqueue_config_job(
            identity,
            "config.apply",
            request.config,
            if_match.unwrap_or_default(),
            request.health_gate,
            request.health_gate_timeout_ms.unwrap_or(5_000),
            current.revision,
            candidate_fingerprint,
        )
    }

    pub fn start_rollback_job(
        &self,
        identity: &Identity,
        request: ConfigRollbackRequest,
        if_match: Option<&str>,
    ) -> Result<JobAccepted, CtrlError> {
        let current = self.current_revision()?;
        revision::check_if_match(if_match, current, true)?;
        let target = request
            .revision
            .unwrap_or_else(|| current.revision.saturating_sub(1));
        if target >= current.revision {
            return Err(CtrlError::BadRequest(format!(
                "rollback target revision {target} must be lower than current revision {}",
                current.revision
            )));
        }
        let config = self.inner.store.load_snapshot(target)?;
        mutate::prepare_config(&config)?;
        let candidate_fingerprint = crate::state::fingerprint(config.as_bytes());
        self.enqueue_config_job(
            identity,
            "config.rollback",
            config,
            if_match.unwrap_or_default(),
            request.health_gate,
            request.health_gate_timeout_ms.unwrap_or(5_000),
            current.revision,
            candidate_fingerprint,
        )
    }

    pub fn job_view(&self, id: &str) -> Result<JobView, CtrlError> {
        let map = self.inner.jobs.lock().expect("jobs lock");
        map.get(id)
            .map(|record| record.view.clone())
            .ok_or(CtrlError::JobNotFound)
    }

    pub fn cancel_job(&self, id: &str) -> Result<JobView, CtrlError> {
        let mut map = self.inner.jobs.lock().expect("jobs lock");
        let record = map.get_mut(id).ok_or(CtrlError::JobNotFound)?;
        match record.view.state {
            JobState::Pending => {
                record.view.state = JobState::Cancelled;
                record.view.finished_unix_ms = Some(unix_ms());
                record.view.error = Some("cancelled before execution".to_owned());
                record.cancel.store(true, Ordering::SeqCst);
            }
            JobState::Running => {
                record.view.cancel_requested = true;
                record.cancel.store(true, Ordering::SeqCst);
            }
            JobState::Succeeded | JobState::Failed | JobState::Cancelled => {
                return Err(CtrlError::Conflict(
                    "job already reached a terminal state".to_owned(),
                ))
            }
        }
        let view = record.view.clone();
        self.persist_jobs(&map)?;
        Ok(view)
    }

    async fn run_config_job(
        &self,
        id: String,
        kind: String,
        config: String,
        if_match: String,
        health_gate: bool,
        health_timeout_ms: u64,
    ) {
        let cancel = {
            let map = self.inner.jobs.lock().expect("jobs lock");
            map.get(&id).map(|record| Arc::clone(&record.cancel))
        };
        let Some(cancel) = cancel else { return };
        {
            let mut map = self.inner.jobs.lock().expect("jobs lock");
            if let Some(record) = map.get_mut(&id) {
                if record.view.state == JobState::Cancelled {
                    return;
                }
                record.view.state = JobState::Running;
                record.view.started_unix_ms = Some(unix_ms());
            }
            let _ = self.persist_jobs(&map);
        }
        let result = self
            .run_transaction(
                Some(&if_match),
                true,
                Some(Arc::clone(&cancel)),
                health_gate,
                health_timeout_ms,
                |_| mutate::prepare_config(&config),
            )
            .await;
        let (state, revision, generation, error) = match result {
            Ok(applied) => (
                JobState::Succeeded,
                Some(applied.revision),
                Some(applied.generation),
                None,
            ),
            Err(CtrlError::Cancelled) => (
                JobState::Cancelled,
                None,
                None,
                Some("cancelled".to_owned()),
            ),
            Err(err) => (JobState::Failed, None, None, Some(err.to_string())),
        };
        {
            let mut map = self.inner.jobs.lock().expect("jobs lock");
            if let Some(record) = map.get_mut(&id) {
                record.view.state = state;
                record.view.finished_unix_ms = Some(unix_ms());
                record.view.revision = revision;
                record.view.generation = generation;
                record.view.error = error;
            }
            let _ = self.persist_jobs(&map);
        }
        let actor = {
            let map = self.inner.jobs.lock().expect("jobs lock");
            map.get(&id).map(|record| record.view.actor_id.clone())
        };
        if let Some(actor_id) = actor {
            let identity = Identity {
                id: actor_id,
                name: "job".to_owned(),
                role: crate::tokens::Role::Admin,
                scopes: vec!["admin".to_owned()],
                resources: vec!["*".to_owned()],
                legacy: false,
            };
            let result = match state {
                JobState::Succeeded => "success",
                JobState::Cancelled => "cancelled",
                _ => "failure",
            };
            let _ = self.audit_append(
                &identity,
                &kind,
                "config",
                result,
                Some(serde_json::json!({
                    "job_id": id,
                    "revision": revision,
                    "generation": generation
                })),
            );
            let _ = self.audit_append(
                &identity,
                "job.finished",
                &format!("job:{id}"),
                result,
                Some(serde_json::json!({
                    "kind": kind,
                    "revision": revision,
                    "generation": generation
                })),
            );
            if health_gate && state != JobState::Cancelled {
                let _ = self.audit_append(
                    &identity,
                    "health.changed",
                    "health",
                    result,
                    Some(serde_json::json!({
                        "job_id": id,
                        "health_gate": true,
                        "revision": revision
                    })),
                );
            }
        }
    }

    fn effective_config(&self) -> Result<AppConfig, CtrlError> {
        exyonq_config_merge::load_with_includes(&self.inner.store.effective_path())
            .map_err(|err| CtrlError::State(format!("managed config is unreadable: {err}")))
    }

    /// ADM-04 inventory: configured certificates with public metadata only.
    pub fn certificates(&self, identity: &Identity) -> Result<Vec<CertificateView>, CtrlError> {
        let config = self.effective_config()?;
        let mut merged: std::collections::BTreeMap<String, CertificateView> =
            std::collections::BTreeMap::new();
        for (index, server) in config.servers.iter().enumerate() {
            let Some(tls) = server.tls.as_ref() else {
                continue;
            };
            let source = if tls.acme.as_ref().is_some_and(|acme| acme.enabled) {
                "acme"
            } else {
                "configured"
            };
            let mut view = tls::describe_path(&tls.cert, source, vec![index]);
            if view.source == "configured" && tls.cert.starts_with(self.inner.store.state_dir()) {
                view.source = "imported".to_owned();
            }
            match merged.get_mut(&view.id) {
                Some(existing) => {
                    if !existing.server_indices.contains(&index) {
                        existing.server_indices.push(index);
                    }
                    for domain in view.domains {
                        if !existing.domains.contains(&domain) {
                            existing.domains.push(domain);
                        }
                    }
                }
                None => {
                    merged.insert(view.id.clone(), view);
                }
            }
        }
        Ok(merged
            .into_values()
            .filter_map(|view| tls::filter_view(view, identity))
            .collect())
    }

    /// Emit `cert.expiring` for active certificates within 30 days. State is
    /// in-memory per process so restarts may re-emit; no fabricated record is
    /// written unless the real inventory contains such a certificate.
    pub fn scan_cert_expiring(&self, identity: &Identity) {
        let Ok(certs) = self.certificates(identity) else {
            return;
        };
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        for cert in certs {
            if cert.not_after_unix > now && cert.not_after_unix <= now + 30 * 86_400 {
                let mut reported = self.inner.expiry_reported.lock().expect("expiry set");
                if reported.insert(cert.id.clone()) {
                    let _ = self.audit_append(
                        identity,
                        "cert.expiring",
                        &format!("cert:{}", cert.id),
                        "success",
                        Some(serde_json::json!({
                            "not_after_unix": cert.not_after_unix,
                            "domains": cert.domains
                        })),
                    );
                }
            }
        }
    }

    /// Validate and persist imported public certificate material. Activation,
    /// when requested, goes through the ADM-05 journal/lock/health transaction.
    pub async fn import_certificate(
        &self,
        request: CertificateImportRequest,
        if_match: Option<&str>,
    ) -> Result<CertificateOperation, CtrlError> {
        let validated = tls::validate_import(&request)?;
        let fingerprint = validated.view.fingerprint_sha256.clone();
        if fingerprint.is_empty() {
            return Err(CtrlError::BadRequest(
                "imported certificate has no fingerprint".to_owned(),
            ));
        }
        let cert_name = format!("{fingerprint}.pem");
        let key_name = format!("{fingerprint}.key");
        let cert_path = self
            .inner
            .store
            .write_certificate_material(&cert_name, validated.material_pem.as_bytes())?;
        let key_path = self
            .inner
            .store
            .write_certificate_material(&key_name, validated.key_pem.as_bytes())?;
        if let Some(server_index) = request.activate_server {
            let config = self.effective_config()?;
            let server = config
                .servers
                .get(server_index)
                .ok_or(CtrlError::NotFound)?;
            let tls_cfg = server.tls.as_ref().ok_or_else(|| {
                CtrlError::BadRequest("selected server has no [tls] block".to_owned())
            })?;
            if tls_cfg.acme.as_ref().is_some_and(|acme| acme.enabled) {
                return Err(CtrlError::BadRequest(
                    "cannot import over an ACME-managed certificate block".to_owned(),
                ));
            }
            let names = server.server_name_list();
            for name in &names {
                if !validated.view.domains.iter().any(|candidate| {
                    candidate.eq_ignore_ascii_case(name)
                        || candidate
                            .strip_prefix("*.")
                            .is_some_and(|suffix| name.ends_with(suffix))
                }) {
                    return Err(CtrlError::BadRequest(format!(
                        "certificate does not cover server name {name}"
                    )));
                }
            }
            let applied = self
                .run_transaction(
                    if_match,
                    true,
                    None,
                    request.health_gate,
                    request.health_gate_timeout_ms.unwrap_or(5_000),
                    |current| {
                        mutate::prepare_certificate_activation(
                            current,
                            server_index,
                            &cert_path,
                            &key_path,
                        )
                    },
                )
                .await?;
            return Ok(CertificateOperation {
                action: "import.activate".to_owned(),
                id: fingerprint,
                revision: Some(applied.revision),
                generation: Some(applied.generation),
                detail: format!(
                    "certificate validated, stored 0600 and activated on server {server_index}"
                ),
            });
        }
        Ok(CertificateOperation {
            action: "import".to_owned(),
            id: fingerprint,
            revision: None,
            generation: None,
            detail: "certificate validated and stored 0600; not activated".to_owned(),
        })
    }

    pub fn certificate_server(&self, cert_id: &str) -> Result<usize, CtrlError> {
        let config = self.effective_config()?;
        for (index, server) in config.servers.iter().enumerate() {
            let Some(tls) = server.tls.as_ref() else {
                continue;
            };
            let view = tls::describe_path(&tls.cert, "configured", vec![index]);
            if view.id == cert_id || view.fingerprint_sha256 == cert_id {
                return Ok(index);
            }
        }
        Err(CtrlError::NotFound)
    }

    fn enqueue_cert_job(
        &self,
        identity: &Identity,
        kind: &str,
        server: usize,
        force: bool,
        resource: &str,
    ) -> Result<JobAccepted, CtrlError> {
        let mut map = self.inner.jobs.lock().expect("jobs lock");
        if self.active_config_job(&map) {
            return Err(CtrlError::Conflict(
                "a configuration job is active; retry after it finishes".to_owned(),
            ));
        }
        self.prune_jobs(&mut map)?;
        let job_id = self.new_job_id();
        let view = JobView {
            job_id: job_id.clone(),
            kind: kind.to_owned(),
            state: JobState::Pending,
            created_unix_ms: unix_ms(),
            started_unix_ms: None,
            finished_unix_ms: None,
            revision: None,
            generation: None,
            error: None,
            cancel_requested: false,
            actor_id: identity.id.clone(),
            resource: resource.to_owned(),
            base_revision: None,
            candidate_fingerprint: None,
        };
        map.insert(
            job_id.clone(),
            JobRecord {
                view,
                cancel: Arc::new(AtomicBool::new(false)),
            },
        );
        self.persist_jobs(&map)?;
        drop(map);
        let service = self.clone();
        let id = job_id.clone();
        let kind = kind.to_owned();
        tokio::spawn(async move {
            service.run_cert_job(id, kind, server, force).await;
        });
        Ok(JobAccepted {
            job_id: job_id.clone(),
            state: JobState::Pending,
            status_url: format!("/api/v2/jobs/{job_id}"),
            cancel_url: format!("/api/v2/jobs/{job_id}/cancel"),
        })
    }

    pub fn start_acme_issue(
        &self,
        identity: &Identity,
        server: usize,
        force: bool,
    ) -> Result<JobAccepted, CtrlError> {
        let config = self.effective_config()?;
        let block = config.servers.get(server).ok_or(CtrlError::NotFound)?;
        let tls_cfg = block.tls.as_ref().ok_or_else(|| {
            CtrlError::BadRequest("selected server has no [tls] block".to_owned())
        })?;
        if !tls_cfg.acme.as_ref().is_some_and(|acme| acme.enabled) {
            return Err(CtrlError::BadRequest(
                "selected server has no enabled ACME configuration".to_owned(),
            ));
        }
        let resource = format!("cert:server:{server}");
        self.enqueue_cert_job(identity, "cert.issue", server, force, &resource)
    }

    pub fn start_acme_revoke(
        &self,
        identity: &Identity,
        cert_id: &str,
    ) -> Result<JobAccepted, CtrlError> {
        let server = self.certificate_server(cert_id)?;
        let resource = format!("cert:{cert_id}");
        self.enqueue_cert_job(identity, "cert.revoke", server, false, &resource)
    }

    async fn run_cert_job(&self, id: String, kind: String, server: usize, force: bool) {
        let cancel = {
            let map = self.inner.jobs.lock().expect("jobs lock");
            map.get(&id).map(|record| Arc::clone(&record.cancel))
        };
        let Some(cancel) = cancel else { return };
        {
            let mut map = self.inner.jobs.lock().expect("jobs lock");
            if let Some(record) = map.get_mut(&id) {
                if record.view.state == JobState::Cancelled {
                    return;
                }
                record.view.state = JobState::Running;
                record.view.started_unix_ms = Some(unix_ms());
            }
            let _ = self.persist_jobs(&map);
        }
        let result: Result<Option<(u64, u64)>, String> = async {
            if cancel.load(Ordering::SeqCst) {
                return Err("cancelled before ACME operation started".to_owned());
            }
            let config = self.effective_config().map_err(|err| err.to_string())?;
            let block = config
                .servers
                .get(server)
                .ok_or_else(|| "server not found".to_owned())?;
            let tls_cfg = block
                .tls
                .clone()
                .ok_or_else(|| "server has no TLS block".to_owned())?;
            let acme_cfg = tls_cfg
                .acme
                .clone()
                .filter(|acme| acme.enabled)
                .ok_or_else(|| "server has no enabled ACME config".to_owned())?;
            let service = exyonq_module_api::acme_integration::acme_integration_service()
                .ok_or_else(|| "ACME integration is not registered in this process".to_owned())?;
            if kind == "cert.revoke" {
                service
                    .revoke_certificate(&tls_cfg, &acme_cfg)
                    .await
                    .map_err(|err| format!("ACME revocation failed: {err}"))?;
                return Ok(None);
            }
            let outcome = service
                .issue_certificate(&tls_cfg, &acme_cfg, force)
                .await
                .map_err(|err| format!("ACME issue failed: {err}"))?;
            // A CA-issued certificate on disk is an external effect even if
            // the local reload fails; the error must say so and never claim
            // the old certificate is still active.
            if !outcome.issued {
                return Err("ACME did not issue a new certificate (existing not due?)".to_owned());
            }
            match self.reload().await {
                Ok(rev) => Ok(Some((rev.revision, rev.generation))),
                Err(err) => Err(format!(
                    "ACME issued certificate {} but local reload failed: {err}",
                    outcome.cert.display()
                )),
            }
        }
        .await;
        let (state, revision, generation, error) = match result {
            Ok(Some((revision, generation))) => {
                (JobState::Succeeded, Some(revision), Some(generation), None)
            }
            Ok(None) => (JobState::Succeeded, None, None, None),
            Err(err) => (JobState::Failed, None, None, Some(err)),
        };
        {
            let mut map = self.inner.jobs.lock().expect("jobs lock");
            if let Some(record) = map.get_mut(&id) {
                record.view.state = state;
                record.view.finished_unix_ms = Some(unix_ms());
                record.view.revision = revision;
                record.view.generation = generation;
                record.view.error = error;
            }
            let _ = self.persist_jobs(&map);
        }
        let actor = {
            let map = self.inner.jobs.lock().expect("jobs lock");
            map.get(&id).map(|record| record.view.actor_id.clone())
        };
        if let Some(actor_id) = actor {
            let identity = Identity {
                id: actor_id,
                name: "job".to_owned(),
                role: crate::tokens::Role::Admin,
                scopes: vec!["admin".to_owned()],
                resources: vec!["*".to_owned()],
                legacy: false,
            };
            let _ = self.audit_append(
                &identity,
                &kind,
                "certificate",
                match state {
                    JobState::Succeeded => "success",
                    _ => "failure",
                },
                Some(serde_json::json!({"job_id": id, "server": server})),
            );
        }
    }

    /// ADM-04: create an owner-only configuration backup. The backup captures
    /// only canonical/effective config TOML and metadata; tokens, private keys,
    /// ACME accounts, audit records and caches are deliberately excluded.
    pub async fn create_backup(&self) -> Result<BackupView, CtrlError> {
        let _guard = self.inner.mutation_lock.lock().await;
        let store = &self.inner.store;
        let state = store.load_state()?;
        let canonical = std::fs::read_to_string(store.canonical_config())
            .map_err(|err| CtrlError::State(format!("canonical config is unreadable: {err}")))?;
        let effective = store.load_effective()?;
        let generation = self.inner.port.read_status(false).snapshot.generation;
        let id = loop {
            let candidate = format!(
                "bak_{}_{}",
                unix_ms(),
                BACKUP_SEQ.fetch_add(1, Ordering::Relaxed)
            );
            if !store
                .backup_dir()
                .join(format!("{candidate}.json"))
                .exists()
            {
                break candidate;
            }
        };
        let doc = BackupDocument::create(
            id.clone(),
            state.revision,
            generation,
            "canonical.toml",
            canonical,
            "effective.toml",
            effective,
        );
        doc.verify()?;
        let bytes = doc.to_bytes()?;
        store.write_backup_document(&id, &bytes)?;
        Ok(doc.view(bytes.len() as u64))
    }

    pub fn list_backups(&self) -> Result<Vec<BackupView>, CtrlError> {
        let mut out = Vec::new();
        for id in self.inner.store.list_backup_ids()? {
            let raw = self.inner.store.read_backup_document(&id)?;
            let doc = BackupDocument::from_bytes(&raw)?;
            out.push(doc.view(raw.len() as u64));
        }
        out.sort_by_key(|b| std::cmp::Reverse(b.created_unix_ms));
        Ok(out)
    }

    pub fn backup_detail(&self, id: &str) -> Result<BackupView, CtrlError> {
        let raw = self.inner.store.read_backup_document(id)?;
        let doc = BackupDocument::from_bytes(&raw)?;
        Ok(doc.view(raw.len() as u64))
    }

    pub fn verify_backup(&self, id: &str) -> Result<backup::BackupVerifyView, CtrlError> {
        let raw = self.inner.store.read_backup_document(id)?;
        let doc = BackupDocument::from_bytes(&raw)?;
        doc.verify()
    }

    pub fn start_backup_restore_job(
        &self,
        identity: &Identity,
        id: &str,
        if_match: Option<&str>,
        request: crate::types::BackupRestoreRequest,
    ) -> Result<JobAccepted, CtrlError> {
        let raw = self.inner.store.read_backup_document(id)?;
        let doc = BackupDocument::from_bytes(&raw)?;
        doc.verify()?;
        let current = self.current_revision()?;
        revision::check_if_match(if_match, current, true)?;
        let if_match = if_match.ok_or(CtrlError::PreconditionFailed)?.to_owned();
        let mut map = self.inner.jobs.lock().expect("jobs lock");
        self.prune_jobs(&mut map)?;
        let job_id = self.new_job_id();
        let view = JobView {
            job_id: job_id.clone(),
            kind: "backup.restore".to_owned(),
            state: JobState::Pending,
            created_unix_ms: unix_ms(),
            started_unix_ms: None,
            finished_unix_ms: None,
            revision: None,
            generation: None,
            error: None,
            cancel_requested: false,
            actor_id: identity.id.clone(),
            resource: format!("backup:{id}"),
            base_revision: None,
            candidate_fingerprint: None,
        };
        map.insert(
            job_id.clone(),
            JobRecord {
                view,
                cancel: Arc::new(AtomicBool::new(false)),
            },
        );
        self.persist_jobs(&map)?;
        drop(map);
        let service = self.clone();
        let job = job_id.clone();
        let id = id.to_owned();
        tokio::spawn(async move {
            service
                .run_backup_restore_job(job, id, if_match, request)
                .await;
        });
        Ok(JobAccepted {
            job_id: job_id.clone(),
            state: JobState::Pending,
            status_url: format!("/api/v2/jobs/{job_id}"),
            cancel_url: format!("/api/v2/jobs/{job_id}/cancel"),
        })
    }

    async fn run_backup_restore_job(
        &self,
        job: String,
        id: String,
        if_match: String,
        request: crate::types::BackupRestoreRequest,
    ) {
        {
            let mut map = self.inner.jobs.lock().expect("jobs lock");
            if let Some(record) = map.get_mut(&job) {
                record.view.state = JobState::Running;
                record.view.started_unix_ms = Some(unix_ms());
            }
            let _ = self.persist_jobs(&map);
        }
        let result = self.restore_backup(&id, Some(&if_match), &request).await;
        let (state, revision, generation, error) = match result {
            Ok(view) => (
                JobState::Succeeded,
                Some(view.revision),
                Some(view.generation),
                None,
            ),
            Err(err) => (JobState::Failed, None, None, Some(err.to_string())),
        };
        {
            let mut map = self.inner.jobs.lock().expect("jobs lock");
            if let Some(record) = map.get_mut(&job) {
                record.view.state = state;
                record.view.finished_unix_ms = Some(unix_ms());
                record.view.revision = revision;
                record.view.generation = generation;
                record.view.error = error;
            }
            let _ = self.persist_jobs(&map);
        }
        let actor = {
            let map = self.inner.jobs.lock().expect("jobs lock");
            map.get(&job).map(|record| record.view.actor_id.clone())
        };
        if let Some(actor_id) = actor {
            let identity = Identity {
                id: actor_id,
                name: "job".to_owned(),
                role: crate::tokens::Role::Admin,
                scopes: vec!["admin".to_owned()],
                resources: vec!["*".to_owned()],
                legacy: false,
            };
            let result = match state {
                JobState::Succeeded => "success",
                _ => "failure",
            };
            let _ = self.audit_append(
                &identity,
                "backup.restore",
                &format!("backup:{id}"),
                result,
                Some(serde_json::json!({"job_id": job})),
            );
            let _ = self.audit_append(
                &identity,
                "job.finished",
                &format!("job:{job}"),
                result,
                Some(serde_json::json!({"kind": "backup.restore"})),
            );
        }
    }

    pub async fn restore_backup(
        &self,
        id: &str,
        if_match: Option<&str>,
        request: &crate::types::BackupRestoreRequest,
    ) -> Result<BackupRestoreView, CtrlError> {
        let raw = self.inner.store.read_backup_document(id)?;
        let doc = BackupDocument::from_bytes(&raw)?;
        doc.verify()?;
        let effective = doc.effective.contents.clone();
        let applied = self
            .run_transaction(
                if_match,
                true,
                None,
                request.health_gate,
                request.health_gate_timeout_ms.unwrap_or(5_000),
                |_current| crate::mutate::prepare_config(&effective),
            )
            .await?;
        Ok(BackupRestoreView {
            id: id.to_owned(),
            revision: applied.revision,
            generation: applied.generation,
            detail: "managed effective config restored from backup; canonical file unchanged"
                .to_owned(),
        })
    }

    pub fn delete_backup(&self, id: &str) -> Result<(), CtrlError> {
        self.inner.store.delete_backup_document(id)
    }

    fn upstream_allowed(&self, identity: &Identity, name: &str) -> Result<bool, CtrlError> {
        let config = self.effective_config()?;
        if identity.allows_global_grant() {
            return Ok(true);
        }
        let route_names: Vec<&str> = config
            .routes
            .iter()
            .filter(|route| route.upstream.as_deref() == Some(name))
            .map(|route| route.name.as_str())
            .collect();
        let mut vhosts = Vec::new();
        for server in &config.servers {
            if server
                .routes
                .iter()
                .any(|route| route_names.contains(&route.as_str()))
            {
                vhosts.extend(server.server_name_list());
            }
        }
        if vhosts.is_empty() {
            return Ok(false);
        }
        Ok(vhosts
            .iter()
            .all(|host| identity.allows_resource(&format!("vhost:{host}"))))
    }

    pub fn upstream_members(
        &self,
        identity: &Identity,
        upstream: Option<&str>,
    ) -> Result<Vec<crate::types::UpstreamMember>, CtrlError> {
        if let Some(name) = upstream {
            if !self.upstream_allowed(identity, name)? {
                return Err(CtrlError::Forbidden);
            }
        }
        let outcome = self.inner.port.member_list(upstream);
        if !outcome.ok {
            return Err(CtrlError::ServiceUnavailable(
                outcome
                    .error
                    .unwrap_or_else(|| "upstream member list unavailable".to_owned()),
            ));
        }
        let rows: Vec<crate::types::UpstreamMember> = outcome
            .payload
            .as_deref()
            .map(serde_json::from_str)
            .transpose()
            .map_err(|err| CtrlError::State(format!("upstream member payload is invalid: {err}")))?
            .unwrap_or_default();
        let mut visible = Vec::new();
        for row in rows {
            if upstream.is_none() && !self.upstream_allowed(identity, &row.upstream)? {
                continue;
            }
            visible.push(row);
        }
        Ok(visible)
    }

    pub fn upstream_set_member(
        &self,
        identity: &Identity,
        upstream: &str,
        endpoint_id: &str,
        patch: crate::types::UpstreamMemberPatch,
    ) -> Result<crate::types::UpstreamMember, CtrlError> {
        if upstream.is_empty() || endpoint_id.is_empty() || endpoint_id.len() > 256 {
            return Err(CtrlError::BadRequest(
                "invalid upstream member id".to_owned(),
            ));
        }
        if patch.enabled.is_none() && patch.weight.is_none() {
            return Err(CtrlError::BadRequest(
                "member patch requires enabled and/or weight".to_owned(),
            ));
        }
        if patch.weight.is_some_and(|weight| weight > 100_000) {
            return Err(CtrlError::BadRequest("weight is too large".to_owned()));
        }
        if !self.upstream_allowed(identity, upstream)? {
            return Err(CtrlError::Forbidden);
        }
        let request = exyonq_module_api::kernel_control::MemberRequest {
            endpoint_id: Some(endpoint_id.to_owned()),
            upstream: Some(upstream.to_owned()),
            enabled: patch.enabled,
            weight: patch.weight,
        };
        let outcome = self.inner.port.member_set(&request);
        if !outcome.ok {
            let error = outcome
                .error
                .unwrap_or_else(|| "upstream member update failed".to_owned());
            return Err(
                if error.contains("not found")
                    || error.contains("unknown")
                    || error.contains("no member")
                {
                    CtrlError::NotFound
                } else {
                    CtrlError::BadRequest(error)
                },
            );
        }
        let row: crate::types::UpstreamMember = outcome
            .payload
            .as_deref()
            .ok_or_else(|| {
                CtrlError::State("upstream member update returned no payload".to_owned())
            })
            .and_then(|payload| {
                serde_json::from_str(payload).map_err(|err| {
                    CtrlError::State(format!("invalid upstream member payload: {err}"))
                })
            })?;
        Ok(row)
    }

    pub fn purge_cache(
        &self,
        identity: &Identity,
        request: crate::types::CachePurgeRequest,
    ) -> Result<crate::types::CachePurgeView, CtrlError> {
        let (scheme, host, path, query) = parse_cache_url(&request.url)?;
        if !identity.allows_resource(&format!("vhost:{host}")) {
            return Err(CtrlError::Forbidden);
        }
        let Some(admin) = self.inner.cache_admin.as_ref() else {
            return Err(CtrlError::ServiceUnavailable(
                "cache purge source is not available in this process".to_owned(),
            ));
        };
        let outcome = admin.purge_url(&scheme, &host, &path, &query);
        if !outcome.ok {
            return match outcome.error.unwrap_or("cache purge failed") {
                "cache_not_configured" => Err(CtrlError::ServiceUnavailable(
                    "cache is not configured or enabled".to_owned(),
                )),
                "route_not_found" | "no_site" => Err(CtrlError::BadRequest(
                    "URL does not match a configured cached route".to_owned(),
                )),
                "invalid_key" => Err(CtrlError::BadRequest(
                    "URL query is not cacheable under the active key policy".to_owned(),
                )),
                other => Err(CtrlError::ServiceUnavailable(other.to_owned())),
            };
        }
        Ok(crate::types::CachePurgeView {
            operation: outcome.operation.to_owned(),
            site_id: outcome.site_id,
            purged_entries: outcome.purged_entries,
            purged_bytes: outcome.purged_bytes,
            not_found: outcome.not_found,
            generation: outcome.generation,
            query_included: !query.is_empty(),
        })
    }

    pub fn metrics_text(&self) -> Result<String, CtrlError> {
        let config = self.effective_config()?;
        if !config.modules.metrics.enabled {
            return Err(CtrlError::ServiceUnavailable(
                "metrics module is not enabled in the effective configuration".to_owned(),
            ));
        }
        let out = exyonq_metrics::render_process_prometheus();
        if !out.contains("exyonq_http_requests_total") {
            return Err(CtrlError::ServiceUnavailable(
                "metrics source is not registered in this process".to_owned(),
            ));
        }
        if out.len() > 1024 * 1024 {
            return Err(CtrlError::ServiceUnavailable(
                "metrics exposition exceeds the 1 MiB response limit".to_owned(),
            ));
        }
        Ok(out)
    }

    pub fn identity_active(&self, identity: &Identity) -> bool {
        if identity.legacy {
            // Legacy flat tokens have no revocable store record.
            return true;
        }
        self.inner.tokens.is_active(&identity.id)
    }

    pub fn webhooks(&self) -> Vec<crate::webhooks::WebhookView> {
        self.inner.webhooks.list()
    }

    pub fn create_webhook(
        &self,
        input: crate::webhooks::WebhookCreate,
    ) -> Result<crate::webhooks::WebhookCreated, CtrlError> {
        let start_seq = self.inner.audit.latest_seq();
        self.inner.webhooks.create(input, start_seq)
    }

    pub fn webhook_deliveries(&self, id: &str) -> Vec<crate::webhooks::DeliveryView> {
        self.inner.webhooks.deliveries_for(id)
    }

    pub fn retry_webhook_delivery(
        &self,
        webhook_id: &str,
        delivery_id: &str,
    ) -> Result<crate::webhooks::DeliveryView, CtrlError> {
        if !self
            .inner
            .webhooks
            .records()
            .iter()
            .any(|r| r.id == webhook_id)
        {
            return Err(CtrlError::NotFound);
        }
        if !self.inner.webhooks.requeue(delivery_id)? {
            return Err(CtrlError::BadRequest(
                "delivery is not failed or does not exist".to_owned(),
            ));
        }
        self.inner
            .webhooks
            .deliveries_for(webhook_id)
            .into_iter()
            .find(|d| d.delivery_id == delivery_id)
            .ok_or(CtrlError::NotFound)
    }

    pub fn delete_webhook(&self, id: &str) -> Result<(), CtrlError> {
        self.inner.webhooks.delete(id)
    }

    pub fn audit_event_path(&self) -> std::path::PathBuf {
        self.inner.store.state_dir().join("control-api-audit.jsonl")
    }

    pub fn log_source(&self) -> Result<crate::logs::LogSource, CtrlError> {
        let config = self.effective_config()?;
        crate::logs::source(&config)
    }

    pub async fn logs_page(
        &self,
        identity: &Identity,
        offset: usize,
        limit: usize,
    ) -> Result<crate::logs::LogsPage, CtrlError> {
        let source = self.log_source()?;
        let identity = identity.clone();
        tokio::task::spawn_blocking(move || crate::logs::page(&source, &identity, offset, limit))
            .await
            .map_err(|err| CtrlError::State(format!("log page worker failed: {err}")))?
    }

    pub fn authenticate_token(&self, raw: &str) -> Option<Identity> {
        self.inner.tokens.verify(raw)
    }

    pub fn tokens(&self) -> &TokenStore {
        &self.inner.tokens
    }
    pub fn audit(&self) -> &AuditLog {
        &self.inner.audit
    }
    pub fn capabilities(&self) -> &Capabilities {
        &self.inner.capabilities
    }

    pub fn token_create(&self, input: TokenCreate) -> Result<TokenSecret, CtrlError> {
        self.inner.tokens.create(input)
    }
    pub fn token_list(&self) -> Vec<TokenView> {
        self.inner.tokens.list()
    }
    pub fn token_revoke(&self, id: &str) -> Result<TokenView, CtrlError> {
        self.inner.tokens.revoke(id)
    }
    pub fn token_rotate(&self, id: &str) -> Result<TokenSecret, CtrlError> {
        self.inner.tokens.rotate(id)
    }
    pub fn audit_read(
        &self,
        limit: usize,
        after: u64,
    ) -> Result<Vec<crate::types::AuditRecord>, CtrlError> {
        self.inner.audit.read(limit, after)
    }
    pub fn audit_append(
        &self,
        identity: &Identity,
        action: &str,
        resource: &str,
        result: &str,
        diff: Option<serde_json::Value>,
    ) -> Result<(), CtrlError> {
        self.inner
            .audit
            .append(
                &identity.name,
                &identity.id,
                identity.role.as_str(),
                action,
                resource,
                result,
                diff,
            )
            .map(|_| ())
    }

    pub fn list_vhosts(&self, identity: &Identity) -> Result<Vec<Vhost>, CtrlError> {
        Ok(self.runtime_config_for(identity)?.vhosts)
    }

    /// Resource-filtered config view. A token limited to `vhost:a` must not
    /// learn about `vhost:b` through the global `/config` document.
    pub fn runtime_config_for(&self, identity: &Identity) -> Result<RuntimeConfig, CtrlError> {
        let mut config = self.runtime_config()?;
        config
            .vhosts
            .retain(|v| identity.allows_resource(&format!("vhost:{}", v.domain)));
        Ok(config)
    }

    pub fn get_vhost(&self, identity: &Identity, domain: &str) -> Result<Vhost, CtrlError> {
        if !identity.allows_resource(&format!("vhost:{domain}")) {
            return Err(CtrlError::NotFound);
        }
        self.runtime_config()?
            .vhosts
            .into_iter()
            .find(|v| v.domain.eq_ignore_ascii_case(domain))
            .ok_or(CtrlError::NotFound)
    }

    pub async fn patch_vhost(
        &self,
        domain: &str,
        input: VhostPatch,
        if_match: Option<&str>,
    ) -> Result<Vhost, CtrlError> {
        let service = self.clone();
        let domain = domain.to_owned();
        let if_match = if_match.map(ToOwned::to_owned);
        tokio::spawn(async move {
            service
                .patch_vhost_inner(&domain, input, if_match.as_deref())
                .await
        })
        .await
        .map_err(|err| CtrlError::ServiceUnavailable(err.to_string()))?
    }

    async fn patch_vhost_inner(
        &self,
        domain: &str,
        input: VhostPatch,
        if_match: Option<&str>,
    ) -> Result<Vhost, CtrlError> {
        let applied = self
            .run_transaction(if_match, true, None, false, 0, |current| {
                mutate::prepare_update(current, domain, &input)
            })
            .await?;
        Ok(vhost_from_summary(
            applied.summary.ok_or_else(|| {
                CtrlError::State("vhost transaction returned no mutation summary".to_owned())
            })?,
            applied.revision,
            applied.generation,
        ))
    }

    pub async fn reload(&self) -> Result<Revision, CtrlError> {
        let outcome = self
            .inner
            .port
            .request_reload(&self.inner.store.effective_path())
            .await;
        if outcome.ok {
            Ok(Revision {
                revision: self.current_revision()?.revision,
                generation: outcome.snapshot.generation,
            })
        } else {
            Err(CtrlError::ReloadRejected {
                code: outcome.code,
                message: outcome
                    .error
                    .unwrap_or_else(|| "reload rejected".to_owned()),
            })
        }
    }

    pub fn drain(&self) -> Result<Revision, CtrlError> {
        let outcome = self.inner.port.request_drain();
        if outcome.ok {
            Ok(Revision {
                revision: self.current_revision()?.revision,
                generation: outcome.snapshot.generation,
            })
        } else {
            Err(CtrlError::ServiceUnavailable(
                outcome.error.unwrap_or_else(|| "drain rejected".to_owned()),
            ))
        }
    }

    pub fn shutdown(&self) -> Result<Revision, CtrlError> {
        let outcome = self.inner.port.request_shutdown();
        if outcome.ok {
            Ok(Revision {
                revision: self.current_revision()?.revision,
                generation: outcome.snapshot.generation,
            })
        } else {
            Err(CtrlError::ServiceUnavailable(
                outcome
                    .error
                    .unwrap_or_else(|| "shutdown rejected".to_owned()),
            ))
        }
    }

    pub fn validate_config(&self, text: &str) -> Result<(), CtrlError> {
        exyonq_config_ir::AppConfig::parse_str(text)
            .map(|_| ())
            .map_err(|err| CtrlError::BadRequest(err.to_string()))
    }

    /// Serialize one `stage -> reload -> commit` transaction.
    ///
    /// Ordering and durability contract:
    /// 1. take the cross-process flock, then the in-process mutation lock;
    /// 2. refuse to act when the canonical base changed under us;
    /// 3. `fsync` the last-good backup, then persist the journal;
    /// 4. atomically replace the managed effective config (`fsync` file,
    ///    rename, `fsync` parent);
    /// 5. reload; on rejection roll back the config and reload the old one;
    /// 6. the commit point is one atomic state-document replace that clears the
    ///    journal and publishes the next revision.
    ///
    /// Any failure returns an error; success is only reported after step 6.
    async fn run_transaction<F>(
        &self,
        if_match: Option<&str>,
        if_match_required: bool,
        cancel: Option<Arc<AtomicBool>>,
        health_gate: bool,
        health_timeout_ms: u64,
        build: F,
    ) -> Result<Applied, CtrlError>
    where
        F: FnOnce(&str) -> Result<mutate::PreparedMutation, CtrlError>,
    {
        if cancel
            .as_ref()
            .is_some_and(|flag| flag.load(Ordering::SeqCst))
        {
            return Err(CtrlError::Cancelled);
        }
        if cancel.is_some() {
            test_hooks::hold("before_lock_job").await;
        }
        let _in_process = self.inner.mutation_lock.lock().await;
        let store = &self.inner.store;
        let _cross_process = store.lock()?;

        let state = store.load_state()?;
        if let Some(journal) = state.journal.clone() {
            // Another process crashed mid-transaction. Roll it back, resync the
            // live generation and ask the caller to retry; never build on top
            // of a half-applied transaction.
            warn!(
                tx = journal.tx,
                "control api recovered an interrupted transaction before mutating"
            );
            store.rollback(&journal)?;
            let outcome = self
                .inner
                .port
                .request_reload(&store.effective_path())
                .await;
            if !outcome.ok {
                return Err(CtrlError::ServiceUnavailable(
                    "interrupted transaction rolled back but the running config could not be \
                     reloaded"
                        .to_owned(),
                ));
            }
            return Err(CtrlError::StateConflict(
                "recovered an interrupted transaction from another process; retry the request"
                    .to_owned(),
            ));
        }

        let current = RevisionState {
            revision: state.revision,
        };
        revision::check_if_match(if_match, current, if_match_required)?;

        if cancel
            .as_ref()
            .is_some_and(|flag| flag.load(Ordering::SeqCst))
        {
            return Err(CtrlError::Cancelled);
        }
        let canonical_fp = store.canonical_fingerprint()?;
        match state.base_fingerprint.as_deref() {
            Some(base) if base == canonical_fp => {}
            _ => {
                return Err(CtrlError::StateConflict(
                    "canonical config changed on disk; restart the process so the control api \
                     can rebase its managed state"
                        .to_owned(),
                ))
            }
        }

        let effective = store.load_effective()?;
        let prepared = build(&effective)?;
        let journal = store.begin(&effective)?;

        if let Err(err) = store.write_effective(&prepared.config) {
            // The journal stays until we can roll it back; a failed write never
            // reports success.
            let rollback = store.rollback(&journal);
            return match rollback {
                Ok(()) => Err(err),
                Err(rollback_err) => Err(CtrlError::State(format!(
                    "state write failed ({err}); journal rollback also failed ({rollback_err}); \
                     restart required"
                ))),
            };
        }
        store.mark_reload_pending(&journal)?;
        test_hooks::hold("after_config_write").await;

        let outcome = self
            .inner
            .port
            .request_reload(&store.effective_path())
            .await;
        if !outcome.ok {
            let message = outcome
                .error
                .clone()
                .unwrap_or_else(|| "reload rejected".to_owned());
            if let Err(rollback_err) = self.rollback_and_reload(&journal).await {
                return Err(CtrlError::ServiceUnavailable(format!(
                    "reload rejected ({message}) and rollback failed: {rollback_err}"
                )));
            }
            return Err(CtrlError::ReloadRejected {
                code: outcome.code,
                message,
            });
        }
        if let Some(flag) = cancel.as_ref() {
            if flag.load(Ordering::SeqCst) {
                let _ = self.rollback_and_reload(&journal).await;
                return Err(CtrlError::Cancelled);
            }
        }
        test_hooks::hold("before_health").await;
        if health_gate
            && !self
                .wait_healthy(
                    outcome.snapshot.generation,
                    &outcome.snapshot.fingerprint,
                    Duration::from_millis(health_timeout_ms.clamp(100, 60_000)),
                )
                .await
        {
            let (message, rolled_back) = match self.rollback_and_reload(&journal).await {
                Ok(()) => (
                    "candidate did not reach a healthy live generation; previous configuration restored"
                        .to_owned(),
                    true,
                ),
                Err(err) => (
                    format!(
                        "candidate did not reach a healthy live generation and rollback failed: {err}; inspect the effective config and journal"
                    ),
                    false,
                ),
            };
            return Err(CtrlError::HealthGateFailed {
                message,
                rolled_back,
            });
        }
        test_hooks::hold("before_commit").await;
        if let Some(flag) = cancel.as_ref() {
            if flag.load(Ordering::SeqCst) {
                let _ = self.rollback_and_reload(&journal).await;
                return Err(CtrlError::Cancelled);
            }
        }

        let revision_after = state.revision.saturating_add(1);
        if let Err(err) = store.save_snapshot(revision_after, &prepared.config) {
            let _ = self.rollback_and_reload(&journal).await;
            return Err(err);
        }
        if let Err(err) = store.commit(revision_after) {
            // The commit is a single atomic replace. If it did land (only the
            // parent-directory fsync failed), the new state is already the
            // committed truth and must not be rolled back.
            let landed = store
                .load_state()
                .map(|after| after.journal.is_none() && after.revision == revision_after)
                .unwrap_or(false);
            if landed {
                warn!(%err, "control api commit fsync reported an error but the commit landed");
            } else {
                let rollback = self.rollback_and_reload(&journal).await;
                return match rollback {
                    Ok(()) => Err(CtrlError::State(format!(
                        "state commit failed ({err}); config and running state were rolled back"
                    ))),
                    Err(rollback_err) => Err(CtrlError::State(format!(
                        "state commit failed ({err}); rollback also failed ({rollback_err}); \
                         restart required"
                    ))),
                };
            }
        }
        test_hooks::hold("after_commit").await;

        Ok(Applied {
            summary: prepared.summary,
            revision: revision_after,
            generation: outcome.snapshot.generation,
        })
    }

    /// Health gate for a published candidate: the live generation must match
    /// the reload outcome (generation and config fingerprint), be ready and
    /// not draining/reloading. It is bounded and never reports an arbitrary
    /// 200 or the job's own state as proof of health.
    async fn wait_healthy(&self, generation: u64, fingerprint: &str, timeout: Duration) -> bool {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let outcome = self.inner.port.read_status(false);
            if outcome.ok
                && !outcome.snapshot.draining
                && !outcome.snapshot.reload_in_progress
                && outcome.snapshot.generation == generation
                && outcome.snapshot.fingerprint == fingerprint
            {
                return true;
            }
            if tokio::time::Instant::now() >= deadline {
                return false;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    async fn rollback_and_reload(&self, journal: &crate::state::Journal) -> Result<(), CtrlError> {
        self.inner.store.rollback(journal)?;
        let restore = self
            .inner
            .port
            .request_reload(&self.inner.store.effective_path())
            .await;
        if !restore.ok {
            return Err(CtrlError::ServiceUnavailable(format!(
                "rollback reload rejected: {}",
                restore
                    .error
                    .unwrap_or_else(|| "reload rejected".to_owned())
            )));
        }
        Ok(())
    }
}

struct Applied {
    summary: Option<MutationSummary>,
    revision: u64,
    generation: u64,
}

fn vhost_from_summary(summary: MutationSummary, revision: u64, generation: u64) -> Vhost {
    Vhost {
        domain: summary.domain,
        listen: Some(summary.listen),
        path: summary.path,
        root: summary.root,
        upstream: summary.upstream,
        revision,
        generation,
    }
}

fn vhosts_from_config(config: &AppConfig, revision: u64, generation: u64) -> Vec<Vhost> {
    let mut out = Vec::new();
    for server in &config.servers {
        for domain in server.server_name_list() {
            let route = resolve_route_for_domain(config, server, &domain);
            let upstream = route
                .and_then(|route| route.upstream.as_ref())
                .and_then(|name| config.upstreams.get(name))
                .map(|upstream| VhostUpstream {
                    target: upstream.target.clone(),
                    timeout_ms: upstream.timeout_ms,
                });
            out.push(Vhost {
                domain,
                listen: Some(server.listen.clone()),
                path: route
                    .map(|route| route.r#match.path.clone())
                    .unwrap_or_else(|| "/".to_owned()),
                root: route
                    .and_then(|route| route.root.as_ref())
                    .map(|root| root.display().to_string()),
                upstream,
                revision,
                generation,
            });
        }
    }
    out
}

fn resolve_route_for_domain<'a>(
    config: &'a AppConfig,
    server: &exyonq_config_ir::ServerConfig,
    domain: &str,
) -> Option<&'a exyonq_config_ir::RouteConfig> {
    let control_name = mutate::route_name(domain);
    if let Some(route) = config
        .routes
        .iter()
        .find(|route| route.name == control_name)
    {
        return Some(route);
    }
    for name in &server.routes {
        if let Some(route) = config.routes.iter().find(|route| &route.name == name) {
            if route.r#match.host.as_deref() == Some(domain) {
                return Some(route);
            }
        }
    }
    server
        .routes
        .first()
        .and_then(|name| config.routes.iter().find(|route| &route.name == name))
}

async fn cert_expiry_loop(service: ControlService) {
    let identity = Identity {
        id: "system".to_owned(),
        name: "system".to_owned(),
        role: crate::tokens::Role::Admin,
        scopes: vec!["admin".to_owned()],
        resources: vec!["*".to_owned()],
        legacy: false,
    };
    loop {
        service.scan_cert_expiring(&identity);
        tokio::time::sleep(std::time::Duration::from_secs(3600)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use exyonq_module_api::kernel_control::{KernelStatusSnapshot, OpsCommand, OpsCommandOutcome};
    use std::sync::atomic::AtomicU64;
    use std::time::{SystemTime, UNIX_EPOCH};
    use tokio::sync::Notify;

    struct StubPort {
        generation: AtomicU64,
        hold_reload: AtomicBool,
        poison_state_after_reload: AtomicBool,
        unhealthy: AtomicBool,
        state_dir: std::sync::Mutex<Option<PathBuf>>,
        reload_started: Notify,
        release_reload: Notify,
        reload_completed: Notify,
        reload_paths: std::sync::Mutex<Vec<PathBuf>>,
    }

    impl StubPort {
        fn new(hold_reload: bool) -> Self {
            Self {
                generation: AtomicU64::new(0),
                hold_reload: AtomicBool::new(hold_reload),
                poison_state_after_reload: AtomicBool::new(false),
                unhealthy: AtomicBool::new(false),
                state_dir: std::sync::Mutex::new(None),
                reload_started: Notify::new(),
                release_reload: Notify::new(),
                reload_completed: Notify::new(),
                reload_paths: std::sync::Mutex::new(Vec::new()),
            }
        }

        fn snapshot(&self) -> KernelStatusSnapshot {
            KernelStatusSnapshot {
                generation: self.generation.load(Ordering::SeqCst),
                fingerprint: "test-fp".to_owned(),
                uptime_s: 0,
                active_connections: 0,
                draining: false,
                version: Some("test".to_owned()),
                reload_in_progress: false,
                tls_cert_not_after_epoch: None,
            }
        }

        fn last_reload_path(&self) -> Option<PathBuf> {
            self.reload_paths
                .lock()
                .expect("reload paths")
                .last()
                .cloned()
        }

        fn reloads_count(&self) -> usize {
            self.reload_paths.lock().expect("reload paths").len()
        }
    }

    #[async_trait]
    impl KernelControlPort for StubPort {
        async fn request_reload(&self, config_path: &Path) -> OpsCommandOutcome {
            self.reload_paths
                .lock()
                .expect("reload paths")
                .push(config_path.to_path_buf());
            self.reload_started.notify_waiters();
            if self.hold_reload.swap(false, Ordering::SeqCst) {
                self.release_reload.notified().await;
            }
            self.generation.fetch_add(1, Ordering::SeqCst);
            if self.poison_state_after_reload.swap(false, Ordering::SeqCst) {
                let state_dir = self.state_dir.lock().expect("state dir").clone();
                if let Some(dir) = state_dir {
                    if let Ok(entries) = std::fs::read_dir(&dir) {
                        for entry in entries.flatten() {
                            let name = entry.file_name();
                            if name.to_string_lossy().ends_with(".json") {
                                let path = entry.path();
                                let _ = std::fs::remove_file(&path);
                                let _ = std::fs::create_dir(&path);
                            }
                        }
                    }
                }
            }
            self.reload_completed.notify_waiters();
            OpsCommandOutcome::from_parts(true, OpsCommand::Reload, self.snapshot(), None, None)
        }

        fn request_drain(&self) -> OpsCommandOutcome {
            OpsCommandOutcome::from_parts(true, OpsCommand::Drain, self.snapshot(), None, None)
        }

        fn request_shutdown(&self) -> OpsCommandOutcome {
            OpsCommandOutcome::from_parts(true, OpsCommand::Shutdown, self.snapshot(), None, None)
        }

        fn read_status(&self, include_version: bool) -> OpsCommandOutcome {
            let mut snapshot = self.snapshot();
            if !include_version {
                snapshot.version = None;
            }
            OpsCommandOutcome::from_parts(
                !self.unhealthy.load(Ordering::SeqCst),
                OpsCommand::Status,
                snapshot,
                None,
                None,
            )
        }
    }

    struct Fixture {
        root: PathBuf,
        config: PathBuf,
        state: PathBuf,
    }

    impl Fixture {
        fn new(name: &str) -> Self {
            let stamp = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("clock must be after epoch")
                .as_nanos();
            let root = std::env::temp_dir().join(format!(
                "exyonq-control-api-{name}-{}-{stamp}",
                std::process::id()
            ));
            std::fs::create_dir_all(&root).expect("fixture root");
            let config = root.join("config.toml");
            write_base_config(&config);
            let state = root.join("state");
            Self {
                root,
                config,
                state,
            }
        }

        fn service(&self, port: Arc<dyn KernelControlPort>) -> ControlService {
            ControlService::start(
                port,
                self.config.clone(),
                Some(self.state.clone()),
                Capabilities::default(),
                None,
            )
            .expect("start control service")
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }

    fn write_base_config(path: &Path) {
        std::fs::write(
            path,
            r#"
config_version = 1

[[server]]
listen = "127.0.0.1:8080"
routes = ["site"]

[[route]]
name = "site"
match = { path = "/" }
root = "/srv/site"
"#,
        )
        .expect("write base config");
    }

    fn vhost(domain: &str) -> VhostCreate {
        VhostCreate {
            domain: domain.to_owned(),
            listen: None,
            path: "/".to_owned(),
            root: Some(format!("/srv/{domain}")),
            upstream: None,
        }
    }

    fn effective(service: &ControlService) -> String {
        std::fs::read_to_string(service.inner.store.effective_path()).expect("effective config")
    }

    #[test]
    fn pending_job_cancel_is_terminal_without_effect() {
        let fixture = Fixture::new("cancel-pending");
        let port = Arc::new(StubPort::new(false));
        let service = fixture.service(port);
        let view = JobView {
            job_id: "job_pending".to_owned(),
            kind: "config.apply".to_owned(),
            state: JobState::Pending,
            created_unix_ms: 1,
            started_unix_ms: None,
            finished_unix_ms: None,
            revision: None,
            generation: None,
            error: None,
            cancel_requested: false,
            actor_id: "tok_test".to_owned(),
            resource: "config".to_owned(),
            base_revision: Some(0),
            candidate_fingerprint: Some("fp".to_owned()),
        };
        service.inner.jobs.lock().expect("jobs").insert(
            view.job_id.clone(),
            JobRecord {
                view,
                cancel: Arc::new(AtomicBool::new(false)),
            },
        );
        let cancelled = service.cancel_job("job_pending").expect("cancel");
        assert_eq!(cancelled.state, JobState::Cancelled);
        assert!(service.inner.jobs.lock().expect("jobs")["job_pending"]
            .cancel
            .load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn health_gate_failure_rolls_back_candidate() {
        let fixture = Fixture::new("health-gate");
        let port = Arc::new(StubPort::new(false));
        let service = fixture.service(port.clone());
        port.unhealthy.store(true, Ordering::SeqCst);
        let result = service
            .run_transaction(None, false, None, true, 200, |current| {
                mutate::prepare_create(current, &vhost("unhealthy.example.test"))
            })
            .await;
        assert!(matches!(
            result,
            Err(CtrlError::HealthGateFailed {
                rolled_back: true,
                ..
            })
        ));
        assert_eq!(service.current_revision().expect("revision").revision, 0);
        assert!(!effective(&service).contains("unhealthy.example.test"));
        assert_eq!(
            port.reloads_count(),
            2,
            "candidate reload + rollback reload"
        );
    }

    #[tokio::test]
    async fn concurrent_creates_are_serialized_across_stage_reload_and_revision() {
        let fixture = Fixture::new("serialized");
        let port = Arc::new(StubPort::new(false));
        let service = fixture.service(port);

        let (first, second) = tokio::join!(
            service.create_vhost(vhost("a.example.test"), None),
            service.create_vhost(vhost("b.example.test"), None)
        );

        let mut revisions = [
            first.expect("first create").revision,
            second.expect("second create").revision,
        ];
        revisions.sort_unstable();
        assert_eq!(revisions, [1, 2]);
        let raw = effective(&service);
        assert!(raw.contains("a.example.test"));
        assert!(raw.contains("b.example.test"));
        assert_eq!(service.current_revision().expect("revision").revision, 2);
        // FIX-07: the operator-managed base is never rewritten.
        let base = std::fs::read_to_string(&fixture.config).expect("base config");
        assert!(!base.contains("a.example.test"));
    }

    #[tokio::test]
    async fn cancelled_request_does_not_cancel_staged_reload_transaction() {
        let fixture = Fixture::new("cancel");
        let port = Arc::new(StubPort::new(true));
        let service = fixture.service(port.clone());

        let task = tokio::spawn({
            let service = service.clone();
            async move {
                service
                    .create_vhost(vhost("cancel.example.test"), None)
                    .await
            }
        });
        port.reload_started.notified().await;
        task.abort();
        port.release_reload.notify_waiters();
        port.reload_completed.notified().await;

        assert!(effective(&service).contains("cancel.example.test"));
        assert_eq!(service.current_revision().expect("revision").revision, 1);
    }

    #[tokio::test]
    async fn reload_is_asked_for_the_managed_effective_config() {
        let fixture = Fixture::new("reload-path");
        let port = Arc::new(StubPort::new(false));
        let service = fixture.service(port.clone());
        service
            .create_vhost(vhost("path.example.test"), None)
            .await
            .expect("create");
        let reloaded = port.last_reload_path().expect("reload path");
        assert_eq!(reloaded, service.inner.store.effective_path());
        assert_ne!(reloaded, fixture.config);
    }

    #[tokio::test]
    async fn reload_rejection_rolls_back_config_and_running_state() {
        let fixture = Fixture::new("reject");
        let port = Arc::new(RejectingPort::new());
        let service = fixture.service(port.clone());

        let err = service
            .create_vhost(vhost("reject.example.test"), None)
            .await
            .unwrap_err();
        assert!(matches!(err, CtrlError::ReloadRejected { .. }));
        assert!(!effective(&service).contains("reject.example.test"));
        let state = service.inner.store.load_state().expect("state");
        assert_eq!(state.revision, 0);
        assert!(state.journal.is_none());
        // Third reload call is the rollback reload back to the old config.
        assert_eq!(port.reloads(), 2);
    }

    struct RejectingPort {
        reloads: AtomicU64,
        generation: AtomicU64,
    }

    impl RejectingPort {
        fn new() -> Self {
            Self {
                reloads: AtomicU64::new(0),
                generation: AtomicU64::new(0),
            }
        }

        fn reloads(&self) -> u64 {
            self.reloads.load(Ordering::SeqCst)
        }

        fn snapshot(&self) -> KernelStatusSnapshot {
            KernelStatusSnapshot {
                generation: self.generation.load(Ordering::SeqCst),
                fingerprint: "test-fp".to_owned(),
                uptime_s: 0,
                active_connections: 0,
                draining: false,
                version: Some("test".to_owned()),
                reload_in_progress: false,
                tls_cert_not_after_epoch: None,
            }
        }
    }

    #[async_trait]
    impl KernelControlPort for RejectingPort {
        async fn request_reload(&self, _config_path: &Path) -> OpsCommandOutcome {
            let count = self.reloads.fetch_add(1, Ordering::SeqCst);
            if count == 0 {
                OpsCommandOutcome::from_parts(
                    false,
                    OpsCommand::Reload,
                    self.snapshot(),
                    Some("EXY-RELOAD-0099: staged config rejected".to_owned()),
                    Some("staged config rejected".to_owned()),
                )
            } else {
                self.generation.fetch_add(1, Ordering::SeqCst);
                OpsCommandOutcome::from_parts(true, OpsCommand::Reload, self.snapshot(), None, None)
            }
        }

        fn request_drain(&self) -> OpsCommandOutcome {
            OpsCommandOutcome::from_parts(true, OpsCommand::Drain, self.snapshot(), None, None)
        }

        fn request_shutdown(&self) -> OpsCommandOutcome {
            OpsCommandOutcome::from_parts(true, OpsCommand::Shutdown, self.snapshot(), None, None)
        }

        fn read_status(&self, include_version: bool) -> OpsCommandOutcome {
            let mut snapshot = self.snapshot();
            if !include_version {
                snapshot.version = None;
            }
            OpsCommandOutcome::from_parts(true, OpsCommand::Status, snapshot, None, None)
        }
    }

    #[tokio::test]
    async fn commit_write_failure_reports_error_and_rolls_config_back() {
        let fixture = Fixture::new("commit-fail");
        let port = Arc::new(StubPort::new(false));
        *port.state_dir.lock().expect("state dir") = Some(fixture.state.clone());
        port.poison_state_after_reload.store(true, Ordering::SeqCst);
        let service = fixture.service(port);

        let err = service
            .create_vhost(vhost("commit-fail.example.test"), None)
            .await
            .unwrap_err();
        assert!(matches!(err, CtrlError::State(_)), "{err}");
        assert!(!effective(&service).contains("commit-fail.example.test"));
    }

    #[tokio::test]
    async fn stale_if_match_is_rejected_before_any_state_write() {
        let fixture = Fixture::new("if-match");
        let port = Arc::new(StubPort::new(false));
        let service = fixture.service(port);
        let err = service
            .create_vhost(vhost("stale.example.test"), Some("W/\"rev-99\""))
            .await
            .unwrap_err();
        assert!(matches!(err, CtrlError::PreconditionFailed));
        assert!(!effective(&service).contains("stale.example.test"));
        assert_eq!(service.current_revision().expect("revision").revision, 0);
    }

    #[tokio::test]
    async fn canonical_base_edit_is_reported_as_conflict_not_clobbered() {
        let fixture = Fixture::new("base-conflict");
        let port = Arc::new(StubPort::new(false));
        let service = fixture.service(port);
        std::fs::write(&fixture.config, write_base_config_text("/srv/operator"))
            .expect("edit canonical base");
        let err = service
            .create_vhost(vhost("conflict.example.test"), None)
            .await
            .unwrap_err();
        assert!(matches!(err, CtrlError::StateConflict(_)), "{err}");
        let base = std::fs::read_to_string(&fixture.config).expect("base");
        assert!(!base.contains("conflict.example.test"));
    }

    fn write_base_config_text(root: &str) -> String {
        format!(
            r#"
config_version = 1

[[server]]
listen = "127.0.0.1:8080"
routes = ["site"]

[[route]]
name = "site"
match = {{ path = "/" }}
root = "{root}"
"#
        )
    }

    #[tokio::test]
    async fn restart_restores_committed_api_state_into_the_running_config() {
        let fixture = Fixture::new("restart");
        let port = Arc::new(StubPort::new(false));
        let service = fixture.service(port);
        service
            .create_vhost(vhost("persist.example.test"), None)
            .await
            .expect("create");
        drop(service);

        let restarted_port = Arc::new(StubPort::new(false));
        let restarted = fixture.service(restarted_port.clone());
        let restored = restarted.restore_active().await.expect("restore");
        assert!(restored, "committed state must be reloaded on restart");
        assert_eq!(restarted_port.reloads_count(), 1);
        assert!(effective(&restarted).contains("persist.example.test"));
        assert_eq!(restarted.current_revision().expect("revision").revision, 1);
    }
}
