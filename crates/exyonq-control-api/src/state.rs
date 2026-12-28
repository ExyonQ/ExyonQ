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
//! FIX-07 (BUG-08/09/10): durable, transactional control-API state.
//!
//! # On-disk contract
//!
//! The canonical configuration (`EXYONQ_CONFIG`) is the operator-managed,
//! read-only base. The control API never rewrites it: under the hardened
//! systemd unit `/etc/exyonq` is `ReadOnlyPaths`. Every API mutation is staged
//! into a *managed effective config* inside the effective state directory, and
//! the runtime is asked to reload that path. The state directory also holds the
//! revision counter, the last-good backup and the transaction journal.
//!
//! Effective state directory resolution, in order:
//! 1. `EXYONQ_STATE_DIR` (explicit, absolute);
//! 2. `STATE_DIRECTORY` (systemd `StateDirectory=`; first entry);
//! 3. `/var/lib/exyonq` when the process can create and write it (the hardened
//!    production placement);
//! 4. the canonical config directory (dev / non-root fallback).
//!
//! Files are keyed by a non-cryptographic FNV-1a tag of the canonical config
//! path so several independent ExyonQ instances can share one state directory
//! without sharing a lock or a revision counter.
//!
//! # Durability model
//!
//! Writes are `write tmp -> fsync(file) -> rename -> fsync(parent)`. The
//! transaction journal is embedded in the same state document as the revision
//! counter, so the *commit point* is a single atomic replace of that document
//! after a successful reload. Before the commit point a crash is rolled back
//! from the last-good backup; after it the change is durable as far as the
//! filesystem reports. `fsync` orders data against a crash of the process and
//! of the kernel; it is not a power-loss guarantee for the underlying device,
//! so no claim beyond "fsync acknowledged" is made here.
use crate::error::CtrlError;
use serde::{Deserialize, Serialize};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

/// Production placement under the hardened unit (`StateDirectory=exyonq`).
pub const DEFAULT_STATE_DIR: &str = "/var/lib/exyonq";
/// Environment variable that overrides the state directory explicitly.
pub const STATE_DIR_ENV: &str = "EXYONQ_STATE_DIR";
/// systemd list variable populated by `StateDirectory=`.
pub const STATE_DIRECTORY_ENV: &str = "STATE_DIRECTORY";

/// Directory mode: owner rwx, intentional group r-x (never group-writable).
const STATE_DIR_MODE: u32 = 0o750;
/// Every state artifact is owner-only. No group-readable state is produced:
/// `0640` is only acceptable for operator-declared configuration, not for the
/// managed state this module owns.
const STATE_FILE_MODE: u32 = 0o600;
const STATE_DOCUMENT_VERSION: u32 = 1;
const MAX_STATE_BYTES: u64 = 4 * 1024 * 1024;
/// Rollback snapshots retained; older ones are pruned after a commit.
const SNAPSHOT_KEEP: u64 = 20;

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

fn state_error(message: impl Into<String>) -> CtrlError {
    CtrlError::State(message.into())
}

fn io_state_error(context: &str, err: io::Error) -> CtrlError {
    state_error(format!("{context}: {err}"))
}

/// 64-bit FNV-1a. Used for change detection (base config edited on disk) and
/// for stable per-config file names, never as a security boundary.
pub fn fingerprint(bytes: &[u8]) -> String {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in bytes {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    format!("{hash:016x}")
}

/// Resolve the effective state directory for `config_path`.
pub fn resolve_state_dir(
    config_path: &Path,
    explicit: Option<&Path>,
) -> Result<PathBuf, CtrlError> {
    let state_directory = std::env::var_os(STATE_DIRECTORY_ENV);
    resolve_state_dir_with(
        config_path,
        explicit,
        state_directory.as_deref(),
        default_state_dir_usable,
    )
}

fn resolve_state_dir_with(
    config_path: &Path,
    explicit: Option<&Path>,
    state_directory: Option<&std::ffi::OsStr>,
    default_usable: impl FnOnce() -> bool,
) -> Result<PathBuf, CtrlError> {
    if let Some(dir) = explicit {
        return validate_explicit_dir(dir, STATE_DIR_ENV);
    }
    if let Some(raw) = state_directory {
        let text = raw.to_string_lossy();
        let first = text
            .split(':')
            .find(|entry| !entry.is_empty())
            .ok_or_else(|| state_error(format!("{STATE_DIRECTORY_ENV} is empty")))?;
        return validate_explicit_dir(Path::new(first), STATE_DIRECTORY_ENV);
    }
    if default_usable() {
        return Ok(PathBuf::from(DEFAULT_STATE_DIR));
    }
    let parent = config_path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    Ok(parent.to_path_buf())
}

fn validate_explicit_dir(dir: &Path, source: &str) -> Result<PathBuf, CtrlError> {
    if dir.as_os_str().is_empty() {
        return Err(state_error(format!("{source} is empty")));
    }
    if !dir.is_absolute() {
        return Err(state_error(format!(
            "{source} must be an absolute path, got {}",
            dir.display()
        )));
    }
    Ok(dir.to_path_buf())
}

/// The production state directory is usable when this process can create it or
/// write into it. A non-root process normally gets `EACCES` here and falls back
/// to the config-adjacent directory.
fn default_state_dir_usable() -> bool {
    let dir = Path::new(DEFAULT_STATE_DIR);
    match fs::symlink_metadata(dir) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.is_dir() => return false,
        Ok(_) => {}
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            if fs::create_dir_all(dir).is_err() {
                return false;
            }
            let _ = fs::set_permissions(dir, fs::Permissions::from_mode(STATE_DIR_MODE));
        }
        Err(_) => return false,
    }
    probe_writable(dir)
}

fn probe_writable(dir: &Path) -> bool {
    let probe = dir.join(format!(".exyonq-probe-{}", std::process::id()));
    match OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(STATE_FILE_MODE)
        .open(&probe)
    {
        Ok(file) => {
            drop(file);
            let _ = fs::remove_file(&probe);
            true
        }
        Err(_) => false,
    }
}

/// A transaction phase persisted in the state document.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Stage {
    /// Journal written, effective config not yet replaced.
    Staged,
    /// Effective config replaced, reload outcome not yet committed.
    ReloadPending,
}

/// Journal entry for an in-flight transaction. Present only between the first
/// journal write and the commit point.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Journal {
    pub tx: u64,
    pub started_unix_ms: u64,
    pub stage: Stage,
    pub revision_before: u64,
    pub config_file: String,
    pub config_fingerprint_before: String,
    pub backup_file: String,
    pub backup_fingerprint: String,
}

/// Committed control-API state. The revision counter and the journal share one
/// document, so a single atomic replace is the commit point.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StateDocument {
    #[serde(default = "state_document_version")]
    pub version: u32,
    #[serde(default)]
    pub revision: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_fingerprint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub journal: Option<Journal>,
}

fn state_document_version() -> u32 {
    STATE_DOCUMENT_VERSION
}

impl Default for StateDocument {
    fn default() -> Self {
        Self {
            version: STATE_DOCUMENT_VERSION,
            revision: 0,
            base_fingerprint: None,
            journal: None,
        }
    }
}

/// Result of opening the state store.
#[derive(Debug, Clone)]
pub struct Recovery {
    /// A journal from a previous process was rolled back.
    pub recovered_tx: Option<u64>,
    /// The managed effective config was rebuilt from the canonical base because
    /// the operator changed the base (or it went missing).
    pub rebased: bool,
    /// Committed API state differs from the canonical base, so the live
    /// generation must be reloaded from the effective config.
    pub needs_reload: bool,
}

/// Non-blocking cross-process lock held for one `stage -> reload -> commit`.
pub struct StateLock {
    _file: File,
}

/// Durable state store rooted at the effective state directory.
#[derive(Debug, Clone)]
pub struct StateStore {
    state_dir: PathBuf,
    canonical_config: PathBuf,
    key: String,
}

impl StateStore {
    /// Open (creating it when needed), validate and recover the state directory
    /// for `config_path`. The caller must already hold [`Self::lock`] when it
    /// intends to mutate; this method recovers on its own with the lock held.
    pub fn open(config_path: &Path, explicit_state_dir: Option<&Path>) -> Result<Self, CtrlError> {
        let canonical_config = fs::canonicalize(config_path)
            .map_err(|err| io_state_error("canonical config is not readable", err))?;
        if !canonical_config.is_file() {
            return Err(state_error("canonical config is not a regular file"));
        }
        let state_dir = resolve_state_dir(&canonical_config, explicit_state_dir)?;
        ensure_state_dir(&state_dir)?;
        let state_dir = fs::canonicalize(&state_dir)
            .map_err(|err| io_state_error("state directory is not accessible", err))?;
        let key = fingerprint(canonical_config.as_os_str().as_encoded_bytes());
        Ok(Self {
            state_dir,
            canonical_config,
            key,
        })
    }

    pub fn state_dir(&self) -> &Path {
        &self.state_dir
    }

    pub fn canonical_config(&self) -> &Path {
        &self.canonical_config
    }

    /// Managed effective config path, always inside the state directory.
    pub fn effective_path(&self) -> PathBuf {
        self.state_dir
            .join(format!("control-api-{}.effective.toml", self.key))
    }

    /// ADM-04 backup storage. The directory is private to the service user;
    /// backup documents are owner-only and never contain private keys/tokens.
    pub fn backup_dir(&self) -> PathBuf {
        self.state_dir.join("backups")
    }

    fn ensure_backup_dir(&self) -> Result<PathBuf, CtrlError> {
        let dir = self.backup_dir();
        match fs::symlink_metadata(&dir) {
            Ok(meta) if meta.file_type().is_symlink() || !meta.is_dir() => {
                return Err(state_error("backup directory is not a directory"))
            }
            Ok(_) => {}
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                fs::create_dir(&dir)
                    .map_err(|err| io_state_error("backup directory creation", err))?;
                fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))
                    .map_err(|err| io_state_error("backup directory permissions", err))?;
            }
            Err(err) => return Err(io_state_error("backup directory metadata", err)),
        }
        Ok(dir)
    }

    pub fn write_backup_document(&self, id: &str, bytes: &[u8]) -> Result<PathBuf, CtrlError> {
        crate::backup::validate_id(id)?;
        if bytes.len() as u64 > crate::backup::MAX_BACKUP_BYTES {
            return Err(CtrlError::BadRequest(
                "backup exceeds the size limit".to_owned(),
            ));
        }
        let dir = self.ensure_backup_dir()?;
        let name = format!("{id}.json");
        if dir.join(&name).exists() {
            return Err(CtrlError::Conflict("backup id already exists".to_owned()));
        }
        atomic_write(&dir, &name, bytes, STATE_FILE_MODE)
    }

    pub fn read_backup_document(&self, id: &str) -> Result<Vec<u8>, CtrlError> {
        crate::backup::validate_id(id)?;
        let path = self.backup_dir().join(format!("{id}.json"));
        match fs::symlink_metadata(&path) {
            Ok(_) => {}
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Err(CtrlError::NotFound),
            Err(err) => return Err(io_state_error("backup metadata", err)),
        }
        read_bounded(&path, crate::backup::MAX_BACKUP_BYTES)
    }

    pub fn delete_backup_document(&self, id: &str) -> Result<(), CtrlError> {
        crate::backup::validate_id(id)?;
        let path = self.backup_dir().join(format!("{id}.json"));
        reject_symlink(&path)?;
        match fs::remove_file(&path) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == io::ErrorKind::NotFound => Err(CtrlError::NotFound),
            Err(err) => Err(io_state_error("backup delete", err)),
        }
    }

    pub fn list_backup_ids(&self) -> Result<Vec<String>, CtrlError> {
        let dir = self.backup_dir();
        let entries = match fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(err) => return Err(io_state_error("backup directory read", err)),
        };
        let mut ids = Vec::new();
        for entry in entries {
            let entry = entry.map_err(|err| io_state_error("backup entry", err))?;
            let name = entry.file_name();
            let name = name.to_string_lossy();
            let Some(id) = name.strip_suffix(".json") else {
                continue;
            };
            if crate::backup::validate_id(id).is_ok() {
                ids.push(id.to_owned());
            }
        }
        ids.sort();
        Ok(ids)
    }

    pub fn state_path(&self) -> PathBuf {
        self.state_dir
            .join(format!("control-api-{}.json", self.key))
    }

    pub fn lock_path(&self) -> PathBuf {
        self.state_dir
            .join(format!("control-api-{}.lock", self.key))
    }

    fn backup_name(&self) -> String {
        format!("control-api-{}.backup.toml", self.key)
    }

    fn config_name(&self) -> String {
        format!("control-api-{}.effective.toml", self.key)
    }

    /// Take the non-blocking cross-process lock. Contention is reported as a
    /// conflict, never silently serialized or ignored.
    pub fn lock(&self) -> Result<StateLock, CtrlError> {
        let path = self.lock_path();
        reject_symlink(&path)?;
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .mode(STATE_FILE_MODE)
            .truncate(false)
            .open(&path)
            .map_err(|err| io_state_error("state lock file cannot be opened", err))?;
        file.set_permissions(fs::Permissions::from_mode(STATE_FILE_MODE))
            .map_err(|err| io_state_error("state lock file permissions", err))?;
        use std::os::fd::AsRawFd;
        match exyonq_linux_ffi::try_flock_exclusive(file.as_raw_fd())
            .map_err(|err| io_state_error("state lock flock", err))?
        {
            true => Ok(StateLock { _file: file }),
            false => Err(CtrlError::StateBusy),
        }
    }

    pub fn load_state(&self) -> Result<StateDocument, CtrlError> {
        let path = self.state_path();
        match fs::symlink_metadata(&path) {
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                return Ok(StateDocument::default())
            }
            Err(err) => return Err(io_state_error("state document metadata", err)),
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(state_error(format!(
                    "refusing symlinked state document {}",
                    path.display()
                )))
            }
            Ok(meta) if !meta.is_file() => {
                return Err(state_error(format!(
                    "state document {} is not a regular file",
                    path.display()
                )))
            }
            Ok(_) => {}
        }
        let bytes = read_bounded(&path, MAX_STATE_BYTES)?;
        serde_json::from_slice(&bytes).map_err(|err| {
            state_error(format!(
                "state document {} is corrupt: {err}",
                path.display()
            ))
        })
    }

    fn persist_state(&self, state: &StateDocument) -> Result<(), CtrlError> {
        let bytes = serde_json::to_vec_pretty(state)?;
        atomic_write(
            &self.state_dir,
            &format!("control-api-{}.json", self.key),
            &bytes,
            STATE_FILE_MODE,
        )
        .map(|_| ())
    }

    /// Effective config contents. The file must exist after [`Self::open`].
    pub fn load_effective(&self) -> Result<String, CtrlError> {
        let path = self.effective_path();
        let bytes = read_bounded(&path, MAX_STATE_BYTES).map_err(|err| match err {
            CtrlError::Io(source) if source.kind() == io::ErrorKind::NotFound => {
                state_error("managed effective config is missing")
            }
            other => other,
        })?;
        String::from_utf8(bytes)
            .map_err(|_| state_error("managed effective config is not valid UTF-8"))
    }

    pub fn effective_fingerprint(&self) -> Result<String, CtrlError> {
        self.load_effective()
            .map(|text| fingerprint(text.as_bytes()))
    }

    /// Read the operator-managed base config exactly as stored.
    fn load_canonical(&self) -> Result<String, CtrlError> {
        let bytes = read_bounded(&self.canonical_config, MAX_STATE_BYTES)?;
        String::from_utf8(bytes).map_err(|_| state_error("canonical config is not valid UTF-8"))
    }

    pub fn canonical_fingerprint(&self) -> Result<String, CtrlError> {
        self.load_canonical()
            .map(|text| fingerprint(text.as_bytes()))
    }

    /// Initialise/recover the store: roll back an interrupted transaction,
    /// (re)build the effective config from the base and detect whether the live
    /// generation must be reloaded from committed API state.
    ///
    /// The caller must hold [`Self::lock`].
    pub fn recover_and_sync(&self) -> Result<Recovery, CtrlError> {
        let mut state = self.load_state()?;
        let recovered_tx = match state.journal.clone() {
            Some(journal) => {
                self.rollback(&journal)?;
                state = self.load_state()?;
                Some(journal.tx)
            }
            None => None,
        };

        let canonical_text = self.load_canonical()?;
        let canonical_fp = fingerprint(canonical_text.as_bytes());
        let mut changed = false;
        if state.version != STATE_DOCUMENT_VERSION {
            state.version = STATE_DOCUMENT_VERSION;
            changed = true;
        }
        let effective_exists = match fs::symlink_metadata(self.effective_path()) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(state_error("refusing symlinked managed effective config"));
                }
                meta.is_file()
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => false,
            Err(err) => return Err(io_state_error("managed effective config metadata", err)),
        };

        let mut rebased = false;
        match state.base_fingerprint.as_deref() {
            Some(base) if base == canonical_fp && effective_exists => {}
            Some(base) if base == canonical_fp => {
                // The managed file vanished: rebuild it from the base. Committed
                // API mutations are lost, so fail closed instead of pretending
                // the state is intact.
                return Err(state_error(
                    "managed effective config is missing while committed state expects it; \
                     restore it from the state directory backup or restart with the base config",
                ));
            }
            _ => {
                // First run, operator edited the base, or state was reset. The
                // base wins; committed API mutations from an older base are
                // dropped and the effective config is rebuilt.
                let effective = canonical_to_effective(&canonical_text, &self.canonical_config)?;
                atomic_write(
                    &self.state_dir,
                    &self.config_name(),
                    effective.as_bytes(),
                    STATE_FILE_MODE,
                )?;
                state.base_fingerprint = Some(canonical_fp.clone());
                state.journal = None;
                if state.revision == 0 {
                    if let Some(legacy) = self.legacy_revision()? {
                        state.revision = legacy;
                    }
                }
                rebased = true;
                changed = true;
                if state.revision > 0 {
                    tracing::warn!(
                        state_dir = %self.state_dir.display(),
                        "control api: canonical config changed on disk; managed state rebased \
                         from the base and previous API-applied mutations were dropped"
                    );
                }
            }
        }
        if changed {
            self.persist_state(&state)?;
        }
        let effective_fp = self.effective_fingerprint()?;
        Ok(Recovery {
            recovered_tx,
            rebased,
            needs_reload: effective_fp != canonical_fp,
        })
    }

    /// Import the revision of the pre-FIX-07 adjacent state file once.
    fn legacy_revision(&self) -> Result<Option<u64>, CtrlError> {
        let mut name = self.canonical_config.as_os_str().to_owned();
        name.push(".control-api-state.json");
        let legacy = PathBuf::from(name);
        match fs::symlink_metadata(&legacy) {
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(err) => Err(io_state_error("legacy state metadata", err)),
            Ok(meta) if meta.file_type().is_symlink() || !meta.is_file() => Ok(None),
            Ok(_) => {
                let bytes = read_bounded(&legacy, MAX_STATE_BYTES)?;
                #[derive(Deserialize)]
                struct Legacy {
                    #[serde(default)]
                    revision: u64,
                }
                match serde_json::from_slice::<Legacy>(&bytes) {
                    Ok(legacy) => Ok(Some(legacy.revision)),
                    Err(_) => Ok(None),
                }
            }
        }
    }

    /// Begin a transaction: persist the journal, then write the last-good
    /// backup. Both are `fsync`ed before the effective config is replaced.
    pub fn begin(&self, current_effective: &str) -> Result<Journal, CtrlError> {
        let state = self.load_state()?;
        if let Some(journal) = state.journal {
            return Err(state_error(format!(
                "unfinished control api transaction {} is still journaled",
                journal.tx
            )));
        }
        let backup_name = self.backup_name();
        atomic_write(
            &self.state_dir,
            &backup_name,
            current_effective.as_bytes(),
            STATE_FILE_MODE,
        )?;
        let journal = Journal {
            tx: next_tx_id(),
            started_unix_ms: unix_ms(),
            stage: Stage::Staged,
            revision_before: state.revision,
            config_file: self.config_name(),
            config_fingerprint_before: fingerprint(current_effective.as_bytes()),
            backup_file: backup_name,
            backup_fingerprint: fingerprint(current_effective.as_bytes()),
        };
        let mut journaled = state;
        journaled.journal = Some(journal.clone());
        self.persist_state(&journaled)?;
        Ok(journal)
    }

    /// Record that the effective config has been replaced and a reload is in
    /// flight. A crash from here on is rolled back at startup.
    pub fn mark_reload_pending(&self, journal: &Journal) -> Result<(), CtrlError> {
        let mut state = self.load_state()?;
        let mut pending = journal.clone();
        pending.stage = Stage::ReloadPending;
        state.journal = Some(pending);
        self.persist_state(&state)
    }

    /// Atomically replace the managed effective config.
    pub fn write_effective(&self, contents: &str) -> Result<(), CtrlError> {
        atomic_write(
            &self.state_dir,
            &self.config_name(),
            contents.as_bytes(),
            STATE_FILE_MODE,
        )
        .map(|_| ())
    }

    /// Commit point: clear the journal and publish the next revision in one
    /// atomic, `fsync`ed replace.
    /// Durable snapshot of a committed revision, used by rollback. Snapshots
    /// are owner-only and bounded by [`SNAPSHOT_KEEP`].
    pub fn save_snapshot(&self, revision: u64, contents: &str) -> Result<(), CtrlError> {
        let name = self.snapshot_name(revision);
        atomic_write(&self.state_dir, &name, contents.as_bytes(), STATE_FILE_MODE)?;
        self.prune_snapshots(revision)
    }

    pub fn load_snapshot(&self, revision: u64) -> Result<String, CtrlError> {
        let path = self.state_dir.join(self.snapshot_name(revision));
        let bytes = read_bounded(&path, MAX_STATE_BYTES).map_err(|err| match err {
            CtrlError::Io(source) if source.kind() == io::ErrorKind::NotFound => {
                state_error(format!("no configuration snapshot for revision {revision}"))
            }
            other => other,
        })?;
        String::from_utf8(bytes)
            .map_err(|_| state_error("configuration snapshot is not valid UTF-8"))
    }

    fn snapshot_name(&self, revision: u64) -> String {
        format!("control-api-{}.rev-{revision:020}.toml", self.key)
    }

    fn prune_snapshots(&self, current: u64) -> Result<(), CtrlError> {
        let prefix = format!("control-api-{}.rev-", self.key);
        let entries = fs::read_dir(&self.state_dir)
            .map_err(|err| io_state_error("snapshot directory read", err))?;
        let mut revisions = Vec::new();
        for entry in entries {
            let entry = entry.map_err(|err| io_state_error("snapshot entry", err))?;
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if let Some(rest) = name.strip_prefix(&prefix) {
                if let Some(rev) = rest.strip_suffix(".toml") {
                    if let Ok(rev) = rev.parse::<u64>() {
                        revisions.push(rev);
                    }
                }
            }
        }
        revisions.sort_unstable();
        let keep_from = current.saturating_sub(SNAPSHOT_KEEP.saturating_sub(1));
        for rev in revisions.into_iter().filter(|rev| *rev < keep_from) {
            let _ = fs::remove_file(self.state_dir.join(self.snapshot_name(rev)));
        }
        Ok(())
    }

    /// Owner-only certificate material under `<state>/certificates`. The key
    /// is written with mode 0600 by `atomic_write`; the directory is 0700.
    pub fn write_certificate_material(
        &self,
        name: &str,
        bytes: &[u8],
    ) -> Result<PathBuf, CtrlError> {
        validate_file_name(name)?;
        let dir = self.state_dir.join("certificates");
        match fs::symlink_metadata(&dir) {
            Ok(meta) if meta.file_type().is_symlink() || !meta.is_dir() => {
                return Err(state_error(
                    "certificate material directory is not a directory",
                ))
            }
            Ok(_) => {}
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                fs::create_dir(&dir)
                    .map_err(|err| io_state_error("certificate material directory", err))?;
                fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))
                    .map_err(|err| io_state_error("certificate material permissions", err))?;
            }
            Err(err) => return Err(io_state_error("certificate material metadata", err)),
        }
        atomic_write(&dir, name, bytes, STATE_FILE_MODE)
    }

    pub fn certificate_material_path(&self, name: &str) -> Result<PathBuf, CtrlError> {
        validate_file_name(name)?;
        Ok(self.state_dir.join("certificates").join(name))
    }

    /// Persist a small owner-only JSON document (job registry) atomically.
    pub fn write_private_json(&self, name: &str, bytes: &[u8]) -> Result<(), CtrlError> {
        atomic_write(&self.state_dir, name, bytes, STATE_FILE_MODE).map(|_| ())
    }

    pub fn read_private_json(&self, name: &str) -> Result<Option<Vec<u8>>, CtrlError> {
        let path = self.state_dir.join(name);
        match read_bounded(&path, MAX_STATE_BYTES) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(CtrlError::Io(source)) if source.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(err) => Err(err),
        }
    }

    pub fn commit(&self, revision_after: u64) -> Result<(), CtrlError> {
        let mut state = self.load_state()?;
        state.journal = None;
        state.revision = revision_after;
        self.persist_state(&state)
    }

    /// Roll the effective config back to the journal's last-good backup and
    /// clear the journal. Used for reload rejection and for startup recovery.
    pub fn rollback(&self, journal: &Journal) -> Result<(), CtrlError> {
        validate_file_name(&journal.backup_file)?;
        validate_file_name(&journal.config_file)?;
        let backup_path = self.state_dir.join(&journal.backup_file);
        let backup = read_bounded(&backup_path, MAX_STATE_BYTES)?;
        if fingerprint(&backup) != journal.backup_fingerprint {
            return Err(state_error(format!(
                "control api backup {} does not match the journal fingerprint",
                backup_path.display()
            )));
        }
        atomic_write(
            &self.state_dir,
            &journal.config_file,
            &backup,
            STATE_FILE_MODE,
        )?;
        let mut state = self.load_state()?;
        state.journal = None;
        state.revision = journal.revision_before;
        self.persist_state(&state)
    }
}

fn next_tx_id() -> u64 {
    unix_ms()
        .wrapping_mul(1_000_000)
        .wrapping_add(u64::from(std::process::id()))
}

fn unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_millis().min(u128::from(u64::MAX)) as u64)
        .unwrap_or(0)
}

fn ensure_state_dir(dir: &Path) -> Result<(), CtrlError> {
    match fs::symlink_metadata(dir) {
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(state_error(format!(
                "state directory {} is a symlink",
                dir.display()
            )))
        }
        Ok(meta) if !meta.is_dir() => {
            return Err(state_error(format!(
                "state directory {} is not a directory",
                dir.display()
            )))
        }
        Ok(meta) => {
            let mode = meta.permissions().mode();
            if mode & 0o022 != 0 {
                return Err(state_error(format!(
                    "state directory {} is group/world-writable (mode {:o})",
                    dir.display(),
                    mode & 0o7777
                )));
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            fs::create_dir_all(dir)
                .map_err(|err| io_state_error("state directory creation", err))?;
            fs::set_permissions(dir, fs::Permissions::from_mode(STATE_DIR_MODE))
                .map_err(|err| io_state_error("state directory permissions", err))?;
        }
        Err(err) => return Err(io_state_error("state directory metadata", err)),
    }
    if !probe_writable(dir) {
        return Err(state_error(format!(
            "state directory {} is not writable by this process",
            dir.display()
        )));
    }
    Ok(())
}

/// Rebuild the effective config from the canonical base. Relative `include`
/// paths are made absolute so the managed copy keeps resolving fragments that
/// stay next to the read-only base.
pub fn canonical_to_effective(canonical: &str, canonical_path: &Path) -> Result<String, CtrlError> {
    let Ok(mut value) = toml::from_str::<toml::Value>(canonical) else {
        // Let the reload path report the parse error with its own context.
        return Ok(canonical.to_owned());
    };
    let Some(table) = value.as_table_mut() else {
        return Ok(canonical.to_owned());
    };
    if !table.contains_key("include") {
        return Ok(canonical.to_owned());
    }
    let base = canonical_path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let rewrite = |entry: &str| -> String {
        let path = Path::new(entry);
        if path.is_absolute() {
            entry.to_owned()
        } else {
            base.join(path).to_string_lossy().into_owned()
        }
    };
    match table.get_mut("include") {
        Some(toml::Value::String(entry)) => *entry = rewrite(entry),
        Some(toml::Value::Array(entries)) => {
            for entry in entries {
                if let toml::Value::String(raw) = entry {
                    *raw = rewrite(raw);
                }
            }
        }
        _ => {}
    }
    toml::to_string_pretty(&value)
        .map_err(|err| state_error(format!("managed effective config serialization: {err}")))
}

fn validate_file_name(name: &str) -> Result<(), CtrlError> {
    let mut components = Path::new(name).components();
    match (components.next(), components.next()) {
        (Some(Component::Normal(_)), None) => Ok(()),
        _ => Err(state_error(format!("invalid state file name {name:?}"))),
    }
}

fn reject_symlink(path: &Path) -> Result<(), CtrlError> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => Err(state_error(format!(
            "refusing symlink at {}",
            path.display()
        ))),
        Ok(_) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(io_state_error("state path metadata", err)),
    }
}

/// `write tmp -> fsync(file) -> rename -> fsync(parent)` inside `dir`.
fn atomic_write(dir: &Path, name: &str, bytes: &[u8], mode: u32) -> Result<PathBuf, CtrlError> {
    validate_file_name(name)?;
    let target = dir.join(name);
    reject_symlink(&target)?;
    let tmp = dir.join(format!(
        ".{name}.tmp.{}.{}",
        std::process::id(),
        TMP_COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    // A leftover tmp path from a previous crash is removed first; `remove_file`
    // unlinks a symlink itself and never follows it.
    match fs::symlink_metadata(&tmp) {
        Ok(_) => {
            fs::remove_file(&tmp).map_err(|err| io_state_error("stale temp cleanup", err))?;
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(io_state_error("temp path metadata", err)),
    }
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(&tmp)
        .map_err(|err| io_state_error("state temp file creation", err))?;
    if let Err(err) = file.write_all(bytes) {
        drop(file);
        let _ = fs::remove_file(&tmp);
        return Err(io_state_error("state temp file write", err));
    }
    if let Err(err) = file.sync_all() {
        drop(file);
        let _ = fs::remove_file(&tmp);
        return Err(io_state_error("state temp file fsync", err));
    }
    drop(file);
    fs::set_permissions(&tmp, fs::Permissions::from_mode(mode))
        .map_err(|err| io_state_error("state temp file permissions", err))?;
    if let Err(err) = fs::rename(&tmp, &target) {
        let _ = fs::remove_file(&tmp);
        return Err(io_state_error("state rename", err));
    }
    sync_dir(dir)?;
    Ok(target)
}

fn sync_dir(dir: &Path) -> Result<(), CtrlError> {
    let handle = File::open(dir).map_err(|err| io_state_error("state directory open", err))?;
    match handle.sync_all() {
        Ok(()) => Ok(()),
        // Some filesystems (and macOS for directory handles) reject fsync on a
        // directory. The rename is still atomic there; do not fabricate a
        // durability claim beyond what the platform acknowledges.
        Err(err)
            if matches!(
                err.kind(),
                io::ErrorKind::InvalidInput | io::ErrorKind::Unsupported
            ) =>
        {
            Ok(())
        }
        Err(err) => Err(io_state_error("state directory fsync", err)),
    }
}

fn read_bounded(path: &Path, max: u64) -> Result<Vec<u8>, CtrlError> {
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() {
        return Err(state_error(format!(
            "refusing symlinked state file {}",
            path.display()
        )));
    }
    if !meta.is_file() {
        return Err(state_error(format!(
            "state file {} is not a regular file",
            path.display()
        )));
    }
    if meta.len() > max {
        return Err(state_error(format!(
            "state file {} exceeds {max} bytes",
            path.display()
        )));
    }
    let handle = File::open(path)?;
    let mut bytes = Vec::with_capacity(meta.len().min(64 * 1024) as usize);
    io::BufReader::new(handle)
        .take(max.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|err| io_state_error("state file read", err))?;
    if bytes.len() as u64 > max {
        return Err(state_error(format!(
            "state file {} grew past {max} bytes",
            path.display()
        )));
    }
    Ok(bytes)
}

/// DEVELOPMENT_AID: deterministic crash points for the real-process E2E.
///
/// `EXYONQ_CONTROL_API_TEST_HOLD=after_config_write,before_commit` makes the
/// transaction signal a marker file in `EXYONQ_CONTROL_API_TEST_HOLD_DIR` and
/// then hold, so the E2E can `SIGKILL` the process at an exact phase. Unset in
/// production, where every phase is a no-op.
#[doc(hidden)]
pub mod test_hooks {
    use std::path::PathBuf;
    use std::time::Duration;

    const HOLD_ENV: &str = "EXYONQ_CONTROL_API_TEST_HOLD";
    const HOLD_DIR_ENV: &str = "EXYONQ_CONTROL_API_TEST_HOLD_DIR";
    const HOLD_MS_ENV: &str = "EXYONQ_CONTROL_API_TEST_HOLD_MS";

    pub async fn hold(phase: &str) {
        let Ok(phases) = std::env::var(HOLD_ENV) else {
            return;
        };
        if !phases.split(',').any(|entry| entry.trim() == phase) {
            return;
        }
        let dir = std::env::var_os(HOLD_DIR_ENV)
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir);
        let _ = std::fs::write(dir.join(format!("hold-{phase}")), b"ready");
        // Bounded so a stray environment variable cannot hang the process
        // forever. The E2E uses a short value for cancellation and a longer
        // one for SIGKILL recovery.
        let total_ms = std::env::var(HOLD_MS_ENV)
            .ok()
            .and_then(|raw| raw.parse::<u64>().ok())
            .unwrap_or(120_000)
            .min(300_000);
        tokio::time::sleep(Duration::from_millis(total_ms)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering as AtomicOrdering};

    static DIR_COUNTER: AtomicU32 = AtomicU32::new(0);

    const BASE: &str = r#"config_version = 1

[[server]]
listen = "127.0.0.1:8080"
routes = ["site"]

[[route]]
name = "site"
match = { path = "/" }
root = "/srv/site"
"#;

    struct Fixture {
        root: PathBuf,
        config: PathBuf,
        state: PathBuf,
    }

    impl Fixture {
        fn new(name: &str) -> Self {
            let stamp = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos();
            let root = std::env::temp_dir().join(format!(
                "exyonq-state-{name}-{}-{}-{}",
                std::process::id(),
                stamp,
                DIR_COUNTER.fetch_add(1, AtomicOrdering::Relaxed)
            ));
            fs::create_dir_all(&root).expect("root");
            let config = root.join("config.toml");
            fs::write(&config, BASE).expect("config");
            let state = root.join("state");
            Self {
                root,
                config,
                state,
            }
        }

        fn open(&self) -> StateStore {
            StateStore::open(&self.config, Some(&self.state)).expect("open state store")
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    fn mode_of(path: &Path) -> u32 {
        fs::metadata(path).expect("metadata").permissions().mode() & 0o7777
    }

    #[test]
    fn explicit_state_dir_is_created_with_owner_only_modes() {
        let fixture = Fixture::new("modes");
        let store = fixture.open();
        let lock = store.lock().expect("lock");
        let recovery = store.recover_and_sync().expect("sync");
        assert_eq!(recovery.recovered_tx, None);
        assert!(!recovery.needs_reload);
        drop(lock);

        assert_eq!(mode_of(&fixture.state), STATE_DIR_MODE);
        assert_eq!(mode_of(&store.state_path()), STATE_FILE_MODE);
        assert_eq!(mode_of(&store.effective_path()), STATE_FILE_MODE);
        let state = store.load_state().expect("state");
        assert_eq!(state.revision, 0);
        assert!(state.base_fingerprint.is_some());
        assert!(store.load_effective().expect("effective").contains("site"));
    }

    #[test]
    fn state_dir_precedence_is_explicit_then_systemd_then_default_then_config_dir() {
        let config = Path::new("/etc/exyonq/config.toml");
        let explicit = Path::new("/srv/explicit");
        let systemd = std::ffi::OsStr::new("/srv/systemd:/srv/second");
        assert_eq!(
            resolve_state_dir_with(config, Some(explicit), Some(systemd), || true)
                .expect("explicit"),
            explicit
        );
        assert_eq!(
            resolve_state_dir_with(config, None, Some(systemd), || true).expect("systemd"),
            Path::new("/srv/systemd")
        );
        assert_eq!(
            resolve_state_dir_with(config, None, None, || true).expect("default"),
            Path::new(DEFAULT_STATE_DIR)
        );
        assert_eq!(
            resolve_state_dir_with(config, None, None, || false).expect("fallback"),
            Path::new("/etc/exyonq")
        );
        assert!(
            resolve_state_dir_with(config, Some(Path::new("relative")), None, || true).is_err()
        );
        assert!(
            resolve_state_dir_with(config, None, Some(std::ffi::OsStr::new(":")), || true).is_err()
        );
    }

    #[test]
    fn default_state_dir_requires_absolute_explicit_override() {
        let fixture = Fixture::new("relative");
        let err = StateStore::open(&fixture.config, Some(Path::new("relative/state")));
        assert!(matches!(err, Err(CtrlError::State(_))));
    }

    #[test]
    fn committed_state_survives_reopen_and_requests_reload() {
        let fixture = Fixture::new("restore");
        let store = fixture.open();
        let lock = store.lock().expect("lock");
        store.recover_and_sync().expect("sync");
        let current = store.load_effective().expect("effective");
        let journal = store.begin(&current).expect("begin");
        store
            .write_effective(&current.replace("/srv/site", "/srv/committed"))
            .expect("write");
        store.mark_reload_pending(&journal).expect("pending");
        store.commit(1).expect("commit");
        drop(lock);

        let reopened = fixture.open();
        let guard = reopened.lock().expect("lock");
        let recovery = reopened.recover_and_sync().expect("recover");
        assert_eq!(recovery.recovered_tx, None);
        assert!(recovery.needs_reload);
        assert!(reopened
            .load_effective()
            .expect("effective")
            .contains("/srv/committed"));
        assert_eq!(reopened.load_state().expect("state").revision, 1);
        drop(guard);
    }

    #[test]
    fn journal_rolls_back_an_interrupted_transaction_on_open() {
        let fixture = Fixture::new("rollback");
        let store = fixture.open();
        let lock = store.lock().expect("lock");
        store.recover_and_sync().expect("sync");
        let current = store.load_effective().expect("effective");
        let journal = store.begin(&current).expect("begin");
        store
            .write_effective(&current.replace("/srv/site", "/srv/half-written"))
            .expect("write");
        store.mark_reload_pending(&journal).expect("pending");
        drop(lock);

        // Simulate a crash between the config write and the commit point.
        let recovered = fixture.open();
        let guard = recovered.lock().expect("lock");
        let outcome = recovered.recover_and_sync().expect("recover");
        assert_eq!(outcome.recovered_tx, Some(journal.tx));
        assert!(!recovered
            .load_effective()
            .expect("effective")
            .contains("half-written"));
        let state = recovered.load_state().expect("state");
        assert_eq!(state.revision, 0);
        assert!(state.journal.is_none());
        drop(guard);
    }

    #[test]
    fn journal_rollback_keeps_previous_revision() {
        let fixture = Fixture::new("revision");
        let store = fixture.open();
        let lock = store.lock().expect("lock");
        store.recover_and_sync().expect("sync");
        let current = store.load_effective().expect("effective");
        let journal = store.begin(&current).expect("begin");
        store.write_effective(&current).expect("write");
        store.mark_reload_pending(&journal).expect("pending");
        store.commit(1).expect("commit");

        let current = store.load_effective().expect("effective");
        let journal = store.begin(&current).expect("begin");
        store
            .write_effective(&current.replace("/srv/site", "/srv/second"))
            .expect("write");
        store.mark_reload_pending(&journal).expect("pending");
        drop(lock);

        let recovered = fixture.open();
        let guard = recovered.lock().expect("lock");
        recovered.recover_and_sync().expect("recover");
        assert_eq!(recovered.load_state().expect("state").revision, 1);
        drop(guard);
    }

    #[test]
    fn canonical_base_change_rebuilds_effective_config() {
        let fixture = Fixture::new("rebase");
        let store = fixture.open();
        let lock = store.lock().expect("lock");
        store.recover_and_sync().expect("sync");
        let current = store.load_effective().expect("effective");
        let journal = store.begin(&current).expect("begin");
        store
            .write_effective(&current.replace("/srv/site", "/srv/api"))
            .expect("write");
        store.mark_reload_pending(&journal).expect("pending");
        store.commit(1).expect("commit");
        drop(lock);

        fs::write(&fixture.config, BASE.replace("/srv/site", "/srv/operator")).expect("edit base");
        let reopened = fixture.open();
        let guard = reopened.lock().expect("lock");
        let recovery = reopened.recover_and_sync().expect("recover");
        assert!(recovery.rebased);
        assert!(!recovery.needs_reload);
        let effective = reopened.load_effective().expect("effective");
        assert!(effective.contains("/srv/operator"));
        assert!(!effective.contains("/srv/api"));
        // Revision stays monotonic so an ETag is never reused for different
        // state.
        assert_eq!(reopened.load_state().expect("state").revision, 1);
        drop(guard);
    }

    #[test]
    fn corrupt_state_document_fails_closed() {
        let fixture = Fixture::new("corrupt");
        let store = fixture.open();
        let lock = store.lock().expect("lock");
        store.recover_and_sync().expect("sync");
        drop(lock);
        fs::write(store.state_path(), b"{not json").expect("corrupt state");
        let err = store.load_state().unwrap_err();
        assert!(matches!(err, CtrlError::State(ref message) if message.contains("corrupt")));
    }

    #[test]
    fn symlinked_state_file_is_rejected() {
        let fixture = Fixture::new("symlink-state");
        let store = fixture.open();
        let lock = store.lock().expect("lock");
        store.recover_and_sync().expect("sync");
        drop(lock);
        let victim = fixture.root.join("victim.json");
        fs::write(&victim, b"{\"revision\":99}").expect("victim");
        let _ = fs::remove_file(store.state_path());
        std::os::unix::fs::symlink(&victim, store.state_path()).expect("symlink");
        let err = store.load_state().unwrap_err();
        assert!(matches!(err, CtrlError::State(ref message) if message.contains("symlink")));
    }

    #[test]
    fn symlinked_effective_config_is_rejected() {
        let fixture = Fixture::new("symlink-effective");
        let store = fixture.open();
        let lock = store.lock().expect("lock");
        store.recover_and_sync().expect("sync");
        drop(lock);
        let victim = fixture.root.join("victim.toml");
        fs::write(&victim, BASE).expect("victim");
        let _ = fs::remove_file(store.effective_path());
        std::os::unix::fs::symlink(&victim, store.effective_path()).expect("symlink");
        let err = store.load_effective().unwrap_err();
        assert!(matches!(err, CtrlError::State(ref message) if message.contains("symlink")));
    }

    #[test]
    fn journal_file_names_cannot_escape_the_state_dir() {
        let fixture = Fixture::new("escape");
        let store = fixture.open();
        let lock = store.lock().expect("lock");
        store.recover_and_sync().expect("sync");
        let mut journal = store
            .begin(&store.load_effective().expect("effective"))
            .expect("begin");
        journal.backup_file = "../escape.toml".to_owned();
        let err = store.rollback(&journal).unwrap_err();
        assert!(matches!(err, CtrlError::State(_)));
        drop(lock);
    }

    #[test]
    fn second_lock_holder_is_rejected_with_conflict() {
        let fixture = Fixture::new("lock");
        let store = fixture.open();
        let lock = store.lock().expect("first lock");
        let second = store.lock();
        assert!(matches!(second, Err(CtrlError::StateBusy)));
        drop(lock);
        let third = store.lock().expect("lock released");
        drop(third);
    }

    #[test]
    fn write_failure_leaves_no_partial_file() {
        let fixture = Fixture::new("write-fail");
        let store = fixture.open();
        let lock = store.lock().expect("lock");
        store.recover_and_sync().expect("sync");
        drop(lock);
        // A directory occupies the target path: rename/creation must fail and
        // the previous effective config must survive untouched.
        let saved = store.load_effective().expect("effective");
        let target = store.effective_path();
        fs::remove_file(&target).expect("remove effective");
        fs::create_dir(&target).expect("blocking directory");
        let err = store.write_effective("config_version = 1\n");
        assert!(err.is_err(), "write into a directory must fail");
        assert!(store.load_effective().is_err());
        fs::remove_dir(&target).expect("remove blocking dir");
        store.write_effective(&saved).expect("restore");
        assert_eq!(store.load_effective().expect("effective"), saved);
    }

    #[test]
    fn read_only_state_dir_rejects_new_files() {
        // Root bypasses directory modes; skip honestly instead of faking a pass.
        let fixture = Fixture::new("ro");
        let store = fixture.open();
        let lock = store.lock().expect("lock");
        store.recover_and_sync().expect("sync");
        drop(lock);
        let original = mode_of(&fixture.state);
        fs::set_permissions(&fixture.state, fs::Permissions::from_mode(0o500))
            .expect("chmod read-only");
        let probe = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(fixture.state.join("probe"))
            .is_ok();
        let result = store.begin(&store.load_effective().expect("effective"));
        fs::set_permissions(&fixture.state, fs::Permissions::from_mode(original))
            .expect("restore mode");
        if probe {
            // Running as root or on a filesystem that ignores directory modes.
            return;
        }
        assert!(
            result.is_err(),
            "read-only state dir must fail the transaction"
        );
    }

    #[test]
    fn include_paths_are_absolutized_for_the_managed_copy() {
        let fixture = Fixture::new("include");
        let fragment = fixture.root.join("frag.toml");
        fs::write(
            &fragment,
            "[[route]]\nname = \"frag\"\nmatch = { path = \"/f\" }\nroot = \"/srv/f\"\n",
        )
        .expect("fragment");
        fs::write(
            &fixture.config,
            "config_version = 2\ninclude = [\"frag.toml\"]\n",
        )
        .expect("config");
        let store = fixture.open();
        let lock = store.lock().expect("lock");
        store.recover_and_sync().expect("sync");
        drop(lock);
        let effective = store.load_effective().expect("effective");
        assert!(
            effective.contains(&fragment.to_string_lossy().into_owned()),
            "{effective}"
        );
    }

    #[test]
    fn legacy_adjacent_revision_is_imported() {
        let fixture = Fixture::new("legacy");
        let mut legacy_name = fixture.config.as_os_str().to_owned();
        legacy_name.push(".control-api-state.json");
        fs::write(PathBuf::from(legacy_name), b"{\"revision\":7}").expect("legacy");
        let store = fixture.open();
        let lock = store.lock().expect("lock");
        store.recover_and_sync().expect("sync");
        assert_eq!(store.load_state().expect("state").revision, 7);
        drop(lock);
    }

    #[test]
    fn fingerprint_is_stable_and_detects_changes() {
        assert_eq!(fingerprint(b"a"), fingerprint(b"a"));
        assert_ne!(fingerprint(b"a"), fingerprint(b"b"));
        assert_eq!(fingerprint(b"a").len(), 16);
    }
}
