/*
 * Copyright 2026 Antonio Cantallops Alba
 * Licensed under the Apache License, Version 2.0.
 */
//! ADM-04 backups: a portable, integrity-checked snapshot of the managed
//! configuration. Private keys, token material and ACME account credentials
//! are deliberately excluded; see `BACKUP_FORMAT` documentation.

use crate::error::CtrlError;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const BACKUP_FORMAT: &str = "exyonq-backup-v1";
pub const MAX_BACKUP_BYTES: u64 = 8 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct BackupFile {
    pub path: String,
    pub sha256: String,
    pub contents: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct BackupDocument {
    pub format: String,
    pub id: String,
    pub created_unix_ms: u64,
    pub revision: u64,
    pub generation: u64,
    pub exyonq_version: String,
    /// Canonical operator configuration text (never rewritten by the API).
    pub canonical: BackupFile,
    /// Managed effective configuration text at creation time.
    pub effective: BackupFile,
    /// Human-readable inclusion/exclusion contract stored with the backup.
    pub includes: Vec<String>,
    pub excludes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BackupEntryView {
    pub path: String,
    pub sha256: String,
    pub bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BackupView {
    pub id: String,
    pub created_unix_ms: u64,
    pub revision: u64,
    pub generation: u64,
    pub exyonq_version: String,
    pub entries: Vec<BackupEntryView>,
    pub includes: Vec<String>,
    pub excludes: Vec<String>,
    pub bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BackupVerifyView {
    pub valid: bool,
    pub id: String,
    pub revision: u64,
    pub generation: u64,
    pub created_unix_ms: u64,
    pub entries: Vec<BackupEntryView>,
    pub checks: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BackupRestoreView {
    pub id: String,
    pub revision: u64,
    pub generation: u64,
    pub detail: String,
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn validate_id(id: &str) -> Result<(), CtrlError> {
    if id.is_empty()
        || id.len() > 64
        || !id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        return Err(CtrlError::BadRequest(
            "backup id must match [A-Za-z0-9_-]{1,64}".to_owned(),
        ));
    }
    Ok(())
}

fn file(path: &str, contents: String) -> BackupFile {
    BackupFile {
        path: path.to_owned(),
        sha256: sha256_hex(contents.as_bytes()),
        contents,
    }
}

impl BackupDocument {
    pub fn create(
        id: String,
        revision: u64,
        generation: u64,
        canonical_path: &str,
        canonical: String,
        effective_path: &str,
        effective: String,
    ) -> Self {
        Self {
            format: BACKUP_FORMAT.to_owned(),
            id,
            created_unix_ms: unix_ms(),
            revision,
            generation,
            exyonq_version: env!("CARGO_PKG_VERSION").to_owned(),
            canonical: file(canonical_path, canonical),
            effective: file(effective_path, effective),
            includes: vec![
                "canonical configuration TOML".to_owned(),
                "managed effective configuration TOML".to_owned(),
                "revision and generation metadata".to_owned(),
            ],
            excludes: vec![
                "token store, HMAC keys and bootstrap tokens".to_owned(),
                "TLS private keys and ACME account credentials".to_owned(),
                "access logs and audit records".to_owned(),
                "runtime certificate files and caches".to_owned(),
            ],
        }
    }

    pub fn verify(&self) -> Result<BackupVerifyView, CtrlError> {
        if self.format != BACKUP_FORMAT {
            return Err(CtrlError::BadRequest(format!(
                "unsupported backup format (expected {BACKUP_FORMAT})"
            )));
        }
        validate_id(&self.id)?;
        let mut checks = Vec::new();
        for entry in [&self.canonical, &self.effective] {
            if entry.path.is_empty() || entry.path.contains("..") {
                return Err(CtrlError::BadRequest(
                    "backup entry path is invalid".to_owned(),
                ));
            }
            let actual = sha256_hex(entry.contents.as_bytes());
            if actual != entry.sha256 {
                return Err(CtrlError::BadRequest(format!(
                    "backup entry {} failed its SHA-256 check",
                    entry.path
                )));
            }
            if entry.contents.len() as u64 > MAX_BACKUP_BYTES {
                return Err(CtrlError::BadRequest(
                    "backup entry exceeds the size limit".to_owned(),
                ));
            }
            exyonq_config_ir::AppConfig::parse_str(&entry.contents).map_err(|err| {
                CtrlError::BadRequest(format!(
                    "backup entry {} is not valid TOML: {err}",
                    entry.path
                ))
            })?;
            checks.push(format!("{} sha256 ok", entry.path));
        }
        if self.canonical.sha256 == self.effective.sha256 {
            checks.push("canonical and effective are identical".to_owned());
        } else {
            checks.push("canonical and effective are distinct".to_owned());
        }
        checks.push("no token, key or ACME credential entries".to_owned());
        Ok(BackupVerifyView {
            valid: true,
            id: self.id.clone(),
            revision: self.revision,
            generation: self.generation,
            created_unix_ms: self.created_unix_ms,
            entries: self.entries(),
            checks,
        })
    }

    pub fn entries(&self) -> Vec<BackupEntryView> {
        [&self.canonical, &self.effective]
            .into_iter()
            .map(|entry| BackupEntryView {
                path: entry.path.clone(),
                sha256: entry.sha256.clone(),
                bytes: entry.contents.len() as u64,
            })
            .collect()
    }

    pub fn view(&self, bytes: u64) -> BackupView {
        BackupView {
            id: self.id.clone(),
            created_unix_ms: self.created_unix_ms,
            revision: self.revision,
            generation: self.generation,
            exyonq_version: self.exyonq_version.clone(),
            entries: self.entries(),
            includes: self.includes.clone(),
            excludes: self.excludes.clone(),
            bytes,
        }
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>, CtrlError> {
        let bytes = serde_json::to_vec_pretty(self)
            .map_err(|err| CtrlError::State(format!("backup serialization failed: {err}")))?;
        if bytes.len() as u64 > MAX_BACKUP_BYTES {
            return Err(CtrlError::BadRequest(
                "backup exceeds the size limit".to_owned(),
            ));
        }
        Ok(bytes)
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CtrlError> {
        if bytes.len() as u64 > MAX_BACKUP_BYTES {
            return Err(CtrlError::BadRequest(
                "backup exceeds the size limit".to_owned(),
            ));
        }
        let document: Self = serde_json::from_slice(bytes)
            .map_err(|err| CtrlError::BadRequest(format!("backup is not valid JSON: {err}")))?;
        document.verify()?;
        Ok(document)
    }
}

fn unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config() -> String {
        r#"config_version = 2
[logging]
level = "warn"
[[server]]
listen = "127.0.0.1:19081"
server_name = ["backup.test"]
routes = ["site"]
[[route]]
name = "site"
match = { path = "/" }
respond = { status = 404, body = "not found" }
"#
        .to_owned()
    }

    #[test]
    fn valid_backup_verifies_and_rejects_tampering() {
        let text = config();
        let doc = BackupDocument::create(
            "bak_test_1".to_owned(),
            3,
            4,
            "/etc/exyonq/config.toml",
            text.clone(),
            "/var/lib/exyonq/effective.toml",
            text,
        );
        let verify = doc.verify().expect("valid backup");
        assert!(verify.valid);
        assert_eq!(verify.entries.len(), 2);

        let mut bad_hash = doc.clone();
        bad_hash.effective.sha256 = "00".repeat(32);
        assert!(bad_hash.verify().is_err());

        let mut bad_format = doc;
        bad_format.format = "evil".to_owned();
        assert!(bad_format.verify().is_err());
    }
}
