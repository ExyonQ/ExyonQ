/*
 * Copyright 2026 Antonio Cantallops Alba
 * Licensed under the Apache License, Version 2.0.
 */
//! ADM-06: append-only hash-chained audit log.
//!
//! Each record carries `seq`, `prev_hash` and `hash = SHA-256(canonical JSON
//! without hash)`. The chain detects accidental or partial edits; it is **not**
//! an immutability proof against an attacker who can rewrite both the log and
//! the chain, and there is no external anchor or signature. That limitation is
//! documented in docs/control-api/ADMIN-API-V2.md.
//!
//! Secrets, bearer tokens, private keys and request bodies are never accepted
//! by this module: the caller passes only stable metadata and a redacted diff.

use crate::types::AuditRecord;
use sha2::{Digest, Sha256};
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

const AUDIT_FILE: &str = "control-api-audit.jsonl";
/// Rotate before the active segment grows beyond this size. Rotated segments
/// are retained with `AUDIT_KEEP` files.
const AUDIT_MAX_BYTES: u64 = 8 * 1024 * 1024;
const AUDIT_KEEP: usize = 5;

pub struct AuditLog {
    path: PathBuf,
    max_bytes: u64,
    keep: usize,
    state: Mutex<AuditState>,
}

#[derive(Debug, Clone)]
struct AuditState {
    next_seq: u64,
    prev_hash: String,
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn hash_record(record: &AuditRecord) -> Result<String, String> {
    let mut copy = record.clone();
    copy.hash.clear();
    let bytes = serde_json::to_vec(&copy).map_err(|e| e.to_string())?;
    let digest = Sha256::digest(&bytes);
    Ok(digest.iter().map(|b| format!("{b:02x}")).collect())
}

impl AuditLog {
    pub fn open(dir: &Path) -> Result<Self, crate::error::CtrlError> {
        // Operational/test override; production default keeps the documented
        // 8 MiB / 5-segment retention.
        let max_bytes = std::env::var("EXYONQ_AUDIT_MAX_BYTES")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .filter(|v| (512..=AUDIT_MAX_BYTES).contains(v))
            .unwrap_or(AUDIT_MAX_BYTES);
        let keep = std::env::var("EXYONQ_AUDIT_KEEP")
            .ok()
            .and_then(|v| v.parse::<usize>().ok())
            .filter(|v| (1..=64).contains(v))
            .unwrap_or(AUDIT_KEEP);
        Self::open_with_limit(dir, max_bytes, keep)
    }

    fn open_with_limit(
        dir: &Path,
        max_bytes: u64,
        keep: usize,
    ) -> Result<Self, crate::error::CtrlError> {
        fs::create_dir_all(dir)
            .map_err(|err| crate::error::CtrlError::State(format!("create audit dir: {err}")))?;
        let path = dir.join(AUDIT_FILE);
        let (next_seq, prev_hash) = verify_segments(dir, keep)?;
        if !path.exists() {
            OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .open(&path)
                .map_err(|err| {
                    crate::error::CtrlError::State(format!("create audit log: {err}"))
                })?;
        }
        Ok(Self {
            path,
            max_bytes,
            keep,
            state: Mutex::new(AuditState {
                next_seq,
                prev_hash,
            }),
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn append(
        &self,
        actor: &str,
        actor_id: &str,
        role: &str,
        action: &str,
        resource: &str,
        result: &str,
        diff: Option<serde_json::Value>,
    ) -> Result<AuditRecord, crate::error::CtrlError> {
        let mut state = self.state.lock().expect("audit state");
        let mut record = AuditRecord {
            seq: state.next_seq,
            ts_unix: now_unix(),
            actor: actor.to_owned(),
            actor_id: actor_id.to_owned(),
            role: role.to_owned(),
            action: action.to_owned(),
            resource: resource.to_owned(),
            result: result.to_owned(),
            diff,
            prev_hash: state.prev_hash.clone(),
            hash: String::new(),
        };
        record.hash = hash_record(&record)
            .map_err(|err| crate::error::CtrlError::State(format!("audit hash: {err}")))?;
        let line = serde_json::to_string(&record).map_err(|err| {
            crate::error::CtrlError::State(format!("serialize audit record: {err}"))
        })?;
        self.rotate_if_needed(line.len() as u64 + 1)?;
        let mut file = OpenOptions::new()
            .append(true)
            .open(&self.path)
            .map_err(|err| crate::error::CtrlError::State(format!("open audit log: {err}")))?;
        file.write_all(line.as_bytes())
            .and_then(|_| file.write_all(b"\n"))
            .and_then(|_| file.sync_data())
            .map_err(|err| crate::error::CtrlError::State(format!("append audit log: {err}")))?;
        state.prev_hash = record.hash.clone();
        state.next_seq = state.next_seq.saturating_add(1);
        Ok(record)
    }

    pub fn latest_seq(&self) -> u64 {
        self.state
            .lock()
            .expect("audit state")
            .next_seq
            .saturating_sub(1)
    }

    pub fn read(
        &self,
        limit: usize,
        after: u64,
    ) -> Result<Vec<AuditRecord>, crate::error::CtrlError> {
        let limit = limit.clamp(1, 1000);
        let mut out = Vec::new();
        for path in segment_paths(self.path.parent().unwrap_or(Path::new(".")), self.keep) {
            if !path.exists() {
                continue;
            }
            let file = fs::File::open(&path)
                .map_err(|err| crate::error::CtrlError::State(format!("open audit log: {err}")))?;
            for line in BufReader::new(file).lines() {
                let line = line.map_err(|err| {
                    crate::error::CtrlError::State(format!("read audit log: {err}"))
                })?;
                if line.trim().is_empty() {
                    continue;
                }
                let record: AuditRecord = serde_json::from_str(&line).map_err(|err| {
                    crate::error::CtrlError::State(format!("audit record is invalid: {err}"))
                })?;
                if record.seq > after {
                    out.push(record);
                    if out.len() == limit {
                        return Ok(out);
                    }
                }
            }
        }
        Ok(out)
    }

    fn rotate_if_needed(&self, incoming: u64) -> Result<(), crate::error::CtrlError> {
        let len = fs::metadata(&self.path).map(|m| m.len()).unwrap_or(0);
        if len == 0 || len.saturating_add(incoming) <= self.max_bytes {
            return Ok(());
        }
        let dir = self.path.parent().unwrap_or(Path::new("."));
        let oldest = segment_path(dir, self.keep);
        if oldest.exists() {
            fs::remove_file(&oldest).map_err(|err| {
                crate::error::CtrlError::State(format!("remove oldest audit segment: {err}"))
            })?;
        }
        for index in (1..self.keep).rev() {
            let from = segment_path(dir, index);
            let to = segment_path(dir, index + 1);
            if from.exists() {
                fs::rename(&from, &to).map_err(|err| {
                    crate::error::CtrlError::State(format!("rotate audit segment: {err}"))
                })?;
            }
        }
        fs::rename(&self.path, segment_path(dir, 1))
            .map_err(|err| crate::error::CtrlError::State(format!("rotate audit log: {err}")))?;
        OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&self.path)
            .map_err(|err| crate::error::CtrlError::State(format!("create audit log: {err}")))?;
        Ok(())
    }
}

fn segment_path(dir: &Path, index: usize) -> PathBuf {
    if index == 0 {
        dir.join(AUDIT_FILE)
    } else {
        dir.join(format!("{AUDIT_FILE}.{index}"))
    }
}

/// Oldest retained segment first, active segment last.
fn segment_paths(dir: &Path, keep: usize) -> Vec<PathBuf> {
    let mut paths = Vec::with_capacity(keep + 1);
    for index in (1..=keep).rev() {
        paths.push(segment_path(dir, index));
    }
    paths.push(segment_path(dir, 0));
    paths
}

fn verify_segments(dir: &Path, keep: usize) -> Result<(u64, String), crate::error::CtrlError> {
    let mut expected_prev = "0".repeat(64);
    let mut seq = 1u64;
    let mut seen = false;
    for path in segment_paths(dir, keep) {
        if !path.exists() {
            continue;
        }
        let file = fs::File::open(&path)
            .map_err(|err| crate::error::CtrlError::State(format!("open audit log: {err}")))?;
        for line in BufReader::new(file).lines() {
            let line = line
                .map_err(|err| crate::error::CtrlError::State(format!("read audit log: {err}")))?;
            if line.trim().is_empty() {
                continue;
            }
            let record: AuditRecord = serde_json::from_str(&line).map_err(|err| {
                crate::error::CtrlError::State(format!("audit record is invalid: {err}"))
            })?;
            if !seen {
                // Retention may have dropped the original first segment; the
                // oldest retained record's prev_hash is the trusted anchor.
                expected_prev = if record.seq == 1 {
                    "0".repeat(64)
                } else {
                    record.prev_hash.clone()
                };
                seq = record.seq;
                seen = true;
            }
            if record.seq != seq || record.prev_hash != expected_prev {
                return Err(crate::error::CtrlError::State(format!(
                    "audit chain is broken at seq {}",
                    record.seq
                )));
            }
            let actual = hash_record(&record)
                .map_err(|err| crate::error::CtrlError::State(format!("audit hash: {err}")))?;
            if actual != record.hash {
                return Err(crate::error::CtrlError::State(format!(
                    "audit record {} hash does not match",
                    record.seq
                )));
            }
            expected_prev = record.hash;
            seq = seq.saturating_add(1);
        }
    }
    Ok((seq, expected_prev))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir() -> PathBuf {
        use std::sync::atomic::{AtomicU64, Ordering};
        static NEXT: AtomicU64 = AtomicU64::new(0);
        std::env::temp_dir().join(format!(
            "exyonq-audit-test-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ))
    }

    #[test]
    fn chain_appends_and_reads_in_order() {
        let dir = temp_dir();
        let _ = fs::remove_dir_all(&dir);
        let log = AuditLog::open(&dir).expect("open audit");
        let first = log
            .append(
                "alice",
                "tok_1",
                "admin",
                "vhost.create",
                "vhost:a",
                "success",
                None,
            )
            .expect("append");
        let second = log
            .append(
                "alice",
                "tok_1",
                "admin",
                "vhost.delete",
                "vhost:a",
                "success",
                None,
            )
            .expect("append");
        assert_eq!(first.seq, 1);
        assert_eq!(second.prev_hash, first.hash);
        let read = log.read(10, 0).expect("read");
        assert_eq!(read.len(), 2);
        assert_eq!(read[1].hash, second.hash);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn tampering_is_detected_on_reopen() {
        let dir = temp_dir();
        let _ = fs::remove_dir_all(&dir);
        let log = AuditLog::open(&dir).expect("open audit");
        log.append(
            "bob",
            "tok_2",
            "operator",
            "config.reload",
            "config",
            "success",
            None,
        )
        .expect("append");
        drop(log);
        let path = dir.join(AUDIT_FILE);
        let mut raw = fs::read_to_string(&path).expect("read log");
        raw = raw.replace("config.reload", "config.apply");
        fs::write(&path, raw).expect("tamper");
        assert!(
            AuditLog::open(&dir).is_err(),
            "altered record must fail closed"
        );
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn rotation_retains_bounded_segments_and_verifies_chain() {
        let dir = temp_dir();
        let _ = fs::remove_dir_all(&dir);
        let log = AuditLog::open_with_limit(&dir, 700, 2).expect("open audit");
        for index in 0..8 {
            log.append(
                "alice",
                "tok_1",
                "admin",
                "vhost.create",
                &format!("vhost:{index}"),
                "success",
                Some(serde_json::json!({"padding": "x".repeat(220)})),
            )
            .expect("append");
        }
        assert!(
            dir.join(format!("{AUDIT_FILE}.1")).exists(),
            "rotated segment"
        );
        assert!(
            dir.join(format!("{AUDIT_FILE}.2")).exists(),
            "second segment"
        );
        assert!(
            !dir.join(format!("{AUDIT_FILE}.3")).exists(),
            "retention must drop the oldest segment"
        );
        let read = log.read(100, 0).expect("read");
        assert!(
            !read.is_empty() && read.len() < 8,
            "retention bounded: {}",
            read.len()
        );
        assert!(read[0].seq > 1, "oldest segment may be dropped");
        assert!(read
            .windows(2)
            .all(|pair| pair[1].prev_hash == pair[0].hash));
        drop(log);
        let reopened = AuditLog::open_with_limit(&dir, 700, 2).expect("reopen");
        assert_eq!(reopened.read(100, 0).expect("read").len(), read.len());
        let _ = fs::remove_dir_all(dir);
    }
}
