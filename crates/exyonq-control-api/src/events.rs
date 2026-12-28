/*
 * Copyright 2026 Antonio Cantallops Alba
 * Licensed under the Apache License, Version 2.0.
 */
//! ADM-08: authenticated audit-event SSE. The source is the real hash-chained
//! audit JSONL; only bounded public fields are exposed (no diff/secrets).

use crate::error::CtrlError;
use crate::tokens::Identity;
use serde::Serialize;
use std::io::{Read, Seek, SeekFrom};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncSeekExt};
use tokio::sync::{mpsc, SemaphorePermit};
use tokio_stream::wrappers::ReceiverStream;

const MAX_SCAN_BYTES: u64 = 2 * 1024 * 1024;
const MAX_LINE_BYTES: usize = 256 * 1024;
const SSE_CHANNEL: usize = 32;

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct EventEntry {
    pub seq: u64,
    pub ts_unix: u64,
    pub actor: String,
    pub role: String,
    pub action: String,
    pub resource: String,
    pub result: String,
    /// Roadmap-facing event family derived from the real audit action.
    pub event: String,
}

/// Maps a real audit action to the ADM-08 roadmap event family. Unknown
/// actions stay `audit`; this is a projection, not a fabricated audit record.
pub fn event_type(action: &str) -> &'static str {
    match action {
        "config.reload"
        | "config.apply"
        | "config.rollback"
        | "vhost.create"
        | "vhost.patch"
        | "vhost.delete"
        | "upstream.member_set"
        | "tls.certificate.import"
        | "webhook.create"
        | "webhook.delete"
        | "webhook.delivery.retry" => "config.changed",
        "backup.create" | "backup.restore" => "backup.finished",
        "job.cancel" => "job.cancelled",
        "job.finished" => "job.finished",
        "health.changed" => "health.changed",
        "cert.expiring" => "cert.expiring",
        "waf.blocked" => "waf.blocked",
        _ => "audit",
    }
}

fn parse(line: &str) -> Option<EventEntry> {
    if line.len() > MAX_LINE_BYTES {
        return None;
    }
    let value: serde_json::Value = serde_json::from_str(line).ok()?;
    Some(EventEntry {
        seq: value.get("seq")?.as_u64()?,
        ts_unix: value.get("ts_unix")?.as_u64()?,
        actor: value.get("actor")?.as_str()?.to_owned(),
        role: value.get("role")?.as_str()?.to_owned(),
        action: value.get("action")?.as_str()?.to_owned(),
        resource: value.get("resource")?.as_str()?.to_owned(),
        result: value.get("result")?.as_str()?.to_owned(),
        event: event_type(value.get("action")?.as_str()?).to_owned(),
    })
}

pub fn resource_allowed(identity: &Identity, resource: &str) -> bool {
    if identity.allows_global_grant() {
        return true;
    }
    resource.starts_with("vhost:") && identity.allows_resource(resource)
}

fn sse(event: &str, id: Option<u64>, data: &str) -> Vec<u8> {
    let mut out = String::new();
    if let Some(id) = id {
        out.push_str(&format!("id: {id}\n"));
    }
    out.push_str(&format!("event: {event}\n"));
    for line in data.lines() {
        out.push_str("data: ");
        out.push_str(line);
        out.push('\n');
    }
    out.push('\n');
    out.into_bytes()
}

fn read_window(path: &std::path::Path) -> Result<Vec<EventEntry>, CtrlError> {
    let mut file = std::fs::File::open(path)
        .map_err(|_| CtrlError::ServiceUnavailable("audit event source unavailable".to_owned()))?;
    let len = file.metadata().map(|m| m.len()).unwrap_or(0);
    let start = len.saturating_sub(MAX_SCAN_BYTES);
    file.seek(SeekFrom::Start(start)).ok();
    let mut buf = Vec::new();
    if file.read_to_end(&mut buf).is_err() {
        return Err(CtrlError::ServiceUnavailable(
            "audit event read failed".to_owned(),
        ));
    }
    let mut out = Vec::new();
    let mut offset = start;
    for raw in buf.split_inclusive(|b| *b == b'\n') {
        let current = offset;
        offset += raw.len() as u64;
        if start > 0 && current == start && !raw.ends_with(b"\n") {
            continue;
        }
        if let Some(entry) = parse(String::from_utf8_lossy(raw).trim_end_matches(['\r', '\n'])) {
            out.push(entry);
        }
    }
    Ok(out)
}

pub type RevalidateFn = Arc<dyn Fn(&Identity) -> bool + Send + Sync>;

/// SSE stream. `last_id` is a monotonically increasing audit `seq`. A valid id
/// replays retained current-file events after it; a stale id is a `gap`.
pub fn stream(
    path: std::path::PathBuf,
    identity: Identity,
    revalidate: RevalidateFn,
    last_id: Option<u64>,
    permit: SemaphorePermit<'static>,
) -> ReceiverStream<Result<http_body::Frame<bytes::Bytes>, std::convert::Infallible>> {
    let (tx, rx) = mpsc::channel(SSE_CHANNEL);
    tokio::spawn(async move {
        let _permit = permit;
        let mut offset = 0u64;
        let mut inode = 0u64;
        let mut last_seq = last_id.unwrap_or(0);
        if let Ok(meta) = tokio::fs::metadata(&path).await {
            inode = inode_of(&meta);
            offset = meta.len();
        }
        if let Some(last) = last_id {
            match read_window(&path) {
                Ok(rows) => {
                    for row in rows.into_iter().filter(|row| row.seq > last) {
                        if !resource_allowed(&identity, &row.resource) {
                            continue;
                        }
                        let data = serde_json::to_string(&row).unwrap_or_default();
                        if tx
                            .send(Ok(http_body::Frame::data(bytes::Bytes::from(sse(
                                &row.event,
                                Some(row.seq),
                                &data,
                            )))))
                            .await
                            .is_err()
                        {
                            return;
                        }
                        last_seq = last_seq.max(row.seq);
                    }
                }
                Err(_) => {
                    let _ = tx
                        .send(Ok(http_body::Frame::data(bytes::Bytes::from(sse(
                            "gap",
                            None,
                            r#"{"lost":true,"reason":"audit event source unavailable"}"#,
                        )))))
                        .await;
                }
            }
        }
        loop {
            if tx.is_closed() {
                break;
            }
            if !revalidate(&identity) {
                let _ = tx
                    .send(Ok(http_body::Frame::data(bytes::Bytes::from(sse(
                        "auth",
                        None,
                        r#"{"reason":"token revoked or expired"}"#,
                    )))))
                    .await;
                break;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
            let meta = match tokio::fs::metadata(&path).await {
                Ok(meta) => meta,
                Err(_) => continue,
            };
            let current_inode = inode_of(&meta);
            let len = meta.len();
            if current_inode != inode || len < offset {
                inode = current_inode;
                offset = len;
                if tx
                    .send(Ok(http_body::Frame::data(bytes::Bytes::from(sse(
                        "gap",
                        None,
                        r#"{"lost":true,"reason":"audit log rotated; only entries after rotation are streamed"}"#,
                    )))))
                    .await
                    .is_err()
                {
                    break;
                }
            } else if len > offset {
                let mut file = match tokio::fs::File::open(&path).await {
                    Ok(file) => file,
                    Err(_) => continue,
                };
                if file.seek(SeekFrom::Start(offset)).await.is_err() {
                    continue;
                }
                let mut buf = Vec::new();
                if file.take(1024 * 1024).read_to_end(&mut buf).await.is_err() {
                    continue;
                }
                let mut cursor = offset;
                for raw in buf.split_inclusive(|b| *b == b'\n') {
                    if !raw.ends_with(b"\n") {
                        break;
                    }
                    cursor += raw.len() as u64;
                    let Some(entry) =
                        parse(String::from_utf8_lossy(raw).trim_end_matches(['\r', '\n']))
                    else {
                        continue;
                    };
                    if entry.seq <= last_seq || !resource_allowed(&identity, &entry.resource) {
                        continue;
                    }
                    if !revalidate(&identity) {
                        let _ = tx
                            .send(Ok(http_body::Frame::data(bytes::Bytes::from(sse(
                                "auth",
                                None,
                                r#"{"reason":"token revoked or expired"}"#,
                            )))))
                            .await;
                        return;
                    }
                    last_seq = entry.seq;
                    let data = serde_json::to_string(&entry).unwrap_or_default();
                    if tx
                        .send(Ok(http_body::Frame::data(bytes::Bytes::from(sse(
                            &entry.event,
                            Some(entry.seq),
                            &data,
                        )))))
                        .await
                        .is_err()
                    {
                        return;
                    }
                }
                offset = cursor;
            }
        }
    });
    ReceiverStream::new(rx)
}

fn inode_of(meta: &std::fs::Metadata) -> u64 {
    use std::os::unix::fs::MetadataExt;
    meta.ino()
}
