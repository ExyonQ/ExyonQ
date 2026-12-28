/*
 * Copyright 2026 Antonio Cantallops Alba
 * Licensed under the Apache License, Version 2.0.
 */
//! ADM-04: bounded, resource-filtered access-log pagination and SSE tailing.
//!
//! The source is always the configured `[logging.file].path`; a client can
//! never name a filesystem path. Only fixed access-event fields are exposed.

use crate::error::CtrlError;
use crate::tokens::Identity;
use exyonq_config_ir::{AppConfig, LogFormat};
use serde::Serialize;
use std::io::{Read, Seek, SeekFrom};
use std::path::PathBuf;
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncSeekExt};
use tokio::sync::{mpsc, Semaphore, SemaphorePermit};
use tokio_stream::wrappers::ReceiverStream;

pub const MAX_PAGE_LIMIT: usize = 200;
const MAX_OFFSET: usize = 10_000;
const MAX_SCAN_BYTES: u64 = 2 * 1024 * 1024;
const MAX_LINE_BYTES: usize = 64 * 1024;
const SSE_CHANNEL: usize = 16;
const MAX_SSE_CONSUMERS: usize = 8;

#[derive(Debug, Clone)]
pub struct LogSource {
    pub path: PathBuf,
    pub format: LogFormat,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct LogEntry {
    pub id: u64,
    pub host: Option<String>,
    pub path: String,
    pub status: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_ip: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub outcome: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub protocol: Option<String>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct LogsPage {
    pub entries: Vec<LogEntry>,
    pub offset: usize,
    pub limit: usize,
    pub next_offset: Option<usize>,
    pub truncated: bool,
    pub source_rotation_note: String,
}

static SSE_PERMITS: OnceLock<Semaphore> = OnceLock::new();

fn sse_permits() -> &'static Semaphore {
    SSE_PERMITS.get_or_init(|| Semaphore::new(MAX_SSE_CONSUMERS))
}

pub fn source(config: &AppConfig) -> Result<LogSource, CtrlError> {
    let file = &config.logging.file;
    if !file.enabled {
        return Err(CtrlError::ServiceUnavailable(
            "access log API requires [logging.file] enabled with a configured path".to_owned(),
        ));
    }
    let path = file
        .path
        .as_deref()
        .filter(|path| !path.is_empty())
        .ok_or_else(|| {
            CtrlError::ServiceUnavailable("access log API requires [logging.file].path".to_owned())
        })?;
    let path = PathBuf::from(path);
    let metadata = std::fs::symlink_metadata(&path).map_err(|_| {
        CtrlError::ServiceUnavailable("configured access log file is not readable".to_owned())
    })?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(CtrlError::ServiceUnavailable(
            "configured access log source is not a regular non-symlink file".to_owned(),
        ));
    }
    Ok(LogSource {
        path,
        format: config.logging.format,
    })
}

fn resource_allowed(identity: &Identity, host: Option<&str>) -> bool {
    // The admin role must not erase a token's resource restriction here:
    // logs are object-shaped data, so only an explicit matching grant counts.
    let grants = |grant: &str| identity.resources.iter().any(|r| r == grant);
    match host {
        Some(host) if !host.is_empty() => {
            grants("*") || grants("vhost:*") || grants(&format!("vhost:{host}"))
        }
        _ => grants("*") || grants("global"),
    }
}

fn text_fields(line: &str) -> std::collections::BTreeMap<&str, &str> {
    let mut out = std::collections::BTreeMap::new();
    for part in line.split_whitespace() {
        if let Some((key, value)) = part.split_once('=') {
            out.insert(key, value.trim_matches('"'));
        }
    }
    out
}

fn value<'a>(obj: &'a serde_json::Value, key: &str) -> Option<&'a serde_json::Value> {
    obj.get(key).or_else(|| obj.get("fields")?.get(key))
}

fn string_value(obj: &serde_json::Value, key: &str) -> Option<String> {
    value(obj, key).and_then(|v| match v {
        serde_json::Value::String(s) => Some(s.clone()),
        serde_json::Value::Number(n) => Some(n.to_string()),
        _ => None,
    })
}

fn status_value(obj: &serde_json::Value) -> Option<u16> {
    value(obj, "status")
        .and_then(|v| v.as_u64().or_else(|| v.as_str()?.parse().ok()))
        .and_then(|n| u16::try_from(n).ok())
}

fn parse_access(line: &str, offset: u64) -> Option<LogEntry> {
    if line.len() > MAX_LINE_BYTES {
        return None;
    }
    if let Ok(obj) = serde_json::from_str::<serde_json::Value>(line) {
        let event = value(&obj, "event").and_then(|v| v.as_str()).unwrap_or("");
        if event == "access" {
            return Some(LogEntry {
                id: offset,
                host: string_value(&obj, "host"),
                path: string_value(&obj, "path").unwrap_or_default(),
                status: status_value(&obj)?,
                client_ip: string_value(&obj, "client_ip"),
                request_id: string_value(&obj, "request_id"),
                outcome: string_value(&obj, "outcome"),
                protocol: string_value(&obj, "protocol"),
            });
        }
    }
    if !line.contains("event=\"access\"") && !line.contains("event=access") {
        return None;
    }
    let fields = text_fields(line);
    let status = fields.get("status")?.parse().ok()?;
    Some(LogEntry {
        id: offset,
        host: fields.get("host").map(|v| (*v).to_owned()),
        path: fields
            .get("path")
            .map(|v| (*v).to_owned())
            .unwrap_or_default(),
        status,
        client_ip: fields.get("client_ip").map(|v| (*v).to_owned()),
        request_id: fields.get("request_id").map(|v| (*v).to_owned()),
        outcome: fields.get("outcome").map(|v| (*v).to_owned()),
        protocol: fields.get("protocol").map(|v| (*v).to_owned()),
    })
}

pub fn page(
    source: &LogSource,
    identity: &Identity,
    offset: usize,
    limit: usize,
) -> Result<LogsPage, CtrlError> {
    if offset > MAX_OFFSET {
        return Err(CtrlError::BadRequest(format!(
            "offset must be <= {MAX_OFFSET}"
        )));
    }
    let limit = limit.clamp(1, MAX_PAGE_LIMIT);
    let mut file = std::fs::File::open(&source.path).map_err(|_| {
        CtrlError::ServiceUnavailable("access log source is not readable".to_owned())
    })?;
    let len = file
        .metadata()
        .map_err(|_| CtrlError::ServiceUnavailable("access log metadata failed".to_owned()))?
        .len();
    let start = len.saturating_sub(MAX_SCAN_BYTES);
    file.seek(SeekFrom::Start(start))
        .map_err(|_| CtrlError::ServiceUnavailable("access log seek failed".to_owned()))?;
    let mut buf = Vec::new();
    file.read_to_end(&mut buf)
        .map_err(|_| CtrlError::ServiceUnavailable("access log read failed".to_owned()))?;
    let mut lines: Vec<(u64, LogEntry)> = Vec::new();
    let mut line_start = start;
    for raw in buf.split_inclusive(|b| *b == b'\n') {
        let current = line_start;
        line_start += raw.len() as u64;
        if start > 0 && current == start {
            // A bounded tail may start mid-line; discard that fragment.
            if !raw.ends_with(b"\n") || current == start {
                continue;
            }
        }
        let text = String::from_utf8_lossy(raw);
        if let Some(entry) = parse_access(text.trim_end_matches(['\r', '\n']), current) {
            if resource_allowed(identity, entry.host.as_deref()) {
                lines.push((current, entry));
            }
        }
    }
    lines.reverse();
    let more = lines.len() > offset.saturating_add(limit);
    let entries = lines
        .into_iter()
        .skip(offset)
        .take(limit)
        .map(|(_, entry)| entry)
        .collect::<Vec<_>>();
    Ok(LogsPage {
        entries,
        offset,
        limit,
        next_offset: more.then_some(offset + limit),
        truncated: start > 0,
        source_rotation_note:
            "pagination reads the current file only; rotated files are not replayed".to_owned(),
    })
}

pub fn try_sse_permit() -> Result<SemaphorePermit<'static>, CtrlError> {
    sse_permits()
        .try_acquire()
        .map_err(|_| CtrlError::ServiceUnavailable("too many log stream consumers".to_owned()))
}

fn last_id_parts(raw: Option<&str>) -> Option<(u64, u64)> {
    let (ino, off) = raw?.split_once(':')?;
    Some((ino.parse().ok()?, off.parse().ok()?))
}

fn inode_of(meta: &std::fs::Metadata) -> u64 {
    use std::os::unix::fs::MetadataExt;
    meta.ino()
}

/// Roadmap `waf.blocked` is emitted as a distinct access-log SSE event name;
/// all other access entries keep the existing `log` event. The data object is
/// unchanged and still carries the real `outcome`/`status`/`host`/`path`.
fn log_event_name(entry: &LogEntry) -> &'static str {
    if entry.outcome.as_deref() == Some("waf_block") {
        "waf.blocked"
    } else {
        "log"
    }
}

fn sse_event(event: &str, id: Option<&str>, data: &str) -> Vec<u8> {
    let mut out = String::new();
    if let Some(id) = id {
        out.push_str("id: ");
        out.push_str(id);
        out.push('\n');
    }
    out.push_str("event: ");
    out.push_str(event);
    out.push('\n');
    for line in data.lines() {
        out.push_str("data: ");
        out.push_str(line);
        out.push('\n');
    }
    out.push('\n');
    out.into_bytes()
}

async fn tail_anchor(path: &std::path::Path, offset: u64) -> Option<Vec<u8>> {
    if offset == 0 {
        return Some(Vec::new());
    }
    let start = offset.saturating_sub(64);
    let mut file = tokio::fs::File::open(path).await.ok()?;
    file.seek(SeekFrom::Start(start)).await.ok()?;
    let mut buf = vec![0u8; (offset - start) as usize];
    file.read_exact(&mut buf).await.ok()?;
    Some(buf)
}

/// Start an SSE body. `last-event-id` is `inode:offset`; an invalid or stale
/// id emits a `gap` event and replays the current file from its start (lost
/// old entries are explicitly signalled, never fabricated). A copytruncate or
/// rewrite with the same inode is detected by comparing a small byte anchor
/// before the previous offset, so a fast refill cannot silently skip lines.
pub type RevalidateFn = Arc<dyn Fn(&Identity) -> bool + Send + Sync>;

pub fn stream(
    source: LogSource,
    identity: Identity,
    revalidate: RevalidateFn,
    last_event_id: Option<String>,
    permit: SemaphorePermit<'static>,
) -> ReceiverStream<Result<http_body::Frame<bytes::Bytes>, std::convert::Infallible>> {
    let (tx, rx) = mpsc::channel(SSE_CHANNEL);
    tokio::spawn(async move {
        let _permit = permit;
        let mut offset = 0u64;
        let mut inode = 0u64;
        let mut anchor: Vec<u8> = Vec::new();
        let mut last_tick = std::time::Instant::now();
        if let Ok(meta) = tokio::fs::metadata(&source.path).await {
            inode = inode_of(&meta);
            offset = meta.len();
            anchor = tail_anchor(&source.path, offset).await.unwrap_or_default();
        }
        if let Some((want_ino, want_off)) = last_id_parts(last_event_id.as_deref()) {
            let len = tokio::fs::metadata(&source.path)
                .await
                .map(|m| m.len())
                .unwrap_or(0);
            if want_ino == inode && want_off <= len {
                offset = want_off;
                anchor = tail_anchor(&source.path, offset).await.unwrap_or_default();
            } else {
                let data = serde_json::json!({
                    "lost": true,
                    "reason": "log file was rotated or the offset is no longer available",
                });
                let _ = tx
                    .send(Ok(http_body::Frame::data(bytes::Bytes::from(sse_event(
                        "gap",
                        None,
                        &data.to_string(),
                    )))))
                    .await;
                offset = 0;
                anchor.clear();
            }
        }
        loop {
            if tx.is_closed() {
                break;
            }
            if !revalidate(&identity) {
                let _ = tx
                    .send(Ok(http_body::Frame::data(bytes::Bytes::from(sse_event(
                        "auth",
                        None,
                        r#"{"reason":"token revoked or expired"}"#,
                    )))))
                    .await;
                break;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
            if !revalidate(&identity) {
                let _ = tx
                    .send(Ok(http_body::Frame::data(bytes::Bytes::from(sse_event(
                        "auth",
                        None,
                        r#"{"reason":"token revoked or expired"}"#,
                    )))))
                    .await;
                break;
            }
            let meta = match tokio::fs::metadata(&source.path).await {
                Ok(meta) => meta,
                Err(_) => {
                    if tx
                        .send(Ok(http_body::Frame::data(bytes::Bytes::from(sse_event(
                            "gap",
                            None,
                            r#"{"lost":true,"reason":"log file unavailable"}"#,
                        )))))
                        .await
                        .is_err()
                    {
                        break;
                    }
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    continue;
                }
            };
            let current_inode = inode_of(&meta);
            let len = meta.len();
            let mut changed = false;
            if current_inode != inode || len < offset {
                changed = true;
            } else if !anchor.is_empty() {
                match tail_anchor(&source.path, offset).await {
                    Some(current) if current != anchor => changed = true,
                    None => continue,
                    _ => {}
                }
            }
            if changed {
                inode = current_inode;
                offset = 0;
                anchor.clear();
                if tx
                    .send(Ok(http_body::Frame::data(bytes::Bytes::from(sse_event(
                        "gap",
                        None,
                        r#"{"lost":true,"reason":"log file rotated, truncated or rewritten; streaming the current file from its start"}"#,
                    )))))
                    .await
                    .is_err()
                {
                    break;
                }
            }
            if len > offset {
                let mut file = match tokio::fs::File::open(&source.path).await {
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
                    let text = String::from_utf8_lossy(raw);
                    if let Some(entry) = parse_access(text.trim_end_matches(['\r', '\n']), cursor) {
                        if !revalidate(&identity) {
                            let _ = tx
                                .send(Ok(http_body::Frame::data(bytes::Bytes::from(sse_event(
                                    "auth",
                                    None,
                                    r#"{"reason":"token revoked or expired"}"#,
                                )))))
                                .await;
                            return;
                        }
                        if resource_allowed(&identity, entry.host.as_deref()) {
                            let data = serde_json::to_string(&entry).unwrap_or_default();
                            let id = format!("{current_inode}:{cursor}");
                            if tx
                                .send(Ok(http_body::Frame::data(bytes::Bytes::from(sse_event(
                                    log_event_name(&entry),
                                    Some(&id),
                                    &data,
                                )))))
                                .await
                                .is_err()
                            {
                                return;
                            }
                        }
                    }
                }
                offset = cursor;
                anchor = tail_anchor(&source.path, offset).await.unwrap_or_default();
            }
            if last_tick.elapsed() >= Duration::from_secs(15) {
                last_tick = std::time::Instant::now();
                if tx
                    .send(Ok(http_body::Frame::data(bytes::Bytes::from_static(
                        b": keepalive\n\n",
                    ))))
                    .await
                    .is_err()
                {
                    break;
                }
            }
        }
    });
    ReceiverStream::new(rx)
}
