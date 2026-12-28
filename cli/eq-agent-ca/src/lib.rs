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
//! W2 AGT-02 increment: internal control-plane agent CA, one-time enrollment
//! tokens and the enrollment service.
//!
//! This crate is a separate service component intended to be controlled by the
//! EQpanel backend when that backend exists. It is **not** embedded in the
//! ExyonQ web server and its CA private key is never loaded by `eq-agent`.
//! The enroll endpoint only issues a client certificate for a valid one-time
//! token + CSR; the control endpoint is a separate mTLS listener. It also
//! supports leaf-certificate renewal (same key/CSR), CRL publication and local
//! CA backup/restore. No UI, OCSP, key/CA rotation or EQpanel protocol endpoint
//! is implemented here.

use base64::Engine as _;
use rcgen::string::Ia5String;
use rcgen::{
    BasicConstraints, CertificateParams, CertificateRevocationListParams,
    CertificateSigningRequestParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyIdMethod, KeyPair, KeyUsagePurpose, PublicKeyData, RevocationReason,
    RevokedCertParams, SanType, SerialNumber,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use time::{Duration, OffsetDateTime};
use x509_parser::certification_request::X509CertificationRequest;
use x509_parser::extensions::GeneralName;
use x509_parser::parse_x509_certificate;
use x509_parser::pem::parse_x509_pem;
use x509_parser::prelude::FromDer;

pub mod server;
pub use server::serve;

/// Token format prefix.
pub const TOKEN_PREFIX: &str = "eqt1";
/// Maximum one-time token lifetime (10 minutes, contract).
pub const MAX_TOKEN_TTL_SECONDS: u64 = 600;
/// Maximum issued agent certificate validity (90 days, contract).
pub const MAX_AGENT_VALIDITY_DAYS: i64 = 90;
/// Maximum accepted enrollment request body.
pub const MAX_ENROLL_BODY_BYTES: usize = 64 * 1024;
/// Maximum CSR PEM size.
pub const MAX_CSR_BYTES: usize = 16 * 1024;
/// CA validity used by the lab/control-plane internal CA.
pub const CA_VALIDITY_DAYS: i64 = 3650;
/// Server TLS leaf validity.
pub const SERVER_CERT_VALIDITY_DAYS: i64 = 90;
pub const STATE_FORMAT: u32 = 1;
const CA_KEY_FILE: &str = "ca.key";
const CA_CERT_FILE: &str = "ca.crt";
const TLS_CA_KEY_FILE: &str = "tls-ca.key";
const TLS_CA_CERT_FILE: &str = "tls-ca.crt";
const SERVER_KEY_FILE: &str = "server.key";
const SERVER_CERT_FILE: &str = "server.crt";
const STATE_META_FILE: &str = "state.json";
const TOKENS_DIR: &str = "tokens";
const ENROLLMENTS_DIR: &str = "enrollments";
const REVOCATIONS_DIR: &str = "revocations";
const AUDIT_LOG_FILE: &str = "audit.log";
const REVOCATION_FORMAT: u32 = 1;
const CRL_DER_FILE: &str = "crl.der";
const CRL_PEM_FILE: &str = "crl.pem";
const CRL_META_FILE: &str = "crl.json";
const CRL_FORMAT: u32 = 1;
const BACKUP_FORMAT: &str = "exyonq-eq-agent-ca-backup-v1";
const MAX_BACKUP_FILES: usize = 8192;
const MAX_BACKUP_BYTES: usize = 64 * 1024 * 1024;
const MAX_BACKUP_FILE_BYTES: usize = 32 * 1024 * 1024;
const MAX_CRL_BYTES: usize = 16 * 1024 * 1024;
pub const DEFAULT_CRL_NEXT_UPDATE_DAYS: i64 = 7;
pub const MAX_CRL_NEXT_UPDATE_DAYS: i64 = 30;
/// Leaf renewal is accepted only within this window before the current leaf
/// expires (30 days). Key rotation and CA rotation are separate operations.
pub const RENEWAL_WINDOW_SECONDS: i64 = 30 * 86_400;
const MAX_RENEW_BODY_BYTES: usize = 64 * 1024;
const MAX_STATE_RECORD_BYTES: usize = 16 * 1024;
const MAX_STATE_RECORDS: usize = 4096;
const MAX_REASON_CHARS: usize = 128;

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Sanitized CA/enrollment error. `message` never includes tokens, CSRs,
/// private keys or request bodies.
#[derive(Debug, Clone, Serialize)]
pub struct CaError {
    pub code: String,
    pub message: String,
    #[serde(skip)]
    pub status: u16,
}

impl CaError {
    pub fn new(status: u16, code: &str, message: impl Into<String>) -> Self {
        Self {
            code: code.to_string(),
            message: message.into(),
            status,
        }
    }

    pub fn bad_request(code: &str, message: impl Into<String>) -> Self {
        Self::new(400, code, message)
    }

    pub fn forbidden(code: &str, message: impl Into<String>) -> Self {
        Self::new(403, code, message)
    }

    pub fn unauthorized(code: &str, message: impl Into<String>) -> Self {
        Self::new(401, code, message)
    }

    pub fn conflict(code: &str, message: impl Into<String>) -> Self {
        Self::new(409, code, message)
    }

    pub fn internal(message: impl Into<String>) -> Self {
        Self::new(500, "internal_error", message)
    }
}

impl std::fmt::Display for CaError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for CaError {}

fn now_unix() -> i64 {
    OffsetDateTime::now_utc().unix_timestamp()
}

fn random_bytes(len: usize) -> Result<Vec<u8>, CaError> {
    let mut out = vec![0u8; len];
    getrandom::fill(&mut out)
        .map_err(|_| CaError::internal("operating system random source failed"))?;
    Ok(out)
}

pub(crate) fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    hex_lower(&Sha256::digest(bytes))
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut diff = 0u8;
    for (a, b) in left.iter().zip(right.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}

fn random_hex(bytes: usize) -> Result<String, CaError> {
    Ok(hex_lower(&random_bytes(bytes)?))
}

fn random_serial() -> Result<SerialNumber, CaError> {
    let mut bytes = random_bytes(16)?;
    bytes[0] &= 0x7f;
    if bytes.iter().all(|byte| *byte == 0) {
        bytes[15] = 1;
    }
    Ok(SerialNumber::from_slice(&bytes))
}

fn validate_label(value: &str, label: &str) -> Result<(), CaError> {
    if value.is_empty() || value.len() > 128 {
        return Err(CaError::bad_request(
            "invalid_request",
            format!("{label} must be between 1 and 128 characters"),
        ));
    }
    if !value
        .chars()
        .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | ':' | '-'))
    {
        return Err(CaError::bad_request(
            "invalid_request",
            format!("{label} contains unsupported characters"),
        ));
    }
    Ok(())
}

fn normalize_hex64(value: &str, label: &str) -> Result<String, CaError> {
    let trimmed = value.trim();
    if trimmed.len() != 64 || !trimmed.chars().all(|ch| ch.is_ascii_hexdigit()) {
        return Err(CaError::bad_request(
            "invalid_request",
            format!("{label} must be 64 hexadecimal characters"),
        ));
    }
    Ok(trimmed.to_ascii_lowercase())
}

fn validate_ttl(ttl_seconds: u64) -> Result<(), CaError> {
    if ttl_seconds == 0 || ttl_seconds > MAX_TOKEN_TTL_SECONDS {
        return Err(CaError::bad_request(
            "invalid_request",
            format!("ttl-seconds must be between 1 and {MAX_TOKEN_TTL_SECONDS}"),
        ));
    }
    Ok(())
}

#[cfg(unix)]
fn set_mode(path: &Path, mode: u32, label: &str) -> Result<(), CaError> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).map_err(|error| {
        CaError::internal(format!("cannot set {label} permissions: {}", error.kind()))
    })
}

#[cfg(not(unix))]
fn set_mode(_path: &Path, _mode: u32, _label: &str) -> Result<(), CaError> {
    Ok(())
}

fn ensure_private_dir(path: &Path, create: bool) -> Result<(), CaError> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() || !metadata.is_dir() {
                return Err(CaError::new(
                    500,
                    "unsafe_state",
                    "state path must be a real directory, not a symlink or file",
                ));
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = metadata.permissions().mode() & 0o777;
                if mode != 0o700 {
                    return Err(CaError::new(
                        500,
                        "unsafe_state",
                        format!("state directory permissions {mode:04o} are unsafe; require 0700"),
                    ));
                }
            }
            Ok(())
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            if !create {
                return Err(CaError::new(
                    500,
                    "state_missing",
                    "state directory does not exist",
                ));
            }
            fs::create_dir_all(path).map_err(|error| {
                CaError::internal(format!("cannot create state directory: {}", error.kind()))
            })?;
            set_mode(path, 0o700, "state directory")?;
            Ok(())
        }
        Err(error) => Err(CaError::internal(format!(
            "cannot inspect state directory: {}",
            error.kind()
        ))),
    }
}

fn read_public_string(path: &Path, label: &str, owner_only: bool) -> Result<String, CaError> {
    let metadata = fs::symlink_metadata(path)
        .map_err(|error| CaError::internal(format!("cannot stat {label}: {}", error.kind())))?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(CaError::internal(format!(
            "{label} must be a regular non-symlink file"
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = metadata.permissions().mode() & 0o777;
        if owner_only && mode & 0o077 != 0 {
            return Err(CaError::internal(format!(
                "{label} permissions {mode:04o} are too open; require 0600 (no group/other access)"
            )));
        }
    }
    let raw = fs::read_to_string(path)
        .map_err(|error| CaError::internal(format!("cannot read {label}: {}", error.kind())))?;
    if raw.trim().is_empty() {
        return Err(CaError::internal(format!("{label} is empty")));
    }
    Ok(raw)
}

fn create_new_file(path: &Path, bytes: &[u8], mode: u32, label: &str) -> Result<(), CaError> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(mode);
    }
    let mut file = options
        .open(path)
        .map_err(|error| CaError::internal(format!("cannot create {label}: {}", error.kind())))?;
    let result = (|| -> std::io::Result<()> {
        file.write_all(bytes)?;
        file.sync_all()
    })();
    drop(file);
    if let Err(error) = result {
        if fs::remove_file(path).is_err() {
            // Best-effort cleanup of a partial file.
        }
        return Err(CaError::internal(format!(
            "cannot write {label}: {}",
            error.kind()
        )));
    }
    if let Err(error) = set_mode(path, mode, label) {
        if fs::remove_file(path).is_err() {
            // Best-effort cleanup.
        }
        return Err(error);
    }
    Ok(())
}

fn atomic_replace(path: &Path, bytes: &[u8], mode: u32, label: &str) -> Result<(), CaError> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let name = path
        .file_name()
        .and_then(|value| value.to_str())
        .unwrap_or("file");
    let temp = parent.join(format!(
        ".{name}.tmp-{}-{}",
        std::process::id(),
        TEMP_COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    create_new_file(&temp, bytes, mode, label)?;
    if let Err(error) = fs::rename(&temp, path) {
        if fs::remove_file(&temp).is_err() {
            // Best-effort cleanup.
        }
        return Err(CaError::internal(format!(
            "cannot replace {label}: {}",
            error.kind()
        )));
    }
    Ok(())
}

fn sync_dir(path: &Path) -> Result<(), CaError> {
    #[cfg(unix)]
    {
        let dir = fs::File::open(path).map_err(|error| {
            CaError::internal(format!("cannot open directory for sync: {}", error.kind()))
        })?;
        dir.sync_all().map_err(|error| {
            CaError::internal(format!("cannot sync directory: {}", error.kind()))
        })?;
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

fn normalize_hex32(value: &str, label: &str) -> Result<String, CaError> {
    let trimmed = value.trim();
    if trimmed.len() != 32 || !trimmed.chars().all(|ch| ch.is_ascii_hexdigit()) {
        return Err(CaError::bad_request(
            "invalid_request",
            format!("{label} must be 32 hexadecimal characters"),
        ));
    }
    Ok(trimmed.to_ascii_lowercase())
}

fn validate_reason(reason: Option<&str>) -> Result<Option<String>, CaError> {
    let Some(reason) = reason else {
        return Ok(None);
    };
    let trimmed = reason.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.chars().count() > MAX_REASON_CHARS || trimmed.chars().any(|ch| ch.is_control()) {
        return Err(CaError::bad_request(
            "invalid_request",
            format!("reason must be at most {MAX_REASON_CHARS} printable characters without control characters"),
        ));
    }
    Ok(Some(trimmed.to_string()))
}

fn revocations_dir(state_dir: &Path) -> PathBuf {
    state_path(state_dir, REVOCATIONS_DIR)
}

fn revocation_path(state_dir: &Path, enrollment_id: &str) -> PathBuf {
    revocations_dir(state_dir).join(format!("{enrollment_id}.json"))
}

fn audit_log_path(state_dir: &Path) -> PathBuf {
    state_path(state_dir, AUDIT_LOG_FILE)
}

fn strict_hex32(value: &str) -> bool {
    value.len() == 32 && value.chars().all(|ch| ch.is_ascii_hexdigit())
}

fn strict_hex64(value: &str) -> bool {
    value.len() == 64 && value.chars().all(|ch| ch.is_ascii_hexdigit())
}

fn revocation_parse_error() -> CaError {
    CaError::new(
        500,
        "revocation_state_corrupt",
        "revocation state is corrupt or fails closed validation",
    )
}

fn enrollment_parse_error() -> CaError {
    CaError::new(
        500,
        "enrollment_state_corrupt",
        "enrollment state is corrupt or fails closed validation",
    )
}

fn parse_revocation_record(path: &Path, filename: &str) -> Result<RevocationRecord, CaError> {
    let metadata = fs::symlink_metadata(path).map_err(|_| {
        CaError::new(
            500,
            "revocation_state_unavailable",
            "revocation state is missing or unreadable",
        )
    })?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(revocation_parse_error());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o777 != 0o600 {
            return Err(revocation_parse_error());
        }
    }
    if metadata.len() as usize > MAX_STATE_RECORD_BYTES {
        return Err(revocation_parse_error());
    }
    let raw = fs::read(path).map_err(|_| {
        CaError::new(
            500,
            "revocation_state_unavailable",
            "revocation state is missing or unreadable",
        )
    })?;
    let record: RevocationRecord =
        serde_json::from_slice(&raw).map_err(|_| revocation_parse_error())?;
    if record.format != REVOCATION_FORMAT
        || !strict_hex32(&record.enrollment_id)
        || !strict_hex32(&record.token_id)
        || !strict_hex64(&record.certificate_sha256)
        || record.agent_id.is_empty()
        || record.agent_id.len() > 128
        || !record
            .agent_id
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | ':' | '-'))
        || record.revoked_at_unix <= 0
        || filename != format!("{}.json", record.enrollment_id)
    {
        return Err(revocation_parse_error());
    }
    if let Some(reason) = &record.reason {
        if reason.is_empty()
            || reason.chars().count() > MAX_REASON_CHARS
            || reason.chars().any(|ch| ch.is_control())
        {
            return Err(revocation_parse_error());
        }
    }
    Ok(record)
}

/// Load every revocation record, failing closed on missing/unreadable/corrupt
/// state. A missing directory is never treated as "nothing revoked".
fn load_revocations(state_dir: &Path) -> Result<BTreeMap<String, RevocationRecord>, CaError> {
    let dir = revocations_dir(state_dir);
    ensure_private_dir(&dir, false).map_err(|_| {
        CaError::new(
            500,
            "revocation_state_unavailable",
            "revocation state directory is missing or has unsafe permissions",
        )
    })?;
    let entries = fs::read_dir(&dir).map_err(|_| {
        CaError::new(
            500,
            "revocation_state_unavailable",
            "revocation state is unreadable",
        )
    })?;
    let mut out = BTreeMap::new();
    let mut certificates = BTreeSet::new();
    let mut count = 0usize;
    for entry in entries {
        let entry = entry.map_err(|_| revocation_parse_error())?;
        let name = entry.file_name();
        let name = name.to_str().ok_or_else(revocation_parse_error)?;
        if !name.ends_with(".json") {
            return Err(revocation_parse_error());
        }
        count += 1;
        if count > MAX_STATE_RECORDS {
            return Err(revocation_parse_error());
        }
        let record = parse_revocation_record(&entry.path(), name)?;
        if !certificates.insert(record.certificate_sha256.clone()) {
            return Err(revocation_parse_error());
        }
        if out.insert(record.enrollment_id.clone(), record).is_some() {
            return Err(revocation_parse_error());
        }
    }
    Ok(out)
}

fn parse_enrollment_record(path: &Path, filename: &str) -> Result<EnrollmentRecord, CaError> {
    let metadata = fs::symlink_metadata(path).map_err(|_| {
        CaError::new(
            500,
            "enrollment_state_unavailable",
            "enrollment state is missing or unreadable",
        )
    })?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(enrollment_parse_error());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o777 & 0o077 != 0 {
            return Err(enrollment_parse_error());
        }
    }
    if metadata.len() as usize > MAX_STATE_RECORD_BYTES {
        return Err(enrollment_parse_error());
    }
    let raw = fs::read(path).map_err(|_| {
        CaError::new(
            500,
            "enrollment_state_unavailable",
            "enrollment state is missing or unreadable",
        )
    })?;
    let record: EnrollmentRecord =
        serde_json::from_slice(&raw).map_err(|_| enrollment_parse_error())?;
    if !strict_hex32(&record.token_id)
        || filename != format!("{}.json", record.token_id)
        || !strict_hex32(&record.enrollment_id)
        || record.context_id.is_empty()
        || record.agent_id.is_empty()
        || !strict_hex64(&record.host_fingerprint)
    {
        return Err(enrollment_parse_error());
    }
    match record.status.as_str() {
        "issued" => {
            let Some(cert_sha) = &record.certificate_sha256 else {
                return Err(enrollment_parse_error());
            };
            let Some(cert_pem) = &record.certificate_pem else {
                return Err(enrollment_parse_error());
            };
            if !strict_hex64(cert_sha) {
                return Err(enrollment_parse_error());
            }
            let der = cert_der(cert_pem).map_err(|_| enrollment_parse_error())?;
            if sha256_hex(&der) != cert_sha.to_ascii_lowercase() {
                return Err(enrollment_parse_error());
            }
            let (_, cert) = parse_x509_certificate(&der).map_err(|_| enrollment_parse_error())?;
            let cn = cert
                .subject()
                .iter_attributes()
                .find(|attr| attr.attr_type().to_id_string() == "2.5.4.3")
                .and_then(|attr| attr.as_str().ok());
            if cn != Some(record.agent_id.as_str()) {
                return Err(enrollment_parse_error());
            }
            let expected_uri = format!("agent:{}", record.agent_id);
            let mut san_match = false;
            if let Ok(Some(san)) = cert.subject_alternative_name() {
                for name in &san.value.general_names {
                    if let GeneralName::URI(uri) = name {
                        if *uri == expected_uri {
                            san_match = true;
                        }
                    }
                }
            }
            if !san_match {
                return Err(enrollment_parse_error());
            }
            if record.issued_at_unix.is_none()
                || record.serial_hex.is_none()
                || record.not_before_unix.is_none()
                || record.not_after_unix.is_none()
            {
                return Err(enrollment_parse_error());
            }
            if let Some(renewed) = record.renewed_at_unix {
                if renewed <= 0 {
                    return Err(enrollment_parse_error());
                }
            }
            match (
                record.previous_certificate_sha256.as_deref(),
                record.previous_serial_hex.as_deref(),
                record.previous_not_after_unix,
            ) {
                (None, None, None) => {
                    if record.renewed_at_unix.is_some() {
                        return Err(enrollment_parse_error());
                    }
                }
                (Some(prev_sha), Some(prev_serial), Some(prev_not_after)) => {
                    if record.renewed_at_unix.is_none()
                        || !strict_hex64(prev_sha)
                        || prev_sha.eq_ignore_ascii_case(cert_sha)
                        || prev_not_after <= 0
                        || crl_serial_bytes(prev_serial).is_err()
                    {
                        return Err(enrollment_parse_error());
                    }
                }
                _ => return Err(enrollment_parse_error()),
            }
        }
        "failed" => {}
        _ => return Err(enrollment_parse_error()),
    }
    Ok(record)
}

/// Load and validate every enrollment record, failing closed on any
/// missing/unreadable/corrupt `.json` record. Missing directories are errors.
fn load_enrollment_index(state_dir: &Path) -> Result<Vec<EnrollmentRecord>, CaError> {
    let dir = state_path(state_dir, ENROLLMENTS_DIR);
    ensure_private_dir(&dir, false).map_err(|_| {
        CaError::new(
            500,
            "enrollment_state_unavailable",
            "enrollment state directory is missing or has unsafe permissions",
        )
    })?;
    let entries = fs::read_dir(&dir).map_err(|_| {
        CaError::new(
            500,
            "enrollment_state_unavailable",
            "enrollment state is unreadable",
        )
    })?;
    let mut out = Vec::new();
    let mut certs = BTreeSet::new();
    for entry in entries {
        let entry = entry.map_err(|_| enrollment_parse_error())?;
        let name = entry.file_name();
        let name = name.to_str().ok_or_else(enrollment_parse_error)?;
        if !name.ends_with(".json") {
            // Enrollment writes use an atomic temp file name that does not end
            // in `.json`; only complete records participate. A hidden symlink
            // is caught when read.
            continue;
        }
        if out.len() >= MAX_STATE_RECORDS {
            return Err(enrollment_parse_error());
        }
        let record = parse_enrollment_record(&entry.path(), name)?;
        if record.status == "issued" {
            if let Some(cert_sha) = &record.certificate_sha256 {
                if !certs.insert(cert_sha.to_ascii_lowercase()) {
                    return Err(enrollment_parse_error());
                }
            }
            if let Some(prev_sha) = &record.previous_certificate_sha256 {
                if !certs.insert(prev_sha.to_ascii_lowercase()) {
                    return Err(enrollment_parse_error());
                }
            }
        }
        out.push(record);
    }
    Ok(out)
}

fn append_audit(
    state_dir: &Path,
    already_revoked: bool,
    record: &RevocationRecord,
    context_id: &str,
) -> Result<PathBuf, CaError> {
    let path = audit_log_path(state_dir);
    let metadata = fs::symlink_metadata(&path).map_err(|_| {
        CaError::new(
            500,
            "audit_log_unavailable",
            "revocation audit log is missing or unreadable",
        )
    })?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(CaError::new(
            500,
            "audit_log_unavailable",
            "revocation audit log must be a regular non-symlink file",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o077 != 0 {
            return Err(CaError::new(
                500,
                "audit_log_unavailable",
                "revocation audit log permissions are too open; require 0600",
            ));
        }
    }
    let entry = serde_json::json!({
        "format": 1,
        "event": "revocation",
        "action": if already_revoked { "revoke_already_effective" } else { "revoke" },
        "already_revoked": already_revoked,
        "enrollment_id": record.enrollment_id,
        "token_id": record.token_id,
        "agent_id": record.agent_id,
        "context_id": context_id,
        "certificate_sha256": record.certificate_sha256,
        "revoked_at_unix": record.revoked_at_unix,
        "reason": record.reason,
    });
    let mut line = serde_json::to_vec(&entry)
        .map_err(|_| CaError::internal("cannot encode revocation audit entry"))?;
    line.push(b'\n');
    let mut options = OpenOptions::new();
    options.append(true);
    let mut file = options.open(&path).map_err(|_| {
        CaError::new(
            500,
            "audit_log_unavailable",
            "revocation audit log is missing or unreadable",
        )
    })?;
    use std::io::Write as _;
    file.write_all(&line)
        .and_then(|_| file.sync_data())
        .map_err(|_| {
            CaError::new(
                500,
                "audit_log_unavailable",
                "cannot append durable revocation audit entry",
            )
        })?;
    Ok(path)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StateMeta {
    pub format: u32,
    pub created_at_unix: i64,
    pub ca_certificate_sha256: String,
    pub tls_ca_certificate_sha256: String,
    pub tls_server_certificate_sha256: String,
    pub agent_validity_days: i64,
    pub server_sans: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TokenRecord {
    pub token_id: String,
    pub token_hash: String,
    pub context_id: String,
    pub host_fingerprint: String,
    pub agent_id: String,
    #[serde(default)]
    pub csr_sha256: Option<String>,
    pub created_at_unix: i64,
    pub expires_at_unix: i64,
    pub ttl_seconds: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClaimRecord {
    pub token_id: String,
    pub enrollment_id: String,
    pub claimed_at_unix: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnrollmentRecord {
    pub enrollment_id: String,
    pub token_id: String,
    pub context_id: String,
    pub agent_id: String,
    pub host_fingerprint: String,
    #[serde(default)]
    pub csr_sha256: Option<String>,
    pub status: String,
    #[serde(default)]
    pub issued_at_unix: Option<i64>,
    #[serde(default)]
    pub serial_hex: Option<String>,
    #[serde(default)]
    pub not_before_unix: Option<i64>,
    #[serde(default)]
    pub not_after_unix: Option<i64>,
    #[serde(default)]
    pub certificate_pem: Option<String>,
    #[serde(default)]
    pub certificate_sha256: Option<String>,
    /// Previous leaf accepted during the renewal overlap window. It is bound
    /// to the same enrollment/agent and serial, but is not the active leaf.
    #[serde(default)]
    pub previous_certificate_sha256: Option<String>,
    #[serde(default)]
    pub previous_serial_hex: Option<String>,
    #[serde(default)]
    pub previous_not_after_unix: Option<i64>,
    #[serde(default)]
    pub renewed_at_unix: Option<i64>,
    #[serde(default)]
    pub error_code: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnrollRequest {
    pub token: String,
    pub context_id: String,
    pub host_fingerprint: String,
    pub csr_pem: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnrollResponse {
    pub ok: bool,
    pub enrollment_id: String,
    pub context_id: String,
    pub agent_id: String,
    pub host_fingerprint: String,
    pub certificate_pem: String,
    pub certificate_sha256: String,
    pub serial_hex: String,
    pub not_before_unix: i64,
    pub not_after_unix: i64,
    pub client_ca_certificate_pem: String,
    pub server_ca_certificate_pem: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct InitReport {
    pub ok: bool,
    pub state_dir: String,
    pub ca_certificate_sha256: String,
    pub ca_certificate_file: String,
    pub ca_key_file: String,
    pub tls_ca_certificate_sha256: String,
    pub tls_ca_certificate_file: String,
    pub tls_ca_key_file: String,
    pub server_certificate_sha256: String,
    pub server_certificate_file: String,
    pub server_key_file: String,
    pub agent_validity_days: i64,
    pub server_sans: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ShowReport {
    pub ok: bool,
    pub state_dir: String,
    pub ca_certificate_sha256: String,
    pub ca_certificate_file: String,
    pub tls_ca_certificate_sha256: String,
    pub tls_ca_certificate_file: String,
    pub server_certificate_sha256: String,
    pub server_certificate_file: String,
    pub agent_validity_days: i64,
    pub server_sans: Vec<String>,
    pub tokens: usize,
    pub enrollments: usize,
    pub claims: usize,
    pub revocations: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct TokenCreateReport {
    pub ok: bool,
    pub token_id: String,
    pub token_file: String,
    pub context_id: String,
    pub agent_id: String,
    pub host_fingerprint: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub csr_sha256: Option<String>,
    pub created_at_unix: i64,
    pub expires_at_unix: i64,
    pub ttl_seconds: u64,
    pub max_ttl_seconds: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct EnrollmentShow {
    pub ok: bool,
    pub token_id: String,
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enrollment_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub context_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub agent_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host_fingerprint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub csr_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub created_at_unix: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at_unix: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub issued_at_unix: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub serial_hex: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub not_before_unix: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub not_after_unix: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub certificate_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub previous_certificate_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub previous_serial_hex: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub previous_not_after_unix: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub renewed_at_unix: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub certificate_pem: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub certificate_file: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub revoked: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub revoked_at_unix: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub revocation_reason: Option<String>,
    pub claim_exists: bool,
}

/// Durable revocation record for one issued enrollment. Public metadata only:
/// never contains a token secret, private key, CSR body or token hash.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RevocationRecord {
    pub format: u32,
    pub enrollment_id: String,
    pub token_id: String,
    pub agent_id: String,
    pub certificate_sha256: String,
    pub revoked_at_unix: i64,
    #[serde(default)]
    pub reason: Option<String>,
}

/// Operator-selected identifier for `revoke`.
#[derive(Debug, Clone)]
pub enum RevokeTarget {
    EnrollmentId(String),
    TokenId(String),
    CertificateSha256(String),
    CertificateFile(PathBuf),
}

#[derive(Debug, Clone, Serialize)]
pub struct RevokeReport {
    pub ok: bool,
    pub revoked: bool,
    pub already_revoked: bool,
    pub enrollment_id: String,
    pub token_id: String,
    pub agent_id: String,
    pub context_id: String,
    pub certificate_sha256: String,
    pub revoked_at_unix: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    pub audit_log: String,
}

/// Successful HTTP authorization of a verified mTLS leaf certificate against
/// its issued enrollment and the current revocation state.
#[derive(Debug, Clone, Serialize)]
pub struct ControlAuthorization {
    pub enrollment_id: String,
    pub token_id: String,
    pub context_id: String,
    pub agent_id: String,
    pub certificate_sha256: String,
}

fn state_path(state_dir: &Path, name: &str) -> PathBuf {
    state_dir.join(name)
}

fn write_state_meta(state_dir: &Path, meta: &StateMeta) -> Result<(), CaError> {
    let bytes = serde_json::to_vec_pretty(meta)
        .map_err(|_| CaError::internal("cannot encode state metadata"))?;
    atomic_replace(
        &state_path(state_dir, STATE_META_FILE),
        &bytes,
        0o644,
        "state metadata",
    )
}

fn load_state(state_dir: &Path) -> Result<StateMeta, CaError> {
    ensure_private_dir(state_dir, false)?;
    let raw = read_public_string(
        &state_path(state_dir, STATE_META_FILE),
        "state metadata",
        false,
    )?;
    let meta: StateMeta = serde_json::from_str(&raw)
        .map_err(|_| CaError::new(500, "state_corrupt", "state metadata is not valid"))?;
    if meta.format != STATE_FORMAT {
        return Err(CaError::new(
            500,
            "state_corrupt",
            "unsupported state format",
        ));
    }
    Ok(meta)
}

fn ensure_state_subdirs(state_dir: &Path) -> Result<(), CaError> {
    for name in [TOKENS_DIR, ENROLLMENTS_DIR] {
        ensure_private_dir(&state_path(state_dir, name), true)?;
    }
    Ok(())
}

fn make_ca(cn: &str) -> Result<(String, String), CaError> {
    let key = KeyPair::generate().map_err(|_| CaError::internal("cannot generate CA key"))?;
    let mut params = CertificateParams::new(Vec::<String>::new())
        .map_err(|_| CaError::internal("cannot build CA certificate parameters"))?;
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params
        .distinguished_name
        .push(DnType::CommonName, cn.to_string());
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    params.not_before = OffsetDateTime::now_utc() - Duration::minutes(5);
    params.not_after = OffsetDateTime::now_utc() + Duration::days(CA_VALIDITY_DAYS);
    params.use_authority_key_identifier_extension = true;
    params.serial_number = Some(random_serial()?);
    let cert = params
        .self_signed(&key)
        .map_err(|_| CaError::internal("cannot self-sign CA certificate"))?;
    Ok((key.serialize_pem(), cert.pem()))
}

fn make_server_cert(
    tls_ca_key_pem: &str,
    tls_ca_cert_pem: &str,
    server_name: &str,
) -> Result<(String, String), CaError> {
    validate_label(server_name, "server-name")
        .map_err(|_| CaError::bad_request("invalid_request", "server-name must be a DNS label"))?;
    let key =
        KeyPair::generate().map_err(|_| CaError::internal("cannot generate server TLS key"))?;
    let mut params = CertificateParams::new(vec![server_name.to_string()])
        .map_err(|_| CaError::internal("cannot build server certificate parameters"))?;
    params
        .distinguished_name
        .push(DnType::CommonName, server_name.to_string());
    if let Ok(ip) = "127.0.0.1".parse::<IpAddr>() {
        params.subject_alt_names.push(SanType::IpAddress(ip));
    }
    params.is_ca = IsCa::NoCa;
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    params.not_before = OffsetDateTime::now_utc() - Duration::minutes(5);
    params.not_after = OffsetDateTime::now_utc() + Duration::days(SERVER_CERT_VALIDITY_DAYS);
    params.use_authority_key_identifier_extension = true;
    params.serial_number = Some(random_serial()?);
    let ca_key = KeyPair::from_pem(tls_ca_key_pem)
        .map_err(|_| CaError::internal("TLS CA key is not a valid PEM key"))?;
    let issuer = Issuer::from_ca_cert_pem(tls_ca_cert_pem, &ca_key)
        .map_err(|_| CaError::internal("TLS CA certificate is not a valid CA certificate"))?;
    let cert = params
        .signed_by(&key, &issuer)
        .map_err(|_| CaError::internal("cannot sign server TLS certificate"))?;
    Ok((key.serialize_pem(), cert.pem()))
}

/// Initialize internal lab/control-plane CA material in `state_dir`.
/// Refuses to overwrite an existing initialized state. The agent CA signing
/// key, the TLS CA key and the server TLS key are distinct files and keys.
pub fn init_state(
    state_dir: &Path,
    ca_common_name: &str,
    tls_ca_common_name: &str,
    server_name: &str,
    agent_validity_days: i64,
) -> Result<InitReport, CaError> {
    if ca_common_name.trim().is_empty() || tls_ca_common_name.trim().is_empty() {
        return Err(CaError::bad_request(
            "invalid_request",
            "CA common names must not be empty",
        ));
    }
    validate_label(server_name, "server-name")?;
    if agent_validity_days <= 0 || agent_validity_days > MAX_AGENT_VALIDITY_DAYS {
        return Err(CaError::bad_request(
            "invalid_request",
            format!("agent-validity-days must be between 1 and {MAX_AGENT_VALIDITY_DAYS}"),
        ));
    }
    ensure_private_dir(state_dir, true)?;
    for existing in [
        CA_KEY_FILE,
        CA_CERT_FILE,
        TLS_CA_KEY_FILE,
        TLS_CA_CERT_FILE,
        SERVER_KEY_FILE,
        SERVER_CERT_FILE,
        STATE_META_FILE,
        AUDIT_LOG_FILE,
    ] {
        if fs::symlink_metadata(state_path(state_dir, existing)).is_ok() {
            return Err(CaError::conflict(
                "already_initialized",
                format!("state already initialized ({existing}); refusing to overwrite"),
            ));
        }
    }
    let (ca_key_pem, ca_cert_pem) = make_ca(ca_common_name)?;
    let (tls_ca_key_pem, tls_ca_cert_pem) = make_ca(tls_ca_common_name)?;
    let (server_key_pem, server_cert_pem) =
        make_server_cert(&tls_ca_key_pem, &tls_ca_cert_pem, server_name)?;
    let ca_der = cert_der(&ca_cert_pem)?;
    let tls_ca_der = cert_der(&tls_ca_cert_pem)?;
    let server_der = cert_der(&server_cert_pem)?;
    let meta = StateMeta {
        format: STATE_FORMAT,
        created_at_unix: now_unix(),
        ca_certificate_sha256: sha256_hex(&ca_der),
        tls_ca_certificate_sha256: sha256_hex(&tls_ca_der),
        tls_server_certificate_sha256: sha256_hex(&server_der),
        agent_validity_days,
        server_sans: vec![server_name.to_string(), "127.0.0.1".to_string()],
    };
    let mut created: Vec<PathBuf> = Vec::new();
    let result = (|| -> Result<(), CaError> {
        create_new_file(
            &state_path(state_dir, CA_KEY_FILE),
            ca_key_pem.as_bytes(),
            0o600,
            "CA key",
        )?;
        created.push(state_path(state_dir, CA_KEY_FILE));
        create_new_file(
            &state_path(state_dir, CA_CERT_FILE),
            ca_cert_pem.as_bytes(),
            0o644,
            "CA certificate",
        )?;
        created.push(state_path(state_dir, CA_CERT_FILE));
        create_new_file(
            &state_path(state_dir, TLS_CA_KEY_FILE),
            tls_ca_key_pem.as_bytes(),
            0o600,
            "TLS CA key",
        )?;
        created.push(state_path(state_dir, TLS_CA_KEY_FILE));
        create_new_file(
            &state_path(state_dir, TLS_CA_CERT_FILE),
            tls_ca_cert_pem.as_bytes(),
            0o644,
            "TLS CA certificate",
        )?;
        created.push(state_path(state_dir, TLS_CA_CERT_FILE));
        create_new_file(
            &state_path(state_dir, SERVER_KEY_FILE),
            server_key_pem.as_bytes(),
            0o600,
            "server TLS key",
        )?;
        created.push(state_path(state_dir, SERVER_KEY_FILE));
        create_new_file(
            &state_path(state_dir, SERVER_CERT_FILE),
            server_cert_pem.as_bytes(),
            0o644,
            "server TLS certificate",
        )?;
        created.push(state_path(state_dir, SERVER_CERT_FILE));
        write_state_meta(state_dir, &meta)?;
        created.push(state_path(state_dir, STATE_META_FILE));
        ensure_state_subdirs(state_dir)?;
        ensure_private_dir(&revocations_dir(state_dir), true)?;
        create_new_file(&audit_log_path(state_dir), b"", 0o600, "audit log")?;
        created.push(audit_log_path(state_dir));
        sync_dir(state_dir)?;
        Ok(())
    })();
    if let Err(error) = result {
        for path in created.iter().rev() {
            if fs::remove_file(path).is_err() {
                // Best-effort rollback of files we created.
            }
        }
        return Err(error);
    }
    Ok(InitReport {
        ok: true,
        state_dir: state_dir.display().to_string(),
        ca_certificate_sha256: meta.ca_certificate_sha256.clone(),
        ca_certificate_file: state_path(state_dir, CA_CERT_FILE).display().to_string(),
        ca_key_file: state_path(state_dir, CA_KEY_FILE).display().to_string(),
        tls_ca_certificate_sha256: meta.tls_ca_certificate_sha256.clone(),
        tls_ca_certificate_file: state_path(state_dir, TLS_CA_CERT_FILE)
            .display()
            .to_string(),
        tls_ca_key_file: state_path(state_dir, TLS_CA_KEY_FILE).display().to_string(),
        server_certificate_sha256: meta.tls_server_certificate_sha256.clone(),
        server_certificate_file: state_path(state_dir, SERVER_CERT_FILE)
            .display()
            .to_string(),
        server_key_file: state_path(state_dir, SERVER_KEY_FILE).display().to_string(),
        agent_validity_days,
        server_sans: meta.server_sans,
    })
}

fn cert_der(pem: &str) -> Result<Vec<u8>, CaError> {
    let (_, block) = parse_x509_pem(pem.as_bytes())
        .map_err(|_| CaError::internal("certificate is not valid PEM"))?;
    if block.label != "CERTIFICATE" {
        return Err(CaError::internal("certificate PEM has an unexpected label"));
    }
    Ok(block.contents)
}

/// Public management status; never reads or returns private keys.
pub fn show_state(state_dir: &Path) -> Result<ShowReport, CaError> {
    let meta = load_state(state_dir)?;
    let ca_cert = read_public_string(
        &state_path(state_dir, CA_CERT_FILE),
        "CA certificate",
        false,
    )?;
    let tls_ca_cert = read_public_string(
        &state_path(state_dir, TLS_CA_CERT_FILE),
        "TLS CA certificate",
        false,
    )?;
    let server_cert = read_public_string(
        &state_path(state_dir, SERVER_CERT_FILE),
        "server certificate",
        false,
    )?;
    let _ = cert_der(&ca_cert)?;
    let _ = cert_der(&tls_ca_cert)?;
    let _ = cert_der(&server_cert)?;
    let revocations = load_revocations(state_dir)?;
    Ok(ShowReport {
        ok: true,
        state_dir: state_dir.display().to_string(),
        ca_certificate_sha256: meta.ca_certificate_sha256,
        ca_certificate_file: state_path(state_dir, CA_CERT_FILE).display().to_string(),
        tls_ca_certificate_sha256: meta.tls_ca_certificate_sha256,
        tls_ca_certificate_file: state_path(state_dir, TLS_CA_CERT_FILE)
            .display()
            .to_string(),
        server_certificate_sha256: meta.tls_server_certificate_sha256,
        server_certificate_file: state_path(state_dir, SERVER_CERT_FILE)
            .display()
            .to_string(),
        agent_validity_days: meta.agent_validity_days,
        server_sans: meta.server_sans,
        tokens: fs::read_dir(state_path(state_dir, TOKENS_DIR))
            .map(|entries| {
                entries
                    .filter_map(Result::ok)
                    .filter(|entry| entry.file_name().to_string_lossy().ends_with(".json"))
                    .count()
            })
            .unwrap_or(0),
        enrollments: fs::read_dir(state_path(state_dir, ENROLLMENTS_DIR))
            .map(|entries| {
                entries
                    .filter_map(Result::ok)
                    .filter(|entry| entry.file_name().to_string_lossy().ends_with(".json"))
                    .count()
            })
            .unwrap_or(0),
        claims: fs::read_dir(state_path(state_dir, TOKENS_DIR))
            .map(|entries| {
                entries
                    .filter_map(Result::ok)
                    .filter(|entry| entry.file_name().to_string_lossy().ends_with(".claim"))
                    .count()
            })
            .unwrap_or(0),
        revocations: revocations.len(),
    })
}

fn token_record_path(state_dir: &Path, token_id: &str) -> PathBuf {
    state_path(state_dir, TOKENS_DIR).join(format!("{token_id}.json"))
}

fn claim_path(state_dir: &Path, token_id: &str) -> PathBuf {
    state_path(state_dir, TOKENS_DIR).join(format!("{token_id}.claim"))
}

fn enrollment_path(state_dir: &Path, token_id: &str) -> PathBuf {
    state_path(state_dir, ENROLLMENTS_DIR).join(format!("{token_id}.json"))
}

fn load_token_record(state_dir: &Path, token_id: &str) -> Result<Option<TokenRecord>, CaError> {
    let path = token_record_path(state_dir, token_id);
    match fs::read_to_string(&path) {
        Ok(raw) => serde_json::from_str(&raw)
            .map(Some)
            .map_err(|_| CaError::internal("token record is corrupt")),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(_) => Err(CaError::internal("cannot read token record")),
    }
}

fn load_enrollment_record(
    state_dir: &Path,
    token_id: &str,
) -> Result<Option<EnrollmentRecord>, CaError> {
    let path = enrollment_path(state_dir, token_id);
    match fs::read_to_string(&path) {
        Ok(raw) => serde_json::from_str(&raw)
            .map(Some)
            .map_err(|_| CaError::internal("enrollment record is corrupt")),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(_) => Err(CaError::internal("cannot read enrollment record")),
    }
}

fn parse_token_secret(token: &str) -> Result<(String, String), CaError> {
    if token.len() > 256 {
        return Err(CaError::unauthorized(
            "token_invalid",
            "enrollment token is not valid",
        ));
    }
    let mut parts = token.trim().split('.');
    let (Some(prefix), Some(token_id), Some(secret), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(CaError::unauthorized(
            "token_invalid",
            "enrollment token is not valid",
        ));
    };
    if prefix != TOKEN_PREFIX
        || token_id.len() != 32
        || !token_id.chars().all(|ch| ch.is_ascii_hexdigit())
        || secret.len() < 32
        || secret.len() > 128
        || !secret
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_'))
    {
        return Err(CaError::unauthorized(
            "token_invalid",
            "enrollment token is not valid",
        ));
    }
    Ok((token_id.to_ascii_lowercase(), secret.to_string()))
}

/// Create a one-time token bound to context, expected host fingerprint,
/// expected agent id and optionally an exact CSR PEM digest. The plaintext
/// token is written only to `out` with mode 0600; state stores only its hash.
#[allow(clippy::too_many_arguments)]
pub fn create_token(
    state_dir: &Path,
    context_id: &str,
    host_fingerprint: &str,
    agent_id: &str,
    csr_sha256: Option<&str>,
    ttl_seconds: u64,
    out: &Path,
) -> Result<TokenCreateReport, CaError> {
    load_state(state_dir)?;
    validate_label(context_id, "context-id")?;
    validate_label(agent_id, "agent-id")?;
    let host_fingerprint = normalize_hex64(host_fingerprint, "host-fingerprint")?;
    let csr_sha256 = match csr_sha256 {
        Some(value) => Some(normalize_hex64(value, "csr-sha256")?),
        None => None,
    };
    validate_ttl(ttl_seconds)?;
    if out.as_os_str().is_empty() {
        return Err(CaError::bad_request(
            "invalid_request",
            "token output path must not be empty",
        ));
    }
    match fs::symlink_metadata(out) {
        Ok(_) => {
            return Err(CaError::conflict(
                "token_file_exists",
                "token output file already exists; refusing to overwrite",
            ))
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return Err(CaError::internal("cannot inspect token output path")),
    }
    let token_id = random_hex(16)?;
    let secret_bytes = random_bytes(32)?;
    let secret = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(secret_bytes);
    let token = format!("{TOKEN_PREFIX}.{token_id}.{secret}");
    let created_at_unix = now_unix();
    let expires_at_unix = created_at_unix + i64::try_from(ttl_seconds).unwrap_or(i64::MAX);
    let record = TokenRecord {
        token_id: token_id.clone(),
        token_hash: sha256_hex(secret.as_bytes()),
        context_id: context_id.to_string(),
        host_fingerprint: host_fingerprint.clone(),
        agent_id: agent_id.to_string(),
        csr_sha256: csr_sha256.clone(),
        created_at_unix,
        expires_at_unix,
        ttl_seconds,
    };
    ensure_state_subdirs(state_dir)?;
    let record_path = token_record_path(state_dir, &token_id);
    let record_bytes = serde_json::to_vec_pretty(&record)
        .map_err(|_| CaError::internal("cannot encode token record"))?;
    create_new_file(&record_path, &record_bytes, 0o600, "token record")?;
    let token_bytes = format!("{token}\n");
    if let Err(error) = create_new_file(out, token_bytes.as_bytes(), 0o600, "token file") {
        if fs::remove_file(&record_path).is_err() {
            // Best-effort cleanup.
        }
        return Err(error);
    }
    Ok(TokenCreateReport {
        ok: true,
        token_id,
        token_file: out.display().to_string(),
        context_id: context_id.to_string(),
        agent_id: agent_id.to_string(),
        host_fingerprint,
        csr_sha256,
        created_at_unix,
        expires_at_unix,
        ttl_seconds,
        max_ttl_seconds: MAX_TOKEN_TTL_SECONDS,
    })
}

/// Return the DER SHA-256 of the first certificate in `pem`.
pub fn certificate_sha256(pem: &str) -> Result<String, CaError> {
    let der = cert_der(pem)?;
    Ok(sha256_hex(&der))
}

fn csr_subject_common_name(csr_pem: &str) -> Result<String, CaError> {
    let (_, block) = parse_x509_pem(csr_pem.as_bytes())
        .map_err(|_| CaError::bad_request("invalid_csr", "CSR is not valid PEM"))?;
    if block.label != "CERTIFICATE REQUEST" {
        return Err(CaError::bad_request(
            "invalid_csr",
            "CSR PEM must contain a CERTIFICATE REQUEST block",
        ));
    }
    let (_, csr) = X509CertificationRequest::from_der(&block.contents)
        .map_err(|_| CaError::bad_request("invalid_csr", "CSR is not a valid PKCS#10 request"))?;
    let cn = csr
        .certification_request_info
        .subject
        .iter_attributes()
        .find(|attr| attr.attr_type().to_id_string() == "2.5.4.3")
        .and_then(|attr| attr.as_str().ok())
        .map(|value| value.to_string())
        .ok_or_else(|| CaError::bad_request("invalid_csr", "CSR has no common name"))?;
    Ok(cn)
}

struct IssuedCertificate {
    certificate_pem: String,
    certificate_sha256: String,
    serial_hex: String,
    not_before_unix: i64,
    not_after_unix: i64,
    agent_id: String,
}

fn issue_certificate(
    ca_key_pem: &str,
    ca_cert_pem: &str,
    csr_pem: &str,
    expected_agent_id: &str,
    validity_days: i64,
) -> Result<IssuedCertificate, CaError> {
    let csr = CertificateSigningRequestParams::from_pem(csr_pem).map_err(|_| {
        CaError::bad_request("invalid_csr", "CSR signature or encoding is not valid")
    })?;
    let cn = csr_subject_common_name(csr_pem)?;
    if cn != expected_agent_id {
        return Err(CaError::forbidden(
            "agent_mismatch",
            "CSR common name does not match the expected agent identity",
        ));
    }
    let mut params = csr.params;
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, expected_agent_id.to_string());
    params.distinguished_name = dn;
    params.is_ca = IsCa::NoCa;
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    params.name_constraints = None;
    params.crl_distribution_points.clear();
    params.custom_extensions.clear();
    let san = format!("agent:{expected_agent_id}");
    let ia5 = Ia5String::try_from(san).map_err(|_| CaError::internal("cannot encode agent SAN"))?;
    params.subject_alt_names = vec![SanType::URI(ia5)];
    params.not_before = OffsetDateTime::now_utc() - Duration::minutes(5);
    params.not_after = OffsetDateTime::now_utc() + Duration::days(validity_days);
    params.use_authority_key_identifier_extension = true;
    params.serial_number = Some(random_serial()?);
    let ca_key = KeyPair::from_pem(ca_key_pem)
        .map_err(|_| CaError::internal("CA signing key is not a valid PEM key"))?;
    let issuer = Issuer::from_ca_cert_pem(ca_cert_pem, &ca_key)
        .map_err(|_| CaError::internal("CA certificate is not a valid CA certificate"))?;
    let cert = params
        .signed_by(&csr.public_key, &issuer)
        .map_err(|_| CaError::internal("cannot sign agent certificate"))?;
    let certificate_pem = cert.pem();
    let (_, block) = parse_x509_pem(certificate_pem.as_bytes())
        .map_err(|_| CaError::internal("issued certificate is not valid PEM"))?;
    let (_, parsed) = parse_x509_certificate(&block.contents)
        .map_err(|_| CaError::internal("issued certificate is not valid X.509"))?;
    let serial_hex = hex_lower(parsed.raw_serial()).to_ascii_uppercase();
    Ok(IssuedCertificate {
        certificate_sha256: sha256_hex(&block.contents),
        certificate_pem,
        serial_hex,
        not_before_unix: parsed.validity().not_before.timestamp(),
        not_after_unix: parsed.validity().not_after.timestamp(),
        agent_id: expected_agent_id.to_string(),
    })
}

fn write_enrollment_record(state_dir: &Path, record: &EnrollmentRecord) -> Result<(), CaError> {
    let bytes = serde_json::to_vec_pretty(record)
        .map_err(|_| CaError::internal("cannot encode enrollment record"))?;
    atomic_replace(
        &enrollment_path(state_dir, &record.token_id),
        &bytes,
        0o600,
        "enrollment record",
    )
}

/// Process one enrollment request. Single-use claim is an atomic
/// `create_new` of `tokens/<id>.claim` after token/context/fingerprint/CSR
/// binding checks. A claimed token never issues a second certificate; a
/// lost response remains recoverable via the persisted enrollment record.
pub fn enroll(state_dir: &Path, request: &EnrollRequest) -> Result<EnrollResponse, CaError> {
    let meta = load_state(state_dir)?;
    validate_label(&request.context_id, "context-id")?;
    let host_fingerprint = normalize_hex64(&request.host_fingerprint, "host-fingerprint")?;
    if request.csr_pem.len() > MAX_CSR_BYTES {
        return Err(CaError::bad_request("invalid_csr", "CSR is too large"));
    }
    let (token_id, secret) = parse_token_secret(&request.token)?;
    let record = load_token_record(state_dir, &token_id)?
        .ok_or_else(|| CaError::unauthorized("token_invalid", "enrollment token is not valid"))?;
    if !constant_time_eq(
        record.token_hash.as_bytes(),
        sha256_hex(secret.as_bytes()).as_bytes(),
    ) {
        return Err(CaError::unauthorized(
            "token_invalid",
            "enrollment token is not valid",
        ));
    }
    let now = now_unix();
    if now >= record.expires_at_unix {
        return Err(CaError::unauthorized(
            "token_expired",
            "enrollment token is expired",
        ));
    }
    if fs::symlink_metadata(claim_path(state_dir, &token_id)).is_ok() {
        return Err(CaError::conflict(
            "token_consumed",
            "enrollment token has already been used",
        ));
    }
    if request.context_id != record.context_id {
        return Err(CaError::forbidden(
            "context_mismatch",
            "enrollment token is bound to a different context",
        ));
    }
    if host_fingerprint != record.host_fingerprint {
        return Err(CaError::forbidden(
            "host_fingerprint_mismatch",
            "host fingerprint does not match the enrollment token",
        ));
    }
    // Verify CSR proof-of-possession and expected identity before claiming.
    let csr = CertificateSigningRequestParams::from_pem(&request.csr_pem).map_err(|_| {
        CaError::bad_request("invalid_csr", "CSR signature or encoding is not valid")
    })?;
    let _ = csr;
    let cn = csr_subject_common_name(&request.csr_pem)?;
    if cn != record.agent_id {
        return Err(CaError::forbidden(
            "agent_mismatch",
            "CSR common name does not match the expected agent identity",
        ));
    }
    let csr_sha256 = sha256_hex(request.csr_pem.as_bytes());
    if let Some(expected) = &record.csr_sha256 {
        if !constant_time_eq(expected.as_bytes(), csr_sha256.as_bytes()) {
            return Err(CaError::forbidden(
                "csr_mismatch",
                "CSR does not match the CSR bound to the enrollment token",
            ));
        }
    }
    let ca_key_pem =
        read_public_string(&state_path(state_dir, CA_KEY_FILE), "CA signing key", true)?;
    let ca_cert_pem = read_public_string(
        &state_path(state_dir, CA_CERT_FILE),
        "CA certificate",
        false,
    )?;
    let tls_ca_cert_pem = read_public_string(
        &state_path(state_dir, TLS_CA_CERT_FILE),
        "TLS CA certificate",
        false,
    )?;
    let enrollment_id = random_hex(16)?;
    let claim = ClaimRecord {
        token_id: token_id.clone(),
        enrollment_id: enrollment_id.clone(),
        claimed_at_unix: now,
    };
    let claim_bytes =
        serde_json::to_vec_pretty(&claim).map_err(|_| CaError::internal("cannot encode claim"))?;
    if create_new_file(
        &claim_path(state_dir, &token_id),
        &claim_bytes,
        0o600,
        "token claim",
    )
    .is_err()
    {
        return Err(CaError::conflict(
            "token_consumed",
            "enrollment token has already been used",
        ));
    }
    match issue_certificate(
        &ca_key_pem,
        &ca_cert_pem,
        &request.csr_pem,
        &record.agent_id,
        meta.agent_validity_days,
    ) {
        Ok(issued) => {
            let issued_at = now_unix();
            let record_out = EnrollmentRecord {
                enrollment_id: enrollment_id.clone(),
                token_id: token_id.clone(),
                context_id: record.context_id.clone(),
                agent_id: record.agent_id.clone(),
                host_fingerprint: record.host_fingerprint.clone(),
                csr_sha256: record.csr_sha256.clone(),
                status: "issued".to_string(),
                issued_at_unix: Some(issued_at),
                serial_hex: Some(issued.serial_hex.clone()),
                not_before_unix: Some(issued.not_before_unix),
                not_after_unix: Some(issued.not_after_unix),
                certificate_pem: Some(issued.certificate_pem.clone()),
                certificate_sha256: Some(issued.certificate_sha256.clone()),
                previous_certificate_sha256: None,
                previous_serial_hex: None,
                previous_not_after_unix: None,
                renewed_at_unix: None,
                error_code: None,
            };
            write_enrollment_record(state_dir, &record_out)?;
            Ok(EnrollResponse {
                ok: true,
                enrollment_id,
                context_id: record.context_id,
                agent_id: issued.agent_id,
                host_fingerprint: record.host_fingerprint,
                certificate_pem: issued.certificate_pem,
                certificate_sha256: issued.certificate_sha256,
                serial_hex: issued.serial_hex,
                not_before_unix: issued.not_before_unix,
                not_after_unix: issued.not_after_unix,
                client_ca_certificate_pem: ca_cert_pem,
                server_ca_certificate_pem: tls_ca_cert_pem,
            })
        }
        Err(error) => {
            let failed = EnrollmentRecord {
                enrollment_id,
                token_id: token_id.clone(),
                context_id: record.context_id.clone(),
                agent_id: record.agent_id.clone(),
                host_fingerprint: record.host_fingerprint.clone(),
                csr_sha256: record.csr_sha256.clone(),
                status: "failed".to_string(),
                issued_at_unix: None,
                serial_hex: None,
                not_before_unix: None,
                not_after_unix: None,
                certificate_pem: None,
                certificate_sha256: None,
                previous_certificate_sha256: None,
                previous_serial_hex: None,
                previous_not_after_unix: None,
                renewed_at_unix: None,
                error_code: Some(error.code.clone()),
            };
            write_enrollment_record(state_dir, &failed)?;
            Err(CaError::new(
                if error.status >= 400 { error.status } else { 500 },
                if error.code == "invalid_csr" || error.code == "agent_mismatch" {
                    &error.code
                } else {
                    "issuance_failed"
                },
                "certificate issuance failed after the token was claimed; check enrollment status before retrying",
            ))
        }
    }
}

/// Request body for leaf renewal over the mTLS control listener. It is bound
/// to the authenticated client leaf and to the existing enrollment/CSR.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RenewRequest {
    pub csr_pem: String,
    pub current_certificate_sha256: String,
}

/// Result of a leaf renewal (`W2-09`). Same key and identity; no key or CA
/// rotation. The previous leaf remains authorized for the overlap window until
/// the next renewal or until it expires; revocation by enrollment revokes both
/// the active and previous serials.
#[derive(Debug, Clone, Serialize)]
pub struct RenewResponse {
    pub ok: bool,
    pub enrollment_id: String,
    pub context_id: String,
    pub agent_id: String,
    pub host_fingerprint: String,
    pub certificate_pem: String,
    pub certificate_sha256: String,
    pub serial_hex: String,
    pub not_before_unix: i64,
    pub not_after_unix: i64,
    pub previous_certificate_sha256: String,
    pub renewed_at_unix: i64,
    pub client_ca_certificate_pem: String,
    pub server_ca_certificate_pem: String,
}

/// Renew the client leaf for an already enrolled identity. The caller must
/// authenticate with the current leaf over the mTLS control listener; this
/// function re-runs `authorize_control` and checks the request's current
/// certificate digest, CSR proof-of-possession, same public key, enrollment
/// binding and renewal window. It never changes the private key or CA and
/// never issues for an unenrolled/revoked identity.
pub fn renew_leaf(
    state_dir: &Path,
    request: &RenewRequest,
    client_leaf_der: &[u8],
    client_common_name: Option<&str>,
) -> Result<RenewResponse, CaError> {
    if request.csr_pem.len() > MAX_CSR_BYTES {
        return Err(CaError::bad_request("invalid_csr", "CSR is too large"));
    }
    let requested_sha =
        normalize_hex64(&request.current_certificate_sha256, "current-cert-sha256")?;
    let authorization = authorize_control(state_dir, client_leaf_der, client_common_name)?;
    if requested_sha != authorization.certificate_sha256 {
        return Err(CaError::forbidden(
            "identity_not_authorized",
            "current certificate digest does not match the authenticated client leaf",
        ));
    }
    let (_, leaf_cert) = parse_x509_certificate(client_leaf_der).map_err(|_| {
        CaError::forbidden(
            "identity_not_authorized",
            "client certificate is not authorized",
        )
    })?;
    let leaf_serial_hex = hex_lower(leaf_cert.raw_serial()).to_ascii_uppercase();
    let leaf_not_after = leaf_cert.validity().not_after.timestamp();
    let now = now_unix();
    let remaining = leaf_not_after.saturating_sub(now);
    if remaining <= 0 {
        return Err(CaError::forbidden(
            "certificate_expired",
            "current leaf certificate is expired",
        ));
    }
    if remaining > RENEWAL_WINDOW_SECONDS {
        return Err(CaError::conflict(
            "renewal_not_due",
            format!(
                "leaf renewal is available only within {RENEWAL_WINDOW_SECONDS} seconds before expiry"
            ),
        ));
    }
    let csr = CertificateSigningRequestParams::from_pem(&request.csr_pem).map_err(|_| {
        CaError::bad_request("invalid_csr", "CSR signature or encoding is not valid")
    })?;
    let csr_cn = csr_subject_common_name(&request.csr_pem)?;
    if csr_cn != authorization.agent_id {
        return Err(CaError::forbidden(
            "agent_mismatch",
            "CSR common name does not match the authenticated agent identity",
        ));
    }
    if csr.public_key.der_bytes() != leaf_cert.public_key().subject_public_key.data.as_ref() {
        return Err(CaError::bad_request(
            "invalid_csr",
            "leaf renewal requires the same key and CSR; key rotation is not supported",
        ));
    }
    let meta = load_state(state_dir)?;
    let enrollments = load_enrollment_index(state_dir)?;
    let mut enrollment = enrollments
        .into_iter()
        .find(|record| record.enrollment_id == authorization.enrollment_id)
        .ok_or_else(|| {
            CaError::forbidden(
                "identity_not_enrolled",
                "client certificate is not bound to an issued enrollment",
            )
        })?;
    if enrollment.status != "issued" {
        return Err(CaError::forbidden(
            "identity_not_enrolled",
            "client certificate is not bound to an issued enrollment",
        ));
    }
    let leaf_is_active = enrollment
        .certificate_sha256
        .as_deref()
        .map(|sha| sha.eq_ignore_ascii_case(&authorization.certificate_sha256))
        .unwrap_or(false);
    let leaf_is_previous = enrollment
        .previous_certificate_sha256
        .as_deref()
        .map(|sha| sha.eq_ignore_ascii_case(&authorization.certificate_sha256))
        .unwrap_or(false);
    if !leaf_is_active && !leaf_is_previous {
        return Err(CaError::forbidden(
            "identity_not_authorized",
            "client certificate does not match the enrollment record",
        ));
    }
    if let Some(bound_csr_sha256) = &enrollment.csr_sha256 {
        let request_csr_sha256 = sha256_hex(request.csr_pem.as_bytes());
        if !constant_time_eq(bound_csr_sha256.as_bytes(), request_csr_sha256.as_bytes()) {
            return Err(CaError::forbidden(
                "csr_mismatch",
                "CSR does not match the CSR bound to the enrollment",
            ));
        }
    }
    let ca_key_pem =
        read_public_string(&state_path(state_dir, CA_KEY_FILE), "CA signing key", true)?;
    let ca_cert_pem = read_public_string(
        &state_path(state_dir, CA_CERT_FILE),
        "CA certificate",
        false,
    )?;
    let tls_ca_cert_pem = read_public_string(
        &state_path(state_dir, TLS_CA_CERT_FILE),
        "TLS CA certificate",
        false,
    )?;
    let issued = issue_certificate(
        &ca_key_pem,
        &ca_cert_pem,
        &request.csr_pem,
        &authorization.agent_id,
        meta.agent_validity_days,
    )?;
    // Re-check authorization immediately before the atomic record replacement:
    // a revocation persisted in the meantime must prevent renewal.
    let confirmed = authorize_control(state_dir, client_leaf_der, client_common_name)?;
    if confirmed.enrollment_id != authorization.enrollment_id
        || confirmed.certificate_sha256 != authorization.certificate_sha256
    {
        return Err(CaError::forbidden(
            "identity_not_authorized",
            "client certificate is no longer the authenticated enrollment identity",
        ));
    }
    enrollment.serial_hex = Some(issued.serial_hex.clone());
    enrollment.not_before_unix = Some(issued.not_before_unix);
    enrollment.not_after_unix = Some(issued.not_after_unix);
    enrollment.certificate_pem = Some(issued.certificate_pem.clone());
    enrollment.certificate_sha256 = Some(issued.certificate_sha256.clone());
    enrollment.previous_certificate_sha256 = Some(authorization.certificate_sha256.clone());
    enrollment.previous_serial_hex = Some(leaf_serial_hex);
    enrollment.previous_not_after_unix = Some(leaf_not_after);
    enrollment.renewed_at_unix = Some(now);
    enrollment.error_code = None;
    write_enrollment_record(state_dir, &enrollment)?;
    Ok(RenewResponse {
        ok: true,
        enrollment_id: enrollment.enrollment_id,
        context_id: enrollment.context_id,
        agent_id: enrollment.agent_id,
        host_fingerprint: enrollment.host_fingerprint,
        certificate_pem: issued.certificate_pem,
        certificate_sha256: issued.certificate_sha256,
        serial_hex: issued.serial_hex,
        not_before_unix: issued.not_before_unix,
        not_after_unix: issued.not_after_unix,
        previous_certificate_sha256: authorization.certificate_sha256,
        renewed_at_unix: now,
        client_ca_certificate_pem: ca_cert_pem,
        server_ca_certificate_pem: tls_ca_cert_pem,
    })
}

/// Management recovery/status for a token and its enrollment. If issued, the
/// stored certificate can be returned and optionally written to `cert_out`.
pub fn enrollment_show(
    state_dir: &Path,
    token_id: &str,
    cert_out: Option<&Path>,
) -> Result<EnrollmentShow, CaError> {
    load_state(state_dir)?;
    let revocations = load_revocations(state_dir)?;
    let token_id = token_id.trim().to_ascii_lowercase();
    if token_id.len() != 32 || !token_id.chars().all(|ch| ch.is_ascii_hexdigit()) {
        return Err(CaError::bad_request(
            "invalid_request",
            "token-id must be 32 hexadecimal characters",
        ));
    }
    let record = load_token_record(state_dir, &token_id)?
        .ok_or_else(|| CaError::new(404, "token_not_found", "enrollment token does not exist"))?;
    let claim_exists = fs::symlink_metadata(claim_path(state_dir, &token_id)).is_ok();
    let enrollment = load_enrollment_record(state_dir, &token_id)?;
    let mut show = EnrollmentShow {
        ok: true,
        token_id: token_id.clone(),
        status: "unused".to_string(),
        enrollment_id: None,
        context_id: Some(record.context_id.clone()),
        agent_id: Some(record.agent_id.clone()),
        host_fingerprint: Some(record.host_fingerprint.clone()),
        csr_sha256: record.csr_sha256.clone(),
        created_at_unix: Some(record.created_at_unix),
        expires_at_unix: Some(record.expires_at_unix),
        issued_at_unix: None,
        serial_hex: None,
        not_before_unix: None,
        not_after_unix: None,
        certificate_sha256: None,
        previous_certificate_sha256: None,
        previous_serial_hex: None,
        previous_not_after_unix: None,
        renewed_at_unix: None,
        certificate_pem: None,
        certificate_file: None,
        error_code: None,
        revoked: None,
        revoked_at_unix: None,
        revocation_reason: None,
        claim_exists,
    };
    if let Some(enrollment) = enrollment {
        show.enrollment_id = Some(enrollment.enrollment_id.clone());
        show.status = enrollment.status.clone();
        show.issued_at_unix = enrollment.issued_at_unix;
        show.serial_hex = enrollment.serial_hex.clone();
        show.not_before_unix = enrollment.not_before_unix;
        show.not_after_unix = enrollment.not_after_unix;
        show.certificate_sha256 = enrollment.certificate_sha256.clone();
        show.previous_certificate_sha256 = enrollment.previous_certificate_sha256.clone();
        show.previous_serial_hex = enrollment.previous_serial_hex.clone();
        show.previous_not_after_unix = enrollment.previous_not_after_unix;
        show.renewed_at_unix = enrollment.renewed_at_unix;
        show.certificate_pem = enrollment.certificate_pem.clone();
        show.error_code = enrollment.error_code.clone();
        if let Some(revocation) = revocations.get(&enrollment.enrollment_id) {
            if revocation.token_id != enrollment.token_id
                || !revocation
                    .certificate_sha256
                    .eq_ignore_ascii_case(show.certificate_sha256.as_deref().unwrap_or(""))
            {
                return Err(revocation_parse_error());
            }
            show.status = "revoked".to_string();
            show.revoked = Some(true);
            show.revoked_at_unix = Some(revocation.revoked_at_unix);
            show.revocation_reason = revocation.reason.clone();
        } else if show.status == "issued" {
            show.revoked = Some(false);
        }
        if let Some(cert_pem) = &show.certificate_pem {
            if let Some(out) = cert_out {
                if out.as_os_str().is_empty() {
                    return Err(CaError::bad_request(
                        "invalid_request",
                        "cert-out path must not be empty",
                    ));
                }
                match fs::symlink_metadata(out) {
                    Ok(_) => {
                        return Err(CaError::conflict(
                            "cert_file_exists",
                            "certificate output file already exists; refusing to overwrite",
                        ))
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                    Err(_) => {
                        return Err(CaError::internal("cannot inspect certificate output path"))
                    }
                }
                create_new_file(out, cert_pem.as_bytes(), 0o644, "recovered certificate")?;
                show.certificate_file = Some(out.display().to_string());
            }
        }
        return Ok(show);
    }
    if claim_exists {
        show.status = "claimed_unknown".to_string();
    } else if now_unix() >= record.expires_at_unix {
        show.status = "expired".to_string();
    }
    Ok(show)
}

/// Authorize one control request from a client leaf certificate that already
/// passed standard TLS chain/validity/EKU verification. Authorization is bound
/// to a durable issued enrollment record and re-evaluated on every HTTP
/// request (including new streams on an existing HTTP/2 connection).
///
/// Fail-closed rules: missing/unreadable/corrupt state denies with 503
/// `authorization_state_unavailable`; a CA-signed certificate without a
/// matching issued enrollment is denied `identity_not_enrolled`; a revoked
/// enrollment/certificate is denied `identity_revoked`; CN/SAN binding
/// mismatch is denied `identity_not_authorized`.
pub fn authorize_control(
    state_dir: &Path,
    client_leaf_der: &[u8],
    client_common_name: Option<&str>,
) -> Result<ControlAuthorization, CaError> {
    let state_unavailable = || {
        CaError::new(
            503,
            "authorization_state_unavailable",
            "authorization state is unavailable or corrupt; access denied",
        )
    };
    if client_leaf_der.is_empty() || client_leaf_der.len() > MAX_STATE_RECORD_BYTES {
        return Err(CaError::forbidden(
            "identity_not_authorized",
            "client certificate is not authorized",
        ));
    }
    load_state(state_dir).map_err(|_| state_unavailable())?;
    let revocations = load_revocations(state_dir).map_err(|_| state_unavailable())?;
    let enrollments = load_enrollment_index(state_dir).map_err(|_| state_unavailable())?;
    let leaf_sha = sha256_hex(client_leaf_der);
    // A persisted revocation for this exact certificate denies immediately,
    // even if the enrollment record is absent or otherwise unreadable.
    if revocations.values().any(|revocation| {
        revocation
            .certificate_sha256
            .eq_ignore_ascii_case(&leaf_sha)
    }) {
        return Err(CaError::forbidden(
            "identity_revoked",
            "agent identity has been revoked",
        ));
    }
    let mut matches = enrollments.iter().filter(|enrollment| {
        enrollment.status == "issued"
            && (enrollment
                .certificate_sha256
                .as_deref()
                .map(|sha| sha.eq_ignore_ascii_case(&leaf_sha))
                .unwrap_or(false)
                || enrollment
                    .previous_certificate_sha256
                    .as_deref()
                    .map(|sha| sha.eq_ignore_ascii_case(&leaf_sha))
                    .unwrap_or(false))
    });
    let Some(enrollment) = matches.next() else {
        return Err(CaError::forbidden(
            "identity_not_enrolled",
            "client certificate is not bound to an issued enrollment",
        ));
    };
    if matches.next().is_some() {
        return Err(state_unavailable());
    }
    if revocations.contains_key(&enrollment.enrollment_id)
        || revocations.values().any(|revocation| {
            revocation.enrollment_id == enrollment.enrollment_id
                || revocation.token_id == enrollment.token_id
        })
    {
        return Err(CaError::forbidden(
            "identity_revoked",
            "agent identity has been revoked",
        ));
    }
    let (_, leaf_cert) = parse_x509_certificate(client_leaf_der).map_err(|_| {
        CaError::forbidden(
            "identity_not_authorized",
            "client certificate is not authorized",
        )
    })?;
    let subject_cn = leaf_cert
        .subject()
        .iter_attributes()
        .find(|attr| attr.attr_type().to_id_string() == "2.5.4.3")
        .and_then(|attr| attr.as_str().ok());
    if subject_cn != Some(enrollment.agent_id.as_str())
        || client_common_name != Some(enrollment.agent_id.as_str())
    {
        return Err(CaError::forbidden(
            "identity_not_authorized",
            "client certificate identity does not match the enrollment",
        ));
    }
    let expected_uri = format!("agent:{}", enrollment.agent_id);
    let mut san_match = false;
    if let Ok(Some(san)) = leaf_cert.subject_alternative_name() {
        for name in &san.value.general_names {
            if let GeneralName::URI(uri) = name {
                if *uri == expected_uri {
                    san_match = true;
                }
            }
        }
    }
    if !san_match {
        return Err(CaError::forbidden(
            "identity_not_authorized",
            "client certificate SAN does not match the enrollment",
        ));
    }
    Ok(ControlAuthorization {
        enrollment_id: enrollment.enrollment_id.clone(),
        token_id: enrollment.token_id.clone(),
        context_id: enrollment.context_id.clone(),
        agent_id: enrollment.agent_id.clone(),
        certificate_sha256: leaf_sha,
    })
}

/// Revoke an issued enrollment/certificate durably. The operation is
/// idempotent: repeating it returns success with `already_revoked: true` and
/// the original `revoked_at_unix`. Unknown identifiers return a clear
/// `enrollment_not_found`; corrupt/missing state fails closed and is never
/// silently healed. Every invocation appends a public audit entry; no token
/// secret, private key, CSR body or request content is written.
pub fn revoke(
    state_dir: &Path,
    target: RevokeTarget,
    reason: Option<&str>,
) -> Result<RevokeReport, CaError> {
    load_state(state_dir)?;
    let reason = validate_reason(reason)?;
    let revocations = load_revocations(state_dir)?;
    let enrollments = load_enrollment_index(state_dir)?;
    let enrollment = match target {
        RevokeTarget::EnrollmentId(value) => {
            let id = normalize_hex32(&value, "enrollment-id")?;
            enrollments
                .iter()
                .find(|record| record.enrollment_id.eq_ignore_ascii_case(&id))
        }
        RevokeTarget::TokenId(value) => {
            let id = normalize_hex32(&value, "token-id")?;
            enrollments
                .iter()
                .find(|record| record.token_id.eq_ignore_ascii_case(&id))
        }
        RevokeTarget::CertificateSha256(value) => {
            let sha = normalize_hex64(&value, "cert-sha256")?;
            enrollments.iter().find(|record| {
                record.status == "issued"
                    && (record
                        .certificate_sha256
                        .as_deref()
                        .map(|value| value.eq_ignore_ascii_case(&sha))
                        .unwrap_or(false)
                        || record
                            .previous_certificate_sha256
                            .as_deref()
                            .map(|value| value.eq_ignore_ascii_case(&sha))
                            .unwrap_or(false))
            })
        }
        RevokeTarget::CertificateFile(path) => {
            let pem = read_public_string(&path, "certificate file", false)?;
            let der = cert_der(&pem)?;
            let sha = sha256_hex(&der);
            enrollments.iter().find(|record| {
                record.status == "issued"
                    && (record
                        .certificate_sha256
                        .as_deref()
                        .map(|value| value.eq_ignore_ascii_case(&sha))
                        .unwrap_or(false)
                        || record
                            .previous_certificate_sha256
                            .as_deref()
                            .map(|value| value.eq_ignore_ascii_case(&sha))
                            .unwrap_or(false))
            })
        }
    };
    let Some(enrollment) = enrollment else {
        return Err(CaError::new(
            404,
            "enrollment_not_found",
            "no issued enrollment matches the supplied identifier",
        ));
    };
    if enrollment.status != "issued" {
        return Err(CaError::new(
            404,
            "enrollment_not_found",
            "no issued enrollment matches the supplied identifier",
        ));
    }
    let Some(certificate_sha256) = enrollment.certificate_sha256.clone() else {
        return Err(CaError::conflict(
            "enrollment_not_revocable",
            "enrollment has no issued certificate to revoke",
        ));
    };
    let enrollment_id = enrollment.enrollment_id.clone();
    let token_id = enrollment.token_id.clone();
    let certificate_sha = certificate_sha256.to_ascii_lowercase();
    let audit = audit_log_path(state_dir);
    if let Some(existing) = revocations.get(&enrollment_id) {
        if existing.token_id != token_id
            || existing.agent_id != enrollment.agent_id
            || !existing
                .certificate_sha256
                .eq_ignore_ascii_case(&certificate_sha)
        {
            return Err(revocation_parse_error());
        }
        append_audit(state_dir, true, existing, &enrollment.context_id)?;
        return Ok(RevokeReport {
            ok: true,
            revoked: true,
            already_revoked: true,
            enrollment_id,
            token_id,
            agent_id: enrollment.agent_id.clone(),
            context_id: enrollment.context_id.clone(),
            certificate_sha256: existing.certificate_sha256.clone(),
            revoked_at_unix: existing.revoked_at_unix,
            reason: existing.reason.clone(),
            audit_log: audit.display().to_string(),
        });
    }
    let record = RevocationRecord {
        format: REVOCATION_FORMAT,
        enrollment_id: enrollment_id.clone(),
        token_id: token_id.clone(),
        agent_id: enrollment.agent_id.clone(),
        certificate_sha256: certificate_sha.clone(),
        revoked_at_unix: now_unix(),
        reason: reason.clone(),
    };
    let record_bytes = serde_json::to_vec_pretty(&record)
        .map_err(|_| CaError::internal("cannot encode revocation record"))?;
    let path = revocation_path(state_dir, &enrollment_id);
    match create_new_file(&path, &record_bytes, 0o600, "revocation record") {
        Ok(()) => {
            sync_dir(&revocations_dir(state_dir))?;
            append_audit(state_dir, false, &record, &enrollment.context_id)?;
            Ok(RevokeReport {
                ok: true,
                revoked: true,
                already_revoked: false,
                enrollment_id,
                token_id,
                agent_id: record.agent_id,
                context_id: enrollment.context_id.clone(),
                certificate_sha256: record.certificate_sha256,
                revoked_at_unix: record.revoked_at_unix,
                reason: record.reason,
                audit_log: audit.display().to_string(),
            })
        }
        Err(error) => {
            if path.exists() {
                let existing = parse_revocation_record(&path, &format!("{enrollment_id}.json"))?;
                if existing.token_id != token_id
                    || existing.agent_id != enrollment.agent_id
                    || !existing
                        .certificate_sha256
                        .eq_ignore_ascii_case(&certificate_sha)
                {
                    return Err(revocation_parse_error());
                }
                append_audit(state_dir, true, &existing, &enrollment.context_id)?;
                return Ok(RevokeReport {
                    ok: true,
                    revoked: true,
                    already_revoked: true,
                    enrollment_id,
                    token_id,
                    agent_id: enrollment.agent_id.clone(),
                    context_id: enrollment.context_id.clone(),
                    certificate_sha256: existing.certificate_sha256.clone(),
                    revoked_at_unix: existing.revoked_at_unix,
                    reason: existing.reason.clone(),
                    audit_log: audit.display().to_string(),
                });
            }
            Err(error)
        }
    }
}

/// Read and validate a CSR PEM hash for optional token binding.
pub fn csr_file_sha256(path: &Path) -> Result<String, CaError> {
    let raw = read_public_string(path, "CSR file", false)?;
    if raw.len() > MAX_CSR_BYTES {
        return Err(CaError::bad_request("invalid_csr", "CSR file is too large"));
    }
    let _ = CertificateSigningRequestParams::from_pem(&raw).map_err(|_| {
        CaError::bad_request("invalid_csr", "CSR signature or encoding is not valid")
    })?;
    let _ = csr_subject_common_name(&raw)?;
    Ok(sha256_hex(raw.as_bytes()))
}

/// Read the server TLS certificate and key paths for the service.
pub fn tls_material_paths(state_dir: &Path) -> (PathBuf, PathBuf, PathBuf, PathBuf, PathBuf) {
    (
        state_path(state_dir, SERVER_CERT_FILE),
        state_path(state_dir, SERVER_KEY_FILE),
        state_path(state_dir, CA_CERT_FILE),
        state_path(state_dir, TLS_CA_CERT_FILE),
        state_path(state_dir, CA_KEY_FILE),
    )
}

/// Durable metadata for the latest generated CRL. Public metadata only; it
/// binds the served DER bytes to a monotonic CRL number and validity window.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CrlMeta {
    pub format: u32,
    pub crl_number: u64,
    pub this_update_unix: i64,
    pub next_update_unix: i64,
    pub revoked_count: usize,
    pub sha256_der: String,
    pub sha256_pem: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct CrlReport {
    pub ok: bool,
    pub state_dir: String,
    pub crl_number: u64,
    pub this_update_unix: i64,
    pub next_update_unix: i64,
    pub revoked_count: usize,
    pub crl_der_file: String,
    pub crl_pem_file: String,
    pub crl_meta_file: String,
    pub sha256_der: String,
    pub sha256_pem: String,
}

fn read_regular_bytes(path: &Path, label: &str, max_bytes: usize) -> Result<Vec<u8>, CaError> {
    let metadata = fs::symlink_metadata(path).map_err(|_| {
        CaError::new(
            503,
            "crl_unavailable",
            format!("{label} is missing or unreadable"),
        )
    })?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(CaError::new(
            503,
            "crl_unavailable",
            format!("{label} must be a regular non-symlink file"),
        ));
    }
    if metadata.len() as usize > max_bytes {
        return Err(CaError::new(
            503,
            "crl_unavailable",
            format!("{label} exceeds the size limit"),
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o022 != 0 {
            return Err(CaError::new(
                503,
                "crl_unavailable",
                format!("{label} permissions are too open"),
            ));
        }
    }
    fs::read(path).map_err(|_| {
        CaError::new(
            503,
            "crl_unavailable",
            format!("{label} is missing or unreadable"),
        )
    })
}

fn load_crl_meta(state_dir: &Path) -> Result<Option<CrlMeta>, CaError> {
    let path = state_path(state_dir, CRL_META_FILE);
    let metadata = match fs::symlink_metadata(&path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => {
            return Err(CaError::new(
                503,
                "crl_unavailable",
                "CRL metadata is missing or unreadable",
            ))
        }
    };
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(CaError::new(
            503,
            "crl_unavailable",
            "CRL metadata must be a regular non-symlink file",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o077 != 0 {
            return Err(CaError::new(
                503,
                "crl_unavailable",
                "CRL metadata permissions are too open; require 0600",
            ));
        }
    }
    let raw = fs::read_to_string(&path).map_err(|_| {
        CaError::new(
            503,
            "crl_unavailable",
            "CRL metadata is missing or unreadable",
        )
    })?;
    let meta: CrlMeta = serde_json::from_str(&raw)
        .map_err(|_| CaError::new(503, "crl_unavailable", "CRL metadata is corrupt"))?;
    if meta.format != CRL_FORMAT
        || meta.crl_number == 0
        || meta.next_update_unix <= meta.this_update_unix
        || meta.sha256_der.len() != 64
        || meta.sha256_pem.len() != 64
    {
        return Err(CaError::new(
            503,
            "crl_unavailable",
            "CRL metadata fails closed validation",
        ));
    }
    Ok(Some(meta))
}

/// Read and integrity-check the currently published CRL DER. Fails closed if
/// metadata or DER are missing, corrupt, unsafe, or no longer match each
/// other. Used by the mTLS control endpoint and by management inspection.
pub fn current_crl_der(state_dir: &Path) -> Result<(Vec<u8>, CrlMeta), CaError> {
    load_state(state_dir)?;
    let meta = load_crl_meta(state_dir)?.ok_or_else(|| {
        CaError::new(
            503,
            "crl_unavailable",
            "no CRL has been generated for this state",
        )
    })?;
    let der = read_regular_bytes(
        &state_path(state_dir, CRL_DER_FILE),
        "CRL DER",
        MAX_CRL_BYTES,
    )?;
    if sha256_hex(&der) != meta.sha256_der {
        return Err(CaError::new(
            503,
            "crl_unavailable",
            "CRL DER does not match the published metadata",
        ));
    }
    Ok((der, meta))
}

fn crl_serial_bytes(serial_hex: &str) -> Result<Vec<u8>, CaError> {
    let value = serial_hex.trim();
    if value.is_empty() || value.len() > 40 || !value.len().is_multiple_of(2) {
        return Err(CaError::new(
            500,
            "crl_state_unavailable",
            "enrollment serial is not valid for CRL generation",
        ));
    }
    let mut bytes = Vec::with_capacity(value.len() / 2);
    for index in (0..value.len()).step_by(2) {
        let byte = u8::from_str_radix(&value[index..index + 2], 16).map_err(|_| {
            CaError::new(
                500,
                "crl_state_unavailable",
                "enrollment serial is not valid for CRL generation",
            )
        })?;
        bytes.push(byte);
    }
    Ok(bytes)
}

fn crl_reason(reason: Option<&str>) -> RevocationReason {
    let Some(value) = reason else {
        return RevocationReason::Unspecified;
    };
    let normalized: String = value
        .chars()
        .filter(|ch| ch.is_ascii_alphanumeric())
        .flat_map(|ch| ch.to_lowercase())
        .collect();
    match normalized.as_str() {
        "keycompromise" => RevocationReason::KeyCompromise,
        "cacompromise" => RevocationReason::CaCompromise,
        "affiliationchanged" => RevocationReason::AffiliationChanged,
        "superseded" => RevocationReason::Superseded,
        "cessationofoperation" => RevocationReason::CessationOfOperation,
        "certificatehold" => RevocationReason::CertificateHold,
        "removefromcrl" => RevocationReason::RemoveFromCrl,
        "privilegewithdrawn" => RevocationReason::PrivilegeWithdrawn,
        "aacompromise" => RevocationReason::AaCompromise,
        _ => RevocationReason::Unspecified,
    }
}

/// Generate, sign and atomically publish a new CRL from the durable issued
/// enrollments and revocation records. The CRL number is durable and strictly
/// monotonic. Missing/corrupt state fails closed; a revoked enrollment without
/// a valid issued serial also fails closed instead of silently omitting an
/// entry.
pub fn generate_crl(state_dir: &Path, next_update_days: i64) -> Result<CrlReport, CaError> {
    if !(1..=MAX_CRL_NEXT_UPDATE_DAYS).contains(&next_update_days) {
        return Err(CaError::bad_request(
            "invalid_request",
            format!("next-update-days must be between 1 and {MAX_CRL_NEXT_UPDATE_DAYS}"),
        ));
    }
    let _meta = load_state(state_dir)?;
    let enrollments = load_enrollment_index(state_dir)?;
    let revocations = load_revocations(state_dir)?;
    let mut by_id: BTreeMap<&str, &EnrollmentRecord> = BTreeMap::new();
    for enrollment in &enrollments {
        if enrollment.status != "issued" {
            continue;
        }
        if by_id
            .insert(enrollment.enrollment_id.as_str(), enrollment)
            .is_some()
        {
            return Err(CaError::new(
                500,
                "crl_state_unavailable",
                "duplicate issued enrollment id prevents CRL generation",
            ));
        }
    }
    let mut revoked_certs = Vec::with_capacity(revocations.len());
    let mut seen_serials = BTreeSet::new();
    for revocation in revocations.values() {
        let enrollment = by_id
            .get(revocation.enrollment_id.as_str())
            .ok_or_else(|| {
                CaError::new(
                    500,
                    "crl_state_unavailable",
                    "a revocation record has no matching issued enrollment",
                )
            })?;
        let serial_hex = enrollment.serial_hex.as_deref().ok_or_else(|| {
            CaError::new(
                500,
                "crl_state_unavailable",
                "an issued enrollment has no serial for CRL generation",
            )
        })?;
        if let Some(cert_sha) = enrollment.certificate_sha256.as_deref() {
            if !cert_sha.eq_ignore_ascii_case(&revocation.certificate_sha256) {
                return Err(CaError::new(
                    500,
                    "crl_state_unavailable",
                    "revocation certificate digest does not match the issued enrollment",
                ));
            }
        } else {
            return Err(CaError::new(
                500,
                "crl_state_unavailable",
                "a revoked enrollment has no certificate digest",
            ));
        }
        let mut serials = vec![crl_serial_bytes(serial_hex)?];
        if let Some(previous_serial_hex) = enrollment.previous_serial_hex.as_deref() {
            serials.push(crl_serial_bytes(previous_serial_hex)?);
        }
        for serial in &serials {
            if !seen_serials.insert(serial.clone()) {
                return Err(CaError::new(
                    500,
                    "crl_state_unavailable",
                    "duplicate revoked serial prevents CRL generation",
                ));
            }
        }
        let revocation_time = OffsetDateTime::from_unix_timestamp(revocation.revoked_at_unix)
            .map_err(|_| {
                CaError::new(
                    500,
                    "crl_state_unavailable",
                    "a revocation timestamp is invalid for CRL generation",
                )
            })?;
        for serial in serials {
            revoked_certs.push(RevokedCertParams {
                serial_number: SerialNumber::from_slice(&serial),
                revocation_time,
                reason_code: Some(crl_reason(revocation.reason.as_deref())),
                invalidity_date: None,
            });
        }
    }
    let previous = load_crl_meta(state_dir)?;
    if previous.is_none()
        && (fs::symlink_metadata(state_path(state_dir, CRL_DER_FILE)).is_ok()
            || fs::symlink_metadata(state_path(state_dir, CRL_PEM_FILE)).is_ok())
    {
        return Err(CaError::new(
            500,
            "crl_state_unavailable",
            "CRL artifacts exist without metadata; refusing to reset the CRL number",
        ));
    }
    let crl_number = match previous {
        Some(meta) => meta.crl_number.checked_add(1).ok_or_else(|| {
            CaError::new(
                500,
                "crl_state_unavailable",
                "CRL number space is exhausted",
            )
        })?,
        None => 1,
    };
    let now = now_unix();
    let this_update_unix = now - 60;
    let next_update_unix = now + next_update_days * 86_400;
    let this_update = OffsetDateTime::from_unix_timestamp(this_update_unix)
        .map_err(|_| CaError::internal("system clock is not representable for CRL generation"))?;
    let next_update = OffsetDateTime::from_unix_timestamp(next_update_unix)
        .map_err(|_| CaError::internal("system clock is not representable for CRL generation"))?;
    let ca_key_pem =
        read_public_string(&state_path(state_dir, CA_KEY_FILE), "CA signing key", true)?;
    let ca_cert_pem = read_public_string(
        &state_path(state_dir, CA_CERT_FILE),
        "CA certificate",
        false,
    )?;
    let ca_key = KeyPair::from_pem(&ca_key_pem)
        .map_err(|_| CaError::internal("CA signing key is not a valid PEM key"))?;
    let issuer = Issuer::from_ca_cert_pem(&ca_cert_pem, &ca_key)
        .map_err(|_| CaError::internal("CA certificate is not a valid CA certificate"))?;
    let params = CertificateRevocationListParams {
        this_update,
        next_update,
        crl_number: SerialNumber::from(crl_number),
        issuing_distribution_point: None,
        revoked_certs,
        key_identifier_method: KeyIdMethod::Sha256,
    };
    let crl = params
        .signed_by(&issuer)
        .map_err(|_| CaError::internal("cannot sign CRL with the internal CA"))?;
    let der = crl.der().to_vec();
    let pem = crl
        .pem()
        .map_err(|_| CaError::internal("cannot encode CRL as PEM"))?;
    let sha256_der = sha256_hex(&der);
    let sha256_pem = sha256_hex(pem.as_bytes());
    let meta = CrlMeta {
        format: CRL_FORMAT,
        crl_number,
        this_update_unix,
        next_update_unix,
        revoked_count: revocations.len(),
        sha256_der: sha256_der.clone(),
        sha256_pem: sha256_pem.clone(),
    };
    let meta_bytes = serde_json::to_vec_pretty(&meta)
        .map_err(|_| CaError::internal("cannot encode CRL metadata"))?;
    atomic_replace(&state_path(state_dir, CRL_DER_FILE), &der, 0o644, "CRL DER")?;
    atomic_replace(
        &state_path(state_dir, CRL_PEM_FILE),
        pem.as_bytes(),
        0o644,
        "CRL PEM",
    )?;
    atomic_replace(
        &state_path(state_dir, CRL_META_FILE),
        &meta_bytes,
        0o600,
        "CRL metadata",
    )?;
    sync_dir(state_dir)?;
    Ok(CrlReport {
        ok: true,
        state_dir: state_dir.display().to_string(),
        crl_number,
        this_update_unix,
        next_update_unix,
        revoked_count: revocations.len(),
        crl_der_file: state_path(state_dir, CRL_DER_FILE).display().to_string(),
        crl_pem_file: state_path(state_dir, CRL_PEM_FILE).display().to_string(),
        crl_meta_file: state_path(state_dir, CRL_META_FILE).display().to_string(),
        sha256_der,
        sha256_pem,
    })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct BackupFileEntry {
    path: String,
    mode: u32,
    size: u64,
    sha256: String,
    data_base64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct BackupBundle {
    format: String,
    created_at_unix: i64,
    files: Vec<BackupFileEntry>,
}

#[derive(Debug, Clone, Serialize)]
pub struct BackupCreateReport {
    pub ok: bool,
    pub state_dir: String,
    pub backup_file: String,
    pub format: String,
    pub created_at_unix: i64,
    pub files: usize,
    pub bytes: usize,
    pub sha256: String,
    pub ca_certificate_sha256: String,
    pub tls_ca_certificate_sha256: String,
    pub server_certificate_sha256: String,
    pub enrollments: usize,
    pub revocations: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub crl_number: Option<u64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct BackupRestoreReport {
    pub ok: bool,
    pub backup_file: String,
    pub state_dir: String,
    pub files: usize,
    pub bytes: usize,
    pub sha256: String,
    pub ca_certificate_sha256: String,
    pub tls_ca_certificate_sha256: String,
    pub server_certificate_sha256: String,
    pub enrollments: usize,
    pub revocations: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub crl_number: Option<u64>,
    pub restored_from_format: String,
}

fn validate_backup_relative_path(path: &str) -> Result<(), CaError> {
    if path.is_empty() || path.len() > 512 {
        return Err(CaError::new(
            400,
            "invalid_backup",
            "backup contains an invalid empty or oversized path",
        ));
    }
    let candidate = Path::new(path);
    if candidate.is_absolute() {
        return Err(CaError::new(
            400,
            "invalid_backup",
            "backup contains an absolute path",
        ));
    }
    for component in candidate.components() {
        if !matches!(component, std::path::Component::Normal(_)) {
            return Err(CaError::new(
                400,
                "invalid_backup",
                "backup path contains a traversal or non-normal component",
            ));
        }
    }
    Ok(())
}

fn collect_backup_files(
    root: &Path,
    dir: &Path,
    out: &mut Vec<BackupFileEntry>,
    total_bytes: &mut usize,
) -> Result<(), CaError> {
    let mut entries: Vec<_> = fs::read_dir(dir)
        .map_err(|_| CaError::new(500, "backup_failed", "cannot read state directory"))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| CaError::new(500, "backup_failed", "cannot read state directory"))?;
    entries.sort_by_key(|entry| entry.file_name());
    for entry in entries {
        let path = entry.path();
        let metadata = fs::symlink_metadata(&path)
            .map_err(|_| CaError::new(500, "backup_failed", "cannot stat a state file"))?;
        if metadata.file_type().is_symlink() {
            return Err(CaError::new(
                500,
                "backup_failed",
                "state contains a symlink; refusing to back up",
            ));
        }
        if metadata.is_dir() {
            collect_backup_files(root, &path, out, total_bytes)?;
            continue;
        }
        if !metadata.is_file() {
            return Err(CaError::new(
                500,
                "backup_failed",
                "state contains a non-regular file; refusing to back up",
            ));
        }
        if out.len() >= MAX_BACKUP_FILES {
            return Err(CaError::new(
                500,
                "backup_failed",
                "state contains too many files for one backup",
            ));
        }
        let relative = path
            .strip_prefix(root)
            .ok()
            .and_then(|value| value.to_str())
            .ok_or_else(|| CaError::new(500, "backup_failed", "state path is not valid UTF-8"))?;
        validate_backup_relative_path(relative)?;
        #[cfg(unix)]
        let mode = {
            use std::os::unix::fs::PermissionsExt;
            metadata.permissions().mode() & 0o777
        };
        #[cfg(not(unix))]
        let mode = 0o600u32;
        if mode != 0o600 && mode != 0o644 {
            return Err(CaError::new(
                500,
                "backup_failed",
                "state contains a file with an unexpected mode; refusing to back up",
            ));
        }
        let size = metadata.len();
        if size as usize > MAX_BACKUP_FILE_BYTES || *total_bytes + size as usize > MAX_BACKUP_BYTES
        {
            return Err(CaError::new(
                500,
                "backup_failed",
                "state exceeds the backup size limit",
            ));
        }
        let bytes = fs::read(&path)
            .map_err(|_| CaError::new(500, "backup_failed", "cannot read a state file"))?;
        *total_bytes += bytes.len();
        out.push(BackupFileEntry {
            path: relative.to_string(),
            mode,
            size: bytes.len() as u64,
            sha256: sha256_hex(&bytes),
            data_base64: base64::engine::general_purpose::STANDARD.encode(&bytes),
        });
    }
    Ok(())
}

/// Create a self-contained, integrity-checked backup bundle of the CA state.
/// The output contains private key material and is written 0600; reports never
/// include key bytes or file contents.
pub fn create_backup(state_dir: &Path, out: &Path) -> Result<BackupCreateReport, CaError> {
    let meta = load_state(state_dir)?;
    let mut files = Vec::new();
    let mut total_bytes = 0usize;
    collect_backup_files(state_dir, state_dir, &mut files, &mut total_bytes)?;
    if files.is_empty() {
        return Err(CaError::new(
            500,
            "backup_failed",
            "state directory is empty",
        ));
    }
    let created_at_unix = now_unix();
    let bundle = BackupBundle {
        format: BACKUP_FORMAT.to_string(),
        created_at_unix,
        files,
    };
    let bytes = serde_json::to_vec(&bundle)
        .map_err(|_| CaError::new(500, "backup_failed", "cannot encode backup bundle"))?;
    if bytes.len() > MAX_BACKUP_BYTES {
        return Err(CaError::new(
            500,
            "backup_failed",
            "backup bundle exceeds size limit",
        ));
    }
    atomic_replace(out, &bytes, 0o600, "CA backup bundle")?;
    let sha256 = sha256_hex(&bytes);
    let crl_number = load_crl_meta(state_dir)?.map(|value| value.crl_number);
    Ok(BackupCreateReport {
        ok: true,
        state_dir: state_dir.display().to_string(),
        backup_file: out.display().to_string(),
        format: BACKUP_FORMAT.to_string(),
        created_at_unix,
        files: bundle.files.len(),
        bytes: bytes.len(),
        sha256,
        ca_certificate_sha256: meta.ca_certificate_sha256,
        tls_ca_certificate_sha256: meta.tls_ca_certificate_sha256,
        server_certificate_sha256: meta.tls_server_certificate_sha256,
        enrollments: bundle
            .files
            .iter()
            .filter(|f| f.path.starts_with("enrollments/"))
            .count(),
        revocations: bundle
            .files
            .iter()
            .filter(|f| f.path.starts_with("revocations/"))
            .count(),
        crl_number,
    })
}

/// Restore a backup bundle into a new, non-existing state directory. Every
/// file is verified (size + SHA-256) before it is written; corrupt bundles or
/// unsafe paths fail closed and the newly created directory is removed.
pub fn restore_backup(
    backup_file: &Path,
    state_dir: &Path,
) -> Result<BackupRestoreReport, CaError> {
    if fs::symlink_metadata(state_dir).is_ok() {
        return Err(CaError::new(
            409,
            "state_directory_exists",
            "restore target must not exist; refusing to overwrite state",
        ));
    }
    let raw =
        read_regular_bytes(backup_file, "CA backup bundle", MAX_BACKUP_BYTES).map_err(|_| {
            CaError::new(
                400,
                "invalid_backup",
                "backup bundle is missing, unsafe or unreadable",
            )
        })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let metadata = fs::symlink_metadata(backup_file)
            .map_err(|_| CaError::new(400, "invalid_backup", "backup bundle is missing"))?;
        if metadata.permissions().mode() & 0o077 != 0 {
            return Err(CaError::new(
                400,
                "invalid_backup",
                "backup bundle permissions are too open; require 0600",
            ));
        }
    }
    let bundle: BackupBundle = serde_json::from_slice(&raw)
        .map_err(|_| CaError::new(400, "invalid_backup", "backup bundle is not valid JSON"))?;
    if bundle.format != BACKUP_FORMAT
        || bundle.files.is_empty()
        || bundle.files.len() > MAX_BACKUP_FILES
    {
        return Err(CaError::new(
            400,
            "invalid_backup",
            "backup bundle format is unsupported or empty",
        ));
    }
    let mut seen = BTreeSet::new();
    let mut total = 0usize;
    for entry in &bundle.files {
        validate_backup_relative_path(&entry.path)?;
        if !seen.insert(entry.path.clone()) {
            return Err(CaError::new(
                400,
                "invalid_backup",
                "backup contains duplicate paths",
            ));
        }
        if entry.mode != 0o600 && entry.mode != 0o644 {
            return Err(CaError::new(
                400,
                "invalid_backup",
                "backup contains an unsupported mode",
            ));
        }
        if entry.size as usize > MAX_BACKUP_FILE_BYTES
            || total + entry.size as usize > MAX_BACKUP_BYTES
        {
            return Err(CaError::new(
                400,
                "invalid_backup",
                "backup exceeds size limits",
            ));
        }
        total += entry.size as usize;
    }
    let created = ensure_private_dir(state_dir, true);
    created?;
    let restore = (|| -> Result<(usize, BTreeSet<String>), CaError> {
        let mut bytes_written = 0usize;
        let mut dirs = BTreeSet::new();
        for entry in &bundle.files {
            let decoded = base64::engine::general_purpose::STANDARD
                .decode(entry.data_base64.as_bytes())
                .map_err(|_| {
                    CaError::new(400, "invalid_backup", "backup contains invalid base64")
                })?;
            if decoded.len() as u64 != entry.size || sha256_hex(&decoded) != entry.sha256 {
                return Err(CaError::new(
                    400,
                    "invalid_backup",
                    "backup file failed size/digest verification",
                ));
            }
            let path = state_dir.join(&entry.path);
            if let Some(parent) = path.parent() {
                if parent != state_dir {
                    let relative = parent
                        .strip_prefix(state_dir)
                        .ok()
                        .and_then(|value| value.to_str())
                        .ok_or_else(|| {
                            CaError::new(400, "invalid_backup", "invalid backup parent")
                        })?;
                    validate_backup_relative_path(relative)?;
                    if dirs.insert(relative.to_string()) {
                        ensure_private_dir(parent, true)?;
                    }
                }
            }
            create_new_file(&path, &decoded, entry.mode, "restored state file").map_err(|_| {
                CaError::new(500, "restore_failed", "cannot write a restored state file")
            })?;
            bytes_written += decoded.len();
        }
        Ok((bytes_written, dirs))
    })();
    let (bytes_written, _dirs) = match restore {
        Ok(value) => value,
        Err(error) => {
            let _ = fs::remove_dir_all(state_dir);
            return Err(error);
        }
    };
    let validate = (|| -> Result<(StateMeta, Option<u64>), CaError> {
        // Empty state subdirectories (notably `revocations/` before the first
        // revocation) have no file entry in the bundle; recreate them so the
        // restored CA is structurally identical to the backed-up state.
        ensure_state_subdirs(state_dir)?;
        ensure_private_dir(&revocations_dir(state_dir), true)?;
        let meta = load_state(state_dir)?;
        let _ = load_enrollment_index(state_dir)?;
        let _ = load_revocations(state_dir)?;
        let crl_number = load_crl_meta(state_dir)?.map(|value| value.crl_number);
        if let Some(number) = crl_number {
            let _ = current_crl_der(state_dir)?;
            let _ = number;
        }
        Ok((meta, crl_number))
    })();
    let (meta, crl_number) = match validate {
        Ok(value) => value,
        Err(error) => {
            let _ = fs::remove_dir_all(state_dir);
            return Err(CaError::new(
                400,
                "invalid_backup",
                format!(
                    "restored state failed closed validation ({}); target removed",
                    error.code
                ),
            ));
        }
    };
    let sha256 = sha256_hex(&raw);
    Ok(BackupRestoreReport {
        ok: true,
        backup_file: backup_file.display().to_string(),
        state_dir: state_dir.display().to_string(),
        files: bundle.files.len(),
        bytes: bytes_written,
        sha256,
        ca_certificate_sha256: meta.ca_certificate_sha256,
        tls_ca_certificate_sha256: meta.tls_ca_certificate_sha256,
        server_certificate_sha256: meta.tls_server_certificate_sha256,
        enrollments: bundle
            .files
            .iter()
            .filter(|f| f.path.starts_with("enrollments/"))
            .count(),
        revocations: bundle
            .files
            .iter()
            .filter(|f| f.path.starts_with("revocations/"))
            .count(),
        crl_number,
        restored_from_format: bundle.format,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{CertificateParams, DnType, KeyPair};
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

    fn mode(path: &Path) -> Result<u32, CaError> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            Ok(fs::metadata(path)
                .map_err(|_| CaError::internal("stat test path"))?
                .permissions()
                .mode()
                & 0o777)
        }
        #[cfg(not(unix))]
        {
            let _ = path;
            Ok(0o700)
        }
    }

    fn test_root(name: &str) -> PathBuf {
        let root = std::env::temp_dir().join(format!(
            "eq-agent-ca-{}-{}-{}",
            std::process::id(),
            name,
            TEST_COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&root).expect("create test root");
        set_mode(&root, 0o700, "test root").expect("chmod root");
        root
    }

    fn make_csr(cn: &str) -> (String, KeyPair) {
        let key = KeyPair::generate().expect("CSR key");
        let mut params = CertificateParams::new(Vec::<String>::new()).expect("CSR params");
        params
            .distinguished_name
            .push(DnType::CommonName, cn.to_string());
        params.key_usages.push(KeyUsagePurpose::DigitalSignature);
        let csr = params.serialize_request(&key).expect("CSR");
        (csr.pem().expect("CSR PEM"), key)
    }

    fn request(token: &str, context: &str, fp: &str, csr: &str) -> EnrollRequest {
        EnrollRequest {
            token: token.to_string(),
            context_id: context.to_string(),
            host_fingerprint: fp.to_string(),
            csr_pem: csr.to_string(),
        }
    }

    #[test]
    fn init_is_protected_and_refuses_overwrite() {
        let root = test_root("init");
        let state_dir = root.join("state");
        let report = init_state(&state_dir, "Unit Agent CA", "Unit TLS CA", "localhost", 90)
            .expect("init state");
        assert!(report.ok);
        assert_eq!(mode(&state_dir).expect("dir mode"), 0o700);
        assert_eq!(mode(&state_dir.join(CA_KEY_FILE)).expect("ca key"), 0o600);
        assert_eq!(
            mode(&state_dir.join(TLS_CA_KEY_FILE)).expect("tls ca key"),
            0o600
        );
        assert_eq!(
            mode(&state_dir.join(SERVER_KEY_FILE)).expect("server key"),
            0o600
        );
        assert_ne!(
            sha256_file(&state_dir.join(CA_KEY_FILE)),
            sha256_file(&state_dir.join(SERVER_KEY_FILE))
        );
        let before = fs::read(state_dir.join(CA_CERT_FILE)).expect("ca cert");
        assert!(init_state(&state_dir, "Unit Agent CA", "Unit TLS CA", "localhost", 90).is_err());
        assert_eq!(
            fs::read(state_dir.join(CA_CERT_FILE)).expect("ca cert"),
            before
        );
        let show = show_state(&state_dir).expect("show");
        assert_eq!(
            show.ca_certificate_sha256,
            sha256_hex(&cert_der(&String::from_utf8(before).expect("utf8")).expect("der"))
        );
        assert_eq!(show.tokens, 0);
        assert_eq!(show.revocations, 0);
        assert_eq!(show.enrollments, 0);
        assert_eq!(
            mode(&state_dir.join(REVOCATIONS_DIR)).expect("revocations dir"),
            0o700
        );
        assert_eq!(
            mode(&state_dir.join(AUDIT_LOG_FILE)).expect("audit log"),
            0o600
        );
        assert!(show_state(&state_dir).is_ok());
        fs::remove_dir_all(&root).expect("cleanup");
    }

    fn sha256_file(path: &Path) -> String {
        sha256_hex(&fs::read(path).expect("read file"))
    }

    #[test]
    fn token_enrollment_single_use_binding_and_recovery() {
        let root = test_root("enroll");
        let state_dir = root.join("state");
        init_state(&state_dir, "Unit Agent CA", "Unit TLS CA", "localhost", 90).expect("init");
        let fp = "a".repeat(64);
        let (csr_a, _key_a) = make_csr("unit-agent");
        let (csr_b, _key_b) = make_csr("unit-other");
        let csr_path = root.join("agent.csr");
        fs::write(&csr_path, &csr_a).expect("write csr");
        let csr_hash = csr_file_sha256(&csr_path).expect("csr hash");
        let token_path = root.join("token");
        let created = create_token(
            &state_dir,
            "ctx-unit",
            &fp,
            "unit-agent",
            Some(&csr_hash),
            600,
            &token_path,
        )
        .expect("create token");
        let token = fs::read_to_string(&token_path)
            .expect("token file")
            .trim()
            .to_string();
        assert!(token.starts_with("eqt1."));
        assert_eq!(created.max_ttl_seconds, 600);
        assert!(!serde_json::to_string(&created)
            .expect("json")
            .contains(&token));
        let record =
            fs::read_to_string(token_record_path(&state_dir, &created.token_id)).expect("record");
        assert!(!record.contains(&token));
        assert!(record.contains("\"token_hash\""));

        // Bindings are checked before the claim and do not consume the token.
        let wrong_context = request(&token, "ctx-other", &fp, &csr_a);
        let error = enroll(&state_dir, &wrong_context).expect_err("context mismatch");
        assert_eq!(error.code, "context_mismatch");
        assert_eq!(error.status, 403);
        let wrong_fp = "b".repeat(64);
        let error = enroll(&state_dir, &request(&token, "ctx-unit", &wrong_fp, &csr_a))
            .expect_err("fp mismatch");
        assert_eq!(error.code, "host_fingerprint_mismatch");
        let error = enroll(&state_dir, &request(&token, "ctx-unit", &fp, &csr_b))
            .expect_err("agent/csr mismatch");
        assert_eq!(error.code, "agent_mismatch");
        assert!(!claim_path(&state_dir, &created.token_id).exists());

        let response =
            enroll(&state_dir, &request(&token, "ctx-unit", &fp, &csr_a)).expect("enroll");
        assert!(response.ok);
        assert_eq!(response.agent_id, "unit-agent");
        assert_eq!(response.context_id, "ctx-unit");
        let ca_cert_pem = fs::read_to_string(state_dir.join(CA_CERT_FILE)).expect("ca cert");
        let tls_ca_pem = fs::read_to_string(state_dir.join(TLS_CA_CERT_FILE)).expect("tls ca");
        assert_eq!(response.client_ca_certificate_pem, ca_cert_pem);
        assert_eq!(response.server_ca_certificate_pem, tls_ca_pem);
        let (_, cert_block) =
            parse_x509_pem(response.certificate_pem.as_bytes()).expect("issued pem");
        let (_, cert) = parse_x509_certificate(&cert_block.contents).expect("issued x509");
        let (_, ca_block) = parse_x509_pem(ca_cert_pem.as_bytes()).expect("ca pem");
        let (_, ca_cert) = parse_x509_certificate(&ca_block.contents).expect("ca x509");
        cert.verify_signature(Some(ca_cert.public_key()))
            .expect("issued certificate signature verifies against internal CA");
        assert_eq!(
            sha256_hex(&cert_block.contents),
            response.certificate_sha256
        );
        assert_eq!(cert.subject().to_string(), "CN=unit-agent");
        let marker = b"agent:unit-agent";
        assert!(cert.extensions().iter().any(|ext| ext
            .value
            .windows(marker.len())
            .any(|window| window == marker)));
        assert!(
            cert.extended_key_usage()
                .expect("eku")
                .expect("eku present")
                .value
                .client_auth
        );
        assert!(response.not_after_unix > response.not_before_unix);
        assert!((response.not_after_unix - response.not_before_unix) <= 90 * 86400 + 600);
        // Second use with another CSR/agent is rejected, never reissues.
        let error =
            enroll(&state_dir, &request(&token, "ctx-unit", &fp, &csr_b)).expect_err("second use");
        assert_eq!(error.code, "token_consumed");
        assert_eq!(error.status, 409);
        let error =
            enroll(&state_dir, &request(&token, "ctx-unit", &fp, &csr_a)).expect_err("third use");
        assert_eq!(error.code, "token_consumed");
        let used = enrollment_show(&state_dir, &created.token_id, None).expect("show issued");
        assert_eq!(used.status, "issued");
        assert_eq!(
            used.certificate_sha256.as_deref(),
            Some(response.certificate_sha256.as_str())
        );
        assert_eq!(
            used.enrollment_id.as_deref(),
            Some(response.enrollment_id.as_str())
        );
        let recovered_path = root.join("recovered.crt");
        let recovered =
            enrollment_show(&state_dir, &created.token_id, Some(&recovered_path)).expect("recover");
        assert_eq!(recovered.status, "issued");
        assert_eq!(
            fs::read_to_string(&recovered_path).expect("recovered"),
            response.certificate_pem
        );
        let error = enrollment_show(&state_dir, &created.token_id, Some(&recovered_path))
            .expect_err("no overwrite");
        assert_eq!(error.code, "cert_file_exists");
        // Invalid token and TTL bounds.
        let bad = format!("eqt1.{}.{}", "0".repeat(32), "A".repeat(43));
        let error =
            enroll(&state_dir, &request(&bad, "ctx-unit", &fp, &csr_a)).expect_err("invalid token");
        assert_eq!(error.code, "token_invalid");
        assert_eq!(error.status, 401);
        assert!(create_token(
            &state_dir,
            "ctx-unit",
            &fp,
            "unit-agent",
            None,
            601,
            &root.join("too-long")
        )
        .is_err());
        assert!(!root.join("too-long").exists());
        fs::remove_dir_all(&root).expect("cleanup");
    }

    #[test]
    fn expired_token_and_invalid_csr_do_not_consume() {
        let root = test_root("expiry");
        let state_dir = root.join("state");
        init_state(&state_dir, "Unit Agent CA", "Unit TLS CA", "localhost", 90).expect("init");
        let fp = "c".repeat(64);
        let (csr, _key) = make_csr("unit-expired");
        let token_path = root.join("token");
        let created = create_token(
            &state_dir,
            "ctx-exp",
            &fp,
            "unit-expired",
            None,
            1,
            &token_path,
        )
        .expect("token");
        let token = fs::read_to_string(&token_path)
            .expect("token")
            .trim()
            .to_string();
        // Do not wait a full second: rewrite the stored expiry in the test to a past timestamp.
        let path = token_record_path(&state_dir, &created.token_id);
        let mut token_record: TokenRecord =
            serde_json::from_str(&fs::read_to_string(&path).expect("record")).expect("parse");
        token_record.expires_at_unix = now_unix() - 1;
        fs::write(&path, serde_json::to_vec(&token_record).expect("json")).expect("write");
        let error =
            enroll(&state_dir, &request(&token, "ctx-exp", &fp, &csr)).expect_err("expired");
        assert_eq!(error.code, "token_expired");
        assert!(!claim_path(&state_dir, &created.token_id).exists());

        let token_path2 = root.join("token2");
        let created2 = create_token(
            &state_dir,
            "ctx-exp",
            &fp,
            "unit-expired",
            None,
            600,
            &token_path2,
        )
        .expect("token2");
        let token2 = fs::read_to_string(&token_path2)
            .expect("token2")
            .trim()
            .to_string();
        let invalid = enroll(&state_dir, &request(&token2, "ctx-exp", &fp, "not a csr"))
            .expect_err("invalid csr");
        assert_eq!(invalid.code, "invalid_csr");
        assert_eq!(invalid.status, 400);
        assert!(!claim_path(&state_dir, &created2.token_id).exists());
        let ok = enroll(&state_dir, &request(&token2, "ctx-exp", &fp, &csr))
            .expect("valid after invalid csr");
        assert!(ok.ok);
        fs::remove_dir_all(&root).expect("cleanup");
    }
    #[test]
    fn authorization_bound_to_enrollment_and_revocation_fails_closed() {
        let root = test_root("revoke");
        let state_dir = root.join("state");
        init_state(&state_dir, "Unit Agent CA", "Unit TLS CA", "localhost", 90).expect("init");
        let fp = "d".repeat(64);
        let (csr_a, _key_a) = make_csr("revoke-agent-a");
        let (csr_b, _key_b) = make_csr("revoke-agent-b");
        let token_a_path = root.join("token-a");
        let token_b_path = root.join("token-b");
        let tok_a = create_token(
            &state_dir,
            "ctx-rev",
            &fp,
            "revoke-agent-a",
            None,
            600,
            &token_a_path,
        )
        .expect("token a");
        let tok_b = create_token(
            &state_dir,
            "ctx-rev",
            &fp,
            "revoke-agent-b",
            None,
            600,
            &token_b_path,
        )
        .expect("token b");
        let secret_a = fs::read_to_string(&token_a_path).expect("token a file");
        let secret_b = fs::read_to_string(&token_b_path).expect("token b file");
        let token_a = secret_a.trim().to_string();
        let token_b = secret_b.trim().to_string();
        let resp_a =
            enroll(&state_dir, &request(&token_a, "ctx-rev", &fp, &csr_a)).expect("enroll a");
        let resp_b =
            enroll(&state_dir, &request(&token_b, "ctx-rev", &fp, &csr_b)).expect("enroll b");
        let der_a = cert_der(&resp_a.certificate_pem).expect("der a");
        let der_b = cert_der(&resp_b.certificate_pem).expect("der b");

        let auth_a = authorize_control(&state_dir, &der_a, Some("revoke-agent-a")).expect("auth a");
        assert_eq!(auth_a.enrollment_id, resp_a.enrollment_id);
        assert_eq!(auth_a.agent_id, "revoke-agent-a");
        let auth_b = authorize_control(&state_dir, &der_b, Some("revoke-agent-b")).expect("auth b");
        assert_eq!(auth_b.enrollment_id, resp_b.enrollment_id);
        let mismatch =
            authorize_control(&state_dir, &der_a, Some("revoke-agent-b")).expect_err("cn mismatch");
        assert_eq!(mismatch.code, "identity_not_authorized");
        assert_eq!(mismatch.status, 403);

        let cert_a_path = root.join("a.crt");
        fs::write(&cert_a_path, &resp_a.certificate_pem).expect("write cert a");
        let revoked = revoke(
            &state_dir,
            RevokeTarget::EnrollmentId(resp_a.enrollment_id.clone()),
            Some("unit-revocation"),
        )
        .expect("revoke a");
        assert!(revoked.ok && revoked.revoked && !revoked.already_revoked);
        assert_eq!(revoked.enrollment_id, resp_a.enrollment_id);
        assert_eq!(revoked.revoked_at_unix, revoked.revoked_at_unix.max(1));
        let record_path = revocation_path(&state_dir, &resp_a.enrollment_id);
        assert_eq!(mode(&record_path).expect("revocation mode"), 0o600);
        assert_eq!(
            mode(&audit_log_path(&state_dir)).expect("audit mode"),
            0o600
        );
        let record_text = fs::read_to_string(&record_path).expect("record text");
        let audit_text = fs::read_to_string(audit_log_path(&state_dir)).expect("audit text");
        assert!(!record_text.contains(token_a.trim()));
        assert!(!audit_text.contains(token_a.trim()));
        assert!(!record_text.contains("PRIVATE KEY"));
        assert!(!audit_text.contains("PRIVATE KEY"));
        assert!(audit_text.contains("unit-revocation"));
        assert!(audit_text.contains(&resp_a.certificate_sha256));

        let denied_a =
            authorize_control(&state_dir, &der_a, Some("revoke-agent-a")).expect_err("revoked a");
        assert_eq!(denied_a.code, "identity_revoked");
        assert_eq!(denied_a.status, 403);
        assert!(authorize_control(&state_dir, &der_b, Some("revoke-agent-b")).is_ok());

        // Idempotent repeats by other identifiers keep the original timestamp.
        let repeat = revoke(
            &state_dir,
            RevokeTarget::TokenId(tok_a.token_id.clone()),
            Some("second-call"),
        )
        .expect("repeat revoke");
        assert!(repeat.already_revoked && repeat.revoked_at_unix == revoked.revoked_at_unix);
        let repeat_file = revoke(
            &state_dir,
            RevokeTarget::CertificateFile(cert_a_path.clone()),
            None,
        )
        .expect("repeat revoke by file");
        assert!(repeat_file.already_revoked);
        assert_eq!(repeat_file.certificate_sha256, revoked.certificate_sha256);
        let audit_lines = fs::read_to_string(audit_log_path(&state_dir))
            .expect("audit lines")
            .lines()
            .count();
        assert_eq!(audit_lines, 3);
        assert!(fs::read_to_string(audit_log_path(&state_dir))
            .expect("audit")
            .contains("revoke_already_effective"));

        let missing = revoke(&state_dir, RevokeTarget::EnrollmentId("0".repeat(32)), None)
            .expect_err("missing enrollment");
        assert_eq!(missing.code, "enrollment_not_found");
        assert_eq!(missing.status, 404);
        assert_eq!(
            mode(&record_path).expect("record mode after missing"),
            0o600
        );

        let shown_a = enrollment_show(&state_dir, &tok_a.token_id, None).expect("show a");
        assert_eq!(shown_a.status, "revoked");
        assert_eq!(shown_a.revoked, Some(true));
        assert_eq!(shown_a.revoked_at_unix, Some(revoked.revoked_at_unix));
        let shown_b = enrollment_show(&state_dir, &tok_b.token_id, None).expect("show b");
        assert_eq!(shown_b.status, "issued");
        assert_eq!(shown_b.revoked, Some(false));
        let shown_state = show_state(&state_dir).expect("show state");
        assert_eq!(shown_state.revocations, 1);

        // Missing revocation directory must deny authorization (not mean "empty").
        let rev_dir = revocations_dir(&state_dir);
        let rev_off = root.join("revocations-off");
        fs::rename(&rev_dir, &rev_off).expect("move revocations");
        let unavailable = authorize_control(&state_dir, &der_b, Some("revoke-agent-b"))
            .expect_err("missing revocations");
        assert_eq!(unavailable.code, "authorization_state_unavailable");
        assert_eq!(unavailable.status, 503);
        assert!(enrollment_show(&state_dir, &tok_b.token_id, None).is_err());
        fs::rename(&rev_off, &rev_dir).expect("restore revocations");
        assert!(authorize_control(&state_dir, &der_b, Some("revoke-agent-b")).is_ok());

        // Corrupt revocation state denies even a valid, non-revoked agent.
        let saved_revocation = fs::read(&record_path).expect("saved revocation");
        fs::write(&record_path, b"{not-json").expect("corrupt revocation");
        let corrupt = authorize_control(&state_dir, &der_b, Some("revoke-agent-b"))
            .expect_err("corrupt revocation");
        assert_eq!(corrupt.code, "authorization_state_unavailable");
        assert_eq!(corrupt.status, 503);
        assert!(revoke(
            &state_dir,
            RevokeTarget::EnrollmentId(resp_a.enrollment_id.clone()),
            None
        )
        .is_err());
        fs::write(&record_path, &saved_revocation).expect("restore revocation");
        assert_eq!(mode(&record_path).expect("restored mode"), 0o600);
        assert!(authorize_control(&state_dir, &der_b, Some("revoke-agent-b")).is_ok());

        // Corrupt/missing enrollment state fails closed.
        let enroll_b_path = enrollment_path(&state_dir, &tok_b.token_id);
        let saved_enroll_b = fs::read(&enroll_b_path).expect("saved enroll b");
        fs::write(&enroll_b_path, b"{not-json").expect("corrupt enroll b");
        let corrupt_enroll = authorize_control(&state_dir, &der_b, Some("revoke-agent-b"))
            .expect_err("corrupt enroll");
        assert_eq!(corrupt_enroll.code, "authorization_state_unavailable");
        assert_eq!(corrupt_enroll.status, 503);
        fs::write(&enroll_b_path, &saved_enroll_b).expect("restore enroll b");
        assert_eq!(mode(&enroll_b_path).expect("restored enroll mode"), 0o600);
        let enroll_dir = state_path(&state_dir, ENROLLMENTS_DIR);
        let enroll_off = root.join("enrollments-off");
        fs::rename(&enroll_dir, &enroll_off).expect("move enrollments");
        assert_eq!(
            authorize_control(&state_dir, &der_b, Some("revoke-agent-b"))
                .expect_err("missing enrollments")
                .status,
            503
        );
        fs::rename(&enroll_off, &enroll_dir).expect("restore enrollments");
        // A certificate chaining to the CA but without a matching enrollment is denied.
        let enroll_b_off = root.join("enroll-b-off.json");
        fs::rename(&enroll_b_path, &enroll_b_off).expect("move enroll b");
        let unenrolled =
            authorize_control(&state_dir, &der_b, Some("revoke-agent-b")).expect_err("unenrolled");
        assert_eq!(unenrolled.code, "identity_not_enrolled");
        assert_eq!(unenrolled.status, 403);
        fs::rename(&enroll_b_off, &enroll_b_path).expect("restore enroll b");
        assert!(authorize_control(&state_dir, &der_b, Some("revoke-agent-b")).is_ok());
        assert!(!secret_b.trim().is_empty());
        fs::remove_dir_all(&root).expect("cleanup");
    }
    #[test]
    fn crl_generation_is_signed_monotonic_and_fails_closed_on_tamper() {
        let root = test_root("crl");
        let state_dir = root.join("state");
        init_state(&state_dir, "Unit Agent CA", "Unit TLS CA", "localhost", 90).expect("init");
        let ca_cert_pem = fs::read_to_string(state_dir.join(CA_CERT_FILE)).expect("ca cert");
        let (_, ca_block) = parse_x509_pem(ca_cert_pem.as_bytes()).expect("ca pem");
        let (_, ca_cert) = parse_x509_certificate(&ca_block.contents).expect("ca x509");

        // Empty CRL is valid, signed, and numbered 1.
        let first = generate_crl(&state_dir, 7).expect("empty CRL");
        assert_eq!(first.crl_number, 1);
        assert_eq!(first.revoked_count, 0);
        assert_eq!(
            mode(&state_dir.join(CRL_DER_FILE)).expect("der mode"),
            0o644
        );
        assert_eq!(
            mode(&state_dir.join(CRL_META_FILE)).expect("meta mode"),
            0o600
        );
        let der = fs::read(state_dir.join(CRL_DER_FILE)).expect("crl der");
        let (_, parsed) = x509_parser::parse_x509_crl(&der).expect("parse CRL");
        parsed
            .verify_signature(ca_cert.public_key())
            .expect("CRL signature verifies against CA");
        assert_eq!(
            parsed.crl_number().expect("number").to_bytes_be(),
            vec![1u8]
        );
        assert_eq!(parsed.iter_revoked_certificates().count(), 0);

        // Enroll one agent, revoke it, and publish CRL number 2 carrying its serial.
        let fp = "c".repeat(64);
        let (csr, _key) = make_csr("crl-agent");
        let token_path = root.join("token");
        let _created = create_token(
            &state_dir,
            "ctx-crl",
            &fp,
            "crl-agent",
            None,
            600,
            &token_path,
        )
        .expect("token");
        let token = fs::read_to_string(&token_path).unwrap().trim().to_string();
        let enrolled = enroll(&state_dir, &request(&token, "ctx-crl", &fp, &csr)).expect("enroll");
        revoke(
            &state_dir,
            RevokeTarget::EnrollmentId(enrolled.enrollment_id.clone()),
            Some("key-compromise"),
        )
        .expect("revoke");
        let second = generate_crl(&state_dir, 7).expect("CRL after revoke");
        assert_eq!(second.crl_number, 2);
        assert_eq!(second.revoked_count, 1);
        let (current, meta) = current_crl_der(&state_dir).expect("current CRL");
        assert_eq!(meta.crl_number, 2);
        assert_eq!(sha256_hex(&current), second.sha256_der);
        let (_, parsed) = x509_parser::parse_x509_crl(&current).expect("parse revoked CRL");
        assert_eq!(
            parsed.crl_number().expect("number").to_bytes_be(),
            vec![2u8]
        );
        let revoked: Vec<_> = parsed.iter_revoked_certificates().collect();
        assert_eq!(revoked.len(), 1);
        let expected_serial = crl_serial_bytes(&enrolled.serial_hex).expect("serial bytes");
        assert_eq!(revoked[0].raw_serial(), expected_serial.as_slice());
        assert_eq!(
            revoked[0].reason_code().map(|(_, reason)| reason.0),
            Some(1)
        );

        // A corrupt or missing DER never serves: integrity is bound to metadata.
        let der_path = state_dir.join(CRL_DER_FILE);
        let saved = fs::read(&der_path).unwrap();
        fs::write(&der_path, b"tampered").unwrap();
        let error = current_crl_der(&state_dir).expect_err("tampered DER");
        assert_eq!(error.code, "crl_unavailable");
        assert_eq!(error.status, 503);
        fs::write(&der_path, &saved).unwrap();
        let meta_path = state_dir.join(CRL_META_FILE);
        let saved_meta = fs::read(&meta_path).unwrap();
        fs::remove_file(&meta_path).unwrap();
        assert_eq!(
            current_crl_der(&state_dir)
                .expect_err("missing meta")
                .status,
            503
        );
        assert_eq!(
            generate_crl(&state_dir, 7)
                .expect_err("missing metadata must not reset the CRL number")
                .code,
            "crl_state_unavailable"
        );
        fs::write(&meta_path, &saved_meta).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&meta_path, fs::Permissions::from_mode(0o600)).unwrap();
        }
        // Number remains monotonic across ordinary regeneration.
        let third = generate_crl(&state_dir, 30).expect("third CRL");
        assert_eq!(third.crl_number, 3);
        assert!(generate_crl(&state_dir, 0).is_err());
        assert!(generate_crl(&state_dir, 31).is_err());
        fs::remove_dir_all(&root).expect("cleanup");
    }
    #[test]
    fn backup_restore_is_integrity_checked_and_preserves_ca_state() {
        let root = test_root("backup");
        let state_dir = root.join("state");
        init_state(&state_dir, "Unit Agent CA", "Unit TLS CA", "localhost", 90).expect("init");
        let fp = "d".repeat(64);
        let (csr, _key) = make_csr("backup-agent");
        let token_path = root.join("token");
        create_token(
            &state_dir,
            "ctx-bak",
            &fp,
            "backup-agent",
            None,
            600,
            &token_path,
        )
        .expect("token");
        let token = fs::read_to_string(&token_path).unwrap().trim().to_string();
        let enrolled = enroll(&state_dir, &request(&token, "ctx-bak", &fp, &csr)).expect("enroll");
        revoke(
            &state_dir,
            RevokeTarget::EnrollmentId(enrolled.enrollment_id.clone()),
            Some("superseded"),
        )
        .expect("revoke");
        let crl = generate_crl(&state_dir, 7).expect("crl");
        let bundle = root.join("ca-backup.json");
        let created = create_backup(&state_dir, &bundle).expect("backup");
        assert!(created.ok);
        assert_eq!(created.crl_number, Some(crl.crl_number));
        assert_eq!(created.revocations, 1);
        assert_eq!(created.enrollments, 1);
        assert_eq!(mode(&bundle).expect("bundle mode"), 0o600);
        let bundle_text = fs::read_to_string(&bundle).unwrap();
        assert!(!serde_json::to_string(&created)
            .unwrap()
            .contains("PRIVATE KEY"));
        assert!(!bundle_text.contains("PRIVATE KEY\""));
        assert!(!bundle_text.contains("BEGIN EC PRIVATE KEY"));

        let restored_dir = root.join("restored");
        let restored = restore_backup(&bundle, &restored_dir).expect("restore");
        assert!(restored.ok);
        assert_eq!(restored.revocations, 1);
        assert_eq!(restored.enrollments, 1);
        assert_eq!(restored.crl_number, Some(crl.crl_number));
        assert_eq!(mode(&restored_dir).expect("state dir mode"), 0o700);
        assert_eq!(
            mode(&restored_dir.join(CA_KEY_FILE)).expect("ca key mode"),
            0o600
        );
        assert_eq!(
            fs::read(restored_dir.join(CA_KEY_FILE)).unwrap(),
            fs::read(state_dir.join(CA_KEY_FILE)).unwrap()
        );
        assert_eq!(
            fs::read(restored_dir.join(CRL_DER_FILE)).unwrap(),
            fs::read(state_dir.join(CRL_DER_FILE)).unwrap()
        );
        let show = show_state(&restored_dir).expect("restored state validates");
        assert_eq!(show.revocations, 1);
        assert_eq!(show.enrollments, 1);
        assert_eq!(show.ca_certificate_sha256, created.ca_certificate_sha256);

        // Existing target is never overwritten.
        let exists_error = restore_backup(&bundle, &restored_dir).expect_err("existing target");
        assert_eq!(exists_error.code, "state_directory_exists");
        assert_eq!(exists_error.status, 409);

        // Tampered bundle fails closed and leaves no partial target behind.
        let tampered = root.join("tampered.json");
        let mut parsed: serde_json::Value = serde_json::from_str(&bundle_text).unwrap();
        let digest = parsed["files"][0]["sha256"].as_str().unwrap().to_string();
        parsed["files"][0]["sha256"] = serde_json::Value::String("0".repeat(digest.len()));
        fs::write(&tampered, serde_json::to_vec(&parsed).unwrap()).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&tampered, fs::Permissions::from_mode(0o600)).unwrap();
        }
        let bad_dir = root.join("bad-restore");
        let bad = restore_backup(&tampered, &bad_dir).expect_err("tampered bundle");
        assert_eq!(bad.code, "invalid_backup");
        assert!(!bad_dir.exists());
        let bad_perm_dir = root.join("bad-perm");
        fs::write(&tampered, &bundle_text).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&tampered, fs::Permissions::from_mode(0o644)).unwrap();
        }
        assert_eq!(
            restore_backup(&tampered, &bad_perm_dir)
                .expect_err("open bundle")
                .code,
            "invalid_backup"
        );
        assert!(!bad_perm_dir.exists());
        fs::remove_dir_all(&root).expect("cleanup");
    }
    #[test]
    fn renewal_rotates_leaf_keeps_overlap_and_revokes_all_serials() {
        let root = test_root("renew");
        let state_dir = root.join("state");
        init_state(&state_dir, "Unit Agent CA", "Unit TLS CA", "localhost", 1).expect("init");
        let fp = "e".repeat(64);
        let (csr, _key) = make_csr("renew-unit");
        let token_path = root.join("token");
        create_token(
            &state_dir,
            "ctx-renew",
            &fp,
            "renew-unit",
            None,
            600,
            &token_path,
        )
        .expect("token");
        let token = fs::read_to_string(&token_path).unwrap().trim().to_string();
        let enrolled =
            enroll(&state_dir, &request(&token, "ctx-renew", &fp, &csr)).expect("enroll");
        let old_der = cert_der(&enrolled.certificate_pem).expect("old der");
        let old_sha = enrolled.certificate_sha256.clone();
        assert!(authorize_control(&state_dir, &old_der, Some("renew-unit")).is_ok());
        let renew_request = RenewRequest {
            csr_pem: csr.clone(),
            current_certificate_sha256: old_sha.clone(),
        };
        let renewed = renew_leaf(&state_dir, &renew_request, &old_der, Some("renew-unit"))
            .expect("renew leaf");
        assert!(renewed.ok);
        assert_eq!(renewed.previous_certificate_sha256, old_sha);
        assert_ne!(renewed.certificate_sha256, old_sha);
        assert!(renewed.not_after_unix >= enrolled.not_after_unix);
        let new_der = cert_der(&renewed.certificate_pem).expect("new der");
        // Both the new active leaf and the previous leaf remain authorized
        // during the overlap window.
        let active_auth =
            authorize_control(&state_dir, &new_der, Some("renew-unit")).expect("new active");
        let previous_auth =
            authorize_control(&state_dir, &old_der, Some("renew-unit")).expect("old previous");
        assert_eq!(active_auth.enrollment_id, previous_auth.enrollment_id);

        // Revocation by enrollment invalidates both leaves; CRL lists both
        // active and previous serials.
        revoke(
            &state_dir,
            RevokeTarget::EnrollmentId(enrolled.enrollment_id.clone()),
            Some("renew-test"),
        )
        .expect("revoke");
        assert_eq!(
            authorize_control(&state_dir, &new_der, Some("renew-unit"))
                .expect_err("revoked new")
                .code,
            "identity_revoked"
        );
        assert_eq!(
            authorize_control(&state_dir, &old_der, Some("renew-unit"))
                .expect_err("revoked old")
                .code,
            "identity_revoked"
        );
        let err = renew_leaf(&state_dir, &renew_request, &new_der, Some("renew-unit"))
            .expect_err("revoked renewal");
        assert_eq!(err.code, "identity_revoked");
        let crl = generate_crl(&state_dir, 7).expect("CRL");
        let crl_der = fs::read(state_dir.join(CRL_DER_FILE)).expect("crl der");
        let (_, parsed) = x509_parser::parse_x509_crl(&crl_der).expect("parse crl");
        let serials: Vec<String> = parsed
            .iter_revoked_certificates()
            .map(|entry| hex_lower(entry.raw_serial()).to_ascii_uppercase())
            .collect();
        assert_eq!(
            serials.len(),
            2,
            "active and previous serials in CRL: {serials:?}"
        );
        assert!(serials.iter().any(|s| s == &renewed.serial_hex));
        assert!(serials.iter().any(|s| s == &enrolled.serial_hex));
        assert_eq!(
            crl.revoked_count, 1,
            "one revoked enrollment with two serials"
        );
        fs::remove_dir_all(&root).expect("cleanup");
    }

    #[test]
    fn renewal_rejects_not_due_and_unenrolled_identities() {
        let root = test_root("renew-policy");
        let long_state = root.join("long");
        init_state(&long_state, "Unit Agent CA", "Unit TLS CA", "localhost", 90).expect("init");
        let fp = "f".repeat(64);
        let (csr, _key) = make_csr("long-agent");
        let token_path = root.join("long-token");
        create_token(
            &long_state,
            "ctx-long",
            &fp,
            "long-agent",
            None,
            600,
            &token_path,
        )
        .expect("token");
        let token = fs::read_to_string(&token_path).unwrap().trim().to_string();
        let enrolled =
            enroll(&long_state, &request(&token, "ctx-long", &fp, &csr)).expect("enroll");
        let old_der = cert_der(&enrolled.certificate_pem).expect("old der");
        let request_body = RenewRequest {
            csr_pem: csr.clone(),
            current_certificate_sha256: enrolled.certificate_sha256.clone(),
        };
        let not_due = renew_leaf(&long_state, &request_body, &old_der, Some("long-agent"))
            .expect_err("not due");
        assert_eq!(not_due.code, "renewal_not_due");
        assert_eq!(not_due.status, 409);

        // A CA-signed certificate with no issued enrollment is denied before
        // any renewal issuance.
        let ca_key = fs::read_to_string(long_state.join(CA_KEY_FILE)).unwrap();
        let ca_cert = fs::read_to_string(long_state.join(CA_CERT_FILE)).unwrap();
        let (foreign_csr, _foreign_key) = make_csr("foreign-agent");
        let foreign = issue_certificate(&ca_key, &ca_cert, &foreign_csr, "foreign-agent", 1)
            .expect("foreign cert");
        let foreign_der = cert_der(&foreign.certificate_pem).expect("foreign der");
        let foreign_request = RenewRequest {
            csr_pem: foreign_csr,
            current_certificate_sha256: foreign.certificate_sha256,
        };
        let foreign_err = renew_leaf(
            &long_state,
            &foreign_request,
            &foreign_der,
            Some("foreign-agent"),
        )
        .expect_err("unenrolled");
        assert_eq!(foreign_err.code, "identity_not_enrolled");
        fs::remove_dir_all(&root).expect("cleanup");
    }

    #[test]
    fn backup_restore_recreates_empty_revocation_directory() {
        let root = test_root("backup-empty");
        let state_dir = root.join("state");
        init_state(&state_dir, "Unit Agent CA", "Unit TLS CA", "localhost", 90).expect("init");
        let bundle = root.join("ca-backup.json");
        let created = create_backup(&state_dir, &bundle).expect("backup empty revocations");
        assert_eq!(created.revocations, 0);
        let restored = root.join("restored");
        let report = restore_backup(&bundle, &restored).expect("restore empty revocations");
        assert!(report.ok);
        assert_eq!(
            mode(&restored.join("revocations")).expect("revocations mode"),
            0o700
        );
        assert_eq!(mode(&restored.join("tokens")).expect("tokens mode"), 0o700);
        assert_eq!(
            mode(&restored.join("enrollments")).expect("enrollments mode"),
            0o700
        );
        let crl = generate_crl(&restored, 7).expect("empty CRL on restored state");
        assert_eq!(crl.revoked_count, 0);
        fs::remove_dir_all(&root).expect("cleanup");
    }
}
