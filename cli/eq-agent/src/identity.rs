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
//! W2 local identity increment: generate an agent key + CSR, then install a
//! CA-signed certificate over that key.
//!
//! The private key is generated and kept under the local identity directory
//! (`agent.key`, mode 0600; directory mode 0700). It is never printed, sent to
//! the CA or returned in reports/errors. The CSR (`agent.csr`) is public; the
//! operator signs it with a lab/operator CA and installs the certificate with
//! `identity_install`, which verifies signature/CA/validity/EKU and that the
//! certificate public key matches the local private key before replacing
//! `agent.crt` atomically. Enrollment, the definitive CA and rotation/
//! revocation policy remain pending AGT-02/AGT-03 work.

use super::{AgentError, AgentInfo};
use rcgen::{CertificateParams, DnType, ExtendedKeyUsagePurpose, KeyPair, KeyUsagePurpose};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};
use x509_parser::certificate::X509Certificate;
use x509_parser::parse_x509_certificate;
use x509_parser::pem::parse_x509_pem;

/// Identity directory name; the directory itself must be mode 0700.
pub const DEFAULT_IDENTITY_DIR: &str = "/var/lib/eq-agent";
/// Private key filename inside the identity directory (mode 0600).
pub const IDENTITY_KEY_FILE: &str = "agent.key";
/// Public CSR filename inside the identity directory (mode 0644).
pub const IDENTITY_CSR_FILE: &str = "agent.csr";
/// Installed certificate filename inside the identity directory (mode 0644).
pub const IDENTITY_CERT_FILE: &str = "agent.crt";
/// Default subject common name for the generated CSR.
pub const DEFAULT_COMMON_NAME: &str = "eq-agent";

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Report for `identity init`; contains public metadata only.
#[derive(Debug, Serialize)]
pub struct IdentityInitReport {
    pub ok: bool,
    pub agent: AgentInfo,
    pub identity_dir: String,
    pub key_file: String,
    pub csr_file: String,
    pub key_permissions: &'static str,
    pub csr_sha256: String,
    pub common_name: String,
}

/// Report for `identity install`; contains public metadata only.
#[derive(Debug, Serialize)]
pub struct IdentityInstallReport {
    pub ok: bool,
    pub agent: AgentInfo,
    pub identity_dir: String,
    pub key_file: String,
    pub cert_file: String,
    pub cert_sha256: String,
    pub ca_sha256: String,
    pub subject: String,
    pub issuer: String,
    pub not_before_unix: i64,
    pub not_after_unix: i64,
    pub replaced: bool,
}

fn path_text(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(digest.len() * 2);
    for byte in digest {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

fn validate_common_name(common_name: &str) -> Result<String, AgentError> {
    let trimmed = common_name.trim();
    if trimmed.is_empty() {
        return Err(AgentError::identity("common name must not be empty"));
    }
    if trimmed.len() > 128 {
        return Err(AgentError::identity(
            "common name must be at most 128 bytes",
        ));
    }
    if trimmed.chars().any(|ch| ch.is_control()) {
        return Err(AgentError::identity(
            "common name must not contain control characters",
        ));
    }
    Ok(trimmed.to_owned())
}

#[cfg(unix)]
fn set_mode(path: &Path, mode: u32, label: &str) -> Result<(), AgentError> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).map_err(|error| {
        AgentError::identity(format!("cannot set {label} permissions: {}", error.kind()))
    })
}

#[cfg(not(unix))]
fn set_mode(_path: &Path, _mode: u32, _label: &str) -> Result<(), AgentError> {
    Ok(())
}

fn check_directory(path: &Path, create: bool) -> Result<bool, AgentError> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() || !metadata.is_dir() {
                return Err(AgentError::identity(
                    "identity path must be a real directory (not a symlink or file)",
                ));
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = metadata.permissions().mode() & 0o777;
                if mode != 0o700 {
                    return Err(AgentError::identity(format!(
                        "identity directory permissions {mode:04o} are unsafe; require 0700"
                    )));
                }
            }
            Ok(false)
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            if !create {
                return Err(AgentError::identity(
                    "identity directory does not exist; run `eq-agent identity init` first",
                ));
            }
            fs::create_dir_all(path).map_err(|error| {
                AgentError::identity(format!(
                    "cannot create identity directory: {}",
                    error.kind()
                ))
            })?;
            if let Err(error) = set_mode(path, 0o700, "identity directory") {
                cleanup_dir(path);
                return Err(error);
            }
            Ok(true)
        }
        Err(error) => Err(AgentError::identity(format!(
            "cannot inspect identity directory: {}",
            error.kind()
        ))),
    }
}

fn cleanup_dir(path: &Path) {
    if fs::remove_dir(path).is_err() {
        // Best-effort cleanup of a directory we may have created.
    }
}

fn ensure_identity_absent(dir: &Path) -> Result<(), AgentError> {
    for name in [IDENTITY_KEY_FILE, IDENTITY_CSR_FILE, IDENTITY_CERT_FILE] {
        match fs::symlink_metadata(dir.join(name)) {
            Ok(_) => {
                return Err(AgentError::identity(format!(
                    "identity already exists ({name}); refusing to overwrite"
                )))
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(AgentError::identity(format!(
                    "cannot inspect identity file {name}: {}",
                    error.kind()
                )))
            }
        }
    }
    Ok(())
}

fn create_file_new(path: &Path, contents: &str, mode: u32, label: &str) -> Result<(), AgentError> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(mode);
    }
    let mut file = options.open(path).map_err(|error| {
        AgentError::identity(format!("cannot create {label}: {}", error.kind()))
    })?;
    let write_result = (|| -> std::io::Result<()> {
        file.write_all(contents.as_bytes())?;
        file.sync_all()
    })();
    drop(file);
    if let Err(error) = write_result {
        if fs::remove_file(path).is_err() {
            // Best-effort cleanup of a partial file we created.
        }
        return Err(AgentError::identity(format!(
            "cannot write {label}: {}",
            error.kind()
        )));
    }
    if let Err(error) = set_mode(path, mode, label) {
        if fs::remove_file(path).is_err() {
            // Best-effort cleanup of a file we created.
        }
        return Err(error);
    }
    Ok(())
}

pub(crate) fn read_public_file(path: &Path, label: &str) -> Result<String, AgentError> {
    let metadata = fs::symlink_metadata(path)
        .map_err(|error| AgentError::identity(format!("cannot stat {label}: {}", error.kind())))?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(AgentError::identity(format!(
            "{label} must be a regular non-symlink file"
        )));
    }
    let raw = fs::read_to_string(path)
        .map_err(|error| AgentError::identity(format!("cannot read {label}: {}", error.kind())))?;
    if raw.trim().is_empty() {
        return Err(AgentError::identity(format!("{label} is empty")));
    }
    Ok(raw)
}

pub(crate) fn load_identity_key(dir: &Path) -> Result<(PathBuf, String), AgentError> {
    load_identity_key_file(&dir.join(IDENTITY_KEY_FILE))
}

pub(crate) fn load_identity_key_file(path: &Path) -> Result<(PathBuf, String), AgentError> {
    let metadata = fs::symlink_metadata(path).map_err(|error| {
        AgentError::private_key(format!("cannot stat agent private key: {}", error.kind()))
    })?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(AgentError::private_key(
            "agent private key must be a regular non-symlink file",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = metadata.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            return Err(AgentError::private_key(format!(
                "agent private key permissions {mode:04o} are too open; require 0600 (no group/other access)"
            )));
        }
    }
    let raw = fs::read_to_string(path).map_err(|error| {
        AgentError::private_key(format!("cannot read agent private key: {}", error.kind()))
    })?;
    if raw.trim().is_empty() {
        return Err(AgentError::private_key("agent private key file is empty"));
    }
    Ok((path.to_path_buf(), raw))
}

fn now_unix() -> Result<i64, AgentError> {
    let seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| AgentError::identity("system clock is before the Unix epoch"))?
        .as_secs();
    i64::try_from(seconds)
        .map_err(|_| AgentError::identity("system clock is outside the supported range"))
}

fn check_validity(
    label: &str,
    certificate: &X509Certificate<'_>,
    now: i64,
) -> Result<(), AgentError> {
    let not_before = certificate.validity().not_before.timestamp();
    let not_after = certificate.validity().not_after.timestamp();
    if now < not_before {
        return Err(AgentError::identity(format!("{label} is not yet valid")));
    }
    if now > not_after {
        return Err(AgentError::identity(format!("{label} is expired")));
    }
    Ok(())
}

/// Generate `agent.key` and `agent.csr` in `dir`. Existing identity files are
/// never overwritten; a newly created directory/file is cleaned up if the
/// operation fails halfway.
pub fn identity_init(dir: &Path, common_name: &str) -> Result<IdentityInitReport, AgentError> {
    let common_name = validate_common_name(common_name)?;
    let key_pair = KeyPair::generate()
        .map_err(|_| AgentError::identity("cannot generate agent private key"))?;
    let key_pem = key_pair.serialize_pem();
    let mut params = CertificateParams::new(Vec::<String>::new())
        .map_err(|_| AgentError::identity("cannot build CSR parameters"))?;
    params
        .distinguished_name
        .push(DnType::CommonName, common_name.clone());
    params.key_usages.push(KeyUsagePurpose::DigitalSignature);
    params
        .extended_key_usages
        .push(ExtendedKeyUsagePurpose::ClientAuth);
    let csr = params
        .serialize_request(&key_pair)
        .map_err(|_| AgentError::identity("cannot generate certificate signing request"))?;
    let csr_pem = csr
        .pem()
        .map_err(|_| AgentError::identity("cannot encode certificate signing request"))?;

    let created_dir = check_directory(dir, true)?;
    if let Err(error) = ensure_identity_absent(dir) {
        if created_dir {
            cleanup_dir(dir);
        }
        return Err(error);
    }
    let key_path = dir.join(IDENTITY_KEY_FILE);
    let csr_path = dir.join(IDENTITY_CSR_FILE);
    if let Err(error) = create_file_new(&key_path, &key_pem, 0o600, "agent private key") {
        if created_dir {
            cleanup_dir(dir);
        }
        return Err(error);
    }
    if let Err(error) = create_file_new(&csr_path, &csr_pem, 0o644, "agent CSR") {
        if fs::remove_file(&key_path).is_err() {
            // Best-effort cleanup of the key created for this failed init.
        }
        if created_dir {
            cleanup_dir(dir);
        }
        return Err(error);
    }
    Ok(IdentityInitReport {
        ok: true,
        agent: AgentInfo::current(),
        identity_dir: path_text(dir),
        key_file: path_text(&key_path),
        csr_file: path_text(&csr_path),
        key_permissions: "0600",
        csr_sha256: sha256_hex(csr_pem.as_bytes()),
        common_name,
    })
}

fn atomic_install_certificate(dir: &Path, cert_pem: &str, replace: bool) -> Result<(), AgentError> {
    let cert_path = dir.join(IDENTITY_CERT_FILE);
    let tmp_path = dir.join(format!(
        ".{IDENTITY_CERT_FILE}.tmp-{}-{}",
        std::process::id(),
        TEMP_COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    let normalized = format!("{}\n", cert_pem.trim());
    create_file_new(&tmp_path, &normalized, 0o644, "temporary agent certificate")?;
    let result = if replace {
        fs::rename(&tmp_path, &cert_path).map_err(|error| {
            AgentError::identity(format!(
                "cannot replace agent certificate atomically: {}",
                error.kind()
            ))
        })
    } else {
        match fs::hard_link(&tmp_path, &cert_path) {
            Ok(()) => {
                if fs::remove_file(&tmp_path).is_err() {
                    // The certificate is installed; leave a harmless public temp
                    // file rather than failing an already committed install.
                }
                Ok(())
            }
            Err(error) => Err(AgentError::identity(format!(
                "cannot install agent certificate without overwriting (destination exists or link failed): {}",
                error.kind()
            ))),
        }
    };
    if result.is_err() && fs::remove_file(&tmp_path).is_err() {
        // Best-effort cleanup of the temporary certificate file.
    }
    result
}

/// Public metadata of a certificate+key pair that passed the local identity
/// profile checks. It never carries private-key bytes.
pub(crate) struct VerifiedClientIdentity {
    pub(crate) cert_sha256: String,
    pub(crate) ca_sha256: String,
    pub(crate) subject: String,
    pub(crate) issuer: String,
    pub(crate) not_before_unix: i64,
    pub(crate) not_after_unix: i64,
}

/// Validate a client certificate, its private key and the operator-provided
/// client-identity CA. This is the shared profile check used by
/// `identity install` and by runtime identity reloads; it is deliberately
/// separate from the remote-server trust CA.
pub(crate) fn verify_client_certificate(
    cert_pem: &str,
    key_pem: &str,
    ca_pem: &str,
) -> Result<VerifiedClientIdentity, AgentError> {
    let (_, cert_block) = parse_x509_pem(cert_pem.as_bytes())
        .map_err(|_| AgentError::identity("client certificate is not valid PEM"))?;
    if cert_block.label != "CERTIFICATE" {
        return Err(AgentError::identity(
            "client certificate file must contain a CERTIFICATE block",
        ));
    }
    let (_, cert) = parse_x509_certificate(&cert_block.contents)
        .map_err(|_| AgentError::identity("client certificate is not a valid X.509 certificate"))?;
    let (_, ca_block) = parse_x509_pem(ca_pem.as_bytes())
        .map_err(|_| AgentError::identity("CA certificate is not valid PEM"))?;
    if ca_block.label != "CERTIFICATE" {
        return Err(AgentError::identity(
            "CA certificate file must contain a CERTIFICATE block",
        ));
    }
    let (_, ca) = parse_x509_certificate(&ca_block.contents)
        .map_err(|_| AgentError::identity("CA certificate is not a valid X.509 certificate"))?;

    match ca.basic_constraints() {
        Ok(Some(constraints)) if constraints.value.ca => {}
        Ok(_) => {
            return Err(AgentError::identity(
                "CA certificate is not marked with CA basic constraints",
            ))
        }
        Err(_) => {
            return Err(AgentError::identity(
                "CA certificate has invalid basic constraints",
            ))
        }
    }
    match ca.key_usage() {
        Ok(Some(usage)) if !usage.value.key_cert_sign() => {
            return Err(AgentError::identity(
                "CA certificate key usage does not permit certificate signing",
            ))
        }
        Ok(_) => {}
        Err(_) => return Err(AgentError::identity("CA certificate has invalid key usage")),
    }
    let now = now_unix()?;
    check_validity("CA certificate", &ca, now)?;
    check_validity("client certificate", &cert, now)?;
    cert.verify_signature(Some(ca.public_key()))
        .map_err(|_| AgentError::identity("client certificate is not signed by the provided CA"))?;
    match cert.basic_constraints() {
        Ok(Some(constraints)) if constraints.value.ca => {
            return Err(AgentError::identity(
                "client certificate must not be a CA certificate",
            ))
        }
        Ok(_) => {}
        Err(_) => {
            return Err(AgentError::identity(
                "client certificate has invalid basic constraints",
            ))
        }
    }
    match cert.key_usage() {
        Ok(Some(usage)) if !usage.value.digital_signature() => {
            return Err(AgentError::identity(
                "client certificate key usage does not permit digital signatures",
            ))
        }
        Ok(_) => {}
        Err(_) => {
            return Err(AgentError::identity(
                "client certificate has invalid key usage",
            ))
        }
    }
    match cert.extended_key_usage() {
        Ok(Some(usage)) if !usage.value.client_auth => {
            return Err(AgentError::identity(
                "client certificate is not valid for client authentication",
            ))
        }
        Ok(_) => {}
        Err(_) => {
            return Err(AgentError::identity(
                "client certificate has invalid extended key usage",
            ))
        }
    }

    let key_pair = KeyPair::from_pem(key_pem)
        .map_err(|_| AgentError::private_key("agent private key is not a valid PEM key"))?;
    let (_, key_spki) = parse_x509_pem(key_pair.public_key_pem().as_bytes())
        .map_err(|_| AgentError::private_key("cannot encode agent public key"))?;
    if key_spki.contents.as_slice() != cert.public_key().raw {
        return Err(AgentError::identity(
            "client certificate does not match the agent private key",
        ));
    }

    Ok(VerifiedClientIdentity {
        cert_sha256: sha256_hex(&cert_block.contents),
        ca_sha256: sha256_hex(&ca_block.contents),
        subject: cert.subject().to_string(),
        issuer: cert.issuer().to_string(),
        not_before_unix: cert.validity().not_before.timestamp(),
        not_after_unix: cert.validity().not_after.timestamp(),
    })
}

/// Validate a CA-signed client certificate against the local private key and
/// install it as `agent.crt`. Validation happens before any write; the final
/// rename/link is atomic, so a failed install preserves a previous valid
/// certificate.
pub fn identity_install(
    dir: &Path,
    cert_file: &Path,
    ca_file: &Path,
    replace: bool,
) -> Result<IdentityInstallReport, AgentError> {
    check_directory(dir, false)?;
    let cert_path = dir.join(IDENTITY_CERT_FILE);
    let cert_exists = match fs::symlink_metadata(&cert_path) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() || !metadata.is_file() {
                return Err(AgentError::identity(
                    "agent certificate path must be a regular non-symlink file",
                ));
            }
            true
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
        Err(error) => {
            return Err(AgentError::identity(format!(
                "cannot inspect agent certificate: {}",
                error.kind()
            )))
        }
    };
    if cert_exists && !replace {
        return Err(AgentError::identity(
            "agent certificate already installed; pass --replace to rotate it",
        ));
    }

    let cert_pem = read_public_file(cert_file, "client certificate file")?;
    let ca_pem = read_public_file(ca_file, "CA certificate file")?;
    let (key_path, key_pem) = load_identity_key(dir)?;

    let verified = verify_client_certificate(&cert_pem, &key_pem, &ca_pem)?;
    atomic_install_certificate(dir, &cert_pem, replace)?;
    Ok(IdentityInstallReport {
        ok: true,
        agent: AgentInfo::current(),
        identity_dir: path_text(dir),
        key_file: path_text(&key_path),
        cert_file: path_text(&cert_path),
        cert_sha256: verified.cert_sha256,
        ca_sha256: verified.ca_sha256,
        subject: verified.subject,
        issuer: verified.issuer,
        not_before_unix: verified.not_before_unix,
        not_after_unix: verified.not_after_unix,
        replaced: cert_exists && replace,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{date_time_ymd, BasicConstraints, CertificateSigningRequestParams, IsCa, Issuer};
    use std::sync::atomic::AtomicU64;

    static TEST_NEXT: AtomicU64 = AtomicU64::new(0);

    fn temp_identity_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "eq-agent-identity-{}-{}-{}",
            std::process::id(),
            name,
            TEST_NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&dir).expect("create temp identity dir");
        set_mode(&dir, 0o700, "test identity dir").expect("chmod temp dir");
        dir
    }

    struct LabCa {
        pem: String,
        key: KeyPair,
        params: CertificateParams,
    }

    fn lab_ca(name: &str) -> LabCa {
        let mut params = CertificateParams::new(Vec::<String>::new()).expect("CA params");
        params
            .distinguished_name
            .push(DnType::CommonName, format!("eq-agent-test-ca-{name}"));
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages.push(KeyUsagePurpose::KeyCertSign);
        params.not_before = date_time_ymd(2025, 1, 1);
        params.not_after = date_time_ymd(2030, 1, 1);
        let key = KeyPair::generate().expect("CA key");
        let cert = params.self_signed(&key).expect("CA cert");
        LabCa {
            pem: cert.pem(),
            key,
            params,
        }
    }

    fn sign_csr(
        ca: &LabCa,
        csr_pem: &str,
        not_before: (i32, u8, u8),
        not_after: (i32, u8, u8),
        client_auth: bool,
    ) -> String {
        let csr = CertificateSigningRequestParams::from_pem(csr_pem).expect("parse CSR");
        let mut params = csr.params;
        params.not_before = date_time_ymd(not_before.0, not_before.1, not_before.2);
        params.not_after = date_time_ymd(not_after.0, not_after.1, not_after.2);
        params.key_usages.push(KeyUsagePurpose::DigitalSignature);
        params.extended_key_usages.clear();
        params.extended_key_usages.push(if client_auth {
            ExtendedKeyUsagePurpose::ClientAuth
        } else {
            ExtendedKeyUsagePurpose::ServerAuth
        });
        let issuer = Issuer::from_params(&ca.params, &ca.key);
        params
            .signed_by(&csr.public_key, &issuer)
            .expect("sign CSR")
            .pem()
    }

    #[test]
    fn init_generates_key_csr_with_safe_modes_and_refuses_overwrite() {
        let dir = temp_identity_dir("init");
        let report = identity_init(&dir, "w2-agent-test").expect("init identity");
        assert!(report.ok);
        assert_eq!(report.common_name, "w2-agent-test");
        assert_eq!(report.key_permissions, "0600");
        let key = fs::read_to_string(dir.join(IDENTITY_KEY_FILE)).expect("key");
        assert!(key.contains("PRIVATE KEY"));
        let csr = fs::read_to_string(dir.join(IDENTITY_CSR_FILE)).expect("csr");
        assert!(csr.contains("CERTIFICATE REQUEST"));
        let serialized = serde_json::to_string(&report).expect("report json");
        assert!(!serialized.contains("PRIVATE KEY"));
        assert_eq!(report.csr_sha256, sha256_hex(csr.as_bytes()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&dir).expect("dir").permissions().mode() & 0o777,
                0o700
            );
            assert_eq!(
                fs::metadata(dir.join(IDENTITY_KEY_FILE))
                    .expect("key")
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
            assert_eq!(
                fs::metadata(dir.join(IDENTITY_CSR_FILE))
                    .expect("csr")
                    .permissions()
                    .mode()
                    & 0o777,
                0o644
            );
        }
        let before_key = fs::read(dir.join(IDENTITY_KEY_FILE)).expect("key bytes");
        let before_csr = fs::read(dir.join(IDENTITY_CSR_FILE)).expect("csr bytes");
        let again = identity_init(&dir, "w2-agent-test").expect_err("refuse overwrite");
        assert_eq!(again.kind, super::super::ErrorKind::Identity);
        assert_eq!(
            fs::read(dir.join(IDENTITY_KEY_FILE)).expect("key bytes"),
            before_key
        );
        assert_eq!(
            fs::read(dir.join(IDENTITY_CSR_FILE)).expect("csr bytes"),
            before_csr
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn install_accepts_signed_csr_and_rejects_untrusted_expired_or_mismatched() {
        let dir = temp_identity_dir("install");
        identity_init(&dir, "w2-agent-install").expect("init");
        let csr = fs::read_to_string(dir.join(IDENTITY_CSR_FILE)).expect("csr");
        let ca = lab_ca("a");
        let untrusted = lab_ca("b");
        let cert_path = dir.join("signed.crt");
        let ca_path = dir.join("ca.crt");
        let bad_path = dir.join("bad.crt");
        fs::write(&ca_path, &ca.pem).expect("write ca");
        let valid = sign_csr(&ca, &csr, (2025, 1, 1), (2030, 1, 1), true);
        fs::write(&cert_path, &valid).expect("write valid cert");
        let report = identity_install(&dir, &cert_path, &ca_path, false).expect("install");
        assert!(report.ok);
        assert!(!report.replaced);
        let installed = fs::read_to_string(dir.join(IDENTITY_CERT_FILE)).expect("installed");
        assert!(installed.contains("BEGIN CERTIFICATE"));
        let serialized = serde_json::to_string(&report).expect("report json");
        assert!(!serialized.contains("PRIVATE KEY"));
        let (_, valid_block) = parse_x509_pem(valid.as_bytes()).expect("parse valid pem");
        assert_eq!(report.cert_sha256, sha256_hex(&valid_block.contents));
        let original_cert = fs::read(dir.join(IDENTITY_CERT_FILE)).expect("original");
        let original_key = fs::read(dir.join(IDENTITY_KEY_FILE)).expect("original key");

        // Existing certificate is not overwritten without --replace.
        let no_replace = identity_install(&dir, &cert_path, &ca_path, false)
            .expect_err("refuse existing without replace");
        assert_eq!(no_replace.kind, super::super::ErrorKind::Identity);

        // Untrusted CA, expired certificate and server-only EKU are rejected
        // even with --replace, preserving the existing certificate.
        let untrusted_cert = sign_csr(&untrusted, &csr, (2025, 1, 1), (2030, 1, 1), true);
        fs::write(&bad_path, &untrusted_cert).expect("write untrusted");
        assert!(identity_install(&dir, &bad_path, &ca_path, true).is_err());
        let expired = sign_csr(&ca, &csr, (2020, 1, 1), (2020, 1, 2), true);
        fs::write(&bad_path, &expired).expect("write expired");
        let expired_err = identity_install(&dir, &bad_path, &ca_path, true)
            .expect_err("expired must be rejected");
        assert!(expired_err.message.contains("expired"));
        let server_only = sign_csr(&ca, &csr, (2025, 1, 1), (2030, 1, 1), false);
        fs::write(&bad_path, &server_only).expect("write server only");
        assert!(identity_install(&dir, &bad_path, &ca_path, true).is_err());

        // A certificate for another key is rejected.
        let other_csr = {
            let other = KeyPair::generate().expect("other key");
            let mut params = CertificateParams::new(Vec::<String>::new()).expect("params");
            params
                .distinguished_name
                .push(DnType::CommonName, "other-agent");
            params
                .serialize_request(&other)
                .expect("other csr")
                .pem()
                .expect("pem")
        };
        let other_cert = sign_csr(&ca, &other_csr, (2025, 1, 1), (2030, 1, 1), true);
        fs::write(&bad_path, &other_cert).expect("write mismatch");
        let mismatch = identity_install(&dir, &bad_path, &ca_path, true)
            .expect_err("mismatch must be rejected");
        assert!(mismatch.message.contains("does not match"));

        assert_eq!(
            fs::read(dir.join(IDENTITY_CERT_FILE)).expect("original"),
            original_cert
        );
        assert_eq!(
            fs::read(dir.join(IDENTITY_KEY_FILE)).expect("original key"),
            original_key
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn install_rejects_unsafe_modes_and_invalid_ca() {
        let dir = temp_identity_dir("modes");
        identity_init(&dir, "w2-agent-modes").expect("init");
        let csr = fs::read_to_string(dir.join(IDENTITY_CSR_FILE)).expect("csr");
        let ca = lab_ca("modes");
        let cert_path = dir.join("signed.crt");
        let ca_path = dir.join("ca.crt");
        fs::write(&ca_path, &ca.pem).expect("write ca");
        fs::write(
            &cert_path,
            sign_csr(&ca, &csr, (2025, 1, 1), (2030, 1, 1), true),
        )
        .expect("write cert");
        #[cfg(unix)]
        {
            set_mode(&dir.join(IDENTITY_KEY_FILE), 0o644, "test key").expect("chmod key");
            let key_err = identity_install(&dir, &cert_path, &ca_path, false)
                .expect_err("0644 key must be rejected");
            assert_eq!(key_err.kind, super::super::ErrorKind::PrivateKey);
            set_mode(&dir.join(IDENTITY_KEY_FILE), 0o600, "test key").expect("chmod key");
            set_mode(&dir, 0o755, "test dir").expect("chmod dir");
            assert!(identity_install(&dir, &cert_path, &ca_path, false).is_err());
            set_mode(&dir, 0o700, "test dir").expect("chmod dir");
        }
        // A certificate CA flag on the leaf is invalid as a client certificate.
        let ca_cert = ca.pem.clone();
        fs::write(&cert_path, &ca_cert).expect("write ca as leaf");
        let ca_leaf = identity_install(&dir, &cert_path, &ca_path, false)
            .expect_err("CA as leaf must be rejected");
        assert!(ca_leaf.kind == super::super::ErrorKind::Identity);
        // Invalid CA file.
        fs::write(&ca_path, "not a pem").expect("write bad ca");
        assert!(identity_install(&dir, &cert_path, &ca_path, true).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn install_rejects_ca_without_key_cert_sign() {
        let dir = temp_identity_dir("bad-ca-usage");
        identity_init(&dir, "w2-agent-bad-ca").expect("init");
        let csr = fs::read_to_string(dir.join(IDENTITY_CSR_FILE)).expect("csr");
        let mut bad_params = CertificateParams::new(Vec::<String>::new()).expect("CA params");
        bad_params
            .distinguished_name
            .push(DnType::CommonName, "bad-ca-no-keycertsign");
        bad_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        bad_params
            .key_usages
            .push(KeyUsagePurpose::DigitalSignature);
        bad_params.not_before = date_time_ymd(2025, 1, 1);
        bad_params.not_after = date_time_ymd(2030, 1, 1);
        let bad_key = KeyPair::generate().expect("bad CA key");
        let bad_pem = bad_params.self_signed(&bad_key).expect("bad CA cert").pem();
        let bad_ca = LabCa {
            pem: bad_pem,
            key: bad_key,
            params: bad_params,
        };
        let cert_path = dir.join("signed.crt");
        let ca_path = dir.join("bad-ca.crt");
        let signed = sign_csr(&bad_ca, &csr, (2025, 1, 1), (2030, 1, 1), true);
        fs::write(&cert_path, signed).expect("write cert");
        fs::write(&ca_path, &bad_ca.pem).expect("write bad ca");
        let error = identity_install(&dir, &cert_path, &ca_path, false)
            .expect_err("CA without keyCertSign must be rejected");
        assert_eq!(error.kind, super::super::ErrorKind::Identity);
        assert!(
            error
                .message
                .contains("key usage does not permit certificate signing"),
            "unexpected error: {}",
            error.message
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn init_rejects_unsafe_or_symlink_directory() {
        let parent = temp_identity_dir("unsafe-parent");
        let open_dir = parent.join("open");
        fs::create_dir_all(&open_dir).expect("open dir");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&open_dir, fs::Permissions::from_mode(0o755)).expect("chmod");
        }
        assert!(identity_init(&open_dir, "agent").is_err());
        #[cfg(unix)]
        {
            let link = parent.join("link");
            std::os::unix::fs::symlink(&open_dir, &link).expect("symlink");
            assert!(identity_init(&link, "agent").is_err());
        }
        let _ = fs::remove_dir_all(&parent);
    }
}
