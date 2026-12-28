/*
 * Copyright 2026 Antonio Cantallops Alba
 * Licensed under the Apache License, Version 2.0.
 */
//! ADM-04: TLS certificate inventory, validation and safe material handling.
//!
//! This module never returns or logs private keys. Validation uses the
//! maintained rustls/x509 stack already present in the workspace; no
//! cryptography or ASN.1 parser is implemented here.

use crate::error::CtrlError;
use crate::tokens::Identity;
use crate::types::{CertificateImportRequest, CertificateView};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use sha2::{Digest, Sha256};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};
use x509_parser::prelude::*;

const MAX_CERT_BYTES: usize = 256 * 1024;
const MAX_KEY_BYTES: usize = 64 * 1024;
const MAX_CHAIN_CERTS: usize = 16;

pub struct ValidatedCertificate {
    pub view: CertificateView,
    pub material_pem: String,
    pub key_pem: String,
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn parse_certs(pem: &str) -> Result<Vec<CertificateDer<'static>>, CtrlError> {
    let mut out = Vec::new();
    for item in CertificateDer::pem_slice_iter(pem.as_bytes()) {
        out.push(
            item.map_err(|err| CtrlError::BadRequest(format!("invalid certificate PEM: {err}")))?,
        );
        if out.len() > MAX_CHAIN_CERTS {
            return Err(CtrlError::BadRequest(format!(
                "certificate chain exceeds {MAX_CHAIN_CERTS} certificates"
            )));
        }
    }
    if out.is_empty() {
        return Err(CtrlError::BadRequest(
            "certificate PEM contains no certificate".to_owned(),
        ));
    }
    Ok(out)
}

fn parse_leaf(der: &[u8]) -> Result<X509Certificate<'_>, CtrlError> {
    let (_, cert) = parse_x509_certificate(der)
        .map_err(|err| CtrlError::BadRequest(format!("certificate is not valid X.509: {err}")))?;
    Ok(cert)
}

fn dns_names(cert: &X509Certificate<'_>) -> Vec<String> {
    let mut names = Vec::new();
    if let Ok(Some(san)) = cert.subject_alternative_name() {
        for name in &san.value.general_names {
            if let GeneralName::DNSName(name) = name {
                let value = (*name).to_owned();
                if !names.contains(&value) {
                    names.push(value);
                }
            }
        }
    }
    if names.is_empty() {
        for cn in cert.subject().iter_common_name() {
            if let Ok(value) = cn.as_str() {
                let value = value.to_owned();
                if !names.contains(&value) {
                    names.push(value);
                }
            }
        }
    }
    names
}

fn domain_matches(pattern: &str, name: &str) -> bool {
    if let Some(suffix) = pattern.strip_prefix("*.") {
        let Some((_, rest)) = name.split_once('.') else {
            return false;
        };
        rest.eq_ignore_ascii_case(suffix)
    } else {
        pattern.eq_ignore_ascii_case(name)
    }
}

fn validate_activation_time(cert: &X509Certificate<'_>) -> Result<(), CtrlError> {
    let now = now_unix();
    if cert.validity().not_before.timestamp() > now {
        return Err(CtrlError::BadRequest(
            "certificate is not valid yet and cannot be activated".to_owned(),
        ));
    }
    if cert.validity().not_after.timestamp() <= now {
        return Err(CtrlError::BadRequest(
            "certificate is expired and cannot be activated".to_owned(),
        ));
    }
    Ok(())
}

fn certificate_view(
    cert: &X509Certificate<'_>,
    source: &str,
    server_indices: Vec<usize>,
) -> CertificateView {
    let fingerprint = hex(Sha256::digest(cert.as_ref()).as_slice());
    let now = now_unix();
    let status = if cert.validity().not_before.timestamp() > now {
        "not_yet_valid"
    } else if cert.validity().not_after.timestamp() <= now {
        "expired"
    } else {
        "valid"
    };
    CertificateView {
        id: fingerprint.clone(),
        source: source.to_owned(),
        domains: dns_names(cert),
        issuer: cert.issuer().to_string(),
        subject: cert.subject().to_string(),
        not_before_unix: cert.validity().not_before.timestamp(),
        not_after_unix: cert.validity().not_after.timestamp(),
        fingerprint_sha256: fingerprint,
        status: status.to_owned(),
        server_indices,
        detail: None,
    }
}

fn error_view(
    path: &Path,
    source: &str,
    detail: String,
    server_indices: Vec<usize>,
) -> CertificateView {
    CertificateView {
        id: format!("file:{}", path.display()),
        source: source.to_owned(),
        domains: Vec::new(),
        issuer: String::new(),
        subject: String::new(),
        not_before_unix: 0,
        not_after_unix: 0,
        fingerprint_sha256: String::new(),
        status: "error".to_owned(),
        server_indices,
        detail: Some(detail),
    }
}

/// Describe one configured certificate path. Missing/unparseable files are
/// reported as inventory entries with `status="error"`, never as a successful
/// certificate and never with key material.
pub fn describe_path(path: &Path, source: &str, server_indices: Vec<usize>) -> CertificateView {
    match std::fs::read(path) {
        Ok(bytes) if bytes.len() <= MAX_CERT_BYTES => {
            let text = String::from_utf8_lossy(&bytes);
            match parse_certs(&text) {
                Ok(chain) => match parse_leaf(chain[0].as_ref()) {
                    Ok(cert) => certificate_view(&cert, source, server_indices),
                    Err(err) => error_view(path, source, err.to_string(), server_indices),
                },
                Err(err) => error_view(path, source, err.to_string(), server_indices),
            }
        }
        Ok(_) => error_view(
            path,
            source,
            format!("certificate exceeds {MAX_CERT_BYTES} bytes"),
            server_indices,
        ),
        Err(err) => error_view(
            path,
            source,
            format!("certificate is unreadable: {err}"),
            server_indices,
        ),
    }
}

/// Filter a view by token resources. Resource-scoped tokens only see their
/// allowed names; admin/global tokens see the full certificate.
pub fn filter_view(mut view: CertificateView, identity: &Identity) -> Option<CertificateView> {
    if identity.allows_global_grant() {
        return Some(view);
    }
    let allowed: Vec<String> = view
        .domains
        .iter()
        .filter(|name| identity.allows_resource(&format!("vhost:{name}")))
        .cloned()
        .collect();
    if allowed.is_empty() {
        return None;
    }
    view.domains = allowed;
    Some(view)
}

pub fn validate_import(req: &CertificateImportRequest) -> Result<ValidatedCertificate, CtrlError> {
    if req.cert_pem.len() > MAX_CERT_BYTES || req.key_pem.len() > MAX_KEY_BYTES {
        return Err(CtrlError::BadRequest(
            "certificate or private key exceeds the accepted size".to_owned(),
        ));
    }
    let certs = parse_certs(&req.cert_pem)?;
    let leaf = parse_leaf(certs[0].as_ref())?;
    validate_activation_time(&leaf)?;

    let key = PrivateKeyDer::from_pem_slice(req.key_pem.as_bytes())
        .map_err(|err| CtrlError::BadRequest(format!("invalid private key PEM: {err}")))?;
    let signer = rustls::crypto::ring::sign::any_supported_type(&key)
        .map_err(|err| CtrlError::BadRequest(format!("unsupported private key: {err}")))?;
    let key_spki = signer
        .public_key()
        .ok_or_else(|| CtrlError::BadRequest("private key has no public key".to_owned()))?;
    if key_spki.as_ref() != leaf.public_key().raw {
        return Err(CtrlError::BadRequest(
            "private key does not correspond to the certificate".to_owned(),
        ));
    }

    let names = dns_names(&leaf);
    let requested = if req.domains.is_empty() {
        names.clone()
    } else {
        req.domains.clone()
    };
    if requested.is_empty() {
        return Err(CtrlError::BadRequest(
            "certificate has no DNS names and no domains were supplied".to_owned(),
        ));
    }
    for domain in &requested {
        if !names
            .iter()
            .any(|candidate| domain_matches(candidate, domain))
        {
            return Err(CtrlError::BadRequest(format!(
                "certificate does not cover requested domain {domain}"
            )));
        }
    }

    let mut material = req.cert_pem.clone();
    if !material.ends_with('\n') {
        material.push('\n');
    }
    if let Some(extra) = &req.chain_pem {
        if extra.len() > MAX_CERT_BYTES {
            return Err(CtrlError::BadRequest(
                "chain exceeds the accepted size".to_owned(),
            ));
        }
        parse_certs(extra)?;
        if !material.ends_with('\n') {
            material.push('\n');
        }
        material.push_str(extra);
    }
    let chain = parse_certs(&material)?;
    for pair in chain.windows(2) {
        let (_, child) = parse_x509_certificate(pair[0].as_ref())
            .map_err(|err| CtrlError::BadRequest(format!("invalid chain certificate: {err}")))?;
        let (_, parent) = parse_x509_certificate(pair[1].as_ref())
            .map_err(|err| CtrlError::BadRequest(format!("invalid chain certificate: {err}")))?;
        if child.issuer() != parent.subject() {
            return Err(CtrlError::BadRequest(
                "certificate chain is not in issuer order".to_owned(),
            ));
        }
    }

    let view = certificate_view(&leaf, "imported", Vec::new());
    Ok(ValidatedCertificate {
        view,
        material_pem: material,
        key_pem: req.key_pem.clone(),
    })
}
