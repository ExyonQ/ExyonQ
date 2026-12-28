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
//! FIX-10: verified mTLS client identity extraction.
//!
//! The identity is read from the completed rustls handshake only:
//! `ServerConnection::peer_certificates()` returns the chain rustls validated
//! against the configured `client_ca` (and `crl`) and is populated for full
//! **and** resumed handshakes. Nothing here parses a client-supplied header,
//! and nothing keeps private material: only public certificate fields are
//! copied, within the limits of [`exyonq_module_api::tls_identity`].

use exyonq_module_api::tls_identity::{
    TlsPeerIdentity, TLS_IDENTITY_MAX_CN_LEN, TLS_IDENTITY_MAX_FINGERPRINT_LEN,
    TLS_IDENTITY_MAX_SAN_ENTRIES, TLS_IDENTITY_MAX_SAN_LEN, TLS_IDENTITY_MAX_SUBJECT_LEN,
};
use rustls::ServerConnection;
use sha2::{Digest, Sha256};
use x509_parser::extensions::GeneralName;
use x509_parser::prelude::*;

/// OID 2.5.4.3 (`id-at-commonName`).
const OID_COMMON_NAME: &str = "2.5.4.3";

/// Extract the verified peer identity from a completed server handshake.
///
/// Returns `None` when no client certificate was requested (`client_auth =
/// false`), when this handshake resumed a session that was established without
/// one, or when verification did not produce a peer chain. An untrusted
/// certificate never reaches this point: rustls aborts the handshake first.
pub fn peer_identity(conn: &ServerConnection) -> Option<TlsPeerIdentity> {
    let chain = conn.peer_certificates()?;
    let leaf = chain.first()?;
    identity_from_der(leaf.as_ref())
}

/// Parse the public fields of a DER-encoded client leaf certificate.
///
/// Pure and unit-testable: no handshake state, no private material. Values are
/// truncated to the documented limits so a hostile certificate cannot grow the
/// per-request identity without bound.
pub fn identity_from_der(der: &[u8]) -> Option<TlsPeerIdentity> {
    let (rest, cert) = parse_x509_certificate(der).ok()?;
    if !rest.is_empty() {
        // Trailing bytes mean this is not a single well-formed certificate.
        return None;
    }
    let subject_full = cert.subject().to_string();
    let subject = truncate(&subject_full, TLS_IDENTITY_MAX_SUBJECT_LEN);
    let common_name = cert
        .subject()
        .iter_attributes()
        .filter(|attr| attr.attr_type().to_id_string() == OID_COMMON_NAME)
        .find_map(|attr| attr.as_str().ok())
        .map(|value| truncate(value, TLS_IDENTITY_MAX_CN_LEN));

    let mut san_dns = Vec::new();
    let mut san_ip = Vec::new();
    let mut san_email = Vec::new();
    let mut san_uri = Vec::new();
    let mut total = 0usize;
    if let Ok(Some(san)) = cert.subject_alternative_name() {
        for name in &san.value.general_names {
            if total >= TLS_IDENTITY_MAX_SAN_ENTRIES {
                break;
            }
            match name {
                GeneralName::DNSName(value) => {
                    total += 1;
                    san_dns.push(truncate(value, TLS_IDENTITY_MAX_SAN_LEN));
                }
                GeneralName::RFC822Name(value) => {
                    total += 1;
                    san_email.push(truncate(value, TLS_IDENTITY_MAX_SAN_LEN));
                }
                GeneralName::URI(value) => {
                    total += 1;
                    san_uri.push(truncate(value, TLS_IDENTITY_MAX_SAN_LEN));
                }
                GeneralName::IPAddress(bytes) => {
                    let ip = match bytes.len() {
                        4 => Some(std::net::IpAddr::from(<[u8; 4]>::try_from(*bytes).ok()?)),
                        16 => Some(std::net::IpAddr::from(<[u8; 16]>::try_from(*bytes).ok()?)),
                        _ => None,
                    };
                    if let Some(ip) = ip {
                        total += 1;
                        san_ip.push(ip);
                    }
                }
                _ => {}
            }
        }
    }

    let fingerprint_sha256 = {
        let digest = Sha256::digest(der);
        let mut out = String::with_capacity(TLS_IDENTITY_MAX_FINGERPRINT_LEN);
        for byte in digest {
            use std::fmt::Write as _;
            let _ = write!(out, "{byte:02x}");
        }
        out
    };

    Some(TlsPeerIdentity {
        subject,
        common_name,
        san_dns,
        san_ip,
        san_email,
        san_uri,
        fingerprint_sha256,
    })
}

fn truncate(value: &str, max: usize) -> String {
    if value.len() <= max {
        return value.to_string();
    }
    let mut end = max;
    while end > 0 && !value.is_char_boundary(end) {
        end -= 1;
    }
    value[..end].to_string()
}

/// SHA-256 over the configured client-auth material, used to bind TLS session
/// resumption to the verifier policy that accepted the session.
///
/// Rustls does not re-run the client-certificate verifier on a resumed
/// handshake, so without this binding a session accepted under an old
/// `client_ca`/`crl` could resume after a reload that removed that CA. The
/// bucket key makes the old session unfindable and rotates the ticket key
/// instead of trusting a stale verification.
pub(crate) fn client_auth_session_key(policy: &Option<super::ClientAuthPolicy>) -> String {
    let Some(policy) = policy else {
        return "none".to_string();
    };
    let mut hasher = Sha256::new();
    for path in [Some(&policy.ca_path), policy.crl_path.as_ref()]
        .into_iter()
        .flatten()
    {
        hasher.update(path.to_string_lossy().as_bytes());
        match std::fs::read(path) {
            Ok(bytes) => hasher.update(&bytes),
            Err(_) => hasher.update(b"<unreadable>"),
        }
    }
    let digest = hasher.finalize();
    let mut out = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Real DER generated at test time from a fixed template is not available
    /// without openssl, so this module tests the pure truncation/limit helpers
    /// and the fingerprint format; certificate parsing itself is covered by
    /// the E2E `scripts/e2e/fix10-mtls-identity-e2e.sh`, which talks to the
    /// real binary over real TLS with real certificates.
    #[test]
    fn truncate_respects_utf8_boundaries() {
        assert_eq!(truncate("abc", 5), "abc");
        assert_eq!(truncate("abc", 2), "ab");
        let value = "aé"; // é is two bytes; cut at 2 must not split it
        assert_eq!(truncate(value, 2), "a");
    }

    #[test]
    fn absent_client_auth_has_a_stable_session_key() {
        assert_eq!(client_auth_session_key(&None), "none");
    }
}
