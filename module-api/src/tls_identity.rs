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
//! FIX-10: verified mTLS client identity contract.
//!
//! Only public certificate fields are kept — never key material. Absence has
//! one explicit meaning: `None` at every carrying type means "this connection
//! has no verified client certificate", which covers all three cases:
//!
//! - the listener has `client_auth = false` (no certificate was requested),
//! - the client presented no certificate,
//! - the client presented a certificate that failed verification — rustls
//!   aborts that handshake, so no request is ever dispatched for it.
//!
//! The identity is attached to the connection at the TLS handshake boundary
//! and is never derived from an HTTP header. A header cannot add, replace or
//! override it.
//!
//! Mapping and limits are documented in `docs/security/tls-hardening.md`
//! ("Client certificate identity — FIX-10") and in the identity ADR referenced
//! there.

/// Hard limit for the RFC 4514 subject rendering carried per connection.
pub const TLS_IDENTITY_MAX_SUBJECT_LEN: usize = 1024;
/// Hard limit for the subject common name.
pub const TLS_IDENTITY_MAX_CN_LEN: usize = 255;
/// Hard limit for the number of subject alternative names of any kind.
pub const TLS_IDENTITY_MAX_SAN_ENTRIES: usize = 32;
/// Hard limit for one subject alternative name value.
pub const TLS_IDENTITY_MAX_SAN_LEN: usize = 255;
/// Hard limit for the hex SHA-256 fingerprint (64 hex characters).
pub const TLS_IDENTITY_MAX_FINGERPRINT_LEN: usize = 64;

/// FIX-10: identity of the client certificate that completed the rustls
/// handshake and was validated against the configured `client_ca` (and `crl`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TlsPeerIdentity {
    /// RFC 4514-style subject distinguished name (e.g. `CN=client.test,O=Acme`).
    pub subject: String,
    /// Subject `commonName` (2.5.4.3), when present.
    pub common_name: Option<String>,
    /// DNS subject alternative names, in certificate order.
    pub san_dns: Vec<String>,
    /// IP subject alternative names, in certificate order.
    pub san_ip: Vec<std::net::IpAddr>,
    /// `rfc822Name` (email) subject alternative names.
    pub san_email: Vec<String>,
    /// `uniformResourceIdentifier` subject alternative names.
    pub san_uri: Vec<String>,
    /// Lowercase hex SHA-256 of the DER-encoded peer leaf certificate.
    pub fingerprint_sha256: String,
}

impl TlsPeerIdentity {
    /// True when the subject common name equals `pattern`
    /// (ASCII case-insensitive, surrounding whitespace ignored).
    ///
    /// No wildcard expansion: a common name is an exact administrator-defined
    /// token in access rules and WAF targets, so `*` stays a literal byte.
    pub fn common_name_matches(&self, pattern: &str) -> bool {
        self.common_name
            .as_deref()
            .is_some_and(|cn| cn.trim().eq_ignore_ascii_case(pattern.trim()))
    }

    /// True when any DNS SAN equals `pattern`, or when `pattern` starts with
    /// `*.` and the SAN ends with the suffix `pattern[1..]` (one or more
    /// leading labels). Case-insensitive, trailing dot ignored, no other
    /// wildcard form.
    pub fn san_dns_matches(&self, pattern: &str) -> bool {
        let pattern = pattern.trim().trim_end_matches('.').to_ascii_lowercase();
        if pattern.is_empty() {
            return false;
        }
        if let Some(suffix) = pattern.strip_prefix("*.") {
            if suffix.is_empty() {
                return false;
            }
            return self.san_dns.iter().any(|san| {
                let san = san.trim().trim_end_matches('.').to_ascii_lowercase();
                san.len() > suffix.len() + 1
                    && san.ends_with(suffix)
                    && san.as_bytes()[san.len() - suffix.len() - 1] == b'.'
            });
        }
        self.san_dns.iter().any(|san| {
            san.trim()
                .trim_end_matches('.')
                .eq_ignore_ascii_case(&pattern)
        })
    }

    /// True when any SAN (DNS, email, URI or IP) matches `pattern` exactly,
    /// case-insensitively. IP SANs are compared in their canonical textual
    /// form.
    pub fn san_matches(&self, pattern: &str) -> bool {
        let pattern = pattern.trim();
        if pattern.is_empty() {
            return false;
        }
        self.san_dns
            .iter()
            .chain(self.san_email.iter())
            .chain(self.san_uri.iter())
            .any(|san| san.trim().eq_ignore_ascii_case(pattern))
            || self.san_ip.iter().any(|ip| ip.to_string() == pattern)
    }

    /// True when the SHA-256 fingerprint equals `pattern`. `:` separators are
    /// ignored and hex digits are case-insensitive, so the value can be pasted
    /// from `openssl x509 -fingerprint -sha256` without rewriting.
    pub fn fingerprint_matches(&self, pattern: &str) -> bool {
        let expected: String = pattern
            .chars()
            .filter(|c| *c != ':' && !c.is_ascii_whitespace())
            .collect::<String>()
            .to_ascii_lowercase();
        expected.len() == TLS_IDENTITY_MAX_FINGERPRINT_LEN && self.fingerprint_sha256 == expected
    }
}

/// FIX-10: request extension carrying the verified identity from the TLS
/// boundary to the HTTP dispatcher. It lives in `http::Extensions`, which is
/// server-constructed: clients cannot inject it through a header.
#[derive(Debug, Clone)]
pub struct VerifiedTlsIdentity(pub std::sync::Arc<TlsPeerIdentity>);

impl VerifiedTlsIdentity {
    pub fn new(identity: std::sync::Arc<TlsPeerIdentity>) -> Self {
        Self(identity)
    }

    pub fn identity(&self) -> &TlsPeerIdentity {
        &self.0
    }

    pub fn shared(&self) -> std::sync::Arc<TlsPeerIdentity> {
        std::sync::Arc::clone(&self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn identity() -> TlsPeerIdentity {
        TlsPeerIdentity {
            subject: "CN=client.test,O=Acme".into(),
            common_name: Some("client.test".into()),
            san_dns: vec![
                "client.test".into(),
                "app.apps.example".into(),
                "deep.app.apps.example".into(),
            ],
            san_ip: vec!["192.0.2.7".parse().unwrap()],
            san_email: vec!["ops@example.test".into()],
            san_uri: vec!["spiffe://acme/client".into()],
            fingerprint_sha256: "ab".repeat(32),
        }
    }

    #[test]
    fn common_name_is_exact_and_case_insensitive() {
        let id = identity();
        assert!(id.common_name_matches("client.test"));
        assert!(id.common_name_matches("CLIENT.TEST"));
        assert!(!id.common_name_matches("client"));
        assert!(!id.common_name_matches("*"));
        assert!(!TlsPeerIdentity::default().common_name_matches("client.test"));
    }

    #[test]
    fn dns_san_exact_and_single_wildcard() {
        let id = identity();
        assert!(id.san_dns_matches("client.test"));
        assert!(id.san_dns_matches("*.apps.example"));
        assert!(id.san_dns_matches("APP.APPS.EXAMPLE"));
        assert!(!id.san_dns_matches("apps.example"));
        assert!(!id.san_dns_matches("evil-apps.example"));
        assert!(!id.san_dns_matches("*"));
    }

    #[test]
    fn san_matches_any_kind() {
        let id = identity();
        assert!(id.san_matches("ops@example.test"));
        assert!(id.san_matches("spiffe://acme/client"));
        assert!(id.san_matches("192.0.2.7"));
        assert!(!id.san_matches("192.0.2.8"));
        assert!(!id.san_matches(""));
    }

    #[test]
    fn fingerprint_accepts_openssl_spacing() {
        let id = identity();
        let colon = "AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB";
        assert!(id.fingerprint_matches(&id.fingerprint_sha256));
        assert!(id.fingerprint_matches(colon));
        assert!(!id.fingerprint_matches("00"));
        assert!(!id.fingerprint_matches(&"ac".repeat(32)));
    }
}
