// Copyright 2026 Antonio Cantallops Alba
// SPDX-License-Identifier: Apache-2.0
//
// #132: s2n-quic transport with a rustls TLS provider.
//
// s2n-tls (the default provider) only exposes named security policies; it has
// no public API for an ordered group list. When the configuration sets
// `tls.groups`, the QUIC endpoint therefore uses s2n-quic's rustls provider so
// the exact list can be imposed. The transport is still s2n-quic; the effective
// TLS provider is rustls and is reported as such in logs/metrics.
//
// The `ServerConfig` is swapped through an `ArcSwap`: a QUIC policy reload
// publishes a new config for *new* connections while established connections
// keep the `ServerConfig` they handshook with. Resumption tickets are disabled
// on this path so a ticket can never cross policies; every handshake is full.

use arc_swap::ArcSwap;
use exyonq_http3_provider_api::{Http3ProviderConfig, Http3TlsPolicy};
use rustls::crypto::aws_lc_rs;
use rustls::crypto::SupportedKxGroup;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls::{NamedGroup, ProtocolVersion, ServerConfig};
use s2n_quic_core::crypto::tls::{ConnectionInfo, Endpoint};
use std::cell::Cell;
use std::collections::HashMap;
use std::sync::{Arc, LazyLock, Mutex};

thread_local! {
    /// Group selected for the TLS 1.3 handshake currently being processed.
    /// Set by the certificate resolver immediately before key-exchange
    /// selection in the same synchronous rustls call.
    static SELECTED_GROUP: Cell<Option<NamedGroup>> = const { Cell::new(None) };
}

/// Wrapper that makes rustls 0.23.49 select the group chosen by our resolver.
/// Since 0.23.49 rustls ranks groups independently of the client's offer order
/// and of the configured list; this restores the previous selection semantics
/// (first client-offered allowed group, with hybrid priority under `prefer`).
struct PreferAware {
    base: &'static dyn SupportedKxGroup,
    hybrid: bool,
}

impl std::fmt::Debug for PreferAware {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PreferAware")
            .field("group", &self.base.name())
            .field("hybrid", &self.hybrid)
            .finish()
    }
}

impl SupportedKxGroup for PreferAware {
    fn start(&self) -> Result<Box<dyn rustls::crypto::ActiveKeyExchange>, rustls::Error> {
        self.base.start()
    }

    fn start_and_complete(
        &self,
        peer_pub_key: &[u8],
    ) -> Result<rustls::crypto::CompletedKeyExchange, rustls::Error> {
        self.base.start_and_complete(peer_pub_key)
    }

    fn name(&self) -> NamedGroup {
        self.base.name()
    }

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        if !self.base.usable_for_version(version) {
            return false;
        }
        if self.hybrid && version != ProtocolVersion::TLSv1_3 {
            return false;
        }
        if version == ProtocolVersion::TLSv1_3 {
            return SELECTED_GROUP.with(Cell::get) == Some(self.base.name());
        }
        true
    }

    fn fips(&self) -> bool {
        self.base.fips()
    }
}

fn wrapper(base: &'static dyn SupportedKxGroup, hybrid: bool) -> &'static dyn SupportedKxGroup {
    // One wrapper per (group, kind) is created once; bounded and process-wide.
    // `NamedGroup` is not `Hash`, so key by its printable identity.
    static WRAPPERS: LazyLock<Mutex<HashMap<String, &'static PreferAware>>> =
        LazyLock::new(|| Mutex::new(HashMap::new()));
    let mut map = WRAPPERS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let key = format!("{:?}", base.name());
    if let Some(existing) = map.get(&key) {
        return *existing;
    }
    let leak: &'static PreferAware = Box::leak(Box::new(PreferAware { base, hybrid }));
    map.insert(key, leak);
    leak
}

/// Canonical group name → rustls group (aws-lc-rs provider).
#[cfg(feature = "tls-openssl")]
fn base_group(name: &str, openssl_provider: bool) -> Option<(&'static dyn SupportedKxGroup, bool)> {
    use rustls_openssl::kx_group as ossl;
    if openssl_provider {
        Some(match name {
            "X25519MLKEM768" => (ossl::X25519MLKEM768, true),
            "X25519" => (ossl::X25519, false),
            "secp256r1" => (ossl::SECP256R1, false),
            "secp384r1" => (ossl::SECP384R1, false),
            "secp521r1" => (ossl::SECP521R1, false),
            _ => return None,
        })
    } else {
        Some(match name {
            "X25519MLKEM768" => (aws_lc_rs::kx_group::X25519MLKEM768, true),
            "SecP256r1MLKEM768" => (aws_lc_rs::kx_group::SECP256R1MLKEM768, true),
            "SecP384r1MLKEM1024" => (aws_lc_rs::kx_group::SECP384R1MLKEM1024, true),
            "secp521r1" => (ossl::SECP521R1, false),
            "X25519" => (aws_lc_rs::kx_group::X25519, false),
            "secp256r1" => (aws_lc_rs::kx_group::SECP256R1, false),
            "secp384r1" => (aws_lc_rs::kx_group::SECP384R1, false),
            _ => return None,
        })
    }
}

#[cfg(not(feature = "tls-openssl"))]
fn base_group(
    name: &str,
    _openssl_provider: bool,
) -> Option<(&'static dyn SupportedKxGroup, bool)> {
    Some(match name {
        "X25519MLKEM768" => (aws_lc_rs::kx_group::X25519MLKEM768, true),
        "SecP256r1MLKEM768" => (aws_lc_rs::kx_group::SECP256R1MLKEM768, true),
        "SecP384r1MLKEM1024" => (aws_lc_rs::kx_group::SECP384R1MLKEM1024, true),
        "X25519" => (aws_lc_rs::kx_group::X25519, false),
        "secp256r1" => (aws_lc_rs::kx_group::SECP256R1, false),
        "secp384r1" => (aws_lc_rs::kx_group::SECP384R1, false),
        _ => return None,
    })
}

fn canonical(name: &str) -> Option<&'static str> {
    Some(match name.trim().to_ascii_lowercase().as_str() {
        "x25519mlkem768" => "X25519MLKEM768",
        "secp256r1mlkem768" => "SecP256r1MLKEM768",
        "x25519" => "X25519",
        "secp256r1" | "prime256v1" | "p-256" | "p256" => "secp256r1",
        "secp384r1" | "p-384" | "p384" => "secp384r1",
        "secp521r1" | "p-521" | "p521" => "secp521r1",
        "secp384r1mlkem1024" => "SecP384r1MLKEM1024",
        _ => return None,
    })
}

/// Effective ordered group list for the QUIC rustls path.
pub fn effective_groups(policy: Http3TlsPolicy, groups: &[String]) -> Result<Vec<String>, String> {
    if !groups.is_empty() {
        let mut out = Vec::with_capacity(groups.len());
        for group in groups {
            let name = canonical(group).ok_or_else(|| {
                format!("tls.groups: group {group:?} is not supported by the QUIC rustls provider")
            })?;
            out.push(name.to_string());
        }
        return Ok(out);
    }
    Ok(match policy {
        Http3TlsPolicy::Default | Http3TlsPolicy::Off => {
            vec!["X25519".into(), "secp256r1".into(), "secp384r1".into()]
        }
        Http3TlsPolicy::Prefer => vec![
            "X25519MLKEM768".into(),
            "X25519".into(),
            "secp256r1".into(),
            "secp384r1".into(),
        ],
        Http3TlsPolicy::Require => vec!["X25519MLKEM768".into()],
    })
}

fn load_signer(
    cert_path: &std::path::Path,
    key_path: &std::path::Path,
) -> Result<Arc<CertifiedKey>, String> {
    let path = cert_path;
    let certs = CertificateDer::pem_file_iter(path)
        .map_err(|err| format!("http3 rustls cert {}: {err}", path.display()))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|err| format!("http3 rustls cert {}: {err}", path.display()))?;
    if certs.is_empty() {
        return Err(format!(
            "http3 rustls cert {}: no CERTIFICATE",
            path.display()
        ));
    }
    let key = PrivatePkcs8KeyDer::from_pem_file(key_path)
        .map_err(|err| format!("http3 rustls key {}: {err}", key_path.display()))?;
    let key = PrivateKeyDer::from(key);
    let signer = aws_lc_rs::sign::any_supported_type(&key)
        .map_err(|err| format!("http3 rustls key {}: {err}", path.display()))?;
    Ok(Arc::new(CertifiedKey::new(certs, signer)))
}

struct SniResolver {
    default: Arc<CertifiedKey>,
    by_name: HashMap<String, Arc<CertifiedKey>>,
    prefer_policy: bool,
    /// Configured groups in policy order.
    allowed_groups: Vec<NamedGroup>,
}

impl std::fmt::Debug for SniResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SniResolver")
            .field("names", &self.by_name.len())
            .finish()
    }
}

impl ResolvesServerCert for SniResolver {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        // #132: preserve the pre-0.23.49 rustls selection order. Under
        // `prefer`, any offered hybrid still wins over classics; otherwise the
        // first client-offered configured group is selected.
        let offered = client_hello.named_groups().unwrap_or(&[]);
        let selected = if self.prefer_policy && offered.iter().any(|g| is_hybrid_name(*g)) {
            offered
                .iter()
                .copied()
                .find(|g| is_hybrid_name(*g) && self.allowed_groups.contains(g))
        } else {
            offered
                .iter()
                .copied()
                .find(|g| self.allowed_groups.contains(g))
        };
        SELECTED_GROUP.with(|cell| cell.set(selected));
        client_hello
            .server_name()
            .and_then(|name| self.by_name.get(name).cloned())
            .or_else(|| Some(Arc::clone(&self.default)))
    }
}

fn is_hybrid_name(group: NamedGroup) -> bool {
    match group {
        NamedGroup::X25519MLKEM768
        | NamedGroup::secp256r1MLKEM768
        | NamedGroup::secp384r1MLKEM1024 => true,
        // Keep recognizing wire values if a future provider reports Unknown.
        NamedGroup::Unknown(0x11eb | 0x11ed) => true,
        _ => false,
    }
}

fn build_config(config: &Http3ProviderConfig) -> Result<Arc<ServerConfig>, String> {
    let names = effective_groups(config.tls_policy, &config.tls_groups)?;
    if names.is_empty() {
        return Err("http3 rustls: empty group list".into());
    }
    let hybrid = names.iter().any(|name| {
        matches!(
            name.as_str(),
            "X25519MLKEM768" | "SecP256r1MLKEM768" | "SecP384r1MLKEM1024"
        )
    });
    let needs_p521 = names.iter().any(|name| name == "secp521r1");
    let openssl_provider = needs_p521 && !hybrid;
    #[cfg(not(feature = "tls-openssl"))]
    if needs_p521 {
        return Err(
            "this build has no OpenSSL-backed TLS provider; secp521r1 needs the tls-openssl feature"
                .to_string(),
        );
    }
    #[cfg(feature = "tls-openssl")]
    let mut provider = if openssl_provider {
        rustls_openssl::default_provider()
    } else {
        aws_lc_rs::default_provider()
    };
    #[cfg(not(feature = "tls-openssl"))]
    let mut provider = aws_lc_rs::default_provider();
    let mut kx = Vec::with_capacity(names.len());
    for name in &names {
        let (base, hybrid_group) = base_group(name, openssl_provider).ok_or_else(|| {
            format!("http3 rustls: group {name} is not implemented by the rustls/aws-lc-rs backend")
        })?;
        kx.push(wrapper(base, hybrid_group));
    }
    let allowed_groups: Vec<NamedGroup> = kx.iter().map(|group| group.name()).collect();
    provider.kx_groups = kx;
    let builder = ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|err| format!("http3 rustls protocols: {err}"))?
        .with_no_client_auth();
    let _ = openssl_provider;

    let mut default = None;
    let mut by_name = HashMap::new();
    for cert in &config.certificates {
        let key = load_signer(&cert.cert_path, &cert.key_path)?;
        if default.is_none() {
            default = Some(Arc::clone(&key));
        }
        // The s2n provider maps SNI from certificate SANs. Reuse the same rule
        // by reading the leaf's subjectAltName names.
        for name in certificate_dns_names(&cert.cert_path)? {
            by_name.insert(name, Arc::clone(&key));
        }
    }
    let default = default.ok_or_else(|| "http3 rustls: no certificate configured".to_string())?;
    let resolver = Arc::new(SniResolver {
        default,
        by_name,
        prefer_policy: config.tls_policy == Http3TlsPolicy::Prefer,
        allowed_groups,
    });
    let mut config = builder.with_cert_resolver(resolver);
    config.alpn_protocols = vec![b"h3".to_vec()];
    // No tickets on this path: every handshake does a fresh key exchange under
    // the current policy, so a ticket can never cross a reloaded policy.
    config.send_tls13_tickets = 0;
    config.max_early_data_size = 0;
    Ok(Arc::new(config))
}

/// Minimal DER walk for the leaf certificate's subjectAltName dNSName values.
/// Public certificate metadata only; no key material and no crypto.
fn certificate_dns_names(path: &std::path::Path) -> Result<Vec<String>, String> {
    let der = CertificateDer::pem_file_iter(path)
        .map_err(|err| format!("http3 rustls cert {}: {err}", path.display()))?
        .next()
        .transpose()
        .map_err(|err| format!("http3 rustls cert {}: {err}", path.display()))?
        .ok_or_else(|| format!("http3 rustls cert {}: no CERTIFICATE", path.display()))?;
    Ok(san_dns_names(der.as_ref()))
}

/// Find `subjectAltName` (OID 2.5.29.17) dNSName entries in a DER certificate.
fn san_dns_names(der: &[u8]) -> Vec<String> {
    let mut names = Vec::new();
    let mut pos = 0usize;
    while pos + 2 <= der.len() {
        let tag = der[pos];
        let Some(len) = der_len(der, pos + 1) else {
            break;
        };
        let Some((len, header)) = len else {
            break;
        };
        let start = pos + 1 + header;
        let end = start.saturating_add(len);
        if end > der.len() {
            break;
        }
        if tag == 0x30 {
            // SEQUENCE: descend looking for the OID and its OCTET STRING.
            if let Some(off) = find_san_oid(&der[start..end]) {
                if let Some(octets) = next_octet_string(&der[start + off..end]) {
                    collect_dns_names(octets, &mut names);
                }
            }
        }
        pos = end;
    }
    names
}

fn der_len(buf: &[u8], at: usize) -> Option<Option<(usize, usize)>> {
    let first = *buf.get(at)?;
    if first < 0x80 {
        return Some(Some((first as usize, 1)));
    }
    let count = (first & 0x7f) as usize;
    if count == 0 || count > 4 || at + 1 + count > buf.len() {
        return None;
    }
    let mut len = 0usize;
    for byte in &buf[at + 1..at + 1 + count] {
        len = (len << 8) | *byte as usize;
    }
    Some(Some((len, 1 + count)))
}

fn find_san_oid(seq: &[u8]) -> Option<usize> {
    const SAN_OID: &[u8] = &[0x55, 0x1d, 0x11];
    seq.windows(SAN_OID.len())
        .position(|w| w == SAN_OID)
        .map(|pos| pos.saturating_sub(2))
}

fn next_octet_string(buf: &[u8]) -> Option<&[u8]> {
    let mut at = 0usize;
    while at + 2 <= buf.len() {
        let tag = buf[at];
        let (len, header) = der_len(buf, at + 1)??;
        let start = at + 1 + header;
        let end = start.checked_add(len)?;
        if end > buf.len() {
            return None;
        }
        if tag == 0x04 {
            return Some(&buf[start..end]);
        }
        at = end;
    }
    None
}

fn collect_dns_names(ext: &[u8], out: &mut Vec<String>) {
    // GeneralNames ::= SEQUENCE OF GeneralName; dNSName is [2] IA5String.
    let ext = if ext.first() == Some(&0x30) {
        let Some(Some((len, header))) = der_len(ext, 1) else {
            return;
        };
        let start = 1 + header;
        let end = start.saturating_add(len).min(ext.len());
        &ext[start..end]
    } else {
        ext
    };
    let mut at = 0usize;
    while at + 2 <= ext.len() {
        let tag = ext[at];
        let Some((len, header)) = (match der_len(ext, at + 1) {
            Some(v) => v,
            None => break,
        }) else {
            break;
        };
        let start = at + 1 + header;
        let end = start.saturating_add(len);
        if end > ext.len() {
            break;
        }
        if tag == 0x82 {
            if let Ok(name) = std::str::from_utf8(&ext[start..end]) {
                out.push(name.to_ascii_lowercase());
            }
        }
        at = end;
    }
}

/// s2n-quic TLS endpoint with a hot-swappable rustls `ServerConfig`.
#[derive(Clone)]
pub struct RustlsTls {
    config: Arc<ArcSwap<ServerConfig>>,
}

impl RustlsTls {
    pub fn new(config: &Http3ProviderConfig) -> Result<Self, String> {
        Ok(Self {
            config: Arc::new(ArcSwap::from(build_config(config)?)),
        })
    }
}

impl std::fmt::Debug for RustlsTls {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RustlsTls").finish()
    }
}

impl Endpoint for RustlsTls {
    type Session = <s2n_quic_rustls::Server as Endpoint>::Session;

    fn new_server_session<Params: s2n_codec::EncoderValue>(
        &mut self,
        transport_parameters: &Params,
        connection_info: ConnectionInfo,
    ) -> Self::Session {
        let mut server = s2n_quic_rustls::Server::from(self.config.load_full());
        Endpoint::new_server_session(&mut server, transport_parameters, connection_info)
    }

    fn new_client_session<Params: s2n_codec::EncoderValue>(
        &mut self,
        _transport_parameters: &Params,
        _server_name: s2n_quic_core::application::ServerName,
    ) -> Self::Session {
        panic!("cannot create a client session from a server config");
    }

    fn max_tag_length(&self) -> usize {
        16
    }
}

impl s2n_quic::provider::tls::Provider for RustlsTls {
    type Server = Self;
    type Client = s2n_quic_rustls::Client;
    type Error = std::convert::Infallible;

    fn start_server(self) -> Result<Self::Server, Self::Error> {
        Ok(self)
    }

    fn start_client(self) -> Result<Self::Client, Self::Error> {
        panic!("cannot create a client from a server");
    }
}

static ENDPOINTS: LazyLock<Mutex<HashMap<String, RustlsTls>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

pub fn endpoint_for(config: &Http3ProviderConfig) -> Result<RustlsTls, String> {
    let endpoint = RustlsTls::new(config)?;
    ENDPOINTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .insert(config.listen.to_string(), endpoint.clone());
    Ok(endpoint)
}

pub fn reload(config: &Http3ProviderConfig) -> Result<(), String> {
    // Build the new config first: an invalid policy leaves the previous one in
    // place and the caller keeps the old generation.
    let next = build_config(config)?;
    let map = ENDPOINTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let endpoint = map
        .get(&config.listen.to_string())
        .ok_or_else(|| format!("http3 rustls: no endpoint for {}", config.listen))?;
    endpoint.config.store(next);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn effective_groups_follow_policy_and_explicit_list() {
        assert_eq!(
            effective_groups(Http3TlsPolicy::Prefer, &[]).unwrap(),
            vec!["X25519MLKEM768", "X25519", "secp256r1", "secp384r1"]
        );
        assert_eq!(
            effective_groups(Http3TlsPolicy::Require, &[]).unwrap(),
            vec!["X25519MLKEM768"]
        );
        assert_eq!(
            effective_groups(
                Http3TlsPolicy::Prefer,
                &["X25519MLKEM768".into(), "X25519".into()]
            )
            .unwrap(),
            vec!["X25519MLKEM768", "X25519"]
        );
        assert!(effective_groups(Http3TlsPolicy::Prefer, &["x448".into()]).is_err());
    }
}
