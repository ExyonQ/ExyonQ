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
#![allow(deprecated)] // rustls 0.23.49 deprecates the pre-existing process-default builders.
//! FIX-10 integration tests: real rustls handshakes over in-memory sockets.
//!
//! Certificates are generated at test time with `rcgen`; nothing private is
//! committed. These are integration tests: a real client and a real server
//! connection complete (or fail) a real TLS handshake, and the identity is read
//! from the same `ServerConnection::peer_certificates()` call the runtime uses.

use exyonq_mod_tls::{identity_from_der, install_rustls_provider, peer_identity};
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose, SanType,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection};
use std::sync::Arc;

struct Ca {
    params: CertificateParams,
    cert: rcgen::Certificate,
    key: KeyPair,
}

fn make_ca(cn: &str) -> Ca {
    let key = KeyPair::generate().expect("CA key");
    let mut params = CertificateParams::new(Vec::new()).expect("CA params");
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params
        .distinguished_name
        .push(DnType::CommonName, cn.to_string());
    params.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::CrlSign,
        KeyUsagePurpose::DigitalSignature,
    ];
    let cert = params.self_signed(&key).expect("CA cert");
    Ca { params, cert, key }
}

struct ClientCert {
    der: CertificateDer<'static>,
    key: PrivateKeyDer<'static>,
}

fn make_client(ca: &Ca, cn: &str, sans: &[SanType]) -> ClientCert {
    let key = KeyPair::generate().expect("client key");
    let mut params = CertificateParams::new(Vec::new()).expect("client params");
    params
        .distinguished_name
        .push(DnType::CommonName, cn.to_string());
    params.subject_alt_names = sans.to_vec();
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    let issuer = Issuer::new(ca.params.clone(), &ca.key);
    let cert = params.signed_by(&key, &issuer).expect("client certificate");
    ClientCert {
        der: CertificateDer::from(cert.der().to_vec()),
        key: PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
    }
}

fn make_server(ca: &Ca) -> ClientCert {
    let key = KeyPair::generate().expect("server key");
    let mut params = CertificateParams::new(vec!["localhost".to_string()]).expect("server params");
    params
        .distinguished_name
        .push(DnType::CommonName, "localhost".to_string());
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    let issuer = Issuer::new(ca.params.clone(), &ca.key);
    let cert = params.signed_by(&key, &issuer).expect("server certificate");
    ClientCert {
        der: CertificateDer::from(cert.der().to_vec()),
        key: PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
    }
}

fn roots_for(cas: &[&Ca]) -> RootCertStore {
    let mut roots = RootCertStore::empty();
    for ca in cas {
        roots
            .add(CertificateDer::from(ca.cert.der().to_vec()))
            .expect("trust anchor");
    }
    roots
}

fn server_config(cas: &[&Ca]) -> Arc<ServerConfig> {
    install_rustls_provider();
    let server = make_server(cas[0]);
    let verifier = rustls::server::WebPkiClientVerifier::builder(Arc::new(roots_for(cas)))
        .build()
        .expect("client verifier");
    let cfg = ServerConfig::builder()
        .with_client_cert_verifier(verifier)
        .with_single_cert(vec![server.der], server.key)
        .expect("server config");
    Arc::new(cfg)
}

fn client_config(cas: &[&Ca], client: Option<&ClientCert>) -> Arc<ClientConfig> {
    install_rustls_provider();
    let builder = ClientConfig::builder().with_root_certificates(roots_for(cas));
    let cfg = match client {
        Some(client) => builder
            .with_client_auth_cert(vec![client.der.clone()], client.key.clone_key())
            .expect("client config"),
        None => builder.with_no_client_auth(),
    };
    Arc::new(cfg)
}

/// Pump the TLS handshake between a real server and a real client connection.
fn handshake(
    server: &mut ServerConnection,
    client: &mut ClientConnection,
) -> Result<(), rustls::Error> {
    for _ in 0..64 {
        let mut to_server = Vec::new();
        while client.wants_write() {
            client.write_tls(&mut to_server).expect("client write");
        }
        if !to_server.is_empty() {
            server
                .read_tls(&mut to_server.as_slice())
                .expect("server read tls");
            server.process_new_packets()?;
        }
        let mut to_client = Vec::new();
        while server.wants_write() {
            server.write_tls(&mut to_client).expect("server write");
        }
        if !to_client.is_empty() {
            client
                .read_tls(&mut to_client.as_slice())
                .expect("client read tls");
            client.process_new_packets()?;
        }
        if !server.is_handshaking() && !client.is_handshaking() {
            return Ok(());
        }
    }
    panic!("handshake did not complete");
}

fn dns(name: &str) -> SanType {
    SanType::DnsName(name.try_into().expect("dns san"))
}

fn email(value: &str) -> SanType {
    SanType::Rfc822Name(value.try_into().expect("email san"))
}

fn uri(value: &str) -> SanType {
    SanType::URI(value.try_into().expect("uri san"))
}

#[test]
fn verified_client_identity_is_extracted_after_a_real_handshake() {
    let ca = make_ca("FIX-10 Test CA");
    let field_cas: &[&Ca] = &[&ca];
    let client = make_client(
        &ca,
        "allowed-client",
        &[
            dns("allowed.svc.example"),
            email("ops@example.test"),
            uri("spiffe://acme/allowed"),
            SanType::IpAddress("192.0.2.7".parse().unwrap()),
        ],
    );
    let mut server = ServerConnection::new(server_config(field_cas)).expect("server");
    let mut client_conn = ClientConnection::new(
        client_config(field_cas, Some(&client)),
        "localhost".try_into().unwrap(),
    )
    .expect("client");
    handshake(&mut server, &mut client_conn).expect("trusted handshake completes");

    let identity = peer_identity(&server).expect("verified identity");
    assert_eq!(identity.common_name.as_deref(), Some("allowed-client"));
    assert!(identity.subject.contains("CN=allowed-client"));
    assert_eq!(
        identity.san_dns,
        vec!["allowed.svc.example".to_string()],
        "DNS SAN extracted"
    );
    assert_eq!(identity.san_email, vec!["ops@example.test".to_string()]);
    assert_eq!(identity.san_uri, vec!["spiffe://acme/allowed".to_string()]);
    assert_eq!(
        identity.san_ip,
        vec!["192.0.2.7".parse::<std::net::IpAddr>().unwrap()]
    );
    // The pure DER entry point is deterministic and agrees with the
    // handshake-derived identity; the E2E additionally compares this value to
    // `openssl x509 -fingerprint -sha256`.
    assert_eq!(
        identity_from_der(client.der.as_ref()).as_ref(),
        Some(&identity)
    );
    assert_eq!(identity.fingerprint_sha256.len(), 64);
    assert!(identity
        .fingerprint_sha256
        .bytes()
        .all(|b| b.is_ascii_hexdigit()));
}

#[test]
fn no_client_certificate_fails_the_handshake_and_yields_no_identity() {
    let ca = make_ca("FIX-10 Test CA");
    let field_cas: &[&Ca] = &[&ca];
    let mut server = ServerConnection::new(server_config(field_cas)).expect("server");
    let mut client_conn = ClientConnection::new(
        client_config(field_cas, None),
        "localhost".try_into().unwrap(),
    )
    .expect("client");
    let result = handshake(&mut server, &mut client_conn);
    assert!(
        result.is_err(),
        "a listener requiring client auth must reject a certificate-less client"
    );
    assert!(
        peer_identity(&server).is_none(),
        "no verified certificate means no identity"
    );
}

#[test]
fn untrusted_client_ca_fails_the_handshake_and_yields_no_identity() {
    let trusted = make_ca("Trusted CA");
    let rogue = make_ca("Rogue CA");
    let client = make_client(&rogue, "rogue-client", &[dns("rogue.example")]);
    let mut server = ServerConnection::new(server_config(&[&trusted])).expect("server");
    let mut client_conn = ClientConnection::new(
        client_config(&[&trusted], Some(&client)),
        "localhost".try_into().unwrap(),
    )
    .expect("client");
    let result = handshake(&mut server, &mut client_conn);
    assert!(
        result.is_err(),
        "a certificate from a CA outside client_ca must abort the handshake"
    );
    assert!(peer_identity(&server).is_none());
}

#[test]
fn client_auth_disabled_has_explicit_absence() {
    let ca = make_ca("FIX-10 Test CA");
    let client = make_client(&ca, "ignored-client", &[]);
    install_rustls_provider();
    let server = make_server(&ca);
    let server_cfg = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![server.der], server.key)
        .expect("server config");
    let mut server = ServerConnection::new(Arc::new(server_cfg)).expect("server");
    let mut client_conn = ClientConnection::new(
        client_config(&[&ca], Some(&client)),
        "localhost".try_into().unwrap(),
    )
    .expect("client");
    handshake(&mut server, &mut client_conn).expect("handshake completes");
    assert!(
        peer_identity(&server).is_none(),
        "client_auth=false never requests or reports a client certificate"
    );
}

#[test]
fn san_count_is_bounded() {
    let ca = make_ca("FIX-10 Test CA");
    let sans: Vec<SanType> = (0..48)
        .map(|i| dns(&format!("host{i}.example.test")))
        .collect();
    let client = make_client(&ca, "many-sans", &sans);
    let field_cas: &[&Ca] = &[&ca];
    let mut server = ServerConnection::new(server_config(field_cas)).expect("server");
    let mut client_conn = ClientConnection::new(
        client_config(field_cas, Some(&client)),
        "localhost".try_into().unwrap(),
    )
    .expect("client");
    handshake(&mut server, &mut client_conn).expect("handshake");
    let identity = peer_identity(&server).expect("identity");
    assert_eq!(
        identity.san_dns.len(),
        exyonq_module_api::tls_identity::TLS_IDENTITY_MAX_SAN_ENTRIES,
        "SAN list is capped by the published limit"
    );
}

#[test]
fn malformed_der_yields_no_identity() {
    assert!(identity_from_der(b"not a certificate").is_none());
    assert!(identity_from_der(&[]).is_none());
    let mut trailing = rcgen::generate_simple_self_signed(vec!["x.test".to_string()])
        .expect("cert")
        .cert
        .der()
        .to_vec();
    trailing.push(0x00);
    assert!(
        identity_from_der(&trailing).is_none(),
        "trailing bytes are not a single well-formed certificate"
    );
}

#[test]
fn session_key_is_bound_to_client_auth_material() {
    // The bucket key hashes the CA/CRL bytes, so replacing the CA file content
    // (same path) still rotates resumption state.
    let dir = tempfile::tempdir().expect("tempdir");
    let ca_path = dir.path().join("client-ca.pem");
    let policy = |path: &std::path::Path| exyonq_mod_tls::ClientAuthPolicy {
        ca_path: path.to_path_buf(),
        crl_path: None,
    };
    std::fs::write(&ca_path, b"ca-one").expect("write ca");
    let first = exyonq_mod_tls::client_auth_session_key_for_test(&Some(policy(&ca_path)));
    std::fs::write(&ca_path, b"ca-two").expect("write ca");
    let second = exyonq_mod_tls::client_auth_session_key_for_test(&Some(policy(&ca_path)));
    assert_ne!(first, second, "CA content change must rotate the bucket");
    assert_eq!(
        exyonq_mod_tls::client_auth_session_key_for_test(&None),
        "none"
    );
}
