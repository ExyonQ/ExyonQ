#![forbid(unsafe_code)]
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
//! TLS runtime — certificate load, rustls `ServerConfig`, hot-swappable acceptor (KD4.5).

mod identity;
pub use identity::{identity_from_der, peer_identity};

/// Test-only accessor for the resumption bucket key, so the FIX-10 integration
/// test can prove a CA/CRL content change rotates it. Not part of the runtime
/// API; the runtime uses the same function internally.
#[doc(hidden)]
pub fn client_auth_session_key_for_test(policy: &Option<ClientAuthPolicy>) -> String {
    identity::client_auth_session_key(policy)
}
use exyonq_module_api::tls_runtime::TlsListenerBinding;
use rustls::crypto::CryptoProvider;
use rustls::crypto::SupportedKxGroup;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{
    CertificateDer, CertificateRevocationListDer, PrivateKeyDer, PrivatePkcs8KeyDer,
};
use rustls::server::{
    ClientHello, ProducesTickets, ResolvesServerCert, ServerSessionMemoryCache,
    WebPkiClientVerifier,
};
use rustls::sign::CertifiedKey;
use rustls::{CipherSuite, ConfigBuilder, NamedGroup, RootCertStore, ServerConfig, WantsVerifier};
use std::cell::Cell;
use std::collections::HashMap;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock, Mutex, RwLock};
pub use tokio_rustls::TlsAcceptor;

thread_local! {
    /// #132: groups selected for the TLS 1.3 and TLS 1.2 paths of the handshake
    /// currently being processed. The cert resolver runs immediately before
    /// key-exchange selection in the same synchronous rustls call.
    static SELECTED_GROUPS: Cell<(Option<NamedGroup>, Option<NamedGroup>)> =
        const { Cell::new((None, None)) };
}

fn is_hybrid_named_group(group: NamedGroup) -> bool {
    matches!(
        group,
        NamedGroup::X25519MLKEM768
            | NamedGroup::secp256r1MLKEM768
            | NamedGroup::secp384r1MLKEM1024
            | NamedGroup::Unknown(0x11eb | 0x11ed)
    )
}

/// Wrapper that makes rustls 0.23.49 select the group chosen by our resolver.
/// Since 0.23.49 rustls ranks groups independently of the configured list and
/// the client's offer order; this keeps the pre-0.23.49 selection semantics
/// (first client-offered allowed group) without patching rustls.
struct SelectionAware {
    base: &'static dyn SupportedKxGroup,
}

impl std::fmt::Debug for SelectionAware {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SelectionAware")
            .field("group", &self.base.name())
            .finish()
    }
}

impl SupportedKxGroup for SelectionAware {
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

    fn usable_for_version(&self, version: rustls::ProtocolVersion) -> bool {
        if !self.base.usable_for_version(version) {
            return false;
        }
        let (selected13, selected12) = SELECTED_GROUPS.with(Cell::get);
        let selected = if version == rustls::ProtocolVersion::TLSv1_3 {
            Some(selected13)
        } else if version == rustls::ProtocolVersion::TLSv1_2 {
            Some(selected12)
        } else {
            None
        };
        match selected {
            Some(Some(group)) => self.base.name() == group,
            Some(None) => false,
            None => true,
        }
    }

    fn fips(&self) -> bool {
        self.base.fips()
    }
}

fn selection_wrapper(base: &'static dyn SupportedKxGroup) -> &'static dyn SupportedKxGroup {
    // One wrapper per group name is enough: the resolver chooses per handshake
    // through the thread-local above. Both maps are bounded by the group set.
    static WRAPPERS: LazyLock<Mutex<HashMap<String, &'static SelectionAware>>> =
        LazyLock::new(|| Mutex::new(HashMap::new()));
    let mut map = WRAPPERS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let key = format!("{:?}", base.name());
    if let Some(existing) = map.get(&key) {
        return *existing;
    }
    let wrapper: &'static SelectionAware = Box::leak(Box::new(SelectionAware { base }));
    map.insert(key, wrapper);
    wrapper
}

/// Install rustls ring crypto provider (call once at process startup).
#[allow(deprecated)] // Keep the pre-0.23.49 process-default ring provider.
pub fn install_rustls_provider() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}

/// One session/ticket bucket for a concrete TLS policy.
#[derive(Clone)]
struct SessionBucket {
    inner: Arc<ServerSessionMemoryCache>,
    /// rustls `TicketRotator`: Chacha20Poly1305, keys rotate every 6h and
    /// tickets stay decryptable for 12h. `None` only if OS RNG fails —
    /// session-ID resumption still works via `inner`.
    ticketer: Option<Arc<dyn ProducesTickets>>,
}

/// Shared TLS session/ticket state reused across reloads (P11 hardening, NG-14).
///
/// #132: state is bucketed by the *effective TLS policy* (PQ mode, group list,
/// protocol versions, cipher suites). A reload that keeps the policy reuses the
/// same bucket, so resumption survives acceptor rebuilds exactly as before. A
/// reload that changes the policy gets a fresh bucket: old session IDs are not
/// found and a fresh ticket key is generated, so a session or ticket issued
/// under a classic/`prefer` policy can never bypass a new `require` policy
/// (rustls has no per-ticket policy hook; binding the key material is the
/// fail-closed equivalent). Established connections keep their already
/// completed handshake; the policy applies to new handshakes only.
#[derive(Clone)]
pub struct TlsSessionCache {
    capacity: usize,
    buckets: Arc<std::sync::Mutex<HashMap<String, SessionBucket>>>,
}

impl std::fmt::Debug for TlsSessionCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let buckets = self.buckets.lock().map(|b| b.len()).unwrap_or(0);
        f.debug_struct("TlsSessionCache")
            .field("capacity", &self.capacity)
            .field("buckets", &buckets)
            .finish()
    }
}

impl Default for TlsSessionCache {
    fn default() -> Self {
        Self::new(1024)
    }
}

impl TlsSessionCache {
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity,
            buckets: Arc::new(std::sync::Mutex::new(HashMap::new())),
        }
    }

    /// Return (creating on first use) the session bucket for `policy_key`.
    ///
    /// The key is derived from the effective TLS policy; callers must not build
    /// it from client-controlled input. A poisoned lock is recovered: the map
    /// stays structurally valid and losing one bucket only forces a full
    /// handshake, never a wrong-policy resumption.
    fn bucket(&self, policy_key: &str) -> SessionBucket {
        let mut buckets = self
            .buckets
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        buckets
            .entry(policy_key.to_string())
            .or_insert_with(|| SessionBucket {
                inner: ServerSessionMemoryCache::new(self.capacity),
                ticketer: rustls::crypto::ring::Ticketer::new().ok(),
            })
            .clone()
    }

    /// Legacy bucket accessor (policy-less callers/tests): same as `bucket("")`.
    pub fn as_arc(&self) -> Arc<ServerSessionMemoryCache> {
        self.bucket("").inner
    }

    pub fn ticketer(&self) -> Option<Arc<dyn ProducesTickets>> {
        self.bucket("").ticketer.clone()
    }
}

/// Hot-swappable TLS acceptor for certificate reload (ACME / manual PEM rotation).
#[derive(Clone, Default)]
pub struct SharedTlsAcceptor {
    inner: Arc<RwLock<Option<AcceptorSet>>>,
    acme_alpn: AcmeTlsAlpnStore,
}

/// #132: the acceptors prepared for one listener.
///
/// `primary` is the fallback/default configuration. When `hybrid` is `Some`,
/// the TCP accept path peeks the ClientHello and uses it for clients that
/// support TLS 1.3 and offer one of `hybrid_group_ids`; this gives the server a
/// hybrid preference that rustls 0.23 cannot express through client-order
/// group selection alone. `require_hybrid` makes the caller verify the
/// negotiated group after the handshake, before serving any data.
#[derive(Clone)]
pub struct AcceptorSet {
    pub primary: TlsAcceptor,
    pub hybrid: Option<TlsAcceptor>,
    pub hybrid_group_ids: Vec<u16>,
    pub require_hybrid: bool,
}

/// Ephemeral TLS-ALPN-01 (RFC 8737) challenge certificates keyed by the exact
/// ACME identifier. Nothing here is written to disk: the certificate exists
/// only while an order is being validated.
#[derive(Clone, Default)]
pub struct AcmeTlsAlpnStore {
    inner: Arc<RwLock<HashMap<String, Arc<CertifiedKey>>>>,
}

impl AcmeTlsAlpnStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// A poisoned lock only means a previous holder panicked; the map itself
    /// is still structurally valid. Recover it instead of panicking the TLS
    /// listener a second time.
    fn read_guard(&self) -> std::sync::RwLockReadGuard<'_, HashMap<String, Arc<CertifiedKey>>> {
        self.inner
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn write_guard(&self) -> std::sync::RwLockWriteGuard<'_, HashMap<String, Arc<CertifiedKey>>> {
        self.inner
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Install a PEM certificate/key pair for `name`. RFC 8737 forbids
    /// wildcards, so only the exact lower-case DNS name is stored.
    pub fn set_pem(&self, name: &str, cert_pem: &str, key_pem: &str) -> io::Result<()> {
        let name = normalize_acme_tls_alpn_name(name)?;
        let certs = CertificateDer::pem_slice_iter(cert_pem.as_bytes())
            .collect::<Result<Vec<_>, _>>()
            .map_err(pem_io_error)?;
        if certs.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "tls-alpn-01 certificate: no CERTIFICATE blocks",
            ));
        }
        let key = PrivatePkcs8KeyDer::from_pem_slice(key_pem.as_bytes()).map_err(pem_io_error)?;
        let key = PrivateKeyDer::from(key);
        let signing_key = rustls::crypto::ring::sign::any_supported_type(&key).map_err(|err| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("tls-alpn-01 key {name}: {err}"),
            )
        })?;
        // Do not call `keys_match`: the RFC 8737 acmeIdentifier extension is
        // critical and webpki rejects it as unsupported. The pair was generated
        // together by the ACME module and is ephemeral.
        let certified = Arc::new(CertifiedKey::new(certs, signing_key));
        self.write_guard().insert(name, certified);
        Ok(())
    }

    pub fn get(&self, name: &str) -> Option<Arc<CertifiedKey>> {
        let name = normalize_acme_tls_alpn_name(name).ok()?;
        self.read_guard().get(&name).cloned()
    }

    pub fn remove(&self, name: &str) {
        if let Ok(name) = normalize_acme_tls_alpn_name(name) {
            self.write_guard().remove(&name);
        }
    }

    pub fn clear(&self) {
        self.write_guard().clear();
    }
}

fn normalize_acme_tls_alpn_name(name: &str) -> io::Result<String> {
    let name = name.trim_end_matches('.').to_ascii_lowercase();
    if name.is_empty()
        || name.contains('*')
        || name.contains('/')
        || name.chars().any(char::is_whitespace)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("tls-alpn-01: invalid identifier {name:?}"),
        ));
    }
    Ok(name)
}

impl SharedTlsAcceptor {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn load(
        &self,
        settings: &TlsSettings,
        session_cache: &TlsSessionCache,
        alpn: &[&[u8]],
    ) -> io::Result<()> {
        let acceptor = Self::prepare(settings, session_cache, alpn)?;
        self.install(Some(acceptor));
        Ok(())
    }

    pub fn load_binding(
        &self,
        binding: &TlsListenerBinding,
        session_cache: &TlsSessionCache,
        alpn: &[&[u8]],
    ) -> io::Result<()> {
        self.load(
            &TlsSettings {
                cert_path: PathBuf::from(&binding.cert_path),
                key_path: PathBuf::from(&binding.key_path),
            },
            session_cache,
            alpn,
        )
    }

    /// Build a `TlsAcceptor` without publishing it to the shared slot (Cap013 prepare).
    pub fn prepare(
        settings: &TlsSettings,
        session_cache: &TlsSessionCache,
        alpn: &[&[u8]],
    ) -> io::Result<TlsAcceptor> {
        let config = load_rustls_config(settings, alpn, Some(session_cache))?;
        Ok(TlsAcceptor::from(Arc::new(config)))
    }

    /// Build a multi-certificate SNI `TlsAcceptor` without publishing it (NG-15).
    /// `strict_sni` (AP-02) aborts handshakes whose SNI matches no configured name.
    /// `crypto` (NG-12) restricts protocol versions, cipher suites and curves.
    pub fn prepare_multi(
        certs: &[SniCert],
        strict_sni: bool,
        crypto: &TlsCryptoPolicy,
        session_cache: &TlsSessionCache,
        alpn: &[&[u8]],
    ) -> io::Result<TlsAcceptor> {
        let config =
            load_rustls_config_multi(certs, strict_sni, crypto, alpn, Some(session_cache))?;
        Ok(TlsAcceptor::from(Arc::new(config)))
    }

    /// Atomically replace the live acceptor with a single primary config
    /// (`None` clears TLS). PQ-aware callers use [`Self::install_set`].
    pub fn install(&self, next: Option<TlsAcceptor>) {
        self.install_set(next.map(AcceptorSet::primary_only));
    }

    pub fn clear(&self) {
        self.install(None);
    }

    /// Legacy accessor: the primary acceptor only.
    pub fn snapshot(&self) -> Option<TlsAcceptor> {
        self.inner
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .map(|set| set.primary.clone())
    }

    pub fn is_loaded(&self) -> bool {
        self.inner
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_some()
    }

    /// Challenge storage survives acceptor rebuilds, so a renewal can publish
    /// an `acme-tls/1` certificate into the live listener immediately.
    pub fn acme_alpn_store(&self) -> AcmeTlsAlpnStore {
        self.acme_alpn.clone()
    }

    pub fn set_acme_challenge(&self, name: &str, cert_pem: &str, key_pem: &str) -> io::Result<()> {
        self.acme_alpn.set_pem(name, cert_pem, key_pem)
    }

    pub fn clear_acme_challenge(&self, name: &str) {
        self.acme_alpn.remove(name);
    }

    /// Build an acceptor that can serve only the `acme-tls/1` challenge ALPN.
    /// `certs` may be empty: normal handshakes then fail closed by design.
    pub fn prepare_multi_with_acme(
        certs: &[SniCert],
        strict_sni: bool,
        crypto: &TlsCryptoPolicy,
        session_cache: &TlsSessionCache,
        alpn: &[&[u8]],
        acme_alpn: AcmeTlsAlpnStore,
    ) -> io::Result<TlsAcceptor> {
        let config = load_rustls_config_multi_inner(
            certs,
            strict_sni,
            crypto,
            alpn,
            Some(session_cache),
            Some(acme_alpn),
        )?;
        Ok(TlsAcceptor::from(Arc::new(config)))
    }

    /// #132: build the default + hybrid acceptors for one listener.
    ///
    /// `prefer` prepares a classic-fallback primary and a TLS 1.3-only
    /// hybrid-first acceptor (restricted to the hybrid groups), so the process
    /// can give the server a hybrid preference rustls 0.23 cannot express alone.
    /// `require` prepares the hybrid-only policy and asks the accept path to
    /// verify the negotiated group before serving data.
    pub fn prepare_multi_set(
        certs: &[SniCert],
        strict_sni: bool,
        crypto: &TlsCryptoPolicy,
        session_cache: &TlsSessionCache,
        alpn: &[&[u8]],
    ) -> io::Result<AcceptorSet> {
        build_acceptor_set(certs, strict_sni, crypto, session_cache, alpn, None)
    }

    /// #132: same as [`Self::prepare_multi_set`] with the TLS-ALPN-01 store.
    pub fn prepare_multi_set_with_acme(
        certs: &[SniCert],
        strict_sni: bool,
        crypto: &TlsCryptoPolicy,
        session_cache: &TlsSessionCache,
        alpn: &[&[u8]],
        acme_alpn: AcmeTlsAlpnStore,
    ) -> io::Result<AcceptorSet> {
        build_acceptor_set(
            certs,
            strict_sni,
            crypto,
            session_cache,
            alpn,
            Some(acme_alpn),
        )
    }

    /// Atomically replace the live acceptor set (`None` clears TLS).
    pub fn install_set(&self, next: Option<AcceptorSet>) {
        *self
            .inner
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = next;
    }

    /// Snapshot the live acceptor set for one handshake.
    pub fn snapshot_set(&self) -> Option<AcceptorSet> {
        self.inner
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
}

impl AcceptorSet {
    fn primary_only(primary: TlsAcceptor) -> Self {
        Self {
            primary,
            hybrid: None,
            hybrid_group_ids: Vec::new(),
            require_hybrid: false,
        }
    }
}

/// #132: IANA codepoint for a canonical hybrid group.
fn acceptor_group_id(name: &str) -> Option<u16> {
    use exyonq_module_api::tls_runtime::{
        TLS_GROUP_ID_SECP256R1_MLKEM768, TLS_GROUP_ID_SECP384R1_MLKEM1024,
        TLS_GROUP_ID_X25519_MLKEM768,
    };
    match name {
        "X25519MLKEM768" => Some(TLS_GROUP_ID_X25519_MLKEM768),
        "SecP256r1MLKEM768" => Some(TLS_GROUP_ID_SECP256R1_MLKEM768),
        "SecP384r1MLKEM1024" => Some(TLS_GROUP_ID_SECP384R1_MLKEM1024),
        _ => None,
    }
}

/// #132: effective ordered group list of a policy (canonical names).
fn effective_policy_groups(crypto: &TlsCryptoPolicy) -> io::Result<Vec<&'static str>> {
    if !crypto.groups.is_empty() {
        return crypto
            .groups
            .iter()
            .map(|g| {
                tls_group_name(g).ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("tls.groups: unsupported group {g:?}"),
                    )
                })
            })
            .collect();
    }
    Ok(match crypto.pqc_mode()? {
        PqcMode::Off => Vec::new(),
        PqcMode::Prefer => vec!["X25519MLKEM768", "X25519", "secp256r1", "secp384r1"],
        PqcMode::Require => vec!["X25519MLKEM768"],
    })
}

/// #132: split one policy into (primary, optional hybrid, hybrid ids, require).
fn split_acceptor_policies(
    crypto: &TlsCryptoPolicy,
) -> io::Result<(TlsCryptoPolicy, Option<TlsCryptoPolicy>, Vec<u16>, bool)> {
    let names = effective_policy_groups(crypto)?;
    if names.is_empty() {
        // Legacy: one stock acceptor, exactly the previous behaviour.
        return Ok((crypto.clone(), None, Vec::new(), false));
    }
    let mode = effective_pqc_mode(crypto, &names)?;
    let hybrid: Vec<&str> = names
        .iter()
        .copied()
        .filter(|n| is_hybrid_group(n))
        .collect();
    let classic: Vec<&str> = names
        .iter()
        .copied()
        .filter(|n| !is_hybrid_group(n))
        .collect();
    match mode {
        PqcMode::Off => Ok((crypto.clone(), None, Vec::new(), false)),
        PqcMode::Require => Ok((crypto.clone(), None, Vec::new(), true)),
        PqcMode::Prefer => {
            let mut hybrid_policy = crypto.clone();
            hybrid_policy.pqc = "require".to_string();
            hybrid_policy.protocols = vec!["TLSv1.3".to_string()];
            hybrid_policy.groups = hybrid.iter().map(|s| (*s).to_string()).collect();
            hybrid_policy.session_policy = "prefer:hybrid".to_string();
            let mut fallback_policy = crypto.clone();
            fallback_policy.pqc = "off".to_string();
            fallback_policy.groups = classic.iter().map(|s| (*s).to_string()).collect();
            fallback_policy.session_policy = "prefer:classic".to_string();
            let hybrid_ids = hybrid.iter().filter_map(|n| acceptor_group_id(n)).collect();
            Ok((fallback_policy, Some(hybrid_policy), hybrid_ids, false))
        }
    }
}

fn build_acceptor_set(
    certs: &[SniCert],
    strict_sni: bool,
    crypto: &TlsCryptoPolicy,
    session_cache: &TlsSessionCache,
    alpn: &[&[u8]],
    acme_alpn: Option<AcmeTlsAlpnStore>,
) -> io::Result<AcceptorSet> {
    let (primary_policy, hybrid_policy, hybrid_group_ids, require_hybrid) =
        split_acceptor_policies(crypto)?;
    let build = |policy: &TlsCryptoPolicy| -> io::Result<TlsAcceptor> {
        let config = load_rustls_config_multi_inner(
            certs,
            strict_sni,
            policy,
            alpn,
            Some(session_cache),
            acme_alpn.clone(),
        )?;
        Ok(TlsAcceptor::from(Arc::new(config)))
    };
    let primary = build(&primary_policy)?;
    let hybrid = match &hybrid_policy {
        Some(policy) => Some(build(policy)?),
        None => None,
    };
    Ok(AcceptorSet {
        primary,
        hybrid,
        hybrid_group_ids,
        require_hybrid,
    })
}

/// NG-12: listener-level TLS crypto restriction (`[server.tls] protocols`,
/// `ciphers`, `curves`). All-empty means rustls defaults (TLS 1.2+1.3,
/// every AEAD suite and ECDHE group the ring provider ships).
/// Names are pre-validated by config-ir; this type still fails closed on
/// unknown tokens because it is a public runtime boundary.
#[derive(Debug, Clone, Default)]
pub struct TlsCryptoPolicy {
    pub protocols: Vec<String>,
    pub ciphers: Vec<String>,
    pub curves: Vec<String>,
    pub client_auth: Option<ClientAuthPolicy>,
    /// #132: `"off"` | `"prefer"` | `"require"`. Empty/`"off"` = classic groups
    /// only; `"prefer"` = hybrid first with classic fallback; `"require"` =
    /// hybrid/PQ only (the caller must also restrict `protocols` to TLS 1.3).
    pub pqc: String,
    /// #132: ordered effective group list (canonical IANA names). Empty =
    /// backend defaults (legacy behaviour when `pqc` is empty).
    pub groups: Vec<String>,
    /// #132: opaque policy tag used only to bind TLS session/ticket state to
    /// the policy that minted it (`prefer:hybrid`, `prefer:classic`, ...).
    /// Empty = derive the binding from `pqc`/`groups`/`protocols`/`ciphers`.
    /// Never exposed in configuration.
    pub session_policy: String,
}

#[derive(Debug, Clone)]
pub struct ClientAuthPolicy {
    pub ca_path: PathBuf,
    pub crl_path: Option<PathBuf>,
}

impl TlsCryptoPolicy {
    fn is_default(&self) -> bool {
        self.protocols.is_empty()
            && self.ciphers.is_empty()
            && self.curves.is_empty()
            && self.client_auth.is_none()
            && self.pqc.trim().is_empty()
            && self.groups.is_empty()
    }

    /// #132: parsed and validated PQ mode. Fails closed on unknown values.
    fn pqc_mode(&self) -> io::Result<PqcMode> {
        match self.pqc.trim().to_ascii_lowercase().as_str() {
            "" | "off" => Ok(PqcMode::Off),
            "prefer" => Ok(PqcMode::Prefer),
            "require" => Ok(PqcMode::Require),
            other => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("tls.pqc: unsupported policy {other:?}"),
            )),
        }
    }

    /// Stable policy identity for the #132 session/ticket bucket. Only the
    /// fields that change key-exchange/admission semantics participate.
    fn session_key(&self) -> String {
        format!(
            "pqc={}|groups={}|protocols={}|ciphers={}|policy={}",
            self.pqc.trim().to_ascii_lowercase(),
            self.groups.join(","),
            self.protocols.join(","),
            self.ciphers.join(","),
            self.session_policy
        )
    }
}

/// #132: PQ key-exchange policy for the TCP TLS listener.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PqcMode {
    Off,
    Prefer,
    Require,
}

#[derive(Debug, Clone)]
pub struct TlsSettings {
    pub cert_path: PathBuf,
    pub key_path: PathBuf,
}

impl From<&TlsListenerBinding> for TlsSettings {
    fn from(binding: &TlsListenerBinding) -> Self {
        Self {
            cert_path: PathBuf::from(&binding.cert_path),
            key_path: PathBuf::from(&binding.key_path),
        }
    }
}

pub fn load_acceptor(settings: &TlsSettings) -> io::Result<TlsAcceptor> {
    let config = load_rustls_config(settings, &[b"h2", b"http/1.1"], None)?;
    Ok(TlsAcceptor::from(Arc::new(config)))
}

#[allow(deprecated)] // Keep the process-default ring builder used before rustls 0.23.49.
pub fn load_rustls_config(
    settings: &TlsSettings,
    alpn: &[&[u8]],
    session_cache: Option<&TlsSessionCache>,
) -> io::Result<ServerConfig> {
    let certs = load_certs(&settings.cert_path)?;
    let key = load_private_key(&settings.key_path)?;
    let mut config = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
    config.alpn_protocols = alpn.iter().map(|proto| proto.to_vec()).collect();
    if let Some(cache) = session_cache {
        config.session_storage = cache.as_arc();
        if let Some(ticketer) = cache.ticketer() {
            config.ticketer = ticketer;
        }
    }
    Ok(config)
}

/// One certificate bound to the `server_name` set of a `[[server]]` block (NG-15).
/// `names` may be empty: that certificate can still serve as the listener default.
#[derive(Debug, Clone)]
pub struct SniCert {
    /// Exact DNS names this certificate claims (case-insensitive).
    pub names: Vec<String>,
    pub cert_path: PathBuf,
    pub key_path: PathBuf,
    /// NG-13: DER OCSP response stapled to this certificate (`None` = no
    /// stapling). Loaded at acceptor build; missing/empty file fails closed.
    pub ocsp_path: Option<PathBuf>,
}

/// rustls SNI resolver: exact `server_name` match, then nginx-style `*.suffix`
/// wildcard, else the first configured certificate (deterministic default,
/// mirrors the former `servers[0]` cert).
struct SniResolver {
    by_name: HashMap<String, Arc<CertifiedKey>>,
    default: Option<Arc<CertifiedKey>>,
    /// #132: configured groups in policy order. Selection still follows the
    /// client's offer order among them (the pre-rustls-0.23.49 behaviour).
    allowed_groups: Vec<NamedGroup>,
    /// AP-02: when true, unknown SNI aborts the handshake instead of
    /// falling back to `default`.
    strict: bool,
    /// F-09: RFC 8737 challenge certificates, selected only when the client
    /// negotiates `acme-tls/1` and never as the normal default certificate.
    acme_alpn: Option<AcmeTlsAlpnStore>,
}

impl std::fmt::Debug for SniResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SniResolver")
            .field("names", &self.by_name.len())
            .field("has_default", &self.default.is_some())
            .field("strict", &self.strict)
            .field("acme_alpn", &self.acme_alpn.is_some())
            .finish()
    }
}

impl ResolvesServerCert for SniResolver {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let offered = client_hello.named_groups().unwrap_or(&[]);
        let selected13 = offered
            .iter()
            .copied()
            .find(|group| self.allowed_groups.contains(group));
        let selected12 = offered
            .iter()
            .copied()
            .find(|group| self.allowed_groups.contains(group) && !is_hybrid_named_group(*group));
        SELECTED_GROUPS.with(|cell| cell.set((selected13, selected12)));

        let lower = client_hello
            .server_name()
            .map(|name| name.trim_end_matches('.').to_ascii_lowercase());
        let offers_acme_alpn = client_hello
            .alpn()
            .is_some_and(|mut protocols| protocols.any(|p| p == b"acme-tls/1"));
        if offers_acme_alpn {
            if let Some(store) = &self.acme_alpn {
                // Never fall back to a normal certificate for the challenge
                // ALPN, and never accept a challenge without SNI.
                let name = lower.as_deref()?;
                return store.get(name);
            }
        }
        if let Some(lower) = lower.as_deref() {
            if let Some(key) = self.by_name.get(lower) {
                return Some(Arc::clone(key));
            }
            // RFC 6125: a wildcard covers exactly one label and only in the
            // leftmost position. `*.example.com` must not match
            // `a.b.example.com` via a suffix walk.
            if let Some((label, suffix)) = lower.split_once('.') {
                if !label.is_empty() {
                    let wildcard = format!("*.{suffix}");
                    if let Some(key) = self.by_name.get(wildcard.as_str()) {
                        return Some(Arc::clone(key));
                    }
                }
            }
        }
        if self.strict {
            None
        } else {
            self.default.clone()
        }
    }
}

/// Build a rustls `ServerConfig` that selects one of `certs` by SNI (NG-15).
/// `certs[0]` is the deterministic default for missing/unknown SNI.
///
/// # Errors
/// `InvalidInput` when `certs` is empty or two entries claim the same name;
/// the underlying PEM/key load errors otherwise.
pub fn load_rustls_config_multi(
    certs: &[SniCert],
    strict_sni: bool,
    crypto: &TlsCryptoPolicy,
    alpn: &[&[u8]],
    session_cache: Option<&TlsSessionCache>,
) -> io::Result<ServerConfig> {
    load_rustls_config_multi_inner(certs, strict_sni, crypto, alpn, session_cache, None)
}

fn load_rustls_config_multi_inner(
    certs: &[SniCert],
    strict_sni: bool,
    crypto: &TlsCryptoPolicy,
    alpn: &[&[u8]],
    session_cache: Option<&TlsSessionCache>,
    acme_alpn: Option<AcmeTlsAlpnStore>,
) -> io::Result<ServerConfig> {
    if certs.is_empty() && acme_alpn.is_none() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "tls: no certificates configured",
        ));
    }
    if certs.len() == 1
        && certs[0].names.is_empty()
        && crypto.is_default()
        && !strict_sni
        && certs[0].ocsp_path.is_none()
        && acme_alpn.is_none()
    {
        // Identical to the historical single-cert path.
        return load_rustls_config(
            &TlsSettings {
                cert_path: certs[0].cert_path.clone(),
                key_path: certs[0].key_path.clone(),
            },
            alpn,
            session_cache,
        );
    }
    let allowed_groups: Vec<NamedGroup> = crypto_effective_groups(crypto)?
        .1
        .into_iter()
        .filter_map(named_group_token)
        .collect();
    let mut by_name = HashMap::new();
    let mut default = None;
    for (idx, entry) in certs.iter().enumerate() {
        let certified = Arc::new(load_certified_key(idx, entry)?);
        if idx == 0 {
            default = Some(Arc::clone(&certified));
        }
        for name in &entry.names {
            let key = name.trim_end_matches('.').to_ascii_lowercase();
            if !valid_server_name_pattern(&key) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("tls: invalid server_name pattern {key:?}"),
                ));
            }
            if by_name
                .insert(key.clone(), Arc::clone(&certified))
                .is_some()
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("tls: duplicate server_name {key:?} on shared listener"),
                ));
            }
        }
    }
    let builder = crypto_builder(crypto)?;
    let builder = match &crypto.client_auth {
        Some(policy) => builder.with_client_cert_verifier(client_verifier(policy)?),
        None => builder.with_no_client_auth(),
    };
    let mut config = builder.with_cert_resolver(Arc::new(SniResolver {
        by_name,
        default,
        allowed_groups,
        strict: strict_sni,
        acme_alpn,
    }));
    config.alpn_protocols = alpn.iter().map(|proto| proto.to_vec()).collect();
    if let Some(cache) = session_cache {
        // #132: resumption/tickets are bound to the effective TLS policy, so a
        // classic/`prefer` session can never bypass a later `require` policy.
        // FIX-10: a resumed handshake does not re-run the client-certificate
        // verifier, so the bucket is also bound to the configured CA/CRL
        // bytes. A reload that changes client-auth material rotates the keys
        // and leaves old sessions unfindable instead of trusting a stale
        // verification.
        let session_key = format!(
            "{}|client_auth={}",
            crypto.session_key(),
            identity::client_auth_session_key(&crypto.client_auth)
        );
        let bucket = cache.bucket(&session_key);
        config.session_storage = bucket.inner;
        if let Some(ticketer) = bucket.ticketer {
            config.ticketer = ticketer;
        }
    }
    Ok(config)
}

/// #132: negotiated key-exchange group reported by rustls, normalized to the
/// canonical IANA spelling plus the PQ/hybrid state derived from that group.
///
/// Returns `("", None)` when rustls cannot report a group (handshake not
/// complete, TLS 1.2 resumption without a fresh key exchange): callers must
/// surface "unknown" instead of inferring a group or a PQ state.
pub struct TlsHandshakeInfo {
    /// Canonical group reported by rustls, or `""` when it cannot be known.
    pub group: &'static str,
    /// PQ/hybrid state derived from that group; `None` = not reported.
    pub pq: Option<bool>,
    /// Whether the handshake resumed a previous session (a resumed TLS 1.3
    /// handshake still performs a fresh key exchange; TLS 1.2 resumption does
    /// not, so `group` is empty there).
    pub resumed: bool,
    pub version: &'static str,
}

/// #132: handshake facts reported by rustls after `accept()` succeeded.
pub fn handshake_info(conn: &rustls::ServerConnection) -> TlsHandshakeInfo {
    let (group, pq) = match conn.negotiated_key_exchange_group() {
        Some(group) => match group.name() {
            NamedGroup::X25519MLKEM768 => ("X25519MLKEM768", Some(true)),
            NamedGroup::secp256r1MLKEM768 => ("SecP256r1MLKEM768", Some(true)),
            NamedGroup::X25519 => ("X25519", Some(false)),
            NamedGroup::secp256r1 => ("secp256r1", Some(false)),
            NamedGroup::secp384r1 => ("secp384r1", Some(false)),
            NamedGroup::secp521r1 => ("secp521r1", Some(false)),
            NamedGroup::secp384r1MLKEM1024 | NamedGroup::Unknown(0x11ed) => {
                ("SecP384r1MLKEM1024", Some(true))
            }
            _ => ("other", None),
        },
        None => ("", None),
    };
    let version = match conn.protocol_version() {
        Some(rustls::ProtocolVersion::TLSv1_3) => "TLSv1.3",
        Some(rustls::ProtocolVersion::TLSv1_2) => "TLSv1.2",
        _ => "unknown",
    };
    let resumed = matches!(conn.handshake_kind(), Some(rustls::HandshakeKind::Resumed));
    TlsHandshakeInfo {
        group,
        pq,
        resumed,
        version,
    }
}

/// F-08: rustls client-certificate verifier from a PEM CA bundle and optional
/// PEM CRL bundle. Empty/illegible input fails closed.
#[allow(deprecated)] // Keep the process-default ring verifier used before rustls 0.23.49.
fn client_verifier(
    policy: &ClientAuthPolicy,
) -> io::Result<Arc<dyn rustls::server::danger::ClientCertVerifier>> {
    let mut roots = RootCertStore::empty();
    let certs = load_certs(&policy.ca_path)?;
    let (added, ignored) = roots.add_parsable_certificates(certs);
    if added == 0 || ignored > 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("tls.client_ca: added {added} CA certificates, ignored {ignored}"),
        ));
    }
    let mut builder = WebPkiClientVerifier::builder(Arc::new(roots));
    if let Some(path) = &policy.crl_path {
        let crls = CertificateRevocationListDer::pem_file_iter(path)
            .map_err(pem_io_error)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(pem_io_error)?;
        if crls.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "tls.crl: no PEM CRL entries",
            ));
        }
        builder = builder.with_crls(crls);
    }
    builder.build().map_err(|err| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("tls.client_auth verifier: {err}"),
        )
    })
}

/// Wildcards are accepted only as `*.` on the leftmost label.
fn valid_server_name_pattern(name: &str) -> bool {
    let stars = name.matches('*').count();
    if stars == 0 {
        return !name.is_empty();
    }
    if stars != 1 {
        return false;
    }
    name.strip_prefix("*.")
        .is_some_and(|suffix| !suffix.is_empty() && !suffix.contains('*'))
}

/// Load one `SniCert` into a rustls `CertifiedKey`: cert chain, matching
/// private key, optional stapled OCSP (NG-13, fails closed on missing/empty).
fn load_certified_key(idx: usize, entry: &SniCert) -> io::Result<CertifiedKey> {
    let chain = load_certs(&entry.cert_path).map_err(|err| {
        io::Error::new(
            err.kind(),
            format!("tls cert {} ({:?}): {err}", entry.cert_path.display(), idx),
        )
    })?;
    let key = load_private_key(&entry.key_path).map_err(|err| {
        io::Error::new(
            err.kind(),
            format!("tls key {} ({:?}): {err}", entry.key_path.display(), idx),
        )
    })?;
    let signing_key = rustls::crypto::ring::sign::any_supported_type(&key).map_err(|err| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("tls key {} ({:?}): {err}", entry.key_path.display(), idx),
        )
    })?;
    let mut certified_key = CertifiedKey::new(chain, signing_key);
    if let Some(ocsp_path) = &entry.ocsp_path {
        let der = std::fs::read(ocsp_path).map_err(|err| {
            io::Error::new(
                err.kind(),
                format!("tls ocsp {}: {err}", ocsp_path.display()),
            )
        })?;
        if der.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("tls ocsp {}: empty response", ocsp_path.display()),
            ));
        }
        certified_key.ocsp = Some(der);
    }
    certified_key.keys_match().map_err(|err| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "tls pair {} cert/key do not correspond: {err}",
                entry.cert_path.display()
            ),
        )
    })?;
    Ok(certified_key)
}

/// #132: effective PQ mode and ordered group list for the TCP runtime.
///
/// When `tls.groups` is unset, the legacy NG-12 `tls.curves` list keeps
/// working. A `pqc` mode without an explicit list gets the fail-closed
/// defaults here; `off`/legacy with no list stays empty (backend defaults).
fn crypto_effective_groups(crypto: &TlsCryptoPolicy) -> io::Result<(PqcMode, Vec<&'static str>)> {
    let invalid = |token: &str| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("tls: unsupported crypto token {token:?}"),
        )
    };
    let source: Vec<&str> = if crypto.groups.is_empty() {
        crypto
            .curves
            .iter()
            .flat_map(|c| c.split(':'))
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect()
    } else {
        crypto.groups.iter().map(String::as_str).collect()
    };
    let groups: Vec<&'static str> = source
        .iter()
        .map(|g| tls_group_name(g).ok_or_else(|| invalid(g)))
        .collect::<io::Result<_>>()?;
    let mode = effective_pqc_mode(crypto, &groups)?;
    let groups: Vec<&'static str> = if groups.is_empty() {
        match mode {
            PqcMode::Off => Vec::new(),
            PqcMode::Prefer => vec!["X25519MLKEM768", "X25519", "secp256r1", "secp384r1"],
            PqcMode::Require => vec!["X25519MLKEM768"],
        }
    } else {
        groups
    };
    validate_group_policy(mode, &groups)?;
    Ok((mode, groups))
}

/// NG-12 + #132: resolve `TlsCryptoPolicy` into a rustls builder.
///
/// An all-default policy keeps the stock builder (previous behaviour). Any
/// restriction rebuilds an explicit `CryptoProvider` plus a protocol-version
/// list. Hybrid/PQ groups select the aws-lc-rs provider (rustls 0.23.49);
/// P-521 uses the upstream rustls-openssl dependency; classic-only policies
/// keep ring.
///
/// rustls 0.23.49 ranks groups internally instead of following the client's
/// offer order. The resolver and `SelectionAware` wrappers keep the previous
/// selection semantics: the first client-offered group in the configured
/// allow-list. The split acceptors in `split_acceptor_policies` provide the
/// classic fallback and hybrid-only behaviour for `pqc = "prefer"`/`"require"`.
///
/// Fails closed: unknown tokens, groups the pinned backend cannot implement
/// (naming group, backend and reason) and policies that leave no usable suite
/// are `InvalidInput`.
#[allow(deprecated)] // Keep ring for classic-only policies and the legacy default builder.
fn crypto_builder(
    crypto: &TlsCryptoPolicy,
) -> io::Result<ConfigBuilder<ServerConfig, WantsVerifier>> {
    if crypto.is_default() {
        return Ok(ServerConfig::builder());
    }
    let invalid = |token: &str| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("tls: unsupported crypto token {token:?}"),
        )
    };
    let (mode, groups) = crypto_effective_groups(crypto)?;
    let hybrid = groups.iter().any(|g| is_hybrid_group(g));
    // #132: rustls 0.23.49 + aws-lc-rs provide the P-256/P-384 ML-KEM hybrids.
    // Only P-521 still needs the upstream rustls-openssl provider.
    let needs_p521 = groups.contains(&"secp521r1");
    #[cfg(not(feature = "tls-openssl"))]
    if needs_p521 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "tls.groups: this build has no OpenSSL-backed TLS provider; secp521r1 \
             needs the tls-openssl feature",
        ));
    }
    #[cfg(feature = "tls-openssl")]
    let provider = if needs_p521 && !hybrid {
        rustls_openssl::default_provider()
    } else if hybrid {
        rustls::crypto::aws_lc_rs::default_provider()
    } else {
        rustls::crypto::ring::default_provider()
    };
    #[cfg(not(feature = "tls-openssl"))]
    let provider = if hybrid {
        rustls::crypto::aws_lc_rs::default_provider()
    } else {
        rustls::crypto::ring::default_provider()
    };
    let backend = if needs_p521 && !hybrid {
        "rustls 0.23.49 + rustls-openssl/OpenSSL"
    } else if hybrid {
        "rustls 0.23.49 + aws-lc-rs"
    } else {
        "rustls 0.23.49 + ring"
    };
    let cipher_suites = if crypto.ciphers.is_empty() {
        provider.cipher_suites.clone()
    } else {
        let mut wanted = Vec::new();
        for entry in &crypto.ciphers {
            for token in entry.split(':').map(str::trim).filter(|s| !s.is_empty()) {
                wanted.push(cipher_suite_token(token).ok_or_else(|| invalid(token))?);
            }
        }
        #[cfg(feature = "tls-openssl")]
        let all = if needs_p521 && !hybrid {
            rustls_openssl::ALL_CIPHER_SUITES
        } else if hybrid {
            rustls::crypto::aws_lc_rs::ALL_CIPHER_SUITES
        } else {
            rustls::crypto::ring::ALL_CIPHER_SUITES
        };
        #[cfg(not(feature = "tls-openssl"))]
        let all = if hybrid {
            rustls::crypto::aws_lc_rs::ALL_CIPHER_SUITES
        } else {
            rustls::crypto::ring::ALL_CIPHER_SUITES
        };
        all.iter()
            .copied()
            .filter(|suite| wanted.contains(&suite.suite()))
            .collect()
    };
    let kx_groups = if groups.is_empty() {
        provider.kx_groups.clone()
    } else {
        let mut resolved = Vec::with_capacity(groups.len());
        let mut push = |name: &str,
                        group: Option<&'static dyn rustls::crypto::SupportedKxGroup>|
         -> io::Result<()> {
            match group {
                Some(group) => {
                    resolved.push(group);
                    Ok(())
                }
                None => Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "tls.groups: group {name} is not implemented by the TCP TLS backend \
                         ({backend}); it is not silently replaced"
                    ),
                )),
            }
        };
        if needs_p521 && !hybrid {
            #[cfg(feature = "tls-openssl")]
            for name in &groups {
                let wanted = named_group_token(name).ok_or_else(|| invalid(name))?;
                let group = rustls_openssl::kx_group::ALL_KX_GROUPS
                    .iter()
                    .copied()
                    .find(|group| group.name() == wanted);
                push(name, group)?;
            }
        } else if hybrid {
            for name in &groups {
                let group = match *name {
                    "X25519MLKEM768" => Some(rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768),
                    "SecP256r1MLKEM768" => {
                        Some(rustls::crypto::aws_lc_rs::kx_group::SECP256R1MLKEM768)
                    }
                    "SecP384r1MLKEM1024" => {
                        Some(rustls::crypto::aws_lc_rs::kx_group::SECP384R1MLKEM1024)
                    }
                    "X25519" => Some(rustls::crypto::aws_lc_rs::kx_group::X25519),
                    "secp256r1" => Some(rustls::crypto::aws_lc_rs::kx_group::SECP256R1),
                    "secp384r1" => Some(rustls::crypto::aws_lc_rs::kx_group::SECP384R1),
                    #[cfg(feature = "tls-openssl")]
                    "secp521r1" => Some(rustls_openssl::kx_group::SECP521R1),
                    _ => None,
                };
                push(name, group)?;
            }
        } else {
            for name in &groups {
                let wanted = named_group_token(name).ok_or_else(|| invalid(name))?;
                let group = rustls::crypto::ring::ALL_KX_GROUPS
                    .iter()
                    .copied()
                    .find(|group| group.name() == wanted);
                push(name, group)?;
            }
        }
        // rustls 0.23.49 ranks groups by its own table; wrap them so the
        // resolver's per-handshake selection determines the exchange.
        resolved.into_iter().map(selection_wrapper).collect()
    };
    let protocols: Vec<&'static rustls::SupportedProtocolVersion> = if crypto.protocols.is_empty() {
        vec![&rustls::version::TLS12, &rustls::version::TLS13]
    } else {
        crypto
            .protocols
            .iter()
            .map(|proto| match proto.trim() {
                "TLSv1.2" | "TLS1.2" | "1.2" => Ok(&rustls::version::TLS12),
                "TLSv1.3" | "TLS1.3" | "1.3" => Ok(&rustls::version::TLS13),
                other => Err(invalid(other)),
            })
            .collect::<io::Result<_>>()?
    };
    // Fail closed: `require` / hybrid-only cannot complete over TLS 1.2.
    let hybrid_only = !groups.is_empty() && !groups.iter().any(|g| !is_hybrid_group(g));
    if protocols.contains(&&rustls::version::TLS12) && (mode == PqcMode::Require || hybrid_only) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "tls.pqc = \"require\" requires TLS 1.3 only; TLS 1.2 is still enabled",
        ));
    }
    ServerConfig::builder_with_provider(Arc::new(CryptoProvider {
        cipher_suites,
        kx_groups,
        ..provider
    }))
    .with_protocol_versions(&protocols)
    .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err))
}

/// #132: canonical group spelling used by the runtime boundary.
fn tls_group_name(name: &str) -> Option<&'static str> {
    Some(match name.trim().to_ascii_lowercase().as_str() {
        "x25519mlkem768" => "X25519MLKEM768",
        "secp256r1mlkem768" => "SecP256r1MLKEM768",
        "secp384r1mlkem1024" => "SecP384r1MLKEM1024",
        "x25519" => "X25519",
        "secp256r1" | "prime256v1" | "p-256" | "p256" => "secp256r1",
        "secp384r1" | "p-384" | "p384" => "secp384r1",
        "secp521r1" | "p-521" | "p521" => "secp521r1",
        _ => return None,
    })
}

/// #132: canonical name → rustls `NamedGroup` for the groups the pinned TCP
/// backend can implement. Unsupported canonical names still map here so the
/// capability error names the group instead of calling it unknown.
fn named_group_token(name: &str) -> Option<NamedGroup> {
    Some(match name {
        "X25519MLKEM768" => NamedGroup::X25519MLKEM768,
        "SecP256r1MLKEM768" => NamedGroup::secp256r1MLKEM768,
        "X25519" => NamedGroup::X25519,
        "secp256r1" => NamedGroup::secp256r1,
        "secp384r1" => NamedGroup::secp384r1,
        "secp521r1" => NamedGroup::secp521r1,
        "SecP384r1MLKEM1024" => NamedGroup::secp384r1MLKEM1024,
        _ => return None,
    })
}

fn is_hybrid_group(name: &str) -> bool {
    matches!(
        name,
        "X25519MLKEM768" | "SecP256r1MLKEM768" | "SecP384r1MLKEM1024"
    )
}

fn effective_pqc_mode(crypto: &TlsCryptoPolicy, groups: &[&str]) -> io::Result<PqcMode> {
    if !crypto.pqc.trim().is_empty() {
        return crypto.pqc_mode();
    }
    let mut hybrid = false;
    let mut classic = false;
    for g in groups {
        if is_hybrid_group(g) {
            hybrid = true;
        } else {
            classic = true;
        }
    }
    Ok(match (hybrid, classic) {
        (true, false) => PqcMode::Require,
        (true, true) => PqcMode::Prefer,
        _ => PqcMode::Off,
    })
}

fn validate_group_policy(mode: PqcMode, groups: &[&str]) -> io::Result<()> {
    let invalid = |msg: String| io::Error::new(io::ErrorKind::InvalidInput, msg);
    let first_hybrid = groups.iter().position(|g| is_hybrid_group(g));
    let first_classic = groups.iter().position(|g| !is_hybrid_group(g));
    match mode {
        PqcMode::Off => {
            if let Some(i) = first_hybrid {
                return Err(invalid(format!(
                    "tls.pqc = \"off\" does not admit hybrid/PQ group {:?} in tls.groups",
                    groups[i]
                )));
            }
        }
        PqcMode::Prefer => match (first_hybrid, first_classic) {
            (None, _) => {
                return Err(invalid(
                    "tls.pqc = \"prefer\" requires at least one hybrid group".into(),
                ));
            }
            (_, None) => {
                return Err(invalid(
                    "tls.pqc = \"prefer\" requires at least one classic fallback group".into(),
                ));
            }
            (Some(hybrid), Some(classic)) if hybrid > classic => {
                return Err(invalid(
                    "tls.pqc = \"prefer\" requires hybrid groups before classic groups".into(),
                ));
            }
            _ => {}
        },
        PqcMode::Require => {
            if let Some(i) = first_classic {
                return Err(invalid(format!(
                    "tls.pqc = \"require\" only admits hybrid/PQ groups; classic group {:?} \
                     is not allowed",
                    groups[i]
                )));
            }
        }
    }
    Ok(())
}

/// IANA or OpenSSL spelling → rustls `CipherSuite`. Must stay in sync with
/// `config-ir::validate_tls_crypto` (which rejects unknown names earlier).
fn cipher_suite_token(name: &str) -> Option<CipherSuite> {
    Some(match name.to_ascii_uppercase().as_str() {
        "TLS13_AES_256_GCM_SHA384" | "TLS_AES_256_GCM_SHA384" => {
            CipherSuite::TLS13_AES_256_GCM_SHA384
        }
        "TLS13_AES_128_GCM_SHA256" | "TLS_AES_128_GCM_SHA256" => {
            CipherSuite::TLS13_AES_128_GCM_SHA256
        }
        "TLS13_CHACHA20_POLY1305_SHA256" | "TLS_CHACHA20_POLY1305_SHA256" => {
            CipherSuite::TLS13_CHACHA20_POLY1305_SHA256
        }
        "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384" | "ECDHE-ECDSA-AES256-GCM-SHA384" => {
            CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
        }
        "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256" | "ECDHE-ECDSA-AES128-GCM-SHA256" => {
            CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
        }
        "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256" | "ECDHE-ECDSA-CHACHA20-POLY1305" => {
            CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256
        }
        "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384" | "ECDHE-RSA-AES256-GCM-SHA384" => {
            CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
        }
        "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256" | "ECDHE-RSA-AES128-GCM-SHA256" => {
            CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
        }
        "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256" | "ECDHE-RSA-CHACHA20-POLY1305" => {
            CipherSuite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256
        }
        _ => return None,
    })
}

/// Q-09: `notAfter` (unix epoch) of the first PEM certificate in `path`,
/// or `None` when it cannot be read/parsed. Used for status visibility.
pub fn pem_leaf_not_after_epoch(path: &Path) -> Option<u64> {
    let der = CertificateDer::pem_file_iter(path).ok()?.next()?.ok()?;
    let (_, cert) = x509_parser::parse_x509_certificate(der.as_ref()).ok()?;
    u64::try_from(cert.validity().not_after.timestamp()).ok()
}

fn load_certs(path: &Path) -> io::Result<Vec<CertificateDer<'static>>> {
    let certs = CertificateDer::pem_file_iter(path)
        .map_err(pem_io_error)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(pem_io_error)?;
    if certs.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("no CERTIFICATE blocks in {}", path.display()),
        ));
    }
    Ok(certs)
}

fn load_private_key(path: &Path) -> io::Result<PrivateKeyDer<'static>> {
    // Contract: PKCS#8 only (same as prior rustls-pemfile::pkcs8_private_keys).
    // Do not widen to PKCS#1/SEC1 without an explicit product contract change.
    let key = PrivatePkcs8KeyDer::from_pem_file(path).map_err(pem_io_error)?;
    Ok(PrivateKeyDer::from(key))
}

fn pem_io_error(err: rustls::pki_types::pem::Error) -> io::Error {
    match err {
        rustls::pki_types::pem::Error::Io(io_err) => io_err,
        other => io::Error::new(io::ErrorKind::InvalidData, other),
    }
}

#[cfg(test)]
#[allow(deprecated)] // Tests pin the pre-existing process-default ring builders.
mod tests {
    use super::*;
    use std::process::Command;

    /// Prefer OpenSSL 3 over Darwin LibreSSL. LibreSSL rejects `-traditional`
    /// and can emit cert material rustls rejects (`UnsupportedCertVersion`).
    fn openssl_bin() -> &'static str {
        for cand in [
            "/opt/homebrew/opt/openssl@3/bin/openssl",
            "/usr/local/opt/openssl@3/bin/openssl",
        ] {
            if Path::new(cand).is_file() {
                return cand;
            }
        }
        "openssl"
    }

    fn write_ephemeral_pkcs8_pair(dir: &Path) -> (PathBuf, PathBuf) {
        install_rustls_provider();
        let cert = dir.join("cert.pem");
        let key = dir.join("key.pem");
        let status = Command::new(openssl_bin())
            .args(["req", "-x509", "-newkey", "rsa:2048", "-keyout"])
            .arg(&key)
            .arg("-out")
            .arg(&cert)
            .args([
                "-days",
                "1",
                "-nodes",
                "-subj",
                "/CN=exyonq-p14v042-tls-test",
            ])
            .status()
            .expect("openssl available for ephemeral TLS fixtures");
        assert!(status.success(), "openssl ephemeral cert generation failed");
        (cert, key)
    }

    /// Ephemeral pair whose leaf carries the given `subjectAltName` — rustls
    /// ignores CN, so SNI tests need real SANs.
    fn write_ephemeral_pair_with_san(dir: &Path, stem: &str, san: &str) -> (PathBuf, PathBuf) {
        let cert = dir.join(format!("{stem}.pem"));
        let key = dir.join(format!("{stem}.key"));
        let status = Command::new(openssl_bin())
            .args(["req", "-x509", "-newkey", "rsa:2048", "-keyout"])
            .arg(&key)
            .arg("-out")
            .arg(&cert)
            .args(["-days", "1", "-nodes", "-subj", "/CN=exyonq-ng15-test"])
            .args(["-addext", &format!("subjectAltName={san}")])
            .args(["-addext", "basicConstraints=critical,CA:FALSE"])
            .status()
            .expect("openssl available for ephemeral TLS fixtures");
        assert!(status.success(), "openssl SAN cert generation failed");
        (cert, key)
    }

    /// Accepts any certificate — the point of the test is observing which cert
    /// the server picked, not client validation.
    #[derive(Debug)]
    struct AcceptAnyCert;

    impl rustls::client::danger::ServerCertVerifier for AcceptAnyCert {
        fn verify_server_cert(
            &self,
            _end_entity: &CertificateDer<'_>,
            _intermediates: &[CertificateDer<'_>],
            _server_name: &rustls::pki_types::ServerName<'_>,
            _ocsp_response: &[u8],
            _now: rustls::pki_types::UnixTime,
        ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
            Ok(rustls::client::danger::ServerCertVerified::assertion())
        }

        fn verify_tls12_signature(
            &self,
            _message: &[u8],
            _cert: &CertificateDer<'_>,
            _dss: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
        }

        fn verify_tls13_signature(
            &self,
            _message: &[u8],
            _cert: &CertificateDer<'_>,
            _dss: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
        }

        fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
            rustls::crypto::ring::default_provider()
                .signature_verification_algorithms
                .supported_schemes()
        }
    }

    /// Client → server rustls handshake over a real TCP socketpair; returns the
    /// leaf certificate the server selected for `sni`.
    fn handshake_leaf(server_config: Arc<ServerConfig>, sni: &str) -> CertificateDer<'static> {
        use rustls::pki_types::ServerName;
        use rustls::{ClientConfig, ClientConnection, ServerConnection, Stream};

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            let mut conn = ServerConnection::new(server_config).unwrap();
            let mut tls = Stream::new(&mut conn, &mut sock);
            // Drive the handshake to completion.
            std::io::Read::read(&mut tls, &mut [0u8; 8]).ok();
        });

        let client_config = Arc::new(
            ClientConfig::builder()
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(AcceptAnyCert))
                .with_no_client_auth(),
        );
        let name = ServerName::try_from(sni.to_string()).unwrap();
        let mut conn = ClientConnection::new(client_config, name).unwrap();
        let mut sock = std::net::TcpStream::connect(addr).unwrap();
        let mut tls = Stream::new(&mut conn, &mut sock);
        std::io::Write::write_all(&mut tls, b"ping").unwrap();
        let leaf = conn
            .peer_certificates()
            .and_then(|chain| chain.first().cloned())
            .expect("server presented a certificate");
        server.join().unwrap();
        leaf
    }

    fn leaf_der(path: &Path) -> CertificateDer<'static> {
        load_certs(path).unwrap().into_iter().next().unwrap()
    }

    #[test]
    fn sni_resolver_selects_certificate_by_server_name() {
        install_rustls_provider();
        let dir = tempfile::tempdir().unwrap();
        let (cert_a, key_a) =
            write_ephemeral_pair_with_san(dir.path(), "a", "DNS:a.test,DNS:www.a.test");
        let (cert_b, key_b) = write_ephemeral_pair_with_san(dir.path(), "b", "DNS:b.test");
        let (cert_w, key_w) = write_ephemeral_pair_with_san(dir.path(), "w", "DNS:*.wild.test");
        let certs = [
            SniCert {
                names: vec!["a.test".into(), "www.a.test".into()],
                cert_path: cert_a.clone(),
                key_path: key_a,
                ocsp_path: None,
            },
            SniCert {
                names: vec!["b.test".into()],
                cert_path: cert_b.clone(),
                key_path: key_b,
                ocsp_path: None,
            },
            SniCert {
                names: vec!["*.wild.test".into()],
                cert_path: cert_w.clone(),
                key_path: key_w,
                ocsp_path: None,
            },
        ];
        let config = Arc::new(
            load_rustls_config_multi(
                &certs,
                false,
                &TlsCryptoPolicy::default(),
                &[b"http/1.1"],
                None,
            )
            .expect("multi cert config"),
        );
        assert_eq!(
            handshake_leaf(Arc::clone(&config), "b.test"),
            leaf_der(&cert_b)
        );
        assert_eq!(
            handshake_leaf(Arc::clone(&config), "A.TEST"),
            leaf_der(&cert_a),
            "SNI match is case-insensitive"
        );
        assert_eq!(
            handshake_leaf(Arc::clone(&config), "www.a.test"),
            leaf_der(&cert_a)
        );
        // Wildcard server_name matches any subdomain (nginx suffix semantics).
        assert_eq!(
            handshake_leaf(Arc::clone(&config), "x.wild.test"),
            leaf_der(&cert_w)
        );
        // H-09: one wildcard label only; a.b.wild.test falls through to the
        // deterministic default certificate instead of *.wild.test.
        assert_eq!(
            handshake_leaf(Arc::clone(&config), "a.b.wild.test"),
            leaf_der(&cert_a)
        );
        // Unknown SNI falls back to the first configured certificate.
        assert_eq!(
            handshake_leaf(Arc::clone(&config), "unknown.test"),
            leaf_der(&cert_a)
        );
    }

    /// Returns `true` if the handshake completes, `false` if it is aborted
    /// (e.g. strict SNI `unrecognized_name` alert).
    fn handshake_completes(server_config: Arc<ServerConfig>, sni: &str) -> bool {
        use rustls::pki_types::ServerName;
        use rustls::{ClientConfig, ClientConnection, ServerConnection, Stream};

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            if let Ok((mut sock, _)) = listener.accept() {
                if let Ok(mut conn) = ServerConnection::new(server_config) {
                    let mut tls = Stream::new(&mut conn, &mut sock);
                    std::io::Read::read(&mut tls, &mut [0u8; 8]).ok();
                }
            }
        });
        let client_config = Arc::new(
            ClientConfig::builder()
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(AcceptAnyCert))
                .with_no_client_auth(),
        );
        let name = ServerName::try_from(sni.to_string()).unwrap();
        let mut conn = ClientConnection::new(client_config, name).unwrap();
        let ok = std::net::TcpStream::connect(addr)
            .map(|mut sock| {
                let mut tls = Stream::new(&mut conn, &mut sock);
                std::io::Write::write_all(&mut tls, b"ping").is_ok()
            })
            .unwrap_or(false);
        server.join().unwrap();
        ok
    }

    #[test]
    fn strict_sni_aborts_unknown_names_and_keeps_known() {
        install_rustls_provider();
        let dir = tempfile::tempdir().unwrap();
        let (cert_a, key_a) = write_ephemeral_pair_with_san(dir.path(), "a", "DNS:a.test");
        let (cert_b, key_b) = write_ephemeral_pair_with_san(dir.path(), "b", "DNS:b.test");
        let certs = [
            SniCert {
                names: vec!["a.test".into()],
                cert_path: cert_a,
                key_path: key_a,
                ocsp_path: None,
            },
            SniCert {
                names: vec!["b.test".into()],
                cert_path: cert_b,
                key_path: key_b,
                ocsp_path: None,
            },
        ];
        let strict = Arc::new(
            load_rustls_config_multi(
                &certs,
                true,
                &TlsCryptoPolicy::default(),
                &[b"http/1.1"],
                None,
            )
            .unwrap(),
        );
        assert!(handshake_completes(Arc::clone(&strict), "a.test"));
        assert!(handshake_completes(Arc::clone(&strict), "B.TEST"));
        assert!(
            !handshake_completes(Arc::clone(&strict), "unknown.test"),
            "strict_sni must abort handshakes with unmatched SNI"
        );
    }

    #[test]
    fn sni_multi_rejects_mismatched_cert_key_pair() {
        install_rustls_provider();
        let dir = tempfile::tempdir().unwrap();
        let (_cert_a, key_a) = write_ephemeral_pair_with_san(dir.path(), "a", "DNS:a.test");
        let (cert_b, _key_b) = write_ephemeral_pair_with_san(dir.path(), "b", "DNS:b.test");
        let swapped = [SniCert {
            names: vec!["a.test".into()],
            cert_path: cert_b,
            key_path: key_a,
            ocsp_path: None,
        }];
        assert_eq!(
            load_rustls_config_multi(&swapped, false, &TlsCryptoPolicy::default(), &[b"h2"], None)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
    }

    #[test]
    fn sni_multi_rejects_duplicate_names_and_empty_input() {
        install_rustls_provider();
        let dir = tempfile::tempdir().unwrap();
        let (cert_a, key_a) =
            write_ephemeral_pair_with_san(dir.path(), "a", "DNS:a.test,DNS:www.a.test");
        let (cert_b, key_b) = write_ephemeral_pair_with_san(dir.path(), "b", "DNS:b.test");
        let dup = [
            SniCert {
                names: vec!["dup.test".into()],
                cert_path: cert_a,
                key_path: key_a,
                ocsp_path: None,
            },
            SniCert {
                names: vec!["DUP.test".into()],
                cert_path: cert_b,
                key_path: key_b,
                ocsp_path: None,
            },
        ];
        assert_eq!(
            load_rustls_config_multi(&dup, false, &TlsCryptoPolicy::default(), &[b"h2"], None)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(
            load_rustls_config_multi(&[], false, &TlsCryptoPolicy::default(), &[b"h2"], None)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
    }

    #[test]
    fn sni_multi_single_cert_matches_historical_path() {
        install_rustls_provider();
        let dir = tempfile::tempdir().unwrap();
        let (cert, key) = write_ephemeral_pkcs8_pair(dir.path());
        let single = [SniCert {
            names: Vec::new(),
            cert_path: cert,
            key_path: key,
            ocsp_path: None,
        }];
        let cfg =
            load_rustls_config_multi(&single, false, &TlsCryptoPolicy::default(), &[b"h2"], None)
                .unwrap();
        assert_eq!(cfg.alpn_protocols, [b"h2".to_vec()]);
    }

    #[test]
    fn rejects_missing_private_key() {
        let dir = tempfile::tempdir().unwrap();
        let cert = dir.path().join("cert.pem");
        let key = dir.path().join("key.pem");
        std::fs::write(&cert, b"not a cert").unwrap();
        let err = load_rustls_config(
            &TlsSettings {
                cert_path: cert,
                key_path: key,
            },
            &[b"h2"],
            None,
        )
        .unwrap_err();
        assert!(
            matches!(
                err.kind(),
                io::ErrorKind::InvalidData | io::ErrorKind::NotFound
            ),
            "unexpected error kind: {:?}",
            err.kind()
        );
    }

    #[test]
    fn loads_ephemeral_pkcs8_cert_and_key() {
        let dir = tempfile::tempdir().unwrap();
        let (cert, key) = write_ephemeral_pkcs8_pair(dir.path());
        let cfg = load_rustls_config(
            &TlsSettings {
                cert_path: cert,
                key_path: key,
            },
            &[b"h2", b"http/1.1"],
            None,
        )
        .expect("valid PKCS#8 pair must load");
        assert_eq!(cfg.alpn_protocols, [b"h2".to_vec(), b"http/1.1".to_vec()]);
    }

    #[test]
    fn rejects_empty_key_file() {
        let dir = tempfile::tempdir().unwrap();
        let (cert, _) = write_ephemeral_pkcs8_pair(dir.path());
        let empty_key = dir.path().join("empty-key.pem");
        std::fs::write(&empty_key, b"").unwrap();
        let err = load_private_key(&empty_key).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        let _ = load_certs(&cert).expect("cert still readable");
    }

    #[test]
    fn rejects_truncated_pem() {
        let dir = tempfile::tempdir().unwrap();
        let truncated = dir.path().join("trunc.pem");
        // Missing END marker must fail closed.
        std::fs::write(&truncated, b"-----BEGIN CERTIFICATE-----\nMIIB\n").unwrap();
        assert!(load_certs(&truncated).is_err());
    }

    #[test]
    fn rejects_pkcs1_rsa_private_key_without_contract_widening() {
        let dir = tempfile::tempdir().unwrap();
        let (cert, pkcs8_key) = write_ephemeral_pkcs8_pair(dir.path());
        let pkcs1 = dir.path().join("pkcs1.pem");
        let status = Command::new(openssl_bin())
            .args(["rsa", "-in"])
            .arg(&pkcs8_key)
            .args(["-traditional", "-out"])
            .arg(&pkcs1)
            .status()
            .expect("openssl rsa");
        assert!(
            status.success(),
            "openssl rsa -traditional failed (need OpenSSL 3+, not LibreSSL)"
        );
        let err = load_private_key(&pkcs1).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        // Cert chain still loads independently.
        assert!(!load_certs(&cert).unwrap().is_empty());
    }

    #[test]
    fn shared_acceptor_clear_and_snapshot() {
        let acceptor = SharedTlsAcceptor::new();
        assert!(acceptor.snapshot().is_none());
        acceptor.clear();
        assert!(acceptor.snapshot().is_none());
    }

    /// NG-14: one client handshake against a fresh listener; returns the
    /// negotiated `HandshakeKind`. The server reads the client flight, then
    /// sends one app-data byte so the client fully processes post-handshake
    /// messages (TLS 1.3 NewSessionTicket).
    fn negotiated_kind(
        server_config: Arc<ServerConfig>,
        client_config: Arc<rustls::ClientConfig>,
        sni: &str,
    ) -> rustls::HandshakeKind {
        use rustls::pki_types::ServerName;
        use rustls::{ClientConnection, ServerConnection, Stream};

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            let mut conn = ServerConnection::new(server_config).unwrap();
            let mut tls = Stream::new(&mut conn, &mut sock);
            std::io::Read::read(&mut tls, &mut [0u8; 8]).ok();
            std::io::Write::write_all(&mut tls, b"p").ok();
        });
        let name = ServerName::try_from(sni.to_string()).unwrap();
        let mut conn = ClientConnection::new(client_config, name).unwrap();
        let mut sock = std::net::TcpStream::connect(addr).unwrap();
        let kind = {
            let mut tls = Stream::new(&mut conn, &mut sock);
            std::io::Write::write_all(&mut tls, b"ping").unwrap();
            std::io::Read::read(&mut tls, &mut [0u8; 1]).ok();
            conn.handshake_kind()
        };
        server.join().unwrap();
        kind.expect("handshake completed")
    }

    fn any_cert_client() -> Arc<rustls::ClientConfig> {
        use rustls::ClientConfig;
        Arc::new(
            ClientConfig::builder()
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(AcceptAnyCert))
                .with_no_client_auth(),
        )
    }

    /// NG-14: stateful session IDs and stateless tickets both resume against a
    /// *second* ServerConfig built from the same TlsSessionCache — i.e.
    /// resumption survives acceptor rebuilds (reload).
    #[test]
    fn session_state_resumes_across_acceptor_rebuild() {
        install_rustls_provider();
        let dir = tempfile::tempdir().unwrap();
        let (cert, key) = write_ephemeral_pkcs8_pair(dir.path());
        let cache = TlsSessionCache::default();
        let settings = TlsSettings {
            cert_path: cert,
            key_path: key,
        };
        let build = || {
            Arc::new(
                load_rustls_config(&settings, &[b"http/1.1"], Some(&cache)).expect("server config"),
            )
        };
        let first = build();
        let reloaded = build(); // same cache, new config — stands in for a reload

        // TLS 1.3: resumption via the shared rotating ticketer.
        let client = any_cert_client();
        assert_eq!(
            negotiated_kind(Arc::clone(&first), Arc::clone(&client), "a.test"),
            rustls::HandshakeKind::Full
        );
        assert_eq!(
            negotiated_kind(Arc::clone(&reloaded), client, "a.test"),
            rustls::HandshakeKind::Resumed,
            "TLS 1.3 ticket resumption must survive acceptor rebuild"
        );

        // TLS 1.2: resumption via the shared session-ID store.
        let client12 = Arc::new(
            rustls::ClientConfig::builder_with_protocol_versions(&[&rustls::version::TLS12])
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(AcceptAnyCert))
                .with_no_client_auth(),
        );
        assert_eq!(
            negotiated_kind(Arc::clone(&first), Arc::clone(&client12), "a.test"),
            rustls::HandshakeKind::Full
        );
        assert_eq!(
            negotiated_kind(Arc::clone(&reloaded), client12, "a.test"),
            rustls::HandshakeKind::Resumed,
            "TLS 1.2 session-ID resumption must survive acceptor rebuild"
        );
    }

    /// NG-12: one handshake with an explicit client config; returns the
    /// negotiated `(version, cipher_suite)` or `None` when the handshake
    /// fails (e.g. version or suite filtered out by the server policy).
    fn negotiated_params(
        server_config: Arc<ServerConfig>,
        client_config: Arc<rustls::ClientConfig>,
        sni: &str,
    ) -> Option<(rustls::ProtocolVersion, CipherSuite)> {
        use rustls::pki_types::ServerName;
        use rustls::{ClientConnection, ServerConnection, Stream};

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            if let Ok((mut sock, _)) = listener.accept() {
                if let Ok(mut conn) = ServerConnection::new(server_config) {
                    let mut tls = Stream::new(&mut conn, &mut sock);
                    std::io::Read::read(&mut tls, &mut [0u8; 8]).ok();
                }
            }
        });
        let name = ServerName::try_from(sni.to_string()).unwrap();
        let mut conn = ClientConnection::new(client_config, name).unwrap();
        let result = std::net::TcpStream::connect(addr)
            .ok()
            .and_then(|mut sock| {
                let mut tls = Stream::new(&mut conn, &mut sock);
                std::io::Write::write_all(&mut tls, b"ping").ok()?;
                Some((
                    conn.protocol_version()?,
                    conn.negotiated_cipher_suite()?.suite(),
                ))
            });
        server.join().unwrap();
        result
    }

    /// NG-12: `TlsCryptoPolicy` restricts the negotiated protocol version,
    /// cipher suite and key-exchange group; a TLS 1.2-only client is refused.
    #[test]
    fn ng12_crypto_policy_restricts_version_and_suite() {
        install_rustls_provider();
        let dir = tempfile::tempdir().unwrap();
        let (cert, key) = write_ephemeral_pkcs8_pair(dir.path());
        let certs = [SniCert {
            names: vec!["a.test".into()],
            cert_path: cert,
            key_path: key,
            ocsp_path: None,
        }];
        let crypto = TlsCryptoPolicy {
            protocols: vec!["TLSv1.3".into()],
            ciphers: vec!["TLS13_CHACHA20_POLY1305_SHA256".into()],
            curves: vec!["X25519".into()],
            client_auth: None,
            ..Default::default()
        };
        let config = Arc::new(
            load_rustls_config_multi(&certs, false, &crypto, &[b"http/1.1"], None)
                .expect("crypto policy config"),
        );

        let client12 = Arc::new(
            rustls::ClientConfig::builder_with_protocol_versions(&[&rustls::version::TLS12])
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(AcceptAnyCert))
                .with_no_client_auth(),
        );
        assert_eq!(
            negotiated_params(Arc::clone(&config), client12, "a.test"),
            None,
            "TLS 1.2 client must fail against a TLSv1.3-only policy"
        );

        assert_eq!(
            negotiated_params(Arc::clone(&config), any_cert_client(), "a.test"),
            Some((
                rustls::ProtocolVersion::TLSv1_3,
                CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
            )),
            "TLS 1.3 client must negotiate exactly the pinned suite"
        );
    }

    /// NG-13: a stapled DER OCSP response lands in the CertifiedKey and the
    /// handshake still completes; missing/empty files fail closed.
    #[test]
    fn ng13_ocsp_stapling_loads_and_fails_closed() {
        install_rustls_provider();
        let dir = tempfile::tempdir().unwrap();
        let (cert, key) = write_ephemeral_pkcs8_pair(dir.path());
        let ocsp = dir.path().join("ocsp.der");
        std::fs::write(&ocsp, b"\x30\x03\x0a\x01\x00").unwrap();
        let entry = SniCert {
            names: vec!["a.test".into()],
            cert_path: cert.clone(),
            key_path: key.clone(),
            ocsp_path: Some(ocsp.clone()),
        };
        let loaded = load_certified_key(0, &entry).expect("certified key with ocsp");
        assert_eq!(loaded.ocsp.as_deref(), Some(&b"\x30\x03\x0a\x01\x00"[..]));

        let certs = [entry];
        let config = Arc::new(
            load_rustls_config_multi(
                &certs,
                false,
                &TlsCryptoPolicy::default(),
                &[b"http/1.1"],
                None,
            )
            .unwrap(),
        );
        assert!(handshake_completes(config, "a.test"));

        let missing = SniCert {
            names: vec![],
            cert_path: cert.clone(),
            key_path: key.clone(),
            ocsp_path: Some(dir.path().join("gone.der")),
        };
        assert!(load_certified_key(0, &missing).is_err());
        let empty_path = dir.path().join("empty.der");
        std::fs::write(&empty_path, b"").unwrap();
        let empty = SniCert {
            ocsp_path: Some(empty_path),
            ..missing
        };
        assert_eq!(
            load_certified_key(0, &empty).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }

    /// AP-02/F1: a single cert with no `server_name` must not bypass strict
    /// SNI through the single-cert shortcut — the resolver path applies.
    #[test]
    fn strict_sni_single_unnamed_cert_rejects_all_sni() {
        install_rustls_provider();
        let dir = tempfile::tempdir().unwrap();
        let (cert, key) = write_ephemeral_pkcs8_pair(dir.path());
        let certs = [SniCert {
            names: vec![],
            cert_path: cert,
            key_path: key,
            ocsp_path: None,
        }];
        let strict = Arc::new(
            load_rustls_config_multi(
                &certs,
                true,
                &TlsCryptoPolicy::default(),
                &[b"http/1.1"],
                None,
            )
            .unwrap(),
        );
        assert!(
            !handshake_completes(strict, "anything.test"),
            "strict_sni with no configured names must reject every SNI"
        );
    }

    /// NG-12: unknown tokens and policies that leave no usable suite for the
    /// enabled versions fail closed at acceptor build time.
    #[test]
    fn ng12_crypto_policy_fails_closed() {
        install_rustls_provider();
        let dir = tempfile::tempdir().unwrap();
        let (cert, key) = write_ephemeral_pkcs8_pair(dir.path());
        let certs = [SniCert {
            names: vec!["a.test".into()],
            cert_path: cert,
            key_path: key,
            ocsp_path: None,
        }];
        let build = |crypto: TlsCryptoPolicy| {
            load_rustls_config_multi(&certs, false, &crypto, &[b"http/1.1"], None)
        };
        for crypto in [
            TlsCryptoPolicy {
                protocols: vec!["TLSv1.1".into()],
                ..Default::default()
            },
            TlsCryptoPolicy {
                ciphers: vec!["DES-CBC3-SHA".into()],
                ..Default::default()
            },
            TlsCryptoPolicy {
                curves: vec!["x448".into()],
                ..Default::default()
            },
            // TLS 1.3 only + a TLS 1.2-only suite: zero usable suites.
            TlsCryptoPolicy {
                protocols: vec!["TLSv1.3".into()],
                ciphers: vec!["ECDHE-RSA-AES256-GCM-SHA384".into()],
                ..Default::default()
            },
        ] {
            assert_eq!(
                build(crypto).unwrap_err().kind(),
                io::ErrorKind::InvalidInput
            );
        }
    }

    fn handshake_with_alpn(
        server_config: Arc<ServerConfig>,
        client_config: Arc<rustls::ClientConfig>,
        sni: &str,
    ) -> bool {
        use rustls::pki_types::ServerName;
        use rustls::{ClientConnection, ServerConnection, Stream};

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            let _ = sock.set_read_timeout(Some(std::time::Duration::from_secs(2)));
            let _ = sock.set_write_timeout(Some(std::time::Duration::from_secs(2)));
            let mut conn = ServerConnection::new(server_config).unwrap();
            let mut tls = Stream::new(&mut conn, &mut sock);
            let _ = std::io::Read::read(&mut tls, &mut [0u8; 8]);
            let _ = std::io::Write::write_all(&mut tls, b"p");
        });
        let name = ServerName::try_from(sni.to_string()).unwrap();
        let mut conn = ClientConnection::new(client_config, name).unwrap();
        let mut sock = std::net::TcpStream::connect(addr).unwrap();
        let _ = sock.set_read_timeout(Some(std::time::Duration::from_secs(2)));
        let _ = sock.set_write_timeout(Some(std::time::Duration::from_secs(2)));
        let result = {
            let mut tls = Stream::new(&mut conn, &mut sock);
            std::io::Write::write_all(&mut tls, b"ping")
                .and_then(|()| std::io::Read::read_exact(&mut tls, &mut [0u8; 1]))
        };
        let _ = sock.shutdown(std::net::Shutdown::Both);
        server.join().unwrap();
        result.is_ok()
    }

    fn client_with_alpn(protocols: &[&[u8]]) -> Arc<rustls::ClientConfig> {
        use rustls::ClientConfig;
        let mut config = ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAnyCert))
            .with_no_client_auth();
        config.alpn_protocols = protocols.iter().map(|p| p.to_vec()).collect();
        Arc::new(config)
    }

    /// F-09: `acme-tls/1` selects the ephemeral challenge certificate and a
    /// normal handshake cannot use the challenge-only acceptor.
    #[test]
    fn f09_acme_alpn_store_serves_only_the_challenge_identity() {
        install_rustls_provider();
        let dir = tempfile::tempdir().unwrap();
        let (cert_path, key_path) = write_ephemeral_pkcs8_pair(dir.path());
        let cert_pem = std::fs::read_to_string(cert_path).unwrap();
        let key_pem = std::fs::read_to_string(key_path).unwrap();
        let store = AcmeTlsAlpnStore::new();
        store
            .set_pem("exyonq.test", &cert_pem, &key_pem)
            .expect("challenge pair");
        assert!(
            store.get("exyonq.test").is_some(),
            "challenge name is stored"
        );
        assert!(
            store.set_pem("*.exyonq.test", &cert_pem, &key_pem).is_err(),
            "wildcard challenge identifiers are rejected"
        );

        let server = Arc::new(
            load_rustls_config_multi_inner(
                &[],
                false,
                &TlsCryptoPolicy::default(),
                &[b"acme-tls/1"],
                None,
                Some(store.clone()),
            )
            .expect("challenge-only config"),
        );
        assert!(
            handshake_with_alpn(
                Arc::clone(&server),
                client_with_alpn(&[b"acme-tls/1"]),
                "exyonq.test"
            ),
            "acme-tls/1 must reach the challenge certificate"
        );
        assert!(
            !handshake_with_alpn(server, client_with_alpn(&[b"http/1.1"]), "exyonq.test"),
            "a normal ALPN must not use the challenge certificate"
        );

        store.remove("exyonq.test");
        assert!(
            store.get("exyonq.test").is_none(),
            "removed challenge is gone"
        );
    }

    #[test]
    fn f08_client_verifier_fails_closed_without_ca() {
        let policy = ClientAuthPolicy {
            ca_path: std::path::PathBuf::from("/nonexistent/f08-client-ca.pem"),
            crl_path: None,
        };
        assert!(client_verifier(&policy).is_err());
    }
    // -- #132: PQ policy, hybrid negotiation and session binding ----------

    fn hybrid_crypto(mode: &str) -> TlsCryptoPolicy {
        TlsCryptoPolicy {
            protocols: if mode == "require" {
                vec!["TLSv1.3".into()]
            } else {
                Vec::new()
            },
            pqc: mode.to_string(),
            groups: if mode == "prefer" {
                vec![
                    "X25519MLKEM768".into(),
                    "X25519".into(),
                    "secp256r1".into(),
                    "secp384r1".into(),
                ]
            } else if mode == "require" {
                vec!["X25519MLKEM768".into()]
            } else {
                vec!["X25519".into(), "secp256r1".into(), "secp384r1".into()]
            },
            ..Default::default()
        }
    }

    fn hybrid_server_config(crypto: &TlsCryptoPolicy) -> (Arc<ServerConfig>, tempfile::TempDir) {
        install_rustls_provider();
        let dir = tempfile::tempdir().unwrap();
        let (cert, key) = write_ephemeral_pkcs8_pair(dir.path());
        let certs = [SniCert {
            names: vec!["a.test".into()],
            cert_path: cert,
            key_path: key,
            ocsp_path: None,
        }];
        let config = load_rustls_config_multi(&certs, false, crypto, &[b"http/1.1"], None)
            .expect("hybrid server config");
        (Arc::new(config), dir)
    }

    fn hybrid_client(
        kx: Vec<&'static dyn rustls::crypto::SupportedKxGroup>,
    ) -> Arc<rustls::ClientConfig> {
        let mut provider = rustls::crypto::aws_lc_rs::default_provider();
        provider.kx_groups = kx;
        Arc::new(
            rustls::ClientConfig::builder_with_provider(Arc::new(provider))
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(AcceptAnyCert))
                .with_no_client_auth(),
        )
    }

    /// One real TLS 1.3 handshake; returns the server-side handshake facts.
    fn server_handshake_info(
        server_config: Arc<ServerConfig>,
        client_config: Arc<rustls::ClientConfig>,
        sni: &str,
    ) -> Option<TlsHandshakeInfo> {
        use rustls::pki_types::ServerName;
        use rustls::{ClientConnection, ServerConnection, Stream};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut sock, _) = listener.accept().ok()?;
            let mut conn = ServerConnection::new(server_config).ok()?;
            {
                let mut tls = Stream::new(&mut conn, &mut sock);
                std::io::Read::read(&mut tls, &mut [0u8; 8]).ok();
            }
            Some(handshake_info(&conn))
        });
        let name = ServerName::try_from(sni.to_string()).unwrap();
        let mut conn = ClientConnection::new(client_config, name).unwrap();
        let mut sock = std::net::TcpStream::connect(addr).ok()?;
        let mut tls = Stream::new(&mut conn, &mut sock);
        std::io::Write::write_all(&mut tls, b"ping").ok()?;
        server.join().ok()?
    }

    #[test]
    fn tls132_prefer_enables_hybrid_group_and_negotiates_it() {
        let crypto = hybrid_crypto("prefer");
        let (config, _dir) = hybrid_server_config(&crypto);
        let names: Vec<_> = config
            .crypto_provider()
            .kx_groups
            .iter()
            .map(|g| g.name())
            .collect();
        assert_eq!(
            names,
            vec![
                NamedGroup::X25519MLKEM768,
                NamedGroup::X25519,
                NamedGroup::secp256r1,
                NamedGroup::secp384r1,
            ],
            "configured order must be preserved in provider kx_groups"
        );
        let client = hybrid_client(vec![
            rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768,
            rustls::crypto::aws_lc_rs::kx_group::X25519,
        ]);
        let info = server_handshake_info(Arc::clone(&config), client, "a.test").expect("handshake");
        assert_eq!(info.group, "X25519MLKEM768");
        assert_eq!(info.pq, Some(true));
        assert_eq!(info.version, "TLSv1.3");
    }

    #[test]
    fn tls132_explicit_groups_keep_client_offer_order() {
        let crypto = TlsCryptoPolicy {
            protocols: vec!["TLSv1.3".into()],
            pqc: "off".into(),
            groups: vec!["X25519".into(), "secp384r1".into()],
            ..Default::default()
        };
        let (config, _dir) = hybrid_server_config(&crypto);

        let client = hybrid_client(vec![
            rustls::crypto::aws_lc_rs::kx_group::SECP384R1,
            rustls::crypto::aws_lc_rs::kx_group::X25519,
        ]);
        let info = server_handshake_info(Arc::clone(&config), client, "a.test").expect("handshake");
        assert_eq!(info.group, "secp384r1");

        let client = hybrid_client(vec![
            rustls::crypto::aws_lc_rs::kx_group::X25519,
            rustls::crypto::aws_lc_rs::kx_group::SECP384R1,
        ]);
        let info = server_handshake_info(Arc::clone(&config), client, "a.test").expect("handshake");
        assert_eq!(info.group, "X25519");
    }

    #[test]
    fn tls132_require_rejects_classic_only_client() {
        let crypto = hybrid_crypto("require");
        let (config, _dir) = hybrid_server_config(&crypto);
        let classic = hybrid_client(vec![rustls::crypto::aws_lc_rs::kx_group::X25519]);
        assert!(
            server_handshake_info(Arc::clone(&config), classic, "a.test").is_none(),
            "a classic-only client must fail under require"
        );
        let hybrid = hybrid_client(vec![rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768]);
        let info = server_handshake_info(config, hybrid, "a.test").expect("hybrid handshake");
        assert_eq!(info.group, "X25519MLKEM768");
        assert_eq!(info.pq, Some(true));
    }

    #[test]
    fn tls132_off_rejects_hybrid_only_client() {
        let crypto = hybrid_crypto("off");
        let (config, _dir) = hybrid_server_config(&crypto);
        let hybrid_only = hybrid_client(vec![rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768]);
        assert!(
            server_handshake_info(config, hybrid_only, "a.test").is_none(),
            "a hybrid-only client must fail under off"
        );
    }

    #[test]
    fn tls132_runtime_fails_closed_on_incoherent_policy() {
        let dir = tempfile::tempdir().unwrap();
        let (cert, key) = write_ephemeral_pkcs8_pair(dir.path());
        let certs = [SniCert {
            names: vec!["a.test".into()],
            cert_path: cert,
            key_path: key,
            ocsp_path: None,
        }];
        // require + TLS 1.2 must be rejected by the runtime even if a caller
        // bypasses config validation.
        let bad = TlsCryptoPolicy {
            pqc: "require".into(),
            groups: vec!["X25519MLKEM768".into()],
            ..Default::default()
        };
        let err = load_rustls_config_multi(&certs, false, &bad, &[b"http/1.1"], None).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        // off + hybrid group is incoherent.
        let bad = TlsCryptoPolicy {
            pqc: "off".into(),
            groups: vec!["X25519MLKEM768".into()],
            protocols: vec!["TLSv1.3".into()],
            ..Default::default()
        };
        assert!(load_rustls_config_multi(&certs, false, &bad, &[b"http/1.1"], None).is_err());
        // P-521 is implemented by the OpenSSL provider when the feature is on;
        // a build without it fails closed with the backend named.
        let p521 = TlsCryptoPolicy {
            pqc: "prefer".into(),
            groups: vec!["X25519MLKEM768".into(), "secp521r1".into()],
            protocols: vec!["TLSv1.3".into()],
            ..Default::default()
        };
        #[cfg(feature = "tls-openssl")]
        assert!(load_rustls_config_multi(&certs, false, &p521, &[b"http/1.1"], None).is_ok());
        #[cfg(not(feature = "tls-openssl"))]
        {
            let err =
                load_rustls_config_multi(&certs, false, &p521, &[b"http/1.1"], None).unwrap_err();
            assert!(err.to_string().contains("no OpenSSL-backed"), "{err}");
        }
        // A group no backend implements is named, not replaced.
        let bad = TlsCryptoPolicy {
            pqc: "prefer".into(),
            groups: vec!["X25519MLKEM768".into(), "x448".into()],
            protocols: vec!["TLSv1.3".into()],
            ..Default::default()
        };
        let err = load_rustls_config_multi(&certs, false, &bad, &[b"http/1.1"], None).unwrap_err();
        assert!(err.to_string().contains("x448"), "{err}");
    }

    #[test]
    fn tls132_split_prefer_keeps_hybrid_and_classic_policies() {
        let crypto = hybrid_crypto("prefer");
        let (primary, hybrid, ids, require_hybrid) =
            split_acceptor_policies(&crypto).expect("prefer splits");
        assert_eq!(primary.pqc, "off");
        assert_eq!(primary.groups, vec!["X25519", "secp256r1", "secp384r1"]);
        let hybrid = hybrid.expect("prefer has a hybrid acceptor");
        assert_eq!(hybrid.pqc, "require");
        assert_eq!(hybrid.groups, vec!["X25519MLKEM768"]);
        assert_eq!(hybrid.protocols, vec!["TLSv1.3"]);
        assert_eq!(
            ids,
            vec![exyonq_module_api::tls_runtime::TLS_GROUP_ID_X25519_MLKEM768]
        );
        assert!(!require_hybrid);
    }

    #[test]
    fn tls132_split_require_checks_the_negotiated_group() {
        let crypto = hybrid_crypto("require");
        let (primary, hybrid, ids, require_hybrid) =
            split_acceptor_policies(&crypto).expect("require splits");
        assert_eq!(primary.pqc, "require");
        assert!(hybrid.is_none(), "require has no classic fallback acceptor");
        assert!(ids.is_empty());
        assert!(
            require_hybrid,
            "the accept path must verify the negotiated group"
        );
    }

    #[test]
    fn tls132_split_legacy_is_a_single_acceptor() {
        let crypto = TlsCryptoPolicy::default();
        let (primary, hybrid, ids, require_hybrid) =
            split_acceptor_policies(&crypto).expect("legacy splits");
        assert_eq!(primary.pqc, crypto.pqc);
        assert!(primary.groups.is_empty());
        assert!(hybrid.is_none());
        assert!(ids.is_empty());
        assert!(!require_hybrid);
    }

    #[test]
    fn tls132_split_explicit_groups_preserve_order() {
        let crypto = TlsCryptoPolicy {
            groups: vec![
                "SecP256r1MLKEM768".into(),
                "X25519MLKEM768".into(),
                "X25519".into(),
            ],
            ..Default::default()
        };
        let (primary, hybrid, ids, require_hybrid) =
            split_acceptor_policies(&crypto).expect("custom prefer splits");
        assert_eq!(primary.groups, vec!["X25519"]);
        let hybrid = hybrid.expect("hybrid acceptor");
        assert_eq!(
            hybrid.groups,
            vec!["SecP256r1MLKEM768", "X25519MLKEM768"],
            "configured hybrid order is kept"
        );
        assert_eq!(
            ids,
            vec![
                exyonq_module_api::tls_runtime::TLS_GROUP_ID_SECP256R1_MLKEM768,
                exyonq_module_api::tls_runtime::TLS_GROUP_ID_X25519_MLKEM768
            ]
        );
        assert!(!require_hybrid);
    }

    #[test]
    fn tls132_session_buckets_are_bound_to_the_derived_policy() {
        let (fallback, hybrid, _, _) =
            split_acceptor_policies(&hybrid_crypto("prefer")).expect("prefer splits");
        let hybrid = hybrid.expect("hybrid policy");
        let require = hybrid_crypto("require");
        assert_ne!(
            hybrid.session_key(),
            require.session_key(),
            "a prefer-hybrid ticket must not be reused under require"
        );
        assert_ne!(
            fallback.session_key(),
            hybrid.session_key(),
            "classic fallback and hybrid sessions need different ticket keys"
        );
        assert_ne!(
            fallback.session_key(),
            TlsCryptoPolicy {
                pqc: "off".into(),
                groups: fallback.groups.clone(),
                ..Default::default()
            }
            .session_key(),
            "a prefer-fallback ticket must not be reused under an explicit off policy"
        );
    }

    #[test]
    fn tls132_session_state_is_bound_to_policy() {
        install_rustls_provider();
        let cache = TlsSessionCache::new(8);
        let prefer = cache.bucket("pqc=prefer");
        let require = cache.bucket("pqc=require");
        assert!(
            !Arc::ptr_eq(&prefer.inner, &require.inner),
            "a policy change must not share the session store"
        );
        let same = cache.bucket("pqc=prefer");
        assert!(Arc::ptr_eq(&prefer.inner, &same.inner));
        let prefer_ticketer = prefer.ticketer.as_ref().map(Arc::as_ptr);
        let require_ticketer = require.ticketer.as_ref().map(Arc::as_ptr);
        assert_ne!(
            prefer_ticketer, require_ticketer,
            "a policy change must rotate the ticket key"
        );
        assert_eq!(cache.buckets.lock().unwrap().len(), 2);
    }
}
