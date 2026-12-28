/*
 * Copyright 2026 Antonio Cantallops Alba
 * Licensed under the Apache License, Version 2.0.
 */
//! ADM-02/ADM-03: token verifier store and RBAC identities.
//!
//! Tokens are high-entropy (`exq_sk_v2_` + 32 random bytes). The server stores
//! only an HMAC-SHA-256 verifier keyed by a separate 32-byte file; the secret
//! itself is returned exactly once on create/rotate. The key file and the
//! verifier store are owner-only (0600). Losing the key fails verification
//! closed instead of silently minting a new authority.
//!
//! The legacy v1 token/config-file path remains supported for one release and
//! maps to viewer/operator, never to `admin`.

use crate::error::CtrlError;
use crate::types::{TokenCreate, TokenSecret, TokenView};
use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

pub const TOKEN_PREFIX: &str = "exq_sk_v2_";
const STORE_FILE: &str = "control-api-tokens.json";
const KEY_FILE: &str = "control-api-token-key";
const BOOTSTRAP_FILE: &str = "control-api-bootstrap-token";
const STORE_VERSION: u32 = 1;
const MIN_TOKEN_LEN: usize = 32;

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    Viewer,
    Operator,
    Admin,
}

impl Role {
    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "viewer" => Some(Self::Viewer),
            "operator" => Some(Self::Operator),
            "admin" => Some(Self::Admin),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Viewer => "viewer",
            Self::Operator => "operator",
            Self::Admin => "admin",
        }
    }

    pub fn allows(self, scope: Scope) -> bool {
        match self {
            Self::Viewer => scope == Scope::Read,
            Self::Operator => matches!(scope, Scope::Read | Scope::Write),
            Self::Admin => true,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scope {
    Read,
    Write,
    Admin,
}

/// Verified caller attached to one request. Built only from a validated token
/// or a verified legacy credential; no client header can spoof it.
#[derive(Debug, Clone)]
pub struct Identity {
    pub id: String,
    pub name: String,
    pub role: Role,
    pub scopes: Vec<String>,
    pub resources: Vec<String>,
    pub legacy: bool,
}

impl Identity {
    pub fn allows(&self, scope: Scope) -> bool {
        self.role.allows(scope) && self.scopes.iter().any(|s| s == scope_name(scope))
    }

    /// Explicit global grant, used by operations whose payload is the whole
    /// configuration (backups). Admin role is still required separately; a
    /// resource-scoped admin must not read or restore another operator's
    /// global configuration by virtue of the role alone.
    pub fn allows_global_grant(&self) -> bool {
        self.resources.iter().any(|r| r == "*" || r == "global")
    }

    pub fn allows_resource(&self, resource: &str) -> bool {
        // Role alone must not widen an object grant. A default admin token has
        // `*`; a resource-scoped admin is intentionally limited to it.
        self.resources
            .iter()
            .any(|r| r == "*" || r == resource || r == "vhost:*" && resource.starts_with("vhost:"))
    }
}

pub fn scope_name(scope: Scope) -> &'static str {
    match scope {
        Scope::Read => "read",
        Scope::Write => "write",
        Scope::Admin => "admin",
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct TokenRecord {
    id: String,
    name: String,
    role: Role,
    scopes: Vec<String>,
    resources: Vec<String>,
    created_at: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    expires_at: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    revoked_at: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    last_used_at: Option<u64>,
    /// Hex HMAC-SHA-256 over the exact presented token.
    verifier: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct TokenDb {
    #[serde(default = "store_version")]
    version: u32,
    #[serde(default)]
    records: Vec<TokenRecord>,
}

impl Default for TokenDb {
    fn default() -> Self {
        Self {
            version: STORE_VERSION,
            records: Vec::new(),
        }
    }
}

fn store_version() -> u32 {
    STORE_VERSION
}

pub struct TokenStore {
    dir: PathBuf,
    db_path: PathBuf,
    key: [u8; 32],
    db: Mutex<TokenDb>,
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn io_err(context: &str, err: std::io::Error) -> CtrlError {
    CtrlError::State(format!("{context}: {err}"))
}

fn read_key(path: &Path) -> Result<[u8; 32], CtrlError> {
    let metadata = fs::metadata(path).map_err(|_| {
        CtrlError::State(format!(
            "control-api token key {} is missing; tokens fail closed (restore the key or re-bootstrap)",
            path.display()
        ))
    })?;
    if metadata.permissions().mode() & 0o077 != 0 || metadata.len() != 32 {
        return Err(CtrlError::State(format!(
            "control-api token key {} must be a 32-byte 0600 file",
            path.display()
        )));
    }
    let mut key = [0u8; 32];
    let mut file = fs::File::open(path).map_err(|err| io_err("open token key", err))?;
    file.read_exact(&mut key)
        .map_err(|err| io_err("read token key", err))?;
    Ok(key)
}

fn write_private(path: &Path, bytes: &[u8]) -> Result<(), CtrlError> {
    let tmp = path.with_extension(format!("tmp-{}", std::process::id()));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)
        .map_err(|err| io_err("create control-api token artifact", err))?;
    file.write_all(bytes)
        .and_then(|_| file.sync_all())
        .map_err(|err| io_err("write control-api token artifact", err))?;
    drop(file);
    fs::rename(&tmp, path).map_err(|err| io_err("rename control-api token artifact", err))?;
    if let Some(parent) = path.parent() {
        if let Ok(dir) = fs::File::open(parent) {
            let _ = dir.sync_all();
        }
    }
    Ok(())
}

fn generate_key() -> Result<[u8; 32], CtrlError> {
    let mut key = [0u8; 32];
    getrandom::fill(&mut key).map_err(|err| CtrlError::State(format!("random key: {err}")))?;
    Ok(key)
}

fn random_secret(prefix: &str) -> Result<String, CtrlError> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).map_err(|err| CtrlError::State(format!("random token: {err}")))?;
    let mut out = String::with_capacity(prefix.len() + 64);
    out.push_str(prefix);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    Ok(out)
}

fn verifier(key: &[u8; 32], token: &str) -> Result<String, CtrlError> {
    let mut mac = HmacSha256::new_from_slice(key)
        .map_err(|_| CtrlError::State("invalid HMAC key".to_owned()))?;
    mac.update(token.as_bytes());
    let bytes = mac.finalize().into_bytes();
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

fn verifier_matches(key: &[u8; 32], token: &str, expected_hex: &str) -> bool {
    let Ok(expected) = decode_hex(expected_hex) else {
        return false;
    };
    let Ok(mut mac) = HmacSha256::new_from_slice(key) else {
        return false;
    };
    mac.update(token.as_bytes());
    mac.verify_slice(&expected).is_ok()
}

fn decode_hex(value: &str) -> Result<Vec<u8>, ()> {
    if !value.len().is_multiple_of(2) {
        return Err(());
    }
    let mut out = Vec::with_capacity(value.len() / 2);
    let bytes = value.as_bytes();
    for pair in bytes.chunks(2) {
        let hi = hex_nibble(pair[0])?;
        let lo = hex_nibble(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_nibble(byte: u8) -> Result<u8, ()> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => Err(()),
    }
}

fn validate_secret(raw: &str) -> bool {
    raw.starts_with(TOKEN_PREFIX) && raw.len() >= TOKEN_PREFIX.len() + MIN_TOKEN_LEN
}

impl TokenStore {
    pub fn open(dir: &Path) -> Result<Self, CtrlError> {
        fs::create_dir_all(dir).map_err(|err| io_err("create token state dir", err))?;
        let key_path = dir.join(KEY_FILE);
        let key = if key_path.exists() {
            read_key(&key_path)?
        } else {
            let key = generate_key()?;
            write_private(&key_path, &key)?;
            key
        };
        let db_path = dir.join(STORE_FILE);
        let db = if db_path.exists() {
            let raw =
                fs::read_to_string(&db_path).map_err(|err| io_err("read token store", err))?;
            serde_json::from_str::<TokenDb>(&raw).map_err(|err| {
                CtrlError::State(format!("control-api token store is invalid: {err}"))
            })?
        } else {
            TokenDb::default()
        };
        if db.version != STORE_VERSION {
            return Err(CtrlError::State(format!(
                "control-api token store version {} is not supported",
                db.version
            )));
        }
        let store = Self {
            dir: dir.to_path_buf(),
            db_path,
            key,
            db: Mutex::new(db),
        };
        store.ensure_bootstrap_admin()?;
        Ok(store)
    }

    fn ensure_bootstrap_admin(&self) -> Result<(), CtrlError> {
        let (needs_admin, empty) = {
            let db = self.db.lock().expect("token db");
            (
                !db.records
                    .iter()
                    .any(|r| r.role == Role::Admin && r.revoked_at.is_none()),
                db.records.is_empty(),
            )
        };
        if !needs_admin {
            return Ok(());
        }
        let secret = random_secret(TOKEN_PREFIX)?;
        let record = self.make_record(
            "bootstrap".to_owned(),
            Role::Admin,
            vec!["read".into(), "write".into(), "admin".into()],
            vec!["*".into()],
            None,
            &secret,
        )?;
        {
            let mut db = self.db.lock().expect("token db");
            db.records.push(record);
            self.persist_locked(&db)?;
        }
        // Always refresh the local bootstrap file when no active admin exists:
        // that is the documented recovery path after an accidental revoke.
        // The file is owner-only and never served by the API.
        let _ = empty;
        write_private(&self.dir.join(BOOTSTRAP_FILE), secret.as_bytes())?;
        Ok(())
    }

    fn persist_locked(&self, db: &TokenDb) -> Result<(), CtrlError> {
        let raw = serde_json::to_vec_pretty(db)
            .map_err(|err| CtrlError::State(format!("serialize token store: {err}")))?;
        write_private(&self.db_path, &raw)
    }

    fn make_record(
        &self,
        name: String,
        role: Role,
        scopes: Vec<String>,
        resources: Vec<String>,
        expires_at: Option<u64>,
        secret: &str,
    ) -> Result<TokenRecord, CtrlError> {
        let id = format!("tok_{}", &random_secret("")?[..16]);
        Ok(TokenRecord {
            id,
            name,
            role,
            scopes,
            resources,
            created_at: now_unix(),
            expires_at,
            revoked_at: None,
            last_used_at: None,
            verifier: verifier(&self.key, secret)?,
        })
    }

    pub fn create(&self, input: TokenCreate) -> Result<TokenSecret, CtrlError> {
        let role = Role::parse(&input.role).ok_or_else(|| {
            CtrlError::BadRequest("role must be viewer, operator or admin".into())
        })?;
        if input.name.trim().is_empty() || input.name.len() > 128 {
            return Err(CtrlError::BadRequest(
                "token name must be 1..=128 characters".into(),
            ));
        }
        let scopes = if input.scopes.is_empty() {
            match role {
                Role::Viewer => vec!["read".into()],
                Role::Operator => vec!["read".into(), "write".into()],
                Role::Admin => vec!["read".into(), "write".into(), "admin".into()],
            }
        } else {
            input.scopes
        };
        for scope in &scopes {
            if !matches!(scope.as_str(), "read" | "write" | "admin") {
                return Err(CtrlError::BadRequest(format!("unknown scope `{scope}`")));
            }
        }
        if role != Role::Admin && scopes.iter().any(|s| s == "admin") {
            return Err(CtrlError::BadRequest(
                "only admin role may hold the admin scope".into(),
            ));
        }
        if let Some(expires) = input.expires_at {
            if expires <= now_unix() {
                return Err(CtrlError::BadRequest(
                    "expires_at must be a future unix timestamp".into(),
                ));
            }
        }
        let secret = random_secret(TOKEN_PREFIX)?;
        let record = self.make_record(
            input.name,
            role,
            scopes,
            if input.resources.is_empty() {
                vec!["*".into()]
            } else {
                input.resources
            },
            input.expires_at,
            &secret,
        )?;
        let view = record_view(&record);
        {
            let mut db = self.db.lock().expect("token db");
            db.records.push(record);
            self.persist_locked(&db)?;
        }
        Ok(TokenSecret {
            token: view,
            secret,
        })
    }

    pub fn list(&self) -> Vec<TokenView> {
        self.db
            .lock()
            .expect("token db")
            .records
            .iter()
            .map(record_view)
            .collect()
    }

    pub fn revoke(&self, id: &str) -> Result<TokenView, CtrlError> {
        let mut db = self.db.lock().expect("token db");
        let record = db
            .records
            .iter_mut()
            .find(|r| r.id == id)
            .ok_or(CtrlError::NotFound)?;
        record.revoked_at = Some(now_unix());
        let view = record_view(record);
        self.persist_locked(&db)?;
        Ok(view)
    }

    pub fn rotate(&self, id: &str) -> Result<TokenSecret, CtrlError> {
        let secret = random_secret(TOKEN_PREFIX)?;
        let new_verifier = verifier(&self.key, &secret)?;
        let mut db = self.db.lock().expect("token db");
        let record = db
            .records
            .iter_mut()
            .find(|r| r.id == id)
            .ok_or(CtrlError::NotFound)?;
        if record.revoked_at.is_some() {
            return Err(CtrlError::BadRequest(
                "revoked token cannot be rotated".into(),
            ));
        }
        record.verifier = new_verifier;
        record.last_used_at = None;
        let view = record_view(record);
        self.persist_locked(&db)?;
        Ok(TokenSecret {
            token: view,
            secret,
        })
    }

    /// Revalidate an already-authenticated token by its opaque id. No token
    /// secret is retained by the stream.
    pub fn is_active(&self, id: &str) -> bool {
        let now = now_unix();
        let db = self.db.lock().expect("token db");
        db.records.iter().any(|record| {
            record.id == id
                && record.revoked_at.is_none()
                && !record.expires_at.is_some_and(|expires| expires <= now)
        })
    }

    /// Verify a presented v2 token and update last-use at most once per minute.
    pub fn verify(&self, raw: &str) -> Option<Identity> {
        if !validate_secret(raw) {
            return None;
        }
        let now = now_unix();
        let (identity, dirty) = {
            let mut db = self.db.lock().expect("token db");
            let mut matched = None;
            for record in &mut db.records {
                if record.revoked_at.is_some() || record.expires_at.is_some_and(|e| e <= now) {
                    continue;
                }
                if verifier_matches(&self.key, raw, &record.verifier) {
                    let dirty = record
                        .last_used_at
                        .is_none_or(|last| now.saturating_sub(last) >= 60);
                    if dirty {
                        record.last_used_at = Some(now);
                    }
                    matched = Some(Identity {
                        id: record.id.clone(),
                        name: record.name.clone(),
                        role: record.role,
                        scopes: record.scopes.clone(),
                        resources: record.resources.clone(),
                        legacy: false,
                    });
                    break;
                }
            }
            let matched_any = matched.is_some();
            (matched, matched_any)
        };
        if dirty {
            if let Ok(db) = self.db.lock() {
                let _ = self.persist_locked(&db);
            }
        }
        identity
    }
}

fn record_view(record: &TokenRecord) -> TokenView {
    TokenView {
        id: record.id.clone(),
        name: record.name.clone(),
        role: record.role.as_str().to_owned(),
        scopes: record.scopes.clone(),
        resources: record.resources.clone(),
        created_at: record.created_at,
        expires_at: record.expires_at,
        revoked_at: record.revoked_at,
        last_used_at: record.last_used_at,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_store() -> (TokenStore, PathBuf) {
        use std::sync::atomic::{AtomicU64, Ordering};
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "exyonq-token-test-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&dir);
        let store = TokenStore::open(&dir).expect("open token store");
        (store, dir)
    }

    #[test]
    fn bootstrap_admin_secret_verifies_and_is_not_listed() {
        let (store, dir) = temp_store();
        let secret = fs::read_to_string(dir.join(BOOTSTRAP_FILE)).expect("bootstrap secret");
        let identity = store.verify(secret.trim()).expect("bootstrap verifies");
        assert_eq!(identity.role, Role::Admin);
        let listed = store.list();
        assert!(listed.iter().all(|view| view.id != secret.trim()));
        assert!(!serde_json::to_string(&listed).unwrap().contains("verifier"));
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn create_rotate_and_revoke_lifecycle() {
        let (store, dir) = temp_store();
        let created = store
            .create(TokenCreate {
                name: "ci".to_owned(),
                role: "operator".to_owned(),
                scopes: vec![],
                resources: vec!["vhost:a.example".to_owned()],
                expires_at: None,
            })
            .expect("create");
        assert!(created.secret.starts_with(TOKEN_PREFIX));
        let identity = store.verify(&created.secret).expect("verify");
        assert!(identity.allows(Scope::Write));
        assert!(!identity.allows(Scope::Admin));
        assert!(identity.allows_resource("vhost:a.example"));
        assert!(!identity.allows_resource("vhost:b.example"));

        let rotated = store.rotate(&created.token.id).expect("rotate");
        assert!(
            store.verify(&created.secret).is_none(),
            "old secret invalid"
        );
        assert!(store.verify(&rotated.secret).is_some(), "new secret valid");
        store.revoke(&created.token.id).expect("revoke");
        assert!(store.verify(&rotated.secret).is_none(), "revoked rejected");
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn invalid_roles_and_past_expiry_are_rejected() {
        let (store, dir) = temp_store();
        assert!(store
            .create(TokenCreate {
                name: "bad".into(),
                role: "root".into(),
                scopes: vec![],
                resources: vec![],
                expires_at: None,
            })
            .is_err());
        assert!(store
            .create(TokenCreate {
                name: "expired".into(),
                role: "viewer".into(),
                scopes: vec![],
                resources: vec![],
                expires_at: Some(now_unix().saturating_sub(1)),
            })
            .is_err());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn key_and_store_are_owner_only() {
        let (_store, dir) = temp_store();
        use std::os::unix::fs::PermissionsExt;
        for name in [KEY_FILE, STORE_FILE] {
            let mode = fs::metadata(dir.join(name)).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "{name} must be 0600");
        }
        let _ = fs::remove_dir_all(dir);
    }
}
