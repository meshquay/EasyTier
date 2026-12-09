use std::{
    collections::{BTreeMap, HashMap, HashSet},
    sync::{Arc, Mutex},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use base64::{Engine, engine::general_purpose::STANDARD as BASE64_STANDARD};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey, StaticSecret};

use crate::{
    config::toml::ManagedCredentialConfig,
    proto::peer_rpc::{TrustedCredentialPubkey, TrustedCredentialPubkeyProof},
};

fn default_true() -> bool {
    true
}

/// Version of the credential snapshot this manager writes. Version 1 is the
/// format Giga's 2.6.3 authority writes, so a credential file can move
/// between a 2.6.3 and a 2.7 authority in both directions.
pub const CREDENTIAL_FILE_VERSION: u32 = 1;
/// Largest serialized credential snapshot accepted on load or store. Storage
/// backends must refuse a larger file before reading it.
pub const MAX_CREDENTIAL_FILE_BYTES: u64 = 4 * 1024 * 1024;
const MAX_CREDENTIALS: usize = 4096;
const MAX_CREDENTIAL_ID_BYTES: usize = 256;
const MAX_GROUPS_PER_CREDENTIAL: usize = 64;
const MAX_GROUP_BYTES: usize = 256;
const MAX_ALLOWED_PROXY_CIDRS: usize = 256;

fn current_unix_timestamp() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

#[derive(Debug, Clone)]
pub struct CredentialCreateOptions {
    pub groups: Vec<String>,
    pub allow_relay: bool,
    pub allowed_proxy_cidrs: Vec<String>,
    pub ttl: Duration,
    pub credential_id: Option<String>,
    pub reusable: bool,
}

#[derive(Debug, Clone)]
pub struct CredentialUpsertOptions {
    pub credential_id: String,
    pub credential_secret: String,
    pub groups: Vec<String>,
    pub allow_relay: bool,
    pub allowed_proxy_cidrs: Vec<String>,
    pub expiry_unix: i64,
    pub reusable: bool,
}

/// Errors of the credential authority. The messages of the Giga variants
/// are the ones Giga's 2.6.3 authority reports.
#[derive(Debug, thiserror::Error)]
pub enum CredentialManagerError {
    #[error("credential storage is unavailable: {0}")]
    StorageUnavailable(String),
    #[error("credential storage exceeds the configured size limit")]
    StorageTooLarge,
    #[error("credential storage contains invalid data")]
    InvalidStorageData,
    #[error("failed to store credentials: {0}")]
    StorageWrite(String),
    #[error("credential authority ID is already revoked")]
    CredentialRevoked,
    #[error("credential authority ID is already expired")]
    CredentialExpired,
    #[error("credential lifetime is outside the supported range")]
    InvalidLifetime,
    #[error("{0}")]
    Rejected(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CredentialGrant {
    groups: Vec<String>,
    allow_relay: bool,
    allowed_proxy_cidrs: Vec<String>,
    reusable: bool,
}

#[derive(Debug)]
struct InvalidAllowedProxyCidr(String);

impl std::fmt::Display for InvalidAllowedProxyCidr {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "invalid allowed_proxy_cidr: {}", self.0)
    }
}

impl CredentialGrant {
    fn new(
        groups: Vec<String>,
        allow_relay: bool,
        allowed_proxy_cidrs: Vec<String>,
        reusable: bool,
    ) -> Result<Self, InvalidAllowedProxyCidr> {
        let mut grant = Self {
            groups,
            allow_relay,
            allowed_proxy_cidrs,
            reusable,
        };
        grant.normalize()?;
        Ok(grant)
    }

    fn normalize(&mut self) -> Result<(), InvalidAllowedProxyCidr> {
        for cidr in &mut self.allowed_proxy_cidrs {
            let normalized = cidr.trim().to_owned();
            normalized
                .parse::<cidr::IpCidr>()
                .map_err(|_| InvalidAllowedProxyCidr(normalized.clone()))?;
            *cidr = normalized;
        }
        Ok(())
    }

    fn for_attached_peer(groups: Vec<String>) -> Self {
        Self {
            groups,
            allow_relay: false,
            allowed_proxy_cidrs: Vec::new(),
            reusable: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CredentialEntry {
    pubkey: String,
    secret: String,
    grant: CredentialGrant,
    expiry_unix: i64,
    created_at_unix: i64,
    /// Set once the credential is revoked. A revoked credential stays in the
    /// persisted set as a tombstone, so its ID can never be issued again.
    revoked_at_unix: Option<i64>,
}

impl CredentialEntry {
    fn is_active_at(&self, now: i64) -> bool {
        self.revoked_at_unix.is_none() && self.expiry_unix > now
    }

    fn to_trusted_credential(&self) -> Option<TrustedCredentialPubkey> {
        Some(TrustedCredentialPubkey {
            pubkey: CredentialManager::decode_pubkey_b64(&self.pubkey)?,
            groups: self.grant.groups.clone(),
            allow_relay: self.grant.allow_relay,
            expiry_unix: self.expiry_unix,
            allowed_proxy_cidrs: self.grant.allowed_proxy_cidrs.clone(),
            reusable: Some(self.grant.reusable),
        })
    }

    fn to_credential_info(&self, credential_id: &str) -> CredentialInfo {
        CredentialInfo {
            credential_id: credential_id.to_string(),
            groups: self.grant.groups.clone(),
            allow_relay: self.grant.allow_relay,
            expiry_unix: self.expiry_unix,
            allowed_proxy_cidrs: self.grant.allowed_proxy_cidrs.clone(),
            reusable: Some(self.grant.reusable),
            public_key_fingerprint: CredentialManager::public_key_fingerprint(&self.pubkey)
                .unwrap_or_default(),
        }
    }

    fn from_managed(entry: &ManagedCredentialConfig) -> Result<Self, String> {
        let credential_id = entry.credential_id.trim();
        let private_bytes: [u8; 32] = BASE64_STANDARD
            .decode(entry.credential_secret.trim())
            .map_err(|_| format!("credential_secret for {credential_id} must be base64"))?
            .try_into()
            .map_err(|_| format!("credential_secret for {credential_id} must contain 32 bytes"))?;
        let private = StaticSecret::from(private_bytes);
        let grant = CredentialGrant::new(
            entry.groups.clone(),
            entry.allow_relay,
            entry.allowed_proxy_cidrs.clone(),
            entry.reusable,
        )
        .map_err(|error| {
            format!(
                "invalid allowed_proxy_cidr for {credential_id}: {}",
                error.0
            )
        })?;
        Ok(Self {
            pubkey: BASE64_STANDARD.encode(PublicKey::from(&private).as_bytes()),
            secret: BASE64_STANDARD.encode(private.as_bytes()),
            grant,
            expiry_unix: entry.expiry_unix,
            created_at_unix: 0,
            revoked_at_unix: None,
        })
    }
}

/// One credential as stored on disk. The field set and order are those of
/// Giga's 2.6.3 authority, which parses the file with `deny_unknown_fields`.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredCredentialEntry {
    pubkey: String,
    secret: String,
    groups: Vec<String>,
    allow_relay: bool,
    allowed_proxy_cidrs: Vec<String>,
    reusable: bool,
    expiry_unix: i64,
    created_at_unix: i64,
    #[serde(default)]
    revoked_at_unix: Option<i64>,
}

/// One credential of the unversioned map written by upstream EasyTier
/// (2.6.x and 2.7.x) and by Giga before the versioned snapshot.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LegacyStoredCredentialEntry {
    pubkey: String,
    secret: String,
    groups: Vec<String>,
    allow_relay: bool,
    allowed_proxy_cidrs: Vec<String>,
    #[serde(default = "default_true")]
    reusable: bool,
    expiry_unix: i64,
    created_at_unix: i64,
}

impl From<LegacyStoredCredentialEntry> for StoredCredentialEntry {
    fn from(entry: LegacyStoredCredentialEntry) -> Self {
        Self {
            pubkey: entry.pubkey,
            secret: entry.secret,
            groups: entry.groups,
            allow_relay: entry.allow_relay,
            allowed_proxy_cidrs: entry.allowed_proxy_cidrs,
            reusable: entry.reusable,
            expiry_unix: entry.expiry_unix,
            created_at_unix: entry.created_at_unix,
            revoked_at_unix: None,
        }
    }
}

impl From<&CredentialEntry> for StoredCredentialEntry {
    fn from(entry: &CredentialEntry) -> Self {
        Self {
            pubkey: entry.pubkey.clone(),
            secret: entry.secret.clone(),
            groups: entry.grant.groups.clone(),
            allow_relay: entry.grant.allow_relay,
            allowed_proxy_cidrs: entry.grant.allowed_proxy_cidrs.clone(),
            reusable: entry.grant.reusable,
            expiry_unix: entry.expiry_unix,
            created_at_unix: entry.created_at_unix,
            revoked_at_unix: entry.revoked_at_unix,
        }
    }
}

impl StoredCredentialEntry {
    fn into_entry(self, credential_id: &str) -> Result<CredentialEntry, CredentialManagerError> {
        let grant = CredentialGrant::new(
            self.groups,
            self.allow_relay,
            self.allowed_proxy_cidrs,
            self.reusable,
        )
        .map_err(|error| {
            tracing::error!(credential_id, %error, "stored credential is invalid");
            CredentialManagerError::InvalidStorageData
        })?;
        Ok(CredentialEntry {
            pubkey: self.pubkey,
            secret: self.secret,
            grant,
            expiry_unix: self.expiry_unix,
            created_at_unix: self.created_at_unix,
            revoked_at_unix: self.revoked_at_unix,
        })
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CredentialSnapshot {
    version: u32,
    credentials: BTreeMap<String, StoredCredentialEntry>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum CredentialFileFormat {
    Snapshot(CredentialSnapshot),
    Legacy(HashMap<String, LegacyStoredCredentialEntry>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CredentialInfo {
    pub credential_id: String,
    pub groups: Vec<String>,
    pub allow_relay: bool,
    pub expiry_unix: i64,
    pub allowed_proxy_cidrs: Vec<String>,
    pub reusable: Option<bool>,
    pub public_key_fingerprint: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GeneratedCredential {
    pub credential_id: String,
    pub secret: String,
    pub expiry_unix: i64,
    pub changed: bool,
}

pub trait CredentialStorage: Send + Sync + 'static {
    /// Returns the committed credential snapshot. Implementations must fail
    /// (not return `None`) when the snapshot exists but cannot be trusted,
    /// and must refuse snapshots larger than [`MAX_CREDENTIAL_FILE_BYTES`]
    /// before reading them.
    fn load(&self) -> anyhow::Result<Option<String>>;

    /// Atomically and durably replaces the previously committed credential
    /// snapshot. Returning an error must leave that snapshot readable.
    fn store(&self, serialized_credentials: &str) -> anyhow::Result<()>;
}

#[derive(Default)]
struct CredentialState {
    /// Credentials issued or imported by this authority, including revoked
    /// and expired ones: they are the authority's lineage and are persisted.
    base: HashMap<String, CredentialEntry>,
    managed: HashMap<String, CredentialEntry>,
    pending_managed: Option<HashMap<String, CredentialEntry>>,
    ephemeral: HashMap<uuid::Uuid, CredentialEntry>,
    /// Time up to which base credential expiries were already reported by
    /// [`CredentialManager::remove_expired_credentials`].
    expiry_reported_until: Option<i64>,
}

pub(crate) struct CredentialManager {
    state: Mutex<CredentialState>,
    storage: Option<Arc<dyn CredentialStorage>>,
    storage_load_error: Option<String>,
}

/// A validated managed credential replacement awaiting installation.
#[cfg(feature = "web-client")]
pub(crate) struct ManagedCredentialReplacement<'a> {
    manager: &'a CredentialManager,
    changed: bool,
    installed: bool,
}

#[cfg(feature = "web-client")]
impl Drop for ManagedCredentialReplacement<'_> {
    fn drop(&mut self) {
        if self.changed && !self.installed {
            self.manager.state.lock().unwrap().pending_managed = None;
        }
    }
}

impl Default for CredentialManager {
    fn default() -> Self {
        Self::new()
    }
}

/// Validate a complete managed credential replacement with the same
/// normalization and key-identity rules used when it is installed.
#[cfg(any(feature = "management-rpc", feature = "browser-config"))]
pub fn validate_managed_credential_set(
    credentials: &[crate::proto::api::manage::ManagedCredentialConfig],
) -> Result<(), String> {
    let credentials: Vec<_> = credentials
        .iter()
        .map(|credential| ManagedCredentialConfig {
            credential_id: credential.credential_id.clone(),
            credential_secret: credential.credential_secret.clone(),
            groups: credential.groups.clone(),
            allow_relay: credential.allow_relay,
            allowed_proxy_cidrs: credential.allowed_proxy_cidrs.clone(),
            expiry_unix: credential.expiry_unix,
            reusable: credential.reusable.unwrap_or(true),
        })
        .collect();
    CredentialManager::build_managed_entries(&credentials).map(|_| ())
}

impl CredentialManager {
    pub fn new() -> Self {
        Self {
            state: Mutex::new(CredentialState::default()),
            storage: None,
            storage_load_error: None,
        }
    }

    /// Loads the persisted credentials. When the storage cannot be read or
    /// holds anything but a valid snapshot, no stored credential is trusted
    /// and every mutation (and installing managed credentials, which the
    /// instance does at start) fails.
    pub fn from_storage(storage: Arc<dyn CredentialStorage>) -> Self {
        match Self::try_from_storage(storage.clone()) {
            Ok(manager) => manager,
            Err(error) => {
                tracing::error!(%error, "credential storage is unavailable");
                Self {
                    state: Mutex::new(CredentialState::default()),
                    storage: Some(storage),
                    storage_load_error: Some(error.to_string()),
                }
            }
        }
    }

    pub fn try_from_storage(
        storage: Arc<dyn CredentialStorage>,
    ) -> Result<Self, CredentialManagerError> {
        let base = match storage.load() {
            Ok(Some(serialized)) => Self::decode_snapshot(&serialized)?,
            Ok(None) => HashMap::new(),
            Err(error) => {
                return Err(CredentialManagerError::StorageUnavailable(format!(
                    "{error:#}"
                )));
            }
        };
        Ok(Self {
            state: Mutex::new(CredentialState {
                base,
                ..Default::default()
            }),
            storage: Some(storage),
            storage_load_error: None,
        })
    }

    fn decode_snapshot(
        serialized: &str,
    ) -> Result<HashMap<String, CredentialEntry>, CredentialManagerError> {
        if serialized.len() as u64 > MAX_CREDENTIAL_FILE_BYTES {
            return Err(CredentialManagerError::StorageTooLarge);
        }
        let stored = match serde_json::from_str::<CredentialFileFormat>(serialized)
            .map_err(|_| CredentialManagerError::InvalidStorageData)?
        {
            CredentialFileFormat::Snapshot(snapshot) => {
                if snapshot.version != CREDENTIAL_FILE_VERSION {
                    return Err(CredentialManagerError::InvalidStorageData);
                }
                snapshot.credentials.into_iter().collect::<Vec<_>>()
            }
            CredentialFileFormat::Legacy(credentials) => credentials
                .into_iter()
                .map(|(credential_id, entry)| (credential_id, entry.into()))
                .collect(),
        };
        let mut entries = HashMap::with_capacity(stored.len());
        for (credential_id, entry) in stored {
            let entry = entry.into_entry(&credential_id)?;
            entries.insert(credential_id, entry);
        }
        Self::validate_base_entries(&entries)?;
        Ok(entries)
    }

    fn encode_snapshot(
        entries: &HashMap<String, CredentialEntry>,
    ) -> Result<String, CredentialManagerError> {
        let snapshot = CredentialSnapshot {
            version: CREDENTIAL_FILE_VERSION,
            credentials: entries
                .iter()
                .map(|(credential_id, entry)| (credential_id.clone(), entry.into()))
                .collect(),
        };
        let serialized = serde_json::to_string_pretty(&snapshot)
            .map_err(|_| CredentialManagerError::InvalidStorageData)?;
        if serialized.len() as u64 > MAX_CREDENTIAL_FILE_BYTES {
            return Err(CredentialManagerError::StorageTooLarge);
        }
        Ok(serialized)
    }

    /// Checks the limits and invariants of the persisted credential set.
    /// They hold for everything loaded and for every set about to be stored.
    fn validate_base_entries(
        entries: &HashMap<String, CredentialEntry>,
    ) -> Result<(), CredentialManagerError> {
        if entries.len() > MAX_CREDENTIALS {
            tracing::error!(count = entries.len(), "too many stored credentials");
            return Err(CredentialManagerError::InvalidStorageData);
        }

        let mut public_keys = HashSet::with_capacity(entries.len());
        for (credential_id, entry) in entries {
            let invalid = |reason: &str| {
                tracing::error!(credential_id = %credential_id.escape_debug(), reason, "invalid credential");
                CredentialManagerError::InvalidStorageData
            };
            if credential_id.is_empty()
                || credential_id.len() > MAX_CREDENTIAL_ID_BYTES
                || credential_id.trim() != credential_id
                || credential_id.chars().any(char::is_control)
            {
                return Err(invalid("credential_id"));
            }
            let grant = &entry.grant;
            if grant.groups.len() > MAX_GROUPS_PER_CREDENTIAL
                || grant.groups.iter().any(|group| {
                    group.is_empty()
                        || group.len() > MAX_GROUP_BYTES
                        || group.chars().any(char::is_control)
                })
            {
                return Err(invalid("groups"));
            }
            if grant.allowed_proxy_cidrs.len() > MAX_ALLOWED_PROXY_CIDRS
                || grant
                    .allowed_proxy_cidrs
                    .iter()
                    .any(|cidr| cidr.parse::<cidr::IpCidr>().is_err())
            {
                return Err(invalid("allowed_proxy_cidrs"));
            }
            if entry.created_at_unix < 0
                || entry.expiry_unix < entry.created_at_unix
                || entry
                    .revoked_at_unix
                    .is_some_and(|revoked_at| revoked_at < entry.created_at_unix)
            {
                return Err(invalid("timestamps"));
            }

            let public_key =
                Self::decode_32_byte_b64(&entry.pubkey).ok_or_else(|| invalid("pubkey"))?;
            let secret =
                Self::decode_32_byte_b64(&entry.secret).ok_or_else(|| invalid("secret"))?;
            if PublicKey::from(&StaticSecret::from(secret)).as_bytes() != &public_key {
                return Err(invalid("pubkey does not match secret"));
            }
            if !public_keys.insert(public_key) {
                return Err(invalid("duplicate pubkey"));
            }
        }
        Ok(())
    }

    pub fn generate_credential_with_options(
        &self,
        options: CredentialCreateOptions,
    ) -> Result<GeneratedCredential, CredentialManagerError> {
        let CredentialCreateOptions {
            groups,
            allow_relay,
            allowed_proxy_cidrs,
            ttl,
            credential_id,
            reusable,
        } = options;
        self.ensure_storage_available()?;
        let mut state = self.state.lock().unwrap();
        let now = current_unix_timestamp();
        let id = if let Some(id) = credential_id
            .map(|x| x.trim().to_string())
            .filter(|x| !x.is_empty())
        {
            if Self::managed_contains_id(&state, &id) {
                return Err(CredentialManagerError::Rejected(format!(
                    "credential_id {id} is managed by configuration"
                )));
            }
            if let Some(existing) = state.base.get(&id) {
                // An authority ID names one credential for good: a revoked or
                // expired ID is never issued again with a new key.
                if existing.revoked_at_unix.is_some() {
                    return Err(CredentialManagerError::CredentialRevoked);
                }
                if !existing.is_active_at(now) {
                    return Err(CredentialManagerError::CredentialExpired);
                }
                // A retried issue returns the secret only once the
                // credential is durably stored again.
                self.store_base(&state.base)?;
                return Ok(GeneratedCredential {
                    credential_id: id,
                    secret: existing.secret.clone(),
                    expiry_unix: existing.expiry_unix,
                    changed: false,
                });
            }
            id
        } else {
            loop {
                let id = uuid::Uuid::new_v4().to_string();
                if !state.base.contains_key(&id) && !Self::managed_contains_id(&state, &id) {
                    break id;
                }
            }
        };
        let grant = CredentialGrant::new(groups, allow_relay, allowed_proxy_cidrs, reusable)
            .map_err(|error| CredentialManagerError::Rejected(error.to_string()))?;

        let (entry, secret) = loop {
            let generated = Self::build_entry(grant.clone(), ttl)?;
            let public_key_in_use = state
                .base
                .values()
                .chain(Self::managed_values(&state))
                .chain(state.ephemeral.values())
                .any(|existing| existing.pubkey == generated.0.pubkey);
            if !public_key_in_use {
                break generated;
            }
        };
        let expiry_unix = entry.expiry_unix;
        let mut updated = state.base.clone();
        updated.insert(id.clone(), entry);
        self.store_base(&updated)?;
        state.base = updated;
        Ok(GeneratedCredential {
            credential_id: id,
            secret,
            expiry_unix,
            changed: true,
        })
    }

    fn build_entry(
        grant: CredentialGrant,
        ttl: Duration,
    ) -> Result<(CredentialEntry, String), CredentialManagerError> {
        let private = StaticSecret::random_from_rng(rand::rngs::OsRng);
        let public = PublicKey::from(&private);
        let pubkey = BASE64_STANDARD.encode(public.as_bytes());
        let secret = BASE64_STANDARD.encode(private.as_bytes());

        let now = current_unix_timestamp();
        let ttl_seconds =
            i64::try_from(ttl.as_secs()).map_err(|_| CredentialManagerError::InvalidLifetime)?;
        let expiry_unix = now
            .checked_add(ttl_seconds)
            .ok_or(CredentialManagerError::InvalidLifetime)?;

        let entry = CredentialEntry {
            pubkey,
            secret: secret.clone(),
            grant,
            expiry_unix,
            created_at_unix: now,
            revoked_at_unix: None,
        };
        Ok((entry, secret))
    }

    /// Revokes a credential of the persisted set. The entry stays as a
    /// tombstone: it is no longer trusted or listed, and its ID cannot be
    /// issued or imported again, also after a restart.
    pub fn revoke_credential(&self, credential_id: &str) -> Result<bool, CredentialManagerError> {
        self.ensure_storage_available()?;
        let mut state = self.state.lock().unwrap();
        let Some(existing) = state.base.get(credential_id) else {
            return Ok(false);
        };
        if existing.revoked_at_unix.is_some() {
            return Ok(false);
        }
        let revoked_at_unix = current_unix_timestamp().max(existing.created_at_unix);
        let mut updated = state.base.clone();
        updated
            .get_mut(credential_id)
            .expect("credential was present while the manager lock was held")
            .revoked_at_unix = Some(revoked_at_unix);
        self.store_base(&updated)?;
        state.base = updated;
        Ok(true)
    }

    pub fn register_ephemeral_credential(
        &self,
        public_key: [u8; 32],
        groups: Vec<String>,
    ) -> Result<uuid::Uuid, String> {
        let entry = CredentialEntry {
            pubkey: BASE64_STANDARD.encode(public_key),
            secret: String::new(),
            grant: CredentialGrant::for_attached_peer(groups),
            expiry_unix: i64::MAX,
            created_at_unix: current_unix_timestamp(),
            revoked_at_unix: None,
        };

        let mut state = self.state.lock().unwrap();
        if state
            .base
            .values()
            .chain(Self::managed_values(&state))
            .any(|existing| existing.pubkey == entry.pubkey)
            || state
                .ephemeral
                .values()
                .any(|existing| existing.pubkey == entry.pubkey)
        {
            return Err("credential public key is already registered".to_owned());
        }

        let credential_id = uuid::Uuid::new_v4();
        state.ephemeral.insert(credential_id, entry);
        Ok(credential_id)
    }

    pub fn update_ephemeral_credential_groups(
        &self,
        credential_id: uuid::Uuid,
        groups: Vec<String>,
    ) -> Option<bool> {
        let mut state = self.state.lock().unwrap();
        let credential = state.ephemeral.get_mut(&credential_id)?;
        if credential.grant.groups == groups {
            return Some(false);
        }
        credential.grant.groups = groups;
        Some(true)
    }

    pub fn revoke_ephemeral_credential(&self, credential_id: uuid::Uuid) -> bool {
        self.state
            .lock()
            .unwrap()
            .ephemeral
            .remove(&credential_id)
            .is_some()
    }

    pub fn upsert_credential(
        &self,
        options: CredentialUpsertOptions,
    ) -> Result<bool, CredentialManagerError> {
        let CredentialUpsertOptions {
            credential_id,
            credential_secret,
            groups,
            allow_relay,
            allowed_proxy_cidrs,
            expiry_unix,
            reusable,
        } = options;
        let rejected = |message: &str| CredentialManagerError::Rejected(message.to_owned());
        let credential_id = credential_id.trim().to_string();
        if credential_id.is_empty() {
            return Err(rejected("credential_id must not be empty"));
        }
        if expiry_unix <= current_unix_timestamp() {
            return Err(rejected("expiry_unix must be in the future"));
        }

        let private_bytes: [u8; 32] = BASE64_STANDARD
            .decode(credential_secret.trim())
            .map_err(|_| rejected("credential_secret must be base64"))?
            .try_into()
            .map_err(|_| rejected("credential_secret must contain 32 bytes"))?;
        let private = StaticSecret::from(private_bytes);
        let grant = CredentialGrant::new(groups, allow_relay, allowed_proxy_cidrs, reusable)
            .map_err(|error| CredentialManagerError::Rejected(error.to_string()))?;
        let entry = CredentialEntry {
            pubkey: BASE64_STANDARD.encode(PublicKey::from(&private).as_bytes()),
            secret: BASE64_STANDARD.encode(private.as_bytes()),
            grant,
            expiry_unix,
            created_at_unix: current_unix_timestamp(),
            revoked_at_unix: None,
        };

        self.ensure_storage_available()?;
        let mut state = self.state.lock().unwrap();
        if Self::managed_contains_id(&state, &credential_id) {
            return Err(CredentialManagerError::Rejected(format!(
                "credential_id {credential_id} is managed by configuration"
            )));
        }
        // An import must not bring a revoked credential back.
        if state
            .base
            .get(&credential_id)
            .is_some_and(|existing| existing.revoked_at_unix.is_some())
        {
            return Err(CredentialManagerError::CredentialRevoked);
        }
        if state
            .base
            .iter()
            .chain(Self::managed_entries(&state))
            .any(|(existing_id, existing)| {
                existing_id != &credential_id && existing.pubkey == entry.pubkey
            })
        {
            return Err(rejected(
                "credential_secret is already used by another credential_id",
            ));
        }
        if state
            .ephemeral
            .values()
            .any(|existing| existing.pubkey == entry.pubkey)
        {
            return Err(rejected("credential public key is already registered"));
        }
        let changed = state.base.get(&credential_id).is_none_or(|existing| {
            existing.secret != entry.secret
                || existing.pubkey != entry.pubkey
                || existing.grant != entry.grant
                || existing.expiry_unix != entry.expiry_unix
        });
        if !changed {
            return Ok(false);
        }

        let mut updated = state.base.clone();
        updated.insert(credential_id, entry);
        self.store_base(&updated)?;
        state.base = updated;
        Ok(true)
    }

    /// Reports whether a credential of the persisted set expired since the
    /// previous call, so the caller can announce the change. Expired and
    /// revoked credentials are kept as the authority's lineage, so nothing
    /// is deleted here: an expired ID is not issued again with a new key.
    pub fn remove_expired_credentials(&self) -> bool {
        self.remove_expired_credentials_at(current_unix_timestamp())
    }

    fn remove_expired_credentials_at(&self, now: i64) -> bool {
        let mut state = self.state.lock().unwrap();
        let reported_until = state.expiry_reported_until.unwrap_or(i64::MIN);
        let newly_expired = state.base.values().any(|entry| {
            entry.revoked_at_unix.is_none()
                && entry.expiry_unix > reported_until
                && entry.expiry_unix <= now
        });
        state.expiry_reported_until = Some(reported_until.max(now));
        newly_expired
    }

    pub fn get_trusted_pubkeys(&self, network_secret: &str) -> Vec<TrustedCredentialPubkeyProof> {
        let now = current_unix_timestamp();
        let state = self.state.lock().unwrap();
        Self::trusted_entries(&state)
            .filter(|entry| entry.is_active_at(now))
            .filter_map(|entry| {
                entry.to_trusted_credential().map(|credential| {
                    TrustedCredentialPubkeyProof::new_signed(credential, network_secret)
                })
            })
            .collect()
    }

    pub fn is_pubkey_trusted(&self, pubkey: &[u8]) -> bool {
        // One lookup for trust and for entitlement, so they cannot diverge.
        self.get_trusted_credential_by_pubkey(pubkey).is_some()
    }

    /// The trusted credential (base, managed or ephemeral) that owns
    /// `pubkey`, with its groups. `None` when the key is unknown, revoked or
    /// expired. Entitlement checks use it to read a credential peer's groups.
    pub fn get_trusted_credential_by_pubkey(
        &self,
        pubkey: &[u8],
    ) -> Option<TrustedCredentialPubkey> {
        let now = current_unix_timestamp();
        let encoded = BASE64_STANDARD.encode(pubkey);
        let state = self.state.lock().unwrap();
        Self::find_active_entry(&state, &encoded, now)
            .and_then(CredentialEntry::to_trusted_credential)
    }

    fn trusted_entries(state: &CredentialState) -> impl Iterator<Item = &CredentialEntry> {
        state
            .base
            .values()
            .chain(state.managed.values())
            .chain(state.ephemeral.values())
    }

    fn find_active_entry<'a>(
        state: &'a CredentialState,
        encoded_pubkey: &str,
        now: i64,
    ) -> Option<&'a CredentialEntry> {
        Self::trusted_entries(state)
            .find(|entry| entry.pubkey == encoded_pubkey && entry.is_active_at(now))
    }

    /// The active credential issued for `pubkey`, with its groups, from the
    /// base, managed and ephemeral sets. Revoked (removed) and expired
    /// credentials are not returned.
    pub fn get_trusted_credential_by_pubkey(
        &self,
        pubkey: &[u8],
    ) -> Option<TrustedCredentialPubkey> {
        let now = current_unix_timestamp();
        let encoded = BASE64_STANDARD.encode(pubkey);
        let state = self.state.lock().unwrap();
        state
            .base
            .values()
            .chain(state.managed.values())
            .chain(state.ephemeral.values())
            .find(|entry| entry.pubkey == encoded && entry.is_active_at(now))
            .and_then(CredentialEntry::to_trusted_credential)
    }

    pub fn list_credentials(&self) -> Vec<CredentialInfo> {
        let now = current_unix_timestamp();

        let state = self.state.lock().unwrap();
        let mut credentials = state
            .base
            .iter()
            .chain(state.managed.iter())
            .filter(|(_, entry)| entry.is_active_at(now))
            .map(|(id, entry)| entry.to_credential_info(id))
            .collect::<Vec<_>>();
        credentials.sort_unstable_by(|left, right| left.credential_id.cmp(&right.credential_id));
        credentials
    }

    pub fn install_initial_managed_credentials(
        &self,
        credentials: &[ManagedCredentialConfig],
    ) -> Result<(), String> {
        self.ensure_storage_available()
            .map_err(|error| error.to_string())?;
        let replacement = Self::build_managed_entries(credentials)?;
        let mut state = self.state.lock().unwrap();
        Self::validate_managed_conflicts(&state, &replacement)?;
        state.managed = replacement;
        Ok(())
    }

    /// Fallible checks for a managed credential replacement (secret parsing,
    /// duplicate IDs/keys, conflicts with base/ephemeral credentials). Must
    /// run before the candidate is persisted so a rejected patch never
    /// reaches disk.
    #[cfg(feature = "web-client")]
    pub fn validate_managed_credentials(
        &self,
        credentials: &[ManagedCredentialConfig],
    ) -> Result<ManagedCredentialReplacement<'_>, String> {
        let replacement = Self::build_managed_entries(credentials)?;
        let mut state = self.state.lock().unwrap();
        if state.pending_managed.is_some() {
            return Err("managed credential replacement is already pending".to_owned());
        }
        Self::validate_managed_conflicts(&state, &replacement)?;
        let changed = state.managed != replacement;
        if changed {
            state.pending_managed = Some(replacement);
        }
        Ok(ManagedCredentialReplacement {
            manager: self,
            changed,
            installed: false,
        })
    }

    /// Installs a replacement whose IDs and public keys were reserved by
    /// [`Self::validate_managed_credentials`].
    #[cfg(feature = "web-client")]
    pub fn install_managed_credentials(mut replacement: ManagedCredentialReplacement<'_>) -> bool {
        if !replacement.changed {
            return false;
        }
        let mut state = replacement.manager.state.lock().unwrap();
        state.managed = state
            .pending_managed
            .take()
            .expect("validated managed credential replacement must remain reserved");
        replacement.installed = true;
        true
    }

    fn managed_contains_id(state: &CredentialState, credential_id: &str) -> bool {
        state.managed.contains_key(credential_id)
            || state
                .pending_managed
                .as_ref()
                .is_some_and(|pending| pending.contains_key(credential_id))
    }

    fn managed_entries(
        state: &CredentialState,
    ) -> impl Iterator<Item = (&String, &CredentialEntry)> {
        state.managed.iter().chain(
            state
                .pending_managed
                .iter()
                .flat_map(|pending| pending.iter()),
        )
    }

    fn managed_values(state: &CredentialState) -> impl Iterator<Item = &CredentialEntry> {
        Self::managed_entries(state).map(|(_, entry)| entry)
    }

    fn build_managed_entries(
        credentials: &[ManagedCredentialConfig],
    ) -> Result<HashMap<String, CredentialEntry>, String> {
        let mut entries = HashMap::with_capacity(credentials.len());
        let mut public_keys = HashSet::with_capacity(credentials.len());
        for credential in credentials {
            let credential_id = credential.credential_id.trim().to_owned();
            if credential_id.is_empty() {
                return Err("credential_id must not be empty".to_owned());
            }
            let entry = CredentialEntry::from_managed(credential)?;
            if !public_keys.insert(entry.pubkey.clone()) {
                return Err("credential_secret is assigned to multiple credential IDs".to_owned());
            }
            if entries.insert(credential_id.clone(), entry).is_some() {
                return Err(format!("duplicate managed credential_id: {credential_id}"));
            }
        }
        Ok(entries)
    }

    fn validate_managed_conflicts(
        state: &CredentialState,
        replacement: &HashMap<String, CredentialEntry>,
    ) -> Result<(), String> {
        if let Some(credential_id) = replacement.keys().find(|id| state.base.contains_key(*id)) {
            return Err(format!(
                "credential_id {credential_id} is already owned by the credential file"
            ));
        }
        if replacement.values().any(|entry| {
            state
                .base
                .values()
                .chain(state.ephemeral.values())
                .any(|existing| existing.pubkey == entry.pubkey)
        }) {
            return Err("credential public key is already registered".to_owned());
        }
        Ok(())
    }

    fn decode_pubkey_b64(s: &str) -> Option<Vec<u8>> {
        let decoded = BASE64_STANDARD.decode(s).ok()?;
        if decoded.len() != 32 {
            return None;
        }
        Some(decoded)
    }

    fn public_key_fingerprint(pubkey: &str) -> Option<String> {
        let decoded = Self::decode_pubkey_b64(pubkey)?;
        Some(
            Sha256::digest(decoded)
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect(),
        )
    }

    /// Decodes canonical base64 of exactly 32 bytes; anything else is
    /// rejected so a stored key has one spelling only.
    fn decode_32_byte_b64(encoded: &str) -> Option<[u8; 32]> {
        let decoded: [u8; 32] = BASE64_STANDARD.decode(encoded).ok()?.try_into().ok()?;
        (BASE64_STANDARD.encode(decoded) == encoded).then_some(decoded)
    }

    fn ensure_storage_available(&self) -> Result<(), CredentialManagerError> {
        if let Some(error) = &self.storage_load_error {
            return Err(CredentialManagerError::StorageUnavailable(error.clone()));
        }
        Ok(())
    }

    /// Validates `base` and makes it the durable credential snapshot. The
    /// caller installs `base` in memory only after this succeeds.
    fn store_base(
        &self,
        base: &HashMap<String, CredentialEntry>,
    ) -> Result<(), CredentialManagerError> {
        self.ensure_storage_available()?;
        Self::validate_base_entries(base)?;
        let Some(storage) = &self.storage else {
            return Ok(());
        };
        let serialized = Self::encode_snapshot(base)?;
        storage
            .store(&serialized)
            .map_err(|error| CredentialManagerError::StorageWrite(format!("{error:#}")))
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, Ordering};

    use super::*;

    fn managed_credential(
        credential_id: &str,
        secret_byte: u8,
        expiry_unix: i64,
    ) -> ManagedCredentialConfig {
        ManagedCredentialConfig {
            credential_id: credential_id.to_owned(),
            credential_secret: BASE64_STANDARD.encode([secret_byte; 32]),
            groups: vec!["ops".to_owned()],
            allow_relay: false,
            allowed_proxy_cidrs: vec!["10.0.0.0/24".to_owned()],
            expiry_unix,
            reusable: true,
        }
    }

    fn public_key_of(secret: &str) -> [u8; 32] {
        let secret_bytes: [u8; 32] = BASE64_STANDARD.decode(secret).unwrap().try_into().unwrap();
        *PublicKey::from(&StaticSecret::from(secret_bytes)).as_bytes()
    }

    fn key_pair_b64(secret_byte: u8) -> (String, String) {
        let secret = [secret_byte; 32];
        let public = PublicKey::from(&StaticSecret::from(secret));
        (
            BASE64_STANDARD.encode(public.as_bytes()),
            BASE64_STANDARD.encode(secret),
        )
    }

    #[test]
    fn managed_credential_trims_allowed_proxy_cidrs() {
        let mut credential = managed_credential("managed", 1, i64::MAX);
        credential.allowed_proxy_cidrs = vec![" 10.0.0.0/24 ".to_owned()];

        let entry = CredentialEntry::from_managed(&credential).unwrap();

        assert_eq!(entry.grant.allowed_proxy_cidrs, ["10.0.0.0/24"]);
    }

    #[test]
    fn generated_and_imported_credentials_normalize_allowed_proxy_cidrs() {
        let source = CredentialManager::new();
        let generated = source
            .generate_credential_with_options(CredentialCreateOptions {
                groups: Vec::new(),
                allow_relay: false,
                allowed_proxy_cidrs: vec![" 10.0.0.0/24 ".to_owned()],
                ttl: Duration::from_secs(3600),
                credential_id: None,
                reusable: true,
            })
            .unwrap();
        assert_eq!(
            source.list_credentials()[0].allowed_proxy_cidrs,
            ["10.0.0.0/24"]
        );

        let target = CredentialManager::new();
        target
            .upsert_credential(CredentialUpsertOptions {
                credential_id: "imported".to_owned(),
                credential_secret: generated.secret,
                groups: Vec::new(),
                allow_relay: false,
                allowed_proxy_cidrs: vec![" 192.168.0.0/16 ".to_owned()],
                expiry_unix: generated.expiry_unix,
                reusable: true,
            })
            .unwrap();
        assert_eq!(
            target.list_credentials()[0].allowed_proxy_cidrs,
            ["192.168.0.0/16"]
        );
    }

    impl CredentialManager {
        pub(crate) fn generate_credential(
            &self,
            groups: Vec<String>,
            allow_relay: bool,
            allowed_proxy_cidrs: Vec<String>,
            ttl: Duration,
        ) -> GeneratedCredential {
            self.generate_credential_with_options(CredentialCreateOptions {
                groups,
                allow_relay,
                allowed_proxy_cidrs,
                ttl,
                credential_id: None,
                reusable: true,
            })
            .unwrap()
        }

        fn generate_credential_with_id(
            &self,
            groups: Vec<String>,
            allow_relay: bool,
            allowed_proxy_cidrs: Vec<String>,
            ttl: Duration,
            credential_id: Option<String>,
        ) -> GeneratedCredential {
            self.generate_credential_with_options(CredentialCreateOptions {
                groups,
                allow_relay,
                allowed_proxy_cidrs,
                ttl,
                credential_id,
                reusable: true,
            })
            .unwrap()
        }

        fn try_generate_with_id(
            &self,
            groups: Vec<String>,
            allowed_proxy_cidrs: Vec<String>,
            ttl: Duration,
            credential_id: &str,
        ) -> Result<GeneratedCredential, CredentialManagerError> {
            self.generate_credential_with_options(CredentialCreateOptions {
                groups,
                allow_relay: false,
                allowed_proxy_cidrs,
                ttl,
                credential_id: Some(credential_id.to_owned()),
                reusable: true,
            })
        }
    }

    #[derive(Default)]
    struct MemoryCredentialStorage {
        serialized: Mutex<Option<String>>,
    }

    impl CredentialStorage for MemoryCredentialStorage {
        fn load(&self) -> anyhow::Result<Option<String>> {
            Ok(self.serialized.lock().unwrap().clone())
        }

        fn store(&self, serialized_credentials: &str) -> anyhow::Result<()> {
            *self.serialized.lock().unwrap() = Some(serialized_credentials.to_owned());
            Ok(())
        }
    }

    impl MemoryCredentialStorage {
        fn with(serialized: &str) -> Arc<Self> {
            Arc::new(Self {
                serialized: Mutex::new(Some(serialized.to_owned())),
            })
        }

        fn snapshot(&self) -> serde_json::Value {
            serde_json::from_str(self.serialized.lock().unwrap().as_deref().unwrap()).unwrap()
        }
    }

    fn credential_storage_with_proxy_cidr(
        allowed_proxy_cidr: &str,
    ) -> (Arc<MemoryCredentialStorage>, String) {
        let storage = Arc::new(MemoryCredentialStorage::default());
        let manager = CredentialManager::from_storage(storage.clone());
        let generated = manager.generate_credential(
            Vec::new(),
            false,
            vec!["10.0.0.0/24".to_owned()],
            Duration::from_secs(3600),
        );
        let mut snapshot = storage.snapshot();
        snapshot["credentials"][&generated.credential_id]["allowed_proxy_cidrs"][0] =
            allowed_proxy_cidr.into();
        *storage.serialized.lock().unwrap() = Some(serde_json::to_string(&snapshot).unwrap());
        (storage, generated.credential_id)
    }

    struct FailOnceCredentialStorage {
        serialized: Mutex<Option<String>>,
        fail_next_store: Mutex<bool>,
    }

    impl Default for FailOnceCredentialStorage {
        fn default() -> Self {
            Self {
                serialized: Mutex::new(None),
                fail_next_store: Mutex::new(true),
            }
        }
    }

    impl CredentialStorage for FailOnceCredentialStorage {
        fn load(&self) -> anyhow::Result<Option<String>> {
            Ok(self.serialized.lock().unwrap().clone())
        }

        fn store(&self, serialized_credentials: &str) -> anyhow::Result<()> {
            let mut fail_next_store = self.fail_next_store.lock().unwrap();
            if *fail_next_store {
                *fail_next_store = false;
                anyhow::bail!("injected credential storage failure");
            }
            *self.serialized.lock().unwrap() = Some(serialized_credentials.to_owned());
            Ok(())
        }
    }

    /// Storage whose writes fail while `fail_store` is set.
    #[derive(Default)]
    struct SwitchableCredentialStorage {
        serialized: Mutex<Option<String>>,
        fail_store: AtomicBool,
    }

    impl CredentialStorage for SwitchableCredentialStorage {
        fn load(&self) -> anyhow::Result<Option<String>> {
            Ok(self.serialized.lock().unwrap().clone())
        }

        fn store(&self, serialized_credentials: &str) -> anyhow::Result<()> {
            if self.fail_store.load(Ordering::SeqCst) {
                anyhow::bail!("injected credential storage failure");
            }
            *self.serialized.lock().unwrap() = Some(serialized_credentials.to_owned());
            Ok(())
        }
    }

    struct UnreadableCredentialStorage;

    impl CredentialStorage for UnreadableCredentialStorage {
        fn load(&self) -> anyhow::Result<Option<String>> {
            anyhow::bail!("an interrupted credential storage write requires operator recovery")
        }

        fn store(&self, _serialized_credentials: &str) -> anyhow::Result<()> {
            panic!("an unreadable credential storage must never be written")
        }
    }

    #[test]
    fn generate_and_revoke_credential() {
        let mgr = CredentialManager::new();
        let generated = mgr.generate_credential(
            vec!["guest".to_string()],
            false,
            vec![],
            Duration::from_secs(3600),
        );

        assert!(!generated.credential_id.is_empty());
        assert!(!generated.secret.is_empty());
        assert!(generated.expiry_unix > current_unix_timestamp());
        assert!(generated.changed);
        assert!(uuid::Uuid::parse_str(&generated.credential_id).is_ok());

        let pubkey_bytes = public_key_of(&generated.secret);
        assert!(mgr.is_pubkey_trusted(&pubkey_bytes));

        let trusted_by_pubkey = mgr.get_trusted_credential_by_pubkey(&pubkey_bytes).unwrap();
        assert_eq!(trusted_by_pubkey.groups, vec!["guest".to_string()]);
        assert_eq!(trusted_by_pubkey.pubkey, pubkey_bytes);

        let trusted = mgr.get_trusted_pubkeys("sec");
        assert_eq!(trusted.len(), 1);
        assert_eq!(
            trusted[0].credential.as_ref().unwrap().groups,
            vec!["guest".to_string()]
        );
        assert_eq!(trusted[0].credential.as_ref().unwrap().reusable, Some(true));

        assert!(mgr.revoke_credential(&generated.credential_id).unwrap());
        assert!(!mgr.is_pubkey_trusted(&pubkey_bytes));
        assert!(
            mgr.get_trusted_credential_by_pubkey(&pubkey_bytes)
                .is_none()
        );
        assert!(mgr.get_trusted_pubkeys("sec").is_empty());
        assert!(mgr.list_credentials().is_empty());
        assert!(!mgr.revoke_credential(&generated.credential_id).unwrap());
    }

    #[test]
    fn test_expired_credential() {
        let mgr = CredentialManager::new();
        let generated = mgr.generate_credential(vec![], false, vec![], Duration::from_secs(0));

        let pubkey_bytes = public_key_of(&generated.secret);
        assert!(!mgr.is_pubkey_trusted(&pubkey_bytes));
        assert!(
            mgr.get_trusted_credential_by_pubkey(&pubkey_bytes)
                .is_none()
        );
        assert!(mgr.get_trusted_pubkeys("sec").is_empty());
    }

    fn public_key_of_secret(secret: &str) -> Vec<u8> {
        let private_bytes: [u8; 32] = BASE64_STANDARD.decode(secret).unwrap().try_into().unwrap();
        PublicKey::from(&StaticSecret::from(private_bytes))
            .as_bytes()
            .to_vec()
    }

    #[test]
    fn trusted_credential_by_pubkey_covers_every_credential_set() {
        let mgr = CredentialManager::new();

        let base = mgr.generate_credential(
            vec!["guest".to_string()],
            false,
            vec![],
            Duration::from_secs(3600),
        );
        let base_pubkey = public_key_of_secret(&base.secret);
        let found = mgr.get_trusted_credential_by_pubkey(&base_pubkey).unwrap();
        assert_eq!(found.pubkey, base_pubkey);
        assert_eq!(found.groups, vec!["guest".to_string()]);

        let managed = managed_credential("managed", 3, current_unix_timestamp() + 60);
        mgr.install_initial_managed_credentials(std::slice::from_ref(&managed))
            .unwrap();
        let managed_pubkey = public_key_of_secret(&managed.credential_secret);
        assert_eq!(
            mgr.get_trusted_credential_by_pubkey(&managed_pubkey)
                .unwrap()
                .groups,
            vec!["ops".to_string()]
        );

        let ephemeral_pubkey = [9u8; 32];
        let ephemeral_id = mgr
            .register_ephemeral_credential(ephemeral_pubkey, vec!["attached".to_string()])
            .unwrap();
        assert_eq!(
            mgr.get_trusted_credential_by_pubkey(&ephemeral_pubkey)
                .unwrap()
                .groups,
            vec!["attached".to_string()]
        );

        assert!(mgr.get_trusted_credential_by_pubkey(&[1u8; 32]).is_none());

        assert!(mgr.revoke_credential(&base.credential_id).unwrap());
        assert!(mgr.get_trusted_credential_by_pubkey(&base_pubkey).is_none());
        assert!(mgr.revoke_ephemeral_credential(ephemeral_id));
        assert!(
            mgr.get_trusted_credential_by_pubkey(&ephemeral_pubkey)
                .is_none()
        );
    }

    #[test]
    fn trusted_credential_by_pubkey_skips_expired_credentials() {
        let mgr = CredentialManager::new();
        let expired =
            mgr.generate_credential(vec!["guest".to_string()], false, vec![], Duration::ZERO);
        assert!(
            mgr.get_trusted_credential_by_pubkey(&public_key_of_secret(&expired.secret))
                .is_none()
        );

        let managed = managed_credential("expired-managed", 4, current_unix_timestamp() - 1);
        mgr.install_initial_managed_credentials(std::slice::from_ref(&managed))
            .unwrap();
        assert!(
            mgr.get_trusted_credential_by_pubkey(&public_key_of_secret(&managed.credential_secret))
                .is_none()
        );
    }

    #[test]
    fn fixed_id_reuses_existing_secret() {
        let mgr = CredentialManager::new();
        let fixed_id = "fixed-credential-id".to_string();
        let first = mgr.generate_credential_with_id(
            vec!["group-a".to_string()],
            false,
            vec!["10.0.0.0/24".to_string()],
            Duration::from_secs(3600),
            Some(fixed_id.clone()),
        );
        let second = mgr.generate_credential_with_id(
            vec!["group-b".to_string()],
            true,
            vec!["192.168.0.0/16".to_string()],
            Duration::from_secs(7200),
            Some(fixed_id.clone()),
        );

        assert_eq!(first.credential_id, fixed_id);
        assert_eq!(second.credential_id, fixed_id);
        assert_eq!(first.secret, second.secret);
        assert!(first.changed);
        assert!(!second.changed);

        let list = mgr.list_credentials();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].credential_id, fixed_id);
        assert_eq!(list[0].groups, vec!["group-a".to_string()]);
        assert!(!list[0].allow_relay);
        assert_eq!(list[0].allowed_proxy_cidrs, vec!["10.0.0.0/24".to_string()]);
        assert_eq!(list[0].reusable, Some(true));
        assert_eq!(list[0].public_key_fingerprint.len(), 64);
    }

    #[test]
    fn upsert_credential_preserves_key_attributes_and_storage() {
        let source = CredentialManager::new();
        let generated = source
            .generate_credential_with_options(CredentialCreateOptions {
                groups: vec!["users".to_string()],
                allow_relay: false,
                allowed_proxy_cidrs: vec!["10.0.0.0/8".to_string()],
                ttl: Duration::from_secs(3600),
                credential_id: Some("shared-id".to_string()),
                reusable: false,
            })
            .unwrap();
        let source_info = source.list_credentials().remove(0);
        let options = CredentialUpsertOptions {
            credential_id: generated.credential_id,
            credential_secret: generated.secret,
            groups: source_info.groups.clone(),
            allow_relay: source_info.allow_relay,
            allowed_proxy_cidrs: source_info.allowed_proxy_cidrs.clone(),
            expiry_unix: source_info.expiry_unix,
            reusable: source_info.reusable.unwrap(),
        };

        let storage = Arc::new(MemoryCredentialStorage::default());
        let target = CredentialManager::from_storage(storage.clone());
        assert!(target.upsert_credential(options.clone()).unwrap());
        assert!(!target.upsert_credential(options).unwrap());
        assert_eq!(target.list_credentials(), vec![source_info.clone()]);
        assert_eq!(
            CredentialManager::from_storage(storage).list_credentials(),
            vec![source_info]
        );
    }

    #[test]
    fn upsert_credential_can_retry_after_storage_failure() {
        let source = CredentialManager::new();
        let generated =
            source.generate_credential(vec![], false, vec![], Duration::from_secs(3600));
        let options = CredentialUpsertOptions {
            credential_id: generated.credential_id,
            credential_secret: generated.secret,
            groups: vec!["users".to_string()],
            allow_relay: false,
            allowed_proxy_cidrs: vec![],
            expiry_unix: generated.expiry_unix,
            reusable: true,
        };

        let storage = Arc::new(FailOnceCredentialStorage::default());
        let target = CredentialManager::from_storage(storage.clone());
        assert!(target.upsert_credential(options.clone()).is_err());
        assert!(target.list_credentials().is_empty());

        assert!(target.upsert_credential(options).unwrap());
        assert_eq!(target.list_credentials().len(), 1);
        assert_eq!(
            CredentialManager::from_storage(storage)
                .list_credentials()
                .len(),
            1
        );
    }

    #[test]
    fn upsert_credential_rejects_public_key_assigned_to_another_id() {
        let source = CredentialManager::new();
        let generated =
            source.generate_credential(vec![], false, vec![], Duration::from_secs(3600));
        let options = CredentialUpsertOptions {
            credential_id: "original-id".to_string(),
            credential_secret: generated.secret,
            groups: vec!["users".to_string()],
            allow_relay: false,
            allowed_proxy_cidrs: vec![],
            expiry_unix: generated.expiry_unix,
            reusable: true,
        };

        let target = CredentialManager::new();
        assert!(target.upsert_credential(options.clone()).unwrap());

        let duplicate = CredentialUpsertOptions {
            credential_id: "duplicate-id".to_string(),
            groups: vec!["admins".to_string()],
            ..options
        };
        assert_eq!(
            target.upsert_credential(duplicate).unwrap_err().to_string(),
            "credential_secret is already used by another credential_id"
        );

        let credentials = target.list_credentials();
        assert_eq!(credentials.len(), 1);
        assert_eq!(credentials[0].credential_id, "original-id");
        assert_eq!(credentials[0].groups, vec!["users".to_string()]);
    }

    #[test]
    fn upsert_cannot_resurrect_a_revoked_credential() {
        let mgr = CredentialManager::new();
        let generated = mgr
            .try_generate_with_id(vec![], vec![], Duration::from_secs(3600), "revoked-id")
            .unwrap();
        assert!(mgr.revoke_credential("revoked-id").unwrap());

        let reimport = CredentialUpsertOptions {
            credential_id: "revoked-id".to_owned(),
            credential_secret: generated.secret.clone(),
            groups: vec![],
            allow_relay: false,
            allowed_proxy_cidrs: vec![],
            expiry_unix: generated.expiry_unix,
            reusable: true,
        };
        assert!(matches!(
            mgr.upsert_credential(reimport.clone()),
            Err(CredentialManagerError::CredentialRevoked)
        ));
        // The revoked key cannot come back under another ID either.
        assert!(
            mgr.upsert_credential(CredentialUpsertOptions {
                credential_id: "other-id".to_owned(),
                ..reimport
            })
            .is_err()
        );
        assert!(!mgr.is_pubkey_trusted(&public_key_of(&generated.secret)));
        assert!(mgr.list_credentials().is_empty());
    }

    #[test]
    fn expired_credentials_are_filtered() {
        let mgr = CredentialManager::new();
        mgr.generate_credential(vec![], false, vec![], Duration::from_secs(3600));
        mgr.generate_credential(vec![], false, vec![], Duration::from_secs(0));

        assert_eq!(mgr.list_credentials().len(), 1);
        assert!(mgr.remove_expired_credentials());
        assert_eq!(mgr.list_credentials().len(), 1);
    }

    #[test]
    fn expiry_is_reported_once_and_keeps_the_lineage() {
        let storage = Arc::new(MemoryCredentialStorage::default());
        let mgr = CredentialManager::from_storage(storage.clone());
        let now = current_unix_timestamp();
        mgr.try_generate_with_id(vec![], vec![], Duration::from_secs(0), "expired-id")
            .unwrap();

        assert!(mgr.remove_expired_credentials_at(now + 1));
        assert!(!mgr.remove_expired_credentials_at(now + 2));
        assert!(mgr.state.lock().unwrap().base.contains_key("expired-id"));
        assert!(storage.snapshot()["credentials"]["expired-id"].is_object());
        assert!(matches!(
            mgr.try_generate_with_id(vec![], vec![], Duration::from_secs(3600), "expired-id"),
            Err(CredentialManagerError::CredentialExpired)
        ));

        let restored = CredentialManager::from_storage(storage);
        assert!(matches!(
            restored.try_generate_with_id(vec![], vec![], Duration::from_secs(3600), "expired-id"),
            Err(CredentialManagerError::CredentialExpired)
        ));
        // A restarted manager reports the old expiry once more.
        assert!(restored.remove_expired_credentials_at(now + 2));
    }

    #[test]
    fn injected_storage_loads_and_persists_mutations() {
        let storage = Arc::new(MemoryCredentialStorage::default());
        let manager = CredentialManager::from_storage(storage.clone());
        let generated =
            manager.generate_credential(vec![], false, vec![], Duration::from_secs(3600));

        let reloaded = CredentialManager::from_storage(storage.clone());
        assert_eq!(
            reloaded.list_credentials()[0].credential_id,
            generated.credential_id
        );

        assert!(manager.revoke_credential(&generated.credential_id).unwrap());
        let reloaded = CredentialManager::from_storage(storage);
        assert!(reloaded.list_credentials().is_empty());
    }

    #[test]
    fn stored_credentials_normalize_allowed_proxy_cidrs_on_load() {
        let (storage, credential_id) = credential_storage_with_proxy_cidr(" 10.0.0.0/24 ");

        let manager = CredentialManager::from_storage(storage);

        assert_eq!(manager.list_credentials()[0].credential_id, credential_id);
        assert_eq!(
            manager.list_credentials()[0].allowed_proxy_cidrs,
            ["10.0.0.0/24"]
        );
    }

    #[test]
    fn stored_credentials_with_invalid_proxy_cidr_fail_closed() {
        let (storage, _credential_id) = credential_storage_with_proxy_cidr("not-a-cidr");

        assert!(matches!(
            CredentialManager::try_from_storage(storage.clone()),
            Err(CredentialManagerError::InvalidStorageData)
        ));
        let manager = CredentialManager::from_storage(storage);

        assert!(manager.list_credentials().is_empty());
        let error = manager
            .install_initial_managed_credentials(&[])
            .unwrap_err();
        assert!(
            error.contains("credential storage is unavailable"),
            "{error}"
        );
        assert!(error.contains("invalid data"), "{error}");
    }

    #[test]
    fn credential_storage_schema_remains_flat() {
        let storage = Arc::new(MemoryCredentialStorage::default());
        let manager = CredentialManager::from_storage(storage.clone());
        let generated = manager.generate_credential(
            vec!["ops".to_owned()],
            true,
            vec!["10.0.0.0/24".to_owned()],
            Duration::from_secs(3600),
        );

        let mut snapshot = storage.snapshot();
        assert_eq!(snapshot["version"], CREDENTIAL_FILE_VERSION);
        let entry = &snapshot["credentials"][&generated.credential_id];

        assert!(entry.get("grant").is_none());
        assert_eq!(entry["groups"][0], "ops");
        assert_eq!(entry["allowed_proxy_cidrs"][0], "10.0.0.0/24");
        assert_eq!(entry["allow_relay"], true);
        assert_eq!(entry["reusable"], true);
        assert!(entry["revoked_at_unix"].is_null());

        // The unversioned map of upstream EasyTier still loads, and an
        // entry without `reusable` stays reusable.
        let mut legacy = snapshot["credentials"].take();
        legacy[&generated.credential_id]
            .as_object_mut()
            .unwrap()
            .remove("revoked_at_unix");
        legacy[&generated.credential_id]
            .as_object_mut()
            .unwrap()
            .remove("reusable");
        let loaded = CredentialManager::decode_snapshot(&legacy.to_string()).unwrap();
        assert!(loaded[&generated.credential_id].grant.reusable);
    }

    #[test]
    fn malformed_storage_is_fail_closed() {
        let storage = Arc::new(MemoryCredentialStorage {
            serialized: Mutex::new(Some("not json".to_owned())),
        });

        let manager = CredentialManager::from_storage(storage);

        assert!(manager.list_credentials().is_empty());
        assert!(manager.install_initial_managed_credentials(&[]).is_err());
    }

    #[test]
    fn unreadable_storage_fails_closed() {
        let storage = Arc::new(UnreadableCredentialStorage);
        assert!(matches!(
            CredentialManager::try_from_storage(storage.clone()),
            Err(CredentialManagerError::StorageUnavailable(_))
        ));

        let manager = CredentialManager::from_storage(storage);
        assert!(matches!(
            manager.generate_credential_with_options(CredentialCreateOptions {
                groups: Vec::new(),
                allow_relay: false,
                allowed_proxy_cidrs: Vec::new(),
                ttl: Duration::from_secs(60),
                credential_id: None,
                reusable: true,
            }),
            Err(CredentialManagerError::StorageUnavailable(_))
        ));
        assert!(matches!(
            manager.revoke_credential("any"),
            Err(CredentialManagerError::StorageUnavailable(_))
        ));
        assert!(manager.install_initial_managed_credentials(&[]).is_err());
    }

    #[test]
    fn ephemeral_credentials_are_trusted_but_not_persisted_or_listed() {
        let storage = Arc::new(MemoryCredentialStorage::default());
        let manager = CredentialManager::from_storage(storage.clone());
        let private = StaticSecret::from([7u8; 32]);
        let public = *PublicKey::from(&private).as_bytes();

        let credential_id = manager
            .register_ephemeral_credential(public, vec!["ops".to_owned()])
            .unwrap();

        assert!(manager.is_pubkey_trusted(&public));
        let trusted = manager.get_trusted_pubkeys("network-secret");
        assert_eq!(trusted.len(), 1);
        let credential = trusted[0].credential.as_ref().unwrap();
        assert_eq!(credential.pubkey, public);
        assert_eq!(credential.groups, ["ops"]);
        assert!(!credential.allow_relay);
        assert!(credential.allowed_proxy_cidrs.is_empty());
        assert_eq!(credential.reusable, Some(false));
        assert!(manager.list_credentials().is_empty());
        assert!(storage.serialized.lock().unwrap().is_none());

        assert!(manager.revoke_ephemeral_credential(credential_id));
        assert!(!manager.is_pubkey_trusted(&public));
        assert!(manager.get_trusted_pubkeys("network-secret").is_empty());
        assert!(storage.serialized.lock().unwrap().is_none());
    }

    /// Trap T-d of the 2.7 port: the lookup must cover all three credential
    /// sets, and expiry and revocation must hold for each of them.
    #[test]
    fn trusted_credential_lookup_covers_every_set_and_respects_expiry_and_revocation() {
        let mgr = CredentialManager::new();
        let now = current_unix_timestamp();

        let base = mgr
            .try_generate_with_id(
                vec!["easytier:direct-tcp".to_owned(), "device".to_owned()],
                vec![],
                Duration::from_secs(3600),
                "base",
            )
            .unwrap();
        let base_revoked = mgr
            .try_generate_with_id(
                vec!["easytier:direct-tcp".to_owned()],
                vec![],
                Duration::from_secs(3600),
                "base-revoked",
            )
            .unwrap();
        assert!(mgr.revoke_credential("base-revoked").unwrap());
        let base_expired = mgr
            .try_generate_with_id(
                vec!["easytier:direct-tcp".to_owned()],
                vec![],
                Duration::from_secs(0),
                "base-expired",
            )
            .unwrap();

        let managed = managed_credential("managed", 11, now + 3600);
        let managed_expired = managed_credential("managed-expired", 12, now - 1);
        mgr.install_initial_managed_credentials(&[managed.clone(), managed_expired.clone()])
            .unwrap();

        let ephemeral_key = *PublicKey::from(&StaticSecret::from([13u8; 32])).as_bytes();
        mgr.register_ephemeral_credential(ephemeral_key, vec!["attached".to_owned()])
            .unwrap();
        let ephemeral_expired_key = *PublicKey::from(&StaticSecret::from([14u8; 32])).as_bytes();
        let expired_ephemeral_id = mgr
            .register_ephemeral_credential(ephemeral_expired_key, vec!["attached".to_owned()])
            .unwrap();
        mgr.state
            .lock()
            .unwrap()
            .ephemeral
            .get_mut(&expired_ephemeral_id)
            .unwrap()
            .expiry_unix = now - 1;
        let ephemeral_revoked_key = *PublicKey::from(&StaticSecret::from([15u8; 32])).as_bytes();
        let revoked_ephemeral_id = mgr
            .register_ephemeral_credential(ephemeral_revoked_key, vec!["attached".to_owned()])
            .unwrap();
        assert!(mgr.revoke_ephemeral_credential(revoked_ephemeral_id));

        let groups_of = |key: &[u8]| {
            mgr.get_trusted_credential_by_pubkey(key)
                .map(|credential| credential.groups)
        };
        assert_eq!(
            groups_of(&public_key_of(&base.secret)),
            Some(vec!["easytier:direct-tcp".to_owned(), "device".to_owned()])
        );
        assert_eq!(
            groups_of(&public_key_of(&managed.credential_secret)),
            Some(vec!["ops".to_owned()])
        );
        assert_eq!(groups_of(&ephemeral_key), Some(vec!["attached".to_owned()]));

        let untrusted = [
            public_key_of(&base_revoked.secret),
            public_key_of(&base_expired.secret),
            public_key_of(&managed_expired.credential_secret),
            ephemeral_expired_key,
            ephemeral_revoked_key,
            [42u8; 32],
        ];
        for key in untrusted {
            assert_eq!(groups_of(&key), None);
            assert!(!mgr.is_pubkey_trusted(&key));
        }

        let mut trusted = mgr
            .get_trusted_pubkeys("sec")
            .into_iter()
            .map(|proof| proof.credential.unwrap().pubkey)
            .collect::<Vec<_>>();
        trusted.sort();
        let mut expected = vec![
            public_key_of(&base.secret).to_vec(),
            public_key_of(&managed.credential_secret).to_vec(),
            ephemeral_key.to_vec(),
        ];
        expected.sort();
        assert_eq!(trusted, expected);
    }

    /// Giga 6a582fc: a revoked authority ID is a tombstone, so it can never
    /// be issued again, also after a restart.
    #[test]
    fn test_revocation_tombstone_survives_restart_and_prevents_reissue() {
        let storage = Arc::new(MemoryCredentialStorage::default());
        let fixed_id = "revoked-authority-id";
        let public_key;

        {
            let mgr = CredentialManager::try_from_storage(storage.clone()).unwrap();
            let generated = mgr
                .try_generate_with_id(
                    vec!["canary".to_string()],
                    vec!["10.254.240.16/32".to_string()],
                    Duration::from_secs(3600),
                    fixed_id,
                )
                .unwrap();
            public_key = public_key_of(&generated.secret);
            assert!(mgr.revoke_credential(fixed_id).unwrap());
            assert!(!mgr.is_pubkey_trusted(&public_key));
        }

        assert!(
            storage.snapshot()["credentials"][fixed_id]["revoked_at_unix"]
                .as_i64()
                .is_some()
        );
        let mgr = CredentialManager::try_from_storage(storage).unwrap();
        assert!(!mgr.is_pubkey_trusted(&public_key));
        assert!(mgr.get_trusted_credential_by_pubkey(&public_key).is_none());
        assert!(mgr.list_credentials().is_empty());
        assert!(!mgr.revoke_credential(fixed_id).unwrap());
        assert!(matches!(
            mgr.try_generate_with_id(
                vec!["canary".to_string()],
                vec![],
                Duration::from_secs(3600),
                fixed_id,
            ),
            Err(CredentialManagerError::CredentialRevoked)
        ));
    }

    /// Giga 6a582fc: a retried issue of an existing ID returns the secret
    /// only after the credential is stored again.
    #[test]
    fn test_idempotent_issue_repairs_missing_storage_before_returning_secret() {
        let storage = Arc::new(MemoryCredentialStorage::default());
        let fixed_id = "persisted-retry-id";
        let mgr = CredentialManager::try_from_storage(storage.clone()).unwrap();
        let original = mgr
            .try_generate_with_id(
                vec!["canary".to_string()],
                vec!["10.254.240.16/32".to_string()],
                Duration::from_secs(3600),
                fixed_id,
            )
            .unwrap();

        // The stored snapshot is lost (deleted file).
        *storage.serialized.lock().unwrap() = None;
        let retried = mgr
            .try_generate_with_id(
                vec!["ignored-on-retry".to_string()],
                vec![],
                Duration::from_secs(3600),
                fixed_id,
            )
            .unwrap();
        assert_eq!(retried.secret, original.secret);
        assert!(!retried.changed);
        assert!(storage.serialized.lock().unwrap().is_some());

        drop(mgr);
        let restored = CredentialManager::try_from_storage(storage).unwrap();
        let restored_issue = restored
            .try_generate_with_id(vec![], vec![], Duration::from_secs(3600), fixed_id)
            .unwrap();
        assert_eq!(restored_issue.secret, original.secret);
        assert_eq!(restored.list_credentials()[0].groups, ["canary"]);
    }

    #[test]
    fn idempotent_issue_fails_when_storage_cannot_be_repaired() {
        let storage = Arc::new(SwitchableCredentialStorage::default());
        let mgr = CredentialManager::try_from_storage(storage.clone()).unwrap();
        mgr.try_generate_with_id(vec![], vec![], Duration::from_secs(3600), "retry-id")
            .unwrap();

        storage.fail_store.store(true, Ordering::SeqCst);
        assert!(matches!(
            mgr.try_generate_with_id(vec![], vec![], Duration::from_secs(3600), "retry-id"),
            Err(CredentialManagerError::StorageWrite(_))
        ));
    }

    /// Giga 6a582fc: malformed, unknown or inconsistent storage is refused
    /// as a whole instead of being partially trusted or silently replaced.
    #[test]
    fn test_corrupt_or_non_strict_storage_fails_closed() {
        let (public, secret) = key_pair_b64(7);
        let (other_public, _) = key_pair_b64(8);
        let entry = |id: &str, extra: &str| {
            format!(
                r#""{id}":{{"pubkey":"{public}","secret":"{secret}","groups":["g"],"allow_relay":false,"allowed_proxy_cidrs":[],"reusable":true,"expiry_unix":4102444800,"created_at_unix":1700000000{extra}}}"#
            )
        };
        let snapshot = |entries: &str| format!(r#"{{"version":1,"credentials":{{{entries}}}}}"#);
        let long_id = "x".repeat(MAX_CREDENTIAL_ID_BYTES + 1);
        let too_many_groups = format!(
            r#""many-groups":{{"pubkey":"{public}","secret":"{secret}","groups":[{}],"allow_relay":false,"allowed_proxy_cidrs":[],"reusable":true,"expiry_unix":4102444800,"created_at_unix":1700000000}}"#,
            vec!["\"g\""; MAX_GROUPS_PER_CREDENTIAL + 1].join(",")
        );

        let rejected = [
            "{not-json".to_owned(),
            r#"{"version":1,"credentials":{},"unexpected":true}"#.to_owned(),
            r#"{"version":2,"credentials":{}}"#.to_owned(),
            r#"{"credentials":{}}"#.to_owned(),
            r#"[]"#.to_owned(),
            snapshot(&entry("unknown-field", r#","unexpected":true"#)),
            format!(
                "{{{}}}",
                entry("legacy-unknown-field", r#","unexpected":true"#)
            ),
            format!(
                "{{{}}}",
                entry("legacy-revoked-field", r#","revoked_at_unix":1700000001"#)
            ),
            snapshot(&entry("revoked-before-created", r#","revoked_at_unix":1"#)),
            snapshot(&entry(" untrimmed-id", "")),
            snapshot(&entry("control\\u0007id", "")),
            snapshot(&entry(&long_id, "")),
            snapshot(&format!("{},{}", entry("first", ""), entry("same-key", ""))),
            snapshot(&entry("mismatched-key", "").replace(&public, &other_public)),
            snapshot(&entry("non-canonical-key", "").replace(&public, &public.replace('=', ""))),
            snapshot(&entry("empty-group", "").replace(r#"["g"]"#, r#"[""]"#)),
            snapshot(&entry("bad-cidr", "").replace(
                r#""allowed_proxy_cidrs":[]"#,
                r#""allowed_proxy_cidrs":["10.0.0.1/8"]"#,
            )),
            snapshot(&entry("expiry-before-created", "").replace("4102444800", "1")),
            snapshot(&too_many_groups),
        ];
        for serialized in rejected {
            let storage = MemoryCredentialStorage::with(&serialized);
            assert!(
                matches!(
                    CredentialManager::try_from_storage(storage.clone()),
                    Err(CredentialManagerError::InvalidStorageData)
                ),
                "accepted: {serialized}"
            );
            let manager = CredentialManager::from_storage(storage);
            assert!(!manager.is_pubkey_trusted(&public_key_of(&secret)));
            assert!(manager.install_initial_managed_credentials(&[]).is_err());
        }

        // The same entry is accepted once it is well formed.
        let storage = MemoryCredentialStorage::with(&snapshot(&entry("valid", "")));
        let manager = CredentialManager::try_from_storage(storage).unwrap();
        assert!(manager.is_pubkey_trusted(&public_key_of(&secret)));
    }

    #[test]
    fn too_many_stored_credentials_fail_closed() {
        let (public, secret) = key_pair_b64(7);
        let entries = (0..=MAX_CREDENTIALS)
            .map(|index| {
                format!(
                    r#""id-{index}":{{"pubkey":"{public}","secret":"{secret}","groups":[],"allow_relay":false,"allowed_proxy_cidrs":[],"reusable":true,"expiry_unix":4102444800,"created_at_unix":1700000000}}"#
                )
            })
            .collect::<Vec<_>>()
            .join(",");
        let storage = MemoryCredentialStorage::with(&format!(
            r#"{{"version":1,"credentials":{{{entries}}}}}"#
        ));
        assert!(matches!(
            CredentialManager::try_from_storage(storage),
            Err(CredentialManagerError::InvalidStorageData)
        ));
    }

    /// Giga 6a582fc: the size limit is checked before the snapshot is
    /// parsed. (The file storage also checks it before reading.)
    #[test]
    fn test_oversized_storage_fails_closed_before_parse() {
        let oversized = "x".repeat(MAX_CREDENTIAL_FILE_BYTES as usize + 1);
        assert!(matches!(
            CredentialManager::try_from_storage(MemoryCredentialStorage::with(&oversized)),
            Err(CredentialManagerError::StorageTooLarge)
        ));
    }

    #[test]
    fn credentials_beyond_the_limits_are_not_issued() {
        let storage = Arc::new(MemoryCredentialStorage::default());
        let mgr = CredentialManager::try_from_storage(storage.clone()).unwrap();

        let too_many_groups = (0..=MAX_GROUPS_PER_CREDENTIAL)
            .map(|index| format!("group-{index}"))
            .collect::<Vec<_>>();
        let long_group = vec!["g".repeat(MAX_GROUP_BYTES + 1)];
        let too_many_cidrs = vec!["10.0.0.0/24".to_owned(); MAX_ALLOWED_PROXY_CIDRS + 1];
        let long_id = "x".repeat(MAX_CREDENTIAL_ID_BYTES + 1);
        for (groups, cidrs, id) in [
            (too_many_groups, vec![], "groups"),
            (long_group, vec![], "group"),
            (vec![String::new()], vec![], "empty-group"),
            (vec![], too_many_cidrs, "cidrs"),
            (vec![], vec![], long_id.as_str()),
            (vec![], vec![], "control\u{7}"),
        ] {
            assert!(matches!(
                mgr.try_generate_with_id(groups, cidrs, Duration::from_secs(60), id),
                Err(CredentialManagerError::InvalidStorageData)
            ));
        }
        assert!(matches!(
            mgr.try_generate_with_id(vec![], vec![], Duration::from_secs(u64::MAX), "ttl"),
            Err(CredentialManagerError::InvalidLifetime)
        ));
        assert!(matches!(
            mgr.try_generate_with_id(
                vec![],
                vec![],
                Duration::from_secs(i64::MAX as u64),
                "ttl-overflow"
            ),
            Err(CredentialManagerError::InvalidLifetime)
        ));
        assert!(mgr.list_credentials().is_empty());
        assert!(storage.serialized.lock().unwrap().is_none());
    }

    /// Giga 6a582fc: a failed write neither publishes the new credential
    /// nor changes what the manager trusts.
    #[test]
    fn test_write_failure_does_not_publish_credential_or_mutate_memory() {
        let storage = Arc::new(FailOnceCredentialStorage::default());
        let mgr = CredentialManager::try_from_storage(storage.clone()).unwrap();

        assert!(matches!(
            mgr.try_generate_with_id(
                vec!["canary".to_string()],
                vec![],
                Duration::from_secs(3600),
                "write-failure-id",
            ),
            Err(CredentialManagerError::StorageWrite(_))
        ));
        assert!(mgr.list_credentials().is_empty());
        assert!(mgr.get_trusted_pubkeys("sec").is_empty());
        assert!(storage.serialized.lock().unwrap().is_none());
    }

    /// Giga 6a582fc: a revocation that cannot be stored is not applied, so
    /// memory and disk agree and the operator can retry.
    #[test]
    fn test_revocation_write_failure_keeps_active_lineage_in_memory_and_on_disk() {
        let storage = Arc::new(SwitchableCredentialStorage::default());
        let mgr = CredentialManager::try_from_storage(storage.clone()).unwrap();
        let generated = mgr
            .try_generate_with_id(
                vec!["canary".to_string()],
                vec![],
                Duration::from_secs(3600),
                "revoke-write-failure-id",
            )
            .unwrap();
        let public_key = public_key_of(&generated.secret);

        storage.fail_store.store(true, Ordering::SeqCst);
        assert!(matches!(
            mgr.revoke_credential("revoke-write-failure-id"),
            Err(CredentialManagerError::StorageWrite(_))
        ));
        assert!(mgr.is_pubkey_trusted(&public_key));

        storage.fail_store.store(false, Ordering::SeqCst);
        drop(mgr);
        let restored = CredentialManager::try_from_storage(storage).unwrap();
        assert!(restored.is_pubkey_trusted(&public_key));
        assert!(
            restored
                .revoke_credential("revoke-write-failure-id")
                .unwrap()
        );
        assert!(!restored.is_pubkey_trusted(&public_key));
    }

    #[test]
    fn test_load_old_credentials_default_to_reusable() {
        let (public_b64, secret_b64) = key_pair_b64(7);
        let storage = MemoryCredentialStorage::with(&format!(
            r#"{{
  "legacy-id": {{
    "pubkey": "{public_b64}",
    "secret": "{secret_b64}",
    "groups": ["legacy"],
    "allow_relay": false,
    "allowed_proxy_cidrs": [],
    "expiry_unix": 4102444800,
    "created_at_unix": 1700000000
  }}
}}"#
        ));

        let mgr = CredentialManager::try_from_storage(storage.clone()).unwrap();
        let list = mgr.list_credentials();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].credential_id, "legacy-id");
        assert_eq!(list[0].reusable, Some(true));

        // The next write upgrades the file to the versioned snapshot.
        mgr.generate_credential(vec![], false, vec![], Duration::from_secs(60));
        let snapshot = storage.snapshot();
        assert_eq!(snapshot["version"], CREDENTIAL_FILE_VERSION);
        assert_eq!(snapshot["credentials"]["legacy-id"]["groups"][0], "legacy");
    }

    /// The reader of Giga's 2.6.3 authority (6a582fc), kept verbatim in
    /// shape: a 2.6.3 authority must be able to read what 2.7 writes.
    mod giga_263_reader {
        use std::collections::HashMap;

        use serde::Deserialize;

        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        #[allow(dead_code)]
        pub struct CredentialEntry {
            pub pubkey: String,
            pub secret: String,
            pub groups: Vec<String>,
            pub allow_relay: bool,
            pub allowed_proxy_cidrs: Vec<String>,
            pub reusable: bool,
            pub expiry_unix: i64,
            pub created_at_unix: i64,
            #[serde(default)]
            pub revoked_at_unix: Option<i64>,
        }

        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        pub struct CredentialSnapshot {
            pub version: u32,
            pub credentials: HashMap<String, CredentialEntry>,
        }
    }

    /// Compatibility with Giga's 2.6.3 authority: a 2.7 binary loads the
    /// credential file 2.6.3 writes (compact `serde_json::to_vec` of the
    /// version 1 snapshot), keeps its tombstones and expired IDs, and writes
    /// a file the 2.6.3 reader accepts.
    #[test]
    fn loads_and_writes_the_giga_263_authority_file() {
        let (active_public, active_secret) = key_pair_b64(21);
        let (revoked_public, revoked_secret) = key_pair_b64(22);
        let (expired_public, expired_secret) = key_pair_b64(23);
        let written_by_263 = format!(
            concat!(
                r#"{{"version":1,"credentials":{{"#,
                r#""giga-active":{{"pubkey":"{ap}","secret":"{as_}","groups":["easytier:direct-tcp","device-0001"],"allow_relay":false,"allowed_proxy_cidrs":["10.254.240.16/32"],"reusable":false,"expiry_unix":4102444800,"created_at_unix":1700000000,"revoked_at_unix":null}},"#,
                r#""giga-revoked":{{"pubkey":"{rp}","secret":"{rs}","groups":["easytier:direct-tcp","device-0002"],"allow_relay":false,"allowed_proxy_cidrs":[],"reusable":false,"expiry_unix":4102444800,"created_at_unix":1700000000,"revoked_at_unix":1700000100}},"#,
                r#""giga-expired":{{"pubkey":"{ep}","secret":"{es}","groups":["easytier:direct-tcp"],"allow_relay":false,"allowed_proxy_cidrs":[],"reusable":true,"expiry_unix":1700003600,"created_at_unix":1700000000,"revoked_at_unix":null}}"#,
                r#"}}}}"#
            ),
            ap = active_public,
            as_ = active_secret,
            rp = revoked_public,
            rs = revoked_secret,
            ep = expired_public,
            es = expired_secret,
        );
        let storage = MemoryCredentialStorage::with(&written_by_263);
        let mgr = CredentialManager::try_from_storage(storage.clone()).unwrap();

        let active = mgr
            .get_trusted_credential_by_pubkey(&public_key_of(&active_secret))
            .unwrap();
        assert_eq!(active.groups, ["easytier:direct-tcp", "device-0001"]);
        assert_eq!(active.allowed_proxy_cidrs, ["10.254.240.16/32"]);
        assert_eq!(active.reusable, Some(false));
        assert!(!mgr.is_pubkey_trusted(&public_key_of(&revoked_secret)));
        assert!(!mgr.is_pubkey_trusted(&public_key_of(&expired_secret)));
        assert_eq!(mgr.list_credentials().len(), 1);
        assert_eq!(
            mgr.try_generate_with_id(vec![], vec![], Duration::from_secs(60), "giga-active")
                .unwrap()
                .secret,
            active_secret
        );
        assert!(matches!(
            mgr.try_generate_with_id(vec![], vec![], Duration::from_secs(60), "giga-revoked"),
            Err(CredentialManagerError::CredentialRevoked)
        ));
        assert!(matches!(
            mgr.try_generate_with_id(vec![], vec![], Duration::from_secs(60), "giga-expired"),
            Err(CredentialManagerError::CredentialExpired)
        ));

        mgr.try_generate_with_id(
            vec!["easytier:direct-tcp".to_owned()],
            vec![],
            Duration::from_secs(60),
            "issued-by-27",
        )
        .unwrap();
        assert!(mgr.revoke_credential("giga-active").unwrap());

        let written_by_27 = storage.serialized.lock().unwrap().clone().unwrap();
        let read_by_263: giga_263_reader::CredentialSnapshot =
            serde_json::from_str(&written_by_27).unwrap();
        assert_eq!(read_by_263.version, 1);
        assert_eq!(read_by_263.credentials.len(), 4);
        assert!(
            read_by_263.credentials["giga-active"]
                .revoked_at_unix
                .is_some()
        );
        assert_eq!(
            read_by_263.credentials["giga-revoked"].revoked_at_unix,
            Some(1700000100)
        );
        assert!(
            read_by_263.credentials["giga-expired"]
                .revoked_at_unix
                .is_none()
        );
        assert!(
            read_by_263.credentials["issued-by-27"]
                .revoked_at_unix
                .is_none()
        );
        assert_eq!(read_by_263.credentials["giga-active"].secret, active_secret);
    }

    #[cfg(feature = "web-client")]
    #[test]
    fn managed_credentials_work_without_base_storage_and_expire_in_place() {
        let manager = CredentialManager::new();
        let active = managed_credential("active", 1, current_unix_timestamp() + 60);
        let expired = managed_credential("expired", 2, current_unix_timestamp() - 1);

        manager
            .install_initial_managed_credentials(&[active.clone(), expired])
            .unwrap();

        assert_eq!(manager.list_credentials().len(), 1);
        assert_eq!(manager.list_credentials()[0].credential_id, "active");
        let private_bytes: [u8; 32] = BASE64_STANDARD
            .decode(active.credential_secret)
            .unwrap()
            .try_into()
            .unwrap();
        let public = PublicKey::from(&StaticSecret::from(private_bytes));
        assert!(manager.is_pubkey_trusted(public.as_bytes()));

        let replacement = manager.validate_managed_credentials(&[]).unwrap();
        assert!(replacement.changed);
        assert!(CredentialManager::install_managed_credentials(replacement));
        assert!(manager.list_credentials().is_empty());
        assert!(
            manager
                .get_trusted_credential_by_pubkey(public.as_bytes())
                .is_none()
        );
    }

    #[cfg(feature = "web-client")]
    #[test]
    fn pending_managed_replacement_reserves_ids_and_public_keys() {
        let manager = CredentialManager::new();
        let pending = managed_credential("pending", 5, current_unix_timestamp() + 60);
        let private_bytes: [u8; 32] = BASE64_STANDARD
            .decode(&pending.credential_secret)
            .unwrap()
            .try_into()
            .unwrap();
        let public = PublicKey::from(&StaticSecret::from(private_bytes));

        let replacement = manager
            .validate_managed_credentials(std::slice::from_ref(&pending))
            .unwrap();

        let error = manager
            .generate_credential_with_options(CredentialCreateOptions {
                groups: Vec::new(),
                allow_relay: false,
                allowed_proxy_cidrs: Vec::new(),
                ttl: Duration::from_secs(60),
                credential_id: Some("pending".to_owned()),
                reusable: true,
            })
            .unwrap_err();
        assert!(error.to_string().contains("managed by configuration"));
        assert!(
            manager
                .register_ephemeral_credential(*public.as_bytes(), Vec::new())
                .is_err()
        );
        assert!(!manager.is_pubkey_trusted(public.as_bytes()));
        assert!(
            manager
                .get_trusted_credential_by_pubkey(public.as_bytes())
                .is_none()
        );

        drop(replacement);
        assert!(
            manager
                .register_ephemeral_credential(*public.as_bytes(), Vec::new())
                .is_ok()
        );
    }

    #[cfg(feature = "web-client")]
    #[test]
    fn managed_and_base_credentials_must_be_disjoint() {
        let manager = CredentialManager::new();
        manager
            .install_initial_managed_credentials(&[managed_credential(
                "managed",
                3,
                current_unix_timestamp() + 60,
            )])
            .unwrap();

        let error = manager
            .generate_credential_with_options(CredentialCreateOptions {
                groups: Vec::new(),
                allow_relay: false,
                allowed_proxy_cidrs: Vec::new(),
                ttl: Duration::from_secs(60),
                credential_id: Some("managed".to_owned()),
                reusable: true,
            })
            .unwrap_err();
        assert!(error.to_string().contains("managed by configuration"));

        let generated =
            manager.generate_credential(Vec::new(), false, Vec::new(), Duration::from_secs(60));
        let conflicting = ManagedCredentialConfig {
            credential_id: "other".to_owned(),
            credential_secret: generated.secret,
            ..managed_credential("other", 4, current_unix_timestamp() + 60)
        };
        let error = manager
            .validate_managed_credentials(&[conflicting])
            .err()
            .unwrap();
        assert_eq!(error, "credential public key is already registered");
        // The rejected replacement must not have touched existing state.
        assert!(
            manager
                .list_credentials()
                .iter()
                .any(|info| info.credential_id == "managed")
        );
    }

    #[cfg(feature = "web-client")]
    #[test]
    fn managed_credentials_cannot_reuse_a_revoked_id_or_key() {
        let manager = CredentialManager::new();
        let generated = manager
            .try_generate_with_id(vec![], vec![], Duration::from_secs(60), "revoked")
            .unwrap();
        assert!(manager.revoke_credential("revoked").unwrap());

        let same_id = managed_credential("revoked", 9, current_unix_timestamp() + 60);
        assert!(manager.validate_managed_credentials(&[same_id]).is_err());
        let same_key = ManagedCredentialConfig {
            credential_secret: generated.secret.clone(),
            ..managed_credential("fresh-id", 9, current_unix_timestamp() + 60)
        };
        assert!(manager.validate_managed_credentials(&[same_key]).is_err());
        assert!(!manager.is_pubkey_trusted(&public_key_of(&generated.secret)));
    }
}
