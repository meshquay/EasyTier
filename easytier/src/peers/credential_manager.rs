use std::{
    collections::{HashMap, HashSet},
    fs::{File, OpenOptions},
    io::{self, Read, Write},
    path::{Path, PathBuf},
    sync::Mutex,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use serde::{Deserialize, Serialize};
use x25519_dalek::{PublicKey, StaticSecret};

use crate::proto::peer_rpc::{TrustedCredentialPubkey, TrustedCredentialPubkeyProof};

fn default_true() -> bool {
    true
}

const CREDENTIAL_FILE_VERSION: u32 = 1;
const MAX_CREDENTIAL_FILE_BYTES: u64 = 4 * 1024 * 1024;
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

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CredentialEntry {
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

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LegacyCredentialEntry {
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

impl From<LegacyCredentialEntry> for CredentialEntry {
    fn from(entry: LegacyCredentialEntry) -> Self {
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

impl CredentialEntry {
    fn is_active_at(&self, now: i64) -> bool {
        self.revoked_at_unix.is_none() && self.expiry_unix > now
    }

    fn to_trusted_credential(&self) -> Option<TrustedCredentialPubkey> {
        Some(TrustedCredentialPubkey {
            pubkey: CredentialManager::decode_pubkey_b64(&self.pubkey)?,
            groups: self.groups.clone(),
            allow_relay: self.allow_relay,
            expiry_unix: self.expiry_unix,
            allowed_proxy_cidrs: self.allowed_proxy_cidrs.clone(),
            reusable: Some(self.reusable),
        })
    }

    fn to_api_credential_info(
        &self,
        credential_id: &str,
    ) -> crate::proto::api::instance::CredentialInfo {
        crate::proto::api::instance::CredentialInfo {
            credential_id: credential_id.to_string(),
            groups: self.groups.clone(),
            allow_relay: self.allow_relay,
            expiry_unix: self.expiry_unix,
            allowed_proxy_cidrs: self.allowed_proxy_cidrs.clone(),
            reusable: Some(self.reusable),
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CredentialSnapshot {
    version: u32,
    credentials: HashMap<String, CredentialEntry>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum CredentialFileFormat {
    Snapshot(CredentialSnapshot),
    Legacy(HashMap<String, LegacyCredentialEntry>),
}

#[derive(Debug, thiserror::Error)]
pub enum CredentialManagerError {
    #[error("credential storage path must be absolute")]
    RelativeStoragePath,
    #[error("credential storage path must name a regular file")]
    InvalidStorageFile,
    #[error("credential storage parent must be a restricted directory")]
    InvalidStorageParent,
    #[error("an interrupted credential storage write requires operator recovery")]
    InterruptedWrite,
    #[error("credential storage exceeds the configured size limit")]
    StorageTooLarge,
    #[error("credential storage contains invalid data")]
    InvalidStorageData,
    #[error("credential storage I/O failed during {operation}: {source}")]
    StorageIo {
        operation: &'static str,
        #[source]
        source: io::Error,
    },
    #[error("credential authority ID is already revoked")]
    CredentialRevoked,
    #[error("credential authority ID is already expired")]
    CredentialExpired,
    #[error("credential lifetime is outside the supported range")]
    InvalidLifetime,
}

impl CredentialManagerError {
    fn io(operation: &'static str, source: io::Error) -> Self {
        Self::StorageIo { operation, source }
    }
}

pub struct CredentialManager {
    credentials: Mutex<HashMap<String, CredentialEntry>>,
    storage_path: Option<PathBuf>,
}

impl CredentialManager {
    pub fn new(storage_path: Option<PathBuf>) -> Self {
        Self::try_new(storage_path).unwrap_or_else(|error| {
            panic!("failed to initialize credential authority storage: {error}")
        })
    }

    pub fn try_new(storage_path: Option<PathBuf>) -> Result<Self, CredentialManagerError> {
        let credentials = if let Some(path) = storage_path.as_deref() {
            Self::validate_storage_path(path)?;
            let temp_path = Self::temporary_path(path)?;
            if temp_path
                .try_exists()
                .map_err(|error| CredentialManagerError::io("checking temporary file", error))?
            {
                return Err(CredentialManagerError::InterruptedWrite);
            }
            Self::load_from_disk(path)?
        } else {
            HashMap::new()
        };

        Ok(Self {
            credentials: Mutex::new(credentials),
            storage_path,
        })
    }

    pub fn generate_credential(
        &self,
        groups: Vec<String>,
        allow_relay: bool,
        allowed_proxy_cidrs: Vec<String>,
        ttl: Duration,
    ) -> (String, String) {
        self.try_generate_credential_with_options(
            groups,
            allow_relay,
            allowed_proxy_cidrs,
            ttl,
            None,
            true,
        )
        .unwrap_or_else(|error| panic!("failed to persist generated credential: {error}"))
    }

    pub fn generate_credential_with_id(
        &self,
        groups: Vec<String>,
        allow_relay: bool,
        allowed_proxy_cidrs: Vec<String>,
        ttl: Duration,
        credential_id: Option<String>,
    ) -> (String, String) {
        self.try_generate_credential_with_options(
            groups,
            allow_relay,
            allowed_proxy_cidrs,
            ttl,
            credential_id,
            true,
        )
        .unwrap_or_else(|error| panic!("failed to persist generated credential: {error}"))
    }

    pub fn generate_credential_with_options(
        &self,
        groups: Vec<String>,
        allow_relay: bool,
        allowed_proxy_cidrs: Vec<String>,
        ttl: Duration,
        credential_id: Option<String>,
        reusable: bool,
    ) -> (String, String) {
        self.try_generate_credential_with_options(
            groups,
            allow_relay,
            allowed_proxy_cidrs,
            ttl,
            credential_id,
            reusable,
        )
        .unwrap_or_else(|error| panic!("failed to persist generated credential: {error}"))
    }

    pub fn try_generate_credential_with_options(
        &self,
        groups: Vec<String>,
        allow_relay: bool,
        allowed_proxy_cidrs: Vec<String>,
        ttl: Duration,
        credential_id: Option<String>,
        reusable: bool,
    ) -> Result<(String, String), CredentialManagerError> {
        let mut credentials = self.credentials.lock().unwrap();
        let id = if let Some(id) = credential_id
            .map(|x| x.trim().to_string())
            .filter(|x| !x.is_empty())
        {
            if let Some(existing) = credentials.get(&id) {
                if existing.revoked_at_unix.is_some() {
                    return Err(CredentialManagerError::CredentialRevoked);
                }
                if !existing.is_active_at(current_unix_timestamp()) {
                    return Err(CredentialManagerError::CredentialExpired);
                }
                self.save_to_disk(&credentials)?;
                return Ok((id, existing.secret.clone()));
            }
            id
        } else {
            uuid::Uuid::new_v4().to_string()
        };

        let (entry, secret) =
            Self::build_entry(groups, allow_relay, allowed_proxy_cidrs, reusable, ttl)?;
        let mut next_credentials = credentials.clone();
        next_credentials.insert(id.clone(), entry);
        Self::validate_credentials(&next_credentials)?;
        self.save_to_disk(&next_credentials)?;
        *credentials = next_credentials;
        Ok((id, secret))
    }

    fn build_entry(
        groups: Vec<String>,
        allow_relay: bool,
        allowed_proxy_cidrs: Vec<String>,
        reusable: bool,
        ttl: Duration,
    ) -> Result<(CredentialEntry, String), CredentialManagerError> {
        let private = StaticSecret::random_from_rng(rand::rngs::OsRng);
        let public = PublicKey::from(&private);
        let pubkey = BASE64_STANDARD.encode(public.as_bytes());
        let secret = BASE64_STANDARD.encode(private.as_bytes());

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        let ttl_seconds =
            i64::try_from(ttl.as_secs()).map_err(|_| CredentialManagerError::InvalidLifetime)?;
        let expiry_unix = now
            .checked_add(ttl_seconds)
            .ok_or(CredentialManagerError::InvalidLifetime)?;

        let entry = CredentialEntry {
            pubkey,
            secret: secret.clone(),
            groups,
            allow_relay,
            allowed_proxy_cidrs,
            reusable,
            expiry_unix,
            created_at_unix: now,
            revoked_at_unix: None,
        };
        Ok((entry, secret))
    }

    pub fn revoke_credential(&self, credential_id: &str) -> bool {
        self.try_revoke_credential(credential_id)
            .unwrap_or_else(|error| panic!("failed to persist credential revocation: {error}"))
    }

    pub fn try_revoke_credential(
        &self,
        credential_id: &str,
    ) -> Result<bool, CredentialManagerError> {
        let mut credentials = self.credentials.lock().unwrap();
        let Some(existing) = credentials.get(credential_id) else {
            return Ok(false);
        };
        if existing.revoked_at_unix.is_some() {
            return Ok(false);
        }

        let mut next_credentials = credentials.clone();
        next_credentials
            .get_mut(credential_id)
            .expect("credential was present while manager lock was held")
            .revoked_at_unix = Some(current_unix_timestamp());
        self.save_to_disk(&next_credentials)?;
        *credentials = next_credentials;
        Ok(true)
    }

    pub fn get_trusted_pubkeys(&self, network_secret: &str) -> Vec<TrustedCredentialPubkeyProof> {
        let now = current_unix_timestamp();

        self.credentials
            .lock()
            .unwrap()
            .values()
            .filter(|entry| entry.is_active_at(now))
            .filter_map(|entry| {
                entry.to_trusted_credential().map(|credential| {
                    TrustedCredentialPubkeyProof::new_signed(credential, network_secret)
                })
            })
            .collect()
    }

    pub fn is_pubkey_trusted(&self, pubkey: &[u8]) -> bool {
        let now = current_unix_timestamp();

        let encoded = BASE64_STANDARD.encode(pubkey);
        self.credentials
            .lock()
            .unwrap()
            .values()
            .any(|entry| entry.pubkey == encoded && entry.is_active_at(now))
    }

    pub fn get_trusted_credential_by_pubkey(
        &self,
        pubkey: &[u8],
    ) -> Option<TrustedCredentialPubkey> {
        let now = current_unix_timestamp();
        let encoded = BASE64_STANDARD.encode(pubkey);
        self.credentials
            .lock()
            .unwrap()
            .values()
            .find(|entry| entry.pubkey == encoded && entry.is_active_at(now))
            .and_then(|entry| entry.to_trusted_credential())
    }

    pub fn list_credentials(&self) -> Vec<crate::proto::api::instance::CredentialInfo> {
        let now = current_unix_timestamp();

        self.credentials
            .lock()
            .unwrap()
            .iter()
            .filter(|(_, entry)| entry.is_active_at(now))
            .map(|(id, entry)| entry.to_api_credential_info(id))
            .collect()
    }

    fn save_to_disk(
        &self,
        credentials: &HashMap<String, CredentialEntry>,
    ) -> Result<(), CredentialManagerError> {
        let Some(path) = &self.storage_path else {
            return Ok(());
        };
        Self::validate_storage_path(path)?;
        Self::validate_credentials(credentials)?;

        let snapshot = CredentialSnapshot {
            version: CREDENTIAL_FILE_VERSION,
            credentials: credentials.clone(),
        };
        let serialized = serde_json::to_vec(&snapshot)
            .map_err(|_| CredentialManagerError::InvalidStorageData)?;
        if serialized.len() as u64 > MAX_CREDENTIAL_FILE_BYTES {
            return Err(CredentialManagerError::StorageTooLarge);
        }

        Self::write_atomic(path, &serialized)
    }

    fn load_from_disk(
        path: &Path,
    ) -> Result<HashMap<String, CredentialEntry>, CredentialManagerError> {
        let metadata = match std::fs::symlink_metadata(path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(HashMap::new()),
            Err(error) => return Err(CredentialManagerError::io("reading metadata", error)),
        };
        if !metadata.file_type().is_file() {
            return Err(CredentialManagerError::InvalidStorageFile);
        }
        if metadata.len() > MAX_CREDENTIAL_FILE_BYTES {
            return Err(CredentialManagerError::StorageTooLarge);
        }

        Self::restrict_storage_permissions(path)?;
        let file = File::open(path)
            .map_err(|error| CredentialManagerError::io("opening storage", error))?;
        let mut data = Vec::with_capacity(metadata.len() as usize);
        file.take(MAX_CREDENTIAL_FILE_BYTES + 1)
            .read_to_end(&mut data)
            .map_err(|error| CredentialManagerError::io("reading storage", error))?;
        if data.len() as u64 > MAX_CREDENTIAL_FILE_BYTES {
            return Err(CredentialManagerError::StorageTooLarge);
        }

        let parsed = serde_json::from_slice::<CredentialFileFormat>(&data)
            .map_err(|_| CredentialManagerError::InvalidStorageData)?;
        let credentials = match parsed {
            CredentialFileFormat::Snapshot(snapshot) => {
                if snapshot.version != CREDENTIAL_FILE_VERSION {
                    return Err(CredentialManagerError::InvalidStorageData);
                }
                snapshot.credentials
            }
            CredentialFileFormat::Legacy(credentials) => credentials
                .into_iter()
                .map(|(credential_id, entry)| (credential_id, entry.into()))
                .collect(),
        };
        Self::validate_credentials(&credentials)?;
        Ok(credentials)
    }

    fn validate_credentials(
        credentials: &HashMap<String, CredentialEntry>,
    ) -> Result<(), CredentialManagerError> {
        if credentials.len() > MAX_CREDENTIALS {
            return Err(CredentialManagerError::InvalidStorageData);
        }

        let mut public_keys = HashSet::with_capacity(credentials.len());
        for (credential_id, entry) in credentials {
            if credential_id.is_empty()
                || credential_id.len() > MAX_CREDENTIAL_ID_BYTES
                || credential_id.trim() != credential_id
                || credential_id.chars().any(char::is_control)
                || entry.groups.len() > MAX_GROUPS_PER_CREDENTIAL
                || entry.allowed_proxy_cidrs.len() > MAX_ALLOWED_PROXY_CIDRS
                || entry.groups.iter().any(|group| {
                    group.is_empty()
                        || group.len() > MAX_GROUP_BYTES
                        || group.chars().any(char::is_control)
                })
                || entry.created_at_unix < 0
                || entry.expiry_unix < entry.created_at_unix
                || entry
                    .revoked_at_unix
                    .is_some_and(|revoked_at| revoked_at < entry.created_at_unix)
            {
                return Err(CredentialManagerError::InvalidStorageData);
            }

            let public_key = Self::decode_32_byte_b64(&entry.pubkey)
                .ok_or(CredentialManagerError::InvalidStorageData)?;
            let secret = Self::decode_32_byte_b64(&entry.secret)
                .ok_or(CredentialManagerError::InvalidStorageData)?;
            let derived_public = PublicKey::from(&StaticSecret::from(secret));
            if derived_public.as_bytes() != &public_key || !public_keys.insert(public_key) {
                return Err(CredentialManagerError::InvalidStorageData);
            }

            for cidr in &entry.allowed_proxy_cidrs {
                if cidr.parse::<cidr::IpCidr>().is_err() {
                    return Err(CredentialManagerError::InvalidStorageData);
                }
            }
        }
        Ok(())
    }

    fn validate_storage_path(path: &Path) -> Result<(), CredentialManagerError> {
        if !path.is_absolute() || path.file_name().is_none() {
            return Err(CredentialManagerError::RelativeStoragePath);
        }
        let parent = path
            .parent()
            .ok_or(CredentialManagerError::InvalidStorageParent)?;
        let parent_metadata = std::fs::symlink_metadata(parent)
            .map_err(|error| CredentialManagerError::io("reading parent metadata", error))?;
        if !parent_metadata.file_type().is_dir() {
            return Err(CredentialManagerError::InvalidStorageParent);
        }
        Self::validate_parent_permissions(&parent_metadata)?;

        match std::fs::symlink_metadata(path) {
            Ok(metadata) if metadata.file_type().is_file() => Ok(()),
            Ok(_) => Err(CredentialManagerError::InvalidStorageFile),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(CredentialManagerError::io(
                "reading storage metadata",
                error,
            )),
        }
    }

    #[cfg(unix)]
    fn validate_parent_permissions(
        metadata: &std::fs::Metadata,
    ) -> Result<(), CredentialManagerError> {
        use std::os::unix::fs::PermissionsExt;

        if metadata.permissions().mode() & 0o022 != 0 {
            return Err(CredentialManagerError::InvalidStorageParent);
        }
        Ok(())
    }

    #[cfg(not(unix))]
    fn validate_parent_permissions(
        _metadata: &std::fs::Metadata,
    ) -> Result<(), CredentialManagerError> {
        Ok(())
    }

    fn temporary_path(path: &Path) -> Result<PathBuf, CredentialManagerError> {
        let file_name = path
            .file_name()
            .ok_or(CredentialManagerError::InvalidStorageFile)?;
        let mut temp_name = std::ffi::OsString::from(".");
        temp_name.push(file_name);
        temp_name.push(".tmp");
        Ok(path.with_file_name(temp_name))
    }

    fn write_atomic(path: &Path, data: &[u8]) -> Result<(), CredentialManagerError> {
        let temp_path = Self::temporary_path(path)?;
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }

        let mut created_temp = false;
        let result = (|| {
            let mut file = options
                .open(&temp_path)
                .map_err(|error| CredentialManagerError::io("creating temporary file", error))?;
            created_temp = true;
            file.write_all(data)
                .map_err(|error| CredentialManagerError::io("writing temporary file", error))?;
            file.sync_all()
                .map_err(|error| CredentialManagerError::io("syncing temporary file", error))?;
            drop(file);
            Self::restrict_storage_permissions(&temp_path)?;
            Self::replace_file(&temp_path, path)
                .map_err(|error| CredentialManagerError::io("replacing storage", error))?;
            if let Err(error) = Self::sync_parent(path) {
                tracing::error!(
                    error = %error,
                    "credential storage was replaced but parent directory sync failed"
                );
            }
            Ok(())
        })();

        if result.is_err() && created_temp {
            let _ = std::fs::remove_file(&temp_path);
        }
        result
    }

    #[cfg(windows)]
    fn replace_file(temp_path: &Path, path: &Path) -> io::Result<()> {
        use std::os::windows::ffi::OsStrExt;
        use windows::{
            Win32::Storage::FileSystem::{
                MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, MoveFileExW,
            },
            core::PCWSTR,
        };

        let temp_wide: Vec<u16> = temp_path.as_os_str().encode_wide().chain(Some(0)).collect();
        let path_wide: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
        unsafe {
            MoveFileExW(
                PCWSTR(temp_wide.as_ptr()),
                PCWSTR(path_wide.as_ptr()),
                MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
            )
            .map_err(|error| io::Error::other(error.to_string()))
        }
    }

    #[cfg(not(windows))]
    fn replace_file(temp_path: &Path, path: &Path) -> io::Result<()> {
        std::fs::rename(temp_path, path)
    }

    #[cfg(unix)]
    fn sync_parent(path: &Path) -> Result<(), CredentialManagerError> {
        let parent = File::open(
            path.parent()
                .ok_or(CredentialManagerError::InvalidStorageParent)?,
        )
        .map_err(|error| CredentialManagerError::io("opening parent directory", error))?;
        parent
            .sync_all()
            .map_err(|error| CredentialManagerError::io("syncing parent directory", error))
    }

    #[cfg(not(unix))]
    fn sync_parent(_path: &Path) -> Result<(), CredentialManagerError> {
        Ok(())
    }

    #[cfg(unix)]
    fn restrict_storage_permissions(path: &Path) -> Result<(), CredentialManagerError> {
        use std::os::unix::fs::PermissionsExt;

        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
            .map_err(|error| CredentialManagerError::io("restricting storage permissions", error))
    }

    #[cfg(not(unix))]
    fn restrict_storage_permissions(_path: &Path) -> Result<(), CredentialManagerError> {
        Ok(())
    }

    fn decode_pubkey_b64(s: &str) -> Option<Vec<u8>> {
        Self::decode_32_byte_b64(s).map(Vec::from)
    }

    fn decode_32_byte_b64(s: &str) -> Option<[u8; 32]> {
        let decoded: [u8; 32] = BASE64_STANDARD.decode(s).ok()?.try_into().ok()?;
        (BASE64_STANDARD.encode(decoded) == s).then_some(decoded)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_generate_and_revoke() {
        let mgr = CredentialManager::new(None);
        let (id, secret) = mgr.generate_credential(
            vec!["guest".to_string()],
            false,
            vec![],
            Duration::from_secs(3600),
        );

        assert!(!id.is_empty());
        assert!(!secret.is_empty());
        assert!(uuid::Uuid::parse_str(&id).is_ok());

        let privkey_bytes: [u8; 32] = BASE64_STANDARD.decode(&secret).unwrap().try_into().unwrap();
        let private = StaticSecret::from(privkey_bytes);
        let pubkey_bytes = PublicKey::from(&private).as_bytes().to_vec();
        assert!(mgr.is_pubkey_trusted(&pubkey_bytes));

        let trusted_by_pubkey = mgr.get_trusted_credential_by_pubkey(&pubkey_bytes).unwrap();
        assert_eq!(trusted_by_pubkey.groups, vec!["guest".to_string()]);

        let trusted = mgr.get_trusted_pubkeys("sec");
        assert_eq!(trusted.len(), 1);
        assert_eq!(
            trusted[0].credential.as_ref().unwrap().groups,
            vec!["guest".to_string()]
        );
        assert_eq!(trusted[0].credential.as_ref().unwrap().reusable, Some(true));

        assert!(mgr.revoke_credential(&id));
        assert!(!mgr.is_pubkey_trusted(&pubkey_bytes));
        assert!(mgr.get_trusted_pubkeys("sec").is_empty());
    }

    #[test]
    fn test_expired_credential() {
        let mgr = CredentialManager::new(None);
        // TTL of 0 seconds - immediately expired
        let (_, secret) = mgr.generate_credential(vec![], false, vec![], Duration::from_secs(0));

        let privkey_bytes: [u8; 32] = BASE64_STANDARD.decode(&secret).unwrap().try_into().unwrap();
        let private = StaticSecret::from(privkey_bytes);
        let pubkey_bytes = PublicKey::from(&private).as_bytes().to_vec();
        assert!(!mgr.is_pubkey_trusted(&pubkey_bytes));
        assert!(mgr.get_trusted_pubkeys("sec").is_empty());
    }

    #[test]
    fn test_list_credentials() {
        let mgr = CredentialManager::new(None);
        mgr.generate_credential(
            vec!["a".to_string()],
            true,
            vec!["10.0.0.0/24".to_string()],
            Duration::from_secs(3600),
        );
        mgr.generate_credential(vec![], false, vec![], Duration::from_secs(3600));

        let list = mgr.list_credentials();
        assert_eq!(list.len(), 2);
        assert!(list.iter().all(|item| item.reusable == Some(true)));
    }

    #[test]
    fn test_keypair_validity() {
        // Verify the generated private key can derive the same public key
        let mgr = CredentialManager::new(None);
        let (id, secret) =
            mgr.generate_credential(vec![], false, vec![], Duration::from_secs(3600));

        let privkey_bytes: [u8; 32] = BASE64_STANDARD.decode(&secret).unwrap().try_into().unwrap();
        let private = StaticSecret::from(privkey_bytes);
        let derived_public = PublicKey::from(&private);
        assert!(uuid::Uuid::parse_str(&id).is_ok());
        assert!(mgr.is_pubkey_trusted(derived_public.as_bytes()));
    }

    #[test]
    fn test_revoke_nonexistent() {
        let mgr = CredentialManager::new(None);
        assert!(!mgr.revoke_credential("nonexistent_id"));
    }

    #[test]
    fn test_multiple_credentials_independent() {
        let mgr = CredentialManager::new(None);
        let (id1, secret1) = mgr.generate_credential(
            vec!["group1".to_string()],
            false,
            vec![],
            Duration::from_secs(3600),
        );
        let (_id2, secret2) = mgr.generate_credential(
            vec!["group2".to_string()],
            true,
            vec!["10.0.0.0/8".to_string()],
            Duration::from_secs(3600),
        );

        let sk1: [u8; 32] = BASE64_STANDARD
            .decode(&secret1)
            .unwrap()
            .try_into()
            .unwrap();
        let sk2: [u8; 32] = BASE64_STANDARD
            .decode(&secret2)
            .unwrap()
            .try_into()
            .unwrap();
        let pk1 = PublicKey::from(&StaticSecret::from(sk1))
            .as_bytes()
            .to_vec();
        let pk2 = PublicKey::from(&StaticSecret::from(sk2))
            .as_bytes()
            .to_vec();

        assert!(mgr.is_pubkey_trusted(&pk1));
        assert!(mgr.is_pubkey_trusted(&pk2));

        // Revoke first, second should still be trusted
        mgr.revoke_credential(&id1);
        assert!(!mgr.is_pubkey_trusted(&pk1));
        assert!(mgr.is_pubkey_trusted(&pk2));

        let trusted = mgr.get_trusted_pubkeys("sec");
        assert_eq!(trusted.len(), 1);
        assert_eq!(
            trusted[0].credential.as_ref().unwrap().groups,
            vec!["group2".to_string()]
        );
        assert!(trusted[0].credential.as_ref().unwrap().allow_relay);
        assert_eq!(
            trusted[0].credential.as_ref().unwrap().allowed_proxy_cidrs,
            vec!["10.0.0.0/8".to_string()]
        );
        assert_eq!(trusted[0].credential.as_ref().unwrap().reusable, Some(true));
    }

    #[test]
    fn test_trusted_pubkeys_include_metadata() {
        let mgr = CredentialManager::new(None);
        let (_, secret) = mgr.generate_credential(
            vec!["admin".to_string(), "ops".to_string()],
            true,
            vec!["192.168.0.0/16".to_string(), "10.0.0.0/8".to_string()],
            Duration::from_secs(7200),
        );

        let trusted = mgr.get_trusted_pubkeys("sec");
        assert_eq!(trusted.len(), 1);
        let tc = &trusted[0];
        assert_eq!(
            tc.credential.as_ref().unwrap().groups,
            vec!["admin".to_string(), "ops".to_string()]
        );
        assert!(tc.credential.as_ref().unwrap().allow_relay);
        assert_eq!(
            tc.credential.as_ref().unwrap().allowed_proxy_cidrs,
            vec!["192.168.0.0/16".to_string(), "10.0.0.0/8".to_string()]
        );
        assert_eq!(tc.credential.as_ref().unwrap().reusable, Some(true));
        assert!(tc.credential.as_ref().unwrap().expiry_unix > 0);
        assert!(tc.verify_credential_hmac("sec"));
        assert!(
            tc.credential
                .as_ref()
                .map(|x| !x.pubkey.is_empty())
                .unwrap_or(false)
        );

        let sk: [u8; 32] = BASE64_STANDARD.decode(&secret).unwrap().try_into().unwrap();
        let pk = PublicKey::from(&StaticSecret::from(sk)).as_bytes().to_vec();
        assert_eq!(tc.credential.as_ref().unwrap().pubkey, pk);
    }

    #[test]
    fn test_unknown_pubkey_not_trusted() {
        let mgr = CredentialManager::new(None);
        mgr.generate_credential(vec![], false, vec![], Duration::from_secs(3600));

        let random_key = [42u8; 32];
        assert!(!mgr.is_pubkey_trusted(&random_key));
    }

    #[test]
    fn test_persistence_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("creds.json");
        let fixed_id = "persisted-authority-id".to_string();
        let original_secret;

        // Create and save
        {
            let mgr = CredentialManager::new(Some(path.clone()));
            let (id, secret) = mgr.generate_credential_with_id(
                vec!["persist_group".to_string()],
                true,
                vec!["10.0.0.0/24".to_string()],
                Duration::from_secs(3600),
                Some(fixed_id.clone()),
            );
            assert_eq!(id, fixed_id);
            original_secret = secret;
            assert_eq!(mgr.list_credentials().len(), 1);
        }

        // Load from disk
        {
            let mgr = CredentialManager::new(Some(path));
            let (restored_id, restored_secret) = mgr.generate_credential_with_id(
                vec!["different-group".to_string()],
                false,
                vec![],
                Duration::from_secs(7200),
                Some(fixed_id.clone()),
            );
            assert_eq!(restored_id, fixed_id);
            assert_eq!(restored_secret, original_secret);

            let secret_bytes: [u8; 32] = BASE64_STANDARD
                .decode(&restored_secret)
                .unwrap()
                .try_into()
                .unwrap();
            let restored_public = PublicKey::from(&StaticSecret::from(secret_bytes));
            assert!(mgr.is_pubkey_trusted(restored_public.as_bytes()));

            let list = mgr.list_credentials();
            assert_eq!(list.len(), 1);
            assert_eq!(list[0].groups, vec!["persist_group".to_string()]);
            assert!(list[0].allow_relay);
            assert_eq!(list[0].reusable, Some(true));
        }
    }

    #[test]
    fn test_idempotent_issue_repairs_missing_storage_before_returning_secret() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("creds.json");
        let fixed_id = "persisted-retry-id".to_string();
        let mgr = CredentialManager::try_new(Some(path.clone())).unwrap();
        let (_, original_secret) = mgr
            .try_generate_credential_with_options(
                vec!["canary".to_string()],
                false,
                vec!["10.254.240.16/32".to_string()],
                Duration::from_secs(3600),
                Some(fixed_id.clone()),
                true,
            )
            .unwrap();

        std::fs::remove_file(&path).unwrap();
        let (_, retried_secret) = mgr
            .try_generate_credential_with_options(
                vec!["ignored-on-retry".to_string()],
                false,
                vec![],
                Duration::from_secs(3600),
                Some(fixed_id.clone()),
                true,
            )
            .unwrap();
        assert_eq!(retried_secret, original_secret);
        assert!(path.is_file());

        drop(mgr);
        let restored = CredentialManager::try_new(Some(path)).unwrap();
        let (_, restored_secret) = restored
            .try_generate_credential_with_options(
                vec![],
                false,
                vec![],
                Duration::from_secs(3600),
                Some(fixed_id),
                true,
            )
            .unwrap();
        assert_eq!(restored_secret, original_secret);
    }

    #[test]
    fn test_list_credentials_filters_expired() {
        let mgr = CredentialManager::new(None);
        mgr.generate_credential(vec![], false, vec![], Duration::from_secs(3600));
        mgr.generate_credential(vec![], false, vec![], Duration::from_secs(0)); // expired

        let list = mgr.list_credentials();
        assert_eq!(list.len(), 1);
    }

    #[test]
    fn test_generate_with_specified_id_reuses_existing_result() {
        let mgr = CredentialManager::new(None);
        let fixed_id = "fixed-credential-id".to_string();
        let (id1, secret1) = mgr.generate_credential_with_id(
            vec!["group-a".to_string()],
            false,
            vec!["10.0.0.0/24".to_string()],
            Duration::from_secs(3600),
            Some(fixed_id.clone()),
        );
        let (id2, secret2) = mgr.generate_credential_with_id(
            vec!["group-b".to_string()],
            true,
            vec!["192.168.0.0/16".to_string()],
            Duration::from_secs(7200),
            Some(fixed_id.clone()),
        );

        assert_eq!(id1, fixed_id);
        assert_eq!(id2, fixed_id);
        assert_eq!(secret1, secret2);

        let list = mgr.list_credentials();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].credential_id, fixed_id);
        assert_eq!(list[0].groups, vec!["group-a".to_string()]);
        assert!(!list[0].allow_relay);
        assert_eq!(list[0].allowed_proxy_cidrs, vec!["10.0.0.0/24".to_string()]);
        assert_eq!(list[0].reusable, Some(true));
    }

    #[test]
    fn test_generate_non_reusable_credential() {
        let mgr = CredentialManager::new(None);
        let (_id, secret) = mgr.generate_credential_with_options(
            vec!["single".to_string()],
            false,
            vec![],
            Duration::from_secs(3600),
            None,
            false,
        );

        let privkey_bytes: [u8; 32] = BASE64_STANDARD.decode(&secret).unwrap().try_into().unwrap();
        let private = StaticSecret::from(privkey_bytes);
        let pubkey_bytes = PublicKey::from(&private).as_bytes().to_vec();

        let listed = mgr.list_credentials();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].reusable, Some(false));
        assert!(mgr.is_pubkey_trusted(&pubkey_bytes));

        let trusted = mgr.get_trusted_pubkeys("sec");
        assert_eq!(trusted.len(), 1);
        assert_eq!(
            trusted[0].credential.as_ref().unwrap().reusable,
            Some(false)
        );
    }

    #[test]
    fn test_load_old_credentials_default_to_reusable() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("legacy-creds.json");
        let secret = [7_u8; 32];
        let public = PublicKey::from(&StaticSecret::from(secret));
        let public_b64 = BASE64_STANDARD.encode(public.as_bytes());
        let secret_b64 = BASE64_STANDARD.encode(secret);
        std::fs::write(
            &path,
            format!(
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
            ),
        )
        .unwrap();

        let mgr = CredentialManager::new(Some(path));
        let list = mgr.list_credentials();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].credential_id, "legacy-id");
        assert_eq!(list[0].reusable, Some(true));
    }

    #[test]
    fn test_revocation_tombstone_survives_restart_and_prevents_reissue() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("creds.json");
        let fixed_id = "revoked-authority-id".to_string();
        let public_key;

        {
            let mgr = CredentialManager::try_new(Some(path.clone())).unwrap();
            let (_, secret) = mgr
                .try_generate_credential_with_options(
                    vec!["canary".to_string()],
                    false,
                    vec!["10.254.240.16/32".to_string()],
                    Duration::from_secs(3600),
                    Some(fixed_id.clone()),
                    true,
                )
                .unwrap();
            let secret_bytes: [u8; 32] =
                BASE64_STANDARD.decode(secret).unwrap().try_into().unwrap();
            public_key = *PublicKey::from(&StaticSecret::from(secret_bytes)).as_bytes();
            assert!(mgr.try_revoke_credential(&fixed_id).unwrap());
            assert!(!mgr.is_pubkey_trusted(&public_key));
        }

        let mgr = CredentialManager::try_new(Some(path)).unwrap();
        assert!(!mgr.is_pubkey_trusted(&public_key));
        assert!(mgr.list_credentials().is_empty());
        assert!(!mgr.try_revoke_credential(&fixed_id).unwrap());
        assert!(matches!(
            mgr.try_generate_credential_with_options(
                vec!["canary".to_string()],
                false,
                vec![],
                Duration::from_secs(3600),
                Some(fixed_id),
                true,
            ),
            Err(CredentialManagerError::CredentialRevoked)
        ));
    }

    #[test]
    fn test_corrupt_or_non_strict_storage_fails_closed() {
        let dir = tempfile::tempdir().unwrap();
        let malformed_path = dir.path().join("malformed.json");
        std::fs::write(&malformed_path, b"{not-json").unwrap();
        assert!(matches!(
            CredentialManager::try_new(Some(malformed_path)),
            Err(CredentialManagerError::InvalidStorageData)
        ));

        let unknown_field_path = dir.path().join("unknown-field.json");
        std::fs::write(
            &unknown_field_path,
            br#"{"version":1,"credentials":{},"unexpected":true}"#,
        )
        .unwrap();
        assert!(matches!(
            CredentialManager::try_new(Some(unknown_field_path)),
            Err(CredentialManagerError::InvalidStorageData)
        ));
    }

    #[test]
    fn test_oversized_storage_fails_closed_before_parse() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("oversized.json");
        let file = File::create(&path).unwrap();
        file.set_len(MAX_CREDENTIAL_FILE_BYTES + 1).unwrap();

        assert!(matches!(
            CredentialManager::try_new(Some(path)),
            Err(CredentialManagerError::StorageTooLarge)
        ));
    }

    #[test]
    fn test_interrupted_write_marker_fails_closed_on_restart() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("creds.json");
        let temp_path = CredentialManager::temporary_path(&path).unwrap();
        std::fs::write(temp_path, b"incomplete").unwrap();

        assert!(matches!(
            CredentialManager::try_new(Some(path)),
            Err(CredentialManagerError::InterruptedWrite)
        ));
    }

    #[test]
    fn test_write_failure_does_not_publish_credential_or_mutate_memory() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("creds.json");
        let mgr = CredentialManager::try_new(Some(path.clone())).unwrap();
        let temp_path = CredentialManager::temporary_path(&path).unwrap();
        std::fs::write(&temp_path, b"occupied").unwrap();

        assert!(matches!(
            mgr.try_generate_credential_with_options(
                vec!["canary".to_string()],
                false,
                vec![],
                Duration::from_secs(3600),
                Some("write-failure-id".to_string()),
                true,
            ),
            Err(CredentialManagerError::StorageIo {
                operation: "creating temporary file",
                ..
            })
        ));
        assert!(mgr.list_credentials().is_empty());
        assert!(!path.exists());
    }

    #[test]
    fn test_revocation_write_failure_keeps_active_lineage_in_memory_and_on_disk() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("creds.json");
        let mgr = CredentialManager::try_new(Some(path.clone())).unwrap();
        let (id, secret) = mgr
            .try_generate_credential_with_options(
                vec!["canary".to_string()],
                false,
                vec![],
                Duration::from_secs(3600),
                Some("revoke-write-failure-id".to_string()),
                true,
            )
            .unwrap();
        let secret_bytes: [u8; 32] = BASE64_STANDARD.decode(secret).unwrap().try_into().unwrap();
        let public_key = *PublicKey::from(&StaticSecret::from(secret_bytes)).as_bytes();
        let temp_path = CredentialManager::temporary_path(&path).unwrap();
        std::fs::write(&temp_path, b"occupied").unwrap();

        assert!(matches!(
            mgr.try_revoke_credential(&id),
            Err(CredentialManagerError::StorageIo {
                operation: "creating temporary file",
                ..
            })
        ));
        assert!(mgr.is_pubkey_trusted(&public_key));

        std::fs::remove_file(temp_path).unwrap();
        drop(mgr);
        let restored = CredentialManager::try_new(Some(path)).unwrap();
        assert!(restored.is_pubkey_trusted(&public_key));
    }

    #[test]
    fn test_relative_storage_path_is_rejected() {
        assert!(matches!(
            CredentialManager::try_new(Some(PathBuf::from("credentials.json"))),
            Err(CredentialManagerError::RelativeStoragePath)
        ));
    }

    #[cfg(unix)]
    #[test]
    fn test_persisted_secret_file_is_mode_0600() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("creds.json");
        let mgr = CredentialManager::try_new(Some(path.clone())).unwrap();
        mgr.try_generate_credential_with_options(
            vec!["canary".to_string()],
            false,
            vec![],
            Duration::from_secs(3600),
            None,
            true,
        )
        .unwrap();

        let mode = std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }
}
