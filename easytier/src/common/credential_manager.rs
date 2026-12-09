//! File storage of the credential authority.
//!
//! The snapshot format, its limits and validation live in
//! `easytier_core::peers::credential_manager`; this file makes the snapshot
//! durable. It keeps the guarantees of Giga's 2.6.3 authority:
//!
//! - the path is absolute, names a regular file (not a link), and on Unix its
//!   directory is not writable by group or others;
//! - the file is created `0600` (and set back to `0600` when loaded);
//! - a write goes to `.<name>.tmp` (created exclusively), is synced, and
//!   replaces the file atomically; on Windows with write-through, on Unix
//!   followed by a sync of the directory;
//! - a leftover `.<name>.tmp` means a write was interrupted: loading fails
//!   until an operator has checked and removed it;
//! - a file larger than [`MAX_CREDENTIAL_FILE_BYTES`] is refused before it is
//!   read.

use std::{
    fs::{File, OpenOptions},
    io::{self, Read, Write},
    path::{Path, PathBuf},
    sync::Arc,
};

use easytier_core::peers::credential_manager::{CredentialStorage, MAX_CREDENTIAL_FILE_BYTES};

#[derive(Debug, thiserror::Error)]
pub(crate) enum CredentialFileError {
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
    #[error("credential storage is not UTF-8")]
    InvalidEncoding,
    #[error("credential storage I/O failed during {operation}: {source}")]
    StorageIo {
        operation: &'static str,
        #[source]
        source: io::Error,
    },
}

impl CredentialFileError {
    fn io(operation: &'static str, source: io::Error) -> Self {
        Self::StorageIo { operation, source }
    }
}

struct FileCredentialStorage {
    path: PathBuf,
}

impl CredentialStorage for FileCredentialStorage {
    fn load(&self) -> anyhow::Result<Option<String>> {
        let loaded = self.load_file()?;
        if loaded.is_some() {
            tracing::info!(path = %self.path.display(), "loaded credentials");
        }
        Ok(loaded)
    }

    fn store(&self, serialized_credentials: &str) -> anyhow::Result<()> {
        Ok(self.store_file(serialized_credentials.as_bytes())?)
    }
}

impl FileCredentialStorage {
    fn load_file(&self) -> Result<Option<String>, CredentialFileError> {
        let path = self.path.as_path();
        validate_storage_path(path)?;
        if temporary_path(path)?
            .try_exists()
            .map_err(|error| CredentialFileError::io("checking temporary file", error))?
        {
            return Err(CredentialFileError::InterruptedWrite);
        }

        let metadata = match std::fs::symlink_metadata(path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(CredentialFileError::io("reading metadata", error)),
        };
        if !metadata.file_type().is_file() {
            return Err(CredentialFileError::InvalidStorageFile);
        }
        if metadata.len() > MAX_CREDENTIAL_FILE_BYTES {
            return Err(CredentialFileError::StorageTooLarge);
        }

        restrict_storage_permissions(path)?;
        let file =
            File::open(path).map_err(|error| CredentialFileError::io("opening storage", error))?;
        let mut data = Vec::with_capacity(metadata.len() as usize);
        file.take(MAX_CREDENTIAL_FILE_BYTES + 1)
            .read_to_end(&mut data)
            .map_err(|error| CredentialFileError::io("reading storage", error))?;
        if data.len() as u64 > MAX_CREDENTIAL_FILE_BYTES {
            return Err(CredentialFileError::StorageTooLarge);
        }
        String::from_utf8(data)
            .map(Some)
            .map_err(|_| CredentialFileError::InvalidEncoding)
    }

    fn store_file(&self, data: &[u8]) -> Result<(), CredentialFileError> {
        let path = self.path.as_path();
        validate_storage_path(path)?;
        if data.len() as u64 > MAX_CREDENTIAL_FILE_BYTES {
            return Err(CredentialFileError::StorageTooLarge);
        }
        write_atomic(path, data)
    }
}

fn validate_storage_path(path: &Path) -> Result<(), CredentialFileError> {
    if !path.is_absolute() || path.file_name().is_none() {
        return Err(CredentialFileError::RelativeStoragePath);
    }
    let parent = path
        .parent()
        .ok_or(CredentialFileError::InvalidStorageParent)?;
    let parent_metadata = std::fs::symlink_metadata(parent)
        .map_err(|error| CredentialFileError::io("reading parent metadata", error))?;
    if !parent_metadata.file_type().is_dir() {
        return Err(CredentialFileError::InvalidStorageParent);
    }
    validate_parent_permissions(&parent_metadata)?;

    match std::fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_file() => Ok(()),
        Ok(_) => Err(CredentialFileError::InvalidStorageFile),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(CredentialFileError::io("reading storage metadata", error)),
    }
}

#[cfg(unix)]
fn validate_parent_permissions(metadata: &std::fs::Metadata) -> Result<(), CredentialFileError> {
    use std::os::unix::fs::PermissionsExt;

    if metadata.permissions().mode() & 0o022 != 0 {
        return Err(CredentialFileError::InvalidStorageParent);
    }
    Ok(())
}

#[cfg(not(unix))]
fn validate_parent_permissions(_metadata: &std::fs::Metadata) -> Result<(), CredentialFileError> {
    Ok(())
}

fn temporary_path(path: &Path) -> Result<PathBuf, CredentialFileError> {
    let file_name = path
        .file_name()
        .ok_or(CredentialFileError::InvalidStorageFile)?;
    let mut temp_name = std::ffi::OsString::from(".");
    temp_name.push(file_name);
    temp_name.push(".tmp");
    Ok(path.with_file_name(temp_name))
}

fn write_atomic(path: &Path, data: &[u8]) -> Result<(), CredentialFileError> {
    let temp_path = temporary_path(path)?;
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }

    let mut created_temp = false;
    let result = (|| -> Result<(), CredentialFileError> {
        let mut file = options
            .open(&temp_path)
            .map_err(|error| CredentialFileError::io("creating temporary file", error))?;
        created_temp = true;
        file.write_all(data)
            .map_err(|error| CredentialFileError::io("writing temporary file", error))?;
        file.sync_all()
            .map_err(|error| CredentialFileError::io("syncing temporary file", error))?;
        drop(file);
        restrict_storage_permissions(&temp_path)?;
        replace_file(&temp_path, path)
            .map_err(|error| CredentialFileError::io("replacing storage", error))?;
        if let Err(error) = sync_parent(path) {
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
    // SAFETY: both arguments are NUL-terminated UTF-16 strings that outlive the call.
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
fn sync_parent(path: &Path) -> Result<(), CredentialFileError> {
    let parent = File::open(
        path.parent()
            .ok_or(CredentialFileError::InvalidStorageParent)?,
    )
    .map_err(|error| CredentialFileError::io("opening parent directory", error))?;
    parent
        .sync_all()
        .map_err(|error| CredentialFileError::io("syncing parent directory", error))
}

#[cfg(not(unix))]
fn sync_parent(_path: &Path) -> Result<(), CredentialFileError> {
    Ok(())
}

#[cfg(unix)]
fn restrict_storage_permissions(path: &Path) -> Result<(), CredentialFileError> {
    use std::os::unix::fs::PermissionsExt;

    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
        .map_err(|error| CredentialFileError::io("restricting storage permissions", error))
}

#[cfg(not(unix))]
fn restrict_storage_permissions(_path: &Path) -> Result<(), CredentialFileError> {
    Ok(())
}

pub(crate) fn runtime_credential_storage(
    path: Option<PathBuf>,
) -> Option<Arc<dyn CredentialStorage>> {
    path.map(|path| Arc::new(FileCredentialStorage { path }) as Arc<dyn CredentialStorage>)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn storage_in(directory: &tempfile::TempDir) -> FileCredentialStorage {
        FileCredentialStorage {
            path: directory.path().join("credentials.json"),
        }
    }

    #[test]
    fn file_storage_round_trips_serialized_credentials() {
        let directory = tempfile::tempdir().unwrap();
        let storage = storage_in(&directory);

        assert_eq!(storage.load().unwrap(), None);
        storage.store("{\"credential\":true}").unwrap();
        storage.store("{\"credential\":false}").unwrap();
        assert_eq!(
            storage.load().unwrap().as_deref(),
            Some("{\"credential\":false}")
        );
        assert!(!temporary_path(&storage.path).unwrap().exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;

            assert_eq!(
                std::fs::metadata(&storage.path)
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
        }
    }

    #[test]
    fn file_storage_reports_read_errors() {
        let directory = tempfile::tempdir().unwrap();
        let storage = FileCredentialStorage {
            path: directory.path().to_path_buf(),
        };

        assert!(storage.load().is_err());
    }

    #[test]
    fn test_interrupted_write_marker_fails_closed_on_restart() {
        let directory = tempfile::tempdir().unwrap();
        let storage = storage_in(&directory);
        storage.store("{}").unwrap();
        std::fs::write(temporary_path(&storage.path).unwrap(), b"incomplete").unwrap();

        assert!(matches!(
            storage.load_file(),
            Err(CredentialFileError::InterruptedWrite)
        ));
        assert!(storage.load().is_err());
    }

    #[test]
    fn test_oversized_storage_fails_closed_before_parse() {
        let directory = tempfile::tempdir().unwrap();
        let storage = storage_in(&directory);
        let file = File::create(&storage.path).unwrap();
        file.set_len(MAX_CREDENTIAL_FILE_BYTES + 1).unwrap();

        assert!(matches!(
            storage.load_file(),
            Err(CredentialFileError::StorageTooLarge)
        ));
        assert!(matches!(
            storage.store_file(&vec![b' '; MAX_CREDENTIAL_FILE_BYTES as usize + 1]),
            Err(CredentialFileError::StorageTooLarge)
        ));
        assert_eq!(
            std::fs::metadata(&storage.path).unwrap().len(),
            MAX_CREDENTIAL_FILE_BYTES + 1
        );
    }

    #[test]
    fn test_relative_storage_path_is_rejected() {
        let storage = FileCredentialStorage {
            path: PathBuf::from("credentials.json"),
        };
        assert!(matches!(
            storage.load_file(),
            Err(CredentialFileError::RelativeStoragePath)
        ));
        assert!(matches!(
            storage.store_file(b"{}"),
            Err(CredentialFileError::RelativeStoragePath)
        ));
        assert!(!Path::new("credentials.json").exists());
    }

    #[test]
    fn storage_path_must_name_a_regular_file_in_a_directory() {
        let directory = tempfile::tempdir().unwrap();
        let in_missing_directory = FileCredentialStorage {
            path: directory.path().join("missing").join("credentials.json"),
        };
        assert!(in_missing_directory.load_file().is_err());

        std::fs::write(directory.path().join("file"), b"").unwrap();
        let below_a_file = FileCredentialStorage {
            path: directory.path().join("file").join("credentials.json"),
        };
        assert!(matches!(
            below_a_file.load_file(),
            Err(CredentialFileError::InvalidStorageParent)
        ));

        std::fs::create_dir(directory.path().join("credentials.json")).unwrap();
        let a_directory = storage_in(&directory);
        assert!(matches!(
            a_directory.load_file(),
            Err(CredentialFileError::InvalidStorageFile)
        ));
        assert!(matches!(
            a_directory.store_file(b"{}"),
            Err(CredentialFileError::InvalidStorageFile)
        ));
    }

    #[test]
    fn non_utf8_storage_fails_closed() {
        let directory = tempfile::tempdir().unwrap();
        let storage = storage_in(&directory);
        std::fs::write(&storage.path, [0xff, 0xfe, 0x00]).unwrap();
        assert!(matches!(
            storage.load_file(),
            Err(CredentialFileError::InvalidEncoding)
        ));
    }

    /// Giga 6a582fc: when the write cannot start, the committed snapshot is
    /// untouched and the marker of the other writer is left in place.
    #[test]
    fn test_write_failure_does_not_publish_credential_or_mutate_memory() {
        let directory = tempfile::tempdir().unwrap();
        let storage = storage_in(&directory);
        storage.store("{\"committed\":true}").unwrap();
        let temp_path = temporary_path(&storage.path).unwrap();
        std::fs::write(&temp_path, b"occupied").unwrap();

        assert!(matches!(
            storage.store_file(b"{\"committed\":false}"),
            Err(CredentialFileError::StorageIo {
                operation: "creating temporary file",
                ..
            })
        ));
        assert_eq!(
            std::fs::read_to_string(&storage.path).unwrap(),
            "{\"committed\":true}"
        );
        assert_eq!(std::fs::read(&temp_path).unwrap(), b"occupied");

        std::fs::remove_file(temp_path).unwrap();
        assert_eq!(
            storage.load().unwrap().as_deref(),
            Some("{\"committed\":true}")
        );
    }

    #[test]
    fn first_write_creates_the_file_without_a_leftover_marker() {
        let directory = tempfile::tempdir().unwrap();
        let storage = storage_in(&directory);
        assert!(!storage.path.exists());

        storage.store("{}").unwrap();

        assert_eq!(std::fs::read_to_string(&storage.path).unwrap(), "{}");
        let leftovers: Vec<_> = std::fs::read_dir(directory.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .filter(|name| name != "credentials.json")
            .collect();
        assert!(leftovers.is_empty(), "{leftovers:?}");
    }

    #[cfg(unix)]
    #[test]
    fn test_persisted_secret_file_is_mode_0600() {
        use std::os::unix::fs::PermissionsExt;

        let directory = tempfile::tempdir().unwrap();
        let storage = storage_in(&directory);
        storage.store("{}").unwrap();
        assert_eq!(
            std::fs::metadata(&storage.path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );

        // A file widened by hand is narrowed again when it is loaded.
        std::fs::set_permissions(&storage.path, std::fs::Permissions::from_mode(0o644)).unwrap();
        storage.load().unwrap();
        assert_eq!(
            std::fs::metadata(&storage.path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }

    #[cfg(unix)]
    #[test]
    fn group_or_world_writable_directory_is_rejected() {
        use std::os::unix::fs::PermissionsExt;

        let directory = tempfile::tempdir().unwrap();
        std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o777)).unwrap();
        let storage = storage_in(&directory);
        assert!(matches!(
            storage.load_file(),
            Err(CredentialFileError::InvalidStorageParent)
        ));
        assert!(matches!(
            storage.store_file(b"{}"),
            Err(CredentialFileError::InvalidStorageParent)
        ));
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_storage_is_rejected() {
        let directory = tempfile::tempdir().unwrap();
        let target = directory.path().join("elsewhere.json");
        std::fs::write(&target, b"{}").unwrap();
        let storage = storage_in(&directory);
        std::os::unix::fs::symlink(&target, &storage.path).unwrap();
        assert!(matches!(
            storage.load_file(),
            Err(CredentialFileError::InvalidStorageFile)
        ));
    }
}
