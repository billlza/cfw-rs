use std::path::Path;

use cfw_windows_storage::{Error, PrivateDirectory, Snapshot, WriteTransaction};

use crate::SettingsStoreError;

pub(crate) use cfw_windows_storage::{FileIdentity, ReadPolicy as FilePolicy};

pub(crate) struct SecureDirectory {
    directory: PrivateDirectory,
}

impl SecureDirectory {
    pub(crate) fn open_existing(path: &Path) -> Result<Option<Self>, SettingsStoreError> {
        Ok(PrivateDirectory::open_existing(path)?.map(|directory| Self { directory }))
    }

    pub(crate) fn open_or_create(path: &Path) -> Result<Self, SettingsStoreError> {
        Ok(Self {
            directory: PrivateDirectory::open_or_create(path)?,
        })
    }

    pub(crate) fn read_optional(
        &self,
        name: &str,
        maximum: usize,
        policy: FilePolicy,
    ) -> Result<Option<Snapshot>, SettingsStoreError> {
        Ok(self.directory.read()?.read(name, maximum, policy)?)
    }

    pub(crate) fn write_atomic(
        &self,
        name: &str,
        bytes: &[u8],
        maximum: usize,
    ) -> Result<(), SettingsStoreError> {
        Ok(self.directory.write()?.replace(name, bytes, maximum)?)
    }

    pub(crate) fn update_atomic<F>(
        &self,
        name: &str,
        maximum: usize,
        update: F,
    ) -> Result<(), SettingsStoreError>
    where
        F: FnOnce(Option<&[u8]>) -> Result<Vec<u8>, SettingsStoreError>,
    {
        let mut transaction = self.directory.write()?;
        let previous = transaction.read(name, maximum, FilePolicy::Private)?;
        let bytes = update(previous.as_ref().map(|value| value.bytes.as_slice()))?;
        Ok(transaction.replace(name, &bytes, maximum)?)
    }

    pub(crate) fn compare_and_swap_atomic(
        &self,
        name: &str,
        expected_revision: Option<&str>,
        bytes: &[u8],
        maximum: usize,
    ) -> Result<(), SettingsStoreError> {
        let mut transaction = self.directory.write()?;
        let previous = transaction.read(name, maximum, FilePolicy::Private)?;
        let revision = previous.as_ref().map(|value| value.identity.revision());
        if revision.as_deref() != expected_revision {
            return Err(SettingsStoreError::RuntimeSettingsChanged);
        }
        Ok(transaction.replace(name, bytes, maximum)?)
    }

    /// Renames `name` to `kept_as`, which must not exist, and writes
    /// `replacement` in its place, in one write transaction of the
    /// directory, once `admit` has taken what a read of `name` found: its
    /// bytes, its absence or why the read refused it. When the replacement
    /// cannot be written, put the old file back only if the name is free.
    pub(crate) fn set_aside_and_replace(
        &self,
        name: &str,
        maximum: usize,
        kept_as: &str,
        replacement: &[u8],
        admit: impl FnOnce(
            Result<Option<Vec<u8>>, SettingsStoreError>,
        ) -> Result<(), SettingsStoreError>,
    ) -> Result<(), SettingsStoreError> {
        let mut transaction = self.directory.write()?;
        admit(
            transaction
                .read(name, maximum, FilePolicy::Private)
                .map(|found| found.map(|snapshot| snapshot.bytes))
                .map_err(SettingsStoreError::from),
        )?;
        match transaction.set_aside(name, kept_as) {
            Ok(()) => {
                Self::replace_set_aside(&mut transaction, name, kept_as, replacement, maximum)
            }
            Err(error @ Error::CommitUncertain(_)) => {
                // Only the backup rename happened. No replacement was attempted.
                Err(Self::restore(&mut transaction, name, kept_as, error))
            }
            Err(error) => Err(error.into()),
        }
    }

    pub(crate) fn replace_set_aside(
        transaction: &mut WriteTransaction,
        name: &str,
        kept_as: &str,
        replacement: &[u8],
        maximum: usize,
    ) -> Result<(), SettingsStoreError> {
        match transaction.publish_new(name, replacement, maximum) {
            Ok(()) => Ok(()),
            // The new file is already visible. Never undo or repeat that rename.
            Err(error @ Error::CommitUncertain(_)) => Err(error.into()),
            Err(error) => Err(Self::restore(transaction, name, kept_as, error)),
        }
    }

    fn restore(
        transaction: &mut WriteTransaction,
        name: &str,
        kept_as: &str,
        error: Error,
    ) -> SettingsStoreError {
        let collision = |error: &Error| matches!(error, Error::Io(io) if io.kind() == std::io::ErrorKind::AlreadyExists);
        match transaction.set_aside(kept_as, name) {
            Ok(()) => error.into(),
            // Creating the temporary can also collide. Only a conflicting
            // exclusive rollback confirms that the record name is occupied.
            Err(restore) if collision(&error) && collision(&restore) => {
                SettingsStoreError::NameTakenMeanwhile
            }
            Err(restore) => SettingsStoreError::CleanupFailed {
                operation: SettingsStoreError::from(error).to_string(),
                cleanup: SettingsStoreError::from(restore).to_string(),
            },
        }
    }

    pub(crate) fn remove_matching(
        &self,
        name: &str,
        expected: &FileIdentity,
        maximum: usize,
        policy: FilePolicy,
    ) -> Result<(), SettingsStoreError> {
        let mut transaction = self.directory.write()?;
        let previous = transaction
            .read(name, maximum, policy)?
            .ok_or(SettingsStoreError::LegacySourceChanged)?;
        if &previous.identity != expected {
            return Err(SettingsStoreError::LegacySourceChanged);
        }
        Ok(transaction.remove(name, maximum, policy)?)
    }
}

impl From<Error> for SettingsStoreError {
    fn from(error: Error) -> Self {
        match error {
            Error::Io(error) => Self::Io(error),
            Error::Enumeration { operation, source } => Self::Io(std::io::Error::new(
                source.kind(),
                Error::Enumeration { operation, source },
            )),
            Error::Busy | Error::MutexBusy => Self::StoreBusy,
            Error::UnsafeMutex | Error::ImpersonatedIdentity => Self::Io(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                error,
            )),
            Error::InvalidMutexParameters => {
                Self::Io(std::io::Error::new(std::io::ErrorKind::InvalidInput, error))
            }
            Error::InvalidName | Error::InvalidLimit => Self::InvalidPath,
            Error::IncompleteStream => {
                Self::Io(std::io::Error::new(std::io::ErrorKind::InvalidData, error))
            }
            Error::UnsafeDirectory => Self::UnsafeDirectory,
            Error::UnexpectedDirectory => Self::UnsafeDirectory,
            Error::UnsafeFile => Self::UnsafeFile,
            Error::TooManyEntries { .. } | Error::InvalidDirectoryListing => {
                Self::Io(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "Windows storage directory enumeration failed its contract",
                ))
            }
            Error::InvalidSecurityDescriptor => Self::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "Windows storage security could not be validated",
            )),
            Error::TooLarge { actual, maximum } => Self::TooLarge { actual, maximum },
            Error::CommitUncertain(error) => Self::CommitUncertain(error),
            Error::CleanupFailed { operation, cleanup } => Self::CleanupFailed {
                operation: operation.to_string(),
                cleanup: cleanup.to_string(),
            },
        }
    }
}
