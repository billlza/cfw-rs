use std::ffi::{CString, OsStr};
use std::fs::{self, File};
use std::io::{Read, Write};
use std::os::fd::{AsFd, AsRawFd, FromRawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;

use sha2::{Digest, Sha256};

use crate::SettingsStoreError;
use crate::file_open::open_read_only_at;

#[derive(Debug, Clone, Copy)]
pub(crate) enum FilePolicy {
    Private,
    LegacyReadOnly,
}

/// How a written file takes its name: in place of what holds it, or only
/// when nothing does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Publication {
    Replace,
    CreateNew,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct FileIdentity {
    device: u64,
    inode: u64,
    digest: [u8; 32],
}

impl FileIdentity {
    pub(crate) fn revision(&self) -> String {
        let mut hash = Sha256::new();
        hash.update(b"cfw-settings-revision-v1\0");
        hash.update(self.device.to_be_bytes());
        hash.update(self.inode.to_be_bytes());
        hash.update(self.digest);
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut text = String::with_capacity(64);
        for byte in hash.finalize() {
            text.push(HEX[usize::from(byte >> 4)] as char);
            text.push(HEX[usize::from(byte & 15)] as char);
        }
        text
    }
}

pub(crate) struct StoredBytes {
    pub(crate) bytes: Vec<u8>,
    pub(crate) identity: FileIdentity,
}

pub(crate) struct SecureDirectory {
    file: File,
}

impl SecureDirectory {
    pub(crate) fn update_atomic<F>(
        &self,
        name: &str,
        maximum: usize,
        update: F,
    ) -> Result<(), SettingsStoreError>
    where
        F: FnOnce(Option<&[u8]>) -> Result<Vec<u8>, SettingsStoreError>,
    {
        self.lock(libc::LOCK_EX)?;
        let previous = self.read_optional_locked(name, maximum, FilePolicy::Private)?;
        let bytes = update(previous.as_ref().map(|value| value.bytes.as_slice()))?;
        // flock is associated with this descriptor; write_atomic keeps the same
        // exclusive lock across read, transformation, rename and directory sync.
        self.write_atomic(name, &bytes, maximum)
    }

    pub(crate) fn compare_and_swap_atomic(
        &self,
        name: &str,
        expected_revision: Option<&str>,
        bytes: &[u8],
        maximum: usize,
    ) -> Result<(), SettingsStoreError> {
        self.lock(libc::LOCK_EX)?;
        let current = self.read_optional_locked(name, maximum, FilePolicy::Private)?;
        let revision = current.as_ref().map(|stored| stored.identity.revision());
        if revision.as_deref() != expected_revision {
            return Err(SettingsStoreError::RuntimeSettingsChanged);
        }
        // The descriptor retains its exclusive lock across the trusted read,
        // replacement and directory sync. write_atomic uses this same lock.
        self.write_atomic(name, bytes, maximum)
    }

    /// Renames `name` to `kept_as`, which must not exist, and writes
    /// `replacement` in its place, with the directory locked throughout,
    /// once `admit` has taken what a read of `name` found: its bytes, its
    /// absence or why the read refused it. When the replacement cannot be
    /// written, the file is renamed back, unless another file has taken its
    /// name meanwhile: see [`Self::replace_set_aside`].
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
        self.lock(libc::LOCK_EX)?;
        admit(
            self.read_optional_locked(name, maximum, FilePolicy::Private)
                .map(|found| found.map(|stored| stored.bytes)),
        )?;
        self.rename_exclusive(name, kept_as)?;
        self.replace_set_aside(name, kept_as, replacement, maximum, File::sync_all)
    }

    /// Writes `replacement` as `name`, which was renamed to `kept_as`, once
    /// `sync_directory` has flushed that rename. When either fails before the
    /// replacement is published, `kept_as` is renamed back. Nothing is put
    /// back once the replacement is published, durably or not
    /// ([`SettingsStoreError::CommitUncertain`]), or when another file has
    /// taken the name meanwhile, as an editor or a restore may: that file is
    /// kept, and so is `kept_as` ([`SettingsStoreError::NameTakenMeanwhile`]).
    pub(super) fn replace_set_aside(
        &self,
        name: &str,
        kept_as: &str,
        replacement: &[u8],
        maximum: usize,
        sync_directory: impl FnOnce(&File) -> std::io::Result<()>,
    ) -> Result<(), SettingsStoreError> {
        let error = match sync_directory(&self.file) {
            Err(flush) => SettingsStoreError::CommitUncertain(flush),
            // write_new keeps the exclusive lock of this same descriptor.
            Ok(()) => match self.write_new(name, replacement, maximum) {
                Ok(()) => return Ok(()),
                Err(
                    error @ (SettingsStoreError::CommitUncertain(_)
                    | SettingsStoreError::NameTakenMeanwhile),
                ) => return Err(error),
                Err(error) => error,
            },
        };
        let restored = self.rename_exclusive(kept_as, name).and_then(|()| {
            self.file.sync_all()?;
            Ok(())
        });
        Err(match restored {
            Ok(()) => error,
            Err(restore) => SettingsStoreError::CleanupFailed {
                operation: error.to_string(),
                cleanup: restore.to_string(),
            },
        })
    }

    pub(crate) fn open_existing(path: &Path) -> Result<Option<Self>, SettingsStoreError> {
        match fs::symlink_metadata(path) {
            Ok(metadata) if !metadata.file_type().is_dir() => {
                return Err(SettingsStoreError::UnsafeDirectory);
            }
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error.into()),
        }

        let path = CString::new(path.as_os_str().as_bytes())
            .map_err(|_| SettingsStoreError::InvalidPath)?;
        let descriptor = unsafe {
            libc::open(
                path.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if descriptor == -1 {
            return Err(std::io::Error::last_os_error().into());
        }
        let file = unsafe { File::from_raw_fd(descriptor) };
        let metadata = file.metadata()?;
        if !metadata.file_type().is_dir()
            || metadata.uid() != current_uid()
            || metadata.permissions().mode() & 0o077 != 0
        {
            return Err(SettingsStoreError::UnsafeDirectory);
        }
        Ok(Some(Self { file }))
    }

    pub(crate) fn open_or_create(path: &Path) -> Result<Self, SettingsStoreError> {
        match fs::symlink_metadata(path) {
            Ok(metadata) if !metadata.file_type().is_dir() => {
                return Err(SettingsStoreError::UnsafeDirectory);
            }
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                fs::create_dir_all(path)?;
            }
            Err(error) => return Err(error.into()),
        }

        let path = CString::new(path.as_os_str().as_bytes())
            .map_err(|_| SettingsStoreError::InvalidPath)?;
        let descriptor = unsafe {
            libc::open(
                path.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if descriptor == -1 {
            return Err(std::io::Error::last_os_error().into());
        }
        let file = unsafe { File::from_raw_fd(descriptor) };
        let metadata = file.metadata()?;
        if !metadata.file_type().is_dir() || metadata.uid() != current_uid() {
            return Err(SettingsStoreError::UnsafeDirectory);
        }
        let chmod = unsafe { libc::fchmod(file.as_raw_fd(), 0o700) };
        if chmod == -1 {
            return Err(std::io::Error::last_os_error().into());
        }
        Ok(Self { file })
    }

    pub(crate) fn read_optional(
        &self,
        name: &str,
        maximum: usize,
        policy: FilePolicy,
    ) -> Result<Option<StoredBytes>, SettingsStoreError> {
        self.lock(libc::LOCK_SH)?;
        self.read_optional_locked(name, maximum, policy)
    }

    pub(crate) fn write_atomic(
        &self,
        destination: &str,
        bytes: &[u8],
        maximum: usize,
    ) -> Result<(), SettingsStoreError> {
        self.write_published(destination, bytes, maximum, Publication::Replace)
    }

    /// Writes `bytes` as `destination`, which must not exist when it is
    /// published: one that does is kept as it is, and the write is refused
    /// with [`SettingsStoreError::NameTakenMeanwhile`].
    fn write_new(
        &self,
        destination: &str,
        bytes: &[u8],
        maximum: usize,
    ) -> Result<(), SettingsStoreError> {
        self.write_published(destination, bytes, maximum, Publication::CreateNew)
    }

    /// Writes `bytes` to a new temporary file, publishes it as `destination`
    /// and flushes the directory. A flush that fails after the publication is
    /// [`SettingsStoreError::CommitUncertain`]; the temporary file is removed
    /// when anything fails before it.
    fn write_published(
        &self,
        destination: &str,
        bytes: &[u8],
        maximum: usize,
        publication: Publication,
    ) -> Result<(), SettingsStoreError> {
        if bytes.len() > maximum {
            return Err(SettingsStoreError::TooLarge {
                actual: bytes.len() as u64,
                maximum,
            });
        }
        self.lock(libc::LOCK_EX)?;
        if publication == Publication::Replace {
            // Existing state must itself be trusted before it can be replaced.
            self.read_optional_locked(destination, maximum, FilePolicy::Private)?;
        }

        let temporary = format!(".{destination}.tmp");
        if self
            .read_optional_locked(&temporary, maximum, FilePolicy::Private)?
            .is_some()
        {
            self.unlink(&temporary)?;
            self.file.sync_all()?;
        }
        let mut file = self.create_exclusive(&temporary)?;
        let operation = (|| -> Result<(), SettingsStoreError> {
            file.write_all(bytes)?;
            file.sync_all()?;
            drop(file);
            match publication {
                Publication::Replace => self.rename(&temporary, destination)?,
                Publication::CreateNew => {
                    self.rename_exclusive(&temporary, destination)
                        .map_err(|error| match error {
                            SettingsStoreError::Io(error)
                                if error.kind() == std::io::ErrorKind::AlreadyExists =>
                            {
                                SettingsStoreError::NameTakenMeanwhile
                            }
                            error => error,
                        })?
                }
            }
            self.file
                .sync_all()
                .map_err(SettingsStoreError::CommitUncertain)
        })();
        if let Err(error) = operation {
            match self.unlink(&temporary) {
                Ok(()) => Err(error),
                Err(SettingsStoreError::Io(cleanup))
                    if cleanup.kind() == std::io::ErrorKind::NotFound =>
                {
                    Err(error)
                }
                Err(cleanup) => Err(SettingsStoreError::CleanupFailed {
                    operation: error.to_string(),
                    cleanup: cleanup.to_string(),
                }),
            }
        } else {
            Ok(())
        }
    }

    pub(crate) fn remove_matching(
        &self,
        name: &str,
        expected: &FileIdentity,
        maximum: usize,
        policy: FilePolicy,
    ) -> Result<(), SettingsStoreError> {
        self.lock(libc::LOCK_EX)?;
        let current = self
            .read_optional_locked(name, maximum, policy)?
            .ok_or(SettingsStoreError::LegacySourceChanged)?;
        if &current.identity != expected {
            return Err(SettingsStoreError::LegacySourceChanged);
        }
        self.unlink(name)?;
        self.file.sync_all()?;
        Ok(())
    }

    fn read_optional_locked(
        &self,
        name: &str,
        maximum: usize,
        policy: FilePolicy,
    ) -> Result<Option<StoredBytes>, SettingsStoreError> {
        let name = relative_name(name)?;
        let mut file = match open_read_only_at(self.file.as_fd(), &name) {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) if error.raw_os_error() == Some(libc::ELOOP) => {
                return Err(SettingsStoreError::UnsafeFile);
            }
            Err(error) => return Err(error.into()),
        };
        let metadata = file.metadata()?;
        validate_file(&metadata, maximum, policy)?;

        let mut bytes = Vec::with_capacity(metadata.len() as usize);
        Read::by_ref(&mut file)
            .take((maximum + 1) as u64)
            .read_to_end(&mut bytes)?;
        if bytes.len() > maximum {
            return Err(SettingsStoreError::TooLarge {
                actual: bytes.len() as u64,
                maximum,
            });
        }
        let digest = Sha256::digest(&bytes).into();
        Ok(Some(StoredBytes {
            bytes,
            identity: FileIdentity {
                device: metadata.dev(),
                inode: metadata.ino(),
                digest,
            },
        }))
    }

    fn create_exclusive(&self, name: &str) -> Result<File, SettingsStoreError> {
        let name = relative_name(name)?;
        let descriptor = unsafe {
            libc::openat(
                self.file.as_raw_fd(),
                name.as_ptr(),
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o600,
            )
        };
        if descriptor == -1 {
            return Err(std::io::Error::last_os_error().into());
        }
        let file = unsafe { File::from_raw_fd(descriptor) };
        let chmod = unsafe { libc::fchmod(file.as_raw_fd(), 0o600) };
        if chmod == -1 {
            let operation = std::io::Error::last_os_error();
            drop(file);
            let cleanup = unsafe { libc::unlinkat(self.file.as_raw_fd(), name.as_ptr(), 0) };
            if cleanup == -1 {
                return Err(SettingsStoreError::CleanupFailed {
                    operation: operation.to_string(),
                    cleanup: std::io::Error::last_os_error().to_string(),
                });
            }
            return Err(operation.into());
        }
        Ok(file)
    }

    fn rename(&self, source: &str, destination: &str) -> Result<(), SettingsStoreError> {
        let source = relative_name(source)?;
        let destination = relative_name(destination)?;
        let result = unsafe {
            libc::renameat(
                self.file.as_raw_fd(),
                source.as_ptr(),
                self.file.as_raw_fd(),
                destination.as_ptr(),
            )
        };
        if result == -1 {
            Err(std::io::Error::last_os_error().into())
        } else {
            Ok(())
        }
    }

    /// Renames `source` to `destination` unless `destination` exists.
    fn rename_exclusive(&self, source: &str, destination: &str) -> Result<(), SettingsStoreError> {
        let source = relative_name(source)?;
        let destination = relative_name(destination)?;
        let result = unsafe {
            libc::renameatx_np(
                self.file.as_raw_fd(),
                source.as_ptr(),
                self.file.as_raw_fd(),
                destination.as_ptr(),
                libc::RENAME_EXCL,
            )
        };
        if result == -1 {
            Err(std::io::Error::last_os_error().into())
        } else {
            Ok(())
        }
    }

    fn unlink(&self, name: &str) -> Result<(), SettingsStoreError> {
        let name = relative_name(name)?;
        let result = unsafe { libc::unlinkat(self.file.as_raw_fd(), name.as_ptr(), 0) };
        if result == -1 {
            Err(std::io::Error::last_os_error().into())
        } else {
            Ok(())
        }
    }

    fn lock(&self, operation: libc::c_int) -> Result<(), SettingsStoreError> {
        const WAIT_LIMIT: std::time::Duration = std::time::Duration::from_secs(3);
        const RETRY_INTERVAL: std::time::Duration = std::time::Duration::from_millis(10);
        let deadline = std::time::Instant::now() + WAIT_LIMIT;
        loop {
            let result = unsafe { libc::flock(self.file.as_raw_fd(), operation | libc::LOCK_NB) };
            if result == 0 {
                return Ok(());
            }
            let error = std::io::Error::last_os_error();
            if error.kind() == std::io::ErrorKind::Interrupted {
                if std::time::Instant::now() >= deadline {
                    return Err(SettingsStoreError::StoreBusy);
                }
                continue;
            }
            if error.kind() != std::io::ErrorKind::WouldBlock {
                return Err(error.into());
            }
            let now = std::time::Instant::now();
            if now >= deadline {
                return Err(SettingsStoreError::StoreBusy);
            }
            std::thread::sleep(RETRY_INTERVAL.min(deadline.saturating_duration_since(now)));
        }
    }
}

fn validate_file(
    metadata: &fs::Metadata,
    maximum: usize,
    policy: FilePolicy,
) -> Result<(), SettingsStoreError> {
    if !metadata.file_type().is_file() || metadata.nlink() != 1 || metadata.uid() != current_uid() {
        return Err(SettingsStoreError::UnsafeFile);
    }
    let mode = metadata.permissions().mode() & 0o777;
    let mode_is_safe = match policy {
        FilePolicy::Private => mode == 0o600,
        FilePolicy::LegacyReadOnly => mode & 0o022 == 0,
    };
    if !mode_is_safe {
        return Err(SettingsStoreError::UnsafeFile);
    }
    if metadata.len() > maximum as u64 {
        return Err(SettingsStoreError::TooLarge {
            actual: metadata.len(),
            maximum,
        });
    }
    Ok(())
}

fn relative_name(name: &str) -> Result<CString, SettingsStoreError> {
    let name = OsStr::new(name);
    if name.as_bytes().contains(&b'/') || name == OsStr::new(".") || name == OsStr::new("..") {
        return Err(SettingsStoreError::InvalidPath);
    }
    CString::new(name.as_bytes()).map_err(|_| SettingsStoreError::InvalidPath)
}

fn current_uid() -> u32 {
    unsafe { libc::geteuid() }
}
