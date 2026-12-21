//! A short, local KTM transaction per registry publication. RegFlushKey
//! waits for unrelated dirty data across the entire SOFTWARE hive. The
//! registry resource manager can commit this change to its own recovery log
//! without putting a forced hive flush in the command path.
use super::*;
use std::{
    os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle},
    time::Instant,
};
use windows_sys::Win32::{
    Foundation::INVALID_HANDLE_VALUE,
    Storage::FileSystem::{
        CommitTransaction, CreateTransaction, GetTransactionInformation,
        TRANSACTION_DO_NOT_PROMOTE, TransactionOutcomeCommitted,
    },
};

// This bounds an active transaction before prepare. It does not extend the
// command deadline or replace the authority's post-publication deadline check.
const ACTIVE_LIMIT_MS: u32 = 2_000;

pub(super) struct RegistryTransaction(OwnedHandle);

fn last_error(operation: &'static str) -> MachineRecordError {
    MachineRecordError::Native {
        operation,
        source: io::Error::last_os_error(),
    }
}

impl RegistryTransaction {
    pub(super) fn begin() -> Result<Self, MachineRecordError> {
        let raw = unsafe {
            CreateTransaction(
                null_mut(),
                null_mut(),
                TRANSACTION_DO_NOT_PROMOTE,
                0,
                0,
                ACTIVE_LIMIT_MS,
                null(),
            )
        };
        if raw == INVALID_HANDLE_VALUE || raw.is_null() {
            return Err(last_error("begin registry transaction"));
        }
        // This is the only transaction handle. Closing it without a commit
        // aborts any staged change, including on early returns from stage.
        Ok(Self(unsafe { OwnedHandle::from_raw_handle(raw) }))
    }

    pub(super) fn stage(
        &self,
        checked: &Key,
        expected: Option<&[u8]>,
        replacement: &[u8],
    ) -> Result<Duration, MachineRecordError> {
        // Open the already checked non-predefined key itself. Re-traversing
        // the path here would lose the original REG_OPTION_OPEN_LINK check.
        let mut raw = null_mut();
        let status = unsafe {
            RegOpenKeyTransactedW(
                checked.0,
                null(),
                0,
                KEY_QUERY_VALUE | KEY_SET_VALUE | KEY_WOW64_64KEY,
                &mut raw,
                self.0.as_raw_handle(),
                null(),
            )
        };
        if status != ERROR_SUCCESS {
            return Err(native("open transacted record", status));
        }
        if raw.is_null() || raw == checked.0 {
            return Err(MachineRecordError::UnsafeKey);
        }
        let key = Key(raw);
        no_link(&key)?;
        if key.read()?.as_deref() != expected {
            return Err(MachineRecordError::Conflict);
        }
        let name = wide(VALUE);
        let started = Instant::now();
        let status = unsafe {
            RegSetValueExW(
                key.0,
                name.as_ptr(),
                0,
                REG_BINARY,
                replacement.as_ptr(),
                replacement.len() as u32,
            )
        };
        if status != ERROR_SUCCESS {
            return Err(native("write transacted value", status));
        }
        Ok(started.elapsed())
    }

    pub(super) fn delete(&self, parent: &Key, scope: &str) -> Result<(), MachineRecordError> {
        let status = unsafe {
            RegDeleteKeyTransactedW(
                parent.0,
                wide(scope).as_ptr(),
                KEY_WOW64_64KEY,
                0,
                self.0.as_raw_handle(),
                null(),
            )
        };
        if status != ERROR_SUCCESS {
            return Err(native("delete transacted record", status));
        }
        Ok(())
    }

    pub(super) fn commit(self) -> Result<(), MachineRecordError> {
        let handle = self.0.as_raw_handle();
        if unsafe { CommitTransaction(handle) } == 0 {
            return Err(last_error("commit registry transaction"));
        }
        let mut outcome = 0;
        if unsafe {
            GetTransactionInformation(
                handle,
                &mut outcome,
                null_mut(),
                null_mut(),
                null_mut(),
                0,
                null_mut(),
            )
        } == 0
        {
            return Err(last_error("query registry transaction outcome"));
        }
        if outcome != TransactionOutcomeCommitted as u32 {
            return Err(MachineRecordError::UnconfirmedCommit(outcome));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::Storage::FileSystem::RollbackTransaction;

    // Exercise the real registry manager as an ordinary user. The SCM tests
    // independently cover the SYSTEM-only HKLM path and cross-process reads.
    struct TestLeaf {
        parent: Key,
        scope: String,
    }

    impl TestLeaf {
        const ACCESS: u32 = KEY_QUERY_VALUE | KEY_SET_VALUE | KEY_WOW64_64KEY;

        fn create() -> Self {
            let unique = tempfile::Builder::new()
                .prefix("CFW-TxR-")
                .rand_bytes(18)
                .tempdir()
                .unwrap();
            let scope = unique
                .path()
                .file_name()
                .unwrap()
                .to_str()
                .unwrap()
                .to_owned();
            let parent = open(
                HKEY_CURRENT_USER,
                "Software",
                KEY_CREATE_SUB_KEY | KEY_QUERY_VALUE | KEY_WOW64_64KEY,
            )
            .unwrap()
            .unwrap();
            let mut raw = null_mut();
            let mut disposition = 0;
            let status = unsafe {
                RegCreateKeyExW(
                    parent.0,
                    wide(&scope).as_ptr(),
                    0,
                    null(),
                    REG_OPTION_NON_VOLATILE,
                    Self::ACCESS,
                    null(),
                    &mut raw,
                    &mut disposition,
                )
            };
            assert_eq!(status, ERROR_SUCCESS);
            drop(Key(raw));
            assert_eq!(disposition, REG_CREATED_NEW_KEY);
            Self { parent, scope }
        }

        fn key(&self) -> Key {
            open(self.parent.0, &self.scope, Self::ACCESS)
                .unwrap()
                .unwrap()
        }
    }

    impl Drop for TestLeaf {
        fn drop(&mut self) {
            let status = unsafe {
                RegDeleteKeyExW(
                    self.parent.0,
                    wide(&self.scope).as_ptr(),
                    KEY_WOW64_64KEY,
                    0,
                )
            };
            assert!(
                matches!(status, ERROR_SUCCESS | ERROR_FILE_NOT_FOUND),
                "cleanup: {status}"
            );
        }
    }

    #[test]
    fn commit_reopens_exact_bytes_and_stale_compare_cannot_overwrite() {
        let leaf = TestLeaf::create();
        let first = b"\0old\xff".as_slice();
        let next = b"new\0".as_slice();
        let seed = RegistryTransaction::begin().unwrap();
        seed.stage(&leaf.key(), None, first).unwrap();
        seed.commit().unwrap();
        assert_eq!(leaf.key().read().unwrap().as_deref(), Some(first));

        let stale = RegistryTransaction::begin().unwrap();
        assert!(matches!(
            stale.stage(&leaf.key(), None, next),
            Err(MachineRecordError::Conflict)
        ));
        drop(stale);
        let change = RegistryTransaction::begin().unwrap();
        change.stage(&leaf.key(), Some(first), next).unwrap();
        change.commit().unwrap();
        assert_eq!(leaf.key().read().unwrap().as_deref(), Some(next));
    }

    #[test]
    fn closing_or_aborting_a_staged_value_never_publishes_it() {
        let leaf = TestLeaf::create();
        let staged = RegistryTransaction::begin().unwrap();
        staged.stage(&leaf.key(), None, b"pending").unwrap();
        drop(staged);
        assert_eq!(leaf.key().read().unwrap(), None);

        let aborted = RegistryTransaction::begin().unwrap();
        aborted.stage(&leaf.key(), None, b"pending").unwrap();
        assert_ne!(unsafe { RollbackTransaction(aborted.0.as_raw_handle()) }, 0);
        assert!(matches!(
            aborted.commit(),
            Err(MachineRecordError::Native {
                operation: "commit registry transaction",
                ..
            })
        ));
        assert_eq!(leaf.key().read().unwrap(), None);
    }

    #[test]
    fn maintenance_deletion_requires_its_own_commit() {
        let leaf = TestLeaf::create();
        let abandoned = RegistryTransaction::begin().unwrap();
        abandoned.delete(&leaf.parent, &leaf.scope).unwrap();
        drop(abandoned);
        assert_eq!(leaf.key().read().unwrap(), None);

        let removal = RegistryTransaction::begin().unwrap();
        removal.delete(&leaf.parent, &leaf.scope).unwrap();
        removal.commit().unwrap();
        assert!(
            open(leaf.parent.0, &leaf.scope, TestLeaf::ACCESS)
                .unwrap()
                .is_none()
        );
    }
}
