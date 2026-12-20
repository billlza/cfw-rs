//! The ordinary dashboard owns one per-user lease, independent of update
//! and migration leases. It is held until process exit. Maintenance, update
//! finishers and the explicit migration handoff have separate admissions.

use crate::private_store::{LockFileError, PrivateDirectory, PrivateDocument};
use std::{fs::File, path::Path};

const LEASE: &str = "desktop-v1.lock";
const DOCUMENT: PrivateDocument = PrivateDocument {
    subject: "desktop instance",
    file: "desktop-v1.json",
    temporary: ".desktop-v1.tmp",
    maximum_bytes: 256,
};

pub(crate) enum Instance {
    Primary { _lease: File },
    Existing,
    Handoff,
}

pub(crate) fn acquire(home: &Path) -> Result<Instance, String> {
    let directory = PrivateDirectory::open_or_create(home, DOCUMENT)?;
    match directory.acquire_lock_file(LEASE) {
        Ok(file) => Ok(Instance::Primary { _lease: file }),
        Err(LockFileError::Busy) => Ok(Instance::Existing),
        Err(error) => Err(format!("desktop ownership unavailable: {error:?}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exclusive_until_owner_closes_the_file() {
        #[cfg(unix)]
        if crate::test_isolation::ran_alone_elsewhere() {
            return;
        }
        let root = tempfile::tempdir().unwrap();
        let home = root.path().join("app-home");
        let first = acquire(&home).unwrap();
        assert!(matches!(first, Instance::Primary { .. }));
        assert!(matches!(acquire(&home).unwrap(), Instance::Existing));
        drop(first);
        assert!(matches!(acquire(&home).unwrap(), Instance::Primary { .. }));
        std::fs::remove_file(home.join(LEASE)).unwrap();
        std::fs::create_dir(home.join(LEASE)).unwrap();
        assert!(acquire(&home).is_err());
    }
}
