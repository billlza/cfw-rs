#![cfg(windows)]
//! A private record renamed aside keeps its bytes, and nothing else is renamed.

use std::fs;

use cfw_windows_storage::{Error, PrivateDirectory, ReadPolicy};

const KEPT: &str = "settings.json.unreadable-20261129T000000Z";

fn read(directory: &PrivateDirectory, name: &str) -> Option<Vec<u8>> {
    directory
        .read()
        .unwrap()
        .read(name, 1024, ReadPolicy::Private)
        .unwrap()
        .map(|snapshot| snapshot.bytes)
}

#[test]
fn a_record_set_aside_keeps_its_bytes_under_a_name_that_was_free() {
    let temporary = tempfile::tempdir().unwrap();
    let directory = PrivateDirectory::open_or_create(&temporary.path().join("private")).unwrap();
    let mut transaction = directory.write().unwrap();
    transaction
        .replace("settings.json", b"{broken}", 1024)
        .unwrap();
    transaction.replace("taken.json", b"other", 1024).unwrap();
    assert!(matches!(
        transaction.set_aside("settings.json", "taken.json"),
        Err(Error::Io(error)) if error.kind() == std::io::ErrorKind::AlreadyExists
    ));
    transaction.set_aside("settings.json", KEPT).unwrap();
    drop(transaction);
    assert_eq!(read(&directory, "settings.json"), None);
    assert_eq!(
        read(&directory, KEPT).as_deref(),
        Some(b"{broken}".as_slice())
    );
    assert_eq!(
        read(&directory, "taken.json").as_deref(),
        Some(b"other".as_slice())
    );
}

#[test]
fn nothing_but_a_private_record_is_set_aside() {
    let temporary = tempfile::tempdir().unwrap();
    let path = temporary.path().join("private");
    let directory = PrivateDirectory::open_or_create(&path).unwrap();
    let mut transaction = directory.write().unwrap();
    assert!(matches!(
        transaction.set_aside("missing.json", KEPT),
        Err(Error::Io(error)) if error.kind() == std::io::ErrorKind::NotFound
    ));
    transaction.replace("owned.json", b"kept", 1024).unwrap();
    for refused in [".cfw-owned", ".owned.json.tmp"] {
        assert!(matches!(
            transaction.set_aside("owned.json", refused),
            Err(Error::InvalidName)
        ));
    }
    drop(transaction);
    fs::hard_link(path.join("owned.json"), path.join("hard.json")).unwrap();
    assert!(matches!(
        directory.write().unwrap().set_aside("owned.json", KEPT),
        Err(Error::UnsafeFile)
    ));
    fs::remove_file(path.join("hard.json")).unwrap();
    std::os::windows::fs::symlink_file(path.join("owned.json"), path.join("link.json")).unwrap();
    assert!(matches!(
        directory.write().unwrap().set_aside("link.json", KEPT),
        Err(Error::UnsafeFile)
    ));
    assert!(path.join("link.json").symlink_metadata().is_ok());
    assert_eq!(
        read(&directory, "owned.json").as_deref(),
        Some(b"kept".as_slice())
    );
    assert_eq!(read(&directory, KEPT), None);
}
