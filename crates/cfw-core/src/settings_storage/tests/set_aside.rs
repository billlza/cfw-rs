//! How a written settings file takes its name: in place of a file that can
//! be trusted, or, once the file was renamed aside to be replaced, only while
//! the name is free; and what is left when it cannot.

use std::fs::File;

use super::*;

const NAME: &str = "settings.json";
const KEPT_AS: &str = "settings.json.unreadable-20261205T000000Z";
const UNREADABLE: &[u8] = b"{broken}";
const REPLACEMENT: &[u8] = b"{}";

fn write_private(path: &Path, bytes: &[u8]) {
    fs::write(path, bytes).expect("write");
    set_mode(path, 0o600);
}

/// The directory as `set_aside_and_replace` leaves it before the
/// replacement is written: the unreadable file renamed to `KEPT_AS`.
fn set_aside(scratch: &Scratch) -> (PathBuf, SecureDirectory) {
    let (path, directory) = private_directory(scratch, "app");
    write_private(&path.join(NAME), UNREADABLE);
    fs::rename(path.join(NAME), path.join(KEPT_AS)).expect("set aside");
    (path, directory)
}

/// A flush of the directory that fails once the file is aside puts the file
/// back under its name, and the failure is reported.
#[test]
fn a_failed_flush_after_the_set_aside_puts_the_file_back() {
    let scratch = Scratch::new("set-aside-flush");
    let (path, directory) = set_aside(&scratch);

    let result = directory.replace_set_aside(NAME, KEPT_AS, REPLACEMENT, MAXIMUM, |_| {
        Err(std::io::Error::other("flush failed"))
    });

    assert!(
        matches!(result, Err(SettingsStoreError::CommitUncertain(_))),
        "{result:?}"
    );
    assert_eq!(fs::read(path.join(NAME)).expect("file back"), UNREADABLE);
    assert!(!path.join(KEPT_AS).exists());
}

/// A file that takes the name while the unreadable one is aside, such as one
/// restored from a backup, is kept as it is, and so is the file set aside:
/// nothing is replaced, and no temporary file is left.
#[test]
fn a_file_that_takes_the_name_meanwhile_is_kept() {
    let scratch = Scratch::new("set-aside-taken");
    let (path, directory) = set_aside(&scratch);
    write_private(&path.join(NAME), b"{\"restored\":true}");

    let result = directory.replace_set_aside(NAME, KEPT_AS, REPLACEMENT, MAXIMUM, File::sync_all);

    assert!(
        matches!(result, Err(SettingsStoreError::NameTakenMeanwhile)),
        "{result:?}"
    );
    assert_eq!(
        fs::read(path.join(NAME)).expect("restored file"),
        b"{\"restored\":true}"
    );
    assert_eq!(fs::read(path.join(KEPT_AS)).expect("kept file"), UNREADABLE);
    assert!(!path.join(format!(".{NAME}.tmp")).exists());
}

/// A write in place of a file that cannot be trusted, such as one with a
/// second link, is refused, and the file is left as it is.
#[test]
fn a_write_refuses_to_take_the_place_of_an_untrusted_file() {
    let scratch = Scratch::new("replace-untrusted");
    let (path, directory) = private_directory(&scratch, "app");
    write_private(&path.join(NAME), UNREADABLE);
    fs::hard_link(path.join(NAME), scratch.path("second-link")).expect("second link");

    let result = directory.write_atomic(NAME, REPLACEMENT, MAXIMUM);

    assert!(
        matches!(result, Err(SettingsStoreError::UnsafeFile)),
        "{result:?}"
    );
    assert_eq!(fs::read(path.join(NAME)).expect("file"), UNREADABLE);
    assert!(!path.join(format!(".{NAME}.tmp")).exists());
}

/// With the name free, the replacement takes it and the file stays aside.
#[test]
fn the_replacement_takes_the_free_name() {
    let scratch = Scratch::new("set-aside-replaced");
    let (path, directory) = set_aside(&scratch);

    directory
        .replace_set_aside(NAME, KEPT_AS, REPLACEMENT, MAXIMUM, File::sync_all)
        .expect("replaced");

    assert_eq!(fs::read(path.join(NAME)).expect("replacement"), REPLACEMENT);
    assert_eq!(fs::read(path.join(KEPT_AS)).expect("kept file"), UNREADABLE);
    assert!(!path.join(format!(".{NAME}.tmp")).exists());
}
