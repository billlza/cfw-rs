//! Settings documents that this build cannot read: each is replaced with its
//! defaults only on request and only while it cannot be read, and the file is
//! kept beside it under a name of its own with the bytes it had.

use std::collections::BTreeMap;
use std::time::{Duration, UNIX_EPOCH};

use super::*;
use crate::RuntimeSettingsSnapshot;

/// 2026-11-30T00:53:20Z.
const AT: u64 = 1_796_000_000;
const STAMP: &str = "unreadable-20261130T005320Z";

fn at() -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(AT)
}

fn kept(store: &SettingsStore, file_name: &str) -> PathBuf {
    store.paths().app_home.join(format!("{file_name}.{STAMP}"))
}

fn canonical_preferences() -> Vec<u8> {
    serde_json::to_vec(&AppPreferences::new(UiPreferences::default())).unwrap()
}

/// Whether an error is the refusal that a case expects.
type Refusal = fn(&SettingsStoreError) -> bool;

/// What a later build, an edit or a restore can leave in the preferences,
/// with the refusal of each.
fn unreadable_preferences() -> Vec<(Vec<u8>, Refusal)> {
    let canonical = String::from_utf8(canonical_preferences()).unwrap();
    let field_of_a_later_build = canonical.replace("}}", r#","later":true}}"#);
    let later_schema = serde_json::to_vec(&AppPreferences {
        schema_version: 3,
        preferences: UiPreferences::default(),
    })
    .unwrap();
    vec![
        (b"{broken}".to_vec(), |error| {
            matches!(error, SettingsStoreError::InvalidJson(_))
        }),
        (field_of_a_later_build.into_bytes(), |error| {
            matches!(error, SettingsStoreError::InvalidJson(_))
        }),
        (later_schema, |error| {
            matches!(error, SettingsStoreError::UnsupportedSchema(3))
        }),
        (
            serde_json::to_vec_pretty(&AppPreferences::new(UiPreferences::default())).unwrap(),
            |error| matches!(error, SettingsStoreError::NonCanonicalJson),
        ),
        (vec![b' '; MAX_PREFERENCES_BYTES + 1], |error| {
            matches!(error, SettingsStoreError::TooLarge { .. })
        }),
    ]
}

#[test]
fn each_unreadable_preferences_file_is_kept_aside_and_replaced() {
    for (bytes, refusal) in unreadable_preferences() {
        let (root, store) = test_store("unreadable-preferences");
        store.ensure_layout().unwrap();
        write_private(&store.paths.preferences_file, &bytes);
        let error = store.snapshot().unwrap_err();
        assert!(refusal(&error) && error.is_unreadable(), "{error}");
        let replacement = UiPreferences {
            launch_at_login: true,
            ..UiPreferences::default()
        };

        let name = store
            .replace_unreadable_preferences(&replacement, at())
            .unwrap();

        assert_eq!(name, format!("{PREFERENCES_FILE_NAME}.{STAMP}"));
        let kept = kept(&store, PREFERENCES_FILE_NAME);
        assert_eq!(fs::read(&kept).unwrap(), bytes);
        assert_private_file(&kept);
        assert_private_file(&store.paths.preferences_file);
        assert_eq!(
            store.snapshot().unwrap(),
            SettingsSnapshot {
                settings: replacement,
                persisted: true,
            }
        );
        fs::remove_dir_all(root).unwrap();
    }
}

#[test]
fn readable_or_absent_preferences_are_never_replaced() {
    let (root, store) = test_store("readable-preferences");
    store.ensure_layout().unwrap();
    let replacement = UiPreferences::default();
    assert!(matches!(
        store.replace_unreadable_preferences(&replacement, at()),
        Err(SettingsStoreError::NothingToReplace)
    ));
    assert!(!store.paths.preferences_file.exists());
    let first_schema = br#"{"schema_version":1,"preferences":{"theme":"dark","font_family":"","retain_window_bounds":true,"launch_at_login":false,"silent_start":false,"check_for_updates":false}}"#;
    for readable in [canonical_preferences(), first_schema.to_vec()] {
        write_private(&store.paths.preferences_file, &readable);
        assert!(matches!(
            store.replace_unreadable_preferences(&replacement, at()),
            Err(SettingsStoreError::NothingToReplace)
        ));
        assert_eq!(fs::read(&store.paths.preferences_file).unwrap(), readable);
    }
    assert!(!kept(&store, PREFERENCES_FILE_NAME).exists());
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn a_preferences_entry_refused_for_itself_stays_where_it_is() {
    let (root, store) = test_store("unsafe-unreadable");
    store.ensure_layout().unwrap();
    let outside = root.join("outside");
    fs::write(&outside, b"{broken}").unwrap();
    symlink(&outside, &store.paths.preferences_file).unwrap();
    assert!(matches!(
        store.replace_unreadable_preferences(&UiPreferences::default(), at()),
        Err(SettingsStoreError::UnsafeFile)
    ));
    assert!(
        fs::symlink_metadata(&store.paths.preferences_file)
            .unwrap()
            .file_type()
            .is_symlink()
    );
    fs::remove_file(&store.paths.preferences_file).unwrap();

    write_private(&store.paths.preferences_file, b"{broken}");
    let link = root.join("hard-link");
    fs::hard_link(&store.paths.preferences_file, &link).unwrap();
    assert!(matches!(
        store.replace_unreadable_preferences(&UiPreferences::default(), at()),
        Err(SettingsStoreError::UnsafeFile)
    ));
    fs::remove_file(&link).unwrap();
    #[cfg(target_os = "macos")]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let readable_by_others = fs::Permissions::from_mode(0o644);
        fs::set_permissions(&store.paths.preferences_file, readable_by_others).unwrap();
        assert!(matches!(
            store.replace_unreadable_preferences(&UiPreferences::default(), at()),
            Err(SettingsStoreError::UnsafeFile)
        ));
    }
    assert_eq!(
        fs::read(&store.paths.preferences_file).unwrap(),
        b"{broken}"
    );
    assert!(!kept(&store, PREFERENCES_FILE_NAME).exists());
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn a_kept_name_that_is_taken_leaves_both_files_as_they_are() {
    let (root, store) = test_store("kept-name-taken");
    store.ensure_layout().unwrap();
    write_private(&store.paths.preferences_file, b"{broken}");
    let taken = kept(&store, PREFERENCES_FILE_NAME);
    write_private(&taken, b"an earlier replacement");
    assert!(matches!(
        store.replace_unreadable_preferences(&UiPreferences::default(), at()),
        Err(SettingsStoreError::Io(error)) if error.kind() == std::io::ErrorKind::AlreadyExists
    ));
    assert_eq!(
        fs::read(&store.paths.preferences_file).unwrap(),
        b"{broken}"
    );
    assert_eq!(fs::read(&taken).unwrap(), b"an earlier replacement");
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn a_replacement_that_cannot_be_written_puts_the_file_back() {
    let (root, store) = test_store("replacement-refused");
    store.ensure_layout().unwrap();
    write_private(&store.paths.preferences_file, b"{broken}");
    let directory = SecureDirectory::open_or_create(&store.paths.app_home).unwrap();
    let oversized = vec![b'x'; MAX_PREFERENCES_BYTES + 1];
    let result = crate::unreadable_settings::replace_unreadable(
        &directory,
        PREFERENCES_FILE_NAME,
        MAX_PREFERENCES_BYTES,
        at(),
        |_| Err(SettingsStoreError::NonCanonicalJson),
        &oversized,
    );
    assert!(matches!(result, Err(SettingsStoreError::TooLarge { .. })));
    assert_eq!(
        fs::read(&store.paths.preferences_file).unwrap(),
        b"{broken}"
    );
    assert!(!kept(&store, PREFERENCES_FILE_NAME).exists());
    fs::remove_dir_all(root).unwrap();
}

/// While another holder has the lock, the replacement moves nothing: it
/// waits, gives up as busy, and the file never leaves its name.
#[test]
fn a_lock_held_elsewhere_keeps_the_file_as_it_is() {
    use std::sync::mpsc::RecvTimeoutError;
    use std::time::Instant;

    let (root, store) = test_store("replacement-busy");
    store.ensure_layout().unwrap();
    write_private(&store.paths.preferences_file, b"{broken}");
    let kept_as = kept(&store, PREFERENCES_FILE_NAME);
    let guard = hold_directory_lock(&store.paths.app_home);
    let (reply, result) = std::sync::mpsc::sync_channel(1);
    let replacing = store.clone();
    let worker = std::thread::spawn(move || {
        reply
            .send(replacing.replace_unreadable_preferences(&UiPreferences::default(), at()))
            .unwrap();
    });
    // The folder is watched until the replacement answers. One that moved
    // the file before it held the lock would show it aside here for as long
    // as its write waited on the lock, even if it then put the file back.
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut moved = false;
    let observed = loop {
        moved |= !store.paths.preferences_file.exists() || kept_as.exists();
        match result.recv_timeout(Duration::from_millis(5)) {
            Err(RecvTimeoutError::Timeout) if Instant::now() < deadline => {}
            answer => break answer,
        }
    };
    drop(guard);
    worker.join().unwrap();
    assert!(matches!(observed, Ok(Err(SettingsStoreError::StoreBusy))));
    assert!(!moved, "the file moved while the lock was held elsewhere");
    assert_eq!(
        fs::read(&store.paths.preferences_file).unwrap(),
        b"{broken}"
    );
    assert!(!kept_as.exists());
    fs::remove_dir_all(root).unwrap();
}

type Replace = fn(&SettingsStore, SystemTime) -> Result<String, SettingsStoreError>;
type Read = fn(
    &SettingsStore,
) -> Result<RuntimeSettingsSnapshot<BTreeMap<String, u16>>, SettingsStoreError>;

/// The runtime, automation and subscription documents: the file name of
/// each, with its replacement and its read.
fn documents() -> [(&'static str, Replace, Read); 3] {
    [
        (
            "cfw-runtime-settings.json",
            SettingsStore::replace_unreadable_runtime_settings::<BTreeMap<String, u16>>,
            SettingsStore::runtime_settings::<BTreeMap<String, u16>>,
        ),
        (
            "cfw-automation-settings.json",
            SettingsStore::replace_unreadable_automation_settings::<BTreeMap<String, u16>>,
            SettingsStore::automation_settings::<BTreeMap<String, u16>>,
        ),
        (
            "cfw-subscription-settings.json",
            SettingsStore::replace_unreadable_subscription_settings::<BTreeMap<String, u16>>,
            SettingsStore::subscription_settings::<BTreeMap<String, u16>>,
        ),
    ]
}

#[test]
fn each_unreadable_runtime_document_is_kept_aside_and_replaced_with_its_defaults() {
    let later_schema = br#"{"schema_version":2,"settings":{}}"#.as_slice();
    let field_of_a_later_build = br#"{"schema_version":1,"settings":{},"later":true}"#.as_slice();
    for (file_name, replace, read) in documents() {
        for bytes in [b"{broken}".as_slice(), later_schema, field_of_a_later_build] {
            let (root, store) = test_store("unreadable-document");
            store.ensure_layout().unwrap();
            let path = store.paths().app_home.join(file_name);
            write_private(&path, bytes);
            assert!(read(&store).unwrap_err().is_unreadable());

            let name = replace(&store, at()).unwrap();

            assert_eq!(name, format!("{file_name}.{STAMP}"));
            assert_eq!(fs::read(kept(&store, file_name)).unwrap(), bytes);
            assert_eq!(
                fs::read(&path).unwrap(),
                br#"{"schema_version":1,"settings":{}}"#
            );
            let replaced = read(&store).unwrap();
            assert!(replaced.settings.is_empty() && replaced.revision.is_some());
            fs::remove_dir_all(root).unwrap();
        }
    }
}

#[test]
fn readable_or_absent_runtime_documents_are_never_replaced() {
    for (file_name, replace, read) in documents() {
        let (root, store) = test_store("readable-document");
        store.ensure_layout().unwrap();
        let path = store.paths().app_home.join(file_name);
        assert!(matches!(
            replace(&store, at()),
            Err(SettingsStoreError::NothingToReplace)
        ));
        assert!(!path.exists());
        let readable = br#"{"schema_version":1,"settings":{"port":8890}}"#;
        write_private(&path, readable);
        assert_eq!(read(&store).unwrap().settings["port"], 8890);
        assert!(matches!(
            replace(&store, at()),
            Err(SettingsStoreError::NothingToReplace)
        ));
        assert_eq!(fs::read(&path).unwrap(), readable);
        assert!(!kept(&store, file_name).exists());
        fs::remove_dir_all(root).unwrap();
    }
}

/// Hold the application lock and reproduce the exact filesystem interleaving
/// of an external restore, without depending on thread scheduling.
#[cfg(windows)]
#[test]
fn external_restore_after_backup_preserves_both_files_and_reports_a_conflict() {
    use cfw_windows_storage::PrivateDirectory;

    let preferences = serde_json::to_vec(&AppPreferences::new(UiPreferences {
        launch_at_login: true,
        ..UiPreferences::default()
    }))
    .unwrap();
    let runtime = br#"{"schema_version":1,"settings":{"port":8890}}"#;
    let mut files = vec![(PREFERENCES_FILE_NAME, preferences.as_slice())];
    files.extend(documents().map(|(name, _, _)| (name, runtime.as_slice())));
    for &(name, valid) in &files {
        let (root, store) = test_store("external-restore");
        store.ensure_layout().unwrap();
        let home = &store.paths().app_home;
        for &(file, bytes) in &files {
            write_private(&home.join(file), bytes);
        }
        let path = home.join(name);
        let prepared = home.join("prepared.json");
        fs::rename(&path, &prepared).unwrap();
        write_private(&path, b"{broken}");
        let backup = format!("{name}.{STAMP}");
        let directory = PrivateDirectory::open_existing(home).unwrap().unwrap();
        let mut transaction = directory.write().unwrap();
        transaction.set_aside(name, &backup).unwrap();
        fs::rename(&prepared, &path).unwrap();
        let result = SecureDirectory::replace_set_aside(
            &mut transaction,
            name,
            &backup,
            b"{}",
            MAX_PREFERENCES_BYTES,
        );
        assert!(
            matches!(result, Err(SettingsStoreError::NameTakenMeanwhile)),
            "{result:?}"
        );
        drop(transaction);
        drop(directory);
        assert_eq!(fs::read(home.join(backup)).unwrap(), b"{broken}");
        assert!(!home.join(format!(".{name}.tmp")).try_exists().unwrap());
        assert_eq!(fs::read(&path).unwrap(), valid);
        for &(file, bytes) in &files {
            assert_eq!(fs::read(home.join(file)).unwrap(), bytes);
        }
        let reopened = SettingsStore::new(AppPaths::from_app_home(home.clone()));
        assert!(reopened.snapshot().unwrap().settings.launch_at_login);
        for (_, _, read) in documents() {
            assert_eq!(read(&reopened).unwrap().settings["port"], 8890);
        }
        fs::remove_dir_all(root).unwrap();
    }
}

#[test]
fn recovery_reclaims_a_private_abandoned_temporary_and_still_allows_ordinary_saves() {
    let (root, store) = test_store("replacement-temporary");
    store.ensure_layout().unwrap();
    let home = &store.paths().app_home;
    write_private(&store.paths.preferences_file, b"{broken}");
    let temporary = home.join(format!(".{PREFERENCES_FILE_NAME}.tmp"));
    let abandoned = home.join("abandoned.json");
    write_private(&abandoned, b"unfinished");
    fs::rename(abandoned, &temporary).unwrap();

    store
        .replace_unreadable_preferences(&UiPreferences::default(), at())
        .unwrap();
    assert!(!temporary.try_exists().unwrap());
    assert_eq!(
        fs::read(kept(&store, PREFERENCES_FILE_NAME)).unwrap(),
        b"{broken}"
    );
    assert_eq!(
        fs::read(&store.paths.preferences_file).unwrap(),
        canonical_preferences()
    );
    store
        .write(&UiPreferences {
            launch_at_login: true,
            ..UiPreferences::default()
        })
        .unwrap();
    assert!(store.snapshot().unwrap().settings.launch_at_login);
    fs::remove_dir_all(root).unwrap();
}
