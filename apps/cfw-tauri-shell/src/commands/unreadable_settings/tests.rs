//! Which settings files cannot be read and why, and the registration that a
//! replacement of the preferences keeps.
use std::fs;
use std::path::PathBuf;

use cfw_core::{AppPaths, SettingsStore, UiPreferences};

use super::*;
use crate::automation::AutomationPreferences;

fn store() -> (tempfile::TempDir, SettingsStore) {
    let root = tempfile::tempdir().expect("temporary directory");
    let store = SettingsStore::new(AppPaths::from_app_home(root.path().join("app")));
    store.ensure_layout().expect("layout");
    (root, store)
}

/// Saves each of the four files as the app does, and returns their paths.
fn saved_files(store: &SettingsStore) -> [PathBuf; 4] {
    store.write(&UiPreferences::default()).expect("preferences");
    store
        .compare_and_swap_runtime_settings(None, &cfw_singbox_config::RuntimePreferences::default())
        .expect("network settings");
    store
        .compare_and_swap_automation_settings(None, &AutomationPreferences::default())
        .expect("automation settings");
    store
        .compare_and_swap_subscription_settings(None, &serde_json::json!({"interval": "daily"}))
        .expect("subscription settings");
    let home = &store.paths().app_home;
    [
        store.paths().preferences_file.clone(),
        home.join("cfw-runtime-settings.json"),
        home.join("cfw-automation-settings.json"),
        home.join("cfw-subscription-settings.json"),
    ]
}

#[test]
fn nothing_is_listed_while_every_file_can_be_read() {
    let (_root, store) = store();
    assert_eq!(unreadable_settings(&store), []);
    saved_files(&store);
    assert_eq!(unreadable_settings(&store), []);
    assert_eq!(
        UpdateInterval::stored(&store).unwrap(),
        UpdateInterval::Daily
    );
}

#[test]
fn each_file_is_read_as_where_it_is_used() {
    let (root, store) = store();
    let [preferences, network, automation, subscriptions] = saved_files(&store);
    fs::write(&preferences, b"{broken}").expect("broken preferences");
    let later = serde_json::json!({
        "schema_version": 2,
        "settings": cfw_singbox_config::RuntimePreferences::default(),
    });
    fs::write(&network, serde_json::to_vec(&later).unwrap()).expect("later network");
    fs::write(
        &automation,
        br#"{"schema_version":1,"settings":{"later":true}}"#,
    )
    .expect("later automation");
    fs::hard_link(&subscriptions, root.path().join("second-link")).expect("second link");

    let listed = unreadable_settings(&store);

    let summary: Vec<_> = listed
        .iter()
        .map(|entry| (entry.file, entry.replaceable))
        .collect();
    assert_eq!(
        summary,
        [
            (SettingsFile::Preferences, true),
            (SettingsFile::Network, true),
            (SettingsFile::Automation, true),
            (SettingsFile::SubscriptionUpdates, false),
        ]
    );
    assert!(listed[0].reason.starts_with("settings JSON is invalid"));
    assert_eq!(
        listed[1].reason,
        "settings schema version is unsupported: 2"
    );
    assert!(
        listed[2].reason.contains("unknown field `later`"),
        "{}",
        listed[2].reason
    );
    assert_eq!(
        listed[3].reason,
        "settings file is not a private, user-owned regular single-link file"
    );
}

/// A file whose settings decode but are refused where they are used cannot
/// be read: network settings that the startup could not apply, and
/// shortcuts and network rules that the controls could not start with.
#[test]
fn settings_refused_where_they_are_used_cannot_be_read() {
    let (_root, store) = store();
    store
        .compare_and_swap_runtime_settings(
            None,
            &cfw_singbox_config::RuntimePreferences {
                tunnel_mtu: 0,
                ..Default::default()
            },
        )
        .expect("network settings the startup refuses");
    store
        .compare_and_swap_automation_settings(
            None,
            &AutomationPreferences {
                network_enabled: true,
                ..Default::default()
            },
        )
        .expect("automation settings the controls refuse");

    let listed = unreadable_settings(&store);

    let summary: Vec<_> = listed
        .iter()
        .map(|entry| (entry.file, entry.replaceable))
        .collect();
    assert_eq!(
        summary,
        [
            (SettingsFile::Network, true),
            (SettingsFile::Automation, true)
        ]
    );
    assert!(
        listed[0].reason.contains("TUN MTU must be 1280..=9000"),
        "{}",
        listed[0].reason
    );
    assert!(
        listed[1]
            .reason
            .contains("add a network rule before enabling automation"),
        "{}",
        listed[1].reason
    );
}

#[test]
fn the_page_names_each_file_and_reads_each_answer() {
    for (file, name) in [
        (SettingsFile::Preferences, "preferences"),
        (SettingsFile::Network, "network"),
        (SettingsFile::Automation, "automation"),
        (SettingsFile::SubscriptionUpdates, "subscription_updates"),
    ] {
        assert_eq!(serde_json::to_value(file).unwrap(), name);
        assert_eq!(
            serde_json::from_value::<SettingsFile>(name.into()).unwrap(),
            file
        );
    }
    assert!(serde_json::from_value::<SettingsFile>("window_state".into()).is_err());
    assert_eq!(
        serde_json::to_value(UiUnreadableSettings {
            file: SettingsFile::Network,
            reason: "why".into(),
            replaceable: true,
        })
        .unwrap(),
        serde_json::json!({"file": "network", "reason": "why", "replaceable": true})
    );
    assert_eq!(
        serde_json::to_value(UiReplacedSettings {
            file: SettingsFile::Automation,
            kept_as: "kept".into(),
        })
        .unwrap(),
        serde_json::json!({"file": "automation", "kept_as": "kept"})
    );
}

/// A replacement keeps the registration that the system reports, and is
/// refused while it is not known.
#[test]
fn a_replacement_of_the_preferences_keeps_the_registration_at_login() {
    #[cfg(target_os = "macos")]
    let cases = [
        (UiLoginItemLiveStatus::Enabled, Some(true)),
        (UiLoginItemLiveStatus::RequiresApproval, Some(true)),
        (UiLoginItemLiveStatus::NotRegistered, Some(false)),
        (UiLoginItemLiveStatus::NotFound, Some(false)),
        (UiLoginItemLiveStatus::Unknown, None),
        (UiLoginItemLiveStatus::Checking, None),
    ];
    #[cfg(windows)]
    let cases = [
        (UiLoginItemLiveStatus::Registered, Some(true)),
        (UiLoginItemLiveStatus::NotRegistered, Some(false)),
        (UiLoginItemLiveStatus::Checking, None),
    ];
    for (status, registered) in cases {
        assert_eq!(registered_at_login(status).ok(), registered, "{status:?}");
    }
}

#[cfg(windows)]
#[test]
fn a_blocked_preferences_repair_keeps_the_original_and_retries_in_place() {
    use std::os::windows::fs::OpenOptionsExt;

    let (_root, store) = store();
    let files = saved_files(&store);
    let preferences = &files[0];
    let saved = files.each_ref().map(|path| fs::read(path).unwrap());
    let corrupt = b"{corrupt";
    fs::write(preferences, corrupt).unwrap();
    let instant = SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000);
    let replacement = UiPreferences::default();
    let repair = || store.replace_unreadable_preferences(&replacement, instant);
    // Reads must still reach the actual decoder. Only the rename is denied.
    let guard = fs::File::options()
        .read(true)
        .share_mode(3) // FILE_SHARE_READ | FILE_SHARE_WRITE
        .open(preferences)
        .unwrap();
    assert!(store.read_or_default().unwrap_err().is_unreadable());
    assert!(matches!(
        repair(),
        Err(SettingsStoreError::Io(error)) if error.raw_os_error() == Some(32)
    ));
    assert_eq!(fs::read(preferences).unwrap(), corrupt);
    assert!(store.read_or_default().unwrap_err().is_unreadable());
    drop(guard);

    let backup = repair().unwrap();
    let kept = store.paths().app_home.join(backup);
    assert_eq!(fs::read(&kept).unwrap(), corrupt);
    assert_eq!(store.read_or_default().unwrap(), replacement);
    assert!(matches!(
        repair(),
        Err(SettingsStoreError::NothingToReplace)
    ));
    assert_eq!(fs::read(&kept).unwrap(), corrupt);
    for (path, original) in files.iter().zip(saved).skip(1) {
        assert_eq!(fs::read(path).unwrap(), original);
    }
}
