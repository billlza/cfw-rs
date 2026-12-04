//! The saved automation settings as each read of them takes them: settings
//! that the controls refuse cannot be read, and are replaced on request; a
//! file that can be read is not.
use std::time::{Duration, UNIX_EPOCH};

use cfw_core::{AppPaths, SettingsStore, SettingsStoreError};

use super::policy::{ShortcutAction, ShortcutBinding};
use super::*;

const FILE_NAME: &str = "cfw-automation-settings.json";

fn store() -> (tempfile::TempDir, SettingsStore) {
    let root = tempfile::tempdir().expect("temporary directory");
    let store = SettingsStore::new(AppPaths::from_app_home(root.path().join("app")));
    store.ensure_layout().expect("layout");
    (root, store)
}

/// Settings that decode but that the controls could not start with, each
/// with why.
fn refused_settings() -> [(AutomationPreferences, &'static str); 2] {
    let shortcut = |action| ShortcutBinding {
        action,
        shortcut: "Control+Alt+K".into(),
    };
    [
        (
            AutomationPreferences {
                network_enabled: true,
                ..AutomationPreferences::default()
            },
            "add a network rule before enabling automation",
        ),
        (
            AutomationPreferences {
                shortcuts: vec![
                    shortcut(ShortcutAction::ToggleCore),
                    shortcut(ShortcutAction::ShowDashboard),
                ],
                ..AutomationPreferences::default()
            },
            "shortcut keys and actions must be unique",
        ),
    ]
}

#[test]
fn settings_the_controls_refuse_cannot_be_read_and_are_replaced() {
    let at = UNIX_EPOCH + Duration::from_secs(1_796_000_000);
    for (refused, why) in refused_settings() {
        let (_root, store) = store();
        store
            .compare_and_swap_automation_settings(None, &refused)
            .expect("settings the controls refuse");
        let file = store.paths().app_home.join(FILE_NAME);
        let saved = std::fs::read(&file).expect("the saved file");

        let refusal = read_saved_settings(&store).expect_err("a read of refused settings");
        assert!(refusal.is_unreadable(), "{refusal}");
        assert!(refusal.to_string().contains(why), "{refusal}");

        let kept_as = replace_unreadable_file(&store, at).expect("the replacement");
        assert_eq!(kept_as, format!("{FILE_NAME}.unreadable-20261130T005320Z"));
        let kept = store.paths().app_home.join(kept_as);
        assert_eq!(std::fs::read(kept).expect("the kept file"), saved);
        assert_eq!(
            read_saved_settings(&store).expect("the defaults").settings,
            AutomationPreferences::default()
        );

        assert!(matches!(
            replace_unreadable_file(&store, at),
            Err(SettingsStoreError::NothingToReplace)
        ));
    }
}

/// Saved settings that cannot be read at startup still install the
/// controls, held, so that a change or a replacement of the settings, which
/// runs on the installed controls, brings them into force without a
/// restart. Only settings that can be read are run, and a failed install
/// runs nothing.
#[test]
fn the_controls_are_installed_whether_or_not_the_saved_settings_can_be_read() {
    let steps = std::cell::RefCell::new(Vec::new());
    let start = |saved: Result<&'static str, String>, install: Result<(), String>| {
        steps.borrow_mut().clear();
        let result = start_controls(
            || {
                steps.borrow_mut().push("install".to_owned());
                install
            },
            saved,
            |saved| {
                steps.borrow_mut().push(format!("run {saved}"));
                Ok(())
            },
        );
        (result, steps.borrow().clone())
    };
    assert_eq!(
        start(Err("cannot be read".into()), Ok(())),
        (Err("cannot be read".into()), vec!["install".to_owned()])
    );
    assert_eq!(
        start(Ok("saved"), Ok(())),
        (Ok(()), vec!["install".to_owned(), "run saved".to_owned()])
    );
    assert_eq!(
        start(Ok("saved"), Err("no plugin".into())),
        (Err("no plugin".into()), vec!["install".to_owned()])
    );
}
