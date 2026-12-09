use super::*;

/// The startup applies the language of the preferences, or the system's
/// while they cannot be read, and tells why.
#[test]
fn preferences_that_cannot_be_read_start_in_the_system_language() {
    use cfw_core::{AppPaths, SettingsStore, UiLanguage, UiPreferences};
    let root = tempfile::tempdir().unwrap();
    let store = SettingsStore::new(AppPaths::from_app_home(root.path().join("app")));
    let untold = |reason: &str| panic!("told {reason}");
    assert_eq!(startup_language(&store, untold), UiLanguage::System);
    store
        .write(&UiPreferences {
            language: UiLanguage::Japanese,
            ..UiPreferences::default()
        })
        .unwrap();
    assert_eq!(startup_language(&store, untold), UiLanguage::Japanese);
    std::fs::write(&store.paths().preferences_file, b"{broken}").unwrap();
    let mut told = None;
    let language = startup_language(&store, |reason| told = Some(reason.to_owned()));
    assert_eq!(language, UiLanguage::System);
    assert!(told.unwrap().starts_with("settings JSON is invalid"));
}

#[tokio::test]
async fn cancelled_preparation_can_never_install_or_become_ready() {
    let startup = NativeStartup::default();
    assert!(startup.cancel_uninstalled().unwrap());
    assert!(startup.install(|| panic!("late installation")).is_err());
    assert!(startup.finish(Ok(())).is_err());
    assert_eq!(
        startup.wait().await,
        Err("native startup was cancelled".into())
    );
}

#[tokio::test]
async fn installed_engine_requires_normal_shutdown_even_if_startup_fails() {
    let startup = NativeStartup::default();
    startup.install(|| Ok(())).unwrap();
    assert!(!startup.cancel_uninstalled().unwrap());
    startup.finish(Err("preflight failed".into())).unwrap();
    assert!(!startup.cancel_uninstalled().unwrap());
    assert_eq!(startup.wait().await, Err("preflight failed".into()));
    assert!(startup.require_ready().is_err());
}

#[tokio::test]
async fn readiness_is_published_only_after_installation_and_initialization() {
    let startup = NativeStartup::default();
    assert!(startup.finish(Ok(())).is_err());
    assert!(startup.require_ready().is_err());
    startup.install(|| Ok(())).unwrap();
    assert!(startup.require_ready().is_err());
    assert!(startup.install(|| panic!("second installation")).is_err());
    startup.finish(Ok(())).unwrap();
    startup.wait().await.unwrap();
    startup.require_ready().unwrap();
}

#[tokio::test]
async fn preparation_preserves_failures_and_supervises_worker_panics() {
    assert_eq!(
        prepare_off_main(|| Err::<(), _>("access denied".into())).await,
        Err("access denied".into())
    );
    assert!(
        prepare_off_main(|| -> Result<(), String> { panic!("injected preparation panic") })
            .await
            .unwrap_err()
            .contains("preparation task failed")
    );
}
