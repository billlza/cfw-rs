//! Saved runtime preferences that cannot be read: the startup goes on with
//! their defaults, on which no mode but Off starts, until the file is
//! replaced, which is counted as a write of it, or until a change of the
//! preferences replaces those settings.
use std::time::{Duration, UNIX_EPOCH};

use super::restoration::{RestorationRightsBridge, engine_with_rights_bridge};
use super::saved_preferences::{MAC_TUNNEL_MTU, lan, temporary_store};
use super::*;
use crate::engine::ManagedEngine;
use crate::engine::preparation::configured_engine_settings;
use crate::engine::runtime_access::stage_endpoint_rebind;
use crate::engine::runtime_settings::{
    PreferencesBasis, RequestedChange, admit_requested_change, commit_runtime_settings,
    prepare_runtime_settings,
};
use crate::platform_maintenance::PlatformMaintenanceGate;
use cfw_core::SettingsStore;
use cfw_singbox_config::{EngineLogLevel, RuntimePreferences};

const FILE_NAME: &str = "cfw-runtime-settings.json";

/// A store whose runtime settings are a document of a later schema.
fn unreadable_store() -> (tempfile::TempDir, SettingsStore) {
    let (root, store) = temporary_store();
    store
        .compare_and_swap_runtime_settings(None, &RuntimePreferences::default())
        .expect("saved preferences");
    let later = serde_json::json!({
        "schema_version": 2,
        "settings": RuntimePreferences::default(),
    });
    fs::write(
        store.paths().app_home.join(FILE_NAME),
        serde_json::to_vec(&later).expect("a document of a later build"),
    )
    .expect("a document of a later build");
    (root, store)
}

fn blocked_engine() -> ManagedEngine {
    let engine = engine_with_rights_bridge(Arc::new(RestorationRightsBridge::default()));
    engine
        .endpoints
        .write()
        .expect("endpoints")
        .saved_preferences_unreadable = Some("unreadable".into());
    engine
}

#[test]
fn a_start_is_configured_with_the_defaults_of_preferences_that_cannot_be_read() {
    let (_root, store) = unreadable_store();
    let (_empty_root, empty) = temporary_store();
    let none_taken = || Ok(Default::default());
    let (settings, _, unreadable) =
        configured_engine_settings(&store, none_taken).expect("a start");
    let (defaults, _, none) = configured_engine_settings(&empty, none_taken).expect("defaults");
    assert_eq!(settings, defaults);
    assert_eq!(none, None);
    let reason = unreadable.expect("why the defaults are used");
    assert!(
        reason.contains("settings schema version is unsupported: 2"),
        "{reason}"
    );
}

#[test]
fn preferences_refused_for_the_file_itself_still_fail_the_start() {
    let (root, store) = temporary_store();
    store
        .compare_and_swap_runtime_settings(None, &RuntimePreferences::default())
        .expect("saved preferences");
    fs::hard_link(
        store.paths().app_home.join(FILE_NAME),
        root.path().join("second-link"),
    )
    .expect("a second link");
    assert_eq!(
        configured_engine_settings(&store, || Ok(Default::default()))
            .err()
            .as_deref(),
        Some("settings file is not a private, user-owned regular single-link file")
    );
}

/// Preferences that decode but that the startup could not apply to the
/// default engine settings, as an edit by hand may leave them, each with
/// why: a TUN MTU out of range, and a proxy port that the LAN listener takes
/// too.
fn refused_preferences() -> [(RuntimePreferences, &'static str); 2] {
    [
        (
            RuntimePreferences {
                tunnel_mtu: 0,
                ..RuntimePreferences::default()
            },
            "TUN MTU must be 1280..=9000",
        ),
        (
            RuntimePreferences {
                preferred_mixed_port: Some(7890),
                allow_lan: true,
                lan_proxy: Some(lan(7890)),
                ..RuntimePreferences::default()
            },
            "LAN, local proxy and controller ports must be distinct",
        ),
    ]
}

/// A store whose runtime settings are `refused`, in a document as the app
/// writes one.
fn refusing_store(refused: &RuntimePreferences) -> (tempfile::TempDir, SettingsStore) {
    let (root, store) = temporary_store();
    store
        .compare_and_swap_runtime_settings(None, refused)
        .expect("preferences the startup refuses");
    (root, store)
}

#[test]
fn a_start_is_configured_with_the_defaults_of_preferences_it_refuses() {
    let none_taken = || Ok(Default::default());
    let (_empty_root, empty) = temporary_store();
    let (defaults, _, _) = configured_engine_settings(&empty, none_taken).expect("defaults");
    for (refused, why) in refused_preferences() {
        let (_root, store) = refusing_store(&refused);
        let (settings, _, unreadable) =
            configured_engine_settings(&store, none_taken).expect("a start");
        assert_eq!(settings, defaults, "{why}");
        let reason = unreadable.expect("why the defaults are used");
        assert!(reason.contains(why), "{reason}");
    }
}

/// What the startup refuses, a read of the saved preferences refuses too,
/// and a replacement replaces it.
#[tokio::test]
async fn preferences_the_startup_refuses_cannot_be_read_and_are_replaced() {
    let at = UNIX_EPOCH + Duration::from_secs(1_796_000_000);
    for (refused, why) in refused_preferences() {
        let (_root, store) = refusing_store(&refused);
        let file = store.paths().app_home.join(FILE_NAME);
        let saved = fs::read(&file).expect("the saved file");
        let engine = blocked_engine();
        let reader = engine.saved_runtime_preferences();
        let refusal = reader
            .read(&store)
            .err()
            .expect("the read of preferences the startup refuses");
        assert!(refusal.contains(why), "{refusal}");

        let kept_as = reader
            .replace_unreadable(&store, at)
            .expect("the replacement");

        let kept = store.paths().app_home.join(kept_as);
        assert_eq!(fs::read(kept).expect("the kept file"), saved);
        assert_eq!(
            reader.read(&store).expect("the defaults").saved.settings,
            RuntimePreferences::default()
        );
    }
}

/// No change is admitted on preferences that the startup refuses, nor
/// prepared where it has its turn, though it names their revision: they are
/// replaced first. Nothing is written or counted.
#[test]
fn no_change_is_made_on_preferences_the_startup_refuses() {
    let profiles = tempfile::tempdir().expect("temporary repository");
    let repository = ProfileRepository::new(profiles.path().join("profiles"));
    for (refused, why) in refused_preferences() {
        let (_root, store) = refusing_store(&refused);
        let on_disk = || {
            store
                .runtime_settings::<RuntimePreferences>()
                .expect("the document as it is")
        };
        let revision = on_disk().revision;
        let endpoints = std::sync::RwLock::new(endpoint_binding(EngineSettings::default()));
        let change = || RequestedChange {
            preferences: RuntimePreferences::default(),
            expected_revision: revision.clone(),
            basis: PreferencesBasis::Saved {
                ipv6_dns_enabled: true,
            },
        };

        let admitted = admit_requested_change(
            &endpoints,
            &store,
            MAC_TUNNEL_MTU,
            || Ok(None),
            |_| Ok(change()),
        );
        let refusal = admitted.expect_err("no change is admitted");
        assert!(refusal.contains(why), "{refusal}");
        let prepared = prepare_runtime_settings(
            store.clone(),
            &endpoints,
            &repository,
            MAC_TUNNEL_MTU,
            EngineMode::Off,
            change(),
        );
        let refusal = prepared.err().expect("no change is prepared");
        assert!(refusal.contains(why), "{refusal}");

        assert_eq!(endpoints.read().expect("endpoints").preference_writes, 0);
        assert_eq!(on_disk().settings, refused);
        assert_eq!(on_disk().revision, revision);
    }
}

#[tokio::test]
async fn no_mode_but_off_starts_on_the_defaults_of_unreadable_preferences() {
    let engine = blocked_engine();
    for mode in [
        EngineMode::LocalProxy,
        EngineMode::SystemProxy,
        EngineMode::Tunnel,
        EngineMode::TunnelSystemProxy,
    ] {
        assert_eq!(engine.require_capability(mode), Err("unreadable".into()));
    }
    let status = engine
        .status_payload(&PlatformMaintenanceGate::default())
        .expect("status");
    let capabilities = status.capabilities;
    assert!(
        !capabilities.local_proxy
            && !capabilities.system_proxy
            && !capabilities.tunnel
            && !capabilities.tunnel_system_proxy
    );
    assert_eq!(status.unavailable_reason.as_deref(), Some("unreadable"));
    assert!(!status.startup_recovery_available);
}

#[tokio::test]
async fn a_replacement_counts_as_a_write_and_lets_a_start_through() {
    let (_root, store) = unreadable_store();
    let engine = blocked_engine();
    let reader = engine.saved_runtime_preferences();
    let at = UNIX_EPOCH + Duration::from_secs(1_796_000_000);

    let kept_as = reader
        .replace_unreadable(&store, at)
        .expect("the replacement");

    assert_eq!(kept_as, format!("{FILE_NAME}.unreadable-20261130T005320Z"));
    {
        let binding = engine.endpoints.read().expect("endpoints");
        assert_eq!(binding.preference_writes, 1);
        assert_eq!(binding.saved_preferences_unreadable, None);
    }
    assert_eq!(engine.require_capability(EngineMode::SystemProxy), Ok(()));
    assert_eq!(
        store
            .runtime_settings::<RuntimePreferences>()
            .expect("the defaults")
            .settings,
        RuntimePreferences::default()
    );

    // A file that can be read is not replaced; the write is counted all the
    // same, and what holds the starts stays.
    engine
        .endpoints
        .write()
        .expect("endpoints")
        .saved_preferences_unreadable = Some("held".into());
    assert_eq!(
        reader.replace_unreadable(&store, at),
        Err("the settings file can be read, or there is none, so nothing was replaced".into())
    );
    let binding = engine.endpoints.read().expect("endpoints");
    assert_eq!(binding.preference_writes, 2);
    assert_eq!(
        binding.saved_preferences_unreadable.as_deref(),
        Some("held")
    );
}

/// A rebind of the endpoints replaces them, not the settings they were made
/// of, so what holds the starts stays.
#[tokio::test]
async fn a_rebind_of_the_endpoints_keeps_what_holds_the_starts() {
    let coordinator = endpoint_retry_coordinator(Arc::new(EndpointRetryBackend::new(0)));
    let reconciled = tokio::time::timeout(
        Duration::from_secs(5),
        coordinator.wait_for_reconciliation(),
    )
    .await
    .expect("the startup reconciliation ends")
    .expect("the reconciliation of an engine that is off");
    assert_eq!(reconciled.state, EngineState::Off);
    let mut binding = endpoint_binding(EngineSettings::default());
    binding.saved_preferences_unreadable = Some("unreadable".into());
    let endpoints = std::sync::RwLock::new(binding);
    let staged = stage_endpoint_rebind(
        &endpoints,
        &coordinator,
        BackendErrorKind::MixedEndpointInUse,
    )
    .expect("a rebind of a proven Off coordinator");
    assert_eq!(
        staged.replacement.saved_preferences_unreadable.as_deref(),
        Some("unreadable")
    );
}

/// The Apply of the form that shows the saved preferences `found`, with
/// `preferences` in it, where no profile is selected.
fn applied(
    found: &crate::engine::runtime_settings::SavedRuntimePreferences,
    preferences: RuntimePreferences,
) -> RequestedChange {
    let ipv6_dns_enabled = crate::engine::runtime_settings::ipv6_dns_enabled_of(
        &found.saved.settings,
        &found.engine,
        &cfw_singbox_config::ValidatedSingBoxProfile::direct(),
    );
    RequestedChange {
        preferences,
        expected_revision: found.saved.revision.clone(),
        basis: PreferencesBasis::Saved { ipv6_dns_enabled },
    }
}

/// Makes `change` as its transaction does while the engine is off, and
/// checks that the binding it commits no longer holds the starts.
fn commit_change(
    engine: &ManagedEngine,
    store: &SettingsStore,
    repository: &ProfileRepository,
    change: RequestedChange,
) {
    let prepared = prepare_runtime_settings(
        store.clone(),
        &engine.endpoints,
        repository,
        MAC_TUNNEL_MTU,
        EngineMode::Off,
        change,
    )
    .expect("the change");
    commit_runtime_settings(
        &engine.endpoints,
        &prepared.expected,
        prepared.replacement,
        store,
        &prepared.previous,
        &prepared.preferences,
    )
    .expect("the commit");
    drop(prepared.guard);
    let binding = engine.endpoints.read().expect("endpoints");
    assert_eq!(binding.saved_preferences_unreadable, None);
}

/// The file became readable again, here by its removal, and the Apply of the
/// form that shows the saved preferences replaces the settings made of the
/// defaults.
#[tokio::test]
async fn a_committed_change_replaces_the_settings_made_of_the_defaults() {
    let (_root, store) = temporary_store();
    let profiles = tempfile::tempdir().expect("temporary repository");
    let repository = ProfileRepository::new(profiles.path().join("profiles"));
    let engine = blocked_engine();
    let found = engine
        .saved_runtime_preferences()
        .read(&store)
        .expect("no file");
    let louder = RuntimePreferences {
        log_level: EngineLogLevel::Debug,
        ..RuntimePreferences::default()
    };
    commit_change(&engine, &store, &repository, applied(&found, louder));
    assert_eq!(engine.require_capability(EngineMode::SystemProxy), Ok(()));
}

/// Saved preferences that can be read again while the startup holds the
/// starts, as once they are repaired by hand, are not in force, not even
/// where they are the defaults it took in their place: it made no start on
/// them. A change of one setting, which is made of the preferences in
/// force, is refused for that, and the Apply of the form that shows them
/// puts them in force and lets a start through.
#[tokio::test]
async fn preferences_read_again_while_the_starts_are_held_are_not_in_force() {
    let (_root, store) = temporary_store();
    store
        .compare_and_swap_runtime_settings(None, &RuntimePreferences::default())
        .expect("preferences repaired by hand");
    let profiles = tempfile::tempdir().expect("temporary repository");
    let repository = ProfileRepository::new(profiles.path().join("profiles"));
    let engine = blocked_engine();
    let reader = engine.saved_runtime_preferences();

    let found = reader.read(&store).expect("preferences that can be read");
    assert!(!found.in_force);
    let one_setting = RequestedChange {
        preferences: found.saved.settings.clone(),
        expected_revision: found.saved.revision.clone(),
        basis: PreferencesBasis::InForce,
    };
    assert_eq!(
        reader
            .admit(&store, &repository, |_| Ok(one_setting))
            .err()
            .as_deref(),
        Some(crate::engine::runtime_settings::SAVED_PREFERENCES_NOT_IN_FORCE)
    );
    let apply = applied(&found, found.saved.settings.clone());
    reader
        .admit(&store, &repository, |_| Ok(apply.clone()))
        .expect("the Apply of the form");
    commit_change(&engine, &store, &repository, apply);
    assert_eq!(engine.require_capability(EngineMode::SystemProxy), Ok(()));
    assert!(reader.read(&store).expect("the settings applied").in_force);
}

/// A file that the startup read and that can no longer be read is replaced
/// with the defaults beside the settings made of it, which stay in use, run
/// or to be started with, until a change puts the defaults in force: the
/// saved preferences are not in force meanwhile.
#[tokio::test]
async fn a_replacement_keeps_the_settings_made_of_the_file_before_it() {
    let (_root, store) = unreadable_store();
    let engine = engine_with_rights_bridge(Arc::new(RestorationRightsBridge::default()));
    let earlier = EngineSettings {
        log_level: EngineLogLevel::Debug,
        ..EngineSettings::default()
    };
    *engine.endpoints.write().expect("endpoints") = endpoint_binding(earlier);
    let reader = engine.saved_runtime_preferences();

    reader
        .replace_unreadable(&store, UNIX_EPOCH + Duration::from_secs(1_796_000_000))
        .expect("the replacement");

    let found = reader.read(&store).expect("the defaults");
    assert_eq!(found.saved.settings, RuntimePreferences::default());
    assert_eq!(found.engine.log_level, EngineLogLevel::Debug);
    assert!(!found.in_force);
    assert_eq!(engine.require_capability(EngineMode::SystemProxy), Ok(()));
}
