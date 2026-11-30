//! Saved runtime preferences that cannot be read: the startup goes on with
//! their defaults, on which no mode but Off starts, until the file is
//! replaced, which is counted as a write of it, or until a change of the
//! preferences replaces those settings.
use std::time::{Duration, UNIX_EPOCH};

use super::restoration::{RestorationRightsBridge, engine_with_rights_bridge};
use super::saved_preferences::{MAC_TUNNEL_MTU, temporary_store};
use super::*;
use crate::engine::ManagedEngine;
use crate::engine::preparation::configured_engine_settings;
use crate::engine::runtime_access::stage_endpoint_rebind;
use crate::engine::runtime_settings::{
    PreferencesBasis, RequestedChange, commit_runtime_settings, prepare_runtime_settings,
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

/// The file became readable again, here by its removal, and a change of the
/// preferences replaces the settings made of the defaults.
#[tokio::test]
async fn a_committed_change_replaces_the_settings_made_of_the_defaults() {
    let (_root, store) = temporary_store();
    let profiles = tempfile::tempdir().expect("temporary repository");
    let repository = ProfileRepository::new(profiles.path().join("profiles"));
    let engine = blocked_engine();
    let change = RequestedChange {
        preferences: RuntimePreferences {
            log_level: EngineLogLevel::Debug,
            ..RuntimePreferences::default()
        },
        expected_revision: None,
        basis: PreferencesBasis::InForce,
    };
    let prepared = prepare_runtime_settings(
        store.clone(),
        &engine.endpoints,
        &repository,
        MAC_TUNNEL_MTU,
        EngineMode::Off,
        change,
    )
    .expect("the change");
    assert_eq!(
        prepared.expected.saved_preferences_unreadable.as_deref(),
        Some("unreadable")
    );
    assert_eq!(prepared.replacement.saved_preferences_unreadable, None);
    commit_runtime_settings(
        &engine.endpoints,
        &prepared.expected,
        prepared.replacement,
        &store,
        &prepared.previous,
        &prepared.preferences,
    )
    .expect("the commit");
    drop(prepared.guard);
    assert_eq!(engine.require_capability(EngineMode::SystemProxy), Ok(()));
}
