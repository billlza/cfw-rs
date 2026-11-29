//! Saved settings that this build cannot read: which files they are and why,
//! and the replacement of one with its defaults, which the user asks for on
//! the page. A file that cannot be read is never taken for its defaults. A
//! replacement keeps it renamed beside, saves the defaults in its place and
//! brings them into force as a change of that file would.
use std::time::SystemTime;

use cfw_core::{SettingsStore, SettingsStoreError, UiPreferences};
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, State};

use super::UiSettingsMutations;
use super::settings::{UiLoginItemLiveStatus, live_login_item_status};
use super::subscriptions::{
    SubscriptionUpdates, UpdateInterval, replace_unreadable_update_settings,
};
use crate::automation::AutomationPreferences;
use crate::engine::ManagedEngine;
use crate::settings_store;
use crate::window_state::WindowBoundsManager;

/// A settings file of the app's own, as the page names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum SettingsFile {
    Preferences,
    Network,
    Automation,
    SubscriptionUpdates,
}

impl SettingsFile {
    const ALL: [Self; 4] = [
        Self::Preferences,
        Self::Network,
        Self::Automation,
        Self::SubscriptionUpdates,
    ];

    /// The read of the file, as where it is used.
    fn read(self, store: &SettingsStore) -> Result<(), SettingsStoreError> {
        match self {
            Self::Preferences => store.snapshot().map(drop),
            Self::Network => store
                .runtime_settings::<cfw_singbox_config::RuntimePreferences>()
                .map(drop),
            Self::Automation => store
                .automation_settings::<AutomationPreferences>()
                .map(drop),
            Self::SubscriptionUpdates => UpdateInterval::stored(store).map(drop),
        }
    }
}

/// A settings file that cannot be read, and why.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct UiUnreadableSettings {
    file: SettingsFile,
    reason: String,
    /// Whether the file can be replaced: what it holds cannot be read. One
    /// refused for itself, its folder, its lock or the I/O is left as it is
    /// for the user to look at.
    replaceable: bool,
}

/// A file that was replaced, and the name it is kept under in its folder.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct UiReplacedSettings {
    file: SettingsFile,
    kept_as: String,
}

/// Each settings file that cannot be read, in the order of the page.
fn unreadable_settings(store: &SettingsStore) -> Vec<UiUnreadableSettings> {
    SettingsFile::ALL
        .into_iter()
        .filter_map(|file| {
            file.read(store).err().map(|error| UiUnreadableSettings {
                file,
                replaceable: error.is_unreadable(),
                reason: error.to_string(),
            })
        })
        .collect()
}

#[tauri::command]
pub(crate) async fn read_unreadable_settings() -> Result<Vec<UiUnreadableSettings>, String> {
    crate::startup_state::prepare_off_main(|| Ok(unreadable_settings(&settings_store()?))).await
}

/// Replaces `file`, while what it holds still cannot be read, with its
/// defaults.
#[tauri::command]
pub(crate) async fn replace_unreadable_settings(
    app: AppHandle,
    window_bounds: State<'_, WindowBoundsManager>,
    mutations: State<'_, UiSettingsMutations>,
    engine: State<'_, ManagedEngine>,
    updates: State<'_, SubscriptionUpdates>,
    file: SettingsFile,
) -> Result<UiReplacedSettings, String> {
    let kept_as = match file {
        SettingsFile::Preferences => replace_preferences(&app, &window_bounds, &mutations).await?,
        SettingsFile::Network => {
            let reader = engine.saved_runtime_preferences();
            crate::startup_state::prepare_off_main(move || {
                reader.replace_unreadable(&settings_store()?, SystemTime::now())
            })
            .await?
        }
        SettingsFile::Automation => {
            crate::automation::replace_unreadable_settings(app.clone()).await?
        }
        SettingsFile::SubscriptionUpdates => replace_unreadable_update_settings(&updates).await?,
    };
    Ok(UiReplacedSettings { file, kept_as })
}

/// Replaces preferences that cannot be read with their defaults, which keep
/// the registration to start at login that the system reports: only the
/// transactional command of that registration changes it.
async fn replace_preferences(
    app: &AppHandle,
    window_bounds: &WindowBoundsManager,
    mutations: &UiSettingsMutations,
) -> Result<String, String> {
    let _mutation = mutations.reserve()?;
    let registered =
        crate::startup_state::prepare_off_main(|| registered_at_login(live_login_item_status()?))
            .await?;
    let replacement = UiPreferences {
        launch_at_login: registered,
        ..UiPreferences::default()
    };
    let language = replacement.language;
    let kept_as = window_bounds
        .commit_retention(app, replacement.retain_window_bounds, move || {
            settings_store()?
                .replace_unreadable_preferences(&replacement, SystemTime::now())
                .map_err(|error| error.to_string())
        })
        .await?;
    crate::i18n::apply(app, language).await.map_err(|error| {
        format!(
            "the preferences were replaced, and the unreadable file is kept as {kept_as}, but language application failed: {error}"
        )
    })?;
    Ok(kept_as)
}

/// Whether the app is registered to start at login, as the system reports.
fn registered_at_login(status: UiLoginItemLiveStatus) -> Result<bool, String> {
    match status {
        #[cfg(target_os = "macos")]
        UiLoginItemLiveStatus::Enabled | UiLoginItemLiveStatus::RequiresApproval => Ok(true),
        #[cfg(windows)]
        UiLoginItemLiveStatus::Registered => Ok(true),
        #[cfg(target_os = "macos")]
        UiLoginItemLiveStatus::NotFound => Ok(false),
        UiLoginItemLiveStatus::NotRegistered => Ok(false),
        #[cfg(target_os = "macos")]
        UiLoginItemLiveStatus::Unknown => Err(
            "macOS returned an unknown Login Item state; the preferences were not replaced".into(),
        ),
        UiLoginItemLiveStatus::Checking => {
            Err("the Login Item state was not read; the preferences were not replaced".into())
        }
    }
}

#[cfg(test)]
mod tests;
