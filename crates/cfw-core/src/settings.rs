#[cfg(any(target_os = "macos", test))]
use std::env;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::PRODUCT_NAME;
use crate::settings_storage::{FilePolicy, SecureDirectory};

pub const APP_HOME_DIR_NAME: &str = PRODUCT_NAME;
pub const PREFERENCES_FILE_NAME: &str = "cfw-preferences.json";
pub const WINDOW_STATE_FILE_NAME: &str = "cfw-window-state.json";
pub const LEGACY_SETTINGS_FILE_NAME: &str = "cfw-settings.yaml";
pub const LEGACY_CONFIG_FILE_NAME: &str = "config.yaml";
/// 0.4 native profiles live outside the historical Clash-managed directory so
/// they can be staged and validated before the one-way network cutover.
pub const PROFILES_DIR_NAME: &str = "sing-box-profiles-v1";
pub const LEGACY_PROFILES_DIR_NAME: &str = "profiles";
pub const LOGS_DIR_NAME: &str = "logs";
pub const LEGACY_CORES_DIR_NAME: &str = "cores";
pub const LEGACY_HELPERS_DIR_NAME: &str = "helpers";

const PREFERENCES_SCHEMA_VERSION: u16 = 2;
const MAX_PREFERENCES_BYTES: usize = 16 * 1024;
const WINDOW_STATE_SCHEMA_VERSION: u16 = 1;
const MAX_WINDOW_STATE_BYTES: usize = 1024;
const MAX_WINDOW_DIMENSION: u32 = 65_535;
const MAX_WINDOW_COORDINATE_MAGNITUDE: i32 = 1_000_000;
const RETIREMENT_MARKER_FILE_NAME: &str = ".legacy-network-retired-v1.json";
const RETIREMENT_MARKER_BYTES: &[u8] = b"{\"schema_version\":1,\"completed\":true}";

#[derive(Debug, Error)]
pub enum SettingsStoreError {
    #[error("Windows could not resolve the current user's data directory (HRESULT {0:#x})")]
    UserDataDirectoryUnavailable(i32),
    #[error("settings directory entry changed but its durability could not be confirmed: {0}")]
    CommitUncertain(std::io::Error),
    #[error("runtime settings changed while the update was prepared")]
    RuntimeSettingsChanged,
    #[error("HOME is not available; cannot resolve Clash for Mac data directory")]
    MissingHome,
    #[error(
        "settings store remained busy for 3 seconds; another process still owns its transaction lock"
    )]
    StoreBusy,
    #[error("settings I/O failed: {0}")]
    Io(#[from] std::io::Error),
    #[error("settings JSON is invalid: {0}")]
    InvalidJson(#[from] serde_json::Error),
    #[error("settings schema version is unsupported: {0}")]
    UnsupportedSchema(u16),
    #[error("settings file is not canonical JSON")]
    NonCanonicalJson,
    #[error("settings path contains an invalid component")]
    InvalidPath,
    #[error("settings directory is not a private, user-owned real directory")]
    UnsafeDirectory,
    #[error("settings file is not a private, user-owned regular single-link file")]
    UnsafeFile,
    #[error("settings file is too large: {actual} bytes exceeds {maximum}")]
    TooLarge { actual: u64, maximum: usize },
    #[error(
        "settings transaction failed ({operation}); temporary-file cleanup also failed ({cleanup})"
    )]
    CleanupFailed { operation: String, cleanup: String },
    #[error("legacy settings source changed after it was parsed")]
    LegacySourceChanged,
    #[error("the settings file can be read, or there is none, so nothing was replaced")]
    NothingToReplace,
    #[error(
        "a settings file took its name while it was being replaced; that file was kept, and nothing was replaced"
    )]
    NameTakenMeanwhile,
    #[error("legacy settings are invalid at line {line}: {message}")]
    InvalidLegacySettings { line: usize, message: String },
    #[error("legacy settings contain duplicate or aliased values for {key}")]
    AmbiguousLegacySetting { key: String },
    #[error("window bounds are invalid: {0}")]
    InvalidWindowBounds(&'static str),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum AppearanceTheme {
    #[default]
    System,
    Light,
    Dark,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum FontFamily {
    #[default]
    #[serde(rename = "")]
    System,
    #[serde(rename = "Avenir Next")]
    AvenirNext,
    #[serde(rename = "SF Mono")]
    SfMono,
    #[serde(rename = "Segoe UI")]
    SegoeUi,
    #[serde(rename = "Consolas")]
    Consolas,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UiPreferences {
    pub theme: AppearanceTheme,
    pub font_family: FontFamily,
    pub language: UiLanguage,
    pub retain_window_bounds: bool,
    pub launch_at_login: bool,
    pub silent_start: bool,
    pub check_for_updates: bool,
}

impl Default for UiPreferences {
    fn default() -> Self {
        Self {
            theme: AppearanceTheme::System,
            font_family: FontFamily::System,
            language: UiLanguage::System,
            retain_window_bounds: true,
            launch_at_login: false,
            silent_start: false,
            check_for_updates: false,
        }
    }
}

/// Closed language preferences. System selection is resolved at presentation
/// time, so changing the macOS preferred languages does not rewrite settings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum UiLanguage {
    #[default]
    #[serde(rename = "system")]
    System,
    #[serde(rename = "en")]
    English,
    #[serde(rename = "zh-Hans")]
    SimplifiedChinese,
    #[serde(rename = "zh-Hant")]
    TraditionalChinese,
    #[serde(rename = "ja")]
    Japanese,
}

impl UiLanguage {
    pub fn code(self) -> &'static str {
        match self {
            Self::System => "system",
            Self::English => "en",
            Self::SimplifiedChinese => "zh-Hans",
            Self::TraditionalChinese => "zh-Hant",
            Self::Japanese => "ja",
        }
    }

    pub fn resolve(self, preferred: &[String]) -> Self {
        if self != Self::System {
            return self;
        }
        for language in preferred {
            let normalized = language.replace('_', "-").to_ascii_lowercase();
            let parts: Vec<_> = normalized.split('-').collect();
            match parts.first().copied() {
                Some("en") => return Self::English,
                Some("ja") => return Self::Japanese,
                Some("zh") => {
                    return if parts.contains(&"hans") {
                        Self::SimplifiedChinese
                    } else if parts.contains(&"hant")
                        || parts.iter().any(|part| matches!(*part, "tw" | "hk" | "mo"))
                    {
                        Self::TraditionalChinese
                    } else {
                        Self::SimplifiedChinese
                    };
                }
                _ => {}
            }
        }
        Self::English
    }
}

/// The exact v1 shape is retained only for lossless, read-only migration.
/// Canonical bytes and unknown fields are checked before adding the new field.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct LegacyUiPreferences {
    theme: AppearanceTheme,
    font_family: FontFamily,
    retain_window_bounds: bool,
    launch_at_login: bool,
    silent_start: bool,
    check_for_updates: bool,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct LegacyAppPreferences {
    schema_version: u16,
    preferences: LegacyUiPreferences,
}

#[derive(Serialize, Deserialize)]
#[serde(untagged)]
enum StoredPreferences {
    Current(AppPreferences),
    Legacy(LegacyAppPreferences),
}

impl StoredPreferences {
    fn into_preferences(self) -> Result<UiPreferences, SettingsStoreError> {
        match self {
            Self::Current(value) => Ok(value.validate()?.preferences),
            Self::Legacy(value) => {
                if value.schema_version != 1 {
                    return Err(SettingsStoreError::UnsupportedSchema(value.schema_version));
                }
                let old = value.preferences;
                Ok(UiPreferences {
                    theme: old.theme,
                    font_family: old.font_family,
                    language: UiLanguage::System,
                    retain_window_bounds: old.retain_window_bounds,
                    launch_at_login: old.launch_at_login,
                    silent_start: old.silent_start,
                    check_for_updates: old.check_for_updates,
                })
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppPreferences {
    pub schema_version: u16,
    pub preferences: UiPreferences,
}

impl AppPreferences {
    pub fn new(preferences: UiPreferences) -> Self {
        Self {
            schema_version: PREFERENCES_SCHEMA_VERSION,
            preferences,
        }
    }

    fn validate(self) -> Result<Self, SettingsStoreError> {
        if self.schema_version != PREFERENCES_SCHEMA_VERSION {
            return Err(SettingsStoreError::UnsupportedSchema(self.schema_version));
        }
        Ok(self)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppPaths {
    pub app_home: PathBuf,
    pub preferences_file: PathBuf,
    pub window_state_file: PathBuf,
    pub legacy_settings_file: PathBuf,
    pub legacy_config_file: PathBuf,
    pub legacy_profiles_dir: PathBuf,
    pub profiles_dir: PathBuf,
    pub logs_dir: PathBuf,
    pub legacy_cores_dir: PathBuf,
    pub legacy_helpers_dir: PathBuf,
}

impl AppPaths {
    #[cfg(target_os = "macos")]
    pub fn default_for_current_user() -> Result<Self, SettingsStoreError> {
        let home = env::var_os("HOME").ok_or(SettingsStoreError::MissingHome)?;
        Ok(Self::for_user_home(home))
    }

    #[cfg(windows)]
    pub fn default_for_current_user() -> Result<Self, SettingsStoreError> {
        Ok(Self::from_app_home(
            crate::paths_windows::local_app_data()?.join(APP_HOME_DIR_NAME),
        ))
    }

    #[cfg(target_os = "macos")]
    pub fn for_user_home(home: impl Into<PathBuf>) -> Self {
        Self::from_app_home(
            home.into()
                .join("Library")
                .join("Application Support")
                .join(APP_HOME_DIR_NAME),
        )
    }

    pub fn from_app_home(app_home: impl Into<PathBuf>) -> Self {
        let app_home = app_home.into();
        Self {
            preferences_file: app_home.join(PREFERENCES_FILE_NAME),
            window_state_file: app_home.join(WINDOW_STATE_FILE_NAME),
            legacy_settings_file: app_home.join(LEGACY_SETTINGS_FILE_NAME),
            legacy_config_file: app_home.join(LEGACY_CONFIG_FILE_NAME),
            legacy_profiles_dir: app_home.join(LEGACY_PROFILES_DIR_NAME),
            profiles_dir: app_home.join(PROFILES_DIR_NAME),
            logs_dir: app_home.join(LOGS_DIR_NAME),
            legacy_cores_dir: app_home.join(LEGACY_CORES_DIR_NAME),
            legacy_helpers_dir: app_home.join(LEGACY_HELPERS_DIR_NAME),
            app_home,
        }
    }

    pub fn managed_dirs(&self) -> [&Path; 3] {
        [&self.app_home, &self.profiles_dir, &self.logs_dir]
    }
}

/// Physical window position and inner content size persisted by the native shell.
///
/// The renderer never reads or writes this type. Coordinates and dimensions are
/// bounded here before a later shell-level monitor clamp, so corrupted state
/// cannot reach a platform window API.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WindowBounds {
    pub x: i32,
    pub y: i32,
    pub width: u32,
    pub height: u32,
}

impl WindowBounds {
    pub fn new(x: i32, y: i32, width: u32, height: u32) -> Result<Self, SettingsStoreError> {
        Self {
            x,
            y,
            width,
            height,
        }
        .validate()
    }

    fn validate(self) -> Result<Self, SettingsStoreError> {
        if self.width == 0 || self.height == 0 {
            return Err(SettingsStoreError::InvalidWindowBounds(
                "width and height must be non-zero",
            ));
        }
        if self.width > MAX_WINDOW_DIMENSION || self.height > MAX_WINDOW_DIMENSION {
            return Err(SettingsStoreError::InvalidWindowBounds(
                "width or height exceeds the fixed bound",
            ));
        }
        if self.x.unsigned_abs() > MAX_WINDOW_COORDINATE_MAGNITUDE as u32
            || self.y.unsigned_abs() > MAX_WINDOW_COORDINATE_MAGNITUDE as u32
        {
            return Err(SettingsStoreError::InvalidWindowBounds(
                "position exceeds the fixed bound",
            ));
        }
        Ok(self)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredWindowState {
    schema_version: u16,
    bounds: WindowBounds,
}

impl StoredWindowState {
    fn new(bounds: WindowBounds) -> Result<Self, SettingsStoreError> {
        Ok(Self {
            schema_version: WINDOW_STATE_SCHEMA_VERSION,
            bounds: bounds.validate()?,
        })
    }

    fn validate(self) -> Result<Self, SettingsStoreError> {
        if self.schema_version != WINDOW_STATE_SCHEMA_VERSION {
            return Err(SettingsStoreError::UnsupportedSchema(self.schema_version));
        }
        self.bounds.validate()?;
        Ok(self)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SettingsSnapshot {
    pub settings: UiPreferences,
    pub persisted: bool,
}

#[derive(Debug, Clone)]
pub struct SettingsStore {
    paths: AppPaths,
}

impl SettingsStore {
    pub fn default_for_current_user() -> Result<Self, SettingsStoreError> {
        Ok(Self::new(AppPaths::default_for_current_user()?))
    }

    pub fn new(paths: AppPaths) -> Self {
        Self { paths }
    }

    pub fn paths(&self) -> &AppPaths {
        &self.paths
    }

    pub fn ensure_layout(&self) -> Result<(), SettingsStoreError> {
        for path in self.paths.managed_dirs() {
            SecureDirectory::open_or_create(path)?;
        }
        Ok(())
    }

    pub fn snapshot(&self) -> Result<SettingsSnapshot, SettingsStoreError> {
        let (settings, persisted) = self.read_optional()?;
        Ok(SettingsSnapshot {
            settings: settings.unwrap_or_default(),
            persisted,
        })
    }

    pub fn read_or_default(&self) -> Result<UiPreferences, SettingsStoreError> {
        Ok(self.read_optional()?.0.unwrap_or_default())
    }

    pub fn write(&self, preferences: &UiPreferences) -> Result<(), SettingsStoreError> {
        self.ensure_layout()?;
        let application = AppPreferences::new(preferences.clone());
        let bytes = serde_json::to_vec(&application)?;
        SecureDirectory::open_or_create(&self.paths.app_home)?.write_atomic(
            PREFERENCES_FILE_NAME,
            &bytes,
            MAX_PREFERENCES_BYTES,
        )
    }

    /// Replaces preferences that cannot be read with `replacement`, and
    /// returns the name that the file is kept under beside it. It is
    /// refused when the file can be read, or there is none.
    pub fn replace_unreadable_preferences(
        &self,
        replacement: &UiPreferences,
        at: SystemTime,
    ) -> Result<String, SettingsStoreError> {
        self.ensure_layout()?;
        let bytes = serde_json::to_vec(&AppPreferences::new(replacement.clone()))?;
        crate::unreadable_settings::replace_unreadable(
            &SecureDirectory::open_or_create(&self.paths.app_home)?,
            PREFERENCES_FILE_NAME,
            MAX_PREFERENCES_BYTES,
            at,
            |stored| decode_preferences(stored).map(drop),
            &bytes,
        )
    }

    pub fn window_bounds(&self) -> Result<Option<WindowBounds>, SettingsStoreError> {
        let directory = SecureDirectory::open_or_create(&self.paths.app_home)?;
        let Some(stored) = directory.read_optional(
            WINDOW_STATE_FILE_NAME,
            MAX_WINDOW_STATE_BYTES,
            FilePolicy::Private,
        )?
        else {
            return Ok(None);
        };
        let state = serde_json::from_slice::<StoredWindowState>(&stored.bytes)?.validate()?;
        if serde_json::to_vec(&state)? != stored.bytes {
            return Err(SettingsStoreError::NonCanonicalJson);
        }
        Ok(Some(state.bounds))
    }

    pub fn write_window_bounds(&self, bounds: WindowBounds) -> Result<(), SettingsStoreError> {
        self.ensure_layout()?;
        let bytes = serde_json::to_vec(&StoredWindowState::new(bounds)?)?;
        SecureDirectory::open_or_create(&self.paths.app_home)?.write_atomic(
            WINDOW_STATE_FILE_NAME,
            &bytes,
            MAX_WINDOW_STATE_BYTES,
        )
    }

    pub fn legacy_retirement_completed(&self) -> Result<bool, SettingsStoreError> {
        let directory = SecureDirectory::open_or_create(&self.paths.app_home)?;
        let Some(stored) = directory.read_optional(
            RETIREMENT_MARKER_FILE_NAME,
            RETIREMENT_MARKER_BYTES.len(),
            FilePolicy::Private,
        )?
        else {
            return Ok(false);
        };
        if stored.bytes != RETIREMENT_MARKER_BYTES {
            return Err(SettingsStoreError::NonCanonicalJson);
        }
        Ok(true)
    }

    pub fn commit_legacy_retirement(&self) -> Result<(), SettingsStoreError> {
        SecureDirectory::open_or_create(&self.paths.app_home)?.write_atomic(
            RETIREMENT_MARKER_FILE_NAME,
            RETIREMENT_MARKER_BYTES,
            RETIREMENT_MARKER_BYTES.len(),
        )
    }

    fn read_optional(&self) -> Result<(Option<UiPreferences>, bool), SettingsStoreError> {
        let directory = SecureDirectory::open_or_create(&self.paths.app_home)?;
        let Some(stored) = directory.read_optional(
            PREFERENCES_FILE_NAME,
            MAX_PREFERENCES_BYTES,
            FilePolicy::Private,
        )?
        else {
            return Ok((None, false));
        };
        Ok((Some(decode_preferences(&stored.bytes)?), true))
    }
}

/// The preferences of a stored document of this schema or of the first,
/// which must be its exact canonical bytes.
fn decode_preferences(bytes: &[u8]) -> Result<UiPreferences, SettingsStoreError> {
    let application = serde_json::from_slice::<StoredPreferences>(bytes)?;
    if serde_json::to_vec(&application)? != bytes {
        return Err(SettingsStoreError::NonCanonicalJson);
    }
    application.into_preferences()
}

#[cfg(test)]
mod tests;
