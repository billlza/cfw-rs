//! Settings that a file of the app holds and that the app checks beyond
//! their decoding. A file whose settings the check refuses cannot be read, as
//! one that cannot be decoded: each read of it is refused with why, General
//! and Settings list it, and its replacement, which reads it again under the
//! lock of the settings, replaces it. A file that only decoded was neither
//! listed nor replaced, while what uses its settings, the startup among
//! them, failed on it.
use cfw_core::RuntimeSettingsSnapshot;
use serde::{Deserialize, Deserializer, Serialize};

/// What the app requires of settings beyond their decoding.
pub(crate) trait SettingsCheck {
    /// Why the app refuses these settings, though they decode.
    fn check(&self) -> Result<(), String>;
}

/// `S` as a file holds it: decoded, then checked. It is written as `S` is.
#[derive(Default, Serialize)]
#[serde(transparent)]
pub(crate) struct Checked<S>(S);

impl<'de, S: Deserialize<'de> + SettingsCheck> Deserialize<'de> for Checked<S> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let settings = S::deserialize(deserializer)?;
        settings.check().map_err(serde::de::Error::custom)?;
        Ok(Self(settings))
    }
}

impl<S> Checked<S> {
    /// The settings of a read of a file as `Checked<S>`.
    pub(crate) fn settings_of(read: RuntimeSettingsSnapshot<Self>) -> RuntimeSettingsSnapshot<S> {
        RuntimeSettingsSnapshot {
            settings: read.settings.0,
            revision: read.revision,
        }
    }
}
