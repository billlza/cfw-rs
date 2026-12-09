//! A saved settings document that this build cannot read, and its
//! replacement with defaults once the user has asked for it.
//!
//! The reads stay strict: a document that a later build saved with what this
//! one does not know, or that an edit or a restore left invalid, is never
//! taken for its defaults. It is replaced only on request, and kept: it is
//! renamed in its own directory, with its bytes as they were, and the
//! defaults are written in its place under the same lock of the directory.
use std::time::{SystemTime, UNIX_EPOCH};

use crate::SettingsStoreError;
use crate::settings_storage::SecureDirectory;

impl SettingsStoreError {
    /// Whether a read of a settings document was refused for what the file
    /// holds: bytes that this build cannot decode, or more of them than it
    /// reads. The file itself was admitted, as a private regular file of
    /// this user, so it can be replaced. A read refused for anything else,
    /// such as the file, its directory, its lock or the I/O, is not.
    pub fn is_unreadable(&self) -> bool {
        matches!(
            self,
            Self::InvalidJson(_)
                | Self::UnsupportedSchema(_)
                | Self::NonCanonicalJson
                | Self::TooLarge { .. }
        )
    }
}

/// Replaces `name` in `directory` with `replacement` if `decode`, the read
/// the document is refused by, still cannot read it, and returns the name it
/// is kept under: [`kept_name`] of `name` at `at`. It is refused with
/// [`SettingsStoreError::NothingToReplace`] when the file can be read or
/// there is none, and with the error of the read when that refused the
/// file for anything but what it holds.
pub(crate) fn replace_unreadable(
    directory: &SecureDirectory,
    name: &str,
    maximum: usize,
    at: SystemTime,
    decode: impl FnOnce(&[u8]) -> Result<(), SettingsStoreError>,
    replacement: &[u8],
) -> Result<String, SettingsStoreError> {
    let kept_as = kept_name(name, at)?;
    directory.set_aside_and_replace(name, maximum, &kept_as, replacement, |found| match found {
        Ok(Some(bytes)) => match decode(&bytes) {
            Ok(()) => Err(SettingsStoreError::NothingToReplace),
            Err(error) if error.is_unreadable() => Ok(()),
            Err(error) => Err(error),
        },
        Ok(None) => Err(SettingsStoreError::NothingToReplace),
        // The size is the last thing the read checks of a file: one larger
        // than it reads is a private regular file of this user.
        Err(SettingsStoreError::TooLarge { .. }) => Ok(()),
        Err(error) => Err(error),
    })?;
    Ok(kept_as)
}

/// `<name>.unreadable-<UTC time>`, the time as `YYYYMMDDTHHMMSSZ`: a name
/// beside `name` that sorts by time and that Windows takes too.
pub(crate) fn kept_name(name: &str, at: SystemTime) -> Result<String, SettingsStoreError> {
    let seconds = at
        .duration_since(UNIX_EPOCH)
        .map_err(std::io::Error::other)?
        .as_secs();
    let (year, month, day) = civil_from_days(seconds / 86_400);
    let time = seconds % 86_400;
    Ok(format!(
        "{name}.unreadable-{year:04}{month:02}{day:02}T{:02}{:02}{:02}Z",
        time / 3_600,
        time % 3_600 / 60,
        time % 60,
    ))
}

/// The Gregorian year, month and day of `days` after 1970-01-01: Howard
/// Hinnant's `civil_from_days`, for days on or after that one.
fn civil_from_days(days: u64) -> (u64, u64, u64) {
    let shifted = days + 719_468;
    let era = shifted / 146_097;
    let day_of_era = shifted - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_from_march = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_from_march + 2) / 5 + 1;
    let month = if month_from_march < 10 {
        month_from_march + 3
    } else {
        month_from_march - 9
    };
    (year_of_era + era * 400 + u64::from(month <= 2), month, day)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    fn at(seconds: u64) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(seconds)
    }

    #[test]
    fn a_kept_name_is_the_utc_time_of_the_replacement() {
        for (seconds, stamp) in [
            (0, "19700101T000000Z"),
            (951_782_400, "20000229T000000Z"),
            (951_868_799, "20000229T235959Z"),
            (4_107_542_399, "21000228T235959Z"),
            (4_107_542_400, "21000301T000000Z"),
            (1_796_000_000, "20261130T005320Z"),
            (253_402_300_799, "99991231T235959Z"),
        ] {
            assert_eq!(
                kept_name("cfw-preferences.json", at(seconds)).unwrap(),
                format!("cfw-preferences.json.unreadable-{stamp}"),
            );
        }
    }

    #[test]
    fn a_time_before_the_epoch_names_nothing() {
        assert!(matches!(
            kept_name("cfw-preferences.json", UNIX_EPOCH - Duration::from_secs(1)),
            Err(SettingsStoreError::Io(_))
        ));
    }

    #[test]
    fn only_what_a_file_holds_makes_it_unreadable() {
        let invalid = serde_json::from_slice::<u8>(b"{").unwrap_err();
        for unreadable in [
            SettingsStoreError::InvalidJson(invalid),
            SettingsStoreError::UnsupportedSchema(3),
            SettingsStoreError::NonCanonicalJson,
            SettingsStoreError::TooLarge {
                actual: 2,
                maximum: 1,
            },
        ] {
            assert!(unreadable.is_unreadable(), "{unreadable}");
        }
        for refused in [
            SettingsStoreError::UnsafeFile,
            SettingsStoreError::UnsafeDirectory,
            SettingsStoreError::StoreBusy,
            SettingsStoreError::Io(std::io::Error::other("read failed")),
            SettingsStoreError::NothingToReplace,
            SettingsStoreError::NameTakenMeanwhile,
            SettingsStoreError::RuntimeSettingsChanged,
        ] {
            assert!(!refused.is_unreadable(), "{refused}");
        }
    }
}
