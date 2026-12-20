//! Compensation is local to this finisher and to this one exchange. A
//! journal, a directory name, or an older signed archive alone never grants
//! permission to downgrade. Once this process ends the open pins are gone.
use std::fs::{File, OpenOptions, symlink_metadata};
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};

use cfw_platform::{AppUpdateToolError, verify_update_application_signature};

use super::{
    InstallJournal, InstallPhase, InstallRecord, START_ATTEMPTS, ServicePair, UpdateInstallLease,
    exchange_directories, read_bundle_identity,
};
use crate::updater::journal::RecordedIdentity;

#[derive(Default)]
pub(super) struct LaunchRefusals(u32);

impl LaunchRefusals {
    pub(super) fn observe(&mut self, result: &Result<(), AppUpdateToolError>) {
        // An accepted launch, signal, timeout, or missing process observation
        // cannot count as a refusal. There are at most START_ATTEMPTS calls.
        if let Err(AppUpdateToolError::Rejected {
            status: Some(code), ..
        }) = result
            && *code > 0
        {
            self.0 += 1;
        }
    }

    pub(super) fn unanimous(&self) -> bool {
        self.0 == START_ATTEMPTS
    }
}

struct Pin {
    directory: File,
    executable: File,
    identity: RecordedIdentity,
}

const EXECUTABLE: &str = "Contents/MacOS/clash-for-mac";

impl Pin {
    fn capture(path: &Path, identity: &RecordedIdentity) -> Result<Self, &'static str> {
        if path.canonicalize().ok().as_deref() != Some(path) {
            return Err("noncanonical_update_bundle");
        }
        let directory = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(path)
            .map_err(|_| "bundle_pin_unavailable")?;
        let executable = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW)
            .open(path.join(EXECUTABLE))
            .map_err(|_| "executable_pin_unavailable")?;
        let pin = Self {
            directory,
            executable,
            identity: identity.clone(),
        };
        pin.check(path)?;
        Ok(pin)
    }

    fn check(&self, path: &Path) -> Result<(), &'static str> {
        let executable = path.join(EXECUTABLE);
        if path.canonicalize().ok().as_deref() != Some(path)
            || executable.canonicalize().ok().as_deref() != Some(executable.as_path())
        {
            return Err("noncanonical_update_bundle");
        }
        for (file, entry, directory) in [
            (&self.directory, path, true),
            (&self.executable, executable.as_path(), false),
        ] {
            let expected = file.metadata().map_err(|_| "update_pin_unavailable")?;
            let actual = symlink_metadata(entry).map_err(|_| "update_bundle_missing")?;
            if !(if directory {
                actual.is_dir()
            } else {
                actual.is_file()
            }) || (expected.dev(), expected.ino()) != (actual.dev(), actual.ino())
            {
                return Err("update_bundle_replaced");
            }
        }
        let identity = read_bundle_identity(path).map_err(|_| "update_identity_invalid")?;
        if RecordedIdentity::from(&identity) != self.identity {
            return Err("update_identity_changed");
        }
        Ok(())
    }
}

pub(super) struct Exchange {
    before: Pin,
    after: Pin,
    installed: PathBuf,
    staged: PathBuf,
    swapped: InstallRecord,
}

impl Exchange {
    pub(super) fn capture(
        installed: &Path,
        staged: &Path,
        record: &InstallRecord,
    ) -> Result<Self, &'static str> {
        if record.phase != InstallPhase::HandedOff || record.to.build <= record.from.build {
            return Err("invalid_exchange_record");
        }
        let before = Pin::capture(installed, &record.from)?;
        let after = Pin::capture(staged, &record.to)?;
        let mut swapped = record.clone();
        swapped.phase = InstallPhase::Swapped;
        Ok(Self {
            before,
            after,
            installed: installed.into(),
            staged: staged.into(),
            swapped,
        })
    }

    pub(super) fn replace(&self) -> Result<(), std::io::ErrorKind> {
        self.before
            .check(&self.installed)
            .and_then(|()| self.after.check(&self.staged))
            .map_err(|_| std::io::ErrorKind::InvalidData)?;
        exchange_directories(&self.staged, &self.installed)
    }

    fn check_swapped(&self, journal: &InstallJournal) -> Result<(), &'static str> {
        if journal.load().map_err(|_| "journal_unreadable")?.as_ref() != Some(&self.swapped) {
            return Err("exchange_record_changed");
        }
        self.before.check(&self.staged)?;
        self.after.check(&self.installed)
    }

    pub(super) fn restore(
        &self,
        home: &Path,
        refused: &LaunchRefusals,
        observe: impl FnOnce() -> Result<(ServicePair, bool), &'static str>,
    ) -> Result<(), &'static str> {
        if !refused.unanimous() {
            return Err("launch_result_uncertain");
        }
        let _lease =
            UpdateInstallLease::acquire(home).map_err(|_| "installation_lease_unavailable")?;
        let journal = InstallJournal::new(home);
        self.check_swapped(&journal)?;
        for path in [&self.staged, &self.installed] {
            verify_update_application_signature(path).map_err(|_| "exchange_signature_invalid")?;
        }
        let (services, running) = observe()?;
        if running || !services.dormant() {
            return Err("installation_in_use");
        }
        self.check_swapped(&journal)?;
        exchange_directories(&self.staged, &self.installed)
            .map_err(|_| "restore_exchange_failed")?;
        // Keep the Swapped journal. The original application's normal review
        // reports installed_version_reverted and disposes of staging once.
        self.before.check(&self.installed)?;
        self.after.check(&self.staged)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_explicit_refusal_of_every_start_permits_compensation() {
        let refused = Err(AppUpdateToolError::Rejected {
            tool: "open",
            status: Some(1),
            diagnostic: String::new(),
        });
        for other in [
            Ok(()),
            Err(AppUpdateToolError::Rejected {
                tool: "open",
                status: None,
                diagnostic: String::new(),
            }),
            Err(AppUpdateToolError::Unavailable {
                tool: "open",
                detail: "deadline".into(),
            }),
        ] {
            let mut launches = LaunchRefusals::default();
            launches.observe(&other);
            for _ in 1..START_ATTEMPTS {
                launches.observe(&refused);
            }
            assert!(!launches.unanimous());
        }
        let mut launches = LaunchRefusals::default();
        for _ in 0..START_ATTEMPTS {
            assert!(!launches.unanimous());
            launches.observe(&refused);
        }
        assert!(launches.unanimous());
    }
}
