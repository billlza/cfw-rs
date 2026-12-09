//! Passive macOS network-change notifications for comparing two user-requested
//! measurements. No interfaces, addresses or SSIDs leave the host.
use std::ffi::{CStr, c_char, c_int};

// libSystem, <notify.h> and kNotifySCNetworkChange from <notify_keys.h>.
unsafe extern "C" {
    fn notify_register_check(name: *const c_char, token: *mut c_int) -> u32;
    fn notify_check(token: c_int, changed: *mut c_int) -> u32;
    fn notify_cancel(token: c_int) -> u32;
}

struct Registration(c_int);

impl Registration {
    fn new(name: &CStr) -> Result<Self, &'static str> {
        let mut token = -1;
        // SAFETY: the name and the writable token are valid for the call.
        if unsafe { notify_register_check(name.as_ptr(), &mut token) } != 0 {
            return Err("network_observation_unavailable");
        }
        Ok(Self(token))
    }
}

impl Drop for Registration {
    fn drop(&mut self) {
        // SAFETY: this object owns the registration until this single cancel.
        if unsafe { notify_cancel(self.0) } != 0 {
            eprintln!("could not release the diagnostic network notification");
        }
    }
}

#[derive(Default)]
pub(super) struct NetworkRevision {
    registration: Option<Registration>,
    revision: u32,
}

impl NetworkRevision {
    pub(super) fn read(&mut self) -> Result<u32, &'static str> {
        if self.revision == u32::MAX {
            return Err("network_observation_unavailable");
        }
        let registration = match &self.registration {
            Some(registration) => registration,
            None => self.registration.insert(Registration::new(
                c"com.apple.system.config.network_change",
            )?),
        };
        let mut changed = 0;
        // SAFETY: the caller holds the observer lock and the output is writable.
        if unsafe { notify_check(registration.0, &mut changed) } != 0 {
            // A fresh token on the next explicit check starts a new revision:
            // notify_check always reports a change on its first successful read.
            self.registration = None;
            return Err("network_observation_unavailable");
        }
        if changed != 0 {
            self.revision += 1;
        }
        Ok(self.revision)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::CString;
    use std::time::{Duration, Instant};

    #[test]
    fn changes_between_reads_invalidate_an_observation_even_after_a_round_trip() {
        unsafe extern "C" {
            fn notify_post(name: *const c_char) -> u32;
        }
        let name = CString::new(format!(
            "com.bill.clashformac.test.{}",
            uuid::Uuid::new_v4()
        ))
        .unwrap();
        let mut watch = NetworkRevision {
            registration: Some(Registration::new(&name).unwrap()),
            ..NetworkRevision::default()
        };
        let before = watch.read().unwrap();
        assert_eq!(watch.read().unwrap(), before);
        // SAFETY: this test posts only its own unique notification name.
        for _ in 0..2 {
            assert_eq!(unsafe { notify_post(name.as_ptr()) }, 0);
        }
        // notifyd may deliver after notify_post returns and coalesce both posts.
        let deadline = Instant::now() + Duration::from_secs(3);
        while watch.read().unwrap() == before {
            assert!(
                Instant::now() < deadline,
                "network change was never observed"
            );
            std::thread::sleep(Duration::from_millis(2));
        }
    }
}
