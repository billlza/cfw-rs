//! Passive dual-stack IP Helper notifications for binding diagnostic observations
//! to the network on which they were made. Only the change counter leaves here.
use std::{
    ffi::c_void,
    io, ptr,
    sync::{
        Arc,
        atomic::{AtomicU32, Ordering},
    },
};
use windows_sys::Win32::{
    Foundation::{HANDLE, NO_ERROR},
    NetworkManagement::IpHelper::{
        CancelMibChangeNotify2, MIB_NOTIFICATION_TYPE, NotifyIpInterfaceChange, NotifyRouteChange2,
        NotifyUnicastIpAddressChange,
    },
    Networking::WinSock::AF_UNSPEC,
};

#[derive(Clone, Copy)]
enum Notification {
    Route,
    Interface,
    Address,
}

struct Registration {
    handle: HANDLE,
    counter: Arc<AtomicU32>,
}

// IP Helper notification handles can be cancelled on a different thread.
// The callback accesses only the atomic counter in its own stable allocation.
unsafe impl Send for Registration {}

unsafe extern "system" fn changed<T>(
    context: *const c_void,
    _: *const T,
    _: MIB_NOTIFICATION_TYPE,
) {
    // SAFETY: Registration keeps the allocation alive until cancellation completes.
    let counter = unsafe { &*context.cast::<AtomicU32>() };
    let _ = counter.try_update(Ordering::AcqRel, Ordering::Acquire, |n| n.checked_add(1));
}

impl Registration {
    fn new(kind: Notification, counter: &Arc<AtomicU32>, initial: bool) -> io::Result<Self> {
        let mut handle = ptr::null_mut();
        let context = Arc::as_ptr(counter).cast();
        // SAFETY: the callback has the ABI for this table. The counter is live
        // during registration and retained by the returned handle thereafter.
        let error = unsafe {
            match kind {
                Notification::Route => {
                    NotifyRouteChange2(AF_UNSPEC, Some(changed), context, initial, &mut handle)
                }
                Notification::Interface => {
                    NotifyIpInterfaceChange(AF_UNSPEC, Some(changed), context, initial, &mut handle)
                }
                Notification::Address => NotifyUnicastIpAddressChange(
                    AF_UNSPEC,
                    Some(changed),
                    context,
                    initial,
                    &mut handle,
                ),
            }
        };
        if error != NO_ERROR {
            return Err(io::Error::from_raw_os_error(error as i32));
        }
        Ok(Self {
            handle,
            counter: Arc::clone(counter),
        })
    }
}

impl Drop for Registration {
    fn drop(&mut self) {
        // Cancel outside the callback. IP Helper waits for outstanding callbacks.
        let error = unsafe { CancelMibChangeNotify2(self.handle) };
        if error != NO_ERROR {
            // The OS may still call back. Retain only the counter it owns.
            let _ = Arc::into_raw(Arc::clone(&self.counter));
            eprintln!("could not release the diagnostic network notification: {error}");
        }
    }
}

/// Registers on the first user-requested observation and holds the same
/// subscriptions between measurements. Partial registration never yields a revision.
#[derive(Default)]
pub struct WindowsNetworkRevision {
    counter: Arc<AtomicU32>,
    registrations: [Option<Registration>; 3],
}

impl WindowsNetworkRevision {
    pub fn read(&mut self) -> io::Result<u32> {
        for (slot, kind) in self.registrations.iter_mut().zip([
            Notification::Route,
            Notification::Interface,
            Notification::Address,
        ]) {
            if slot.is_none() {
                *slot = Some(Registration::new(kind, &self.counter, false)?);
            }
        }
        match self.counter.load(Ordering::Acquire) {
            u32::MAX => Err(io::Error::other("network change counter exhausted")),
            value => Ok(value),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    #[test]
    fn each_native_table_delivers_a_callback() {
        for kind in [
            Notification::Route,
            Notification::Interface,
            Notification::Address,
        ] {
            let counter = Arc::new(AtomicU32::new(0));
            let _notification = Registration::new(kind, &counter, true).unwrap();
            let deadline = Instant::now() + Duration::from_secs(5);
            while counter.load(Ordering::Acquire) == 0 {
                assert!(
                    Instant::now() < deadline,
                    "missing native initial notification"
                );
                std::thread::sleep(Duration::from_millis(5));
            }
        }
    }

    #[test]
    fn exhausted_revision_cannot_be_used_as_a_stable_path() {
        let mut observer = WindowsNetworkRevision::default();
        observer.read().unwrap();
        observer.counter.store(u32::MAX, Ordering::Release);
        assert!(observer.read().is_err());
    }
}
