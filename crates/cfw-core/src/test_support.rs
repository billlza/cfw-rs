//! Native filesystem fixtures shared by the same persistence tests on both OSes.
use std::path::Path;

#[cfg(target_os = "macos")]
pub(crate) use std::os::unix::fs::symlink;

#[cfg(windows)]
pub(crate) fn symlink(target: impl AsRef<Path>, link: impl AsRef<Path>) -> std::io::Result<()> {
    if std::fs::metadata(target.as_ref())?.is_dir() {
        std::os::windows::fs::symlink_dir(target, link)
    } else {
        std::os::windows::fs::symlink_file(target, link)
    }
}

pub(crate) fn create_private_directory(path: &Path) {
    crate::settings_storage::SecureDirectory::open_or_create(path)
        .expect("create private test directory");
}

pub(crate) fn write_private(path: &Path, bytes: impl AsRef<[u8]>) {
    let directory =
        crate::settings_storage::SecureDirectory::open_or_create(path.parent().unwrap())
            .expect("open private test directory");
    directory
        .write_atomic(
            path.file_name().unwrap().to_str().unwrap(),
            bytes.as_ref(),
            2 * 1024 * 1024,
        )
        .expect("write private fixture");
}

pub(crate) fn assert_private_file(path: &Path) {
    #[cfg(target_os = "macos")]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let metadata = std::fs::metadata(path).unwrap();
        assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
        assert_eq!(metadata.nlink(), 1);
    }
    #[cfg(windows)]
    {
        let directory =
            cfw_windows_storage::PrivateDirectory::open_existing(path.parent().unwrap())
                .expect("private directory")
                .expect("existing directory");
        assert!(
            directory
                .read()
                .unwrap()
                .read(
                    path.file_name().unwrap().to_str().unwrap(),
                    2 * 1024 * 1024,
                    cfw_windows_storage::ReadPolicy::Private
                )
                .expect("owner-only DACL and single-link regular file")
                .is_some()
        );
    }
}

pub(crate) fn assert_private_directory(path: &Path) {
    #[cfg(target_os = "macos")]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(path).unwrap().permissions().mode() & 0o777,
            0o700
        );
    }
    #[cfg(windows)]
    assert!(
        cfw_windows_storage::PrivateDirectory::open_existing(path)
            .expect("protected directory DACL and current owner")
            .is_some()
    );
}

#[cfg(target_os = "macos")]
pub(crate) fn hold_directory_lock(path: &Path) -> impl Sized + use<> {
    use std::os::fd::AsRawFd;
    let file = std::fs::File::open(path).unwrap();
    assert_eq!(unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) }, 0);
    file
}

#[cfg(windows)]
pub(crate) fn hold_directory_lock(path: &Path) -> impl Sized + use<> {
    cfw_windows_storage::PrivateDirectory::open_existing(path)
        .unwrap()
        .unwrap()
        .write()
        .unwrap()
}

pub(crate) fn remove_directory_link(path: &Path) {
    #[cfg(target_os = "macos")]
    std::fs::remove_file(path).unwrap();
    #[cfg(windows)]
    std::fs::remove_dir(path).unwrap();
}

/// Makes a FIFO at `path`. A plain open of a FIFO waits until another process
/// opens it too: one for reading waits for a writer, one for writing for a
/// reader.
#[cfg(target_os = "macos")]
pub(crate) fn make_fifo(path: &Path) {
    use std::os::unix::ffi::OsStrExt as _;
    let name = std::ffi::CString::new(path.as_os_str().as_bytes()).expect("FIFO path");
    // SAFETY: `name` is a NUL-terminated path for the duration of the call.
    let made = unsafe { libc::mkfifo(name.as_ptr(), 0o600) };
    assert_eq!(made, 0, "make a FIFO: {}", std::io::Error::last_os_error());
}

/// Answers what `call` returned, which opens the FIFO at `fifo`. The test
/// fails if the call still waits on the FIFO after five seconds; the FIFO is
/// then opened here for reading and writing, so that the call's open goes on
/// and the call returns before the test fails.
#[cfg(target_os = "macos")]
pub(crate) fn without_waiting<T: Send>(fifo: &Path, call: impl FnOnce() -> T + Send) -> T {
    use std::sync::mpsc::{RecvTimeoutError, channel};
    let (returned, answer) = channel();
    std::thread::scope(|scope| {
        let worker = scope.spawn(move || {
            let value = call();
            returned.send(()).expect("the test waits for the call");
            value
        });
        let waited = matches!(
            answer.recv_timeout(std::time::Duration::from_secs(5)),
            Err(RecvTimeoutError::Timeout)
        );
        let other_end = waited.then(|| {
            std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(fifo)
                .expect("open the FIFO here")
        });
        let value = worker
            .join()
            .unwrap_or_else(|panic| std::panic::resume_unwind(panic));
        drop(other_end);
        assert!(!waited, "the call waited on the FIFO at {}", fifo.display());
        value
    })
}
