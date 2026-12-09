//! FIFOs in the places of files of the app's own, for the tests of opens that
//! must not wait on one.

use std::path::Path;

/// Makes a FIFO at `path`. A plain open of a FIFO waits until another process
/// opens it too: one for reading waits for a writer, one for writing for a
/// reader.
pub(crate) fn make(path: &Path) {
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
