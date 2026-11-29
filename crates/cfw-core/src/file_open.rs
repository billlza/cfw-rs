//! Opening a file of the app's own without waiting on what is in its place.

use std::ffi::CStr;
use std::fs::File;
use std::io;
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd};

/// Opens `name` in `directory` for reading, never through a symbolic link.
/// A plain open of a FIFO or of a device in a file's place waits until
/// another process opens it too, or until the device is ready; this one
/// returns at once, so that the caller's check of what it opened can refuse
/// anything but a regular file. The descriptor's reads block as those of a
/// plain open do.
pub(crate) fn open_read_only_at(directory: BorrowedFd<'_>, name: &CStr) -> io::Result<File> {
    // SAFETY: `directory` is open and `name` is NUL-terminated for the call.
    let descriptor = unsafe {
        libc::openat(
            directory.as_raw_fd(),
            name.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
        )
    };
    if descriptor == -1 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the descriptor was just opened, and nothing else owns it.
    let file = unsafe { File::from_raw_fd(descriptor) };
    // SAFETY: fcntl reads and sets the status flags of the descriptor `file` owns.
    let flags = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFL) };
    if flags == -1 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: as above.
    if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_SETFL, flags & !libc::O_NONBLOCK) } == -1 {
        return Err(io::Error::last_os_error());
    }
    Ok(file)
}

#[cfg(test)]
mod tests {
    use std::fs::File;
    use std::os::fd::{AsFd as _, AsRawFd as _};
    use std::time::{SystemTime, UNIX_EPOCH};

    use super::open_read_only_at;
    use crate::test_support::{make_fifo, without_waiting};

    #[test]
    fn a_file_opens_for_reads_that_block_and_a_fifo_without_waiting_for_a_writer() {
        let root = std::env::temp_dir().join(format!(
            "cfw-core-open-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("time")
                .as_nanos()
        ));
        std::fs::create_dir(&root).expect("scratch directory");
        std::fs::write(root.join("file"), b"x").expect("a file");
        let fifo = root.join("fifo");
        make_fifo(&fifo);
        let directory = File::open(&root).expect("open the scratch directory");
        let file = open_read_only_at(directory.as_fd(), c"file").expect("open the file");
        // SAFETY: fcntl reads the status flags of the descriptor `file` owns.
        let flags = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFL) };
        assert_eq!(flags & libc::O_NONBLOCK, 0, "{flags:#x}");
        let opened = without_waiting(&fifo, || open_read_only_at(directory.as_fd(), c"fifo"));
        let metadata = opened
            .expect("open the FIFO")
            .metadata()
            .expect("its metadata");
        assert!(!metadata.file_type().is_file());
        std::fs::remove_dir_all(root).expect("remove the scratch directory");
    }
}
