//! A private record renamed aside within its own directory, where it stays
//! with its bytes as they were.

use windows_sys::Wdk::Storage::FileSystem::FILE_OPEN;

use super::{
    Access, Error, Publication, ReadPolicy, WriteTransaction, open_relative, record_name, rename,
    verify_kind,
};

impl WriteTransaction {
    /// Renames the private regular file `name` to `kept_as` in the same
    /// directory. An entry of another kind or owner is refused as a read
    /// refuses it, and so is a `kept_as` that exists. A failure to flush the
    /// directory after the rename is a committed but uncertain result.
    pub fn set_aside(&mut self, name: &str, kept_as: &str) -> Result<(), Error> {
        record_name(name)?;
        record_name(kept_as)?;
        let file = open_relative(
            &self.read.inner.file,
            name,
            FILE_OPEN,
            false,
            Access::Delete,
            None,
        )?;
        verify_kind(&file, false)?;
        self.read
            .inner
            .security
            .verify(&file, ReadPolicy::Private, false)?;
        rename(
            &self.read.inner.file,
            &file,
            kept_as,
            Publication::CreateNew,
        )?;
        drop(file);
        self.read
            .inner
            .file
            .sync_all()
            .map_err(Error::CommitUncertain)
    }
}
