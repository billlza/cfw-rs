//! Resolve Windows shell folders without accepting an environment override.
use std::{ffi::OsString, os::windows::ffi::OsStringExt, path::PathBuf, ptr::null_mut};
use windows_sys::{
    Win32::{System::Com::CoTaskMemFree, UI::Shell::SHGetKnownFolderPath},
    core::GUID,
};

#[derive(Debug, thiserror::Error)]
pub enum FolderError {
    #[error("Windows known-folder lookup failed ({0:#x})")]
    Lookup(i32),
    #[error("Windows returned an invalid known-folder path")]
    Invalid,
}

pub(crate) fn resolve(id: &GUID) -> Result<PathBuf, FolderError> {
    let mut pointer = null_mut();
    let status = unsafe { SHGetKnownFolderPath(id, 0, null_mut(), &mut pointer) };
    struct Folder(*mut u16);
    impl Drop for Folder {
        fn drop(&mut self) {
            unsafe { CoTaskMemFree(self.0.cast()) };
        }
    }
    let owned = Folder(pointer);
    if status < 0 {
        return Err(FolderError::Lookup(status));
    }
    if owned.0.is_null() {
        return Err(FolderError::Invalid);
    }
    let mut units = Vec::new();
    for i in 0..32768 {
        let unit = unsafe { *owned.0.add(i) };
        if unit == 0 {
            let path = PathBuf::from(OsString::from_wide(&units));
            return if path.is_absolute() {
                Ok(path)
            } else {
                Err(FolderError::Invalid)
            };
        }
        units.push(unit);
    }
    Err(FolderError::Invalid)
}
