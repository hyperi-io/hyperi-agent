// Project:   hyperi-agent
// File:      crates/agent-windows/src/file_identity.rs
// Purpose:   Which file an open handle reads, for the trust check's read
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Which file an open handle reads, so `agent_core::secret` reads the file it checked.

use std::fs::File;
use std::io;
use std::os::windows::io::AsRawHandle;

use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, FILE_ID_INFO, FileIdInfo, GetFileInformationByHandle,
    GetFileInformationByHandleEx,
};

/// The volume serial number and file id of `file`, unique on the host while the file exists.
///
/// The 64-bit file index stands in where the volume has no 128-bit id.
///
/// # Errors
///
/// The error of the call that reads them.
pub fn identity(file: &File) -> io::Result<(u64, u128)> {
    let mut info = FILE_ID_INFO::default();
    #[allow(unsafe_code)]
    // SAFETY: the handle is open for the borrow, and info is the struct FileIdInfo fills, of
    // the size passed.
    let ok = unsafe {
        GetFileInformationByHandleEx(
            file.as_raw_handle(),
            FileIdInfo,
            (&raw mut info).cast(),
            u32::try_from(size_of::<FILE_ID_INFO>()).unwrap_or(u32::MAX),
        )
    };
    if ok != 0 {
        return Ok((
            info.VolumeSerialNumber,
            u128::from_le_bytes(info.FileId.Identifier),
        ));
    }
    let info = handle_info(file)?;
    let index = (u64::from(info.nFileIndexHigh) << 32) | u64::from(info.nFileIndexLow);
    Ok((u64::from(info.dwVolumeSerialNumber), u128::from(index)))
}

/// `GetFileInformationByHandle` for `file`.
///
/// # Errors
///
/// The call's error.
pub(crate) fn handle_info(file: &File) -> io::Result<BY_HANDLE_FILE_INFORMATION> {
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    #[allow(unsafe_code)]
    // SAFETY: the handle is open for the borrow, and info is the struct the call fills.
    let ok = unsafe { GetFileInformationByHandle(file.as_raw_handle(), &raw mut info) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(info)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn two_opens_of_a_file_match_and_another_file_does_not() {
        let dir = tempfile::tempdir().unwrap();
        let (a, b) = (dir.path().join("a"), dir.path().join("b"));
        std::fs::write(&a, "a").unwrap();
        std::fs::write(&b, "b").unwrap();
        let id = |path: &std::path::Path| identity(&File::open(path).unwrap()).unwrap();
        assert_eq!(id(&a), id(&a));
        assert_ne!(id(&a), id(&b));
    }
}
