// Project:   hyperi-agent
// File:      crates/agent-windows/src/links.rs
// Purpose:   Who owns a link, where an open file really is, and how many names it has
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The Windows half of the file tail's link rules, installed with
//! `agent_core::file_tail::set_link_check`.

use std::ffi::OsString;
use std::fs::{File, OpenOptions};
use std::io;
use std::os::windows::ffi::OsStringExt;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};
use std::ptr;

use agent_core::file_tail::LinkCheck;
use windows_sys::Win32::Foundation::LocalFree;
use windows_sys::Win32::Security::Authorization::{GetSecurityInfo, SE_FILE_OBJECT};
use windows_sys::Win32::Security::{OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID};
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
    GetFileInformationByHandle, GetFinalPathNameByHandleW, READ_CONTROL,
};

use crate::acl;

/// The checks the agent installs at start.
pub const CHECK: LinkCheck = LinkCheck {
    trusted_owner,
    final_path,
    hard_links,
};

/// Whether SYSTEM, Administrators, `TrustedInstaller` or the agent's own account owns the link
/// or junction at `link`, read from the link and not from what it points to.
///
/// # Errors
///
/// Returns the error from opening the link or reading its owner.
pub fn trusted_owner(link: &Path) -> io::Result<bool> {
    // Backup semantics opens a folder, and a junction is one.
    let handle = OpenOptions::new()
        .access_mode(READ_CONTROL)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)
        .open(link)?;
    let owner = owner_of(&handle)?;
    acl::trusted_account(&owner).map_err(io::Error::other)
}

/// The SID of the account that owns the object `file` is open on.
fn owner_of(file: &File) -> io::Result<String> {
    let mut owner: PSID = ptr::null_mut();
    let mut descriptor: PSECURITY_DESCRIPTOR = ptr::null_mut();
    #[allow(unsafe_code)]
    // SAFETY: the handle is open with READ_CONTROL, and both out pointers are locals.
    let status = unsafe {
        GetSecurityInfo(
            file.as_raw_handle(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &raw mut owner,
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            &raw mut descriptor,
        )
    };
    if status != 0 {
        return Err(io::Error::from_raw_os_error(
            i32::try_from(status).unwrap_or(i32::MAX),
        ));
    }
    // The owner points into the descriptor, so it is read before the descriptor is freed.
    let sid = acl::sid_string(owner).map_err(io::Error::other);
    #[allow(unsafe_code)]
    // SAFETY: the descriptor came from GetSecurityInfo, which says to free it so.
    unsafe {
        LocalFree(descriptor);
    }
    sid
}

/// The path Windows gives the open file, as `\\?\C:\...` or `\\?\UNC\...`, with every link and
/// junction on it resolved.
///
/// # Errors
///
/// Returns the error from `GetFinalPathNameByHandleW`.
pub fn final_path(file: &File) -> io::Result<PathBuf> {
    let mut buffer = vec![0u16; 512];
    loop {
        let capacity = u32::try_from(buffer.len()).unwrap_or(u32::MAX);
        #[allow(unsafe_code)]
        // SAFETY: buffer holds `capacity` u16s, and the handle is open.
        let len = unsafe {
            GetFinalPathNameByHandleW(file.as_raw_handle(), buffer.as_mut_ptr(), capacity, 0)
        };
        let len = usize::try_from(len).unwrap_or(usize::MAX);
        if len == 0 {
            return Err(io::Error::last_os_error());
        }
        // A buffer too small gets back the length it needs, its NUL included.
        if len < buffer.len() {
            buffer.truncate(len);
            return Ok(PathBuf::from(OsString::from_wide(&buffer)));
        }
        buffer.resize(len.max(buffer.len() + 1), 0);
    }
}

/// How many hard links the open file has.
///
/// # Errors
///
/// Returns the error from `GetFileInformationByHandle`.
pub fn hard_links(file: &File) -> io::Result<u32> {
    #[allow(unsafe_code)]
    // SAFETY: the struct is plain integers, for which all zeroes is valid.
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    #[allow(unsafe_code)]
    // SAFETY: the handle is open, and info is the struct the call fills.
    let ok = unsafe { GetFileInformationByHandle(file.as_raw_handle(), &raw mut info) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(info.nNumberOfLinks)
}
