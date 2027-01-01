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
use std::fs::File;
use std::io;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::io::AsRawHandle;
use std::path::{Component, Path, PathBuf, Prefix};
use std::ptr;

use agent_core::file_tail::{LinkCheck, LinkTarget};
use windows_sys::Win32::Foundation::LocalFree;
use windows_sys::Win32::Security::Authorization::{GetSecurityInfo, SE_FILE_OBJECT};
use windows_sys::Win32::Security::{OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID};
use windows_sys::Win32::Storage::FileSystem::{GetFinalPathNameByHandleW, GetLongPathNameW};
use windows_sys::Win32::System::IO::DeviceIoControl;
use windows_sys::Win32::System::Ioctl::FSCTL_GET_REPARSE_POINT;
use windows_sys::Win32::System::SystemServices::{
    IO_REPARSE_TAG_MOUNT_POINT, IO_REPARSE_TAG_SYMLINK,
};

use crate::acl;

/// The checks the agent installs at start.
pub const CHECK: LinkCheck = LinkCheck {
    trusted_owner,
    target,
    final_path,
    long_path,
    hard_links,
};

/// Whether SYSTEM, Administrators, `TrustedInstaller` or the agent's own account owns the open
/// link or junction.
///
/// # Errors
///
/// Returns the error from reading its owner, which a handle without `READ_CONTROL` can't.
pub fn trusted_owner(link: &File) -> io::Result<bool> {
    let owner = owner_of(link)?;
    acl::trusted_account(&owner).map_err(io::Error::other)
}

/// Where the open link or junction points.
///
/// # Errors
///
/// Returns the error from `DeviceIoControl`, such as for a file that is no link, and one for a
/// link of another kind.
pub fn target(link: &File) -> io::Result<LinkTarget> {
    // The most a link holds, MAXIMUM_REPARSE_DATA_BUFFER_SIZE.
    let mut data = vec![0u8; 16 * 1024];
    let capacity = u32::try_from(data.len()).unwrap_or(u32::MAX);
    let mut filled = 0;
    #[allow(unsafe_code)]
    // SAFETY: data holds `capacity` bytes, the handle is open, and it isn't an overlapped one.
    let ok = unsafe {
        DeviceIoControl(
            link.as_raw_handle(),
            FSCTL_GET_REPARSE_POINT,
            ptr::null(),
            0,
            data.as_mut_ptr().cast(),
            capacity,
            &raw mut filled,
            ptr::null_mut(),
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    data.truncate(usize::try_from(filled).unwrap_or(usize::MAX));
    parse_target(&data).ok_or_else(|| io::ErrorKind::InvalidData.into())
}

/// The target in a `REPARSE_DATA_BUFFER`. `None` for a link that is neither a junction nor a
/// symbolic link, and for one cut short.
fn parse_target(data: &[u8]) -> Option<LinkTarget> {
    // After the tag, the length and a reserved field.
    const NAME_AT: usize = 8;
    let u16_at = |at: usize| Some(u16::from_le_bytes(*data.get(at..)?.first_chunk()?));
    let tag = u32::from_le_bytes(*data.first_chunk()?);
    let is_junction = tag == IO_REPARSE_TAG_MOUNT_POINT;
    if !is_junction && tag != IO_REPARSE_TAG_SYMLINK {
        return None;
    }
    let names = data.get(NAME_AT + 8 + if is_junction { 0 } else { 4 }..)?;
    let from = usize::from(u16_at(NAME_AT)?);
    let name = names.get(from..from + usize::from(u16_at(NAME_AT + 2)?))?;
    let mut name: Vec<u16> = name
        .as_chunks()
        .0
        .iter()
        .map(|c| u16::from_le_bytes(*c))
        .collect();
    // The kernel's form of a whole path, `\??\C:\logs`, is `\\?\C:\logs` to a program.
    let (slash, mark) = (u16::from(b'\\'), u16::from(b'?'));
    if name.starts_with(&[slash, mark, mark, slash]) {
        name[1] = slash;
    }
    Some(LinkTarget {
        path: PathBuf::from(OsString::from_wide(&name)),
        is_junction,
    })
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
    path_from(|buffer, capacity| {
        #[allow(unsafe_code)]
        // SAFETY: buffer holds `capacity` u16s, and the handle is open.
        unsafe {
            GetFinalPathNameByHandleW(file.as_raw_handle(), buffer, capacity, 0)
        }
    })
}

/// `path` with each short name on it, such as `PROGRA~1`, spelt out.
///
/// # Errors
///
/// Returns the error from `GetLongPathNameW`, such as for a path that isn't there.
pub fn long_path(path: &Path) -> io::Result<PathBuf> {
    let path = wide_path(path);
    path_from(|buffer, capacity| {
        #[allow(unsafe_code)]
        // SAFETY: buffer holds `capacity` u16s, and the path ends in a NUL.
        unsafe {
            GetLongPathNameW(path.as_ptr(), buffer, capacity)
        }
    })
}

/// The path `call` writes to the buffer it's given, with how many u16s that holds. It returns the
/// path's length, the length it needs, or 0 for an error.
fn path_from(call: impl Fn(*mut u16, u32) -> u32) -> io::Result<PathBuf> {
    let mut buffer = vec![0u16; 512];
    loop {
        let capacity = u32::try_from(buffer.len()).unwrap_or(u32::MAX);
        let len = call(buffer.as_mut_ptr(), capacity);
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

/// `path` for a Win32 call, NUL-terminated. A long one gets the `\\?\` prefix that lifts the
/// call's limit of 260 characters, as the standard library gives the paths it opens.
pub(crate) fn wide_path(path: &Path) -> Vec<u16> {
    // A new folder's limit, the shortest Windows has.
    const LONG: usize = 248;
    let full = if path.as_os_str().len() < LONG {
        None
    } else {
        std::path::absolute(path).ok()
    };
    let kind = match full.as_ref().and_then(|p| p.components().next()) {
        Some(Component::Prefix(prefix)) => Some(prefix.kind()),
        _ => None,
    };
    // The prefix takes the place of a share's two leading backslashes.
    let (prefix, replaced) = match kind {
        Some(Prefix::Disk(_)) => (r"\\?\", 0),
        Some(Prefix::UNC(..)) => (r"\\?\UNC\", 2),
        _ => ("", 0),
    };
    let path = full.as_deref().unwrap_or(path).as_os_str();
    prefix
        .encode_utf16()
        .chain(path.encode_wide().skip(replaced))
        .chain(Some(0))
        .collect()
}

/// How many hard links the open file has.
///
/// # Errors
///
/// Returns the error from `GetFileInformationByHandle`.
pub fn hard_links(file: &File) -> io::Result<u32> {
    Ok(crate::file_identity::handle_info(file)?.nNumberOfLinks)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_links_target_is_read_from_its_data() {
        // The data of a link: its tag, a symbolic link's flags, and the name it holds.
        let data = |tag: u32, flags: &[u8], name: &str| {
            let name: Vec<u8> = name.encode_utf16().flat_map(u16::to_le_bytes).collect();
            let len = u16::try_from(name.len()).unwrap().to_le_bytes();
            let print = [2, 0]; // The name shown to users, which is before the other here.
            [
                &tag.to_le_bytes()[..],
                &[0; 4],
                &print,
                &len,
                &[0, 0],
                &print,
                flags,
                b"x\0",
                &name,
            ]
            .concat()
        };
        let (junction, symlink) = (IO_REPARSE_TAG_MOUNT_POINT, IO_REPARSE_TAG_SYMLINK);
        let cases = [
            (
                data(junction, &[], r"\??\C:\logs"),
                Some((r"\\?\C:\logs", true)),
            ),
            (
                data(symlink, &[0; 4], r"\??\UNC\fs1\logs"),
                Some((r"\\?\UNC\fs1\logs", false)),
            ),
            (
                data(symlink, &[1, 0, 0, 0], r"..\v2"),
                Some((r"..\v2", false)),
            ),
            (data(0xA000_0019, &[0; 4], "x"), None),
            (data(junction, &[], "cut short")[..30].to_vec(), None),
            (Vec::new(), None),
        ];
        for (data, want) in cases {
            let got = parse_target(&data);
            let want = want.map(|(path, is_junction)| LinkTarget {
                path: path.into(),
                is_junction,
            });
            assert_eq!(got, want, "{data:?}");
        }
    }

    #[test]
    fn only_a_long_path_gets_the_prefix_that_lifts_the_limit() {
        let long = "d".repeat(250);
        let short = r"C:\logs\app.log";
        // (path, prefix, what follows it).
        let cases = [
            (short.to_owned(), "", short.to_owned()),
            (
                format!(r"C:\{long}\app.log"),
                r"\\?\",
                format!(r"C:\{long}\app.log"),
            ),
            (
                format!("C:/{long}/app.log"),
                r"\\?\",
                format!(r"C:\{long}\app.log"),
            ),
            (
                format!(r"\\srv\share\{long}\app.log"),
                r"\\?\UNC\",
                format!(r"srv\share\{long}\app.log"),
            ),
            (
                format!(r"\\?\C:\{long}\app.log"),
                r"\\?\",
                format!(r"C:\{long}\app.log"),
            ),
        ];
        for (path, prefix, rest) in cases {
            let text = String::from_utf16(&wide_path(Path::new(&path))).unwrap();
            assert_eq!(text, format!("{prefix}{rest}\0"), "{path}");
        }
    }
}
