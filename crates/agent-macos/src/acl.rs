// Project:   hyperi-agent
// File:      crates/agent-macos/src/acl.rs
// Purpose:   Refuses a file that a macOS ACL lets another account change
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Refuses a file that a macOS ACL lets another account change. The check in
//! `agent_core::secret` looks at owners and modes, which such an entry leaves as they were.

use std::ffi::{CString, c_char, c_int, c_void};
use std::io;
use std::os::fd::{AsRawFd as _, BorrowedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::ptr;

use agent_core::secret::{Distrust, Untrusted, check_admin_only as check_modes, follow};

/// Opens an `unsafe` block, with the reason it is sound and a test of that where one is cheap.
macro_rules! trust_me {
    ($why:literal, $code:expr $(,)?) => {
        trust_me!($why, true, $code)
    };
    ($why:literal, $check:expr, $code:expr $(,)?) => {{
        const { assert!(!$why.is_empty(), "trust_me! needs a reason") };
        debug_assert!($check, "you said to trust you: {}", $why);
        #[allow(
            unsafe_code,
            reason = "the one place this module opens an `unsafe` block"
        )]
        // SAFETY: the caller's reason.
        let trusted = unsafe { $code };
        trusted
    }};
    ($($code:tt)*) => {
        compile_error!("says who? trust_me!(\"the reason\", a test of it, the code)")
    };
}

type Object = *mut c_void;

#[allow(unsafe_code, reason = "declares macOS library functions")]
unsafe extern "C" {
    fn acl_get_file(path: *const c_char, kind: c_int) -> Object;
    fn acl_get_fd_np(fd: c_int, kind: c_int) -> Object;
    fn acl_get_entry(acl: Object, id: c_int, entry: *mut Object) -> c_int;
    fn acl_get_tag_type(entry: Object, tag: *mut c_int) -> c_int;
    fn acl_get_permset_mask_np(entry: Object, mask: *mut u64) -> c_int;
    fn acl_free(acl: Object) -> c_int;
}

/// `ACL_TYPE_EXTENDED`.
const EXTENDED: c_int = 0x100;
/// `ACL_FIRST_ENTRY` and `ACL_NEXT_ENTRY`.
const FIRST: c_int = 0;
const NEXT: c_int = -1;
/// `ACL_EXTENDED_ALLOW` and `ACL_EXTENDED_DENY`.
const ALLOW: c_int = 1;
const DENY: c_int = 2;
/// The rights to read data, and to search a folder.
const READS: u64 = 1 << 1;
const SEARCHES: u64 = 1 << 3;
/// The rights to write or append data, delete, delete a child, and change the ACL or the owner.
/// On a folder the first two add a file and a folder.
const CHANGES: u64 = 1 << 2 | 1 << 5 | 1 << 4 | 1 << 6 | 1 << 12 | 1 << 13;

/// Whether root alone can change `path`, a folder above it or a link on the way to it, by the
/// modes and by the ACLs.
///
/// # Errors
///
/// Returns why not, and the part of the path that failed.
pub fn check_admin_only(path: &Path) -> Result<(), Untrusted> {
    check_modes(path)?;
    check_entries(path)
}

/// Whether no ACL lets an account change `path`, a folder above it or any part of the way a link
/// leads.
///
/// # Errors
///
/// As [`check_admin_only`].
pub fn check_entries(path: &Path) -> Result<(), Untrusted> {
    let check = |at: &Path| {
        for at in at.ancestors() {
            let lets_change = |tag, mask| tag == ALLOW && mask & CHANGES != 0;
            let found = has_entry(at, lets_change);
            if found.map_err(|e| format!("{}: its ACL: {e}", at.display()))? {
                return Err(Untrusted {
                    why: Distrust::Writable,
                    detail: format!("{}: its ACL lets an account change it", at.display()),
                });
            }
        }
        Ok(())
    };
    follow(path, check).map(|_| ())
}

/// Whether an ACL keeps an account from reading the file at `path`.
///
/// # Errors
///
/// Returns why an ACL could not be read.
pub fn is_hidden(path: &Path) -> io::Result<bool> {
    let real = path.canonicalize()?;
    let rights = std::iter::once(READS).chain(std::iter::repeat(SEARCHES));
    for (at, right) in real.ancestors().zip(rights) {
        if has_entry(at, |tag, mask| tag == DENY && mask & right != 0)? {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Whether an entry in the ACL of the file that `fd` holds has a say in who reads it, or in who
/// searches it where it is a folder. One that can't be read counts.
pub fn has_say(fd: BorrowedFd<'_>, is_folder: bool) -> bool {
    let right = if is_folder { SEARCHES } else { READS };
    let acl = trust_me!(
        "fd is open for as long as it is borrowed",
        acl_get_fd_np(fd.as_raw_fd(), EXTENDED)
    );
    any_entry(acl, |_, mask| mask & right != 0).unwrap_or(true)
}

/// Whether `is_one` takes the tag and rights of an entry in the ACL of `path`, whoever it names.
/// One that can't be read counts.
fn has_entry(path: &Path, is_one: impl Fn(c_int, u64) -> bool) -> io::Result<bool> {
    let text = CString::new(path.as_os_str().as_bytes())?;
    let acl = trust_me!(
        "text ends in NUL and outlives the call",
        acl_get_file(text.as_ptr(), EXTENDED)
    );
    any_entry(acl, is_one)
}

/// Whether `is_one` takes the tag and rights of an entry in `acl`, which the call before this one
/// gave, and frees it. One that can't be read counts.
fn any_entry(acl: Object, is_one: impl Fn(c_int, u64) -> bool) -> io::Result<bool> {
    if acl.is_null() {
        let e = io::Error::last_os_error();
        // The first is a file with no ACL, the second a filesystem with none.
        let has_none = matches!(e.raw_os_error(), Some(libc::ENOENT | libc::ENOTSUP));
        return if has_none { Ok(false) } else { Err(e) };
    }
    let (mut entry, mut next, mut found) = (ptr::null_mut(), FIRST, false);
    trust_me!(
        "acl is live until it is freed once, each entry is its own and each out pointer a local",
        !acl.is_null(),
        {
            while acl_get_entry(acl, next, &raw mut entry) == 0 {
                let (mut tag, mut mask) = (0, 0);
                let is_read = acl_get_tag_type(entry, &raw mut tag) == 0
                    && acl_get_permset_mask_np(entry, &raw mut mask) == 0;
                found |= !is_read || is_one(tag, mask);
                next = NEXT;
            }
            acl_free(acl);
        }
    );
    Ok(found)
}

#[cfg(test)]
mod tests {
    use std::os::fd::AsFd as _;
    use std::process::Command;

    use super::*;

    #[test]
    fn an_entry_that_allows_a_change_is_refused_on_the_file_and_above_it() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("agent.yaml");
        std::fs::write(&file, "sink: {}\n").unwrap();
        let link = dir.path().join("link.yaml");
        std::os::unix::fs::symlink(&file, &link).unwrap();
        for (at, entry, is_refused) in [
            (&*file, "nobody allow read", false),
            (&file, "nobody deny write", false),
            (&file, "nobody allow write", true),
            (&file, "nobody allow writesecurity", true),
            (dir.path(), "everyone deny delete", false),
            (dir.path(), "nobody allow add_file", true),
            (dir.path(), "nobody allow delete_child", true),
        ] {
            let chmod = |args: &[&str]| {
                let status = Command::new("/bin/chmod").args(args).arg(at).status();
                assert!(status.unwrap().success(), "{args:?}");
            };
            chmod(&["+a", entry]);
            for path in [&file, &link] {
                let told = check_entries(path);
                assert_eq!(told.is_err(), is_refused, "{entry} {told:?}");
            }
            chmod(&["-N"]);
        }
        // Whoever an entry names, it leaves open who reads a file or passes a folder.
        for (at, entry, is_heard) in [
            (&*file, "nobody allow read", true),
            (&file, "nobody deny read", true),
            (&file, "nobody allow write", false),
            (dir.path(), "nobody deny search", true),
            (dir.path(), "nobody allow list", false),
        ] {
            let chmod = |args: &[&str]| {
                let status = Command::new("/bin/chmod").args(args).arg(at).status();
                assert!(status.unwrap().success(), "{args:?}");
            };
            let held = std::fs::File::open(at).unwrap();
            assert!(!has_say(held.as_fd(), at.is_dir()));
            chmod(&["+a", entry]);
            assert_eq!(has_say(held.as_fd(), at.is_dir()), is_heard, "{entry}");
            chmod(&["-N"]);
        }
        check_entries(&file).unwrap();
        // The folder of a link in the middle of the way.
        let middle = dir.path().join("middle");
        std::fs::create_dir(&middle).unwrap();
        std::os::unix::fs::symlink(&file, middle.join("agent.yaml")).unwrap();
        let far = dir.path().join("far.yaml");
        std::os::unix::fs::symlink("middle/../middle/agent.yaml", &far).unwrap();
        check_entries(&far).unwrap();
        for (at, entry, is_loose, hides) in [
            (&middle, "nobody allow add_file,delete_child", true, false),
            (&file, "nobody deny read", false, true),
        ] {
            let status = Command::new("/bin/chmod")
                .args(["+a", entry])
                .arg(at)
                .status();
            assert!(status.unwrap().success(), "{entry}");
            assert_eq!(check_entries(&far).is_err(), is_loose, "{entry}");
            assert_eq!(is_hidden(&far).unwrap(), hides, "{entry}");
            let status = Command::new("/bin/chmod").arg("-N").arg(at).status();
            assert!(status.unwrap().success(), "{entry}");
        }
        // A `..` after a link is the parent of the folder that link leads to.
        let deep = dir.path().join("releases/5");
        std::fs::create_dir_all(&deep).unwrap();
        std::os::unix::fs::symlink("releases/5", dir.path().join("current")).unwrap();
        let live = dir.path().join("live.conf");
        std::os::unix::fs::symlink("current/../policy.conf", &live).unwrap();
        let policy = dir.path().join("releases/policy.conf");
        std::fs::write(&policy, "x").unwrap();
        check_entries(&live).unwrap();
        let status = Command::new("/bin/chmod")
            .args(["+a", "nobody allow write"])
            .arg(&policy)
            .status();
        assert!(status.unwrap().success());
        check_entries(&live).unwrap_err();
        check_entries(&dir.path().join("missing")).unwrap_err();
        check_admin_only(Path::new("/usr/bin/openssl")).unwrap();
        assert_eq!(check_admin_only(&file).unwrap_err().why, Distrust::Writable);
    }
}
