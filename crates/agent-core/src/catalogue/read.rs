// Project:   hyperi-agent
// File:      crates/agent-core/src/catalogue/read.rs
// Purpose:   Reads a service's config after the file trust check
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Reads a service's config after the file trust check.

use std::cell::Cell;
use std::fs::{File, OpenOptions};
use std::io::{ErrorKind, Read};
use std::path::Path;

use super::{Unread, conf};
use crate::checks::facts::Unreadable;
use crate::secret::{check_trusted_path, check_trusted_path_owned_by, is_file_at};

/// Largest config file read.
const MAX_CONFIG_BYTES: u64 = 4 << 20;

/// A config file of at most 4 MiB that passes the file trust check, with the account `owner`
/// trusted in place of the agent's own when given.
///
/// A link to `/dev/null` is an empty file, as systemd masks a unit's drop-in that way.
///
/// # Errors
///
/// Why the file was not read.
pub fn read_config(path: &Path, owner: Option<&str>) -> Result<Vec<u8>, Unread> {
    let trust = |path: &Path| {
        owner
            .map_or_else(
                || check_trusted_path(path),
                |owner| check_trusted_path_owned_by(path, owner),
            )
            .map_err(|e| e.to_string())
    };
    read(path, Place::Any, trust).map_err(|(why, text)| match why {
        Unreadable::Untrusted => Unread::Untrusted(text),
        _ => Unread::Failed(text),
    })
}

/// A file of at most 4 MiB for a check of the host, which root alone can change, or root and one
/// of the accounts `owners`.
///
/// # Errors
///
/// Why the file was not read, as a record has it.
pub fn read_for_check(path: &Path, owners: &[String]) -> Result<Vec<u8>, Unreadable> {
    let barred = Cell::new(None);
    let read = read_where(path, |path| {
        let as_root = check_trusted_path_owned_by(path, "root");
        let by_one = |owner: &String| check_trusted_path_owned_by(path, owner).is_ok();
        as_root.or_else(|e| {
            let is_trusted = owners.iter().any(by_one);
            is_trusted.then_some(()).ok_or_else(|| e.to_string())
        })?;
        #[cfg(unix)]
        if !owners.is_empty() {
            let gids = gids_of(owners, Path::new(GROUPS)).map_err(|(why, text)| {
                barred.set(Some(why));
                text
            })?;
            if !shared(path, ROOT, &gids)? {
                barred.set(Some(Unreadable::PermissionDenied));
                return Err("can't be read by the service's own account".to_owned());
            }
        }
        Ok(())
    });
    read.map_err(|why| barred.get().unwrap_or(why))
}

#[cfg(unix)]
const ROOT: u32 = 0;

#[cfg(unix)]
const GROUPS: &str = "/etc/group";

/// Every group the accounts `names` are in by the file `groups`, but root's own.
#[cfg(unix)]
fn gids_of(names: &[String], groups: &Path) -> Result<Vec<u32>, Failed> {
    let accounts = names.iter().filter(|name| *name != "root");
    let accounts = accounts.filter_map(|name| pwd_grp::getpwnam(name).ok().flatten());
    let own: Vec<_> = accounts
        .map(|account| (account.name, account.gid))
        .collect();
    let read = File::open(groups).and_then(|file| {
        let mut text = Vec::new();
        file.take(MAX_CONFIG_BYTES + 1).read_to_end(&mut text)?;
        if text.len() as u64 > MAX_CONFIG_BYTES {
            return Err(std::io::ErrorKind::FileTooLarge.into());
        }
        Ok(text)
    });
    let text = match read {
        Err(e) if e.kind() == ErrorKind::NotFound => Vec::new(),
        read => read.map_err(|e| {
            let text = format!("{} was not read: {e}", groups.display());
            (Unreadable::from(&e), text)
        })?,
    };
    let text = String::from_utf8_lossy(&text);
    let listed = text.lines().filter_map(|line| {
        let mut fields = line.split(':');
        let gid = fields.nth(2)?.parse().ok()?;
        let mut members = fields.next()?.split(',');
        let is_in = members.any(|member| own.iter().any(|(name, _)| *name == *member));
        is_in.then_some(gid)
    });
    let gids = own.iter().map(|(_, gid)| *gid).chain(listed);
    Ok(gids.filter(|gid| *gid != ROOT).collect())
}

/// Whether one of the groups `gids`, or every account, can read the file at `path` and pass each
/// folder above it, those `owner` doesn't own aside. A service's own config can name any file,
/// and the agent can read ones the service can't.
#[cfg(unix)]
fn shared(path: &Path, owner: u32, gids: &[u32]) -> Result<bool, String> {
    use std::os::unix::fs::MetadataExt;

    let real = path.canonicalize().map_err(|e| e.to_string())?;
    let rights = std::iter::once((0o040, 0o004)).chain(std::iter::repeat((0o010, 0o001)));
    for (part, (group, others)) in real.ancestors().zip(rights) {
        let about = std::fs::metadata(part).map_err(|e| e.to_string())?;
        let by_group =
            || about.mode() & group != 0 && !has_acl(part) && gids.contains(&about.gid());
        // For the members of its group that group's right counts, and never everyone's.
        let is_group_barred = about.mode() & group == 0 && gids.contains(&about.gid());
        let is_barred = is_group_barred || about.mode() & others == 0;
        if about.uid() == owner && is_barred && !by_group() {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Whether an ACL names more accounts that can read the file at `path`, which its mode shows as
/// its group's right.
#[cfg(target_os = "linux")]
fn has_acl(path: &Path) -> bool {
    rustix::fs::getxattr_query(path, ACL).is_ok_and(|size| size > 0)
}

/// Whether the file or folder that `fd` holds has an ACL that names more accounts. One that can't
/// be read counts.
#[cfg(target_os = "linux")]
pub fn holds_acl(fd: std::os::fd::BorrowedFd<'_>) -> bool {
    use rustix::io::Errno;

    let size = rustix::fs::fgetxattr_query(fd, ACL);
    !matches!(size, Ok(0) | Err(Errno::NODATA | Errno::NOTSUP))
}

#[cfg(target_os = "linux")]
const ACL: &str = "system.posix_acl_access";

/// macOS leaves the mode as it was.
#[cfg(all(unix, not(target_os = "linux")))]
const fn has_acl(_: &Path) -> bool {
    false
}

/// A file of at most 4 MiB that any account may have written, such as a certificate.
///
/// # Errors
///
/// Why the file was not read, as a record has it.
pub fn read_public(path: &Path) -> Result<Vec<u8>, Unreadable> {
    read_where(path, |_| Ok(()))
}

/// A file of at most 4 MiB that passes `trust`, which says why where it doesn't.
///
/// # Errors
///
/// Why the file was not read, as a record has it. The log has the rest.
pub fn read_where(
    path: &Path,
    trust: impl Fn(&Path) -> Result<(), String>,
) -> Result<Vec<u8>, Unreadable> {
    read(path, Place::LocalDisk, trust).map_err(|(why, text)| {
        tracing::debug!(path = %path.display(), "a check could not read this file: it {text}");
        why
    })
}

/// Opens a file of any size for a check of the host, on a local disk, which root alone can change.
///
/// # Errors
///
/// Why the file was not opened, as a record has it.
pub fn open_for_check(path: &Path) -> Result<File, Unreadable> {
    let opened = open_local(path).and_then(|file| {
        let trusted = check_trusted_path_owned_by(path, "root");
        trusted.map_err(|e| (Unreadable::Untrusted, e.to_string()))?;
        if is_file_at(&file, path)
            .map_err(|e| (Unreadable::from(&e), format!("cannot be read: {e}")))?
        {
            Ok(file)
        } else {
            Err((
                Unreadable::Untrusted,
                "was replaced while it was checked".to_owned(),
            ))
        }
    });
    opened.map_err(|(why, text)| {
        tracing::debug!(path = %path.display(), "a check could not open this file: it {text}");
        why
    })
}

/// Whether the accounts that can change a file are ones to trust.
type Trust = Result<(), String>;

/// Where a file may be.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Place {
    /// Wherever the path leads.
    Any,
    /// A disk of this host, and no network mount, FUSE or kernel filesystem.
    LocalDisk,
}

type Failed = (Unreadable, String);

fn read(path: &Path, place: Place, trust: impl Fn(&Path) -> Trust) -> Result<Vec<u8>, Failed> {
    let failed = |e: std::io::Error| (Unreadable::from(&e), format!("cannot be opened: {e}"));
    if !std::fs::metadata(path).map_err(failed)?.is_file() {
        let leads_to = |device: &str| path.canonicalize().is_ok_and(|to| to == Path::new(device));
        if place == Place::Any && leads_to("/dev/null") {
            // Anyone may write to the device, so its link's folder is what's checked.
            let trusted = trust(conf::dir_of(path)).map_err(|e| (Unreadable::Untrusted, e));
            return trusted.map(|()| Vec::new());
        }
        return Err(not_a_file());
    }
    let file = match place {
        // Log discovery passes over a service whose config others control, read or not.
        Place::Any => open(path).map_err(|e| {
            let trusted = trust(path).map_err(|e| (Unreadable::Untrusted, e));
            trusted.err().unwrap_or_else(|| failed(e))
        })?,
        Place::LocalDisk => open_local(path)?,
    };
    if !file.metadata().map_err(failed)?.is_file() {
        return Err(not_a_file());
    }
    read_checked(file, path, trust)
}

fn not_a_file() -> Failed {
    (Unreadable::Error, "is not a regular file".to_owned())
}

fn open(path: &Path) -> std::io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true);
    // A pipe put there since is opened without waiting for its other end.
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::custom_flags(&mut options, libc::O_NONBLOCK);
    options.open(path)
}

/// Opens a regular file on a local disk. `O_PATH` finds the file without opening it, so a device
/// put in its place is never opened.
#[cfg(target_os = "linux")]
fn open_local(path: &Path) -> Result<File, Failed> {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::OpenOptionsExt;

    let failed = |e: std::io::Error| (Unreadable::from(&e), format!("cannot be opened: {e}"));
    let found = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_PATH)
        .open(path)
        .map_err(failed)?;
    if !found.metadata().map_err(failed)?.is_file() {
        return Err(not_a_file());
    }
    let on = rustix::fs::fstatfs(&found).map_err(|e| failed(e.into()))?;
    if NOT_LOCAL.contains(&on.f_type) {
        return Err(not_local());
    }
    open(Path::new(&format!("/proc/self/fd/{}", found.as_raw_fd()))).map_err(failed)
}

/// The `f_type` of each network, FUSE and kernel filesystem, from statfs(2) and `linux/magic.h`.
#[cfg(target_os = "linux")]
const NOT_LOCAL: [rustix::fs::FsWord; 17] = [
    0x6969,      // NFS
    0x517b,      // SMB
    0xff53_4d42, // CIFS
    0xfe53_4d42, // SMB2
    0x5346_414f, // AFS
    0x6b41_4653, // the kernel's AFS
    0x00c3_6400, // Ceph
    0x0102_1997, // 9P
    0x6573_5546, // FUSE
    0x0187,      // autofs
    0x9fa0,      // proc
    0x6265_6572, // sysfs
    0x6462_6720, // debugfs
    0x7472_6163, // tracefs
    0x7375_7245, // Coda
    0x0027_e0eb, // cgroup
    0x6367_7270, // cgroup2
];

#[cfg(target_os = "macos")]
fn open_local(path: &Path) -> Result<File, Failed> {
    let failed = |e: std::io::Error| (Unreadable::from(&e), format!("cannot be opened: {e}"));
    let file = open(path).map_err(failed)?;
    let on = rustix::fs::fstatfs(&file).map_err(|e| failed(e.into()))?;
    if on.f_flags & libc::MNT_LOCAL.cast_unsigned() == 0 {
        return Err(not_local());
    }
    Ok(file)
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn not_local() -> Failed {
    (Unreadable::Error, "is not on a local disk".to_owned())
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn open_local(path: &Path) -> Result<File, Failed> {
    open(path).map_err(|e| (Unreadable::from(&e), format!("cannot be opened: {e}")))
}

/// What is in `file`, which was opened at `path`, once the path passes the trust check and still
/// names the file that was opened.
fn read_checked(
    file: File,
    path: &Path,
    trust: impl Fn(&Path) -> Trust,
) -> Result<Vec<u8>, Failed> {
    let failed = |e: std::io::Error| (Unreadable::from(&e), format!("cannot be read: {e}"));
    trust(path).map_err(|e| (Unreadable::Untrusted, e))?;
    let is_same = match is_file_at(&file, path) {
        // Gone since it was opened, which is not the same as never there.
        Err(e) if e.kind() == ErrorKind::NotFound => false,
        looked => looked.map_err(failed)?,
    };
    if !is_same {
        let why = "was replaced while it was checked".to_owned();
        return Err((Unreadable::Untrusted, why));
    }
    let mut bytes = Vec::new();
    file.take(MAX_CONFIG_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(failed)?;
    if bytes.len() as u64 > MAX_CONFIG_BYTES {
        let why = format!("is larger than {MAX_CONFIG_BYTES} bytes");
        return Err((Unreadable::TooLarge, why));
    }
    Ok(bytes)
}

#[cfg(all(test, unix))]
mod tests {
    use std::fs;
    use std::os::unix::fs::symlink;

    use super::*;

    #[test]
    fn a_config_swapped_while_it_is_checked_is_not_read() {
        let dir = tempfile::tempdir().unwrap();
        let link = dir.path().join("app.conf");
        for name in ["first", "second"] {
            fs::write(dir.path().join(name), name).unwrap();
        }
        symlink(dir.path().join("first"), &link).unwrap();
        assert_eq!(read_config(&link, None).unwrap(), b"first");

        let opened = File::open(&link).unwrap();
        fs::remove_file(&link).unwrap();
        symlink(dir.path().join("second"), &link).unwrap();
        assert_eq!(
            read_checked(opened, &link, |path| {
                check_trusted_path(path).map_err(|e| e.to_string())
            }),
            Err((
                Unreadable::Untrusted,
                "was replaced while it was checked".to_owned()
            ))
        );
        assert_eq!(read_config(&link, None).unwrap(), b"second");

        let opened = File::open(&link).unwrap();
        let gone = read_checked(opened, &link, |path| {
            fs::remove_file(path).map_err(|e| e.to_string())
        });
        assert_eq!(gone.unwrap_err().0, Unreadable::Untrusted);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_check_reads_what_its_owners_alone_can_change() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("server.crt");
        fs::write(&file, "text").unwrap();
        let uid = file.metadata().unwrap().uid().to_string();
        let accounts = fs::read_to_string("/etc/passwd").unwrap();
        let mine = accounts.lines().find_map(|line| {
            let mut fields = line.split(':');
            let name = fields.next()?;
            (fields.nth(1)? == uid).then(|| name.to_owned())
        });
        let owners = ["no-such-account-hyperi".to_owned(), mine.unwrap()];
        let set_mode = |mode| fs::set_permissions(&file, fs::Permissions::from_mode(mode)).unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o755)).unwrap();

        set_mode(0o644);
        assert_eq!(read_for_check(&file, &owners).unwrap(), b"text");
        set_mode(0o666);
        assert_eq!(read_for_check(&file, &owners), Err(Unreadable::Untrusted));
        assert_eq!(read_public(&file).unwrap(), b"text");

        let missing = dir.path().join("missing");
        assert_eq!(read_public(&missing), Err(Unreadable::NotFound));
        assert_eq!(read_public(dir.path()), Err(Unreadable::Error));
        // A regular file to `stat`, and not one on a disk.
        let kernels = Path::new("/proc/self/status");
        assert!(kernels.metadata().unwrap().is_file());
        assert_eq!(read_public(kernels), Err(Unreadable::Error));
        assert_eq!(open_for_check(kernels).unwrap_err(), Unreadable::Error);
        assert_eq!(open_for_check(&missing).unwrap_err(), Unreadable::NotFound);
        assert_eq!(open_for_check(&file).unwrap_err(), Unreadable::Untrusted);
        fs::write(&file, vec![0; (4 << 20) + 1]).unwrap();
        assert_eq!(read_public(&file), Err(Unreadable::TooLarge));
    }

    #[test]
    fn a_file_only_the_agent_may_read_is_not_one_a_service_may_name() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

        // The default on macOS is in a folder no other account can pass.
        let dir = tempfile::tempdir_in("/tmp").unwrap();
        let file = dir.path().join("agent.token");
        fs::write(&file, "text").unwrap();
        // The test's own account stands for root. macOS gives a new file its folder's group.
        let group = rustix::process::getegid().as_raw();
        for path in [dir.path(), &file] {
            std::os::unix::fs::chown(path, None, Some(group)).unwrap();
        }
        let owner = file.metadata().unwrap().uid();
        // (folder, mode, whether every other account can read it, whether the file's group can).
        for (folder, mode, by_all, by_group) in [
            (0o755, 0o600, false, false),
            (0o755, 0o640, false, true),
            (0o755, 0o644, true, true),
            (0o755, 0o604, true, false),
            (0o700, 0o644, false, false),
            (0o710, 0o644, false, true),
            (0o710, 0o600, false, false),
        ] {
            fs::set_permissions(dir.path(), fs::Permissions::from_mode(folder)).unwrap();
            fs::set_permissions(&file, fs::Permissions::from_mode(mode)).unwrap();
            for (gids, is_shared) in [(&[][..], by_all), (&[group], by_group)] {
                let is_so = shared(&file, owner, gids).unwrap();
                assert_eq!(is_so, is_shared, "{folder:o} {mode:o} {gids:?}");
            }
            // Another account's file is one the service can have.
            assert!(shared(&file, u32::MAX, &[]).unwrap());
        }

        // A group file read in part could leave out the group that bars the service.
        let groups = dir.path().join("group");
        assert_eq!(gids_of(&[], &groups), Ok(Vec::new()));
        let long = File::create(&groups).unwrap();
        long.set_len(MAX_CONFIG_BYTES + 1).unwrap();
        let too_large = gids_of(&[], &groups).map_err(|(why, _)| why);
        assert_eq!(too_large, Err(Unreadable::TooLarge));

        // One account given the right to read shows as the group's.
        #[cfg(target_os = "linux")]
        {
            use std::os::fd::AsFd as _;

            const NOBODY: u32 = 65534;
            let entries: [(u16, u16, u32); 5] = [
                (0x01, 6, u32::MAX),
                (0x02, 4, NOBODY),
                (0x04, 0, u32::MAX),
                (0x10, 4, u32::MAX),
                (0x20, 0, u32::MAX),
            ];
            let mut acl = 2_u32.to_le_bytes().to_vec();
            for (tag, right, who) in entries {
                acl.extend([tag.to_le_bytes(), right.to_le_bytes()].concat());
                acl.extend(who.to_le_bytes());
            }
            let file_held = File::open(&file).unwrap();
            let held = file_held.as_fd();
            assert!(!has_acl(&file) && !holds_acl(held));
            rustix::fs::setxattr(&file, ACL, &acl, rustix::fs::XattrFlags::empty()).unwrap();
            let mode = file.metadata().unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o640);
            assert!(has_acl(&file) && holds_acl(held));
        }
    }
}
