// Project:   hyperi-agent
// File:      crates/agent-core/src/secret_files/way.rs
// Purpose:   Opens a folder a step at a time, so nobody else decides where the agent ends up
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Opens a folder a step at a time, so nobody else decides where the agent ends up.
//!
//! The mount table is asked before each step, as a touch of a dead share never comes back.

use std::ffi::{OsStr, OsString};
use std::io;
use std::os::fd::OwnedFd;
use std::os::unix::ffi::{OsStrExt as _, OsStringExt as _};
use std::path::{Component, Path, PathBuf};

use rustix::fs::{AtFlags, FileType, Mode, OFlags, Stat, fstat, open, openat, readlinkat, statat};
use rustix::io::Errno;

use super::is_system;
use crate::host::Mount;

/// Opens a folder to list it, and never through a link.
pub const FOLDER: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);

/// The most links followed on one way, as Linux has it.
const MOST_LINKS: usize = 40;

/// The filesystems whose data is on this host.
const LOCAL: [&str; 17] = [
    "apfs", "bcachefs", "btrfs", "ecryptfs", "exfat", "ext2", "ext3", "ext4", "f2fs", "hfs", "jfs",
    "overlay", "reiserfs", "tmpfs", "ufs", "xfs", "zfs",
];

/// The system whose folders are opened.
#[derive(Debug)]
pub struct System {
    /// Where it is on this host: `/`, or where its disk is mounted.
    pub root: PathBuf,
    /// Its mount table, empty where there is none to ask.
    pub mounts: Vec<Mount>,
}

/// A folder on the way.
#[derive(Debug)]
pub struct Step {
    /// The folder, held open.
    pub fd: OwnedFd,
    /// What it was when it was opened.
    pub stat: Stat,
}

/// The way to a folder.
#[derive(Debug)]
pub struct Way {
    /// Each folder below the system's root but the last.
    pub above: Vec<Step>,
    /// The folder that was asked for.
    pub end: Step,
    /// Where that is on this host, with no link in it.
    pub path: PathBuf,
}

impl Way {
    /// What tells its folder from every other.
    #[must_use]
    pub const fn id(&self) -> (u64, u64) {
        let stat = &self.end.stat;
        (device(stat), stat.st_ino)
    }
}

#[allow(
    clippy::cast_sign_loss,
    clippy::unnecessary_cast,
    reason = "the type differs by system, and it is only compared"
)]
/// The disk that `stat` is from.
pub const fn device(stat: &Stat) -> u64 {
    stat.st_dev as u64
}

impl System {
    /// Opens the folder that `place` names on this system, or gives None where there is none.
    ///
    /// # Errors
    ///
    /// Why it isn't opened, as a record says it.
    pub fn open(&self, place: &Path) -> Result<Option<Way>, &'static str> {
        match self.follow(place)? {
            Some((_, inside)) if is_system(&inside) => Err("system_folder"),
            opened => Ok(opened.map(|(way, _)| way)),
        }
    }

    /// Opens a folder that may be the system's own, and says where that is on it.
    ///
    /// # Errors
    ///
    /// Why it isn't opened, as a record says it.
    pub fn follow(&self, place: &Path) -> Result<Option<(Way, PathBuf)>, &'static str> {
        let unread = |_: Errno| "unread";
        let top = FOLDER.difference(OFlags::NOFOLLOW);
        let top = open(&self.root, top, Mode::empty()).map_err(unread)?;
        let top_stat = fstat(&top).map_err(unread)?;
        let mut steps: Vec<Step> = Vec::new();
        let mut inside = PathBuf::from("/");
        let mut names = Vec::new();
        push(&mut names, place);
        let mut links = 0;
        while let Some(name) = names.pop() {
            if name == ".." {
                steps.pop();
                inside.pop();
                continue;
            }
            let next = inside.join(&name);
            if !self.is_local(&next) {
                return Err("not_a_local_disk");
            }
            let last = steps.last().map(|step| (&step.fd, &step.stat));
            let (at, holder) = last.unwrap_or((&top, &top_stat));
            let stat = match statat(at, &name, AtFlags::SYMLINK_NOFOLLOW) {
                Ok(stat) => stat,
                Err(Errno::NOENT | Errno::NOTDIR) => return Ok(None),
                Err(e) => return Err(unread(e)),
            };
            match FileType::from_raw_mode(stat.st_mode) {
                FileType::Directory => {}
                FileType::Symlink => {
                    links += 1;
                    // Whoever can change its folder could swap it before it is read.
                    if !is_ours(stat.st_uid) || !is_kept(holder) {
                        return Err("link");
                    }
                    if links > MOST_LINKS {
                        return Err("unread");
                    }
                    let to = readlinkat(at, &name, Vec::new()).map_err(unread)?;
                    let to = PathBuf::from(OsStr::from_bytes(to.to_bytes()));
                    if to.is_absolute() {
                        steps.clear();
                        inside = "/".into();
                    }
                    push(&mut names, &to);
                    continue;
                }
                _ => return Ok(None),
            }
            let fd = openat(at, &name, FOLDER, Mode::empty()).map_err(unread)?;
            let stat = fstat(&fd).map_err(unread)?;
            steps.push(Step { fd, stat });
            inside = next;
        }
        let end = steps.pop().ok_or("system_folder")?;
        let way = Way {
            above: steps,
            end,
            path: self.on_host(&inside),
        };
        Ok(Some((way, inside)))
    }

    /// Where this host has the system's own `path`.
    #[must_use]
    pub fn on_host(&self, path: &Path) -> PathBuf {
        self.root.join(path.strip_prefix("/").unwrap_or(path))
    }

    /// Whether `path` is on a filesystem whose data is on this host. With no mount table it counts.
    #[must_use]
    pub fn is_local(&self, path: &Path) -> bool {
        let on = (self.mounts.iter()).filter(|one| path.starts_with(&one.mountpoint));
        // The last of two at one place is the one on top.
        let on = on.max_by_key(|one| one.mountpoint.len());
        on.is_none_or(|one| LOCAL.contains(&&*one.fs_type))
    }

    /// The names in the folder `place`, none where it isn't there.
    ///
    /// # Errors
    ///
    /// Why it isn't read, as a record says it.
    pub fn names(&self, place: &Path) -> Result<Vec<OsString>, &'static str> {
        let Some(way) = self.open(place)? else {
            return Ok(Vec::new());
        };
        let names = names_in(&way.end.fd).map(|name| name.map(OsString::from_vec));
        names.collect::<io::Result<_>>().map_err(|_| "unread")
    }
}

/// The names in the folder that `fd` holds, but for its own and the one above. An error is the
/// last of them.
pub fn names_in(fd: &OwnedFd) -> impl Iterator<Item = io::Result<Vec<u8>>> {
    let (entries, failed) = match rustix::fs::Dir::read_from(fd) {
        Ok(entries) => (Some(entries), None),
        Err(e) => (None, Some(e)),
    };
    let mut has_failed = false;
    (entries.into_iter().flatten())
        .chain(failed.map(Err))
        .take_while(move |entry| !std::mem::replace(&mut has_failed, entry.is_err()))
        .map(|entry| Ok(entry?.file_name().to_bytes().to_vec()))
        .filter(|name| !matches!(name.as_deref(), Ok(b"." | b"..")))
}

/// Whether a link that `uid` owns may be followed: nobody but root and the agent can have made it.
fn is_ours(uid: u32) -> bool {
    uid == 0 || uid == rustix::process::geteuid().as_raw()
}

/// Whether nobody but root and the agent can take a name out of the folder that `stat` is of.
fn is_kept(stat: &Stat) -> bool {
    const OTHERS_WRITE: u32 = 0o022;
    const STICKY: u32 = 0o1000;
    let mode = mode(stat);
    is_ours(stat.st_uid) && (mode & OTHERS_WRITE == 0 || mode & STICKY != 0)
}

/// The type and rights that `stat` has.
#[allow(clippy::useless_conversion, reason = "macOS has 16 bits here")]
pub fn mode(stat: &Stat) -> u32 {
    u32::from(stat.st_mode)
}

/// Puts the names in `path` on `names`, the first of them last.
fn push(names: &mut Vec<OsString>, path: &Path) {
    let parts = path.components().rev();
    names.extend(parts.filter_map(|part| match part {
        Component::Normal(name) => Some(name.to_owned()),
        Component::ParentDir => Some("..".into()),
        _ => None,
    }));
}

#[cfg(test)]
pub(super) fn mount(at: &str, fs_type: &str) -> Mount {
    Mount {
        id: at.into(),
        device: "d".into(),
        mountpoint: at.into(),
        path: at.into(),
        fs_type: fs_type.into(),
        read_only: false,
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::{PermissionsExt as _, symlink};

    use super::*;

    #[test]
    fn a_folder_is_opened_through_our_links_and_never_onto_a_share_or_out_of_the_root() {
        rustix::process::umask(Mode::from_raw_mode(0o022));
        let dir = tempfile::tempdir_in("/tmp").unwrap();
        let root = dir.path().canonicalize().unwrap();
        for folder in ["home/ann/app", "data/bob", "usr/games", "nfs/cat", "open"] {
            std::fs::create_dir_all(root.join(folder)).unwrap();
        }
        std::fs::write(root.join("home/file"), "").unwrap();
        for (to, at) in [
            ("/data/bob", "home/bob"),
            ("../../../data", "home/ann/data"),
            ("/nfs/cat", "home/cat"),
            ("/usr/games", "home/games"),
            ("round", "home/round"),
            ("/data/bob", "open/bob"),
        ] {
            symlink(to, root.join(at)).unwrap();
        }
        // Others in its group could put a link of their own there.
        let shared = std::fs::Permissions::from_mode(0o775);
        std::fs::set_permissions(root.join("open"), shared).unwrap();
        let system = System {
            root: root.clone(),
            mounts: vec![mount("/", "ext4"), mount("/nfs", "nfs4")],
        };
        for (place, want) in [
            ("/home/ann", Ok(Some("home/ann"))),
            ("/home/bob", Ok(Some("data/bob"))),
            // `..` stops at the system's own root.
            ("/home/ann/data/bob", Ok(Some("data/bob"))),
            ("/../../home/ann/./app/..", Ok(Some("home/ann"))),
            ("/home/none", Ok(None)),
            ("/home/file", Ok(None)),
            ("/home/file/below", Ok(None)),
            ("/home/cat", Err("not_a_local_disk")),
            ("/nfs/none", Err("not_a_local_disk")),
            ("/home/games", Err("system_folder")),
            ("/", Err("system_folder")),
            ("/home/round", Err("unread")),
            ("/open/bob", Err("link")),
        ] {
            let got = system.open(Path::new(place));
            let got = got.map(|way| way.map(|way| (way.above.len(), way.path)));
            let want = want
                .map(|path| path.map(|path: &str| (path.split('/').count() - 1, root.join(path))));
            assert_eq!(got, want, "{place}");
        }
        assert!(!is_ours(u32::MAX), "another account's link");
    }
}
