// Project:   hyperi-agent
// File:      crates/agent-core/src/secret_files/look.rs
// Purpose:   Looks through one home for files with tokens in them
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Looks through one home for files with tokens in them.
//!
//! The agent reads as root what a home's owner can change, so every folder and file is opened by
//! handle from the one above it, never through a link. No text of a file leaves this module.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{CStr, CString, OsStr};
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;
use std::rc::Rc;
use std::time::{Duration, Instant};

use super::way::{FOLDER, Way, device, names_in};
use super::{Left, Place, Readers, names};
use crate::scrub::TokenFinder;
use rustix::fs::{AtFlags, FileType, Mode, OFlags, Stat, fstat, openat, statat};
use rustix::io::Errno;

/// The most of one file that is read.
const MOST_READ: u64 = 1024 * 1024;

/// A file with a token in it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Found {
    /// Where the file is.
    pub path: PathBuf,
    /// Which sort of place that is.
    pub place: Place,
    /// The rule that knew the token, or the login file's own name, such as `aws-login`.
    pub rule: &'static str,
    /// Who can read the file.
    pub readers: Readers,
    /// The account that owns it.
    pub owner: u32,
}

/// An account and the groups it is in.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Account {
    /// Its number.
    pub uid: u32,
    /// Its groups, the primary one included.
    pub groups: Vec<u32>,
}

/// What one home may cost.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// The time it may take.
    pub time: Duration,
    /// The names looked at.
    pub entries: usize,
    /// How far below the home a project file is looked for.
    pub depth: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            time: Duration::from_secs(20),
            entries: 20_000,
            depth: 6,
        }
    }
}

/// Which files of a home are looked at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Part {
    /// The ones tools and shells keep at a known path.
    Known,
    /// Project files, wherever they are.
    Projects,
}

/// Looks through homes for files with tokens in them.
pub struct Looker<'a> {
    /// Finds tokens in text.
    pub finder: &'a mut TokenFinder,
    /// The accounts of the host, which decide who `others` are.
    pub accounts: &'a [Account],
    /// Whether an access list has a say in who reads a file, or gets past a folder where the
    /// second one says it is one.
    pub grants: &'a dyn Fn(BorrowedFd<'_>, bool) -> bool,
    /// The folders a look never touches, and why, such as another filesystem's mount point.
    pub closed: &'a BTreeMap<PathBuf, &'static str>,
    /// What each home may cost.
    pub limits: Limits,
}

/// Whether an account gets as far as a folder or a file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Gets {
    No,
    /// An access list decides, which is not worked out.
    Maybe,
    Yes,
}

/// How far each account got, by its place in the list, with one more for an account in no group.
type Reach = Box<[Gets]>;

const SEARCH: u32 = 1;
const READ: u32 = 4;

struct Folder {
    fd: OwnedFd,
    path: PathBuf,
    reach: Reach,
    in_repo: bool,
}

/// One look through one home.
struct Look<'l, 'a> {
    looker: &'l mut Looker<'a>,
    /// The home's owner. None for a site's own folder, whose files each have their own.
    uid: Option<u32>,
    device: u64,
    until: Instant,
    entries: usize,
    left: Left,
    found: &'l mut dyn FnMut(Found),
}

#[cfg(not(target_os = "linux"))]
const PLAIN_NOFOLLOW: OFlags = PLAIN.union(OFlags::NOFOLLOW);
const PLAIN: OFlags = OFlags::RDONLY
    .union(OFlags::NONBLOCK)
    .union(OFlags::NOCTTY)
    .union(OFlags::CLOEXEC);

impl Looker<'_> {
    /// Gives `found` each file in `part` of the home at the end of `way` with a token in it, and
    /// says what was left out. `is_shared` is for a folder that belongs to nobody in particular.
    pub fn look(
        &mut self,
        way: Way,
        is_shared: bool,
        part: Part,
        found: &mut dyn FnMut(Found),
    ) -> Left {
        let Way { above, end, path } = way;
        let mut reach: Reach = vec![Gets::Yes; self.accounts.len() + 1].into();
        let mut in_repo = false;
        for step in above.iter().chain([&end]) {
            let has_list = (self.grants)(step.fd.as_fd(), true);
            reach = self.step(&reach, &step.stat, SEARCH, has_list);
            in_repo |= has_git(&step.fd);
        }
        let top = Rc::new(Folder {
            reach,
            in_repo,
            fd: end.fd,
            path,
        });
        let mut look = Look {
            uid: (!is_shared).then_some(end.stat.st_uid),
            device: device(&end.stat),
            until: Instant::now() + self.limits.time,
            entries: self.limits.entries,
            left: Left::default(),
            looker: self,
            found,
        };
        match part {
            Part::Known => {
                look.known(&top);
                look.keys(&top);
            }
            Part::Projects => look.walk(&top, 0),
        }
        look.left
    }

    /// Who but `owner` and root got as far as `reach`.
    fn readers(&self, reach: &Reach, owner: u32) -> Readers {
        let uids = self.accounts.iter().map(|account| Some(account.uid));
        let others = (reach.iter().zip(uids.chain(std::iter::once(None))))
            .filter(|(_, uid)| *uid != Some(owner) && *uid != Some(0));
        match others.map(|(gets, _)| *gets).max() {
            Some(Gets::Yes) => Readers::Others,
            Some(Gets::Maybe) => Readers::Unknown,
            Some(Gets::No) | None => Readers::Owner,
        }
    }

    /// How far each account of `reach` gets once it needs `right` to what `stat` is of.
    fn step(&self, reach: &Reach, stat: &Stat, right: u32, has_list: bool) -> Reach {
        let mode = mode(stat);
        let nobody = Account {
            uid: u32::MAX,
            groups: Vec::new(),
        };
        let accounts = self.accounts.iter().chain(std::iter::once(&nobody));
        let step = |(before, account): (&Gets, &Account)| {
            let is_owner = account.uid == stat.st_uid;
            let is_member = !is_owner && account.groups.contains(&stat.st_gid);
            let bits = if is_owner {
                mode >> 6
            } else if is_member {
                mode >> 3
            } else {
                mode
            };
            let is_let = bits & right != 0;
            // Beside a list on Linux the group's bits are the widest it allows anyone, and the
            // owner's and everybody's still hold.
            let holds = cfg!(target_os = "linux") && (is_owner || (is_let && !is_member));
            let gets = match (has_list && !holds, is_let) {
                (true, _) => Gets::Maybe,
                (false, true) => Gets::Yes,
                (false, false) => Gets::No,
            };
            gets.min(*before)
        };
        reach.iter().zip(accounts).map(step).collect()
    }
}

impl Look<'_, '_> {
    fn pass(&mut self, why: &str) {
        *self.left.passed.entry(why.to_owned()).or_default() += 1;
    }

    /// Whether there is time and room for one more name.
    fn may_go_on(&mut self) -> bool {
        if self.entries == 0 || Instant::now() >= self.until {
            self.left.is_cut = true;
            return false;
        }
        self.entries -= 1;
        true
    }

    /// The tools' own files, each reached a folder at a time.
    fn known(&mut self, home: &Rc<Folder>) {
        // Each folder is opened once, by its path below the home.
        let mut opened: BTreeMap<&str, Option<Rc<Folder>>> = BTreeMap::new();
        for file in names::KNOWN {
            if !self.may_go_on() {
                return;
            }
            let (folders, name) = file.path.rsplit_once('/').unwrap_or(("", file.path));
            let ends = folders.match_indices('/').map(|(at, _)| at);
            let ends = ends.chain((!folders.is_empty()).then_some(folders.len()));
            let mut paths = ends.map(|end| &folders[..end]);
            let at = paths.try_fold(Rc::clone(home), |above, path| {
                let below = opened.entry(path).or_insert_with(|| {
                    let name = path.rsplit('/').next().unwrap_or_default();
                    let name = CString::new(name).unwrap_or_default();
                    self.folder(&above, &name).map(Rc::new)
                });
                below.clone()
            });
            if let Some(at) = at {
                let name = CString::new(name).unwrap_or_default();
                self.file(&at, &name, file.look, file.place);
            }
        }
    }

    /// The private keys in `.ssh` that open with no passphrase.
    fn keys(&mut self, home: &Folder) {
        let Some(ssh) = self.folder(home, c".ssh") else {
            return;
        };
        for name in self.list(&ssh) {
            if !self.may_go_on() {
                return;
            }
            self.file(&ssh, &name, names::Look::Key, Place::Login);
        }
    }

    /// Project files in `folder` and up to the limit below it.
    fn walk(&mut self, folder: &Folder, depth: usize) {
        let place = if folder.in_repo {
            Place::Repo
        } else {
            Place::Folder
        };
        let mut below = Vec::new();
        for name in self.list(folder) {
            if !self.may_go_on() {
                return;
            }
            let text = name.to_string_lossy();
            if self.is_closed(folder, &name) {
                continue;
            }
            if names::is_project_file(&text) {
                self.file(folder, &name, names::Look::Start, place);
            } else if statat(&folder.fd, &*name, AtFlags::SYMLINK_NOFOLLOW)
                .is_ok_and(|stat| FileType::from_raw_mode(stat.st_mode) == FileType::Directory)
            {
                if text.starts_with('.') {
                    self.pass("hidden");
                } else if !names::is_skipped(&text, depth) {
                    below.push(name);
                }
            }
        }
        for name in below {
            if depth >= self.looker.limits.depth {
                self.pass("too_deep");
            } else if let Some(next) = self.folder(folder, &name) {
                self.walk(&next, depth + 1);
            }
            if self.left.is_cut {
                return;
            }
        }
    }

    /// The names in `folder`, one more at most than there is room to look at.
    fn list(&mut self, folder: &Folder) -> Vec<CString> {
        let mut names = Vec::new();
        for name in names_in(&folder.fd).take(self.entries.saturating_add(1)) {
            let Ok(name) = name else {
                self.pass("unread");
                break;
            };
            names.extend(CString::new(name));
        }
        names
    }

    /// The folder `name` in `at`, or None for one that isn't there or isn't the home's own.
    fn folder(&mut self, at: &Folder, name: &CStr) -> Option<Folder> {
        if self.is_closed(at, name) {
            return None;
        }
        let fd = match openat(&at.fd, name, FOLDER, Mode::empty()) {
            Ok(fd) => fd,
            Err(Errno::NOENT) => return None,
            Err(e) => {
                // A link where a folder was wanted gives either of these, by system.
                let is_link = matches!(e, Errno::LOOP | Errno::NOTDIR);
                self.pass(if is_link { "link" } else { "unread" });
                return None;
            }
        };
        let stat = fstat(&fd).ok()?;
        if !self.is_own(&stat) {
            return None;
        }
        let path = at.path.join(OsStr::from_bytes(name.to_bytes()));
        let has_list = (self.looker.grants)(fd.as_fd(), true);
        let reach = self.looker.step(&at.reach, &stat, SEARCH, has_list);
        let in_repo = at.in_repo || has_git(&fd);
        Some(Folder {
            fd,
            path,
            reach,
            in_repo,
        })
    }

    /// Whether `name` is not to be touched, as a dead mount would hold the look.
    fn is_closed(&mut self, at: &Folder, name: &CStr) -> bool {
        let path = at.path.join(OsStr::from_bytes(name.to_bytes()));
        let why = self.looker.closed.get(&path).copied();
        if let Some(why) = why {
            self.pass(why);
        }
        why.is_some()
    }

    /// Whether what `stat` describes is on the home's disk and its owner's.
    fn is_own(&mut self, stat: &Stat) -> bool {
        let why = if device(stat) != self.device {
            "other_disk"
        } else if self.uid.is_some_and(|uid| uid != stat.st_uid) {
            "other_owner"
        } else {
            return true;
        };
        self.pass(why);
        false
    }

    /// Looks at the file `name` in `at`, and tells of each token in it.
    fn file(&mut self, at: &Folder, name: &CStr, look: names::Look, place: Place) {
        let Ok(stat) = statat(&at.fd, name, AtFlags::SYMLINK_NOFOLLOW) else {
            return;
        };
        match FileType::from_raw_mode(stat.st_mode) {
            FileType::RegularFile => {}
            FileType::Symlink => return self.pass("link"),
            _ => return,
        }
        if !self.is_own(&stat) || stat.st_size == 0 {
            return;
        }
        if stat.st_nlink > 1 {
            return self.pass("many_links");
        }
        let Some(mut file) = open_same(&at.fd, name, &stat) else {
            return self.pass("unread");
        };
        let rules = match look {
            names::Look::Named(rule) => BTreeSet::from([rule]),
            names::Look::Key => match read(&mut file, false) {
                Ok(text) if names::is_open_key(&text) => BTreeSet::from(["ssh-key-no-passphrase"]),
                Ok(_) => return,
                Err(_) => return self.pass("unread"),
            },
            names::Look::Start | names::Look::End => {
                let Ok(mut text) = read(&mut file, matches!(look, names::Look::End)) else {
                    return self.pass("unread");
                };
                names::add_decoded(name.to_bytes(), &mut text);
                self.looker.finder.rules(&text)
            }
        };
        let path = at.path.join(OsStr::from_bytes(name.to_bytes()));
        let has_list = (self.looker.grants)(file.as_fd(), false);
        let reach = self.looker.step(&at.reach, &stat, READ, has_list);
        let readers = self.looker.readers(&reach, stat.st_uid);
        for rule in rules {
            (self.found)(Found {
                path: path.clone(),
                place,
                rule,
                readers,
                owner: stat.st_uid,
            });
        }
    }
}

/// Whether the folder that `fd` holds is the top of a git repository.
fn has_git(fd: &OwnedFd) -> bool {
    statat(fd, c".git", AtFlags::SYMLINK_NOFOLLOW).is_ok()
}

/// `file`'s text, up to the most that is read, from its start or up to its end.
fn read(file: &mut File, from_end: bool) -> io::Result<Vec<u8>> {
    if from_end {
        let size = file.metadata()?.len();
        file.seek(SeekFrom::Start(size.saturating_sub(MOST_READ)))?;
    }
    let mut text = Vec::new();
    file.take(MOST_READ).read_to_end(&mut text)?;
    Ok(text)
}

/// Opens `name` in `at` where it is still the file `stat` was taken from.
///
/// On Linux the first handle can't act on a device, so a swap for one opens nothing. Elsewhere a
/// swap between the two looks can have a device opened, and it is closed unread.
fn open_same(at: &OwnedFd, name: &CStr, stat: &Stat) -> Option<File> {
    #[cfg(target_os = "linux")]
    let opened = {
        use std::os::fd::AsRawFd as _;

        let held = OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let held = openat(at, name, held, Mode::empty()).ok()?;
        is_same(&fstat(&held).ok()?, stat).then_some(())?;
        let held = format!("/proc/self/fd/{}", held.as_raw_fd());
        rustix::fs::open(held, PLAIN, Mode::empty()).ok()?
    };
    #[cfg(not(target_os = "linux"))]
    let opened = openat(at, name, PLAIN_NOFOLLOW, Mode::empty()).ok()?;
    is_same(&fstat(&opened).ok()?, stat).then(|| File::from(opened))
}

fn is_same(one: &Stat, other: &Stat) -> bool {
    (one.st_dev, one.st_ino) == (other.st_dev, other.st_ino)
        && FileType::from_raw_mode(one.st_mode) == FileType::RegularFile
}

#[allow(clippy::useless_conversion, reason = "macOS has 16 bits here")]
fn mode(stat: &Stat) -> u32 {
    u32::from(stat.st_mode)
}

#[cfg(test)]
mod tests;
