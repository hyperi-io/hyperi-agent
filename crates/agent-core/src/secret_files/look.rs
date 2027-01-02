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
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::time::{Duration, Instant};

use super::way::{FOLDER, Way, device, mode, names_in};
use super::{Left, Place, Readers, names};
use crate::platform::Right;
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
    /// The groups whose members are known.
    pub listed: &'a BTreeSet<u32>,
    /// Whether an access list has a say in who has that right to a file or folder.
    pub grants: &'a dyn Fn(BorrowedFd<'_>, Right) -> bool,
    /// The folders a look never touches, and why, such as another filesystem's mount point.
    pub closed: &'a BTreeMap<PathBuf, &'static str>,
    /// What each home may cost.
    pub limits: Limits,
    /// When every look is over, whatever its limits.
    pub until: Option<Instant>,
    /// The device and inode of each file told of, and by which rule, as two looks may come to one
    /// file.
    pub counted: &'a mut BTreeSet<(u64, u64, &'static str)>,
}

/// Whether an account gets as far as a folder or a file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Gets {
    No,
    /// An access list decides, or a group with no known members.
    Maybe,
    Yes,
}

/// How far each account got, by its place in the list, then one in every group whose members
/// aren't known and one in no group.
type Reach = Box<[Gets]>;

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
    found: &'l mut dyn FnMut(Found) -> io::Result<()>,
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
    ///
    /// # Errors
    ///
    /// What `found` gave, which ends the look.
    pub fn look(
        &mut self,
        way: Way,
        is_shared: bool,
        part: Part,
        found: &mut dyn FnMut(Found) -> io::Result<()>,
    ) -> io::Result<Left> {
        let Way { above, end, path } = way;
        let mut reach: Reach = vec![Gets::Yes; self.accounts.len() + 2].into();
        for step in above.iter().chain([&end]) {
            let has_list = (self.grants)(step.fd.as_fd(), Right::Search);
            reach = self.step(&reach, &step.stat, Right::Search, has_list);
        }
        let steps = std::iter::once(&end).chain(above.iter().rev());
        let mut steps = steps.zip(path.ancestors());
        let in_repo = steps.any(|(step, at)| self.is_repo(&step.fd, at));
        let top = Rc::new(Folder {
            reach,
            in_repo,
            fd: end.fd,
            path,
        });
        let until = Instant::now() + self.limits.time;
        let mut look = Look {
            uid: (!is_shared).then_some(end.stat.st_uid),
            device: device(&end.stat),
            until: self.until.map_or(until, |all| all.min(until)),
            entries: self.limits.entries,
            left: Left::default(),
            looker: self,
            found,
        };
        match part {
            Part::Known => {
                look.known(&top)?;
                if !look.left.is_cut {
                    look.keys(&top)?;
                }
            }
            Part::Projects => look.walk(&top, 0)?,
        }
        Ok(look.left)
    }

    /// Who but `owner` and root got as far as `reach`.
    fn readers(&self, reach: &Reach, owner: u32) -> Readers {
        let uids = self.accounts.iter().map(|account| Some(account.uid));
        let others = (reach.iter().zip(uids.chain([None, None])))
            .filter(|(_, uid)| *uid != Some(owner) && *uid != Some(0));
        match others.map(|(gets, _)| *gets).max() {
            Some(Gets::Yes) => Readers::Others,
            Some(Gets::Maybe) => Readers::Unknown,
            Some(Gets::No) | None => Readers::Owner,
        }
    }

    /// Whether the folder at `path`, which `fd` holds, is the top of a git repository. A mount
    /// there counts and isn't touched, as a dead one would hold the look.
    fn is_repo(&self, fd: &OwnedFd, path: &Path) -> bool {
        self.closed.contains_key(&path.join(".git"))
            || statat(fd, c".git", AtFlags::SYMLINK_NOFOLLOW).is_ok()
    }

    /// How far each account of `reach` gets once it needs `right` to what `stat` is of.
    fn step(&self, reach: &Reach, stat: &Stat, right: Right, has_list: bool) -> Reach {
        let mode = mode(stat);
        let bit = match right {
            Right::Read => 4,
            Right::Search => 1,
        };
        let nobody = u32::MAX;
        let unknown = Some(stat.st_gid).filter(|gid| !self.listed.contains(gid));
        let extra = [unknown, None].map(|group| Account {
            uid: nobody,
            groups: group.into_iter().collect(),
        });
        let accounts = self.accounts.iter().chain(&extra);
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
            let is_let = bits & bit != 0;
            // Beside a list on Linux the owner's bits hold, and everybody's do for an account that
            // no entry can be for.
            let is_nobody = account.uid == nobody;
            let holds = cfg!(target_os = "linux") && (is_owner || is_nobody && !is_member);
            // A group whose members aren't known may have none but the owner.
            let gets = if has_list && !holds || is_let && is_nobody && is_member {
                Gets::Maybe
            } else if is_let {
                Gets::Yes
            } else {
                Gets::No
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

    fn has_time(&mut self) -> bool {
        let has_time = Instant::now() < self.until;
        self.left.is_cut |= !has_time;
        has_time
    }

    /// Whether there is time and room for one more name.
    fn may_go_on(&mut self) -> bool {
        if self.entries == 0 {
            self.left.is_cut = true;
        }
        if self.left.is_cut || !self.has_time() {
            return false;
        }
        self.entries -= 1;
        true
    }

    /// The tools' own files, each reached a folder at a time.
    fn known(&mut self, home: &Rc<Folder>) -> io::Result<()> {
        // Each folder is opened once, by its path below the home.
        let mut opened: BTreeMap<&str, Option<Rc<Folder>>> = BTreeMap::new();
        for file in names::KNOWN {
            if !self.may_go_on() {
                break;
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
                self.file(&at, &name, file.look, file.place)?;
            }
        }
        Ok(())
    }

    /// The private keys in `.ssh` that open with no passphrase.
    fn keys(&mut self, home: &Folder) -> io::Result<()> {
        let Some(ssh) = self.folder(home, c".ssh") else {
            return Ok(());
        };
        for name in self.list(&ssh) {
            if !self.may_go_on() {
                break;
            }
            self.file(&ssh, &name, names::Look::Key, Place::Login)?;
        }
        Ok(())
    }

    /// Project files in `folder` and up to the limit below it.
    fn walk(&mut self, folder: &Folder, depth: usize) -> io::Result<()> {
        let place = if folder.in_repo {
            Place::Repo
        } else {
            Place::Folder
        };
        let mut below = Vec::new();
        for name in self.list(folder) {
            if !self.may_go_on() {
                return Ok(());
            }
            let text = name.to_string_lossy();
            if names::is_project_file(&text) {
                self.file(folder, &name, names::Look::Start, place)?;
            } else if (self.stat(folder, &name))
                .is_some_and(|stat| FileType::from_raw_mode(stat.st_mode) == FileType::Directory)
            {
                if text.starts_with('.') {
                    self.pass("hidden");
                } else if !names::is_skipped(&text, depth) {
                    below.push(name);
                }
            }
        }
        for name in below {
            if self.left.is_cut || !self.has_time() {
                break;
            }
            if depth >= self.looker.limits.depth {
                self.pass("too_deep");
            } else if let Some(next) = self.folder(folder, &name) {
                self.walk(&next, depth + 1)?;
            }
        }
        Ok(())
    }

    /// The names in `folder`, one more at most than there is room to look at.
    fn list(&mut self, folder: &Folder) -> Vec<CString> {
        let mut names = Vec::new();
        let mut entries = names_in(&folder.fd).take(self.entries.saturating_add(1));
        while self.has_time()
            && let Some(name) = entries.next()
        {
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
        let Ok(stat) = fstat(&fd) else {
            self.pass("unread");
            return None;
        };
        if !self.is_own(&stat) {
            return None;
        }
        let path = at.path.join(OsStr::from_bytes(name.to_bytes()));
        let right = Right::Search;
        let has_list = (self.looker.grants)(fd.as_fd(), right);
        let reach = self.looker.step(&at.reach, &stat, right, has_list);
        let in_repo = at.in_repo || self.looker.is_repo(&fd, &path);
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

    /// What `name` in `at` is, or None for one that isn't there or can't be looked at.
    fn stat(&mut self, at: &Folder, name: &CStr) -> Option<Stat> {
        if self.is_closed(at, name) {
            return None;
        }
        match statat(&at.fd, name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(stat) => return Some(stat),
            Err(Errno::NOENT) => {}
            Err(_) => self.pass("unread"),
        }
        None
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
    fn file(
        &mut self,
        at: &Folder,
        name: &CStr,
        look: names::Look,
        place: Place,
    ) -> io::Result<()> {
        let Some((file, stat, mut rules)) = self.search(at, name, look) else {
            return Ok(());
        };
        let counted = &mut *self.looker.counted;
        rules.retain(|rule| counted.insert((device(&stat), stat.st_ino, rule)));
        if rules.is_empty() {
            return Ok(());
        }
        let path = at.path.join(OsStr::from_bytes(name.to_bytes()));
        let has_list = (self.looker.grants)(file.as_fd(), Right::Read);
        let reach = (self.looker).step(&at.reach, &stat, Right::Read, has_list);
        let readers = self.looker.readers(&reach, stat.st_uid);
        for rule in rules {
            (self.found)(Found {
                path: path.clone(),
                place,
                rule,
                readers,
                owner: stat.st_uid,
            })?;
        }
        Ok(())
    }

    /// The rules that know a token in the file `name` in `at`, or None for one that isn't read.
    fn search(
        &mut self,
        at: &Folder,
        name: &CStr,
        look: names::Look,
    ) -> Option<(File, Stat, BTreeSet<&'static str>)> {
        let stat = self.stat(at, name)?;
        let kind = FileType::from_raw_mode(stat.st_mode);
        if kind == FileType::Symlink {
            self.pass("link");
        }
        if kind != FileType::RegularFile || !self.is_own(&stat) || stat.st_size == 0 {
            return None;
        }
        if stat.st_nlink > 1 {
            self.pass("many_links");
            return None;
        }
        let opened = open_same(&at.fd, name, &stat).and_then(|mut file| {
            let text = match look {
                names::Look::Named(_) => Vec::new(),
                names::Look::Key | names::Look::Start => read(&mut file, false).ok()?,
                names::Look::End => read(&mut file, true).ok()?,
            };
            Some((file, text))
        });
        let Some((file, mut text)) = opened else {
            self.pass("unread");
            return None;
        };
        let rules = match look {
            names::Look::Named(rule) => [rule].into(),
            names::Look::Key if names::is_open_key(&text) => ["ssh-key-no-passphrase"].into(),
            names::Look::Key => BTreeSet::new(),
            names::Look::Start | names::Look::End => {
                names::add_decoded(name.to_bytes(), &mut text);
                self.looker.finder.rules(&text)
            }
        };
        Some((file, stat, rules))
    }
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

#[cfg(test)]
mod tests;
