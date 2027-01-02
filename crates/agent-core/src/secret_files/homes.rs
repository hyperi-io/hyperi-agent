// Project:   hyperi-agent
// File:      crates/agent-core/src/secret_files/homes.rs
// Purpose:   Finds the homes on a host and the accounts that could read them
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Finds the homes on a host and the accounts that could read them.
//!
//! It goes by names and touches no home, as one on a dead disk would hold it. `/etc/passwd` and
//! `/etc/group` are read as files, so no directory server is asked.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::Read as _;
use std::path::{Component, Path, PathBuf};

use rustix::fs::{AtFlags, FileType, Mode, OFlags, Stat, fstat, openat, statat};
use rustix::io::Errno;

use super::look::Account;
use super::way::System;
use super::{TOO_LARGE, is_system};

/// The most of `/etc/passwd` or `/etc/group` that is read.
const MOST_READ: u64 = 4 * 1024 * 1024;

/// The group every person's account is in on macOS, which `/etc/group` doesn't list.
const STAFF: u32 = 20;

/// A folder to look through.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Home {
    /// Where its system has it, links and all. Always text.
    pub place: PathBuf,
    /// An account's, so tools keep their logins in it.
    pub has_logins: bool,
    /// One the site names or everybody shares, so a file in it may be anybody's.
    pub is_shared: bool,
}

/// What there is to look through.
#[derive(Debug, Default)]
pub struct Homes {
    /// The folders to look through.
    pub all: Vec<Home>,
    /// Those that are not looked through, and why.
    pub passed: Vec<(PathBuf, &'static str)>,
    /// The lists of accounts that are not read whole, and why.
    pub unlisted: Vec<(PathBuf, &'static str)>,
    /// Who could read them.
    pub people: People,
}

/// The accounts of a system.
#[derive(Debug, Default)]
pub struct People {
    /// Every account known here.
    pub accounts: Vec<Account>,
    /// The groups whose members are known.
    pub listed: BTreeSet<u32>,
    names: BTreeMap<u32, String>,
    /// The groups `/etc/group` lists each name in.
    groups: BTreeMap<String, Vec<u32>>,
}

/// A line of `/etc/passwd`.
struct Listed {
    name: String,
    uid: u32,
    gid: u32,
    home: PathBuf,
    can_log_in: bool,
}

impl Homes {
    /// The homes of `system`, and the site's own `folders`.
    #[must_use]
    pub fn find(system: &System, folders: &[PathBuf]) -> Self {
        let mut me = Self::default();
        let listed = me.people.read(system, &mut me.unlisted);
        let mut seen = BTreeSet::new();
        for (place, has_logins) in me.places(system, &listed, folders) {
            // A service's home is often `/` or a system folder.
            if is_system(&place) || !seen.insert(place.clone()) {
                continue;
            }
            let is_shared = !has_logins || folders.contains(&place);
            if !is_shared && is_too_high(&place) {
                me.passed.push((place, "right_under_root"));
            } else if place.to_str().is_none() {
                me.passed.push((place, "odd_name"));
            } else if system.is_local(&place) {
                me.all.push(Home {
                    place,
                    has_logins,
                    is_shared,
                });
            } else {
                me.passed.push((place, "not_a_local_disk"));
            }
        }
        me
    }

    /// Every place a home may be on `system`, then `folders`, each with whether it is an
    /// account's.
    fn places(
        &mut self,
        system: &System,
        listed: &[Listed],
        folders: &[PathBuf],
    ) -> Vec<(PathBuf, bool)> {
        let is_mac = cfg!(target_os = "macos");
        let base = Path::new(if is_mac { "/Users" } else { "/home" });
        let names = system.names(base).unwrap_or_else(|why| {
            self.passed.push((base.to_owned(), why));
            Vec::new()
        });
        let names = names
            .into_iter()
            .filter(|name| !name.as_encoded_bytes().starts_with(b".") && name != "lost+found");
        let mut places: Vec<_> = names
            .map(|name| (base.join(&name), !is_mac || name != "Shared"))
            .collect();
        places.sort();
        let roots = if is_mac { "/var/root" } else { "/root" };
        places.push((roots.into(), true));
        let homes = listed.iter().filter(|one| one.can_log_in);
        places.extend(homes.map(|one| (one.home.clone(), true)));
        places.extend(folders.iter().map(|folder| (folder.clone(), false)));
        places
    }
}

impl People {
    /// Reads the accounts of `system`, and gives the lines they came from. A file that isn't read
    /// whole goes in `unlisted`.
    fn read(
        &mut self,
        system: &System,
        unlisted: &mut Vec<(PathBuf, &'static str)>,
    ) -> Vec<Listed> {
        let [accounts, groups] = ["passwd", "group"].map(|name| {
            let (text, why) = text(system, name).unwrap_or_else(|why| (String::new(), Some(why)));
            unlisted.extend(why.map(|why| (Path::new("/etc").join(name), why)));
            text
        });
        let listed: Vec<Listed> = accounts.lines().filter_map(listed).collect();
        self.listed
            .extend(cfg!(target_os = "macos").then_some(STAFF));
        for line in groups.lines() {
            let mut fields = line.split(':').skip(2);
            let gid = fields.next().and_then(|gid| gid.parse().ok());
            let (Some(gid), Some(names)) = (gid, fields.next()) else {
                continue;
            };
            self.listed.insert(gid);
            for name in names.trim().split(',').filter(|name| !name.is_empty()) {
                self.groups.entry(name.to_owned()).or_default().push(gid);
            }
        }
        // A group may be the main one of an account that isn't known.
        if unlisted.iter().any(|(path, _)| path.ends_with("passwd")) {
            self.listed.clear();
        }
        for one in &listed {
            self.add(one.uid, one.gid, &one.name);
        }
        listed
    }

    fn add(&mut self, uid: u32, gid: u32, name: &str) {
        let more = self.groups.get(name).into_iter().flatten().copied();
        let groups = std::iter::once(gid).chain(more).collect();
        self.accounts.push(Account { uid, groups });
        self.names.entry(uid).or_insert_with(|| name.to_owned());
    }

    /// Adds the owner of `home`, which is at `path`, where nothing lists that account: a
    /// directory's accounts and a Mac's people are in no file.
    pub fn add_owner(&mut self, path: &Path, home: &Stat) {
        let uid = home.st_uid;
        if self.names.contains_key(&uid) {
            return;
        }
        // `/etc/group` goes by name, and most homes are called what their owner is.
        let name = path.file_name().unwrap_or_default().to_string_lossy();
        let more = self.groups.get(&*name).into_iter().flatten();
        if let Some(known) = self.accounts.iter_mut().find(|one| one.uid == uid) {
            known.groups.extend(more);
            return;
        }
        let staff = cfg!(target_os = "macos").then_some(&STAFF);
        let groups = std::iter::once(&home.st_gid).chain(staff).chain(more);
        let groups = groups.copied().collect();
        self.accounts.push(Account { uid, groups });
    }

    /// What `/etc/passwd` calls `uid`, or its number, as a folder's name may say anything.
    #[must_use]
    pub fn name(&self, uid: u32) -> String {
        let name = self.names.get(&uid).cloned();
        name.unwrap_or_else(|| uid.to_string())
    }
}

fn listed(line: &str) -> Option<Listed> {
    let fields: Vec<&str> = line.split(':').collect();
    let [name, _, uid, gid, _, home, shell] = fields[..] else {
        return None;
    };
    let shell = shell.trim();
    let closed = ["nologin", "false", "sync", "shutdown", "halt"];
    Some(Listed {
        name: name.to_owned(),
        uid: uid.parse().ok()?,
        gid: gid.parse().ok()?,
        home: home.into(),
        can_log_in: !closed.contains(&shell.rsplit('/').next().unwrap_or_default()),
    })
}

/// The text of `name` in the `/etc` of `system`, or nothing where it has none, and why that isn't
/// all of it.
fn text(system: &System, name: &str) -> Result<(String, Option<&'static str>), &'static str> {
    let Some((etc, inside)) = system.follow(Path::new("/etc"))? else {
        return Ok((String::new(), None));
    };
    if !system.is_local(&inside.join(name)) {
        return Err("not_a_local_disk");
    }
    let is_file = |stat: Stat| match FileType::from_raw_mode(stat.st_mode) {
        FileType::RegularFile => Ok(()),
        FileType::Symlink => Err("link"),
        _ => Err("unread"),
    };
    // Opening a device can set it off, so the type comes first.
    match statat(&etc.end.fd, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(stat) => is_file(stat)?,
        Err(Errno::NOENT) => return Ok((String::new(), None)),
        Err(_) => return Err("unread"),
    }
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
    let file = openat(&etc.end.fd, name, flags, Mode::empty()).map_err(|_| "unread")?;
    is_file(fstat(&file).map_err(|_| "unread")?)?;
    let mut bytes = Vec::new();
    let read = File::from(file).take(MOST_READ + 1).read_to_end(&mut bytes);
    let is_cut = read.map_err(|_| "unread")? as u64 > MOST_READ;
    if is_cut {
        // Half a line could name another home or group.
        let end = bytes.iter().rposition(|byte| *byte == b'\n');
        bytes.truncate(end.unwrap_or_default());
    }
    let text = String::from_utf8_lossy(&bytes).into_owned();
    Ok((text, is_cut.then_some(TOO_LARGE)))
}

/// Whether `path` is right under `/`, where only root's home is.
fn is_too_high(path: &Path) -> bool {
    let names = path.components();
    let names = names.filter(|part| matches!(part, Component::Normal(_)));
    names.count() < 2 && path != Path::new("/root")
}

#[cfg(test)]
mod tests {
    use std::os::unix::ffi::OsStrExt as _;

    use super::super::way::mount;
    use super::*;

    #[test]
    fn homes_come_from_the_accounts_and_the_folders_on_a_local_disk() {
        rustix::process::umask(Mode::from_raw_mode(0o022));
        let dir = tempfile::tempdir_in("/tmp").unwrap();
        let root = dir.path().canonicalize().unwrap();
        let is_mac = cfg!(target_os = "macos");
        let base = if is_mac { "/Users" } else { "/home" };
        let below = root.join(&base[1..]);
        for folder in ["bob", "ann", "nfs", ".hidden", "lost+found"] {
            std::fs::create_dir_all(below.join(folder)).unwrap();
        }
        // A Mac's disk takes no such name.
        let odd = below.join(std::ffi::OsStr::from_bytes(b"\xff"));
        let has_odd = std::fs::create_dir(odd).is_ok();
        std::fs::create_dir_all(root.join("etc")).unwrap();
        let admin = if is_mac { "/var/root" } else { "/root" };
        let passwd = format!(
            "root:x:0:0:root:{admin}:/bin/bash\n\
             ann:x:1001:1001::{base}/ann:/bin/bash\n\
             db:x:70:70::/srv/db:/bin/sh\n\
             app:x:71:71::/srv/app:/usr/sbin/nologin\n\
             games:x:5:60::/usr/games:/bin/sh\n\
             top:x:73:73::/srv:/bin/sh\n\
             bad line\n"
        );
        std::fs::write(root.join("etc/passwd"), passwd).unwrap();
        std::fs::write(root.join("etc/group"), "dev:x:50:ann,bob\nodd\n").unwrap();
        let nfs = format!("{base}/nfs");
        let mut system = System {
            root,
            mounts: vec![
                mount("/", "ext4"),
                mount(&nfs, "nfs4"),
                mount("/srv/far", "autofs"),
            ],
        };
        let (ann, bob) = (format!("{base}/ann"), format!("{base}/bob"));
        let folders = ["/work", "/srv/far", "/etc", &bob].map(PathBuf::from);
        let mut found = Homes::find(&system, &folders);
        let homes = found.all.iter();
        let homes: Vec<_> = homes
            .map(|home| {
                (
                    home.place.to_str().unwrap(),
                    home.has_logins,
                    home.is_shared,
                )
            })
            .collect();
        assert_eq!(
            homes,
            [
                (&*ann, true, false),
                (&bob, true, true),
                (admin, true, false),
                ("/srv/db", true, false),
                ("/work", false, true),
            ]
        );
        let mut far = vec![
            (PathBuf::from(&nfs), "not_a_local_disk"),
            ("/srv/far".into(), "not_a_local_disk"),
            ("/srv".into(), "right_under_root"),
        ];
        let odd = found.passed.iter().filter(|(_, why)| *why == "odd_name");
        assert_eq!(odd.count(), usize::from(has_odd));
        found.passed.retain(|(_, why)| *why != "odd_name");
        far.sort();
        found.passed.sort();
        assert_eq!(found.passed, far);

        // `/etc/passwd` doesn't know who owns bob's home, and `/etc/group` knows the name.
        let mut stat = rustix::fs::stat(&system.root).unwrap();
        (stat.st_uid, stat.st_gid) = (2002, 2002);
        found.people.add_owner(Path::new(&bob), &stat);
        found.people.add_owner(Path::new("/srv/other"), &stat);
        for uid in [1001, 2002] {
            let one = found.people.accounts.iter().find(|one| one.uid == uid);
            let groups = &one.unwrap().groups;
            assert!(groups.contains(&uid) && groups.contains(&50), "{groups:?}");
        }
        // The name of a folder is never given out as an account's.
        let names = [1001, 2002, 9].map(|uid| found.people.name(uid));
        assert_eq!(names, ["ann", "2002", "9"]);

        // One the site names is looked through, though an account has it as its home.
        let with_srv = Homes::find(&system, &["/srv".into()]);
        assert!(with_srv.passed.iter().all(|(place, _)| place != "/srv"));
        let srv = Home {
            place: "/srv".into(),
            has_logins: true,
            is_shared: true,
        };
        assert!(with_srv.all.contains(&srv));

        // A link or a folder in the place of a file isn't opened.
        let groups = system.root.join("etc/group");
        std::fs::remove_file(&groups).unwrap();
        for (is_link, want) in [(true, "link"), (false, "unread")] {
            if is_link {
                std::os::unix::fs::symlink("passwd", &groups).unwrap();
            } else {
                std::fs::remove_file(&groups).unwrap();
                std::fs::create_dir(&groups).unwrap();
            }
            let lost = Homes::find(&system, &[]).unlisted;
            assert_eq!(lost, [("/etc/group".into(), want)]);
        }
        std::fs::remove_dir(&groups).unwrap();

        // Too long a list still gives the accounts it starts with.
        let line = "eve:x:1005:1005::/srv/eve:/bin/sh\n";
        let spare = usize::try_from(MOST_READ).unwrap() - line.len();
        for (size, want) in [(spare, vec![]), (spare + 1, vec![TOO_LARGE])] {
            let text = format!("{line}{}", "#".repeat(size));
            std::fs::write(system.root.join("etc/passwd"), text).unwrap();
            let found = Homes::find(&system, &[]);
            let why: Vec<_> = found.unlisted.iter().map(|(_, why)| *why).collect();
            assert_eq!(why, want);
            assert_eq!(found.people.name(1005), "eve");
        }

        // A link in another system leads nowhere on this one.
        let etc = system.root.join("etc");
        std::fs::remove_dir_all(&etc).unwrap();
        std::os::unix::fs::symlink("/etc", &etc).unwrap();
        let lost = Homes::find(&system, &[]).unlisted;
        assert!(lost.contains(&("/etc/passwd".into(), "unread")), "{lost:?}");

        // The disk is the one `/etc` leads to.
        std::fs::remove_file(&etc).unwrap();
        std::fs::create_dir(system.root.join("conf")).unwrap();
        std::fs::write(system.root.join("conf/passwd"), line).unwrap();
        std::fs::write(system.root.join("conf/group"), "dev:x:50:\n").unwrap();
        std::os::unix::fs::symlink("/conf", &etc).unwrap();
        let found = Homes::find(&system, &[]);
        assert_eq!(found.unlisted, []);
        assert!(found.people.listed.contains(&50));
        system.mounts.push(mount("/conf/passwd", "nfs4"));
        let found = Homes::find(&system, &[]);
        assert_eq!(found.unlisted, [("/etc/passwd".into(), "not_a_local_disk")]);
        assert!(found.people.listed.is_empty());
    }
}
