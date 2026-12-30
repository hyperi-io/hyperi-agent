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
use std::io::Read as _;
use std::path::{Component, Path, PathBuf};

use rustix::fs::Stat;

use super::is_system;
use super::look::Account;
use super::way::System;

/// The most of `/etc/passwd` or `/etc/group` that is read.
const MOST_READ: u64 = 4 * 1024 * 1024;

/// The group every person's account is in on macOS, which `/etc/group` doesn't list.
const STAFF: u32 = 20;

/// A folder to look through.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Home {
    /// Where its system has it, links and all. Always text.
    pub place: PathBuf,
    /// One of the site's own, which belongs to nobody in particular.
    pub is_shared: bool,
}

/// What there is to look through.
#[derive(Debug, Default)]
pub struct Homes {
    /// The folders to look through.
    pub all: Vec<Home>,
    /// Those that are not looked through, and why.
    pub passed: Vec<(PathBuf, &'static str)>,
    /// Who could read them.
    pub people: People,
}

/// The accounts of a system.
#[derive(Debug, Default)]
pub struct People {
    /// Every account known here.
    pub accounts: Vec<Account>,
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
        let listed = me.people.read(system);
        let mut seen = BTreeSet::new();
        for (place, is_shared) in me.places(system, &listed, folders) {
            // A service's home is often `/` or a system folder.
            if is_system(&place) || (!is_shared && is_too_high(&place)) {
                continue;
            }
            if !seen.insert(place.clone()) {
                continue;
            }
            if place.to_str().is_none() {
                me.passed.push((place, "odd_name"));
            } else if system.is_local(&place) {
                me.all.push(Home { place, is_shared });
            } else {
                me.passed.push((place, "not_a_local_disk"));
            }
        }
        me
    }

    /// Every place a home may be on `system`, then `folders`, each with whether it belongs to
    /// nobody in particular.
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
            .filter(|name| !name.as_encoded_bytes().starts_with(b"."));
        let mut places: Vec<_> = names
            .map(|name| (base.join(&name), is_mac && name == "Shared"))
            .collect();
        places.sort();
        let roots = if is_mac { "/var/root" } else { "/root" };
        places.push((roots.into(), false));
        let homes = listed.iter().filter(|one| one.can_log_in);
        places.extend(homes.map(|one| (one.home.clone(), false)));
        places.extend(folders.iter().map(|folder| (folder.clone(), true)));
        places
    }
}

impl People {
    /// Reads the accounts of `system`, and gives the lines they came from.
    fn read(&mut self, system: &System) -> Vec<Listed> {
        let passwd = text(&system.on_host(Path::new("/etc/passwd")));
        let groups = text(&system.on_host(Path::new("/etc/group")));
        let listed: Vec<Listed> = passwd.lines().filter_map(listed).collect();
        for line in groups.lines() {
            let mut fields = line.split(':').skip(2);
            let gid = fields.next().and_then(|gid| gid.parse().ok());
            let (Some(gid), Some(names)) = (gid, fields.next()) else {
                continue;
            };
            for name in names.trim().split(',').filter(|name| !name.is_empty()) {
                self.groups.entry(name.to_owned()).or_default().push(gid);
            }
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
        if self.accounts.iter().any(|one| one.uid == home.st_uid) {
            return;
        }
        let name = path.file_name().unwrap_or_default().to_string_lossy();
        self.add(home.st_uid, home.st_gid, &name);
        if cfg!(target_os = "macos")
            && let Some(added) = self.accounts.last_mut()
        {
            added.groups.push(STAFF);
        }
    }

    /// What `uid` is called.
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

/// The text of the file at `path`, or nothing for one that isn't there, isn't a file or can't be
/// read.
fn text(path: &Path) -> String {
    let is_file = std::fs::symlink_metadata(path).is_ok_and(|about| about.is_file());
    let mut bytes = Vec::new();
    if is_file && let Ok(file) = std::fs::File::open(path) {
        let _ = file.take(MOST_READ).read_to_end(&mut bytes);
    }
    String::from_utf8_lossy(&bytes).into_owned()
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
        let dir = tempfile::tempdir_in("/tmp").unwrap();
        let root = dir.path().canonicalize().unwrap();
        let is_mac = cfg!(target_os = "macos");
        let base = if is_mac { "/Users" } else { "/home" };
        let below = root.join(&base[1..]);
        for folder in ["bob", "ann", "nfs", ".hidden"] {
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
        let system = System {
            root,
            mounts: vec![
                mount("/", "ext4"),
                mount(&nfs, "nfs4"),
                mount("/srv/far", "autofs"),
            ],
        };
        let folders = ["/work".into(), "/srv/far".into(), "/etc".into()];
        let mut found = Homes::find(&system, &folders);
        let homes = found.all.iter();
        let homes: Vec<_> = homes
            .map(|home| (home.place.to_str().unwrap(), home.is_shared))
            .collect();
        let (ann, bob) = (format!("{base}/ann"), format!("{base}/bob"));
        assert_eq!(
            homes,
            [
                (&*ann, false),
                (&bob, false),
                (admin, false),
                ("/srv/db", false),
                ("/work", true),
            ]
        );
        let mut far = vec![
            (PathBuf::from(&nfs), "not_a_local_disk"),
            ("/srv/far".into(), "not_a_local_disk"),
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
        let groups = |uid| {
            let one = found.people.accounts.iter().find(|one| one.uid == uid);
            one.unwrap().groups[..2].to_vec()
        };
        assert_eq!(
            (groups(1001), groups(2002)),
            (vec![1001, 50], vec![2002, 50])
        );
        let names = [1001, 2002, 9].map(|uid| found.people.name(uid));
        assert_eq!(names, ["ann", "bob", "9"]);
    }
}
