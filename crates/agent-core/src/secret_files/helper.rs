// Project:   hyperi-agent
// File:      crates/agent-core/src/secret_files/helper.rs
// Purpose:   Reads the files, in the child process or for an administrator's list
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Reads the files, in the child process or for an administrator's list.

use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Read, Write};
use std::os::fd::BorrowedFd;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use super::homes::{Home, Homes, People};
use super::look::{Found, Limits, Looker, Part};
use super::way::{System, Way};
use super::{Count, Left, OUT_OF_TIME, Order, Place, Readers, Request, Stage, TOO_MANY, Told};
use crate::platform::{Platform, Right};
use crate::scrub::TokenFinder;

/// How long the child process takes over every home.
const LIMIT: Duration = Duration::from_mins(5);

/// The most homes and folders one scan takes on.
const MOST_HOMES: usize = 1000;

/// The most of a request that is read.
const MOST_REQUEST: u64 = 8 * 1024 * 1024;

/// What a home may cost when an administrator asks for the list.
const LISTING: Limits = Limits {
    time: Duration::from_mins(5),
    entries: 1_000_000,
    depth: 12,
};

/// What a scan comes across. A home goes by its place in the list that comes first.
enum Seen<'a> {
    Homes(&'a [Home]),
    /// A home that isn't in the list, and why.
    Omitted(&'a Path, &'static str),
    /// A list of accounts that isn't read whole, and why.
    Unlisted(&'a Path, &'static str),
    Started(usize, Stage),
    Found(&'a Found, &'a People),
    Ended(Left),
    /// The home isn't looked through any further.
    Passed(usize, &'static str),
    /// There is no such home, or it is one that had its turn.
    Absent(usize),
    Finished,
}

type Tell<'a> = &'a mut dyn FnMut(Seen<'_>) -> io::Result<()>;

/// One pass over the homes of a system.
struct Scan<'a> {
    system: &'a System,
    finder: TokenFinder,
    grants: &'a dyn Fn(BorrowedFd<'_>, Right) -> bool,
    limits: Limits,
    until: Option<Instant>,
    /// The most homes it takes on, where not that many held an earlier one.
    most: usize,
}

/// The child process: reads one request from `input`, looks through each home, and writes a line
/// to `output` as each begins and ends.
///
/// # Errors
///
/// Why the request was not read, the rules did not build or a line was not written.
pub fn helper(
    platform: &dyn Platform,
    input: impl Read,
    output: &mut impl Write,
) -> io::Result<()> {
    let until = Instant::now() + LIMIT;
    // The lowest priority. One that is refused changes nothing else.
    let _ = rustix::process::setpriority_process(None, 19);
    let mut text = Vec::new();
    input.take(MOST_REQUEST).read_to_end(&mut text)?;
    let Request { folders, order } = serde_json::from_slice(&text)?;
    let system = System {
        root: "/".into(),
        mounts: platform.own_mounts(),
    };
    let homes = Homes::find(&system, &folders);
    let scan = Scan {
        system: &system,
        finder: TokenFinder::new().map_err(io::Error::other)?,
        grants: &|fd, right| platform.has_access_list(fd, right),
        limits: Limits::default(),
        until: Some(until),
        most: MOST_HOMES,
    };
    let mut counts = Counts::new();
    scan.run(homes, &order, &mut |seen| {
        let Some(told) = told(seen, &mut counts) else {
            return Ok(());
        };
        let mut line = serde_json::to_vec(&told)?;
        line.push(b'\n');
        output.write_all(&line)?;
        output.flush()
    })
}

/// The files of one home, by owner, place and rule: all, those others can read, those unknown.
type Counts = BTreeMap<(String, Place, &'static str), [u64; 3]>;

/// What the child process tells of `seen`. A file is only added to `counts`.
fn told(seen: Seen<'_>, counts: &mut Counts) -> Option<Told> {
    Some(match seen {
        Seen::Homes(homes) => Told::Homes(homes.iter().map(|home| home.place.clone()).collect()),
        Seen::Omitted(_, why) => Told::Omitted(why.to_owned()),
        Seen::Unlisted(_, why) => Told::Ended {
            counts: Vec::new(),
            left: Left {
                passed: BTreeMap::from([(format!("accounts_{why}"), 1)]),
                is_cut: false,
            },
        },
        Seen::Started(at, stage) => Told::Started(at, stage),
        Seen::Found(found, people) => {
            let row = (people.name(found.owner), found.place, found.rule);
            let [files, others, unknown] = counts.entry(row).or_default();
            *files += 1;
            *others += u64::from(found.readers == Readers::Others);
            *unknown += u64::from(found.readers == Readers::Unknown);
            return None;
        }
        Seen::Ended(left) => {
            let rows = std::mem::take(counts).into_iter();
            let rows = rows.map(|((owner, place, rule), [files, others, unknown])| Count {
                owner,
                place,
                rule: rule.to_owned(),
                files,
                others_can_read: others,
                unknown,
            });
            let counts = rows.collect();
            Told::Ended { counts, left }
        }
        Seen::Passed(at, why) => Told::Passed(at, why.to_owned()),
        Seen::Absent(at) => Told::Absent(at),
        Seen::Finished => Told::Finished,
    })
}

/// Where each of `list` is in it, from 1.
fn turns(list: &[PathBuf]) -> BTreeMap<&Path, usize> {
    list.iter().map(PathBuf::as_path).zip(1..).collect()
}

impl Scan<'_> {
    /// Looks through each of `homes` until the time is up. The ones a scan got through go after
    /// those none has, and one that held a scan goes after all of them and is never left out.
    fn run(mut self, homes: Homes, order: &Order, tell: Tell<'_>) -> io::Result<()> {
        let Homes {
            mut all,
            passed,
            unlisted,
            mut people,
        } = homes;
        for (home, why) in &passed {
            tell(Seen::Omitted(home, why))?;
        }
        for (list, why) in &unlisted {
            tell(Seen::Unlisted(list, why))?;
        }
        let (done, stuck) = (turns(&order.done), turns(&order.stuck));
        let turn = |list: &BTreeMap<_, _>, home: &Home| list.get(&*home.place).copied();
        all.sort_by_key(|home| (turn(&stuck, home), turn(&done, home)));
        let is_stuck = |home: &Home| stuck.contains_key(&*home.place);
        let free = all.partition_point(|home| !is_stuck(home));
        let split = free.min(self.most.saturating_sub(all.len() - free));
        for home in all.drain(split..free) {
            tell(Seen::Omitted(&home.place, TOO_MANY))?;
        }
        tell(Seen::Homes(&all))?;
        let mounted = self.system.mounts.iter();
        let mut held: BTreeMap<PathBuf, &'static str> = mounted
            .map(|one| (PathBuf::from(&one.mountpoint), "other_disk"))
            .collect();
        let mut seen = BTreeMap::new();
        // One inside another home would hold that one's walk.
        let last = all[split..].iter();
        held.extend(last.map(|home| (self.system.on_host(&home.place), "another_home")));
        // Another home's project files are its own, and its folder may still hold this one's logins.
        let mut closed = held.clone();
        let mut counted = BTreeSet::new();
        for group in [0..split, split..all.len()] {
            let mut ready = Vec::new();
            for at in group {
                let home = &all[at];
                let Some(way) = self.open(home, at, Stage::Open, tell)? else {
                    if self.is_late() {
                        return tell(Seen::Finished);
                    }
                    continue;
                };
                if home.has_logins {
                    people.add_owner(&home.place, &way.end.stat);
                }
                let (has_logins, is_shared) = (home.has_logins, home.is_shared);
                match seen.entry(way.id()) {
                    Entry::Vacant(new) => new.insert(at),
                    Entry::Occupied(first) => {
                        let first = &mut all[*first.get()];
                        first.has_logins |= has_logins;
                        first.is_shared |= is_shared;
                        tell(Seen::Absent(at))?;
                        continue;
                    }
                };
                closed.insert(way.path, "another_home");
                ready.push(at);
                tell(Seen::Ended(Left::default()))?;
            }
            for (stage, part) in [
                (Stage::Known, Part::Known),
                (Stage::Projects, Part::Projects),
            ] {
                // One that isn't opened again is through, or its next stage would hide why.
                let mut still = Vec::with_capacity(ready.len());
                for at in ready {
                    let home = &all[at];
                    if !home.has_logins && part == Part::Known {
                        still.push(at);
                        continue;
                    }
                    let Some(way) = self.open(home, at, stage, tell)? else {
                        if self.is_late() {
                            return tell(Seen::Finished);
                        }
                        continue;
                    };
                    let mut looker = Looker {
                        finder: &mut self.finder,
                        accounts: &people.accounts,
                        listed: &people.listed,
                        grants: self.grants,
                        closed: match part {
                            Part::Known => &held,
                            Part::Projects => &closed,
                        },
                        limits: self.limits,
                        until: self.until,
                        counted: &mut counted,
                    };
                    let left = looker.look(way, home.is_shared, part, &mut |found| {
                        tell(Seen::Found(&found, &people))
                    })?;
                    let is_late = left.is_cut && self.is_late();
                    tell(Seen::Ended(left))?;
                    if is_late {
                        tell(Seen::Passed(at, OUT_OF_TIME))?;
                    } else {
                        still.push(at);
                    }
                }
                ready = still;
            }
        }
        tell(Seen::Finished)
    }

    fn is_late(&self) -> bool {
        self.until.is_some_and(|until| Instant::now() >= until)
    }

    /// Opens `home`, or tells why not. Nothing is told once the time is up.
    fn open(
        &self,
        home: &Home,
        at: usize,
        stage: Stage,
        tell: Tell<'_>,
    ) -> io::Result<Option<Way>> {
        if self.is_late() {
            return Ok(None);
        }
        tell(Seen::Started(at, stage))?;
        match self.system.open(&home.place) {
            Ok(Some(way)) => return Ok(Some(way)),
            Ok(None) => tell(Seen::Absent(at))?,
            Err(why) => tell(Seen::Passed(at, why))?,
        }
        Ok(None)
    }
}

/// Gives `say` a line for each file with a token in it on the system under `root`, then what was
/// not looked through. It needs root to read every home.
///
/// # Errors
///
/// Why `root` can't be read or the rules did not build, or what `say` gave.
pub fn list(
    platform: &dyn Platform,
    root: &Path,
    folders: &[PathBuf],
    say: &mut dyn FnMut(&str) -> io::Result<()>,
) -> io::Result<()> {
    let root = root.canonicalize()?;
    // Another system's disk has no mount table of its own here.
    let mounts = if root == Path::new("/") {
        platform.own_mounts()
    } else {
        Vec::new()
    };
    if !root.is_dir() {
        return Err(io::ErrorKind::NotADirectory.into());
    }
    let system = System { root, mounts };
    let homes = Homes::find(&system, folders);
    let scan = Scan {
        system: &system,
        finder: TokenFinder::new().map_err(io::Error::other)?,
        grants: &|fd, right| platform.has_access_list(fd, right),
        limits: LISTING,
        until: None,
        most: usize::MAX,
    };
    let mut places: Vec<PathBuf> = Vec::new();
    let mut left: Vec<(PathBuf, String)> = Vec::new();
    let (mut now, mut looked) = (0, 0);
    say("READABLE BY\tPLACE\tOWNER\tRULE\tFILE")?;
    scan.run(homes, &Order::default(), &mut |seen| {
        match seen {
            Seen::Homes(homes) => places.extend(homes.iter().map(|home| home.place.clone())),
            Seen::Omitted(path, why) | Seen::Unlisted(path, why) => {
                left.push((path.to_owned(), why.to_owned()));
            }
            Seen::Started(at, _) => now = at,
            Seen::Found(found, people) => return say(&line(found, &people.name(found.owner))),
            Seen::Ended(Left { is_cut: true, .. }) => {
                left.push((places[now].clone(), "too_large".to_owned()));
            }
            Seen::Ended(_) => looked += 1,
            Seen::Passed(at, why) => left.push((places[at].clone(), why.to_owned())),
            Seen::Absent(_) | Seen::Finished => {}
        }
        Ok(())
    })?;
    if looked == 0 && left.is_empty() {
        say(&format!(
            "no home was found under {}",
            system.root.display()
        ))?;
    }
    for (home, why) in left {
        let home = shown(&home.to_string_lossy());
        say(&format!(
            "not looked through: {home}: {}",
            why.replace('_', " ")
        ))?;
    }
    Ok(())
}

fn line(found: &Found, owner: &str) -> String {
    let readers = match found.readers {
        Readers::Owner => "owner",
        Readers::Others => "others",
        Readers::Unknown => "unknown",
    };
    let place = match found.place {
        Place::Login => "login",
        Place::Shell => "shell",
        Place::Repo => "repo",
        Place::Folder => "folder",
    };
    let (rule, owner) = (found.rule, shown(owner));
    let path = shown(&found.path.to_string_lossy());
    format!("{readers}\t{place}\t{owner}\t{rule}\t{path}")
}

/// `text` with what can't be seen in it escaped, as whoever owns a home picks the names a terminal
/// shows.
fn shown(text: &str) -> String {
    text.escape_debug().to_string()
}

#[cfg(test)]
mod tests;
