// Project:   hyperi-agent
// File:      crates/agent-core/src/secret_files.rs
// Purpose:   Counts the files that hold tokens, for one record a day
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Counts the files that hold tokens, for one record a day. A file counts once a rule.
//!
//! A token in a file is how most local development works, so a record has counts and never a path,
//! a token or an alarm. A child process does the reading, as a read of a dead disk can hang.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub mod helper;
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod homes;
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod look;
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod names;
pub mod source;
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod way;

/// The child process's own command.
pub const HELPER: &str = "secret-files";

/// The most rows of counts a record lists.
const LISTED_COUNTS: usize = 500;
/// The most homes that are kept in the order of the next scan, and the most of those that held one.
const MOST_KEPT: usize = 20_000;
const MOST_STUCK: usize = 500;
/// The most JSON either list of them takes, so that a request has room for both.
const MOST_JSON: usize = 2 * 1024 * 1024;

/// What every record says of its counts.
const NOTE: &str = "These counts say where tokens are kept. They don't show that anybody read or \
    used one, and the agent can't tell a production token from a test one.";

/// Which sort of place a file with a token is in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Place {
    /// A tool's own login file, where that tool keeps it.
    Login,
    /// Shell history and start-up files.
    Shell,
    /// A project file with a `.git` in its folder or one above.
    Repo,
    /// A project file anywhere else.
    Folder,
}

/// Who can read a file, root aside.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Readers {
    /// Its owner alone.
    Owner,
    /// Another account too: each folder above it lets that account through.
    Others,
    /// An access list, or a group with no known members, may let one in.
    Unknown,
}

/// What a look through one home left out.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Left {
    /// Files and folders passed over, by reason.
    pub passed: BTreeMap<String, u64>,
    /// Whether the time or the entries ran out first.
    pub is_cut: bool,
}

/// How many files of one owner, in one sort of place, one rule found a token in.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Count {
    owner: String,
    place: Place,
    rule: String,
    files: u64,
    /// Those of them that another account can read.
    others_can_read: u64,
    /// Those where that isn't known.
    unknown: u64,
}

/// What the child process is to look through.
#[derive(Debug, Default, Serialize, Deserialize)]
pub struct Request {
    /// The site's own folders, beside the homes.
    pub folders: Vec<PathBuf>,
    /// The order the homes go in.
    pub order: Order,
}

/// What a scan leaves until last, from the ones before it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Order {
    /// The homes a scan got through or didn't find, the longest ago first.
    pub done: Vec<PathBuf>,
    /// The homes a scan never came back from, which go after all others, the newest last.
    pub stuck: Vec<PathBuf>,
}

/// How far into a home the child process is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Stage {
    /// Its folder is opened, for whose it is.
    Open,
    /// The files tools and shells keep at a known path.
    Known,
    /// Its project files.
    Projects,
}

/// A line the child process writes.
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Told {
    /// The homes there are. The rest goes by a home's place in this list.
    Homes(Vec<PathBuf>),
    /// It leaves out a home that isn't in the list.
    Omitted(String),
    /// It is about to open this home.
    Started(usize, Stage),
    /// It is done with that stage of the home it started.
    Ended { counts: Vec<Count>, left: Left },
    /// It doesn't look through this home any further.
    Passed(usize, String),
    /// There is no such home, or it is one of the others.
    Absent(usize),
    /// There is nothing more to tell.
    Finished,
}

/// Why a home gave nothing: the child process never came back from it, or never got to it.
const NO_ANSWER: &str = "did_not_answer";
const OUT_OF_TIME: &str = "out_of_time";
/// Why a home was looked through in part: it has more than one look takes on.
const TOO_LARGE: &str = "too_large";
/// Why a home was looked through in part: it went away before its project files.
const ABSENT: &str = "absent";
/// Why a home isn't in the list: there are more than one scan takes on.
const TOO_MANY: &str = "too_many";

/// How far the child process got through one home.
#[derive(Debug, Default)]
struct Progress {
    place: PathBuf,
    /// The last stage it ended.
    ended: Option<Stage>,
    is_cut: bool,
    is_absent: bool,
    /// Why it went no further.
    why: Option<String>,
}

impl Progress {
    /// How much of the home was covered, and why not all.
    fn covered(&self) -> (&'static str, Option<&str>) {
        let why = |other| Some(self.why.as_deref().unwrap_or(other));
        match self.ended {
            Some(Stage::Projects) if self.is_cut => ("part", why(TOO_LARGE)),
            Some(Stage::Projects) => ("whole", None),
            Some(Stage::Known) => ("part", why(OUT_OF_TIME)),
            Some(Stage::Open) | None => ("none", why(OUT_OF_TIME)),
        }
    }

    /// Whether another scan soon would get no further.
    fn is_settled(&self) -> bool {
        self.is_absent || !matches!(self.covered().1, Some(OUT_OF_TIME | NO_ANSWER))
    }
}

/// What the lines of one child process add up to.
#[derive(Debug, Default)]
struct Summary {
    counts: BTreeMap<(String, Place, String), [u64; 3]>,
    homes: Vec<Progress>,
    /// The homes that aren't in the list, by reason.
    omitted: BTreeMap<String, u64>,
    passed: BTreeMap<String, u64>,
    /// The home the child process is in, and its stage.
    open: Option<(usize, Stage)>,
    is_finished: bool,
}

impl Summary {
    fn add(&mut self, told: Told) {
        match told {
            Told::Homes(places) => {
                let homes = places.into_iter().map(|place| Progress {
                    place,
                    ..Progress::default()
                });
                self.homes = homes.collect();
            }
            Told::Omitted(why) => *self.omitted.entry(why).or_default() += 1,
            Told::Started(at, stage) => self.open = Some((at, stage)),
            Told::Ended { counts, left } => {
                for one in counts {
                    let sums = self.counts.entry((one.owner, one.place, one.rule));
                    let more = [one.files, one.others_can_read, one.unknown];
                    for (sum, more) in sums.or_default().iter_mut().zip(more) {
                        *sum = sum.saturating_add(more);
                    }
                }
                for (why, count) in left.passed {
                    let sum = self.passed.entry(why).or_default();
                    *sum = sum.saturating_add(count);
                }
                if let Some((at, stage)) = self.open.take()
                    && let Some(home) = self.homes.get_mut(at)
                {
                    home.ended = Some(stage);
                    home.is_cut |= left.is_cut;
                }
            }
            Told::Passed(at, why) => {
                self.open = None;
                if let Some(home) = self.homes.get_mut(at) {
                    home.why = Some(why);
                }
            }
            Told::Absent(at) => {
                self.open = None;
                if let Some(home) = self.homes.get_mut(at) {
                    // What it gave is in the record, so the home stays too.
                    if home.ended >= Some(Stage::Known) {
                        home.why = Some(ABSENT.to_owned());
                    } else {
                        home.is_absent = true;
                    }
                }
            }
            Told::Finished => self.is_finished = true,
        }
    }

    /// Closes a home the child process never came back from, and brings `order` up to date.
    fn close(&mut self, order: &mut Order) {
        let stuck = self.open.take().and_then(|(at, _)| self.homes.get_mut(at));
        let stuck = stuck.map(|home| {
            home.why = Some(NO_ANSWER.to_owned());
            home.place.clone()
        });
        if self.is_whole() {
            *order = Order::default();
            return;
        }
        let Order { done, stuck: last } = order;
        let (through, others): (Vec<_>, Vec<_>) =
            self.homes.iter().partition(|home| home.is_settled());
        let settled: BTreeSet<&Path> = through.iter().map(|home| &*home.place).collect();
        last.retain(|place| !settled.contains(&**place) && stuck.as_ref() != Some(place));
        last.extend(stuck);
        trim(last, MOST_STUCK);
        // The next scan starts with the homes whose login files this one didn't read.
        let held: BTreeSet<&Path> = last.iter().map(PathBuf::as_path).collect();
        let is_read = |home: &&Progress| {
            home.ended >= Some(Stage::Known) && !held.contains(home.place.as_path())
        };
        let read = others.into_iter().filter(is_read).chain(through);
        let read: Vec<PathBuf> = read.map(|home| home.place.clone()).collect();
        let moved: BTreeSet<&Path> = read.iter().map(PathBuf::as_path).chain(held).collect();
        done.retain(|place| !moved.contains(&**place));
        done.extend(read);
        trim(done, MOST_KEPT);
    }

    /// Whether the child process got to every home.
    fn is_whole(&self) -> bool {
        let is_all = !self.omitted.contains_key(TOO_MANY);
        self.is_finished && is_all && self.homes.iter().all(Progress::is_settled)
    }

    /// The record of a count that went as `status` says.
    fn event(&self, status: Status) -> Value {
        let rows = self.counts.iter().take(LISTED_COUNTS);
        let counts: Vec<Value> = rows
            .map(|((owner, place, rule), [files, others, unknown])| {
                json!({ "owner": owner, "place": place, "rule": rule, "files": files,
                    "others_can_read": others, "unknown": unknown })
            })
            .collect();
        let mut homes = BTreeMap::from([("whole", 0), ("part", 0), ("none", 0)]);
        *homes.entry("none").or_default() += self.omitted.values().sum::<u64>();
        let mut left = self.omitted.clone();
        for home in self.homes.iter().filter(|home| !home.is_absent) {
            let (covered, why) = home.covered();
            *homes.entry(covered).or_default() += 1;
            if let Some(why) = why {
                *left.entry(why.to_owned()).or_default() += 1;
            }
        }
        json!({
            "message": "daily count of files that hold tokens",
            "kind": "state",
            "severity": "informational",
            "note": NOTE,
            "status": status.as_str(),
            "counts": counts,
            "counts_omitted": self.counts.len().saturating_sub(LISTED_COUNTS),
            "homes": homes,
            "homes_left": left,
            "passed_over": self.passed,
        })
    }
}

/// Drops the first of `places` until `most` of them or fewer are left, in [`MOST_JSON`].
fn trim(places: &mut Vec<PathBuf>, most: usize) {
    let mut room = MOST_JSON;
    let fits = |place: &&PathBuf| {
        let size = serde_json::to_string(place).map_or(0, |text| text.len() + 1);
        let left = room.checked_sub(size);
        room = left.unwrap_or_default();
        left.is_some()
    };
    let kept = places.iter().rev().take(most).take_while(fits).count();
    places.drain(..places.len() - kept);
}

/// How a day's count went.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Status {
    /// Every home was looked through or skipped for a reason another count would meet again.
    Done,
    /// Some homes were not, and the next count starts with those.
    Partial,
    /// An earlier count is still held by a read that doesn't return.
    Busy,
    /// More than an administrator may control the config or the program, so nothing was read.
    Untrusted,
    /// The child process didn't start, or ended before it told of a home.
    Failed,
    /// This OS keeps the agent's account out of homes.
    Unsupported,
}

impl Status {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Done => "done",
            Self::Partial => "partial",
            Self::Busy => "busy",
            Self::Untrusted => "untrusted",
            Self::Failed => "failed",
            Self::Unsupported => "unsupported",
        }
    }
}

/// Whether `path` is `/` or in a folder of the system's own, where no home or project is.
#[must_use]
pub fn is_system(path: &Path) -> bool {
    const SYSTEM: [&str; 20] = [
        "/Applications",
        "/Library",
        "/System",
        "/bin",
        "/boot",
        "/dev",
        "/etc",
        "/lib",
        "/lib32",
        "/lib64",
        "/private/etc",
        "/private/tmp",
        "/private/var/tmp",
        "/proc",
        "/run",
        "/sbin",
        "/sys",
        "/tmp",
        "/usr",
        "/var/tmp",
    ];
    // Most Macs' disks take a name in either case.
    let is_same = |one: &OsStr, other: &OsStr| {
        one == other || cfg!(target_os = "macos") && one.eq_ignore_ascii_case(other)
    };
    let is_in = |folder: &&str| {
        let mut names = path.iter();
        let mut wanted = Path::new(folder).iter();
        wanted.all(|want| names.next().is_some_and(|name| is_same(name, want)))
    };
    path == Path::new("/") || SYSTEM.iter().any(is_in)
}

#[cfg(test)]
mod tests;
