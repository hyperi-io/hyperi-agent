// Project:   hyperi-agent
// File:      crates/agent-core/tests/integration/file_tail_model.rs
// Purpose:   Model-based property test of the file tail source over random file operations
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Random sequences of writes, rotations, truncations, deletions, idle gaps and restarts against
//! the file tail source, checked against a model of what must arrive.
//!
//! Every line carries its file, generation and sequence number, so the model can say for any
//! delivered message whether it was ever written. After each operation the delivered messages
//! must hold only written lines, never a torn one, with the first delivery of a generation's
//! lines in write order, and with one repeat of a line at most for each kill since it was written
//! (a start after one may replay what was not yet acknowledged). At each sync, and at the end,
//! every line the model says must arrive has arrived.
//!
//! Where the agent legitimately loses lines the model says so, in `Model::forgive`: a line not
//! yet delivered when its file is truncated, deleted or renamed out of the pattern may never
//! arrive, because the agent reads a file only while it holds it open or finds it by pattern.
//!
//! `PROPTEST_CASES` sets the case count, 64 when unset.

use std::collections::{HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::time::Duration;

use agent_core::file_tail::FileTailConfig;
use proptest::prelude::*;
use proptest::test_runner::TestCaseError;

use crate::common::{Fixture, Running, WAIT, eventually, read_records};

/// The files the operations pick from. The pattern is `*.log`, so a rotated copy,
/// `f0.log.<n>`, is out of it.
const FILES: [&str; 3] = ["f0", "f1", "f2"];

/// What a sequence can do to the tailed folder or to the agent.
#[derive(Debug, Clone)]
enum Op {
    /// Appends `lines` lines to the file, creating it if it is missing. The last has no newline
    /// when `unterminated`, and the next append to the file finishes it.
    Append {
        file: usize,
        lines: usize,
        unterminated: bool,
    },
    /// Renames the file out of the pattern and creates a new empty one, as logrotate's create
    /// mode does. With `drain` the test waits for the agent to deliver the file first.
    Rotate { file: usize, drain: bool },
    /// Copies the file out of the pattern and truncates it in place.
    CopyTruncate { file: usize, drain: bool },
    /// Truncates the file in place.
    Truncate { file: usize, drain: bool },
    /// Removes the file.
    Delete { file: usize, drain: bool },
    /// Removes the file and creates another under the same name at once.
    Replace { file: usize, drain: bool },
    /// Waits until the agent has closed every quiet file, so the next operation meets files it
    /// holds no handle on.
    Idle,
    /// Stops the pipeline, gracefully or with no shutdown, and starts it again over the same
    /// state.
    Restart { kill: bool },
    /// Creates `files` new files at once, each with two lines.
    Burst { files: usize },
    /// Waits until every line that must have arrived has.
    Sync,
}

fn op() -> impl Strategy<Value = Op> {
    let file = 0..FILES.len();
    prop_oneof![
        8 => (file.clone(), 1..=3_usize, prop::bool::weighted(0.25)).prop_map(
            |(file, lines, unterminated)| Op::Append { file, lines, unterminated }
        ),
        2 => (file.clone(), any::<bool>()).prop_map(|(file, drain)| Op::Rotate { file, drain }),
        1 => (file.clone(), any::<bool>())
            .prop_map(|(file, drain)| Op::CopyTruncate { file, drain }),
        1 => (file.clone(), any::<bool>()).prop_map(|(file, drain)| Op::Truncate { file, drain }),
        1 => (file.clone(), any::<bool>()).prop_map(|(file, drain)| Op::Delete { file, drain }),
        1 => (file, any::<bool>()).prop_map(|(file, drain)| Op::Replace { file, drain }),
        2 => Just(Op::Idle),
        2 => any::<bool>().prop_map(|kill| Op::Restart { kill }),
        1 => (3..=8_usize).prop_map(|files| Op::Burst { files }),
        2 => Just(Op::Sync),
    ]
}

/// A line the agent may deliver.
struct Entry {
    group: String,
    seq: u32,
    /// The kills before it was written.
    kills: u32,
    /// Whether the agent must deliver it. False once a loss the agent is allowed has happened.
    must: bool,
}

/// A file that exists in the model.
struct Live {
    generation: u32,
    next_seq: u32,
    /// The last line, written with no newline: its text and sequence number.
    partial: Option<(String, u32)>,
}

/// What has been written, and what the agent owes for it.
#[derive(Default)]
struct Model {
    entries: Vec<Entry>,
    index: HashMap<String, usize>,
    live: [Option<Live>; FILES.len()],
    /// The generation the next file of each name takes.
    generations: [u32; FILES.len()],
    bursts: usize,
    kills: u32,
}

fn group_of(name: &str, generation: u32) -> String {
    format!("{name}.{generation}")
}

impl Model {
    fn add(&mut self, text: String, group: String, seq: u32, must: bool) {
        self.index.insert(text, self.entries.len());
        self.entries.push(Entry {
            group,
            seq,
            kills: self.kills,
            must,
        });
    }

    fn group(&self, file: usize) -> Option<String> {
        self.live[file]
            .as_ref()
            .map(|live| group_of(FILES[file], live.generation))
    }

    fn is_of(&self, message: &str, group: &str) -> bool {
        let entry = self.index.get(message).map(|&i| &self.entries[i]);
        entry.is_some_and(|entry| entry.group == group)
    }

    /// The bytes an append writes, with the lines it completes or makes recorded.
    fn append(&mut self, file: usize, lines: usize, unterminated: bool) -> Vec<u8> {
        let name = FILES[file];
        let mut live = self.live[file].take().unwrap_or(Live {
            generation: self.generations[file],
            next_seq: 0,
            partial: None,
        });
        let group = group_of(name, live.generation);
        let mut bytes = Vec::new();
        if let Some((text, seq)) = live.partial.take() {
            bytes.extend_from_slice(b"-end\n");
            self.add(format!("{text}-end"), group.clone(), seq, true);
        }
        for i in 0..lines {
            let seq = live.next_seq;
            live.next_seq += 1;
            let text = format!("{group}.{seq:03}");
            bytes.extend_from_slice(text.as_bytes());
            if unterminated && i + 1 == lines {
                live.partial = Some((text, seq));
            } else {
                bytes.push(b'\n');
                self.add(text, group.clone(), seq, true);
            }
        }
        self.live[file] = Some(live);
        bytes
    }

    /// The file is gone, renamed out of the pattern or truncated. A line it ended on with no
    /// newline may still be sent by the agent when it lets the file go.
    fn leave(&mut self, file: usize) {
        let Some(live) = self.live[file].take() else {
            return;
        };
        if let Some((text, seq)) = live.partial {
            self.add(text, group_of(FILES[file], live.generation), seq, false);
        }
        self.generations[file] = live.generation + 1;
    }

    fn create(&mut self, file: usize) {
        self.live[file] = Some(Live {
            generation: self.generations[file],
            next_seq: 0,
            partial: None,
        });
    }

    /// Lines of `group` not yet in `delivered` may never arrive. A file removed, renamed or
    /// truncated before the agent read it to the end is not read again: it holds no handle when
    /// it was quiet and closed, and a truncated file starts over.
    fn forgive(&mut self, group: &str, delivered: &HashSet<&str>) {
        let unseen: Vec<usize> = self
            .index
            .iter()
            .filter(|(text, i)| {
                self.entries[**i].group == group && !delivered.contains(text.as_str())
            })
            .map(|(_, i)| *i)
            .collect();
        for i in unseen {
            self.entries[i].must = false;
        }
    }

    /// The lines that must have arrived and have not, optionally of one group.
    fn missing(&self, group: Option<&str>, delivered: &HashSet<&str>) -> Vec<&str> {
        self.index
            .iter()
            .filter(|(text, i)| {
                let entry = &self.entries[**i];
                entry.must
                    && group.is_none_or(|g| entry.group == g)
                    && !delivered.contains(text.as_str())
            })
            .map(|(text, _)| text.as_str())
            .collect()
    }

    /// What must hold of every delivery so far, whether or not the agent has caught up.
    fn check(&self, delivered: &[String]) -> Result<(), String> {
        let mut counts: HashMap<&str, u32> = HashMap::new();
        let mut last: HashMap<&str, u32> = HashMap::new();
        for message in delivered {
            let Some(&i) = self.index.get(message) else {
                return Err(format!(
                    "delivered {message:?}, which was never written whole"
                ));
            };
            let entry = &self.entries[i];
            let count = counts.entry(message.as_str()).or_default();
            *count += 1;
            if *count > 1 {
                let kills = self.kills - entry.kills;
                if *count <= 1 + kills {
                    continue;
                }
                return Err(format!(
                    "delivered {message:?} {count} times with {kills} kills since it was written"
                ));
            }
            if let Some(&before) = last.get(entry.group.as_str())
                && entry.seq <= before
            {
                return Err(format!(
                    "first delivery of {message:?} came after line {before} of the same file"
                ));
            }
            last.insert(entry.group.as_str(), entry.seq);
        }
        Ok(())
    }
}

/// The messages the sink holds for file records, gap records left out.
fn delivered(fixture: &Fixture) -> Vec<String> {
    read_records(&fixture.out())
        .into_iter()
        .filter(|r| &*r.stamp.source.kind == "file" && r.event.get("gap").is_none())
        .map(|r| r.event["message"].as_str().unwrap_or_default().to_owned())
        .collect()
}

/// Handles this process holds on `path` or in it, where the OS lists them.
fn handles_on(path: &Path) -> Option<usize> {
    let fds = fs::read_dir("/proc/self/fd").ok()?;
    Some(
        fds.filter_map(Result::ok)
            .filter(|fd| fs::read_link(fd.path()).is_ok_and(|target| target.starts_with(path)))
            .count(),
    )
}

/// Whether this process holds a handle on the file at `path` that is past its start, where the OS
/// lists that.
///
/// The agent checks a file it has opened before it moves the handle, so one it is about to refuse
/// doesn't count.
#[cfg(target_os = "linux")]
fn is_read_from(path: &Path) -> Option<bool> {
    use std::os::unix::fs::MetadataExt as _;

    let inode = fs::metadata(path).ok()?.ino();
    let read_from = fs::read_dir("/proc/self/fdinfo")
        .ok()?
        .filter_map(|handle| fs::read_to_string(handle.ok()?.path()).ok())
        .any(|info| {
            let field = |name: &str| -> Option<u64> {
                let value = info.lines().find_map(|line| line.strip_prefix(name))?;
                value.trim().parse().ok()
            };
            field("ino:") == Some(inode) && field("pos:").is_some_and(|pos| pos > 0)
        });
    Some(read_from)
}

#[cfg(not(target_os = "linux"))]
const fn is_read_from(_path: &Path) -> Option<bool> {
    None
}

/// Runs `op` until it succeeds. Windows keeps a removed name, and refuses to open it, until the
/// agent lets go of its handle.
async fn until_free<T>(what: &str, mut op: impl FnMut() -> io::Result<T>) -> Result<T, String> {
    let until = tokio::time::Instant::now() + WAIT;
    loop {
        match op() {
            Ok(value) => return Ok(value),
            Err(e)
                if cfg!(windows)
                    && e.kind() == io::ErrorKind::PermissionDenied
                    && tokio::time::Instant::now() < until =>
            {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            Err(e) => return Err(format!("{what}: {e}")),
        }
    }
}

/// Ends the pipeline with no shutdown, as a crash does, and lets the abandoned source thread
/// end instead of polling for the rest of the case.
async fn crash(running: Running) {
    let shutdown = running.shutdown.clone();
    running.kill().await;
    shutdown.cancel();
}

struct Case {
    /// Whether the agent closes quiet files.
    closes: bool,
    /// The messages delivered before this run of the agent.
    run_from: usize,
    /// Files the agent held open as they were renamed, which it reads to their end.
    renamed: Vec<String>,
    fixture: Fixture,
    config: FileTailConfig,
    running: Option<Running>,
    model: Model,
}

impl Case {
    fn path(&self, name: &str) -> PathBuf {
        self.fixture.log(&format!("{name}.log"))
    }

    fn delivered_set(messages: &[String]) -> HashSet<&str> {
        messages.iter().map(String::as_str).collect()
    }

    /// Whether the agent holds `group`'s file, now at `path`, and has read from it. Where the OS
    /// doesn't say, a line of it from this run does, as long as no quiet file is closed.
    fn holds(&self, group: &str, path: &Path) -> bool {
        is_read_from(path).unwrap_or_else(|| {
            let messages = delivered(&self.fixture);
            let mut of_this_run = messages.iter().skip(self.run_from);
            !self.closes && of_this_run.any(|message| self.model.is_of(message, group))
        })
    }

    async fn write(&self, path: &Path, bytes: &[u8]) -> Result<(), String> {
        until_free("append", || {
            let mut file = OpenOptions::new().create(true).append(true).open(path)?;
            file.write_all(bytes)
        })
        .await
    }

    /// Before a file leaves or starts over: waits for the agent to deliver it, or lets the
    /// model forgive what it has not delivered yet.
    async fn before_leaving(&mut self, group: &str, drain: bool) -> Result<(), String> {
        if drain {
            let arrived = eventually(WAIT, || {
                let messages = delivered(&self.fixture);
                self.model
                    .missing(Some(group), &Self::delivered_set(&messages))
                    .is_empty()
            })
            .await;
            if !arrived {
                return Err(format!("the lines of {group} were not delivered in time"));
            }
        } else {
            let messages = delivered(&self.fixture);
            self.model.forgive(group, &Self::delivered_set(&messages));
        }
        Ok(())
    }

    async fn apply(&mut self, op: &Op) -> Result<(), String> {
        match *op {
            Op::Append {
                file,
                lines,
                unterminated,
            } => {
                let bytes = self.model.append(file, lines, unterminated);
                self.write(&self.path(FILES[file]), &bytes).await
            }
            Op::Rotate { file, drain } => {
                let Some(group) = self.model.group(file) else {
                    return Ok(());
                };
                if drain {
                    self.before_leaving(&group, true).await?;
                }
                let path = self.path(FILES[file]);
                let rotated = self.fixture.log(&format!("{group}.rotated"));
                until_free("rename", || fs::rename(&path, &rotated)).await?;
                if self.holds(&group, &rotated) {
                    self.renamed.push(group.clone());
                } else {
                    // Closed or not found yet, it can't be read under the name it has now.
                    self.before_leaving(&group, false).await?;
                }
                self.model.leave(file);
                until_free("create", || File::create(&path)).await?;
                self.model.create(file);
                Ok(())
            }
            Op::CopyTruncate { file, drain } | Op::Truncate { file, drain } => {
                let Some(group) = self.model.group(file) else {
                    return Ok(());
                };
                self.before_leaving(&group, drain).await?;
                let path = self.path(FILES[file]);
                if matches!(op, Op::CopyTruncate { .. }) {
                    let copy = self.fixture.log(&format!("{group}.copy"));
                    until_free("copy", || fs::copy(&path, &copy)).await?;
                }
                until_free("truncate", || {
                    OpenOptions::new().write(true).truncate(true).open(&path)
                })
                .await?;
                self.model.leave(file);
                self.model.create(file);
                Ok(())
            }
            Op::Delete { file, drain } | Op::Replace { file, drain } => {
                let Some(group) = self.model.group(file) else {
                    return Ok(());
                };
                self.before_leaving(&group, drain).await?;
                let path = self.path(FILES[file]);
                until_free("remove", || fs::remove_file(&path)).await?;
                self.model.leave(file);
                if matches!(op, Op::Replace { .. }) {
                    let bytes = self.model.append(file, 2, false);
                    self.write(&path, &bytes).await?;
                }
                Ok(())
            }
            Op::Idle => self.idle().await,
            Op::Restart { kill } => {
                if let Some(running) = self.running.take() {
                    if kill {
                        crash(running).await;
                        let logs = self.fixture.log("");
                        let left = || handles_on(&logs).unwrap_or(0) == 0;
                        if !eventually(WAIT, left).await {
                            return Err("the killed run kept its files open".to_owned());
                        }
                    } else {
                        running.stop().await;
                    }
                }
                self.run_from = delivered(&self.fixture).len();
                self.running = Some(self.fixture.start_patient(self.config.clone()));
                self.model.kills += u32::from(kill);
                // What is unread of a renamed file has no name a new start looks for.
                for group in std::mem::take(&mut self.renamed) {
                    self.before_leaving(&group, false).await?;
                }
                Ok(())
            }
            Op::Burst { files } => {
                let burst = self.model.bursts;
                self.model.bursts += 1;
                for i in 0..files {
                    let name = format!("b{burst}_{i}");
                    let group = group_of(&name, 0);
                    let mut bytes = Vec::new();
                    for seq in 0..2_u32 {
                        let text = format!("{group}.{seq:03}");
                        bytes.extend_from_slice(format!("{text}\n").as_bytes());
                        self.model.add(text, group.clone(), seq, true);
                    }
                    self.write(&self.path(&name), &bytes).await?;
                }
                Ok(())
            }
            Op::Sync => self.sync().await,
        }
    }

    /// Waits for the agent to close every quiet file. Where the OS does not list handles, a
    /// gap long enough for the idle polls stands in.
    async fn idle(&self) -> Result<(), String> {
        // A file no look has found yet has no handle either.
        self.sync().await?;
        if !self.closes {
            return Ok(());
        }
        let logs: Vec<PathBuf> = fs::read_dir(self.fixture.log(""))
            .map_err(|e| e.to_string())?
            .filter_map(Result::ok)
            .map(|entry| entry.path())
            .filter(|path| path.extension().is_some_and(|ext| ext == "log"))
            .collect();
        if logs.iter().all(|log| handles_on(log).is_none()) {
            tokio::time::sleep(Duration::from_millis(400)).await;
            return Ok(());
        }
        let closed = eventually(WAIT, || logs.iter().all(|log| handles_on(log) == Some(0))).await;
        closed.ok_or_else(|| "a quiet file was never closed".into())
    }

    async fn sync(&self) -> Result<(), String> {
        let arrived = eventually(WAIT, || {
            let messages = delivered(&self.fixture);
            self.model
                .missing(None, &Self::delivered_set(&messages))
                .is_empty()
        })
        .await;
        if arrived {
            return Ok(());
        }
        let messages = delivered(&self.fixture);
        let mut missing = self.model.missing(None, &Self::delivered_set(&messages));
        missing.sort_unstable();
        Err(format!(
            "{} lines never arrived, first {:?}",
            missing.len(),
            &missing[..missing.len().min(5)]
        ))
    }

    async fn run(&mut self, ops: &[Op]) -> Result<(), String> {
        self.running = Some(self.fixture.start_patient(self.config.clone()));
        for (i, op) in ops.iter().enumerate() {
            self.apply(op)
                .await
                .map_err(|e| format!("after {} operations, at {op:?}: {e}", i + 1))?;
            self.model
                .check(&delivered(&self.fixture))
                .map_err(|e| format!("after {} operations, at {op:?}: {e}", i + 1))?;
        }
        self.sync().await?;
        self.model.check(&delivered(&self.fixture))
    }
}

fn config() -> ProptestConfig {
    let mut config = ProptestConfig::default();
    if std::env::var_os("PROPTEST_CASES").is_none() {
        config.cases = 64;
    }
    // A lost line is found by waiting for it, so shrinking such a case could take hours.
    config.max_shrink_time = 120_000;
    config
}

fn run_case(ops: &[Op], closes: bool) -> Result<(), String> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    runtime.block_on(async {
        let fixture = Fixture::new();
        let mut config = fixture.tail_config("*.log");
        // A short quiet spell closes a file, so a sequence meets closed files too.
        config.close_after_idle_polls = if closes { 3 } else { u32::MAX };
        let mut case = Case {
            closes,
            run_from: 0,
            renamed: Vec::new(),
            fixture,
            config,
            running: None,
            model: Model::default(),
        };
        let outcome = case.run(ops).await;
        if let Some(running) = case.running.take() {
            running.stop().await;
        }
        outcome
    })
}

#[cfg(target_os = "linux")]
#[test]
fn a_handle_counts_as_read_from_once_it_is_past_the_start() {
    use std::io::Read as _;

    let fixture = Fixture::new();
    let path = fixture.log("held.log");
    fs::write(&path, "one\n").unwrap();
    let mut held = File::open(&path).unwrap();
    assert_eq!(is_read_from(&path), Some(false));
    held.read_exact(&mut [0]).unwrap();
    assert_eq!(is_read_from(&path), Some(true));
    drop(held);
    assert_eq!(is_read_from(&path), Some(false));
}

/// A partial line left on a file that goes quiet, finished after other files rotate and burst.
#[test]
fn a_quiet_file_finished_after_a_burst_is_read_again() {
    let append = |file, lines, unterminated| Op::Append {
        file,
        lines,
        unterminated,
    };
    let ops = [
        append(1, 2, false),
        append(2, 3, false),
        append(2, 2, true),
        Op::Rotate {
            file: 1,
            drain: false,
        },
        append(1, 1, false),
        append(0, 3, false),
        append(0, 1, true),
        Op::Rotate {
            file: 1,
            drain: true,
        },
        Op::Burst { files: 3 },
        Op::Rotate {
            file: 1,
            drain: false,
        },
        Op::Truncate {
            file: 1,
            drain: false,
        },
        append(2, 2, false),
        Op::Sync,
        append(0, 2, false),
    ];
    run_case(&ops, true).unwrap();
}

/// A file closed while it holds a partial line is read again when the line is finished.
#[test]
fn a_file_closed_on_a_partial_line_is_read_again() {
    let append = |file, lines, unterminated| Op::Append {
        file,
        lines,
        unterminated,
    };
    let ops = [
        append(2, 3, false),
        append(2, 2, true),
        Op::Idle,
        append(2, 2, false),
        Op::Sync,
    ];
    run_case(&ops, true).unwrap();
}

/// Lines written just before a rename arrive from a file the agent had read from.
#[test]
fn a_file_renamed_with_unread_lines_is_read_to_its_end() {
    let append = |lines| Op::Append {
        file: 0,
        lines,
        unterminated: false,
    };
    // The agent can read the lines before the rename, though hardly three times running.
    let round = || {
        let rotate = Op::Rotate {
            file: 0,
            drain: false,
        };
        [append(1), Op::Sync, append(3), rotate]
    };
    let ops: Vec<Op> = (0..3).flat_map(|_| round()).collect();
    run_case(&ops, false).unwrap();
}

proptest! {
    #![proptest_config(config())]

    #[test]
    fn what_the_tail_delivers_matches_the_model(
        ops in prop::collection::vec(op(), 1..=14),
        closes in any::<bool>(),
    ) {
        run_case(&ops, closes).map_err(TestCaseError::fail)?;
    }
}
