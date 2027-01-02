// Project:   hyperi-agent
// File:      crates/agent-macos/src/unified_log.rs
// Purpose:   Source that reads the macOS unified log through Apple's log tool
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Source that reads the macOS unified log through Apple's `log` tool.
//!
//! `log stream --style ndjson` follows the log, its predicate picking the
//! records, and each record becomes the event the macOS endpoint integration writes to its
//! syslog spool, so a site gets the same fields with or without the integration. The stream's cursor is the
//! time and id of the last record sent. After a restart `log show` reads from a second before that
//! time up to the moment the new `log stream` opened, and skips what came before that record but
//! the few milliseconds `log stream` can deliver out of order. A record read twice keeps its id.
//! A stored time more than a second ahead of the clock, as after the clock steps back, sends a
//! gap record and reads from now.
//!
//! `log` reports records it dropped as a `lossEvent`, which is sent as the integration sends it,
//! with a gap record ahead of it. macOS drops live records without a word while nobody reads the
//! stream, and `log show` still holds them. So the stream is read into memory as it comes, and a
//! loss it reports, or more of it than there is room for, ends it, and reading resumes as after a
//! restart. `log stream` also leaves records out without a word for the first seconds after a boot,
//! so a Mac fresh from one is read through `log show` alone. The agent's own records are dropped, as
//! its TLS checks log through securityd, which a predicate can name.
//!
//! The agent's own predicate reads the info level too, as sshd logs a sign-in there. macOS keeps
//! info in memory alone, so a sign-in while the agent is stopped can be gone when it starts.

use std::cell::{Cell, RefCell};
use std::collections::HashSet;
use std::ffi::{OsStr, OsString};
use std::io::{self, BufReader};
use std::process::{ChildStdout, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use agent_core::cert_health::monotonic_with_sleep;
use agent_core::child::Running;
use agent_core::config::{Level, StartSection, UnifiedLogSection};
use agent_core::cursor::{Cursor, StreamId};
use agent_core::lines::{Line, read_capped_line};
use agent_core::platform::BuildError;
use agent_core::profiles;
use agent_core::record::{AgentInfo, Host, Record};
use agent_core::rules::{self, Filed, Noise, NoiseFilter, Op};
use agent_core::source::{Emitter, Halt, Source, SourceCtx, SourceError};
use agent_core::tags;
use bytes::Bytes;
use serde_json::{Map, Value};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use tokio::runtime::Handle;
use tokio::task::JoinHandle;

use crate::tls::local_host_name;
use crate::{Skipped, is_own};

#[doc(hidden)]
pub mod fuzz;

/// What the default predicate picks up, in the parts the macOS endpoint integration's is made of.
const COLLECT: &str = include_str!("../../../rules/collect/macos.json");

/// The status `log` exits with where it refuses a predicate.
const REFUSED: i32 = 64;

/// Whether `low` reads less than `medium`.
pub fn steps_select_less() -> bool {
    default_predicate(Level::Low) != default_predicate(Level::Medium)
}

/// The predicate of a source with none of its own: every record a rule of [`COLLECT`] picks up at
/// `level`, those that stand in for the integration's audit stream included.
fn default_predicate(level: Level) -> Result<String, String> {
    let rules: Vec<Value> = rules::parse(COLLECT)?;
    let is_picked = |rule: &&Value| {
        let mut names = rule["collect"].as_array().into_iter().flatten();
        names.any(|name| {
            let from = name.as_str().and_then(profiles::level);
            from.is_some_and(|from| from <= level)
        })
    };
    let picked = rules.iter().filter(is_picked);
    let selects: Option<Vec<String>> = picked
        .map(|rule| Some(format!("({})", rule["select"].as_str()?)))
        .collect();
    match selects {
        Some(selects) if !selects.is_empty() => Ok(selects.join(" OR ")),
        _ => Err("rules/collect/macos.json selects nothing".to_owned()),
    }
}

/// What `drop` leaves, as a predicate, or `None` where it isn't one of macOS's.
///
/// Each test is negated by itself. `log stream` takes a test of the message under a `NOT` with
/// anything else in it as true, and leaves out every record of the process.
fn kept_by(drop: &Noise) -> Option<String> {
    let Filed::MacosLog { process } = &drop.filed else {
        return None;
    };
    if drop.lines.is_empty() {
        tracing::error!(rule = %drop.id, "a noise drop with no `match` is left out");
        return None;
    }
    let quoted = |text: &str| {
        let text = text.replace('\\', r"\\").replace('"', r#"\""#);
        format!("\"{text}\"")
    };
    let mut parts = vec![format!("NOT (process == {})", quoted(process))];
    for line in &drop.lines {
        let field = &line.field;
        let op = match line.op {
            Op::Equals => "==",
            Op::Prefix => "BEGINSWITH",
            Op::Suffix => "ENDSWITH",
            Op::Contains => "CONTAINS",
        };
        let test = |value: &String| format!("{field} {op} {}", quoted(value));
        let any = line
            .values
            .iter()
            .map(test)
            .collect::<Vec<_>>()
            .join(" OR ");
        parts.push(if line.not {
            // `?*` takes no empty field, and a record without the field is kept.
            format!("{any} OR NOT ({field} LIKE \"?*\")")
        } else {
            format!("NOT ({any})")
        });
    }
    Some(format!("({})", parts.join(" OR ")))
}

/// A predicate with noise drops in it.
#[derive(Debug, Clone)]
pub struct Filtered {
    predicate: String,
    /// The drops' ids.
    ids: Vec<String>,
}

impl Filtered {
    /// `collect` less what `noise` drops, or `None` with nothing to drop.
    fn new(collect: &str, noise: &NoiseFilter) -> Option<Self> {
        let drops = (noise.iter()).filter_map(|one| Some((one.id.clone(), kept_by(one)?)));
        let (ids, kept): (Vec<String>, Vec<String>) = drops.unzip();
        (!ids.is_empty()).then(|| Self {
            predicate: format!("({collect}) AND {}", kept.join(" AND ")),
            ids,
        })
    }
}

/// The longest record, as one line of JSON, that is read. A longer one is dropped with a gap.
pub const MAX_RECORD_BYTES: usize = 1 << 20;

/// The stored cursor of a stream that reads from the oldest record the log holds.
const OLDEST: &[u8] = b"oldest";

/// A cursor's time, in microseconds since the Unix epoch, follows this.
const TIME_PREFIX: &str = "t=";

/// How far either side of the moment `log stream` opened a record may be read by both it and
/// `log show`, in microseconds.
const OVERLAP_MICROS: i64 = 2_000_000;

/// How far back each `log show` just after a boot reads again, in microseconds, for a record that
/// was stored late.
const BEHIND_MICROS: i64 = 30_000_000;

/// How far ahead of a record `log stream` can deliver one logged before it, in microseconds.
/// A restart sends again what came this close before the last record sent.
const REORDER_MICROS: i64 = 50_000;

/// How far past the last record sent before a restart `log show` looks for it, in microseconds.
const RESUME_MICROS: i64 = 2_000_000;

/// The most records held while `log show` looks for the last record sent. Past it they are sent,
/// some of them a second time.
const HELD_MAX: usize = 10_000;

/// The most bytes of them held.
const HELD_BYTES_MAX: usize = 16 << 20;

/// The most bytes of the live stream held for sending. Past it `log show` reads the rest again.
const LIVE_ROOM: usize = 8 << 20;

/// The first wait before the live stream is opened again. It doubles up to [`REOPEN_MAX`].
const REOPEN_MIN: Duration = Duration::from_secs(1);

/// The longest wait before the live stream is opened again. A stream that ran longer than this
/// starts the doubling over.
const REOPEN_MAX: Duration = Duration::from_secs(60);

/// How the log is read just after a boot.
#[derive(Debug, Clone, Copy)]
struct Boot {
    /// How long the Mac has been up once `log stream` is trusted. It leaves records out for a
    /// time after a boot.
    settled: Duration,
    /// The wait between one `log show` and the next until then.
    every: Duration,
    /// The time since the boot.
    uptime: fn() -> Duration,
}

const BOOT: Boot = Boot {
    settled: Duration::from_secs(180),
    every: Duration::from_secs(10),
    uptime: monotonic_with_sleep,
};

/// One unified log source's settings.
#[derive(Debug, Clone)]
pub struct UnifiedLogConfig {
    /// The configured source name.
    pub name: String,
    /// The `log` predicate picking the records read.
    pub predicate: String,
    /// The same less the noise, where there is any to drop.
    pub filtered: Option<Filtered>,
    /// Reads the info level too.
    pub info: bool,
    /// Where a stream with no stored cursor starts.
    pub start: StartSection,
    /// Apple's `log` tool.
    pub program: OsString,
    /// Each event's `host`: the Mac's `LocalHostName`, as the integration writes it.
    pub event_host: String,
    /// Stamped on every record.
    pub host: Host,
    /// Stamped on every record.
    pub agent: AgentInfo,
}

impl UnifiedLogConfig {
    /// The settings for `section`, reading through `/usr/bin/log`. A section with no predicate has
    /// the agent's own, less what `noise` drops.
    ///
    /// # Errors
    ///
    /// Returns [`BuildError::Invalid`] where the agent's own predicate can't be read.
    pub fn from_section(
        section: &UnifiedLogSection,
        host: &Host,
        agent: &AgentInfo,
        noise: &NoiseFilter,
    ) -> Result<Self, BuildError> {
        let (predicate, filtered) = if let Some(own) = &section.predicate {
            (own.clone(), None)
        } else {
            let level = section.level.unwrap_or(Level::START);
            let predicate = default_predicate(level).map_err(|message| BuildError::Invalid {
                name: section.name.clone(),
                message,
            })?;
            let filtered = Filtered::new(&predicate, noise);
            (predicate, filtered)
        };
        Ok(Self {
            name: section.name.clone(),
            predicate,
            filtered,
            info: section.predicate.is_none(),
            start: section.start,
            program: OsString::from("/usr/bin/log"),
            event_host: local_host_name(&host.name),
            host: host.clone(),
            agent: agent.clone(),
        })
    }
}

/// Reads the unified log.
#[derive(Debug, Clone)]
pub struct UnifiedLogSource {
    config: Arc<UnifiedLogConfig>,
    stream: StreamId,
    live_room: usize,
    boot: Boot,
    /// Kept over a restart, so macOS is asked once.
    unfiltered: Arc<AtomicBool>,
}

impl UnifiedLogSource {
    /// A source for `config`, once its program runs.
    ///
    /// # Errors
    ///
    /// Returns [`BuildError::Invalid`] naming the program when it cannot be run.
    pub fn try_new(config: UnifiedLogConfig) -> Result<Self, BuildError> {
        if let Err(e) = log_command(&config.program)
            .arg("help")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
        {
            return Err(BuildError::Invalid {
                name: config.name.clone(),
                message: format!(
                    "`{}` cannot be run ({e}): the unified_log source reads the log through it",
                    config.program.to_string_lossy()
                ),
            });
        }
        let stream = StreamId(format!("unified_log:{}", config.name));
        Ok(Self {
            config: Arc::new(config),
            stream,
            live_room: LIVE_ROOM,
            boot: BOOT,
            unfiltered: Arc::default(),
        })
    }
}

impl Source for UnifiedLogSource {
    fn name(&self) -> &str {
        &self.config.name
    }

    fn owns(&self, stream: &StreamId) -> bool {
        *stream == self.stream
    }

    fn spawn(&self, ctx: SourceCtx) -> JoinHandle<Result<(), SourceError>> {
        let run = Run {
            config: Arc::clone(&self.config),
            emit: Emitter::new(
                "unified_log",
                &self.config.name,
                self.stream.clone(),
                tags::sources().macos_log,
                (&self.config.host, &self.config.agent),
                &ctx,
            ),
            ctx,
            last: RefCell::new(Position::Oldest),
            too_long: Cell::new(0),
            live_room: self.live_room,
            boot: self.boot,
            stale: Cell::new(false),
            unfiltered: Arc::clone(&self.unfiltered),
            skipped: Skipped::default(),
        };
        let handle = Handle::current();
        tokio::task::spawn_blocking(move || run.run(&handle))
    }
}

/// Where reading resumes.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Position {
    /// The oldest record the log holds.
    Oldest,
    /// Records after this time, in microseconds since the Unix epoch, and the id of the record
    /// sent at it, when one was.
    After(i64, Option<String>),
}

impl Position {
    fn encode(&self) -> Cursor {
        match self {
            Self::Oldest => Cursor(Bytes::from_static(OLDEST)),
            Self::After(micros, None) => Cursor(Bytes::from(format!("{TIME_PREFIX}{micros}"))),
            Self::After(micros, Some(id)) => {
                Cursor(Bytes::from(format!("{TIME_PREFIX}{micros} {id}")))
            }
        }
    }

    /// The position a stored cursor holds, or its text when it holds none.
    fn decode(cursor: &Cursor) -> Result<Self, String> {
        if cursor.0.as_ref() == OLDEST {
            return Ok(Self::Oldest);
        }
        let text = std::str::from_utf8(&cursor.0)
            .ok()
            .and_then(|text| text.strip_prefix(TIME_PREFIX));
        let (micros, id) = match text.map(|text| text.split_once(' ')) {
            Some(Some((micros, id))) => (Some(micros), Some(id.to_owned())),
            _ => (text, None),
        };
        micros
            .and_then(|micros| micros.parse().ok())
            .map(|micros| Self::After(micros, id))
            .ok_or_else(|| String::from_utf8_lossy(&cursor.0).into_owned())
    }
}

/// What one `log show` read near its end, which the reader after it may read again.
struct Overlap {
    /// When `log stream` opened, or this `log show` began where there is no stream.
    opened: i64,
    /// Records `log show` reads from before this are left out, as it starts on a whole second.
    from: i64,
    /// How long before `opened` the reader after it may begin, in microseconds.
    behind: i64,
    /// The ids of its records from then on.
    ids: HashSet<String>,
    /// The same of the `log show` before it, whose records are left out.
    seen: HashSet<String>,
    /// Until `log show` reaches the last record sent before a restart.
    resume: Option<Resume>,
}

impl Overlap {
    /// For a `log show` from `catch_up` up to now, which leaves out the records in `seen`.
    fn new(catch_up: &Position, seen: HashSet<String>, behind: i64) -> Self {
        let (from, resume) = match catch_up {
            Position::Oldest => (i64::MIN, None),
            Position::After(after, None) => (*after, None),
            Position::After(after, Some(id)) => (
                i64::MIN,
                Some(Resume {
                    after: *after,
                    id: id.clone(),
                    held: Vec::new(),
                    bytes: 0,
                }),
            ),
        };
        Self {
            opened: micros(OffsetDateTime::now_utc()),
            behind,
            from,
            ids: HashSet::new(),
            seen,
            resume,
        }
    }

    /// Remembers the record `id`, logged at `at`, if the next reader may read it again.
    fn note(&mut self, id: &str, at: i64) {
        if at >= self.opened - self.behind {
            self.ids.insert(id.to_owned());
        }
    }
}

/// The last record sent before a restart, which `log show` reads again with those before it.
struct Resume {
    /// Its time, as `log stream` printed it.
    after: i64,
    id: String,
    /// The records read ahead of it, with their times, sent if it is never read.
    held: Vec<(i64, Vec<u8>)>,
    /// How much of the log they take.
    bytes: usize,
}

/// What `log stream` prints, read as it comes: it drops records without a word when its reader
/// falls behind.
struct Live {
    /// `None` is a line over [`MAX_RECORD_BYTES`].
    lines: mpsc::Receiver<io::Result<Option<Vec<u8>>>>,
    held: Arc<AtomicUsize>,
    /// The lines held passed the room for them, so the rest was left unread.
    full: Arc<AtomicBool>,
}

impl Live {
    /// # Errors
    ///
    /// Returns the error from starting the thread that reads.
    fn read(mut stdout: BufReader<ChildStdout>, room: usize) -> io::Result<Self> {
        let (sender, lines) = mpsc::channel();
        let reader = Self {
            lines,
            held: Arc::default(),
            full: Arc::default(),
        };
        let (held, full) = (Arc::clone(&reader.held), Arc::clone(&reader.full));
        // It ends with the child, or once `lines` is dropped.
        let work = move || {
            loop {
                let mut line = Vec::new();
                let read = match read_capped_line(&mut stdout, &mut line, MAX_RECORD_BYTES) {
                    Ok(Line::End) => return,
                    Ok(Line::Complete) => Ok(Some(line)),
                    Ok(Line::TooLong) => Ok(None),
                    Err(e) => Err(e),
                };
                let bytes = held_bytes(&read);
                let failed = read.is_err();
                if held.fetch_add(bytes, Ordering::Relaxed) + bytes > room && !failed {
                    full.store(true, Ordering::Relaxed);
                    return;
                }
                if sender.send(read).is_err() || failed {
                    return;
                }
            }
        };
        thread::Builder::new()
            .name("unified-log".into())
            .spawn(work)
            .map(|_| reader)
    }

    /// The next line, or `None` when the stream has ended or `full` is set.
    fn next(&self) -> Option<io::Result<Option<Vec<u8>>>> {
        let read = self.lines.recv().ok()?;
        self.held.fetch_sub(held_bytes(&read), Ordering::Relaxed);
        Some(read)
    }
}

/// What one line holds in memory, its place in the queue included.
const fn held_bytes(read: &io::Result<Option<Vec<u8>>>) -> usize {
    let line = match read {
        Ok(Some(line)) => line.capacity(),
        _ => 0,
    };
    line + size_of_val(read)
}

/// How one try at reading the log went.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tried {
    /// It was read.
    Read,
    /// macOS refused the noise drops, which are out now, so the same is to be read again.
    Refused,
}

struct Run {
    config: Arc<UnifiedLogConfig>,
    emit: Emitter,
    ctx: SourceCtx,
    /// The position last sent, or stored before a restart, which a dropped record keeps.
    last: RefCell<Position>,
    /// How many records too long were dropped since a record moved `last`.
    too_long: Cell<u64>,
    /// The bytes of the live stream held before it is `stale`.
    live_room: usize,
    boot: Boot,
    /// The live stream lost records after `last`.
    stale: Cell<bool>,
    /// macOS refused the predicate with the noise drops in it, in this run or an earlier one.
    unfiltered: Arc<AtomicBool>,
    skipped: Skipped,
}

impl Run {
    fn run(self, handle: &Handle) -> Result<(), SourceError> {
        Halt::end(self.follow(handle), &self.config.name)
    }

    /// The noise drops macOS runs now.
    fn filter(&self) -> Option<&Filtered> {
        (self.config.filtered.as_ref()).filter(|_| !self.unfiltered.load(Ordering::Relaxed))
    }

    fn predicate(&self) -> &str {
        (self.filter()).map_or(&self.config.predicate, |filter| &filter.predicate)
    }

    /// Leaves the noise drops out from now on. False where they are out already.
    fn drop_filter(&self) -> bool {
        if self.filter().is_none() {
            return false;
        }
        self.unfiltered.store(true, Ordering::Relaxed);
        self.emit.stats.set_noise_drops(Vec::new());
        tracing::warn!(
            source = %self.config.name,
            "macOS refused the predicate with the noise drops in it, so the unified log is read without them"
        );
        true
    }

    fn follow(&self, handle: &Handle) -> Result<(), Halt> {
        let ids = self.filter().map(|filter| filter.ids.clone());
        self.emit.stats.set_noise_drops(ids.unwrap_or_default());
        let mut catch_up = self.starting_position()?;
        let mut wait = REOPEN_MIN;
        loop {
            let (from, seen) = self.settle(catch_up, handle)?;
            if self.ctx.shutdown.is_cancelled() {
                return Ok(());
            }
            let opened = Instant::now();
            self.stale.set(false);
            self.read(&from, &seen, handle)?;
            if opened.elapsed() > REOPEN_MAX {
                wait = REOPEN_MIN;
            }
            // macOS keeps what is logged meanwhile, and the next `log show` reads it.
            if self.stopped_within(wait, handle) {
                return Ok(());
            }
            wait = (wait * 2).min(REOPEN_MAX);
            catch_up = self.last.borrow().clone();
        }
    }

    /// Waits for `wait`, or until a shutdown, which it returns true for.
    fn stopped_within(&self, wait: Duration, handle: &Handle) -> bool {
        handle.block_on(async {
            tokio::time::timeout(wait, self.ctx.shutdown.cancelled())
                .await
                .is_ok()
        })
    }

    /// Reads through one `log show` after another while the Mac is busy after a boot. Returns
    /// where the live stream catches up from, and the ids of the records sent since then.
    fn settle(
        &self,
        mut catch_up: Position,
        handle: &Handle,
    ) -> Result<(Position, HashSet<String>), Halt> {
        if let Position::After(after, Some(_)) = catch_up
            && let up = (self.boot.uptime)()
            && up < self.boot.settled
            && after >= micros(OffsetDateTime::now_utc() - up)
        {
            // Restarted since the boot, so a record stored late can sort before the last one sent.
            // What is read again goes out twice.
            catch_up = Position::After(after.saturating_sub(BEHIND_MICROS), None);
        }
        // What came before it went out before a restart.
        let mut floor = match &catch_up {
            Position::Oldest => i64::MIN,
            Position::After(after, None) => *after,
            Position::After(after, Some(_)) => after.saturating_sub(REORDER_MICROS),
        };
        let mut seen = HashSet::new();
        let mut before = i64::MIN;
        while (self.boot.uptime)() < self.boot.settled {
            let now = micros(OffsetDateTime::now_utc());
            if now < before {
                // The clock stepped back, and what is logged from here sorts before the floor.
                let from = now.saturating_sub(BEHIND_MICROS);
                // With no floor all that was stored has been read by now.
                floor = if floor == i64::MIN {
                    from
                } else {
                    floor.min(from)
                };
                catch_up = Position::After(floor, None);
            }
            before = now;
            let mut overlap = Overlap::new(&catch_up, seen, BEHIND_MICROS);
            if self.show(&catch_up, &mut overlap, handle)? == Tried::Refused {
                seen = overlap.seen;
                continue;
            }
            catch_up = Position::After(floor.max(overlap.opened - BEHIND_MICROS), None);
            seen = overlap.ids;
            if self.stopped_within(self.boot.every, handle) {
                break;
            }
        }
        Ok((catch_up, seen))
    }

    /// Catches up from `catch_up`, leaving out the records in `seen`, then follows the live stream
    /// until a shutdown or until the stream is stale. Both readers start again from there where
    /// macOS refuses the noise drops to either, as the other can have left a record out by then.
    fn read(
        &self,
        catch_up: &Position,
        seen: &HashSet<String>,
        handle: &Handle,
    ) -> Result<(), Halt> {
        while self.read_once(catch_up, seen.clone(), handle)? == Tried::Refused {}
        Ok(())
    }

    fn read_once(
        &self,
        catch_up: &Position,
        seen: HashSet<String>,
        handle: &Handle,
    ) -> Result<Tried, Halt> {
        let Some((stream, stdout)) = self.start(Self::stream_args, handle)? else {
            return Ok(Tried::Refused);
        };
        let live = match Live::read(stdout, self.live_room) {
            Ok(live) => live,
            Err(e) => {
                let _ = stream.finish();
                return Err(Halt::Failed(format!("no thread to read log: {e}")));
            }
        };
        // `log stream` prints a line of its own once the stream is open.
        let first = live.next();
        let mut overlap = Overlap::new(catch_up, seen, OVERLAP_MICROS);
        let outcome = match self.show(catch_up, &mut overlap, handle) {
            Ok(Tried::Read) => self.follow_live(first, &live, &mut overlap),
            other => {
                let _ = stream.finish();
                return other;
            }
        };
        // A stream left with more to read doesn't end by itself.
        let ended = if outcome.is_err() || self.stale.get() {
            stream.finish()
        } else {
            stream.ended()
        };
        outcome?;
        if self.ctx.shutdown.is_cancelled() {
            return Ok(Tried::Read);
        }
        if ended.code == Some(REFUSED) && self.drop_filter() {
            return Ok(Tried::Refused);
        }
        if self.stale.get() {
            tracing::warn!(
                source = %self.config.name,
                "the live unified log may have dropped records, so `log show` reads them again"
            );
            return Ok(Tried::Read);
        }
        Err(Halt::Failed(format!(
            "log stream ended with {}",
            ended.text
        )))
    }

    /// Sends what the live stream holds, `first` ahead of the rest, until it ends or is stale.
    fn follow_live(
        &self,
        first: Option<io::Result<Option<Vec<u8>>>>,
        stream: &Live,
        overlap: &mut Overlap,
    ) -> Result<(), Halt> {
        let mut next = first;
        while let Some(read) = next {
            // What is held would store a cursor past what a shutdown left `log show` to read.
            if self.ctx.shutdown.is_cancelled() {
                return Ok(());
            }
            match read.map_err(|e| Halt::Failed(format!("reading log: {e}")))? {
                Some(line) => self.entry(&line, None, Some(&mut *overlap))?,
                None => self.oversize()?,
            }
            if self.stale.get() {
                return Ok(());
            }
            next = stream.next();
        }
        if stream.full.load(Ordering::Relaxed) {
            self.stale.set(true);
        }
        Ok(())
    }

    /// Fixes the starting point of a stream with no cursor and sends it as a position marker.
    /// Returns where `log show` catches up from.
    fn starting_position(&self) -> Result<Position, Halt> {
        let Some(stored) = self.ctx.cursors.get(&self.emit.stream) else {
            let position = match self.config.start {
                StartSection::Now => Position::After(micros(OffsetDateTime::now_utc()), None),
                StartSection::Oldest => Position::Oldest,
            };
            self.send(None, &position)?;
            // The stream opens some time after this, and `log show` reads what comes meanwhile.
            return Ok(position);
        };
        match Position::decode(stored) {
            Ok(Position::After(after, _))
                if after.saturating_sub(1_000_000) > micros(OffsetDateTime::now_utc()) =>
            {
                // `log show` can't start past its end, and the records logged since the clock
                // stepped back sort before the last record sent.
                let now = micros(OffsetDateTime::now_utc());
                let gap = self.emit.gap(
                    "clock_stepped_back",
                    &format!(
                        "possible gap in the unified log: the last record sent, at {}, is ahead \
                         of the clock at {}, so records logged since the clock stepped back are \
                         not read",
                        log_time(after),
                        log_time(now)
                    ),
                    &after.to_string(),
                    serde_json::json!({
                        "last_sent_time": log_time(after),
                        "lost_before_time": log_time(now),
                    }),
                );
                let now = Position::After(now, None);
                self.send(Some(gap), &now)?;
                Ok(now)
            }
            Ok(position) => {
                self.last.replace(position.clone());
                Ok(self.replayed(position))
            }
            Err(text) => {
                let gap = self.emit.gap(
                    "cursor_unreadable",
                    &format!(
                        "possible gap in the unified log: the stored cursor {text} holds no time, \
                         so reading starts now"
                    ),
                    &text,
                    serde_json::json!({ "lost_after_cursor": text }),
                );
                let now = Position::After(micros(OffsetDateTime::now_utc()), None);
                self.send(Some(gap), &now)?;
                Ok(now)
            }
        }
    }

    /// Where a restart reads on from. A record can come [`BEHIND_MICROS`] late while the Mac settles
    /// after its boot, so from a position of that time everything as far back is sent again, each
    /// record with the id it had.
    fn replayed(&self, position: Position) -> Position {
        let Position::After(after, Some(_)) = position else {
            return position;
        };
        let since = |time: Duration| i64::try_from(time.as_micros()).unwrap_or(i64::MAX);
        let booted = micros(OffsetDateTime::now_utc()).saturating_sub(since((self.boot.uptime)()));
        let settled = booted.saturating_add(since(self.boot.settled));
        if (booted..settled).contains(&after) {
            return Position::After(after.saturating_sub(BEHIND_MICROS).max(booted), None);
        }
        position
    }

    fn stream_args(&self) -> Vec<String> {
        [
            "stream",
            "--style",
            "ndjson",
            "--level",
            if self.config.info { "info" } else { "default" },
            "--predicate",
            self.predicate(),
        ]
        .map(str::to_owned)
        .to_vec()
    }

    fn show_args(&self, from: &Position, until: i64) -> Vec<String> {
        let mut args = [
            "show",
            "--style",
            "ndjson",
            // Left out unless asked for.
            "--loss",
            "--predicate",
            self.predicate(),
        ]
        .map(str::to_owned)
        .to_vec();
        if self.config.info {
            args.push("--info".to_owned());
        }
        if let Position::After(after, _) = from {
            args.extend([
                "--start".to_owned(),
                log_time(after.saturating_sub(1_000_000)),
            ]);
        }
        args.extend([
            "--end".to_owned(),
            log_time(until.saturating_add(OVERLAP_MICROS)),
        ]);
        args
    }

    /// Sends what `log show` holds from `from` up to the moment the stream opened, noting the ids
    /// of records near that moment.
    fn show(&self, from: &Position, overlap: &mut Overlap, handle: &Handle) -> Result<Tried, Halt> {
        let args = |run: &Self| run.show_args(from, overlap.opened);
        let Some((show, mut stdout)) = self.start(args, handle)? else {
            return Ok(Tried::Refused);
        };
        let outcome = self.forward(&mut stdout, overlap);
        let ended = if outcome.is_ok() {
            show.ended()
        } else {
            show.finish()
        };
        outcome?;
        // Cut short, what it held may come before the last record sent, and the next one reads it.
        if self.ctx.shutdown.is_cancelled() {
            return Ok(Tried::Read);
        }
        if ended.code == Some(REFUSED) && self.drop_filter() {
            return Ok(Tried::Refused);
        }
        if !ended.success {
            return Err(Halt::Failed(format!("log show ended with {}", ended.text)));
        }
        self.release(overlap, i64::MIN)?;
        Ok(Tried::Read)
    }

    /// Runs `log`, or returns `None` where the noise drops made its command line too long for macOS
    /// and are out now.
    fn start(
        &self,
        args: impl Fn(&Self) -> Vec<String>,
        handle: &Handle,
    ) -> Result<Option<(Running, BufReader<ChildStdout>)>, Halt> {
        let started = Running::spawn(
            log_command(&self.config.program).args(args(self)),
            &self.ctx.shutdown,
            handle,
        );
        match started {
            Ok(started) => Ok(Some(started)),
            Err(e) if e.kind() == io::ErrorKind::ArgumentListTooLong && self.drop_filter() => {
                Ok(None)
            }
            Err(e) => Err(Halt::Failed(format!(
                "cannot run `{}`: {e}",
                self.config.program.to_string_lossy()
            ))),
        }
    }

    /// Sends every record `log show` prints on `stdout`.
    fn forward(
        &self,
        stdout: &mut BufReader<ChildStdout>,
        overlap: &mut Overlap,
    ) -> Result<(), Halt> {
        let mut line = Vec::new();
        loop {
            match read_capped_line(stdout, &mut line, MAX_RECORD_BYTES) {
                Ok(Line::End) => return Ok(()),
                Ok(Line::Complete) => self.entry(&line, Some(&mut *overlap), None)?,
                Ok(Line::TooLong) => self.oversize()?,
                Err(e) => return Err(Halt::Failed(format!("reading log: {e}"))),
            }
        }
    }

    /// Sends the records `log show` read ahead of the last record sent before a restart, from
    /// `from` on, and stops looking for it.
    fn release(&self, overlap: &mut Overlap, from: i64) -> Result<(), Halt> {
        let Some(resume) = overlap.resume.take() else {
            return Ok(());
        };
        for (_, line) in resume.held.iter().filter(|(at, _)| *at >= from) {
            self.entry(line, Some(&mut *overlap), None)?;
        }
        Ok(())
    }

    /// Sends the record on `line`. A record `log show` read is noted in `noting`, which leaves out
    /// what the one before it sent, and one the stream reads again is skipped by `skipping`. Until `log show`
    /// reaches the last record sent before a restart, the records ahead of it are held.
    fn entry(
        &self,
        line: &[u8],
        mut noting: Option<&mut Overlap>,
        skipping: Option<&mut Overlap>,
    ) -> Result<(), Halt> {
        let streamed = noting.is_none();
        let entry = match parse_entry(line, &self.config.event_host) {
            Ok(Some(entry)) => entry,
            Ok(None) => return Ok(()),
            Err(why) => {
                let text = format!("skipping a record log printed: {why}");
                self.skipped.warn(&self.config.name, &text);
                self.emit.stats.note_read();
                self.emit.stats.note_dropped();
                self.emit.stats.note_error(&text);
                return Ok(());
            }
        };
        if (noting.as_ref()).is_some_and(|overlap| entry.micros < overlap.from) {
            return Ok(());
        }
        let id = self.id(&entry);
        if let Some(overlap) = noting.as_deref_mut()
            && let Some(resume) = overlap.resume.as_mut()
        {
            if resume.id == id {
                overlap.note(&id, entry.micros);
                // Sent before the restart, with every record ahead of it but those within
                // REORDER_MICROS.
                return self.release(overlap, entry.micros.saturating_sub(REORDER_MICROS));
            }
            if entry.micros <= resume.after.saturating_add(RESUME_MICROS)
                && resume.held.len() < HELD_MAX
                && resume.bytes < HELD_BYTES_MAX
            {
                resume.bytes += line.len();
                resume.held.push((entry.micros, line.to_vec()));
                return Ok(());
            }
            self.release(overlap, i64::MIN)?;
        }
        if let Some(overlap) = skipping
            && !overlap.ids.is_empty()
        {
            if overlap.ids.contains(&id) {
                // `log show` told of the loss, and has yet to read what the stream lost.
                self.stale.set(self.stale.get() || entry.loss);
                return Ok(());
            }
            if entry.micros > overlap.opened + OVERLAP_MICROS {
                overlap.ids.clear();
            }
        }
        if let Some(overlap) = noting {
            overlap.note(&id, entry.micros);
            if overlap.seen.contains(&id) {
                return Ok(());
            }
        }
        self.emit.stats.note_read();
        if is_own(&entry.event) {
            self.emit.stats.note_dropped();
            return Ok(());
        }
        let mut position = Position::After(entry.micros, Some(id.clone()));
        if entry.loss {
            // The gap comes first, and a stop between the two must read the record again.
            let before = self.last.borrow().clone();
            if streamed {
                // What was lost lies after the last record sent.
                position = before.clone();
                self.stale.set(true);
            }
            let message = entry.event["message"].as_str().unwrap_or("records lost");
            let gap = self.emit.gap(
                "unified_log_loss",
                &format!("possible gap in the unified log: log reported {message}"),
                &id,
                serde_json::json!({ "lost_before_time": entry.event["time"] }),
            );
            self.send(Some(gap), &before)?;
        }
        let record = self.emit.record(id, Some(entry.time), entry.event);
        self.send(Some(record), &position)
    }

    /// From the fields that place a record in the log, which `log stream` and `log show` print
    /// alike, so a record both read keeps one id.
    fn id(&self, entry: &Entry) -> String {
        let place: Vec<&[u8]> = entry.place.iter().map(String::as_bytes).collect();
        self.emit.id(&place)
    }

    fn oversize(&self) -> Result<(), Halt> {
        self.emit.stats.note_read();
        self.emit.stats.note_dropped();
        // Not the time now: during a catch-up that would skip what is still to read.
        let position = self.last.borrow().clone();
        // The same gaps when they are read again from there, so each keeps its id.
        let mut place = String::from_utf8_lossy(&position.encode().0).into_owned();
        let before = self.too_long.replace(self.too_long.get() + 1);
        if before > 0 {
            place = format!("{place}#{before}");
        }
        let gap = self.emit.gap(
            "record_too_long",
            &format!("a unified log record over {MAX_RECORD_BYTES} bytes was dropped"),
            &place,
            serde_json::json!({}),
        );
        self.send(Some(gap), &position)
    }

    fn send(&self, record: Option<Record>, position: &Position) -> Result<(), Halt> {
        if self.last.replace(position.clone()) != *position {
            self.too_long.set(0);
        }
        self.emit.send(record, position.encode())
    }
}

/// `program` with none of the agent's environment, which holds its own config values.
fn log_command(program: &OsStr) -> Command {
    let mut command = Command::new(program);
    command
        .env_clear()
        .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin");
    command
}

fn micros(at: OffsetDateTime) -> i64 {
    i64::try_from(at.unix_timestamp_nanos() / 1_000).unwrap_or(i64::MAX)
}

/// `micros` in the `YYYY-MM-DD HH:MM:SS+0000` form `log show --start` takes.
fn log_time(micros: i64) -> String {
    let at = OffsetDateTime::from_unix_timestamp(micros.div_euclid(1_000_000))
        .unwrap_or(OffsetDateTime::UNIX_EPOCH);
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02}+0000",
        at.year(),
        u8::from(at.month()),
        at.day(),
        at.hour(),
        at.minute(),
        at.second()
    )
}

/// One unified log record, as the macOS endpoint integration's `syslog.jq` writes it.
#[derive(Debug)]
struct Entry {
    /// When it was logged.
    time: OffsetDateTime,
    /// The same, in microseconds since the Unix epoch.
    micros: i64,
    /// A `lossEvent`: `log` reporting records it dropped.
    loss: bool,
    /// The fields that place it in the log, for its id.
    place: Vec<String>,
    /// `time`, `host`, `key`, `process`, `pid`, `uid`, `subsystem`, `category`, `level` and
    /// `message`, each left out when the log has none.
    event: Value,
}

/// The record on one line of `log --style ndjson`. None for a line that is not one, such as the
/// line `log stream` opens with, or an activity, signpost or state event, which the integration
/// leaves out too.
/// An object line that is not JSON, such as one with an invalid UTF-8 byte in a message, is read
/// again with that byte replaced, and is an error when it still does not parse.
fn parse_entry(line: &[u8], host: &str) -> Result<Option<Entry>, String> {
    let line = line.trim_prefix(b"\xEF\xBB\xBF");
    let parsed = match serde_json::from_slice::<Value>(line) {
        Ok(value) => value,
        Err(_) if line.first() != Some(&b'{') => return Ok(None),
        Err(e) => serde_json::from_str(&String::from_utf8_lossy(line))
            .map_err(|_| format!("not JSON: {e}"))?,
    };
    let Value::Object(fields) = parsed else {
        return Ok(None);
    };
    let text = |name: &str| fields.get(name).and_then(Value::as_str);
    let loss = match text("eventType") {
        Some("logEvent") => false,
        Some("lossEvent") => true,
        _ => return Ok(None),
    };
    let stamp = text("timestamp").ok_or("no timestamp")?;
    let time_text = rfc3339(stamp);
    let time = OffsetDateTime::parse(&time_text, &Rfc3339)
        .map_err(|e| format!("timestamp `{stamp}`: {e}"))?;
    let mut event = Map::new();
    event.insert("time".into(), time_text.into());
    event.insert("host".into(), host.into());
    let key = if loss { "hyperi_syslog_loss" } else { "syslog" };
    event.insert("key".into(), key.into());
    if let Some(path) = text("processImagePath").filter(|p| !p.is_empty()) {
        let process = path.rsplit('/').next().unwrap_or(path);
        event.insert("process".into(), process.into());
    }
    for (from, to) in [("processID", "pid"), ("userID", "uid")] {
        if let Some(value) = fields.get(from).filter(|v| !v.is_null()) {
            event.insert(to.into(), value.clone());
        }
    }
    for name in ["subsystem", "category"] {
        if let Some(value) = text(name).filter(|v| !v.is_empty()) {
            event.insert(name.into(), value.into());
        }
    }
    for (from, to) in [("messageType", "level"), ("eventMessage", "message")] {
        if let Some(value) = fields.get(from).filter(|v| !v.is_null()) {
            event.insert(to.into(), value.clone());
        }
    }
    // Not `timestamp`, which `log stream` and `log show` print tens of milliseconds apart, nor
    // `bootUUID`, which `log stream` leaves empty.
    let place = [
        "machTimestamp",
        "processID",
        "threadID",
        "traceID",
        "eventType",
    ]
    .iter()
    .map(|name| fields.get(*name).map_or_default(Value::to_string))
    .collect();
    Ok(Some(Entry {
        micros: micros(time),
        time,
        loss,
        place,
        event: Value::Object(event),
    }))
}

/// `log`'s `2026-11-20 13:33:08.811699+1100` as RFC 3339, `2026-11-20T13:33:08.811699+11:00`.
fn rfc3339(stamp: &str) -> String {
    let mut text = stamp.replacen(' ', "T", 1);
    let bytes = text.as_bytes();
    if let Some(sign) = bytes.len().checked_sub(5)
        && matches!(bytes[sign], b'+' | b'-')
        && bytes[sign + 1..].iter().all(u8::is_ascii_digit)
    {
        text.insert(sign + 3, ':');
    }
    text
}

#[cfg(test)]
mod tests {
    use agent_core::cursor::{Cursors, StoredCursors};
    use agent_core::source::Envelope;
    use tokio::sync::mpsc;
    use tokio_util::sync::CancellationToken;

    use super::*;

    const SSHD: &str = r#"{"traceID":2810524590702596,"eventMessage":"Accepted publickey for admin from 10.0.0.5 port 50122 ssh2","eventType":"logEvent","source":null,"formatString":"%{public}s","activityIdentifier":0,"subsystem":"","category":"","threadID":4421093,"senderImageUUID":"A1","backtrace":{"frames":[]},"bootUUID":"","processImagePath":"/usr/sbin/sshd-session","timestamp":"2026-11-20 13:33:08.811699+1100","senderImagePath":"/usr/sbin/sshd-session","machTimestamp":1234567890123,"messageType":"Default","processImageUUID":"B2","processID":5512,"senderProgramCounter":1,"parentActivityIdentifier":0,"timezoneName":"","userID":0}"#;

    /// The host running the tests may itself be fresh from a boot.
    const SETTLED: Boot = Boot {
        settled: Duration::ZERO,
        ..BOOT
    };

    #[test]
    fn the_agents_own_predicate_holds_the_level_below() {
        let [low, medium, high] =
            [Level::Low, Level::Medium, Level::High].map(|level| default_predicate(level).unwrap());
        assert_eq!(low, medium);
        assert!(!steps_select_less());
        assert!(low.split(" OR (").all(|part| high.contains(part)) && high.len() > low.len());
        for rule in ["\"sshd\"", "COMMAND=", "sessionDidLogin"] {
            assert!(low.contains(rule), "{rule}");
        }
        assert!(high.contains("AUTHREQ_RESULT") && !low.contains("AUTHREQ"));
        assert!(high.contains("com.apple.ManagedClient"));
    }

    /// Two drops with made-up names, the second with every operator and a quote to escape.
    fn noise() -> NoiseFilter {
        NoiseFilter::from_text(
            r#"{"format": 1, "rules": [
                {"id": "one", "source": "macos-log", "process": "syspolicyd", "match": [{"field": "formatString", "prefix": ["a", "b"]}]},
                {"id": "two", "source": "macos-log", "process": "p", "match": [
                    {"field": "processImagePath", "equals": "/usr/libexec/p"},
                    {"field": "category", "equals": ["x", "y"], "not": true},
                    {"field": "eventMessage", "contains": "say \"hi\" \\"},
                    {"field": "subsystem", "suffix": ".z"}]}
            ]}"#,
        )
        .unwrap()
    }

    #[test]
    fn the_noise_is_left_out_of_the_agents_own_predicate_alone() {
        let filtered = concat!(
            r#" AND (NOT (process == "syspolicyd") OR NOT (formatString BEGINSWITH "a" OR formatString BEGINSWITH "b"))"#,
            r#" AND (NOT (process == "p") OR NOT (processImagePath == "/usr/libexec/p")"#,
            r#" OR category == "x" OR category == "y" OR NOT (category LIKE "?*")"#,
            r#" OR NOT (eventMessage CONTAINS "say \"hi\" \\") OR NOT (subsystem ENDSWITH ".z"))"#,
        );
        let UnifiedLogConfig { host, agent, .. } = config();
        let default = default_predicate(Level::START).unwrap();
        let high = default_predicate(Level::High).unwrap();
        assert_ne!(default, high);
        for (own, level, noise, want) in [
            (None, None, noise(), Some(format!("({default}){filtered}"))),
            (
                None,
                Some(Level::High),
                noise(),
                Some(format!("({high}){filtered}")),
            ),
            (None, None, NoiseFilter::default(), None),
            (Some("process == \"x\""), None, noise(), None),
        ] {
            let section = UnifiedLogSection {
                name: "syslog".into(),
                predicate: own.map(str::to_owned),
                level,
                start: StartSection::Now,
                filters: Vec::new(),
            };
            let config = UnifiedLogConfig::from_section(&section, &host, &agent, &noise).unwrap();
            let built_in = if level.is_some() { &high } else { &default };
            assert_eq!(config.predicate, own.unwrap_or(built_in));
            assert_eq!(config.info, own.is_none());
            assert_eq!(config.filtered.map(|f| f.predicate), want, "{own:?}");
        }
    }

    fn own_predicate() -> String {
        default_predicate(Level::High).unwrap()
    }

    fn config() -> UnifiedLogConfig {
        UnifiedLogConfig {
            name: "syslog".into(),
            predicate: own_predicate(),
            filtered: None,
            info: false,
            start: StartSection::Now,
            program: OsString::from("log"),
            event_host: "mac".into(),
            host: Host {
                id: None,
                name: "mac.local".into(),
                os: "macos".into(),
                via: None,
            },
            agent: AgentInfo {
                version: "0".into(),
                id: "a".into(),
            },
        }
    }

    fn run(config: UnifiedLogConfig, cursors: Cursors) -> (Run, mpsc::Receiver<Envelope>) {
        // Room for every record a held catch-up can release at once.
        let (out, receiver) = mpsc::channel(HELD_MAX + 64);
        let ctx = SourceCtx {
            cursors,
            stored: StoredCursors::default(),
            out,
            shutdown: CancellationToken::new(),
            start_no: 1,
            registry: Arc::default(),
        };
        let run = Run {
            emit: Emitter::new(
                "unified_log",
                &config.name,
                StreamId(format!("unified_log:{}", config.name)),
                tags::sources().macos_log,
                (&config.host, &config.agent),
                &ctx,
            ),
            config: Arc::new(config),
            ctx,
            last: RefCell::new(Position::Oldest),
            too_long: Cell::new(0),
            live_room: LIVE_ROOM,
            boot: SETTLED,
            stale: Cell::new(false),
            unfiltered: Arc::default(),
            skipped: Skipped::default(),
        };
        (run, receiver)
    }

    fn sent(receiver: &mut mpsc::Receiver<Envelope>) -> Vec<Envelope> {
        std::iter::from_fn(|| receiver.try_recv().ok()).collect()
    }

    fn with(field: &str, value: &str) -> String {
        with_all(&[(field, value)])
    }

    fn with_all(fields: &[(&str, &str)]) -> String {
        let mut record: Map<String, Value> = serde_json::from_str(SSHD).unwrap();
        for (field, value) in fields {
            record.insert((*field).into(), serde_json::from_str(value).unwrap());
        }
        serde_json::to_string(&record).unwrap()
    }

    #[test]
    fn a_record_becomes_the_event_the_integration_writes() {
        let entry = parse_entry(SSHD.as_bytes(), "mac").unwrap().unwrap();
        assert_eq!(
            entry.event,
            serde_json::json!({
                "time": "2026-11-20T13:33:08.811699+11:00",
                "host": "mac",
                "key": "syslog",
                "process": "sshd-session",
                "pid": 5512,
                "uid": 0,
                "level": "Default",
                "message": "Accepted publickey for admin from 10.0.0.5 port 50122 ssh2",
            }),
            "an empty subsystem and category are left out"
        );
        assert_eq!(
            entry.time,
            OffsetDateTime::parse("2026-11-20T02:33:08.811699Z", &Rfc3339).unwrap()
        );
        assert!(!entry.loss);

        let managed = parse_entry(
            with("subsystem", r#""com.apple.ManagedClient""#).as_bytes(),
            "mac",
        )
        .unwrap()
        .unwrap();
        assert_eq!(managed.event["subsystem"], "com.apple.ManagedClient");
        let loss = parse_entry(with("eventType", r#""lossEvent""#).as_bytes(), "mac")
            .unwrap()
            .unwrap();
        assert_eq!(loss.event["key"], "hyperi_syslog_loss");
        assert!(loss.loss);
        let no_path = parse_entry(with("processImagePath", r#""""#).as_bytes(), "mac")
            .unwrap()
            .unwrap();
        assert!(no_path.event.get("process").is_none());
    }

    #[test]
    fn lines_that_are_not_records_are_passed_over_and_a_bad_time_is_an_error() {
        for line in [
            "Filtering the log data using \"process == \\\"sshd\\\"\"".to_owned(),
            "[1]".to_owned(),
            with("eventType", r#""activityCreateEvent""#),
            with("eventType", r#""signpostEvent""#),
            with("eventType", r#""stateEvent""#),
            r#"{"count":12,"finished":1}"#.to_owned(),
        ] {
            assert!(
                parse_entry(line.as_bytes(), "mac").unwrap().is_none(),
                "{line}"
            );
        }
        for (value, why) in [("null", "no timestamp"), (r#""soon""#, "timestamp `soon`")] {
            let error = parse_entry(with("timestamp", value).as_bytes(), "mac").unwrap_err();
            assert!(error.contains(why), "{value}: {error}");
        }
        let error = parse_entry(b"{\"eventType\":", "mac").unwrap_err();
        assert!(error.contains("not JSON"), "{error}");
    }

    #[test]
    fn a_byte_order_mark_or_an_invalid_byte_still_reads_the_record() {
        let bom = format!("\u{feff}{SSHD}");
        let entry = parse_entry(bom.as_bytes(), "mac").unwrap().unwrap();
        assert_eq!(entry.event["process"], "sshd-session");
        let mut bytes = SSHD.replace("Accepted", "Acc\u{1}pted").into_bytes();
        let at = bytes.iter().position(|&b| b == 1).unwrap();
        bytes[at] = 0xFF;
        let entry = parse_entry(&bytes, "mac").unwrap().unwrap();
        assert!(
            entry.event["message"]
                .as_str()
                .unwrap()
                .starts_with("Acc\u{fffd}pted"),
            "{}",
            entry.event["message"]
        );
    }

    #[test]
    fn the_time_takes_a_colon_in_its_offset_and_a_cursor_round_trips() {
        for (stamp, want) in [
            (
                "2026-11-20 13:33:08.811699+1100",
                "2026-11-20T13:33:08.811699+11:00",
            ),
            (
                "2026-11-20 02:33:08.811699-0330",
                "2026-11-20T02:33:08.811699-03:30",
            ),
            ("2026-11-20 02:33:08Z", "2026-11-20T02:33:08Z"),
        ] {
            assert_eq!(rfc3339(stamp), want);
        }
        assert_eq!(log_time(1_795_227_121_796_318), "2026-11-21 02:12:01+0000");
        for position in [
            Position::Oldest,
            Position::After(1_795_227_121_796_318, None),
            Position::After(1_795_227_121_796_318, Some("9f2c".into())),
        ] {
            assert_eq!(Position::decode(&position.encode()), Ok(position));
        }
        assert_eq!(
            Position::decode(&Cursor(Bytes::from_static(b"s=journal"))),
            Err("s=journal".to_owned())
        );
    }

    #[test]
    fn the_agents_own_records_are_dropped_and_a_loss_sends_a_gap_ahead_of_it() {
        let (run, mut rx) = run(config(), Cursors::new());
        let own = with("processImagePath", r#""/usr/local/bin/hyperi-agent""#);
        let loss = with("eventType", r#""lossEvent""#);
        for line in [SSHD.to_owned(), own, loss, "{not json".to_owned()] {
            run.entry(line.as_bytes(), None, None).unwrap();
        }
        let envelopes = sent(&mut rx);
        let shown: Vec<(&str, &str)> = envelopes
            .iter()
            .filter_map(|e| e.record.as_ref())
            .map(|r| {
                let key = r.event["key"].as_str().unwrap_or_default();
                (key, r.event["reason"].as_str().unwrap_or_default())
            })
            .collect();
        assert_eq!(
            shown,
            [
                ("syslog", ""),
                ("", "unified_log_loss"),
                ("hyperi_syslog_loss", "")
            ]
        );
        let sshd = envelopes[0].record.as_ref().unwrap().id.clone();
        assert_eq!(
            Position::decode(&envelopes[0].cursor),
            Ok(Position::After(1_795_141_988_811_699, Some(sshd)))
        );
        // The broken object line is read, dropped and counted as an error.
        let counts = run.emit.stats.snapshot("syslog");
        assert_eq!(
            (counts.read, counts.dropped, counts.gaps, counts.errors),
            (4, 2, 1, 1)
        );
    }

    #[test]
    fn a_record_both_readers_print_is_sent_once() {
        let (run, mut rx) = run(config(), Cursors::new());
        let entry = parse_entry(SSHD.as_bytes(), "mac").unwrap().unwrap();
        let mut overlap = Overlap {
            opened: entry.micros,
            behind: OVERLAP_MICROS,
            from: i64::MIN,
            ids: HashSet::new(),
            seen: HashSet::new(),
            resume: None,
        };
        let later = with_all(&[
            ("timestamp", r#""2026-11-20 13:33:12.000000+1100""#),
            ("machTimestamp", "1234571890123"),
        ]);
        run.entry(SSHD.as_bytes(), Some(&mut overlap), None)
            .unwrap();
        run.entry(SSHD.as_bytes(), None, Some(&mut overlap))
            .unwrap();
        run.entry(later.as_bytes(), None, Some(&mut overlap))
            .unwrap();
        assert!(overlap.ids.is_empty(), "past the overlap, nothing is held");
        run.entry(SSHD.as_bytes(), None, Some(&mut overlap))
            .unwrap();
        assert_eq!(
            sent(&mut rx).len(),
            3,
            "the stream's copy is skipped while the overlap lasts"
        );
    }

    #[test]
    fn a_restart_sends_what_came_after_the_last_record_sent_or_all_when_show_lacks_it() {
        let t = micros(OffsetDateTime::now_utc());
        let line = |offset: i64, tick: u64| {
            let at =
                OffsetDateTime::from_unix_timestamp_nanos(i128::from(t + offset) * 1_000).unwrap();
            let stamp = format!(
                "{} {:02}:{:02}:{:02}.{:06}+0000",
                at.date(),
                at.hour(),
                at.minute(),
                at.second(),
                at.microsecond()
            );
            with_all(&[
                ("timestamp", &format!("\"{stamp}\"")),
                ("machTimestamp", &tick.to_string()),
            ])
        };
        let (early, near, last, next, late) = (
            line(-500_000, 1),
            line(-20_000, 2),
            line(0, 10),
            line(100_000, 3),
            line(3_000_000, 4),
        );
        let crowd: Vec<String> = (0..=HELD_MAX)
            .map(|i| {
                line(
                    -1_500_000 + i64::try_from(i).unwrap(),
                    100 + u64::try_from(i).unwrap(),
                )
            })
            .collect();
        let crowded: Vec<&String> = crowd.iter().chain([&last]).collect();
        for (show, want) in [
            // `near` is close enough before `last` that the stream may have delivered it after.
            (vec![&early, &near, &last, &next], vec![&near, &next]),
            (vec![&early, &near, &late], vec![&early, &near, &late]),
            (vec![&early, &near], vec![&early, &near]),
            // Past HELD_MAX every record is sent, `last` again too.
            (crowded.clone(), crowded.clone()),
        ] {
            let (run, mut rx) = run(config(), Cursors::new());
            let id = run.id(&parse_entry(last.as_bytes(), "mac").unwrap().unwrap());
            let mut overlap = Overlap {
                opened: t + 10_000_000,
                behind: OVERLAP_MICROS,
                from: i64::MIN,
                ids: HashSet::new(),
                seen: HashSet::new(),
                resume: Some(Resume {
                    after: t + 40_000,
                    id,
                    held: Vec::new(),
                    bytes: 0,
                }),
            };
            for line in &show {
                run.entry(line.as_bytes(), Some(&mut overlap), None)
                    .unwrap();
            }
            run.release(&mut overlap, i64::MIN).unwrap();
            let time = |line: &String| {
                parse_entry(line.as_bytes(), "mac").unwrap().unwrap().event["time"].clone()
            };
            let sent: Vec<Value> = sent(&mut rx)
                .into_iter()
                .filter_map(|e| e.record)
                .map(|r| r.event["time"].clone())
                .collect();
            let want: Vec<Value> = want.into_iter().map(time).collect();
            assert_eq!(sent, want, "log show read {} records", show.len());
        }
    }

    #[test]
    fn a_restart_behind_the_last_record_sent_reads_from_now_after_a_gap() {
        let stream = StreamId("unified_log:syslog".into());
        let now = micros(OffsetDateTime::now_utc());
        for (ahead, gap) in [(60_000_000, true), (500_000, false)] {
            let stored = Position::After(now + ahead, Some("9f2c".into()));
            let (run, mut rx) = run(config(), Cursors::from([(stream.clone(), stored.encode())]));
            let from = run.starting_position().unwrap();
            let envelopes = sent(&mut rx);
            if !gap {
                assert_eq!(from, stored, "within a second, {ahead} us");
                assert!(envelopes.is_empty());
                continue;
            }
            let [envelope] = envelopes.as_slice() else {
                panic!("one gap, not {envelopes:?}")
            };
            let event = &envelope.record.as_ref().unwrap().event;
            assert_eq!(event["reason"], "clock_stepped_back");
            assert_eq!(event["last_sent_time"], log_time(now + ahead));
            let Ok(Position::After(at, None)) = Position::decode(&envelope.cursor) else {
                panic!("the cursor moves to the time now: {:?}", envelope.cursor)
            };
            assert!((now..now + 5_000_000).contains(&at), "{at}");
            assert_eq!(from, Position::After(at, None));
        }
    }

    #[test]
    fn a_catch_up_from_a_time_sends_what_came_after_it_and_a_loss_keeps_its_place_until_sent() {
        let (run, mut rx) = run(config(), Cursors::new());
        let parsed = |line: &str| parse_entry(line.as_bytes(), "mac").unwrap().unwrap();
        let sshd = parsed(SSHD);
        let loss = with_all(&[
            ("eventType", r#""lossEvent""#),
            ("timestamp", r#""2026-11-20 13:33:10.000000+1100""#),
        ]);
        let mut overlap = Overlap {
            opened: sshd.micros,
            behind: OVERLAP_MICROS,
            from: sshd.micros,
            ids: HashSet::new(),
            seen: HashSet::new(),
            resume: None,
        };
        let early = with_all(&[("timestamp", r#""2026-11-20 13:33:08.000000+1100""#)]);
        for line in [&early, SSHD, &loss] {
            run.entry(line.as_bytes(), Some(&mut overlap), None)
                .unwrap();
        }
        let cursors: Vec<Position> = sent(&mut rx)
            .iter()
            .map(|e| Position::decode(&e.cursor).unwrap())
            .collect();
        let after = |line: &str| {
            let entry = parsed(line);
            Position::After(entry.micros, Some(run.id(&entry)))
        };
        assert_eq!(cursors, [after(SSHD), after(SSHD), after(&loss)]);
        assert!(!run.stale.get());

        // The stream prints the loss that was read, which still stands for records it lost.
        run.entry(loss.as_bytes(), None, Some(&mut overlap))
            .unwrap();
        assert!(sent(&mut rx).is_empty());
        assert!(run.stale.get());
    }

    #[test]
    fn a_record_too_long_keeps_the_last_position_not_the_time_now() {
        let stored = Position::After(1_000_000, Some("9f2c".into()));
        let stream = StreamId("unified_log:syslog".into());
        let (run, mut rx) = run(config(), Cursors::from([(stream, stored.encode())]));
        assert_eq!(run.starting_position().unwrap(), stored);
        run.oversize().unwrap();
        run.entry(SSHD.as_bytes(), None, None).unwrap();
        run.oversize().unwrap();
        let envelopes = sent(&mut rx);
        let reasons: Vec<&Value> = envelopes
            .iter()
            .map(|e| &e.record.as_ref().unwrap().event["reason"])
            .collect();
        assert_eq!(
            reasons,
            [
                &Value::from("record_too_long"),
                &Value::Null,
                &Value::from("record_too_long")
            ]
        );
        assert_eq!(Position::decode(&envelopes[0].cursor), Ok(stored));
        assert_eq!(envelopes[2].cursor, envelopes[1].cursor);
        let id = |envelope: &Envelope| envelope.record.as_ref().unwrap().id.clone();
        assert_ne!(id(&envelopes[0]), id(&envelopes[2]));
        run.oversize().unwrap();
        let next = id(&sent(&mut rx)[0]);
        assert_ne!(next, id(&envelopes[2]), "the next one is another gap");

        let stream = StreamId("unified_log:syslog".into());
        let stored = Cursors::from([(stream, envelopes[1].cursor.clone())]);
        let (again, mut rx) = super::tests::run(config(), stored);
        again.starting_position().unwrap();
        again.oversize().unwrap();
        again.oversize().unwrap();
        let ids: Vec<_> = sent(&mut rx).iter().map(id).collect();
        assert_eq!(ids, [id(&envelopes[2]), next], "read again");
    }

    #[test]
    fn show_catches_up_from_a_second_before_the_cursor_to_after_the_stream_opened() {
        let (run, _rx) = run(config(), Cursors::new());
        let opened = 1_795_227_121_796_318;
        let args = run.show_args(&Position::After(opened - 60_000_000, None), opened);
        assert_eq!(
            args,
            [
                "show",
                "--style",
                "ndjson",
                "--loss",
                "--predicate",
                &own_predicate(),
                "--start",
                "2026-11-21 02:11:00+0000",
                "--end",
                "2026-11-21 02:12:03+0000"
            ]
        );
        assert_eq!(&run.show_args(&Position::Oldest, opened)[6..7], ["--end"]);
        assert_eq!(
            run.stream_args(),
            [
                "stream",
                "--style",
                "ndjson",
                "--level",
                "default",
                "--predicate",
                &own_predicate(),
            ]
        );
        let with_info = UnifiedLogConfig {
            info: true,
            ..config()
        };
        let run = self::run(with_info, Cursors::default()).0;
        assert_eq!(run.stream_args()[3..5], ["--level", "info"]);
        let shown = run.show_args(&Position::Oldest, opened);
        assert!(shown.contains(&"--info".to_owned()), "{shown:?}");
    }

    #[test]
    fn a_program_that_cannot_run_is_named_at_build() {
        let mut config = config();
        config.program = OsString::from("log-not-installed");
        let error = UnifiedLogSource::try_new(config).unwrap_err().to_string();
        assert!(
            error.contains("`syslog`") && error.contains("log-not-installed"),
            "{error}"
        );
    }

    /// A stand-in for `log` whose nth `show` prints `show.<n>`, then takes a second where
    /// `slow.<n>` is and hangs where `hang.<n>` is, and whose nth `stream` prints the banner then `stream.<n>`. It notes each call's arguments
    /// and the names in its environment.
    #[cfg(unix)]
    fn fake_log(dir: &std::path::Path) -> OsString {
        use std::os::unix::fs::PermissionsExt;
        let script = dir.join("log");
        let text = format!(
            "#!/bin/sh\necho \"$@\" >> '{d}/calls'\nenv | cut -d= -f1 >> '{d}/env'\nn=$(grep -c \"^$1\" '{d}/calls')\ncase \"$1\" in\n  help) exit 64 ;;\n  show) [ ! -e '{d}/show.'$n ] || cat '{d}/show.'$n; [ ! -e '{d}/slow.'$n ] || sleep 1; [ ! -e '{d}/hang.'$n ] || exec sleep 30 ;;\n  stream) echo 'Filtering the log data'; cat '{d}/stream.'$n 2>/dev/null; exec sleep 30 ;;\nesac\n",
            d = dir.display()
        );
        std::fs::write(&script, text).unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        script.into_os_string()
    }

    /// How long a test waits for what must come.
    #[cfg(unix)]
    const WAIT: Duration = Duration::from_secs(60);

    /// `at` as `log` prints a time.
    #[cfg(unix)]
    fn stamp(at: OffsetDateTime) -> String {
        format!(
            "{} {:02}:{:02}:{:02}.{:06}+0000",
            at.date(),
            at.hour(),
            at.minute(),
            at.second(),
            at.microsecond()
        )
    }

    /// A record logged at `when`. `log` prints its `tick` alike in both readers, and its time can
    /// differ.
    #[cfg(unix)]
    fn at(when: &str, tick: u64) -> String {
        with_all(&[
            ("timestamp", &format!("\"{when}\"")),
            ("machTimestamp", &tick.to_string()),
        ])
    }

    /// The verb of each call the `fake_log` in `dir` has had.
    #[cfg(unix)]
    fn calls(dir: &std::path::Path) -> Vec<String> {
        std::fs::read_to_string(dir.join("calls"))
            .unwrap()
            .lines()
            .map(|c| c.split(' ').next().unwrap().to_owned())
            .collect()
    }

    /// A source on the `fake_log` in `dir`, over a pipeline with room for `room` records, resuming
    /// from 5 seconds before `now`, holding `live_room` bytes of the stream.
    #[cfg(unix)]
    struct Started {
        rx: mpsc::Receiver<Envelope>,
        registry: Arc<agent_core::source_stats::SourceRegistry>,
        shutdown: CancellationToken,
        task: JoinHandle<Result<(), SourceError>>,
    }

    #[cfg(unix)]
    impl Started {
        fn new(dir: &std::path::Path, now: OffsetDateTime, room: usize, live_room: usize) -> Self {
            Self::after_boot(dir, now, (room, live_room), SETTLED)
        }

        fn after_boot(
            dir: &std::path::Path,
            now: OffsetDateTime,
            rooms: (usize, usize),
            boot: Boot,
        ) -> Self {
            let cursor = Position::After(micros(now) - 5_000_000, None).encode();
            Self::from(dir, cursor, rooms, boot)
        }

        fn from(
            dir: &std::path::Path,
            cursor: Cursor,
            (room, live_room): (usize, usize),
            boot: Boot,
        ) -> Self {
            let mut config = config();
            config.program = fake_log(dir);
            let mut source = UnifiedLogSource::try_new(config).unwrap();
            source.live_room = live_room;
            source.boot = boot;
            Self::over(&source, cursor, room)
        }

        /// `source`, reading on from `cursor`.
        fn over(source: &UnifiedLogSource, cursor: Cursor, room: usize) -> Self {
            let (out, rx) = mpsc::channel(room);
            let shutdown = CancellationToken::new();
            let registry = Arc::default();
            let task = source.spawn(SourceCtx {
                cursors: Cursors::from([(StreamId("unified_log:syslog".into()), cursor)]),
                stored: StoredCursors::default(),
                out,
                shutdown: shutdown.clone(),
                start_no: 1,
                registry: Arc::clone(&registry),
            });
            Self {
                rx,
                registry,
                shutdown,
                task,
            }
        }

        async fn take(&mut self, count: usize) -> Vec<Envelope> {
            let mut got = Vec::new();
            while got.len() < count {
                let envelope = tokio::time::timeout(WAIT, self.rx.recv()).await;
                got.push(envelope.unwrap().unwrap());
            }
            got
        }

        async fn stop(self) {
            self.shutdown.cancel();
            drop(self.rx);
            self.task.await.unwrap().unwrap();
        }
    }

    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread")]
    async fn a_loss_the_stream_reports_is_read_back_through_show() {
        let dir = tempfile::tempdir().unwrap();
        let now = OffsetDateTime::now_utc();
        let ago = |millis: i64| stamp(now - time::Duration::milliseconds(millis));
        let minute_on = stamp(now + time::Duration::MINUTE);
        let (sent, missed) = (at(&ago(900), 1), at(&ago(600), 2));
        let loss = with_all(&[
            ("eventType", r#""lossEvent""#),
            ("timestamp", &format!("\"{}\"", ago(300))),
            ("machTimestamp", "3"),
        ]);
        let behind = at(&ago(200), 4);
        for (name, lines) in [
            ("stream.1", vec![&sent, &loss, &behind]),
            ("show.2", vec![&sent, &missed, &behind]),
            ("stream.2", vec![&at(&minute_on, 5)]),
        ] {
            let text: String = lines.into_iter().flat_map(|l| [l.as_str(), "\n"]).collect();
            std::fs::write(dir.path().join(name), text).unwrap();
        }
        let mut source = Started::new(dir.path(), now, 64, LIVE_ROOM);
        let got = source.take(6).await;
        source.stop().await;
        let shown: Vec<&Value> = got
            .iter()
            .map(|e| &e.record.as_ref().unwrap().event)
            .map(|event| event.get("reason").unwrap_or_else(|| &event["time"]))
            .collect();
        assert_eq!(
            shown,
            [
                &Value::from(rfc3339(&ago(900))),
                &Value::from("unified_log_loss"),
                &Value::from(rfc3339(&ago(300))),
                &Value::from(rfc3339(&ago(600))),
                &Value::from(rfc3339(&ago(200))),
                &Value::from(rfc3339(&minute_on)),
            ],
            "what the stream dropped and printed after the loss comes from `log show`"
        );
        assert_eq!(
            (&got[1].cursor, &got[2].cursor),
            (&got[0].cursor, &got[0].cursor),
            "the loss keeps the cursor behind the records it dropped"
        );
        assert_eq!(calls(dir.path())[1..], ["stream", "show", "stream", "show"]);
    }

    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread")]
    async fn a_stream_past_its_room_ends_and_show_reads_the_rest() {
        let dir = tempfile::tempdir().unwrap();
        let now = OffsetDateTime::now_utc();
        let ago = |millis: i64| stamp(now - time::Duration::milliseconds(millis));
        let (first, second, over) = (at(&ago(900), 1), at(&ago(600), 2), at(&ago(300), 3));
        let lines = format!("{first}\n{second}\n{over}\n");
        std::fs::write(dir.path().join("stream.1"), &lines).unwrap();
        std::fs::write(dir.path().join("show.2"), &lines).unwrap();
        // The catch-up holds the stream until all three lines have come, and two fit.
        std::fs::write(dir.path().join("slow.1"), "").unwrap();
        let mut source = Started::new(dir.path(), now, 1, first.len() * 2 + 300);
        let queued = tokio::time::timeout(WAIT, async {
            while source.registry.source("syslog").snapshot("syslog").depth < 2 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        });
        queued.await.unwrap();
        // Past the first wait before the stream opens again.
        tokio::time::sleep(REOPEN_MIN * 2).await;
        assert_eq!(
            calls(dir.path())[1..],
            ["stream", "show"],
            "nothing restarts while the pipeline takes nothing"
        );
        let times: Vec<Value> = source
            .take(3)
            .await
            .into_iter()
            .map(|e| e.record.unwrap().event["time"].clone())
            .collect();
        assert_eq!(
            times,
            [rfc3339(&ago(900)), rfc3339(&ago(600)), rfc3339(&ago(300))]
        );
        let reopened = tokio::time::timeout(WAIT, async {
            while calls(dir.path())[1..] != ["stream", "show", "stream", "show"] {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        });
        assert!(reopened.await.is_ok(), "the third line passed the room");
        source.stop().await;
    }

    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread")]
    async fn a_stop_during_the_catch_up_sends_nothing_from_the_stream() {
        let dir = tempfile::tempdir().unwrap();
        let now = OffsetDateTime::now_utc();
        let (old, live) = (stamp(now - time::Duration::SECOND), stamp(now));
        std::fs::write(dir.path().join("show.1"), format!("{}\n", at(&old, 1))).unwrap();
        std::fs::write(dir.path().join("hang.1"), "").unwrap();
        std::fs::write(dir.path().join("stream.1"), format!("{}\n", at(&live, 2))).unwrap();
        let mut source = Started::new(dir.path(), now, 64, LIVE_ROOM);
        let sent = source.take(1).await.remove(0).record.unwrap();
        assert_eq!(sent.event["time"], rfc3339(&old));
        source.shutdown.cancel();
        let after = tokio::time::timeout(WAIT, source.rx.recv()).await.unwrap();
        assert!(
            after.is_none(),
            "its cursor is past what `log show` had left: {after:?}"
        );
        source.task.await.unwrap().unwrap();
    }

    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread")]
    async fn a_restart_catches_up_through_show_then_follows_the_stream() {
        let dir = tempfile::tempdir().unwrap();
        let now = OffsetDateTime::now_utc();
        let second = time::Duration::SECOND;
        let (older, both, newer) = (
            stamp(now - second * 2),
            // Ahead, so it is near the moment the stream opens however long that takes.
            stamp(now + second * 60),
            stamp(now + second * 90),
        );
        let show = format!("{}\n{}\n", at(&older, 1), at(&both, 2));
        std::fs::write(dir.path().join("show.1"), show).unwrap();
        let both_streamed = stamp(now + second * 60 + time::Duration::milliseconds(40));
        let stream = format!("{}\n{}\n", at(&both_streamed, 2), at(&newer, 3));
        std::fs::write(dir.path().join("stream.1"), stream).unwrap();
        let mut config = config();
        config.program = fake_log(dir.path());
        let mut source = UnifiedLogSource::try_new(config).unwrap();
        source.boot = SETTLED;
        let cursor = Position::After(micros(now - second * 5), None).encode();
        let (out, mut rx) = mpsc::channel(16);
        let shutdown = CancellationToken::new();
        let task = source.spawn(SourceCtx {
            cursors: Cursors::from([(StreamId("unified_log:syslog".into()), cursor)]),
            stored: StoredCursors::default(),
            out,
            shutdown: shutdown.clone(),
            start_no: 1,
            registry: Arc::default(),
        });
        let mut times = Vec::new();
        while times.len() < 3 {
            let envelope = tokio::time::timeout(std::time::Duration::from_secs(10), rx.recv())
                .await
                .unwrap()
                .unwrap();
            times.push(envelope.record.unwrap().event["time"].clone());
        }
        let late = tokio::time::timeout(std::time::Duration::from_millis(300), rx.recv()).await;
        assert!(late.is_err(), "nothing more: {late:?}");
        shutdown.cancel();
        task.await.unwrap().unwrap();
        assert_eq!(
            times,
            [rfc3339(&older), rfc3339(&both), rfc3339(&newer)],
            "the record both printed is sent once"
        );
        assert_eq!(
            calls(dir.path()),
            ["help", "stream", "show"],
            "the stream opens first"
        );
        // The shell sets PWD, SHLVL and `_` itself.
        let env = std::fs::read_to_string(dir.path().join("env")).unwrap();
        let passed: Vec<&str> = env
            .lines()
            .filter(|name| !["PATH", "PWD", "OLDPWD", "SHLVL", "_"].contains(name))
            .collect();
        assert_eq!(
            passed,
            Vec::<&str>::new(),
            "the agent's environment stays behind"
        );
    }

    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread")]
    async fn after_a_boot_show_alone_reads_the_log_and_sends_a_late_record_once() {
        let dir = tempfile::tempdir().unwrap();
        let now = OffsetDateTime::now_utc();
        let ago = |millis: i64| stamp(now - time::Duration::milliseconds(millis));
        let (first, late, second, third) = (
            at(&ago(900), 1),
            at(&ago(700), 2),
            at(&ago(500), 3),
            at(&ago(300), 4),
        );
        for (name, lines) in [
            ("show.1", vec![&first, &second]),
            ("show.2", vec![&first, &late, &second]),
            ("show.3", vec![&first, &late, &second, &third]),
        ] {
            let text: String = lines.into_iter().flat_map(|l| [l.as_str(), "\n"]).collect();
            std::fs::write(dir.path().join(name), text).unwrap();
        }
        let boot = Boot {
            settled: Duration::MAX,
            every: Duration::from_millis(10),
            ..BOOT
        };
        let mut source = Started::after_boot(dir.path(), now, (64, LIVE_ROOM), boot);
        let times: Vec<Value> = source
            .take(4)
            .await
            .into_iter()
            .map(|e| e.record.unwrap().event["time"].clone())
            .collect();
        source.stop().await;
        assert_eq!(times, [900, 500, 700, 300].map(|m| rfc3339(&ago(m))));
        let calls = calls(dir.path());
        assert!(
            calls[1..].iter().all(|call| call == "show"),
            "the stream stays closed: {calls:?}"
        );
    }

    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread")]
    async fn a_restart_just_after_a_boot_reads_what_was_stored_late() {
        type Uptime = fn() -> Duration;
        let now = OffsetDateTime::now_utc();
        let ago = |secs: i64| stamp(now - time::Duration::seconds(secs));
        let (late, sent, new) = (at(&ago(20), 1), at(&ago(10), 2), at(&ago(1), 3));
        let started = |lines: &[&String], cursor: Cursor, uptime: Uptime| {
            let dir = tempfile::tempdir().unwrap();
            let text: String = lines.iter().flat_map(|l| [l.as_str(), "\n"]).collect();
            std::fs::write(dir.path().join("show.1"), text).unwrap();
            let boot = Boot {
                settled: Duration::MAX,
                every: Duration::from_millis(10),
                uptime,
            };
            let source = Started::from(dir.path(), cursor, (64, LIVE_ROOM), boot);
            (source, dir)
        };
        let old = Position::After(micros(now) - 60_000_000, None).encode();
        let (mut source, _dir) = started(&[&sent], old, || Duration::from_mins(1));
        let cursor = source.take(1).await.remove(0).cursor;
        source.stop().await;

        // (the time since the boot, the seconds ago of each record sent)
        let cases: [(Uptime, &[i64]); 2] = [
            (|| Duration::from_mins(1), &[20, 10, 1]),
            // The last record was sent before the boot, so none is stored late.
            (|| Duration::from_secs(5), &[1]),
        ];
        for (uptime, want) in cases {
            let (mut source, _dir) = started(&[&late, &sent, &new], cursor.clone(), uptime);
            let times: Vec<Value> = source
                .take(want.len())
                .await
                .into_iter()
                .map(|e| e.record.unwrap().event["time"].clone())
                .collect();
            source.stop().await;
            let want: Vec<String> = want.iter().map(|secs| rfc3339(&ago(*secs))).collect();
            assert_eq!(times, want);
        }
    }

    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread")]
    async fn once_the_mac_settles_the_stream_takes_over_with_nothing_sent_twice() {
        // Each look at the time since the boot is a second after the one before.
        static LOOKS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let dir = tempfile::tempdir().unwrap();
        let now = OffsetDateTime::now_utc();
        // Ahead, so they are near the moment the stream opens however long that takes.
        let minute = time::Duration::MINUTE;
        let (shown, streamed) = (stamp(now + minute), stamp(now + minute * 2));
        for show in ["show.1", "show.2", "show.3"] {
            std::fs::write(dir.path().join(show), format!("{}\n", at(&shown, 1))).unwrap();
        }
        let lines = format!("{}\n{}\n", at(&shown, 1), at(&streamed, 2));
        std::fs::write(dir.path().join("stream.1"), lines).unwrap();
        let boot = Boot {
            settled: Duration::from_secs(2),
            every: Duration::from_millis(10),
            uptime: || Duration::from_secs(LOOKS.fetch_add(1, Ordering::Relaxed)),
        };
        let mut source = Started::after_boot(dir.path(), now, (64, LIVE_ROOM), boot);
        let times: Vec<Value> = source
            .take(2)
            .await
            .into_iter()
            .map(|e| e.record.unwrap().event["time"].clone())
            .collect();
        source.stop().await;
        assert_eq!(times, [rfc3339(&shown), rfc3339(&streamed)]);
        assert_eq!(calls(dir.path())[1..], ["show", "show", "stream", "show"]);
    }

    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread")]
    async fn drops_macos_refuses_to_either_reader_leave_nothing_out_and_only_then() {
        use std::os::unix::fs::PermissionsExt;
        let now = OffsetDateTime::now_utc();
        // The first is one the drops hide.
        let [hidden, shown, live] =
            [-3, -2, 60].map(|seconds| stamp(now + time::Duration::seconds(seconds)));
        let both = format!("{}\n{}\n", at(&hidden, 1), at(&shown, 2));
        let one = format!("{}\n", at(&shown, 2));
        let streamed = format!("{}\n", at(&live, 3));
        let (both, one, streamed) = (both.as_str(), one.as_str(), streamed.as_str());
        // More than a command line takes.
        let long = format!(
            r#"{{"format": 1, "rules": [{{"id": "one", "source": "macos-log", "process": "p", "match": [{{"field": "category", "equals": "{}"}}]}}]}}"#,
            "x".repeat(3 << 20)
        );
        let long = NoiseFilter::from_text(&long).unwrap();
        // (the readers refused the drops, the status, what each `show` and `stream` that isn't
        // refused prints, what is sent, or `None` where the source fails)
        for (refused, status, noise, shows, streams, want) in [
            (
                "show stream",
                64,
                noise(),
                &[both][..],
                &[streamed][..],
                Some(&[&hidden, &shown, &live][..]),
            ),
            (
                "show",
                64,
                noise(),
                &[both],
                &["", streamed],
                Some(&[&hidden, &shown, &live]),
            ),
            (
                "stream",
                64,
                noise(),
                &[one, both],
                &[streamed],
                Some(&[&shown, &hidden, &shown, &live]),
            ),
            (
                "none",
                0,
                long,
                &[both],
                &[streamed],
                Some(&[&hidden, &shown, &live]),
            ),
            ("show stream", 1, noise(), &[both], &[streamed], None),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let config = UnifiedLogConfig {
                program: fake_log(dir.path()),
                filtered: Filtered::new(&own_predicate(), &noise),
                ..config()
            };
            let real = dir.path().join("real");
            std::fs::rename(&config.program, &real).unwrap();
            let text = format!(
                "#!/bin/sh\ncase \"{refused}@@$*\" in *\"$1\"*@@*'OR NOT'*) exit {status} ;; esac\nexec '{}' \"$@\"\n",
                real.display()
            );
            std::fs::write(&config.program, text).unwrap();
            let executable = std::fs::Permissions::from_mode(0o755);
            std::fs::set_permissions(&config.program, executable).unwrap();
            for (verb, prints) in [("show", shows), ("stream", streams)] {
                for (n, text) in (1..).zip(prints) {
                    std::fs::write(dir.path().join(format!("{verb}.{n}")), text).unwrap();
                }
            }
            let mut source = UnifiedLogSource::try_new(config).unwrap();
            source.boot = SETTLED;
            let mut started = Started::over(
                &source,
                Position::After(micros(now) - 5_000_000, None).encode(),
                16,
            );
            if let Some(want) = want {
                let got = started.take(want.len()).await;
                let times = got
                    .into_iter()
                    .map(|e| e.record.unwrap().event["time"].clone());
                let want: Vec<Value> = want.iter().map(|when| rfc3339(when).into()).collect();
                assert_eq!(times.collect::<Vec<_>>(), want, "{refused}");
                assert!(started.registry.noise_drops().is_empty());
                started.stop().await;
                assert!(
                    source.unfiltered.load(Ordering::Relaxed),
                    "over a restart too"
                );
            } else {
                let error = tokio::time::timeout(WAIT, started.task).await.unwrap();
                let error = error.unwrap().unwrap_err();
                assert!(error.message.contains("log show ended with"));
                assert!(started.registry.noise_drops().iter().eq(["one", "two"]));
            }
        }
    }

    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread")]
    async fn a_restart_while_the_mac_settles_sends_a_record_that_came_late() {
        let now = OffsetDateTime::now_utc();
        let ago = |seconds: i64| stamp(now - time::Duration::seconds(seconds));
        let (late, last) = (at(&ago(7), 1), at(&ago(5), 2));
        // (how long the Mac has been up, whether the late record is sent)
        for (uptime, is_sent) in [
            ((|| Duration::from_secs(60)) as fn() -> Duration, true),
            // It settled in the meantime, and the last record is from before that.
            (|| Duration::from_secs(182), true),
            (|| Duration::from_secs(3600), false),
            // The last record is of the boot before.
            (|| Duration::from_secs(2), false),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let mut config = config();
            config.program = fake_log(dir.path());
            for show in ["show.1", "show.2"] {
                std::fs::write(dir.path().join(show), format!("{late}\n{last}\n")).unwrap();
            }
            std::fs::write(dir.path().join("stream.1"), at(&ago(-60), 3) + "\n").unwrap();
            let mut source = UnifiedLogSource::try_new(config).unwrap();
            source.boot.uptime = uptime;
            let start = Position::After(micros(now) - 6_000_000, None);
            let mut before = Started::over(&source, start.encode(), 16);
            let cursor = before.take(1).await.remove(0).cursor;
            before.stop().await;
            let _ = std::fs::remove_file(dir.path().join("calls"));
            let position = Position::decode(&cursor).unwrap();
            let mut again = Started::over(&source, position.encode(), 16);
            if !is_sent && uptime() < source.boot.settled {
                // The live stream stays closed, so there is nothing to wait for but time.
                let early = tokio::time::timeout(Duration::from_secs(2), again.take(1)).await;
                assert!(early.is_err(), "sent twice: {early:?}");
            } else {
                let got = again.take(1).await.remove(0).record.unwrap();
                let want = rfc3339(&ago(if is_sent { 7 } else { -60 }));
                assert_eq!(got.event["time"], want, "{:?}", uptime());
            }
            again.stop().await;
        }
    }

    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread")]
    async fn a_failing_log_ends_the_source_with_its_status_and_stderr() {
        use std::os::unix::fs::PermissionsExt;
        let cursor = Position::After(micros(OffsetDateTime::now_utc()), None).encode();
        for (failing, want) in [
            ("stream", "log stream ended with"),
            ("show", "log show ended with"),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let script = dir.path().join("log");
            let text = format!(
                "#!/bin/sh\ncase \"$1\" in\n  help) exit 64 ;;\n  {failing}) echo 'not permitted' >&2; exit 1 ;;\n  stream) echo 'Filtering the log data'; exec sleep 30 ;;\nesac\n"
            );
            std::fs::write(&script, text).unwrap();
            std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
            let mut config = config();
            config.program = script.into_os_string();
            let mut source = UnifiedLogSource::try_new(config).unwrap();
            source.boot = SETTLED;
            let (out, _rx) = mpsc::channel(16);
            let shutdown = CancellationToken::new();
            let _stop = shutdown.clone().drop_guard();
            let task = source.spawn(SourceCtx {
                cursors: Cursors::from([(StreamId("unified_log:syslog".into()), cursor.clone())]),
                stored: StoredCursors::default(),
                out,
                shutdown,
                start_no: 1,
                registry: Arc::default(),
            });
            let error = tokio::time::timeout(std::time::Duration::from_secs(10), task)
                .await
                .unwrap()
                .unwrap()
                .unwrap_err()
                .message;
            assert!(
                error.contains(want) && error.contains("not permitted"),
                "{failing}: {error}"
            );
        }
    }
}

/// Against the Mac's own unified log, written to with `logger`. A test skips, saying why, when
/// this account can't read the log.
#[cfg(all(test, target_os = "macos"))]
mod on_macos {
    use agent_core::cursor::{Cursors, StoredCursors};
    use agent_core::source::Envelope;
    use tokio::sync::mpsc;
    use tokio_util::sync::CancellationToken;

    use super::*;

    fn readable() -> bool {
        let works = Command::new("/usr/bin/log")
            .args(["show", "--last", "1m", "--style", "ndjson"])
            .stdout(Stdio::null())
            .status()
            .is_ok_and(|s| s.success());
        if !works {
            assert!(
                std::env::var_os("CI").is_none(),
                "`log show` fails on this CI runner, so these tests would test nothing"
            );
            eprintln!("skipping: `log show` fails for this account");
        }
        works
    }

    fn source(tag: &str) -> UnifiedLogSource {
        let host = Host {
            id: None,
            name: agent_core::platform::host_name(),
            os: "macos".into(),
            via: None,
        };
        let agent = AgentInfo {
            version: "0".into(),
            id: "test".into(),
        };
        let section = UnifiedLogSection {
            name: "syslog".into(),
            predicate: Some(format!("eventMessage CONTAINS \"{tag}\"")),
            level: None,
            start: StartSection::Now,
            filters: Vec::new(),
        };
        let config =
            UnifiedLogConfig::from_section(&section, &host, &agent, &NoiseFilter::default())
                .unwrap();
        let mut source = UnifiedLogSource::try_new(config).unwrap();
        // These test the stream, on a Mac that may have just booted.
        source.boot.settled = Duration::ZERO;
        source
    }

    fn start(
        source: &UnifiedLogSource,
        cursors: Cursors,
    ) -> (
        mpsc::Receiver<Envelope>,
        CancellationToken,
        JoinHandle<Result<(), SourceError>>,
    ) {
        let (out, rx) = mpsc::channel(64);
        let shutdown = CancellationToken::new();
        let task = source.spawn(SourceCtx {
            cursors,
            stored: StoredCursors::default(),
            out,
            shutdown: shutdown.clone(),
            start_no: 1,
            registry: Arc::default(),
        });
        (rx, shutdown, task)
    }

    fn write(message: &str) {
        let status = Command::new("logger").arg(message).status();
        assert!(status.is_ok_and(|s| s.success()), "logger did not write");
    }

    /// Every envelope up to the record whose message ends with `want`, or the source's error.
    async fn until(
        rx: &mut mpsc::Receiver<Envelope>,
        task: &mut JoinHandle<Result<(), SourceError>>,
        want: &str,
    ) -> Vec<Envelope> {
        let mut got = Vec::new();
        loop {
            let envelope = tokio::select! {
                envelope = tokio::time::timeout(Duration::from_secs(30), rx.recv()) => {
                    envelope.unwrap_or_else(|_| panic!("no `{want}` within 30 s: {got:?}"))
                }
                ended = &mut *task => panic!("the source ended: {ended:?}"),
            };
            let envelope = envelope.unwrap();
            let found = envelope
                .record
                .as_ref()
                .and_then(|r| r.event["message"].as_str())
                .is_some_and(|m| m.ends_with(want));
            got.push(envelope);
            if found {
                return got;
            }
        }
    }

    /// Without the noise drops, with them, and with a field `log` doesn't know.
    #[test]
    fn log_takes_the_agents_own_predicate_and_the_drops_in_it_and_refuses_a_bad_one_with_64() {
        if !readable() {
            return;
        }
        let drop = |field: &str| {
            let text = format!(
                r#"{{"format": 1, "rules": [{{"id": "a", "source": "macos-log", "process": "syspolicyd", "match": [
                    {{"field": "processImagePath", "equals": "/usr/libexec/syspolicyd"}},
                    {{"field": "formatString", "prefix": "say \"hi\" \\"}},
                    {{"field": "{field}", "equals": "x", "not": true}}]}}]}}"#
            );
            NoiseFilter::from_text(&text).unwrap()
        };
        let own = default_predicate(Level::High).unwrap();
        let with = |field: &str| Filtered::new(&own, &drop(field)).unwrap().predicate;
        for (predicate, status) in [
            (own.clone(), 0),
            (with("category"), 0),
            (with("noSuchField"), REFUSED),
        ] {
            let output = Command::new("/usr/bin/log")
                .args(["show", "--last", "1m", "--style", "ndjson"])
                .args(["--predicate", &predicate])
                .stdout(Stdio::null())
                .output()
                .unwrap();
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert_eq!(output.status.code(), Some(status), "{predicate}: {stderr}");
        }
    }

    /// `log stream` reads some predicates its own way, and `log show` doesn't show it.
    #[test]
    fn a_live_stream_leaves_out_what_the_drops_name_and_nothing_else() {
        if !readable() {
            return;
        }
        let tag = format!("hyperi-agent-drops-{}", std::process::id());
        let noise = format!(
            r#"{{"format": 1, "rules": [
                {{"id": "two", "source": "macos-log", "process": "logger", "match": [
                    {{"field": "eventMessage", "prefix": ["{tag} one", "{tag} two"]}},
                    {{"field": "formatString", "equals": "%s"}}]}},
                {{"id": "unless", "source": "macos-log", "process": "logger", "match": [
                    {{"field": "eventMessage", "prefix": "{tag} unless"}},
                    {{"field": "eventMessage", "suffix": "kept", "not": true}}]}},
                {{"id": "missing", "source": "macos-log", "process": "logger", "match": [
                    {{"field": "eventMessage", "prefix": "{tag} missing"}},
                    {{"field": "category", "equals": "x", "not": true}}]}}]}}"#
        );
        let noise = NoiseFilter::from_text(&noise).unwrap();
        let collect = format!(r#"eventMessage BEGINSWITH "{tag}""#);
        let mut log = Command::new("/usr/bin/log")
            .args(["stream", "--style", "ndjson", "--timeout", "30s"])
            .args([
                "--predicate",
                &Filtered::new(&collect, &noise).unwrap().predicate,
            ])
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let (send, seen) = std::sync::mpsc::channel();
        let lines = std::io::BufReader::new(log.stdout.take().unwrap());
        let reader = std::thread::spawn(move || {
            for line in std::io::BufRead::lines(lines).map_while(Result::ok) {
                let record: Value = serde_json::from_str(&line).unwrap_or_default();
                if let Some(message) = record["eventMessage"].as_str() {
                    let _ = send.send(message.to_owned());
                }
            }
        });
        let opened = (0..40).any(|_| {
            write(&format!("{tag} open"));
            seen.recv_timeout(Duration::from_millis(500)).is_ok()
        });
        assert!(opened, "`log stream` opened nothing within 20 s");
        for message in [
            "one",
            "two",
            "three",
            "unless",
            "unless kept",
            "missing",
            "end",
        ] {
            write(&format!("{tag} {message}"));
        }
        let mut got = Vec::new();
        while got.last().is_none_or(|last| last != "end") {
            let message = seen.recv_timeout(Duration::from_secs(30)).unwrap();
            let message = message.trim_start_matches(&tag).trim().to_owned();
            if message != "open" {
                got.push(message);
            }
        }
        log.kill().unwrap();
        log.wait().unwrap();
        reader.join().unwrap();
        assert_eq!(got, ["three", "unless kept", "missing", "end"]);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn every_record_logged_while_the_pipeline_is_blocked_still_arrives() {
        // More lines than the pipeline, the pipe and the live reader hold between them.
        const LINES: usize = 400;
        if !readable() {
            return;
        }
        let tag = format!("hyperi-agent-blocked-{}", std::process::id());
        let mut source = source(&tag);
        source.live_room = 64 << 10;
        let (mut rx, shutdown, mut task) = start(&source, Cursors::new());
        let _stop = shutdown.clone().drop_guard();
        let writer = tokio::spawn({
            let message = format!("{tag} open");
            async move {
                loop {
                    write(&message);
                    tokio::time::sleep(Duration::from_millis(500)).await;
                }
            }
        });
        until(&mut rx, &mut task, "open").await;
        writer.abort();
        let filler = "x".repeat(400);
        for n in 0..LINES {
            write(&format!("{tag} {filler} line-{n}"));
        }
        tokio::time::sleep(Duration::from_secs(5)).await;
        let mut missing: HashSet<String> = (0..LINES).map(|n| format!("line-{n}")).collect();
        while !missing.is_empty() {
            let envelope = tokio::time::timeout(Duration::from_secs(120), rx.recv()).await;
            let Ok(Some(envelope)) = envelope else {
                panic!("{} of {LINES} lines never came", missing.len())
            };
            if let Some(message) = envelope
                .record
                .as_ref()
                .and_then(|r| r.event["message"].as_str())
                .and_then(|m| m.rsplit(' ').next())
            {
                missing.remove(message);
            }
        }
        shutdown.cancel();
        drop(rx);
        task.await.unwrap().unwrap();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn the_stream_sends_a_record_and_a_restart_reads_what_came_meanwhile() {
        if !readable() {
            return;
        }
        let tag = format!("hyperi-agent-test-{}", std::process::id());
        let source = source(&tag);
        let (mut rx, shutdown, mut task) = start(&source, Cursors::new());
        // A failed assert must still stop the reader, or the runtime waits on it for ever.
        let stop = shutdown.clone().drop_guard();
        // `log stream` takes a moment to open after it starts, so the line is written until read.
        let writer = tokio::spawn({
            let message = format!("{tag} one");
            async move {
                loop {
                    write(&message);
                    tokio::time::sleep(Duration::from_millis(500)).await;
                }
            }
        });
        let got = until(&mut rx, &mut task, "one").await;
        writer.abort();
        assert!(got[0].record.is_none(), "the start marker comes first");
        let last = got.last().unwrap();
        let one = last.record.clone().unwrap();
        assert_eq!(one.event["key"], "syslog");
        assert_eq!(one.event["process"], "logger");
        assert!(one.event["host"].as_str().is_some_and(|h| !h.is_empty()));
        assert!(one.event["pid"].is_number());
        assert!(one.time.is_some());
        let cursor = last.cursor.clone();
        drop(stop);
        task.await.unwrap().unwrap();

        write(&format!("{tag} two"));
        tokio::time::sleep(Duration::from_secs(2)).await;
        let stream = StreamId("unified_log:syslog".into());
        let (mut rx, shutdown, mut task) = start(&source, Cursors::from([(stream, cursor)]));
        let _stop = shutdown.clone().drop_guard();
        let got = until(&mut rx, &mut task, "two").await;
        let again: Vec<&Record> = got
            .iter()
            .filter_map(|e| e.record.as_ref())
            .filter(|r| r.id == one.id)
            .collect();
        assert!(
            again.is_empty(),
            "the last record sent is not sent again: {again:?}"
        );
        shutdown.cancel();
        task.await.unwrap().unwrap();
    }
}
